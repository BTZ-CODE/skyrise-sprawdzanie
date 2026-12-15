use std::collections::BTreeMap;
use std::fs;
use std::path::{Path, PathBuf};
use std::process::Stdio;
use std::time::Duration;

use tokio::process::Command;

use crate::privacy;
use crate::schema::{
    JcmdReport, JcmdStatus, JcmdThreadPrintResult, JdwpThreadHit, PackageHistogramEntry,
};

const JCMD_CMD_TIMEOUT: Duration = Duration::from_secs(6);
const JCMD_TOTAL_TIMEOUT: Duration = Duration::from_secs(18);
const MAX_FILTERED_PACKAGES: usize = 250;
const MAX_SAMPLE_CLASSES_PER_PACKAGE: usize = 30;

const JDWP_THREAD_PATTERNS: &[&str] = &[
    "JDWP Transport Listener",
    "JDWP Event Helper Thread",
    "JDWP Command Reader",
];

const CORE_PREFIXES: &[&str] = &[
    "java.",
    "javax.",
    "jdk.",
    "sun.",
    "com.sun.",
    "net.minecraft.",
    "com.mojang.",
    "com.google.",
    "io.netty.",
    "org.lwjgl.",
    "org.apache.",
    "org.slf4j.",
    "androidx.",
    "kotlin.",
    "kotlinx.",
    "it.unimi.dsi.",
    "com.ibm.icu.",
];

pub fn find_jcmd(java_exe: Option<&Path>) -> Option<PathBuf> {
    let bin_name = if cfg!(windows) { "jcmd.exe" } else { "jcmd" };

    if let Some(exe) = java_exe
        && let Some(bin_dir) = exe.parent()
    {
        let candidate = bin_dir.join(bin_name);
        if candidate.is_file() {
            return Some(candidate);
        }
    }

    if let Ok(java_home) = std::env::var("JAVA_HOME") {
        let candidate = Path::new(&java_home).join("bin").join(bin_name);
        if candidate.is_file() {
            return Some(candidate);
        }
    }

    if let Some(path_var) = std::env::var_os("PATH") {
        for dir in std::env::split_paths(&path_var) {
            let candidate = dir.join(bin_name);
            if candidate.is_file() {
                return Some(candidate);
            }
        }
    }

    find_jcmd_in_roots(&system_jdk_roots(), bin_name)
}

pub fn find_jcmd_in_roots(roots: &[PathBuf], bin_name: &str) -> Option<PathBuf> {
    let mut found = Vec::new();
    for root in roots {
        if !root.is_dir() {
            continue;
        }
        let direct = root.join("bin").join(bin_name);
        if direct.is_file() {
            found.push(direct);
        }
        let Ok(entries) = fs::read_dir(root) else {
            continue;
        };
        for entry in entries.flatten() {
            let child = entry.path();
            if !child.is_dir() {
                continue;
            }
            let cand = child.join("bin").join(bin_name);
            if cand.is_file() {
                found.push(cand);
                continue;
            }
            if let Ok(sub_entries) = fs::read_dir(&child) {
                for sub in sub_entries.flatten() {
                    let sub_path = sub.path();
                    if sub_path.is_dir() {
                        let nested = sub_path.join("bin").join(bin_name);
                        if nested.is_file() {
                            found.push(nested);
                        }
                    }
                }
            }
        }
    }
    found.sort_by(|a, b| b.cmp(a));
    found.into_iter().next()
}

fn system_jdk_roots() -> Vec<PathBuf> {
    let mut roots = Vec::new();
    #[cfg(windows)]
    {
        for env_key in ["ProgramFiles", "ProgramFiles(x86)"] {
            if let Ok(base) = std::env::var(env_key) {
                let p = PathBuf::from(base);
                for vendor in [
                    "Java",
                    "Eclipse Adoptium",
                    "AdoptOpenJDK",
                    "Zulu",
                    "Microsoft",
                    "Amazon Corretto",
                    "BellSoft",
                    "SapMachine",
                    "Semeru",
                    "JetBrains",
                ] {
                    roots.push(p.join(vendor));
                }
            }
        }
        if let Ok(local) = std::env::var("LOCALAPPDATA") {
            let p = PathBuf::from(local);
            roots.push(p.join("Programs").join("Eclipse Adoptium"));
            roots.push(p.join("Programs").join("Zulu"));
        }
        if let Ok(appdata) = std::env::var("APPDATA") {
            roots.push(
                PathBuf::from(appdata)
                    .join("ModrinthApp")
                    .join("meta")
                    .join("java_versions"),
            );
        }
        if let Ok(profile) = std::env::var("USERPROFILE") {
            let p = PathBuf::from(profile);
            roots.push(p.join(".jdks"));
            roots.push(p.join(".gradle").join("jdks"));
        }
    }
    #[cfg(not(windows))]
    {
        roots.push(PathBuf::from("/usr/lib/jvm"));
        if let Ok(home) = std::env::var("HOME") {
            let p = PathBuf::from(home);
            roots.push(p.join(".jdks"));
            roots.push(p.join(".sdkman").join("candidates").join("java"));
        }
    }
    roots
}

pub async fn inspect_jvm_with_jcmd(pid: u32, java_exe: Option<&Path>) -> JcmdReport {
    match tokio::time::timeout(
        JCMD_TOTAL_TIMEOUT,
        inspect_jvm_with_jcmd_inner(pid, java_exe),
    )
    .await
    {
        Ok(report) => report,
        Err(_) => JcmdReport {
            status: JcmdStatus::Timeout,
            error_detail: Some("Przekroczono limit czasu jcmd".to_string()),
            vm_cmdline_redacted: None,
            vm_flags_redacted: None,
            vm_flags_status: None,
            thread_print: None,
            filtered_packages: Vec::new(),
        },
    }
}

async fn inspect_jvm_with_jcmd_inner(pid: u32, java_exe: Option<&Path>) -> JcmdReport {
    let Some(jcmd_path) = find_jcmd(java_exe) else {
        return JcmdReport {
            status: JcmdStatus::JcmdUnavailableJre,
            error_detail: None,
            vm_cmdline_redacted: None,
            vm_flags_redacted: None,
            vm_flags_status: None,
            thread_print: None,
            filtered_packages: Vec::new(),
        };
    };

    let pid_str = pid.to_string();

    let vm_cmdline = match run_jcmd(&jcmd_path, &[&pid_str, "VM.command_line"]).await {
        Ok(out) => Some(privacy::redact_command_line(out.trim())),
        Err(JcmdExecError::AttachDenied(msg)) => {
            return JcmdReport {
                status: JcmdStatus::AttachDenied,
                error_detail: Some(msg),
                vm_cmdline_redacted: None,
                vm_flags_redacted: None,
                vm_flags_status: None,
                thread_print: None,
                filtered_packages: Vec::new(),
            };
        }
        Err(JcmdExecError::Timeout) => {
            return JcmdReport {
                status: JcmdStatus::Timeout,
                error_detail: Some("Timeout wywołania jcmd VM.command_line".to_string()),
                vm_cmdline_redacted: None,
                vm_flags_redacted: None,
                vm_flags_status: None,
                thread_print: None,
                filtered_packages: Vec::new(),
            };
        }
        Err(JcmdExecError::Other(msg)) => {
            return JcmdReport {
                status: JcmdStatus::Error,
                error_detail: Some(msg),
                vm_cmdline_redacted: None,
                vm_flags_redacted: None,
                vm_flags_status: None,
                thread_print: None,
                filtered_packages: Vec::new(),
            };
        }
    };

    let (vm_flags_redacted, vm_flags_status) =
        match run_jcmd(&jcmd_path, &[&pid_str, "VM.flags"]).await {
            Ok(out) => (
                Some(privacy::redact_command_line(out.trim())),
                Some(JcmdStatus::Ok),
            ),
            Err(JcmdExecError::AttachDenied(msg)) => {
                return JcmdReport {
                    status: JcmdStatus::AttachDenied,
                    error_detail: Some(msg),
                    vm_cmdline_redacted: vm_cmdline,
                    vm_flags_redacted: None,
                    vm_flags_status: Some(JcmdStatus::AttachDenied),
                    thread_print: None,
                    filtered_packages: Vec::new(),
                };
            }
            Err(JcmdExecError::Timeout) => (None, Some(JcmdStatus::Timeout)),
            Err(JcmdExecError::Other(_)) => (None, Some(JcmdStatus::Error)),
        };

    let thread_print = match run_jcmd(&jcmd_path, &[&pid_str, "Thread.print"]).await {
        Ok(out) => Some(JcmdThreadPrintResult {
            status: JcmdStatus::Ok,
            error_detail: None,
            jdwp_threads: parse_thread_print_jdwp(&out),
        }),
        Err(JcmdExecError::AttachDenied(msg)) => {
            return JcmdReport {
                status: JcmdStatus::AttachDenied,
                error_detail: Some(msg.clone()),
                vm_cmdline_redacted: vm_cmdline,
                vm_flags_redacted,
                vm_flags_status,
                thread_print: Some(JcmdThreadPrintResult {
                    status: JcmdStatus::AttachDenied,
                    error_detail: Some(msg),
                    jdwp_threads: Vec::new(),
                }),
                filtered_packages: Vec::new(),
            };
        }
        Err(JcmdExecError::Timeout) => Some(JcmdThreadPrintResult {
            status: JcmdStatus::Timeout,
            error_detail: Some("Timeout wywołania jcmd Thread.print".to_string()),
            jdwp_threads: Vec::new(),
        }),
        Err(JcmdExecError::Other(msg)) => Some(JcmdThreadPrintResult {
            status: JcmdStatus::Error,
            error_detail: Some(msg),
            jdwp_threads: Vec::new(),
        }),
    };

    match run_jcmd(&jcmd_path, &[&pid_str, "GC.class_histogram", "-all"]).await {
        Ok(out) => JcmdReport {
            status: JcmdStatus::Ok,
            error_detail: None,
            vm_cmdline_redacted: vm_cmdline,
            vm_flags_redacted,
            vm_flags_status,
            thread_print,
            filtered_packages: parse_class_histogram(&out),
        },
        Err(JcmdExecError::AttachDenied(msg)) => JcmdReport {
            status: JcmdStatus::AttachDenied,
            error_detail: Some(msg),
            vm_cmdline_redacted: vm_cmdline,
            vm_flags_redacted,
            vm_flags_status,
            thread_print,
            filtered_packages: Vec::new(),
        },
        Err(JcmdExecError::Timeout) => JcmdReport {
            status: JcmdStatus::Timeout,
            error_detail: Some("Timeout wywołania jcmd GC.class_histogram".to_string()),
            vm_cmdline_redacted: vm_cmdline,
            vm_flags_redacted,
            vm_flags_status,
            thread_print,
            filtered_packages: Vec::new(),
        },
        Err(JcmdExecError::Other(msg)) => JcmdReport {
            status: JcmdStatus::Error,
            error_detail: Some(msg),
            vm_cmdline_redacted: vm_cmdline,
            vm_flags_redacted,
            vm_flags_status,
            thread_print,
            filtered_packages: Vec::new(),
        },
    }
}

pub fn parse_thread_print_jdwp(output: &str) -> Vec<JdwpThreadHit> {
    let lines: Vec<&str> = output.lines().collect();
    let mut hits = Vec::new();

    for (idx, line) in lines.iter().enumerate() {
        let trimmed = line.trim_start();
        let Some(after_quote) = trimmed.strip_prefix('"') else {
            continue;
        };
        let Some(end_quote) = after_quote.find('"') else {
            continue;
        };
        let thread_name = &after_quote[..end_quote];
        let header_rest = &after_quote[end_quote + 1..];
        if !header_rest.contains('#')
            && !header_rest.contains("tid=")
            && !header_rest.contains("prio=")
        {
            continue;
        }

        let lower_name = thread_name.to_ascii_lowercase();
        let Some(&matched_pattern) = JDWP_THREAD_PATTERNS
            .iter()
            .find(|pat| lower_name.contains(&pat.to_ascii_lowercase()))
        else {
            continue;
        };

        let mut thread_state = None;
        if let Some(next_line) = lines.get(idx + 1) {
            let next_trimmed = next_line.trim();
            if let Some(state) = next_trimmed.strip_prefix("java.lang.Thread.State:") {
                let state = state.trim();
                if !state.is_empty() {
                    thread_state = Some(state.to_string());
                }
            }
        }
        if thread_state.is_none() {
            thread_state = extract_native_thread_state(header_rest);
        }

        hits.push(JdwpThreadHit {
            thread_name: thread_name.to_string(),
            matched_pattern: matched_pattern.to_string(),
            thread_state,
        });
    }

    hits
}

fn extract_native_thread_state(header_rest: &str) -> Option<String> {
    let trimmed = header_rest.trim();
    let without_trailing_addr = if trimmed.ends_with(']')
        && let Some((head, _)) = trimmed.rsplit_once('[')
    {
        head.trim_end()
    } else {
        trimmed
    };
    for state in [
        "runnable",
        "in Object.wait()",
        "waiting on condition",
        "waiting for monitor entry",
        "sleeping",
    ] {
        if without_trailing_addr.ends_with(state) {
            return Some(state.to_string());
        }
    }
    None
}

enum JcmdExecError {
    AttachDenied(String),
    Timeout,
    Other(String),
}

async fn run_jcmd(jcmd_path: &Path, args: &[&str]) -> Result<String, JcmdExecError> {
    let mut cmd = Command::new(jcmd_path);
    cmd.args(args)
        .stdin(Stdio::null())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .kill_on_drop(true);

    #[cfg(windows)]
    {
        const CREATE_NO_WINDOW: u32 = 0x0800_0000;
        cmd.creation_flags(CREATE_NO_WINDOW);
    }

    let child = cmd
        .spawn()
        .map_err(|e| JcmdExecError::Other(format!("Nie można uruchomić jcmd: {e}")))?;

    let output = match tokio::time::timeout(JCMD_CMD_TIMEOUT, child.wait_with_output()).await {
        Ok(Ok(out)) => out,
        Ok(Err(e)) => return Err(JcmdExecError::Other(format!("Błąd wykonania jcmd: {e}"))),
        Err(_) => return Err(JcmdExecError::Timeout),
    };

    let stdout = String::from_utf8_lossy(&output.stdout).trim().to_string();
    let stderr = String::from_utf8_lossy(&output.stderr).trim().to_string();
    let combined = match (stdout.is_empty(), stderr.is_empty()) {
        (true, true) => String::new(),
        (false, true) => stdout.clone(),
        (true, false) => stderr.clone(),
        (false, false) => format!("{stdout} | {stderr}"),
    };

    if is_attach_denied(&combined) {
        return Err(JcmdExecError::AttachDenied(truncate_detail(&combined)));
    }

    if !output.status.success() {
        let msg = if combined.is_empty() {
            "jcmd zakończył się błędem".to_string()
        } else {
            truncate_detail(&combined)
        };
        return Err(JcmdExecError::Other(msg));
    }

    Ok(stdout)
}

fn truncate_detail(s: &str) -> String {
    let single = s.split_whitespace().collect::<Vec<_>>().join(" ");
    const MAX_LEN: usize = 512;
    if single.len() <= MAX_LEN {
        single
    } else {
        let mut end = MAX_LEN;
        while !single.is_char_boundary(end) {
            end -= 1;
        }
        format!("{}...", &single[..end])
    }
}

fn is_attach_denied(text: &str) -> bool {
    text.contains("AttachNotSupportedException")
        || text.contains("Unable to open socket file")
        || text.contains("DisableAttachMechanism")
        || text.contains("Operation not permitted")
}

pub fn normalize_class_name(raw: &str) -> Option<&str> {
    let raw = raw.trim_matches(|c| c == ' ' || c == '\r' || c == '\n');
    let was_array = raw.starts_with('[');
    let stripped = raw.trim_start_matches('[');

    if was_array
        && stripped.len() == 1
        && matches!(
            stripped.as_bytes()[0],
            b'B' | b'C' | b'D' | b'F' | b'I' | b'J' | b'S' | b'Z' | b'V'
        )
    {
        return None;
    }

    let class_name = if was_array {
        let without_l = stripped.strip_prefix('L').unwrap_or(stripped);
        without_l.strip_suffix(';').unwrap_or(without_l)
    } else if let Some(inner) = stripped.strip_prefix('L').and_then(|s| s.strip_suffix(';')) {
        inner
    } else {
        stripped
    };

    let class_name = class_name.split('/').next().unwrap_or(class_name);
    let class_name = class_name.strip_suffix(';').unwrap_or(class_name);
    if class_name.is_empty() {
        None
    } else {
        Some(class_name)
    }
}

fn parse_histogram_line(line: &str) -> Option<(u64, u64, &str)> {
    let trimmed = line.trim_end_matches(['\r', '\n']);
    let rest = trimmed.trim_start_matches(' ');
    let (idx, rest) = split_ascii_space_token(rest)?;
    if !idx.ends_with(':') {
        return None;
    }
    let (inst_tok, rest) = split_ascii_space_token(rest)?;
    let instances = inst_tok.parse::<u64>().ok()?;
    let (bytes_tok, rest) = split_ascii_space_token(rest)?;
    let bytes = bytes_tok.parse::<u64>().ok()?;

    let raw_class = strip_module_suffix(rest.trim_start_matches(' '));
    if raw_class.is_empty() {
        return None;
    }
    Some((instances, bytes, raw_class))
}

fn split_ascii_space_token(s: &str) -> Option<(&str, &str)> {
    let trimmed = s.trim_start_matches(' ');
    if trimmed.is_empty() {
        return None;
    }
    let end = trimmed.find(' ').unwrap_or(trimmed.len());
    Some((&trimmed[..end], &trimmed[end..]))
}

fn strip_module_suffix(s: &str) -> &str {
    let trimmed = s.trim_end_matches(' ');
    if let Some(without_paren) = trimmed.strip_suffix(')')
        && let Some(idx) = without_paren.rfind(" (")
    {
        let module = &without_paren[idx + 2..];
        if !module.is_empty()
            && module
                .chars()
                .all(|c| c.is_ascii_alphanumeric() || matches!(c, '.' | '@' | '_' | '-' | '+'))
        {
            return trimmed[..idx].trim_end_matches(' ');
        }
    }
    trimmed
}

pub fn parse_class_histogram(output: &str) -> Vec<PackageHistogramEntry> {
    let mut packages: BTreeMap<String, PackageHistogramEntry> = BTreeMap::new();

    for line in output.lines() {
        let Some((instances, bytes, raw_class)) = parse_histogram_line(line) else {
            continue;
        };

        let Some(class_name) = normalize_class_name(raw_class) else {
            continue;
        };

        if CORE_PREFIXES.iter().any(|p| class_name.starts_with(p)) {
            continue;
        }

        let pkg = extract_package_prefix(class_name);
        let has_ctrl = class_name.chars().any(char::is_control);
        let entry = packages
            .entry(pkg.clone())
            .or_insert(PackageHistogramEntry {
                package_name: pkg,
                class_count: 0,
                total_instances: 0,
                total_bytes: 0,
                sample_classes: Vec::new(),
                has_control_chars: false,
            });
        entry.class_count = entry.class_count.saturating_add(1);
        entry.total_instances = entry.total_instances.saturating_add(instances);
        entry.total_bytes = entry.total_bytes.saturating_add(bytes);
        if has_ctrl {
            entry.has_control_chars = true;
        }
        if entry.sample_classes.len() < MAX_SAMPLE_CLASSES_PER_PACKAGE
            && !entry.sample_classes.iter().any(|c| c == class_name)
        {
            entry.sample_classes.push(class_name.to_string());
        }
    }

    let mut out: Vec<PackageHistogramEntry> = packages.into_values().collect();
    out.truncate(MAX_FILTERED_PACKAGES);
    out
}

fn extract_package_prefix(class_name: &str) -> String {
    let mut parts: Vec<&str> = class_name.split('.').collect();
    if parts.len() <= 1 {
        return "(default)".to_string();
    }
    parts.pop();
    let take_n = parts.len().min(3);
    parts[..take_n].join(".")
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn normalizes_array_and_primitive_class_names() {
        assert_eq!(normalize_class_name("[B"), None);
        assert_eq!(normalize_class_name("[[I"), None);
        assert_eq!(normalize_class_name("[Lpl.foo.Bar;"), Some("pl.foo.Bar"));
        assert_eq!(
            normalize_class_name("[[Lcom.example.mod.sub.Main$Inner;"),
            Some("com.example.mod.sub.Main$Inner")
        );
        assert_eq!(
            normalize_class_name("a.b.c$$Lambda/0x000001"),
            Some("a.b.c$$Lambda")
        );
        assert_eq!(
            normalize_class_name("[L\u{0017}b\u{0005}a.Foo;"),
            Some("\u{0017}b\u{0005}a.Foo")
        );
        assert_eq!(
            normalize_class_name("[[L\u{0017}b\u{0005}a.Bar"),
            Some("\u{0017}b\u{0005}a.Bar")
        );
    }

    #[test]
    fn parses_obfuscated_control_char_arrays_without_garbage_l_package() {
        let sample = concat!(
            " num     #instances         #bytes  class name (module)\n",
            "-------------------------------------------------------\n",
            "   1:           120           4800  [L\u{0017}b\u{0005}a.Alpha; (app)\n",
            "   2:            80           3200  \u{0017}b\u{0005}a.Beta (app)\n",
            "   3:            40           1600  [[L\u{0017}b\u{000b}c.Gamma;\n",
        );

        let res = parse_class_histogram(sample);
        assert_eq!(res.len(), 2);
        assert!(!res.iter().any(|p| p.package_name.starts_with('L')));

        let first = res
            .iter()
            .find(|p| p.package_name == "\u{0017}b\u{0005}a")
            .unwrap();
        assert_eq!(first.class_count, 2);
        assert_eq!(first.total_instances, 200);
        assert!(first.has_control_chars);
        assert_eq!(
            first.sample_classes,
            vec!["\u{0017}b\u{0005}a.Alpha", "\u{0017}b\u{0005}a.Beta"]
        );

        let second = res
            .iter()
            .find(|p| p.package_name == "\u{0017}b\u{000b}c")
            .unwrap();
        assert!(second.has_control_chars);
        assert_eq!(second.sample_classes, vec!["\u{0017}b\u{000b}c.Gamma"]);
    }

    #[test]
    fn parses_histogram_strips_core_and_aggregates_packages() {
        let sample = r#"
 num     #instances         #bytes  class name (module)
-------------------------------------------------------
   1:        100000       12000000  [B (java.base@21.0.5)
   2:         50000        2400000  java.lang.String (java.base@21.0.5)
   3:         12000         960000  [Lnet.minecraft.world.Block;
   4:          4000         320000  org.lwjgl.opengl.GL11
   5:           300          24000  [Lpl.foo.bar.baz.Widget;
   6:           100           8000  pl.foo.bar.other.Helper
   7:            50           4000  [[La.b.C;
   8:            10            800  RootClass
Total        166460       15716800
"#;

        let res = parse_class_histogram(sample);
        assert_eq!(res.len(), 3);

        assert_eq!(res[0].package_name, "(default)");
        assert_eq!(res[0].class_count, 1);
        assert_eq!(res[0].total_instances, 10);
        assert!(!res[0].has_control_chars);
        assert_eq!(res[0].sample_classes, vec!["RootClass"]);

        assert_eq!(res[1].package_name, "a.b");
        assert_eq!(res[1].class_count, 1);
        assert_eq!(res[1].total_instances, 50);

        assert_eq!(res[2].package_name, "pl.foo.bar");
        assert_eq!(res[2].class_count, 2);
        assert_eq!(res[2].total_instances, 400);
        assert_eq!(res[2].total_bytes, 32000);
        assert_eq!(
            res[2].sample_classes,
            vec!["pl.foo.bar.baz.Widget", "pl.foo.bar.other.Helper"]
        );
    }

    #[test]
    fn finds_fallback_jcmd_in_alternate_jdk_root() {
        let base = std::env::temp_dir().join(format!("mc_triage_jdk_test_{}", std::process::id()));
        let _ = fs::remove_dir_all(&base);
        let jdk_bin = base.join("jdk-21.0.5").join("bin");
        fs::create_dir_all(&jdk_bin).unwrap();
        let fake_jcmd = jdk_bin.join("jcmd.exe");
        fs::write(&fake_jcmd, b"stub").unwrap();

        let found = find_jcmd_in_roots(std::slice::from_ref(&base), "jcmd.exe");
        let _ = fs::remove_dir_all(&base);
        assert_eq!(found, Some(fake_jcmd));
    }

    #[test]
    fn filters_standard_library_prefixes_before_250_limit() {
        let mut lines = String::from(
            " num     #instances         #bytes  class name (module)\n-------------------------------------------------------\n",
        );
        let std_classes = [
            "java.lang.Object",
            "javax.swing.JPanel",
            "jdk.internal.misc.Unsafe",
            "sun.misc.Unsafe",
            "com.sun.proxy.Proxy",
            "net.minecraft.client.Minecraft",
            "com.mojang.blaze3d.systems.RenderSystem",
            "com.google.common.collect.ImmutableList",
            "io.netty.buffer.ByteBuf",
            "org.lwjgl.glfw.GLFW",
            "org.apache.logging.log4j.Logger",
            "org.slf4j.LoggerFactory",
            "androidx.annotation.Nullable",
            "kotlin.Unit",
            "kotlinx.coroutines.Job",
            "it.unimi.dsi.fastutil.ints.IntArrayList",
            "com.ibm.icu.text.DateFormat",
        ];
        let mut idx = 1usize;
        for cls in std_classes {
            lines.push_str(&format!("{idx:>4}:           100           8000  {cls}\n"));
            idx += 1;
        }
        for n in 0..270 {
            lines.push_str(&format!(
                "{idx:>4}:            10            800  xyz.custom.pkg{n:03}.Widget\n"
            ));
            idx += 1;
        }

        let res = parse_class_histogram(&lines);
        assert_eq!(res.len(), 250);
        assert!(
            res.iter()
                .all(|p| p.package_name.starts_with("xyz.custom."))
        );
        assert!(
            !res.iter()
                .any(|p| p.package_name.starts_with("com.google."))
        );
        assert_eq!(res[0].package_name, "xyz.custom.pkg000");
        assert_eq!(res[249].package_name, "xyz.custom.pkg249");
    }

    #[test]
    fn parses_jdwp_threads_from_thread_print_without_dumping_stack_traces() {
        let sample = concat!(
            "12345:\n",
            "2026-12-14 19:22:10\n",
            "Full thread dump OpenJDK 64-Bit Server VM (21.0.5+11-LTS mixed mode, sharing):\n\n",
            "\"Render thread\" #1 [1234] prio=5 os_prio=0 tid=0x000001 nid=0x4d2 runnable [0x00000012]\n",
            "   java.lang.Thread.State: RUNNABLE\n",
            "\tat net.minecraft.client.Minecraft.run(Minecraft.java:500)\n",
            "\tat com.example.FakeJDWP.JDWP Command Reader(Fake.java:10)\n\n",
            "\"JDWP Transport Listener: dt_socket\" #18 [5678] daemon prio=10 os_prio=2 tid=0x000002 nid=0x162e runnable [0x00000000]\n",
            "   java.lang.Thread.State: RUNNABLE\n\n",
            "\"JDWP Event Helper Thread\" #19 [5679] daemon prio=10 os_prio=2 tid=0x000003 nid=0x162f runnable [0x00000000]\n",
            "   java.lang.Thread.State: WAITING (on object monitor)\n\n",
            "\"JDWP Command Reader\" #20 [5680] daemon prio=10 os_prio=2 tid=0x000004 nid=0x1630 runnable [0x00000000]\n\n",
        );

        let hits = parse_thread_print_jdwp(sample);
        assert_eq!(hits.len(), 3);
        assert_eq!(
            hits[0],
            JdwpThreadHit {
                thread_name: "JDWP Transport Listener: dt_socket".to_string(),
                matched_pattern: "JDWP Transport Listener".to_string(),
                thread_state: Some("RUNNABLE".to_string()),
            }
        );
        assert_eq!(
            hits[1],
            JdwpThreadHit {
                thread_name: "JDWP Event Helper Thread".to_string(),
                matched_pattern: "JDWP Event Helper Thread".to_string(),
                thread_state: Some("WAITING (on object monitor)".to_string()),
            }
        );
        assert_eq!(
            hits[2],
            JdwpThreadHit {
                thread_name: "JDWP Command Reader".to_string(),
                matched_pattern: "JDWP Command Reader".to_string(),
                thread_state: Some("runnable".to_string()),
            }
        );

        let clean =
            "\"main\" #1 prio=5 tid=0x01 nid=0x1 runnable\n   java.lang.Thread.State: RUNNABLE\n";
        assert!(parse_thread_print_jdwp(clean).is_empty());
    }
}
