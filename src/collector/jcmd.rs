use std::collections::BTreeMap;
use std::path::{Path, PathBuf};
use std::process::Stdio;
use std::time::Duration;

use tokio::process::Command;

use crate::privacy;
use crate::schema::{JcmdReport, JcmdStatus, PackageHistogramEntry};

const JCMD_TIMEOUT: Duration = Duration::from_secs(5);
const MAX_FILTERED_PACKAGES: usize = 250;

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

    None
}

pub async fn inspect_jvm_with_jcmd(pid: u32, java_exe: Option<&Path>) -> JcmdReport {
    let Some(jcmd_path) = find_jcmd(java_exe) else {
        return JcmdReport {
            status: JcmdStatus::JcmdUnavailableJre,
            error_detail: None,
            vm_cmdline_redacted: None,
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
                filtered_packages: Vec::new(),
            };
        }
        Err(JcmdExecError::Timeout) => {
            return JcmdReport {
                status: JcmdStatus::Timeout,
                error_detail: Some("Timeout wywołania jcmd VM.command_line".to_string()),
                vm_cmdline_redacted: None,
                filtered_packages: Vec::new(),
            };
        }
        Err(JcmdExecError::Other(msg)) => {
            return JcmdReport {
                status: JcmdStatus::Error,
                error_detail: Some(msg),
                vm_cmdline_redacted: None,
                filtered_packages: Vec::new(),
            };
        }
    };

    match run_jcmd(&jcmd_path, &[&pid_str, "GC.class_histogram", "-all"]).await {
        Ok(out) => JcmdReport {
            status: JcmdStatus::Ok,
            error_detail: None,
            vm_cmdline_redacted: vm_cmdline,
            filtered_packages: parse_class_histogram(&out),
        },
        Err(JcmdExecError::AttachDenied(msg)) => JcmdReport {
            status: JcmdStatus::AttachDenied,
            error_detail: Some(msg),
            vm_cmdline_redacted: vm_cmdline,
            filtered_packages: Vec::new(),
        },
        Err(JcmdExecError::Timeout) => JcmdReport {
            status: JcmdStatus::Timeout,
            error_detail: Some("Timeout wywołania jcmd GC.class_histogram".to_string()),
            vm_cmdline_redacted: vm_cmdline,
            filtered_packages: Vec::new(),
        },
        Err(JcmdExecError::Other(msg)) => JcmdReport {
            status: JcmdStatus::Error,
            error_detail: Some(msg),
            vm_cmdline_redacted: vm_cmdline,
            filtered_packages: Vec::new(),
        },
    }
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

    let output = match tokio::time::timeout(JCMD_TIMEOUT, child.wait_with_output()).await {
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
    let stripped = raw.trim_start_matches('[');
    if stripped.len() == 1
        && matches!(
            stripped.as_bytes()[0],
            b'B' | b'C' | b'D' | b'F' | b'I' | b'J' | b'S' | b'Z' | b'V'
        )
    {
        return None;
    }

    let class_name =
        if let Some(inner) = stripped.strip_prefix('L').and_then(|s| s.strip_suffix(';')) {
            inner
        } else {
            stripped
        };

    let class_name = class_name.split('/').next().unwrap_or(class_name);
    if class_name.is_empty() {
        None
    } else {
        Some(class_name)
    }
}

pub fn parse_class_histogram(output: &str) -> Vec<PackageHistogramEntry> {
    let mut packages: BTreeMap<String, PackageHistogramEntry> = BTreeMap::new();

    for line in output.lines() {
        let mut parts = line.split_whitespace();
        let Some(idx) = parts.next() else { continue };
        if !idx.ends_with(':') {
            continue;
        }
        let Ok(instances) = parts.next().unwrap_or("").parse::<u64>() else {
            continue;
        };
        let Ok(bytes) = parts.next().unwrap_or("").parse::<u64>() else {
            continue;
        };
        let Some(raw_class) = parts.next() else {
            continue;
        };

        let Some(class_name) = normalize_class_name(raw_class) else {
            continue;
        };

        if CORE_PREFIXES.iter().any(|p| class_name.starts_with(p)) {
            continue;
        }

        let pkg = extract_package_prefix(class_name);
        let entry = packages
            .entry(pkg.clone())
            .or_insert(PackageHistogramEntry {
                package_name: pkg,
                class_count: 0,
                total_instances: 0,
                total_bytes: 0,
            });
        entry.class_count = entry.class_count.saturating_add(1);
        entry.total_instances = entry.total_instances.saturating_add(instances);
        entry.total_bytes = entry.total_bytes.saturating_add(bytes);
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

        assert_eq!(res[1].package_name, "a.b");
        assert_eq!(res[1].class_count, 1);
        assert_eq!(res[1].total_instances, 50);

        assert_eq!(res[2].package_name, "pl.foo.bar");
        assert_eq!(res[2].class_count, 2);
        assert_eq!(res[2].total_instances, 400);
        assert_eq!(res[2].total_bytes, 32000);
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
}
