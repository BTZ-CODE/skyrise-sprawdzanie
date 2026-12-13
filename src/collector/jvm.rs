use std::collections::HashSet;
use std::fs;
use std::path::{Path, PathBuf};

use chrono::{DateTime, Utc};

use crate::collector::{jars, jcmd, resourcepacks};
use crate::privacy;
use crate::schema::{JcmdReport, JcmdStatus, JvmInstance, ModJarInfo};

const MAX_MODS_DEPTH: usize = 2;
const MAX_MODS_PER_INSTANCE: usize = 500;

#[derive(Debug, Clone)]
pub struct RawJavaProcess {
    pub pid: u32,
    pub parent_pid: Option<u32>,
    pub parent_exe_path: Option<PathBuf>,
    pub process_name: String,
    pub exe_path: Option<PathBuf>,
    pub start_time_utc: Option<DateTime<Utc>>,
    pub raw_cmdline: Option<String>,
}

#[derive(Debug, Default)]
pub struct ParsedJvmArgs {
    pub game_dir: Option<String>,
    pub username_arg: Option<String>,
    pub mc_version: Option<String>,
    pub fabric_mods_folder: Option<String>,
    pub ichor_local_mod_path: Option<String>,
    pub fabric_add_mods: Vec<String>,
    pub agent_flags: Vec<String>,
    pub bootclasspath_flags: Vec<String>,
    pub disable_attach_flag: Option<bool>,
}

pub async fn inspect_jvm_instance(proc: RawJavaProcess, enable_jcmd: bool) -> JvmInstance {
    let cmdline_redacted = proc
        .raw_cmdline
        .as_deref()
        .map(privacy::redact_command_line);

    let parsed = cmdline_redacted
        .as_deref()
        .map(parse_jvm_cmdline)
        .unwrap_or_default();

    let game_dir_path = parsed.game_dir.as_deref().map(PathBuf::from);
    let primary_mods_dir = resolve_primary_mods_dir(
        game_dir_path.as_deref(),
        parsed.fabric_mods_folder.as_deref(),
        parsed.ichor_local_mod_path.as_deref(),
    );

    let (mods_dir_mtime_utc, mods_dir_modified_after_start) = primary_mods_dir
        .as_deref()
        .map(|d| dir_modified_info(d, proc.start_time_utc))
        .unwrap_or((None, None));

    let mods = collect_mod_jars(
        game_dir_path.as_deref(),
        parsed.fabric_mods_folder.as_deref(),
        parsed.ichor_local_mod_path.as_deref(),
        parsed.mc_version.as_deref(),
        &parsed.fabric_add_mods,
        proc.start_time_utc,
    );

    let resource_packs = game_dir_path
        .as_deref()
        .map(|gd| resourcepacks::collect_resource_packs(gd, proc.start_time_utc));

    let jcmd_report = if !enable_jcmd {
        Some(JcmdReport {
            status: JcmdStatus::Disabled,
            error_detail: None,
            vm_cmdline_redacted: None,
            filtered_packages: Vec::new(),
        })
    } else if parsed.disable_attach_flag == Some(true) {
        Some(JcmdReport {
            status: JcmdStatus::AttachDisabledByFlag,
            error_detail: None,
            vm_cmdline_redacted: None,
            filtered_packages: Vec::new(),
        })
    } else {
        Some(jcmd::inspect_jvm_with_jcmd(proc.pid, proc.exe_path.as_deref()).await)
    };

    JvmInstance {
        pid: proc.pid,
        parent_pid: proc.parent_pid,
        parent_exe_path: proc
            .parent_exe_path
            .map(|p| p.to_string_lossy().into_owned()),
        process_name: proc.process_name,
        exe_path: proc.exe_path.map(|p| p.to_string_lossy().into_owned()),
        start_time_utc: proc.start_time_utc,
        cmdline_redacted,
        game_dir: parsed.game_dir,
        username_arg: parsed.username_arg,
        fabric_mods_folder: parsed.fabric_mods_folder,
        ichor_local_mod_path: parsed.ichor_local_mod_path,
        fabric_add_mods: parsed.fabric_add_mods,
        agent_flags: parsed.agent_flags,
        bootclasspath_flags: parsed.bootclasspath_flags,
        disable_attach_flag: parsed.disable_attach_flag,
        mods_dir_mtime_utc,
        mods_dir_modified_after_start,
        mods,
        resource_packs,
        jcmd: jcmd_report,
    }
}

pub fn parse_jvm_cmdline(cmdline_redacted: &str) -> ParsedJvmArgs {
    let tokens = split_command_line(cmdline_redacted);
    let mut parsed = ParsedJvmArgs::default();

    let mut i = 0;
    while i < tokens.len() {
        let tok = &tokens[i];

        if tok == "--gameDir" {
            if let Some(val) = tokens.get(i + 1) {
                parsed.game_dir = Some(val.clone());
                i += 2;
                continue;
            }
        } else if let Some(val) = tok.strip_prefix("--gameDir=") {
            parsed.game_dir = Some(val.to_string());
        } else if tok == "--username" {
            if let Some(val) = tokens.get(i + 1) {
                parsed.username_arg = Some(val.clone());
                i += 2;
                continue;
            }
        } else if let Some(val) = tok.strip_prefix("--username=") {
            parsed.username_arg = Some(val.to_string());
        } else if tok == "--version" {
            if let Some(val) = tokens.get(i + 1) {
                parsed.mc_version = Some(val.clone());
                i += 2;
                continue;
            }
        } else if let Some(val) = tok.strip_prefix("--version=") {
            parsed.mc_version = Some(val.to_string());
        } else if let Some(val) = tok.strip_prefix("-Dfabric.modsFolder=") {
            if !val.is_empty() {
                parsed.fabric_mods_folder = Some(val.to_string());
            }
        } else if let Some(val) = tok.strip_prefix("-Dichor.fabric.localModPath=") {
            if !val.is_empty() {
                parsed.ichor_local_mod_path = Some(val.to_string());
            }
        } else if let Some(val) = tok.strip_prefix("-Dfabric.addMods=") {
            if !val.is_empty() {
                parsed.fabric_add_mods.push(val.to_string());
            }
        } else if tok.starts_with("-javaagent:")
            || tok.starts_with("-agentpath:")
            || tok.starts_with("-agentlib:")
        {
            parsed.agent_flags.push(tok.clone());
        } else if tok.starts_with("-Xbootclasspath") {
            parsed.bootclasspath_flags.push(tok.clone());
        } else if tok == "-XX:+DisableAttachMechanism" {
            parsed.disable_attach_flag = Some(true);
        } else if tok == "-XX:-DisableAttachMechanism" {
            parsed.disable_attach_flag = Some(false);
        }

        i += 1;
    }

    parsed
}

pub fn split_command_line(input: &str) -> Vec<String> {
    let mut tokens = Vec::new();
    let mut current = String::new();
    let mut quote: Option<char> = None;

    for ch in input.chars() {
        match quote {
            Some(q) if ch == q => {
                quote = None;
            }
            Some(_) => current.push(ch),
            None if ch == '"' || ch == '\'' => {
                quote = Some(ch);
            }
            None if ch.is_whitespace() => {
                if !current.is_empty() {
                    tokens.push(std::mem::take(&mut current));
                }
            }
            None => current.push(ch),
        }
    }

    if !current.is_empty() {
        tokens.push(current);
    }

    tokens
}

pub fn collect_mod_jars(
    game_dir: Option<&Path>,
    fabric_mods_folder: Option<&str>,
    ichor_local_mod_path: Option<&str>,
    mc_version: Option<&str>,
    fabric_add_mods: &[String],
    process_start_utc: Option<DateTime<Utc>>,
) -> Vec<ModJarInfo> {
    let sep = if cfg!(windows) { ';' } else { ':' };
    let search_paths = build_mod_search_paths(
        game_dir,
        fabric_mods_folder,
        ichor_local_mod_path,
        mc_version,
        fabric_add_mods,
        sep,
    );

    let mut jar_paths: Vec<(PathBuf, &'static str)> = Vec::new();
    let mut seen: HashSet<String> = HashSet::new();

    for (target, max_depth, source) in search_paths {
        if jar_paths.len() >= MAX_MODS_PER_INSTANCE {
            break;
        }
        if privacy::assert_safe_read_path(&target).is_err() {
            continue;
        }
        if target.is_file() {
            if is_jar_file(&target) {
                push_unique_path(&target, source, &mut seen, &mut jar_paths);
            }
        } else if target.is_dir() {
            walk_mod_dir(&target, 0, max_depth, source, &mut seen, &mut jar_paths);
        }
    }

    jar_paths.sort_by(|a, b| a.0.cmp(&b.0));

    let mut mods = Vec::with_capacity(jar_paths.len());
    for (path, source) in jar_paths {
        if let Ok(mut info) = jars::inspect_jar(&path, process_start_utc) {
            info.source = source.to_string();
            mods.push(info);
        }
    }
    mods
}

pub fn is_isolated_launcher_profile(game_dir: &Path) -> bool {
    let norm = format!(
        "/{}/",
        game_dir
            .to_string_lossy()
            .replace('\\', "/")
            .trim_matches('/')
            .to_ascii_lowercase()
    );
    const ISOLATED_MARKERS: &[&str] = &[
        "/modrinthapp/profiles/",
        "/com.modrinth.theseus/profiles/",
        "/prismlauncher/instances/",
        "/multimc/instances/",
        "/polyfrost/oneclient/clusters/",
        "/oneclient/clusters/",
        "/curseforge/minecraft/instances/",
        "/atlauncher/instances/",
        "/.lunarclient/",
        "/.feather/",
    ];
    ISOLATED_MARKERS.iter().any(|m| norm.contains(m))
}

pub fn build_mod_search_paths(
    game_dir: Option<&Path>,
    fabric_mods_folder: Option<&str>,
    ichor_local_mod_path: Option<&str>,
    mc_version: Option<&str>,
    fabric_add_mods: &[String],
    path_sep: char,
) -> Vec<(PathBuf, usize, &'static str)> {
    let mut paths = Vec::new();
    let has_isolated_override = ichor_local_mod_path.is_some() || fabric_mods_folder.is_some();

    if let Some(local_mod_path) = ichor_local_mod_path {
        for entry in local_mod_path.split(path_sep) {
            let entry = entry.trim();
            if entry.is_empty() {
                continue;
            }
            let dir = resolve_relative(Path::new(entry), game_dir);
            if let Some(active_sub) = find_active_version_subdir(&dir, mc_version) {
                paths.push((dir, 0, "active_profile"));
                paths.push((active_sub, MAX_MODS_DEPTH, "active_profile"));
            } else {
                paths.push((dir, MAX_MODS_DEPTH, "active_profile"));
            }
        }
    }

    if let Some(folder) = fabric_mods_folder {
        paths.push((
            resolve_relative(Path::new(folder), game_dir),
            MAX_MODS_DEPTH,
            "active_profile",
        ));
    }

    if !has_isolated_override && let Some(gd) = game_dir {
        let source = if is_isolated_launcher_profile(gd) {
            "active_profile"
        } else {
            "game_dir_mods"
        };
        paths.push((gd.join("mods"), MAX_MODS_DEPTH, source));
    }

    for raw in fabric_add_mods {
        for entry in raw.split(path_sep) {
            let entry = entry.trim();
            if entry.is_empty() {
                continue;
            }
            if let Some(list_path_raw) = entry.strip_prefix('@') {
                let list_path = resolve_relative(Path::new(list_path_raw.trim()), game_dir);
                if privacy::assert_safe_read_path(&list_path).is_ok()
                    && let Ok(content) = fs::read_to_string(&list_path)
                {
                    for line in content.lines() {
                        let line = line.trim();
                        if line.is_empty() || line.starts_with('#') {
                            continue;
                        }
                        paths.push((
                            resolve_relative(Path::new(line), game_dir),
                            MAX_MODS_DEPTH,
                            "fabric_add_mods",
                        ));
                    }
                }
            } else {
                paths.push((
                    resolve_relative(Path::new(entry), game_dir),
                    MAX_MODS_DEPTH,
                    "fabric_add_mods",
                ));
            }
        }
    }

    paths
}

fn find_active_version_subdir(dir: &Path, mc_version: Option<&str>) -> Option<PathBuf> {
    let ver = mc_version?.trim();
    if ver.is_empty() {
        return None;
    }
    let ver_lower = ver.to_ascii_lowercase();
    let fabric_ver = format!("fabric-{ver_lower}");

    let entries = fs::read_dir(dir).ok()?;
    for entry in entries.flatten() {
        let path = entry.path();
        if !path.is_dir() {
            continue;
        }
        let Some(name) = path.file_name().and_then(|s| s.to_str()) else {
            continue;
        };
        let lower = name.to_ascii_lowercase();
        if lower == ver_lower || lower == fabric_ver {
            return Some(path);
        }
    }
    None
}

fn resolve_primary_mods_dir(
    game_dir: Option<&Path>,
    fabric_mods_folder: Option<&str>,
    ichor_local_mod_path: Option<&str>,
) -> Option<PathBuf> {
    if let Some(local_path) = ichor_local_mod_path {
        let sep = if cfg!(windows) { ';' } else { ':' };
        if let Some(first) = local_path.split(sep).map(str::trim).find(|s| !s.is_empty()) {
            return Some(resolve_relative(Path::new(first), game_dir));
        }
    }
    if let Some(folder) = fabric_mods_folder {
        return Some(resolve_relative(Path::new(folder), game_dir));
    }
    game_dir.map(|gd| gd.join("mods"))
}

fn resolve_relative(path: &Path, base: Option<&Path>) -> PathBuf {
    if path.is_absolute() {
        path.to_path_buf()
    } else if let Some(b) = base {
        b.join(path)
    } else {
        path.to_path_buf()
    }
}

fn dir_modified_info(
    dir: &Path,
    process_start_utc: Option<DateTime<Utc>>,
) -> (Option<DateTime<Utc>>, Option<bool>) {
    let Ok(meta) = fs::metadata(dir) else {
        return (None, None);
    };
    let mtime: Option<DateTime<Utc>> = meta.modified().ok().map(Into::into);
    let ctime: Option<DateTime<Utc>> = meta.created().ok().map(Into::into);
    let modified_after = process_start_utc
        .map(|start| mtime.is_some_and(|t| t > start) || ctime.is_some_and(|t| t > start));
    (mtime, modified_after)
}

fn walk_mod_dir(
    dir: &Path,
    depth: usize,
    max_depth: usize,
    source: &'static str,
    seen: &mut HashSet<String>,
    out: &mut Vec<(PathBuf, &'static str)>,
) {
    if depth > max_depth || out.len() >= MAX_MODS_PER_INSTANCE {
        return;
    }
    if privacy::assert_safe_read_path(dir).is_err() {
        return;
    }

    let Ok(entries) = fs::read_dir(dir) else {
        return;
    };

    for entry in entries.flatten() {
        if out.len() >= MAX_MODS_PER_INSTANCE {
            return;
        }
        let path = entry.path();
        if privacy::assert_safe_read_path(&path).is_err() {
            continue;
        }
        if path.is_dir() {
            let is_dependencies = path
                .file_name()
                .and_then(|s| s.to_str())
                .is_some_and(|n| n.eq_ignore_ascii_case("dependencies"));
            if !is_dependencies {
                walk_mod_dir(&path, depth + 1, max_depth, source, seen, out);
            }
        } else if path.is_file() && is_jar_file(&path) {
            push_unique_path(&path, source, seen, out);
        }
    }
}

fn is_jar_file(path: &Path) -> bool {
    path.extension()
        .and_then(|e| e.to_str())
        .is_some_and(|e| e.eq_ignore_ascii_case("jar"))
}

fn push_unique_path(
    path: &Path,
    source: &'static str,
    seen: &mut HashSet<String>,
    out: &mut Vec<(PathBuf, &'static str)>,
) {
    let canonical = fs::canonicalize(path).unwrap_or_else(|_| path.to_path_buf());
    let key = if cfg!(windows) {
        canonical.to_string_lossy().to_ascii_lowercase()
    } else {
        canonical.to_string_lossy().into_owned()
    };
    if seen.insert(key) {
        out.push((path.to_path_buf(), source));
    }
}

#[cfg(test)]
mod tests {
    use std::fs::File;
    use std::io::Write;

    use chrono::Duration;
    use zip::ZipWriter;
    use zip::write::SimpleFileOptions;

    use super::*;

    fn create_minimal_jar(path: &Path, mod_id: &str) {
        if let Some(parent) = path.parent() {
            fs::create_dir_all(parent).unwrap();
        }
        let f = File::create(path).unwrap();
        let mut zw = ZipWriter::new(f);
        zw.start_file("fabric.mod.json", SimpleFileOptions::default())
            .unwrap();
        zw.write_all(format!(r#"{{"id":"{mod_id}","version":"1.0"}}"#).as_bytes())
            .unwrap();
        zw.finish().unwrap();
    }

    #[test]
    fn parses_cmdline_flags_and_redacts_secrets() {
        let raw = concat!(
            r#"javaw.exe -Xmx4G -javaagent:C:\tools\agent.jar -agentpath:C:\native.dll "#,
            r#"-agentlib:jdwp=transport=dt_socket -Xbootclasspath/a:C:\boot.jar "#,
            r#"-XX:+DisableAttachMechanism "#,
            r#"-Dfabric.modsFolder=custom_mods "#,
            r#"-Dfabric.addMods="mods/1.21.4-sodium;C:\extra\one.jar;@modlist.txt" "#,
            r#"net.minecraft.client.main.Main --username PlayerOne "#,
            r#"--gameDir "C:\Users\Test\AppData\Roaming\.minecraft" "#,
            r#"--accessToken eyJhbGciOiJIUzI1NiJ9.eyJzdWIiOiIxMjM0NTY3OCJ9.c2lnbmF0dXJlMTIzNDU2"#
        );

        let redacted = privacy::redact_command_line(raw);
        assert!(!redacted.contains("eyJhbGci"));

        let parsed = parse_jvm_cmdline(&redacted);
        assert_eq!(
            parsed.game_dir.as_deref(),
            Some(r"C:\Users\Test\AppData\Roaming\.minecraft")
        );
        assert_eq!(parsed.username_arg.as_deref(), Some("PlayerOne"));
        assert_eq!(parsed.fabric_mods_folder.as_deref(), Some("custom_mods"));
        assert_eq!(
            parsed.fabric_add_mods,
            vec![r"mods/1.21.4-sodium;C:\extra\one.jar;@modlist.txt"]
        );
        assert_eq!(parsed.agent_flags.len(), 3);
        assert_eq!(
            parsed.bootclasspath_flags,
            vec![r"-Xbootclasspath/a:C:\boot.jar"]
        );
        assert_eq!(parsed.disable_attach_flag, Some(true));
    }

    #[test]
    fn collects_mods_from_addmods_multipath_atfile_and_nested_dirs() {
        let base = std::env::temp_dir().join(format!("mc_triage_jvm_test_{}", std::process::id()));
        let _ = fs::remove_dir_all(&base);
        fs::create_dir_all(&base).unwrap();

        let jar_default = base.join("mods").join("preinstalled").join("a.jar");
        let jar_rel_dir = base.join("extra_mods").join("b.jar");
        let jar_single = base.join("standalone.jar");
        let jar_from_list = base.join("listed").join("c.jar");

        create_minimal_jar(&jar_default, "mod_a");
        create_minimal_jar(&jar_rel_dir, "mod_b");
        create_minimal_jar(&jar_single, "mod_single");
        create_minimal_jar(&jar_from_list, "mod_c");

        let jar_lunar_active = base
            .join("lunar_profile")
            .join("mods")
            .join("fabric-26.1")
            .join("lunar_active.jar");
        let jar_lunar_old = base
            .join("lunar_profile")
            .join("mods")
            .join("fabric-26.2")
            .join("lunar_old.jar");
        let jar_lunar_dep = base
            .join("lunar_profile")
            .join("mods")
            .join("fabric-26.1")
            .join("dependencies")
            .join("dep_skip.jar");
        let jar_lunar_root = base
            .join("lunar_profile")
            .join("mods")
            .join("lunar_root.jar");

        create_minimal_jar(&jar_lunar_active, "mod_lunar_active");
        create_minimal_jar(&jar_lunar_old, "mod_lunar_old");
        create_minimal_jar(&jar_lunar_dep, "mod_dep_skip");
        create_minimal_jar(&jar_lunar_root, "mod_lunar_root");

        let list_file = base.join("modlist.txt");
        fs::write(
            &list_file,
            "# comment\nlisted/c.jar\nmods/preinstalled/a.jar\n",
        )
        .unwrap();

        let sep = if cfg!(windows) { ';' } else { ':' };
        let add_mods_arg = format!("extra_mods{sep}{}{sep}@modlist.txt", jar_single.display());
        let lunar_mods_dir = base.join("lunar_profile").join("mods");

        let process_start = Utc::now() - Duration::minutes(10);
        let mods = collect_mod_jars(
            Some(&base),
            None,
            Some(&lunar_mods_dir.to_string_lossy()),
            Some("26.1"),
            &[add_mods_arg],
            Some(process_start),
        );
        let _ = fs::remove_dir_all(&base);

        let mut ids: Vec<&str> = mods.iter().filter_map(|m| m.mod_id.as_deref()).collect();
        ids.sort();
        assert_eq!(
            ids,
            vec![
                "mod_a",
                "mod_b",
                "mod_c",
                "mod_lunar_active",
                "mod_lunar_root",
                "mod_single"
            ]
        );
        assert!(mods.iter().all(|m| m.modified_after_start == Some(true)));
        let active_ids: Vec<&str> = mods
            .iter()
            .filter(|m| m.source == "active_profile")
            .filter_map(|m| m.mod_id.as_deref())
            .collect();
        assert!(active_ids.contains(&"mod_lunar_active"));
        assert!(active_ids.contains(&"mod_lunar_root"));
    }

    #[test]
    fn isolates_profile_mods_and_prevents_global_dot_minecraft_leakage() {
        let base = std::env::temp_dir().join(format!("mc_triage_iso_test_{}", std::process::id()));
        let _ = fs::remove_dir_all(&base);

        let global_mc = base.join(".minecraft");
        let lunar_mods = base.join(".lunarclient").join("profiles").join("mods");
        let modrinth_prof = base.join("ModrinthApp").join("profiles").join("PvP");

        create_minimal_jar(
            &global_mc.join("mods").join("global_only.jar"),
            "global_only",
        );
        create_minimal_jar(&lunar_mods.join("lunar_mod.jar"), "lunar_mod");
        create_minimal_jar(&modrinth_prof.join("mods").join("mr_mod.jar"), "mr_mod");

        let lunar_res = collect_mod_jars(
            Some(&global_mc),
            None,
            Some(&lunar_mods.to_string_lossy()),
            None,
            &[],
            None,
        );
        assert_eq!(lunar_res.len(), 1);
        assert_eq!(lunar_res[0].mod_id.as_deref(), Some("lunar_mod"));
        assert_eq!(lunar_res[0].source, "active_profile");

        let mr_dup = modrinth_prof.join("mods").join("mr_mod.jar");
        let mr_res = collect_mod_jars(
            Some(&modrinth_prof),
            None,
            None,
            None,
            &[mr_dup.to_string_lossy().into_owned()],
            None,
        );
        assert_eq!(mr_res.len(), 1);
        assert_eq!(mr_res[0].mod_id.as_deref(), Some("mr_mod"));
        assert_eq!(mr_res[0].source, "active_profile");

        let vanilla_res = collect_mod_jars(Some(&global_mc), None, None, None, &[], None);
        assert_eq!(vanilla_res.len(), 1);
        assert_eq!(vanilla_res[0].mod_id.as_deref(), Some("global_only"));
        assert_eq!(vanilla_res[0].source, "game_dir_mods");

        let _ = fs::remove_dir_all(&base);
    }
}
