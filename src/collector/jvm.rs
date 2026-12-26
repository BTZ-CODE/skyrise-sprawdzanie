use std::collections::{BTreeMap, HashSet};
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
    /// Stable, OS-specific process creation identifier; never serialized.
    pub start_identity: Option<u64>,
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

struct ModCandidate {
    path: PathBuf,
    source: &'static str,
    is_active: bool,
    profile_subdir: Option<String>,
}

pub fn inspect_jvm_instance_without_jcmd(
    proc: RawJavaProcess,
    open_jars: Vec<String>,
    attach_dll_loaded: bool,
) -> JvmInstance {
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
        &open_jars,
        proc.start_time_utc,
    );

    let resource_packs = game_dir_path
        .as_deref()
        .map(|gd| resourcepacks::collect_resource_packs(gd, proc.start_time_utc));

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
        attach_dll_loaded,
        open_jars,
        mods_dir_mtime_utc,
        mods_dir_modified_after_start,
        mods,
        resource_packs,
        jcmd: None,
    }
}

pub async fn run_jcmd_for_instance(instance: &mut JvmInstance, enable_jcmd: bool) {
    let report = if !enable_jcmd {
        JcmdReport {
            status: JcmdStatus::Disabled,
            error_detail: None,
            vm_cmdline_redacted: None,
            vm_flags_redacted: None,
            vm_flags_status: None,
            thread_print: None,
            filtered_packages: Vec::new(),
        }
    } else if instance.disable_attach_flag == Some(true) {
        JcmdReport {
            status: JcmdStatus::AttachDisabledByFlag,
            error_detail: None,
            vm_cmdline_redacted: None,
            vm_flags_redacted: None,
            vm_flags_status: None,
            thread_print: None,
            filtered_packages: Vec::new(),
        }
    } else {
        let exe_path = instance.exe_path.as_deref().map(Path::new);
        jcmd::inspect_jvm_with_jcmd(instance.pid, exe_path).await
    };
    instance.jcmd = Some(report);
}

pub fn parse_jvm_cmdline(cmdline_redacted: &str) -> ParsedJvmArgs {
    let tokens = split_command_line(cmdline_redacted);
    let mut parsed = ParsedJvmArgs::default();

    let mut i = 0;
    while i < tokens.len() {
        let tok = &tokens[i];

        if tok == "--gameDir" {
            if let Some(val) = tokens.get(i + 1) {
                let cleaned = clean_arg_path(val);
                if !cleaned.is_empty() {
                    parsed.game_dir = Some(cleaned);
                }
                i += 2;
                continue;
            }
        } else if let Some(val) = tok.strip_prefix("--gameDir=") {
            let cleaned = clean_arg_path(val);
            if !cleaned.is_empty() {
                parsed.game_dir = Some(cleaned);
            }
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
            let cleaned = clean_arg_path(val);
            if !cleaned.is_empty() {
                parsed.fabric_mods_folder = Some(cleaned);
            }
        } else if let Some(val) = tok.strip_prefix("-Dichor.fabric.localModPath=") {
            let cleaned = clean_arg_path(val);
            if !cleaned.is_empty() {
                parsed.ichor_local_mod_path = Some(cleaned);
            }
        } else if let Some(val) = tok.strip_prefix("-Dfabric.addMods=") {
            let cleaned = clean_arg_path(val);
            if !cleaned.is_empty() {
                parsed.fabric_add_mods.push(cleaned);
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

fn clean_arg_path(raw: &str) -> String {
    let mut s = raw.trim();
    loop {
        if let Some(inner) = s.strip_prefix('"').and_then(|v| v.strip_suffix('"')) {
            s = inner.trim();
        } else if let Some(inner) = s.strip_prefix('\'').and_then(|v| v.strip_suffix('\'')) {
            s = inner.trim();
        } else {
            break;
        }
    }
    s.trim_matches('"').to_string()
}

pub fn split_command_line(input: &str) -> Vec<String> {
    let mut tokens = Vec::new();
    let mut current = String::new();
    let mut quote: Option<char> = None;
    let mut chars = input.chars().peekable();

    while let Some(ch) = chars.next() {
        match quote {
            Some('"') => {
                if ch == '\\' && chars.peek() == Some(&'"') {
                    chars.next();
                    current.push('"');
                } else if ch == '"' {
                    quote = None;
                } else {
                    current.push(ch);
                }
            }
            Some('\'') => {
                if ch == '\'' {
                    quote = None;
                } else {
                    current.push(ch);
                }
            }
            Some(_) => current.push(ch),
            None if ch == '"' => {
                quote = Some('"');
            }
            None if ch == '\'' && (current.is_empty() || current.ends_with('=')) => {
                quote = Some('\'');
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
    open_jars: &[String],
    process_start_utc: Option<DateTime<Utc>>,
) -> Vec<ModJarInfo> {
    let sep = if cfg!(windows) { ';' } else { ':' };
    let open_jar_keys: HashSet<String> = open_jars
        .iter()
        .map(|p| canonical_path_key(Path::new(p)))
        .collect();

    let mods_root = resolve_primary_mods_dir(game_dir, fabric_mods_folder, ichor_local_mod_path)
        .map(|p| canonical_path_buf(&p));

    let (active_targets, inactive_roots) = build_mod_search_plan(
        game_dir,
        fabric_mods_folder,
        ichor_local_mod_path,
        mc_version,
        fabric_add_mods,
        sep,
    );

    let mut candidates: BTreeMap<String, ModCandidate> = BTreeMap::new();

    for (target, max_depth, source) in active_targets {
        if candidates.len() >= MAX_MODS_PER_INSTANCE {
            break;
        }
        if privacy::assert_safe_read_path(&target).is_err() {
            continue;
        }
        if target.is_file() {
            if is_jar_file(&target) {
                insert_candidate(&target, source, true, mods_root.as_deref(), &mut candidates);
            }
        } else if target.is_dir() {
            walk_mod_dir(
                &target,
                0,
                max_depth,
                source,
                true,
                mods_root.as_deref(),
                &open_jar_keys,
                &mut candidates,
            );
        }
    }

    if let Some(ref root) = mods_root {
        let root_key = normalize_key_from_path(root);
        for raw_open in open_jars {
            if candidates.len() >= MAX_MODS_PER_INSTANCE {
                break;
            }
            let open_path = Path::new(raw_open);
            if !is_jar_file(open_path) || !open_path.is_file() {
                continue;
            }
            if privacy::assert_safe_read_path(open_path).is_err() {
                continue;
            }
            let canon = canonical_path_buf(open_path);
            let canon_key = normalize_key_from_path(&canon);
            if is_within_dir_key(&canon_key, &root_key) {
                insert_candidate(
                    &canon,
                    "open_handle",
                    true,
                    Some(root.as_path()),
                    &mut candidates,
                );
            }
        }
    }

    for (root_dir, source) in inactive_roots {
        if candidates.len() >= MAX_MODS_PER_INSTANCE {
            break;
        }
        if !root_dir.is_dir() || privacy::assert_safe_read_path(&root_dir).is_err() {
            continue;
        }
        walk_mod_dir(
            &root_dir,
            0,
            MAX_MODS_DEPTH,
            source,
            false,
            mods_root.as_deref(),
            &open_jar_keys,
            &mut candidates,
        );
    }

    let inspected_by_key: BTreeMap<String, ModJarInfo> = candidates
        .into_iter()
        .filter_map(|(key, cand)| {
            let mut info =
                jars::inspect_jar_with_mode(&cand.path, process_start_utc, cand.is_active).ok()?;
            info.path = clean_display_path(&cand.path);
            info.source = cand.source.to_string();
            info.is_active = cand.is_active;
            info.profile_subdir = cand.profile_subdir;
            Some((key, info))
        })
        .collect();

    let mut mods: Vec<ModJarInfo> = inspected_by_key.into_values().collect();
    mods.sort_by(|a, b| {
        b.is_active
            .cmp(&a.is_active)
            .then_with(|| a.path.cmp(&b.path))
    });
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

#[allow(clippy::type_complexity)]
fn build_mod_search_plan(
    game_dir: Option<&Path>,
    fabric_mods_folder: Option<&str>,
    ichor_local_mod_path: Option<&str>,
    mc_version: Option<&str>,
    fabric_add_mods: &[String],
    path_sep: char,
) -> (
    Vec<(PathBuf, usize, &'static str)>,
    Vec<(PathBuf, &'static str)>,
) {
    let mut active = Vec::new();
    let mut inactive_roots = Vec::new();
    let has_isolated_override = ichor_local_mod_path.is_some() || fabric_mods_folder.is_some();

    if let Some(local_mod_path) = ichor_local_mod_path {
        for entry in local_mod_path.split(path_sep) {
            let entry = entry.trim();
            if entry.is_empty() {
                continue;
            }
            let dir = resolve_relative(Path::new(entry), game_dir);
            if let Some(active_sub) = find_active_version_subdir(&dir, mc_version) {
                active.push((dir, 0, "active_profile"));
                active.push((active_sub, MAX_MODS_DEPTH, "active_profile"));
            } else {
                active.push((dir, MAX_MODS_DEPTH, "active_profile"));
            }
        }
    }

    if let Some(folder) = fabric_mods_folder {
        let dir = resolve_relative(Path::new(folder), game_dir);
        active.push((dir.clone(), 0, "active_profile"));
        inactive_roots.push((dir, "active_profile"));
    }

    if !has_isolated_override && let Some(gd) = game_dir {
        let source = if is_isolated_launcher_profile(gd) {
            "active_profile"
        } else {
            "game_dir_mods"
        };
        let mods_dir = gd.join("mods");
        active.push((mods_dir.clone(), 0, source));
        inactive_roots.push((mods_dir, source));
    }

    for raw in fabric_add_mods {
        for entry in raw.split(path_sep) {
            let entry = clean_arg_path(entry);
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
                        active.push((
                            resolve_relative(Path::new(line), game_dir),
                            0,
                            "fabric_add_mods",
                        ));
                    }
                }
            } else {
                active.push((
                    resolve_relative(Path::new(&entry), game_dir),
                    0,
                    "fabric_add_mods",
                ));
            }
        }
    }

    (active, inactive_roots)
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

#[allow(clippy::too_many_arguments)]
fn walk_mod_dir(
    dir: &Path,
    depth: usize,
    max_depth: usize,
    source: &'static str,
    default_active: bool,
    mods_root: Option<&Path>,
    open_jar_keys: &HashSet<String>,
    out: &mut BTreeMap<String, ModCandidate>,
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

    let mut sorted_entries: Vec<PathBuf> = entries.flatten().map(|e| e.path()).collect();
    sorted_entries.sort();

    for path in sorted_entries {
        if out.len() >= MAX_MODS_PER_INSTANCE {
            return;
        }
        if privacy::assert_safe_read_path(&path).is_err() {
            continue;
        }
        if path.is_dir() {
            let is_dependencies = path
                .file_name()
                .and_then(|s| s.to_str())
                .is_some_and(|n| n.eq_ignore_ascii_case("dependencies"));
            if !is_dependencies {
                walk_mod_dir(
                    &path,
                    depth + 1,
                    max_depth,
                    source,
                    default_active,
                    mods_root,
                    open_jar_keys,
                    out,
                );
            }
        } else if path.is_file() && is_jar_file(&path) {
            let key = canonical_path_key(&path);
            let is_active = default_active || open_jar_keys.contains(&key);
            insert_candidate(&path, source, is_active, mods_root, out);
        }
    }
}

fn insert_candidate(
    path: &Path,
    source: &'static str,
    is_active: bool,
    mods_root: Option<&Path>,
    out: &mut BTreeMap<String, ModCandidate>,
) {
    let canonical = canonical_path_buf(path);
    let key = normalize_key_from_path(&canonical);
    let profile_subdir = compute_profile_subdir(&canonical, mods_root);

    if let Some(existing) = out.get_mut(&key) {
        if is_active && !existing.is_active {
            existing.is_active = true;
        }
        if existing.profile_subdir.is_none() {
            existing.profile_subdir = profile_subdir;
        }
        return;
    }

    out.insert(
        key,
        ModCandidate {
            path: canonical,
            source,
            is_active,
            profile_subdir,
        },
    );
}

fn compute_profile_subdir(canonical_jar: &Path, mods_root: Option<&Path>) -> Option<String> {
    let root = mods_root?;
    let rel = canonical_jar.strip_prefix(root).ok()?;
    let mut comps = rel.components();
    let first = comps.next()?;
    comps.next()?;
    first.as_os_str().to_str().map(ToOwned::to_owned)
}

fn is_within_dir_key(path_key: &str, dir_key: &str) -> bool {
    let dir_trimmed = dir_key.trim_end_matches(['\\', '/']);
    if !path_key.starts_with(dir_trimmed) {
        return false;
    }
    let rest = &path_key[dir_trimmed.len()..];
    rest.starts_with('\\') || rest.starts_with('/')
}

fn is_jar_file(path: &Path) -> bool {
    path.extension()
        .and_then(|e| e.to_str())
        .is_some_and(|e| e.eq_ignore_ascii_case("jar"))
}

fn canonical_path_buf(path: &Path) -> PathBuf {
    fs::canonicalize(path).unwrap_or_else(|_| path.to_path_buf())
}

fn clean_display_path(path: &Path) -> String {
    let raw = path.to_string_lossy();
    if let Some(unc) = raw.strip_prefix(r"\\?\UNC\") {
        format!(r"\\{unc}")
    } else {
        raw.strip_prefix(r"\\?\").unwrap_or(&raw).to_string()
    }
}

fn normalize_key_from_path(path: &Path) -> String {
    let clean = clean_display_path(path);
    if cfg!(windows) {
        clean.to_ascii_lowercase()
    } else {
        clean
    }
}

pub fn canonical_path_key(path: &Path) -> String {
    normalize_key_from_path(&canonical_path_buf(path))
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
            r#"--gameDir "C:\Users\O'Brien\AppData\Roaming\ModrinthApp\profiles\Fabric 1.21.4 (2)" "#,
            r#"--accessToken eyJhbGciOiJIUzI1NiJ9.eyJzdWIiOiIxMjM0NTY3OCJ9.c2lnbmF0dXJlMTIzNDU2"#
        );

        let redacted = privacy::redact_command_line(raw);
        assert!(!redacted.contains("eyJhbGci"));

        let parsed = parse_jvm_cmdline(&redacted);
        assert_eq!(
            parsed.game_dir.as_deref(),
            Some(r"C:\Users\O'Brien\AppData\Roaming\ModrinthApp\profiles\Fabric 1.21.4 (2)")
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
    fn strips_quotes_from_gamedir_with_equals_spaces_and_parens() {
        let raw = r#"javaw.exe --gameDir="C:\Users\Test\AppData\Roaming\ModrinthApp\profiles\Fabric 1.21.4 (2)" --username Nick"#;
        let parsed = parse_jvm_cmdline(raw);
        assert_eq!(
            parsed.game_dir.as_deref(),
            Some(r"C:\Users\Test\AppData\Roaming\ModrinthApp\profiles\Fabric 1.21.4 (2)")
        );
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
            &[],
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
        assert!(mods.iter().all(|m| m.is_active));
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
            &[],
            None,
        );
        assert_eq!(lunar_res.len(), 1);
        assert_eq!(lunar_res[0].mod_id.as_deref(), Some("lunar_mod"));
        assert_eq!(lunar_res[0].source, "active_profile");
        assert!(lunar_res[0].is_active);

        let mr_dup = modrinth_prof.join("mods").join("mr_mod.jar");
        let mr_res = collect_mod_jars(
            Some(&modrinth_prof),
            None,
            None,
            None,
            &[mr_dup.to_string_lossy().into_owned()],
            &[],
            None,
        );
        assert_eq!(mr_res.len(), 1);
        assert_eq!(mr_res[0].mod_id.as_deref(), Some("mr_mod"));
        assert_eq!(mr_res[0].source, "active_profile");
        assert!(mr_res[0].is_active);

        let vanilla_res = collect_mod_jars(Some(&global_mc), None, None, None, &[], &[], None);
        assert_eq!(vanilla_res.len(), 1);
        assert_eq!(vanilla_res[0].mod_id.as_deref(), Some("global_only"));
        assert_eq!(vanilla_res[0].source, "game_dir_mods");
        assert!(vanilla_res[0].is_active);

        let _ = fs::remove_dir_all(&base);
    }

    #[test]
    fn marks_only_active_mods_and_keeps_duplicate_filenames_distinct() {
        let base =
            std::env::temp_dir().join(format!("mc_triage_dup_active_{}", std::process::id()));
        let _ = fs::remove_dir_all(&base);

        let root_jar = base.join("mods").join("root.jar");
        let active_add_jar = base.join("mods").join("1.21.4-sodium").join("sodium.jar");
        let open_handle_jar = base.join("mods").join("1.21.4-extra").join("helper.jar");
        let inactive_dup_jar = base.join("mods").join("1.20.1-vulkan").join("sodium.jar");

        create_minimal_jar(&root_jar, "root_mod");
        create_minimal_jar(&active_add_jar, "sodium_new_1214");
        create_minimal_jar(&open_handle_jar, "opened_mod");
        create_minimal_jar(&inactive_dup_jar, "sodium_old_1201_longer_payload");

        let mods = collect_mod_jars(
            Some(&base),
            None,
            None,
            Some("1.21.4"),
            &["mods/1.21.4-sodium".to_string()],
            &[open_handle_jar.to_string_lossy().into_owned()],
            None,
        );
        let _ = fs::remove_dir_all(&base);

        assert_eq!(mods.len(), 4);

        let root = mods
            .iter()
            .find(|m| m.mod_id.as_deref() == Some("root_mod"))
            .unwrap();
        assert!(root.is_active);
        assert!(root.profile_subdir.is_none());
        assert!(root.jar_info.is_some());

        let new_sodium = mods
            .iter()
            .find(|m| m.mod_id.as_deref() == Some("sodium_new_1214"))
            .unwrap();
        assert!(new_sodium.is_active);
        assert_eq!(new_sodium.profile_subdir.as_deref(), Some("1.21.4-sodium"));
        assert!(new_sodium.jar_info.is_some());

        let opened = mods
            .iter()
            .find(|m| m.mod_id.as_deref() == Some("opened_mod"))
            .unwrap();
        assert!(opened.is_active);
        assert_eq!(opened.profile_subdir.as_deref(), Some("1.21.4-extra"));
        assert!(opened.jar_info.is_some());

        let old_sodium = mods
            .iter()
            .find(|m| m.mod_id.as_deref() == Some("sodium_old_1201_longer_payload"))
            .unwrap();
        assert!(!old_sodium.is_active);
        assert_eq!(old_sodium.profile_subdir.as_deref(), Some("1.20.1-vulkan"));
        assert!(old_sodium.jar_info.is_none());

        assert_eq!(new_sodium.file_name, "sodium.jar");
        assert_eq!(old_sodium.file_name, "sodium.jar");
        assert_ne!(new_sodium.path, old_sodium.path);
        assert_ne!(new_sodium.sha256, old_sodium.sha256);
        assert_ne!(new_sodium.size_bytes, old_sodium.size_bytes);
    }
}
