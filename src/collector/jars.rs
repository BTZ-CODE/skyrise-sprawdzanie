use std::collections::{BTreeSet, HashMap};
use std::fs::File;
use std::io::{Read, Seek, SeekFrom};
use std::path::Path;

use chrono::{DateTime, Utc};
use sha2::{Digest, Sha256, Sha512};
use zip::ZipArchive;

use crate::privacy;
use crate::schema::{EmbeddedNative, JarInfo, ModJarInfo};

const HASH_BUF_SIZE: usize = 64 * 1024;
const MAX_METADATA_BYTES: u64 = 512 * 1024;
const MAX_NATIVE_HASH_BYTES: u64 = 128 * 1024 * 1024;
const MAX_EMBEDDED_NATIVES_HASHED: usize = 64;
const MAX_FULL_JAR_SCAN_BYTES: u64 = 70 * 1024 * 1024;
const MAX_MOD_META_RAW_BYTES: usize = 8 * 1024;
const MAX_MANIFEST_RAW_BYTES: usize = 4 * 1024;
const MAX_TOP_PACKAGES: usize = 30;
const MAX_CLASS_NAMES: usize = 200;
const MAX_NESTED_JARS: usize = 100;
const MAX_MIXIN_CONFIGS: usize = 20;
const MAX_MIXIN_TARGETS: usize = 200;

const LIBRARY_CLASS_PREFIXES: &[&str] = &[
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
    "org.objectweb.asm.",
    "org.spongepowered.",
    "org.jetbrains.",
    "com.fasterxml.",
    "androidx.",
    "kotlin.",
    "kotlinx.",
    "it.unimi.dsi.",
    "com.ibm.icu.",
];

pub fn inspect_jar(
    path: &Path,
    process_start_utc: Option<DateTime<Utc>>,
) -> Result<ModJarInfo, String> {
    inspect_jar_with_mode(path, process_start_utc, true)
}

pub fn inspect_jar_with_mode(
    path: &Path,
    process_start_utc: Option<DateTime<Utc>>,
    include_jar_info: bool,
) -> Result<ModJarInfo, String> {
    privacy::assert_safe_read_path(path).map_err(|e| e.to_string())?;

    let file = File::open(path).map_err(|e| format!("Nie można otworzyć pliku: {e}"))?;
    let file_name = path
        .file_name()
        .and_then(|s| s.to_str())
        .unwrap_or_default()
        .to_string();

    inspect_jar_from_file_with_mode(
        file,
        path.to_string_lossy().into_owned(),
        file_name,
        process_start_utc,
        include_jar_info,
    )
}

pub fn inspect_jar_from_file(
    file: File,
    path_display: String,
    file_name: String,
    process_start_utc: Option<DateTime<Utc>>,
) -> Result<ModJarInfo, String> {
    inspect_jar_from_file_with_mode(file, path_display, file_name, process_start_utc, true)
}

pub fn inspect_jar_from_file_with_mode(
    mut file: File,
    path_display: String,
    file_name: String,
    process_start_utc: Option<DateTime<Utc>>,
    include_jar_info: bool,
) -> Result<ModJarInfo, String> {
    let meta = file
        .metadata()
        .map_err(|e| format!("Brak dostępu do metadanych pliku: {e}"))?;
    let size_bytes = meta.len();
    let mtime_utc: Option<DateTime<Utc>> = meta.modified().ok().map(Into::into);
    let ctime_utc: Option<DateTime<Utc>> = meta.created().ok().map(Into::into);

    let modified_after_start = process_start_utc
        .map(|start| mtime_utc.is_some_and(|t| t > start) || ctime_utc.is_some_and(|t| t > start));

    let (sha256, sha512) =
        hash_file_single_pass(&mut file).map_err(|e| format!("Błąd hashowania pliku: {e}"))?;

    let mut info = ModJarInfo {
        file_name,
        path: path_display,
        source: String::new(),
        is_active: false,
        profile_subdir: None,
        size_bytes,
        mtime_utc,
        ctime_utc,
        modified_after_start,
        sha256,
        sha512,
        mod_loader: None,
        mod_id: None,
        mod_name: None,
        mod_version: None,
        class_entry_count: 0,
        manifest_agent_classes: Vec::new(),
        embedded_native_libs: Vec::new(),
        embedded_native_hashes: Vec::new(),
        jar_info: None,
        parse_error: None,
    };

    if let Err(e) = file.seek(SeekFrom::Start(0)) {
        info.parse_error = Some(format!("Błąd seek: {e}"));
        return Ok(info);
    }

    let mut archive = match ZipArchive::new(file) {
        Ok(a) => a,
        Err(e) => {
            info.parse_error = Some(format!("Uszkodzone archiwum ZIP: {e}"));
            return Ok(info);
        }
    };

    let full_scan = size_bytes <= MAX_FULL_JAR_SCAN_BYTES;
    let mut jar_info = include_jar_info.then(JarInfo::default);
    let mut errors = Vec::new();
    let mut mixin_candidates = BTreeSet::new();

    if full_scan {
        let mut has_fabric = false;
        let mut has_neoforge = false;
        let mut has_forge = false;
        let mut has_quilt = false;
        let mut has_manifest = false;
        let mut pkg_counts: HashMap<String, u32> = HashMap::new();
        let mut obf_count = 0u32;
        let mut non_lib_classes = BTreeSet::new();
        let mut nested_jars = BTreeSet::new();

        for name in archive.file_names().flatten() {
            let name: &str = &name;
            let lower = name.to_ascii_lowercase();
            if lower.ends_with(".class") {
                info.class_entry_count = info.class_entry_count.saturating_add(1);
                if let Some(ref mut ji) = jar_info
                    && let Some(class_name) = normalize_zip_class_entry(name)
                {
                    ji.class_count = ji.class_count.saturating_add(1);
                    if is_obfuscated_class(&class_name) {
                        obf_count = obf_count.saturating_add(1);
                    }
                    let pkg = extract_package_prefix(&class_name);
                    *pkg_counts.entry(pkg).or_insert(0) += 1;
                    if non_lib_classes.len() < MAX_CLASS_NAMES && !is_library_class(&class_name) {
                        non_lib_classes.insert(class_name);
                    }
                }
            } else if lower.ends_with(".dll") || lower.ends_with(".so") || lower.ends_with(".dylib")
            {
                info.embedded_native_libs.push(name.to_string());
            } else if lower.ends_with(".jar") && nested_jars.len() < MAX_NESTED_JARS {
                nested_jars.insert(name.to_string());
            } else if lower.ends_with(".mixins.json")
                || (lower.starts_with("mixins.") && lower.ends_with(".json"))
            {
                mixin_candidates.insert(name.to_string());
            }

            match name {
                "fabric.mod.json" => has_fabric = true,
                "META-INF/neoforge.mods.toml" => has_neoforge = true,
                "META-INF/mods.toml" => has_forge = true,
                "quilt.mod.json" => has_quilt = true,
                "META-INF/MANIFEST.MF" => has_manifest = true,
                _ => {}
            }
        }
        info.embedded_native_libs.sort();

        for entry_path in info
            .embedded_native_libs
            .iter()
            .take(MAX_EMBEDDED_NATIVES_HASHED)
        {
            if let Some(sha256) = hash_zip_entry_sha256(&mut archive, entry_path) {
                let file_name = entry_path
                    .rsplit(['/', '\\'])
                    .next()
                    .unwrap_or(entry_path)
                    .to_string();
                info.embedded_native_hashes.push(EmbeddedNative {
                    entry_path: entry_path.clone(),
                    file_name,
                    sha256,
                });
            }
        }

        if let Some(ref mut ji) = jar_info {
            if ji.class_count > 0 {
                ji.obfuscated_ratio = obf_count as f32 / ji.class_count as f32;
            }
            let mut ranked_pkgs: Vec<(String, u32)> = pkg_counts.into_iter().collect();
            ranked_pkgs.sort_by(|a, b| b.1.cmp(&a.1).then_with(|| a.0.cmp(&b.0)));
            ji.top_packages = ranked_pkgs
                .into_iter()
                .take(MAX_TOP_PACKAGES)
                .map(|(pkg, _)| pkg)
                .collect();
            ji.class_names = non_lib_classes.into_iter().collect();
            ji.nested_jars = nested_jars.into_iter().collect();
        }

        extract_mod_meta(
            &mut archive,
            has_fabric,
            has_neoforge,
            has_forge,
            has_quilt,
            &mut info,
            jar_info.as_mut(),
            &mut mixin_candidates,
            &mut errors,
        );

        if has_manifest && let Ok(content) = read_zip_text(&mut archive, "META-INF/MANIFEST.MF") {
            info.manifest_agent_classes = parse_manifest_agents(&content);
            for cfg in parse_manifest_mixin_configs(&content) {
                mixin_candidates.insert(cfg);
            }
            if let Some(ref mut ji) = jar_info {
                ji.manifest_raw = Some(truncate_utf8(&content, MAX_MANIFEST_RAW_BYTES));
            }
        }

        if let Some(ref mut ji) = jar_info {
            populate_mixin_details(&mut archive, &mixin_candidates, ji);
        }
    } else {
        let has_fabric = archive.index_for_name("fabric.mod.json").is_some();
        let has_neoforge = archive
            .index_for_name("META-INF/neoforge.mods.toml")
            .is_some();
        let has_forge = archive.index_for_name("META-INF/mods.toml").is_some();
        let has_quilt = archive.index_for_name("quilt.mod.json").is_some();
        let has_manifest = archive.index_for_name("META-INF/MANIFEST.MF").is_some();

        extract_mod_meta(
            &mut archive,
            has_fabric,
            has_neoforge,
            has_forge,
            has_quilt,
            &mut info,
            jar_info.as_mut(),
            &mut mixin_candidates,
            &mut errors,
        );

        if has_manifest && let Ok(content) = read_zip_text(&mut archive, "META-INF/MANIFEST.MF") {
            info.manifest_agent_classes = parse_manifest_agents(&content);
            if let Some(ref mut ji) = jar_info {
                ji.manifest_raw = Some(truncate_utf8(&content, MAX_MANIFEST_RAW_BYTES));
            }
        }
    }

    info.jar_info = jar_info;
    if !errors.is_empty() {
        info.parse_error = Some(errors.join("; "));
    }

    Ok(info)
}

pub fn inspect_jar_info_from_file(file: &mut File, size_bytes: u64) -> Option<JarInfo> {
    file.seek(SeekFrom::Start(0)).ok()?;
    let mut archive = ZipArchive::new(file).ok()?;
    let full_scan = size_bytes <= MAX_FULL_JAR_SCAN_BYTES;
    let mut ji = JarInfo::default();
    let mut mixin_candidates = BTreeSet::new();

    if full_scan {
        let mut pkg_counts: HashMap<String, u32> = HashMap::new();
        let mut obf_count = 0u32;
        let mut non_lib_classes = BTreeSet::new();
        let mut nested_jars = BTreeSet::new();
        let mut has_fabric = false;
        let mut has_neoforge = false;
        let mut has_forge = false;
        let mut has_quilt = false;
        let mut has_manifest = false;

        for name in archive.file_names().flatten() {
            let name: &str = &name;
            let lower = name.to_ascii_lowercase();
            if lower.ends_with(".class") {
                if let Some(class_name) = normalize_zip_class_entry(name) {
                    ji.class_count = ji.class_count.saturating_add(1);
                    if is_obfuscated_class(&class_name) {
                        obf_count = obf_count.saturating_add(1);
                    }
                    let pkg = extract_package_prefix(&class_name);
                    *pkg_counts.entry(pkg).or_insert(0) += 1;
                    if non_lib_classes.len() < MAX_CLASS_NAMES && !is_library_class(&class_name) {
                        non_lib_classes.insert(class_name);
                    }
                }
            } else if lower.ends_with(".jar") && nested_jars.len() < MAX_NESTED_JARS {
                nested_jars.insert(name.to_string());
            } else if lower.ends_with(".mixins.json")
                || (lower.starts_with("mixins.") && lower.ends_with(".json"))
            {
                mixin_candidates.insert(name.to_string());
            }

            match name {
                "fabric.mod.json" => has_fabric = true,
                "META-INF/neoforge.mods.toml" => has_neoforge = true,
                "META-INF/mods.toml" => has_forge = true,
                "quilt.mod.json" => has_quilt = true,
                "META-INF/MANIFEST.MF" => has_manifest = true,
                _ => {}
            }
        }

        if ji.class_count > 0 {
            ji.obfuscated_ratio = obf_count as f32 / ji.class_count as f32;
        }
        let mut ranked_pkgs: Vec<(String, u32)> = pkg_counts.into_iter().collect();
        ranked_pkgs.sort_by(|a, b| b.1.cmp(&a.1).then_with(|| a.0.cmp(&b.0)));
        ji.top_packages = ranked_pkgs
            .into_iter()
            .take(MAX_TOP_PACKAGES)
            .map(|(pkg, _)| pkg)
            .collect();
        ji.class_names = non_lib_classes.into_iter().collect();
        ji.nested_jars = nested_jars.into_iter().collect();

        if has_fabric && let Ok(text) = read_zip_text(&mut archive, "fabric.mod.json") {
            ji.mod_meta_raw = Some(truncate_utf8(&text, MAX_MOD_META_RAW_BYTES));
            let clean = sanitize_lenient_json(&text);
            if let Ok(val) = serde_json::from_str::<serde_json::Value>(&clean) {
                for cfg in extract_fabric_mixin_configs(&val) {
                    mixin_candidates.insert(cfg);
                }
            }
        } else if has_neoforge
            && let Ok(text) = read_zip_text(&mut archive, "META-INF/neoforge.mods.toml")
        {
            ji.mod_meta_raw = Some(truncate_utf8(&text, MAX_MOD_META_RAW_BYTES));
        } else if has_forge && let Ok(text) = read_zip_text(&mut archive, "META-INF/mods.toml") {
            ji.mod_meta_raw = Some(truncate_utf8(&text, MAX_MOD_META_RAW_BYTES));
        } else if has_quilt && let Ok(text) = read_zip_text(&mut archive, "quilt.mod.json") {
            ji.mod_meta_raw = Some(truncate_utf8(&text, MAX_MOD_META_RAW_BYTES));
        }

        if has_manifest && let Ok(content) = read_zip_text(&mut archive, "META-INF/MANIFEST.MF") {
            for cfg in parse_manifest_mixin_configs(&content) {
                mixin_candidates.insert(cfg);
            }
            ji.manifest_raw = Some(truncate_utf8(&content, MAX_MANIFEST_RAW_BYTES));
        }

        populate_mixin_details(&mut archive, &mixin_candidates, &mut ji);
    } else {
        for meta_name in [
            "fabric.mod.json",
            "META-INF/neoforge.mods.toml",
            "META-INF/mods.toml",
            "quilt.mod.json",
        ] {
            if let Ok(text) = read_zip_text(&mut archive, meta_name) {
                ji.mod_meta_raw = Some(truncate_utf8(&text, MAX_MOD_META_RAW_BYTES));
                break;
            }
        }
        if let Ok(content) = read_zip_text(&mut archive, "META-INF/MANIFEST.MF") {
            ji.manifest_raw = Some(truncate_utf8(&content, MAX_MANIFEST_RAW_BYTES));
        }
    }

    Some(ji)
}

#[allow(clippy::too_many_arguments)]
fn extract_mod_meta<R: Read + Seek>(
    archive: &mut ZipArchive<R>,
    has_fabric: bool,
    has_neoforge: bool,
    has_forge: bool,
    has_quilt: bool,
    info: &mut ModJarInfo,
    jar_info: Option<&mut JarInfo>,
    mixin_candidates: &mut BTreeSet<String>,
    errors: &mut Vec<String>,
) {
    if has_fabric {
        if let Err(e) = parse_fabric_json(archive, info, jar_info, mixin_candidates) {
            errors.push(e);
        }
    } else if has_neoforge {
        if let Err(e) = parse_mods_toml(
            archive,
            "META-INF/neoforge.mods.toml",
            "neoforge",
            info,
            jar_info,
        ) {
            errors.push(e);
        }
    } else if has_forge {
        if let Err(e) = parse_mods_toml(archive, "META-INF/mods.toml", "forge", info, jar_info) {
            errors.push(e);
        }
    } else if has_quilt && let Err(e) = parse_quilt_json(archive, info, jar_info) {
        errors.push(e);
    }
}

pub fn hash_file_single_pass<R: Read>(reader: &mut R) -> std::io::Result<(String, String)> {
    let mut sha256 = Sha256::new();
    let mut sha512 = Sha512::new();
    let mut buf = vec![0u8; HASH_BUF_SIZE];

    loop {
        let n = reader.read(&mut buf)?;
        if n == 0 {
            break;
        }
        sha256.update(&buf[..n]);
        sha512.update(&buf[..n]);
    }

    Ok((
        hex::encode(sha256.finalize()),
        hex::encode(sha512.finalize()),
    ))
}

fn read_zip_text<R: Read + Seek>(
    archive: &mut ZipArchive<R>,
    name: &str,
) -> Result<String, String> {
    let entry = archive
        .by_name(name)
        .map_err(|e| format!("Błąd odczytu {name}: {e}"))?;
    let mut raw = Vec::new();
    entry
        .take(MAX_METADATA_BYTES)
        .read_to_end(&mut raw)
        .map_err(|e| format!("Błąd dekompresji {name}: {e}"))?;
    Ok(String::from_utf8_lossy(&raw).into_owned())
}

fn hash_zip_entry_sha256<R: Read + Seek>(
    archive: &mut ZipArchive<R>,
    name: &str,
) -> Option<String> {
    let mut entry = archive.by_name(name).ok()?;
    if entry.size() > MAX_NATIVE_HASH_BYTES {
        return None;
    }
    let mut hasher = Sha256::new();
    let mut buf = vec![0u8; HASH_BUF_SIZE];
    let mut total = 0u64;
    loop {
        let n = entry.read(&mut buf).ok()?;
        if n == 0 {
            break;
        }
        total = total.saturating_add(n as u64);
        if total > MAX_NATIVE_HASH_BYTES {
            return None;
        }
        hasher.update(&buf[..n]);
    }
    Some(hex::encode(hasher.finalize()))
}

fn truncate_utf8(input: &str, max_bytes: usize) -> String {
    if input.len() <= max_bytes {
        return input.to_string();
    }
    let mut end = max_bytes;
    while end > 0 && !input.is_char_boundary(end) {
        end -= 1;
    }
    input[..end].to_string()
}

fn normalize_zip_class_entry(entry_name: &str) -> Option<String> {
    let stripped = entry_name.strip_suffix(".class")?;
    let stripped = if let Some(rest) = stripped.strip_prefix("META-INF/versions/") {
        rest.split_once('/').map(|(_, tail)| tail).unwrap_or(rest)
    } else {
        stripped
    };
    if stripped.is_empty()
        || stripped == "module-info"
        || stripped.ends_with("/module-info")
        || stripped == "package-info"
        || stripped.ends_with("/package-info")
    {
        return None;
    }
    Some(stripped.replace('/', "."))
}

pub fn is_obfuscated_class(class_name: &str) -> bool {
    if class_name.chars().any(|c| c.is_control() || !c.is_ascii()) {
        return true;
    }
    let simple = class_name.rsplit('.').next().unwrap_or(class_name);
    let outer = simple.split('$').next().unwrap_or(simple);
    (1..=2).contains(&outer.len())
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

fn is_library_class(class_name: &str) -> bool {
    LIBRARY_CLASS_PREFIXES
        .iter()
        .any(|p| class_name.starts_with(p))
}

fn extract_fabric_mixin_configs(val: &serde_json::Value) -> Vec<String> {
    let mut out = Vec::new();
    let Some(arr) = val.get("mixins").and_then(|m| m.as_array()) else {
        return out;
    };
    for item in arr {
        if let Some(s) = item.as_str() {
            let trimmed = s.trim();
            if !trimmed.is_empty() {
                out.push(trimmed.to_string());
            }
        } else if let Some(s) = item.get("config").and_then(|c| c.as_str()) {
            let trimmed = s.trim();
            if !trimmed.is_empty() {
                out.push(trimmed.to_string());
            }
        }
    }
    out
}

fn parse_manifest_mixin_configs(content: &str) -> Vec<String> {
    let mut out = Vec::new();
    for line in unfold_manifest_lines(content) {
        if let Some((key, val)) = line.split_once(':')
            && key.trim().eq_ignore_ascii_case("mixinconfigs")
        {
            for part in val.split(',') {
                let trimmed = part.trim();
                if !trimmed.is_empty() {
                    out.push(trimmed.to_string());
                }
            }
        }
    }
    out
}

fn populate_mixin_details<R: Read + Seek>(
    archive: &mut ZipArchive<R>,
    candidates: &BTreeSet<String>,
    ji: &mut JarInfo,
) {
    let mut configs = Vec::new();
    let mut targets = BTreeSet::new();
    let mut refmaps = BTreeSet::new();

    for cfg_name in candidates.iter().take(MAX_MIXIN_CONFIGS) {
        let Ok(text) = read_zip_text(archive, cfg_name) else {
            continue;
        };
        configs.push(cfg_name.clone());
        let clean = sanitize_lenient_json(&text);
        let Ok(val) = serde_json::from_str::<serde_json::Value>(&clean) else {
            continue;
        };
        let pkg = val
            .get("package")
            .and_then(|v| v.as_str())
            .unwrap_or("")
            .trim_end_matches('.');

        for section in ["mixins", "client", "server"] {
            if let Some(arr) = val.get(section).and_then(|v| v.as_array()) {
                for entry in arr {
                    if targets.len() >= MAX_MIXIN_TARGETS {
                        break;
                    }
                    if let Some(name) = entry.as_str() {
                        let full = if pkg.is_empty() {
                            name.to_string()
                        } else {
                            format!("{pkg}.{name}")
                        };
                        targets.insert(full);
                    }
                }
            }
        }

        if let Some(rm) = val.get("refmap").and_then(|v| v.as_str()) {
            let trimmed = rm.trim();
            if !trimmed.is_empty() {
                refmaps.insert(trimmed.to_string());
            }
        }
    }

    for rm_name in refmaps.iter().take(MAX_MIXIN_CONFIGS) {
        if targets.len() >= MAX_MIXIN_TARGETS {
            break;
        }
        let Ok(text) = read_zip_text(archive, rm_name) else {
            continue;
        };
        let clean = sanitize_lenient_json(&text);
        let Ok(val) = serde_json::from_str::<serde_json::Value>(&clean) else {
            continue;
        };
        collect_refmap_targets(&val, &mut targets);
    }

    ji.mixin_configs = configs;
    ji.mixin_targets = targets.into_iter().take(MAX_MIXIN_TARGETS).collect();
}

fn collect_refmap_targets(val: &serde_json::Value, out: &mut BTreeSet<String>) {
    if out.len() >= MAX_MIXIN_TARGETS {
        return;
    }
    match val {
        serde_json::Value::String(s) => {
            let mut rest = s.as_str();
            while let Some(pos) = rest
                .find("Lnet/minecraft/")
                .or_else(|| rest.find("Lcom/mojang/"))
            {
                let tail = &rest[pos + 1..];
                let Some(semi) = tail.find(';') else {
                    break;
                };
                let cls = tail[..semi].replace('/', ".");
                if !cls.is_empty() {
                    out.insert(cls);
                    if out.len() >= MAX_MIXIN_TARGETS {
                        return;
                    }
                }
                rest = &tail[semi + 1..];
            }
        }
        serde_json::Value::Array(arr) => {
            for item in arr {
                collect_refmap_targets(item, out);
            }
        }
        serde_json::Value::Object(map) => {
            for v in map.values() {
                collect_refmap_targets(v, out);
            }
        }
        _ => {}
    }
}

pub fn sanitize_lenient_json(input: &str) -> String {
    let stripped = input.strip_prefix('\u{FEFF}').unwrap_or(input);
    let no_comments = strip_comments_and_escape_controls(stripped);
    strip_trailing_commas(&no_comments)
}

fn strip_comments_and_escape_controls(input: &str) -> String {
    let mut out = String::with_capacity(input.len());
    let mut chars = input.chars().peekable();
    let mut in_string = false;
    let mut escaped = false;

    while let Some(ch) = chars.next() {
        if in_string {
            if escaped {
                out.push(ch);
                escaped = false;
            } else if ch == '\\' {
                out.push(ch);
                escaped = true;
            } else if ch == '"' {
                out.push(ch);
                in_string = false;
            } else if (ch as u32) <= 0x1F {
                match ch {
                    '\n' => out.push_str("\\n"),
                    '\r' => out.push_str("\\r"),
                    '\t' => out.push_str("\\t"),
                    '\u{0008}' => out.push_str("\\b"),
                    '\u{000C}' => out.push_str("\\f"),
                    c => out.push_str(&format!("\\u{:04x}", c as u32)),
                }
            } else {
                out.push(ch);
            }
        } else if ch == '"' {
            in_string = true;
            out.push(ch);
        } else if ch == '/' {
            match chars.peek() {
                Some(&'/') => {
                    chars.next();
                    for c in chars.by_ref() {
                        if c == '\n' {
                            out.push('\n');
                            break;
                        }
                    }
                }
                Some(&'*') => {
                    chars.next();
                    while let Some(c) = chars.next() {
                        if c == '*' && chars.peek() == Some(&'/') {
                            chars.next();
                            break;
                        }
                    }
                    out.push(' ');
                }
                _ => out.push('/'),
            }
        } else {
            out.push(ch);
        }
    }

    out
}

fn strip_trailing_commas(input: &str) -> String {
    let chars: Vec<char> = input.chars().collect();
    let mut out = String::with_capacity(input.len());
    let mut in_string = false;
    let mut escaped = false;

    for (i, &ch) in chars.iter().enumerate() {
        if in_string {
            out.push(ch);
            if escaped {
                escaped = false;
            } else if ch == '\\' {
                escaped = true;
            } else if ch == '"' {
                in_string = false;
            }
        } else if ch == '"' {
            in_string = true;
            out.push(ch);
        } else if ch == ',' {
            let mut j = i + 1;
            while j < chars.len() && chars[j].is_whitespace() {
                j += 1;
            }
            if j < chars.len() && matches!(chars[j], '}' | ']') {
                continue;
            }
            out.push(ch);
        } else {
            out.push(ch);
        }
    }

    out
}

fn parse_fabric_json<R: Read + Seek>(
    archive: &mut ZipArchive<R>,
    info: &mut ModJarInfo,
    jar_info: Option<&mut JarInfo>,
    mixin_candidates: &mut BTreeSet<String>,
) -> Result<(), String> {
    info.mod_loader = Some("fabric".to_string());
    let text = read_zip_text(archive, "fabric.mod.json")?;
    if let Some(ji) = jar_info {
        ji.mod_meta_raw = Some(truncate_utf8(&text, MAX_MOD_META_RAW_BYTES));
    }
    let clean = sanitize_lenient_json(&text);
    let val: serde_json::Value =
        serde_json::from_str(&clean).map_err(|e| format!("Zły fabric.mod.json: {e}"))?;
    info.mod_id = val
        .get("id")
        .and_then(|v| v.as_str())
        .map(ToOwned::to_owned);
    info.mod_name = val
        .get("name")
        .and_then(|v| v.as_str())
        .map(ToOwned::to_owned);
    info.mod_version = val
        .get("version")
        .and_then(|v| v.as_str())
        .map(ToOwned::to_owned);
    for cfg in extract_fabric_mixin_configs(&val) {
        mixin_candidates.insert(cfg);
    }
    Ok(())
}

fn parse_quilt_json<R: Read + Seek>(
    archive: &mut ZipArchive<R>,
    info: &mut ModJarInfo,
    jar_info: Option<&mut JarInfo>,
) -> Result<(), String> {
    info.mod_loader = Some("quilt".to_string());
    let text = read_zip_text(archive, "quilt.mod.json")?;
    if let Some(ji) = jar_info {
        ji.mod_meta_raw = Some(truncate_utf8(&text, MAX_MOD_META_RAW_BYTES));
    }
    let clean = sanitize_lenient_json(&text);
    let val: serde_json::Value =
        serde_json::from_str(&clean).map_err(|e| format!("Zły quilt.mod.json: {e}"))?;
    if let Some(loader) = val.get("quilt_loader") {
        info.mod_id = loader
            .get("id")
            .and_then(|v| v.as_str())
            .map(ToOwned::to_owned);
        info.mod_version = loader
            .get("version")
            .and_then(|v| v.as_str())
            .map(ToOwned::to_owned);
        info.mod_name = loader
            .get("metadata")
            .and_then(|m| m.get("name"))
            .and_then(|v| v.as_str())
            .map(ToOwned::to_owned);
    }
    Ok(())
}

fn parse_mods_toml<R: Read + Seek>(
    archive: &mut ZipArchive<R>,
    entry_name: &str,
    loader: &str,
    info: &mut ModJarInfo,
    jar_info: Option<&mut JarInfo>,
) -> Result<(), String> {
    info.mod_loader = Some(loader.to_string());
    let text = read_zip_text(archive, entry_name)?;
    if let Some(ji) = jar_info {
        ji.mod_meta_raw = Some(truncate_utf8(&text, MAX_MOD_META_RAW_BYTES));
    }
    let val: toml::Value = toml::from_str(&text).map_err(|e| format!("Zły {entry_name}: {e}"))?;
    if let Some(first) = val
        .get("mods")
        .and_then(|m| m.as_array())
        .and_then(|arr| arr.first())
    {
        info.mod_id = first
            .get("modId")
            .and_then(|v| v.as_str())
            .map(ToOwned::to_owned);
        info.mod_name = first
            .get("displayName")
            .and_then(|v| v.as_str())
            .map(ToOwned::to_owned);
        info.mod_version = first
            .get("version")
            .and_then(|v| v.as_str())
            .map(ToOwned::to_owned);
    }
    Ok(())
}

fn unfold_manifest_lines(content: &str) -> Vec<String> {
    let mut unfolded: Vec<String> = Vec::new();
    for line in content.lines() {
        let line = line.trim_end_matches('\r');
        if let Some(cont) = line.strip_prefix(' ') {
            if let Some(last) = unfolded.last_mut() {
                last.push_str(cont);
            }
        } else if !line.is_empty() {
            unfolded.push(line.to_string());
        }
    }
    unfolded
}

fn parse_manifest_agents(content: &str) -> Vec<String> {
    let mut agents = Vec::new();
    for line in unfold_manifest_lines(content) {
        if let Some((key, val)) = line.split_once(':') {
            let k = key.trim().to_ascii_lowercase();
            if matches!(
                k.as_str(),
                "premain-class" | "agent-class" | "launcher-agent-class"
            ) {
                let v = val.trim();
                if !v.is_empty() {
                    agents.push(format!("{}: {v}", key.trim()));
                }
            }
        }
    }
    agents
}

#[cfg(test)]
mod tests {
    use std::fs;
    use std::io::Write;

    use zip::ZipWriter;
    use zip::write::SimpleFileOptions;

    use super::*;

    fn write_test_jar(path: &Path, entries: &[(&str, &[u8])]) {
        let file = File::create(path).unwrap();
        let mut zip = ZipWriter::new(file);
        let opts = SimpleFileOptions::default();
        for (name, data) in entries {
            zip.start_file(*name, opts).unwrap();
            zip.write_all(data).unwrap();
        }
        zip.finish().unwrap();
    }

    #[test]
    fn inspects_fabric_jar_with_manifest_agents_and_native_lib() {
        let path =
            std::env::temp_dir().join(format!("mc_triage_fabric_{}.jar", std::process::id()));
        write_test_jar(
            &path,
            &[
                (
                    "fabric.mod.json",
                    br#"{"schemaVersion":1,"id":"testmod","version":"1.2.3","name":"Test Mod"}"#,
                ),
                (
                    "META-INF/MANIFEST.MF",
                    b"Manifest-Version: 1.0\r\nPremain-Class: com.example.Agent\r\nAgent-Class: com.example.Attach\r\n",
                ),
                ("com/example/Main.class", b"\xCA\xFE\xBA\xBE"),
                ("com/example/Util.class", b"\xCA\xFE\xBA\xBE"),
                ("natives/windows/helper.dll", b"MZ"),
            ],
        );

        let info = inspect_jar(&path, None).unwrap();
        let _ = fs::remove_file(&path);

        assert_eq!(info.mod_loader.as_deref(), Some("fabric"));
        assert_eq!(info.mod_id.as_deref(), Some("testmod"));
        assert_eq!(info.mod_name.as_deref(), Some("Test Mod"));
        assert_eq!(info.mod_version.as_deref(), Some("1.2.3"));
        assert_eq!(info.class_entry_count, 2);
        assert_eq!(
            info.embedded_native_libs,
            vec!["natives/windows/helper.dll"]
        );
        assert_eq!(info.manifest_agent_classes.len(), 2);
        assert_eq!(info.sha256.len(), 64);
        assert_eq!(info.sha512.len(), 128);
        assert!(info.parse_error.is_none());
    }

    #[test]
    fn inspects_jar_info_mixins_obfuscation_and_nested_jars() {
        let path =
            std::env::temp_dir().join(format!("mc_triage_jarinfo_{}.jar", std::process::id()));
        write_test_jar(
            &path,
            &[
                (
                    "fabric.mod.json",
                    br#"{"id":"samplemod","version":"1.0","mixins":["samplemod.mixins.json"]}"#,
                ),
                (
                    "samplemod.mixins.json",
                    br#"{"package":"pl.demo.mixin","client":["ClientMixin"],"refmap":"samplemod-refmap.json"}"#,
                ),
                (
                    "samplemod-refmap.json",
                    br#"{"mappings":{"pl/demo/mixin/ClientMixin":{"tick":"Lnet/minecraft/class_310;method_1574()V"}}}"#,
                ),
                ("META-INF/MANIFEST.MF", b"Manifest-Version: 1.0\r\n"),
                ("pl/demo/a.class", b"\xCA\xFE\xBA\xBE"),
                ("pl/demo/ab.class", b"\xCA\xFE\xBA\xBE"),
                ("pl/demo/NormalClass.class", b"\xCA\xFE\xBA\xBE"),
                ("com/google/common/SkipLib.class", b"\xCA\xFE\xBA\xBE"),
                ("META-INF/jars/nested-lib.jar", b"PK"),
            ],
        );

        let info = inspect_jar(&path, None).unwrap();
        let _ = fs::remove_file(&path);

        let ji = info.jar_info.unwrap();
        assert!(ji.mod_meta_raw.as_deref().unwrap().contains("samplemod"));
        assert!(
            ji.manifest_raw
                .as_deref()
                .unwrap()
                .contains("Manifest-Version")
        );
        assert_eq!(ji.mixin_configs, vec!["samplemod.mixins.json"]);
        assert!(
            ji.mixin_targets
                .contains(&"pl.demo.mixin.ClientMixin".to_string())
        );
        assert!(
            ji.mixin_targets
                .contains(&"net.minecraft.class_310".to_string())
        );
        assert_eq!(ji.class_count, 4);
        assert!((ji.obfuscated_ratio - 0.5).abs() < 0.01);
        assert_eq!(ji.nested_jars, vec!["META-INF/jars/nested-lib.jar"]);
        assert!(ji.top_packages.contains(&"pl.demo".to_string()));
        assert!(ji.class_names.contains(&"pl.demo.NormalClass".to_string()));
        assert!(!ji.class_names.iter().any(|c| c.starts_with("com.google.")));
    }

    #[test]
    fn inspects_neoforge_toml_jar() {
        let path = std::env::temp_dir().join(format!("mc_triage_neo_{}.jar", std::process::id()));
        write_test_jar(
            &path,
            &[(
                "META-INF/neoforge.mods.toml",
                b"[[mods]]\nmodId=\"neo_example\"\nversion=\"2.0.0\"\ndisplayName=\"Neo Example\"\n",
            )],
        );

        let info = inspect_jar(&path, None).unwrap();
        let _ = fs::remove_file(&path);

        assert_eq!(info.mod_loader.as_deref(), Some("neoforge"));
        assert_eq!(info.mod_id.as_deref(), Some("neo_example"));
        assert_eq!(info.mod_version.as_deref(), Some("2.0.0"));
        assert!(info.parse_error.is_none());
    }

    #[test]
    fn keeps_corrupted_jar_with_hashes_and_parse_error() {
        let path =
            std::env::temp_dir().join(format!("mc_triage_corrupt_{}.jar", std::process::id()));
        fs::write(&path, b"not a real zip archive at all").unwrap();

        let info = inspect_jar(&path, None).unwrap();
        let _ = fs::remove_file(&path);

        assert_eq!(info.size_bytes, 29);
        assert_eq!(info.sha256.len(), 64);
        assert_eq!(info.sha512.len(), 128);
        assert!(info.parse_error.is_some());
    }

    #[test]
    fn keeps_jar_with_broken_fabric_json() {
        let path =
            std::env::temp_dir().join(format!("mc_triage_badjson_{}.jar", std::process::id()));
        write_test_jar(&path, &[("fabric.mod.json", b"{not valid json")]);

        let info = inspect_jar(&path, None).unwrap();
        let _ = fs::remove_file(&path);

        assert_eq!(info.mod_loader.as_deref(), Some("fabric"));
        assert_eq!(info.sha512.len(), 128);
        assert!(
            info.parse_error
                .as_deref()
                .unwrap_or("")
                .contains("fabric.mod.json")
        );
    }

    #[test]
    fn parses_lenient_fabric_json_with_bom_controls_comments_and_trailing_commas() {
        let path =
            std::env::temp_dir().join(format!("mc_triage_lenient_{}.jar", std::process::id()));
        let slash_comment = concat!("/", "/ line comment\n");
        let block_open = concat!("/", "* block\n     comment *", "/\n");
        let block_inline = concat!("/", "* trailing *", "/");
        let raw_json = format!(
            "\u{FEFF}{{\n  {slash_comment}  \"schemaVersion\": 1,\n  {block_open}  \"id\": \"lenient_mod\",\n  \"name\": \"Lenient\tMod\",\n  \"description\": \"Line 1\nLine 2\u{0007} https://example.com, }}\",\n  \"version\": \"3.4.5\",\n  \"authors\": [\"Alice\", \"Bob\", {block_inline} ],\n}}\n"
        );
        write_test_jar(&path, &[("fabric.mod.json", raw_json.as_bytes())]);

        let info = inspect_jar(&path, None).unwrap();
        let _ = fs::remove_file(&path);

        assert!(
            info.parse_error.is_none(),
            "unexpected error: {:?}",
            info.parse_error
        );
        assert_eq!(info.mod_loader.as_deref(), Some("fabric"));
        assert_eq!(info.mod_id.as_deref(), Some("lenient_mod"));
        assert_eq!(info.mod_name.as_deref(), Some("Lenient\tMod"));
        assert_eq!(info.mod_version.as_deref(), Some("3.4.5"));
    }

    #[test]
    fn hashes_embedded_natives_in_synthetic_jar() {
        let path =
            std::env::temp_dir().join(format!("mc_triage_natives_{}.jar", std::process::id()));
        let dll_bytes = b"MZ\x90\x00fake-windows-native-payload";
        let so_bytes = b"\x7FELFfake-linux-native-payload";
        write_test_jar(
            &path,
            &[
                ("fabric.mod.json", br#"{"id":"natmod","version":"1.0"}"#),
                ("META-INF/natives/win64/helper.dll", dll_bytes),
                ("natives/linux/libhelper.so", so_bytes),
            ],
        );

        let info = inspect_jar(&path, None).unwrap();
        let _ = fs::remove_file(&path);

        let expected_dll_sha = hex::encode(Sha256::digest(dll_bytes));
        let expected_so_sha = hex::encode(Sha256::digest(so_bytes));

        assert_eq!(info.embedded_native_hashes.len(), 2);
        assert_eq!(
            info.embedded_native_hashes[0],
            EmbeddedNative {
                entry_path: "META-INF/natives/win64/helper.dll".to_string(),
                file_name: "helper.dll".to_string(),
                sha256: expected_dll_sha,
            }
        );
        assert_eq!(
            info.embedded_native_hashes[1],
            EmbeddedNative {
                entry_path: "natives/linux/libhelper.so".to_string(),
                file_name: "libhelper.so".to_string(),
                sha256: expected_so_sha,
            }
        );
    }
}
