use std::fs::File;
use std::io::{Read, Seek, SeekFrom};
use std::path::Path;

use chrono::{DateTime, Utc};
use sha2::{Digest, Sha256, Sha512};
use zip::ZipArchive;

use crate::privacy;
use crate::schema::{EmbeddedNative, ModJarInfo};

const HASH_BUF_SIZE: usize = 64 * 1024;
const MAX_METADATA_BYTES: u64 = 512 * 1024;
const MAX_NATIVE_HASH_BYTES: u64 = 128 * 1024 * 1024;
const MAX_EMBEDDED_NATIVES_HASHED: usize = 64;

pub fn inspect_jar(
    path: &Path,
    process_start_utc: Option<DateTime<Utc>>,
) -> Result<ModJarInfo, String> {
    privacy::assert_safe_read_path(path).map_err(|e| e.to_string())?;

    let file = File::open(path).map_err(|e| format!("Nie można otworzyć pliku: {e}"))?;
    let file_name = path
        .file_name()
        .and_then(|s| s.to_str())
        .unwrap_or_default()
        .to_string();

    inspect_jar_from_file(
        file,
        path.to_string_lossy().into_owned(),
        file_name,
        process_start_utc,
    )
}

pub fn inspect_jar_from_file(
    mut file: File,
    path_display: String,
    file_name: String,
    process_start_utc: Option<DateTime<Utc>>,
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

    let mut has_fabric = false;
    let mut has_neoforge = false;
    let mut has_forge = false;
    let mut has_quilt = false;
    let mut has_manifest = false;

    for name in archive.file_names().flatten() {
        let name: &str = &name;
        let lower = name.to_ascii_lowercase();
        if lower.ends_with(".class") {
            info.class_entry_count = info.class_entry_count.saturating_add(1);
        } else if lower.ends_with(".dll") || lower.ends_with(".so") || lower.ends_with(".dylib") {
            info.embedded_native_libs.push(name.to_string());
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

    let mut errors = Vec::new();

    if has_fabric {
        if let Err(e) = parse_fabric_json(&mut archive, &mut info) {
            errors.push(e);
        }
    } else if has_neoforge {
        if let Err(e) = parse_mods_toml(
            &mut archive,
            "META-INF/neoforge.mods.toml",
            "neoforge",
            &mut info,
        ) {
            errors.push(e);
        }
    } else if has_forge {
        if let Err(e) = parse_mods_toml(&mut archive, "META-INF/mods.toml", "forge", &mut info) {
            errors.push(e);
        }
    } else if has_quilt && let Err(e) = parse_quilt_json(&mut archive, &mut info) {
        errors.push(e);
    }

    if has_manifest && let Ok(content) = read_zip_text(&mut archive, "META-INF/MANIFEST.MF") {
        info.manifest_agent_classes = parse_manifest_agents(&content);
    }

    if !errors.is_empty() {
        info.parse_error = Some(errors.join("; "));
    }

    Ok(info)
}

fn hash_file_single_pass<R: Read>(reader: &mut R) -> std::io::Result<(String, String)> {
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

fn read_zip_text(archive: &mut ZipArchive<File>, name: &str) -> Result<String, String> {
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

fn hash_zip_entry_sha256(archive: &mut ZipArchive<File>, name: &str) -> Option<String> {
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

fn parse_fabric_json(archive: &mut ZipArchive<File>, info: &mut ModJarInfo) -> Result<(), String> {
    info.mod_loader = Some("fabric".to_string());
    let text = read_zip_text(archive, "fabric.mod.json")?;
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
    Ok(())
}

fn parse_quilt_json(archive: &mut ZipArchive<File>, info: &mut ModJarInfo) -> Result<(), String> {
    info.mod_loader = Some("quilt".to_string());
    let text = read_zip_text(archive, "quilt.mod.json")?;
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

fn parse_mods_toml(
    archive: &mut ZipArchive<File>,
    entry_name: &str,
    loader: &str,
    info: &mut ModJarInfo,
) -> Result<(), String> {
    info.mod_loader = Some(loader.to_string());
    let text = read_zip_text(archive, entry_name)?;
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

fn parse_manifest_agents(content: &str) -> Vec<String> {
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

    let mut agents = Vec::new();
    for line in unfolded {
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
        let raw_json = concat!(
            "\u{FEFF}{\n",
            "  // line comment\n",
            "  \"schemaVersion\": 1,\n",
            "  /* block\n",
            "     comment */\n",
            "  \"id\": \"lenient_mod\",\n",
            "  \"name\": \"Lenient\tMod\",\n",
            "  \"description\": \"Line 1\nLine 2\u{0007} https://example.com, }\",\n",
            "  \"version\": \"3.4.5\",\n",
            "  \"authors\": [\"Alice\", \"Bob\", /* trailing */ ],\n",
            "}\n"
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
