use std::collections::HashSet;
use std::fs::{self, File};
use std::io::{BufRead, BufReader};
use std::path::Path;
use std::time::{Duration, Instant};

use chrono::{DateTime, Utc};
use zip::ZipArchive;

use crate::privacy;
use crate::schema::{ResourcePackEntry, ResourcePacksInfo};

const MAX_ENTRIES_PER_PACK: usize = 50_000;
const MAX_DIR_DEPTH: usize = 8;
const TOTAL_SCAN_BUDGET: Duration = Duration::from_secs(3);

const WATCHED_BLOCKS: &[&str] = &[
    "stone.json",
    "deepslate.json",
    "netherrack.json",
    "dirt.json",
];

pub fn collect_resource_packs(
    game_dir: &Path,
    process_start_utc: Option<DateTime<Utc>>,
) -> ResourcePacksInfo {
    let options_path = game_dir.join("options.txt");
    let active_from_options = read_active_packs_from_options(&options_path);

    let active_names: HashSet<String> = active_from_options
        .iter()
        .filter_map(|raw| raw.strip_prefix("file/"))
        .map(|s| s.to_ascii_lowercase())
        .collect();

    let rp_dir = game_dir.join("resourcepacks");
    let rp_dir_mtime = fs::metadata(&rp_dir)
        .ok()
        .and_then(|m| m.modified().ok())
        .map(Into::into);

    let mut info = ResourcePacksInfo {
        resourcepacks_dir_mtime_utc: rp_dir_mtime,
        active_from_options,
        packs: Vec::new(),
    };

    if !rp_dir.is_dir() || privacy::assert_safe_read_path(&rp_dir).is_err() {
        return info;
    }

    let Ok(entries) = fs::read_dir(&rp_dir) else {
        return info;
    };

    let deadline = Instant::now() + TOTAL_SCAN_BUDGET;

    for entry in entries.flatten() {
        let path = entry.path();
        if privacy::assert_safe_read_path(&path).is_err() {
            continue;
        }

        let Some(name) = path.file_name().and_then(|s| s.to_str()) else {
            continue;
        };

        let is_directory = path.is_dir();
        let is_zip = path.is_file() && name.to_ascii_lowercase().ends_with(".zip");
        if !is_directory && !is_zip {
            continue;
        }

        let mtime_utc: Option<DateTime<Utc>> = fs::metadata(&path)
            .ok()
            .and_then(|m| m.modified().ok())
            .map(Into::into);

        let is_active = active_names.contains(&name.to_ascii_lowercase());
        let modified_after_start =
            process_start_utc.map(|start| mtime_utc.is_some_and(|t| t > start));

        let within_budget = Instant::now() < deadline;

        let mut pack = ResourcePackEntry {
            name: name.to_string(),
            path: path.to_string_lossy().into_owned(),
            is_directory,
            is_active,
            inspected: false,
            mtime_utc,
            modified_after_start,
            overridden_block_models: Vec::new(),
            overridden_blockstates: Vec::new(),
            custom_core_shaders: Vec::new(),
            parse_error: None,
        };

        if within_budget {
            if is_directory {
                inspect_dir_pack(&path, deadline, &mut pack);
            } else {
                inspect_zip_pack(&path, &mut pack);
            }
            pack.inspected = true;
            pack.overridden_block_models.sort();
            pack.overridden_blockstates.sort();
            pack.custom_core_shaders.sort();
        }

        info.packs.push(pack);
    }

    info.packs.sort_by(|a, b| a.name.cmp(&b.name));
    info
}

pub fn read_active_packs_from_options(options_path: &Path) -> Vec<String> {
    if privacy::assert_safe_read_path(options_path).is_err() {
        return Vec::new();
    }
    let Ok(file) = File::open(options_path) else {
        return Vec::new();
    };
    let reader = BufReader::new(file);
    for line in reader.lines().map_while(Result::ok) {
        if let Some(rest) = line.strip_prefix("resourcePacks:") {
            return parse_options_pack_list(rest.trim());
        }
    }
    Vec::new()
}

pub fn parse_options_pack_list(raw: &str) -> Vec<String> {
    serde_json::from_str::<Vec<String>>(raw).unwrap_or_default()
}

fn inspect_zip_pack(path: &Path, pack: &mut ResourcePackEntry) {
    let file = match File::open(path) {
        Ok(f) => f,
        Err(e) => {
            pack.parse_error = Some(format!("Nie można otworzyć paczki: {e}"));
            return;
        }
    };

    let archive = match ZipArchive::new(file) {
        Ok(a) => a,
        Err(e) => {
            pack.parse_error = Some(format!("Uszkodzony ZIP: {e}"));
            return;
        }
    };

    for (idx, name) in archive.file_names().enumerate() {
        if idx >= MAX_ENTRIES_PER_PACK {
            pack.parse_error = Some("Przekroczono limit wpisów paczki".to_string());
            break;
        }
        if let Ok(name) = name {
            classify_pack_entry(&name, pack);
        }
    }
}

fn inspect_dir_pack(root: &Path, deadline: Instant, pack: &mut ResourcePackEntry) {
    let assets_mc = root.join("assets").join("minecraft");
    if !assets_mc.is_dir() {
        return;
    }

    let mut visited = 0usize;
    walk_pack_dir(&assets_mc, root, 0, deadline, &mut visited, pack);
}

fn walk_pack_dir(
    dir: &Path,
    pack_root: &Path,
    depth: usize,
    deadline: Instant,
    visited: &mut usize,
    pack: &mut ResourcePackEntry,
) {
    if depth > MAX_DIR_DEPTH || Instant::now() >= deadline || *visited >= MAX_ENTRIES_PER_PACK {
        return;
    }

    let Ok(entries) = fs::read_dir(dir) else {
        return;
    };

    for entry in entries.flatten() {
        if Instant::now() >= deadline || *visited >= MAX_ENTRIES_PER_PACK {
            return;
        }
        *visited += 1;
        let path = entry.path();
        if path.is_dir() {
            walk_pack_dir(&path, pack_root, depth + 1, deadline, visited, pack);
        } else if let Ok(rel) = path.strip_prefix(pack_root) {
            let rel_str = rel.to_string_lossy().replace('\\', "/");
            classify_pack_entry(&rel_str, pack);
        }
    }
}

fn classify_pack_entry(raw_path: &str, pack: &mut ResourcePackEntry) {
    let lower = raw_path.replace('\\', "/").to_ascii_lowercase();

    if let Some(rest) = lower.strip_prefix("assets/minecraft/models/block/") {
        if WATCHED_BLOCKS.contains(&rest) {
            pack.overridden_block_models.push(raw_path.to_string());
        }
    } else if let Some(rest) = lower.strip_prefix("assets/minecraft/blockstates/") {
        if WATCHED_BLOCKS.contains(&rest) {
            pack.overridden_blockstates.push(raw_path.to_string());
        }
    } else if lower.starts_with("assets/minecraft/shaders/core/")
        && (lower.ends_with(".fsh") || lower.ends_with(".vsh"))
    {
        pack.custom_core_shaders.push(raw_path.to_string());
    }
}

#[cfg(test)]
mod tests {
    use std::io::Write;

    use zip::ZipWriter;
    use zip::write::SimpleFileOptions;

    use super::*;

    #[test]
    fn reads_only_resource_packs_line_from_options() {
        let dir =
            std::env::temp_dir().join(format!("mc_sprawdzanie_rp_opts_{}", std::process::id()));
        let _ = fs::remove_dir_all(&dir);
        fs::create_dir_all(&dir).unwrap();

        let opts = dir.join("options.txt");
        fs::write(
            &opts,
            "fov:0.5\nresourcePacks:[\"vanilla\",\"file/XrayZip.zip\",\"file/XrayFolder\"]\nlang:pl_pl\n",
        )
        .unwrap();

        let active = read_active_packs_from_options(&opts);
        let _ = fs::remove_dir_all(&dir);

        assert_eq!(
            active,
            vec!["vanilla", "file/XrayZip.zip", "file/XrayFolder"]
        );
    }

    #[test]
    fn inspects_xray_zip_and_folder_packs() {
        let game_dir =
            std::env::temp_dir().join(format!("mc_triage_rp_test_{}", std::process::id()));
        let _ = fs::remove_dir_all(&game_dir);
        let rp_dir = game_dir.join("resourcepacks");
        fs::create_dir_all(&rp_dir).unwrap();

        fs::write(
            game_dir.join("options.txt"),
            "resourcePacks:[\"vanilla\",\"file/XrayZip.zip\"]\n",
        )
        .unwrap();

        let zip_path = rp_dir.join("XrayZip.zip");
        {
            let f = File::create(&zip_path).unwrap();
            let mut zw = ZipWriter::new(f);
            let opts = SimpleFileOptions::default();
            for entry in [
                "assets/minecraft/models/block/stone.json",
                "assets/minecraft/blockstates/deepslate.json",
                "assets/minecraft/shaders/core/rendertype_solid.fsh",
                "assets/minecraft/models/block/oak_planks.json",
            ] {
                zw.start_file(entry, opts).unwrap();
                zw.write_all(b"{}").unwrap();
            }
            zw.finish().unwrap();
        }

        let dir_pack = rp_dir.join("XrayDir");
        fs::create_dir_all(dir_pack.join("assets/minecraft/models/block")).unwrap();
        fs::create_dir_all(dir_pack.join("assets/minecraft/shaders/core")).unwrap();
        fs::write(
            dir_pack.join("assets/minecraft/models/block/netherrack.json"),
            b"{}",
        )
        .unwrap();
        fs::write(
            dir_pack.join("assets/minecraft/shaders/core/rendertype_cutout.vsh"),
            b"// shader",
        )
        .unwrap();

        let info = collect_resource_packs(&game_dir, None);
        let _ = fs::remove_dir_all(&game_dir);

        assert_eq!(info.packs.len(), 2);

        let folder = info.packs.iter().find(|p| p.name == "XrayDir").unwrap();
        assert!(folder.is_directory);
        assert!(!folder.is_active);
        assert!(folder.inspected);
        assert_eq!(
            folder.overridden_block_models,
            vec!["assets/minecraft/models/block/netherrack.json"]
        );
        assert_eq!(
            folder.custom_core_shaders,
            vec!["assets/minecraft/shaders/core/rendertype_cutout.vsh"]
        );

        let zip_pack = info.packs.iter().find(|p| p.name == "XrayZip.zip").unwrap();
        assert!(!zip_pack.is_directory);
        assert!(zip_pack.is_active);
        assert!(zip_pack.inspected);
        assert_eq!(
            zip_pack.overridden_block_models,
            vec!["assets/minecraft/models/block/stone.json"]
        );
        assert_eq!(
            zip_pack.overridden_blockstates,
            vec!["assets/minecraft/blockstates/deepslate.json"]
        );
        assert_eq!(
            zip_pack.custom_core_shaders,
            vec!["assets/minecraft/shaders/core/rendertype_solid.fsh"]
        );
    }
}
