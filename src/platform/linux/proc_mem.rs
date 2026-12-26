use std::collections::{BTreeSet, HashMap, HashSet};
use std::fs::{self, File};
use std::io;
use std::path::Path;

use chrono::{DateTime, Utc};

use crate::collector::jars;
use crate::platform::linux::process;
use crate::schema::{LinuxFdEntry, LinuxForeignMemOpener};

const STANDARD_LIB_PREFIXES: &[&str] = &[
    "/usr/lib/",
    "/usr/lib64/",
    "/lib/",
    "/lib64/",
    "/usr/local/lib/",
];

pub fn inspect_process_fds(
    pid: u32,
    process_start_utc: Option<DateTime<Utc>>,
    maps_content: Option<&str>,
) -> io::Result<(Vec<LinuxFdEntry>, usize)> {
    let fd_dir = Path::new("/proc").join(pid.to_string()).join("fd");
    let entries = fs::read_dir(&fd_dir)?;
    let mut skipped = 0;
    let exec_targets = maps_content.map(parse_executable_map_targets);

    let mut out = Vec::new();
    for entry in entries {
        let Ok(entry) = entry else {
            skipped += 1;
            continue;
        };
        let Some(fd) = entry
            .file_name()
            .to_str()
            .and_then(|s| s.parse::<u32>().ok())
        else {
            continue;
        };
        let fd_path = entry.path();
        let Ok(target_path) = fs::read_link(&fd_path) else {
            skipped += 1;
            continue;
        };
        let target = target_path.to_string_lossy().into_owned();

        let is_deleted = target.ends_with(" (deleted)");
        let is_shm_or_memfd = target.contains("/dev/shm/")
            || target.starts_with("memfd:")
            || target.starts_with("/memfd:");

        if !is_deleted && !is_shm_or_memfd {
            continue;
        }

        let mut deleted_jar_info = None;
        if is_deleted {
            let clean_target = target.trim_end_matches(" (deleted)");
            if clean_target.to_ascii_lowercase().ends_with(".jar")
                && fs::metadata(&fd_path).is_ok_and(|m| m.is_file())
                && let Ok(file) = File::open(&fd_path)
            {
                let file_name = Path::new(clean_target)
                    .file_name()
                    .and_then(|s| s.to_str())
                    .unwrap_or("deleted.jar")
                    .to_string();
                deleted_jar_info =
                    jars::inspect_jar_from_file(file, target.clone(), file_name, process_start_utc)
                        .ok();
            }
        }

        let mapped_executable = if is_shm_or_memfd {
            exec_targets
                .as_ref()
                .map(|targets| is_fd_mapped_executable(&target, targets))
        } else {
            None
        };

        out.push(LinuxFdEntry {
            fd,
            target,
            is_deleted,
            is_shm_or_memfd,
            mapped_executable,
            deleted_jar_info,
        });
    }

    out.sort_by_key(|e| e.fd);
    Ok((out, skipped))
}

pub fn read_process_maps(pid: u32) -> io::Result<String> {
    let maps_path = Path::new("/proc").join(pid.to_string()).join("maps");
    fs::read_to_string(maps_path)
}

pub fn inspect_process_maps(pid: u32, jre_root: Option<&str>) -> Vec<String> {
    let Ok(content) = read_process_maps(pid) else {
        return Vec::new();
    };
    parse_unusual_maps(&content, jre_root)
}

fn normalize_map_target(raw: &str) -> String {
    raw.trim()
        .trim_end_matches(" (deleted)")
        .trim_start_matches('/')
        .to_string()
}

pub fn parse_executable_map_targets(content: &str) -> HashSet<String> {
    let mut exec = HashSet::new();
    for line in content.lines() {
        let mut parts = line.splitn(6, char::is_whitespace);
        let _addr = parts.next();
        let Some(perms) = parts.next() else {
            continue;
        };
        if !perms.contains('x') {
            continue;
        }
        let _offset = parts.next();
        let _dev = parts.next();
        let _inode = parts.next();
        let Some(rest) = parts.next() else {
            continue;
        };
        let path = rest.trim();
        if path.is_empty() || path.starts_with('[') {
            continue;
        }
        exec.insert(normalize_map_target(path));
    }
    exec
}

pub fn is_fd_mapped_executable(target: &str, exec_targets: &HashSet<String>) -> bool {
    exec_targets.contains(&normalize_map_target(target))
}

pub fn parse_unusual_maps(content: &str, jre_root: Option<&str>) -> Vec<String> {
    let mut found = BTreeSet::new();
    let jre_prefix = jre_root.map(|r| {
        if r.ends_with('/') {
            r.to_string()
        } else {
            format!("{r}/")
        }
    });

    for line in content.lines() {
        let mut parts = line.splitn(6, char::is_whitespace);
        let _addr = parts.next();
        let Some(perms) = parts.next() else {
            continue;
        };
        let _offset = parts.next();
        let _dev = parts.next();
        let _inode = parts.next();
        let Some(rest) = parts.next() else {
            continue;
        };
        let path = rest.trim();
        if path.is_empty() || path.starts_with('[') {
            continue;
        }

        let is_deleted = path.ends_with("(deleted)");
        let is_temp_or_mem = path.contains("/dev/shm/")
            || path.starts_with("/tmp/")
            || path.starts_with("memfd:")
            || path.starts_with("/memfd:");

        let is_so = path.contains(".so");
        let is_std_lib = STANDARD_LIB_PREFIXES.iter().any(|p| path.starts_with(p));
        let is_jre = jre_prefix
            .as_deref()
            .is_some_and(|pref| path.starts_with(pref));

        if is_deleted || is_temp_or_mem || (is_so && !is_std_lib && !is_jre) {
            found.insert(format!("{perms} {path}"));
        }
    }

    found.into_iter().collect()
}

pub fn parse_jdwp_maps(content: &str) -> Vec<String> {
    let mut found = BTreeSet::new();

    for line in content.lines() {
        let mut parts = line.splitn(6, char::is_whitespace);
        let _addr = parts.next();
        let Some(perms) = parts.next() else {
            continue;
        };
        let _offset = parts.next();
        let _dev = parts.next();
        let _inode = parts.next();
        let Some(rest) = parts.next() else {
            continue;
        };
        let path = rest.trim();
        if path.is_empty() || path.starts_with('[') {
            continue;
        }

        let clean = path.trim_end_matches(" (deleted)");
        let lower_name = Path::new(clean)
            .file_name()
            .and_then(|s| s.to_str())
            .unwrap_or(clean)
            .to_ascii_lowercase();

        if lower_name.contains("libjdwp.so") || lower_name.contains("libdt_socket.so") {
            found.insert(format!("{perms} {path}"));
        }
    }

    found.into_iter().collect()
}

type MemOpenersByPid = HashMap<u32, Vec<LinuxForeignMemOpener>>;

pub fn find_foreign_mem_openers(java_pids: &HashSet<u32>) -> io::Result<(MemOpenersByPid, usize)> {
    let mut result: HashMap<u32, Vec<LinuxForeignMemOpener>> = HashMap::new();
    if java_pids.is_empty() {
        return Ok((result, 0));
    }

    let targets: HashMap<String, u32> = java_pids
        .iter()
        .map(|&pid| (format!("/proc/{pid}/mem"), pid))
        .collect();

    let self_pid = std::process::id();
    let proc_entries = fs::read_dir("/proc")?;
    let mut skipped = 0;

    for entry in proc_entries {
        let Ok(entry) = entry else {
            skipped += 1;
            continue;
        };
        let Some(other_pid) = entry
            .file_name()
            .to_str()
            .and_then(|s| s.parse::<u32>().ok())
        else {
            continue;
        };
        if other_pid == self_pid || java_pids.contains(&other_pid) {
            continue;
        }

        let fd_dir = entry.path().join("fd");
        let Ok(fds) = fs::read_dir(fd_dir) else {
            skipped += 1;
            continue;
        };

        let mut cached_cmd: Option<Option<String>> = None;
        for fd_entry in fds {
            let Ok(fd_entry) = fd_entry else {
                skipped += 1;
                continue;
            };
            let Some(fd) = fd_entry
                .file_name()
                .to_str()
                .and_then(|s| s.parse::<u32>().ok())
            else {
                continue;
            };
            let Ok(link) = fs::read_link(fd_entry.path()) else {
                skipped += 1;
                continue;
            };
            let link_str = link.to_string_lossy();
            if let Some(&target_mc_pid) = targets.get(link_str.as_ref()) {
                let cmd = cached_cmd
                    .get_or_insert_with(|| process::read_cmdline_redacted(other_pid))
                    .clone();
                result
                    .entry(target_mc_pid)
                    .or_default()
                    .push(LinuxForeignMemOpener {
                        source_pid: other_pid,
                        source_cmdline_redacted: cmd,
                        fd,
                    });
            }
        }
    }

    Ok((result, skipped))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn filters_unusual_maps_excluding_system_and_jre() {
        let sample = concat!(
            "7f0001000000-7f0001050000 r-xp 00000000 08:01 100 /usr/lib/libc.so.6\n",
            "7f0002000000-7f0002050000 r-xp 00000000 08:01 101 /opt/jre21/lib/server/libjvm.so\n",
            "7f0003000000-7f0003050000 r-xp 00000000 08:01 102 /tmp/injected.so\n",
            "7f0004000000-7f0004050000 r-xp 00000000 08:01 103 /home/user/.cache/mod_hook.so (deleted)\n",
            "7f0005000000-7f0005050000 rw-s 00000000 00:05 104 /dev/shm/payload\n",
            "7f0006000000-7f0006050000 r-xp 00000000 00:01 105 /memfd:agent (deleted)\n",
            "7f0007000000-7f0007050000 rw-p 00000000 00:00 0   [heap]\n",
            "7f0008000000-7f0008050000 r-xp 00000000 08:01 106 /home/user/custom/native_cheat.so\n"
        );

        let res = parse_unusual_maps(sample, Some("/opt/jre21"));
        assert_eq!(
            res,
            vec![
                "r-xp /home/user/.cache/mod_hook.so (deleted)",
                "r-xp /home/user/custom/native_cheat.so",
                "r-xp /memfd:agent (deleted)",
                "r-xp /tmp/injected.so",
                "rw-s /dev/shm/payload",
            ]
        );

        let exec_targets = parse_executable_map_targets(sample);
        assert!(is_fd_mapped_executable(
            "/memfd:agent (deleted)",
            &exec_targets
        ));
        assert!(is_fd_mapped_executable("memfd:agent", &exec_targets));
        assert!(!is_fd_mapped_executable("/dev/shm/payload", &exec_targets));
    }

    #[test]
    fn detects_jdwp_and_dt_socket_libraries_even_inside_jre_root() {
        let sample = concat!(
            "7f0001000000-7f0001050000 r-xp 00000000 08:01 100 /usr/lib/libc.so.6\n",
            "7f0002000000-7f0002050000 r-xp 00000000 08:01 101 /opt/jre21/lib/server/libjvm.so\n",
            "7f0003000000-7f0003050000 r-xp 00000000 08:01 102 /opt/jre21/lib/libjdwp.so\n",
            "7f0004000000-7f0004050000 r-xp 00000000 08:01 103 /opt/jre21/lib/libdt_socket.so\n",
        );

        let jdwp = parse_jdwp_maps(sample);
        assert_eq!(
            jdwp,
            vec![
                "r-xp /opt/jre21/lib/libdt_socket.so",
                "r-xp /opt/jre21/lib/libjdwp.so",
            ]
        );
    }
}
