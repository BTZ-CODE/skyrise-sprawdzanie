use std::collections::BTreeSet;
use std::ffi::c_void;
use std::fs::{self, File};
use std::io::{Read, Seek, SeekFrom};
use std::mem::size_of;
use std::path::{Path, PathBuf};
use std::time::{Duration, Instant};

use chrono::{DateTime, Utc};
use windows::Win32::Foundation::{HANDLE, LUID};
use windows::Win32::Security::{
    AdjustTokenPrivileges, LUID_AND_ATTRIBUTES, LookupPrivilegeValueW, SE_PRIVILEGE_ENABLED,
    TOKEN_ADJUST_PRIVILEGES, TOKEN_PRIVILEGES, TOKEN_QUERY,
};
use windows::Win32::System::Diagnostics::Debug::ReadProcessMemory;
use windows::Win32::System::Memory::{
    MEM_COMMIT, MEMORY_BASIC_INFORMATION, PAGE_EXECUTE_READ, PAGE_EXECUTE_READWRITE,
    PAGE_EXECUTE_WRITECOPY, PAGE_GUARD, PAGE_NOACCESS, PAGE_PROTECTION_FLAGS, PAGE_READONLY,
    PAGE_READWRITE, PAGE_WRITECOPY, VirtualQueryEx,
};
use windows::Win32::System::Threading::{
    GetCurrentProcess, OpenProcess, OpenProcessToken, PROCESS_QUERY_INFORMATION, PROCESS_VM_READ,
};
use windows::core::PCWSTR;

use crate::platform::windows::{OwnedHandle, to_wide};
use crate::privacy;
use crate::schema::{
    JreUsageFile, JreUsageInfo, ServiceStringsInfo, ShellHistoryInfo, WindowsServiceInfo,
};

const JRE_USAGE_DIR: &str = r"C:\ProgramData\Oracle\Java\.oracle_jre_usage";
const MAX_JRE_USAGE_FILES: usize = 50;
const MAX_JRE_USAGE_LINES_PER_FILE: usize = 200;
const MAX_JRE_USAGE_FILE_BYTES: u64 = 512 * 1024;

const MAX_SHELL_HISTORY_LINES: usize = 200;
const MAX_SHELL_HISTORY_READ_BYTES: u64 = 4 * 1024 * 1024;

const SERVICE_SCAN_BUDGET: Duration = Duration::from_secs(3);
const MAX_SERVICE_STRINGS_TOTAL: usize = 2000;
const MAX_REGION_SCAN_BYTES: usize = 16 * 1024 * 1024;
const SCAN_CHUNK_BYTES: usize = 256 * 1024;

pub fn collect_jre_usage() -> JreUsageInfo {
    collect_jre_usage_from_dir(Path::new(JRE_USAGE_DIR))
}

pub fn collect_jre_usage_from_dir(dir: &Path) -> JreUsageInfo {
    let Ok(meta) = fs::metadata(dir) else {
        return JreUsageInfo {
            exists: false,
            mtime_utc: None,
            files: Vec::new(),
        };
    };
    if !meta.is_dir() {
        return JreUsageInfo {
            exists: false,
            mtime_utc: None,
            files: Vec::new(),
        };
    }

    let mtime_utc: Option<DateTime<Utc>> = meta.modified().ok().map(Into::into);
    let mut entries_with_mtime: Vec<(PathBuf, String, u64, Option<DateTime<Utc>>)> = Vec::new();

    if let Ok(read_dir) = fs::read_dir(dir) {
        for entry in read_dir.flatten() {
            let path = entry.path();
            if !path.is_file() || privacy::assert_safe_read_path(&path).is_err() {
                continue;
            }
            let Ok(fmeta) = entry.metadata() else {
                continue;
            };
            let Some(name) = path
                .file_name()
                .and_then(|s| s.to_str())
                .map(ToOwned::to_owned)
            else {
                continue;
            };
            entries_with_mtime.push((
                path,
                name,
                fmeta.len(),
                fmeta.modified().ok().map(Into::into),
            ));
        }
    }

    entries_with_mtime.sort_by(|a, b| b.3.cmp(&a.3).then_with(|| a.1.cmp(&b.1)));
    entries_with_mtime.truncate(MAX_JRE_USAGE_FILES);

    let mut files = Vec::with_capacity(entries_with_mtime.len());
    for (path, file_name, size_bytes, fmtime) in entries_with_mtime {
        let mut lines = Vec::new();
        if let Ok(file) = File::open(&path) {
            let mut raw = Vec::new();
            if file
                .take(MAX_JRE_USAGE_FILE_BYTES)
                .read_to_end(&mut raw)
                .is_ok()
            {
                let text = String::from_utf8_lossy(&raw);
                for line in text.lines() {
                    let trimmed = line.trim();
                    if !trimmed.is_empty() {
                        lines.push(privacy::redact_command_line(trimmed));
                        if lines.len() >= MAX_JRE_USAGE_LINES_PER_FILE {
                            break;
                        }
                    }
                }
            }
        }
        files.push(JreUsageFile {
            file_name,
            size_bytes,
            mtime_utc: fmtime,
            lines,
        });
    }

    JreUsageInfo {
        exists: true,
        mtime_utc,
        files,
    }
}

pub fn collect_shell_history() -> ShellHistoryInfo {
    let Some(appdata) = std::env::var("APPDATA").ok() else {
        return ShellHistoryInfo::default();
    };
    let path = PathBuf::from(appdata)
        .join("Microsoft")
        .join("Windows")
        .join("PowerShell")
        .join("PSReadLine")
        .join("ConsoleHost_history.txt");
    collect_shell_history_from_path(&path)
}

pub fn collect_shell_history_from_path(path: &Path) -> ShellHistoryInfo {
    let Ok(meta) = fs::metadata(path) else {
        return ShellHistoryInfo {
            exists: false,
            path: Some(path.to_string_lossy().into_owned()),
            mtime_utc: None,
            size_bytes: None,
            lines: Vec::new(),
        };
    };
    if !meta.is_file() {
        return ShellHistoryInfo {
            exists: false,
            path: Some(path.to_string_lossy().into_owned()),
            mtime_utc: None,
            size_bytes: None,
            lines: Vec::new(),
        };
    }

    let size_bytes = meta.len();
    let mtime_utc: Option<DateTime<Utc>> = meta.modified().ok().map(Into::into);
    let mut lines = Vec::new();

    if let Ok(mut file) = File::open(path) {
        if size_bytes > MAX_SHELL_HISTORY_READ_BYTES {
            let _ = file.seek(SeekFrom::End(-(MAX_SHELL_HISTORY_READ_BYTES as i64)));
        }
        let mut raw = Vec::new();
        if file
            .take(MAX_SHELL_HISTORY_READ_BYTES)
            .read_to_end(&mut raw)
            .is_ok()
        {
            let text = String::from_utf8_lossy(&raw);
            let all_non_empty: Vec<&str> = text
                .lines()
                .map(str::trim_end)
                .filter(|l| !l.trim().is_empty())
                .collect();
            let start = all_non_empty.len().saturating_sub(MAX_SHELL_HISTORY_LINES);
            for line in &all_non_empty[start..] {
                lines.push(privacy::redact_shell_line(line));
            }
        }
    }

    ShellHistoryInfo {
        exists: true,
        path: Some(path.to_string_lossy().into_owned()),
        mtime_utc,
        size_bytes: Some(size_bytes),
        lines,
    }
}

pub fn enable_debug_privilege() -> bool {
    let mut token = HANDLE::default();
    if unsafe {
        OpenProcessToken(
            GetCurrentProcess(),
            TOKEN_ADJUST_PRIVILEGES | TOKEN_QUERY,
            &mut token,
        )
    }
    .is_err()
    {
        return false;
    }
    let _guard = OwnedHandle(token);

    let priv_name = to_wide("SeDebugPrivilege");
    let mut luid = LUID::default();
    if unsafe { LookupPrivilegeValueW(None, PCWSTR(priv_name.as_ptr()), &mut luid) }.is_err() {
        return false;
    }

    let tp = TOKEN_PRIVILEGES {
        PrivilegeCount: 1,
        Privileges: [LUID_AND_ATTRIBUTES {
            Luid: luid,
            Attributes: SE_PRIVILEGE_ENABLED,
        }],
    };

    unsafe { AdjustTokenPrivileges(token, false, Some(&tp), 0, None, None) }.is_ok()
}

pub fn collect_service_strings(services: &[WindowsServiceInfo]) -> ServiceStringsInfo {
    let _ = enable_debug_privilege();

    let dps_pid = services
        .iter()
        .find(|s| s.name.eq_ignore_ascii_case("DPS"))
        .and_then(|s| s.pid);
    let pca_pid = services
        .iter()
        .find(|s| s.name.eq_ignore_ascii_case("PcaSvc"))
        .and_then(|s| s.pid);

    let overall_deadline = Instant::now() + SERVICE_SCAN_BUDGET;
    let dps_limit = MAX_SERVICE_STRINGS_TOTAL / 2;

    let dps_entries = match dps_pid {
        Some(pid) => {
            let dps_deadline = (Instant::now() + Duration::from_millis(1500)).min(overall_deadline);
            scan_service_memory(pid, dps_deadline, dps_limit, extract_dps_entries_from_bytes)
        }
        None => Vec::new(),
    };

    let remaining = MAX_SERVICE_STRINGS_TOTAL.saturating_sub(dps_entries.len());
    let pcasvc_paths = match pca_pid {
        Some(pid) if remaining > 0 && Instant::now() < overall_deadline => scan_service_memory(
            pid,
            overall_deadline,
            remaining,
            extract_pcasvc_paths_from_bytes,
        ),
        _ => Vec::new(),
    };

    ServiceStringsInfo {
        dps_entries,
        pcasvc_paths,
    }
}

fn scan_service_memory<F>(
    pid: u32,
    deadline: Instant,
    max_entries: usize,
    extractor: F,
) -> Vec<String>
where
    F: Fn(&[u8], usize, &mut BTreeSet<String>),
{
    let Ok(handle) =
        (unsafe { OpenProcess(PROCESS_VM_READ | PROCESS_QUERY_INFORMATION, false, pid) })
    else {
        return Vec::new();
    };
    let _guard = OwnedHandle(handle);

    let mut found = BTreeSet::new();
    let mut addr = 0usize;
    let mut chunk_buf = vec![0u8; SCAN_CHUNK_BYTES];

    while Instant::now() < deadline && found.len() < max_entries {
        let mut mbi = MEMORY_BASIC_INFORMATION::default();
        let queried = unsafe {
            VirtualQueryEx(
                handle,
                Some(addr as *const c_void),
                &mut mbi,
                size_of::<MEMORY_BASIC_INFORMATION>(),
            )
        };
        if queried == 0 || mbi.RegionSize == 0 {
            break;
        }

        let base = mbi.BaseAddress as usize;
        let Some(next) = base.checked_add(mbi.RegionSize) else {
            break;
        };
        if next <= addr {
            break;
        }
        addr = next;

        if mbi.State != MEM_COMMIT || !is_readable_protect(mbi.Protect) {
            continue;
        }

        let region_limit = mbi.RegionSize.min(MAX_REGION_SCAN_BYTES);
        let mut offset = 0usize;

        while offset < region_limit && Instant::now() < deadline && found.len() < max_entries {
            let to_read = (region_limit - offset).min(chunk_buf.len());
            let mut bytes_read = 0usize;
            let ok = unsafe {
                ReadProcessMemory(
                    handle,
                    (base + offset) as *const c_void,
                    chunk_buf.as_mut_ptr() as *mut c_void,
                    to_read,
                    Some(&mut bytes_read),
                )
                .is_ok()
            };
            if ok && bytes_read > 0 {
                extractor(&chunk_buf[..bytes_read], max_entries, &mut found);
            }
            offset += to_read;
        }
    }

    found.into_iter().collect()
}

fn is_readable_protect(protect: PAGE_PROTECTION_FLAGS) -> bool {
    if (protect.0 & (PAGE_GUARD.0 | PAGE_NOACCESS.0)) != 0 || protect.0 == 0 {
        return false;
    }
    let base = protect.0 & 0xFF;
    base == PAGE_READONLY.0
        || base == PAGE_READWRITE.0
        || base == PAGE_WRITECOPY.0
        || base == PAGE_EXECUTE_READ.0
        || base == PAGE_EXECUTE_READWRITE.0
        || base == PAGE_EXECUTE_WRITECOPY.0
}

pub fn extract_dps_entries_from_bytes(buf: &[u8], max_entries: usize, out: &mut BTreeSet<String>) {
    for_each_ascii_run(buf, |run| {
        if out.len() >= max_entries {
            return;
        }
        extract_dps_from_str(run, max_entries, out);
    });
    for_each_utf16le_run(buf, |run| {
        if out.len() >= max_entries {
            return;
        }
        extract_dps_from_str(&run, max_entries, out);
    });
}

fn extract_dps_from_str(s: &str, max_entries: usize, out: &mut BTreeSet<String>) {
    let mut rest = s;
    while let Some(pos) = rest.find("!!") {
        if out.len() >= max_entries {
            return;
        }
        let cand = &rest[pos..];
        let end = cand
            .find(|c: char| c.is_control() || c == '\0' || c == '"' || c == '\'')
            .unwrap_or(cand.len())
            .min(256);
        let token = cand[..end].trim();
        if let Some(after_bangs) = token.strip_prefix("!!")
            && let Some((file_part, ts_part)) = after_bangs.split_once('!')
            && !file_part.is_empty()
            && file_part.len() <= 160
            && !file_part.contains(' ')
            && ts_part.len() >= 4
            && !privacy::is_forbidden_path(Path::new(file_part))
        {
            out.insert(token.to_string());
        }
        rest = &rest[pos + 1..];
    }
}

pub fn extract_pcasvc_paths_from_bytes(
    buf: &[u8],
    max_entries: usize,
    out: &mut BTreeSet<String>,
) {
    for_each_ascii_run(buf, |run| {
        if out.len() >= max_entries {
            return;
        }
        extract_win_paths_from_str(run, max_entries, out);
    });
    for_each_utf16le_run(buf, |run| {
        if out.len() >= max_entries {
            return;
        }
        extract_win_paths_from_str(&run, max_entries, out);
    });
}

fn extract_win_paths_from_str(s: &str, max_entries: usize, out: &mut BTreeSet<String>) {
    let bytes = s.as_bytes();
    let mut i = 0usize;
    while i + 6 < bytes.len() {
        if out.len() >= max_entries {
            return;
        }
        let is_drive_start = bytes[i].is_ascii_alphabetic()
            && bytes[i + 1] == b':'
            && bytes[i + 2] == b'\\'
            && (i == 0 || !bytes[i - 1].is_ascii_alphanumeric());

        if is_drive_start {
            let tail = &s[i..];
            if let Some(path) = slice_watched_binary_path(tail) {
                if !privacy::is_forbidden_path(Path::new(path)) {
                    out.insert(path.to_string());
                }
                i += path.len();
                continue;
            }
        }
        i += 1;
    }
}

fn slice_watched_binary_path(tail: &str) -> Option<&str> {
    let max_end = tail
        .find(['\0', '\r', '\n', '"', '<', '>', '|', '*', '?'])
        .unwrap_or(tail.len())
        .min(320);
    let window = &tail[..max_end];
    let lower = window.to_ascii_lowercase();

    let mut best_end: Option<usize> = None;
    for ext in [".exe", ".dll", ".jar"] {
        let mut search_from = 0usize;
        while let Some(rel) = lower[search_from..].find(ext) {
            let end_idx = search_from + rel + ext.len();
            let boundary_ok = lower
                .as_bytes()
                .get(end_idx)
                .is_none_or(|b| !b.is_ascii_alphanumeric() && *b != b'_' && *b != b'-');
            if boundary_ok {
                best_end = Some(best_end.map_or(end_idx, |prev| prev.min(end_idx)));
                break;
            }
            search_from = end_idx;
        }
    }

    let end = best_end?;
    let candidate = window[..end].trim();
    if candidate.len() >= 7 {
        Some(candidate)
    } else {
        None
    }
}

fn for_each_ascii_run<F: FnMut(&str)>(buf: &[u8], mut f: F) {
    let mut start = None;
    for (i, &b) in buf.iter().enumerate() {
        let printable = (0x20..=0x7E).contains(&b);
        if printable {
            if start.is_none() {
                start = Some(i);
            }
        } else if let Some(s) = start.take()
            && i - s >= 8
            && let Ok(text) = std::str::from_utf8(&buf[s..i])
        {
            f(text);
        }
    }
    if let Some(s) = start
        && buf.len() - s >= 8
        && let Ok(text) = std::str::from_utf8(&buf[s..])
    {
        f(text);
    }
}

fn for_each_utf16le_run<F: FnMut(String)>(buf: &[u8], mut f: F) {
    let mut units = Vec::new();
    for start_offset in 0..=1 {
        let mut i = start_offset;
        units.clear();
        while i + 1 < buf.len() {
            let ch = u16::from_le_bytes([buf[i], buf[i + 1]]);
            if (0x20..=0x7E).contains(&ch) {
                units.push(ch);
            } else {
                if units.len() >= 8 {
                    f(String::from_utf16_lossy(&units));
                }
                units.clear();
            }
            i += 2;
        }
        if units.len() >= 8 {
            f(String::from_utf16_lossy(&units));
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn collects_jre_usage_dir_and_redacts_lines() {
        let base = std::env::temp_dir().join(format!("mc_triage_jre_test_{}", std::process::id()));
        let _ = fs::remove_dir_all(&base);
        fs::create_dir_all(&base).unwrap();
        fs::write(
            base.join("1234.timestamp"),
            "javaw.exe --accessToken secret123 --username Player1\n",
        )
        .unwrap();

        let info = collect_jre_usage_from_dir(&base);
        let _ = fs::remove_dir_all(&base);

        assert!(info.exists);
        assert!(info.mtime_utc.is_some());
        assert_eq!(info.files.len(), 1);
        assert_eq!(info.files[0].file_name, "1234.timestamp");
        assert!(!info.files[0].lines[0].contains("secret123"));
        assert!(info.files[0].lines[0].contains("--username Player1"));
    }

    #[test]
    fn collects_last_200_shell_history_lines_with_redaction() {
        let path =
            std::env::temp_dir().join(format!("mc_triage_ps_hist_{}.txt", std::process::id()));
        let mut content = String::new();
        for i in 0..250 {
            content.push_str(&format!("echo line_{i}\n"));
        }
        content.push_str("$env:API_TOKEN = \"top_secret_val\"\n");
        fs::write(&path, &content).unwrap();

        let hist = collect_shell_history_from_path(&path);
        let _ = fs::remove_file(&path);

        assert!(hist.exists);
        assert!(hist.size_bytes.unwrap() > 0);
        assert_eq!(hist.lines.len(), 200);
        assert_eq!(hist.lines[0], "echo line_51");
        assert!(!hist.lines.last().unwrap().contains("top_secret_val"));
        assert!(hist.lines.last().unwrap().contains("[REDACTED]"));
    }

    #[test]
    fn extracts_dps_and_pcasvc_strings_from_ascii_and_utf16() {
        let mut buf = Vec::new();
        buf.extend_from_slice(b"noise\0!!javaw.exe!2026/12/14:18:05:11!0!\0");
        for u in "!!loader.exe!2026/12/14:17:59:00!0!".encode_utf16() {
            buf.extend_from_slice(&u.to_le_bytes());
        }
        buf.extend_from_slice(&[0, 0]);
        buf.extend_from_slice(br#"junk C:\Users\Test\Downloads\tool.exe more"#);
        buf.extend_from_slice(&[0, 0]);
        for u in r"D:\Games\mods\extra.jar".encode_utf16() {
            buf.extend_from_slice(&u.to_le_bytes());
        }
        buf.extend_from_slice(&[0, 0]);

        let mut dps = BTreeSet::new();
        extract_dps_entries_from_bytes(&buf, 100, &mut dps);
        assert!(dps.contains("!!javaw.exe!2026/12/14:18:05:11!0!"));
        assert!(dps.contains("!!loader.exe!2026/12/14:17:59:00!0!"));

        let mut pca = BTreeSet::new();
        extract_pcasvc_paths_from_bytes(&buf, 100, &mut pca);
        assert!(pca.contains(r"C:\Users\Test\Downloads\tool.exe"));
        assert!(pca.contains(r"D:\Games\mods\extra.jar"));
    }
}
