use std::collections::{BTreeSet, HashMap};
use std::ffi::c_void;
use std::mem::size_of;
use std::path::{Path, PathBuf};
use std::time::{Duration, Instant};

use chrono::{DateTime, Utc};
use windows::Win32::Foundation::{ERROR_ACCESS_DENIED, ERROR_HANDLE_EOF, HANDLE};
use windows::Win32::Storage::FileSystem::{
    CreateFileW, FILE_ATTRIBUTE_NORMAL, FILE_FLAG_BACKUP_SEMANTICS, FILE_ID_DESCRIPTOR,
    FILE_ID_DESCRIPTOR_0, FILE_NAME_NORMALIZED, FILE_READ_ATTRIBUTES, FILE_SHARE_DELETE,
    FILE_SHARE_READ, FILE_SHARE_WRITE, FileIdType, GetFinalPathNameByHandleW, OPEN_EXISTING,
    OpenFileById, SYNCHRONIZE,
};
use windows::Win32::System::IO::DeviceIoControl;
use windows::Win32::System::Ioctl::{
    FSCTL_QUERY_USN_JOURNAL, FSCTL_READ_USN_JOURNAL, READ_USN_JOURNAL_DATA_V0, USN_JOURNAL_DATA_V0,
    USN_REASON_FILE_CREATE, USN_REASON_FILE_DELETE, USN_REASON_RENAME_NEW_NAME,
    USN_REASON_RENAME_OLD_NAME,
};
use windows::core::PCWSTR;

use crate::platform::windows::{OwnedHandle, filetime_u64_to_utc, to_wide};
use crate::privacy;
use crate::schema::{CollectorStatus, UsnRecentEvent};

const GENERIC_READ_ACCESS: u32 = 0x8000_0000;
const USN_READ_BUDGET: Duration = Duration::from_millis(1500);
const USN_WINDOW_MINUTES: i64 = 30;
const MAX_USN_EVENTS: usize = 200;
const USN_READ_BUF_SIZE: usize = 64 * 1024;

const WATCHED_REASONS: u32 = USN_REASON_FILE_CREATE
    | USN_REASON_FILE_DELETE
    | USN_REASON_RENAME_OLD_NAME
    | USN_REASON_RENAME_NEW_NAME;

const WATCHED_EXTS: &[&str] = &[
    ".jar", ".dll", ".exe", ".pf", ".zip", ".bat", ".ps1", ".vbs", ".scr",
];

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ParsedUsnRecord {
    pub parent_frn: u64,
    pub timestamp_utc: DateTime<Utc>,
    pub reason: u32,
    pub file_name: String,
}

pub fn collect_recent_usn_events(
    game_dirs: &[PathBuf],
) -> (Vec<UsnRecentEvent>, CollectorStatus, Option<String>) {
    let mut drives = BTreeSet::new();
    drives.insert('C');
    for dir in game_dirs {
        if let Some(letter) = extract_drive_letter(dir) {
            drives.insert(letter);
        }
    }

    let deadline = Instant::now() + USN_READ_BUDGET;
    let cutoff = Utc::now() - chrono::Duration::minutes(USN_WINDOW_MINUTES);
    let mut events = Vec::new();
    let mut any_ok = false;
    let mut any_denied = false;
    let mut any_err = false;
    let mut last_err: Option<String> = None;

    for drive in drives {
        if Instant::now() >= deadline {
            break;
        }
        match read_volume_tail(drive, cutoff, deadline, &mut events) {
            Ok(()) => any_ok = true,
            Err((CollectorStatus::PermissionDenied, msg)) => {
                any_denied = true;
                last_err = Some(msg);
            }
            Err((CollectorStatus::Error, msg)) => {
                any_err = true;
                last_err = Some(msg);
            }
            Err((_, msg)) => {
                last_err = Some(msg);
            }
        }
    }

    let mut events = deduplicate_usn_events(events);
    events.truncate(MAX_USN_EVENTS);

    let status = if any_ok {
        CollectorStatus::Ok
    } else if any_denied {
        CollectorStatus::PermissionDenied
    } else if any_err {
        CollectorStatus::Error
    } else {
        CollectorStatus::Unavailable
    };

    (events, status, last_err)
}

fn read_volume_tail(
    drive: char,
    cutoff: DateTime<Utc>,
    deadline: Instant,
    out: &mut Vec<UsnRecentEvent>,
) -> Result<(), (CollectorStatus, String)> {
    let volume = format!("{drive}:");
    let dev_path = to_wide(&format!(r"\\.\{drive}:"));

    let handle = unsafe {
        CreateFileW(
            PCWSTR(dev_path.as_ptr()),
            GENERIC_READ_ACCESS,
            FILE_SHARE_READ | FILE_SHARE_WRITE | FILE_SHARE_DELETE,
            None,
            OPEN_EXISTING,
            FILE_ATTRIBUTE_NORMAL,
            None,
        )
    }
    .map_err(|e| {
        let status = if e.code() == ERROR_ACCESS_DENIED.to_hresult() {
            CollectorStatus::PermissionDenied
        } else {
            CollectorStatus::Error
        };
        (status, format!("{volume}: {e}"))
    })?;
    let _guard = OwnedHandle(handle);

    let mut journal = USN_JOURNAL_DATA_V0::default();
    let mut returned = 0u32;
    unsafe {
        DeviceIoControl(
            handle,
            FSCTL_QUERY_USN_JOURNAL,
            None,
            0,
            Some(&mut journal as *mut _ as *mut c_void),
            size_of::<USN_JOURNAL_DATA_V0>() as u32,
            Some(&mut returned),
            None,
        )
    }
    .map_err(|e| (CollectorStatus::Unavailable, format!("{volume}: {e}")))?;

    let mut current_usn = journal.FirstUsn;
    let mut read_buf = vec![0u8; USN_READ_BUF_SIZE];
    let mut parent_cache: HashMap<u64, Option<String>> = HashMap::new();

    while Instant::now() < deadline && current_usn < journal.NextUsn {
        let mut req = READ_USN_JOURNAL_DATA_V0 {
            StartUsn: current_usn,
            ReasonMask: WATCHED_REASONS,
            ReturnOnlyOnClose: 0,
            Timeout: 0,
            BytesToWaitFor: 0,
            UsnJournalID: journal.UsnJournalID,
        };

        let mut bytes_returned = 0u32;
        if let Err(e) = unsafe {
            DeviceIoControl(
                handle,
                FSCTL_READ_USN_JOURNAL,
                Some(&mut req as *mut _ as *mut c_void),
                size_of::<READ_USN_JOURNAL_DATA_V0>() as u32,
                Some(read_buf.as_mut_ptr() as *mut c_void),
                read_buf.len() as u32,
                Some(&mut bytes_returned),
                None,
            )
        } {
            if e.code() == ERROR_HANDLE_EOF.to_hresult() {
                break;
            }
            return Err((
                CollectorStatus::Error,
                format!("{volume}: FSCTL_READ_USN_JOURNAL: {e}"),
            ));
        }

        if bytes_returned <= 8 {
            break;
        }

        let slice = &read_buf[..bytes_returned as usize];
        let next_usn = i64::from_le_bytes(slice[0..8].try_into().unwrap());
        if next_usn <= current_usn {
            break;
        }
        current_usn = next_usn;

        for rec in parse_usn_record_v2_buffer(&slice[8..]) {
            if rec.timestamp_utc < cutoff || (rec.reason & WATCHED_REASONS) == 0 {
                continue;
            }
            let lower = rec.file_name.to_ascii_lowercase();
            let watched_ext = WATCHED_EXTS.iter().any(|ext| lower.ends_with(ext));
            let maybe_jre_usage =
                lower == ".oracle_jre_usage" || lower.ends_with(".timestamp");
            if !watched_ext && !maybe_jre_usage {
                continue;
            }

            let parent_dir = parent_cache
                .entry(rec.parent_frn)
                .or_insert_with(|| resolve_parent_dir(handle, rec.parent_frn))
                .clone();

            let full_path = parent_dir.map(|dir| {
                if dir.ends_with('\\') {
                    format!("{dir}{}", rec.file_name)
                } else {
                    format!("{dir}\\{}", rec.file_name)
                }
            });

            if !watched_ext {
                let in_jre_usage = full_path
                    .as_deref()
                    .unwrap_or(&rec.file_name)
                    .to_ascii_lowercase()
                    .contains(".oracle_jre_usage");
                if !in_jre_usage {
                    continue;
                }
            }

            let check_path = full_path.as_deref().unwrap_or(&rec.file_name);
            if privacy::is_forbidden_path(Path::new(check_path)) {
                continue;
            }

            out.push(UsnRecentEvent {
                timestamp_utc: rec.timestamp_utc,
                volume: volume.clone(),
                file_name: rec.file_name,
                full_path,
                reasons: reason_names(rec.reason),
            });
        }
    }

    Ok(())
}

pub fn deduplicate_usn_events(mut events: Vec<UsnRecentEvent>) -> Vec<UsnRecentEvent> {
    events.sort_by_key(|e| e.timestamp_utc);

    let window = chrono::Duration::seconds(1);
    let mut last_seen: HashMap<(String, String, Vec<String>), DateTime<Utc>> = HashMap::new();
    let mut deduped = Vec::with_capacity(events.len());

    for ev in events {
        let path_key = ev
            .full_path
            .as_deref()
            .unwrap_or(&ev.file_name)
            .to_ascii_lowercase();
        let key = (ev.volume.to_ascii_lowercase(), path_key, ev.reasons.clone());

        if let Some(&prev_ts) = last_seen.get(&key)
            && (ev.timestamp_utc - prev_ts) <= window
        {
            continue;
        }

        last_seen.insert(key, ev.timestamp_utc);
        deduped.push(ev);
    }

    deduped.sort_by(|a, b| b.timestamp_utc.cmp(&a.timestamp_utc));
    deduped
}

fn resolve_parent_dir(vol_handle: HANDLE, parent_frn: u64) -> Option<String> {
    let desc = FILE_ID_DESCRIPTOR {
        dwSize: size_of::<FILE_ID_DESCRIPTOR>() as u32,
        Type: FileIdType,
        Anonymous: FILE_ID_DESCRIPTOR_0 {
            FileId: parent_frn as i64,
        },
    };

    let dir_handle = unsafe {
        OpenFileById(
            vol_handle,
            &desc,
            FILE_READ_ATTRIBUTES.0 | SYNCHRONIZE.0,
            FILE_SHARE_READ | FILE_SHARE_WRITE | FILE_SHARE_DELETE,
            None,
            FILE_FLAG_BACKUP_SEMANTICS,
        )
    }
    .ok()?;
    let _guard = OwnedHandle(dir_handle);

    let mut path_buf = vec![0u16; 1024];
    let mut len =
        unsafe { GetFinalPathNameByHandleW(dir_handle, &mut path_buf, FILE_NAME_NORMALIZED) };
    if len == 0 {
        return None;
    }
    if (len as usize) >= path_buf.len() {
        path_buf.resize((len as usize) + 1, 0);
        len = unsafe { GetFinalPathNameByHandleW(dir_handle, &mut path_buf, FILE_NAME_NORMALIZED) };
        if len == 0 || (len as usize) >= path_buf.len() {
            return None;
        }
    }

    let raw = String::from_utf16_lossy(&path_buf[..len as usize]);
    let clean = if let Some(unc) = raw.strip_prefix(r"\\?\UNC\") {
        format!(r"\\{unc}")
    } else {
        raw.strip_prefix(r"\\?\").unwrap_or(&raw).to_string()
    };
    Some(clean)
}

pub fn parse_usn_record_v2_buffer(buf: &[u8]) -> Vec<ParsedUsnRecord> {
    let mut out = Vec::new();
    let mut offset = 0usize;

    while offset + 60 <= buf.len() {
        let record_len = u32::from_le_bytes(buf[offset..offset + 4].try_into().unwrap()) as usize;
        if record_len < 60 {
            break;
        }
        let Some(record_end) = offset.checked_add(record_len) else {
            break;
        };
        if record_end > buf.len() {
            break;
        }

        let rec = &buf[offset..record_end];
        offset = record_end;

        let major_ver = u16::from_le_bytes(rec[4..6].try_into().unwrap());
        if major_ver != 2 {
            continue;
        }

        let parent_frn = u64::from_le_bytes(rec[16..24].try_into().unwrap());
        let ts_raw = i64::from_le_bytes(rec[32..40].try_into().unwrap());
        let reason = u32::from_le_bytes(rec[40..44].try_into().unwrap());
        let name_len = u16::from_le_bytes(rec[56..58].try_into().unwrap()) as usize;
        let name_off = u16::from_le_bytes(rec[58..60].try_into().unwrap()) as usize;

        if name_len == 0 || name_len % 2 != 0 {
            continue;
        }
        let Some(name_end) = name_off.checked_add(name_len) else {
            continue;
        };
        if name_end > rec.len() {
            continue;
        }

        let Some(timestamp_utc) = filetime_u64_to_utc(ts_raw as u64) else {
            continue;
        };

        let units: Vec<u16> = rec[name_off..name_end]
            .chunks_exact(2)
            .map(|c| u16::from_le_bytes([c[0], c[1]]))
            .collect();
        let file_name = String::from_utf16_lossy(&units);

        out.push(ParsedUsnRecord {
            parent_frn,
            timestamp_utc,
            reason,
            file_name,
        });
    }

    out
}

fn reason_names(reason: u32) -> Vec<String> {
    let mut out = Vec::new();
    if (reason & USN_REASON_FILE_CREATE) != 0 {
        out.push("FILE_CREATE".to_string());
    }
    if (reason & USN_REASON_FILE_DELETE) != 0 {
        out.push("FILE_DELETE".to_string());
    }
    if (reason & USN_REASON_RENAME_OLD_NAME) != 0 {
        out.push("RENAME_OLD_NAME".to_string());
    }
    if (reason & USN_REASON_RENAME_NEW_NAME) != 0 {
        out.push("RENAME_NEW_NAME".to_string());
    }
    out
}

fn extract_drive_letter(path: &Path) -> Option<char> {
    let s = path.to_string_lossy();
    let trimmed = s.strip_prefix(r"\\?\").unwrap_or(&s);
    let mut chars = trimmed.chars();
    let first = chars.next()?;
    let second = chars.next()?;
    if first.is_ascii_alphabetic() && second == ':' {
        Some(first.to_ascii_uppercase())
    } else {
        None
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::platform::windows::WINDOWS_TO_UNIX_EPOCH_TICKS;

    fn build_usn_v2_record(parent_frn: u64, unix_secs: u64, reason: u32, name: &str) -> Vec<u8> {
        let name_u16: Vec<u16> = name.encode_utf16().collect();
        let name_bytes_len = name_u16.len() * 2;
        let raw_len = 60 + name_bytes_len;
        let aligned_len = (raw_len + 7) & !7;

        let mut rec = vec![0u8; aligned_len];
        rec[0..4].copy_from_slice(&(aligned_len as u32).to_le_bytes());
        rec[4..6].copy_from_slice(&2u16.to_le_bytes());
        rec[16..24].copy_from_slice(&parent_frn.to_le_bytes());
        let ticks = WINDOWS_TO_UNIX_EPOCH_TICKS + unix_secs * 10_000_000;
        rec[32..40].copy_from_slice(&(ticks as i64).to_le_bytes());
        rec[40..44].copy_from_slice(&reason.to_le_bytes());
        rec[56..58].copy_from_slice(&(name_bytes_len as u16).to_le_bytes());
        rec[58..60].copy_from_slice(&60u16.to_le_bytes());
        for (i, u) in name_u16.iter().enumerate() {
            rec[60 + i * 2..60 + i * 2 + 2].copy_from_slice(&u.to_le_bytes());
        }
        rec
    }

    #[test]
    fn parses_usn_v2_records_and_stops_on_corrupt_length() {
        let mut buf = Vec::new();
        buf.extend(build_usn_v2_record(
            42,
            1_765_627_200,
            USN_REASON_FILE_CREATE,
            "injector.dll",
        ));
        buf.extend(build_usn_v2_record(
            42,
            1_765_627_260,
            USN_REASON_FILE_DELETE,
            "cheat.jar",
        ));
        let mut bad = vec![0u8; 64];
        bad[0..4].copy_from_slice(&9999u32.to_le_bytes());
        buf.extend(bad);

        let parsed = parse_usn_record_v2_buffer(&buf);
        assert_eq!(parsed.len(), 2);
        assert_eq!(parsed[0].file_name, "injector.dll");
        assert_eq!(parsed[0].reason, USN_REASON_FILE_CREATE);
        assert_eq!(parsed[1].file_name, "cheat.jar");
        assert_eq!(parsed[1].reason, USN_REASON_FILE_DELETE);
        assert_eq!(parsed[1].parent_frn, 42);
    }

    #[test]
    fn deduplicates_usn_events_within_one_second_per_path_and_action() {
        let base = DateTime::from_timestamp(1_765_627_200, 0).unwrap();
        let ev = |ms_off: i64, path: &str, reasons: &[&str]| UsnRecentEvent {
            timestamp_utc: base + chrono::Duration::milliseconds(ms_off),
            volume: "C:".to_string(),
            file_name: "mod.jar".to_string(),
            full_path: Some(path.to_string()),
            reasons: reasons.iter().map(|s| (*s).to_string()).collect(),
        };

        let raw = vec![
            ev(100, r"C:\Users\P\mods\mod.jar", &["FILE_CREATE"]),
            ev(250, r"C:\Users\P\mods\mod.jar", &["FILE_CREATE"]),
            ev(900, r"C:\Users\P\mods\mod.jar", &["FILE_CREATE"]),
            ev(500, r"C:\Users\P\mods\mod.jar", &["FILE_DELETE"]),
            ev(1_500, r"C:\Users\P\mods\mod.jar", &["FILE_CREATE"]),
        ];

        let deduped = deduplicate_usn_events(raw);
        assert_eq!(deduped.len(), 3);
        assert_eq!(
            deduped[0].timestamp_utc,
            base + chrono::Duration::milliseconds(1_500)
        );
        assert_eq!(deduped[0].reasons, vec!["FILE_CREATE"]);
        assert_eq!(
            deduped[1].timestamp_utc,
            base + chrono::Duration::milliseconds(500)
        );
        assert_eq!(deduped[1].reasons, vec!["FILE_DELETE"]);
        assert_eq!(
            deduped[2].timestamp_utc,
            base + chrono::Duration::milliseconds(100)
        );
        assert_eq!(deduped[2].reasons, vec!["FILE_CREATE"]);
    }
}
