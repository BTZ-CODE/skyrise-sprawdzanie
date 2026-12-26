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
pub const MAX_USN_EVENTS: usize = 300;
const USN_READ_BUF_SIZE: usize = 64 * 1024;
const MAX_FRN_WALK_DEPTH: usize = 64;
const DELETED_ROOT_PREFIX: &str = "<deleted>";

const WATCHED_REASONS: u32 = USN_REASON_FILE_CREATE
    | USN_REASON_FILE_DELETE
    | USN_REASON_RENAME_OLD_NAME
    | USN_REASON_RENAME_NEW_NAME;

const WATCHED_EXTS: &[&str] = &[
    ".jar", ".dll", ".exe", ".pf", ".zip", ".bat", ".ps1", ".vbs", ".scr",
];

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ParsedUsnRecord {
    pub file_frn: u64,
    pub parent_frn: u64,
    pub timestamp_utc: DateTime<Utc>,
    pub reason: u32,
    pub file_name: String,
}

#[derive(Debug, Clone)]
struct FrnEntry {
    parent_frn: u64,
    name: String,
}

#[derive(Debug, Clone)]
struct PendingRename {
    timestamp_utc: DateTime<Utc>,
    parent_frn: u64,
    reason: u32,
    file_name: String,
}

#[derive(Debug, Clone)]
enum DeferredUsnEvent {
    PairedRename {
        old: PendingRename,
        new: ParsedUsnRecord,
    },
    Single {
        rec: ParsedUsnRecord,
        set_old_path: bool,
        set_new_path: bool,
    },
}

struct FrnPathResolver<'a, F> {
    frn_map: &'a HashMap<u64, FrnEntry>,
    resolve_disk_dir: &'a mut F,
    disk_cache: HashMap<u64, Option<String>>,
    resolved_cache: HashMap<u64, Option<String>>,
}

impl<'a, F> FrnPathResolver<'a, F>
where
    F: FnMut(u64) -> Option<String>,
{
    fn new(frn_map: &'a HashMap<u64, FrnEntry>, resolve_disk_dir: &'a mut F) -> Self {
        Self {
            frn_map,
            resolve_disk_dir,
            disk_cache: HashMap::new(),
            resolved_cache: HashMap::new(),
        }
    }

    fn lookup_disk(&mut self, frn: u64) -> Option<String> {
        if let Some(cached) = self.disk_cache.get(&frn) {
            return cached.clone();
        }
        let resolved = (self.resolve_disk_dir)(frn);
        self.disk_cache.insert(frn, resolved.clone());
        resolved
    }

    fn resolve_dir(&mut self, target_frn: u64) -> Option<String> {
        if let Some(cached) = self.resolved_cache.get(&target_frn) {
            return cached.clone();
        }

        let resolved = self.resolve_dir_uncached(target_frn);
        self.resolved_cache.insert(target_frn, resolved.clone());
        resolved
    }

    fn resolve_dir_uncached(&mut self, target_frn: u64) -> Option<String> {
        let mut chain: Vec<(u64, &str)> = Vec::new();
        let mut visited: Vec<u64> = Vec::new();
        let mut cur = target_frn;

        while chain.len() < MAX_FRN_WALK_DEPTH {
            if visited.contains(&cur) {
                break;
            }
            let Some(entry) = self.frn_map.get(&cur) else {
                break;
            };
            visited.push(cur);
            chain.push((cur, entry.name.as_str()));
            if entry.parent_frn == cur {
                break;
            }
            cur = entry.parent_frn;
        }

        if !visited.contains(&cur)
            && let Some(base) = self.lookup_disk(cur)
        {
            return Some(join_path_segments(
                &base,
                chain.iter().rev().map(|(_, name)| *name),
            ));
        }

        for idx in (0..chain.len()).rev() {
            let (ancestor_frn, _) = chain[idx];
            if let Some(base) = self.lookup_disk(ancestor_frn) {
                return Some(join_path_segments(
                    &base,
                    chain[..idx].iter().rev().map(|(_, name)| *name),
                ));
            }
        }

        if !chain.is_empty() {
            return Some(join_path_segments(
                DELETED_ROOT_PREFIX,
                chain.iter().rev().map(|(_, name)| *name),
            ));
        }

        None
    }
}

struct VolumeUsnProcessor {
    volume: String,
    cutoff: DateTime<Utc>,
    frn_map: HashMap<u64, FrnEntry>,
    pending_renames: HashMap<u64, PendingRename>,
    deferred_events: Vec<DeferredUsnEvent>,
}

impl VolumeUsnProcessor {
    fn new(volume: String, cutoff: DateTime<Utc>) -> Self {
        Self {
            volume,
            cutoff,
            frn_map: HashMap::new(),
            pending_renames: HashMap::new(),
            deferred_events: Vec::new(),
        }
    }

    fn push_record(&mut self, rec: ParsedUsnRecord) {
        if !rec.file_name.is_empty() {
            self.frn_map.insert(
                rec.file_frn,
                FrnEntry {
                    parent_frn: rec.parent_frn,
                    name: rec.file_name.clone(),
                },
            );
        }

        if rec.timestamp_utc < self.cutoff || (rec.reason & WATCHED_REASONS) == 0 {
            return;
        }

        let is_rename_old = (rec.reason & USN_REASON_RENAME_OLD_NAME) != 0;
        let is_rename_new = (rec.reason & USN_REASON_RENAME_NEW_NAME) != 0;

        if is_rename_old && !is_rename_new {
            let file_frn = rec.file_frn;
            let pending = PendingRename {
                timestamp_utc: rec.timestamp_utc,
                parent_frn: rec.parent_frn,
                reason: rec.reason,
                file_name: rec.file_name,
            };
            if let Some(prev) = self.pending_renames.insert(file_frn, pending) {
                self.queue_standalone_rename_old(file_frn, prev);
            }
            return;
        }

        if is_rename_new {
            if let Some(old) = self.pending_renames.remove(&rec.file_frn) {
                self.queue_paired_rename(old, rec);
            } else {
                self.queue_single_record(rec, false, true);
            }
            return;
        }

        self.queue_single_record(rec, false, false);
    }

    fn queue_paired_rename(&mut self, old: PendingRename, new: ParsedUsnRecord) {
        if !is_watched_name_candidate(&old.file_name) && !is_watched_name_candidate(&new.file_name)
        {
            return;
        }
        self.deferred_events
            .push(DeferredUsnEvent::PairedRename { old, new });
    }

    fn queue_standalone_rename_old(&mut self, file_frn: u64, old: PendingRename) {
        let rec = ParsedUsnRecord {
            file_frn,
            parent_frn: old.parent_frn,
            timestamp_utc: old.timestamp_utc,
            reason: old.reason,
            file_name: old.file_name,
        };
        self.queue_single_record(rec, true, false);
    }

    fn queue_single_record(
        &mut self,
        rec: ParsedUsnRecord,
        set_old_path: bool,
        set_new_path: bool,
    ) {
        if !is_watched_name_candidate(&rec.file_name) {
            return;
        }
        self.deferred_events.push(DeferredUsnEvent::Single {
            rec,
            set_old_path,
            set_new_path,
        });
    }

    fn finish<F>(mut self, resolve_disk_dir: &mut F) -> Vec<UsnRecentEvent>
    where
        F: FnMut(u64) -> Option<String>,
    {
        let remaining: Vec<(u64, PendingRename)> = self.pending_renames.drain().collect();
        for (frn, old) in remaining {
            self.queue_standalone_rename_old(frn, old);
        }

        let mut resolver = FrnPathResolver::new(&self.frn_map, resolve_disk_dir);
        let mut events = Vec::with_capacity(self.deferred_events.len());

        for item in self.deferred_events {
            match item {
                DeferredUsnEvent::PairedRename { old, new } => {
                    if let Some(ev) = emit_paired_rename(&self.volume, old, new, &mut resolver) {
                        events.push(ev);
                    }
                }
                DeferredUsnEvent::Single {
                    rec,
                    set_old_path,
                    set_new_path,
                } => {
                    if let Some(ev) = emit_single_record(
                        &self.volume,
                        rec,
                        set_old_path,
                        set_new_path,
                        &mut resolver,
                    ) {
                        events.push(ev);
                    }
                }
            }
        }

        events
    }
}

fn emit_paired_rename<F>(
    volume: &str,
    old: PendingRename,
    new: ParsedUsnRecord,
    resolver: &mut FrnPathResolver<'_, F>,
) -> Option<UsnRecentEvent>
where
    F: FnMut(u64) -> Option<String>,
{
    let old_full = join_parent_dir(resolver.resolve_dir(old.parent_frn), &old.file_name);
    let new_full = join_parent_dir(resolver.resolve_dir(new.parent_frn), &new.file_name);

    let old_watched = matches_watched_file(&old.file_name, old_full.as_deref());
    let new_watched = matches_watched_file(&new.file_name, new_full.as_deref());
    if !old_watched && !new_watched {
        return None;
    }

    let old_check = old_full.as_deref().unwrap_or(&old.file_name);
    let new_check = new_full.as_deref().unwrap_or(&new.file_name);
    if privacy::is_forbidden_path(Path::new(old_check))
        || privacy::is_forbidden_path(Path::new(new_check))
    {
        return None;
    }

    let old_interesting = old_watched && !is_usn_noise_path(&old.file_name, old_full.as_deref());
    let new_interesting = new_watched && !is_usn_noise_path(&new.file_name, new_full.as_deref());
    if !old_interesting && !new_interesting {
        return None;
    }

    let old_path = old_full.unwrap_or(old.file_name);
    let new_path = new_full.clone().unwrap_or_else(|| new.file_name.clone());

    Some(UsnRecentEvent {
        timestamp_utc: new.timestamp_utc,
        volume: volume.to_string(),
        file_name: new.file_name,
        full_path: new_full,
        reasons: reason_names(old.reason | new.reason),
        old_path: Some(old_path),
        new_path: Some(new_path),
        file_frn: Some(new.file_frn),
    })
}

fn emit_single_record<F>(
    volume: &str,
    rec: ParsedUsnRecord,
    set_old_path: bool,
    set_new_path: bool,
    resolver: &mut FrnPathResolver<'_, F>,
) -> Option<UsnRecentEvent>
where
    F: FnMut(u64) -> Option<String>,
{
    let full_path = join_parent_dir(resolver.resolve_dir(rec.parent_frn), &rec.file_name);
    if !matches_watched_file(&rec.file_name, full_path.as_deref()) {
        return None;
    }

    let check_path = full_path.as_deref().unwrap_or(&rec.file_name);
    if privacy::is_forbidden_path(Path::new(check_path)) {
        return None;
    }

    if is_usn_noise_path(&rec.file_name, full_path.as_deref()) {
        return None;
    }

    let old_path = set_old_path.then(|| full_path.clone().unwrap_or_else(|| rec.file_name.clone()));
    let new_path = set_new_path.then(|| full_path.clone().unwrap_or_else(|| rec.file_name.clone()));

    Some(UsnRecentEvent {
        timestamp_utc: rec.timestamp_utc,
        volume: volume.to_string(),
        file_name: rec.file_name,
        full_path,
        reasons: reason_names(rec.reason),
        old_path,
        new_path,
        file_frn: Some(rec.file_frn),
    })
}

pub fn process_usn_records<F>(
    volume: &str,
    cutoff: DateTime<Utc>,
    records: Vec<ParsedUsnRecord>,
    mut resolve_parent: F,
) -> Vec<UsnRecentEvent>
where
    F: FnMut(u64) -> Option<String>,
{
    let mut proc = VolumeUsnProcessor::new(volume.to_string(), cutoff);
    for rec in records {
        proc.push_record(rec);
    }
    proc.finish(&mut resolve_parent)
}

fn is_watched_name_candidate(file_name: &str) -> bool {
    let lower = file_name.to_ascii_lowercase();
    WATCHED_EXTS.iter().any(|ext| lower.ends_with(ext))
        || lower == ".oracle_jre_usage"
        || lower.ends_with(".timestamp")
}

fn matches_watched_file(file_name: &str, full_path: Option<&str>) -> bool {
    let lower = file_name.to_ascii_lowercase();
    if WATCHED_EXTS.iter().any(|ext| lower.ends_with(ext)) {
        return true;
    }
    if lower == ".oracle_jre_usage" || lower.ends_with(".timestamp") {
        return full_path
            .unwrap_or(file_name)
            .to_ascii_lowercase()
            .contains(".oracle_jre_usage");
    }
    false
}

fn join_path_segments<'a>(base: &str, segments: impl IntoIterator<Item = &'a str>) -> String {
    let mut out = base.to_string();
    for seg in segments {
        if seg.is_empty() {
            continue;
        }
        if !out.is_empty() && !out.ends_with('\\') {
            out.push('\\');
        }
        out.push_str(seg);
    }
    out
}

fn join_parent_dir(parent_dir: Option<String>, file_name: &str) -> Option<String> {
    parent_dir.map(|dir| {
        if dir.ends_with('\\') {
            format!("{dir}{file_name}")
        } else {
            format!("{dir}\\{file_name}")
        }
    })
}

pub fn is_usn_noise_path(file_name: &str, full_path: Option<&str>) -> bool {
    let lower_name = file_name.to_ascii_lowercase();

    if lower_name.starts_with("conhost.exe-") && lower_name.ends_with(".pf") {
        return true;
    }

    if lower_name.starts_with("skyrise-") && lower_name.ends_with(".pf") {
        return true;
    }

    if let Some(raw_path) = full_path {
        let norm = raw_path
            .strip_prefix(r"\\?\")
            .unwrap_or(raw_path)
            .replace('/', "\\")
            .to_ascii_lowercase();

        if let Some(after_pf) = strip_windows_subpath(&norm, r"\windows\prefetch\")
            && after_pf.starts_with("skyrise-")
        {
            return true;
        }

        if let Some(after_temp) = strip_windows_subpath(&norm, r"\windows\temp\")
            && let Some((first_seg, rest)) = after_temp.split_once('\\')
            && is_uuid_segment(first_seg)
            && rest.ends_with(".exe")
        {
            return true;
        }
    }

    false
}

fn strip_windows_subpath<'a>(norm_lower: &'a str, marker: &str) -> Option<&'a str> {
    let bytes = norm_lower.as_bytes();
    let without_drive = if bytes.len() >= 2 && bytes[0].is_ascii_alphabetic() && bytes[1] == b':' {
        &norm_lower[2..]
    } else {
        norm_lower
    };
    without_drive.strip_prefix(marker)
}

fn is_uuid_segment(seg: &str) -> bool {
    let trimmed = seg
        .strip_prefix('{')
        .and_then(|s| s.strip_suffix('}'))
        .unwrap_or(seg);
    let b = trimmed.as_bytes();
    if b.len() != 36 {
        return false;
    }
    for (idx, &ch) in b.iter().enumerate() {
        if matches!(idx, 8 | 13 | 18 | 23) {
            if ch != b'-' {
                return false;
            }
        } else if !ch.is_ascii_hexdigit() {
            return false;
        }
    }
    true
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

    let events = finalize_usn_events(events);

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
    let mut processor = VolumeUsnProcessor::new(volume.clone(), cutoff);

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
            processor.push_record(rec);
        }
    }

    let mut resolve_disk_dir = |parent_frn: u64| resolve_parent_dir(handle, parent_frn);
    out.extend(processor.finish(&mut resolve_disk_dir));

    Ok(())
}

pub fn finalize_usn_events(events: Vec<UsnRecentEvent>) -> Vec<UsnRecentEvent> {
    let filtered: Vec<UsnRecentEvent> = events
        .into_iter()
        .filter(|ev| {
            if ev.old_path.is_some() && ev.new_path.is_some() {
                true
            } else {
                !is_usn_noise_path(&ev.file_name, ev.full_path.as_deref())
            }
        })
        .collect();
    let mut deduped = deduplicate_usn_events(filtered);
    deduped.truncate(MAX_USN_EVENTS);
    deduped
}

pub fn deduplicate_usn_events(mut events: Vec<UsnRecentEvent>) -> Vec<UsnRecentEvent> {
    events.sort_by_key(|e| e.timestamp_utc);

    let window = chrono::Duration::seconds(1);
    #[allow(clippy::type_complexity)]
    let mut last_seen: HashMap<(String, String, String, String, Vec<String>), DateTime<Utc>> =
        HashMap::new();
    let mut deduped = Vec::with_capacity(events.len());

    for ev in events {
        let path_key = ev
            .full_path
            .as_deref()
            .unwrap_or(&ev.file_name)
            .to_ascii_lowercase();
        let old_key = ev.old_path.as_deref().unwrap_or("").to_ascii_lowercase();
        let new_key = ev.new_path.as_deref().unwrap_or("").to_ascii_lowercase();
        let key = (
            ev.volume.to_ascii_lowercase(),
            path_key,
            old_key,
            new_key,
            ev.reasons.clone(),
        );

        if let Some(&prev_ts) = last_seen.get(&key)
            && (ev.timestamp_utc - prev_ts) <= window
        {
            continue;
        }

        last_seen.insert(key, ev.timestamp_utc);
        deduped.push(ev);
    }

    deduped.sort_by_key(|a| std::cmp::Reverse(a.timestamp_utc));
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

        let file_frn = u64::from_le_bytes(rec[8..16].try_into().unwrap());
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
            .as_chunks::<2>()
            .0
            .iter()
            .copied()
            .map(u16::from_le_bytes)
            .collect();
        let file_name = String::from_utf16_lossy(&units);

        out.push(ParsedUsnRecord {
            file_frn,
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

    fn build_usn_v2_record(
        file_frn: u64,
        parent_frn: u64,
        unix_secs: u64,
        reason: u32,
        name: &str,
    ) -> Vec<u8> {
        let name_u16: Vec<u16> = name.encode_utf16().collect();
        let name_bytes_len = name_u16.len() * 2;
        let raw_len = 60 + name_bytes_len;
        let aligned_len = (raw_len + 7) & !7;

        let mut rec = vec![0u8; aligned_len];
        rec[0..4].copy_from_slice(&(aligned_len as u32).to_le_bytes());
        rec[4..6].copy_from_slice(&2u16.to_le_bytes());
        rec[8..16].copy_from_slice(&file_frn.to_le_bytes());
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
            1001,
            42,
            1_765_627_200,
            USN_REASON_FILE_CREATE,
            "injector.dll",
        ));
        buf.extend(build_usn_v2_record(
            1002,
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
        assert_eq!(parsed[0].file_frn, 1001);
        assert_eq!(parsed[0].file_name, "injector.dll");
        assert_eq!(parsed[0].reason, USN_REASON_FILE_CREATE);
        assert_eq!(parsed[1].file_frn, 1002);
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
            old_path: None,
            new_path: None,
            file_frn: None,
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

    #[test]
    fn pairs_rename_by_frn_across_arbitrary_extensions() {
        let base = DateTime::from_timestamp(1_765_627_200, 0).unwrap();
        let cutoff = base - chrono::Duration::minutes(5);
        let records = vec![
            ParsedUsnRecord {
                file_frn: 555,
                parent_frn: 10,
                timestamp_utc: base,
                reason: USN_REASON_RENAME_OLD_NAME,
                file_name: "cheat.dll".to_string(),
            },
            ParsedUsnRecord {
                file_frn: 555,
                parent_frn: 20,
                timestamp_utc: base + chrono::Duration::milliseconds(15),
                reason: USN_REASON_RENAME_NEW_NAME,
                file_name: "cache_entry.tmp".to_string(),
            },
            ParsedUsnRecord {
                file_frn: 777,
                parent_frn: 10,
                timestamp_utc: base + chrono::Duration::seconds(1),
                reason: USN_REASON_RENAME_OLD_NAME,
                file_name: "loader.jar".to_string(),
            },
            ParsedUsnRecord {
                file_frn: 777,
                parent_frn: 20,
                timestamp_utc: base + chrono::Duration::seconds(1),
                reason: USN_REASON_RENAME_NEW_NAME,
                file_name: "blob_no_ext".to_string(),
            },
            ParsedUsnRecord {
                file_frn: 888,
                parent_frn: 10,
                timestamp_utc: base + chrono::Duration::seconds(2),
                reason: USN_REASON_RENAME_OLD_NAME,
                file_name: "notes.txt".to_string(),
            },
            ParsedUsnRecord {
                file_frn: 888,
                parent_frn: 10,
                timestamp_utc: base + chrono::Duration::seconds(2),
                reason: USN_REASON_RENAME_NEW_NAME,
                file_name: "notes.bak".to_string(),
            },
        ];

        let events = process_usn_records("C:", cutoff, records, |parent| match parent {
            10 => Some(r"C:\Users\Player\Downloads".to_string()),
            20 => Some(r"C:\Users\Player\AppData\Local\Temp".to_string()),
            _ => None,
        });

        assert_eq!(events.len(), 2);
        assert_eq!(
            events[0].old_path.as_deref(),
            Some(r"C:\Users\Player\Downloads\cheat.dll")
        );
        assert_eq!(
            events[0].new_path.as_deref(),
            Some(r"C:\Users\Player\AppData\Local\Temp\cache_entry.tmp")
        );
        assert_eq!(events[0].file_frn, Some(555));
        assert_eq!(
            events[0].reasons,
            vec!["RENAME_OLD_NAME", "RENAME_NEW_NAME"]
        );

        assert_eq!(
            events[1].old_path.as_deref(),
            Some(r"C:\Users\Player\Downloads\loader.jar")
        );
        assert_eq!(
            events[1].new_path.as_deref(),
            Some(r"C:\Users\Player\AppData\Local\Temp\blob_no_ext")
        );
        assert_eq!(events[1].file_frn, Some(777));
    }

    #[test]
    fn filters_av_and_scan_noise_before_event_limit() {
        assert!(is_usn_noise_path(
            "dismhost.exe",
            Some(r"C:\Windows\Temp\550e8400-e29b-41d4-a716-446655440000\dismhost.exe")
        ));
        assert!(is_usn_noise_path(
            "SKYRISE-SPRAWDZANIE.EXE-1A2B3C4D.pf",
            Some(r"C:\Windows\Prefetch\SKYRISE-SPRAWDZANIE.EXE-1A2B3C4D.pf")
        ));
        assert!(is_usn_noise_path(
            "CONHOST.EXE-99887766.pf",
            Some(r"C:\Windows\Prefetch\CONHOST.EXE-99887766.pf")
        ));
        assert!(!is_usn_noise_path(
            "cheat.exe",
            Some(r"C:\Windows\Temp\cheat.exe")
        ));
        assert!(!is_usn_noise_path(
            "cheat.exe",
            Some(
                r"C:\Users\Player\AppData\Local\Temp\550e8400-e29b-41d4-a716-446655440000\cheat.exe"
            )
        ));

        let base = DateTime::from_timestamp(1_765_627_200, 0).unwrap();
        let cutoff = base - chrono::Duration::minutes(5);
        let mut records = Vec::new();
        for i in 0..320u64 {
            records.push(ParsedUsnRecord {
                file_frn: 10_000 + i,
                parent_frn: 1,
                timestamp_utc: base + chrono::Duration::seconds(i as i64),
                reason: USN_REASON_FILE_CREATE,
                file_name: format!("helper_{i}.exe"),
            });
        }
        for i in 0..260u64 {
            records.push(ParsedUsnRecord {
                file_frn: 20_000 + i,
                parent_frn: 2,
                timestamp_utc: base + chrono::Duration::seconds(1000 + i as i64),
                reason: USN_REASON_FILE_CREATE,
                file_name: format!("real_mod_{i}.jar"),
            });
        }

        let raw_events = process_usn_records("C:", cutoff, records, |parent| match parent {
            1 => Some(r"C:\Windows\Temp\550e8400-e29b-41d4-a716-446655440000".to_string()),
            2 => Some(r"C:\Users\Player\mods".to_string()),
            _ => None,
        });
        let final_events = finalize_usn_events(raw_events);

        assert_eq!(final_events.len(), 260);
        assert!(final_events.len() >= 250);
        assert!(
            final_events
                .iter()
                .all(|e| e.file_name.starts_with("real_mod_"))
        );
    }

    #[test]
    fn reconstructs_full_paths_when_parent_dirs_are_deleted_after_files() {
        let base = DateTime::from_timestamp(1_765_627_200, 123_456_700).unwrap();
        let cutoff = base - chrono::Duration::minutes(5);
        let ts_rise = base;
        let ts_nvspcap = base + chrono::Duration::milliseconds(40);
        let ts_butils = base + chrono::Duration::milliseconds(90);

        let records = vec![
            // Files deleted FIRST (NTFS always deletes children before removing parent dirs)
            ParsedUsnRecord {
                file_frn: 4001,
                parent_frn: 300,
                timestamp_utc: ts_rise,
                reason: USN_REASON_FILE_DELETE,
                file_name: "Rise.dll".to_string(),
            },
            ParsedUsnRecord {
                file_frn: 4002,
                parent_frn: 300,
                timestamp_utc: ts_nvspcap,
                reason: USN_REASON_FILE_DELETE,
                file_name: "nvspcap64.dll".to_string(),
            },
            ParsedUsnRecord {
                file_frn: 4003,
                parent_frn: 301,
                timestamp_utc: ts_butils,
                reason: USN_REASON_FILE_DELETE,
                file_name: "butils.dll".to_string(),
            },
            // Parent directories deleted AFTER the files inside them
            ParsedUsnRecord {
                file_frn: 300,
                parent_frn: 200,
                timestamp_utc: base + chrono::Duration::milliseconds(150),
                reason: USN_REASON_FILE_DELETE,
                file_name: "UpdateTmp".to_string(),
            },
            ParsedUsnRecord {
                file_frn: 301,
                parent_frn: 200,
                timestamp_utc: base + chrono::Duration::milliseconds(160),
                reason: USN_REASON_FILE_DELETE,
                file_name: "OverwolfBin".to_string(),
            },
            ParsedUsnRecord {
                file_frn: 200,
                parent_frn: 50,
                timestamp_utc: base + chrono::Duration::milliseconds(200),
                reason: USN_REASON_FILE_DELETE,
                file_name: "NvidiaApp".to_string(),
            },
        ];

        let mut disk_calls = 0usize;
        let events = process_usn_records("C:", cutoff, records, |frn| {
            disk_calls += 1;
            match frn {
                50 => Some(r"C:\ProgramData\NVIDIA Corporation".to_string()),
                _ => None,
            }
        });

        assert_eq!(events.len(), 3);
        assert_eq!(disk_calls, 1, "surviving root FRN should be probed once");
        assert_eq!(
            events[0].full_path.as_deref(),
            Some(r"C:\ProgramData\NVIDIA Corporation\NvidiaApp\UpdateTmp\Rise.dll")
        );
        assert_eq!(events[0].timestamp_utc, ts_rise);
        assert_eq!(
            events[1].full_path.as_deref(),
            Some(r"C:\ProgramData\NVIDIA Corporation\NvidiaApp\UpdateTmp\nvspcap64.dll")
        );
        assert_eq!(events[1].timestamp_utc, ts_nvspcap);
        assert_eq!(
            events[2].full_path.as_deref(),
            Some(r"C:\ProgramData\NVIDIA Corporation\NvidiaApp\OverwolfBin\butils.dll")
        );
        assert_eq!(events[2].timestamp_utc, ts_butils);
    }

    #[test]
    fn uses_pre_cutoff_directory_records_and_deleted_root_fallback() {
        let base = DateTime::from_timestamp(1_765_627_200, 0).unwrap();
        let cutoff = base - chrono::Duration::minutes(5);
        let pre_cutoff = cutoff - chrono::Duration::hours(2);

        let records = vec![
            // Directory created long before the 30-min reporting cutoff
            ParsedUsnRecord {
                file_frn: 100,
                parent_frn: 10,
                timestamp_utc: pre_cutoff,
                reason: USN_REASON_FILE_CREATE,
                file_name: "NvidiaApp".to_string(),
            },
            ParsedUsnRecord {
                file_frn: 101,
                parent_frn: 100,
                timestamp_utc: pre_cutoff + chrono::Duration::seconds(1),
                reason: USN_REASON_FILE_CREATE,
                file_name: "staging".to_string(),
            },
            // Directory renamed before deletion
            ParsedUsnRecord {
                file_frn: 101,
                parent_frn: 100,
                timestamp_utc: base - chrono::Duration::seconds(10),
                reason: USN_REASON_RENAME_OLD_NAME,
                file_name: "staging".to_string(),
            },
            ParsedUsnRecord {
                file_frn: 101,
                parent_frn: 100,
                timestamp_utc: base - chrono::Duration::seconds(10),
                reason: USN_REASON_RENAME_NEW_NAME,
                file_name: "Installer".to_string(),
            },
            // File deleted inside the directory whose root (10) no longer exists on disk
            ParsedUsnRecord {
                file_frn: 500,
                parent_frn: 101,
                timestamp_utc: base,
                reason: USN_REASON_FILE_DELETE,
                file_name: "Rise.dll".to_string(),
            },
        ];

        let events = process_usn_records("C:", cutoff, records, |_| None);
        assert_eq!(events.len(), 1);
        assert_eq!(
            events[0].full_path.as_deref(),
            Some(r"<deleted>\NvidiaApp\Installer\Rise.dll")
        );
        assert_eq!(events[0].timestamp_utc, base);
    }

    #[test]
    fn resolves_surviving_intermediate_ancestor_and_handles_cycles_and_volume_root() {
        let base = DateTime::from_timestamp(1_765_627_200, 0).unwrap();
        let cutoff = base - chrono::Duration::minutes(5);

        let records = vec![
            // Chain where root 50 is gone, but intermediate dir 100 still exists on disk
            ParsedUsnRecord {
                file_frn: 100,
                parent_frn: 50,
                timestamp_utc: base,
                reason: USN_REASON_FILE_CREATE,
                file_name: "Overwolf".to_string(),
            },
            ParsedUsnRecord {
                file_frn: 200,
                parent_frn: 100,
                timestamp_utc: base,
                reason: USN_REASON_FILE_DELETE,
                file_name: "0.260.0.1".to_string(),
            },
            ParsedUsnRecord {
                file_frn: 300,
                parent_frn: 200,
                timestamp_utc: base,
                reason: USN_REASON_FILE_DELETE,
                file_name: "butils.dll".to_string(),
            },
            // Cycle: 800 -> 801 -> 800 (neither on disk)
            ParsedUsnRecord {
                file_frn: 800,
                parent_frn: 801,
                timestamp_utc: base,
                reason: USN_REASON_FILE_DELETE,
                file_name: "LoopA".to_string(),
            },
            ParsedUsnRecord {
                file_frn: 801,
                parent_frn: 800,
                timestamp_utc: base,
                reason: USN_REASON_FILE_DELETE,
                file_name: "LoopB".to_string(),
            },
            ParsedUsnRecord {
                file_frn: 802,
                parent_frn: 800,
                timestamp_utc: base,
                reason: USN_REASON_FILE_DELETE,
                file_name: "cyclic.dll".to_string(),
            },
            // Volume root with trailing backslash
            ParsedUsnRecord {
                file_frn: 900,
                parent_frn: 5,
                timestamp_utc: base,
                reason: USN_REASON_FILE_DELETE,
                file_name: "TempRoot".to_string(),
            },
            ParsedUsnRecord {
                file_frn: 901,
                parent_frn: 900,
                timestamp_utc: base,
                reason: USN_REASON_FILE_DELETE,
                file_name: "root_child.dll".to_string(),
            },
        ];

        let events = process_usn_records("C:", cutoff, records, |frn| match frn {
            100 => Some(r"C:\Program Files (x86)\Overwolf".to_string()),
            5 => Some(r"C:\".to_string()),
            _ => None,
        });

        assert_eq!(events.len(), 3);
        assert_eq!(
            events[0].full_path.as_deref(),
            Some(r"C:\Program Files (x86)\Overwolf\0.260.0.1\butils.dll")
        );
        assert_eq!(
            events[1].full_path.as_deref(),
            Some(r"<deleted>\LoopB\LoopA\cyclic.dll")
        );
        assert_eq!(
            events[2].full_path.as_deref(),
            Some(r"C:\TempRoot\root_child.dll")
        );
    }

    #[test]
    fn filters_reconstructed_noise_and_forbidden_paths_for_deleted_dirs() {
        let base = DateTime::from_timestamp(1_765_627_200, 0).unwrap();
        let cutoff = base - chrono::Duration::minutes(5);

        let records = vec![
            // Deleted UUID folder inside C:\Windows\Temp containing dismhost.exe (AV/DISM noise)
            ParsedUsnRecord {
                file_frn: 1001,
                parent_frn: 600,
                timestamp_utc: base,
                reason: USN_REASON_FILE_DELETE,
                file_name: "dismhost.exe".to_string(),
            },
            ParsedUsnRecord {
                file_frn: 600,
                parent_frn: 60,
                timestamp_utc: base + chrono::Duration::milliseconds(10),
                reason: USN_REASON_FILE_DELETE,
                file_name: "550e8400-e29b-41d4-a716-446655440000".to_string(),
            },
            // Deleted temp folder inside Google Chrome (privacy-forbidden)
            ParsedUsnRecord {
                file_frn: 1002,
                parent_frn: 700,
                timestamp_utc: base,
                reason: USN_REASON_FILE_DELETE,
                file_name: "chrome_helper.dll".to_string(),
            },
            ParsedUsnRecord {
                file_frn: 700,
                parent_frn: 70,
                timestamp_utc: base + chrono::Duration::milliseconds(10),
                reason: USN_REASON_FILE_DELETE,
                file_name: "TempUpdate".to_string(),
            },
        ];

        let events = process_usn_records("C:", cutoff, records, |frn| match frn {
            60 => Some(r"C:\Windows\Temp".to_string()),
            70 => Some(r"C:\Users\Player\AppData\Local\Google\Chrome\User Data".to_string()),
            _ => None,
        });

        assert!(
            events.is_empty(),
            "reconstructed noise and forbidden paths must be filtered out: {events:?}"
        );
    }
}
