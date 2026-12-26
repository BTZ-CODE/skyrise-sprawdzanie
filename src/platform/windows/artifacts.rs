use std::collections::{BTreeMap, HashMap, HashSet};
use std::ffi::c_void;
use std::fs::{self, File};
use std::io::ErrorKind;
use std::path::{Path, PathBuf};

use chrono::{DateTime, Duration, Utc};
use windows::Win32::Foundation::{
    ERROR_ACCESS_DENIED, ERROR_NO_MORE_ITEMS, HANDLE, HLOCAL, LocalFree,
};
use windows::Win32::Security::Authorization::{ConvertSidToStringSidW, ConvertStringSidToSidW};
use windows::Win32::Security::{
    GetTokenInformation, LookupAccountSidW, PSID, SID_NAME_USE, TOKEN_QUERY, TOKEN_USER, TokenUser,
};
use windows::Win32::Storage::FileSystem::{
    CreateFileW, FILE_FLAG_BACKUP_SEMANTICS, FILE_READ_ATTRIBUTES, FILE_SHARE_DELETE,
    FILE_SHARE_READ, FILE_SHARE_WRITE, GetDriveTypeW, GetFinalPathNameByHandleW,
    GetLogicalDriveStringsW, GetVolumeInformationW, OPEN_EXISTING, QueryDosDeviceW, VOLUME_NAME_NT,
};
use windows::Win32::System::Registry::{
    HKEY, HKEY_LOCAL_MACHINE, KEY_READ, REG_BINARY, RegEnumKeyExW, RegEnumValueW, RegOpenKeyExW,
};
use windows::Win32::System::Threading::{GetCurrentProcess, OpenProcessToken};
use windows::core::{PCWSTR, PWSTR};

use crate::collector::jars;
use crate::platform::windows::modules::{CatalogContext, verify_file_signature};
use crate::platform::windows::{OwnedHandle, OwnedHkey, filetime_u64_to_utc, to_wide};
use crate::privacy;
use crate::schema::{
    BamEntry, CollectorStatus, DriveInfo, PrefetchEntry, PrefetchFileInfo, RecycleBinEntry,
    SignatureStatus,
};

const MAX_RECENT_ENTRIES: usize = 50;
const MAX_PREFETCH_ENTRIES: usize = 150;
const MAX_PREFETCH_REFS_PER_FILE: usize = 120;
const MAX_PREFETCH_FILES: usize = 200;
const MAX_PREFETCH_RAW_BYTES: usize = 4 * 1024 * 1024;
const MAX_PREFETCH_UNCOMPRESSED_BYTES: usize = 16 * 1024 * 1024;
const MAX_PREFETCH_PROBE_HASH_BYTES: u64 = 100 * 1024 * 1024;
const COMPRESSION_FORMAT_XPRESS_HUFF: u16 = 0x0004;

const PREFETCH_WATCHED_EXTS: &[&str] = &[".jar", ".dll", ".exe", ".bat", ".ps1", ".vbs", ".scr"];

const HIGH_PRIORITY_PF_KEYWORDS: &[&str] = &[
    "JAVA",
    "INJECT",
    "LOAD",
    "CMD",
    "POWERSHELL",
    "PWSH",
    "RUNDLL",
    "MEDAL",
    "ANYDESK",
    "CLICKER",
    "MACRO",
    "TASKMGR",
];

const SHELL_OR_JAVA_PF_KEYWORDS: &[&str] = &["JAVA", "JAVAW", "CMD", "POWERSHELL", "PWSH"];

const RISKY_PATH_SEGMENTS: &[&str] = &[
    r"\downloads\",
    r"\desktop\",
    r"\temp\",
    r"\tmp\",
    r"\documents\",
];

#[link(name = "ntdll")]
unsafe extern "system" {
    fn RtlGetCompressionWorkSpaceSize(
        compression_format_and_engine: u16,
        compress_buffer_workspace_size: *mut u32,
        compress_fragment_workspace_size: *mut u32,
    ) -> i32;

    fn RtlDecompressBufferEx(
        compression_format: u16,
        uncompressed_buffer: *mut u8,
        uncompressed_buffer_size: u32,
        compressed_buffer: *const u8,
        compressed_buffer_size: u32,
        final_uncompressed_size: *mut u32,
        workspace: *mut c_void,
    ) -> i32;
}

pub fn collect_bam_entries(
    boot_time_utc: Option<DateTime<Utc>>,
) -> Result<Vec<BamEntry>, (CollectorStatus, String)> {
    let paths = [
        r"SYSTEM\CurrentControlSet\Services\bam\State\UserSettings",
        r"SYSTEM\CurrentControlSet\Services\bam\UserSettings",
    ];

    let mut opened: Option<OwnedHkey> = None;
    let mut last_err = (CollectorStatus::Unavailable, "Brak klucza BAM".to_string());

    for subkey_str in paths {
        let subkey = to_wide(subkey_str);
        let mut hkey = HKEY::default();
        match unsafe {
            RegOpenKeyExW(
                HKEY_LOCAL_MACHINE,
                PCWSTR(subkey.as_ptr()),
                Some(0),
                KEY_READ,
                &mut hkey,
            )
        }
        .ok()
        {
            Ok(()) => {
                opened = Some(OwnedHkey(hkey));
                break;
            }
            Err(e) => {
                let status = if e.code() == ERROR_ACCESS_DENIED.to_hresult() {
                    CollectorStatus::PermissionDenied
                } else {
                    CollectorStatus::Unavailable
                };
                last_err = (status, e.to_string());
            }
        }
    }

    let root = opened.ok_or(last_err)?;
    let mut entries = Vec::new();

    for sid in enum_subkey_names(root.0) {
        if !sid.starts_with("S-1-5-21-") {
            continue;
        }
        let wsid = to_wide(&sid);
        let mut sid_key = HKEY::default();
        if unsafe {
            RegOpenKeyExW(
                root.0,
                PCWSTR(wsid.as_ptr()),
                Some(0),
                KEY_READ,
                &mut sid_key,
            )
        }
        .is_err()
        {
            continue;
        }
        let _sid_guard = OwnedHkey(sid_key);
        collect_bam_values_for_sid(sid_key, &sid, &mut entries);
    }

    entries.sort_by_key(|a| std::cmp::Reverse(a.last_execution_utc));
    entries.truncate(MAX_RECENT_ENTRIES);

    let current_sid = current_user_sid();
    let mut sid_name_cache: HashMap<String, Option<String>> = HashMap::new();
    let device_map = build_dos_device_map();
    let mut cat_ctx: Option<CatalogContext> = None;
    let mut sig_cache: HashMap<String, (SignatureStatus, Option<String>)> = HashMap::new();

    for entry in &mut entries {
        entry.user_name = sid_name_cache
            .entry(entry.user_sid.clone())
            .or_insert_with(|| lookup_account_sid(&entry.user_sid))
            .clone();
        entry.is_current_user = current_sid
            .as_deref()
            .map(|cur| entry.user_sid.eq_ignore_ascii_case(cur));

        entry.dos_path = resolve_nt_device_path(&entry.exe_path, &device_map);

        let after_boot = boot_time_utc.is_none_or(|b| entry.last_execution_utc >= b);
        if !after_boot || !is_non_system_bam_path(entry.dos_path.as_deref(), &entry.exe_path) {
            continue;
        }

        let Some(ref dos_path) = entry.dos_path else {
            continue;
        };
        if privacy::is_forbidden_path(Path::new(dos_path)) {
            continue;
        }

        let exists = Path::new(dos_path).is_file();
        entry.file_exists = Some(exists);
        if exists {
            let key = dos_path.to_ascii_lowercase();
            let (status, subject) = sig_cache
                .entry(key)
                .or_insert_with(|| {
                    let ctx = cat_ctx.get_or_insert_with(CatalogContext::acquire);
                    let sig = verify_file_signature(dos_path, ctx);
                    (sig.status, sig.signer_subject)
                })
                .clone();
            entry.signature_status = Some(status);
            entry.signer_subject = subject;
        }
    }

    Ok(entries)
}

pub fn current_user_sid() -> Option<String> {
    let mut token = HANDLE::default();
    unsafe { OpenProcessToken(GetCurrentProcess(), TOKEN_QUERY, &mut token) }.ok()?;
    let _guard = OwnedHandle(token);

    let mut needed = 0u32;
    let _ = unsafe { GetTokenInformation(token, TokenUser, None, 0, &mut needed) };
    if needed == 0 {
        return None;
    }

    let mut buf = vec![0u8; needed as usize];
    unsafe {
        GetTokenInformation(
            token,
            TokenUser,
            Some(buf.as_mut_ptr() as *mut c_void),
            needed,
            &mut needed,
        )
        .ok()?;
    }

    let user = unsafe { &*(buf.as_ptr() as *const TOKEN_USER) };
    let mut raw_str = PWSTR::null();
    unsafe { ConvertSidToStringSidW(user.User.Sid, &mut raw_str) }.ok()?;
    if raw_str.is_null() {
        return None;
    }
    let sid = unsafe { raw_str.to_string().ok() };
    unsafe {
        let _ = LocalFree(Some(HLOCAL(raw_str.0 as *mut c_void)));
    }
    sid
}

pub fn lookup_account_sid(sid_str: &str) -> Option<String> {
    let wsid = to_wide(sid_str);
    let mut psid = PSID::default();
    unsafe { ConvertStringSidToSidW(PCWSTR(wsid.as_ptr()), &mut psid) }.ok()?;
    if psid.0.is_null() {
        return None;
    }

    let mut name_len = 0u32;
    let mut domain_len = 0u32;
    let mut sid_use = SID_NAME_USE::default();
    let _ = unsafe {
        LookupAccountSidW(
            None,
            psid,
            None,
            &mut name_len,
            None,
            &mut domain_len,
            &mut sid_use,
        )
    };

    let result = if name_len > 0 {
        let mut name_buf = vec![0u16; name_len as usize];
        let mut domain_buf = vec![0u16; domain_len.max(1) as usize];
        let ok = unsafe {
            LookupAccountSidW(
                None,
                psid,
                Some(PWSTR(name_buf.as_mut_ptr())),
                &mut name_len,
                Some(PWSTR(domain_buf.as_mut_ptr())),
                &mut domain_len,
                &mut sid_use,
            )
            .is_ok()
        };
        if ok {
            let name = utf16_z(&name_buf);
            let domain = utf16_z(&domain_buf);
            if name.is_empty() {
                None
            } else if domain.is_empty() {
                Some(name)
            } else {
                Some(format!(r"{domain}\{name}"))
            }
        } else {
            None
        }
    } else {
        None
    };

    unsafe {
        let _ = LocalFree(Some(HLOCAL(psid.0)));
    }
    result
}

pub(crate) fn build_dos_device_map() -> Vec<(String, String)> {
    let mut buf = vec![0u16; 256];
    let len = unsafe { GetLogicalDriveStringsW(Some(&mut buf)) } as usize;
    if len == 0 {
        return Vec::new();
    }

    let mut map = Vec::new();
    let mut target_buf = vec![0u16; 1024];

    for chunk in buf[..len.min(buf.len())].split(|&c| c == 0) {
        if chunk.len() < 2 {
            continue;
        }
        let drive_str = String::from_utf16_lossy(&chunk[..2]);
        let wdrive = to_wide(&drive_str);
        let n = unsafe { QueryDosDeviceW(PCWSTR(wdrive.as_ptr()), Some(&mut target_buf)) } as usize;
        let nt_dev = if n > 0 {
            let s = utf16_z(&target_buf[..n.min(target_buf.len())]);
            (!s.is_empty()).then_some(s)
        } else {
            query_drive_nt_device_fallback(&drive_str)
        };
        if let Some(nt_dev) = nt_dev {
            map.push((nt_dev.to_ascii_lowercase(), drive_str));
        }
    }

    map.sort_by_key(|a| std::cmp::Reverse(a.0.len()));
    map
}

fn query_drive_nt_device_fallback(drive_str: &str) -> Option<String> {
    let root = to_wide(&format!("{drive_str}\\"));
    let handle = unsafe {
        CreateFileW(
            PCWSTR(root.as_ptr()),
            FILE_READ_ATTRIBUTES.0,
            FILE_SHARE_READ | FILE_SHARE_WRITE | FILE_SHARE_DELETE,
            None,
            OPEN_EXISTING,
            FILE_FLAG_BACKUP_SEMANTICS,
            None,
        )
    }
    .ok()?;
    let _guard = OwnedHandle(handle);

    let mut buf = vec![0u16; 512];
    let len = unsafe { GetFinalPathNameByHandleW(handle, &mut buf, VOLUME_NAME_NT) } as usize;
    if len == 0 {
        return None;
    }
    let raw = String::from_utf16_lossy(&buf[..len.min(buf.len())]);
    let trimmed = raw.trim_end_matches('\\');
    (!trimmed.is_empty()).then(|| trimmed.to_string())
}

fn build_volume_serial_map() -> HashMap<u32, String> {
    let mut buf = vec![0u16; 256];
    let len = unsafe { GetLogicalDriveStringsW(Some(&mut buf)) } as usize;
    if len == 0 {
        return HashMap::new();
    }

    let mut map = HashMap::new();
    for chunk in buf[..len.min(buf.len())].split(|&c| c == 0) {
        if chunk.len() < 2 {
            continue;
        }
        let root_str = String::from_utf16_lossy(chunk);
        let drive_str = String::from_utf16_lossy(&chunk[..2]);
        let wroot = to_wide(&root_str);
        let mut serial = 0u32;
        let ok = unsafe {
            GetVolumeInformationW(
                PCWSTR(wroot.as_ptr()),
                None,
                Some(&mut serial),
                None,
                None,
                None,
            )
            .is_ok()
        };
        if ok && serial != 0 {
            map.insert(serial, drive_str);
        }
    }
    map
}

pub fn resolve_nt_device_path(nt_path: &str, device_map: &[(String, String)]) -> Option<String> {
    let lower = nt_path.to_ascii_lowercase();
    for (nt_prefix, drive) in device_map {
        if lower.starts_with(nt_prefix) {
            let rest = &nt_path[nt_prefix.len()..];
            if rest.is_empty() || rest.starts_with('\\') {
                return Some(format!("{drive}{rest}"));
            }
        }
    }
    None
}

pub fn resolve_prefetch_path(
    raw: &str,
    device_map: &[(String, String)],
    serial_map: &HashMap<u32, String>,
) -> Option<String> {
    let upper = raw.to_ascii_uppercase();
    if upper.starts_with(r"\VOLUME{")
        && let Some(close) = raw.find('}')
    {
        let inner = &raw[8..close];
        let rest = &raw[close + 1..];
        if let Some((_, serial_hex)) = inner.rsplit_once('-')
            && let Ok(serial) = u32::from_str_radix(serial_hex, 16)
            && let Some(drive) = serial_map.get(&serial)
        {
            return Some(format!("{drive}{rest}"));
        }
        if rest.starts_with('\\') {
            let fallback_c = format!("C:{rest}");
            if Path::new(&fallback_c).exists() {
                return Some(fallback_c);
            }
        }
    }
    resolve_nt_device_path(raw, device_map)
}

pub fn is_non_system_bam_path(dos_path: Option<&str>, raw_nt_path: &str) -> bool {
    let rel_lower = if let Some(dp) = dos_path {
        let stripped = dp.strip_prefix(r"\\?\").unwrap_or(dp);
        if stripped.len() >= 2 && stripped.as_bytes()[1] == b':' {
            stripped[2..].to_ascii_lowercase()
        } else {
            stripped.to_ascii_lowercase()
        }
    } else {
        let lower = raw_nt_path.to_ascii_lowercase();
        if let Some(after_dev) = lower.strip_prefix(r"\device\") {
            after_dev
                .find('\\')
                .map(|idx| after_dev[idx..].to_string())
                .unwrap_or(lower)
        } else {
            lower
        }
    };

    !(rel_lower.starts_with(r"\windows\")
        || rel_lower.starts_with(r"\program files\")
        || rel_lower.starts_with(r"\program files (x86)\"))
}

fn enum_subkey_names(hkey: HKEY) -> Vec<String> {
    let mut names = Vec::new();
    let mut idx = 0u32;
    let mut buf = vec![0u16; 256];

    loop {
        let mut len = buf.len() as u32;
        let rc = unsafe {
            RegEnumKeyExW(
                hkey,
                idx,
                Some(PWSTR(buf.as_mut_ptr())),
                &mut len,
                None,
                None,
                None,
                None,
            )
        };
        if rc == ERROR_NO_MORE_ITEMS {
            break;
        }
        if rc.is_ok() {
            names.push(String::from_utf16_lossy(&buf[..len as usize]));
        }
        idx += 1;
    }

    names
}

fn collect_bam_values_for_sid(hkey: HKEY, sid: &str, out: &mut Vec<BamEntry>) {
    let mut idx = 0u32;
    let mut name_buf = vec![0u16; 1024];
    let mut data_buf = vec![0u8; 64];

    loop {
        let mut name_len = name_buf.len() as u32;
        let mut data_len = data_buf.len() as u32;
        let mut val_type = 0u32;

        let rc = unsafe {
            RegEnumValueW(
                hkey,
                idx,
                Some(PWSTR(name_buf.as_mut_ptr())),
                &mut name_len,
                None,
                Some(&mut val_type),
                Some(data_buf.as_mut_ptr()),
                Some(&mut data_len),
            )
        };
        if rc == ERROR_NO_MORE_ITEMS {
            break;
        }
        idx += 1;

        if rc.is_err() || val_type != REG_BINARY.0 {
            continue;
        }

        let exe_path = String::from_utf16_lossy(&name_buf[..name_len as usize]);
        if !exe_path.starts_with(r"\Device\") {
            continue;
        }

        if let Some(ts) = parse_bam_binary_timestamp(&data_buf[..data_len as usize]) {
            out.push(BamEntry {
                exe_path,
                last_execution_utc: ts,
                user_sid: sid.to_string(),
                user_name: None,
                is_current_user: None,
                dos_path: None,
                file_exists: None,
                signature_status: None,
                signer_subject: None,
            });
        }
    }
}

pub fn parse_bam_binary_timestamp(data: &[u8]) -> Option<DateTime<Utc>> {
    if data.len() < 8 {
        return None;
    }
    let ticks = u64::from_le_bytes(data[..8].try_into().ok()?);
    filetime_u64_to_utc(ticks)
}

pub fn collect_prefetch_entries(
    bam_entries: &[BamEntry],
    boot_time_utc: Option<DateTime<Utc>>,
) -> Result<(Vec<PrefetchEntry>, Vec<PrefetchFileInfo>), (CollectorStatus, String)> {
    let dir = Path::new(r"C:\Windows\Prefetch");
    let entries = fs::read_dir(dir).map_err(|e| {
        let status = if e.kind() == ErrorKind::PermissionDenied {
            CollectorStatus::PermissionDenied
        } else {
            CollectorStatus::Unavailable
        };
        (status, e.to_string())
    })?;

    let mut all_pf = Vec::new();
    for entry in entries.flatten() {
        let path = entry.path();
        let Some(name) = path.file_name().and_then(|s| s.to_str()) else {
            continue;
        };
        if !name.to_ascii_lowercase().ends_with(".pf") {
            continue;
        }
        let Ok(meta) = entry.metadata() else {
            continue;
        };
        all_pf.push(PrefetchEntry {
            file_name: name.to_string(),
            mtime_utc: meta.modified().ok().map(Into::into),
            ctime_utc: meta.created().ok().map(Into::into),
            size_bytes: meta.len(),
            referenced_files: Vec::new(),
        });
    }

    all_pf.sort_by_key(|a| std::cmp::Reverse(a.mtime_utc));

    let bam_prefixes = collect_targeted_bam_prefixes(bam_entries, boot_time_utc);
    let cutoff_48h = Utc::now() - Duration::hours(48);

    let mut out = Vec::new();
    let mut seen_names: HashSet<String> = HashSet::new();

    for mut entry in all_pf {
        if out.len() >= MAX_PREFETCH_ENTRIES {
            break;
        }
        let upper_name = entry.file_name.to_ascii_uppercase();
        if !seen_names.insert(upper_name.clone()) {
            continue;
        }

        let recent_or_boot = entry
            .mtime_utc
            .is_some_and(|t| t >= cutoff_48h || boot_time_utc.is_some_and(|b| t >= b));
        let high_priority = is_high_priority_prefetch_name(&upper_name);
        let bam_targeted = bam_prefixes.iter().any(|pref| upper_name.starts_with(pref));

        let should_keep =
            out.len() < MAX_RECENT_ENTRIES || recent_or_boot || high_priority || bam_targeted;
        if !should_keep {
            continue;
        }

        if (recent_or_boot || high_priority || bam_targeted)
            && entry.size_bytes <= MAX_PREFETCH_RAW_BYTES as u64
        {
            let full_path = dir.join(&entry.file_name);
            if let Ok(raw) = fs::read(&full_path) {
                entry.referenced_files = parse_prefetch_bytes(&raw);
            }
        }

        out.push(entry);
    }

    let device_map = build_dos_device_map();
    let serial_map = build_volume_serial_map();
    let prefetch_files = probe_prefetch_referenced_files(&out, &device_map, &serial_map);

    Ok((out, prefetch_files))
}

pub fn is_high_priority_prefetch_name(upper_name: &str) -> bool {
    HIGH_PRIORITY_PF_KEYWORDS
        .iter()
        .any(|kw| upper_name.contains(kw))
}

fn is_shell_or_java_prefetch(upper_name: &str) -> bool {
    SHELL_OR_JAVA_PF_KEYWORDS
        .iter()
        .any(|kw| upper_name.contains(kw))
}

pub fn should_probe_prefetch_file(dos_path: &str, from_shell_or_java_pf: bool) -> bool {
    let lower = dos_path.to_ascii_lowercase();
    if lower.contains(r":\windows\") || privacy::is_forbidden_path(Path::new(dos_path)) {
        return false;
    }
    if lower.ends_with(".jar") {
        return true;
    }
    if !(lower.ends_with(".exe") || lower.ends_with(".dll")) {
        return false;
    }
    if from_shell_or_java_pf {
        return true;
    }
    let non_c_drive = lower.len() >= 2
        && lower.as_bytes()[1] == b':'
        && lower.as_bytes()[0].is_ascii_alphabetic()
        && lower.as_bytes()[0] != b'c';
    if non_c_drive {
        return true;
    }
    RISKY_PATH_SEGMENTS.iter().any(|seg| lower.contains(seg))
}

fn probe_prefetch_referenced_files(
    prefetch_entries: &[PrefetchEntry],
    device_map: &[(String, String)],
    serial_map: &HashMap<u32, String>,
) -> Vec<PrefetchFileInfo> {
    let mut candidates: BTreeMap<String, (u8, String)> = BTreeMap::new();

    for pf in prefetch_entries {
        let upper_pf = pf.file_name.to_ascii_uppercase();
        let from_shell_or_java = is_shell_or_java_prefetch(&upper_pf);

        for raw_ref in &pf.referenced_files {
            let Some(dos_path) = resolve_prefetch_path(raw_ref, device_map, serial_map) else {
                continue;
            };
            if !should_probe_prefetch_file(&dos_path, from_shell_or_java) {
                continue;
            }
            let key = dos_path.to_ascii_lowercase();
            let priority = if key.ends_with(".jar") {
                0u8
            } else if from_shell_or_java {
                1u8
            } else {
                2u8
            };
            candidates
                .entry(key)
                .and_modify(|(p, _)| {
                    if priority < *p {
                        *p = priority;
                    }
                })
                .or_insert((priority, dos_path));
        }
    }

    let mut ranked: Vec<(u8, String)> = candidates.into_values().collect();
    ranked.sort_by(|a, b| a.0.cmp(&b.0).then_with(|| a.1.cmp(&b.1)));
    ranked.truncate(MAX_PREFETCH_FILES);

    let mut out = Vec::with_capacity(ranked.len());
    for (_, dos_path) in ranked {
        out.push(probe_single_prefetch_file(dos_path));
    }
    out
}

fn probe_single_prefetch_file(dos_path: String) -> PrefetchFileInfo {
    let path = Path::new(&dos_path);
    let Ok(meta) = fs::metadata(path) else {
        return PrefetchFileInfo {
            dos_path,
            exists: false,
            size_bytes: None,
            mtime_utc: None,
            sha256: None,
            sha512: None,
            jar_info: None,
        };
    };

    if !meta.is_file() {
        return PrefetchFileInfo {
            dos_path,
            exists: false,
            size_bytes: None,
            mtime_utc: None,
            sha256: None,
            sha512: None,
            jar_info: None,
        };
    }

    let size_bytes = meta.len();
    let mtime_utc: Option<DateTime<Utc>> = meta.modified().ok().map(Into::into);
    let mut sha256 = None;
    let mut sha512 = None;
    let mut jar_info = None;

    if size_bytes <= MAX_PREFETCH_PROBE_HASH_BYTES
        && let Ok(mut file) = File::open(path)
    {
        if let Ok((h256, h512)) = jars::hash_file_single_pass(&mut file) {
            sha256 = Some(h256);
            sha512 = Some(h512);
        }
        if dos_path.to_ascii_lowercase().ends_with(".jar") {
            jar_info = jars::inspect_jar_info_from_file(&mut file, size_bytes);
        }
    }

    PrefetchFileInfo {
        dos_path,
        exists: true,
        size_bytes: Some(size_bytes),
        mtime_utc,
        sha256,
        sha512,
        jar_info,
    }
}

pub fn collect_targeted_bam_prefixes(
    bam_entries: &[BamEntry],
    boot_time_utc: Option<DateTime<Utc>>,
) -> HashSet<String> {
    let mut prefixes = HashSet::new();
    for entry in bam_entries {
        if boot_time_utc.is_some_and(|b| entry.last_execution_utc < b) {
            continue;
        }
        if !is_non_system_bam_path(entry.dos_path.as_deref(), &entry.exe_path) {
            continue;
        }
        let src = entry.dos_path.as_deref().unwrap_or(&entry.exe_path);
        if let Some(fname) = src.rsplit(['\\', '/']).next()
            && !fname.is_empty()
        {
            let upper: String = fname.to_ascii_uppercase().chars().take(29).collect();
            prefixes.insert(format!("{upper}-"));
        }
    }
    prefixes
}

pub fn parse_prefetch_bytes(raw: &[u8]) -> Vec<String> {
    if raw.len() >= 8 && &raw[0..4] == b"MAM\x04" {
        let Some(decompressed) = decompress_mam_prefetch(raw) else {
            return Vec::new();
        };
        return parse_scca_referenced_files(&decompressed);
    }
    parse_scca_referenced_files(raw)
}

fn decompress_mam_prefetch(raw: &[u8]) -> Option<Vec<u8>> {
    if raw.len() < 9 || &raw[0..4] != b"MAM\x04" {
        return None;
    }
    let uncompressed_size = u32::from_le_bytes(raw[4..8].try_into().ok()?) as usize;
    if uncompressed_size == 0 || uncompressed_size > MAX_PREFETCH_UNCOMPRESSED_BYTES {
        return None;
    }

    let mut compress_ws = 0u32;
    let mut decompress_ws = 0u32;
    let ws_rc = unsafe {
        RtlGetCompressionWorkSpaceSize(
            COMPRESSION_FORMAT_XPRESS_HUFF,
            &mut compress_ws,
            &mut decompress_ws,
        )
    };
    if ws_rc != 0 {
        return None;
    }

    let mut workspace = vec![0u8; decompress_ws.max(1) as usize];
    let mut output = vec![0u8; uncompressed_size];
    let mut final_size = 0u32;
    let compressed = &raw[8..];

    let rc = unsafe {
        RtlDecompressBufferEx(
            COMPRESSION_FORMAT_XPRESS_HUFF,
            output.as_mut_ptr(),
            output.len() as u32,
            compressed.as_ptr(),
            compressed.len() as u32,
            &mut final_size,
            workspace.as_mut_ptr() as *mut c_void,
        )
    };
    if rc != 0 {
        return None;
    }

    output.truncate((final_size as usize).min(output.len()));
    Some(output)
}

pub fn parse_scca_referenced_files(scca: &[u8]) -> Vec<String> {
    if scca.len() < 0x6C || &scca[4..8] != b"SCCA" {
        return Vec::new();
    }

    let Ok(off_bytes) = scca[0x64..0x68].try_into() else {
        return Vec::new();
    };
    let Ok(size_bytes) = scca[0x68..0x6C].try_into() else {
        return Vec::new();
    };

    let str_offset = u32::from_le_bytes(off_bytes) as usize;
    let str_size = u32::from_le_bytes(size_bytes) as usize;

    let Some(str_end) = str_offset.checked_add(str_size) else {
        return Vec::new();
    };
    if str_end > scca.len() || str_size < 2 {
        return Vec::new();
    }

    let units: Vec<u16> = scca[str_offset..str_end]
        .as_chunks::<2>()
        .0
        .iter()
        .copied()
        .map(u16::from_le_bytes)
        .collect();

    let mut seen = HashSet::new();
    let mut out = Vec::new();

    for chunk in units.split(|&u| u == 0) {
        if chunk.is_empty() {
            continue;
        }
        let path_str = String::from_utf16_lossy(chunk);
        let lower = path_str.to_ascii_lowercase();
        if !PREFETCH_WATCHED_EXTS.iter().any(|ext| lower.ends_with(ext)) {
            continue;
        }
        if privacy::is_forbidden_path(Path::new(&path_str)) {
            continue;
        }
        if seen.insert(lower) {
            out.push(path_str);
            if out.len() >= MAX_PREFETCH_REFS_PER_FILE {
                break;
            }
        }
    }

    out
}

pub fn collect_recycle_bin_entries(drives: &[DriveInfo]) -> Vec<RecycleBinEntry> {
    let cutoff = Utc::now() - Duration::hours(24);
    let mut roots: Vec<PathBuf> = drives
        .iter()
        .filter(|d| d.drive_type == "fixed")
        .map(|d| PathBuf::from(format!(r"{}:\$Recycle.Bin", d.letter)))
        .collect();
    if roots.is_empty() {
        roots.push(PathBuf::from(r"C:\$Recycle.Bin"));
    }

    let mut out = Vec::new();
    for recycle_root in roots {
        let Ok(sid_dirs) = fs::read_dir(&recycle_root) else {
            continue;
        };
        for sid_entry in sid_dirs.flatten() {
            let sid_path = sid_entry.path();
            if !sid_path.is_dir() {
                continue;
            }
            let Ok(files) = fs::read_dir(&sid_path) else {
                continue;
            };
            for file_entry in files.flatten() {
                let name = file_entry.file_name();
                let Some(name_str) = name.to_str() else {
                    continue;
                };
                if !name_str.starts_with("$I") {
                    continue;
                }
                let Ok(bytes) = fs::read(file_entry.path()) else {
                    continue;
                };
                if let Some(parsed) = parse_recycle_bin_i_file(&bytes)
                    && parsed.deleted_at_utc >= cutoff
                {
                    out.push(parsed);
                }
            }
        }
    }

    out.sort_by_key(|a| std::cmp::Reverse(a.deleted_at_utc));
    out.truncate(MAX_RECENT_ENTRIES);
    out
}

pub fn parse_recycle_bin_i_file(data: &[u8]) -> Option<RecycleBinEntry> {
    if data.len() < 28 {
        return None;
    }

    let version = u64::from_le_bytes(data[0..8].try_into().ok()?);
    let original_size_bytes = u64::from_le_bytes(data[8..16].try_into().ok()?);
    let deleted_ticks = u64::from_le_bytes(data[16..24].try_into().ok()?);
    let deleted_at_utc = filetime_u64_to_utc(deleted_ticks)?;

    let path_bytes = match version {
        1 => &data[24..],
        2 => {
            let char_len = u32::from_le_bytes(data[24..28].try_into().ok()?) as usize;
            let byte_len = char_len.saturating_mul(2).min(data.len() - 28);
            &data[28..28 + byte_len]
        }
        _ => return None,
    };

    let units: Vec<u16> = path_bytes
        .as_chunks::<2>()
        .0
        .iter()
        .copied()
        .map(u16::from_le_bytes)
        .collect();
    let end = units.iter().position(|&c| c == 0).unwrap_or(units.len());
    let original_path = String::from_utf16_lossy(&units[..end]);
    if original_path.is_empty() {
        return None;
    }

    if privacy::is_forbidden_path(Path::new(&original_path)) {
        return None;
    }

    Some(RecycleBinEntry {
        original_path,
        deleted_at_utc,
        original_size_bytes,
    })
}

pub fn collect_drives() -> Vec<DriveInfo> {
    let mut buf = vec![0u16; 256];
    let len = unsafe { GetLogicalDriveStringsW(Some(&mut buf)) } as usize;
    if len == 0 {
        return Vec::new();
    }

    let mut out = Vec::new();
    for chunk in buf[..len.min(buf.len())].split(|&c| c == 0) {
        if chunk.is_empty() {
            continue;
        }
        let root_str = String::from_utf16_lossy(chunk);
        let letter = root_str
            .chars()
            .next()
            .unwrap_or('?')
            .to_ascii_uppercase()
            .to_string();

        let wroot = to_wide(&root_str);
        let drive_type = match unsafe { GetDriveTypeW(PCWSTR(wroot.as_ptr())) } {
            2 => "removable",
            3 => "fixed",
            4 => "remote",
            5 => "cdrom",
            6 => "ramdisk",
            _ => "unknown",
        }
        .to_string();

        let mut label_buf = [0u16; 261];
        let mut fs_buf = [0u16; 261];
        let ok = unsafe {
            GetVolumeInformationW(
                PCWSTR(wroot.as_ptr()),
                Some(&mut label_buf),
                None,
                None,
                None,
                Some(&mut fs_buf),
            )
            .is_ok()
        };

        let (label, file_system) = if ok {
            let lbl = utf16_z(&label_buf);
            let fs_name = utf16_z(&fs_buf);
            (
                (!lbl.is_empty()).then_some(lbl),
                (!fs_name.is_empty()).then_some(fs_name),
            )
        } else {
            (None, None)
        };

        out.push(DriveInfo {
            letter,
            drive_type,
            file_system,
            label,
        });
    }

    out
}

fn utf16_z(slice: &[u16]) -> String {
    let end = slice.iter().position(|&c| c == 0).unwrap_or(slice.len());
    String::from_utf16_lossy(&slice[..end])
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::platform::windows::WINDOWS_TO_UNIX_EPOCH_TICKS;

    fn unix_sec_to_filetime_ticks(unix_secs: u64) -> u64 {
        WINDOWS_TO_UNIX_EPOCH_TICKS + unix_secs * 10_000_000
    }

    #[test]
    fn parses_bam_binary_filetime() {
        let ticks = unix_sec_to_filetime_ticks(1_765_627_200);
        let mut raw = [0u8; 24];
        raw[..8].copy_from_slice(&ticks.to_le_bytes());

        let dt = parse_bam_binary_timestamp(&raw).unwrap();
        assert_eq!(dt.timestamp(), 1_765_627_200);
        assert!(parse_bam_binary_timestamp(&[1, 2, 3]).is_none());
    }

    #[test]
    fn resolves_current_user_sid_and_name() {
        let sid = current_user_sid().unwrap();
        assert!(sid.starts_with("S-1-5-"));
        let name = lookup_account_sid(&sid);
        assert!(name.is_some());
    }

    #[test]
    fn resolves_prefetch_volume_serial_paths_and_filters_probes() {
        let mut serial_map = HashMap::new();
        serial_map.insert(0xA4B2_C1D0, "D:".to_string());
        let device_map = vec![(r"\device\harddiskvolume1".to_string(), "C:".to_string())];

        assert_eq!(
            resolve_prefetch_path(
                r"\VOLUME{01da123456789abc-a4b2c1d0}\GAMES\TOOL.EXE",
                &device_map,
                &serial_map
            )
            .as_deref(),
            Some(r"D:\GAMES\TOOL.EXE")
        );

        assert!(should_probe_prefetch_file(
            r"C:\Users\P\mods\mod.jar",
            false
        ));
        assert!(should_probe_prefetch_file(
            r"C:\Users\P\Downloads\helper.exe",
            false
        ));
        assert!(should_probe_prefetch_file(r"D:\Tools\loader.dll", false));
        assert!(should_probe_prefetch_file(
            r"C:\Users\P\AppData\Local\Custom\app.dll",
            true
        ));
        assert!(!should_probe_prefetch_file(
            r"C:\Users\P\AppData\Local\Discord\app-1.0\ffmpeg.dll",
            false
        ));
        assert!(!should_probe_prefetch_file(
            r"C:\Windows\System32\kernel32.dll",
            true
        ));
    }

    #[test]
    fn parses_scca_referenced_files_filters_extensions_and_privacy() {
        let mut buf = vec![0u8; 0x100];
        buf[0..4].copy_from_slice(&30u32.to_le_bytes());
        buf[4..8].copy_from_slice(b"SCCA");

        let strings = [
            r"\VOLUME{1}\USERS\PLAYER\DOWNLOADS\INJECTOR.EXE",
            r"\VOLUME{1}\USERS\PLAYER\DOWNLOADS\CHEAT.DLL",
            r"\VOLUME{1}\USERS\PLAYER\DOWNLOADS\cheat.dll",
            r"\VOLUME{1}\MODS\EXTRA.JAR",
            r"\VOLUME{1}\WINDOWS\SYSTEM32\LOCALE.NLS",
            r"\VOLUME{1}\USERS\PLAYER\APPDATA\LOCAL\GOOGLE\CHROME\USER DATA\DEFAULT\HELPER.DLL",
        ];

        let str_offset = buf.len() as u32;
        for s in strings {
            for u in to_wide(s) {
                buf.extend_from_slice(&u.to_le_bytes());
            }
        }
        let str_size = (buf.len() as u32) - str_offset;
        buf[0x64..0x68].copy_from_slice(&str_offset.to_le_bytes());
        buf[0x68..0x6C].copy_from_slice(&str_size.to_le_bytes());

        let refs = parse_scca_referenced_files(&buf);
        assert_eq!(
            refs,
            vec![
                r"\VOLUME{1}\USERS\PLAYER\DOWNLOADS\INJECTOR.EXE",
                r"\VOLUME{1}\USERS\PLAYER\DOWNLOADS\CHEAT.DLL",
                r"\VOLUME{1}\MODS\EXTRA.JAR",
            ]
        );
    }

    #[test]
    fn parses_recycle_bin_v1_and_v2_and_blocks_sensitive_paths() {
        let ticks = unix_sec_to_filetime_ticks(1_765_627_200);

        let mut v1 = Vec::new();
        v1.extend_from_slice(&1u64.to_le_bytes());
        v1.extend_from_slice(&4096u64.to_le_bytes());
        v1.extend_from_slice(&ticks.to_le_bytes());
        for u in to_wide(r"C:\Users\Player\Downloads\cheat.jar") {
            v1.extend_from_slice(&u.to_le_bytes());
        }
        let parsed_v1 = parse_recycle_bin_i_file(&v1).unwrap();
        assert_eq!(
            parsed_v1.original_path,
            r"C:\Users\Player\Downloads\cheat.jar"
        );
        assert_eq!(parsed_v1.original_size_bytes, 4096);
        assert_eq!(parsed_v1.deleted_at_utc.timestamp(), 1_765_627_200);

        let path_v2 = to_wide(r"D:\Gry\mod.jar");
        let mut v2 = Vec::new();
        v2.extend_from_slice(&2u64.to_le_bytes());
        v2.extend_from_slice(&8192u64.to_le_bytes());
        v2.extend_from_slice(&ticks.to_le_bytes());
        v2.extend_from_slice(&(path_v2.len() as u32).to_le_bytes());
        for u in path_v2 {
            v2.extend_from_slice(&u.to_le_bytes());
        }
        let parsed_v2 = parse_recycle_bin_i_file(&v2).unwrap();
        assert_eq!(parsed_v2.original_path, r"D:\Gry\mod.jar");
        assert_eq!(parsed_v2.original_size_bytes, 8192);

        let forbidden_path =
            to_wide(r"C:\Users\Player\AppData\Roaming\.minecraft\launcher_accounts.json");
        let mut v2_secret = Vec::new();
        v2_secret.extend_from_slice(&2u64.to_le_bytes());
        v2_secret.extend_from_slice(&512u64.to_le_bytes());
        v2_secret.extend_from_slice(&ticks.to_le_bytes());
        v2_secret.extend_from_slice(&(forbidden_path.len() as u32).to_le_bytes());
        for u in forbidden_path {
            v2_secret.extend_from_slice(&u.to_le_bytes());
        }
        assert!(parse_recycle_bin_i_file(&v2_secret).is_none());
    }

    #[test]
    fn resolves_nt_device_paths_and_filters_system_bam_paths() {
        let device_map = vec![
            (r"\device\harddiskvolume10".to_string(), "D:".to_string()),
            (r"\device\harddiskvolume1".to_string(), "C:".to_string()),
        ];

        assert_eq!(
            resolve_nt_device_path(
                r"\Device\HarddiskVolume1\Users\Player\Downloads\tool.exe",
                &device_map
            )
            .as_deref(),
            Some(r"C:\Users\Player\Downloads\tool.exe")
        );
        assert_eq!(
            resolve_nt_device_path(r"\Device\HarddiskVolume10\Games\app.exe", &device_map)
                .as_deref(),
            Some(r"D:\Games\app.exe")
        );

        assert!(!is_non_system_bam_path(
            Some(r"C:\Windows\System32\cmd.exe"),
            ""
        ));
        assert!(!is_non_system_bam_path(
            Some(r"C:\Program Files\Java\bin\javaw.exe"),
            ""
        ));
        assert!(!is_non_system_bam_path(
            Some(r"C:\Program Files (x86)\Steam\steam.exe"),
            ""
        ));
        assert!(is_non_system_bam_path(
            Some(r"C:\Users\Player\Downloads\Windows\tool.exe"),
            ""
        ));
    }
}
