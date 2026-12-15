use std::collections::BTreeSet;
use std::ffi::c_void;
use std::mem::size_of;
use std::path::{Path, PathBuf};
use std::sync::LazyLock;
use std::time::Instant;

use chrono::{DateTime, Utc};
use regex::Regex;
use windows::Win32::Foundation::{
    ERROR_ACCESS_DENIED, ERROR_EVT_CHANNEL_NOT_FOUND, ERROR_INSUFFICIENT_BUFFER,
    ERROR_NO_MORE_ITEMS,
};
use windows::Win32::Storage::FileSystem::{
    CreateFileW, FILE_ATTRIBUTE_NORMAL, FILE_SHARE_DELETE, FILE_SHARE_READ, FILE_SHARE_WRITE,
    OPEN_EXISTING,
};
use windows::Win32::System::EventLog::{
    EVT_HANDLE, EvtClose, EvtNext, EvtQuery, EvtQueryChannelPath, EvtQueryReverseDirection,
    EvtRender, EvtRenderEventXml,
};
use windows::Win32::System::IO::DeviceIoControl;
use windows::Win32::System::Ioctl::{FSCTL_QUERY_USN_JOURNAL, USN_JOURNAL_DATA_V0};
use windows::Win32::System::Registry::{HKEY, HKEY_LOCAL_MACHINE, KEY_READ, RegOpenKeyExW};
use windows::Win32::System::Services::{
    CloseServiceHandle, OpenSCManagerW, OpenServiceW, QUERY_SERVICE_CONFIGW, QueryServiceConfigW,
    QueryServiceStatusEx, SC_HANDLE, SC_MANAGER_CONNECT, SC_STATUS_PROCESS_INFO,
    SERVICE_QUERY_CONFIG, SERVICE_QUERY_STATUS, SERVICE_STATUS_PROCESS,
};
use windows::Win32::System::Threading::{OpenProcess, PROCESS_QUERY_LIMITED_INFORMATION};
use windows::core::PCWSTR;

use crate::platform::windows::process::query_start_time_from_handle;
use crate::platform::windows::{
    OwnedHandle, OwnedHkey, filetime_u64_to_utc, reg_read_u32, to_wide,
};
use crate::schema::{
    CollectorDiagnostic, CollectorStatus, UsnJournalInfo, WindowsEventEntry, WindowsServiceInfo,
};

const GENERIC_READ_ACCESS: u32 = 0x8000_0000;
const WATCHED_SERVICES: &[&str] = &["DPS", "PcaSvc", "SysMain", "DiagTrack", "EventLog"];

const MIN_SANE_USN_YEAR: i64 = 946_684_800;
const MAX_SANE_USN_YEAR: i64 = 4_102_444_800;
const MAX_USB_EVENTS_PER_CHANNEL: usize = 30;
const MAX_EVENT_DETAIL_LEN: usize = 256;

struct EvtHandleGuard(EVT_HANDLE);

impl Drop for EvtHandleGuard {
    fn drop(&mut self) {
        if !self.0.is_invalid() {
            unsafe {
                let _ = EvtClose(self.0);
            }
        }
    }
}

struct ScHandleGuard(SC_HANDLE);

impl Drop for ScHandleGuard {
    fn drop(&mut self) {
        if !self.0.is_invalid() {
            unsafe {
                let _ = CloseServiceHandle(self.0);
            }
        }
    }
}

pub fn query_usn_journals(game_dirs: &[PathBuf]) -> Vec<UsnJournalInfo> {
    let mut drives = BTreeSet::new();
    drives.insert('C');

    for dir in game_dirs {
        if let Some(letter) = extract_drive_letter(dir) {
            drives.insert(letter);
        }
    }

    drives.into_iter().map(query_single_usn_journal).collect()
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

fn query_single_usn_journal(drive: char) -> UsnJournalInfo {
    let volume = format!("{drive}:");
    let dev_path = to_wide(&format!(r"\\.\{drive}:"));

    let handle = match unsafe {
        CreateFileW(
            PCWSTR(dev_path.as_ptr()),
            GENERIC_READ_ACCESS,
            FILE_SHARE_READ | FILE_SHARE_WRITE | FILE_SHARE_DELETE,
            None,
            OPEN_EXISTING,
            FILE_ATTRIBUTE_NORMAL,
            None,
        )
    } {
        Ok(h) => h,
        Err(e) => {
            let status = if e.code() == ERROR_ACCESS_DENIED.to_hresult() {
                CollectorStatus::PermissionDenied
            } else {
                CollectorStatus::Error
            };
            return UsnJournalInfo {
                volume,
                status,
                usn_journal_id: None,
                created_utc: None,
                first_usn: None,
                next_usn: None,
                lowest_valid_usn: None,
                max_size: None,
                error: Some(e.to_string()),
            };
        }
    };
    let _guard = OwnedHandle(handle);

    let mut data = USN_JOURNAL_DATA_V0::default();
    let mut bytes_returned = 0u32;

    let res = unsafe {
        DeviceIoControl(
            handle,
            FSCTL_QUERY_USN_JOURNAL,
            None,
            0,
            Some(&mut data as *mut _ as *mut c_void),
            size_of::<USN_JOURNAL_DATA_V0>() as u32,
            Some(&mut bytes_returned),
            None,
        )
    };

    match res {
        Ok(()) => {
            let created_utc = filetime_u64_to_utc(data.UsnJournalID).filter(|dt| {
                let ts = dt.timestamp();
                (MIN_SANE_USN_YEAR..=MAX_SANE_USN_YEAR).contains(&ts)
            });

            UsnJournalInfo {
                volume,
                status: CollectorStatus::Ok,
                usn_journal_id: Some(data.UsnJournalID),
                created_utc,
                first_usn: Some(data.FirstUsn),
                next_usn: Some(data.NextUsn),
                lowest_valid_usn: Some(data.LowestValidUsn),
                max_size: Some(data.MaximumSize),
                error: None,
            }
        }
        Err(e) => {
            let status = if e.code() == ERROR_ACCESS_DENIED.to_hresult() {
                CollectorStatus::PermissionDenied
            } else {
                CollectorStatus::Unavailable
            };
            UsnJournalInfo {
                volume,
                status,
                usn_journal_id: None,
                created_utc: None,
                first_usn: None,
                next_usn: None,
                lowest_valid_usn: None,
                max_size: None,
                error: Some(e.to_string()),
            }
        }
    }
}

pub fn query_tampering_events() -> (Vec<WindowsEventEntry>, Vec<CollectorDiagnostic>) {
    let queries = [
        ("Application", "*[System[(EventID=3079)]]", 3079u32),
        ("System", "*[System[(EventID=104)]]", 104u32),
        ("Security", "*[System[(EventID=1102)]]", 1102u32),
    ];

    let mut entries = Vec::new();
    let mut diagnostics = Vec::new();

    for (channel, xpath, fallback_id) in queries {
        let t = Instant::now();
        match query_event_channel(channel, xpath, fallback_id, 5) {
            Ok(mut list) => {
                let count = list.len();
                entries.append(&mut list);
                diagnostics.push(CollectorDiagnostic {
                    module: format!("windows.eventlog.{channel}"),
                    status: CollectorStatus::Ok,
                    duration_ms: t.elapsed().as_millis() as u64,
                    detail: Some(format!("wpisy: {count}")),
                });
            }
            Err((status, msg)) => {
                diagnostics.push(CollectorDiagnostic {
                    module: format!("windows.eventlog.{channel}"),
                    status,
                    duration_ms: t.elapsed().as_millis() as u64,
                    detail: Some(msg),
                });
            }
        }
    }

    entries.sort_by(|a, b| b.timestamp_utc.cmp(&a.timestamp_utc));
    (entries, diagnostics)
}

pub fn query_usb_events() -> (Vec<WindowsEventEntry>, Vec<CollectorDiagnostic>) {
    let queries = [
        (
            "Microsoft-Windows-DriverFrameworks-UserMode/Operational",
            "*[System[(EventID=2100 or EventID=2102) and TimeCreated[timediff(@SystemTime) <= 3600000]]]",
            2100u32,
            "windows.usb.driverframeworks",
        ),
        (
            "Microsoft-Windows-Kernel-PnP/Configuration",
            "*[System[(EventID=20001 or EventID=20003) and TimeCreated[timediff(@SystemTime) <= 3600000]]]",
            20001u32,
            "windows.usb.kernel_pnp",
        ),
        (
            "System",
            "*[System[(EventID=20001 or EventID=20003 or EventID=2100 or EventID=2102) and TimeCreated[timediff(@SystemTime) <= 3600000]]]",
            20001u32,
            "windows.usb.system",
        ),
    ];

    let mut entries = Vec::new();
    let mut diagnostics = Vec::new();

    for (channel, xpath, fallback_id, mod_name) in queries {
        let t = Instant::now();
        match query_event_channel(channel, xpath, fallback_id, MAX_USB_EVENTS_PER_CHANNEL) {
            Ok(mut list) => {
                let count = list.len();
                entries.append(&mut list);
                diagnostics.push(CollectorDiagnostic {
                    module: mod_name.to_string(),
                    status: CollectorStatus::Ok,
                    duration_ms: t.elapsed().as_millis() as u64,
                    detail: Some(format!("zdarzenia: {count}")),
                });
            }
            Err((status, msg)) => {
                diagnostics.push(CollectorDiagnostic {
                    module: mod_name.to_string(),
                    status,
                    duration_ms: t.elapsed().as_millis() as u64,
                    detail: Some(msg),
                });
            }
        }
    }

    entries.sort_by(|a, b| b.timestamp_utc.cmp(&a.timestamp_utc));
    (entries, diagnostics)
}

fn query_event_channel(
    channel: &str,
    xpath: &str,
    fallback_id: u32,
    max_events: usize,
) -> Result<Vec<WindowsEventEntry>, (CollectorStatus, String)> {
    let wchannel = to_wide(channel);
    let wxpath = to_wide(xpath);
    let flags = EvtQueryChannelPath.0 | EvtQueryReverseDirection.0;

    let query = unsafe {
        EvtQuery(
            None,
            PCWSTR(wchannel.as_ptr()),
            PCWSTR(wxpath.as_ptr()),
            flags,
        )
    }
    .map_err(|e| {
        let status = if e.code() == ERROR_ACCESS_DENIED.to_hresult() {
            CollectorStatus::PermissionDenied
        } else if e.code() == ERROR_EVT_CHANNEL_NOT_FOUND.to_hresult() {
            CollectorStatus::Unavailable
        } else {
            CollectorStatus::Error
        };
        (status, e.to_string())
    })?;
    let _query_guard = EvtHandleGuard(query);

    let mut out = Vec::new();
    let mut raw_events = [0isize; 16];

    while out.len() < max_events {
        let want = (max_events - out.len()).min(raw_events.len());
        let mut returned = 0u32;
        if let Err(e) = unsafe { EvtNext(query, &mut raw_events[..want], 2000, 0, &mut returned) } {
            if e.code() == ERROR_NO_MORE_ITEMS.to_hresult() {
                break;
            }
            return Err((CollectorStatus::Error, e.to_string()));
        }
        if returned == 0 {
            break;
        }
        for &raw_handle in &raw_events[..returned as usize] {
            let evt = EVT_HANDLE(raw_handle);
            let _evt_guard = EvtHandleGuard(evt);
            if let Some(xml) = render_event_xml(evt)
                && let Some(parsed) = parse_event_xml(channel, &xml, fallback_id)
            {
                out.push(parsed);
            }
        }
    }

    Ok(out)
}

fn render_event_xml(evt: EVT_HANDLE) -> Option<String> {
    let mut buf_used = 0u32;
    let mut prop_count = 0u32;

    let _ = unsafe {
        EvtRender(
            None,
            evt,
            EvtRenderEventXml.0,
            0,
            None,
            &mut buf_used,
            &mut prop_count,
        )
    };
    if buf_used == 0 {
        return None;
    }

    let mut buf = vec![0u16; (buf_used as usize).div_ceil(2)];
    unsafe {
        EvtRender(
            None,
            evt,
            EvtRenderEventXml.0,
            (buf.len() * 2) as u32,
            Some(buf.as_mut_ptr() as *mut c_void),
            &mut buf_used,
            &mut prop_count,
        )
        .ok()?;
    }

    let end = buf.iter().position(|&c| c == 0).unwrap_or(buf.len());
    Some(String::from_utf16_lossy(&buf[..end]))
}

static PROVIDER_RE: LazyLock<Regex> =
    LazyLock::new(|| Regex::new(r#"<Provider[^>]*\bName=['"]([^'"]+)['"]"#).unwrap());
static TIME_CREATED_RE: LazyLock<Regex> =
    LazyLock::new(|| Regex::new(r#"<TimeCreated[^>]*\bSystemTime=['"]([^'"]+)['"]"#).unwrap());
static EVENT_ID_RE: LazyLock<Regex> =
    LazyLock::new(|| Regex::new(r#"<EventID[^>]*>(\d+)</EventID>"#).unwrap());
static DEVICE_DETAIL_RE: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(
        r#"<(?:DeviceInstanceId|InstanceId|DriverName|DeviceName)>([^<]+)</(?:DeviceInstanceId|InstanceId|DriverName|DeviceName)>"#,
    )
    .unwrap()
});
static EVENT_DATA_RE: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(r#"<Data\s+Name=['"](?:DeviceInstanceId|DeviceName|DriverName|InstanceId)['"][^>]*>([^<]+)</Data>"#).unwrap()
});

fn parse_event_xml(channel: &str, xml: &str, fallback_id: u32) -> Option<WindowsEventEntry> {
    let time_str = TIME_CREATED_RE.captures(xml)?.get(1)?.as_str();
    let timestamp_utc = DateTime::parse_from_rfc3339(time_str)
        .ok()?
        .with_timezone(&Utc);
    let provider = PROVIDER_RE
        .captures(xml)
        .and_then(|c| c.get(1))
        .map(|m| m.as_str().to_string())
        .unwrap_or_default();
    let event_id = EVENT_ID_RE
        .captures(xml)
        .and_then(|c| c.get(1))
        .and_then(|m| m.as_str().parse::<u32>().ok())
        .unwrap_or(fallback_id);

    let detail = DEVICE_DETAIL_RE
        .captures(xml)
        .or_else(|| EVENT_DATA_RE.captures(xml))
        .and_then(|c| c.get(1))
        .map(|m| truncate_detail(m.as_str().trim()))
        .filter(|s| !s.is_empty());

    Some(WindowsEventEntry {
        channel: channel.to_string(),
        provider,
        event_id,
        timestamp_utc,
        detail,
    })
}

fn truncate_detail(s: &str) -> String {
    if s.len() <= MAX_EVENT_DETAIL_LEN {
        return s.to_string();
    }
    let mut end = MAX_EVENT_DETAIL_LEN;
    while end > 0 && !s.is_char_boundary(end) {
        end -= 1;
    }
    s[..end].to_string()
}

pub fn query_watched_services() -> Result<Vec<WindowsServiceInfo>, String> {
    let scm = unsafe { OpenSCManagerW(None, None, SC_MANAGER_CONNECT) }
        .map_err(|e| format!("OpenSCManagerW: {e}"))?;
    let _scm_guard = ScHandleGuard(scm);

    let mut out = Vec::with_capacity(WATCHED_SERVICES.len());
    for &name in WATCHED_SERVICES {
        if let Some(info) = query_single_service(scm, name) {
            out.push(info);
        }
    }
    Ok(out)
}

pub(crate) fn query_service_status_by_name(name: &str) -> Option<WindowsServiceInfo> {
    let scm = unsafe { OpenSCManagerW(None, None, SC_MANAGER_CONNECT) }.ok()?;
    let _scm_guard = ScHandleGuard(scm);
    query_single_service(scm, name)
}

fn query_single_service(scm: SC_HANDLE, name: &str) -> Option<WindowsServiceInfo> {
    let wname = to_wide(name);
    let svc = unsafe {
        OpenServiceW(
            scm,
            PCWSTR(wname.as_ptr()),
            SERVICE_QUERY_STATUS | SERVICE_QUERY_CONFIG,
        )
    }
    .ok()?;
    let _svc_guard = ScHandleGuard(svc);

    let mut status_buf = vec![0u8; size_of::<SERVICE_STATUS_PROCESS>()];
    let mut needed = 0u32;
    unsafe {
        QueryServiceStatusEx(
            svc,
            SC_STATUS_PROCESS_INFO,
            Some(&mut status_buf),
            &mut needed,
        )
        .ok()?;
    }
    let ssp =
        unsafe { std::ptr::read_unaligned(status_buf.as_ptr() as *const SERVICE_STATUS_PROCESS) };

    let start_type = query_service_start_type(svc)
        .unwrap_or("unknown")
        .to_string();
    let pid = (ssp.dwProcessId != 0).then_some(ssp.dwProcessId);
    let start_time_utc = pid.and_then(|p| {
        let h = unsafe { OpenProcess(PROCESS_QUERY_LIMITED_INFORMATION, false, p) }.ok()?;
        let _g = OwnedHandle(h);
        query_start_time_from_handle(h)
    });

    Some(WindowsServiceInfo {
        name: name.to_string(),
        state: service_state_name(ssp.dwCurrentState.0).to_string(),
        start_type,
        pid,
        start_time_utc,
    })
}

fn query_service_start_type(svc: SC_HANDLE) -> Option<&'static str> {
    let mut needed = 0u32;
    let res = unsafe { QueryServiceConfigW(svc, None, 0, &mut needed) };
    if let Err(e) = res
        && (e.code() != ERROR_INSUFFICIENT_BUFFER.to_hresult() || needed == 0)
    {
        return None;
    }

    let mut buf = vec![0u8; needed as usize];
    unsafe {
        QueryServiceConfigW(
            svc,
            Some(buf.as_mut_ptr() as *mut QUERY_SERVICE_CONFIGW),
            buf.len() as u32,
            &mut needed,
        )
        .ok()?;
    }

    let cfg = unsafe { std::ptr::read_unaligned(buf.as_ptr() as *const QUERY_SERVICE_CONFIGW) };
    Some(match cfg.dwStartType.0 {
        0 => "boot",
        1 => "system",
        2 => "auto",
        3 => "manual",
        4 => "disabled",
        _ => "unknown",
    })
}

fn service_state_name(state: u32) -> &'static str {
    match state {
        1 => "stopped",
        2 => "start_pending",
        3 => "stop_pending",
        4 => "running",
        5 => "continue_pending",
        6 => "pause_pending",
        7 => "paused",
        _ => "unknown",
    }
}

pub fn read_enable_prefetcher() -> Option<u32> {
    let subkey = to_wide(
        r"SYSTEM\CurrentControlSet\Control\Session Manager\Memory Management\PrefetchParameters",
    );
    let mut hkey = HKEY::default();
    unsafe {
        RegOpenKeyExW(
            HKEY_LOCAL_MACHINE,
            PCWSTR(subkey.as_ptr()),
            Some(0),
            KEY_READ,
            &mut hkey,
        )
        .ok()
        .ok()?;
    }
    let _guard = OwnedHkey(hkey);
    reg_read_u32(hkey, "EnablePrefetcher")
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parses_rendered_event_log_xml_and_usb_detail() {
        let xml = r#"<Event xmlns='http://schemas.microsoft.com/win/2004/08/events/event'><System><Provider Name='Microsoft-Windows-Ntfs'/><EventID>3079</EventID><TimeCreated SystemTime='2026-12-13T11:22:33.1234567Z'/></System></Event>"#;
        let entry = parse_event_xml("Application", xml, 3079).unwrap();
        assert_eq!(entry.channel, "Application");
        assert_eq!(entry.provider, "Microsoft-Windows-Ntfs");
        assert_eq!(entry.event_id, 3079);
        assert!(entry.detail.is_none());
        assert_eq!(
            entry.timestamp_utc.to_rfc3339(),
            "2026-12-13T11:22:33.123456700+00:00"
        );

        let usb_xml = r#"<Event><System><Provider Name='Microsoft-Windows-DriverFrameworks-UserMode'/><EventID>2100</EventID><TimeCreated SystemTime='2026-12-14T18:10:00Z'/></System><UserData><UMDFHostDeviceRequest><InstanceId>USB\VID_046D&amp;PID_C08B\1234</InstanceId></UMDFHostDeviceRequest></UserData></Event>"#;
        let usb = parse_event_xml(
            "Microsoft-Windows-DriverFrameworks-UserMode/Operational",
            usb_xml,
            2100,
        )
        .unwrap();
        assert_eq!(usb.event_id, 2100);
        assert_eq!(
            usb.detail.as_deref(),
            Some(r"USB\VID_046D&amp;PID_C08B\1234")
        );
    }
}
