use std::collections::{BTreeSet, HashMap, HashSet};
use std::ffi::c_void;
use std::io::Read;
use std::net::{IpAddr, Ipv4Addr};
use std::os::windows::process::CommandExt;
use std::path::PathBuf;
use std::process::{Command, Stdio};
use std::thread;
use std::time::{Duration, Instant};

use serde::Deserialize;
use windows::Win32::Foundation::{
    ERROR_ACCESS_DENIED, FreeLibrary, GetLastError, HMODULE, NO_ERROR,
};
use windows::Win32::NetworkManagement::Dns::{
    DNS_QUERY_NO_WIRE_QUERY, DNS_RECORDA, DNS_TYPE, DNS_TYPE_A, DNS_TYPE_AAAA, DNS_TYPE_CNAME,
    DnsFree, DnsFreeFlat, DnsFreeRecordList, DnsQuery_W,
};
use windows::Win32::System::LibraryLoader::{GetProcAddress, LoadLibraryW};
use windows::core::{BOOL, PCSTR, PCWSTR};

use crate::platform::windows::tampering::query_service_status_by_name;
use crate::platform::windows::tcp::ipv6_or_mapped_from_bytes;
use crate::platform::windows::to_wide;
use crate::schema::CollectorStatus;

const MAX_DNS_CACHE_DOMAINS: usize = 2000;
const MAX_DNS_CACHE_NODES: usize = 100_000;
const WMI_FALLBACK_TIMEOUT: Duration = Duration::from_secs(3);
const CREATE_NO_WINDOW: u32 = 0x0800_0000;

const RPC_S_SERVER_UNAVAILABLE: u32 = 1722;
const EPT_S_NOT_REGISTERED: u32 = 1753;
const DNS_INFO_NO_RECORDS: u32 = 9501;

#[derive(Debug)]
pub struct DnsCacheSnapshot {
    pub domains: Vec<String>,
    pub ip_map: HashMap<String, Vec<String>>,
    pub status: CollectorStatus,
    pub detail: String,
}

impl Default for DnsCacheSnapshot {
    fn default() -> Self {
        Self {
            domains: Vec::new(),
            ip_map: HashMap::new(),
            status: CollectorStatus::Unavailable,
            detail: "domeny: 0".to_string(),
        }
    }
}

#[repr(C)]
struct DnsCacheEntry {
    next: *mut DnsCacheEntry,
    name: *mut u16,
    record_type: u16,
    data_length: u16,
    flags: u32,
}

type DnsGetCacheDataTableFn = unsafe extern "system" fn(*mut *mut DnsCacheEntry) -> BOOL;
type DnsGetCacheDataTableExFn = unsafe extern "system" fn(PCWSTR, *mut *mut DnsCacheEntry) -> u32;

struct OwnedLibrary(HMODULE);

impl Drop for OwnedLibrary {
    fn drop(&mut self) {
        if !self.0.is_invalid() {
            unsafe {
                let _ = FreeLibrary(self.0);
            }
        }
    }
}

enum DnsApiOutcome {
    Entries {
        domains: Vec<String>,
        ip_map: HashMap<String, Vec<String>>,
    },
    Empty {
        blocked_by_token: bool,
        status_code: u32,
    },
    Error {
        status_code: u32,
        message: String,
    },
}

pub fn read_dns_cache() -> DnsCacheSnapshot {
    let api_outcome = read_dns_cache_via_dnsapi();
    if let DnsApiOutcome::Entries { domains, ip_map } = api_outcome {
        let count = domains.len();
        return DnsCacheSnapshot {
            domains,
            ip_map,
            status: CollectorStatus::Ok,
            detail: format!("domeny: {count} (źródło: dnsapi)"),
        };
    }

    let svc_info = query_service_status_by_name("Dnscache");
    if let Some(ref svc) = svc_info
        && !svc.state.eq_ignore_ascii_case("running")
    {
        return DnsCacheSnapshot {
            domains: Vec::new(),
            ip_map: HashMap::new(),
            status: CollectorStatus::Unavailable,
            detail: format!(
                "domeny: 0 (usługa Dnscache nie działa: stan={}, start={})",
                svc.state, svc.start_type
            ),
        };
    }

    let svc_label = svc_info
        .as_ref()
        .map(|s| format!("{}/{}", s.state, s.start_type))
        .unwrap_or_else(|| "nieznany".to_string());

    let dnsapi_desc = match &api_outcome {
        DnsApiOutcome::Empty {
            blocked_by_token: true,
            ..
        } => "zablokowane (ograniczony token/AppContainer)".to_string(),
        DnsApiOutcome::Empty {
            blocked_by_token: false,
            status_code,
        } => format!("pusta tabela (kod={status_code})"),
        DnsApiOutcome::Error {
            status_code,
            message,
        } => format!("{message} (kod={status_code})"),
        DnsApiOutcome::Entries { .. } => unreachable!(),
    };

    match read_dns_cache_via_wmi_fallback() {
        Ok((domains, ip_map)) if !domains.is_empty() => {
            let count = domains.len();
            DnsCacheSnapshot {
                domains,
                ip_map,
                status: CollectorStatus::Ok,
                detail: format!(
                    "domeny: {count} (źródło: WMI MSFT_DNSClientCache; dnsapi: {dnsapi_desc})"
                ),
            }
        }
        Ok((domains, ip_map)) => {
            let status = match &api_outcome {
                DnsApiOutcome::Empty {
                    blocked_by_token: false,
                    ..
                } => CollectorStatus::Ok,
                DnsApiOutcome::Empty {
                    blocked_by_token: true,
                    ..
                } => CollectorStatus::PermissionDenied,
                DnsApiOutcome::Error { status_code, .. }
                    if *status_code == ERROR_ACCESS_DENIED.0 =>
                {
                    CollectorStatus::PermissionDenied
                }
                DnsApiOutcome::Error { status_code, .. }
                    if *status_code == RPC_S_SERVER_UNAVAILABLE
                        || *status_code == EPT_S_NOT_REGISTERED =>
                {
                    CollectorStatus::Unavailable
                }
                DnsApiOutcome::Error { .. } => CollectorStatus::Error,
                DnsApiOutcome::Entries { .. } => CollectorStatus::Ok,
            };
            let detail = match &api_outcome {
                DnsApiOutcome::Empty {
                    blocked_by_token: false,
                    ..
                } => format!(
                    "domeny: 0 (cache DNS pusty; Dnscache: {svc_label}; dnsapi: {dnsapi_desc}; wmi: 0)"
                ),
                _ => format!("domeny: 0 (Dnscache: {svc_label}; dnsapi: {dnsapi_desc}; wmi: 0)"),
            };
            DnsCacheSnapshot {
                domains,
                ip_map,
                status,
                detail,
            }
        }
        Err(wmi_err) => {
            let (status, reason_prefix) = match &api_outcome {
                DnsApiOutcome::Empty {
                    blocked_by_token: false,
                    ..
                } => (CollectorStatus::Ok, "cache DNS pusty; "),
                DnsApiOutcome::Empty {
                    blocked_by_token: true,
                    ..
                } => (CollectorStatus::PermissionDenied, ""),
                DnsApiOutcome::Error { status_code, .. }
                    if *status_code == ERROR_ACCESS_DENIED.0 =>
                {
                    (CollectorStatus::PermissionDenied, "")
                }
                DnsApiOutcome::Error { status_code, .. }
                    if *status_code == RPC_S_SERVER_UNAVAILABLE
                        || *status_code == EPT_S_NOT_REGISTERED =>
                {
                    (CollectorStatus::Unavailable, "")
                }
                DnsApiOutcome::Error { .. } => (CollectorStatus::Error, ""),
                DnsApiOutcome::Entries { .. } => (CollectorStatus::Ok, ""),
            };
            DnsCacheSnapshot {
                domains: Vec::new(),
                ip_map: HashMap::new(),
                status,
                detail: format!(
                    "domeny: 0 ({reason_prefix}Dnscache: {svc_label}; dnsapi: {dnsapi_desc}; wmi: {wmi_err})"
                ),
            }
        }
    }
}

fn read_dns_cache_via_dnsapi() -> DnsApiOutcome {
    let dll_name = to_wide("dnsapi.dll");
    let Ok(module) = (unsafe { LoadLibraryW(PCWSTR(dll_name.as_ptr())) }) else {
        let code = unsafe { GetLastError().0 };
        return DnsApiOutcome::Error {
            status_code: code,
            message: "LoadLibraryW(dnsapi.dll) nie powiodło się".to_string(),
        };
    };
    let _lib_guard = OwnedLibrary(module);

    let ex_proc =
        unsafe { GetProcAddress(module, PCSTR(c"DnsGetCacheDataTableEx".as_ptr().cast())) };
    let basic_proc =
        unsafe { GetProcAddress(module, PCSTR(c"DnsGetCacheDataTable".as_ptr().cast())) };

    let mut head: *mut DnsCacheEntry = std::ptr::null_mut();

    if let Some(proc_addr) = ex_proc {
        let get_table_ex: DnsGetCacheDataTableExFn = unsafe { std::mem::transmute(proc_addr) };
        let status_code = unsafe { get_table_ex(PCWSTR::null(), &mut head) };

        if status_code == DNS_INFO_NO_RECORDS {
            return DnsApiOutcome::Empty {
                blocked_by_token: false,
                status_code,
            };
        }
        if status_code != NO_ERROR.0 {
            return DnsApiOutcome::Error {
                status_code,
                message: format!(
                    "DnsGetCacheDataTableEx błąd ({})",
                    describe_dns_error(status_code)
                ),
            };
        }
        if head.is_null() {
            let blocked_by_token = basic_proc.is_some_and(|p| {
                let get_table: DnsGetCacheDataTableFn = unsafe { std::mem::transmute(p) };
                let mut probe: *mut DnsCacheEntry = std::ptr::null_mut();
                let ok = unsafe { get_table(&mut probe) };
                if !probe.is_null() {
                    free_dns_cache_list(probe);
                }
                !ok.as_bool()
            });
            return DnsApiOutcome::Empty {
                blocked_by_token,
                status_code: 0,
            };
        }
    } else if let Some(proc_addr) = basic_proc {
        let get_table: DnsGetCacheDataTableFn = unsafe { std::mem::transmute(proc_addr) };
        let ok = unsafe { get_table(&mut head) };
        if !ok.as_bool() {
            let code = unsafe { GetLastError().0 };
            if code == DNS_INFO_NO_RECORDS {
                return DnsApiOutcome::Empty {
                    blocked_by_token: false,
                    status_code: code,
                };
            }
            return DnsApiOutcome::Error {
                status_code: code,
                message: format!(
                    "DnsGetCacheDataTable zwróciło FALSE ({})",
                    describe_dns_error(code)
                ),
            };
        }
        if head.is_null() {
            return DnsApiOutcome::Empty {
                blocked_by_token: false,
                status_code: 0,
            };
        }
    } else {
        return DnsApiOutcome::Error {
            status_code: 0,
            message: "brak eksportu DnsGetCacheDataTable(Ex) w dnsapi.dll".to_string(),
        };
    }

    let mut all_domains: BTreeSet<String> = BTreeSet::new();
    let mut queries: Vec<(String, u16)> = Vec::new();
    let mut seen_queries: HashSet<(String, u16)> = HashSet::new();

    let mut cur = head;
    let mut visited = 0usize;
    while !cur.is_null() && visited < MAX_DNS_CACHE_NODES {
        visited += 1;
        let (next, name_ptr, rec_type) = unsafe { ((*cur).next, (*cur).name, (*cur).record_type) };

        if !name_ptr.is_null()
            && let Some(name) = wide_ptr_to_string(name_ptr)
        {
            let normalized = normalize_cache_domain(&name);
            if !normalized.is_empty() {
                if all_domains.len() < MAX_DNS_CACHE_DOMAINS {
                    all_domains.insert(normalized.clone());
                }
                let query_types: &[u16] = if rec_type == DNS_TYPE_A.0 || rec_type == DNS_TYPE_AAAA.0
                {
                    &[rec_type]
                } else if rec_type == DNS_TYPE_CNAME.0 || rec_type == 0 {
                    &[DNS_TYPE_A.0, DNS_TYPE_AAAA.0]
                } else {
                    &[]
                };
                for &qt in query_types {
                    if queries.len() < MAX_DNS_CACHE_DOMAINS
                        && seen_queries.insert((normalized.clone(), qt))
                    {
                        queries.push((normalized.clone(), qt));
                    }
                }
            }
        }

        unsafe {
            if !name_ptr.is_null() {
                DnsFree(Some(name_ptr as *const c_void), DnsFreeFlat);
            }
            DnsFree(Some(cur as *const c_void), DnsFreeFlat);
        }

        cur = next;
    }

    let mut ip_to_domains: HashMap<String, BTreeSet<String>> = HashMap::new();
    for (domain, rec_type) in queries {
        query_cached_ips(&domain, rec_type, &mut ip_to_domains);
    }

    let ip_map = ip_to_domains
        .into_iter()
        .map(|(ip, set)| (ip, set.into_iter().collect()))
        .collect();

    if all_domains.is_empty() {
        DnsApiOutcome::Empty {
            blocked_by_token: false,
            status_code: 0,
        }
    } else {
        DnsApiOutcome::Entries {
            domains: all_domains.into_iter().collect(),
            ip_map,
        }
    }
}

fn free_dns_cache_list(mut cur: *mut DnsCacheEntry) {
    let mut visited = 0usize;
    while !cur.is_null() && visited < MAX_DNS_CACHE_NODES {
        visited += 1;
        let (next, name_ptr) = unsafe { ((*cur).next, (*cur).name) };
        unsafe {
            if !name_ptr.is_null() {
                DnsFree(Some(name_ptr as *const c_void), DnsFreeFlat);
            }
            DnsFree(Some(cur as *const c_void), DnsFreeFlat);
        }
        cur = next;
    }
}

fn describe_dns_error(code: u32) -> &'static str {
    match code {
        0 => "ERROR_SUCCESS",
        5 => "ERROR_ACCESS_DENIED",
        RPC_S_SERVER_UNAVAILABLE => "RPC_S_SERVER_UNAVAILABLE",
        EPT_S_NOT_REGISTERED => "EPT_S_NOT_REGISTERED",
        DNS_INFO_NO_RECORDS => "DNS_INFO_NO_RECORDS",
        _ => "WIN32_ERROR",
    }
}

pub fn read_dns_cache_ip_map() -> HashMap<String, Vec<String>> {
    read_dns_cache().ip_map
}

fn query_cached_ips(
    domain: &str,
    rec_type: u16,
    ip_to_domains: &mut HashMap<String, BTreeSet<String>>,
) {
    let wname = to_wide(domain);
    let mut results: *mut DNS_RECORDA = std::ptr::null_mut();
    let rc = unsafe {
        DnsQuery_W(
            PCWSTR(wname.as_ptr()),
            DNS_TYPE(rec_type),
            DNS_QUERY_NO_WIRE_QUERY,
            None,
            &mut results,
            None,
        )
    };

    if rc != NO_ERROR || results.is_null() {
        return;
    }

    let mut cur = results;
    while !cur.is_null() {
        let rec = unsafe { &*cur };
        if rec.wType == DNS_TYPE_A.0 {
            let raw_ip = unsafe { rec.Data.A.IpAddress };
            let ip = Ipv4Addr::from(raw_ip.to_ne_bytes()).to_string();
            ip_to_domains
                .entry(ip)
                .or_default()
                .insert(domain.to_string());
        } else if rec.wType == DNS_TYPE_AAAA.0 {
            let bytes = unsafe { rec.Data.AAAA.Ip6Address.IP6Byte };
            let ip = ipv6_or_mapped_from_bytes(bytes);
            ip_to_domains
                .entry(ip)
                .or_default()
                .insert(domain.to_string());
        }
        cur = rec.pNext;
    }

    unsafe {
        DnsFree(Some(results as *const c_void), DnsFreeRecordList);
    }
}

fn powershell_exe_path() -> PathBuf {
    if let Ok(root) = std::env::var("SystemRoot") {
        let candidate = PathBuf::from(root)
            .join("System32")
            .join("WindowsPowerShell")
            .join("v1.0")
            .join("powershell.exe");
        if candidate.is_file() {
            return candidate;
        }
    }
    PathBuf::from("powershell.exe")
}

#[allow(clippy::type_complexity)]
fn read_dns_cache_via_wmi_fallback() -> Result<(Vec<String>, HashMap<String, Vec<String>>), String>
{
    const PS_SCRIPT: &str = "$ErrorActionPreference='Stop'; \
        $items = @(Get-CimInstance -Namespace root/StandardCimv2 -ClassName MSFT_DNSClientCache | \
        Select-Object Entry,Name,Type,Data); \
        if ($items.Count -gt 0) { $items | ConvertTo-Json -Compress }";

    let mut child = Command::new(powershell_exe_path())
        .args([
            "-NoProfile",
            "-NonInteractive",
            "-ExecutionPolicy",
            "Bypass",
            "-Command",
            PS_SCRIPT,
        ])
        .creation_flags(CREATE_NO_WINDOW)
        .stdin(Stdio::null())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .map_err(|e| format!("spawn powershell: {e}"))?;

    let stdout_pipe = child.stdout.take();
    let stderr_pipe = child.stderr.take();

    let stdout_handle = thread::spawn(move || {
        let mut buf = Vec::new();
        if let Some(mut p) = stdout_pipe {
            let _ = p.read_to_end(&mut buf);
        }
        buf
    });
    let stderr_handle = thread::spawn(move || {
        let mut buf = Vec::new();
        if let Some(mut p) = stderr_pipe {
            let _ = p.read_to_end(&mut buf);
        }
        buf
    });

    let deadline = Instant::now() + WMI_FALLBACK_TIMEOUT;
    let status = loop {
        match child.try_wait() {
            Ok(Some(st)) => break Some(st),
            Ok(None) if Instant::now() < deadline => {
                thread::sleep(Duration::from_millis(25));
            }
            Ok(None) => {
                let _ = child.kill();
                let _ = child.wait();
                break None;
            }
            Err(e) => {
                let _ = child.kill();
                return Err(format!("wait powershell: {e}"));
            }
        }
    };

    let stdout_bytes = stdout_handle.join().unwrap_or_default();
    let stderr_bytes = stderr_handle.join().unwrap_or_default();

    let Some(exit_status) = status else {
        return Err("timeout WMI MSFT_DNSClientCache".to_string());
    };

    if !exit_status.success() {
        let err_text = String::from_utf8_lossy(&stderr_bytes);
        let compact = err_text
            .lines()
            .find(|l| !l.trim().is_empty())
            .unwrap_or("błąd wykonania WMI")
            .trim();
        let short: String = compact.chars().take(160).collect();
        return Err(short);
    }

    let stdout_str = String::from_utf8_lossy(&stdout_bytes);
    parse_wmi_dns_cache_json(&stdout_str)
}

#[derive(Debug, Deserialize)]
struct WmiDnsCacheItem {
    #[serde(rename = "Entry", default)]
    entry: Option<String>,
    #[serde(rename = "Name", alias = "RecordName", default)]
    name: Option<String>,
    #[serde(rename = "Type", default)]
    record_type: Option<u16>,
    #[serde(rename = "Data", default)]
    data: Option<String>,
}

#[allow(clippy::type_complexity)]
pub fn parse_wmi_dns_cache_json(
    raw: &str,
) -> Result<(Vec<String>, HashMap<String, Vec<String>>), String> {
    let trimmed = raw.trim().trim_start_matches('\u{feff}');
    if trimmed.is_empty() || trimmed == "null" {
        return Ok((Vec::new(), HashMap::new()));
    }

    let items: Vec<WmiDnsCacheItem> = if trimmed.starts_with('[') {
        serde_json::from_str(trimmed).map_err(|e| format!("JSON WMI (array): {e}"))?
    } else if trimmed.starts_with('{') {
        let single: WmiDnsCacheItem =
            serde_json::from_str(trimmed).map_err(|e| format!("JSON WMI (object): {e}"))?;
        vec![single]
    } else {
        return Err("nieoczekiwany format wyjścia WMI".to_string());
    };

    let mut domains: BTreeSet<String> = BTreeSet::new();
    let mut ip_to_domains: HashMap<String, BTreeSet<String>> = HashMap::new();

    for item in items {
        let mut item_domains = Vec::new();
        for raw_name in [item.entry.as_deref(), item.name.as_deref()]
            .into_iter()
            .flatten()
        {
            let norm = normalize_cache_domain(raw_name);
            if !norm.is_empty() {
                if domains.len() < MAX_DNS_CACHE_DOMAINS {
                    domains.insert(norm.clone());
                }
                if !item_domains.iter().any(|d| d == &norm) {
                    item_domains.push(norm);
                }
            }
        }

        let is_addr_type = matches!(item.record_type, None | Some(1) | Some(28));
        if is_addr_type
            && let Some(raw_data) = item.data.as_deref()
            && let Ok(ip) = raw_data.trim().parse::<IpAddr>()
        {
            let ip_str = ip.to_string();
            for dom in item_domains {
                ip_to_domains.entry(ip_str.clone()).or_default().insert(dom);
            }
        }
    }

    let ip_map = ip_to_domains
        .into_iter()
        .map(|(ip, set)| (ip, set.into_iter().collect()))
        .collect();

    Ok((domains.into_iter().collect(), ip_map))
}

fn normalize_cache_domain(raw: &str) -> String {
    raw.trim().trim_end_matches('.').to_ascii_lowercase()
}

fn wide_ptr_to_string(ptr: *const u16) -> Option<String> {
    if ptr.is_null() {
        return None;
    }
    let mut len = 0usize;
    while len < 1024 {
        let ch = unsafe { *ptr.add(len) };
        if ch == 0 {
            break;
        }
        len += 1;
    }
    if len == 0 {
        return None;
    }
    let slice = unsafe { std::slice::from_raw_parts(ptr, len) };
    Some(String::from_utf16_lossy(slice))
}

#[cfg(test)]
mod tests {
    use std::mem::{offset_of, size_of};

    use super::*;

    #[test]
    fn dns_cache_entry_layout_matches_x64_abi() {
        #[cfg(target_pointer_width = "64")]
        {
            assert_eq!(size_of::<DnsCacheEntry>(), 24);
            assert_eq!(offset_of!(DnsCacheEntry, next), 0);
            assert_eq!(offset_of!(DnsCacheEntry, name), 8);
            assert_eq!(offset_of!(DnsCacheEntry, record_type), 16);
            assert_eq!(offset_of!(DnsCacheEntry, data_length), 18);
            assert_eq!(offset_of!(DnsCacheEntry, flags), 20);
        }
    }

    #[test]
    fn parses_wmi_dns_client_cache_array_and_single_object() {
        let array_json = r#"[
            {"Entry":"Play.SkyRise.PL.","Name":"play.skyrise.pl","Type":1,"Data":"185.10.20.30"},
            {"Entry":"cdn.example.com","Name":"cdn.example.com","Type":28,"Data":"2606:4700::1"},
            {"Entry":"alias.example.com","Name":"alias.example.com","Type":5,"Data":"cdn.example.com"}
        ]"#;
        let (domains, ip_map) = parse_wmi_dns_cache_json(array_json).unwrap();
        assert_eq!(
            domains,
            vec!["alias.example.com", "cdn.example.com", "play.skyrise.pl"]
        );
        assert_eq!(
            ip_map.get("185.10.20.30"),
            Some(&vec!["play.skyrise.pl".to_string()])
        );
        assert_eq!(
            ip_map.get("2606:4700::1"),
            Some(&vec!["cdn.example.com".to_string()])
        );

        let single_json =
            r#"{"Entry":"only.one.org","RecordName":"only.one.org","Type":1,"Data":"1.2.3.4"}"#;
        let (single_domains, single_map) = parse_wmi_dns_cache_json(single_json).unwrap();
        assert_eq!(single_domains, vec!["only.one.org"]);
        assert_eq!(
            single_map.get("1.2.3.4"),
            Some(&vec!["only.one.org".to_string()])
        );

        let (empty_domains, empty_map) = parse_wmi_dns_cache_json("   ").unwrap();
        assert!(empty_domains.is_empty());
        assert!(empty_map.is_empty());
    }

    #[test]
    fn reads_local_dns_cache_with_diagnostic_detail() {
        let snap = read_dns_cache();
        assert!(!snap.detail.is_empty());
        assert!(snap.detail.contains("domeny:"));
    }
}
