use std::collections::{BTreeSet, HashMap, HashSet};
use std::ffi::c_void;
use std::net::Ipv4Addr;

use windows::Win32::Foundation::{FreeLibrary, HMODULE, NO_ERROR};
use windows::Win32::NetworkManagement::Dns::{
    DNS_QUERY_NO_WIRE_QUERY, DNS_RECORDA, DNS_TYPE, DNS_TYPE_A, DNS_TYPE_AAAA, DnsFree,
    DnsFreeFlat, DnsFreeRecordList, DnsQuery_W,
};
use windows::Win32::System::LibraryLoader::{GetProcAddress, LoadLibraryW};
use windows::core::{BOOL, PCSTR, PCWSTR};

use crate::platform::windows::tcp::ipv6_or_mapped_from_bytes;
use crate::platform::windows::to_wide;

const MAX_DNS_CACHE_DOMAINS: usize = 2000;

#[derive(Debug, Default)]
pub struct DnsCacheSnapshot {
    pub domains: Vec<String>,
    pub ip_map: HashMap<String, Vec<String>>,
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

pub fn read_dns_cache() -> DnsCacheSnapshot {
    let dll_name = to_wide("dnsapi.dll");
    let Ok(module) = (unsafe { LoadLibraryW(PCWSTR(dll_name.as_ptr())) }) else {
        return DnsCacheSnapshot::default();
    };
    let _lib_guard = OwnedLibrary(module);

    let Some(proc_addr) =
        (unsafe { GetProcAddress(module, PCSTR(c"DnsGetCacheDataTable".as_ptr().cast())) })
    else {
        return DnsCacheSnapshot::default();
    };

    let get_table: DnsGetCacheDataTableFn = unsafe { std::mem::transmute(proc_addr) };

    let mut head: *mut DnsCacheEntry = std::ptr::null_mut();
    let ok = unsafe { get_table(&mut head) };
    if !ok.as_bool() || head.is_null() {
        return DnsCacheSnapshot::default();
    }

    let mut all_domains: BTreeSet<String> = BTreeSet::new();
    let mut queries: Vec<(String, u16)> = Vec::new();
    let mut seen_queries: HashSet<(String, u16)> = HashSet::new();

    let mut cur = head;
    while !cur.is_null() {
        let (next, name_ptr, rec_type) = unsafe { ((*cur).next, (*cur).name, (*cur).record_type) };

        if !name_ptr.is_null()
            && let Some(name) = wide_ptr_to_string(name_ptr)
        {
            let normalized = name.trim().trim_end_matches('.').to_ascii_lowercase();
            if !normalized.is_empty() {
                if all_domains.len() < MAX_DNS_CACHE_DOMAINS {
                    all_domains.insert(normalized.clone());
                }
                if (rec_type == DNS_TYPE_A.0 || rec_type == DNS_TYPE_AAAA.0)
                    && queries.len() < MAX_DNS_CACHE_DOMAINS
                    && seen_queries.insert((normalized.clone(), rec_type))
                {
                    queries.push((normalized, rec_type));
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

    DnsCacheSnapshot {
        domains: all_domains.into_iter().collect(),
        ip_map,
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
    use super::*;

    #[test]
    fn reads_local_dns_cache_without_error() {
        let snap = read_dns_cache();
        let _ = snap.domains.len();
        let _ = snap.ip_map.len();
    }
}
