use std::collections::{BTreeMap, BTreeSet, HashMap, HashSet};
use std::ffi::c_void;
use std::mem::size_of;

use windows::Win32::Foundation::HANDLE;
use windows::Win32::System::Diagnostics::Debug::ReadProcessMemory;
use windows::Win32::System::Diagnostics::ToolHelp::{
    CreateToolhelp32Snapshot, TH32CS_SNAPTHREAD, THREADENTRY32, Thread32First, Thread32Next,
};
use windows::Win32::System::Memory::{
    MEM_COMMIT, MEM_IMAGE, MEM_MAPPED, MEM_PRIVATE, MEMORY_BASIC_INFORMATION, PAGE_EXECUTE,
    PAGE_EXECUTE_READ, PAGE_EXECUTE_READWRITE, PAGE_EXECUTE_WRITECOPY, PAGE_GUARD, PAGE_NOACCESS,
    PAGE_PROTECTION_FLAGS, PAGE_READONLY, PAGE_READWRITE, PAGE_WRITECOPY, VirtualQueryEx,
};
use windows::Win32::System::ProcessStatus::GetMappedFileNameW;
use windows::Win32::System::Threading::{
    OpenProcess, OpenThread, PROCESS_QUERY_INFORMATION, PROCESS_VM_READ,
    THREAD_QUERY_LIMITED_INFORMATION,
};

use crate::platform::windows::OwnedHandle;
use crate::schema::{UnbackedExecAllocation, UnbackedThreadInfo};

const THREAD_QUERY_SET_WIN32_START_ADDRESS: u32 = 9;
const MAX_ALLOCATIONS_REPORTED: usize = 40;
const MAX_THREADS_REPORTED: usize = 100;
const MIN_HEADERLESS_MULTISECTION_BYTES: u64 = 65_536;

#[link(name = "ntdll")]
unsafe extern "system" {
    fn NtQueryInformationThread(
        thread_handle: HANDLE,
        thread_information_class: u32,
        thread_information: *mut c_void,
        thread_information_length: u32,
        return_length: *mut u32,
    ) -> i32;
}

#[derive(Debug, Default)]
pub struct MemoryScanResult {
    /// Number of enumerated Java processes that could not be opened.
    pub unavailable_processes: usize,
    pub unbacked_threads: Vec<UnbackedThreadInfo>,
    pub unbacked_exec_allocations: Vec<UnbackedExecAllocation>,
    pub private_exec_region_count: u32,
    pub private_rwx_total_bytes: u64,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PeHeaderInfo {
    pub timestamp: Option<u32>,
    pub size_of_image: Option<u32>,
}

#[derive(Default)]
struct AllocGroup {
    total_size: u64,
    protections: BTreeSet<String>,
    has_exec: bool,
    has_non_exec: bool,
}

pub fn inspect_java_memory(java_pids: &HashSet<u32>) -> Result<MemoryScanResult, String> {
    let mut res = MemoryScanResult::default();
    if java_pids.is_empty() {
        return Ok(res);
    }

    let mut proc_handles: HashMap<u32, OwnedHandle> = HashMap::new();
    for &pid in java_pids {
        if let Ok(h) =
            unsafe { OpenProcess(PROCESS_QUERY_INFORMATION | PROCESS_VM_READ, false, pid) }
        {
            proc_handles.insert(pid, OwnedHandle(h));
        } else {
            res.unavailable_processes += 1;
        }
    }

    if proc_handles.is_empty() {
        return Ok(res);
    }

    res.unbacked_threads = find_unbacked_threads(&proc_handles)?;

    let mut sorted_pids: Vec<u32> = proc_handles.keys().copied().collect();
    sorted_pids.sort();

    for pid in sorted_pids {
        let handle = proc_handles[&pid].0;
        scan_process_allocations(pid, handle, &mut res);
    }

    res.unbacked_exec_allocations
        .truncate(MAX_ALLOCATIONS_REPORTED);
    Ok(res)
}

fn find_unbacked_threads(
    proc_handles: &HashMap<u32, OwnedHandle>,
) -> Result<Vec<UnbackedThreadInfo>, String> {
    let snap = unsafe { CreateToolhelp32Snapshot(TH32CS_SNAPTHREAD, 0) }
        .map_err(|e| format!("CreateToolhelp32Snapshot(THREAD): {e}"))?;
    let _snap_guard = OwnedHandle(snap);

    let mut entry = THREADENTRY32 {
        dwSize: size_of::<THREADENTRY32>() as u32,
        ..Default::default()
    };

    if unsafe { Thread32First(snap, &mut entry) }.is_err() {
        return Ok(Vec::new());
    }

    let mut out = Vec::new();
    loop {
        if out.len() >= MAX_THREADS_REPORTED {
            break;
        }
        let owner_pid = entry.th32OwnerProcessID;
        if let Some(proc_guard) = proc_handles.get(&owner_pid) {
            let tid = entry.th32ThreadID;
            if let Some(info) = inspect_thread_start(owner_pid, tid, proc_guard.0) {
                out.push(info);
            }
        }
        if unsafe { Thread32Next(snap, &mut entry) }.is_err() {
            break;
        }
    }

    out.sort_by_key(|t| (t.pid, t.tid));
    Ok(out)
}

fn inspect_thread_start(pid: u32, tid: u32, proc_handle: HANDLE) -> Option<UnbackedThreadInfo> {
    let thread_handle = unsafe { OpenThread(THREAD_QUERY_LIMITED_INFORMATION, false, tid) }.ok()?;
    let _thread_guard = OwnedHandle(thread_handle);

    let mut start_addr = 0usize;
    let status = unsafe {
        NtQueryInformationThread(
            thread_handle,
            THREAD_QUERY_SET_WIN32_START_ADDRESS,
            &mut start_addr as *mut usize as *mut c_void,
            size_of::<usize>() as u32,
            std::ptr::null_mut(),
        )
    };
    if status != 0 || start_addr == 0 {
        return None;
    }

    let mut mbi = MEMORY_BASIC_INFORMATION::default();
    let queried = unsafe {
        VirtualQueryEx(
            proc_handle,
            Some(start_addr as *const c_void),
            &mut mbi,
            size_of::<MEMORY_BASIC_INFORMATION>(),
        )
    };
    if queried == 0 || mbi.Type == MEM_IMAGE {
        return None;
    }

    Some(UnbackedThreadInfo {
        pid,
        tid,
        start_address: format!("0x{start_addr:016x}"),
        region_type: mem_type_name(mbi.Type.0).to_string(),
        region_protect: protect_label(mbi.Protect).to_string(),
        region_size: mbi.RegionSize as u64,
    })
}

fn scan_process_allocations(pid: u32, proc_handle: HANDLE, res: &mut MemoryScanResult) {
    let mut addr = 0usize;
    let mut groups: BTreeMap<usize, AllocGroup> = BTreeMap::new();
    let mut mapped_name_buf = [0u16; 64];

    loop {
        let mut mbi = MEMORY_BASIC_INFORMATION::default();
        let queried = unsafe {
            VirtualQueryEx(
                proc_handle,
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

        if mbi.State != MEM_COMMIT {
            continue;
        }

        let is_unbacked = if mbi.Type == MEM_PRIVATE {
            true
        } else if mbi.Type == MEM_MAPPED {
            let len =
                unsafe { GetMappedFileNameW(proc_handle, mbi.BaseAddress, &mut mapped_name_buf) };
            len == 0
        } else {
            false
        };

        if !is_unbacked {
            continue;
        }

        let is_guard_or_noaccess =
            (mbi.Protect.0 & (PAGE_GUARD.0 | PAGE_NOACCESS.0)) != 0 || mbi.Protect.0 == 0;
        let is_exec = !is_guard_or_noaccess && is_exec_protect(mbi.Protect);

        if mbi.Type == MEM_PRIVATE && is_exec {
            res.private_exec_region_count = res.private_exec_region_count.saturating_add(1);
            if (mbi.Protect.0 & 0xFF) == PAGE_EXECUTE_READWRITE.0 {
                res.private_rwx_total_bytes = res
                    .private_rwx_total_bytes
                    .saturating_add(mbi.RegionSize as u64);
            }
        }

        let alloc_base = mbi.AllocationBase as usize;
        if alloc_base == 0 {
            continue;
        }

        let group = groups.entry(alloc_base).or_default();
        group.total_size = group.total_size.saturating_add(mbi.RegionSize as u64);
        if !is_guard_or_noaccess {
            group
                .protections
                .insert(protect_label(mbi.Protect).to_string());
            if is_exec {
                group.has_exec = true;
            } else {
                group.has_non_exec = true;
            }
        }
    }

    for (alloc_base, group) in groups {
        if res.unbacked_exec_allocations.len() >= MAX_ALLOCATIONS_REPORTED {
            break;
        }
        if !group.has_exec {
            continue;
        }

        let mut page = [0u8; 4096];
        let mut bytes_read = 0usize;
        let pe_info = if unsafe {
            ReadProcessMemory(
                proc_handle,
                alloc_base as *const c_void,
                page.as_mut_ptr() as *mut c_void,
                page.len(),
                Some(&mut bytes_read),
            )
            .is_ok()
        } && bytes_read >= 0x40
        {
            parse_pe_header(&page[..bytes_read])
        } else {
            None
        };

        let prots: Vec<String> = group.protections.into_iter().collect();
        if should_report_allocation(pe_info.is_some(), group.total_size, &prots) {
            res.unbacked_exec_allocations.push(UnbackedExecAllocation {
                pid,
                allocation_base: format!("0x{alloc_base:016x}"),
                total_size: group.total_size,
                has_pe_header: pe_info.is_some(),
                pe_timestamp: pe_info.as_ref().and_then(|p| p.timestamp),
                pe_size_of_image: pe_info.as_ref().and_then(|p| p.size_of_image),
                region_protections: prots,
            });
        }
    }
}

pub fn parse_pe_header(page: &[u8]) -> Option<PeHeaderInfo> {
    if page.len() < 0x40 || &page[0..2] != b"MZ" {
        return None;
    }
    let e_lfanew = u32::from_le_bytes(page[0x3C..0x40].try_into().ok()?) as usize;
    let nt_end = e_lfanew.checked_add(24)?;
    if nt_end > page.len() || &page[e_lfanew..e_lfanew + 4] != b"PE\0\0" {
        return None;
    }

    let timestamp = u32::from_le_bytes(page[e_lfanew + 8..e_lfanew + 12].try_into().ok()?);

    let size_of_image = if let Some(opt_end) = nt_end.checked_add(60)
        && opt_end <= page.len()
    {
        let magic = u16::from_le_bytes(page[nt_end..nt_end + 2].try_into().ok()?);
        if magic == 0x10B || magic == 0x20B {
            Some(u32::from_le_bytes(
                page[nt_end + 56..nt_end + 60].try_into().ok()?,
            ))
        } else {
            None
        }
    } else {
        None
    };

    Some(PeHeaderInfo {
        timestamp: Some(timestamp),
        size_of_image,
    })
}

pub fn should_report_allocation(
    has_pe_header: bool,
    total_size: u64,
    protections: &[String],
) -> bool {
    if has_pe_header {
        return true;
    }
    if total_size < MIN_HEADERLESS_MULTISECTION_BYTES {
        return false;
    }
    let has_exec = protections
        .iter()
        .any(|p| matches!(p.as_str(), "X" | "RX" | "RWX" | "WCX"));
    let has_non_exec = protections
        .iter()
        .any(|p| matches!(p.as_str(), "R" | "RW" | "WC"));
    has_exec && has_non_exec
}

fn is_exec_protect(protect: PAGE_PROTECTION_FLAGS) -> bool {
    let base = protect.0 & 0xFF;
    base == PAGE_EXECUTE.0
        || base == PAGE_EXECUTE_READ.0
        || base == PAGE_EXECUTE_READWRITE.0
        || base == PAGE_EXECUTE_WRITECOPY.0
}

fn protect_label(protect: PAGE_PROTECTION_FLAGS) -> &'static str {
    match protect.0 & 0xFF {
        x if x == PAGE_NOACCESS.0 => "NOACCESS",
        x if x == PAGE_READONLY.0 => "R",
        x if x == PAGE_READWRITE.0 => "RW",
        x if x == PAGE_WRITECOPY.0 => "WC",
        x if x == PAGE_EXECUTE.0 => "X",
        x if x == PAGE_EXECUTE_READ.0 => "RX",
        x if x == PAGE_EXECUTE_READWRITE.0 => "RWX",
        x if x == PAGE_EXECUTE_WRITECOPY.0 => "WCX",
        _ => "OTHER",
    }
}

fn mem_type_name(mem_type: u32) -> &'static str {
    if mem_type == MEM_PRIVATE.0 {
        "MEM_PRIVATE"
    } else if mem_type == MEM_MAPPED.0 {
        "MEM_MAPPED"
    } else if mem_type == MEM_IMAGE.0 {
        "MEM_IMAGE"
    } else {
        "OTHER"
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parses_pe32_plus_header_and_rejects_invalid_buffers() {
        let mut page = [0u8; 4096];
        page[0..2].copy_from_slice(b"MZ");
        let e_lfanew = 0x80u32;
        page[0x3C..0x40].copy_from_slice(&e_lfanew.to_le_bytes());
        page[0x80..0x84].copy_from_slice(b"PE\0\0");
        page[0x88..0x8C].copy_from_slice(&0x675A_1234u32.to_le_bytes());
        page[0x98..0x9A].copy_from_slice(&0x020Bu16.to_le_bytes());
        page[0x98 + 56..0x98 + 60].copy_from_slice(&0x0012_0000u32.to_le_bytes());

        let parsed = parse_pe_header(&page).unwrap();
        assert_eq!(parsed.timestamp, Some(0x675A_1234));
        assert_eq!(parsed.size_of_image, Some(0x0012_0000));

        let mut bad = [0u8; 4096];
        bad[0..2].copy_from_slice(b"MZ");
        bad[0x3C..0x40].copy_from_slice(&0x00FF_FFFFu32.to_le_bytes());
        assert!(parse_pe_header(&bad).is_none());

        assert!(parse_pe_header(&[0u8; 4096]).is_none());
    }

    #[test]
    fn uniform_executable_regions_are_not_decisive_without_a_pe_header() {
        for protection in ["RX", "RWX", "X"] {
            assert!(!should_report_allocation(
                false,
                4_194_304,
                &[protection.to_owned()]
            ));
        }
    }

    #[test]
    fn reports_multisection_or_pe_allocations_but_skips_uniform_rwx_and_small_stubs() {
        let multisection = vec!["R".to_string(), "RW".to_string(), "RX".to_string()];
        let small_stub = vec!["RW".to_string(), "RX".to_string()];
        let uniform_rwx = vec!["RWX".to_string()];

        assert!(should_report_allocation(false, 65_536, &multisection));
        assert!(!should_report_allocation(false, 20_480, &small_stub));
        assert!(!should_report_allocation(false, 262_144, &uniform_rwx));
        assert!(should_report_allocation(true, 16_384, &uniform_rwx));
    }
}
