use std::collections::{HashMap, HashSet};
use std::ffi::c_void;
use std::mem::size_of;

use windows::Wdk::System::SystemInformation::{NtQuerySystemInformation, SYSTEM_INFORMATION_CLASS};
use windows::Win32::Foundation::{
    DUPLICATE_SAME_ACCESS, DuplicateHandle, HANDLE, STATUS_INFO_LENGTH_MISMATCH,
};
use windows::Win32::System::Threading::{
    GetCurrentProcess, GetCurrentProcessId, GetProcessId, OpenProcess, PROCESS_CREATE_THREAD,
    PROCESS_DUP_HANDLE, PROCESS_QUERY_LIMITED_INFORMATION, PROCESS_VM_OPERATION, PROCESS_VM_READ,
    PROCESS_VM_WRITE,
};

use crate::platform::windows::OwnedHandle;
use crate::platform::windows::modules::{CatalogContext, verify_file_signature};
use crate::platform::windows::process::query_exe_path_from_handle;
use crate::schema::{ForeignProcessHandle, SignatureStatus};

const SYSTEM_EXTENDED_HANDLE_INFORMATION: i32 = 64;

const WATCHED_ACCESS_MASK: u32 =
    PROCESS_VM_READ.0 | PROCESS_VM_WRITE.0 | PROCESS_VM_OPERATION.0 | PROCESS_CREATE_THREAD.0;

#[repr(C)]
#[derive(Clone, Copy)]
struct SystemHandleInformationExHeader {
    number_of_handles: usize,
    reserved: usize,
}

#[repr(C)]
#[derive(Clone, Copy)]
struct SystemHandleTableEntryInfoEx {
    object: *mut c_void,
    unique_process_id: usize,
    handle_value: usize,
    granted_access: u32,
    creator_back_trace_index: u16,
    object_type_index: u16,
    handle_attributes: u32,
    reserved: u32,
}

pub fn find_foreign_vm_handles(
    java_pids: &HashSet<u32>,
) -> Result<Vec<ForeignProcessHandle>, String> {
    if java_pids.is_empty() {
        return Ok(Vec::new());
    }

    let current_pid = unsafe { GetCurrentProcessId() };
    let self_handle = unsafe { OpenProcess(PROCESS_QUERY_LIMITED_INFORMATION, false, current_pid) }
        .map_err(|e| format!("OpenProcess(self): {e}"))?;
    let self_guard = OwnedHandle(self_handle);
    let self_handle_val = self_guard.0.0 as usize;

    let buf = query_extended_handles()?;
    let entries = parse_handle_entries(&buf);

    let process_type_index = entries
        .iter()
        .find(|e| e.unique_process_id == current_pid as usize && e.handle_value == self_handle_val)
        .map(|e| e.object_type_index)
        .ok_or_else(|| "Nie udało się skalibrować ObjectTypeIndex dla Process".to_string())?;

    drop(self_guard);

    let mut by_source_pid: HashMap<u32, Vec<(usize, u32)>> = HashMap::new();
    for entry in entries {
        if entry.object_type_index != process_type_index {
            continue;
        }
        if (entry.granted_access & WATCHED_ACCESS_MASK) == 0 {
            continue;
        }
        let src_pid = entry.unique_process_id as u32;
        if src_pid == current_pid || src_pid == 0 || java_pids.contains(&src_pid) {
            continue;
        }
        by_source_pid
            .entry(src_pid)
            .or_default()
            .push((entry.handle_value, entry.granted_access));
    }

    let current_proc = unsafe { GetCurrentProcess() };
    let mut results = Vec::new();
    let mut seen = HashSet::new();
    let mut cat_ctx: Option<CatalogContext> = None;
    let mut sig_cache: HashMap<String, (SignatureStatus, Option<String>)> = HashMap::new();

    for (src_pid, handles) in by_source_pid {
        let Ok(src_proc) = (unsafe {
            OpenProcess(
                PROCESS_DUP_HANDLE | PROCESS_QUERY_LIMITED_INFORMATION,
                false,
                src_pid,
            )
        }) else {
            continue;
        };
        let _src_guard = OwnedHandle(src_proc);
        let mut cached_exe_path: Option<Option<String>> = None;

        for (raw_handle, granted_access) in handles {
            let mut dup = HANDLE::default();
            let dup_ok = unsafe {
                DuplicateHandle(
                    src_proc,
                    HANDLE(raw_handle as *mut c_void),
                    current_proc,
                    &mut dup,
                    0,
                    false,
                    DUPLICATE_SAME_ACCESS,
                )
            };
            if dup_ok.is_err() || dup.is_invalid() {
                continue;
            }
            let _dup_guard = OwnedHandle(dup);

            let target_pid = unsafe { GetProcessId(dup) };
            if target_pid == 0 || !java_pids.contains(&target_pid) {
                continue;
            }

            if !seen.insert((src_pid, target_pid, granted_access)) {
                continue;
            }

            let exe_path = cached_exe_path
                .get_or_insert_with(|| {
                    query_exe_path_from_handle(src_proc).map(|p| p.to_string_lossy().into_owned())
                })
                .clone();

            let (signature_status, signer_subject) = match exe_path.as_deref() {
                Some(raw_path) => {
                    let clean = raw_path.strip_prefix(r"\\?\").unwrap_or(raw_path);
                    let key = clean.to_ascii_lowercase();
                    let (status, subject) = sig_cache
                        .entry(key)
                        .or_insert_with(|| {
                            let ctx = cat_ctx.get_or_insert_with(CatalogContext::acquire);
                            let sig = verify_file_signature(clean, ctx);
                            (sig.status, sig.signer_subject)
                        })
                        .clone();
                    (Some(status), subject)
                }
                None => (None, None),
            };

            results.push(ForeignProcessHandle {
                source_pid: src_pid,
                source_exe_path: exe_path,
                target_java_pid: target_pid,
                granted_access,
                signature_status,
                signer_subject,
            });
        }
    }

    results.sort_by_key(|h| (h.target_java_pid, h.source_pid, h.granted_access));
    Ok(results)
}

fn query_extended_handles() -> Result<Vec<u8>, String> {
    let mut size = 4 * 1024 * 1024usize;

    for _ in 0..8 {
        let mut buf = vec![0u8; size];
        let mut return_len = 0u32;
        let status = unsafe {
            NtQuerySystemInformation(
                SYSTEM_INFORMATION_CLASS(SYSTEM_EXTENDED_HANDLE_INFORMATION),
                buf.as_mut_ptr() as *mut c_void,
                buf.len() as u32,
                &mut return_len,
            )
        };

        if status == STATUS_INFO_LENGTH_MISMATCH {
            size = (return_len as usize)
                .saturating_add(1024 * 1024)
                .max(size * 2)
                .min(128 * 1024 * 1024);
            continue;
        }

        if status.is_err() {
            return Err(format!("NtQuerySystemInformation(64) status: {status:?}"));
        }

        return Ok(buf);
    }

    Err("NtQuerySystemInformation(64): przekroczono limit realokacji".to_string())
}

fn parse_handle_entries(buf: &[u8]) -> &[SystemHandleTableEntryInfoEx] {
    let header_size = size_of::<SystemHandleInformationExHeader>();
    if buf.len() < header_size {
        return &[];
    }

    let header =
        unsafe { std::ptr::read_unaligned(buf.as_ptr() as *const SystemHandleInformationExHeader) };
    let entry_size = size_of::<SystemHandleTableEntryInfoEx>();
    let max_entries = (buf.len() - header_size) / entry_size;
    let count = header.number_of_handles.min(max_entries);

    // SAFETY: `buf` jest alokowany przez `Vec<u8>` (aligned >= 1, a tu bufor z heapu >= 8)
    // i `header_size + count * entry_size <= buf.len()`.
    unsafe {
        std::slice::from_raw_parts(
            buf.as_ptr().add(header_size) as *const SystemHandleTableEntryInfoEx,
            count,
        )
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn extended_handle_entry_layout_matches_x64() {
        #[cfg(target_pointer_width = "64")]
        {
            assert_eq!(size_of::<SystemHandleInformationExHeader>(), 16);
            assert_eq!(size_of::<SystemHandleTableEntryInfoEx>(), 40);
        }
    }
}
