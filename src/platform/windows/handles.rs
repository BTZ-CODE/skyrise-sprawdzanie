use std::collections::{BTreeMap, HashMap, HashSet};
use std::ffi::c_void;
use std::fs::File;
use std::mem::size_of;
use std::os::windows::io::AsRawHandle;
use std::path::Path;
use std::sync::mpsc;
use std::thread;
use std::time::Duration;

use windows::Wdk::System::SystemInformation::{NtQuerySystemInformation, SYSTEM_INFORMATION_CLASS};
use windows::Win32::Foundation::{
    CloseHandle, DUPLICATE_SAME_ACCESS, DuplicateHandle, HANDLE, STATUS_INFO_LENGTH_MISMATCH,
};
use windows::Win32::Storage::FileSystem::{
    FILE_NAME_NORMALIZED, FILE_TYPE_DISK, GetFileType, GetFinalPathNameByHandleW,
};
use windows::Win32::System::Threading::{
    GetCurrentProcess, GetCurrentProcessId, GetProcessId, OpenProcess, PROCESS_CREATE_THREAD,
    PROCESS_DUP_HANDLE, PROCESS_QUERY_LIMITED_INFORMATION, PROCESS_VM_OPERATION, PROCESS_VM_READ,
    PROCESS_VM_WRITE,
};

use crate::platform::windows::OwnedHandle;
use crate::platform::windows::modules::{CatalogContext, verify_file_signature};
use crate::platform::windows::process::query_exe_path_from_handle;
use crate::privacy;
use crate::schema::{ForeignProcessHandle, SignatureStatus};

const SYSTEM_EXTENDED_HANDLE_INFORMATION: i32 = 64;
const MAX_OPEN_JARS_PER_PID: usize = 500;
const HANDLE_QUERY_TIMEOUT: Duration = Duration::from_millis(50);
const MAX_TIMEOUTS_PER_PID: usize = 5;

const WATCHED_ACCESS_MASK: u32 =
    PROCESS_VM_READ.0 | PROCESS_VM_WRITE.0 | PROCESS_VM_OPERATION.0 | PROCESS_CREATE_THREAD.0;

const SKIPPED_PIPE_ACCESS_MASKS: &[u32] = &[
    0x0012_019F,
    0x001A_019F,
    0x0012_0189,
    0x0010_0000,
    0x0016_0001,
];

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

#[derive(Debug, Default)]
pub struct HandlesSnapshot {
    pub foreign_vm_handles: Vec<ForeignProcessHandle>,
    pub open_jars: HashMap<u32, Vec<String>>,
}

struct HandlePathResolver {
    tx: mpsc::Sender<usize>,
    rx: mpsc::Receiver<Option<String>>,
}

impl HandlePathResolver {
    fn spawn() -> Self {
        let (req_tx, req_rx) = mpsc::channel::<usize>();
        let (res_tx, res_rx) = mpsc::channel::<Option<String>>();

        let _ = thread::Builder::new()
            .name("handle-resolver".to_string())
            .spawn(move || {
                while let Ok(raw) = req_rx.recv() {
                    let handle = HANDLE(raw as *mut c_void);
                    let path = query_disk_file_path(handle);
                    unsafe {
                        let _ = CloseHandle(handle);
                    }
                    if res_tx.send(path).is_err() {
                        break;
                    }
                }
            });

        Self {
            tx: req_tx,
            rx: res_rx,
        }
    }

    fn resolve(&mut self, dup: HANDLE) -> Result<Option<String>, ()> {
        if self.tx.send(dup.0 as usize).is_err() {
            unsafe {
                let _ = CloseHandle(dup);
            }
            return Err(());
        }
        match self.rx.recv_timeout(HANDLE_QUERY_TIMEOUT) {
            Ok(path) => Ok(path),
            Err(_) => {
                *self = Self::spawn();
                Err(())
            }
        }
    }
}

pub fn collect_handles_snapshot(java_pids: &HashSet<u32>) -> Result<HandlesSnapshot, String> {
    if java_pids.is_empty() {
        return Ok(HandlesSnapshot::default());
    }

    let current_pid = unsafe { GetCurrentProcessId() };
    let self_handle = unsafe { OpenProcess(PROCESS_QUERY_LIMITED_INFORMATION, false, current_pid) }
        .map_err(|e| format!("OpenProcess(self): {e}"))?;
    let self_guard = OwnedHandle(self_handle);
    let self_handle_val = self_guard.0.0 as usize;

    let dummy_file = std::env::current_exe()
        .ok()
        .and_then(|p| File::open(p).ok());
    let dummy_file_val = dummy_file.as_ref().map(|f| f.as_raw_handle() as usize);

    let buf = query_extended_handles()?;
    let entries = parse_handle_entries(&buf);

    let process_type_index = entries
        .iter()
        .find(|e| e.unique_process_id == current_pid as usize && e.handle_value == self_handle_val)
        .map(|e| e.object_type_index)
        .ok_or_else(|| "Nie udało się skalibrować ObjectTypeIndex dla Process".to_string())?;

    let file_type_index = dummy_file_val.and_then(|val| {
        entries
            .iter()
            .find(|e| e.unique_process_id == current_pid as usize && e.handle_value == val)
            .map(|e| e.object_type_index)
    });

    drop(self_guard);
    drop(dummy_file);

    let foreign_vm_handles = collect_foreign_vm_handles_from_entries(
        entries,
        current_pid,
        process_type_index,
        java_pids,
    );

    let open_jars = match file_type_index {
        Some(file_idx) => collect_open_jars_from_entries(entries, file_idx, java_pids),
        None => HashMap::new(),
    };

    Ok(HandlesSnapshot {
        foreign_vm_handles,
        open_jars,
    })
}

pub fn find_foreign_vm_handles(
    java_pids: &HashSet<u32>,
) -> Result<Vec<ForeignProcessHandle>, String> {
    Ok(collect_handles_snapshot(java_pids)?.foreign_vm_handles)
}

fn collect_foreign_vm_handles_from_entries(
    entries: &[SystemHandleTableEntryInfoEx],
    current_pid: u32,
    process_type_index: u16,
    java_pids: &HashSet<u32>,
) -> Vec<ForeignProcessHandle> {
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
    results
}

fn collect_open_jars_from_entries(
    entries: &[SystemHandleTableEntryInfoEx],
    file_type_index: u16,
    java_pids: &HashSet<u32>,
) -> HashMap<u32, Vec<String>> {
    let mut by_pid: HashMap<u32, Vec<usize>> = HashMap::new();
    for entry in entries {
        if entry.object_type_index != file_type_index {
            continue;
        }
        let pid = entry.unique_process_id as u32;
        if !java_pids.contains(&pid) {
            continue;
        }
        if SKIPPED_PIPE_ACCESS_MASKS.contains(&entry.granted_access) {
            continue;
        }
        by_pid.entry(pid).or_default().push(entry.handle_value);
    }

    let current_proc = unsafe { GetCurrentProcess() };
    let mut resolver = HandlePathResolver::spawn();
    let mut out: HashMap<u32, Vec<String>> = HashMap::new();

    for (pid, handles) in by_pid {
        let Ok(proc_handle) = (unsafe { OpenProcess(PROCESS_DUP_HANDLE, false, pid) }) else {
            continue;
        };
        let _proc_guard = OwnedHandle(proc_handle);

        let mut found: BTreeMap<String, String> = BTreeMap::new();
        let mut timeouts = 0usize;

        for raw_handle in handles {
            if found.len() >= MAX_OPEN_JARS_PER_PID || timeouts >= MAX_TIMEOUTS_PER_PID {
                break;
            }
            let mut dup = HANDLE::default();
            let dup_ok = unsafe {
                DuplicateHandle(
                    proc_handle,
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

            match resolver.resolve(dup) {
                Ok(Some(path)) => {
                    if is_interesting_open_file(&path) {
                        let key = path.to_ascii_lowercase();
                        found.entry(key).or_insert(path);
                    }
                }
                Ok(None) => {}
                Err(()) => {
                    timeouts += 1;
                }
            }
        }

        out.insert(pid, found.into_values().collect());
    }

    out
}

fn query_disk_file_path(handle: HANDLE) -> Option<String> {
    let file_type = unsafe { GetFileType(handle) };
    if file_type != FILE_TYPE_DISK {
        return None;
    }

    let mut buf = vec![0u16; 1024];
    let mut len = unsafe { GetFinalPathNameByHandleW(handle, &mut buf, FILE_NAME_NORMALIZED) };
    if len == 0 {
        return None;
    }
    if (len as usize) >= buf.len() {
        buf.resize((len as usize) + 1, 0);
        len = unsafe { GetFinalPathNameByHandleW(handle, &mut buf, FILE_NAME_NORMALIZED) };
        if len == 0 || (len as usize) >= buf.len() {
            return None;
        }
    }

    let raw = String::from_utf16_lossy(&buf[..len as usize]);
    let clean = if let Some(unc) = raw.strip_prefix(r"\\?\UNC\") {
        format!(r"\\{unc}")
    } else {
        raw.strip_prefix(r"\\?\").unwrap_or(&raw).to_string()
    };
    Some(clean)
}

pub fn is_interesting_open_file(path: &str) -> bool {
    if privacy::is_forbidden_path(Path::new(path)) {
        return false;
    }
    let lower = path.to_ascii_lowercase();
    if lower.ends_with(".jar") || lower.ends_with(".zip") {
        return true;
    }
    let is_windows_dir = lower.contains(r":\windows\");
    if is_windows_dir {
        return false;
    }
    lower.ends_with(".dll")
        || lower.ends_with(".exe")
        || lower.ends_with(".class")
        || lower.ends_with(".bat")
        || lower.ends_with(".ps1")
        || lower.ends_with(".tmp")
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

    #[test]
    fn filters_interesting_open_files_and_skips_windows_dlls() {
        assert!(is_interesting_open_file(r"C:\Users\P\mods\sodium.jar"));
        assert!(is_interesting_open_file(r"C:\Users\P\packs\pack.zip"));
        assert!(is_interesting_open_file(r"C:\Users\P\Downloads\helper.dll"));
        assert!(!is_interesting_open_file(r"C:\Windows\System32\ntdll.dll"));
        assert!(!is_interesting_open_file(
            r"C:\Users\P\.minecraft\logs\latest.log"
        ));
    }
}
