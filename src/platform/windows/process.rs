use std::collections::HashMap;
use std::ffi::c_void;
use std::mem::size_of;
use std::path::PathBuf;

use chrono::{DateTime, Utc};
use windows::Wdk::System::Threading::{NtQueryInformationProcess, PROCESSINFOCLASS};
use windows::Win32::Foundation::{
    ERROR_INSUFFICIENT_BUFFER, FILETIME, HANDLE, STATUS_BUFFER_OVERFLOW, STATUS_BUFFER_TOO_SMALL,
    STATUS_INFO_LENGTH_MISMATCH, UNICODE_STRING,
};
use windows::Win32::System::Diagnostics::ToolHelp::{
    CreateToolhelp32Snapshot, PROCESSENTRY32W, Process32FirstW, Process32NextW, TH32CS_SNAPPROCESS,
};
use windows::Win32::System::Threading::{
    GetProcessTimes, OpenProcess, PROCESS_NAME_WIN32, PROCESS_QUERY_LIMITED_INFORMATION,
    QueryFullProcessImageNameW,
};
use windows::core::PWSTR;

use crate::collector::jvm::RawJavaProcess;
use crate::platform::windows::{OwnedHandle, filetime_to_utc};
use crate::privacy;

const PROCESS_COMMAND_LINE_INFORMATION: i32 = 60;

pub fn enumerate_java_processes() -> Result<Vec<RawJavaProcess>, String> {
    let snap = unsafe { CreateToolhelp32Snapshot(TH32CS_SNAPPROCESS, 0) }
        .map_err(|e| format!("CreateToolhelp32Snapshot: {e}"))?;
    let _snap_guard = OwnedHandle(snap);

    let mut entry = PROCESSENTRY32W {
        dwSize: size_of::<PROCESSENTRY32W>() as u32,
        ..Default::default()
    };

    if unsafe { Process32FirstW(snap, &mut entry) }.is_err() {
        return Ok(Vec::new());
    }

    let mut all_names: HashMap<u32, String> = HashMap::new();
    let mut java_entries: Vec<(u32, Option<u32>, String)> = Vec::new();

    loop {
        let pid = entry.th32ProcessID;
        let name = utf16_null_terminated(&entry.szExeFile);
        all_names.insert(pid, name.clone());

        if name.eq_ignore_ascii_case("javaw.exe") || name.eq_ignore_ascii_case("java.exe") {
            let parent_pid = (entry.th32ParentProcessID != 0).then_some(entry.th32ParentProcessID);
            java_entries.push((pid, parent_pid, name));
        }

        if unsafe { Process32NextW(snap, &mut entry) }.is_err() {
            break;
        }
    }

    let mut out = Vec::with_capacity(java_entries.len());
    for (pid, parent_pid, process_name) in java_entries {
        let parent_exe_path = parent_pid.and_then(|ppid| {
            query_exe_path_for_pid(ppid).or_else(|| all_names.get(&ppid).map(PathBuf::from))
        });
        let (exe_path, start_time_utc, raw_cmdline) = query_process_details(pid);
        out.push(RawJavaProcess {
            pid,
            parent_pid,
            parent_exe_path,
            process_name,
            exe_path,
            start_time_utc,
            start_identity: start_time_utc.and_then(start_identity),
            raw_cmdline,
        });
    }

    Ok(out)
}

fn start_identity(time: DateTime<Utc>) -> Option<u64> {
    time.timestamp_nanos_opt()
        .and_then(|n| u64::try_from(n).ok())
}

pub fn process_start_identity(pid: u32) -> Option<u64> {
    let handle = unsafe { OpenProcess(PROCESS_QUERY_LIMITED_INFORMATION, false, pid) }.ok()?;
    let _guard = OwnedHandle(handle);
    query_start_time_from_handle(handle).and_then(start_identity)
}

fn query_exe_path_for_pid(pid: u32) -> Option<PathBuf> {
    let handle = unsafe { OpenProcess(PROCESS_QUERY_LIMITED_INFORMATION, false, pid) }.ok()?;
    let _guard = OwnedHandle(handle);
    query_exe_path_from_handle(handle)
}

fn query_process_details(pid: u32) -> (Option<PathBuf>, Option<DateTime<Utc>>, Option<String>) {
    let Ok(handle) = (unsafe { OpenProcess(PROCESS_QUERY_LIMITED_INFORMATION, false, pid) }) else {
        return (None, None, None);
    };
    let _guard = OwnedHandle(handle);

    let exe_path = query_exe_path_from_handle(handle);
    let start_time = query_start_time_from_handle(handle);
    let cmdline = query_cmdline_redacted(handle);

    (exe_path, start_time, cmdline)
}

pub(crate) fn query_exe_path_from_handle(handle: HANDLE) -> Option<PathBuf> {
    let mut cap = 1024usize;
    for _ in 0..4 {
        let mut buf = vec![0u16; cap];
        let mut len = buf.len() as u32;
        match unsafe {
            QueryFullProcessImageNameW(
                handle,
                PROCESS_NAME_WIN32,
                PWSTR(buf.as_mut_ptr()),
                &mut len,
            )
        } {
            Ok(()) => {
                let raw = String::from_utf16_lossy(&buf[..len as usize]);
                let clean = raw.strip_prefix(r"\\?\").unwrap_or(&raw);
                return Some(PathBuf::from(clean));
            }
            Err(e) if e.code() == ERROR_INSUFFICIENT_BUFFER.to_hresult() => {
                cap *= 2;
            }
            Err(_) => return None,
        }
    }
    None
}

pub(crate) fn query_start_time_from_handle(handle: HANDLE) -> Option<DateTime<Utc>> {
    let mut creation = FILETIME::default();
    let mut exit = FILETIME::default();
    let mut kernel = FILETIME::default();
    let mut user = FILETIME::default();

    unsafe { GetProcessTimes(handle, &mut creation, &mut exit, &mut kernel, &mut user) }.ok()?;
    filetime_to_utc(creation)
}

fn query_cmdline_redacted(handle: HANDLE) -> Option<String> {
    let mut buf_size = 4096usize;

    for _ in 0..5 {
        let mut buf = vec![0u8; buf_size];
        let mut return_len = 0u32;

        let status = unsafe {
            NtQueryInformationProcess(
                handle,
                PROCESSINFOCLASS(PROCESS_COMMAND_LINE_INFORMATION),
                buf.as_mut_ptr() as *mut c_void,
                buf.len() as u32,
                &mut return_len,
            )
        };

        if status == STATUS_INFO_LENGTH_MISMATCH
            || status == STATUS_BUFFER_TOO_SMALL
            || status == STATUS_BUFFER_OVERFLOW
        {
            buf_size = (return_len as usize).max(buf_size * 2).min(4 * 1024 * 1024);
            continue;
        }

        if status.is_err() {
            return None;
        }

        let raw = extract_unicode_string_checked(&buf)?;
        return Some(privacy::redact_command_line(&raw));
    }

    None
}

fn extract_unicode_string_checked(buf: &[u8]) -> Option<String> {
    if buf.len() < size_of::<UNICODE_STRING>() {
        return None;
    }

    let us = unsafe { std::ptr::read_unaligned(buf.as_ptr() as *const UNICODE_STRING) };
    if us.Length == 0 || us.Buffer.is_null() || us.Length % 2 != 0 {
        return Some(String::new());
    }

    let base = buf.as_ptr() as usize;
    let end = base.checked_add(buf.len())?;
    let ptr = us.Buffer.0 as usize;
    let byte_len = us.Length as usize;
    let ptr_end = ptr.checked_add(byte_len)?;

    if ptr < base || ptr_end > end {
        return None;
    }

    let offset = ptr - base;
    let bytes = &buf[offset..offset + byte_len];
    let units: Vec<u16> = bytes
        .as_chunks::<2>()
        .0
        .iter()
        .copied()
        .map(u16::from_ne_bytes)
        .collect();
    Some(String::from_utf16_lossy(&units))
}

fn utf16_null_terminated(slice: &[u16]) -> String {
    let end = slice.iter().position(|&c| c == 0).unwrap_or(slice.len());
    String::from_utf16_lossy(&slice[..end])
}
