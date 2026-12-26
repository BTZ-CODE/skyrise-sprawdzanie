use std::collections::HashSet;
use std::ffi::c_void;
use std::mem::size_of;

use windows::Wdk::System::Threading::{NtQueryInformationProcess, PROCESSINFOCLASS};
use windows::Win32::Foundation::HANDLE;
use windows::Win32::System::Diagnostics::Debug::ReadProcessMemory;
use windows::Win32::System::Memory::{
    MEM_COMMIT, MEMORY_BASIC_INFORMATION, PAGE_GUARD, PAGE_NOACCESS, VirtualQueryEx,
};
use windows::Win32::System::Registry::{
    HKEY, HKEY_CURRENT_USER, HKEY_LOCAL_MACHINE, KEY_READ, REG_EXPAND_SZ, REG_SZ, REG_VALUE_TYPE,
    RegOpenKeyExW, RegQueryValueExW,
};
use windows::Win32::System::Threading::{OpenProcess, PROCESS_QUERY_INFORMATION, PROCESS_VM_READ};
use windows::core::PCWSTR;

use crate::platform::windows::{OwnedHandle, OwnedHkey, to_wide};
use crate::privacy;
use crate::schema::{JavaEnvInjectionInfo, JavaEnvVars, ProcessJavaEnv};

const PROCESS_BASIC_INFORMATION_CLASS: i32 = 0;
const PROCESS_WOW64_INFORMATION_CLASS: i32 = 26;
const MAX_ENV_BLOCK_BYTES: usize = 2 * 1024 * 1024;
const ENV_READ_CHUNK_BYTES: usize = 16 * 1024;

#[cfg(target_pointer_width = "64")]
const PEB_PROCESS_PARAMETERS_OFFSET: usize = 0x20;
#[cfg(target_pointer_width = "64")]
const RTL_PARAMS_ENVIRONMENT_OFFSET: usize = 0x80;

#[cfg(target_pointer_width = "32")]
const PEB_PROCESS_PARAMETERS_OFFSET: usize = 0x10;
#[cfg(target_pointer_width = "32")]
const RTL_PARAMS_ENVIRONMENT_OFFSET: usize = 0x48;

const WOW64_PEB_PROCESS_PARAMETERS_OFFSET: usize = 0x10;
const WOW64_RTL_PARAMS_ENVIRONMENT_OFFSET: usize = 0x48;

#[repr(C)]
#[derive(Default)]
struct ProcessBasicInformation {
    exit_status: i32,
    peb_base_address: usize,
    affinity_mask: usize,
    base_priority: i32,
    unique_process_id: usize,
    inherited_from_unique_process_id: usize,
}

pub fn collect_java_env_injection(java_pids: &HashSet<u32>) -> JavaEnvInjectionInfo {
    let mut sorted_pids: Vec<u32> = java_pids.iter().copied().collect();
    sorted_pids.sort();

    let mut process_envs = Vec::new();
    for pid in sorted_pids {
        if let Some(vars) = read_process_java_env(pid)
            && !vars.is_empty()
        {
            process_envs.push(ProcessJavaEnv { pid, vars });
        }
    }

    let hkcu_environment = read_registry_java_env(HKEY_CURRENT_USER, "Environment");
    let hklm_environment = read_registry_java_env(
        HKEY_LOCAL_MACHINE,
        r"SYSTEM\CurrentControlSet\Control\Session Manager\Environment",
    );

    JavaEnvInjectionInfo {
        process_envs,
        hkcu_environment,
        hklm_environment,
    }
}

pub fn read_process_java_env(pid: u32) -> Option<JavaEnvVars> {
    let units = read_process_env_block_utf16(pid)?;
    Some(parse_utf16_env_block(&units))
}

fn read_process_env_block_utf16(pid: u32) -> Option<Vec<u16>> {
    let handle =
        unsafe { OpenProcess(PROCESS_QUERY_INFORMATION | PROCESS_VM_READ, false, pid) }.ok()?;
    let _guard = OwnedHandle(handle);

    let env_ptr = resolve_process_environment_ptr(handle)?;
    if env_ptr == 0 {
        return None;
    }

    let mut mbi = MEMORY_BASIC_INFORMATION::default();
    let queried = unsafe {
        VirtualQueryEx(
            handle,
            Some(env_ptr as *const c_void),
            &mut mbi,
            size_of::<MEMORY_BASIC_INFORMATION>(),
        )
    };
    if queried == 0 || mbi.State != MEM_COMMIT {
        return None;
    }
    if (mbi.Protect.0 & (PAGE_GUARD.0 | PAGE_NOACCESS.0)) != 0 || mbi.Protect.0 == 0 {
        return None;
    }

    let region_end = (mbi.BaseAddress as usize).saturating_add(mbi.RegionSize);
    let max_bytes = region_end.saturating_sub(env_ptr).min(MAX_ENV_BLOCK_BYTES);
    if max_bytes < 2 {
        return None;
    }

    let mut units = Vec::new();
    let mut offset = 0usize;
    let mut chunk = vec![0u8; ENV_READ_CHUNK_BYTES];
    let mut prev_was_nul = false;

    while offset < max_bytes {
        let to_read = (max_bytes - offset).min(chunk.len()) & !1;
        if to_read < 2 {
            break;
        }
        let mut bytes_read = 0usize;
        let ok = unsafe {
            ReadProcessMemory(
                handle,
                (env_ptr + offset) as *const c_void,
                chunk.as_mut_ptr() as *mut c_void,
                to_read,
                Some(&mut bytes_read),
            )
            .is_ok()
        };
        if !ok || bytes_read < 2 {
            break;
        }

        let valid_bytes = bytes_read & !1;
        let mut hit_double_nul = false;
        for &pair in chunk[..valid_bytes].as_chunks::<2>().0 {
            let u = u16::from_le_bytes(pair);
            units.push(u);
            if u == 0 {
                if prev_was_nul || units.len() == 1 {
                    hit_double_nul = true;
                    break;
                }
                prev_was_nul = true;
            } else {
                prev_was_nul = false;
            }
        }

        if hit_double_nul {
            break;
        }
        offset += valid_bytes;
    }

    if units.is_empty() { None } else { Some(units) }
}

fn resolve_process_environment_ptr(handle: HANDLE) -> Option<usize> {
    #[cfg(target_pointer_width = "64")]
    {
        let mut wow64_peb = 0usize;
        let mut ret_len = 0u32;
        let wow_status = unsafe {
            NtQueryInformationProcess(
                handle,
                PROCESSINFOCLASS(PROCESS_WOW64_INFORMATION_CLASS),
                &mut wow64_peb as *mut usize as *mut c_void,
                size_of::<usize>() as u32,
                &mut ret_len,
            )
        };
        if wow_status.is_ok() && wow64_peb != 0 {
            let proc_params_32 =
                read_remote_u32(handle, wow64_peb + WOW64_PEB_PROCESS_PARAMETERS_OFFSET)?;
            if proc_params_32 == 0 {
                return None;
            }
            let env_ptr_32 = read_remote_u32(
                handle,
                (proc_params_32 as usize) + WOW64_RTL_PARAMS_ENVIRONMENT_OFFSET,
            )?;
            return (env_ptr_32 != 0).then_some(env_ptr_32 as usize);
        }
    }

    let mut pbi = ProcessBasicInformation::default();
    let mut ret_len = 0u32;
    let status = unsafe {
        NtQueryInformationProcess(
            handle,
            PROCESSINFOCLASS(PROCESS_BASIC_INFORMATION_CLASS),
            &mut pbi as *mut ProcessBasicInformation as *mut c_void,
            size_of::<ProcessBasicInformation>() as u32,
            &mut ret_len,
        )
    };
    if status.is_err() || pbi.peb_base_address == 0 {
        return None;
    }

    let peb_addr = pbi.peb_base_address;
    let proc_params_addr = read_remote_usize(handle, peb_addr + PEB_PROCESS_PARAMETERS_OFFSET)?;
    if proc_params_addr == 0 {
        return None;
    }

    let env_ptr = read_remote_usize(handle, proc_params_addr + RTL_PARAMS_ENVIRONMENT_OFFSET)?;
    (env_ptr != 0).then_some(env_ptr)
}

fn read_remote_usize(handle: HANDLE, addr: usize) -> Option<usize> {
    let mut val = 0usize;
    let mut read = 0usize;
    unsafe {
        ReadProcessMemory(
            handle,
            addr as *const c_void,
            &mut val as *mut usize as *mut c_void,
            size_of::<usize>(),
            Some(&mut read),
        )
        .ok()?;
    }
    (read == size_of::<usize>()).then_some(val)
}

#[cfg(target_pointer_width = "64")]
fn read_remote_u32(handle: HANDLE, addr: usize) -> Option<u32> {
    let mut val = 0u32;
    let mut read = 0usize;
    unsafe {
        ReadProcessMemory(
            handle,
            addr as *const c_void,
            &mut val as *mut u32 as *mut c_void,
            size_of::<u32>(),
            Some(&mut read),
        )
        .ok()?;
    }
    (read == size_of::<u32>()).then_some(val)
}

pub fn parse_utf16_env_block(units: &[u16]) -> JavaEnvVars {
    let mut vars = JavaEnvVars::default();

    for entry in units.split(|&u| u == 0) {
        if entry.is_empty() {
            break;
        }
        let line = String::from_utf16_lossy(entry);
        let Some((key, raw_val)) = line.split_once('=') else {
            continue;
        };
        if raw_val.is_empty() {
            continue;
        }
        if key.eq_ignore_ascii_case("JAVA_TOOL_OPTIONS") {
            vars.java_tool_options = Some(privacy::redact_command_line(raw_val));
        } else if key.eq_ignore_ascii_case("_JAVA_OPTIONS") {
            vars.underscore_java_options = Some(privacy::redact_command_line(raw_val));
        } else if key.eq_ignore_ascii_case("JDK_JAVA_OPTIONS") {
            vars.jdk_java_options = Some(privacy::redact_command_line(raw_val));
        }
    }

    vars
}

fn read_registry_java_env(root: HKEY, subkey: &str) -> JavaEnvVars {
    let wsubkey = to_wide(subkey);
    let mut hkey = HKEY::default();
    let ok = unsafe { RegOpenKeyExW(root, PCWSTR(wsubkey.as_ptr()), Some(0), KEY_READ, &mut hkey) };
    if ok.is_err() {
        return JavaEnvVars::default();
    }
    let _guard = OwnedHkey(hkey);

    JavaEnvVars {
        java_tool_options: reg_read_env_string(hkey, "JAVA_TOOL_OPTIONS")
            .map(|v| privacy::redact_command_line(&v)),
        underscore_java_options: reg_read_env_string(hkey, "_JAVA_OPTIONS")
            .map(|v| privacy::redact_command_line(&v)),
        jdk_java_options: reg_read_env_string(hkey, "JDK_JAVA_OPTIONS")
            .map(|v| privacy::redact_command_line(&v)),
    }
}

fn reg_read_env_string(hkey: HKEY, name: &str) -> Option<String> {
    let wname = to_wide(name);
    let mut val_type = REG_VALUE_TYPE::default();
    let mut size = 0u32;
    unsafe {
        RegQueryValueExW(
            hkey,
            PCWSTR(wname.as_ptr()),
            None,
            Some(&mut val_type),
            None,
            Some(&mut size),
        )
        .ok()
        .ok()?;
    }
    if (val_type != REG_SZ && val_type != REG_EXPAND_SZ) || size < 2 {
        return None;
    }

    let mut buf = vec![0u8; size as usize];
    unsafe {
        RegQueryValueExW(
            hkey,
            PCWSTR(wname.as_ptr()),
            None,
            Some(&mut val_type),
            Some(buf.as_mut_ptr()),
            Some(&mut size),
        )
        .ok()
        .ok()?;
    }

    let units: Vec<u16> = buf[..size as usize]
        .as_chunks::<2>()
        .0
        .iter()
        .copied()
        .map(u16::from_le_bytes)
        .collect();
    let end = units.iter().position(|&c| c == 0).unwrap_or(units.len());
    let val = String::from_utf16_lossy(&units[..end]);
    (!val.is_empty()).then_some(val)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn encode_env_block(entries: &[&str]) -> Vec<u16> {
        let mut units = Vec::new();
        for entry in entries {
            units.extend(entry.encode_utf16());
            units.push(0);
        }
        units.push(0);
        units
    }

    #[test]
    fn extracts_only_java_options_vars_and_redacts_secrets() {
        let block = encode_env_block(&[
            "PATH=C:\\Windows\\System32",
            "AWS_SECRET_ACCESS_KEY=super_secret_key",
            "JAVA_TOOL_OPTIONS=-agentlib:jdwp=transport=dt_socket,server=y,suspend=n,address=127.0.0.1:5005",
            "DISCORD_TOKEN=secret_discord_tok",
            "_java_options=-javaagent:C:\\Temp\\agent.jar -Dhttps.proxyPassword=mysecret",
            "JDK_JAVA_OPTIONS=-XX:+EnableDynamicAgentLoading",
        ]);

        let parsed = parse_utf16_env_block(&block);
        assert_eq!(
            parsed.java_tool_options.as_deref(),
            Some("-agentlib:jdwp=transport=dt_socket,server=y,suspend=n,address=127.0.0.1:5005")
        );
        assert_eq!(
            parsed.underscore_java_options.as_deref(),
            Some("-javaagent:C:\\Temp\\agent.jar -Dhttps.proxyPassword=[REDACTED]")
        );
        assert_eq!(
            parsed.jdk_java_options.as_deref(),
            Some("-XX:+EnableDynamicAgentLoading")
        );

        let serialized = serde_json::to_string(&parsed).unwrap();
        assert!(!serialized.contains("AWS_SECRET_ACCESS_KEY"));
        assert!(!serialized.contains("DISCORD_TOKEN"));
        assert!(!serialized.contains("super_secret_key"));
        assert!(!serialized.contains("mysecret"));
        assert!(serialized.contains("\"JAVA_TOOL_OPTIONS\""));
        assert!(serialized.contains("\"_JAVA_OPTIONS\""));
        assert!(serialized.contains("\"JDK_JAVA_OPTIONS\""));
    }

    #[test]
    fn reads_current_process_peb_environment_block() {
        let units = read_process_env_block_utf16(std::process::id())
            .expect("should read current process PEB environment block");
        let has_system_var = units
            .split(|&u| u == 0)
            .take_while(|e| !e.is_empty())
            .any(|entry| {
                let s = String::from_utf16_lossy(entry);
                let upper = s.to_ascii_uppercase();
                upper.starts_with("SYSTEMROOT=") || upper.starts_with("PATH=")
            });
        assert!(
            has_system_var,
            "PEB environment block should contain standard OS vars"
        );
    }
}
