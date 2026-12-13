pub mod artifacts;
pub mod dns;
pub mod handles;
pub mod memory;
pub mod modules;
pub mod process;
pub mod tampering;
pub mod tcp;
pub mod usn_recent;

use std::ffi::c_void;
use std::mem::size_of;

use chrono::{DateTime, Duration, Utc};
use windows::Win32::Foundation::{CloseHandle, FILETIME, HANDLE};
use windows::Win32::Security::{GetTokenInformation, TOKEN_ELEVATION, TOKEN_QUERY, TokenElevation};
use windows::Win32::System::Registry::{
    HKEY, HKEY_LOCAL_MACHINE, KEY_READ, REG_DWORD, REG_SZ, REG_VALUE_TYPE, RegCloseKey,
    RegOpenKeyExW, RegQueryValueExW,
};
use windows::Win32::System::SystemInformation::GetTickCount64;
use windows::Win32::System::Threading::{GetCurrentProcess, OpenProcessToken};
use windows::core::PCWSTR;

use crate::schema::PrivilegeLevel;

pub(crate) const WINDOWS_TO_UNIX_EPOCH_TICKS: u64 = 116_444_736_000_000_000;

pub(crate) struct OwnedHandle(pub HANDLE);

impl Drop for OwnedHandle {
    fn drop(&mut self) {
        if !self.0.is_invalid() {
            unsafe {
                let _ = CloseHandle(self.0);
            }
        }
    }
}

pub(crate) struct OwnedHkey(pub HKEY);

impl Drop for OwnedHkey {
    fn drop(&mut self) {
        if !self.0.is_invalid() {
            unsafe {
                let _ = RegCloseKey(self.0);
            }
        }
    }
}

pub fn privilege_level() -> PrivilegeLevel {
    let mut token = HANDLE::default();
    let ok = unsafe { OpenProcessToken(GetCurrentProcess(), TOKEN_QUERY, &mut token) };
    if ok.is_err() || token.is_invalid() {
        return PrivilegeLevel::Unknown;
    }
    let _guard = OwnedHandle(token);

    let mut elevation = TOKEN_ELEVATION::default();
    let mut ret_len = 0u32;
    let res = unsafe {
        GetTokenInformation(
            token,
            TokenElevation,
            Some(&mut elevation as *mut _ as *mut c_void),
            size_of::<TOKEN_ELEVATION>() as u32,
            &mut ret_len,
        )
    };

    match res {
        Ok(()) if elevation.TokenIsElevated != 0 => PrivilegeLevel::Elevated,
        Ok(()) => PrivilegeLevel::Standard,
        Err(_) => PrivilegeLevel::Unknown,
    }
}

pub fn boot_time_utc() -> Option<DateTime<Utc>> {
    let uptime_ms = unsafe { GetTickCount64() };
    Some(Utc::now() - Duration::milliseconds(uptime_ms as i64))
}

pub fn os_version() -> String {
    let subkey = to_wide(r"SOFTWARE\Microsoft\Windows NT\CurrentVersion");
    let mut hkey = HKEY::default();
    let ok = unsafe {
        RegOpenKeyExW(
            HKEY_LOCAL_MACHINE,
            PCWSTR(subkey.as_ptr()),
            Some(0),
            KEY_READ,
            &mut hkey,
        )
    };
    if ok.is_err() {
        return format!("windows-{}", std::env::consts::ARCH);
    }
    let _guard = OwnedHkey(hkey);

    let mut product = reg_read_string(hkey, "ProductName").unwrap_or_else(|| "Windows".to_string());
    let display = reg_read_string(hkey, "DisplayVersion")
        .or_else(|| reg_read_string(hkey, "ReleaseId"))
        .unwrap_or_default();
    let build = reg_read_string(hkey, "CurrentBuildNumber").unwrap_or_default();
    let ubr = reg_read_u32(hkey, "UBR");

    // Windows 11 nadal trzyma w rejestrze ProductName = "Windows 10 ...".
    if build.parse::<u32>().is_ok_and(|b| b >= 22000) && product.starts_with("Windows 10") {
        product = product.replacen("Windows 10", "Windows 11", 1);
    }

    let build_full = match (build.is_empty(), ubr) {
        (false, Some(u)) => format!(" ({build}.{u})"),
        (false, None) => format!(" ({build})"),
        (true, _) => String::new(),
    };

    if display.is_empty() {
        format!("{product}{build_full}")
    } else {
        format!("{product} {display}{build_full}")
    }
}

pub fn filetime_to_utc(ft: FILETIME) -> Option<DateTime<Utc>> {
    let ticks = ((ft.dwHighDateTime as u64) << 32) | (ft.dwLowDateTime as u64);
    filetime_u64_to_utc(ticks)
}

pub fn filetime_u64_to_utc(ticks: u64) -> Option<DateTime<Utc>> {
    let unix_ticks = ticks.checked_sub(WINDOWS_TO_UNIX_EPOCH_TICKS)?;
    let secs = (unix_ticks / 10_000_000) as i64;
    let nanos = ((unix_ticks % 10_000_000) * 100) as u32;
    DateTime::from_timestamp(secs, nanos)
}

pub(crate) fn to_wide(s: &str) -> Vec<u16> {
    s.encode_utf16().chain(std::iter::once(0)).collect()
}

pub(crate) fn reg_read_string(hkey: HKEY, name: &str) -> Option<String> {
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
    if val_type != REG_SZ || size < 2 {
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
        .chunks_exact(2)
        .map(|c| u16::from_le_bytes([c[0], c[1]]))
        .collect();
    let end = units.iter().position(|&c| c == 0).unwrap_or(units.len());
    Some(String::from_utf16_lossy(&units[..end]))
}

pub(crate) fn reg_read_u32(hkey: HKEY, name: &str) -> Option<u32> {
    let wname = to_wide(name);
    let mut val_type = REG_VALUE_TYPE::default();
    let mut val = 0u32;
    let mut size = size_of::<u32>() as u32;
    unsafe {
        RegQueryValueExW(
            hkey,
            PCWSTR(wname.as_ptr()),
            None,
            Some(&mut val_type),
            Some(&mut val as *mut u32 as *mut u8),
            Some(&mut size),
        )
        .ok()
        .ok()?;
    }
    if val_type != REG_DWORD || size != 4 {
        return None;
    }
    Some(val)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn converts_filetime_to_utc() {
        let unix_epoch_ft = FILETIME {
            dwLowDateTime: (WINDOWS_TO_UNIX_EPOCH_TICKS & 0xFFFF_FFFF) as u32,
            dwHighDateTime: (WINDOWS_TO_UNIX_EPOCH_TICKS >> 32) as u32,
        };
        assert_eq!(filetime_to_utc(unix_epoch_ft).unwrap().timestamp(), 0);
        assert!(
            filetime_to_utc(FILETIME {
                dwLowDateTime: 0,
                dwHighDateTime: 0
            })
            .is_none()
        );
    }

    #[test]
    fn reads_real_windows_version() {
        let ver = os_version();
        assert!(ver.contains("Windows"));
        assert_ne!(ver, "windows-x86_64");
    }
}
