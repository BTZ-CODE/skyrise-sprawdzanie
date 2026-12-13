use std::collections::{BTreeMap, HashMap, HashSet};
use std::ffi::c_void;
use std::fs::File;
use std::io::Read;
use std::mem::size_of;
use std::path::Path;

use sha2::{Digest, Sha256};
use windows::Win32::Foundation::{HANDLE, HMODULE, HWND};
use windows::Win32::Security::Cryptography::Catalog::{
    CATALOG_INFO, CryptCATAdminAcquireContext2, CryptCATAdminCalcHashFromFileHandle2,
    CryptCATAdminEnumCatalogFromHash, CryptCATAdminReleaseCatalogContext,
    CryptCATAdminReleaseContext, CryptCATCatalogInfoFromContext,
};
use windows::Win32::Security::Cryptography::{
    CERT_NAME_SIMPLE_DISPLAY_TYPE, CERT_SHA1_HASH_PROP_ID, CertGetCertificateContextProperty,
    CertGetNameStringW,
};
use windows::Win32::Security::WinTrust::{
    DRIVER_ACTION_VERIFY, WINTRUST_ACTION_GENERIC_VERIFY_V2, WINTRUST_CATALOG_INFO, WINTRUST_DATA,
    WINTRUST_DATA_0, WINTRUST_FILE_INFO, WTD_CACHE_ONLY_URL_RETRIEVAL, WTD_CHOICE_CATALOG,
    WTD_CHOICE_FILE, WTD_REVOCATION_CHECK_NONE, WTD_REVOKE_NONE, WTD_STATEACTION_CLOSE,
    WTD_STATEACTION_VERIFY, WTD_UI_NONE, WTHelperGetProvCertFromChain,
    WTHelperGetProvSignerFromChain, WTHelperProvDataFromStateData, WinVerifyTrust,
};
use windows::Win32::Storage::FileSystem::{
    CreateFileW, FILE_ATTRIBUTE_NORMAL, FILE_SHARE_DELETE, FILE_SHARE_READ, FILE_SHARE_WRITE,
    OPEN_EXISTING,
};
use windows::Win32::System::ProcessStatus::{
    EnumProcessModulesEx, GetModuleFileNameExW, LIST_MODULES_ALL,
};
use windows::Win32::System::Threading::{OpenProcess, PROCESS_QUERY_INFORMATION, PROCESS_VM_READ};
use windows::core::PCWSTR;

use crate::platform::windows::{OwnedHandle, to_wide};
use crate::schema::{LoadedDllInfo, SignatureStatus};

const GENERIC_READ_ACCESS: u32 = 0x8000_0000;
const TRUST_E_NOSIGNATURE_I32: i32 = 0x800B_0100u32 as i32;

struct CatAdminGuard(isize);

impl Drop for CatAdminGuard {
    fn drop(&mut self) {
        if self.0 != 0 {
            unsafe {
                let _ = CryptCATAdminReleaseContext(self.0, 0);
            }
        }
    }
}

pub struct CatalogContext {
    sha256: Option<CatAdminGuard>,
    sha1: Option<CatAdminGuard>,
}

impl CatalogContext {
    pub fn acquire() -> Self {
        Self {
            sha256: acquire_cat_admin("SHA256"),
            sha1: acquire_cat_admin("SHA1"),
        }
    }

    fn handles(&self) -> impl Iterator<Item = isize> {
        self.sha256
            .as_ref()
            .map(|g| g.0)
            .into_iter()
            .chain(self.sha1.as_ref().map(|g| g.0))
    }
}

#[derive(Debug, Clone)]
pub struct VerifiedSignature {
    pub status: SignatureStatus,
    pub signer_subject: Option<String>,
    pub thumbprint: Option<String>,
    pub sha256: Option<String>,
}

pub fn collect_loaded_dlls(java_pids: &HashSet<u32>) -> Result<Vec<LoadedDllInfo>, String> {
    if java_pids.is_empty() {
        return Ok(Vec::new());
    }

    let cat_ctx = CatalogContext::acquire();
    let mut sig_cache: HashMap<String, VerifiedSignature> = HashMap::new();
    let mut by_path: BTreeMap<String, LoadedDllInfo> = BTreeMap::new();

    for &pid in java_pids {
        let paths = enum_process_module_paths(pid);
        for raw_path in paths {
            let clean_path = raw_path
                .strip_prefix(r"\\?\")
                .unwrap_or(&raw_path)
                .to_string();
            let key = clean_path.to_ascii_lowercase();

            if let Some(existing) = by_path.get_mut(&key) {
                if !existing.pids.contains(&pid) {
                    existing.pids.push(pid);
                }
                continue;
            }

            let sig = sig_cache
                .entry(key.clone())
                .or_insert_with(|| verify_file_signature(&clean_path, &cat_ctx))
                .clone();

            let module_name = Path::new(&clean_path)
                .file_name()
                .and_then(|s| s.to_str())
                .unwrap_or(&clean_path)
                .to_string();

            by_path.insert(
                key,
                LoadedDllInfo {
                    module_name,
                    path: clean_path,
                    pids: vec![pid],
                    signature_status: sig.status,
                    signer_subject: sig.signer_subject,
                    thumbprint: sig.thumbprint,
                    sha256: sig.sha256,
                },
            );
        }
    }

    let mut out: Vec<LoadedDllInfo> = by_path.into_values().collect();
    for dll in &mut out {
        dll.pids.sort();
    }
    Ok(out)
}

fn enum_process_module_paths(pid: u32) -> Vec<String> {
    let Ok(proc_handle) =
        (unsafe { OpenProcess(PROCESS_QUERY_INFORMATION | PROCESS_VM_READ, false, pid) })
    else {
        return Vec::new();
    };
    let _guard = OwnedHandle(proc_handle);

    let mut modules = vec![HMODULE::default(); 256];
    let mut needed = 0u32;

    for _ in 0..4 {
        let byte_len = (modules.len() * size_of::<HMODULE>()) as u32;
        let ok = unsafe {
            EnumProcessModulesEx(
                proc_handle,
                modules.as_mut_ptr(),
                byte_len,
                &mut needed,
                LIST_MODULES_ALL,
            )
        };
        if ok.is_err() {
            return Vec::new();
        }
        let count = (needed as usize) / size_of::<HMODULE>();
        if count <= modules.len() {
            modules.truncate(count);
            break;
        }
        modules.resize(count + 64, HMODULE::default());
    }

    let mut paths = Vec::with_capacity(modules.len());
    let mut name_buf = vec![0u16; 1024];

    for hmod in modules {
        let len = unsafe { GetModuleFileNameExW(Some(proc_handle), Some(hmod), &mut name_buf) };
        if len > 0 {
            paths.push(String::from_utf16_lossy(&name_buf[..len as usize]));
        }
    }

    paths
}

fn acquire_cat_admin(hash_alg: &str) -> Option<CatAdminGuard> {
    let mut hcat = 0isize;
    let alg = to_wide(hash_alg);
    let ok = unsafe {
        CryptCATAdminAcquireContext2(
            &mut hcat,
            Some(&DRIVER_ACTION_VERIFY),
            PCWSTR(alg.as_ptr()),
            None,
            None,
        )
    };
    if ok.is_ok() && hcat != 0 {
        Some(CatAdminGuard(hcat))
    } else {
        None
    }
}

pub fn verify_file_signature(path: &str, cat_ctx: &CatalogContext) -> VerifiedSignature {
    let (embedded_rc, embedded_signer, embedded_thumb) = verify_embedded(path);
    if embedded_rc == 0 {
        return VerifiedSignature {
            status: SignatureStatus::SignedEmbedded,
            signer_subject: embedded_signer,
            thumbprint: embedded_thumb,
            sha256: None,
        };
    }

    for admin in cat_ctx.handles() {
        if let Some((signer, thumb)) = verify_via_catalog(path, admin) {
            return VerifiedSignature {
                status: SignatureStatus::SignedCatalog,
                signer_subject: signer,
                thumbprint: thumb,
                sha256: None,
            };
        }
    }

    let status = if embedded_rc == TRUST_E_NOSIGNATURE_I32 {
        SignatureStatus::Unsigned
    } else {
        SignatureStatus::InvalidSignature
    };

    VerifiedSignature {
        status,
        signer_subject: embedded_signer,
        thumbprint: embedded_thumb,
        sha256: hash_file_sha256(Path::new(path)),
    }
}

fn verify_embedded(path: &str) -> (i32, Option<String>, Option<String>) {
    let wide_path = to_wide(path);
    let mut file_info = WINTRUST_FILE_INFO {
        cbStruct: size_of::<WINTRUST_FILE_INFO>() as u32,
        pcwszFilePath: PCWSTR(wide_path.as_ptr()),
        hFile: HANDLE::default(),
        pgKnownSubject: std::ptr::null_mut(),
    };

    let mut data = WINTRUST_DATA {
        cbStruct: size_of::<WINTRUST_DATA>() as u32,
        dwUIChoice: WTD_UI_NONE,
        fdwRevocationChecks: WTD_REVOKE_NONE,
        dwUnionChoice: WTD_CHOICE_FILE,
        Anonymous: WINTRUST_DATA_0 {
            pFile: &mut file_info,
        },
        dwStateAction: WTD_STATEACTION_VERIFY,
        dwProvFlags: WTD_REVOCATION_CHECK_NONE | WTD_CACHE_ONLY_URL_RETRIEVAL,
        ..Default::default()
    };

    let mut action = WINTRUST_ACTION_GENERIC_VERIFY_V2;
    let rc = unsafe {
        WinVerifyTrust(
            HWND::default(),
            &mut action,
            &mut data as *mut _ as *mut c_void,
        )
    };

    let (signer, thumb) = extract_signer_from_state(data.hWVTStateData);

    data.dwStateAction = WTD_STATEACTION_CLOSE;
    unsafe {
        let _ = WinVerifyTrust(
            HWND::default(),
            &mut action,
            &mut data as *mut _ as *mut c_void,
        );
    }

    (rc, signer, thumb)
}

fn verify_via_catalog(path: &str, hcatadmin: isize) -> Option<(Option<String>, Option<String>)> {
    let wide_path = to_wide(path);
    let file_handle = unsafe {
        CreateFileW(
            PCWSTR(wide_path.as_ptr()),
            GENERIC_READ_ACCESS,
            FILE_SHARE_READ | FILE_SHARE_WRITE | FILE_SHARE_DELETE,
            None,
            OPEN_EXISTING,
            FILE_ATTRIBUTE_NORMAL,
            None,
        )
    }
    .ok()?;
    let _file_guard = OwnedHandle(file_handle);

    let mut hash_len = 0u32;
    unsafe {
        let _ =
            CryptCATAdminCalcHashFromFileHandle2(hcatadmin, file_handle, &mut hash_len, None, None);
    }
    if hash_len == 0 {
        return None;
    }

    let mut hash = vec![0u8; hash_len as usize];
    unsafe {
        CryptCATAdminCalcHashFromFileHandle2(
            hcatadmin,
            file_handle,
            &mut hash_len,
            Some(hash.as_mut_ptr()),
            None,
        )
        .ok()?;
    }
    hash.truncate(hash_len as usize);

    let member_tag_wide = to_wide(&hex::encode_upper(&hash));

    // CryptCATAdminEnumCatalogFromHash samo zwalnia poprzedni uchwyt przekazany w `prev`,
    // więc ręcznie zwalniamy tylko ostatni zwrócony kontekst katalogu.
    let mut prev = 0isize;
    loop {
        let hcatinfo =
            unsafe { CryptCATAdminEnumCatalogFromHash(hcatadmin, &hash, None, Some(&mut prev)) };
        if hcatinfo == 0 {
            return None;
        }
        prev = hcatinfo;

        let mut cat_info = CATALOG_INFO {
            cbStruct: size_of::<CATALOG_INFO>() as u32,
            ..Default::default()
        };
        if unsafe { CryptCATCatalogInfoFromContext(hcatinfo, &mut cat_info, 0) }.is_err() {
            continue;
        }

        let mut wt_cat = WINTRUST_CATALOG_INFO {
            cbStruct: size_of::<WINTRUST_CATALOG_INFO>() as u32,
            dwCatalogVersion: 0,
            pcwszCatalogFilePath: PCWSTR(cat_info.wszCatalogFile.as_ptr()),
            pcwszMemberTag: PCWSTR(member_tag_wide.as_ptr()),
            pcwszMemberFilePath: PCWSTR(wide_path.as_ptr()),
            hMemberFile: file_handle,
            pbCalculatedFileHash: hash.as_mut_ptr(),
            cbCalculatedFileHash: hash.len() as u32,
            pcCatalogContext: std::ptr::null_mut(),
            // Bez hCatAdmin WinVerifyTrust zakłada SHA-1 i odrzuca katalogi SHA-256.
            hCatAdmin: hcatadmin,
        };

        let mut data = WINTRUST_DATA {
            cbStruct: size_of::<WINTRUST_DATA>() as u32,
            dwUIChoice: WTD_UI_NONE,
            fdwRevocationChecks: WTD_REVOKE_NONE,
            dwUnionChoice: WTD_CHOICE_CATALOG,
            Anonymous: WINTRUST_DATA_0 {
                pCatalog: &mut wt_cat,
            },
            dwStateAction: WTD_STATEACTION_VERIFY,
            dwProvFlags: WTD_REVOCATION_CHECK_NONE | WTD_CACHE_ONLY_URL_RETRIEVAL,
            ..Default::default()
        };

        let mut action = WINTRUST_ACTION_GENERIC_VERIFY_V2;
        let rc = unsafe {
            WinVerifyTrust(
                HWND::default(),
                &mut action,
                &mut data as *mut _ as *mut c_void,
            )
        };

        let (signer, thumb) = extract_signer_from_state(data.hWVTStateData);

        data.dwStateAction = WTD_STATEACTION_CLOSE;
        unsafe {
            let _ = WinVerifyTrust(
                HWND::default(),
                &mut action,
                &mut data as *mut _ as *mut c_void,
            );
        }

        if rc == 0 {
            unsafe {
                let _ = CryptCATAdminReleaseCatalogContext(hcatadmin, hcatinfo, 0);
            }
            return Some((signer, thumb));
        }
    }
}

fn extract_signer_from_state(state_data: HANDLE) -> (Option<String>, Option<String>) {
    if state_data.is_invalid() {
        return (None, None);
    }

    let prov_data = unsafe { WTHelperProvDataFromStateData(state_data) };
    if prov_data.is_null() {
        return (None, None);
    }

    let signer = unsafe { WTHelperGetProvSignerFromChain(prov_data, 0, false, 0) };
    if signer.is_null() {
        return (None, None);
    }

    let prov_cert = unsafe { WTHelperGetProvCertFromChain(signer, 0) };
    if prov_cert.is_null() {
        return (None, None);
    }

    let cert_ctx = unsafe { (*prov_cert).pCert };
    if cert_ctx.is_null() {
        return (None, None);
    }

    let mut name_buf = vec![0u16; 256];
    let name_len = unsafe {
        CertGetNameStringW(
            cert_ctx,
            CERT_NAME_SIMPLE_DISPLAY_TYPE,
            0,
            None,
            Some(&mut name_buf),
        )
    };
    let subject = if name_len > 1 {
        Some(String::from_utf16_lossy(
            &name_buf[..(name_len - 1) as usize],
        ))
    } else {
        None
    };

    let mut thumb_len = 20u32;
    let mut thumb_buf = vec![0u8; 20];
    let thumb = unsafe {
        CertGetCertificateContextProperty(
            cert_ctx,
            CERT_SHA1_HASH_PROP_ID,
            Some(thumb_buf.as_mut_ptr() as *mut c_void),
            &mut thumb_len,
        )
        .ok()
        .map(|()| hex::encode_upper(&thumb_buf[..thumb_len as usize]))
    };

    (subject, thumb)
}

fn hash_file_sha256(path: &Path) -> Option<String> {
    let mut file = File::open(path).ok()?;
    let mut hasher = Sha256::new();
    let mut buf = [0u8; 64 * 1024];
    loop {
        let n = file.read(&mut buf).ok()?;
        if n == 0 {
            break;
        }
        hasher.update(&buf[..n]);
    }
    Some(hex::encode(hasher.finalize()))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn verifies_system32_embedded_and_catalog_dlls_without_false_positives() {
        let cat_ctx = CatalogContext::acquire();

        for dll in [
            r"C:\Windows\System32\kernel32.dll",
            r"C:\Windows\System32\ntdll.dll",
            r"C:\Windows\System32\user32.dll",
            r"C:\Windows\System32\opengl32.dll",
            r"C:\Windows\System32\uxtheme.dll",
            r"C:\Windows\System32\hid.dll",
        ] {
            let sig = verify_file_signature(dll, &cat_ctx);
            assert!(
                matches!(
                    sig.status,
                    SignatureStatus::SignedEmbedded | SignatureStatus::SignedCatalog
                ),
                "expected signed system DLL for {dll}, got {:?}",
                sig.status
            );
            assert!(sig.signer_subject.is_some());
            assert!(sig.sha256.is_none());
        }
    }
}
