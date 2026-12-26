pub mod linux;
#[cfg(windows)]
pub mod windows;

use std::collections::{HashMap, HashSet};
use std::path::PathBuf;

use chrono::{DateTime, Utc};

use crate::collector::jvm::RawJavaProcess;
use crate::schema::{
    CollectorDiagnostic, NetworkInterfaceEntry, OsArtifacts, PrivilegeLevel, TcpConnectionEntry,
};
#[cfg(windows)]
use crate::schema::{ForeignProcessHandle, LoadedDllInfo};

#[derive(Debug, Default)]
pub struct PreJcmdSnapshot {
    pub open_jars: HashMap<u32, Vec<String>>,
    pub attach_dll_loaded: HashMap<u32, bool>,
    #[cfg(windows)]
    pub foreign_vm_handles: Vec<ForeignProcessHandle>,
    #[cfg(windows)]
    pub loaded_dlls: Vec<LoadedDllInfo>,
}

pub fn privilege_level() -> PrivilegeLevel {
    #[cfg(windows)]
    {
        windows::privilege_level()
    }
    #[cfg(target_os = "linux")]
    {
        linux::privilege_level()
    }
    #[cfg(not(any(windows, target_os = "linux")))]
    {
        PrivilegeLevel::Unknown
    }
}

pub fn boot_time_utc() -> Option<DateTime<Utc>> {
    #[cfg(windows)]
    {
        windows::boot_time_utc()
    }
    #[cfg(target_os = "linux")]
    {
        linux::boot_time_utc()
    }
    #[cfg(not(any(windows, target_os = "linux")))]
    {
        None
    }
}

pub fn os_version() -> String {
    #[cfg(windows)]
    {
        windows::os_version()
    }
    #[cfg(target_os = "linux")]
    {
        linux::os_version()
    }
    #[cfg(not(any(windows, target_os = "linux")))]
    {
        format!("{}-{}", std::env::consts::OS, std::env::consts::ARCH)
    }
}

pub fn enumerate_java_processes() -> Result<Vec<RawJavaProcess>, String> {
    #[cfg(windows)]
    {
        windows::process::enumerate_java_processes()
    }
    #[cfg(target_os = "linux")]
    {
        linux::process::enumerate_java_processes()
    }
    #[cfg(not(any(windows, target_os = "linux")))]
    {
        Ok(Vec::new())
    }
}

/// Compare creation identity, not only the numeric PID, before correlating observations.
pub fn process_start_identity(pid: u32) -> Option<u64> {
    #[cfg(windows)]
    {
        windows::process::process_start_identity(pid)
    }
    #[cfg(target_os = "linux")]
    {
        linux::process::process_start_identity(pid)
    }
    #[cfg(not(any(windows, target_os = "linux")))]
    {
        let _ = pid;
        None
    }
}

pub fn same_process_identity(initial: Option<u64>, current: Option<u64>) -> bool {
    initial.is_some() && initial == current
}

pub fn collect_pre_jcmd_snapshot(
    java_pids: &HashSet<u32>,
    diagnostics: &mut Vec<CollectorDiagnostic>,
) -> PreJcmdSnapshot {
    #[cfg(windows)]
    {
        use std::time::Instant;

        use crate::schema::CollectorStatus;

        let mut snap = PreJcmdSnapshot::default();

        let t_handles = Instant::now();
        match windows::handles::collect_handles_snapshot(java_pids) {
            Ok(hs) => {
                let foreign_count = hs.foreign_vm_handles.len();
                let open_count: usize = hs.open_jars.values().map(Vec::len).sum();
                snap.foreign_vm_handles = hs.foreign_vm_handles;
                snap.open_jars = hs.open_jars;
                diagnostics.push(CollectorDiagnostic {
                    module: "windows.handles".to_string(),
                    status: CollectorStatus::Ok,
                    duration_ms: t_handles.elapsed().as_millis() as u64,
                    detail: Some(format!("uchwyty: {foreign_count}, pliki: {open_count}")),
                });
            }
            Err(err) => diagnostics.push(CollectorDiagnostic {
                module: "windows.handles".to_string(),
                status: CollectorStatus::Error,
                duration_ms: t_handles.elapsed().as_millis() as u64,
                detail: Some(err),
            }),
        }

        let t_mods = Instant::now();
        match windows::modules::collect_loaded_dlls(java_pids) {
            Ok(dlls) => {
                for dll in &dlls {
                    if dll.module_name.eq_ignore_ascii_case("attach.dll") {
                        for &pid in &dll.pids {
                            snap.attach_dll_loaded.insert(pid, true);
                        }
                    }
                }
                let count = dlls.len();
                snap.loaded_dlls = dlls;
                diagnostics.push(CollectorDiagnostic {
                    module: "windows.modules".to_string(),
                    status: CollectorStatus::Ok,
                    duration_ms: t_mods.elapsed().as_millis() as u64,
                    detail: Some(format!("moduły: {count}")),
                });
            }
            Err(err) => diagnostics.push(CollectorDiagnostic {
                module: "windows.modules".to_string(),
                status: CollectorStatus::Error,
                duration_ms: t_mods.elapsed().as_millis() as u64,
                detail: Some(err),
            }),
        }

        snap
    }

    #[cfg(target_os = "linux")]
    {
        let _ = diagnostics;
        PreJcmdSnapshot {
            open_jars: linux::process::collect_open_jars_for_pids(java_pids),
            attach_dll_loaded: HashMap::new(),
        }
    }

    #[cfg(not(any(windows, target_os = "linux")))]
    {
        let _ = (java_pids, diagnostics);
        PreJcmdSnapshot::default()
    }
}

pub fn snapshot_tcp_connections(
    filter_pids: Option<&HashSet<u32>>,
) -> Result<Vec<TcpConnectionEntry>, String> {
    #[cfg(windows)]
    {
        windows::tcp::snapshot_tcp_connections(filter_pids)
    }
    #[cfg(target_os = "linux")]
    {
        linux::tcp::snapshot_tcp_connections(filter_pids)
    }
    #[cfg(not(any(windows, target_os = "linux")))]
    {
        let _ = filter_pids;
        Ok(Vec::new())
    }
}

pub fn list_network_interfaces() -> Result<Vec<NetworkInterfaceEntry>, String> {
    #[cfg(windows)]
    {
        windows::tcp::list_network_interfaces()
    }
    #[cfg(target_os = "linux")]
    {
        linux::tcp::list_network_interfaces()
    }
    #[cfg(not(any(windows, target_os = "linux")))]
    {
        Ok(Vec::new())
    }
}

pub fn read_local_dns_cache_ip_map() -> HashMap<String, Vec<String>> {
    #[cfg(windows)]
    {
        windows::dns::read_dns_cache_ip_map()
    }
    #[cfg(not(windows))]
    {
        HashMap::new()
    }
}

pub fn collect_os_artifacts(
    java_pids: &HashSet<u32>,
    java_meta: &HashMap<u32, (Option<String>, Option<DateTime<Utc>>)>,
    game_dirs: &[PathBuf],
    pre_jcmd: PreJcmdSnapshot,
    diagnostics: &mut Vec<CollectorDiagnostic>,
) -> (OsArtifacts, HashMap<String, Vec<String>>) {
    #[cfg(windows)]
    {
        let _ = java_meta;
        use std::time::Instant;

        use crate::schema::{CollectorStatus, WindowsArtifacts};

        let mut win = WindowsArtifacts {
            foreign_vm_handles: pre_jcmd.foreign_vm_handles,
            loaded_dlls: pre_jcmd.loaded_dlls,
            ..WindowsArtifacts::default()
        };

        let t = Instant::now();
        match windows::memory::inspect_java_memory(java_pids) {
            Ok(mem) => {
                let threads = mem.unbacked_threads.len();
                let allocs = mem.unbacked_exec_allocations.len();
                let unavailable = mem.unavailable_processes;
                win.unbacked_threads = mem.unbacked_threads;
                win.unbacked_exec_allocations = mem.unbacked_exec_allocations;
                win.private_exec_region_count = mem.private_exec_region_count;
                win.private_rwx_total_bytes = mem.private_rwx_total_bytes;
                diagnostics.push(CollectorDiagnostic {
                    module: "windows.memory".to_string(),
                    status: if unavailable > 0 {
                        CollectorStatus::Unavailable
                    } else if java_pids.is_empty() {
                        CollectorStatus::NotApplicable
                    } else {
                        CollectorStatus::Ok
                    },
                    duration_ms: t.elapsed().as_millis() as u64,
                    detail: Some(format!(
                        "wątki: {threads}, alokacje: {allocs}, niedostępne procesy: {unavailable}"
                    )),
                });
            }
            Err(err) => diagnostics.push(CollectorDiagnostic {
                module: "windows.memory".to_string(),
                status: CollectorStatus::Error,
                duration_ms: t.elapsed().as_millis() as u64,
                detail: Some(err),
            }),
        }

        let t = Instant::now();
        win.usn_journals = windows::tampering::query_usn_journals(game_dirs);
        diagnostics.push(CollectorDiagnostic {
            module: "windows.usn".to_string(),
            status: CollectorStatus::Ok,
            duration_ms: t.elapsed().as_millis() as u64,
            detail: Some(format!("woluminy: {}", win.usn_journals.len())),
        });

        let t = Instant::now();
        let (usn_events, usn_status, usn_err) =
            windows::usn_recent::collect_recent_usn_events(game_dirs);
        let usn_count = usn_events.len();
        win.usn_recent_events = usn_events;
        diagnostics.push(CollectorDiagnostic {
            module: "windows.usn_recent".to_string(),
            status: usn_status,
            duration_ms: t.elapsed().as_millis() as u64,
            detail: usn_err.or_else(|| Some(format!("zdarzenia: {usn_count}"))),
        });

        let (events, mut evt_diags) = windows::tampering::query_tampering_events();
        win.event_log_entries = events;
        diagnostics.append(&mut evt_diags);

        let (usb_events, mut usb_diags) = windows::tampering::query_usb_events();
        win.usb_events = usb_events;
        diagnostics.append(&mut usb_diags);

        let t = Instant::now();
        match windows::tampering::query_watched_services() {
            Ok(svcs) => {
                win.services = svcs;
                diagnostics.push(CollectorDiagnostic {
                    module: "windows.services".to_string(),
                    status: CollectorStatus::Ok,
                    duration_ms: t.elapsed().as_millis() as u64,
                    detail: None,
                });
            }
            Err(err) => diagnostics.push(CollectorDiagnostic {
                module: "windows.services".to_string(),
                status: CollectorStatus::Error,
                duration_ms: t.elapsed().as_millis() as u64,
                detail: Some(err),
            }),
        }

        win.enable_prefetcher = windows::tampering::read_enable_prefetcher();

        let boot_time = windows::boot_time_utc();

        let t = Instant::now();
        match windows::artifacts::collect_bam_entries(boot_time) {
            Ok(entries) => {
                win.bam_entries = entries;
                diagnostics.push(CollectorDiagnostic {
                    module: "windows.bam".to_string(),
                    status: CollectorStatus::Ok,
                    duration_ms: t.elapsed().as_millis() as u64,
                    detail: None,
                });
            }
            Err((status, detail)) => diagnostics.push(CollectorDiagnostic {
                module: "windows.bam".to_string(),
                status,
                duration_ms: t.elapsed().as_millis() as u64,
                detail: Some(detail),
            }),
        }

        let t = Instant::now();
        match windows::artifacts::collect_prefetch_entries(&win.bam_entries, boot_time) {
            Ok((entries, files)) => {
                let pf_count = entries.len();
                let probed_count = files.len();
                win.prefetch_entries = entries;
                win.prefetch_files = files;
                diagnostics.push(CollectorDiagnostic {
                    module: "windows.prefetch".to_string(),
                    status: CollectorStatus::Ok,
                    duration_ms: t.elapsed().as_millis() as u64,
                    detail: Some(format!("pf: {pf_count}, pliki: {probed_count}")),
                });
            }
            Err((status, detail)) => diagnostics.push(CollectorDiagnostic {
                module: "windows.prefetch".to_string(),
                status,
                duration_ms: t.elapsed().as_millis() as u64,
                detail: Some(detail),
            }),
        }

        let t = Instant::now();
        let dns_snap = windows::dns::read_dns_cache();
        win.dns_cache = dns_snap.domains;
        diagnostics.push(CollectorDiagnostic {
            module: "windows.dns_cache".to_string(),
            status: dns_snap.status,
            duration_ms: t.elapsed().as_millis() as u64,
            detail: Some(dns_snap.detail),
        });

        let t = Instant::now();
        let java_env = windows::java_env::collect_java_env_injection(java_pids);
        let proc_hits = java_env.process_envs.len();
        let hkcu_hit = usize::from(!java_env.hkcu_environment.is_empty());
        let hklm_hit = usize::from(!java_env.hklm_environment.is_empty());
        win.java_env_injection = Some(java_env);
        diagnostics.push(CollectorDiagnostic {
            module: "windows.java_env_injection".to_string(),
            status: CollectorStatus::Ok,
            duration_ms: t.elapsed().as_millis() as u64,
            detail: Some(format!(
                "procesy: {proc_hits}, hkcu: {hkcu_hit}, hklm: {hklm_hit}"
            )),
        });

        let t = Instant::now();
        let jre_usage = windows::extra::collect_jre_usage();
        let jre_files = jre_usage.files.len();
        win.jre_usage = Some(jre_usage);
        diagnostics.push(CollectorDiagnostic {
            module: "windows.jre_usage".to_string(),
            status: CollectorStatus::Ok,
            duration_ms: t.elapsed().as_millis() as u64,
            detail: Some(format!("pliki: {jre_files}")),
        });

        let t = Instant::now();
        let shell_history = windows::extra::collect_shell_history();
        let hist_lines = shell_history.lines.len();
        win.shell_history = Some(shell_history);
        diagnostics.push(CollectorDiagnostic {
            module: "windows.shell_history".to_string(),
            status: CollectorStatus::Ok,
            duration_ms: t.elapsed().as_millis() as u64,
            detail: Some(format!("linie: {hist_lines}")),
        });

        let t = Instant::now();
        let svc_strings = windows::extra::collect_service_strings(&win.services);
        let dps_n = svc_strings.dps_entries.len();
        let pca_n = svc_strings.pcasvc_paths.len();
        win.service_strings = Some(svc_strings);
        diagnostics.push(CollectorDiagnostic {
            module: "windows.service_strings".to_string(),
            status: CollectorStatus::Ok,
            duration_ms: t.elapsed().as_millis() as u64,
            detail: Some(format!("dps: {dps_n}, pcasvc: {pca_n}")),
        });

        let t = Instant::now();
        win.removable_drives = windows::artifacts::collect_drives();
        win.recycle_bin_entries =
            windows::artifacts::collect_recycle_bin_entries(&win.removable_drives);
        diagnostics.push(CollectorDiagnostic {
            module: "windows.drives_recycle".to_string(),
            status: CollectorStatus::Ok,
            duration_ms: t.elapsed().as_millis() as u64,
            detail: None,
        });

        (OsArtifacts::Windows(Box::new(win)), dns_snap.ip_map)
    }

    #[cfg(target_os = "linux")]
    {
        let _ = (game_dirs, pre_jcmd);
        (
            OsArtifacts::Linux(Box::new(linux::collect_linux_artifacts(
                java_pids,
                java_meta,
                diagnostics,
            ))),
            HashMap::new(),
        )
    }

    #[cfg(not(any(windows, target_os = "linux")))]
    {
        let _ = (java_pids, java_meta, game_dirs, pre_jcmd, diagnostics);
        (OsArtifacts::Unsupported, HashMap::new())
    }
}

#[cfg(test)]
mod identity_tests {
    use super::same_process_identity;

    #[test]
    fn matches_only_verified_creation_identity() {
        assert!(same_process_identity(Some(10), Some(10)));
        assert!(!same_process_identity(Some(10), Some(11)));
        assert!(!same_process_identity(Some(10), None));
        assert!(!same_process_identity(None, Some(10)));
        assert!(!same_process_identity(None, None));
    }
}
