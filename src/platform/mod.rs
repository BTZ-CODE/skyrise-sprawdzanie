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
    diagnostics: &mut Vec<CollectorDiagnostic>,
) -> OsArtifacts {
    #[cfg(windows)]
    {
        let _ = java_meta;
        use std::time::Instant;

        use crate::schema::{CollectorStatus, WindowsArtifacts};

        let mut win = WindowsArtifacts::default();

        let t = Instant::now();
        win.usn_journals = windows::tampering::query_usn_journals(game_dirs);
        diagnostics.push(CollectorDiagnostic {
            module: "windows.usn".to_string(),
            status: CollectorStatus::Ok,
            duration_ms: t.elapsed().as_millis() as u64,
            detail: Some(format!("woluminy: {}", win.usn_journals.len())),
        });

        let (events, mut evt_diags) = windows::tampering::query_tampering_events();
        win.event_log_entries = events;
        diagnostics.append(&mut evt_diags);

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

        let t = Instant::now();
        match windows::handles::find_foreign_vm_handles(java_pids) {
            Ok(handles) => {
                let count = handles.len();
                win.foreign_vm_handles = handles;
                diagnostics.push(CollectorDiagnostic {
                    module: "windows.handles".to_string(),
                    status: CollectorStatus::Ok,
                    duration_ms: t.elapsed().as_millis() as u64,
                    detail: Some(format!("uchwyty: {count}")),
                });
            }
            Err(err) => diagnostics.push(CollectorDiagnostic {
                module: "windows.handles".to_string(),
                status: CollectorStatus::Error,
                duration_ms: t.elapsed().as_millis() as u64,
                detail: Some(err),
            }),
        }

        let t = Instant::now();
        match windows::modules::collect_loaded_dlls(java_pids) {
            Ok(dlls) => {
                let count = dlls.len();
                win.loaded_dlls = dlls;
                diagnostics.push(CollectorDiagnostic {
                    module: "windows.modules".to_string(),
                    status: CollectorStatus::Ok,
                    duration_ms: t.elapsed().as_millis() as u64,
                    detail: Some(format!("moduły: {count}")),
                });
            }
            Err(err) => diagnostics.push(CollectorDiagnostic {
                module: "windows.modules".to_string(),
                status: CollectorStatus::Error,
                duration_ms: t.elapsed().as_millis() as u64,
                detail: Some(err),
            }),
        }

        let t = Instant::now();
        match windows::memory::inspect_java_memory(java_pids) {
            Ok(mem) => {
                let threads = mem.unbacked_threads.len();
                let allocs = mem.unbacked_exec_allocations.len();
                win.unbacked_threads = mem.unbacked_threads;
                win.unbacked_exec_allocations = mem.unbacked_exec_allocations;
                win.private_exec_region_count = mem.private_exec_region_count;
                win.private_rwx_total_bytes = mem.private_rwx_total_bytes;
                diagnostics.push(CollectorDiagnostic {
                    module: "windows.memory".to_string(),
                    status: CollectorStatus::Ok,
                    duration_ms: t.elapsed().as_millis() as u64,
                    detail: Some(format!("wątki: {threads}, alokacje: {allocs}")),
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
            Ok(entries) => {
                win.prefetch_entries = entries;
                diagnostics.push(CollectorDiagnostic {
                    module: "windows.prefetch".to_string(),
                    status: CollectorStatus::Ok,
                    duration_ms: t.elapsed().as_millis() as u64,
                    detail: None,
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
        win.removable_drives = windows::artifacts::collect_drives();
        win.recycle_bin_entries =
            windows::artifacts::collect_recycle_bin_entries(&win.removable_drives);
        diagnostics.push(CollectorDiagnostic {
            module: "windows.drives_recycle".to_string(),
            status: CollectorStatus::Ok,
            duration_ms: t.elapsed().as_millis() as u64,
            detail: None,
        });

        OsArtifacts::Windows(Box::new(win))
    }

    #[cfg(target_os = "linux")]
    {
        let _ = game_dirs;
        OsArtifacts::Linux(Box::new(linux::collect_linux_artifacts(
            java_pids,
            java_meta,
            diagnostics,
        )))
    }

    #[cfg(not(any(windows, target_os = "linux")))]
    {
        let _ = (java_pids, java_meta, game_dirs, diagnostics);
        OsArtifacts::Unsupported
    }
}
