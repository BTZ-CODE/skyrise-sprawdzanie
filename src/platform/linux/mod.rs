pub mod proc_mem;
pub mod process;
pub mod tcp;

use std::collections::{HashMap, HashSet};
use std::fs;
use std::io;
use std::path::Path;
use std::time::Instant;

use chrono::{DateTime, Duration, Utc};

use crate::schema::{
    CollectorDiagnostic, CollectorStatus, LinuxArtifacts, LinuxProcessArtifact, PrivilegeLevel,
};

pub fn current_euid() -> u32 {
    #[cfg(target_os = "linux")]
    {
        unsafe { libc::geteuid() }
    }
    #[cfg(not(target_os = "linux"))]
    {
        u32::MAX
    }
}

pub fn privilege_level() -> PrivilegeLevel {
    if current_euid() == 0 {
        PrivilegeLevel::Elevated
    } else {
        PrivilegeLevel::Standard
    }
}

pub fn boot_time_utc() -> Option<DateTime<Utc>> {
    let raw = fs::read_to_string("/proc/uptime").ok()?;
    let secs = parse_uptime_seconds(&raw)?;
    let ms = (secs * 1000.0) as i64;
    Some(Utc::now() - Duration::milliseconds(ms))
}

pub fn parse_uptime_seconds(content: &str) -> Option<f64> {
    content.split_whitespace().next()?.parse::<f64>().ok()
}

pub fn os_version() -> String {
    if let Ok(content) = fs::read_to_string("/etc/os-release")
        && let Some(name) = parse_os_release(&content)
    {
        return name;
    }
    format!("linux-{}", std::env::consts::ARCH)
}

pub fn parse_os_release(content: &str) -> Option<String> {
    let mut pretty = None;
    let mut name = None;
    let mut version_id = None;

    for line in content.lines() {
        let line = line.trim();
        if line.is_empty() || line.starts_with('#') {
            continue;
        }
        let Some((k, v)) = line.split_once('=') else {
            continue;
        };
        let clean = v.trim().trim_matches('"').trim_matches('\'').to_string();
        match k.trim() {
            "PRETTY_NAME" => pretty = Some(clean),
            "NAME" => name = Some(clean),
            "VERSION_ID" => version_id = Some(clean),
            _ => {}
        }
    }

    pretty.or_else(|| match (name, version_id) {
        (Some(n), Some(v)) => Some(format!("{n} {v}")),
        (Some(n), None) => Some(n),
        _ => None,
    })
}

pub fn read_yama_ptrace_scope() -> Option<u8> {
    fs::read_to_string("/proc/sys/kernel/yama/ptrace_scope")
        .ok()?
        .trim()
        .parse::<u8>()
        .ok()
}

pub fn read_etc_ld_so_preload() -> Option<String> {
    let content = fs::read_to_string("/etc/ld.so.preload").ok()?;
    let trimmed = content.trim();
    (!trimmed.is_empty()).then(|| trimmed.to_string())
}

fn io_status(error: &io::Error) -> CollectorStatus {
    match error.kind() {
        io::ErrorKind::PermissionDenied => CollectorStatus::PermissionDenied,
        io::ErrorKind::NotFound => CollectorStatus::Unavailable,
        _ => CollectorStatus::Error,
    }
}

fn record_io<T>(
    result: io::Result<T>,
    module: String,
    started: Instant,
    diagnostics: &mut Vec<CollectorDiagnostic>,
) -> Option<T> {
    let (status, detail) = match &result {
        Ok(_) => (CollectorStatus::Ok, None),
        Err(error) => (io_status(error), Some(error.to_string())),
    };
    diagnostics.push(CollectorDiagnostic {
        module,
        status,
        duration_ms: started.elapsed().as_millis() as u64,
        detail,
    });
    result.ok()
}

fn record_enumeration<T>(
    result: io::Result<(T, usize)>,
    module: String,
    started: Instant,
    diagnostics: &mut Vec<CollectorDiagnostic>,
) -> Option<T> {
    match result {
        Ok((value, skipped)) => {
            diagnostics.push(CollectorDiagnostic {
                module,
                status: if skipped == 0 {
                    CollectorStatus::Ok
                } else {
                    CollectorStatus::Unavailable
                },
                duration_ms: started.elapsed().as_millis() as u64,
                detail: (skipped > 0)
                    .then(|| format!("Niepełny odczyt: pominięto {skipped} wpisów")),
            });
            Some(value)
        }
        Err(error) => record_io(Err(error), module, started, diagnostics),
    }
}

pub fn collect_linux_artifacts(
    java_pids: &HashSet<u32>,
    java_meta: &HashMap<u32, (Option<String>, Option<DateTime<Utc>>)>,
    diagnostics: &mut Vec<CollectorDiagnostic>,
) -> LinuxArtifacts {
    let t_mem = Instant::now();
    let mut mem_openers_by_target = record_enumeration(
        proc_mem::find_foreign_mem_openers(java_pids),
        "linux.proc_mem_openers".to_string(),
        t_mem,
        diagnostics,
    )
    .unwrap_or_default();

    let mut process_artifacts = Vec::with_capacity(java_pids.len());
    let mut sorted_pids: Vec<u32> = java_pids.iter().copied().collect();
    sorted_pids.sort();

    for pid in sorted_pids {
        let t_pid = Instant::now();
        let t_status = Instant::now();
        let tracer = record_io(
            process::read_tracer_pid(pid),
            format!("linux.proc.{pid}.status"),
            t_status,
            diagnostics,
        );
        // Schema 1.0 uses a mandatory numeric tracer_pid. The status diagnostic
        // is authoritative when this compatibility placeholder is zero.
        let tracer_pid = tracer.unwrap_or(0);
        let t_env = Instant::now();
        let env = record_io(
            process::read_process_environment(pid),
            format!("linux.proc.{pid}.environment"),
            t_env,
            diagnostics,
        );
        let env_known = env.is_some();
        let (ld_preload_env, ld_library_path_env, java_env_vars) = env
            .map(|e| (e.ld_preload, e.ld_library_path, e.java_vars))
            .unwrap_or_default();

        let (exe_opt, start_opt) = java_meta.get(&pid).cloned().unwrap_or((None, None));
        let jre_root = exe_opt
            .as_deref()
            .and_then(|p| Path::new(p).parent())
            .and_then(|bin| bin.parent())
            .map(|root| root.to_string_lossy().into_owned());

        let t_maps = Instant::now();
        let maps_content = record_io(
            proc_mem::read_process_maps(pid),
            format!("linux.proc.{pid}.maps"),
            t_maps,
            diagnostics,
        );
        let t_fds = Instant::now();
        let fds = record_enumeration(
            proc_mem::inspect_process_fds(pid, start_opt, maps_content.as_deref()),
            format!("linux.proc.{pid}.fds"),
            t_fds,
            diagnostics,
        );
        let fds_complete = diagnostics
            .last()
            .is_some_and(|d| d.status == CollectorStatus::Ok);
        let flagged_fds = fds.unwrap_or_default();
        let unusual_maps = maps_content
            .as_deref()
            .map(|c| proc_mem::parse_unusual_maps(c, jre_root.as_deref()))
            .unwrap_or_default();
        let jdwp_maps = maps_content
            .as_deref()
            .map(proc_mem::parse_jdwp_maps)
            .unwrap_or_default();
        let foreign_mem_openers = mem_openers_by_target.remove(&pid).unwrap_or_default();

        process_artifacts.push(LinuxProcessArtifact {
            pid,
            tracer_pid,
            ld_preload_env,
            ld_library_path_env,
            java_env_vars,
            jdwp_maps,
            flagged_fds,
            unusual_maps,
            foreign_mem_openers,
        });

        let complete = tracer.is_some() && env_known && maps_content.is_some() && fds_complete;
        diagnostics.push(CollectorDiagnostic {
            module: format!("linux.proc.{pid}"),
            status: if complete {
                CollectorStatus::Ok
            } else {
                CollectorStatus::Unavailable
            },
            duration_ms: t_pid.elapsed().as_millis() as u64,
            detail: (!complete).then(|| {
                "Niepełny odczyt procesu; puste pola nie oznaczają braku artefaktów".to_string()
            }),
        });
    }

    LinuxArtifacts {
        euid: current_euid(),
        yama_ptrace_scope: read_yama_ptrace_scope(),
        ld_so_preload: read_etc_ld_so_preload(),
        process_artifacts,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn distinguishes_successful_empty_read_from_denied_and_missing() {
        let mut diagnostics = Vec::new();
        let ok = record_io(
            Ok(0u32),
            "status.ok".into(),
            Instant::now(),
            &mut diagnostics,
        );
        let denied = record_io::<u32>(
            Err(io::Error::from(io::ErrorKind::PermissionDenied)),
            "status.denied".into(),
            Instant::now(),
            &mut diagnostics,
        );
        let missing = record_io::<String>(
            Err(io::Error::from(io::ErrorKind::NotFound)),
            "maps.missing".into(),
            Instant::now(),
            &mut diagnostics,
        );
        assert_eq!(ok, Some(0));
        assert_eq!(denied, None);
        assert_eq!(missing, None);
        assert_eq!(diagnostics[0].status, CollectorStatus::Ok);
        assert_eq!(diagnostics[1].status, CollectorStatus::PermissionDenied);
        assert_eq!(diagnostics[2].status, CollectorStatus::Unavailable);
    }

    #[test]
    fn retains_partial_results_without_marking_them_successful() {
        let mut diagnostics = Vec::new();
        let output = record_enumeration(
            Ok((vec![1u32], 2)),
            "fds".into(),
            Instant::now(),
            &mut diagnostics,
        );
        assert_eq!(output, Some(vec![1]));
        assert_eq!(diagnostics[0].status, CollectorStatus::Unavailable);
    }

    #[test]
    fn parses_uptime_and_os_release() {
        assert_eq!(parse_uptime_seconds("12345.67 89012.34\n"), Some(12345.67));

        let os_rel = r#"
            NAME="Arch Linux"
            PRETTY_NAME="Arch Linux"
            ID=arch
        "#;
        assert_eq!(parse_os_release(os_rel).as_deref(), Some("Arch Linux"));

        let fallback = "NAME=\"Ubuntu\"\nVERSION_ID=\"24.04\"\n";
        assert_eq!(parse_os_release(fallback).as_deref(), Some("Ubuntu 24.04"));
    }
}
