pub mod proc_mem;
pub mod process;
pub mod tcp;

use std::collections::{HashMap, HashSet};
use std::fs;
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

pub fn collect_linux_artifacts(
    java_pids: &HashSet<u32>,
    java_meta: &HashMap<u32, (Option<String>, Option<DateTime<Utc>>)>,
    diagnostics: &mut Vec<CollectorDiagnostic>,
) -> LinuxArtifacts {
    let t_mem = Instant::now();
    let mut mem_openers_by_target = proc_mem::find_foreign_mem_openers(java_pids);
    diagnostics.push(CollectorDiagnostic {
        module: "linux.proc_mem_openers".to_string(),
        status: CollectorStatus::Ok,
        duration_ms: t_mem.elapsed().as_millis() as u64,
        detail: None,
    });

    let mut process_artifacts = Vec::with_capacity(java_pids.len());
    let mut sorted_pids: Vec<u32> = java_pids.iter().copied().collect();
    sorted_pids.sort();

    for pid in sorted_pids {
        let t_pid = Instant::now();
        let tracer_pid = process::read_tracer_pid(pid).unwrap_or(0);
        let (ld_preload_env, ld_library_path_env) = process::read_ld_env_vars(pid);
        let java_env_vars = process::read_java_env_vars(pid);

        let (exe_opt, start_opt) = java_meta.get(&pid).cloned().unwrap_or((None, None));
        let jre_root = exe_opt
            .as_deref()
            .and_then(|p| Path::new(p).parent())
            .and_then(|bin| bin.parent())
            .map(|root| root.to_string_lossy().into_owned());

        let maps_content = proc_mem::read_process_maps(pid);
        let flagged_fds = proc_mem::inspect_process_fds(pid, start_opt, maps_content.as_deref());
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

        diagnostics.push(CollectorDiagnostic {
            module: format!("linux.proc.{pid}"),
            status: CollectorStatus::Ok,
            duration_ms: t_pid.elapsed().as_millis() as u64,
            detail: None,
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
