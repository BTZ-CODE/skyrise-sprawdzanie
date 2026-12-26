use std::collections::{BTreeSet, HashMap, HashSet};
use std::fs;
use std::io;
use std::path::{Path, PathBuf};

use chrono::Duration;

use crate::collector::jvm::RawJavaProcess;
use crate::platform::linux::boot_time_utc;
use crate::privacy;
use crate::schema::JavaEnvVars;

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ProcStatInfo {
    pub ppid: u32,
    pub start_time_ticks: u64,
}

fn clock_ticks_per_sec() -> u64 {
    #[cfg(target_os = "linux")]
    {
        let v = unsafe { libc::sysconf(libc::_SC_CLK_TCK) };
        if v > 0 { v as u64 } else { 100 }
    }
    #[cfg(not(target_os = "linux"))]
    {
        100
    }
}

pub fn enumerate_java_processes() -> Result<Vec<RawJavaProcess>, String> {
    let entries = fs::read_dir("/proc").map_err(|e| format!("Brak dostępu do /proc: {e}"))?;
    let boot = boot_time_utc();
    let clk_tck = clock_ticks_per_sec();
    let mut out = Vec::new();

    for entry in entries.flatten() {
        let name = entry.file_name();
        let Some(pid_str) = name.to_str() else {
            continue;
        };
        let Ok(pid) = pid_str.parse::<u32>() else {
            continue;
        };

        let proc_dir = entry.path();
        let comm = fs::read_to_string(proc_dir.join("comm"))
            .ok()
            .map(|s| s.trim().to_string());
        let exe_path = fs::read_link(proc_dir.join("exe")).ok();

        let is_java = comm.as_deref().is_some_and(|c| c == "java" || c == "javaw")
            || exe_path
                .as_deref()
                .and_then(|p| p.file_name())
                .and_then(|s| s.to_str())
                .is_some_and(|n| n == "java" || n == "javaw");

        if !is_java {
            continue;
        }

        let stat_info = fs::read_to_string(proc_dir.join("stat"))
            .ok()
            .and_then(|s| parse_proc_stat(&s));

        let parent_pid = stat_info
            .as_ref()
            .and_then(|s| (s.ppid != 0).then_some(s.ppid));
        let parent_exe_path = parent_pid.and_then(exe_path_for_pid);
        let start_time_utc = match (boot, stat_info.as_ref()) {
            (Some(b), Some(st)) if clk_tck > 0 => {
                let ms = (st.start_time_ticks.saturating_mul(1000)) / clk_tck;
                Some(b + Duration::milliseconds(ms as i64))
            }
            _ => None,
        };

        let raw_cmdline = fs::read(proc_dir.join("cmdline"))
            .ok()
            .and_then(|bytes| parse_cmdline_bytes(&bytes));

        let process_name = comm.unwrap_or_else(|| {
            exe_path
                .as_deref()
                .and_then(|p| p.file_name())
                .and_then(|s| s.to_str())
                .unwrap_or("java")
                .to_string()
        });

        out.push(RawJavaProcess {
            pid,
            parent_pid,
            parent_exe_path,
            process_name,
            exe_path,
            start_time_utc,
            start_identity: stat_info.as_ref().map(|st| st.start_time_ticks),
            raw_cmdline,
        });
    }

    Ok(out)
}

pub fn read_cmdline_redacted(pid: u32) -> Option<String> {
    let bytes = fs::read(Path::new("/proc").join(pid.to_string()).join("cmdline")).ok()?;
    parse_cmdline_bytes(&bytes)
}

pub fn process_start_identity(pid: u32) -> Option<u64> {
    let content = fs::read_to_string(Path::new("/proc").join(pid.to_string()).join("stat")).ok()?;
    parse_proc_stat(&content).map(|stat| stat.start_time_ticks)
}

pub fn read_tracer_pid(pid: u32) -> io::Result<u32> {
    let content = fs::read_to_string(Path::new("/proc").join(pid.to_string()).join("status"))?;
    parse_status_tracer_pid(&content)
        .ok_or_else(|| io::Error::new(io::ErrorKind::InvalidData, "Brak poprawnego TracerPid"))
}

pub struct ProcessEnvironment {
    pub ld_preload: Option<String>,
    pub ld_library_path: Option<String>,
    pub java_vars: Option<JavaEnvVars>,
}

pub fn read_process_environment(pid: u32) -> io::Result<ProcessEnvironment> {
    let bytes = fs::read(Path::new("/proc").join(pid.to_string()).join("environ"))?;
    let (ld_preload, ld_library_path) = parse_environ_ld_vars(&bytes);
    let java_vars = parse_environ_java_vars(&bytes);
    Ok(ProcessEnvironment {
        ld_preload,
        ld_library_path,
        java_vars: (!java_vars.is_empty()).then_some(java_vars),
    })
}

pub fn parse_cmdline_bytes(raw: &[u8]) -> Option<String> {
    if raw.is_empty() {
        return None;
    }

    let mut parts = Vec::new();
    for chunk in raw.split(|&b| b == 0) {
        if chunk.is_empty() {
            continue;
        }
        let s = String::from_utf8_lossy(chunk);
        if s.chars().any(char::is_whitespace) {
            parts.push(format!("\"{s}\""));
        } else {
            parts.push(s.into_owned());
        }
    }

    if parts.is_empty() {
        return None;
    }

    Some(privacy::redact_command_line(&parts.join(" ")))
}

pub fn parse_proc_stat(content: &str) -> Option<ProcStatInfo> {
    let rparen = content.rfind(')')?;
    let rest = content.get(rparen + 1..)?.trim_start();
    let fields: Vec<&str> = rest.split_whitespace().collect();

    let ppid = fields.get(1)?.parse::<u32>().ok()?;
    let start_time_ticks = fields.get(19)?.parse::<u64>().ok()?;

    Some(ProcStatInfo {
        ppid,
        start_time_ticks,
    })
}

pub fn parse_status_tracer_pid(content: &str) -> Option<u32> {
    for line in content.lines() {
        if let Some(rest) = line.strip_prefix("TracerPid:") {
            return rest.trim().parse::<u32>().ok();
        }
    }
    None
}

pub fn parse_environ_ld_vars(raw: &[u8]) -> (Option<String>, Option<String>) {
    let mut ld_preload = None;
    let mut ld_library_path = None;

    for chunk in raw.split(|&b| b == 0) {
        if let Some(val) = chunk.strip_prefix(b"LD_PRELOAD=") {
            let s = String::from_utf8_lossy(val).into_owned();
            if !s.is_empty() {
                ld_preload = Some(s);
            }
        } else if let Some(val) = chunk.strip_prefix(b"LD_LIBRARY_PATH=") {
            let s = String::from_utf8_lossy(val).into_owned();
            if !s.is_empty() {
                ld_library_path = Some(s);
            }
        }
    }

    (ld_preload, ld_library_path)
}

pub fn parse_environ_java_vars(raw: &[u8]) -> JavaEnvVars {
    let mut vars = JavaEnvVars::default();

    for chunk in raw.split(|&b| b == 0) {
        if let Some(val) = chunk.strip_prefix(b"JAVA_TOOL_OPTIONS=") {
            let s = String::from_utf8_lossy(val);
            if !s.is_empty() {
                vars.java_tool_options = Some(privacy::redact_command_line(&s));
            }
        } else if let Some(val) = chunk.strip_prefix(b"_JAVA_OPTIONS=") {
            let s = String::from_utf8_lossy(val);
            if !s.is_empty() {
                vars.underscore_java_options = Some(privacy::redact_command_line(&s));
            }
        } else if let Some(val) = chunk.strip_prefix(b"JDK_JAVA_OPTIONS=") {
            let s = String::from_utf8_lossy(val);
            if !s.is_empty() {
                vars.jdk_java_options = Some(privacy::redact_command_line(&s));
            }
        }
    }

    vars
}

pub fn exe_path_for_pid(pid: u32) -> Option<PathBuf> {
    fs::read_link(Path::new("/proc").join(pid.to_string()).join("exe")).ok()
}

pub fn collect_open_jars_for_pids(java_pids: &HashSet<u32>) -> HashMap<u32, Vec<String>> {
    let mut out = HashMap::new();
    for &pid in java_pids {
        let fd_dir = Path::new("/proc").join(pid.to_string()).join("fd");
        let Ok(entries) = fs::read_dir(&fd_dir) else {
            continue;
        };
        let mut found = BTreeSet::new();
        for entry in entries.flatten() {
            let Ok(target) = fs::read_link(entry.path()) else {
                continue;
            };
            let s = target.to_string_lossy();
            let clean = s.trim_end_matches(" (deleted)");
            if privacy::is_forbidden_path(Path::new(clean)) {
                continue;
            }
            let lower = clean.to_ascii_lowercase();
            if lower.ends_with(".jar") || lower.ends_with(".zip") {
                found.insert(s.into_owned());
            }
        }
        out.insert(pid, found.into_iter().collect());
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parses_proc_stat_with_spaces_and_parens_in_comm() {
        let sample = "14820 (java (mc client)) S 4200 14820 4200 0 -1 4194304 100 0 0 0 50 10 0 0 20 0 32 0 987654 12345678 1000";
        let st = parse_proc_stat(sample).unwrap();
        assert_eq!(st.ppid, 4200);
        assert_eq!(st.start_time_ticks, 987654);
    }

    #[test]
    fn parses_cmdline_preserves_spaces_and_redacts_tokens() {
        let raw = b"/usr/bin/java\0--gameDir\0/home/user/My Games/.minecraft\0--accessToken\0secret_jwt_123\0--canaryToken\0canary_val\0";
        let parsed = parse_cmdline_bytes(raw).unwrap();
        assert!(parsed.contains("\"/home/user/My Games/.minecraft\""));
        assert!(!parsed.contains("secret_jwt_123"));
        assert!(!parsed.contains("canary_val"));
        assert!(parsed.contains("--accessToken [REDACTED]"));
        assert!(parsed.contains("--canaryToken [REDACTED]"));
    }

    #[test]
    fn parses_status_tracer_pid_and_only_ld_env_vars() {
        let status =
            "Name:\tjava\nState:\tS (sleeping)\nPid:\t1234\nTracerPid:\t9999\nUid:\t1000\n";
        assert_eq!(parse_status_tracer_pid(status), Some(9999));

        let env = b"HOME=/home/user\0AWS_SECRET_ACCESS_KEY=supersecret\0LD_PRELOAD=/tmp/hook.so\0DISCORD_TOKEN=abc\0LD_LIBRARY_PATH=/opt/natives\0";
        let (preload, lib_path) = parse_environ_ld_vars(env);
        assert_eq!(preload.as_deref(), Some("/tmp/hook.so"));
        assert_eq!(lib_path.as_deref(), Some("/opt/natives"));
    }

    #[test]
    fn parses_only_java_injection_env_vars_from_linux_environ() {
        let env = b"HOME=/home/user\0AWS_SECRET_ACCESS_KEY=supersecret\0JAVA_TOOL_OPTIONS=-agentlib:jdwp=transport=dt_socket,server=y,suspend=n,address=5005\0_JAVA_OPTIONS=-javaagent:/tmp/agent.jar -Dhttps.proxyPassword=secretpass\0JDK_JAVA_OPTIONS=-XX:+EnableDynamicAgentLoading\0DISCORD_TOKEN=abc\0";
        let vars = parse_environ_java_vars(env);
        assert_eq!(
            vars.java_tool_options.as_deref(),
            Some("-agentlib:jdwp=transport=dt_socket,server=y,suspend=n,address=5005")
        );
        assert_eq!(
            vars.underscore_java_options.as_deref(),
            Some("-javaagent:/tmp/agent.jar -Dhttps.proxyPassword=[REDACTED]")
        );
        assert_eq!(
            vars.jdk_java_options.as_deref(),
            Some("-XX:+EnableDynamicAgentLoading")
        );
        assert!(!vars.is_empty());

        let clean_env = b"HOME=/home/user\0PATH=/usr/bin\0";
        assert!(parse_environ_java_vars(clean_env).is_empty());
    }
}
