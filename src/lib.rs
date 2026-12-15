pub mod api;
pub mod cli;
pub mod collector;
pub mod gui;
pub mod platform;
pub mod privacy;
pub mod schema;

use std::collections::{HashMap, HashSet};
use std::fs;
use std::io::{self, Write};
use std::path::{Path, PathBuf};
use std::time::Instant;

use chrono::Utc;
use clap::Parser;
use thiserror::Error;

use crate::api::{ApiClient, ApiError};
use crate::cli::Cli;
use crate::collector::{dns, jvm, logs, network};
use crate::schema::{
    CLIENT_VERSION, ClientMeta, CollectorDiagnostic, CollectorStatus, NetworkSection,
    SCHEMA_VERSION, SessionInitRequest, TriageReport,
};

#[derive(Debug, Error)]
pub enum AppError {
    #[error("Błąd I/O: {0}")]
    Io(#[from] io::Error),
    #[error("Błąd JSON: {0}")]
    Json(#[from] serde_json::Error),
    #[error("{0}")]
    Api(#[from] ApiError),
    #[error("{0}")]
    Usage(String),
}

pub async fn run_cli() -> (Result<(), AppError>, bool) {
    let cli = Cli::parse();
    run_cli_with_args(cli).await
}

pub async fn run_cli_with_args(cli: Cli) -> (Result<(), AppError>, bool) {
    let interactive = cli.is_interactive();
    let res = run_with_cli(cli).await;
    (res, interactive)
}

async fn run_with_cli(cli: Cli) -> Result<(), AppError> {
    println!(
        "skyrise-sprawdzanie v{} ({}/{})",
        CLIENT_VERSION,
        std::env::consts::OS,
        std::env::consts::ARCH
    );

    if cli.dry_run {
        let report = collect_report(cli.target.clone(), true, true, None, None).await;
        write_report_to_disk(&cli.output, &report)?;
        println!("Dry-run gotowy, zapisano: {}", cli.output.display());
        return Ok(());
    }

    let api_url = cli.resolved_api_url().ok_or_else(|| {
        AppError::Usage(
            "Brak adresu API (podaj --api-url, ustaw MC_TRIAGE_API_URL albo użyj --dry-run)"
                .to_string(),
        )
    })?;

    let raw_pin = match cli.pin {
        Some(p) => p,
        None => prompt_for_pin()?,
    };
    let normalized_pin = Cli::normalize_pin(&raw_pin);
    if normalized_pin.len() < 6 {
        return Err(AppError::Usage(
            "Zły format PIN-u (np. XXXX-XXXX)".to_string(),
        ));
    }

    let client = ApiClient::new(&api_url)?;
    let self_sha256 = api::compute_self_sha256();

    println!("Łączenie z API i weryfikacja PIN-u...");
    let init = client
        .init_session(&SessionInitRequest {
            pin: normalized_pin,
            client_version: CLIENT_VERSION.to_string(),
            schema_version: SCHEMA_VERSION.to_string(),
            os: std::env::consts::OS.to_string(),
            arch: std::env::consts::ARCH.to_string(),
            client_self_sha256: self_sha256.clone(),
        })
        .await?;

    println!("Sesja aktywna (cel: {}).", init.config.target_domain);

    let mut report = collect_report(
        Some(init.config.target_domain.clone()),
        false,
        init.config.enable_jcmd,
        Some(init.session_id.clone()),
        Some(init.challenge_nonce.clone()),
    )
    .await;
    report.client_meta.client_self_sha256 = self_sha256;

    if cli.save_copy {
        write_report_to_disk(&cli.output, &report)?;
        println!("Zapisano lokalną kopię: {}", cli.output.display());
    }

    println!("Wysyłanie raportu...");
    let ack = client
        .submit_report(
            &init.upload_token,
            &report,
            init.config.max_uncompressed_bytes,
        )
        .await?;

    println!("Gotowe — raport wysłany (ID: {}).", ack.receipt_id);
    Ok(())
}

fn prompt_for_pin() -> Result<String, AppError> {
    print!("Wpisz PIN z Discorda: ");
    io::stdout().flush()?;
    let mut input = String::new();
    io::stdin().read_line(&mut input)?;
    Ok(input)
}

pub fn wait_for_enter() {
    print!("Naciśnij Enter, żeby zamknąć...");
    let _ = io::stdout().flush();
    let mut buf = String::new();
    let _ = io::stdin().read_line(&mut buf);
}

pub async fn collect_report(
    target_domain: Option<String>,
    dry_run: bool,
    enable_jcmd: bool,
    session_id: Option<String>,
    challenge_nonce: Option<String>,
) -> TriageReport {
    collect_report_with_progress(
        target_domain,
        dry_run,
        enable_jcmd,
        session_id,
        challenge_nonce,
        |step, total, stage| {
            println!("[{step}/{total}] {stage}");
        },
    )
    .await
}

pub async fn collect_report_with_progress<F>(
    target_domain: Option<String>,
    dry_run: bool,
    enable_jcmd: bool,
    session_id: Option<String>,
    challenge_nonce: Option<String>,
    mut on_progress: F,
) -> TriageReport
where
    F: FnMut(u8, u8, &str),
{
    const COLLECT_STEPS: u8 = 7;

    let started = Utc::now();
    let mut diagnostics = Vec::new();
    let mut net = NetworkSection {
        target_domain: target_domain.clone(),
        ..NetworkSection::default()
    };

    on_progress(
        1,
        COLLECT_STEPS,
        "Szukanie procesów Java, uchwytów, DLL i migawka TCP (t0)...",
    );
    let t_proc = Instant::now();
    let raw_java = match platform::enumerate_java_processes() {
        Ok(list) => {
            diagnostics.push(CollectorDiagnostic {
                module: "process.java".to_string(),
                status: CollectorStatus::Ok,
                duration_ms: t_proc.elapsed().as_millis() as u64,
                detail: Some(format!("znaleziono: {}", list.len())),
            });
            list
        }
        Err(err) => {
            diagnostics.push(CollectorDiagnostic {
                module: "process.java".to_string(),
                status: CollectorStatus::Error,
                duration_ms: t_proc.elapsed().as_millis() as u64,
                detail: Some(err),
            });
            Vec::new()
        }
    };

    let java_pids: HashSet<u32> = raw_java.iter().map(|p| p.pid).collect();

    let mut pre_jcmd = platform::collect_pre_jcmd_snapshot(&java_pids, &mut diagnostics);

    let t_tcp0 = Instant::now();
    match platform::snapshot_tcp_connections(Some(&java_pids)) {
        Ok(conns) => {
            net.snapshot_t0 = conns;
            diagnostics.push(CollectorDiagnostic {
                module: "network.tcp_t0".to_string(),
                status: CollectorStatus::Ok,
                duration_ms: t_tcp0.elapsed().as_millis() as u64,
                detail: None,
            });
        }
        Err(err) => {
            diagnostics.push(CollectorDiagnostic {
                module: "network.tcp_t0".to_string(),
                status: CollectorStatus::Error,
                duration_ms: t_tcp0.elapsed().as_millis() as u64,
                detail: Some(err),
            });
        }
    }

    on_progress(
        2,
        COLLECT_STEPS,
        "Sprawdzanie DNS, hosts i interfejsów sieciowych...",
    );
    let mut known_target_ips = HashSet::new();
    if let Some(ref domain) = target_domain {
        let t_dns = Instant::now();
        let (sys_dns, pub_dns) =
            tokio::join!(dns::resolve_system(domain), dns::resolve_public(domain));

        for ip in sys_dns
            .records
            .a
            .iter()
            .chain(sys_dns.records.aaaa.iter())
            .chain(pub_dns.records.a.iter())
            .chain(pub_dns.records.aaaa.iter())
        {
            known_target_ips.insert(ip.clone());
        }

        let mut srv_targets: Vec<String> = sys_dns
            .records
            .srv
            .iter()
            .chain(pub_dns.records.srv.iter())
            .map(|r| r.target.clone())
            .collect();
        srv_targets.sort();
        srv_targets.dedup();

        net.client_dns_system = sys_dns;
        net.client_dns_public = pub_dns;
        diagnostics.push(CollectorDiagnostic {
            module: "network.dns".to_string(),
            status: CollectorStatus::Ok,
            duration_ms: t_dns.elapsed().as_millis() as u64,
            detail: None,
        });

        let t_hosts = Instant::now();
        match dns::read_system_hosts(domain, &srv_targets) {
            Ok(entries) => {
                net.hosts_matching_entries = entries;
                diagnostics.push(CollectorDiagnostic {
                    module: "network.hosts".to_string(),
                    status: CollectorStatus::Ok,
                    duration_ms: t_hosts.elapsed().as_millis() as u64,
                    detail: None,
                });
            }
            Err(err) => {
                diagnostics.push(CollectorDiagnostic {
                    module: "network.hosts".to_string(),
                    status: CollectorStatus::Error,
                    duration_ms: t_hosts.elapsed().as_millis() as u64,
                    detail: Some(err),
                });
            }
        }
    }

    let t_if = Instant::now();
    match platform::list_network_interfaces() {
        Ok(ifaces) => {
            net.network_interfaces = ifaces;
            diagnostics.push(CollectorDiagnostic {
                module: "network.interfaces".to_string(),
                status: CollectorStatus::Ok,
                duration_ms: t_if.elapsed().as_millis() as u64,
                detail: None,
            });
        }
        Err(err) => {
            diagnostics.push(CollectorDiagnostic {
                module: "network.interfaces".to_string(),
                status: CollectorStatus::Error,
                duration_ms: t_if.elapsed().as_millis() as u64,
                detail: Some(err),
            });
        }
    }

    on_progress(
        3,
        COLLECT_STEPS,
        "Inspekcja instancji JVM, modów i paczek...",
    );
    let t_jvm = Instant::now();
    let mut jvm_instances = Vec::with_capacity(raw_java.len());
    for proc in raw_java {
        let pid = proc.pid;
        let open_jars = pre_jcmd.open_jars.remove(&pid).unwrap_or_default();
        let attach_dll_loaded = pre_jcmd
            .attach_dll_loaded
            .get(&pid)
            .copied()
            .unwrap_or(false);
        jvm_instances.push(jvm::inspect_jvm_instance_without_jcmd(
            proc,
            open_jars,
            attach_dll_loaded,
        ));
    }
    diagnostics.push(CollectorDiagnostic {
        module: "jvm.inspect".to_string(),
        status: CollectorStatus::Ok,
        duration_ms: t_jvm.elapsed().as_millis() as u64,
        detail: None,
    });

    on_progress(4, COLLECT_STEPS, "Zbieranie dzisiejszej historii logów...");
    let active_game_dirs: Vec<PathBuf> = jvm_instances
        .iter()
        .filter_map(|j| j.game_dir.as_deref().map(PathBuf::from))
        .collect();
    let t_logs = Instant::now();
    let session_history = logs::collect_session_history(&active_game_dirs);
    diagnostics.push(CollectorDiagnostic {
        module: "logs".to_string(),
        status: CollectorStatus::Ok,
        duration_ms: t_logs.elapsed().as_millis() as u64,
        detail: None,
    });

    on_progress(
        5,
        COLLECT_STEPS,
        "Sprawdzanie artefaktów systemowych i dziennika USN...",
    );
    let java_meta: HashMap<u32, (Option<String>, Option<chrono::DateTime<Utc>>)> = jvm_instances
        .iter()
        .map(|j| (j.pid, (j.exe_path.clone(), j.start_time_utc)))
        .collect();
    let (os_artifacts, dns_cache_ip_map) = platform::collect_os_artifacts(
        &java_pids,
        &java_meta,
        &active_game_dirs,
        pre_jcmd,
        &mut diagnostics,
    );

    on_progress(6, COLLECT_STEPS, "Inspekcja JVM przez jcmd...");
    let t_jcmd = Instant::now();
    for instance in &mut jvm_instances {
        jvm::run_jcmd_for_instance(instance, enable_jcmd).await;
    }
    diagnostics.push(CollectorDiagnostic {
        module: "jvm.jcmd".to_string(),
        status: CollectorStatus::Ok,
        duration_ms: t_jcmd.elapsed().as_millis() as u64,
        detail: None,
    });

    on_progress(
        7,
        COLLECT_STEPS,
        "Migawka TCP (t1) i weryfikacja ciągłości połączeń...",
    );
    let t_tcp1 = Instant::now();
    match platform::snapshot_tcp_connections(Some(&java_pids)) {
        Ok(conns) => {
            net.snapshot_t1 = conns;
            diagnostics.push(CollectorDiagnostic {
                module: "network.tcp_t1".to_string(),
                status: CollectorStatus::Ok,
                duration_ms: t_tcp1.elapsed().as_millis() as u64,
                detail: None,
            });
        }
        Err(err) => {
            diagnostics.push(CollectorDiagnostic {
                module: "network.tcp_t1".to_string(),
                status: CollectorStatus::Error,
                duration_ms: t_tcp1.elapsed().as_millis() as u64,
                detail: Some(err),
            });
        }
    }

    net.retained_connections =
        network::find_retained_connections(&net.snapshot_t0, &net.snapshot_t1);
    if !net.retained_connections.is_empty() {
        network::attach_resolved_domains(&mut net.retained_connections, &dns_cache_ip_map);
    }
    let primary_pid =
        network::pick_primary_candidate_pid(&net.retained_connections, &known_target_ips);
    net.other_java_non443_connections =
        network::find_non443_established(&net.snapshot_t0, &net.snapshot_t1, primary_pid);

    let finished = Utc::now();

    TriageReport {
        schema_version: SCHEMA_VERSION.to_string(),
        session_id,
        challenge_nonce,
        dry_run,
        client_meta: ClientMeta {
            client_version: CLIENT_VERSION.to_string(),
            client_self_sha256: api::compute_self_sha256(),
            os: std::env::consts::OS.to_string(),
            os_version: platform::os_version(),
            arch: std::env::consts::ARCH.to_string(),
            privilege_level: platform::privilege_level(),
            boot_time_utc: platform::boot_time_utc(),
            scan_started_utc: started,
            scan_finished_utc: finished,
        },
        network: net,
        jvm_instances,
        session_history,
        os_artifacts,
        collector_diagnostics: diagnostics,
    }
}

pub fn write_report_to_disk(path: &Path, report: &TriageReport) -> Result<(), AppError> {
    let serialized = serde_json::to_string_pretty(report)?;
    fs::write(path, serialized)?;
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[tokio::test]
    async fn dry_run_report_writes_valid_schema_v1_json() {
        let mut tmp_path = std::env::temp_dir();
        tmp_path.push(format!("mc_triage_c7_test_{}.json", std::process::id()));

        let report = collect_report(None, true, false, None, None).await;
        write_report_to_disk(&tmp_path, &report).unwrap();

        let raw = fs::read_to_string(&tmp_path).unwrap();
        let _ = fs::remove_file(&tmp_path);

        let parsed: TriageReport = serde_json::from_str(&raw).unwrap();
        assert_eq!(parsed.schema_version, "1.0");
        assert!(parsed.dry_run);
        assert!(parsed.client_meta.boot_time_utc.is_some());
        assert!(
            parsed
                .collector_diagnostics
                .iter()
                .any(|d| d.module == "network.tcp_t0" && d.status == CollectorStatus::Ok)
        );
        assert!(
            parsed
                .collector_diagnostics
                .iter()
                .any(|d| d.module == "network.tcp_t1" && d.status == CollectorStatus::Ok)
        );
    }
}
