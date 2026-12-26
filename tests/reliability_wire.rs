use chrono::Utc;
use skyrise_sprawdzanie::schema::{
    CLIENT_VERSION, ClientMeta, CollectorDiagnostic, CollectorStatus, LinuxArtifacts,
    LinuxProcessArtifact, NetworkSection, OsArtifacts, PrivilegeLevel, SCHEMA_VERSION,
    SessionHistorySection, TriageReport,
};

fn report(artifacts: OsArtifacts, diagnostics: Vec<CollectorDiagnostic>) -> TriageReport {
    let now = Utc::now();
    TriageReport {
        schema_version: SCHEMA_VERSION.to_string(),
        session_id: Some("synthetic-session".into()),
        challenge_nonce: Some("synthetic-nonce".into()),
        dry_run: false,
        client_meta: ClientMeta {
            client_version: CLIENT_VERSION.to_string(),
            client_self_sha256: None,
            os: "synthetic".into(),
            os_version: "test".into(),
            arch: "x86_64".into(),
            privilege_level: PrivilegeLevel::Standard,
            boot_time_utc: None,
            scan_started_utc: now,
            scan_finished_utc: now,
        },
        network: NetworkSection::default(),
        jvm_instances: Vec::new(),
        session_history: SessionHistorySection::default(),
        os_artifacts: artifacts,
        collector_diagnostics: diagnostics,
    }
}

fn partial(module: &str, status: CollectorStatus) -> CollectorDiagnostic {
    CollectorDiagnostic {
        module: module.into(),
        status,
        duration_ms: 0,
        detail: Some("fixture: incomplete observation".into()),
    }
}

#[test]
fn partial_linux_report_keeps_legacy_numeric_tracer_and_diagnostic_status() {
    let r = report(
        OsArtifacts::Linux(Box::new(LinuxArtifacts {
            process_artifacts: vec![LinuxProcessArtifact {
                pid: 123,
                tracer_pid: 0,
                ld_preload_env: None,
                ld_library_path_env: None,
                java_env_vars: None,
                jdwp_maps: vec![],
                flagged_fds: vec![],
                unusual_maps: vec![],
                foreign_mem_openers: vec![],
            }],
            ..Default::default()
        })),
        vec![partial(
            "linux.proc.123.status",
            CollectorStatus::PermissionDenied,
        )],
    );
    let wire = serde_json::to_value(&r).unwrap();
    assert_eq!(wire["schema_version"], "1.0");
    assert_eq!(
        wire["os_artifacts"]["process_artifacts"][0]["tracer_pid"],
        0
    );
    assert_eq!(
        wire["collector_diagnostics"][0]["status"],
        "permission_denied"
    );
}

#[test]
fn partial_windows_report_keeps_original_memory_fields_and_reports_unavailable() {
    let r = report(
        OsArtifacts::Windows(Box::default()),
        vec![partial("windows.memory", CollectorStatus::Unavailable)],
    );
    let wire = serde_json::to_value(&r).unwrap();
    assert_eq!(wire["schema_version"], "1.0");
    assert_eq!(wire["os_artifacts"]["private_exec_region_count"], 0);
    assert_eq!(wire["collector_diagnostics"][0]["status"], "unavailable");
}
