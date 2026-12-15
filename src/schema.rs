use chrono::{DateTime, Utc};
use serde::{Deserialize, Serialize};

pub const SCHEMA_VERSION: &str = "1.0";
pub const CLIENT_VERSION: &str = env!("CARGO_PKG_VERSION");

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct SessionInitRequest {
    pub pin: String,
    pub client_version: String,
    pub schema_version: String,
    pub os: String,
    pub arch: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub client_self_sha256: Option<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct SessionInitResponse {
    pub session_id: String,
    pub upload_token: String,
    pub challenge_nonce: String,
    pub server_time_utc: DateTime<Utc>,
    pub config: SessionConfig,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct SessionConfig {
    pub target_domain: String,
    pub resolved_dns: DnsRecordSet,
    #[serde(default)]
    pub require_elevation: bool,
    #[serde(default = "default_true")]
    pub enable_jcmd: bool,
    #[serde(default = "default_max_uncompressed_bytes")]
    pub max_uncompressed_bytes: usize,
}

fn default_true() -> bool {
    true
}

fn default_max_uncompressed_bytes() -> usize {
    10 * 1024 * 1024
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ReportAckResponse {
    pub status: String,
    pub receipt_id: String,
    #[serde(default)]
    pub summary_notice: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct TriageReport {
    pub schema_version: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub session_id: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub challenge_nonce: Option<String>,
    pub dry_run: bool,
    pub client_meta: ClientMeta,
    pub network: NetworkSection,
    pub jvm_instances: Vec<JvmInstance>,
    pub session_history: SessionHistorySection,
    pub os_artifacts: OsArtifacts,
    pub collector_diagnostics: Vec<CollectorDiagnostic>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ClientMeta {
    pub client_version: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub client_self_sha256: Option<String>,
    pub os: String,
    pub os_version: String,
    pub arch: String,
    pub privilege_level: PrivilegeLevel,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub boot_time_utc: Option<DateTime<Utc>>,
    pub scan_started_utc: DateTime<Utc>,
    pub scan_finished_utc: DateTime<Utc>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum PrivilegeLevel {
    Elevated,
    Standard,
    Unknown,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct CollectorDiagnostic {
    pub module: String,
    pub status: CollectorStatus,
    pub duration_ms: u64,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub detail: Option<String>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum CollectorStatus {
    Ok,
    PermissionDenied,
    Unavailable,
    NotApplicable,
    Error,
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct NetworkSection {
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub target_domain: Option<String>,
    pub client_dns_system: DnsLookupResult,
    pub client_dns_public: DnsLookupResult,
    pub hosts_matching_entries: Vec<HostsEntry>,
    pub snapshot_t0: Vec<TcpConnectionEntry>,
    pub snapshot_t1: Vec<TcpConnectionEntry>,
    pub retained_connections: Vec<TcpConnectionEntry>,
    pub other_java_non443_connections: Vec<TcpConnectionEntry>,
    pub network_interfaces: Vec<NetworkInterfaceEntry>,
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct DnsLookupResult {
    pub status: DnsLookupStatus,
    pub records: DnsRecordSet,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub error: Option<String>,
}

#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum DnsLookupStatus {
    Ok,
    #[default]
    Unavailable,
    Error,
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct DnsRecordSet {
    pub srv: Vec<SrvRecord>,
    pub a: Vec<String>,
    pub aaaa: Vec<String>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SrvRecord {
    pub target: String,
    pub port: u16,
    pub priority: u16,
    pub weight: u16,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct HostsEntry {
    pub ip: String,
    pub hostnames: Vec<String>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct TcpConnectionEntry {
    pub pid: u32,
    pub local_addr: String,
    pub local_port: u16,
    pub remote_addr: String,
    pub remote_port: u16,
    pub state: String,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub resolved_domains: Vec<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct NetworkInterfaceEntry {
    pub name: String,
    #[serde(default)]
    pub description: String,
    pub interface_type: String,
    pub status: String,
    pub has_default_route: bool,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct JvmInstance {
    pub pid: u32,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub parent_pid: Option<u32>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub parent_exe_path: Option<String>,
    pub process_name: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub exe_path: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub start_time_utc: Option<DateTime<Utc>>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub cmdline_redacted: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub game_dir: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub username_arg: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub fabric_mods_folder: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub ichor_local_mod_path: Option<String>,
    pub fabric_add_mods: Vec<String>,
    pub agent_flags: Vec<String>,
    pub bootclasspath_flags: Vec<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub disable_attach_flag: Option<bool>,
    #[serde(default)]
    pub attach_dll_loaded: bool,
    #[serde(default)]
    pub open_jars: Vec<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub mods_dir_mtime_utc: Option<DateTime<Utc>>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub mods_dir_modified_after_start: Option<bool>,
    pub mods: Vec<ModJarInfo>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub resource_packs: Option<ResourcePacksInfo>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub jcmd: Option<JcmdReport>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct EmbeddedNative {
    pub entry_path: String,
    pub file_name: String,
    pub sha256: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ModJarInfo {
    pub file_name: String,
    pub path: String,
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub source: String,
    #[serde(default)]
    pub is_active: bool,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub profile_subdir: Option<String>,
    pub size_bytes: u64,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub mtime_utc: Option<DateTime<Utc>>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub ctime_utc: Option<DateTime<Utc>>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub modified_after_start: Option<bool>,
    pub sha256: String,
    pub sha512: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub mod_loader: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub mod_id: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub mod_name: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub mod_version: Option<String>,
    pub class_entry_count: u32,
    pub manifest_agent_classes: Vec<String>,
    pub embedded_native_libs: Vec<String>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub embedded_native_hashes: Vec<EmbeddedNative>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub jar_info: Option<JarInfo>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub parse_error: Option<String>,
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct JarInfo {
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub mod_meta_raw: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub manifest_raw: Option<String>,
    #[serde(default)]
    pub mixin_configs: Vec<String>,
    #[serde(default)]
    pub mixin_targets: Vec<String>,
    #[serde(default)]
    pub top_packages: Vec<String>,
    #[serde(default)]
    pub class_count: u32,
    #[serde(default)]
    pub obfuscated_ratio: f32,
    #[serde(default)]
    pub nested_jars: Vec<String>,
    #[serde(default)]
    pub class_names: Vec<String>,
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct ResourcePacksInfo {
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub resourcepacks_dir_mtime_utc: Option<DateTime<Utc>>,
    pub active_from_options: Vec<String>,
    pub packs: Vec<ResourcePackEntry>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ResourcePackEntry {
    pub name: String,
    pub path: String,
    pub is_directory: bool,
    pub is_active: bool,
    pub inspected: bool,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub mtime_utc: Option<DateTime<Utc>>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub modified_after_start: Option<bool>,
    pub overridden_block_models: Vec<String>,
    pub overridden_blockstates: Vec<String>,
    pub custom_core_shaders: Vec<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub parse_error: Option<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct JcmdReport {
    pub status: JcmdStatus,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub error_detail: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub vm_cmdline_redacted: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub vm_flags_redacted: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub vm_flags_status: Option<JcmdStatus>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub thread_print: Option<JcmdThreadPrintResult>,
    pub filtered_packages: Vec<PackageHistogramEntry>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct JcmdThreadPrintResult {
    pub status: JcmdStatus,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub error_detail: Option<String>,
    #[serde(default)]
    pub jdwp_threads: Vec<JdwpThreadHit>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct JdwpThreadHit {
    pub thread_name: String,
    pub matched_pattern: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub thread_state: Option<String>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum JcmdStatus {
    Ok,
    JcmdUnavailableJre,
    AttachDisabledByFlag,
    AttachDenied,
    Timeout,
    Disabled,
    Error,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct PackageHistogramEntry {
    pub package_name: String,
    pub class_count: u32,
    pub total_instances: u64,
    pub total_bytes: u64,
    #[serde(default)]
    pub sample_classes: Vec<String>,
    #[serde(default)]
    pub has_control_chars: bool,
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct SessionHistorySection {
    pub detected_launchers: Vec<String>,
    pub observed_nicknames: Vec<String>,
    pub timeline: Vec<LogTimelineEvent>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct LogTimelineEvent {
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub timestamp_utc: Option<DateTime<Utc>>,
    pub launcher: String,
    pub source_file: String,
    pub event_type: LogEventType,
    pub value: String,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum LogEventType {
    SettingUser,
    ConnectingTo,
    Disconnected,
    ClientStopping,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(tag = "platform", rename_all = "snake_case")]
pub enum OsArtifacts {
    Windows(Box<WindowsArtifacts>),
    Linux(Box<LinuxArtifacts>),
    Unsupported,
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct WindowsArtifacts {
    pub usn_journals: Vec<UsnJournalInfo>,
    pub event_log_entries: Vec<WindowsEventEntry>,
    pub services: Vec<WindowsServiceInfo>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub enable_prefetcher: Option<u32>,
    pub foreign_vm_handles: Vec<ForeignProcessHandle>,
    pub loaded_dlls: Vec<LoadedDllInfo>,
    pub unbacked_threads: Vec<UnbackedThreadInfo>,
    pub unbacked_exec_allocations: Vec<UnbackedExecAllocation>,
    pub private_exec_region_count: u32,
    pub private_rwx_total_bytes: u64,
    pub usn_recent_events: Vec<UsnRecentEvent>,
    pub bam_entries: Vec<BamEntry>,
    pub prefetch_entries: Vec<PrefetchEntry>,
    #[serde(default)]
    pub prefetch_files: Vec<PrefetchFileInfo>,
    pub recycle_bin_entries: Vec<RecycleBinEntry>,
    pub removable_drives: Vec<DriveInfo>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub jre_usage: Option<JreUsageInfo>,
    #[serde(default)]
    pub dns_cache: Vec<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub shell_history: Option<ShellHistoryInfo>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub service_strings: Option<ServiceStringsInfo>,
    #[serde(default)]
    pub usb_events: Vec<WindowsEventEntry>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub java_env_injection: Option<JavaEnvInjectionInfo>,
}

#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct JavaEnvVars {
    #[serde(
        rename = "JAVA_TOOL_OPTIONS",
        default,
        skip_serializing_if = "Option::is_none"
    )]
    pub java_tool_options: Option<String>,
    #[serde(
        rename = "_JAVA_OPTIONS",
        default,
        skip_serializing_if = "Option::is_none"
    )]
    pub underscore_java_options: Option<String>,
    #[serde(
        rename = "JDK_JAVA_OPTIONS",
        default,
        skip_serializing_if = "Option::is_none"
    )]
    pub jdk_java_options: Option<String>,
}

impl JavaEnvVars {
    pub fn is_empty(&self) -> bool {
        self.java_tool_options.is_none()
            && self.underscore_java_options.is_none()
            && self.jdk_java_options.is_none()
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ProcessJavaEnv {
    pub pid: u32,
    pub vars: JavaEnvVars,
}

#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct JavaEnvInjectionInfo {
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub process_envs: Vec<ProcessJavaEnv>,
    #[serde(default, skip_serializing_if = "JavaEnvVars::is_empty")]
    pub hkcu_environment: JavaEnvVars,
    #[serde(default, skip_serializing_if = "JavaEnvVars::is_empty")]
    pub hklm_environment: JavaEnvVars,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct UsnJournalInfo {
    pub volume: String,
    pub status: CollectorStatus,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub usn_journal_id: Option<u64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub created_utc: Option<DateTime<Utc>>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub first_usn: Option<i64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub next_usn: Option<i64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub lowest_valid_usn: Option<i64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub max_size: Option<u64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub error: Option<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct WindowsEventEntry {
    pub channel: String,
    pub provider: String,
    pub event_id: u32,
    pub timestamp_utc: DateTime<Utc>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub detail: Option<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct WindowsServiceInfo {
    pub name: String,
    pub state: String,
    pub start_type: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub pid: Option<u32>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub start_time_utc: Option<DateTime<Utc>>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ForeignProcessHandle {
    pub source_pid: u32,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub source_exe_path: Option<String>,
    pub target_java_pid: u32,
    pub granted_access: u32,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub signature_status: Option<SignatureStatus>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub signer_subject: Option<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct LoadedDllInfo {
    pub module_name: String,
    pub path: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub kernel_mapped_path: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub peb_kernel_mismatch: Option<bool>,
    pub pids: Vec<u32>,
    pub signature_status: SignatureStatus,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub signer_subject: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub thumbprint: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub sha256: Option<String>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum SignatureStatus {
    SignedEmbedded,
    SignedCatalog,
    Unsigned,
    InvalidSignature,
    TamperedPath,
    MissingOnDisk,
    Error,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct BamEntry {
    pub exe_path: String,
    pub last_execution_utc: DateTime<Utc>,
    pub user_sid: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub user_name: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub is_current_user: Option<bool>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub dos_path: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub file_exists: Option<bool>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub signature_status: Option<SignatureStatus>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub signer_subject: Option<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct PrefetchEntry {
    pub file_name: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub mtime_utc: Option<DateTime<Utc>>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub ctime_utc: Option<DateTime<Utc>>,
    pub size_bytes: u64,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub referenced_files: Vec<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct PrefetchFileInfo {
    pub dos_path: String,
    pub exists: bool,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub size_bytes: Option<u64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub mtime_utc: Option<DateTime<Utc>>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub sha256: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub sha512: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub jar_info: Option<JarInfo>,
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct JreUsageInfo {
    pub exists: bool,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub mtime_utc: Option<DateTime<Utc>>,
    #[serde(default)]
    pub files: Vec<JreUsageFile>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct JreUsageFile {
    pub file_name: String,
    pub size_bytes: u64,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub mtime_utc: Option<DateTime<Utc>>,
    #[serde(default)]
    pub lines: Vec<String>,
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct ShellHistoryInfo {
    pub exists: bool,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub path: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub mtime_utc: Option<DateTime<Utc>>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub size_bytes: Option<u64>,
    #[serde(default)]
    pub lines: Vec<String>,
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct ServiceStringsInfo {
    #[serde(default)]
    pub dps_entries: Vec<String>,
    #[serde(default)]
    pub pcasvc_paths: Vec<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct UnbackedThreadInfo {
    pub pid: u32,
    pub tid: u32,
    pub start_address: String,
    pub region_type: String,
    pub region_protect: String,
    pub region_size: u64,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct UnbackedExecAllocation {
    pub pid: u32,
    pub allocation_base: String,
    pub total_size: u64,
    pub has_pe_header: bool,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub pe_timestamp: Option<u32>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub pe_size_of_image: Option<u32>,
    pub region_protections: Vec<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct UsnRecentEvent {
    pub timestamp_utc: DateTime<Utc>,
    pub volume: String,
    pub file_name: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub full_path: Option<String>,
    pub reasons: Vec<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub old_path: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub new_path: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub file_frn: Option<u64>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct RecycleBinEntry {
    pub original_path: String,
    pub deleted_at_utc: DateTime<Utc>,
    pub original_size_bytes: u64,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct DriveInfo {
    pub letter: String,
    pub drive_type: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub file_system: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub label: Option<String>,
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct LinuxArtifacts {
    pub euid: u32,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub yama_ptrace_scope: Option<u8>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub ld_so_preload: Option<String>,
    pub process_artifacts: Vec<LinuxProcessArtifact>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct LinuxProcessArtifact {
    pub pid: u32,
    pub tracer_pid: u32,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub ld_preload_env: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub ld_library_path_env: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub java_env_vars: Option<JavaEnvVars>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub jdwp_maps: Vec<String>,
    pub flagged_fds: Vec<LinuxFdEntry>,
    pub unusual_maps: Vec<String>,
    pub foreign_mem_openers: Vec<LinuxForeignMemOpener>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct LinuxFdEntry {
    pub fd: u32,
    pub target: String,
    pub is_deleted: bool,
    pub is_shm_or_memfd: bool,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub mapped_executable: Option<bool>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub deleted_jar_info: Option<ModJarInfo>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct LinuxForeignMemOpener {
    pub source_pid: u32,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub source_cmdline_redacted: Option<String>,
    pub fd: u32,
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn report_serializes_with_schema_version() {
        let now = Utc::now();
        let report = TriageReport {
            schema_version: SCHEMA_VERSION.to_string(),
            session_id: None,
            challenge_nonce: None,
            dry_run: true,
            client_meta: ClientMeta {
                client_version: CLIENT_VERSION.to_string(),
                client_self_sha256: None,
                os: std::env::consts::OS.to_string(),
                os_version: "test".to_string(),
                arch: std::env::consts::ARCH.to_string(),
                privilege_level: PrivilegeLevel::Unknown,
                boot_time_utc: None,
                scan_started_utc: now,
                scan_finished_utc: now,
            },
            network: NetworkSection::default(),
            jvm_instances: Vec::new(),
            session_history: SessionHistorySection::default(),
            os_artifacts: OsArtifacts::Unsupported,
            collector_diagnostics: Vec::new(),
        };

        let json = serde_json::to_string_pretty(&report).unwrap();
        let parsed: serde_json::Value = serde_json::from_str(&json).unwrap();
        assert_eq!(parsed["schema_version"], "1.0");
        assert_eq!(parsed["dry_run"], true);
    }

    #[test]
    fn new_fields_are_optional_and_signature_states_serialize_as_snake_case() {
        let old_jcmd = r#"{"status":"ok","filtered_packages":[]}"#;
        let parsed_jcmd: JcmdReport = serde_json::from_str(old_jcmd).unwrap();
        assert!(parsed_jcmd.vm_flags_redacted.is_none());
        assert!(parsed_jcmd.vm_flags_status.is_none());
        assert!(parsed_jcmd.thread_print.is_none());
        let reserialized = serde_json::to_value(&parsed_jcmd).unwrap();
        assert!(reserialized.get("vm_flags_redacted").is_none());
        assert!(reserialized.get("thread_print").is_none());

        let old_dll = r#"{"module_name":"a.dll","path":"C:\\a.dll","pids":[1],"signature_status":"unsigned"}"#;
        let parsed_dll: LoadedDllInfo = serde_json::from_str(old_dll).unwrap();
        assert!(parsed_dll.kernel_mapped_path.is_none());
        assert!(parsed_dll.peb_kernel_mismatch.is_none());

        let old_usn = r#"{"timestamp_utc":"2026-12-14T12:00:00Z","volume":"C:","file_name":"a.jar","reasons":["FILE_CREATE"]}"#;
        let parsed_usn: UsnRecentEvent = serde_json::from_str(old_usn).unwrap();
        assert!(parsed_usn.old_path.is_none());
        assert!(parsed_usn.new_path.is_none());
        assert!(parsed_usn.file_frn.is_none());

        assert_eq!(
            serde_json::to_string(&SignatureStatus::TamperedPath).unwrap(),
            "\"tampered_path\""
        );
        assert_eq!(
            serde_json::to_string(&SignatureStatus::MissingOnDisk).unwrap(),
            "\"missing_on_disk\""
        );
        assert_eq!(
            serde_json::to_string(&SignatureStatus::InvalidSignature).unwrap(),
            "\"invalid_signature\""
        );
        assert_eq!(
            serde_json::to_string(&SignatureStatus::Unsigned).unwrap(),
            "\"unsigned\""
        );
    }
}
