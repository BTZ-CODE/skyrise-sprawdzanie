use std::collections::{BTreeSet, HashSet};
use std::fs::{self, File};
use std::io::{BufRead, BufReader, Read};
use std::path::{Path, PathBuf};
use std::sync::LazyLock;
use std::time::{Duration, Instant, SystemTime};

use chrono::{DateTime, Local, NaiveDate, NaiveTime, TimeZone, Utc};
use flate2::read::GzDecoder;
use regex::Regex;

use crate::privacy;
use crate::schema::{LogEventType, LogTimelineEvent, SessionHistorySection};

const MAX_SEARCH_DEPTH: usize = 4;
const SEARCH_BUDGET: Duration = Duration::from_secs(3);
const MAX_LOG_BYTES: u64 = 16 * 1024 * 1024;
const MAX_TIMELINE_EVENTS: usize = 1500;
const MAX_ACTIVE_GZ_FILES: usize = 20;

const SKIP_DIRS: &[&str] = &[
    "assets",
    "libraries",
    "versions",
    "saves",
    "resourcepacks",
    "shaderpacks",
    "mods",
    "natives",
    "runtime",
    "jre",
    "crash-reports",
    "screenshots",
    "cache",
    "caches",
    "meta",
    "objects",
    "indexes",
    "datapacks",
    "schematics",
    "replay_recordings",
    "webcache",
    "gpu_cache",
    "code cache",
    "node_modules",
    ".git",
];

static TIME_PREFIX_RE: LazyLock<Regex> =
    LazyLock::new(|| Regex::new(r"^\[(?:[^\]]*\s)?(\d{2}:\d{2}:\d{2})(?:\.\d+)?\]").unwrap());

static SETTING_USER_RE: LazyLock<Regex> =
    LazyLock::new(|| Regex::new(r"Setting user:\s*([A-Za-z0-9_]{1,32})\b").unwrap());

static CONNECTING_TO_RE: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(
        r"(?i)Connecting to\s+((?:localhost|\[[0-9a-f:]+\]|[a-z0-9](?:[a-z0-9_-]*[a-z0-9])?(?:\.[a-z0-9](?:[a-z0-9_-]*[a-z0-9])?)+)\.?)(?:/[0-9a-f.:]+)?(?:,\s*|:)(\d{1,5})\b",
    )
    .unwrap()
});

static GZ_DATE_RE: LazyLock<Regex> =
    LazyLock::new(|| Regex::new(r"^(\d{4}-\d{2}-\d{2})-.*\.log\.gz$").unwrap());

pub fn collect_session_history(extra_game_dirs: &[PathBuf]) -> SessionHistorySection {
    let today = Local::now().date_naive();
    let deadline = Instant::now() + SEARCH_BUDGET;
    collect_with_active_and_roots(extra_game_dirs, &known_launcher_roots(), today, deadline)
}

pub fn collect_with_active_and_roots(
    active_game_dirs: &[PathBuf],
    roots: &[(String, PathBuf)],
    today: NaiveDate,
    deadline: Instant,
) -> SessionHistorySection {
    let mut detected_launchers = BTreeSet::new();
    let mut observed_nicknames = BTreeSet::new();
    let mut timeline = Vec::new();
    let mut visited_log_dirs = HashSet::new();

    for game_dir in active_game_dirs {
        if !game_dir.is_dir() || privacy::assert_safe_read_path(game_dir).is_err() {
            continue;
        }
        let launcher_label = infer_launcher_label(game_dir);
        detected_launchers.insert(launcher_label.clone());

        let direct_logs = game_dir.join("logs");
        if direct_logs.is_dir() && privacy::assert_safe_read_path(&direct_logs).is_ok() {
            let canonical = fs::canonicalize(&direct_logs).unwrap_or_else(|_| direct_logs.clone());
            if visited_log_dirs.insert(canonical) {
                scan_active_log_dir(
                    &direct_logs,
                    &launcher_label,
                    today,
                    &mut observed_nicknames,
                    &mut timeline,
                );
            }
            let blclient = direct_logs.join("blclient");
            if blclient.is_dir() && privacy::assert_safe_read_path(&blclient).is_ok() {
                let canonical_bl = fs::canonicalize(&blclient).unwrap_or_else(|_| blclient.clone());
                if visited_log_dirs.insert(canonical_bl) {
                    scan_active_log_dir(
                        &blclient,
                        &launcher_label,
                        today,
                        &mut observed_nicknames,
                        &mut timeline,
                    );
                }
            }
        }
    }

    for (launcher, root) in roots {
        if Instant::now() >= deadline || timeline.len() >= MAX_TIMELINE_EVENTS {
            break;
        }
        if !root.is_dir() || privacy::assert_safe_read_path(root).is_err() {
            continue;
        }

        detected_launchers.insert(launcher.clone());

        let mut log_dirs = Vec::new();
        find_log_dirs(root, 0, deadline, &mut log_dirs);

        for log_dir in log_dirs {
            if Instant::now() >= deadline || timeline.len() >= MAX_TIMELINE_EVENTS {
                break;
            }
            let canonical = fs::canonicalize(&log_dir).unwrap_or_else(|_| log_dir.clone());
            if !visited_log_dirs.insert(canonical) {
                continue;
            }

            scan_log_dir(
                &log_dir,
                launcher,
                today,
                &mut observed_nicknames,
                &mut timeline,
            );
        }
    }

    timeline.sort_by_key(|ev| ev.timestamp_utc);

    SessionHistorySection {
        detected_launchers: detected_launchers.into_iter().collect(),
        observed_nicknames: observed_nicknames.into_iter().collect(),
        timeline,
    }
}

pub fn collect_from_roots(
    roots: &[(String, PathBuf)],
    today: NaiveDate,
    deadline: Instant,
) -> SessionHistorySection {
    collect_with_active_and_roots(&[], roots, today, deadline)
}

fn infer_launcher_label(game_dir: &Path) -> String {
    let norm = format!(
        "/{}/",
        game_dir
            .to_string_lossy()
            .replace('\\', "/")
            .trim_matches('/')
            .to_ascii_lowercase()
    );
    for (marker, label) in [
        ("/modrinthapp/", "ModrinthApp"),
        ("/com.modrinth.theseus/", "ModrinthApp"),
        ("/prismlauncher/", "PrismLauncher"),
        ("/multimc/", "MultiMC"),
        ("/.ogulniega/", ".ogulniega"),
        ("/.lunarclient/", ".lunarclient"),
        ("/.feather/", ".feather"),
        ("/oneclient/", "OneClient"),
        ("/curseforge/", "CurseForge"),
        ("/atlauncher/", "ATLauncher"),
        ("/.minecraft/", ".minecraft"),
    ] {
        if norm.contains(marker) {
            return label.to_string();
        }
    }
    "active_game_dir".to_string()
}

fn find_log_dirs(dir: &Path, depth: usize, deadline: Instant, out: &mut Vec<PathBuf>) {
    if depth > MAX_SEARCH_DEPTH || Instant::now() >= deadline {
        return;
    }
    if privacy::assert_safe_read_path(dir).is_err() {
        return;
    }

    let Ok(entries) = fs::read_dir(dir) else {
        return;
    };

    for entry in entries.flatten() {
        if Instant::now() >= deadline {
            return;
        }
        let Ok(ft) = entry.file_type() else {
            continue;
        };
        if !ft.is_dir() || ft.is_symlink() {
            continue;
        }

        let name = entry.file_name();
        let Some(name_str) = name.to_str() else {
            continue;
        };
        let lower = name_str.to_ascii_lowercase();

        if lower == "logs" {
            out.push(entry.path());
            let blclient = entry.path().join("blclient");
            if blclient.is_dir() {
                out.push(blclient);
            }
            continue;
        }

        if SKIP_DIRS.contains(&lower.as_str()) {
            continue;
        }

        find_log_dirs(&entry.path(), depth + 1, deadline, out);
    }
}

fn scan_active_log_dir(
    log_dir: &Path,
    launcher: &str,
    today: NaiveDate,
    nicknames: &mut BTreeSet<String>,
    timeline: &mut Vec<LogTimelineEvent>,
) {
    let Ok(entries) = fs::read_dir(log_dir) else {
        return;
    };

    let mut latest_file: Option<(PathBuf, NaiveDate)> = None;
    let mut gz_files: Vec<(PathBuf, NaiveDate, Option<SystemTime>)> = Vec::new();
    let yesterday = today.pred_opt().unwrap_or(today);

    for entry in entries.flatten() {
        let path = entry.path();
        if !path.is_file() || privacy::assert_safe_read_path(&path).is_err() {
            continue;
        }
        let Some(name) = path.file_name().and_then(|s| s.to_str()) else {
            continue;
        };

        if name.eq_ignore_ascii_case("latest.log") {
            let date = file_mtime_local_date(&path).unwrap_or(today);
            latest_file = Some((path, date));
        } else if let Some(caps) = GZ_DATE_RE.captures(name)
            && let Ok(date) = NaiveDate::parse_from_str(&caps[1], "%Y-%m-%d")
            && (date == today || date == yesterday)
        {
            let mtime = fs::metadata(&path).ok().and_then(|m| m.modified().ok());
            gz_files.push((path, date, mtime));
        }
    }

    if let Some((path, date)) = latest_file {
        parse_single_log_file(&path, date, false, launcher, nicknames, timeline);
    }

    gz_files.sort_by(|a, b| b.2.cmp(&a.2).then_with(|| b.0.cmp(&a.0)));
    gz_files.truncate(MAX_ACTIVE_GZ_FILES);
    gz_files.reverse();

    for (path, date, _) in gz_files {
        if timeline.len() >= MAX_TIMELINE_EVENTS {
            break;
        }
        parse_single_log_file(&path, date, true, launcher, nicknames, timeline);
    }
}

fn scan_log_dir(
    log_dir: &Path,
    launcher: &str,
    today: NaiveDate,
    nicknames: &mut BTreeSet<String>,
    timeline: &mut Vec<LogTimelineEvent>,
) {
    let Ok(entries) = fs::read_dir(log_dir) else {
        return;
    };

    let mut files = Vec::new();
    for entry in entries.flatten() {
        let path = entry.path();
        if !path.is_file() || privacy::assert_safe_read_path(&path).is_err() {
            continue;
        }
        let Some(name) = path.file_name().and_then(|s| s.to_str()) else {
            continue;
        };

        if name.eq_ignore_ascii_case("latest.log") {
            if let Some(date) = file_mtime_local_date(&path)
                && date == today
            {
                files.push((path, date, false));
            }
        } else if let Some(caps) = GZ_DATE_RE.captures(name)
            && let Ok(date) = NaiveDate::parse_from_str(&caps[1], "%Y-%m-%d")
            && date == today
        {
            files.push((path, date, true));
        }
    }

    files.sort_by(|a, b| a.0.cmp(&b.0));

    for (path, date, is_gz) in files {
        if timeline.len() >= MAX_TIMELINE_EVENTS {
            break;
        }
        parse_single_log_file(&path, date, is_gz, launcher, nicknames, timeline);
    }
}

fn parse_single_log_file(
    path: &Path,
    date: NaiveDate,
    is_gz: bool,
    launcher: &str,
    nicknames: &mut BTreeSet<String>,
    timeline: &mut Vec<LogTimelineEvent>,
) {
    let Ok(file) = File::open(path) else {
        return;
    };
    let source_file = path.to_string_lossy().into_owned();

    if is_gz {
        let reader = BufReader::new(GzDecoder::new(file).take(MAX_LOG_BYTES));
        parse_log_reader(reader, date, launcher, &source_file, nicknames, timeline);
    } else {
        let reader = BufReader::new(file.take(MAX_LOG_BYTES));
        parse_log_reader(reader, date, launcher, &source_file, nicknames, timeline);
    }
}

fn file_mtime_local_date(path: &Path) -> Option<NaiveDate> {
    let modified: SystemTime = fs::metadata(path).ok()?.modified().ok()?;
    let dt: DateTime<Local> = modified.into();
    Some(dt.date_naive())
}

pub fn parse_log_reader<R: BufRead>(
    mut reader: R,
    log_date: NaiveDate,
    launcher: &str,
    source_file: &str,
    nicknames: &mut BTreeSet<String>,
    timeline: &mut Vec<LogTimelineEvent>,
) {
    let mut buf = Vec::with_capacity(512);

    loop {
        if timeline.len() >= MAX_TIMELINE_EVENTS {
            break;
        }
        buf.clear();
        match reader.read_until(b'\n', &mut buf) {
            Ok(0) => break,
            Ok(_) => {}
            Err(_) => break,
        }

        let line = String::from_utf8_lossy(&buf);
        if line.contains("[CHAT]") {
            continue;
        }

        let timestamp_utc = extract_timestamp_utc(&line, log_date);

        if let Some(caps) = SETTING_USER_RE.captures(&line) {
            let nick = caps[1].to_string();
            nicknames.insert(nick.clone());
            timeline.push(LogTimelineEvent {
                timestamp_utc,
                launcher: launcher.to_string(),
                source_file: source_file.to_string(),
                event_type: LogEventType::SettingUser,
                value: nick,
            });
            continue;
        }

        if let Some(caps) = CONNECTING_TO_RE.captures(&line) {
            let host = caps[1].trim_end_matches('.').to_ascii_lowercase();
            let value = format!("{host}:{}", &caps[2]);
            timeline.push(LogTimelineEvent {
                timestamp_utc,
                launcher: launcher.to_string(),
                source_file: source_file.to_string(),
                event_type: LogEventType::ConnectingTo,
                value,
            });
            continue;
        }

        if line.contains("Stopping!") {
            timeline.push(LogTimelineEvent {
                timestamp_utc,
                launcher: launcher.to_string(),
                source_file: source_file.to_string(),
                event_type: LogEventType::ClientStopping,
                value: "stopping".to_string(),
            });
            continue;
        }

        if line.contains("Disconnected from") || line.contains("Lost connection:") {
            timeline.push(LogTimelineEvent {
                timestamp_utc,
                launcher: launcher.to_string(),
                source_file: source_file.to_string(),
                event_type: LogEventType::Disconnected,
                value: "disconnected".to_string(),
            });
        }
    }
}

fn extract_timestamp_utc(line: &str, log_date: NaiveDate) -> Option<DateTime<Utc>> {
    let caps = TIME_PREFIX_RE.captures(line)?;
    let time = NaiveTime::parse_from_str(&caps[1], "%H:%M:%S").ok()?;
    let naive = log_date.and_time(time);
    Local
        .from_local_datetime(&naive)
        .earliest()
        .map(|dt| dt.with_timezone(&Utc))
}

fn known_launcher_roots() -> Vec<(String, PathBuf)> {
    #[cfg(windows)]
    {
        let appdata = std::env::var("APPDATA").ok().map(PathBuf::from);
        let profile = std::env::var("USERPROFILE").ok().map(PathBuf::from);
        windows_launcher_roots(appdata.as_deref(), profile.as_deref())
    }

    #[cfg(not(windows))]
    {
        match std::env::var("HOME").ok().map(PathBuf::from) {
            Some(home) => linux_launcher_roots(&home),
            None => Vec::new(),
        }
    }
}

pub fn windows_launcher_roots(
    appdata: Option<&Path>,
    userprofile: Option<&Path>,
) -> Vec<(String, PathBuf)> {
    let mut roots = Vec::new();

    if let Some(base) = appdata {
        for (name, rel) in [
            (".minecraft", ".minecraft"),
            (".dawn", ".dawn"),
            (".ogulniega", ".ogulniega"),
            ("OneClient", "OneClient"),
            ("OneClient", "Polyfrost/OneClient"),
            ("ModrinthApp", "ModrinthApp"),
            ("ModrinthApp", "com.modrinth.theseus"),
            ("liquidlauncher", "liquidlauncher"),
            ("PrismLauncher", "PrismLauncher"),
            ("MultiMC", "MultiMC"),
            ("ATLauncher", "ATLauncher"),
            (".feather", ".feather"),
            ("Crystal-Launcher", "Crystal-Launcher"),
            ("TLauncher", ".tlauncher"),
            ("SKlauncher", ".sklauncher"),
        ] {
            roots.push((name.to_string(), base.join(rel)));
        }
    }

    if let Some(base) = userprofile {
        for (name, rel) in [
            (".lunarclient", ".lunarclient"),
            (".dawn", ".dawn"),
            (".ogulniega", ".ogulniega"),
            ("OneClient", "OneClient"),
            ("liquidlauncher", ".liquidlauncher"),
            ("CurseForge", "curseforge/minecraft"),
        ] {
            roots.push((name.to_string(), base.join(rel)));
        }
    }

    roots
}

pub fn linux_launcher_roots(home: &Path) -> Vec<(String, PathBuf)> {
    let mut roots = Vec::new();

    for (name, rel) in [
        (".minecraft", ".minecraft"),
        (".lunarclient", ".lunarclient"),
        (".dawn", ".dawn"),
        (".ogulniega", ".ogulniega"),
        ("OneClient", "OneClient"),
        ("OneClient", ".local/share/Polyfrost/OneClient"),
        ("liquidlauncher", ".liquidlauncher"),
        (".feather", ".feather"),
        ("Crystal-Launcher", ".crystal-launcher"),
        ("TLauncher", ".tlauncher"),
        ("SKlauncher", ".sklauncher"),
        ("ModrinthApp", ".local/share/ModrinthApp"),
        ("ModrinthApp", ".config/ModrinthApp"),
        ("ModrinthApp", ".local/share/com.modrinth.theseus"),
        ("PrismLauncher", ".local/share/PrismLauncher"),
        ("MultiMC", ".local/share/MultiMC"),
        ("liquidlauncher", ".local/share/liquidlauncher"),
    ] {
        roots.push((name.to_string(), home.join(rel)));
    }

    let flatpak_root = home.join(".var").join("app");
    if let Ok(apps) = fs::read_dir(&flatpak_root) {
        for app in apps.flatten() {
            let Ok(ft) = app.file_type() else { continue };
            if !ft.is_dir() || ft.is_symlink() {
                continue;
            }
            let data_dir = app.path().join("data");
            if !data_dir.is_dir() {
                continue;
            }

            for (name, sub) in [
                ("ModrinthApp", "ModrinthApp"),
                ("ModrinthApp", "com.modrinth.theseus"),
                ("OneClient", "Polyfrost/OneClient"),
            ] {
                let candidate = data_dir.join(sub);
                if candidate.is_dir() {
                    roots.push((name.to_string(), candidate));
                }
            }

            if let Ok(children) = fs::read_dir(&data_dir) {
                for child in children.flatten() {
                    let Ok(cft) = child.file_type() else {
                        continue;
                    };
                    if !cft.is_dir() || cft.is_symlink() {
                        continue;
                    }
                    let child_path = child.path();
                    if child_path.join("instances").is_dir() {
                        let launcher_name = child
                            .file_name()
                            .to_str()
                            .unwrap_or("flatpak_launcher")
                            .to_string();
                        roots.push((launcher_name, child_path));
                    }
                }
            }
        }
    }

    roots
}

#[cfg(test)]
mod tests {
    use std::io::Write;

    use flate2::Compression;
    use flate2::write::GzEncoder;

    use super::*;

    #[test]
    fn parses_allowlisted_events_and_drops_chat() {
        let log_data = concat!(
            "[10:15:02] [Render thread/INFO]: Setting user: AltAccount99\n",
            "[10:15:05] [Render thread/INFO]: Connecting to authenticator\n",
            "[10:15:06] [Render thread/INFO]: Connecting to Mojang session service\n",
            "[10:15:10] [Render thread/INFO]: [CHAT] <Player> tajna wiadomosc Setting user: FakeNick\n",
            "[10:15:12] [Render thread/INFO]: [System] [CHAT] Connecting to fake.server.pl, 25565\n",
            "[10:15:20] [Render thread/INFO]: Connecting to play.example.pl., 25565\n",
            "[10:15:25] [Render thread/INFO]: Connecting to localhost:25565\n",
            "[14Dec2026 10:20:30.456] [Server Connector #1/INFO]: Connecting to play.skyrise.gg/1.2.3.4:25565\n",
            "[10:45:00] [Render thread/INFO]: Disconnected from server: prywatny powod\n",
            "[10:45:05] [Render thread/INFO]: Stopping!\n",
        );

        let date = NaiveDate::from_ymd_opt(2026, 12, 13).unwrap();
        let mut nicks = BTreeSet::new();
        let mut events = Vec::new();

        parse_log_reader(
            log_data.as_bytes(),
            date,
            ".minecraft",
            "latest.log",
            &mut nicks,
            &mut events,
        );

        assert_eq!(nicks.into_iter().collect::<Vec<_>>(), vec!["AltAccount99"]);
        assert_eq!(events.len(), 6);
        assert_eq!(events[0].event_type, LogEventType::SettingUser);
        assert_eq!(events[0].value, "AltAccount99");
        assert_eq!(events[1].event_type, LogEventType::ConnectingTo);
        assert_eq!(events[1].value, "play.example.pl:25565");
        assert_eq!(events[2].event_type, LogEventType::ConnectingTo);
        assert_eq!(events[2].value, "localhost:25565");
        assert_eq!(events[3].event_type, LogEventType::ConnectingTo);
        assert_eq!(events[3].value, "play.skyrise.gg:25565");
        assert!(events[3].timestamp_utc.is_some());
        assert_eq!(events[4].event_type, LogEventType::Disconnected);
        assert_eq!(events[4].value, "disconnected");
        assert_eq!(events[5].event_type, LogEventType::ClientStopping);
    }

    #[test]
    fn prioritizes_active_modrinth_profile_with_spaces_and_parens_even_past_deadline() {
        let base = std::env::temp_dir().join(format!("mc_triage_mr_prio_{}", std::process::id()));
        let _ = fs::remove_dir_all(&base);

        let active_profile = base
            .join("ModrinthApp")
            .join("profiles")
            .join("Fabric 1.21.4 (2)");
        let active_logs = active_profile.join("logs");
        fs::create_dir_all(&active_logs).unwrap();
        fs::write(
            active_logs.join("latest.log"),
            concat!(
                "[18:01:00] [Render thread/INFO] (Minecraft) Setting user: ActivePlayer\n",
                "[18:01:12] [Server Connector #1/INFO]: Connecting to play.skyrise.gg, 25565\n",
            ),
        )
        .unwrap();

        let today = Local::now().date_naive();
        let expired_deadline = Instant::now();
        let history = collect_with_active_and_roots(
            &[active_profile],
            &[("ModrinthApp".to_string(), base.join("ModrinthApp"))],
            today,
            expired_deadline,
        );
        let _ = fs::remove_dir_all(&base);

        assert!(
            history
                .detected_launchers
                .contains(&"ModrinthApp".to_string())
        );
        assert_eq!(history.observed_nicknames, vec!["ActivePlayer"]);
        assert!(
            history
                .timeline
                .iter()
                .any(|e| e.event_type == LogEventType::ConnectingTo
                    && e.value == "play.skyrise.gg:25565")
        );
    }

    #[test]
    fn discovers_nested_launcher_profiles_and_reads_gz() {
        let base = std::env::temp_dir().join(format!("mc_triage_logs_test_{}", std::process::id()));
        let _ = fs::remove_dir_all(&base);

        let today = Local::now().date_naive();
        let today_str = today.format("%Y-%m-%d").to_string();

        let ogulniega_logs = base.join(".ogulniega").join("pvp").join("logs");
        let modrinth_logs = base
            .join("ModrinthApp")
            .join("profiles")
            .join("1.21")
            .join("logs");
        let prism_logs = base
            .join("PrismLauncher")
            .join("instances")
            .join("main")
            .join(".minecraft")
            .join("logs");

        fs::create_dir_all(&ogulniega_logs).unwrap();
        fs::create_dir_all(&modrinth_logs).unwrap();
        fs::create_dir_all(&prism_logs).unwrap();

        fs::write(
            ogulniega_logs.join("latest.log"),
            "[11:00:00] [Render thread/INFO]: Setting user: MainNick\n[11:00:05] [Render thread/INFO]: Connecting to play.example.pl, 25565\n",
        )
        .unwrap();

        let gz_path = modrinth_logs.join(format!("{today_str}-1.log.gz"));
        let gz_file = File::create(&gz_path).unwrap();
        let mut encoder = GzEncoder::new(gz_file, Compression::default());
        encoder
            .write_all(b"[09:30:00] [Render thread/INFO]: Setting user: SecondNick\n")
            .unwrap();
        encoder.finish().unwrap();

        fs::write(
            prism_logs.join("latest.log"),
            "[12:00:00] [Render thread/INFO]: Stopping!\n",
        )
        .unwrap();

        let roots = vec![
            (".ogulniega".to_string(), base.join(".ogulniega")),
            ("ModrinthApp".to_string(), base.join("ModrinthApp")),
            ("PrismLauncher".to_string(), base.join("PrismLauncher")),
        ];

        let history = collect_from_roots(&roots, today, Instant::now() + Duration::from_secs(5));
        let _ = fs::remove_dir_all(&base);

        assert_eq!(history.detected_launchers.len(), 3);
        assert_eq!(history.observed_nicknames, vec!["MainNick", "SecondNick"]);
        assert_eq!(history.timeline.len(), 4);
        assert_eq!(history.timeline[0].value, "SecondNick");
        assert_eq!(history.timeline[1].value, "MainNick");
        assert_eq!(history.timeline[2].value, "play.example.pl:25565");
        assert_eq!(history.timeline[3].event_type, LogEventType::ClientStopping);
    }

    #[test]
    fn maps_windows_oneclient_and_linux_plus_flatpak_launcher_paths() {
        let base = std::env::temp_dir().join(format!("mc_triage_launchers_{}", std::process::id()));
        let _ = fs::remove_dir_all(&base);

        let today = Local::now().date_naive();

        let win_appdata = base.join("appdata");
        let win_oneclient_logs = win_appdata
            .join("Polyfrost")
            .join("OneClient")
            .join("clusters")
            .join("1.21-pvp")
            .join("logs");
        fs::create_dir_all(&win_oneclient_logs).unwrap();
        fs::write(
            win_oneclient_logs.join("latest.log"),
            "[10:00:00] [Render thread/INFO]: Setting user: WinOneClientNick\n",
        )
        .unwrap();

        let win_roots = windows_launcher_roots(Some(&win_appdata), None);
        let win_hist =
            collect_from_roots(&win_roots, today, Instant::now() + Duration::from_secs(5));
        assert!(win_hist.detected_launchers.iter().any(|l| l == "OneClient"));
        assert_eq!(win_hist.observed_nicknames, vec!["WinOneClientNick"]);

        let linux_home = base.join("home");
        let linux_paths = [
            (linux_home.join(".minecraft/logs"), "LinuxMcNick"),
            (
                linux_home.join(".local/share/PrismLauncher/instances/1.21/minecraft/logs"),
                "LinuxPrismNick",
            ),
            (
                linux_home.join(".local/share/Polyfrost/OneClient/clusters/main/logs"),
                "LinuxOneClientNick",
            ),
            (
                linux_home.join(".local/share/ModrinthApp/profiles/ranked/logs"),
                "LinuxModrinthNick",
            ),
            (
                linux_home.join(
                    ".var/app/org.prismlauncher.PrismLauncher/data/PrismLauncher/instances/fp1/minecraft/logs",
                ),
                "FlatpakPrismNick",
            ),
            (
                linux_home.join(
                    ".var/app/com.modrinth.ModrinthApp/data/ModrinthApp/profiles/fp2/logs",
                ),
                "FlatpakModrinthNick",
            ),
        ];

        for (dir, nick) in &linux_paths {
            fs::create_dir_all(dir).unwrap();
            fs::write(
                dir.join("latest.log"),
                format!("[10:05:00] [Render thread/INFO]: Setting user: {nick}\n"),
            )
            .unwrap();
        }

        let linux_roots = linux_launcher_roots(&linux_home);
        let linux_hist =
            collect_from_roots(&linux_roots, today, Instant::now() + Duration::from_secs(5));
        let _ = fs::remove_dir_all(&base);

        for (_, nick) in &linux_paths {
            assert!(
                linux_hist.observed_nicknames.iter().any(|n| n == nick),
                "missing nickname {nick} in {:?}",
                linux_hist.observed_nicknames
            );
        }
    }
}
