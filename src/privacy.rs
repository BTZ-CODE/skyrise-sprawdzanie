use std::path::Path;
use std::sync::LazyLock;

use regex::Regex;
use thiserror::Error;

pub const REDACTED_PLACEHOLDER: &str = "[REDACTED]";

#[derive(Debug, Error)]
pub enum PrivacyError {
    #[error("Pominięto zablokowaną ścieżkę: {0}")]
    ForbiddenPath(String),
}

const FORBIDDEN_PATH_SEGMENTS: &[&str] = &[
    "/google/chrome/",
    "/microsoft/edge/",
    "/mozilla/firefox/",
    "/bravesoftware/",
    "/opera software/",
    "/vivaldi/",
    "/waterfox/",
    "/chromium/",
    "/discord/local storage/",
    "/discordcanary/local storage/",
    "/discordptb/local storage/",
    "/.ssh/",
    "/.gnupg/",
    "/.aws/",
    "/.kube/",
    "/windows/system32/config/",
];

const FORBIDDEN_FILE_PATTERNS: &[&str] = &[
    "_ias_accounts",
    "launcher_accounts",
    "launcher_msa_credentials",
    "launcher_profiles",
    "accounts.json",
    "account.json",
    "auth.json",
    "tokens.json",
    "token.json",
    "credentials",
    "realms_persistence",
    "servers.dat",
    "login data",
    "web data",
    "local state",
    "logins.json",
    "key4.db",
    "cookies",
    "app.db",
    "ias.json",
    "ias.toml",
    "ms-auth",
    "microsoft_accounts",
];

const SENSITIVE_DATA_EXTENSIONS: &[&str] = &[
    "json",
    "toml",
    "yml",
    "yaml",
    "properties",
    "ini",
    "cfg",
    "dat",
    "db",
    "sqlite",
    "sqlite3",
    "ldb",
    "bin",
    "enc",
    "key",
    "pem",
    "pfx",
    "p12",
];

const SENSITIVE_NAME_KEYWORDS: &[&str] = &[
    "account",
    "token",
    "auth",
    "secret",
    "password",
    "passwd",
    "credential",
    "cookie",
    "session",
];

pub fn is_forbidden_path(path: &Path) -> bool {
    let normalized = format!(
        "/{}/",
        path.to_string_lossy()
            .replace('\\', "/")
            .trim_matches('/')
            .to_ascii_lowercase()
    );

    if FORBIDDEN_PATH_SEGMENTS
        .iter()
        .any(|seg| normalized.contains(seg))
    {
        return true;
    }

    let Some(file_name) = path.file_name().and_then(|s| s.to_str()) else {
        return false;
    };
    let lower_name = file_name.to_ascii_lowercase();

    if FORBIDDEN_FILE_PATTERNS
        .iter()
        .any(|pat| lower_name.contains(pat))
    {
        return true;
    }

    let ext = path
        .extension()
        .and_then(|s| s.to_str())
        .map(|s| s.to_ascii_lowercase());

    let is_sensitive_ext = match ext.as_deref() {
        Some(e) => SENSITIVE_DATA_EXTENSIONS.contains(&e),
        None => true,
    };

    is_sensitive_ext
        && SENSITIVE_NAME_KEYWORDS
            .iter()
            .any(|kw| lower_name.contains(kw))
}

pub fn assert_safe_read_path(path: &Path) -> Result<(), PrivacyError> {
    if is_forbidden_path(path) {
        return Err(PrivacyError::ForbiddenPath(
            path.to_string_lossy().into_owned(),
        ));
    }
    Ok(())
}

static FLAG_SPACE_REGEX: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(
        r#"(?i)(--(?:[A-Za-z0-9._-]*(?:token|secret|password|passwd|apikey|api_key)|clientId|xuid|pass))\s+("[^"]*"|'[^']*'|\S+)"#,
    )
    .unwrap()
});

static FLAG_EQUALS_REGEX: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(
        r#"(?i)((?:--|-D)[A-Za-z0-9._-]*(?:accessToken|clientId|xuid|token|password|passwd|secret|apikey|api_key)[A-Za-z0-9._-]*=)("[^"]*"|'[^']*'|\S+)"#,
    )
    .unwrap()
});

static JWT_REGEX: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(r"eyJ[A-Za-z0-9_-]{8,}\.[A-Za-z0-9_-]{8,}\.[A-Za-z0-9_-]{8,}").unwrap()
});

static SHELL_SINGLE_DASH_SECRET_REGEX: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(
        r#"(?i)(-(?:[A-Za-z0-9._-]*(?:token|secret|password|passwd|apikey|api_key|credential)|pass|pwd))\s+("[^"]*"|'[^']*'|\S+)"#,
    )
    .unwrap()
});

static SHELL_ASSIGN_SECRET_REGEX: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(
        r#"(?i)(\$?(?:env:)?[A-Za-z0-9._-]*(?:token|secret|password|passwd|apikey|api_key|access_key)[A-Za-z0-9._-]*\s*[:=]\s*)("[^"]*"|'[^']*'|\S+)"#,
    )
    .unwrap()
});

static SHELL_AUTH_HEADER_REGEX: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(r#"(?i)\b(Bearer|Basic|Token)\s+([A-Za-z0-9._~+/=-]{8,})"#).unwrap()
});

static SHELL_SECURE_STRING_REGEX: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(r#"(?i)(ConvertTo-SecureString\s+)("[^"]*"|'[^']*'|\S+)"#).unwrap()
});

static SHELL_URL_CREDS_REGEX: LazyLock<Regex> =
    LazyLock::new(|| Regex::new(r"(https?://)([^/\s:@]+:[^/\s@]+)@").unwrap());

static SHELL_KNOWN_TOKEN_REGEX: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(r"\b(?:ghp|gho|ghu|ghs|ghr|github_pat|glpat|sk|xoxb|xoxp|AKIA)[A-Za-z0-9_-]{12,}\b")
        .unwrap()
});

pub fn redact_command_line(raw: &str) -> String {
    let step1 = FLAG_SPACE_REGEX.replace_all(raw, |caps: &regex::Captures<'_>| {
        format!("{} {}", &caps[1], REDACTED_PLACEHOLDER)
    });
    let step2 = FLAG_EQUALS_REGEX.replace_all(&step1, |caps: &regex::Captures<'_>| {
        format!("{}{}", &caps[1], REDACTED_PLACEHOLDER)
    });
    JWT_REGEX
        .replace_all(&step2, REDACTED_PLACEHOLDER)
        .into_owned()
}

pub fn redact_shell_line(raw: &str) -> String {
    let step1 = redact_command_line(raw);
    let step2 = SHELL_SINGLE_DASH_SECRET_REGEX.replace_all(&step1, |caps: &regex::Captures<'_>| {
        format!("{} {}", &caps[1], REDACTED_PLACEHOLDER)
    });
    let step3 = SHELL_ASSIGN_SECRET_REGEX.replace_all(&step2, |caps: &regex::Captures<'_>| {
        format!("{}{}", &caps[1], REDACTED_PLACEHOLDER)
    });
    let step4 = SHELL_AUTH_HEADER_REGEX.replace_all(&step3, |caps: &regex::Captures<'_>| {
        format!("{} {}", &caps[1], REDACTED_PLACEHOLDER)
    });
    let step5 = SHELL_SECURE_STRING_REGEX.replace_all(&step4, |caps: &regex::Captures<'_>| {
        format!("{}{}", &caps[1], REDACTED_PLACEHOLDER)
    });
    let step6 = SHELL_URL_CREDS_REGEX.replace_all(&step5, |caps: &regex::Captures<'_>| {
        format!("{}{}@", &caps[1], REDACTED_PLACEHOLDER)
    });
    SHELL_KNOWN_TOKEN_REGEX
        .replace_all(&step6, REDACTED_PLACEHOLDER)
        .into_owned()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn redacts_minecraft_access_token_and_identifiers() {
        let raw = r#"javaw.exe -Xmx4G -Dfabric.addMods=C:\mods\a.jar -javaagent:C:\agent.jar net.minecraft.client.main.Main --username Steve --version 1.21.4 --gameDir C:\Users\User\AppData\Roaming\.minecraft --accessToken eyJhbGciOiJIUzI1NiIsInR5cCI6IkpXVCJ9.eyJzdWIiOiIxMjM0NTY3ODkwIn0.SflKxwRJSMeKKF2QT4fwpMeJf36POk6yJV_adQssw5c --clientId Y2xpZW50LWlk --xuid 2535412345678901 --userType msa"#;
        let clean = redact_command_line(raw);

        assert!(!clean.contains("eyJhbGci"));
        assert!(!clean.contains("Y2xpZW50LWlk"));
        assert!(!clean.contains("2535412345678901"));
        assert!(clean.contains("--accessToken [REDACTED]"));
        assert!(clean.contains("--clientId [REDACTED]"));
        assert!(clean.contains("--xuid [REDACTED]"));
        assert!(clean.contains("--username Steve"));
        assert!(clean.contains("-Dfabric.addMods=C:\\mods\\a.jar"));
        assert!(clean.contains("-javaagent:C:\\agent.jar"));
        assert!(clean.contains("--gameDir C:\\Users\\User\\AppData\\Roaming\\.minecraft"));
    }

    #[test]
    fn redacts_equals_and_quoted_secrets_and_jvm_properties() {
        let raw = r#"java -Dhttps.proxyPassword="super secret 123" -Djavax.net.ssl.keyStorePassword=changeit --accessToken=tok_live_abc123 -XX:+DisableAttachMechanism"#;
        let clean = redact_command_line(raw);

        assert!(!clean.contains("super secret 123"));
        assert!(!clean.contains("changeit"));
        assert!(!clean.contains("tok_live_abc123"));
        assert!(clean.contains("-Dhttps.proxyPassword=[REDACTED]"));
        assert!(clean.contains("-Djavax.net.ssl.keyStorePassword=[REDACTED]"));
        assert!(clean.contains("--accessToken=[REDACTED]"));
        assert!(clean.contains("-XX:+DisableAttachMechanism"));
    }

    #[test]
    fn redacts_unknown_flag_containing_raw_jwt() {
        let raw = "javaw.exe --customLauncherSession eyJhbGciOiJSUzI1NiJ9.eyJ1c2VyIjoiYWJjZGVmZ2gifQ.c2lnbmF0dXJlMTIzNDU2";
        assert_eq!(
            redact_command_line(raw),
            "javaw.exe --customLauncherSession [REDACTED]"
        );
    }

    #[test]
    fn redacts_generic_token_secret_password_flags() {
        let raw = "javaw.exe --canaryToken abc_canary_999 --lunarSecret top_secret_val --proxyPassword mypass --username Player1";
        let clean = redact_command_line(raw);
        assert!(!clean.contains("abc_canary_999"));
        assert!(!clean.contains("top_secret_val"));
        assert!(!clean.contains("mypass"));
        assert!(clean.contains("--canaryToken [REDACTED]"));
        assert!(clean.contains("--lunarSecret [REDACTED]"));
        assert!(clean.contains("--proxyPassword [REDACTED]"));
        assert!(clean.contains("--username Player1"));
    }

    #[test]
    fn blocks_sensitive_files_and_browser_directories() {
        let forbidden = [
            r"C:\Users\Player\AppData\Roaming\.minecraft\_IAS_ACCOUNTS",
            r"C:\Users\Player\AppData\Roaming\.minecraft\_IAS_ACCOUNTS.json",
            r"C:\Users\Player\AppData\Roaming\.minecraft\launcher_accounts.json",
            r"C:\Users\Player\AppData\Roaming\.minecraft\launcher_profiles.json",
            r"C:\Users\Player\AppData\Roaming\.minecraft\servers.dat",
            r"C:\Users\Player\AppData\Roaming\.minecraft\config\ias.json",
            r"C:\Users\Player\AppData\Roaming\PrismLauncher\accounts.json",
            r"C:\Users\Player\AppData\Roaming\ModrinthApp\app.db",
            r"C:\Users\Player\AppData\Local\Google\Chrome\User Data\Default\Login Data",
            r"C:\Users\Player\AppData\Roaming\Discord\Local Storage\leveldb\000005.ldb",
            "/home/player/.mozilla/firefox/profile.default/logins.json",
            "/home/player/.ssh/id_ed25519",
        ];

        for p in forbidden {
            assert!(is_forbidden_path(Path::new(p)), "should block: {p}");
            assert!(assert_safe_read_path(Path::new(p)).is_err());
        }
    }

    #[test]
    fn allows_legitimate_mods_and_logs() {
        let allowed = [
            r"C:\Users\Player\AppData\Roaming\.minecraft\mods\ReAuth-1.21-4.0.7.jar",
            r"C:\Users\Player\AppData\Roaming\.minecraft\mods\sodium-fabric-0.6.0.jar",
            r"C:\Users\Player\AppData\Roaming\.minecraft\logs\latest.log",
            r"C:\Users\Player\AppData\Roaming\.minecraft\logs\2026-12-13-1.log.gz",
            r"C:\Users\Player\AppData\Roaming\.minecraft\options.txt",
            "/home/player/.minecraft/resourcepacks/PvPPack.zip",
        ];

        for p in allowed {
            assert!(!is_forbidden_path(Path::new(p)), "should allow: {p}");
            assert!(assert_safe_read_path(Path::new(p)).is_ok());
        }
    }

    #[test]
    fn redacts_powershell_secrets_and_tokens() {
        let cases = [
            (
                r#"$env:API_TOKEN = "secret_tok_999""#,
                "secret_tok_999",
            ),
            (
                r#"Invoke-RestMethod -Headers @{Authorization="Bearer abcdef1234567890"}"#,
                "abcdef1234567890",
            ),
            (
                r#"ConvertTo-SecureString "MySuperPass123" -AsPlainText -Force"#,
                "MySuperPass123",
            ),
            (
                r#"git clone https://user:ghp_1234567890abcdef1234@github.com/org/repo.git"#,
                "ghp_1234567890abcdef1234",
            ),
            (
                r#"ssh-tool -Password mypass123 host"#,
                "mypass123",
            ),
        ];

        for (raw, secret) in cases {
            let clean = redact_shell_line(raw);
            assert!(!clean.contains(secret), "leaked secret in: {clean}");
            assert!(clean.contains(REDACTED_PLACEHOLDER));
        }
    }
}
