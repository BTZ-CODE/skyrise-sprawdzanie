use std::path::PathBuf;

use clap::Parser;

#[derive(Debug, Clone, Parser)]
#[command(
    name = "skyrise-sprawdzanie",
    version,
    about = "Skaner do sprawdzania kurewek na cheatach"
)]
pub struct Cli {
    #[arg(long, help = "Uruchom w trybie konsolowym (CLI)")]
    pub cli: bool,

    #[arg(
        short,
        long,
        value_name = "PIN",
        help = "PIN z discorda (np. XXXX-XXXX)"
    )]
    pub pin: Option<String>,

    #[arg(long, help = "Zapisz raport lokalnie")]
    pub dry_run: bool,

    #[arg(long, value_name = "DOMAIN", help = "Domena serwera (dla --dry-run)")]
    pub target: Option<String>,

    #[arg(long, help = "Zapisz lokalną kopię wysłanego raportu")]
    pub save_copy: bool,

    #[arg(
        short,
        long,
        value_name = "PATH",
        default_value = "triage_report.json",
        help = "Output --dry-run / --save-copy"
    )]
    pub output: PathBuf,

    #[arg(
        long,
        env = "MC_TRIAGE_API_URL",
        help = "Adres API (nadpisuje wbudowany)"
    )]
    pub api_url: Option<String>,
}

impl Cli {
    pub fn normalize_pin(raw: &str) -> String {
        raw.chars()
            .filter(|c| c.is_ascii_alphanumeric())
            .map(|c| c.to_ascii_uppercase())
            .collect()
    }

    pub fn resolved_api_url(&self) -> Option<String> {
        self.api_url
            .as_deref()
            .or(option_env!("MC_TRIAGE_API_URL"))
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .map(ToOwned::to_owned)
    }

    pub fn is_interactive(&self) -> bool {
        self.pin.is_none() && !self.dry_run
    }

    pub fn should_run_cli(&self) -> bool {
        self.cli || self.dry_run || self.pin.is_some()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn normalizes_pin_format() {
        assert_eq!(Cli::normalize_pin(" k7m2-9x4q "), "K7M29X4Q");
        assert_eq!(Cli::normalize_pin("ABCD1234"), "ABCD1234");
    }

    #[test]
    fn parses_dry_run_flags() {
        let cli = Cli::try_parse_from([
            "mc-triage-client",
            "--dry-run",
            "--target",
            "skyrise.gg",
            "--output",
            "out.json",
        ])
        .unwrap();
        assert!(cli.dry_run);
        assert!(!cli.is_interactive());
        assert_eq!(cli.target.as_deref(), Some("skyrise.gg"));
        assert_eq!(cli.output, PathBuf::from("out.json"));
    }

    #[test]
    fn detects_interactive_mode_when_no_pin_and_no_dry_run() {
        let cli = Cli::try_parse_from(["mc-triage-client"]).unwrap();
        assert!(cli.is_interactive());
        assert!(!cli.should_run_cli());
    }

    #[test]
    fn parses_cli_fallback_flag() {
        let cli = Cli::try_parse_from(["mc-triage-client", "--cli"]).unwrap();
        assert!(cli.cli);
        assert!(cli.should_run_cli());
        assert!(cli.is_interactive());
    }
}
