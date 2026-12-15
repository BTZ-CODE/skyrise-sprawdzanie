use std::path::PathBuf;
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::mpsc::{self, Receiver, Sender};
use std::thread;

use eframe::egui;

use crate::api::{self, ApiClient, ApiError};
use crate::platform;
use crate::schema::{CLIENT_VERSION, PrivilegeLevel, SCHEMA_VERSION, SessionInitRequest};

pub const TOTAL_SCAN_STEPS: u8 = 9;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum UiErrorKind {
    InvalidPin,
    NoMinecraft,
    Network,
    ElevationRequired,
    UpgradeRequired,
    RateLimited,
    Server,
    Other,
}

impl UiErrorKind {
    pub fn title_pl(self) -> &'static str {
        match self {
            Self::InvalidPin => "Nieprawidłowy PIN",
            Self::NoMinecraft => "Nie znaleziono Minecrafta",
            Self::Network => "Brak połączenia z serwerem",
            Self::ElevationRequired => "Wymagane uprawnienia administratora",
            Self::UpgradeRequired => "Wymagana aktualizacja",
            Self::RateLimited => "Zbyt wiele prób",
            Self::Server => "Błąd serwera",
            Self::Other => "Błąd skanowania",
        }
    }
}

#[derive(Debug, Clone)]
pub enum UiEvent {
    Progress {
        step: u8,
        total: u8,
        stage_pl: String,
    },
    Success {
        receipt_id: String,
    },
    Error {
        kind: UiErrorKind,
        message_pl: String,
    },
}

#[derive(Debug, Clone)]
pub struct GuiLaunchConfig {
    pub api_url: Option<String>,
    pub save_copy: bool,
    pub output: PathBuf,
}

pub struct ScanHandle {
    pub rx: Receiver<UiEvent>,
    pub cancel: Arc<AtomicBool>,
}

/// Spawns the scan & upload pipeline on a dedicated background `std::thread`.
/// Communicates progress, success, and errors via `mpsc::channel<UiEvent>` and triggers
/// `ctx.request_repaint()` after every event.
pub fn spawn_scan_worker(
    pin_sanitized: String,
    config: GuiLaunchConfig,
    ctx: egui::Context,
) -> ScanHandle {
    let (tx, rx) = mpsc::channel();
    let cancel = Arc::new(AtomicBool::new(false));
    let cancel_worker = Arc::clone(&cancel);

    thread::spawn(move || {
        run_worker(pin_sanitized, config, tx, cancel_worker, ctx);
    });

    ScanHandle { rx, cancel }
}

fn send_event(tx: &Sender<UiEvent>, ctx: &egui::Context, event: UiEvent) {
    let _ = tx.send(event);
    ctx.request_repaint();
}

fn run_worker(
    pin_sanitized: String,
    config: GuiLaunchConfig,
    tx: Sender<UiEvent>,
    cancel: Arc<AtomicBool>,
    ctx: egui::Context,
) {
    let Some(api_url) = config.api_url.filter(|s| !s.trim().is_empty()) else {
        send_event(
            &tx,
            &ctx,
            UiEvent::Error {
                kind: UiErrorKind::Other,
                message_pl:
                    "Brak skonfigurowanego adresu API (ustaw MC_TRIAGE_API_URL lub parametr --api-url)."
                        .to_owned(),
            },
        );
        return;
    };

    let rt = match tokio::runtime::Builder::new_multi_thread()
        .enable_all()
        .build()
    {
        Ok(rt) => rt,
        Err(err) => {
            send_event(
                &tx,
                &ctx,
                UiEvent::Error {
                    kind: UiErrorKind::Other,
                    message_pl: format!(
                        "Nie udało się uruchomić środowiska asynchronicznego: {err}"
                    ),
                },
            );
            return;
        }
    };

    rt.block_on(async move {
        if cancel.load(Ordering::Relaxed) {
            return;
        }

        send_event(
            &tx,
            &ctx,
            UiEvent::Progress {
                step: 1,
                total: TOTAL_SCAN_STEPS,
                stage_pl: "Łączenie z serwerem i weryfikacja PIN-u...".to_owned(),
            },
        );

        let client = match ApiClient::new(&api_url) {
            Ok(c) => c,
            Err(err) => {
                send_event(&tx, &ctx, map_api_error(err));
                return;
            }
        };

        let self_sha256 = api::compute_self_sha256();
        let init = match client
            .init_session(&SessionInitRequest {
                pin: pin_sanitized,
                client_version: CLIENT_VERSION.to_owned(),
                schema_version: SCHEMA_VERSION.to_owned(),
                os: std::env::consts::OS.to_owned(),
                arch: std::env::consts::ARCH.to_owned(),
                client_self_sha256: self_sha256.clone(),
            })
            .await
        {
            Ok(resp) => resp,
            Err(err) => {
                send_event(&tx, &ctx, map_api_error(err));
                return;
            }
        };

        if cancel.load(Ordering::Relaxed) {
            return;
        }

        if init.config.require_elevation && platform::privilege_level() != PrivilegeLevel::Elevated
        {
            send_event(
                &tx,
                &ctx,
                UiEvent::Error {
                    kind: UiErrorKind::ElevationRequired,
                    message_pl:
                        "Skanowanie wymaga uprawnień administratora. Uruchom aplikację ponownie jako administrator."
                            .to_owned(),
                },
            );
            return;
        }

        let mut report = crate::collect_report_with_progress(
            Some(init.config.target_domain.clone()),
            false,
            init.config.enable_jcmd,
            Some(init.session_id.clone()),
            Some(init.challenge_nonce.clone()),
            |step, _sub_total, stage_pl| {
                if !cancel.load(Ordering::Relaxed) {
                    send_event(
                        &tx,
                        &ctx,
                        UiEvent::Progress {
                            step: step.saturating_add(1),
                            total: TOTAL_SCAN_STEPS,
                            stage_pl: stage_pl.to_owned(),
                        },
                    );
                }
            },
        )
        .await;

        if cancel.load(Ordering::Relaxed) {
            return;
        }

        report.client_meta.client_self_sha256 = self_sha256;

        if config.save_copy
            && let Err(err) = crate::write_report_to_disk(&config.output, &report)
        {
            send_event(
                &tx,
                &ctx,
                UiEvent::Error {
                    kind: UiErrorKind::Other,
                    message_pl: format!("Nie udało się zapisać lokalnej kopii raportu: {err}"),
                },
            );
            return;
        }

        send_event(
            &tx,
            &ctx,
            UiEvent::Progress {
                step: TOTAL_SCAN_STEPS,
                total: TOTAL_SCAN_STEPS,
                stage_pl: "Wysyłanie raportu...".to_owned(),
            },
        );

        match client
            .submit_report(
                &init.upload_token,
                &report,
                init.config.max_uncompressed_bytes,
            )
            .await
        {
            Ok(ack) => {
                if !cancel.load(Ordering::Relaxed) {
                    send_event(
                        &tx,
                        &ctx,
                        UiEvent::Success {
                            receipt_id: ack.receipt_id,
                        },
                    );
                }
            }
            Err(err) => {
                if !cancel.load(Ordering::Relaxed) {
                    send_event(&tx, &ctx, map_api_error(err));
                }
            }
        }
    });
}

fn map_api_error(err: ApiError) -> UiEvent {
    match err {
        ApiError::InvalidPin => UiEvent::Error {
            kind: UiErrorKind::InvalidPin,
            message_pl: "Nieprawidłowy lub wygasły PIN".to_owned(),
        },
        ApiError::Transport(_) | ApiError::ClientBuild(_) => UiEvent::Error {
            kind: UiErrorKind::Network,
            message_pl:
                "Nie udało się połączyć z serwerem SkyRise. Sprawdź połączenie z internetem i spróbuj ponownie."
                    .to_owned(),
        },
        ApiError::UpgradeRequired { url } => UiEvent::Error {
            kind: UiErrorKind::UpgradeRequired,
            message_pl: format!("Dostępna jest nowa wersja klienta. Pobierz aktualizację: {url}"),
        },
        ApiError::RateLimited => UiEvent::Error {
            kind: UiErrorKind::RateLimited,
            message_pl: "Zbyt wiele prób w krótkim czasie. Odczekaj chwilę i spróbuj ponownie."
                .to_owned(),
        },
        ApiError::InvalidToken => UiEvent::Error {
            kind: UiErrorKind::Server,
            message_pl: "Sesja skanowania wygasła przed wysłaniem raportu. Wygeneruj nowy PIN."
                .to_owned(),
        },
        ApiError::ReportTooLarge { .. } | ApiError::ServerRejectedSize => UiEvent::Error {
            kind: UiErrorKind::Server,
            message_pl: "Wygenerowany raport przekroczył maksymalny rozmiar akceptowany przez serwer."
                .to_owned(),
        },
        ApiError::Encode(msg) => UiEvent::Error {
            kind: UiErrorKind::Other,
            message_pl: format!("Błąd pakowania raportu: {msg}"),
        },
        ApiError::Server { status, message } => UiEvent::Error {
            kind: UiErrorKind::Server,
            message_pl: format!("Serwer zwrócił błąd (HTTP {status}): {message}"),
        },
    }
}
