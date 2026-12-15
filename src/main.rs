#![cfg_attr(
    all(target_os = "windows", not(debug_assertions)),
    windows_subsystem = "windows"
)]

use std::process::ExitCode;

use clap::Parser;
use skyrise_sprawdzanie::cli::Cli;

fn main() -> ExitCode {
    #[cfg(target_os = "windows")]
    if raw_args_need_console() {
        ensure_windows_console();
    }

    let cli = Cli::parse();

    if cli.should_run_cli() {
        #[cfg(target_os = "windows")]
        ensure_windows_console();
        return run_cli_mode(cli);
    }

    match skyrise_sprawdzanie::gui::run_gui(&cli) {
        Ok(()) => ExitCode::SUCCESS,
        Err(err) => {
            #[cfg(target_os = "windows")]
            ensure_windows_console();
            eprintln!(
                "Nie udało się uruchomić GUI ({err}). Automatyczne przejście do trybu --cli..."
            );
            run_cli_mode(cli)
        }
    }
}

fn run_cli_mode(cli: Cli) -> ExitCode {
    let rt = match tokio::runtime::Builder::new_multi_thread()
        .enable_all()
        .build()
    {
        Ok(rt) => rt,
        Err(err) => {
            eprintln!("Błąd: nie udało się zainicjować runtime Tokio: {err}");
            return ExitCode::FAILURE;
        }
    };

    let (result, interactive) = rt.block_on(skyrise_sprawdzanie::run_cli_with_args(cli));
    let code = match result {
        Ok(()) => ExitCode::SUCCESS,
        Err(err) => {
            eprintln!("Błąd: {err}");
            ExitCode::FAILURE
        }
    };

    if interactive {
        skyrise_sprawdzanie::wait_for_enter();
    }

    code
}

#[cfg(target_os = "windows")]
fn raw_args_need_console() -> bool {
    std::env::args_os().skip(1).any(|arg| {
        matches!(
            arg.to_str(),
            Some("--cli" | "--dry-run" | "--pin" | "-p" | "-h" | "--help" | "-V" | "--version")
        )
    })
}

#[cfg(target_os = "windows")]
fn ensure_windows_console() {
    use windows::Win32::System::Console::{ATTACH_PARENT_PROCESS, AllocConsole, AttachConsole};

    // SAFETY: Standard Win32 console attachment for GUI-subsystem binaries running in CLI mode.
    unsafe {
        if AttachConsole(ATTACH_PARENT_PROCESS).is_err() {
            let _ = AllocConsole();
        }
    }
}
