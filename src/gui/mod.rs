pub mod pin;

mod app;
mod fonts;
mod style;
mod worker;

use eframe::egui;

use crate::cli::Cli;

pub use worker::{GuiLaunchConfig, UiErrorKind, UiEvent};

use app::SkyriseApp;
use style::{WINDOW_HEIGHT, WINDOW_WIDTH};

const APP_ICON_PNG: &[u8] = include_bytes!("../../assets/icon.png");

fn load_window_icon() -> Option<egui::IconData> {
    eframe::icon_data::from_png_bytes(APP_ICON_PNG).ok()
}

/// Determines whether transparent rounded corners are safe on the current OS/display server.
/// Windows and Linux Wayland support alpha-composited frameless windows cleanly; on Linux X11
/// (which may run without a compositor) we fall back to an opaque Deep Sapphire background to
/// avoid black corner artifacts.
fn should_use_transparent_window() -> bool {
    #[cfg(target_os = "windows")]
    {
        true
    }
    #[cfg(target_os = "linux")]
    {
        std::env::var_os("WAYLAND_DISPLAY").is_some()
    }
    #[cfg(not(any(target_os = "windows", target_os = "linux")))]
    {
        true
    }
}

/// Launches the frameless Deep Sapphire native GUI (`eframe` + `glow`).
/// Returns `Err` if a graphical session cannot be initialized so the caller can
/// automatically fall back to `--cli` mode without crashing.
pub fn run_gui(cli: &Cli) -> Result<(), String> {
    #[cfg(target_os = "linux")]
    if std::env::var_os("DISPLAY").is_none() && std::env::var_os("WAYLAND_DISPLAY").is_none() {
        return Err("brak aktywnej sesji graficznej (DISPLAY / WAYLAND_DISPLAY)".to_owned());
    }

    let config = GuiLaunchConfig {
        api_url: cli.resolved_api_url(),
        save_copy: cli.save_copy,
        output: cli.output.clone(),
    };

    let transparent = should_use_transparent_window();
    let window_size = [WINDOW_WIDTH, WINDOW_HEIGHT];

    let mut viewport = egui::ViewportBuilder::default()
        .with_title("SKYRISE")
        .with_inner_size(window_size)
        .with_min_inner_size(window_size)
        .with_max_inner_size(window_size)
        .with_resizable(false)
        .with_maximize_button(false)
        .with_decorations(false)
        .with_transparent(transparent);

    if let Some(icon) = load_window_icon() {
        viewport = viewport.with_icon(icon);
    }

    let native_options = eframe::NativeOptions {
        renderer: eframe::Renderer::Glow,
        centered: true,
        dithering: true,
        viewport,
        ..Default::default()
    };

    eframe::run_native(
        "SKYRISE",
        native_options,
        Box::new(move |cc| Ok(Box::new(SkyriseApp::new(cc, config, transparent)))),
    )
    .map_err(|err| err.to_string())
}

#[cfg(test)]
mod tests {
    use super::load_window_icon;

    #[test]
    fn embedded_window_icon_decodes_as_256px_rgba() {
        let icon = load_window_icon().expect("embedded icon.png should decode");
        assert_eq!(icon.width, 256);
        assert_eq!(icon.height, 256);
        assert_eq!(icon.rgba.len(), 256 * 256 * 4);
    }
}
