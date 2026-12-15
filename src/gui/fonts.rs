use std::fs;
use std::path::PathBuf;
use std::sync::Arc;

use eframe::egui::{self, FontData, FontDefinitions, FontFamily};

pub const FONT_UI_BOLD: &str = "ui_bold";
pub const FONT_MONO_BOLD: &str = "mono_bold";

/// Configures Polish-capable sans-serif and monospace fonts from the host OS,
/// keeping egui's built-in `default_fonts` as guaranteed offline fallbacks.
pub fn configure_fonts(ctx: &egui::Context) {
    let mut fonts = FontDefinitions::default();

    let default_prop = fonts
        .families
        .get(&FontFamily::Proportional)
        .cloned()
        .unwrap_or_default();
    let default_mono = fonts
        .families
        .get(&FontFamily::Monospace)
        .cloned()
        .unwrap_or_default();

    let mut ui_bold_chain = default_prop.clone();
    let mut mono_bold_chain = default_mono.clone();

    if let Some(bytes) = load_first_existing(&ui_regular_candidates()) {
        fonts.font_data.insert(
            "sys_ui_regular".to_owned(),
            Arc::new(FontData::from_owned(bytes)),
        );
        fonts
            .families
            .entry(FontFamily::Proportional)
            .or_default()
            .insert(0, "sys_ui_regular".to_owned());
        ui_bold_chain.insert(0, "sys_ui_regular".to_owned());
    }

    if let Some(bytes) = load_first_existing(&ui_bold_candidates()) {
        fonts.font_data.insert(
            "sys_ui_bold".to_owned(),
            Arc::new(FontData::from_owned(bytes)),
        );
        ui_bold_chain.insert(0, "sys_ui_bold".to_owned());
    }

    if let Some(bytes) = load_first_existing(&mono_regular_candidates()) {
        fonts.font_data.insert(
            "sys_mono_regular".to_owned(),
            Arc::new(FontData::from_owned(bytes)),
        );
        fonts
            .families
            .entry(FontFamily::Monospace)
            .or_default()
            .insert(0, "sys_mono_regular".to_owned());
        mono_bold_chain.insert(0, "sys_mono_regular".to_owned());
    }

    if let Some(bytes) = load_first_existing(&mono_bold_candidates()) {
        fonts.font_data.insert(
            "sys_mono_bold".to_owned(),
            Arc::new(FontData::from_owned(bytes)),
        );
        mono_bold_chain.insert(0, "sys_mono_bold".to_owned());
    }

    fonts
        .families
        .insert(FontFamily::Name(Arc::from(FONT_UI_BOLD)), ui_bold_chain);
    fonts
        .families
        .insert(FontFamily::Name(Arc::from(FONT_MONO_BOLD)), mono_bold_chain);

    ctx.set_fonts(fonts);
}

pub fn bold_family() -> FontFamily {
    FontFamily::Name(Arc::from(FONT_UI_BOLD))
}

pub fn mono_bold_family() -> FontFamily {
    FontFamily::Name(Arc::from(FONT_MONO_BOLD))
}

fn load_first_existing(candidates: &[PathBuf]) -> Option<Vec<u8>> {
    for path in candidates {
        if let Ok(bytes) = fs::read(path)
            && !bytes.is_empty()
        {
            return Some(bytes);
        }
    }
    None
}

#[cfg(target_os = "windows")]
fn windows_fonts_dir() -> PathBuf {
    std::env::var_os("WINDIR")
        .map(PathBuf::from)
        .unwrap_or_else(|| PathBuf::from(r"C:\Windows"))
        .join("Fonts")
}

#[cfg(target_os = "windows")]
fn ui_regular_candidates() -> Vec<PathBuf> {
    let dir = windows_fonts_dir();
    vec![dir.join("segoeui.ttf"), dir.join("arial.ttf")]
}

#[cfg(target_os = "windows")]
fn ui_bold_candidates() -> Vec<PathBuf> {
    let dir = windows_fonts_dir();
    vec![dir.join("segoeuib.ttf"), dir.join("arialbd.ttf")]
}

#[cfg(target_os = "windows")]
fn mono_regular_candidates() -> Vec<PathBuf> {
    let dir = windows_fonts_dir();
    vec![dir.join("CascadiaMono.ttf"), dir.join("consola.ttf")]
}

#[cfg(target_os = "windows")]
fn mono_bold_candidates() -> Vec<PathBuf> {
    let dir = windows_fonts_dir();
    // Consolas Bold is a static bold TTF available on all Windows 10/11 systems.
    vec![
        dir.join("CascadiaMono-Bold.ttf"),
        dir.join("consolab.ttf"),
        dir.join("CascadiaMono.ttf"),
        dir.join("consola.ttf"),
    ]
}

#[cfg(target_os = "linux")]
fn ui_regular_candidates() -> Vec<PathBuf> {
    [
        "/usr/share/fonts/truetype/inter/Inter-Regular.ttf",
        "/usr/share/fonts/opentype/inter/Inter-Regular.otf",
        "/usr/share/fonts/inter/Inter-Regular.ttf",
        "/usr/share/fonts/truetype/noto/NotoSans-Regular.ttf",
        "/usr/share/fonts/noto/NotoSans-Regular.ttf",
        "/usr/share/fonts/google-noto/NotoSans-Regular.ttf",
        "/usr/share/fonts/truetype/ubuntu/Ubuntu-R.ttf",
        "/usr/share/fonts/ubuntu/Ubuntu-R.ttf",
        "/usr/share/fonts/truetype/dejavu/DejaVuSans.ttf",
        "/usr/share/fonts/TTF/DejaVuSans.ttf",
        "/usr/share/fonts/dejavu/DejaVuSans.ttf",
        "/usr/share/fonts/truetype/liberation/LiberationSans-Regular.ttf",
    ]
    .into_iter()
    .map(PathBuf::from)
    .collect()
}

#[cfg(target_os = "linux")]
fn ui_bold_candidates() -> Vec<PathBuf> {
    [
        "/usr/share/fonts/truetype/inter/Inter-Bold.ttf",
        "/usr/share/fonts/opentype/inter/Inter-Bold.otf",
        "/usr/share/fonts/inter/Inter-Bold.ttf",
        "/usr/share/fonts/truetype/noto/NotoSans-Bold.ttf",
        "/usr/share/fonts/noto/NotoSans-Bold.ttf",
        "/usr/share/fonts/google-noto/NotoSans-Bold.ttf",
        "/usr/share/fonts/truetype/ubuntu/Ubuntu-B.ttf",
        "/usr/share/fonts/ubuntu/Ubuntu-B.ttf",
        "/usr/share/fonts/truetype/dejavu/DejaVuSans-Bold.ttf",
        "/usr/share/fonts/TTF/DejaVuSans-Bold.ttf",
        "/usr/share/fonts/dejavu/DejaVuSans-Bold.ttf",
        "/usr/share/fonts/truetype/liberation/LiberationSans-Bold.ttf",
    ]
    .into_iter()
    .map(PathBuf::from)
    .collect()
}

#[cfg(target_os = "linux")]
fn mono_regular_candidates() -> Vec<PathBuf> {
    [
        "/usr/share/fonts/truetype/jetbrains-mono/JetBrainsMono-Regular.ttf",
        "/usr/share/fonts/TTF/JetBrainsMono-Regular.ttf",
        "/usr/share/fonts/truetype/noto/NotoSansMono-Regular.ttf",
        "/usr/share/fonts/noto/NotoSansMono-Regular.ttf",
        "/usr/share/fonts/truetype/ubuntu/UbuntuMono-R.ttf",
        "/usr/share/fonts/truetype/dejavu/DejaVuSansMono.ttf",
        "/usr/share/fonts/TTF/DejaVuSansMono.ttf",
        "/usr/share/fonts/dejavu/DejaVuSansMono.ttf",
        "/usr/share/fonts/truetype/liberation/LiberationMono-Regular.ttf",
    ]
    .into_iter()
    .map(PathBuf::from)
    .collect()
}

#[cfg(target_os = "linux")]
fn mono_bold_candidates() -> Vec<PathBuf> {
    [
        "/usr/share/fonts/truetype/jetbrains-mono/JetBrainsMono-Bold.ttf",
        "/usr/share/fonts/TTF/JetBrainsMono-Bold.ttf",
        "/usr/share/fonts/truetype/noto/NotoSansMono-Bold.ttf",
        "/usr/share/fonts/noto/NotoSansMono-Bold.ttf",
        "/usr/share/fonts/truetype/ubuntu/UbuntuMono-B.ttf",
        "/usr/share/fonts/truetype/dejavu/DejaVuSansMono-Bold.ttf",
        "/usr/share/fonts/TTF/DejaVuSansMono-Bold.ttf",
        "/usr/share/fonts/dejavu/DejaVuSansMono-Bold.ttf",
        "/usr/share/fonts/truetype/liberation/LiberationMono-Bold.ttf",
    ]
    .into_iter()
    .map(PathBuf::from)
    .collect()
}

#[cfg(not(any(target_os = "windows", target_os = "linux")))]
fn ui_regular_candidates() -> Vec<PathBuf> {
    Vec::new()
}

#[cfg(not(any(target_os = "windows", target_os = "linux")))]
fn ui_bold_candidates() -> Vec<PathBuf> {
    Vec::new()
}

#[cfg(not(any(target_os = "windows", target_os = "linux")))]
fn mono_regular_candidates() -> Vec<PathBuf> {
    Vec::new()
}

#[cfg(not(any(target_os = "windows", target_os = "linux")))]
fn mono_bold_candidates() -> Vec<PathBuf> {
    Vec::new()
}
