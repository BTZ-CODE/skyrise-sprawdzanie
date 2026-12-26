use std::sync::atomic::Ordering;
use std::time::{Duration, Instant};

use eframe::egui::{
    self, Align, Align2, Color32, CornerRadius, CursorIcon, FontFamily, FontId, Id, Key, Margin,
    PointerButton, Pos2, Rect, RichText, Sense, Stroke, StrokeKind, TextEdit, TextureHandle, Ui,
    UiBuilder, Vec2, ViewportCommand,
    text::{CCursor, CCursorRange},
};

use crate::schema::CLIENT_VERSION;

use super::fonts;
use super::pin;
use super::style::{self, TITLEBAR_HEIGHT, WINDOW_ROUNDING};
use super::worker::{
    GuiLaunchConfig, ScanHandle, TOTAL_SCAN_STEPS, UiErrorKind, UiEvent, spawn_scan_worker,
};

const COPY_FEEDBACK_DURATION: Duration = Duration::from_secs(2);
const GITHUB_REPO_URL: &str = "https://github.com/BTZ-CODE/skyrise-sprawdzanie";
const PRIVACY_DOC_URL: &str =
    "https://github.com/BTZ-CODE/skyrise-sprawdzanie/blob/master/PRIVACY.md";

enum Screen {
    PinEntry,
    Scanning(ScanProgressState),
    Success(SuccessState),
    Error(ErrorState),
}

struct ScanProgressState {
    step: u8,
    total: u8,
    stage_pl: String,
    displayed_progress: f32,
    confirm_abort: bool,
    handle: ScanHandle,
}

struct SuccessState {
    receipt_id: String,
    copied_at: Option<Instant>,
}

struct ErrorState {
    kind: UiErrorKind,
    message_pl: String,
}

pub struct SkyriseApp {
    config: GuiLaunchConfig,
    transparent: bool,
    bg_texture: TextureHandle,
    screen: Screen,
    pin_input: String,
    prev_pin_input: String,
    inline_pin_error: Option<String>,
    focus_pin_next_frame: bool,
    allow_close: bool,
}

impl SkyriseApp {
    pub fn new(
        cc: &eframe::CreationContext<'_>,
        config: GuiLaunchConfig,
        transparent: bool,
    ) -> Self {
        fonts::configure_fonts(&cc.egui_ctx);
        style::configure_visuals(&cc.egui_ctx);
        let bg_texture = style::create_background_texture(&cc.egui_ctx, transparent);

        Self {
            config,
            transparent,
            bg_texture,
            screen: Screen::PinEntry,
            pin_input: String::new(),
            prev_pin_input: String::new(),
            inline_pin_error: None,
            focus_pin_next_frame: true,
            allow_close: false,
        }
    }

    fn start_scan(&mut self, ctx: &egui::Context) {
        let sanitized = pin::sanitize_pin(&self.pin_input);
        if sanitized.len() != pin::PIN_RAW_LEN {
            return;
        }
        self.inline_pin_error = None;
        let handle = spawn_scan_worker(sanitized, self.config.clone(), ctx.clone());
        self.screen = Screen::Scanning(ScanProgressState {
            step: 1,
            total: TOTAL_SCAN_STEPS,
            stage_pl: "Łączenie z serwerem i weryfikacja PIN-u...".to_owned(),
            displayed_progress: 0.06,
            confirm_abort: false,
            handle,
        });
        ctx.request_repaint();
    }

    fn poll_worker_events(&mut self, ctx: &egui::Context) {
        let mut next_screen: Option<Screen> = None;
        let mut inline_pin_err: Option<String> = None;

        if let Screen::Scanning(scan) = &mut self.screen {
            while let Ok(event) = scan.handle.rx.try_recv() {
                match event {
                    UiEvent::Progress {
                        step,
                        total,
                        stage_pl,
                    } => {
                        scan.step = step;
                        scan.total = total.max(1);
                        scan.stage_pl = stage_pl;
                    }
                    UiEvent::Success { receipt_id } => {
                        next_screen = Some(Screen::Success(SuccessState {
                            receipt_id,
                            copied_at: None,
                        }));
                        break;
                    }
                    UiEvent::Error { kind, message_pl } => {
                        if kind == UiErrorKind::InvalidPin {
                            inline_pin_err = Some(message_pl);
                            next_screen = Some(Screen::PinEntry);
                        } else {
                            next_screen = Some(Screen::Error(ErrorState { kind, message_pl }));
                        }
                        break;
                    }
                }
            }
        }

        if let Some(screen) = next_screen {
            if let Some(err_msg) = inline_pin_err {
                self.inline_pin_error = Some(err_msg);
                self.focus_pin_next_frame = true;
            }
            self.screen = screen;
            ctx.request_repaint();
        }
    }

    fn handle_close_request(&mut self, ctx: &egui::Context) {
        if let Screen::Scanning(scan) = &mut self.screen {
            scan.confirm_abort = true;
        } else {
            self.allow_close = true;
            ctx.send_viewport_cmd(ViewportCommand::Close);
        }
    }

    fn render_titlebar(&mut self, ui: &mut Ui, ctx: &egui::Context, window_rect: Rect) {
        let bar_rect = Rect::from_min_size(
            window_rect.min,
            Vec2::new(window_rect.width(), TITLEBAR_HEIGHT),
        );

        let btn_size = Vec2::new(30.0, 24.0);
        let close_rect = Rect::from_min_size(
            Pos2::new(
                bar_rect.right() - 10.0 - btn_size.x,
                bar_rect.center().y - btn_size.y * 0.5,
            ),
            btn_size,
        );
        let min_rect = Rect::from_min_size(
            Pos2::new(
                close_rect.left() - 4.0 - btn_size.x,
                bar_rect.center().y - btn_size.y * 0.5,
            ),
            btn_size,
        );
        let drag_rect = Rect::from_min_max(
            bar_rect.min,
            Pos2::new(min_rect.left() - 6.0, bar_rect.bottom()),
        );

        // Drag area
        let drag_resp = ui.interact(drag_rect, Id::new("titlebar_drag"), Sense::click_and_drag());
        if drag_resp.drag_started_by(PointerButton::Primary)
            || (drag_resp.is_pointer_button_down_on() && ctx.input(|i| i.pointer.primary_pressed()))
        {
            ctx.send_viewport_cmd(ViewportCommand::StartDrag);
        }

        let painter = ui.painter();

        // Subtle divider below titlebar
        painter.line_segment(
            [
                Pos2::new(bar_rect.left() + 14.0, bar_rect.bottom()),
                Pos2::new(bar_rect.right() - 14.0, bar_rect.bottom()),
            ],
            Stroke::new(1.0_f32, Color32::from_rgba_unmultiplied(96, 165, 250, 24)),
        );

        // Left branding: tracked SKYRISE + version with clean left margin
        let brand_x = bar_rect.left() + 16.0;
        let brand_end_x = paint_tracked_text(
            painter,
            Pos2::new(brand_x, bar_rect.center().y),
            "SKYRISE",
            FontId::new(12.5, fonts::bold_family()),
            style::TEXT_PRIMARY,
            2.2,
        );

        painter.text(
            Pos2::new(brand_end_x + 7.0, bar_rect.center().y + 0.5),
            Align2::LEFT_CENTER,
            format!("v{CLIENT_VERSION}"),
            FontId::new(10.5, FontFamily::Proportional),
            style::TEXT_MUTED,
        );

        // Minimize button (—)
        let min_resp = ui.interact(min_rect, Id::new("titlebar_minimize"), Sense::click());
        if min_resp.hovered() {
            ctx.set_cursor_icon(CursorIcon::PointingHand);
            painter.rect_filled(
                min_rect,
                CornerRadius::same(7),
                Color32::from_rgba_unmultiplied(148, 163, 184, 34),
            );
        }
        let min_color = if min_resp.hovered() {
            style::TEXT_PRIMARY
        } else {
            style::TEXT_SECONDARY
        };
        painter.line_segment(
            [
                Pos2::new(min_rect.center().x - 5.0, min_rect.center().y + 0.5),
                Pos2::new(min_rect.center().x + 5.0, min_rect.center().y + 0.5),
            ],
            Stroke::new(1.5_f32, min_color),
        );
        if min_resp.clicked() {
            ctx.send_viewport_cmd(ViewportCommand::Minimized(true));
        }

        // Close button (✕) with delicate red hover
        let close_resp = ui.interact(close_rect, Id::new("titlebar_close"), Sense::click());
        if close_resp.hovered() {
            ctx.set_cursor_icon(CursorIcon::PointingHand);
            painter.rect_filled(
                close_rect,
                CornerRadius::same(7),
                Color32::from_rgba_unmultiplied(239, 68, 68, 68),
            );
        }
        let close_color = if close_resp.hovered() {
            Color32::from_rgb(252, 165, 165)
        } else {
            style::TEXT_SECONDARY
        };
        let cx = close_rect.center().x;
        let cy = close_rect.center().y;
        let d = 4.2;
        painter.line_segment(
            [Pos2::new(cx - d, cy - d), Pos2::new(cx + d, cy + d)],
            Stroke::new(1.5_f32, close_color),
        );
        painter.line_segment(
            [Pos2::new(cx + d, cy - d), Pos2::new(cx - d, cy + d)],
            Stroke::new(1.5_f32, close_color),
        );
        if close_resp.clicked() {
            self.handle_close_request(ctx);
        }
    }

    fn render_pin_screen(&mut self, ui: &mut Ui, ctx: &egui::Context, content_rect: Rect) {
        let mut start_requested = false;
        let pin_complete = pin::is_pin_complete(&self.pin_input);
        let has_error = self.inline_pin_error.is_some();

        ui.scope_builder(UiBuilder::new().max_rect(content_rect), |ui| {
            ui.vertical_centered(|ui| {
                ui.add_space(22.0);

                ui.label(
                    RichText::new("WPISZ PIN")
                        .font(FontId::new(22.0, fonts::bold_family()))
                        .color(style::TEXT_PRIMARY),
                );
                ui.add_space(5.0);
                ui.label(
                    RichText::new("Wpisz 8-znakowy kod otrzymany na Discordzie")
                        .font(FontId::new(12.5, FontFamily::Proportional))
                        .color(style::TEXT_SECONDARY),
                );

                ui.add_space(18.0);

                // Large centered 320 x 60 px PIN box
                let box_size = Vec2::new(320.0, 60.0);
                let (box_rect, box_resp) = ui.allocate_exact_size(box_size, Sense::click());
                let pin_id = Id::new("pin_text_input");
                let is_focused = ctx.memory(|m| m.has_focus(pin_id));

                let painter = ui.painter();
                if has_error {
                    painter.rect_filled(
                        box_rect.expand(3.0),
                        CornerRadius::same(14),
                        Color32::from_rgba_unmultiplied(239, 68, 68, 36),
                    );
                } else if is_focused {
                    painter.rect_filled(
                        box_rect.expand(3.0),
                        CornerRadius::same(14),
                        Color32::from_rgba_unmultiplied(56, 189, 248, 34),
                    );
                }

                painter.rect_filled(box_rect, CornerRadius::same(12), style::INPUT_BG);
                let border_color = if has_error {
                    style::ERROR_RED
                } else if is_focused {
                    style::ACCENT_FOCUS
                } else {
                    style::INPUT_BORDER
                };
                painter.rect_stroke(
                    box_rect,
                    CornerRadius::same(12),
                    Stroke::new(1.5_f32, border_color),
                    StrokeKind::Inside,
                );

                if box_resp.hovered() {
                    ctx.set_cursor_icon(CursorIcon::Text);
                }

                // Optically center both placeholder "XXXX-XXXX" and typed PIN vertically &
                // horizontally inside the 320 x 60 px container using actual glyph bounds.
                let pin_font = FontId::new(28.0, fonts::mono_bold_family());
                let sample_galley = ui.painter().layout_no_wrap(
                    "XXXX-XXXX".to_owned(),
                    pin_font.clone(),
                    style::INPUT_PLACEHOLDER,
                );
                let line_h = sample_galley
                    .size()
                    .y
                    .max(ui.fonts_mut(|f| f.row_height(&pin_font)));
                let optical_y_offset = if sample_galley.mesh_bounds.is_finite() {
                    (sample_galley.size().y * 0.5 - sample_galley.mesh_bounds.center().y)
                        .clamp(-8.0, 8.0)
                } else {
                    0.0
                };
                let inner_h = (line_h + 4.0).min(box_rect.height() - 4.0);
                let inner_rect = Rect::from_center_size(
                    Pos2::new(box_rect.center().x, box_rect.center().y + optical_y_offset),
                    Vec2::new(box_rect.width() - 24.0, inner_h),
                );

                let text_output = ui.scope_builder(
                    UiBuilder::new().max_rect(inner_rect).layout(
                        egui::Layout::centered_and_justified(egui::Direction::LeftToRight),
                    ),
                    |ui| {
                        TextEdit::singleline(&mut self.pin_input)
                            .id(pin_id)
                            .frame(false)
                            .horizontal_align(Align::Center)
                            .vertical_align(Align::Center)
                            .font(pin_font.clone())
                            .text_color(style::TEXT_PRIMARY)
                            .hint_text(
                                RichText::new("XXXX-XXXX")
                                    .font(pin_font)
                                    .color(style::INPUT_PLACEHOLDER),
                            )
                            .desired_width(inner_rect.width())
                            .min_size(inner_rect.size())
                            .margin(Margin::ZERO)
                            .show(ui)
                    },
                );
                let mut output = text_output.inner;

                if box_resp.clicked() || self.focus_pin_next_frame {
                    output.response.request_focus();
                    self.focus_pin_next_frame = false;
                }

                // Format, auto-uppercase, hyphenate, and handle Ctrl+V / Backspace-over-hyphen
                if self.pin_input != self.prev_pin_input {
                    self.inline_pin_error = None;
                    let raw_cursor = output
                        .cursor_range
                        .map_or_else(|| self.pin_input.chars().count(), |r| r.primary.index);
                    let backspace_pressed = ctx.input(|i| i.key_pressed(Key::Backspace));
                    let delete_pressed = ctx.input(|i| i.key_pressed(Key::Delete));

                    let (formatted, new_cursor) = pin::apply_pin_edit(
                        &self.prev_pin_input,
                        &self.pin_input,
                        raw_cursor,
                        backspace_pressed,
                        delete_pressed,
                    );
                    self.pin_input = formatted;
                    self.prev_pin_input.clone_from(&self.pin_input);

                    output
                        .state
                        .cursor
                        .set_char_range(Some(CCursorRange::one(CCursor::new(new_cursor))));
                    output.state.store(ctx, pin_id);
                }

                // Inline error directly beneath the PIN box
                ui.add_space(6.0);
                let err_slot = ui
                    .allocate_exact_size(Vec2::new(340.0, 18.0), Sense::hover())
                    .0;
                if let Some(err_msg) = &self.inline_pin_error {
                    ui.painter().text(
                        err_slot.center(),
                        Align2::CENTER_CENTER,
                        err_msg,
                        FontId::new(12.0, FontFamily::Proportional),
                        style::ERROR_SOFT,
                    );
                }

                ui.add_space(6.0);

                // Primary action button (320 x 44 px)
                let btn_resp = style::primary_gradient_button(
                    ui,
                    "Rozpocznij skanowanie",
                    Vec2::new(320.0, 44.0),
                    pin_complete,
                );
                if btn_resp.clicked() {
                    start_requested = true;
                }
            });
        });

        // Press Enter anywhere on PIN screen once 8 chars are entered
        if pin_complete && ctx.input(|i| i.key_pressed(Key::Enter)) {
            start_requested = true;
        }

        // Discreet footer links anchored near bottom
        render_footer_links(ui, ctx, content_rect);

        if start_requested {
            self.start_scan(ctx);
        }
    }

    fn render_scanning_screen(&mut self, ui: &mut Ui, ctx: &egui::Context, content_rect: Rect) {
        let mut abort_confirmed = false;
        let mut cancel_abort = false;

        if let Screen::Scanning(scan) = &mut self.screen {
            let target = (f32::from(scan.step) / f32::from(scan.total.max(1))).clamp(0.06, 0.98);
            let dt = ctx.input(|i| i.unstable_dt).clamp(0.001, 0.1);
            let blend = 1.0 - (-7.5 * dt).exp();
            scan.displayed_progress += (target - scan.displayed_progress) * blend;

            // Keep smooth 60fps animation while scanning
            ctx.request_repaint_after(Duration::from_millis(16));

            let time_secs = ctx.input(|i| i.time);
            let step = scan.step;
            let total = scan.total;
            let stage_text = format!("{step}/{total} • {}", scan.stage_pl);
            let progress = scan.displayed_progress;
            let show_confirm = scan.confirm_abort;

            ui.scope_builder(UiBuilder::new().max_rect(content_rect), |ui| {
                ui.vertical_centered(|ui| {
                    ui.add_space(if show_confirm { 30.0 } else { 62.0 });

                    ui.label(
                        RichText::new("TRWA SKANOWANIE")
                            .font(FontId::new(21.0, fonts::bold_family()))
                            .color(style::TEXT_PRIMARY),
                    );

                    ui.add_space(22.0);

                    let (bar_rect, _) =
                        ui.allocate_exact_size(Vec2::new(320.0, 6.0), Sense::hover());
                    style::paint_progress_bar(ui.painter(), bar_rect, progress, time_secs);

                    ui.add_space(16.0);

                    ui.allocate_ui_with_layout(
                        Vec2::new(380.0, 36.0),
                        egui::Layout::top_down(Align::Center),
                        |ui| {
                            ui.label(
                                RichText::new(stage_text)
                                    .font(FontId::new(13.0, FontFamily::Proportional))
                                    .color(Color32::from_rgb(203, 213, 225)),
                            );
                        },
                    );

                    ui.add_space(4.0);

                    ui.label(
                        RichText::new("Nie zamykaj Minecrafta ani tego okna")
                            .font(FontId::new(12.0, FontFamily::Proportional))
                            .color(style::TEXT_MUTED),
                    );

                    if show_confirm {
                        ui.add_space(20.0);
                        let (card_rect, _) =
                            ui.allocate_exact_size(Vec2::new(350.0, 56.0), Sense::hover());
                        let painter = ui.painter();
                        painter.rect_filled(
                            card_rect,
                            CornerRadius::same(11),
                            Color32::from_rgba_unmultiplied(15, 23, 48, 240),
                        );
                        painter.rect_stroke(
                            card_rect,
                            CornerRadius::same(11),
                            Stroke::new(1.0_f32, Color32::from_rgba_unmultiplied(239, 68, 68, 95)),
                            StrokeKind::Inside,
                        );

                        let inner = card_rect.shrink2(Vec2::new(14.0, 8.0));
                        ui.scope_builder(UiBuilder::new().max_rect(inner), |ui| {
                            ui.horizontal_centered(|ui| {
                                ui.label(
                                    RichText::new("Przerwać skanowanie?")
                                        .font(FontId::new(12.5, fonts::bold_family()))
                                        .color(style::TEXT_PRIMARY),
                                );
                                ui.with_layout(egui::Layout::right_to_left(Align::Center), |ui| {
                                    if style::danger_button(ui, "Przerwij", Vec2::new(78.0, 30.0))
                                        .clicked()
                                    {
                                        abort_confirmed = true;
                                    }
                                    ui.add_space(6.0);
                                    if style::secondary_button(
                                        ui,
                                        "Kontynuuj",
                                        Vec2::new(86.0, 30.0),
                                    )
                                    .clicked()
                                    {
                                        cancel_abort = true;
                                    }
                                });
                            });
                        });
                    }
                });
            });
        }

        if abort_confirmed {
            if let Screen::Scanning(scan) = &self.screen {
                scan.handle.cancel.store(true, Ordering::Relaxed);
            }
            self.allow_close = true;
            ctx.send_viewport_cmd(ViewportCommand::Close);
        } else if cancel_abort && let Screen::Scanning(scan) = &mut self.screen {
            scan.confirm_abort = false;
        }
    }

    fn render_success_screen(&mut self, ui: &mut Ui, ctx: &egui::Context, content_rect: Rect) {
        let mut close_clicked = false;

        if let Screen::Success(state) = &mut self.screen {
            let copied_recently = if let Some(at) = state.copied_at {
                let elapsed = at.elapsed();
                if elapsed < COPY_FEEDBACK_DURATION {
                    ctx.request_repaint_after(COPY_FEEDBACK_DURATION - elapsed);
                    true
                } else {
                    state.copied_at = None;
                    false
                }
            } else {
                false
            };

            ui.scope_builder(UiBuilder::new().max_rect(content_rect), |ui| {
                ui.vertical_centered(|ui| {
                    ui.add_space(18.0);

                    let (badge_rect, _) =
                        ui.allocate_exact_size(Vec2::new(72.0, 62.0), Sense::hover());
                    style::paint_success_badge(ui.painter(), badge_rect.center());

                    ui.add_space(8.0);
                    ui.label(
                        RichText::new("SKAN ZAKOŃCZONY")
                            .font(FontId::new(20.0, fonts::bold_family()))
                            .color(style::TEXT_PRIMARY),
                    );
                    ui.add_space(5.0);
                    ui.label(
                        RichText::new(
                            "Raport trafił do administracji. Możesz bezpiecznie zamknąć okno.",
                        )
                        .font(FontId::new(12.5, FontFamily::Proportional))
                        .color(style::TEXT_SECONDARY),
                    );

                    ui.add_space(16.0);

                    // Clickable Receipt ID pill
                    let pill_size = Vec2::new(280.0, 34.0);
                    let (pill_rect, pill_resp) = ui.allocate_exact_size(pill_size, Sense::click());
                    let painter = ui.painter();

                    if pill_resp.hovered() {
                        ctx.set_cursor_icon(CursorIcon::PointingHand);
                    }

                    let (pill_bg, pill_border, pill_text, pill_color) = if copied_recently {
                        (
                            Color32::from_rgba_unmultiplied(22, 163, 74, 42),
                            style::SUCCESS_GREEN,
                            "Skopiowano!".to_owned(),
                            style::SUCCESS_GREEN,
                        )
                    } else {
                        let border = if pill_resp.hovered() {
                            style::ACCENT_LIGHT
                        } else {
                            style::INPUT_BORDER
                        };
                        (
                            style::INPUT_BG,
                            border,
                            format!("Receipt ID: {}", state.receipt_id),
                            style::TEXT_PRIMARY,
                        )
                    };

                    painter.rect_filled(pill_rect, CornerRadius::same(17), pill_bg);
                    painter.rect_stroke(
                        pill_rect,
                        CornerRadius::same(17),
                        Stroke::new(1.0_f32, pill_border),
                        StrokeKind::Inside,
                    );
                    painter.text(
                        pill_rect.center(),
                        Align2::CENTER_CENTER,
                        pill_text,
                        FontId::new(
                            12.5,
                            if copied_recently {
                                fonts::bold_family()
                            } else {
                                FontFamily::Monospace
                            },
                        ),
                        pill_color,
                    );

                    if pill_resp.clicked() {
                        ctx.copy_text(state.receipt_id.clone());
                        state.copied_at = Some(Instant::now());
                        ctx.request_repaint_after(COPY_FEEDBACK_DURATION);
                    }

                    ui.add_space(16.0);

                    if style::primary_gradient_button(ui, "Zamknij", Vec2::new(200.0, 40.0), true)
                        .clicked()
                    {
                        close_clicked = true;
                    }
                });
            });
        }

        if close_clicked {
            self.allow_close = true;
            ctx.send_viewport_cmd(ViewportCommand::Close);
        }
    }

    fn render_error_screen(&mut self, ui: &mut Ui, ctx: &egui::Context, content_rect: Rect) {
        let mut retry_clicked = false;
        let mut change_pin_clicked = false;

        if let Screen::Error(err) = &self.screen {
            let title = err.kind.title_pl();
            let message = err.message_pl.clone();

            ui.scope_builder(UiBuilder::new().max_rect(content_rect), |ui| {
                ui.vertical_centered(|ui| {
                    ui.add_space(28.0);

                    // Error card
                    let (card_rect, _) =
                        ui.allocate_exact_size(Vec2::new(384.0, 148.0), Sense::hover());
                    let painter = ui.painter();
                    painter.rect_filled(card_rect, CornerRadius::same(12), style::SURFACE_CARD);
                    painter.rect_stroke(
                        card_rect,
                        CornerRadius::same(12),
                        Stroke::new(1.0_f32, Color32::from_rgba_unmultiplied(239, 68, 68, 95)),
                        StrokeKind::Inside,
                    );

                    let inner = card_rect.shrink2(Vec2::new(20.0, 14.0));
                    ui.scope_builder(UiBuilder::new().max_rect(inner), |ui| {
                        ui.vertical_centered(|ui| {
                            let (icon_rect, _) =
                                ui.allocate_exact_size(Vec2::new(36.0, 36.0), Sense::hover());
                            style::paint_error_badge(ui.painter(), icon_rect.center());

                            ui.add_space(6.0);
                            ui.label(
                                RichText::new(title)
                                    .font(FontId::new(15.5, fonts::bold_family()))
                                    .color(style::TEXT_PRIMARY),
                            );
                            ui.add_space(6.0);
                            ui.label(
                                RichText::new(message)
                                    .font(FontId::new(12.5, FontFamily::Proportional))
                                    .color(style::TEXT_SECONDARY),
                            );
                        });
                    });

                    ui.add_space(20.0);

                    // Action buttons: Spróbuj ponownie + Zmień PIN
                    let row_w = 340.0;
                    let btn_w = 164.0;
                    let gap = 12.0;
                    ui.allocate_ui_with_layout(
                        Vec2::new(row_w, 42.0),
                        egui::Layout::left_to_right(Align::Center),
                        |ui| {
                            if style::primary_gradient_button(
                                ui,
                                "Spróbuj ponownie",
                                Vec2::new(btn_w, 40.0),
                                true,
                            )
                            .clicked()
                            {
                                retry_clicked = true;
                            }
                            ui.add_space(gap);
                            if style::secondary_button(ui, "Zmień PIN", Vec2::new(btn_w, 40.0))
                                .clicked()
                            {
                                change_pin_clicked = true;
                            }
                        },
                    );
                });
            });
        }

        if retry_clicked {
            self.start_scan(ctx);
        } else if change_pin_clicked {
            self.inline_pin_error = None;
            self.focus_pin_next_frame = true;
            self.screen = Screen::PinEntry;
            ctx.request_repaint();
        }
    }
}

impl eframe::App for SkyriseApp {
    fn clear_color(&self, _visuals: &egui::Visuals) -> [f32; 4] {
        if self.transparent {
            Color32::TRANSPARENT.to_normalized_gamma_f32()
        } else {
            style::BG_TOP.to_normalized_gamma_f32()
        }
    }

    fn update(&mut self, ctx: &egui::Context, _frame: &mut eframe::Frame) {
        self.poll_worker_events(ctx);

        // Intercept Alt+F4 / OS close during an active scan so user gets inline confirmation
        if ctx.input(|i| i.viewport().close_requested())
            && matches!(self.screen, Screen::Scanning(_))
            && !self.allow_close
        {
            ctx.send_viewport_cmd(ViewportCommand::CancelClose);
            if let Screen::Scanning(scan) = &mut self.screen {
                scan.confirm_abort = true;
            }
        }

        egui::CentralPanel::default()
            .frame(egui::Frame::NONE)
            .show(ctx, |ui| {
                let window_rect = ui.max_rect();

                // Paint pre-rendered Deep Sapphire rounded gradient + top radial glow
                ui.painter().image(
                    self.bg_texture.id(),
                    window_rect,
                    Rect::from_min_max(Pos2::ZERO, Pos2::new(1.0, 1.0)),
                    Color32::WHITE,
                );

                // Crisp 1px window outline
                let rounding = if self.transparent {
                    CornerRadius::same(WINDOW_ROUNDING as u8)
                } else {
                    CornerRadius::ZERO
                };
                ui.painter().rect_stroke(
                    window_rect.shrink(0.5),
                    rounding,
                    Stroke::new(1.0_f32, style::window_border_color()),
                    StrokeKind::Inside,
                );

                // Top frameless draggable bar (38px)
                self.render_titlebar(ui, ctx, window_rect);

                // Main content area below the 38px bar
                let content_rect = Rect::from_min_max(
                    Pos2::new(window_rect.left(), window_rect.top() + TITLEBAR_HEIGHT),
                    window_rect.max,
                );

                match &self.screen {
                    Screen::PinEntry => self.render_pin_screen(ui, ctx, content_rect),
                    Screen::Scanning(_) => self.render_scanning_screen(ui, ctx, content_rect),
                    Screen::Success(_) => self.render_success_screen(ui, ctx, content_rect),
                    Screen::Error(_) => self.render_error_screen(ui, ctx, content_rect),
                }
            });
    }
}

/// Renders the centered, discreet bottom footer with clickable GitHub and privacy links.
fn render_footer_links(ui: &mut Ui, ctx: &egui::Context, content_rect: Rect) {
    let footer_y = content_rect.bottom() - 18.0;
    let font = FontId::new(11.0, FontFamily::Proportional);

    let github_label = "GitHub";
    let separator = "  •  ";
    let privacy_label = "Prywatność (PRIVACY.md)";

    let (github_w, sep_w, privacy_w, text_h) = {
        let painter = ui.painter();
        let g1 = painter.layout_no_wrap(github_label.to_owned(), font.clone(), style::TEXT_MUTED);
        let g2 = painter.layout_no_wrap(separator.to_owned(), font.clone(), style::TEXT_MUTED);
        let g3 = painter.layout_no_wrap(privacy_label.to_owned(), font.clone(), style::TEXT_MUTED);
        (g1.size().x, g2.size().x, g3.size().x, g1.size().y)
    };

    let total_w = github_w + sep_w + privacy_w;
    let start_x = content_rect.center().x - total_w * 0.5;
    let hit_h = (text_h + 8.0).max(20.0);

    let github_rect = Rect::from_min_size(
        Pos2::new(start_x - 3.0, footer_y - hit_h * 0.5),
        Vec2::new(github_w + 6.0, hit_h),
    );
    let sep_center_x = start_x + github_w + sep_w * 0.5;
    let privacy_x = start_x + github_w + sep_w;
    let privacy_rect = Rect::from_min_size(
        Pos2::new(privacy_x - 3.0, footer_y - hit_h * 0.5),
        Vec2::new(privacy_w + 6.0, hit_h),
    );

    let github_resp = ui.interact(github_rect, Id::new("footer_link_github"), Sense::click());
    let privacy_resp = ui.interact(privacy_rect, Id::new("footer_link_privacy"), Sense::click());

    let painter = ui.painter();
    let underline_stroke = Stroke::new(1.0_f32, Color32::from_rgba_unmultiplied(96, 165, 250, 170));
    let underline_y = footer_y + text_h * 0.5 + 0.5;

    let github_color = if github_resp.hovered() {
        ctx.set_cursor_icon(CursorIcon::PointingHand);
        style::ACCENT_HOVER
    } else {
        style::TEXT_MUTED
    };
    painter.text(
        Pos2::new(start_x, footer_y),
        Align2::LEFT_CENTER,
        github_label,
        font.clone(),
        github_color,
    );
    if github_resp.hovered() {
        painter.line_segment(
            [
                Pos2::new(start_x, underline_y),
                Pos2::new(start_x + github_w, underline_y),
            ],
            underline_stroke,
        );
    }

    painter.text(
        Pos2::new(sep_center_x, footer_y),
        Align2::CENTER_CENTER,
        "•",
        font.clone(),
        style::TEXT_MUTED,
    );

    let privacy_color = if privacy_resp.hovered() {
        ctx.set_cursor_icon(CursorIcon::PointingHand);
        style::ACCENT_HOVER
    } else {
        style::TEXT_MUTED
    };
    painter.text(
        Pos2::new(privacy_x, footer_y),
        Align2::LEFT_CENTER,
        privacy_label,
        font,
        privacy_color,
    );
    if privacy_resp.hovered() {
        painter.line_segment(
            [
                Pos2::new(privacy_x, underline_y),
                Pos2::new(privacy_x + privacy_w, underline_y),
            ],
            underline_stroke,
        );
    }

    if github_resp.clicked() {
        ctx.open_url(egui::OpenUrl::new_tab(GITHUB_REPO_URL));
    }
    if privacy_resp.clicked() {
        ctx.open_url(egui::OpenUrl::new_tab(PRIVACY_DOC_URL));
    }
}

/// Paints text with explicit horizontal letter tracking and returns the ending x coordinate.
fn paint_tracked_text(
    painter: &egui::Painter,
    pos: Pos2,
    text: &str,
    font_id: FontId,
    color: Color32,
    tracking: f32,
) -> f32 {
    let mut x = pos.x;
    let mut chars = text.chars().peekable();
    while let Some(ch) = chars.next() {
        let s = ch.to_string();
        let galley = painter.layout_no_wrap(s, font_id.clone(), color);
        let w = galley.size().x;
        let h = galley.size().y;
        painter.galley(Pos2::new(x, pos.y - h * 0.5), galley, color);
        x += w;
        if chars.peek().is_some() {
            x += tracking;
        }
    }
    x
}
