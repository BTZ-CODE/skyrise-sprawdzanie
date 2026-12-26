use eframe::egui::{
    self, Color32, ColorImage, CornerRadius, FontId, Pos2, Rect, Response, Sense, Shape, Stroke,
    StrokeKind, TextureHandle, TextureOptions, Ui, Vec2, epaint::Mesh,
};

use super::fonts;

pub const WINDOW_WIDTH: f32 = 460.0;
pub const WINDOW_HEIGHT: f32 = 330.0;
pub const WINDOW_ROUNDING: f32 = 16.0;
pub const TITLEBAR_HEIGHT: f32 = 38.0;

// Deep Sapphire palette
pub const BG_TOP: Color32 = Color32::from_rgb(6, 11, 25); // #060B19
pub const BG_BOTTOM: Color32 = Color32::from_rgb(11, 21, 48); // #0B1530

pub fn window_border_color() -> Color32 {
    Color32::from_rgba_unmultiplied(96, 165, 250, 64)
}

pub const ACCENT_DARK: Color32 = Color32::from_rgb(37, 99, 235); // #2563EB
pub const ACCENT_LIGHT: Color32 = Color32::from_rgb(59, 130, 246); // #3B82F6
pub const ACCENT_HOVER: Color32 = Color32::from_rgb(96, 165, 250); // #60A5FA
pub const ACCENT_FOCUS: Color32 = Color32::from_rgb(56, 189, 248); // #38BDF8

pub const TEXT_PRIMARY: Color32 = Color32::from_rgb(248, 250, 252); // #F8FAFC
pub const TEXT_SECONDARY: Color32 = Color32::from_rgb(148, 163, 184); // #94A3B8
pub const TEXT_MUTED: Color32 = Color32::from_rgb(100, 116, 139); // #64748B

pub const INPUT_BG: Color32 = Color32::from_rgb(12, 25, 56); // #0C1938
pub const INPUT_BORDER: Color32 = Color32::from_rgb(30, 58, 138); // #1E3A8A
pub const INPUT_PLACEHOLDER: Color32 = Color32::from_rgb(59, 82, 128); // #3B5280

pub const SUCCESS_GREEN: Color32 = Color32::from_rgb(34, 197, 94); // #22C55E
pub const ERROR_RED: Color32 = Color32::from_rgb(239, 68, 68); // #EF4444
pub const ERROR_SOFT: Color32 = Color32::from_rgb(248, 113, 113); // #F87171

pub const SURFACE_CARD: Color32 = Color32::from_rgb(14, 26, 56);
pub const SURFACE_BUTTON_SECONDARY: Color32 = Color32::from_rgb(15, 29, 62);
pub const SURFACE_BUTTON_SECONDARY_HOVER: Color32 = Color32::from_rgb(22, 41, 84);

/// Applies Deep Sapphire defaults to egui's global visuals.
pub fn configure_visuals(ctx: &egui::Context) {
    let mut visuals = egui::Visuals::dark();
    visuals.window_fill = Color32::TRANSPARENT;
    visuals.panel_fill = Color32::TRANSPARENT;
    visuals.window_stroke = Stroke::NONE;
    visuals.selection.bg_fill = Color32::from_rgba_unmultiplied(59, 130, 246, 95);
    visuals.selection.stroke = Stroke::new(1.0_f32, ACCENT_FOCUS);
    visuals.text_cursor.stroke = Stroke::new(2.0_f32, ACCENT_FOCUS);
    visuals.override_text_color = Some(TEXT_PRIMARY);
    ctx.set_visuals(visuals);
}

/// Generates a 2x-supersampled Deep Sapphire background texture with vertical gradient
/// `#060B19` -> `#0B1530`, top radial glow `rgba(59, 130, 246, 0.20)`, and SDF anti-aliased
/// rounded corners (eliminating black corner artifacts on Windows 10/11).
pub fn create_background_texture(ctx: &egui::Context, rounded: bool) -> TextureHandle {
    let scale = 2usize;
    let w = (WINDOW_WIDTH as usize) * scale;
    let h = (WINDOW_HEIGHT as usize) * scale;
    let radius = if rounded {
        WINDOW_ROUNDING * (scale as f32)
    } else {
        0.0
    };

    let half_w = w as f32 * 0.5;
    let half_h = h as f32 * 0.5;
    let glow_cx = w as f32 * 0.5;
    let glow_cy = -(h as f32 * 0.04);
    let glow_rx = w as f32 * 0.58;
    let glow_ry = h as f32 * 0.54;

    let mut pixels = Vec::with_capacity(w * h);

    for y in 0..h {
        let fy = y as f32 + 0.5;
        let t = (fy / h as f32).clamp(0.0, 1.0);
        let base_r = lerp_f32(f32::from(BG_TOP.r()), f32::from(BG_BOTTOM.r()), t);
        let base_g = lerp_f32(f32::from(BG_TOP.g()), f32::from(BG_BOTTOM.g()), t);
        let base_b = lerp_f32(f32::from(BG_TOP.b()), f32::from(BG_BOTTOM.b()), t);

        let dy = (fy - glow_cy) / glow_ry;
        let dy2 = dy * dy;

        for x in 0..w {
            let fx = x as f32 + 0.5;
            let alpha = if radius > 0.0 {
                let dist =
                    sd_rounded_box(fx - half_w, fy - half_h, half_w - 0.5, half_h - 0.5, radius);
                (0.5 - dist).clamp(0.0, 1.0)
            } else {
                1.0
            };

            if alpha <= 0.0 {
                pixels.push(Color32::TRANSPARENT);
                continue;
            }

            let dx = (fx - glow_cx) / glow_rx;
            let r2 = dx * dx + dy2;
            let glow = if r2 < 1.0 {
                let falloff = 1.0 - r2;
                0.20 * falloff * falloff
            } else {
                0.0
            };

            let r = (base_r * (1.0 - glow) + 59.0 * glow)
                .round()
                .clamp(0.0, 255.0) as u8;
            let g = (base_g * (1.0 - glow) + 130.0 * glow)
                .round()
                .clamp(0.0, 255.0) as u8;
            let b = (base_b * (1.0 - glow) + 246.0 * glow)
                .round()
                .clamp(0.0, 255.0) as u8;
            let a = (alpha * 255.0).round().clamp(0.0, 255.0) as u8;

            pixels.push(Color32::from_rgba_unmultiplied(r, g, b, a));
        }
    }

    let image = ColorImage {
        size: [w, h],
        source_size: Vec2::new(WINDOW_WIDTH, WINDOW_HEIGHT),
        pixels,
    };
    ctx.load_texture("deep_sapphire_bg", image, TextureOptions::LINEAR)
}

fn sd_rounded_box(px: f32, py: f32, bx: f32, by: f32, r: f32) -> f32 {
    let qx = px.abs() - bx + r;
    let qy = py.abs() - by + r;
    let outside = (qx.max(0.0).hypot(qy.max(0.0))) - r;
    let inside = qx.max(qy).min(0.0);
    outside + inside
}

fn lerp_f32(a: f32, b: f32, t: f32) -> f32 {
    a + (b - a) * t
}

/// Paints a crisp horizontal linear gradient inside a rounded rectangle by sampling a strip mesh.
pub fn paint_horizontal_gradient_rect(
    painter: &egui::Painter,
    rect: Rect,
    rounding: f32,
    left_color: Color32,
    right_color: Color32,
) {
    let radius = rounding.min(rect.width() * 0.5).min(rect.height() * 0.5);
    let points = rounded_rect_perimeter(rect, radius, 8);
    if points.len() < 3 {
        return;
    }

    let center = rect.center();
    let mut mesh = Mesh::default();
    let center_color = lerp_color(left_color, right_color, 0.5);
    mesh.colored_vertex(center, center_color);

    let w = rect.width().max(1.0);
    for &p in &points {
        let t = ((p.x - rect.left()) / w).clamp(0.0, 1.0);
        mesh.colored_vertex(p, lerp_color(left_color, right_color, t));
    }

    let n = points.len() as u32;
    for i in 0..n {
        let next = (i + 1) % n;
        mesh.add_triangle(0, 1 + i, 1 + next);
    }

    painter.add(Shape::mesh(mesh));
}

fn rounded_rect_perimeter(rect: Rect, radius: f32, segments_per_corner: usize) -> Vec<Pos2> {
    if radius <= 0.1 {
        return vec![
            rect.left_top(),
            rect.right_top(),
            rect.right_bottom(),
            rect.left_bottom(),
        ];
    }

    let corners = [
        (
            Pos2::new(rect.right() - radius, rect.top() + radius),
            -std::f32::consts::FRAC_PI_2,
            0.0,
        ),
        (
            Pos2::new(rect.right() - radius, rect.bottom() - radius),
            0.0,
            std::f32::consts::FRAC_PI_2,
        ),
        (
            Pos2::new(rect.left() + radius, rect.bottom() - radius),
            std::f32::consts::FRAC_PI_2,
            std::f32::consts::PI,
        ),
        (
            Pos2::new(rect.left() + radius, rect.top() + radius),
            std::f32::consts::PI,
            std::f32::consts::PI + std::f32::consts::FRAC_PI_2,
        ),
    ];

    let mut pts = Vec::with_capacity(corners.len() * (segments_per_corner + 1));
    for (center, start_a, end_a) in corners {
        for s in 0..=segments_per_corner {
            let t = s as f32 / segments_per_corner as f32;
            let angle = start_a + (end_a - start_a) * t;
            pts.push(Pos2::new(
                center.x + radius * angle.cos(),
                center.y + radius * angle.sin(),
            ));
        }
    }
    pts
}

pub fn lerp_color(a: Color32, b: Color32, t: f32) -> Color32 {
    let t = t.clamp(0.0, 1.0);
    let r = lerp_f32(f32::from(a.r()), f32::from(b.r()), t).round() as u8;
    let g = lerp_f32(f32::from(a.g()), f32::from(b.g()), t).round() as u8;
    let bl = lerp_f32(f32::from(a.b()), f32::from(b.b()), t).round() as u8;
    let al = lerp_f32(f32::from(a.a()), f32::from(b.a()), t).round() as u8;
    Color32::from_rgba_unmultiplied(r, g, bl, al)
}

/// Renders the primary electric-blue gradient button (`320 × 44` or custom width).
pub fn primary_gradient_button(ui: &mut Ui, label: &str, size: Vec2, enabled: bool) -> Response {
    let sense = if enabled {
        Sense::click()
    } else {
        Sense::hover()
    };
    let (rect, response) = ui.allocate_exact_size(size, sense);
    let painter = ui.painter();

    if enabled {
        if response.hovered() {
            ui.ctx().set_cursor_icon(egui::CursorIcon::PointingHand);
            // Subtle hover glow behind button
            painter.rect_filled(
                rect.expand(2.5),
                CornerRadius::same(12),
                Color32::from_rgba_unmultiplied(59, 130, 246, 36),
            );
        }

        let (left, right) = if response.is_pointer_button_down_on() {
            (
                Color32::from_rgb(29, 78, 216),
                Color32::from_rgb(37, 99, 235),
            )
        } else if response.hovered() {
            (ACCENT_LIGHT, ACCENT_HOVER)
        } else {
            (ACCENT_DARK, ACCENT_LIGHT)
        };

        paint_horizontal_gradient_rect(painter, rect, 10.0, left, right);
        painter.rect_stroke(
            rect,
            CornerRadius::same(10),
            Stroke::new(
                1.0_f32,
                Color32::from_rgba_unmultiplied(
                    147,
                    197,
                    253,
                    if response.hovered() { 95 } else { 52 },
                ),
            ),
            StrokeKind::Inside,
        );
        painter.text(
            rect.center(),
            egui::Align2::CENTER_CENTER,
            label,
            FontId::new(14.0, fonts::bold_family()),
            TEXT_PRIMARY,
        );
    } else {
        painter.rect_filled(
            rect,
            CornerRadius::same(10),
            Color32::from_rgba_unmultiplied(30, 58, 138, 70),
        );
        painter.rect_stroke(
            rect,
            CornerRadius::same(10),
            Stroke::new(1.0_f32, Color32::from_rgba_unmultiplied(59, 130, 246, 35)),
            StrokeKind::Inside,
        );
        painter.text(
            rect.center(),
            egui::Align2::CENTER_CENTER,
            label,
            FontId::new(14.0, fonts::bold_family()),
            Color32::from_rgba_unmultiplied(148, 163, 184, 130),
        );
    }

    response
}

/// Renders a secondary outline button (used for `Zmień PIN` / `Kontynuuj`).
pub fn secondary_button(ui: &mut Ui, label: &str, size: Vec2) -> Response {
    let (rect, response) = ui.allocate_exact_size(size, Sense::click());
    let painter = ui.painter();

    if response.hovered() {
        ui.ctx().set_cursor_icon(egui::CursorIcon::PointingHand);
    }

    let bg = if response.is_pointer_button_down_on() {
        Color32::from_rgb(12, 24, 52)
    } else if response.hovered() {
        SURFACE_BUTTON_SECONDARY_HOVER
    } else {
        SURFACE_BUTTON_SECONDARY
    };

    let border = if response.hovered() {
        Color32::from_rgba_unmultiplied(96, 165, 250, 120)
    } else {
        Color32::from_rgba_unmultiplied(59, 130, 246, 70)
    };

    painter.rect_filled(rect, CornerRadius::same(9), bg);
    painter.rect_stroke(
        rect,
        CornerRadius::same(9),
        Stroke::new(1.0_f32, border),
        StrokeKind::Inside,
    );
    painter.text(
        rect.center(),
        egui::Align2::CENTER_CENTER,
        label,
        FontId::new(13.0, fonts::bold_family()),
        TEXT_PRIMARY,
    );

    response
}

/// Renders a compact danger button (`Przerwij`).
pub fn danger_button(ui: &mut Ui, label: &str, size: Vec2) -> Response {
    let (rect, response) = ui.allocate_exact_size(size, Sense::click());
    let painter = ui.painter();

    if response.hovered() {
        ui.ctx().set_cursor_icon(egui::CursorIcon::PointingHand);
    }

    let bg = if response.is_pointer_button_down_on() {
        Color32::from_rgb(185, 28, 28)
    } else if response.hovered() {
        Color32::from_rgb(239, 68, 68)
    } else {
        Color32::from_rgb(220, 38, 38)
    };

    painter.rect_filled(rect, CornerRadius::same(8), bg);
    painter.rect_stroke(
        rect,
        CornerRadius::same(8),
        Stroke::new(1.0_f32, Color32::from_rgba_unmultiplied(252, 165, 165, 75)),
        StrokeKind::Inside,
    );
    painter.text(
        rect.center(),
        egui::Align2::CENTER_CENTER,
        label,
        FontId::new(12.5, fonts::bold_family()),
        TEXT_PRIMARY,
    );

    response
}

/// Draws the green checkmark badge in a soft glow for the Success screen.
pub fn paint_success_badge(painter: &egui::Painter, center: Pos2) {
    // Concentric soft green radial glow
    painter.circle_filled(
        center,
        34.0,
        Color32::from_rgba_unmultiplied(34, 197, 94, 16),
    );
    painter.circle_filled(
        center,
        26.0,
        Color32::from_rgba_unmultiplied(34, 197, 94, 34),
    );
    painter.circle_filled(
        center,
        20.0,
        Color32::from_rgba_unmultiplied(22, 163, 74, 52),
    );
    painter.circle_stroke(center, 20.0, Stroke::new(1.6_f32, SUCCESS_GREEN));

    // Crisp checkmark
    let p1 = Pos2::new(center.x - 7.5, center.y + 0.5);
    let p2 = Pos2::new(center.x - 2.0, center.y + 6.0);
    let p3 = Pos2::new(center.x + 8.5, center.y - 5.5);
    let stroke = Stroke::new(2.8_f32, SUCCESS_GREEN);
    painter.line_segment([p1, p2], stroke);
    painter.line_segment([p2, p3], stroke);
}

/// Draws a red error badge icon for the Error card.
pub fn paint_error_badge(painter: &egui::Painter, center: Pos2) {
    painter.circle_filled(
        center,
        18.0,
        Color32::from_rgba_unmultiplied(239, 68, 68, 28),
    );
    painter.circle_stroke(
        center,
        14.0,
        Stroke::new(1.5_f32, Color32::from_rgba_unmultiplied(248, 113, 113, 210)),
    );
    // Exclamation mark
    painter.line_segment(
        [
            Pos2::new(center.x, center.y - 6.0),
            Pos2::new(center.x, center.y + 1.5),
        ],
        Stroke::new(2.2_f32, ERROR_SOFT),
    );
    painter.circle_filled(Pos2::new(center.x, center.y + 5.5), 1.4, ERROR_SOFT);
}

/// Draws the animated 6px progress bar with blue gradient and subtle moving specular highlight.
pub fn paint_progress_bar(painter: &egui::Painter, rect: Rect, progress: f32, time_secs: f64) {
    let radius = rect.height() * 0.5;
    let corner = CornerRadius::same(radius.round() as u8);

    // Track
    painter.rect_filled(rect, corner, Color32::from_rgb(15, 31, 68));
    painter.rect_stroke(
        rect,
        corner,
        Stroke::new(1.0_f32, Color32::from_rgba_unmultiplied(59, 130, 246, 55)),
        StrokeKind::Inside,
    );

    let clamped = progress.clamp(0.03, 1.0);
    let fill_w = (rect.width() * clamped).max(rect.height());
    let fill_rect = Rect::from_min_size(rect.min, Vec2::new(fill_w, rect.height()));

    // Subtle outer glow around active bar
    painter.rect_filled(
        fill_rect.expand2(Vec2::new(0.0, 2.0)),
        CornerRadius::same((radius + 2.0).round() as u8),
        Color32::from_rgba_unmultiplied(59, 130, 246, 40),
    );

    paint_horizontal_gradient_rect(painter, fill_rect, radius, ACCENT_DARK, ACCENT_HOVER);

    // Subtle moving specular reflection clipped inside fill_rect
    let cycle = ((time_secs * 0.85) % 1.0) as f32;
    let shimmer_w = 56.0_f32.min(fill_rect.width() * 0.6);
    let shimmer_center_x =
        fill_rect.left() - shimmer_w + cycle * (fill_rect.width() + shimmer_w * 2.0);
    let shimmer_rect = Rect::from_center_size(
        Pos2::new(shimmer_center_x, fill_rect.center().y),
        Vec2::new(shimmer_w, fill_rect.height()),
    )
    .intersect(fill_rect);

    if shimmer_rect.width() > 2.0 {
        let clipped = painter.with_clip_rect(fill_rect);
        clipped.rect_filled(
            shimmer_rect,
            corner,
            Color32::from_rgba_unmultiplied(224, 242, 254, 72),
        );
    }
}
