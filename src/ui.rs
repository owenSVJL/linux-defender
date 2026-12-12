use eframe::egui::{self, Color32, FontFamily, FontId, Painter, Pos2, Rect, Response, RichText, Rounding, Sense, Shape, Stroke, Ui, Vec2};

pub const BG: Color32 = Color32::from_rgb(0x1c, 0x1c, 0x1c);
pub const SIDEBAR: Color32 = Color32::from_rgb(0x24, 0x24, 0x24);
pub const CARD: Color32 = Color32::from_rgb(0x2b, 0x2b, 0x2b);
pub const CARD_HOVER: Color32 = Color32::from_rgb(0x32, 0x32, 0x32);
pub const INPUT: Color32 = Color32::from_rgb(0x1f, 0x1f, 0x1f);
pub const BORDER: Color32 = Color32::from_rgb(0x3a, 0x3a, 0x3a);
pub const TEXT: Color32 = Color32::from_rgb(0xf2, 0xf2, 0xf2);
pub const MUTED: Color32 = Color32::from_rgb(0xa8, 0xa8, 0xa8);
pub const FAINT: Color32 = Color32::from_rgb(0x7a, 0x7a, 0x7a);
pub const ACCENT: Color32 = Color32::from_rgb(0x60, 0xcd, 0xff);
pub const ACCENT_DARK: Color32 = Color32::from_rgb(0x00, 0x5f, 0x8a);
pub const GREEN: Color32 = Color32::from_rgb(0x6c, 0xcb, 0x5f);
pub const GREEN_DARK: Color32 = Color32::from_rgb(0x2c, 0x4a, 0x28);
pub const RED: Color32 = Color32::from_rgb(0xff, 0x7b, 0x7b);
pub const RED_DARK: Color32 = Color32::from_rgb(0x4a, 0x26, 0x26);
pub const YELLOW: Color32 = Color32::from_rgb(0xf5, 0xc2, 0x42);
pub const BLUE_PILL: Color32 = Color32::from_rgb(0x20, 0x3c, 0x50);

const BOLD: &str = "bold";

pub fn setup(ctx: &egui::Context) {
    let mut fonts = egui::FontDefinitions::default();
    fonts.font_data.insert(
        "ld-regular".into(),
        egui::FontData::from_static(include_bytes!("../assets/LiberationSans-Regular.ttf")),
    );
    fonts.font_data.insert(
        "ld-bold".into(),
        egui::FontData::from_static(include_bytes!("../assets/LiberationSans-Bold.ttf")),
    );
    fonts
        .families
        .entry(FontFamily::Proportional)
        .or_default()
        .insert(0, "ld-regular".into());
    fonts
        .families
        .entry(FontFamily::Monospace)
        .or_default()
        .push("ld-regular".into());
    fonts.families.insert(
        FontFamily::Name(BOLD.into()),
        vec!["ld-bold".into(), "ld-regular".into()],
    );
    ctx.set_fonts(fonts);

    let mut style = (*ctx.style()).clone();
    let mut visuals = egui::Visuals::dark();
    visuals.panel_fill = BG;
    visuals.window_fill = CARD;
    visuals.extreme_bg_color = INPUT;
    visuals.faint_bg_color = Color32::from_rgb(0x26, 0x26, 0x26);
    visuals.override_text_color = Some(TEXT);
    visuals.hyperlink_color = ACCENT;
    visuals.selection.bg_fill = ACCENT_DARK;
    visuals.selection.stroke = Stroke::new(1.0_f32, ACCENT);
    visuals.widgets.noninteractive.bg_fill = CARD;
    visuals.widgets.noninteractive.bg_stroke = Stroke::new(1.0_f32, BORDER);
    visuals.widgets.noninteractive.rounding = Rounding::same(6.0);
    visuals.widgets.inactive.bg_fill = Color32::from_rgb(0x38, 0x38, 0x38);
    visuals.widgets.inactive.weak_bg_fill = Color32::from_rgb(0x33, 0x33, 0x33);
    visuals.widgets.inactive.bg_stroke = Stroke::new(1.0_f32, BORDER);
    visuals.widgets.inactive.rounding = Rounding::same(5.0);
    visuals.widgets.hovered.bg_fill = Color32::from_rgb(0x44, 0x44, 0x44);
    visuals.widgets.hovered.weak_bg_fill = Color32::from_rgb(0x3d, 0x3d, 0x3d);
    visuals.widgets.hovered.bg_stroke = Stroke::new(1.0_f32, Color32::from_rgb(0x55, 0x55, 0x55));
    visuals.widgets.hovered.rounding = Rounding::same(5.0);
    visuals.widgets.active.bg_fill = ACCENT_DARK;
    visuals.widgets.active.bg_stroke = Stroke::new(1.0_f32, ACCENT);
    visuals.widgets.active.rounding = Rounding::same(5.0);
    visuals.window_rounding = Rounding::same(10.0);
    visuals.window_shadow = egui::epaint::Shadow {
        offset: Vec2::new(0.0, 6.0),
        blur: 24.0,
        spread: 0.0,
        color: Color32::from_black_alpha(120),
    };
    visuals.popup_shadow = visuals.window_shadow;
    style.visuals = visuals;
    style.spacing.item_spacing = Vec2::new(8.0, 8.0);
    style.spacing.button_padding = Vec2::new(14.0, 7.0);
    style.spacing.interact_size.y = 30.0;
    style.text_styles.insert(egui::TextStyle::Body, FontId::new(14.0, FontFamily::Proportional));
    style.text_styles.insert(egui::TextStyle::Button, FontId::new(14.0, FontFamily::Proportional));
    style.text_styles.insert(egui::TextStyle::Small, FontId::new(12.0, FontFamily::Proportional));
    style.text_styles.insert(egui::TextStyle::Heading, FontId::new(24.0, bold_family()));
    ctx.set_style(style);
}

pub fn bold_family() -> FontFamily {
    FontFamily::Name(BOLD.into())
}

pub fn bold(size: f32) -> FontId {
    FontId::new(size, bold_family())
}

pub fn regular(size: f32) -> FontId {
    FontId::new(size, FontFamily::Proportional)
}

pub fn heading(ui: &mut Ui, text: &str, size: f32) {
    ui.label(RichText::new(text).font(bold(size)).color(TEXT));
}

pub fn subheading(ui: &mut Ui, text: &str) {
    ui.label(RichText::new(text).size(13.0).color(MUTED));
}

pub fn card_frame() -> egui::Frame {
    egui::Frame::none()
        .fill(CARD)
        .rounding(Rounding::same(8.0))
        .stroke(Stroke::new(1.0_f32, BORDER))
        .inner_margin(egui::Margin::same(20.0))
}

pub fn card<R>(ui: &mut Ui, add: impl FnOnce(&mut Ui) -> R) -> egui::InnerResponse<R> {
    card_frame().show(ui, add)
}

pub fn clickable_card<R>(
    ui: &mut Ui,
    id_salt: &str,
    add: impl FnOnce(&mut Ui) -> R,
) -> (Response, egui::InnerResponse<R>) {
    let inner = card(ui, add);
    let rect = inner.response.rect;
    let resp = ui.interact(rect, ui.id().with(id_salt), Sense::click());
    if resp.hovered() {
        ui.ctx().set_cursor_icon(egui::CursorIcon::PointingHand);
        ui.painter().rect_stroke(
            rect,
            Rounding::same(8.0),
            Stroke::new(1.0_f32, ACCENT.gamma_multiply(0.7)),
        );
    }
    (resp, inner)
}

pub fn accent_button(ui: &mut Ui, text: &str) -> Response {
    ui.add(
        egui::Button::new(RichText::new(text).font(bold(13.5)).color(Color32::from_rgb(0x08, 0x1e, 0x2a)))
            .fill(ACCENT)
            .stroke(Stroke::NONE)
            .rounding(Rounding::same(4.0))
            .min_size(Vec2::new(0.0, 34.0)),
    )
}

pub fn secondary_button(ui: &mut Ui, text: &str) -> Response {
    ui.add(
        egui::Button::new(RichText::new(text).size(13.5).color(TEXT))
            .fill(Color32::from_rgb(0x37, 0x37, 0x37))
            .stroke(Stroke::new(1.0_f32, BORDER))
            .rounding(Rounding::same(4.0))
            .min_size(Vec2::new(0.0, 34.0)),
    )
}

pub fn danger_button(ui: &mut Ui, text: &str) -> Response {
    ui.add(
        egui::Button::new(RichText::new(text).size(13.5).color(Color32::from_rgb(0x2a, 0x0c, 0x0c)))
            .fill(RED)
            .stroke(Stroke::NONE)
            .rounding(Rounding::same(4.0))
            .min_size(Vec2::new(0.0, 34.0)),
    )
}

pub fn link_button(ui: &mut Ui, text: &str) -> Response {
    ui.add(
        egui::Button::new(RichText::new(text).size(13.5).color(ACCENT))
            .fill(Color32::TRANSPARENT)
            .stroke(Stroke::NONE),
    )
}

pub fn pill(ui: &mut Ui, text: &str, fill: Color32, text_color: Color32) {
    let font = regular(12.0);
    let galley = ui.painter().layout_no_wrap(text.to_string(), font.clone(), text_color);
    let size = Vec2::new(galley.size().x + 18.0, galley.size().y + 8.0);
    let (rect, _) = ui.allocate_exact_size(size, Sense::hover());
    ui.painter().rect_filled(rect, Rounding::same(20.0), fill);
    ui.painter()
        .galley(rect.center() - galley.size() / 2.0, galley, text_color);
}

pub fn progress_bar(ui: &mut Ui, fraction: f32, height: f32) {
    let (rect, _) = ui.allocate_exact_size(Vec2::new(ui.available_width(), height), Sense::hover());
    let painter = ui.painter();
    painter.rect_filled(rect, Rounding::same(height / 2.0), Color32::from_rgb(0x1a, 0x1a, 0x1a));
    let f = fraction.clamp(0.0, 1.0);
    if f > 0.0 {
        let mut fill = rect;
        fill.set_width((rect.width() * f).max(height));
        painter.rect_filled(fill, Rounding::same(height / 2.0), ACCENT);
    }
}

pub fn toggle(ui: &mut Ui, value: &mut bool) -> Response {
    let (rect, mut resp) = ui.allocate_exact_size(Vec2::new(42.0, 22.0), Sense::click());
    if resp.clicked() {
        *value = !*value;
        resp.mark_changed();
    }
    if resp.hovered() {
        ui.ctx().set_cursor_icon(egui::CursorIcon::PointingHand);
    }
    let t = if *value { 1.0 } else { 0.0 };
    let track = if *value {
        ACCENT
    } else {
        Color32::from_rgb(0x4a, 0x4a, 0x4a)
    };
    ui.painter().rect_filled(rect, Rounding::same(11.0), track);
    let r = 9.0;
    let x = rect.left() + r + 1.0 + (rect.width() - 2.0 * r - 2.0) * t;
    ui.painter().circle_filled(
        Pos2::new(x, rect.center().y),
        r,
        if *value { Color32::from_rgb(0x10, 0x2a, 0x36) } else { Color32::from_rgb(0xd0, 0xd0, 0xd0) },
    );
    resp
}

pub fn label_value(ui: &mut Ui, label: &str, value: &str) {
    ui.horizontal(|ui| {
        ui.label(RichText::new(label).size(13.0).color(MUTED));
        ui.label(RichText::new(value).size(13.0).color(TEXT));
    });
}

pub fn severity_color(severity: crate::engine::types::Severity) -> Color32 {
    use crate::engine::types::Severity::*;
    match severity {
        Critical | High => RED,
        Medium => YELLOW,
        Low => Color32::from_rgb(0x9f, 0xc9, 0x8f),
        Info => GREEN,
    }
}

#[derive(Clone, Copy, PartialEq, Eq)]
pub enum Icon {
    Home,
    Shield,
    Flask,
    Box,
    Database,
    Firewall,
    Grid,
    Monitor,
    Gear,
    Search,
    Chevron,
    Back,
    Folder,
    File,
    Play,
    Pause,
    Stop,
    Trash,
    Restore,
    Bug,
    Check,
    Warning,
    Clock,
    Lock,
    Refresh,
    Download,
    External,
    Plus,
    Cpu,
    Globe,
    Vpn,
    Eye,
    Virus,
    Sparkle,
    User,
    Close,
    Network,
    Key,
    Quarantine,
    Scan,
}

pub fn icon(painter: &Painter, rect: Rect, kind: Icon, color: Color32) {
    let c = rect.center();
    let s = rect.width().min(rect.height());
    let stroke = Stroke::new((s * 0.075).clamp(1.3, 2.2), color);
    let p = |x: f32, y: f32| Pos2::new(c.x + x * s, c.y + y * s);
    let line = |a: Pos2, b: Pos2| painter.line_segment([a, b], stroke);
    match kind {
        Icon::Home => {
            line(p(-0.36, -0.02), p(0.0, -0.34));
            line(p(0.0, -0.34), p(0.36, -0.02));
            line(p(-0.27, -0.08), p(-0.27, 0.34));
            line(p(0.27, -0.08), p(0.27, 0.34));
            line(p(-0.27, 0.34), p(0.27, 0.34));
            line(p(-0.06, 0.34), p(-0.06, 0.08));
            line(p(-0.06, 0.08), p(0.06, 0.08));
            line(p(0.06, 0.08), p(0.06, 0.34));
        }
        Icon::Shield => draw_shield(painter, rect, color, ShieldSymbol::None),
        Icon::Flask => {
            line(p(-0.20, -0.34), p(-0.08, -0.08));
            line(p(-0.08, -0.08), p(-0.28, 0.30));
            line(p(-0.28, 0.30), p(0.28, 0.30));
            line(p(0.28, 0.30), p(0.08, -0.08));
            line(p(0.08, -0.08), p(0.20, -0.34));
            line(p(-0.24, -0.34), p(-0.04, -0.34));
            line(p(0.04, -0.34), p(0.24, -0.34));
            line(p(-0.22, 0.12), p(0.22, 0.12));
        }
        Icon::Box | Icon::Quarantine => {
            painter.rect_stroke(
                Rect::from_center_size(c, Vec2::splat(s * 0.62)),
                Rounding::same(2.0),
                stroke,
            );
            line(p(-0.31, -0.13), p(0.31, -0.13));
            line(p(-0.10, -0.13), p(-0.10, 0.02));
            line(p(0.10, -0.13), p(0.10, 0.02));
            line(p(-0.10, 0.02), p(0.10, 0.02));
        }
        Icon::Database => {
            let r = Rect::from_center_size(c + Vec2::new(0.0, -0.17 * s), Vec2::new(s * 0.56, s * 0.2));
            painter.rect_stroke(r, Rounding::same(s * 0.1), stroke);
            line(p(-0.28, -0.17), p(-0.28, 0.27));
            line(p(0.28, -0.17), p(0.28, 0.27));
            painter.rect_stroke(
                Rect::from_center_size(c + Vec2::new(0.0, 0.27 * s), Vec2::new(s * 0.56, s * 0.14)),
                Rounding::same(s * 0.07),
                stroke,
            );
            line(p(-0.28, 0.06), p(0.28, 0.06));
        }
        Icon::Firewall => {
            for row in 0..3 {
                let y = -0.22 + row as f32 * 0.20;
                line(p(-0.34, y), p(0.34, y));
                let offset = if row % 2 == 0 { 0.0 } else { 0.16 };
                line(p(-0.08 + offset, y), p(-0.08 + offset, y + 0.20));
                line(p(0.12 + offset - 0.16, y), p(0.12 + offset - 0.16, y + 0.20));
            }
            line(p(-0.34, 0.38), p(0.34, 0.38));
            line(p(-0.34, -0.22), p(-0.34, 0.38));
            line(p(0.34, -0.22), p(0.34, 0.38));
        }
        Icon::Grid => {
            for (x, y) in [(-0.3, -0.3), (0.08, -0.3), (-0.3, 0.08), (0.08, 0.08)] {
                painter.rect_filled(
                    Rect::from_min_size(p(x, y), Vec2::splat(s * 0.22)),
                    Rounding::same(2.0),
                    color,
                );
            }
        }
        Icon::Monitor => {
            painter.rect_stroke(
                Rect::from_center_size(c + Vec2::new(0.0, -0.08 * s), Vec2::new(s * 0.68, s * 0.46)),
                Rounding::same(2.0),
                stroke,
            );
            line(p(-0.10, 0.32), p(0.10, 0.32));
            line(p(0.0, 0.15), p(0.0, 0.32));
        }
        Icon::Gear => {
            painter.circle_stroke(c, s * 0.20, stroke);
            painter.circle_stroke(c, s * 0.07, stroke);
            for i in 0..8 {
                let a = i as f32 * std::f32::consts::TAU / 8.0;
                line(
                    Pos2::new(c.x + a.cos() * s * 0.23, c.y + a.sin() * s * 0.23),
                    Pos2::new(c.x + a.cos() * s * 0.36, c.y + a.sin() * s * 0.36),
                );
            }
        }
        Icon::Search => {
            painter.circle_stroke(c + Vec2::new(-0.05, -0.05) * s, s * 0.23, stroke);
            line(p(0.12, 0.12), p(0.34, 0.34));
        }
        Icon::Chevron => {
            line(p(0.06, -0.25), p(0.25, 0.0));
            line(p(0.25, 0.0), p(0.06, 0.25));
        }
        Icon::Back => {
            line(p(0.16, -0.30), p(-0.16, 0.0));
            line(p(-0.16, 0.0), p(0.16, 0.30));
            line(p(-0.16, 0.0), p(0.34, 0.0));
        }
        Icon::Folder => {
            let mut pts = vec![p(-0.36, -0.24), p(-0.05, -0.24), p(0.02, -0.14), p(0.36, -0.14), p(0.36, 0.30), p(-0.36, 0.30)];
            pts.push(p(-0.36, -0.24));
            painter.add(Shape::line(pts, stroke));
        }
        Icon::File => {
            let pts = vec![p(-0.22, -0.34), p(0.10, -0.34), p(0.26, -0.16), p(0.26, 0.34), p(-0.22, 0.34), p(-0.22, -0.34)];
            painter.add(Shape::line(pts, stroke));
            line(p(0.10, -0.34), p(0.10, -0.16));
            line(p(0.10, -0.16), p(0.26, -0.16));
        }
        Icon::Play => {
            painter.add(Shape::convex_polygon(vec![p(-0.20, -0.28), p(0.28, 0.0), p(-0.20, 0.28)], color, Stroke::NONE));
        }
        Icon::Pause => {
            painter.rect_filled(Rect::from_center_size(p(-0.12, 0.0), Vec2::new(s * 0.12, s * 0.48)), Rounding::ZERO, color);
            painter.rect_filled(Rect::from_center_size(p(0.12, 0.0), Vec2::new(s * 0.12, s * 0.48)), Rounding::ZERO, color);
        }
        Icon::Stop => {
            painter.rect_filled(Rect::from_center_size(c, Vec2::splat(s * 0.42)), Rounding::same(2.0), color);
        }
        Icon::Trash => {
            line(p(-0.24, -0.24), p(0.24, -0.24));
            line(p(-0.10, -0.34), p(0.10, -0.34));
            line(p(-0.18, -0.24), p(-0.14, 0.32));
            line(p(0.18, -0.24), p(0.14, 0.32));
            line(p(-0.14, 0.32), p(0.14, 0.32));
            line(p(-0.06, -0.14), p(-0.04, 0.22));
            line(p(0.06, -0.14), p(0.04, 0.22));
        }
        Icon::Restore => {
            for i in 0..18 {
                let a = -1.0 + i as f32 * 0.16;
                let b = -0.84 + i as f32 * 0.16;
                line(
                    Pos2::new(c.x + a.cos() * s * 0.27, c.y + a.sin() * s * 0.27),
                    Pos2::new(c.x + b.cos() * s * 0.27, c.y + b.sin() * s * 0.27),
                );
            }
            line(p(-0.34, -0.16), p(-0.34, 0.04));
            line(p(-0.34, 0.04), p(-0.12, 0.04));
        }
        Icon::Bug => {
            painter.circle_stroke(c, s * 0.19, stroke);
            line(p(0.0, -0.19), p(0.0, 0.19));
            line(p(-0.19, 0.0), p(0.19, 0.0));
            for (x, y) in [(-0.28, -0.24), (0.28, -0.24), (-0.34, 0.0), (0.34, 0.0), (-0.28, 0.26), (0.28, 0.26)] {
                line(p(x * 0.7, y * 0.7), p(x, y));
            }
        }
        Icon::Check => {
            line(p(-0.30, 0.02), p(-0.08, 0.24));
            line(p(-0.08, 0.24), p(0.32, -0.25));
        }
        Icon::Warning => {
            painter.add(Shape::convex_polygon(vec![p(0.0, -0.34), p(0.38, 0.28), p(-0.38, 0.28)], Color32::TRANSPARENT, stroke));
            line(p(0.0, -0.12), p(0.0, 0.10));
            painter.circle_filled(p(0.0, 0.20), s * 0.035, color);
        }
        Icon::Clock => {
            painter.circle_stroke(c, s * 0.31, stroke);
            line(c, p(0.0, -0.22));
            line(c, p(0.16, 0.07));
        }
        Icon::Lock => {
            painter.rect_stroke(
                Rect::from_center_size(c + Vec2::new(0.0, 0.10 * s), Vec2::new(s * 0.50, s * 0.38)),
                Rounding::same(2.0),
                stroke,
            );
            for i in 0..12 {
                let a = std::f32::consts::PI + i as f32 * std::f32::consts::PI / 11.0;
                line(
                    Pos2::new(c.x + a.cos() * s * 0.22, c.y + a.sin() * s * 0.22),
                    Pos2::new(c.x + a.cos() * s * 0.22, c.y + a.sin() * s * 0.22 + s * 0.12),
                );
            }
        }
        Icon::Refresh => {
            for i in 0..22 {
                let a = 0.4 + i as f32 * 0.18;
                let b = 0.58 + i as f32 * 0.18;
                line(
                    Pos2::new(c.x + a.cos() * s * 0.28, c.y + a.sin() * s * 0.28),
                    Pos2::new(c.x + b.cos() * s * 0.28, c.y + b.sin() * s * 0.28),
                );
            }
            line(p(0.18, -0.30), p(0.30, -0.30));
            line(p(0.30, -0.30), p(0.30, -0.18));
        }
        Icon::Download => {
            line(p(0.0, -0.30), p(0.0, 0.12));
            line(p(-0.20, -0.06), p(0.0, 0.14));
            line(p(0.20, -0.06), p(0.0, 0.14));
            line(p(-0.30, 0.24), p(-0.30, 0.32));
            line(p(-0.30, 0.32), p(0.30, 0.32));
            line(p(0.30, 0.32), p(0.30, 0.24));
        }
        Icon::External => {
            painter.rect_stroke(
                Rect::from_center_size(c + Vec2::new(-0.06, 0.06) * s, Vec2::new(s * 0.5, s * 0.5)),
                Rounding::same(2.0),
                stroke,
            );
            line(p(0.04, -0.04), p(0.32, -0.32));
            line(p(0.12, -0.32), p(0.32, -0.32));
            line(p(0.32, -0.32), p(0.32, -0.12));
        }
        Icon::Plus => {
            line(p(-0.28, 0.0), p(0.28, 0.0));
            line(p(0.0, -0.28), p(0.0, 0.28));
        }
        Icon::Cpu => {
            let r = Rect::from_center_size(c, Vec2::splat(s * 0.42));
            painter.rect_stroke(r, Rounding::same(2.0), stroke);
            for i in 0..3 {
                let off = -0.13 + i as f32 * 0.13;
                line(p(off, -0.34), p(off, -0.21));
                line(p(off, 0.21), p(off, 0.34));
                line(p(-0.34, off), p(-0.21, off));
                line(p(0.21, off), p(0.34, off));
            }
        }
        Icon::Globe => {
            painter.circle_stroke(c, s * 0.32, stroke);
            for i in 0..16 {
                let a = i as f32 * std::f32::consts::TAU / 16.0;
                line(
                    Pos2::new(c.x + a.cos() * s * 0.32, c.y + a.sin() * s * 0.32),
                    Pos2::new(c.x + a.cos() * s * 0.32, c.y + a.sin() * s * 0.32),
                );
            }
            painter.add(Shape::line(
                vec![p(-0.16, -0.32), p(-0.05, 0.0), p(-0.16, 0.32)],
                stroke,
            ));
            painter.add(Shape::line(
                vec![p(0.16, -0.32), p(0.05, 0.0), p(0.16, 0.32)],
                stroke,
            ));
            line(p(-0.30, 0.0), p(0.30, 0.0));
        }
        Icon::Vpn => {
            // Globe with a small padlock: private, self-hosted networking.
            painter.circle_stroke(c + Vec2::new(0.0, -0.05 * s), s * 0.26, stroke);
            for i in 0..16 {
                let a = i as f32 * std::f32::consts::TAU / 16.0;
                painter.circle_filled(
                    Pos2::new(
                        c.x + a.cos() * s * 0.26,
                        c.y - 0.05 * s + a.sin() * s * 0.26,
                    ),
                    s * 0.012,
                    color,
                );
            }
            line(p(-0.26, -0.05), p(0.26, -0.05));
            painter.add(Shape::line(
                vec![p(-0.10, -0.31), p(-0.04, -0.05), p(-0.10, 0.21)],
                stroke,
            ));
            painter.add(Shape::line(
                vec![p(0.10, -0.31), p(0.04, -0.05), p(0.10, 0.21)],
                stroke,
            ));
            painter.rect_filled(
                Rect::from_center_size(c + Vec2::new(0.0, 0.24 * s), Vec2::new(s * 0.34, s * 0.26)),
                Rounding::same(2.0),
                color,
            );
            painter.rect_stroke(
                Rect::from_center_size(c + Vec2::new(0.0, 0.19 * s), Vec2::new(s * 0.20, s * 0.18)),
                Rounding::same(2.0),
                stroke,
            );
        }
        Icon::Eye => {
            painter.add(Shape::line(
                vec![p(-0.36, 0.0), p(-0.16, -0.16), p(0.0, -0.20), p(0.16, -0.16), p(0.36, 0.0), p(0.16, 0.16), p(0.0, 0.20), p(-0.16, 0.16), p(-0.36, 0.0)],
                stroke,
            ));
            painter.circle_filled(c, s * 0.07, color);
        }
        Icon::Virus => {
            painter.circle_stroke(c, s * 0.17, stroke);
            for i in 0..8 {
                let a = i as f32 * std::f32::consts::TAU / 8.0;
                line(
                    Pos2::new(c.x + a.cos() * s * 0.20, c.y + a.sin() * s * 0.20),
                    Pos2::new(c.x + a.cos() * s * 0.34, c.y + a.sin() * s * 0.34),
                );
                painter.circle_filled(
                    Pos2::new(c.x + a.cos() * s * 0.36, c.y + a.sin() * s * 0.36),
                    s * 0.035,
                    color,
                );
            }
        }
        Icon::Sparkle => {
            painter.add(Shape::convex_polygon(
                vec![p(0.0, -0.36), p(0.08, -0.08), p(0.36, 0.0), p(0.08, 0.08), p(0.0, 0.36), p(-0.08, 0.08), p(-0.36, 0.0), p(-0.08, -0.08)],
                color,
                Stroke::NONE,
            ));
        }
        Icon::User => {
            painter.circle_stroke(c + Vec2::new(0.0, -0.13 * s), s * 0.13, stroke);
            for i in 0..15 {
                let a = std::f32::consts::PI + i as f32 * std::f32::consts::PI / 14.0;
                line(
                    Pos2::new(c.x + a.cos() * s * 0.27, c.y + 0.10 * s + a.sin() * s * 0.22),
                    Pos2::new(c.x + a.cos() * s * 0.27, c.y + 0.10 * s + a.sin() * s * 0.22),
                );
            }
            painter.add(Shape::line(
                (0..17)
                    .map(|i| {
                        let a = std::f32::consts::PI + i as f32 * std::f32::consts::PI / 16.0;
                        Pos2::new(c.x + a.cos() * s * 0.30, c.y + 0.12 * s + a.sin() * s * 0.25)
                    })
                    .collect(),
                stroke,
            ));
        }
        Icon::Close => {
            line(p(-0.25, -0.25), p(0.25, 0.25));
            line(p(0.25, -0.25), p(-0.25, 0.25));
        }
        Icon::Network => {
            painter.circle_stroke(c + Vec2::new(0.0, -0.24 * s), s * 0.10, stroke);
            painter.circle_stroke(c + Vec2::new(-0.27 * s, 0.22 * s), s * 0.10, stroke);
            painter.circle_stroke(c + Vec2::new(0.27 * s, 0.22 * s), s * 0.10, stroke);
            line(p(0.0, -0.14), p(-0.22, 0.15));
            line(p(0.0, -0.14), p(0.22, 0.15));
        }
        Icon::Key => {
            painter.circle_stroke(c + Vec2::new(-0.12, -0.02) * s, s * 0.16, stroke);
            line(p(0.0, 0.08), p(0.32, 0.32));
            line(p(0.16, 0.18), p(0.24, 0.10));
            line(p(0.24, 0.25), p(0.32, 0.17));
        }
        Icon::Scan => {
            painter.circle_stroke(c, s * 0.30, stroke);
            line(p(-0.36, 0.0), p(0.36, 0.0));
            line(p(0.0, -0.36), p(0.0, 0.36));
            painter.circle_filled(c, s * 0.05, color);
        }
    }
}

#[derive(Clone, Copy, PartialEq, Eq)]
pub enum ShieldSymbol {
    None,
    Check,
    Warning,
    Lock,
}

pub fn draw_shield(painter: &Painter, rect: Rect, fill: Color32, symbol: ShieldSymbol) {
    let c = rect.center();
    let s = rect.width().min(rect.height());
    let pts = vec![
        Pos2::new(c.x, c.y - 0.46 * s),
        Pos2::new(c.x + 0.38 * s, c.y - 0.32 * s),
        Pos2::new(c.x + 0.35 * s, c.y + 0.10 * s),
        Pos2::new(c.x, c.y + 0.46 * s),
        Pos2::new(c.x - 0.35 * s, c.y + 0.10 * s),
        Pos2::new(c.x - 0.38 * s, c.y - 0.32 * s),
    ];
    painter.add(Shape::convex_polygon(pts, fill, Stroke::NONE));
    let white = Color32::from_rgb(0x0b, 0x22, 0x12);
    let stroke = Stroke::new((s * 0.075).clamp(1.5, 3.0), white);
    match symbol {
        ShieldSymbol::None => {}
        ShieldSymbol::Check => {
            painter.line_segment(
                [
                    Pos2::new(c.x - 0.17 * s, c.y + 0.0 * s),
                    Pos2::new(c.x - 0.04 * s, c.y + 0.14 * s),
                ],
                stroke,
            );
            painter.line_segment(
                [
                    Pos2::new(c.x - 0.04 * s, c.y + 0.14 * s),
                    Pos2::new(c.x + 0.20 * s, c.y - 0.14 * s),
                ],
                stroke,
            );
        }
        ShieldSymbol::Warning => {
            painter.line_segment(
                [
                    Pos2::new(c.x, c.y - 0.16 * s),
                    Pos2::new(c.x, c.y + 0.08 * s),
                ],
                stroke,
            );
            painter.circle_filled(Pos2::new(c.x, c.y + 0.18 * s), s * 0.035, white);
        }
        ShieldSymbol::Lock => {
            painter.rect_stroke(
                Rect::from_center_size(c + Vec2::new(0.0, 0.06 * s), Vec2::new(s * 0.22, s * 0.19)),
                Rounding::same(1.5),
                Stroke::new((s * 0.05).clamp(1.2, 2.5), white),
            );
            painter.circle_stroke(
                c + Vec2::new(0.0, -0.08 * s),
                s * 0.08,
                Stroke::new((s * 0.05).clamp(1.2, 2.5), white),
            );
        }
    }
}

pub fn empty_state(ui: &mut Ui, icon_kind: Icon, title: &str, text: &str) {
    ui.vertical_centered(|ui| {
        ui.add_space(10.0);
        let (rect, _) = ui.allocate_exact_size(Vec2::splat(52.0), Sense::hover());
        icon(ui.painter(), rect, icon_kind, FAINT);
        ui.add_space(8.0);
        ui.label(RichText::new(title).font(bold(16.0)).color(TEXT));
        ui.label(RichText::new(text).size(13.0).color(MUTED));
        ui.add_space(8.0);
    });
}

pub fn icon_data() -> egui::IconData {
    let size = 64u32;
    let mut rgba = vec![0u8; (size * size * 4) as usize];
    for y in 0..size {
        for x in 0..size {
            let nx = (x as f32 - 32.0) / 32.0;
            let ny = (y as f32 - 32.0) / 32.0;
            let inside = ny > -0.9 && ny < 0.85 && nx.abs() < 0.75 - ny.abs() * 0.35;
            let idx = ((y * size + x) * 4) as usize;
            if inside {
                rgba[idx] = 0x60;
                rgba[idx + 1] = 0xcd;
                rgba[idx + 2] = 0xff;
                rgba[idx + 3] = 255;
            }
        }
    }
    egui::IconData {
        rgba,
        width: size,
        height: size,
    }
}
