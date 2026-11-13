use eframe::egui::{
    self, Align, Align2, Color32, Layout, Pos2, Rect, Sense, Shape, Stroke,
    Vec2,
};
use eframe::{App, Frame};
use egui::text::LayoutJob;
use egui::{
    Button, CentralPanel, Context, FontId, Label, Painter, Response, RichText,
    SelectableLabel, StrokeKind, TextEdit, Ui, UiBuilder, Window,
};

use detector_constants::limits::{
    MAX_CAPTURE_RELAY_CONNECTIONS, MAX_COLLECTOR_CAPTURE_CONNECTIONS,
    MAX_STORAGE_COLLECTOR_CONNECTIONS,
};

use crate::app::{ModuleMode, RelayApp, module_port};
use crate::constants::*;
use storage::own_ip::own_lan_ipv4s;

impl App for RelayApp {
    fn update(&mut self, ctx: &Context, _frame: &mut Frame) {
        self.repaint.mark_frame();
        self.poll_relay_error();
        self.poll_module_stats();
        CentralPanel::default().show(ctx, |ui| {
            let total = ui.available_rect_before_wrap();
            self.draw_root(ui, total);
        });
        self.draw_sudo_prompt(ctx);
    }
}

impl RelayApp {
    fn draw_root(&mut self, ui: &mut Ui, total: Rect) {
        let mut main_ui = ui.new_child(
            UiBuilder::new()
                .max_rect(total)
                .layout(Layout::top_down(Align::Min)),
        );
        let s = ui_scale(total);
        main_ui.horizontal(|ui| {
            if ui
                .add_sized(
                    [INFO_BUTTON_WIDTH * s, INFO_BUTTON_HEIGHT * s],
                    Button::new(
                        RichText::new("Инфо").size(INFO_FONT_SIZE * s),
                    ),
                )
                .clicked()
            {
                self.show_info = true;
            }
            let device_ip = match own_lan_ipv4s().first() {
                Some(ip) => ip.to_string(),
                None => String::new(),
            };
            ui.with_layout(Layout::right_to_left(Align::Center), |ui| {
                ui.label(
                    RichText::new(device_ip)
                        .size(INFO_FONT_SIZE * s)
                        .color(Color32::WHITE),
                );
            });
        });
        self.draw_chain(&mut main_ui, s);
        self.draw_info_window(&main_ui.ctx().clone(), s);
    }

    fn draw_chain(&mut self, ui: &mut Ui, s: f32) {
        let avail_h = ui.available_height().max(0.0);

        let block_w = BLOCK_WIDTH * s;
        let block_h = BLOCK_HEIGHT * s;
        let arrow_w = ARROW_WIDTH * s;
        let item_spacing_x = ITEM_SPACING_X * s;
        let count = self.modules.len() as f32;
        let total_w = count * block_w
            + (count - 1.0) * arrow_w
            + (2.0 * count - 2.0) * item_spacing_x;

        let ypad = ((avail_h - block_h) * 0.5).max(0.0);
        ui.add_space(ypad);
        ui.horizontal(|ui| {
            let pad = ((ui.available_width() - total_w) * 0.5).max(0.0);
            ui.add_space(pad);
            ui.spacing_mut().item_spacing =
                Vec2::new(item_spacing_x, ITEM_SPACING_Y * s);

            for i in 0..self.modules.len() {
                let id = self.modules[i].name;
                let label = module_label(id);
                let running = self.is_module_running(id);
                let is_relay = id == "Relay";
                let show_stats =
                    !is_relay && self.modules[i].mode == ModuleMode::Local;
                let conn_count = if running {
                    self.modules[i].connections
                } else {
                    0
                };
                let has_external = running && self.modules[i].has_external;

                let (rect, _) = ui.allocate_exact_size(
                    Vec2::new(block_w, block_h),
                    Sense::hover(),
                );
                ui.painter().rect_stroke(
                    rect,
                    CORNER_RADIUS,
                    Stroke::new(STROKE_WIDTH, Color32::GRAY),
                    StrokeKind::Inside,
                );

                let inner = rect.shrink(INNER_PADDING * s);
                let top_band_h = BAND_HEIGHT * s;
                let bottom_band_h = BAND_HEIGHT * s;
                let band_pad = BAND_PADDING * s;
                let title_font = FontId::proportional(TITLE_FONT_SIZE * s);
                let title_h =
                    ui.fonts(|f| f.row_height(&title_font)) * TITLE_LINE_COUNT;
                let mode_h = MODE_HEIGHT * s;
                let addr_h = ADDRESS_HEIGHT * s;
                let status_h = STATUS_HEIGHT * s;
                let psize = POWER_SIZE * s;
                let gap = GAP * s;
                let mid_h = if is_relay {
                    0.0
                } else {
                    gap + mode_h + gap + addr_h
                };
                let body_h =
                    (inner.height() - top_band_h - bottom_band_h).max(0.0);
                let free =
                    (body_h - title_h - mid_h - psize - status_h).max(0.0);
                let space = if is_relay {
                    (free - gap).max(0.0)
                } else {
                    free * CENTER_FRACTION
                };

                let top_rect = Rect::from_min_size(
                    inner.min,
                    Vec2::new(inner.width(), top_band_h),
                );
                let bottom_rect = Rect::from_min_size(
                    Pos2::new(inner.min.x, inner.max.y - bottom_band_h),
                    Vec2::new(inner.width(), bottom_band_h),
                );
                let body_rect = Rect::from_min_max(
                    Pos2::new(inner.min.x, top_rect.max.y),
                    Pos2::new(inner.max.x, bottom_rect.min.y),
                );

                if !is_relay {
                    let wifi_color = if show_stats && has_external {
                                Color32::from_rgb(
                                    WIFI_EXTERNAL_COLOR.0,
                                    WIFI_EXTERNAL_COLOR.1,
                                    WIFI_EXTERNAL_COLOR.2,
                                )
                    } else {
                        Color32::GRAY
                    };
                    draw_wifi_icon(
                        ui.painter(),
                        Pos2::new(top_rect.center().x, top_rect.center().y),
                        WIFI_ICON_SIZE * s,
                        wifi_color,
                    );
                    if show_stats {
                        let signal_color = if conn_count > 0 {
                            Color32::from_rgb(
                                SIGNAL_ACTIVE_COLOR.0,
                                SIGNAL_ACTIVE_COLOR.1,
                                SIGNAL_ACTIVE_COLOR.2,
                            )
                        } else {
                            Color32::GRAY
                        };
                        let signal_size = SIGNAL_ICON_SIZE * s;
                        let font = FontId::proportional(SIGNAL_FONT_SIZE * s);
                        let max_conn = module_max_connections(id);
                        let text = format!("{}/{}", conn_count, max_conn);
                        let text_w = ui.fonts(|f| {
                            f.layout_no_wrap(
                                text.clone(),
                                font.clone(),
                                signal_color,
                            )
                            .size()
                            .x
                        });
                        let icon_w = signal_icon_width(signal_size);
                        let gap = SIGNAL_GAP * s;
                        let total_w = icon_w + gap + text_w;
                        let start_x =
                            bottom_rect.center().x - total_w * CENTER_FRACTION;
                        draw_signal_icon(
                            ui.painter(),
                            Pos2::new(
                                start_x + icon_w * CENTER_FRACTION,
                                bottom_rect.center().y,
                            ),
                            signal_size,
                            signal_color,
                        );
                        ui.painter().text(
                            Pos2::new(
                                start_x + icon_w + gap,
                                bottom_rect.center().y,
                            ),
                            Align2::LEFT_CENTER,
                            text,
                            font,
                            signal_color,
                        );
                    }
                }

                let mut u = ui.new_child(
                    UiBuilder::new()
                        .max_rect(body_rect.shrink2(Vec2::new(0.0, band_pad)))
                        .layout(Layout::top_down(Align::Center)),
                );
                u.set_clip_rect(body_rect);
                u.spacing_mut().item_spacing.y = 0.0;
                let (title_rect, _) = u.allocate_exact_size(
                    Vec2::new(inner.width(), title_h),
                    Sense::hover(),
                );
                let mut title_job = LayoutJob::simple(
                    label.to_owned(),
                    title_font,
                    u.visuals().text_color(),
                    title_rect.width(),
                );
                title_job.halign = Align::Center;
                title_job.justify = false;
                let title_galley = u.fonts(|f| f.layout_job(title_job));
                u.painter().with_clip_rect(title_rect).galley(
                    Pos2::new(title_rect.center().x, title_rect.top()),
                    title_galley,
                    u.visuals().text_color(),
                );
                u.add_space(space);

                if !is_relay {
                    u.allocate_ui_with_layout(
                        Vec2::new(inner.width(), mode_h),
                        Layout::left_to_right(Align::Center),
                        |ui| {
                            ui.set_clip_rect(inner);
                            ui.spacing_mut().item_spacing.x =
                                SPACING_X_SMALL * s;
                            let w = ((inner.width() - SPACING_X_SMALL * s)
                                * CENTER_FRACTION)
                                .max(0.0);
                            if ui
                                .add_sized(
                                    [w, mode_h],
                                    SelectableLabel::new(
                                        self.modules[i].mode
                                            == ModuleMode::Local,
                                        RichText::new("Локально")
                                            .size(MODE_SELECT_FONT_SIZE * s),
                                    ),
                                )
                                .clicked()
                            {
                                self.set_module_mode(id, ModuleMode::Local);
                            }

                            if ui
                                .add_sized(
                                    [w, mode_h],
                                    SelectableLabel::new(
                                        self.modules[i].mode
                                            == ModuleMode::Network,
                                            RichText::new("По сети")
                                                .size(MODE_SELECT_FONT_SIZE * s),
                                    ),
                                )
                                .clicked()
                            {
                                self.set_module_mode(id, ModuleMode::Network);
                            }
                        },
                    );
                    u.add_space(gap);
                    let addr_enabled =
                        self.modules[i].mode == ModuleMode::Network;
                    u.add_enabled_ui(addr_enabled, |ui| {
                        ui.set_clip_rect(inner);
                        let port = module_port(id)
                            .map(|p| format!(":{p}"))
                            .unwrap_or_default();
                        let port_font =
                            FontId::proportional(PORT_FONT_SIZE * s);
                        let port_w = ui.fonts(|f| {
                            f.layout_no_wrap(
                                port.clone(),
                                port_font.clone(),
                                Color32::WHITE,
                            )
                            .size()
                            .x
                        });
                        let input_w = (inner.width() - port_w).max(0.0);
                        let hint_color = Color32::from_gray(HINT_GRAY);
                        ui.allocate_ui_with_layout(
                            Vec2::new(inner.width(), addr_h),
                            Layout::left_to_right(Align::Center),
                            |ui| {
                                ui.spacing_mut().item_spacing.x = 0.0;
                                ui.add_sized(
                                    [input_w, addr_h],
                                    TextEdit::singleline(
                                        &mut self.modules[i].address,
                                    )
                                    .hint_text(
                                        RichText::new("x.x.x.x")
                                            .color(hint_color),
                                    )
                                    .font(FontId::proportional(PORT_FONT_SIZE * s))
                                    .vertical_align(Align::Center),
                                );
                                let (port_rect, _) = ui.allocate_exact_size(
                                    Vec2::new(port_w, addr_h),
                                    Sense::hover(),
                                );
                                ui.painter().text(
                                    Pos2::new(
                                        port_rect.left(),
                                        port_rect.center().y,
                                    ),
                                    Align2::LEFT_CENTER,
                                    port,
                                    port_font,
                                    Color32::WHITE,
                                );
                            },
                        );
                    });
                    u.add_space(space);
                }

                if draw_power_button(&mut u, running, psize).clicked() {
                    self.toggle_module(id);
                }
                let status = if running {
                    "Активно"
                } else {
                    "Неактивно"
                };
                u.add_sized(
                    [inner.width(), status_h],
                    Label::new(RichText::new(status).size(STATUS_FONT_SIZE * s)),
                );
                let err = self.module_error(id);
                if !err.is_empty() {
                    u.add_sized(
                        [inner.width(), status_h],
                        Label::new(
                            RichText::new(err)
                                .size(ERROR_FONT_SIZE * s)
                                .color(Color32::from_rgb(
                                    ERROR_COLOR.0,
                                    ERROR_COLOR.1,
                                    ERROR_COLOR.2,
                                )),
                        ),
                    );
                }

                if i + 1 < self.modules.len() {
                    let (arrow_rect, _) = ui.allocate_exact_size(
                        Vec2::new(arrow_w, block_h),
                        Sense::hover(),
                    );
                    let link_live =
                        running && self.modules[i].mode == ModuleMode::Local;
                    if link_live {
                        ui.painter().text(
                            arrow_rect.center(),
                            Align2::CENTER_CENTER,
                            "->",
                            FontId::proportional(ARROW_FONT_SIZE * s),
                            Color32::WHITE,
                        );
                    }
                }
            }
        });
    }
}

impl RelayApp {
    fn draw_sudo_prompt(&mut self, ctx: &Context) {
        if !self.show_sudo_prompt {
            return;
        }
        let mut confirm = false;
        Window::new("введите пароль")
            .collapsible(false)
            .resizable(false)
            .anchor(Align2::CENTER_CENTER, [0.0, 0.0])
            .fixed_size([SUDO_PROMPT_WIDTH, SUDO_PROMPT_HEIGHT])
            .show(ctx, |ui| {
                ui.vertical_centered(|ui| {
                    ui.add(
                        TextEdit::singleline(&mut self.sudo_password)
                            .password(true),
                    );
                    if !self.sudo_error.is_empty() {
                        ui.label(&self.sudo_error);
                    }
                    if ui.add(Button::new("Подтвердить")).clicked() {
                        confirm = true;
                    }
                });
            });
        if confirm {
            self.submit_sudo_password();
        }
    }

    fn draw_info_window(&mut self, ctx: &Context, s: f32) {
        if !self.show_info {
            return;
        }
        let font = FontId::proportional(INFO_FONT_SIZE * s);
        let btn_h = INFO_BUTTON_HEIGHT * s;
        let w = INFO_WINDOW_WIDTH * s;
        Window::new("Инфо")
            .collapsible(false)
            .resizable(false)
            .anchor(Align2::CENTER_CENTER, [0.0, 0.0])
            .fixed_size([w, 0.0])
            .show(ctx, |ui| {
                ui.set_max_width(w);
                ui.style_mut().override_font_id = Some(font.clone());
                ui.spacing_mut().item_spacing.y = ITEM_SPACING_Y_SMALL * s;
                ui.label(
                    "Для корректного считывания HTTPS-трафика \
нужно установить корневой сертификат (CA), \
который сгенерировало приложение.",
                );
                ui.label(
                    "Сертификат CA встроен в приложение и \
одинаков на всех устройствах. Файл ca.crt \
записывается в директорию sertificates рядом \
с приложением при запуске Capture/Storage — \
установите этот ca.crt в системное/браузерное \
хранилище доверенных CA.",
                );
                ui.label(
                    "Как и куда ставить сертификат зависит \
от операционной системы и браузера. \
Некоторые приложения используют собственное \
хранилище доверенных сертификатов и могут \
не принимать системный сертификат.",
                );
                if ui
                    .add_sized(
                        [w, btn_h],
                        Button::new(
                            RichText::new("Закрыть").size(INFO_FONT_SIZE * s),
                        ),
                    )
                    .clicked()
                {
                    self.show_info = false;
                }
            });
    }
}

fn ui_scale(total: Rect) -> f32 {
    let avail_w = total.width();
    let avail_h = total.height();
    let s_base = UI_SCALE_BASE;
    let count = MODULE_COUNT;
    let base_block_w = BLOCK_WIDTH * s_base;
    let base_block_h = BLOCK_HEIGHT * s_base;
    let base_arrow_w = ARROW_WIDTH * s_base;
    let base_gap_x = ITEM_SPACING_X * s_base;
    let base_total_w = count * base_block_w
        + (count - 1.0) * base_arrow_w
        + (2.0 * count - 2.0) * base_gap_x;
    let sx = if base_total_w > MIN_SCALE {
        (avail_w - SCALE_PADDING).max(MIN_SCALE) / base_total_w
    } else {
        MAX_SCALE
    };
    let sy = if base_block_h > MIN_SCALE {
        (avail_h - SCALE_PADDING).max(MIN_SCALE) / base_block_h
    } else {
        MAX_SCALE
    };
    (s_base * sx.min(sy).min(MAX_SCALE)).max(MIN_SCALE)
}

fn module_label(id: &str) -> &str {
    match id {
        "Relay" => "перехват трафика",
        "Capture" => "расшифровка трафика",
        "Collector" => "формирование данных",
        "Storage" => "хранилище",
        _ => id,
    }
}

fn module_max_connections(id: &str) -> usize {
    match id {
        "Capture" => MAX_CAPTURE_RELAY_CONNECTIONS,
        "Collector" => MAX_COLLECTOR_CAPTURE_CONNECTIONS,
        "Storage" => MAX_STORAGE_COLLECTOR_CONNECTIONS,
        _ => 0,
    }
}

fn draw_wifi_icon(painter: &Painter, center: Pos2, size: f32, color: Color32) {
    let stroke = Stroke::new(
        (WIFI_STROKE_FACTOR * size / WIFI_SIZE_DIVISOR).max(WIFI_MIN_STROKE),
        color,
    );
    for k in WIFI_ARC_FACTORS {
        let r = size * CENTER_FRACTION * k;
        let steps = WIFI_ARC_STEPS;
        let mut pts = Vec::with_capacity(steps + 1);
        for n in 0..=steps {
            let t = n as f32 / steps as f32;
            let a = (-160.0 + 140.0 * t).to_radians();
            pts.push(Pos2::new(center.x + r * a.cos(), center.y + r * a.sin()));
        }
        painter.add(Shape::line(pts, stroke));
    }
    painter.circle_filled(center, stroke.width * WIFI_CIRCLE_FACTOR, color);
}

fn signal_icon_width(size: f32) -> f32 {
    let bar_w = size * SIGNAL_BAR_W_RATIO;
    let gap = size * SIGNAL_GAP_RATIO;
    SIGNAL_BAR_COUNT * bar_w + SIGNAL_GAP_COUNT * gap
}

fn draw_signal_icon(
    painter: &Painter,
    center: Pos2,
    size: f32,
    color: Color32,
) {
    let bar_w = size * SIGNAL_BAR_W_RATIO;
    let gap = size * SIGNAL_GAP_RATIO;
    let max_h = size;
    let base_y = center.y + max_h * CENTER_FRACTION;
    let heights = SIGNAL_ICON_HEIGHT_LEVELS;
    let total_w = signal_icon_width(size);
    let mut x = center.x - total_w * CENTER_FRACTION;
    for h in heights {
        let bh = max_h * h;
        let rect = Rect::from_min_max(
            Pos2::new(x, base_y - bh),
            Pos2::new(x + bar_w, base_y),
        );
        painter.rect_filled(rect, SIGNAL_RECT_STROKE_WIDTH, color);
        x += bar_w + gap;
    }
}

fn draw_power_button(ui: &mut Ui, running: bool, size: f32) -> Response {
    let (rect, response) =
        ui.allocate_exact_size(Vec2::new(size, size), Sense::click());
    let color = if running {
        Color32::from_rgb(
            POWER_ON_COLOR.0,
            POWER_ON_COLOR.1,
            POWER_ON_COLOR.2,
        )
    } else {
        Color32::from_rgb(
            POWER_OFF_COLOR.0,
            POWER_OFF_COLOR.1,
            POWER_OFF_COLOR.2,
        )
    };
    let painter = ui.painter_at(rect);
    let center = Pos2::new(
        rect.center().x,
        rect.center().y + size * POWER_CENTER_Y_FACTOR,
    );
    let radius = size * POWER_RADIUS_FACTOR;
    let stroke_w = (POWER_STROKE_FACTOR * size
        / POWER_BUTTON_REFERENCE_SIZE)
        .max(POWER_MIN_STROKE);
    let stroke = Stroke::new(stroke_w, color);
    painter.add(Shape::circle_stroke(center, radius, stroke));
    let mask_w = size * POWER_MASK_WIDTH_FACTOR;
    let mask_rect = Rect::from_min_max(
        Pos2::new(
            center.x - mask_w,
            center.y - radius - size * POWER_MASK_TOP_FACTOR,
        ),
        Pos2::new(
            center.x + mask_w,
            center.y - radius * POWER_MASK_BOTTOM_FACTOR,
        ),
    );
    painter.rect_filled(mask_rect, 0.0, Color32::BLACK);
    painter.line_segment(
        [
            Pos2::new(
                center.x,
                center.y - radius - size * POWER_LINE_TOP_FACTOR,
            ),
            Pos2::new(center.x, center.y - size * POWER_LINE_BOTTOM_FACTOR),
        ],
        stroke,
    );
    response
}
