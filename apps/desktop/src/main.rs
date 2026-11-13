#![cfg_attr(not(debug_assertions), windows_subsystem = "windows")]

mod app;
mod constants;
mod ui;

use eframe::egui::{Color32, ViewportBuilder, Visuals};
use eframe::{NativeOptions, Result as EframeResult, run_native};
use tokio::runtime::{Handle, Runtime};

fn main() -> EframeResult<()> {
    let rt = Runtime::new().expect("create tokio runtime");
    let _guard = rt.enter();
    let options = NativeOptions {
        viewport: ViewportBuilder::default().with_inner_size([840.0, 640.0]),
        ..Default::default()
    };
    run_native(
        "Site Info Detector",
        options,
        Box::new(|cc| {
            let mut visuals = Visuals::dark();
            visuals.panel_fill = Color32::BLACK;
            visuals.window_fill = Color32::BLACK;
            visuals.extreme_bg_color = Color32::from_gray(20);
            visuals.faint_bg_color = Color32::from_gray(20);
            visuals.override_text_color = Some(Color32::WHITE);
            cc.egui_ctx.set_visuals(visuals);
            #[cfg(debug_assertions)]
            cc.egui_ctx
                .style_mut(|style| style.debug.show_unaligned = false);
            Ok(Box::new(app::RelayApp::new(
                Handle::current(),
                cc.egui_ctx.clone(),
            )))
        }),
    )
}
