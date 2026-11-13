use eframe::egui::Context;
use std::sync::Mutex;
use std::time::{Duration, Instant};

const REPAINT_INTERVAL: Duration = Duration::from_millis(10);

pub(crate) struct RepaintGate {
    ctx: Context,
    last_frame: Mutex<Instant>,
    pending: Mutex<Option<Instant>>,
}

impl RepaintGate {
    pub(crate) fn new(ctx: Context) -> Self {
        Self {
            ctx,
            last_frame: Mutex::new(Instant::now()),
            pending: Mutex::new(None),
        }
    }

    pub(crate) fn mark_frame(&self) {
        let now = Instant::now();
        let mut last =
            self.last_frame.lock().unwrap_or_else(|e| e.into_inner());
        *last = now;
        drop(last);
        let mut pending =
            self.pending.lock().unwrap_or_else(|e| e.into_inner());
        if let Some(until) = *pending {
            if now >= until {
                *pending = None;
            }
        }
    }

    pub(crate) fn request(&self) {
        let now = Instant::now();
        let mut pending =
            self.pending.lock().unwrap_or_else(|e| e.into_inner());
        if let Some(until) = *pending {
            if now < until {
                return;
            }
            *pending = None;
        }
        let last = *self.last_frame.lock().unwrap_or_else(|e| e.into_inner());
        let elapsed = now.saturating_duration_since(last);
        if elapsed >= REPAINT_INTERVAL {
            *pending = Some(now);
            drop(pending);
            self.ctx.request_repaint();
        } else {
            let until = last + REPAINT_INTERVAL;
            *pending = Some(until);
            drop(pending);
            self.ctx.request_repaint_after(until - now);
        }
    }
}
