pub mod constants;
pub mod module_stats;
pub mod privileged;
mod protocol;
pub mod quic_liveness;

#[cfg(target_os = "android")]
use android_logger::{Config as AndroidLogConfig, init_once};
#[cfg(not(target_os = "android"))]
use env_logger::builder as env_log_builder;
use log::LevelFilter;

pub use protocol::*;

pub fn init_log() {
    #[cfg(target_os = "android")]
    {
        let _ = init_once(
            AndroidLogConfig::default()
                .with_max_level(LevelFilter::Info)
                .with_tag("detector"),
        );
    }
    #[cfg(not(target_os = "android"))]
    {
        let _ = env_log_builder().filter_level(LevelFilter::Info).try_init();
    }
}
