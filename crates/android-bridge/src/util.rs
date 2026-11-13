use anyhow::{Result as AnyhowResult, anyhow};
use detector_common::constants::CERT_DIR;
use std::fmt::Display;
use std::fs::read_to_string;
use std::path::Path;

use crate::StartResult;

pub(crate) fn ok() -> StartResult {
    StartResult {
        ok: true,
        error: String::new(),
    }
}

pub(crate) fn err(e: impl Display) -> StartResult {
    StartResult {
        ok: false,
        error: e.to_string(),
    }
}

pub(crate) fn read_cert(base: &Path, name: &str) -> AnyhowResult<String> {
    read_to_string(base.join(CERT_DIR).join(name))
        .or_else(|_| read_to_string(base.join(name)))
        .map_err(|e| anyhow!("read {name}: {e}"))
}
