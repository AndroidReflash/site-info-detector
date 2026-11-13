use anyhow::{Context, Result};
pub use detector_common::constants::CERT_DIR;
use detector_constants::env::{
    CA_CERT_FILE, CA_KEY_FILE, CAPTURE_CERT_FILE, CAPTURE_KEY_FILE,
};
use std::fs;
use std::path::Path;

use super::embedded::{
    CA_CERT_PEM, CA_KEY_PEM, SERVER_CERT_PEM, SERVER_KEY_PEM,
};

pub struct CaptureMaterials {
    pub ca_cert_pem: String,
    pub ca_key_pem: String,
    pub server_cert_pem: String,
    pub server_key_pem: String,
}

pub fn ensure_capture_materials(base_dir: &Path) -> Result<CaptureMaterials> {
    let dir = base_dir.join(CERT_DIR);
    fs::create_dir_all(&dir)
        .with_context(|| format!("create cert dir {}", dir.display()))?;

    let materials = CaptureMaterials {
        ca_cert_pem: CA_CERT_PEM.to_string(),
        ca_key_pem: CA_KEY_PEM.to_string(),
        server_cert_pem: SERVER_CERT_PEM.to_string(),
        server_key_pem: SERVER_KEY_PEM.to_string(),
    };

    write_if_changed(&dir.join(CA_CERT_FILE), &materials.ca_cert_pem)?;
    write_if_changed(&dir.join(CA_KEY_FILE), &materials.ca_key_pem)?;
    write_if_changed(&dir.join(CAPTURE_CERT_FILE), &materials.server_cert_pem)?;
    write_if_changed(&dir.join(CAPTURE_KEY_FILE), &materials.server_key_pem)?;

    Ok(materials)
}

fn write_if_changed(path: &Path, contents: &str) -> Result<()> {
    let same = fs::read_to_string(path)
        .map(|old| old == contents)
        .unwrap_or(false);
    if !same {
        fs::write(path, contents)
            .with_context(|| format!("write {}", path.display()))?;
    }
    Ok(())
}
