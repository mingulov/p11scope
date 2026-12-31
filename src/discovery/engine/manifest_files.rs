//! SPDX-License-Identifier: GPL-3.0-or-later
//! SPDX-FileCopyrightText: 2026 Denis Mingulov
//! split-from: src/discovery/engine.rs

use super::*;

/// Reads, parses and schema-checks one `--manifest`.
pub(crate) fn read_manifest_file(path: &Path) -> Result<Manifest> {
    let text = read_manifest(path)
        .map_err(|error| anyhow!("reading manifest {}: {error}", path.display()))?;
    parse_manifest_text(&text, path)
}

pub(crate) fn parse_manifest_text(text: &str, path: &Path) -> Result<Manifest> {
    let document: serde_json::Value = serde_json::from_str(text)
        .with_context(|| format!("parsing manifest {}", path.display()))?;
    if document.get("schema").and_then(serde_json::Value::as_str) != Some(SCHEMA) {
        bail!(
            "manifest schema mismatch: got {:?}, this build expects {SCHEMA:?}; \
             make a new manifest with `p11scope-manifest <provider.so> -o <manifest.json>`",
            document.get("schema")
        );
    }
    let manifest: Manifest = serde_json::from_str(text)
        .with_context(|| format!("parsing manifest {}", path.display()))?;
    Ok(manifest)
}
