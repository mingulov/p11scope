//! SPDX-License-Identifier: GPL-3.0-or-later
//! SPDX-FileCopyrightText: 2026 Denis Mingulov <denis@mingulov.com>
//! The hot-path guard (plan row E4).
//!
//! `architecture/hot-path.toml` lists the files on the per-event capture
//! path with a `dyn` / generic-parameter counter per file (see
//! [`crate::scan::count_hot_metrics` for the definitions). [`check`]
//! returns one typed [`HotRecord`] per violation; an empty list is the
//! pass:
//!
//! * [`HotRecord::DynGrew`] / [`HotRecord::GenericsGrew`] — an observed
//!   count above the recorded upper bound. Dynamic dispatch and new
//!   generics on the hot path need a conscious ratchet bump.
//! * [`HotRecord::StaleHotFile`] — a listed file missing from the tree:
//!   lower the ratchet by removing it.
//!
//! Counts below the recorded bound pass (upper bounds, not pins). Only
//! `mode = "ratchet"` exists in 0.8.1; `deny` arrives with 85-D1.

use std::collections::BTreeMap;
use std::path::Path;

use serde::{Deserialize, Serialize};

use crate::LayeredgesError;
use crate::scan::count_hot_metrics;

/// One hot-path verdict. Structurally compared (exact equality), never
/// matched as text.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
#[serde(tag = "kind", rename_all = "snake_case")]
pub enum HotRecord {
    /// An observed `dyn` count above the recorded upper bound.
    DynGrew {
        /// Hot file, relative to the tree root (`src/...`).
        file: String,
        /// Observed `dyn` sites.
        observed: u64,
        /// Recorded upper bound.
        allowed: u64,
    },
    /// An observed generic-parameter count above the recorded bound.
    GenericsGrew {
        /// Hot file, relative to the tree root (`src/...`).
        file: String,
        /// Observed generic parameters.
        observed: u64,
        /// Recorded upper bound.
        allowed: u64,
    },
    /// A listed file missing from the tree: lower the ratchet.
    StaleHotFile {
        /// Listed file that does not exist.
        file: String,
    },
}

#[derive(Debug, Deserialize)]
struct RatchetFile {
    mode: String,
    files: BTreeMap<String, HotEntry>,
}

#[derive(Debug, Deserialize, Clone, Copy)]
#[serde(deny_unknown_fields)]
struct HotEntry {
    #[serde(default, rename = "dyn")]
    dyn_count: u64,
    #[serde(default)]
    generics: u64,
}

/// Scan the hot files of `tree_root` against the ratchet at
/// `ratchet_path`. Returns the verdict records (empty is the pass), in
/// deterministic order.
pub fn check(tree_root: &Path, ratchet_path: &Path) -> Result<Vec<HotRecord>, LayeredgesError> {
    let text = std::fs::read_to_string(ratchet_path).map_err(|e| LayeredgesError::Io {
        path: ratchet_path.to_path_buf(),
        message: e.to_string(),
    })?;
    let file: RatchetFile = toml::from_str(&text).map_err(|e| LayeredgesError::Spec {
        message: format!("{}: invalid TOML: {e}", ratchet_path.display()),
    })?;
    if file.mode != "ratchet" {
        return Err(LayeredgesError::Spec {
            message: format!(
                "{}: mode is {:?}, only \"ratchet\" exists in 0.8.1",
                ratchet_path.display(),
                file.mode
            ),
        });
    }
    let mut records = Vec::new();
    for (name, entry) in &file.files {
        let rel = Path::new(name);
        if !tree_root.join(rel).is_file() {
            records.push(HotRecord::StaleHotFile { file: name.clone() });
            continue;
        }
        let (dyn_count, generics) = count_hot_metrics(tree_root, rel)?;
        if dyn_count > entry.dyn_count {
            records.push(HotRecord::DynGrew {
                file: name.clone(),
                observed: dyn_count,
                allowed: entry.dyn_count,
            });
        }
        if generics > entry.generics {
            records.push(HotRecord::GenericsGrew {
                file: name.clone(),
                observed: generics,
                allowed: entry.generics,
            });
        }
    }
    Ok(records)
}
