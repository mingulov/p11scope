//! SPDX-License-Identifier: GPL-3.0-or-later
//! SPDX-FileCopyrightText: 2026 Denis Mingulov <denis@mingulov.com>
//! The `kind` row: which R4 declaration form applies to a file, whether it
//! is `#[path]`-loaded, and where its children live.

use serde::{Deserialize, Serialize};

use crate::MoveError;
use crate::git::{exists_at, path_loaded_map};
use crate::moves::{dirname, is_mod_rs, is_tests_root, r3_child_dir};

/// The declaration row that applies to one file.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct KindRow {
    /// Repo-relative path the row was computed for.
    pub file: String,
    /// `test-root`, `mod-file` or `module-file`.
    pub row: String,
    /// True when a `#[path]` (or a `cfg_attr` carrying `path`) names the
    /// file at the revision.
    pub path_loaded: bool,
    /// The declaration form to use (`<child>` is the child stem).
    pub decl: String,
    /// The child directory (repo-relative, trailing `/` unless empty).
    pub child_dir: String,
}

/// Compute the R4 row for repo-relative `rel` at `rev`.
pub fn kind_of(top: &std::path::Path, rel: &str, rev: &str) -> Result<KindRow, MoveError> {
    if !exists_at(top, rev, rel)? {
        return Err(MoveError::Usage(format!(
            "movecheck kind: {rel} does not exist at {rev}"
        )));
    }
    let loaded = path_loaded_map(top, rev, &[rel.to_owned()])?;
    let path_loaded = loaded.contains(rel);
    let row = if is_tests_root(rel) {
        "test-root"
    } else if is_mod_rs(rel) {
        "mod-file"
    } else {
        "module-file"
    };
    let child_dir = r3_child_dir(rel);
    let dir = dirname(rel);
    let prefix = if dir.is_empty() {
        String::new()
    } else {
        format!("{dir}/")
    };
    let relative = child_dir
        .strip_prefix(prefix.as_str())
        .unwrap_or(&child_dir);
    let decl = if row == "test-root" || path_loaded {
        format!("#[path = \"{relative}<child>.rs\"] mod <child>;")
    } else {
        "mod <child>;".to_owned()
    };
    Ok(KindRow {
        file: rel.to_owned(),
        row: row.to_owned(),
        path_loaded,
        decl,
        child_dir,
    })
}
