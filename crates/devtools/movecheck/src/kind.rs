//! SPDX-License-Identifier: GPL-3.0-or-later
//! SPDX-FileCopyrightText: 2026 Denis Mingulov <denis@mingulov.com>
//! The `kind` row: which R4 declaration form applies to a file, whether it
//! is `#[path]`-loaded, and where its children live. All provenance
//! (test-kind, roothood, loads) comes from the revision's module graph;
//! the child directory stays the R3 recipe policy.

use serde::{Deserialize, Serialize};

use crate::MoveError;
use crate::git::{exists_at, revision_graph};
use crate::moves::{dirname, is_mod_rs, r3_child_dir};

/// The declaration row that applies to one file.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct KindRow {
    /// Repo-relative path the row was computed for.
    pub file: String,
    /// `test-root`, `mod-file` or `module-file`.
    pub row: String,
    /// True when a `#[path]` (or a `cfg_attr` carrying `path`) names the
    /// file at the revision, through any loader shape including inline
    /// `#[path]`.
    pub path_loaded: bool,
    /// The recipe declaration form to use (`<child>` is the child
    /// stem). Tests-out extractions from plain crate roots need it
    /// too (`verify` requires `#[path]` there, like recipe splits).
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
    let graph = revision_graph(top, rev)?;
    let (plain, conditional) = graph.path_loads();
    let path_loaded = plain.contains(rel) || conditional.contains(rel);
    let row = if graph.test_roots.contains(rel) {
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
    // `#[path]` exactly when a plain declaration would not reach the
    // policy child directory: test roots, `#[path]`-loaded files, and
    // plain crate roots (whose plain declarations resolve beside the
    // file, not under its stem).
    let needs_path =
        row == "test-root" || path_loaded || (!is_mod_rs(rel) && graph.roots.contains(rel));
    let decl = if needs_path {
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
