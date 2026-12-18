//! SPDX-License-Identifier: GPL-3.0-or-later
//! SPDX-FileCopyrightText: 2026 Denis Mingulov <denis@mingulov.com>
//! `p11scope-layeredges`: the layer-edge counter and the hot-path guard
//! (plan rows E3, E4; lane 81-T3).
//!
//! The crate scans the `p11scope` app crate (`src/`) per top-level module
//! and reports two ratchets, both checked by `tests/layer_contracts.rs`:
//!
//! * [`layers`] — inter-layer edges counted from `use` lines and qualified
//!   paths, gated by `architecture/layers.toml` in `ratchet` mode: a new
//!   edge is red, an edge grown past its recorded count is red, and a
//!   recorded edge with no observation left is red (a removed edge may
//!   lower the ratchet by editing the file).
//! * [`hotpath`] — the hot-path file list with a `dyn` / generic-parameter
//!   counter per file, gated by `architecture/hot-path.toml` in `ratchet`
//!   mode: growth past the recorded count is red, a listed file missing
//!   from the tree is red.
//!
//! # Counting limitations (binding for readers of the ratchets)
//!
//! * Glob imports (`use crate::foo::*`) count as one reference site for
//!   `foo` at the `use` line. The scan does not resolve which names the
//!   glob brings in, so later bare uses of those names are not edges.
//! * Macro invocation paths (`foo::bar!(...)`) count as one reference site
//!   for `foo` at the invocation. Macro token streams are opaque to `syn`
//!   and are never descended into.
//! * `macro_rules!` definitions are skipped: the template body names paths
//!   that only become references where the macro expands.
//! * A leading segment that names both an extern crate and a top-level
//!   module counts as a module edge. No such collision exists in the app
//!   crate today; if one appears, qualify with `crate::`.
//! * `#[cfg]`-gated code (including `#[cfg(test)]`) is scanned like any
//!   other code: the ratchet covers the whole tree, not one build.
//! * Counts are reference sites (one `use` leaf, one qualified path), not
//!   source lines.
//! * Nested `#[path]` modules are followed from their declaring file and
//!   keep the declaring top-level module as owner, even when the target
//!   file lives outside `src/` (test-support sources). `include!` is not
//!   followed: its tokens are opaque like any macro invocation.
#![deny(missing_docs)]

pub mod hotpath;
pub mod layers;
pub mod scan;

use std::path::PathBuf;

/// Every processing failure of this crate (CLI exit 2: usage or error,
/// never a verdict). Verdicts (new/grown/stale edges, grown hot counts)
/// are typed records returned by [`layers::check`] and [`hotpath::check`]
/// (CLI exit 1); an empty record list is the pass.
#[derive(Debug)]
pub enum LayeredgesError {
    /// Filesystem failure while reading the tree or a ratchet file.
    Io {
        /// File or directory that could not be read.
        path: PathBuf,
        /// Underlying error text.
        message: String,
    },
    /// A Rust source file that `syn` could not parse. Fail-closed: an
    /// unparsed file may hide edges, so it is an error, never a skip.
    Parse {
        /// File that could not be parsed, relative to the tree root.
        file: PathBuf,
        /// Underlying error text.
        message: String,
    },
    /// A malformed ratchet file or an inconsistent scan (unknown module,
    /// missing module file, duplicate layer membership, wrong mode).
    Spec {
        /// What is wrong, naming the file and the offending entry.
        message: String,
    },
}

impl std::fmt::Display for LayeredgesError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::Io { path, message } => {
                write!(f, "cannot read {}: {message}", path.display())
            }
            Self::Parse { file, message } => {
                write!(f, "cannot parse {}: {message}", file.display())
            }
            Self::Spec { message } => write!(f, "bad spec: {message}"),
        }
    }
}

impl std::error::Error for LayeredgesError {}
