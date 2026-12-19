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
//! * [`hotpath`] — the declared hot-path file set with a `dyn` /
//!   generic-parameter counter per file, gated by
//!   `architecture/hot-path.toml` in `ratchet` mode, plus a by-name
//!   reachability check from the drain seeds whose pre-existing name
//!   collisions are recorded exactly.
//!
//! # Design (round 2): fail closed by over-approximation
//!
//! Neither check resolves Rust names. The layer counter counts every
//! textual path mention of a top-level module (no shadowing, no alias
//! resolution); the hot-path check treats every mentioned identifier as a
//! call to every same-named function in the crate. Adding a real edge or a
//! real per-event call can therefore only raise a count; over-counting is
//! accepted and documented, a miss is not. Details and the full list of
//! accepted over-counts are in [`scan`] and [`hotpath`] and in the header
//! comments of the two ratchet files.
//!
//! Counting limitations shared by both checks:
//!
//! * Glob imports count once at the `use` line; macro invocation paths
//!   count at the invocation; `macro_rules!` bodies are skipped.
//! * Only whole `#[cfg(test)]` modules are removed from the layer count;
//!   the hot counters skip test-only items, members, fields, variants and
//!   `let`s (`any(test, x)` and `not(test)` count).
//! * `include!` is not followed: its tokens are opaque like any macro.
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
