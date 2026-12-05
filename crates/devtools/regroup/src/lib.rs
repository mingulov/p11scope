//! SPDX-License-Identifier: GPL-3.0-or-later
//! SPDX-FileCopyrightText: 2026 Denis Mingulov <denis@mingulov.com>
//! `p11scope-regroup`: move fields of one struct into component structs,
//! rewrite every path that names them, and prove a commit did only that.
//!
//! Four subcommands, all driven by a strict spec file
//! (`architecture/components/<struct>.toml`):
//!
//! * [`plan::plan`] — no edits: fields found, name clashes, the drop-order
//!   and initialiser tables, string literals naming a moved path, a site
//!   estimate.
//! * [`apply::apply`] — level 1: move the declarations, regroup the one
//!   constructor literal, rewrite sites found through compiler diagnostics.
//! * [`lift::lift`] — level 2: move qualifying methods into `impl
//!   <Component>` and fix callers through the same diagnostic loop.
//! * [`verify::verify`] — the proof, computed from the two trees and the
//!   spec, never from an edit log. Deny by default.
#![deny(missing_docs)]

pub mod apply;
pub mod cargo;
pub mod configs;
pub mod edits;
pub mod files;
pub mod lex;
pub mod lift;
pub mod plan;
pub mod report;
pub mod shape;
pub mod spec;
pub mod verify;

use std::fmt;
use std::path::PathBuf;

/// Every processing failure of this crate (exit 2: usage or error, never a
/// verdict). Verdicts (refusals, not-regroup-only) are [`report::Record`]s
/// and exit 1.
#[derive(Debug)]
pub enum RegroupError {
    /// Filesystem failure while reading or writing the tree or spec.
    Io {
        /// File that could not be accessed (display form).
        file: String,
        /// The underlying OS error.
        error: std::io::Error,
    },
    /// A spec or configs file has the wrong schema.
    Schema {
        /// File with the bad schema (display form).
        file: String,
        /// What was wrong.
        message: String,
    },
    /// `syn` could not parse a source file.
    Parse {
        /// File that failed to parse (display form).
        file: String,
        /// The parser message (includes line/column).
        message: String,
    },
    /// The `cargo check` subprocess could not run or its output was unusable.
    Cargo {
        /// Which configuration was running.
        config: String,
        /// What was wrong.
        message: String,
    },
    /// Bad command-line usage.
    Usage(
        /// What was wrong.
        String,
    ),
}

impl fmt::Display for RegroupError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Io { file, error } => write!(f, "{file}: I/O error: {error}"),
            Self::Schema { file, message } => write!(f, "{file}: schema error: {message}"),
            Self::Parse { file, message } => write!(f, "{file}: parse error: {message}"),
            Self::Cargo { config, message } => {
                write!(f, "config {config}: cargo error: {message}")
            }
            Self::Usage(message) => write!(f, "usage error: {message}"),
        }
    }
}

impl std::error::Error for RegroupError {}

/// Read a file, mapping I/O errors to [`RegroupError::Io`].
pub fn read_text(path: &std::path::Path) -> Result<String, RegroupError> {
    std::fs::read_to_string(path).map_err(|error| RegroupError::Io {
        file: path.display().to_string(),
        error,
    })
}

/// Collect the display paths this error names, for reports.
pub fn error_file(error: &RegroupError) -> Option<PathBuf> {
    match error {
        RegroupError::Io { file, .. }
        | RegroupError::Schema { file, .. }
        | RegroupError::Parse { file, .. } => Some(PathBuf::from(file)),
        RegroupError::Cargo { .. } | RegroupError::Usage(_) => None,
    }
}
