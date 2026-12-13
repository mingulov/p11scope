//! SPDX-License-Identifier: GPL-3.0-or-later
//! SPDX-FileCopyrightText: 2026 Denis Mingulov <denis@mingulov.com>
//! `p11scope-movecheck`: the move-only verifier for the v0.7.3 file splits.
//!
//! One query over two git revisions: [`moves::verify_files`] parses every
//! `.rs` file the revision range touches and compares the multiset of items
//! by (kind, name, envelope chain, canonical tokens). Deny by default:
//! the multisets must be equal except for the closed allowlist of
//! [`moves::AllowedKind`]; everything else is a typed [`moves::Violation`].
//! Anything the collector does not model refuses with
//! [`MoveError::Unsupported`], never a skip.
//!
//! The file set comes from `git diff --name-status`, and a new child
//! file is tied to its split root by its `split-from` header. Module
//! loading is modeled in [`resolve`]: one module graph per revision
//! discovers crate roots from manifests, proves per-file directory
//! ownership, and resolves every declaration against its base exactly
//! as rustc joins it, refusing anything unprovable. Whether a root is
//! itself `#[path]`-loaded decides the required declaration form.
//!
//! No module-path or load proof comes from filename layout: every
//! grant that depends on a module path or a loaded file comes from
//! the loader graph (what the resolver walked, with every direct or
//! `cfg_attr` `#[path]` substitution on the whole reached chain,
//! inline modules included). A substituted, conditional, or
//! otherwise unproven step makes the answer unknown and the verdict
//! refuses. R3 policy placement still derives paths from filenames
//! (the promised child directory, pairing targets, filename ties):
//! policy proposes, the loader graph and the declaration-form check
//! dispose, and any divergence is a violation, never a grant.
//!
//! Subcommand helpers: [`items`] (per-file inventory for cut planning),
//! [`kind`] (the declaration row that applies to a file), [`git`] (revision
//! reads), [`moves::where_moved`] (item-to-file mapping for ports).

pub mod collect;
pub mod fmtnorm;
pub mod git;
pub mod items;
pub mod kind;
pub mod moves;
pub mod resolve;
pub mod scan;

use std::fmt;

/// Every failure of this crate. All variants carry the file, revision or
/// command that failed so a CI log names the site without a rerun.
#[derive(Debug)]
pub enum MoveError {
    /// Filesystem failure while reading sources.
    Io {
        /// File that could not be read (display form).
        file: String,
        /// The underlying OS error.
        error: std::io::Error,
    },
    /// `syn` could not parse a source file.
    Parse {
        /// File that failed to parse (display form).
        file: String,
        /// The parser message (includes line/column).
        message: String,
    },
    /// A git invocation failed, or its output did not parse.
    Git {
        /// The command line, without the leading `git`.
        command: String,
        /// What was wrong (exit status and stderr, truncated).
        message: String,
    },
    /// Wrong CLI usage, an empty file set, or a file missing on both sides.
    Usage(String),
    /// A construct the tool does not fully model. Fail closed: the query
    /// is refused, never answered approximately.
    Unsupported {
        /// File holding the construct (display form).
        file: String,
        /// 1-based line of the construct (0 when the span is unavailable).
        line: usize,
        /// What was not modeled.
        kind: String,
    },
}

impl fmt::Display for MoveError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            MoveError::Io { file, error } => write!(f, "{file}: I/O error: {error}"),
            MoveError::Parse { file, message } => write!(f, "{file}: parse error: {message}"),
            MoveError::Git { command, message } => {
                write!(f, "git {command} failed: {message}")
            }
            MoveError::Usage(message) => write!(f, "{message}"),
            MoveError::Unsupported { file, line, kind } => {
                write!(f, "unsupported construct {kind} at {file}:{line}")
            }
        }
    }
}

impl std::error::Error for MoveError {
    fn source(&self) -> Option<&(dyn std::error::Error + 'static)> {
        match self {
            MoveError::Io { error, .. } => Some(error),
            MoveError::Parse { .. }
            | MoveError::Git { .. }
            | MoveError::Usage(_)
            | MoveError::Unsupported { .. } => None,
        }
    }
}

/// Read one UTF-8 source file, mapping failures to [`MoveError::Io`].
pub fn read_source(path: &std::path::Path) -> Result<String, MoveError> {
    std::fs::read_to_string(path).map_err(|error| MoveError::Io {
        file: path.display().to_string(),
        error,
    })
}

/// Canonical token sequence of `tokens`, for move comparisons.
///
/// Each token becomes one `\x1f`-separated part: idents by text, literals
/// byte-for-byte (whitespace inside a literal is significant), punctuation
/// by character and joint/alone spacing (so `::` differs from `: :` and
/// `>>` differs from `> >`), groups by delimiter with their contents
/// recursed. Inter-token whitespace and spans are ignored. Comments never
/// appear: `syn` drops non-doc comments and doc comments arrive as literal
/// attributes (compared separately by [`collect::collect_comments`]).
pub fn canon_tokens(tokens: &proc_macro2::TokenStream) -> String {
    let mut parts = Vec::new();
    canon_stream(tokens, &mut parts);
    parts.join("\x1f")
}

/// Canonical token sequence of any `ToTokens` value (see [`canon_tokens`]).
pub fn canon_item<T: quote::ToTokens + ?Sized>(item: &T) -> String {
    canon_tokens(&item.to_token_stream())
}

fn canon_stream(tokens: &proc_macro2::TokenStream, out: &mut Vec<String>) {
    for tree in tokens.clone() {
        match tree {
            proc_macro2::TokenTree::Group(group) => {
                let delimiter = match group.delimiter() {
                    proc_macro2::Delimiter::Parenthesis => "()",
                    proc_macro2::Delimiter::Brace => "{}",
                    proc_macro2::Delimiter::Bracket => "[]",
                    proc_macro2::Delimiter::None => "--",
                };
                out.push(format!("g<{delimiter}"));
                canon_stream(&group.stream(), out);
                out.push("g>".to_owned());
            }
            proc_macro2::TokenTree::Ident(ident) => out.push(format!("i:{ident}")),
            proc_macro2::TokenTree::Punct(punct) => {
                let spacing = match punct.spacing() {
                    proc_macro2::Spacing::Alone => "a",
                    proc_macro2::Spacing::Joint => "j",
                };
                out.push(format!("p:{}{spacing}", punct.as_char()));
            }
            proc_macro2::TokenTree::Literal(literal) => {
                out.push(format!("l:{literal}"));
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn error_source_names_io_only() {
        let io = MoveError::Io {
            file: "f".to_owned(),
            error: std::io::Error::new(std::io::ErrorKind::NotFound, "gone"),
        };
        assert!(std::error::Error::source(&io).is_some());
        assert!(std::error::Error::source(&MoveError::Usage("u".to_owned())).is_none());
    }
}
