// SPDX-License-Identifier: GPL-3.0-or-later
// SPDX-FileCopyrightText: 2026 Denis Mingulov <denis@mingulov.com>
//! `p11scope-archcheck`: development-only architecture checks for the v0.7.3
//! modularization.
//!
//! Five independent queries over Rust source text, parsed with `syn`
//! (never with regular expressions):
//!
//! * [`moves::verify`] — the move-only verifier used by every wave 1 split
//!   packet: every item present exactly once, bodies equal after
//!   normalising `use` items, `mod` declarations, allowed visibility
//!   widening and `pub(crate) use` re-exports.
//! * [`layers::upward_edges`] — parser-based upward layer edges per module
//!   pair, for the `layers.toml` ratchet.
//! * [`census::collection_fields`] — the field census: every
//!   collection-typed field of the paced owners, classified by container
//!   and `Metered` wrapper; plus [`census::admit_sites`], which recognises
//!   the pre-charged I/O metering pattern (`admit: &mut dyn FnMut() ->
//!   bool`).
//! * [`api::public_items`] — the public API listing with signatures, for
//!   seam tables.
//! * [`sites::calls_of`] / [`sites::allow_attrs`] — call-site and
//!   `#[allow]`-attribute listings for site tables.

pub mod api;
pub mod census;
pub mod excerpt;
pub mod expansion;
pub mod scope_vis;
pub mod layers;
pub mod moves;
pub mod ra_cfg;
pub mod ra_tree;
pub mod sites;

use std::fmt;
use std::path::{Path, PathBuf};

/// Every failure of this crate. All variants carry the file or query that
/// failed so a CI log names the site without a rerun.
#[derive(Debug)]
pub enum ArchError {
    /// Filesystem failure while reading sources or tables.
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
        /// 1-based line of the syntax error.
        line: usize,
        /// The parser message.
        message: String,
    },
    /// A TOML table file is missing, unreadable or has the wrong schema.
    Schema {
        /// Table file (display form).
        file: String,
        /// What was wrong.
        message: String,
    },
    /// A module referenced by the sources has no row in the layer table.
    UnknownModule {
        /// Sorted, deduplicated module paths without a layer.
        modules: Vec<String>,
    },
    /// A listed file exists on neither side, or CLI usage is wrong.
    Usage(String),
    /// A construct the tool does not fully model. Fail closed: the query
    /// is refused, never answered approximately.
    Unsupported {
        /// File holding the construct (display form).
        file: String,
        /// 1-based line of the construct (0 when the span is unavailable).
        line: usize,
        /// What was not modeled.
        kind: RefusalKind,
    },
}

/// The exact reason for an [`ArchError::Unsupported`] refusal. Tests
/// match variants, never message text; [`fmt::Display`] keeps the
/// historical strings so CLI output is unchanged.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum RefusalKind {
    /// A public glob re-export whose target resolves nowhere.
    UnresolvedGlobReexport,
    /// An `include!` path rust-analyzer could not resolve (qualified
    /// spellings, aliases of missing imports, broken paths).
    UnresolvedIncludePath,
    /// An `include!` call that resolved but failed expansion (missing
    /// file, unevaluable computed path).
    UnexpandedInclude,
    /// A `syn::Item` variant the move verifier does not model.
    UnhandledItem,
    /// A `syn::ImplItem` variant the move verifier does not model.
    UnhandledImplItem,
    /// A `syn::ForeignItem` variant the move verifier does not model.
    UnhandledForeignItem,
    /// A `cfg`/`cfg_attr` predicate whose activity cannot be proved
    /// (malformed where rustc would error): listing or comparing it
    /// would invent or hide inventory.
    InvalidCfg,
    /// Import bindings for one name in one namespace that contradict
    /// each other (rustc E0252 same leaf bound twice explicitly,
    /// whatever the targets or visibilities, E0254 explicit import
    /// colliding with an `extern crate` record, E0255 explicit
    /// import colliding with a same-scope declaration, E0259
    /// duplicate `extern crate` leaves, or E0260 `extern crate`
    /// colliding with a same-scope declaration): no single binding
    /// can be attributed, so the name refuses instead of listing or
    /// hiding.
    ContradictedImportVisibility,
    /// Two declarations of one name in one namespace in one scope
    /// (rustc E0428): both would list the same path, so the scope
    /// refuses instead of doubling or dropping one.
    DuplicateDefinition,
    /// A named import rust-analyzer cannot resolve (rustc E0432):
    /// listing it would invent API, skipping it would hide a broken
    /// re-export.
    UnresolvedImport,
    /// A resolved public import no binding explains (no textual or
    /// macro-generated `use` attributes it): emitting it would guess
    /// its provenance, skipping it would hide API.
    UnattributedImport,
    /// A function-like macro call rust-analyzer cannot resolve or
    /// expand (unknown macro, no matching arm): its generated items
    /// are unprovable. Attribute/derive macros are outside the
    /// loader's expansion boundary and never raise this.
    UnresolvedMacro,
    /// An explicit `pub` re-export in a public scope that rustc
    /// rejects for visibility (E0364 less-visible target, E0603
    /// target not visible at the use): publishing it would leak
    /// privacy, hiding it would accept invalid code silently.
    /// Glob imports over private names stay private without error
    /// and never raise this (they skip as proven-private instead).
    InvalidReexport,
    /// The inventory reconciliation failed: visited scope entries do
    /// not equal emitted plus refused plus proven-skipped rows.
    /// Always a tool bug, never user input; refusing is the floor.
    UnreconciledInventory,
    /// Test-oracle-only open kind: the old hand-written resolver kept
    /// under `tests/oracle/` refuses shapes the shipped code answers.
    /// Production code must use a named variant.
    Oracle(String),
}

impl fmt::Display for RefusalKind {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            RefusalKind::UnresolvedGlobReexport => write!(f, "unresolved glob re-export"),
            RefusalKind::UnresolvedIncludePath => write!(f, "unresolved include path"),
            RefusalKind::UnexpandedInclude => write!(f, "unexpanded include"),
            RefusalKind::UnhandledItem => write!(f, "syn::Item (unhandled variant)"),
            RefusalKind::UnhandledImplItem => write!(f, "syn::ImplItem (unhandled variant)"),
            RefusalKind::UnhandledForeignItem => {
                write!(f, "syn::ForeignItem (unhandled variant)")
            }
            RefusalKind::InvalidCfg => write!(f, "unevaluable cfg predicate"),
            RefusalKind::ContradictedImportVisibility => {
                write!(f, "contradicted import visibility")
            }
            RefusalKind::DuplicateDefinition => {
                write!(f, "duplicate definition")
            }
            RefusalKind::UnattributedImport => {
                write!(f, "unattributed import")
            }
            RefusalKind::UnresolvedImport => write!(f, "unresolved import"),
            RefusalKind::UnresolvedMacro => write!(f, "unresolved macro call"),
            RefusalKind::InvalidReexport => write!(f, "invalid re-export"),
            RefusalKind::UnreconciledInventory => write!(f, "unreconciled inventory"),
            RefusalKind::Oracle(kind) => write!(f, "{kind}"),
        }
    }
}

impl fmt::Display for ArchError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            ArchError::Io { file, error } => write!(f, "{file}: I/O error: {error}"),
            ArchError::Parse {
                file,
                line,
                message,
            } => {
                write!(f, "{file}:{line}: parse error: {message}")
            }
            ArchError::Schema { file, message } => write!(f, "{file}: {message}"),
            ArchError::UnknownModule { modules } => {
                write!(f, "no layer for module(s): {}", modules.join(", "))
            }
            ArchError::Usage(message) => write!(f, "{message}"),
            ArchError::Unsupported { file, line, kind } => {
                write!(f, "unsupported construct {kind} at {file}:{line}")
            }
        }
    }
}

impl std::error::Error for ArchError {
    fn source(&self) -> Option<&(dyn std::error::Error + 'static)> {
        match self {
            ArchError::Io { error, .. } => Some(error),
            ArchError::Parse { .. }
            | ArchError::Schema { .. }
            | ArchError::UnknownModule { .. }
            | ArchError::Usage(_)
            | ArchError::Unsupported { .. } => None,
        }
    }
}

impl ArchError {
    /// A typed parse failure naming the file and the 1-based line of
    /// the syntax error.
    pub fn parse(file: String, error: syn::Error) -> Self {
        let line = error.span().start().line;
        ArchError::Parse {
            file,
            line,
            message: error.to_string(),
        }
    }
}

/// Read one UTF-8 source file, mapping failures to [`ArchError::Io`].
pub fn read_source(path: &Path) -> Result<String, ArchError> {
    std::fs::read_to_string(path).map_err(|error| ArchError::Io {
        file: path.display().to_string(),
        error,
    })
}

/// Recursively collect every `*.rs` file under `dir`, sorted by path
/// bytes (so `engine.rs` sorts before `engine/tick.rs`, matching `ls`).
///
/// Symlinks are not followed. A missing directory is an [`ArchError::Io`].
pub fn walk_rs_files(dir: &Path) -> Result<Vec<PathBuf>, ArchError> {
    let mut out = Vec::new();
    let mut stack = vec![dir.to_path_buf()];
    while let Some(dir) = stack.pop() {
        let entries = std::fs::read_dir(&dir).map_err(|error| ArchError::Io {
            file: dir.display().to_string(),
            error,
        })?;
        let mut entries: Vec<_> =
            entries
                .collect::<Result<_, _>>()
                .map_err(|error| ArchError::Io {
                    file: dir.display().to_string(),
                    error,
                })?;
        entries.sort_by_key(|entry| entry.path().as_os_str().to_owned());
        for entry in entries {
            let path = entry.path();
            let kind = entry.file_type().map_err(|error| ArchError::Io {
                file: path.display().to_string(),
                error,
            })?;
            if kind.is_dir() {
                stack.push(path);
            } else if kind.is_file() && path.extension().is_some_and(|ext| ext == "rs") {
                out.push(path);
            }
        }
    }
    out.sort_by(|left, right| left.as_os_str().cmp(right.as_os_str()));
    Ok(out)
}

/// Collapse every run of whitespace in `text` to a single space.
///
/// Display only: this also collapses whitespace *inside* string and doc
/// literals, so two different literals can compare equal. Guard comparisons
/// must use [`canon_tokens`] instead, which preserves literal bytes.
pub fn normalize_ws(text: &str) -> String {
    text.split_whitespace().collect::<Vec<_>>().join(" ")
}

/// Strip the raw-identifier marker for resolver-name comparison.
pub fn unescape_raw(name: &str) -> &str {
    name.strip_prefix("r#").unwrap_or(name)
}

/// Space-separated token text of a syntax node: every token kept
/// verbatim, separated so neighbors never merge. Macro-expansion
/// text carries no inter-token whitespace (whitespace is not a token
/// tree), so raw expansion text does not reparse (`pubuse...`;
/// always render through this helper before feeding `syn`.
pub fn spaced_text(node: &ra_ap_syntax::SyntaxNode) -> String {
    node.descendants_with_tokens()
        .filter_map(|element| element.into_token())
        .map(|token| token.text().to_string())
        .collect::<Vec<_>>()
        .join(" ")
}

/// True when `path` is exactly the single-segment attribute `name`,
/// spelling aside: `cfg` and `r#cfg` both match `"cfg"` (rustc
/// honors raw attribute paths). Qualified paths never match.
pub fn attr_path_is(path: &syn::Path, name: &str) -> bool {
    path.get_ident()
        .is_some_and(|ident| unescape_raw(&ident.to_string()) == name)
}

/// Canonical token sequence of `tokens`, for guard comparisons.
///
/// Each token becomes one `\x1f`-separated part: idents by unescaped text
/// (`r#foo` and `foo` name the same item, matching rustc), literals
/// byte-for-byte (whitespace inside a literal is significant), punctuation
/// by character and joint/alone spacing (so `::` differs from `: :`),
/// groups by delimiter with their contents recursed. Inter-token whitespace
/// and spans are ignored. Comments never appear: `syn` drops non-doc
/// comments and doc comments arrive as literal attributes.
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
            proc_macro2::TokenTree::Ident(ident) => {
                out.push(format!("i:{}", unescape_raw(&ident.to_string())));
            }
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

/// True when macro token stream `tokens` (recursing into groups) contains
/// a module declaration or definition shape: `mod name;` or `mod name {`.
/// Such a macro may generate modules the resolvers cannot see, so callers
/// refuse rather than resolve around it.
pub fn macro_mentions_mod(tokens: &proc_macro2::TokenStream) -> bool {
    let flat: Vec<_> = tokens.clone().into_iter().collect();
    let mut index = 0;
    while index < flat.len() {
        match &flat[index] {
            proc_macro2::TokenTree::Group(group) => {
                if macro_mentions_mod(&group.stream()) {
                    return true;
                }
                index += 1;
            }
            proc_macro2::TokenTree::Ident(mod_token) if mod_token == "mod" => {
                let is_decl = matches!(
                    (flat.get(index + 1), flat.get(index + 2)),
                    (
                        Some(proc_macro2::TokenTree::Ident(_)),
                        Some(proc_macro2::TokenTree::Punct(semi))
                    ) if semi.as_char() == ';'
                );
                let is_def = matches!(
                    (flat.get(index + 1), flat.get(index + 2)),
                    (
                        Some(proc_macro2::TokenTree::Ident(_)),
                        Some(proc_macro2::TokenTree::Group(group))
                    ) if matches!(group.delimiter(), proc_macro2::Delimiter::Brace)
                );
                if is_decl || is_def {
                    return true;
                }
                index += 1;
            }
            _ => {
                index += 1;
            }
        }
    }
    false
}

/// Lexically clean a joined path (`.` and `..` resolved, no filesystem
/// access), so `#[path]` values with parent segments still match.
pub fn clean_path(path: &Path) -> PathBuf {
    let mut out = PathBuf::new();
    for component in path.components() {
        match component {
            std::path::Component::CurDir => {}
            std::path::Component::ParentDir => {
                out.pop();
            }
            other => out.push(other),
        }
    }
    out
}

/// Module path of `file` relative to `src_root`, using `::` separators.
///
/// `engine.rs` becomes `engine`, `engine/tick.rs` becomes `engine::tick`,
/// `engine/mod.rs` becomes `engine`, and `lib.rs` / `main.rs` / `mod.rs` at
/// the root become the empty path (the crate root).
pub fn module_path_for(src_root: &Path, file: &Path) -> String {
    let rel = file.strip_prefix(src_root).unwrap_or(file);
    let mut parts: Vec<String> = rel
        .components()
        .map(|component| component.as_os_str().to_string_lossy().into_owned())
        .collect();
    if let Some(last) = parts.last_mut()
        && let Some(stem) = last.strip_suffix(".rs")
    {
        *last = stem.to_owned();
    }
    if parts.last().is_some_and(|last| last == "mod") {
        parts.pop();
    }
    if parts.len() == 1 && (parts[0] == "lib" || parts[0] == "main") {
        parts.pop();
    }
    parts.join("::")
}

#[cfg(test)]
mod display_tests {
    use super::*;

    /// Display strings are pinned here, once: refusal decisions in
    /// the integration tests match the typed record, never these
    /// messages.
    #[test]
    fn unescape_raw_strips_marker_only() {
        assert_eq!(unescape_raw("r#type"), "type");
        assert_eq!(unescape_raw("plain"), "plain");
        assert_eq!(unescape_raw("r#"), "");
    }

    #[test]
    fn display_pins_each_variant() {
        let io = ArchError::Io {
            file: "a.rs".to_owned(),
            error: std::io::Error::new(std::io::ErrorKind::NotFound, "gone"),
        };
        assert_eq!(io.to_string(), "a.rs: I/O error: gone");
        let parse = ArchError::Parse {
            file: "b.rs".to_owned(),
            line: 3,
            message: "expected item".to_owned(),
        };
        assert_eq!(parse.to_string(), "b.rs:3: parse error: expected item");
        let schema = ArchError::Schema {
            file: "t.toml".to_owned(),
            message: "missing key".to_owned(),
        };
        assert_eq!(schema.to_string(), "t.toml: missing key");
        let unknown = ArchError::UnknownModule {
            modules: vec!["a".to_owned(), "b".to_owned()],
        };
        assert_eq!(unknown.to_string(), "no layer for module(s): a, b");
        let usage = ArchError::Usage("moves: no files listed".to_owned());
        assert_eq!(usage.to_string(), "moves: no files listed");
        let unsupported = ArchError::Unsupported {
            file: "c.rs".to_owned(),
            line: 7,
            kind: RefusalKind::UnexpandedInclude,
        };
        assert_eq!(
            unsupported.to_string(),
            "unsupported construct unexpanded include at c.rs:7"
        );
    }
}
