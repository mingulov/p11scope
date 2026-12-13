//! SPDX-License-Identifier: GPL-3.0-or-later
//! SPDX-FileCopyrightText: 2026 Denis Mingulov <denis@mingulov.com>
//! Provenance-aware Rust module resolution (the `rustc_expand` rules).
//!
//! Every module-path decision in the verifier flows through this module:
//! joining `#[path]` values, mapping plain `mod child;` declarations to
//! their two candidates, discovering crate roots from package manifests,
//! and walking the whole module graph so each file's child-ownership is
//! proven, never guessed. Anything unprovable refuses with a typed
//! [`MoveError::Unsupported`]; the corpus oracle replays every loaded
//! file set against `rustc --emit=dep-info`.
//!
//! Rules (each probed against rustc 1.99.1, the release compiler):
//! - `#[path]` on an out-of-line declaration joins the declaring file's
//!   directory plus its inline-module path.
//! - A nested declaration joins a stem directory only for plain module
//!   files. Files named `mod.rs`, files loaded through `#[path]`, and
//!   crate roots own no stem directory (probes P1 re-probe, P6).
//!   Plain-loaded `lib.rs`/`main.rs`/`build.rs` take the stem like any
//!   other file: only provenance confers ownership.
//! - `#[path]` on an inline module replaces that module's directory
//!   segment; the empty value contributes no segment; duplicates
//!   refuse (fail-closed; rustc first-wins per probes P3-P5, P10c,
//!   P17b). Duplicate `#[path]` on an out-of-line declaration stays a
//!   refusal even though rustc first-wins there too (probe P17c): a
//!   second path is near-certainly an authoring bug, and refusing is
//!   the fail-closed direction.
//! - A plain `mod child;` maps to `child.rs` and `child/mod.rs` under
//!   the same base; both present is ambiguous (probe P7). Raw
//!   identifiers strip their `r#` for filenames (probe P18).
//! - Plain file-backed declarations directly in a block are rejected
//!   (probes P8c, P8d); `#[path]` declarations in blocks resolve with
//!   blocks transparent (probe P8b).
//! - rustc opens the joined path as written: every intermediate
//!   directory must contain a file in the tree (probes P15a/b), or the
//!   load fails exactly like a missing target. Symlinked module paths
//!   refuse (unresolvable lexically).
//! - Crate roots come from package manifests (explicit targets plus
//!   cargo autodiscovery), never from filenames or depths.
//! - Resolution is configuration-independent: conditional compilation
//!   affects which loads happen (accounted separately), never how a
//!   load resolves. Unknown or ambiguous provenance refuses.

use std::collections::{HashMap, HashSet};

use proc_macro2::{Spacing, TokenTree};
use quote::ToTokens;
use syn::spanned::Spanned;
use syn::visit::Visit;

use crate::MoveError;

/// How a file owns its inline-module directory: with a stem segment
/// (plain modules) or without one (`mod.rs`-like files and roots).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Ownership {
    /// `mod.rs`-like name, `#[path]`-loaded, or proven crate root:
    /// nested declarations join directory plus inline path.
    Dir,
    /// Plain module file: nested declarations join directory plus
    /// the file stem plus the inline path.
    Stem,
}

/// True for the one filename rustc treats as directory-owned without
/// a stem segment even as a plain module (probe P1 re-probe):
/// `mod.rs`. Plain-loaded `lib.rs`/`main.rs`/`build.rs` take the stem
/// like any other file; only provenance (roothood, `#[path]` load)
/// confers ownership. Case-sensitive, like rustc.
pub fn dir_owned_by_name(rel: &str) -> bool {
    rel == "mod.rs" || rel.ends_with("/mod.rs")
}

/// The directory portion of a repo-relative path (`""` at the top).
pub(crate) fn dirname(rel: &str) -> String {
    rel.rsplit_once('/')
        .map(|(dir, _)| dir.to_owned())
        .unwrap_or_default()
}

/// The file stem of a repo-relative path (`foo.rs` -> `foo`).
pub(crate) fn file_stem(rel: &str) -> &str {
    let base = rel.rsplit('/').next().unwrap_or(rel);
    base.strip_suffix(".rs").unwrap_or(base)
}

/// Strip raw-identifier markers (`r#type` -> `type`) for filename
/// computation. Module filenames never carry the `r#` prefix.
pub fn unraw_ident(name: &str) -> &str {
    match name.strip_prefix("r#") {
        Some(rest) => rest.trim_matches('#'),
        None => name,
    }
}

/// Join one segment onto a directory (`""` stays relative).
fn join_dir(dir: &str, segment: &str) -> String {
    if dir.is_empty() {
        segment.to_owned()
    } else {
        format!("{dir}/{segment}")
    }
}

/// Why a `#[path]` value cannot join onto its base.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum PathJoinError {
    /// The value is empty (out-of-line declarations only; inline
    /// modules treat the empty value as no segment, probe P10c).
    Empty,
    /// The value is absolute (unmappable to the repository).
    Absolute,
    /// The value pops past the repository top.
    EscapesTop,
}

/// A joined module path plus every directory prefix the loader walks
/// (unlexicalized, in walk order) for the occupancy check.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct JoinedPath {
    /// The lexical target (`..` resolved).
    pub target: String,
    /// Directory prefixes pushed while walking, including ones later
    /// popped by `..`: the kernel looks each of them up.
    pub prefixes: Vec<String>,
}

/// Join a `#[path]` value onto its base directory, recording every
/// walked prefix. The base itself walks with push/pop semantics so
/// inline `..` segments behave exactly like value ones (probe P5b).
pub fn join_module_path(base: &str, value: &str) -> Result<JoinedPath, PathJoinError> {
    if value.is_empty() {
        return Err(PathJoinError::Empty);
    }
    if value.starts_with('/') {
        return Err(PathJoinError::Absolute);
    }
    let mut stack: Vec<String> = Vec::new();
    let mut prefixes: Vec<String> = Vec::new();
    let push = |segment: &str, stack: &mut Vec<String>, prefixes: &mut Vec<String>| {
        if segment.is_empty() || segment == "." {
            return;
        }
        let path = match stack.last() {
            Some(top) => format!("{top}/{segment}"),
            None => segment.to_owned(),
        };
        stack.push(path.clone());
        prefixes.push(path);
    };
    if !base.is_empty() {
        for segment in base.split('/') {
            if segment == ".." {
                if stack.pop().is_none() {
                    return Err(PathJoinError::EscapesTop);
                }
            } else {
                push(segment, &mut stack, &mut prefixes);
            }
        }
    }
    for segment in value.split('/') {
        if segment == ".." {
            if stack.pop().is_none() {
                return Err(PathJoinError::EscapesTop);
            }
        } else {
            push(segment, &mut stack, &mut prefixes);
        }
    }
    let target = stack.last().cloned().unwrap_or_default();
    // The target itself is a file lookup, not a directory one: only
    // its proper prefixes count for occupancy.
    prefixes.retain(|prefix| *prefix != target);
    Ok(JoinedPath { target, prefixes })
}

/// The typed refusal kind for a join failure over `value` (the
/// pre-round-1 wordings, pinned by corpus and CLI needles).
fn join_detail(error: PathJoinError, value: &str) -> String {
    match error {
        PathJoinError::Empty => "malformed #[path] (empty)".to_owned(),
        PathJoinError::Absolute => {
            format!("absolute #[path] value {value:?} (unmappable to the repository)")
        }
        PathJoinError::EscapesTop => {
            format!("#[path] value {value:?} escapes the repository top")
        }
    }
}

/// The base directory a plain declaration resolves under: the
/// ownership base (the file's directory for `Dir`, plus the file
/// stem for `Stem`) extended by the inline directory segments
/// (already `#[path]`-substituted). Top-level plain declarations
/// honor ownership like nested ones: `mod child;` in plain
/// `src/parent.rs` seeks `src/parent/child.rs`, not `src/child.rs`.
/// (`#[path]` values instead join onto the declaring file's own
/// directory at the top level; that join never calls this.)
pub fn decl_base(file: &str, dir_chain: &[String], ownership: Ownership) -> String {
    let root = match ownership {
        Ownership::Dir => dirname(file),
        Ownership::Stem => join_dir(&dirname(file), file_stem(file)),
    };
    dir_chain
        .iter()
        .fold(root, |base, segment| join_dir(&base, segment))
}

/// The two candidates for a plain `mod name;` under `base`: the
/// sibling file first, then the subdirectory `mod.rs` (rustc E0761
/// order). Raw identifiers unraw for filenames; an empty base joins
/// with no leading slash.
pub fn plain_candidates(base: &str, name: &str) -> (String, String) {
    let file = unraw_ident(name);
    if base.is_empty() {
        (format!("{file}.rs"), format!("{file}/mod.rs"))
    } else {
        (format!("{base}/{file}.rs"), format!("{base}/{file}/mod.rs"))
    }
}

/// Why a resolved target cannot load.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum LoadBlocker {
    /// The target is not a file in the tree.
    NotAFile,
    /// An intermediate directory contains no tree file (probe P15).
    UnoccupiedDir(String),
    /// The target or an intermediate is a symlink.
    Symlink(String),
}

/// Decide whether a joined target loads: it must be a file in the
/// tree, every walked directory prefix must contain a file (git never
/// tracks empty directories, so prefix occupancy is exactly directory
/// existence), and neither may be a symlink. Returns the first
/// blocker, if any.
pub fn loadable_offender(
    target: &str,
    prefixes: &[String],
    files: &HashSet<String>,
    symlinks: &HashSet<String>,
) -> Option<LoadBlocker> {
    if symlinks.contains(target) {
        return Some(LoadBlocker::Symlink(target.to_owned()));
    }
    if !files.contains(target) {
        return Some(LoadBlocker::NotAFile);
    }
    for prefix in prefixes {
        if symlinks.contains(prefix) {
            return Some(LoadBlocker::Symlink(prefix.clone()));
        }
        if !prefix.is_empty()
            && !files.iter().any(|file| {
                file.len() > prefix.len()
                    && file.starts_with(prefix.as_str())
                    && file.as_bytes().get(prefix.len()) == Some(&b'/')
            })
        {
            return Some(LoadBlocker::UnoccupiedDir(prefix.clone()));
        }
    }
    None
}

/// Crate roots discovered from package manifests: every target file
/// plus the test-kind subset (the recipe form rule treats test roots
/// specially).
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct PackageTargets {
    /// Every target file (lib, bins, tests, benches, examples, build).
    pub roots: HashSet<String>,
    /// Test-kind targets (form rule only; see [`decl_form_ok`]).
    pub test_roots: HashSet<String>,
}

/// Discover crate roots from `(manifest_rel, text)` pairs over the
/// repo-relative `.rs` file set: explicit `[lib]`/`[[bin]]`/
/// `[[test]]`/`[[bench]]`/`[[example]]` targets plus cargo
/// autodiscovery (`src/main.rs`, `src/bin/*.rs`, `tests/*.rs`, … with
/// the `src/bin/<name>/main.rs` subdir form), gated by the
/// `[package]` auto flags, plus the build script. Anything cargo
/// would reject (or that this model cannot decide exactly) refuses
/// the package instead of guessing roots.
pub fn discover_roots(
    manifests: &[(String, String)],
    rs_files: &HashSet<String>,
) -> Result<PackageTargets, MoveError> {
    let mut roots = HashSet::new();
    let mut test_roots = HashSet::new();
    for (manifest_rel, text) in manifests {
        let dir = dirname(manifest_rel);
        let table: toml::Table =
            text.parse()
                .map_err(|error: toml::de::Error| MoveError::Unsupported {
                    file: manifest_rel.clone(),
                    line: 0,
                    kind: format!(
                        "unparseable Cargo.toml: {}",
                        truncate(error.to_string(), 200)
                    ),
                })?;
        let package = table.get("package").and_then(toml::Value::as_table);
        if package.is_none() {
            if table.contains_key("lib")
                || ["bin", "test", "bench", "example"]
                    .iter()
                    .any(|kind| table.contains_key(*kind))
            {
                return Err(MoveError::Unsupported {
                    file: manifest_rel.clone(),
                    line: 0,
                    kind: "manifest has targets without [package]".to_owned(),
                });
            }
            continue;
        }
        let package = package.unwrap_or(&table);
        let auto = |name: &str| -> Result<bool, MoveError> {
            match package.get(name) {
                None => Ok(true),
                Some(value) => value.as_bool().ok_or_else(|| MoveError::Unsupported {
                    file: manifest_rel.clone(),
                    line: 0,
                    kind: format!("[package] `{name}` must be a boolean"),
                }),
            }
        };
        // Explicit targets first (autodiscovery silently skips
        // candidates sharing their path or kind-plus-name).
        let mut explicit: HashSet<(String, String)> = HashSet::new();
        let mut explicit_paths: HashSet<String> = HashSet::new();
        if let Some(lib) = table.get("lib").and_then(toml::Value::as_table) {
            let path = target_path(manifest_rel, &dir, lib, "src/lib.rs")?;
            require_target_file(manifest_rel, &path, rs_files)?;
            roots.insert(path);
        } else if auto("autolib")? {
            let candidate = join_dir(&dir, "src/lib.rs");
            if rs_files.contains(&candidate) {
                roots.insert(candidate);
            }
        }
        // Any explicit `[[bin]]` suppresses the `src/main.rs`
        // shorthand entirely (probes P20-P22), whatever the
        // explicit names: the shorthand has no name to conflict by.
        let mut has_explicit_bin = false;
        for (kind, auto_name, auto_dir, is_test) in [
            ("bin", "autobins", "src/bin", false),
            ("test", "autotests", "tests", true),
            ("bench", "autobenches", "benches", false),
            ("example", "autoexamples", "examples", false),
        ] {
            if let Some(list) = table.get(kind).and_then(toml::Value::as_array) {
                if kind == "bin" && !list.is_empty() {
                    has_explicit_bin = true;
                }
                for entry in list {
                    let table = entry.as_table().ok_or_else(|| MoveError::Unsupported {
                        file: manifest_rel.clone(),
                        line: 0,
                        kind: format!("[[{kind}]] entry must be a table"),
                    })?;
                    let name = target_name(manifest_rel, kind, table)?;
                    if !explicit.insert((kind.to_owned(), name.clone())) {
                        return Err(MoveError::Unsupported {
                            file: manifest_rel.clone(),
                            line: 0,
                            kind: format!("duplicate [[{kind}]] target `{name}`"),
                        });
                    }
                    let default = format!("{auto_dir}/{name}.rs");
                    let path = target_path(manifest_rel, &dir, table, &default)?;
                    require_target_file(manifest_rel, &path, rs_files)?;
                    explicit_paths.insert(path.clone());
                    roots.insert(path.clone());
                    if is_test {
                        test_roots.insert(path);
                    }
                }
            }
            if auto(auto_name)? {
                // `src/main.rs` is the bins autodiscovery shorthand.
                if kind == "bin" {
                    let candidate = join_dir(&dir, "src/main.rs");
                    if rs_files.contains(&candidate)
                        && !explicit_paths.contains(&candidate)
                        && !has_explicit_bin
                    {
                        roots.insert(candidate);
                    }
                }
                discover_auto_targets(AutoScan {
                    manifest_rel,
                    dir: &dir,
                    kind,
                    auto_dir,
                    rs_files,
                    explicit: &explicit,
                    explicit_paths: &explicit_paths,
                    roots: &mut roots,
                    test_roots: if is_test { Some(&mut test_roots) } else { None },
                })?;
            }
        }
        match package.get("build") {
            None => {
                let candidate = join_dir(&dir, "build.rs");
                if rs_files.contains(&candidate) {
                    roots.insert(candidate);
                }
            }
            Some(toml::Value::Boolean(false)) => {}
            Some(toml::Value::String(path)) => {
                let joined = join_package_path(manifest_rel, &dir, path)?;
                require_target_file(manifest_rel, &joined, rs_files)?;
                roots.insert(joined);
            }
            Some(_) => {
                return Err(MoveError::Unsupported {
                    file: manifest_rel.clone(),
                    line: 0,
                    kind: "[package] `build` must be a path or false".to_owned(),
                });
            }
        }
    }
    Ok(PackageTargets { roots, test_roots })
}

/// The `name` of an explicit target entry (required by cargo).
fn target_name(manifest_rel: &str, kind: &str, table: &toml::Table) -> Result<String, MoveError> {
    let unsupported = |detail: String| MoveError::Unsupported {
        file: manifest_rel.to_owned(),
        line: 0,
        kind: detail,
    };
    match table.get("name").and_then(toml::Value::as_str) {
        Some(name) if !name.is_empty() && !name.contains('/') => Ok(name.to_owned()),
        _ => Err(unsupported(format!("[[{kind}]] target needs a plain name"))),
    }
}

/// An explicit target's file: `path` or the kind default, joined to
/// the manifest directory. Escapes past the repository top refuse
/// (cargo rejects those); absolute paths refuse as deliberate
/// over-strictness (cargo accepts them, but they can never map to the
/// repository, so fail-closed refusal is the only safe answer).
fn target_path(
    manifest_rel: &str,
    dir: &str,
    table: &toml::Table,
    default: &str,
) -> Result<String, MoveError> {
    let unsupported = |detail: String| MoveError::Unsupported {
        file: manifest_rel.to_owned(),
        line: 0,
        kind: detail,
    };
    let path = match table.get("path") {
        None => default.to_owned(),
        Some(toml::Value::String(path)) => path.clone(),
        Some(_) => return Err(unsupported("target `path` must be a string".to_owned())),
    };
    join_package_path(manifest_rel, dir, &path)
}

/// Join a manifest-relative target path, refusing absolute paths and
/// escapes past the repository top (`..` joins lexically, in and out
/// of the package alike; probes P24-P25).
fn join_package_path(manifest_rel: &str, dir: &str, path: &str) -> Result<String, MoveError> {
    let unsupported = |detail: String| MoveError::Unsupported {
        file: manifest_rel.to_owned(),
        line: 0,
        kind: detail,
    };
    if path.starts_with('/') {
        return Err(unsupported(format!("absolute target path `{path}`")));
    }
    let mut stack: Vec<&str> = if dir.is_empty() {
        Vec::new()
    } else {
        dir.split('/').collect()
    };
    for segment in path.split('/') {
        if segment.is_empty() || segment == "." {
            continue;
        }
        if segment == ".." {
            // Cargo joins `..` lexically, in and out of the package
            // alike (probes P24-P25); only popping past the
            // repository top is unmappable.
            if stack.pop().is_none() {
                return Err(unsupported(format!(
                    "target path `{path}` escapes the repository top"
                )));
            }
        } else {
            stack.push(segment);
        }
    }
    Ok(stack.join("/"))
}

/// Explicit targets must exist (cargo errors on missing ones).
fn require_target_file(
    manifest_rel: &str,
    path: &str,
    rs_files: &HashSet<String>,
) -> Result<(), MoveError> {
    if rs_files.contains(path) {
        Ok(())
    } else {
        Err(MoveError::Unsupported {
            file: manifest_rel.to_owned(),
            line: 0,
            kind: format!("target `{path}` is missing"),
        })
    }
}

/// Autodiscovery for one target directory: `<dir>/*.rs` plus the
/// `<dir>/<name>/main.rs` subdir form. Hidden files and directories
/// never autodiscover (probe P19). Candidates sharing an explicit
/// target's path or kind-plus-name skip silently, like cargo; a file
/// and a subdir main sharing a stem refuse.
struct AutoScan<'a> {
    manifest_rel: &'a str,
    dir: &'a str,
    kind: &'a str,
    auto_dir: &'a str,
    rs_files: &'a HashSet<String>,
    explicit: &'a HashSet<(String, String)>,
    explicit_paths: &'a HashSet<String>,
    roots: &'a mut HashSet<String>,
    test_roots: Option<&'a mut HashSet<String>>,
}

fn discover_auto_targets(mut scan: AutoScan<'_>) -> Result<(), MoveError> {
    let unsupported = |detail: String| MoveError::Unsupported {
        file: scan.manifest_rel.to_owned(),
        line: 0,
        kind: detail,
    };
    let base = join_dir(scan.dir, scan.auto_dir);
    let prefix = format!("{base}/");
    let mut mains: HashSet<String> = HashSet::new();
    let mut files: HashSet<String> = HashSet::new();
    for file in scan.rs_files {
        let Some(rest) = file.strip_prefix(&prefix) else {
            continue;
        };
        if rest.split('/').any(|part| part.starts_with('.')) {
            continue;
        }
        if let Some(stem) = rest.strip_suffix("/main.rs") {
            if !stem.is_empty() && !stem.contains('/') {
                mains.insert(stem.to_owned());
            }
        } else if rest.ends_with(".rs") && !rest.contains('/') {
            files.insert(rest.trim_end_matches(".rs").to_owned());
        }
    }
    if let Some(stem) = files.intersection(&mains).next() {
        return Err(unsupported(format!(
            "ambiguous autodiscovered {} target `{stem}` (`{stem}.rs` and `{stem}/main.rs`)",
            scan.kind
        )));
    }
    for stem in files.union(&mains) {
        let path = if mains.contains(stem) {
            format!("{prefix}{stem}/main.rs")
        } else {
            format!("{prefix}{stem}.rs")
        };
        if scan.explicit_paths.contains(&path)
            || scan
                .explicit
                .contains(&(scan.kind.to_owned(), stem.clone()))
        {
            continue;
        }
        scan.roots.insert(path.clone());
        if let Some(roots) = scan.test_roots.as_mut() {
            roots.insert(path);
        }
    }
    Ok(())
}

/// Truncate text to `limit` bytes, backing off to a char boundary.
fn truncate(text: String, limit: usize) -> String {
    let mut end = limit.min(text.len());
    while !text.is_char_boundary(end) {
        end -= 1;
    }
    text[..end].to_owned()
}

/// One out-of-line module declaration found by [`mod_path_hits`]
/// (`mod` inside `impl`/`trait`/`extern` never parses, so no opaque
/// shapes survive to the walk).
#[derive(Debug, Clone)]
pub struct ModHit {
    /// The declared name, as written (raw identifiers keep `r#`).
    pub name: String,
    /// The first `#[path]` value, or empty for bare declarations.
    /// Prefer [`ModHit::values`]; this stays for its readers.
    pub value: String,
    /// Strict-ordered literal values: the direct `#[path]` first (at
    /// most one; duplicates refuse), then `cfg_attr` values.
    pub values: Vec<String>,
    /// Whether a direct `#[path]` is present (`values[0]` then).
    pub has_direct: bool,
    /// Enclosing inline modules, outermost first (module path).
    pub chain: Vec<String>,
    /// Enclosing inline DIRECTORY segments: identifiers unrawed,
    /// `#[path]` values substituted (duplicates refuse, empty
    /// contributes nothing).
    pub dir_segs: Vec<String>,
    /// The first absolute `#[path]` value on an enclosing inline
    /// module, if any: rustc ignores it while unused, but a nested
    /// declaration joining through it is unmappable (refuses on use).
    pub absolute_inline: Option<String>,
    /// The declaration line for refusal sites (`mod` token).
    pub line: usize,
    /// The item's first line (matches [`crate::collect::ModDecl`]).
    pub item_line: usize,
    /// Directly inside a block (function body, const, …).
    pub in_block: bool,
    /// Under a `cfg_attr`-carried `#[path]` on an inline module: the
    /// directory is unprovable without its cfg.
    pub tainted: bool,
    /// Under a direct `#[path]` on an enclosing inline module: the
    /// directory segments are substituted, not derived from the
    /// module names (the module path behind them stays exact).
    pub chain_subst: bool,
    /// Under a direct `#[cfg]` (own or inherited): the edge is
    /// conditional (accounted, never equality-compared).
    pub conditional: bool,
}

/// Everything `#[path]`-shaped in one parsed file.
#[derive(Debug, Clone, Default)]
pub struct FileMods {
    /// Module declarations.
    pub hits: Vec<ModHit>,
    /// Lines of `#[path]` (or `cfg_attr`-carried `path =`) attributes
    /// outside any module declaration, in walk order. They load
    /// nothing; reached files refuse on them, dead code ignores them
    /// (rustc never sees uncompiled files).
    pub strays: Vec<usize>,
    /// `(line, module)` of inline `#[path]` substitutions no nested
    /// declaration consumes, in walk order. rustc accepts the inert
    /// form, but a substitution that resolves nothing is either a
    /// bug or meaningless module structure, so reached files refuse
    /// it like a stray; dead code ignores it.
    pub unused_subst: Vec<(usize, String)>,
    /// `include!` invocations (code inclusion; `include_str!` and
    /// `include_bytes!` read strings, never load modules). A literal
    /// whose target holds module declarations refuses when reached:
    /// textual inclusion resolves those declarations against the
    /// includer's base, which this model does not expand.
    pub includes: Vec<IncludeHit>,
}

/// One `include!` invocation.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct IncludeHit {
    /// The macro line for refusal sites (`!` token).
    pub line: usize,
    /// The literal path, if the invocation holds exactly one string
    /// (any other shape is unprovable without expansion).
    pub value: Option<String>,
}

/// Every module declaration of a parsed file: out-of-line
/// declarations at any inline depth (bare ones included, with empty
/// values), stray `#[path]` positions, and `include!` invocations.
/// Literal `#[path]` values stay strict (anything
/// unresolvable refuses, exactly as before); inline `#[path]` values
/// record raw, malformed ones refusing at walk time (rustc reads them
/// eagerly) while absolute ones refuse only on use (rustc ignores
/// unused ones). A loader shape inside macro tokens may expand
/// anywhere and refuses rather than resolving against the wrong
/// directory.
pub fn mod_path_hits(parsed: &syn::File, file: &str, rev: &str) -> Result<FileMods, MoveError> {
    let mut collector = PathCollector {
        hits: Vec::new(),
        subst_sites: Vec::new(),
        error: None,
        inline_stack: Vec::new(),
        block_depth: 0,
        spans: Vec::new(),
        decl_spans: HashSet::new(),
        includes: Vec::new(),
    };
    collector.visit_file(parsed);
    match collector.error {
        Some((line, message)) => Err(MoveError::Unsupported {
            file: format!("{rev}:{file}"),
            line,
            kind: message,
        }),
        None => {
            let mut strays = Vec::new();
            for (key, line) in &collector.spans {
                if !collector.decl_spans.contains(key) {
                    strays.push(*line);
                }
            }
            // A substitution site is consumed by any out-of-line
            // declaration in its subtree (syntactic presence: even a
            // refused or cfg-dead declaration joins through it).
            let mut unused_subst = Vec::new();
            for (prefix, line, name) in &collector.subst_sites {
                let consumed = collector.hits.iter().any(|hit| {
                    hit.chain.len() >= prefix.len() && hit.chain[..prefix.len()] == **prefix
                });
                if !consumed {
                    unused_subst.push((*line, name.clone()));
                }
            }
            Ok(FileMods {
                hits: collector.hits,
                strays,
                unused_subst,
                includes: collector.includes,
            })
        }
    }
}

/// A source span as comparable bounds. Attribute nodes are shared, so
/// a declaration's spans collected in
/// [`PathCollector::visit_item_mod`] equal the same nodes' spans
/// collected in `visit_attribute`.
type SpanKey = (usize, usize, usize, usize);

/// Key bounds of a span.
fn span_key(span: proc_macro2::Span) -> SpanKey {
    let start = span.start();
    let end = span.end();
    (start.line, start.column, end.line, end.column)
}

/// One enclosing inline module.
struct InlineFrame {
    /// The identifier, as written.
    ident: String,
    /// The direct `#[path]` value, raw (empty included; malformed
    /// and duplicates refuse at walk time, absolute on use).
    path: Option<String>,
    /// A `cfg_attr`-carried `path =` on this module.
    cfg_path: bool,
    /// A direct `#[cfg]` on this module.
    gated: bool,
}

/// The resolved position of a declaration site.
struct Position {
    /// Enclosing inline modules, outermost first (module path).
    chain: Vec<String>,
    /// Enclosing inline DIRECTORY segments.
    dir_segs: Vec<String>,
    /// Under a `cfg_attr`-carried `#[path]` on an inline module.
    tainted: bool,
    /// Under a direct `#[path]` on an enclosing inline module.
    subst: bool,
    /// Under a direct `#[cfg]` (own or inherited).
    gated: bool,
    /// The first absolute inline `#[path]` value, if any.
    absolute_inline: Option<String>,
}

struct PathCollector {
    hits: Vec<ModHit>,
    /// Inline `#[path]` (or `cfg_attr`-carried `path =`) sites as
    /// (chain prefix including the site, attribute line, name).
    subst_sites: Vec<(Vec<String>, usize, String)>,
    error: Option<(usize, String)>,
    /// Enclosing inline modules, outermost first. Blocks are
    /// transparent to module paths, so only inline modules count:
    /// each resolves its loaders against one more directory segment.
    inline_stack: Vec<InlineFrame>,
    /// Syntactic block depth (`fn` bodies, consts, bare blocks, …).
    block_depth: usize,
    /// Every `#[path]` (or `cfg_attr`-carried `path =`) span in
    /// walk order, with its line.
    spans: Vec<(SpanKey, usize)>,
    /// The spans that sit on a module declaration.
    decl_spans: HashSet<SpanKey>,
    /// Every `include!` invocation, in walk order.
    includes: Vec<IncludeHit>,
}

impl PathCollector {
    /// The ident chain, directory segments, taint, gating and first
    /// absolute inline value for the current position.
    fn current_position(&self) -> Position {
        let mut position = Position {
            chain: Vec::new(),
            dir_segs: Vec::new(),
            tainted: false,
            subst: false,
            gated: false,
            absolute_inline: None,
        };
        for frame in &self.inline_stack {
            position.chain.push(frame.ident.clone());
            position.tainted |= frame.cfg_path;
            position.subst |= frame.path.is_some();
            position.gated |= frame.gated;
            match &frame.path {
                None => position.dir_segs.push(unraw_ident(&frame.ident).to_owned()),
                Some(value) => {
                    if value.starts_with('/') && position.absolute_inline.is_none() {
                        position.absolute_inline = Some(value.clone());
                    }
                    for segment in value.split('/') {
                        if !segment.is_empty() && segment != "." {
                            position.dir_segs.push(segment.to_owned());
                        }
                    }
                }
            }
        }
        position
    }
}

impl<'ast> syn::visit::Visit<'ast> for PathCollector {
    fn visit_item_mod(&mut self, node: &'ast syn::ItemMod) {
        if self.error.is_some() {
            return;
        }
        for attr in &node.attrs {
            if attr.path().is_ident("path")
                || attr.path().is_ident("cfg_attr")
                    && tokens_contain_path_assign(&attr.meta.to_token_stream())
            {
                self.decl_spans.insert(span_key(attr.span()));
            }
        }
        if node.content.is_none() {
            match mod_decl_paths(node) {
                Ok(values) => {
                    let has_direct = node.attrs.iter().any(|attr| attr.path().is_ident("path"));
                    let position = self.current_position();
                    let own_gated = node.attrs.iter().any(|attr| attr.path().is_ident("cfg"));
                    self.hits.push(ModHit {
                        name: node.ident.to_string(),
                        value: values.first().cloned().unwrap_or_default(),
                        values,
                        has_direct,
                        chain: position.chain,
                        dir_segs: position.dir_segs,
                        absolute_inline: position.absolute_inline,
                        line: node.mod_token.span.start().line,
                        item_line: node.span().start().line,
                        in_block: self.block_depth > 0,
                        tainted: position.tainted,
                        chain_subst: position.subst,
                        conditional: position.gated | own_gated,
                    });
                }
                Err(message) => {
                    self.error = Some((node.mod_token.span.start().line, message));
                    return;
                }
            }
            return;
        }
        let mut path: Option<String> = None;
        let mut cfg_path = false;
        let mut site_line: Option<usize> = None;
        for attr in &node.attrs {
            if attr.path().is_ident("path") {
                if path.is_some() {
                    self.error = Some((
                        node.mod_token.span.start().line,
                        "duplicated #[path]".to_owned(),
                    ));
                    return;
                }
                let Some(value) = inline_path_value(attr) else {
                    self.error = Some((
                        node.mod_token.span.start().line,
                        "malformed `path` attribute input".to_owned(),
                    ));
                    return;
                };
                path = Some(value);
                site_line.get_or_insert(attr.span().start().line);
            } else if attr.path().is_ident("cfg_attr")
                && tokens_contain_path_assign(&attr.meta.to_token_stream())
            {
                cfg_path = true;
                site_line.get_or_insert(attr.span().start().line);
            }
        }
        if path.is_some() || cfg_path {
            let mut prefix: Vec<String> = self
                .inline_stack
                .iter()
                .map(|frame| frame.ident.clone())
                .collect();
            prefix.push(node.ident.to_string());
            self.subst_sites.push((
                prefix,
                site_line.unwrap_or_else(|| node.span().start().line),
                node.ident.to_string(),
            ));
        }
        let gated = node.attrs.iter().any(|attr| attr.path().is_ident("cfg"));
        self.inline_stack.push(InlineFrame {
            ident: node.ident.to_string(),
            path,
            cfg_path,
            gated,
        });
        syn::visit::visit_item_mod(self, node);
        self.inline_stack.pop();
    }

    fn visit_block(&mut self, node: &'ast syn::Block) {
        self.block_depth += 1;
        syn::visit::visit_block(self, node);
        self.block_depth -= 1;
    }

    fn visit_attribute(&mut self, node: &'ast syn::Attribute) {
        if self.error.is_some() {
            return;
        }
        if node.path().is_ident("path")
            || node.path().is_ident("cfg_attr")
                && tokens_contain_path_assign(&node.meta.to_token_stream())
        {
            self.spans
                .push((span_key(node.span()), node.span().start().line));
        }
    }

    fn visit_macro(&mut self, node: &'ast syn::Macro) {
        if self.error.is_some() {
            return;
        }
        // A loader shape inside macro tokens may expand at any module
        // position, so its directory is unprovable: refuse rather than
        // resolve it against the wrong one.
        if !macro_attr_path_values(&node.tokens).is_empty() {
            self.error = Some((
                node.bang_token.span.start().line,
                "`#[path]` shape inside macro tokens (expansion position unprovable)".to_owned(),
            ));
            return;
        }
        // `include!` (by final path segment, so qualified spellings
        // count; `include_str!` and `include_bytes!` read strings and
        // never load modules): record the literal, if any, for the
        // reachability-gated inclusion check.
        if node
            .path
            .segments
            .last()
            .is_some_and(|segment| segment.ident == "include")
        {
            self.includes.push(IncludeHit {
                line: node.bang_token.span.start().line,
                value: single_string_literal(&node.tokens),
            });
        }
        syn::visit::visit_macro(self, node);
    }
}

/// The raw value of a direct `#[path]` on an inline module: any
/// string (empty and absolute included). Anything else refuses at
/// walk time (rustc reads inline values eagerly); absolute values
/// refuse only on use (rustc ignores unused ones).
fn inline_path_value(attr: &syn::Attribute) -> Option<String> {
    let syn::Meta::NameValue(named) = &attr.meta else {
        return None;
    };
    let syn::Expr::Lit(expr) = &named.value else {
        return None;
    };
    let syn::Lit::Str(text) = &expr.lit else {
        return None;
    };
    Some(text.value())
}

/// True when a token stream holds any `path = …` triple (literal or
/// not): presence only, for taint detection.
fn tokens_contain_path_assign(stream: &proc_macro2::TokenStream) -> bool {
    let flat: Vec<TokenTree> = stream.clone().into_iter().collect();
    let mut index = 0;
    while index < flat.len() {
        match &flat[index] {
            TokenTree::Group(group) => {
                if tokens_contain_path_assign(&group.stream()) {
                    return true;
                }
            }
            TokenTree::Ident(name) if name == "path" => {
                if let (Some(TokenTree::Punct(mark)), Some(_)) =
                    (flat.get(index + 1), flat.get(index + 2))
                    && mark.as_char() == '='
                    && mark.spacing() == Spacing::Alone
                {
                    return true;
                }
            }
            _ => {}
        }
        index += 1;
    }
    false
}

/// Literal `path =` values of one declaration: the direct `#[path]`
/// first (at most one), then any inside `cfg_attr` in source order. A
/// `path =` inside any other attribute cannot load a module (only
/// `#[path]` and `cfg_attr`-expanded `#[path]` do), so other
/// attributes are ignored. Anything unresolvable refuses, never
/// guesses.
fn mod_decl_paths(node: &syn::ItemMod) -> Result<Vec<String>, String> {
    let mut direct_value: Option<String> = None;
    let mut values = Vec::new();
    for attr in &node.attrs {
        if attr.path().is_ident("path") {
            if direct_value.is_some() {
                return Err("duplicated #[path]".to_owned());
            }
            direct_value = Some(path_attr_value(attr)?);
        } else if attr.path().is_ident("cfg_attr") {
            path_values_in_tokens(&attr.meta.to_token_stream(), &mut values, true)?;
        }
    }
    if let Some(direct) = direct_value {
        values.insert(0, direct);
    }
    Ok(values)
}

/// The literal value of a direct `#[path]` attribute (the
/// pre-round-1 wordings, pinned by corpus needles).
fn path_attr_value(attr: &syn::Attribute) -> Result<String, String> {
    let syn::Meta::NameValue(named) = &attr.meta else {
        return Err("malformed #[path] (non-string)".to_owned());
    };
    let syn::Expr::Lit(expr) = &named.value else {
        return Err("malformed #[path] (non-string)".to_owned());
    };
    let syn::Lit::Str(text) = &expr.lit else {
        return Err("malformed #[path] (non-string)".to_owned());
    };
    if text.value().is_empty() {
        return Err("malformed #[path] (empty)".to_owned());
    }
    if text.value().starts_with('/') {
        return Err(format!(
            "absolute #[path] value {:?} (unmappable to the repository)",
            text.value()
        ));
    }
    Ok(text.value())
}

/// Literal `path = "…"` values anywhere in a token stream. Strict mode
/// (real `cfg_attr`) refuses a non-literal value; lenient mode (macro
/// innards, which may be a DSL) skips shapes it cannot resolve.
fn path_values_in_tokens(
    stream: &proc_macro2::TokenStream,
    out: &mut Vec<String>,
    strict: bool,
) -> Result<(), String> {
    let flat: Vec<TokenTree> = stream.clone().into_iter().collect();
    let mut index = 0;
    while index < flat.len() {
        match &flat[index] {
            TokenTree::Group(group) => {
                path_values_in_tokens(&group.stream(), out, strict)?;
            }
            TokenTree::Ident(name) if name == "path" => {
                let pair = (flat.get(index + 1), flat.get(index + 2));
                let (Some(TokenTree::Punct(mark)), Some(value)) = pair else {
                    index += 1;
                    continue;
                };
                if mark.as_char() != '=' || mark.spacing() != Spacing::Alone {
                    index += 1;
                    continue;
                }
                match path_assign_value(value) {
                    Ok(path) => {
                        out.push(path);
                        index += 3;
                        continue;
                    }
                    Err(message) => {
                        if strict {
                            return Err(message);
                        }
                    }
                }
            }
            _ => {}
        }
        index += 1;
    }
    Ok(())
}

/// The literal of one `path = <value>` triple. Strict mode refuses
/// anything but a non-empty relative string (a `cfg_attr` value may
/// or may not expand, so anything unresolvable refuses rather than
/// guessing the cfg); lenient mode skips unresolvable shapes.
fn path_assign_value(value: &TokenTree) -> Result<String, String> {
    let TokenTree::Literal(literal) = value else {
        return Err("malformed #[path] value (non-string)".to_owned());
    };
    let parsed: syn::Lit = syn::parse_str(&literal.to_string())
        .map_err(|_| "malformed #[path] value (non-string)".to_owned())?;
    let syn::Lit::Str(text) = parsed else {
        return Err("malformed #[path] value (non-string)".to_owned());
    };
    if text.value().is_empty() {
        return Err("malformed #[path] value (empty)".to_owned());
    }
    if text.value().starts_with('/') {
        return Err(format!(
            "absolute #[path] value {:?} (unmappable to the repository)",
            text.value()
        ));
    }
    Ok(text.value())
}

/// The string when tokens hold exactly one string literal
/// (`include!("x.rs")`: `syn` keeps the delimiters in a separate
/// field, so the tokens are the bare literal); anything else
/// (concatenations, env lookups, empty or multiple tokens) is `None`.
fn single_string_literal(tokens: &proc_macro2::TokenStream) -> Option<String> {
    let flat: Vec<TokenTree> = tokens.clone().into_iter().collect();
    let [TokenTree::Literal(literal)] = flat.as_slice() else {
        return None;
    };
    match syn::parse_str::<syn::Lit>(&literal.to_string()) {
        Ok(syn::Lit::Str(text)) => Some(text.value()),
        _ => None,
    }
}

/// `#[… path = "…"]` shapes inside macro token streams: the walk descends
/// into every group, and `# […]` groups contribute their literal values
/// leniently (a DSL shape is skipped, never refused).
fn macro_attr_path_values(tokens: &proc_macro2::TokenStream) -> Vec<String> {
    let mut values = Vec::new();
    macro_attr_paths_into(tokens, &mut values);
    values
}

fn macro_attr_paths_into(tokens: &proc_macro2::TokenStream, out: &mut Vec<String>) {
    let flat: Vec<TokenTree> = tokens.clone().into_iter().collect();
    let mut index = 0;
    while index < flat.len() {
        if let TokenTree::Group(group) = &flat[index] {
            let is_attr = index > 0
                && matches!(&flat[index - 1], TokenTree::Punct(mark) if mark.as_char() == '#')
                && group.delimiter() == proc_macro2::Delimiter::Bracket;
            if is_attr {
                let _ = path_values_in_tokens(&group.stream(), out, false);
            }
            macro_attr_paths_into(&group.stream(), out);
        }
        index += 1;
    }
}

/// One resolved loader: the targets a declaration may load.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct JoinedTarget {
    /// The lexical target.
    pub target: String,
    /// The target is a tree file behind occupied, symlink-free
    /// directories (else it reports exactly like a missing target).
    pub loadable: bool,
}

/// One declaration's resolved edge: empty targets mean unprovable
/// without more information (tainted, or ownership-unknown in dead
/// code). Validation skips those; the generic matcher compares them.
/// Reached files refuse their unresolvable shapes outright instead of
/// recording them.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Edge {
    /// Resolved targets: one for direct/`#[path]` and plain
    /// declarations, one per `cfg_attr` value, none when unprovable.
    pub targets: Vec<JoinedTarget>,
    /// The base directory the values joined onto (`""` when
    /// unprovable): spells the expected declaration form.
    pub base: String,
    /// Under `#[cfg]` (own or inherited) or `cfg_attr`-valued: the
    /// load is conditional (accounted, never equality-compared).
    pub conditional: bool,
    /// Carried `#[path]` (direct or `cfg_attr`): marks path-loaded.
    pub is_path: bool,
}

/// Identity of a declaration's edge: file, item line, name.
#[derive(Debug, Clone, PartialEq, Eq, Hash)]
pub struct EdgeKey {
    /// Declaring file (repo-relative).
    pub file: String,
    /// The item's first line (matches `ModDecl::line`).
    pub line: usize,
    /// The declared name, as written.
    pub name: String,
}

/// Inputs for [`build_graph`]: file contents plus caller-declared
/// roots. Production passes whole-tree listings from git; the corpus
/// passes case files plus context.
pub struct GraphInput<'a> {
    /// `(rel, text)` for every content-bearing file: `.rs` sources,
    /// `Cargo.toml` manifests, and any other loadable target.
    pub sources: &'a [(String, String)],
    /// Paths without content (occupancy witnesses only).
    pub extra_paths: &'a [String],
    /// Repo-relative paths that are symlinks.
    pub symlinks: &'a HashSet<String>,
    /// Caller-declared crate roots (corpus context; production
    /// relies on discovery alone).
    pub explicit_roots: &'a HashSet<String>,
    /// Caller-declared test-kind roots (a subset of the roots).
    /// There is no loaded-claim input: provenance comes only from
    /// edges, so callers that need a load synthesize the loader.
    pub explicit_test_roots: &'a HashSet<String>,
    /// Error display prefix (`rev`, `base`/`head`, or `test`).
    pub rev: &'a str,
}

/// One reached load of a file: which declaration loaded it and
/// what its chain carried. Provenance inputs, merged after the walk.
#[derive(Debug, Clone)]
struct LoaderRecord {
    /// The declaring file (repo-relative).
    file: String,
    /// Enclosing inline modules, outermost first, as written.
    chain: Vec<String>,
    /// The declared name, as written.
    name: String,
    /// The `mod` token line, for refusal sites.
    line: usize,
    /// Under `#[cfg]` or `cfg_attr`-valued: unprovable without its cfg.
    conditional: bool,
    /// A direct `#[path]` on an enclosing inline module substituted
    /// the directory chain.
    chain_subst: bool,
    /// Loaded by a `#[path]` edge. The module names stay exact, but
    /// the file no longer sits at its natural layout position, so
    /// the chain stays unproven (fail closed).
    loaded_by_path: bool,
}

/// A reached file's merged module-path provenance.
#[derive(Debug, Clone, PartialEq, Eq)]
enum Provenance {
    /// Every loader agrees and the whole chain is unconditional,
    /// naturally loaded and substitution-free: the `crate`-led
    /// module path.
    Clean(Vec<String>),
    /// The loaders agree on the names but some step is conditional
    /// or substituted (path, reason).
    Dirty(Vec<String>, String),
    /// Loaders disagree, or a loader's own path is unproven.
    Conflicted(String),
}

/// The proven module path of a file: `Known` with the `crate`-led
/// segments only when the loader graph proves it; `Unknown` with the
/// reason otherwise. Never inferred from the filename.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ModulePathProof {
    /// The proven `crate`-led module path segments.
    Known(Vec<String>),
    /// The module path is unprovable, with the reason.
    Unknown(String),
}

/// The module graph of one revision (or side): proven roots,
/// proven per-file ownership, and every declaration's resolved edge.
/// Loads (what rustc expands) cover reached files only; edges cover
/// every resolvable declaration so compared files resolve.
#[derive(Debug, Clone, Default)]
pub struct ModuleGraph {
    /// Every crate root (discovered plus explicit).
    pub roots: HashSet<String>,
    /// Test-kind roots (recipe form rule).
    pub test_roots: HashSet<String>,
    /// Proven ownership (roots, `mod.rs`-like names, edge kinds,
    /// explicit claims). Absent means unknown: nested declarations
    /// there refuse.
    ownership: HashMap<String, Ownership>,
    /// Resolved edges by declaration identity.
    edges: HashMap<EdgeKey, Edge>,
    /// Files reached from the roots (what rustc expands).
    reached: HashSet<String>,
    /// Dual-provenance files (plain plus `#[path]` loaders disagree):
    /// ownership stays unknown and refuses only when consumed (a
    /// reached declaration needing it), so harmless duals compare
    /// while ambiguous nests refuse.
    ownership_conflicts: HashSet<String>,
    /// `(file, line, module)` of reached inline `#[path]`
    /// substitutions no nested declaration consumes, in file order.
    unused_subst: Vec<(String, usize, String)>,
    /// Loader records per loadable target (reached files only).
    loaders: HashMap<String, Vec<LoaderRecord>>,
    /// Merged module-path provenance per file.
    mod_paths: HashMap<String, Provenance>,
}

impl ModuleGraph {
    /// Proven ownership, if any.
    pub fn ownership_of(&self, file: &str) -> Option<Ownership> {
        self.ownership.get(file).copied()
    }

    /// True when the roots reach the file (what rustc expands).
    pub fn is_reached(&self, file: &str) -> bool {
        self.reached.contains(file)
    }

    /// Every file reached from the roots (what rustc expands).
    pub(crate) fn reached_files(&self) -> &HashSet<String> {
        &self.reached
    }

    /// The proven module path of `file`: `Known` with the
    /// `crate`-led segments only when every loader agrees and the
    /// whole reached chain is unconditional and substitution-free;
    /// `Unknown` with the reason otherwise. A bare filename proves
    /// nothing: unreached files are always `Unknown`.
    pub fn module_path(&self, file: &str) -> ModulePathProof {
        match self.mod_paths.get(file) {
            Some(Provenance::Clean(path)) => ModulePathProof::Known(path.clone()),
            Some(Provenance::Dirty(_, reason)) | Some(Provenance::Conflicted(reason)) => {
                ModulePathProof::Unknown(reason.clone())
            }
            None => ModulePathProof::Unknown(format!("{file} is not reached from any crate root")),
        }
    }

    /// Reached inline `#[path]` substitutions no nested declaration
    /// consumes, as `(file, line, module)` in file order.
    pub fn unused_substitutions(&self) -> &[(String, usize, String)] {
        &self.unused_subst
    }

    /// A declaration's resolved edge, if recorded.
    pub fn edge(&self, file: &str, line: usize, name: &str) -> Option<&Edge> {
        self.edges.get(&EdgeKey {
            file: file.to_owned(),
            line,
            name: name.to_owned(),
        })
    }

    /// Reached loadable `#[path]` targets: unconditional and
    /// conditional separately. The path-loaded set is their union.
    pub fn path_loads(&self) -> (HashSet<String>, HashSet<String>) {
        let mut plain = HashSet::new();
        let mut conditional = HashSet::new();
        for (key, edge) in &self.edges {
            if !self.reached.contains(&key.file) || !edge.is_path {
                continue;
            }
            for target in &edge.targets {
                if target.loadable {
                    if edge.conditional {
                        conditional.insert(target.target.clone());
                    } else {
                        plain.insert(target.target.clone());
                    }
                }
            }
        }
        (plain, conditional)
    }

    /// Every `#[path]`-named target, reached or not, loadable or
    /// not: callers that complete a partial crate (the corpus
    /// harness) must not re-derive loads the case already names.
    pub fn all_path_targets(&self) -> HashSet<String> {
        let mut out = HashSet::new();
        for edge in self.edges.values() {
            if edge.is_path {
                for target in &edge.targets {
                    out.insert(target.target.clone());
                }
            }
        }
        out
    }

    /// `#[path]` loaders by target (reached or not): maps each named
    /// target to the sorted files declaring it. The harness stems in
    /// file order and skips targets of already-live loaders, so a
    /// live `#[path]` edge never meets a scaffolding stem.
    pub fn path_target_loaders(&self) -> HashMap<String, Vec<String>> {
        let mut out: HashMap<String, Vec<String>> = HashMap::new();
        for (key, edge) in &self.edges {
            if !edge.is_path {
                continue;
            }
            for target in &edge.targets {
                out.entry(target.target.clone())
                    .or_default()
                    .push(key.file.clone());
            }
        }
        for loaders in out.values_mut() {
            loaders.sort();
            loaders.dedup();
        }
        out
    }

    /// Reached loadable targets from one file: `(target,
    /// conditional)` pairs for the oracle's per-root walk.
    pub fn targets_from(&self, file: &str) -> Vec<(String, bool)> {
        let mut out = Vec::new();
        for (key, edge) in &self.edges {
            if key.file != file || !self.reached.contains(&key.file) {
                continue;
            }
            for target in &edge.targets {
                if target.loadable {
                    out.push((target.target.clone(), edge.conditional));
                }
            }
        }
        out.sort();
        out.dedup();
        out
    }

    /// Reached files split by how they load: unconditional (roots
    /// plus everything reachable over unconditional edges) and
    /// conditional-only (every path from a root crosses a `#[cfg]` or
    /// `cfg_attr` edge). The oracle requires every unconditional file
    /// in rustc's dep-info and every dep-info file in the union.
    pub fn reached_loads(&self) -> (HashSet<String>, HashSet<String>) {
        let mut unconditional = HashSet::new();
        let mut stack: Vec<String> = self.roots.iter().cloned().collect();
        while let Some(file) = stack.pop() {
            if !unconditional.insert(file.clone()) {
                continue;
            }
            for (key, edge) in &self.edges {
                if key.file != file || edge.conditional {
                    continue;
                }
                for target in &edge.targets {
                    if target.loadable {
                        stack.push(target.target.clone());
                    }
                }
            }
        }
        let unconditional: HashSet<String> = unconditional
            .into_iter()
            .filter(|file| self.reached.contains(file))
            .collect();
        let conditional: HashSet<String> = self
            .reached
            .iter()
            .filter(|file| !unconditional.contains(*file))
            .cloned()
            .collect();
        (unconditional, conditional)
    }
}

/// Build the module graph: discover roots, walk every source,
/// resolve every declaration with proven ownership, and refuse
/// anything unprovable. Files sort for deterministic errors;
/// declarations resolve in walk order; the first refusal wins.
pub fn build_graph(input: &GraphInput) -> Result<ModuleGraph, MoveError> {
    let mut rs: HashMap<String, &str> = HashMap::new();
    let mut manifests: Vec<(String, String)> = Vec::new();
    let mut texts: HashMap<String, &str> = HashMap::new();
    for (rel, text) in input.sources {
        texts.insert(rel.clone(), text.as_str());
        if rel == "Cargo.toml" || rel.ends_with("/Cargo.toml") {
            manifests.push((rel.clone(), text.clone()));
        } else if rel.ends_with(".rs") {
            rs.insert(rel.clone(), text.as_str());
        }
    }
    let mut files: HashSet<String> = texts.keys().cloned().collect();
    files.extend(input.extra_paths.iter().cloned());
    let discovered = discover_roots(&manifests, &rs.keys().cloned().collect())?;
    let mut roots = discovered.roots;
    let mut test_roots = discovered.test_roots;
    for root in input.explicit_roots {
        if !texts.contains_key(root) {
            return Err(unsupported(
                input.rev,
                root,
                0,
                format!("declared crate root `{root}` is not in the tree"),
            ));
        }
        roots.insert(root.clone());
    }
    for root in input.explicit_test_roots {
        if !roots.contains(root) {
            return Err(unsupported(
                input.rev,
                root,
                0,
                format!("declared test root `{root}` is not a crate root"),
            ));
        }
        test_roots.insert(root.clone());
    }
    // Per-file declarations (sorted for deterministic errors).
    let mut ordered: Vec<String> = rs.keys().cloned().collect();
    ordered.sort();
    let mut mods: HashMap<String, FileMods> = HashMap::new();
    for rel in &ordered {
        let parsed = syn::parse_file(rs[rel]).map_err(|error| MoveError::Parse {
            file: format!("{}:{rel}", input.rev),
            message: error.to_string(),
        })?;
        mods.insert(rel.clone(), mod_path_hits(&parsed, rel, input.rev)?);
    }
    let mut ownership: HashMap<String, Ownership> = HashMap::new();
    for root in &roots {
        ownership.insert(root.clone(), Ownership::Dir);
    }
    for rel in files.iter().chain(texts.keys()) {
        if dir_owned_by_name(rel) {
            ownership.insert(rel.clone(), Ownership::Dir);
        }
    }
    let mut graph = ModuleGraph {
        roots,
        test_roots,
        ownership,
        edges: HashMap::new(),
        reached: HashSet::new(),
        unused_subst: Vec::new(),
        ownership_conflicts: HashSet::new(),
        loaders: HashMap::new(),
        mod_paths: HashMap::new(),
    };
    let mut state = WalkState {
        input,
        files: &files,
        texts: &texts,
        hits: &mut mods,
        rev: input.rev,
    };
    let mut ordered_roots: Vec<String> = graph.roots.iter().cloned().collect();
    ordered_roots.sort();
    for root in ordered_roots {
        state.visit_file(&mut graph, root, &mut Vec::new())?;
    }
    // Conflicts recorded after their file's visit (a later loader
    // disagrees): consumed ones refuse like the visit-time check.
    // Unreached files never consume (dead code never compiles).
    let mut conflicts: Vec<String> = graph.ownership_conflicts.iter().cloned().collect();
    conflicts.sort();
    for rel in &conflicts {
        if !graph.reached.contains(rel) {
            continue;
        }
        let consumed = state.hits.get(rel).is_some_and(|found| {
            found
                .hits
                .iter()
                .any(|hit| hit.values.is_empty() || !hit.dir_segs.is_empty())
        });
        if consumed {
            let line = state
                .hits
                .get(rel)
                .and_then(|found| {
                    found
                        .hits
                        .iter()
                        .find(|hit| hit.values.is_empty() || !hit.dir_segs.is_empty())
                })
                .map(|hit| hit.line)
                .unwrap_or(0);
            return Err(unsupported(
                input.rev,
                rel,
                line,
                format!("conflicting module ownership for `{rel}`"),
            ));
        }
    }
    // Declarations the reachability walk missed (unreached files):
    // top-level `#[path]` joins resolve ownership-free, everything
    // ownership-dependent records an unprovable edge (dead code
    // compares through the matcher). Reached files never land here:
    // the walk resolves or refuses every declaration it reaches.
    // Stray `#[path]` attributes refuse after every resolution
    // refusal (walk errors first, stray positions second): reached
    // files only, since dead code never compiles.
    for rel in &ordered {
        if !graph.reached.contains(rel) {
            continue;
        }
        if let Some(first) = state.hits.get(rel).and_then(|found| found.strays.first()) {
            return Err(unsupported(
                input.rev,
                rel,
                *first,
                "`#[path]` outside a module declaration (loader unprovable)".to_owned(),
            ));
        }
        // Unused substitutions aggregate for the verifier's head-side
        // policy check (base-side inert attributes are matching
        // context, never a refusal).
        if let Some(found) = state.hits.get(rel) {
            for (line, name) in &found.unused_subst {
                graph.unused_subst.push((rel.clone(), *line, name.clone()));
            }
        }
    }
    // Textual inclusion resolves after strays: reached files only.
    for rel in &ordered {
        if graph.reached.contains(rel) {
            state.check_includes(&graph, rel)?;
        }
    }
    for rel in &ordered {
        if graph.reached.contains(rel) {
            continue;
        }
        let file_hits = state
            .hits
            .get(rel)
            .map(|found| found.hits.clone())
            .unwrap_or_default();
        for hit in &file_hits {
            let edge = state.resolve_hit(rel, hit, None, false)?;
            graph.edges.insert(
                EdgeKey {
                    file: rel.clone(),
                    line: hit.item_line,
                    name: hit.name.clone(),
                },
                edge,
            );
        }
    }
    graph.mod_paths = resolve_mod_paths(&graph);
    Ok(graph)
}

/// Merge every file's loader records into module-path provenance:
/// roots seed `crate`; each loader extends its own file's path with
/// its chain and name. Anything `#[path]`-loaded, conditional,
/// substituted, disagreed or unrecorded stays unproven, never
/// guessed; dirt propagates down the whole subtree.
fn resolve_mod_paths(graph: &ModuleGraph) -> HashMap<String, Provenance> {
    let mut memo: HashMap<String, Provenance> = HashMap::new();
    let mut files: Vec<&String> = graph.loaders.keys().collect();
    files.extend(graph.roots.iter());
    files.extend(graph.reached.iter());
    files.sort();
    files.dedup();
    for file in files {
        let mut stack = Vec::new();
        file_provenance(graph, file, &mut stack, &mut memo);
    }
    memo
}

fn file_provenance(
    graph: &ModuleGraph,
    file: &str,
    stack: &mut Vec<String>,
    memo: &mut HashMap<String, Provenance>,
) -> Provenance {
    if let Some(done) = memo.get(file) {
        return done.clone();
    }
    // Defensive: the walk refuses cycles, so re-entry cannot happen
    // on a built graph; fail closed if it ever does.
    if stack.contains(&file.to_owned()) {
        return Provenance::Conflicted(format!("cyclic module load reaching `{file}`"));
    }
    stack.push(file.to_owned());
    let mut paths: Vec<Vec<String>> = Vec::new();
    let mut dirty: Option<String> = None;
    let mut conflicted: Option<String> = None;
    if graph.roots.contains(file) {
        paths.push(vec!["crate".to_owned()]);
    }
    if let Some(loaders) = graph.loaders.get(file) {
        for loader in loaders {
            let parent = file_provenance(graph, &loader.file, stack, memo);
            let (mut path, parent_clean) = match parent {
                Provenance::Clean(path) => (path, true),
                Provenance::Dirty(path, reason) => {
                    if dirty.is_none() {
                        dirty = Some(reason);
                    }
                    (path, false)
                }
                Provenance::Conflicted(reason) => {
                    if conflicted.is_none() {
                        conflicted = Some(reason);
                    }
                    continue;
                }
            };
            path.extend(
                loader
                    .chain
                    .iter()
                    .map(|segment| unraw_ident(segment).to_owned()),
            );
            path.push(unraw_ident(&loader.name).to_owned());
            if !paths.contains(&path) {
                paths.push(path);
            }
            if parent_clean {
                if loader.chain_subst && dirty.is_none() {
                    dirty = Some(format!(
                        "{file} is reached through an inline `#[path]` substitution at {}:{}",
                        loader.file, loader.line
                    ));
                } else if loader.conditional && dirty.is_none() {
                    dirty = Some(format!(
                        "{file} is reached through a conditional declaration at {}:{}",
                        loader.file, loader.line
                    ));
                } else if loader.loaded_by_path && dirty.is_none() {
                    dirty = Some(format!("{file} is #[path]-loaded"));
                }
            }
        }
    }
    stack.pop();
    let proven = if paths.len() > 1 {
        let mut shown: Vec<String> = paths.iter().map(|path| path.join("::")).collect();
        shown.sort();
        Provenance::Conflicted(format!(
            "{file} has loaders that disagree ({})",
            shown.join(" vs ")
        ))
    } else if let Some(reason) = conflicted {
        Provenance::Conflicted(format!(
            "{file} has a loader whose module path is unproven: {reason}"
        ))
    } else if paths.is_empty() {
        Provenance::Conflicted(format!(
            "{file} is reached but no loader record explains it"
        ))
    } else if let Some(reason) = dirty {
        Provenance::Dirty(paths.pop().expect("one path"), reason)
    } else {
        Provenance::Clean(paths.pop().expect("one path"))
    };
    memo.insert(file.to_owned(), proven.clone());
    proven
}

/// Refusal with a `rev:file` site.
fn unsupported(rev: &str, file: &str, line: usize, kind: String) -> MoveError {
    MoveError::Unsupported {
        file: format!("{rev}:{file}"),
        line,
        kind,
    }
}

/// Depth-first resolution state.
struct WalkState<'a> {
    input: &'a GraphInput<'a>,
    files: &'a HashSet<String>,
    texts: &'a HashMap<String, &'a str>,
    hits: &'a mut HashMap<String, FileMods>,
    rev: &'a str,
}

impl WalkState<'_> {
    /// Resolve one reached file's declarations, depth-first.
    fn visit_file(
        &mut self,
        graph: &mut ModuleGraph,
        rel: String,
        stack: &mut Vec<String>,
    ) -> Result<(), MoveError> {
        if graph.reached.contains(&rel) {
            return Ok(());
        }
        // On-demand content: loadable non-`.rs` targets parse like
        // sources; content-less ones stay leaves (the oracle backstops
        // any load they would explain).
        if !self.hits.contains_key(&rel) {
            if let Some(text) = self.texts.get(&rel) {
                let parsed = syn::parse_file(text).map_err(|error| MoveError::Parse {
                    file: format!("{}:{rel}", self.rev),
                    message: error.to_string(),
                })?;
                let found = mod_path_hits(&parsed, &rel, self.rev)?;
                self.hits.insert(rel.clone(), found);
            } else {
                graph.reached.insert(rel);
                return Ok(());
            }
        }
        stack.push(rel.clone());
        graph.reached.insert(rel.clone());
        let file_hits = self
            .hits
            .get(&rel)
            .map(|found| found.hits.clone())
            .unwrap_or_default();
        // Dual provenance refuses when consumed: a reached
        // declaration joining through ownership (plain, or nested
        // `#[path]`) cannot pick a base. Ownership-free top-level
        // `#[path]` declarations resolve below without it.
        if graph.ownership_conflicts.contains(&rel)
            && let Some(hit) = file_hits
                .iter()
                .find(|hit| hit.values.is_empty() || !hit.dir_segs.is_empty())
        {
            return Err(unsupported(
                self.rev,
                &rel,
                hit.line,
                format!("conflicting module ownership for `{rel}`"),
            ));
        }
        for hit in &file_hits {
            // Conflicted files resolve ownership-free declarations
            // with unknown ownership (the pre-check refused any
            // declaration needing it).
            let ownership = if graph.ownership_conflicts.contains(&rel) {
                None
            } else {
                let Some(known) = graph.ownership_of(&rel) else {
                    return Err(unsupported(
                        self.rev,
                        &rel,
                        hit.line,
                        format!("cannot prove module ownership for reached file `{rel}`"),
                    ));
                };
                Some(known)
            };
            let edge = self.resolve_hit(&rel, hit, ownership, true)?;
            for target in &edge.targets {
                // A target already expanding is a cycle, reported
                // before ownership marking (the conflict would be an
                // artifact of the revisit, not a second loader).
                if let Some(pos) = stack.iter().position(|frame| frame == &target.target) {
                    let mut cycle = stack[pos..].to_vec();
                    cycle.push(target.target.clone());
                    return Err(unsupported(
                        self.rev,
                        &cycle[0],
                        0,
                        format!("cyclic module load: {}", cycle.join(" -> ")),
                    ));
                }
                let kind = if edge.is_path {
                    Ownership::Dir
                } else {
                    Ownership::Stem
                };
                self.mark_ownership(graph, &target.target, kind);
                if target.loadable {
                    graph
                        .loaders
                        .entry(target.target.clone())
                        .or_default()
                        .push(LoaderRecord {
                            file: rel.clone(),
                            chain: hit.chain.clone(),
                            name: hit.name.clone(),
                            line: hit.line,
                            conditional: edge.conditional,
                            chain_subst: hit.chain_subst,
                            loaded_by_path: edge.is_path,
                        });
                }
                if self.files.contains(&target.target) {
                    self.visit_file(graph, target.target.clone(), stack)?;
                }
            }
            graph.edges.insert(
                EdgeKey {
                    file: rel.clone(),
                    line: hit.item_line,
                    name: hit.name.clone(),
                },
                edge,
            );
        }
        stack.pop();
        Ok(())
    }

    /// Check one reached file's `include!` invocations: a literal
    /// resolves against the file's own directory (not the module
    /// base); anything unmappable refuses, anything missing stays
    /// silent (a dead configuration may guard it, and a broken
    /// compile is out of the move proof), and a target holding
    /// module declarations refuses (textual inclusion resolves those
    /// against the includer's base, which this model does not
    /// expand). Cycles refuse like module cycles.
    fn check_includes(&self, graph: &ModuleGraph, rel: &str) -> Result<(), MoveError> {
        let includes = self
            .hits
            .get(rel)
            .map(|found| found.includes.clone())
            .unwrap_or_default();
        for include in &includes {
            let refused =
                |kind: String| -> MoveError { unsupported(self.rev, rel, include.line, kind) };
            let Some(value) = &include.value else {
                return Err(refused(
                    "non-literal `include!` (expansion unprovable)".to_owned(),
                ));
            };
            if value.starts_with('/') {
                return Err(refused(join_detail(PathJoinError::Absolute, value)));
            }
            let joined = match join_module_path(&dirname(rel), value) {
                Ok(joined) => joined,
                Err(PathJoinError::Empty) => continue,
                Err(error) => return Err(refused(join_detail(error, value))),
            };
            let target = joined.target;
            if self.input.symlinks.contains(&target) {
                return Err(refused(format!(
                    "`include!` through a symlink `{target}` (unmappable)"
                )));
            }
            if !self.files.contains(&target) {
                continue;
            }
            let mut stack = vec![rel.to_owned()];
            self.include_has_decls(graph, &target, &mut stack)?;
        }
        Ok(())
    }

    /// True when an included file (transitively) holds module
    /// declarations, refusing on the first one found: the site names
    /// the included file, since that is where the declarations sit.
    /// Unparseable text stays silent (a broken compile is out of the
    /// move proof); `#[path]` malformations inside propagate (the
    /// expansion would fail the same way).
    fn include_has_decls(
        &self,
        graph: &ModuleGraph,
        target: &str,
        stack: &mut Vec<String>,
    ) -> Result<(), MoveError> {
        if stack.contains(&target.to_owned()) {
            let mut cycle = stack.clone();
            cycle.push(target.to_owned());
            return Err(unsupported(
                self.rev,
                &cycle[0],
                0,
                format!("cyclic `include!`: {}", cycle.join(" -> ")),
            ));
        }
        if graph.reached.contains(target) {
            if self
                .hits
                .get(target)
                .is_some_and(|found| !found.hits.is_empty())
            {
                return Err(unsupported(
                    self.rev,
                    target,
                    0,
                    format!(
                        "module declarations inside `include!`d file `{target}` \
                     (textual inclusion unmodeled)"
                    ),
                ));
            }
            return Ok(());
        }
        let Some(text) = self.texts.get(target) else {
            return Ok(());
        };
        let Ok(parsed) = syn::parse_file(text) else {
            return Ok(());
        };
        let found = mod_path_hits(&parsed, target, self.rev)?;
        if !found.hits.is_empty() {
            return Err(unsupported(
                self.rev,
                target,
                found.hits[0].line,
                format!(
                    "module declarations inside `include!`d file `{target}` \
                     (textual inclusion unmodeled)"
                ),
            ));
        }
        stack.push(target.to_owned());
        for include in &found.includes {
            let Some(value) = &include.value else {
                return Err(unsupported(
                    self.rev,
                    target,
                    include.line,
                    "non-literal `include!` (expansion unprovable)".to_owned(),
                ));
            };
            if value.starts_with('/') {
                return Err(unsupported(
                    self.rev,
                    target,
                    include.line,
                    join_detail(PathJoinError::Absolute, value),
                ));
            }
            let joined = match join_module_path(&dirname(target), value) {
                Ok(joined) => joined,
                Err(PathJoinError::Empty) => continue,
                Err(error) => {
                    return Err(unsupported(
                        self.rev,
                        target,
                        include.line,
                        join_detail(error, value),
                    ));
                }
            };
            if self.input.symlinks.contains(&joined.target) {
                return Err(unsupported(
                    self.rev,
                    target,
                    include.line,
                    format!(
                        "`include!` through a symlink `{}` (unmappable)",
                        joined.target
                    ),
                ));
            }
            if !self.files.contains(&joined.target) {
                continue;
            }
            self.include_has_decls(graph, &joined.target, stack)?;
        }
        stack.pop();
        Ok(())
    }

    /// Record provenance ownership: `mod.rs` names always win
    /// (probed dir rule); anything else must agree or refuse.
    fn mark_ownership(&self, graph: &mut ModuleGraph, target: &str, kind: Ownership) {
        if dir_owned_by_name(target) {
            return;
        }
        if graph.ownership_conflicts.contains(target) {
            return;
        }
        match graph.ownership.get(target) {
            None => {
                graph.ownership.insert(target.to_owned(), kind);
            }
            Some(existing) if *existing == kind => {}
            // Dual provenance (plain plus `#[path]` loaders): rustc
            // loads both positions, but one ownership cannot serve
            // both bases. Ownership stays unknown; the conflict
            // refuses only when a reached declaration consumes it.
            Some(_) => {
                graph.ownership.remove(target);
                graph.ownership_conflicts.insert(target.to_owned());
            }
        }
    }

    /// Resolve one declaration: join values onto the ownership base,
    /// decide loadability, refuse what rustc rejects. Reached files
    /// always carry proven ownership (the walk refuses otherwise);
    /// unreached files resolve only what is ownership-free and record
    /// the rest as unprovable edges.
    fn resolve_hit(
        &self,
        rel: &str,
        hit: &ModHit,
        ownership: Option<Ownership>,
        reached: bool,
    ) -> Result<Edge, MoveError> {
        let refused = |kind: String| -> MoveError { unsupported(self.rev, rel, hit.line, kind) };
        let unprovable = || Edge {
            targets: Vec::new(),
            base: String::new(),
            conditional: hit.conditional,
            is_path: !hit.values.is_empty(),
        };
        if hit.tainted {
            if reached {
                return Err(refused(
                    "`cfg_attr` `path` on an enclosing inline module \
                     (base directory unprovable without its cfg)"
                        .to_owned(),
                ));
            }
            return Ok(unprovable());
        }
        if let Some(value) = &hit.absolute_inline {
            if reached {
                return Err(refused(join_detail(PathJoinError::Absolute, value)));
            }
            return Ok(unprovable());
        }
        let (direct, cfg): (Option<&str>, Vec<&str>) = if hit.has_direct {
            (
                hit.values.first().map(String::as_str),
                hit.values.iter().skip(1).map(String::as_str).collect(),
            )
        } else {
            (None, hit.values.iter().map(String::as_str).collect())
        };
        // A pathless declaration in a block needs no base to refuse:
        // rustc rejects the position outright.
        if hit.in_block && direct.is_none() && cfg.is_empty() {
            if reached {
                return Err(refused(
                    "cannot declare a non-inline module inside a block \
                     unless it has a path attribute"
                        .to_owned(),
                ));
            }
            return Ok(unprovable());
        }
        // The base: top-level `#[path]` values join onto the file's
        // own directory ownership-free; everything else needs proven
        // ownership for its stem segment.
        let base = if hit.dir_segs.is_empty() && !hit.values.is_empty() {
            dirname(rel)
        } else if let Some(known) = ownership {
            decl_base(rel, &hit.dir_segs, known)
        } else if reached {
            return Err(refused(format!(
                "cannot prove module ownership for reached file `{rel}`"
            )));
        } else {
            return Ok(unprovable());
        };
        let base_joins = |value: &str| -> Result<JoinedPath, MoveError> {
            join_module_path(&base, value).map_err(|error| refused(join_detail(error, value)))
        };
        let loadable = |joined: &JoinedPath| -> bool {
            loadable_offender(
                &joined.target,
                &joined.prefixes,
                self.files,
                self.input.symlinks,
            )
            .is_none()
        };
        // Unreached dead code resolves its direct value below;
        // validation still rejects the attribute form.
        if direct.is_some() && !cfg.is_empty() && reached {
            return Err(refused(
                "second `#[path]` from `cfg_attr` may also be active (at most one)".to_owned(),
            ));
        }
        if let Some(value) = direct {
            let joined = base_joins(value)?;
            let loadable = loadable(&joined);
            return Ok(Edge {
                targets: vec![JoinedTarget {
                    target: joined.target,
                    loadable,
                }],
                base,
                conditional: hit.conditional,
                is_path: true,
            });
        }
        if !cfg.is_empty() {
            let mut targets = Vec::new();
            for value in cfg {
                let joined = base_joins(value)?;
                let loadable = loadable(&joined);
                targets.push(JoinedTarget {
                    target: joined.target,
                    loadable,
                });
            }
            return Ok(Edge {
                targets,
                base,
                conditional: true,
                is_path: true,
            });
        }
        // Plain declaration: two candidates under the ownership base.
        // Only reached files land here (unreached ones return
        // unprovable above for lack of ownership), so ambiguity
        // always refuses.
        let (first, second) = plain_candidates(&base, &hit.name);
        let first_here = self.files.contains(&first);
        let second_here = self.files.contains(&second);
        if first_here && second_here {
            return Err(refused(format!(
                "file for module `{}` found at both `{first}` and `{second}`",
                unraw_ident(&hit.name)
            )));
        }
        let target = if second_here { second } else { first };
        let joined = JoinedPath {
            target: target.clone(),
            prefixes: module_prefixes(&base),
        };
        Ok(Edge {
            targets: vec![JoinedTarget {
                target,
                loadable: loadable(&joined),
            }],
            base,
            conditional: hit.conditional,
            is_path: false,
        })
    }
}

/// Parse rustc dep-info (or cargo `.d`) text into the dependency
/// file set: every rule's prerequisites, with backslash-newline
/// continuations joined and backslash-escaped separators (`\ `,
/// `\:`, `\\`) unescaped. Targets (before the colon) never count.
/// Empty input parses to the empty set.
pub fn parse_dep_info(text: &str) -> HashSet<String> {
    // Join continuations first: a backslash-newline (with optional
    // carriage return) is whitespace, not a path character.
    let mut joined = String::with_capacity(text.len());
    let mut chars = text.chars().peekable();
    while let Some(cell) = chars.next() {
        if cell == '\\' {
            match chars.peek() {
                Some('\n') => {
                    chars.next();
                    joined.push(' ');
                    continue;
                }
                Some('\r') => {
                    chars.next();
                    if chars.peek() == Some(&'\n') {
                        chars.next();
                    }
                    joined.push(' ');
                    continue;
                }
                _ => {}
            }
        }
        joined.push(cell);
    }
    let mut deps = HashSet::new();
    for line in joined.lines() {
        let line = line.trim();
        if line.is_empty() || line.starts_with('#') {
            continue;
        }
        let Some(colon) = line.find(':') else {
            continue;
        };
        let rest = &line[colon + 1..];
        let mut current = String::new();
        let mut rest_chars = rest.chars().peekable();
        let mut any = false;
        while let Some(cell) = rest_chars.next() {
            if cell == '\\' {
                match rest_chars.peek() {
                    Some(next) if *next == ' ' || *next == ':' || *next == '\\' => {
                        current.push(*next);
                        rest_chars.next();
                    }
                    _ => current.push(cell),
                }
                any = true;
            } else if cell.is_whitespace() {
                if any {
                    deps.insert(std::mem::take(&mut current));
                    any = false;
                }
            } else {
                current.push(cell);
                any = true;
            }
        }
        if any {
            deps.insert(current);
        }
    }
    deps
}

/// How the resolver's file set differs from rustc's dep-info set.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct OracleDiff {
    /// Unconditional resolver loads missing from dep-info (the
    /// resolver loads files rustc never opens).
    pub missing_from_dep_info: Vec<String>,
    /// Dep-info files the resolver never loads (rustc opens files
    /// the resolver cannot explain).
    pub unexplained: Vec<String>,
}

/// Compare the resolver's reached loads against rustc's dep-info
/// file set (both as repo-relative paths, already normalized): every
/// unconditional load must appear in dep-info, and every dep-info
/// file must load unconditionally or conditionally. Conditional-only
/// loads may or may not appear (their cfg is unevaluated). `Ok` when
/// both directions hold; `Err` carries the sorted difference.
pub fn compare_module_loads(
    unconditional: &HashSet<String>,
    conditional: &HashSet<String>,
    dep_info: &HashSet<String>,
) -> Result<(), OracleDiff> {
    let mut missing: Vec<String> = unconditional
        .iter()
        .filter(|file| !dep_info.contains(*file))
        .cloned()
        .collect();
    missing.sort();
    let mut unexplained: Vec<String> = dep_info
        .iter()
        .filter(|file| !unconditional.contains(*file) && !conditional.contains(*file))
        .cloned()
        .collect();
    unexplained.sort();
    if missing.is_empty() && unexplained.is_empty() {
        Ok(())
    } else {
        Err(OracleDiff {
            missing_from_dep_info: missing,
            unexplained,
        })
    }
}

/// Directory prefixes of a plain base for the occupancy check.
fn module_prefixes(base: &str) -> Vec<String> {
    let mut prefixes = Vec::new();
    let mut current = String::new();
    for segment in base.split('/') {
        if segment.is_empty() || segment == "." {
            continue;
        }
        if segment == ".." {
            if let Some(pos) = current.rfind('/') {
                current.truncate(pos);
            } else {
                current.clear();
            }
            continue;
        }
        if current.is_empty() {
            current = segment.to_owned();
        } else {
            current = format!("{current}/{segment}");
        }
        prefixes.push(current.clone());
    }
    prefixes
}

#[cfg(test)]
mod tests {
    use super::*;

    /// Join `value` onto the base of `file` plus `dir_segs`: the
    /// file's own directory at the top level (ownership-free, like a
    /// `#[path]` value), the ownership base below it.
    fn join_case(
        file: &str,
        segs: &[&str],
        ownership: Ownership,
        value: &str,
    ) -> Result<JoinedPath, PathJoinError> {
        let dir_segs: Vec<String> = segs.iter().map(|name| (*name).to_owned()).collect();
        let base = if dir_segs.is_empty() {
            dirname(file)
        } else {
            decl_base(file, &dir_segs, ownership)
        };
        join_module_path(&base, value)
    }

    #[test]
    fn resolution_table() {
        use Ownership::{Dir, Stem};
        // (file, dir segments, ownership, value, expected target)
        let ok: &[(&str, &[&str], Ownership, &str, &str)] = &[
            // Top-level joins the declaring file's directory under
            // either ownership.
            ("src/parent.rs", &[], Stem, "child.rs", "src/child.rs"),
            ("src/parent.rs", &[], Dir, "child.rs", "src/child.rs"),
            (
                "src/parent.rs",
                &[],
                Stem,
                "parent/child.rs",
                "src/parent/child.rs",
            ),
            ("src/a/mod.rs", &[], Dir, "child.rs", "src/a/child.rs"),
            (
                "tests/foo.rs",
                &[],
                Dir,
                "foo/child.rs",
                "tests/foo/child.rs",
            ),
            ("child.rs", &[], Stem, "sib.rs", "sib.rs"),
            // Cleaning: `.`, inner `..`, doubled slashes.
            ("src/a.rs", &[], Stem, "./b.rs", "src/b.rs"),
            ("src/a.rs", &[], Stem, "x/../b.rs", "src/b.rs"),
            ("src/a.rs", &[], Stem, "x//b.rs", "src/x/b.rs"),
            // A `..` that stays in-tree lands at the top.
            ("src/a.rs", &[], Stem, "../top.rs", "top.rs"),
            // Nested with directory ownership: segments append to the
            // file's directory.
            ("src/a/mod.rs", &["m"], Dir, "../child.rs", "src/a/child.rs"),
            (
                "src/lib.rs",
                &["outer"],
                Dir,
                "engine/parent.rs",
                "src/outer/engine/parent.rs",
            ),
            ("src/main.rs", &["m"], Dir, "leaf.rs", "src/m/leaf.rs"),
            (
                "tests/foo.rs",
                &["m"],
                Dir,
                "../foo/child.rs",
                "tests/foo/child.rs",
            ),
            // Nested with stem ownership: the stem comes first, for
            // every filename (re-probed P1: only `mod.rs` owns by
            // name; plain-loaded `lib.rs`/`main.rs` take the stem).
            (
                "src/outer.rs",
                &["inner"],
                Stem,
                "leaf.rs",
                "src/outer/inner/leaf.rs",
            ),
            (
                "src/parent.rs",
                &["m"],
                Stem,
                "../child.rs",
                "src/parent/child.rs",
            ),
            (
                "src/parent.rs",
                &["a", "b"],
                Stem,
                "../../child.rs",
                "src/parent/child.rs",
            ),
            (
                "src/lib.rs",
                &["outer"],
                Stem,
                "engine/parent.rs",
                "src/lib/outer/engine/parent.rs",
            ),
            ("src/main.rs", &["m"], Stem, "leaf.rs", "src/main/m/leaf.rs"),
            // Descending then climbing back past the base lands at top.
            ("src/a.rs", &[], Stem, "a/../../x.rs", "x.rs"),
        ];
        for (index, (file, segs, ownership, value, want)) in ok.iter().enumerate() {
            assert_eq!(
                join_case(file, segs, *ownership, value)
                    .as_ref()
                    .map(|hit| hit.target.as_str()),
                Ok(*want),
                "row {index}: {file} {segs:?} {ownership:?} {value:?}"
            );
        }
        // (file, dir segments, ownership, value, expected refusal)
        let refuse: &[(&str, &[&str], Ownership, &str, PathJoinError)] = &[
            ("src/a.rs", &[], Stem, "/abs/x.rs", PathJoinError::Absolute),
            (
                "src/a.rs",
                &["m"],
                Dir,
                "/abs/x.rs",
                PathJoinError::Absolute,
            ),
            (
                "src/a.rs",
                &[],
                Stem,
                "../../x.rs",
                PathJoinError::EscapesTop,
            ),
            ("a.rs", &[], Stem, "../x.rs", PathJoinError::EscapesTop),
            (
                "src/parent.rs",
                &["m"],
                Stem,
                "../../../../x.rs",
                PathJoinError::EscapesTop,
            ),
            ("src/a.rs", &[], Stem, "", PathJoinError::Empty),
        ];
        for (index, (file, segs, ownership, value, want)) in refuse.iter().enumerate() {
            assert_eq!(
                join_case(file, segs, *ownership, value)
                    .as_ref()
                    .map_err(|error| *error),
                Err(*want),
                "row {index}: {file} {segs:?} {ownership:?} {value:?}"
            );
        }
        // The refusal wordings name the value (pinned needles).
        assert_eq!(
            join_detail(PathJoinError::Absolute, "/a.rs"),
            "absolute #[path] value \"/a.rs\" (unmappable to the repository)"
        );
        assert_eq!(
            join_detail(PathJoinError::EscapesTop, "../a.rs"),
            "#[path] value \"../a.rs\" escapes the repository top"
        );
    }

    #[test]
    fn base_table() {
        use Ownership::{Dir, Stem};
        let to_segs = |names: &[&str]| {
            names
                .iter()
                .map(|name| (*name).to_owned())
                .collect::<Vec<_>>()
        };
        // (file, dir segments, ownership, expected base)
        let rows: &[(&str, &[&str], Ownership, &str)] = &[
            ("src/parent.rs", &[], Stem, "src/parent"),
            ("src/parent.rs", &[], Dir, "src"),
            ("src/a/mod.rs", &[], Dir, "src/a"),
            ("top.rs", &[], Stem, "top"),
            ("src/parent.rs", &["m"], Stem, "src/parent/m"),
            ("src/a/mod.rs", &["m"], Dir, "src/a/m"),
            ("src/lib.rs", &["outer"], Dir, "src/outer"),
            ("src/lib.rs", &["outer"], Stem, "src/lib/outer"),
            ("src/main.rs", &["m"], Dir, "src/m"),
            ("src/main.rs", &["m"], Stem, "src/main/m"),
            ("tests/foo.rs", &["m"], Dir, "tests/m"),
            ("tests/foo.rs", &["m"], Stem, "tests/foo/m"),
            ("crates/x/tests/cli.rs", &["m"], Dir, "crates/x/tests/m"),
            ("src/bin/tool.rs", &["m"], Dir, "src/bin/m"),
            ("src/parent.rs", &["a", "b"], Stem, "src/parent/a/b"),
            ("child.rs", &["m"], Stem, "child/m"),
            // Substituted `#[path]` segments (with `..`) join raw;
            // the join normalizes them.
            ("src/a.rs", &["..", "x"], Stem, "src/a/../x"),
        ];
        for (index, (file, segs, ownership, want)) in rows.iter().enumerate() {
            assert_eq!(
                decl_base(file, &to_segs(segs), *ownership),
                (*want).to_owned(),
                "row {index}: {file} {segs:?} {ownership:?}"
            );
        }
    }

    #[test]
    fn candidates_table() {
        // (base, name, expected pair)
        let rows: &[(&str, &str, (&str, &str))] = &[
            ("src", "child", ("src/child.rs", "src/child/mod.rs")),
            ("", "child", ("child.rs", "child/mod.rs")),
            (
                "src/parent",
                "r#type",
                ("src/parent/type.rs", "src/parent/type/mod.rs"),
            ),
        ];
        for (index, (base, name, want)) in rows.iter().enumerate() {
            assert_eq!(
                plain_candidates(base, name),
                (want.0.to_owned(), want.1.to_owned()),
                "row {index}: {base} {name}"
            );
        }
        assert_eq!(unraw_ident("r#type"), "type");
        assert_eq!(unraw_ident("plain"), "plain");
    }

    #[test]
    fn ownership_name_rule_is_mod_rs_only() {
        assert!(dir_owned_by_name("mod.rs"));
        assert!(dir_owned_by_name("src/a/mod.rs"));
        for rel in [
            "src/lib.rs",
            "src/main.rs",
            "build.rs",
            "src/parent.rs",
            "Mod.rs",
            "src/MOD.RS",
            "mod.rs.txt",
            "src/a/mod.rsx",
        ] {
            assert!(!dir_owned_by_name(rel), "{rel} takes the stem");
        }
    }

    #[test]
    fn loadability_table() {
        let files: HashSet<String> = [
            "src/a.rs",
            "src/a/m.rs",
            "src/link.rs",
            "src/empty/inner.rs",
        ]
        .into_iter()
        .map(str::to_owned)
        .collect();
        let symlinks: HashSet<String> = ["src/link.rs".to_owned()].into_iter().collect();
        // Loadable: a file behind occupied directories.
        let joined = join_module_path("src", "a/m.rs").unwrap();
        assert_eq!(
            loadable_offender(&joined.target, &joined.prefixes, &files, &symlinks),
            None
        );
        // Missing target.
        let joined = join_module_path("src", "gone.rs").unwrap();
        assert_eq!(
            loadable_offender(&joined.target, &joined.prefixes, &files, &symlinks),
            Some(LoadBlocker::NotAFile)
        );
        // Unoccupied intermediate directory.
        let joined = join_module_path("src", "a/m/../m.rs").unwrap();
        assert_eq!(joined.target, "src/a/m.rs");
        let missing = loadable_offender(
            "src/a/m.rs",
            &["src".to_owned(), "src/a".to_owned(), "src/a/m".to_owned()],
            &files,
            &symlinks,
        );
        assert_eq!(
            missing,
            Some(LoadBlocker::UnoccupiedDir("src/a/m".to_owned()))
        );
        // A prefix is a file path's own tail, not a directory: the
        // byte-after-prefix check keeps `src/a.rs` from occupying
        // `src/a`.
        let occupied = loadable_offender(
            "src/a/m.rs",
            &["src".to_owned(), "src/a".to_owned()],
            &files,
            &symlinks,
        );
        assert_eq!(occupied, None);
        let lone: HashSet<String> = ["src/a.rs".to_owned()].into_iter().collect();
        assert_eq!(
            loadable_offender(
                "src/a.rs",
                &["src".to_owned(), "src/a".to_owned()],
                &lone,
                &symlinks,
            ),
            Some(LoadBlocker::UnoccupiedDir("src/a".to_owned()))
        );
        // Symlinked target.
        let joined = join_module_path("src", "link.rs").unwrap();
        assert_eq!(
            loadable_offender(&joined.target, &joined.prefixes, &files, &symlinks),
            Some(LoadBlocker::Symlink("src/link.rs".to_owned()))
        );
        // Symlinked intermediate.
        let symlinks: HashSet<String> = ["src/a".to_owned()].into_iter().collect();
        let joined = join_module_path("src", "a/m.rs").unwrap();
        assert_eq!(
            loadable_offender(&joined.target, &joined.prefixes, &files, &symlinks),
            Some(LoadBlocker::Symlink("src/a".to_owned()))
        );
    }

    /// The first `mod` declaration of a parsed snippet.
    fn first_decl(source: &str) -> syn::ItemMod {
        let parsed: syn::File = syn::parse_file(source).unwrap();
        for item in &parsed.items {
            if let syn::Item::Mod(decl) = item {
                return decl.clone();
            }
        }
        panic!("no mod declaration in {source:?}");
    }

    /// Walk one snippet's module shapes.
    fn walk(source: &str) -> Result<FileMods, MoveError> {
        let parsed: syn::File = syn::parse_file(source).unwrap();
        mod_path_hits(&parsed, "src/a.rs", "test")
    }

    #[test]
    fn decl_paths_cover_attr_forms() {
        // (attribute, expected values or refusal needle)
        let rows: &[(&str, Result<&[&str], &str>)] = &[
            ("#[path = \"a.rs\"]", Ok(&["a.rs"])),
            ("#[path=\"a.rs\"]", Ok(&["a.rs"])),
            // Multiline attributes resolve: the walk parses the
            // whole file, never isolated lines.
            ("#[path =\n    \"a.rs\"]", Ok(&["a.rs"])),
            ("#[ path = \"a.rs\" ]", Ok(&["a.rs"])),
            ("#[path = \"a b.rs\"]", Ok(&["a b.rs"])),
            ("#[cfg_attr(unix, path = \"u.rs\")]", Ok(&["u.rs"])),
            (
                "#[cfg_attr(\n    unix,\n    path = \"u.rs\"\n)]",
                Ok(&["u.rs"]),
            ),
            (
                "#[cfg_attr(a, path = \"x.rs\")] #[cfg_attr(b, path = \"y.rs\")]",
                Ok(&["x.rs", "y.rs"]),
            ),
            // A `path =` inside any other attribute cannot load a module.
            ("#[doc = \"path = \\\"x\\\"\"]", Ok(&[])),
            ("#[path = 42]", Err("malformed #[path] (non-string)")),
            ("#[path]", Err("malformed #[path] (non-string)")),
            ("#[path(\"a\")]", Err("malformed #[path] (non-string)")),
            ("#[path = \"\"]", Err("malformed #[path] (empty)")),
            ("#[path = \"/abs/a.rs\"]", Err("absolute #[path] value")),
            ("#[path = \"a\"] #[path = \"b\"]", Err("duplicated #[path]")),
            (
                "#[cfg_attr(unix, path = 42)]",
                Err("malformed #[path] value (non-string)"),
            ),
            (
                "#[cfg_attr(unix, path = \"\")]",
                Err("malformed #[path] value (empty)"),
            ),
            (
                "#[cfg_attr(unix, path = \"/abs/a.rs\")]",
                Err("absolute #[path] value"),
            ),
        ];
        for (index, (attr, expected)) in rows.iter().enumerate() {
            let decl = first_decl(&format!("{attr}\nmod m;\n"));
            match expected {
                Ok(wanted) => assert_eq!(
                    mod_decl_paths(&decl).unwrap(),
                    *wanted,
                    "row {index}: {attr}"
                ),
                Err(needle) => assert!(
                    mod_decl_paths(&decl).unwrap_err().contains(needle),
                    "row {index}: {attr}"
                ),
            }
        }
        // The direct value sorts first (coexistence refuses, so the
        // order only matters for the message).
        let decl = first_decl("#[cfg_attr(a, path = \"x.rs\")] #[path = \"d.rs\"]\nmod m;\n");
        assert_eq!(
            mod_decl_paths(&decl).unwrap(),
            vec!["d.rs".to_owned(), "x.rs".to_owned()]
        );
    }

    #[test]
    fn token_path_values_compare_strict_and_lenient() {
        let stream: proc_macro2::TokenStream = "unix, path = \"u.rs\"".parse().unwrap();
        let mut values = Vec::new();
        path_values_in_tokens(&stream, &mut values, true).unwrap();
        assert_eq!(values, vec!["u.rs"]);
        // Longer names, doubled `=` and trailing words are not assignments.
        let stream: proc_macro2::TokenStream =
            "apath = \"x\", path == \"y\", path".parse().unwrap();
        let mut values = Vec::new();
        path_values_in_tokens(&stream, &mut values, true).unwrap();
        assert!(values.is_empty());
        // Strict mode refuses what lenient mode skips.
        let stream: proc_macro2::TokenStream = "path = 42".parse().unwrap();
        let mut values = Vec::new();
        assert!(path_values_in_tokens(&stream, &mut values, true).is_err());
        let mut values = Vec::new();
        path_values_in_tokens(&stream, &mut values, false).unwrap();
        assert!(values.is_empty());
        let stream: proc_macro2::TokenStream = "path = \"\"".parse().unwrap();
        let mut values = Vec::new();
        assert!(path_values_in_tokens(&stream, &mut values, true).is_err());
        let mut values = Vec::new();
        path_values_in_tokens(&stream, &mut values, false).unwrap();
        assert!(values.is_empty());
        // Absolute values refuse strictly (unmappable) and drop leniently.
        let stream: proc_macro2::TokenStream = "path = \"/abs/a.rs\"".parse().unwrap();
        let mut values = Vec::new();
        let error = path_values_in_tokens(&stream, &mut values, true).unwrap_err();
        assert!(error.contains("absolute"), "{error}");
        let mut values = Vec::new();
        path_values_in_tokens(&stream, &mut values, false).unwrap();
        assert!(values.is_empty());
    }

    #[test]
    fn macro_attr_shapes_over_mark_leniently() {
        // A loader shape inside macro tokens is a potential load.
        let stream: proc_macro2::TokenStream = "#[path = \"m.rs\"] mod m ;".parse().unwrap();
        assert_eq!(macro_attr_path_values(&stream), vec!["m.rs"]);
        // Bare `path =` without the attribute envelope is a DSL, not a
        // loader; non-literals never refuse here.
        let stream: proc_macro2::TokenStream = "path = \"m.rs\"".parse().unwrap();
        assert!(macro_attr_path_values(&stream).is_empty());
        let stream: proc_macro2::TokenStream = "#[path = 42]".parse().unwrap();
        assert!(macro_attr_path_values(&stream).is_empty());
        // Nested groups are descended into.
        let stream: proc_macro2::TokenStream = "outer ! { #[path = \"deep.rs\"] }".parse().unwrap();
        assert_eq!(macro_attr_path_values(&stream), vec!["deep.rs"]);
        // A leading group has no `#` before it (index 0 is never an
        // attribute), but its contents still count.
        let stream: proc_macro2::TokenStream = "{ #[path = \"g.rs\"] }".parse().unwrap();
        assert_eq!(macro_attr_path_values(&stream), vec!["g.rs"]);
        // `#` with a non-bracket group is not an attribute.
        let stream: proc_macro2::TokenStream = "# (path = \"x.rs\")".parse().unwrap();
        assert!(macro_attr_path_values(&stream).is_empty());
    }

    #[test]
    fn macro_attr_bracket_without_mark_ignored() {
        // A bracket group without `#` is array syntax, not an
        // attribute: never a loader shape.
        let stream: proc_macro2::TokenStream = "[path = \"x.rs\"]".parse().unwrap();
        assert!(macro_attr_path_values(&stream).is_empty());
    }

    #[test]
    fn token_path_ident_value_refuses_strict_skips_lenient() {
        // `path = <ident>` is not a literal: strict refuses, lenient
        // skips without recording a value.
        let stream: proc_macro2::TokenStream = "path = SOME_CONST".parse().unwrap();
        let mut values = Vec::new();
        let error = path_values_in_tokens(&stream, &mut values, true).unwrap_err();
        assert!(error.contains("non-string"), "{error}");
        let mut values = Vec::new();
        path_values_in_tokens(&stream, &mut values, false).unwrap();
        assert!(values.is_empty());
    }

    #[test]
    fn walk_positions() {
        // (source, expected refusal needle or success)
        let rows: &[(&str, Option<&str>)] = &[
            ("#[path = \"b.rs\"]\nmod b;\n", None),
            ("mod m {\n    #[path = \"c.rs\"]\n    mod c;\n}\n", None),
            ("fn f() {\n    mod m;\n}\n", None),
            ("fn f() {\n    #[path = \"m.rs\"]\n    mod m;\n}\n", None),
            ("#[cfg_attr(unix, path = \"u.rs\")]\nmod m;\n", None),
            ("#[doc = \"#[path]\"]\nfn f() {}\n", None),
            ("macro_rules! m {\n    () => {};\n}\n", None),
            // `#[path]` on an inline module substitutes its directory
            // segment (round 1: legal, resolved on use).
            ("#[path = \"x.rs\"]\nmod m {\n    fn f() {}\n}\n", None),
            // Two triggers refuse on the first, in file order.
            (
                "#[path = 42]\nmod a;\n#[path = \"/abs/x.rs\"]\nmod b;\n",
                Some("malformed #[path]"),
            ),
            ("#[path = 42]\nmod m;\n", Some("malformed #[path]")),
            ("#[path]\nmod m;\n", Some("malformed #[path]")),
            (
                "#[path = \"a.rs\"]\n#[path = \"b.rs\"]\nmod m;\n",
                Some("duplicated #[path]"),
            ),
            (
                "#[path = \"/abs/x.rs\"]\nmod m;\n",
                Some("absolute #[path]"),
            ),
            (
                "mod m {\n    #[path = \"/abs/x.rs\"]\n    mod c;\n}\n",
                Some("absolute #[path]"),
            ),
            (
                "my_macro! {\n    #[path = \"x.rs\"]\n    mod hidden;\n}\n",
                Some("inside macro tokens"),
            ),
            (
                "fn f() {\n    my_macro! {\n        #[path = \"x.rs\"]\n    }\n}\n",
                Some("inside macro tokens"),
            ),
            (
                "macro_rules! loader {\n    () => { #[path = \"m.rs\"] mod m; };\n}\n",
                Some("inside macro tokens"),
            ),
            // Malformed and duplicated inline values refuse at walk
            // time (rustc reads them eagerly); absolute and empty
            // ones record raw (rustc ignores unused ones).
            ("#[path = 42]\nmod m {\n}\n", Some("malformed `path`")),
            (
                "#[path = \"a\"]\n#[path = \"b\"]\nmod m {\n}\n",
                Some("duplicated #[path]"),
            ),
            ("#[path = \"/abs\"]\nmod m {\n}\n", None),
            ("#[path = \"\"]\nmod m {\n}\n", None),
        ];
        for (index, (source, needle)) in rows.iter().enumerate() {
            match (walk(source), needle) {
                (Ok(_), None) => {}
                (Err(error), Some(needle)) => assert!(
                    error.to_string().contains(needle),
                    "row {index}: {error} never mentions {needle:?}"
                ),
                (Ok(_), Some(needle)) => {
                    panic!("row {index}: expected refusal mentioning {needle:?}, got success")
                }
                (Err(error), None) => {
                    panic!("row {index}: expected success, got refusal: {error}")
                }
            }
        }
        // A broken declaration refuses with its line.
        let error = walk("#[path = \"a\"] #[path = \"b\"]\nmod m;\n").unwrap_err();
        assert!(error.to_string().contains("duplicated #[path]"), "{error}");
        assert!(error.to_string().contains("test:src/a.rs:2"), "{error}");
    }

    #[test]
    fn walk_collects_bare_decls_chains_and_positions() {
        // Bare declarations collect with empty values (they resolve
        // as plain modules); the chain restores after each module.
        let found =
            walk("mod outer {\n    mod plain;\n}\n#[path = \"top.rs\"]\nmod top;\n").unwrap();
        assert_eq!(found.hits.len(), 2);
        assert_eq!(found.hits[0].name, "plain");
        assert!(found.hits[0].values.is_empty());
        assert!(!found.hits[0].has_direct);
        assert_eq!(found.hits[0].chain, vec!["outer".to_owned()]);
        assert_eq!(found.hits[0].dir_segs, vec!["outer".to_owned()]);
        assert_eq!(found.hits[1].value, "top.rs");
        assert!(found.hits[1].chain.is_empty());
        assert!(found.hits[1].dir_segs.is_empty());
        // Blocks stay transparent to the chain but mark the hit.
        let found = walk("fn f() {\n    #[path = \"m.rs\"]\n    mod m;\n}\n").unwrap();
        assert_eq!(found.hits.len(), 1);
        assert!(found.hits[0].chain.is_empty());
        assert!(found.hits[0].in_block);
        // Inline `#[path]` substitutes the directory segment; the
        // module path keeps the identifier.
        let found = walk("#[path = \"custom/deep\"]\nmod outer {\n    mod nested;\n}\n").unwrap();
        assert_eq!(found.hits.len(), 1);
        assert_eq!(found.hits[0].chain, vec!["outer".to_owned()]);
        assert_eq!(
            found.hits[0].dir_segs,
            vec!["custom".to_owned(), "deep".to_owned()]
        );
        // Empty values contribute no segment; raw identifiers unraw.
        let found = walk("#[path = \"\"]\nmod outer {\n    mod r#type;\n}\n").unwrap();
        assert!(found.hits[0].dir_segs.is_empty());
        assert_eq!(found.hits[0].name, "r#type");
        // Absolute inline values record for on-use refusal.
        let found = walk("#[path = \"/abs\"]\nmod outer {\n    mod nested;\n}\n").unwrap();
        assert_eq!(found.hits[0].absolute_inline.as_deref(), Some("/abs"));
        // `cfg_attr`-carried `path =` on an inline module taints;
        // direct `#[cfg]` gates (conditionally, never compared).
        let found =
            walk("#[cfg_attr(unix, path = \"u\")] #[cfg(test)]\nmod outer {\n    mod nested;\n}\n")
                .unwrap();
        assert!(found.hits[0].tainted);
        assert!(found.hits[0].conditional);
        let found = walk("#[cfg(test)]\nmod nested;\n").unwrap();
        assert!(found.hits[0].conditional);
        assert!(!found.hits[0].tainted);
        // Item and `mod` lines differ on attributed declarations.
        let found = walk("#[path = \"b.rs\"]\nmod b;\n").unwrap();
        assert_eq!(found.hits[0].item_line, 1);
        assert_eq!(found.hits[0].line, 2);
    }

    #[test]
    fn walk_records_stray_positions() {
        // Stray `#[path]` positions record their lines; declaration
        // positions (out-of-line, inline, in-block, `cfg_attr`) do not.
        let found = walk("#[path = \"x.rs\"]\nfn f() {}\n").unwrap();
        assert_eq!(found.strays, vec![1]);
        let found = walk("struct S {\n    #[path = \"x.rs\"]\n    field: u32,\n}\n").unwrap();
        assert_eq!(found.strays, vec![2]);
        let found = walk("#[cfg_attr(unix, path = \"u.rs\")]\nfn f() {}\n").unwrap();
        assert_eq!(found.strays, vec![1]);
        let found = walk(
            "#[path = \"a.rs\"]\nmod a;\n#[path = \"x\"]\nmod m {\n}\nfn f() {\n    #[path = \"m.rs\"]\n    mod m;\n}\n#[cfg_attr(unix, path = \"u.rs\")]\nmod u;\n",
        )
        .unwrap();
        assert!(found.strays.is_empty());
        // Doc comments and string lookalikes are never attributes.
        let found = walk("#[doc = \"#[path]\"]\nfn f() {}\n").unwrap();
        assert!(found.strays.is_empty());
    }

    #[test]
    fn walk_records_unused_substitutions() {
        // No nested declaration consumes the substitution.
        let found = walk("#[path = \"x.rs\"]\nmod m {\n    pub fn f() {}\n}\n").unwrap();
        assert_eq!(
            found.unused_subst,
            vec![(1, "m".to_owned())],
            "unused inline #[path] records its site"
        );
        // A nested declaration at any depth consumes every
        // enclosing substitution.
        let found = walk("#[path = \"x\"]\nmod m {\n    mod d;\n}\n").unwrap();
        assert!(found.unused_subst.is_empty());
        let found = walk(
            "#[path = \"a\"]\nmod m {\n    mod n {\n        mod d;\n    }\n}\n#[path = \"b\"]\nmod lonely {\n}\n",
        )
        .unwrap();
        assert_eq!(found.unused_subst, vec![(7, "lonely".to_owned())]);
        // `cfg_attr`-carried substitutions count as sites too.
        let found = walk("#[cfg_attr(unix, path = \"u\")]\nmod m {\n}\n").unwrap();
        assert_eq!(found.unused_subst, vec![(1, "m".to_owned())]);
    }

    #[test]
    fn walk_records_includes() {
        let found = walk("fn f() {\n    include!(\"x.rs\");\n}\n").unwrap();
        assert_eq!(found.includes.len(), 1);
        assert_eq!(found.includes[0].line, 2);
        assert_eq!(found.includes[0].value.as_deref(), Some("x.rs"));
        // Qualified spellings count; string readers never load.
        let found = walk("fn f() {\n    ::core::include!(\"x.rs\");\n}\n").unwrap();
        assert_eq!(found.includes.len(), 1);
        let found = walk(
            "fn f() {\n    let _ = include_str!(\"x.rs\");\n    let _ = include_bytes!(\"y.bin\");\n}\n",
        )
        .unwrap();
        assert!(found.includes.is_empty());
        // Anything but one string literal is unprovable.
        let found =
            walk("fn f() {\n    include!(concat!(\"x\", \".rs\"));\n    include!();\n}\n").unwrap();
        assert_eq!(found.includes.len(), 2);
        assert!(found.includes.iter().all(|hit| hit.value.is_none()));
    }

    #[test]
    fn walk_include_adjacent_literals_unprovable() {
        // Adjacent literals never concatenate in Rust: `include!`
        // with two literals is unprovable, not the first of them.
        let found = walk("fn f() {\n    include!(\"a\" \"b\");\n}\n").unwrap();
        assert_eq!(found.includes.len(), 1);
        assert!(found.includes[0].value.is_none());
    }

    /// Discover roots over one manifest plus the `.rs` set.
    fn discover(
        manifest_rel: &str,
        manifest: &str,
        files: &[&str],
    ) -> Result<PackageTargets, MoveError> {
        let manifests = vec![(manifest_rel.to_owned(), manifest.to_owned())];
        let rs_files: HashSet<String> = files.iter().map(|name| (*name).to_owned()).collect();
        discover_roots(&manifests, &rs_files)
    }

    #[test]
    fn discovery_table() {
        // Autodiscovered lib, bins (top main, files, subdir mains),
        // tests, benches, examples, and the build script.
        let found = discover(
            "Cargo.toml",
            "[package]\nname = \"t\"\n",
            &[
                "src/lib.rs",
                "src/main.rs",
                "src/bin/tool.rs",
                "src/bin/sub/main.rs",
                "src/bin/dup.rs",
                "src/bin/dup/main.rs",
                "tests/foo.rs",
                "tests/bar/main.rs",
                "benches/load.rs",
                "examples/demo.rs",
                "build.rs",
            ],
        );
        // `dup.rs` vs `dup/main.rs` is ambiguous: drop it for the
        // positive row.
        let error = found.unwrap_err();
        assert!(
            error.to_string().contains("ambiguous autodiscovered"),
            "{error}"
        );
        let found = discover(
            "Cargo.toml",
            "[package]\nname = \"t\"\n",
            &[
                "src/lib.rs",
                "src/main.rs",
                "src/bin/tool.rs",
                "src/bin/sub/main.rs",
                "tests/foo.rs",
                "benches/load.rs",
                "examples/demo.rs",
                "build.rs",
            ],
        )
        .unwrap();
        let roots: HashSet<&str> = found.roots.iter().map(String::as_str).collect();
        assert_eq!(
            roots,
            [
                "src/lib.rs",
                "src/main.rs",
                "src/bin/tool.rs",
                "src/bin/sub/main.rs",
                "tests/foo.rs",
                "benches/load.rs",
                "examples/demo.rs",
                "build.rs",
            ]
            .into_iter()
            .collect()
        );
        assert_eq!(
            found.test_roots,
            ["tests/foo.rs".to_owned()].into_iter().collect()
        );
        // Hidden files and directories never autodiscover.
        let found = discover(
            "Cargo.toml",
            "[package]\nname = \"t\"\n",
            &["tests/.hidden.rs", "tests/.dir/foo.rs", "tests/foo.rs"],
        )
        .unwrap();
        assert_eq!(
            found.roots,
            ["tests/foo.rs".to_owned()].into_iter().collect()
        );
        // Auto flags off.
        let found = discover(
            "Cargo.toml",
            "[package]\nname = \"t\"\nautobins = false\nautotests = false\n",
            &["src/main.rs", "tests/foo.rs", "src/lib.rs"],
        )
        .unwrap();
        assert_eq!(found.roots, ["src/lib.rs".to_owned()].into_iter().collect());
        assert!(found.test_roots.is_empty());
        // Explicit targets (custom paths join the package dir) plus
        // the explicit test-kind subset.
        let found = discover(
            "crates/x/Cargo.toml",
            "[package]\nname = \"x\"\n[lib]\npath = \"other/lib.rs\"\n[[bin]]\nname = \"tool\"\npath = \"bins/tool.rs\"\n[[test]]\nname = \"it\"\n",
            &[
                "crates/x/other/lib.rs",
                "crates/x/bins/tool.rs",
                "crates/x/tests/it.rs",
            ],
        )
        .unwrap();
        assert_eq!(
            found.roots,
            [
                "crates/x/other/lib.rs".to_owned(),
                "crates/x/bins/tool.rs".to_owned(),
                "crates/x/tests/it.rs".to_owned(),
            ]
            .into_iter()
            .collect()
        );
        assert_eq!(
            found.test_roots,
            ["crates/x/tests/it.rs".to_owned()].into_iter().collect()
        );
        // Autodiscovery under a NESTED manifest joins the manifest
        // directory (the Devin-2 shape): dropping it orphans nested
        // roots and the old false proof returns (spark F1).
        let found = discover(
            "crates/x/Cargo.toml",
            "[package]\nname = \"x\"\n",
            &[
                "crates/x/tests/foo.rs",
                "crates/x/src/bin/sub/main.rs",
                "crates/x/src/main.rs",
            ],
        )
        .unwrap();
        let roots: HashSet<&str> = found.roots.iter().map(String::as_str).collect();
        assert_eq!(
            roots,
            [
                "crates/x/tests/foo.rs",
                "crates/x/src/bin/sub/main.rs",
                "crates/x/src/main.rs",
            ]
            .into_iter()
            .collect()
        );
        assert_eq!(
            found.test_roots,
            ["crates/x/tests/foo.rs".to_owned()].into_iter().collect()
        );
        // A virtual manifest contributes no roots.
        let found = discover("Cargo.toml", "[workspace]\n", &["src/lib.rs"]).unwrap();
        assert!(found.roots.is_empty());
        // Autodiscovery silently skips candidates sharing an explicit
        // target's path or kind-plus-name (probed cargo behavior).
        let found = discover(
            "Cargo.toml",
            "[package]\nname = \"t\"\n[[bin]]\nname = \"tool\"\n[[bin]]\nname = \"weird\"\npath = \"src/other.rs\"\n",
            &["src/bin/tool.rs", "src/bin/weird.rs", "src/other.rs"],
        )
        .unwrap();
        assert_eq!(
            found.roots,
            ["src/bin/tool.rs".to_owned(), "src/other.rs".to_owned()]
                .into_iter()
                .collect()
        );
        // No manifest at all: tested through `build_graph` (no roots).
    }

    #[test]
    fn discovery_auto_flags_off_exclude() {
        // Every auto flag gates its shorthand: `autolib = false`
        // drops `src/lib.rs` like the other flags drop theirs.
        let found = discover(
            "Cargo.toml",
            "[package]\nname = \"t\"\nautolib = false\nautobenches = false\nautoexamples = false\n",
            &["src/lib.rs", "benches/b.rs", "examples/e.rs"],
        )
        .unwrap();
        assert!(found.roots.is_empty());
    }

    #[test]
    fn discovery_explicit_bin_suppresses_main_shorthand() {
        // Any explicit `[[bin]]` suppresses the `src/main.rs`
        // shorthand (probes P20-P22), whatever its name.
        let found = discover(
            "Cargo.toml",
            "[package]\nname = \"t\"\n[[bin]]\nname = \"tool\"\npath = \"src/other.rs\"\n",
            &["src/other.rs", "src/main.rs"],
        )
        .unwrap();
        assert_eq!(
            found.roots,
            ["src/other.rs".to_owned()].into_iter().collect()
        );
    }

    #[test]
    fn discovery_custom_build_path_registers() {
        let found = discover(
            "Cargo.toml",
            "[package]\nname = \"t\"\nbuild = \"tools/build.rs\"\n",
            &["tools/build.rs", "src/lib.rs"],
        )
        .unwrap();
        assert!(found.roots.contains("tools/build.rs"));
        assert!(found.roots.contains("src/lib.rs"));
    }

    #[test]
    fn discovery_dotdot_paths_join_lexically() {
        // Cargo joins `..` in target paths lexically, inside the
        // package (P24) and out to the repository (P25); only
        // climbing past the repository top refuses.
        let found = discover(
            "crates/x/Cargo.toml",
            "[package]\nname = \"x\"\n[lib]\npath = \"bins/../lib.rs\"\n",
            &["crates/x/lib.rs"],
        )
        .unwrap();
        assert!(found.roots.contains("crates/x/lib.rs"));
        let found = discover(
            "crates/x/Cargo.toml",
            "[package]\nname = \"x\"\n[[bin]]\nname = \"tool\"\npath = \"../../shared/tool.rs\"\n",
            &["shared/tool.rs"],
        )
        .unwrap();
        assert!(found.roots.contains("shared/tool.rs"));
        let error = discover(
            "crates/x/Cargo.toml",
            "[package]\nname = \"x\"\n[lib]\npath = \"../../../lib.rs\"\n",
            &["lib.rs"],
        )
        .unwrap_err()
        .to_string();
        assert!(error.contains("escapes the repository top"), "{error}");
    }

    #[test]
    fn discovery_explicit_path_suppresses_auto_kind() {
        // An auto candidate at an explicit target's path never
        // double-roots: the file keeps its explicit kind only (the
        // fail-closed direction; cargo suppresses by path).
        let found = discover(
            "Cargo.toml",
            "[package]\nname = \"t\"\n[[bin]]\nname = \"tool\"\npath = \"tests/foo.rs\"\n",
            &["tests/foo.rs"],
        )
        .unwrap();
        assert!(found.roots.contains("tests/foo.rs"));
        assert!(!found.test_roots.contains("tests/foo.rs"));
    }

    #[test]
    fn discovery_ambiguous_autodiscovery_refuses() {
        // A file and a subdirectory main sharing a stem is a
        // duplicate target name in cargo (P26): refuse, never guess.
        let error = discover(
            "Cargo.toml",
            "[package]\nname = \"t\"\n",
            &["src/bin/tool.rs", "src/bin/tool/main.rs"],
        )
        .unwrap_err()
        .to_string();
        assert!(error.contains("ambiguous autodiscovered"), "{error}");
    }

    #[test]
    fn discovery_refusals() {
        // (manifest, files, needle)
        let rows: &[(&str, &[&str], &str)] = &[
            ("[package\n", &[], "unparseable Cargo.toml"),
            (
                "[lib]\npath = \"src/lib.rs\"\n",
                &["src/lib.rs"],
                "targets without [package]",
            ),
            (
                "[package]\nname = \"t\"\nautobins = \"yes\"\n",
                &[],
                "`autobins` must be a boolean",
            ),
            (
                "[package]\nname = \"t\"\n[[bin]]\nname = 42\n",
                &[],
                "needs a plain name",
            ),
            (
                "[package]\nname = \"t\"\n[[bin]]\nname = \"a/b\"\n",
                &[],
                "needs a plain name",
            ),
            (
                "[package]\nname = \"t\"\n[[bin]]\nname = \"a\"\n[[bin]]\nname = \"a\"\n",
                &["src/bin/a.rs"],
                "duplicate [[bin]] target `a`",
            ),
            (
                "[package]\nname = \"t\"\n[lib]\npath = 42\n",
                &[],
                "must be a string",
            ),
            (
                "[package]\nname = \"t\"\n[lib]\npath = \"src/absent.rs\"\n",
                &[],
                "is missing",
            ),
            (
                "[package]\nname = \"t\"\n[lib]\npath = \"/abs/lib.rs\"\n",
                &[],
                "absolute target path",
            ),
            (
                "[package]\nname = \"t\"\n[lib]\npath = \"../lib.rs\"\n",
                &[],
                "escapes the repository top",
            ),
            (
                "[package]\nname = \"t\"\nbuild = 42\n",
                &[],
                "must be a path or false",
            ),
            (
                "[package]\nname = \"t\"\nbuild = \"missing.rs\"\n",
                &[],
                "is missing",
            ),
        ];
        for (index, (manifest, files, needle)) in rows.iter().enumerate() {
            let error = discover("Cargo.toml", manifest, files).unwrap_err();
            assert!(
                error.to_string().contains(needle),
                "row {index}: {error} never mentions {needle:?}"
            );
        }
        // A custom build script joins and roots.
        let found = discover(
            "Cargo.toml",
            "[package]\nname = \"t\"\nbuild = \"tool/build.rs\"\n",
            &["tool/build.rs"],
        )
        .unwrap();
        assert!(found.roots.contains("tool/build.rs"));
        // `build = false` disables the default.
        let found = discover(
            "Cargo.toml",
            "[package]\nname = \"t\"\nbuild = false\n",
            &["build.rs"],
        )
        .unwrap();
        assert!(found.roots.is_empty());
    }

    #[test]
    fn dep_info_table() {
        let set = |names: &[&str]| {
            names
                .iter()
                .map(|name| (*name).to_owned())
                .collect::<HashSet<String>>()
        };
        // One rule: targets never count.
        assert_eq!(
            parse_dep_info("out.rlib out.d: src/lib.rs src/a.rs\n"),
            set(&["src/lib.rs", "src/a.rs"])
        );
        // Continuations join; comments and blanks skip.
        assert_eq!(
            parse_dep_info("# comment\n\nout: a.rs \\\n  b.rs \\\n\tc.rs\n"),
            set(&["a.rs", "b.rs", "c.rs"])
        );
        // Escaped separators unescape.
        assert_eq!(
            parse_dep_info("out: a\\ b.rs c\\:d.rs e\\\\f.rs\n"),
            set(&["a b.rs", "c:d.rs", "e\\f.rs"])
        );
        // Colon-less lines skip; multiple rules union.
        assert_eq!(
            parse_dep_info("out1: a.rs\nnot a rule\nout2: b.rs\n"),
            set(&["a.rs", "b.rs"])
        );
        assert!(parse_dep_info("").is_empty());
    }

    #[test]
    fn oracle_compare_table() {
        let set = |names: &[&str]| {
            names
                .iter()
                .map(|name| (*name).to_owned())
                .collect::<HashSet<String>>()
        };
        // Exact match, and conditional-only loads tolerated either way.
        assert!(
            compare_module_loads(
                &set(&["r.rs", "a.rs"]),
                &set(&["c.rs"]),
                &set(&["r.rs", "a.rs", "c.rs"])
            )
            .is_ok()
        );
        assert!(
            compare_module_loads(
                &set(&["r.rs", "a.rs"]),
                &set(&["c.rs"]),
                &set(&["r.rs", "a.rs"])
            )
            .is_ok()
        );
        // An unconditional load rustc never opens is RED.
        let error =
            compare_module_loads(&set(&["r.rs", "a.rs"]), &set(&[]), &set(&["r.rs"])).unwrap_err();
        assert_eq!(error.missing_from_dep_info, vec!["a.rs".to_owned()]);
        assert!(error.unexplained.is_empty());
        // A dep-info file the resolver never loads is RED.
        let error =
            compare_module_loads(&set(&["r.rs"]), &set(&[]), &set(&["r.rs", "x.rs"])).unwrap_err();
        assert!(error.missing_from_dep_info.is_empty());
        assert_eq!(error.unexplained, vec!["x.rs".to_owned()]);
        // Differences sort for deterministic reports.
        let error =
            compare_module_loads(&set(&["b.rs", "a.rs"]), &set(&[]), &set(&["y.rs", "x.rs"]))
                .unwrap_err();
        assert_eq!(
            error.missing_from_dep_info,
            vec!["a.rs".to_owned(), "b.rs".to_owned()]
        );
        assert_eq!(
            error.unexplained,
            vec!["x.rs".to_owned(), "y.rs".to_owned()]
        );
    }

    /// Build a graph over `(rel, text)` sources plus explicit roots.
    fn build(
        sources: &[(&str, &str)],
        roots: &[&str],
        test_roots: &[&str],
    ) -> Result<ModuleGraph, MoveError> {
        let owned: Vec<(String, String)> = sources
            .iter()
            .map(|(rel, text)| ((*rel).to_owned(), (*text).to_owned()))
            .collect();
        let explicit: HashSet<String> = roots.iter().map(|name| (*name).to_owned()).collect();
        let explicit_tests: HashSet<String> =
            test_roots.iter().map(|name| (*name).to_owned()).collect();
        let symlinks = HashSet::new();
        let extra: Vec<String> = Vec::new();
        build_graph(&GraphInput {
            sources: &owned,
            extra_paths: &extra,
            symlinks: &symlinks,
            explicit_roots: &explicit,
            explicit_test_roots: &explicit_tests,
            rev: "test",
        })
    }

    #[test]
    fn graph_resolves_plain_path_and_nested_loads() {
        let graph = build(
            &[
                ("src/lib.rs", "pub mod parent;\n"),
                (
                    "src/parent.rs",
                    "pub mod kid;\nmod m {\n    pub mod leaf;\n}\n",
                ),
                ("src/parent/kid.rs", "pub fn k() {}\n"),
                ("src/parent/m/leaf.rs", "pub fn l() {}\n"),
            ],
            &["src/lib.rs"],
            &[],
        )
        .unwrap();
        assert_eq!(graph.ownership_of("src/lib.rs"), Some(Ownership::Dir));
        assert_eq!(graph.ownership_of("src/parent.rs"), Some(Ownership::Stem));
        let edge = graph.edge("src/lib.rs", 1, "parent").unwrap();
        assert_eq!(edge.targets.len(), 1);
        assert_eq!(edge.targets[0].target, "src/parent.rs");
        assert!(edge.targets[0].loadable);
        assert!(!edge.is_path);
        assert_eq!(edge.base, "src");
        // Nested plain declarations join the stem base.
        let edge = graph.edge("src/parent.rs", 3, "leaf").unwrap();
        assert_eq!(edge.targets[0].target, "src/parent/m/leaf.rs");
        assert_eq!(edge.base, "src/parent/m");
        // `mod.rs` names own their directory without provenance.
        let graph = build(
            &[
                ("src/lib.rs", "pub mod outer;\n"),
                ("src/outer/mod.rs", "pub mod m {\n    pub mod leaf;\n}\n"),
                ("src/outer/m/leaf.rs", "pub fn l() {}\n"),
            ],
            &["src/lib.rs"],
            &[],
        )
        .unwrap();
        assert_eq!(graph.ownership_of("src/outer/mod.rs"), Some(Ownership::Dir));
        let edge = graph.edge("src/outer/mod.rs", 2, "leaf").unwrap();
        assert_eq!(edge.targets[0].target, "src/outer/m/leaf.rs");
    }

    #[test]
    fn graph_path_loads_confer_directory_ownership() {
        let graph = build(
            &[
                (
                    "src/lib.rs",
                    "#[path = \"engine/parent.rs\"]\npub mod parent;\n",
                ),
                (
                    "src/engine/parent.rs",
                    "mod m {\n    #[path = \"../child.rs\"]\n    mod child;\n}\n",
                ),
                ("src/engine/child.rs", "pub fn c() {}\n"),
                // The inline directory exists on disk (probed P15:
                // the kernel traverses it before the `..`).
                ("src/engine/m/occupant.rs", "pub fn o() {}\n"),
            ],
            &["src/lib.rs"],
            &[],
        )
        .unwrap();
        assert_eq!(
            graph.ownership_of("src/engine/parent.rs"),
            Some(Ownership::Dir)
        );
        // The nested declaration joins the directory base (B1): beside
        // the file, not under its stem.
        let edge = graph.edge("src/engine/parent.rs", 2, "child").unwrap();
        assert_eq!(edge.targets[0].target, "src/engine/child.rs");
        assert!(edge.targets[0].loadable);
        assert_eq!(edge.base, "src/engine/m");
        let (plain, conditional) = graph.path_loads();
        assert!(plain.contains("src/engine/parent.rs"));
        assert!(conditional.is_empty());
        // Inline `#[path]` substitutes the directory segment (B4).
        let graph = build(
            &[
                (
                    "src/lib.rs",
                    "#[path = \"custom\"]\npub mod outer {\n    #[path = \"engine/parent.rs\"]\n    pub mod parent;\n}\n",
                ),
                ("src/custom/engine/parent.rs", "pub fn f() {}\n"),
            ],
            &["src/lib.rs"],
            &[],
        )
        .unwrap();
        let edge = graph.edge("src/lib.rs", 3, "parent").unwrap();
        assert_eq!(edge.targets[0].target, "src/custom/engine/parent.rs");
        assert_eq!(edge.base, "src/custom");
        let (plain, _) = graph.path_loads();
        assert!(plain.contains("src/custom/engine/parent.rs"));
    }

    #[test]
    fn graph_marks_conditional_loads() {
        let graph = build(
            &[
                (
                    "src/lib.rs",
                    "#[cfg_attr(unix, path = \"mapped.rs\")]\npub mod mapped;\n#[cfg(test)]\npub mod plain;\n",
                ),
                ("src/mapped.rs", "pub fn f() {}\n"),
                ("src/plain.rs", "pub fn f() {}\n"),
            ],
            &["src/lib.rs"],
            &[],
        )
        .unwrap();
        let edge = graph.edge("src/lib.rs", 1, "mapped").unwrap();
        assert!(edge.conditional);
        assert!(edge.is_path);
        assert_eq!(edge.targets[0].target, "src/mapped.rs");
        let edge = graph.edge("src/lib.rs", 3, "plain").unwrap();
        assert!(edge.conditional);
        assert!(!edge.is_path);
        let (plain, conditional) = graph.path_loads();
        assert!(plain.is_empty());
        assert!(conditional.contains("src/mapped.rs"));
        let (unconditional, conditional) = graph.reached_loads();
        assert!(unconditional.contains("src/lib.rs"));
        assert!(!unconditional.contains("src/plain.rs"));
        assert!(conditional.contains("src/mapped.rs"));
        assert!(conditional.contains("src/plain.rs"));
    }

    #[test]
    fn graph_refusals() {
        // (sources, roots, needle)
        let missing = |sources: &[(&str, &str)]| {
            build(sources, &["src/lib.rs"], &[])
                .unwrap_err()
                .to_string()
        };
        // Ambiguity refuses when reached (E0761).
        let error = missing(&[
            ("src/lib.rs", "pub mod x;\n"),
            ("src/x.rs", "pub fn f() {}\n"),
            ("src/x/mod.rs", "pub fn f() {}\n"),
        ]);
        assert!(error.contains("found at both"), "{error}");
        // …but records an unprovable edge in dead code (ownership
        // unknown, ambiguity unchecked: the matcher compares it).
        let graph = build(
            &[
                ("src/dead.rs", "pub mod x;\n"),
                ("src/x.rs", "pub fn f() {}\n"),
                ("src/x/mod.rs", "pub fn f() {}\n"),
            ],
            &[],
            &[],
        )
        .unwrap();
        let edge = graph.edge("src/dead.rs", 1, "x").unwrap();
        assert!(edge.targets.is_empty());
        // File-backed declarations in blocks refuse when reached.
        let error = missing(&[("src/lib.rs", "pub fn f() {\n    mod x;\n}\n")]);
        assert!(error.contains("inside a block"), "{error}");
        // Tainted directories refuse when reached.
        let error = missing(&[(
            "src/lib.rs",
            "#[cfg_attr(unix, path = \"u\")]\nmod m {\n    mod x;\n}\n",
        )]);
        assert!(error.contains("unprovable without its cfg"), "{error}");
        // A `mod` inside `impl`/`trait`/`extern` never parses, so
        // the graph reports a parse error, never a resolution refusal.
        let error = build(
            &[("src/lib.rs", "struct S;\nimpl S {\n    mod m;\n}\n")],
            &["src/lib.rs"],
            &[],
        )
        .unwrap_err();
        assert!(matches!(error, MoveError::Parse { .. }), "{error}");
        // Cycles refuse.
        let error = build(
            &[
                ("src/lib.rs", "pub mod a;\n"),
                ("src/a.rs", "#[path = \"b.rs\"]\npub mod b;\n"),
                ("src/b.rs", "#[path = \"a.rs\"]\npub mod a;\n"),
            ],
            &["src/lib.rs"],
            &[],
        )
        .unwrap_err()
        .to_string();
        assert!(error.contains("cyclic module load"), "{error}");
        // Conflicting ownership refuses when consumed (a reached
        // declaration joining through it); a harmless dual (no
        // declaration needing ownership) compares instead.
        let error = build(
            &[
                ("src/lib.rs", "pub mod a;\n#[path = \"a.rs\"]\npub mod b;\n"),
                ("src/a.rs", "pub mod m;\n"),
            ],
            &["src/lib.rs"],
            &[],
        )
        .unwrap_err()
        .to_string();
        assert!(error.contains("conflicting module ownership"), "{error}");
        build(
            &[
                ("src/lib.rs", "pub mod a;\n#[path = \"a.rs\"]\npub mod b;\n"),
                ("src/a.rs", "pub fn f() {}\n"),
            ],
            &["src/lib.rs"],
            &[],
        )
        .unwrap();
        // Stray `#[path]` positions refuse when reached, skip in dead code.
        let error = missing(&[("src/lib.rs", "#[path = \"x.rs\"]\npub fn f() {}\n")]);
        assert!(error.contains("outside a module declaration"), "{error}");
        build(
            &[("src/dead.rs", "#[path = \"x.rs\"]\npub fn f() {}\n")],
            &[],
            &[],
        )
        .unwrap();
        // Escaping and absolute-inline values refuse on use when reached.
        let error = missing(&[("src/lib.rs", "#[path = \"../../x.rs\"]\nmod m;\n")]);
        assert!(error.contains("escapes the repository top"), "{error}");
        let error = missing(&[("src/lib.rs", "#[path = \"/abs\"]\nmod m {\n    mod x;\n}\n")]);
        assert!(error.contains("absolute #[path] value"), "{error}");
        let graph = build(
            &[(
                "src/dead.rs",
                "#[path = \"/abs\"]\nmod m {\n    mod x;\n}\n",
            )],
            &[],
            &[],
        )
        .unwrap();
        assert!(
            graph
                .edge("src/dead.rs", 3, "x")
                .unwrap()
                .targets
                .is_empty()
        );
        // A direct value beside a `cfg_attr` value refuses when reached.
        let error = missing(&[(
            "src/lib.rs",
            "#[path = \"a.rs\"]\n#[cfg_attr(unix, path = \"b.rs\")]\nmod m;\n",
        )]);
        assert!(error.contains("may also be active"), "{error}");
        // Declared roots must exist; test roots must be roots.
        let error = build(&[("src/lib.rs", "")], &["src/absent.rs"], &[])
            .unwrap_err()
            .to_string();
        assert!(error.contains("not in the tree"), "{error}");
        let error = build(&[("src/lib.rs", "")], &["src/lib.rs"], &["src/other.rs"])
            .unwrap_err()
            .to_string();
        assert!(error.contains("not a crate root"), "{error}");
        // Unparseable sources are parse errors, not refusals.
        let error = build(&[("src/lib.rs", "fn {\n")], &["src/lib.rs"], &[]).unwrap_err();
        assert!(matches!(error, MoveError::Parse { .. }), "{error}");
    }

    #[test]
    fn graph_includes() {
        // Declarations smuggled through `include!` refuse: the loads
        // resolve against the includer's base, unmodeled.
        let error = build(
            &[
                ("src/lib.rs", "include!(\"decls.rs\");\n"),
                ("src/decls.rs", "pub mod x;\n"),
                ("src/x.rs", "pub fn f() {}\n"),
            ],
            &["src/lib.rs"],
            &[],
        )
        .unwrap_err()
        .to_string();
        assert!(error.contains("inside `include!`d file"), "{error}");
        // Declaration-less and missing targets stay silent.
        build(
            &[
                (
                    "src/lib.rs",
                    "include!(\"data.txt\");\ninclude!(\"gone.rs\");\n",
                ),
                ("src/data.txt", "just words\n"),
            ],
            &["src/lib.rs"],
            &[],
        )
        .unwrap();
        // Unprovable shapes refuse when reached, skip in dead code.
        let error = build(
            &[("src/lib.rs", "include!(concat!(\"x\", \".rs\"));\n")],
            &["src/lib.rs"],
            &[],
        )
        .unwrap_err()
        .to_string();
        assert!(error.contains("non-literal `include!`"), "{error}");
        build(
            &[("src/dead.rs", "include!(concat!(\"x\", \".rs\"));\n")],
            &[],
            &[],
        )
        .unwrap();
        // Includes cycle like modules.
        let error = build(
            &[
                ("src/lib.rs", "include!(\"a.rs\");\n"),
                ("src/a.rs", "include!(\"b.rs\");\n"),
                ("src/b.rs", "include!(\"a.rs\");\n"),
            ],
            &["src/lib.rs"],
            &[],
        )
        .unwrap_err()
        .to_string();
        assert!(error.contains("cyclic `include!`"), "{error}");
    }

    #[test]
    fn graph_defensive_arms_refuse() {
        // A reached file without proven ownership refuses rather than
        // guessing a base (invariant: the walk marks every reached
        // file; the arm backstops construction bugs).
        let sources: Vec<(String, String)> =
            vec![("src/x.rs".to_owned(), "pub mod y;\n".to_owned())];
        let symlinks = HashSet::new();
        let extra: Vec<String> = Vec::new();
        let empty = HashSet::new();
        let input = GraphInput {
            sources: &sources,
            extra_paths: &extra,
            symlinks: &symlinks,
            explicit_roots: &empty,
            explicit_test_roots: &empty,
            rev: "test",
        };
        let files: HashSet<String> = ["src/x.rs".to_owned()].into_iter().collect();
        let texts: HashMap<String, &str> = [("src/x.rs".to_owned(), "pub mod y;\n")]
            .into_iter()
            .collect();
        let mut mods = HashMap::new();
        let state = WalkState {
            input: &input,
            files: &files,
            texts: &texts,
            hits: &mut mods,
            rev: "test",
        };
        let parsed: syn::File = syn::parse_file("pub mod y;\n").unwrap();
        let found = mod_path_hits(&parsed, "src/x.rs", "test").unwrap();
        let error = state
            .resolve_hit("src/x.rs", &found.hits[0], None, true)
            .unwrap_err()
            .to_string();
        assert!(error.contains("cannot prove module ownership"), "{error}");
    }

    #[test]
    fn graph_path_target_sets_split_by_reachability() {
        let graph = build(
            &[
                (
                    "src/lib.rs",
                    "#[path = \"a.rs\"]\npub mod a;\n#[path = \"gone.rs\"]\npub mod gone;\n",
                ),
                ("src/a.rs", "pub fn f() {}\n"),
                ("src/dead.rs", "#[path = \"b.rs\"]\nmod b;\n"),
                ("src/b.rs", "pub fn f() {}\n"),
            ],
            &["src/lib.rs"],
            &[],
        )
        .unwrap();
        // Every named target, reached or not, loadable or not.
        let all = graph.all_path_targets();
        assert!(all.contains("src/a.rs"));
        assert!(all.contains("src/gone.rs"));
        assert!(all.contains("src/b.rs"));
        assert_eq!(all.len(), 3);
        // Reached loadable targets from one file, with their flags.
        let mut from_lib = graph.targets_from("src/lib.rs");
        from_lib.sort();
        assert_eq!(
            from_lib,
            vec![("src/a.rs".to_owned(), false)],
            "missing and dead targets never list"
        );
        assert!(graph.targets_from("src/dead.rs").is_empty());
        assert!(graph.targets_from("src/gone.rs").is_empty());
    }

    #[test]
    fn graph_all_path_targets_excludes_plain() {
        // The path-target union never carries plain loads, however
        // reachable.
        let graph = build(
            &[
                ("src/lib.rs", "pub mod a;\n#[path = \"b.rs\"]\npub mod b;\n"),
                ("src/a.rs", "pub fn f() {}\n"),
                ("src/b.rs", "pub fn f() {}\n"),
            ],
            &["src/lib.rs"],
            &[],
        )
        .unwrap();
        let all = graph.all_path_targets();
        assert_eq!(all, ["src/b.rs".to_owned()].into_iter().collect());
    }

    #[test]
    fn graph_path_loads_count_reached_only() {
        // A `#[path]` edge in dead code resolves (ownership-free)
        // but never counts as a load.
        let graph = build(
            &[
                ("src/lib.rs", "pub mod a;\n"),
                ("src/a.rs", "pub fn f() {}\n"),
                ("src/dead.rs", "#[path = \"x.rs\"]\nmod x;\n"),
                ("src/x.rs", "pub fn f() {}\n"),
            ],
            &["src/lib.rs"],
            &[],
        )
        .unwrap();
        let (plain, conditional) = graph.path_loads();
        assert!(plain.is_empty());
        assert!(conditional.is_empty());
    }

    #[test]
    fn graph_conflict_precheck_reports_before_use() {
        // A root conflicted before its visit reports the conflict
        // itself, not a use-site ownership failure: `src/vic.rs` is
        // seeded directory-owned, then plain-loaded (stem) by the
        // earlier root before its own visit runs.
        let error = build(
            &[
                ("src/lib.rs", "pub mod vic;\n"),
                ("src/vic.rs", "pub mod inner;\n"),
                ("src/vic/inner.rs", "pub fn f() {}\n"),
            ],
            &["src/lib.rs", "src/vic.rs"],
            &[],
        )
        .unwrap_err()
        .to_string();
        assert!(error.contains("conflicting module ownership"), "{error}");
    }

    #[test]
    fn graph_dead_top_level_path_resolves_ownership_free() {
        let graph = build(
            &[
                ("src/dead.rs", "#[path = \"x.rs\"]\nmod x;\n"),
                ("src/x.rs", "pub fn f() {}\n"),
            ],
            &[],
            &[],
        )
        .unwrap();
        let edge = graph.edge("src/dead.rs", 1, "x").unwrap();
        assert!(edge.is_path);
        assert_eq!(edge.base, "src");
        assert_eq!(edge.targets.len(), 1);
        assert_eq!(edge.targets[0].target, "src/x.rs");
        assert!(edge.targets[0].loadable);
    }

    #[test]
    fn graph_tainted_dead_code_compares() {
        build(
            &[(
                "src/dead.rs",
                "#[cfg_attr(unix, path = \"u\")]\nmod m {\n    mod x;\n}\n",
            )],
            &[],
            &[],
        )
        .unwrap();
    }

    #[test]
    fn graph_declared_roots_must_exist() {
        let error = build(&[], &["src/gone.rs"], &[]).unwrap_err().to_string();
        assert!(error.contains("is not in the tree"), "{error}");
        let error = build(&[("src/a.rs", "pub fn f() {}\n")], &[], &["src/a.rs"])
            .unwrap_err()
            .to_string();
        assert!(error.contains("is not a crate root"), "{error}");
    }

    #[test]
    fn graph_plain_prefers_sibling_over_subdir_mod_rs() {
        let graph = build(
            &[
                ("src/lib.rs", "pub mod flat;\npub mod nested;\n"),
                ("src/flat.rs", "pub fn f() {}\n"),
                ("src/nested/mod.rs", "pub fn f() {}\n"),
            ],
            &["src/lib.rs"],
            &[],
        )
        .unwrap();
        let edge = graph.edge("src/lib.rs", 1, "flat").unwrap();
        assert_eq!(edge.targets[0].target, "src/flat.rs");
        assert!(edge.targets[0].loadable);
        // The sibling missing, the subdirectory `mod.rs` loads.
        let edge = graph.edge("src/lib.rs", 2, "nested").unwrap();
        assert_eq!(edge.targets[0].target, "src/nested/mod.rs");
        assert!(edge.targets[0].loadable);
    }

    #[test]
    fn join_base_leading_dotdot_escapes() {
        // A base starting with `..` (an inline `#[path]` climbing
        // above the declaring file's directory past the top) pops
        // past the repository top: fail-closed, never resolved
        // in-tree.
        assert_eq!(
            join_module_path("../x", "y.rs"),
            Err(PathJoinError::EscapesTop)
        );
    }

    #[test]
    fn walk_path_equality_is_not_an_assignment() {
        let found =
            walk("#[cfg_attr(x, path == \"y\")]\nmod outer {\n    mod nested;\n}\n").unwrap();
        assert!(found.hits[0].values.is_empty());
        assert!(!found.hits[0].tainted);
    }
}
