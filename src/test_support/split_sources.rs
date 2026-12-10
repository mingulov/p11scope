//! SPDX-License-Identifier: GPL-3.0-or-later
//! SPDX-FileCopyrightText: 2026 Denis Mingulov <denis@mingulov.com>
//! Test-only split-aware source reader (v0.7.3 readers-r1).
//!
//! Children are derived from the files, never from an index: every split
//! child carries a header line naming its parent root, and `read` returns
//! a file plus every file whose header chain leads to it, in path order.
//! Every read validates the child graph first: a declared child that is
//! missing, an undeclared header child, or an unresolvable `#[path]`
//! fails with a typed `ChildGraphError` instead of partial text.
//! `production` does the same but excludes tests-out children (determined
//! structurally from each direct parent's `#[cfg(test)]` module
//! declarations via `syn`, never by filename) and strips test-module
//! heads per file. `item_body` locates one item by path with `syn` and
//! returns exactly its source span (attributes through closing delimiter).
//!
//! Item paths: `"Name"` (free item of any supported kind), `"kind Name"`
//! with `kind` in `fn struct enum mod const static type trait union`,
//! `"impl Type"` (impl blocks for `Type`), `"Type::method"` (methods in
//! `impl` blocks for `Type`, top-level impls only). Zero or several
//! matches panic, naming path, item and match locations. Unsupported
//! shapes (uses, `extern crate`, macro definitions, trait declarations,
//! associated consts/types, nested-module paths) never match, so they
//! fail closed as zero matches.
//!
//! The source root is `P11SCOPE_SOURCE_ROOT` when set, else
//! `env!("CARGO_MANIFEST_DIR")`. A missing file panics with its path; an
//! unparseable file, conflicting or empty parent headers, ambiguous `cfg`
//! on a module, a claimed child with no declaration in its direct
//! parent, or unavailable span locations all panic naming the file. No
//! new main dependencies; `syn` and `proc-macro2/span-locations` are
//! dev-dependencies (test-only code).
//!
//! Header scans read a 4 KiB prefix of each `.rs` file under the root's
//! directory (recursive, symlink-safe: symlinks are never followed).
//! Documentation in `.rs` files must never contain a literal parent
//! header line, or the documented file would claim a parent; spell the
//! form without the doc-marker prefix when describing it. Header validity
//! (form, existing parent, declaration) is enforced by movecheck at split
//! time; the twins below catch any drift on the covered targets.
//!
//! Library unit tests use this module through `test_support` (gated by
//! `#[cfg(test)]`); integration tests include this file via `#[path]` and
//! use a subset of its functions; unused ones must not warn.
#![allow(dead_code)]

use std::collections::{HashMap, HashSet};
use std::path::{Path, PathBuf};
use std::sync::{Mutex, OnceLock};

// Split children (change 9). The `#[path]` form is required: this
// file is loaded through `#[path]` by the integration tests, so
// plain `mod` declarations would trip the mod-trap guard (R4).
#[path = "split_sources/modmap.rs"]
mod modmap;
#[path = "split_sources/scan.rs"]
mod scan;
#[path = "split_sources/spans.rs"]
mod spans;

// Shared syn-based `mod` discovery: the same source the cutscan binary
// uses, so guards and the cutter can never disagree about the tree
// (split-pilot delegation; the readers-r1 resolver above stays primary).
#[path = "../../crates/devtools/cutscan/src/mods.rs"]
mod cutscan_mods;

/// Re-exported for the depcheck twins (`Allowlist`, `parse_depinfo`,
/// `cfg_tokens_active`) and for parity with the pilot-lane surface
/// (`AllowRow`, currently unused here: the pilot's fixture unit tests
/// that built rows directly were superseded by the readers-r1 suite
/// at integration).
#[allow(unused_imports)]
pub(crate) use cutscan_mods::{AllowRow, Allowlist, cfg_tokens_active, parse_depinfo};

/// Cross-check the walked file set for the crate rooted at `crate_rel`
/// against rustc dep-info text EXACTLY. `is_active` decides `#[cfg]`
/// flags for pruning (the caller states the dep-info unit's cfg
/// universe); `out_dirs` are the unit's supplied OUT_DIR candidates
/// for `concat!(env!("OUT_DIR"), ...)` targets (typed provenance;
/// empty when the walk records no such suffix); `allow` authorizes
/// data-only mappings by site. Returns the mapped file count; any
/// unexplained entry (either side, any extension) is a typed refusal
/// naming the file.
pub fn depcheck(
    source_root: &Path,
    crate_rel: &str,
    depinfo_text: &str,
    is_active: &dyn Fn(&str) -> bool,
    out_dirs: &[PathBuf],
    allow: &cutscan_mods::Allowlist,
) -> Result<usize, String> {
    cutscan_mods::depcheck(
        source_root,
        crate_rel,
        depinfo_text,
        is_active,
        out_dirs,
        allow,
    )
}

/// Prove every include-adjacent invocation in the walked closure
/// (pruned by `is_active`, like depcheck) is a modeled form or an
/// allowlisted R1/R2/R3 site (see
/// `cutscan_mods::check_include_shapes`).
pub fn check_include_shapes(
    source_root: &Path,
    crate_rel: &str,
    is_active: &dyn Fn(&str) -> bool,
    allow: &cutscan_mods::Allowlist,
) -> Result<(), String> {
    let closure = cutscan_mods::closure_files_lenient(source_root, crate_rel, is_active)?;
    cutscan_mods::check_include_shapes(&closure, crate_rel, allow)
}

/// Non-circular scanner census over the walked closure (round 10):
/// every include-family invocation in each walked file's independently
/// lexed tokens must be a recorded site (see
/// `cutscan_mods::check_scanner_census`).
pub fn check_scanner_census(
    source_root: &Path,
    crate_rel: &str,
    is_active: &dyn Fn(&str) -> bool,
) -> Result<(), String> {
    let closure = cutscan_mods::closure_files_lenient(source_root, crate_rel, is_active)?;
    cutscan_mods::check_scanner_census(source_root, &closure, crate_rel)
}

/// Read `rel` plus its whole split closure under an explicit root.
/// Split-pilot `mod`-driven traversal (verbatim from the pilot lane),
/// for fixture trees in unit tests; the readers-r1 `read` above stays
/// the real-tree resolver.
pub fn read_with_root(root: &Path, rel: &str) -> String {
    let mut seen = HashMap::new();
    let mut files: Vec<(String, String)> = Vec::new();
    collect(root, rel, false, &mut seen, &mut files);
    let (head, tail) = files.split_first().expect("root is always read");
    assert_eq!(head.0, rel, "root reads first");
    let mut rest: Vec<&(String, String)> = tail.iter().collect();
    rest.sort_by(|a, b| a.0.cmp(&b.0));
    let mut out = String::with_capacity(head.1.len() + 1);
    out.push_str(&head.1);
    if !out.ends_with('\n') {
        out.push('\n');
    }
    for (_, text) in rest {
        out.push('\n');
        out.push_str(text);
        if !text.ends_with('\n') {
            out.push('\n');
        }
    }
    out
}

/// Depth-first `mod` walk, deduplicated by path. `via_path` marks files
/// loaded through an explicit `#[path]`: rustc treats those as mod-rs
/// files for their children, which needs ownership state this pilot
/// reader lacks, so any child declared there is refused outright. A file
/// reached under MIXED contexts (plain once, `#[path]` once) is refused
/// when it declares children: the two copies would own different child
/// directories, which one merged read cannot represent. Childless files
/// merge safely (nothing to diverge on).
fn collect(
    root: &Path,
    rel: &str,
    via_path: bool,
    seen: &mut HashMap<String, (bool, bool)>,
    files: &mut Vec<(String, String)>,
) {
    if let Some((prev_via_path, prev_has_children)) = seen.get(rel) {
        if *prev_via_path != via_path && *prev_has_children {
            panic!(
                "split_sources: {rel}: mixed-context aliasing: reached both directly and through `#[path]`, with different child ownership"
            );
        }
        return;
    }
    let text = read_one(root, rel);
    let decls = cutscan_mods::mods_of_source(&text)
        .unwrap_or_else(|error| panic!("split_sources: {rel}: {error}"));
    seen.insert(rel.to_string(), (via_path, !decls.is_empty()));
    if via_path && !decls.is_empty() {
        panic!(
            "split_sources: {rel}:{}: path-loaded file declares child modules, which the pilot reader refuses to resolve",
            decls[0].line
        );
    }
    files.push((rel.to_string(), text));
    for decl in decls {
        let found: Vec<String> = resolve_candidates(rel, &decl)
            .into_iter()
            .filter(|candidate| root.join(candidate).is_file())
            .collect();
        let [child] = found.as_slice() else {
            if found.is_empty() {
                panic!(
                    "split_sources: {rel}:{}: `mod {}` resolves to no readable file",
                    decl.line, decl.name
                );
            }
            panic!(
                "split_sources: {rel}:{}: `mod {}` is ambiguous: {}",
                decl.line,
                decl.name,
                found.join(" and ")
            );
        };
        collect(root, child, decl.path.is_some(), seen, files);
    }
}

/// Read one file or panic naming it.
fn read_one(root: &Path, rel: &str) -> String {
    std::fs::read_to_string(root.join(rel))
        .unwrap_or_else(|error| panic!("split_sources: cannot read {rel}: {error}"))
}

/// Resolve a child declaration to candidate repo-relative paths, Rust
/// path rules: an explicit `#[path]` wins, else `mod.rs`/`main.rs`/
/// `lib.rs` and top-level `tests/*.rs` resolve beside the file,
/// anything else under `<stem>/`. `<name>.rs` is tried before
/// `<name>/mod.rs`. An absolute `#[path]`, or one whose `..` climbs
/// above the source root, is refused: rustc reads outside the tree
/// there, which this repo-confined reader cannot reproduce.
fn resolve_candidates(rel: &str, decl: &cutscan_mods::ModDecl) -> Vec<String> {
    if let Some(path) = &decl.path {
        return vec![join_explicit(rel, decl, path)];
    }
    cutscan_mods::candidates_naive(rel, &decl.name)
}

/// Join an explicit `#[path]` onto its file's directory, refusing
/// absolute paths and root escapes instead of transforming them into
/// plausible in-tree paths.
fn join_explicit(rel: &str, decl: &cutscan_mods::ModDecl, path: &str) -> String {
    if path.starts_with('/') {
        panic!(
            "split_sources: {rel}:{}: absolute #[path] \"{path}\" on `mod {}` is outside the pilot reader subset",
            decl.line, decl.name
        );
    }
    join_parts(rel, decl, path)
}

/// Lexical join with a root bound: a `..` that would climb above the
/// starting directory refuses instead of clamping to the root.
fn join_parts(rel: &str, decl: &cutscan_mods::ModDecl, path: &str) -> String {
    let dir = cutscan_mods::parent_dir(rel);
    let mut parts: Vec<&str> = if dir.is_empty() {
        Vec::new()
    } else {
        dir.split('/').collect()
    };
    let mut depth = parts.len();
    for part in path.split('/') {
        if part.is_empty() || part == "." {
            continue;
        } else if part == ".." {
            if depth == 0 {
                panic!(
                    "split_sources: {rel}:{}: #[path] \"{path}\" on `mod {}` escapes the source root",
                    decl.line, decl.name
                );
            }
            parts.pop();
            depth -= 1;
        } else {
            parts.push(part);
            depth += 1;
        }
    }
    parts.join("/")
}

/// True for `tests/<name>.rs` integration-test roots (exactly one level).
fn is_top_level_tests_file(rel: &str) -> bool {
    rel.strip_prefix("tests/")
        .is_some_and(|rest| !rest.contains('/'))
}

/// Marker for an inline or file-backed `mod tests` (plain name). Kept as a
/// substring cut (not a syn search) so pre-split bytes stay identical to
/// the legacy cut expressions the twins pin.
const MOD_TESTS_MARKER: &str = "#[cfg(test)]\nmod tests";
/// Variant for `engine.rs`, whose test declaration carries `pub(crate)`.
const PUB_MOD_TESTS_MARKER: &str = "pub(crate) mod tests";

/// Process-wide caches, all keyed by resolved source-root string so tests
/// using fake roots (`P11SCOPE_SOURCE_ROOT` overrides) cannot observe each
/// other's entries.
struct Cache {
    files: HashMap<(String, String), &'static str>,
    scans: HashMap<(String, String), Vec<(String, String)>>,
    reads: HashMap<(String, String), &'static str>,
    prods: HashMap<(String, String), &'static str>,
}

fn cache() -> &'static Mutex<Cache> {
    static CACHE: OnceLock<Mutex<Cache>> = OnceLock::new();
    CACHE.get_or_init(|| {
        Mutex::new(Cache {
            files: HashMap::new(),
            scans: HashMap::new(),
            reads: HashMap::new(),
            prods: HashMap::new(),
        })
    })
}

fn source_root() -> PathBuf {
    if let Ok(root) = std::env::var("P11SCOPE_SOURCE_ROOT") {
        PathBuf::from(root)
    } else {
        PathBuf::from(env!("CARGO_MANIFEST_DIR"))
    }
}

fn root_key() -> String {
    source_root().to_string_lossy().into_owned()
}

/// Read one file (no children), cached per root. Panics with its path.
fn file_text(rel: &str) -> &'static str {
    let root = root_key();
    {
        let cached = cache().lock().expect("split_sources cache lock");
        if let Some(&text) = cached.files.get(&(root.clone(), rel.to_string())) {
            return text;
        }
    }
    let path = source_root().join(rel);
    let text = std::fs::read_to_string(&path)
        .unwrap_or_else(|error| panic!("split_sources: missing file {rel}: {error}"));
    let leaked: &'static str = Box::leak(text.into_boxed_str());
    cache()
        .lock()
        .expect("split_sources cache lock")
        .files
        .insert((root, rel.to_string()), leaked);
    leaked
}

/// A split child graph that does not resolve, typed by kind so tests
/// decide on the variant instead of matching message text.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) enum ChildGraphError {
    /// `file` itself is missing (tool protocol; direct callers fail
    /// on the missing file first with the legacy message).
    MissingFile { file: String },
    /// A plain `mod name;` in `parent` resolves to no file.
    MissingDeclaredChild { parent: String, name: String },
    /// `child` claims `parent` in its header but `parent` declares
    /// no module resolving to it.
    UndeclaredHeaderChild { parent: String, child: String },
    /// A `#[path]` on `mod name;` in `parent` is non-literal,
    /// doubled, unjoinable, or names a missing file.
    UnresolvablePath {
        parent: String,
        name: String,
        target: String,
    },
}

impl ChildGraphError {
    /// Stable kind token shared with the Python mirror.
    pub(crate) fn code(&self) -> &'static str {
        match self {
            ChildGraphError::MissingFile { .. } => "missing_file",
            ChildGraphError::MissingDeclaredChild { .. } => "missing_child",
            ChildGraphError::UndeclaredHeaderChild { .. } => "undeclared_child",
            ChildGraphError::UnresolvablePath { .. } => "unresolvable_path",
        }
    }

    /// Human detail after the kind token.
    pub(crate) fn detail(&self) -> String {
        match self {
            ChildGraphError::MissingFile { file } => file.clone(),
            ChildGraphError::MissingDeclaredChild { parent, name } => {
                format!("mod {name} in {parent} resolves to no file")
            }
            ChildGraphError::UndeclaredHeaderChild { parent, child } => {
                format!("header child {child} has no module declaration in {parent}")
            }
            ChildGraphError::UnresolvablePath {
                parent,
                name,
                target,
            } => format!("#[path] on mod {name} in {parent} names no file: {target}"),
        }
    }
}

impl std::fmt::Display for ChildGraphError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "{}: {}", self.code(), self.detail())
    }
}

/// The validated files of `path` under an explicit `root`: the root
/// plus every file whose header chain leads to it, root first and
/// the rest in path order. Fails closed in both directions: every
/// header-claimed child must be declared by its direct parent, and
/// every file-backed declaration in the chain must resolve to an
/// existing file. Configurations are ignored (existence does not
/// depend on them); inline modules are not children.
pub(crate) fn validate_child_graph_at(
    root: &std::path::Path,
    path: &str,
) -> Result<Vec<String>, ChildGraphError> {
    let root_text =
        std::fs::read_to_string(root.join(path)).map_err(|_| ChildGraphError::MissingFile {
            file: path.to_string(),
        })?;
    let pairs = scan::scan_dir_at(root, scan::scan_dir_of(path));
    let (files, parent_of) = scan::descendants_of(path, &pairs);
    let mut children_of: HashMap<String, Vec<String>> = HashMap::new();
    for (file, parent) in &parent_of {
        children_of
            .entry(parent.clone())
            .or_default()
            .push(file.clone());
    }
    let mut order = vec![path.to_string()];
    let mut queue = vec![path.to_string()];
    while let Some(current) = queue.pop() {
        if let Some(children) = children_of.get(&current) {
            for child in children {
                order.push(child.clone());
                queue.push(child.clone());
            }
        }
    }
    let mut texts: HashMap<String, String> = HashMap::new();
    texts.insert(path.to_string(), root_text);
    let mut decls_of: HashMap<String, Vec<modmap::Decl>> = HashMap::new();
    for file in order.iter().skip(1) {
        let parent = parent_of
            .get(file)
            .expect("split_sources: broken split-from chain");
        let parent_text = texts
            .get(parent)
            .expect("split_sources: parent validated before child");
        if !decls_of.contains_key(parent) {
            let decls = modmap::declared_children_in(parent, parent_text)?;
            decls_of.insert(parent.clone(), decls);
        }
        let covering = decls_of[parent]
            .iter()
            .find(|decl| decl.targets.iter().any(|target| target == file));
        let Some(cover) = covering else {
            return Err(ChildGraphError::UndeclaredHeaderChild {
                parent: parent.clone(),
                child: file.clone(),
            });
        };
        if !root.join(file).is_file() {
            return Err(ChildGraphError::MissingDeclaredChild {
                parent: parent.clone(),
                name: cover.name.clone(),
            });
        }
        let text = std::fs::read_to_string(root.join(file)).map_err(|_| {
            ChildGraphError::MissingDeclaredChild {
                parent: parent.clone(),
                name: cover.name.clone(),
            }
        })?;
        texts.insert(file.clone(), text);
    }
    for file in &files {
        if !decls_of.contains_key(file) {
            let text = texts.get(file).expect("split_sources: validated file text");
            let decls = modmap::declared_children_in(file, text)?;
            decls_of.insert(file.clone(), decls);
        }
        for decl in &decls_of[file] {
            if decl
                .targets
                .iter()
                .any(|target| root.join(target).is_file())
            {
                continue;
            }
            if decl.pathed {
                return Err(ChildGraphError::UnresolvablePath {
                    parent: file.clone(),
                    name: decl.name.clone(),
                    target: decl.targets.join(", "),
                });
            }
            return Err(ChildGraphError::MissingDeclaredChild {
                parent: file.clone(),
                name: decl.name.clone(),
            });
        }
    }
    Ok(files)
}

/// `validate_child_graph_at` against the ambient source root.
pub(crate) fn validate_child_graph(path: &str) -> Result<Vec<String>, ChildGraphError> {
    validate_child_graph_at(&source_root(), path)
}

/// One file's contribution to a split-aware read: the repo-relative
/// file plus its text (full or production-stripped). Chunks of one
/// read come in declaration order (see
/// `declaration_order_files_at`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct Chunk {
    pub(crate) file: String,
    pub(crate) text: String,
}

impl Chunk {
    /// `(1-based line, text)` per line of this chunk. Lines address
    /// the chunk text: for unstripped chunks these are the file's
    /// physical lines; stripped production chunks removed lines, so
    /// their numbers are chunk-relative by construction.
    pub(crate) fn lines(&self) -> impl Iterator<Item = (usize, &str)> {
        self.text.lines().enumerate().map(|(i, l)| (i + 1, l))
    }
}

/// One parser-located item: free items, impl blocks and impl methods.
/// File-backed `mod x;` declarations are structural (no matchable
/// content) and never enumerated; inline modules are (their span
/// covers their contents). `ty` is set for impl blocks (the type)
/// and methods (their type). `body` is the item's inner text (block
/// statements, fields, members, or initializer); `line` is the
/// physical 1-based line of the item's start in `file`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct Item {
    pub(crate) name: String,
    pub(crate) kind: String,
    pub(crate) ty: Option<String>,
    pub(crate) file: String,
    pub(crate) line: usize,
    pub(crate) body: String,
}

/// Inner text of one item: block statements for functions, fields
/// for structs, members for impls, the value for consts/statics.
/// Like `item_body` but without attributes, signature or outer
/// delimiters: the search domain for positional guards. Zero or
/// several matches panic with a typed item-lookup error.
pub(crate) fn item_inner(path: &str, item: &str) -> &'static str {
    let parsed = spans::parse_item_path(item);
    let files = files_for(path);
    let loaded: Vec<(&str, &str)> = files
        .iter()
        .map(|file| (file.as_str(), file_text(file)))
        .collect();
    let (file, from, upto) = spans::one_item_inner_span(&loaded, path, item, &parsed);
    &file_text(&file)[from..upto]
}

/// Declaration text of one item: from its first token (attributes
/// excluded) to its inner text. Function signatures live here;
/// positional guards match them only through this span, never through
/// concatenated sections. Unique-or-typed-error like `item_inner`.
pub(crate) fn item_sig(path: &str, item: &str) -> &'static str {
    let parsed = spans::parse_item_path(item);
    let files = files_for(path);
    let loaded: Vec<(&str, &str)> = files
        .iter()
        .map(|file| (file.as_str(), file_text(file)))
        .collect();
    let (file, from, upto) = spans::one_item_sig_span(&loaded, path, item, &parsed);
    &file_text(&file)[from..upto]
}

/// Declaration-order index of one item among `items_in(path)`.
/// Unique-or-typed-error like `item_inner`.
pub(crate) fn item_index(path: &str, item: &str) -> usize {
    let parsed = spans::parse_item_path(item);
    let files = files_for(path);
    let loaded: Vec<(&str, &str)> = files
        .iter()
        .map(|file| (file.as_str(), file_text(file)))
        .collect();
    let (file, line, _, _) = spans::one_item_span(&loaded, path, item, &parsed);
    let wanted = spans::match_key(&parsed);
    items_in(path)
        .iter()
        .position(|found| {
            found.file == file
                && found.line == line
                && found.name == wanted.0
                && (wanted.1.is_empty() || found.kind == wanted.1)
                && found.ty == wanted.2
        })
        .expect("split_sources: unique match enumerates")
}

/// Every matchable item of `path` in declaration order (root first,
/// depth-first through the header chain).
pub(crate) fn items_in(path: &str) -> Vec<Item> {
    let files = declaration_order_files_at(&source_root(), path)
        .unwrap_or_else(|error| panic!("split_sources: child graph invalid: {error}"));
    let mut out = Vec::new();
    for file in &files {
        let text = file_text(file);
        for raw in spans::items_in_file(file, text) {
            out.push(Item {
                name: raw.name,
                kind: raw.kind.to_string(),
                ty: raw.ty,
                file: file.clone(),
                line: raw.line,
                body: text[raw.inner_from..raw.inner_upto].to_string(),
            });
        }
    }
    out
}

/// Every matchable item of the production view of `path`: test-gated
/// children and their descendants contribute nothing; each kept file
/// contributes the items of its production-stripped text. Lines
/// address the stripped chunk text (chunk-relative, like
/// `Chunk::lines`), not physical file lines.
pub(crate) fn production_items_in(path: &str) -> Vec<Item> {
    let mut out = Vec::new();
    for chunk in production_chunks(path) {
        for raw in spans::production_items_in_text(&chunk.file, &chunk.text) {
            out.push(Item {
                name: raw.name,
                kind: raw.kind.to_string(),
                ty: raw.ty,
                file: chunk.file.clone(),
                line: raw.line,
                body: chunk.text[raw.inner_from..raw.inner_upto].to_string(),
            });
        }
    }
    out
}

/// Join chunk texts with the same rule as `read` (a newline between
/// chunks that neither end nor start with one), preserving chunk
/// order.
pub(crate) fn join_chunk_texts(chunks: &[Chunk]) -> String {
    join_texts(
        &chunks
            .iter()
            .map(|chunk| chunk.text.clone())
            .collect::<Vec<_>>(),
    )
}

/// The validated files of `path` in declaration order: the root
/// first, then each file's children in the order their `mod`
/// declarations appear (depth-first). Declaration order is the
/// defined cross-file order for positional guards; path order is an
/// artifact of filenames.
pub(crate) fn declaration_order_files_at(
    root: &std::path::Path,
    path: &str,
) -> Result<Vec<String>, ChildGraphError> {
    let files = validate_child_graph_at(root, path)?;
    let pairs = scan::scan_dir_at(root, scan::scan_dir_of(path));
    let (_paths, parent_of) = scan::descendants_of(path, &pairs);
    let in_graph: HashSet<String> = files.iter().cloned().collect();
    let mut ordered: HashMap<String, Vec<String>> = HashMap::new();
    for file in &files {
        let text = std::fs::read_to_string(root.join(file))
            .map_err(|_| ChildGraphError::MissingFile { file: file.clone() })?;
        for decl in modmap::declared_children_in(file, &text)? {
            for target in decl.targets {
                if parent_of.get(&target).is_some_and(|p| p == file) && in_graph.contains(&target) {
                    ordered.entry(file.clone()).or_default().push(target);
                }
            }
        }
    }
    let mut out = Vec::new();
    let mut seen = HashSet::new();
    let mut stack = vec![path.to_string()];
    while let Some(current) = stack.pop() {
        if !seen.insert(current.clone()) {
            continue;
        }
        out.push(current.clone());
        if let Some(children) = ordered.get(&current) {
            for child in children.iter().rev() {
                stack.push(child.clone());
            }
        }
    }
    debug_assert_eq!(out.len(), files.len());
    Ok(out)
}

/// Full-text chunks of `path` under an explicit `root`, in
/// declaration order.
pub(crate) fn read_chunks_at(
    root: &std::path::Path,
    path: &str,
) -> Result<Vec<Chunk>, ChildGraphError> {
    let mut chunks = Vec::new();
    for file in declaration_order_files_at(root, path)? {
        let text = std::fs::read_to_string(root.join(&file))
            .map_err(|_| ChildGraphError::MissingFile { file: file.clone() })?;
        chunks.push(Chunk { file, text });
    }
    Ok(chunks)
}

/// Files of `files` excluded from production: a file is excluded
/// when any link of its header chain is declared `#[cfg(test)]` by
/// its direct parent (whole test subtrees, not just direct test
/// children). `classify` resolves one parent's child flag; the
/// caller chooses the cached or the freshly parsed loader, but the
/// exclusion walk itself is shared by every production reader.
/// Children missing from a validated graph panic typed (resolver
/// drift only; validation fails first on undeclared children).
fn production_excluded(
    path: &str,
    files: &[String],
    parent_of: &HashMap<String, String>,
    classify: &mut dyn FnMut(&str, &str) -> Option<bool>,
) -> HashSet<String> {
    debug_assert_eq!(files.first().map(String::as_str), Some(path));
    let mut cache: HashMap<(String, String), Option<bool>> = HashMap::new();
    let mut excluded = HashSet::new();
    for file in files.iter().skip(1) {
        let mut cursor = file.as_str();
        while cursor != path {
            let parent = parent_of
                .get(cursor)
                .expect("split_sources: broken split-from chain");
            let flag = *cache
                .entry((parent.clone(), cursor.to_string()))
                .or_insert_with(|| classify(parent, cursor));
            match flag {
                Some(true) => {
                    excluded.insert(file.clone());
                    break;
                }
                Some(false) => {}
                None => panic!(
                    "split_sources: child graph invalid: {}",
                    ChildGraphError::UndeclaredHeaderChild {
                        parent: parent.clone(),
                        child: cursor.to_string(),
                    }
                ),
            }
            cursor = parent;
        }
    }
    excluded
}

/// Production-stripped chunks of `path` under an explicit `root`,
/// in declaration order. Test-gated children and all their
/// descendants are excluded (not stripped): they are not production
/// code, mirroring `production`.
pub(crate) fn production_chunks_at(
    root: &std::path::Path,
    path: &str,
) -> Result<Vec<Chunk>, ChildGraphError> {
    let files = declaration_order_files_at(root, path)?;
    let pairs = scan::scan_dir_at(root, scan::scan_dir_of(path));
    let (_paths, parent_of) = scan::descendants_of(path, &pairs);
    let mut texts: HashMap<String, String> = HashMap::new();
    for file in &files {
        let text = std::fs::read_to_string(root.join(file))
            .map_err(|_| ChildGraphError::MissingFile { file: file.clone() })?;
        texts.insert(file.clone(), text);
    }
    let excluded = production_excluded(path, &files, &parent_of, &mut |parent, child| {
        let ast = syn::parse_file(&texts[parent])
            .unwrap_or_else(|error| panic!("split_sources: cannot parse {parent}: {error}"));
        modmap::child_test_flag_from_ast(parent, &ast, child)
    });
    let mut chunks = Vec::new();
    for file in &files {
        if excluded.contains(file) {
            continue;
        }
        chunks.push(Chunk {
            file: file.clone(),
            text: production_of_one(file, &texts[file]),
        });
    }
    Ok(chunks)
}

/// Full-text chunks of `path` in declaration order.
pub(crate) fn read_chunks(path: &str) -> Vec<Chunk> {
    read_chunks_at(&source_root(), path)
        .unwrap_or_else(|error| panic!("split_sources: child graph invalid: {error}"))
}

/// Production-stripped chunks of `path` in declaration order.
pub(crate) fn production_chunks(path: &str) -> Vec<Chunk> {
    production_chunks_at(&source_root(), path)
        .unwrap_or_else(|error| panic!("split_sources: child graph invalid: {error}"))
}

/// Full text of `path` concatenated in declaration order.
pub(crate) fn read_ordered(path: &str) -> String {
    join_chunk_texts(&read_chunks(path))
}

/// Production text of `path` concatenated in declaration order.
pub(crate) fn production_ordered(path: &str) -> String {
    join_chunk_texts(&production_chunks(path))
}

fn files_for(path: &str) -> Vec<String> {
    file_text(path);
    validate_child_graph(path)
        .unwrap_or_else(|error| panic!("split_sources: child graph invalid: {error}"))
}

/// Locate one item by path and return exactly its source span (attributes
/// through closing delimiter). Searches the root plus every file whose
/// header chain leads to it. Zero or several matches panic naming path,
/// item and match locations. Uses, `extern crate`, macro definitions,
/// trait declarations and associated consts/types never match (fail
/// closed as zero).
pub(crate) fn item_body(path: &str, item: &str) -> &'static str {
    let parsed = spans::parse_item_path(item);
    let files = files_for(path);
    let loaded: Vec<(&str, &str)> = files
        .iter()
        .map(|file| (file.as_str(), file_text(file)))
        .collect();
    let (file, _, from, upto) = spans::one_item_span(&loaded, path, item, &parsed);
    &file_text(&file)[from..upto]
}

fn join_texts(texts: &[String]) -> String {
    let mut out = String::new();
    for (index, text) in texts.iter().enumerate() {
        if index > 0 && !out.ends_with('\n') && !text.starts_with('\n') {
            out.push('\n');
        }
        out.push_str(text);
    }
    out
}

/// Strip file-backed test-module declarations: `#[cfg(test)]` plus
/// optional `#[path = ...]` lines, blank lines and full-line `//`
/// comments, through the closing `mod ...;`. Inline `mod ... { ... }`
/// blocks are left alone (the head cut handles them pre-split).
fn strip_file_backed_test_mods(text: &str) -> String {
    let lines: Vec<&str> = text.lines().collect();
    let mut out: Vec<&str> = Vec::with_capacity(lines.len());
    let mut index = 0;
    while index < lines.len() {
        let trimmed = lines[index].trim_start();
        if trimmed.starts_with("#[cfg(test)]") && trimmed.contains("mod ") && trimmed.ends_with(';')
        {
            index += 1;
            continue;
        }
        if trimmed == "#[cfg(test)]" {
            let mut cursor = index + 1;
            while cursor < lines.len() {
                let next = lines[cursor].trim();
                if next.is_empty() || next.starts_with("//") || next.starts_with("#[path") {
                    cursor += 1;
                } else {
                    break;
                }
            }
            if cursor < lines.len() {
                let decl = lines[cursor].trim_start();
                let is_mod = decl.starts_with("mod ")
                    || decl.starts_with("pub mod ")
                    || decl.starts_with("pub(crate) mod ")
                    || decl.starts_with("pub(super) mod ");
                if is_mod && decl.ends_with(';') {
                    index = cursor + 1;
                    continue;
                }
            }
        }
        out.push(lines[index]);
        index += 1;
    }
    let mut joined = out.join("\n");
    if text.ends_with('\n') && !joined.is_empty() {
        joined.push('\n');
    }
    joined
}

/// True when `text` still holds a file-backed test-module declaration
/// (same shapes `strip_file_backed_test_mods` removes).
fn has_file_backed_test_mod(text: &str) -> bool {
    let lines: Vec<&str> = text.lines().collect();
    let mut index = 0;
    while index < lines.len() {
        let trimmed = lines[index].trim_start();
        if trimmed.starts_with("#[cfg(test)]") && trimmed.contains("mod ") && trimmed.ends_with(';')
        {
            return true;
        }
        if trimmed == "#[cfg(test)]" {
            let mut cursor = index + 1;
            while cursor < lines.len() {
                let next = lines[cursor].trim();
                if next.is_empty() || next.starts_with("//") || next.starts_with("#[path") {
                    cursor += 1;
                } else {
                    break;
                }
            }
            if cursor < lines.len() {
                let decl = lines[cursor].trim_start();
                let is_mod = decl.starts_with("mod ")
                    || decl.starts_with("pub mod ")
                    || decl.starts_with("pub(crate) mod ")
                    || decl.starts_with("pub(super) mod ");
                if is_mod && decl.ends_with(';') {
                    return true;
                }
            }
        }
        index += 1;
    }
    false
}

/// Production head of one file's text: before the test-module marker with
/// file-backed test declarations stripped. No child closure, no graph
/// validation, no cache: for walks that already hold each file's text
/// (every file is visited, so children are covered individually) and for
/// in-memory texts. File-backed readers use [`production`] instead.
pub(crate) fn production_of_one(rel: &str, text: &str) -> String {
    let head = if let Some((head, _)) = text.split_once(MOD_TESTS_MARKER) {
        head
    } else if let Some((head, _)) = text.split_once(PUB_MOD_TESTS_MARKER) {
        head
    } else {
        text
    };
    let stripped = strip_file_backed_test_mods(head);
    if has_file_backed_test_mod(&stripped) {
        panic!("split_sources: {rel}: unstripped file-backed test module");
    }
    stripped
}

/// Read `path` (relative to the source root) plus its split children.
///
/// Returns `&'static str` (cached and leaked) so `include_str!(P)` becomes
/// `split_sources::read(Q)` with no other token changing.
pub(crate) fn read(path: &str) -> &'static str {
    let root = root_key();
    let key = (root.clone(), path.to_string());
    {
        let cached = cache().lock().expect("split_sources cache lock");
        if let Some(&text) = cached.reads.get(&key) {
            return text;
        }
    }
    let files = files_for(path);
    if files.len() == 1 {
        return file_text(path);
    }
    let texts: Vec<String> = files
        .iter()
        .map(|file| file_text(file).to_string())
        .collect();
    let joined = join_texts(&texts);
    let leaked: &'static str = Box::leak(joined.into_boxed_str());
    cache()
        .lock()
        .expect("split_sources cache lock")
        .reads
        .insert(key, leaked);
    leaked
}

/// Read `path` plus its production children, without test modules.
///
/// A descendant is excluded when any link of its header chain is declared
/// `#[cfg(test)]` by its direct parent (resolved structurally via `syn`,
/// never by filename); every other claimed child must be declared as a
/// production module or the call panics. Each kept file contributes its
/// head before the test-module marker with file-backed test declarations
/// stripped.
pub(crate) fn production(path: &str) -> &'static str {
    let root = root_key();
    let key = (root, path.to_string());
    {
        let cached = cache().lock().expect("split_sources cache lock");
        if let Some(&text) = cached.prods.get(&key) {
            return text;
        }
    }
    validate_child_graph(path)
        .unwrap_or_else(|error| panic!("split_sources: child graph invalid: {error}"));
    let (files, parent_of) =
        scan::descendants_of(path, &scan::scan_cached(scan::scan_dir_of(path)));
    let excluded = production_excluded(path, &files, &parent_of, &mut |parent, child| {
        let ast = syn::parse_file(file_text(parent))
            .unwrap_or_else(|error| panic!("split_sources: cannot parse {parent}: {error}"));
        modmap::child_test_flag_from_ast(parent, &ast, child)
    });
    let mut texts = vec![production_of_one(path, file_text(path))];
    for file in files.iter().skip(1) {
        if !excluded.contains(file) {
            texts.push(production_of_one(file, file_text(file)));
        }
    }
    let joined = join_texts(&texts);
    let leaked: &'static str = Box::leak(joined.into_boxed_str());
    cache()
        .lock()
        .expect("split_sources cache lock")
        .prods
        .insert(key, leaked);
    leaked
}

/// Absence anywhere in the run production closure: the only
/// whole-closure read a test may keep, so the item-read audit
/// allows it. Panics naming the needle when present.
pub(crate) fn assert_absent_in_run(needle: &str, what: &str) {
    assert!(
        !production("src/run.rs").contains(needle),
        "{what}: stray `{needle}` in run production text"
    );
}

/// Exact whole-closure count in the run production closure: the
/// only whole-closure count a test may keep. Panics naming the
/// needle and both counts on mismatch.
pub(crate) fn assert_count_in_run(needle: &str, expected: usize, what: &str) {
    let found = production("src/run.rs").matches(needle).count();
    assert_eq!(
        found, expected,
        "{what}: `{needle}` {found} times in run production text"
    );
}

#[cfg(test)]
pub(crate) fn item_inner_at(root: &std::path::Path, path: &str, item: &str) -> String {
    let parsed = spans::parse_item_path(item);
    let files = validate_child_graph_at(root, path)
        .unwrap_or_else(|error| panic!("split_sources: child graph invalid: {error}"));
    let loaded: Vec<(String, String)> = files
        .iter()
        .map(|file| (file.clone(), read_explicit_file(root, file)))
        .collect();
    let borrowed: Vec<(&str, &str)> = loaded
        .iter()
        .map(|pair| (pair.0.as_str(), pair.1.as_str()))
        .collect();
    let (file, from, upto) = spans::one_item_inner_span(&borrowed, path, item, &parsed);
    loaded
        .iter()
        .find(|pair| pair.0 == file)
        .expect("winner loaded")
        .1[from..upto]
        .to_string()
}

#[cfg(test)]
pub(crate) fn item_sig_at(root: &std::path::Path, path: &str, item: &str) -> String {
    let parsed = spans::parse_item_path(item);
    let files = validate_child_graph_at(root, path)
        .unwrap_or_else(|error| panic!("split_sources: child graph invalid: {error}"));
    let loaded: Vec<(String, String)> = files
        .iter()
        .map(|file| (file.clone(), read_explicit_file(root, file)))
        .collect();
    let borrowed: Vec<(&str, &str)> = loaded
        .iter()
        .map(|pair| (pair.0.as_str(), pair.1.as_str()))
        .collect();
    let (file, from, upto) = spans::one_item_sig_span(&borrowed, path, item, &parsed);
    loaded
        .iter()
        .find(|pair| pair.0 == file)
        .expect("winner loaded")
        .1[from..upto]
        .to_string()
}

#[cfg(test)]
pub(crate) fn item_index_at(root: &std::path::Path, path: &str, item: &str) -> usize {
    let parsed = spans::parse_item_path(item);
    let files = validate_child_graph_at(root, path)
        .unwrap_or_else(|error| panic!("split_sources: child graph invalid: {error}"));
    let loaded: Vec<(String, String)> = files
        .iter()
        .map(|file| (file.clone(), read_explicit_file(root, file)))
        .collect();
    let borrowed: Vec<(&str, &str)> = loaded
        .iter()
        .map(|pair| (pair.0.as_str(), pair.1.as_str()))
        .collect();
    let (file, line, _, _) = spans::one_item_span(&borrowed, path, item, &parsed);
    let wanted = spans::match_key(&parsed);
    items_in_at(root, path)
        .iter()
        .position(|found| {
            found.file == file
                && found.line == line
                && found.name == wanted.0
                && (wanted.1.is_empty() || found.kind == wanted.1)
                && found.ty == wanted.2
        })
        .expect("split_sources: unique match enumerates")
}

#[cfg(test)]
pub(crate) fn items_in_at(root: &std::path::Path, path: &str) -> Vec<Item> {
    let files = declaration_order_files_at(root, path)
        .unwrap_or_else(|error| panic!("split_sources: child graph invalid: {error}"));
    let mut out = Vec::new();
    for file in &files {
        let text = read_explicit_file(root, file);
        for raw in spans::items_in_file(file, &text) {
            out.push(Item {
                name: raw.name,
                kind: raw.kind.to_string(),
                ty: raw.ty,
                file: file.clone(),
                line: raw.line,
                body: text[raw.inner_from..raw.inner_upto].to_string(),
            });
        }
    }
    out
}

#[cfg(test)]
pub(crate) fn production_items_in_at(root: &std::path::Path, path: &str) -> Vec<Item> {
    let chunks = production_chunks_at(root, path)
        .unwrap_or_else(|error| panic!("split_sources: child graph invalid: {error}"));
    let mut out = Vec::new();
    for chunk in &chunks {
        for raw in spans::production_items_in_text(&chunk.file, &chunk.text) {
            out.push(Item {
                name: raw.name,
                kind: raw.kind.to_string(),
                ty: raw.ty,
                file: chunk.file.clone(),
                line: raw.line,
                body: chunk.text[raw.inner_from..raw.inner_upto].to_string(),
            });
        }
    }
    out
}

#[cfg(test)]
pub(crate) fn production_ordered_at(root: &std::path::Path, path: &str) -> String {
    join_chunk_texts(
        &production_chunks_at(root, path)
            .unwrap_or_else(|error| panic!("split_sources: child graph invalid: {error}")),
    )
}

/// Read one repo-relative file under an explicit root (fixture loader).
#[cfg(test)]
pub(crate) fn read_explicit_file(root: &std::path::Path, rel: &str) -> String {
    std::fs::read_to_string(root.join(rel))
        .unwrap_or_else(|error| panic!("split_sources: missing file {rel}: {error}"))
}

#[cfg(test)]
mod testkit {
    //! Test-only explicit-root mirrors of the public helpers. They take
    //! the source root as a parameter and keep no global state, so
    //! fake-root tests never touch `P11SCOPE_SOURCE_ROOT` and run fully
    //! parallel-safe. They share all pure cores (`descendants_of`,
    //! `scan_dir_at`, `one_item_span`, `child_test_flag_from_ast`,
    //! `production_of_one`) with the cached public wrappers.
    use super::{join_texts, modmap, production_of_one, scan, spans};

    pub(super) fn read_file_at(root: &std::path::Path, rel: &str) -> String {
        std::fs::read_to_string(root.join(rel))
            .unwrap_or_else(|error| panic!("split_sources: missing file {rel}: {error}"))
    }

    pub(super) fn read_at(root: &std::path::Path, path: &str) -> String {
        let files = super::validate_child_graph_at(root, path)
            .unwrap_or_else(|error| panic!("split_sources: child graph invalid: {error}"));
        let texts: Vec<String> = files.iter().map(|file| read_file_at(root, file)).collect();
        join_texts(&texts)
    }

    pub(super) fn production_at(root: &std::path::Path, path: &str) -> String {
        let files = super::validate_child_graph_at(root, path)
            .unwrap_or_else(|error| panic!("split_sources: child graph invalid: {error}"));
        let pairs = scan::scan_dir_at(root, scan::scan_dir_of(path));
        let (_paths, parent_of) = scan::descendants_of(path, &pairs);
        let excluded =
            super::production_excluded(path, &files, &parent_of, &mut |parent, child| {
                let text = read_file_at(root, parent);
                let ast = syn::parse_file(&text).unwrap_or_else(|error| {
                    panic!("split_sources: cannot parse {parent}: {error}")
                });
                modmap::child_test_flag_from_ast(parent, &ast, child)
            });
        let mut texts = vec![production_of_one(path, &read_file_at(root, path))];
        for file in files.iter().skip(1) {
            if !excluded.contains(file) {
                texts.push(production_of_one(file, &read_file_at(root, file)));
            }
        }
        join_texts(&texts)
    }

    pub(super) fn item_body_at(root: &std::path::Path, path: &str, item: &str) -> String {
        let parsed = spans::parse_item_path(item);
        let files = super::validate_child_graph_at(root, path)
            .unwrap_or_else(|error| panic!("split_sources: child graph invalid: {error}"));
        let loaded: Vec<(String, String)> = files
            .iter()
            .map(|file| (file.clone(), read_file_at(root, file)))
            .collect();
        let borrowed: Vec<(&str, &str)> = loaded
            .iter()
            .map(|pair| (pair.0.as_str(), pair.1.as_str()))
            .collect();
        let (file, _, from, upto) = spans::one_item_span(&borrowed, path, item, &parsed);
        loaded
            .iter()
            .find(|pair| pair.0 == file)
            .expect("winner loaded")
            .1[from..upto]
            .to_string()
    }

    pub(super) use super::{
        item_index_at, item_inner_at, item_sig_at, items_in_at, production_items_in_at,
        production_ordered_at,
    };

    pub(super) fn write(dir: &tempfile::TempDir, rel: &str, text: &str) {
        let path = dir.path().join(rel);
        if let Some(parent) = path.parent() {
            std::fs::create_dir_all(parent).expect("fake dirs");
        }
        std::fs::write(&path, text).expect("fake file");
    }

    /// A split child fixture: realistic three-line header naming `parent`.
    pub(super) fn child(parent: &str, body: &str) -> String {
        format!(
            "//! SPDX-License-Identifier: GPL-3.0-or-later\n//! SPDX-FileCopyrightText: test\n//! split-from: {parent}\n{body}"
        )
    }
}

#[cfg(test)]
mod tests {
    use super::testkit::*;
    use super::*;

    #[test]
    fn production_excludes_tests_out_child() {
        let dir = tempfile::tempdir().expect("fake root");
        write(
            &dir,
            "src/foo.rs",
            "fn production_one() {}\n\nmod production_part;\n\n#[cfg(test)]\n#[path = \"foo/tests.rs\"]\nmod tests;\n",
        );
        write(
            &dir,
            "src/foo/production_part.rs",
            &child("src/foo.rs", "fn production_two() {}\n"),
        );
        write(
            &dir,
            "src/foo/tests.rs",
            &child(
                "src/foo.rs",
                "use super::*;\n\n#[test]\nfn test_only() {}\n",
            ),
        );
        let prod = production_at(dir.path(), "src/foo.rs");
        assert!(prod.contains("fn production_one() {}"), "{prod:?}");
        assert!(prod.contains("fn production_two() {}"), "{prod:?}");
        assert!(!prod.contains("test_only"), "{prod:?}");
        assert!(!prod.contains("use super::*;"), "{prod:?}");
        let full = read_at(dir.path(), "src/foo.rs");
        assert!(full.contains("test_only"), "{full:?}");
    }

    /// The M1.1b subdir form: a plain `#[cfg(test)] mod tests;`
    /// declaration with the body in the stem subdirectory. Production
    /// keeps the root's own markers and drops the moved child bytes;
    /// the full read keeps both. Converted guards rely on this shape.
    #[test]
    fn production_excludes_plain_subdir_tests_child() {
        let dir = tempfile::tempdir().expect("fake root");
        write(
            &dir,
            "src/foo.rs",
            "fn production_target() {}\n\n#[cfg(test)]\nmod tests;\n",
        );
        write(
            &dir,
            "src/foo/tests.rs",
            &child(
                "src/foo.rs",
                "use super::*;\n\n#[test]\nfn moved_decoy() {}\n",
            ),
        );
        let prod = production_at(dir.path(), "src/foo.rs");
        assert!(prod.contains("fn production_target() {}"), "{prod:?}");
        assert!(!prod.contains("moved_decoy"), "{prod:?}");
        assert!(!prod.contains("mod tests;"), "{prod:?}");
        let full = read_at(dir.path(), "src/foo.rs");
        assert!(full.contains("fn production_target() {}"), "{full:?}");
        assert!(full.contains("moved_decoy"), "{full:?}");
    }

    #[test]
    #[should_panic(expected = "has no module declaration")]
    fn production_undeclared_child_panics() {
        let dir = tempfile::tempdir().expect("fake root");
        write(&dir, "src/foo.rs", "fn production_one() {}\n");
        write(
            &dir,
            "src/foo/orphan.rs",
            &child("src/foo.rs", "fn orphan() {}\n"),
        );
        let _ = production_at(dir.path(), "src/foo.rs");
    }

    #[test]
    #[should_panic(expected = "ambiguous cfg")]
    fn production_ambiguous_cfg_panics() {
        let dir = tempfile::tempdir().expect("fake root");
        write(
            &dir,
            "src/foo.rs",
            "#[cfg(all(test, feature = \"x\"))]\n#[path = \"foo/maybe.rs\"]\nmod maybe;\n",
        );
        write(
            &dir,
            "src/foo/maybe.rs",
            &child("src/foo.rs", "fn maybe() {}\n"),
        );
        let _ = production_at(dir.path(), "src/foo.rs");
    }

    #[test]
    fn production_skips_compound_gated_unclaimed_sibling() {
        // Only the queried declaration is judged: an exotic gate on a
        // module no split child claims (the attach.rs image_bank_proof
        // shape) must not break the split closure.
        let dir = tempfile::tempdir().expect("fake root");
        write(
            &dir,
            "src/foo.rs",
            "fn production_one() {}\n\n#[cfg(all(test, feature = \"x\"))]\nmod gated;\n\nmod part;\n\n#[cfg(test)]\nmod tests;\n",
        );
        write(&dir, "src/foo/gated.rs", "fn gated() {}\n");
        write(
            &dir,
            "src/foo/part.rs",
            &child("src/foo.rs", "fn production_two() {}\n"),
        );
        write(
            &dir,
            "src/foo/tests.rs",
            &child("src/foo.rs", "#[test]\nfn t() {}\n"),
        );
        let text = production_at(dir.path(), "src/foo.rs");
        assert!(text.contains("production_one"));
        assert!(text.contains("production_two"));
        assert!(!text.contains("fn t()"));
    }

    #[test]
    fn production_excludes_one_line_mover_child() {
        // The mover's canonical one-line tests-out declaration (plan
        // 3.4): attributes and `mod` on a single line.
        let dir = tempfile::tempdir().expect("fake root");
        write(
            &dir,
            "src/foo.rs",
            "fn production_one() {}\n\nmod production_part;\n\n#[cfg(test)] #[path = \"foo/tests.rs\"] mod tests;\n",
        );
        write(
            &dir,
            "src/foo/production_part.rs",
            &child("src/foo.rs", "fn production_two() {}\n"),
        );
        write(
            &dir,
            "src/foo/tests.rs",
            &child(
                "src/foo.rs",
                "use super::*;\n\n#[test]\nfn test_only() {}\n",
            ),
        );
        let prod = production_at(dir.path(), "src/foo.rs");
        assert!(prod.contains("fn production_one() {}"), "{prod:?}");
        assert!(prod.contains("fn production_two() {}"), "{prod:?}");
        assert!(!prod.contains("test_only"), "{prod:?}");
        assert!(!prod.contains("use super::*;"), "{prod:?}");
        assert!(!prod.contains("mod tests;"), "{prod:?}");
    }

    #[test]
    fn production_excludes_deep_test_grandchild() {
        let dir = tempfile::tempdir().expect("fake root");
        write(&dir, "src/foo.rs", "mod part;\n");
        write(
            &dir,
            "src/foo/part.rs",
            &child(
                "src/foo.rs",
                "fn part() {}\n\n#[cfg(test)]\nmod part_tests;\n",
            ),
        );
        write(
            &dir,
            "src/foo/part/part_tests.rs",
            &child("src/foo/part.rs", "#[test]\nfn deep_test() {}\n"),
        );
        let prod = production_at(dir.path(), "src/foo.rs");
        assert!(prod.contains("fn part() {}"), "{prod:?}");
        assert!(!prod.contains("deep_test"), "{prod:?}");
        assert!(
            read_at(dir.path(), "src/foo.rs").contains("deep_test"),
            "{prod:?}"
        );
    }

    #[test]
    fn real_tree_headers_are_declared() {
        // Every parent header in the real tree names an existing file
        // that its parent declares (vacuous before the first split;
        // guards every split after it).
        let root = std::path::PathBuf::from(env!("CARGO_MANIFEST_DIR"));
        for (file, parent) in scan::scan_dir_at(&root, "") {
            let text = read_file_at(&root, &parent);
            let ast = syn::parse_file(&text)
                .unwrap_or_else(|error| panic!("split_sources: cannot parse {parent}: {error}"));
            let declared = modmap::child_paths_from_ast(&parent, &ast);
            assert!(
                declared.contains(&file),
                "split_sources: {file} claims {parent}, which does not declare it"
            );
        }
    }

    #[test]
    fn validate_accepts_a_declared_graph() {
        let dir = tempfile::tempdir().expect("fake root");
        write(&dir, "src/foo.rs", "mod part;\nfn root() {}\n");
        write(
            &dir,
            "src/foo/part.rs",
            &child("src/foo.rs", "fn part() {}\n"),
        );
        assert_eq!(
            validate_child_graph_at(dir.path(), "src/foo.rs"),
            Ok(vec![
                "src/foo.rs".to_string(),
                "src/foo/part.rs".to_string(),
            ])
        );
    }

    #[test]
    fn validate_rejects_an_undeclared_header_child() {
        let dir = tempfile::tempdir().expect("fake root");
        write(&dir, "src/foo.rs", "fn root() {}\n");
        write(
            &dir,
            "src/foo/orphan.rs",
            &child("src/foo.rs", "fn orphan() {}\n"),
        );
        assert_eq!(
            validate_child_graph_at(dir.path(), "src/foo.rs"),
            Err(ChildGraphError::UndeclaredHeaderChild {
                parent: "src/foo.rs".to_string(),
                child: "src/foo/orphan.rs".to_string(),
            })
        );
    }

    #[test]
    fn validate_rejects_a_declared_but_missing_child() {
        let dir = tempfile::tempdir().expect("fake root");
        write(&dir, "src/foo.rs", "mod missing;\nfn root() {}\n");
        assert_eq!(
            validate_child_graph_at(dir.path(), "src/foo.rs"),
            Err(ChildGraphError::MissingDeclaredChild {
                parent: "src/foo.rs".to_string(),
                name: "missing".to_string(),
            })
        );
    }

    #[test]
    fn validate_rejects_an_unresolvable_path() {
        let dir = tempfile::tempdir().expect("fake root");
        write(
            &dir,
            "src/foo.rs",
            "#[path = \"foo/nowhere.rs\"]\nmod lost;\nfn root() {}\n",
        );
        assert_eq!(
            validate_child_graph_at(dir.path(), "src/foo.rs"),
            Err(ChildGraphError::UnresolvablePath {
                parent: "src/foo.rs".to_string(),
                name: "lost".to_string(),
                target: "src/foo/nowhere.rs".to_string(),
            })
        );
    }

    #[test]
    fn validate_rejects_a_doubled_path() {
        let dir = tempfile::tempdir().expect("fake root");
        write(
            &dir,
            "src/foo.rs",
            "#[path = \"foo/a.rs\"]\n#[path = \"foo/b.rs\"]\nmod two;\nfn root() {}\n",
        );
        assert!(matches!(
            validate_child_graph_at(dir.path(), "src/foo.rs"),
            Err(ChildGraphError::UnresolvablePath { .. })
        ));
    }

    #[test]
    fn validate_ignores_configurations_for_existence() {
        // An exotic gate still needs its file to exist, and existence
        // is all validation asks: classification stays with production.
        let dir = tempfile::tempdir().expect("fake root");
        write(
            &dir,
            "src/foo.rs",
            "#[cfg(all(test, feature = \"x\"))]\nmod gated;\nfn root() {}\n",
        );
        write(
            &dir,
            "src/foo/gated.rs",
            &child("src/foo.rs", "fn gated() {}\n"),
        );
        assert!(validate_child_graph_at(dir.path(), "src/foo.rs").is_ok());
    }

    #[test]
    fn validate_reports_a_missing_root() {
        let dir = tempfile::tempdir().expect("fake root");
        assert_eq!(
            validate_child_graph_at(dir.path(), "src/nope.rs"),
            Err(ChildGraphError::MissingFile {
                file: "src/nope.rs".to_string(),
            })
        );
    }

    /// Adversarial split: `b_part` is declared before `a_part` but
    /// sorts after it, so declaration order and path order disagree.
    fn ordered_fixture(dir: &tempfile::TempDir) {
        write(
            dir,
            "src/foo.rs",
            "mod b_part;\nmod a_part;\nfn root() {}\n",
        );
        write(
            dir,
            "src/foo/b_part.rs",
            &child("src/foo.rs", "fn first() {}\n"),
        );
        write(
            dir,
            "src/foo/a_part.rs",
            &child("src/foo.rs", "fn second() {}\n"),
        );
    }

    #[test]
    fn declaration_order_follows_mod_declarations() {
        let dir = tempfile::tempdir().expect("fake root");
        ordered_fixture(&dir);
        assert_eq!(
            declaration_order_files_at(dir.path(), "src/foo.rs"),
            Ok(vec![
                "src/foo.rs".to_string(),
                "src/foo/b_part.rs".to_string(),
                "src/foo/a_part.rs".to_string(),
            ])
        );
    }

    #[test]
    fn ordered_text_differs_from_path_text_only_by_order() {
        let dir = tempfile::tempdir().expect("fake root");
        ordered_fixture(&dir);
        let chunks = read_chunks_at(dir.path(), "src/foo.rs").expect("valid graph");
        assert_eq!(
            chunks.iter().map(|c| c.file.as_str()).collect::<Vec<_>>(),
            vec!["src/foo.rs", "src/foo/b_part.rs", "src/foo/a_part.rs"]
        );
        let ordered = join_chunk_texts(&chunks);
        assert!(ordered.find("fn first()").unwrap() < ordered.find("fn second()").unwrap());
        let mut ordered_lines: Vec<&str> = ordered.lines().collect();
        ordered_lines.sort_unstable();
        let path_text = read_at(dir.path(), "src/foo.rs");
        let mut path_lines: Vec<&str> = path_text.lines().collect();
        path_lines.sort_unstable();
        assert_eq!(ordered_lines, path_lines);
    }

    #[test]
    fn chunk_lines_address_chunk_text() {
        let dir = tempfile::tempdir().expect("fake root");
        ordered_fixture(&dir);
        let chunks = read_chunks_at(dir.path(), "src/foo.rs").expect("valid graph");
        let child = chunks
            .iter()
            .find(|c| c.file == "src/foo/b_part.rs")
            .expect("b_part chunk");
        let numbered: Vec<(usize, &str)> = child.lines().collect();
        assert_eq!(
            numbered[0],
            (1, "//! SPDX-License-Identifier: GPL-3.0-or-later")
        );
        assert!(
            numbered
                .iter()
                .any(|(n, l)| *n == 4 && *l == "fn first() {}")
        );
    }

    #[test]
    fn chunks_agree_with_mirrors_up_to_order() {
        let dir = tempfile::tempdir().expect("fake root");
        ordered_fixture(&dir);
        let mut chunks = read_chunks_at(dir.path(), "src/foo.rs").expect("valid graph");
        chunks[1..].sort_by(|a, b| a.file.cmp(&b.file));
        assert_eq!(join_chunk_texts(&chunks), read_at(dir.path(), "src/foo.rs"));
    }

    #[test]
    fn production_chunks_strip_test_children() {
        let dir = tempfile::tempdir().expect("fake root");
        write(
            &dir,
            "src/foo.rs",
            "mod part;\n#[cfg(test)]\n#[path = \"foo/tests.rs\"]\nmod tests;\nfn root() {}\n",
        );
        write(
            &dir,
            "src/foo/part.rs",
            &child("src/foo.rs", "fn part() {}\n"),
        );
        write(
            &dir,
            "src/foo/tests.rs",
            &child("src/foo.rs", "#[test]\nfn t() {}\n"),
        );
        let chunks = production_chunks_at(dir.path(), "src/foo.rs").expect("valid graph");
        assert_eq!(
            chunks.iter().map(|c| c.file.as_str()).collect::<Vec<_>>(),
            vec!["src/foo.rs", "src/foo/part.rs"]
        );
        assert!(!join_chunk_texts(&chunks).contains("fn t()"));
    }

    /// A test-gated child with a production-looking grandchild: the
    /// grandchild's own declaration is not `#[cfg(test)]`, so only an
    /// ancestor walk excludes it.
    fn grandchild_fixture(dir: &tempfile::TempDir) {
        write(
            dir,
            "src/foo.rs",
            "mod part;\nfn root() {}\n#[cfg(test)]\n#[path = \"foo/tests.rs\"]\nmod tests;\n",
        );
        write(
            dir,
            "src/foo/part.rs",
            &child("src/foo.rs", "fn part() {}\n"),
        );
        write(
            dir,
            "src/foo/tests.rs",
            &child("src/foo.rs", "mod helper;\n#[test]\nfn t() {}\n"),
        );
        write(
            dir,
            "src/foo/tests/helper.rs",
            &child("src/foo/tests.rs", "fn deep() {}\n"),
        );
    }

    #[test]
    fn production_chunks_at_excludes_test_grandchild() {
        let dir = tempfile::tempdir().expect("fake root");
        grandchild_fixture(&dir);
        let chunks = production_chunks_at(dir.path(), "src/foo.rs").expect("valid graph");
        assert_eq!(
            chunks.iter().map(|c| c.file.as_str()).collect::<Vec<_>>(),
            vec!["src/foo.rs", "src/foo/part.rs"]
        );
        let joined = join_chunk_texts(&chunks);
        assert!(!joined.contains("fn t()"), "{joined:?}");
        assert!(!joined.contains("fn deep()"), "{joined:?}");
    }

    #[test]
    fn production_ordered_at_excludes_test_grandchild() {
        let dir = tempfile::tempdir().expect("fake root");
        grandchild_fixture(&dir);
        let ordered = production_ordered_at(dir.path(), "src/foo.rs");
        assert!(!ordered.contains("fn t()"), "{ordered:?}");
        assert!(!ordered.contains("fn deep()"), "{ordered:?}");
        assert!(ordered.contains("fn part()"), "{ordered:?}");
    }

    #[test]
    #[should_panic(expected = "child graph invalid: undeclared_child:")]
    fn production_at_undeclared_child_is_typed() {
        let dir = tempfile::tempdir().expect("fake root");
        write(&dir, "src/foo.rs", "fn root() {}\n");
        write(
            &dir,
            "src/foo/orphan.rs",
            &child("src/foo.rs", "fn orphan() {}\n"),
        );
        let _ = production_at(dir.path(), "src/foo.rs");
    }

    #[test]
    #[should_panic(expected = "child graph invalid: unresolvable_path:")]
    fn production_at_unresolvable_path_is_typed() {
        let dir = tempfile::tempdir().expect("fake root");
        write(
            &dir,
            "src/foo.rs",
            "#[path = \"foo/nowhere.rs\"]\nmod lost;\nfn root() {}\n",
        );
        let _ = production_at(dir.path(), "src/foo.rs");
    }

    #[test]
    #[should_panic(expected = "child graph invalid: undeclared_child:")]
    fn read_at_validates_the_child_graph() {
        let dir = tempfile::tempdir().expect("fake root");
        write(&dir, "src/foo.rs", "fn root() {}\n");
        write(
            &dir,
            "src/foo/orphan.rs",
            &child("src/foo.rs", "fn orphan() {}\n"),
        );
        let _ = read_at(dir.path(), "src/foo.rs");
    }

    #[test]
    #[should_panic(expected = "child graph invalid: undeclared_child:")]
    fn item_body_at_validates_the_child_graph() {
        let dir = tempfile::tempdir().expect("fake root");
        write(&dir, "src/foo.rs", "fn root() {}\n");
        write(
            &dir,
            "src/foo/orphan.rs",
            &child("src/foo.rs", "fn orphan() {}\n"),
        );
        let _ = item_body_at(dir.path(), "src/foo.rs", "root");
    }

    #[test]
    fn explicit_root_mirrors_agree_with_cached_wrappers() {
        // The test-only explicit-root mirrors share the reader core
        // with the cached public wrappers: same root, same text.
        let root = std::path::PathBuf::from(env!("CARGO_MANIFEST_DIR"));
        assert_eq!(
            read_at(&root, "src/doctor.rs"),
            read("src/doctor.rs").to_string()
        );
        assert_eq!(
            production_at(&root, "src/doctor.rs"),
            production("src/doctor.rs").to_string()
        );
        assert_eq!(
            item_body_at(&root, "src/doctor.rs", "capability_tier"),
            item_body("src/doctor.rs", "capability_tier").to_string()
        );
    }

    /// True for the reader module itself, the only home a raw production
    /// cut may have: the reader owns the test-module markers (as named
    /// constants) and implements the cut every other guard must call.
    fn manual_cut_allowlisted(rel: &str) -> bool {
        rel == "src/test_support/split_sources.rs"
            || rel.starts_with("src/test_support/split_sources/")
    }

    /// Replace string literals, char literals and `//` comments with
    /// spaces (length- and line-preserving), so the verb search below
    /// never fires inside them.
    fn blank_strings_and_line_comments(text: &str) -> String {
        let out = text.to_owned();
        let bytes = text.as_bytes();
        // (start, one-past-end) spans to blank; computed on the
        // original so overlapping quotes never shift offsets.
        let mut spans: Vec<(usize, usize)> = Vec::new();
        let mut index = 0;
        while index < bytes.len() {
            let rest = &bytes[index..];
            if rest.starts_with(b"//") {
                let end = rest
                    .iter()
                    .position(|byte| *byte == b'\n')
                    .map_or(bytes.len(), |offset| index + offset);
                spans.push((index, end));
                index = end;
            } else if rest[0] == b'\'' {
                // A char literal or a lifetime: blank the quote and
                // the single scalar value (or escape sequence) that
                // follows, plus a closing quote when present. Every
                // step lands on a char boundary (a multi-byte char
                // like 'é' blanks whole), so the rebuild stays valid
                // UTF-8; a fixed byte count would split the char.
                let mut end = index + 1;
                if end < bytes.len() && bytes[end] == b'\\' {
                    end += 1;
                    if end + 1 < bytes.len() && bytes[end] == b'u' && bytes[end + 1] == b'{' {
                        // \u{...}: run to the closing brace.
                        end += 2;
                        while end < bytes.len() && bytes[end] != b'}' {
                            end += 1;
                        }
                        end = (end + 1).min(bytes.len());
                    } else if end < bytes.len() && bytes[end] == b'x' {
                        // \xHH: backslash, x, two hex digits.
                        end = (end + 3).min(bytes.len());
                    } else if end < bytes.len() {
                        // Any other escape: one scalar value.
                        end += scalar_len(bytes[end]);
                        end = end.min(bytes.len());
                    }
                } else if end < bytes.len() {
                    // Plain char or lifetime name: one scalar value.
                    end += scalar_len(bytes[end]);
                    end = end.min(bytes.len());
                }
                if end < bytes.len() && bytes[end] == b'\'' {
                    end += 1;
                }
                spans.push((index, end));
                index = end;
            } else if rest[0] == b'"'
                || (rest[0] == b'r' && matches!(rest.get(1), Some(b'"') | Some(b'#')))
            {
                let raw = rest[0] == b'r';
                let hashes = if raw {
                    rest[1..].iter().take_while(|byte| **byte == b'#').count()
                } else {
                    0
                };
                let mut end = index + usize::from(raw) + hashes + 1;
                if raw {
                    while end < bytes.len() {
                        if bytes[end] == b'"'
                            && bytes[end + 1..]
                                .iter()
                                .take(hashes)
                                .all(|byte| *byte == b'#')
                        {
                            end += 1 + hashes;
                            break;
                        }
                        end += 1;
                    }
                } else {
                    let mut escaped = false;
                    while end < bytes.len() {
                        if escaped {
                            escaped = false;
                        } else if bytes[end] == b'\\' {
                            escaped = true;
                        } else if bytes[end] == b'"' {
                            end += 1;
                            break;
                        }
                        end += 1;
                    }
                }
                spans.push((index, end.min(bytes.len())));
                index = end.min(bytes.len());
            } else {
                index += 1;
            }
        }
        // Spaces only, never touching newlines: every byte stays ASCII,
        // so UTF-8 is preserved and the rebuild cannot fail.
        let mut bytes = out.into_bytes();
        for (start, end) in spans {
            for byte in &mut bytes[start..end] {
                if *byte != b'\n' {
                    *byte = b' ';
                }
            }
        }
        String::from_utf8(bytes).expect("spaces preserve UTF-8")
    }

    /// Width in bytes of the scalar value starting at lead byte `lead`:
    /// 1 for ASCII and stray continuations. The scanner only lands
    /// mid-char on Unicode identifiers, where no span ever starts (every
    /// branch fires on an ASCII byte), so the exact width there is
    /// harmless; on a boundary the lead byte gives the true width.
    fn scalar_len(lead: u8) -> usize {
        if lead < 0xC0 {
            1
        } else if lead < 0xE0 {
            2
        } else if lead < 0xF0 {
            3
        } else {
            4
        }
    }

    /// Byte offset of the `(` opening `verb` at `at` (ASCII whitespace
    /// allowed between), or [`None`] when the occurrence is not a call.
    fn verb_paren(blanked: &str, at: usize, verb: &str) -> Option<usize> {
        let mut cursor = at + verb.len();
        while blanked.as_bytes().get(cursor) == Some(&b' ') {
            cursor += 1;
        }
        (blanked.as_bytes().get(cursor) == Some(&b'(')).then_some(cursor)
    }

    /// One-past-end offset of the parenthesised extent opened at `open`
    /// (nesting-aware, quote-aware), or [`None`] when unbalanced.
    fn paren_end(text: &str, open: usize) -> Option<usize> {
        let bytes = text.as_bytes();
        let mut depth = 0usize;
        let mut index = open;
        while index < bytes.len() {
            match bytes[index] {
                b'(' => depth += 1,
                b')' => {
                    depth -= 1;
                    if depth == 0 {
                        return Some(index + 1);
                    }
                }
                b'"' => {
                    index += 1;
                    let mut escaped = false;
                    while index < bytes.len() {
                        if escaped {
                            escaped = false;
                        } else if bytes[index] == b'\\' {
                            escaped = true;
                        } else if bytes[index] == b'"' {
                            break;
                        }
                        index += 1;
                    }
                }
                _ => {}
            }
            index += 1;
        }
        None
    }

    /// True when `line` (already comment-free) holds a test-module marker
    /// literal: a string literal naming `mod tests` (every inline and
    /// file-backed shape), or the split-era `#[cfg(test)]` + `#[path]`
    /// pair that locates a file-backed declaration. A bare
    /// `#[cfg(test)]` (a fenced function or item, not a module cut)
    /// never matches.
    fn marker_literal_on(line: &str) -> bool {
        line.contains('"')
            && (line.contains("mod tests")
                || (line.contains("#[cfg(test)]") && line.contains("#[path")))
    }

    /// 1-based lines holding a manual production cut: a `split_once(`/`.find(`
    /// call whose argument list names a test-module marker, either as a
    /// string literal, as one of the reader's marker constants, or (for
    /// identifier arguments, the prearm/scan shapes) with such a literal
    /// within 5 lines above. Comment-only matches never count. Shapes
    /// outside the verbs (`split`, `replace`, `contains`, `position`) and
    /// markers threaded farther than 5 lines are out of scope by design;
    /// the census grep in the class-closure report remains their backstop.
    fn manual_cut_lines(text: &str) -> Vec<usize> {
        let blanked = blank_strings_and_line_comments(text);
        let lines: Vec<&str> = text.lines().collect();
        // Line-start offsets for byte→line mapping.
        let mut starts = vec![0usize];
        for (offset, byte) in text.bytes().enumerate() {
            if byte == b'\n' {
                starts.push(offset + 1);
            }
        }
        let line_of = |offset: usize| -> usize {
            starts
                .iter()
                .rposition(|start| *start <= offset)
                .unwrap_or(0)
                + 1
        };
        let mut hits = Vec::new();
        for verb in ["split_once", "find"] {
            let mut from = 0;
            while let Some(found) = blanked[from..].find(verb) {
                let at = from + found;
                from = at + verb.len();
                // Part of a longer identifier (`rfind`, `find_map`)? The
                // paren check below already rejects `find_map`; `rfind`
                // needs the explicit guard.
                if at > 0 {
                    let prev = blanked.as_bytes()[at - 1];
                    if prev.is_ascii_alphanumeric() || prev == b'_' {
                        continue;
                    }
                }
                let Some(open) = verb_paren(&blanked, at, verb) else {
                    continue;
                };
                let Some(end) = paren_end(text, open) else {
                    continue;
                };
                let extent = &text[open..end];
                let literal_hit = marker_literal_on(extent);
                let const_hit = extent
                    .split(|char: char| !(char.is_ascii_alphanumeric() || char == '_'))
                    .any(|token| token == "MOD_TESTS_MARKER" || token == "PUB_MOD_TESTS_MARKER");
                if literal_hit || const_hit {
                    hits.push(line_of(at));
                    continue;
                }
                // Identifier arguments: a marker literal nearby above.
                if !extent.contains('"') && !extent.contains('|') {
                    let line = line_of(at);
                    let from = line.saturating_sub(5);
                    let nearby = lines
                        .get(from.saturating_sub(1)..line.saturating_sub(1))
                        .unwrap_or(&[]);
                    if nearby.iter().any(|line| {
                        let code = match line.find("//") {
                            Some(cut) => &line[..cut],
                            None => line,
                        };
                        marker_literal_on(code)
                    }) {
                        hits.push(line);
                    }
                }
            }
        }
        hits.sort();
        hits.dedup();
        hits
    }

    /// No manual production cut survives outside the reader: every guard
    /// that reads production text of a source file goes through the
    /// split-aware reader, so moves and splits cannot blind it.
    #[test]
    fn no_manual_production_cuts_outside_the_reader() {
        let root = std::path::PathBuf::from(env!("CARGO_MANIFEST_DIR"));
        let mut hits = Vec::new();
        for top in ["src", "tests"] {
            let mut stack = vec![root.join(top)];
            while let Some(dir) = stack.pop() {
                let entries = std::fs::read_dir(&dir).expect("readable source dir");
                for entry in entries {
                    let entry = entry.expect("readable entry");
                    let path = entry.path();
                    if path.is_dir() {
                        stack.push(path);
                        continue;
                    }
                    if path.extension().is_none_or(|ext| ext != "rs") {
                        continue;
                    }
                    let rel = path
                        .strip_prefix(&root)
                        .expect("under root")
                        .display()
                        .to_string();
                    if manual_cut_allowlisted(&rel) {
                        continue;
                    }
                    let text = std::fs::read_to_string(&path).expect("readable source");
                    for line in manual_cut_lines(&text) {
                        hits.push(format!("{rel}:{line}"));
                    }
                }
            }
        }
        hits.sort();
        assert!(
            hits.is_empty(),
            "manual production cuts outside split_sources (convert to the reader):\n{}",
            hits.join("\n")
        );
    }

    /// Killing fixture for the cut scan: every historical cut shape flags,
    /// and every legitimate neighbour shape stays clean.
    #[test]
    fn manual_cut_scan_finds_every_cut_shape() {
        // Inline literals, both verbs, both needles.
        assert_eq!(
            manual_cut_lines("let p = s.split_once(\"#[cfg(test)]\\nmod tests\").unwrap().0;\n"),
            vec![1]
        );
        assert_eq!(
            manual_cut_lines("let c = s.find(\"#[cfg(test)]\\nmod tests {\").unwrap();\n"),
            vec![1]
        );
        assert_eq!(
            manual_cut_lines("let c = s.find(\"pub(crate) mod tests\").unwrap();\n"),
            vec![1]
        );
        // Reader constants.
        assert_eq!(
            manual_cut_lines("let h = t.split_once(MOD_TESTS_MARKER);\n"),
            vec![1]
        );
        // Variable-held needles (the prearm shape) and closure-threaded
        // arrays (the scan shape).
        assert_eq!(
            manual_cut_lines(
                "let marker = \"#[cfg(test)]\\nmod tests {\";\nlet c = s.find(marker);\n"
            ),
            vec![2]
        );
        assert_eq!(
            manual_cut_lines(
                "let cut = [\"#[cfg(test)]\\nmod tests {\", \"#[cfg(test)]\\n#[path\"]\n    .into_iter()\n    .filter_map(|pat| s.find(pat))\n    .min();\n"
            ),
            vec![3]
        );
        // Multi-line calls: the literal stays inside the parens.
        assert_eq!(
            manual_cut_lines(
                "let p = s\n    .split_once(\n        \"#[cfg(test)]\\nmod tests\",\n    )\n    .unwrap();\n"
            ),
            vec![2]
        );
        // Negatives: unrelated verbs, other string methods, comments,
        // closures, and literals far from any verb.
        assert!(manual_cut_lines("let p = s.split_once(\"fn \").unwrap().0;\n").is_empty());
        assert!(
            manual_cut_lines("let p = s.split(\"#[cfg(test)]\\nmod tests\").next();\n").is_empty()
        );
        assert!(manual_cut_lines("let p = s.replace(\"mod tests {\", \"x\");\n").is_empty());
        assert!(manual_cut_lines("let c = lines.iter().find(|l| l.is_empty());\n").is_empty());
        assert!(manual_cut_lines("let c = s.rfind(\"x\").unwrap();\n").is_empty());
        assert!(
            manual_cut_lines("// split_once(\"#[cfg(test)]\\nmod tests\")\nfn f() {}\n").is_empty()
        );
        assert!(
            manual_cut_lines("let msg = \"no mod tests here\";\nlet c = s.find(\":\");\n")
                .is_empty()
        );
        assert!(
            manual_cut_lines(
                "const M: &str = \"#[cfg(test)]\\nmod tests\";\nfn f() {}\nfn g() {}\nfn h() {}\nfn i() {}\nfn j() {}\nfn k() {}\nlet c = s.find(x);\n"
            )
            .is_empty()
        );
    }

    /// The marker predicate stays tight: a fenced-function header
    /// (`#[cfg(test)]` plus `fn`, no module) never flags, while the
    /// split-era `#[cfg(test)]` plus `#[path]` fragment still does.
    #[test]
    fn marker_predicate_rejects_fenced_functions() {
        // The transport-boundaries shape: find of a fenced helper.
        assert!(
            manual_cut_lines(
                "let header = \"#[cfg(test)]\\n    pub(crate) fn deliver_for_test(\";\nlet begin = source.find(header).unwrap();\n"
            )
            .is_empty()
        );
        // The lone split-era fragment still flags.
        assert_eq!(
            manual_cut_lines("let pat = \"#[cfg(test)]\\n#[path\";\nlet c = s.find(pat);\n"),
            vec![2]
        );
    }

    /// The blank-er steps whole scalar values: a multi-byte char blanks
    /// whole (a fixed byte count would split it and panic the rebuild),
    /// escapes run their full length, and lifetimes lose only the quote
    /// plus one char, which forms no verb.
    #[test]
    fn blanker_keeps_char_boundaries() {
        // 'é' is two bytes in UTF-8: quote + both bytes + quote.
        let blanked = blank_strings_and_line_comments("f('é');\n");
        assert_eq!(blanked, "f(    );\n");
        assert_eq!(blanked.len(), "f('é');\n".len());
        // Unicode and hex escapes blank through their terminator.
        let input = "let a = '\\u{fffd}'; let b = '\\x41';\n";
        let blanked = blank_strings_and_line_comments(input);
        assert_eq!(blanked.len(), input.len(), "length-preserving");
        for needle in ['\'', '\\', 'u', '{', '}', 'f', 'd', 'x', '4', '1'] {
            assert!(!blanked.contains(needle), "literal char blanked");
        }
        assert!(blanked.starts_with("let a = "));
        assert!(blanked.ends_with(";\n"));
        // Lifetimes: quote plus one char blanked, nothing else moves.
        let input = "fn f<'a>(x: &'a str) {}\n";
        let blanked = blank_strings_and_line_comments(input);
        assert_eq!(blanked.len(), input.len());
        assert!(!blanked.contains('\''));
        assert!(blanked.contains("fn f<"));
        assert!(blanked.contains("str) {}"));
    }
}

// ---------------------------------------------------------------------------
// Canonical module closures (split-exact readers).
//
// A privacy gate or whole-module guard must scan exactly the Rust module
// tree it scanned before a split, not the header-defined subset. The
// enumerator below derives the recursive file-backed module tree of a
// split module facade from its `mod` declarations (facade first,
// then every transitively declared descendant in pre-order
// declaration order). Derivation is header-independent:
// pre-existing children without `split-from` headers, `#[path]`
// siblings and deeper descendants are members exactly like split
// children. No member list lives here: the full `src` walk forbids
// the isolated test-child names outside their canonical sites, so the
// explicit golden list lives with the gates in the integration tests,
// and the self-check there pins declaration enumeration equal to the
// golden list equal to the files on disk, while the lib dep-info leg
// pins the enumeration against what rustc compiled. Any drift — a
// new child, a removed header, a re-resolved `#[path]` — fails loudly
// instead of silently changing gate coverage.
//
// Scope is the RECURSIVE closure: the facade plus every
// transitively declared file-backed descendant, however deep and
// wherever `#[path]` points (including outside the module
// directory and across crates). Each member carries its gating
// chain so the dep-info leg prunes exactly what rustc prunes.
// ---------------------------------------------------------------------------

/// One member of a recursively enumerated module closure: the
/// repo-relative file plus the `#[cfg]` predicate chain gating it
/// (facade-to-file, empty when unconditionally compiled).
pub(crate) struct ClosureMember {
    pub(crate) file: String,
    pub(crate) chain: Vec<proc_macro2::TokenStream>,
}

/// Maximum module-tree depth below the facade. Real trees are
/// shallow; anything deeper is a pathological chain and fails loud.
const MAX_CLOSURE_DEPTH: usize = 32;

/// Refuse module shapes the walker cannot own: `#[cfg_attr]` on a
/// file-backed module (conditional attributes could smuggle a
/// conditional path), `#[path]` on an inline module (re-scoped
/// ownership), and file-backed modules nested inside inline
/// modules (ownership needs the inline path). Absent today;
/// anything new fails loud instead of misresolving.
fn refuse_exotic_mod_forms(root: &str, ast: &syn::File) {
    fn visit(root: &str, items: &[syn::Item], inline: bool) {
        for item in items {
            let syn::Item::Mod(module) = item else {
                continue;
            };
            let name = module.ident.to_string();
            if let Some((_, nested)) = &module.content {
                if module.attrs.iter().any(|attr| attr.path().is_ident("path")) {
                    panic!("split_sources: {root}: #[path] on inline mod {name}");
                }
                visit(root, nested, true);
            } else {
                if inline {
                    panic!(
                        "split_sources: {root}: file-backed mod {name} nested in an inline module"
                    );
                }
                if module
                    .attrs
                    .iter()
                    .any(|attr| attr.path().is_ident("cfg_attr"))
                {
                    panic!("split_sources: {root}: mod {name}: #[cfg_attr] on a module");
                }
            }
        }
    }
    visit(root, &ast.items, false);
}

/// The validated recursive file-backed module tree under `facade`
/// at an explicit `root`: the facade first, then every
/// transitively declared child in pre-order declaration order,
/// each with its gating chain. `#[path]` resolves relative to the
/// declaring file exactly as rustc does (including paths leaving
/// the directory); plain children follow the file-stem rule from
/// their own file, so path-loaded files own their children
/// correctly. Fails closed: an unresolvable declaration errors
/// typed, while an ambiguous one, a re-entered file (a module
/// cycle rustc would reject) or an exotic module shape panics
/// naming the site.
pub(crate) fn module_closure_members_at(
    root: &std::path::Path,
    facade: &str,
) -> Result<Vec<ClosureMember>, ChildGraphError> {
    #[allow(clippy::too_many_arguments)]
    fn visit(
        root: &std::path::Path,
        file: &str,
        chain: &[proc_macro2::TokenStream],
        depth: usize,
        seen: &mut std::collections::HashSet<String>,
        out: &mut Vec<ClosureMember>,
    ) -> Result<(), ChildGraphError> {
        if depth > MAX_CLOSURE_DEPTH {
            panic!("split_sources: {file}: module tree deeper than {MAX_CLOSURE_DEPTH}");
        }
        if !seen.insert(file.to_string()) {
            panic!("split_sources: {file}: module cycle re-enters this file");
        }
        let text =
            std::fs::read_to_string(root.join(file)).map_err(|_| ChildGraphError::MissingFile {
                file: file.to_string(),
            })?;
        let ast = syn::parse_file(&text)
            .unwrap_or_else(|error| panic!("split_sources: cannot parse {file}: {error}"));
        refuse_exotic_mod_forms(file, &ast);
        out.push(ClosureMember {
            file: file.to_string(),
            chain: chain.to_vec(),
        });
        for decl in modmap::declared_children_in(file, &text)? {
            let found: Vec<&String> = decl
                .targets
                .iter()
                .filter(|target| root.join(target).is_file())
                .collect();
            let [child] = found.as_slice() else {
                if found.is_empty() {
                    if decl.pathed {
                        return Err(ChildGraphError::UnresolvablePath {
                            parent: file.to_string(),
                            name: decl.name.clone(),
                            target: decl.targets.join(", "),
                        });
                    }
                    return Err(ChildGraphError::MissingDeclaredChild {
                        parent: file.to_string(),
                        name: decl.name.clone(),
                    });
                }
                panic!(
                    "split_sources: {file}: `mod {}` is ambiguous: {}",
                    decl.name,
                    found
                        .iter()
                        .map(|target| target.as_str())
                        .collect::<Vec<_>>()
                        .join(" and ")
                );
            };
            let mut chain = chain.to_vec();
            chain.extend(decl.cfgs.iter().cloned());
            visit(root, child, &chain, depth + 1, seen, out)?;
        }
        Ok(())
    }
    let mut out = Vec::new();
    let mut seen = std::collections::HashSet::new();
    visit(root, facade, &[], 0, &mut seen, &mut out)?;
    Ok(out)
}

/// The validated recursive file-backed module tree under `facade`
/// as plain files (see [`module_closure_members_at`] for the
/// gating chains): the facade first, then every transitively
/// declared child in pre-order declaration order.
pub(crate) fn module_closure_files_at(
    root: &std::path::Path,
    facade: &str,
) -> Result<Vec<String>, ChildGraphError> {
    Ok(module_closure_members_at(root, facade)?
        .into_iter()
        .map(|member| member.file)
        .collect())
}

/// One cached [`Chunk`] per listed file, in list order.
pub(crate) fn module_chunks(files: &[&str]) -> Vec<Chunk> {
    files
        .iter()
        .map(|file| Chunk {
            file: (*file).to_string(),
            text: file_text(file).to_string(),
        })
        .collect()
}

/// Full text of a split module's recursive closure under the
/// ambient source root: the declaration-enumerated files in
/// pre-order declaration order with the `read` join rule. The
/// integration self-check pins this enumeration equal to the
/// golden member list.
pub(crate) fn read_enumerated(facade: &str) -> String {
    read_enumerated_at(&source_root(), facade)
}

/// [`read_enumerated`] under an explicit `root` (fixture trees;
/// uncached, so parallel tests sharing one process never observe
/// each other's roots through the ambient-root cache or
/// environment).
pub(crate) fn read_enumerated_at(root: &std::path::Path, facade: &str) -> String {
    let files = module_closure_files_at(root, facade)
        .unwrap_or_else(|error| panic!("split_sources: child graph invalid: {error}"));
    let chunks: Vec<Chunk> = files
        .iter()
        .map(|file| {
            let text = std::fs::read_to_string(root.join(file))
                .unwrap_or_else(|error| panic!("split_sources: cannot read {file}: {error}"));
            Chunk {
                file: file.clone(),
                text,
            }
        })
        .collect();
    join_chunk_texts(&chunks)
}
