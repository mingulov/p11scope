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
//! Big test files are cut into `include!("<dir>/part_NNN.rs");` parts.
//! Every read puts a part's text back in place of its `include!` line
//! (see `load_joined`), so a file always reads as it did uncut. In split
//! children `pub(in crate::..)` reads as `pub(super)`, the spelling the
//! item had before it moved one module down.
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

pub(crate) use child_graph::*;
pub(crate) use chunks::*;
#[allow(unused_imports)]
pub(crate) use closure::*;
#[cfg(test)]
pub(crate) use explicit_root::*;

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
    let closure = cutscan_mods::closure_files_lenient(source_root, crate_rel, is_active)?;
    cutscan_mods::depcheck(
        source_root,
        crate_rel,
        depinfo_text,
        is_active,
        out_dirs,
        &fit_allowlist(allow, &closure),
    )
}

/// The committed allowlist fitted to the walked closure: generated test
/// parts authorize themselves by their exact shape (`include!` of a
/// `part_NNN.rs`, which the walk scans as code), and a `macro-def` row
/// follows its macro when only the line moved within the file. Every
/// other include or macro still needs its own committed row.
fn fit_allowlist(
    allow: &cutscan_mods::Allowlist,
    closure: &cutscan_mods::LenientClosure,
) -> cutscan_mods::Allowlist {
    let mut fitted = allow.clone();
    for row in fitted.rows.iter_mut().filter(|row| row.kind == "macro-def") {
        let Some((file, _)) = row.site.rsplit_once(':') else {
            continue;
        };
        let hits: Vec<_> = closure
            .macro_defs
            .iter()
            .filter(|(rel, hit)| rel == file && hit.name == row.detail)
            .collect();
        if let [(rel, hit)] = hits.as_slice() {
            row.site = format!("{rel}:{}", hit.line);
        }
    }
    for (rel, raw) in &closure.raw {
        if let cutscan_mods::LenientArgShape::Literal(target) = &raw.shape
            && raw.path == "include"
            && is_part_file(target)
        {
            fitted.rows.push(AllowRow {
                site: rel.clone(),
                kind: "include".to_string(),
                detail: target.clone(),
                reason: "generated part of a cut test file".to_string(),
            });
        }
    }
    fitted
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
    cutscan_mods::check_include_shapes(&closure, crate_rel, &fit_allowlist(allow, &closure))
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

/// Largest nesting of `include!` parts; real trees use one level.
const MAX_PART_DEPTH: usize = 4;

/// The target of a line that is exactly `include!("<path>/part_NNN.rs");`
/// (layout whitespace aside), the shape big test files are cut into.
/// Any other `include!` is ordinary source text.
pub(crate) fn part_include_target(line: &str) -> Option<&str> {
    let target = line
        .trim()
        .strip_prefix("include!(\"")?
        .strip_suffix("\");")?;
    is_part_file(target).then_some(target)
}

/// True for the path of a generated part: `<dir>/part_NNN.rs`, digits
/// only and always inside a directory.
pub(crate) fn is_part_file(path: &str) -> bool {
    path.rsplit_once('/').is_some_and(|(dir, name)| {
        !dir.is_empty()
            && name
                .strip_prefix("part_")
                .and_then(|rest| rest.strip_suffix(".rs"))
                .is_some_and(|digits| {
                    !digits.is_empty() && digits.bytes().all(|byte| byte.is_ascii_digit())
                })
    })
}

/// Read one repo file with every generated part put back in place of its
/// `include!` line, which restores the text the parts were cut from. All
/// readers of this module load files here, so item spans, `mod`
/// declarations and `#[cfg(test)]` heads are those of the joined text,
/// and line numbers count its lines. Only a missing `rel` itself is an
/// `Err`; a missing part panics naming both files.
pub(crate) fn load_joined(root: &Path, rel: &str) -> std::io::Result<String> {
    let text = std::fs::read_to_string(root.join(rel))?;
    let joined = join_parts_of(root, rel, text, 0);
    if scan::parse_split_parent(rel, &joined).is_some() {
        return Ok(narrow_split_visibility(&joined));
    }
    Ok(joined)
}

/// `pub(super)` for every `pub(in crate::..)` of a split child. Moving an
/// item one module down turns its `pub(super)` into the same scope spelled
/// as a path; read back, it is the text guards were written against. Both
/// spellings stay narrower than `pub(crate)`, which is left alone.
fn narrow_split_visibility(text: &str) -> String {
    const PATHED: &str = "pub(in crate::";
    let mut out = String::with_capacity(text.len());
    let mut rest = text;
    while let Some(at) = rest.find(PATHED) {
        out.push_str(&rest[..at]);
        let tail = &rest[at + PATHED.len()..];
        let path_len = tail
            .bytes()
            .take_while(|b| b.is_ascii_alphanumeric() || matches!(b, b'_' | b':'))
            .count();
        if tail[path_len..].starts_with(')') {
            out.push_str("pub(super)");
            rest = &tail[path_len + 1..];
        } else {
            out.push_str(PATHED);
            rest = tail;
        }
    }
    out.push_str(rest);
    out
}

/// The generated parts `rel` includes directly, as repo-relative paths.
pub(crate) fn parts_of(root: &Path, rel: &str) -> Vec<String> {
    let dir = cutscan_mods::parent_dir(rel);
    read_raw(root, rel)
        .lines()
        .filter_map(part_include_target)
        .map(|target| format!("{dir}/{target}"))
        .collect()
}

/// One file exactly as it is on disk.
fn read_raw(root: &Path, rel: &str) -> String {
    std::fs::read_to_string(root.join(rel))
        .unwrap_or_else(|error| panic!("split_sources: cannot read {rel}: {error}"))
}

fn join_parts_of(root: &Path, rel: &str, text: String, depth: usize) -> String {
    if !text.lines().any(|line| part_include_target(line).is_some()) {
        return text;
    }
    assert!(
        depth < MAX_PART_DEPTH,
        "split_sources: {rel}: include! parts nest deeper than {MAX_PART_DEPTH}"
    );
    let mut out = String::with_capacity(text.len());
    for line in text.split_inclusive('\n') {
        let Some(target) = part_include_target(line) else {
            out.push_str(line);
            continue;
        };
        let dir = cutscan_mods::parent_dir(rel);
        let part = if dir.is_empty() {
            target.to_string()
        } else {
            format!("{dir}/{target}")
        };
        let body = std::fs::read_to_string(root.join(&part))
            .unwrap_or_else(|error| panic!("split_sources: {rel}: missing part {part}: {error}"));
        out.push_str(&join_parts_of(root, &part, body, depth + 1));
        if !out.ends_with('\n') {
            out.push('\n');
        }
    }
    out
}

/// Read one file or panic naming it.
fn read_one(root: &Path, rel: &str) -> String {
    load_joined(root, rel)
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

/// Read one file with its parts but no child modules, cached per root.
/// Panics with its path.
pub(crate) fn file_text(rel: &str) -> &'static str {
    let root = root_key();
    {
        let cached = cache().lock().expect("split_sources cache lock");
        if let Some(&text) = cached.files.get(&(root.clone(), rel.to_string())) {
            return text;
        }
    }
    let text = load_joined(&source_root(), rel)
        .unwrap_or_else(|error| panic!("split_sources: missing file {rel}: {error}"));
    let leaked: &'static str = Box::leak(text.into_boxed_str());
    cache()
        .lock()
        .expect("split_sources cache lock")
        .files
        .insert((root, rel.to_string()), leaked);
    leaked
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
mod testkit {
    //! Test-only explicit-root mirrors of the public helpers. They take
    //! the source root as a parameter and keep no global state, so
    //! fake-root tests never touch `P11SCOPE_SOURCE_ROOT` and run fully
    //! parallel-safe. They share all pure cores (`descendants_of`,
    //! `scan_dir_at`, `one_item_span`, `child_test_flag_from_ast`,
    //! `production_of_one`) with the cached public wrappers.
    use super::{join_texts, modmap, production_of_one, scan, spans};

    pub(super) fn read_file_at(root: &std::path::Path, rel: &str) -> String {
        super::load_joined(root, rel)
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

    #[allow(unused_imports)]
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
#[path = "split_sources/tests.rs"]
mod tests;

#[path = "split_sources/child_graph.rs"]
mod child_graph;
#[path = "split_sources/chunks.rs"]
mod chunks;
#[path = "split_sources/closure.rs"]
mod closure;
#[cfg(test)]
#[path = "split_sources/explicit_root.rs"]
mod explicit_root;
