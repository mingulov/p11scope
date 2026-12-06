//! SPDX-License-Identifier: GPL-3.0-or-later
//! SPDX-FileCopyrightText: 2026 Denis Mingulov <denis@mingulov.com>
//! Test-only split-aware source reader (v0.7.3 readers-r1).
//!
//! Children are derived from the files, never from an index: every split
//! child carries a header line naming its parent root, and `read` returns
//! a file plus every file whose header chain leads to it, in path order.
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

use std::collections::HashMap;
use std::path::PathBuf;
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

fn files_for(path: &str) -> Vec<String> {
    scan::descendants_of(path, &scan::scan_cached(scan::scan_dir_of(path))).0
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
    let (file, from, upto) = spans::one_item_span(&loaded, path, item, &parsed);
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

fn production_of_one(rel: &str, text: &str) -> String {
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
    let (files, parent_of) =
        scan::descendants_of(path, &scan::scan_cached(scan::scan_dir_of(path)));
    let mut modmaps: HashMap<String, HashMap<String, bool>> = HashMap::new();
    let mut texts = vec![production_of_one(path, file_text(path))];
    for file in files.iter().skip(1) {
        let mut excluded = false;
        let mut cursor = file.as_str();
        while cursor != path {
            let parent = parent_of
                .get(cursor)
                .expect("split_sources: broken split-from chain");
            let declared = modmaps
                .entry(parent.clone())
                .or_insert_with(|| modmap::child_mod_map(parent));
            match declared.get(cursor) {
                Some(true) => {
                    excluded = true;
                    break;
                }
                Some(false) => {}
                None => panic!(
                    "split_sources: {path}: header child {cursor} has no module declaration in {parent}"
                ),
            }
            cursor = parent;
        }
        if !excluded {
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

#[cfg(test)]
mod testkit {
    //! Test-only explicit-root mirrors of the public helpers. They take
    //! the source root as a parameter and keep no global state, so
    //! fake-root tests never touch `P11SCOPE_SOURCE_ROOT` and run fully
    //! parallel-safe. They share all pure cores (`descendants_of`,
    //! `scan_dir_at`, `one_item_span`, `child_map_from_ast`,
    //! `production_of_one`) with the cached public wrappers.
    use super::{join_texts, modmap, production_of_one, scan, spans};
    use std::collections::HashMap;

    pub(super) fn read_file_at(root: &std::path::Path, rel: &str) -> String {
        std::fs::read_to_string(root.join(rel))
            .unwrap_or_else(|error| panic!("split_sources: missing file {rel}: {error}"))
    }

    pub(super) fn read_at(root: &std::path::Path, path: &str) -> String {
        let (files, _) =
            scan::descendants_of(path, &scan::scan_dir_at(root, scan::scan_dir_of(path)));
        let texts: Vec<String> = files.iter().map(|file| read_file_at(root, file)).collect();
        join_texts(&texts)
    }

    pub(super) fn production_at(root: &std::path::Path, path: &str) -> String {
        let (files, parent_of) =
            scan::descendants_of(path, &scan::scan_dir_at(root, scan::scan_dir_of(path)));
        let mut modmaps: HashMap<String, HashMap<String, bool>> = HashMap::new();
        let mut texts = vec![production_of_one(path, &read_file_at(root, path))];
        for file in files.iter().skip(1) {
            let mut excluded = false;
            let mut cursor = file.as_str();
            while cursor != path {
                let parent = parent_of
                    .get(cursor)
                    .expect("split_sources: broken split-from chain");
                let declared = modmaps.entry(parent.clone()).or_insert_with(|| {
                    let text = read_file_at(root, parent);
                    let ast = syn::parse_file(&text).unwrap_or_else(|error| {
                        panic!("split_sources: cannot parse {parent}: {error}")
                    });
                    modmap::child_map_from_ast(parent, &ast)
                });
                match declared.get(cursor) {
                    Some(true) => {
                        excluded = true;
                        break;
                    }
                    Some(false) => {}
                    None => panic!(
                        "split_sources: {path}: header child {cursor} has no module declaration in {parent}"
                    ),
                }
                cursor = parent;
            }
            if !excluded {
                texts.push(production_of_one(file, &read_file_at(root, file)));
            }
        }
        join_texts(&texts)
    }

    pub(super) fn item_body_at(root: &std::path::Path, path: &str, item: &str) -> String {
        let parsed = spans::parse_item_path(item);
        let (files, _) =
            scan::descendants_of(path, &scan::scan_dir_at(root, scan::scan_dir_of(path)));
        let loaded: Vec<(String, String)> = files
            .iter()
            .map(|file| (file.clone(), read_file_at(root, file)))
            .collect();
        let borrowed: Vec<(&str, &str)> = loaded
            .iter()
            .map(|pair| (pair.0.as_str(), pair.1.as_str()))
            .collect();
        let (file, from, upto) = spans::one_item_span(&borrowed, path, item, &parsed);
        loaded
            .iter()
            .find(|pair| pair.0 == file)
            .expect("winner loaded")
            .1[from..upto]
            .to_string()
    }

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
            let declared = modmap::child_map_from_ast(&parent, &ast);
            assert!(
                declared.contains_key(&file),
                "split_sources: {file} claims {parent}, which does not declare it"
            );
        }
    }
}
