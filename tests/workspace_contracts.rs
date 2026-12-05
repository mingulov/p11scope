//! SPDX-License-Identifier: GPL-3.0-or-later
//! SPDX-FileCopyrightText: 2026 Denis Mingulov <denis@mingulov.com>
//! Workspace contracts for v0.7.3 (T1).
//!
//! Each gate test pins one table under `architecture/` against the tree it
//! describes, and fails with the full typed violation list:
//! - `size_ratchet_holds`: every tracked in-scope `.rs` file (via
//!   `git ls-files`) against `architecture/size-ratchet.toml` (B0
//!   ceilings) and `architecture/size-exceptions.d/*.toml` (one row per
//!   exception: path, max_lines cap, reason, planned fix, plus the
//!   single item when the file is over 2,000 lines and not
//!   legacy-not-split). Fails on an unreadable file, an over-limit
//!   file with neither row, a file over its ceiling, a stale exception
//!   row, duplicate rows, and rows above the fixed base named in
//!   `architecture/size-base.txt` (raised B0 rows, new over-limit B0
//!   rows, dangling rows, raised exception caps).
//! - `frozen_paths_sorted`: `architecture/frozen-paths.txt` exists, has no
//!   blank lines, and is byte-sorted without duplicates.
//! - `crates_table_matches_cargo_manifests`: `architecture/crates.toml`
//!   `[[crate]]` rows match their manifests (name, license, publish) and
//!   cover every workspace member.
//! - `crate_edges_match_metadata`: internal dependency edges from
//!   `cargo metadata --no-deps` equal the `[[edge]]` rows; unlisted and
//!   stale edges both fail.
//!
//! Every check returns an exact violation vec; the `twin_*` tests pin each
//! check on fixture trees (healthy and failing twins). TOML goes through
//! the `toml` crate (duplicate keys refused); metadata JSON through
//! `serde_json::Value`.

use std::collections::BTreeMap;
use std::path::Path;

#[path = "workspace_contracts/checks_size.rs"]
mod checks_size;
#[path = "workspace_contracts/checks_tables.rs"]
mod checks_tables;
#[path = "workspace_contracts/twins_plumbing.rs"]
mod twins_plumbing;
#[path = "workspace_contracts/twins_ratchet.rs"]
mod twins_ratchet;
#[path = "workspace_contracts/twins_scope.rs"]
mod twins_scope;
#[path = "workspace_contracts/twins_size.rs"]
mod twins_size;
#[path = "workspace_contracts/twins_tables.rs"]
mod twins_tables;

/// One `[[table]]` block: table name plus its string/integer/boolean fields.
#[derive(Debug)]
struct TomlBlock {
    table: String,
    fields: BTreeMap<String, String>,
}

/// Scaffolding tables via the `toml` crate: root scalars plus `[[table]]`
/// arrays of scalar-only tables. Anything else (nested tables, inline
/// arrays, dates) is refused; duplicate keys fail inside the parser.
fn parse_toml_doc(text: &str, path: &str) -> Vec<TomlBlock> {
    let doc: toml::Table = text
        .parse()
        .unwrap_or_else(|error| panic!("{path}: invalid TOML: {error}"));
    fn scalar_fields(table: &toml::Table, path: &str, what: &str) -> BTreeMap<String, String> {
        let mut fields = BTreeMap::new();
        for (key, value) in table {
            let decoded = match value {
                toml::Value::String(text) => text.clone(),
                toml::Value::Integer(number) => number.to_string(),
                toml::Value::Boolean(flag) => flag.to_string(),
                _ => panic!("{path}: {what} key {key:?} is not a scalar"),
            };
            fields.insert(key.clone(), decoded);
        }
        fields
    }
    let mut blocks = Vec::new();
    let mut root = BTreeMap::new();
    let mut arrays: BTreeMap<&String, &Vec<toml::Value>> = BTreeMap::new();
    for (key, value) in &doc {
        match value {
            toml::Value::Array(items) => {
                arrays.insert(key, items);
            }
            scalar => {
                let mut single = toml::Table::new();
                single.insert(key.clone(), scalar.clone());
                root.extend(scalar_fields(&single, path, "root"));
            }
        }
    }
    blocks.push(TomlBlock {
        table: String::new(),
        fields: root,
    });
    for (table, items) in arrays {
        for item in items {
            let inner = item
                .as_table()
                .unwrap_or_else(|| panic!("{path}: [[{table}]] holds a non-table entry"));
            blocks.push(TomlBlock {
                table: table.clone(),
                fields: scalar_fields(inner, path, &format!("[[{table}]]")),
            });
        }
    }
    blocks
}

fn check_schema(blocks: &[TomlBlock], path: &str, want: &str) {
    let root = &blocks[0];
    assert!(
        root.table.is_empty(),
        "{path}: first block must be the root table"
    );
    let schema = root
        .fields
        .get("schema")
        .unwrap_or_else(|| panic!("{path}: missing root `schema` key"));
    assert_eq!(schema, want, "{path}: wrong schema");
}

/// Size-policy violations, in deterministic order. Variants are appended,
/// never reordered, so existing exact-vector expectations stay stable.
#[derive(Debug, PartialEq, Eq, PartialOrd, Ord)]
enum SizeViolation {
    /// No in-scope file is tracked: the gate would pass vacuously.
    EmptyScope,
    /// `architecture/size-ratchet.toml` is missing.
    MissingTable,
    /// `architecture/size-exceptions.d/` is missing.
    MissingExceptionsDir,
    /// A `[[table]]` other than the expected ones.
    UnexpectedTable { table: String },
    /// A row without a required field.
    RowMissingField { row: String, field: String },
    /// A row whose integer field does not parse.
    BadRowInt { row: String, field: String },
    /// An over-limit file with no B0 row and no exception row.
    Unlisted { path: String, lines: usize },
    /// A file over its B0 row.
    Grown {
        path: String,
        lines: usize,
        max: usize,
    },
    /// An exception row whose file is missing or at most 1,000 lines.
    Stale { path: String },
    /// A B0 row whose path is absent at the base commit or whose count
    /// differs from the base count (`base` is `None` when absent).
    BaseMismatch {
        path: String,
        max: usize,
        base: Option<usize>,
    },
    /// A file over 2,000 lines with no exception row and a missing or
    /// base-mismatched B0 row.
    HardCap { path: String, lines: usize },
    /// A B0 row raised above the file's size at the base commit.
    Raised {
        path: String,
        max: usize,
        base: usize,
    },
    /// A B0 row for a path absent at the base commit, over the limit.
    OverRecorded { path: String, max: usize },
    /// A tracked in-scope file that cannot be read.
    Unreadable { path: String },
    /// A file over its exception row's cap.
    OverCap {
        path: String,
        lines: usize,
        max: usize,
    },
    /// An exception row cap raised above the file's size at base.
    RaisedMax {
        path: String,
        max: usize,
        base: usize,
    },
    /// Two rows for one path (`table`: "ratchet" or "exception").
    DuplicateRow { table: String, path: String },
    /// A row field present but empty.
    RowEmptyField { row: String, field: String },
    /// `architecture/size-base.txt` is missing.
    MissingBase,
    /// `architecture/size-base.txt` is empty, blank, or multi-line.
    BadBase,
    /// The base commit cannot be resolved; base rules skipped loudly.
    BaseUnresolvable { base: String },
    /// An exception row for a path outside the scope roots.
    OutOfScopeRow { path: String },
    /// A B0 row for a path absent from the base tree (typo or scope escape).
    DanglingRow { path: String },
}

/// Frozen-list violations, in deterministic order.
#[derive(Debug, PartialEq, Eq, PartialOrd, Ord)]
enum FrozenViolation {
    /// `architecture/frozen-paths.txt` is missing.
    Missing,
    /// The list is empty.
    Empty,
    /// A blank line (1-based).
    Blank { line: usize },
    /// A line that sorts before its predecessor (1-based).
    Unsorted {
        line: usize,
        prev: String,
        cur: String,
    },
    /// A repeated path.
    Duplicate { path: String },
}

/// Crate-table violations, in deterministic order.
#[derive(Debug, PartialEq, Eq, PartialOrd, Ord)]
enum CrateViolation {
    /// `architecture/crates.toml` is missing.
    MissingTable,
    /// No `[[crate]]` rows.
    NoCrates,
    /// A `[[table]]` other than `[[crate]]` or `[[edge]]`.
    UnexpectedTable { table: String },
    /// A row without a required field.
    RowMissingField { row: String, field: String },
    /// A row whose manifest cannot be read.
    ManifestMissing { manifest: String },
    /// Name, license or publish drift against the manifest.
    Drift {
        manifest: String,
        field: String,
        want: String,
        got: String,
    },
    /// Two rows for one manifest path.
    DuplicatePath { manifest: String },
    /// A workspace member with no row.
    MemberMissing { member: String },
    /// The root package has no row.
    RootMissing,
}

/// Crate-edge violations, in deterministic order.
#[derive(Debug, PartialEq, Eq, PartialOrd, Ord)]
enum EdgeViolation {
    /// `architecture/crates.toml` is missing.
    MissingTable,
    /// An `[[edge]]` row without a required field.
    RowMissingField { row: String, field: String },
    /// An internal edge with no `[[edge]]` row.
    UnlistedEdge {
        from: String,
        to: String,
        kind: String,
    },
    /// An `[[edge]]` row with no such edge in the metadata.
    StaleEdge {
        from: String,
        to: String,
        kind: String,
    },
}

#[test]
fn size_ratchet_holds() {
    let (_, violations) = checks_size::check_size_tree(Path::new("."));
    assert!(violations.is_empty(), "size violations: {violations:#?}");
}

#[test]
fn frozen_paths_sorted() {
    let violations = checks_tables::check_frozen(Path::new("."));
    assert!(
        violations.is_empty(),
        "frozen-path violations: {violations:#?}"
    );
}

#[test]
fn crates_table_matches_cargo_manifests() {
    let violations = checks_tables::check_crate_identities(Path::new("."));
    assert!(
        violations.is_empty(),
        "crate-table violations: {violations:#?}"
    );
}

#[test]
fn crate_edges_match_metadata() {
    let metadata = checks_tables::run_cargo_metadata(Path::new("."));
    let violations = checks_tables::check_crate_edges(Path::new("."), &metadata);
    assert!(
        violations.is_empty(),
        "crate-edge violations: {violations:#?}"
    );
}

// ---------- twin fixtures ----------

/// A scratch tree; deleted on drop. `tempfile` honors `TMPDIR`.
fn fixture_root() -> tempfile::TempDir {
    tempfile::tempdir().expect("fixture tempdir")
}

fn write_file(root: &Path, rel: &str, contents: &str) {
    let path = root.join(rel);
    if let Some(parent) = path.parent() {
        std::fs::create_dir_all(parent).expect("fixture parent dir");
    }
    std::fs::write(&path, contents).expect("fixture write");
}

/// An `.rs` file with exactly `lines` newline-terminated lines.
fn write_rust_lines(root: &Path, rel: &str, lines: usize) {
    let mut text = String::new();
    for number in 1..=lines {
        text.push_str(&format!("// fixture line {number}\n"));
    }
    write_file(root, rel, &text);
}

fn write_b0_toml(root: &Path, rows: &[(&str, usize)]) {
    let mut text = "schema = \"p11scope-size-ratchet/1\"\n".to_owned();
    for (path, max) in rows {
        text.push_str(&format!(
            "\n[[file]]\npath = \"{path}\"\nmax_lines = {max}\n"
        ));
    }
    write_file(root, "architecture/size-ratchet.toml", &text);
}

fn write_capped_exception(root: &Path, name: &str, body: &str) {
    write_file(
        root,
        &format!("architecture/size-exceptions.d/{name}"),
        body,
    );
}

fn write_exception_row(root: &Path, name: &str, path: &str, max_lines: usize) {
    let text = format!(
        "schema = \"p11scope-size-exception/2\"\npath = \"{path}\"\nmax_lines = {max_lines}\nreason = \"twin\"\nplanned_fix = \"twin\"\n"
    );
    write_file(
        root,
        &format!("architecture/size-exceptions.d/{name}"),
        &text,
    );
}

/// A hermetic single commit of the fixture tree (fixture-local identity,
/// no system config, no signing).
/// Hermetic git invocation in a fixture (local identity, no system
/// config, no signing, no pager).
fn git(root: &Path, args: &[&str]) {
    let output = std::process::Command::new("git")
        .args([
            "-c",
            "init.defaultBranch=main",
            "-c",
            "user.name=twin",
            "-c",
            "user.email=twin@example.invalid",
            "-c",
            "commit.gpgsign=false",
        ])
        .args(args)
        .env("GIT_CONFIG_NOSYSTEM", "1")
        .env("GIT_PAGER", "cat")
        .env("HOME", root)
        .current_dir(root)
        .output()
        .expect("run git");
    assert!(
        output.status.success(),
        "git {args:?} failed: {}",
        String::from_utf8_lossy(&output.stderr)
    );
}

fn git_commit_all(dir: &Path) {
    git(dir, &["init"]);
    git(dir, &["add", "-A"]);
    git(dir, &["commit", "-m", "twin"]);
}

/// Stage the working tree (idempotent): makes working files visible to
/// `git ls-files`, which drives the size walk.
fn stage_all(root: &Path) {
    git(root, &["init"]);
    git(root, &["add", "-A"]);
}

/// Tag the base commit that `size-base.txt` names in base twins.
fn git_tag(root: &Path, name: &str) {
    git(root, &["tag", name]);
}

/// Commit the working tree as the base state: writes
/// `size-base.txt` naming tag `base`, commits, tags.
fn commit_base(root: &Path) {
    write_file(root, "architecture/size-base.txt", "base\n");
    git_commit_all(root);
    git_tag(root, "base");
}

/// A base fixture: build base files, point `size-base.txt` at tag
/// `base`, commit and tag, run working-tree mutations, stage all.
fn base_fixture(build: impl FnOnce(&Path), mutate: impl FnOnce(&Path)) -> tempfile::TempDir {
    let tmp = fixture_root();
    let root = tmp.path();
    build(root);
    commit_base(root);
    mutate(root);
    stage_all(root);
    tmp
}

const TWIN_MANIFEST: &str =
    "[package]\nname = \"NAME\"\nlicense = \"LICENSE\"\npublish = PUBLISH\n";

fn write_twin_manifest(root: &Path, rel: &str, name: &str, license: &str, publish: bool) {
    write_file(
        root,
        rel,
        &TWIN_MANIFEST
            .replace("NAME", name)
            .replace("LICENSE", license)
            .replace("PUBLISH", if publish { "true" } else { "false" }),
    );
}

fn write_twin_crates_toml(
    root: &Path,
    crates: &[(&str, &str, &str, bool)],
    edges: &[(&str, &str, &str)],
) {
    let mut text = "schema = \"p11scope-crates/1\"\n".to_owned();
    for (name, path, license, publish) in crates {
        text.push_str(&format!(
            "\n[[crate]]\nname = \"{name}\"\npath = \"{path}\"\nlicense = \"{license}\"\npublish = {publish}\n"
        ));
    }
    for (from, to, kind) in edges {
        text.push_str(&format!(
            "\n[[edge]]\nfrom = \"{from}\"\nto = \"{to}\"\nkind = \"{kind}\"\n"
        ));
    }
    write_file(root, "architecture/crates.toml", &text);
}
