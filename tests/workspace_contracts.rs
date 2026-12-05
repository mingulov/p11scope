//! SPDX-License-Identifier: GPL-3.0-or-later
//! SPDX-FileCopyrightText: 2026 Denis Mingulov <denis@mingulov.com>
//! Workspace contracts for v0.7.3 (T1).
//!
//! Each gate test pins one table under `architecture/` against the tree it
//! describes, and fails with the full typed violation list:
//! - `size_ratchet_holds`: every in-scope `.rs` file against
//!   `architecture/size-ratchet.toml` (B0 ceilings, integrator-written) and
//!   `architecture/size-exceptions.d/*.toml` (one row per exception: path,
//!   lines, reason, planned fix). Fails on an over-limit file with neither
//!   row, a file over its B0 row, a stale exception row (file missing or at
//!   most 1,000 lines), a raised B0 row, or a new over-limit B0 row. The
//!   last two compare against `git show HEAD:` and are skipped when the
//!   committed table is unavailable.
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

use std::collections::{BTreeMap, BTreeSet};
use std::path::{Path, PathBuf};

/// In-scope roots for the size policy (plan r1 section 1, plus
/// `crates/shared` for the beside-built crates when they land; a missing
/// directory contributes no files).
const SCOPE_DIRS: [&str; 6] = [
    "src",
    "tests",
    "crates/discover",
    "crates/manifest",
    "crates/bpf-multi",
    "crates/shared",
];
/// In-scope files outside the walked directories.
const SCOPE_FILES: [&str; 1] = ["build.rs"];
/// The size target: files up to this many lines need no row.
const SIZE_TARGET: usize = 1000;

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

fn read_toml(root: &Path, rel: &str) -> Vec<TomlBlock> {
    let path = root.join(rel);
    let text = std::fs::read_to_string(&path)
        .unwrap_or_else(|error| panic!("read {}: {error}", path.display()));
    parse_toml_doc(&text, rel)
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

/// Size-policy violations, in deterministic order.
#[derive(Debug, PartialEq, Eq, PartialOrd, Ord)]
enum SizeViolation {
    /// No in-scope file was walked: the gate would pass vacuously.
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
    /// A B0 row raised above the committed value.
    Raised {
        path: String,
        max: usize,
        committed: usize,
    },
    /// A B0 row that is new against HEAD and over the limit.
    OverRecorded { path: String, max: usize },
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

/// STUB: (files seen, violations) for the size policy over `root`.
fn check_size_tree(_root: &Path) -> (usize, Vec<SizeViolation>) {
    (0, Vec::new())
}

/// STUB: violations for the frozen-paths list under `root`.
fn check_frozen(_root: &Path) -> Vec<FrozenViolation> {
    Vec::new()
}

/// STUB: violations for the crate table under `root`.
fn check_crate_identities(_root: &Path) -> Vec<CrateViolation> {
    Vec::new()
}

/// STUB: violations for crate edges under `root` against metadata JSON.
fn check_crate_edges(_root: &Path, _metadata_json: &str) -> Vec<EdgeViolation> {
    Vec::new()
}

/// STUB: `cargo metadata --no-deps` output for the tree under `root`.
fn run_cargo_metadata(_root: &Path) -> String {
    String::new()
}

/// STUB: the first `cargo` binary on PATH-like `path_var`.
fn find_cargo_on_path(
    _path_var: &std::ffi::OsStr,
    _is_file: &dyn Fn(&Path) -> bool,
) -> Option<PathBuf> {
    None
}

#[test]
fn size_ratchet_holds() {
    let (seen, violations) = check_size_tree(Path::new("."));
    assert!(seen > 0, "size gate walked no files");
    assert!(violations.is_empty(), "size violations: {violations:#?}");
}

#[test]
fn frozen_paths_sorted() {
    let violations = check_frozen(Path::new("."));
    assert!(
        violations.is_empty(),
        "frozen-path violations: {violations:#?}"
    );
}

#[test]
fn crates_table_matches_cargo_manifests() {
    let violations = check_crate_identities(Path::new("."));
    assert!(
        violations.is_empty(),
        "crate-table violations: {violations:#?}"
    );
}

#[test]
fn crate_edges_match_metadata() {
    let metadata = run_cargo_metadata(Path::new("."));
    let violations = check_crate_edges(Path::new("."), &metadata);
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

fn write_exception_row(root: &Path, name: &str, path: &str, lines: usize) {
    let text = format!(
        "schema = \"p11scope-size-exception/1\"\npath = \"{path}\"\nlines = {lines}\nreason = \"twin\"\nplanned_fix = \"twin\"\n"
    );
    write_file(
        root,
        &format!("architecture/size-exceptions.d/{name}"),
        &text,
    );
}

/// A hermetic single commit of the fixture tree (fixture-local identity,
/// no system config, no signing).
fn git_commit_all(dir: &Path) {
    let run = |args: &[&str]| {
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
            .env("HOME", dir)
            .current_dir(dir)
            .output()
            .expect("run git");
        assert!(
            output.status.success(),
            "git {args:?} failed: {}",
            String::from_utf8_lossy(&output.stderr)
        );
    };
    run(&["init"]);
    run(&["add", "-A"]);
    run(&["commit", "-m", "twin"]);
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

// ---------- size twins ----------

#[test]
fn twin_size_healthy_small_tree() {
    let tmp = fixture_root();
    let root = tmp.path();
    write_rust_lines(root, "src/small.rs", 500);
    write_rust_lines(root, "src/edge.rs", 1000);
    write_b0_toml(root, &[]);
    std::fs::create_dir_all(root.join("architecture/size-exceptions.d")).expect("exceptions dir");
    assert_eq!(check_size_tree(root), (2, Vec::new()));
}

#[test]
fn twin_size_grown_file() {
    let tmp = fixture_root();
    let root = tmp.path();
    write_rust_lines(root, "src/a.rs", 100);
    write_b0_toml(root, &[("src/a.rs", 50)]);
    std::fs::create_dir_all(root.join("architecture/size-exceptions.d")).expect("exceptions dir");
    assert_eq!(
        check_size_tree(root),
        (
            1,
            vec![SizeViolation::Grown {
                path: "src/a.rs".to_owned(),
                lines: 100,
                max: 50
            }]
        )
    );
}

#[test]
fn twin_size_new_1001_line_file() {
    let tmp = fixture_root();
    let root = tmp.path();
    write_rust_lines(root, "src/new.rs", 1001);
    write_b0_toml(root, &[]);
    std::fs::create_dir_all(root.join("architecture/size-exceptions.d")).expect("exceptions dir");
    assert_eq!(
        check_size_tree(root),
        (
            1,
            vec![SizeViolation::Unlisted {
                path: "src/new.rs".to_owned(),
                lines: 1001
            }]
        )
    );
}

#[test]
fn twin_size_raised_row() {
    let tmp = fixture_root();
    let root = tmp.path();
    write_rust_lines(root, "src/a.rs", 100);
    write_b0_toml(root, &[("src/a.rs", 100)]);
    std::fs::create_dir_all(root.join("architecture/size-exceptions.d")).expect("exceptions dir");
    git_commit_all(root);
    write_b0_toml(root, &[("src/a.rs", 200)]);
    assert_eq!(
        check_size_tree(root),
        (
            1,
            vec![SizeViolation::Raised {
                path: "src/a.rs".to_owned(),
                max: 200,
                committed: 100
            }]
        )
    );
}

#[test]
fn twin_size_new_row_over_limit() {
    let tmp = fixture_root();
    let root = tmp.path();
    write_rust_lines(root, "src/big.rs", 5000);
    write_b0_toml(root, &[]);
    std::fs::create_dir_all(root.join("architecture/size-exceptions.d")).expect("exceptions dir");
    git_commit_all(root);
    write_b0_toml(root, &[("src/big.rs", 5000)]);
    assert_eq!(
        check_size_tree(root),
        (
            1,
            vec![SizeViolation::OverRecorded {
                path: "src/big.rs".to_owned(),
                max: 5000
            }]
        )
    );
}

#[test]
fn twin_size_stale_exception() {
    let tmp = fixture_root();
    let root = tmp.path();
    write_rust_lines(root, "src/a.rs", 500);
    write_b0_toml(root, &[]);
    write_exception_row(root, "b0-a.toml", "src/a.rs", 1500);
    assert_eq!(
        check_size_tree(root),
        (
            1,
            vec![SizeViolation::Stale {
                path: "src/a.rs".to_owned()
            }]
        )
    );
}

#[test]
fn twin_size_missing_exception_file() {
    let tmp = fixture_root();
    let root = tmp.path();
    write_rust_lines(root, "src/other.rs", 10);
    write_b0_toml(root, &[]);
    write_exception_row(root, "b0-gone.toml", "src/gone.rs", 1500);
    assert_eq!(
        check_size_tree(root),
        (
            1,
            vec![SizeViolation::Stale {
                path: "src/gone.rs".to_owned()
            }]
        )
    );
}

#[test]
fn twin_size_exception_at_exactly_1000_is_stale() {
    let tmp = fixture_root();
    let root = tmp.path();
    write_rust_lines(root, "src/a.rs", 1000);
    write_b0_toml(root, &[]);
    write_exception_row(root, "b0-a.toml", "src/a.rs", 1500);
    assert_eq!(
        check_size_tree(root),
        (
            1,
            vec![SizeViolation::Stale {
                path: "src/a.rs".to_owned()
            }]
        )
    );
}

#[test]
fn twin_size_healthy_exception() {
    let tmp = fixture_root();
    let root = tmp.path();
    write_rust_lines(root, "src/a.rs", 1500);
    write_b0_toml(root, &[]);
    write_exception_row(root, "b0-a.toml", "src/a.rs", 1500);
    assert_eq!(check_size_tree(root), (1, Vec::new()));
}

#[test]
fn twin_size_grown_boundary_is_clean() {
    let tmp = fixture_root();
    let root = tmp.path();
    write_rust_lines(root, "src/a.rs", 100);
    write_b0_toml(root, &[("src/a.rs", 100)]);
    std::fs::create_dir_all(root.join("architecture/size-exceptions.d")).expect("exceptions dir");
    assert_eq!(check_size_tree(root), (1, Vec::new()));
}

#[test]
fn twin_size_multiple_violations_sorted() {
    let tmp = fixture_root();
    let root = tmp.path();
    write_rust_lines(root, "src/grown.rs", 200);
    write_rust_lines(root, "src/new.rs", 1001);
    write_rust_lines(root, "src/small.rs", 500);
    write_b0_toml(root, &[("src/grown.rs", 100)]);
    write_exception_row(root, "b0-small.toml", "src/small.rs", 1500);
    let (seen, violations) = check_size_tree(root);
    assert_eq!(seen, 3);
    assert_eq!(
        violations,
        vec![
            SizeViolation::Unlisted {
                path: "src/new.rs".to_owned(),
                lines: 1001
            },
            SizeViolation::Grown {
                path: "src/grown.rs".to_owned(),
                lines: 200,
                max: 100
            },
            SizeViolation::Stale {
                path: "src/small.rs".to_owned()
            },
        ]
    );
}

#[test]
fn twin_size_history_skipped_without_commit() {
    // No git repo: the committed table is unavailable, so the history
    // rules cannot fire; the three history-free rules still hold.
    let tmp = fixture_root();
    let root = tmp.path();
    write_rust_lines(root, "src/a.rs", 100);
    write_b0_toml(root, &[("src/a.rs", 200)]);
    std::fs::create_dir_all(root.join("architecture/size-exceptions.d")).expect("exceptions dir");
    assert_eq!(check_size_tree(root), (1, Vec::new()));
}

#[test]
fn twin_size_missing_table() {
    let tmp = fixture_root();
    let root = tmp.path();
    write_rust_lines(root, "src/a.rs", 10);
    std::fs::create_dir_all(root.join("architecture/size-exceptions.d")).expect("exceptions dir");
    assert_eq!(
        check_size_tree(root),
        (1, vec![SizeViolation::MissingTable])
    );
}

#[test]
fn twin_size_missing_exceptions_dir() {
    let tmp = fixture_root();
    let root = tmp.path();
    write_rust_lines(root, "src/a.rs", 10);
    write_b0_toml(root, &[]);
    assert_eq!(
        check_size_tree(root),
        (1, vec![SizeViolation::MissingExceptionsDir])
    );
}

#[test]
fn twin_size_empty_scope() {
    let tmp = fixture_root();
    let root = tmp.path();
    write_b0_toml(root, &[]);
    std::fs::create_dir_all(root.join("architecture/size-exceptions.d")).expect("exceptions dir");
    assert_eq!(check_size_tree(root), (0, vec![SizeViolation::EmptyScope]));
}

#[test]
fn twin_size_skips_hidden_and_target_dirs() {
    let tmp = fixture_root();
    let root = tmp.path();
    write_rust_lines(root, "src/ok.rs", 100);
    write_rust_lines(root, "src/target/huge.rs", 5000);
    write_rust_lines(root, "src/.hidden/huge.rs", 5000);
    write_b0_toml(root, &[]);
    std::fs::create_dir_all(root.join("architecture/size-exceptions.d")).expect("exceptions dir");
    assert_eq!(check_size_tree(root), (1, Vec::new()));
}

#[test]
fn twin_size_b0_row_missing_file_passes() {
    // Deleting a file drops its count to zero (crate switches do this);
    // only the integrator's regeneration removes the row.
    let tmp = fixture_root();
    let root = tmp.path();
    write_rust_lines(root, "src/other.rs", 10);
    write_b0_toml(root, &[("src/gone.rs", 5000)]);
    std::fs::create_dir_all(root.join("architecture/size-exceptions.d")).expect("exceptions dir");
    assert_eq!(check_size_tree(root), (1, Vec::new()));
}

#[test]
#[should_panic(expected = "invalid TOML")]
fn twin_size_malformed_b0_toml_panics() {
    let tmp = fixture_root();
    let root = tmp.path();
    write_file(root, "architecture/size-ratchet.toml", "[[file\n");
    std::fs::create_dir_all(root.join("architecture/size-exceptions.d")).expect("exceptions dir");
    let _ = check_size_tree(root);
}

#[test]
#[should_panic(expected = "invalid TOML")]
fn twin_toml_duplicate_key_reds() {
    parse_toml_doc("schema = \"x\"\nschema = \"y\"\n", "fixture");
}

#[test]
fn twin_size_unexpected_table() {
    let tmp = fixture_root();
    let root = tmp.path();
    write_rust_lines(root, "src/a.rs", 10);
    write_file(
        root,
        "architecture/size-ratchet.toml",
        "schema = \"p11scope-size-ratchet/1\"\n\n[[files]]\npath = \"src/a.rs\"\nmax_lines = 10\n",
    );
    std::fs::create_dir_all(root.join("architecture/size-exceptions.d")).expect("exceptions dir");
    assert_eq!(
        check_size_tree(root),
        (
            1,
            vec![SizeViolation::UnexpectedTable {
                table: "files".to_owned()
            }]
        )
    );
}

#[test]
fn twin_size_row_missing_field() {
    let tmp = fixture_root();
    let root = tmp.path();
    write_rust_lines(root, "src/a.rs", 10);
    write_file(
        root,
        "architecture/size-ratchet.toml",
        "schema = \"p11scope-size-ratchet/1\"\n\n[[file]]\npath = \"src/a.rs\"\n",
    );
    std::fs::create_dir_all(root.join("architecture/size-exceptions.d")).expect("exceptions dir");
    assert_eq!(
        check_size_tree(root),
        (
            1,
            vec![SizeViolation::RowMissingField {
                row: "src/a.rs".to_owned(),
                field: "max_lines".to_owned()
            }]
        )
    );
}

#[test]
fn twin_size_bad_row_int() {
    let tmp = fixture_root();
    let root = tmp.path();
    write_rust_lines(root, "src/a.rs", 10);
    write_file(
        root,
        "architecture/size-ratchet.toml",
        "schema = \"p11scope-size-ratchet/1\"\n\n[[file]]\npath = \"src/a.rs\"\nmax_lines = \"many\"\n",
    );
    std::fs::create_dir_all(root.join("architecture/size-exceptions.d")).expect("exceptions dir");
    assert_eq!(
        check_size_tree(root),
        (
            1,
            vec![SizeViolation::BadRowInt {
                row: "src/a.rs".to_owned(),
                field: "max_lines".to_owned()
            }]
        )
    );
}

#[test]
fn twin_size_row_missing_path() {
    let tmp = fixture_root();
    let root = tmp.path();
    write_rust_lines(root, "src/a.rs", 10);
    write_file(
        root,
        "architecture/size-ratchet.toml",
        "schema = \"p11scope-size-ratchet/1\"\n\n[[file]]\nmax_lines = 10\n",
    );
    std::fs::create_dir_all(root.join("architecture/size-exceptions.d")).expect("exceptions dir");
    assert_eq!(
        check_size_tree(root),
        (
            1,
            vec![SizeViolation::RowMissingField {
                row: "<row 1>".to_owned(),
                field: "path".to_owned()
            }]
        )
    );
}

// ---------- frozen twins ----------

#[test]
fn twin_frozen_healthy() {
    let tmp = fixture_root();
    let root = tmp.path();
    write_file(
        root,
        "architecture/frozen-paths.txt",
        "build.rs\ncrates/ebpf\n",
    );
    assert_eq!(check_frozen(root), Vec::new());
}

#[test]
fn twin_frozen_missing() {
    let tmp = fixture_root();
    let root = tmp.path();
    assert_eq!(check_frozen(root), vec![FrozenViolation::Missing]);
}

#[test]
fn twin_frozen_empty() {
    let tmp = fixture_root();
    let root = tmp.path();
    write_file(root, "architecture/frozen-paths.txt", "");
    assert_eq!(check_frozen(root), vec![FrozenViolation::Empty]);
}

#[test]
fn twin_frozen_blank_line() {
    let tmp = fixture_root();
    let root = tmp.path();
    write_file(
        root,
        "architecture/frozen-paths.txt",
        "build.rs\n\ncrates/ebpf\n",
    );
    assert_eq!(check_frozen(root), vec![FrozenViolation::Blank { line: 2 }]);
}

#[test]
fn twin_frozen_unsorted() {
    let tmp = fixture_root();
    let root = tmp.path();
    write_file(
        root,
        "architecture/frozen-paths.txt",
        "crates/ebpf\nbuild.rs\n",
    );
    assert_eq!(
        check_frozen(root),
        vec![FrozenViolation::Unsorted {
            line: 2,
            prev: "crates/ebpf".to_owned(),
            cur: "build.rs".to_owned()
        }]
    );
}

#[test]
fn twin_frozen_duplicate() {
    let tmp = fixture_root();
    let root = tmp.path();
    write_file(
        root,
        "architecture/frozen-paths.txt",
        "build.rs\nbuild.rs\n",
    );
    assert_eq!(
        check_frozen(root),
        vec![FrozenViolation::Duplicate {
            path: "build.rs".to_owned()
        }]
    );
}

// ---------- crate-identity twins ----------

const TWIN_WORKSPACE_TOML: &str = "[package]\nname = \"twin\"\nlicense = \"MIT\"\npublish = false\n\n[workspace]\nmembers = [\"crates/a\"]\n";

fn write_identity_fixture(root: &Path) {
    write_file(root, "Cargo.toml", TWIN_WORKSPACE_TOML);
    write_twin_manifest(root, "crates/a/Cargo.toml", "twin-a", "MIT", false);
    write_twin_crates_toml(
        root,
        &[
            ("twin", ".", "MIT", false),
            ("twin-a", "crates/a", "MIT", false),
        ],
        &[],
    );
}

#[test]
fn twin_identity_healthy() {
    let tmp = fixture_root();
    let root = tmp.path();
    write_identity_fixture(root);
    assert_eq!(check_crate_identities(root), Vec::new());
}

#[test]
fn twin_identity_license_drift() {
    let tmp = fixture_root();
    let root = tmp.path();
    write_identity_fixture(root);
    write_twin_manifest(root, "crates/a/Cargo.toml", "twin-a", "Apache-2.0", false);
    assert_eq!(
        check_crate_identities(root),
        vec![CrateViolation::Drift {
            manifest: "crates/a/Cargo.toml".to_owned(),
            field: "license".to_owned(),
            want: "MIT".to_owned(),
            got: "Apache-2.0".to_owned()
        }]
    );
}

#[test]
fn twin_identity_member_missing() {
    let tmp = fixture_root();
    let root = tmp.path();
    write_identity_fixture(root);
    write_twin_crates_toml(root, &[("twin", ".", "MIT", false)], &[]);
    assert_eq!(
        check_crate_identities(root),
        vec![CrateViolation::MemberMissing {
            member: "crates/a".to_owned()
        }]
    );
}

// ---------- crate-edge twins ----------

const TWIN_METADATA: &str = r#"{
  "packages": [
    {"name": "twin", "dependencies": [
      {"name": "twin-a", "kind": null},
      {"name": "serde", "kind": null}
    ]},
    {"name": "twin-a", "dependencies": [
      {"name": "twin", "kind": "dev"}
    ]}
  ]
}"#;

fn write_edge_fixture(root: &Path, edges: &[(&str, &str, &str)]) {
    write_twin_crates_toml(
        root,
        &[
            ("twin", ".", "MIT", false),
            ("twin-a", "crates/a", "MIT", false),
        ],
        edges,
    );
}

#[test]
fn twin_edge_healthy() {
    let tmp = fixture_root();
    let root = tmp.path();
    write_edge_fixture(
        root,
        &[("twin", "twin-a", "normal"), ("twin-a", "twin", "dev")],
    );
    assert_eq!(check_crate_edges(root, TWIN_METADATA), Vec::new());
}

#[test]
fn twin_edge_unlisted() {
    let tmp = fixture_root();
    let root = tmp.path();
    write_edge_fixture(root, &[("twin-a", "twin", "dev")]);
    assert_eq!(
        check_crate_edges(root, TWIN_METADATA),
        vec![EdgeViolation::UnlistedEdge {
            from: "twin".to_owned(),
            to: "twin-a".to_owned(),
            kind: "normal".to_owned()
        }]
    );
}

#[test]
fn twin_edge_stale() {
    let tmp = fixture_root();
    let root = tmp.path();
    write_edge_fixture(
        root,
        &[
            ("twin", "twin-a", "normal"),
            ("twin-a", "twin", "dev"),
            ("twin-a", "twin-a", "normal"),
        ],
    );
    assert_eq!(
        check_crate_edges(root, TWIN_METADATA),
        vec![EdgeViolation::StaleEdge {
            from: "twin-a".to_owned(),
            to: "twin-a".to_owned(),
            kind: "normal".to_owned()
        }]
    );
}

#[test]
#[should_panic(expected = "invalid cargo metadata JSON")]
fn twin_edge_malformed_metadata_panics() {
    let tmp = fixture_root();
    let root = tmp.path();
    write_edge_fixture(root, &[]);
    let _ = check_crate_edges(root, "{nope");
}

// ---------- cargo-finder twins ----------

#[test]
fn twin_cargo_found_on_path() {
    let tmp = fixture_root();
    let root = tmp.path();
    write_file(root, "bin-a/tool", "x");
    write_file(root, "bin-b/cargo", "x");
    let var = std::env::join_paths([root.join("bin-a"), root.join("bin-b")]).expect("join paths");
    let is_file = |path: &Path| path.is_file();
    assert_eq!(
        find_cargo_on_path(&var, &is_file),
        Some(root.join("bin-b/cargo"))
    );
}

#[test]
fn twin_cargo_missing_on_path() {
    let tmp = fixture_root();
    let root = tmp.path();
    write_file(root, "bin-a/tool", "x");
    let var = std::env::join_paths([root.join("bin-a")]).expect("join paths");
    let is_file = |path: &Path| path.is_file();
    assert_eq!(find_cargo_on_path(&var, &is_file), None);
}
