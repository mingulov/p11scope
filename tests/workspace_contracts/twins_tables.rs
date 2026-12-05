//! SPDX-License-Identifier: GPL-3.0-or-later
//! SPDX-FileCopyrightText: 2026 Denis Mingulov <denis@mingulov.com>
//! split-from: tests/workspace_contracts.rs

use super::checks_size::check_size_tree;
use super::checks_tables::{
    check_crate_edges, check_crate_identities, check_frozen, find_cargo_on_path, run_cargo_metadata,
};
use super::*;
use std::path::Path;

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

// ---------- second-round twins: every remaining variant ----------

#[test]
#[should_panic(expected = "wrong schema")]
fn twin_schema_wrong_size_toml_panics() {
    let tmp = fixture_root();
    let root = tmp.path();
    write_file(
        root,
        "architecture/size-ratchet.toml",
        "schema = \"nope\"\n",
    );
    std::fs::create_dir_all(root.join("architecture/size-exceptions.d")).expect("exceptions dir");
    let _ = check_size_tree(root);
}

#[test]
#[should_panic(expected = "wrong schema")]
fn twin_schema_wrong_exception_panics() {
    let tmp = fixture_root();
    let root = tmp.path();
    write_b0_toml(root, &[]);
    write_file(
        root,
        "architecture/size-exceptions.d/b0-x.toml",
        "schema = \"nope\"\n",
    );
    let _ = check_size_tree(root);
}

#[test]
#[should_panic(expected = "wrong schema")]
fn twin_schema_wrong_crates_panics() {
    let tmp = fixture_root();
    let root = tmp.path();
    write_file(root, "architecture/crates.toml", "schema = \"nope\"\n");
    let _ = check_crate_identities(root);
}

#[test]
fn twin_crates_no_crates() {
    let tmp = fixture_root();
    let root = tmp.path();
    write_file(root, "Cargo.toml", TWIN_WORKSPACE_TOML);
    write_twin_crates_toml(root, &[], &[]);
    assert_eq!(
        check_crate_identities(root),
        vec![
            CrateViolation::NoCrates,
            CrateViolation::MemberMissing {
                member: "crates/a".to_owned()
            },
            CrateViolation::RootMissing,
        ]
    );
}

#[test]
fn twin_crates_row_missing_name() {
    let tmp = fixture_root();
    let root = tmp.path();
    write_identity_fixture(root);
    write_file(
        root,
        "architecture/crates.toml",
        "schema = \"p11scope-crates/1\"\n\n[[crate]]\nname = \"twin\"\npath = \".\"\nlicense = \"MIT\"\npublish = false\n\n[[crate]]\npath = \"crates/a\"\nlicense = \"MIT\"\npublish = false\n",
    );
    assert_eq!(
        check_crate_identities(root),
        vec![
            CrateViolation::RowMissingField {
                row: "<row 2>".to_owned(),
                field: "name".to_owned()
            },
            CrateViolation::MemberMissing {
                member: "crates/a".to_owned()
            },
        ]
    );
}

#[test]
fn twin_crates_manifest_missing() {
    let tmp = fixture_root();
    let root = tmp.path();
    write_identity_fixture(root);
    write_twin_crates_toml(
        root,
        &[
            ("twin", ".", "MIT", false),
            ("twin-a", "crates/a", "MIT", false),
            ("ghost", "crates/ghost", "MIT", false),
        ],
        &[],
    );
    assert_eq!(
        check_crate_identities(root),
        vec![CrateViolation::ManifestMissing {
            manifest: "crates/ghost/Cargo.toml".to_owned()
        }]
    );
}

#[test]
fn twin_crates_duplicate_path() {
    let tmp = fixture_root();
    let root = tmp.path();
    write_identity_fixture(root);
    write_twin_crates_toml(
        root,
        &[
            ("twin", ".", "MIT", false),
            ("twin-a", "crates/a", "MIT", false),
            ("twin-a", "crates/a", "MIT", false),
        ],
        &[],
    );
    assert_eq!(
        check_crate_identities(root),
        vec![CrateViolation::DuplicatePath {
            manifest: "crates/a/Cargo.toml".to_owned()
        }]
    );
}

#[test]
fn twin_crates_root_missing() {
    let tmp = fixture_root();
    let root = tmp.path();
    write_identity_fixture(root);
    write_twin_crates_toml(root, &[("twin-a", "crates/a", "MIT", false)], &[]);
    assert_eq!(
        check_crate_identities(root),
        vec![CrateViolation::RootMissing]
    );
}

#[test]
fn twin_crates_name_drift() {
    let tmp = fixture_root();
    let root = tmp.path();
    write_identity_fixture(root);
    write_twin_crates_toml(
        root,
        &[
            ("twin", ".", "MIT", false),
            ("wrong", "crates/a", "MIT", false),
        ],
        &[],
    );
    assert_eq!(
        check_crate_identities(root),
        vec![CrateViolation::Drift {
            manifest: "crates/a/Cargo.toml".to_owned(),
            field: "name".to_owned(),
            want: "wrong".to_owned(),
            got: "twin-a".to_owned()
        }]
    );
}

#[test]
fn twin_crates_publish_drift() {
    let tmp = fixture_root();
    let root = tmp.path();
    write_identity_fixture(root);
    write_twin_crates_toml(
        root,
        &[
            ("twin", ".", "MIT", false),
            ("twin-a", "crates/a", "MIT", true),
        ],
        &[],
    );
    assert_eq!(
        check_crate_identities(root),
        vec![CrateViolation::Drift {
            manifest: "crates/a/Cargo.toml".to_owned(),
            field: "publish".to_owned(),
            want: "true".to_owned(),
            got: "false".to_owned()
        }]
    );
}

#[test]
fn twin_size_exception_missing_field() {
    let tmp = fixture_root();
    let root = tmp.path();
    write_rust_lines(root, "src/a.rs", 10);
    write_b0_toml(root, &[]);
    write_file(
        root,
        "architecture/size-exceptions.d/b0-a.toml",
        "schema = \"p11scope-size-exception/1\"\npath = \"src/a.rs\"\nlines = 1500\n",
    );
    assert_eq!(
        check_size_tree(root),
        (
            1,
            vec![SizeViolation::RowMissingField {
                row: "src/a.rs".to_owned(),
                field: "reason".to_owned()
            }]
        )
    );
}

#[test]
fn twin_size_exception_bad_lines() {
    let tmp = fixture_root();
    let root = tmp.path();
    write_rust_lines(root, "src/a.rs", 10);
    write_b0_toml(root, &[]);
    write_file(
        root,
        "architecture/size-exceptions.d/b0-a.toml",
        "schema = \"p11scope-size-exception/1\"\npath = \"src/a.rs\"\nlines = \"many\"\nreason = \"twin\"\nplanned_fix = \"twin\"\n",
    );
    assert_eq!(
        check_size_tree(root),
        (
            1,
            vec![SizeViolation::BadRowInt {
                row: "src/a.rs".to_owned(),
                field: "lines".to_owned()
            }]
        )
    );
}

#[test]
fn twin_edge_missing_table() {
    let tmp = fixture_root();
    let root = tmp.path();
    assert_eq!(
        check_crate_edges(root, TWIN_METADATA),
        vec![EdgeViolation::MissingTable]
    );
}

#[test]
fn twin_edge_row_missing_field() {
    let tmp = fixture_root();
    let root = tmp.path();
    write_file(
        root,
        "architecture/crates.toml",
        "schema = \"p11scope-crates/1\"\n\n[[crate]]\nname = \"twin\"\npath = \".\"\nlicense = \"MIT\"\npublish = false\n\n[[crate]]\nname = \"twin-a\"\npath = \"crates/a\"\nlicense = \"MIT\"\npublish = false\n\n[[edge]]\nfrom = \"twin\"\nto = \"twin-a\"\n\n[[edge]]\nfrom = \"twin-a\"\nto = \"twin\"\nkind = \"dev\"\n",
    );
    assert_eq!(
        check_crate_edges(root, TWIN_METADATA),
        vec![
            EdgeViolation::RowMissingField {
                row: "twin->twin-a".to_owned(),
                field: "kind".to_owned()
            },
            EdgeViolation::UnlistedEdge {
                from: "twin".to_owned(),
                to: "twin-a".to_owned(),
                kind: "normal".to_owned()
            },
        ]
    );
}

#[test]
#[should_panic(expected = "dependency kind")]
fn twin_edge_bad_kind_type_panics() {
    let tmp = fixture_root();
    let root = tmp.path();
    write_edge_fixture(root, &[]);
    let metadata =
        r#"{"packages": [{"name": "twin", "dependencies": [{"name": "twin-a", "kind": 42}]}]}"#;
    let _ = check_crate_edges(root, metadata);
}

// ---------- third-round twins: boundaries, skips, remaining variants ----------

#[test]
fn twin_size_exception_unexpected_table() {
    let tmp = fixture_root();
    let root = tmp.path();
    write_rust_lines(root, "src/a.rs", 1500);
    write_b0_toml(root, &[]);
    write_file(
        root,
        "architecture/size-exceptions.d/b0-a.toml",
        "schema = \"p11scope-size-exception/1\"\npath = \"src/a.rs\"\nlines = 1500\nreason = \"twin\"\nplanned_fix = \"twin\"\n\n[[extra]]\nx = 1\n",
    );
    assert_eq!(
        check_size_tree(root),
        (
            1,
            vec![SizeViolation::UnexpectedTable {
                table: "extra".to_owned()
            }]
        )
    );
}

#[test]
fn twin_size_raised_boundary_is_clean() {
    let tmp = fixture_root();
    let root = tmp.path();
    write_rust_lines(root, "src/a.rs", 100);
    write_b0_toml(root, &[("src/a.rs", 100)]);
    std::fs::create_dir_all(root.join("architecture/size-exceptions.d")).expect("exceptions dir");
    git_commit_all(root);
    assert_eq!(check_size_tree(root), (1, Vec::new()));
}

#[test]
fn twin_size_new_row_at_1000_is_clean() {
    let tmp = fixture_root();
    let root = tmp.path();
    write_rust_lines(root, "src/a.rs", 1000);
    write_b0_toml(root, &[]);
    std::fs::create_dir_all(root.join("architecture/size-exceptions.d")).expect("exceptions dir");
    git_commit_all(root);
    write_b0_toml(root, &[("src/a.rs", 1000)]);
    assert_eq!(check_size_tree(root), (1, Vec::new()));
}

#[test]
fn twin_size_nontoml_ignored_in_exceptions_dir() {
    let tmp = fixture_root();
    let root = tmp.path();
    write_rust_lines(root, "src/a.rs", 10);
    write_b0_toml(root, &[]);
    write_file(root, "architecture/size-exceptions.d/README.md", "notes\n");
    assert_eq!(check_size_tree(root), (1, Vec::new()));
}

#[test]
fn twin_frozen_crlf_mixed_dup() {
    let tmp = fixture_root();
    let root = tmp.path();
    write_file(
        root,
        "architecture/frozen-paths.txt",
        "build.rs\r\nbuild.rs\n",
    );
    assert_eq!(
        check_frozen(root),
        vec![FrozenViolation::Duplicate {
            path: "build.rs".to_owned()
        }]
    );
}

#[test]
fn twin_frozen_lone_cr_dup() {
    let tmp = fixture_root();
    let root = tmp.path();
    write_file(
        root,
        "architecture/frozen-paths.txt",
        "build.rs\r\nbuild.rs\r",
    );
    assert_eq!(
        check_frozen(root),
        vec![FrozenViolation::Duplicate {
            path: "build.rs".to_owned()
        }]
    );
}

#[test]
fn twin_edge_ghost_package_skipped() {
    let tmp = fixture_root();
    let root = tmp.path();
    write_edge_fixture(
        root,
        &[("twin", "twin-a", "normal"), ("twin-a", "twin", "dev")],
    );
    let metadata = r#"{"packages": [
        {"name": "twin", "dependencies": [{"name": "twin-a", "kind": null}]},
        {"name": "twin-a", "dependencies": [{"name": "twin", "kind": "dev"}]},
        {"name": "ghost", "dependencies": [{"name": "twin", "kind": null}]}
    ]}"#;
    assert_eq!(check_crate_edges(root, metadata), Vec::new());
}

#[test]
#[should_panic(expected = "cargo metadata failed")]
fn twin_metadata_failure_panics() {
    let tmp = fixture_root();
    let root = tmp.path();
    write_file(root, "Cargo.toml", "[[[not toml\n");
    let _ = run_cargo_metadata(root);
}

#[test]
fn twin_crates_unexpected_table() {
    let tmp = fixture_root();
    let root = tmp.path();
    write_file(root, "Cargo.toml", TWIN_WORKSPACE_TOML);
    write_twin_manifest(root, "crates/a/Cargo.toml", "twin-a", "MIT", false);
    write_file(
        root,
        "architecture/crates.toml",
        "schema = \"p11scope-crates/1\"\n\n[[crate]]\nname = \"twin\"\npath = \".\"\nlicense = \"MIT\"\npublish = false\n\n[[crate]]\nname = \"twin-a\"\npath = \"crates/a\"\nlicense = \"MIT\"\npublish = false\n\n[[cratess]]\nname = \"x\"\n",
    );
    assert_eq!(
        check_crate_identities(root),
        vec![CrateViolation::UnexpectedTable {
            table: "cratess".to_owned()
        }]
    );
}

#[test]
fn twin_crates_row_missing_path() {
    let tmp = fixture_root();
    let root = tmp.path();
    write_identity_fixture(root);
    write_file(
        root,
        "architecture/crates.toml",
        "schema = \"p11scope-crates/1\"\n\n[[crate]]\nname = \"twin\"\npath = \".\"\nlicense = \"MIT\"\npublish = false\n\n[[crate]]\nname = \"twin-a\"\nlicense = \"MIT\"\npublish = false\n",
    );
    assert_eq!(
        check_crate_identities(root),
        vec![
            CrateViolation::RowMissingField {
                row: "twin-a".to_owned(),
                field: "path".to_owned()
            },
            CrateViolation::MemberMissing {
                member: "crates/a".to_owned()
            },
        ]
    );
}

#[test]
fn twin_crates_row_missing_license() {
    let tmp = fixture_root();
    let root = tmp.path();
    write_identity_fixture(root);
    write_file(
        root,
        "architecture/crates.toml",
        "schema = \"p11scope-crates/1\"\n\n[[crate]]\nname = \"twin\"\npath = \".\"\nlicense = \"MIT\"\npublish = false\n\n[[crate]]\nname = \"twin-a\"\npath = \"crates/a\"\npublish = false\n",
    );
    assert_eq!(
        check_crate_identities(root),
        vec![
            CrateViolation::RowMissingField {
                row: "twin-a".to_owned(),
                field: "license".to_owned()
            },
            CrateViolation::MemberMissing {
                member: "crates/a".to_owned()
            },
        ]
    );
}

#[test]
fn twin_crates_row_missing_publish() {
    let tmp = fixture_root();
    let root = tmp.path();
    write_identity_fixture(root);
    write_file(
        root,
        "architecture/crates.toml",
        "schema = \"p11scope-crates/1\"\n\n[[crate]]\nname = \"twin\"\npath = \".\"\nlicense = \"MIT\"\npublish = false\n\n[[crate]]\nname = \"twin-a\"\npath = \"crates/a\"\nlicense = \"MIT\"\n",
    );
    assert_eq!(
        check_crate_identities(root),
        vec![
            CrateViolation::RowMissingField {
                row: "twin-a".to_owned(),
                field: "publish".to_owned()
            },
            CrateViolation::MemberMissing {
                member: "crates/a".to_owned()
            },
        ]
    );
}

#[test]
fn twin_size_exception_missing_path() {
    let tmp = fixture_root();
    let root = tmp.path();
    write_rust_lines(root, "src/a.rs", 10);
    write_b0_toml(root, &[]);
    write_file(
        root,
        "architecture/size-exceptions.d/b0-a.toml",
        "schema = \"p11scope-size-exception/1\"\nlines = 1500\nreason = \"twin\"\nplanned_fix = \"twin\"\n",
    );
    assert_eq!(
        check_size_tree(root),
        (
            1,
            vec![SizeViolation::RowMissingField {
                row: "b0-a.toml".to_owned(),
                field: "path".to_owned()
            }]
        )
    );
}

#[test]
fn twin_size_exception_missing_lines() {
    let tmp = fixture_root();
    let root = tmp.path();
    write_rust_lines(root, "src/a.rs", 10);
    write_b0_toml(root, &[]);
    write_file(
        root,
        "architecture/size-exceptions.d/b0-a.toml",
        "schema = \"p11scope-size-exception/1\"\npath = \"src/a.rs\"\nreason = \"twin\"\nplanned_fix = \"twin\"\n",
    );
    assert_eq!(
        check_size_tree(root),
        (
            1,
            vec![SizeViolation::RowMissingField {
                row: "src/a.rs".to_owned(),
                field: "lines".to_owned()
            }]
        )
    );
}

#[test]
fn twin_size_exception_missing_planned_fix() {
    let tmp = fixture_root();
    let root = tmp.path();
    write_rust_lines(root, "src/a.rs", 10);
    write_b0_toml(root, &[]);
    write_file(
        root,
        "architecture/size-exceptions.d/b0-a.toml",
        "schema = \"p11scope-size-exception/1\"\npath = \"src/a.rs\"\nlines = 1500\nreason = \"twin\"\n",
    );
    assert_eq!(
        check_size_tree(root),
        (
            1,
            vec![SizeViolation::RowMissingField {
                row: "src/a.rs".to_owned(),
                field: "planned_fix".to_owned()
            }]
        )
    );
}

#[test]
fn twin_edge_row_missing_from() {
    let tmp = fixture_root();
    let root = tmp.path();
    write_file(
        root,
        "architecture/crates.toml",
        "schema = \"p11scope-crates/1\"\n\n[[crate]]\nname = \"twin\"\npath = \".\"\nlicense = \"MIT\"\npublish = false\n\n[[crate]]\nname = \"twin-a\"\npath = \"crates/a\"\nlicense = \"MIT\"\npublish = false\n\n[[edge]]\nto = \"twin-a\"\nkind = \"normal\"\n\n[[edge]]\nfrom = \"twin-a\"\nto = \"twin\"\nkind = \"dev\"\n",
    );
    assert_eq!(
        check_crate_edges(root, TWIN_METADATA),
        vec![
            EdgeViolation::RowMissingField {
                row: "?->twin-a".to_owned(),
                field: "from".to_owned()
            },
            EdgeViolation::UnlistedEdge {
                from: "twin".to_owned(),
                to: "twin-a".to_owned(),
                kind: "normal".to_owned()
            },
        ]
    );
}

#[test]
fn twin_edge_row_missing_to() {
    let tmp = fixture_root();
    let root = tmp.path();
    write_file(
        root,
        "architecture/crates.toml",
        "schema = \"p11scope-crates/1\"\n\n[[crate]]\nname = \"twin\"\npath = \".\"\nlicense = \"MIT\"\npublish = false\n\n[[crate]]\nname = \"twin-a\"\npath = \"crates/a\"\nlicense = \"MIT\"\npublish = false\n\n[[edge]]\nfrom = \"twin\"\nkind = \"normal\"\n\n[[edge]]\nfrom = \"twin-a\"\nto = \"twin\"\nkind = \"dev\"\n",
    );
    assert_eq!(
        check_crate_edges(root, TWIN_METADATA),
        vec![
            EdgeViolation::RowMissingField {
                row: "twin->?".to_owned(),
                field: "to".to_owned()
            },
            EdgeViolation::UnlistedEdge {
                from: "twin".to_owned(),
                to: "twin-a".to_owned(),
                kind: "normal".to_owned()
            },
        ]
    );
}

// ---------- fourth-round twins: walk scope and history leniency ----------

#[test]
fn twin_size_ignores_non_rust_files() {
    let tmp = fixture_root();
    let root = tmp.path();
    write_rust_lines(root, "src/ok.rs", 10);
    write_file(root, "src/big.txt", &"x\n".repeat(5000));
    write_b0_toml(root, &[]);
    std::fs::create_dir_all(root.join("architecture/size-exceptions.d")).expect("exceptions dir");
    assert_eq!(check_size_tree(root), (1, Vec::new()));
}

#[test]
fn twin_size_committed_garbage_skips_history() {
    let tmp = fixture_root();
    let root = tmp.path();
    write_rust_lines(root, "src/a.rs", 100);
    std::fs::create_dir_all(root.join("architecture")).expect("architecture dir");
    std::fs::write(
        root.join("architecture/size-ratchet.toml"),
        [0xffu8, 0xfeu8],
    )
    .expect("raw fixture write");
    std::fs::create_dir_all(root.join("architecture/size-exceptions.d")).expect("exceptions dir");
    git_commit_all(root);
    write_b0_toml(root, &[("src/a.rs", 200)]);
    assert_eq!(check_size_tree(root), (1, Vec::new()));
}

#[test]
fn twin_size_committed_unparsable_skips_history() {
    let tmp = fixture_root();
    let root = tmp.path();
    write_rust_lines(root, "src/a.rs", 100);
    write_file(root, "architecture/size-ratchet.toml", "[[[\n");
    std::fs::create_dir_all(root.join("architecture/size-exceptions.d")).expect("exceptions dir");
    git_commit_all(root);
    write_b0_toml(root, &[("src/a.rs", 200)]);
    assert_eq!(check_size_tree(root), (1, Vec::new()));
}

#[test]
fn twin_size_committed_wrong_schema_skips_history() {
    let tmp = fixture_root();
    let root = tmp.path();
    write_rust_lines(root, "src/a.rs", 100);
    write_file(
        root,
        "architecture/size-ratchet.toml",
        "schema = \"nope\"\n",
    );
    std::fs::create_dir_all(root.join("architecture/size-exceptions.d")).expect("exceptions dir");
    git_commit_all(root);
    write_b0_toml(root, &[("src/a.rs", 200)]);
    assert_eq!(check_size_tree(root), (1, Vec::new()));
}

#[test]
fn twin_size_committed_other_table_ignored() {
    let tmp = fixture_root();
    let root = tmp.path();
    write_rust_lines(root, "src/a.rs", 5000);
    write_file(
        root,
        "architecture/size-ratchet.toml",
        "schema = \"p11scope-size-ratchet/1\"\n\n[[other]]\npath = \"src/a.rs\"\nmax_lines = 1\n",
    );
    std::fs::create_dir_all(root.join("architecture/size-exceptions.d")).expect("exceptions dir");
    git_commit_all(root);
    write_b0_toml(root, &[("src/a.rs", 5000)]);
    assert_eq!(
        check_size_tree(root),
        (
            1,
            vec![SizeViolation::OverRecorded {
                path: "src/a.rs".to_owned(),
                max: 5000
            }]
        )
    );
}

#[test]
fn twin_size_committed_bad_max_skips_row() {
    let tmp = fixture_root();
    let root = tmp.path();
    write_rust_lines(root, "src/a.rs", 5000);
    write_file(
        root,
        "architecture/size-ratchet.toml",
        "schema = \"p11scope-size-ratchet/1\"\n\n[[file]]\npath = \"src/a.rs\"\nmax_lines = \"many\"\n",
    );
    std::fs::create_dir_all(root.join("architecture/size-exceptions.d")).expect("exceptions dir");
    git_commit_all(root);
    write_b0_toml(root, &[("src/a.rs", 5000)]);
    assert_eq!(
        check_size_tree(root),
        (
            1,
            vec![SizeViolation::OverRecorded {
                path: "src/a.rs".to_owned(),
                max: 5000
            }]
        )
    );
}
