//! SPDX-License-Identifier: GPL-3.0-or-later
//! SPDX-FileCopyrightText: 2026 Denis Mingulov <denis@mingulov.com>
//! split-from: tests/workspace_contracts.rs

use super::checks_size::check_size_tree;
use super::*;

// ---------- size twins ----------

#[test]
fn twin_size_healthy_small_tree() {
    let tmp = fixture_root();
    let root = tmp.path();
    write_rust_lines(root, "src/small.rs", 500);
    write_rust_lines(root, "src/edge.rs", 1000);
    write_b0_toml(root, &[]);
    std::fs::create_dir_all(root.join("architecture/size-exceptions.d")).expect("exceptions dir");
    commit_base(root);
    assert_eq!(check_size_tree(root), (2, Vec::new()));
}

#[test]
fn twin_size_grown_file() {
    let tmp = fixture_root();
    let root = tmp.path();
    write_rust_lines(root, "src/a.rs", 100);
    write_b0_toml(root, &[("src/a.rs", 50)]);
    std::fs::create_dir_all(root.join("architecture/size-exceptions.d")).expect("exceptions dir");
    commit_base(root);
    assert_eq!(
        check_size_tree(root),
        (
            1,
            vec![
                SizeViolation::Grown {
                    path: "src/a.rs".to_owned(),
                    lines: 100,
                    max: 50
                },
                SizeViolation::BaseMismatch {
                    path: "src/a.rs".to_owned(),
                    max: 50,
                    base: Some(100)
                },
            ]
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
    commit_base(root);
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
fn twin_size_stale_exception() {
    let tmp = fixture_root();
    let root = tmp.path();
    write_rust_lines(root, "src/a.rs", 500);
    write_b0_toml(root, &[]);
    write_exception_row(root, "b0-a.toml", "src/a.rs", 500);
    commit_base(root);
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
    commit_base(root);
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
    write_exception_row(root, "b0-a.toml", "src/a.rs", 1000);
    commit_base(root);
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
    commit_base(root);
    assert_eq!(check_size_tree(root), (1, Vec::new()));
}

#[test]
fn twin_size_grown_boundary_is_clean() {
    let tmp = fixture_root();
    let root = tmp.path();
    write_rust_lines(root, "src/a.rs", 100);
    write_b0_toml(root, &[("src/a.rs", 100)]);
    std::fs::create_dir_all(root.join("architecture/size-exceptions.d")).expect("exceptions dir");
    commit_base(root);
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
    write_exception_row(root, "b0-small.toml", "src/small.rs", 500);
    commit_base(root);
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
            SizeViolation::BaseMismatch {
                path: "src/grown.rs".to_owned(),
                max: 100,
                base: Some(200)
            },
        ]
    );
}

#[test]
fn twin_size_missing_table() {
    let tmp = fixture_root();
    let root = tmp.path();
    write_rust_lines(root, "src/a.rs", 10);
    std::fs::create_dir_all(root.join("architecture/size-exceptions.d")).expect("exceptions dir");
    commit_base(root);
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
    commit_base(root);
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
    commit_base(root);
    assert_eq!(check_size_tree(root), (0, vec![SizeViolation::EmptyScope]));
}

#[test]
fn twin_size_b0_row_missing_file_passes() {
    // Deleting a file drops its count to zero (crate switches do this);
    // only the integrator's regeneration removes the row. The deletion
    // is staged, so the tracked set no longer lists the path.
    let tmp = fixture_root();
    let root = tmp.path();
    write_rust_lines(root, "src/other.rs", 10);
    write_rust_lines(root, "src/gone.rs", 5000);
    write_b0_toml(root, &[("src/gone.rs", 5000)]);
    std::fs::create_dir_all(root.join("architecture/size-exceptions.d")).expect("exceptions dir");
    commit_base(root);
    std::fs::remove_file(root.join("src/gone.rs")).expect("remove file");
    stage_all(root);
    assert_eq!(check_size_tree(root), (1, Vec::new()));
}

#[test]
#[should_panic(expected = "invalid TOML")]
fn twin_size_malformed_b0_toml_panics() {
    let tmp = fixture_root();
    let root = tmp.path();
    write_file(root, "architecture/size-ratchet.toml", "[[file\n");
    std::fs::create_dir_all(root.join("architecture/size-exceptions.d")).expect("exceptions dir");
    commit_base(root);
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
    commit_base(root);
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
    commit_base(root);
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
    commit_base(root);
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
    commit_base(root);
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

// ---------- hard-cap twins: B0 rows are base-anchored transition caps ----------

#[test]
fn twin_hardcap_devin_fixture() {
    // Devin's fixture shape: a 2,001-line file with a B0 row added
    // after base, no exception row. The row is not base-anchored, so
    // both the row violation and the hard cap fire.
    let tmp = base_fixture(
        |root| {
            write_b0_toml(root, &[]);
            std::fs::create_dir_all(root.join("architecture/size-exceptions.d"))
                .expect("exceptions dir");
        },
        |root| {
            write_rust_lines(root, "src/lib.rs", 2001);
            write_b0_toml(root, &[("src/lib.rs", 2001)]);
        },
    );
    let root = tmp.path();
    assert_eq!(
        check_size_tree(root),
        (
            1,
            vec![
                SizeViolation::BaseMismatch {
                    path: "src/lib.rs".to_owned(),
                    max: 2001,
                    base: None,
                },
                SizeViolation::HardCap {
                    path: "src/lib.rs".to_owned(),
                    lines: 2001,
                },
            ]
        )
    );
}

#[test]
fn twin_hardcap_differs_at_base() {
    // Same shape, but the path exists at base with a different count:
    // the row still mismatches and the hard cap still fires.
    let tmp = base_fixture(
        |root| {
            write_rust_lines(root, "src/lib.rs", 100);
            write_b0_toml(root, &[]);
            std::fs::create_dir_all(root.join("architecture/size-exceptions.d"))
                .expect("exceptions dir");
        },
        |root| {
            write_rust_lines(root, "src/lib.rs", 2001);
            write_b0_toml(root, &[("src/lib.rs", 2001)]);
        },
    );
    let root = tmp.path();
    assert_eq!(
        check_size_tree(root),
        (
            1,
            vec![
                SizeViolation::BaseMismatch {
                    path: "src/lib.rs".to_owned(),
                    max: 2001,
                    base: Some(100),
                },
                SizeViolation::HardCap {
                    path: "src/lib.rs".to_owned(),
                    lines: 2001,
                },
            ]
        )
    );
}

#[test]
fn twin_base_lowered_row_mismatch() {
    // Equality runs both ways: a row below the base count mismatches.
    let tmp = base_fixture(
        |root| {
            write_rust_lines(root, "src/a.rs", 100);
            write_b0_toml(root, &[]);
            std::fs::create_dir_all(root.join("architecture/size-exceptions.d"))
                .expect("exceptions dir");
        },
        |root| {
            write_rust_lines(root, "src/a.rs", 50);
            write_b0_toml(root, &[("src/a.rs", 50)]);
        },
    );
    let root = tmp.path();
    assert_eq!(
        check_size_tree(root),
        (
            1,
            vec![SizeViolation::BaseMismatch {
                path: "src/a.rs".to_owned(),
                max: 50,
                base: Some(100),
            }]
        )
    );
}

#[test]
fn twin_b0_valid_row_covers_over2000_clean() {
    // The transition pin: a base-matching B0 row covers even a file
    // over 2,000 lines without an exception row.
    let tmp = base_fixture(
        |root| {
            write_rust_lines(root, "src/big.rs", 2500);
            write_b0_toml(root, &[("src/big.rs", 2500)]);
            std::fs::create_dir_all(root.join("architecture/size-exceptions.d"))
                .expect("exceptions dir");
        },
        |_| {},
    );
    assert_eq!(check_size_tree(tmp.path()), (1, Vec::new()));
}

// ---------- blank-field twins: whitespace-only text fails like empty ----------

#[test]
fn twin_b0_blank_path() {
    let tmp = fixture_root();
    let root = tmp.path();
    write_rust_lines(root, "src/a.rs", 10);
    write_b0_toml(root, &[("   ", 10)]);
    std::fs::create_dir_all(root.join("architecture/size-exceptions.d")).expect("exceptions dir");
    commit_base(root);
    assert_eq!(
        check_size_tree(root),
        (
            1,
            vec![SizeViolation::RowEmptyField {
                row: "<row 1>".to_owned(),
                field: "path".to_owned(),
            }]
        )
    );
}

#[test]
fn twin_exc_blank_path() {
    let tmp = fixture_root();
    let root = tmp.path();
    write_rust_lines(root, "src/a.rs", 10);
    write_b0_toml(root, &[]);
    write_capped_exception(
        root,
        "b0-blank.toml",
        "schema = \"p11scope-size-exception/2\"\npath = \"   \"\nmax_lines = 1500\nreason = \"twin\"\nplanned_fix = \"twin\"\n",
    );
    commit_base(root);
    assert_eq!(
        check_size_tree(root),
        (
            1,
            vec![SizeViolation::RowEmptyField {
                row: "b0-blank.toml".to_owned(),
                field: "path".to_owned(),
            }]
        )
    );
}

#[test]
fn twin_exc_blank_reason() {
    let tmp = fixture_root();
    let root = tmp.path();
    write_rust_lines(root, "src/a.rs", 1500);
    write_b0_toml(root, &[]);
    write_capped_exception(
        root,
        "b0-a.toml",
        "schema = \"p11scope-size-exception/2\"\npath = \"src/a.rs\"\nmax_lines = 1500\nreason = \"   \"\nplanned_fix = \"twin\"\n",
    );
    commit_base(root);
    assert_eq!(
        check_size_tree(root),
        (
            1,
            vec![SizeViolation::RowEmptyField {
                row: "src/a.rs".to_owned(),
                field: "reason".to_owned(),
            }]
        )
    );
}

#[test]
fn twin_hardcap_boundary_2000_unlisted_only() {
    // Exactly 2,000 lines is not over the limit: unlisted, no hard cap.
    let tmp = fixture_root();
    let root = tmp.path();
    write_rust_lines(root, "src/a.rs", 2000);
    write_b0_toml(root, &[]);
    std::fs::create_dir_all(root.join("architecture/size-exceptions.d")).expect("exceptions dir");
    commit_base(root);
    assert_eq!(
        check_size_tree(root),
        (
            1,
            vec![SizeViolation::Unlisted {
                path: "src/a.rs".to_owned(),
                lines: 2000
            }]
        )
    );
}

#[test]
fn twin_blank_single_item() {
    let tmp = fixture_root();
    let root = tmp.path();
    write_rust_lines(root, "src/a.rs", 1500);
    write_b0_toml(root, &[]);
    write_capped_exception(
        root,
        "b0-a.toml",
        "schema = \"p11scope-size-exception/2\"\npath = \"src/a.rs\"\nmax_lines = 1500\nreason = \"twin\"\nplanned_fix = \"twin\"\nsingle_item = \"   \"\n",
    );
    commit_base(root);
    assert_eq!(
        check_size_tree(root),
        (
            1,
            vec![SizeViolation::RowEmptyField {
                row: "src/a.rs".to_owned(),
                field: "single_item".to_owned(),
            }]
        )
    );
}
