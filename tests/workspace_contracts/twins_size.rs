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
