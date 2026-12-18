//! SPDX-License-Identifier: GPL-3.0-or-later
//! SPDX-FileCopyrightText: 2026 Denis Mingulov <denis@mingulov.com>
//! split-from: tests/workspace_contracts.rs

use super::checks_size::{check_size_tree, mod_decls_for_test};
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

// ---------- test-file class twins ----------

/// `body` followed by comment filler up to exactly `total` lines.
fn write_rust_with_body(root: &Path, rel: &str, body: &str, total: usize) {
    let mut text = body.to_owned();
    if !text.ends_with('\n') {
        text.push('\n');
    }
    let have = text.matches('\n').count();
    for number in have..total {
        text.push_str(&format!("// fixture line {number}\n"));
    }
    write_file(root, rel, &text);
}

fn size_fixture(build: impl FnOnce(&Path)) -> tempfile::TempDir {
    let tmp = fixture_root();
    let root = tmp.path();
    build(root);
    write_b0_toml(root, &[]);
    std::fs::create_dir_all(root.join("architecture/size-exceptions.d")).expect("exceptions dir");
    commit_base(root);
    tmp
}

fn unlisted(path: &str, lines: usize) -> SizeViolation {
    SizeViolation::Unlisted {
        path: path.to_owned(),
        lines,
    }
}

fn hardcap(path: &str, lines: usize) -> SizeViolation {
    SizeViolation::HardCap {
        path: path.to_owned(),
        lines,
    }
}

#[test]
fn twin_testclass_5001_line_test_file_red() {
    let tmp = size_fixture(|root| write_rust_lines(root, "tests/big.rs", 5001));
    assert_eq!(
        check_size_tree(tmp.path()),
        (
            1,
            vec![
                unlisted("tests/big.rs", 5001),
                hardcap("tests/big.rs", 5001)
            ]
        )
    );
}

#[test]
fn twin_testclass_5000_line_test_file_needs_row_not_hardcap() {
    let tmp = size_fixture(|root| write_rust_lines(root, "tests/big.rs", 5000));
    assert_eq!(
        check_size_tree(tmp.path()),
        (1, vec![unlisted("tests/big.rs", 5000)])
    );
}

#[test]
fn twin_testclass_3001_line_test_file_without_row_red() {
    let tmp = size_fixture(|root| write_rust_lines(root, "tests/big.rs", 3001));
    assert_eq!(
        check_size_tree(tmp.path()),
        (1, vec![unlisted("tests/big.rs", 3001)])
    );
}

#[test]
fn twin_testclass_3000_line_test_file_needs_no_row() {
    let tmp = size_fixture(|root| {
        write_rust_lines(root, "tests/big.rs", 3000);
        write_rust_lines(root, "crates/discover/tests/cli.rs", 3000);
    });
    assert_eq!(check_size_tree(tmp.path()), (2, Vec::new()));
}

#[test]
fn twin_testclass_2001_line_production_file_red() {
    let tmp = size_fixture(|root| write_rust_lines(root, "src/prod.rs", 2001));
    assert_eq!(
        check_size_tree(tmp.path()),
        (
            1,
            vec![unlisted("src/prod.rs", 2001), hardcap("src/prod.rs", 2001)]
        )
    );
}

#[test]
fn twin_testclass_production_1001_still_unlisted() {
    let tmp = size_fixture(|root| write_rust_lines(root, "src/prod.rs", 1001));
    assert_eq!(
        check_size_tree(tmp.path()),
        (1, vec![unlisted("src/prod.rs", 1001)])
    );
}

/// Each parent body declares `src/x.rs`-style test files; the declared
/// 2,001-line file must be classified as a test file (green).
#[test]
fn twin_testclass_declared_forms_are_test_files() {
    // (parent path, parent body, declared file)
    let cases: &[(&str, &str, &str)] = &[
        ("src/lib.rs", "#[cfg(test)]\nmod tests;\n", "src/tests.rs"),
        ("src/lib.rs", "#[cfg(test)] mod tests;\n", "src/tests.rs"),
        (
            "src/lib.rs",
            "#[cfg(test)]\nmod tests;\n",
            "src/tests/mod.rs",
        ),
        ("src/a.rs", "#[cfg(test)]\nmod tests;\n", "src/a/tests.rs"),
        (
            "src/a/mod.rs",
            "#[cfg(test)]\npub(crate) mod t;\n",
            "src/a/t.rs",
        ),
        (
            "src/a.rs",
            "#[cfg(test)]\n#[path = \"a_tests.rs\"]\nmod t;\n",
            "src/a_tests.rs",
        ),
        (
            "src/a.rs",
            "#[path = \"x/../a_tests.rs\"]\n#[cfg(test)]\n#[allow(dead_code)]\nmod t;\n",
            "src/a_tests.rs",
        ),
        (
            "src/main.rs",
            "// header\n#[cfg(test)]\nmod t;\n",
            "src/t.rs",
        ),
        ("src/bin/tool.rs", "#[cfg(test)]\nmod t;\n", "src/bin/t.rs"),
        (
            "crates/manifest/src/lib.rs",
            "#[cfg(test)]\nmod t;\n",
            "crates/manifest/src/t.rs",
        ),
    ];
    for (parent, body, declared) in cases {
        let tmp = size_fixture(|root| {
            write_rust_with_body(root, parent, body, 10);
            write_rust_lines(root, declared, 2001);
        });
        assert_eq!(
            check_size_tree(tmp.path()),
            (2, Vec::new()),
            "{parent} declares {declared}"
        );
    }
}

#[test]
fn twin_testclass_descendant_of_test_file_is_test() {
    let tmp = size_fixture(|root| {
        write_rust_with_body(root, "src/lib.rs", "#[cfg(test)]\nmod tests;\n", 10);
        write_rust_with_body(root, "src/tests.rs", "mod helpers;\n", 10);
        write_rust_lines(root, "src/tests/helpers.rs", 2001);
    });
    assert_eq!(check_size_tree(tmp.path()), (3, Vec::new()));
}

#[test]
fn twin_testclass_deep_descendant_chain_is_test() {
    // The chain runs against the sort order, so one pass is not enough.
    let tmp = size_fixture(|root| {
        write_rust_with_body(root, "src/lib.rs", "#[cfg(test)]\nmod tests;\n", 10);
        write_rust_with_body(root, "src/tests.rs", "#[path = \"mid.rs\"]\nmod mid;\n", 10);
        write_rust_with_body(root, "src/mid.rs", "#[path = \"aaa.rs\"]\nmod aaa;\n", 10);
        write_rust_lines(root, "src/aaa.rs", 2001);
    });
    assert_eq!(check_size_tree(tmp.path()), (4, Vec::new()));
}

/// Files that only claim to be test files stay production: the same
/// 2,001-line file is red under each claim.
#[test]
fn twin_testclass_claims_without_declaration_are_production() {
    // (parent path, parent body, claimant, claimant body)
    let cases: &[(&str, &str, &str, &str)] = &[
        // comment in the parent
        (
            "src/lib.rs",
            "// #[cfg(test)]\n// mod tests;\n",
            "src/tests.rs",
            "",
        ),
        // block comment
        (
            "src/lib.rs",
            "/* #[cfg(test)]\nmod tests; */\n",
            "src/tests.rs",
            "",
        ),
        // string literal and raw string literal
        (
            "src/lib.rs",
            "const X: &str = \"#[cfg(test)] mod tests;\";\n",
            "src/tests.rs",
            "",
        ),
        (
            "src/lib.rs",
            "const X: &str = r#\"\n#[cfg(test)]\nmod tests;\n\"#;\n",
            "src/tests.rs",
            "",
        ),
        // plain mod declaration without the attribute
        ("src/lib.rs", "mod tests;\n", "src/tests.rs", ""),
        // other single-word cfg
        (
            "src/lib.rs",
            "#[cfg(unix)]\nmod tests;\n",
            "src/tests.rs",
            "",
        ),
        // negated and compound cfg
        (
            "src/lib.rs",
            "#[cfg(not(test))]\nmod tests;\n",
            "src/tests.rs",
            "",
        ),
        (
            "src/lib.rs",
            "#[cfg(any(test, unix))]\nmod tests;\n",
            "src/tests.rs",
            "",
        ),
        // the attribute belongs to a different item
        (
            "src/lib.rs",
            "#[cfg(test)]\nfn helper() {}\nmod tests;\n",
            "src/tests.rs",
            "",
        ),
        // inline test module in the parent: nothing is declared
        (
            "src/lib.rs",
            "#[cfg(test)]\nmod tests {\n}\n",
            "src/tests.rs",
            "",
        ),
        // declaration nested in an inline module (not depth 0)
        (
            "src/lib.rs",
            "mod outer {\n#[cfg(test)]\nmod tests;\n}\n",
            "src/tests.rs",
            "",
        ),
        // the claimant mentions the attribute itself
        (
            "src/lib.rs",
            "",
            "src/tests.rs",
            "#[cfg(test)]\nmod inner {\n}\n",
        ),
        // a `tests` directory that is not a root or crate test tree
        ("src/lib.rs", "", "src/tests/fake.rs", ""),
        (
            "crates/manifest/src/tests/fake.rs",
            "",
            "crates/manifest/src/tests/other.rs",
            "",
        ),
        // a file name that merely contains the word tests
        ("src/lib.rs", "", "src/tests_helper.rs", ""),
        // declared name does not resolve to the claimant
        (
            "src/lib.rs",
            "#[cfg(test)]\nmod other;\n",
            "src/tests.rs",
            "",
        ),
    ];
    for (parent, parent_body, claimant, claimant_body) in cases {
        let tmp = size_fixture(|root| {
            if parent != claimant && !parent.is_empty() {
                write_rust_with_body(root, parent, parent_body, 10);
            }
            write_rust_with_body(root, claimant, claimant_body, 2001);
        });
        let (_, violations) = check_size_tree(tmp.path());
        assert_eq!(
            violations,
            vec![unlisted(claimant, 2001), hardcap(claimant, 2001)],
            "{parent} claims {claimant}"
        );
    }
}

#[test]
fn twin_testclass_declaring_parent_stays_production() {
    // The parent that declares a test module is itself production.
    let tmp = size_fixture(|root| {
        write_rust_with_body(root, "src/lib.rs", "#[cfg(test)]\nmod tests;\n", 2001);
        write_rust_lines(root, "src/tests.rs", 10);
    });
    assert_eq!(
        check_size_tree(tmp.path()),
        (
            2,
            vec![unlisted("src/lib.rs", 2001), hardcap("src/lib.rs", 2001)]
        )
    );
}

#[test]
fn twin_testclass_existing_rows_keep_their_caps() {
    // A B0 row and an exception row on a test file stay enforced.
    let tmp = fixture_root();
    let root = tmp.path();
    write_rust_lines(root, "tests/a.rs", 2500);
    write_rust_lines(root, "tests/b.rs", 2500);
    write_b0_toml(root, &[("tests/a.rs", 2500)]);
    write_exception_row(root, "b0-b.toml", "tests/b.rs", 2500);
    commit_base(root);
    write_rust_lines(root, "tests/a.rs", 2501);
    write_rust_lines(root, "tests/b.rs", 2501);
    stage_all(root);
    let (_, violations) = check_size_tree(root);
    assert!(
        violations.contains(&SizeViolation::Grown {
            path: "tests/a.rs".to_owned(),
            lines: 2501,
            max: 2500
        }),
        "{violations:?}"
    );
    assert!(
        violations.contains(&SizeViolation::OverCap {
            path: "tests/b.rs".to_owned(),
            lines: 2501,
            max: 2500
        }),
        "{violations:?}"
    );
    // A test file under the class limit needs no single-item field.
    assert!(
        !violations
            .iter()
            .any(|violation| matches!(violation, SizeViolation::RowMissingField { .. })),
        "{violations:?}"
    );
}

#[test]
fn twin_testclass_mod_decl_parser_units() {
    let decls = mod_decls_for_test(
        "#[cfg(test)]\n#[path = \"p.rs\"]\npub(in crate::x) mod a;\nmod b;\n#[cfg(test)]\nmod c {\n}\n#[cfg(test)]\nmod d;\n",
    );
    assert_eq!(
        decls,
        vec![
            ("a".to_owned(), Some("p.rs".to_owned()), true),
            ("b".to_owned(), None, false),
            ("d".to_owned(), None, true),
        ]
    );
}
