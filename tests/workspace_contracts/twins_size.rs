//! SPDX-License-Identifier: GPL-3.0-or-later
//! SPDX-FileCopyrightText: 2026 Denis Mingulov <denis@mingulov.com>
//! split-from: tests/workspace_contracts.rs

use super::checks_size::{check_size_tree, parse_mods_for_test};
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

// ---------- test-file class twins (fail-closed design) ----------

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

/// Both violations of a rowless production file over the 2,000 limit.
fn red(path: &str, lines: usize) -> Vec<SizeViolation> {
    vec![unlisted(path, lines), hardcap(path, lines)]
}

#[test]
fn twin_testclass_5001_line_test_file_red() {
    // The 3,000-line companion needs the class: without classification
    // it would be Unlisted and this assertion would fail.
    let tmp = size_fixture(|root| {
        write_rust_lines(root, "tests/big.rs", 5001);
        write_rust_lines(root, "tests/ok.rs", 3000);
    });
    assert_eq!(check_size_tree(tmp.path()), (2, red("tests/big.rs", 5001)));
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
fn twin_testclass_3000_line_test_files_need_no_row() {
    let tmp = size_fixture(|root| {
        write_rust_lines(root, "tests/big.rs", 3000);
        write_rust_lines(root, "crates/discover/tests/cli.rs", 3000);
        write_rust_lines(root, "crates/shared/scopekit-credit/tests/api.rs", 3000);
        write_rust_lines(
            root,
            "crates/shared/scopekit-credit/tests/sub/deep.rs",
            2001,
        );
    });
    assert_eq!(check_size_tree(tmp.path()), (4, Vec::new()));
}

#[test]
fn twin_testclass_2001_line_production_file_red() {
    let tmp = size_fixture(|root| write_rust_lines(root, "src/prod.rs", 2001));
    assert_eq!(check_size_tree(tmp.path()), (1, red("src/prod.rs", 2001)));
}

#[test]
fn twin_testclass_production_1001_still_unlisted() {
    let tmp = size_fixture(|root| write_rust_lines(root, "src/prod.rs", 1001));
    assert_eq!(
        check_size_tree(tmp.path()),
        (1, vec![unlisted("src/prod.rs", 1001)])
    );
}

/// Directories named `tests` below a `src` component are production.
#[test]
fn twin_testclass_src_tests_dirs_are_production() {
    for path in [
        "src/tests/fake.rs",
        "crates/manifest/src/tests/fake.rs",
        "crates/shared/scopekit-credit/src/tests/fake.rs",
        "src/x/tests/fake.rs",
        "src/tests_helper.rs",
        "crates/discover/testsupport/fake.rs",
    ] {
        let tmp = size_fixture(|root| write_rust_lines(root, path, 2001));
        assert_eq!(check_size_tree(tmp.path()), (1, red(path, 2001)), "{path}");
    }
}

/// Plain `#[cfg(test)] mod name;` declarations (no path, no visibility,
/// no other attribute, top level) make a 2,001-line file a test file.
#[test]
fn twin_testclass_plain_declared_forms_are_test_files() {
    let cases: &[(&str, &str, &str)] = &[
        ("src/lib.rs", "#[cfg(test)]\nmod tests;\n", "src/tests.rs"),
        ("src/lib.rs", "#[cfg(test)] mod tests;\n", "src/tests.rs"),
        (
            "src/lib.rs",
            "#![allow(dead_code)]\n#[cfg(test)]\nmod tests;\n",
            "src/tests.rs",
        ),
        (
            "src/lib.rs",
            "#[cfg(test)]\nmod tests;\n",
            "src/tests/mod.rs",
        ),
        ("src/a.rs", "#[cfg(test)]\nmod tests;\n", "src/a/tests.rs"),
        ("src/a/mod.rs", "#[cfg(test)]\nmod t;\n", "src/a/t.rs"),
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
fn twin_testclass_deep_chain_against_sort_order_is_test() {
    // src/zz/aaa.rs sorts before its declarer src/zz/mod.rs, so one
    // fixpoint pass is not enough.
    let tmp = size_fixture(|root| {
        write_rust_with_body(root, "src/lib.rs", "#[cfg(test)]\nmod zz;\n", 10);
        write_rust_with_body(root, "src/zz/mod.rs", "mod aaa;\n", 10);
        write_rust_lines(root, "src/zz/aaa.rs", 2001);
    });
    assert_eq!(check_size_tree(tmp.path()), (3, Vec::new()));
}

/// Each case: files (path, body, lines) where `claimant` must stay
/// production at 2,001 lines.
#[test]
fn twin_testclass_doubtful_or_claimed_files_are_production() {
    let cases: &[(&str, &[(&str, &str)])] = &[
        // comments and literals
        (
            "c-line",
            &[("src/lib.rs", "// #[cfg(test)]\n// mod tests;\n")],
        ),
        (
            "c-block",
            &[("src/lib.rs", "/* #[cfg(test)]\nmod tests; */\n")],
        ),
        (
            "c-string",
            &[(
                "src/lib.rs",
                "const X: &str = \"#[cfg(test)] mod tests;\";\n",
            )],
        ),
        (
            "c-raw",
            &[(
                "src/lib.rs",
                "const X: &str = r#\"\n#[cfg(test)]\nmod tests;\n\"#;\n",
            )],
        ),
        // no attribute / other attributes / cfgs
        ("bare", &[("src/lib.rs", "mod tests;\n")]),
        ("not", &[("src/lib.rs", "#[cfg(not(test))]\nmod tests;\n")]),
        (
            "any",
            &[("src/lib.rs", "#[cfg(any(test, unix))]\nmod tests;\n")],
        ),
        (
            "all",
            &[(
                "src/lib.rs",
                "#[cfg(all(test, feature = \"x\"))]\nmod tests;\n",
            )],
        ),
        ("unix", &[("src/lib.rs", "#[cfg(unix)]\nmod tests;\n")]),
        (
            "both-cfg",
            &[(
                "src/lib.rs",
                "#[cfg(test)]\n#[cfg(not(test))]\nmod tests;\n",
            )],
        ),
        (
            "both-cfg-rev",
            &[(
                "src/lib.rs",
                "#[cfg(not(test))]\n#[cfg(test)]\nmod tests;\n",
            )],
        ),
        (
            "extra-attr",
            &[(
                "src/lib.rs",
                "#[cfg(test)]\n#[allow(dead_code)]\nmod tests;\n",
            )],
        ),
        ("pub", &[("src/lib.rs", "#[cfg(test)]\npub mod tests;\n")]),
        (
            "pub-crate",
            &[("src/lib.rs", "#[cfg(test)]\npub(crate) mod tests;\n")],
        ),
        // attribute of another item
        (
            "other-item",
            &[("src/lib.rs", "#[cfg(test)]\nfn helper() {}\nmod tests;\n")],
        ),
        // inline module and nesting
        (
            "inline",
            &[("src/lib.rs", "#[cfg(test)]\nmod tests {\n}\n")],
        ),
        (
            "nested",
            &[("src/lib.rs", "mod outer {\n#[cfg(test)]\nmod tests;\n}\n")],
        ),
        (
            "nested-cfg-test-outer",
            &[("src/lib.rs", "#[cfg(test)]\nmod outer {\nmod tests;\n}\n")],
        ),
        // macro token trees of every delimiter kind
        (
            "macro-rules",
            &[(
                "src/lib.rs",
                "macro_rules! m {\n() => {\n#[cfg(test)]\nmod tests;\n};\n}\n",
            )],
        ),
        (
            "macro-paren",
            &[("src/lib.rs", "swallow!(#[cfg(test)] mod tests;);\n")],
        ),
        (
            "macro-square",
            &[("src/lib.rs", "swallow![#[cfg(test)] mod tests;];\n")],
        ),
        (
            "macro-brace",
            &[("src/lib.rs", "swallow! { #[cfg(test)] mod tests; }\n")],
        ),
        // #[path] in every position
        (
            "path-after",
            &[(
                "src/lib.rs",
                "#[cfg(test)]\n#[path = \"tests.rs\"]\nmod t;\n",
            )],
        ),
        (
            "path-before",
            &[(
                "src/lib.rs",
                "#[path = \"tests.rs\"]\n#[cfg(test)]\nmod t;\n",
            )],
        ),
        // unterminated attribute: doubt, no panic
        (
            "unterminated",
            &[("src/lib.rs", "#[cfg(test)]\nmod tests;\n#[derive(")],
        ),
        (
            "unterminated-hash-bracket",
            &[("src/lib.rs", "#[cfg(test)]\nmod tests;\n#[")],
        ),
        // declared name does not resolve to the claimant
        (
            "other-name",
            &[("src/lib.rs", "#[cfg(test)]\nmod other;\n")],
        ),
        // nobody declares it
        ("orphan", &[("src/lib.rs", "")]),
    ];
    for (label, parents) in cases {
        let tmp = size_fixture(|root| {
            for (path, body) in *parents {
                write_rust_with_body(root, path, body, 10);
            }
            write_rust_lines(root, "src/tests.rs", 2001);
        });
        let (_, violations) = check_size_tree(tmp.path());
        assert_eq!(violations, red("src/tests.rs", 2001), "{label}");
    }
}

#[test]
fn twin_testclass_unterminated_attribute_yields_doubt() {
    for text in ["#[", "#[cfg(test)]\nmod tests;\n#[derive(", "#![", "#[a[b]"] {
        let (refs, doubt) = parse_mods_for_test(text);
        assert!(doubt, "{text:?}");
        assert!(refs.is_empty(), "{text:?}");
    }
}

#[test]
fn twin_testclass_path_include_from_test_module_stays_production() {
    // src/big.rs is production-reachable and merely included by a test.
    let tmp = size_fixture(|root| {
        write_rust_with_body(
            root,
            "src/lib.rs",
            "mod big;\n#[cfg(test)]\nmod tests;\n",
            10,
        );
        write_rust_with_body(root, "src/tests.rs", "#[path = \"big.rs\"]\nmod b;\n", 10);
        write_rust_lines(root, "src/big.rs", 2001);
    });
    assert_eq!(check_size_tree(tmp.path()), (3, red("src/big.rs", 2001)));
    // Included only through #[path]: still production.
    let tmp = size_fixture(|root| {
        write_rust_with_body(root, "src/lib.rs", "#[cfg(test)]\nmod tests;\n", 10);
        write_rust_with_body(root, "src/tests.rs", "#[path = \"big.rs\"]\nmod b;\n", 10);
        write_rust_lines(root, "src/big.rs", 2001);
    });
    assert_eq!(check_size_tree(tmp.path()), (3, red("src/big.rs", 2001)));
}

#[test]
fn twin_testclass_integration_test_path_include_stays_production() {
    let tmp = size_fixture(|root| {
        write_rust_with_body(root, "src/lib.rs", "mod prod;\n", 10);
        write_rust_with_body(
            root,
            "tests/claim.rs",
            "#[path = \"../src/prod.rs\"]\nmod prod;\n",
            10,
        );
        write_rust_lines(root, "src/prod.rs", 2001);
    });
    assert_eq!(check_size_tree(tmp.path()), (3, red("src/prod.rs", 2001)));
}

#[test]
fn twin_testclass_file_reached_both_ways_is_production() {
    // Production declaration of the same file next to a test one.
    let cases: &[&str] = &[
        "mod tests;\n#[cfg(test)]\nmod tests;\n",
        "#[cfg(test)]\nmod tests;\nmod tests;\n",
        "#[cfg(test)]\nmod tests;\n#[cfg(not(test))]\nmod tests;\n",
        "#[cfg(test)]\nmod tests;\n#[path = \"tests.rs\"]\nmod again;\n",
        "#[cfg(test)]\nmod tests;\nmacro_rules! m { () => { mod tests; } }\n",
    ];
    for body in cases {
        let tmp = size_fixture(|root| {
            write_rust_with_body(root, "src/lib.rs", body, 10);
            write_rust_lines(root, "src/tests.rs", 2001);
        });
        assert_eq!(
            check_size_tree(tmp.path()),
            (2, red("src/tests.rs", 2001)),
            "{body:?}"
        );
    }
    // Reached from two parents: one test, one production.
    let tmp = size_fixture(|root| {
        write_rust_with_body(root, "src/lib.rs", "#[cfg(test)]\nmod x;\nmod a;\n", 10);
        write_rust_with_body(
            root,
            "src/a.rs",
            "#[cfg(test)]\n#[path = \"x.rs\"]\nmod y;\n",
            10,
        );
        write_rust_lines(root, "src/x.rs", 2001);
    });
    assert_eq!(check_size_tree(tmp.path()), (3, red("src/x.rs", 2001)));
}

#[test]
fn twin_testclass_descendant_declarations_follow_the_same_rule() {
    // Child of a test file: negated cfg, path, visibility, macro and
    // inline module declarations do not extend the class.
    let cases: &[&str] = &[
        "#[cfg(not(test))]\nmod child;\n",
        "#[path = \"child.rs\"]\nmod c;\n",
        "pub mod child;\n",
        "m! { mod child; }\n",
        "mod inline {\nmod child;\n}\n",
    ];
    for body in cases {
        let tmp = size_fixture(|root| {
            write_rust_with_body(root, "src/lib.rs", "#[cfg(test)]\nmod tests;\n", 10);
            write_rust_with_body(root, "src/tests.rs", body, 10);
            write_rust_lines(root, "src/tests/child.rs", 2001);
            write_rust_lines(root, "src/child.rs", 2001);
        });
        let (_, violations) = check_size_tree(tmp.path());
        let mut want = red("src/child.rs", 2001);
        want.extend(red("src/tests/child.rs", 2001));
        want.sort();
        assert_eq!(violations, want, "{body:?}");
    }
}

#[test]
fn twin_testclass_nested_declaration_taints_deeper_same_name_files() {
    // src/a.rs declares `inner { mod tests; }` (rustc: src/a/inner/tests.rs)
    // while src/a/inner.rs plainly declares the same file with cfg(test).
    let tmp = size_fixture(|root| {
        write_rust_with_body(root, "src/lib.rs", "mod a;\n", 10);
        write_rust_with_body(root, "src/a.rs", "mod inner {\nmod tests;\n}\n", 10);
        write_rust_with_body(root, "src/a/inner.rs", "#[cfg(test)]\nmod tests;\n", 10);
        write_rust_lines(root, "src/a/inner/tests.rs", 2001);
    });
    assert_eq!(
        check_size_tree(tmp.path()),
        (4, red("src/a/inner/tests.rs", 2001))
    );
}

#[test]
fn twin_testclass_declaring_parent_stays_production() {
    let tmp = size_fixture(|root| {
        write_rust_with_body(root, "src/lib.rs", "#[cfg(test)]\nmod tests;\n", 2001);
        write_rust_lines(root, "src/tests.rs", 10);
    });
    assert_eq!(check_size_tree(tmp.path()), (2, red("src/lib.rs", 2001)));
}

#[test]
fn twin_testclass_path_loaded_file_children_resolve_beside_it() {
    // rustc: a file loaded through #[path] resolves plain children
    // beside itself, not under a directory named after its stem.
    let tmp = size_fixture(|root| {
        write_rust_with_body(
            root,
            "src/main.rs",
            "#[path = \"vendor/loaded.rs\"]\nmod loaded;\n",
            10,
        );
        write_rust_with_body(
            root,
            "src/vendor/loaded.rs",
            "#[cfg(test)]\nmod tests;\n",
            10,
        );
        write_rust_lines(root, "src/vendor/tests.rs", 2001);
        write_rust_lines(root, "src/vendor/loaded/tests.rs", 2001);
    });
    assert_eq!(
        check_size_tree(tmp.path()),
        (4, red("src/vendor/loaded/tests.rs", 2001))
    );
}

#[test]
fn twin_testclass_path_escaping_the_root_is_clamped_and_taints() {
    // `../../src/x.rs` from src/lib.rs leaves the root; clamped, it
    // aliases src/x.rs, so the second (non-plain) reference makes the
    // file production instead of vanishing.
    let tmp = size_fixture(|root| {
        write_rust_with_body(
            root,
            "src/lib.rs",
            "#[cfg(test)]\nmod x;\n#[cfg(test)]\n#[path = \"../../src/x.rs\"]\nmod y;\n",
            10,
        );
        write_rust_lines(root, "src/x.rs", 2001);
    });
    assert_eq!(check_size_tree(tmp.path()), (2, red("src/x.rs", 2001)));
}

#[test]
fn twin_testclass_existing_rows_keep_their_caps_and_stay_valid() {
    let tmp = fixture_root();
    let root = tmp.path();
    write_rust_lines(root, "tests/a.rs", 2500);
    write_rust_lines(root, "tests/b.rs", 2500);
    write_b0_toml(root, &[("tests/a.rs", 2500)]);
    write_exception_row(root, "b0-b.toml", "tests/b.rs", 2500);
    commit_base(root);
    // Unchanged: both rows valid, nothing stale, no single item needed.
    assert_eq!(check_size_tree(root), (2, Vec::new()));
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
    assert!(
        !violations.iter().any(|violation| matches!(
            violation,
            SizeViolation::Stale { .. } | SizeViolation::RowMissingField { .. }
        )),
        "{violations:?}"
    );
}

#[test]
fn twin_testclass_stale_threshold_stays_1000_for_test_files() {
    // 1,000 lines: the row is stale (class target does not move it).
    let tmp = fixture_root();
    let root = tmp.path();
    write_rust_lines(root, "tests/a.rs", 1000);
    write_b0_toml(root, &[]);
    write_exception_row(root, "b0-a.toml", "tests/a.rs", 1000);
    commit_base(root);
    assert_eq!(
        check_size_tree(root),
        (
            1,
            vec![SizeViolation::Stale {
                path: "tests/a.rs".to_owned()
            }]
        )
    );
    // 1,001 lines: the row is valid although the file needs none.
    let tmp = fixture_root();
    let root = tmp.path();
    write_rust_lines(root, "tests/a.rs", 1001);
    write_b0_toml(root, &[]);
    write_exception_row(root, "b0-a.toml", "tests/a.rs", 1001);
    commit_base(root);
    assert_eq!(check_size_tree(root), (1, Vec::new()));
}

#[test]
fn twin_testclass_single_item_limit_is_5000_for_test_files() {
    for (lines, want_item_missing) in [(2001, false), (3001, false), (5000, false), (5001, true)] {
        let tmp = fixture_root();
        let root = tmp.path();
        write_rust_lines(root, "tests/a.rs", lines);
        write_b0_toml(root, &[]);
        write_exception_row(root, "b0-a.toml", "tests/a.rs", lines);
        commit_base(root);
        let want = if want_item_missing {
            vec![SizeViolation::RowMissingField {
                row: "tests/a.rs".to_owned(),
                field: "single_item".to_owned(),
            }]
        } else {
            Vec::new()
        };
        assert_eq!(check_size_tree(root), (1, want), "{lines}");
    }
}

#[test]
fn twin_testclass_parser_units() {
    let (refs, doubt) = parse_mods_for_test(
        "#![allow(x)]\n#[cfg(test)]\n#[path = \"p.rs\"]\npub(in crate::x) mod a;\nmod b;\n#[cfg(test)]\nmod c {\n}\n#[cfg(test)]\nmod d;\nfoo!(mod e;);\n",
    );
    assert!(!doubt);
    assert_eq!(
        refs,
        vec![
            ("a".to_owned(), Some("p.rs".to_owned()), "other", false),
            ("b".to_owned(), None, "bare", false),
            ("d".to_owned(), None, "cfg_test", false),
            ("e".to_owned(), None, "other", true),
        ]
    );
}
