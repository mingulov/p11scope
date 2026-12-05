//! SPDX-License-Identifier: GPL-3.0-or-later
//! SPDX-FileCopyrightText: 2026 Denis Mingulov <denis@mingulov.com>
//! split-from: tests/workspace_contracts.rs

use super::checks_size::check_size_tree;
use super::*;

// ---------- base-comparison twins: rows vs the fixed base tree ----------

#[test]
fn twin_base_raised_row() {
    let tmp = base_fixture(
        |root| {
            write_rust_lines(root, "src/a.rs", 100);
            write_b0_toml(root, &[("src/a.rs", 100)]);
            std::fs::create_dir_all(root.join("architecture/size-exceptions.d"))
                .expect("exceptions dir");
        },
        |root| {
            write_b0_toml(root, &[("src/a.rs", 200)]);
        },
    );
    let root = tmp.path();
    assert_eq!(
        check_size_tree(root),
        (
            1,
            vec![SizeViolation::BaseMismatch {
                path: "src/a.rs".to_owned(),
                max: 200,
                base: Some(100)
            }]
        )
    );
}

#[test]
fn twin_base_raised_committed() {
    // B2's scenario: the raised row is committed (clean tree) and must
    // still fail, because the base is fixed, not HEAD.
    let tmp = fixture_root();
    let root = tmp.path();
    write_rust_lines(root, "src/a.rs", 100);
    write_b0_toml(root, &[("src/a.rs", 100)]);
    std::fs::create_dir_all(root.join("architecture/size-exceptions.d")).expect("exceptions dir");
    write_file(root, "architecture/size-base.txt", "base\n");
    git_commit_all(root);
    git_tag(root, "base");
    write_b0_toml(root, &[("src/a.rs", 200)]);
    git_commit_all(root);
    assert_eq!(
        check_size_tree(root),
        (
            1,
            vec![SizeViolation::BaseMismatch {
                path: "src/a.rs".to_owned(),
                max: 200,
                base: Some(100)
            }]
        )
    );
}

#[test]
fn twin_base_new_row_over_limit() {
    let tmp = base_fixture(
        |root| {
            write_b0_toml(root, &[]);
            std::fs::create_dir_all(root.join("architecture/size-exceptions.d"))
                .expect("exceptions dir");
        },
        |root| {
            write_rust_lines(root, "src/big.rs", 5000);
            write_b0_toml(root, &[("src/big.rs", 5000)]);
        },
    );
    let root = tmp.path();
    assert_eq!(
        check_size_tree(root),
        (
            1,
            vec![
                SizeViolation::BaseMismatch {
                    path: "src/big.rs".to_owned(),
                    max: 5000,
                    base: None
                },
                SizeViolation::HardCap {
                    path: "src/big.rs".to_owned(),
                    lines: 5000
                },
            ]
        )
    );
}

#[test]
fn twin_base_new_row_mid_band() {
    // No base entry, present file, 1,000 < row <= 2,000: the base delta
    // itself must fail (OverRecorded), not just the hard-cap rule.
    let tmp = base_fixture(
        |root| {
            write_b0_toml(root, &[]);
            std::fs::create_dir_all(root.join("architecture/size-exceptions.d"))
                .expect("exceptions dir");
        },
        |root| {
            write_rust_lines(root, "src/mid.rs", 1500);
            write_b0_toml(root, &[("src/mid.rs", 1500)]);
        },
    );
    let root = tmp.path();
    assert_eq!(
        check_size_tree(root),
        (
            1,
            vec![SizeViolation::BaseMismatch {
                path: "src/mid.rs".to_owned(),
                max: 1500,
                base: None
            }]
        )
    );
}

#[test]
fn twin_base_new_row_committed() {
    let tmp = fixture_root();
    let root = tmp.path();
    write_b0_toml(root, &[]);
    std::fs::create_dir_all(root.join("architecture/size-exceptions.d")).expect("exceptions dir");
    write_file(root, "architecture/size-base.txt", "base\n");
    git_commit_all(root);
    git_tag(root, "base");
    write_rust_lines(root, "src/big.rs", 5000);
    write_b0_toml(root, &[("src/big.rs", 5000)]);
    git_commit_all(root);
    assert_eq!(
        check_size_tree(root),
        (
            1,
            vec![
                SizeViolation::BaseMismatch {
                    path: "src/big.rs".to_owned(),
                    max: 5000,
                    base: None
                },
                SizeViolation::HardCap {
                    path: "src/big.rs".to_owned(),
                    lines: 5000
                },
            ]
        )
    );
}

#[test]
fn twin_base_boundary_equal() {
    let tmp = base_fixture(
        |root| {
            write_rust_lines(root, "src/a.rs", 100);
            write_b0_toml(root, &[("src/a.rs", 100)]);
            std::fs::create_dir_all(root.join("architecture/size-exceptions.d"))
                .expect("exceptions dir");
        },
        |_| {},
    );
    assert_eq!(check_size_tree(tmp.path()), (1, Vec::new()));
}

#[test]
fn twin_base_unresolvable() {
    let tmp = fixture_root();
    let root = tmp.path();
    write_rust_lines(root, "src/a.rs", 10);
    write_b0_toml(root, &[]);
    std::fs::create_dir_all(root.join("architecture/size-exceptions.d")).expect("exceptions dir");
    write_file(root, "architecture/size-base.txt", "no-such-ref-xyz\n");
    stage_all(root);
    assert_eq!(
        check_size_tree(root),
        (
            1,
            vec![SizeViolation::BaseUnresolvable {
                base: "no-such-ref-xyz".to_owned()
            }]
        )
    );
}

#[test]
fn twin_base_missing_txt() {
    let tmp = fixture_root();
    let root = tmp.path();
    write_rust_lines(root, "src/a.rs", 10);
    write_b0_toml(root, &[]);
    std::fs::create_dir_all(root.join("architecture/size-exceptions.d")).expect("exceptions dir");
    stage_all(root);
    assert_eq!(check_size_tree(root), (1, vec![SizeViolation::MissingBase]));
}

#[test]
fn twin_base_empty_txt() {
    let tmp = fixture_root();
    let root = tmp.path();
    write_rust_lines(root, "src/a.rs", 10);
    write_b0_toml(root, &[]);
    std::fs::create_dir_all(root.join("architecture/size-exceptions.d")).expect("exceptions dir");
    write_file(root, "architecture/size-base.txt", "");
    stage_all(root);
    assert_eq!(check_size_tree(root), (1, vec![SizeViolation::BadBase]));
}

#[test]
fn twin_base_blank_txt() {
    let tmp = fixture_root();
    let root = tmp.path();
    write_rust_lines(root, "src/a.rs", 10);
    write_b0_toml(root, &[]);
    std::fs::create_dir_all(root.join("architecture/size-exceptions.d")).expect("exceptions dir");
    write_file(root, "architecture/size-base.txt", "   \n");
    stage_all(root);
    assert_eq!(check_size_tree(root), (1, vec![SizeViolation::BadBase]));
}

#[test]
fn twin_base_multi_txt() {
    let tmp = fixture_root();
    let root = tmp.path();
    write_rust_lines(root, "src/a.rs", 10);
    write_b0_toml(root, &[]);
    std::fs::create_dir_all(root.join("architecture/size-exceptions.d")).expect("exceptions dir");
    write_file(root, "architecture/size-base.txt", "base\nextra\n");
    stage_all(root);
    assert_eq!(check_size_tree(root), (1, vec![SizeViolation::BadBase]));
}

#[test]
fn twin_base_empty_tables_clean() {
    let tmp = base_fixture(
        |root| {
            write_rust_lines(root, "src/a.rs", 10);
            write_b0_toml(root, &[]);
            std::fs::create_dir_all(root.join("architecture/size-exceptions.d"))
                .expect("exceptions dir");
        },
        |_| {},
    );
    assert_eq!(check_size_tree(tmp.path()), (1, Vec::new()));
}

// ---------- readability twins: every listed file is accountable ----------

#[test]
fn twin_unreadable_deleted_staged() {
    // Plain `rm` (not `git rm`): the path stays staged, so ls-files
    // lists it, but it cannot be read.
    let tmp = fixture_root();
    let root = tmp.path();
    write_rust_lines(root, "src/a.rs", 2000);
    write_b0_toml(root, &[]);
    std::fs::create_dir_all(root.join("architecture/size-exceptions.d")).expect("exceptions dir");
    write_file(root, "architecture/size-base.txt", "base\n");
    git_commit_all(root);
    git_tag(root, "base");
    std::fs::remove_file(root.join("src/a.rs")).expect("remove file");
    assert_eq!(
        check_size_tree(root),
        (
            0,
            vec![SizeViolation::Unreadable {
                path: "src/a.rs".to_owned()
            }]
        )
    );
}

#[test]
fn twin_unreadable_dangling_symlink() {
    let tmp = fixture_root();
    let root = tmp.path();
    std::fs::create_dir_all(root.join("src")).expect("src dir");
    std::os::unix::fs::symlink("nowhere.rs", root.join("src/link.rs")).expect("symlink");
    write_b0_toml(root, &[]);
    std::fs::create_dir_all(root.join("architecture/size-exceptions.d")).expect("exceptions dir");
    write_file(root, "architecture/size-base.txt", "base\n");
    git_commit_all(root);
    git_tag(root, "base");
    assert_eq!(
        check_size_tree(root),
        (
            0,
            vec![SizeViolation::Unreadable {
                path: "src/link.rs".to_owned()
            }]
        )
    );
}

#[test]
fn twin_no_skips_counted() {
    // Tracked files count wherever they live: no hidden/target skips.
    let tmp = fixture_root();
    let root = tmp.path();
    write_rust_lines(root, "src/ok.rs", 10);
    write_rust_lines(root, "src/target/huge.rs", 5000);
    write_rust_lines(root, "src/.hidden/huge.rs", 5000);
    write_b0_toml(root, &[]);
    std::fs::create_dir_all(root.join("architecture/size-exceptions.d")).expect("exceptions dir");
    write_file(root, "architecture/size-base.txt", "base\n");
    git_commit_all(root);
    git_tag(root, "base");
    assert_eq!(
        check_size_tree(root),
        (
            3,
            vec![
                SizeViolation::Unlisted {
                    path: "src/.hidden/huge.rs".to_owned(),
                    lines: 5000
                },
                SizeViolation::Unlisted {
                    path: "src/target/huge.rs".to_owned(),
                    lines: 5000
                },
                SizeViolation::HardCap {
                    path: "src/.hidden/huge.rs".to_owned(),
                    lines: 5000
                },
                SizeViolation::HardCap {
                    path: "src/target/huge.rs".to_owned(),
                    lines: 5000
                },
            ]
        )
    );
}

// ---------- cap and single-item twins ----------

#[test]
fn twin_overcap_fires() {
    let tmp = base_fixture(
        |root| {
            write_rust_lines(root, "src/a.rs", 1500);
            write_b0_toml(root, &[]);
            write_capped_exception(
                root,
                "b0-a.toml",
                "schema = \"p11scope-size-exception/2\"\npath = \"src/a.rs\"\nmax_lines = 1500\nreason = \"twin\"\nplanned_fix = \"twin\"\n",
            );
        },
        |root| {
            write_rust_lines(root, "src/a.rs", 1501);
        },
    );
    let root = tmp.path();
    assert_eq!(
        check_size_tree(root),
        (
            1,
            vec![SizeViolation::OverCap {
                path: "src/a.rs".to_owned(),
                lines: 1501,
                max: 1500
            }]
        )
    );
}

#[test]
fn twin_overcap_boundary_clean() {
    let tmp = base_fixture(
        |root| {
            write_rust_lines(root, "src/a.rs", 1500);
            write_b0_toml(root, &[]);
            write_capped_exception(
                root,
                "b0-a.toml",
                "schema = \"p11scope-size-exception/2\"\npath = \"src/a.rs\"\nmax_lines = 1500\nreason = \"twin\"\nplanned_fix = \"twin\"\n",
            );
        },
        |_| {},
    );
    assert_eq!(check_size_tree(tmp.path()), (1, Vec::new()));
}

#[test]
fn twin_single_missing() {
    let tmp = base_fixture(
        |root| {
            write_rust_lines(root, "src/a.rs", 2500);
            write_b0_toml(root, &[]);
            write_capped_exception(
                root,
                "b0-a.toml",
                "schema = \"p11scope-size-exception/2\"\npath = \"src/a.rs\"\nmax_lines = 2500\nreason = \"twin\"\nplanned_fix = \"twin\"\n",
            );
        },
        |_| {},
    );
    let root = tmp.path();
    assert_eq!(
        check_size_tree(root),
        (
            1,
            vec![SizeViolation::RowMissingField {
                row: "src/a.rs".to_owned(),
                field: "single_item".to_owned()
            }]
        )
    );
}

#[test]
fn twin_single_empty() {
    let tmp = base_fixture(
        |root| {
            write_rust_lines(root, "src/a.rs", 2500);
            write_b0_toml(root, &[]);
            write_capped_exception(
                root,
                "b0-a.toml",
                "schema = \"p11scope-size-exception/2\"\npath = \"src/a.rs\"\nmax_lines = 2500\nreason = \"twin\"\nplanned_fix = \"twin\"\nsingle_item = \"\"\n",
            );
        },
        |_| {},
    );
    let root = tmp.path();
    assert_eq!(
        check_size_tree(root),
        (
            1,
            vec![SizeViolation::RowEmptyField {
                row: "src/a.rs".to_owned(),
                field: "single_item".to_owned()
            }]
        )
    );
}

#[test]
fn twin_small_with_item_clean() {
    let tmp = base_fixture(
        |root| {
            write_rust_lines(root, "src/a.rs", 1500);
            write_b0_toml(root, &[]);
            write_capped_exception(
                root,
                "b0-a.toml",
                "schema = \"p11scope-size-exception/2\"\npath = \"src/a.rs\"\nmax_lines = 1500\nreason = \"twin\"\nplanned_fix = \"twin\"\nsingle_item = \"twin_item\"\n",
            );
        },
        |_| {},
    );
    assert_eq!(check_size_tree(tmp.path()), (1, Vec::new()));
}

#[test]
fn twin_small_empty_item_fails() {
    let tmp = base_fixture(
        |root| {
            write_rust_lines(root, "src/a.rs", 1500);
            write_b0_toml(root, &[]);
            write_capped_exception(
                root,
                "b0-a.toml",
                "schema = \"p11scope-size-exception/2\"\npath = \"src/a.rs\"\nmax_lines = 1500\nreason = \"twin\"\nplanned_fix = \"twin\"\nsingle_item = \"\"\n",
            );
        },
        |_| {},
    );
    let root = tmp.path();
    assert_eq!(
        check_size_tree(root),
        (
            1,
            vec![SizeViolation::RowEmptyField {
                row: "src/a.rs".to_owned(),
                field: "single_item".to_owned()
            }]
        )
    );
}

#[test]
fn twin_legacy_exempt() {
    let tmp = base_fixture(
        |root| {
            write_rust_lines(root, "src/discovery/elf_needed.rs", 3000);
            write_rust_lines(root, "src/inventory/joint_cells_tests.rs", 2500);
            write_b0_toml(root, &[]);
            write_capped_exception(
                root,
                "b0-elf.toml",
                "schema = \"p11scope-size-exception/2\"\npath = \"src/discovery/elf_needed.rs\"\nmax_lines = 3000\nreason = \"twin\"\nplanned_fix = \"twin\"\n",
            );
            write_capped_exception(
                root,
                "b0-joint.toml",
                "schema = \"p11scope-size-exception/2\"\npath = \"src/inventory/joint_cells_tests.rs\"\nmax_lines = 2500\nreason = \"twin\"\nplanned_fix = \"twin\"\n",
            );
        },
        |_| {},
    );
    assert_eq!(check_size_tree(tmp.path()), (2, Vec::new()));
}

#[test]
fn twin_dual_rows_coexist() {
    let tmp = base_fixture(
        |root| {
            write_rust_lines(root, "src/a.rs", 1500);
            write_b0_toml(root, &[("src/a.rs", 1500)]);
            write_capped_exception(
                root,
                "b0-a.toml",
                "schema = \"p11scope-size-exception/2\"\npath = \"src/a.rs\"\nmax_lines = 1500\nreason = \"twin\"\nplanned_fix = \"twin\"\n",
            );
        },
        |_| {},
    );
    assert_eq!(check_size_tree(tmp.path()), (1, Vec::new()));
}

// ---------- duplicate-row twins ----------

#[test]
fn twin_dup_b0_rows() {
    let tmp = base_fixture(
        |root| {
            write_rust_lines(root, "src/a.rs", 100);
            write_file(
                root,
                "architecture/size-ratchet.toml",
                "schema = \"p11scope-size-ratchet/1\"\n\n[[file]]\npath = \"src/a.rs\"\nmax_lines = 100\n\n[[file]]\npath = \"src/a.rs\"\nmax_lines = 5000\n",
            );
            std::fs::create_dir_all(root.join("architecture/size-exceptions.d"))
                .expect("exceptions dir");
        },
        |_| {},
    );
    let root = tmp.path();
    assert_eq!(
        check_size_tree(root),
        (
            1,
            vec![
                SizeViolation::BaseMismatch {
                    path: "src/a.rs".to_owned(),
                    max: 5000,
                    base: Some(100)
                },
                SizeViolation::DuplicateRow {
                    table: "ratchet".to_owned(),
                    path: "src/a.rs".to_owned()
                },
            ]
        )
    );
}

#[test]
fn twin_dup_exception_rows() {
    let tmp = base_fixture(
        |root| {
            write_rust_lines(root, "src/a.rs", 1500);
            write_b0_toml(root, &[]);
            write_capped_exception(
                root,
                "b0-a1.toml",
                "schema = \"p11scope-size-exception/2\"\npath = \"src/a.rs\"\nmax_lines = 1500\nreason = \"twin\"\nplanned_fix = \"twin\"\n",
            );
            write_capped_exception(
                root,
                "b0-a2.toml",
                "schema = \"p11scope-size-exception/2\"\npath = \"src/a.rs\"\nmax_lines = 1600\nreason = \"twin\"\nplanned_fix = \"twin\"\n",
            );
        },
        |_| {},
    );
    let root = tmp.path();
    assert_eq!(
        check_size_tree(root),
        (
            1,
            vec![
                SizeViolation::RaisedMax {
                    path: "src/a.rs".to_owned(),
                    max: 1600,
                    base: 1500
                },
                SizeViolation::DuplicateRow {
                    table: "exception".to_owned(),
                    path: "src/a.rs".to_owned()
                },
            ]
        )
    );
}

#[test]
fn twin_untracked_present_row() {
    // Present on disk but never staged: still a new row over the limit.
    // Custom flow: only the TOML is staged, never the source file.
    let tmp = fixture_root();
    let root = tmp.path();
    write_b0_toml(root, &[]);
    std::fs::create_dir_all(root.join("architecture/size-exceptions.d")).expect("exceptions dir");
    commit_base(root);
    write_rust_lines(root, "src/new.rs", 5000);
    write_b0_toml(root, &[("src/new.rs", 5000)]);
    git(root, &["add", "architecture/size-ratchet.toml"]);
    assert_eq!(
        check_size_tree(root),
        (
            0,
            vec![
                SizeViolation::EmptyScope,
                SizeViolation::BaseMismatch {
                    path: "src/new.rs".to_owned(),
                    max: 5000,
                    base: None
                },
            ]
        )
    );
}

#[test]
fn twin_staged_deleted_new_row() {
    // Staged (listed) but deleted from disk, never at base: present via
    // the index, unreadable via the disk. Custom flow: no trailing stage
    // after the deletion.
    let tmp = fixture_root();
    let root = tmp.path();
    write_b0_toml(root, &[]);
    std::fs::create_dir_all(root.join("architecture/size-exceptions.d")).expect("exceptions dir");
    commit_base(root);
    write_rust_lines(root, "src/gone.rs", 5000);
    write_b0_toml(root, &[("src/gone.rs", 5000)]);
    stage_all(root);
    std::fs::remove_file(root.join("src/gone.rs")).expect("remove file");
    assert_eq!(
        check_size_tree(root),
        (
            0,
            vec![
                SizeViolation::BaseMismatch {
                    path: "src/gone.rs".to_owned(),
                    max: 5000,
                    base: None
                },
                SizeViolation::Unreadable {
                    path: "src/gone.rs".to_owned()
                },
            ]
        )
    );
}

// ---------- empty-field twins: present-but-vacuous justification fails ----------

#[test]
fn twin_exc_empty_reason() {
    let tmp = base_fixture(
        |root| {
            write_rust_lines(root, "src/a.rs", 1500);
            write_b0_toml(root, &[]);
            write_capped_exception(
                root,
                "b0-a.toml",
                "schema = \"p11scope-size-exception/2\"\npath = \"src/a.rs\"\nmax_lines = 1500\nreason = \"\"\nplanned_fix = \"twin\"\n",
            );
        },
        |_| {},
    );
    let root = tmp.path();
    assert_eq!(
        check_size_tree(root),
        (
            1,
            vec![SizeViolation::RowEmptyField {
                row: "src/a.rs".to_owned(),
                field: "reason".to_owned()
            }]
        )
    );
}

#[test]
fn twin_exc_empty_fix() {
    let tmp = base_fixture(
        |root| {
            write_rust_lines(root, "src/a.rs", 1500);
            write_b0_toml(root, &[]);
            write_capped_exception(
                root,
                "b0-a.toml",
                "schema = \"p11scope-size-exception/2\"\npath = \"src/a.rs\"\nmax_lines = 1500\nreason = \"twin\"\nplanned_fix = \"\"\n",
            );
        },
        |_| {},
    );
    let root = tmp.path();
    assert_eq!(
        check_size_tree(root),
        (
            1,
            vec![SizeViolation::RowEmptyField {
                row: "src/a.rs".to_owned(),
                field: "planned_fix".to_owned()
            }]
        )
    );
}

#[test]
fn twin_exc_empty_path() {
    let tmp = base_fixture(
        |root| {
            write_rust_lines(root, "src/a.rs", 10);
            write_b0_toml(root, &[]);
            write_capped_exception(
                root,
                "b0-x.toml",
                "schema = \"p11scope-size-exception/2\"\npath = \"\"\nmax_lines = 10\nreason = \"twin\"\nplanned_fix = \"twin\"\n",
            );
        },
        |_| {},
    );
    let root = tmp.path();
    assert_eq!(
        check_size_tree(root),
        (
            1,
            vec![SizeViolation::RowEmptyField {
                row: "b0-x.toml".to_owned(),
                field: "path".to_owned()
            }]
        )
    );
}

#[test]
fn twin_b0_empty_path() {
    let tmp = base_fixture(
        |root| {
            write_rust_lines(root, "src/a.rs", 10);
            write_file(
                root,
                "architecture/size-ratchet.toml",
                "schema = \"p11scope-size-ratchet/1\"\n\n[[file]]\npath = \"\"\nmax_lines = 10\n",
            );
            std::fs::create_dir_all(root.join("architecture/size-exceptions.d"))
                .expect("exceptions dir");
        },
        |_| {},
    );
    let root = tmp.path();
    assert_eq!(
        check_size_tree(root),
        (
            1,
            vec![SizeViolation::RowEmptyField {
                row: "<row 1>".to_owned(),
                field: "path".to_owned()
            }]
        )
    );
}

// ---------- row anchoring twins: rows must name base-tree or in-scope paths ----------

#[test]
fn twin_b0_dangling_typo() {
    let tmp = base_fixture(
        |root| {
            write_rust_lines(root, "src/a.rs", 10);
            write_b0_toml(root, &[("src/typo.rs", 5000)]);
            std::fs::create_dir_all(root.join("architecture/size-exceptions.d"))
                .expect("exceptions dir");
        },
        |_| {},
    );
    let root = tmp.path();
    assert_eq!(
        check_size_tree(root),
        (
            1,
            vec![SizeViolation::BaseMismatch {
                path: "src/typo.rs".to_owned(),
                max: 5000,
                base: None
            }]
        )
    );
}

#[test]
fn twin_b0_spike_row_dangles() {
    let tmp = base_fixture(
        |root| {
            write_rust_lines(root, "src/a.rs", 10);
            write_b0_toml(root, &[("spike/x.rs", 5000)]);
            std::fs::create_dir_all(root.join("architecture/size-exceptions.d"))
                .expect("exceptions dir");
        },
        |_| {},
    );
    let root = tmp.path();
    assert_eq!(
        check_size_tree(root),
        (
            1,
            vec![SizeViolation::BaseMismatch {
                path: "spike/x.rs".to_owned(),
                max: 5000,
                base: None
            }]
        )
    );
}

#[test]
fn twin_exc_outofscope() {
    let tmp = base_fixture(
        |root| {
            write_rust_lines(root, "src/a.rs", 10);
            write_rust_lines(root, "spike/x.rs", 1500);
            write_b0_toml(root, &[]);
            write_capped_exception(
                root,
                "b0-x.toml",
                "schema = \"p11scope-size-exception/2\"\npath = \"spike/x.rs\"\nmax_lines = 1500\nreason = \"twin\"\nplanned_fix = \"twin\"\n",
            );
        },
        |_| {},
    );
    let root = tmp.path();
    assert_eq!(
        check_size_tree(root),
        (
            1,
            vec![SizeViolation::OutOfScopeRow {
                path: "spike/x.rs".to_owned()
            }]
        )
    );
}
