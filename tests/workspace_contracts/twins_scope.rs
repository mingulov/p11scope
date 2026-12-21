//! SPDX-License-Identifier: GPL-3.0-or-later
//! SPDX-FileCopyrightText: 2026 Denis Mingulov <denis@mingulov.com>
//! split-from: tests/workspace_contracts.rs

use super::checks_size::check_size_tree;
use super::*;

// ---------- scope-coverage twins: every scope root is walked ----------

#[test]
fn twin_scope_tests_covered() {
    let tmp = fixture_root();
    let root = tmp.path();
    write_rust_lines(root, "tests/x.rs", 3001);
    write_b0_toml(root, &[]);
    std::fs::create_dir_all(root.join("architecture/size-exceptions.d")).expect("exceptions dir");
    commit_base(root);
    assert_eq!(
        check_size_tree(root),
        (
            1,
            vec![SizeViolation::Unlisted {
                path: "tests/x.rs".to_owned(),
                lines: 3001
            }]
        )
    );
}

#[test]
fn twin_scope_discover_covered() {
    let tmp = fixture_root();
    let root = tmp.path();
    write_rust_lines(root, "crates/discover/x.rs", 1500);
    write_b0_toml(root, &[]);
    std::fs::create_dir_all(root.join("architecture/size-exceptions.d")).expect("exceptions dir");
    commit_base(root);
    assert_eq!(
        check_size_tree(root),
        (
            1,
            vec![SizeViolation::Unlisted {
                path: "crates/discover/x.rs".to_owned(),
                lines: 1500
            }]
        )
    );
}

#[test]
fn twin_scope_manifest_covered() {
    let tmp = fixture_root();
    let root = tmp.path();
    write_rust_lines(root, "crates/manifest/x.rs", 1500);
    write_b0_toml(root, &[]);
    std::fs::create_dir_all(root.join("architecture/size-exceptions.d")).expect("exceptions dir");
    commit_base(root);
    assert_eq!(
        check_size_tree(root),
        (
            1,
            vec![SizeViolation::Unlisted {
                path: "crates/manifest/x.rs".to_owned(),
                lines: 1500
            }]
        )
    );
}

#[test]
fn twin_scope_bpf_multi_covered() {
    let tmp = fixture_root();
    let root = tmp.path();
    write_rust_lines(root, "crates/shared/scopekit-uprobe-multi/x.rs", 1500);
    write_b0_toml(root, &[]);
    std::fs::create_dir_all(root.join("architecture/size-exceptions.d")).expect("exceptions dir");
    commit_base(root);
    assert_eq!(
        check_size_tree(root),
        (
            1,
            vec![SizeViolation::Unlisted {
                path: "crates/shared/scopekit-uprobe-multi/x.rs".to_owned(),
                lines: 1500
            }]
        )
    );
}

#[test]
fn twin_scope_shared_covered() {
    let tmp = fixture_root();
    let root = tmp.path();
    write_rust_lines(root, "crates/shared/x.rs", 1500);
    write_b0_toml(root, &[]);
    std::fs::create_dir_all(root.join("architecture/size-exceptions.d")).expect("exceptions dir");
    commit_base(root);
    assert_eq!(
        check_size_tree(root),
        (
            1,
            vec![SizeViolation::Unlisted {
                path: "crates/shared/x.rs".to_owned(),
                lines: 1500
            }]
        )
    );
}

#[test]
fn twin_scope_build_rs_covered() {
    let tmp = fixture_root();
    let root = tmp.path();
    write_rust_lines(root, "build.rs", 1500);
    write_b0_toml(root, &[]);
    std::fs::create_dir_all(root.join("architecture/size-exceptions.d")).expect("exceptions dir");
    commit_base(root);
    assert_eq!(
        check_size_tree(root),
        (
            1,
            vec![SizeViolation::Unlisted {
                path: "build.rs".to_owned(),
                lines: 1500
            }]
        )
    );
}
