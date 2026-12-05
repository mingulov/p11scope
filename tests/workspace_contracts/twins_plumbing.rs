//! SPDX-License-Identifier: GPL-3.0-or-later
//! SPDX-FileCopyrightText: 2026 Denis Mingulov <denis@mingulov.com>
//! split-from: tests/workspace_contracts.rs

use super::checks_size::{check_size_tree, parse_batch_blobs};
use super::*;

// ---------- counting and plumbing twins ----------

#[test]
fn twin_bare_final_line() {
    // wc -l counts newline bytes: 1001 visual lines without a trailing
    // newline are 1,000 lines, at the target, needing no row.
    let tmp = fixture_root();
    let root = tmp.path();
    let mut text = String::new();
    for number in 1..=1001 {
        text.push_str(&format!("// fixture line {number}"));
        if number < 1001 {
            text.push('\n');
        }
    }
    std::fs::create_dir_all(root.join("src")).expect("src dir");
    std::fs::write(root.join("src/bare.rs"), text).expect("write");
    write_b0_toml(root, &[]);
    std::fs::create_dir_all(root.join("architecture/size-exceptions.d")).expect("exceptions dir");
    write_file(root, "architecture/size-base.txt", "base\n");
    git_commit_all(root);
    git_tag(root, "base");
    assert_eq!(check_size_tree(root), (1, Vec::new()));
}

#[test]
fn twin_giant_with_item_clean() {
    let tmp = base_fixture(
        |root| {
            write_rust_lines(root, "src/a.rs", 2500);
            write_b0_toml(root, &[]);
            write_capped_exception(
                root,
                "b0-a.toml",
                "schema = \"p11scope-size-exception/2\"\npath = \"src/a.rs\"\nmax_lines = 2500\nreason = \"twin\"\nplanned_fix = \"twin\"\nsingle_item = \"big_fn\"\n",
            );
        },
        |_| {},
    );
    assert_eq!(check_size_tree(tmp.path()), (1, Vec::new()));
}

#[test]
fn twin_limit_boundary_clean() {
    let tmp = base_fixture(
        |root| {
            write_rust_lines(root, "src/a.rs", 2000);
            write_b0_toml(root, &[]);
            write_capped_exception(
                root,
                "b0-a.toml",
                "schema = \"p11scope-size-exception/2\"\npath = \"src/a.rs\"\nmax_lines = 2000\nreason = \"twin\"\nplanned_fix = \"twin\"\n",
            );
        },
        |_| {},
    );
    assert_eq!(check_size_tree(tmp.path()), (1, Vec::new()));
}

#[test]
fn twin_limit_plus_one_needs_item() {
    let tmp = base_fixture(
        |root| {
            write_rust_lines(root, "src/a.rs", 2001);
            write_b0_toml(root, &[]);
            write_capped_exception(
                root,
                "b0-a.toml",
                "schema = \"p11scope-size-exception/2\"\npath = \"src/a.rs\"\nmax_lines = 2001\nreason = \"twin\"\nplanned_fix = \"twin\"\n",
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
fn twin_exc_build_rs_scope() {
    let tmp = base_fixture(
        |root| {
            write_rust_lines(root, "build.rs", 1500);
            write_b0_toml(root, &[]);
            write_capped_exception(
                root,
                "b0-build.toml",
                "schema = \"p11scope-size-exception/2\"\npath = \"build.rs\"\nmax_lines = 1500\nreason = \"twin\"\nplanned_fix = \"twin\"\n",
            );
        },
        |_| {},
    );
    assert_eq!(check_size_tree(tmp.path()), (1, Vec::new()));
}

#[test]
fn twin_triple_dup_single_violation() {
    let tmp = base_fixture(
        |root| {
            write_rust_lines(root, "src/a.rs", 100);
            write_file(
                root,
                "architecture/size-ratchet.toml",
                "schema = \"p11scope-size-ratchet/1\"\n\n[[file]]\npath = \"src/a.rs\"\nmax_lines = 100\n\n[[file]]\npath = \"src/a.rs\"\nmax_lines = 100\n\n[[file]]\npath = \"src/a.rs\"\nmax_lines = 100\n",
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
            vec![SizeViolation::DuplicateRow {
                table: "ratchet".to_owned(),
                path: "src/a.rs".to_owned()
            }]
        )
    );
}

#[test]
fn twin_base_new_row_at_1000_mismatch() {
    // Even at the boundary: a row for a path absent at base mismatches.
    let tmp = base_fixture(
        |root| {
            write_b0_toml(root, &[]);
            std::fs::create_dir_all(root.join("architecture/size-exceptions.d"))
                .expect("exceptions dir");
        },
        |root| {
            write_rust_lines(root, "src/a.rs", 1000);
            write_b0_toml(root, &[("src/a.rs", 1000)]);
        },
    );
    assert_eq!(
        check_size_tree(tmp.path()),
        (
            1,
            vec![SizeViolation::BaseMismatch {
                path: "src/a.rs".to_owned(),
                max: 1000,
                base: None,
            }]
        )
    );
}

#[test]
#[should_panic(expected = "non-UTF8 tracked path")]
fn twin_nonutf8_tracked_panics() {
    use std::os::unix::ffi::OsStrExt as _;
    let tmp = fixture_root();
    let root = tmp.path();
    let name = std::ffi::OsStr::from_bytes(b"bad\xff.rs");
    std::fs::create_dir_all(root.join("src")).expect("src dir");
    std::fs::write(root.join("src").join(name), b"// x\n").expect("write");
    write_b0_toml(root, &[]);
    std::fs::create_dir_all(root.join("architecture/size-exceptions.d")).expect("exceptions dir");
    write_file(root, "architecture/size-base.txt", "base\n");
    git_commit_all(root);
    git_tag(root, "base");
    let _ = check_size_tree(root);
}

#[test]
#[should_panic(expected = "non-UTF8 base path")]
fn twin_nonutf8_base_path_panics() {
    use std::os::unix::ffi::OsStrExt as _;
    let tmp = fixture_root();
    let root = tmp.path();
    write_rust_lines(root, "src/a.rs", 10);
    write_b0_toml(root, &[]);
    std::fs::create_dir_all(root.join("architecture/size-exceptions.d")).expect("exceptions dir");
    let name = std::ffi::OsStr::from_bytes(b"bad\xff.rs");
    let weird = root.join("src").join(name);
    std::fs::write(&weird, b"// x\n").expect("write");
    write_file(root, "architecture/size-base.txt", "base\n");
    git_commit_all(root);
    git_tag(root, "base");
    std::fs::remove_file(&weird).expect("remove file");
    stage_all(root);
    let _ = check_size_tree(root);
}

#[test]
fn twin_whitespace_base_clean() {
    let tmp = fixture_root();
    let root = tmp.path();
    write_rust_lines(root, "src/a.rs", 10);
    write_b0_toml(root, &[]);
    std::fs::create_dir_all(root.join("architecture/size-exceptions.d")).expect("exceptions dir");
    write_file(root, "architecture/size-base.txt", "  base  \n");
    git_commit_all(root);
    git_tag(root, "base");
    assert_eq!(check_size_tree(root), (1, Vec::new()));
}

#[test]
#[should_panic(expected = "batch bad size")]
fn twin_batch_bad_size_panics() {
    let want = vec![(
        "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa".to_owned(),
        "f0.rs".to_owned(),
    )];
    let raw = b"aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa blob xyz\nab\n".to_vec();
    let _ = parse_batch_blobs(&want, &raw);
}

#[test]
#[should_panic(expected = "trailing batch output")]
fn twin_batch_trailing_panics() {
    let (want, mut raw) = batch_fixture(&["aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa"], &[b"x\n"]);
    raw.extend_from_slice(b"junk\n");
    let _ = parse_batch_blobs(&want, &raw);
}

#[test]
#[should_panic(expected = "git ls-files failed")]
fn twin_norepo_panics() {
    let tmp = fixture_root();
    let root = tmp.path();
    write_rust_lines(root, "src/a.rs", 10);
    write_b0_toml(root, &[]);
    std::fs::create_dir_all(root.join("architecture/size-exceptions.d")).expect("exceptions dir");
    write_file(root, "architecture/size-base.txt", "base\n");
    let _ = check_size_tree(root);
}

#[test]
#[should_panic(expected = "non-UTF8 exception file name")]
fn twin_nonutf8_exception_name_panics() {
    use std::os::unix::ffi::OsStrExt;
    let tmp = fixture_root();
    let root = tmp.path();
    write_rust_lines(root, "src/a.rs", 10);
    write_b0_toml(root, &[]);
    std::fs::create_dir_all(root.join("architecture/size-exceptions.d")).expect("exceptions dir");
    commit_base(root);
    let bad = std::ffi::OsStr::from_bytes(b"b0-\xff.toml");
    std::fs::write(
        root.join("architecture/size-exceptions.d").join(bad),
        "schema = \"p11scope-size-exception/2\"\n",
    )
    .expect("write bad name");
    let _ = check_size_tree(root);
}

fn batch_fixture(shas: &[&str], bodies: &[&[u8]]) -> (Vec<(String, String)>, Vec<u8>) {
    let mut want = Vec::new();
    let mut raw = Vec::new();
    for (index, sha) in shas.iter().enumerate() {
        want.push(((*sha).to_owned(), format!("f{index}.rs")));
        raw.extend_from_slice(format!("{sha} blob {}\n", bodies[index].len()).as_bytes());
        raw.extend_from_slice(bodies[index]);
        raw.push(b'\n');
    }
    (want, raw)
}

#[test]
fn twin_batch_valid_two_blobs() {
    let (want, raw) = batch_fixture(
        &[
            "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa",
            "bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb",
        ],
        &[b"one\ntwo\n", b"single\n"],
    );
    let got = parse_batch_blobs(&want, &raw);
    assert_eq!(got.get("f0.rs"), Some(&2));
    assert_eq!(got.get("f1.rs"), Some(&1));
    assert_eq!(got.len(), 2);
}

#[test]
#[should_panic(expected = "batch sha mismatch")]
fn twin_batch_sha_mismatch_panics() {
    let (mut want, raw) = batch_fixture(&["aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa"], &[b"x\n"]);
    want[0].0 = "cccccccccccccccccccccccccccccccccccccccc".to_owned();
    let _ = parse_batch_blobs(&want, &raw);
}

#[test]
#[should_panic(expected = "batch object missing")]
fn twin_batch_missing_panics() {
    let want = vec![(
        "dddddddddddddddddddddddddddddddddddddddd".to_owned(),
        "f0.rs".to_owned(),
    )];
    let raw = b"dddddddddddddddddddddddddddddddddddddddd missing\n".to_vec();
    let _ = parse_batch_blobs(&want, &raw);
}

#[test]
#[should_panic(expected = "truncated batch")]
fn twin_batch_truncated_panics() {
    let (want, mut raw) = batch_fixture(&["aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa"], &[b"x\n"]);
    raw.truncate(raw.len() - 1);
    let _ = parse_batch_blobs(&want, &raw);
}

#[test]
#[should_panic(expected = "truncated batch")]
fn twin_batch_header_cut_panics() {
    let (want, mut raw) = batch_fixture(&["aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa"], &[b"x\n"]);
    raw.truncate(10);
    let _ = parse_batch_blobs(&want, &raw);
}

#[test]
#[should_panic(expected = "batch unexpected type")]
fn twin_batch_wrong_type_panics() {
    let want = vec![(
        "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa".to_owned(),
        "f0.rs".to_owned(),
    )];
    let raw = b"aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa tree 4\nabcd\n".to_vec();
    let _ = parse_batch_blobs(&want, &raw);
}

#[test]
fn twin_exc_dangling_symlink_unreadable() {
    // Listed by read_dir but gone when read: a dangling symlink is
    // unreadable, never silently skipped.
    let tmp = fixture_root();
    let root = tmp.path();
    write_rust_lines(root, "src/a.rs", 10);
    write_b0_toml(root, &[]);
    let dir = root.join("architecture/size-exceptions.d");
    std::fs::create_dir_all(&dir).expect("exceptions dir");
    commit_base(root);
    std::os::unix::fs::symlink("no-such-target.toml", dir.join("b0-ghost.toml")).expect("symlink");
    assert_eq!(
        check_size_tree(root),
        (
            1,
            vec![SizeViolation::Unreadable {
                path: "architecture/size-exceptions.d/b0-ghost.toml".to_owned()
            }]
        )
    );
}
