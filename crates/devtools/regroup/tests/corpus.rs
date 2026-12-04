//! SPDX-License-Identifier: GPL-3.0-or-later
//! SPDX-FileCopyrightText: 2026 Denis Mingulov <denis@mingulov.com>
//! Corpus driver: every directory under `tests/fixtures/corpus/` holds
//! `spec.toml`, `expect.txt` (`ok` or `deny <kind>...`), and `base/`
//! plus `head/` trees. `verify` must produce exactly that verdict.

use std::path::PathBuf;

#[path = "common/mod.rs"]
mod common;

fn corpus_dir() -> PathBuf {
    PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("tests/fixtures/corpus")
}

#[test]
fn corpus() {
    let mut cases: Vec<PathBuf> = std::fs::read_dir(corpus_dir())
        .expect("corpus dir")
        .map(|entry| entry.expect("entry").path())
        .filter(|path| path.is_dir())
        .collect();
    cases.sort();
    assert!(!cases.is_empty(), "no corpus cases");
    for case in &cases {
        let name = case
            .file_name()
            .expect("name")
            .to_string_lossy()
            .to_string();
        let expect = std::fs::read_to_string(case.join("expect.txt")).expect("expect.txt");
        let expect = expect.trim();
        let report = p11scope_regroup::verify::verify(
            &case.join("spec.toml"),
            &case.join("base"),
            &case.join("head"),
            &[],
        )
        .unwrap_or_else(|error| panic!("{name}: verify failed to run: {error}"));
        if expect == "ok" {
            assert!(
                report.ok,
                "{name}: want ok, got records: {}",
                serde_json::to_string_pretty(&report.records).expect("json")
            );
        } else {
            let kinds: Vec<&str> = expect
                .strip_prefix("deny ")
                .unwrap_or_else(|| panic!("{name}: bad expect.txt"))
                .split_whitespace()
                .collect();
            assert!(!report.ok, "{name}: want deny, got ok");
            for kind in kinds {
                assert!(
                    report.records.iter().any(|record| record.kind == kind),
                    "{name}: want kind {kind:?}, got: {}",
                    serde_json::to_string_pretty(&report.records).expect("json")
                );
            }
        }
    }
}

#[test]
fn rowed_identical_files_gate_without_counting() {
    // An identical file named by a guard row still enters the gate
    // (its rows are checked claims) but counts no change.
    let case = corpus_dir().join("guard_unapplied_no");
    let report = p11scope_regroup::verify::verify(
        &case.join("spec.toml"),
        &case.join("base"),
        &case.join("head"),
        &[],
    )
    .expect("verify runs");
    assert!(!report.ok, "want deny");
    assert_eq!(report.summary.get("files_changed"), None);
    let case = corpus_dir().join("guard_mixed_ok");
    let report = p11scope_regroup::verify::verify(
        &case.join("spec.toml"),
        &case.join("base"),
        &case.join("head"),
        &[],
    )
    .expect("verify runs");
    assert!(report.ok, "want ok");
    assert_eq!(report.summary.get("files_changed"), Some(&1));
}

#[test]
#[cfg(unix)]
fn symlink_refuses() {
    // A symlink in either tree has unprovable contents: refuse with
    // a typed record (no silent skip).
    let case = corpus_dir().join("insert_ok");
    let root = common::test_root().join("verify-symlink");
    let base = root.join("base");
    let head = root.join("head");
    common::copy_tree(&case.join("base"), &base);
    common::copy_tree(&case.join("head"), &head);
    std::os::unix::fs::symlink("src/user.rs", head.join("link.rs")).expect("symlink");
    let report = p11scope_regroup::verify::verify(&case.join("spec.toml"), &base, &head, &[])
        .expect("verify runs");
    assert!(!report.ok, "want deny");
    assert!(
        report
            .records
            .iter()
            .any(|record| record.kind == "non_regular_file"),
        "{}",
        serde_json::to_string_pretty(&report.records).expect("json")
    );
}
