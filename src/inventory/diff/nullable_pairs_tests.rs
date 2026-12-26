//! SPDX-License-Identifier: GPL-3.0-or-later
//! SPDX-FileCopyrightText: 2026 Denis Mingulov
//! None/Some inventory-diff document pairs for real-validator checks.
//!
//! Each test drives the production `inventory diff` entry point
//! ([`run_with_writer`]) over committed inventory documents and checks
//! the rendered report into `tests/fixtures/nullable-pairs/`. Inputs
//! are real serializer bytes (the inventory pairs). The Python
//! nullable-pairs suite validates every report with a real JSON
//! Schema 2020-12 validator.
//!
//! Fixtures are blessed with `BLESS=1`; otherwise regeneration must
//! match the committed bytes exactly. Bless the inventory pairs
//! first: these tests read the committed inventory fixtures as
//! inputs, so re-blessing inventory requires re-blessing these.

use super::run_with_writer;
use crate::cli::InventoryDiffArgs;

fn check_pair(name: &str, value: &serde_json::Value) {
    let dir =
        std::path::PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("tests/fixtures/nullable-pairs");
    let path = dir.join(format!("{name}.json"));
    let text = serde_json::to_string_pretty(value).expect("pair serializes") + "\n";
    if std::env::var("BLESS").is_ok() {
        std::fs::create_dir_all(&dir).expect("fixture dir");
        std::fs::write(&path, &text).expect("write fixture");
    } else {
        let committed =
            std::fs::read_to_string(&path).expect("committed fixture exists; BLESS=1 to create");
        assert_eq!(
            committed, text,
            "fixture drift for {name}; re-bless with BLESS=1"
        );
    }
}

fn scratch_dir(case: &str) -> std::path::PathBuf {
    let dir = std::env::temp_dir().join(format!(
        "p11scope-nullable-diff-{}-{case}",
        std::process::id()
    ));
    std::fs::create_dir_all(&dir).expect("scratch dir");
    dir
}

fn run_diff(
    before: &serde_json::Value,
    after: &serde_json::Value,
    case: &str,
) -> serde_json::Value {
    let dir = scratch_dir(case);
    let before_path = dir.join("before.json");
    let after_path = dir.join("after.json");
    std::fs::write(
        &before_path,
        serde_json::to_string(before).expect("before serializes"),
    )
    .expect("write before");
    std::fs::write(
        &after_path,
        serde_json::to_string(after).expect("after serializes"),
    )
    .expect("write after");
    let args = InventoryDiffArgs {
        before: before_path,
        after: after_path,
        json: true,
        out: None,
        output_owner: None,
        verbose: false,
        quiet: true,
    };
    let mut out: Vec<u8> = Vec::new();
    let code = run_with_writer(&args, &mut out).expect("diff runs");
    assert_eq!(code, 0, "diff exit code");
    let _ = std::fs::remove_dir_all(&dir);
    serde_json::from_slice(&out).expect("diff output parses")
}

fn inventory_fixture(name: &str) -> serde_json::Value {
    let path = std::path::PathBuf::from(env!("CARGO_MANIFEST_DIR"))
        .join("tests/fixtures/nullable-pairs")
        .join(format!("{name}.json"));
    let text = std::fs::read_to_string(&path).expect("inventory fixture committed");
    serde_json::from_str(&text).expect("inventory fixture parses")
}

#[test]
fn diff_none_pair() {
    let scan = inventory_fixture("inventory-scan");
    let report = run_diff(&scan, &scan, "none");
    assert!(
        report["before"]["observation"]["attach"].is_null(),
        "scan inputs render null attach"
    );
    check_pair("inventory-diff-none", &report);
}

#[test]
fn diff_some_pair() {
    let native = inventory_fixture("inventory-some");
    let report = run_diff(&native, &native, "some");
    assert!(
        report["before"]["observation"]["attach"].is_object(),
        "native inputs render attach objects"
    );
    check_pair("inventory-diff-some", &report);
}

#[test]
fn diff_mixed_pair() {
    let before = inventory_fixture("inventory-none");
    let after = inventory_fixture("inventory-some");
    let report = run_diff(&before, &after, "mixed");
    assert!(
        !report["module_path_changes"]
            .as_array()
            .expect("path changes")
            .is_empty(),
        "shared paths with different digests render path changes"
    );
    check_pair("inventory-diff-mixed", &report);
}

#[test]
fn diff_mixed_reversed_pair() {
    let before = inventory_fixture("inventory-some");
    let after = inventory_fixture("inventory-none");
    let report = run_diff(&before, &after, "mixed-reversed");
    assert!(
        !report["module_path_changes"]
            .as_array()
            .expect("path changes")
            .is_empty(),
        "reversed sides render path changes with null after-digests"
    );
    check_pair("inventory-diff-mixed-reversed", &report);
}
