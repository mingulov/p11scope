//! SPDX-License-Identifier: GPL-3.0-or-later
//! SPDX-FileCopyrightText: 2026 Denis Mingulov <denis@mingulov.com>
//! None/Some inventory-diff document pairs for real-validator checks.
//!
//! Each test drives the production `inventory diff` entry point
//! ([`run_with_writer`]) over committed inventory documents and checks
//! the rendered report into `tests/fixtures/nullable-pairs/`. Inputs
//! are real serializer bytes (the inventory pairs plus a v0.7.1
//! capture); the legacy-coverage pair deletes one `entries.coverage`
//! key from an input, which the diff reader accepts (missing coverage
//! maps to `None`) and re-emits as JSON null. The Python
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
    // Legacy-refused shape on both sides: the section is present but
    // its refused counter is missing (pre-v0.7.1-era).
    let mut before = inventory_fixture("inventory-none");
    let mut after = inventory_fixture("inventory-some");
    for (side, document) in [("before", &mut before), ("after", &mut after)] {
        let endpoints = document["budgets"]["inventory_endpoints"]
            .as_object_mut()
            .expect("endpoints object");
        assert!(
            endpoints.remove("refused").is_some(),
            "{side}: fixture carries refused to omit"
        );
    }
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

fn legacy_input(case: &str) -> serde_json::Value {
    // Legacy-shaped input: keys the current producer always emits but
    // the diff reader tolerates as missing (pre-v0.7.1-era shapes).
    // Each omission renders null on its diff side.
    let mut doc = inventory_fixture("inventory-none");
    let entries = doc["edges"][0]["entries"]
        .as_object_mut()
        .expect("entries object");
    assert!(
        entries.remove("coverage").is_some(),
        "{case}: fixture carries coverage to omit"
    );
    let mapping = doc["edges"][0]["mapping"]
        .as_object_mut()
        .expect("mapping object");
    assert!(
        mapping.remove("evidence").is_some(),
        "{case}: fixture carries mapping evidence to omit"
    );
    let admission = doc["modules"][0]["admission"]
        .as_object_mut()
        .expect("admission object");
    admission.remove("history");
    let budgets = doc["budgets"].as_object_mut().expect("budgets object");
    assert!(
        budgets.remove("inventory_endpoints").is_some(),
        "{case}: fixture carries inventory_endpoints to omit"
    );
    assert!(
        budgets.remove("inventory_attach_modules").is_some(),
        "{case}: fixture carries inventory_attach_modules to omit"
    );
    assert!(
        doc.as_object_mut()
            .expect("document object")
            .remove("pid_namespace")
            .is_some(),
        "{case}: fixture carries pid_namespace to omit"
    );
    let observation = doc["observation"]
        .as_object_mut()
        .expect("observation object");
    assert!(
        observation.remove("native_witnesses").is_some(),
        "{case}: fixture carries native_witnesses to omit"
    );
    doc
}

#[test]
fn diff_legacy_coverage_pair() {
    // Both sides carry legacy omissions so each duplicated schema half
    // renders null coverage and null mapping evidence.
    let before = legacy_input("before");
    let after = legacy_input("after");
    let report = run_diff(&before, &after, "legacy-coverage");
    for side in ["before", "after"] {
        assert!(
            report[side]["evidence"]["edges"][0]["coverage"].is_null(),
            "omitted input coverage renders null on {side}"
        );
        assert!(
            report[side]["evidence"]["edges"][0]["mapping"]["evidence"].is_null(),
            "omitted mapping evidence renders null on {side}"
        );
    }
    check_pair("inventory-diff-legacy-coverage", &report);
}

#[test]
fn diff_old_pair() {
    // Real-capture inputs on both sides: the v0.7.2 churn capture
    // carries unbound executable rows, departed aggregates and cgroup
    // scope labels the synthetic pairs cannot build.
    // Runtime read, not `include_str!` (depcheck cannot map
    // manifest-concat data includes; same bytes).
    let churn = std::fs::read_to_string(
        std::path::Path::new(env!("CARGO_MANIFEST_DIR"))
            .join("tests/fixtures/upgrade/v072-inventory-churn.json"),
    )
    .expect("read v072-inventory-churn.json fixture");
    let before: serde_json::Value = serde_json::from_str(&churn).expect("churn fixture parses");
    let after = before.clone();
    let report = run_diff(&before, &after, "old");
    assert!(
        report["before"]["observation"]["attach"]["scope_filter"]
            == serde_json::json!("bpf-cgroup"),
        "cgroup scope filter passes through"
    );
    check_pair("inventory-diff-old", &report);
}
