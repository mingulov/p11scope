//! SPDX-License-Identifier: GPL-3.0-or-later
//! SPDX-FileCopyrightText: 2026 Denis Mingulov <denis@mingulov.com>
//! split-from: crates/devtools/regroup/tests/apply_loop.rs

use super::*;

pub(super) fn guard_tree(name: &str, user: &str, line: usize) -> std::path::PathBuf {
    fixture_tree(
        name,
        &[
            (
                "spec.toml",
                &spec_guard("src/engine/trace.rs", "src/user.rs", line, "update"),
            ),
            ("src/engine.rs", ENGINE_BASE),
            ("src/engine/trace.rs", TRACE_BASE),
            ("src/user.rs", user),
        ],
    )
}

pub(super) fn tree_bytes(tree: &std::path::Path) -> Vec<(String, String)> {
    [
        "spec.toml",
        "src/engine.rs",
        "src/engine/trace.rs",
        "src/user.rs",
    ]
    .iter()
    .map(|rel| {
        (
            rel.to_string(),
            std::fs::read_to_string(tree.join(rel)).expect("read"),
        )
    })
    .collect()
}

#[test]
fn apply_guard_update_ok() {
    let tree = guard_tree("apply-guard-ok", GUARD_USER, 5);
    let cargo = fake_cargo("apply-guard-ok", &[String::new()]);
    let report = p11scope_regroup::apply::apply(
        &tree.join("spec.toml"),
        &tree,
        &[],
        &one_config(),
        &cargo,
        false,
        None,
    )
    .expect("apply runs");
    assert!(
        report.ok,
        "want ok: {}",
        serde_json::to_string_pretty(&report.records).expect("json")
    );
    let user = std::fs::read_to_string(tree.join("src/user.rs")).expect("read");
    assert!(user.contains("engine.trace.ta"), "string rewritten: {user}");
}

#[test]
fn apply_guard_stale_refuses() {
    // Row points at a line with no moved path: stale, tree restored.
    let tree = guard_tree("apply-guard-stale", GUARD_USER, 3);
    let before = tree_bytes(&tree);
    let cargo = fake_cargo("apply-guard-stale", &[String::new()]);
    let report = p11scope_regroup::apply::apply(
        &tree.join("spec.toml"),
        &tree,
        &[],
        &one_config(),
        &cargo,
        false,
        None,
    )
    .expect("apply runs");
    assert!(!report.ok, "want refusal");
    let detail = report
        .records
        .iter()
        .find(|record| record.kind == "guard_row_stale")
        .unwrap_or_else(|| {
            panic!(
                "{}",
                serde_json::to_string_pretty(&report.records).expect("json")
            )
        })
        .detail
        .clone();
    // Plan gates stale rows before update_guards runs.
    assert!(
        detail.contains("no string literal with a moved path here"),
        "{detail}"
    );
    for (rel, content) in &before {
        assert_eq!(
            &std::fs::read_to_string(tree.join(rel)).expect("read"),
            content,
            "{rel}"
        );
    }
}

#[test]
fn apply_guard_eof_refuses() {
    let tree = guard_tree("apply-guard-eof", GUARD_USER, 99);
    let cargo = fake_cargo("apply-guard-eof", &[String::new()]);
    let report = p11scope_regroup::apply::apply(
        &tree.join("spec.toml"),
        &tree,
        &[],
        &one_config(),
        &cargo,
        false,
        None,
    )
    .expect("apply runs");
    assert!(!report.ok, "want refusal");
    assert!(
        report
            .records
            .iter()
            .any(|record| record.kind == "guard_row_stale"),
        "{}",
        serde_json::to_string_pretty(&report.records).expect("json")
    );
}

#[test]
fn apply_guard_comment_row_is_stale() {
    // `.ta` on the row line lives only in a block comment: comments
    // never name paths, so the row is stale and plan refuses before
    // any edit.
    let opaque = "//! SPDX-License-Identifier: GPL-3.0-or-later\n//! SPDX-FileCopyrightText: 2026 Denis Mingulov <denis@mingulov.com>\nuse crate::engine::Engine;\npub fn probe(text: &str) -> bool {\n    /* engine.ta */ text.contains(\"x\")\n}\n";
    let tree = guard_tree("apply-guard-opaque", opaque, 5);
    let cargo = fake_cargo("apply-guard-opaque", &[String::new()]);
    let report = p11scope_regroup::apply::apply(
        &tree.join("spec.toml"),
        &tree,
        &[],
        &one_config(),
        &cargo,
        false,
        None,
    )
    .expect("apply runs");
    assert!(!report.ok, "want refusal");
    assert!(
        report
            .records
            .iter()
            .any(|record| record.kind == "guard_row_stale"),
        "{}",
        serde_json::to_string_pretty(&report.records).expect("json")
    );
}

#[test]
fn apply_guard_uncovered_through_comment() {
    // The lexer sees the string past the trailing comment: an
    // uncovered `.ta` refuses as uncovered (not suspect) before any
    // edit; the tree is restored byte for byte.
    let user = GUARD_USER.replace(
        "text.contains(\"engine.ta\")",
        "text.contains(\"engine.ta\"); /* trailing note */",
    );
    let tree = fixture_tree(
        "apply-guard-opaque-suspect",
        &[
            ("spec.toml", &spec("src/engine/trace.rs")),
            ("src/engine.rs", ENGINE_BASE),
            ("src/engine/trace.rs", TRACE_BASE),
            ("src/user.rs", &user),
        ],
    );
    let before = tree_bytes(&tree);
    let cargo = fake_cargo("apply-guard-opaque-suspect", &[String::new()]);
    let report = p11scope_regroup::apply::apply(
        &tree.join("spec.toml"),
        &tree,
        &[],
        &one_config(),
        &cargo,
        false,
        None,
    )
    .expect("apply runs");
    assert!(!report.ok, "want refusal");
    assert!(
        report
            .records
            .iter()
            .any(|record| record.kind == "guard_uncovered"),
        "{}",
        serde_json::to_string_pretty(&report.records).expect("json")
    );
    for (rel, content) in &before {
        assert_eq!(
            &std::fs::read_to_string(tree.join(rel)).expect("read"),
            content,
            "{rel}"
        );
    }
}

#[test]
fn apply_guard_keep_untouched_ok() {
    // A keep row leaves the literal byte-equal.
    let spec = format!(
        "{}\n[[guard]]\nfile = \"src/user.rs\"\nline = 5\naction = \"keep\"\n",
        spec("src/engine/trace.rs")
    );
    let tree = fixture_tree(
        "apply-guard-keep",
        &[
            ("spec.toml", &spec),
            ("src/engine.rs", ENGINE_BASE),
            ("src/engine/trace.rs", TRACE_BASE),
            ("src/user.rs", GUARD_USER),
        ],
    );
    let cargo = fake_cargo("apply-guard-keep", &[String::new()]);
    let report = p11scope_regroup::apply::apply(
        &tree.join("spec.toml"),
        &tree,
        &[],
        &one_config(),
        &cargo,
        false,
        None,
    )
    .expect("apply runs");
    assert!(
        report.ok,
        "want ok: {}",
        serde_json::to_string_pretty(&report.records).expect("json")
    );
    let user = std::fs::read_to_string(tree.join("src/user.rs")).expect("read");
    assert!(user.contains("\"engine.ta\""), "{user}");
    assert!(!user.contains("\"engine.trace.ta\""), "{user}");
}

#[test]
fn apply_guard_replay_ok() {
    // The rewritten form is already there: skipped, still clean.
    let done = GUARD_USER.replace("engine.ta", "engine.trace.ta");
    let tree = guard_tree("apply-guard-replay", &done, 5);
    let cargo = fake_cargo("apply-guard-replay", &[String::new()]);
    let report = p11scope_regroup::apply::apply(
        &tree.join("spec.toml"),
        &tree,
        &[],
        &one_config(),
        &cargo,
        false,
        None,
    )
    .expect("apply runs");
    assert!(
        report.ok,
        "want ok: {}",
        serde_json::to_string_pretty(&report.records).expect("json")
    );
    assert!(
        report
            .records
            .iter()
            .any(|record| record.kind == "guard_replay_skipped"),
        "{}",
        serde_json::to_string_pretty(&report.records).expect("json")
    );
}
