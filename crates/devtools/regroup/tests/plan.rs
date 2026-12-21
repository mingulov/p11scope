//! SPDX-License-Identifier: GPL-3.0-or-later
//! SPDX-FileCopyrightText: 2026 Denis Mingulov <denis@mingulov.com>
//! `plan` tests: the clean report, replay detection, and guard rows.

#[path = "common/mod.rs"]
mod common;

use std::path::PathBuf;

use common::{fixture_tree, spec_text};

const ENGINE: &str = "//! SPDX-License-Identifier: GPL-3.0-or-later\n//! SPDX-FileCopyrightText: 2026 Denis Mingulov <denis@mingulov.com>\npub struct Engine {\n    keep: u32,\n    ta: u32,\n    tb: u32,\n}\nimpl Engine {\n    fn empty() -> Self {\n        Self {\n            keep: 0,\n            ta: 1,\n            tb: 2,\n        }\n    }\n    fn sum(&self) -> u32 {\n        self.ta + self.tb + self.keep\n    }\n}\n";
const TRACE: &str = "//! SPDX-License-Identifier: GPL-3.0-or-later\n//! SPDX-FileCopyrightText: 2026 Denis Mingulov <denis@mingulov.com>\npub fn helper() -> u32 {\n    7\n}\n";

#[test]
fn plan_clean() {
    let tree = fixture_tree(
        "plan-clean",
        &[
            (
                "spec.toml",
                &spec_text("trace", "TraceState", "src/engine/trace.rs", &["ta", "tb"]),
            ),
            ("src/engine.rs", ENGINE),
            ("src/engine/trace.rs", TRACE),
        ],
    );
    let report =
        p11scope_regroup::plan::plan(&tree.join("spec.toml"), &tree, &[]).expect("plan runs");
    assert!(
        report.ok,
        "want ok: {}",
        serde_json::to_string_pretty(&report.records).expect("json")
    );
    let found = report
        .records
        .iter()
        .filter(|record| record.kind == "field_found")
        .count();
    assert_eq!(found, 2);
    assert!(
        report
            .records
            .iter()
            .any(|record| record.kind == "site_estimate")
    );
    assert!(
        report
            .records
            .iter()
            .any(|record| record.kind == "struct_use_preview")
    );
}

#[test]
fn plan_relative_type_refuses() {
    // `Self` in a moved field's type rebinds on the move: never movable.
    let engine = ENGINE.replace("    ta: u32,", "    ta: Option<Self>,");
    let tree = fixture_tree(
        "plan-relative-self",
        &[
            (
                "spec.toml",
                &spec_text("trace", "TraceState", "src/engine/trace.rs", &["ta", "tb"]),
            ),
            ("src/engine.rs", &engine),
            ("src/engine/trace.rs", TRACE),
        ],
    );
    let report =
        p11scope_regroup::plan::plan(&tree.join("spec.toml"), &tree, &[]).expect("plan runs");
    assert!(!report.ok, "want refusal");
    assert!(
        report
            .records
            .iter()
            .any(|record| record.kind == "relative_type"),
        "{}",
        serde_json::to_string_pretty(&report.records).expect("json")
    );
    // `super::` roots rebind outside the file: refused for child
    // owners, allowed when the chunk stays in the same file.
    let engine = ENGINE.replace("    ta: u32,", "    ta: super::SeedId,");
    let tree = fixture_tree(
        "plan-relative-super",
        &[
            (
                "spec.toml",
                &spec_text("trace", "TraceState", "src/engine/trace.rs", &["ta", "tb"]),
            ),
            ("src/engine.rs", &engine),
            ("src/engine/trace.rs", TRACE),
        ],
    );
    let report =
        p11scope_regroup::plan::plan(&tree.join("spec.toml"), &tree, &[]).expect("plan runs");
    assert!(!report.ok, "want refusal");
    assert!(
        report
            .records
            .iter()
            .any(|record| record.kind == "relative_type"),
        "{}",
        serde_json::to_string_pretty(&report.records).expect("json")
    );
    let tree = fixture_tree(
        "plan-relative-super-same",
        &[
            (
                "spec.toml",
                &spec_text("trace", "TraceState", "src/engine.rs", &["ta", "tb"]),
            ),
            ("src/engine.rs", &engine),
        ],
    );
    let report =
        p11scope_regroup::plan::plan(&tree.join("spec.toml"), &tree, &[]).expect("plan runs");
    assert!(
        report.ok,
        "want ok: {}",
        serde_json::to_string_pretty(&report.records).expect("json")
    );
}

#[test]
fn plan_replay() {
    // The regrouped tree plans already-applied, not missing.
    let case = PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("tests/fixtures/corpus/insert_ok");
    let tree = case.join("head");
    let report =
        p11scope_regroup::plan::plan(&case.join("spec.toml"), &tree, &[]).expect("plan runs");
    assert!(
        report.ok,
        "want ok: {}",
        serde_json::to_string_pretty(&report.records).expect("json")
    );
    assert!(
        report
            .records
            .iter()
            .any(|record| record.kind == "already_applied")
    );
}

/// Struct + constructor where moving `a` and `b` flips exactly one
/// pair: `mid` vs `b` (the component nests at `a`).
fn flip_fixture(mid_ty: &str, b_ty: &str, mid_init: &str, b_init: &str) -> (String, String) {
    let engine = format!(
        "//! SPDX-License-Identifier: GPL-3.0-or-later\n//! SPDX-FileCopyrightText: 2026 Denis Mingulov <denis@mingulov.com>\npub struct Engine {{\n    a: u32,\n    mid: {mid_ty},\n    b: {b_ty},\n}}\nimpl Engine {{\n    fn empty() -> Self {{\n        Self {{\n            a: 0,\n            mid: {mid_init},\n            b: {b_init},\n        }}\n    }}\n}}\n"
    );
    (engine, TRACE.to_string())
}

fn flip_spec(extra: &str) -> String {
    spec_text("trace", "TraceState", "src/engine.rs", &["a", "b"]) + extra
}

fn plan_ok(tree: &std::path::Path) -> p11scope_regroup::report::Report {
    p11scope_regroup::plan::plan(&tree.join("spec.toml"), tree, &[]).expect("plan runs")
}

#[test]
fn plan_drop_both_effectful_refuses() {
    let (engine, _trace) = flip_fixture("Custom", "Other", "Custom::make()", "Other::make()");
    let tree = fixture_tree(
        "plan-drop-both",
        &[("spec.toml", &flip_spec("")), ("src/engine.rs", &engine)],
    );
    let report = plan_ok(&tree);
    assert!(!report.ok, "want refusal");
    assert!(
        report
            .records
            .iter()
            .any(|record| record.kind == "drop_flip_uncovered"),
        "{}",
        serde_json::to_string_pretty(&report.records).expect("json")
    );
}

#[test]
fn plan_drop_single_sided_refuses() {
    // Either-side rule: `b` is outside the plain list, so the
    // mid~b flip needs a reason even though `mid` is plain.
    let (engine, _trace) = flip_fixture("u32", "Other", "1", "Other::make()");
    let tree = fixture_tree(
        "plan-drop-single",
        &[("spec.toml", &flip_spec("")), ("src/engine.rs", &engine)],
    );
    plan_refuses_with(&tree, "drop_flip_uncovered");
}

#[test]
fn plan_drop_single_sided_reasoned_passes() {
    // The same flip with a reason row passes.
    let (engine, _trace) = flip_fixture("u32", "Other", "1", "Other::make()");
    let spec = flip_spec(
        "\n[[order_reason]]\nfirst = \"mid\"\nsecond = \"b\"\nreason = \"mid is a plain scalar; reorder unobservable\"\n",
    );
    let tree = fixture_tree(
        "plan-drop-single-reasoned",
        &[("spec.toml", &spec), ("src/engine.rs", &engine)],
    );
    let report = plan_ok(&tree);
    assert!(
        report.ok,
        "want ok: {}",
        serde_json::to_string_pretty(&report.records).expect("json")
    );
}

#[test]
fn plan_drop_declared_plain_passes() {
    let (engine, _trace) = flip_fixture("Custom", "Other", "Custom::make()", "Other::make()");
    let spec = flip_spec(
        "\n[[plain_type]]\nname = \"Custom\"\nreason = \"test fixture: no Drop\"\n\n[[plain_type]]\nname = \"Other\"\nreason = \"test fixture: no Drop\"\n",
    );
    let tree = fixture_tree(
        "plan-drop-declared",
        &[("spec.toml", &spec), ("src/engine.rs", &engine)],
    );
    let report = plan_ok(&tree);
    assert!(
        report.ok,
        "want ok: {}",
        serde_json::to_string_pretty(&report.records).expect("json")
    );
    assert!(
        report
            .records
            .iter()
            .any(|record| record.kind == "plain_type_used"),
        "declarations reported used"
    );
}

#[test]
fn plan_drop_ambiguous_declaration_refuses() {
    let (engine, _trace) = flip_fixture("Custom", "u32", "Custom::make()", "2");
    let dup_a = "//! SPDX-License-Identifier: GPL-3.0-or-later\n//! SPDX-FileCopyrightText: 2026 Denis Mingulov <denis@mingulov.com>\npub struct Custom;\n";
    let dup_b = "//! SPDX-License-Identifier: GPL-3.0-or-later\n//! SPDX-FileCopyrightText: 2026 Denis Mingulov <denis@mingulov.com>\npub struct Custom(u32);\n";
    let spec = flip_spec("\n[[plain_type]]\nname = \"Custom\"\nreason = \"ambiguous\"\n");
    let tree = fixture_tree(
        "plan-drop-ambiguous",
        &[
            ("spec.toml", &spec),
            ("src/engine.rs", &engine),
            ("src/dup_a.rs", dup_a),
            ("src/dup_b.rs", dup_b),
        ],
    );
    let report = plan_ok(&tree);
    assert!(!report.ok, "want refusal");
    assert!(
        report
            .records
            .iter()
            .any(|record| record.kind == "plain_type_ambiguous"),
        "{}",
        serde_json::to_string_pretty(&report.records).expect("json")
    );
}

#[test]
fn plan_init_both_nonplain_refuses() {
    let (engine, _trace) = flip_fixture("u32", "u32", "vec![1][0]", "vec![2][0]");
    let tree = fixture_tree(
        "plan-init-both",
        &[("spec.toml", &flip_spec("")), ("src/engine.rs", &engine)],
    );
    let report = plan_ok(&tree);
    assert!(!report.ok, "want refusal");
    assert!(
        report
            .records
            .iter()
            .any(|record| record.kind == "init_flip"),
        "{}",
        serde_json::to_string_pretty(&report.records).expect("json")
    );
}

#[test]
fn plan_init_single_sided_passes() {
    let (engine, _trace) = flip_fixture("u32", "u32", "vec![1][0]", "2");
    let tree = fixture_tree(
        "plan-init-single",
        &[("spec.toml", &flip_spec("")), ("src/engine.rs", &engine)],
    );
    let report = plan_ok(&tree);
    assert!(
        report.ok,
        "want ok: {}",
        serde_json::to_string_pretty(&report.records).expect("json")
    );
}

#[test]
fn plan_guard_exclude() {
    let user = "//! SPDX-License-Identifier: GPL-3.0-or-later\n//! SPDX-FileCopyrightText: 2026 Denis Mingulov <denis@mingulov.com>\npub fn probe(text: &str) -> bool {\n    text.contains(\"engine.ta\")\n}\n";
    let spec = spec_text("trace", "TraceState", "src/engine/trace.rs", &["ta", "tb"]).replacen(
        "schema_version = 1\n",
        "schema_version = 1\n\nguard_exclude = [\"crates/devtools/**\"]\n",
        1,
    );
    let tree = fixture_tree(
        "plan-exclude",
        &[
            ("spec.toml", &spec),
            ("src/engine.rs", ENGINE),
            ("src/engine/trace.rs", TRACE),
            ("crates/devtools/tool/src/user.rs", user),
        ],
    );
    let report = plan_ok(&tree);
    assert!(
        report.ok,
        "want ok: {}",
        serde_json::to_string_pretty(&report.records).expect("json")
    );
    assert_eq!(report.summary.get("guard_excluded_files"), Some(&1));
}

#[test]
fn plan_guard_stale_row() {
    // A row naming a line with no moved path is stale and refuses.
    let user = "//! SPDX-License-Identifier: GPL-3.0-or-later\n//! SPDX-FileCopyrightText: 2026 Denis Mingulov <denis@mingulov.com>\npub fn probe(text: &str) -> bool {\n    text.contains(\"engine.ta\")\n}\n";
    let spec = spec_text("trace", "TraceState", "src/engine/trace.rs", &["ta", "tb"])
        + "\n[[guard]]\nfile = \"src/user.rs\"\nline = 4\naction = \"update\"\n"
        + "\n[[guard]]\nfile = \"src/user.rs\"\nline = 3\naction = \"keep\"\n";
    let tree = fixture_tree(
        "plan-guard-stale",
        &[
            ("spec.toml", &spec),
            ("src/engine.rs", ENGINE),
            ("src/engine/trace.rs", TRACE),
            ("src/user.rs", user),
        ],
    );
    let report =
        p11scope_regroup::plan::plan(&tree.join("spec.toml"), &tree, &[]).expect("plan runs");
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
fn plan_guard_uncovered_and_covered() {
    let user = "//! SPDX-License-Identifier: GPL-3.0-or-later\n//! SPDX-FileCopyrightText: 2026 Denis Mingulov <denis@mingulov.com>\npub fn probe(text: &str) -> bool {\n    text.contains(\"engine.ta\")\n}\n";
    let tree = fixture_tree(
        "plan-guard",
        &[
            (
                "spec.toml",
                &spec_text("trace", "TraceState", "src/engine/trace.rs", &["ta", "tb"]),
            ),
            ("src/engine.rs", ENGINE),
            ("src/engine/trace.rs", TRACE),
            ("src/user.rs", user),
        ],
    );
    let report =
        p11scope_regroup::plan::plan(&tree.join("spec.toml"), &tree, &[]).expect("plan runs");
    assert!(!report.ok, "want guard refusal");
    assert!(
        report
            .records
            .iter()
            .any(|record| record.kind == "guard_uncovered"),
        "{}",
        serde_json::to_string_pretty(&report.records).expect("json")
    );
    // With a covering row, the plan is clean.
    let spec = spec_text("trace", "TraceState", "src/engine/trace.rs", &["ta", "tb"])
        + "\n[[guard]]\nfile = \"src/user.rs\"\nline = 4\naction = \"update\"\n";
    std::fs::write(tree.join("spec.toml"), spec).expect("write");
    let report =
        p11scope_regroup::plan::plan(&tree.join("spec.toml"), &tree, &[]).expect("plan runs");
    assert!(
        report.ok,
        "want ok: {}",
        serde_json::to_string_pretty(&report.records).expect("json")
    );
    assert!(
        report
            .records
            .iter()
            .any(|record| record.kind == "guard_covered")
    );
}

#[test]
fn plan_guard_multiline_string_uncovered() {
    // The lexer sees inside multi-line strings: a `.ta` on an
    // interior line needs a row on the literal's start line.
    let user = "//! SPDX-License-Identifier: GPL-3.0-or-later\n//! SPDX-FileCopyrightText: 2026 Denis Mingulov <denis@mingulov.com>\npub fn probe(text: &str) -> bool {\n    let doc = \"first\nsecond engine.ta\nthird\";\n    text.contains(doc)\n}\n";
    let tree = fixture_tree(
        "plan-guard-multiline",
        &[
            (
                "spec.toml",
                &spec_text("trace", "TraceState", "src/engine/trace.rs", &["ta", "tb"]),
            ),
            ("src/engine.rs", ENGINE),
            ("src/engine/trace.rs", TRACE),
            ("src/user.rs", user),
        ],
    );
    let report =
        p11scope_regroup::plan::plan(&tree.join("spec.toml"), &tree, &[]).expect("plan runs");
    assert!(!report.ok, "want guard refusal");
    let record = report
        .records
        .iter()
        .find(|record| record.kind == "guard_uncovered")
        .unwrap_or_else(|| {
            panic!(
                "{}",
                serde_json::to_string_pretty(&report.records).expect("json")
            )
        });
    assert_eq!(record.file.as_deref(), Some("src/user.rs"));
    assert_eq!(record.line, Some(4));
    // A row on the start line covers the whole literal.
    let spec = spec_text("trace", "TraceState", "src/engine/trace.rs", &["ta", "tb"])
        + "\n[[guard]]\nfile = \"src/user.rs\"\nline = 4\naction = \"update\"\n";
    std::fs::write(tree.join("spec.toml"), spec).expect("write");
    let report =
        p11scope_regroup::plan::plan(&tree.join("spec.toml"), &tree, &[]).expect("plan runs");
    assert!(
        report.ok,
        "want ok: {}",
        serde_json::to_string_pretty(&report.records).expect("json")
    );
}

#[test]
fn plan_guard_opaque_clean_ok() {
    // Comments never name paths: even a `.ta` inside a block comment
    // needs no row and stays clean.
    let user = "//! SPDX-License-Identifier: GPL-3.0-or-later\n//! SPDX-FileCopyrightText: 2026 Denis Mingulov <denis@mingulov.com>\npub fn probe(text: &str) -> bool {\n    text.contains(\"other.literal\"); /* see engine.ta, tap here */\n}\n";
    let tree = fixture_tree(
        "plan-guard-opaque-clean",
        &[
            (
                "spec.toml",
                &spec_text("trace", "TraceState", "src/engine/trace.rs", &["ta", "tb"]),
            ),
            ("src/engine.rs", ENGINE),
            ("src/engine/trace.rs", TRACE),
            ("src/user.rs", user),
        ],
    );
    let report = plan_ok(&tree);
    assert!(
        report.ok,
        "want ok: {}",
        serde_json::to_string_pretty(&report.records).expect("json")
    );
}

fn plan_refuses_with(tree: &std::path::Path, kind: &str) {
    let report =
        p11scope_regroup::plan::plan(&tree.join("spec.toml"), tree, &[]).expect("plan runs");
    assert!(!report.ok, "want refusal");
    assert!(
        report.records.iter().any(|record| record.kind == kind),
        "want kind {kind:?}: {}",
        serde_json::to_string_pretty(&report.records).expect("json")
    );
}

#[test]
fn plan_field_missing_refuses() {
    let tree = fixture_tree(
        "plan-field-missing",
        &[
            (
                "spec.toml",
                &spec_text(
                    "trace",
                    "TraceState",
                    "src/engine/trace.rs",
                    &["ta", "ghost"],
                ),
            ),
            ("src/engine.rs", ENGINE),
            ("src/engine/trace.rs", TRACE),
        ],
    );
    plan_refuses_with(&tree, "field_missing");
}

#[test]
fn plan_name_clash_struct_refuses() {
    // The owner already holds a different `TraceState`.
    let owner = format!("{TRACE}\npub(super) struct TraceState {{\n    pub(super) zz: u32,\n}}\n");
    let tree = fixture_tree(
        "plan-name-clash",
        &[
            (
                "spec.toml",
                &spec_text("trace", "TraceState", "src/engine/trace.rs", &["ta", "tb"]),
            ),
            ("src/engine.rs", ENGINE),
            ("src/engine/trace.rs", &owner),
        ],
    );
    plan_refuses_with(&tree, "name_clash");
}

#[test]
fn plan_component_field_present_refuses() {
    // A pristine struct already holding `trace` (not a regroup:
    // no component struct) is a clash, never reused.
    let engine = ENGINE.replacen("    keep: u32,\n", "    keep: u32,\n    trace: u32,\n", 1);
    let tree = fixture_tree(
        "plan-field-present",
        &[
            (
                "spec.toml",
                &spec_text("trace", "TraceState", "src/engine/trace.rs", &["ta", "tb"]),
            ),
            ("src/engine.rs", &engine),
            ("src/engine/trace.rs", TRACE),
        ],
    );
    plan_refuses_with(&tree, "name_clash");
}

#[test]
fn plan_component_entry_present_refuses() {
    // A pristine constructor already holding a `trace` entry is a
    // clash, never reused.
    let engine = ENGINE.replacen(
        "            keep: 0,\n",
        "            keep: 0,\n            trace: 0,\n",
        1,
    );
    let tree = fixture_tree(
        "plan-entry-present",
        &[
            (
                "spec.toml",
                &spec_text("trace", "TraceState", "src/engine/trace.rs", &["ta", "tb"]),
            ),
            ("src/engine.rs", &engine),
            ("src/engine/trace.rs", TRACE),
        ],
    );
    plan_refuses_with(&tree, "name_clash");
}

#[test]
fn plan_ctor_entry_missing_refuses() {
    let engine = ENGINE.replacen("            ta: 1,\n", "", 1);
    let tree = fixture_tree(
        "plan-ctor-entry-missing",
        &[
            (
                "spec.toml",
                &spec_text("trace", "TraceState", "src/engine/trace.rs", &["ta", "tb"]),
            ),
            ("src/engine.rs", &engine),
            ("src/engine/trace.rs", TRACE),
        ],
    );
    plan_refuses_with(&tree, "ctor_entry_missing");
}

#[test]
fn plan_struct_not_found_refuses() {
    let tree = fixture_tree(
        "plan-struct-notfound",
        &[
            (
                "spec.toml",
                &spec_text("trace", "TraceState", "src/engine/trace.rs", &["ta", "tb"]),
            ),
            ("src/engine.rs", TRACE),
            ("src/engine/trace.rs", TRACE),
        ],
    );
    plan_refuses_with(&tree, "struct_shape");
}

#[test]
fn plan_struct_ambiguous_refuses() {
    let engine = format!("{ENGINE}\npub struct Engine {{\n    other: u32,\n}}\n");
    let tree = fixture_tree(
        "plan-struct-ambiguous",
        &[
            (
                "spec.toml",
                &spec_text("trace", "TraceState", "src/engine/trace.rs", &["ta", "tb"]),
            ),
            ("src/engine.rs", &engine),
            ("src/engine/trace.rs", TRACE),
        ],
    );
    plan_refuses_with(&tree, "struct_shape");
}

#[test]
fn plan_ctor_not_found_refuses() {
    let engine = ENGINE.replacen("fn empty()", "fn empty2()", 1);
    let tree = fixture_tree(
        "plan-ctor-notfound",
        &[
            (
                "spec.toml",
                &spec_text("trace", "TraceState", "src/engine/trace.rs", &["ta", "tb"]),
            ),
            ("src/engine.rs", &engine),
            ("src/engine/trace.rs", TRACE),
        ],
    );
    plan_refuses_with(&tree, "ctor_shape");
}

#[test]
fn plan_ctor_ambiguous_refuses() {
    let engine = ENGINE.replacen(
        "    fn sum(&self) -> u32 {",
        "    fn empty() -> Self {\n        Self {\n            keep: 9,\n            ta: 9,\n            tb: 9,\n        }\n    }\n    fn sum(&self) -> u32 {",
        1,
    );
    let tree = fixture_tree(
        "plan-ctor-ambiguous",
        &[
            (
                "spec.toml",
                &spec_text("trace", "TraceState", "src/engine/trace.rs", &["ta", "tb"]),
            ),
            ("src/engine.rs", &engine),
            ("src/engine/trace.rs", TRACE),
        ],
    );
    plan_refuses_with(&tree, "ctor_shape");
}

#[test]
fn plan_ctor_not_literal_refuses() {
    let engine = ENGINE.replacen(
        "    fn empty() -> Self {\n        Self {",
        "    fn empty() -> Self {\n        let k = 0;\n        Self {",
        1,
    );
    let tree = fixture_tree(
        "plan-ctor-notliteral",
        &[
            (
                "spec.toml",
                &spec_text("trace", "TraceState", "src/engine/trace.rs", &["ta", "tb"]),
            ),
            ("src/engine.rs", &engine),
            ("src/engine/trace.rs", TRACE),
        ],
    );
    plan_refuses_with(&tree, "ctor_shape");
}

#[test]
fn plan_owner_missing_refuses() {
    let tree = fixture_tree(
        "plan-owner-missing",
        &[
            (
                "spec.toml",
                &spec_text("trace", "TraceState", "src/engine/nope.rs", &["ta", "tb"]),
            ),
            ("src/engine.rs", ENGINE),
            ("src/engine/trace.rs", TRACE),
        ],
    );
    plan_refuses_with(&tree, "owner_missing");
}

#[test]
fn plan_owner_not_child_refuses() {
    let tree = fixture_tree(
        "plan-owner-foreign",
        &[
            (
                "spec.toml",
                &spec_text("trace", "TraceState", "src/other.rs", &["ta", "tb"]),
            ),
            ("src/engine.rs", ENGINE),
            ("src/engine/trace.rs", TRACE),
            ("src/other.rs", TRACE),
        ],
    );
    plan_refuses_with(&tree, "owner_not_child");
}

#[test]
fn plan_partial_state_refuses() {
    // Struct regrouped, constructor still flat.
    let engine = "//! SPDX-License-Identifier: GPL-3.0-or-later\n//! SPDX-FileCopyrightText: 2026 Denis Mingulov <denis@mingulov.com>\npub struct Engine {\n    keep: u32,\n    trace: TraceState,\n}\nimpl Engine {\n    fn empty() -> Self {\n        Self {\n            keep: 0,\n            ta: 1,\n            tb: 2,\n        }\n    }\n}\n\npub(super) struct TraceState {\n    pub(super) ta: u32,\n    pub(super) tb: u32,\n}\n";
    let tree = fixture_tree(
        "plan-partial",
        &[
            (
                "spec.toml",
                &spec_text("trace", "TraceState", "src/engine.rs", &["ta", "tb"]),
            ),
            ("src/engine.rs", engine),
        ],
    );
    plan_refuses_with(&tree, "partial_state");
}

#[test]
fn plan_struct_packed_refuses() {
    let engine = ENGINE.replacen(
        "    keep: u32,\n    ta: u32,\n",
        "    keep: u32, ta: u32,\n",
        1,
    );
    let tree = fixture_tree(
        "plan-struct-packed",
        &[
            (
                "spec.toml",
                &spec_text("trace", "TraceState", "src/engine/trace.rs", &["ta", "tb"]),
            ),
            ("src/engine.rs", &engine),
            ("src/engine/trace.rs", TRACE),
        ],
    );
    plan_refuses_with(&tree, "struct_packed");
}

#[test]
fn plan_ctor_packed_refuses() {
    let engine = ENGINE.replacen(
        "            keep: 0,\n            ta: 1,\n",
        "            keep: 0, ta: 1,\n",
        1,
    );
    let tree = fixture_tree(
        "plan-ctor-packed",
        &[
            (
                "spec.toml",
                &spec_text("trace", "TraceState", "src/engine/trace.rs", &["ta", "tb"]),
            ),
            ("src/engine.rs", &engine),
            ("src/engine/trace.rs", TRACE),
        ],
    );
    plan_refuses_with(&tree, "ctor_packed");
}

#[test]
fn plan_component_struct_mismatch_refuses() {
    // Applied struct and constructor, but the component struct
    // holds the wrong fields.
    let engine = "//! SPDX-License-Identifier: GPL-3.0-or-later\n//! SPDX-FileCopyrightText: 2026 Denis Mingulov <denis@mingulov.com>\npub struct Engine {\n    keep: u32,\n    trace: TraceState,\n}\nimpl Engine {\n    fn empty() -> Self {\n        Self {\n            keep: 0,\n            trace: TraceState {\n                ta: 1,\n                tb: 2,\n            },\n        }\n    }\n}\n";
    let owner = "//! SPDX-License-Identifier: GPL-3.0-or-later\n//! SPDX-FileCopyrightText: 2026 Denis Mingulov <denis@mingulov.com>\npub(super) struct TraceState {\n    pub(super) ta: u32,\n    pub(super) xx: u32,\n}\n";
    let tree = fixture_tree(
        "plan-struct-mismatch",
        &[
            (
                "spec.toml",
                &spec_text("trace", "TraceState", "src/engine/trace.rs", &["ta", "tb"]),
            ),
            ("src/engine.rs", engine),
            ("src/engine/trace.rs", owner),
        ],
    );
    plan_refuses_with(&tree, "component_struct_mismatch");
}

#[test]
fn plan_component_struct_absent_refuses() {
    // Applied struct and constructor, but the owner holds no
    // component struct at all.
    let engine = "//! SPDX-License-Identifier: GPL-3.0-or-later\n//! SPDX-FileCopyrightText: 2026 Denis Mingulov <denis@mingulov.com>\npub struct Engine {\n    keep: u32,\n    trace: TraceState,\n}\nimpl Engine {\n    fn empty() -> Self {\n        Self {\n            keep: 0,\n            trace: TraceState {\n                ta: 1,\n                tb: 2,\n            },\n        }\n    }\n}\n";
    let tree = fixture_tree(
        "plan-struct-absent",
        &[
            (
                "spec.toml",
                &spec_text("trace", "TraceState", "src/engine/trace.rs", &["ta", "tb"]),
            ),
            ("src/engine.rs", engine),
            ("src/engine/trace.rs", TRACE),
        ],
    );
    plan_refuses_with(&tree, "component_struct_mismatch");
}

/// `drop_order_reason` covers a flip with at most one noted field, never a
/// flip between two noted fields.
#[test]
fn plan_drop_order_reason_covers_all_but_noted_pairs() {
    let (engine, _trace) = flip_fixture("Custom", "Other", "Custom::make()", "Other::make()");
    let blanket = flip_spec("").replace(
        "schema_version = 1\n",
        "schema_version = 1\ndrop_order_reason = \"field-local drops\"\n",
    );
    let tree = fixture_tree(
        "plan-drop-blanket",
        &[("spec.toml", &blanket), ("src/engine.rs", &engine)],
    );
    let report = plan_ok(&tree);
    assert!(
        report.ok,
        "want ok: {}",
        serde_json::to_string_pretty(&report.records).expect("json")
    );

    // `b` moves and `mid` stays: noting both needs a second component to
    // hold `mid`'s note, and then only an order_reason row covers the pair.
    let noted = blanket
        + "drop_notes = { b = \"closes a file\" }\n\n[[component]]\nfield = \"other\"\n\
           struct_name = \"OtherState\"\nowner_file = \"src/engine.rs\"\nfields = [\"mid\"]\n\
           drop_notes = { mid = \"joins a thread\" }\n";
    let tree = fixture_tree(
        "plan-drop-blanket-noted",
        &[("spec.toml", &noted), ("src/engine.rs", &engine)],
    );
    let report = p11scope_regroup::plan::plan(&tree.join("spec.toml"), &tree, &["trace".into()])
        .expect("plan runs");
    assert!(!report.ok, "want refusal");
    assert!(
        report
            .records
            .iter()
            .any(|record| record.kind == "drop_flip_uncovered"),
        "{}",
        serde_json::to_string_pretty(&report.records).expect("json")
    );
}

/// A guard row for a field of a component that is not selected is not stale.
#[test]
fn plan_guard_row_of_an_unselected_component_is_kept() {
    let user = "//! SPDX-License-Identifier: GPL-3.0-or-later\n//! SPDX-FileCopyrightText: 2026 Denis Mingulov <denis@mingulov.com>\npub fn probe(text: &str) -> bool {\n    text.contains(\"engine.keep\")\n}\n";
    let spec = spec_text("trace", "TraceState", "src/engine/trace.rs", &["ta", "tb"])
        + "\n[[component]]\nfield = \"rest\"\nstruct_name = \"RestState\"\n\
           owner_file = \"src/engine.rs\"\nfields = [\"keep\"]\n\
           \n[[guard]]\nfile = \"src/user.rs\"\nline = 4\naction = \"keep\"\n";
    let tree = fixture_tree(
        "plan-guard-other-component",
        &[
            ("spec.toml", &spec),
            ("src/engine.rs", ENGINE),
            ("src/engine/trace.rs", TRACE),
            ("src/user.rs", user),
        ],
    );
    let report = p11scope_regroup::plan::plan(&tree.join("spec.toml"), &tree, &["trace".into()])
        .expect("plan runs");
    assert!(
        report.ok,
        "want ok: {}",
        serde_json::to_string_pretty(&report.records).expect("json")
    );
}
