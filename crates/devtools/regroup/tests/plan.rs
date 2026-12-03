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
