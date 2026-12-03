//! SPDX-License-Identifier: GPL-3.0-or-later
//! SPDX-FileCopyrightText: 2026 Denis Mingulov <denis@mingulov.com>
//! `lift` tests: candidate analysis, the E0599 loop, and borrow
//! reverts, against a fake `cargo check`.

#[path = "common/mod.rs"]
mod common;

use common::{
    compiler_message, fake_cargo, fixture_tree, locate, one_config, primary_span, spec_text,
};

/// Post-level-1 tree (same-file owner): `sum` is pure over the
/// component, `total` stays (it reads `keep`).
const ENGINE_L1: &str = "//! SPDX-License-Identifier: GPL-3.0-or-later\n//! SPDX-FileCopyrightText: 2026 Denis Mingulov <denis@mingulov.com>\npub struct Engine {\n    keep: u32,\n    trace: TraceState,\n}\nimpl Engine {\n    fn empty() -> Self {\n        Self {\n            keep: 0,\n            trace: TraceState {\n                ta: 1,\n                tb: 2,\n            },\n        }\n    }\n    fn sum(&self) -> u32 {\n        self.trace.ta + self.trace.tb\n    }\n    fn total(&self) -> u32 {\n        self.keep\n    }\n}\n\npub(super) struct TraceState {\n    pub(super) ta: u32,\n    pub(super) tb: u32,\n}\n";
const USER_L1: &str = "//! SPDX-License-Identifier: GPL-3.0-or-later\n//! SPDX-FileCopyrightText: 2026 Denis Mingulov <denis@mingulov.com>\nuse crate::engine::Engine;\npub fn run(engine: &Engine) -> u32 {\n    engine.sum()\n}\n";

fn spec_same() -> String {
    spec_text("trace", "TraceState", "src/engine.rs", &["ta", "tb"])
}

fn e0599(method: &str, ty: &str, file: &str, text: &str, nth: usize) -> String {
    let (start, end, line, col) = locate(text, method, nth);
    compiler_message(
        Some("E0599"),
        "error",
        &format!("no method named `{method}` found for struct `{ty}` in the current scope"),
        vec![primary_span(file, start, end, line, col)],
    )
}

#[test]
fn lift_moves_and_fixes_callers() {
    let tree = fixture_tree(
        "lift-ok",
        &[
            ("spec.toml", &spec_same()),
            ("src/engine.rs", ENGINE_L1),
            ("src/user.rs", USER_L1),
        ],
    );
    let call1 = format!(
        "{}\n",
        e0599("sum", "engine::Engine", "src/user.rs", USER_L1, 0)
    );
    let cargo = fake_cargo("lift-ok", &[call1, String::new()]);
    let report = p11scope_regroup::lift::lift(
        &tree.join("spec.toml"),
        &tree,
        &[],
        &one_config(),
        &cargo,
        false,
        None,
    )
    .expect("lift runs");
    assert!(
        report.ok,
        "want ok: {}",
        serde_json::to_string_pretty(&report.records).expect("json")
    );
    assert!(
        report
            .records
            .iter()
            .any(|record| record.kind == "method_lifted"),
        "{}",
        serde_json::to_string_pretty(&report.records).expect("json")
    );
    let engine = std::fs::read_to_string(tree.join("src/engine.rs")).expect("engine");
    assert!(engine.contains("impl TraceState {"), "{engine}");
    assert!(engine.contains("self.ta + self.tb"), "{engine}");
    assert!(!engine.contains("self.trace.ta"), "{engine}");
    let user = std::fs::read_to_string(tree.join("src/user.rs")).expect("user");
    assert!(user.contains("engine.trace.sum()"), "{user}");
}

#[test]
fn lift_reverts_on_inner_error() {
    let tree = fixture_tree(
        "lift-revert",
        &[
            ("spec.toml", &spec_same()),
            ("src/engine.rs", ENGINE_L1),
            ("src/user.rs", USER_L1),
        ],
    );
    // Call 1 fixes the E0599 site. Call 2 reports a borrow error
    // inside the moved method. The fixture has no blank separators,
    // so removal drops exactly the 3 method lines; the created impl
    // appends blank, opener, 3 method lines, closer = 6 lines.
    let base_lines = ENGINE_L1.lines().count();
    let total_after = base_lines - 3 + 6;
    let body_line = total_after - 2;
    let borrow = compiler_message(
        Some("E0502"),
        "error",
        "cannot borrow as mutable",
        vec![primary_span("src/engine.rs", 0, 1, body_line, 1)],
    );
    let call1 = format!("{}\n", e0599("sum", "Engine", "src/user.rs", USER_L1, 0));
    let cargo = fake_cargo(
        "lift-revert",
        &[call1, format!("{borrow}\n"), String::new()],
    );
    let report = p11scope_regroup::lift::lift(
        &tree.join("spec.toml"),
        &tree,
        &[],
        &one_config(),
        &cargo,
        false,
        None,
    )
    .expect("lift runs");
    assert!(
        report.ok,
        "revert converges: {}",
        serde_json::to_string_pretty(&report.records).expect("json")
    );
    assert!(
        report
            .records
            .iter()
            .any(|record| record.kind == "method_reverted"),
        "{}",
        serde_json::to_string_pretty(&report.records).expect("json")
    );
    // Everything is back: the method on Engine, the caller un-rewritten.
    assert_eq!(
        std::fs::read_to_string(tree.join("src/engine.rs")).expect("engine"),
        ENGINE_L1
    );
    assert_eq!(
        std::fs::read_to_string(tree.join("src/user.rs")).expect("user"),
        USER_L1
    );
}

#[test]
fn lift_disqualifies() {
    let engine = "//! SPDX-License-Identifier: GPL-3.0-or-later\n//! SPDX-FileCopyrightText: 2026 Denis Mingulov <denis@mingulov.com>\npub struct Engine {\n    keep: u32,\n    trace: TraceState,\n}\nimpl Engine {\n    fn empty() -> Self {\n        Self {\n            keep: 0,\n            trace: TraceState {\n                ta: 1,\n            },\n        }\n    }\n    fn shared(&self) -> u32 {\n        self.trace.ta + self.keep\n    }\n    fn none(&self) -> u32 {\n        7\n    }\n    fn make() -> u32 {\n        8\n    }\n    fn typed() -> Self {\n        Self::empty()\n    }\n    fn logged(&self) -> u32 {\n        assert_eq!(self.trace.ta, 1);\n        self.trace.ta\n    }\n    pub fn exposed(&self) -> u32 {\n        self.trace.ta\n    }\n    fn ufcs_target(&self) -> u32 {\n        self.trace.ta\n    }\n}\n\npub fn via_ufcs(engine: &Engine) -> u32 {\n    Engine::ufcs_target(engine)\n}\n\npub(super) struct TraceState {\n    pub(super) ta: u32,\n}\n";
    let tree = fixture_tree(
        "lift-disqual",
        &[
            (
                "spec.toml",
                &spec_text("trace", "TraceState", "src/engine.rs", &["ta"]),
            ),
            ("src/engine.rs", engine),
        ],
    );
    // No cargo calls: nothing qualifies, so the loop never runs.
    let cargo = fake_cargo("lift-disqual", &[]);
    let report = p11scope_regroup::lift::lift(
        &tree.join("spec.toml"),
        &tree,
        &[],
        &one_config(),
        &cargo,
        false,
        None,
    )
    .expect("lift runs");
    assert!(report.ok, "empty lift is ok");
    let refused: Vec<&str> = report
        .records
        .iter()
        .filter(|record| record.kind == "method_not_liftable")
        .map(|record| record.detail.split(':').next().unwrap_or(""))
        .collect();
    for name in [
        "shared",
        "none",
        "make",
        "typed",
        "logged",
        "exposed",
        "ufcs_target",
    ] {
        assert!(refused.contains(&name), "{name} refused: {refused:?}");
    }
    assert_eq!(
        std::fs::read_to_string(tree.join("src/engine.rs")).expect("engine"),
        engine
    );
}
