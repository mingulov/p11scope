//! SPDX-License-Identifier: GPL-3.0-or-later
//! SPDX-FileCopyrightText: 2026 Denis Mingulov <denis@mingulov.com>
//! `lift` tests: candidate analysis, the E0599 loop, and borrow
//! reverts, against a fake `cargo check`.

#[path = "common/mod.rs"]
mod common;

use common::{
    compiler_message, fake_cargo, fixture_tree, locate, one_config, primary_span, spec_text,
    spec_text_diag,
};

/// Post-level-1 tree (same-file owner): `sum` is pure over the
/// component, `total` stays (it reads `keep`).
const ENGINE_L1: &str = "//! SPDX-License-Identifier: GPL-3.0-or-later\n//! SPDX-FileCopyrightText: 2026 Denis Mingulov <denis@mingulov.com>\npub struct Engine {\n    keep: u32,\n    trace: TraceState,\n}\nimpl Engine {\n    fn empty() -> Self {\n        Self {\n            keep: 0,\n            trace: TraceState {\n                ta: 1,\n                tb: 2,\n            },\n        }\n    }\n    fn sum(&self) -> u32 {\n        self.trace.ta + self.trace.tb\n    }\n    fn total(&self) -> u32 {\n        self.keep\n    }\n}\n\npub(super) struct TraceState {\n    pub(super) ta: u32,\n    pub(super) tb: u32,\n}\n";
const USER_L1: &str = "//! SPDX-License-Identifier: GPL-3.0-or-later\n//! SPDX-FileCopyrightText: 2026 Denis Mingulov <denis@mingulov.com>\nuse crate::engine::Engine;\npub fn run(engine: &Engine) -> u32 {\n    engine.sum()\n}\n";

fn spec_same() -> String {
    spec_text("trace", "TraceState", "src/engine.rs", &["ta", "tb"])
}

fn spec_guard_same(line: usize) -> String {
    format!(
        "{}\n[[guard]]\nfile = \"src/user.rs\"\nline = {line}\naction = \"update\"\n",
        spec_same()
    )
}

const GUARD_USER_L1: &str = "//! SPDX-License-Identifier: GPL-3.0-or-later\n//! SPDX-FileCopyrightText: 2026 Denis Mingulov <denis@mingulov.com>\nuse crate::engine::Engine;\npub fn run(engine: &Engine) -> u32 {\n    engine.sum()\n}\npub fn probe(text: &str) -> bool {\n    text.contains(\"engine.sum\")\n}\n";

fn spec_same_diag() -> String {
    spec_text_diag(
        "trace",
        "TraceState",
        "src/engine.rs",
        &["ta", "tb"],
        Some("engine::Engine"),
    )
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
            ("spec.toml", &spec_same_diag()),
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
    // The round's site records merge into the final report.
    assert_eq!(
        report
            .records
            .iter()
            .filter(|record| record.kind == "site_rewritten")
            .count(),
        1
    );
    let engine = std::fs::read_to_string(tree.join("src/engine.rs")).expect("engine");
    assert!(engine.contains("impl TraceState {"), "{engine}");
    assert!(engine.contains("self.ta + self.tb"), "{engine}");
    assert!(!engine.contains("self.trace.ta"), "{engine}");
    let user = std::fs::read_to_string(tree.join("src/user.rs")).expect("user");
    assert!(user.contains("engine.trace.sum()"), "{user}");
}

#[test]
fn lift_two_configs_second_fails_refuses() {
    // Every configuration runs: a failure in the second refuses and
    // restores, even when the first is clean.
    let tree = fixture_tree(
        "lift-two-configs-fail",
        &[
            ("spec.toml", &spec_same()),
            ("src/engine.rs", ENGINE_L1),
            ("src/user.rs", USER_L1),
            (
                "configs.toml",
                "schema_version = 1\n\n[[config]]\nname = \"default\"\nargs = []\n\n[[config]]\nname = \"second\"\nargs = []\n",
            ),
        ],
    );
    let before_engine = std::fs::read_to_string(tree.join("src/engine.rs")).expect("read");
    let before_user = std::fs::read_to_string(tree.join("src/user.rs")).expect("read");
    let call2 = format!(
        "{}\n",
        e0599("sum", "other::Engine", "src/user.rs", USER_L1, 0)
    );
    let cargo = fake_cargo("lift-two-configs-fail", &[String::new(), call2]);
    let configs =
        p11scope_regroup::configs::load(&tree.join("configs.toml")).expect("configs load");
    let report = p11scope_regroup::lift::lift(
        &tree.join("spec.toml"),
        &tree,
        &[],
        &configs,
        &cargo,
        false,
        None,
    )
    .expect("lift runs");
    assert!(!report.ok, "want refusal");
    assert!(
        report
            .records
            .iter()
            .any(|record| record.kind == "type_unmodelled"),
        "{}",
        serde_json::to_string_pretty(&report.records).expect("json")
    );
    assert_eq!(
        std::fs::read_to_string(tree.join("src/engine.rs")).expect("read"),
        before_engine,
        "engine.rs restored"
    );
    assert_eq!(
        std::fs::read_to_string(tree.join("src/user.rs")).expect("read"),
        before_user,
        "user.rs restored"
    );
}

fn assert_not_liftable(report: &p11scope_regroup::report::Report, name: &str, reason: &str) {
    let detail = report
        .records
        .iter()
        .find(|record| {
            record.kind == "method_not_liftable"
                && record.detail.starts_with(&format!("{name}:"))
        })
        .unwrap_or_else(|| {
            panic!(
                "want {name} not liftable: {}",
                serde_json::to_string_pretty(&report.records).expect("json")
            )
        })
        .detail
        .clone();
    assert!(
        detail.contains(reason),
        "reason names the shape: {detail}"
    );
}

#[test]
fn lift_macrocapself_refuses() {
    // Capital `Self` inside macro tokens retypes on move
    // (`Self::marker` resolves to a different item), exactly like a
    // direct mention: the shared probe refuses with the SelfTy
    // reason, forward and verify alike.
    let engine = ENGINE_L1
        .replacen(
            "    fn sum(&self) -> u32 {\n        self.trace.ta + self.trace.tb",
            "    fn sum(&self) -> u32 {\n        dbg!(Self::marker());\n        self.trace.ta + self.trace.tb",
            1,
        )
        .replacen(
            "impl Engine {\n",
            "impl Engine {\n    fn marker() -> u32 {\n        1\n    }\n",
            1,
        )
        .replacen(
            "pub(super) struct TraceState {",
            "impl TraceState {\n    fn marker() -> u32 {\n        2\n    }\n}\n\npub(super) struct TraceState {",
            1,
        );
    let tree = fixture_tree(
        "lift-macrocapself",
        &[
            ("spec.toml", &spec_same()),
            ("src/engine.rs", &engine),
            ("src/user.rs", USER_L1),
        ],
    );
    let before_engine = std::fs::read_to_string(tree.join("src/engine.rs")).expect("read");
    let before_user = std::fs::read_to_string(tree.join("src/user.rs")).expect("read");
    let cargo = fake_cargo("lift-macrocapself", &[String::new(), String::new()]);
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
        "refused methods list, run stays ok: {}",
        serde_json::to_string_pretty(&report.records).expect("json")
    );
    assert_not_liftable(&report, "sum", "mentions Self");
    assert_eq!(
        std::fs::read_to_string(tree.join("src/engine.rs")).expect("read"),
        before_engine,
        "engine.rs unchanged"
    );
    assert_eq!(
        std::fs::read_to_string(tree.join("src/user.rs")).expect("read"),
        before_user,
        "user.rs unchanged"
    );
}

#[test]
fn lift_macropath_super_refuses() {
    // `super` inside macro tokens is unmodelled expansion: refuse
    // with the macro-path reason (no `self`/`Self`/`crate` here, so
    // this pins the `super` arm specifically).
    let engine = ENGINE_L1.replacen(
        "        self.trace.ta + self.trace.tb",
        "        let deep = probe!(super::limit::MAX);\n        self.trace.ta + self.trace.tb + deep",
        1,
    );
    let tree = fixture_tree(
        "lift-macropath-super",
        &[
            ("spec.toml", &spec_same()),
            ("src/engine.rs", &engine),
            ("src/user.rs", USER_L1),
        ],
    );
    let before_engine = std::fs::read_to_string(tree.join("src/engine.rs")).expect("read");
    let cargo = fake_cargo("lift-macropath-super", &[String::new(), String::new()]);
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
    assert!(report.ok, "refused methods list, run stays ok");
    assert_not_liftable(&report, "sum", "super or crate path");
    assert_eq!(
        std::fs::read_to_string(tree.join("src/engine.rs")).expect("read"),
        before_engine,
        "engine.rs unchanged"
    );
}

#[test]
fn lift_macronestedself_refuses() {
    // `Self` nested inside macro delimiters is found by the
    // recursive token-tree walk (no top-level `Self` here, so this
    // pins the recursion specifically).
    let engine = ENGINE_L1
        .replacen(
            "    fn sum(&self) -> u32 {\n        self.trace.ta + self.trace.tb",
            "    fn sum(&self) -> u32 {\n        let _ = check!({ Self::NAME });\n        self.trace.ta + self.trace.tb",
            1,
        )
        .replacen(
            "impl Engine {\n",
            "impl Engine {\n    const NAME: &str = \"engine\";\n",
            1,
        );
    let tree = fixture_tree(
        "lift-macronestedself",
        &[
            ("spec.toml", &spec_same()),
            ("src/engine.rs", &engine),
            ("src/user.rs", USER_L1),
        ],
    );
    let cargo = fake_cargo("lift-macronestedself", &[String::new(), String::new()]);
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
    assert!(report.ok, "refused methods list, run stays ok");
    assert_not_liftable(&report, "sum", "mentions Self");
}

#[test]
fn lift_macrostringself_refuses() {
    // A macro may read string contents, so the word `self` inside a
    // macro string still refuses (conservative, as before).
    let engine = ENGINE_L1.replacen(
        "        self.trace.ta + self.trace.tb",
        "        let label = format!(\"self\");\n        let _ = label;\n        self.trace.ta + self.trace.tb",
        1,
    );
    let tree = fixture_tree(
        "lift-macrostringself",
        &[
            ("spec.toml", &spec_same()),
            ("src/engine.rs", &engine),
            ("src/user.rs", USER_L1),
        ],
    );
    let cargo = fake_cargo("lift-macrostringself", &[String::new(), String::new()]);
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
    assert!(report.ok, "refused methods list, run stays ok");
    assert_not_liftable(&report, "sum", "a macro mentions self");
}

#[test]
fn lift_guard_update_ok() {
    // A string naming the lifted method rewrites through its row.
    let tree = fixture_tree(
        "lift-guard-ok",
        &[
            ("spec.toml", &spec_guard_same(8)),
            ("src/engine.rs", ENGINE_L1),
            ("src/user.rs", GUARD_USER_L1),
        ],
    );
    let (start, end, line, col) = locate(GUARD_USER_L1, "sum", 0);
    let call1 = format!(
        "{}\n",
        compiler_message(
            Some("E0599"),
            "error",
            "no method named `sum` found for struct `Engine` in the current scope",
            vec![primary_span("src/user.rs", start, end, line, col)],
        )
    );
    let cargo = fake_cargo("lift-guard-ok", &[call1, String::new()]);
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
    let user = std::fs::read_to_string(tree.join("src/user.rs")).expect("read");
    assert!(user.contains("engine.trace.sum()"), "{user}");
    assert!(user.contains("\"engine.trace.sum\""), "{user}");
}

#[test]
fn lift_guard_uncovered_refuses() {
    // A string naming the lifted method with no row refuses, and the
    // moves roll back byte for byte.
    let tree = fixture_tree(
        "lift-guard-uncovered",
        &[
            ("spec.toml", &spec_same()),
            ("src/engine.rs", ENGINE_L1),
            ("src/user.rs", GUARD_USER_L1),
        ],
    );
    let before = std::fs::read_to_string(tree.join("src/engine.rs")).expect("read");
    let (start, end, line, col) = locate(GUARD_USER_L1, "sum", 0);
    let call1 = format!(
        "{}\n",
        compiler_message(
            Some("E0599"),
            "error",
            "no method named `sum` found for struct `Engine` in the current scope",
            vec![primary_span("src/user.rs", start, end, line, col)],
        )
    );
    let cargo = fake_cargo("lift-guard-uncovered", &[call1, String::new()]);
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
    assert!(!report.ok, "want refusal");
    assert!(
        report
            .records
            .iter()
            .any(|record| record.kind == "guard_uncovered"),
        "{}",
        serde_json::to_string_pretty(&report.records).expect("json")
    );
    assert_eq!(
        std::fs::read_to_string(tree.join("src/engine.rs")).expect("read"),
        before,
        "engine.rs restored"
    );
}

#[test]
fn lift_guard_replay_ok() {
    let done = GUARD_USER_L1.replace("engine.sum\"", "engine.trace.sum\"");
    let tree = fixture_tree(
        "lift-guard-replay",
        &[
            ("spec.toml", &spec_guard_same(8)),
            ("src/engine.rs", ENGINE_L1),
            ("src/user.rs", &done),
        ],
    );
    let (start, end, line, col) = locate(&done, "sum", 0);
    let call1 = format!(
        "{}\n",
        compiler_message(
            Some("E0599"),
            "error",
            "no method named `sum` found for struct `Engine` in the current scope",
            vec![primary_span("src/user.rs", start, end, line, col)],
        )
    );
    let cargo = fake_cargo("lift-guard-replay", &[call1, String::new()]);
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
            .any(|record| record.kind == "guard_replay_skipped"),
        "{}",
        serde_json::to_string_pretty(&report.records).expect("json")
    );
}

#[test]
fn lift_guard_uncovered_through_comment() {
    // The lexer sees the string past the trailing comment: an
    // uncovered `.sum` refuses as uncovered (not suspect), and the
    // moves roll back byte for byte.
    let user = GUARD_USER_L1.replace(
        "text.contains(\"engine.sum\")",
        "text.contains(\"engine.sum\"); /* note */",
    );
    let tree = fixture_tree(
        "lift-guard-opaque",
        &[
            ("spec.toml", &spec_same()),
            ("src/engine.rs", ENGINE_L1),
            ("src/user.rs", &user),
        ],
    );
    let before = std::fs::read_to_string(tree.join("src/engine.rs")).expect("read");
    let (start, end, line, col) = locate(&user, "sum", 0);
    let call1 = format!(
        "{}\n",
        compiler_message(
            Some("E0599"),
            "error",
            "no method named `sum` found for struct `Engine` in the current scope",
            vec![primary_span("src/user.rs", start, end, line, col)],
        )
    );
    let cargo = fake_cargo("lift-guard-opaque", &[call1, String::new()]);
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
    assert!(!report.ok, "want refusal");
    assert!(
        report
            .records
            .iter()
            .any(|record| record.kind == "guard_uncovered"),
        "{}",
        serde_json::to_string_pretty(&report.records).expect("json")
    );
    assert_eq!(
        std::fs::read_to_string(tree.join("src/engine.rs")).expect("read"),
        before,
        "engine.rs restored"
    );
}

#[test]
fn lift_guard_opaque_clean_ok() {
    // Comments never name lifted methods: even `.sum` inside a block
    // comment needs no row and stays clean. (The canned diagnostic
    // names the second `sum`, the real call site; a span into the
    // comment itself refuses, see span_opaque.)
    let user = USER_L1.replace(
        "    engine.sum()\n",
        "    let _ = check(\"x\"); /* leading .sum note */\n    engine.sum()\n",
    );
    let tree = fixture_tree(
        "lift-guard-opaque-clean",
        &[
            ("spec.toml", &spec_same_diag()),
            ("src/engine.rs", ENGINE_L1),
            ("src/user.rs", &user),
        ],
    );
    let call1 = format!(
        "{}\n",
        e0599("sum", "engine::Engine", "src/user.rs", &user, 1)
    );
    let cargo = fake_cargo("lift-guard-opaque-clean", &[call1, String::new()]);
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
}

#[test]
fn lift_guard_keep_untouched_ok() {
    // A keep row leaves the literal byte-equal (verified).
    let spec = format!(
        "{}\n[[guard]]\nfile = \"src/user.rs\"\nline = 8\naction = \"keep\"\n",
        spec_same()
    );
    let tree = fixture_tree(
        "lift-guard-keep",
        &[
            ("spec.toml", &spec),
            ("src/engine.rs", ENGINE_L1),
            ("src/user.rs", GUARD_USER_L1),
        ],
    );
    let (start, end, line, col) = locate(GUARD_USER_L1, "sum", 0);
    let call1 = format!(
        "{}\n",
        compiler_message(
            Some("E0599"),
            "error",
            "no method named `sum` found for struct `Engine` in the current scope",
            vec![primary_span("src/user.rs", start, end, line, col)],
        )
    );
    let cargo = fake_cargo("lift-guard-keep", &[call1, String::new()]);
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
    let user = std::fs::read_to_string(tree.join("src/user.rs")).expect("read");
    assert!(user.contains("\"engine.sum\""), "{user}");
    assert!(!user.contains("\"engine.trace.sum\""), "{user}");
}

#[test]
fn lift_method_stranded_refuses() {
    // `self` at end of line with `.<comp>` stranded on the next
    // (rest past its line): shortening is unrepresentable, so the
    // method is refused and the moves roll back byte for byte.
    let engine = ENGINE_L1.replace(
        "self.trace.ta + self.trace.tb",
        "self\n            .trace\n            .ta + self.trace.tb",
    );
    let tree = fixture_tree(
        "lift-stranded-self",
        &[
            ("spec.toml", &spec_same()),
            ("src/engine.rs", &engine),
            ("src/user.rs", USER_L1),
        ],
    );
    let before = std::fs::read_to_string(tree.join("src/engine.rs")).expect("read");
    let cargo = fake_cargo("lift-stranded-self", &[String::new()]);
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
    assert!(!report.ok, "want refusal");
    assert!(
        report
            .records
            .iter()
            .any(|record| record.kind == "method_stranded"),
        "{}",
        serde_json::to_string_pretty(&report.records).expect("json")
    );
    assert_eq!(
        std::fs::read_to_string(tree.join("src/engine.rs")).expect("read"),
        before,
        "engine.rs restored"
    );
}

#[test]
fn lift_spaced_self_refuses_without_sites() {
    // The probe sees `self . trace` (whitespace is not in the AST)
    // but the text shorten does not: count zero refuses rather than
    // move an unshortened body.
    let engine = ENGINE_L1.replace(
        "self.trace.ta + self.trace.tb",
        "self . trace . ta + self . trace . tb",
    );
    let tree = fixture_tree(
        "lift-spaced-self",
        &[
            ("spec.toml", &spec_same()),
            ("src/engine.rs", &engine),
            ("src/user.rs", USER_L1),
        ],
    );
    let before = std::fs::read_to_string(tree.join("src/engine.rs")).expect("read");
    let cargo = fake_cargo("lift-spaced-self", &[String::new()]);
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
    assert!(!report.ok, "want refusal");
    assert!(
        report
            .records
            .iter()
            .any(|record| record.kind == "lift_without_self_sites"),
        "{}",
        serde_json::to_string_pretty(&report.records).expect("json")
    );
    assert_eq!(
        std::fs::read_to_string(tree.join("src/engine.rs")).expect("read"),
        before,
        "engine.rs restored"
    );
}

#[test]
fn lift_second_engine_definition_refuses() {
    // Lift proves type identity too: a second `Engine` refuses
    // before any move.
    let other = "//! SPDX-License-Identifier: GPL-3.0-or-later\n//! SPDX-FileCopyrightText: 2026 Denis Mingulov <denis@mingulov.com>\npub struct Engine;\n";
    let tree = fixture_tree(
        "lift-two-engines",
        &[
            ("spec.toml", &spec_same()),
            ("src/engine.rs", ENGINE_L1),
            ("src/user.rs", USER_L1),
            ("src/other.rs", other),
        ],
    );
    let before = std::fs::read_to_string(tree.join("src/engine.rs")).expect("read");
    let cargo = fake_cargo("lift-two-engines", &[String::new()]);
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
    assert!(!report.ok, "want refusal");
    assert!(
        report
            .records
            .iter()
            .any(|record| record.kind == "engine_identity"),
        "{}",
        serde_json::to_string_pretty(&report.records).expect("json")
    );
    assert_eq!(
        std::fs::read_to_string(tree.join("src/engine.rs")).expect("read"),
        before,
        "engine.rs untouched"
    );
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
fn lift_multiround_refuse_restores() {
    // Two pure methods. Round 1 fixes both call sites, then maps a
    // borrow error inside m1 and reverts it. Round 2 redoes m2 alone,
    // then meets an unmapped error and refuses. The tree must come
    // back byte-identical: moves, insertions and reverts all undone.
    let engine = "//! SPDX-License-Identifier: GPL-3.0-or-later\n//! SPDX-FileCopyrightText: 2026 Denis Mingulov <denis@mingulov.com>\npub struct Engine {\n    keep: u32,\n    trace: TraceState,\n}\nimpl Engine {\n    fn empty() -> Self {\n        Self {\n            keep: 0,\n            trace: TraceState {\n                ta: 1,\n            },\n        }\n    }\n    fn m1(&self) -> u32 {\n        self.trace.ta\n    }\n    fn m2(&self) -> u32 {\n        self.trace.ta + 1\n    }\n}\n\npub(super) struct TraceState {\n    pub(super) ta: u32,\n}\n";
    let user = "//! SPDX-License-Identifier: GPL-3.0-or-later\n//! SPDX-FileCopyrightText: 2026 Denis Mingulov <denis@mingulov.com>\nuse crate::engine::Engine;\npub fn run(engine: &Engine) -> u32 {\n    engine.m1() + engine.m2()\n}\n";
    let tree = fixture_tree(
        "lift-multiround",
        &[
            (
                "spec.toml",
                &spec_text("trace", "TraceState", "src/engine.rs", &["ta"]),
            ),
            ("src/engine.rs", engine),
            ("src/user.rs", user),
        ],
    );
    let (s1, e1, l1, c1) = locate(user, "m1", 0);
    let (s2, e2, l2, c2) = locate(user, "m2", 0);
    let e0599 = |method: &str, span: (usize, usize, usize, usize)| {
        compiler_message(
            Some("E0599"),
            "error",
            &format!("no method named `{method}` found for struct `Engine` in the current scope"),
            vec![primary_span("src/user.rs", span.0, span.1, span.2, span.3)],
        )
    };
    let call1 = format!(
        "{}\n{}\n",
        e0599("m1", (s1, e1, l1, c1)),
        e0599("m2", (s2, e2, l2, c2))
    );
    // m1's moved body line: base lines minus 6 removed plus the created
    // block (blank, opener, m1 x3, blank, m2 x3, closer); m1 body sits
    // at base - 2.
    let base_lines = engine.lines().count();
    let borrow_in_m1 = compiler_message(
        Some("E0502"),
        "error",
        "cannot borrow as mutable",
        vec![primary_span("src/engine.rs", 0, 1, base_lines - 2, 1)],
    );
    // Round 2 redoes m2 alone: its call site errors again (byte offsets
    // shift right by round 1's `trace.` insertion before it on the same
    // line), then an unmapped error refuses.
    let shift = "trace.".len();
    let call3 = format!(
        "{}\n",
        compiler_message(
            Some("E0599"),
            "error",
            "no method named `m2` found for struct `Engine` in the current scope",
            vec![primary_span("src/user.rs", s2 + shift, e2 + shift, l2, c2)],
        )
    );
    let nowhere = compiler_message(
        Some("E0502"),
        "error",
        "cannot borrow as mutable",
        vec![primary_span("src/user.rs", 0, 1, 1, 1)],
    );
    let cargo = fake_cargo(
        "lift-multiround",
        &[
            call1,
            format!("{borrow_in_m1}\n"),
            call3,
            format!("{nowhere}\n"),
        ],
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
    assert!(!report.ok, "want refusal");
    assert!(
        report
            .records
            .iter()
            .any(|record| record.kind == "method_reverted"),
        "m1 reverted first: {}",
        serde_json::to_string_pretty(&report.records).expect("json")
    );
    assert_eq!(
        std::fs::read_to_string(tree.join("src/engine.rs")).expect("engine"),
        engine
    );
    assert_eq!(
        std::fs::read_to_string(tree.join("src/user.rs")).expect("user"),
        user
    );
}

#[test]
fn lift_disqualifies() {
    let engine = "//! SPDX-License-Identifier: GPL-3.0-or-later\n//! SPDX-FileCopyrightText: 2026 Denis Mingulov <denis@mingulov.com>\npub struct Engine {\n    keep: u32,\n    trace: TraceState,\n}\nimpl Engine {\n    fn empty() -> Self {\n        Self {\n            keep: 0,\n            trace: TraceState {\n                ta: 1,\n            },\n        }\n    }\n    fn shared(&self) -> u32 {\n        self.trace.ta + self.keep\n    }\n    fn none(&self) -> u32 {\n        7\n    }\n    fn make() -> u32 {\n        8\n    }\n    fn typed() -> Self {\n        Self::empty()\n    }\n    fn logged(&self) -> u32 {\n        assert_eq!(self.trace.ta, 1);\n        self.trace.ta\n    }\n    pub fn exposed(&self) -> u32 {\n        self.trace.ta\n    }\n    fn ufcs_target(&self) -> u32 {\n        self.trace.ta\n    }\n    fn l2(&self) -> u32 {\n        self.shared() + self.trace.ta\n    }\n    fn l1(&self) -> u32 {\n        self.l2() + self.trace.ta\n    }\n}\n\npub fn via_ufcs(engine: &Engine) -> u32 {\n    Engine::ufcs_target(engine)\n}\n\npub(super) struct TraceState {\n    pub(super) ta: u32,\n}\n";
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
        // Call chain into a refused method: the fixpoint drops l2,
        // then l1 (a single pass would keep l1).
        "l2",
        "l1",
    ] {
        assert!(refused.contains(&name), "{name} refused: {refused:?}");
    }
    assert_eq!(
        std::fs::read_to_string(tree.join("src/engine.rs")).expect("engine"),
        engine
    );
}
