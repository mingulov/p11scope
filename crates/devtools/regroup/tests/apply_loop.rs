//! SPDX-License-Identifier: GPL-3.0-or-later
//! SPDX-FileCopyrightText: 2026 Denis Mingulov <denis@mingulov.com>
//! `apply` diagnostic-loop tests against a fake `cargo check`: the
//! fixpoint, knock-on tolerance, refusals with tree restore, literal
//! sites, foreign types, the pass cap, and struct-import fixups.

#[path = "common/mod.rs"]
mod common;

use common::{
    compiler_message, fake_cargo, fake_cargo_failing, fixture_tree, locate, one_config,
    primary_span, spec_text, spec_text_diag,
};

use self::guards::*;

#[path = "apply_loop/guards.rs"]
mod guards;
#[path = "apply_loop/spans.rs"]
mod spans;

const ENGINE_BASE: &str = "//! SPDX-License-Identifier: GPL-3.0-or-later\n//! SPDX-FileCopyrightText: 2026 Denis Mingulov <denis@mingulov.com>\npub struct Engine {\n    keep: u32,\n    ta: u32,\n    tb: u32,\n}\nimpl Engine {\n    fn empty() -> Self {\n        Self {\n            keep: 0,\n            ta: 1,\n            tb: 2,\n        }\n    }\n}\n";
const TRACE_BASE: &str = "//! SPDX-License-Identifier: GPL-3.0-or-later\n//! SPDX-FileCopyrightText: 2026 Denis Mingulov <denis@mingulov.com>\npub fn helper() -> u32 {\n    7\n}\n";
const USER_BASE: &str = "//! SPDX-License-Identifier: GPL-3.0-or-later\n//! SPDX-FileCopyrightText: 2026 Denis Mingulov <denis@mingulov.com>\nuse crate::engine::Engine;\npub fn run(engine: &Engine) -> u32 {\n    engine.ta + engine.tb\n}\n";

fn spec(owner: &str) -> String {
    spec_text("trace", "TraceState", owner, &["ta", "tb"])
}

fn spec_guard(owner: &str, file: &str, line: usize, action: &str) -> String {
    format!(
        "{}\n[[guard]]\nfile = \"{file}\"\nline = {line}\naction = \"{action}\"\n",
        spec(owner)
    )
}

const GUARD_USER: &str = "//! SPDX-License-Identifier: GPL-3.0-or-later\n//! SPDX-FileCopyrightText: 2026 Denis Mingulov <denis@mingulov.com>\nuse crate::engine::Engine;\npub fn probe(text: &str) -> bool {\n    text.contains(\"engine.ta\")\n}\n";

fn spec_diag(owner: &str) -> String {
    spec_text_diag(
        "trace",
        "TraceState",
        owner,
        &["ta", "tb"],
        Some("engine::Engine"),
    )
}

fn e0609(field: &str, ty: &str, file: &str, text: &str, nth: usize) -> String {
    let (start, end, line, col) = locate(text, field, nth);
    compiler_message(
        Some("E0609"),
        "error",
        &format!("no field `{field}` on type `{ty}`"),
        vec![primary_span(file, start, end, line, col)],
    )
}

#[test]
fn fixpoint_ok() {
    let tree = fixture_tree(
        "apply-fixpoint",
        &[
            ("spec.toml", &spec("src/engine/trace.rs")),
            ("src/engine.rs", ENGINE_BASE),
            ("src/engine/trace.rs", TRACE_BASE),
            ("src/user.rs", USER_BASE),
        ],
    );
    // Sites live in user.rs, which structural edits never shift.
    let call1 = format!(
        "{}\n{}\n",
        e0609("ta", "&Engine", "src/user.rs", USER_BASE, 0),
        e0609("tb", "&Engine", "src/user.rs", USER_BASE, 0)
    );
    let cargo = fake_cargo("apply-fixpoint", &[call1, String::new()]);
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
    assert_eq!(report.summary.get("sites_rewritten"), Some(&2));
    let user = std::fs::read_to_string(tree.join("src/user.rs")).expect("user");
    assert!(user.contains("engine.trace.ta + engine.trace.tb"), "{user}");
    let engine = std::fs::read_to_string(tree.join("src/engine.rs")).expect("engine");
    assert!(engine.contains("trace: TraceState,"), "{engine}");
    assert!(engine.contains("use self::trace::TraceState;"), "{engine}");
}

/// The constructor may live in a child file (`constructor_file`): the
/// struct edit stays in `engine.rs`, the literal is nested where it is.
#[test]
fn constructor_in_a_child_file() {
    let (head, tail) = ENGINE_BASE.split_once("impl Engine {").expect("impl");
    let engine = format!("{head}mod build;\n");
    let build = format!(
        "//! SPDX-License-Identifier: GPL-3.0-or-later\n\
         //! SPDX-FileCopyrightText: 2026 Denis Mingulov <denis@mingulov.com>\n\
         use super::*;\nimpl Engine {{{tail}"
    );
    let spec = spec("src/engine/trace.rs").replace(
        "constructor = \"empty\"",
        "constructor = \"empty\"\nconstructor_file = \"src/engine/build.rs\"",
    );
    let tree = fixture_tree(
        "apply-ctor-file",
        &[
            ("spec.toml", &spec),
            ("src/engine.rs", &engine),
            ("src/engine/build.rs", &build),
            ("src/engine/trace.rs", TRACE_BASE),
        ],
    );
    let cargo = fake_cargo("apply-ctor-file", &[String::new()]);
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
    let engine = std::fs::read_to_string(tree.join("src/engine.rs")).expect("engine");
    assert!(engine.contains("    trace: TraceState,\n"), "{engine}");
    assert!(!engine.contains("trace: TraceState {"), "{engine}");
    let build = std::fs::read_to_string(tree.join("src/engine/build.rs")).expect("build");
    assert!(
        build.contains(
            "            trace: TraceState {\n                ta: 1,\n                tb: 2,\n            },\n"
        ),
        "{build}"
    );
}

/// A glob import of the owner file is left as it is.
#[test]
fn glob_owner_import_is_enough() {
    let engine = ENGINE_BASE.replace(
        "pub struct Engine",
        "use self::trace::*;\npub struct Engine",
    );
    assert_ne!(engine, ENGINE_BASE);
    let tree = fixture_tree(
        "apply-glob-import",
        &[
            ("spec.toml", &spec("src/engine/trace.rs")),
            ("src/engine.rs", &engine),
            ("src/engine/trace.rs", TRACE_BASE),
        ],
    );
    let cargo = fake_cargo("apply-glob-import", &[String::new()]);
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
    let engine = std::fs::read_to_string(tree.join("src/engine.rs")).expect("engine");
    assert!(engine.contains("use self::trace::*;\n"), "{engine}");
    assert!(!engine.contains("use self::trace::TraceState;"), "{engine}");
}

/// A same-named struct in an excluded tree does not defeat the
/// uniqueness proof.
#[test]
fn excluded_trees_do_not_count_as_a_second_type() {
    let spec = spec("src/engine/trace.rs").replace(
        "schema_version = 1\n",
        "schema_version = 1\nguard_exclude = [\"tool/**\"]\n",
    );
    let tree = fixture_tree(
        "apply-excluded-type",
        &[
            ("spec.toml", &spec),
            ("src/engine.rs", ENGINE_BASE),
            ("src/engine/trace.rs", TRACE_BASE),
            ("tool/fixture.rs", "pub struct Engine;\n"),
        ],
    );
    let cargo = fake_cargo("apply-excluded-type", &[String::new()]);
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
}

#[test]
fn knockon_tolerated() {
    let tree = fixture_tree(
        "apply-knockon",
        &[
            ("spec.toml", &spec_diag("src/engine/trace.rs")),
            ("src/engine.rs", ENGINE_BASE),
            ("src/engine/trace.rs", TRACE_BASE),
            ("src/user.rs", USER_BASE),
        ],
    );
    let knock = compiler_message(
        Some("E0308"),
        "error",
        "mismatched types",
        vec![primary_span("src/user.rs", 10, 20, 2, 3)],
    );
    let call1 = format!(
        "{}\n{}\n",
        e0609("ta", "&mut engine::Engine", "src/user.rs", USER_BASE, 0),
        knock
    );
    let cargo = fake_cargo("apply-knockon", &[call1, String::new()]);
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
        "knock-ons vanish at fixpoint: {}",
        serde_json::to_string_pretty(&report.records).expect("json")
    );
}

#[test]
fn cargo_failure_refuses_and_restores() {
    // The check command fails with no diagnostics (lock failure,
    // manifest error, runner failure): a typed refusal, never a
    // clean configuration, with the tree restored byte for byte.
    let tree = fixture_tree(
        "apply-cargo-fails",
        &[
            ("spec.toml", &spec("src/engine/trace.rs")),
            ("src/engine.rs", ENGINE_BASE),
            ("src/engine/trace.rs", TRACE_BASE),
            ("src/user.rs", USER_BASE),
        ],
    );
    let before: Vec<(String, String)> = ["src/engine.rs", "src/engine/trace.rs", "src/user.rs"]
        .iter()
        .map(|rel| {
            (
                rel.to_string(),
                std::fs::read_to_string(tree.join(rel)).expect("read"),
            )
        })
        .collect();
    let cargo = fake_cargo_failing("apply-cargo-fails", "error: poisoned lock file\n", 1);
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
        .find(|record| record.kind == "cargo_failed")
        .unwrap_or_else(|| {
            panic!(
                "want cargo_failed: {}",
                serde_json::to_string_pretty(&report.records).expect("json")
            )
        })
        .detail
        .clone();
    assert!(
        detail.contains("no error diagnostics") && detail.contains("poisoned lock file"),
        "detail carries exit cause: {detail}"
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
fn foreign_engine_diagnostic_refuses() {
    // A moved field on `other::Engine` (same last segment, foreign
    // type) refuses by name instead of rewriting. The tree defines a
    // single Engine, so the refusal comes from exact type matching.
    let tree = fixture_tree(
        "apply-foreign-engine",
        &[
            ("spec.toml", &spec("src/engine/trace.rs")),
            ("src/engine.rs", ENGINE_BASE),
            ("src/engine/trace.rs", TRACE_BASE),
            ("src/user.rs", USER_BASE),
        ],
    );
    let before = tree_bytes(&tree);
    let call1 = format!(
        "{}\n",
        e0609("ta", "&other::Engine", "src/user.rs", USER_BASE, 0)
    );
    let cargo = fake_cargo("apply-foreign-engine", &[call1]);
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
        .find(|record| record.kind == "type_unmodelled")
        .unwrap_or_else(|| {
            panic!(
                "want type_unmodelled: {}",
                serde_json::to_string_pretty(&report.records).expect("json")
            )
        })
        .detail
        .clone();
    assert!(
        detail.contains("other::Engine"),
        "detail names the observed text: {detail}"
    );
    for (rel, content) in &before {
        assert_eq!(
            &std::fs::read_to_string(tree.join(rel)).expect("read"),
            content,
            "{rel} restored"
        );
    }
}

#[test]
fn apply_span_overlap_refuses() {
    // Two site spans with intersecting ranges refuse before any
    // validation; the tree is restored byte for byte.
    let tree = fixture_tree(
        "apply-overlap",
        &[
            ("spec.toml", &spec("src/engine/trace.rs")),
            ("src/engine.rs", ENGINE_BASE),
            ("src/engine/trace.rs", TRACE_BASE),
            ("src/user.rs", USER_BASE),
        ],
    );
    let before = tree_bytes(&tree);
    let (start, end, line, col) = locate(USER_BASE, "ta", 0);
    let call1 = format!(
        "{}\n{}\n",
        e0609("ta", "&Engine", "src/user.rs", USER_BASE, 0),
        compiler_message(
            Some("E0609"),
            "error",
            "no field `tb` on type `&Engine`",
            vec![primary_span(
                "src/user.rs",
                start + 1,
                end + 1,
                line,
                col + 1
            )],
        )
    );
    let cargo = fake_cargo("apply-overlap", &[call1]);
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
            .any(|record| record.kind == "span_overlap"),
        "{}",
        serde_json::to_string_pretty(&report.records).expect("json")
    );
    for (rel, content) in &before {
        assert_eq!(
            &std::fs::read_to_string(tree.join(rel)).expect("read"),
            content,
            "{rel} restored"
        );
    }
}

#[test]
fn apply_two_configs_second_fails_refuses() {
    // Every configuration runs: a failure in the second refuses and
    // restores, even when the first is clean.
    let tree = fixture_tree(
        "apply-two-configs-fail",
        &[
            ("spec.toml", &spec("src/engine/trace.rs")),
            ("src/engine.rs", ENGINE_BASE),
            ("src/engine/trace.rs", TRACE_BASE),
            ("src/user.rs", USER_BASE),
            (
                "configs.toml",
                "schema_version = 1\n\n[[config]]\nname = \"default\"\nargs = []\n\n[[config]]\nname = \"second\"\nargs = []\n",
            ),
        ],
    );
    let before = tree_bytes(&tree);
    let call2 = format!(
        "{}\n",
        e0609("ta", "&other::Engine", "src/user.rs", USER_BASE, 0)
    );
    let cargo = fake_cargo("apply-two-configs-fail", &[String::new(), call2]);
    let configs =
        p11scope_regroup::configs::load(&tree.join("configs.toml")).expect("configs load");
    let report = p11scope_regroup::apply::apply(
        &tree.join("spec.toml"),
        &tree,
        &[],
        &configs,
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
            .any(|record| record.kind == "type_unmodelled"),
        "{}",
        serde_json::to_string_pretty(&report.records).expect("json")
    );
    for (rel, content) in &before {
        assert_eq!(
            &std::fs::read_to_string(tree.join(rel)).expect("read"),
            content,
            "{rel} restored"
        );
    }
}

#[test]
fn apply_two_configs_both_clean() {
    // Two clean configurations yield two `config_clean` records.
    let tree = fixture_tree(
        "apply-two-configs-ok",
        &[
            ("spec.toml", &spec("src/engine/trace.rs")),
            ("src/engine.rs", ENGINE_BASE),
            ("src/engine/trace.rs", TRACE_BASE),
            ("src/user.rs", USER_BASE),
            (
                "configs.toml",
                "schema_version = 1\n\n[[config]]\nname = \"default\"\nargs = []\n\n[[config]]\nname = \"second\"\nargs = []\n",
            ),
        ],
    );
    let cargo = fake_cargo("apply-two-configs-ok", &[String::new(), String::new()]);
    let configs =
        p11scope_regroup::configs::load(&tree.join("configs.toml")).expect("configs load");
    let report = p11scope_regroup::apply::apply(
        &tree.join("spec.toml"),
        &tree,
        &[],
        &configs,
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
    assert_eq!(
        report
            .records
            .iter()
            .filter(|record| record.kind == "config_clean")
            .count(),
        2
    );
}

#[test]
fn other_error_refuses_and_restores() {
    let tree = fixture_tree(
        "apply-other",
        &[
            ("spec.toml", &spec("src/engine/trace.rs")),
            ("src/engine.rs", ENGINE_BASE),
            ("src/engine/trace.rs", TRACE_BASE),
            ("src/user.rs", USER_BASE),
        ],
    );
    let before: Vec<(String, String)> = ["src/engine.rs", "src/engine/trace.rs", "src/user.rs"]
        .iter()
        .map(|rel| {
            (
                rel.to_string(),
                std::fs::read_to_string(tree.join(rel)).expect("read"),
            )
        })
        .collect();
    let stuck = compiler_message(
        Some("E0308"),
        "error",
        "mismatched types",
        vec![primary_span("src/user.rs", 10, 20, 2, 3)],
    );
    let call1 = format!("{}\n", e0609("ta", "Engine", "src/user.rs", USER_BASE, 0));
    let cargo = fake_cargo("apply-other", &[call1, format!("{stuck}\n")]);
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
            .any(|record| record.kind == "other_errors"),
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
fn literal_site_refuses() {
    let tree = fixture_tree(
        "apply-literal",
        &[
            ("spec.toml", &spec("src/engine/trace.rs")),
            ("src/engine.rs", ENGINE_BASE),
            ("src/engine/trace.rs", TRACE_BASE),
            ("src/user.rs", USER_BASE),
        ],
    );
    let (start, end, line, col) = locate(USER_BASE, "ta", 0);
    let lit = compiler_message(
        Some("E0560"),
        "error",
        "struct `Engine` has no field named `ta`",
        vec![primary_span("src/user.rs", start, end, line, col)],
    );
    let cargo = fake_cargo("apply-literal", &[format!("{lit}\n")]);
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
            .any(|record| record.kind == "literal_site"),
        "{}",
        serde_json::to_string_pretty(&report.records).expect("json")
    );
    assert_eq!(
        std::fs::read_to_string(tree.join("src/engine.rs")).expect("read"),
        ENGINE_BASE
    );
}

#[test]
fn foreign_type_is_not_a_site() {
    let tree = fixture_tree(
        "apply-foreign",
        &[
            ("spec.toml", &spec("src/engine/trace.rs")),
            ("src/engine.rs", ENGINE_BASE),
            ("src/engine/trace.rs", TRACE_BASE),
            ("src/user.rs", USER_BASE),
        ],
    );
    let call1 = format!(
        "{}\n",
        e0609("ta", "&Candidate", "src/user.rs", USER_BASE, 0)
    );
    let cargo = fake_cargo("apply-foreign", &[call1]);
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
            .any(|record| record.kind == "type_unmodelled"),
        "{}",
        serde_json::to_string_pretty(&report.records).expect("json")
    );
}

#[test]
fn use_fixup_copies_struct_import() {
    let engine = "//! SPDX-License-Identifier: GPL-3.0-or-later\n//! SPDX-FileCopyrightText: 2026 Denis Mingulov <denis@mingulov.com>\nuse super::keys::SeedId;\npub struct Engine {\n    keep: u32,\n    ta: SeedId,\n}\nimpl Engine {\n    fn empty() -> Self {\n        Self {\n            keep: 0,\n            ta: SeedId(0),\n        }\n    }\n}\n";
    let tree = fixture_tree(
        "apply-use",
        &[
            (
                "spec.toml",
                &spec_text("trace", "TraceState", "src/engine/trace.rs", &["ta"]),
            ),
            ("src/engine.rs", engine),
            ("src/engine/trace.rs", TRACE_BASE),
        ],
    );
    // Post-move chunk lines in trace.rs: the struct block starts at
    // line 7 (`pub(super) struct TraceState {`), the field at line 8.
    // E0433 names SeedId there.
    let chunk_field = "    pub(super) ta: SeedId,";
    let field_start = TRACE_BASE.len() + 1 + "pub(super) struct TraceState {\n".len();
    let seed_at = field_start + chunk_field.find("SeedId").expect("seed");
    let diag = compiler_message(
        Some("E0433"),
        "error",
        "failed to resolve: use of undeclared type `SeedId`",
        vec![primary_span(
            "src/engine/trace.rs",
            seed_at,
            seed_at + 6,
            8,
            21,
        )],
    );
    let cargo = fake_cargo("apply-use", &[format!("{diag}\n"), String::new()]);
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
    let trace = std::fs::read_to_string(tree.join("src/engine/trace.rs")).expect("trace");
    assert!(
        trace.contains("use super::super::keys::SeedId;"),
        "adapted import copied:\n{trace}"
    );
}

#[test]
fn use_fixup_unresolved_refuses() {
    // The struct file names no import for the ident: refuse and
    // restore instead of guessing.
    let engine = "//! SPDX-License-Identifier: GPL-3.0-or-later\n//! SPDX-FileCopyrightText: 2026 Denis Mingulov <denis@mingulov.com>\npub struct Engine {\n    keep: u32,\n    ta: SeedId,\n}\nimpl Engine {\n    fn empty() -> Self {\n        Self {\n            keep: 0,\n            ta: SeedId(0),\n        }\n    }\n}\n";
    let tree = fixture_tree(
        "apply-use-unresolved",
        &[
            (
                "spec.toml",
                &spec_text("trace", "TraceState", "src/engine/trace.rs", &["ta"]),
            ),
            ("src/engine.rs", engine),
            ("src/engine/trace.rs", TRACE_BASE),
        ],
    );
    let before: Vec<(String, String)> = ["spec.toml", "src/engine.rs", "src/engine/trace.rs"]
        .iter()
        .map(|rel| {
            (
                rel.to_string(),
                std::fs::read_to_string(tree.join(rel)).expect("read"),
            )
        })
        .collect();
    let chunk_field = "    pub(super) ta: SeedId,";
    let field_start = TRACE_BASE.len() + 1 + "pub(super) struct TraceState {\n".len();
    let seed_at = field_start + chunk_field.find("SeedId").expect("seed");
    let diag = compiler_message(
        Some("E0433"),
        "error",
        "failed to resolve: use of undeclared type `SeedId`",
        vec![primary_span(
            "src/engine/trace.rs",
            seed_at,
            seed_at + 6,
            8,
            21,
        )],
    );
    let cargo = fake_cargo("apply-use-unresolved", &[format!("{diag}\n")]);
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
            .any(|record| record.kind == "use_unresolved"),
        "{}",
        serde_json::to_string_pretty(&report.records).expect("json")
    );
    for (rel, content) in &before {
        assert_eq!(
            &std::fs::read_to_string(tree.join(rel)).expect("read"),
            content,
            "{rel} restored"
        );
    }
}

#[test]
fn use_fixup_ambiguous_refuses() {
    // Two imports name the ident: refuse rather than pick one.
    let engine = "//! SPDX-License-Identifier: GPL-3.0-or-later\n//! SPDX-FileCopyrightText: 2026 Denis Mingulov <denis@mingulov.com>\nuse super::keys::SeedId;\nuse crate::other::SeedId;\npub struct Engine {\n    keep: u32,\n    ta: SeedId,\n}\nimpl Engine {\n    fn empty() -> Self {\n        Self {\n            keep: 0,\n            ta: SeedId(0),\n        }\n    }\n}\n";
    let tree = fixture_tree(
        "apply-use-ambiguous",
        &[
            (
                "spec.toml",
                &spec_text("trace", "TraceState", "src/engine/trace.rs", &["ta"]),
            ),
            ("src/engine.rs", engine),
            ("src/engine/trace.rs", TRACE_BASE),
        ],
    );
    let before: Vec<(String, String)> = ["spec.toml", "src/engine.rs", "src/engine/trace.rs"]
        .iter()
        .map(|rel| {
            (
                rel.to_string(),
                std::fs::read_to_string(tree.join(rel)).expect("read"),
            )
        })
        .collect();
    let chunk_field = "    pub(super) ta: SeedId,";
    let field_start = TRACE_BASE.len() + 1 + "pub(super) struct TraceState {\n".len();
    let seed_at = field_start + chunk_field.find("SeedId").expect("seed");
    let diag = compiler_message(
        Some("E0433"),
        "error",
        "failed to resolve: use of undeclared type `SeedId`",
        vec![primary_span(
            "src/engine/trace.rs",
            seed_at,
            seed_at + 6,
            8,
            21,
        )],
    );
    let cargo = fake_cargo("apply-use-ambiguous", &[format!("{diag}\n")]);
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
            .any(|record| record.kind == "use_ambiguous"),
        "{}",
        serde_json::to_string_pretty(&report.records).expect("json")
    );
    for (rel, content) in &before {
        assert_eq!(
            &std::fs::read_to_string(tree.join(rel)).expect("read"),
            content,
            "{rel} restored"
        );
    }
}

#[test]
fn use_rounds_cap_refuses() {
    // Six import-fix rounds exceed the cap: refuse and restore.
    let mut engine = String::from(
        "//! SPDX-License-Identifier: GPL-3.0-or-later\n//! SPDX-FileCopyrightText: 2026 Denis Mingulov <denis@mingulov.com>\n",
    );
    for index in 1..=6 {
        engine.push_str(&format!("use super::k{index}::Seed{index};\n"));
    }
    engine.push_str(
        "pub struct Engine {\n    keep: u32,\n    ta: SeedId,\n}\nimpl Engine {\n    fn empty() -> Self {\n        Self {\n            keep: 0,\n            ta: SeedId(0),\n        }\n    }\n}\n",
    );
    let tree = fixture_tree(
        "apply-use-cap",
        &[
            (
                "spec.toml",
                &spec_text("trace", "TraceState", "src/engine/trace.rs", &["ta"]),
            ),
            ("src/engine.rs", &engine),
            ("src/engine/trace.rs", TRACE_BASE),
        ],
    );
    let before: Vec<(String, String)> = ["spec.toml", "src/engine.rs", "src/engine/trace.rs"]
        .iter()
        .map(|rel| {
            (
                rel.to_string(),
                std::fs::read_to_string(tree.join(rel)).expect("read"),
            )
        })
        .collect();
    let chunk_field = "    pub(super) ta: SeedId,";
    let field_start = TRACE_BASE.len() + 1 + "pub(super) struct TraceState {\n".len();
    let seed_at = field_start + chunk_field.find("SeedId").expect("seed");
    // The struct field starts at line 8; each landed import shifts
    // it down (first insert adds the use-run blanks too).
    let mut calls = Vec::new();
    for (index, field_line) in [8, 11, 12, 13, 14, 15].iter().enumerate() {
        calls.push(format!(
            "{}\n",
            compiler_message(
                Some("E0433"),
                "error",
                &format!(
                    "failed to resolve: use of undeclared type `Seed{}`",
                    index + 1
                ),
                vec![primary_span(
                    "src/engine/trace.rs",
                    seed_at,
                    seed_at + 6,
                    *field_line,
                    21,
                )],
            )
        ));
    }
    let cargo = fake_cargo("apply-use-cap", &calls);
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
            .any(|record| record.kind == "use_fixpoint"),
        "{}",
        serde_json::to_string_pretty(&report.records).expect("json")
    );
    for (rel, content) in &before {
        assert_eq!(
            &std::fs::read_to_string(tree.join(rel)).expect("read"),
            content,
            "{rel} restored"
        );
    }
}

#[test]
fn apply_site_replay_skips() {
    // Cargo re-fires an already-fixed site at its new coordinates:
    // skipped, single segment, still clean.
    let tree = fixture_tree(
        "apply-site-replay",
        &[
            ("spec.toml", &spec("src/engine/trace.rs")),
            ("src/engine.rs", ENGINE_BASE),
            ("src/engine/trace.rs", TRACE_BASE),
            ("src/user.rs", USER_BASE),
        ],
    );
    let (start, end, line, col) = locate(USER_BASE, "ta", 0);
    let shift = "trace.".len();
    let call1 = format!("{}\n", e0609("ta", "&Engine", "src/user.rs", USER_BASE, 0));
    // Same site after the insert: `ta` 6 bytes right, `.trace` before.
    let call2 = format!(
        "{}\n",
        compiler_message(
            Some("E0609"),
            "error",
            "no field `ta` on type `&Engine`",
            vec![primary_span(
                "src/user.rs",
                start + shift,
                end + shift,
                line,
                col + shift
            )],
        )
    );
    let cargo = fake_cargo("apply-site-replay", &[call1, call2, String::new()]);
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
    assert!(user.contains("engine.trace.ta"), "{user}");
    assert!(!user.contains("engine.trace.trace.ta"), "{user}");
}

#[test]
fn pass_cap_refuses() {
    // Eleven sites; every pass fixes exactly one and the next call
    // reports the next. Pass 11 exceeds the cap.
    let mut user = String::from(
        "//! SPDX-License-Identifier: GPL-3.0-or-later\n//! SPDX-FileCopyrightText: 2026 Denis Mingulov <denis@mingulov.com>\nuse crate::engine::Engine;\n",
    );
    for index in 0..11 {
        user.push_str(&format!(
            "pub fn run{index}(engine: &Engine) -> u32 {{\n    engine.ta\n}}\n"
        ));
    }
    let tree = fixture_tree(
        "apply-cap",
        &[
            ("spec.toml", &spec("src/engine/trace.rs")),
            ("src/engine.rs", ENGINE_BASE),
            ("src/engine/trace.rs", TRACE_BASE),
            ("src/user.rs", &user),
        ],
    );
    // Offsets shift by 6 bytes (`trace.`) per earlier fix.
    let mut responses = Vec::new();
    for nth in 0..11 {
        let (start, end, line, col) = locate(&user, "engine.ta", nth);
        let shift = 6 * nth;
        let diag = compiler_message(
            Some("E0609"),
            "error",
            "no field `ta` on type `&Engine`",
            vec![primary_span(
                "src/user.rs",
                start + shift + "engine.".len(),
                end + shift,
                line,
                col + shift + "engine.".len(),
            )],
        );
        responses.push(format!("{diag}\n"));
    }
    let cargo = fake_cargo("apply-cap", &responses);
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
            .any(|record| record.kind == "no_fixpoint"),
        "{}",
        serde_json::to_string_pretty(&report.records).expect("json")
    );
    assert_eq!(
        std::fs::read_to_string(tree.join("src/user.rs")).expect("read"),
        user
    );
}
