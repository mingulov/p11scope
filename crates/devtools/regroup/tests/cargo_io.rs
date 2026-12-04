//! SPDX-License-Identifier: GPL-3.0-or-later
//! SPDX-FileCopyrightText: 2026 Denis Mingulov <denis@mingulov.com>
//! `cargo check` boundary tests: spawn failure and non-JSON output
//! are errors, and only single unexpanded spans classify as sites.

#[path = "common/mod.rs"]
mod common;

use common::{fake_cargo, fixture_tree, one_config, spec_text};
use p11scope_regroup::cargo::{Classified, DiagSpan, Diagnostic, classify};
use std::collections::BTreeMap;

fn span(expanded: bool) -> DiagSpan {
    DiagSpan {
        file: "src/user.rs".to_string(),
        byte_start: 10,
        byte_end: 12,
        line_start: 5,
        column_start: 11,
        expanded,
    }
}

fn diag(spans: Vec<DiagSpan>) -> Diagnostic {
    Diagnostic {
        code: Some("E0609".to_string()),
        level: "error".to_string(),
        message: "no field `ta` on type `&Engine`".to_string(),
        spans,
    }
}

fn proof() -> p11scope_regroup::cargo::EngineProof {
    let tree = fixture_tree(
        "cargo-io-proof",
        &[(
            "spec.toml",
            &spec_text("trace", "TraceState", "src/engine.rs", &["ta"]),
        )],
    );
    let engine = "//! SPDX-License-Identifier: GPL-3.0-or-later\n//! SPDX-FileCopyrightText: 2026 Denis Mingulov <denis@mingulov.com>\npub struct Engine;\n";
    std::fs::create_dir_all(tree.join("src")).expect("mkdir");
    std::fs::write(tree.join("src/engine.rs"), engine).expect("write");
    let spec = p11scope_regroup::spec::load(&tree.join("spec.toml")).expect("spec");
    p11scope_regroup::cargo::prove_engine_unique(&tree, &spec).expect("unique")
}

#[test]
fn run_check_spawn_failure_is_err() {
    let tree = fixture_tree("cargo-io-spawn", &[("spec.toml", "schema_version = 1\n")]);
    let configs = one_config();
    let out = p11scope_regroup::cargo::run_check(
        &tree,
        &configs.config[0],
        &["definitely-not-a-regroup-binary-xyz".to_string()],
    );
    assert!(out.is_err(), "spawn failure must error");
}

#[test]
fn run_check_garbage_is_err() {
    let tree = fixture_tree("cargo-io-garbage", &[("spec.toml", "schema_version = 1\n")]);
    let configs = one_config();
    let prefix = fake_cargo("cargo-io-garbage", &["NOT JSON AT ALL\n".to_string()]);
    let out = p11scope_regroup::cargo::run_check(&tree, &configs.config[0], &prefix);
    assert!(out.is_err(), "non-JSON output must error");
}

#[test]
fn span_usability_rules() {
    let fields: BTreeMap<&str, &str> = [("ta", "trace")].into_iter().collect();
    let empty: BTreeMap<&str, &str> = BTreeMap::new();
    let proof = proof();
    // Positive control: single plain span rewrites.
    assert!(matches!(
        classify(&diag(vec![span(false)]), &proof, &fields, &empty),
        Classified::Field { .. }
    ));
    // Expanded, doubled, or missing spans never rewrite.
    assert!(matches!(
        classify(&diag(vec![span(true)]), &proof, &fields, &empty),
        Classified::OtherError { .. }
    ));
    assert!(matches!(
        classify(&diag(vec![span(false), span(false)]), &proof, &fields, &empty),
        Classified::OtherError { .. }
    ));
    assert!(matches!(
        classify(&diag(vec![]), &proof, &fields, &empty),
        Classified::OtherError { .. }
    ));
}
