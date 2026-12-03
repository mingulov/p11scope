//! SPDX-License-Identifier: GPL-3.0-or-later
//! SPDX-FileCopyrightText: 2026 Denis Mingulov <denis@mingulov.com>
//! Mutation sweep over `verify`: each mutation of an honest regrouped
//! pair must be reported with its kind.

#[path = "common/mod.rs"]
mod common;

use std::path::{Path, PathBuf};

use common::{copy_tree, test_root};

fn fixture(name: &str) -> PathBuf {
    PathBuf::from(env!("CARGO_MANIFEST_DIR"))
        .join("tests/fixtures")
        .join(name)
}

/// Copy the honest pair to a scratch dir, mutate one head file by
/// string replacement, and require the denial kind.
fn require_denial(test: &str, pair: &str, head_rel: &str, from: &str, to: &str, kind: &str) {
    let work = test_root().join(test);
    if work.exists() {
        std::fs::remove_dir_all(&work).expect("clean");
    }
    copy_tree(&fixture(pair).join("base"), &work.join("base"));
    copy_tree(&fixture(pair).join("head"), &work.join("head"));
    let path = work.join("head").join(head_rel);
    let text = std::fs::read_to_string(&path).expect("read");
    assert!(text.contains(from), "{test}: pattern missing");
    std::fs::write(&path, text.replacen(from, to, 1)).expect("write");
    verify_denies(&work, pair, kind, test);
}

fn verify_denies(work: &Path, pair: &str, kind: &str, test: &str) {
    let report = p11scope_regroup::verify::verify(
        &fixture(pair).join("spec.toml"),
        &work.join("base"),
        &work.join("head"),
        &[],
    )
    .unwrap_or_else(|error| panic!("{test}: verify failed to run: {error}"));
    assert!(!report.ok, "{test}: want deny, got ok");
    assert!(
        report.records.iter().any(|record| record.kind == kind),
        "{test}: want kind {kind:?}, got: {}",
        serde_json::to_string_pretty(&report.records).expect("json")
    );
}

#[test]
fn honest_pairs_verify() {
    for pair in ["mutation", "mutation-two"] {
        let report = p11scope_regroup::verify::verify(
            &fixture(pair).join("spec.toml"),
            &fixture(pair).join("base"),
            &fixture(pair).join("head"),
            &[],
        )
        .unwrap_or_else(|error| panic!("{pair}: verify failed to run: {error}"));
        assert!(
            report.ok,
            "{pair}: honest pair must verify: {}",
            serde_json::to_string_pretty(&report.records).expect("json")
        );
    }
}

#[test]
fn dropped_field() {
    require_denial(
        "mutation-dropped",
        "mutation",
        "src/engine.rs",
        "    #[cfg(test)]\n    pub(super) tb: u32,\n",
        "",
        "component_struct",
    );
}

#[test]
fn changed_initialiser_token() {
    require_denial(
        "mutation-init-token",
        "mutation",
        "src/engine.rs",
        "                ta: 1,",
        "                ta: 9,",
        "ctor_region",
    );
}

#[test]
fn swapped_initialisers() {
    let work = test_root().join("mutation-swapped");
    if work.exists() {
        std::fs::remove_dir_all(&work).expect("clean");
    }
    copy_tree(&fixture("mutation").join("base"), &work.join("base"));
    copy_tree(&fixture("mutation").join("head"), &work.join("head"));
    let path = work.join("head").join("src/engine.rs");
    let text = std::fs::read_to_string(&path).expect("read");
    let swapped = text.replacen(
        "                ta: 1,\n                #[cfg(test)]\n                tb: 2,",
        "                #[cfg(test)]\n                tb: 2,\n                ta: 1,",
        1,
    );
    assert_ne!(swapped, text, "pattern missing");
    std::fs::write(&path, swapped).expect("write");
    verify_denies(&work, "mutation", "ctor_region", "mutation-swapped");
}

#[test]
fn changed_attribute() {
    require_denial(
        "mutation-attr",
        "mutation",
        "src/engine.rs",
        "    /// The a counter.",
        "    /// The a counter, edited.",
        "component_struct",
    );
}

#[test]
fn changed_field_type() {
    require_denial(
        "mutation-type",
        "mutation",
        "src/engine.rs",
        "    pub(super) ta: u32,",
        "    pub(super) ta: u64,",
        "component_struct",
    );
}

#[test]
fn extra_token_elsewhere() {
    require_denial(
        "mutation-extra",
        "mutation",
        "src/user.rs",
        "    engine.trace.ta\n",
        "    engine.trace.ta + 0\n",
        "unexpected_diff",
    );
}

#[test]
fn segment_before_other_component_field() {
    require_denial(
        "mutation-cross",
        "mutation-two",
        "src/user.rs",
        "    engine.trace.ta + engine.loader.tb\n",
        "    engine.trace.ta + engine.trace.tb\n",
        "unexpected_diff",
    );
}
