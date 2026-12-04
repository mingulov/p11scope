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

fn proof(name: &str) -> p11scope_regroup::cargo::EngineProof {
    let tree = fixture_tree(
        name,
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
fn e0599_receiver_phrasings() {
    // Every receiver kind the parser accepts must classify.
    let methods: BTreeMap<&str, &str> = [("go", "trace")].into_iter().collect();
    let empty: BTreeMap<&str, &str> = BTreeMap::new();
    let tree = fixture_tree(
        "cargo-io-proof2",
        &[(
            "spec.toml",
            &spec_text("trace", "TraceState", "src/engine.rs", &["ta"]),
        )],
    );
    std::fs::create_dir_all(tree.join("src")).expect("mkdir");
    std::fs::write(
        tree.join("src/engine.rs"),
        "//! SPDX-License-Identifier: GPL-3.0-or-later\n//! SPDX-FileCopyrightText: 2026 Denis Mingulov <denis@mingulov.com>\npub struct Engine;\n",
    )
    .expect("write");
    let spec = p11scope_regroup::spec::load(&tree.join("spec.toml")).expect("spec");
    let proof = p11scope_regroup::cargo::prove_engine_unique(&tree, &spec).expect("unique");
    for receiver in [
        "struct `Engine`",
        "enum `Engine`",
        "union `Engine`",
        "type `Engine`",
        "mutable reference `&mut Engine`",
        "shared reference `&Engine`",
        "reference `&Engine`",
        "`Engine`",
    ] {
        let diag = Diagnostic {
            code: Some("E0599".to_string()),
            level: "error".to_string(),
            message: format!("no method named `go` found for {receiver} in the current scope"),
            spans: vec![span(false)],
        };
        assert!(
            matches!(
                classify(&diag, &proof, &empty, &methods),
                Classified::Method { .. }
            ),
            "{receiver}"
        );
    }
    // The E0599 tail is deliberately lenient (rustc trailers vary);
    // the prefix plus backtick-delimited type carry the contract.
    let loose = Diagnostic {
        code: Some("E0599".to_string()),
        level: "error".to_string(),
        message: "no method named `go` found for struct `Engine`".to_string(),
        spans: vec![span(false)],
    };
    assert!(matches!(
        classify(&loose, &proof, &empty, &methods),
        Classified::Method { .. }
    ));
}

#[test]
fn trailing_garbage_rejects() {
    // Every message parser anchors its end: trailing junk never
    // classifies (fail closed on malformed compiler output).
    let fields: BTreeMap<&str, &str> = [("ta", "trace")].into_iter().collect();
    let empty: BTreeMap<&str, &str> = BTreeMap::new();
    let proof = proof("cargo-io-twins");
    for (code, message) in [
        ("E0609", "no field `ta` on type `Engine` EXTRA"),
        (
            "E0615",
            "attempted to take value of method `ta` on type `Engine` EXTRA",
        ),
        ("E0560", "struct `Engine` has no field named `ta` EXTRA"),
        ("E0026", "struct `Engine` has no field named `ta` EXTRA"),
        ("E0616", "field `ta` of struct `Engine` is private EXTRA"),
    ] {
        let diag = Diagnostic {
            code: Some(code.to_string()),
            level: "error".to_string(),
            message: message.to_string(),
            spans: vec![span(false)],
        };
        assert!(
            matches!(
                classify(&diag, &proof, &fields, &empty),
                Classified::OtherError { .. }
            ),
            "{code}: {message}"
        );
    }
}

#[test]
fn uniqueness_misplaced_and_trait_only() {
    // Exactly one Engine, but not a struct/enum/union in the target
    // file: both refuse with their sites named.
    let spec_text = spec_text("trace", "TraceState", "src/engine.rs", &["ta"]);
    let tree = fixture_tree(
        "cargo-io-misplaced",
        &[
            ("spec.toml", &spec_text),
            (
                "src/engine.rs",
                "//! SPDX-License-Identifier: GPL-3.0-or-later\n//! SPDX-FileCopyrightText: 2026 Denis Mingulov <denis@mingulov.com>\npub struct Other;\n",
            ),
            (
                "src/other.rs",
                "//! SPDX-License-Identifier: GPL-3.0-or-later\n//! SPDX-FileCopyrightText: 2026 Denis Mingulov <denis@mingulov.com>\npub struct Engine;\n",
            ),
        ],
    );
    let spec = p11scope_regroup::spec::load(&tree.join("spec.toml")).expect("spec");
    let err = match p11scope_regroup::cargo::prove_engine_unique(&tree, &spec) {
        Err(err) => err,
        Ok(_) => panic!("misplaced Engine must refuse"),
    };
    assert_eq!(err.kind, "engine_identity");
    assert!(err.detail.contains("src/other.rs"), "{}", err.detail);
    let tree = fixture_tree(
        "cargo-io-trait",
        &[
            ("spec.toml", &spec_text),
            (
                "src/engine.rs",
                "//! SPDX-License-Identifier: GPL-3.0-or-later\n//! SPDX-FileCopyrightText: 2026 Denis Mingulov <denis@mingulov.com>\npub trait Engine {}\n",
            ),
        ],
    );
    let spec = p11scope_regroup::spec::load(&tree.join("spec.toml")).expect("spec");
    let err = match p11scope_regroup::cargo::prove_engine_unique(&tree, &spec) {
        Err(err) => err,
        Ok(_) => panic!("trait-only Engine must refuse"),
    };
    assert_eq!(err.kind, "engine_identity");
    assert!(err.detail.contains("trait"), "{}", err.detail);
}

fn second_kind_tree(name: &str, item: &str) -> std::path::PathBuf {
    let spec_text = spec_text("trace", "TraceState", "src/engine.rs", &["ta"]);
    fixture_tree(
        name,
        &[
            ("spec.toml", &spec_text),
            (
                "src/engine.rs",
                "//! SPDX-License-Identifier: GPL-3.0-or-later\n//! SPDX-FileCopyrightText: 2026 Denis Mingulov <denis@mingulov.com>\npub struct Engine {\n    keep: u32,\n    ta: u32,\n}\n",
            ),
            (
                "src/other.rs",
                &format!(
                    "//! SPDX-License-Identifier: GPL-3.0-or-later\n//! SPDX-FileCopyrightText: 2026 Denis Mingulov <denis@mingulov.com>\n{item}\n"
                ),
            ),
        ],
    )
}

fn assert_second_kind_refuses(name: &str, item: &str, label: &str) {
    let tree = second_kind_tree(name, item);
    let spec = p11scope_regroup::spec::load(&tree.join("spec.toml")).expect("spec");
    let err = match p11scope_regroup::cargo::prove_engine_unique(&tree, &spec) {
        Err(err) => err,
        Ok(_) => panic!("second Engine ({label}) must refuse"),
    };
    assert_eq!(err.kind, "engine_identity");
    assert!(
        err.detail.contains("2 types"),
        "count names both: {}",
        err.detail
    );
    assert!(err.detail.contains(label), "kind named: {}", err.detail);
}

#[test]
fn second_engine_enum_refuses() {
    assert_second_kind_refuses(
        "cargo-io-enum",
        "pub enum Engine { A, B }",
        "enum",
    );
}

#[test]
fn second_engine_union_refuses() {
    assert_second_kind_refuses(
        "cargo-io-union",
        "pub union Engine { pub x: u32 }",
        "union",
    );
}

#[test]
fn second_engine_trait_refuses() {
    assert_second_kind_refuses("cargo-io-trait2", "pub trait Engine {}", "trait");
}

#[test]
fn second_engine_type_alias_refuses() {
    assert_second_kind_refuses(
        "cargo-io-alias2",
        "pub type Engine = u32;",
        "type alias",
    );
}

#[test]
fn single_type_alias_engine_refuses() {
    // A lone `type Engine` is inadmissible as the engine, like a
    // lone trait: the kind check names it.
    let spec_text = spec_text("trace", "TraceState", "src/engine.rs", &["ta"]);
    let tree = fixture_tree(
        "cargo-io-alias",
        &[
            ("spec.toml", &spec_text),
            (
                "src/engine.rs",
                "//! SPDX-License-Identifier: GPL-3.0-or-later\n//! SPDX-FileCopyrightText: 2026 Denis Mingulov <denis@mingulov.com>\npub type Engine = u32;\n",
            ),
        ],
    );
    let spec = p11scope_regroup::spec::load(&tree.join("spec.toml")).expect("spec");
    let err = match p11scope_regroup::cargo::prove_engine_unique(&tree, &spec) {
        Err(err) => err,
        Ok(_) => panic!("type-alias-only Engine must refuse"),
    };
    assert_eq!(err.kind, "engine_identity");
    assert!(err.detail.contains("type alias"), "{}", err.detail);
}

#[test]
fn wrapper_twins() {
    // Every unwrap arm plus nesting, accepted and rejected.
    let proof = proof("cargo-io-garbage-proof");
    for yes in [
        "*const Engine",
        "*mut Engine",
        "Box<Box<Engine>>",
        "Box<&mut Engine>",
        "&&Engine",
    ] {
        assert!(
            p11scope_regroup::cargo::is_struct_type(yes, &proof),
            "{yes}"
        );
    }
    for no in [
        "*const other::Engine",
        "Box<Option<Engine>>",
        "&&other::Engine",
    ] {
        assert!(
            !p11scope_regroup::cargo::is_struct_type(no, &proof),
            "{no:?}"
        );
    }
}

#[test]
fn variant_phrasing_classifies() {
    // Enum-variant literal/pattern shapes refuse like struct shapes.
    let fields: BTreeMap<&str, &str> = [("ta", "trace")].into_iter().collect();
    let empty: BTreeMap<&str, &str> = BTreeMap::new();
    let proof = proof("cargo-io-variant-proof");
    for (code, kind) in [("E0560", "literal_site"), ("E0026", "pattern_site")] {
        let diag = Diagnostic {
            code: Some(code.to_string()),
            level: "error".to_string(),
            message: "variant `Engine` has no field named `ta`".to_string(),
            spans: vec![span(false)],
        };
        assert!(matches!(
            classify(&diag, &proof, &fields, &empty),
            Classified::LiteralOrPattern { kind: k, .. } if k == kind
        ));
    }
}

#[test]
fn type_item_kinds() {
    // The identity scan sees all five type-namespace kinds and
    // nothing else (modules, functions, values can never be
    // receiver types).
    let file: syn::File = syn::parse_str(
        "pub struct A; pub enum B { X } pub union C { x: u8 } pub trait D {} pub type E = u8; mod F {} fn g() {} const H: u8 = 0; static I: u8 = 0;",
    )
    .expect("parse");
    let kinds: Vec<Option<&str>> = file
        .items
        .iter()
        .map(|item| p11scope_regroup::files::type_item_kind(item).map(|(_, kind)| kind))
        .collect();
    assert_eq!(
        kinds,
        vec![
            Some("struct"),
            Some("enum"),
            Some("union"),
            Some("trait"),
            Some("type alias"),
            None,
            None,
            None,
            None,
        ]
    );
}

#[test]
fn span_usability_rules() {
    let fields: BTreeMap<&str, &str> = [("ta", "trace")].into_iter().collect();
    let empty: BTreeMap<&str, &str> = BTreeMap::new();
    let proof = proof("cargo-io-spans-proof");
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
        classify(
            &diag(vec![span(false), span(false)]),
            &proof,
            &fields,
            &empty
        ),
        Classified::OtherError { .. }
    ));
    assert!(matches!(
        classify(&diag(vec![]), &proof, &fields, &empty),
        Classified::OtherError { .. }
    ));
}
