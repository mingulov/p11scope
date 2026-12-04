// SPDX-License-Identifier: GPL-3.0-or-later
// SPDX-FileCopyrightText: 2026 Denis Mingulov <denis@mingulov.com>
//! Configuration construction tests: the pinned target atoms track the
//! release compiler, the default-build build-script cfgs are exact, and
//! feature collection covers the `cfg` shapes.

use std::collections::BTreeSet;
use std::process::Command;

use p11scope_archcheck::ra_cfg::{
    PINNED_TARGET_ATOMS, build_script_diff, cfg_with_flags, features_in_source, linux_target_cfg,
    memory_cfg, parse_print_cfg_atom,
};

#[test]
fn ra_pinned_target_matches_release_compiler() {
    // Every pinned atom must appear in the release compiler's own
    // `rustc --print cfg`: drift fails here instead of silently
    // changing which modules resolve. The compiler may print more
    // (host CPU features); the pin keeps the stable subset only.
    let output = Command::new("rustc")
        .arg("--print")
        .arg("cfg")
        .output()
        .unwrap();
    assert!(
        output.status.success(),
        "rustc --print cfg failed: {output:?}"
    );
    let printed = String::from_utf8(output.stdout).unwrap();
    let mut seen: BTreeSet<String> = printed.lines().map(str::to_owned).collect();
    seen.remove("");
    for atom in PINNED_TARGET_ATOMS {
        assert!(
            seen.contains(*atom),
            "pinned atom {atom:?} missing from rustc --print cfg:\n{printed}"
        );
    }
    // The pin parses back into the same option set the loader uses.
    let cfg = linux_target_cfg();
    for atom in PINNED_TARGET_ATOMS {
        let parsed = parse_print_cfg_atom(atom).unwrap();
        assert!(cfg.check_atom(&parsed), "pinned atom {atom:?} not set");
    }
}

#[test]
fn ra_build_script_diff_is_the_default_build() {
    // Derived from `build.rs` with no `P11SCOPE_*` overrides and default
    // features: journal, birth marker and counter objects on; the
    // proof/small/image cfgs off. The diff applies onto a fully
    // enabled probe set, so both directions pin exactly.
    let mut probe = cfg_with_flags(&[
        "p11scope_journal",
        "p11scope_birth_marker",
        "p11scope_counter_objects",
        "p11scope_journal_roots",
        "p11scope_small_discovery_ring",
        "p11scope_image_bank_proof",
    ]);
    probe.apply_diff(build_script_diff());
    // Enabled pins start from an empty probe (a pre-enabled probe
    // would mask a dropped enable atom).
    let mut empty = linux_target_cfg();
    empty.apply_diff(build_script_diff());
    for name in [
        "p11scope_journal",
        "p11scope_birth_marker",
        "p11scope_counter_objects",
    ] {
        assert!(
            empty.check_atom(&parse_print_cfg_atom(name).unwrap()),
            "default cfg {name:?} not enabled"
        );
    }
    for name in [
        "p11scope_journal_roots",
        "p11scope_small_discovery_ring",
        "p11scope_image_bank_proof",
    ] {
        assert!(
            !probe.check_atom(&parse_print_cfg_atom(name).unwrap()),
            "default cfg {name:?} not disabled"
        );
    }
}

#[test]
fn ra_memory_cfg_unions_features_and_test() {
    let cfg = memory_cfg(true, &BTreeSet::from(["x".to_owned(), "y".to_owned()]));
    for atom in ["test", "unix", "target_os = \"linux\""] {
        let parsed = parse_print_cfg_atom(atom).unwrap();
        assert!(cfg.check_atom(&parsed), "atom {atom:?} not set");
    }
    for feature in ["x", "y"] {
        let parsed = parse_print_cfg_atom(&format!("feature = \"{feature}\"")).unwrap();
        assert!(cfg.check_atom(&parsed), "feature {feature:?} not set");
    }
    let plain = memory_cfg(false, &BTreeSet::new());
    assert!(!plain.check_atom(&parse_print_cfg_atom("test").unwrap()));
    assert!(plain.check_atom(&parse_print_cfg_atom("unix").unwrap()));
}

#[test]
fn ra_features_in_source_covers_cfg_shapes() {
    let text = r#"
#[cfg(feature = "a")]
fn gated() {}
#[cfg(any(feature = "b", not(feature = "c")))]
fn compound() {}
#[cfg_attr(unix, path = "mapped.rs")]
mod conditional;
#[cfg_attr(feature = "d", allow(dead_code))]
fn attr_gated() {}
#[cfg_attr(unix, cfg(feature = "e"))]
fn payload_gated() {}
#[cfg_attr(unix, cfg_attr(windows, cfg(feature = "f")))]
fn nested_payload() {}
#[cfg_attr(unix, doc = "feature = \"g\"")]
fn doc_payload() {}
"#;
    // Payloads that expand to real `cfg`s contribute their names;
    // inert payloads (paths, lints, doc strings) contribute nothing.
    assert_eq!(
        features_in_source(text),
        BTreeSet::from([
            "a".to_owned(),
            "b".to_owned(),
            "c".to_owned(),
            "d".to_owned(),
            "e".to_owned(),
            "f".to_owned(),
        ])
    );
    // Unparseable text yields no names; parse errors surface through
    // the typed parse path, never as an empty feature set here.
    assert!(features_in_source("fn broken( {").is_empty());
}

#[test]
fn ra_parse_print_cfg_atom_covers_forms() {
    assert!(parse_print_cfg_atom("").is_none());
    assert!(parse_print_cfg_atom("   ").is_none());
    // Integration tests cannot name `CfgAtom` variants (transitive
    // type), so the shape pins through its debug rendering.
    let flag = format!("{:?}", parse_print_cfg_atom("unix").unwrap());
    assert!(flag.contains("Flag") && flag.contains("unix"), "{flag:?}");
    let keyed = format!(
        "{:?}",
        parse_print_cfg_atom("target_os = \"linux\"").unwrap()
    );
    assert!(
        keyed.contains("KeyValue") && keyed.contains("target_os") && keyed.contains("linux"),
        "{keyed:?}"
    );
    // Surrounding whitespace and the value quotes never leak into the
    // atom: spaced spellings check against the pinned target set.
    let target = linux_target_cfg();
    for atom in [
        "  unix  ",
        "target_os=\"linux\"",
        "  target_os  =  \"linux\"  ",
    ] {
        let parsed = parse_print_cfg_atom(atom).unwrap();
        assert!(target.check_atom(&parsed), "spaced atom {atom:?} lost");
    }
}

#[test]
fn ra_cfg_with_flags_sets_each_flag() {
    // The seam inserts exactly the requested atoms (no more, and the
    // target pin underneath stays intact).
    let cfg = cfg_with_flags(&["alpha", "beta"]);
    for flag in ["alpha", "beta", "unix"] {
        let parsed = parse_print_cfg_atom(flag).unwrap();
        assert!(cfg.check_atom(&parsed), "flag {flag:?} not set");
    }
    assert!(!cfg.check_atom(&parse_print_cfg_atom("gamma").unwrap()));
}
