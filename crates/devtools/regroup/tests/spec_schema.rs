//! SPDX-License-Identifier: GPL-3.0-or-later
//! SPDX-FileCopyrightText: 2026 Denis Mingulov <denis@mingulov.com>
//! Strict-schema tests: unknown keys are rejected everywhere, and the
//! cross-field rules hold.

use std::path::PathBuf;

fn write_temp(name: &str, content: &str) -> PathBuf {
    let dir = std::env::temp_dir().join(format!("regroup-schema-{}", std::process::id()));
    std::fs::create_dir_all(&dir).expect("tempdir");
    let path = dir.join(name);
    std::fs::write(&path, content).expect("write");
    path
}

const GOOD_SPEC: &str = r#"
schema_version = 1

[struct]
name = "Engine"
file = "src/engine.rs"
constructor = "empty"

[[component]]
field = "trace"
struct_name = "TraceState"
owner_file = "src/engine/trace.rs"
fields = ["ta", "tb"]

[[order_reason]]
first = "ta"
second = "keep"
reason = "both plain scalars in practice"

[[guard]]
file = "src/user.rs"
line = 10
action = "update"
"#;

#[test]
fn good_spec_loads() {
    let path = write_temp("good.toml", GOOD_SPEC);
    let spec = p11scope_regroup::spec::load(&path).expect("good spec");
    assert_eq!(spec.component.len(), 1);
    assert_eq!(spec.order_reason.len(), 1);
    assert_eq!(spec.guard.len(), 1);
    assert_eq!(spec.target.diag_path, None);
}

#[test]
fn ident_rules() {
    // Struct, component and field names must be strict idents:
    // insertion segments carry them into code, so delimiters or
    // whitespace would corrupt rewrites and proofs.
    for bad in [
        GOOD_SPEC.replace("name = \"Engine\"", "name = \"Eng ine\""),
        GOOD_SPEC.replace("constructor = \"empty\"", "constructor = \"emp-ty\""),
        GOOD_SPEC.replace("field = \"trace\"", "field = \"tra.ce\""),
        GOOD_SPEC.replace(
            "struct_name = \"TraceState\"",
            "struct_name = \"Trace State\"",
        ),
        GOOD_SPEC.replace("[\"ta\", \"tb\"]", "[\"ta\", \"t b\"]"),
        GOOD_SPEC.replace("[\"ta\", \"tb\"]", "[\"ta\", \"t\\\"a\"]"),
    ] {
        let path = write_temp("bad-ident.toml", &bad);
        assert!(
            p11scope_regroup::spec::load(&path).is_err(),
            "want schema refusal"
        );
    }
}

#[test]
fn diag_path_rules() {
    let with = |line: &str| {
        GOOD_SPEC.replace(
            "constructor = \"empty\"",
            &format!("constructor = \"empty\"\n{line}"),
        )
    };
    // Valid: qualified path ending in the struct name, or bare.
    for ok in [
        "diag_path = \"engine::Engine\"",
        "diag_path = \"crate::engine::Engine\"",
        "diag_path = \"Engine\"",
    ] {
        let path = write_temp("diag-ok.toml", &with(ok));
        assert!(
            p11scope_regroup::spec::load(&path).is_ok(),
            "{ok}: rejected"
        );
    }
    // Invalid: empty, non-ident segments, wrong last segment.
    for (name, bad) in [
        ("empty", "diag_path = \"\""),
        ("spaces", "diag_path = \"engine :: Engine\""),
        ("generics", "diag_path = \"engine::Engine<T>\""),
        ("wrong-name", "diag_path = \"engine::Other\""),
        ("trailing", "diag_path = \"engine::Engine::\""),
        ("leading", "diag_path = \"::engine::Engine\""),
    ] {
        let path = write_temp(&format!("diag-{name}.toml"), &with(bad));
        assert!(
            p11scope_regroup::spec::load(&path).is_err(),
            "{name}: accepted"
        );
    }
}

#[test]
fn unknown_keys_rejected() {
    for (name, text) in [
        ("top", format!("{GOOD_SPEC}\nextra = 1\n")),
        (
            "struct",
            GOOD_SPEC.replace(
                "constructor = \"empty\"",
                "constructor = \"empty\"\nlevel = 3",
            ),
        ),
        (
            "component",
            GOOD_SPEC.replace(
                "fields = [\"ta\", \"tb\"]",
                "fields = [\"ta\", \"tb\"]\nlevel = 3",
            ),
        ),
        (
            "reason",
            GOOD_SPEC.replace("reason = \"both", "note = 1\nreason = \"both"),
        ),
        (
            "guard",
            GOOD_SPEC.replace("action = \"update\"", "action = \"update\"\nwhy = 1"),
        ),
        (
            "plain",
            format!("{GOOD_SPEC}\n[[plain_type]]\nname = \"X\"\nreason = \"y\"\nzzz = 1\n"),
        ),
    ] {
        let path = write_temp(&format!("unknown-{name}.toml"), &text);
        assert!(
            p11scope_regroup::spec::load(&path).is_err(),
            "{name}: unknown key accepted"
        );
    }
}

#[test]
fn select_filters_and_rejects_unknown() {
    let two = GOOD_SPEC.replace(
        "fields = [\"ta\", \"tb\"]",
        "fields = [\"ta\", \"tb\"]\n\n[[component]]\nfield = \"loader\"\nstruct_name = \"LoaderState\"\nowner_file = \"src/engine/loader.rs\"\nfields = [\"la\"]",
    );
    let path = write_temp("select.toml", &two);
    let spec = p11scope_regroup::spec::load(&path).expect("good spec");
    // Empty names select all components.
    let all = spec.select(&path, &[]).expect("select all");
    assert_eq!(all.len(), 2);
    // Named selection filters.
    let one = spec
        .select(&path, &["loader".to_string()])
        .expect("select one");
    assert_eq!(one.len(), 1);
    assert_eq!(one[0].field, "loader");
    // Unknown names error, never silently empty.
    assert!(spec.select(&path, &["ghost".to_string()]).is_err());
}

#[test]
fn cross_field_rules() {
    // Bad version.
    let path = write_temp(
        "version.toml",
        &GOOD_SPEC.replace("schema_version = 1", "schema_version = 2"),
    );
    assert!(p11scope_regroup::spec::load(&path).is_err());
    // Empty components.
    let text = "[struct]\nname = \"Engine\"\nfile = \"src/engine.rs\"\nconstructor = \"empty\"\n";
    let path = write_temp("nocomp.toml", &format!("schema_version = 1\n\n{text}"));
    assert!(p11scope_regroup::spec::load(&path).is_err());
    // Field in two components.
    let text = GOOD_SPEC.to_string()
        + "\n[[component]]\nfield = \"loader\"\nstruct_name = \"LoaderState\"\nowner_file = \"src/engine/loader.rs\"\nfields = [\"ta\"]\n";
    let path = write_temp("dupfield.toml", &text);
    assert!(p11scope_regroup::spec::load(&path).is_err());
    // Empty reason.
    let path = write_temp(
        "emptyreason.toml",
        &GOOD_SPEC.replace("both plain scalars in practice", "  "),
    );
    assert!(p11scope_regroup::spec::load(&path).is_err());
    // Guard line zero.
    let path = write_temp("guard0.toml", &GOOD_SPEC.replace("line = 10", "line = 0"));
    assert!(p11scope_regroup::spec::load(&path).is_err());
    // Unknown component in select.
    let path = write_temp("select.toml", GOOD_SPEC);
    let spec = p11scope_regroup::spec::load(&path).expect("good");
    assert!(spec.select(&path, &["nope".to_string()]).is_err());
    assert_eq!(spec.select(&path, &[]).expect("all").len(), 1);
}

#[test]
fn plain_type_and_exclude() {
    let text = GOOD_SPEC.to_string()
        + "\n[[plain_type]]\nname = \"TraceCandidate\"\nreason = \"plain data\"\n"
        + "\n[[plain_type]]\nname = \"SeedId\"\nreason = \"u64 newtype\"\n";
    // NOTE: guard_exclude must precede all table headers in TOML.
    let text = text.replacen(
        "schema_version = 1\n",
        "schema_version = 1\n\nguard_exclude = [\"crates/devtools/**\"]\n",
        1,
    );
    let path = write_temp("plain.toml", &text);
    let spec = p11scope_regroup::spec::load(&path).expect("plain spec");
    assert_eq!(spec.plain_type.len(), 2);
    assert_eq!(spec.guard_exclude.len(), 1);
    // Duplicate plain_type name.
    let dup = text + "\n[[plain_type]]\nname = \"SeedId\"\nreason = \"twice\"\n";
    let path = write_temp("plaindup.toml", &dup);
    assert!(p11scope_regroup::spec::load(&path).is_err());
}

#[test]
fn configs_schema() {
    let good = "schema_version = 1\n\n[[config]]\nname = \"default\"\nargs = []\n\n[[config]]\nname = \"alt\"\nargs = [\"--features\", \"x\"]\n";
    let path = write_temp("configs-good.toml", good);
    let configs = p11scope_regroup::configs::load(&path).expect("good configs");
    assert_eq!(configs.config.len(), 2);
    let bad = good.replace("args = []", "args = []\nroot = \"/\"");
    let path = write_temp("configs-bad.toml", &bad);
    assert!(p11scope_regroup::configs::load(&path).is_err());
    let bad_top = good.replacen("schema_version = 1\n", "schema_version = 1\nzzz = 1\n", 1);
    let path = write_temp("configs-bad-top.toml", &bad_top);
    assert!(p11scope_regroup::configs::load(&path).is_err());
    let path = write_temp("configs-empty.toml", "schema_version = 1\n");
    assert!(p11scope_regroup::configs::load(&path).is_err());
}

#[test]
fn stay_and_drop_notes_rules() {
    let stay = GOOD_SPEC.replace(
        "schema_version = 1\n",
        "schema_version = 1\nstay = [\"keep\"]\n",
    );
    let noted = stay.replace(
        "fields = [\"ta\", \"tb\"]\n",
        "fields = [\"ta\", \"tb\"]\ndrop_notes = { ta = \"plain\" }\n",
    );
    let path = write_temp("stay.toml", &noted);
    let spec = p11scope_regroup::spec::load(&path).expect("stay and notes load");
    assert_eq!(spec.stay, ["keep"]);
    assert_eq!(spec.component[0].drop_notes.len(), 1);

    for bad in [
        noted.replace("stay = [\"keep\"]", "stay = [\"ta\"]"),
        noted.replace("{ ta = \"plain\" }", "{ keep = \"plain\" }"),
        noted.replace("{ ta = \"plain\" }", "{ ta = \" \" }"),
    ] {
        let path = write_temp("stay-bad.toml", &bad);
        assert!(
            p11scope_regroup::spec::load(&path).is_err(),
            "want schema refusal"
        );
    }
}
