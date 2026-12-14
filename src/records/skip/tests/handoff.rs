//! SPDX-License-Identifier: GPL-3.0-or-later
//! SPDX-FileCopyrightText: 2026 Denis Mingulov <denis@mingulov.com>
//! Tests (handoff).
use super::*;

/// The handoff extractor's grammar traps: escapes unescape
/// (including `\'`), `&'static str` extracts, non-reference
/// consts are out of scope, and duplicates, off-grammar
/// values and framing-breaking control chars refuse with
/// typed reasons.
#[test]
fn handoff_extractor_pins_grammar_traps() {
    use std::process::Command;
    let root = env!("CARGO_MANIFEST_DIR");
    let dir = std::env::temp_dir().join(format!("records-handoff-trap-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&dir);
    std::fs::create_dir_all(&dir).expect("trap dir");
    let run = |name: &str| {
        Command::new("python3")
            .arg("-I")
            .arg(format!("{root}/src/records/handoff_extract.py"))
            .arg("--root")
            .arg(&dir)
            .arg("--run")
            .arg(name)
            .output()
            .expect("run extractor")
    };
    std::fs::write(
        dir.join("esc.rs"),
        "const HANDOFF_A_B: &str = \"tab\\there \\\"q\\\" slash\\\\ end\\u{41}\\x42\";\n\
         const HANDOFF_U64X: u64 = 3;\n",
    )
    .expect("write trap");
    let output = run("esc.rs");
    assert!(
        output.status.success(),
        "esc failed: {}",
        String::from_utf8_lossy(&output.stderr)
    );
    assert_eq!(
        String::from_utf8(output.stdout).expect("UTF-8"),
        "HANDOFF_A_B\ttab\there \"q\" slash\\ endAB\n"
    );
    std::fs::write(
        dir.join("dup.rs"),
        "const HANDOFF_A_B: &str = \"one\";\nconst HANDOFF_A_B: &str = \"two\";\n",
    )
    .expect("write trap");
    let output = run("dup.rs");
    assert_eq!(output.status.code(), Some(2));
    assert!(
        String::from_utf8_lossy(&output.stderr).contains("handoff-duplicate"),
        "missing duplicate refusal"
    );
    std::fs::write(
        dir.join("bad.rs"),
        "const HANDOFF_A_B: &str = \"ok\";\n\
         const HANDOFF_B_C: &str = concat!(\"a\", \"b\");\n",
    )
    .expect("write trap");
    let output = run("bad.rs");
    assert_eq!(output.status.code(), Some(2));
    assert!(
        String::from_utf8_lossy(&output.stderr).contains("handoff-off-grammar"),
        "missing off-grammar refusal"
    );
    // `&'static str` spells the same type and extracts; `\'`
    // unescapes like any other simple escape.
    std::fs::write(
        dir.join("static.rs"),
        "const HANDOFF_S_T: &'static str = \"it\\'s\";\n",
    )
    .expect("write trap");
    let output = run("static.rs");
    assert!(
        output.status.success(),
        "static failed: {}",
        String::from_utf8_lossy(&output.stderr)
    );
    assert_eq!(
        String::from_utf8(output.stdout).expect("UTF-8"),
        "HANDOFF_S_T\tit's\n"
    );
    // Line breaks cannot cross the NAME<TAB>TEXT framing:
    // both spellings refuse with a typed reason.
    for (name, spelling) in [("nl.rs", "\\n"), ("cr.rs", "\\r")] {
        std::fs::write(
            dir.join(name),
            format!("const HANDOFF_A_B: &str = \"a{spelling}b\";\n"),
        )
        .expect("write trap");
        let output = run(name);
        assert_eq!(output.status.code(), Some(2));
        assert!(
            String::from_utf8_lossy(&output.stderr).contains("handoff-control-char"),
            "missing control-char refusal for {name}"
        );
    }
    let _ = std::fs::remove_dir_all(&dir);
}
/// Every projected reason is a schema skip reason (the golden
/// vocabulary): producer, machine schema and release checker agree.
#[test]
fn projected_reasons_are_schema_reasons() {
    let enums = schema_skip_reason_enums();
    assert!(!enums.is_empty(), "the schema names its skip reasons");
    for (subject, reason) in arm_corpus() {
        let input = Skipped { subject, reason };
        let projected = project_skip(&input);
        for allowed in &enums {
            assert!(
                allowed.contains(&projected.reason),
                "{:?} is not a schema skip reason",
                projected.reason
            );
        }
    }
    for kind in HandoffKind::all() {
        for allowed in &enums {
            assert!(
                allowed.contains(&kind.reason().to_string()),
                "{kind:?} is not a schema skip reason"
            );
        }
    }
}
