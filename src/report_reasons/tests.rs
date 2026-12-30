//! SPDX-License-Identifier: GPL-3.0-or-later
//! SPDX-FileCopyrightText: 2026 Denis Mingulov
//! split-from: src/report_reasons.rs
//!
//! The vocabulary's own integrity: one entry per reason, unique names
//! and sentences, every reason standing somewhere. The generated file
//! and the schema enum are compared here too (step 2).

use super::ReportReason;

const REASONS_PATH: &str = concat!(env!("CARGO_MANIFEST_DIR"), "/docs/schema/reasons-v3.json");
const SCHEMA_PATH: &str = concat!(
    env!("CARGO_MANIFEST_DIR"),
    "/docs/schema/observed-profile-v3.schema.json"
);

/// The generated file's exact bytes from the type: the reasons in
/// canonical order with their name, sentence, subjects and report
/// kinds (entry keys sort alphabetically, as `serde_json` writes them).
fn generated_text() -> String {
    let reasons: Vec<serde_json::Value> = ReportReason::ALL
        .iter()
        .map(|reason| {
            serde_json::json!({
                "name": reason.name(),
                "text": reason.text(),
                "subjects": reason.subjects(),
                "reports": reason
                    .reports()
                    .iter()
                    .map(|kind| kind.slug())
                    .collect::<Vec<_>>(),
            })
        })
        .collect();
    let mut out = serde_json::to_string_pretty(&serde_json::json!({ "reasons": reasons })).unwrap();
    out.push('\n');
    out
}

/// The first differing line of two texts with three lines of context.
fn first_difference(expected: &str, actual: &str) -> String {
    let expected: Vec<&str> = expected.lines().collect();
    let actual: Vec<&str> = actual.lines().collect();
    let at = expected
        .iter()
        .zip(actual.iter())
        .position(|(a, b)| a != b)
        .unwrap_or(expected.len().min(actual.len()));
    let from = at.saturating_sub(3);
    let mut out = format!(
        "first difference at line {} (file has {} lines, the type wants {}):\n",
        at + 1,
        actual.len(),
        expected.len()
    );
    for (index, line) in expected.iter().enumerate().skip(from).take(7) {
        out.push_str(&format!("  type {index:>4}: {line}\n"));
    }
    for (index, line) in actual.iter().enumerate().skip(from).take(7) {
        out.push_str(&format!("  file {index:>4}: {line}\n"));
    }
    out
}

/// The closed tables agree with each other: every variant is listed
/// once, names and sentences are unique (the text lookup relies on
/// that), and every reason stands under a subject in a report kind.
/// Update the count with the vocabulary.
#[test]
fn vocabulary_tables_are_closed_and_unique() {
    let all = ReportReason::ALL;
    assert_eq!(all.len(), 94);
    let mut names = std::collections::BTreeSet::new();
    let mut texts = std::collections::BTreeSet::new();
    for reason in all {
        assert!(names.insert(reason.name()), "duplicate name: {reason:?}");
        assert!(texts.insert(reason.text()), "duplicate text: {reason:?}");
        assert!(!reason.subjects().is_empty(), "no subject: {reason:?}");
        assert!(!reason.reports().is_empty(), "no report kind: {reason:?}");
        assert_eq!(
            ReportReason::from_reason_text(reason.text()),
            Some(*reason),
            "text lookup misses: {reason:?}"
        );
    }
}

/// The generated file is byte-identical to what the type says.
/// Regenerate it after changing the vocabulary:
/// `P11SCOPE_REGENERATE_REASONS=write <cargo test>` for this test writes
/// the file in place (`=print` prints it instead).
#[test]
fn generated_file_matches_the_type() {
    let expected = generated_text();
    match std::env::var("P11SCOPE_REGENERATE_REASONS").as_deref() {
        Ok("write") => {
            std::fs::write(REASONS_PATH, &expected).unwrap();
            return;
        }
        Ok("print") => {
            print!("{expected}");
            return;
        }
        _ => {}
    }
    let actual = std::fs::read_to_string(REASONS_PATH).unwrap();
    assert!(
        actual == expected,
        "docs/schema/reasons-v3.json differs from the type.\n{}\nRegenerate it: \
         P11SCOPE_REGENERATE_REASONS=write <cargo test> for this test writes it in place.",
        first_difference(&expected, &actual)
    );
}

/// The schema's skipped-reason enum holds exactly the generated
/// sentences: after regenerating the file, copy any new text into the
/// enum in docs/schema/observed-profile-v3.schema.json by hand (the
/// schema keeps its own order and comments).
#[test]
fn schema_enum_matches_the_generated_file() {
    let reasons: serde_json::Value =
        serde_json::from_str(&std::fs::read_to_string(REASONS_PATH).unwrap()).unwrap();
    let filed: std::collections::BTreeSet<String> = reasons["reasons"]
        .as_array()
        .unwrap()
        .iter()
        .map(|entry| entry["text"].as_str().unwrap().to_owned())
        .collect();
    let schema: serde_json::Value =
        serde_json::from_str(&std::fs::read_to_string(SCHEMA_PATH).unwrap()).unwrap();
    let allowed: Vec<String> = schema
        .pointer("/properties/evidence/properties/skipped/items/properties/reason/enum")
        .unwrap()
        .as_array()
        .unwrap()
        .iter()
        .map(|reason| reason.as_str().unwrap().to_owned())
        .collect();
    let allowed: std::collections::BTreeSet<String> = allowed.into_iter().collect();
    let missing: Vec<_> = filed.difference(&allowed).collect();
    assert!(
        missing.is_empty(),
        "in reasons-v3.json, missing from the schema enum: {missing:?}"
    );
    let extra: Vec<_> = allowed.difference(&filed).collect();
    assert!(
        extra.is_empty(),
        "in the schema enum, missing from reasons-v3.json: {extra:?}"
    );
}
