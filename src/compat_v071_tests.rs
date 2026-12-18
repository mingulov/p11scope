//! SPDX-License-Identifier: GPL-3.0-or-later
//! SPDX-FileCopyrightText: 2026 Denis Mingulov <denis@mingulov.com>
//! Profile schema compatibility matrix: real v0.7.1 and current
//! captures validated against the v0.7.1-tag schema and the current
//! schema. See `tests/fixtures/upgrade/README.md` for provenance.

use serde_json::{Value, json};
use std::sync::LazyLock;

// Runtime reads, not `include_bytes!` (depcheck cannot map manifest-concat
// data includes; same bytes, read once).
static SCHEMA071: LazyLock<Vec<u8>> = LazyLock::new(|| {
    read_fixture(
        "tests/fixtures/upgrade/v071-observed-profile-v3.schema.json",
        "v071-observed-profile-v3.schema.json",
    )
});
static PROFILE071: LazyLock<Vec<u8>> = LazyLock::new(|| {
    read_fixture(
        "tests/fixtures/upgrade/v071-observed-profile-signer.json",
        "v071-observed-profile-signer.json",
    )
});
static METRICS071: LazyLock<Vec<u8>> = LazyLock::new(|| {
    read_fixture(
        "tests/fixtures/upgrade/v071-observed-metrics.json",
        "v071-observed-metrics.json",
    )
});
static PROFILE072: LazyLock<Vec<u8>> = LazyLock::new(|| {
    read_fixture(
        "tests/fixtures/upgrade/v072-observed-profile.json",
        "v072-observed-profile.json",
    )
});
static METRICS072: LazyLock<Vec<u8>> = LazyLock::new(|| {
    read_fixture(
        "tests/fixtures/upgrade/v072-observed-metrics.json",
        "v072-observed-metrics.json",
    )
});

fn read_fixture(rel: &str, what: &str) -> Vec<u8> {
    std::fs::read(std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join(rel))
        .unwrap_or_else(|error| panic!("read {what} fixture: {error}"))
}

fn schema_071() -> Value {
    serde_json::from_slice(&SCHEMA071).unwrap()
}

fn schema_head() -> Value {
    let root = std::path::PathBuf::from(env!("CARGO_MANIFEST_DIR"));
    let text = std::fs::read_to_string(root.join("docs/schema/observed-profile-v3.schema.json"))
        .expect("the shipped schema reads");
    serde_json::from_str(&text).expect("the shipped schema parses")
}

fn valid(schema: &Value, document: &Value) -> bool {
    jsonschema::options()
        .build(schema)
        .expect("the schema builds")
        .is_valid(document)
}

fn document(bytes: &[u8]) -> Value {
    serde_json::from_slice(bytes).unwrap()
}

#[test]
fn v081_partial_legacy_documents_validate_without_nesting() {
    let validator = jsonschema::options().build(&schema_head()).unwrap();
    for lane in ["profile", "metrics"] {
        let mut doc = document(&read_fixture(
            &format!("tests/fixtures/nullable-pairs/{lane}-legacy.json"),
            lane,
        ));
        assert!(validator.is_valid(&doc), "{lane} current fixture");
        let legacy = doc["evidence"]["legacy_collection"]
            .as_object_mut()
            .unwrap();
        assert_eq!(legacy.remove("unread_internal"), Some(json!(0)));
        assert!(
            !validator.is_valid(&doc),
            "{lane} nesting needs its gap count"
        );

        // Reverse just the additive nesting fields of the partial-read
        // fixture to recover the v0.8.1 document, including its cell names.
        let evidence = doc["evidence"].as_object_mut().unwrap();
        assert_eq!(evidence.remove("nest_suppressed"), Some(json!(0)));
        assert_eq!(evidence.remove("nest_untracked"), Some(json!(0)));
        let unknown = evidence["legacy_collection"]["unknown_evidence"]
            .as_array_mut()
            .unwrap();
        assert_eq!(unknown.pop(), Some(json!("nest_untracked")));
        assert_eq!(unknown.pop(), Some(json!("nest_suppressed")));
        assert!(
            validator.is_valid(&doc),
            "{lane} v0.8.1 partial legacy read"
        );
        // Metrics permits either counter on its own. Each one requires
        // the split gap count when the legacy object is present.
        if lane == "metrics" {
            for counter in ["nest_suppressed", "nest_untracked"] {
                let mut partial = doc.clone();
                partial["evidence"][counter] = json!(0);
                assert!(
                    !validator.is_valid(&partial),
                    "{counter} requires the count"
                );
                partial["evidence"]["legacy_collection"]["unread_internal"] = json!(0);
                assert!(validator.is_valid(&partial), "{counter} with the count");
            }
        }
        for field in ["unread_stats", "rv_failed", "unknown_evidence"] {
            let mut missing = doc.clone();
            missing["evidence"]["legacy_collection"]
                .as_object_mut()
                .unwrap()
                .remove(field)
                .unwrap();
            assert!(!validator.is_valid(&missing), "{lane} must retain {field}");
        }
        let gap = &mut doc["evidence"]["legacy_collection"];
        gap["rv_failed"] = json!(false);
        gap["unknown_evidence"] = json!([]);
        assert!(!validator.is_valid(&doc), "{lane} empty gap");
        doc["evidence"]["legacy_collection"]["unread_internal"] = json!(0);
        assert!(
            !validator.is_valid(&doc),
            "{lane} explicit zero is still clean"
        );
        doc["evidence"]["legacy_collection"]["unread_internal"] = json!(1);
        assert!(validator.is_valid(&doc), "{lane} internal-only gap");
        doc["evidence"]["legacy_collection"]["unread_internal"] = json!(u64::MAX);
        assert!(validator.is_valid(&doc), "{lane} full-width gap count");
        for invalid in [json!(-1), json!(false), json!(null)] {
            doc["evidence"]["legacy_collection"]["unread_internal"] = invalid;
            assert!(!validator.is_valid(&doc), "{lane} malformed internal count");
        }
    }
}

/// Real v0.7.1 documents validate against their own schema and
/// against the current schema (the six newer evidence fields are
/// optional there).
#[test]
fn v071_documents_validate_against_both_schemas() {
    let old = schema_071();
    let new = schema_head();
    for (name, bytes) in [
        ("profile", PROFILE071.as_slice()),
        ("metrics", METRICS071.as_slice()),
    ] {
        let document = document(bytes);
        assert!(
            valid(&old, &document),
            "{name} validates against its own schema"
        );
        assert!(
            valid(&new, &document),
            "{name} validates against the current schema"
        );
    }
}

/// Real current documents validate against the current schema and
/// fail the v0.7.1 schema with exactly the new-fields errors: the old
/// closed evidence object rejects the four newer fields on both
/// lanes. Metrics fails twice more precisely: the closed object
/// rejects the four keys the old schema never declared, and the old
/// metrics `not` branch fires on the gap/learned keys that v0.7.1
/// declared profile-only but v0.7.2 shares with metrics (pinned
/// present below). One-way break, documented in the changelog.
#[test]
fn v072_documents_fail_the_old_schema() {
    use jsonschema::error::ValidationErrorKind;
    use std::collections::BTreeSet;
    let old = schema_071();
    let new = schema_head();
    let validator = jsonschema::options()
        .build(&old)
        .expect("the old schema builds");
    for (name, bytes, unexpected, extra_not) in [
        (
            "profile",
            PROFILE072.as_slice(),
            BTreeSet::from([
                "coverage_retired_slots",
                "member_stop_attached",
                "member_stop_unattached",
                "pid_descendant_gaps_admitted",
            ]),
            false,
        ),
        (
            "metrics",
            METRICS072.as_slice(),
            BTreeSet::from([
                "coverage_retired_slots",
                "member_stop_attached",
                "member_stop_unattached",
                "pid_descendant_gaps_admitted",
            ]),
            true,
        ),
    ] {
        let document = document(bytes);
        assert!(
            valid(&new, &document),
            "{name} validates against the current schema"
        );
        let errors: Vec<_> = validator.iter_errors(&document).collect();
        assert_eq!(
            errors.len(),
            if extra_not { 2 } else { 1 },
            "{name} fails with the expected errors"
        );
        let mut saw_additional = false;
        let mut saw_not = false;
        for error in &errors {
            assert_eq!(error.instance_path().to_string(), "/evidence", "{name}");
            match error.kind() {
                ValidationErrorKind::AdditionalProperties { unexpected: got } => {
                    assert_eq!(
                        got.iter().map(String::as_str).collect::<BTreeSet<_>>(),
                        unexpected,
                        "{name} unexpected set"
                    );
                    saw_additional = true;
                }
                ValidationErrorKind::Not { .. } if extra_not => {
                    saw_not = true;
                }
                other => panic!("{name}: unexpected error kind {other:?}"),
            }
        }
        assert!(saw_additional, "{name} names its unexpected set");
        assert_eq!(saw_not, extra_not, "{name} old metrics `not` branch");
    }
    // The v0.7.2 metrics fixture carries the eight gap/learned
    // counts the disclosure shares with the profile lane: the old
    // `not` branch above fires on them (it cannot name which), so
    // their presence is pinned here instead.
    let metrics = document(&METRICS072);
    for key in [
        "learned_cap_skipped",
        "learned_event_loss",
        "learned_staged_files",
        "member_stop_attached",
        "member_stop_unattached",
        "multi_rebuild_gaps",
        "pid_descendant_gaps",
        "pid_descendant_gaps_admitted",
    ] {
        assert!(
            metrics["evidence"].get(key).is_some(),
            "v0.7.2 metrics fixture carries {key}"
        );
    }
}

/// The version-tolerant fields layer in the profile lane: v0.7.1
/// documents carry none, v0.7.2 documents carry the four older
/// fields, current documents carry all six, and any other partial
/// set is malformed.
#[test]
fn profile_version_tolerant_fields_are_all_or_none() {
    const FIELDS: [&str; 6] = [
        "coverage_retired_slots",
        "member_stop_attached",
        "member_stop_unattached",
        "pid_descendant_gaps_admitted",
        "nest_suppressed",
        "nest_untracked",
    ];
    let new = schema_head();
    for held in 0..FIELDS.len() {
        let mut singleton = document(&PROFILE071);
        singleton["evidence"][FIELDS[held]] = json!(0);
        assert!(
            !valid(&new, &singleton),
            "a lone {} is malformed",
            FIELDS[held]
        );
        let mut all_but_one = document(&PROFILE071);
        for (index, field) in FIELDS.iter().enumerate() {
            if index != held {
                all_but_one["evidence"][field] = json!(0);
            }
        }
        assert!(
            !valid(&new, &all_but_one),
            "missing only {} is malformed",
            FIELDS[held]
        );
    }
    let mut full = document(&PROFILE071);
    for field in FIELDS {
        full["evidence"][field] = json!(0);
    }
    assert!(
        valid(&new, &full),
        "all six fields validate (the current shape)"
    );
    let mut nest_only = document(&PROFILE071);
    nest_only["evidence"]["nest_suppressed"] = json!(0);
    nest_only["evidence"]["nest_untracked"] = json!(0);
    assert!(
        !valid(&new, &nest_only),
        "the nesting pair without the v0.7.2 four is malformed"
    );
}

/// The matrix is not vacuous: a document missing a
/// universally-required key fails both schemas.
#[test]
fn schema_matrix_rejects_a_broken_document() {
    let old = schema_071();
    let new = schema_head();
    let mut document = document(&PROFILE071);
    document["evidence"]
        .as_object_mut()
        .unwrap()
        .remove("completeness");
    assert!(!valid(&old, &document));
    assert!(!valid(&new, &document));
}
