//! SPDX-License-Identifier: GPL-3.0-or-later
//! SPDX-FileCopyrightText: 2026 Denis Mingulov
//! split-from: src/report_reasons.rs
//!
//! The vocabulary's own integrity: one entry per reason, unique names
//! and sentences, every reason standing somewhere. The generated file
//! and the schema enum are compared here too (step 2).

use super::ReportReason;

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
