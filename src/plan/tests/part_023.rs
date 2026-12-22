// SPDX-License-Identifier: GPL-3.0-or-later
// SPDX-FileCopyrightText: 2026 Denis Mingulov <denis@mingulov.com>
// Refusal text: bounded holder lists and counts that read back.

/// A capacity refusal names at most three holders and counts the rest.
#[test]
fn slot_holders_name_three_and_count_the_rest() {
    let holders = [("h1", 5), ("h2", 4), ("h3", 3), ("h4", 2), ("h5", 1)];
    for (count, tail) in [
        (1, "; held by h1 5)"),
        (3, "; held by h1 5, h2 4, h3 3)"),
        (4, "; held by h1 5, h2 4, h3 3, and 1 more module)"),
        (5, "; held by h1 5, h2 4, h3 3, and 2 more modules)"),
    ] {
        let text = slot_use(511, 3, &holders[..count]);
        assert_eq!(text, format!("511 are in use (508 active, 3 retired{tail}"));
    }
    // More retired than in use saturates instead of wrapping.
    assert_eq!(slot_use(3, 9, &[]), "3 are in use (0 active, 9 retired)");
}

/// The counts a written reason states are the counts its reader returns,
/// and a lowering stays partial coverage.
#[test]
fn a_capacity_lowering_reason_reads_back_its_count() {
    for lowered in [1, 2, 100] {
        let reason = capacity_lowering_reason(lowered, AdmissionPolicy::detailed(), 90, 80, 10);
        assert!(is_capacity_lowering(&reason), "{reason}");
        assert!(is_partial_coverage(&reason), "{reason}");
        assert_eq!(capacity_lowered_count(&reason), Some(lowered), "{reason}");
        assert_eq!(whole_refusal_needed_count(&reason), None, "{reason}");
    }
}
