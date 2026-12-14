//! SPDX-License-Identifier: GPL-3.0-or-later
//! SPDX-FileCopyrightText: 2026 Denis Mingulov <denis@mingulov.com>
//! split-from: src/inventory/present_tests.rs
//! Concise coverage: the provider segment counts every JSON gap once.
use super::*;

/// The class check: the concise provider segment counts every JSON gap
/// exactly once — the segment total equals the `gaps[].count` sum.
#[test]
fn coverage_provider_segment_matches_json_gap_total() {
    use crate::inventory_provider_info::{ProviderGaps, ProviderObservations};
    let gaps = ProviderGaps {
        aliased: 1,
        return_deferred: 2,
        return_refused_hazard: 3,
        caller_unavailable: 4,
        mechanism_refused: 5,
        tokens_refused: 6,
        mechanisms_refused: 7,
        tokens_departed: 8,
        mechanisms_departed: 9,
        fact_unavailable: 10,
    };
    let harness = varied_harness();
    let mut presentation = Presentation::capture(harness.coordinator(), "workload", 1, 2, 1);
    presentation.gaps.clear();
    presentation.budgets.callers_refused = 0;
    presentation.budgets.modules_refused = 0;
    presentation.budgets.edges_refused = 0;
    presentation.budgets.endpoints_refused = 0;
    presentation.gaps_suppressed = 0;
    let observations = ProviderObservations {
        tokens: Vec::new(),
        mechanisms: Vec::new(),
        gaps,
    };
    presentation.provider_observations = Some(observations.clone());
    let snapshot =
        render_snapshot_with_verbosity(&presentation, crate::cli::TextVerbosity::Concise);
    let line = snapshot.lines().nth(1).unwrap();
    let segment: u64 = line
        .strip_prefix("coverage: partial - provider info: ")
        .expect("provider-only partial line")
        .strip_suffix(" refused")
        .expect("refused suffix")
        .parse()
        .unwrap();
    let json = crate::inventory_provider_info::provider_observations_json(&observations);
    let total: u64 = json["gaps"]
        .as_array()
        .unwrap()
        .iter()
        .map(|gap| gap["count"].as_u64().unwrap())
        .sum();
    assert_eq!(total, 55);
    assert_eq!(segment, total, "{line}");
}
