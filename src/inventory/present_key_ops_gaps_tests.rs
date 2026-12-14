//! SPDX-License-Identifier: GPL-3.0-or-later
//! SPDX-FileCopyrightText: 2026 Denis Mingulov <denis@mingulov.com>
//! split-from: src/inventory/present_key_ops_tests.rs
//! Verbose provider gaps line: every nonzero reason in contract order.
use super::*;

/// The verbose gaps line names every nonzero reason in the fixed
/// contract order — the text twin of the JSON `gaps[]` order.
#[test]
fn provider_gaps_render_every_reason_in_fixed_order() {
    let mut presentation = provider_presentation();
    presentation
        .provider_observations
        .as_mut()
        .expect("observations")
        .gaps = crate::inventory_provider_info::ProviderGaps {
        aliased: 1,
        return_deferred: 2,
        return_refused_hazard: 9,
        caller_unavailable: 3,
        mechanism_refused: 4,
        tokens_refused: 5,
        mechanisms_refused: 6,
        tokens_departed: 7,
        mechanisms_departed: 8,
        fact_unavailable: 10,
    };
    let verbose = render_snapshot_with_verbosity(&presentation, crate::cli::TextVerbosity::Verbose);
    assert!(
        verbose.lines().any(|line| line == "  provider info gaps: info_aliased_endpoint=1, info_return_deferred=2, info_return_refused_hazard=9, info_caller_unavailable=3, mechanism_info_refused=4, info_token_rows_refused=5, info_mechanism_rows_refused=6, info_token_departed_folded=7, info_mechanism_departed_folded=8, info_fact_unavailable=10"),
        "every reason in order, got:\n{verbose}"
    );
}
