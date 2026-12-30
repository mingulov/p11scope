//! SPDX-License-Identifier: GPL-3.0-or-later
//! SPDX-FileCopyrightText: 2026 Denis Mingulov
//! Which witness answers move the sweep rotation past their candidate.

use super::{WitnessFailure, WitnessVerdict};

/// Whether this answer moves the sweep witness rotation past its candidate:
/// every real question counts, so the next pass goes on to the next one. A
/// capped pass asked no question, so it counts none and the next pass
/// restarts at the same offset instead of skipping a candidate it never
/// proved.
pub(crate) fn counts_for_rotation(verdict: WitnessVerdict) -> bool {
    !matches!(
        verdict,
        WitnessVerdict::Failed(WitnessFailure::BudgetExhausted)
    )
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn every_asked_question_counts_and_a_capped_pass_counts_none() {
        use WitnessFailure::*;
        use WitnessVerdict::*;
        for (verdict, counts) in [
            (SameFile, true),
            (OtherFile, true),
            (Failed(Unavailable), true),
            (Failed(AnchorBindingFailed), true),
            (Failed(BudgetExhausted), false),
        ] {
            assert_eq!(counts_for_rotation(verdict), counts, "{verdict:?}");
        }
    }
}
