//! SPDX-License-Identifier: GPL-3.0-or-later
//! SPDX-FileCopyrightText: 2026 Denis Mingulov
//! Which witness answers move the sweep rotation past their candidate.

use super::{WitnessFailure, WitnessOutcome, WitnessStage, WitnessVerdict};

/// Whether this answer moves the sweep witness rotation past its candidate:
/// an answered question (yes, no, or never) counts, so the next pass goes
/// on to the next one. An unanswered question counts none: the rotation
/// stays, and the next pass asks it again instead of waiting a whole
/// cycle. A capped pass asked no question, so it counts none either and
/// the next pass restarts at the same offset.
pub(crate) fn counts_for_rotation(verdict: WitnessVerdict) -> bool {
    !matches!(
        verdict,
        WitnessVerdict::Failed(WitnessFailure::BudgetExhausted)
            | WitnessVerdict::Failed(WitnessFailure::Unavailable)
    )
}

/// Whether a failure at this stage is asked again in the next pass: the
/// witness gave no answer, but a later pass may get one (load shed the
/// run, a lock was busy, a run was lost). Any other stage is final:
/// asking again cannot answer (a dead session, an operator choice,
/// nothing to prove).
pub(crate) fn retry_next_pass(stage: WitnessStage) -> bool {
    use WitnessStage::*;
    matches!(
        stage,
        WaitsForNextPass
            | FdClone
            | SessionLock
            | TargetOverdue
            | FdCensusTimeout
            | AnchorOfferTimeout
            | AnchorReconcileTimeout
            | ConfirmationLost
            | TargetExited
            | RangeUnproven
    )
}

/// The sweep verdict for one diagnosed answer: joins and other-file
/// refusals pass through, transient failures pass through unanswered
/// (asked again next pass), and final failures become the dead witness
/// (counted for the rotation, reported as never-answered).
pub(crate) fn sweep_fate(outcome: &WitnessOutcome) -> WitnessVerdict {
    let verdict = outcome.verdict;
    match verdict {
        WitnessVerdict::SameFile
        | WitnessVerdict::OtherFile
        | WitnessVerdict::Failed(WitnessFailure::BudgetExhausted) => verdict,
        WitnessVerdict::Failed(WitnessFailure::AnchorBindingFailed) => {
            WitnessVerdict::Failed(WitnessFailure::Dead)
        }
        WitnessVerdict::Failed(WitnessFailure::Unavailable) => {
            let retry = outcome
                .diagnosis
                .is_some_and(|diagnosis| retry_next_pass(diagnosis.stage));
            if retry {
                verdict
            } else {
                WitnessVerdict::Failed(WitnessFailure::Dead)
            }
        }
        WitnessVerdict::Failed(WitnessFailure::Dead) => verdict,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn answered_questions_count_and_unanswered_ones_do_not() {
        use WitnessFailure::*;
        use WitnessVerdict::*;
        for (verdict, counts) in [
            (SameFile, true),
            (OtherFile, true),
            (Failed(Dead), true),
            (Failed(AnchorBindingFailed), true),
            (Failed(Unavailable), false),
            (Failed(BudgetExhausted), false),
        ] {
            assert_eq!(counts_for_rotation(verdict), counts, "{verdict:?}");
        }
    }

    #[test]
    fn every_stage_pins_whether_it_is_asked_again() {
        use WitnessStage::*;
        for (stage, retry) in [
            (WaitsForNextPass, true),
            (FdClone, true),
            (SessionLock, true),
            (TargetOverdue, true),
            (FdCensusTimeout, true),
            (AnchorOfferTimeout, true),
            (AnchorReconcileTimeout, true),
            (ConfirmationLost, true),
            (TargetExited, true),
            (RangeUnproven, true),
            (DeadlineSpent, false),
            (BtfFixMissing, false),
            (BtfNoTaskIterPidfd, false),
            (BtfUnreadable, false),
            (BtfParse, false),
            (ProbeDir, false),
            (ObjectLoadPermission, false),
            (ObjectLoadFailed, false),
            (ObjectLoadMissingProgram, false),
            (ObjectLoadFdRetain, false),
            (FunctionalProbe { stage: "tag" }, false),
            (ProbeMismatch, false),
            (CaptureDeadline, false),
            (DeadlineClock, false),
            (ExplicitUserspace, false),
            (FdCensus, false),
            (AnchorOffer, false),
            (AnchorReconcile, false),
            (GenerationOverflow, false),
            (NoRefusedRange, false),
        ] {
            assert_eq!(retry_next_pass(stage), retry, "{stage:?}");
        }
    }

    #[test]
    fn the_sweep_fate_keeps_transient_failures_and_buries_final_ones() {
        use super::super::WitnessDiagnosis;
        use WitnessFailure::*;
        use WitnessStage::*;
        use WitnessVerdict::*;
        let at = |stage| Some(WitnessDiagnosis { stage });
        for (verdict, diagnosis, fate) in [
            (SameFile, None, SameFile),
            (OtherFile, None, OtherFile),
            (Failed(BudgetExhausted), None, Failed(BudgetExhausted)),
            (Failed(AnchorBindingFailed), None, Failed(Dead)),
            (Failed(Dead), None, Failed(Dead)),
            (Failed(Unavailable), at(TargetOverdue), Failed(Unavailable)),
            (Failed(Unavailable), at(SessionLock), Failed(Unavailable)),
            (
                Failed(Unavailable),
                at(WaitsForNextPass),
                Failed(Unavailable),
            ),
            (Failed(Unavailable), at(ObjectLoadFailed), Failed(Dead)),
            (Failed(Unavailable), at(ExplicitUserspace), Failed(Dead)),
            (Failed(Unavailable), at(NoRefusedRange), Failed(Dead)),
            (Failed(Unavailable), None, Failed(Dead)),
        ] {
            let outcome = WitnessOutcome { verdict, diagnosis };
            assert_eq!(sweep_fate(&outcome), fate, "{outcome:?}");
        }
    }
}
