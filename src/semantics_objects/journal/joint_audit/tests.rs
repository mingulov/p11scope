//! SPDX-License-Identifier: GPL-3.0-or-later
//! SPDX-FileCopyrightText: 2026 Denis Mingulov <denis@mingulov.com>
//! split-from: src/semantics_objects/journal/joint_audit.rs

use super::super::{JournalGap, ObjectEffects, SealFailure, SealFailureScope};
use super::failure_rank;
use super::{FailureApplyOutcome, fallback_close_destroys_proof};

/// Failure selection ranks a transient unknown take below real
/// endings: a transient take failure never masks a fallback or
/// loss the frame must deliver. A permanent take fact ranks with
/// the fallback it keeps.
#[test]
fn failure_rank_orders_unknown_take_below_endings() {
    use crate::attach::BirthObservationRefusal as Refusal;
    fn failure(
        gap: JournalGap,
        take_failed: Option<crate::attach::BirthObservationRefusal>,
    ) -> SealFailure {
        SealFailure {
            scope: SealFailureScope::Unqualified,
            gap,
            effects: ObjectEffects::default(),
            h3_voided: None,
            fence: None,
            take_failed,
        }
    }
    let unknown = failure_rank(&failure(
        JournalGap::BootstrapMismatch,
        Some(Refusal::CurrentPartition),
    ));
    let permanent = failure_rank(&failure(
        JournalGap::BootstrapMismatch,
        Some(Refusal::MarkerNotReady),
    ));
    let fallback = failure_rank(&failure(JournalGap::BootstrapMismatch, None));
    let loss = failure_rank(&failure(JournalGap::H3Loss, None));
    let retry = failure_rank(&failure(JournalGap::H3Pending, None));
    assert_eq!(unknown, retry, "a transient take ranks as retry");
    assert!(
        unknown < fallback,
        "a transient take never masks a fallback"
    );
    assert!(unknown < loss, "a transient take never masks loss");
    assert_eq!(
        permanent, fallback,
        "a permanent take fact ranks with fallback"
    );
}

/// Failure selection ranks a stale-witness take with the
/// fallback it keeps: the mismatch is a real ending, never a
/// transient unknown, so it must not lose to (or mask) one.
#[test]
fn failure_rank_orders_stale_witness_with_fallback() {
    use crate::attach::BirthObservationRefusal as Refusal;
    fn failure(
        gap: JournalGap,
        take_failed: Option<crate::attach::BirthObservationRefusal>,
    ) -> SealFailure {
        SealFailure {
            scope: SealFailureScope::Unqualified,
            gap,
            effects: ObjectEffects::default(),
            h3_voided: None,
            fence: None,
            take_failed,
        }
    }
    let stale = failure_rank(&failure(
        JournalGap::BootstrapMismatch,
        Some(Refusal::RetainedWitnessMismatch),
    ));
    let unknown = failure_rank(&failure(
        JournalGap::BootstrapMismatch,
        Some(Refusal::CurrentPartition),
    ));
    let fallback = failure_rank(&failure(JournalGap::BootstrapMismatch, None));
    assert_eq!(stale, fallback, "a stale-witness take ranks with fallback");
    assert!(
        unknown < stale,
        "a transient take still ranks below the stale-witness ending"
    );
}

/// Failure selection ranks the take sub-causes with their
/// dispositions: races retry below real endings, while a
/// witness whose truth broke ranks with the fallback it keeps.
#[test]
fn failure_rank_orders_take_subcauses_with_dispositions() {
    use crate::attach::BirthObservationRefusal as Refusal;
    fn failure(
        gap: JournalGap,
        take_failed: Option<crate::attach::BirthObservationRefusal>,
    ) -> SealFailure {
        SealFailure {
            scope: SealFailureScope::Unqualified,
            gap,
            effects: ObjectEffects::default(),
            h3_voided: None,
            fence: None,
            take_failed,
        }
    }
    let retry = failure_rank(&failure(JournalGap::H3Pending, None));
    let fallback = failure_rank(&failure(JournalGap::BootstrapMismatch, None));
    for refusal in [
        Refusal::EpochDrift,
        Refusal::TakeDeadline,
        Refusal::SessionBorrowed,
    ] {
        assert_eq!(
            failure_rank(&failure(JournalGap::BootstrapMismatch, Some(refusal))),
            retry,
            "{refusal:?} ranks as retry"
        );
    }
    for refusal in [Refusal::CaptureDrift, Refusal::WitnessStale] {
        assert_eq!(
            failure_rank(&failure(JournalGap::BootstrapMismatch, Some(refusal))),
            fallback,
            "{refusal:?} ranks with fallback"
        );
    }
}

/// Seal waits that need future input advance as Future instead of
/// retrying until the lane-wide no-progress bound stops every
/// caller: claims, floors and corroborating returns can arrive
/// in a later quantum, so the immutable frame finishes and the
/// next frame retries with new input. Unbound staging stays
/// Retry (only a void sheds the barrier).
#[test]
fn seal_wait_future_input_covers_claims_floors_and_returns() {
    use super::super::SealWait;
    use super::seal_wait_advances_as_future;
    for wait in [
        SealWait::FreshBirthNoHistory,
        SealWait::AttributionPending,
        SealWait::FloorsPastFrontier,
        SealWait::AbandonReturnPending,
        SealWait::RefusedReturnPending,
    ] {
        assert!(
            seal_wait_advances_as_future(wait, false),
            "{wait:?} advances as future input"
        );
        assert!(
            seal_wait_advances_as_future(wait, true),
            "{wait:?} with terminal still advances"
        );
    }
    assert!(
        !seal_wait_advances_as_future(SealWait::UnboundStaging, false),
        "unbound staging stays retry for the void shed"
    );
    assert!(
        seal_wait_advances_as_future(SealWait::UnboundStaging, true),
        "an awaited terminal still advances past unbound staging"
    );
    assert!(
        !seal_wait_advances_as_future(SealWait::None, false),
        "no wait never advances as future"
    );
    assert!(
        seal_wait_advances_as_future(SealWait::None, true),
        "an awaited terminal advances even without a wait"
    );
}

/// A failure-path yield that spent budget advanced resumable
/// work (effect spans, loss invalidation, census, or one
/// staged-head disposition with more remaining): that is progress
/// (the per-pass bound resumes next visit), not a stuck visit. A
/// yield with no spend is budget starvation and stays stuck.
#[test]
fn failure_yielded_spend_counts_as_progress() {
    use super::failure_yielded_is_progress;
    assert!(
        failure_yielded_is_progress(10, 9),
        "spent budget is progress"
    );
    assert!(
        failure_yielded_is_progress(1, 0),
        "the last unit spent is still progress"
    );
    assert!(
        !failure_yielded_is_progress(0, 0),
        "zero budget with no spend stays stuck"
    );
    assert!(!failure_yielded_is_progress(10, 10), "no spend stays stuck");
}

/// The R10 hook fires on exactly one completed shape: a fallback
/// on a gap that can never resume. Every gap meets both outcomes;
/// the expected set is the exact non-resumable list, so dropping
/// either conjunct (the loss-close guard or the resumability
/// guard) or widening the outcome flips a row.
#[test]
fn close_disclosures_count_replayed_and_disposed_heads() {
    use super::FailureReplayCursor;
    for (replayed, disposed, units) in [
        (0, 0, 0),
        (2, 0, 2),
        (0, 3, 3),
        (2, 3, 5),
        (usize::MAX, 1, usize::MAX),
    ] {
        let cursor = FailureReplayCursor {
            replayed,
            disposed,
            ..FailureReplayCursor::default()
        };
        assert_eq!(cursor.counted_units(), units, "{replayed}+{disposed}");
    }
}

/// B5 INV-2 pin: stop-loss head lookup is keyed by admission
/// (one keyed removal per recorded head, each counted exactly
/// once), never a linear scan.
#[test]
fn stop_loss_lookup_is_keyed_by_admission() {
    use super::super::{CallIdentity, StopLossHead};
    use super::FailureReplayCursor;
    let identity = CallIdentity::scripted_for_test(7);
    let mut cursor = FailureReplayCursor::default();
    for admission in [3u64, 9, 25] {
        cursor.stop_loss.insert(
            admission,
            StopLossHead {
                native: (1, admission),
                identity,
                ambiguous: false,
            },
        );
    }
    assert_eq!(cursor.stop_loss_lookups, 0);
    // Out-of-order takes still hit: keyed, not positional.
    for admission in [25u64, 3, 9] {
        let head = cursor.stop_loss_take(admission).expect("recorded head");
        assert_eq!(head.native, (1, admission));
        assert!(!head.ambiguous);
    }
    assert!(cursor.stop_loss_take(3).is_none());
    assert!(cursor.stop_loss.is_empty());
    assert_eq!(cursor.stop_loss_lookups, 4, "one counted lookup per take");
}

#[test]
fn fallback_close_destroys_proof_only_on_nonresumable_fallback() {
    use JournalGap::*;
    let gaps = [
        FaultChanged,
        FaultUnreadable,
        FaultSaturated,
        Malformed,
        CounterUnprovable,
        ResourceUnavailable,
        H3Pending,
        H3Loss,
        AdapterInvalidated,
        DomainTainted,
        ImageTainted,
        FrontierRegression,
        BootstrapMismatch,
        BoundNotReady,
        ModelRefused,
        DomainEnded,
        ClosureStale,
        Stopped,
        DrainMismatch,
        H3Exhausted,
        Discarded,
        CutExhausted,
        ClaimUnmatched,
        IngestBreakLoss,
        PregrantNonAdmission,
        PregrantRawLoss,
    ];
    // Exhaustive: a new gap variant must join the table.
    for gap in gaps {
        match gap {
            FaultChanged | FaultUnreadable | FaultSaturated | Malformed | CounterUnprovable
            | ResourceUnavailable | H3Pending | H3Loss | AdapterInvalidated | DomainTainted
            | ImageTainted | FrontierRegression | BootstrapMismatch | BoundNotReady
            | ModelRefused | DomainEnded | ClosureStale | Stopped | DrainMismatch | H3Exhausted
            | Discarded | CutExhausted | ClaimUnmatched | IngestBreakLoss
            | PregrantNonAdmission | PregrantRawLoss => {}
        }
    }
    let fires = |applied: FailureApplyOutcome| {
        gaps.iter()
            .copied()
            .filter(|gap| fallback_close_destroys_proof(&applied, *gap))
            .collect::<Vec<_>>()
    };
    assert_eq!(
        fires(FailureApplyOutcome::FellBack { replayed: 3 }),
        vec![
            FaultChanged,
            FaultUnreadable,
            FaultSaturated,
            AdapterInvalidated,
            DomainTainted,
            ImageTainted,
            BootstrapMismatch,
            DomainEnded,
            Stopped,
        ],
        "a fallback fences exactly on the non-resumable gaps"
    );
    assert_eq!(
        fires(FailureApplyOutcome::Degraded { disposed: 3 }),
        Vec::<JournalGap>::new(),
        "a loss close never fences through the fallback hook"
    );
    assert_eq!(
        fires(FailureApplyOutcome::Retried),
        Vec::<JournalGap>::new()
    );
    assert_eq!(
        fires(FailureApplyOutcome::HeldForCompleteness),
        Vec::<JournalGap>::new()
    );
}
