//! SPDX-License-Identifier: GPL-3.0-or-later
//! SPDX-FileCopyrightText: 2026 Denis Mingulov <denis@mingulov.com>
//! split-from: src/discovery/confirm_shards.rs
//!
//! Proof finishing, preview counters and budget actions.

use super::*;

/// The standalone adapter uses the same prepared ownership and batch minting
/// seam as the later central segment hook; no scalar request constructor is
/// exposed to the kernel owner. The hook is dynamic so the production
/// driver can route phase-D promotions through it.
pub(crate) fn prove_and_finish_prepared<Io: ConfirmIo>(
    io: &mut Io,
    pid: u32,
    prepared: PreparedConfirmation<Io::Pin>,
    hook: &mut (dyn SegmentProof + '_),
    resources: &IoResources,
    budget: &mut CaptureWorkBudget,
) -> Confirmation {
    // No witness: the window never runs, so the counter is a dummy.
    let mut refused = 0usize;
    prove_and_finish_prepared_with_witness(
        io,
        pid,
        prepared,
        hook,
        resources,
        budget,
        None,
        0,
        0,
        &mut refused,
    )
}

/// Scalar confirm with an optional sweep witness for overlay refusals
/// with no sweep route (live capture watched providers). `None` keeps
/// today's named loss; `Some` proves each refused overlay key through
/// the private session under this pass's witness budget.
#[allow(clippy::too_many_arguments)]
pub(crate) fn prove_and_finish_prepared_with_witness<Io: ConfirmIo>(
    io: &mut Io,
    pid: u32,
    mut prepared: PreparedConfirmation<Io::Pin>,
    hook: &mut (dyn SegmentProof + '_),
    resources: &IoResources,
    budget: &mut CaptureWorkBudget,
    witness: Option<(&KnownKeyIndex, &PinnedObjects, &mut dyn SweepWitness)>,
    window_start: u64,
    window_denominator: usize,
    refused_counter: &mut usize,
) -> Confirmation {
    let batch = AcceptedBatch {
        requests: vec![AcceptedRequest {
            pid,
            ranges: &prepared.ranges,
            entries: &prepared.entries,
            pidfd: io.borrowed_pidfd(&prepared.pin.pin),
            kind: AcceptedKind::Confirm,
            member: prepared.member.as_ref(),
        }],
        token: Arc::new(()),
    };
    let decision = hook.prove(&batch, budget, resources);
    let mut answers = decision.answer(&batch, 0).cloned();
    drop(batch);
    if let Some(reason) = budget.check_deadline_now() {
        return Confirmation::Lost(AttributionLoss::Budget, reason.into());
    }
    if witness_qualifies(&decision)
        && let (Some((index, pins, runner)), Some(map)) = (witness, answers.as_mut())
    {
        witness_overlay_refused(
            pid,
            map,
            &prepared.entries,
            index,
            pins,
            runner,
            budget,
            window_start,
            window_denominator,
            refused_counter,
        );
    }
    // A complete kernel answer needs no userspace reads; otherwise the
    // member returns to the stash for the fallback proofs, like the scalar
    // confirm path, and is taken back for the finish. A partial overlay
    // refusal answers only its refused ranges; every other range still
    // needs its userspace proof.
    let mapped = match answers {
        Some(mapped)
            if matches!(
                decision,
                crate::discovery::kernel_identity::ProofDecision::Kernel(_)
            ) && prepared
                .ranges
                .iter()
                .all(|range| mapped.contains_key(range)) =>
        {
            mapped
        }
        answers => {
            let mut mapped = answers.unwrap_or_default();
            let missing: Vec<(u64, u64)> = prepared
                .ranges
                .iter()
                .copied()
                .filter(|range| !mapped.contains_key(range))
                .collect();
            // Plain userspace (and a token-mismatched kernel answer) keeps
            // its member roundtrip even with no ranges; a partial refusal
            // with nothing missing skips the reads entirely.
            if !matches!(
                decision,
                crate::discovery::kernel_identity::ProofDecision::UserspaceExceptOverlay { .. }
            ) || !missing.is_empty()
            {
                io.return_member(pid, prepared.member.take());
                mapped.extend(read_ranges_reserved(io, pid, &missing, Some(resources)));
                prepared.member = io.take_member();
            }
            mapped
        }
    };
    let result = finish_confirmation(io, pid, prepared, mapped, Some(resources), budget);
    // Keep the guard-bound result through final live checks, and consume it
    // before another target run can replace scope or reuse slot numbers.
    drop(decision);
    result
}

pub(crate) trait ShardableIo: ConfirmIo + Send {
    type Maps: Read;
    fn open_maps(&mut self, pid: u32) -> std::io::Result<Self::Maps>;
    fn maps_now(&self) -> Option<u64>;
}

pub(super) const DIVERGED: &str = "confirmation accounting journal diverged";

pub(super) const CANCELLED: &str = "confirmation preparation was cancelled";

#[cfg(test)]
thread_local! {
    static PREVIEW_RECOMPUTES: std::cell::Cell<Option<usize>> =
        const { std::cell::Cell::new(None) };
}

#[cfg(test)]
pub(super) fn count_preview_recomputes_for_test<R>(body: impl FnOnce() -> R) -> (R, usize) {
    struct Restore(Option<usize>);
    impl Drop for Restore {
        fn drop(&mut self) {
            PREVIEW_RECOMPUTES.set(self.0);
        }
    }
    let restore = Restore(PREVIEW_RECOMPUTES.replace(Some(0)));
    let result = body();
    let count = PREVIEW_RECOMPUTES
        .get()
        .expect("preview-recompute counter is scoped");
    drop(restore);
    (result, count)
}

#[cfg(test)]
pub(super) fn record_preview_recompute_for_test() {
    PREVIEW_RECOMPUTES.set(PREVIEW_RECOMPUTES.get().map(|count| count + 1));
}

/// All mutating calls, including failed spends and consumed stop reports,
/// are transactions in their original order. A shadow is never transplanted.
#[derive(Debug)]
pub(super) enum BudgetAction {
    Deadline(Option<u64>, Option<&'static str>),
    Allowed(usize, usize),
    Io(usize),
    Stop(Option<&'static str>),
    Spend(Result<(), &'static str>),
}

#[derive(Debug, PartialEq, Eq)]
pub(super) struct JournalState {
    pub(super) mark: ConfirmMark,
    pub(super) stop: Option<&'static str>,
    pub(super) unreported_stop: Option<&'static str>,
    pub(super) window_exhaustions: u64,
}

impl JournalState {
    pub(super) fn of(budget: &CaptureWorkBudget) -> Self {
        // Observing a private maps shadow does not consume the capture's
        // report or poll its clock. The mark alone omits these mutations.
        let mut observer = budget.maps_shadow();
        Self {
            mark: budget.confirm_mark(),
            stop: budget.stopped_reason(),
            unreported_stop: observer.take_scan_stop_reason(),
            window_exhaustions: budget.window_exhaustions(),
        }
    }
}
