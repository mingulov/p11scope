//! SPDX-License-Identifier: GPL-3.0-or-later
//! SPDX-FileCopyrightText: 2026 Denis Mingulov <denis@mingulov.com>
//! split-from: src/discovery/confirm_shards.rs
//!
//! Segment proving, replay and probes.

use super::*;

pub(super) fn prove_part<Io: ShardableIo>(
    part: Vec<(usize, Prepared<Io>)>,
    sweep: &[(u32, Vec<MapEntry>)],
    resources: &IoResources,
    cancel: &AtomicBool,
) -> Vec<(usize, Prepared<Io>)> {
    let mut out = Vec::new();
    for (position, mut prepared) in part {
        if cancel.load(Ordering::Acquire) {
            break;
        }
        let result =
            std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| match &mut prepared.state {
                _ if prepared.kernel_proved => {}
                PreparedState::Idle { io, ranges } => {
                    // A partial overlay refusal already answers its refused
                    // ranges; only the missing ranges need userspace reads.
                    let missing: Vec<(u64, u64)> = ranges
                        .iter()
                        .copied()
                        .filter(|range| !prepared.mapped.contains_key(range))
                        .collect();
                    prepared.mapped.extend(read_ranges_reserved(
                        io,
                        sweep[position].0,
                        &missing,
                        Some(resources),
                    ));
                }
                PreparedState::Confirm { io, plan } => {
                    let missing: Vec<(u64, u64)> = plan
                        .ranges
                        .iter()
                        .copied()
                        .filter(|range| !prepared.mapped.contains_key(range))
                        .collect();
                    prepared.mapped.extend(read_ranges_reserved(
                        io,
                        sweep[position].0,
                        &missing,
                        Some(resources),
                    ));
                }
                _ => {}
            }));
        if result.is_err() {
            cancel.store(true, Ordering::Release);
            break;
        }
        out.push((position, prepared));
    }
    out
}

/// Replay one pid's finished probe answers: the single `Replay`
/// call shared by the cancelled, segment, promotion and immediate
/// paths, so a mode typo cannot hide at one site.
#[allow(clippy::too_many_arguments)]
pub(super) fn replay_finished(
    out: &mut SweepAttribution,
    pid: u32,
    entries: &[MapEntry],
    unavailable: &BTreeSet<u32>,
    selected: &BTreeSet<u32>,
    index: &KnownKeyIndex,
    prove: &BTreeSet<ObjectKey>,
    probe: &mut FinishedProbe,
    budget: &mut CaptureWorkBudget,
) {
    attribute_one(
        out,
        pid,
        entries,
        unavailable,
        selected,
        index,
        prove,
        probe,
        budget,
        AttributeGate::Replay,
    );
}

/// Replay one pid's refused probe answers: the single `Replay` call
/// shared by the headroom-exhausted and diverged paths.
#[allow(clippy::too_many_arguments)]
pub(super) fn replay_refused(
    out: &mut SweepAttribution,
    pid: u32,
    entries: &[MapEntry],
    unavailable: &BTreeSet<u32>,
    selected: &BTreeSet<u32>,
    index: &KnownKeyIndex,
    prove: &BTreeSet<ObjectKey>,
    probe: &mut RefusedProbe<'_>,
    budget: &mut CaptureWorkBudget,
) {
    attribute_one(
        out,
        pid,
        entries,
        unavailable,
        selected,
        index,
        prove,
        probe,
        budget,
        AttributeGate::Replay,
    );
}

pub(super) struct FinishedProbe {
    pub(super) confirmation: Option<Confirmation>,
    pub(super) mapped: MappedIdentities,
}

impl MemberProbe for FinishedProbe {
    fn confirm(
        &mut self,
        _pid: u32,
        _prove: &BTreeSet<ObjectKey>,
        _budget: &mut CaptureWorkBudget,
    ) -> Confirmation {
        self.confirmation.take().unwrap_or_else(|| {
            Confirmation::Lost(AttributionLoss::ConfirmUnreadable, DIVERGED.into())
        })
    }
    fn stat_ranges(
        &mut self,
        _pid: u32,
        _ranges: &[(u64, u64)],
        _budget: &mut CaptureWorkBudget,
    ) -> MappedIdentities {
        std::mem::take(&mut self.mapped)
    }
    fn take_ready_loss(&mut self) -> Option<(AttributionLoss, String)> {
        match self.confirmation.take() {
            Some(Confirmation::Lost(loss, detail)) => Some((loss, detail)),
            other => {
                self.confirmation = other;
                None
            }
        }
    }
}

#[allow(clippy::too_many_arguments)]
pub(super) fn cancel_segment(
    out: &mut SweepAttribution,
    range: std::ops::Range<usize>,
    sweep: &[(u32, Vec<MapEntry>)],
    unavailable: &BTreeSet<u32>,
    selected: &BTreeSet<u32>,
    index: &KnownKeyIndex,
    prove: &BTreeSet<ObjectKey>,
    budget: &mut CaptureWorkBudget,
) {
    for at in range {
        let (pid, entries) = &sweep[at];
        // These positions already committed their journals. Their refused
        // finish must not charge idle prefixes a second time.
        let mut probe = FinishedProbe {
            confirmation: Some(Confirmation::Lost(
                AttributionLoss::ConfirmUnreadable,
                CANCELLED.into(),
            )),
            mapped: MappedIdentities::new(),
        };
        replay_finished(
            out,
            *pid,
            entries,
            unavailable,
            selected,
            index,
            prove,
            &mut probe,
            budget,
        );
    }
}

pub(super) struct RefusedProbe<'a> {
    pub(super) reason: &'a str,
}

impl MemberProbe for RefusedProbe<'_> {
    fn confirm(
        &mut self,
        _pid: u32,
        _prove: &BTreeSet<ObjectKey>,
        _budget: &mut CaptureWorkBudget,
    ) -> Confirmation {
        Confirmation::Lost(AttributionLoss::ConfirmUnreadable, self.reason.into())
    }
    fn stat_ranges(
        &mut self,
        _pid: u32,
        ranges: &[(u64, u64)],
        budget: &mut CaptureWorkBudget,
    ) -> MappedIdentities {
        let mut seen = BTreeSet::new();
        ranges
            .iter()
            .copied()
            .filter(|range| seen.insert(*range))
            .take_while(|_| budget.spend(1).is_ok())
            .map(|range| {
                (
                    range,
                    crate::discovery::sweep_attribution::RangeProof::Unavailable(
                        self.reason.into(),
                    ),
                )
            })
            .collect()
    }
}
