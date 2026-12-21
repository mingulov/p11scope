//! SPDX-License-Identifier: GPL-3.0-or-later
//! SPDX-FileCopyrightText: 2026 Denis Mingulov <denis@mingulov.com>
//! split-from: src/inventory/semantics.rs

use super::*;

/// Finite scan-refusal vocabulary for disclosure surfaces (gaps, stderr
/// counts). Index-aligned with the per-reason counters the live lane keeps
/// beside the existing `refused_endpoints` total.
pub(crate) const SCAN_REFUSAL_LABELS: [&str; 12] = [
    "policy",
    "coverage",
    "custody",
    "deadline",
    "capacity",
    "exhausted",
    "stream",
    "unknown",
    "unstable",
    "empty",
    "fence",
    "present",
];

/// Per-reason slot for one scan refusal. Same order as
/// [`SCAN_REFUSAL_LABELS`].
pub(crate) fn image_query_refusal_index(refusal: ImageQueryRefusal) -> usize {
    match refusal {
        ImageQueryRefusal::Policy => 0,
        ImageQueryRefusal::Coverage => 1,
        ImageQueryRefusal::Custody => 2,
        ImageQueryRefusal::Deadline => 3,
        ImageQueryRefusal::Capacity => 4,
        ImageQueryRefusal::Exhausted => 5,
        ImageQueryRefusal::Stream => 6,
        ImageQueryRefusal::Unknown => 7,
        ImageQueryRefusal::Unstable => 8,
        ImageQueryRefusal::Empty => 9,
        ImageQueryRefusal::Fence => 10,
        ImageQueryRefusal::Present => 11,
    }
}

/// Finite vocabulary label for one scan refusal. Tests pin the
/// vocabulary through this; production formats counts by index.
#[cfg(test)]
pub(crate) fn image_query_refusal_label(refusal: ImageQueryRefusal) -> &'static str {
    SCAN_REFUSAL_LABELS[image_query_refusal_index(refusal)]
}

/// Cap on endpoints with unsettled admission-deferral refusals, the
/// same 16,448-entry bound as the refused-process memory. Past it,
/// new endpoints' refusals still count (and stay named per reason)
/// but are not tracked for settling: overflow is counted in
/// [`AdmissionRefusalLedger::overflow_refusals`] and degrades to
/// over-counting, never hiding.
pub(crate) const MAX_UNSETTLED_ADMISSION_ENDPOINTS: usize = 16_448;

/// Admission-refresh scan refusals that no minted receipt has settled
/// yet, per endpoint (caller task identity plus attachment slot). A
/// receipt-less refresh defers admission to a later pass: its refusals
/// count toward `refused_endpoints` while unsettled, and a later
/// refresh that mints the endpoint's receipt settles them, so a run
/// that admits the endpoint with complete data reports no refused
/// endpoint for it. An endpoint that is never admitted keeps its
/// refusals counted (and named through the per-reason gap). Entries
/// for admitted tasks are forgotten when their task retires
/// (`forget_task`, driven by tick invalidations); entries for tasks
/// that never admitted stay until the cap, so only the cap bounds
/// churned tasks over a long run. The live admission site counts
/// through this ledger; tick scans keep counting directly, as they
/// are not admission deferrals.
#[derive(Default)]
pub(crate) struct AdmissionRefusalLedger {
    pub(super) unsettled: BTreeMap<(u32, u64, u32), [u64; 12]>,
    /// Refusals counted into the totals but not tracked for settling
    /// because the ledger was at its cap. They stay counted forever.
    pub(super) overflow_refusals: u64,
}

impl AdmissionRefusalLedger {
    /// The settle key for one endpoint, or `None` when the pin's
    /// generation is unprovable (no retained start time): a mint
    /// under an unprovable generation must never settle, since a
    /// same-pid pin may name a different generation, so its refusals
    /// stay counted. Residual assumption: no pid reuse within one
    /// start-time clock tick (~10 ms) at the same slot.
    pub(super) fn key(pin: &PidPin, slot: u32) -> Option<(u32, u64, u32)> {
        pin.start_time().map(|start| (pin.pid(), start, slot))
    }

    /// Endpoints currently tracked for settling.
    #[cfg_attr(not(test), allow(dead_code))]
    pub(crate) fn tracked_endpoints(&self) -> usize {
        self.unsettled.len()
    }

    /// Refusals that counted but could not be tracked past the cap.
    /// The stop scan-refusal gap names this share, so hitting the cap
    /// stays visible on the run.
    pub(crate) fn overflow_refusals(&self) -> u64 {
        self.overflow_refusals
    }

    /// Drop every unsettled entry for this pin's task (it exited or
    /// its image retired, so it can never mint). The counted totals
    /// do not move: a never-admitted task's refusals stay refused.
    /// A start-less pin names no provable generation and drops
    /// nothing.
    pub(crate) fn forget_task(&mut self, pin: &PidPin) {
        let Some(start) = pin.start_time() else {
            return;
        };
        let keys: Vec<_> = self
            .unsettled
            .range((pin.pid(), start, 0)..=(pin.pid(), start, u32::MAX))
            .map(|(key, _)| *key)
            .collect();
        for key in keys {
            self.unsettled.remove(&key);
        }
    }

    /// Count one admission refresh report into the lane totals beside
    /// `total`, settling this endpoint's earlier deferral refusals
    /// when the report mints its receipt (matched by task identity and
    /// attachment slot, so an adopted custody Arc still settles).
    pub(crate) fn count_refresh(
        &mut self,
        pin: &PidPin,
        slot: u32,
        report: &TickReport,
        total: &mut u64,
        counts: &mut [u64; 12],
    ) {
        self.count_parts(
            pin,
            slot,
            &report.scan_refusals,
            report
                .current()
                .iter()
                .map(|receipt| (receipt.original_pin().as_ref(), receipt.attachment_slot())),
            total,
            counts,
        );
    }

    /// The shared counting entry behind `count_refresh`: refusals
    /// count into the totals unconditionally, track per endpoint
    /// while provable and under the cap, and settle when `minted`
    /// names this endpoint's receipt.
    pub(super) fn count_parts<'a>(
        &mut self,
        pin: &PidPin,
        slot: u32,
        refusals: &[ImageQueryRefusal],
        minted: impl IntoIterator<Item = (&'a PidPin, u32)>,
        total: &mut u64,
        counts: &mut [u64; 12],
    ) {
        *total = total.saturating_add(refusals.len() as u64);
        count_scan_refusals(counts, refusals);
        let key = Self::key(pin, slot);
        if !refusals.is_empty() {
            match key {
                Some(key)
                    if self.unsettled.contains_key(&key)
                        || self.unsettled.len() < MAX_UNSETTLED_ADMISSION_ENDPOINTS =>
                {
                    count_scan_refusals(self.unsettled.entry(key).or_default(), refusals);
                }
                Some(_) => {
                    self.overflow_refusals =
                        self.overflow_refusals.saturating_add(refusals.len() as u64);
                }
                // Unprovable generation: counted above, never tracked.
                None => {}
            }
        }
        let Some(key) = key else {
            return;
        };
        let minted = minted.into_iter().any(|(minted_pin, minted_slot)| {
            minted_slot == slot && Self::key(minted_pin, slot) == Some(key)
        });
        if minted && let Some(settled) = self.unsettled.remove(&key) {
            *total = total.saturating_sub(settled.iter().sum());
            for (count, settled) in counts.iter_mut().zip(settled) {
                *count = count.saturating_sub(settled);
            }
        }
    }
}

/// Forget ledger entries for tasks this tick report retired: a
/// retired task (or its retired image) can never mint, so its
/// entries would otherwise sit tracked for the rest of the run.
/// Counted totals never move here; the helper only drops
/// settle-ability, resolving cookies/images to pins through the
/// bindings the tick was driven with.
pub(super) fn forget_retired_admission_refusals(
    ledger: &mut AdmissionRefusalLedger,
    bindings: &[SemanticCallerBinding],
    report: &TickReport,
) {
    for outcome in report.outcomes() {
        let TickOutcome::Invalidation(invalidation) = outcome else {
            continue;
        };
        match invalidation.scope() {
            InvalidationScope::TaskRetired(cookie) => {
                for binding in bindings
                    .iter()
                    .filter(|binding| binding.image().task_cookie == *cookie)
                {
                    ledger.forget_task(&binding.pin());
                }
            }
            InvalidationScope::ImageRetired(image) => {
                for binding in bindings.iter().filter(|binding| binding.image() == *image) {
                    ledger.forget_task(&binding.pin());
                }
            }
            _ => {}
        }
    }
}

/// Count one report's scan refusals into per-reason slots. The live
/// tick/refresh sites call this beside the existing total; tests drive
/// it with scripted refusals.
pub(crate) fn count_scan_refusals(into: &mut [u64; 12], refusals: &[ImageQueryRefusal]) {
    for refusal in refusals {
        let slot = &mut into[image_query_refusal_index(*refusal)];
        *slot = slot.saturating_add(1);
    }
}

/// Tests-only shorthand for [`scan_refusals_gap_reason_with_overflow`]
/// with zero overflow: the historical reason, byte for byte.
/// Production always routes through the shared entry so the cap
/// note cannot be dropped by a stale call site.
#[cfg(test)]
pub(crate) fn scan_refusals_gap_reason(counts: &[u64; 12]) -> Option<String> {
    scan_refusals_gap_reason_with_overflow(counts, 0)
}
