//! SPDX-License-Identifier: GPL-3.0-or-later
//! SPDX-FileCopyrightText: 2026 Denis Mingulov
//! split-from: src/discovery/engine/initial.rs

use super::*;

#[derive(Debug, Clone, Default)]
pub(in crate::discovery::engine) struct CaptureFacts {
    pub(in crate::discovery::engine) next_module_id: u32,
    pub(in crate::discovery::engine) module_ids: BTreeMap<PinnedTimingKey, plan::ModuleId>,
    pub(in crate::discovery::engine) module_keys: BTreeMap<plan::ModuleId, PinnedTimingKey>,
    pub(in crate::discovery::engine) history: CaptureHistory,
    pub(in crate::discovery::engine) staged: Option<CaptureHistory>,
    /// Open pin-omission windows (one per filed planned-object gap,
    /// first filing wins per history key and object): each settles at
    /// capture end with proof or stands as its skip.
    pub(in crate::discovery::engine) pin_omission_windows: Vec<PinOmissionWindow>,
    /// Pre-stage window snapshot for the capture-start transaction:
    /// a failed start attempt voids its windows (and any rejoin or
    /// loss-latch observation its staged merges made) on rollback.
    pub(in crate::discovery::engine) staged_omissions: Option<Vec<PinOmissionWindow>>,
    /// Omissions proven healed at capture end, published as notes.
    pub(in crate::discovery::engine) settled_pin_omission_notes: Vec<render::PinOmissionNote>,
    /// The gaps the operator was told of. The skips of a plan are no record
    /// of that: every rebuild starts them anew.
    pub(in crate::discovery::engine) told_gaps: BTreeSet<(String, String)>,
}

/// One observed post-omission pinning: when a committed-state
/// observation saw the baseline file pinned, with its full opened
/// identity.
#[derive(Debug, Clone)]
pub(in crate::discovery::engine) struct PinRejoin {
    pub(in crate::discovery::engine) ns: u64,
    pub(in crate::discovery::engine) timing: PinnedTimingKey,
}

pub(in crate::discovery::engine) const OFFLINE_SELECTION_LOSS_REASON: &str =
    "offline interface selection helper reported incomplete evidence";

/// Observes one baseline identity against `pinned`: the full opened
/// identity of any pin equal to `baseline`, if one is pinned now, plus
/// whether any pin names the baseline file's maps key with a different
/// identity (the file diverged mid-window). File-bound: object ids are
/// never consulted, so a remint or rebuild that mints a fresh id for
/// the same file still matches, and a different file under a reused id
/// cannot. Mount ids compare only within their boundary (a resolved id
/// never equals an unresolvable zero): straddling fails closed.
pub(in crate::discovery::engine) fn observe_baseline_identity(
    pinned: &PinnedObjects,
    baseline: &PinnedTimingKey,
    now: u64,
) -> (Option<PinRejoin>, bool) {
    let mut rejoin = None;
    let mut diverged = false;
    for summary in pinned.pinned() {
        let Some(timing) = pinned.owned_timing_key(summary.id) else {
            continue;
        };
        if timing == *baseline {
            if rejoin.is_none() {
                rejoin = Some(PinRejoin { ns: now, timing });
            }
        } else if timing.maps_key() == baseline.maps_key() {
            diverged = true;
        }
    }
    (rejoin, diverged)
}

impl CaptureFacts {
    pub(in crate::discovery::engine) fn can_record_selection(
        &self,
        tuple: &LiveSelectionTuple,
    ) -> bool {
        let selections = &self.visible_history().selections;
        selections.iter().any(|known| {
            known.module == tuple.module
                && known.request == tuple.request
                && known.rv == tuple.rv
                && known.result == tuple.result
                && known.inventory_matches == tuple.inventory_matches
                && known.authority == tuple.authority
        }) || selections.len() < MAX_LIVE_SELECTION_TUPLES
    }

    pub(in crate::discovery::engine) fn can_record_selection_claim(
        &self,
        tuple: &LiveSelectionTuple,
    ) -> bool {
        self.can_record_selection(&LiveSelectionTuple {
            authority: SelectionAuthority::SelectionCountOnly,
            ..tuple.clone()
        })
    }

    pub(in crate::discovery::engine) fn begin_stage(&mut self) -> Result<()> {
        if self.staged.is_some() {
            bail!("capture-fact transaction is already active");
        }
        self.staged = Some(self.history.clone());
        self.staged_omissions = Some(self.pin_omission_windows.clone());
        Ok(())
    }

    pub(in crate::discovery::engine) fn commit_stage(&mut self) -> Result<()> {
        self.history = self
            .staged
            .take()
            .ok_or_else(|| anyhow!("capture-fact transaction is not active"))?;
        self.staged_omissions = None;
        Ok(())
    }

    pub(in crate::discovery::engine) fn rollback_stage(&mut self) {
        self.staged = None;
        // Windows ride the same transaction as their skips: a failed
        // attempt's windows vanish with its staged history, and any
        // rejoin or loss-latch observation its staged merges made is
        // voided with them. Restore files fresh windows after this.
        if let Some(saved) = self.staged_omissions.clone() {
            self.pin_omission_windows = saved;
        }
    }

    pub(in crate::discovery::engine) fn visible_history(&self) -> &CaptureHistory {
        self.staged.as_ref().unwrap_or(&self.history)
    }

    pub(in crate::discovery::engine) fn visible_history_mut(&mut self) -> &mut CaptureHistory {
        self.staged.as_mut().unwrap_or(&mut self.history)
    }

    pub(in crate::discovery::engine) fn replace_visible_history(
        &mut self,
        history: CaptureHistory,
    ) {
        if self.staged.is_some() {
            self.staged = Some(history);
        } else {
            self.history = history;
        }
    }

    /// Retains only the finite, address-free selection tuple. Returns true
    /// when either the tuple or its exact alias set exceeded the capture bound.
    pub(in crate::discovery::engine) fn record_selection(
        &mut self,
        tuple: LiveSelectionTuple,
        matches_truncated: bool,
    ) -> bool {
        record_selection_in(self.visible_history_mut(), tuple, matches_truncated)
    }

    /// What a selection returned was refused: the published selection is
    /// incomplete, and says so.
    pub(in crate::discovery::engine) fn record_refused_selection(&mut self, reason: &str) {
        let history = self.visible_history_mut();
        history.selection_truncated = true;
        insert_selection_loss(history, reason);
    }

    pub(in crate::discovery::engine) fn record_selection_loss(&mut self, reason: &str) {
        insert_selection_loss(self.visible_history_mut(), reason);
    }

    /// Observes heals for open omission windows against committed
    /// plan and pins: records the first post-omission pinning of each
    /// baseline identity (file-bound timing match: any pin whose full
    /// opened identity equals the baseline, under whatever object id a
    /// remint or rebuild minted — numeric ids are never consulted, so
    /// id reuse cannot settle a window), refreshes the last-seen entry
    /// set while the row is still planned, latches any loss-surface
    /// drift, and latches any module re-key. Runs at live commits
    /// (`finalize_candidate`, after the canonical swap), projection
    /// merges over committed state, and once more at settle, so the
    /// final committed state is always observed. Never at candidate
    /// construction (the candidate store is uncommitted: refused,
    /// deferred or trial candidates must leave no positive proof),
    /// initial build (no window can predate the first merge), or start
    /// rollback (the restored state is previously-swept state, and
    /// failed-attempt windows are voided by the rollback itself).
    pub(in crate::discovery::engine) fn observe_pin_rejoins(
        &mut self,
        plan: &plan::AttachPlan,
        pinned: &PinnedObjects,
    ) {
        if self.pin_omission_windows.is_empty() {
            return;
        }
        let now = crate::attach::monotonic_ns().unwrap_or(0);
        // Direct field read (not `visible_history()`): disjoint from the
        // windows below, so both borrows coexist.
        let history = self.staged.as_ref().unwrap_or(&self.history);
        for window in &mut self.pin_omission_windows {
            if let Some(module) = plan
                .modules
                .iter()
                .find(|module| module.id == window.provenance.module_id)
            {
                let entries_now: BTreeSet<(String, String)> = module
                    .skipped
                    .iter()
                    .map(|skip| (skip.subject.clone(), skip.reason.clone()))
                    .collect();
                if entries_now != window.entries_skipped {
                    window.loss_moved = true;
                }
                window.last_seen_entries_skipped = entries_now;
                #[expect(
                    clippy::disallowed_fields,
                    reason = "another number only keeps the row"
                )]
                if window.provenance.key.is_some_and(|key| module.key != key) {
                    window.key_stable = false;
                }
            }
            // Sticky surfaces are always observable (retirement cannot
            // withdraw them): any drift from the filing snapshot latches.
            let skips_now: BTreeMap<DecodedOccurrence, Skipped> = history
                .skips
                .iter()
                .filter(|(occurrence, _)| occurrence.module() == window.provenance.module_id)
                .map(|(occurrence, skip)| (occurrence.clone(), skip.clone()))
                .collect();
            if skips_now != window.history_skips {
                window.loss_moved = true;
            }
            if history.refusals.get(&window.provenance.module_id) != window.refusal.as_ref() {
                window.loss_moved = true;
            }
            if history.lowerings.get(&window.provenance.module_id) != window.lowering.as_ref() {
                window.loss_moved = true;
            }
            match &window.baseline {
                OmissionBaseline::Unprovable => {}
                OmissionBaseline::Identity(identity) => {
                    let (rejoin, diverged) = observe_baseline_identity(pinned, identity, now);
                    if window.rejoined.is_none() {
                        window.rejoined = rejoin;
                    }
                    window.identity_diverged |= diverged;
                }
                OmissionBaseline::DroppedSlot { slot, module } => {
                    let (rejoin, diverged) = observe_baseline_identity(pinned, slot, now);
                    if window.rejoined.is_none() {
                        window.rejoined = rejoin;
                    }
                    window.identity_diverged |= diverged;
                    let (module_rejoin, module_diverged) =
                        observe_baseline_identity(pinned, module, now);
                    if window.module_rejoined.is_none() {
                        window.module_rejoined = module_rejoin;
                    }
                    window.identity_diverged |= module_diverged;
                }
            }
        }
    }
}
