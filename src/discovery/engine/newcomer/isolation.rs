//! SPDX-License-Identifier: GPL-3.0-or-later
//! SPDX-FileCopyrightText: 2026 Denis Mingulov <denis@mingulov.com>
//! split-from: src/discovery/engine/newcomer.rs
//! Newcomers whose own data breaks a candidate are held back alone.

use super::*;

/// What newcomer isolation decided for one failing pass.
pub(in crate::discovery::engine) struct NewcomerIsolation {
    pub(in crate::discovery::engine) candidate: LiveCandidate,
    pub(in crate::discovery::engine) held: BTreeSet<u32>,
    pub(in crate::discovery::engine) deferred: BTreeSet<u32>,
}

impl Engine {
    /// Per-process degradation for a failed first tick candidate: when the
    /// pass builds without this tick's newcomers (as a full rebuild, never
    /// the unchanged-tick fast path, so the baseline and the trials take
    /// the same path), each newcomer is tried alone, and every newcomer
    /// whose own data breaks the candidate is held back (released,
    /// counted, one named gap) while the pass commits the rest. Trials
    /// are charged to the pass time budget: at least one runs, then
    /// untried newcomers are deferred under the pending-newcomer gap.
    /// `saved_keys` is the pending rejected-key set from before the first
    /// build, restored so trial builds never leak rejections;
    /// `saved_superseded` is the pending superseded-key set likewise.
    /// Returns `None` when the failure is not attributable to single
    /// newcomers (the caller drops the pass as before). Runs only on
    /// the failure path.
    #[allow(clippy::too_many_arguments)]
    pub(in crate::discovery::engine) fn isolate_broken_newcomers(
        &mut self,
        removed: &BTreeSet<ProcessViewId>,
        refreshed: &[(ProcessViewId, Vec<ScannedModule>, PinnedObjects)],
        new_views: &mut Vec<InventoryNewView>,
        skipped: &mut Vec<Skipped>,
        declined: &BTreeSet<ProcessViewId>,
        saved_keys: BTreeSet<ObjectKey>,
        saved_superseded: BTreeSet<ObjectKey>,
        tick_now: &mut TickClock<'_>,
    ) -> Option<NewcomerIsolation> {
        if new_views.is_empty() {
            return None;
        }
        self.retire
            .restore_keys(saved_keys.clone(), saved_superseded.clone());
        self.newcomer.force_full_candidate = true;
        let baseline = self.inventory_candidate(removed, refreshed, &[], skipped.clone(), declined);
        self.newcomer.force_full_candidate = false;
        let baseline = baseline.ok()?;
        let baseline_keys = self.retire.rejected_keys().clone();
        let baseline_superseded = self.retire.superseded_keys().clone();
        let mut broken = Vec::new();
        let mut tried = 0;
        for index in 0..new_views.len() {
            if index > 0 && self.isolation_budget_spent(index, &mut *tick_now) {
                break;
            }
            tried += 1;
            if self
                .inventory_candidate(
                    removed,
                    refreshed,
                    &new_views[index..=index],
                    skipped.clone(),
                    declined,
                )
                .is_err()
            {
                broken.push(index);
            }
        }
        if broken.is_empty() && tried == new_views.len() {
            // The caller drops the pass: keep the baseline's fail-closed
            // rejections for refreshed views queued, as the failed first
            // build had them, without any trial's.
            self.retire.restore_keys(baseline_keys, baseline_superseded);
            return None;
        }
        let pass = self.newcomer.inventory_passes;
        let mut held = BTreeSet::new();
        let mut released = Vec::with_capacity(new_views.len() - tried + broken.len());
        let untried = new_views.split_off(tried);
        let deferred: BTreeSet<u32> = untried.iter().map(|(view, _, _)| view.pid()).collect();
        released.extend(untried);
        for index in broken.into_iter().rev() {
            let entry = new_views.remove(index);
            let pid = entry.0.pid();
            held.insert(pid);
            let start_time = entry.0.start_time();
            let hold = self.newcomer.held_back.entry(pid).or_insert(HeldBack {
                strikes: 0,
                retry_pass: 0,
                start_time,
            });
            if hold.strikes == 0 {
                self.newcomer.held_back_total = self.newcomer.held_back_total.saturating_add(1);
            }
            hold.strikes = hold.strikes.saturating_add(1);
            hold.start_time = start_time;
            hold.retry_pass =
                pass.saturating_add(HELD_BACK_RETRY_BASE_PASSES << (hold.strikes - 1).min(6));
            released.push(entry);
        }
        self.release_unadmitted_views(released);
        if !held.is_empty() {
            self.mark_partial(HELD_BACK_SUBJECT, HELD_BACK_REASON);
        }
        if !deferred.is_empty() {
            skipped.push(
                skip_dedup::DeferralReason::NewcomerIsolation {
                    pending: tried + deferred.len(),
                    admitted: new_views.len(),
                    limit: self.scheduler.max_new_views_per_tick(),
                }
                .skipped("live discovery tick"),
            );
        }
        let candidate = if new_views.is_empty() && deferred.is_empty() {
            // Every newcomer was broken: the baseline is the final candidate.
            self.retire.restore_keys(baseline_keys, baseline_superseded);
            baseline
        } else {
            self.retire.restore_keys(saved_keys, saved_superseded);
            self.inventory_candidate(removed, refreshed, new_views, skipped.clone(), declined)
                .ok()?
        };
        Some(NewcomerIsolation {
            candidate,
            held,
            deferred,
        })
    }

    /// Whether newcomer isolation must stop before trial `index`: the
    /// pass's deep-scan time budget is spent.
    pub(in crate::discovery::engine) fn isolation_budget_spent(
        &self,
        index: usize,
        tick_now: &mut TickClock<'_>,
    ) -> bool {
        #[cfg(test)]
        if let Some(budget) = self.newcomer.isolation_trial_budget_for_test {
            return index >= budget;
        }
        let _ = index;
        self.scheduler.tick_expired(tick_now())
    }
}
