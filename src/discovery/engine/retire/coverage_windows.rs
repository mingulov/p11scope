//! SPDX-License-Identifier: GPL-3.0-or-later
//! SPDX-FileCopyrightText: 2026 Denis Mingulov <denis@mingulov.com>
//! split-from: src/discovery/engine/retire.rs

use super::*;

/// What newcomer isolation decided for one failing pass.
pub(in crate::discovery::engine) struct NewcomerIsolation {
    pub(in crate::discovery::engine) candidate: LiveCandidate,
    pub(in crate::discovery::engine) held: BTreeSet<u32>,
    pub(in crate::discovery::engine) deferred: BTreeSet<u32>,
}

/// The live attached cover a global detach is about to retire: one entry
/// per session-proven attached committed slot (original index, endpoint
/// key and module ids), the proposed replacement attempts kept separately
/// by original index, plus the detach-decision instant. Keys and module
/// ids always read from the committed plan: a same-index rebuild can reuse
/// the endpoint with a different stable module id, and the window must
/// attribute to the retired owner, not the proposal. Each open point
/// aggregates the entries its outcome covers (pending: all; early: minus
/// the planned new keys and the replace attempts; follow-up: only the
/// original endpoints whose replace attempt stranded), so no endpoint
/// files twice within one apply.
pub(in crate::discovery::engine) struct CoverageRetireSnapshot {
    pub(in crate::discovery::engine) attached: Vec<RetireEntry>,
    pub(in crate::discovery::engine) replace_attempts: BTreeSet<u32>,
    pub(in crate::discovery::engine) start_ns: u64,
    /// Modules whose every retiring mapper provably exited (the
    /// conservative replay's exit proof); empty without one.
    pub(in crate::discovery::engine) exit_proven: BTreeSet<plan::ModuleId>,
    /// Modules a scan the candidate keeps still maps: a mapper remains.
    pub(in crate::discovery::engine) remaining: BTreeSet<plan::ModuleId>,
}

impl CoverageRetireSnapshot {
    /// The original endpoints the caller's outcome covers.
    pub(in crate::discovery::engine) fn cover(
        &self,
        mut keep: impl FnMut(u32, &plan::AttachKey) -> bool,
    ) -> impl Iterator<Item = &RetireEntry> {
        self.attached
            .iter()
            .filter(move |entry| keep(entry.index, &entry.key))
    }

    /// A retire loses nothing only when every module of the endpoint
    /// had all its retiring mappers proven exited and the candidate
    /// keeps no mapper of it: no process can call into it until a
    /// mapper is seen again.
    pub(in crate::discovery::engine) fn zero_mapper_proven(&self, entry: &RetireEntry) -> bool {
        !entry.modules.is_empty()
            && entry
                .modules
                .iter()
                .all(|module| self.exit_proven.contains(module) && !self.remaining.contains(module))
    }
}

impl Engine {
    /// Distinct live attached counting endpoints retired mid-capture
    /// with possible loss (scope, never a missed-call count): repeated
    /// retire/re-attach cycles of one endpoint count it once, and a
    /// parked zero-mapper retire counts nothing until it is promoted.
    pub(crate) fn coverage_retired_slots(&self) -> u64 {
        self.retire.coverage_retire.retired_slots()
    }

    #[cfg(test)]
    pub(crate) fn coverage_retire_windows(
        &self,
    ) -> Vec<crate::discovery::coverage_retire::CoverageRetireWindowView> {
        self.retire.coverage_retire.views()
    }

    #[cfg(test)]
    pub(crate) fn coverage_retire_parked(&self) -> BTreeSet<plan::ModuleId> {
        self.retire.coverage_retire.parked_modules()
    }

    /// Snapshot the live attached cover `selected` is about to detach:
    /// one entry per session-proven attached committed slot, pairing the
    /// original index with the committed endpoint key and module ids.
    /// Attached means a retained attach-complete stamp, so retiring
    /// plan-active cover that never attached (a rejected key's slots, a
    /// conservative replay of an unattached plan) snapshots nothing and
    /// files no phantom window. Keys and module ids read from the
    /// committed plan by original index, never from the proposed
    /// replacements: a same-index rebuild can reuse the endpoint with a
    /// different stable module id. The proposed replacements ride
    /// separately as attempts by original index; each open point matches
    /// their outcomes to the original endpoints. The snapshot judges no
    /// reattach exclusion itself: the same-apply reattach is judged on
    /// outcome at each open point (early, pending, post-replace
    /// follow-up), since a planned reattach can still fail or void.
    /// `None` when the retire is not live-global (the ended arm, or an
    /// owned arm composed with same-apply reattach), on empty cover, no
    /// proven attach, or an unreadable clock. Call before any arm mutates
    /// the plan; the caller opens it once the detach commits.
    pub(in crate::discovery::engine) fn coverage_retire_snapshot(
        &self,
        session: &dyn EngineSession,
        candidate: &LiveCandidate,
        selected: &[plan::Slot],
        live_global: bool,
        start_ns: Option<u64>,
        exit_proven: Option<&BTreeSet<plan::ModuleId>>,
    ) -> Option<CoverageRetireSnapshot> {
        if !live_global {
            return None;
        }
        let start_ns = start_ns?;
        let mut seen = BTreeSet::new();
        let mut attached = Vec::new();
        for slot in selected {
            if !seen.insert(slot.index) {
                continue;
            }
            let Some(committed) = self.plan.slots.get(slot.index as usize) else {
                continue;
            };
            if !self.plan.is_active(committed.index) {
                continue;
            }
            if session.slot_attached_at(committed.index).is_none() {
                continue;
            }
            let endpoint = match self.pinned.owned_timing_key(committed.object) {
                Some(object) => crate::discovery::coverage_retire::RetiredEndpoint::Keyed {
                    object,
                    file_offset: committed.file_offset,
                },
                None => crate::discovery::coverage_retire::RetiredEndpoint::Pinned {
                    object: committed.object,
                    file_offset: committed.file_offset,
                },
            };
            attached.push(RetireEntry {
                index: committed.index,
                key: plan::AttachKey::of(committed),
                modules: committed.module_ids.iter().copied().collect(),
                endpoint,
            });
        }
        if attached.is_empty() {
            return None;
        }
        let replace_attempts = candidate
            .delta
            .replace
            .iter()
            .map(|slot| slot.index)
            .collect();
        Some(CoverageRetireSnapshot {
            attached,
            replace_attempts,
            start_ns,
            exit_proven: exit_proven.cloned().unwrap_or_default(),
            remaining: {
                // A mapper remains only where a scan the candidate keeps
                // maps the object. A plan listing alone (a manifest-held
                // object whose last mapper exited) is no mapper.
                let mapped: BTreeSet<PinnedObjectId> = candidate
                    .modules
                    .iter()
                    .map(|module| module.object)
                    .collect();
                candidate
                    .plan
                    .modules
                    .iter()
                    .filter(|module| mapped.contains(&module.object))
                    .map(|module| module.id)
                    .collect()
            },
        })
    }

    /// File the retired endpoints one open point covers. A proof-backed
    /// zero-mapper endpoint parks (no window, no row, no count: no
    /// process can call into it); every other endpoint opens its
    /// modules' lossy windows and files the paired finite gap row.
    /// Empty cover files nothing; `mark_partial` dedupes the row when the
    /// early and follow-up opens of one apply both fire.
    pub(in crate::discovery::engine) fn file_coverage_retire<'a>(
        &mut self,
        snapshot: &'a CoverageRetireSnapshot,
        entries: impl Iterator<Item = &'a RetireEntry>,
    ) {
        let mut lossy = false;
        for entry in entries {
            if entry.modules.is_empty() {
                continue;
            }
            if snapshot.zero_mapper_proven(entry) {
                self.retire.coverage_retire.park(
                    &entry.modules,
                    entry.endpoint.clone(),
                    snapshot.start_ns,
                );
            } else {
                self.retire.coverage_retire.open(
                    &entry.modules,
                    entry.endpoint.clone(),
                    snapshot.start_ns,
                );
                lossy = true;
            }
        }
        if lossy {
            self.mark_coverage_retired();
        }
    }

    pub(in crate::discovery::engine) fn mark_coverage_retired(&mut self) {
        self.mark_partial(
            crate::render::COVERAGE_RETIRED_SUBJECT,
            crate::render::COVERAGE_RETIRED_REASON,
        );
    }

    /// A parked zero-mapper retire whose module is mapped again turns
    /// into a lossy window from its detach instant, so the new mapper's
    /// calls before the re-attach are disclosed. Mapped again means the
    /// committed plan lists the module and a committed scan of a live
    /// tracked view maps its object; the exited views a pending retire
    /// has not yet dropped never count. Returns whether any parked
    /// retire was promoted.
    pub(in crate::discovery::engine) fn promote_remapped_coverage_retires(&mut self) -> bool {
        if !self.retire.coverage_retire.has_parked() {
            return false;
        }
        let parked = self.retire.coverage_retire.parked_ids();
        let listed: Vec<(plan::ModuleId, PinnedObjectId)> = self
            .plan
            .modules
            .iter()
            .filter(|module| parked.contains(&module.id))
            .map(|module| (module.id, module.object))
            .collect();
        if listed.is_empty() {
            return false;
        }
        let live_views: BTreeSet<ProcessViewId> = self.views.iter().map(ProcessView::id).collect();
        let live_objects: BTreeSet<PinnedObjectId> = self
            .modules
            .iter()
            .filter(|module| live_views.contains(&module.scanned.view))
            .map(|module| module.object)
            .collect();
        let mapped: BTreeSet<plan::ModuleId> = listed
            .into_iter()
            .filter(|(_, object)| live_objects.contains(object))
            .map(|(id, _)| id)
            .collect();
        if self
            .retire
            .coverage_retire
            .promote_seen(|module| mapped.contains(&module))
            == 0
        {
            return false;
        }
        self.mark_coverage_retired();
        true
    }

    /// Close the open coverage-retire window of every module with live
    /// cover again (any plan slot of the module active). Windows are per
    /// module, so a partial revival closes only the revived module's
    /// window: the still-dark modules' records keep theirs open, never
    /// silently un-disclosing their tail loss. Runs at the end of every
    /// apply that reaches it; a window opened earlier in the same apply
    /// closes here when its module kept a plan-active slot — the
    /// partial-module retire, or a same-module mixed retire whose
    /// sibling re-attached. The slot count still forces PARTIAL, so only
    /// the window tail (never the disclosure) is cut. An unreadable
    /// clock leaves windows open (fail closed: the projection reads them
    /// open-ended instead of fabricating an end).
    pub(in crate::discovery::engine) fn close_revived_coverage_windows(&mut self) {
        if !self.retire.coverage_retire.has_open() {
            return;
        }
        let Some(now) = crate::attach::monotonic_ns() else {
            return;
        };
        let active: BTreeSet<plan::ModuleId> = self
            .plan
            .slots
            .iter()
            .filter(|slot| self.plan.is_active(slot.index))
            .flat_map(|slot| slot.module_ids.iter().copied())
            .collect();
        self.retire.coverage_retire.close_revived(&active, now);
    }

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
        self.retire.pending_rejected_keys = saved_keys.clone();
        self.retire.pending_superseded_keys = saved_superseded.clone();
        self.newcomer.force_full_candidate = true;
        let baseline = self.inventory_candidate(removed, refreshed, &[], skipped.clone(), declined);
        self.newcomer.force_full_candidate = false;
        let baseline = baseline.ok()?;
        let baseline_keys = self.retire.pending_rejected_keys.clone();
        let baseline_superseded = self.retire.pending_superseded_keys.clone();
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
            self.retire.pending_rejected_keys = baseline_keys;
            self.retire.pending_superseded_keys = baseline_superseded;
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
            self.retire.pending_rejected_keys = baseline_keys;
            self.retire.pending_superseded_keys = baseline_superseded;
            baseline
        } else {
            self.retire.pending_rejected_keys = saved_keys;
            self.retire.pending_superseded_keys = saved_superseded;
            self.inventory_candidate(removed, refreshed, new_views, skipped.clone(), declined)
                .ok()?
        };
        Some(NewcomerIsolation {
            candidate,
            held,
            deferred,
        })
    }
}
