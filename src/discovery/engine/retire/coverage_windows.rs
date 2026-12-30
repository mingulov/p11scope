//! SPDX-License-Identifier: GPL-3.0-or-later
//! SPDX-FileCopyrightText: 2026 Denis Mingulov
//! split-from: src/discovery/engine/retire.rs

use super::*;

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
            let Some(committed) = self.publish.plan().slots.get(slot.index as usize) else {
                continue;
            };
            if !self.publish.plan().is_active(committed.index) {
                continue;
            }
            if session.slot_attached_at(committed.index).is_none() {
                continue;
            }
            let endpoint = match self.publish.pinned().owned_timing_key(committed.object) {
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
                    .filter(|module| module.scanned.user().is_some())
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
            crate::report_reasons::COVERAGE_RETIRED_REASON,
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
            .publish
            .plan()
            .modules
            .iter()
            .filter(|module| parked.contains(&module.id))
            .map(|module| (module.id, module.object))
            .collect();
        if listed.is_empty() {
            return false;
        }
        let live_views: BTreeSet<ProcessViewId> = self
            .view_table
            .views()
            .iter()
            .map(ProcessView::id)
            .collect();
        let live_objects: BTreeSet<PinnedObjectId> = self
            .publish
            .modules()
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
        let mut active: BTreeSet<plan::ModuleId> = self
            .publish
            .plan()
            .slots
            .iter()
            .filter(|slot| self.publish.plan().is_active(slot.index))
            .flat_map(|slot| slot.module_ids.iter().copied())
            .collect();
        active.append(&mut self.modules_read_again());
        self.retire.coverage_retire.close_revived(&active, now);
    }
}
