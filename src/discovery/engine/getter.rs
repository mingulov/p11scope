//! SPDX-License-Identifier: GPL-3.0-or-later
//! SPDX-FileCopyrightText: 2026 Denis Mingulov <denis@mingulov.com>
//! split-from: src/discovery/engine.rs
use super::*;

pub(super) use self::getter_helpers::*;

mod export_sites;
mod getter_helpers;
mod manifest_getters;
pub(crate) mod prefault;
pub(crate) mod skipped_exports;
pub(crate) use skipped_exports::SkipOrigin;
impl Engine {
    /// Records that `view`'s attach filed a no-unique-loader-context row,
    /// with the typed cause and the owning subject. A view no retained
    /// allocation backs can never settle, exactly like a quantum deferral.
    pub(super) fn note_loader_context_gap(
        &mut self,
        view: ProcessViewId,
        cause: LoaderContextGapCause,
        subject: LoaderContextGapSubject,
    ) {
        let admission = self
            .views
            .iter()
            .find(|candidate| candidate.id() == view)
            .map(ProcessView::view_admission);
        let Some(admission) = admission else {
            self.loader_context_gap_unsettled.insert(subject);
            return;
        };
        if !self.loader_context_gap_views.iter().any(|owed| {
            owed.view == view
                && owed.admission.same_allocation(&admission)
                && owed.cause == cause
                && owed.subject == subject
        }) {
            self.loader_context_gap_views.push(LoaderContextGapOwed {
                view,
                admission,
                cause,
                subject,
            });
        }
    }

    /// Folds a released view's owed filings into the per-subject unsettled
    /// set: a filed view that left can never settle, so its rows stand.
    /// Id-only match is safe at release: no recycled allocation with this
    /// id can hold entries yet, and the entries leave before the id does.
    pub(super) fn release_loader_context_gaps(&mut self, id: ProcessViewId) {
        let mut folded = Vec::new();
        self.loader_context_gap_views.retain(|owed| {
            if owed.view == id {
                folded.push(owed.subject);
                false
            } else {
                true
            }
        });
        self.loader_context_gap_unsettled.extend(folded);
    }

    /// Capture end: each subject's row is withdrawn only when every view
    /// that filed it for a transient missing context later attached
    /// under a unique context (the row announced a retry that landed).
    /// The withdrawal keeps a typed late-attach row: hooks that attach
    /// late miss the calls made before them, and no timing record spans
    /// that unhooked window (causal timing completes without a first
    /// observation for scan-driven attaches, so the late attach would
    /// otherwise vanish with the row). Ambiguity filings,
    /// still-unattached views, and departed views keep their subject's
    /// row; subjects settle independently. A subject that never filed
    /// keeps nothing: the keep-row files only with a withdrawn row, so
    /// a second settle files nothing more.
    pub(super) fn withdraw_landed_loader_context_gaps(&mut self) {
        let views = &self.views;
        let mut departed = Vec::new();
        self.loader_context_gap_views.retain(|owed| {
            let retained = views.iter().any(|view| {
                view.id() == owed.view && view.view_admission().same_allocation(&owed.admission)
            });
            if !retained {
                departed.push(owed.subject);
            }
            retained
        });
        self.loader_context_gap_unsettled.extend(departed);
        for (subject, record, landed) in [
            (
                LoaderContextGapSubject::Export,
                Skipped {
                    subject: "live export hook".into(),
                    reason: "a refreshed provider had no unique attached loader context".into(),
                },
                Skipped {
                    subject: "live export hook".into(),
                    reason: "a refreshed provider attached late under its loader context; calls made before the attach were not counted".into(),
                },
            ),
            (
                LoaderContextGapSubject::ManifestGetter,
                Skipped {
                    subject: "live manifest getter hook".into(),
                    reason: "a manifest getter's process had no unique attached loader context"
                        .into(),
                },
                Skipped {
                    subject: "live manifest getter hook".into(),
                    reason: "a manifest getter's process attached late under its loader context; calls made before the attach were not counted".into(),
                },
            ),
        ] {
            if self.loader_context_gap_unsettled.contains(&subject)
                || self
                    .loader_context_gap_views
                    .iter()
                    .any(|owed| owed.subject == subject)
            {
                continue;
            }
            let filed = self.counters.object_skips.contains(&record)
                || self.plan.skipped.contains(&record)
                || self
                    .capture_facts
                    .visible_history()
                    .losses
                    .contains_key(&scan_gap_key(&record));
            self.counters.object_skips.retain(|skip| *skip != record);
            self.plan.skipped.retain(|skip| *skip != record);
            for input in self.scan_inputs.values_mut() {
                input.counters.object_skips.retain(|skip| *skip != record);
            }
            self.capture_facts
                .visible_history_mut()
                .losses
                .remove(&scan_gap_key(&record));
            if !filed {
                continue;
            }
            // The retry landed late: disclose the unhooked window it
            // left. Filed directly into the live stores (settle runs
            // after the last fold, so no later merge carries it) and
            // deduplicated, like `mark_partial`.
            attribution::note(&landed);
            if !self.counters.object_skips.contains(&landed) {
                self.counters.object_skips.push(landed.clone());
            }
            if !self.plan.skipped.contains(&landed) {
                self.plan.skipped.push(landed.clone());
            }
            self.capture_facts
                .visible_history_mut()
                .losses
                .entry(scan_gap_key(&landed))
                .or_insert(landed);
        }
    }
}

#[cfg(test)]
impl Engine {
    /// One retained live view for `pid` plus one attached loader context whose
    /// view is already queued for retirement, i.e. the state a terminal drain
    /// starts from.
    pub(crate) fn retiring_loader_context(pid: u32) -> (Self, LoaderContextId) {
        use p11scope_manifest::elf::SymbolFact;

        let view = ProcessView::open(ProcessViewId(0), pid).expect("a live process view");
        let view_id = view.id();
        let mut engine = Self::empty();
        engine.scope = Scope::Pid(pid);
        engine.views.push(view);
        engine.next_view_id = 1;
        let prepared = engine
            .loader_registry
            .preflight(LoaderContextSpec {
                view: view_id,
                loader: PinnedObjectId(9),
                mapping: None,
                hook: SymbolFact {
                    virtual_address: 0x2100,
                    file_offset: 0x2100,
                },
                state_address: None,
            })
            .expect("a preflighted loader context");
        let context = engine
            .loader_registry
            .prepare(prepared)
            .expect("a prepared loader context");
        engine
            .loader_registry
            .mark_attached(context)
            .expect("an attached loader context");
        engine
            .retirement_intents
            .insert(view_id, RetirementCause::ExecRefresh);
        (engine, context)
    }

    pub(crate) fn tombstone_loader_context_for_test(&mut self, owner: LoaderContextId) {
        self.loader_registry.tombstone(owner).unwrap();
    }
}

impl Ord for LoaderAggregateKey {
    fn cmp(&self, other: &Self) -> std::cmp::Ordering {
        use std::cmp::Ordering;

        match (self, other) {
            (Self::Unbound, Self::Unbound) => Ordering::Equal,
            (Self::Unbound, _) => Ordering::Less,
            (_, Self::Unbound) => Ordering::Greater,
            (Self::Bound(left), Self::Bound(right)) => left.cmp(right),
            (Self::Bound(_), Self::BoundUnkeyed(_)) => Ordering::Less,
            (Self::BoundUnkeyed(_), Self::Bound(_)) => Ordering::Greater,
            (Self::BoundUnkeyed(left), Self::BoundUnkeyed(right)) => left.get().cmp(&right.get()),
        }
    }
}

impl PartialOrd for LoaderAggregateKey {
    fn partial_cmp(&self, other: &Self) -> Option<std::cmp::Ordering> {
        Some(self.cmp(other))
    }
}
