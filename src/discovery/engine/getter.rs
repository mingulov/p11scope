//! SPDX-License-Identifier: GPL-3.0-or-later
//! SPDX-FileCopyrightText: 2026 Denis Mingulov <denis@mingulov.com>
//! split-from: src/discovery/engine.rs
use super::*;

pub(super) use self::getter_helpers::*;

mod export_sites;
mod getter_helpers;
mod manifest_getters;
pub(crate) mod prefault;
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
            self.getter.loader_context_gap_unsettled.insert(subject);
            return;
        };
        if !self.getter.loader_context_gap_views.iter().any(|owed| {
            owed.view == view
                && owed.admission.same_allocation(&admission)
                && owed.cause == cause
                && owed.subject == subject
        }) {
            self.getter
                .loader_context_gap_views
                .push(LoaderContextGapOwed {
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
        self.getter.loader_context_gap_views.retain(|owed| {
            if owed.view == id {
                folded.push(owed.subject);
                false
            } else {
                true
            }
        });
        self.getter.loader_context_gap_unsettled.extend(folded);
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
        self.getter.loader_context_gap_views.retain(|owed| {
            let retained = views.iter().any(|view| {
                view.id() == owed.view && view.view_admission().same_allocation(&owed.admission)
            });
            if !retained {
                departed.push(owed.subject);
            }
            retained
        });
        self.getter.loader_context_gap_unsettled.extend(departed);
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
            if self.getter.loader_context_gap_unsettled.contains(&subject)
                || self
                    .getter.loader_context_gap_views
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
        use scopekit_elf::SymbolFact;

        let view = ProcessView::open(ProcessViewId(0), pid).expect("a live process view");
        let view_id = view.id();
        let mut engine = Self::empty();
        engine.scope = Scope::Pid(pid);
        engine.views.push(view);
        engine.view_ids.next_view_id = 1;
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
            .retire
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

pub(super) struct GetterState {
    /// Views whose export/getter attach filed the no-unique-loader-context
    /// row and whose context has not attached since. Each entry carries
    /// the typed filing cause: a transient missing context settles when
    /// the view later attaches under a unique context (the row announced
    /// a retry that landed; the withdrawal keeps a typed late-attach
    /// row for the unhooked window), while an ambiguity never settles.
    /// Keyed by allocation like the quantum deferrals, so a reused id
    /// never settles another view's row.
    pub(super) loader_context_gap_views: Vec<LoaderContextGapOwed>,
    /// Subjects with a filed view that left before its context attached:
    /// their rows can never settle, so they stand for the rest of the
    /// capture. Departed entries fold here at release, which keeps the
    /// owed list bounded by the retained views.
    pub(super) loader_context_gap_unsettled: BTreeSet<LoaderContextGapSubject>,
    /// Attach owners for manifest-located getter hooks in views that have
    /// no armable loader context (statically linked programs). Each view
    /// gets one id, detached when the view retires.
    pub(super) view_getter_contexts: BTreeMap<ProcessViewId, LoaderContextId>,
    pub(super) next_view_getter_context: u16,
    /// Manifest getter contexts of views released before their hooks were
    /// detached; the next pass with a Session detaches them. Cleared from
    /// `view_getter_contexts` at release, so a reused view id never
    /// inherits an old owner.
    pub(super) orphaned_getter_contexts: Vec<LoaderContextId>,
    /// Views whose manifest getter sites are settled since their last scan
    /// (all mapped getters hooked, or none mapped): skipped until a rescan,
    /// retirement or release, so a tick reads no maps for them.
    pub(super) getter_sites_settled: BTreeSet<ProcessViewId>,
    /// Dynamically linked views a manifest getter needs a loader context
    /// in: exempt from ownership-gated arming (`loader_arming_gated`)
    /// until released, so the next scan arms them.
    pub(super) getter_loader_views: BTreeSet<ProcessViewId>,
    /// Views present when the capture started (the owned `run` child
    /// excepted): a table such a process fetched before then gives no
    /// getter return to read.
    pub(super) startup_views: BTreeSet<ProcessViewId>,
    /// Startup views whose manifest getter hooks attached and have not
    /// returned since. One still here when it retires, or at capture end,
    /// is named (`GETTER_NO_RETURN`): calls through a table it fetched
    /// before the capture were not seen.
    pub(super) getter_unreturned: BTreeSet<ProcessViewId>,
    /// Views whose loader record scan mapped new objects while a getter
    /// manifest is accepted: the next tick runs their getter pass without
    /// a rescan (a refresh would retire the loader context the record
    /// belongs to, with its deferred scans).
    pub(super) getter_pass_owed: BTreeSet<ProcessViewId>,
    /// The deduplicated bound-context set behind `loader_discovery`'s
    /// strategy/timing/capture counts (design §9.2). Keyed by the exact
    /// internal `{process generation, bound identity state, load kind}` — so
    /// one context contributes exactly once no matter how many records it
    /// produces, while initial-set and ordinary contexts stay partitioned.
    /// All identity stays out: only the classification is kept, and it is all
    /// that can be rendered.
    pub(super) loader_contexts:
        BTreeMap<(ProcessViewId, LoaderAggregateKey, bool), LoaderContextClass>,
    /// Test-only stride ledger: budgeted units spent by
    /// `stamp_skipped_arm_marks` (one per pidfd-pinned candidate, five
    /// per fallback-pinned candidate). Twins assert exact spend around
    /// `GRAPH_STRIDE`; `generation_probe_test` counts issued probes.
    #[cfg(test)]
    pub(super) stamp_units_spent_for_test: u64,
    /// Test-only stride override for stamp passes: `None` spends the
    /// production `GRAPH_STRIDE`. Lets the deferral twins force
    /// mid-pass exhaustion with two views instead of sixty-five.
    #[cfg(test)]
    pub(super) stamp_stride_for_test: Option<usize>,
    /// Views presented to a loader arm, in presentation order of the
    /// last run: `arm_initial_views` clears and fills this (including
    /// arms that failed — presentation, not success), the owned
    /// prearm path records its child, and the tick arm loop records
    /// every position it presents (including nested ticks serviced
    /// during startup). `attach_initial_exports` stamps only views
    /// outside it. Generation-scoped, not ID-scoped: release removes
    /// the retired ID so a newcomer admitted under a recycled ID
    /// cannot inherit its attempted mark. Never inferred, never
    /// guessed: empty means no arm phase presented anything (direct
    /// attach calls keep prior behavior).
    pub(super) startup_arms_attempted: BTreeSet<ProcessViewId>,
}
