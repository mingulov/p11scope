//! SPDX-License-Identifier: GPL-3.0-or-later
//! SPDX-FileCopyrightText: 2026 Denis Mingulov <denis@mingulov.com>
//! split-from: src/discovery/engine.rs
use super::*;

pub(super) use self::getter_helpers::*;

mod export_sites;
mod getter_helpers;
mod manifest_getters;
pub(crate) mod prefault;

owned_state! {
    pub(in crate::discovery::engine) struct GetterState {
        /// Views whose export/getter attach filed the no-unique-loader-context
        /// row and whose context has not attached since. Each entry carries
        /// the typed filing cause: a transient missing context settles when
        /// the view later attaches under a unique context (the row announced
        /// a retry that landed; the withdrawal keeps a typed late-attach
        /// row for the unhooked window), while an ambiguity never settles.
        /// Keyed by allocation like the quantum deferrals, so a reused id
        /// never settles another view's row.
        loader_context_gap_views: Vec<LoaderContextGapOwed>,
        /// Subjects with a filed view that left before its context attached:
        /// their rows can never settle, so they stand for the rest of the
        /// capture. Departed entries fold here at release, which keeps the
        /// owed list bounded by the retained views.
        loader_context_gap_unsettled: BTreeSet<LoaderContextGapSubject>,
        /// Attach owners for manifest-located getter hooks in views that have
        /// no armable loader context (statically linked programs). Each view
        /// gets one id, detached when the view retires.
        view_getter_contexts: BTreeMap<ProcessViewId, LoaderContextId>,
        next_view_getter_context: u16,
        /// Manifest getter contexts of views released before their hooks were
        /// detached; the next pass with a Session detaches them. Cleared from
        /// `view_getter_contexts` at release, so a reused view id never
        /// inherits an old owner.
        orphaned_getter_contexts: Vec<LoaderContextId>,
        /// Views whose manifest getter sites are settled since their last scan
        /// (all mapped getters hooked, or none mapped): skipped until a rescan,
        /// retirement or release, so a tick reads no maps for them.
        getter_sites_settled: BTreeSet<ProcessViewId>,
        /// Dynamically linked views a manifest getter needs a loader context
        /// in: exempt from ownership-gated arming (`loader_arming_gated`)
        /// until released, so the next scan arms them.
        getter_loader_views: BTreeSet<ProcessViewId>,
        /// Views present when the capture started (the owned `run` child
        /// excepted): a table such a process fetched before then gives no
        /// getter return to read.
        startup_views: BTreeSet<ProcessViewId>,
        /// Startup views whose manifest getter hooks attached and have not
        /// returned since. One still here when it retires, or at capture end,
        /// is named (`GETTER_NO_RETURN`): calls through a table it fetched
        /// before the capture were not seen.
        getter_unreturned: BTreeSet<ProcessViewId>,
        /// Views whose loader record scan mapped new objects while a getter
        /// manifest is accepted: the next tick runs their getter pass without
        /// a rescan (a refresh would retire the loader context the record
        /// belongs to, with its deferred scans).
        getter_pass_owed: BTreeSet<ProcessViewId>,
        /// The deduplicated bound-context set behind `loader_discovery`'s
        /// strategy/timing/capture counts (design §9.2). Keyed by the exact
        /// internal `{process generation, bound identity state, load kind}` — so
        /// one context contributes exactly once no matter how many records it
        /// produces, while initial-set and ordinary contexts stay partitioned.
        /// All identity stays out: only the classification is kept, and it is all
        /// that can be rendered.
        loader_contexts:
            BTreeMap<(ProcessViewId, LoaderAggregateKey, bool), LoaderContextClass>,
        /// Test-only stride ledger: budgeted units spent by
        /// `stamp_skipped_arm_marks` (one per pidfd-pinned candidate, five
        /// per fallback-pinned candidate). Twins assert exact spend around
        /// `GRAPH_STRIDE`; `generation_probe_test` counts issued probes.
        #[cfg(test)]
        stamp_units_spent_for_test: u64,
        /// Test-only stride override for stamp passes: `None` spends the
        /// production `GRAPH_STRIDE`. Lets the deferral twins force
        /// mid-pass exhaustion with two views instead of sixty-five.
        #[cfg(test)]
        stamp_stride_for_test: Option<usize>,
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
        startup_arms_attempted: BTreeSet<ProcessViewId>,
    }
}

impl GetterState {
    /// The manifest getter sites of `view` are settled.
    pub(in crate::discovery::engine) fn sites_settled(&self, view: ProcessViewId) -> bool {
        self.getter_sites_settled.contains(&view)
    }

    /// `view` was rescanned: its getter sites must be resolved again.
    pub(in crate::discovery::engine) fn unsettle_sites(&mut self, view: ProcessViewId) {
        self.getter_sites_settled.remove(&view);
    }

    /// Views whose hooked getter has not returned yet.
    pub(in crate::discovery::engine) fn unreturned(&self) -> Vec<ProcessViewId> {
        self.getter_unreturned.iter().copied().collect()
    }

    /// The wait for the getter of `view` is over; `true` when it waited.
    pub(in crate::discovery::engine) fn take_unreturned(&mut self, view: ProcessViewId) -> bool {
        self.getter_unreturned.remove(&view)
    }

    /// A new arming phase starts: no view was presented to it yet.
    pub(in crate::discovery::engine) fn begin_arming(&mut self) {
        self.startup_arms_attempted.clear();
    }

    /// `view` was presented to the arming phase.
    pub(in crate::discovery::engine) fn note_arm_presented(&mut self, view: ProcessViewId) {
        self.startup_arms_attempted.insert(view);
    }

    /// `view` is watched only for its getter.
    pub(in crate::discovery::engine) fn is_getter_view(&self, view: ProcessViewId) -> bool {
        self.getter_loader_views.contains(&view)
    }

    /// A getter pass for `view` is owed to the next tick.
    pub(in crate::discovery::engine) fn owe_pass(&mut self, view: ProcessViewId) {
        self.getter_pass_owed.insert(view);
    }

    /// An export attach covered the getter pass of `view`.
    pub(in crate::discovery::engine) fn note_pass_done(&mut self, view: ProcessViewId) {
        self.getter_pass_owed.remove(&view);
    }

    /// Some view is owed a getter pass.
    pub(in crate::discovery::engine) fn owes_passes(&self) -> bool {
        !self.getter_pass_owed.is_empty()
    }

    /// `view` holds a getter hook of its own.
    pub(in crate::discovery::engine) fn holds_context(&self, view: ProcessViewId) -> bool {
        self.view_getter_contexts.contains_key(&view)
    }

    /// The bound loader contexts behind the capture's strategy counts.
    pub(in crate::discovery::engine) fn contexts(
        &self,
    ) -> &BTreeMap<(ProcessViewId, LoaderAggregateKey, bool), LoaderContextClass> {
        &self.loader_contexts
    }

    /// The views left without a process loss: their contexts go with them.
    pub(in crate::discovery::engine) fn drop_contexts(&mut self, views: &BTreeSet<ProcessViewId>) {
        self.loader_contexts
            .retain(|(view, _, _), _| !views.contains(view));
    }

    /// A context for `subject` attached to the view: that gap is closed.
    pub(in crate::discovery::engine) fn close_context_gap(
        &mut self,
        view: ProcessViewId,
        subject: LoaderContextGapSubject,
        admission: &ViewAdmission,
    ) {
        self.loader_context_gap_views.retain(|owed| {
            !(owed.view == view
                && owed.subject == subject
                && owed.admission.same_allocation(admission)
                && owed.cause == LoaderContextGapCause::MissingContext)
        });
    }

    /// The view number was released: nothing here may reach the next view
    /// that gets it. Returns the getter hook the view held, now queued for
    /// detach.
    pub(in crate::discovery::engine) fn forget_view(
        &mut self,
        view: ProcessViewId,
    ) -> Option<LoaderContextId> {
        self.getter_sites_settled.remove(&view);
        self.getter_loader_views.remove(&view);
        self.startup_views.remove(&view);
        // Attempt state is generation-scoped, not number-scoped: a newcomer
        // admitted under this number was never presented, so it must not
        // inherit the mark that would suppress the stamp its skipped arm is
        // owed.
        self.startup_arms_attempted.remove(&view);
        self.getter_pass_owed.remove(&view);
        let context = self.view_getter_contexts.remove(&view)?;
        self.orphaned_getter_contexts.push(context);
        Some(context)
    }

    /// The state of a capture that has not started.
    pub(in crate::discovery::engine) fn empty() -> Self {
        Self {
            loader_context_gap_views: Vec::new(),
            loader_context_gap_unsettled: BTreeSet::new(),
            view_getter_contexts: BTreeMap::new(),
            next_view_getter_context: 0,
            orphaned_getter_contexts: Vec::new(),
            getter_sites_settled: BTreeSet::new(),
            getter_loader_views: BTreeSet::new(),
            startup_views: BTreeSet::new(),
            getter_unreturned: BTreeSet::new(),
            getter_pass_owed: BTreeSet::new(),
            loader_contexts: BTreeMap::new(),
            #[cfg(test)]
            stamp_units_spent_for_test: 0,
            #[cfg(test)]
            stamp_stride_for_test: None,
            startup_arms_attempted: BTreeSet::new(),
        }
    }
}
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
            .view_table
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
        let views = &self.view_table.views;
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
            let filed = self.publish.counters.object_skips.contains(&record)
                || self.publish.plan.skipped.contains(&record)
                || self
                    .publish.capture_facts
                    .visible_history()
                    .losses
                    .contains_key(&scan_gap_key(&record));
            self.publish.counters.object_skips.retain(|skip| *skip != record);
            self.publish.plan.skipped.retain(|skip| *skip != record);
            for input in self.view_table.scan_inputs.values_mut() {
                input.counters.object_skips.retain(|skip| *skip != record);
            }
            self.publish.capture_facts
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
            if !self.publish.counters.object_skips.contains(&landed) {
                self.publish.counters.object_skips.push(landed.clone());
            }
            if !self.publish.plan.skipped.contains(&landed) {
                self.publish.plan.skipped.push(landed.clone());
            }
            self.publish.capture_facts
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
        engine.inputs.scope = Scope::Pid(pid);
        engine.view_table.views.push(view);
        engine.view_table.next_view_id = 1;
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
