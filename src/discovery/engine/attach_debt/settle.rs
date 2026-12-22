//! SPDX-License-Identifier: GPL-3.0-or-later
//! SPDX-FileCopyrightText: 2026 Denis Mingulov <denis@mingulov.com>
//! split-from: src/discovery/engine/attach_debt.rs
//! How the engine owes, retries, settles and names skipped hook work.

use super::*;

#[cfg(test)]
thread_local! {
    /// Every (view, origin) this thread's engines requested, in order.
    pub(crate) static SKIPPED_EXPORT_REQUESTS_FOR_TEST: std::cell::RefCell<
        Vec<(ProcessViewId, SkipOrigin)>,
    > = const { std::cell::RefCell::new(Vec::new()) };
}

/// The hook sites a receipt proves attached, also by the file's timing key:
/// a file pinned again under a new object number still pays.
struct PaidSites<'a> {
    sites: &'a BTreeSet<HookSite>,
    keyed: BTreeSet<(PinnedTimingKey, u64)>,
}

impl<'a> PaidSites<'a> {
    fn new(sites: &'a BTreeSet<HookSite>, pins: &PinnedObjects) -> Self {
        Self {
            sites,
            keyed: sites
                .iter()
                .filter_map(|(object, offset)| Some((pins.owned_timing_key(*object)?, *offset)))
                .collect(),
        }
    }

    fn pays(&self, hook: &BlockedHookIdentity) -> bool {
        self.sites.contains(&(hook.object, hook.file_offset))
            || hook
                .key
                .as_ref()
                .is_some_and(|key| self.keyed.contains(&(key.clone(), hook.file_offset)))
    }
}

impl AttachDebtState {
    /// Pays every owed hook the receipt proves attached. Plan slots serve
    /// every view; export hooks belong to `exporter` alone. A re-attempt
    /// that failed pays nothing: its own row names the cause.
    fn settle(
        &mut self,
        receipt: &ApplyReceipt,
        exporter: Option<ProcessViewId>,
        pins: &PinnedObjects,
    ) {
        let slots = PaidSites::new(receipt.slots(), pins);
        let exports = PaidSites::new(receipt.exports(), pins);
        self.closed_skip_debt.retain(|view, debt| {
            debt.static_targets
                .retain(|target| !slots.pays(&target.hook));
            debt.static_seeds.retain(|seed| !slots.pays(seed));
            if exporter == Some(*view) {
                debt.exports.hooks.retain(|hook| !exports.pays(hook));
                debt.getters.hooks.retain(|hook| !exports.pays(hook));
            }
            debt.has_unpaid_work()
        });
    }
}

impl Engine {
    /// Settles the debt an attach commit paid. Every commit ends here: a
    /// candidate's (`exports` is `None`), before its caller owes what the
    /// commit itself blocked, and one view's export hooks.
    pub(in crate::discovery::engine) fn settle_attach_debt(
        &mut self,
        session: &dyn EngineSession,
        exports: Option<(ProcessViewId, &[DynamicExportWork])>,
    ) {
        if self.attach_debt.closed_skip_debt.is_empty() {
            return;
        }
        let (exporter, hooks) = match exports {
            None => (None, Vec::new()),
            Some((view, work)) => (
                Some(view),
                work.iter()
                    .map(|work| {
                        (
                            work.context,
                            DynamicExportIdentity {
                                object: work.object,
                                file_offset: work.file_offset,
                                cookie: work.cookie,
                                abi: work.abi,
                            },
                        )
                    })
                    .collect(),
            ),
        };
        let receipt = session.apply_receipt(self.publish.plan(), &hooks);
        self.attach_debt
            .settle(&receipt, exporter, self.publish.pinned());
    }

    /// An export attach of `view` cannot list its hooks yet: skipped, and
    /// owed when additions are closed.
    pub(in crate::discovery::engine) fn skip_unlisted_exports(
        &mut self,
        view: ProcessViewId,
        kind: ExportKind,
        additions_allowed: bool,
    ) -> (bool, bool, bool, bool) {
        if !additions_allowed {
            self.attach_debt.owe_unlisted(view, kind);
        }
        (false, false, true, false)
    }

    /// Whether a closed tick apply's blocked static slots are owed: the
    /// apply committed (a refusal retains its own retry intent) and blocked
    /// exact slots while additions stayed closed. A slot whose module has no
    /// timing key is still blocked work, so the exact targets decide.
    pub(in crate::discovery::engine) fn should_owe_tick_blocked_static(
        outcome: &ApplyOutcome,
        additions_allowed: bool,
    ) -> bool {
        !outcome.retains_intent()
            && !additions_allowed
            && !outcome.static_failure_targets.is_empty()
    }

    /// Owes the static slots a closed tick apply blocked to every view that
    /// maps their publisher, and requests each live one at once: a
    /// static-only block has no export half, so the tick tail never sees it.
    pub(in crate::discovery::engine) fn owe_tick_blocked_static(
        &mut self,
        blocked: &BTreeSet<BlockedStaticTarget>,
    ) {
        #[cfg(test)]
        {
            self.attach_debt.owe_tick_blocked_static_calls_for_test = self
                .attach_debt
                .owe_tick_blocked_static_calls_for_test
                .saturating_add(1);
        }
        for target in blocked {
            let views: Vec<(ProcessViewId, Option<u32>)> = self
                .publish
                .modules()
                .iter()
                .filter(|module| {
                    module.object == target.publisher.object
                        || target.publisher.key.as_ref().is_some_and(|key| {
                            self.publish
                                .pinned()
                                .owned_timing_key(module.object)
                                .as_ref()
                                == Some(key)
                        })
                })
                .map(|module| {
                    let live = self
                        .view_table
                        .views()
                        .iter()
                        .find(|view| view.id() == module.scanned.view);
                    (
                        module.scanned.view,
                        live.filter(|view| view.still_the_same())
                            .map(ProcessView::pid),
                    )
                })
                .collect();
            for (view, pid) in views {
                self.attach_debt.owe(
                    view,
                    ClosedSkipDebt {
                        static_targets: BTreeSet::from([target.clone()]),
                        ..ClosedSkipDebt::default()
                    },
                );
                if let Some(pid) = pid {
                    self.request_skipped_view(view, pid, SkipOrigin::TickStaticClosed);
                }
            }
        }
    }

    /// Replays blocked count-only seeds into an open candidate. Silent on
    /// every outcome: a seed whose module is not mapped this time stays owed.
    /// Only views still readable as the same generation are replayed.
    pub(in crate::discovery::engine) fn replay_owed_seeds_into_candidate(
        &self,
        candidate: &mut LiveCandidate,
    ) {
        for (view, debt) in &self.attach_debt.closed_skip_debt {
            if debt.static_seeds.is_empty()
                || !self
                    .view_table
                    .views()
                    .iter()
                    .any(|candidate| candidate.id() == *view && candidate.still_the_same())
            {
                continue;
            }
            for seed in &debt.static_seeds {
                let Some(module) = self.publish.modules().iter().find(|module| {
                    module.scanned.view == *view
                        && match (
                            &seed.key,
                            self.publish.pinned().owned_timing_key(module.object),
                        ) {
                            (Some(want), Some(have)) => *want == have,
                            _ => module.object == seed.object,
                        }
                }) else {
                    continue;
                };
                let work = CountOnlySeedWork {
                    object: module.object,
                    object_path: module.scanned.path.clone(),
                    file_offset: seed.file_offset,
                };
                match place_count_only_seed(candidate, &work) {
                    SeedPlacement::Placed | SeedPlacement::Terminal | SeedPlacement::Partial(_) => {
                    }
                }
            }
        }
    }

    /// The view is released: what it is still owed is named now.
    pub(in crate::discovery::engine) fn release_skip_debt(&mut self, view: ProcessViewId) {
        if self.attach_debt.closed_skip_debt.remove(&view).is_some() {
            self.mark_partial(UNPAID_SKIP_SUBJECT, UNPAID_SKIP_REASON);
        }
    }

    /// Capture end: what is still owed is named once. Ended processes are
    /// not excused, and no exit proof is read, so this needs no budget.
    pub(in crate::discovery::engine) fn name_unpaid_skip_debt_at_capture_end(&mut self) {
        if !std::mem::take(&mut self.attach_debt.closed_skip_debt).is_empty() {
            self.mark_partial(UNPAID_SKIP_SUBJECT, UNPAID_SKIP_REASON);
        }
    }

    /// The batch tail: requests every view a loader-record scan is owed,
    /// once. Runs outside every tick, after the batch's completions, so
    /// the request is a fresh queue entry or an entry that survived
    /// completion. A view that is not readable as the same generation
    /// keeps its debt (its release or capture end settles it), and the
    /// collected finish requests nothing: no service pass follows it.
    pub(in crate::discovery::engine) fn request_batch_tail_skips(&mut self) {
        if self.graph.finishing() {
            return;
        }
        let owed = &mut self.attach_debt.closed_skip_debt;
        if !owed.values().any(|debt| debt.tail_request_owed) {
            return;
        }
        let mut due = Vec::new();
        for view in self.view_table.views() {
            if let Some(debt) = owed.get_mut(&view.id())
                && debt.tail_request_owed
                && view.still_the_same()
            {
                debt.tail_request_owed = false;
                due.push((view.id(), view.pid()));
            }
        }
        due.sort_unstable();
        for (view, pid) in due {
            self.request_skipped_view(view, pid, SkipOrigin::BatchTailClosed);
        }
    }

    /// Books one view's export attach outcome (`note_export_attach_outcome`)
    /// and requests the view at once when additions, read after the attach,
    /// are still open. What a closed attach skipped is already owed.
    pub(in crate::discovery::engine) fn book_export_attach(
        &mut self,
        view: ProcessViewId,
        outcome: (bool, bool, bool, bool),
        additions_allowed: bool,
        pending_views: &mut PendingViewRetirements,
        closure: &mut PauseClosure,
        incomplete: &mut BTreeSet<ProcessViewId>,
    ) {
        self.note_export_attach_outcome(view, outcome, pending_views, closure, incomplete);
        let (_, complete, skipped, _) = outcome;
        if !complete && skipped && additions_allowed {
            self.request_skipped_export_views(SkipOrigin::AttachOpen, &BTreeSet::from([view]));
        }
    }

    /// Requests every still-current armed view whose export work the attach
    /// skipped, shared by startup and tick attach. The next tick rescans
    /// and re-attaches its exports, retiring its loader context before
    /// arming again — no double-arm, no lost generation (C2). A view whose
    /// manifest getter sites are not settled is requested too, armed or
    /// not: a static program's getter owner is view-owned, so it has no
    /// loader context, and nothing else would revisit it.
    pub(in crate::discovery::engine) fn request_skipped_export_views(
        &mut self,
        origin: SkipOrigin,
        incomplete: &BTreeSet<ProcessViewId>,
    ) {
        let getters_pending = self.getter_manifest_active();
        let requested: Vec<_> = self
            .view_table
            .views()
            .iter()
            .filter(|view| {
                incomplete.contains(&view.id())
                    && view.still_the_same()
                    && (!self.loader_registry.ids_for_view(view.id()).is_empty()
                        || (getters_pending && !self.getter.sites_settled(view.id())))
            })
            .map(|view| (view.id(), view.pid()))
            .collect();
        for (view, pid) in requested {
            self.request_skipped_view(view, pid, origin);
        }
    }

    /// Every request of skipped work goes through here. A request is
    /// idempotent per pid.
    fn request_skipped_view(&mut self, view: ProcessViewId, pid: u32, origin: SkipOrigin) {
        #[cfg(test)]
        SKIPPED_EXPORT_REQUESTS_FOR_TEST.with(|log| log.borrow_mut().push((view, origin)));
        #[cfg(not(test))]
        let _ = (view, origin);
        self.request_refresh(pid, crate::attach::monotonic_ns());
    }
}
