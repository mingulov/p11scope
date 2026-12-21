//! SPDX-License-Identifier: GPL-3.0-or-later
//! SPDX-FileCopyrightText: 2026 Denis Mingulov <denis@mingulov.com>
//! split-from: src/discovery/engine/getter.rs
//! The one retry rule for export attach work that came back skipped.
//!
//! An export attach (`attach_refreshed_exports`, the getter pass
//! `attach_manifest_getters`) reports `skipped` when it left work
//! undone without attempting it: additions closed (a failed detach, a
//! generation lost mid-attach) or, with additions still open, a
//! manifest getter's maps read refused. Every site books its outcome
//! through [`Engine::book_export_attach`]:
//!
//! * additions still open: the attach itself requests the view now
//!   ([`SkipOrigin::AttachOpen`]); nothing later in its pass
//!   would, and a view without a request is never revisited;
//! * additions closed: the view joins the site's incomplete set and the
//!   site's owner requests the set once its pass ends (startup attach,
//!   the stride's exit in `refresh_inventory`, the tick tail).
//!
//! Both cases reach [`Engine::request_skipped_export_views`], which
//! records its origin for tests. A request is idempotent per pid.
//!
//! The loader-record scan (`process_validated_loader_scan`) attaches
//! inside a record pass, which may run in a tick's cleanup after the
//! tick fixed its failed set: a request there could be completed away
//! with the serviced one. Its closed-additions skip (export work, or
//! static slots the closed apply blocked) is owed to the batch tail
//! instead ([`Engine::request_batch_tail_skips`], called from
//! `publish_batch_tail`), which requests it after every completion of
//! the batch, so the request survives to the next open tick.
//!
//! Every closed skip is a typed debt ([`ClosedSkipDebt`]) until paid.
//! Each attach path pays only the work it actually attempted
//! ([`Engine::pay_attempted_skip_work`]): a loader re-scan pays dynamic
//! exports but never manifest getters, which it does not attempt, and a
//! dynamic-only refresh never pays blocked static slots. Blocked
//! count-only seeds are stored in the debt and replayed into the next
//! open candidate ([`Engine::replay_owed_seeds_into_candidate`]), because
//! seeds place explicitly and no rescan re-derives them; table slots
//! re-derive from carried tables. Static work is paid once the plan
//! covers it ([`Engine::pay_settled_static_skip`]). Release, process
//! exit and final exit are not payment: the skip already left a live
//! window unhooked, so a debt still unpaid is filed at release
//! ([`Engine::clear_skip_debt`]) or named once at capture end
//! ([`Engine::name_unpaid_skip_debt_at_capture_end`]). The row states
//! only that the hooks were never attached again and gives no
//! missed-call count, so it is never a false claim about the window.

use super::super::initial::place_count_only_seed;
use super::super::initial_plan::SeedPlacement;
use super::*;

/// Who requested a skipped view's refresh: the typed record the seam
/// tests read instead of matching log text.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum SkipOrigin {
    /// The attach itself, with additions still open.
    AttachOpen,
    /// Startup attach, after additions closed.
    StartupClosed,
    /// `refresh_inventory`, after a stride whose tail did not settle.
    StrideExitClosed,
    /// The tick tail, after additions closed.
    TailClosed,
    /// The tick tail of a frame-deferred tick.
    TailFrameDeferred,
    /// The owed getter passes paid at the head of a tick.
    OwedGetterPass,
    /// The batch tail, for a loader-record scan skip after additions
    /// closed.
    BatchTailClosed,
    /// The tick itself, for static slots its closed apply blocked
    /// (a static-only block has no export half for the tail to see).
    TickStaticClosed,
}

/// One view's hook work skipped while additions were closed (KI-54).
/// Work kinds are tracked separately so each attach path pays only
/// what it actually attempted: clearing the whole entry on a dynamic
/// re-attach would silently drop blocked static seeds, and paying from
/// a loader re-scan would wrongly clear getter work it never attempts.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct ClosedSkipDebt {
    /// The batch tail still owes the refresh request (loader-record
    /// scans have no pass of their own that could request it).
    pub(crate) tail_request_owed: bool,
    /// Dynamic export hooks (`.dynsym` exports) skipped.
    pub(crate) dynamic_owed: bool,
    /// Manifest-located getter hooks skipped.
    pub(crate) getter_owed: bool,
    /// Static slot targets a closed apply blocked, each identified
    /// exactly (module timing key, object, file offset). A module-level
    /// key would let any already-active sibling slot pay for growth
    /// slots that were never re-attempted; exact targets pay only when
    /// the blocked hook itself is active again.
    pub(crate) static_targets: BTreeSet<BlockedStaticTarget>,
    /// Count-only seeds the closed apply blocked, for replay into the
    /// next open candidate.
    pub(crate) static_seeds: Vec<StoredSeed>,
}

/// A blocked count-only seed: its module's timing key (stable content
/// identity) plus the owe-time object id fallback and file offset.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct StoredSeed {
    pub(crate) key: Option<PinnedTimingKey>,
    pub(crate) object: PinnedObjectId,
    pub(crate) file_offset: u64,
}

impl StoredSeed {
    /// Stores one seed the closed apply may have blocked, resolving its
    /// stable module identity from the committed pins.
    pub(in crate::discovery::engine) fn of(pins: &PinnedObjects, seed: &CountOnlySeedWork) -> Self {
        Self {
            key: pins.owned_timing_key(seed.object),
            object: seed.object,
            file_offset: seed.file_offset,
        }
    }
}

/// One static slot target a closed apply blocked: the hook site that
/// must become active again before the debt pays. The timing key is
/// the stable content identity (survives re-pins); the object id is
/// the owe-time fallback. Same shape as [`StoredSeed`], without replay:
/// table slots re-derive from carried tables, so only payment needs it.
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord)]
pub(crate) struct BlockedStaticTarget {
    pub(crate) key: Option<PinnedTimingKey>,
    pub(crate) object: PinnedObjectId,
    pub(crate) file_offset: u64,
}

impl ClosedSkipDebt {
    /// Unpaid work remains: a bare tail-request bit is moot, with
    /// nothing left to retry or name.
    fn has_unpaid_work(&self) -> bool {
        self.dynamic_owed
            || self.getter_owed
            || !self.static_targets.is_empty()
            || !self.static_seeds.is_empty()
    }

    fn has_unpaid_static(&self) -> bool {
        !self.static_targets.is_empty() || !self.static_seeds.is_empty()
    }
}

#[cfg(test)]
thread_local! {
    /// Every (view, origin) this thread's engines requested, in order.
    pub(crate) static SKIPPED_EXPORT_REQUESTS_FOR_TEST: std::cell::RefCell<
        Vec<(ProcessViewId, SkipOrigin)>,
    > = const { std::cell::RefCell::new(Vec::new()) };
}

impl Engine {
    /// Records that `view`'s hook work was skipped while additions were
    /// closed. `tail_requests` owes the batch tail its refresh request;
    /// a site whose own owner requests it passes `false`. Bookings
    /// union: a later booking never withdraws owed work or an owed
    /// request. A booking with no work is a no-op (a bare tail bit is
    /// moot, with nothing to retry), so the map never holds workless
    /// entries.
    pub(in crate::discovery::engine) fn owe_skip_work(
        &mut self,
        view: ProcessViewId,
        tail_requests: bool,
        dynamic: bool,
        getter: bool,
        static_targets: BTreeSet<BlockedStaticTarget>,
        static_seeds: Vec<StoredSeed>,
    ) {
        if !dynamic && !getter && static_targets.is_empty() && static_seeds.is_empty() {
            return;
        }
        let debt = self.closed_skip_debt.entry(view).or_insert(ClosedSkipDebt {
            tail_request_owed: false,
            dynamic_owed: false,
            getter_owed: false,
            static_targets: BTreeSet::new(),
            static_seeds: Vec::new(),
        });
        debt.tail_request_owed |= tail_requests;
        debt.dynamic_owed |= dynamic;
        debt.getter_owed |= getter;
        debt.static_targets.extend(static_targets);
        for seed in static_seeds {
            if !debt.static_seeds.contains(&seed) {
                debt.static_seeds.push(seed);
            }
        }
    }

    /// Pays the dynamic/getter halves an export attach attempted (it did
    /// not skip them), whatever the attempt's own outcome files. A debt
    /// with no unpaid work left is removed: no retry and no row is owed.
    pub(in crate::discovery::engine) fn pay_attempted_skip_work(
        &mut self,
        view: ProcessViewId,
        dynamic: bool,
        getter: bool,
    ) {
        let settled = match self.closed_skip_debt.get_mut(&view) {
            Some(debt) => {
                debt.dynamic_owed &= !dynamic;
                debt.getter_owed &= !getter;
                !debt.has_unpaid_work()
            }
            None => false,
        };
        if settled {
            self.closed_skip_debt.remove(&view);
        }
    }

    /// Pays blocked static work the committed plan now covers: every
    /// owed target has its exact active slot, and every owed seed its
    /// exact active slot. A target matches by object id and file offset,
    /// falling back to module timing key (stable across re-pins) and
    /// file offset. An already-active sibling slot — same module, a
    /// different hook site — pays nothing: the blocked growth slot was
    /// never re-attempted. An open re-attempt that failed keeps the
    /// debt: its own failure row names the cause, and the capture-end
    /// row names the persistence.
    pub(in crate::discovery::engine) fn pay_settled_static_skip(&mut self, view: ProcessViewId) {
        if !self
            .closed_skip_debt
            .get(&view)
            .is_some_and(ClosedSkipDebt::has_unpaid_static)
        {
            return;
        }
        let mut active_targets = BTreeSet::new();
        let mut active_keyed_targets = BTreeSet::new();
        for slot in &self.plan.slots {
            if !self.plan.is_active(slot.index) {
                continue;
            }
            active_targets.insert((slot.object, slot.file_offset));
            if let Some(key) = self.pinned.owned_timing_key(slot.object) {
                active_keyed_targets.insert((key, slot.file_offset));
            }
        }
        let settled = match self.closed_skip_debt.get_mut(&view) {
            Some(debt) => {
                debt.static_targets.retain(|target| {
                    !(active_targets.contains(&(target.object, target.file_offset))
                        || target.key.as_ref().is_some_and(|key| {
                            active_keyed_targets.contains(&(key.clone(), target.file_offset))
                        }))
                });
                debt.static_seeds.retain(|seed| {
                    !(active_targets.contains(&(seed.object, seed.file_offset))
                        || seed.key.as_ref().is_some_and(|key| {
                            active_keyed_targets.contains(&(key.clone(), seed.file_offset))
                        }))
                });
                !debt.has_unpaid_work()
            }
            None => false,
        };
        if settled {
            self.closed_skip_debt.remove(&view);
        }
    }

    /// Whether a closed tick apply's blocked static slots are owed as
    /// skip debt: the apply committed (a refusal retains its own retry
    /// intent, so the retained request owns the retry) and blocked
    /// exact targets while additions stayed closed. Targets, not module
    /// keys, decide: a blocked slot whose module has no timing owner is
    /// still blocked work.
    pub(in crate::discovery::engine) fn should_owe_tick_blocked_static(
        outcome: &ApplyOutcome,
        additions_allowed: bool,
    ) -> bool {
        !outcome.retains_intent()
            && !additions_allowed
            && !outcome.static_failure_targets.is_empty()
    }

    /// Owes exact static targets a closed tick apply blocked, and
    /// requests every still-live mapped view at once: a static-only
    /// block has no export half, so the tail would never see it, and a
    /// view without a request is never revisited. Static slots re-derive
    /// from carried tables (plus replayed seeds) on the requested tick,
    /// or the capture end names them. Targets map through the
    /// just-committed modules by object id — the blocked slot attached
    /// into that object — so a shared provider owes every view that
    /// maps it. Never owed when the apply refused: nothing committed,
    /// so the retained request owns the retry.
    pub(in crate::discovery::engine) fn owe_tick_blocked_static(
        &mut self,
        blocked: &BTreeSet<BlockedStaticTarget>,
    ) {
        #[cfg(test)]
        {
            self.owe_tick_blocked_static_calls_for_test = self
                .owe_tick_blocked_static_calls_for_test
                .saturating_add(1);
        }
        for target in blocked {
            let views: Vec<(ProcessViewId, Option<u32>)> = self
                .modules
                .iter()
                .filter(|module| module.object == target.object)
                .map(|module| {
                    let live = self
                        .views
                        .iter()
                        .find(|view| view.id() == module.scanned.view);
                    (
                        module.scanned.view,
                        live.filter(|view| view.still_the_same())
                            .map(|view| view.pid()),
                    )
                })
                .collect();
            for (view, pid) in views {
                self.owe_skip_work(
                    view,
                    false,
                    false,
                    false,
                    BTreeSet::from([target.clone()]),
                    Vec::new(),
                );
                if let Some(pid) = pid {
                    let origin = SkipOrigin::TickStaticClosed;
                    #[cfg(test)]
                    SKIPPED_EXPORT_REQUESTS_FOR_TEST.with(|log| {
                        log.borrow_mut().push((view, origin));
                    });
                    #[cfg(not(test))]
                    let _ = origin;
                    self.request_refresh(pid, crate::attach::monotonic_ns());
                }
            }
        }
    }

    /// Replays blocked count-only seeds into an open-tick candidate.
    /// Seeds place explicitly and no rescan re-derives them, so a seed a
    /// closed apply blocked would otherwise never return. Silent on
    /// every outcome: a seed without its module owner this tick keeps
    /// its debt for a later tick or the capture-end row. Only views
    /// still readable as the same generation are replayed.
    pub(in crate::discovery::engine) fn replay_owed_seeds_into_candidate(
        &self,
        candidate: &mut LiveCandidate,
    ) {
        for (view, debt) in &self.closed_skip_debt {
            if debt.static_seeds.is_empty() {
                continue;
            }
            let retained = self
                .views
                .iter()
                .any(|candidate| candidate.id() == *view && candidate.still_the_same());
            if !retained {
                continue;
            }
            for seed in &debt.static_seeds {
                let module = self.modules.iter().find(|module| {
                    module.scanned.view == *view
                        && match (&seed.key, self.pinned.owned_timing_key(module.object)) {
                            (Some(want), Some(have)) => want == &have,
                            _ => module.object == seed.object,
                        }
                });
                let Some(module) = module else {
                    continue;
                };
                let work = CountOnlySeedWork {
                    object: module.object,
                    object_path: module.scanned.path.clone(),
                    file_offset: seed.file_offset,
                };
                match place_count_only_seed(candidate, &work) {
                    // Silent on every outcome: placed seeds settle at
                    // the next payment check, while a seed without its
                    // owner keeps its debt.
                    SeedPlacement::Placed | SeedPlacement::Terminal | SeedPlacement::Partial(_) => {
                    }
                }
            }
        }
    }

    /// Settles `view`'s debt at release: unpaid work is filed now, not
    /// dropped. The skip already left a live window unhooked, and the
    /// release is not a re-attempt, so the row is owed whether the
    /// release is a scope departure or a process exit. Filing is
    /// idempotent with capture-end naming (same subject and reason).
    pub(in crate::discovery::engine) fn clear_skip_debt(&mut self, view: ProcessViewId) {
        let unpaid = self
            .closed_skip_debt
            .get(&view)
            .is_some_and(ClosedSkipDebt::has_unpaid_work);
        self.closed_skip_debt.remove(&view);
        if unpaid {
            self.mark_partial(UNPAID_SKIP_SUBJECT, UNPAID_SKIP_REASON);
        }
    }

    /// The batch tail: requests every view the loader-record scan owes,
    /// once. Runs outside every tick, after the batch's completions, so
    /// the request is a fresh queue entry or an entry that survived
    /// completion. A view that is not readable as the same generation
    /// keeps its debt (its release or capture end settles it), and the
    /// collected finish requests nothing: no service pass follows it.
    pub(in crate::discovery::engine) fn request_batch_tail_skips(&mut self) {
        if self.collected_finish_actions.is_some() {
            return;
        }
        // One pass over the views: the per-debt scan was O(debt x views).
        let live: BTreeMap<ProcessViewId, u32> = self
            .views
            .iter()
            .filter(|candidate| candidate.still_the_same())
            .map(|candidate| (candidate.id(), candidate.pid()))
            .collect();
        let due: Vec<_> = self
            .closed_skip_debt
            .iter()
            .filter(|(_, debt)| debt.tail_request_owed)
            .filter_map(|(view, _)| live.get(view).map(|pid| (*view, *pid)))
            .collect();
        let origin = SkipOrigin::BatchTailClosed;
        for (view, pid) in due {
            #[cfg(test)]
            SKIPPED_EXPORT_REQUESTS_FOR_TEST.with(|log| log.borrow_mut().push((view, origin)));
            #[cfg(not(test))]
            let _ = origin;
            self.request_refresh(pid, crate::attach::monotonic_ns());
            if let Some(debt) = self.closed_skip_debt.get_mut(&view) {
                debt.tail_request_owed = false;
            }
        }
    }

    /// Capture end: every debt still unpaid names its loss once. Ended
    /// processes are not excused: the skip already left a live window
    /// unhooked, and the row claims no missed-call count, so exit and
    /// final exit are not payment either. No exit proof is consulted,
    /// so naming needs no budget.
    pub(in crate::discovery::engine) fn name_unpaid_skip_debt_at_capture_end(&mut self) {
        let unpaid = std::mem::take(&mut self.closed_skip_debt);
        if unpaid.values().any(ClosedSkipDebt::has_unpaid_work) {
            self.mark_partial(UNPAID_SKIP_SUBJECT, UNPAID_SKIP_REASON);
        }
    }

    /// Books one view's export attach outcome (`note_export_attach_outcome`)
    /// and applies the open-additions half of the skipped-work rule:
    /// `additions_allowed` is read after the attach. Closed skips are
    /// owed per-half by the attach paths themselves (the refreshed
    /// wrapper, the owed getter pass, the loader scan); this helper only
    /// books and requests.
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
            .views
            .iter()
            .filter(|view| {
                incomplete.contains(&view.id())
                    && view.still_the_same()
                    && (!self.loader_registry.ids_for_view(view.id()).is_empty()
                        || (getters_pending && !self.getter_sites_settled.contains(&view.id())))
            })
            .map(|view| (view.id(), view.pid()))
            .collect();
        for (view, pid) in requested {
            #[cfg(test)]
            SKIPPED_EXPORT_REQUESTS_FOR_TEST.with(|log| log.borrow_mut().push((view, origin)));
            #[cfg(not(test))]
            let _ = (view, origin);
            self.request_refresh(pid, crate::attach::monotonic_ns());
        }
    }
}
