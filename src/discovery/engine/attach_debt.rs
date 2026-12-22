//! SPDX-License-Identifier: GPL-3.0-or-later
//! SPDX-FileCopyrightText: 2026 Denis Mingulov <denis@mingulov.com>
//! split-from: src/discovery/engine.rs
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
//! Every closed skip is a debt ([`Engine::owe_skipped_exports`]) until
//! an export attach attempts the view again
//! ([`Engine::clear_skip_debt`]) or the view is released. A debt still
//! unpaid at capture end is the loss the retry could not prevent: it is
//! named once ([`Engine::name_unpaid_skip_debt_at_capture_end`]) unless
//! the process ended and can make no further call.

use super::*;

owned_state! {
    pub(in crate::discovery::engine) struct AttachDebtState {
        /// Views whose export or static hook work an attach skipped while
        /// additions were closed, owed until an export attach attempts the
        /// view again (`getter/skipped_exports.rs`). `true` while the batch
        /// tail still owes the refresh request: the loader-record scan has no
        /// pass of its own that could request it. One still owed at capture
        /// end is named, never silent.
        closed_skip_debt: BTreeMap<ProcessViewId, bool>,
    }
}

impl AttachDebtState {
    /// The state of a capture that has not started.
    pub(in crate::discovery::engine) fn empty() -> Self {
        Self {
            closed_skip_debt: BTreeMap::new(),
        }
    }
}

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
    /// a site whose own owner requests it passes `false`. An owed
    /// request is never withdrawn by a later booking.
    pub(in crate::discovery::engine) fn owe_skipped_exports(
        &mut self,
        view: ProcessViewId,
        tail_requests: bool,
    ) {
        *self
            .attach_debt
            .closed_skip_debt
            .entry(view)
            .or_insert(false) |= tail_requests;
    }

    /// An export attach attempted `view` again (it did not skip): its
    /// debt is paid, whatever the attempt's own outcome files.
    pub(in crate::discovery::engine) fn clear_skip_debt(&mut self, view: ProcessViewId) {
        self.attach_debt.closed_skip_debt.remove(&view);
    }

    /// The batch tail: requests every view the loader-record scan owes,
    /// once. Runs outside every tick, after the batch's completions, so
    /// the request is a fresh queue entry or an entry that survived
    /// completion. A view that is not readable as the same generation
    /// keeps its debt (its release or capture end settles it), and the
    /// collected finish requests nothing: no service pass follows it.
    pub(in crate::discovery::engine) fn request_batch_tail_skips(&mut self) {
        if self.graph.finishing() {
            return;
        }
        let due: Vec<_> = self
            .attach_debt
            .closed_skip_debt
            .iter()
            .filter(|(_, owed)| **owed)
            .filter_map(|(view, _)| {
                self.views
                    .iter()
                    .find(|candidate| candidate.id() == *view)
                    .filter(|candidate| candidate.still_the_same())
                    .map(|candidate| (*view, candidate.pid()))
            })
            .collect();
        let origin = SkipOrigin::BatchTailClosed;
        for (view, pid) in due {
            #[cfg(test)]
            SKIPPED_EXPORT_REQUESTS_FOR_TEST.with(|log| log.borrow_mut().push((view, origin)));
            #[cfg(not(test))]
            let _ = origin;
            self.request_refresh(pid, crate::attach::monotonic_ns());
            self.attach_debt.closed_skip_debt.insert(view, false);
        }
    }

    /// Capture end: every debt still unpaid names its loss once, unless
    /// its process ended (exited, or in its final exit), which can make
    /// no further call through the skipped hooks.
    pub(in crate::discovery::engine) fn name_unpaid_skip_debt_at_capture_end(&mut self) {
        let unpaid = std::mem::take(&mut self.attach_debt.closed_skip_debt);
        if unpaid
            .keys()
            .any(|view| !(self.exit_proven(*view) || self.original_ending(*view)))
        {
            self.mark_partial(UNPAID_SKIP_SUBJECT, UNPAID_SKIP_REASON);
        }
    }

    /// Books one view's export attach outcome (`note_export_attach_outcome`)
    /// and applies the open-additions half of the skipped-work rule:
    /// `additions_allowed` is read after the attach, so work skipped
    /// because this very attach closed additions is left to the closed
    /// owner's batch request.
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
        if !complete && skipped && !additions_allowed {
            // The closed site's owner requests it: only the debt is new.
            self.owe_skipped_exports(view, false);
        }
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
                        || (getters_pending && !self.getter.sites_settled(view.id())))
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
