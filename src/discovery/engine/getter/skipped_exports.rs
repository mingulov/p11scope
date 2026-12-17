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
}

#[cfg(test)]
thread_local! {
    /// Every (view, origin) this thread's engines requested, in order.
    pub(crate) static SKIPPED_EXPORT_REQUESTS_FOR_TEST: std::cell::RefCell<
        Vec<(ProcessViewId, SkipOrigin)>,
    > = const { std::cell::RefCell::new(Vec::new()) };
}

impl Engine {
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
