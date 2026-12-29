//! SPDX-License-Identifier: GPL-3.0-or-later
//! SPDX-FileCopyrightText: 2026 Denis Mingulov
//! split-from: src/discovery/engine.rs
//! Owner of the hook work an attach left undone.
//!
//! An attach skips work without trying it when additions are closed (a
//! failed detach, a generation lost mid-attach). With additions open it
//! skips a view's exports only when it cannot list them yet (a refused maps
//! read, a loader still to arm).
//!
//! * Additions open: the attach requests the view at once
//!   ([`SkipOrigin::AttachOpen`]); nothing later in its pass would.
//! * Additions closed: the skipped hooks are owed here, by exact hook site,
//!   and the owner of the pass requests the view when the pass ends. A
//!   record pass has no end of its own that could request it safely, so the
//!   batch tail does ([`Engine::request_batch_tail_skips`]).
//!
//! What is owed is paid in one place, [`Engine::settle_attach_debt`], after
//! every attach commit, and only by an [`ApplyReceipt`]: the exact hook is
//! attached again. A sibling hook of the same file, a later pass, a release
//! or the exit of the process pays nothing, because the skip already left a
//! live window unhooked. What is still owed when a view is released or the
//! capture ends is named once as a gap; the row gives no missed-call count.
//!
//! Count-only seeds are stored whole and replayed into the next open
//! candidate ([`Engine::replay_owed_seeds_into_candidate`]): they place
//! explicitly and no rescan derives them again. Table slots come back from
//! the carried tables.

use super::initial::place_count_only_seed;
use super::initial_plan::SeedPlacement;
use super::*;
use crate::attach::{ApplyReceipt, HookSite};

mod settle;
#[cfg(test)]
pub(crate) use settle::SKIPPED_EXPORT_REQUESTS_FOR_TEST;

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
    /// The tick itself, for static slots its closed apply blocked (a
    /// static-only block has no export half for the tail to see).
    TickStaticClosed,
}

owned_state! {
    pub(in crate::discovery::engine) struct AttachDebtState {
        /// Hook work skipped while additions were closed, per view. Never
        /// holds an entry without work.
        closed_skip_debt: BTreeMap<ProcessViewId, ClosedSkipDebt>,
        /// Test-only count of tick static-owe calls (the call runs but its
        /// union is idempotent, so only the count pins the call site).
        #[cfg(test)]
        owe_tick_blocked_static_calls_for_test: u64,
    }
}

/// One view's hook work skipped while additions were closed.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub(crate) struct ClosedSkipDebt {
    /// The batch tail still owes the refresh request.
    pub(crate) tail_request_owed: bool,
    /// Exports from the module's dynamic symbols.
    pub(crate) exports: OwedExports,
    /// Getter hooks located by a manifest.
    pub(crate) getters: OwedExports,
    /// Plan slots a closed apply blocked.
    pub(crate) static_targets: BTreeSet<BlockedStaticTarget>,
    /// Count-only seeds a closed apply blocked, for replay into the next
    /// open candidate.
    pub(crate) static_seeds: Vec<StoredSeed>,
}

/// Owed export hooks of one kind.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub(crate) struct OwedExports {
    /// The attach stopped before it could list the view's hooks. The next
    /// pass that lists them replaces this mark by what it leaves undone.
    pub(crate) unlisted: bool,
    pub(crate) hooks: BTreeSet<BlockedHookIdentity>,
}

/// Which of a view's export hooks a pass attaches.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(in crate::discovery::engine) enum ExportKind {
    ModuleExport,
    ManifestGetter,
}

/// Who runs an export attach, and so who owns what it skips.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(in crate::discovery::engine) enum ExportPass {
    /// A pass over one view's hooks of this kind. Its owner requests the
    /// view again.
    View(ExportKind),
    /// The scan behind a loader record. The batch tail requests the view,
    /// if additions were closed before the scan's own apply; an apply that
    /// closes them itself names its own cause and leaves its own retry.
    LoaderRecord { closed_on_entry: bool },
}

/// Publisher half of a blocked static target: whose table entry was
/// skipped. It decides which views are owed; payment never reads it.
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord)]
pub(crate) struct BlockedPublisherIdentity {
    /// The publishing module's timing key, when it has one.
    pub(crate) key: Option<PinnedTimingKey>,
    /// The publisher object of the claiming plan module row.
    pub(crate) object: PinnedObjectId,
}

/// Hook half of a blocked target: the exact probe site that must be
/// attached again. Payment reads only this half. A dependency hook lives in
/// another file than the publisher's table entry, so the two halves are
/// separate types.
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord)]
pub(crate) struct BlockedHookIdentity {
    /// The hook file's timing key, when it has one: it survives a re-pin
    /// of the same file under a new object number.
    pub(crate) key: Option<PinnedTimingKey>,
    pub(crate) object: PinnedObjectId,
    pub(crate) file_offset: u64,
}

/// A blocked counter of a getter.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct StoredSeed {
    /// The standard name of the getter.
    pub(crate) name: &'static str,
    pub(crate) hook: BlockedHookIdentity,
}

impl BlockedHookIdentity {
    pub(in crate::discovery::engine) fn of(
        pins: &PinnedObjects,
        object: PinnedObjectId,
        file_offset: u64,
    ) -> Self {
        Self {
            key: pins.owned_timing_key(object),
            object,
            file_offset,
        }
    }
}

/// One plan slot a closed apply blocked.
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord)]
pub(crate) struct BlockedStaticTarget {
    pub(crate) publisher: BlockedPublisherIdentity,
    pub(crate) hook: BlockedHookIdentity,
}

impl OwedExports {
    pub(crate) fn is_owed(&self) -> bool {
        self.unlisted || !self.hooks.is_empty()
    }
}

impl ClosedSkipDebt {
    /// A bare tail request is moot: nothing is left to retry or name.
    fn has_unpaid_work(&self) -> bool {
        self.exports.is_owed()
            || self.getters.is_owed()
            || !self.static_targets.is_empty()
            || !self.static_seeds.is_empty()
    }

    fn exports_of(&mut self, kind: ExportKind) -> &mut OwedExports {
        match kind {
            ExportKind::ModuleExport => &mut self.exports,
            ExportKind::ManifestGetter => &mut self.getters,
        }
    }
}

impl ExportPass {
    fn kind(self) -> ExportKind {
        match self {
            Self::View(kind) => kind,
            Self::LoaderRecord { .. } => ExportKind::ModuleExport,
        }
    }
}

impl AttachDebtState {
    /// The state of a capture that has not started.
    pub(in crate::discovery::engine) fn empty() -> Self {
        Self {
            closed_skip_debt: BTreeMap::new(),
            #[cfg(test)]
            owe_tick_blocked_static_calls_for_test: 0,
        }
    }

    /// `view` is owed `skipped`. Bookings add up: a later one never
    /// withdraws work or a request already owed.
    fn owe(&mut self, view: ProcessViewId, skipped: ClosedSkipDebt) {
        if !skipped.has_unpaid_work() {
            return;
        }
        let debt = self.closed_skip_debt.entry(view).or_default();
        debt.tail_request_owed |= skipped.tail_request_owed;
        debt.exports.unlisted |= skipped.exports.unlisted;
        debt.exports.hooks.extend(skipped.exports.hooks);
        debt.getters.unlisted |= skipped.getters.unlisted;
        debt.getters.hooks.extend(skipped.getters.hooks);
        debt.static_targets.extend(skipped.static_targets);
        for seed in skipped.static_seeds {
            if !debt.static_seeds.contains(&seed) {
                debt.static_seeds.push(seed);
            }
        }
    }

    #[cfg(test)]
    pub(crate) fn owe_for_test(&mut self, view: ProcessViewId, skipped: ClosedSkipDebt) {
        self.owe(view, skipped);
    }

    /// An export attach of `view` stopped before it listed the hooks.
    pub(in crate::discovery::engine) fn owe_unlisted(
        &mut self,
        view: ProcessViewId,
        kind: ExportKind,
    ) {
        let mut skipped = ClosedSkipDebt::default();
        skipped.exports_of(kind).unlisted = true;
        self.owe(view, skipped);
    }

    /// The hooks of this kind are known now: only exact hooks stay owed.
    pub(in crate::discovery::engine) fn note_listed(
        &mut self,
        view: ProcessViewId,
        kind: ExportKind,
    ) {
        if let Some(debt) = self.closed_skip_debt.get_mut(&view) {
            debt.exports_of(kind).unlisted = false;
            if !debt.has_unpaid_work() {
                self.closed_skip_debt.remove(&view);
            }
        }
    }

    /// An export attach left `hooks` untried because additions were closed.
    /// Only a pass over the whole view lists all its hooks: a loader record's
    /// scan may have been cut short.
    pub(in crate::discovery::engine) fn note_export_pass(
        &mut self,
        view: ProcessViewId,
        pass: ExportPass,
        hooks: BTreeSet<BlockedHookIdentity>,
    ) {
        let mut skipped = ClosedSkipDebt::default();
        match pass {
            ExportPass::View(_) => {}
            ExportPass::LoaderRecord {
                closed_on_entry: true,
            } => skipped.tail_request_owed = true,
            ExportPass::LoaderRecord {
                closed_on_entry: false,
            } => return,
        }
        skipped.exports_of(pass.kind()).hooks = hooks;
        self.owe(view, skipped);
        if matches!(pass, ExportPass::View(_)) {
            self.note_listed(view, pass.kind());
        }
    }

    /// A closed apply behind a loader record of `view` blocked static work;
    /// the batch tail requests the view.
    pub(in crate::discovery::engine) fn owe_blocked_static(
        &mut self,
        view: ProcessViewId,
        static_targets: BTreeSet<BlockedStaticTarget>,
        static_seeds: Vec<StoredSeed>,
    ) {
        self.owe(
            view,
            ClosedSkipDebt {
                tail_request_owed: true,
                static_targets,
                static_seeds,
                ..ClosedSkipDebt::default()
            },
        );
    }
}
