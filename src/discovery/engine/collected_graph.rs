//! SPDX-License-Identifier: GPL-3.0-or-later
//! SPDX-FileCopyrightText: 2026 Denis Mingulov <denis@mingulov.com>
//! split-from: src/discovery/engine.rs

use super::*;

/// One graph credit's leaf budget (system scale): a cursor phase spends up
/// to this many leaf units per credit. Native calls stay `work = 1`.
pub(crate) const GRAPH_STRIDE: usize = scopekit_credit::STRIDE as usize;

/// How long a graph tolerates a no-witness native wait that observes no
/// release before it takes the finite incomplete stop (§1.9): stay-`Pending`
/// native polls and the owed ticket cancel share this one deadline. A
/// wedged worker never releases, while a healthy retirement always closes
/// within seconds. Poll counts cannot bound a healthy drain (a tight driver
/// spins thousands of polls while the worker closes), and no production
/// constant bounds retirement-close time, so this borrows the inventory
/// preparation window: a bounded phase that cannot complete in 30 s fails
/// closed rather than hanging the stop. The trip outcome is the existing
/// disclosed incomplete stop, never a silent one.
pub(super) const GRAPH_NATIVE_POLL_WEDGE_DEADLINE: std::time::Duration =
    std::time::Duration::from_secs(30);

/// Terminal-graph phases (§1.6). T4 owns Intake and the I1 error rows of the
/// native phases; Freeze..Plan is T4a's, Handoff..Done is T4b's.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(super) enum GraphPhase {
    Intake,
    Freeze,
    Selection,
    Pins,
    RawCopy,
    RebindAuth,
    Rebind,
    Plan,
    Facts,
    Handoff,
    RemovedCopy,
    NativePrepare,
    NativeBegin,
    NativePoll,
    Install,
    Consume,
    Reclaim,
    Done,
}

/// Terminal-graph verdicts (§1.9). `Closed` is set by T4b's native flow.
#[allow(dead_code)] // Closed is consumed by T4b.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(super) enum Verdict {
    Closed,
    RefusedUntouched,
    RefusedRetained,
}

/// What one graph credit did. Returned by value: the step never fails (§1.9).
#[derive(Debug, Default)]
pub(super) struct GraphService {
    pub(super) changed: bool,
    pub(super) progressed: bool,
    pub(super) named_generation_lost: bool,
}

/// The bounded terminal graph over the Engine's retained originals (§1.6).
/// T4 owns the skeleton, Intake and the I1 error rows of the native phases;
/// the cursor bodies are T4a (Freeze..Plan), T4b (Handoff..Done) and T5.
#[allow(dead_code)] // Cursor fields consumed by T4a/T4b.
pub(super) struct CollectedGraph {
    pub(super) phase: GraphPhase,
    pub(super) _storage: ResourceLease,
    pub(super) intake_after: Option<ProcessViewId>,
    pub(super) unproven: u32,
    pub(super) epoch: u64,
    pub(super) pins_revision: u64,
    pub(super) plan_slots: usize,
    pub(super) sel_count: (usize, usize),
    pub(super) sel_storage: Option<ResourceLease>,
    pub(super) sel_retired: BTreeSet<ProcessViewId>,
    pub(super) sel_rejected: BTreeSet<ObjectKey>,
    pub(super) sel_after_view: Option<ProcessViewId>,
    pub(super) sel_after_key: Option<ObjectKey>,
    pub(super) selection: Option<ConservativePinSelection>,
    pub(super) pins: PinnedConservativeCursor,
    pub(super) raw_index: usize,
    pub(super) raw_included: usize,
    pub(super) raw_measure: Option<ScannedInputMeasure>,
    pub(super) raw_copy: Option<ScannedModuleCopy>,
    pub(super) raw_rows: Vec<ScannedModule>,
    pub(super) raw_storage: Option<ResourceLease>,
    pub(super) raw: Option<RetainedScannedInputs>,
    pub(super) auth_index: usize,
    pub(super) auth_set: BTreeSet<ProcessViewId>,
    pub(super) auth_storage: Option<ResourceLease>,
    pub(super) auth_retired_after: Option<ProcessViewId>,
    pub(super) rebind_authority: Option<ClaimAuthority>,
    pub(super) rebind: ScannedRebindCursor,
    pub(super) plan: plan::ConservativePlanCursor,
    pub(super) facts: CollectedFacts,
    pub(super) handoff: Option<Box<RetiredFileHandoff>>,
    pub(super) backing_storage: Option<ResourceLease>,
    pub(super) removed_index: usize,
    pub(super) removed_included: usize,
    pub(super) removed_measure: Option<RetainedInputMeasure>,
    pub(super) removed_copy: Option<SlotCopy>,
    pub(super) removed_rows: Vec<plan::Slot>,
    pub(super) removed_storage: Option<ResourceLease>,
    pub(super) removed: Option<RetainedRetirementInput>,
    pub(super) ticket: Option<CollectedRetirementTicket>,
    pub(super) mutated: bool,
    pub(super) native_poll_since: Option<std::time::Instant>,
    pub(super) native_cancel_since: Option<std::time::Instant>,
    pub(super) native_cancel_owed: bool,
    pub(super) deferral_done: bool,
    pub(super) partial_deferred: bool,
    pub(super) installed: bool,
    pub(super) install_step: u8,
    pub(super) install_index: usize,
    pub(super) install_invalidated: bool,
    pub(super) retired_backing: Option<Box<GraphBacking>>,
    pub(super) old_claims: BTreeMap<SelectionClaimKey, SelectionClaim>,
    pub(super) old_tables: BTreeMap<SelectionTableKey, SelectionTableFact>,
    pub(super) old_corroboration: Vec<(BTreeSet<PinnedObjectId>, &'static str)>,
    pub(super) old_fallbacks: Vec<ManifestFallback>,
    pub(super) consume: ConsumeCursor,
    pub(super) reclaim_step: u8,
    pub(super) reclaim_forgotten: bool,
    pub(super) verdict: Option<Verdict>,
    pub(super) first_error: Option<String>,
    pub(super) partial_noted: bool,
    pub(super) retained_error: Option<anyhow::Error>,
}

impl CollectedGraph {
    pub(super) fn new(storage: ResourceLease) -> Self {
        Self {
            phase: GraphPhase::Intake,
            _storage: storage,
            intake_after: None,
            unproven: 0,
            epoch: 0,
            pins_revision: 0,
            plan_slots: 0,
            sel_count: (0, 0),
            sel_storage: None,
            sel_retired: BTreeSet::new(),
            sel_rejected: BTreeSet::new(),
            sel_after_view: None,
            sel_after_key: None,
            selection: None,
            pins: PinnedConservativeCursor::new(),
            raw_index: 0,
            raw_included: 0,
            raw_measure: None,
            raw_copy: None,
            raw_rows: Vec::new(),
            raw_storage: None,
            raw: None,
            auth_index: 0,
            auth_set: BTreeSet::new(),
            auth_storage: None,
            auth_retired_after: None,
            rebind_authority: None,
            rebind: ScannedRebindCursor::new(),
            plan: plan::ConservativePlanCursor::new(),
            facts: CollectedFacts::new(),
            handoff: None,
            backing_storage: None,
            removed_index: 0,
            removed_included: 0,
            removed_measure: None,
            removed_copy: None,
            removed_rows: Vec::new(),
            removed_storage: None,
            removed: None,
            ticket: None,
            mutated: false,
            native_poll_since: None,
            native_cancel_since: None,
            native_cancel_owed: false,
            deferral_done: false,
            partial_deferred: false,
            installed: false,
            install_step: 0,
            install_index: 0,
            install_invalidated: false,
            retired_backing: None,
            old_claims: BTreeMap::new(),
            old_tables: BTreeMap::new(),
            old_corroboration: Vec::new(),
            old_fallbacks: Vec::new(),
            consume: ConsumeCursor::new(),
            reclaim_step: 0,
            reclaim_forgotten: false,
            verdict: None,
            first_error: None,
            partial_noted: false,
            retained_error: None,
        }
    }
}
