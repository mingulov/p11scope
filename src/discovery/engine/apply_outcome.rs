//! SPDX-License-Identifier: GPL-3.0-or-later
//! SPDX-FileCopyrightText: 2026 Denis Mingulov <denis@mingulov.com>
//! split-from: src/discovery/engine.rs

use super::*;

/// One file-identity proof for owned run-tree learning (E1): a
/// provider module's owning view, display path and resolved pin
/// object, plus the loader program named under the proving view's
/// pidfd (or the finite unknown when the loader was already gone).
/// Both proof paths (the watch's synchronous scans and the live
/// apply path) lower to this before staging; staging never
/// re-resolves a bare pid, so a recycled pid is never named. The
/// proof also carries the scan's decoded module (tables and
/// interfaces): learning persists them as run-persistent scan
/// inputs, so a getter-only provider (hidden symbols, no exports
/// to pre-arm) still attaches its table functions without waiting
/// for frame admission.
///
/// Naming is charged: producers build proofs unnamed
/// (`loader_exe: None, loader_unknown_reason: None`) and the
/// consumer names each proof under its proving pidfd only once a
/// stride credit is available (INV-2). Retired-prover (CARRIED)
/// proofs arrive pre-named to the finite unknown (no pidfd ever
/// existed to name under); tests may also pass pre-named proofs,
/// which stage without further naming.
#[derive(Clone)]
pub(super) struct OwnedLearnProof {
    pub(super) view: ProcessViewId,
    pub(super) path: String,
    pub(super) object: PinnedObjectId,
    pub(super) loader_exe: Option<String>,
    pub(super) loader_unknown_reason: Option<&'static str>,
    pub(super) module: ScannedModule,
}

pub(super) struct LiveCandidate {
    pub(super) pinned: PinnedObjects,
    pub(super) modules: Vec<ReconciledModule>,
    pub(super) plan: plan::AttachPlan,
    pub(super) delta: plan::AttachDelta,
    pub(super) views: BTreeSet<ProcessViewId>,
    pub(super) corroboration: Vec<(BTreeSet<PinnedObjectId>, &'static str)>,
    pub(super) manifest_fallbacks: Vec<ManifestFallback>,
    pub(super) selection_claims: BTreeMap<SelectionClaimKey, SelectionClaim>,
    pub(super) selection_tables: BTreeMap<SelectionTableKey, SelectionTableFact>,
    pub(super) selection_admission: Option<PendingSelectionAdmission>,
    pub(super) manifest_selection_admissions: Vec<ManifestSelectionAdmission>,
    pub(super) manifest_inventory_slots: BTreeMap<plan::AttachKey, plan::Slot>,
    pub(super) loader_plan_proof: Option<LoaderPlanProof>,
    pub(super) exec_preservations: Vec<PreparedPreservation>,
    pub(super) exec_completions: Vec<PreparedCompletedRearm>,
    /// The list getters that a scan of a living process asked a counting hook
    /// for. No table needs to contain them.
    pub(super) asked_getters: BTreeSet<plan::AttachKey>,
    /// Whether a full rebuild produced this candidate. Committing one
    /// re-establishes rebuild stability; cached, hand-built and post-build
    /// mutated candidates do not.
    pub(super) built_by_full_rebuild: bool,
    /// Hooks were taken out because their file changed. An apply of this
    /// candidate is not all that was asked for.
    pub(super) left_out: bool,
    /// Whether `modules` is an unchanged clone of the committed rows
    /// (the cached/unchanged paths). Committing one skips the
    /// named/held rebuild: row naming is identical, and releases and
    /// allocations maintain the held set incrementally, so the sets
    /// stay exact without a per-commit O(M+R) walk (INV-2). Any full
    /// rebuild, post-build mutation or hand-built candidate sets false.
    pub(super) modules_unchanged: bool,
}

impl LiveCandidate {
    /// The processes whose new hooks after an exec this candidate completes.
    pub(super) fn completed_rearms(&self) -> BTreeSet<(ProcessViewId, u64)> {
        self.exec_completions
            .iter()
            .map(|prepared| (prepared.view, prepared.serial))
            .collect()
    }
}

impl LiveCandidate {
    /// Hooks that a rebuild derives were cut out of this candidate to be tried
    /// again. Its commit must not count as a proved rebuild, even when it
    /// repeats an equally cut plan: then nothing would try them again.
    pub(super) fn holds_hooks_back(&mut self) {
        self.built_by_full_rebuild = false;
    }

    /// Whether hooks are missing that this candidate would attach.
    pub(super) fn brings_hooks(&self) -> bool {
        !self.delta.new.is_empty() || !self.delta.replace.is_empty()
    }

    pub(super) fn has_exec_receipts(&self) -> bool {
        !self.exec_preservations.is_empty() || !self.exec_completions.is_empty()
    }
}

pub(super) struct StartPublicationSnapshot {
    pub(super) plan: plan::AttachPlan,
    pub(super) pinned: PinnedObjects,
    pub(super) discovery: render::DiscoveryEvidence,
    pub(super) modules: Vec<ReconciledModule>,
    pub(super) corroboration: Vec<(BTreeSet<PinnedObjectId>, &'static str)>,
    pub(super) manifest_fallbacks: Vec<ManifestFallback>,
    pub(super) views: BTreeSet<ProcessViewId>,
    pub(super) next_selection_binding_id: Option<u64>,
    pub(super) selection_bindings: BTreeMap<u64, SelectionBindingFact>,
    pub(super) selection_claims: BTreeMap<SelectionClaimKey, SelectionClaim>,
    pub(super) selection_tables: BTreeMap<SelectionTableKey, SelectionTableFact>,
}

/// What one `apply_candidate` actually did. `committed` used to conflate all
/// three, so a preflight refusal and a conservative post-mutation retirement
/// both spoke with an accepted candidate's authority.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub(super) enum ApplyDisposition {
    /// Nothing was mutated: canonical identity, plan, and links are unchanged,
    /// and every retry intent the candidate would have consumed is retained.
    #[default]
    Refused,
    /// The original static ownership is retiring on the Session worker. Only
    /// its historical inactive prefix is published; all retry intent survives.
    Deferred,
    /// Links were mutated and the Engine kept a cleaned, conservatively retired
    /// state. It consumed its retry intent but owns no positive follow-up.
    ConservativeRetirement,
    /// The candidate became the Engine's exact current state. Only this may
    /// authorize positive provider/history facts, pause completeness, dynamic
    /// export work, and loader follow-up.
    Accepted,
}

#[derive(Default)]
pub(super) struct ApplyOutcome {
    pub(super) disposition: ApplyDisposition,
    pub(super) changed: bool,
    pub(super) stale_views: BTreeSet<ProcessViewId>,
    pub(super) missing_contexts: Vec<LoaderContextId>,
    pub(super) static_completions: Vec<(BTreeSet<PinnedTimingKey>, Option<u64>)>,
    pub(super) static_failures: BTreeSet<PinnedTimingKey>,
    /// The same blocked slots by exact hook site, for the attach debt: only
    /// the hook that was blocked may pay it. A slot whose module has no
    /// timing key is here too.
    pub(super) static_failure_targets: BTreeSet<BlockedStaticTarget>,
    pub(super) newly_rejected_keys: BTreeSet<ObjectKey>,
    pub(super) selection_authorized: bool,
    /// Inventory newcomers (`extra_views`) this apply left unpublished: none
    /// of their pins, modules or links were committed (U-07).
    pub(super) unpublished_views: BTreeSet<ProcessViewId>,
    /// Inventory newcomers that ended before this apply and had no provider.
    /// They are part of `unpublished_views`.
    pub(super) left_newcomers: BTreeSet<ProcessViewId>,
    /// A newcomer that brought a provider ended before this apply. Nothing was
    /// done: the caller leaves it out and builds the plan again.
    pub(super) given_back: Option<Box<(LiveCandidate, CandidateAdmission)>>,
    /// Inventory newcomers whose modules and links this apply committed. The
    /// caller must retain their views, whatever the disposition is.
    pub(super) published_newcomers: BTreeSet<ProcessViewId>,
    /// A detach failed and the apply blocked additions for the cycle
    /// (PD-T3-1): the one-shot retire/replace detach, a partial new-slot
    /// cleanup detach, or a replacement detach — before or after any link
    /// mutation. Loader arming reads this to keep loud cleanup failures
    /// on the record path instead of misreading an accepted close as a
    /// silent sibling denial.
    pub(super) detach_failed: bool,
    /// The apply refused via the proven-exit silent abort (stale only by
    /// dead views, empty delta): nothing mutated, nothing marked. A loader
    /// arm denied only by this abort defers to a re-arm instead of
    /// recording an unbound context.
    pub(super) silent_proven_exit_abort: bool,
    /// The candidate went without the hooks in files that changed.
    pub(super) left_out: bool,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) struct DiscoveryBatchOutcome {
    pub(crate) changed: bool,
    pub(crate) required_complete: bool,
}

/// Outcome of one between-frames backlog opportunity: whether dispatch
/// changed engine state (`changed`, the same resync signal a frame's batch
/// outcome carries), whether the pass moved work forward at all
/// (`progressed`: fresh acquisition, retained-queue shrinkage through
/// dispatch, a selected pressure attempt, or a state change), and whether
/// more backlog remains after it (`pending`). The run loop sleeps nothing
/// only when work remains *and* the pass progressed; a no-progress
/// pending outcome returns to the normal readiness wait instead of
/// hot-looping a stuck clock/capacity condition. A parked rotation reads
/// back through `pending`, never as a separate loop signal. Pure queue
/// cycling — a take or pull shed back whole — is not progress.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) struct BacklogOutcome {
    pub(crate) changed: bool,
    pub(crate) progressed: bool,
    pub(crate) pending: bool,
}

/// The plan slots a refused or closed apply leaves unattached.
#[derive(Clone, Default)]
pub(super) struct BlockedStatic {
    pub(super) modules: BTreeSet<PinnedTimingKey>,
    pub(super) targets: BTreeSet<BlockedStaticTarget>,
}

impl ApplyOutcome {
    /// All of this static work was left unattached.
    pub(super) fn note_blocked(&mut self, blocked: BlockedStatic) {
        self.static_failures.extend(blocked.modules);
        self.static_failure_targets.extend(blocked.targets);
    }

    /// One plan slot was left unattached.
    pub(super) fn note_blocked_slot(
        &mut self,
        slot: &plan::Slot,
        owners: &BTreeMap<plan::ModuleId, PinnedTimingKey>,
        modules: &[plan::ModuleSummary],
        pins: &PinnedObjects,
    ) {
        self.static_failures.extend(slot_timing_keys(slot, owners));
        self.static_failure_targets
            .extend(slot_timing_targets(slot, owners, modules, pins));
    }
}
