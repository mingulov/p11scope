//! SPDX-License-Identifier: GPL-3.0-or-later
//! SPDX-FileCopyrightText: 2026 Denis Mingulov
//! split-from: src/inspect_system.rs

use super::*;

mod kernel_pass;
mod probe;
pub(in crate::inspect_system) use kernel_pass::{
    PassAttempt, attribute_pass_with_kernel, decide_pass_attempt, no_route_userspace_witness,
    take_session_for_pass,
};
#[cfg(test)]
pub(in crate::inspect_system) use kernel_pass::{
    apply_kernel_fallback, note_anchor_setup_fallback, session_setup_admitted,
};
pub(in crate::inspect_system) use probe::live_create_session;
#[cfg(test)]
pub(in crate::inspect_system) use probe::map_live_load_error;
pub(crate) use probe::{
    ProbeDir, forced_kernel_refusal, load_error_is_permission, preflight_forced_kernel,
};

#[allow(clippy::too_many_arguments)]
pub(super) fn collect_identity(
    hints: &[PathBuf],
    hooks: &HookRegistry,
    max_scan_pids: Option<usize>,
    policy: AdmissionPolicy,
    identity: bool,
    budget: CaptureWorkBudget,
    tiers: &crate::discovery::scan_pass::MemberTiers,
    manifests: &[PathBuf],
    prior_objects: usize,
    prior_bytes: u64,
    priors: &ScanPriors,
    one_shot: bool,
) -> Result<(Catalog, Option<ExaminedCustody>)> {
    // The shield launch instant: read at the funnel mouth, before any
    // scan read, so a call observed later in the pass cannot prove an
    // absence against this catalog.
    let collection_start_ns = monotonic_ns();
    let mut timings = StageTimings::new();
    // One table for the run: member pins and manifest objects share
    // the same cap, since member pins stay held across members.
    let mut handles = HandleTable::new(crate::fd_budget::MAX_CONCURRENT_LIBRARY_HANDLES);
    // Hold the count manifests' rows before the member scans below
    // can take them: without the reservation a full table would
    // starve the Trusted manifest pins.
    reserve_count_manifest_rows(&mut handles, manifests, &budget);
    let (mut collection, mut custody) = if identity {
        collect_members_identity(
            hints,
            hooks,
            max_scan_pids,
            &mut timings,
            true,
            budget,
            true,
            tiers,
            priors,
            &mut handles,
            one_shot,
        )
    } else {
        (
            collect_members(
                hints,
                hooks,
                max_scan_pids,
                &mut timings,
                budget,
                tiers,
                priors,
                &mut handles,
                one_shot,
            ),
            None,
        )
    };
    let stats = OutcomeStats {
        enumerated: collection.enumerated.len(),
        proc_list_failed: collection.proc_list_failed,
    };
    if decide_system_outcome(stats) == SystemOutcome::HardError {
        return Err(proc_list_system_error(&collection));
    }
    progress!("p11scope: lowering scan-only admission and rendering...");
    let bind_start = monotonic_ns();
    let mut bound = bind_collection(&mut collection);
    timings.span(StageKind::Bind, "assemble", bind_start, monotonic_ns());
    // Stall-detection heartbeat at the phase boundary (no-op unless an
    // inventory collector installed the sink): the read/member bumps
    // cover the I/O phases; this bounds the pure-compute gap so only a
    // true stall waits out the window.
    collection.budget.progress_bump();
    // The confirmation reads run here: after the deep scans, while the
    // aggregate pins (and their fds) are held, before the pure assembly.
    let confirm_start = monotonic_ns();
    // C7 A5: past the shard threshold the confirmation reads are sharded
    // by contiguous pid ranges (and replayed in pid order). Otherwise the
    // serial path runs, with the proof stats on a bounded pool that lives
    // for this confirmation stage only (DR-C1b-3); the shards never nest
    // that pool.
    let shards = shard_count(collection.sweep.len(), shard_threads());
    let (segment_policy, reservations) = if let Some(held) = &mut custody {
        let ready = !held.failed()
            && collection.budget.check_deadline_now().is_none()
            && collection.budget.poll_collection(0);
        let census = if ready {
            let census = SegmentPolicy::try_snapshot(shard_threads(), collection.sweep.len());
            if collection.budget.check_deadline_now().is_some()
                || !collection.budget.poll_collection(0)
            {
                Err(crate::discovery::sweep_attribution::FD_CENSUS_REASON.into())
            } else {
                census
            }
        } else {
            Err(crate::discovery::sweep_attribution::FD_CENSUS_REASON.into())
        };
        let segment_policy =
            identity_confirmation_policy(held, census).map_err(anyhow::Error::msg)?;
        (segment_policy, held.owner.clone())
    } else {
        let policy = SegmentPolicy::snapshot(shard_threads(), collection.sweep.len());
        (policy, ReservationOwner::new(policy))
    };
    let attribute = |pools: ProofPools<'_>| {
        // Single-shot sweeps run no kernel run at all: refused overlay
        // keys prove through the private witness session under the
        // no-route budget (the first-pass window covers them all).
        // Without overlay keys the hook answers plain userspace and no
        // query runs, exactly like the policy path before.
        let mut witness = crate::discovery::overlay_witness::KernelSweepWitness::with_budget(
            crate::discovery::overlay_witness::OVERLAY_SWEEP_WITNESS_QUERIES_PER_PASS_NO_ROUTE,
        );
        attribute_sweep_with(
            &mut collection,
            &bound,
            &bound.aggregate,
            |sweep, unavailable, selected, index, budget| {
                crate::discovery::confirm_shards::attribute_unselected_capture_excluded_with_witness(
                    sweep,
                    unavailable,
                    selected,
                    index,
                    budget,
                    segment_policy,
                    &reservations,
                    shards,
                    &|| OsConfirmIo::with_pools(pools),
                    &bound.aggregate,
                    &mut witness,
                    0,
                    0,
                )
                .0
            },
        )
    };
    let attributed =
        with_confirmation_pools(shards, segment_policy, proof_stat_threads(), attribute);
    timings.span(StageKind::Scan, "confirm", confirm_start, monotonic_ns());
    // Stall-detection heartbeat at the phase boundary (see above).
    collection.budget.progress_bump();
    prepare_count_manifests(
        &mut collection,
        &mut bound,
        manifests,
        prior_objects,
        prior_bytes,
        &mut handles,
        one_shot,
    );
    let assemble_start = monotonic_ns();
    let mut catalog = assemble(
        collection,
        bound,
        attributed,
        policy,
        collector_admission_scope(hints, false),
    );
    timings.span(StageKind::Plan, "assemble", assemble_start, monotonic_ns());
    catalog.stage_timings = timings;
    // A failed clock read stays unmeasured (None): no shield, old
    // absence behavior. Never a silent zero stamp.
    catalog.collection_start_ns = collection_start_ns;
    progress!("p11scope: collector {}", handles.diagnostic_line());
    Ok((catalog, custody))
}

/// The exact post-bind integration branch. A strict refusal closes custody
/// and permits only the bounded immediate fallback on the same owner. It
/// cannot trigger another census or restore batch workers.
pub(super) fn identity_confirmation_policy(
    held: &mut ExaminedCustody,
    census: Result<SegmentPolicy, String>,
) -> Result<SegmentPolicy, String> {
    let strict_policy = census.as_ref().ok().copied();
    if held.reconcile_census(census).is_ok() {
        Ok(strict_policy.expect("successful reconciliation has a complete census"))
    } else {
        // Unknown headroom serializes confirmation to the bounded
        // immediate path, which still consults the overlay witness per
        // pid; a witness-less fallback would refuse every overlay range
        // (run17). Verbose-only and rare: only census failures land
        // here, and default text output stays concise.
        progress!(
            "p11scope: sweep confirmation fell back to serial immediate proving: {}",
            crate::discovery::sweep_attribution::FD_CENSUS_REASON
        );
        let policy = SegmentPolicy::fallback_proving();
        held.owner.reconcile(policy).map_err(lease_refusal)?;
        Ok(policy)
    }
}

/// Immediate work keeps its FD-free proof pool even when the population
/// selected shards. Parallel batch workers avoid nested range workers.
pub(super) fn with_confirmation_pools<R>(
    shards: usize,
    policy: SegmentPolicy,
    threads: usize,
    body: impl FnOnce(ProofPools<'_>) -> R,
) -> R {
    ProofStatPool::scoped(threads, |pool| {
        body(ProofPools {
            batch: if shards > 1 && policy.workers > 1 {
                None
            } else {
                pool
            },
            immediate: pool,
        })
    })
}

// ---------------------------------------------------------------------------
// D3d: system sweep identity backend selection, sessions and disclosure.
// ---------------------------------------------------------------------------

/// Resolved system sweep identity backend (D3d): the approved
/// `observation.identity.backend` vocabulary.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum IdentityBackend {
    Userspace,
    Kernel,
}

impl IdentityBackend {
    pub(crate) fn label(self) -> &'static str {
        match self {
            Self::Userspace => "userspace",
            Self::Kernel => "kernel",
        }
    }
}

/// Capture-level identity disclosure: the approved `{backend, fallback}`
/// shape. No coverage counters, no PIDs, paths or raw errors: `fallback`
/// is a finite label (or `label: detail` for the fixed target-run-limit
/// detail) or null.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct IdentitySummary {
    pub backend: IdentityBackend,
    pub fallback: Option<String>,
}

impl IdentitySummary {
    pub(crate) fn json(&self) -> serde_json::Value {
        serde_json::json!({
            "backend": self.backend.label(),
            "fallback": self.fallback,
        })
    }
}

/// Finite kernel-selection failure cause (D3d): sanitized, no paths,
/// PIDs, verifier text or probe detail. Verifier rejection stays
/// `load_failed` even when its errno is EACCES; it is never a
/// capability skip.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum IdentityUnavailable {
    NoBtf,
    KernelFixMissing,
    NoTaskIterPidfd,
    NumberingMismatch,
    NumberingUnknown,
    PermissionDenied,
    LoadFailed,
    ProbeFailed,
    /// Lazy session setup refused before opening anything: the FD
    /// headroom cannot cover the setup/probe peak.
    FdHeadroom,
}

impl IdentityUnavailable {
    pub(crate) fn label(self) -> &'static str {
        match self {
            Self::NoBtf => "no_btf",
            Self::KernelFixMissing => "kernel_fix_missing",
            Self::NoTaskIterPidfd => "no_task_iter_pidfd",
            Self::NumberingMismatch => "numbering_mismatch",
            Self::NumberingUnknown => "numbering_unknown",
            Self::PermissionDenied => "permission_denied",
            Self::LoadFailed => "load_failed",
            Self::ProbeFailed => "probe_failed",
            Self::FdHeadroom => "fd_headroom",
        }
    }

    /// The sanitized deny: the label only, never the raw detail.
    pub(crate) fn from_kernel_deny(deny: crate::attach::identity_iter::KernelDeny) -> Self {
        match deny {
            crate::attach::identity_iter::KernelDeny::FixMissing => Self::KernelFixMissing,
            crate::attach::identity_iter::KernelDeny::NoTaskIterPidfd => Self::NoTaskIterPidfd,
            crate::attach::identity_iter::KernelDeny::NoBtf(_) => Self::NoBtf,
        }
    }
}

/// Typed PID-numbering outcome for identity eligibility.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum IdentityNumbering {
    Agree,
    Mismatch,
    Unknown,
}

/// Typed BTF eligibility outcome.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum IdentityBtf {
    Ok,
    FixMissing,
    NoTaskIterPidfd,
    NoBtf,
}

/// Typed injected capability/probe source (D3d): every selection input
/// is a finite enum, never a raw string. Production reads the live host
/// (numbering, BTF, strict load, functional probe); tests inject each
/// arm deterministically without BPF.
pub(crate) trait IdentityChecks: Send {
    fn numbering(&self) -> IdentityNumbering;
    fn btf(&self) -> IdentityBtf;
    /// File-descriptor headroom above the census reserve, for the lazy
    /// session-setup reservation. Production runs the strict census;
    /// the injected test source answers from its canned headroom.
    fn setup_headroom(&self) -> Result<usize, String>;
    /// Full strict-load plus functional-probe validation, returning a
    /// fresh loaded session on success. Production loads BPF; the
    /// injected test source answers from its canned outcome.
    fn create_session(
        &self,
    ) -> Result<crate::discovery::kernel_identity::IdentitySession, IdentityUnavailable>;
}

/// The production capability source: live numbering, live BTF, real
/// strict loads and the real functional probe.
pub(crate) struct LiveIdentityChecks;

impl IdentityChecks for LiveIdentityChecks {
    fn numbering(&self) -> IdentityNumbering {
        let numbering = crate::pidns::numbering();
        if numbering.agrees() {
            return IdentityNumbering::Agree;
        }
        match (&numbering.observer, &numbering.proc_view) {
            (crate::pidns::ObserverPidNs::Unknown(_), _)
            | (_, crate::pidns::ProcView::Unserved(_)) => IdentityNumbering::Unknown,
            _ => IdentityNumbering::Mismatch,
        }
    }

    fn btf(&self) -> IdentityBtf {
        match crate::attach::identity_iter::ensure_kernel_identity_btf() {
            Ok(_) => IdentityBtf::Ok,
            Err(crate::attach::identity_iter::KernelDeny::FixMissing) => IdentityBtf::FixMissing,
            Err(crate::attach::identity_iter::KernelDeny::NoTaskIterPidfd) => {
                IdentityBtf::NoTaskIterPidfd
            }
            Err(crate::attach::identity_iter::KernelDeny::NoBtf(_)) => IdentityBtf::NoBtf,
        }
    }

    fn setup_headroom(&self) -> Result<usize, String> {
        SegmentPolicy::try_snapshot(0, 0).map(|policy| policy.headroom)
    }

    fn create_session(
        &self,
    ) -> Result<crate::discovery::kernel_identity::IdentitySession, IdentityUnavailable> {
        live_create_session()
    }
}

/// Capture-owned identity state (D3d): selection, resolved backend, first
/// finite fallback, cost threshold, the injected checks, and the one
/// capture-owned kernel session. All fields are `Send`: each collection job
/// takes the session for its pass and returns it afterwards, so session
/// lifetime (loaded capability, generation, sticky status and counters)
/// survives across passes while pass lifetime (held files, arenas, scope,
/// pins, records) stays per-pass. No cross-pass identity cache beyond the
/// session itself: every pass installs fresh anchors under a fresh
/// generation.
pub(crate) struct IdentityRunShared {
    pub(super) selection: crate::cli::IdentityBackendSelection,
    pub(super) backend: IdentityBackend,
    pub(super) fallback: Option<String>,
    pub(super) threshold: Option<usize>,
    pub(super) auto_ineligible: bool,
    pub(super) loaded: bool,
    pub(super) session_failed: bool,
    pub(super) next_generation: u64,
    pub(super) session: Option<crate::discovery::kernel_identity::IdentitySession>,
    pub(super) checks: Box<dyn IdentityChecks>,
    pub(super) sweep_witness_rotation: u64,
    pub(super) sweep_witness_denominator: usize,
}

pub(crate) type IdentityShared = std::sync::Arc<std::sync::Mutex<IdentityRunShared>>;

/// The subject of the scope gap a run stages when output cannot read the
/// identity summary: a collection worker that had not returned still held
/// the shared state, so the report omits the summary instead of waiting on
/// the lock.
pub(crate) const IDENTITY_SUMMARY_UNAVAILABLE_SUBJECT: &str = "identity summary unavailable";

/// The summary-unavailable gap reason. Deterministic (no wall times) so
/// twins pin it exactly.
pub(crate) fn identity_summary_unavailable_reason() -> String {
    "the identity state was still held by a collection worker that had not \
     returned, so the identity summary is omitted"
        .to_string()
}

// The capture-owned session crosses to the collection worker inside the
// shared handle: the whole state (including the loaded BPF object) is Send.
pub(super) fn _identity_shared_is_send() {
    fn assert_send<T: Send>() {}
    assert_send::<IdentityShared>();
}

impl IdentityRunShared {
    /// New capture state. Forced kernel must have passed
    /// [`preflight_forced_kernel`] before sinks exist; auto starts
    /// unresolved (userspace until its first proof selects kernel).
    pub(crate) fn new(
        selection: crate::cli::IdentityBackendSelection,
        checks: Box<dyn IdentityChecks>,
    ) -> Self {
        let (backend, threshold) = match selection {
            crate::cli::IdentityBackendSelection::Userspace => (IdentityBackend::Userspace, None),
            crate::cli::IdentityBackendSelection::Kernel => (IdentityBackend::Kernel, None),
            crate::cli::IdentityBackendSelection::Auto => (
                IdentityBackend::Userspace,
                Some(crate::discovery::kernel_identity::AUTO_KERNEL_PROOF_PID_THRESHOLD),
            ),
        };
        Self {
            selection,
            backend,
            fallback: None,
            threshold,
            auto_ineligible: false,
            loaded: false,
            session_failed: false,
            next_generation: 1,
            session: None,
            checks,
            sweep_witness_rotation: 0,
            sweep_witness_denominator: 0,
        }
    }

    /// New capture state preloaded with the forced-kernel preflight session:
    /// the one eligibility probe already ran before sinks existed, so proof
    /// passes install on it without a second load.
    pub(crate) fn new_with_session(
        selection: crate::cli::IdentityBackendSelection,
        checks: Box<dyn IdentityChecks>,
        session: crate::discovery::kernel_identity::IdentitySession,
    ) -> Self {
        let mut shared = Self::new(selection, checks);
        shared.session = Some(session);
        shared
    }

    /// This pass's witness window over refused candidates: the
    /// start offset plus the previous pass's refused count (the
    /// modulo; 0 bootstraps to an order window on the first pass).
    pub(super) fn witness_window(&self) -> (u64, usize) {
        (self.sweep_witness_rotation, self.sweep_witness_denominator)
    }

    /// The witness window for tests (privileged cells assert rotation).
    #[cfg(test)]
    pub(crate) fn witness_window_for_test(&self) -> (u64, usize) {
        self.witness_window()
    }

    /// Advance the witness window by this pass's spent queries, and
    /// record this pass's refused count as the next denominator
    /// (`None` when no witness scan ran, or a zero refused count, keeps
    /// the previous denominator: a pass that counts no candidates spends
    /// no queries, so the next pass continues past the spent queries
    /// instead of rebootstrapping; 0 spent leaves the start alone, so
    /// the next pass restarts from the same offset instead of skipping a
    /// candidate it never proved).
    pub(super) fn advance_witness_rotation(&mut self, spent: u32, refused: Option<usize>) {
        self.sweep_witness_rotation = self.sweep_witness_rotation.wrapping_add(u64::from(spent));
        if let Some(refused) = refused.filter(|refused| *refused > 0) {
            self.sweep_witness_denominator = refused;
        }
    }

    #[cfg(test)]
    pub(crate) fn with_threshold(
        selection: crate::cli::IdentityBackendSelection,
        threshold: Option<usize>,
        checks: Box<dyn IdentityChecks>,
    ) -> Self {
        let mut shared = Self::new(selection, checks);
        shared.threshold = threshold;
        shared
    }

    pub(crate) fn summary(&self) -> IdentitySummary {
        IdentitySummary {
            backend: self.backend,
            fallback: self.fallback.clone(),
        }
    }

    #[cfg(test)]
    pub(crate) fn loaded(&self) -> bool {
        self.loaded
    }

    pub(super) fn note_fallback(&mut self, reason: &str) {
        if self.fallback.is_none() {
            self.fallback = Some(reason.to_string());
        }
    }

    pub(super) fn note_selection_fallback(&mut self, reason: IdentityUnavailable) {
        self.note_fallback(reason.label());
    }
}

/// The finite runtime-fallback rendering: `label` alone, or
/// `label: detail` for the fixed target-run-limit detail.
pub(super) fn runtime_fallback_label(
    reason: crate::discovery::kernel_identity::KernelFallbackReason,
) -> String {
    match reason.detail() {
        Some(detail) => format!("{}: {detail}", reason.label()),
        None => reason.label().to_string(),
    }
}

/// Observes batch-level userspace fallback inside kernel attribution:
/// delegates every batch to the kernel proof and records the first
/// finite fallback reason. Per-request `None` answers inside an
/// otherwise-kernel batch (unvisited/demoted/ineligible) stay in the
/// session ledger; this wrapper sees batch decisions only.
pub(super) struct FallbackObservingProof<'a, P> {
    pub(super) inner: &'a mut P,
    pub(super) first_fallback:
        std::cell::Cell<Option<crate::discovery::kernel_identity::KernelFallbackReason>>,
}

impl<P> FallbackObservingProof<'_, P> {
    pub(super) fn observed(
        &self,
    ) -> Option<crate::discovery::kernel_identity::KernelFallbackReason> {
        self.first_fallback.get()
    }
}

impl<P: crate::discovery::confirm_shards::SegmentProof>
    crate::discovery::confirm_shards::SegmentProof for FallbackObservingProof<'_, P>
{
    fn prove<'r>(
        &'r mut self,
        batch: &crate::discovery::confirm_shards::AcceptedBatch<'_>,
        budget: &mut CaptureWorkBudget,
        resources: &IoResources,
    ) -> crate::discovery::kernel_identity::ProofDecision<'r> {
        let decision = self.inner.prove(batch, budget, resources);
        let fallback = match &decision {
            crate::discovery::kernel_identity::ProofDecision::Userspace(reason)
            | crate::discovery::kernel_identity::ProofDecision::UserspaceExceptOverlay {
                reason,
                ..
            } => Some(crate::discovery::kernel_identity::KernelFallbackReason::from(*reason)),
            crate::discovery::kernel_identity::ProofDecision::Kernel(_) => None,
        };
        if let Some(reason) = fallback
            && self.first_fallback.get().is_none()
        {
            self.first_fallback.set(Some(reason));
        }
        decision
    }
}

/// Collect `--system` for inventory with D3d identity selection: custody
/// plus userspace or kernel sweep proof per the capture-owned shared
/// state, assembled under the Inventory policy. `inspect --system`
/// keeps using [`collect`] (single-shot sweep overlays prove through
/// the private witness; frozen output otherwise).
/// `prior_objects` / `prior_bytes` are already-retained capture-level
/// pins, charged against the shared manifest+pre-arm budget (packet 6.13
/// round-3, finding 3).
#[allow(clippy::too_many_arguments)]
pub(crate) fn collect_system_with_identity(
    hints: &[PathBuf],
    hooks: &HookRegistry,
    max_scan_pids: Option<usize>,
    policy: AdmissionPolicy,
    shared: IdentityShared,
    mut budget: CaptureWorkBudget,
    tiers: &crate::discovery::scan_pass::MemberTiers,
    manifests: &[PathBuf],
    prior_objects: usize,
    prior_bytes: u64,
    priors: &ScanPriors,
) -> Result<Catalog> {
    // The shield launch instant (see collect_identity).
    let collection_start_ns = monotonic_ns();
    if !matches!(policy, AdmissionPolicy::Inventory(_)) {
        return Err(anyhow::anyhow!(
            "physical identity collection requires inventory policy"
        ));
    }
    // The selection is fixed for the capture, so one read serves both the
    // custody cap below and the proof-index skip after the bind.
    let selection = shared
        .lock()
        .unwrap_or_else(|poison| poison.into_inner())
        .selection;
    // Explicit userspace loads no BPF: the deep-scan witness stays off
    // for every member scan below.
    if matches!(selection, crate::cli::IdentityBackendSelection::Userspace) {
        budget.set_explicit_userspace();
        crate::discovery::identity::do_not_ask_kernel();
    }
    let mut timings = StageTimings::new();
    // One table for the run: member pins and manifest objects share
    // the same cap, since member pins stay held across members.
    let mut handles = HandleTable::new(crate::fd_budget::MAX_CONCURRENT_LIBRARY_HANDLES);
    // Hold the count manifests' rows before the member scans below
    // can take them: without the reservation a full table would
    // starve the Trusted manifest pins.
    reserve_count_manifest_rows(&mut handles, manifests, &budget);
    let (mut collection, mut custody) = collect_members_identity(
        hints,
        hooks,
        max_scan_pids,
        &mut timings,
        true,
        budget,
        identity_takes_anchors(selection),
        tiers,
        priors,
        &mut handles,
        false,
    );
    let stats = OutcomeStats {
        enumerated: collection.enumerated.len(),
        proc_list_failed: collection.proc_list_failed,
    };
    if decide_system_outcome(stats) == SystemOutcome::HardError {
        return Err(proc_list_system_error(&collection));
    }
    progress!("p11scope: lowering scan-only admission and rendering...");
    let bind_start = monotonic_ns();
    let mut bound = bind_collection(&mut collection);
    timings.span(StageKind::Bind, "assemble", bind_start, monotonic_ns());
    // Stall-detection heartbeat at the phase boundary (see above).
    collection.budget.progress_bump();
    let confirm_start = monotonic_ns();
    // Per-pass kernel decision under the capture lock: userspace never
    // loads; auto without proof never loads; otherwise cheap checks
    // first, then at most one session attempt for this pass. Lazy
    // session init runs BEFORE the census: the setup peak is reserved
    // inside the takeout, and the census below counts the retained
    // session handles before the one-shot reconcile adopts the
    // allowance. Session FDs are unleased but counted, and no segment
    // worker or pin is live yet, so the reconcile boundary stays
    // quiescent.
    // Explicit userspace never attempts kernel, so its decision needs no
    // proof plan: skip the index build entirely (perf). The decide path
    // stays correct because userspace decides `Userspace` for either
    // `has_proof` value (see `d3d_userspace_selection_never_loads_or_probes`).
    let explicit_userspace = matches!(selection, crate::cli::IdentityBackendSelection::Userspace);
    let has_proof = if explicit_userspace {
        false
    } else {
        sweep_has_proof_plan(&collection, &bound)
    };
    let attempt = decide_pass_attempt(&shared, has_proof);
    let takeout = match &attempt {
        PassAttempt::Kernel { .. } => take_session_for_pass(&shared),
        PassAttempt::Userspace => None,
    };
    // The session takeout returned (it may have built the BPF session):
    // heartbeat so a slow-but-completing setup never looks stalled.
    collection.budget.progress_bump();
    let shards = shard_count(collection.sweep.len(), shard_threads());
    let held = custody.as_mut().expect("identity scan owns custody");
    let ready = !held.failed()
        && collection.budget.check_deadline_now().is_none()
        && collection.budget.poll_collection(0);
    let census = if ready {
        let census = SegmentPolicy::try_snapshot(shard_threads(), collection.sweep.len());
        if collection.budget.check_deadline_now().is_some() || !collection.budget.poll_collection(0)
        {
            Err(crate::discovery::sweep_attribution::FD_CENSUS_REASON.into())
        } else {
            census
        }
    } else {
        Err(crate::discovery::sweep_attribution::FD_CENSUS_REASON.into())
    };
    let segment_policy = identity_confirmation_policy(held, census).map_err(anyhow::Error::msg)?;
    let reservations = held.owner.clone();
    // No-route userspace passes prove their refused overlay keys through
    // the private witness session under the no-route budget — the only
    // prover where no kernel run exists — rotating past them exactly
    // like the kernel-pass window.
    let witness_userspace = no_route_userspace_witness(explicit_userspace, has_proof, &attempt);
    let (window_start, window_denominator) = if witness_userspace {
        let shared = shared.lock().unwrap_or_else(|poison| poison.into_inner());
        shared.witness_window()
    } else {
        (0, 0)
    };
    let mut witness_window: (u32, Option<usize>) = (0, None);
    let attributed = with_confirmation_pools(
        shards,
        segment_policy,
        proof_stat_threads(),
        |pools| match attempt {
            PassAttempt::Userspace if witness_userspace => attribute_sweep_with(
                &mut collection,
                &bound,
                &bound.aggregate,
                |sweep, unavailable, selected, index, budget| {
                    let mut witness =
                        crate::discovery::overlay_witness::KernelSweepWitness::with_budget(
                            crate::discovery::overlay_witness::OVERLAY_SWEEP_WITNESS_QUERIES_PER_PASS_NO_ROUTE,
                        );
                    let (out, refused) =
                        crate::discovery::confirm_shards::attribute_unselected_capture_excluded_with_witness(
                            sweep,
                            unavailable,
                            selected,
                            index,
                            budget,
                            segment_policy,
                            &reservations,
                            shards,
                            &|| OsConfirmIo::with_pools(pools),
                            &bound.aggregate,
                            &mut witness,
                            window_start,
                            window_denominator,
                        );
                    witness_window = (witness.used(), Some(refused));
                    out
                },
            ),
            PassAttempt::Userspace => attribute_sweep_with(
                &mut collection,
                &bound,
                &bound.aggregate,
                |sweep, unavailable, selected, index, budget| {
                    crate::discovery::confirm_shards::attribute_unselected_with_policy(
                        sweep,
                        unavailable,
                        selected,
                        index,
                        budget,
                        segment_policy,
                        &reservations,
                        shards,
                        &|| OsConfirmIo::with_pools(pools),
                    )
                },
            ),
            PassAttempt::Kernel { threshold } => attribute_pass_with_kernel(
                &shared,
                takeout,
                &mut collection,
                &bound,
                custody.take().expect("identity scan owns custody"),
                segment_policy,
                &reservations,
                shards,
                pools,
                threshold,
            ),
        },
    );
    if witness_userspace {
        let (spent, refused) = witness_window;
        let mut shared = shared.lock().unwrap_or_else(|poison| poison.into_inner());
        shared.advance_witness_rotation(spent, refused);
    }
    timings.span(StageKind::Scan, "confirm", confirm_start, monotonic_ns());
    // Stall-detection heartbeat at the phase boundary (see above).
    collection.budget.progress_bump();
    prepare_count_manifests(
        &mut collection,
        &mut bound,
        manifests,
        prior_objects,
        prior_bytes,
        &mut handles,
        false,
    );
    let assemble_start = monotonic_ns();
    let mut catalog = assemble(
        collection,
        bound,
        attributed,
        policy,
        collector_admission_scope(hints, false),
    );
    timings.span(StageKind::Plan, "assemble", assemble_start, monotonic_ns());
    catalog.stage_timings = timings;
    // A failed clock read stays unmeasured (None): no shield, old
    // absence behavior. Never a silent zero stamp.
    catalog.collection_start_ns = collection_start_ns;
    progress!("p11scope: collector {}", handles.diagnostic_line());
    Ok(catalog)
}
