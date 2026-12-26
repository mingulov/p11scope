//! SPDX-License-Identifier: GPL-3.0-or-later
//! SPDX-FileCopyrightText: 2026 Denis Mingulov
//! split-from: src/discovery/inventory_coordinator.rs

use super::*;

owned_state! {
    /// What the last applied scan pass left for the next one.
    pub(crate) struct ScanPass {
        /// This pass's attach-decision notes for the verbose per-pass
        /// lines: replaced by every absorb, read by the progress
        /// renderer. Empty passes (and old runs) render no lines.
        last_pass_decisions: DecisionLog,
        /// Endpoints and objects the attach set added since the capture facade
        /// last took them. Bounded by the endpoint budget: every endpoint
        /// enters exactly once.
        pending_targets: TargetDelta,
        /// Pass transients (the catalog, the lowering) awaiting their drop
        /// on the long-lived reclaim worker; the handoff never waits (D3).
        pass_reclaim: crate::inventory::PassReclaim,
        /// Per-pid (generation start-time, maps digest) from the last
        /// applied pass: the next collection's deep-scan skip priors.
        /// Replaced wholesale per applied pass (a pid the pass never saw
        /// carries no prior and scans); discarded passes record nothing.
        maps_prior: BTreeMap<u32, (Option<u64>, u64)>,
        /// Watch-feeding (admitted or partial) object groups from the last
        /// applied pass: prior catalog object index -> mapper pids. The next
        /// collection re-decodes one live stable member per group as its
        /// representative, so the group's object is pinned every pass and
        /// its stable peers confirm as maps matches without a flap.
        /// Dangling indices (impossible in production) file as per-pid
        /// singletons, failing toward never-skip. Replaced wholesale with
        /// the digests; discarded passes record nothing.
        mapper_groups_prior: BTreeMap<usize, BTreeSet<u32>>,
        /// Processes the next pass owes no scan while their maps stay as
        /// they are, each with whether it holds a provider.
        settled_prior: BTreeMap<u32, bool>,
        /// The processes some pass has looked at, with the digest of their
        /// maps then (none: unreadable). While the digest holds, "no deep
        /// scan examined what it maps" is not true of them.
        looked: BTreeMap<crate::discovery::scan_pass::MemberTask, Option<u64>>,
        /// Whether the last applied pass left nobody to look at.
        all_looked: bool,
        passes: u64,
    }
}

impl ScanPass {
    pub(crate) fn new() -> Self {
        Self {
            last_pass_decisions: DecisionLog::default(),
            pending_targets: TargetDelta::default(),
            pass_reclaim: crate::inventory::PassReclaim::new(),
            maps_prior: BTreeMap::new(),
            mapper_groups_prior: BTreeMap::new(),
            settled_prior: BTreeMap::new(),
            looked: BTreeMap::new(),
            all_looked: false,
            passes: 0,
        }
    }

    /// Records who was looked at, and forgets who has exited.
    pub(crate) fn note_looked(
        &mut self,
        tasks: impl IntoIterator<Item = (crate::discovery::scan_pass::MemberTask, Option<u64>)>,
    ) {
        self.looked.extend(tasks);
        self.looked.retain(|(pid, start), _| {
            crate::process::process_start_time(*pid)
                .is_ok_and(|live| start.is_none_or(|start| start == live))
        });
    }

    /// The looked-at processes, by pid.
    pub(crate) fn looked(&self) -> BTreeMap<u32, Option<u64>> {
        self.looked
            .iter()
            .map(|((pid, _), digest)| (*pid, *digest))
            .collect()
    }

    pub(crate) fn set_all_looked(&mut self, all_looked: bool) {
        self.all_looked = all_looked;
    }

    pub(crate) fn all_looked(&self) -> bool {
        self.all_looked
    }

    /// How many passes were applied so far.
    pub(crate) fn number(&self) -> u64 {
        self.passes
    }

    /// The pass being applied is over; returns the next one's number.
    pub(crate) fn advance(&mut self) -> u64 {
        self.passes += 1;
        self.passes
    }

    /// The worker that drops a pass's large leftovers.
    pub(crate) fn reclaim(&mut self) -> &mut crate::inventory::PassReclaim {
        &mut self.pass_reclaim
    }

    /// What the next scan may skip: digests per process, the processes
    /// that mapped each watched object, and those owed nothing.
    pub(crate) fn leave_priors(
        &mut self,
        digests: BTreeMap<u32, (Option<u64>, u64)>,
        mappers: BTreeMap<usize, BTreeSet<u32>>,
        settled: BTreeMap<u32, bool>,
    ) {
        self.maps_prior = digests;
        self.mapper_groups_prior = mappers;
        self.settled_prior = settled;
    }

    /// Whether `pid` was owed nothing after the last applied pass, and if
    /// so whether it held a provider.
    pub(super) fn settled(&self, pid: u32) -> Option<bool> {
        self.settled_prior.get(&pid).copied()
    }
}

/// What one inventory pass scans: one named process, or the machine.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum InventoryScope {
    Pid(u32),
    System,
}

/// What one scan pass concluded. Registry mutations staged by the pass
/// stay invisible until `commit_batch` publishes them.
#[derive(Debug, Clone)]
pub(crate) struct PassReport {
    pub pass: u64,
    /// Members observed this pass: deep-scanned plus maps-matched.
    pub scanned: usize,
    /// Of `scanned`, the members attributed by exact maps identity (C1b).
    pub maps_matched: usize,
    pub native_callers: usize,
    pub scan_callers: usize,
    pub engine_changed: bool,
    pub pending_refresh: Vec<CallerId>,
    pub events: Vec<CallerEvent>,
    /// Per-stage wall time of the pass: the catalog collection's stages
    /// plus reconcile, native scans, and projection.
    pub timings: crate::timing::StageTimings,
}

/// Static reason carried when a scan defers past its deadline. The
/// refresh request stays pending (no commit ran), so the next pass with
/// a fresh deadline retries the same owner.
pub(super) const DEADLINE_DEFERRED: &str =
    "inventory scan deadline passed; the scan defers to the next pass";

/// Rolling-backstop cadence for the cross-pass deep-scan skip: each
/// pass withholds digest priors for one cohort (`pid % N ==
/// passes % N`) and re-proves it, so an in-place file swap (same
/// maps, new bytes) surfaces within N passes at uniform cost (no
/// full-rescan pass). Ordinary maps changes rescan on the very next
/// pass; the backstop only bounds the exotic same-maps swap.
pub(crate) const SKIP_BACKSTOP_EVERY: u64 = 4;

/// Test snapshot of the pass-owned state the demand step must not
/// touch; see [`InventoryCoordinator::pass_state_snapshot_for_test`].
#[cfg(test)]
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct PassStateSnapshot {
    pub(crate) passes: u64,
    pub(crate) maps_prior: BTreeMap<u32, (Option<u64>, u64)>,
    pub(crate) mapper_groups_prior: BTreeMap<usize, BTreeSet<u32>>,
    pub(crate) ever_enumerated: BTreeSet<(u32, Option<u64>)>,
    pub(crate) post_pass_exec_newcomers: BTreeSet<(u32, Option<u64>)>,
    pub(crate) pending_exec_newcomers: BTreeMap<u32, u8>,
    pub(crate) short_lived_never_scanned: u64,
    pub(crate) short_lived_untracked: u64,
    pub(crate) last_scan_progress: Option<(usize, usize, usize)>,
    pub(crate) scanned_owners: BTreeSet<ProcessViewId>,
    pub(crate) churned_owners: BTreeSet<ProcessViewId>,
    pub(crate) completed_scan_pass: bool,
    pub(crate) walk_incomplete_passes: u64,
    pub(crate) scan_freshness: BTreeSet<(u32, Option<u64>)>,
}

/// Collapse per-view `--module` hint-miss notes into per-pass scope misses.
///
/// Every deep-scanned view reports each hint it does not map, so hints by
/// views notes reach the registry: at system scale (121 hints, ~475 views)
/// that drowns the gap store (~49k suppressed gaps) and hides real loss. A
/// hint the scan matched in any hint-examining view — or that maps identity
/// attributed to a catalog object — is mapped: its miss notes are noise and
/// drop. A hint missed everywhere is owed one pid-less scope answer. Match
/// state comes from this pass's own notes and statuses, never from
/// re-statting hints (fd and maps device domains must not be compared).
/// Silence is a match only for views that evaluated hints: kernel threads
/// and refused-initial scans are inventoried but hint-silent, so they
/// never appear in `examining`.
pub(super) fn collapse_hint_misses(
    examining: &BTreeSet<u32>,
    object_paths: &BTreeSet<&str>,
    notes: &[crate::inspect_system::PidGap],
) -> Vec<crate::inspect_system::PidGap> {
    let mut missed: BTreeMap<&str, BTreeSet<u32>> = BTreeMap::new();
    let mut kept: Vec<crate::inspect_system::PidGap> = Vec::with_capacity(notes.len());
    for note in notes {
        if note.reason == crate::discovery::scan::HINT_NOT_MAPPED_REASON
            && let Some(pid) = note.pid
        {
            missed.entry(note.subject.as_str()).or_default().insert(pid);
        } else {
            kept.push(note.clone());
        }
    }
    for (subject, pids) in missed {
        let matched =
            object_paths.contains(subject) || examining.iter().any(|pid| !pids.contains(pid));
        if !matched {
            kept.push(crate::inspect_system::PidGap {
                pid: None,
                subject: subject.into(),
                reason: crate::discovery::scan::HINT_NOT_MAPPED_REASON.into(),
                generic: false,
            });
        }
    }
    kept
}

impl<Source: ProcessSource> InventoryCoordinator<Source> {
    /// Whether the capture has seen the `--module` library `hint` since a
    /// pass missed it: then that miss is no longer true to report.
    pub(crate) fn hint_was_seen(&self, hint: &str) -> bool {
        self.engine
            .budget
            .module_sightings()
            .was_used(std::path::Path::new(hint))
            || self
                .registry
                .modules()
                .any(|module| module.paths.contains(hint))
    }

    pub(crate) fn passes(&self) -> u64 {
        self.scan_pass.passes
    }

    #[cfg(test)]
    pub(crate) fn maps_priors_for_test(&self) -> BTreeMap<u32, (Option<u64>, u64)> {
        self.scan_pass.maps_prior.clone()
    }

    /// Typed pass-heap reclaim counts (N2): the terminal stall
    /// disclosure reads the worker-busy and held counts here instead
    /// of parsing gap text.
    pub(crate) fn reclaim_counts(&self) -> crate::inventory::ReclaimCounts {
        self.scan_pass.pass_reclaim.counts()
    }

    /// Tests only: pose a stalled pass-heap reclaim (one held value, no
    /// running worker), so scan-tail twins can prove the terminal stall
    /// disclosure exactly. Deterministic: no worker thread starts.
    #[cfg(test)]
    pub(crate) fn pose_reclaim_stall_for_test(&mut self) {
        self.scan_pass.pass_reclaim.pose_stall_for_test();
    }

    /// Takes what the attach set added since the last take: new endpoints
    /// in ID order plus newly retained objects, never a whole plan. The
    /// capture facade (Task 6 C3) is the production consumer; until it
    /// lands only tests take.
    #[cfg_attr(not(test), allow(dead_code))]
    pub(crate) fn take_target_delta(&mut self) -> TargetDelta {
        std::mem::take(&mut self.scan_pass.pending_targets)
    }

    /// Whether a target delta pends (pre-arm proved offsets absorbed before
    /// passes): the lane's activation extend carries it instead of waiting
    /// for the first pass.
    pub(crate) fn has_pending_targets(&self) -> bool {
        !self.scan_pass.pending_targets.endpoints.is_empty()
            || !self.scan_pass.pending_targets.objects.is_empty()
            || !self.scan_pass.pending_targets.info_revoked.is_empty()
    }

    /// One scan pass: collect the scope, reconcile caller incarnations
    /// (attempting a native owner per newly admitted pid), scan every
    /// native owner through the core, and project scan-lane mappings.
    /// Every staged fact publishes at the next `commit_batch`, never
    /// before. `identity` supplies the owner lane's exact image per pid, or
    /// none (the scan lane: `ScanOnlyIdentity`). Hints and hooks are the
    /// engine's, fixed for the run. Production collects through
    /// `collector` (C5.7) and applies with `apply_catalog`.
    #[cfg(test)]
    pub(crate) fn scan_pass(
        &mut self,
        scope: &InventoryScope,
        max_scan_pids: Option<usize>,
        guard: &mut dyn ImageGuard,
        identity: &mut dyn NativeIdentity<Source::Pin>,
        deadline_ns: u64,
        now_ns: u64,
    ) -> Result<PassReport> {
        let catalog = self.collector(
            *scope,
            max_scan_pids,
            scopekit_cgroup::walk::CollectionProgress::new(),
        )()?;
        Ok(self.apply_catalog(catalog, guard, identity, deadline_ns, now_ns))
    }

    /// Name each departed generation whose unfinished scan the prune
    /// just dropped: one counted loss row per generation, attributed by
    /// pid. The dropped cursors held the only record that the member's
    /// decode never finished; without this row its exit mid-scan would
    /// read as converged.
    pub(super) fn name_pruned_unfinished_scans(
        &mut self,
        generations: BTreeMap<(u32, u64), (usize, usize)>,
    ) {
        for ((pid, _), (decoded, total)) in generations {
            self.registry.record_gap(RegistryGap {
                caller: None,
                module: None,
                pid: Some(pid),
                subject: MEMBER_EXITED_MID_SCAN_SUBJECT.into(),
                reason: member_exited_mid_scan_reason(pid, decoded, total),
                budget: None,
                units: None,
            });
        }
    }

    /// Fold an inventory-native pass's `--exclude-module` records into
    /// the engine budget, where `excluded_snapshot` reports them. The
    /// collector budgets that record these are per-pass copies; the
    /// engine budget is the run's report sink. Aggregation dedupes
    /// repeats, so multi-pass accumulation is idempotent.
    pub(super) fn absorb_catalog_excluded(
        &mut self,
        excluded: Vec<crate::discovery::scan::ExcludedRecord>,
    ) {
        for record in excluded {
            self.engine.budget.push_excluded(record);
        }
    }

    /// Whether this pass re-proved a member's mappings byte-identical to
    /// the prior applied pass: the sweep digest and its beside-read
    /// generation both match. Both sides must be present — the same proof
    /// the deep-scan skip set trusts — so a first pass retains nothing.
    pub(super) fn maps_identity_unchanged(
        &self,
        pid: u32,
        catalog: &crate::inspect_system::Catalog,
    ) -> bool {
        match (
            self.scan_pass.maps_prior.get(&pid),
            catalog.sweep_digests.get(&pid),
        ) {
            (Some(prior), Some(current)) => prior == current,
            _ => false,
        }
    }

    /// The admitted modules a count update's endpoint resolves to (F7):
    /// the update-side twin of [`Self::witness_modules`] — the
    /// endpoint must be in the attach set and name the update's
    /// object. `Err` fails closed (the pair re-resolves pending with
    /// no modules and finalizes dropped).
    pub(super) fn update_modules_for_endpoint(
        &self,
        endpoint: EndpointId,
        object: AttachObjectId,
    ) -> Result<Vec<ModuleKey>, ()> {
        let entry = self.attach_set.endpoint(endpoint).ok_or(())?;
        if entry.object != object {
            return Err(());
        }
        self.admitted_modules_for_endpoint(endpoint).map_err(|_| ())
    }

    /// The registry modules a row witnesses: every admitted module whose
    /// recorded membership holds the row's endpoint (the same endpoint set
    /// a watch negates). The endpoint must be the attach set's, in the
    /// row's object. No key equality is joined here: endpoints and their
    /// memberships come from the attach set's retained pins.
    pub(super) fn witness_modules(&self, row: &WitnessRow) -> Result<Vec<ModuleKey>, String> {
        let endpoint = self
            .attach_set
            .endpoint(row.endpoint)
            .ok_or_else(|| format!("endpoint {} is not in the attach set", row.endpoint.0))?;
        if endpoint.object != row.object {
            return Err(format!(
                "endpoint {} belongs to another attach object than the row names",
                row.endpoint.0
            ));
        }
        self.admitted_modules_for_endpoint(row.endpoint)
    }

    /// The admitted modules recording `endpoint` as a member: distinct
    /// registry keys — one module never counts as two sharers. Shared
    /// by witness rows ([`Self::witness_modules`]) and count updates
    /// ([`Self::update_modules_for_endpoint`]).
    pub(super) fn admitted_modules_for_endpoint(
        &self,
        endpoint: EndpointId,
    ) -> Result<Vec<ModuleKey>, String> {
        let modules: BTreeSet<ModuleKey> = self
            .attach_set
            .modules_with_member(endpoint)
            .filter(|key| {
                key.object.device.major != 0
                    || key.object.device.minor != 0
                    || key.object.inode != 0
            })
            .map(|key| {
                ModuleKey::physical(
                    key.object.device.major,
                    key.object.device.minor,
                    key.object.inode,
                    Some(key.sha256.clone()),
                    "",
                )
            })
            .collect();
        if modules.is_empty() {
            return Err(format!(
                "no admitted module records endpoint {} as a member",
                endpoint.0
            ));
        }
        Ok(modules.into_iter().collect())
    }

    /// The attach set absorbs one pass's Inventory lowering: its delta
    /// joins the pending targets, its gaps stage in the registry, and its
    /// verdicts return for the catalog projection. The lowering — the
    /// aggregate pins and their fds included — drops on return; the set
    /// keeps only the objects it retained.
    pub(super) fn absorb_lowering(
        &mut self,
        lowering: Option<crate::inspect_system::CatalogLowering>,
    ) -> BTreeMap<AttachModuleKey, AttachVerdict> {
        let Some(lowering) = lowering else {
            return BTreeMap::new();
        };
        let absorbed = self.attach_set.absorb(&lowering.plan, &lowering.pins);
        // DEMO-4: retain this pass's reconciled scan modules and
        // their aggregate pins for one no-manifest scan-seal
        // attempt after the pass (consumed there; never more than
        // one pass's lowering is held). Only when the run will
        // actually attempt that seal: the stash's pins would
        // otherwise outlive broad admission for providers it
        // never took.
        let crate::inspect_system::CatalogLowering {
            plan,
            pins,
            modules,
        } = lowering;
        if self.scan_mint.wants_scan_sources() && !modules.is_empty() {
            self.stash_scan_mint_sources((modules, pins));
        } else {
            if self.scan_mint.wants_scan_sources() {
                // A scan that reconciled no provider (complete or
                // partial) replaces the stash too: a stale stash would
                // let a provider that left count as present on the next
                // settle peek. The empty stash mints no subset, so the
                // settle takes it as a failed peek (streaks restart).
                self.stash_scan_mint_sources((
                    Vec::new(),
                    crate::discovery::identity::PinnedObjects::empty(),
                ));
            }
            // The lowering is the pass's largest transient and was built
            // on the collector thread; free it on the reclaim worker so
            // its arena pages return to the kernel instead of staying
            // resident on the main thread's heap. Its pinned module fds
            // close there too, so a close blocked on a wedged FUSE
            // daemon never stops the main loop (D3).
            self.scan_pass.pass_reclaim.hand_off((plan, pins, modules));
        }
        self.record_absorbed(absorbed)
    }

    pub(super) fn record_absorbed(
        &mut self,
        absorbed: AbsorbOutcome,
    ) -> BTreeMap<AttachModuleKey, AttachVerdict> {
        // Keymeta Task 7 (spec §17.4): the attach-side counted
        // `info_aliased_endpoint` gap rides the absorb outcome into
        // the join.
        for _ in 0..absorbed.info_aliased {
            self.info.join_mut().note_aliased_endpoint();
        }
        // Revoked endpoints: their rows reject at ingest from now
        // on, and the capture clears their cells on the next extend.
        for id in &absorbed.info_revoked {
            self.info.revoke(*id);
        }
        self.scan_pass
            .pending_targets
            .info_revoked
            .extend(absorbed.info_revoked);
        self.scan_pass.pending_targets.append(absorbed.delta);
        self.scan_pass.last_pass_decisions = absorbed.decisions;
        for gap in absorbed.gaps {
            self.registry.record_gap(RegistryGap {
                caller: None,
                module: None,
                pid: None,
                subject: gap.subject,
                reason: gap.reason,
                budget: gap
                    .budget
                    .map(|(resource, limit, requested)| BudgetRefusal {
                        resource,
                        limit,
                        requested,
                    }),
                units: None,
            });
        }
        absorbed.verdicts
    }

    /// Snapshot the identity summary for output without blocking: a detached
    /// collection worker may hold the lock across session creation
    /// indefinitely, and the report path must never wait on it. A poisoned
    /// lock recovers its inner state, as before. When the lock is held,
    /// stages the summary-unavailable gap and yields no snapshot; output
    /// then omits the summary and the gap discloses why. Call after the run
    /// loop, before the terminal commit, so the gap (if any) renders.
    /// Post-loop no worker starts, so a free lock stays free: every output
    /// omission has its gap, and a healthy run snapshots identically.
    pub(crate) fn snapshot_identity_summary(
        &mut self,
        shared: &crate::inspect_system::IdentityShared,
    ) -> Option<crate::inspect_system::IdentitySummary> {
        match shared.try_lock() {
            Ok(guard) => Some(guard.summary()),
            Err(std::sync::TryLockError::Poisoned(poison)) => Some(poison.into_inner().summary()),
            Err(std::sync::TryLockError::WouldBlock) => {
                self.note_scope_gap(
                    crate::inspect_system::IDENTITY_SUMMARY_UNAVAILABLE_SUBJECT.into(),
                    crate::inspect_system::identity_summary_unavailable_reason(),
                );
                None
            }
        }
    }

    /// Stage the pass-heap reclaim stall gap at the terminal commit
    /// when the reclaim worker was busy or still holds transients (a
    /// close blocked, e.g. on a stopped FUSE daemon). True when a gap
    /// was staged.
    pub(crate) fn disclose_reclaim_stall(&mut self) -> bool {
        let counts = self.reclaim_counts();
        if counts.worker_busy == 0 && counts.held == 0 {
            return false;
        }
        self.note_scope_gap(
            "pass-heap reclaim stalled".into(),
            super::counts::reasons::reclaim_stall_reason(counts),
        );
        true
    }

    /// A collection the stop discarded before apply: inspect the dropped
    /// catalog, read-only over admission, for members the coordinator
    /// never admitted. Attributable members that map a provider —
    /// deep-scan provider tables or interfaces, or a maps-match against
    /// a pinned provider — leave one named gap for their unobserved
    /// calls; unscanned members (`NotSelected` past the cap, or
    /// `Unreadable` whose member gaps drop with the catalog) leave one
    /// bounded gap naming their unknown provider mappings, so an
    /// in-window process enumerated only in a discarded collection is
    /// never silent. Provider-free and newcomer-free discards stay
    /// silent. Cgroup retained collections carry transaction state
    /// rather than final scan verdicts, so provider mappings there stay
    /// unjudged.
    pub(crate) fn note_discarded_collection(
        &mut self,
        collected: &crate::inventory_capture::CollectedPass,
    ) {
        let crate::inventory_capture::CollectedPass::Legacy(Ok(catalog)) = collected else {
            return;
        };
        let mut provider_pids: BTreeSet<u32> = BTreeSet::new();
        for object in &catalog.objects {
            for observation in &object.observations {
                if !observation.tables.is_empty() || !observation.interfaces.is_empty() {
                    provider_pids.insert(observation.pid);
                }
            }
        }
        for process in &catalog.processes {
            if self.adapter.live_id(process.pid).is_some() {
                continue;
            }
            if !process.status.attributable() {
                continue;
            }
            let maps_provider = process.status == crate::inspect_system::MemberStatus::MapsMatched
                || provider_pids.contains(&process.pid);
            if maps_provider {
                // Same phenomenon class as the discovery Engine's
                // stop-time mark, reworded for this seam: the mapping may
                // predate the stop; the drop happened while stopping.
                self.note_scope_gap(
                    "live inventory transaction".into(),
                    "a process mapping a provider was dropped before it was admitted, while the capture was stopping; its calls were not observed".into(),
                );
                break;
            }
        }
        let mut unscanned: BTreeSet<u32> = BTreeSet::new();
        for process in &catalog.processes {
            if self.adapter.live_id(process.pid).is_some() {
                continue;
            }
            if !matches!(
                process.status,
                crate::inspect_system::MemberStatus::NotSelected { .. }
                    | crate::inspect_system::MemberStatus::Unreadable { .. }
            ) || super::newcomers::unchanged_unread(catalog, process)
            {
                continue;
            }
            unscanned.insert(process.pid);
        }
        if !unscanned.is_empty() {
            let listed: Vec<u32> = unscanned.iter().copied().collect();
            let pids = Self::bounded_pid_list(unscanned.len(), &listed);
            self.note_scope_gap(
                "dropped collection coverage".into(),
                format!(
                    "calls of {} process(es) may be missing: they were in the dropped collection and were not scanned; their provider mappings are unknown ({pids})",
                    unscanned.len()
                ),
            );
        }
    }

    /// Test-only scripted maps-domain answers by path (strict when
    /// set).
    #[cfg(test)]
    pub(crate) fn set_scripted_maps_identities(
        &mut self,
        answers: std::collections::HashMap<String, scopekit_identity::KernelExeId>,
    ) {
        self.exec_stash
            .exe_resolver
            .set_scripted_maps_identities(answers);
    }

    /// This pass's attach-decision notes, for the verbose per-pass
    /// lines. Replaced by every absorb.
    pub(crate) fn attach_decisions(&self) -> &DecisionLog {
        &self.scan_pass.last_pass_decisions
    }

    /// Stages decision notes without an absorb, so the progress
    /// renderer test can pin the verbose lines directly.
    #[cfg(test)]
    pub(crate) fn stage_decisions_for_test(&mut self, decisions: DecisionLog) {
        self.scan_pass.last_pass_decisions = decisions;
    }

    /// Test quiescence for FD-census tests: the reclaim worker drops
    /// handed values asynchronously, so a census right after a pass
    /// races it. Drive the custody and wait until every handed value
    /// has dropped. False on timeout (a stuck worker). Production
    /// never waits.
    #[cfg(test)]
    pub(crate) fn wait_reclaim_idle(&mut self, timeout: std::time::Duration) -> bool {
        self.scan_pass.pass_reclaim.wait_reclaim_idle(timeout)
    }

    /// Refuse one scan pass after `stop` (H6 slice 2): no pass number is
    /// consumed and nothing is scanned, reconciled, or projected.
    pub(super) fn stopped_pass_report(&mut self, what: &str) -> PassReport {
        self.registry.record_gap(RegistryGap {
            caller: None,
            module: None,
            pid: None,
            subject: "scan refused after stop".into(),
            reason: format!(
                "the coordinator stopped; {what} starts no new scan, attach, \
                 successor admission, or retry"
            ),
            budget: None,
            units: None,
        });
        PassReport {
            pass: self.scan_pass.passes,
            scanned: 0,
            maps_matched: 0,
            native_callers: 0,
            scan_callers: 0,
            engine_changed: false,
            pending_refresh: Vec::new(),
            events: Vec::new(),
            timings: crate::timing::StageTimings::new(),
        }
    }

    /// Share the bounded, original held-file proofs of the attach set and of
    /// the manifests with the next collection. Scan-pinned callers need not
    /// own an Engine view. The semantic capture watches the manifests' files
    /// before a scan has filled the attach set, and a scan that mapped one
    /// again would end every process's load of it.
    pub(super) fn collector_budget(
        &self,
        budget: crate::discovery::scan::CaptureWorkBudget,
        semantic_capture_live: bool,
    ) -> crate::discovery::scan::CaptureWorkBudget {
        let budget = budget.with_module_sightings(self.engine.budget.module_sightings());
        let objects: BTreeSet<_> = self
            .attach_set
            .endpoints()
            .map(|entry| entry.object)
            .collect();
        let manifests = self.scan_mint.inputs().watched_targets();
        let targets: Vec<_> = objects
            .into_iter()
            .filter_map(|object| self.attach_set.target(object))
            .chain(&manifests)
            .collect();
        // Any live native owner may watch these retained files. This negative
        // snapshot includes changed/unproved targets that the positive mapped
        // identity cache deliberately refuses; it grants no proof authority.
        let exclusions = if self.coverage.capture().is_some() || semantic_capture_live {
            crate::discovery::kernel_identity::KernelAnchorExclusions::from_targets(
                targets.iter().copied(),
            )
        } else {
            crate::discovery::kernel_identity::KernelAnchorExclusions::default()
        };
        let mut out = budget
            .with_retained_mapped_identities(
                crate::discovery::identity::RetainedMappedIdentities::from_targets(targets),
            )
            .with_kernel_anchor_exclusions(exclusions);
        // The collector budget is a fresh copy, but it scans for this
        // run: it inherits the run's `--exclude-module` inputs so
        // inventory-native passes skip and record excluded files.
        out.set_excludes(self.engine.budget.excludes().to_vec());
        out
    }

    /// The pass's collection as an owned job (Task 6 C5.7): it reads
    /// `/proc` only, over its own copies of the run's fixed hints and hooks,
    /// and hands back its catalog. It borrows nothing of the coordinator, so
    /// it can run on a worker thread while the caller keeps servicing the
    /// native capture; every registry and binder mutation stays with
    /// `apply_catalog` on the caller's thread.
    pub(crate) fn collector(
        &self,
        scope: InventoryScope,
        max_scan_pids: Option<usize>,
        progress: scopekit_cgroup::walk::CollectionProgress,
    ) -> impl FnOnce() -> Result<crate::inspect_system::Catalog> + Send + 'static {
        // The catalog lowers its admission under the Inventory policy and
        // budget the attach set enforces, never the Detailed slot ceiling
        // `inspect` reports.
        let cgroup_requires_transaction =
            matches!(self.engine.inputs.scope(), Scope::Cgroup { .. });
        let policy = crate::plan::AdmissionPolicy::Inventory(self.attach_set.budget());
        let hints = self.engine.inputs.module_hints().to_vec();
        let hooks = self.engine.inputs.hooks().clone();
        let manifests = self.count_manifests.clone();
        let (prior_objects, prior_bytes) = self.prearm_watch.charged();
        let mut budget =
            self.collector_budget(crate::discovery::scan::CaptureWorkBudget::default(), false);
        budget.set_progress(progress);
        let tiers = self.tiers_for_selection();
        let priors = self.priors_for_collection();
        let arrivals = self.newcomers.arrivals();
        move || {
            if cgroup_requires_transaction {
                bail!("cgroup inventory requires the bounded scoped collection job");
            }
            let collected = match scope {
                InventoryScope::Pid(pid) => {
                    crate::inspect_system::collect_pid_with_count_manifests(
                        pid,
                        &hints,
                        &hooks,
                        policy,
                        budget,
                        &manifests,
                        prior_objects,
                        prior_bytes,
                    )
                }
                InventoryScope::System => crate::inspect_system::collect_with_count_manifests(
                    &hints,
                    &hooks,
                    max_scan_pids,
                    policy,
                    budget,
                    &tiers,
                    &manifests,
                    prior_objects,
                    prior_bytes,
                    &priors,
                    false,
                ),
            };
            collected.map(|mut catalog| {
                let ended = arrivals.load(std::sync::atomic::Ordering::SeqCst);
                catalog.arrivals_seen = Some(ended);
                catalog
            })
        }
    }

    /// The D3d System pass with capture-owned identity state: the job
    /// shares the `Send` disclosure state plus the one capture-owned
    /// session, taken for this pass and returned afterwards. PID scope
    /// ignores the handle and stays userspace without identity output.
    pub(crate) fn collector_with_identity(
        &self,
        scope: InventoryScope,
        max_scan_pids: Option<usize>,
        shared: crate::inspect_system::IdentityShared,
        semantic_capture_live: bool,
        progress: scopekit_cgroup::walk::CollectionProgress,
    ) -> impl FnOnce() -> Result<crate::inspect_system::Catalog> + Send + 'static {
        let cgroup_requires_transaction =
            matches!(self.engine.inputs.scope(), Scope::Cgroup { .. });
        let policy = crate::plan::AdmissionPolicy::Inventory(self.attach_set.budget());
        let hints = self.engine.inputs.module_hints().to_vec();
        let hooks = self.engine.inputs.hooks().clone();
        let manifests = self.count_manifests.clone();
        let (prior_objects, prior_bytes) = self.prearm_watch.charged();
        let mut budget = self.collector_budget(
            crate::discovery::scan::CaptureWorkBudget::default(),
            semantic_capture_live,
        );
        budget.set_progress(progress);
        let tiers = self.tiers_for_selection();
        let priors = self.priors_for_collection();
        let arrivals = self.newcomers.arrivals();
        move || {
            if cgroup_requires_transaction {
                bail!("cgroup inventory requires the bounded scoped collection job");
            }
            let collected = match scope {
                InventoryScope::Pid(pid) => {
                    crate::inspect_system::collect_pid_with_count_manifests(
                        pid,
                        &hints,
                        &hooks,
                        policy,
                        budget,
                        &manifests,
                        prior_objects,
                        prior_bytes,
                    )
                }
                InventoryScope::System => crate::inspect_system::collect_system_with_identity(
                    &hints,
                    &hooks,
                    max_scan_pids,
                    policy,
                    shared,
                    budget,
                    &tiers,
                    &manifests,
                    prior_objects,
                    prior_bytes,
                    &priors,
                ),
            };
            collected.map(|mut catalog| {
                let ended = arrivals.load(std::sync::atomic::Ordering::SeqCst);
                catalog.arrivals_seen = Some(ended);
                catalog
            })
        }
    }

    /// One pass with no scan behind it: the collection failed after at
    /// least one successful pass (a `--pid` target that exited
    /// mid-observation, a transient enumeration loss). Lifecycle still
    /// reconciles — pins and exit proofs need no scan — while live
    /// callers become unscanned-uncertain and the failure is a gap.
    /// Never a silent skip, and never a reason to drop the run.
    pub(crate) fn observe_empty_pass(
        &mut self,
        guard: &mut dyn ImageGuard,
        identity: &mut dyn NativeIdentity<Source::Pin>,
        reason: &str,
        now_ns: u64,
    ) -> PassReport {
        if self.stop.is_stopped() {
            return self.stopped_pass_report("an empty pass");
        }
        self.pairs.begin_catalog_pass();
        let mut resolver = AuthorityResolver {
            engine: &mut self.engine,
            owners: &mut self.native_owners,
            guard,
            identity,
            native_failures: Vec::new(),
            scan_pinned: 0,
        };
        let mut events = if matches!(resolver.engine.inputs.scope(), Scope::Cgroup { .. }) {
            self.adapter.reconcile_scoped(now_ns, &mut || true)
        } else {
            // Detection runs per incarnation, after its validation:
            // admissions order against detection time, never the
            // pass-start clock (F7a).
            self.adapter.reconcile_detected(
                &BTreeSet::new(),
                &mut |pid| resolver.resolve(pid),
                now_ns,
                &mut crate::attach::monotonic_ns,
            )
        };
        if self.adapter.take_detection_clock_failed() {
            self.leader_exit.clocks_diverged(&mut self.binder);
        }
        let (native_failures, scan_pinned) = resolver.finish();
        self.apply_reconcile_events(&events, now_ns);
        self.record_authority_gaps(native_failures, scan_pinned);
        events.extend(self.revalidate_for_exec_coverage(identity, now_ns));
        let live: Vec<CallerId> = self
            .adapter
            .records()
            .filter(|record| !record.retired)
            .map(|record| record.id)
            .collect();
        for caller in &live {
            self.registry.note_member_unscanned(*caller);
            self.semantic_tail.physically_uncertain(*caller);
        }
        self.registry.record_gap(RegistryGap {
            caller: None,
            module: None,
            pid: None,
            subject: "scan pass produced no observation".into(),
            reason: reason.to_string(),
            budget: None,
            units: None,
        });
        self.reconcile_count_eligibility(identity, &mut RecoveryWorkBudget::new());
        let native_callers = live
            .iter()
            .filter(|caller| self.native_owners.owner_of(**caller).is_some())
            .count();
        let pass = self.scan_pass.passes;
        self.advance_pass_clock();
        PassReport {
            pass,
            scanned: 0,
            maps_matched: 0,
            native_callers,
            scan_callers: live.len().saturating_sub(native_callers),
            engine_changed: false,
            pending_refresh: Vec::new(),
            events,
            timings: crate::timing::StageTimings::new(),
        }
    }

    /// The cursor's tiers projected to pids for the next selection:
    /// examined, retry and demoted sets with live start-time matching
    /// (a recycled pid reads fresh). Never-attempted members are any
    /// pid in no set.
    pub(super) fn tiers_for_selection(&self) -> crate::discovery::scan_pass::MemberTiers {
        self.engine
            .budget
            .pass_owner_ref()
            .cursor()
            .tiers_for_selection(|pid| crate::process::process_start_time(pid).ok())
    }

    /// The deep-scan skip priors for the next collection: the last
    /// applied pass's per-pid digests of the processes owed nothing,
    /// minus the rolling-backstop cohort (`pid % N == passes % N`, re-proved this pass), plus
    /// the watch-feeding mapper groups (representatives ride every
    /// pass, so peers always confirm). Before the first pass both
    /// maps are empty and everything scans.
    pub(crate) fn priors_for_collection(&self) -> crate::inspect_system::ScanPriors {
        let cohort = self.scan_pass.passes % SKIP_BACKSTOP_EVERY;
        let digests: BTreeMap<u32, (Option<u64>, u64)> = self
            .scan_pass
            .maps_prior
            .iter()
            .filter(|(pid, _)| u64::from(**pid) % SKIP_BACKSTOP_EVERY != cohort)
            .filter(|(pid, _)| self.scan_pass.settled(**pid).is_some())
            .map(|(pid, prior)| (*pid, *prior))
            .collect();
        let holders = digests
            .keys()
            .filter(|pid| self.scan_pass.settled(**pid) == Some(true))
            .copied()
            .collect();
        crate::inspect_system::ScanPriors {
            digests,
            mapper_groups: self.scan_pass.mapper_groups_prior.clone(),
            holders,
        }
    }
}
