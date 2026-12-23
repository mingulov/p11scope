//! SPDX-License-Identifier: GPL-3.0-or-later
//! SPDX-FileCopyrightText: 2026 Denis Mingulov <denis@mingulov.com>
//! split-from: src/semantic_capture.rs

use super::*;

impl SemanticCapture {
    pub(crate) fn new(session: &Session, limits: TickLimits) -> anyhow::Result<Self> {
        let domain = session
            .native_domain()
            .ok_or_else(|| anyhow::anyhow!("native image domain unavailable"))?;
        Self::in_domain(domain, limits)
    }

    pub(super) fn in_domain(domain: NativeDomainId, limits: TickLimits) -> anyhow::Result<Self> {
        anyhow::ensure!(
            limits.records > 0
                && limits.records <= MAX_PENDING
                && limits.scans > 0
                && limits.scans <= MAX_PENDING
                && limits.terminal_reads > 0
                && limits.terminal_reads <= MAX_INSTANCES
                && limits.bindings > 0
                && limits.bindings <= MAX_INSTANCES
                && !limits.pending_for.is_zero()
                && !limits.scan_slice.is_zero(),
            "invalid semantic work limits"
        );
        let identity = NEXT_SEMANTIC_CAPTURE
            .try_update(Ordering::Relaxed, Ordering::Relaxed, |last| {
                last.checked_add(1)
            })
            .map_err(|_| anyhow::anyhow!("semantic capture identity exhausted"))?
            + 1;
        Ok(Self {
            identity,
            router: Revised::new(InstanceRouter::new(domain, RouterLimits::default())),
            tick_quantum: None,
            limits,
            next_token: 1,
            awaiting: BTreeMap::new(),
            jobs: VecDeque::new(),
            bindings: BTreeMap::new(),
            retention_attach_ticks: current_uptime_ticks(),
            retained: BTreeMap::new(),
            terminal_cursor: 0,
            ended_tasks: BTreeMap::new(),
            late_reads: Default::default(),
            reads: read_budget::ReadBudget::new(limits.scan_slice),
            room_reads: 0,
            held_requeue_cursor: 0,
            joined_refresh_cursor: None,
            fault: 0,
            sticky: 0,
            image_failed: false,
            coverage_cause: None,
            exhausted: false,
            batch_failed: false,
            pending_discovery_status: CollectionStatus::Complete,
            stopped: false,
            #[cfg(test)]
            hold_takes_for_test: false,
            #[cfg(test)]
            fail_batches_for_test: false,
            continuity_cuts: 0,
            birth_offers_formed: 0,
            birth_cooled_withheld: 0,
            hook_misses: 0,
            miss_raises: 0,
            take_drift_tolerated: AtomicU64::new(0),
            refresh_interests: Mutex::new(RefreshInterestQueue {
                queued: BTreeMap::new(),
                post_snapshot_creates: 0,
            }),
            refresh_ingress_refused: AtomicU64::new(0),
            pending_shed: PendingShedSides {
                ingress_shed: AtomicU32::new(0),
            },
            take_refresh_scans: 0,
            take_refresh_held: None,
            take_refresh_audit_deferred: false,
            take_refresh_counts: TakeRefreshCounts::default(),
            #[cfg(test)]
            last_tick_scans_for_test: 0,
            #[cfg(test)]
            last_tick_refusals_for_test: Vec::new(),
            #[cfg(test)]
            last_refusal_by_key_for_test: BTreeMap::new(),
            #[cfg(test)]
            walk_units_for_test: 0,
            #[cfg(test)]
            first_failed_quantum_audit_for_test: None,
        })
    }

    /// The classic attested lane owns this Session and its sole cursor. This
    /// hook never reads EVENTS, allocates positions or constructs a batch.
    pub(crate) fn service_live_discovery(&mut self, session: &mut Session) {
        if self.stopped || session.native_domain() != Some(self.router.domain()) {
            self.pending_discovery_status = CollectionStatus::ReadError;
            return;
        }
        self.service_live_discovery_with(|| session.discovery_dequeue());
    }

    /// Bounded live-discovery service, shared by the running unlinked-journal
    /// machine and the linked-DD pump. Transport
    /// faults stay sticky and refuse even when an audited original needs no
    /// further H0 tick. This creates no empty-prefix or publication evidence.
    pub(crate) fn service_live_discovery_until(
        &mut self,
        session: &mut Session,
        work: usize,
        deadline: Instant,
    ) -> anyhow::Result<usize> {
        if session.native_domain() != Some(self.router.domain()) {
            self.pending_discovery_status = CollectionStatus::ReadError;
            anyhow::bail!("foreign semantic DISCOVERY Session");
        }
        self.service_live_discovery_until_with(work, deadline, || session.discovery_dequeue())
    }

    pub(super) fn service_live_discovery_until_with(
        &mut self,
        work: usize,
        deadline: Instant,
        mut dequeue: impl FnMut() -> anyhow::Result<Option<DiscoveryItem>>,
    ) -> anyhow::Result<usize> {
        if self.stopped {
            self.pending_discovery_status = CollectionStatus::ReadError;
        }
        anyhow::ensure!(
            !self.stopped && work <= crate::discovery::engine::LIVE_DISCOVERY_DRAIN_QUANTUM,
            "semantic DISCOVERY service unavailable"
        );
        let mut records = 0;
        let status = service_discovery_quantum(work, || {
            // Ending this service quantum is not an observed-empty proof.
            if Instant::now() >= deadline {
                return Ok(None);
            }
            let item = dequeue()?;
            records += usize::from(item.is_some());
            Ok(item)
        });
        self.pending_discovery_status = self.pending_discovery_status.combine(status);
        anyhow::ensure!(
            self.pending_discovery_status == CollectionStatus::Complete,
            "semantic DISCOVERY transport failed"
        );
        Ok(records)
    }

    pub(super) fn service_live_discovery_with(
        &mut self,
        dequeue: impl FnMut() -> anyhow::Result<Option<DiscoveryItem>>,
    ) {
        let status = service_discovery_quantum(
            crate::discovery::engine::LIVE_DISCOVERY_DRAIN_QUANTUM,
            dequeue,
        );
        self.pending_discovery_status = self.pending_discovery_status.combine(status);
    }

    pub(crate) fn router(&self) -> &InstanceRouter {
        &self.router
    }

    /// Arm one admitted birth mint for (image, file): the key's next
    /// continued observation reports `AdmittedFirst`. Only the
    /// coordinator's admission path calls this, after a current
    /// admission stages.
    pub(crate) fn mark_admitted_for(&mut self, image: ImageIdentity, file: u32) {
        self.router.mark_admitted(image, file);
    }

    /// Re-offer one transiently refused Joint birth for (image,
    /// file): the router evicts the key's observation so the next
    /// scan re-mints. Only the Joint machine calls this, for the
    /// coordinator's deferred dispositions. False leaves the
    /// refusal final (the coordinator discloses it as such).
    pub(crate) fn reoffer_birth_for(&mut self, image: ImageIdentity, file: u32) -> bool {
        self.router.evict_for_birth_reoffer(image, file)
    }

    /// Test-only: consume the one-observation birth cooldown a re-offer
    /// eviction armed. The quarantine-end birth twin stands in for the
    /// cooldown-sinking re-observation, so the next scan re-mints.
    #[cfg(test)]
    pub(crate) fn take_birth_reoffer_cooldown_for_test(
        &mut self,
        image: ImageIdentity,
        file: u32,
    ) -> bool {
        self.router.take_birth_reoffer_cooldown(image, file)
    }

    /// Re-arm the birth retry for every observed file of one voided
    /// image in one call (tests only; the Births tail re-arms in
    /// bounded slices). Returns how many keys re-armed.
    #[cfg(test)]
    pub(crate) fn rearm_image_for_reseed(&mut self, image: ImageIdentity) -> usize {
        self.router.rearm_image_for_reseed(image)
    }

    /// The current partition count a birth re-offer for this key walks
    /// (see [`InstanceRouter::reoffer_partitions`]).
    pub(crate) fn reoffer_partitions(&self, image: ImageIdentity, file: u32) -> usize {
        self.router.reoffer_partitions(image, file)
    }

    /// Take the router's undisclosed unarmed-at-cap birth-retry arms
    /// (see [`InstanceRouter::take_retry_unarmed_at_cap`]): the Births
    /// tail once per pass, the terminal drains for the remainder.
    pub(crate) fn take_retry_unarmed_at_cap(&mut self) -> u64 {
        self.router.take_retry_unarmed_at_cap()
    }

    /// Open one voided image's reseed re-arm on the router (see
    /// [`InstanceRouter::open_rearm`]).
    pub(crate) fn open_rearm(
        &mut self,
        image: ImageIdentity,
    ) -> Option<crate::discovery::instances::RearmCursor> {
        self.router.open_rearm(image)
    }

    /// Re-arm one bounded slice of a voided image's observed files.
    /// Only the coordinator's Births tail calls this, for its reseed
    /// work items (see [`InstanceRouter::rearm_image_slice`]).
    pub(crate) fn rearm_image_slice(
        &mut self,
        image: ImageIdentity,
        cursor: crate::discovery::instances::RearmCursor,
        limit: usize,
    ) -> crate::discovery::instances::RearmSlice {
        self.router.rearm_image_slice(image, cursor, limit)
    }

    /// Test-only router access for Births-tail fixtures that pose
    /// observed files directly.
    #[cfg(test)]
    pub(crate) fn router_mut_for_test(&mut self) -> &mut InstanceRouter {
        &mut self.router
    }

    /// Count coordinator admissions that found no binding for their
    /// image (diagnostic-only funnel beside the mark counts).
    pub(crate) fn note_admission_binding_misses_for(&mut self, misses: u64) {
        self.router.note_admission_binding_misses(misses);
    }

    /// Admitted-mint telemetry for the stop disclosure (counts only).
    pub(crate) fn admitted_mint_counts(&self) -> (u64, usize) {
        self.router.admitted_mint_counts()
    }

    /// Diagnostic-only birth-funnel formation for the stop disclosure
    /// (counts only): sighting receipts minted carrying a birth, and
    /// New/AdmittedFirst births withheld by the re-offer cooldown.
    pub(crate) fn birth_offer_counts(&self) -> (u64, u64) {
        (self.birth_offers_formed, self.birth_cooled_withheld)
    }

    /// Current partition instances for one observed (image, file) key,
    /// for the re-offer guard (an eviction would orphan exactly these
    /// instances' feeds). Empty when nothing is observed.
    pub(crate) fn current_routers_for(
        &self,
        image: ImageIdentity,
        file: u32,
    ) -> Vec<crate::discovery::instances::InstanceId> {
        self.router
            .current_instances(self.router.domain(), image, file)
    }

    /// Diagnostic-only mark funnel for the stop disclosure (counts
    /// only): attempts, duplicate refusals, cap refusals, misses.
    pub(crate) fn admitted_mark_funnel_counts(&self) -> (u64, u64, u64, u64) {
        self.router.admitted_mark_funnel_counts()
    }

    /// Retained takes that succeeded across same-instance drift
    /// (diagnostic only): the stop disclosure reads this beside
    /// the seal-bootstrap arms.
    pub(crate) fn take_drift_tolerated(&self) -> u64 {
        self.take_drift_tolerated.load(Ordering::Relaxed)
    }

    /// Count one retained take that succeeded across same-instance
    /// drift (diagnostic only).
    pub(super) fn note_take_drift_tolerated(&self) {
        self.take_drift_tolerated.fetch_add(1, Ordering::Relaxed);
    }
}
