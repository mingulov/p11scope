//! SPDX-License-Identifier: GPL-3.0-or-later
//! SPDX-FileCopyrightText: 2026 Denis Mingulov <denis@mingulov.com>
//! split-from: src/attach/inventory/activation.rs

use super::*;

pub(in crate::attach::inventory) struct ActiveInventory {
    pub(super) state: InventoryState,
}

pub(in crate::attach::inventory) struct RetiredInventory {
    pub(super) state: InventoryState,
    pub(in crate::attach::inventory) cleanup: InventoryCleanupReceipt,
}

/// A deadline returns control with this same owned capability intact. Dropping
/// it is a blocking, explicitly abandoned reclamation path, not bounded stop.
#[must_use]
pub(in crate::attach::inventory) struct RetiringInventory {
    pub(super) state: Option<InventoryState>,
    pub(super) job: Option<RetirementJob<Vec<InventoryFd>>>,
    pub(super) unstarted: Option<RetirementWork<Vec<InventoryFd>>>,
    pub(super) empty_worker:
        Option<std::thread::JoinHandle<Option<RetirementWork<Vec<InventoryFd>>>>>,
    pub(super) cleanup: Option<InventoryCleanupReceipt>,
    pub(super) control_error: Option<String>,
    /// Keymeta Task 7 (spec §17.4): the bounded INFO_START scrub
    /// phase, carrying progress and concrete failures across polls.
    #[cfg(not(feature = "stub-object-attributes"))]
    pub(super) scrub: InfoScrubPhase,
    /// The bounded INFO_LIVE live-set scrub phase: retired beside
    /// the stash rows so no per-thread set survives into the
    /// transferred state.
    #[cfg(not(feature = "stub-object-attributes"))]
    pub(super) scrub_live: InfoScrubPhase,
}

impl RetiringInventory {
    pub(super) fn begin(state: InventoryState) -> Self {
        Self::begin_with_close(state, close_inventory_fds)
    }

    pub(super) fn begin_with_close(
        mut state: InventoryState,
        close: impl Fn(&mut Vec<InventoryFd>) -> Result<()> + Send + Sync + 'static,
    ) -> Self {
        let work = state.take_retirement_work();
        let mut retiring = Self {
            state: Some(state),
            job: None,
            unstarted: None,
            empty_worker: None,
            cleanup: None,
            control_error: None,
            #[cfg(not(feature = "stub-object-attributes"))]
            scrub: InfoScrubPhase::default(),
            #[cfg(not(feature = "stub-object-attributes"))]
            scrub_live: InfoScrubPhase::default(),
        };
        if work.links.is_empty() {
            retiring.cleanup = Some(InventoryCleanupReceipt::default());
            return retiring;
        }
        match RetirementJob::start(work, close) {
            Ok(job) => retiring.job = Some(job),
            Err(failure) => {
                let RetirementStartFailure {
                    error,
                    work,
                    empty_worker,
                } = *failure;
                retiring.control_error = Some(format!("starting Inventory retirement: {error:#}"));
                retiring.unstarted = Some(work);
                retiring.empty_worker = empty_worker;
                retiring.state.as_ref().unwrap().fallback.worker_failure();
            }
        }
        retiring
    }

    pub(in crate::attach::inventory) fn poll_completion(
        &mut self,
        deadline: Instant,
    ) -> Result<bool> {
        if self.cleanup.is_some() {
            return Ok(true);
        }
        if crate::clock::now() >= deadline {
            return Ok(false);
        }
        if let Some(error) = &self.control_error {
            bail!("{error}");
        }
        let result = self
            .job
            .as_mut()
            .context("Inventory retirement job absent")?
            .poll(deadline);
        match result {
            Ok(Some(work)) => {
                self.cleanup = Some(self.state.as_mut().unwrap().collect_retirement_work(work));
                self.job = None;
                Ok(true)
            }
            Ok(None) => Ok(false),
            Err(error) => {
                self.state.as_ref().unwrap().fallback.worker_failure();
                self.control_error = Some(format!("collecting Inventory retirement: {error:#}"));
                self.job = None;
                Err(error)
            }
        }
    }

    /// One retiring drain plus its high-water: the maximum fill sampled
    /// before each dequeue, or `None` when no reader existed to sample.
    pub(in crate::attach::inventory) fn service_discovery(
        &mut self,
        max_records: usize,
        deadline: Instant,
        dispatch: impl FnMut(DiscoveryRecord) -> Result<()>,
    ) -> (
        std::result::Result<InventoryDiscoveryService, InventoryDispatchFailure>,
        Option<u64>,
    ) {
        let state = self.state.as_mut().unwrap();
        let mut high_water = state.discovery_fill_bytes();
        let result = service_inventory_discovery_with(
            max_records,
            deadline,
            || {
                high_water = high_water.max(state.discovery_fill_bytes());
                state.discovery_dequeue()
            },
            dispatch,
        );
        (result, high_water)
    }

    /// Keymeta Task 7 (spec §17.4): one retiring INFO dequeue
    /// (`None` once the state transfers).
    pub(in crate::attach::inventory) fn dequeue_info(&mut self) -> Result<Option<InfoItem>> {
        match self.state.as_mut() {
            Some(state) => state.dequeue_info(),
            None => Ok(None),
        }
    }

    /// Keymeta Task 7 (spec §17.4): submitted INFO records now, or
    /// `None` once the state transfers (P0 reads nothing). A failed
    /// map read rides `Some(Err)` with its cause.
    pub(in crate::attach::inventory) fn info_produced(&self) -> Option<Result<u64, String>> {
        self.state.as_ref()?.info_produced()
    }

    /// Keymeta Task 7 (spec §17.4): the six INFO_EVIDENCE cells
    /// now, or `None` once the state transfers (P0 reads nothing).
    pub(in crate::attach::inventory) fn info_evidence(
        &self,
        deadline: Instant,
    ) -> Option<InfoEvidenceRead> {
        self.state.as_ref()?.info_evidence(deadline)
    }

    pub(super) fn usage_snapshot(&mut self, window: InventoryReadWindow) -> InventoryUsageSnapshot {
        self.state.as_mut().unwrap().usage_snapshot(window, true)
    }

    pub(in crate::attach::inventory) fn discovery_head_pending(&self) -> bool {
        self.state
            .as_ref()
            .is_some_and(InventoryState::discovery_head_pending)
    }

    pub(super) fn fallback_evidence(&self) -> RetirementFallbackEvidence {
        self.state.as_ref().unwrap().fallback.clone()
    }

    /// The retained state, until `try_finish` transfers it.
    pub(in crate::attach::inventory) fn state(&self) -> Option<&InventoryState> {
        self.state.as_ref()
    }

    pub(in crate::attach::inventory) fn state_mut(&mut self) -> Option<&mut InventoryState> {
        self.state.as_mut()
    }

    pub(in crate::attach::inventory) fn control_error(&self) -> Option<&str> {
        self.control_error.as_deref()
    }

    /// True once every link had its close attempt (the detach half
    /// of retirement), even while the INFO scrub still blocks the
    /// ownership transfer.
    pub(in crate::attach::inventory) fn detach_completed(&self) -> bool {
        self.cleanup.is_some()
    }

    /// The INFO stash teardown outcome for the operator (spec §17.4):
    /// the scrub phases' live status on FULL, proven on P0 (no map).
    /// A carried failure from either table fails (stash first);
    /// otherwise the cleared rows of both tables add up.
    pub(in crate::attach::inventory) fn info_teardown(&self) -> InfoTeardown {
        #[cfg(feature = "stub-object-attributes")]
        {
            InfoTeardown::Proven
        }
        #[cfg(not(feature = "stub-object-attributes"))]
        {
            // Same shape as InfoScrubPhase::status over both tables.
            if let Some(error) = self
                .scrub
                .error
                .clone()
                .or_else(|| self.scrub_live.error.clone())
            {
                InfoTeardown::Failed { error }
            } else {
                InfoTeardown::Pending {
                    cleared: self.scrub.cleared.saturating_add(self.scrub_live.cleared),
                }
            }
        }
    }

    pub(in crate::attach::inventory) fn try_finish(
        mut self,
        deadline: Instant,
    ) -> std::result::Result<RetiredInventory, Box<Self>> {
        // P0 objects carry no INFO_START map: no scrub runs there.
        #[cfg(feature = "stub-object-attributes")]
        let _ = deadline;
        let Some(cleanup) = self.cleanup.take() else {
            return Err(Box::new(self));
        };
        // Keymeta Task 7 (spec §17.4): the links are detached; scrub
        // the info stash and its live sets in bounded steps before
        // transferring the state, refusing while links are retained
        // (probes still mutating) with teardown explicitly unproven.
        // Each poll spends at most one native-operation allowance
        // across both tables and starts nothing at or past the stop
        // deadline. Fresh maps per preparation mean no row survives
        // the session either way. P0 objects carry no INFO maps.
        #[cfg(not(feature = "stub-object-attributes"))]
        let cleanup = if let Some(state) = self.state.as_mut() {
            let retained = !cleanup.failures.is_empty();
            let mut budget = ScrubBudget::per_poll(deadline, crate::clock::now);
            let stash = self.scrub.poll(retained, |cleared, pending| {
                scrub_info_map_step_on(
                    &mut state.prepared.ebpf,
                    crate::bpf_maps::map_key!("INFO_START"),
                    cleared,
                    pending,
                    &mut budget,
                )
                .map_err(|error| format!("{error:#}"))
            });
            let live = self.scrub_live.poll(retained, |cleared, pending| {
                scrub_info_map_step_on(
                    &mut state.prepared.ebpf,
                    crate::bpf_maps::map_key!("INFO_LIVE"),
                    cleared,
                    pending,
                    &mut budget,
                )
                .map_err(|error| format!("{error:#}"))
            });
            match (stash, live) {
                (
                    InfoScrubDirective::Transfer { unproven: stash },
                    InfoScrubDirective::Transfer { unproven: live },
                ) => InventoryCleanupReceipt {
                    info_teardown_unproven: stash || live,
                    info_scrub_error: self
                        .scrub
                        .error
                        .clone()
                        .or_else(|| self.scrub_live.error.clone()),
                    ..cleanup
                },
                _ => {
                    self.cleanup = Some(cleanup);
                    return Err(Box::new(self));
                }
            }
        } else {
            cleanup
        };
        Ok(RetiredInventory {
            state: self.state.take().unwrap(),
            cleanup,
        })
    }
}

impl Drop for RetiringInventory {
    fn drop(&mut self) {
        let Some(state) = self.state.as_mut() else {
            return;
        };
        // Even an already-completed job may still have undispatched records.
        // Only try_finish transfers this state as an explicitly owned result.
        state.fallback.begin_abandonment();
        if let Some(job) = self.job.take() {
            // May wait for an arbitrarily slow kernel close. Keep the reader,
            // maps and physical identities alive, with explicit abandonment.
            state.reclaim_job(job);
        }
        if let Some(work) = self.unstarted.take() {
            state.reclaim_unstarted_work(work);
        }
        if let Some(worker) = self.empty_worker.take() {
            let _ = worker.join();
        }
        state.drain_abandoned_quantum();
    }
}

impl ActiveInventory {
    /// The incremental entry seam: the real link IO plus the target table
    /// and the link custody vector. Links never leave this object.
    pub(in crate::attach::inventory) fn with_entry_io<R>(
        &mut self,
        f: impl FnOnce(
            &mut AyaInventoryLinkIo<'_>,
            &mut InventoryTargets,
            &mut Vec<InventoryLinked<KernelInventoryLink>>,
            Option<&PidPin>,
        ) -> R,
    ) -> R {
        let state = &mut self.state;
        let mut io = AyaInventoryLinkIo {
            ebpf: &mut state.prepared.ebpf,
            caller: matches!(state.prepared.flavor, InventoryFlavor::Callers(_)),
            entry_scope: capture_entry_scope(&state.prepared.scope),
            #[cfg(test)]
            before_attach: None,
        };
        f(
            &mut io,
            &mut state.targets,
            &mut state.links,
            state.prepared.pid_pin.as_ref(),
        )
    }

    pub(in crate::attach::inventory) fn state(&self) -> &InventoryState {
        &self.state
    }

    pub(in crate::attach::inventory) fn state_mut(&mut self) -> &mut InventoryState {
        &mut self.state
    }

    pub(super) fn usage_snapshot(&mut self, window: InventoryReadWindow) -> InventoryUsageSnapshot {
        self.state.usage_snapshot(window, false)
    }

    pub(super) fn discovery_dequeue(&mut self) -> Result<Option<DiscoveryRecord>> {
        self.state.discovery_dequeue()
    }

    pub(in crate::attach::inventory) fn begin_stop(self) -> RetiringInventory {
        RetiringInventory::begin(self.state)
    }
}

impl RetiredInventory {
    pub(in crate::attach::inventory) fn state(&self) -> &InventoryState {
        &self.state
    }

    pub(in crate::attach::inventory) fn state_mut(&mut self) -> &mut InventoryState {
        &mut self.state
    }

    pub(super) fn usage_snapshot(&mut self, window: InventoryReadWindow) -> InventoryUsageSnapshot {
        self.state.usage_snapshot(window, true)
    }

    pub(super) fn discovery_dequeue(&mut self) -> Result<Option<DiscoveryRecord>> {
        self.state.discovery_dequeue()
    }
}
