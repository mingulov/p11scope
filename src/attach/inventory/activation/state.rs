//! SPDX-License-Identifier: GPL-3.0-or-later
//! SPDX-FileCopyrightText: 2026 Denis Mingulov
//! split-from: src/attach/inventory/activation.rs

use super::*;

pub(super) fn close_inventory_fds(links: &mut Vec<InventoryFd>) -> Result<()> {
    // Aya FdLink::detach has exactly this close-on-drop behavior. This leaf
    // needs neither Ebpf nor the reader; its blocking work belongs off-main.
    links.clear();
    Ok(())
}

/// Field custody and Drop keep links ahead of programs, maps and exact pins.
pub(in crate::attach::inventory) struct InventoryState {
    pub(super) links: Vec<InventoryLinked<KernelInventoryLink>>,
    pub(super) discovery: Option<OwnedDiscoveryDrain>,
    /// Keymeta Task 7 (spec §17.4): the session's retained INFO
    /// consumer (`None` in P0, whose object carries no INFO ring,
    /// when `--provider-info` is off, and when the lane degraded).
    pub(super) info: Option<OwnedInfoDrain>,
    /// The INFO lane's failure when it was requested but could
    /// not start (a program refused to load, or the ring refused
    /// to open): the capture downgrades info endpoints to usage
    /// entries under this named cause and usage capture continues.
    pub(super) info_gap: Option<String>,
    pub(super) prepared: PreparedInventory,
    #[cfg_attr(not(test), expect(dead_code, reason = "only the tests read it"))]
    pub(super) history: InventoryUsageHistory,
    pub(super) malformed_discovery: u64,
    pub(super) health_read_failures: u64,
    pub(super) pin_check_failures: u64,
    pub(super) targets: InventoryTargets,
    pub(super) fallback: RetirementFallbackEvidence,
}

impl InventoryState {
    pub(super) fn take_retirement_work(&mut self) -> RetirementWork<Vec<InventoryFd>> {
        let leases = self
            .targets
            .pins
            .values()
            .map(RetainedInventoryTarget::retirement_lease)
            .collect();
        let mut work = Vec::with_capacity(self.links.len());
        for InventoryLinked { target, handle } in std::mem::take(&mut self.links) {
            match handle {
                KernelInventoryLink::Fds(fds) => work.push(RetirementLink {
                    target,
                    handle: Some(fds),
                    quarantine: None,
                    _leases: std::sync::Arc::default(),
                }),
                handle => {
                    let error = match &handle {
                        KernelInventoryLink::UnexpectedUProbe(_) => {
                            "unexpected non-FD Inventory link remains quarantined".into()
                        }
                        KernelInventoryLink::RegistryUncertain { program, error } => format!(
                            "Inventory {program} link remains owned by its program registry: {error}"
                        ),
                        KernelInventoryLink::Fds(_) => unreachable!(),
                    };
                    work.push(RetirementLink {
                        target,
                        handle: None,
                        quarantine: Some(error),
                        _leases: std::sync::Arc::default(),
                    });
                    // Opaque custody stays with its owning prepared object.
                    self.links.push(InventoryLinked { target, handle });
                }
            }
        }
        RetirementWork::new(work, leases)
    }

    pub(super) fn collect_retirement_work(
        &mut self,
        mut work: RetirementWork<Vec<InventoryFd>>,
    ) -> InventoryCleanupReceipt {
        let (receipt, links) = work.take_result();
        for link in links {
            if let Some(fds) = link.handle {
                self.links.push(InventoryLinked {
                    target: link.target,
                    handle: KernelInventoryLink::Fds(fds),
                });
            }
        }
        self.links.sort_by_key(|link| match link.target {
            InventoryLinkIdentity::Lifecycle("sched_process_exec") => (0, 0),
            InventoryLinkIdentity::Lifecycle(_) => (0, 1),
            InventoryLinkIdentity::Entry(id) => (1, id),
            InventoryLinkIdentity::EntryGroup(serial) => (2, serial),
            // Keymeta Task 7 (spec §17.4): info returns retire with
            // their entries and entry groups.
            InventoryLinkIdentity::Return(id) => (1, id),
            InventoryLinkIdentity::ReturnGroup(serial) => (2, serial),
        });
        receipt
    }

    pub(super) fn drain_abandoned_quantum(&mut self) {
        let Some(drain) = self.discovery.as_mut() else {
            return;
        };
        // This is an explicitly abandoned destructor path, never the normal
        // service API. Mark evidence before dequeuing undispatched records.
        self.fallback.begin_abandonment();
        for _ in 0..256 {
            match drain.dequeue() {
                Some(DiscoveryItem::Record(_)) => self.fallback.record_discard(false),
                Some(DiscoveryItem::Malformed) => {
                    self.malformed_discovery = self.malformed_discovery.saturating_add(1);
                    self.fallback.record_discard(true);
                }
                None => return,
            }
        }
    }

    pub(super) fn reclaim_unstarted_work(&mut self, mut work: RetirementWork<Vec<InventoryFd>>) {
        self.fallback.begin_abandonment();
        // Thread creation/transfer has already failed. Last-resort reclamation
        // can service only between closes; it makes no responsiveness or loss
        // guarantee, and every undispatched record remains explicitly counted.
        work.run(&mut |fds| {
            self.drain_abandoned_quantum();
            close_inventory_fds(fds)
        });
        let _receipt = self.collect_retirement_work(work);
    }

    pub(super) fn reclaim_job(&mut self, job: RetirementJob<Vec<InventoryFd>>) {
        let evidence = self.fallback.clone();
        let result = abandon_and_reclaim_with(job, &evidence, || {
            self.discovery
                .as_mut()
                .and_then(OwnedDiscoveryDrain::dequeue)
        });
        if let Ok(work) = result {
            let _receipt = self.collect_retirement_work(work);
        }
    }

    pub(super) fn discovery_dequeue(&mut self) -> Result<Option<DiscoveryRecord>> {
        let drain = self
            .discovery
            .as_mut()
            .context("Inventory discovery reader unavailable")?;
        match drain.dequeue() {
            Some(DiscoveryItem::Record(record)) => Ok(Some(record)),
            Some(DiscoveryItem::Malformed) => {
                self.malformed_discovery = self.malformed_discovery.saturating_add(1);
                bail!("malformed Inventory DISCOVERY record")
            }
            None => Ok(None),
        }
    }

    #[cfg(test)]
    pub(super) fn usage_snapshot(
        &mut self,
        window: InventoryReadWindow,
        retired: bool,
    ) -> InventoryUsageSnapshot {
        let health = read_inventory_health_flavor(
            &self.prepared.ebpf,
            window.deadline,
            self.prepared.flavor,
        );
        self.health_read_failures = self
            .health_read_failures
            .saturating_add(health.failures.len() as u64);
        let mut pin_error = None;
        let mut checked_pins = BTreeSet::new();
        let usage = self.history.read_with(window, |id| {
            // Snapshot work is bounded by selected allocated cells, including
            // pin checks. Never walk all providers on each read window.
            if let Ok(index) = self
                .targets
                .entries
                .binary_search_by_key(&id, |entry| entry.id)
            {
                let object = self.targets.entries[index].object;
                if checked_pins.insert(object)
                    && let Err(error) = self.targets.check_pin(object)
                {
                    self.pin_check_failures = self.pin_check_failures.saturating_add(1);
                    pin_error.get_or_insert_with(|| format!("{error:#}"));
                }
            }
            let map: Array<_, u64> = Array::try_from(
                crate::bpf_maps::counters::usage::map(&self.prepared.ebpf).context("USAGE map")?,
            )?;
            Ok(map.get(&id, 0)?)
        });
        InventoryUsageSnapshot {
            usage,
            health,
            pin_error,
            provider_changed: self.targets.provider_changed(),
            malformed_discovery: self.malformed_discovery,
            usage_integrity_failures: self.history.integrity_failures,
            usage_read_failures: self.history.read_failures,
            health_read_failures: self.health_read_failures,
            pin_check_failures: self.pin_check_failures,
            retirement_fallback: self.fallback.snapshot(),
            terminal_unsettled: retired,
        }
    }
}

/// Read-side accessors the capture facade uses. None of them hands out
/// links, programs, or a mutable object.
impl InventoryState {
    /// Concrete identity-only endpoint operation; no mutable object escapes.
    pub(in crate::attach::inventory) fn observe_caller_image(
        &mut self,
        domain: crate::attach::capture::NativeDomainId,
        generation: u64,
        original: &std::sync::Arc<PidPin>,
        window: crate::attach::capture::ReadWindow,
    ) -> Result<crate::attach::capture::CallerImageObservation> {
        crate::attach::selected_detailed::baseline::observe_caller_image(
            &mut self.prepared.ebpf,
            domain,
            generation,
            original,
            window,
        )
    }

    /// Concrete pre-view identity operation; no mutable object escapes.
    #[allow(clippy::too_many_arguments)] // Thin explicit-args forwarder mirroring baseline::query; bundling would churn both ends for no gain.
    pub(in crate::attach::inventory) fn query_promotion_baselines(
        &mut self,
        domain: crate::attach::capture::NativeDomainId,
        generation: u64,
        capture: crate::inventory_promotion::CaptureId,
        presentation: std::sync::Arc<crate::inventory_present::Presentation>,
        targets: &[crate::attach::selected_detailed::baseline::BaselineTarget],
        window: crate::attach::capture::ReadWindow,
        reserve: impl FnOnce(
            usize,
        ) -> std::result::Result<
            crate::semantics_edge::resources::ResourceLease,
            crate::semantics_edge::resources::SemanticResourceRefusal,
        >,
    ) -> Result<crate::attach::selected_detailed::baseline::PromotionBaselineBatch> {
        crate::attach::selected_detailed::baseline::query(
            &mut self.prepared.ebpf,
            domain,
            generation,
            capture,
            presentation,
            targets,
            window,
            reserve,
        )
    }

    pub(in crate::attach::inventory) fn ebpf(&self) -> &Ebpf {
        &self.prepared.ebpf
    }

    pub(in crate::attach::inventory) fn pid_pin(&self) -> Option<&PidPin> {
        self.prepared.pid_pin.as_ref()
    }

    pub(in crate::attach::inventory) fn endpoint_capacity(&self) -> u32 {
        self.prepared.capacity.get()
    }

    pub(in crate::attach::inventory) fn health(
        &mut self,
        deadline: Instant,
    ) -> InventoryHealthSnapshot {
        let health =
            read_inventory_health_flavor(&self.prepared.ebpf, deadline, self.prepared.flavor);
        self.health_read_failures = self
            .health_read_failures
            .saturating_add(health.failures.len() as u64);
        health
    }

    /// Rechecks at most `max` held object pins after `after`, in object
    /// order. Each asks its file's proof, so a file that is being read
    /// again gets one step further; `Err` means unreadable. Returns
    /// the cursor for the next call (`None` once the end was reached).
    #[allow(clippy::type_complexity)]
    pub(in crate::attach::inventory) fn recheck_pins(
        &mut self,
        after: Option<PinnedObjectId>,
        max: usize,
        deadline: Instant,
    ) -> (
        Vec<(PinnedObjectId, std::result::Result<FileAnswer, String>)>,
        Option<PinnedObjectId>,
    ) {
        use std::ops::Bound;
        let lower = after.map_or(Bound::Unbounded, Bound::Excluded);
        let mut checked = Vec::new();
        let mut later = false;
        for (object, pin) in self.targets.pins.range((lower, Bound::Unbounded)) {
            let left = deadline.saturating_duration_since(crate::clock::now());
            // One each time, however late: every pin gets its turn.
            later = checked.len() == max || (left.is_zero() && !checked.is_empty());
            if later {
                break;
            }
            let verdict = pin.file_answer_for(left);
            match verdict {
                Ok(FileAnswer::Proven | FileAnswer::Reading) => {}
                Ok(FileAnswer::Changed) => self.targets.changed.set(true),
                Ok(FileAnswer::Unreadable) | Err(_) => {
                    self.pin_check_failures = self.pin_check_failures.saturating_add(1);
                }
            }
            checked.push((*object, verdict));
        }
        let next = later
            .then(|| checked.last().map(|(object, _)| *object))
            .flatten();
        (checked, next)
    }

    /// Whether the hooked files are proven now. Files that are being read
    /// again share the time until `deadline`.
    pub(in crate::attach::inventory) fn file_answers(
        &self,
        objects: impl IntoIterator<Item = PinnedObjectId>,
        deadline: Instant,
    ) -> BTreeMap<PinnedObjectId, std::result::Result<FileAnswer, String>> {
        // Asked for a file on overlayfs, too. New metadata there means changed,
        // at once and for good: the hook may sit on the lower file, which a
        // copy-up leaves as it was, or on the upper one, whose bytes can
        // change in place, and the held file does not tell which.
        answers_by(objects, deadline, |object, time| {
            self.targets
                .pins
                .get(&object)
                .ok_or("missing Inventory target pin")?
                .file_answer_for(time)
        })
    }

    /// Whether two held objects are one kernel file, whatever its bytes.
    pub(in crate::attach::inventory) fn same_file(
        &self,
        one: PinnedObjectId,
        other: PinnedObjectId,
    ) -> bool {
        self.targets
            .pins
            .get(&one)
            .zip(self.targets.pins.get(&other))
            .is_some_and(|(one, other)| one.sameness(other) == Sameness::Same)
    }

    /// The INFO lane's start failure, when requested but degraded.
    pub(in crate::attach::inventory) fn info_gap(&self) -> Option<&str> {
        self.info_gap.as_deref()
    }

    /// Test-only: programs that reached the verifier in the
    /// underlying preparation (see `PreparedInventory`). FULL
    /// only, like its callers.
    #[cfg(all(test, not(feature = "stub-object-attributes")))]
    pub(in crate::attach::inventory) fn loaded_program_count_for_test(&self) -> usize {
        self.prepared.loaded_program_count_for_test()
    }

    pub(in crate::attach::inventory) fn malformed_discovery(&self) -> u64 {
        self.malformed_discovery
    }

    pub(in crate::attach::inventory) fn pin_check_failures(&self) -> u64 {
        self.pin_check_failures
    }

    pub(in crate::attach::inventory) fn live_links(&self) -> usize {
        self.links.len()
    }

    /// One bounded discovery drain plus its high-water: the maximum fill
    /// sampled before each dequeue, or `None` when no reader existed to
    /// sample.
    pub(in crate::attach::inventory) fn service_discovery(
        &mut self,
        max_records: usize,
        deadline: Instant,
        dispatch: impl FnMut(DiscoveryRecord) -> Result<()>,
    ) -> (
        std::result::Result<InventoryDiscoveryService, InventoryDispatchFailure>,
        Option<u64>,
    ) {
        let mut high_water = self.discovery_fill_bytes();
        let result = service_inventory_discovery_with(
            max_records,
            deadline,
            || {
                high_water = high_water.max(self.discovery_fill_bytes());
                self.discovery_dequeue()
            },
            dispatch,
        );
        (result, high_water)
    }

    /// Keymeta Task 7 (spec §17.4): one INFO dequeue (`None` before
    /// the reader exists, including P0).
    pub(in crate::attach::inventory) fn dequeue_info(&mut self) -> Result<Option<InfoItem>> {
        match self.info.as_mut() {
            Some(drain) => drain.dequeue(),
            None => Ok(None),
        }
    }

    /// Keymeta Task 7 (spec §17.4): submitted INFO records now, or
    /// `None` before the reader exists (P0 reads nothing). A failed
    /// map read rides `Some(Err)` with its cause — the terminal cut
    /// must not publish a stale provisional difference as loss.
    pub(in crate::attach::inventory) fn info_produced(&self) -> Option<Result<u64, String>> {
        self.info.as_ref()?;
        Some(read_info_produced(&self.prepared.ebpf).map_err(|error| format!("{error:#}")))
    }

    /// Keymeta Task 7 (spec §17.4): the six INFO_EVIDENCE cells
    /// now (insert failures, unmatched returns, nested overwrites,
    /// stash mismatches, INFO ring losses, abandoned in-flight
    /// calls), or `None` before the reader exists (P0 reads
    /// nothing). No cell lookup starts at
    /// or past the quantum deadline: a mid-group expiry yields (the
    /// caller keeps its previous sample), and a failed map read
    /// rides `Done(Err)` with its cause, distinct from P0 absence.
    pub(in crate::attach::inventory) fn info_evidence(
        &self,
        deadline: Instant,
    ) -> Option<InfoEvidenceRead> {
        self.info.as_ref()?;
        Some(read_info_evidence(
            &self.prepared.ebpf,
            deadline,
            &mut crate::clock::now,
        ))
    }

    /// See [`crate::events::discovery_head_pending`].
    pub(in crate::attach::inventory) fn discovery_head_pending(&self) -> bool {
        self.discovery
            .as_ref()
            .is_some_and(crate::events::discovery_head_pending)
    }

    /// Unconsumed lifecycle-ring bytes now, or `None` before the reader
    /// exists. One high-water sample; the drain takes the maximum.
    pub(in crate::attach::inventory) fn discovery_fill_bytes(&self) -> Option<u64> {
        self.discovery.as_ref().map(|drain| {
            crate::events::discovery_pending_bytes(crate::events::discovery_drain_positions(drain))
        })
    }
}

impl Drop for InventoryState {
    fn drop(&mut self) {
        if self.links.is_empty() {
            return;
        }
        self.fallback.begin_abandonment();
        let work = self.take_retirement_work();
        match RetirementJob::start(work, close_inventory_fds) {
            Ok(job) => self.reclaim_job(job),
            Err(failure) => {
                self.fallback.worker_failure();
                self.reclaim_unstarted_work(failure.work);
                if let Some(worker) = failure.empty_worker {
                    let _ = worker.join();
                }
            }
        }
    }
}
