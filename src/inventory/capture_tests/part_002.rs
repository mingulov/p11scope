
impl CaptureLane<Pin> for ScriptedLane {
    fn domain(&self) -> NativeDomainId {
        self.domain
    }

    fn image_acquisition(&mut self) -> Option<&mut dyn ImageAcquisition> {
        if self.acquisition_active {
            self.acquisition
                .as_mut()
                .map(|acquisition| acquisition as &mut dyn ImageAcquisition)
        } else {
            None
        }
    }

    fn scope_coverage(&self) -> CaptureScopeCoverage {
        self.scope_coverage
    }

    fn backend(&self) -> LaneBackend {
        self.backend.clone()
    }

    fn extend(
        &mut self,
        mut delta: TargetDelta,
        targets: &dyn CaptureTargets,
        window: ExtendWindow,
    ) -> ExtendReceipt {
        let ids: Vec<String> = delta
            .endpoints
            .iter()
            .map(|endpoint| endpoint.id.0.to_string())
            .collect();
        self.note(format!("extend[{}]", ids.join(",")));
        let mut receipt = ExtendReceipt {
            custody: Some(self.custody()),
            ..ExtendReceipt::default()
        };
        receipt.attach_ns_max = self.attach_ns_max;
        receipt.info_return_deferred = self.extend_info.deferred;
        receipt.info_return_refused_hazard = self.extend_info.refused_hazard;
        receipt.info_revoked = self.extend_info.revoked;
        receipt.info_revoke_failed = self.extend_info.revoke_failed;
        if self.check_targets {
            for endpoint in &delta.endpoints {
                assert!(
                    targets.target(endpoint.object).is_some(),
                    "the extend's targets hold a pin for object {:?} (endpoint {})",
                    endpoint.object,
                    endpoint.id.0,
                );
            }
        }
        if self.refuse_extends && self.activated {
            receipt.refused = Some("scripted mid-run extend refusal".into());
            receipt.deferred = delta;
            return receipt;
        }
        if self.exhaust_fds && self.activated {
            receipt.fd_exhausted = true;
            receipt.deferred = delta;
            return receipt;
        }
        if !self.activated {
            if self.refuse_activation {
                receipt.refused = Some("scripted activation refusal".into());
                receipt.deferred = delta;
                return receipt;
            }
            self.activated = true;
            receipt.activated_roots = true;
            receipt.exec_coverage = Some(ExecCoverage::scripted(self.domain, self.stamps.next()));
        }
        // Honor the lane's window like production: at most `max_entries`
        // attach attempts per extend; the rest defer in order. Scripted
        // time never advances, so the deadline never binds here.
        if delta.endpoints.len() > window.max_entries() {
            receipt.deferred.endpoints = delta.endpoints.split_off(window.max_entries());
        }
        let keep = delta.endpoints.len().saturating_sub(self.defer_next);
        if self.defer_next > 0 && !delta.endpoints.is_empty() {
            receipt
                .deferred
                .endpoints
                .extend(delta.endpoints.split_off(keep));
            self.defer_next = 0;
        }
        // Like the production facade, the deferred objects list every
        // deferred endpoint's object exactly once.
        let deferred = receipt.deferred.endpoints.clone();
        for endpoint in deferred {
            if !receipt.deferred.objects.contains(&endpoint.object) {
                receipt.deferred.objects.push(endpoint.object);
            }
        }
        for endpoint in delta.endpoints {
            receipt.attached.push(AttachedEndpoint {
                id: endpoint.id,
                object: endpoint.object,
                at_ns: self.stamps.next(),
            });
            self.attached.push(endpoint);
        }
        receipt
    }

    fn service_discovery(&mut self, window: ReadWindow) -> DiscoveryBatch {
        self.io_deadlines
            .borrow_mut()
            .push(("discovery", window.deadline()));
        self.note("service");
        self.services += 1;
        // SAFETY: `DiscoveryRecord` is a plain `repr(C)` integer record; all
        // zeroes is a valid value (kind 0: no exec, the binder ignores it).
        let mut records: Vec<p11scope_ebpf_common::DiscoveryRecord> =
            (0..self.records_per_service.min(window.max_rows()))
                .map(|_| unsafe { std::mem::zeroed() })
                .collect();
        // Staged EXEC hooks (same wire shape, scripted pid and hook
        // stamps): the post-last-pass newcomers the coordinator counts.
        for pid in self.staged_execs.pop_front().unwrap_or_default() {
            // SAFETY: as above.
            let mut record: p11scope_ebpf_common::DiscoveryRecord = unsafe { std::mem::zeroed() };
            record.pid_tgid = ((pid as u64) << 32) | (pid as u64);
            record.kind = p11scope_ebpf_common::DISCOVERY_KIND_EXEC;
            record.hook_ts_ns = self.stamps.next();
            records.push(record);
        }
        // Staged ticketed EXEC hooks: same, with a scripted producer
        // task ticket (within the identity limit), so pid reuse across
        // the window carries distinct task identities.
        for (pid, ticket) in self.staged_ticketed_execs.pop_front().unwrap_or_default() {
            // SAFETY: as above.
            let mut record: p11scope_ebpf_common::DiscoveryRecord = unsafe { std::mem::zeroed() };
            record.pid_tgid = ((pid as u64) << 32) | (pid as u64);
            record.kind = p11scope_ebpf_common::DISCOVERY_KIND_EXEC;
            record.hook_ts_ns = self.stamps.next();
            record.binding_id = ticket;
            records.push(record);
        }
        let mut batch = DiscoveryBatch::scripted(self.domain, records, self.stamps.next());
        batch.drain_high_water_bytes = self
            .drain_high_water_bytes
            .get(self.services - 1)
            .copied()
            .flatten();
        // A quantum that fills its window stops at its record bound.
        batch.record_bound_reached = self.records_per_service >= window.max_rows();
        if self.failed_services.contains(&self.services) {
            batch.failure = Some("scripted undecodable record".into());
        }
        self.service_stamps.borrow_mut().push(batch.started_ns);
        if let Some(serviced) = &self.serviced {
            let _ = serviced.send(());
        }
        if let Some((after, left)) = self.undrained_after_reads.as_mut()
            && self.read_stamps.len() >= *after
            && *left > 0
        {
            *left -= 1;
            batch.record_bound_reached = true;
        }
        if self.read_stamps.len() < self.undrained_until_reads {
            batch.record_bound_reached = true;
        }
        if batch.drained() {
            self.drained_ns = batch.started_ns;
        }
        batch
    }

    fn service_info(&mut self, window: ReadWindow) -> InfoBatch {
        self.info_windows.borrow_mut().push(window.deadline());
        if self.info_ring_cap.is_some() {
            let take = self.info_ring.len().min(window.max_rows());
            let records: Vec<[u8; 176]> = self.info_ring.drain(..take).collect();
            self.info_consumed += records.len() as u64;
            let mut batch = InfoBatch::empty(self.domain);
            batch.records = records;
            batch.produced = self.info_produced;
            batch.consumed = self.info_consumed;
            batch.loss = self.info_produced - self.info_consumed;
            batch.complete = self.info_ring.is_empty();
            batch.produced_fresh = true;
            return batch;
        }
        if let Some(batch) = self.staged_info.pop_front() {
            return batch;
        }
        let mut batch = InfoBatch::empty(self.domain);
        if self.info_incomplete_services > 0 {
            self.info_incomplete_services -= 1;
            batch.complete = false;
        }
        batch
    }

    fn read_witnesses(&mut self, window: ReadWindow) -> WitnessBatch {
        self.io_deadlines.borrow_mut().push((
            if self.stopping {
                "post-read"
            } else {
                "pre-read"
            },
            window.deadline(),
        ));
        self.note("read");
        self.last_reads.push(window.is_at_end());
        crate::clock::sleep(self.read_delay);
        let health_read_ns = self.stamps.next();
        self.read_stamps.push(health_read_ns);
        let rows = self
            .reads
            .pop_front()
            .unwrap_or_default()
            .into_iter()
            .map(|spec| {
                let endpoint = self.attached[spec.endpoint];
                WitnessRow::scripted(
                    self.domain,
                    spec.ticket,
                    1,
                    endpoint.object,
                    endpoint.id,
                    spec.tgid,
                    health_read_ns,
                )
            })
            .collect();
        let counts = self
            .refreshes
            .pop_front()
            .unwrap_or_default()
            .into_iter()
            .map(|spec| {
                let endpoint = self.attached[spec.endpoint];
                CallerCountUpdate {
                    image: ImageIdentity {
                        task_cookie: spec.ticket,
                        exec_id: spec.exec,
                    },
                    object: endpoint.object,
                    count: spec.count,
                }
            })
            .collect();
        let rows_read_ns = self.stamps.next();
        let health_unproven = (self.read_stamps.len() <= self.unproven_reads)
            .then(|| "scripted unreadable health".to_string());
        let scripted = |counts: &mut VecDeque<u64>| match counts.len() {
            0 => 0,
            1 => counts[0],
            _ => counts.pop_front().unwrap(),
        };
        let ring_loss = scripted(&mut self.ring_loss);
        let malformed = scripted(&mut self.malformed);
        WitnessBatch {
            domain: self.domain,
            phase: if self.stopping {
                CapturePhase::Retiring
            } else {
                CapturePhase::Active
            },
            rows,
            integrity: Vec::new(),
            integrity_total: 0,
            visited: 0,
            sweep_completed: !self.partial_reads.contains(&self.read_stamps.len())
                && !(self.post_stop_partial_witness && self.stopping),
            sweeps_completed: 1,
            row_bound_reached: false,
            deadline_reached: false,
            read_failures: Vec::new(),
            unrecorded_rows: 0,
            sweep_gaps: self.gappy_reads.contains(&self.read_stamps.len()),
            counts,
            refresh_sweep_completed: !self.partial_refresh_reads.contains(&self.read_stamps.len())
                && !(self.post_stop_partial_refresh && self.stopping),
            refresh_sweep_gaps: self.gappy_refresh_reads.contains(&self.read_stamps.len()),
            refresh_deadline_reached: false,
            refresh_sweeps_completed: 1,
            seen_rows: 0,
            pair_limit: 64,
            lifecycle_loss: None,
            lifecycle_proven_ns: self.drained_ns,
            health: CaptureHealth {
                discovery_counters: Some([ring_loss, 0, 0, 0, 0]),
                malformed_discovery: malformed,
                ..CaptureHealth::default()
            },
            health_regression: None,
            health_unproven,
            health_baseline_ns: 0,
            health_read_ns,
            rows_anchor_ns: rows_read_ns,
            rows_read_ns,
            counts_read_ns: rows_read_ns,
            changed_objects: Vec::new(),
            files: crate::attach::capture::UnprovenFiles {
                waiting: window.waits_for_files()
                    && self.waiting_reads.contains(&self.read_stamps.len()),
                ..Default::default()
            },
            custody: self.custody(),
            custody_proven_ns: None,
            unsettled: self.stopping,
        }
    }

    fn begin_stop(&mut self) {
        self.note("begin_stop");
        self.stopping = true;
    }

    fn poll_retirement(&mut self, deadline: Instant) -> Result<bool> {
        self.io_deadlines
            .borrow_mut()
            .push(("retirement", deadline));
        self.note("poll");
        self.polls += 1;
        if self.retirement_error {
            return Err(anyhow!("controlled retirement poll failure"));
        }
        if self.retire_after.is_some_and(|after| self.polls >= after) {
            self.retired = true;
        }
        Ok(self.retired)
    }

    fn cleanup(&self) -> Option<CleanupSummary> {
        self.retired.then(|| {
            if self.dirty_cleanup {
                CleanupSummary {
                    attempted: self.attached.len() + 2,
                    closed: self.attached.len() + 1,
                    failures: vec!["scripted close failure".into()],
                    retained_links: 1,
                    info_teardown_unproven: false,
                    info_scrub_error: None,
                }
            } else {
                CleanupSummary {
                    attempted: self.attached.len() + 2,
                    closed: self.attached.len() + 2,
                    failures: Vec::new(),
                    retained_links: 0,
                    info_teardown_unproven: false,
                    info_scrub_error: None,
                }
            }
        })
    }

    fn detach_completed(&self) -> bool {
        self.detach_done
    }

    fn info_teardown(&self) -> InfoTeardown {
        self.teardown.clone()
    }
}

/// A real coordinator over a scripted process source (pid 7, start 500,
/// mapping one two-endpoint provider) that records every call the lane and
/// the loop make on it.
struct Scene {
    _dir: tempfile::TempDir,
    path: PathBuf,
    source: ScriptedSource,
    coordinator: InventoryCoordinator<ScriptedSource>,
    log: Log,
    /// The loop's per-tick hook notes `display` (C5.3: the dashboard).
    display_ticks: bool,
    /// Exercise the serialized optional-job hook without native proof.
    native_service_ticks: bool,
    /// A second caller (pid, start) that maps the provider from this scan
    /// (1-based) on.
    joiner: Option<(u32, u64, usize)>,
    /// The scans before this one (1-based) do not see the provider in the
    /// joiner; only the first one looks at it.
    joiner_maps_from: usize,
    /// The joiner's observation carries decoded provider tables (the
    /// stop-discard fixture): the dropped catalog then holds a provider
    /// newcomer.
    joiner_tables: bool,
    /// The joiner arrives maps-matched against the pinned provider
    /// instead of deep-scanned (the maps-match arm of the same seam).
    joiner_maps_matched: bool,
    /// The joiner's observation carries one decoded provider interface
    /// and no tables (the interfaces arm of the same seam).
    joiner_interfaces: bool,
    /// An old process (pid, start) present in every scan: `NotSelected`
    /// (past the cap, never admitted) in scan 1, then `Scanned` with
    /// decoded provider tables from scan 2 on. The discarded scan then
    /// holds a never-admitted provider member that is old, not new.
    straggler: Option<(u32, u64)>,
    /// Forces the straggler's member status in every scan instead of
    /// the default above. A forced unscanned status carries no decoded
    /// tables: the discarded scan then holds an unscanned
    /// never-admitted member for the dropped-coverage mark.
    straggler_status: Option<crate::inspect_system::MemberStatus>,
    /// A process (pid, start) present while `scans < until`, then gone
    /// from every later catalog (the stop-diff leaver fixture): always
    /// `NotSelected`, never admitted. A leaver the first pass saw but
    /// the latest missed still reports in the stop diff.
    leaver: Option<(u32, u64, usize)>,
    scans: usize,
    /// Host stops the run loop requested (the abandonment twin's
    /// exactly-once latch pin).
    stops: usize,
    /// The first collection waits for this many discovery services (C5.7
    /// threading boundary): it cannot finish unless the loop services the
    /// ring while it runs.
    collect_gate: Option<(mpsc::Receiver<()>, usize)>,
    /// Every staged lifecycle quantum's start stamp, in staging order.
    staged_lifecycle: Vec<u64>,
    /// Every staged witness batch's refreshed-count size, in staging order.
    staged_counts: Vec<usize>,
    /// Every staged INFO batch's terminal mark, in staging order.
    staged_info_terminal: Vec<bool>,
    /// Every staged INFO batch's retired mark, in staging order.
    staged_info_retired: Vec<bool>,
    /// Every staged INFO batch's record count, in staging order.
    staged_info_records: Vec<usize>,
    /// Every staged INFO batch's evidence delta, in staging order.
    staged_info_evidence: Vec<[u64; 6]>,
    /// Acquisition domains the loop forwarded to commit polls, in order.
    poll_acquisitions: Vec<Option<NativeDomainId>>,
    /// Acquisition domains the loop forwarded to ticks, in order.
    tick_acquisitions: Vec<Option<NativeDomainId>>,
    /// Rows whose process the staged batches decided.
    decided: usize,
}

impl Scene {
    fn new(log: &Log) -> Self {
        let dir = tempfile::tempdir().unwrap();
        let path = fx::provider(&dir, "a.so", "provider-a");
        let source = ScriptedSource::default();
        source.spawn(PID, START);
        let coordinator = InventoryCoordinator::new(
            crate::attach::Scope::System,
            HookRegistry::builtin(),
            Vec::new(),
            vec![],
            source.clone(),
            RegistryLimits::default_limits(),
        )
        .unwrap();
        Self {
            _dir: dir,
            path,
            source,
            coordinator,
            log: Rc::clone(log),
            display_ticks: false,
            native_service_ticks: false,
            joiner: None,
            joiner_maps_from: 0,
            joiner_tables: false,
            joiner_maps_matched: false,
            joiner_interfaces: false,
            straggler: None,
            straggler_status: None,
            leaver: None,
            scans: 0,
            stops: 0,
            collect_gate: None,
            staged_lifecycle: Vec::new(),
            staged_counts: Vec::new(),
            staged_info_terminal: Vec::new(),
            staged_info_retired: Vec::new(),
            staged_info_records: Vec::new(),
            staged_info_evidence: Vec::new(),
            poll_acquisitions: Vec::new(),
            tick_acquisitions: Vec::new(),
            decided: 0,
        }
    }

    fn note(&self, entry: impl Into<String>) {
        self.log.borrow_mut().push(entry.into());
    }

    /// One decoded provider function table for the stop-discard joiner.
    /// An all-NULL table is still provider evidence (OD35), so the
    /// fixture carries its names in `null_entries` rather than entries.
    fn provider_table_for_test() -> crate::discovery::scan::ScannedTable {
        crate::discovery::scan::ScannedTable {
            version: (3, 2),
            walk: "full",
            entries: Vec::new(),
            null_entries: vec!["C_GetFunctionList"],
            unpinned: Vec::new(),
            address: 0x1000,
            file_offset: Some(0x200),
            live_return: false,
            manifest_supported: false,
            extension_impossible: false,
        }
    }

    /// One decoded provider interface for the stop-discard joiner. The
    /// predicate only checks evidence presence (non-empty), not table
    /// linkage; production pairs interfaces with decoded tables today,
    /// so the interfaces-only shape is synthetic by design.
    fn provider_interface_for_test() -> crate::discovery::scan::ScannedInterface {
        crate::discovery::scan::ScannedInterface {
            index: 0,
            name_class: "other",
            name_lossy: None,
            name_private: None,
            flags: 0,
            table: None,
        }
    }

    /// The pass's catalog: pid 7 maps the provider, plus the Inventory
    /// lowering the attach set absorbs.
    fn catalog(&self) -> crate::inspect_system::Catalog {
        let pins = fx::pass_pins(&[(&self.path, "sha-a")]);
        let module = fx::module(&pins, &self.path, &fx::offsets(2));
        let policy =
            crate::plan::AdmissionPolicy::Inventory(self.coordinator.attach_set().budget());
        let plan = fx::lower_named(std::slice::from_ref(&module), &pins, policy);
        let path = self.path.to_str().unwrap().to_string();
        let unmapped = self.scans < self.joiner_maps_from;
        let mut members = vec![(PID, START)];
        if let Some((pid, start, from)) = self.joiner
            && self.scans >= from
        {
            members.push((pid, start));
        }
        if let Some((pid, start)) = self.straggler {
            members.push((pid, start));
        }
        if let Some((pid, start, until)) = self.leaver
            && self.scans < until
        {
            members.push((pid, start));
        }
        let (key, sha256) = {
            let summary = pins.pinned().find(|summary| summary.path == path).unwrap();
            (summary.key, summary.sha256.to_string())
        };
        let object = crate::inspect_system::CatalogObject {
            path: path.clone(),
            key,
            sha256: Some(sha256),
            build_id: None,
            identity_source: Some("mountinfo"),
            note: None,
            pre_copy_up: false,
            mappings: Vec::new(),
            observations: members
                .iter()
                .filter(|(pid, _)| !(unmapped && self.joiner.is_some_and(|joiner| joiner.0 == *pid)))
                .map(|(pid, _)| {
                    let is_joiner = self.joiner.is_some_and(|joiner| joiner.0 == *pid);
                    let is_straggler = self.straggler.is_some_and(|straggler| straggler.0 == *pid);
                    let straggler_scanned =
                        is_straggler && self.scans >= 2 && self.straggler_status.is_none();
                    crate::inspect_system::Observation {
                        pid: *pid,
                        path: path.clone(),
                        exports: Vec::new(),
                        tables: if (is_joiner && self.joiner_tables) || straggler_scanned {
                            vec![Self::provider_table_for_test()]
                        } else {
                            Vec::new()
                        },
                        interfaces: if is_joiner && self.joiner_interfaces {
                            vec![Self::provider_interface_for_test()]
                        } else {
                            Vec::new()
                        },
                        double_loaded: false,
                        evidence: if is_joiner && self.joiner_maps_matched {
                            crate::inspect_system::ObservationEvidence::MapsMatch
                        } else {
                            crate::inspect_system::ObservationEvidence::DeepScan
                        },
                    }
                })
                .collect(),
            admission: crate::inspect_system::AdmissionRecord::Admitted {
                class: "exact",
                endpoints: 2,
            },
        };
        crate::inspect_system::Catalog {
            collection_start_ns: None,
            arrivals_seen: None,
            scan_status: "complete",
            lowering: Some(crate::inspect_system::CatalogLowering {
                plan,
                pins,
                modules: Vec::new(),
            }),
            enumerated: 1,
            selected: 1,
            scanned: 1,
            maps_matched: 0,
            unexamined: 0,
            unexamined_objects: 0,
            snapshots_unavailable: 0,
            attribution_losses: std::collections::BTreeMap::new(),
            cap: 1,
            scan_ms: 0,
            wall_ms: None,
            processes: members
                .iter()
                .map(|(pid, start)| {
                    let is_joiner = self.joiner.is_some_and(|joiner| joiner.0 == *pid);
                    let is_straggler = self.straggler.is_some_and(|straggler| straggler.0 == *pid);
                    let is_leaver = self.leaver.is_some_and(|leaver| leaver.0 == *pid);
                    crate::inspect_system::ProcessRecord {
                        application: crate::inspect_identity::InspectApplicationResult::Unknown(
                            crate::inspect_identity::InspectIdentityUnknown::NotExamined,
                        ),
                        complete_scan: None,
                        hints_examined: true,
                        pid: *pid,
                        status: if is_joiner && self.joiner_maps_matched {
                            crate::inspect_system::MemberStatus::MapsMatched
                        } else if is_straggler && let Some(forced) = self.straggler_status.as_ref()
                        {
                            forced.clone()
                        } else if (is_straggler && self.scans < 2)
                            || is_leaver
                            || (is_joiner && unmapped && self.scans > 1)
                        {
                            crate::inspect_system::MemberStatus::NotSelected { loss: None }
                        } else {
                            crate::inspect_system::MemberStatus::Scanned
                        },
                        work_disposition:
                            crate::inspect_system::MemberWorkDisposition::NoBudgetStop,
                        own_work: 0,
                        objects: if is_joiner && unmapped {
                            Vec::new()
                        } else {
                            vec![0]
                        },
                        generation: Some(crate::inspect_system::MemberGeneration {
                            start_time: Some(*start),
                            exe: Some(ExeIdentity {
                                dev: 1,
                                ino: 100,
                                mtime_secs: 10,
                                mtime_nanos: 0,
                                path: Some("/bin/driver".into()),
                            }),
                        }),
                    }
                })
                .collect(),
            objects: vec![object],
            relationships: Vec::new(),
            admission: crate::inspect_system::AdmissionSummary {
                uncorroborated_candidates: 0,
                module_ambiguous: 0,
                admitted: 1,
                partial: 0,
                refused: 0,
                unresolved: 0,
            },
            admission_scope: crate::plan::AdmissionScope::Shared,
            skipped: Vec::new(),
            notes: Vec::new(),
            explanation: None,
            excluded: Vec::new(),
            exclude_inputs: Vec::new(),
            stage_timings: crate::timing::StageTimings::new(),
            sweep_digests: std::collections::BTreeMap::new(),
            seen: Default::default(),
            unchanged: Default::default(),
            stopped: false,
        }
    }

    fn caller(&self, pid: u32) -> CallerId {
        self.coordinator
            .adapter()
            .records()
            .find(|record| record.pid == pid)
            .map(|record| record.id)
            .expect("the pid was admitted")
    }

    fn coverage(&self) -> UseCoverage {
        self.coverage_of(PID)
    }

    fn coverage_of(&self, pid: u32) -> UseCoverage {
        let caller = self.caller(pid);
        let registry = self.coordinator.registry();
        let edge = registry
            .edges()
            .find(|edge| edge.caller == caller)
            .expect("pid 7 has its edge");
        registry.coverage(edge)
    }

    fn gap_subjects(&self) -> Vec<String> {
        self.coordinator
            .registry()
            .gaps()
            .iter()
            .map(|gap| gap.subject.clone())
            .collect()
    }
}

impl LaneHost<Pin> for Scene {
    fn begin_capture_coverage(&mut self, scope: CaptureScopeCoverage) {
        self.note("begin_capture_coverage");
        self.coordinator.begin_capture_coverage(scope);
    }

    fn abandon_capture_coverage(&mut self) {
        self.note("abandon_capture_coverage");
        self.coordinator.abandon_capture_coverage();
    }

    fn note_extend_receipt(&mut self, receipt: &ExtendReceipt, kind: ReceiptKind) {
        self.note(if matches!(kind, ReceiptKind::Activation) {
            "note_extend_receipt(activating)"
        } else {
            "note_extend_receipt"
        });
        self.coordinator.note_extend_receipt(receipt, kind);
    }

    fn note_capture_custody(&mut self, custody: &ScopeCustody) {
        self.note("note_capture_custody");
        self.coordinator.note_capture_custody(custody);
    }

    fn take_target_delta(&mut self) -> TargetDelta {
        self.note("take_target_delta");
        self.coordinator.take_target_delta()
    }

    fn has_pending_targets(&self) -> bool {
        self.coordinator.has_pending_targets()
    }

    fn note_stop_backlog(&mut self, backlog: TargetDelta) {
        self.coordinator.note_stop_backlog(backlog);
    }

    fn drain_stop_backlog(&mut self) -> bool {
        self.coordinator.drain_stop_backlog()
    }

    fn place_last_counts(&mut self, identity: &mut dyn NativeIdentity<Pin>) -> bool {
        self.coordinator.place_last_counts(identity)
    }

    fn capture_targets(&self) -> &dyn CaptureTargets {
        self.coordinator.attach_set()
    }

    fn stage_native(
        &mut self,
        batch: NativeBatch,
        identity: &mut dyn NativeIdentity<Pin>,
        now_ns: u64,
    ) -> NativeReceipt {
        self.note(match &batch {
            NativeBatch::Witness(_) => "stage:witness",
            NativeBatch::Lifecycle(_) => "stage:lifecycle",
            NativeBatch::Finish { .. } => "stage:finish",
            NativeBatch::Semantic(_) => "stage:semantic",
            NativeBatch::Info(_) => "stage:info",
        });
        if let NativeBatch::Lifecycle(lifecycle) = &batch {
            self.staged_lifecycle.push(lifecycle.started_ns);
        }
        if let NativeBatch::Witness(witness) = &batch {
            self.staged_counts.push(witness.counts.len());
        }
        if let NativeBatch::Info(info) = &batch {
            self.staged_info_terminal.push(info.terminal);
            self.staged_info_retired.push(info.retired);
            self.staged_info_records.push(info.records.len());
            self.staged_info_evidence.push(info.evidence_delta);
        }
        let receipt = self.coordinator.stage_native(batch, identity, now_ns);
        self.decided += receipt.decided;
        receipt
    }

    fn end_capture_coverage(&mut self, at_ns: u64) {
        self.note("end_capture_coverage");
        self.coordinator.end_capture_coverage(at_ns);
    }

    fn note_native_lane(&mut self) {
        self.note("note_native_lane");
        LaneHost::<Pin>::note_native_lane(&mut self.coordinator);
    }

    fn note_scope_gap(&mut self, subject: String, reason: String) {
        self.note(format!("gap:{subject}"));
        self.coordinator.note_scope_gap(subject, reason);
    }

    fn note_refresh_loss(&mut self, reason: String) {
        self.note(format!("refresh-loss:{reason}"));
        self.coordinator.note_refresh_loss(reason);
    }

    fn stop_coordinator(&mut self) {
        // Counted, never noted: exact log-sequence assertions elsewhere
        // must not see a new entry.
        self.stops += 1;
    }
}

impl PassDriver<Pin> for Scene {
    type Host = Self;

    fn host(&mut self) -> &mut Self {
        self
    }

    fn collector(&mut self) -> CollectJob {
        self.note("collect");
        self.scans += 1;
        let catalog = self.catalog();
        let gate = self.collect_gate.take();
        CollectJob::Legacy {
            job: Box::new(move || {
                if let Some((serviced, wanted)) = gate {
                    for _ in 0..wanted {
                        serviced.recv_timeout(GATE_TIMEOUT).map_err(|_| {
                            anyhow!("the ring was not serviced during the collection")
                        })?;
                    }
                }
                Ok(catalog)
            }),
            progress: scopekit_cgroup::walk::CollectionProgress::new(),
        }
    }

    fn apply(
        &mut self,
        collected: CollectedPass,
        identity: &mut dyn NativeIdentity<Pin>,
        now_ns: u64,
    ) -> Result<PassReport> {
        self.note("scan");
        Ok(self.coordinator.apply_catalog(
            collected.legacy()?,
            &mut UnavailableImageGuard,
            identity,
            u64::MAX,
            now_ns,
        ))
    }

    fn commit(&mut self, engine_changed: bool) -> Result<()> {
        self.note("commit");
        self.coordinator.commit_batch(engine_changed).map(|_| ())
    }

    fn poll_commit_with_acquisition(
        &mut self,
        engine_changed: bool,
        acquisition: Option<&mut dyn ImageAcquisition>,
    ) -> Result<PassCommitProgress> {
        self.poll_acquisitions
            .push(acquisition.map(|handle| handle.acquisition_domain()));
        self.commit(engine_changed)?;
        Ok(PassCommitProgress::Published)
    }

    fn on_tick_with_acquisition(&mut self, acquisition: Option<&mut dyn ImageAcquisition>) {
        self.tick_acquisitions
            .push(acquisition.map(|handle| handle.acquisition_domain()));
        self.on_tick();
    }

    fn on_tick(&mut self) {
        if self.display_ticks {
            self.note("display");
        }
    }

    fn on_native_service(&mut self, capture: Option<&mut dyn CaptureLane<Pin>>) {
        if self.native_service_ticks {
            self.note(if capture.is_some() {
                "native-service"
            } else {
                "native-unavailable"
            });
        }
    }
}

fn windows() -> LaneWindows {
    LaneWindows {
        retirement_base: Duration::from_millis(200),
        retirement_per_link: Duration::from_millis(50),
        ..LaneWindows::PROVISIONAL
    }
}

/// Runs `passes` passes (no pause between them), then the stop.
fn run(
    scene: &mut Scene,
    lane: ScriptedLane,
    passes: usize,
) -> (Stopped<ScriptedLane>, Vec<CallerEvent>) {
    run_ticking(scene, lane, passes, NO_COLLECTION_TICK)
}
