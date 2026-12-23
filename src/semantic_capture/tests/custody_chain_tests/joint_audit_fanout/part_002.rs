
impl crate::inventory_semantics::JointMachineIo for HeldMachineIo<'_> {
    fn producers(&self) -> &SessionDrainProducers {
        self.producers
    }

    fn stage_events(
        &mut self,
        _lane: &mut AttestedSemanticLane,
        quantum: usize,
        stop: Option<usize>,
    ) -> crate::events::EventsStageOutcome {
        let Some(probe) = self.stage_probe.as_mut() else {
            return crate::events::EventsStageOutcome::default();
        };
        probe.stops.push(stop);
        probe.drain.source_mut().stage(quantum, stop)
    }

    fn service_unlinked_discovery(
        &mut self,
        _lane: &mut AttestedSemanticLane,
        work: usize,
        deadline: Instant,
    ) -> Result<usize, SemanticRefusal> {
        let Some(discovery) = self.live_discovery.as_mut() else {
            return Ok(0);
        };
        discovery.calls += 1;
        self.h0
            .0
            .borrow_mut()
            .capture
            .service_live_discovery_until_with(work, deadline, || {
                anyhow::ensure!(!discovery.fail_read, "owned fixture DISCOVERY read failed");
                Ok(discovery.drain.dequeue())
            })
            .map_err(|_| SemanticRefusal::Unavailable)
    }

    fn request_finish_stop(
        &mut self,
        lane: &mut AttestedSemanticLane,
    ) -> Result<(), SemanticRefusal> {
        let finish = self
            .finish
            .as_deref_mut()
            .ok_or(SemanticRefusal::Unavailable)?;
        lane.request_semantic_stop();
        finish.observer.request_stop();
        finish.stop_requests += 1;
        Ok(())
    }

    fn observe_finish_q(
        &mut self,
        _lane: &mut AttestedSemanticLane,
        grant: Option<&crate::semantics_objects::journal::SessionDrainGrant>,
    ) -> Result<Option<crate::attach::CollectedFinishQ>, SemanticRefusal> {
        let finish = self
            .finish
            .as_deref_mut()
            .ok_or(SemanticRefusal::Unavailable)?;
        let observed = finish
            .observer
            .observe(self.producers, grant, self.drain)
            .map_err(|_| SemanticRefusal::Unavailable)?;
        finish.q_observations += usize::from(observed.is_some());
        Ok(observed)
    }

    fn reach_skipped_hooks(&mut self, _lane: &mut AttestedSemanticLane) -> Option<u64> {
        self.reach_skip()
    }

    fn stands_at_skipped_hooks(&mut self, _lane: &mut AttestedSemanticLane) -> bool {
        let at = crate::events::event_drain_positions(self.drain).consumer;
        let script = &self.h0.0.borrow().io.script;
        script.hooks.ring.stands_at_skip(at)
    }

    fn finish_discovery_domain(&self) -> Result<&crate::events::DiscoveryDomain, SemanticRefusal> {
        Ok(self
            .finish
            .as_deref()
            .ok_or(SemanticRefusal::Unavailable)?
            .observer
            .discovery_domain())
    }

    fn collect_raw_at_q(
        &mut self,
        _lane: &mut AttestedSemanticLane,
        adapter: &mut JournalAdapter,
        reserve: &crate::semantics_edge::resources::SemanticResourceReserver,
        q: &crate::attach::CollectedFinishQ,
        capacity: usize,
        work: usize,
    ) -> Result<(RawJointQuantum, Option<crate::events::DispatchPoll>), RawQuantumRefusal> {
        self.validate_finish_q(q)
            .map_err(|_| RawQuantumRefusal::Stopped)?;
        self.native.collect_calls += 1;
        let checked = self.checked_events_end(None);
        RawJointQuantum::begin_bounded_with_adapter(
            self.drain,
            &publish_object_descriptors(),
            capacity,
            work,
            Some(if checked < q.events_stop() {
                EventsStop::Checked(checked)
            } else {
                EventsStop::AtQ(q.events_stop())
            }),
            &DisposedNativeFault((*self.h0).clone()),
            self.producers,
            |bytes| reserve.reserve(bytes),
            adapter,
        )
    }

    fn continue_raw_at_q(
        &mut self,
        _lane: &mut AttestedSemanticLane,
        raw: &mut RawJointQuantum,
        adapter: &mut JournalAdapter,
        q: &crate::attach::CollectedFinishQ,
        work: usize,
    ) -> Result<crate::events::DispatchPoll, RawQuantumRefusal> {
        self.validate_finish_q(q)
            .map_err(|_| RawQuantumRefusal::Stopped)?;
        self.native.continue_calls += 1;
        let checked = self.checked_events_end(raw.calls_began_at());
        raw.continue_bounded_with_adapter(
            self.drain,
            &publish_object_descriptors(),
            work,
            Some(if checked < q.events_stop() {
                EventsStop::Checked(checked)
            } else {
                EventsStop::AtQ(q.events_stop())
            }),
            &DisposedNativeFault((*self.h0).clone()),
            self.producers,
            adapter,
        )
    }

    fn service_finish_discovery(
        &mut self,
        _lane: &mut AttestedSemanticLane,
        coordinator: &mut InventoryCoordinator<OsProcessSource>,
        q: &crate::attach::CollectedFinishQ,
        work: usize,
    ) -> Result<crate::inventory_semantics::LaneDrainOutcome, SemanticRefusal> {
        self.validate_finish_q(q)?;
        let finish = self
            .finish
            .as_deref_mut()
            .ok_or(SemanticRefusal::Unavailable)?;
        coordinator.service_collected_finish_discovery(
            q,
            self.producers,
            finish.observer.discovery_drain_mut(),
            &mut finish.staged,
            work,
        )
    }

    fn finish_h0_storage_bytes(
        &self,
        _lane: &AttestedSemanticLane,
        raw: &RawJointQuantum,
        adapter: &JournalAdapter,
        q: &crate::attach::CollectedFinishQ,
    ) -> Result<usize, SemanticRefusal> {
        self.validate_finish_q(q)?;
        let finish = self.finish.as_deref().ok_or(SemanticRefusal::Unavailable)?;
        self.h0
            .0
            .borrow()
            .capture
            .collected_stop_at_q_storage_bytes(
                raw,
                adapter,
                self.producers,
                finish.observer.discovery_domain(),
                q,
            )
            .map_err(|_| SemanticRefusal::ProviderStorage)
    }

    fn finish_h0_at_q(
        &mut self,
        _lane: &mut AttestedSemanticLane,
        coordinator: &InventoryCoordinator<OsProcessSource>,
        raw: &mut RawJointQuantum,
        q: &crate::attach::CollectedFinishQ,
        report: &mut TickReport,
    ) -> Result<(), SemanticRefusal> {
        self.validate_finish_q(q)?;
        let finish = self
            .finish
            .as_deref_mut()
            .ok_or(SemanticRefusal::Unavailable)?;
        let mut held = self.h0.0.borrow_mut();
        let HeldH0 { capture, .. } = &mut *held;
        assert!(!capture.stop.stopped, "the actual Capture stops only once");
        if finish.pose_pending_refusal_at_stop {
            // The review's at-Q shape, posed atomically with the gate:
            // a spent pass budget, a drained queue, one fresh key
            // refused at admission — pending when the real stop runs.
            capture.begin_refresh_interest_pass();
            for cookie in
                1000..1000 + crate::semantic_capture::REFRESH_POST_SNAPSHOT_HEADROOM as u64
            {
                capture.request_partition_refresh(
                    p11scope_ebpf_common::ImageIdentity {
                        task_cookie: cookie,
                        exec_id: 0,
                    },
                    0,
                    1,
                    100,
                );
            }
            let drained = capture.take_refresh_interests();
            assert_eq!(
                drained.len(),
                crate::semantic_capture::REFRESH_POST_SNAPSHOT_HEADROOM,
                "the posed burst drains before the at-Q stop"
            );
            capture.request_partition_refresh(
                p11scope_ebpf_common::ImageIdentity {
                    task_cookie: 9_999,
                    exec_id: 0,
                },
                0,
                1,
                100,
            );
            assert_eq!(
                capture.refresh_interest_count_for_test(),
                0,
                "the refused key never queues"
            );
        }
        capture
            .stop_collected_at_q(
                raw,
                coordinator.joint_capture().adapter(),
                self.producers,
                finish.observer.discovery_domain(),
                q,
                report,
            )
            .map_err(|_| SemanticRefusal::Unavailable)?;
        assert!(capture.stop.stopped);
        assert!(report.current().is_empty());
        // Snapshot what the REAL at-Q drain carried, before posed
        // extras join below: the at-Q terminal-drain twin asserts the
        // pending refusal lands here (unposed runs snapshot 0).
        finish.stop_real_shed = report.take_refresh_shed;
        // Armed twins simulate a disclosing H0 stop: the quadrant joins
        // after the real stop's pristine checks, so matching, permission
        // and capacity gates observe the same report as an unarmed stop.
        if !finish.stop_disclosures.is_empty() {
            report
                .reload_not_excluded
                .extend(std::mem::take(&mut finish.stop_disclosures));
            let (continued, joined) = std::mem::take(&mut finish.stop_snapshots);
            report.continued_across_global = report.continued_across_global.max(continued);
            report.joined_across_global = report.joined_across_global.max(joined);
        }
        if finish.stop_take_shed != 0 {
            report.take_refresh_shed = report
                .take_refresh_shed
                .saturating_add(std::mem::take(&mut finish.stop_take_shed));
        }
        finish.stops += 1;
        finish.at_stop = Some(FinishStopObservation {
            raw: raw.h0_identity(),
            revision: coordinator.registry().published_revision(),
            reduced: coordinator
                .registry()
                .instance_semantic_edges()
                .map(|record| record.feed.reduced())
                .sum(),
            validations: held.validations,
            h3: coordinator.reference_h3_audit_state(),
        });
        Ok(())
    }
    fn collect_raw(
        &mut self,
        _lane: &mut AttestedSemanticLane,
        adapter: &mut JournalAdapter,
        reserve: &crate::semantics_edge::resources::SemanticResourceReserver,
        capacity: usize,
        work: usize,
    ) -> Result<(RawJointQuantum, Option<crate::events::DispatchPoll>), RawQuantumRefusal> {
        self.native.collect_calls += 1;
        let checked = self.checked_events_end(None);
        RawJointQuantum::begin_bounded_with_adapter(
            self.drain,
            &publish_object_descriptors(),
            capacity,
            work,
            Some(EventsStop::Checked(checked)),
            &DisposedNativeFault((*self.h0).clone()),
            self.producers,
            |bytes| reserve.reserve(bytes),
            adapter,
        )
    }

    fn continue_raw(
        &mut self,
        _lane: &mut AttestedSemanticLane,
        raw: &mut RawJointQuantum,
        adapter: &mut JournalAdapter,
        work: usize,
    ) -> Result<crate::events::DispatchPoll, RawQuantumRefusal> {
        self.native.continue_calls += 1;
        let checked = self.checked_events_end(raw.calls_began_at());
        raw.continue_bounded_with_adapter(
            self.drain,
            &publish_object_descriptors(),
            work,
            Some(EventsStop::Checked(checked)),
            &DisposedNativeFault((*self.h0).clone()),
            self.producers,
            adapter,
        )
    }

    fn tick_collected(
        &mut self,
        _lane: &mut AttestedSemanticLane,
        bindings: &[SemanticCallerBinding],
        raw: &mut RawJointQuantum,
    ) -> Result<SemanticBatch, SemanticRefusal> {
        let mut owned = self.h0.0.borrow_mut();
        if let Some(retained) = &owned.collected_producers {
            assert!(retained.same_producers(self.producers));
        } else {
            owned.collected_producers = Some(self.producers.clone());
        }
        let HeldH0 {
            capture, io, stash, ..
        } = &mut *owned;
        let (report, shed) = tick_collected_with_stash_merge(capture, stash, |capture| {
            capture.tick_collected_with(io, raw)
        })
        .map_err(|_| SemanticRefusal::Unavailable)?;
        assert_eq!(shed, 0);
        for current in report.current() {
            let binding = bindings.iter().find(|binding| {
                binding.domain() == current.domain() && binding.image() == current.image()
            });
            eprintln!(
                "machine_current file={} has_birth={} same_raw={} instances={} binding={} provider={} same_pin={}",
                current.endpoint().file_slot,
                current.birth_quantum().is_some(),
                current.birth_quantum() == Some(raw.h0_identity()),
                current.instances().len(),
                binding.is_some(),
                binding.is_some_and(|binding| binding
                    .provider_for_endpoint(current.endpoint())
                    .is_some()),
                binding.is_some_and(|binding| Arc::ptr_eq(&binding.pin(), current.original_pin())),
            );
        }
        SemanticBatch::from_tick_report(
            self.producers.native_domain(),
            report,
            Vec::new(),
            now_ns(),
        )
    }

    fn prepare_publication(
        &mut self,
        lane: &mut AttestedSemanticLane,
        coordinator: &mut InventoryCoordinator<OsProcessSource>,
        raw: &mut RawJointQuantum,
        engine_changed: bool,
    ) -> anyhow::Result<()> {
        self.native
            .preparations
            .push((raw.h0_identity(), engine_changed));
        coordinator.prepare_joint_publication(engine_changed, lane, raw, self.producers)?;
        if self.native.fail_after_preparation {
            // The real engine/context already moved. A failed caller return
            // must not make the machine replay those actual side effects.
            return Err(anyhow::anyhow!(
                "actual preparation completed before failed handoff"
            ));
        }
        Ok(())
    }

    fn tick_collected_at_q(
        &mut self,
        lane: &mut AttestedSemanticLane,
        bindings: &[SemanticCallerBinding],
        raw: &mut RawJointQuantum,
        q: &crate::attach::CollectedFinishQ,
    ) -> Result<SemanticBatch, SemanticRefusal> {
        self.validate_finish_q(q)?;
        let batch = self.tick_collected(lane, bindings, raw)?;
        self.finish.as_deref_mut().unwrap().at_q_coverage_failures += batch
            .outcomes()
            .iter()
            .filter(|outcome| {
                matches!(outcome, TickOutcome::Invalidation(loss)
                    if matches!(loss.scope(), InvalidationScope::CoverageFailed))
            })
            .count();
        Ok(batch)
    }

    fn prepare_publication_at_q(
        &mut self,
        lane: &mut AttestedSemanticLane,
        coordinator: &mut InventoryCoordinator<OsProcessSource>,
        raw: &mut RawJointQuantum,
        changed: bool,
        q: &crate::attach::CollectedFinishQ,
    ) -> anyhow::Result<()> {
        self.validate_finish_q(q).map_err(anyhow::Error::msg)?;
        self.prepare_publication(lane, coordinator, raw, changed)
    }

    fn pending_h0_at_q_storage_bytes(
        &self,
        _lane: &AttestedSemanticLane,
        raw: &RawJointQuantum,
        adapter: &JournalAdapter,
        q: &crate::attach::CollectedFinishQ,
        discovery: &crate::events::DiscoveryDomain,
    ) -> Result<Option<usize>, SemanticRefusal> {
        // Standalone pending-Q tests borrow their separate original observer;
        // their strict wrapper/Raw checks do not create a global Finish owner.
        if self.finish.is_some() {
            self.validate_finish_q(q)?;
        }
        self.h0
            .0
            .borrow()
            .capture
            .pending_h0_at_q_storage_bytes(raw, adapter, self.producers, discovery, q)
            .map_err(|_| SemanticRefusal::ProviderStorage)
    }

    fn resolve_pending_h0_at_q(
        &mut self,
        _lane: &mut AttestedSemanticLane,
        raw: &mut RawJointQuantum,
        adapter: &JournalAdapter,
        q: &crate::attach::CollectedFinishQ,
        discovery: &crate::events::DiscoveryDomain,
        report: &mut TickReport,
    ) -> Result<(), SemanticRefusal> {
        if self.finish.is_some() {
            self.validate_finish_q(q)?;
        }
        let mut owned = self.h0.0.borrow_mut();
        let HeldH0 { capture, io, .. } = &mut *owned;
        self.native.pending_q_resolutions += 1;
        capture
            .resolve_collected_pending_at_q_with(
                io,
                raw,
                adapter,
                self.producers,
                discovery,
                q,
                report,
            )
            .map_err(|_| SemanticRefusal::Unavailable)?;
        self.native.pending_q_calls += report.calls().count();
        Ok(())
    }

    fn expire_collected_h0_for_guard(
        &mut self,
        _lane: &mut AttestedSemanticLane,
        raw: &mut RawJointQuantum,
    ) -> Result<SemanticBatch, SemanticRefusal> {
        let mut owned = self.h0.0.borrow_mut();
        let HeldH0 { capture, .. } = &mut *owned;
        let mut report = TickReport::default();
        capture
            .expire_collected_remaining_for_guard(raw, &mut report)
            .map_err(|_| SemanticRefusal::Unavailable)?;
        SemanticBatch::from_tick_report(
            self.producers.native_domain(),
            report,
            Vec::new(),
            now_ns(),
        )
    }

    #[allow(clippy::too_many_arguments)] // Substitute native rows beneath the actual original consumer.
    fn consume_birth(
        &mut self,
        _lane: &mut AttestedSemanticLane,
        offer: &mut BirthOffer,
        absence: Option<CommittedAbsenceBirth>,
        input: &crate::discovery::caller_registry::instance_input::AdmittedInstanceCall,
        binding: &SemanticCallerBinding,
        proof: &JournalDomainProof,
        adapter: &JournalAdapter,
    ) -> Result<RetainedBirthWitness, BirthObservationRefusal> {
        let unmarked = self.native.fail_births
            || absence.is_some()
            || input.s1_facts().function == "C_GetSessionInfo";
        let (row, control, _) = self.native.publisher.publish_stamped(
            if unmarked {
                &["0", "0", "0", "0", "1"]
            } else {
                &["0", "0"]
            },
            if unmarked && self.native.predating_births {
                0
            } else {
                self.attached.generation()
            },
        );
        let mut rows = NativeBirthRows { row, control };
        let mut owned = self.h0.0.borrow_mut();
        let HeldH0 { capture, io, .. } = &mut *owned;
        let candidate = offer.take();
        if let Err(refusal) = capture.validate_birth_even_if_ended(io, &candidate) {
            offer.candidate = Some(candidate);
            offer.absence = absence;
            return Err(refusal);
        }
        let file = candidate.receipt.endpoint().file_slot;
        let result = capture.finish_birth(
            candidate,
            absence.as_ref(),
            input,
            binding,
            self.attached,
            proof,
            adapter,
            &mut rows,
        );
        self.native.birth_outcomes.push((
            file,
            result
                .as_ref()
                .map(|witness| witness.receipt().birth())
                .map_err(|reason| *reason),
        ));
        let witness = result?;
        // A domain may birth again (reseed recovery consumes a fresh
        // witness); production retains every witness, so the harness
        // keeps them all instead of asserting one.
        self.native
            .rows
            .entry(witness.receipt().domain())
            .or_default()
            .push(rows);
        Ok(witness)
    }

    #[allow(clippy::too_many_arguments)] // Preserve the original candidate and the same native subject.
    fn consume_birth_at_q(
        &mut self,
        lane: &mut AttestedSemanticLane,
        offer: &mut BirthOffer,
        absence: Option<CommittedAbsenceBirth>,
        input: &crate::discovery::caller_registry::instance_input::AdmittedInstanceCall,
        binding: &SemanticCallerBinding,
        proof: &JournalDomainProof,
        adapter: &JournalAdapter,
        q: &crate::attach::CollectedFinishQ,
    ) -> Result<RetainedBirthWitness, BirthObservationRefusal> {
        self.validate_finish_q(q)
            .map_err(|_| BirthObservationRefusal::BindingMismatch)?;
        self.consume_birth(lane, offer, absence, input, binding, proof, adapter)
    }

    fn acquire_absence(
        &mut self,
        _lane: &mut AttestedSemanticLane,
        binding: &SemanticCallerBinding,
        slot: u32,
        adapter: &mut JournalAdapter,
    ) -> Result<CommittedAbsenceBirth, BirthObservationRefusal> {
        // The same final-latch preflight the production acquisition
        // runs before any drain, cut or proof read: an ended or busy
        // capture refuses here, never after a fallible read.
        self.h0.0.borrow().capture.absence_acquire_gate()?;
        let before = self
            .drain
            .consumption_cut()
            .map_err(|_| BirthObservationRefusal::StreamCut)?;
        if !before.is_drained() {
            return Err(BirthObservationRefusal::StreamCut);
        }
        let mut held = self.h0.0.borrow_mut();
        let HeldH0 { capture, io, .. } = &mut *held;
        let endpoint = io
            .endpoint(slot)
            .ok_or(BirthObservationRefusal::AttachmentMismatch)?;
        self.native
            .absence_reads
            .push((capture.identity, binding.image(), endpoint.file_slot));
        let maps = io
            .watched
            .iter()
            .enumerate()
            .filter(|(file, _)| !io.absent_files.contains(&(*file as u32)))
            .map(|(file, watched)| {
                let key = watched.object_key();
                let (base, _, _) = io.scan_input(file as u32);
                scopekit_procfs::maps::MapEntry {
                    start: base,
                    end: base + 0x10000,
                    file_offset: 0,
                    permissions: *b"r-xp",
                    device: key.device,
                    inode: key.inode,
                    raw_path: None,
                }
            })
            .collect();
        let target = io.watched[endpoint.file_slot as usize].object_key();
        let dev = libc::makedev(
            target
                .device
                .major
                .try_into()
                .map_err(|_| BirthObservationRefusal::CurrentPartition)?,
            target
                .device
                .minor
                .try_into()
                .map_err(|_| BirthObservationRefusal::CurrentPartition)?,
        );
        let proof = crate::attach::image_query::acquire_test_absence(
            io.script.domain,
            binding.image(),
            endpoint.file_slot,
            CompleteEpochs {
                local: u64::from(io.scan_input(endpoint.file_slot).1),
                global: 0,
                fault: io.script.last_health.fault,
                sticky: io.script.last_health.sticky,
                record_flags: 0,
            },
            maps,
            self.attached.generation(),
            vec![target],
            crate::discovery::instances::MappedFileIdentity {
                dev,
                ino: target.inode,
            },
            |_, _| {
                Ok(crate::discovery::instances::MappedFileIdentity {
                    dev,
                    ino: target.inode,
                })
            },
            capture.router.fence(),
        )
        .map_err(|_| BirthObservationRefusal::CurrentPartition)?;
        let after = self
            .drain
            .consumption_cut()
            .map_err(|_| BirthObservationRefusal::StreamCut)?;
        capture.commit_absence_with(
            io,
            proof,
            before,
            after,
            binding,
            self.attached,
            slot,
            adapter,
            self.producers,
        )
    }

    fn absence_query_storage_bytes(
        &self,
        lane: &AttestedSemanticLane,
        object: crate::discovery::identity::PinnedObjectId,
        target_copy: usize,
    ) -> Option<usize> {
        let held = self.h0.0.borrow();
        if !held
            .io
            .watched
            .iter()
            .any(|target| target.same_object_as(lane.subset().pins(), object))
        {
            return None;
        }
        // acquire_absence passes exactly one original watched key and the
        // actual fixture seals both sides of each retained plan slot.
        crate::attach::image_query::absence_query_storage_bytes(
            1,
            target_copy,
            lane.subset().plan().slots.len().checked_mul(2)?,
        )
    }

    fn with_native<R>(
        &mut self,
        _lane: &mut AttestedSemanticLane,
        witnesses: &crate::inventory_semantics::RetainedJointBirths,
        inspect: impl for<'io> FnOnce(crate::inventory_semantics::JointCommitIo<'io>) -> R,
    ) -> Result<R, SemanticRefusal> {
        if let Some(reason) = std::mem::take(&mut self.native.fail_native_once) {
            return Err(reason);
        }
        let mut owned = self
            .h0
            .0
            .try_borrow_mut()
            .map_err(|_| SemanticRefusal::Unavailable)?;
        let HeldH0 {
            capture, io, stash, ..
        } = &mut *owned;
        let rows = self
            .native
            .rows
            .iter_mut()
            .flat_map(|(domain, rows)| rows.iter_mut().map(|row| (*domain, row)))
            .collect();
        let mut native = HeldCommitNative {
            io,
            rows,
            reads: &self.native.reads,
        };
        let native = RefCell::new(&mut native);
        crate::inventory_semantics::with_joint_commit_io_for_births_test(
            capture,
            stash,
            self.producers,
            self.attached,
            witnesses,
            &native,
            inspect,
        )
    }

    fn with_native_at_q<R>(
        &mut self,
        lane: &mut AttestedSemanticLane,
        witnesses: &crate::inventory_semantics::RetainedJointBirths,
        q: &crate::attach::CollectedFinishQ,
        inspect: impl for<'io> FnOnce(crate::inventory_semantics::JointCommitIo<'io>) -> R,
    ) -> Result<R, SemanticRefusal> {
        self.validate_finish_q(q)?;
        self.with_native(lane, witnesses, inspect)
    }
}

/// Staging probe driver: real collection over a composite scripted
/// drain, failing H0 tick. The machine collects its quantum, then
/// strands at AwaitH0 exactly like a seal awaiting future input strands
/// at Audited: the ring must drain regardless.
struct StageProbeIo {
    drain: crate::events::EventDrain<crate::events::StagedEvents<crate::events::ScriptedRecords>>,
    producers: SessionDrainProducers,
}

impl crate::inventory_semantics::JointMachineIo for StageProbeIo {
    fn producers(&self) -> &SessionDrainProducers {
        &self.producers
    }

    fn stage_events(
        &mut self,
        _lane: &mut AttestedSemanticLane,
        quantum: usize,
        stop: Option<usize>,
    ) -> crate::events::EventsStageOutcome {
        self.drain.source_mut().stage(quantum, stop)
    }

    fn collect_raw(
        &mut self,
        _lane: &mut AttestedSemanticLane,
        adapter: &mut JournalAdapter,
        reserve: &crate::semantics_edge::resources::SemanticResourceReserver,
        capacity: usize,
        work: usize,
    ) -> Result<(RawJointQuantum, Option<crate::events::DispatchPoll>), RawQuantumRefusal> {
        RawJointQuantum::begin_bounded_with_adapter(
            &mut self.drain,
            &publish_object_descriptors(),
            capacity,
            work,
            None,
            &BirthFault,
            &self.producers,
            |bytes| reserve.reserve(bytes),
            adapter,
        )
    }

    fn continue_raw(
        &mut self,
        _lane: &mut AttestedSemanticLane,
        raw: &mut RawJointQuantum,
        adapter: &mut JournalAdapter,
        work: usize,
    ) -> Result<crate::events::DispatchPoll, RawQuantumRefusal> {
        raw.continue_bounded_with_adapter(
            &mut self.drain,
            &publish_object_descriptors(),
            work,
            None,
            &BirthFault,
            &self.producers,
            adapter,
        )
    }

    fn tick_collected(
        &mut self,
        _lane: &mut AttestedSemanticLane,
        _bindings: &[SemanticCallerBinding],
        _raw: &mut RawJointQuantum,
    ) -> Result<SemanticBatch, SemanticRefusal> {
        Err(SemanticRefusal::Unavailable)
    }

    fn prepare_publication(
        &mut self,
        _lane: &mut AttestedSemanticLane,
        _coordinator: &mut InventoryCoordinator<OsProcessSource>,
        _raw: &mut RawJointQuantum,
        _engine_changed: bool,
    ) -> anyhow::Result<()> {
        unreachable!("StageProbeIo strands at AwaitH0, before preparation")
    }

    fn consume_birth(
        &mut self,
        _lane: &mut AttestedSemanticLane,
        _offer: &mut crate::semantic_capture::BirthOffer,
        _absence: Option<crate::semantic_capture::CommittedAbsenceBirth>,
        _input: &crate::discovery::caller_registry::instance_input::AdmittedInstanceCall,
        _binding: &SemanticCallerBinding,
        _proof: &crate::semantics_objects::journal::JournalDomainProof,
        _adapter: &JournalAdapter,
    ) -> Result<crate::semantic_capture::RetainedBirthWitness, crate::attach::BirthObservationRefusal>
    {
        unreachable!("StageProbeIo strands at AwaitH0, before births")
    }

    fn acquire_absence(
        &mut self,
        _lane: &mut AttestedSemanticLane,
        _binding: &SemanticCallerBinding,
        _slot: u32,
        _adapter: &mut JournalAdapter,
    ) -> Result<
        crate::semantic_capture::CommittedAbsenceBirth,
        crate::attach::BirthObservationRefusal,
    > {
        unreachable!("StageProbeIo strands at AwaitH0, before births")
    }

    fn absence_query_storage_bytes(
        &self,
        _lane: &AttestedSemanticLane,
        _object: crate::discovery::identity::PinnedObjectId,
        _target_copy: usize,
    ) -> Option<usize> {
        unreachable!("StageProbeIo strands at AwaitH0, before births")
    }

    fn with_native<R>(
        &mut self,
        _lane: &mut AttestedSemanticLane,
        _witnesses: &crate::inventory_semantics::RetainedJointBirths,
        _inspect: impl for<'io> FnOnce(crate::inventory_semantics::JointCommitIo<'io>) -> R,
    ) -> Result<R, SemanticRefusal> {
        unreachable!("StageProbeIo strands at AwaitH0, before native reads")
    }
}

/// Known-good ordinary CALL bytes in the MachineScene push_quiet shape.
fn stage_probe_push(scene: &mut JointScene, count: usize) -> Vec<Vec<u8>> {
    let mut out = Vec::with_capacity(count);
    for _ in 0..count {
        let mut held = scene.real.h0.0.borrow_mut();
        held.io
            .enqueue(std::process::id(), 0, "C_GetSessionInfo", 0, 0);
        let mut record = held.io.script.records.pop_back().unwrap();
        record.base.event.pid_tgid |= record.base.event.pid_tgid >> 32;
        record.base.event.duration_ns = 1;
        record.base.event.target_function = p11scope_ebpf_common::FUNCTION_NONE;
        out.push(crate::events::record_bytes(&record.base));
    }
    out
}

fn stage_probe_service(
    fixture: &mut MachineScene,
    io: &mut StageProbeIo,
) -> Result<crate::inventory_semantics::JointServiceProgress, SemanticRefusal> {
    let mut budget = crate::inventory_semantics::JointWorkBudget {
        remaining_actions: 1024,
        deadline: Instant::now() + Duration::from_secs(60),
    };
    fixture.machine.service_with_io(
        &mut fixture.scene.real.lane,
        &mut fixture.scene.real.scene.coordinator,
        io,
        crate::inventory_semantics::JointServiceMode::Running,
        &mut budget,
    )
}
