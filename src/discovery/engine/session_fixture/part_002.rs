
impl EngineSession for ScriptedSession {
    #[cfg(feature = "h6-reexec-diagnostic")]
    fn reexec_diagnostic(&self) -> Option<crate::attach::reexec_diagnostic::Diagnostic> {
        self.reexec_diagnostic.clone()
    }
    fn static_probes_process_wide(&self) -> bool {
        self.probes_process_wide
    }
    fn has_slot_link(&self, slot: u32) -> bool {
        self.scripted_links.contains(&slot)
            || self
                .global_retirement
                .as_ref()
                .is_some_and(|state| state.borrow().has_slot_link(slot))
            || self
                .pid_continuity
                .as_ref()
                .is_some_and(|state| state.borrow().has_slot_link(slot))
    }
    fn attach_mono_ns(&self) -> Option<u64> {
        self.scripted_beginning
    }
    fn last_point_of(&self, _: PinnedObjectId) -> Option<u64> {
        self.scripted_stamps.values().copied().max()
    }
    fn slot_attached_at(&self, slot: u32) -> Option<u64> {
        self.scripted_stamps.get(&slot).copied()
    }
    fn revival_detached(&self, retired: &BTreeSet<usize>) -> BTreeSet<u32> {
        self.scripted_revival_detached
            .iter()
            .copied()
            .filter(|slot| retired.contains(&(*slot as usize)))
            .collect()
    }
    fn old_hooks(&self, slots: &BTreeSet<u32>, objects: &BTreeSet<PinnedObjectId>) -> OldHooks {
        let detached = self.detached_slot_indices.concat();
        let mut links = self.dynamic_export_links.clone();
        links.retain(|link| objects.contains(&link.1));
        if self.detached_hooks_linger || slots.iter().any(|slot| !detached.contains(slot)) {
            OldHooks::Function
        } else if links.is_empty() {
            OldHooks::Off
        } else {
            OldHooks::Loader(links.iter().map(|link| link.0).collect())
        }
    }
    fn revival_finalized(&self, slot: u32) -> bool {
        self.scripted_revival_finalized.contains(&slot)
    }
    fn physical_gap_summary(&self) -> crate::attach::PhysicalGapSummary {
        self.pid_continuity
            .as_ref()
            .map(|state| state.borrow().gap_summary())
            .unwrap_or_default()
    }
    fn collected_retirement_is_physical(&self) -> bool {
        !self.logical_retirement.get()
    }
    fn prepare_ended_pid_retirement(
        &self,
        view: &ProcessView,
        slots: &[plan::Slot],
    ) -> Option<crate::attach::EndedPidRetirement> {
        self.pid_continuity
            .as_ref()?
            .borrow()
            .prepare_ended_pid_retirement(view, slots)
    }
    fn mutation_stopped(&self) -> bool {
        self.pid_continuity
            .as_ref()
            .is_some_and(|state| !self.detach_failures.is_empty() || state.borrow().stopped())
    }
    fn instance_hooks_refused(&self) -> bool {
        !self.instance_hooks_live.get()
    }
    fn bind_exec(
        &self,
        view: &ProcessView,
        serial: u64,
        record: &DiscoveryRecord,
    ) -> Option<crate::attach::ExecBinding> {
        if self.mutation_stopped() {
            return None;
        }
        self.pid_continuity
            .as_ref()?
            .borrow()
            .bind(view, serial, record)
    }
    fn prepare_preservation(
        &mut self,
        binding: &crate::attach::ExecBinding,
        view: &ProcessView,
        serial: u64,
        slots: &[plan::Slot],
        ordinary: &[plan::Slot],
        objects: &PinnedObjects,
    ) -> Option<crate::attach::PreservationReceipt> {
        if self.mutation_stopped() {
            return None;
        }
        self.pid_continuity
            .as_mut()?
            .borrow_mut()
            .prepare(binding, view, serial, slots, ordinary, objects)
    }
    fn validate_preservation(
        &mut self,
        receipt: &crate::attach::PreservationReceipt,
        binding: &crate::attach::ExecBinding,
        view: &ProcessView,
        serial: u64,
        objects: &PinnedObjects,
    ) -> bool {
        if self.mutation_stopped() {
            return false;
        }
        self.pid_continuity.as_mut().is_some_and(|state| {
            state
                .borrow_mut()
                .validate(receipt, binding, view, serial, objects)
        })
    }
    fn capture_policy(&self) -> CapturePolicy {
        self.capture_policy.unwrap_or(CapturePolicy::Allowlisted)
    }

    fn prepare_completed_rearm(
        &mut self,
        binding: &crate::attach::ExecBinding,
        view: &ProcessView,
        serial: u64,
        slots: &[plan::Slot],
        ordinary: &[plan::Slot],
        objects: &PinnedObjects,
    ) -> Option<crate::attach::CompletedRearmReceipt> {
        if self.mutation_stopped() {
            return None;
        }
        self.pid_continuity
            .as_mut()?
            .borrow_mut()
            .prepare_completed_rearm(binding, view, serial, slots, ordinary, objects)
    }

    fn validate_completed_rearm(
        &mut self,
        receipt: &crate::attach::CompletedRearmReceipt,
        binding: &crate::attach::ExecBinding,
        view: &ProcessView,
        serial: u64,
        objects: &PinnedObjects,
    ) -> bool {
        if self.mutation_stopped() {
            return false;
        }
        self.pid_continuity.as_mut().is_some_and(|state| {
            state
                .borrow_mut()
                .validate_completed_rearm(receipt, binding, view, serial, objects)
        })
    }

    fn discovery_dequeue(&mut self) -> Result<Option<crate::events::DiscoveryItem>> {
        if let Some(item) = self.staged.pop_front() {
            return Ok(Some(item));
        }
        let next = self.dequeues.pop_front().unwrap_or(Ok(None));
        match next {
            Ok(Some(_)) => self.consumed += 1,
            Ok(None) => self.drained_at = Some(self.consumed),
            Err(_) => {}
        }
        next
    }

    fn discovery_ring_state(&self) -> Option<crate::attach::DiscoveryRingState> {
        (!self.discovery_consumer_absent).then_some(crate::attach::DiscoveryRingState {
            consumed: self.consumed,
            drained_at: self.drained_at,
            staged: self.staged.len(),
        })
    }

    fn stage_discovery(
        &mut self,
        quantum: usize,
        engine_held: usize,
    ) -> Result<crate::attach::DiscoveryStageOutcome> {
        self.stage_calls += 1;
        self.call_order.push("stage");
        if self.failing_stage_calls.contains(&self.stage_calls) {
            bail!("scripted ring error");
        }
        let shared_cap = crate::attach::DiscoveryStage::CAPACITY.saturating_sub(engine_held);
        let mut staged = 0;
        let mut capacity_blocked = false;
        while staged < quantum && self.staged.len() < shared_cap {
            match self.dequeues.pop_front() {
                Some(Ok(Some(item))) => {
                    self.consumed += 1;
                    self.staged.push_back(item);
                    staged += 1;
                }
                Some(outcome) => {
                    self.dequeues.push_front(outcome);
                    break;
                }
                None => break,
            }
        }
        if staged < quantum && self.staged.len() >= shared_cap {
            capacity_blocked = true;
        }
        Ok(crate::attach::DiscoveryStageOutcome {
            staged,
            capacity_blocked,
        })
    }

    fn staged_discovery_len(&self) -> usize {
        self.staged.len()
    }

    fn collect_discovery_to_position(
        &mut self,
        stop: usize,
        quantum: usize,
    ) -> Result<(Vec<DiscoveryRecord>, u64, bool, bool)> {
        self.collected_to.push(stop);
        // The script is the Q-bounded content: staged items first
        // (ring order, like the session FIFO), then scripted
        // dequeues, up to one quantum. The scripted Q never moves,
        // so post-Q never fires; backlog reports scripted items
        // past the quantum exactly.
        if quantum == 0 {
            return Ok((Vec::new(), 0, false, true));
        }
        let mut records = Vec::new();
        let mut malformed = 0u64;
        for _ in 0..quantum {
            match EngineSession::discovery_dequeue(self)? {
                Some(crate::events::DiscoveryItem::Record(record)) => records.push(record),
                Some(crate::events::DiscoveryItem::Malformed) => {
                    malformed = malformed.saturating_add(1);
                }
                None => return Ok((records, malformed, false, false)),
            }
        }
        let backlog = !self.staged.is_empty()
            || matches!(self.dequeues.front(), Some(Ok(Some(_))) | Some(Err(_)));
        Ok((records, malformed, false, backlog))
    }

    fn prepare_collected_static_retirement(
        &mut self,
        q: Option<&CollectedFinishQ>,
        input: &mut Option<RetainedRetirementInput>,
        reserve: &SemanticResourceReserver,
        work: usize,
    ) -> Result<RetirementProgress> {
        anyhow::ensure!(q.is_none(), "scripted leaf refuses a production Q");
        if self.fail_collected_prepare.get() {
            bail!("scripted collected prepare refused");
        }
        let Some(fixture) = self.global_retirement.as_ref() else {
            bail!("scripted leaf has no collected carrier");
        };
        fixture.borrow_mut().collected_prepare(input, reserve, work)
    }

    fn begin_collected_static_retirement(
        &mut self,
        q: Option<&CollectedFinishQ>,
        ticket: &CollectedRetirementTicket,
        work: usize,
    ) -> Result<RetirementProgress> {
        anyhow::ensure!(q.is_none(), "scripted leaf refuses a production Q");
        if self.fail_collected_begin.get() {
            bail!("scripted collected begin refused");
        }
        let Some(fixture) = self.global_retirement.as_ref() else {
            bail!("scripted leaf has no collected carrier");
        };
        fixture.borrow_mut().collected_begin(ticket, work)
    }

    fn poll_collected_static_retirement(
        &mut self,
        q: Option<&CollectedFinishQ>,
        ticket: &CollectedRetirementTicket,
        work: usize,
    ) -> Result<RetirementProgress> {
        anyhow::ensure!(q.is_none(), "scripted leaf refuses a production Q");
        let Some(fixture) = self.global_retirement.as_ref() else {
            bail!("scripted leaf has no collected carrier");
        };
        fixture.borrow_mut().collected_poll(ticket, work)
    }

    fn cancel_collected_static_retirement(
        &mut self,
        input: Option<&RetainedRetirementInput>,
        ticket: Option<&CollectedRetirementTicket>,
        work: usize,
    ) -> Result<RetirementProgress> {
        let Some(fixture) = self.global_retirement.as_ref() else {
            bail!("scripted leaf has no collected carrier");
        };
        fixture.borrow_mut().collected_cancel(input, ticket, work)
    }

    fn defer_collected_partial_groups(
        &mut self,
        q: Option<&CollectedFinishQ>,
        input: &mut Option<RetainedRetirementInput>,
        reserve: &SemanticResourceReserver,
        work: usize,
    ) -> Result<DeferralProgress> {
        anyhow::ensure!(q.is_none(), "scripted leaf refuses a production Q");
        let Some(fixture) = self.global_retirement.as_ref() else {
            bail!("scripted leaf has no collected carrier");
        };
        fixture.borrow_mut().collected_defer(input, reserve, work)
    }

    fn counter_snapshot(&self) -> Result<CounterSnapshot> {
        self.counter_reads
            .set(self.counter_reads.get().saturating_add(1));
        if self
            .counter_script
            .borrow_mut()
            .pop_front()
            .unwrap_or(false)
        {
            bail!("scripted producer counter read failed");
        }
        Ok(self.counters)
    }

    fn read_selection_table(
        &mut self,
        view: &ProcessView,
        address: u64,
        layout: LinuxLayout,
        budget: &mut CaptureWorkBudget,
    ) -> std::result::Result<(MapEntry, ScannedTable), ()> {
        self.selection_table_read.take().map_or_else(
            || Engine::read_selection_table(view, address, layout, budget),
            Ok,
        )
    }

    fn detach_failures(&self) -> &[String] {
        &self.detach_failures
    }

    fn changed_files(
        &self,
        hooked: BTreeSet<PinnedObjectId>,
        objects: &PinnedObjects,
    ) -> BTreeSet<PinnedObjectId> {
        if !hooked.is_empty()
            && let Some(before) = &mut *self.before_file_check.borrow_mut()
        {
            before();
        }
        // Most fixture pins are invented and match no file.
        if !self.preflight_checks_pins {
            return BTreeSet::new();
        }
        objects.changed_among(hooked).unwrap_or_default()
    }

    fn preflight_targets(&self, targets: &[plan::Slot], objects: &PinnedObjects) -> Result<()> {
        #[cfg(feature = "h6-reexec-diagnostic")]
        self.diagnostic_at_preflight.set(
            self.reexec_diagnostic
                .as_ref()
                .and_then(crate::attach::reexec_diagnostic::Diagnostic::last_record),
        );
        self.preflight_targets.borrow_mut().push(
            targets
                .iter()
                .map(|slot| (slot.index, slot.object, slot.file_offset))
                .collect(),
        );
        if let Some(Some(pid)) = self.preflight_losses.borrow_mut().pop_front() {
            kill_and_reap(pid);
        }
        if let Some(continuity) = &self.pid_continuity {
            continuity.borrow_mut().at_preflight();
        }
        let refused = self
            .preflight_refusals
            .borrow_mut()
            .pop_front()
            .unwrap_or(self.refuse_preflight);
        attachment_admission(&self.detach_failures, !targets.is_empty())?;
        if refused {
            bail!("scripted target preflight refused the candidate");
        }
        if self.preflight_checks_pins {
            crate::attach::preflight_pinned_identity(targets, objects)?;
        }
        Ok(())
    }

    fn attach_targets(
        &mut self,
        slots: &[plan::Slot],
        objects: &PinnedObjects,
        ended: &BTreeSet<plan::AttachKey>,
    ) -> Result<TargetAttachResult> {
        // Mirror production (packet 6.13, R2-D1-7): ended-watch targets
        // skip, and the skip is recorded for the test to assert.
        let filtered: Vec<plan::Slot>;
        let slots: &[plan::Slot] = if ended.is_empty() {
            slots
        } else {
            filtered = slots
                .iter()
                .filter(|slot| {
                    let skip = ended.contains(&plan::AttachKey::of(slot));
                    if skip {
                        self.skipped_ended.push(slot.index);
                    }
                    !skip
                })
                .cloned()
                .collect();
            &filtered
        };
        if !slots.is_empty()
            && self
                .global_retirement
                .as_ref()
                .is_some_and(|state| state.borrow().blocking())
        {
            bail!("actual global retirement quarantine blocks attachment");
        }
        attachment_admission(&self.detach_failures, !slots.is_empty())?;
        self.attached_slots.push(slots.len());
        self.attached_requests.push(
            slots
                .iter()
                .map(|slot| (slot.index, slot.object, slot.file_offset))
                .collect(),
        );
        let physical = self
            .pid_continuity
            .as_mut()
            .map(|continuity| continuity.borrow_mut().attach(slots, objects));
        for pid in std::mem::take(&mut self.kill_on_attach) {
            kill_and_reap(pid);
        }
        if let Some(physical) = physical {
            return physical;
        }
        let mut completed = Vec::new();
        if let Some(stamp) = self.stamp_attached_slots {
            for slot in slots
                .iter()
                .filter(|slot| !self.fail_target_slots.contains(&slot.index))
            {
                self.scripted_stamps.entry(slot.index).or_insert(stamp);
                self.scripted_links.insert(slot.index);
                completed.push((slot.index, Some(stamp)));
            }
        }
        Ok((
            slots
                .iter()
                .filter(|slot| self.fail_target_slots.contains(&slot.index))
                .map(|slot| slot.index)
                .collect(),
            completed,
        ))
    }

    fn attach_exhausted_slots(&self) -> BTreeSet<u32> {
        self.exhaust_target_slots.clone()
    }

    fn stage_counter_growth(
        &mut self,
        plan: &mut plan::AttachPlan,
        objects: &PinnedObjects,
        reserve: &SemanticResourceReserver,
    ) -> BankPublication {
        let _ = (objects, reserve);
        self.staged_counter_calls.push(plan.slots.len());
        let publication =
            self.counter_stage_script
                .pop_front()
                .unwrap_or(BankPublication::Refused(BankRefusal::Shape(
                    BankShapeCause::StagedWithoutBanks,
                )));
        // Mirror real staging: publication consumes the scripted
        // extent; refusals leave the plan untouched.
        if let BankPublication::Published { extent, .. } = publication {
            let _ = plan.consume_counter_extent(extent.first, extent.end);
        }
        publication
    }

    fn last_counter_stage_check(&self) -> Option<&'static str> {
        self.scripted_last_check
    }

    fn replace_targets(
        &mut self,
        plan: &mut plan::AttachPlan,
        slots: &[plan::Slot],
        objects: &PinnedObjects,
    ) -> Result<ReplacementOutcome> {
        self.replaced_slot_indices
            .push(slots.iter().map(|slot| slot.index).collect());
        attachment_admission(&self.detach_failures, !slots.is_empty())?;
        if self.replacement_error_script.pop_front().unwrap_or(false) {
            for slot in slots {
                plan.deactivate(slot.index);
            }
            self.detach_failures
                .push("scripted replacement failed after a detach failure".into());
            bail!("scripted replacement attach failed");
        }
        if self.replacement_detach_script.pop_front().unwrap_or(false) {
            for slot in slots {
                plan.deactivate(slot.index);
            }
            self.detach_failures
                .push("scripted replacement detach failed".into());
            return Ok(ReplacementOutcome {
                completed: Vec::new(),
                failed_detach: true,
                rebuild: DetachOutcome::default(),
            });
        }
        if let Some(continuity) = &mut self.pid_continuity {
            let attached = continuity.borrow_mut().attach(slots, objects);
            let (failed, completed) = match attached {
                Ok(outcome) => outcome,
                Err(error) => {
                    for slot in slots {
                        plan.deactivate(slot.index);
                    }
                    return Err(error);
                }
            };
            let failed_slots: Vec<_> = slots
                .iter()
                .filter(|slot| failed.contains(&slot.index))
                .cloned()
                .collect();
            let rebuild = continuity.borrow_mut().detach(&failed_slots);
            for slot in failed_slots {
                plan.deactivate(slot.index);
            }
            return Ok(ReplacementOutcome {
                completed,
                rebuild,
                failed_detach: false,
            });
        }
        Ok(ReplacementOutcome::default())
    }

    fn detach_slots(&mut self, slots: &[plan::Slot]) -> Result<DetachOutcome> {
        self.detach_slots_with_ended(slots, None)
    }
    fn begin_global_static_retirement(
        &mut self,
        slots: &[plan::Slot],
    ) -> Result<Option<RetirementTicket>> {
        self.global_retirement
            .as_ref()
            .map_or(Ok(None), |state| state.borrow_mut().begin(slots))
    }
    fn global_retirement_blocking(&self) -> bool {
        self.global_retirement
            .as_ref()
            .is_some_and(|state| state.borrow().blocking())
    }
    fn poll_global_retirement(&mut self, ticket: &RetirementTicket) -> RetirementPoll {
        self.global_retirement
            .as_ref()
            .map_or(RetirementPoll::Refused, |state| {
                state.borrow_mut().poll(ticket)
            })
    }

    fn detach_failed_slots(&mut self, slots: &[plan::Slot]) -> Result<DetachOutcome> {
        self.failed_cleanup_slot_indices
            .push(slots.iter().map(|slot| slot.index).collect());
        self.detach_slots_with_ended(slots, None)
    }

    fn detach_ended_pid_slots(
        &mut self,
        slots: &[plan::Slot],
        owner: &ProcessView,
        proof: &crate::attach::EndedPidRetirement,
    ) -> Result<DetachOutcome> {
        self.detach_slots_with_ended(slots, Some((owner, proof)))
    }

    fn has_dynamic_loader(
        &self,
        context: LoaderContextId,
        object: PinnedObjectId,
        file_offset: u64,
        cookie: u64,
    ) -> bool {
        if let Some(before_query) = self.before_dynamic_loader_query.borrow_mut().take() {
            before_query();
        }
        self.dynamic_loader_links
            .contains(&(context, object, file_offset, cookie))
    }

    fn has_dynamic_export(
        &self,
        context: LoaderContextId,
        target: (PinnedObjectId, u64),
        cookie: u64,
        abi: HookAbi,
    ) -> bool {
        self.dynamic_export_links
            .contains(&(context, target.0, target.1, cookie, abi))
    }

    fn attach_dynamic_export(
        &mut self,
        context: LoaderContextId,
        pid: u32,
        target: (PinnedObjectId, u64),
        cookie: u64,
        abi: HookAbi,
        _: &PinnedObjects,
    ) -> Result<(bool, Option<u64>)> {
        if self.has_dynamic_export(context, target, cookie, abi) {
            return Ok((false, None));
        }
        if self.fail_dynamic_attach_pids.contains(&pid) {
            bail!("scripted dynamic export attach failed");
        }
        attachment_admission(&self.detach_failures, true)?;
        self.dynamic_export_links
            .push((context, target.0, target.1, cookie, abi));
        self.call_order.push("export");
        self.dynamic_attach_calls.push(DynamicExportIdentity {
            object: target.0,
            file_offset: target.1,
            cookie,
            abi,
        });
        if self.kill_on_dynamic_attach.take().is_some() {
            kill_and_reap(pid);
        }
        Ok((self.dynamic_attach_reports_added, None))
    }

    fn attach_dynamic_loader(
        &mut self,
        context: LoaderContextId,
        _: u32,
        object: PinnedObjectId,
        file_offset: u64,
        cookie: u64,
        _: &PinnedObjects,
    ) -> std::result::Result<bool, DynamicLoaderAttachFailure> {
        let identity = (context, object, file_offset, cookie);
        if self.dynamic_loader_links.contains(&identity) {
            return Ok(false);
        }
        if let Some(before_attach) = self.before_dynamic_loader_attach.take() {
            before_attach();
        }
        attachment_admission(&self.detach_failures, true)
            .map_err(DynamicLoaderAttachFailure::Registry)?;
        if self.refuse_dynamic_loader {
            return Err(DynamicLoaderAttachFailure::KernelUnavailable(
                anyhow::anyhow!("scripted refusal"),
            ));
        }
        self.dynamic_loader_links.push(identity);
        self.dynamic_loader_attach_calls += 1;
        self.call_order.push("loader");
        if let Some(pid) = self.kill_on_dynamic_loader_attach.take() {
            kill_and_reap(pid);
        }
        Ok(self.dynamic_loader_reports_added)
    }

    fn detach_dynamic_context(
        &mut self,
        context: LoaderContextId,
    ) -> (Vec<DynamicExportIdentity>, bool) {
        self.detached.push(context);
        if let Some(mut program) = self.ends_during_detach.take() {
            program.kill().expect("end the scripted program");
            program.wait().expect("reap the scripted program");
        }
        self.dynamic_export_links
            .retain(|identity| identity.0 != context);
        self.dynamic_loader_links
            .retain(|identity| identity.0 != context);
        if self.detach_failed {
            self.detach_failures
                .push("scripted dynamic detach failed".into());
        }
        (self.detach_exports.clone(), self.detach_failed)
    }

    fn pause_filter_token(&self, _: u32) -> Result<u64> {
        anyhow::bail!("a scripted session has no PID filter")
    }

    fn take_pause_cell(&mut self) -> Result<crate::discovery::pause::PauseCell> {
        Ok(Default::default())
    }

    fn hooks_quiet(&self) -> Option<crate::attach::HooksQuiet> {
        None
    }
}
