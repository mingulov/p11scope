//! SPDX-License-Identifier: GPL-3.0-or-later
//! SPDX-FileCopyrightText: 2026 Denis Mingulov
//! split-from: src/discovery/engine/retire.rs

use super::*;

/// Exactly the `Session` surface the discovery/pause path already uses. It
/// exists so the Engine/coordinator lifecycle can be driven without loading a
/// BPF object; `Session` is the only production implementation and every method
/// is a plain delegation to the existing inherent one.
pub(crate) trait EngineSession {
    #[cfg(feature = "h6-reexec-diagnostic")]
    fn reexec_diagnostic(&self) -> Option<crate::attach::reexec_diagnostic::Diagnostic> {
        None
    }
    fn has_slot_link(&self, _: u32) -> bool {
        false
    }
    /// Retired slots whose probes are provably gone: the Multi backend,
    /// no owned link covers them, no retained static target or group
    /// deferral names them, and no native retirement is pending or
    /// uncertain. Fail-closed default: unknown sessions detach nothing.
    fn revival_detached(&self, _: &BTreeSet<usize>) -> BTreeSet<u32> {
        BTreeSet::new()
    }
    /// Whether a detached slot's counts are final and nothing is in
    /// flight: its STATS entered equals returned on every CPU and no
    /// START or OBJECT_START row names it. Fail-closed default.
    fn revival_finalized(&self, _: u32) -> bool {
        false
    }
    /// When the session had the hooks of everything that was there at the start.
    fn attach_mono_ns(&self) -> Option<u64> {
        None
    }
    /// The last first attach of a function of this file, also when its hooks
    /// are gone since.
    fn last_point_of(&self, _: PinnedObjectId) -> Option<u64> {
        None
    }
    /// The session's retained attach-complete instant for one slot, if it
    /// ever attached (packet 6.13, R2-D1-5). Scripted sessions override.
    fn slot_attached_at(&self, _: u32) -> Option<u64> {
        None
    }
    /// The session's first attach (begin instant, completion stamp) for
    /// one attach point over every slot that ever held it.
    fn key_first_attach(&self, _: plan::AttachKey) -> Option<(Option<u64>, u64)> {
        None
    }
    fn physical_gap_summary(&self) -> crate::attach::PhysicalGapSummary {
        crate::attach::PhysicalGapSummary::default()
    }
    fn prepare_ended_pid_retirement(
        &self,
        _: &ProcessView,
        _: &[plan::Slot],
    ) -> Option<crate::attach::EndedPidRetirement> {
        None
    }
    fn mutation_stopped(&self) -> bool {
        false
    }
    /// 6.14 Option A: whether the session's instance-continuity hooks
    /// are refused (or were never wanted), so an empty exit summary is
    /// `unknown`, never a watched-provider negative. Fail-closed
    /// default: sessions that cannot prove live hooks classify every
    /// kind-7 summary as hooks-refused unknown.
    fn instance_hooks_refused(&self) -> bool {
        true
    }
    /// Whether the session's static probes fire for every process in
    /// scope, rather than being bound to one pid's task. Fail-closed
    /// default: unknown sessions are treated as pid-bound.
    fn static_probes_process_wide(&self) -> bool {
        false
    }
    fn bind_exec(
        &self,
        _: &ProcessView,
        _: u64,
        _: &DiscoveryRecord,
    ) -> Option<crate::attach::ExecBinding> {
        None
    }
    fn prepare_preservation(
        &mut self,
        _: &crate::attach::ExecBinding,
        _: &ProcessView,
        _: u64,
        _: &[plan::Slot],
        _: &[plan::Slot],
        _: &PinnedObjects,
    ) -> Option<crate::attach::PreservationReceipt> {
        None
    }
    fn validate_preservation(
        &mut self,
        _: &crate::attach::PreservationReceipt,
        _: &crate::attach::ExecBinding,
        _: &ProcessView,
        _: u64,
        _: &PinnedObjects,
    ) -> bool {
        false
    }
    fn prepare_completed_rearm(
        &mut self,
        _: &crate::attach::ExecBinding,
        _: &ProcessView,
        _: u64,
        _: &[plan::Slot],
        _: &[plan::Slot],
        _: &PinnedObjects,
    ) -> Option<crate::attach::CompletedRearmReceipt> {
        None
    }
    fn validate_completed_rearm(
        &mut self,
        _: &crate::attach::CompletedRearmReceipt,
        _: &crate::attach::ExecBinding,
        _: &ProcessView,
        _: u64,
        _: &PinnedObjects,
    ) -> bool {
        false
    }
    fn capture_policy(&self) -> CapturePolicy;
    fn discovery_dequeue(&mut self) -> Result<Option<crate::events::DiscoveryItem>>;
    /// How far the session has read the DISCOVERY ring; `None` if it never
    /// read it. Every session states it, so there is no default.
    fn discovery_ring_state(&self) -> Option<crate::attach::DiscoveryRingState>;
    /// Moves up to `quantum` DISCOVERY items off the kernel ring into the
    /// session's FIFO without applying any (RB-2), without letting staged
    /// plus `engine_held` exceed the shared 4,096-item allowance.
    /// `discovery_dequeue` serves that FIFO first, so ring order is kept.
    fn stage_discovery(
        &mut self,
        quantum: usize,
        engine_held: usize,
    ) -> Result<crate::attach::DiscoveryStageOutcome>;
    /// DISCOVERY items currently held in the session FIFO: staged items
    /// hold shared-allowance credits until a dequeue transfers them.
    fn staged_discovery_len(&self) -> usize;
    /// One DISCOVERY quantum bounded by the Q `stop` position: the
    /// collected records, the malformed count, and the
    /// `(post_q_record, backlog)` contract of the bounded drains.
    fn collect_discovery_to_position(
        &mut self,
        stop: usize,
        quantum: usize,
    ) -> Result<(Vec<DiscoveryRecord>, u64, bool, bool)>;

    /// Only the actual Session implementation can expose its original
    /// Q-bounded drain here. Other native leaves refuse by default.
    fn collect_collected_finish_discovery(
        &mut self,
        _q: &crate::attach::CollectedFinishQ,
        _quantum: usize,
    ) -> Result<(Vec<DiscoveryRecord>, u64, bool, bool)> {
        bail!("this native leaf has no original Q-bounded discovery drain")
    }
    fn prepare_collected_static_retirement(
        &mut self,
        _q: Option<&CollectedFinishQ>,
        _input: &mut Option<RetainedRetirementInput>,
        _reserve: &SemanticResourceReserver,
        _work: usize,
    ) -> Result<RetirementProgress> {
        bail!("this native leaf has no collected carrier")
    }
    fn begin_collected_static_retirement(
        &mut self,
        _q: Option<&CollectedFinishQ>,
        _ticket: &CollectedRetirementTicket,
        _work: usize,
    ) -> Result<RetirementProgress> {
        bail!("this native leaf has no collected carrier")
    }
    fn poll_collected_static_retirement(
        &mut self,
        _q: Option<&CollectedFinishQ>,
        _ticket: &CollectedRetirementTicket,
        _work: usize,
    ) -> Result<RetirementProgress> {
        bail!("this native leaf has no collected carrier")
    }
    fn cancel_collected_static_retirement(
        &mut self,
        _input: Option<&RetainedRetirementInput>,
        _ticket: Option<&CollectedRetirementTicket>,
        _work: usize,
    ) -> Result<RetirementProgress> {
        bail!("this native leaf has no collected carrier")
    }
    fn defer_collected_partial_groups(
        &mut self,
        _q: Option<&CollectedFinishQ>,
        _input: &mut Option<RetainedRetirementInput>,
        _reserve: &SemanticResourceReserver,
        _work: usize,
    ) -> Result<DeferralProgress> {
        bail!("this native leaf has no collected carrier")
    }
    // T3's carrier predicate; consumed by T4b (G24).
    fn collected_retirement_is_physical(&self) -> bool {
        true
    }
    fn counter_snapshot(&self) -> Result<CounterSnapshot>;
    fn read_selection_table(
        &mut self,
        view: &ProcessView,
        address: u64,
        layout: LinuxLayout,
        budget: &mut CaptureWorkBudget,
    ) -> std::result::Result<(MapEntry, ScannedTable), ()>;
    fn detach_failures(&self) -> &[String];
    fn preflight_targets(&self, targets: &[plan::Slot], objects: &PinnedObjects) -> Result<()>;
    /// The hooks left in the old bytes of a rewritten file.
    fn old_hooks(&self, _: &BTreeSet<u32>, _: &BTreeSet<PinnedObjectId>) -> OldHooks {
        OldHooks::Function
    }
    /// The files the preflight would refuse because they changed since their
    /// pin was made. One that cannot be read is left to the preflight.
    fn changed_files(
        &self,
        hooked: BTreeSet<PinnedObjectId>,
        objects: &PinnedObjects,
    ) -> BTreeSet<PinnedObjectId> {
        objects.changed_among(hooked).unwrap_or_default()
    }
    fn attach_targets(
        &mut self,
        targets: &[plan::Slot],
        objects: &PinnedObjects,
        ended: &BTreeSet<plan::AttachKey>,
    ) -> Result<TargetAttachResult>;
    /// Slots the latest `attach_targets` call left unfinished by fd
    /// exhaustion (fix6 A3), overwritten per call: the engine withholds
    /// exactly these for a next-tick retry instead of deactivating them.
    /// Fail-closed default: sessions that cannot report exhaustion keep
    /// today's deactivate-every-failure behavior.
    fn attach_exhausted_slots(&self) -> BTreeSet<u32> {
        BTreeSet::new()
    }
    /// Counter growth staging for this candidate plan. Sessions without
    /// banks refuse; scripted sessions record and replay.
    fn stage_counter_growth(
        &mut self,
        plan: &mut plan::AttachPlan,
        objects: &PinnedObjects,
        reserve: &SemanticResourceReserver,
    ) -> BankPublication {
        let _ = (plan, objects, reserve);
        BankPublication::Refused(BankRefusal::Shape(BankShapeCause::StagedWithoutBanks))
    }
    /// Check name for the last counter staging call when it refused a bare
    /// `Topology`, `None` otherwise. Real sessions report the recorded
    /// check; scripted sessions report their scripted name.
    fn last_counter_stage_check(&self) -> Option<&'static str> {
        None
    }
    fn replace_targets(
        &mut self,
        plan: &mut plan::AttachPlan,
        replace: &[plan::Slot],
        objects: &PinnedObjects,
    ) -> Result<ReplacementOutcome>;
    fn detach_slots(&mut self, slots: &[plan::Slot]) -> Result<DetachOutcome>;
    fn begin_global_static_retirement(
        &mut self,
        _: &[plan::Slot],
    ) -> Result<Option<RetirementTicket>> {
        Ok(None)
    }
    /// Whether a global native retirement is already pending or
    /// uncertain. Fail-closed default: sessions without a retirement
    /// worker keep the ordinary async global path.
    fn global_retirement_blocking(&self) -> bool {
        true
    }
    fn poll_global_retirement(&mut self, _: &RetirementTicket) -> RetirementPoll {
        RetirementPoll::Refused
    }
    fn detach_failed_slots(&mut self, slots: &[plan::Slot]) -> Result<DetachOutcome> {
        self.detach_slots(slots)
    }
    fn detach_ended_pid_slots(
        &mut self,
        slots: &[plan::Slot],
        _: &ProcessView,
        _: &crate::attach::EndedPidRetirement,
    ) -> Result<DetachOutcome> {
        self.detach_slots(slots)
    }
    fn has_dynamic_loader(
        &self,
        context: LoaderContextId,
        object: PinnedObjectId,
        file_offset: u64,
        cookie: u64,
    ) -> bool;
    fn has_dynamic_export(
        &self,
        context: LoaderContextId,
        target: (PinnedObjectId, u64),
        cookie: u64,
        abi: HookAbi,
    ) -> bool;
    /// The receipt of the attach commit that just installed `plan` or
    /// attached `exports`: exactly the hooks attached now. Only a session
    /// makes one, from the links it holds.
    #[cfg(not(test))]
    fn apply_receipt(
        &self,
        plan: &plan::AttachPlan,
        exports: &[(LoaderContextId, DynamicExportIdentity)],
    ) -> crate::attach::ApplyReceipt;
    /// Scripted sessions hold no slot links; the committed plan stands in.
    #[cfg(test)]
    fn apply_receipt(
        &self,
        plan: &plan::AttachPlan,
        exports: &[(LoaderContextId, DynamicExportIdentity)],
    ) -> crate::attach::ApplyReceipt {
        crate::attach::ApplyReceipt::scripted(plan, exports, |context, export| {
            self.has_dynamic_export(
                context,
                (export.object, export.file_offset),
                export.cookie,
                export.abi,
            )
        })
    }
    fn attach_dynamic_export(
        &mut self,
        context: LoaderContextId,
        pid: u32,
        target: (PinnedObjectId, u64),
        cookie: u64,
        abi: HookAbi,
        objects: &PinnedObjects,
    ) -> Result<(bool, Option<u64>)>;
    fn attach_dynamic_loader(
        &mut self,
        context: LoaderContextId,
        pid: u32,
        object: PinnedObjectId,
        file_offset: u64,
        cookie: u64,
        objects: &PinnedObjects,
    ) -> std::result::Result<bool, DynamicLoaderAttachFailure>;
    fn detach_dynamic_context(
        &mut self,
        context: LoaderContextId,
    ) -> (Vec<DynamicExportIdentity>, bool);
    fn pause_filter_token(&self, tgid: u32) -> Result<u64>;
    fn take_pause_cell(&mut self) -> Result<crate::discovery::pause::PauseCell>;
    fn hooks_quiet(&self) -> Option<crate::attach::HooksQuiet>;
}

pub(in crate::discovery::engine) fn require_original_q(
    q: Option<&CollectedFinishQ>,
) -> Result<&CollectedFinishQ> {
    q.context("collected retirement needs the original Q")
}

impl EngineSession for Session {
    #[cfg(feature = "h6-reexec-diagnostic")]
    fn reexec_diagnostic(&self) -> Option<crate::attach::reexec_diagnostic::Diagnostic> {
        Session::reexec_diagnostic(self)
    }
    fn has_slot_link(&self, slot: u32) -> bool {
        Session::has_slot_link(self, slot)
    }
    fn revival_detached(&self, retired: &BTreeSet<usize>) -> BTreeSet<u32> {
        Session::revival_detached(self, retired)
    }
    fn revival_finalized(&self, slot: u32) -> bool {
        Session::revival_finalized(self, slot)
    }
    fn old_hooks(&self, slots: &BTreeSet<u32>, objects: &BTreeSet<PinnedObjectId>) -> OldHooks {
        Session::old_hooks(self, slots, objects)
    }
    fn attach_mono_ns(&self) -> Option<u64> {
        Session::attach_mono_ns(self)
    }
    fn last_point_of(&self, object: PinnedObjectId) -> Option<u64> {
        Session::last_point_of(self, object)
    }
    fn slot_attached_at(&self, slot: u32) -> Option<u64> {
        Session::slot_attached_at(self, slot)
    }
    fn key_first_attach(&self, key: plan::AttachKey) -> Option<(Option<u64>, u64)> {
        Session::key_first_attach(self, key)
    }
    fn physical_gap_summary(&self) -> crate::attach::PhysicalGapSummary {
        Session::physical_gap_summary(self)
    }
    fn prepare_ended_pid_retirement(
        &self,
        view: &ProcessView,
        slots: &[plan::Slot],
    ) -> Option<crate::attach::EndedPidRetirement> {
        Session::prepare_ended_pid_retirement(self, view, slots)
    }
    fn mutation_stopped(&self) -> bool {
        Session::mutation_stopped(self)
    }
    fn instance_hooks_refused(&self) -> bool {
        Session::instance_tracking(self).refused().is_some()
    }
    fn static_probes_process_wide(&self) -> bool {
        !Session::is_for_one_process(self)
    }
    fn bind_exec(
        &self,
        view: &ProcessView,
        serial: u64,
        record: &DiscoveryRecord,
    ) -> Option<crate::attach::ExecBinding> {
        Session::bind_exec(self, view, serial, record)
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
        Session::prepare_preservation(self, binding, view, serial, slots, ordinary, objects)
    }
    fn validate_preservation(
        &mut self,
        receipt: &crate::attach::PreservationReceipt,
        binding: &crate::attach::ExecBinding,
        view: &ProcessView,
        serial: u64,
        objects: &PinnedObjects,
    ) -> bool {
        Session::validate_preservation(self, receipt, binding, view, serial, objects)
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
        Session::prepare_completed_rearm(self, binding, view, serial, slots, ordinary, objects)
    }
    fn validate_completed_rearm(
        &mut self,
        receipt: &crate::attach::CompletedRearmReceipt,
        binding: &crate::attach::ExecBinding,
        view: &ProcessView,
        serial: u64,
        objects: &PinnedObjects,
    ) -> bool {
        Session::validate_completed_rearm(self, receipt, binding, view, serial, objects)
    }
    fn capture_policy(&self) -> CapturePolicy {
        Session::capture_policy(self)
    }

    fn discovery_ring_state(&self) -> Option<crate::attach::DiscoveryRingState> {
        Session::discovery_ring_state(self)
    }

    fn discovery_dequeue(&mut self) -> Result<Option<crate::events::DiscoveryItem>> {
        Session::discovery_dequeue(self)
    }

    fn stage_discovery(
        &mut self,
        quantum: usize,
        engine_held: usize,
    ) -> Result<crate::attach::DiscoveryStageOutcome> {
        Session::stage_discovery(self, quantum, engine_held)
    }

    fn staged_discovery_len(&self) -> usize {
        Session::staged_discovery_len(self)
    }

    fn collect_discovery_to_position(
        &mut self,
        stop: usize,
        quantum: usize,
    ) -> Result<(Vec<DiscoveryRecord>, u64, bool, bool)> {
        Session::collect_discovery_to_position(self, stop, quantum)
    }

    fn collect_collected_finish_discovery(
        &mut self,
        q: &crate::attach::CollectedFinishQ,
        quantum: usize,
    ) -> Result<(Vec<DiscoveryRecord>, u64, bool, bool)> {
        self.collected_finish_discovery_domain(q)?;
        self.collect_discovery_to_position(q.discovery_stop(), quantum)
    }

    fn prepare_collected_static_retirement(
        &mut self,
        q: Option<&CollectedFinishQ>,
        input: &mut Option<RetainedRetirementInput>,
        reserve: &SemanticResourceReserver,
        work: usize,
    ) -> Result<RetirementProgress> {
        let q = require_original_q(q)?;
        Session::prepare_collected_static_retirement(self, q, input, reserve, work)
    }

    fn begin_collected_static_retirement(
        &mut self,
        q: Option<&CollectedFinishQ>,
        ticket: &CollectedRetirementTicket,
        work: usize,
    ) -> Result<RetirementProgress> {
        let q = require_original_q(q)?;
        Session::begin_collected_static_retirement(self, q, ticket, work)
    }

    fn poll_collected_static_retirement(
        &mut self,
        q: Option<&CollectedFinishQ>,
        ticket: &CollectedRetirementTicket,
        work: usize,
    ) -> Result<RetirementProgress> {
        let q = require_original_q(q)?;
        Session::poll_collected_static_retirement(self, q, ticket, work)
    }

    fn cancel_collected_static_retirement(
        &mut self,
        input: Option<&RetainedRetirementInput>,
        ticket: Option<&CollectedRetirementTicket>,
        work: usize,
    ) -> Result<RetirementProgress> {
        Session::cancel_collected_static_retirement(self, input, ticket, work)
    }

    fn defer_collected_partial_groups(
        &mut self,
        q: Option<&CollectedFinishQ>,
        input: &mut Option<RetainedRetirementInput>,
        reserve: &SemanticResourceReserver,
        work: usize,
    ) -> Result<DeferralProgress> {
        let q = require_original_q(q)?;
        Session::defer_collected_partial_groups(self, q, input, reserve, work)
    }

    fn collected_retirement_is_physical(&self) -> bool {
        Session::collected_retirement_is_physical(self)
    }

    fn counter_snapshot(&self) -> Result<CounterSnapshot> {
        Session::counter_snapshot(self)
    }

    fn read_selection_table(
        &mut self,
        view: &ProcessView,
        address: u64,
        layout: LinuxLayout,
        budget: &mut CaptureWorkBudget,
    ) -> std::result::Result<(MapEntry, ScannedTable), ()> {
        Engine::read_selection_table(view, address, layout, budget)
    }

    fn detach_failures(&self) -> &[String] {
        Session::detach_failures(self)
    }

    fn preflight_targets(&self, targets: &[plan::Slot], objects: &PinnedObjects) -> Result<()> {
        Session::preflight_targets(self, targets, objects)
    }

    fn attach_targets(
        &mut self,
        targets: &[plan::Slot],
        objects: &PinnedObjects,
        ended: &BTreeSet<plan::AttachKey>,
    ) -> Result<TargetAttachResult> {
        Session::attach_targets(self, targets, objects, ended)
    }

    fn attach_exhausted_slots(&self) -> BTreeSet<u32> {
        Session::attach_exhausted_slots(self)
    }

    fn stage_counter_growth(
        &mut self,
        plan: &mut plan::AttachPlan,
        objects: &PinnedObjects,
        reserve: &SemanticResourceReserver,
    ) -> BankPublication {
        Session::stage_counter_growth(self, plan, objects, reserve)
    }

    fn last_counter_stage_check(&self) -> Option<&'static str> {
        Session::last_counter_stage_check(self)
    }

    fn replace_targets(
        &mut self,
        plan: &mut plan::AttachPlan,
        replace: &[plan::Slot],
        objects: &PinnedObjects,
    ) -> Result<ReplacementOutcome> {
        Session::replace_targets(self, plan, replace, objects)
    }

    fn detach_slots(&mut self, slots: &[plan::Slot]) -> Result<DetachOutcome> {
        Session::detach_slots(self, slots)
    }
    fn begin_global_static_retirement(
        &mut self,
        slots: &[plan::Slot],
    ) -> Result<Option<RetirementTicket>> {
        Session::begin_global_static_retirement(self, slots)
    }
    fn global_retirement_blocking(&self) -> bool {
        Session::global_retirement_blocking(self)
    }
    fn poll_global_retirement(&mut self, ticket: &RetirementTicket) -> RetirementPoll {
        Session::poll_global_retirement(self, ticket)
    }
    fn detach_failed_slots(&mut self, slots: &[plan::Slot]) -> Result<DetachOutcome> {
        Session::detach_failed_slots(self, slots)
    }
    fn detach_ended_pid_slots(
        &mut self,
        slots: &[plan::Slot],
        owner: &ProcessView,
        ended: &crate::attach::EndedPidRetirement,
    ) -> Result<DetachOutcome> {
        Session::detach_ended_pid_slots(self, slots, owner, ended)
    }

    fn has_dynamic_loader(
        &self,
        context: LoaderContextId,
        object: PinnedObjectId,
        file_offset: u64,
        cookie: u64,
    ) -> bool {
        Session::has_dynamic_link(self, context, "dl_debug_state", object, file_offset, cookie)
    }

    fn has_dynamic_export(
        &self,
        context: LoaderContextId,
        target: (PinnedObjectId, u64),
        cookie: u64,
        abi: HookAbi,
    ) -> bool {
        Session::has_dynamic_export(self, context, target, cookie, abi)
    }

    fn apply_receipt(
        &self,
        plan: &plan::AttachPlan,
        exports: &[(LoaderContextId, DynamicExportIdentity)],
    ) -> crate::attach::ApplyReceipt {
        Session::apply_receipt(self, plan, exports)
    }

    fn attach_dynamic_export(
        &mut self,
        context: LoaderContextId,
        pid: u32,
        target: (PinnedObjectId, u64),
        cookie: u64,
        abi: HookAbi,
        objects: &PinnedObjects,
    ) -> Result<(bool, Option<u64>)> {
        Session::attach_dynamic_export(self, context, pid, target, cookie, abi, objects)
    }

    fn attach_dynamic_loader(
        &mut self,
        context: LoaderContextId,
        pid: u32,
        object: PinnedObjectId,
        file_offset: u64,
        cookie: u64,
        objects: &PinnedObjects,
    ) -> std::result::Result<bool, DynamicLoaderAttachFailure> {
        Session::attach_dynamic_loader(self, context, pid, object, file_offset, cookie, objects)
    }

    fn detach_dynamic_context(
        &mut self,
        context: LoaderContextId,
    ) -> (Vec<DynamicExportIdentity>, bool) {
        Session::detach_dynamic_context(self, context)
    }

    fn pause_filter_token(&self, tgid: u32) -> Result<u64> {
        Session::pause_filter_token(self, tgid)
    }

    fn take_pause_cell(&mut self) -> Result<crate::discovery::pause::PauseCell> {
        Session::take_pause_cell(self)
    }

    fn hooks_quiet(&self) -> Option<crate::attach::HooksQuiet> {
        self.stop_gate().hooks_quiet()
    }
}
