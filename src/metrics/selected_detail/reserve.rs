//! SPDX-License-Identifier: GPL-3.0-or-later
//! SPDX-FileCopyrightText: 2026 Denis Mingulov <denis@mingulov.com>
//! split-from: src/metrics/selected_detail.rs

use super::*;

/// Map an acquisition-stage failure to the adapter refusal (reads the
/// banks never produced): a missing counter binding and quarantine
/// keep their gate word; anything else is an unbracketable topology.
pub(super) fn read_stage_refusal(stage: ReadStage) -> SelectedDetailRefusal {
    use super::super::counter_collector::ReadStage as Stage;
    use super::super::counter_reader::ReaderShapeCause;
    match stage {
        Stage::Shape(ReaderShapeCause::BindingAbsent) => {
            SelectedDetailRefusal::Gate(DetailToggleRefusal::BroadNotCounter)
        }
        Stage::BankQuarantined => SelectedDetailRefusal::Gate(DetailToggleRefusal::Quarantined),
        _ => SelectedDetailRefusal::BroadPlanTopology,
    }
}

/// Read the accepted receipt off the collector's installed baseline:
/// the real acquisition window and identity of the exact read the
/// collector just accepted — never a reconstructed or earlier read —
/// plus that observation's interval deltas when it closed one
/// (`Advanced` only; `Initial`/`GenerationChanged` carry none).
pub(super) fn accepted_receipt(
    collector: &CounterCollector,
    assigned: u64,
    deltas: Option<CounterDeltas>,
) -> AcceptedBracket {
    let installed = collector
        .current()
        .expect("acceptance installs the observed read");
    let view = installed.view();
    AcceptedBracket {
        seq: assigned,
        generation: view.generation,
        mode: view.mode,
        window: view
            .window
            .map(|window| (window.started_ns, window.finished_ns)),
        rows: view.rows.map(|rows| rows.len()).unwrap_or(0),
        deltas,
    }
}

/// Observe the exact before acquisition through the broad collector
/// and assign its bracket seq (R2-D2-C): the seq advances ONLY on
/// actual acceptance (`Initial`/`Advanced`/`GenerationChanged`). A
/// failed, foreign, or healthy-topology mismatch refuses with the
/// collector baseline and the seq untouched. A same-generation
/// unhealthy or failed-rows acquisition also refuses with the seq
/// untouched, but latches the collector's sticky loss first: a later
/// healthy same-generation read must stay unavailable, per the
/// collector contract. Only a fresh generation recovers.
pub(in crate::metrics) fn accept_before_bracket(
    brackets: &mut BroadBracketCollector,
    source: Result<CounterRead, ReadStage>,
    broad_plan: &AttachPlan,
    facts_generation: NonZeroU64,
    seq: &mut u64,
) -> Result<AcceptedBracket, SelectedDetailRefusal> {
    let read = match source {
        Ok(read) => read,
        Err(stage) => {
            brackets.collector.observe(Err(stage));
            return Err(read_stage_refusal(stage));
        }
    };
    {
        let view = read.view();
        if view.generation != facts_generation {
            // Foreign generation: refuse without observing, so a
            // foreign input can never poison the owner's sticky state.
            return Err(SelectedDetailRefusal::BroadPlanTopology);
        }
        let rows = match view.rows {
            Ok(rows) => rows,
            Err(_) => {
                // Same-generation failed rows: latch the sticky loss
                // with the seq untouched.
                let _ = brackets.collector.observe(Ok(read));
                return Err(SelectedDetailRefusal::BroadPlanTopology);
            }
        };
        if bracket_health_defect(view).is_some() {
            // Same-generation unhealthy signals: latch the sticky loss
            // with the seq untouched. Cumulative kernel loss opens
            // cleanly: the before read starts the interval, so its
            // counts are the baseline, never a defect.
            let _ = brackets.collector.observe(Ok(read));
            return Err(SelectedDetailRefusal::BroadPlanTopology);
        }
        if !bracket_rows_match_plan(rows, broad_plan) {
            // Healthy topology mismatch: refuse without observing.
            return Err(SelectedDetailRefusal::BroadPlanTopology);
        }
    }
    // The u64 seq space is effectively inexhaustible; refusing rather
    // than reusing a seq keeps exhaustion fail-closed.
    let assigned = seq
        .checked_add(1)
        .ok_or(SelectedDetailRefusal::BroadPlanTopology)?;
    match brackets.collector.observe(Ok(read)) {
        CounterObservation::Initial | CounterObservation::GenerationChanged { .. } => {
            *seq = assigned;
            Ok(accepted_receipt(&brackets.collector, assigned, None))
        }
        CounterObservation::Advanced { deltas, .. } => {
            *seq = assigned;
            Ok(accepted_receipt(
                &brackets.collector,
                assigned,
                Some(deltas),
            ))
        }
        CounterObservation::ReadFailed(stage) => Err(read_stage_refusal(stage)),
        CounterObservation::Unavailable(_) => Err(SelectedDetailRefusal::BroadPlanTopology),
    }
}

/// Observe the exact after acquisition through the broad collector
/// (R2-D2-C): a fresh acceptance assigns the close seq; a failed
/// acquisition is explicitly unavailable; a defective or
/// collector-rejected acquisition is mismatched — never Matched,
/// never promoted to fresh. The seq advances only on acceptance. A
/// same-generation unhealthy or failed-rows acquisition latches the
/// collector's sticky loss first (seq untouched), so a later healthy
/// same-generation read stays mismatched; foreign and
/// healthy-topology mismatches disclose without observing. The
/// no-baseline arm latches the same way; it skips only the interval
/// comparison, which has no before vector to compare against.
pub(in crate::metrics) fn accept_after_bracket(
    brackets: &mut BroadBracketCollector,
    source: Result<CounterRead, ReadStage>,
    broad_plan: &AttachPlan,
    mode: CounterMode,
    generation: NonZeroU64,
    seq: &mut u64,
) -> AfterBracketAcceptance {
    let read = match source {
        Ok(read) => read,
        Err(stage) => {
            brackets.collector.observe(Err(stage));
            return AfterBracketAcceptance::Unavailable;
        }
    };
    // The before vector is the installed baseline's kernel evidence.
    // With no baseline there is no interval to compare: comparing the
    // read against itself would masquerade as a clean window, so the
    // acquisition mismatches on kernel evidence (the driver accepts a
    // before bracket before any close, so this is unreachable in
    // production). The same-generation latch arm below still applies
    // first, so a later healthy same-generation read stays
    // unavailable instead of opening on a cleared collector; the
    // latched observe installs no baseline (failed rows and health
    // defects always latch in validation). Either side's unknown
    // flag travels with its cells: unread evidence never compares
    // equal as zeros.
    let Some(current) = brackets.collector.current() else {
        let view = read.view();
        if view.generation == generation
            && (view.rows.is_err() || bracket_health_defect(view).is_some())
        {
            let _ = brackets.collector.observe(Ok(read));
        }
        return AfterBracketAcceptance::Mismatched("kernel");
    };
    let before_kernel = current.view().kernel;
    if let Some(reason) =
        after_bracket_mismatch(&read, mode, generation, broad_plan, &before_kernel)
    {
        // Same-generation failed rows or unhealthy signals latch the
        // sticky state with the seq untouched; an interval loss
        // mismatch discloses without observing, like every other
        // mismatch, so the baseline survives for the next window.
        let view = read.view();
        if view.generation == generation
            && (view.rows.is_err() || bracket_health_defect(view).is_some())
        {
            let _ = brackets.collector.observe(Ok(read));
        }
        return AfterBracketAcceptance::Mismatched(reason);
    }
    let Some(assigned) = seq.checked_add(1) else {
        // u64 seq space exhausted (unreachable): disclose as rejected
        // without advancing or promoting anything.
        return AfterBracketAcceptance::Mismatched("rejected");
    };
    match brackets.collector.observe(Ok(read)) {
        CounterObservation::Initial | CounterObservation::GenerationChanged { .. } => {
            *seq = assigned;
            AfterBracketAcceptance::Fresh(accepted_receipt(&brackets.collector, assigned, None))
        }
        CounterObservation::Advanced { deltas, .. } => {
            *seq = assigned;
            AfterBracketAcceptance::Fresh(accepted_receipt(
                &brackets.collector,
                assigned,
                Some(deltas),
            ))
        }
        CounterObservation::ReadFailed(_) | CounterObservation::Unavailable(_) => {
            AfterBracketAcceptance::Mismatched("rejected")
        }
    }
}

/// The broad session gate abstracted for shared receipt handling:
/// production passes `&Session` (live banks, generation and stopped
/// state), unit tests pass [`BanksBroad`] (staged banks with scripted
/// facts). Both run the SAME [`reserve_detail_window`] and
/// [`close_detail_window`] bodies, so accepted-receipt preservation
/// cannot diverge between Session and injected-banks paths.
pub(crate) trait BroadSession {
    fn generation(&self) -> NonZeroU64;
    fn reserve_gate(
        &self,
        broad_plan: &AttachPlan,
        child_objects: &PinnedObjects,
        selected: u32,
        child_slots: &[Slot],
        read_seq_before: u64,
        reserve: &SemanticResourceReserver,
    ) -> Result<DetailWindowReservation, DetailToggleRefusal>;
    fn close_window(
        &self,
        window: CounterDetailWindow,
        read_seq_after: u64,
    ) -> Result<(CounterDetailLineage, Option<DetailToggleDrift>), DetailToggleRefusal>;
}

impl BroadSession for Session {
    fn generation(&self) -> NonZeroU64 {
        self.counter_collection_generation()
    }
    fn reserve_gate(
        &self,
        broad_plan: &AttachPlan,
        child_objects: &PinnedObjects,
        selected: u32,
        child_slots: &[Slot],
        read_seq_before: u64,
        reserve: &SemanticResourceReserver,
    ) -> Result<DetailWindowReservation, DetailToggleRefusal> {
        self.reserve_gate_window(
            broad_plan,
            child_objects,
            selected,
            child_slots,
            read_seq_before,
            reserve,
        )
    }
    fn close_window(
        &self,
        window: CounterDetailWindow,
        read_seq_after: u64,
    ) -> Result<(CounterDetailLineage, Option<DetailToggleDrift>), DetailToggleRefusal> {
        window.close_on(self, read_seq_after)
    }
}

/// Staged-banks broad for the shared Session implementation: the same
/// gate/close the [`Session`] wrapper reads live, with scripted facts.
/// `banks: None` simulates a broad Session without counter banks
/// (`BroadNotCounter`). Production [`Session`] and unit [`BanksBroad`]
/// both run [`reserve_detail_window`]/[`close_detail_window`].
pub(crate) struct BanksBroad<'a> {
    pub(crate) banks: Option<&'a CounterBanks>,
    pub(crate) facts: BroadToggleFacts,
}

impl BroadSession for BanksBroad<'_> {
    fn generation(&self) -> NonZeroU64 {
        self.facts.generation
    }
    fn reserve_gate(
        &self,
        broad_plan: &AttachPlan,
        child_objects: &PinnedObjects,
        selected: u32,
        child_slots: &[Slot],
        read_seq_before: u64,
        reserve: &SemanticResourceReserver,
    ) -> Result<DetailWindowReservation, DetailToggleRefusal> {
        let Some(banks) = self.banks else {
            return Err(DetailToggleRefusal::BroadNotCounter);
        };
        banks.reserve_detail_window(
            self.facts,
            broad_plan,
            child_objects,
            selected,
            child_slots,
            read_seq_before,
            reserve,
        )
    }
    fn close_window(
        &self,
        window: CounterDetailWindow,
        read_seq_after: u64,
    ) -> Result<(CounterDetailLineage, Option<DetailToggleDrift>), DetailToggleRefusal> {
        let Some(banks) = self.banks else {
            return Err(DetailToggleRefusal::BroadNotCounter);
        };
        window.close(banks, self.facts.generation, read_seq_after)
    }
}

/// Phase 1 (driver tick, BEFORE `SelectedLifecycleService::start`):
/// resolve the endpoint receipt, validate the broad plan, observe the
/// bracketing acquisition through the bracket collector, charge and
/// mark through the gate, and place the reservation in custody.
/// The driver performs the live bracketing read (`read_banked`) and
/// passes it as `source`; unit tests pass a scripted read with
/// [`BanksBroad`]. Production `&Session` and test `BanksBroad` run
/// this SAME body via [`BroadSession`], so receipt handling cannot
/// diverge. Refusal records the [`ReserveRefusal`], queues nothing
/// and starts no worker; aggregate capture is untouched. The bracket
/// seq assigns only on actual collector acceptance (the read-seq
/// rule: seqs count successful observes only, minted here, never by
/// the gate) and returns with the accepted receipt; `seq` advances on
/// acceptance even when a later gate/custody step refuses (only
/// pre-acceptance refusals leave `seq` untouched). A gate or custody
/// refusal after acceptance carries `Some` with that interval's
/// deltas for aggregate rendering; pre-acceptance refusals carry
/// `None`. STAGED (6.15): the driver packet calls this with its live
/// read; unit coverage runs this same body with staged banks.
#[allow(clippy::too_many_arguments)] // One driver orchestration over all retained inputs; the bundle keeps preparation inputs together.
#[allow(clippy::result_large_err)] // Cold refuse path: the failure returns the accepted receipt for aggregate rendering.
pub(in crate::metrics) fn reserve_detail_window<B: BroadSession>(
    broad: &B,
    broad_plan: &AttachPlan,
    broad_objects: &PinnedObjects,
    request: &PromotionRequest,
    bundle: &PreparationBundle,
    brackets: &mut BroadBracketCollector,
    seq: &mut u64,
    source: Result<CounterRead, ReadStage>,
    reserve: &SemanticResourceReserver,
    custody: &DetailWindowCustody,
) -> Result<AcceptedBracket, ReserveRefusal> {
    let resolved = verify_reserve_inputs(request, bundle, broad_plan, broad_objects, custody)
        .map_err(|refusal| ReserveRefusal {
            refusal,
            bracket: None,
        })?;
    // The sealed prepared-child identity travels with the reservation
    // (R2-D2-B): a bundle that cannot seal it (ambiguous, empty or
    // unpinned subset) never reserves, before any charge.
    let receipt = PreparedChildReceipt::of_bundle(bundle).ok_or(ReserveRefusal {
        refusal: SelectedDetailRefusal::EndpointUnresolved,
        bracket: None,
    })?;
    // The bracketing acquisition (R2-D2-C): the metrics orchestration
    // observes the EXACT acquisition through the broad collector and
    // assigns the bracket seq only on actual acceptance.
    let bracket = accept_before_bracket(brackets, source, broad_plan, broad.generation(), seq)
        .map_err(|refusal| ReserveRefusal {
            refusal,
            bracket: None,
        })?;
    // The gate resolves child slot ids in the CONVERT store (its own
    // id space); broad objects only narrowed the bridge. Passing the
    // broad store here would misresolve every split-store child.
    let seq_assigned = bracket.seq;
    let reservation = match broad.reserve_gate(
        broad_plan,
        bundle.convert_subset().pins(),
        resolved.selected,
        bundle.convert_subset().plan().slots.as_slice(),
        seq_assigned,
        reserve,
    ) {
        Ok(reservation) => reservation,
        Err(gate) => {
            return Err(ReserveRefusal {
                refusal: SelectedDetailRefusal::Gate(gate),
                bracket: Some(bracket),
            });
        }
    };
    // Custody owns the reservation from before the worker starts; on
    // the impossible occupied race, abandon immediately (never a
    // silent drop) and report WindowActive with the accepted receipt.
    match custody.place_reserved(ReservedDetailWindow::new(reservation, receipt)) {
        Ok(()) => Ok(bracket),
        Err(reserved) => {
            reserved.abandon();
            Err(ReserveRefusal {
                refusal: SelectedDetailRefusal::WindowActive,
                bracket: Some(bracket),
            })
        }
    }
}

/// Banks-level phase 1 with an injected accepted bracketing read: the
/// unit seam for the full reserve matrix (live Session/maps are
/// unavailable to unit tests). Production reaches the same shared
/// checks through [`reserve_detail_window`], with the driver
/// performing the live bracketing read and passing it as `source`.
#[allow(clippy::too_many_arguments)] // Test seam mirroring the driver orchestration above.
pub(in crate::metrics) fn reserve_detail_window_on_banks(
    banks: &CounterBanks,
    facts: BroadToggleFacts,
    broad_plan: &AttachPlan,
    broad_objects: &PinnedObjects,
    request: &PromotionRequest,
    bundle: &PreparationBundle,
    before_read: &CounterRead,
    read_seq_before: u64,
    reserve: &SemanticResourceReserver,
    custody: &DetailWindowCustody,
) -> Result<(), SelectedDetailRefusal> {
    let resolved = verify_reserve_inputs(request, bundle, broad_plan, broad_objects, custody)?;
    let receipt =
        PreparedChildReceipt::of_bundle(bundle).ok_or(SelectedDetailRefusal::EndpointUnresolved)?;
    verify_before_bracket(before_read, facts.generation, broad_plan)?;
    // The gate resolves child slot ids in the CONVERT store (its own
    // id space); broad objects only narrowed the bridge. Passing the
    // broad store here would misresolve every split-store child.
    let reservation = banks
        .reserve_detail_window(
            facts,
            broad_plan,
            bundle.convert_subset().pins(),
            resolved.selected,
            bundle.convert_subset().plan().slots.as_slice(),
            read_seq_before,
            reserve,
        )
        .map_err(SelectedDetailRefusal::Gate)?;
    match custody.place_reserved(ReservedDetailWindow::new(reservation, receipt)) {
        Ok(()) => Ok(()),
        Err(reserved) => {
            reserved.abandon();
            Err(SelectedDetailRefusal::WindowActive)
        }
    }
}

/// Banks-level phase 1 with collector observation: the unit seam for
/// accepted-read-then-refusal (live Session/maps are unavailable to
/// unit tests). Delegates to the SAME [`reserve_detail_window`] body
/// production runs via [`BroadSession`], with staged banks and
/// scripted facts — never an independent duplicate.
#[allow(clippy::too_many_arguments)] // Test seam mirroring the driver orchestration above.
#[allow(clippy::result_large_err)] // Cold refuse path: the failure returns the accepted receipt for aggregate rendering.
pub(in crate::metrics) fn reserve_detail_window_on_banks_collecting(
    banks: &CounterBanks,
    facts: BroadToggleFacts,
    broad_plan: &AttachPlan,
    broad_objects: &PinnedObjects,
    request: &PromotionRequest,
    bundle: &PreparationBundle,
    brackets: &mut BroadBracketCollector,
    seq: &mut u64,
    source: Result<CounterRead, ReadStage>,
    reserve: &SemanticResourceReserver,
    custody: &DetailWindowCustody,
) -> Result<AcceptedBracket, ReserveRefusal> {
    let broad = BanksBroad {
        banks: Some(banks),
        facts,
    };
    reserve_detail_window(
        &broad,
        broad_plan,
        broad_objects,
        request,
        bundle,
        brackets,
        seq,
        source,
        reserve,
        custody,
    )
}

/// The shared reserve checks both entry points run: custody vacancy,
/// receipt binding, baseline/request agreement (against the bundle's
/// pre-view baseline), provider shape, endpoint uniqueness,
/// child-envelope closure, and broad-plan topology. Returns the
/// resolved selection; the caller then verifies its bracketing read
/// and calls the gate.
pub(crate) fn verify_reserve_inputs(
    request: &PromotionRequest,
    bundle: &PreparationBundle,
    broad_plan: &AttachPlan,
    broad_objects: &PinnedObjects,
    custody: &DetailWindowCustody,
) -> Result<ResolvedEndpoint, SelectedDetailRefusal> {
    // One window at a time, checked before any work (M3 product rule).
    if custody.is_occupied() {
        return Err(SelectedDetailRefusal::WindowActive);
    }
    // The bundle's pre-view baseline must agree with this request
    // (the driver checks this too per D10; the adapter checks its own
    // inputs): a mismatch untrusts the endpoint for this request.
    if !bundle.baseline.matches_request(request) {
        return Err(SelectedDetailRefusal::EndpointUnresolved);
    }
    // Broad-plan topology: densely indexed slots and the metrics
    // Counters admission policy (an Inventory/Detailed plan can never
    // satisfy the gate; passing one is a driver bug, refused here).
    for (index, slot) in broad_plan.slots.iter().enumerate() {
        let Ok(index) = u32::try_from(index) else {
            return Err(SelectedDetailRefusal::BroadPlanTopology);
        };
        if slot.index != index {
            return Err(SelectedDetailRefusal::BroadPlanTopology);
        }
    }
    if !matches!(broad_plan.admission_policy(), AdmissionPolicy::Counters(_)) {
        return Err(SelectedDetailRefusal::BroadPlanTopology);
    }
    resolve_endpoint(request, bundle.convert_subset(), broad_plan, broad_objects)
}

/// Read-intrinsic health rejection of a bracketing acquisition: a
/// saturated or contended producer is no bracket. `Some(reason)`
/// names the defect for the after bracket; the before bracket
/// refuses on it. Kernel loss is not a health defect: the collector
/// accepts counted loss on the read, and the selected-detail window
/// compares loss across its interval in [`bracket_loss_mismatch`],
/// never cumulatively.
pub(super) fn bracket_health_defect(
    view: super::super::counter_collector::CounterReadView<'_>,
) -> Option<&'static str> {
    if view.health.saturated || view.health.contended {
        return Some("health");
    }
    None
}

/// Kernel loss is an interval property, never a cumulative one: the
/// after read defects only when its loss cells differ from the before
/// vector. Unchanged cumulative counts — however large — bracket
/// cleanly, because no loss happened inside the window. The before
/// vector comes from the bracket collector's installed baseline on
/// the collecting path, or from the injected [`CloseBracket`] on the
/// banks-level seam.
pub(super) fn bracket_loss_mismatch(
    before_kernel: &super::super::KernelEvidence,
    view: super::super::counter_collector::CounterReadView<'_>,
) -> Option<&'static str> {
    // Two unread-evidence reads must not compare equal as zeros: an
    // unknown cell on either side of the window mismatches, even when
    // the counted cells agree.
    if before_kernel.unknown_cells != 0 || view.kernel.unknown_cells != 0 {
        return Some("kernel");
    }
    if counter_loss_cells(&view.kernel) != counter_loss_cells(before_kernel) {
        return Some("kernel");
    }
    None
}

/// Every row of a bracketing read names its plan slot exactly
/// (subset-tolerant like the gate's prefix rule: unpublished holes
/// legitimately read no row, but no row may name another broad's
/// slot).
pub(super) fn bracket_rows_match_plan(
    rows: &[super::super::counter_collector::CounterRow],
    broad_plan: &AttachPlan,
) -> bool {
    rows.iter().all(|row| {
        let cell = row.view();
        broad_plan
            .slots
            .get(cell.slot as usize)
            .is_some_and(|slot| {
                slot.index == cell.slot
                    && slot.object == cell.target.object
                    && slot.file_offset == cell.target.file_offset
            })
    })
}

/// The shared before-bracket check: the offered read must be an
/// accepted read of this broad capture (generation, health, rows and
/// plan all agree). A failed, foreign or unhealthy read refuses;
/// reserve never opens on an unbracketed mark. Kernel loss cells are
/// not checked here: the before read opens the interval, so its
/// cumulative counts are the baseline the after bracket compares
/// against, never a defect by themselves.
pub(in crate::metrics) fn verify_before_bracket(
    before_read: &CounterRead,
    facts_generation: NonZeroU64,
    broad_plan: &AttachPlan,
) -> Result<(), SelectedDetailRefusal> {
    let view = before_read.view();
    // The bracketing read is fresh for this broad capture: stale or
    // foreign reads never bracket a reserve.
    if view.generation != facts_generation {
        return Err(SelectedDetailRefusal::BroadPlanTopology);
    }
    // A failed read is no bracket: reserve needs an accepted read.
    let rows = view
        .rows
        .map_err(|_| SelectedDetailRefusal::BroadPlanTopology)?;
    // An unhealthy read is no bracket either. Cumulative kernel loss
    // opens cleanly: no interval elapsed yet, so there is nothing to
    // compare it against.
    if bracket_health_defect(view).is_some() {
        return Err(SelectedDetailRefusal::BroadPlanTopology);
    }
    if !bracket_rows_match_plan(rows, broad_plan) {
        return Err(SelectedDetailRefusal::BroadPlanTopology);
    }
    Ok(())
}
