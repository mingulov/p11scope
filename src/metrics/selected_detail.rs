//! SPDX-License-Identifier: GPL-3.0-or-later
//! SPDX-FileCopyrightText: 2026 Denis Mingulov <denis@mingulov.com>
//! STAGED: no production caller; activation obligations in the internal staged-registry plan.
//! Selected-detail handoff→gate adapter (6.15 phase 2).
//!
//! Maps a proved caller/provider request plus its selected-endpoint receipt
//! to the published physical index and the genuine child envelope, across
//! the two-phase reserve/bind shape. Design basis: WF §D2.3 as amended by
//! R2-D2-A…E, on the adjudicated M1 (re-host on Inventory: the promotion
//! lifecycle service owns the runtime; the pre-view broad-banks read is the
//! baseline; the promotion request path carries the endpoint receipt;
//! existing cancel + reselect), M2 (additive-first report rows, no schema
//! v2) and M3 (reserve-split, `WindowActive` as a product rule).
//!
//! The driver flow this module serves (driver wiring itself is a follow-up
//! packet; tests in this module act as the driver against the real seams):
//! take the request once → resolve the bundle exactly as the Inventory
//! resolver does → [`reserve_detail_window`] (validate + charge +
//! before-mark, no generation; the reservation is placed in driver-owned
//! custody before the worker starts) → `SelectedLifecycleService::start`
//! with [`GatedActivationSource`] wrapping the genuine minter → on delivery
//! the CAS seam binds the sealed generation, parks the window in custody
//! and delegates the one CAS → on `Install` the driver takes the `Active`
//! window (absent/`Unactivated` ⇒ reclaim for disposal, never install) →
//! at end the lane winds down through genuine disposal first, then
//! [`close_detail_window`] runs against the still-live broad banks.
//!
//! Stop linearization: the CAS inside `activate` is the point. A stop or
//! cancel observed before delivery skips the CAS (the existing lifecycle
//! cancel check) and the reservation closes as `Unactivated`; once the CAS
//! has won, the stop owns the tail (lane disposal, then window close, then
//! broad teardown). The activation source is `'static` and holds no broad
//! handle, so no stopped re-read can run inside `activate` itself: that
//! half of R2-D2-D needs a native-owned stop/CAS ordering and stays a
//! recorded follow-up. What this module does instead is structural: the
//! reservation reaches shared custody before the worker starts, so every
//! cancel/failure path still ends in exactly one of {close `Active`, close
//! `Unactivated`, explicit `close_refused` ledger entry} — never a silent
//! charge drop with the source.

use super::counter_collector::{
    CounterCollector, CounterDeltas, CounterLimits, CounterObservation, CounterRead, ReadStage,
    counter_loss_cells,
};
use crate::attach::Session;
use crate::attach::capture::NativeDomainId;
use crate::attach::counter_banks::{
    AdmissionGuard, BroadReadMark, BroadToggleFacts, CounterBanks, CounterDetailLineage,
    CounterDetailWindow, DetailToggleDrift, DetailToggleRefusal, DetailWindowReservation,
    ReservationAbandonment,
};
use crate::attach::selected_detailed::baseline::PromotionImageBaseline;
use crate::discovery::caller_registry::{CallerId, ModuleId};
use crate::discovery::identity::{PinnedContentKey, PinnedObjects};
use crate::inventory_promotion::lifecycle::{
    NativeActivationRefusal, NativeActivationSource, NativeCasReceipt, PreparationBundle,
    SelectedActivationBinding,
};
use crate::inventory_promotion::{PromotionRequest, RequestId};
use crate::inventory_semantics::AttestedSubset;
use crate::inventory_semantics::selected::ProvisionalSelectedLane;
use crate::plan::{AdmissionPolicy, AttachKey, AttachPlan, Slot};
use crate::process::PidPin;
use crate::semantics_edge::resources::SemanticResourceReserver;
use p11scope_ebpf_common::CounterMode;
use std::num::NonZeroU64;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::{Arc, Mutex};

/// Why the adapter refused before/without touching the lifecycle service.
/// [`DetailToggleRefusal`] stays the gate's own error; this maps the
/// adapter's pre-checks. Never merged into `PromotionRefusal` silently:
/// the driver records both vocabularies in the window ledger.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum SelectedDetailRefusal {
    Gate(DetailToggleRefusal),
    /// The endpoint is not uniquely resolved for this request: the
    /// request carries no receipt, the receipt names another view, the
    /// provider subset is not exactly one object, the offset matches
    /// other than one child slot, or the broad plan matches other than
    /// one row. Never first-match.
    EndpointUnresolved,
    /// A child slot points outside the single required provider object
    /// (forwarded/dependency entry): the gate would refuse `Foreign`;
    /// the adapter names it distinctly before charging.
    ChildForeignSlot,
    /// The broad plan or the bracketing read is not this broad capture:
    /// misindexed slots, a non-`Counters` admission policy, a stale or
    /// foreign bracketing read, or a failed read offered as a bracket.
    BroadPlanTopology,
    /// One detail window at a time (M3 product rule): custody already
    /// holds a reservation or a bound window.
    WindowActive,
}

impl SelectedDetailRefusal {
    /// Stable static words for the driver packet's window ledger
    /// (ASCII, no escapes). The gate's own words pass through
    /// unchanged; adapter pre-checks add their own.
    pub(crate) fn name(&self) -> &'static str {
        match self {
            Self::Gate(gate) => refusal_name(*gate),
            Self::EndpointUnresolved => "endpoint_unresolved",
            Self::ChildForeignSlot => "child_foreign_slot",
            Self::BroadPlanTopology => "broad_plan_topology",
            Self::WindowActive => "window_active",
        }
    }
}

/// Why a collecting reserve refused, with the accepted bracket when
/// the refusal came after the collector advanced. Pre-acceptance
/// refusals carry `None` (no receipt was minted); a gate or custody
/// refusal after acceptance carries `Some` with that interval's
/// deltas for aggregate rendering — never silent zeros.
#[derive(Debug, PartialEq, Eq)]
pub(crate) struct ReserveRefusal {
    pub(crate) refusal: SelectedDetailRefusal,
    pub(crate) bracket: Option<AcceptedBracket>,
}

/// The resolved selection: the published broad original index plus the
/// physical key it names. The gate re-validates both against live banks.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) struct ResolvedEndpoint {
    pub(crate) selected: u32,
    pub(crate) physical: AttachKey,
}

/// Resolve the request's endpoint receipt to the published broad row
/// (R2-D2-A): the unique broad plan slot whose file offset equals the
/// receipt's offset on the convert subset's required provider file.
/// Content keys narrow the file match across pin stores; the gate's
/// reserve authoritatively proves it against live custody. Anything
/// other than exactly one candidate refuses, never first-matches.
pub(crate) fn resolve_endpoint(
    request: &PromotionRequest,
    convert: &AttestedSubset,
    broad_plan: &AttachPlan,
    broad_objects: &PinnedObjects,
) -> Result<ResolvedEndpoint, SelectedDetailRefusal> {
    // The viewed request must carry the selected endpoint (R2-D2-A);
    // a receipt for another view is stale, never rebound.
    let receipt = request
        .endpoint()
        .ok_or(SelectedDetailRefusal::EndpointUnresolved)?;
    if receipt.view() != request.viewed().revision() {
        return Err(SelectedDetailRefusal::EndpointUnresolved);
    }
    // Exactly one required provider object: an ambiguous or empty
    // subset never picks a first.
    let required = convert.required();
    if required.len() != 1 {
        return Err(SelectedDetailRefusal::EndpointUnresolved);
    }
    let (&required_object, _) = required.iter().next().expect("exactly one required object");
    let slots = convert.plan().slots.as_slice();
    // Every child slot on the required object: a slot outside it is
    // a forwarded/dependency entry (the gate would refuse Foreign;
    // the adapter names it before charging).
    if slots.iter().any(|slot| slot.object != required_object) {
        return Err(SelectedDetailRefusal::ChildForeignSlot);
    }
    // The unique child slot for the receipt's offset.
    let mut child = None;
    for slot in slots {
        if slot.file_offset == receipt.file_offset() {
            if child.is_some() {
                return Err(SelectedDetailRefusal::EndpointUnresolved);
            }
            child = Some(slot);
        }
    }
    let child = child.ok_or(SelectedDetailRefusal::EndpointUnresolved)?;
    // The unique broad row: the receipt's offset on the same file.
    // Content keys narrow the file match across pin stores (raw ids
    // are never compared); the gate's reserve then proves the match
    // authoritatively against live custody.
    let child_content = convert
        .pins()
        .content_key(child.object)
        .ok_or(SelectedDetailRefusal::EndpointUnresolved)?;
    let mut selected = None;
    for (index, slot) in broad_plan.slots.iter().enumerate() {
        if slot.file_offset != receipt.file_offset() {
            continue;
        }
        let Ok(index) = u32::try_from(index) else {
            return Err(SelectedDetailRefusal::BroadPlanTopology);
        };
        if slot.index != index {
            return Err(SelectedDetailRefusal::BroadPlanTopology);
        }
        let Some(content) = broad_objects.content_key(slot.object) else {
            continue;
        };
        if content != child_content {
            continue;
        }
        if selected.is_some() {
            return Err(SelectedDetailRefusal::EndpointUnresolved);
        }
        selected = Some((index, slot));
    }
    let (selected, slot) = selected.ok_or(SelectedDetailRefusal::EndpointUnresolved)?;
    Ok(ResolvedEndpoint {
        selected,
        physical: AttachKey {
            object: slot.object,
            file_offset: slot.file_offset,
        },
    })
}

/// A bound window: `Active` once the CAS has won (or may have), or
/// `Unactivated` when the reservation never reached a successful CAS
/// (bind refusal, CAS refusal, cancel, preparation failure). Both close
/// through [`close_detail_window`]; only the ledger state differs.
#[derive(Debug)]
pub(crate) enum BoundWindow {
    Active(CounterDetailWindow),
    Unactivated(CounterDetailWindow),
}

/// The sealed prepared-child identity for one reservation (R2-D2-B):
/// the original custody, the pre-view baseline, and the required
/// provider/endpoint coverage the reservation was proved against.
/// Minted ONLY from a [`PreparationBundle`] (reserve and worker sides)
/// or from the sealed [`ProvisionalSelectedLane`] (delivered side):
/// the reserve side seals one into custody, the worker side carries
/// one in the activation source, and the bind refuses unless both the
/// worker-side and the delivered-lane identities agree with the
/// reservation — so a reservation for provider A can never bind a
/// prepared child for provider B, even with an identical original and
/// image. Numeric object ids are never compared: they are store-local.
pub(crate) struct PreparedChildReceipt {
    original: Arc<PidPin>,
    baseline: PromotionImageBaseline,
    required: PinnedContentKey,
    slots: Vec<(PinnedContentKey, u64)>,
}

impl PreparedChildReceipt {
    /// Seal the bundle's prepared-child identity: the original custody,
    /// the pre-view baseline, the one required provider's content key
    /// and every child slot's (content key, offset), sorted. `None`
    /// when the subset is not exactly one pinned provider (ambiguous,
    /// empty or unpinned): such a bundle never seals a reservation.
    pub(crate) fn of_bundle(bundle: &PreparationBundle) -> Option<Self> {
        Self::of_parts(bundle.convert_subset(), &bundle.original, &bundle.baseline)
    }

    /// Seal the delivered lane's prepared-child identity: the sealed
    /// original custody, baseline, and conversion envelope the worker
    /// actually prepared. `None` when the lane's subset is not exactly
    /// one pinned provider: such a lane never binds.
    pub(crate) fn of_lane(lane: &ProvisionalSelectedLane) -> Option<Self> {
        Self::of_parts(lane.convert_subset(), lane.original(), lane.baseline())
    }

    fn of_parts(
        convert: &AttestedSubset,
        original: &Arc<PidPin>,
        baseline: &PromotionImageBaseline,
    ) -> Option<Self> {
        if convert.required().len() != 1 {
            return None;
        }
        let (&required_object, _) = convert
            .required()
            .iter()
            .next()
            .expect("exactly one required object");
        let required = convert.pins().content_key(required_object)?;
        let mut slots = Vec::with_capacity(convert.plan().slots.len());
        for slot in &convert.plan().slots {
            slots.push((convert.pins().content_key(slot.object)?, slot.file_offset));
        }
        slots.sort();
        Some(Self {
            original: Arc::clone(original),
            baseline: baseline.clone(),
            required,
            slots,
        })
    }

    /// Whether two sealed identities name the same prepared child: the
    /// SAME original custody (one `Arc`, never re-pinned numbers — the
    /// reserve, source and worker share one bundle), the same required
    /// provider file and the same child slot coverage. The baseline
    /// rides along for the bind-time image check; same-bundle
    /// construction (proved by custody plus coverage) implies it.
    pub(crate) fn agrees_with(&self, other: &Self) -> bool {
        Arc::ptr_eq(&self.original, &other.original)
            && self.required == other.required
            && self.slots == other.slots
    }

    pub(crate) fn baseline(&self) -> &PromotionImageBaseline {
        &self.baseline
    }

    pub(crate) fn original(&self) -> &Arc<PidPin> {
        &self.original
    }
}

impl std::fmt::Debug for PreparedChildReceipt {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("PreparedChildReceipt(<retained>)")
    }
}

/// A placed reservation plus its sealed prepared-child identity: the two
/// move together through custody (take-once), so the bind always
/// compares the worker-side identity against the identity sealed at
/// reserve — never against re-derived or caller-supplied values.
#[derive(Debug)]
pub(crate) struct ReservedDetailWindow {
    reservation: DetailWindowReservation,
    receipt: PreparedChildReceipt,
}

impl ReservedDetailWindow {
    pub(crate) fn new(reservation: DetailWindowReservation, receipt: PreparedChildReceipt) -> Self {
        Self {
            reservation,
            receipt,
        }
    }

    pub(crate) fn selected(&self) -> u32 {
        self.reservation.selected()
    }

    pub(crate) fn physical(&self) -> AttachKey {
        self.reservation.physical()
    }

    pub(crate) fn mark_before(&self) -> &BroadReadMark {
        self.reservation.mark_before()
    }

    /// Attach the custody's admission guard at placement.
    pub(crate) fn admit(&mut self, guard: AdmissionGuard) {
        self.reservation.admit(guard);
    }

    /// Abandon a never-bound reservation (releases the charge and the
    /// admission; the seal drops with it — nothing was ever bound).
    pub(crate) fn abandon(self) -> ReservationAbandonment {
        self.reservation.abandon()
    }

    /// Bind the sealed detail generation, dropping the seal: for direct
    /// binds outside the CAS seam (tests, never-bound paths). The bind
    /// seam compares through [`bind_with_receipt`] instead.
    pub(crate) fn bind_generation(self, generation: u64) -> CounterDetailWindow {
        self.reservation.bind_generation(generation)
    }

    /// Bind for the CAS seam, keeping the sealed identity for the
    /// agreement check.
    pub(crate) fn bind_with_receipt(
        self,
        generation: u64,
    ) -> (CounterDetailWindow, PreparedChildReceipt) {
        (self.reservation.bind_generation(generation), self.receipt)
    }
}

#[derive(Debug)]
enum DetailWindowSlot {
    Vacant,
    Reserved(ReservedDetailWindow),
    Bound(BoundWindow),
}

/// Driver-owned take-once custody for the reservation/window. The
/// reservation is placed here by [`reserve_detail_window`] before the
/// worker starts (so cancel/failure paths still close it); the
/// activation source holds a clone of this handle, takes the
/// reservation exactly once at the CAS seam, and parks the bound
/// window back for the driver. `PendingInstall` stays untouched.
///
/// Driver-ownership boundary: custody assumes a single-threaded
/// driver tick (reserve → take → park → take → close). The
/// `Arc`/`Mutex`/`AtomicUsize` make sharing safe, but they do NOT
/// serialize multi-step operations: concurrent drivers must serialize
/// externally, or a take-bind-park sequence races. Ordinary drop of a
/// taken value releases admission (fail-safe) but emits no ledger
/// event: the driver still owes exactly one explicit terminal
/// (close, abandon, or a recorded close-refused entry).
#[derive(Debug, Clone)]
pub(crate) struct DetailWindowCustody {
    slot: Arc<Mutex<DetailWindowSlot>>,
    admissions: Arc<AtomicUsize>,
}

impl DetailWindowCustody {
    pub(crate) fn new() -> Self {
        Self {
            slot: Arc::new(Mutex::new(DetailWindowSlot::Vacant)),
            admissions: Arc::new(AtomicUsize::new(0)),
        }
    }

    fn lock(&self) -> std::sync::MutexGuard<'_, DetailWindowSlot> {
        self.slot.lock().unwrap_or_else(|error| error.into_inner())
    }

    /// Whether a window is admitted: custody holds a reservation or a
    /// bound window, OR a taken reservation/window is still alive (its
    /// admission guard travels with the value until the terminal
    /// close/abandon). The reserve-time `WindowActive` product rule
    /// reads this.
    pub(crate) fn is_occupied(&self) -> bool {
        !matches!(*self.lock(), DetailWindowSlot::Vacant)
            || self.admissions.load(Ordering::SeqCst) > 0
    }

    /// Place a fresh reservation; fails (returning it) when occupied —
    /// including while a taken reservation/window is still alive. On
    /// success the reservation is admitted: its guard travels with it
    /// through take, bind and park until the terminal disposition.
    #[allow(clippy::result_large_err)] // Cold path returning the unplaced reservation for explicit handling.
    pub(crate) fn place_reserved(
        &self,
        mut reservation: ReservedDetailWindow,
    ) -> Result<(), ReservedDetailWindow> {
        let mut slot = self.lock();
        if !matches!(*slot, DetailWindowSlot::Vacant) || self.admissions.load(Ordering::SeqCst) > 0
        {
            return Err(reservation);
        }
        reservation.admit(AdmissionGuard::mint(&self.admissions));
        *slot = DetailWindowSlot::Reserved(reservation);
        Ok(())
    }

    /// Take the reservation exactly once; `None` unless reserved.
    /// A bound window is never taken through this path.
    pub(crate) fn take_reserved(&self) -> Option<ReservedDetailWindow> {
        let mut slot = self.lock();
        match std::mem::replace(&mut *slot, DetailWindowSlot::Vacant) {
            DetailWindowSlot::Reserved(reservation) => Some(reservation),
            taken => {
                *slot = taken;
                None
            }
        }
    }

    /// Park a bound window; fails (returning it) when the slot is
    /// occupied. The window normally inherits its admission guard
    /// from its reservation; a guard-less window is admitted here so
    /// parking never creates an untracked window.
    #[allow(clippy::result_large_err)] // Cold path returning the unparked window for explicit handling.
    pub(crate) fn place_bound(&self, mut window: BoundWindow) -> Result<(), BoundWindow> {
        let mut slot = self.lock();
        match *slot {
            DetailWindowSlot::Vacant => {
                match &mut window {
                    BoundWindow::Active(inner) | BoundWindow::Unactivated(inner) => {
                        inner.admit_unadmitted(AdmissionGuard::mint(&self.admissions));
                    }
                }
                *slot = DetailWindowSlot::Bound(window);
                Ok(())
            }
            _ => Err(window),
        }
    }

    /// Take the bound window exactly once; `None` unless bound.
    pub(crate) fn take_bound(&self) -> Option<BoundWindow> {
        let mut slot = self.lock();
        match std::mem::replace(&mut *slot, DetailWindowSlot::Vacant) {
            DetailWindowSlot::Bound(window) => Some(window),
            taken => {
                *slot = taken;
                None
            }
        }
    }
}

impl Default for DetailWindowCustody {
    fn default() -> Self {
        Self::new()
    }
}

/// The driver's bracket collector: the broad [`CounterCollector`] the
/// window's before/after acquisitions observe through, owned by the
/// driver across the window (one collector, so latch state is shared
/// between the brackets). A metrics-private collector behind a
/// driver-visible handle: only metrics code observes through it, via
/// [`accept_before_bracket`]/[`accept_after_bracket`].
pub(crate) struct BroadBracketCollector {
    collector: CounterCollector,
}

impl BroadBracketCollector {
    /// One bracket collector over the broad plan's shape (`rows` plan
    /// slots, `rv_keys` return-value keys) with a reserver handle for
    /// the collector's own baseline storage (handles are cheap:
    /// `pool.reserver()` mints them on demand).
    pub(crate) fn new(rows: usize, rv_keys: usize, reserve: SemanticResourceReserver) -> Self {
        Self {
            collector: CounterCollector::new(CounterLimits { rows, rv_keys }, reserve),
        }
    }

    /// Tests-only direct observe: drives the collector into latched
    /// state exactly as a production read path would, so twins prove
    /// acceptance refuses on pre-latched collectors. Production
    /// observes only through the accept functions.
    #[cfg(test)]
    pub(super) fn observe_for_test(
        &mut self,
        source: Result<CounterRead, ReadStage>,
    ) -> CounterObservation {
        self.collector.observe(source)
    }
}

impl std::fmt::Debug for BroadBracketCollector {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("BroadBracketCollector(<held>)")
    }
}

/// An accepted bracketing acquisition: the seq assigned to it, its
/// real acquisition identity (generation, mode, window, row count),
/// and — for `Advanced` observations only — the exact interval deltas
/// from the previously installed baseline to this read, with their
/// charged storage. Minted ONLY by observing the exact acquisition
/// through the broad collector
/// ([`accept_before_bracket`]/[`accept_after_bracket`]); the session
/// reserve path brackets on these, never on driver counts or
/// discarded reads. `Initial` and `GenerationChanged` carry no
/// interval (`None`, never fabricated zeros); failed acquisitions
/// mint no receipt at all.
#[derive(Debug, PartialEq, Eq)]
pub(crate) struct AcceptedBracket {
    pub(crate) seq: u64,
    pub(crate) generation: NonZeroU64,
    pub(crate) mode: CounterMode,
    pub(crate) window: Option<(u64, u64)>,
    pub(crate) rows: usize,
    deltas: Option<CounterDeltas>,
}

impl AcceptedBracket {
    /// The accepted interval's deltas, when this receipt closes an
    /// interval (`Advanced` only). Metrics-owned: only metrics code
    /// renders these (the driver packet's report composer calls
    /// [`render_aggregate_bracket`]); the driver never holds a
    /// `CounterDeltas`.
    pub(super) fn deltas(&self) -> Option<&CounterDeltas> {
        self.deltas.as_ref()
    }
}

/// How the final acquisition checked at close: fresh (seq assigned),
/// explicitly unavailable (the acquisition failed — the last accepted
/// seq brackets the close but never masquerades as fresh), or
/// mismatched (acquired but defective or collector-rejected, disclosed
/// and never promoted).
#[derive(Debug, PartialEq, Eq)]
pub(crate) enum AfterBracketAcceptance {
    Fresh(AcceptedBracket),
    Unavailable,
    Mismatched(&'static str),
}

/// Map an acquisition-stage failure to the adapter refusal (reads the
/// banks never produced): a missing counter binding and quarantine
/// keep their gate word; anything else is an unbracketable topology.
fn read_stage_refusal(stage: ReadStage) -> SelectedDetailRefusal {
    use super::counter_collector::ReadStage as Stage;
    use super::counter_reader::ReaderShapeCause;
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
fn accepted_receipt(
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
pub(super) fn accept_before_bracket(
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
pub(super) fn accept_after_bracket(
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
pub(super) fn reserve_detail_window<B: BroadSession>(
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
pub(super) fn reserve_detail_window_on_banks(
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
pub(super) fn reserve_detail_window_on_banks_collecting(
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
fn bracket_health_defect(
    view: super::counter_collector::CounterReadView<'_>,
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
fn bracket_loss_mismatch(
    before_kernel: &super::KernelEvidence,
    view: super::counter_collector::CounterReadView<'_>,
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
fn bracket_rows_match_plan(
    rows: &[super::counter_collector::CounterRow],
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
pub(super) fn verify_before_bracket(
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

/// Phase 2 (inside the CAS seam): binds the sealed generation, then
/// delegates to the genuine minter. This is the ONLY new
/// [`NativeActivationSource`] in the packet; the raw donor Session
/// path is never used. The source holds no broad handle (`'static`
/// service ownership): bind validation runs on owned retained data
/// (per-object retained targets with live file checks, the sealed
/// prepared-child receipt) plus the presented child session and
/// binding.
pub(crate) struct GatedActivationSource {
    inner: Box<dyn NativeActivationSource>,
    custody: DetailWindowCustody,
    prepared: PreparedChildReceipt,
}

impl std::fmt::Debug for GatedActivationSource {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("GatedActivationSource(<retained>)")
    }
}

impl GatedActivationSource {
    /// The worker-side prepared-child identity comes sealed from the
    /// same bundle the worker prepares — never as loose baseline and
    /// original values independent of the reservation.
    pub(crate) fn new(
        inner: Box<dyn NativeActivationSource>,
        custody: DetailWindowCustody,
        prepared: PreparedChildReceipt,
    ) -> Self {
        Self {
            inner,
            custody,
            prepared,
        }
    }

    /// Bind validation (R2-D2-B) without the native CAS: takes the
    /// reservation exactly once, binds `expected.generation()`, then
    /// requires the worker-side prepared child AND the actually
    /// delivered lane to agree with the reservation's sealed identity
    /// (same original custody, same provider/endpoint coverage), the
    /// binding's domain to name the presented child session, the
    /// binding image's exec to still match the pre-view baseline row
    /// for the resolved original, and the retained child slots to
    /// still cover the reserved physical key on the same retained
    /// object (live file checks). Any mismatch parks the window
    /// `Unactivated` and refuses WITHOUT running the CAS; the
    /// lifecycle maps the refusal to its unchanged `ActivationFailed`
    /// path. Factored out of the activation seam so the full
    /// validation matrix runs without a live child Session.
    pub(crate) fn validate_and_bind(
        &mut self,
        expected: &SelectedActivationBinding,
        child_domain: Option<NativeDomainId>,
        delivered: &PreparedChildReceipt,
    ) -> Result<CounterDetailWindow, NativeActivationRefusal> {
        // Take the reservation exactly once: a missing reservation
        // (double activation, or a driver that never reserved)
        // refuses without a CAS and parks nothing.
        let Some(reserved) = self.custody.take_reserved() else {
            return Err(NativeActivationRefusal::BindingMismatch);
        };
        // Bind first (infallible): every failure below parks a
        // closeable Unactivated window instead of dropping the lease.
        let (window, sealed) = reserved.bind_with_receipt(expected.generation());
        // The prepared child the worker was built for must agree with
        // the reservation (same original custody, same provider and
        // endpoint coverage): an A-reservation never binds a B-child,
        // even with an identical original and image.
        if !sealed.agrees_with(&self.prepared) {
            self.park_unactivated(window);
            return Err(NativeActivationRefusal::BindingMismatch);
        }
        // The actually delivered lane must agree with the reservation
        // too: a reservation for A with a worker-side receipt for A
        // still refuses when the worker delivered B.
        if !sealed.agrees_with(delivered) {
            self.park_unactivated(window);
            return Err(NativeActivationRefusal::BindingMismatch);
        }
        // The binding's domain must name the presented child session
        // (the inner minter re-checks this at the CAS; the adapter
        // pre-check parks Unactivated without attempting it).
        if child_domain != Some(expected.domain()) {
            self.park_unactivated(window);
            return Err(NativeActivationRefusal::BindingMismatch);
        }
        // The binding image's exec plus the resolved original custody
        // must still match the pre-view baseline row. Only the exec
        // compares across the baseline: cookies are tickets inside
        // one domain, and the live cookie agreement is the permit's
        // and the minter's (against the live child), not the
        // reservation's.
        if !self
            .prepared
            .baseline()
            .matches_original_and_exec(self.prepared.original(), expected.image().exec_id)
        {
            self.park_unactivated(window);
            return Err(NativeActivationRefusal::BindingMismatch);
        }
        // The retained child slots must still cover the reserved
        // physical key on the same retained object (live file checks;
        // no banks access at this seam by construction).
        if window.validate_live_match().is_err() {
            self.park_unactivated(window);
            return Err(NativeActivationRefusal::BindingMismatch);
        }
        Ok(window)
    }

    fn park_unactivated(&self, window: CounterDetailWindow) {
        self.custody
            .place_bound(BoundWindow::Unactivated(window))
            .expect("take_reserved succeeded, so the slot is vacant");
    }
}

impl NativeActivationSource for GatedActivationSource {
    fn activate(
        &mut self,
        _session: &Session,
        expected: &SelectedActivationBinding,
    ) -> Result<NativeCasReceipt, NativeActivationRefusal> {
        // Without the sealed delivered lane, the delivered-child
        // binding cannot be established: refuse fail-closed without a
        // CAS, parking Unactivated. Production reaches
        // `activate_with_lane` through the lifecycle service instead.
        let Some(reserved) = self.custody.take_reserved() else {
            return Err(NativeActivationRefusal::BindingMismatch);
        };
        let (window, _) = reserved.bind_with_receipt(expected.generation());
        self.park_unactivated(window);
        Err(NativeActivationRefusal::BindingMismatch)
    }

    fn activate_with_lane(
        &mut self,
        session: &Session,
        expected: &SelectedActivationBinding,
        lane: &ProvisionalSelectedLane,
    ) -> Result<NativeCasReceipt, NativeActivationRefusal> {
        // Seal the delivered lane's identity from the actual sealed
        // lane (never from caller-supplied values); a lane that
        // cannot seal never binds.
        let Some(delivered) = PreparedChildReceipt::of_lane(lane) else {
            let Some(reserved) = self.custody.take_reserved() else {
                return Err(NativeActivationRefusal::BindingMismatch);
            };
            let (window, _) = reserved.bind_with_receipt(expected.generation());
            self.park_unactivated(window);
            return Err(NativeActivationRefusal::BindingMismatch);
        };
        // 1. take the reservation + bind the sealed generation +
        //    validate (parks Unactivated on any failure, no CAS).
        let window = self.validate_and_bind(expected, session.native_domain(), &delivered)?;
        // 2. delegate the one genuine CAS to the inner minter.
        match self.inner.activate(session, expected) {
            // 3. park Active on success, Unactivated on CAS refusal.
            Ok(receipt) => {
                self.custody
                    .place_bound(BoundWindow::Active(window))
                    .expect("take_reserved succeeded, so the slot is vacant");
                Ok(receipt)
            }
            Err(refusal) => {
                self.park_unactivated(window);
                Err(refusal)
            }
        }
    }
}

/// The after bracket for [`close_detail_window`]: the driver's final
/// successful-observe seq plus the collection mode and, when the final
/// broad read was accepted, that read. `read: None` is the explicit
/// failed-acquisition boundary: the last accepted seq brackets the
/// close but must never masquerade as a fresh after-read. The read
/// stays metrics-private (`CounterRead` is a collector type): only
/// metrics code builds brackets, from live or injected reads.
/// `before_kernel` is the before read's kernel evidence as one typed
/// value: kernel loss compares the after read's cells against it (and
/// its unknown flag), so unchanged cumulative counts match. Carrying
/// the pair as one value keeps them consistent at the production
/// seams; `KernelEvidence` fields are public, so a test seam can
/// still build a mixed value directly.
#[derive(Debug, Clone, Copy)]
pub(crate) struct CloseBracket<'a> {
    seq_after: u64,
    mode: CounterMode,
    read: Option<&'a CounterRead>,
    before_kernel: super::KernelEvidence,
}

impl<'a> CloseBracket<'a> {
    pub(super) fn new(
        seq_after: u64,
        mode: CounterMode,
        read: Option<&'a CounterRead>,
        before_kernel: super::KernelEvidence,
    ) -> Self {
        Self {
            seq_after,
            mode,
            read,
            before_kernel,
        }
    }
}

/// How the after bracket checked against the live close.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum CloseBracketVerdict {
    /// The after read is fresh for this broad (generation, rows, mode
    /// and health match the close, and no kernel loss landed inside
    /// the window), so it brackets the close.
    Matched,
    /// No accepted final read (acquisition failed): the lineage still
    /// delivers with the live after-mark, but the read bracket is
    /// explicitly unavailable.
    AfterUnavailable,
    /// The offered after read does not bracket this close. The static
    /// names the first mismatch (`generation`, `rows`, `mode`,
    /// `read_failed`, `health`, `kernel`, or `rejected`); the close
    /// still delivers its true live marks, and the report carries the
    /// defect — never a quiet mismatch.
    Mismatched(&'static str),
}

/// A closed window: the lineage joining detail rows to broad rows,
/// the first broad-identity drift if any, the bracketing successful-
/// observe seqs, the after-bracket verdict, and — when the final
/// acquisition was freshly accepted — its receipt with that
/// interval's deltas for aggregate rendering. Carries no combined
/// totals: broad intervals render only from their own broad reads,
/// detail only from the child's own stream.
#[derive(Debug)]
pub(crate) struct DetailCloseReport {
    pub(crate) lineage: CounterDetailLineage,
    pub(crate) drift: Option<DetailToggleDrift>,
    pub(crate) seq_before: u64,
    pub(crate) seq_after: u64,
    pub(crate) bracket: CloseBracketVerdict,
    pub(crate) after_receipt: Option<AcceptedBracket>,
}

/// Why a collecting close refused, with the after bracket it accepted
/// before the refusal. A fresh acceptance carries `Some` with that
/// interval's deltas for aggregate rendering; unavailable and
/// mismatched acceptances carry `None` — never silent zeros. The
/// bracketing seqs and verdict travel with the refusal so the driver
/// ledgers the true close boundary without fabricating a lineage.
#[derive(Debug, PartialEq, Eq)]
pub(crate) struct DetailCloseRefusal {
    pub(crate) refusal: DetailToggleRefusal,
    pub(crate) after_receipt: Option<AcceptedBracket>,
    pub(crate) bracket: CloseBracketVerdict,
    pub(crate) seq_before: u64,
    pub(crate) seq_after: u64,
}

/// Map a session-path after acceptance to its close verdict plus the
/// preserved after receipt: `Fresh` stays `Matched` with its
/// interval; `Unavailable` and `Mismatched` carry no receipt (never
/// a fabricated delta). Shared by [`close_detail_window`] and its
/// twins (the live close needs running maps; twins drive this
/// mapping with receipts from [`accept_after_bracket`]).
fn map_after_acceptance(
    acceptance: AfterBracketAcceptance,
) -> (CloseBracketVerdict, Option<AcceptedBracket>) {
    match acceptance {
        AfterBracketAcceptance::Fresh(receipt) => (CloseBracketVerdict::Matched, Some(receipt)),
        AfterBracketAcceptance::Unavailable => (CloseBracketVerdict::AfterUnavailable, None),
        AfterBracketAcceptance::Mismatched(reason) => {
            (CloseBracketVerdict::Mismatched(reason), None)
        }
    }
}

/// Phase 3 (driver tick): close exactly once, after the child's own
/// terminal state is genuine (installed lane wound down / disposal
/// settled / reclaim settled). Consumes the window; the after-mark
/// comes from live banks, and the after acquisition is observed
/// through the bracket collector (R2-D2-C): a fresh acceptance
/// assigns the close seq, a failed final acquisition closes with an
/// explicit unavailable bracket, and a rejected one is disclosed as
/// mismatched — the last accepted read never masquerades as fresh. A
/// quarantined close refuses with no lineage (the driver records a
/// [`render_close_refused_row`] entry instead) — never a fabricated
/// after-mark. The driver performs the live after read and passes it
/// as `source`; unit tests pass a scripted read with [`BanksBroad`].
/// Production `&Session` and test `BanksBroad` run this SAME body via
/// [`BroadSession`]. `seq` advances on acceptance even when the close
/// then refuses (only unavailable/mismatched leave `seq` untouched).
/// A close refusal after a fresh acceptance carries `Some` with that
/// interval's deltas; unavailable/mismatched carry `None` — never
/// silent zeros. The verdict and both sequence boundaries travel with
/// every close refusal without inventing lineage. STAGED (6.15): the
/// driver packet calls this with its live read; unit coverage runs
/// this same body with staged banks.
#[allow(clippy::too_many_arguments)]
// One driver orchestration over all retained inputs; the bracket collector and seq travel together.
#[allow(clippy::result_large_err)] // Cold refuse path: the failure returns the accepted after receipt for aggregate rendering.
pub(super) fn close_detail_window<B: BroadSession>(
    window: CounterDetailWindow,
    broad: &B,
    broad_plan: &AttachPlan,
    mode: CounterMode,
    brackets: &mut BroadBracketCollector,
    seq: &mut u64,
    source: Result<CounterRead, ReadStage>,
) -> Result<DetailCloseReport, DetailCloseRefusal> {
    let seq_before = window.mark_before().seq;
    // The after acquisition when the final scrape runs: observed
    // through the collector, with the close seq assigned only on
    // actual acceptance.
    let acceptance =
        accept_after_bracket(brackets, source, broad_plan, mode, broad.generation(), seq);
    let (bracket, after_receipt) = map_after_acceptance(acceptance);
    // On rejection `seq` is untouched: the last accepted seq brackets
    // the close, explicitly not fresh.
    let seq_after = *seq;
    let (lineage, drift) = match broad.close_window(window, seq_after) {
        Ok(ok) => ok,
        Err(refusal) => {
            return Err(DetailCloseRefusal {
                refusal,
                after_receipt,
                bracket,
                seq_before,
                seq_after,
            });
        }
    };
    Ok(DetailCloseReport {
        lineage,
        drift,
        seq_before,
        seq_after,
        bracket,
        after_receipt,
    })
}

/// Banks-level phase 3 with an injected after bracket: the unit seam
/// for the full close matrix (live Session/maps are unavailable to
/// unit tests). Production reaches the same shared verdict through
/// [`close_detail_window`], with the driver performing the live after
/// read and passing it as `source`.
pub(super) fn close_detail_window_on_banks(
    window: CounterDetailWindow,
    banks: &CounterBanks,
    generation: NonZeroU64,
    broad_plan: &AttachPlan,
    bracket: &CloseBracket<'_>,
) -> Result<DetailCloseReport, DetailToggleRefusal> {
    let verdict = verify_after_bracket(bracket, generation, broad_plan);
    let seq_before = window.mark_before().seq;
    // The close always delivers its true live marks; a defective
    // bracket is reported in the verdict, never fixed up or hidden.
    // The banks-level seam observes no collector, so it carries no
    // after receipt (never a fabricated interval).
    let (lineage, drift) = window.close(banks, generation, bracket.seq_after)?;
    Ok(DetailCloseReport {
        lineage,
        drift,
        seq_before,
        seq_after: bracket.seq_after,
        bracket: verdict,
        after_receipt: None,
    })
}

/// Banks-level phase 3 with collector observation: the unit seam for
/// accepted-after-then-refusal (live Session/maps are unavailable to
/// unit tests). Delegates to the SAME [`close_detail_window`] body
/// production runs via [`BroadSession`], with staged banks and the
/// scripted generation — never an independent duplicate.
#[allow(clippy::too_many_arguments)] // Test seam mirroring the driver orchestration above.
#[allow(clippy::result_large_err)] // Cold refuse path: the failure returns the accepted after receipt for aggregate rendering.
pub(super) fn close_detail_window_on_banks_collecting(
    window: CounterDetailWindow,
    banks: &CounterBanks,
    broad_plan: &AttachPlan,
    brackets: &mut BroadBracketCollector,
    seq: &mut u64,
    source: Result<CounterRead, ReadStage>,
    mode: CounterMode,
    generation: NonZeroU64,
) -> Result<DetailCloseReport, DetailCloseRefusal> {
    let broad = BanksBroad {
        banks: Some(banks),
        facts: BroadToggleFacts {
            generation,
            stopped: false,
        },
    };
    close_detail_window(window, &broad, broad_plan, mode, brackets, seq, source)
}

/// The first defect of an offered after read, if any (generation,
/// mode, failed rows, unhealthy signals, interval loss, foreign
/// rows), shared by the banks-level verdict and the session path's
/// acceptance. Kernel loss compares the after read's cells against
/// the before vector: unchanged cumulative counts match.
fn after_bracket_mismatch(
    read: &CounterRead,
    mode: CounterMode,
    generation: NonZeroU64,
    broad_plan: &AttachPlan,
    before_kernel: &super::KernelEvidence,
) -> Option<&'static str> {
    let view = read.view();
    if view.generation != generation {
        return Some("generation");
    }
    if view.mode != mode {
        return Some("mode");
    }
    let rows = match view.rows {
        Ok(rows) => rows,
        Err(_) => return Some("read_failed"),
    };
    if let Some(reason) = bracket_health_defect(view) {
        return Some(reason);
    }
    if let Some(reason) = bracket_loss_mismatch(before_kernel, view) {
        return Some(reason);
    }
    if !bracket_rows_match_plan(rows, broad_plan) {
        return Some("rows");
    }
    None
}

/// The shared after-bracket verdict both close paths report: the
/// offered read must be fresh for this broad (generation, rows, mode,
/// health and interval loss all agree) for
/// [`CloseBracketVerdict::Matched`]; no offered read is
/// [`CloseBracketVerdict::AfterUnavailable`]; anything else names its
/// first mismatch.
pub(super) fn verify_after_bracket(
    bracket: &CloseBracket<'_>,
    generation: NonZeroU64,
    broad_plan: &AttachPlan,
) -> CloseBracketVerdict {
    let Some(read) = bracket.read else {
        return CloseBracketVerdict::AfterUnavailable;
    };
    match after_bracket_mismatch(
        read,
        bracket.mode,
        generation,
        broad_plan,
        &bracket.before_kernel,
    ) {
        None => CloseBracketVerdict::Matched,
        Some(reason) => CloseBracketVerdict::Mismatched(reason),
    }
}

/// The window-lifecycle events the driver records in the normal
/// bounded report path. Terminal transitions are recorded there;
/// screen/custody state alone is never that record.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum DetailWindowEvent {
    Reserved,
    Bound,
    CasWon,
    CasRefused,
    Closed,
    CloseRefused,
    CancelledUnactivated,
}

impl DetailWindowEvent {
    pub(crate) fn name(self) -> &'static str {
        match self {
            Self::Reserved => "reserved",
            Self::Bound => "bound",
            Self::CasWon => "cas_won",
            Self::CasRefused => "cas_refused",
            Self::Closed => "closed",
            Self::CloseRefused => "close_refused",
            Self::CancelledUnactivated => "cancelled_unactivated",
        }
    }
}

/// One additive window-ledger row for a lifecycle event. Static words
/// plus stable numeric IDs only, so the row needs no escaping.
pub(crate) fn render_window_event(
    event: DetailWindowEvent,
    request: RequestId,
    caller: CallerId,
    provider: ModuleId,
    seq: u64,
    note: Option<&str>,
) -> serde_json::Value {
    let mut row = serde_json::json!({
        "event": event.name(),
        "request": request.get(),
        "caller": caller.0,
        "provider": provider.0,
        "seq": seq,
    });
    if let Some(note) = note {
        row["note"] = serde_json::Value::String(note.to_string());
    }
    row
}

/// The additive lineage row joining one window's detail rows to its
/// broad rows (M2 additive-first: new `selected_detail` object, no
/// existing key touched, no schema v2). The only join between the
/// aggregate and detail ledgers; carries no sums.
pub(crate) fn render_lineage_row(
    request: &PromotionRequest,
    endpoint_offset: u64,
    report: &DetailCloseReport,
) -> serde_json::Value {
    let lineage = &report.lineage;
    serde_json::json!({
        "selected_detail": {
            "request": request.id().get(),
            "caller": request.caller().0,
            "provider": request.provider().0,
            "view": request.viewed().revision().get(),
            "endpoint_offset": endpoint_offset,
            "broad_original_index": lineage.broad_original_index,
            "broad_generation": lineage.broad_generation.get(),
            "detail_generation": lineage.detail_generation,
            "broad_read_seq_before": lineage.broad_read_seq_before,
            "broad_read_seq_after": lineage.broad_read_seq_after,
            "broad_mark_before": render_mark(&lineage.broad_mark_before),
            "broad_mark_after": render_mark(&lineage.broad_mark_after),
            "drift": render_drift(report.drift.as_ref()),
            "after_read": bracket_name(report.bracket),
        }
    })
}

fn render_mark(mark: &BroadReadMark) -> serde_json::Value {
    serde_json::json!({
        "seq": mark.seq,
        "generation": mark.generation.get(),
        "indices": mark.indices,
        "bank_ids": mark.bank_ids,
        "transaction": mark.transaction.map(NonZeroU64::get),
    })
}

fn render_drift(drift: Option<&DetailToggleDrift>) -> serde_json::Value {
    match drift {
        None => serde_json::Value::Null,
        Some(DetailToggleDrift::Generation { before, after }) => serde_json::json!({
            "kind": "generation",
            "before": before.get(),
            "after": after.get(),
        }),
        Some(DetailToggleDrift::Indices { before, after }) => serde_json::json!({
            "kind": "indices",
            "before": before,
            "after": after,
        }),
        Some(DetailToggleDrift::BankIds {
            bank,
            before,
            after,
        }) => serde_json::json!({
            "kind": "bank_ids",
            "bank": bank,
            "before": before,
            "after": after,
        }),
        Some(DetailToggleDrift::Transaction { before, after }) => serde_json::json!({
            "kind": "transaction",
            "before": before.map(NonZeroU64::get),
            "after": after.map(NonZeroU64::get),
        }),
    }
}

fn bracket_name(bracket: CloseBracketVerdict) -> String {
    match bracket {
        CloseBracketVerdict::Matched => "matched".to_string(),
        CloseBracketVerdict::AfterUnavailable => "unavailable".to_string(),
        CloseBracketVerdict::Mismatched(reason) => format!("mismatched:{reason}"),
    }
}

fn refusal_name(refusal: DetailToggleRefusal) -> &'static str {
    match refusal {
        DetailToggleRefusal::BroadNotCounter => "broad_not_counter",
        DetailToggleRefusal::BroadStopping => "broad_stopping",
        DetailToggleRefusal::ChildShape => "child_shape",
        DetailToggleRefusal::NotPublished => "not_published",
        DetailToggleRefusal::Foreign => "foreign",
        DetailToggleRefusal::Changed => "changed",
        DetailToggleRefusal::Quarantined => "quarantined",
        DetailToggleRefusal::Budget => "budget",
    }
}

/// The additive aggregate bracket: broad deltas between the window's
/// bracketing seqs, scope-wide, per published original index.
/// Metrics-internal: deltas are collector types, so only metrics code
/// (unit seams now, the driver packet's report composer later) renders
/// them; the driver never holds a `CounterDeltas`.
pub(super) fn render_aggregate_bracket(
    deltas: &CounterDeltas,
    mode: CounterMode,
    seq_before: u64,
    seq_after: u64,
) -> serde_json::Value {
    serde_json::json!({
        "scope": "broad",
        "unit": "calls",
        "mode": mode.name(),
        "seq_before": seq_before,
        "seq_after": seq_after,
        "mode_mixed": deltas.iter().any(|delta| delta.mode != mode),
        "rows": deltas.iter().map(|delta| render_cell_row(delta, mode)).collect::<Vec<_>>(),
    })
}

/// The additive detail rows: the selected child's per-endpoint detail
/// for the original caller only, keyed by detail generation and child
/// slot, with per-mode units (counts vs timestamps vs latency).
/// Metrics-internal, like [`render_aggregate_bracket`]: deltas are
/// collector types.
pub(super) fn render_detail_rows(
    deltas: &CounterDeltas,
    mode: CounterMode,
    detail_generation: u64,
) -> serde_json::Value {
    serde_json::json!({
        "scope": "detail",
        "unit": "calls",
        "mode": mode.name(),
        "detail_generation": detail_generation,
        "mode_mixed": deltas.iter().any(|delta| delta.mode != mode),
        "rows": deltas.iter().map(|delta| render_cell_row(delta, mode)).collect::<Vec<_>>(),
    })
}

/// One additive delta row: slot identity plus per-mode units. The
/// unit is always calls; time/buckets appear exactly in the modes
/// that measure them (counts rows have no time keys, timestamps
/// rows have no buckets). `rv_counts` always renders (possibly
/// empty): return-value observation is orthogonal to mode.
fn render_cell_row(
    delta: &super::counter_collector::CounterCellDelta,
    mode: CounterMode,
) -> serde_json::Value {
    let mut row = serde_json::json!({
        "slot": delta.slot,
        "object": delta.target.object.0,
        "file_offset": delta.target.file_offset,
        "entered": delta.entered,
        "returned": delta.returned,
        "errors": delta.errors,
        "rv_counts": delta.rv_counts,
    });
    match mode {
        CounterMode::Counts => {}
        CounterMode::Timestamps => {
            row["total_ns"] = serde_json::json!(delta.total_ns);
            row["max_ns"] = serde_json::json!(delta.max_ns);
        }
        CounterMode::Latency => {
            row["total_ns"] = serde_json::json!(delta.total_ns);
            row["max_ns"] = serde_json::json!(delta.max_ns);
            row["buckets"] = serde_json::json!(delta.buckets);
        }
    }
    row
}

/// The explicit ledger entry for an impossible close (quarantined
/// banks): names the refusal, brackets nothing, fabricates nothing.
pub(crate) fn render_close_refused_row(
    request: &PromotionRequest,
    endpoint_offset: u64,
    refusal: DetailToggleRefusal,
) -> serde_json::Value {
    serde_json::json!({
        "event": DetailWindowEvent::CloseRefused.name(),
        "request": request.id().get(),
        "caller": request.caller().0,
        "provider": request.provider().0,
        "view": request.viewed().revision().get(),
        "endpoint_offset": endpoint_offset,
        "refusal": refusal_name(refusal),
    })
}

#[cfg(test)]
mod tests;
