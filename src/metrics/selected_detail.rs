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

mod close;
mod event_rows;
mod reserve;
#[cfg(test)]
pub(crate) use close::CloseBracket;
use close::after_bracket_mismatch;
pub(super) use close::close_detail_window;
#[cfg(test)]
use close::map_after_acceptance;
pub(crate) use close::{CloseBracketVerdict, DetailCloseRefusal, DetailCloseReport};
#[cfg(test)]
pub(super) use close::{
    close_detail_window_on_banks, close_detail_window_on_banks_collecting, verify_after_bracket,
};
#[cfg(test)]
use event_rows::bracket_name;
use event_rows::refusal_name;
pub(crate) use event_rows::{
    DetailWindowEvent, render_close_refused_row, render_lineage_row, render_window_event,
};
pub(super) use event_rows::{render_aggregate_bracket, render_detail_rows};
#[cfg(test)]
pub(crate) use reserve::verify_reserve_inputs;
pub(crate) use reserve::{BanksBroad, BroadSession};
pub(super) use reserve::{accept_after_bracket, reserve_detail_window};
#[cfg(test)]
pub(super) use reserve::{
    accept_before_bracket, reserve_detail_window_on_banks,
    reserve_detail_window_on_banks_collecting,
};
use reserve::{bracket_health_defect, bracket_loss_mismatch, bracket_rows_match_plan};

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

#[cfg(test)]
mod tests;
