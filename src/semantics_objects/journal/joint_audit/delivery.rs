//! SPDX-License-Identifier: GPL-3.0-or-later
//! SPDX-FileCopyrightText: 2026 Denis Mingulov
//! split-from: src/semantics_objects/journal/joint_audit.rs

use super::*;

/// The adapter's per-domain input has no independent constructor. It borrows
/// the original frame audit, frontier and the actual selected receipt.
pub(in crate::semantics_objects::journal) struct AuditedDomainInput<'q> {
    pub(super) audit: &'q JournalAuditReceipt,
    pub(super) receipt: &'q BootstrapReceipt,
    pub(super) frontier: ConsumptionOrdinal,
}

impl<'q> AuditedDomainInput<'q> {
    pub(in crate::semantics_objects::journal) fn into_parts(
        self,
    ) -> (
        &'q JournalAuditReceipt,
        &'q BootstrapReceipt,
        ConsumptionOrdinal,
    ) {
        (self.audit, self.receipt, self.frontier)
    }
}

/// Borrowed negative authority minted only for immediate canonical delivery.
/// No Clone/Copy, supplied failure/H3 pair or production escape constructor.
pub(crate) struct AuditedFailure<'q> {
    pub(super) failure: &'q SealFailure,
    pub(super) originals: [Option<&'q SealFailure>; 3],
    pub(super) audit: &'q JournalAuditReceipt,
    pub(super) provenance: &'q RawProvenance,
    pub(super) frontier: ConsumptionOrdinal,
    pub(super) domain: ObjectDomain,
}

impl AuditedFailure<'_> {
    pub(crate) fn failure(&self) -> &SealFailure {
        self.failure
    }
    /// The largest void fence among the failures that apply to this
    /// domain. The selected failure wins by rank, which need not
    /// carry the largest fence (a fenceless failure can outrank a
    /// fenced void), so feeds record this maximum instead: every
    /// void's fence joins the running maximum.
    pub(crate) fn fence(&self) -> Option<u64> {
        self.originals
            .iter()
            .flatten()
            .filter_map(|failure| failure.fence)
            .max()
    }
    /// The gap of the failure carrying the largest applicable fence
    /// (first in slot order on ties): pairs with [`Self::fence`] so
    /// one void fanning out counts once however selection ranked it.
    pub(crate) fn fenced_gap(&self) -> Option<super::super::JournalGap> {
        let fence = self.fence()?;
        self.originals
            .iter()
            .flatten()
            .find(|failure| failure.fence == Some(fence))
            .map(|failure| failure.gap)
    }
    pub(crate) fn h3(&self) -> &H3DispositionEvidence {
        &self.audit.h3
    }
    pub(crate) fn domain(&self) -> ObjectDomain {
        self.domain
    }
    pub(crate) fn matches_ledger(&self, ledger: &StagingLedger) -> bool {
        self.provenance.matches_ledger(ledger)
    }

    pub(crate) fn disposition(&self) -> SealFailureDisposition {
        if self
            .originals
            .iter()
            .flatten()
            .any(|failure| disposition_of(failure.gap) == SealFailureDisposition::HistoryLoss)
            // This original audit failure has already fenced and disposed
            // H8 custody in reject_audit. Its retained H9 rows must receive
            // loss rather than exact-completed fallback. A seal-time
            // ResourceUnavailable with retained custody keeps its ordinary
            // Fallback disposition; the flag alone creates no failure.
            || (self.audit.resource_refused
                && self
                    .originals
                    .iter()
                    .flatten()
                    .any(|failure| failure.gap == JournalGap::ResourceUnavailable))
            || matches!(
                self.audit.h3,
                H3DispositionEvidence::StagedLoss { .. } | H3DispositionEvidence::Exhausted
            )
        {
            SealFailureDisposition::HistoryLoss
        } else {
            // Real loss above wins over a transient take: loss is
            // evidence, a failed take is its absence.
            self.failure.delivery_disposition()
        }
    }

    pub(in crate::semantics_objects::journal) fn validate_input(
        &self,
        adapter: &JournalAdapter,
        input: &AuditedDomainInput<'_>,
    ) -> Result<(), RawQuantumRefusal> {
        let producers = adapter
            .session
            .producers()
            .ok_or(RawQuantumRefusal::ForeignCapture)?;
        self.provenance.validate_owner(adapter, producers)?;
        if adapter.consumed_frontier() != self.frontier || input.frontier != self.frontier {
            return Err(RawQuantumRefusal::StaleFrontier);
        }
        if !std::ptr::eq(self.audit, input.audit)
            || self.domain != input.receipt.domain()
            || !self.failure.affects_domain(self.domain)
        {
            return Err(RawQuantumRefusal::DispositionMismatch);
        }
        Ok(())
    }
    #[cfg(test)]
    pub(crate) fn identity(&self) -> RawQuantumIdentity {
        self.provenance.identity()
    }
    #[cfg(test)]
    pub(crate) fn frontier(&self) -> ConsumptionOrdinal {
        self.frontier
    }
}

pub(super) fn failure_rank(failure: &SealFailure) -> u8 {
    // Contention-failed takes rank as retry, below real endings: a
    // transient take failure never masks a fallback or loss the
    // frame must deliver.
    match failure.delivery_disposition() {
        SealFailureDisposition::Retry => 0,
        SealFailureDisposition::Fallback => 1,
        SealFailureDisposition::HistoryLoss => 2,
    }
}

/// Whether a seal wait advances as future input instead of retrying:
/// claims, floors and corroborating returns can arrive in a later
/// quantum, so the immutable frame finishes and the next frame
/// retries with new input, instead of retrying until the lane-wide
/// no-progress bound stops every caller. Unbound staging stays retry
/// here: only a barrier made entirely of BEGINs in flight at the cut
/// advances, once per row, through
/// `JournalAdapter::take_unbound_in_flight_grace` (settled unbound
/// history only a void or a refusal disposal sheds); an awaited
/// terminal advances regardless of the wait.
pub(crate) fn seal_wait_advances_as_future(
    wait: super::super::SealWait,
    awaits_terminal: bool,
) -> bool {
    use super::super::SealWait;
    awaits_terminal
        || matches!(
            wait,
            SealWait::FreshBirthNoHistory
                | SealWait::AttributionPending
                | SealWait::FloorsPastFrontier
                | SealWait::AbandonReturnPending
                | SealWait::RefusedReturnPending
        )
}

/// Whether a failure-path yield made progress: it spent budget on
/// resumable work — effect spans, loss invalidation, a completed
/// census scan, or one staged-head disposition with more remaining —
/// so the per-pass bound resumes next visit. A yield with no spend
/// is budget starvation and stays stuck.
pub(crate) fn failure_yielded_is_progress(before: usize, remaining: usize) -> bool {
    remaining < before
}

impl<'q> AuditedFailure<'q> {
    pub(super) fn new(
        originals: [Option<&'q SealFailure>; 3],
        audit: &'q JournalAuditReceipt,
        provenance: &'q RawProvenance,
        frontier: ConsumptionOrdinal,
        domain: ObjectDomain,
    ) -> Option<Self> {
        let originals =
            originals.map(|failure| failure.filter(|failure| failure.affects_domain(domain)));
        let failure = originals
            .iter()
            .flatten()
            .copied()
            .max_by_key(|failure| failure_rank(failure))?;
        Some(Self {
            failure,
            originals,
            audit,
            provenance,
            frontier,
            domain,
        })
    }
}

/// Inline indices over the original owners. They grant no disposition without
/// the frame's borrowed failure, exact target, original H3 and ledger.
#[derive(Default)]
pub(in crate::semantics_objects::journal) struct FailureReplayCursor {
    pub(in crate::semantics_objects::journal) after: Option<super::super::JournalNativeKey>,
    pub(in crate::semantics_objects::journal) verified: usize,
    pub(in crate::semantics_objects::journal) suffix: Option<usize>,
    pub(in crate::semantics_objects::journal) consumed: usize,
    pub(super) slot: usize,
    pub(super) effect: usize,
    pub(super) invalidated: bool,
    pub(super) resource_failed: bool,
    /// Heads this delivery replayed (fallback rows) or disposed
    /// (history loss) across all its slices: the per-consumer totals
    /// the parked-consumer gap counts, since each slice alone sees
    /// only its own head.
    pub(super) replayed: usize,
    pub(super) disposed: usize,
    /// Stop-loss heads (D1/r4): staged admissions the verification
    /// recorded for counted-loss disposal at head consumption, keyed
    /// by admission (B5: keyed lookup, never a linear scan). Staged
    /// heads carry no native without an END, so verification
    /// records it; head consumption removes it. Bounded by the
    /// open table the verification already walks.
    pub(in crate::semantics_objects::journal) stop_loss: BTreeMap<u64, super::super::StopLossHead>,
    /// Planned stop-loss releases (B4): stale or unclaimed opens the
    /// walk classified, applied only after validation passes (the
    /// suffix is set). A refusal between classification and
    /// application changes nothing and counts nothing.
    pub(in crate::semantics_objects::journal) stop_loss_plan: Vec<super::super::PlannedStopRelease>,
    /// Unattributed stop-loss count (B2): unclaimed opens this
    /// delivery disposed that no single consumer owns. The close
    /// names them in one caller-less per-image row, never under a
    /// consumer; N5 skips the row when the count is 0.
    pub(in crate::semantics_objects::journal) stop_loss_unattributed: usize,
    /// This slice's head disposes as stop-loss (D1) instead of
    /// replaying: set by the completed-fallback head check when
    /// the head's open entry has no END under a capture-ended
    /// take, consumed by the shared tail.
    pub(in crate::semantics_objects::journal) stop_loss_dispose: bool,
    /// Stop-loss keyed lookups this delivery performed (B5 INV-2
    /// pin: one keyed lookup per consumed head, asserted in tests).
    #[cfg(test)]
    pub(in crate::semantics_objects::journal) stop_loss_lookups: usize,
}

impl FailureReplayCursor {
    /// Every head this delivery degraded across all its slices,
    /// replayed or disposed: the count both close disclosures name
    /// (the fallback fence and the parked consumer).
    pub(super) fn counted_units(&self) -> usize {
        self.replayed.saturating_add(self.disposed)
    }

    /// Take one recorded stop-loss head by admission (B5: keyed
    /// O(log n) lookup, never a scan). Counts lookups for the INV-2
    /// pin in test builds.
    pub(in crate::semantics_objects::journal) fn stop_loss_take(
        &mut self,
        admission: u64,
    ) -> Option<super::super::StopLossHead> {
        #[cfg(test)]
        {
            self.stop_loss_lookups = self.stop_loss_lookups.saturating_add(1);
        }
        self.stop_loss.remove(&admission)
    }
}

/// The real frame's two original negatives and bounded per-consumer cursor.
/// No public constructor, merged failure, cloned effects or reusable token.
pub(crate) struct FailureBatchDelivery<'q> {
    pub(super) audited: AuditedFailure<'q>,
    pub(in crate::semantics_objects::journal) cursor: &'q mut FailureReplayCursor,
    /// Watchdog park override: a parked consumer's retry-mapped
    /// failure delivers as a forced fallback (degrade with counted
    /// loss) instead of retrying, so the cursor advances past it.
    /// `None` delivers the failure's own disposition.
    pub(super) forced_disposition: Option<SealFailureDisposition>,
    /// The proof could not be read because its process has ended.
    pub(super) process_ended: bool,
}

/// Completion metadata minted from the SAME borrowed originals and cursor.
/// It cannot authorize a seal, replay, H3 acknowledgement or another history.
#[derive(Debug, PartialEq, Eq)]
pub(crate) struct NegativeDelivered {
    pub(super) domain: ObjectDomain,
    pub(super) disposition: SealFailureDisposition,
}

impl NegativeDelivered {
    pub(super) fn matches(&self, batch: &FailureBatchDelivery<'_>) -> bool {
        batch.negative_delivered().as_ref() == Some(self)
    }
}

impl<'q> FailureBatchDelivery<'q> {
    pub(crate) fn audited(&self) -> &AuditedFailure<'q> {
        &self.audited
    }

    /// The watchdog park override, if this delivery degrades a parked
    /// consumer instead of its failure's own disposition.
    pub(crate) fn forced_disposition(&self) -> Option<SealFailureDisposition> {
        self.forced_disposition
    }

    /// Take (and clear) this slice's stop-loss dispose flag (D1).
    /// The shared tail takes it on entry, so a slice that never
    /// pops (Held, Yielded) cannot leak it into a later head.
    pub(crate) fn take_stop_loss_dispose(&mut self) -> bool {
        std::mem::take(&mut self.cursor.stop_loss_dispose)
    }
    pub(crate) fn effects_complete(&self) -> bool {
        self.audited.originals[self.cursor.slot..]
            .iter()
            .all(Option::is_none)
    }
    pub(crate) fn negative_delivered(&self) -> Option<NegativeDelivered> {
        let disposition = self.audited.disposition();
        (self.effects_complete()
            && (disposition != SealFailureDisposition::HistoryLoss || self.cursor.invalidated))
            .then_some(NegativeDelivered {
                domain: self.audited.domain(),
                disposition,
            })
    }
    pub(crate) fn advance_effect(&mut self) -> Option<Option<&'q ObjectEffect>> {
        while self.cursor.slot < self.audited.originals.len() {
            let Some(failure) = self.audited.originals[self.cursor.slot] else {
                self.cursor.slot += 1;
                continue;
            };
            let effects = &failure.effects.effects;
            let effect = if self.cursor.effect < effects.len() {
                let effect = &effects[self.cursor.effect];
                self.cursor.effect += 1;
                Some(effect)
            } else if self.cursor.effect == 0 {
                None
            } else {
                return None;
            };
            if self.cursor.effect == effects.len() {
                self.cursor.slot += 1;
                self.cursor.effect = 0;
            }
            return Some(effect);
        }
        None
    }
    pub(crate) fn needs_loss_invalidation(&self) -> bool {
        !self.cursor.invalidated
    }
    pub(crate) fn loss_started(&mut self) {
        self.cursor.invalidated = true;
    }
    pub(crate) fn resource_failed(&self) -> bool {
        self.cursor.resource_failed
    }
    pub(crate) fn note_resource_failure(&mut self) {
        self.cursor.resource_failed = true;
    }
    /// Count one head this delivery replayed as a fallback row.
    pub(crate) fn note_head_replayed(&mut self) {
        self.cursor.replayed = self.cursor.replayed.saturating_add(1);
    }
    /// Count one head this delivery disposed as history loss.
    pub(crate) fn note_head_disposed(&mut self) {
        self.cursor.disposed = self.cursor.disposed.saturating_add(1);
    }
    /// Count one unclaimed open this delivery disposed as
    /// unattributed stop-loss (B2): owned by no consumer.
    pub(crate) fn note_unattributed_stop_loss(&mut self) {
        self.cursor.stop_loss_unattributed = self.cursor.stop_loss_unattributed.saturating_add(1);
    }
    /// Unattributed stop-loss disposals across all this delivery's slices.
    pub(crate) fn delivered_unattributed(&self) -> usize {
        self.cursor.stop_loss_unattributed
    }
    /// Heads replayed across all this delivery's slices.
    pub(crate) fn delivered_replayed(&self) -> usize {
        self.cursor.replayed
    }
    /// Heads disposed across all this delivery's slices.
    pub(crate) fn delivered_disposed(&self) -> usize {
        self.cursor.disposed
    }
    /// Heads replayed or disposed across all this delivery's slices.
    pub(crate) fn delivered_units(&self) -> usize {
        self.cursor.counted_units()
    }
    /// The process ended and none of its calls waited for this proof: its
    /// key history ends here, complete. There is no loss to tell.
    pub(crate) fn ended_without_loss(&self) -> bool {
        self.process_ended && self.delivered_units() == 0
    }
}

pub(super) struct SelectedBirth<'a, B> {
    pub(super) source: &'a mut B,
    pub(super) target: &'a JointFeedTarget,
    pub(super) binding: &'a SemanticCallerBinding,
}

impl<B: JointBirthEvidenceSource> BirthEvidenceSource for SelectedBirth<'_, B> {
    fn take_birth_evidence(
        &mut self,
        cut: crate::semantics_objects::journal::SealCut,
    ) -> Result<SessionBirthEvidence, crate::attach::BirthObservationRefusal> {
        self.source.take_for(self.target, self.binding, cut)
    }
}

pub(super) fn vector_capacity(required: usize) -> Option<usize> {
    if required == 0 {
        Some(0)
    } else {
        required.checked_mul(2).map(|capacity| capacity.max(4))
    }
}

/// Per-category effect counts one seal can emit, from the populations
/// at seal start. Every category is a hard upper bound on the matching
/// effects of any seal outcome, so the sum is the retained effect bound.
///
/// One seal applies its calls once, in place, to one model. Broad
/// actions (contradiction, void, session end, alias retirement,
/// uncertain mutation) emit at most once per object or session over the
/// whole seal, not once per call:
/// - `Retired`/`AccessEnded`/`Destroyed`: only a `Live` view ends, and an
///   ended view never becomes `Live` again (`end_view`, `destroy_view`).
/// - `Downgraded`: only a `Valid` view downgrades, and only allocation
///   makes a view `Valid` (`contradict`).
/// - `SessionEnded`: only a `Live` session ends (`end_session`).
/// - `MetadataInvalidated`: only a view holding an established or
///   conflicting field emits, and each invalidation needs an arming:
///   a pre-seal object arrives armed, `establish` re-arms at most one
///   view per input handle, and R2 promotion arms each view a
///   creation mints, at most one per result handle. So each object
///   present at seal start emits once for its state then, plus once
///   per input-handle establishment and once per result-handle
///   promotion.
///
/// Only staged begins (`adapter.staged.open()`) apply an action and mint records:
/// a refused begin applies none (`note_refused` only voids, a broad
/// action). Each applied call touches at most its input, result and find
/// handles, so it mints at most that many views; it mints at most one
/// session per session word, and the per-call slack below covers a
/// second.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(in crate::semantics_objects::journal) struct SealEffectBound {
    /// `Retired`, `AccessEnded` and `Destroyed`: once per object.
    pub(in crate::semantics_objects::journal) lifetime_ends: usize,
    /// `Downgraded`: once per object.
    pub(in crate::semantics_objects::journal) downgrades: usize,
    /// `SessionEnded`: once per session.
    pub(in crate::semantics_objects::journal) session_ends: usize,
    /// `MetadataInvalidated`: once per object plus once per
    /// input-handle re-establishment and once per result-handle
    /// promotion.
    pub(in crate::semantics_objects::journal) invalidations: usize,
    /// Every other effect of an applied seal: the per-call direct effects
    /// plus the seal-level settlement gaps.
    pub(in crate::semantics_objects::journal) direct: usize,
    /// A refused or voided seal that applies no call: one end per object
    /// and session plus two gaps per key. Never combined with the
    /// applied categories above.
    pub(in crate::semantics_objects::journal) loss: usize,
}

/// Seal-level gap effects that belong to no call: settlement emits at
/// most one refusal gap (unheld, ended, stale or prefix contradiction)
/// and one bootstrap refusal.
pub(super) const SEAL_LEVEL_GAPS: usize = 2;

impl SealEffectBound {
    pub(in crate::semantics_objects::journal) fn sample(
        adapter: &JournalAdapter,
        model: &ObjectSemantics,
    ) -> Option<Self> {
        let calls = adapter.staged.open().len();
        let (objects, sessions) = model.audit_loss_record_counts();
        let handles = MAX_INPUT_HANDLES
            .checked_add(MAX_RESULT_HANDLES)?
            .checked_add(MAX_FIND_HANDLES)?;
        let prospective_objects = objects.checked_add(calls.checked_mul(handles)?)?;
        let prospective_sessions = sessions.checked_add(calls)?;
        // state::apply_action selects one finite action. Per touched
        // handle, establishment may emit one conflict for each bounded
        // observation and one established summary; creation/first
        // observation, reference, destruction/retirement and
        // unresolved/gap each add at most one.
        let per_handle = MAX_TEMPLATE_ATTRIBUTES.checked_add(1)?.checked_add(4)?;
        // Direct per-call effects: the touched handles plus the session
        // first/open and call gap/unresolved summaries.
        let per_call = handles.checked_mul(per_handle)?.checked_add(4)?;
        Some(Self {
            lifetime_ends: prospective_objects,
            downgrades: prospective_objects,
            session_ends: prospective_sessions,
            // Each invalidation needs an arming: a pre-seal object
            // arrives armed (one per object), `establish` re-arms at
            // most one view per input handle, and R2 promotion arms
            // each view a creation mints, at most one per result
            // handle — a view created during the seal invalidates
            // without any `establish` once a later write in the same
            // seal reaches it.
            invalidations: objects
                .checked_add(calls.checked_mul(MAX_INPUT_HANDLES)?)?
                .checked_add(calls.checked_mul(MAX_RESULT_HANDLES)?)?,
            direct: calls.checked_mul(per_call)?.checked_add(SEAL_LEVEL_GAPS)?,
            loss: objects
                .checked_add(sessions)?
                .checked_add(adapter.domains.key_states().len().checked_mul(2)?)?,
        })
    }

    /// The retained effect count: an applied seal's categories, or a
    /// loss outcome, whichever is larger (a seal emits one or the other).
    pub(in crate::semantics_objects::journal) fn total(self) -> Option<usize> {
        let applied = self
            .lifetime_ends
            .checked_add(self.downgrades)?
            .checked_add(self.session_ends)?
            .checked_add(self.invalidations)?
            .checked_add(self.direct)?;
        Some(applied.max(self.loss))
    }
}

/// Retained result only; transition temporaries remain covered by the existing
/// serialized scratch reservation. Recompute from current populations before
/// EVERY seal: a previous domain may have grown the model since acquisition.
/// Linear in retained calls (see [`SealEffectBound`]). The settlement
/// appends straight into the retained effect vector, so no second
/// settlement-sized vector exists at any point.
pub(in crate::semantics_objects::journal) fn result_storage_bound(
    adapter: &JournalAdapter,
    model: &ObjectSemantics,
) -> Option<usize> {
    let effects = SealEffectBound::sample(adapter, model)?.total()?;
    allocation_bytes::<ObjectDomain>(adapter.domains.key_states().len())?
        .checked_add(allocation_bytes::<ObjectEffect>(vector_capacity(effects)?)?)?
        .checked_add(allocation_bytes::<SealedCall>(vector_capacity(
            adapter.staged.open().len(),
        )?)?)?
        .checked_add(allocation_bytes::<CallKey>(vector_capacity(
            adapter.staged.open().len(),
        )?)?)
}

pub(in crate::semantics_objects::journal) fn outcome_storage(
    outcome: &Result<SealSuccess, SealFailure>,
) -> Option<usize> {
    match outcome {
        Ok(seal) => allocation_bytes::<ObjectEffect>(seal.effects.effects.capacity())?
            .checked_add(allocation_bytes::<SealedCall>(
                seal.prefix.settled.capacity(),
            )?)?
            .checked_add(allocation_bytes::<super::super::SealReplayStep>(
                seal.prefix.replay_steps.capacity(),
            )?)?
            .checked_add(allocation_bytes::<CallKey>(seal.prefix.open.capacity())?),
        Err(failure) => failure_storage(failure),
    }
}

/// The original locator keeps its separately precharged lease. Counting it
/// here must not pretend it was also paid by the result-buffer reservation.
pub(super) fn lookup_storage(outcome: &Result<SealSuccess, SealFailure>) -> Option<usize> {
    match outcome {
        Ok(seal) => seal
            .prefix
            .replay_index
            .as_ref()
            .map_or(Some(0), |index| index.retained_bytes()),
        Err(_) => Some(0),
    }
}

/// The current-binding check a fresh positive seal needs: the target's
/// caller still binds this exact key (caller, image and domain tag).
pub(super) fn check_positive_binding(
    bindings: &crate::discovery::engine::inventory_coordinator::semantics::SemanticBindingSet,
    target: &JointFeedTarget,
) -> Result<(), RawQuantumRefusal> {
    let binding = bindings
        .get(target.caller())
        .ok_or(RawQuantumRefusal::Admission)?;
    let key = target.bootstrap().proof().key;
    let image = binding.image();
    if key.caller != binding.caller().0
        || key.cookie != image.task_cookie
        || key.exec != image.exec_id
        || key.domain_tag != binding.domain().journal_tag()
    {
        return Err(RawQuantumRefusal::Admission);
    }
    Ok(())
}

#[cfg(test)]
thread_local! {
    pub(super) static RECONCILE_PROBES: std::cell::Cell<usize> = const { std::cell::Cell::new(0) };
}

/// Take the owner's pending ingest-break void: its failure, its prepaid
/// lease and the bytes that lease paid.
pub(super) fn take_void(
    owner: &mut JointCaptureOwner,
) -> (Option<SealFailure>, Option<ResourceLease>, usize) {
    match owner.take_pending_void() {
        Some(void) => (Some(void.failure), Some(void.lease), void.bytes),
        None => (None, None, 0),
    }
}

/// Put the histories that end at a lost call beside the carried void: both
/// name exactly the consumers they end.
pub(super) fn with_lost_calls(
    void: Option<SealFailure>,
    lost: Option<(SealFailure, Option<u64>)>,
) -> (Option<SealFailure>, Option<u64>) {
    let Some((mut ended, filling)) = lost else {
        return (void, None);
    };
    if let Some(void) = void {
        ended.merge_scope_from(&void);
        ended.fence = ended.fence.max(void.fence);
        ended.effects.effects.extend(void.effects.effects);
    }
    (Some(ended), filling)
}

pub(super) fn failure_storage(failure: &SealFailure) -> Option<usize> {
    let domains = match &failure.scope {
        SealFailureScope::AffectedDomains(domains) => domains.capacity(),
        _ => 0,
    };
    allocation_bytes::<ObjectDomain>(domains)?.checked_add(allocation_bytes::<ObjectEffect>(
        failure.effects.effects.capacity(),
    )?)
}
