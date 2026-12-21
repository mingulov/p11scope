//! SPDX-License-Identifier: GPL-3.0-or-later
//! SPDX-FileCopyrightText: 2026 Denis Mingulov <denis@mingulov.com>
//! split-from: src/semantics_objects/journal.rs

use super::*;

/// One image's birth evidence: its first consumed ordinal in any form
/// and its first affecting ordinal (any journal record, or an ordinary
/// record naming a modeled, negative-only or unclassified function).
/// Ordinary records naming proved-irrelevant functions observe the image
/// without affecting it; a fork sighting of a child image always counts
/// as affecting (inherited provider state). Consumed-history facts:
/// voids never clear them. Exec-marker novelty stays strict (a fenced
/// past is still a past); the reseed fallback may attach-birth the
/// same image at/above the fence, and its seal still refuses staged
/// history the cut does not cover.
#[derive(Debug, Clone, Copy)]
pub(super) struct ImageSighting {
    pub(super) first_seen: u64,
    pub(super) first_affecting: Option<u64>,
    /// First sighting that carries provider history (a call): fork
    /// records sight the child (inheritance) but carry no calls and
    /// no mappings of its own, so they set `first_seen` (and
    /// `first_affecting`) without setting this. Exec novelty reads
    /// this: a fork-sighted exec is novel when no call precedes its
    /// cut, however the fork ring drains against the call journal.
    pub(super) first_history: Option<u64>,
}

/// Which rule mints a binding's next incarnation (see
/// [`JournalAdapter::successor_mint_rule`]).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(super) enum SuccessorRule {
    /// A fenced dead key with recorded dead-frame grounding.
    Death,
    /// New post-fence object proof ends the binding's quarantine.
    QuarantineEnd,
}

/// One key's attribution of its image's staged history at a frontier.
/// Death evidence for one dead journal key, kept outside the
/// size-pinned per-key state (only dead keys hold an entry): which
/// deaths were recorded and whether any refusal grounds in a
/// capable frame. A fresh incarnation mints only for recorded
/// deaths on a fenced key, never past a capable frame, and never
/// for test-posed flags without an entry. No ordinals: the dead key
/// never seals again, births cut at the current frontier, and claims
/// gate conversion, so a mint re-examines nothing regardless of when
/// the death landed relative to the fence.
#[derive(Debug, Default)]
pub(super) struct JournalDeathMarks {
    /// Refusal grounding: capable frame (never mints) or dead frame.
    pub(super) refused_capable: Option<bool>,
    /// Tainted (its confusion does not transfer domains).
    pub(super) tainted: bool,
    /// Clean close.
    pub(super) ended: bool,
    /// The proof-destroying fallback close that fenced this key, if
    /// any (see [`JournalAdapter::fence_destroyed_proof`]).
    pub(super) fallback: Option<FallbackFenceMark>,
    /// The begin ordinal of a call that began at or below the
    /// predecessor's fallback fence and had not returned by it, and
    /// so refused this successor's birth (`BootstrapMismatch`): a
    /// straddler of that close, never attributed. This key's own
    /// fallback close counts it as its own field (see
    /// [`FallbackFenceDecision::straddlers`]).
    pub(super) straddler: Option<u64>,
    /// The refusing seal stopped at its deciding mismatch with rows it
    /// never paid for still staged: more straddlers may sit there, so
    /// the close names its count as a lower bound
    /// ([`FallbackFenceDecision::straddlers_at_least`]).
    pub(super) straddlers_unscanned: bool,
}

/// One proof-destroying fallback close's fence on a dead key: the
/// close's frontier (the key's own fence, and the floor every
/// successor birth cuts at or above), the length of the unproductive
/// successor chain it ends, and the passes left before a successor
/// may mint.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) struct FallbackFence {
    pub(crate) fence: u64,
    pub(crate) chain: u32,
    pub(crate) wait: u32,
}

/// The stored form of a [`FallbackFence`]: the wait is kept as the
/// adapter Births-pass count at which it ends
/// ([`JournalAdapter::fallback_pass`]), so serving a pass is one
/// counter step and never visits the retained marks (INV-2: a pass
/// pays one unit however many fences are retained).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(super) struct FallbackFenceMark {
    pub(super) fence: u64,
    pub(super) chain: u32,
    pub(super) expires_at: u64,
}

/// What one proof-destroying fallback close decided (see
/// [`JournalAdapter::fence_destroyed_proof`]): the typed record the
/// close discloses as one gap.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) struct FallbackFenceDecision {
    /// The close's frontier: the closed key's fence and the floor
    /// every successor birth must cut at or above.
    pub(crate) fence: u64,
    /// Consecutive successors that died without ever sealing (not
    /// even an empty seal; zero: this key sealed, or was not such a
    /// successor).
    pub(crate) chain: u32,
    /// Passes before a successor may mint (zero: at once).
    pub(crate) backoff_passes: u32,
    /// Whether the death rule may mint past this key once it is dead:
    /// false when a refusal already grounds in a capable frame, which
    /// never mints (the binding then waits for quarantine-end proof).
    /// It names key-level death-rule eligibility only: an image taint
    /// still governs every later bind (`ImageTainted`, named there).
    pub(crate) successor_allowed: bool,
    /// Calls that began at or below the predecessor's fallback fence,
    /// returned after it and refused this key's birth: straddlers of
    /// the earlier close, never attributed. Named here beside the
    /// close's replayed or disposed `calls` (which may include it), so
    /// the loss names its cause instead of folding silently into this
    /// close's count. A seal stops at its first birth mismatch, so at
    /// most one per key: the exact count within the rows the seal
    /// paid for.
    pub(crate) straddlers: u32,
    /// The refusing seal stopped at its mismatch with rows past its
    /// charge unvisited, so `straddlers` is a lower bound: the gap
    /// prints `straddlers>=N` instead of an exact `straddlers=N`. Never
    /// an undercount presented as exact.
    pub(crate) straddlers_at_least: bool,
}

impl FallbackFenceDecision {
    /// The gap reason for this close, with the calls it disposed.
    pub(crate) fn gap_reason(&self, calls: u64) -> String {
        format!(
            "install_segment_fallback_fenced calls={calls} fence={} chain={} backoff_passes={} successor={} straddlers{}{}",
            self.fence,
            self.chain,
            self.backoff_passes,
            if self.successor_allowed {
                "minted"
            } else {
                "capable_frame"
            },
            if self.straddlers_at_least { ">=" } else { "=" },
            self.straddlers
        )
    }
}

/// The successor backoff after `chain` consecutive unproductive
/// successors: zero for none, else [`RESEED_COOLDOWN_PASSES`] doubled
/// per further one, never beyond its square (finite: a backoff always
/// ends, so the binding stays recoverable).
/// Passes a taint blocks its image before expiring (r17): a taint is
/// evidence of confusion, but eternal memory of a transient storm
/// (or a resolved ambiguity) wedges the image with
/// oracle-invisible coalesced repeats. One H0 horizon of
/// quarantine, then expiry drops the taint, prunes the tainted
/// era's unconsumed claims (named count), and fresh identities
/// attest again. Fresh contradictions restamp (continuous
/// corruption never expires into attribution).
pub(crate) const TAINT_TTL_PASSES: u64 = 16;

/// One taint whose pass quarantine expired: the image, its last
/// cause (for the typed expiry row), and how many tainted-era
/// claims the expiry pruned.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) struct ExpiredImageTaint {
    pub(crate) image: (u64, u64),
    pub(crate) cause: Option<TaintCause>,
    pub(crate) pruned_claims: usize,
    pub(crate) pass: u64,
}

/// One expired image awaiting its bounded sweep (fix3 B2): the
/// discovery-time cause and quarantine stamp, plus the
/// tainted-era claims pruned so far across slices.
#[derive(Debug, Clone, Copy)]
pub(super) struct SweepPendingTaint {
    pub(super) cause: Option<TaintCause>,
    pub(super) quarantined_at: u64,
    pub(super) pruned: usize,
}

/// One minted uses-quorum successor (fix2): the fresh key plus the
/// counted retirement it performed — how many live keys of the
/// stuck binding era-ended, and how many of their unconsumed claims
/// orphaned (for the typed recovery row; never stranded silent).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) struct UsesQuorumMint {
    pub(super) key: JournalDomainKey,
    pub(crate) retired: usize,
    pub(crate) orphaned_claims: usize,
}

/// Why a uses-quorum mint refused (fix2): every gate names itself
/// so the disclosure rows the typed cause (or stays silent under
/// the re-offer's own typed row when the episode already names it).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum UsesQuorumRefusal {
    /// No binding under (image, router, caller): genesis binds
    /// healthy without a successor.
    NoBinding,
    /// More than one domain tag shares (image, router, caller):
    /// refuse rather than mint on (or retire) the wrong binding.
    AmbiguousBinding,
    /// The binding's latest is productively live: no proof of
    /// death, so the key survives and its claims still convert.
    HealthyLive,
    /// Our own quorum successor is still the live latest of this
    /// void era: one successor per binding per era, no churn.
    AlreadyMinted,
    /// The image is tainted: the TTL quarantine goes first.
    TaintedImage,
    /// No void ever fenced history: pre-void eras never mint.
    Voidless,
    /// The domain-key budget is full: fail closed like attestation.
    KeysExhausted,
    /// The successor incarnation already exists (a race loser).
    KeyExists,
}

pub(super) fn fallback_backoff_passes(chain: u32) -> u32 {
    use crate::semantics_key_use::RESEED_COOLDOWN_PASSES as UNIT;
    if chain == 0 {
        return 0;
    }
    let doublings = chain - 1;
    let ceiling = UNIT.saturating_mul(UNIT);
    if doublings >= 32 {
        return ceiling;
    }
    UNIT.saturating_mul(1u32 << doublings.min(31)).min(ceiling)
}

/// Whether one unclaimed staged call's END sits at an H0 position the
/// audit shows already disposed: clean H3 coverage through it, no pending
/// floor at or below it, and below the allocation watermark. Admission
/// files the claim when it disposes the position, so a disposed position
/// without a claim can never gain one. A scripted audit without a
/// watermark (zero) never qualifies.
pub(super) fn admission_disposed_unclaimed(entry: &OpenEntry, audit: &JournalAuditReceipt) -> bool {
    let (Some(_), Some(origin)) = (entry.end, entry.collected_origin) else {
        return false;
    };
    let position = origin.position();
    let H3DispositionEvidence::Clean {
        staged_max,
        pending_floor,
    } = audit.h3
    else {
        return false;
    };
    staged_max >= position
        && pending_floor.is_none_or(|floor| floor > position)
        && position < audit.h0_below
}

/// Per-key adapter state: the current era, refusal stickiness, model
/// registration, the bootstrap cuts and bounded-loss uppers that gate
/// later seals, and the void fence (history at or below it is explicitly
/// lost, so later proof resumes at or above it).
#[derive(Debug, Default)]
pub(super) struct JournalDomainState {
    pub(super) era: u64,
    pub(super) refused: bool,
    /// A genuinely marked S1Only original was disposed for this retained
    /// exact key. This negative provenance survives image-independent voids;
    /// it never restores a live key, changes its era or authorizes a seal.
    pub(super) s1only_original_refused: bool,
    pub(super) tainted: bool,
    pub(super) era_ended: bool,
    /// A seal of this key settled a qualified successful `C_Finalize`
    /// that left nothing unfinished (the model's completed domain). The
    /// era is completed history: a later seal with nothing new for this
    /// key succeeds empty instead of refusing `DomainEnded`.
    pub(super) era_completed: bool,
    pub(super) sealed_through: u64,
    pub(super) bootstraps: BTreeMap<u64, u64>,
    /// The maximum recorded bounded-loss upper for this key. The fence
    /// needs the max alone, so no per-loss vector is retained.
    pub(super) bounded_upper: Option<u64>,
    pub(super) void_fence: u64,
    pub(super) model_registered: bool,
}

// ---------------------------------------------------------------------------
// Fault audit seam
// ---------------------------------------------------------------------------

/// Finite checked-fault read failure. Any failure withholds proof; it never
/// reads as a clean zero.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum FaultReadError {
    Unreadable,
    /// The cell exceeds the u32 domain: saturated, permanently disabling
    /// proof for this adapter.
    Saturated,
}

/// The checked-fault epoch reader the seal audits. Production reads the
/// session's mmapable fault cell through the existing instance maps; tests
/// script an equivalent cell. A read/CAS error is not a clean audit.
pub(crate) trait FaultEpoch {
    fn fault_epoch(&self) -> Result<u64, FaultReadError>;
}

impl FaultEpoch for crate::attach::InstanceMaps<'_> {
    fn fault_epoch(&self) -> Result<u64, FaultReadError> {
        let epoch = self.fault().map_err(|_| FaultReadError::Unreadable)?;
        if epoch > u64::from(u32::MAX) {
            return Err(FaultReadError::Saturated);
        }
        Ok(epoch)
    }
}

/// The genuine birth-witness kind behind a bootstrap: a real post-attach
/// exec-marker publication or a complete absence-then-appearance proof,
/// both Session-observed and carried by the birth grant. The kind is
/// grant-determined at [`BootstrapReceipt::attest`], backstopped against
/// retained sightings/audit truth, and re-verified by the seal; tests
/// script the grant to pin the seal's structural rules.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum BirthKind {
    ExecMarker,
    AbsenceAppearance,
    /// Late attach (DEMO-4): the image already existed (and may
    /// already have affected provider state) when the observer
    /// attached. The birth proves custody, image and closure at
    /// the attach cut only; it claims nothing about history at or
    /// below the cut, which the object model treats as
    /// first-observed / not attributed.
    AttachObserved,
}

/// Finite birth-attestation refusal.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum BirthRefusal {
    /// The image is tainted: no birth is verifiable for it.
    ImageTainted,
    /// The image was never sighted: a birth with zero observed history
    /// proves nothing.
    ImageUnknown,
    /// The receipt was attested under a different closure generation.
    ClosureStale,
    /// Exec-marker birth with the image sighted at or below the cut: the
    /// image predates its claimed birth.
    NoveltyBroken,
    /// Absence-appearance birth without complete absence: the image is
    /// unseen at the cut, unfenced affecting evidence sits at or below
    /// it, or an audit failure broke the clean chain since the fence.
    AbsenceUnproven,
    /// The Session birth evidence does not authorize this claim: wrong
    /// observed image, zero custody, a tripped admission latch, or a
    /// marker word inconsistent with the claimed kind and exec id.
    /// The seal reports the same refusal when fresh evidence moved
    /// since attestation.
    EvidenceMismatch,
    /// The birth cut is below explicitly voided history: the
    /// claimed-complete interval includes loss, so the birth refuses
    /// even when its key did not exist at the void.
    BelowVoidFence,
    /// Attach-observed birth whose retained chain broke after the
    /// attach cut (an audit failure above the cut and above the
    /// void fence): history the birth would certify is not clean.
    AttachHistoryBroken,
}

/// Session-observed native evidence behind a birth claim: the image
/// bound by the same held-custody proof, the `journal_bootstrap`
/// marker word read back with it, the admission-latch failure count,
/// the observed attach generation (the row's `exec_attach_gen` for an
/// exec birth, the negative scan's attach cell for absence), and the
/// held-custody generation. Private fields: production observation
/// mints only through the Session issuance capability; attestation
/// checks the grant's evidence and the seal re-checks FRESH evidence,
/// so native truth that moved between the two (a scope-dirtied
/// marker, a tripped latch, lost custody, a generation that moved
/// past the closure) refuses.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) struct SessionBirthEvidence {
    pub(super) image: (u64, u64),
    pub(super) marker_word: u64,
    pub(super) admission_failed: u64,
    pub(super) attach_generation: u64,
    pub(super) custody: u64,
}

impl SessionBirthEvidence {
    /// Production observation: only Session-owned attach code holds the
    /// native-evidence issuance token. Observation sites call this with words
    /// they read or derived from genuine Session producers. This evidence does
    /// not authorize a grant without the validated H0/absence association.
    #[allow(dead_code)] // No production caller until the joint seal tick lands.
    pub(crate) fn issue(
        _token: &crate::attach::SessionGrantToken,
        image: (u64, u64),
        marker_word: u64,
        admission_failed: u64,
        attach_generation: u64,
        custody: u64,
    ) -> Self {
        Self {
            image,
            marker_word,
            admission_failed,
            attach_generation,
            custody,
        }
    }

    #[cfg(test)]
    pub(crate) fn scripted(
        image: (u64, u64),
        marker_word: u64,
        admission_failed: u64,
        attach_generation: u64,
        custody: u64,
    ) -> Self {
        Self {
            image,
            marker_word,
            admission_failed,
            attach_generation,
            custody,
        }
    }

    /// Observed words, read back by tests pinning that observation
    /// carries the producers' words rather than supplied ones.
    #[cfg(test)]
    pub(crate) fn image(&self) -> (u64, u64) {
        self.image
    }

    #[cfg(test)]
    pub(crate) fn marker_word(&self) -> u64 {
        self.marker_word
    }

    #[cfg(test)]
    pub(crate) fn admission_failed(&self) -> u64 {
        self.admission_failed
    }

    #[cfg(test)]
    pub(crate) fn attach_generation(&self) -> u64 {
        self.attach_generation
    }

    #[cfg(test)]
    pub(crate) fn custody(&self) -> u64 {
        self.custody
    }

    /// Canonical valid evidence for one sealed receipt: the READY
    /// marker naming the proof image's exec id, or the unmarked word
    /// for absence; a clean latch, the receipt's closure generation,
    /// and live custody.
    #[cfg(test)]
    pub(crate) fn scripted_for_receipt(receipt: &BootstrapReceipt) -> Self {
        let proof = receipt.proof();
        Self::scripted_canonical(
            (proof.key.cookie, proof.key.exec),
            receipt.birth(),
            receipt.closure_generation(),
        )
    }

    /// Canonical valid evidence for one image, birth kind and closure
    /// generation: the READY marker naming the image's exec id (real
    /// native encoding), or the unmarked word for absence; a clean
    /// latch, the closure's generation, and live custody.
    #[cfg(test)]
    pub(crate) fn scripted_canonical(
        image: (u64, u64),
        birth: BirthKind,
        closure_generation: u64,
    ) -> Self {
        let marker_word = match birth {
            BirthKind::ExecMarker => p11scope_ebpf_common::journal_marker::ready_word(image.1),
            BirthKind::AbsenceAppearance | BirthKind::AttachObserved => 0,
        };
        Self {
            image,
            marker_word,
            admission_failed: 0,
            attach_generation: closure_generation,
            custody: 1,
        }
    }

    /// Canonical evidence with one substituted marker word: the seal
    /// re-check reads fresh words, so tests pin non-canonical words
    /// (a DIRTY word under attach-observed) through the same gate.
    #[cfg(test)]
    pub(crate) fn scripted_with_marker_word(
        image: (u64, u64),
        _birth: BirthKind,
        closure_generation: u64,
        marker_word: u64,
    ) -> Self {
        Self {
            image,
            marker_word,
            admission_failed: 0,
            attach_generation: closure_generation,
            custody: 1,
        }
    }
}

#[derive(Clone, Copy, PartialEq, Eq)]
pub(super) struct BirthStreamBinding {
    pub(super) native: NativeDomainId,
    pub(super) events: u64,
    pub(super) cursor: u64,
    pub(super) ledger: ledger::LedgerGeneration,
}
impl std::fmt::Debug for BirthStreamBinding {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("BirthStreamBinding(<private>)")
    }
}

/// Only the owning adapter resolves an actual original cursor boundary.
#[derive(Clone, Debug)]
pub(crate) struct JournalBirthCut {
    pub(super) binding: BirthStreamBinding,
    pub(super) ordinal: ConsumptionOrdinal,
}

impl JournalBirthCut {
    /// Test-only birth cut: birth-bearing receipt twins need a present
    /// cut the deferral twins never examine (only `birth_quantum`'s
    /// presence matters there). No wire meaning; never adapter-checked.
    #[cfg(test)]
    pub(crate) fn for_test(native: NativeDomainId, ledger: u64, ordinal: u64) -> Self {
        Self {
            binding: BirthStreamBinding {
                native,
                events: 0,
                cursor: 0,
                ledger: ledger::LedgerGeneration::for_test(ledger),
            },
            ordinal: ConsumptionOrdinal::for_test(ordinal),
        }
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum BirthCutRefusal {
    Foreign,
    Prefix,
    Gap,
    Ledger,
}

impl JournalAdapter {
    pub(crate) fn resolve_birth_cut(
        &mut self,
        cut: &crate::events::EventsConsumptionCut,
        producers: &crate::attach::SessionDrainProducers,
    ) -> Result<JournalBirthCut, BirthCutRefusal> {
        let ledger = self.ledger.generation().ok_or(BirthCutRefusal::Ledger)?;
        if !producers.matches_events(cut.events())
            || !self
                .resource_producers
                .as_ref()
                .is_some_and(|retained| retained.same_producers(producers))
        {
            return Err(BirthCutRefusal::Foreign);
        }
        if self.stream_broken || self.invalidated || self.stopped {
            // OD33/R-50 (v0.5.0): an S1-only lane links no
            // object-journal producer, so no Joint certification
            // depends on this stream. The disposal that broke it
            // already disclosed the loss; refusing every future
            // quantum would strand the run for one discarded
            // reservation. Re-sync the next quantum on a fresh
            // stream instead.
            //
            // A linked lane re-syncs only after an unlocalized raw
            // disposal (`invalidated`), whatever its cause: a malformed
            // record, a changed or unreadable fault counter, a
            // non-contiguous cut, a failed collection or an image-0
            // record. The dispose-side disposal already refused every
            // key (their Joint output stays lossy, never recovered),
            // while the ingest-break void fenced the consumed history
            // without refusing; both voided all staged custody and
            // disclosed their named gap. Fencing the
            // consumed interval makes every later birth name a cut at
            // or above it (births strictly below refuse), so nothing in
            // the lost window is ever certified. A break without that
            // disposal (staged custody still held across the hole) keeps
            // the fail-closed refusal here; the Joint machine first ends
            // it through `JointCaptureOwner::void_ingest_break`, which
            // performs that disposal, so S1 continues. A spent
            // consumption ordinal (`consumed_through == MAX`, which
            // leaves no frontier to fence) and a stopped adapter keep
            // the fail-closed refusal.
            let linked = producers.journal_linked();
            let resyncs = !self.stopped
                && (!linked || (self.invalidated && self.consumed_through != u64::MAX));
            if !resyncs {
                return Err(BirthCutRefusal::Gap);
            }
            if linked {
                let fenced = (*self.voided_through).max(self.consumed_through);
                *self.voided_through.edit() = fenced;
                // Diagnostic-only (Task 0): the re-sync above fenced
                // one void. The fence is unchanged.
                self.void_resync = self.void_resync.saturating_add(1);
            }
            self.stream_broken = false;
            self.invalidated = false;
            self.stream_boundary = Some(cut.clone());
        }
        match &self.stream_boundary {
            Some(boundary) if boundary.same_boundary(cut) => {}
            None if self.consumed_through == 0 && cut.is_initial() => {
                self.stream_boundary = Some(cut.clone());
            }
            _ => return Err(BirthCutRefusal::Prefix),
        }
        Ok(JournalBirthCut {
            binding: BirthStreamBinding {
                native: producers.native_domain(),
                events: producers.events_id(),
                cursor: cut.cursor(),
                ledger,
            },
            ordinal: self.consumed_frontier(),
        })
    }

    pub(crate) fn accepts_birth_cut(&self, cut: &JournalBirthCut) -> bool {
        !self.stream_broken
            && !self.invalidated
            && !self.stopped
            && self.ledger.generation() == Some(cut.binding.ledger)
            && cut.ordinal.0 <= self.consumed_through
            && self.stream_boundary.as_ref().is_some_and(|boundary| {
                boundary.cursor() == cut.binding.cursor
                    && boundary.events().id() == cut.binding.events
            })
            && self.resource_producers.as_ref().is_some_and(|producers| {
                producers.native_domain() == cut.binding.native
                    && producers.events_id() == cut.binding.events
            })
    }

    pub(crate) fn quiet_sighting_at(&self, image: ImageIdentity, cut: &JournalBirthCut) -> bool {
        self.accepts_birth_cut(cut)
            && self
                .sightings
                .get(&(image.task_cookie, image.exec_id))
                .is_some_and(|sighting| {
                    sighting.first_seen <= cut.ordinal.0
                        && sighting.first_affecting.is_none_or(|at| at > cut.ordinal.0)
                })
    }
}

impl JournalBirthCut {
    pub(crate) fn same_stream(&self, other: &Self) -> bool {
        self.binding == other.binding
    }
}

/// A Session-owned birth grant: the claimed proof, birth kind, cut and
/// closure generation, plus the Session-observed native evidence the
/// claim was attested under (exec marker publication/readback or
/// held-custody absence/appearance). Production mint requires the
/// original validated H0/absence association, so native freshness and stream
/// inference alone can never birth; the fields stay private, attestation checks
/// the bundled evidence, and the seal re-checks fresh evidence against retained
/// truth.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) struct SessionBirthGrant {
    pub(super) proof: JournalDomainProof,
    pub(super) birth: BirthKind,
    pub(super) birth_cut: u64,
    pub(super) closure_generation: u64,
    pub(super) evidence: SessionBirthEvidence,
    pub(super) stream: Option<BirthStreamBinding>,
}

impl SessionBirthGrant {
    /// Production mint consumes the H0 owner's opaque authorization. Its exact
    /// proof, birth kind, stream cut, closure and native evidence were checked
    /// together; callers cannot replace one word or mint from a freshness probe.
    #[allow(dead_code)] // No production caller until the joint seal tick lands.
    pub(crate) fn issue(authorization: crate::semantic_capture::ValidatedH0Birth) -> Self {
        let (proof, birth, birth_cut, closure_generation, evidence) = authorization.into_parts();
        Self {
            proof,
            birth,
            birth_cut: birth_cut.ordinal.0,
            closure_generation,
            evidence,
            stream: Some(birth_cut.binding),
        }
    }

    #[cfg(test)]
    pub(crate) fn issue_for_native_row_test(
        _token: &crate::attach::SessionGrantToken,
        proof: JournalDomainProof,
        birth: BirthKind,
        birth_cut: u64,
        closure_generation: u64,
        evidence: SessionBirthEvidence,
    ) -> Self {
        Self::scripted_with_evidence(proof, birth, birth_cut, closure_generation, evidence)
    }

    #[cfg(test)]
    pub(crate) fn scripted(
        proof: JournalDomainProof,
        birth: BirthKind,
        birth_cut: u64,
        closure_generation: u64,
    ) -> Self {
        let image = (proof.key.cookie, proof.key.exec);
        Self {
            proof,
            birth,
            birth_cut,
            closure_generation,
            evidence: SessionBirthEvidence::scripted_canonical(image, birth, closure_generation),
            stream: None,
        }
    }

    #[cfg(test)]
    pub(crate) fn scripted_with_evidence(
        proof: JournalDomainProof,
        birth: BirthKind,
        birth_cut: u64,
        closure_generation: u64,
        evidence: SessionBirthEvidence,
    ) -> Self {
        Self {
            proof,
            birth,
            birth_cut,
            closure_generation,
            evidence,
            stream: None,
        }
    }
}

/// A Session-owned closure grant: the live endpoint-set generation just
/// installed by successful attachment/readback. Observed from the
/// sealed attachment, never supplied: only a real sealing mints a
/// generation, so a supplied integer cannot advance the closure.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) struct SessionClosureGrant {
    pub(super) generation: u64,
}

impl SessionClosureGrant {
    /// Observe the sealed attachment's generation: the joint tick
    /// installs this per quantum, so the installed closure always
    /// names a real sealed endpoint set.
    pub(crate) fn observe(attachment: &crate::attach::AttachedSemanticSet) -> Self {
        Self {
            generation: attachment.generation(),
        }
    }
}

/// A Session-owned drain↔domain association: the native domain tag
/// from an admission the Session's authority minted, bound to the
/// EVENTS-map identity of the Session's own retained EVENTS domain.
/// Mints only through [`SessionDrainGrant::observe`] from the
/// Session's retained producer pair — there is deliberately no
/// scripted seam, so a bare integer, a presented drain's claim, or a
/// spliced foreign admission can never become binding authority. The
/// joint tick mints this from its retained producers per Session and
/// binds it before collecting; tests traverse the same mint with
/// their retained test producers.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) struct SessionDrainGrant {
    pub(super) domain_tag: u64,
    pub(super) events_id: u64,
}

/// Finite Session-drain-mint refusal.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum DrainMintRefusal {
    /// The admission names another native domain than the Session
    /// retaining the EVENTS identity: a spliced foreign pair mints
    /// nothing.
    ForeignAdmission,
}

impl SessionDrainGrant {
    /// Read-only association metadata, not allocation or cursor authority.
    /// Q must separately retain the Session's real producers and cursor cut.
    pub(crate) fn matches_producers(
        &self,
        producers: &crate::attach::SessionDrainProducers,
    ) -> bool {
        self.domain_tag == producers.native_domain().journal_tag()
            && self.events_id == producers.events_id()
    }

    /// Mint the association through the Session retaining both the
    /// native and EVENTS identities: the admission is checked against
    /// THAT Session (its native domain must equal the retained one),
    /// and the EVENTS identity always comes from the retained domain
    /// — never from a presented drain, never from an independently
    /// supplied half. A spliced foreign pair refuses at mint.
    pub(crate) fn observe(
        producers: &crate::attach::SessionDrainProducers,
        admitted: &AdmittedInstanceCall,
    ) -> Result<Self, DrainMintRefusal> {
        let (domain, _image, _router, _caller) = admitted.journal_binding();
        // Common ownership: the admission must name the retained
        // native domain — the Session that retains the EVENTS
        // identity it binds. A spliced foreign admission mints
        // nothing.
        if domain != producers.native_domain() {
            return Err(DrainMintRefusal::ForeignAdmission);
        }
        Ok(Self {
            domain_tag: domain.journal_tag(),
            events_id: producers.events_id(),
        })
    }

    /// The associated native domain tag, from the admission.
    #[cfg(test)]
    pub(crate) fn domain_tag(&self) -> u64 {
        self.domain_tag
    }

    /// The associated EVENTS-map identity, from the retained domain.
    #[cfg(test)]
    pub(crate) fn events_id(&self) -> u64 {
        self.events_id
    }
}

impl JournalAdapter {
    /// ExecMarker cut backdate for scan-delayed exec detection. The
    /// quantum birth cut is minted at the consumed frontier when the
    /// birth is attempted, but a scan-detected exec is attempted a
    /// quantum after the exec: a short-lived caller's first calls
    /// are already consumed below the cut, so novelty would falsely
    /// break. Same-image records necessarily postdate the exec in
    /// time, so the cut backdates to the cookie's mint: the earliest
    /// fork-only sighting of this cookie strictly before the image's
    /// own first sighting. A fork carries no provider history, and
    /// cookies are never reused, so history below the mint is
    /// impossible-in-time (still refused: misassignment); history at
    /// or above it is this process's own. No backdate without a
    /// strictly-earlier fork-only sighting (daemons, ring-reordered
    /// fork/call, pre-exec calls keep the quantum cut), never above
    /// the quantum cut, and never below the key fence (void-reseed
    /// keeps its NoveltyBroken path instead of a fence refusal).
    /// Other birth kinds keep their exact cut.
    pub(super) fn exec_marker_cut(
        &self,
        proof: &JournalDomainProof,
        birth: BirthKind,
        cut: u64,
        fenced_through: u64,
    ) -> u64 {
        if birth != BirthKind::ExecMarker {
            return cut;
        }
        let image = (proof.key.cookie, proof.key.exec);
        let own_first = self
            .sightings
            .get(&image)
            .map(|sighting| sighting.first_seen)
            .unwrap_or(u64::MAX);
        let mint = self
            .sightings
            .range((image.0, 0)..=(image.0, u64::MAX))
            .filter(|(_, sighting)| {
                sighting.first_history.is_none() && sighting.first_seen < own_first
            })
            .map(|(_, sighting)| sighting.first_seen)
            .min();
        mint.map(|at| cut.min(at.max(fenced_through)))
            .unwrap_or(cut)
    }

    /// Verify one Session-granted birth claim: its native evidence
    /// first, then the retained sightings/audit backstop. Shared by
    /// production attestation (grant-bundled evidence) and the seal's
    /// re-verification (fresh evidence), so native truth that moved
    /// between the two still refuses. The evidence is the birth
    /// authority; the backstop only refuses grants inconsistent with
    /// retained truth — it never births on its own. `fenced_through`
    /// is the key's void fence: absence requires zero UNFENCED
    /// affecting evidence at or below the cut and a chain unbroken
    /// since the fence. Exec-marker novelty stays strict: a fenced
    /// past is still a past. `closure_generation` is the live closure
    /// the birth is claimed under: the observed attach generation —
    /// the row's `exec_attach_gen` for an exec birth, the negative
    /// scan's attach cell for absence — must equal it (the witness
    /// ran under this closure).
    pub(super) fn verify_birth(
        &self,
        proof: &JournalDomainProof,
        birth: BirthKind,
        birth_cut: u64,
        fenced_through: u64,
        evidence: &SessionBirthEvidence,
        closure_generation: u64,
    ) -> Result<(), BirthRefusal> {
        let image = (proof.key.cookie, proof.key.exec);
        // Native evidence first: the observed image must be this one,
        // custody must bind a live held proof, the admission latch must
        // be clean, the observed attach generation must be the live
        // closure's, and the marker word must authorize the claimed
        // kind under the real native encoding: READY naming the
        // image's full exec id for an exec birth, or the exactly
        // unmarked word for absence. Invalid or mismatched states
        // refuse; DIRTY is consistent only with attach-observed
        // (lost prefix, counted); zero custody binds nothing.
        if evidence.image != image || evidence.custody == 0 || evidence.admission_failed != 0 {
            return Err(BirthRefusal::EvidenceMismatch);
        }
        if evidence.attach_generation != closure_generation {
            return Err(BirthRefusal::EvidenceMismatch);
        }
        let marker_ok = match birth {
            BirthKind::ExecMarker => {
                p11scope_ebpf_common::journal_marker::read_word(evidence.marker_word)
                    == p11scope_ebpf_common::journal_marker::MarkerRead::Ready(image.1)
            }
            BirthKind::AbsenceAppearance => evidence.marker_word == 0,
            // Attach claims no exec publication: the unmarked word,
            // this image's own READY word, or a DIRTY word are the
            // states consistent with it. DIRTY proves a lost prefix,
            // which attach-observed accounts as not-attributed; it
            // never authorizes exec or absence. Invalid or another
            // exec's READY refuse — the marker proves a different
            // story.
            BirthKind::AttachObserved => {
                evidence.marker_word == 0
                    || p11scope_ebpf_common::journal_marker::read_word(evidence.marker_word)
                        == p11scope_ebpf_common::journal_marker::MarkerRead::Ready(image.1)
                    || p11scope_ebpf_common::journal_marker::read_word(evidence.marker_word)
                        == p11scope_ebpf_common::journal_marker::MarkerRead::Dirty
            }
        };
        if !marker_ok {
            return Err(BirthRefusal::EvidenceMismatch);
        }
        if self.image_taint_blocks(image, fenced_through) {
            return Err(BirthRefusal::ImageTainted);
        }
        let Some(sighting) = self.sightings.get(&image) else {
            return Err(BirthRefusal::ImageUnknown);
        };
        match birth {
            BirthKind::ExecMarker => {
                // Novelty is about provider history, not sightings: a
                // fork-sighted exec is novel when no call precedes its
                // cut. (`first_seen` would break on fork-drain order:
                // a promptly drained fork predates the cut while a
                // late one does not, for identical callers.)
                if sighting.first_history.is_some_and(|at| at <= birth_cut) {
                    return Err(BirthRefusal::NoveltyBroken);
                }
            }
            BirthKind::AbsenceAppearance => {
                if sighting.first_seen > birth_cut
                    || sighting
                        .first_affecting
                        .is_some_and(|at| at <= birth_cut && at > fenced_through)
                    || self
                        .last_audit_failure
                        .is_some_and(|at| at >= sighting.first_seen && at > fenced_through)
                {
                    return Err(BirthRefusal::AbsenceUnproven);
                }
            }
            BirthKind::AttachObserved => {
                // Pre-cut sightings and affecting history are the
                // point of this kind (they are disclosed as
                // first-observed / not attributed downstream); only
                // a chain break above the cut refuses.
                if self
                    .last_audit_failure
                    .is_some_and(|at| at > birth_cut && at > fenced_through)
                {
                    return Err(BirthRefusal::AttachHistoryBroken);
                }
            }
        }
        Ok(())
    }

    /// Install the closure generation from a Session-owned grant after
    /// an attachment change alters the retained endpoint set. Monotonic:
    /// a regression is refused and the generation stays. Existing
    /// receipts and audits under older generations refuse as stale; only
    /// fresh Session-granted attestation under the live generation
    /// seals. A supplied integer never advances the closure: production
    /// grants mint only through the H0 owner's validated association.
    pub(crate) fn install_closure_grant(&mut self, grant: &SessionClosureGrant) -> bool {
        if grant.generation < self.closure_generation {
            return false;
        }
        self.closure_generation = grant.generation;
        true
    }

    /// Read-only twin of the key-binding refusal checks: which refusal
    /// one admission's Joint bind would hit, without inserting a key.
    /// The pre-grant staging pass discloses through this; production
    /// binding shares it so the disclosure can never drift from the
    /// bind it names.
    pub(crate) fn probe_admitted_key(
        &self,
        admitted: &AdmittedInstanceCall,
    ) -> Result<(), AttestationRefusal> {
        if self.stopped || self.invalidated {
            return Err(AttestationRefusal::Stopped);
        }
        let key = self.resolve_binding_key(admitted);
        let fresh = !self.keys.contains_key(&key);
        let fenced_through = self.key_resume_fence(key);
        if self.image_taint_blocks((key.cookie, key.exec), fenced_through)
            && self.quarantine_end_applies(admitted).is_none()
        {
            return Err(AttestationRefusal::ImageTainted);
        }
        if fresh
            && let Some(siblings) = self.image_keys.get(&(key.cookie, key.exec))
            && siblings.iter().any(|sibling| {
                // A second live key refuses only beside a live,
                // registered sibling whose conversion still blocks
                // rebirth (actively converting, or fenced by no
                // global void: scoped fences never exempt). Dead,
                // tainted, ended and unregistered siblings hold no
                // live conversion to re-examine, so the liveness and
                // registration gates come first; with them, this
                // covers the re-entry rule too.
                sibling != &key
                    && self.key_is_live(*sibling)
                    && self.keys[sibling].model_registered
                    && self.sibling_blocks_rebirth(*sibling)
            })
        {
            return Err(AttestationRefusal::ImageSealed);
        }
        if fresh && self.keys.len() >= self.limits.domain_keys {
            return Err(AttestationRefusal::KeysExhausted);
        }
        Ok(())
    }

    /// Resolve one admission binding to its effective journal key: the
    /// live incarnation when one is live; else a fresh incarnation when
    /// every retained incarnation is permanently dead
    /// (refused/tainted/ended, never merely image-quarantined) and the
    /// latest is void-fenced past everything it sealed with every
    /// recorded death inside the fence, or when the admission ends the
    /// binding's quarantine with new post-fence object proof; else the
    /// latest retained incarnation (dead: binds keep returning it and
    /// its seals keep refusing). At most one incarnation per binding
    /// is ever live.
    /// Retained incarnations of one admission binding: the live one
    /// when any is live, and the latest minted. One indexed lookup
    /// (`binding_latest`, kept at mint) finds both, since only the
    /// latest incarnation can be live; the image key list is never
    /// walked per bind (INV-2).
    pub(super) fn binding_incarnations(
        &self,
        base: JournalDomainKey,
    ) -> (Option<JournalDomainKey>, Option<JournalDomainKey>) {
        #[cfg(test)]
        self.binding_resolutions
            .set(self.binding_resolutions.get().saturating_add(1));
        let latest = self
            .binding_latest
            .get(&JournalDomainKey {
                incarnation: 0,
                ..base
            })
            .copied();
        let live = latest.filter(|key| self.key_is_live(*key));
        #[cfg(test)]
        debug_assert_eq!(
            (live, latest),
            self.binding_incarnations_by_scan(base),
            "the binding index matches the image key list"
        );
        (live, latest)
    }

    /// Record one bound key's domain tag under its (image,
    /// router, caller) triple. Called beside both production
    /// `image_keys` appends; tests posing keys directly maintain it
    /// the same way. Ambiguity sticks: once two tags share a
    /// triple, the append-only history keeps them shared.
    pub(super) fn note_binding_domain_tag(&mut self, key: JournalDomainKey) {
        let triple = ((key.cookie, key.exec), key.router, key.caller);
        self.binding_domain_tags
            .entry(triple)
            .and_modify(|slot| {
                if *slot != DomainTagResolution::Unique(key.domain_tag) {
                    *slot = DomainTagResolution::Ambiguous;
                }
            })
            .or_insert(DomainTagResolution::Unique(key.domain_tag));
    }

    /// Test oracle: the former full walk of the image's key list.
    #[cfg(test)]
    pub(super) fn binding_incarnations_by_scan(
        &self,
        base: JournalDomainKey,
    ) -> (Option<JournalDomainKey>, Option<JournalDomainKey>) {
        let mut live = None;
        let mut latest = None;
        if let Some(siblings) = self.image_keys.get(&(base.cookie, base.exec)) {
            for sibling in siblings {
                if !sibling.same_binding(&base) {
                    continue;
                }
                if live.is_none() && self.key_is_live(*sibling) {
                    live = Some(*sibling);
                }
                latest = Some(*sibling);
            }
        }
        (live, latest)
    }

    /// Test oracle: the former tag-resolution scan over the image's
    /// key list. Every test mint differentially checks the tag
    /// index against this.
    #[cfg(test)]
    pub(super) fn resolve_binding_tag_by_scan(
        &self,
        image: (u64, u64),
        router: u64,
        caller: u32,
    ) -> Option<DomainTagResolution> {
        let mut domain_tag = None;
        let mut ambiguous = false;
        if let Some(keys) = self.image_keys.get(&image) {
            for key in keys {
                if key.router == router && key.caller == caller {
                    match domain_tag {
                        None => domain_tag = Some(key.domain_tag),
                        Some(kept) if kept == key.domain_tag => {}
                        Some(_) => {
                            ambiguous = true;
                            break;
                        }
                    }
                }
            }
        }
        if ambiguous {
            Some(DomainTagResolution::Ambiguous)
        } else {
            domain_tag.map(DomainTagResolution::Unique)
        }
    }

    /// Test oracle: the former per-key orphan scan over the claim
    /// store. Every test mint differentially checks the per-key
    /// claim index against this.
    #[cfg(test)]
    pub(super) fn orphaned_claims_by_scan(&self, key: &JournalDomainKey) -> usize {
        self.claims
            .values()
            .filter_map(|claimants| claimants.get(key))
            .map(VecDeque::len)
            .sum()
    }

    /// Test-only full differential: the whole per-key claim index
    /// matches a full claim-store scan. Twins call this after
    /// filing, pruning and volume poses.
    #[cfg(test)]
    pub(super) fn check_claims_by_key(&self) {
        let mut scanned: BTreeMap<JournalDomainKey, usize> = BTreeMap::new();
        for claimants in self.claims.values() {
            for (key, mine) in claimants {
                if !mine.is_empty() {
                    *scanned.entry(*key).or_insert(0) += mine.len();
                }
            }
        }
        assert_eq!(
            self.claims_by_key, scanned,
            "the per-key claim index matches the claim store"
        );
    }

    /// Count one filed claim under its key (fix3 B2).
    pub(super) fn index_claim(&mut self, key: JournalDomainKey) {
        *self.claims_by_key.entry(key).or_insert(0) += 1;
    }

    /// Drop one consumed/pruned claim from its key's count (fix3
    /// B2); zero-count keys leave the map. Fail loud on drift:
    /// every test mint differentially checks this index against a
    /// full scan, so production drift is a bug, never a count.
    pub(super) fn unindex_claim(&mut self, key: JournalDomainKey) {
        let count = self
            .claims_by_key
            .get_mut(&key)
            .expect("removed claim was indexed");
        *count -= 1;
        if *count == 0 {
            self.claims_by_key.remove(&key);
        }
    }

    /// Drop several removed claims from one key's count (fix3 B2).
    pub(super) fn unindex_claims(&mut self, key: JournalDomainKey, removed: usize) {
        let count = self
            .claims_by_key
            .get_mut(&key)
            .expect("removed claims were indexed");
        *count -= removed;
        if *count == 0 {
            self.claims_by_key.remove(&key);
        }
    }

    pub(super) fn resolve_binding_key(&self, admitted: &AdmittedInstanceCall) -> JournalDomainKey {
        let (domain, image, router, caller) = admitted.journal_binding();
        let base = JournalDomainKey {
            domain_tag: domain.journal_tag(),
            caller: caller.0,
            cookie: image.task_cookie,
            exec: image.exec_id,
            router: router.get(),
            incarnation: 0,
        };
        let (live, latest) = self.binding_incarnations(base);
        if let Some(key) = live {
            // A fallback-fenced live key whose backoff is served mints
            // past itself on fresh object proof (quarantine-end, decided
            // by the same mint rule as every other mint): the fence
            // disposed its unknown history with counts and the wait paced
            // it, so the halt ends instead of dooming same-proof births
            // forever. Every other live key binds directly.
            if self.successor_mint_rule(admitted, key, false) == Some(SuccessorRule::QuarantineEnd)
            {
                return JournalDomainKey {
                    incarnation: key.incarnation.saturating_add(1),
                    ..key
                };
            }
            return key;
        }
        let Some(last) = latest else {
            return base;
        };
        let permanently_dead = self
            .keys
            .get(&last)
            .is_some_and(|state| state.refused || state.tainted || state.era_ended);
        // No live incarnation exists here, so quarantine-end needs no
        // separate liveness check: the death rule mints for recorded
        // dead-frame dooms, and quarantine-end mints for anything
        // blocked (image-tainted or dead with recorded grounding)
        // when this admission carries new post-fence object proof.
        if self
            .successor_mint_rule(admitted, last, permanently_dead)
            .is_some()
        {
            JournalDomainKey {
                incarnation: last.incarnation.saturating_add(1),
                ..last
            }
        } else {
            last
        }
    }

    /// Whether an abandonment reason proves its provider frame dead
    /// (an exec or exit teardown): only a dead frame's doom mints a
    /// fresh incarnation under the death rule. Every other unbounded
    /// reason leaves a capable frame whose unknown effects could
    /// interact with any future history, so its doom mints only on
    /// new post-fence object proof (quarantine-end).
    pub(super) fn abandon_proves_frame_dead(reason: u32) -> bool {
        reason == p11scope_ebpf_common::object_journal::JOURNAL_REASON_EXEC_EXIT
    }

    /// Whether a fresh incarnation may mint for a permanently dead
    /// key: some void fenced it, every death is recorded, and no
    /// refusal grounds in a capable frame. Unlike the sibling rule
    /// (a live sibling keeps sealing, so its fence must cover its
    /// sealed history), a dead key never seals again, so neither the
    /// fence position relative to its sealed history nor the death
    /// position relative to the fence matters: births cut at the
    /// current frontier and claims gate conversion.
    pub(super) fn incarnation_mint_eligible(&self, latest: JournalDomainKey) -> bool {
        self.keys.get(&latest).is_some_and(|state| {
            state.void_fence > 0
                && (!state.refused
                    || self
                        .death_marks
                        .get(&latest)
                        .is_some_and(|marks| marks.refused_capable == Some(false)))
                && (!state.tainted
                    || self
                        .death_marks
                        .get(&latest)
                        .is_some_and(|marks| marks.tainted))
                && (!state.era_ended
                    || self
                        .death_marks
                        .get(&latest)
                        .is_some_and(|marks| marks.ended))
        })
    }

    /// The one owner of the doom/successor decision: which rule, if
    /// any, mints a fresh incarnation past the binding's latest key
    /// (no live incarnation exists, or the live one is fenced with its
    /// backoff served). The death rule mints for a fenced dead key with
    /// recorded dead-frame grounding — fenced by a void
    /// ([`Self::fence_void`]) or by a proof-destroying fallback close
    /// ([`Self::fence_destroyed_proof`]); quarantine-end mints for
    /// anything blocked (image-tainted, dead with recorded grounding,
    /// or live with a served fallback fence) when the admission carries
    /// new post-fence object proof. A key whose fallback close still serves
    /// its successor backoff mints under neither rule until the backoff
    /// ends ([`Self::tick_fallback_backoff`]). Every mint in
    /// [`Self::resolve_binding_key`] decides through this function. The
    /// other callers consult parts of it: the fallback close only sets
    /// the fence and backoff the rule reads
    /// ([`Self::fence_destroyed_proof`]); the birth probe reads the
    /// backoff clause alone ([`Self::successor_backoff_for`]); and
    /// [`Self::probe_admitted_key`]'s taint bypass reads quarantine-end
    /// eligibility without the backoff gate, so during a backoff it may
    /// bind the dead key (whose proof then refuses at birth and seal;
    /// nothing mints or lifts there).
    pub(super) fn successor_mint_rule(
        &self,
        admitted: &AdmittedInstanceCall,
        last: JournalDomainKey,
        permanently_dead: bool,
    ) -> Option<SuccessorRule> {
        if self.successor_backoff(last).is_some() {
            return None;
        }
        if permanently_dead && self.incarnation_mint_eligible(last) {
            return Some(SuccessorRule::Death);
        }
        let blocked = permanently_dead
            || self.image_taint_blocks((last.cookie, last.exec), *self.voided_through)
            || self.fenced_live_quarantine_served(last);
        (blocked && self.quarantine_end_eligible(admitted, last))
            .then_some(SuccessorRule::QuarantineEnd)
    }

    /// Passes left before a successor may mint past this key's
    /// proof-destroying fallback close (`None`: no backoff stands).
    pub(super) fn successor_backoff(&self, key: JournalDomainKey) -> Option<u32> {
        self.death_marks
            .get(&key)
            .and_then(|marks| marks.fallback)
            .map(|mark| self.fallback_wait(mark))
            .filter(|wait| *wait > 0)
    }

    /// Passes left on one stored fallback fence at the current clock.
    pub(super) fn fallback_wait(&self, mark: FallbackFenceMark) -> u32 {
        u32::try_from(mark.expires_at.saturating_sub(self.fallback_pass)).unwrap_or(u32::MAX)
    }

    /// The birth probe's view of [`Self::successor_mint_rule`]: passes
    /// left before the dead key behind this proof may mint a successor
    /// (`None`: no backoff withholds it). A doomed same-proof birth is
    /// named as backoff while this stands.
    pub(crate) fn successor_backoff_for(&self, proof: &JournalDomainProof) -> Option<u32> {
        self.successor_backoff(proof.key)
    }

    /// The fence a key's births and seals resume at: its own fence,
    /// the global void fence, and — for a successor minted past a
    /// proof-destroying fallback close — that close's frontier, so no
    /// successor birth certifies history at or below the close.
    pub(super) fn key_resume_fence(&self, key: JournalDomainKey) -> u64 {
        let own = self.keys.get(&key).map_or(0, |state| state.void_fence);
        let inherited = self.inherited_fallback_fence(key).unwrap_or(0);
        own.max(*self.voided_through).max(inherited)
    }

    /// The predecessor's fallback fence when `key` is a successor
    /// minted past a proof-destroying fallback close.
    pub(super) fn inherited_fallback_fence(&self, key: JournalDomainKey) -> Option<u64> {
        key.incarnation
            .checked_sub(1)
            .and_then(|incarnation| {
                self.death_marks
                    .get(&JournalDomainKey { incarnation, ..key })
            })
            .and_then(|marks| marks.fallback)
            .map(|fence| fence.fence)
    }

    /// Fence a key whose segment a fallback close just ended with its
    /// proof destroyed (ruling R10): the close creates the successor
    /// at its own frontier instead of waiting for a later void. The key
    /// fences at `frontier` through the void's own per-key fence, so
    /// the death rule (in [`Self::successor_mint_rule`]) mints the next
    /// incarnation on the next resolution once the key is dead with
    /// recorded dead-frame grounding. A key still live-flagged at the
    /// close is never retired here: its feed is S1Only, so its next
    /// calls are refused S1-only subjects and it dies through that
    /// recorded refusal first. The successor births only at or above
    /// the fence ([`Self::key_resume_fence`]) with fresh proof through
    /// normal admission, and inherits nothing. Progress bounds the
    /// cycle: when this key was itself such a successor and never
    /// sealed (no validated birth), the next successor waits an
    /// exponential backoff in
    /// [`crate::semantics_key_use::RESEED_COOLDOWN_PASSES`] units. Any
    /// seal counts as progress, an empty one included (`sealed_through`
    /// moves on every successful seal): the chain grows only for a
    /// successor that never sealed at all. The wait counts passes only
    /// ([`Self::tick_fallback_backoff`]); a later void neither clears
    /// nor shortens it, so a void during a backoff pacing an
    /// unproductive chain still waits it out (bounded by the cap in
    /// [`fallback_backoff_passes`]). Once per key (`None` on a repeat or
    /// an unknown key).
    pub(crate) fn fence_destroyed_proof(
        &mut self,
        proof: &JournalDomainProof,
        frontier: u64,
    ) -> Option<FallbackFenceDecision> {
        let key = proof.key;
        let state = self.keys.get(&key)?;
        if self
            .death_marks
            .get(&key)
            .is_some_and(|marks| marks.fallback.is_some())
        {
            return None;
        }
        let progressed = state.sealed_through > 0;
        let predecessor_chain = key
            .incarnation
            .checked_sub(1)
            .and_then(|incarnation| {
                self.death_marks
                    .get(&JournalDomainKey { incarnation, ..key })
            })
            .and_then(|marks| marks.fallback)
            .map(|fence| fence.chain);
        let chain = match (progressed, predecessor_chain) {
            (false, Some(chain)) => chain.saturating_add(1),
            _ => 0,
        };
        let wait = fallback_backoff_passes(chain);
        {
            let state = self.keys.edit().get_mut(&key).expect("closed key");
            state.void_fence = state.void_fence.max(frontier);
        }
        let expires_at = self.fallback_pass.saturating_add(u64::from(wait));
        let marks = self.death_marks.entry(key).or_default();
        marks.fallback = Some(FallbackFenceMark {
            fence: frontier,
            chain,
            expires_at,
        });
        // The close consumes this key's straddler tally: it names them
        // once, and a later close never re-reports them.
        let straddler = marks.straddler.take();
        let straddlers_at_least = std::mem::take(&mut marks.straddlers_unscanned);
        Some(FallbackFenceDecision {
            fence: frontier,
            chain,
            backoff_passes: wait,
            successor_allowed: !self
                .death_marks
                .get(&key)
                .is_some_and(|marks| marks.refused_capable == Some(true)),
            straddlers: u32::from(straddler.is_some()),
            straddlers_at_least,
        })
    }

    /// The fallback fence recorded on `key`, if any.
    #[cfg(test)]
    pub(crate) fn fallback_fence_for_test(
        &self,
        proof: &JournalDomainProof,
    ) -> Option<FallbackFence> {
        self.death_marks
            .get(&proof.key)
            .and_then(|marks| marks.fallback)
            .map(|mark| FallbackFence {
                fence: mark.fence,
                chain: mark.chain,
                wait: self.fallback_wait(mark),
            })
    }

    /// Keys carrying a fallback fence (frame cells: a close that must
    /// not fence leaves this unchanged).
    #[cfg(test)]
    pub(crate) fn fallback_fence_count_for_test(&self) -> usize {
        self.death_marks
            .values()
            .filter(|marks| marks.fallback.is_some())
            .count()
    }

    /// Pose a fallback fence on `key` (machine/probe cells that need a
    /// standing backoff without driving an unproductive chain).
    #[cfg(test)]
    pub(crate) fn pose_fallback_fence_for_test(
        &mut self,
        proof: &JournalDomainProof,
        fence: FallbackFence,
    ) {
        let expires_at = self.fallback_pass.saturating_add(u64::from(fence.wait));
        self.death_marks.entry(proof.key).or_default().fallback = Some(FallbackFenceMark {
            fence: fence.fence,
            chain: fence.chain,
            expires_at,
        });
    }

    /// Serve one pass of every fallback successor backoff: one step of
    /// the Births-pass clock each wait counts against, so the pass
    /// costs one unit whatever the number of retained fences (no mark
    /// is visited or rewritten). The only writer that drains a wait;
    /// its sole production caller is the machine's Births arm, beside
    /// the reseed cooldown tick.
    pub(crate) fn tick_fallback_backoff(&mut self) {
        self.fallback_pass = self.fallback_pass.saturating_add(1);
    }

    /// Arm the one-shot replay resource failure (see the field).
    #[cfg(test)]
    pub(crate) fn inject_replay_resource_failure_for_test(&mut self) {
        self.replay_resource_failure_once = true;
    }

    /// Take the one-shot replay resource failure.
    #[cfg(test)]
    pub(crate) fn take_replay_resource_failure_for_test(&mut self) -> bool {
        std::mem::take(&mut self.replay_resource_failure_once)
    }

    /// Test-only: pose one image bucket of reseed keys directly
    /// (key states plus the image bucket; sibling indexes stay
    /// empty, so only bucket-scoped readers may run on the pose).
    /// The reseed-clear twin poses many single-key images this
    /// way: bucket work must not grow with the key population.
    #[cfg(test)]
    pub(crate) fn pose_image_bucket_for_test(&mut self, cookie: u64, exec: u64, incarnations: u32) {
        for incarnation in 0..incarnations {
            let key = JournalDomainKey {
                domain_tag: 1,
                caller: 7,
                cookie,
                exec,
                router: 0,
                incarnation,
            };
            self.image_keys
                .edit()
                .entry((cookie, exec))
                .or_default()
                .push(key);
            self.keys.edit().insert(key, JournalDomainState::default());
        }
    }

    /// Whether a dead key's deaths are all recorded (capable
    /// grounding allowed): the recording rule quarantine-end shares
    /// with the death rule. Unrecorded (test-posed) deaths never
    /// mint under either rule.
    pub(super) fn quarantine_death_recorded(&self, key: JournalDomainKey) -> bool {
        let Some(state) = self.keys.get(&key) else {
            return false;
        };
        (!state.refused
            || self
                .death_marks
                .get(&key)
                .is_some_and(|marks| marks.refused_capable.is_some()))
            && (!state.tainted
                || self
                    .death_marks
                    .get(&key)
                    .is_some_and(|marks| marks.tainted))
            && (!state.era_ended || self.death_marks.get(&key).is_some_and(|marks| marks.ended))
    }

    /// Whether one image holds a key a quarantine-end mint could
    /// recover: some void fenced history this run, and a key that is
    /// image-blocked but live-flagged, or dead with recorded
    /// (possibly capable) grounding. Ingest admits establishing
    /// calls for such images so their proof can stage; every other
    /// tainted image keeps refusing. Shed-tainted images hold no
    /// keys by construction (the shed refusal no-ops once any key
    /// binds), so they never offer a candidate; their own lift owns
    /// them.
    pub(super) fn quarantine_recovery_candidate(&self, image: (u64, u64)) -> bool {
        if !self.tainted_images.contains(&image) {
            return false;
        }
        if *self.voided_through == 0 {
            return false;
        }
        self.image_keys.get(&image).is_some_and(|siblings| {
            siblings.iter().any(|key| {
                self.keys.get(key).is_some_and(|state| {
                    (state.refused || state.tainted || state.era_ended)
                        && self.quarantine_death_recorded(*key)
                        || (!state.refused
                            && !state.tainted
                            && !state.era_ended
                            && self.image_taint_blocks(image, *self.voided_through))
                })
            })
        })
    }

    /// Whether a live-flagged key may mint a quarantine-end successor on
    /// fresh object proof although no death is recorded: its segment ended
    /// in a proof-destroying fallback close (the close fenced its history
    /// with counted disposal) and the close's successor backoff is fully
    /// served. The fence plus the served wait substitute for recorded
    /// death: the binding's unknown history is disposed and paced, so an
    /// establishing call re-proves objects past it. Without a fallback
    /// mark (or while its backoff stands) a live key mints nothing: its
    /// births bind it directly, and the birth layer names the doom wait.
    fn fenced_live_quarantine_served(&self, key: JournalDomainKey) -> bool {
        self.keys
            .get(&key)
            .is_some_and(|state| !state.refused && !state.tainted && !state.era_ended)
            && self
                .death_marks
                .get(&key)
                .and_then(|marks| marks.fallback)
                .is_some_and(|mark| self.fallback_wait(mark) == 0)
    }

    /// Whether one admission ends its binding's quarantine: some
    /// void fenced history this run (the global fence), the
    /// binding's latest incarnation is blocked (image-tainted with
    /// live flags, dead with recorded grounding, capable allowed, or
    /// live-flagged with a fallback fence whose successor backoff is
    /// served), and this admission carries new object proof
    /// entirely after the void fence — an establishing call whose
    /// retained staged original sits above the global fence. The
    /// caller has already established that no live incarnation
    /// exists. The fence is deliberately global, not per-key: a key
    /// minted after the last void never earns a per-key fence, and
    /// requiring one strands its capable dooms (seen live); the
    /// proof itself is current (admissions are current-quantum and
    /// the staged original matches them physically), so it always
    /// postdates the doom, and establishing calls are rare enough
    /// to bound mints. The mint itself certifies nothing: the fresh
    /// incarnation converts only its own claimed post-fence calls
    /// in a fresh model domain, while seals keep refusing the old
    /// proof and births keep refusing below the fence.
    pub(super) fn quarantine_end_eligible(
        &self,
        admitted: &AdmittedInstanceCall,
        latest: JournalDomainKey,
    ) -> bool {
        let Some(state) = self.keys.get(&latest) else {
            return false;
        };
        if *self.voided_through == 0 {
            return false;
        }
        let image = (latest.cookie, latest.exec);
        if state.refused || state.tainted || state.era_ended {
            if !self.quarantine_death_recorded(latest) {
                return false;
            }
        } else if !self.image_taint_blocks(image, *self.voided_through)
            && !self.fenced_live_quarantine_served(latest)
        {
            return false;
        }
        let Some(fingerprint) = admitted.journal_call_fingerprint() else {
            return false;
        };
        if !call_establishes_object_proof(fingerprint.function) {
            return false;
        }
        self.post_fence_claimable_proof(admitted)
    }

    /// Whether this admission's own staged proof sits retained above
    /// the void fence: a completed, unconverted staged original this
    /// admission's claim names (the production claim predicate),
    /// with its BEGIN above the global fence. The exact retained
    /// match needs the production origin transfer, which test
    /// ingress and pre-ingest bind phases never stamp; claims gate
    /// conversion anyway, so naming under the claim this admission
    /// is about to file is the binding's proof.
    pub(super) fn post_fence_claimable_proof(&self, admitted: &AdmittedInstanceCall) -> bool {
        let Some(fingerprint) = admitted.journal_call_fingerprint() else {
            return false;
        };
        let Some(return_ns) = admitted.journal_return_ns() else {
            return false;
        };
        let claim = AdmittedJournalClaim {
            admission: admitted.h0_ordinal(),
            return_ns,
            returned: fingerprint,
            rv: admitted.s1_facts().rv,
            // Shape probe only, never filed: no taint epoch.
            filed_pass: 0,
        };
        self.open.values().any(|entry| {
            entry.begin_ordinal > *self.voided_through
                && entry.end.is_some()
                && entry.abandon.is_none()
                && entry.converted_ticket.is_none()
                && entry.converted_for.is_none()
                && !entry.end_converted
                && entry.call_key.is_none()
                && claim_names_shape(&shape_of_entry(entry), &claim)
        })
    }

    /// The latest retained incarnation when this admission ends its
    /// binding's quarantine (no live incarnation exists - or the live
    /// one is fenced with its backoff served - and
    /// [`Self::quarantine_end_eligible`] holds), else `None`. The
    /// single source for resolve/probe/bind agreement: resolve mints
    /// on it, probe bypasses the taint refusal on it, bind ends the
    /// old incarnation and lifts the taint on it.
    pub(super) fn quarantine_end_applies(
        &self,
        admitted: &AdmittedInstanceCall,
    ) -> Option<JournalDomainKey> {
        let (domain, image, router, caller) = admitted.journal_binding();
        let base = JournalDomainKey {
            domain_tag: domain.journal_tag(),
            caller: caller.0,
            cookie: image.task_cookie,
            exec: image.exec_id,
            router: router.get(),
            incarnation: 0,
        };
        let (live, latest) = self.binding_incarnations(base);
        if let Some(key) = live {
            // A fallback-fenced live key whose backoff is served ends its
            // quarantine on fresh proof like a recorded death (see
            // `fenced_live_quarantine_served`); every other live key binds
            // directly and never mints here.
            if !self.fenced_live_quarantine_served(key) {
                return None;
            }
            return self.quarantine_end_eligible(admitted, key).then_some(key);
        }
        let last = latest?;
        self.quarantine_end_eligible(admitted, last).then_some(last)
    }

    /// Drop an image taint a quarantine-end mint supersedes (counted,
    /// idempotent): permanent taints lift here, on new object proof,
    /// because the fresh incarnation converts only its own claimed
    /// post-fence calls in a fresh model domain. The old incarnation
    /// is already ended or dead, so nothing resumes on confused
    /// history; live siblings resume same-domain under seal gating
    /// (their seals fail closed on any confusion). Shed-tainted
    /// images hold no keys and never reach this path.
    pub(super) fn lift_quarantine_ended_taint(&mut self, image: (u64, u64)) -> bool {
        if !self.tainted_images.contains(&image) {
            return false;
        }
        // A pending image stays blocked until its bounded sweep
        // finishes (fix3 B2): the drain owns it, so the
        // quarantine-end bind waits for the owed expiry record.
        // An expired-but-undiscovered image likewise belongs to
        // the sweep (D1): lifting it here would steal its owed
        // record, and its tainted-era claims would prune
        // uncounted under pressure.
        if self.sweep_owns(image) || self.taint_expired(image) {
            return false;
        }
        if !self.image_taint_blocks(image, *self.voided_through) {
            return false;
        }
        self.tainted_images.edit().remove(&image);
        self.taint_evidence.edit().remove(&image);
        self.shed_only_taints.remove(&image);
        self.purge_state_changing_absences(image);
        self.reentry_taint_lifts = self.reentry_taint_lifts.saturating_add(1);
        self.claims_prune_dirty = true;
        true
    }

    /// Latest retained incarnation of one admission binding for void
    /// scoping (the live one when any is live): scoped breaks name
    /// bindings, and the scope covers the binding's current key.
    pub(super) fn binding_scoped_key(&self, base: JournalDomainKey) -> JournalDomainKey {
        let (live, latest) = self.binding_incarnations(base);
        live.or(latest).unwrap_or(base)
    }

    /// Bind one H3-admitted call's incarnation to a journal key without
    /// claiming the invocation before its original START is ingested: the
    /// binding's live incarnation, or a fresh incarnation when every
    /// retained one is permanently dead and void-fenced, or when the
    /// admission ends the binding's quarantine with new post-fence
    /// object proof (the blocked incarnation retires and its image
    /// taint lifts, counted), plus the adapter-tracked era.
    /// Re-attestation after a fault-void returns the live key; a
    /// tainted image or a full key table refuses. A second live key
    /// for an image whose key already converted refuses: sole-key
    /// attributions cannot be re-examined — unless every live
    /// registered sibling's conversion is entirely fenced by a
    /// global void, in which case the new key re-enters Joint past
    /// the void (counted). Scoped fences never exempt. Birth and
    /// closure are verified on top of this binding by
    /// [`BootstrapReceipt::attest`].
    pub(crate) fn bind_admitted_key(
        &mut self,
        admitted: &AdmittedInstanceCall,
    ) -> Result<JournalDomainProof, AttestationRefusal> {
        self.probe_admitted_key(admitted)?;
        let (_, image, _, _) = admitted.journal_binding();
        // The probe passed through any fenced quarantine: drop it
        // (counted, idempotent) so later strict reads see clean proof.
        self.lift_fenced_image_taint((image.task_cookie, image.exec_id));
        let key = self.resolve_binding_key(admitted);
        // Quarantine-end: new object proof retires the blocked
        // incarnation (when still live-flagged) and lifts its image
        // taint, so the fresh incarnation below binds clean proof.
        // The old proof keeps refusing and the voided window stays
        // fenced. Counts when quarantine mattered: the death rule
        // alone would refuse, or it could not reach past the image
        // taint. Decided before the lift clears the block.
        let quarantined = self.quarantine_end_applies(admitted);
        let quarantine_mint = quarantined.is_some_and(|last| {
            key.incarnation == last.incarnation.saturating_add(1) && !self.keys.contains_key(&key)
        });
        let quarantine_matters = quarantine_mint
            && quarantined.is_some_and(|last| {
                let dead_alone = self
                    .keys
                    .get(&last)
                    .is_some_and(|state| state.refused || state.tainted || state.era_ended)
                    && self.incarnation_mint_eligible(last);
                !dead_alone || self.image_taint_blocks((key.cookie, key.exec), *self.voided_through)
            });
        if quarantine_mint
            && let Some(last) = quarantined
            && self
                .keys
                .get(&last)
                .is_some_and(|state| !state.refused && !state.tainted && !state.era_ended)
        {
            // A live-to-dead transition: flag the dead-claim prune
            // like every other retirement (fix2 R2 — the flag's proof
            // is that a clean flag means nothing droppable).
            let lived = self.key_is_live(last);
            self.keys
                .edit()
                .get_mut(&last)
                .expect("quarantined key")
                .era_ended = true;
            self.note_ended_mark(last);
            self.claims_prune_dirty |= lived;
        }
        if quarantine_mint {
            self.lift_quarantine_ended_taint((key.cookie, key.exec));
        }
        // Re-entry mints count once: a fresh incarnation of a dead
        // fenced binding, or a fresh binding beside void-fenced live
        // registered siblings (the probe already refused unfenced
        // ones).
        let fresh = !self.keys.contains_key(&key);
        let minted_incarnation = fresh && key.incarnation > 0;
        let fenced_siblings = fresh
            && !minted_incarnation
            && self
                .image_keys
                .get(&(key.cookie, key.exec))
                .is_some_and(|siblings| {
                    siblings.iter().any(|sibling| {
                        *sibling != key
                            && self.key_is_live(*sibling)
                            && self.keys.get(sibling).is_some_and(|state| {
                                state.model_registered
                                    && state.void_fence > 0
                                    && state.void_fence >= state.sealed_through
                            })
                    })
                });
        if let std::collections::btree_map::Entry::Vacant(vacant) = self.keys.edit().entry(key) {
            if minted_incarnation {
                self.reentry_incarnations = self.reentry_incarnations.saturating_add(1);
                if quarantine_matters {
                    self.reentry_quarantine_ends = self.reentry_quarantine_ends.saturating_add(1);
                }
            } else if fenced_siblings {
                self.reentry_sibling_binds = self.reentry_sibling_binds.saturating_add(1);
            }
            // Newborn keys start unfenced: the death rule mints only
            // past a real void fence (one mint per void era per
            // binding — the brake that stops doom/mint cycles), and
            // quarantine-end scopes itself on the global fence plus
            // current post-fence proof instead.
            vacant.insert(JournalDomainState::default());
            self.image_keys
                .edit()
                .entry((key.cookie, key.exec))
                .or_default()
                .push(key);
            let latest = self
                .binding_latest
                .entry(JournalDomainKey {
                    incarnation: 0,
                    ..key
                })
                .or_insert(key);
            if key.incarnation >= latest.incarnation {
                *latest = key;
            }
            self.note_binding_domain_tag(key);
        }
        let era = self.keys[&key].era;
        Ok(JournalDomainProof { key, era })
    }

    /// Whether one claim proof names a dead predecessor of its binding
    /// while a strictly later incarnation of the same binding is live:
    /// the call executed before the binding's quarantine-end proof
    /// later in the same stream, so it is the predecessor's, never the
    /// successor's. Stream order alone decides; nothing back-dates.
    /// Only a binding's latest incarnation can be live, so a strictly
    /// later live incarnation also means the claim's own key is dead.
    pub(crate) fn predecessor_claimed(&self, proof: &JournalDomainProof) -> bool {
        let base = JournalDomainKey {
            incarnation: 0,
            ..proof.key
        };
        self.binding_incarnations(base)
            .0
            .is_some_and(|live| live.incarnation > proof.key.incarnation)
    }

    /// Whether an image taint removed this admission's retained original
    /// after its claim scan: the taint blocks the image and no retained
    /// original still names the admission. Staging then reduces it as
    /// plain S1 under the cause the claim step gives a stashed admission
    /// whose original a taint removed ([`PlainS1Cause::Unretained`]),
    /// instead of refusing the whole quantum.
    pub(crate) fn original_removed_by_taint(&self, admitted: &AdmittedInstanceCall) -> bool {
        let (_, image, _, _) = admitted.journal_binding();
        self.image_taint_blocks((image.task_cookie, image.exec_id), *self.voided_through)
            && self.retained_admission_entry(admitted).is_none()
    }

    /// Account one predecessor-claimed original under the incarnation
    /// its claim holds: its own exact claim leaves the store and its
    /// retained original and custody release, so no successor seal
    /// waits on a call it can never attribute. The call itself reduces
    /// as plain S1 under a named counted gap (the caller retains it).
    /// Anything but a sole own claim naming this admission's retained
    /// original leaves the store unchanged and reports
    /// [`PredecessorRetireOutcome::Orphaned`]: without a predecessor
    /// relation at all the store likewise stays untouched (the release
    /// then refuses, so the caller fails the step instead of mis-filing
    /// the call under the predecessor).
    pub(crate) fn retire_predecessor_original(
        &mut self,
        admitted: &AdmittedInstanceCall,
        proof: &JournalDomainProof,
    ) -> PredecessorRetireOutcome {
        if !self.predecessor_claimed(proof) {
            return PredecessorRetireOutcome::Orphaned;
        }
        let Some(entry) = self.retained_admission_entry(admitted) else {
            // No exact original — but an open BEGIN whose END is merely
            // delayed (algorithm-level late delivery) is still retained:
            // its later terminal would meet an unclaimed entry and hold
            // the successor seal. Route it to release, like any orphan.
            if self
                .retained_admission_entry_pending_end(admitted)
                .is_some()
            {
                return PredecessorRetireOutcome::Orphaned;
            }
            return PredecessorRetireOutcome::NothingRetained;
        };
        if entry.s1only_subject.is_some()
            || !matches!(self.s1only_original_claim(entry, proof.key), Some(Some(_)))
            || !self.ledger.matches_unconverted_original(
                entry.begin_ordinal,
                admitted
                    .joint_resource_origin()
                    .expect("checked original")
                    .reservation(),
                None,
            )
        {
            return PredecessorRetireOutcome::Orphaned;
        }
        let native = admitted
            .joint_resource_origin()
            .expect("checked original")
            .invocation();
        let identity = identity_of_begin(&entry.begin);
        self.consume_claim(&identity, proof.key)
            .expect("checked sole own claim");
        let entry = self.take_open(native).expect("checked retained original");
        self.retained_member_dec(identity, RetainedMember::Open(native));
        self.ledger.release_h8open(entry.begin_ordinal);
        PredecessorRetireOutcome::Retired
    }

    /// Release one orphaned predecessor-claimed original: the exact
    /// retained original of a predecessor-claimed admission whose strict
    /// retirement refused. Takes the open entry and releases its custody
    /// exactly, so the successor's seal never waits on a call it can
    /// never attribute; the call itself reduces as plain S1 under the
    /// orphan gap (the caller retains it). Claims stay untouched: pruned
    /// claims are already gone, and ambiguous claims belong to the taint
    /// that owns them. A delayed-END entry releases the same way, plus
    /// a derived-absence note for its still-arrivable terminal; a
    /// completed END needs none (no later terminal can arrive). The
    /// proved physical return is consumed through the shared return
    /// fence. Returns false, leaving the store unchanged, unless every
    /// exactness guard holds: the predecessor relation, the exact
    /// unconverted original (END present or provably delayed), no
    /// subject mark (another admission's staging owns marked originals),
    /// matching ledger custody, a reserved return-fence namespace with
    /// an admitted return timestamp, and the disposal gates (an
    /// effect-neutral function with a return that leaves no lifecycle
    /// effect, as the unclaimable-original disposal).
    pub(crate) fn release_orphaned_predecessor_original(
        &mut self,
        admitted: &AdmittedInstanceCall,
        proof: &JournalDomainProof,
    ) -> bool {
        if !self.predecessor_claimed(proof) {
            return false;
        }
        let (entry, end_present) = match self.retained_admission_entry(admitted) {
            Some(entry) => (entry, true),
            None => match self.retained_admission_entry_pending_end(admitted) {
                Some(entry) => (entry, false),
                None => return false,
            },
        };
        if entry.s1only_subject.is_some() {
            return false;
        }
        if !self.ledger.matches_unconverted_original(
            entry.begin_ordinal,
            admitted
                .joint_resource_origin()
                .expect("checked original")
                .reservation(),
            None,
        ) {
            return false;
        }
        let fingerprint = admitted
            .journal_call_fingerprint()
            .expect("checked original");
        if entry.function != fingerprint.function || !disposes_unclaimable_original(entry.function)
        {
            return false;
        }
        if !super::state::return_leaves_no_lifecycle_effect(entry.function, admitted.s1_facts().rv)
        {
            return false;
        }
        let native = admitted
            .joint_resource_origin()
            .expect("checked original")
            .invocation();
        let identity = identity_of_begin(&entry.begin);
        // Consume the proved physical return through the shared fence
        // before taking the entry: without a reserved namespace (or
        // with no admitted return to fence with) the release refuses
        // and the store is untouched.
        let Some(return_ns) = admitted.journal_return_ns() else {
            return false;
        };
        if !Self::advance_physical_return_floor(
            &mut self.physical_return_floors,
            identity.pid_tgid,
            return_ns,
        ) {
            return false;
        }
        let entry = self.take_open(native).expect("checked retained original");
        self.retained_member_dec(identity, RetainedMember::Open(native));
        self.ledger.release_h8open(entry.begin_ordinal);
        if !end_present {
            // The delayed terminal is still arrievable: record its
            // expected absence so it disposes as fallout instead of
            // tainting or stranding a later seal.
            self.note_derived_absence(
                entry.image,
                (entry.begin.thread(), entry.begin.sequence()),
                entry.function,
            );
        }
        true
    }

    /// Preserve normal attestation semantics: bind the key, then claim this
    /// actual modeled invocation once its original raw history is ingested.
    pub(crate) fn attest_key(
        &mut self,
        admitted: &AdmittedInstanceCall,
    ) -> Result<JournalDomainProof, AttestationRefusal> {
        let proof = self.bind_admitted_key(admitted)?;
        let key = proof.key;
        if let Some(fingerprint) = admitted.journal_call_fingerprint()
            && endpoint_class(fingerprint.function) == Some(EndpointClass::ModeledAffecting)
        {
            self.claim_fingerprint(
                key,
                AdmittedJournalClaim {
                    admission: admitted.h0_ordinal(),
                    return_ns: admitted
                        .journal_return_ns()
                        .expect("fingerprint retained its return"),
                    returned: fingerprint,
                    rv: admitted.s1_facts().rv,
                    // Stamped by `claim_fingerprint` at filing.
                    filed_pass: 0,
                },
            )?;
        }
        let era = self.keys[&key].era;
        Ok(JournalDomainProof { key, era })
    }

    /// Read the actual physical original independently of claim disposition.
    /// No scalar position, resource ID or equal-shaped sibling substitutes.
    pub(super) fn retained_admission_entry(
        &self,
        admitted: &AdmittedInstanceCall,
    ) -> Option<&OpenEntry> {
        let (Some(origin), Some(resource), Some(fingerprint)) = (
            admitted.collected_origin(),
            admitted.joint_resource_origin(),
            admitted.journal_call_fingerprint(),
        ) else {
            return None;
        };
        let entry = self.open.get(&resource.invocation())?;
        let end = entry.end?;
        (origin.position() == admitted.h0_ordinal()
            && entry.collected_origin == Some(origin)
            && entry.image == fingerprint.image
            && fingerprint_names_shape(
                &shape_of_entry(entry),
                &fingerprint,
                admitted.s1_facts().rv,
            )
            && end_agrees_with_begin(&entry.begin, &end.end)
            && admitted.journal_return_ns() == Some(end.end.payload_base().event.ts_ns)
            && fingerprint_matches_event(&fingerprint, &end.end.payload_base().event)
            && entry.converted_ticket.is_none()
            && entry.converted_for.is_none()
            && entry.call_key.is_none()
            && !entry.end_converted
            && entry.abandon.is_none()
            && entry.corroborated_return.is_none()
            && self
                .resource_producers
                .as_ref()
                .is_some_and(|producers| resource.matches_producers(producers)))
        .then_some(entry)
    }

    /// The admission's open entry when it matches on everything except
    /// terminal completeness: BEGIN retained, END not yet ingested
    /// (algorithm-level late delivery), unconverted, unabandoned, and
    /// unclaimed. A corroborated ordinary return still counts: it makes
    /// the entry terminal-blocking rather than terminal-waiting, so it
    /// is the more urgent shape, never an excuse to ignore it. Unlike
    /// [`Self::retained_admission_entry`], the END-agreement checks are
    /// skipped (there is no END yet to agree with).
    pub(super) fn retained_admission_entry_pending_end(
        &self,
        admitted: &AdmittedInstanceCall,
    ) -> Option<&OpenEntry> {
        let (Some(origin), Some(resource), Some(fingerprint)) = (
            admitted.collected_origin(),
            admitted.joint_resource_origin(),
            admitted.journal_call_fingerprint(),
        ) else {
            return None;
        };
        let entry = self.open.get(&resource.invocation())?;
        if entry.end.is_some() {
            return None;
        }
        (origin.position() == admitted.h0_ordinal()
            && entry.collected_origin == Some(origin)
            && entry.image == fingerprint.image
            && fingerprint_names_shape(
                &shape_of_entry(entry),
                &fingerprint,
                admitted.s1_facts().rv,
            )
            && entry.converted_ticket.is_none()
            && entry.converted_for.is_none()
            && entry.call_key.is_none()
            && !entry.end_converted
            && entry.abandon.is_none()
            && self
                .resource_producers
                .as_ref()
                .is_some_and(|producers| resource.matches_producers(producers)))
        .then_some(entry)
    }

    /// Whether a void recorded wiping this admission's exact retained H8
    /// original before its claim. The caller has already proved the
    /// admission does not match the current quantum and no retained
    /// original claims it; this reports only the exact wipe record. The
    /// H0 wire position stays in its own device domain: it is never
    /// compared with the journal consumption ordinal a fence records.
    /// Whether a void recorded wiping this admission's retained
    /// original: exact wipe evidence (the invocation left `open`
    /// under the latest void wipe), never mere absence, so
    /// not-yet-ingested admissions are unaffected.
    pub(crate) fn admission_voided(&self, admitted: &AdmittedInstanceCall) -> bool {
        self.claim_refusal_cause(admitted) == PlainS1Cause::Voided
    }

    /// Why an admission whose exact claim failed reduces as plain S1.
    /// The classification is exact about what it can observe:
    ///
    /// - `Voided`: the latest `void_staged` wiped this exact
    ///   invocation (recorded before the table cleared);
    /// - `Unretained`: the invocation is gone with no recorded
    ///   void wipe (image-taint pruning, claim-time ambiguity or the
    ///   stop path), so the reason stays cause-neutral;
    /// - `Unclaimable`: the invocation is still retained, or
    ///   the admission cannot name a consistent original (a replay, a
    ///   duplicate, a tainted present row, a foreign origin or a
    ///   resource origin whose producers do not match this adapter).
    ///
    /// The decision never depends on an unrelated earlier void: only
    /// the wipe record names a void, and that record is replaced at
    /// every void rather than accumulated.
    pub(crate) fn claim_refusal_cause(&self, admitted: &AdmittedInstanceCall) -> PlainS1Cause {
        let (Some(origin), Some(resource)) = (
            admitted.collected_origin(),
            admitted.joint_resource_origin(),
        ) else {
            return PlainS1Cause::Unclaimable;
        };
        if origin.position() != admitted.h0_ordinal()
            || !self
                .resource_producers
                .as_ref()
                .is_some_and(|producers| resource.matches_producers(producers))
        {
            return PlainS1Cause::Unclaimable;
        }
        if self.open.contains_key(&resource.invocation()) {
            return PlainS1Cause::Unclaimable;
        }
        if self.void_wiped.contains_key(&resource.invocation()) {
            PlainS1Cause::Voided
        } else {
            PlainS1Cause::Unretained
        }
    }

    /// Dispose one unclaimed retained original whose observed admission
    /// can never certify it (the claim step routed that call to plain S1
    /// under the cause-neutral `Unclaimable` cause). The call's lost
    /// per-key detail is counted by the caller-registry gap at its S1
    /// reduction; dropping the staged original here keeps the key's next
    /// seal from finding an unmatched entry and ending per-key tracking
    /// for the whole image. Only the exact unclaimed H8 original of an
    /// effect-neutral call, a key use or `GetAttributes` whose own
    /// observed return is `Ok`, `Partial` or a plain `Failed` is removed:
    /// other functions and handle/session/pending/ambiguous returns could
    /// later name the disposed identity (a reused handle, an unknown
    /// created key or a stale session), so they keep the named
    /// fail-closed path. The admission and the removed entry must name
    /// the same function; a disagreement refuses disposal. A claim,
    /// conversion, refusal marker, S1Only subject, mismatched collected
    /// origin or ledger mismatch also refuses disposal. A terminal that
    /// arrives after the BEGIN was disposed is recorded as an
    /// expected-absent one, so it cannot taint a stream whose original
    /// this path deliberately released.
    pub(crate) fn dispose_unclaimable_original(&mut self, admitted: &AdmittedInstanceCall) -> bool {
        let (Some(origin), Some(resource), Some(fingerprint)) = (
            admitted.collected_origin(),
            admitted.joint_resource_origin(),
            admitted.journal_call_fingerprint(),
        ) else {
            return false;
        };
        if !self
            .resource_producers
            .as_ref()
            .is_some_and(|producers| resource.matches_producers(producers))
        {
            return false;
        }
        let native = resource.invocation();
        let Some(entry) = self.open.get(&native) else {
            return false;
        };
        if entry.function != fingerprint.function || !disposes_unclaimable_original(entry.function)
        {
            return false;
        }
        if !super::state::return_leaves_no_lifecycle_effect(entry.function, admitted.s1_facts().rv)
        {
            return false;
        }
        let (_, image, _, _) = admitted.journal_binding();
        if entry.image != (image.task_cookie, image.exec_id)
            || entry.collected_origin != Some(origin)
        {
            return false;
        }
        if entry.converted_ticket.is_some()
            || entry.converted_for.is_some()
            || entry.end_converted
            || entry.call_key.is_some()
            || entry.s1only_subject.is_some()
            || entry.abandon.is_some()
        {
            return false;
        }
        if self.identity_claimed(&identity_of_begin(&entry.begin)) {
            return false;
        }
        if !self.ledger.matches_unconverted_original(
            entry.begin_ordinal,
            resource.reservation(),
            None,
        ) {
            return false;
        }
        let missing_terminal = entry.end.is_none();
        if missing_terminal {
            self.note_derived_absence(entry.image, native, entry.function);
        }
        let entry = self.take_open(native).expect("checked retained original");
        self.retained_member_dec(
            identity_of_begin(&entry.begin),
            RetainedMember::Open(native),
        );
        self.ledger.release_h8open(entry.begin_ordinal);
        true
    }

    /// Continued admission authority still requires an unclaimed original.
    /// Exact own-claim disposal below grants only a negative, never a claim.
    pub(super) fn matches_retained_admission(&self, admitted: &AdmittedInstanceCall) -> bool {
        let Some(entry) = self.retained_admission_entry(admitted) else {
            return false;
        };
        !self.identity_claimed(&identity_of_begin(&entry.begin))
            && self.ledger.matches_unconverted_original(
                entry.begin_ordinal,
                admitted
                    .joint_resource_origin()
                    .expect("checked original")
                    .reservation(),
                None,
            )
    }

    /// An absent claim or exactly this original's one claim. Two same-shaped
    /// physical rows, another key, a repeated claim or another return refuses.
    pub(super) fn s1only_original_claim(
        &self,
        entry: &OpenEntry,
        key: JournalDomainKey,
    ) -> Option<Option<AdmittedJournalClaim>> {
        let end = entry.end?;
        let origin = entry.collected_origin?;
        if entry.image != (key.cookie, key.exec)
            || self
                .resource_producers
                .as_ref()?
                .native_domain()
                .journal_tag()
                != key.domain_tag
        {
            return None;
        }
        let shape = shape_of_entry(entry);
        let mut originals = self
            .claims
            .get(&shape.identity)
            .into_iter()
            .flat_map(|claimants| {
                claimants
                    .iter()
                    .flat_map(|(key, claims)| claims.iter().map(move |claim| (key, claim)))
            });
        let Some((claimant, claim)) = originals.next() else {
            return Some(None);
        };
        (originals.next().is_none()
            && *claimant == key
            && claim_names_shape(&shape, claim)
            && claim.admission == origin.position()
            && claim.return_ns == end.end.payload_base().event.ts_ns)
            .then_some(Some(*claim))
    }

    /// One strict READ-ONLY validator for mint and consumption. An unused
    /// or refused bookkeeping token must leave the original unmarked so its
    /// actual registry cursor can retry it without changing custody.
    pub(super) fn preflight_s1only_subject(
        &self,
        admitted: &AdmittedInstanceCall,
    ) -> Result<JournalDomainKey, joint_driver::RawQuantumRefusal> {
        use joint_driver::RawQuantumRefusal;
        let (native, image, router, caller) = admitted.journal_binding();
        let base = JournalDomainKey {
            domain_tag: native.journal_tag(),
            caller: caller.0,
            cookie: image.task_cookie,
            exec: image.exec_id,
            router: router.get(),
            incarnation: 0,
        };
        // Retained incarnations only: subjects mark onto the binding's
        // current key, never a hypothetical mint.
        let key = self.binding_scoped_key(base);
        let entry = self
            .retained_admission_entry(admitted)
            .ok_or(RawQuantumRefusal::Admission)?;
        if self.s1only_original_claim(entry, key).is_none()
            || !self.ledger.matches_unconverted_original(
                entry.begin_ordinal,
                admitted
                    .joint_resource_origin()
                    .expect("checked original")
                    .reservation(),
                None,
            )
        {
            return Err(RawQuantumRefusal::Admission);
        }
        if entry.s1only_subject.is_some() {
            return Err(RawQuantumRefusal::DispositionMismatch);
        }
        Ok(key)
    }

    /// Commit the marker only after the exact immutable cursor input has
    /// consumed its token, while the adapter is still exclusively borrowed.
    /// No image taint, model transition or membership release occurs here.
    pub(super) fn retain_s1only_subject(
        &mut self,
        admitted: &AdmittedInstanceCall,
    ) -> Result<(), joint_driver::RawQuantumRefusal> {
        let key = self.preflight_s1only_subject(admitted)?;
        let resource = admitted
            .joint_resource_origin()
            .expect("checked original END");
        let mut entry = self
            .open
            .get_mut(&resource.invocation())
            .expect("checked physical original");
        entry.s1only_subject = Some(key);
        self.s1only_open.insert(resource.invocation());
        Ok(())
    }

    /// Always-negative PRESENT state for one constructor-bound decoded
    /// original whose operation has completely left the resource table.
    /// Nothing here proves that ingest refused it, clears held custody, or
    /// permits a seal. The exact immutable admission/RV remains borrowed by
    /// the caller until the same registry stage-cursor original consumes it.
    pub(super) fn released_tainted_s1_original(
        &self,
        admitted: &AdmittedInstanceCall,
        producers: &crate::attach::SessionDrainProducers,
    ) -> bool {
        let (native, image, _, _) = admitted.journal_binding();
        let (Some(origin), Some(resource), Some(fingerprint), Some(return_ns)) = (
            admitted.collected_origin(),
            admitted.joint_resource_origin(),
            admitted.journal_call_fingerprint(),
            admitted.journal_return_ns(),
        ) else {
            return false;
        };
        if native != producers.native_domain()
            || !resource.matches_producers(producers)
            || origin.position() != admitted.h0_ordinal()
            || fingerprint.image != (image.task_cookie, image.exec_id)
            || fingerprint.pid_tgid as u32 == 0
            || fingerprint.pid_tgid >> 32 == 0
            || fingerprint.entry_ns >= return_ns
            || return_ns != admitted.s1_facts().ts_ns
            || endpoint_class(fingerprint.function) != Some(EndpointClass::ModeledAffecting)
            || !self.is_tainted(fingerprint.image)
            || !self.ledger.original_is_released(resource.reservation())
        {
            return false;
        }
        // An invocation collision, retained/converted original, marked row,
        // refused begin or claim (even an own claim) must stay on the strict
        // retained path. In particular no per-image/global empty-ledger test
        // can replace this original's complete alias/role release above.
        // Identity, not enrichment, decides "the same invocation" here:
        // any same-identity BEGIN, refused BEGIN or claim refuses.
        let identity = fingerprint.identity();
        if self.open.contains_key(&resource.invocation())
            || self.open.values().any(|entry| {
                entry.collected_origin == Some(origin)
                    || identity_of_begin(&entry.begin) == identity
            })
            || self
                .refused
                .iter()
                .any(|entry| entry.identity() == identity)
            || self.claims.iter().any(|(claimed, claimants)| {
                claimants.iter().any(|(key, claims)| {
                    !claims.is_empty()
                        && (*claimed == identity
                            || (key.domain_tag == native.journal_tag()
                                && claims
                                    .iter()
                                    .any(|claim| claim.admission == admitted.h0_ordinal())))
                })
            })
        {
            return false;
        }
        true
    }

    /// Bind the Session drain serving one attested native domain from
    /// the Session-minted association: the grant's EVENTS-map identity
    /// (minted from the Session's retained EVENTS domain) to its native
    /// domain tag (minted from the Session's admission). No drain
    /// object is read here at all — a presented drain is only ever
    /// CHECKED against the pin at collection, so a foreign drain
    /// presented first refuses instead of becoming authority. The joint
    /// seal tick calls this once per Session from its own producers
    /// before the first collection. The domain must have attested
    /// (pins stay within the key table), and the first binding wins: a
    /// conflicting rebind refuses loudly. Repeating the same grant is
    /// idempotent.
    pub(crate) fn bind_session_drain(
        &mut self,
        grant: &SessionDrainGrant,
    ) -> Result<(), DrainBindRefusal> {
        if !self
            .keys
            .keys()
            .any(|key| key.domain_tag == grant.domain_tag)
        {
            return Err(DrainBindRefusal::DomainUnattested);
        }
        // A single adapter has one ordered EVENTS/clock namespace;
        // native domains may share that drain, never independent drains.
        if self
            .drain_pins
            .values()
            .any(|pinned| *pinned != grant.events_id)
        {
            return Err(DrainBindRefusal::DrainConflict);
        }
        match self.drain_pins.get(&grant.domain_tag) {
            Some(pinned) if *pinned == grant.events_id => Ok(()),
            Some(_) => Err(DrainBindRefusal::DrainConflict),
            None => {
                self.drain_pins.insert(grant.domain_tag, grant.events_id);
                Ok(())
            }
        }
    }

    /// Whether one key can still seal: bound, unrefused, untainted,
    /// unterminated, on an image whose taint (if any) quarantines only
    /// fenced history.
    pub(super) fn key_is_live(&self, key: JournalDomainKey) -> bool {
        self.keys
            .get(&key)
            .is_some_and(|state| !state.refused && !state.tainted && !state.era_ended)
            && !self.image_taint_blocks((key.cookie, key.exec), *self.voided_through)
    }

    /// Whether a converted sibling still blocks a new key for its
    /// image: its conversion extends past its void fence (actively
    /// converting), or no global void fenced it. A sibling whose
    /// conversion is entirely fenced by a global void (staged claims
    /// wiped, global cut advanced past the conversion) holds nothing
    /// left to re-examine, so a post-void rebirth binds above the
    /// fence. Scoped fences never exempt: a watchdog scoped void wipes
    /// only its slice while the global cut stays put.
    pub(super) fn sibling_blocks_rebirth(&self, sibling: JournalDomainKey) -> bool {
        self.keys.get(&sibling).is_none_or(|state| {
            state.void_fence == 0
                || state.sealed_through > state.void_fence
                || state.sealed_through > *self.voided_through
        })
    }

    /// Live keys bound for one image: the attribution set a seal
    /// partitions staged calls over.
    pub(super) fn live_keys_for_image(&self, image: (u64, u64)) -> Vec<JournalDomainKey> {
        #[cfg(test)]
        self.note_seal_apply_visits(self.image_keys.get(&image).map_or(0, Vec::len));
        self.image_keys
            .get(&image)
            .cloned()
            .unwrap_or_default()
            .into_iter()
            .filter(|key| self.key_is_live(*key))
            .collect()
    }

    /// Count one staged BEGIN into the retained census under its
    /// entry-invariant identity.
    pub(super) fn retained_member_inc(&mut self, identity: CallIdentity, member: RetainedMember) {
        self.retained_counts
            .entry(identity)
            .or_default()
            .push(member);
    }

    pub(super) fn retained_refused_inc(&mut self, refused: &RefusedBegin) {
        self.retained_member_inc(refused.identity(), RetainedMember::Refused(refused.shape()));
    }

    pub(super) fn retained_refused_dec(&mut self, refused: &RefusedBegin) {
        self.retained_member_dec(refused.identity(), RetainedMember::Refused(refused.shape()));
    }

    /// Drop one staged BEGIN from the retained census: the entry left
    /// the counted set (removed or converted). Every counted entry was
    /// added exactly once, so a missing member is census drift: debug
    /// builds stop on it; release builds mark the census for a rebuild
    /// before the next claim reads it, never panicking mid-capture.
    pub(super) fn retained_member_dec(&mut self, identity: CallIdentity, member: RetainedMember) {
        let removed = match self.retained_counts.get_mut(&identity) {
            Some(members) => match members.iter().position(|held| *held == member) {
                Some(at) => {
                    members.swap_remove(at);
                    if members.is_empty() {
                        self.retained_counts.remove(&identity);
                    }
                    true
                }
                None => false,
            },
            None => false,
        };
        if !removed {
            debug_assert!(removed, "retained census drift: member never counted");
            self.retained_census_drift = true;
        }
    }

    /// Rebuild the retained census from the staged entries themselves:
    /// unconverted opens plus refused begins.
    pub(super) fn rebuild_retained_census(&mut self) {
        let mut rebuilt: BTreeMap<CallIdentity, Vec<RetainedMember>> = BTreeMap::new();
        for (native, entry) in &self.open {
            if entry.converted_ticket.is_none() {
                rebuilt
                    .entry(identity_of_begin(&entry.begin))
                    .or_default()
                    .push(RetainedMember::Open(*native));
            }
        }
        for refused in &self.refused {
            rebuilt
                .entry(refused.identity())
                .or_default()
                .push(RetainedMember::Refused(refused.shape()));
        }
        self.retained_counts = rebuilt;
        self.retained_census_drift = false;
    }

    /// How many retained staged BEGINs this claim names under the exact
    /// shape rules (identity, producer rewrite rules, staged END words):
    /// the same count the per-claim scan produced, evaluated only over
    /// the claim's own identity.
    pub(super) fn retained_named(
        &mut self,
        identity: &CallIdentity,
        claim: &AdmittedJournalClaim,
    ) -> usize {
        if self.retained_census_drift {
            self.rebuild_retained_census();
        }
        self.retained_counts.get(identity).map_or(0, |members| {
            members
                .iter()
                .filter(|member| match member {
                    RetainedMember::Open(native) => self.open.get(native).is_some_and(|entry| {
                        entry.converted_ticket.is_none()
                            && claim_names_shape(&shape_of_entry(entry), claim)
                    }),
                    RetainedMember::Refused(shape) => claim_names_shape(shape, claim),
                })
                .count()
        })
    }

    /// Claim one admitted fingerprint for its key, queueing its H0
    /// admission ordinal (C2 identity). Counts stay within the
    /// staged-call bound; a full store first drops dead keys'
    /// claims, then refuses the attestation.
    pub(super) fn claim_fingerprint(
        &mut self,
        key: JournalDomainKey,
        mut claim: AdmittedJournalClaim,
    ) -> Result<(), AttestationRefusal> {
        // Stamp the filing pass first (fix2): every production claim
        // carries its taint epoch, so the expiry sweep prunes only
        // pre-expiry claims. Callers pass 0; the stamp here is truth.
        claim.filed_pass = self.fallback_pass;
        let fingerprint = claim.returned;
        let identity = fingerprint.identity();
        #[cfg(test)]
        let claim_trace_start = std::time::Instant::now();
        let retained = self.retained_named(&identity, &claim);
        #[cfg(test)]
        {
            // One index probe replaces the retained scan.
            self.test_claim_scan_visits += 1;
            self.test_claim_calls += 1;
        }
        if self
            .physical_return_floors
            .get(&fingerprint.pid_tgid)
            .is_some_and(|floor| fingerprint.entry_ns < *floor)
            && retained != 1
        {
            #[cfg(test)]
            self.record_claim_trace_for_test(claim_trace_start);
            return Err(AttestationRefusal::InvocationStale);
        }
        if !self
            .physical_return_floors
            .contains_key(&fingerprint.pid_tgid)
            && self.physical_return_floors.len() >= self.limits.thread_floors
        {
            #[cfg(test)]
            self.record_claim_trace_for_test(claim_trace_start);
            return Err(AttestationRefusal::ClaimsExhausted);
        }
        self.physical_return_floors
            .entry(fingerprint.pid_tgid)
            .or_default();
        if self.claim_counts >= self.limits.open_calls + self.limits.refused_begins {
            #[cfg(test)]
            {
                // Differential oracle: a skipped prune must drop nothing.
                // Gated behind the test-only switch: the re-scan is
                // O(claims) per claim, so only opted-in tests pay it.
                if !self.claims_prune_dirty && self.test_prune_oracle {
                    let doomed: usize = self
                        .claims
                        .values()
                        .flat_map(|claimants| claimants.iter())
                        .filter(|(key, _)| !self.key_is_live(**key))
                        .map(|(_, ordinals)| ordinals.len())
                        .sum();
                    debug_assert_eq!(doomed, 0, "skipped prune would drop claims");
                }
            }
            if self.claims_prune_dirty {
                self.prune_dead_claims();
            }
            if self.claim_counts >= self.limits.open_calls + self.limits.refused_begins {
                #[cfg(test)]
                self.record_claim_trace_for_test(claim_trace_start);
                return Err(AttestationRefusal::ClaimsExhausted);
            }
        }
        // Keyed by the entry-invariant identity: two admissions for one
        // physical invocation (same thread, same entry time) are an
        // ambiguity even when their returned words differ.
        //
        // r17: a dead key's claim is garbage (its seals refuse
        // anyway, so it can never convert): a filing that collides
        // with one transfers it instead of tainting. This is the
        // eager scoped form of prune_dead_claims (which runs only
        // under claim-store pressure, far too late for a re-mint).
        // Same-key double-filing still taints (genuine double-ingest,
        // pinned by the identical-begins cells): only dead olds move.
        let dead_olds: Vec<JournalDomainKey> = self
            .claims
            .get(&identity)
            .map(|claimants| {
                claimants
                    .keys()
                    .filter(|old| *old != &key && !self.key_is_live(**old))
                    .copied()
                    .collect()
            })
            .unwrap_or_default();
        for old in &dead_olds {
            if let Some(claimants) = self.claims.edit().get_mut(&identity)
                && let Some(removed) = claimants.remove(old)
            {
                self.claim_counts = self.claim_counts.saturating_sub(removed.len());
                self.unindex_claims(*old, removed.len());
            }
        }
        let mine = self
            .claims
            .edit()
            .entry(identity)
            .or_default()
            .entry(key)
            .or_default();
        // Claims file in pass order: the taint-expiry prune ends a
        // deque at its first survivor on this.
        debug_assert!(
            mine.back()
                .is_none_or(|last| last.filed_pass <= claim.filed_pass),
            "claims file in pass order"
        );
        mine.push_back(claim);
        self.claim_counts += 1;
        self.index_claim(key);
        // A claim pushed for an already-dead key is pruneable, and no
        // liveness transition announced it: flag the prune explicitly.
        if !self.key_is_live(key) {
            self.claims_prune_dirty = true;
        }
        if self.claims[&identity]
            .values()
            .map(VecDeque::len)
            .sum::<usize>()
            > 1
        {
            // No ordering can select between identical physical inputs.
            // Preserve claims unconsumed and make the ambiguity sticky,
            // including across later pruning and staging voids.
            self.taint_image(fingerprint.image, TaintCause::ClaimAmbiguity);
        }
        #[cfg(test)]
        self.record_claim_trace_for_test(claim_trace_start);
        Ok(())
    }

    /// Test-only: run the dead-claim prune directly. Production runs
    /// it under claim-store pressure; the orphan twins pose its effect
    /// deterministically instead of filling the store. The prune must
    /// be dirty (a dead-key claim was pushed), exactly as production
    /// requires before pruning.
    #[cfg(test)]
    pub(crate) fn prune_dead_claims_for_test(&mut self) {
        assert!(
            self.claims_prune_dirty,
            "the orphan pose pushes a dead-key claim before pruning"
        );
        self.prune_dead_claims();
    }

    /// Drop dead keys' claims: their seals refuse anyway, so their
    /// authority is garbage. Solely-dead-claimed staged entries keep
    /// their skip (never convert, never barrier the living).
    pub(super) fn prune_dead_claims(&mut self) {
        #[cfg(test)]
        {
            self.test_prune_runs += 1;
        }
        let live: BTreeSet<JournalDomainKey> = self
            .keys
            .keys()
            .copied()
            .filter(|key| self.key_is_live(*key))
            .collect();
        self.claims.edit().retain(|_, claimants| {
            claimants.retain(|key, _| live.contains(key));
            !claimants.is_empty()
        });
        // The prune rebuilds the per-key claim index in its
        // existing recount pass (fix3 B2): no new scan.
        self.claims_by_key.clear();
        let mut recount = 0usize;
        for claimants in self.claims.values() {
            for (key, mine) in claimants {
                recount += mine.len();
                if !mine.is_empty() {
                    *self.claims_by_key.entry(*key).or_insert(0) += mine.len();
                }
            }
        }
        self.claim_counts = recount;
        self.claims_prune_dirty = false;
    }

    /// Peek the exact invocation claim after whole-quantum uniqueness
    /// validation. Conversion mints its ticket from that H0 identity.
    pub(super) fn peek_claim(
        &self,
        identity: &CallIdentity,
        key: JournalDomainKey,
    ) -> Option<AdmittedJournalClaim> {
        self.claims
            .get(identity)
            .and_then(|claimants| claimants.get(&key))
            .and_then(|ordinals| ordinals.front().copied())
    }
}
