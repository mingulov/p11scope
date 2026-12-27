//! SPDX-License-Identifier: GPL-3.0-or-later
//! SPDX-FileCopyrightText: 2026 Denis Mingulov
//! split-from: src/semantics_objects/journal.rs

use super::*;

mod admitted_keys;
mod binding_keys;
mod claims;
mod fences;
mod retained_admission;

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
#[cfg(test)]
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
    /// Where the other libraries of this program had got to when this key was
    /// made. A call of this key's library up to there was told without a
    /// key, so the history of this key begins behind it.
    pub(super) begins_behind: u64,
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
                .session
                .producers()
                .is_some_and(|retained| retained.same_producers(producers))
        {
            return Err(BirthCutRefusal::Foreign);
        }
        if self.stream.is_broken() || self.stream.is_invalidated() || self.stream.is_stopped() {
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
            // record, an unreadable fault counter, a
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
            let resyncs = !self.stream.is_stopped()
                && (!linked
                    || (self.stream.is_invalidated()
                        && self.stream.consumed_through() != u64::MAX));
            if !resyncs {
                return Err(BirthCutRefusal::Gap);
            }
            if linked {
                self.stream.void_through(self.stream.consumed_through());
                // Diagnostic-only (Task 0): the re-sync above fenced
                // one void. The fence is unchanged.
                self.diagnosis.note_resync_void();
            }
            self.stream.resync(cut);
        }
        match self.stream.boundary() {
            Some(boundary) if boundary.same_boundary(cut) => {}
            None if self.stream.consumed_through() == 0 && cut.is_initial() => {
                self.stream.read_to(Some(cut.clone()));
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
        !self.stream.is_broken()
            && !self.stream.is_invalidated()
            && !self.stream.is_stopped()
            && self.ledger.generation() == Some(cut.binding.ledger)
            && cut.ordinal.0 <= self.stream.consumed_through()
            && self.stream.boundary().is_some_and(|boundary| {
                boundary.cursor() == cut.binding.cursor
                    && boundary.events().id() == cut.binding.events
            })
            && self.session.producers().is_some_and(|producers| {
                producers.native_domain() == cut.binding.native
                    && producers.events_id() == cut.binding.events
            })
    }

    /// Whether the history of this key may begin only behind `cut`.
    pub(crate) fn begins_behind(&self, proof: &JournalDomainProof, cut: &JournalBirthCut) -> bool {
        cut.ordinal.0 < self.key_resume_fence(proof.key)
    }

    pub(crate) fn quiet_sighting_at(&self, image: ImageIdentity, cut: &JournalBirthCut) -> bool {
        self.accepts_birth_cut(cut)
            && self
                .domains
                .sightings()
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
