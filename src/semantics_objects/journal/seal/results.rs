//! SPDX-License-Identifier: GPL-3.0-or-later
//! SPDX-FileCopyrightText: 2026 Denis Mingulov <denis@mingulov.com>
//! split-from: src/semantics_objects/journal/seal.rs

use super::*;

/// One domain's bootstrap: its Session-issued birth grant, verified at
/// attestation and re-verified by the seal, so a chain break between
/// attestation and seal still refuses.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) struct BootstrapReceipt {
    pub(in crate::semantics_objects::journal) grant: SessionBirthGrant,
}

impl BootstrapReceipt {
    /// Production birth attestation: the Session grant is the birth
    /// authority; the adapter checks its bundled native evidence plus
    /// the live closure generation and its retained sightings/audit
    /// chain as a backstop (an inconsistent grant refuses). The seal
    /// re-verifies with fresh evidence before converting.
    pub(crate) fn attest(
        adapter: &JournalAdapter,
        grant: &SessionBirthGrant,
    ) -> Result<Self, BirthRefusal> {
        if grant.closure_generation != adapter.audit.closure_generation() {
            return Err(BirthRefusal::ClosureStale);
        }
        let fenced_through = adapter.key_resume_fence(grant.proof.key);
        // ExecMarker cuts backdate to the cookie mint (scan-delayed
        // exec detection); the receipt carries the effective cut so
        // the seal re-verifies and pins the same value attestation
        // checked. Other kinds keep the quantum cut exactly.
        let birth_cut =
            adapter.exec_marker_cut(&grant.proof, grant.birth, grant.birth_cut, fenced_through);
        if let Some(stream) = grant.stream
            && (stream.native.journal_tag() != grant.proof.key.domain_tag
                || !adapter.accepts_birth_cut(&JournalBirthCut {
                    binding: stream,
                    ordinal: ConsumptionOrdinal(birth_cut),
                }))
        {
            return Err(BirthRefusal::EvidenceMismatch);
        }
        if birth_cut < fenced_through {
            return Err(BirthRefusal::BelowVoidFence);
        }
        adapter.verify_birth(
            &grant.proof,
            grant.birth,
            birth_cut,
            fenced_through,
            &grant.evidence,
            grant.closure_generation,
        )?;
        let mut grant = *grant;
        grant.birth_cut = birth_cut;
        Ok(Self { grant })
    }

    pub(crate) fn proof(&self) -> JournalDomainProof {
        self.grant.proof
    }

    /// The immutable qualified incarnation already proven by this receipt.
    pub(crate) fn domain(&self) -> ObjectDomain {
        self.grant.proof.domain()
    }

    pub(crate) fn birth(&self) -> BirthKind {
        self.grant.birth
    }

    pub(crate) fn birth_cut(&self) -> u64 {
        self.grant.birth_cut
    }

    pub(crate) fn closure_generation(&self) -> u64 {
        self.grant.closure_generation
    }

    #[cfg(test)]
    pub(crate) fn scripted(
        proof: JournalDomainProof,
        birth: BirthKind,
        birth_cut: u64,
        closure_generation: u64,
    ) -> Self {
        Self {
            grant: SessionBirthGrant::scripted(proof, birth, birth_cut, closure_generation),
        }
    }
}

/// One settled call for H9: its model ticket, function and cuts. Read-only
/// output; H9 orders by these cuts but mints nothing from them.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) struct SealedCall {
    pub(crate) ticket: CallToken,
    pub(crate) key: CallKey,
    pub(crate) function: u32,
    pub(crate) begin_cut: u64,
    pub(crate) end_cut: Option<u64>,
    pub(crate) abandoned: bool,
    /// Correlation fingerprint (H9 exact binding): the sealed
    /// session and mechanism class, mirroring the call's origin
    /// fact. The staged head must match exactly (see
    /// [`SealedCall::matches_head`]).
    pub(crate) session: super::super::HandleInput<super::super::SessionHandle>,
    pub(crate) mechanism: super::super::state::MechClass,
    /// The settled END's validated length outcome (keymeta §9):
    /// `Some` only for 648-byte END+length forms (a read value or an
    /// unavailable trailer). Never part of correlation
    /// ([`SealedCall::matches_head`]); the Joint replay binds it to
    /// the operation it measured.
    pub(crate) length: Option<crate::keymeta::LengthOutcome>,
}

impl SealedCall {
    /// Whether this sealed call IS the staged head's call (H9 exact
    /// correlation): FIRST the same admitted invocation — the sealed
    /// key's admission ordinal IS the head's H0 position (C2
    /// identity: conversion mints tickets from queued admissions, so
    /// value-equal shapes from different invocations never match) —
    /// then the same catalog function, the same session, and the same
    /// mechanism capture shape up to the producer's return rewrites
    /// (below). Value words are never compared (only
    /// the finite class crosses); an unreadable sealed session never
    /// matches; a session-less staged head matches only a
    /// session-less sealed call.
    pub(crate) fn matches_head(
        &self,
        function: u32,
        session: u64,
        mechanism_capture: u32,
        head_position: u64,
    ) -> bool {
        if self.key.admission() != head_position {
            return false;
        }
        if self.function != function {
            return false;
        }
        use super::super::state::MechClass;
        use p11scope_ebpf_common::{ARG_NONE, lifecycle};
        // The sealed fingerprint is the BEGIN's entry-time class; the
        // staged head carries the return-time S1 words. The admission
        // bound above was already checked against this BEGIN under the
        // producer's rewrite rules (`returned_words_agree`) before
        // conversion, so only those class-level rewrites are allowed
        // here: an absent session may read `SESSION_NONE` (or the
        // returned `C_OpenSession` handle), and a not-captured or
        // unreadable entry mechanism may read VALUE or UNREADABLE for a
        // mechanism-bearing function.
        let semantics = crate::kinds::DESCRIPTORS.get(function as usize + 1);
        let session_ok = match self.session {
            super::super::HandleInput::Value(handle) => handle.0 == session,
            super::super::HandleInput::Absent => {
                session == p11scope_ebpf_common::SESSION_NONE
                    || semantics.is_some_and(|semantics| {
                        semantics.session_arg == ARG_NONE
                            && semantics.lifecycle == lifecycle::OPEN_SESSION
                    })
            }
            super::super::HandleInput::Unreadable => false,
        };
        if !session_ok {
            return false;
        }
        let bits = mechanism_capture & capture::MECHANISM_MASK;
        let class = if bits == capture::MECHANISM_VALUE {
            MechClass::Value
        } else if bits == capture::MECHANISM_NULL {
            MechClass::Null
        } else if bits == capture::MECHANISM_UNREADABLE {
            MechClass::Unreadable
        } else {
            MechClass::NotCaptured
        };
        self.mechanism == class
            || (semantics.is_some_and(|semantics| semantics.mechanism_arg != ARG_NONE)
                && matches!(
                    self.mechanism,
                    MechClass::NotCaptured | MechClass::Unreadable
                )
                && matches!(class, MechClass::Value | MechClass::Unreadable))
    }
}

/// The sealed prefix H9 consumes: the proven domain, frontier, birth
/// and bootstrap cuts, the settled calls and the still-open keys. Built
/// only by a passing seal; the only path to a production
/// [`CompleteInputPrefix`].
#[derive(Debug)]
pub(crate) struct SealedObjectPrefix {
    pub(in crate::semantics_objects::journal) domain: ObjectDomain,
    pub(in crate::semantics_objects::journal) frontier: u64,
    pub(in crate::semantics_objects::journal) birth_cut: u64,
    pub(in crate::semantics_objects::journal) bootstrap: Option<u64>,
    pub(in crate::semantics_objects::journal) settled: Vec<SealedCall>,
    // Existing single-call H9 consumes only the current begin-ordered delta.
    // Replay steps may additionally name retained prior conversions appended
    // to this SAME table; they do not widen legacy replay permission.
    pub(in crate::semantics_objects::journal) settled_len: usize,
    pub(in crate::semantics_objects::journal) replay_steps: Vec<SealReplayStep>,
    // The original paid conversion locator follows the same table/steps.
    // No consumer can construct an index or substitute its allocation.
    pub(in crate::semantics_objects::journal) replay_index: Option<seal_replay::ReplayIndex>,
    pub(in crate::semantics_objects::journal) open: Vec<CallKey>,
}

#[allow(dead_code)] // H9's frozen read interface; H8 seals through it.
impl SealedObjectPrefix {
    /// The proven incarnation this prefix settles.
    pub(crate) fn domain(&self) -> ObjectDomain {
        self.domain
    }

    /// The sealed frontier cut (H9 orders S1 replay at or below it).
    pub(crate) fn frontier_cut(&self) -> u64 {
        self.frontier
    }

    /// The genuine birth cut this prefix was sealed under: proven
    /// history starts above it.
    pub(crate) fn birth_cut(&self) -> u64 {
        self.birth_cut
    }

    /// The model's bootstrap authority for this seal, when the seal
    /// claims any: strictly above the birth, the last sealed frontier,
    /// the void fence and every recorded or pending loss bound. A seal
    /// whose held calls pin below those floors claims nothing (`None`):
    /// it continues under the model's existing floor instead of
    /// presenting a bootstrap the model must refuse. The model input,
    /// not the birth.
    pub(crate) fn bootstrap_cut(&self) -> Option<u64> {
        self.bootstrap
    }

    /// The calls settled by this seal, in begin-cut order.
    pub(crate) fn settled(&self) -> &[SealedCall] {
        &self.settled[..self.settled_len]
    }

    /// The still-open keys at the frontier, for H9's pending alignment.
    pub(crate) fn open_keys(&self) -> &[CallKey] {
        &self.open
    }

    pub(in crate::semantics_objects) fn prefix(&self) -> CompleteInputPrefix {
        CompleteInputPrefix::from_sealed_parts(
            self.domain,
            self.frontier,
            &self.open,
            self.bootstrap,
        )
    }
}

/// A passing seal: the sealed prefix plus the conversion and settlement
/// effects that produced it.
#[derive(Debug)]
pub(crate) struct SealSuccess {
    pub(crate) prefix: SealedObjectPrefix,
    pub(crate) effects: ObjectEffects,
}

/// A refused seal: the finite gap plus any effects the refusal itself
/// applied (abandonment invalidations are reported, never swallowed).
#[derive(Debug)]
pub(crate) struct SealFailure {
    pub(in crate::semantics_objects::journal) scope: SealFailureScope,
    pub(crate) gap: JournalGap,
    pub(crate) effects: ObjectEffects,
    /// H3-loss acknowledgement: H0 positions below this watermark were
    /// voided by this seal. The joint tick forwards it to the H3
    /// finalizer (`acknowledge_h3_void`); `None` when this seal voided
    /// no H3 loss.
    pub(crate) h3_voided: Option<u64>,
    /// The void's recorded fence: the consumed-history upper cut the
    /// void fenced, when this failure IS a void. Feeds store it at
    /// their loss close and refuse below-fence receipts; `None` for
    /// every non-void refusal.
    pub(crate) fence: Option<u64>,
    /// The seal never observed fresh birth evidence: its evidence
    /// take failed with this refusal. `None` when the take
    /// succeeded or never ran. Only the take-failure arm sets this;
    /// every other constructor leaves it `None`.
    pub(crate) take_failed: Option<crate::attach::BirthObservationRefusal>,
}

/// Identity of an existing adapter refusal, never positive authority.
/// Rare global losses retain at most JournalLimits::domain_keys domains.
#[derive(Debug)]
pub(in crate::semantics_objects::journal) enum SealFailureScope {
    Unqualified,
    Domain(ObjectDomain),
    AffectedDomains(Vec<ObjectDomain>),
}

impl SealFailure {
    /// Fill a deferred rejection's finished work into the failure that
    /// decided it: the effects its cursor applied and, for all-key
    /// rejections, the scope it accumulated (in key order).
    pub(crate) fn fill_rejection(&mut self, done: CompletedRejection) {
        if self.effects.effects.is_empty() {
            self.effects = done.effects;
        } else {
            self.effects.effects.extend(done.effects.effects);
        }
        if let Some(scope) = done.scope {
            self.scope = SealFailureScope::AffectedDomains(scope);
        }
        if let Some(gap) = done.gap {
            self.gap = gap;
        }
    }

    /// The scope a deferred all-key rejection carries until its cursor
    /// fills it (never `Unqualified`, so no domain narrowing rewrites it).
    pub(in crate::semantics_objects::journal) fn deferred_scope() -> SealFailureScope {
        SealFailureScope::AffectedDomains(Vec::new())
    }

    #[cfg(test)]
    pub(crate) fn affects_proof_for_test(&self, proof: &JournalDomainProof) -> bool {
        self.affects_domain(proof.domain())
    }

    pub(crate) fn affects_domain(&self, domain: ObjectDomain) -> bool {
        match &self.scope {
            SealFailureScope::Unqualified => false,
            SealFailureScope::Domain(owned) => *owned == domain,
            SealFailureScope::AffectedDomains(owned) => owned.contains(&domain),
        }
    }

    /// Delivery disposition for one seal failure: a take failed
    /// on contention, deadline or a live race is unknown, not
    /// negative, so it retries with staging intact (the next tick
    /// takes again) instead of ending the session; every other
    /// failure keeps its gap's disposition. Only the transient
    /// refusals retry: every other take refusal names a permanent
    /// fact (an unreadable row the recheck will never see again, a
    /// poisoned or wrong marker, lost custody, a mismatched binding,
    /// a rejected witness, a witness whose truth broke), so it
    /// keeps the prompt fallback. A take that stays failed degrades
    /// via the watchdog park, like any stuck retry. Failure
    /// selection, the audited disposition and the feed paths share
    /// this mapping.
    pub(crate) fn delivery_disposition(&self) -> crate::semantics_key_use::SealFailureDisposition {
        use crate::attach::BirthObservationRefusal as Refusal;
        use crate::semantics_key_use::SealFailureDisposition as Disposition;
        match self.take_failed {
            Some(
                Refusal::CurrentPartition
                | Refusal::EpochDrift
                | Refusal::TakeDeadline
                | Refusal::SessionBorrowed,
            ) => Disposition::Retry,
            _ => crate::semantics_key_use::disposition_of(self.gap),
        }
    }

    /// Union another failure's scope into this one (pending-void
    /// merge): domain sets unite; an unqualified side widens the
    /// union to unqualified.
    pub(crate) fn merge_scope_from(&mut self, other: &SealFailure) {
        let joined = match (&self.scope, &other.scope) {
            (
                SealFailureScope::AffectedDomains(mine),
                SealFailureScope::AffectedDomains(theirs),
            ) => {
                let mut domains = mine.clone();
                domains.extend(theirs.iter().cloned());
                domains.sort();
                domains.dedup();
                SealFailureScope::AffectedDomains(domains)
            }
            _ => SealFailureScope::Unqualified,
        };
        self.scope = joined;
    }
}

/// Finite attestation refusal.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum AttestationRefusal {
    /// Original physical invocation is already below its irreversible
    /// return fence and no unique unconsumed retained START owns it.
    InvocationStale,
    ImageTainted,
    KeysExhausted,
    Stopped,
    /// Another live key for this image already converted: calls
    /// attributed under sole-key authority cannot be re-examined once
    /// a sibling instance appears.
    ImageSealed,
    /// The per-call claim store is full: conversion must dispose
    /// staged calls (or a void must clear them) before new admissions
    /// claim authority.
    ClaimsExhausted,
}

/// Finite Session-drain-bind refusal.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum DrainBindRefusal {
    /// The admission's native domain attested no key on this adapter:
    /// only attested domains bind drains.
    DomainUnattested,
    /// The domain already binds another EVENTS-map identity: the first
    /// Session binding wins, never a rebind.
    DrainConflict,
}

/// What accounting one predecessor-claimed original needed: retired
/// under its own sole claim, already gone, or orphaned (retained but
/// the strict retirement refused, so the caller must release it or fail
/// the step).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum PredecessorRetireOutcome {
    /// The exact original retired under the predecessor: its own sole
    /// claim left the store with it and custody released.
    Retired,
    /// No exact retained original exists (a taint, void or disposal
    /// already released it, or it converted), and no delayed-END open
    /// entry either: nothing for any seal to wait on.
    NothingRetained,
    /// The exact original is retained but the strict sole-claim
    /// retirement refused (pruned or ambiguous claims, a subject mark,
    /// or a ledger mismatch): the caller must release it or fail the
    /// step, or the successor's seal waits on a call it can never
    /// attribute.
    Orphaned,
}
