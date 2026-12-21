//! SPDX-License-Identifier: GPL-3.0-or-later
//! SPDX-FileCopyrightText: 2026 Denis Mingulov <denis@mingulov.com>
//! Pure S2/S3 reference model: instance/session/object observation lifetimes.
//!
//! One capture-owned [`ObjectSemantics`] owns capture-local IDs, budgets,
//! semantic domains, session incarnations, per-session object views and the
//! bounded pending-call table. Inputs are typed reference facts:
//!
//! - [`ObjectSemantics::begin`] admits one logical call at its reference
//!   entry cut ([`OriginFact`]); returned handles are unknown at begin.
//! - [`ObjectSemantics::complete`] stages that call's matched outcome
//!   ([`CompletedFact`]) privately; nothing is published.
//! - [`ObjectSemantics::settle`] accepts an opaque complete-input prefix
//!   ([`CompleteInputPrefix`]) and applies the covered history in reference
//!   cut order, once, predecessors before dependents.
//! - [`ObjectSemantics::invalidate`] applies an explicit reference boundary
//!   (loss, exec, fork, unload, token reset...) to an [`AffectedScope`].
//!
//! The model never derives authority from PIDs, paths, equal handles,
//! metadata, completion arrival order or timestamps. Domains, cuts, call keys,
//! prefixes and bootstrap statements are reference evidence: their
//! constructors are test-only (`#[cfg(test)]`) until a later reviewed task
//! supplies independently proven production evidence. No production feed is
//! wired yet (Tasks 3/4/6), so non-test builds carry this module unused.
//!
//! Privacy: raw session/object handles, domain words, slot/epoch words, cuts
//! and call keys live in private newtypes whose `Debug` is redacted. Effects,
//! errors and the projection carry capture-local public IDs and finite facts.
#![cfg_attr(not(test), allow(dead_code))]

mod credit;
pub(crate) mod journal;
mod recovery_cursor;
mod state;

#[cfg(test)]
pub(crate) use state::trace_settlement_for_test;

use p11scope_ebpf_common::LinuxLayout;
use p11scope_ebpf_common::object_policy::{
    SafeAttributeKind, SafeCurve, classify_attribute_scalar, classify_ec_params,
    safe_attribute_kind, valid_safe_attribute_length,
};
use std::fmt;

/// The v3 ceiling of accessing-session relations per object. Current
/// accepted authority proves at most one (the view's own session); no
/// cross-session identity input exists, so storage does not reserve 32.
pub(crate) const MAX_ACCESS_RELATIONS: usize = 32;

/// Accepted inputs per call (descriptor input/result/find/template bounds).
pub(crate) const MAX_INPUT_HANDLES: usize = 2;
pub(crate) const MAX_RESULT_HANDLES: usize = 2;
pub(crate) const MAX_FIND_HANDLES: usize = 8;
pub(crate) const MAX_TEMPLATE_ATTRIBUTES: usize = 8;
/// Seven classified metadata fields per source (requested / established).
/// F16 (7.05 PQC) appends the parameter set at index 6; indices 0..5 keep
/// their kinds.
pub(crate) const METADATA_FIELDS: usize = 7;

// ---------------------------------------------------------------------------
// Private words
// ---------------------------------------------------------------------------

macro_rules! redacted_debug {
    ($name:ident) => {
        impl fmt::Debug for $name {
            fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
                f.write_str(concat!(stringify!($name), "(..)"))
            }
        }
    };
}

mod facts;
mod views;
pub(crate) use facts::*;
pub(crate) use views::*;

/// A nonzero PKCS#11 object handle word. Private; never formatted.
#[derive(Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub(crate) struct ObjectHandle(u64);
redacted_debug!(ObjectHandle);

impl ObjectHandle {
    /// `CK_INVALID_HANDLE` (zero) is never an object handle.
    pub(crate) fn new(raw: u64) -> Option<Self> {
        (raw != 0).then_some(Self(raw))
    }
}

/// A nonzero PKCS#11 session handle word. Private; never formatted.
#[derive(Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub(crate) struct SessionHandle(u64);
redacted_debug!(SessionHandle);

impl SessionHandle {
    pub(crate) fn new(raw: u64) -> Option<Self> {
        (raw != 0).then_some(Self(raw))
    }
}

/// A PKCS#11 3.2 async id word: the `C_AsyncJoin` argument scalar or
/// the `C_AsyncGetID` output scalar. Internal correlation key only;
/// never rendered, never serialized.
#[derive(Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub(crate) struct AsyncValue(u64);
redacted_debug!(AsyncValue);

impl From<u64> for AsyncValue {
    fn from(raw: u64) -> Self {
        Self(raw)
    }
}

/// Exact outer semantic domain: caller incarnation, process image, native
/// source (image-domain tag), proven load instance and initialization era.
///
/// Producer contract (Tasks 3/6), on which ended-domain pruning relies:
/// - every identity includes a capture-local, never-reused
///   instance/incarnation component;
/// - a producer never registers or bootstraps an identity that has ended.
///
/// The model fails closed regardless: a fact naming a domain it does not
/// hold (never registered, or pruned) is refused and counted as a gap. It
/// never creates a domain implicitly, accepts a bootstrap for it, or joins.
#[derive(Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub(crate) struct ObjectDomain {
    caller: u64,
    image: u64,
    native_source: u64,
    instance: u64,
    init_era: u32,
    incarnation: u32,
}
redacted_debug!(ObjectDomain);

impl ObjectDomain {
    /// Reference-evidence boundary: tests construct explicit domains. A
    /// production constructor requires Task 3's reviewed instance proof.
    #[cfg(test)]
    pub(crate) fn reference(
        caller: u64,
        image: u64,
        native_source: u64,
        instance: u64,
        init_era: u64,
    ) -> Self {
        debug_assert!(init_era <= u64::from(u32::MAX));
        Self {
            caller,
            image,
            native_source,
            instance,
            init_era: init_era as u32,
            incarnation: 0,
        }
    }

    /// Sealed production mint: only the journal child calls this, with a
    /// domain proof it built from actual H3 admission evidence. No raw
    /// words, ordinals or booleans mint a domain.
    pub(in crate::semantics_objects) fn sealed(proof: &journal::JournalDomainProof) -> Self {
        proof.domain()
    }

    /// Part-wise construction for the sealed proof above. Module-family
    /// only; every production caller goes through the proof type.
    pub(in crate::semantics_objects) fn from_sealed_parts(
        caller: u64,
        image: u64,
        native_source: u64,
        instance: u64,
        init_era: u64,
        incarnation: u32,
    ) -> Self {
        // Eras never advance past one (an ended era is terminal; no
        // next-era path exists), so the era always fits beside the
        // incarnation in the pinned 40-byte layout.
        debug_assert!(init_era <= u64::from(u32::MAX));
        Self {
            caller,
            image,
            native_source,
            instance,
            init_era: init_era as u32,
            incarnation,
        }
    }

    /// The per-instance budget key (all fields but the initialization era).
    fn instance_key(&self) -> (u64, u64, u64, u64) {
        (self.caller, self.image, self.native_source, self.instance)
    }
}

/// An ordinal cut in one domain's admitted reference history. Distinct from
/// observation timestamps and from delivery order.
#[derive(Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub(crate) struct RefCut(u64);
redacted_debug!(RefCut);

impl RefCut {
    #[cfg(test)]
    pub(crate) fn reference(cut: u64) -> Self {
        Self(cut)
    }

    /// Sealed production mint: only the journal child calls this, with a
    /// consumption ordinal from the retained drain. No raw ordinal mints
    /// a cut.
    pub(in crate::semantics_objects) fn sealed(ordinal: journal::ConsumptionOrdinal) -> Self {
        Self(ordinal.cut())
    }
}

/// A stable logical-call key within one domain's reference history.
#[derive(Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub(crate) struct CallKey(u64);
redacted_debug!(CallKey);

impl CallKey {
    #[cfg(test)]
    pub(crate) fn reference(key: u64) -> Self {
        Self(key)
    }

    /// Sealed production mint: only the journal child calls this, with a
    /// checked nonrecycled ticket from its reservation owner. No raw
    /// word mints a key.
    pub(in crate::semantics_objects) fn sealed(ticket: journal::JournalTicket) -> Self {
        Self(ticket.key())
    }

    /// The admission ordinal this key binds (C2): sealed keys mint
    /// from the converted admission's H0 ordinal; reference keys
    /// carry their scripted ordinal. H9 identity compares this to the
    /// staged head's H0 position.
    pub(crate) fn admission(self) -> u64 {
        self.0
    }
}

/// Known slot/token scope evidence, or explicitly unknown. Unknown is
/// neither slot zero nor proof of separation.
#[derive(Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub(crate) enum SlotScope {
    Unknown,
    Known(KnownScope),
}

impl fmt::Debug for SlotScope {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Unknown => f.write_str("Unknown"),
            Self::Known(_) => f.write_str("Known(..)"),
        }
    }
}

/// A proven slot and observed local token epoch (never a token serial).
#[derive(Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub(crate) struct KnownScope {
    slot: u64,
    token_epoch: u64,
}

impl SlotScope {
    #[cfg(test)]
    pub(crate) fn reference_known(slot: u64, token_epoch: u64) -> Self {
        Self::Known(KnownScope { slot, token_epoch })
    }

    /// Equal known scope, or either side unknown.
    fn compatible(self, other: Self) -> bool {
        match (self, other) {
            (Self::Known(a), Self::Known(b)) => a == b,
            _ => true,
        }
    }
}

// ---------------------------------------------------------------------------
// Public capture-local IDs
// ---------------------------------------------------------------------------

/// A checked, never-recycled call ticket. Not an object generation.
#[derive(Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub(crate) struct CallToken(u64);

impl fmt::Debug for CallToken {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "call#{}", self.0)
    }
}

/// A capture-local object observation incarnation (`object#N`).
#[derive(Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub(crate) struct ObjectId(u64);

impl ObjectId {
    /// The capture-local public id for output rows. Read-only: H9
    /// never mints ids from integers (staged with the producer).
    pub(crate) const fn as_u64(self) -> u64 {
        self.0
    }
}

/// H9 metadata-at-use: per-field presence bitmaps, structurally
/// value-free. Bit `i` is field `i` in [`SafeAttributeKind`] order;
/// only discriminants are ever read — values never cross to H9.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub(crate) struct KeyMetadataFlags {
    /// Requested via template or query (whether or not a value
    /// arrived).
    pub requested: u8,
    /// A retained value exists (current, conflict or invalidation
    /// history — never the value itself).
    pub established: u8,
    /// Two claims disagreed on this field (requested or
    /// established side): labels needing it are unusable.
    pub conflicted: u8,
}

impl KeyMetadataFlags {
    pub(crate) fn requested_count(self) -> u32 {
        self.requested.count_ones()
    }

    pub(crate) fn established_count(self) -> u32 {
        self.established.count_ones()
    }

    pub(crate) fn is_requested(self, field: usize) -> bool {
        field < METADATA_FIELDS && self.requested & (1 << field) != 0
    }

    pub(crate) fn is_established(self, field: usize) -> bool {
        field < METADATA_FIELDS && self.established & (1 << field) != 0
    }

    pub(crate) fn is_conflicted(self, field: usize) -> bool {
        field < METADATA_FIELDS && self.conflicted & (1 << field) != 0
    }
}

/// H9 receipt snapshot: resolved label (own established sizes/curve
/// or a pair-inherited RSA size, never key material), attribution
/// validity, and the one proven accessing session — everything a
/// positional receipt may carry.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) struct ReceiptSnapshot {
    pub label: Option<KeyLabel>,
    pub attribution_valid: bool,
    pub session: SessionIncarnation,
}

impl fmt::Debug for ObjectId {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "object#{}", self.0)
    }
}

/// A capture-local session incarnation (`sess#N`).
#[derive(Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub(crate) struct SessionIncarnation(u64);

impl SessionIncarnation {
    /// The capture-local public id for output rows. Read-only: H9
    /// never mints ids from integers (staged with the producer).
    pub(crate) const fn as_u64(self) -> u64 {
        self.0
    }
}

impl fmt::Debug for SessionIncarnation {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "sess#{}", self.0)
    }
}

// ---------------------------------------------------------------------------
// Finite reasons
// ---------------------------------------------------------------------------

/// Every finite refusal, uncertainty and boundary reason. Carries no data.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub(crate) enum ObjectGap {
    // Settlement / proof.
    BootstrapUnproven,
    BootstrapRefused,
    PrefixContradiction,
    StalePrefix,
    ClosedFrontier,
    DuplicateCall,
    DuplicateCompletion,
    StaleToken,
    FencedCompletion,
    MalformedFact,
    UnsupportedFunction,
    DomainEnded,
    // Result protocols.
    ResultProtocolUnavailable,
    PendingResultUnavailable,
    OutputUnreadable,
    PairDuplicate,
    NullMechanismCancel,
    // Joins.
    SameSessionOverlap,
    /// Same-thread nested re-entry (controller ruling
    /// v080-nss-ec-double R2, 2026-11-21; renamed neutral in R3):
    /// the call started and ended on one native thread strictly
    /// inside another open call on the same session (the known
    /// instance is the NSS softoken EC-keygen pairwise self-test;
    /// a same-thread nested call from an application signal handler
    /// or a provider callback nests too, so the issuer is never
    /// proven), so the inner key join is withheld under this
    /// precise reason. H9 routes the terminal to the
    /// `same_thread_nested` unknown row; the nested pair alone
    /// does not obstruct otherwise provable outer outputs.
    /// Cross-thread or unprovable overlap keeps
    /// `SameSessionOverlap`.
    SameThreadNested,
    OverlapUncertain,
    OutputCollision,
    StaleOrigin,
    DependencyBroken,
    UnprovenInput,
    UnprovenSession,
    MetadataUncertain,
    // Lifecycle / boundaries.
    DestroyAlias,
    CloseUncertain,
    CloseAllUncertain,
    LogoutUncertain,
    SessionClosed,
    InvalidHandle,
    AmbiguousOutcome,
    SessionContradiction,
    HandleReuse,
    Finalize,
    TokenReset,
    Exec,
    Fork,
    Unload,
    Loss,
    // Bounds.
    PendingCapacity,
    SessionCapacity,
    ObjectCapacity,
    InstanceCapacity,
    IdExhausted,
    // Removal, unseen finalize and lost-outcome evidence.
    DeviceLoss,
    UnseenFinalize,
    InconsistentMechanism,
    OutcomeLost,
    // Domain registration.
    UnknownDomain,
    DomainPruned,
}

// ---------------------------------------------------------------------------
// Limits and the model
// ---------------------------------------------------------------------------

/// Injectable bounds; [`ObjectLimits::policy`] is the v3 contract.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) struct ObjectLimits {
    pub(crate) live_sessions_per_instance: usize,
    pub(crate) views_per_instance: usize,
    pub(crate) instances: usize,
    pub(crate) session_records: usize,
    pub(crate) object_records: usize,
    pub(crate) pending_calls: usize,
    pub(crate) max_object_id: u64,
    pub(crate) max_session_id: u64,
    pub(crate) max_call_token: u64,
}

impl ObjectLimits {
    pub(crate) const fn policy() -> Self {
        Self {
            live_sessions_per_instance: 1_024,
            views_per_instance: 4_096,
            instances: 4_096,
            session_records: 16_384,
            object_records: 65_536,
            // One model pending call per open H8 call at seal: the
            // model converts what the journal holds, so this tracks
            // JournalLimits::open_calls (raised 1,024 to 4,096 with
            // it; a lower model cap fails seals and taints keys).
            pending_calls: 4_096,
            max_object_id: u64::MAX,
            max_session_id: u64::MAX,
            max_call_token: u64::MAX,
        }
    }
}

// The model converts what the journal holds at seal, so its pending
// cap must never drop below the journal's open cap; a lower model
// cap fails seals and taints keys.
const _: () = assert!(
    ObjectLimits::policy().pending_calls >= journal::JournalLimits::policy().open_calls,
    "ObjectLimits::pending_calls tracks JournalLimits::open_calls"
);

/// The capture-owned object model.
#[derive(Debug)]
pub(crate) struct ObjectSemantics {
    state: state::ModelState,
}

/// A terminal outcome the producer can prove it lost, with an upper-bound
/// reference cut after which the call can no longer take effect.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum LostOutcome {
    /// An admitted call whose completion will never arrive.
    Ticket(CallToken, RefCut),
    /// Begins refused for capacity in this domain are all over by the cut.
    Refused(ObjectDomain, RefCut),
    /// Domain history through the cut is void (fault, malformed record or
    /// H3 loss): proof for the interval ends, the fence floor rises, and
    /// later proof resumes at or above the cut. Only the journal child
    /// reports this, with a sealed domain and cut.
    Voided(ObjectDomain, RefCut),
}

impl ObjectSemantics {
    /// Production construction always uses the policy limits.
    pub(crate) fn new() -> Self {
        Self {
            state: state::ModelState::new(ObjectLimits::policy()),
        }
    }

    /// Test-only limit injection for capacity regressions.
    #[cfg(test)]
    pub(crate) fn with_limits(limits: ObjectLimits) -> Self {
        Self {
            state: state::ModelState::new(limits),
        }
    }

    /// Test-only: put a domain's proof generation at its maximum.
    #[cfg(test)]
    pub(crate) fn exhaust_generation(&mut self, domain: ObjectDomain) {
        self.state.exhaust_generation(domain);
    }

    /// A0 lens (R4), via the model state.
    pub(crate) fn memory_lens(&self) -> crate::memory_counters::ModelLens {
        self.state.memory_lens()
    }

    /// Reference fact: a call's terminal outcome was lost; the cut is an
    /// upper bound on where it could have taken effect.
    pub(crate) fn outcome_lost(
        &mut self,
        lost: LostOutcome,
        ledger: &mut journal::StagingLedger,
    ) -> ObjectEffects {
        self.state.outcome_lost(lost, ledger)
    }

    /// Sealed production input: the journal adapter consumed a begin it
    /// could not represent (reservation exhausted). Records the refusal
    /// exactly like a model capacity refusal — bootstrap voided, fence
    /// floor raised, no bootstrap until a lost-outcome bound — without
    /// admitting a call the adapter cannot track. Returns the void's
    /// invalidation effects for publication with the seal. Only the
    /// journal child calls this, with sealed domain and cut.
    pub(crate) fn note_refused_begin(
        &mut self,
        domain: ObjectDomain,
        cut: RefCut,
        ledger: &mut journal::StagingLedger,
    ) -> ObjectEffects {
        self.state.note_refused(domain, cut.0, ledger)
    }

    /// Register a domain identity before any fact names it. Idempotent
    /// while held. At the instance cap, ended domains with no ticket, live
    /// view or live session are pruned first (lazily). A recently pruned
    /// identity is refused (`DomainPruned`). See the producer contract on
    /// [`ObjectDomain`]: identities are never reused, and an ended identity
    /// is never registered or bootstrapped again.
    pub(crate) fn register_domain(&mut self, domain: ObjectDomain) -> Result<(), ObjectGap> {
        self.state.register_domain(domain)
    }

    /// Admit one logical call at its reference entry cut.
    ///
    /// Producer obligation: never re-deliver a begin the model may have
    /// retired. Only an exact re-delivery of a still-admitted key is a no-op
    /// (`DuplicateCall`); a new key at or below the covered frontier
    /// (`ClosedFrontier`) or at an occupied cut (`MalformedFact`) is
    /// unrepresentable history and contradicts the domain's proof.
    pub(crate) fn begin(
        &mut self,
        origin: OriginFact,
        ledger: &mut journal::StagingLedger,
    ) -> Result<CallToken, ObjectGap> {
        self.state.begin(origin, ledger)
    }

    fn begin_with_resource(
        &mut self,
        origin: OriginFact,
        ledger: &mut journal::StagingLedger,
        resource: &journal::ExistingReservation,
    ) -> (Result<CallToken, ObjectGap>, ObjectEffects) {
        self.state
            .begin_with_resource(origin, ledger, Some(resource))
    }

    /// Whether `domain` ended through a qualified successful
    /// `C_Finalize` with nothing of it left unfinished.
    pub(crate) fn domain_completed(&self, domain: ObjectDomain) -> bool {
        self.state.domain_completed(domain)
    }

    /// Stage one matched completion privately; publishes no object claim.
    pub(crate) fn complete(
        &mut self,
        token: CallToken,
        result: CompletedFact,
        ledger: &mut journal::StagingLedger,
    ) -> ObjectEffects {
        self.state.complete(token, result, ledger)
    }

    /// Apply the history covered by a complete reference prefix.
    pub(crate) fn settle(
        &mut self,
        prefix: CompleteInputPrefix,
        ledger: &mut journal::StagingLedger,
    ) -> ObjectEffects {
        self.state.settle(prefix, ledger)
    }

    /// Settlement appending to `effects` in place; spans
    /// passed to `record` are relative to its length at entry.
    pub(in crate::semantics_objects) fn settle_recorded_into(
        &mut self,
        prefix: CompleteInputPrefix,
        ledger: &mut journal::StagingLedger,
        effects: &mut ObjectEffects,
        record: &mut impl FnMut(state::SettlementTransition, std::ops::Range<usize>),
    ) {
        self.state
            .settle_recorded_into(prefix, ledger, effects, record);
    }

    /// Apply an explicit reference boundary to the affected scope.
    pub(crate) fn invalidate(
        &mut self,
        scope: AffectedScope,
        reason: ObjectGap,
        ledger: &mut journal::StagingLedger,
    ) -> ObjectEffects {
        self.state.invalidate(scope, reason, ledger)
    }

    /// Sealed production input: unbounded abandonment disposes one
    /// domain. Fencing and proof invalidation match a loss, and the
    /// abandoned incarnation's call storage is released with its
    /// custody; the incarnation stays refused. Only the journal's
    /// permanent-refusal paths call this, with a sealed domain.
    pub(crate) fn abandon_domain(
        &mut self,
        domain: ObjectDomain,
        ledger: &mut journal::StagingLedger,
    ) -> ObjectEffects {
        self.state.abandon_domain(domain, ledger)
    }

    /// Test-only: leaf units the retirement cursor charged so far.
    #[cfg(test)]
    pub(crate) fn test_retire_units(&self) -> usize {
        self.state.test_retire_units()
    }

    /// Test-only: total retained bindings plus total retained call keys
    /// across held domains (see the state accessor).
    #[cfg(test)]
    pub(crate) fn domain_rows_for_test(&self) -> (usize, usize) {
        self.state.domain_rows_for_test()
    }

    /// Test-only: `rows` live sessions, views and pending tickets under
    /// one domain (registered if absent).
    #[cfg(test)]
    pub(crate) fn populate_domain_rows_for_test(&mut self, domain: ObjectDomain, rows: usize) {
        self.state.populate_domain_rows_for_test(domain, rows);
    }

    /// Sealed production input: per-call disposal for one abandoned
    /// effect-free call (converted ticket or `None` when never
    /// converted). Returns `None` for a non-effect-free ticket (fail
    /// closed) so the caller keeps whole-key refusal for it. Only
    /// the journal's per-call disposal path calls this.
    pub(crate) fn dispose_abandoned_per_call(
        &mut self,
        token: Option<CallToken>,
        ledger: &mut journal::StagingLedger,
    ) -> Option<ObjectEffects> {
        self.state.dispose_abandoned_per_call(token, ledger)
    }

    pub(crate) fn project(&self) -> ObjectProjection {
        self.state.project()
    }

    /// H9 metadata-at-use snapshot: presence bitmaps only. Values
    /// never cross to H9 (only discriminants are matched).
    pub(crate) fn key_metadata_flags(&self, key: ObjectId) -> Option<KeyMetadataFlags> {
        self.state.key_metadata_flags(key)
    }

    /// H9 receipt snapshot: the resolved label (own established or
    /// pair-inherited size), attribution validity and accessing
    /// session for one object. No access
    /// counts (those need the relations scan; receipts never carry
    /// them).
    pub(crate) fn receipt_snapshot(&self, key: ObjectId) -> Option<ReceiptSnapshot> {
        self.state.receipt_snapshot(key)
    }

    /// 6.07b deferred custody: move one origin pending→detached
    /// (GetID mint). Seal-path (Q2) primitive; only tests drive it
    /// until the journal P1 packet lands.
    // First Q2 seal-path caller lands with journal P1; unit tests drive the state fn directly.
    #[allow(dead_code)]
    pub(crate) fn detach_deferred(
        &mut self,
        session: SessionIncarnation,
        target: u32,
        value: u64,
    ) -> Result<(), state::DeferredRefusal> {
        self.state.detach_deferred(session, target, value)
    }

    /// 6.07b deferred custody: move whole detached custody to the
    /// joiner (Join transfer). Seal-path (Q2) primitive; only tests
    /// drive it until the journal P1 packet lands.
    // First Q2 seal-path caller lands with journal P1; unit tests drive the state fn directly.
    #[allow(dead_code)]
    pub(crate) fn join_deferred_holder(
        &mut self,
        domain: ObjectDomain,
        target: u32,
        value: u64,
        joiner: SessionIncarnation,
    ) -> bool {
        self.state
            .join_deferred_holder(domain, target, value, joiner)
    }

    /// 6.07b deferred custody: consume one live origin exactly once
    /// (Complete). Seal-path (Q2) primitive; only tests drive it
    /// until the journal P1 packet lands.
    #[cfg_attr(not(test), allow(dead_code))] // First Q2 seal-path caller lands with journal P1.
    pub(crate) fn redeem_deferred(&mut self, ticket: CallToken) -> Option<ObjectEffects> {
        self.state.redeem_deferred(ticket)
    }

    pub(crate) fn state_estimate(&self) -> StateEstimate {
        self.state.estimate()
    }

    /// O(1) cardinalities for prepaying one retained audit-loss result.
    pub(crate) fn audit_loss_record_counts(&self) -> (usize, usize) {
        self.state.audit_loss_record_counts()
    }

    /// O(1) global upper bound, sampled before journal conversion mutates it.
    pub(in crate::semantics_objects) fn replay_pending_count(&self) -> usize {
        self.state.replay_pending_count()
    }
}

#[cfg(test)]
mod tests;
