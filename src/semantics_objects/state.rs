//! SPDX-License-Identifier: GPL-3.0-or-later
//! SPDX-FileCopyrightText: 2026 Denis Mingulov
//! Capture-owned registries and settlement for the pure object model.
//!
//! Settlement replays each domain's admitted history in reference-cut order
//! up to a watermark: the prefix frontier, held back before the earliest
//! still-open call so every overlap is judged with known outcomes. Begin
//! events snapshot the session/input bindings at their original cut
//! (settled, deferred to first observation, or unproven); completion events
//! apply effects once. Rejected result candidates leave a per-binding
//! tombstone so a dependent is never re-attached to a replacement or
//! silently first-observed. Records are never evicted: retired views,
//! sessions and tombstones consume the stated budgets, and refusal is
//! explicit. Pending calls are pruned only after their completion is applied
//! and no unapplied call can overlap them.

#[cfg(test)]
use super::AffectedScope;
use super::{
    AsyncValue, AttributeList, Attribution, Birth, CallKey, CallToken, CompleteInputPrefix,
    CompletedFact, CreationFamily, FieldSource, FieldState, FieldValue, FindResult, HandleInput,
    KeyLabel, KnownScope, Lifetime, LostOutcome, METADATA_FIELDS, MechanismEvidence, MetadataView,
    ObjectDomain, ObjectEffect, ObjectEffects, ObjectGap, ObjectHandle, ObjectId, ObjectLimits,
    ObjectProjection, ObjectView, OriginFact, OutputEvidence, QueryStatus, RefCut, ResultSlot,
    SessionEnd, SessionHandle, SessionIncarnation, SessionOrigin, SessionState, SessionView,
    SlotScope, StateUsage, ViewOrigin, field_index,
};
use crate::semantics::{KNOWN_CANCEL_FLAGS, cancel_operation_mask, direct_cancel_flag};
use p11scope_ebpf_common::object_policy::{
    DeriveResultProtocol, ObjectAction, SafeAttributeKind, SafeCurve,
    authorized_result_pointer_args, derive_result_protocol, object_descriptor,
};
use p11scope_ebpf_common::{ARG_NONE, SlotSemantics, lifecycle, semantic_flags, transition};
use pkcs11_types::CkRv;
use std::collections::{BTreeMap, BTreeSet, VecDeque};
use std::mem::size_of;

mod leaves;
pub(in crate::semantics_objects) use leaves::{DetachedAfter, ModelLeaves, PendingAfter};

mod admission;
mod apply;
mod call_outcomes;
mod deferred;
mod domain_end;
mod model_setup;
mod object_ops;
mod projection;
mod session_ops;
mod sessions;
mod settlement;
pub(crate) use call_outcomes::*;

/// A detached deferred origin's table key.
type DetachedKey = (ObjectDomain, KnownScope, u32, AsyncValue);

type InstanceKey = (u64, u64, u64, u64);

/// Test observations of the real settlement loop, never replay authority.
#[cfg(test)]
pub(crate) struct SettlementStepForTest {
    pub(crate) cut: u64,
    pub(crate) terminal: bool,
    pub(crate) call: CallToken,
    pub(crate) effects: std::ops::Range<usize>,
}

#[cfg(test)]
#[derive(Default)]
pub(crate) struct SettlementTraceForTest {
    pub(crate) steps: Vec<SettlementStepForTest>,
    pub(crate) effects: Vec<ObjectEffect>,
    pub(crate) settlements: usize,
}

#[cfg(test)]
thread_local! {
    static SETTLEMENT_TRACE: std::cell::RefCell<Option<(ObjectDomain, SettlementTraceForTest)>> =
        const { std::cell::RefCell::new(None) };
}

#[cfg(test)]
pub(crate) fn trace_settlement_for_test<R>(
    domain: ObjectDomain,
    run: impl FnOnce() -> R,
) -> (R, SettlementTraceForTest) {
    struct Scope;
    impl Drop for Scope {
        fn drop(&mut self) {
            SETTLEMENT_TRACE.with(|slot| {
                slot.borrow_mut().take();
            });
        }
    }
    SETTLEMENT_TRACE.with(|slot| {
        let mut slot = slot.borrow_mut();
        assert!(
            slot.is_none(),
            "a settlement observer cannot replace another scope"
        );
        *slot = Some((domain, SettlementTraceForTest::default()));
    });
    // Thread-local and exact-domain filtering isolate parallel fixtures. The
    // guard clears the observer on panic as well as normal return.
    let scope = Scope;
    let result = run();
    let trace = SETTLEMENT_TRACE.with(|slot| slot.borrow_mut().take().unwrap().1);
    drop(scope);
    (result, trace)
}

#[cfg(test)]
fn observe_settlement_step(
    domain: ObjectDomain,
    cut: u64,
    terminal: bool,
    call: CallToken,
    effects: std::ops::Range<usize>,
) {
    SETTLEMENT_TRACE.with(|slot| {
        if let Some((selected, trace)) = slot.borrow_mut().as_mut()
            && *selected == domain
        {
            trace.steps.push(SettlementStepForTest {
                cut,
                terminal,
                call,
                effects,
            });
        }
    });
}

#[cfg(test)]
fn observe_settlement_effects(domain: ObjectDomain, effects: &[ObjectEffect]) {
    SETTLEMENT_TRACE.with(|slot| {
        if let Some((selected, trace)) = slot.borrow_mut().as_mut()
            && *selected == domain
        {
            trace.settlements += 1;
            trace.effects.extend_from_slice(effects);
        }
    });
}

/// One resumable retirement of a held domain: the per-row cursor behind
/// both the atomic abandonment/void disposals and the sliced recovery
/// passes that charge one leaf unit per row ([`ModelState::retire_domain_step`]).
#[derive(Debug, Clone)]
pub(crate) struct DomainRetirement {
    pub(in crate::semantics_objects) domain: ObjectDomain,
    pub(in crate::semantics_objects) kind: RetireKind,
    pub(in crate::semantics_objects) stage: RetireStage,
    /// Views this retirement ended and sessions it ended: their deferred
    /// origins (input losses, session disposals) are applied in one
    /// bounded pass, one origin per unit, instead of a whole-table scan
    /// under each view's or session's unit.
    pub(in crate::semantics_objects) retired: BTreeSet<ObjectId>,
    pub(in crate::semantics_objects) ended: BTreeSet<SessionIncarnation>,
}

#[derive(Debug, Clone, Copy)]
pub(in crate::semantics_objects) enum RetireKind {
    /// Unbounded-abandonment disposal (`abandon_domain`): retire, fence
    /// and release every call, void proof under `Loss`.
    Abandon,
    /// A voided interval (`outcome_lost(Voided)`): retire continuity,
    /// void proof under `OutcomeLost`, raise the fence to the bound.
    Void(RefCut),
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(in crate::semantics_objects) enum RetireStage {
    Start,
    Views(Option<(SessionIncarnation, ObjectHandle)>),
    /// Live sessions past `after`; `clearing` is the session whose
    /// remaining bindings clear one per unit before it ends.
    Sessions {
        after: Option<SessionHandle>,
        clearing: Option<(SessionHandle, SessionIncarnation)>,
    },
    /// The retired views' and ended sessions' deferred origins.
    DeferredPending(PendingAfter),
    DeferredDetached(DetachedAfter),
    Bindings,
    FenceCalls(Option<CallKey>),
    RemoveCalls(Option<CallKey>),
    /// Queued deferred charge releases, one per unit.
    Releases,
    Finish,
    Done,
}

impl DomainRetirement {
    pub(crate) fn abandon(domain: ObjectDomain) -> Self {
        Self {
            domain,
            kind: RetireKind::Abandon,
            stage: RetireStage::Start,
            retired: BTreeSet::new(),
            ended: BTreeSet::new(),
        }
    }

    pub(crate) fn void(domain: ObjectDomain, upper: RefCut) -> Self {
        Self {
            domain,
            kind: RetireKind::Void(upper),
            stage: RetireStage::Start,
            retired: BTreeSet::new(),
            ended: BTreeSet::new(),
        }
    }

    pub(in crate::semantics_objects) fn reason(&self) -> ObjectGap {
        match self.kind {
            RetireKind::Abandon => ObjectGap::Loss,
            RetireKind::Void(_) => ObjectGap::OutcomeLost,
        }
    }

    /// Whether the retirement completed.
    #[cfg(test)]
    pub(crate) fn done(&self) -> bool {
        self.stage == RetireStage::Done
    }
}

fn creation_family(action: ObjectAction) -> Option<CreationFamily> {
    match action {
        ObjectAction::Create => Some(CreationFamily::Create),
        ObjectAction::Copy => Some(CreationFamily::Copy),
        ObjectAction::Generate => Some(CreationFamily::Generate),
        ObjectAction::GeneratePair => Some(CreationFamily::GeneratePair),
        ObjectAction::Derive => Some(CreationFamily::Derive),
        ObjectAction::Unwrap => Some(CreationFamily::Unwrap),
        ObjectAction::Encapsulate => Some(CreationFamily::Encapsulate),
        ObjectAction::Decapsulate => Some(CreationFamily::Decapsulate),
        _ => None,
    }
}

/// An origin at the call's own entry cut, recorded by the begin replay.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum OriginState {
    Absent,
    /// Bound to a settled view at the original cut.
    Settled(ObjectId),
    /// No binding at the cut: a covered success may first-observe.
    Deferred,
    /// Missing/contradicted evidence: the join stays unknown.
    Unproven(ObjectGap),
}

/// No Debug: snapshots carry a domain proof generation.
#[derive(Clone, Copy)]
struct Snapshot {
    qualified: bool,
    /// The domain proof generation at the begin replay; a later proof void
    /// makes the snapshot unusable even if a new bootstrap follows.
    generation: u64,
    session: Option<SessionIncarnation>,
    inputs: [OriginState; 2],
}

const EMPTY_SNAPSHOT: Snapshot = Snapshot {
    qualified: false,
    generation: 0,
    session: None,
    inputs: [OriginState::Absent; 2],
};

/// Mechanism evidence class without the raw word. Shared
/// crate-internally for the seal's H9 correlation fingerprint.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum MechClass {
    NotCaptured,
    Null,
    Unreadable,
    Value,
}

impl MechClass {
    pub(crate) fn of(evidence: MechanismEvidence) -> Self {
        match evidence {
            MechanismEvidence::NotCaptured => Self::NotCaptured,
            MechanismEvidence::Null => Self::Null,
            MechanismEvidence::Unreadable => Self::Unreadable,
            MechanismEvidence::Value(_) => Self::Value,
        }
    }
}

/// Null-mechanism cancellation from both entry and return evidence. A
/// cancel needs a null on one side and no contrary evidence on the other;
/// null against a value (or unreadable) is inconsistent and joins nothing.
fn null_mechanism_gap(entry: MechClass, ret: MechanismEvidence) -> Option<ObjectGap> {
    let ret = MechClass::of(ret);
    if entry != MechClass::Null && ret != MechClass::Null {
        return None;
    }
    let quiet = |m: MechClass| matches!(m, MechClass::Null | MechClass::NotCaptured);
    if quiet(entry) && quiet(ret) {
        Some(ObjectGap::NullMechanismCancel)
    } else {
        Some(ObjectGap::InconsistentMechanism)
    }
}

/// No Debug: completions carry raw reference cuts.
#[derive(Clone)]
struct Completion {
    cut: u64,
    end_ns: u64,
    /// Native thread identity at return (from the completion fact;
    /// internal correlation only, never rendered).
    end_thread: u64,
    rv: u64,
    return_mechanism: MechanismEvidence,
    results: [ResultSlot; 2],
    session_out: HandleInput<SessionHandle>,
    found: FindResult,
    attributes: Option<AttributeList>,
    malformed: bool,
}

/// No Debug: pending calls carry raw reference cuts.
#[derive(Clone)]
struct PendingCall {
    domain: ObjectDomain,
    key: CallKey,
    begin: u64,
    entry_ns: u64,
    /// Native thread identity at entry (from the origin fact;
    /// internal correlation only, never rendered). Together with
    /// the completion's return thread it proves same-thread nesting
    /// for same-thread nested re-entry.
    begin_thread: u64,
    function: u32,
    kind: CallKind,
    session: HandleInput<SessionHandle>,
    inputs: [HandleInput<ObjectHandle>; 2],
    requested: [Option<AttributeList>; 2],
    /// Only the finite entry protocol is retained, never the raw word.
    derive_protocol: DeriveResultProtocol,
    entry_mechanism: MechClass,
    /// Finite S1 output-pointer decision (encapsulation query guard).
    entry_output: OutputEvidence,
    scope: SlotScope,
    completion: Option<Completion>,
    fenced: bool,
    begin_applied: bool,
    end_applied: bool,
    snapshot: Snapshot,
}

impl PendingCall {
    fn outcome(&self) -> Option<Outcome> {
        self.completion
            .as_ref()
            .map(|c| return_class(self.function, c.rv, c.malformed))
    }

    fn is_finalize(&self) -> bool {
        self.kind == CallKind::Lifecycle(lifecycle::FINALIZE)
    }

    /// The library answered that it does not run.
    fn told_not_initialized(&self) -> bool {
        self.completion
            .as_ref()
            .is_some_and(|c| !c.malformed && CkRv(c.rv) == CkRv::CRYPTOKI_NOT_INITIALIZED)
    }

    fn end_cut(&self) -> Option<u64> {
        self.completion.as_ref().map(|c| c.cut)
    }

    fn session_handle(&self) -> Option<SessionHandle> {
        match self.session {
            HandleInput::Value(h) => Some(h),
            _ => None,
        }
    }

    fn action(&self) -> Option<ObjectAction> {
        match self.kind {
            CallKind::Object(action) => Some(action),
            CallKind::Lifecycle(_) | CallKind::Neutral => None,
        }
    }

    fn is_creation(&self) -> bool {
        self.action().and_then(creation_family).is_some()
    }

    /// Accepted result handles, or `None` when any authorized output is
    /// unknown (unreadable, pending, ambiguous, protocol unavailable).
    fn known_outputs(&self) -> Option<Vec<ObjectHandle>> {
        let completion = self.completion.as_ref()?;
        if return_class(self.function, completion.rv, completion.malformed) != Outcome::Ok {
            return None;
        }
        let slots = self.authorized_slots(completion)?;
        let mut out = Vec::new();
        for (index, authorized) in slots.iter().enumerate() {
            if !authorized {
                continue;
            }
            match completion.results[index] {
                ResultSlot::Handle(h) => out.push(h),
                _ => return None,
            }
        }
        Some(out)
    }

    /// Which result slots the policy authorizes for this exact call; `None`
    /// when the Derive protocol guard fails.
    fn authorized_slots(&self, completion: &Completion) -> Option<[bool; 2]> {
        let entry_mechanism = match self.derive_protocol {
            DeriveResultProtocol::ScalarHandle(_) => match completion.return_mechanism {
                MechanismEvidence::Value(value)
                    if derive_result_protocol(value) == self.derive_protocol =>
                {
                    Some(value)
                }
                _ => None,
            },
            DeriveResultProtocol::Unavailable => None,
        };
        let args = authorized_result_pointer_args(self.function, entry_mechanism);
        if self.action() == Some(ObjectAction::Derive) && args == [ARG_NONE; 2] {
            return None;
        }
        Some([args[0] != ARG_NONE, args[1] != ARG_NONE])
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Binding {
    View(ObjectId),
    /// A rejected/uncertain result candidate: joins through this handle in
    /// this session stay unknown until a later boundary or accepted output.
    Tombstone,
}

#[derive(Debug, Clone)]
struct SessionRecord {
    domain: ObjectDomain,
    handle: SessionHandle,
    origin: SessionOrigin,
    scope: SlotScope,
    state: SessionState,
    /// Retained view records whose session this is (pruning guard).
    views: usize,
}

#[derive(Debug, Clone)]
struct ViewRecord {
    domain: ObjectDomain,
    session: SessionIncarnation,
    handle: ObjectHandle,
    origin: ViewOrigin,
    creator: Option<SessionIncarnation>,
    birth: Birth,
    lifetime: Lifetime,
    attribution: Attribution,
    references: u64,
    key_uses: u64,
    /// Inline retention from key history (N6): set when a key use
    /// references this record, never cleared — retained key rows
    /// name this object for the capture, so pruning must keep it
    /// and capacity pressure must refuse the newcomer instead.
    key_retained: bool,
    /// The pair-mate view minted beside this one by the same
    /// successful `C_GenerateKeyPair` return, when both result
    /// handles minted views. The private key inherits the public
    /// key's established size through it; never cleared, since the
    /// pairing fact outlives use and destruction. A pruned mate
    /// simply ends inheritance.
    pair_mate: Option<ObjectId>,
    requested: [FieldState; METADATA_FIELDS],
    established: [FieldState; METADATA_FIELDS],
    /// Per-field provenance for the established slots (keymeta §6/K5):
    /// which proof established each `Value` — a query read or a
    /// creation-success promotion. `None` for every other state.
    established_source: [Option<FieldSource>; METADATA_FIELDS],
    queries: [QueryStatus; METADATA_FIELDS],
    /// The creation template carried more than the eight observed
    /// cells (controller KEYMETA-T1 rulings 2026-11-16, ruling 2):
    /// a birth fact, set once at promotion, never cleared.
    creation_truncated: bool,
    /// Per-field presence in the retained creation window (fix round
    /// 3): a birth fact, set once at promotion, never cleared.
    creation_seen: [bool; METADATA_FIELDS],
    /// The view's own creation template was captured and fully read
    /// (fix round 4): a birth fact, set once at promotion, never
    /// cleared. Gates the Edwards/Montgomery curve reason.
    creation_template_seen: bool,
    /// The view's own creation template carried a header or span
    /// read failure (fix round 4): a birth fact, set once at
    /// promotion, never cleared.
    creation_partly_read: bool,
    /// The view is the slot-1 (private) half of a
    /// `C_GenerateKeyPair` return (fix round 4): a birth fact, set
    /// once at promotion, never cleared.
    keypair_private: bool,
    /// The view's creation call is one whose own template is
    /// expected to carry `CKA_EC_PARAMS` for Edwards/Montgomery
    /// keys (fix round 5): a birth fact, set once at promotion,
    /// never cleared. Gates the unestablished-curve reason.
    creation_expects_curve_params: bool,
}

impl ViewRecord {
    fn token_true(&self) -> bool {
        self.established[field_index(SafeAttributeKind::Token)]
            == FieldState::Value(FieldValue::Scalar(1))
    }

    fn token_false(&self) -> bool {
        self.established[field_index(SafeAttributeKind::Token)]
            == FieldState::Value(FieldValue::Scalar(0))
    }

    fn created(&self) -> bool {
        matches!(self.origin, ViewOrigin::Created(_)) && self.attribution == Attribution::Valid
    }

    /// The established key-type code, when non-conflicting (keymeta
    /// §4.5 left side): frozen even without the size or curve a
    /// combined label needs.
    fn frozen_key_type(&self) -> Option<u16> {
        match self.established[field_index(SafeAttributeKind::KeyType)] {
            FieldState::Value(FieldValue::Scalar(value)) => Some(value),
            _ => None,
        }
    }

    fn label(&self) -> Option<KeyLabel> {
        let field = |kind| self.established[field_index(kind)];
        let scalar = |kind| match field(kind) {
            FieldState::Value(FieldValue::Scalar(v)) => Some(v),
            _ => None,
        };
        if matches!(field(SafeAttributeKind::Class), FieldState::Conflict(_)) {
            return None;
        }
        let key_type = scalar(SafeAttributeKind::KeyType)?;
        // An established class incompatible with the key type withholds
        // the combined label: AES, generic_secret and HKDF need
        // secret_key; RSA and EC need public_key or private_key.
        // Unknown and invalidated classes are not established and do
        // not block.
        if let Some(class) = scalar(SafeAttributeKind::Class) {
            let compatible = match key_type {
                // R2 new-site: HKDF keys are secret-key objects, like
                // AES and generic_secret.
                0x1f | 0x10 | 0x42 => class == 4,
                0x00 | 0x03 => class == 2 || class == 3,
                // Controller KEYMETA-T1 rulings 2026-11-16, ruling 1:
                // Edwards/Montgomery keys are public/private-key
                // objects, like RSA/EC.
                0x40 | 0x41 => class == 2 || class == 3,
                // F16 (7.05 PQC): ML-KEM/ML-DSA/SLH-DSA keys are
                // public/private-key objects, like RSA/EC.
                0x49..=0x4b => class == 2 || class == 3,
                _ => true,
            };
            if !compatible {
                return None;
            }
        }
        match key_type {
            0x1f => {
                scalar(SafeAttributeKind::ValueLen).map(|value_len| KeyLabel::Aes { value_len })
            }
            // R2 new-site: HKDF and generic-secret labels join the
            // established key type with the established byte size.
            0x42 => {
                scalar(SafeAttributeKind::ValueLen).map(|value_len| KeyLabel::Hkdf { value_len })
            }
            0x10 => scalar(SafeAttributeKind::ValueLen)
                .map(|value_len| KeyLabel::GenericSecret { value_len }),
            0x00 => scalar(SafeAttributeKind::ModulusBits)
                .map(|modulus_bits| KeyLabel::Rsa { modulus_bits }),
            0x03 => match field(SafeAttributeKind::EcParams) {
                FieldState::Value(FieldValue::Curve(curve)) => Some(KeyLabel::Ec { curve }),
                _ => None,
            },
            // F16 (7.05 PQC): the label joins the established key type
            // with the established parameter set from this same view;
            // the constructor refuses out-of-range codes per family.
            0x49..=0x4b => match field(SafeAttributeKind::ParameterSet) {
                FieldState::Value(FieldValue::Scalar(set)) => KeyLabel::pqc(key_type, set),
                _ => None,
            },
            // Controller KEYMETA-T1 rulings 2026-11-16, ruling 1:
            // CKK_EC_EDWARDS (0x40) with an established ed25519/ed448
            // curve, and CKK_EC_MONTGOMERY (0x41) with an established
            // x25519/x448 curve, from the same view's established
            // facts (creation or query reads alike) label. Both
            // facts are already-captured approved reads; the label
            // is a projection, no new capture. A mismatched or
            // unestablished curve stays unlabeled (the underlying
            // facts keep their states); the 0x03 arm above keeps the
            // R2 join unchanged.
            0x40 => match field(SafeAttributeKind::EcParams) {
                FieldState::Value(FieldValue::Curve(curve))
                    if matches!(curve, SafeCurve::Ed25519 | SafeCurve::Ed448) =>
                {
                    Some(KeyLabel::Ec { curve })
                }
                _ => None,
            },
            0x41 => match field(SafeAttributeKind::EcParams) {
                FieldState::Value(FieldValue::Curve(curve))
                    if matches!(curve, SafeCurve::X25519 | SafeCurve::X448) =>
                {
                    Some(KeyLabel::Ec { curve })
                }
                _ => None,
            },
            _ => None,
        }
    }
}

/// No Debug: domain state carries raw reference cuts.
#[derive(Default)]
struct DomainState {
    /// Calls with begin cut >= this are qualified.
    bootstrap: Option<u64>,
    /// Initialization era live: a qualified first `C_Initialize` OK
    /// minted. Separate from journal/bootstrap qualification — a birth
    /// bootstrap is not evidence a previous Initialize succeeded.
    initialized: bool,
    /// Watermark: every event at or below has been applied.
    applied: Option<u64>,
    /// Highest prefix frontier accepted (completeness claimed through it).
    covered: Option<u64>,
    /// A new bootstrap must lie strictly above this cut.
    fence_floor: Option<u64>,
    ended: Option<ObjectGap>,
    /// Tells a call of this run of the library from one of a run before.
    run: crate::library_run::LibraryRun,
    /// The library is known to stand still: that `C_Finalize` was seen, and
    /// since then came neither a sign that the library runs nor a hole in the record.
    stopped: bool,
    /// Proof generation: every void increments it, so snapshots taken
    /// under an earlier proof can never publish.
    generation: u64,
    /// Highest cut of a begin refused for capacity: that call may still be
    /// running, so no bootstrap is accepted until a lost-outcome fact
    /// bounds it.
    refused_in_flight: Option<u64>,
    /// Prune candidates with the domain position at which they ended:
    /// retired views, ended sessions and cleared tombstone charges.
    retired_views: Vec<(ObjectId, u64)>,
    ended_sessions: Vec<(SessionIncarnation, u64)>,
    cleared_tombstones: Vec<u64>,
    live_sessions: BTreeMap<SessionHandle, SessionIncarnation>,
    bindings: BTreeMap<(SessionIncarnation, ObjectHandle), Binding>,
    keys: BTreeMap<CallKey, CallToken>,
    cuts: BTreeSet<u64>,
}

// Compile-time guard: records that carry raw reference cuts must never
// implement Debug (a derive would make this path ambiguous and fail to
// build).
const _: fn() = || {
    trait AmbiguousIfDebug<A> {
        fn check() {}
    }
    impl<T: ?Sized> AmbiguousIfDebug<()> for T {}
    struct IsDebug;
    impl<T: ?Sized + std::fmt::Debug> AmbiguousIfDebug<IsDebug> for T {}
    let _ = <PendingCall as AmbiguousIfDebug<_>>::check;
    let _ = <Completion as AmbiguousIfDebug<_>>::check;
    let _ = <DomainState as AmbiguousIfDebug<_>>::check;
    let _ = <Snapshot as AmbiguousIfDebug<_>>::check;
};

#[derive(Debug, Default, Clone, Copy)]
struct InstanceUsage {
    live_sessions: usize,
    views: usize,
}

/// One frozen async input (6.07b deferred mint): the origin-END join
/// verdict for one input ordinal. Frozen values never change except
/// `lost`, which death paths set; a lost input yields no receipt at
/// completion. Raw handle words are never retained: only resolved ids.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum DeferredInput {
    Absent,
    Unproven(ObjectGap),
    Frozen {
        object: ObjectId,
        key_use: bool,
        metadata: super::KeyMetadataFlags,
        label: Option<super::KeyLabel>,
        key_type: Option<u16>,
        attribution_valid: bool,
        first_observed: bool,
        lost: bool,
    },
}

/// A minted deferred origin (6.07b): the frozen receipt vector of one
/// PENDING origin END, retained model-side until the completion
/// quantum redeems it or a death path disposes it. S1 records carry
/// only the origin ticket (the deferred key); the snapshot lives
/// once, here. No raw handle, async value, or replacement view is
/// ever consulted at completion time.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
struct DeferredOrigin {
    /// Origin ticket (F1): the cross-side deferred key.
    ticket: CallToken,
    /// Origin catalog function (F1).
    /// First production reader lands with the Q2 seal path.
    function: u32,
    /// Origin domain (F2).
    domain: ObjectDomain,
    /// Snapshot proof generation (F2).
    generation: u64,
    /// Acting session incarnation (F3): `None` (with no frozen
    /// inputs) when resolution was not Live at the origin END.
    session: Option<SessionIncarnation>,
    /// Frozen inputs (F4–F6).
    inputs: [DeferredInput; 2],
    /// Mint order for oldest-first eviction.
    sequence: u64,
}

/// A detached deferred origin (6.07b): the GetID-minted custody form,
/// mirroring S1 `AsyncId`. `holder` is the current owning session
/// incarnation (`None` floats — joinable, a live state).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
struct DetachedDeferred {
    origin: DeferredOrigin,
    holder: Option<SessionIncarnation>,
}

/// Shared-budget charge for one deferred origin (6.07b §§2.2/3.8):
/// the larger (detached) table form, held for the record's whole
/// lifetime. The constant stays stable across detach, so the charge
/// moves with the record keyed by origin ticket — no recharge, no
/// release — until consumption, eviction or disposal releases it.
const DEFERRED_ORIGIN_CHARGE: u64 = size_of::<DetachedDeferred>() as u64;

/// Why a deferred custody move was refused (6.07b). Refusals keep the
/// first origin intact and count ambiguity; they never overwrite.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum DeferredRefusal {
    /// No live record for the named key.
    NoRecord,
    /// The detached key already names a live origin: first wins.
    Occupied,
    /// The origin session's slot scope is Unknown: no exact detached
    /// key exists (U-4: refuse to detach).
    UnknownSlot,
}

/// Debug prints cardinalities and finite gap counts only: no handle, domain
/// word, cut or epoch.
pub(super) struct ModelState {
    limits: ObjectLimits,
    next_object: u64,
    next_session: u64,
    next_token: u64,
    domains: BTreeMap<ObjectDomain, DomainState>,
    instances: BTreeMap<InstanceKey, InstanceUsage>,
    sessions: BTreeMap<SessionIncarnation, SessionRecord>,
    objects: BTreeMap<ObjectId, ViewRecord>,
    pending: BTreeMap<CallToken, PendingCall>,
    /// Live deferred origins by (origin session, target function):
    /// PENDING origins awaiting GetID or direct completion (6.07b).
    deferred_pending: BTreeMap<(SessionIncarnation, u32), DeferredOrigin>,
    /// Detached deferred origins by (domain, known scope, target,
    /// value): GetID-minted custody awaiting Join or completion
    /// (6.07b). The scope mirrors S1's slot dimension: the same id
    /// on two known slots names two records.
    deferred_detached: BTreeMap<(ObjectDomain, KnownScope, u32, AsyncValue), DetachedDeferred>,
    /// Mint order for oldest-first deferred eviction.
    deferred_sequence: u64,
    /// Origin tickets whose deferred records were consumed or
    /// disposed on a path without ledger access (redeem, session
    /// death): their shared-budget charges release at every disposal
    /// return with ledger access (invalidation, abandonment,
    /// session-disposal ends), at the next deferred mint (before its
    /// charge) and at every prune, so the queue never spans settles
    /// and a remint observes freed budget.
    deferred_releases: Vec<u64>,
    /// Live tombstone bindings (usage reporting).
    tombstones: usize,
    /// Tombstone charges still held: a cleared tombstone's charge is
    /// refunded only by pruning, once no fence can still need it.
    tombstone_charges: usize,
    pruned_objects: u64,
    pruned_sessions: u64,
    refunded_tombstones: u64,
    pruned_domains: u64,
    /// Bounded memory of the most recently pruned domain identities (at
    /// most `limits.instances`), so late facts for them are refused with a
    /// distinct reason. Older pruned identities are refused as unknown.
    recently_pruned: VecDeque<ObjectDomain>,
    recently_pruned_set: BTreeSet<ObjectDomain>,
    gaps: BTreeMap<ObjectGap, u64>,
    /// Test-only: leaf units charged by the retirement cursor.
    #[cfg(test)]
    test_retire_units: usize,
}

fn max_opt(a: Option<u64>, b: Option<u64>) -> Option<u64> {
    match (a, b) {
        (Some(a), Some(b)) => Some(a.max(b)),
        (a, b) => a.or(b),
    }
}

/// Borrowed positions from the actual settlement loop, before its calls are
/// pruned. The journal records indexes/ranges, never a second set of facts.
#[derive(Clone, Copy)]
pub(super) enum SettlementTransition {
    Prelude,
    Begin {
        key: CallKey,
        token: CallToken,
        cut: u64,
    },
    End {
        key: CallKey,
        token: CallToken,
        cut: u64,
    },
    Tail,
}

impl std::fmt::Debug for ModelState {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("ModelState")
            .field("usage", &self.usage())
            .field("gaps", &self.gaps)
            .finish_non_exhaustive()
    }
}

enum SessionRes {
    Live(SessionIncarnation),
    NoSession,
    /// The acting session is unknown (unreadable, unseen with a non-success
    /// outcome, stale, or unrepresentable); carries its possible scope.
    Unknown(SlotScope),
}

fn is_function(function: u32, name: &str) -> bool {
    pkcs11_module::function_name(function as usize) == Some(name)
}

/// The existing descriptor rule: only Init slots carrying
/// `NULL_MECHANISM_CANCEL` treat a successful null mechanism as a cancel.
fn is_null_cancel_init(function: u32) -> bool {
    pkcs11_module::function_name(function as usize)
        .and_then(crate::kinds::descriptor)
        .is_some_and(|d| {
            d.transition == transition::INITIALIZE
                && d.semantic_flags & semantic_flags::NULL_MECHANISM_CANCEL != 0
        })
}

fn requested_fields(list: Option<&AttributeList>) -> [FieldState; METADATA_FIELDS] {
    let mut fields = [FieldState::Unknown; METADATA_FIELDS];
    let Some(list) = list else {
        return fields;
    };
    for observation in list.observations() {
        let (Some(kind), Some(value)) = (observation.kind, observation.value) else {
            continue;
        };
        let index = field_index(kind);
        fields[index] = match fields[index] {
            FieldState::Unknown => FieldState::Value(value),
            FieldState::Value(old) if old == value => FieldState::Value(old),
            FieldState::Value(old) => FieldState::Conflict(Some(old)),
            FieldState::Conflict(earlier) => FieldState::Conflict(earlier),
            FieldState::Invalidated(_) => FieldState::Value(value),
        };
    }
    fields
}

/// Per-kind presence in the retained window, regardless of value: true
/// when the kind appeared in the first eight cells, even with an
/// unclassifiable value (fix round 3). Excluded selectors mark nothing.
fn requested_seen(list: Option<&AttributeList>) -> [bool; METADATA_FIELDS] {
    let mut seen = [false; METADATA_FIELDS];
    let Some(list) = list else {
        return seen;
    };
    for observation in list.observations() {
        if let Some(kind) = observation.kind {
            seen[field_index(kind)] = true;
        }
    }
    seen
}

#[cfg(test)]
mod tests;
