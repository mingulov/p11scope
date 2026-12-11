//! SPDX-License-Identifier: GPL-3.0-or-later
//! SPDX-FileCopyrightText: 2026 Denis Mingulov <denis@mingulov.com>
//! S2/S3 Task 2: independent reference histories for the pure object model.
//!
//! Every expectation below is handwritten from the contract notes (model,
//! close-scope and revised origin design). The harness only plays the role
//! of a correct reference producer: it allocates explicit ordinal cuts,
//! remembers which calls it began/completed and lists the open calls in each
//! prefix. It never computes an expected transition with the model's own
//! helpers and never hands the model an oracle identity/sharing fact.

use crate::semantics_edge::{EdgeSemantics, SemanticCall};
use crate::semantics_objects::journal::StagingLedger;
use crate::semantics_objects::{
    AffectedScope, AttrObservation, AttributeList, Attribution, Birth, CallKey, CallToken,
    CompleteInputPrefix, CompletedFact, CreationFamily, FieldSource, FieldState, FieldValue,
    FindResult, HandleInput, KeyLabel, Lifetime, LostOutcome, MAX_ACCESS_RELATIONS,
    MechanismEvidence, ObjectDomain, ObjectEffect, ObjectEffects, ObjectGap, ObjectHandle,
    ObjectId, ObjectLimits, ObjectProjection, ObjectSemantics, ObjectView, OriginFact,
    OutputEvidence, PqcCode, QueryStatus, RefCut, ResultSlot, SessionEnd, SessionHandle,
    SessionIncarnation, SessionOrigin, SessionState, SlotScope, ViewOrigin,
};
use p11scope_ebpf_common::LinuxLayout;
use p11scope_ebpf_common::capture;
use p11scope_ebpf_common::object_policy::{SafeAttributeKind, SafeCurve};
use pkcs11_types::CkRv;
use std::collections::BTreeMap;

// ---------------------------------------------------------------------------
// Reference vocabulary
// ---------------------------------------------------------------------------

/// Sentinel-shaped private words: any leak into formatted output is visible.
const SA: u64 = 0x5A5A_0A01;
const SB: u64 = 0x5A5A_0B02;
const SC: u64 = 0x5A5A_0C03;
const SD: u64 = 0x5A5A_0D04;
const H1: u64 = 0x7E57_0001;
const H2: u64 = 0x7E57_0002;
const H3: u64 = 0x7E57_0003;
const H4: u64 = 0x7E57_0004;
const H5: u64 = 0x7E57_0005;
const H6: u64 = 0x7E57_0006;
const H7: u64 = 0x7E57_0007;
const H8: u64 = 0x7E57_0008;
const H9: u64 = 0x7E57_0009;
/// The v3 ignored-`phKey` sentinel.
const PHKEY_SENTINEL: u64 = 0x5152_5354;
const SLOT1: u64 = 1;
const SLOT2: u64 = 2;

const ECDH1: u64 = 0x1050;
const SHA256_DERIVE: u64 = 0x393;
const SSL3_KEY_MATERIAL: u64 = 0x372;
const ECDSA: u64 = 0x1041;
const CKM_CHACHA20: u64 = 0x1226;

/// Distinct native threads for the overlap twins (controller ruling
/// v080-nss-ec-double R2): same-thread strict nesting is
/// same-thread nested re-entry; cross-thread overlap stays
/// conservative. Far from reference cuts, which double as default
/// threads. Both are realistic pid_tgid values (nonzero pid and tid
/// halves, same process, different threads), so the R3 zero-half
/// guard accepts them; thread 0 stays the guard's negative twin.
const THREAD_A: u64 = 0x1111_1111_2222_2222;
const THREAD_B: u64 = 0x1111_1111_3333_3333;

const CKA_CLASS: u64 = 0x0000;
const CKA_TOKEN: u64 = 0x0001;
const CKA_KEY_TYPE: u64 = 0x0100;
const CKA_MODULUS_BITS: u64 = 0x0121;
const CKA_VALUE_LEN: u64 = 0x0161;
const CKA_EC_PARAMS: u64 = 0x0180;
const CKA_ID: u64 = 0x0102;
const CKA_VALUE: u64 = 0x0011;
const CKA_SEED: u64 = 0x0637;
const CKA_PARAMETER_SET: u64 = 0x061d;
const SECP256R1: [u8; 10] = [0x06, 0x08, 0x2a, 0x86, 0x48, 0xce, 0x3d, 0x03, 0x01, 0x07];

fn sess(raw: u64) -> SessionHandle {
    SessionHandle::new(raw).expect("nonzero session handle")
}

fn obj(raw: u64) -> ObjectHandle {
    ObjectHandle::new(raw).expect("nonzero object handle")
}

fn base_domain() -> ObjectDomain {
    ObjectDomain::reference(1, 1, 1, 1, 1)
}

fn slot(slot: u64) -> SlotScope {
    SlotScope::reference_known(slot, 1)
}

fn fid(name: &str) -> u32 {
    crate::kinds::function_id(name).expect("catalog function")
}

fn scalar(selector: u64, value: u64) -> AttrObservation {
    let len = if selector == CKA_TOKEN { 1 } else { 8 };
    AttrObservation::scalar(selector, len, value, LinuxLayout::Lp64)
}

fn attrs(items: &[AttrObservation]) -> AttributeList {
    AttributeList::new(items)
}

fn token_attr(value: u64) -> AttributeList {
    attrs(&[scalar(CKA_TOKEN, value)])
}

/// One call's entry evidence, by name.
#[derive(Clone)]
struct Call {
    function: &'static str,
    session: HandleInput<SessionHandle>,
    inputs: [HandleInput<ObjectHandle>; 2],
    requested: [Option<AttributeList>; 2],
    mechanism: MechanismEvidence,
    scope: SlotScope,
    /// Explicit native thread, or `None` for the begin cut as the
    /// thread: distinct cuts never nest, so unproven overlap stays
    /// conservative unless a twin opts in explicitly.
    thread: Option<u64>,
}

fn call(function: &'static str) -> Call {
    Call {
        function,
        session: HandleInput::Absent,
        inputs: [HandleInput::Absent, HandleInput::Absent],
        requested: [None, None],
        mechanism: MechanismEvidence::NotCaptured,
        scope: SlotScope::Unknown,
        thread: None,
    }
}

impl Call {
    fn on(mut self, raw: u64) -> Self {
        self.session = HandleInput::Value(sess(raw));
        self
    }
    fn input(mut self, index: usize, raw: u64) -> Self {
        self.inputs[index] = HandleInput::Value(obj(raw));
        self
    }
    fn input_unreadable(mut self, index: usize) -> Self {
        self.inputs[index] = HandleInput::Unreadable;
        self
    }
    fn request(mut self, index: usize, list: AttributeList) -> Self {
        self.requested[index] = Some(list);
        self
    }
    fn mech(mut self, evidence: MechanismEvidence) -> Self {
        self.mechanism = evidence;
        self
    }
    fn scope(mut self, scope: SlotScope) -> Self {
        self.scope = scope;
        self
    }
    fn thread(mut self, thread: u64) -> Self {
        self.thread = Some(thread);
        self
    }
}

fn open_in(slot_scope: SlotScope) -> Call {
    call("C_OpenSession").scope(slot_scope)
}

fn create(on: u64) -> Call {
    call("C_CreateObject").on(on)
}

fn get_size(on: u64, handle: u64) -> Call {
    call("C_GetObjectSize").on(on).input(0, handle)
}

fn get_attrs(on: u64, handle: u64) -> Call {
    call("C_GetAttributeValue").on(on).input(0, handle)
}

fn sign_init(on: u64, handle: u64) -> Call {
    call("C_SignInit").on(on).input(0, handle)
}

fn destroy(on: u64, handle: u64) -> Call {
    call("C_DestroyObject").on(on).input(0, handle)
}

fn close(on: u64) -> Call {
    call("C_CloseSession").on(on)
}

/// One call's matched completion evidence.
#[derive(Clone)]
struct Done {
    rv: u64,
    mechanism: MechanismEvidence,
    results: [ResultSlot; 2],
    session_out: HandleInput<SessionHandle>,
    found: FindResult,
    attributes: Option<AttributeList>,
    /// Explicit return thread, or `None` for the begin's thread (the
    /// call stayed on its entry thread).
    thread: Option<u64>,
}

fn rv(value: CkRv) -> Done {
    Done {
        rv: value.0,
        mechanism: MechanismEvidence::NotCaptured,
        results: [ResultSlot::NotCaptured, ResultSlot::NotCaptured],
        session_out: HandleInput::Absent,
        found: FindResult::NotCaptured,
        attributes: None,
        thread: None,
    }
}

fn ok() -> Done {
    rv(CkRv::OK)
}

impl Done {
    fn result(mut self, slot: usize, raw: u64) -> Self {
        self.results[slot] = ResultSlot::Handle(obj(raw));
        self
    }
    fn unreadable(mut self, slot: usize) -> Self {
        self.results[slot] = ResultSlot::Unreadable;
        self
    }
    fn session_out(mut self, raw: u64) -> Self {
        self.session_out = HandleInput::Value(sess(raw));
        self
    }
    fn mech(mut self, evidence: MechanismEvidence) -> Self {
        self.mechanism = evidence;
        self
    }
    fn found(mut self, raws: &[u64]) -> Self {
        let handles: Vec<ObjectHandle> = raws.iter().map(|raw| obj(*raw)).collect();
        self.found = FindResult::handles(&handles);
        self
    }
    fn attrs(mut self, list: AttributeList) -> Self {
        self.attributes = Some(list);
        self
    }
    fn thread(mut self, thread: u64) -> Self {
        self.thread = Some(thread);
        self
    }
}

/// The reference producer's bookkeeping for one domain: begin cut,
/// delivered completion cut and begin thread per logical call (key =
/// begin cut).
#[derive(Default)]
struct Book {
    calls: BTreeMap<u64, (CallToken, Option<u64>, u64)>,
    bootstrap: Option<u64>,
}

/// A reference history driving one shared model across explicit domains.
struct Hist {
    model: ObjectSemantics,
    /// The history's reservation ledger (N1c): reference-model tests
    /// own a private ledger, so the shared census never binds here —
    /// it binds in adapter-integrated scenes.
    ledger: StagingLedger,
    domains: Vec<(ObjectDomain, Book)>,
}

impl Hist {
    /// One qualified domain (bootstrap at cut 0) with policy limits.
    fn qualified() -> Self {
        Self::with_limits(ObjectLimits::policy())
    }

    fn with_limits(limits: ObjectLimits) -> Self {
        let mut hist = Self {
            model: ObjectSemantics::with_limits(limits),
            ledger: StagingLedger::new(),
            domains: Vec::new(),
        };
        hist.add_domain(base_domain(), true);
        hist
    }

    fn unqualified() -> Self {
        let mut hist = Self {
            model: ObjectSemantics::new(),
            ledger: StagingLedger::new(),
            domains: Vec::new(),
        };
        hist.add_domain(base_domain(), false);
        hist
    }

    /// Register a domain; a qualified one carries bootstrap at cut 0.
    fn add_domain(&mut self, domain: ObjectDomain, qualified: bool) -> usize {
        // Registration may be refused (capacity); facts then stay refused.
        let _ = self.model.register_domain(domain);
        let book = Book {
            calls: BTreeMap::new(),
            bootstrap: qualified.then_some(0),
        };
        self.domains.push((domain, book));
        self.domains.len() - 1
    }

    fn origin(&self, dom: usize, cut: u64, call: &Call) -> OriginFact {
        OriginFact {
            domain: self.domains[dom].0,
            cut: RefCut::reference(cut),
            key: CallKey::reference(cut),
            entry_ns: cut.saturating_mul(100),
            function: fid(call.function),
            session: call.session,
            inputs: call.inputs,
            requested: call.requested,
            entry_mechanism: call.mechanism,
            scope: call.scope,
            entry_output: OutputEvidence::NotCaptured,
            thread: call.thread.unwrap_or(cut),
        }
    }

    fn try_begin_in(&mut self, dom: usize, cut: u64, call: Call) -> Result<CallToken, ObjectGap> {
        let origin = self.origin(dom, cut, &call);
        let thread = origin.thread;
        let token = self.model.begin(origin, &mut self.ledger)?;
        self.domains[dom].1.calls.insert(cut, (token, None, thread));
        Ok(token)
    }

    fn begin_in(&mut self, dom: usize, cut: u64, call: Call) -> CallToken {
        match self.try_begin_in(dom, cut, call) {
            Ok(token) => token,
            Err(gap) => panic!("reference begin refused: {gap:?}"),
        }
    }

    fn begin(&mut self, cut: u64, call: Call) -> CallToken {
        self.begin_in(0, cut, call)
    }

    fn done_in(&mut self, dom: usize, token: CallToken, cut: u64, done: Done) -> ObjectEffects {
        let mut begin_thread = None;
        for (known, completion, thread) in self.domains[dom].1.calls.values_mut() {
            if *known == token {
                begin_thread = Some(*thread);
                if completion.is_none() {
                    *completion = Some(cut);
                }
            }
        }
        let fact = CompletedFact {
            cut: RefCut::reference(cut),
            end_ns: cut.saturating_mul(100),
            rv: done.rv,
            return_mechanism: done.mechanism,
            results: done.results,
            session_out: done.session_out,
            found: done.found,
            attributes: done.attributes,
            // The return stays on the begin's thread unless the
            // completion names another one (unprovable migration).
            thread: done.thread.or(begin_thread).unwrap_or(cut),
        };
        self.model.complete(token, fact, &mut self.ledger)
    }

    fn done(&mut self, token: CallToken, cut: u64, done: Done) -> ObjectEffects {
        self.done_in(0, token, cut, done)
    }

    /// Begin and complete in one step (strictly ordered calls).
    fn run_in(&mut self, dom: usize, begin: u64, call: Call, end: u64, done: Done) -> CallToken {
        let token = self.begin_in(dom, begin, call);
        self.done_in(dom, token, end, done);
        token
    }

    fn run(&mut self, begin: u64, call: Call, end: u64, done: Done) -> CallToken {
        self.run_in(0, begin, call, end, done)
    }

    /// A correct reference prefix: every call begun through `frontier` is
    /// either completed through it or explicitly listed open.
    fn prefix(&self, dom: usize, frontier: u64) -> CompleteInputPrefix {
        let book = &self.domains[dom].1;
        let open: Vec<CallKey> = book
            .calls
            .iter()
            .filter(|(begin, (_, completion, _))| {
                **begin <= frontier && completion.is_none_or(|end| end > frontier)
            })
            .map(|(begin, _)| CallKey::reference(*begin))
            .collect();
        CompleteInputPrefix::reference(
            self.domains[dom].0,
            RefCut::reference(frontier),
            &open,
            book.bootstrap.map(RefCut::reference),
        )
    }

    fn settle_in(&mut self, dom: usize, frontier: u64) -> ObjectEffects {
        let prefix = self.prefix(dom, frontier);
        let effects = self.model.settle(prefix, &mut self.ledger);
        // A bootstrap is a one-time reference statement.
        self.domains[dom].1.bootstrap = None;
        effects
    }

    fn settle(&mut self, frontier: u64) -> ObjectEffects {
        self.settle_in(0, frontier)
    }

    /// Supply a fresh bootstrap statement with the next prefix.
    fn rebootstrap(&mut self, dom: usize, cut: u64) {
        self.domains[dom].1.bootstrap = Some(cut);
    }

    fn project(&self) -> ObjectProjection {
        self.model.project()
    }
}

// ---------------------------------------------------------------------------
// Effect/projection readers (lookups only, no transition logic)
// ---------------------------------------------------------------------------

fn created(effects: &ObjectEffects, call: CallToken, slot: u8) -> Option<ObjectId> {
    effects.effects.iter().find_map(|effect| match effect {
        ObjectEffect::Created {
            call: c,
            slot: s,
            object,
            ..
        } if *c == call && *s == slot => Some(*object),
        _ => None,
    })
}

fn first_observed(effects: &ObjectEffects, call: CallToken) -> Vec<ObjectId> {
    effects
        .effects
        .iter()
        .filter_map(|effect| match effect {
            ObjectEffect::FirstObserved {
                call: c, object, ..
            } if *c == call => Some(*object),
            _ => None,
        })
        .collect()
}

fn opened(effects: &ObjectEffects, call: CallToken) -> Option<SessionIncarnation> {
    effects.effects.iter().find_map(|effect| match effect {
        ObjectEffect::SessionOpened { call: c, session } if *c == call => Some(*session),
        _ => None,
    })
}

fn unresolved(effects: &ObjectEffects, call: CallToken) -> Option<ObjectGap> {
    effects.effects.iter().find_map(|effect| match effect {
        ObjectEffect::Unresolved { call: c, reason } if *c == call => Some(*reason),
        _ => None,
    })
}

fn has_created(effects: &ObjectEffects) -> bool {
    effects
        .effects
        .iter()
        .any(|effect| matches!(effect, ObjectEffect::Created { .. }))
}

fn view(projection: &ObjectProjection, id: ObjectId) -> &ObjectView {
    projection.object(id).expect("projected object view")
}

fn sole(ids: Vec<ObjectId>) -> ObjectId {
    assert_eq!(ids.len(), 1, "exactly one observed view");
    ids[0]
}

fn scalar_field(value: u16) -> FieldState {
    FieldState::Value(FieldValue::Scalar(value))
}

// ---------------------------------------------------------------------------
// creation_protocols
// ---------------------------------------------------------------------------

#[test]
fn s2s3_creation_protocols_all_six_families_mint_fresh_results() {
    let mut h = Hist::qualified();
    let open = h.run(1, open_in(slot(SLOT1)), 2, ok().session_out(SA));
    let secret_aes = attrs(&[
        scalar(CKA_CLASS, 4),
        scalar(CKA_KEY_TYPE, 0x1f),
        scalar(CKA_VALUE_LEN, 32),
    ]);
    let c_create = h.run(3, create(SA).request(0, secret_aes), 4, ok().result(0, H1));
    let c_copy = h.run(
        5,
        call("C_CopyObject").on(SA).input(0, H1),
        6,
        ok().result(0, H2),
    );
    let c_gen = h.run(7, call("C_GenerateKey").on(SA), 8, ok().result(0, H3));
    let c_pair = h.run(
        9,
        call("C_GenerateKeyPair").on(SA),
        10,
        ok().result(0, H4).result(1, H5),
    );
    let c_derive = h.run(
        11,
        call("C_DeriveKey")
            .on(SA)
            .input(0, H3)
            .mech(MechanismEvidence::Value(ECDH1)),
        12,
        ok().mech(MechanismEvidence::Value(ECDH1)).result(0, H6),
    );
    let c_unwrap = h.run(
        13,
        call("C_UnwrapKey").on(SA).input(0, H3),
        14,
        ok().result(0, H7),
    );
    let effects = h.settle(14);
    let p = h.project();

    let session = opened(&effects, open).expect("opened session");
    let expected = [
        (c_create, 0, CreationFamily::Create, 3, 4),
        (c_copy, 0, CreationFamily::Copy, 5, 6),
        (c_gen, 0, CreationFamily::Generate, 7, 8),
        (c_pair, 0, CreationFamily::GeneratePair, 9, 10),
        (c_pair, 1, CreationFamily::GeneratePair, 9, 10),
        (c_derive, 0, CreationFamily::Derive, 11, 12),
        (c_unwrap, 0, CreationFamily::Unwrap, 13, 14),
    ];
    let mut ids = Vec::new();
    for (token, slot, family, begin, end) in expected {
        let id = created(&effects, token, slot).expect("fresh accepted result view");
        let v = view(&p, id);
        assert_eq!(v.origin, ViewOrigin::Created(family));
        assert_eq!(v.session, session);
        assert_eq!(v.creator, Some(session));
        assert_eq!(v.lifetime, Lifetime::Live);
        assert_eq!(
            v.birth,
            Birth::Observed {
                start_ns: begin * 100,
                end_ns: end * 100
            }
        );
        assert_eq!(v.accessing_sessions, 1);
        ids.push(id);
    }
    let mut unique = ids.clone();
    unique.sort();
    unique.dedup();
    assert_eq!(unique.len(), 7, "every creation result is a fresh view");
    assert_eq!(p.objects.len(), 7, "copy/derive never merge with inputs");

    let source = view(&p, ids[0]);
    assert_eq!(source.references, 1, "copy reads its source once");
    assert_eq!(source.key_uses, 0, "copy is not a key use");
    assert_eq!(
        source.requested.field(SafeAttributeKind::Class),
        scalar_field(4)
    );
    assert_eq!(
        source.requested.field(SafeAttributeKind::KeyType),
        scalar_field(0x1f)
    );
    // R2 new-site (allowlist-v3 R2 amendment): a successful creation
    // return promotes the finite requested facts to established, so a
    // complete template labels without a query. Requested CKA_TOKEN,
    // unknown/conflict shapes, and incomplete triples still never
    // label (see the newsite_* twins).
    assert_eq!(
        source.established.field(SafeAttributeKind::Class),
        scalar_field(4)
    );
    assert_eq!(
        source.label,
        Some(KeyLabel::Aes { value_len: 32 }),
        "complete creation template labels on success"
    );
    let copy = view(&p, ids[1]);
    assert_eq!(
        copy.requested.field(SafeAttributeKind::Class),
        FieldState::Unknown
    );
    let base = view(&p, ids[2]);
    assert_eq!(base.key_uses, 2, "derive base and unwrapping key uses");
}

#[test]
fn s2s3_creation_protocols_pair_distinct_duplicate_and_partial() {
    let mut h = Hist::qualified();
    h.run(1, open_in(slot(SLOT1)), 2, ok().session_out(SA));
    let dup = h.run(
        3,
        call("C_GenerateKeyPair").on(SA),
        4,
        ok().result(0, H4).result(1, H4),
    );
    let partial = h.run(
        5,
        call("C_GenerateKeyPair").on(SA),
        6,
        ok().result(0, H8).unreadable(1),
    );
    let pair = h.run(
        7,
        call("C_GenerateKeyPair").on(SA),
        8,
        ok().result(0, H1).result(1, H2),
    );
    let dependent = h.run(
        9,
        sign_init(SA, H4),
        10,
        ok().mech(MechanismEvidence::Value(ECDSA)),
    );
    let effects = h.settle(10);
    let p = h.project();

    assert_eq!(
        created(&effects, dup, 0),
        None,
        "duplicate pair invalidates the pair"
    );
    assert_eq!(created(&effects, dup, 1), None);
    assert!(
        created(&effects, partial, 0).is_some(),
        "independent member survives"
    );
    assert_eq!(created(&effects, partial, 1), None, "no invented sibling");
    let public = created(&effects, pair, 0).expect("public member");
    let private = created(&effects, pair, 1).expect("private member");
    assert_ne!(public, private);
    assert_eq!(p.objects.len(), 3);
    assert!(p.gap(ObjectGap::PairDuplicate) >= 1);
    assert!(p.gap(ObjectGap::OutputUnreadable) >= 1);
    assert_eq!(
        unresolved(&effects, dependent),
        Some(ObjectGap::DependencyBroken),
        "a dependent of the rejected pair stays unknown"
    );
    assert!(first_observed(&effects, dependent).is_empty());
}

#[test]
fn s2s3_creation_protocols_normal_failures_create_nothing() {
    let mut h = Hist::qualified();
    h.run(1, open_in(slot(SLOT1)), 2, ok().session_out(SA));
    let observe = h.run(3, get_size(SA, H1), 4, ok());
    let failed = h.run(
        5,
        create(SA).request(0, attrs(&[scalar(CKA_CLASS, 3)])),
        6,
        rv(CkRv::FUNCTION_FAILED).result(0, H1),
    );
    let failed_gen = h.run(
        7,
        call("C_GenerateKey").on(SA),
        8,
        rv(CkRv::FUNCTION_FAILED),
    );
    let pending = h.run(9, create(SA), 10, rv(CkRv::PENDING).result(0, H2));
    let effects = h.settle(10);
    let p = h.project();

    let first = sole(first_observed(&effects, observe));
    assert!(
        !has_created(&effects),
        "no failed/pending creation is accepted"
    );
    assert_eq!(created(&effects, failed, 0), None);
    assert_eq!(created(&effects, failed_gen, 0), None);
    assert_eq!(created(&effects, pending, 0), None);
    assert_eq!(p.objects.len(), 1);
    let v = view(&p, first);
    assert_eq!(v.origin, ViewOrigin::FirstObserved);
    assert_eq!(v.birth, Birth::Unknown);
    assert_eq!(
        v.requested.field(SafeAttributeKind::Class),
        FieldState::Unknown,
        "a failed creation lends no request metadata"
    );
    assert!(p.gap(ObjectGap::PendingResultUnavailable) >= 1);
}

#[test]
fn s2s3_creation_protocols_derive_result_protocol_is_guarded() {
    let mut h = Hist::qualified();
    h.run(1, open_in(slot(SLOT1)), 2, ok().session_out(SA));
    let base_call = h.run(3, call("C_GenerateKey").on(SA), 4, ok().result(0, H1));
    let derive = |m: MechanismEvidence| call("C_DeriveKey").on(SA).input(0, H1).mech(m);
    let v = MechanismEvidence::Value;
    let unavailable = h.run(
        5,
        derive(v(SSL3_KEY_MATERIAL)),
        6,
        ok().mech(v(SSL3_KEY_MATERIAL)).result(0, PHKEY_SENTINEL),
    );
    let vendor = h.run(
        7,
        derive(v(0x8000_0001)),
        8,
        ok().mech(v(0x8000_0001)).result(0, H2),
    );
    let unreadable_entry = h.run(
        9,
        derive(MechanismEvidence::Unreadable),
        10,
        ok().mech(v(ECDH1)).result(0, H3),
    );
    let qualified = h.run(11, derive(v(ECDH1)), 12, ok().mech(v(ECDH1)).result(0, H4));
    let missing_return = h.run(
        13,
        derive(v(ECDH1)),
        14,
        ok().mech(MechanismEvidence::Unreadable).result(0, H5),
    );
    let changed_return = h.run(
        15,
        derive(v(ECDH1)),
        16,
        ok().mech(v(SHA256_DERIVE)).result(0, H6),
    );
    let absent_return = h.run(17, derive(v(ECDH1)), 18, ok().result(0, H7));
    let effects = h.settle(18);
    let p = h.project();

    let base = created(&effects, base_call, 0).expect("base key");
    let derived = created(&effects, qualified, 0).expect("qualified scalar result");
    for token in [
        unavailable,
        vendor,
        unreadable_entry,
        missing_return,
        changed_return,
        absent_return,
    ] {
        assert_eq!(created(&effects, token, 0), None);
        assert!(first_observed(&effects, token).iter().all(|id| *id == base));
    }
    assert_eq!(p.objects.len(), 2, "only base and the qualified derive");
    assert_eq!(p.gap(ObjectGap::ResultProtocolUnavailable), 6);
    assert_eq!(view(&p, base).key_uses, 7, "base key observations remain");
    assert_eq!(
        view(&p, derived).origin,
        ViewOrigin::Created(CreationFamily::Derive)
    );
    assert_eq!(view(&p, derived).label, None, "no mechanism-inferred label");
}

// ---------------------------------------------------------------------------
// domain_session_isolation
// ---------------------------------------------------------------------------

#[test]
fn s2s3_domain_session_isolation_equal_handles_across_domains() {
    let mut h = Hist::qualified();
    let others = [
        ObjectDomain::reference(2, 1, 1, 1, 1),
        ObjectDomain::reference(1, 2, 1, 1, 1),
        ObjectDomain::reference(1, 1, 2, 1, 1),
        ObjectDomain::reference(1, 1, 1, 2, 1),
        ObjectDomain::reference(1, 1, 1, 1, 2),
    ];
    for domain in others {
        h.add_domain(domain, true);
    }
    let mut ids = Vec::new();
    let mut sessions = Vec::new();
    for dom in 0..6 {
        let open = h.run_in(dom, 1, open_in(slot(SLOT1)), 2, ok().session_out(SA));
        let made = h.run_in(dom, 3, create(SA), 4, ok().result(0, H1));
        let effects = h.settle_in(dom, 4);
        sessions.push(opened(&effects, open).expect("session"));
        ids.push(created(&effects, made, 0).expect("object"));
    }
    let mut unique_ids = ids.clone();
    unique_ids.sort();
    unique_ids.dedup();
    let mut unique_sessions = sessions.clone();
    unique_sessions.sort();
    unique_sessions.dedup();
    assert_eq!(
        unique_ids.len(),
        6,
        "native-source/image/instance/era never merge"
    );
    assert_eq!(unique_sessions.len(), 6);

    h.run_in(0, 5, destroy(SA, H1), 6, ok());
    h.settle_in(0, 6);
    let p = h.project();
    assert_eq!(view(&p, ids[0]).lifetime, Lifetime::Destroyed);
    for id in &ids[1..] {
        assert_eq!(
            view(&p, *id).lifetime,
            Lifetime::Live,
            "no cross-domain effect"
        );
    }
}

#[test]
fn s2s3_domain_session_isolation_slots_epochs_and_sessions() {
    let mut h = Hist::qualified();
    h.run(1, open_in(slot(SLOT1)), 2, ok().session_out(SA));
    h.run(3, open_in(slot(SLOT2)), 4, ok().session_out(SB));
    h.run(
        5,
        open_in(SlotScope::reference_known(SLOT1, 2)),
        6,
        ok().session_out(SC),
    );
    h.run(7, open_in(slot(SLOT1)), 8, ok().session_out(SD));
    let a = h.run(9, create(SA), 10, ok().result(0, H1));
    let b = h.run(11, create(SB), 12, ok().result(0, H1));
    let c = h.run(13, create(SC), 14, ok().result(0, H1));
    let d = h.run(15, create(SD), 16, ok().result(0, H1));
    let effects = h.settle(16);
    let ids: Vec<ObjectId> = [a, b, c, d]
        .iter()
        .map(|t| created(&effects, *t, 0).expect("created"))
        .collect();
    let mut unique = ids.clone();
    unique.sort();
    unique.dedup();
    assert_eq!(
        unique.len(),
        4,
        "equal handles in four sessions stay four views"
    );

    h.run(17, destroy(SA, H1), 18, ok());
    h.settle(18);
    let p = h.project();
    assert_eq!(view(&p, ids[0]).lifetime, Lifetime::Destroyed);
    assert_eq!(
        view(&p, ids[1]).lifetime,
        Lifetime::Live,
        "proven other slot"
    );
    assert_eq!(
        view(&p, ids[2]).lifetime,
        Lifetime::Live,
        "proven other token epoch"
    );
    assert_eq!(
        view(&p, ids[3]).lifetime,
        Lifetime::Live,
        "independently distinct continuous creation"
    );
}

#[test]
fn s2s3_domain_session_isolation_find_use_and_equal_metadata() {
    let mut h = Hist::qualified();
    h.run(1, open_in(slot(SLOT1)), 2, ok().session_out(SA));
    h.run(3, open_in(slot(SLOT1)), 4, ok().session_out(SB));
    let fa = h.run(5, call("C_FindObjects").on(SA), 6, ok().found(&[H1]));
    let fb = h.run(7, call("C_FindObjects").on(SB), 8, ok().found(&[H1]));
    let ec = attrs(&[scalar(CKA_CLASS, 3), scalar(CKA_KEY_TYPE, 3)]);
    h.run(9, get_attrs(SA, H1), 10, ok().attrs(ec));
    h.run(11, get_attrs(SB, H1), 12, ok().attrs(ec));
    let effects = h.settle(12);
    let p = h.project();
    let va = sole(first_observed(&effects, fa));
    let vb = sole(first_observed(&effects, fb));
    assert_ne!(va, vb, "equal handle and equal metadata supply no alias");
    for id in [va, vb] {
        let v = view(&p, id);
        assert_eq!(v.origin, ViewOrigin::FirstObserved);
        assert_eq!(v.birth, Birth::Unknown);
        assert_eq!(v.creator, None);
        assert_eq!(v.accessing_sessions, 1);
        assert_eq!(
            v.established.field(SafeAttributeKind::Class),
            scalar_field(3)
        );
        assert_eq!(v.references, 2, "find plus attribute query");
    }
    assert_eq!(p.objects.len(), 2);
}

#[test]
fn s2s3_domain_session_isolation_unknown_scope_is_not_slot_zero() {
    let mut h = Hist::qualified();
    h.run(1, open_in(slot(SLOT1)), 2, ok().session_out(SB));
    let unknown = h.run(3, get_size(SA, H1), 4, ok());
    let known = h.run(5, get_size(SB, H2), 6, ok());
    h.run(7, destroy(SA, H1), 8, ok());
    let effects = h.settle(8);
    let p = h.project();
    let vu = sole(first_observed(&effects, unknown));
    let vk = sole(first_observed(&effects, known));
    assert_eq!(view(&p, vu).lifetime, Lifetime::Destroyed);
    assert_eq!(
        view(&p, vk).lifetime,
        Lifetime::Retired(ObjectGap::DestroyAlias),
        "an unknown-scope destroy is compatible with slot 1, unlike slot 0"
    );
    let su = view(&p, vu).session;
    let session = p.session(su).expect("first-observed session");
    assert_eq!(session.origin, SessionOrigin::FirstObserved);
    assert!(!session.scope_known);
}

// ---------------------------------------------------------------------------
// null_mechanism_init_cancel_does_not_use_supplied_key
// ---------------------------------------------------------------------------

fn s1_call(
    function: &str,
    session: u64,
    mechanism: u64,
    capture_bits: u32,
    rv: CkRv,
) -> SemanticCall {
    SemanticCall {
        function: function.to_string(),
        rv: rv.0,
        session,
        mechanism,
        capture: capture_bits | capture::OUTPUT_NONE,
        ..SemanticCall::default()
    }
}

#[test]
fn s2s3_null_mechanism_init_cancel_does_not_use_supplied_key() {
    let mut h = Hist::qualified();
    h.run(1, open_in(slot(SLOT1)), 2, ok().session_out(SA));
    let key_a = h.run(3, call("C_GenerateKey").on(SA), 4, ok().result(0, H1));
    h.run(
        5,
        sign_init(SA, H1),
        6,
        ok().mech(MechanismEvidence::Value(ECDSA)),
    );
    let cancel = h.run(7, sign_init(SA, H2), 8, ok().mech(MechanismEvidence::Null));
    let effects = h.settle(8);
    let p = h.project();
    let a = created(&effects, key_a, 0).expect("key A");
    assert_eq!(view(&p, a).key_uses, 1, "only the real Init uses A");
    assert!(
        first_observed(&effects, cancel).is_empty(),
        "no key-B identity"
    );
    assert_eq!(p.objects.len(), 1, "no key-B view, access or use");
    assert_eq!(p.gap(ObjectGap::NullMechanismCancel), 1);

    // S1 keeps ordinary call accounting and cancels once.
    let mut edge = EdgeSemantics::default();
    edge.observe(&s1_call(
        "C_SignInit",
        SA,
        ECDSA,
        capture::MECHANISM_VALUE,
        CkRv::OK,
    ));
    edge.observe(&s1_call(
        "C_SignInit",
        SA,
        0,
        capture::MECHANISM_NULL,
        CkRv::OK,
    ));
    assert_eq!(edge.calls(), 2);
    assert_eq!(edge.started(), 1);
    assert_eq!(edge.cancelled(), 1);
    assert!(!edge.has_live_operations());
}

#[test]
fn s2s3_null_mechanism_init_cancel_controls_keep_distinct_behavior() {
    let mut h = Hist::qualified();
    h.run(1, open_in(slot(SLOT1)), 2, ok().session_out(SA));
    h.run(3, open_in(slot(SLOT1)), 4, ok().session_out(SB));
    h.run(5, open_in(slot(SLOT1)), 6, ok().session_out(SC));
    let value = h.run(
        7,
        sign_init(SA, H1),
        8,
        ok().mech(MechanismEvidence::Value(ECDSA)),
    );
    let unreadable = h.run(
        9,
        sign_init(SB, H2),
        10,
        ok().mech(MechanismEvidence::Unreadable),
    );
    let no_flag = h.run(
        11,
        call("C_MessageDecryptInit").on(SC).input(0, H3),
        12,
        ok().mech(MechanismEvidence::Null),
    );
    let failed = h.run(
        13,
        sign_init(SA, H4),
        14,
        rv(CkRv::FUNCTION_FAILED).mech(MechanismEvidence::Value(ECDSA)),
    );
    let effects = h.settle(14);
    let p = h.project();
    for token in [value, unreadable, no_flag] {
        let id = sole(first_observed(&effects, token));
        assert_eq!(view(&p, id).key_uses, 1);
        assert_eq!(view(&p, id).birth, Birth::Unknown);
    }
    assert!(
        first_observed(&effects, failed).is_empty(),
        "failed Init is no access"
    );
    assert_eq!(p.objects.len(), 3);
    assert_eq!(p.gap(ObjectGap::NullMechanismCancel), 0);

    let mut edge = EdgeSemantics::default();
    edge.observe(&s1_call(
        "C_SignInit",
        SA,
        ECDSA,
        capture::MECHANISM_VALUE,
        CkRv::OK,
    ));
    edge.observe(&s1_call(
        "C_SignInit",
        SB,
        0,
        capture::MECHANISM_UNREADABLE,
        CkRv::OK,
    ));
    edge.observe(&s1_call(
        "C_MessageDecryptInit",
        SC,
        0,
        capture::MECHANISM_NULL,
        CkRv::OK,
    ));
    assert_eq!(edge.started(), 3);
    assert_eq!(edge.cancelled(), 0);
    assert_eq!(edge.evidence().semantic_capture_failures, 1);
}

// ---------------------------------------------------------------------------
// deferred_chain_one_prefix (O1)
// ---------------------------------------------------------------------------

fn o1_open_create_use(intermediate: bool, early_dependent_begin: bool) -> ObjectProjection {
    let mut h = Hist::qualified();
    let open = h.begin(1, open_in(slot(SLOT1)));
    h.done(open, 2, ok().session_out(SA));
    if intermediate {
        h.settle(2);
    }
    let made = h.begin(3, create(SA));
    let used = if early_dependent_begin {
        // The dependent's begin is delivered before the predecessor's
        // completion; its reference cut still follows that completion.
        let used = h.begin(5, sign_init(SA, H1));
        h.done(made, 4, ok().result(0, H1));
        used
    } else {
        h.done(made, 4, ok().result(0, H1));
        if intermediate {
            h.settle(4);
        }
        h.begin(5, sign_init(SA, H1))
    };
    h.done(used, 6, ok().mech(MechanismEvidence::Value(ECDSA)));
    h.settle(6);
    h.project()
}

fn o1_shape(p: &ObjectProjection) {
    assert_eq!(p.sessions.len(), 1);
    assert_eq!(p.sessions[0].origin, SessionOrigin::Opened);
    assert_eq!(p.objects.len(), 1);
    let v = &p.objects[0];
    assert_eq!(v.session, p.sessions[0].id);
    assert_eq!(v.creator, Some(p.sessions[0].id));
    assert_eq!(v.origin, ViewOrigin::Created(CreationFamily::Create));
    assert_eq!(v.key_uses, 1);
}

#[test]
fn s2s3_deferred_chain_one_prefix_open_create_use() {
    let stepwise = o1_open_create_use(true, false);
    let delayed = o1_open_create_use(false, false);
    let early = o1_open_create_use(false, true);
    o1_shape(&stepwise);
    o1_shape(&delayed);
    o1_shape(&early);
    assert_eq!(stepwise.objects, delayed.objects);
    assert_eq!(stepwise.sessions, delayed.sessions);
    assert_eq!(delayed.objects, early.objects);
}

#[test]
fn s2s3_deferred_chain_one_prefix_create_use_without_open() {
    let run = |intermediate: bool| {
        let mut h = Hist::qualified();
        h.run(1, create(SA), 2, ok().result(0, H1));
        if intermediate {
            h.settle(2);
        }
        h.run(
            3,
            sign_init(SA, H1),
            4,
            ok().mech(MechanismEvidence::Value(ECDSA)),
        );
        h.settle(4);
        h.project()
    };
    let stepwise = run(true);
    let delayed = run(false);
    assert_eq!(stepwise.objects, delayed.objects);
    assert_eq!(stepwise.sessions, delayed.sessions);
    assert_eq!(delayed.sessions.len(), 1);
    assert_eq!(delayed.sessions[0].origin, SessionOrigin::FirstObserved);
    assert_eq!(delayed.objects.len(), 1);
    assert_eq!(
        delayed.objects[0].origin,
        ViewOrigin::Created(CreationFamily::Create)
    );
    assert_eq!(delayed.objects[0].key_uses, 1);
}

// ---------------------------------------------------------------------------
// stale_origin_and_dependency_fences (O2/O3)
// ---------------------------------------------------------------------------

fn o2_reuse(reverse_delivery: bool) -> (ObjectProjection, Vec<ObjectEffects>) {
    let mut h = Hist::qualified();
    let plan = [
        (1, open_in(slot(SLOT1)), 2, ok().session_out(SA)),
        (3, create(SA), 4, ok().result(0, H1)),
        (
            5,
            sign_init(SA, H1),
            6,
            ok().mech(MechanismEvidence::Value(ECDSA)),
        ),
        (7, destroy(SA, H1), 8, ok()),
        (9, create(SA), 10, ok().result(0, H1)),
        (
            11,
            sign_init(SA, H1),
            12,
            ok().mech(MechanismEvidence::Value(ECDSA)),
        ),
    ];
    let tokens: Vec<CallToken> = plan
        .iter()
        .map(|(begin, c, _, _)| h.begin(*begin, c.clone()))
        .collect();
    let mut order: Vec<usize> = (0..plan.len()).collect();
    if reverse_delivery {
        order.reverse();
    }
    for index in order {
        let (_, _, end, done) = &plan[index];
        h.done(tokens[index], *end, done.clone());
    }
    let effects = h.settle(12);
    let first = created(&effects, tokens[1], 0).expect("first lifetime");
    let second = created(&effects, tokens[4], 0).expect("replacement lifetime");
    assert_ne!(first, second);
    let p = h.project();
    assert_eq!(view(&p, first).lifetime, Lifetime::Destroyed);
    assert_eq!(
        view(&p, first).key_uses,
        1,
        "old use joins only the old lifetime"
    );
    assert_eq!(view(&p, second).lifetime, Lifetime::Live);
    assert_eq!(view(&p, second).key_uses, 1);
    (p, vec![effects])
}

#[test]
fn s2s3_stale_origin_and_dependency_fences_destroy_reuse_both_orders() {
    let (forward, _) = o2_reuse(false);
    let (reverse, _) = o2_reuse(true);
    assert_eq!(forward.objects, reverse.objects);
}

fn o2_overlapping_collision(cross_last: bool) -> ObjectProjection {
    let mut h = Hist::qualified();
    h.run(1, open_in(slot(SLOT1)), 2, ok().session_out(SA));
    h.run(3, open_in(slot(SLOT1)), 4, ok().session_out(SB));
    let long_b = h.begin(5, create(SB));
    if !cross_last {
        h.done(long_b, 12, ok().result(0, H1));
    }
    h.run(6, create(SA), 7, ok().result(0, H1));
    h.run(8, destroy(SA, H1), 9, ok());
    h.run(10, create(SA), 11, ok().result(0, H1));
    if cross_last {
        h.done(long_b, 12, ok().result(0, H1));
    }
    h.settle(12);
    let repair = h.run(13, get_size(SA, H1), 14, ok());
    let effects = h.settle(14);
    assert_eq!(
        unresolved(&effects, repair),
        Some(ObjectGap::DependencyBroken),
        "a later equal handle is no repair proof"
    );
    h.project()
}

#[test]
fn s2s3_stale_origin_and_dependency_fences_unresolved_overlap_never_joins() {
    let a = o2_overlapping_collision(false);
    let b = o2_overlapping_collision(true);
    assert!(
        a.objects.is_empty(),
        "overlapping equal outputs stay unknown"
    );
    assert_eq!(a.objects, b.objects);
    assert!(a.gap(ObjectGap::OutputCollision) >= 2);
}

#[test]
fn s2s3_stale_origin_and_dependency_fences_predecessor_loss() {
    let mut h = Hist::qualified();
    h.run(1, open_in(slot(SLOT1)), 2, ok().session_out(SA));
    h.run(3, create(SA), 4, ok().result(0, H1));
    let lost_use = h.run(
        5,
        sign_init(SA, H1),
        6,
        ok().mech(MechanismEvidence::Value(ECDSA)),
    );
    let lost = h.model.invalidate(
        AffectedScope::Session(base_domain(), sess(SA)),
        ObjectGap::Loss,
        &mut h.ledger,
    );
    assert!(!has_created(&lost));
    let settled = h.settle(6);
    assert!(!has_created(&settled), "lost tickets never publish");
    assert!(first_observed(&settled, lost_use).is_empty());
    assert!(h.project().objects.is_empty());

    h.rebootstrap(0, 7);
    let fresh = h.run(8, create(SA), 9, ok().result(0, H1));
    let used = h.run(
        10,
        sign_init(SA, H1),
        11,
        ok().mech(MechanismEvidence::Value(ECDSA)),
    );
    let effects = h.settle(11);
    let p = h.project();
    let id = created(&effects, fresh, 0).expect("fresh post-boundary creation");
    assert!(first_observed(&effects, used).is_empty());
    assert_eq!(p.objects.len(), 1);
    assert_eq!(view(&p, id).key_uses, 1);
    assert!(p.gap(ObjectGap::Loss) >= 1);
}

#[test]
fn s2s3_stale_origin_and_dependency_fences_capacity_keeps_fences() {
    let limits = ObjectLimits {
        pending_calls: 3,
        ..ObjectLimits::policy()
    };
    let mut h = Hist::with_limits(limits);
    h.run(1, open_in(slot(SLOT1)), 2, ok().session_out(SA));
    h.run(3, create(SA), 4, ok().result(0, H1));
    let waiting = h.begin(5, sign_init(SA, H1));
    assert_eq!(
        h.project().usage.pending_calls,
        3,
        "N pending calls admitted"
    );
    let refused = h.try_begin_in(0, 7, get_size(SA, H2));
    assert_eq!(refused, Err(ObjectGap::PendingCapacity), "N+1 refuses");
    assert_eq!(
        h.project().usage.pending_calls,
        3,
        "fences retained after refusal"
    );
    let late = h.done(waiting, 6, ok().mech(MechanismEvidence::Value(ECDSA)));
    assert!(!has_created(&late));
    let effects = h.settle(6);
    assert!(!has_created(&effects), "an unrepresented call blocks proof");
    let p = h.project();
    assert!(p.objects.is_empty());
    assert_eq!(p.gap(ObjectGap::PendingCapacity), 1);
}

#[test]
fn s2s3_stale_origin_and_dependency_fences_duplicates() {
    let mut h = Hist::qualified();
    h.run(1, open_in(slot(SLOT1)), 2, ok().session_out(SA));
    let made = h.begin(3, create(SA));
    assert_eq!(
        h.try_begin_in(0, 3, create(SA)),
        Err(ObjectGap::DuplicateCall),
        "an active logical call is admitted once"
    );
    h.done(made, 4, ok().result(0, H1));
    let again = h.done(made, 4, ok().result(0, H1));
    assert!(again.effects.contains(&ObjectEffect::Gap {
        reason: ObjectGap::DuplicateCompletion
    }));
    let first = h.settle(4);
    assert!(created(&first, made, 0).is_some());
    let second = h.settle(4);
    assert!(
        !has_created(&second),
        "repeated settlement applies nothing twice"
    );
    assert_eq!(h.project().objects.len(), 1);
    assert_eq!(
        h.try_begin_in(0, 3, create(SA)),
        Err(ObjectGap::ClosedFrontier),
        "the closed frontier rejects re-entry after retirement"
    );
    let stale = h.done(made, 5, ok().result(0, H2));
    assert!(stale.effects.contains(&ObjectEffect::Gap {
        reason: ObjectGap::StaleToken
    }));
    assert_eq!(h.project().objects.len(), 1);
}

fn unknown_output_collision(first_outcome: Done) -> (ObjectEffects, CallToken) {
    let mut h = Hist::qualified();
    h.run(1, open_in(slot(SLOT1)), 2, ok().session_out(SA));
    h.run(3, open_in(slot(SLOT1)), 4, ok().session_out(SB));
    let a = h.begin(5, create(SA));
    let b = h.run(6, create(SB), 7, ok().result(0, H2));
    h.done(a, 8, first_outcome);
    (h.settle(8), b)
}

#[test]
fn s2s3_stale_origin_and_dependency_fences_unreadable_success_is_not_no_effect() {
    let (effects, b) = unknown_output_collision(ok().unreadable(0));
    assert_eq!(created(&effects, b, 0), None, "unknown output may collide");
    assert_eq!(unresolved(&effects, b), Some(ObjectGap::OutputCollision));
    let (control, b) = unknown_output_collision(rv(CkRv::FUNCTION_FAILED));
    assert!(
        created(&control, b, 0).is_some(),
        "ordinary failure has no output"
    );
}

#[test]
fn s2s3_stale_origin_and_dependency_fences_pending_is_not_replayed() {
    let mut h = Hist::qualified();
    h.run(1, open_in(slot(SLOT1)), 2, ok().session_out(SA));
    let pending = h.run(3, create(SA), 4, rv(CkRv::PENDING).result(0, H1));
    let later = h.run(
        5,
        sign_init(SA, H1),
        6,
        ok().mech(MechanismEvidence::Value(ECDSA)),
    );
    let effects = h.settle(6);
    assert_eq!(created(&effects, pending, 0), None);
    let id = sole(first_observed(&effects, later));
    let p = h.project();
    assert_eq!(
        view(&p, id).origin,
        ViewOrigin::FirstObserved,
        "no async replay"
    );
    assert_eq!(view(&p, id).birth, Birth::Unknown);
}

#[test]
fn s2s3_stale_origin_and_dependency_fences_timeout_mints_no_proof() {
    let mut h = Hist::qualified();
    h.run(1, open_in(slot(SLOT1)), 2, ok().session_out(SA));
    h.run(3, open_in(slot(SLOT2)), 4, ok().session_out(SB));
    let _stuck = h.begin(5, create(SA));
    let other = h.run(6, create(SB), 7, ok().result(0, H2));
    let held = h.settle(7);
    assert_eq!(
        created(&held, other, 0),
        None,
        "a prefix does not settle past an open call"
    );
    assert_eq!(h.project().usage.pending_calls, 2);
    h.model.invalidate(
        AffectedScope::Session(base_domain(), sess(SA)),
        ObjectGap::Loss,
        &mut h.ledger,
    );
    let after = h.settle(8);
    assert!(!has_created(&after), "timeout/loss mints no proof");
    assert!(h.project().objects.is_empty());
}

#[test]
fn s2s3_stale_origin_and_dependency_fences_unreadable_inputs_stay_unknown() {
    let mut h = Hist::qualified();
    let open = h.run(1, open_in(slot(SLOT1)), 2, ok().session_out(SA));
    let unreadable_key = h.run(
        3,
        call("C_SignInit").on(SA).input_unreadable(0),
        4,
        ok().mech(MechanismEvidence::Value(ECDSA)),
    );
    let mut unreadable_session = sign_init(SB, H1);
    unreadable_session.session = HandleInput::Unreadable;
    let no_session = h.run(
        5,
        unreadable_session,
        6,
        ok().mech(MechanismEvidence::Value(ECDSA)),
    );
    let unreadable_find = h.begin(7, call("C_FindObjects").on(SA));
    let mut done = ok();
    done.found = FindResult::Unreadable;
    h.done(unreadable_find, 8, done);
    let many = [H1, H2, H3, H4, H5, H6, H7, H8, H9];
    let truncated = h.run(9, call("C_FindObjects").on(SA), 10, ok().found(&many));
    let closed = h.run(11, close(SA), 12, ok());
    let effects = h.settle(12);
    assert_eq!(
        unresolved(&effects, unreadable_key),
        Some(ObjectGap::UnprovenInput)
    );
    assert_eq!(
        unresolved(&effects, no_session),
        Some(ObjectGap::UnprovenSession)
    );
    assert!(first_observed(&effects, unreadable_find).is_empty());
    assert_eq!(
        first_observed(&effects, truncated).len(),
        8,
        "at most eight find handles"
    );
    let session = opened(&effects, open).unwrap();
    assert!(effects.effects.contains(&ObjectEffect::SessionEnded {
        session,
        end: SessionEnd::Closed
    }));
    let _ = closed;
    let p = h.project();
    assert_eq!(p.objects.len(), 8);
    assert_eq!(
        p.sessions.len(),
        1,
        "an unreadable selector mints no session"
    );
}

/// An unreadable `C_FindObjects` result names its lost output with an
/// `OutputUnreadable` gap — like a truncated result does — instead of
/// dropping the find silently with a complete-looking observation.
#[test]
fn unreadable_find_reports_an_output_gap() {
    let mut h = Hist::qualified();
    let _open = h.run(1, open_in(slot(SLOT1)), 2, ok().session_out(SA));
    let unreadable_find = h.begin(7, call("C_FindObjects").on(SA));
    let mut done = ok();
    done.found = FindResult::Unreadable;
    h.done(unreadable_find, 8, done);
    let effects = h.settle(8);
    assert!(first_observed(&effects, unreadable_find).is_empty());
    assert!(
        effects.effects.iter().any(|effect| matches!(
            effect,
            ObjectEffect::Gap {
                reason: ObjectGap::OutputUnreadable
            }
        )),
        "an unreadable find must name its lost output: {:?}",
        effects.effects
    );
}

/// A `C_FindObjects` result that was never captured names nothing: no
/// output was attempted, so no output gap is filed.
#[test]
fn not_captured_find_stays_silent() {
    let mut h = Hist::qualified();
    let _open = h.run(1, open_in(slot(SLOT1)), 2, ok().session_out(SA));
    let find = h.begin(7, call("C_FindObjects").on(SA));
    let mut done = ok();
    done.found = FindResult::NotCaptured;
    h.done(find, 8, done);
    let effects = h.settle(8);
    assert!(first_observed(&effects, find).is_empty());
    assert!(
        !effects.effects.iter().any(|effect| matches!(
            effect,
            ObjectEffect::Gap {
                reason: ObjectGap::OutputUnreadable
            }
        )),
        "a never-captured find files no output gap: {:?}",
        effects.effects
    );
}

/// A truncated `C_FindObjects` result keeps its eight handles and names
/// the dropped remainder with an `OutputUnreadable` gap.
#[test]
fn truncated_find_reports_an_output_gap() {
    let mut h = Hist::qualified();
    let _open = h.run(1, open_in(slot(SLOT1)), 2, ok().session_out(SA));
    let many = [H1, H2, H3, H4, H5, H6, H7, H8, H9];
    let truncated = h.run(9, call("C_FindObjects").on(SA), 10, ok().found(&many));
    let effects = h.settle(10);
    assert_eq!(first_observed(&effects, truncated).len(), 8);
    assert!(
        effects.effects.iter().any(|effect| matches!(
            effect,
            ObjectEffect::Gap {
                reason: ObjectGap::OutputUnreadable
            }
        )),
        "a truncated find must name its dropped remainder: {:?}",
        effects.effects
    );
}

/// A `C_OpenSession` whose returned handle is unreadable opens no
/// session and leaves the call attributed unknown with an
/// `OutputUnreadable` gap instead of a silent no-op.
#[test]
fn unreadable_open_output_reports_an_output_gap() {
    let mut h = Hist::qualified();
    let open = h.begin(1, open_in(slot(SLOT1)));
    let mut done = ok();
    done.session_out = HandleInput::Unreadable;
    h.done(open, 2, done);
    let effects = h.settle(2);
    assert!(
        effects.effects.iter().any(|effect| matches!(
            effect,
            ObjectEffect::Unresolved {
                call,
                reason: ObjectGap::OutputUnreadable
            } if *call == open
        )),
        "an unreadable open output must stay call-attributed unknown: {:?}",
        effects.effects
    );
}

// ---------------------------------------------------------------------------
// destroy_other_session_scope (D1/D2)
// ---------------------------------------------------------------------------

#[derive(Clone, Copy, PartialEq)]
enum Persist {
    Unknown,
    False,
    True,
}

fn d1_case(equal: bool, b_persist: Persist, a_first_observed: bool, reverse: bool) {
    let mut h = Hist::qualified();
    let hb = if equal { H1 } else { H2 };
    let mut plan: Vec<(u64, Call, u64, Done)> = vec![
        (1, open_in(slot(SLOT1)), 2, ok().session_out(SA)),
        (3, open_in(slot(SLOT1)), 4, ok().session_out(SB)),
    ];
    if a_first_observed {
        plan.push((5, get_size(SA, H1), 6, ok()));
    } else {
        plan.push((5, create(SA), 6, ok().result(0, H1)));
    }
    plan.push((7, get_size(SB, hb), 8, ok()));
    match b_persist {
        Persist::Unknown => {}
        Persist::False => plan.push((9, get_attrs(SB, hb), 10, ok().attrs(token_attr(0)))),
        Persist::True => plan.push((9, get_attrs(SB, hb), 10, ok().attrs(token_attr(1)))),
    }
    plan.push((11, destroy(SA, H1), 12, ok()));
    plan.push((13, get_size(SB, hb), 14, ok()));
    let tokens: Vec<CallToken> = plan
        .iter()
        .map(|(b, c, _, _)| h.begin(*b, c.clone()))
        .collect();
    let mut order: Vec<usize> = (0..plan.len()).collect();
    if reverse {
        order.reverse();
    }
    for i in order {
        h.done(tokens[i], plan[i].2, plan[i].3.clone());
    }
    let effects = h.settle(14);
    let p = h.project();
    let target = if a_first_observed {
        sole(first_observed(&effects, tokens[2]))
    } else {
        created(&effects, tokens[2], 0).expect("A's created target")
    };
    let b_old = sole(first_observed(&effects, tokens[3]));
    let b_new = sole(first_observed(&effects, *tokens.last().unwrap()));
    assert_eq!(view(&p, target).lifetime, Lifetime::Destroyed);
    assert_eq!(
        view(&p, b_old).lifetime,
        Lifetime::Retired(ObjectGap::DestroyAlias),
        "B's possibly shared view retires uncertain, never destroyed"
    );
    assert_ne!(
        b_new, b_old,
        "B's reused handle gets a new first-observed ID"
    );
    let fresh = view(&p, b_new);
    assert_eq!(fresh.origin, ViewOrigin::FirstObserved);
    assert_eq!(fresh.birth, Birth::Unknown);
    assert_eq!(
        fresh.established.field(SafeAttributeKind::Token),
        FieldState::Unknown
    );
    assert_eq!(fresh.references, 1);
}

#[test]
fn s2s3_destroy_other_session_scope_d1_matrix() {
    for equal in [true, false] {
        for persist in [Persist::Unknown, Persist::False, Persist::True] {
            for first in [false, true] {
                for reverse in [false, true] {
                    d1_case(equal, persist, first, reverse);
                }
            }
        }
    }
}

/// A creates H1 in slot1; B's view of H2 comes from `b_view`; A destroys.
fn d2_case(b_scope: SlotScope, b_creates: bool, destroy_rv: CkRv) -> (Lifetime, Lifetime) {
    let mut h = Hist::qualified();
    h.run(1, open_in(slot(SLOT1)), 2, ok().session_out(SA));
    h.run(3, open_in(b_scope), 4, ok().session_out(SB));
    let a = h.run(5, create(SA), 6, ok().result(0, H1));
    let b = if b_creates {
        h.run(7, create(SB), 8, ok().result(0, H1))
    } else {
        h.run(7, get_size(SB, H2), 8, ok())
    };
    h.run(9, destroy(SA, H1), 10, rv(destroy_rv));
    let effects = h.settle(10);
    let p = h.project();
    let a_id = created(&effects, a, 0).expect("A view");
    let b_id = if b_creates {
        created(&effects, b, 0).expect("B created view")
    } else {
        sole(first_observed(&effects, b))
    };
    (view(&p, a_id).lifetime, view(&p, b_id).lifetime)
}

#[test]
fn s2s3_destroy_other_session_scope_d2_controls() {
    // Proven different slot: disjoint.
    assert_eq!(
        d2_case(slot(SLOT2), false, CkRv::OK),
        (Lifetime::Destroyed, Lifetime::Live)
    );
    // Distinct continuous creations survive even with equal handles.
    assert_eq!(
        d2_case(slot(SLOT1), true, CkRv::OK),
        (Lifetime::Destroyed, Lifetime::Live)
    );
    // Unknown B scope is compatible.
    assert_eq!(
        d2_case(SlotScope::Unknown, false, CkRv::OK),
        (
            Lifetime::Destroyed,
            Lifetime::Retired(ObjectGap::DestroyAlias)
        )
    );
    // Ordinary failed destroy: no transition at all.
    assert_eq!(
        d2_case(slot(SLOT1), false, CkRv::FUNCTION_FAILED),
        (Lifetime::Live, Lifetime::Live)
    );
    // Invalid handle ends A's access only.
    assert_eq!(
        d2_case(slot(SLOT1), false, CkRv::OBJECT_HANDLE_INVALID),
        (
            Lifetime::AccessEnded(ObjectGap::InvalidHandle),
            Lifetime::Live
        )
    );
    // Ambiguous failure: uncertainty, never destruction.
    assert_eq!(
        d2_case(slot(SLOT1), false, CkRv::GENERAL_ERROR),
        (
            Lifetime::Retired(ObjectGap::AmbiguousOutcome),
            Lifetime::Retired(ObjectGap::DestroyAlias)
        )
    );
}

#[test]
fn s2s3_destroy_other_session_scope_first_observed_target_may_be_b_creation() {
    let mut h = Hist::qualified();
    h.run(1, open_in(slot(SLOT1)), 2, ok().session_out(SA));
    h.run(3, open_in(slot(SLOT1)), 4, ok().session_out(SB));
    let b = h.run(5, create(SB), 6, ok().result(0, H2));
    let a = h.run(7, get_size(SA, H1), 8, ok());
    h.run(9, destroy(SA, H1), 10, ok());
    let effects = h.settle(10);
    let p = h.project();
    let b_id = created(&effects, b, 0).unwrap();
    let a_id = sole(first_observed(&effects, a));
    assert_eq!(view(&p, a_id).lifetime, Lifetime::Destroyed);
    assert_eq!(
        view(&p, b_id).lifetime,
        Lifetime::Retired(ObjectGap::DestroyAlias)
    );
}

#[test]
fn s2s3_destroy_other_session_scope_disjoint_domain_survives() {
    let mut h = Hist::qualified();
    let other = h.add_domain(ObjectDomain::reference(9, 1, 1, 1, 1), true);
    h.run(1, open_in(slot(SLOT1)), 2, ok().session_out(SA));
    h.run(3, create(SA), 4, ok().result(0, H1));
    let b = h.run_in(other, 1, get_size(SA, H1), 2, ok());
    let b_effects = h.settle_in(other, 2);
    h.run(5, destroy(SA, H1), 6, ok());
    h.settle(6);
    let p = h.project();
    let b_id = sole(first_observed(&b_effects, b));
    assert_eq!(
        view(&p, b_id).lifetime,
        Lifetime::Live,
        "other authority domain"
    );
}

#[test]
fn s2s3_destroy_other_session_scope_overlapping_b_result_is_refused() {
    let mut h = Hist::qualified();
    h.run(1, open_in(slot(SLOT1)), 2, ok().session_out(SA));
    h.run(3, open_in(slot(SLOT1)), 4, ok().session_out(SB));
    h.run(5, create(SA), 6, ok().result(0, H1));
    let b_seen = h.run(7, get_size(SB, H2), 8, ok());
    let overlapping = h.begin(9, get_size(SB, H2));
    h.run(10, destroy(SA, H1), 11, ok());
    h.done(overlapping, 12, ok());
    let effects = h.settle(12);
    let p = h.project();
    let b_id = sole(first_observed(&effects, b_seen));
    assert_eq!(
        unresolved(&effects, overlapping),
        Some(ObjectGap::OverlapUncertain)
    );
    assert_eq!(
        view(&p, b_id).references,
        1,
        "overlapping result does not join"
    );
    assert_eq!(
        view(&p, b_id).lifetime,
        Lifetime::Retired(ObjectGap::DestroyAlias)
    );
}

// ---------------------------------------------------------------------------
// creator_close_scope
// ---------------------------------------------------------------------------

#[derive(Clone, Copy, PartialEq, Debug)]
enum BEvidence {
    Unknown,
    False,
    Conflicted,
    TrueThenSet,
    True,
    CreatedByB,
}

struct CloseOutcome {
    p: ObjectProjection,
    x: ObjectId,
    b_old: ObjectId,
    b_new: Option<ObjectId>,
    a_session: SessionIncarnation,
    b_session: SessionIncarnation,
}

fn close_case(
    b_evidence: BEvidence,
    equal: bool,
    b_scope: SlotScope,
    close_rv: CkRv,
) -> CloseOutcome {
    let mut h = Hist::qualified();
    let hb = if equal { H1 } else { H2 };
    let oa = h.run(1, open_in(slot(SLOT1)), 2, ok().session_out(SA));
    let ob = h.run(3, open_in(b_scope), 4, ok().session_out(SB));
    let x = h.run(5, create(SA), 6, ok().result(0, H1));
    h.run(7, get_attrs(SA, H1), 8, ok().attrs(token_attr(0)));
    let b = if b_evidence == BEvidence::CreatedByB {
        h.run(9, create(SB), 10, ok().result(0, hb))
    } else {
        h.run(9, get_size(SB, hb), 10, ok())
    };
    match b_evidence {
        BEvidence::Unknown | BEvidence::CreatedByB => {}
        BEvidence::False => {
            h.run(11, get_attrs(SB, hb), 12, ok().attrs(token_attr(0)));
        }
        BEvidence::True => {
            h.run(11, get_attrs(SB, hb), 12, ok().attrs(token_attr(1)));
        }
        BEvidence::Conflicted => {
            h.run(11, get_attrs(SB, hb), 12, ok().attrs(token_attr(0)));
            h.run(13, get_attrs(SB, hb), 14, ok().attrs(token_attr(1)));
        }
        BEvidence::TrueThenSet => {
            h.run(11, get_attrs(SB, hb), 12, ok().attrs(token_attr(1)));
            h.run(
                13,
                call("C_SetAttributeValue").on(SB).input(0, hb),
                14,
                ok(),
            );
        }
    }
    h.run(15, close(SA), 16, rv(close_rv));
    let fresh = h.run(17, get_size(SB, hb), 18, ok());
    let effects = h.settle(18);
    let p = h.project();
    let b_old = if b_evidence == BEvidence::CreatedByB {
        created(&effects, b, 0).unwrap()
    } else {
        sole(first_observed(&effects, b))
    };
    let b_new = first_observed(&effects, fresh).first().copied();
    CloseOutcome {
        x: created(&effects, x, 0).unwrap(),
        b_old,
        b_new,
        a_session: opened(&effects, oa).unwrap(),
        b_session: opened(&effects, ob).unwrap(),
        p,
    }
}

#[test]
fn s2s3_creator_close_scope_unknown_creator_views_retire_uncertain() {
    for evidence in [
        BEvidence::Unknown,
        BEvidence::False,
        BEvidence::Conflicted,
        BEvidence::TrueThenSet,
    ] {
        for equal in [true, false] {
            let o = close_case(evidence, equal, slot(SLOT1), CkRv::OK);
            // B's successful mutation may have reached A's object through an
            // alias, so A's token=false claim is no longer current.
            let x_expected = if evidence == BEvidence::TrueThenSet {
                Lifetime::AccessEnded(ObjectGap::SessionClosed)
            } else {
                Lifetime::Destroyed
            };
            assert_eq!(view(&o.p, o.x).lifetime, x_expected, "{evidence:?}");
            assert_eq!(
                view(&o.p, o.b_old).lifetime,
                Lifetime::Retired(ObjectGap::CloseUncertain),
                "{evidence:?}: B is never declared destroyed"
            );
            let b_new = o.b_new.expect("fresh B observation");
            assert_ne!(b_new, o.b_old);
            assert_eq!(
                view(&o.p, b_new)
                    .established
                    .field(SafeAttributeKind::Token),
                FieldState::Unknown,
                "no metadata carries to the reused handle"
            );
            assert_eq!(
                o.p.session(o.a_session).unwrap().state,
                SessionState::Closed
            );
            assert_eq!(o.p.session(o.b_session).unwrap().state, SessionState::Live);
        }
    }
}

#[test]
fn s2s3_creator_close_scope_exemptions_preserve_b() {
    for evidence in [BEvidence::True, BEvidence::CreatedByB] {
        let o = close_case(evidence, true, slot(SLOT1), CkRv::OK);
        assert_eq!(view(&o.p, o.x).lifetime, Lifetime::Destroyed);
        assert_eq!(view(&o.p, o.b_old).lifetime, Lifetime::Live, "{evidence:?}");
        assert_eq!(o.b_new, None, "B's continuous view is reused, no new ID");
        let expected_refs = if evidence == BEvidence::True { 3 } else { 1 };
        assert_eq!(view(&o.p, o.b_old).references, expected_refs);
    }
    let disjoint = close_case(BEvidence::Unknown, true, slot(SLOT2), CkRv::OK);
    assert_eq!(view(&disjoint.p, disjoint.b_old).lifetime, Lifetime::Live);
    let unknown = close_case(BEvidence::Unknown, true, SlotScope::Unknown, CkRv::OK);
    assert_eq!(
        view(&unknown.p, unknown.b_old).lifetime,
        Lifetime::Retired(ObjectGap::CloseUncertain),
        "unknown slot is compatible, not slot zero"
    );
}

#[test]
fn s2s3_creator_close_scope_failed_and_ambiguous_close() {
    let failed = close_case(BEvidence::Unknown, true, slot(SLOT1), CkRv::FUNCTION_FAILED);
    assert_eq!(view(&failed.p, failed.x).lifetime, Lifetime::Live);
    assert_eq!(view(&failed.p, failed.b_old).lifetime, Lifetime::Live);
    assert_eq!(
        failed.p.session(failed.a_session).unwrap().state,
        SessionState::Live
    );
    for ambiguous in [
        CkRv::GENERAL_ERROR,
        CkRv::SESSION_CLOSED,
        CkRv::DEVICE_REMOVED,
    ] {
        let o = close_case(BEvidence::False, true, slot(SLOT1), ambiguous);
        assert!(
            matches!(view(&o.p, o.x).lifetime, Lifetime::Retired(_)),
            "never synthesize destruction from failure"
        );
        assert!(matches!(view(&o.p, o.b_old).lifetime, Lifetime::Retired(_)));
        assert!(matches!(
            o.p.session(o.a_session).unwrap().state,
            SessionState::Ended(_)
        ));
    }
}

#[test]
fn s2s3_creator_close_scope_own_view_persistence_unknown_ends_observation() {
    let mut h = Hist::qualified();
    h.run(1, open_in(slot(SLOT1)), 2, ok().session_out(SA));
    let requested_only = h.run(
        3,
        create(SA).request(0, token_attr(0)),
        4,
        ok().result(0, H1),
    );
    let conflicted = h.run(5, create(SA), 6, ok().result(0, H2));
    h.run(7, get_attrs(SA, H2), 8, ok().attrs(token_attr(0)));
    h.run(9, get_attrs(SA, H2), 10, ok().attrs(token_attr(1)));
    let token = h.run(11, create(SA), 12, ok().result(0, H3));
    h.run(13, get_attrs(SA, H3), 14, ok().attrs(token_attr(1)));
    h.run(15, close(SA), 16, ok());
    let effects = h.settle(16);
    let p = h.project();
    for t in [requested_only, conflicted, token] {
        let id = created(&effects, t, 0).unwrap();
        assert_eq!(
            view(&p, id).lifetime,
            Lifetime::AccessEnded(ObjectGap::SessionClosed),
            "requested/conflicted/token persistence ends observation only"
        );
    }
}

#[test]
fn s2s3_creator_close_scope_other_domain_unknown_slot_survives() {
    let mut h = Hist::qualified();
    let other = h.add_domain(ObjectDomain::reference(1, 1, 1, 7, 1), true);
    h.run(1, open_in(slot(SLOT1)), 2, ok().session_out(SA));
    h.run(3, create(SA), 4, ok().result(0, H1));
    let b = h.run_in(other, 1, get_size(SB, H1), 2, ok());
    let b_effects = h.settle_in(other, 2);
    h.run(5, close(SA), 6, ok());
    h.settle(6);
    let p = h.project();
    let b_id = sole(first_observed(&b_effects, b));
    assert_eq!(view(&p, b_id).lifetime, Lifetime::Live);
}

#[test]
fn s2s3_creator_close_scope_close_all_logout_and_reopen() {
    let mut h = Hist::qualified();
    h.run(1, open_in(slot(SLOT1)), 2, ok().session_out(SA));
    h.run(3, open_in(slot(SLOT1)), 4, ok().session_out(SB));
    h.run(5, open_in(slot(SLOT2)), 6, ok().session_out(SC));
    let x = h.run(7, create(SA), 8, ok().result(0, H1));
    h.run(9, get_attrs(SA, H1), 10, ok().attrs(token_attr(0)));
    let b = h.run(11, get_size(SB, H2), 12, ok());
    h.run(13, get_attrs(SB, H2), 14, ok().attrs(token_attr(1)));
    let c = h.run(15, get_size(SC, H3), 16, ok());
    h.run(17, call("C_CloseAllSessions").scope(slot(SLOT1)), 18, ok());
    let reopen = h.run(19, open_in(slot(SLOT1)), 20, ok().session_out(SA));
    let found = h.run(21, call("C_FindObjects").on(SA), 22, ok().found(&[H1]));
    let effects = h.settle(22);
    let p = h.project();
    let x_id = created(&effects, x, 0).unwrap();
    let b_id = sole(first_observed(&effects, b));
    let c_id = sole(first_observed(&effects, c));
    assert_eq!(
        view(&p, x_id).lifetime,
        Lifetime::Destroyed,
        "creator closed, token=false"
    );
    assert_eq!(
        view(&p, b_id).lifetime,
        Lifetime::AccessEnded(ObjectGap::SessionClosed),
        "token view access ends without destruction"
    );
    assert_eq!(view(&p, c_id).lifetime, Lifetime::Live, "other slot");
    let new_session = opened(&effects, reopen).unwrap();
    assert_ne!(new_session, view(&p, x_id).session);
    let refound = sole(first_observed(&effects, found));
    assert_ne!(refound, x_id, "equal handles never recover old IDs");

    let mut h = Hist::qualified();
    h.run(1, open_in(slot(SLOT1)), 2, ok().session_out(SA));
    h.run(3, open_in(slot(SLOT1)), 4, ok().session_out(SB));
    h.run(5, open_in(slot(SLOT2)), 6, ok().session_out(SC));
    let x = h.run(7, create(SA), 8, ok().result(0, H1));
    let b = h.run(9, get_size(SB, H2), 10, ok());
    h.run(11, get_attrs(SB, H2), 12, ok().attrs(token_attr(1)));
    let c = h.run(13, get_size(SC, H3), 14, ok());
    h.run(15, call("C_Logout").on(SA), 16, ok());
    let effects = h.settle(16);
    let p = h.project();
    for id in [
        created(&effects, x, 0).unwrap(),
        sole(first_observed(&effects, b)),
    ] {
        assert_eq!(
            view(&p, id).lifetime,
            Lifetime::Retired(ObjectGap::LogoutUncertain),
            "logout ends accessibility, including token views"
        );
    }
    assert_eq!(
        view(&p, sole(first_observed(&effects, c))).lifetime,
        Lifetime::Live
    );
    assert!(p.sessions.iter().all(|s| s.state == SessionState::Live));
}

#[test]
fn s2s3_creator_close_scope_last_session_close_then_reopen() {
    let mut h = Hist::qualified();
    h.run(1, open_in(slot(SLOT1)), 2, ok().session_out(SA));
    h.run(3, open_in(slot(SLOT1)), 4, ok().session_out(SB));
    let b = h.run(5, get_size(SB, H1), 6, ok());
    h.run(7, get_attrs(SB, H1), 8, ok().attrs(token_attr(1)));
    h.run(9, close(SA), 10, ok());
    h.run(11, close(SB), 12, ok());
    h.run(13, open_in(slot(SLOT1)), 14, ok().session_out(SB));
    let again = h.run(15, get_size(SB, H1), 16, ok());
    let effects = h.settle(16);
    let p = h.project();
    let old = sole(first_observed(&effects, b));
    assert_eq!(
        view(&p, old).lifetime,
        Lifetime::AccessEnded(ObjectGap::SessionClosed)
    );
    let new = sole(first_observed(&effects, again));
    assert_ne!(new, old, "token history is not a surviving session binding");
}

#[test]
fn s2s3_creator_close_scope_overlapping_b_result() {
    let run = |b_token: bool| {
        let mut h = Hist::qualified();
        h.run(1, open_in(slot(SLOT1)), 2, ok().session_out(SA));
        h.run(3, open_in(slot(SLOT1)), 4, ok().session_out(SB));
        let seen = h.run(5, get_size(SB, H2), 6, ok());
        if b_token {
            h.run(7, get_attrs(SB, H2), 8, ok().attrs(token_attr(1)));
        }
        let overlap = h.begin(9, get_size(SB, H2));
        h.run(10, close(SA), 11, ok());
        h.done(overlap, 12, ok());
        let effects = h.settle(12);
        let p = h.project();
        let id = sole(first_observed(&effects, seen));
        (unresolved(&effects, overlap), view(&p, id).clone())
    };
    let (gap, v) = run(false);
    assert_eq!(gap, Some(ObjectGap::OverlapUncertain));
    assert_eq!(v.lifetime, Lifetime::Retired(ObjectGap::CloseUncertain));
    assert_eq!(v.references, 1);
    let (gap, v) = run(true);
    assert_eq!(gap, None, "token-view control stays useful");
    assert_eq!(v.lifetime, Lifetime::Live);
    assert_eq!(v.references, 3);
}

// ---------------------------------------------------------------------------
// concurrent_session_contract (C1)
// ---------------------------------------------------------------------------

#[test]
fn s2s3_concurrent_session_contract_separate_sessions_settle() {
    let mut h = Hist::qualified();
    h.run(1, open_in(slot(SLOT1)), 2, ok().session_out(SA));
    h.run(3, open_in(slot(SLOT1)), 4, ok().session_out(SB));
    let before = h.run(5, create(SC), 6, ok().result(0, H9));
    let first = h.settle(6);
    let prior = created(&first, before, 0).unwrap();
    let snapshot = view(&h.project(), prior).clone();
    let a = h.begin(7, create(SA));
    let b = h.run(8, create(SB), 9, ok().result(0, H2));
    h.done(a, 10, ok().result(0, H1));
    let ua = h.run(
        11,
        sign_init(SA, H1),
        12,
        ok().mech(MechanismEvidence::Value(ECDSA)),
    );
    let ub = h.run(
        13,
        sign_init(SB, H2),
        14,
        ok().mech(MechanismEvidence::Value(ECDSA)),
    );
    let effects = h.settle(14);
    let p = h.project();
    let ia = created(&effects, a, 0).expect("A creation");
    let ib = created(&effects, b, 0).expect("B creation");
    assert_ne!(ia, ib);
    assert_eq!(view(&p, ia).key_uses, 1);
    assert_eq!(view(&p, ib).key_uses, 1);
    assert!(first_observed(&effects, ua).is_empty() && first_observed(&effects, ub).is_empty());
    assert_eq!(
        view(&p, prior),
        &snapshot,
        "one creation does not advance all objects"
    );
}

#[test]
fn s2s3_concurrent_session_contract_same_session_overlap_is_uncertain() {
    // Controller ruling v080-nss-ec-double R2 (2026-11-21): this pin
    // keeps the conservative contract for CROSS-THREAD (hence
    // unprovable) same-session overlap — the nested call runs on
    // another thread, so re-entry is unprovable and both creations
    // stay fenced under the generic gap, never the precise internal
    // one. The same-thread twin
    // (s2s3_same_thread_nested_binds) proves the
    // same-thread nested re-entry exemption.
    let mut h = Hist::qualified();
    h.run(1, open_in(slot(SLOT1)), 2, ok().session_out(SA));
    let a = h.begin(3, create(SA).thread(THREAD_A));
    let b = h.run(
        4,
        call("C_GenerateKey").on(SA).thread(THREAD_B),
        5,
        ok().result(0, H2),
    );
    h.done(a, 6, ok().result(0, H1));
    let effects = h.settle(6);
    assert_eq!(
        created(&effects, a, 0),
        None,
        "disjoint handles supply no exemption"
    );
    assert_eq!(created(&effects, b, 0), None);
    assert_eq!(unresolved(&effects, a), Some(ObjectGap::SameSessionOverlap));
    assert_eq!(unresolved(&effects, b), Some(ObjectGap::SameSessionOverlap));
    assert!(
        !effects.effects.iter().any(|effect| matches!(
            effect,
            ObjectEffect::Unresolved {
                reason: ObjectGap::SameThreadNested,
                ..
            }
        )),
        "cross-thread overlap names no internal gap"
    );
    assert!(h.project().objects.is_empty());
}

#[test]
fn s2s3_same_thread_nested_binds() {
    // Controller ruling v080-nss-ec-double R2 (2026-11-21), positive
    // twin: a call starting and ending on one thread strictly inside
    // another open call on the same session is same-thread nested
    // re-entry (the NSS softoken EC-keygen pairwise self-test
    // shape). The nested pair alone does not obstruct the outer
    // outputs — nothing else is unproven in this scene, so the
    // outer creation's outputs bind and the caller's later uses
    // bind to the created key — while the inner call's key join
    // is withheld under the precise internal gap.
    let mut h = Hist::qualified();
    h.run(1, open_in(slot(SLOT1)), 2, ok().session_out(SA));
    let outer = h.begin(3, call("C_GenerateKeyPair").on(SA).thread(THREAD_A));
    let inner = h.run(
        4,
        sign_init(SA, H1)
            .thread(THREAD_A)
            .mech(MechanismEvidence::Value(ECDSA)),
        5,
        ok().mech(MechanismEvidence::Value(ECDSA)),
    );
    h.done(outer, 6, ok().result(0, H1).result(1, H2));
    let effects = h.settle(6);
    let public = created(&effects, outer, 0).expect("outer public binds");
    let private = created(&effects, outer, 1).expect("outer private binds");
    assert_ne!(public, private, "pair halves are distinct views");
    assert_eq!(
        unresolved(&effects, inner),
        Some(ObjectGap::SameThreadNested),
        "the inner join stays conservative under the precise gap"
    );
    assert_eq!(
        unresolved(&effects, outer),
        None,
        "the outer call binds with no gap at all"
    );
    // The caller's later use binds to the created key: no tombstone
    // was laid on the outer outputs.
    let use_ = h.run(
        7,
        sign_init(SA, H1).mech(MechanismEvidence::Value(ECDSA)),
        8,
        ok().mech(MechanismEvidence::Value(ECDSA)),
    );
    let effects = h.settle(8);
    assert_eq!(unresolved(&effects, use_), None, "the later use binds");
    assert!(
        effects.effects.iter().any(|effect| matches!(
            effect,
            ObjectEffect::Referenced { call, object, .. }
                if *call == use_ && *object == public
        )),
        "the later use references the created public key"
    );
}

/// The nested pre-scan and the main overlap loop share one collected
/// domain set: a nested pair plus an unrelated cross-thread
/// same-session overlap in one quantum classifies each side exactly.
/// The inner names the precise gap (pre-scan hit); the outer skips
/// its nested inner yet still sees the third call in the main loop
/// (so it stays uncertain instead of binding); the third call stays
/// uncertain. A botched sharing (an emptied or consumed set between
/// the passes) would bind the outer or drop the inner gap.
#[test]
fn s2s3_same_thread_nested_inner_named_while_outer_overlaps() {
    let mut h = Hist::qualified();
    h.run(1, open_in(slot(SLOT1)), 2, ok().session_out(SA));
    let outer = h.begin(3, call("C_GenerateKeyPair").on(SA).thread(THREAD_A));
    let inner = h.run(
        4,
        sign_init(SA, H1)
            .thread(THREAD_A)
            .mech(MechanismEvidence::Value(ECDSA)),
        5,
        ok().mech(MechanismEvidence::Value(ECDSA)),
    );
    let third = h.run(
        6,
        call("C_GenerateKey").on(SA).thread(THREAD_B),
        7,
        ok().result(0, H3),
    );
    h.done(outer, 8, ok().result(0, H1).result(1, H2));
    let effects = h.settle(8);
    assert_eq!(
        unresolved(&effects, inner),
        Some(ObjectGap::SameThreadNested),
        "the nested inner keeps the precise gap"
    );
    assert_eq!(
        unresolved(&effects, outer),
        Some(ObjectGap::SameSessionOverlap),
        "the outer skips its nested inner but still overlaps the third call"
    );
    assert_eq!(
        unresolved(&effects, third),
        Some(ObjectGap::SameSessionOverlap),
        "the cross-thread overlap stays conservative"
    );
    assert_eq!(created(&effects, outer, 0), None);
    assert_eq!(created(&effects, third, 0), None);
    assert_eq!(
        h.project().gap(ObjectGap::SameThreadNested),
        1,
        "exactly one nested model gap"
    );
}

#[test]
fn s2s3_same_thread_nested_migrated_return_stays_uncertain() {
    // Controller ruling v080-nss-ec-double R2: the re-entry proof
    // needs the SAME thread at both ends — a nested call returning
    // on another thread is unprovable migration, so both calls keep
    // the conservative gap and nothing binds.
    let mut h = Hist::qualified();
    h.run(1, open_in(slot(SLOT1)), 2, ok().session_out(SA));
    let outer = h.begin(3, call("C_GenerateKeyPair").on(SA).thread(THREAD_A));
    let inner = h.run(
        4,
        sign_init(SA, H1).thread(THREAD_A),
        5,
        ok().thread(THREAD_B),
    );
    h.done(outer, 6, ok().result(0, H1).result(1, H2));
    let effects = h.settle(6);
    assert_eq!(created(&effects, outer, 0), None);
    assert_eq!(
        unresolved(&effects, outer),
        Some(ObjectGap::SameSessionOverlap)
    );
    assert_eq!(
        unresolved(&effects, inner),
        Some(ObjectGap::SameSessionOverlap)
    );
    assert!(
        !effects.effects.iter().any(|effect| matches!(
            effect,
            ObjectEffect::Unresolved {
                reason: ObjectGap::SameThreadNested,
                ..
            }
        )),
        "a migrated return names no internal gap"
    );
    assert!(h.project().objects.is_empty());
}

/// HY4 R2 F3(b): session separation — same-thread strict nesting on
/// DIFFERENT sessions is not re-entry (the predicate requires equal
/// session handles), so both creations bind with no nested gap.
#[test]
fn s2s3_same_thread_nested_different_sessions_stay_separate() {
    let mut h = Hist::qualified();
    h.run(1, open_in(slot(SLOT1)), 2, ok().session_out(SA));
    h.run(3, open_in(slot(SLOT1)), 4, ok().session_out(SB));
    let outer = h.begin(5, call("C_GenerateKeyPair").on(SA).thread(THREAD_A));
    let inner = h.run(
        6,
        call("C_GenerateKey").on(SB).thread(THREAD_A),
        7,
        ok().result(0, H3),
    );
    h.done(outer, 8, ok().result(0, H1).result(1, H2));
    let effects = h.settle(8);
    assert!(
        created(&effects, outer, 0).is_some(),
        "the outer creation binds"
    );
    assert!(
        created(&effects, inner, 0).is_some(),
        "the cross-session inner binds"
    );
    assert_eq!(unresolved(&effects, outer), None);
    assert_eq!(unresolved(&effects, inner), None);
    assert!(
        !effects.effects.iter().any(|effect| matches!(
            effect,
            ObjectEffect::Unresolved {
                reason: ObjectGap::SameThreadNested,
                ..
            }
        )),
        "cross-session nesting names no nested gap"
    );
    assert_eq!(
        h.project().gap(ObjectGap::SameThreadNested),
        0,
        "no nested model gap across sessions"
    );
}

/// HY4 R2 F3(a), sequential tid reuse: the outer call completes
/// before the inner begins on the same numeric thread id (a new
/// thread reusing the tid for a later sequential call). Cut ordering
/// alone refuses nesting (inner.begin exceeds the outer end), so both
/// bind with no nested gap. Overlapping reuse while the outer is
/// still open is fenced before the inner settles (BPF/journal
/// liveness invariant, outside this diff; the `!y.fenced` guards and
/// the P4-M3 fencing tests cover that path).
#[test]
fn s2s3_same_thread_nested_sequential_tid_reuse_stays_separate() {
    let mut h = Hist::qualified();
    h.run(1, open_in(slot(SLOT1)), 2, ok().session_out(SA));
    let outer = h.run(
        3,
        call("C_GenerateKeyPair").on(SA).thread(THREAD_A),
        4,
        ok().result(0, H1).result(1, H2),
    );
    let inner = h.run(
        5,
        call("C_GenerateKey").on(SA).thread(THREAD_A),
        6,
        ok().result(0, H3),
    );
    let effects = h.settle(6);
    assert!(
        created(&effects, outer, 0).is_some(),
        "the outer creation binds"
    );
    assert!(
        created(&effects, inner, 0).is_some(),
        "the later sequential call binds"
    );
    assert_eq!(unresolved(&effects, outer), None);
    assert_eq!(unresolved(&effects, inner), None);
    assert!(
        !effects.effects.iter().any(|effect| matches!(
            effect,
            ObjectEffect::Unresolved {
                reason: ObjectGap::SameThreadNested,
                ..
            }
        )),
        "sequential tid reuse names no nested gap"
    );
}

/// Same-thread partial (interleaved, non-nested) overlap: two
/// same-session creations on one thread whose intervals intersect
/// without containment (A starts inside nothing, B starts inside A
/// but ends at/after A's end). Strict nesting needs a later begin
/// AND an earlier end, so neither call nests: both keep the
/// conservative gap, nothing binds, and no nested gap is named.
/// This pins the predicate's two temporal arms (`inner.begin <=
/// outer.begin`, `inner_completion.cut >= outer_end`).
#[test]
fn s2s3_same_thread_nested_partial_overlap_stays_uncertain() {
    let mut h = Hist::qualified();
    h.run(1, open_in(slot(SLOT1)), 2, ok().session_out(SA));
    let a = h.begin(3, call("C_GenerateKey").on(SA).thread(THREAD_A));
    let b = h.begin(5, call("C_GenerateKey").on(SA).thread(THREAD_A));
    h.done(a, 7, ok().result(0, H1));
    h.done(b, 9, ok().result(0, H2));
    let effects = h.settle(9);
    assert_eq!(created(&effects, a, 0), None);
    assert_eq!(created(&effects, b, 0), None);
    assert_eq!(unresolved(&effects, a), Some(ObjectGap::SameSessionOverlap));
    assert_eq!(unresolved(&effects, b), Some(ObjectGap::SameSessionOverlap));
    assert!(
        !effects.effects.iter().any(|effect| matches!(
            effect,
            ObjectEffect::Unresolved {
                reason: ObjectGap::SameThreadNested,
                ..
            }
        )),
        "partial overlap names no nested gap"
    );
    assert_eq!(
        h.project().gap(ObjectGap::SameThreadNested),
        0,
        "no nested model gap for partial overlap"
    );
    assert!(h.project().objects.is_empty());
}

/// R3 zero-half guard (RVS idea): a zero pid or tid half never nests,
/// even with strict same-thread geometry. Unreachable in production
/// (the journal refuses zero halves at admission), but the model
/// proof stays self-contained. The matrix zeroes one site at a time
/// (inner begin, inner end, outer begin, outer end) in each of the
/// three zero shapes (both halves, low half only, high half only);
/// the all-zero case pins the guard as a whole (RED-first: fails
/// before the guard since 0 == 0 would nest). Each single-zero case
/// also fails thread equality, so the matrix characterizes the guard
/// conjunction rather than proving any one arm necessary alone: a
/// zero-half thread can never equal a live thread, which makes
/// single arms individually redundant given equality (dropping one
/// arm keeps the matrix green; dropping the whole guard fails the
/// all-zero case).
#[test]
fn s2s3_same_thread_nested_zero_thread_halves_stay_uncertain() {
    const BOTH_ZERO: u64 = 0;
    const LOW_HALF_ZERO: u64 = 0x1111_1111_0000_0000;
    const HIGH_HALF_ZERO: u64 = 0x0000_0000_2222_2222;
    let check = |inner_begin: u64, inner_end: u64, outer_begin: u64, outer_end: u64| {
        let mut h = Hist::qualified();
        h.run(1, open_in(slot(SLOT1)), 2, ok().session_out(SA));
        let outer = h.begin(3, call("C_GenerateKeyPair").on(SA).thread(outer_begin));
        let inner = h.run(
            4,
            sign_init(SA, H1).thread(inner_begin),
            5,
            ok().thread(inner_end),
        );
        h.done(outer, 6, ok().result(0, H1).result(1, H2).thread(outer_end));
        let effects = h.settle(6);
        assert_eq!(created(&effects, outer, 0), None);
        assert_eq!(
            unresolved(&effects, outer),
            Some(ObjectGap::SameSessionOverlap)
        );
        assert_eq!(
            unresolved(&effects, inner),
            Some(ObjectGap::SameSessionOverlap)
        );
        assert!(
            !effects.effects.iter().any(|effect| matches!(
                effect,
                ObjectEffect::Unresolved {
                    reason: ObjectGap::SameThreadNested,
                    ..
                }
            )),
            "zero thread halves name no nested gap"
        );
        assert!(h.project().objects.is_empty());
    };
    check(BOTH_ZERO, BOTH_ZERO, BOTH_ZERO, BOTH_ZERO);
    for shape in [BOTH_ZERO, LOW_HALF_ZERO, HIGH_HALF_ZERO] {
        check(shape, THREAD_A, THREAD_A, THREAD_A);
        check(THREAD_A, shape, THREAD_A, THREAD_A);
        check(THREAD_A, THREAD_A, shape, THREAD_A);
        check(THREAD_A, THREAD_A, THREAD_A, shape);
    }
}

#[test]
fn s2s3_concurrent_session_contract_cross_session_equal_outputs_collide() {
    let mut h = Hist::qualified();
    h.run(1, open_in(slot(SLOT1)), 2, ok().session_out(SA));
    h.run(3, open_in(slot(SLOT1)), 4, ok().session_out(SB));
    let a = h.begin(5, create(SA));
    let b = h.run(6, create(SB), 7, ok().result(0, H1));
    h.done(a, 8, ok().result(0, H1));
    let effects = h.settle(8);
    assert_eq!(unresolved(&effects, a), Some(ObjectGap::OutputCollision));
    assert_eq!(unresolved(&effects, b), Some(ObjectGap::OutputCollision));
    // Strictly ordered equal outputs in separate sessions stay two views.
    let mut h = Hist::qualified();
    h.run(1, open_in(slot(SLOT1)), 2, ok().session_out(SA));
    h.run(3, open_in(slot(SLOT1)), 4, ok().session_out(SB));
    let a = h.run(5, create(SA), 6, ok().result(0, H1));
    let b = h.run(7, create(SB), 8, ok().result(0, H1));
    let effects = h.settle(8);
    assert_ne!(
        created(&effects, a, 0).unwrap(),
        created(&effects, b, 0).unwrap()
    );
}

#[test]
fn s2s3_concurrent_session_contract_open_call_holds_then_releases() {
    let mut h = Hist::qualified();
    h.run(1, open_in(slot(SLOT1)), 2, ok().session_out(SA));
    h.run(3, open_in(slot(SLOT1)), 4, ok().session_out(SB));
    let a = h.begin(5, create(SA));
    let b = h.run(6, create(SB), 7, ok().result(0, H2));
    let held = h.settle(7);
    assert_eq!(
        created(&held, b, 0),
        None,
        "held while the overlapping output is unknown"
    );
    assert!(h.project().objects.is_empty());
    h.done(a, 8, ok().result(0, H1));
    let released = h.settle(8);
    assert!(created(&released, a, 0).is_some());
    assert!(
        created(&released, b, 0).is_some(),
        "distinct outcome proves separation"
    );
}

// ---------------------------------------------------------------------------
// lifecycle_loss_and_prefix_contradiction (H1)
// ---------------------------------------------------------------------------

#[test]
fn s2s3_lifecycle_loss_and_prefix_contradiction_finalize_and_new_era() {
    let mut h = Hist::qualified();
    h.run(1, open_in(slot(SLOT1)), 2, ok().session_out(SA));
    let x = h.run(3, create(SA), 4, ok().result(0, H1));
    h.run(5, call("C_Finalize"), 6, ok());
    let effects = h.settle(6);
    let p = h.project();
    let id = created(&effects, x, 0).unwrap();
    assert_eq!(
        view(&p, id).lifetime,
        Lifetime::AccessEnded(ObjectGap::Finalize)
    );
    assert!(p.sessions.iter().all(|s| s.state != SessionState::Live));
    assert_eq!(
        h.try_begin_in(0, 7, create(SA)),
        Err(ObjectGap::DomainEnded),
        "finalize ends the initialization era"
    );
    let era = h.add_domain(ObjectDomain::reference(1, 1, 1, 1, 2), true);
    h.run_in(era, 1, open_in(slot(SLOT1)), 2, ok().session_out(SA));
    let seen = h.run_in(era, 3, get_size(SA, H1), 4, ok());
    let e2 = h.settle_in(era, 4);
    assert_ne!(sole(first_observed(&e2, seen)), id, "no old ID recovery");
}

#[test]
fn s2s3_lifecycle_loss_and_prefix_contradiction_failed_finalize_keeps_state() {
    let mut h = Hist::qualified();
    h.run(1, open_in(slot(SLOT1)), 2, ok().session_out(SA));
    let x = h.run(3, create(SA), 4, ok().result(0, H1));
    h.run(5, call("C_Finalize"), 6, rv(CkRv::FUNCTION_FAILED));
    let effects = h.settle(6);
    let id = created(&effects, x, 0).unwrap();
    assert_eq!(
        view(&h.project(), id).lifetime,
        Lifetime::Live,
        "no automatic epoch"
    );
    assert!(h.try_begin_in(0, 7, get_size(SA, H1)).is_ok());
}

#[test]
fn s2s3_lifecycle_loss_and_prefix_contradiction_reference_boundaries() {
    for reason in [
        ObjectGap::Exec,
        ObjectGap::Unload,
        ObjectGap::Fork,
        ObjectGap::Loss,
    ] {
        let mut h = Hist::qualified();
        h.run(1, open_in(slot(SLOT1)), 2, ok().session_out(SA));
        let x = h.run(3, create(SA), 4, ok().result(0, H1));
        let effects = h.settle(4);
        let id = created(&effects, x, 0).unwrap();
        h.model
            .invalidate(AffectedScope::Domain(base_domain()), reason, &mut h.ledger);
        let p = h.project();
        assert_eq!(view(&p, id).lifetime, Lifetime::Retired(reason));
        assert_eq!(
            view(&p, id).origin,
            ViewOrigin::Created(CreationFamily::Create)
        );
        assert!(p.sessions.iter().all(|s| s.state != SessionState::Live));
    }
    // A forked child is a separate domain and inherits nothing.
    let mut h = Hist::qualified();
    let child = h.add_domain(ObjectDomain::reference(2, 1, 1, 1, 1), true);
    h.run(1, open_in(slot(SLOT1)), 2, ok().session_out(SA));
    let parent = h.run(3, create(SA), 4, ok().result(0, H1));
    let pe = h.settle(4);
    let seen = h.run_in(child, 1, get_size(SA, H1), 2, ok());
    let ce = h.settle_in(child, 2);
    let p = h.project();
    let child_view = view(&p, sole(first_observed(&ce, seen)));
    assert_ne!(child_view.id, created(&pe, parent, 0).unwrap());
    assert_eq!(child_view.creator, None);
    assert_eq!(child_view.origin, ViewOrigin::FirstObserved);
}

#[test]
fn s2s3_lifecycle_loss_and_prefix_contradiction_ended_domain_releases_tickets() {
    let mut h = Hist::qualified();
    h.run(1, open_in(slot(SLOT1)), 2, ok().session_out(SA));
    h.settle(2);
    let in_flight = h.begin(3, create(SA));
    assert_eq!(h.project().usage.pending_calls, 1);
    h.model.invalidate(
        AffectedScope::Domain(base_domain()),
        ObjectGap::Unload,
        &mut h.ledger,
    );
    assert_eq!(
        h.project().usage.pending_calls,
        0,
        "no fence outlives an ended domain"
    );
    let late = h.done(in_flight, 4, ok().result(0, H1));
    assert!(late.effects.contains(&ObjectEffect::Gap {
        reason: ObjectGap::StaleToken
    }));
    assert!(h.project().objects.is_empty());
}

#[test]
fn s2s3_lifecycle_loss_and_prefix_contradiction_token_reset_and_local_loss() {
    let mut h = Hist::qualified();
    h.run(1, open_in(slot(SLOT1)), 2, ok().session_out(SA));
    h.run(3, open_in(slot(SLOT2)), 4, ok().session_out(SB));
    h.run(5, open_in(slot(SLOT1)), 6, ok().session_out(SC));
    let a = h.run(7, create(SA), 8, ok().result(0, H1));
    let b = h.run(9, create(SB), 10, ok().result(0, H1));
    let c = h.run(11, create(SC), 12, ok().result(0, H3));
    let effects = h.settle(12);
    let (ia, ib, ic) = (
        created(&effects, a, 0).unwrap(),
        created(&effects, b, 0).unwrap(),
        created(&effects, c, 0).unwrap(),
    );
    h.model.invalidate(
        AffectedScope::Session(base_domain(), sess(SC)),
        ObjectGap::Loss,
        &mut h.ledger,
    );
    let p = h.project();
    assert_eq!(view(&p, ic).lifetime, Lifetime::Retired(ObjectGap::Loss));
    assert_eq!(
        view(&p, ia).lifetime,
        Lifetime::Retired(ObjectGap::Loss),
        "a session loss is an uncertain close+destroy over its compatible scope"
    );
    assert_eq!(view(&p, ib).lifetime, Lifetime::Live, "proven other slot");
    let a_session = view(&p, ia).session;
    assert_eq!(p.session(a_session).unwrap().state, SessionState::Live);
    // SA stays open and proof continues (no pending tickets were lost).
    let d = h.run(15, create(SA), 16, ok().result(0, H4));
    let e = h.settle(16);
    let id = created(&e, d, 0).expect("proof continues after a ticketless loss");
    h.model.invalidate(
        AffectedScope::Slot(base_domain(), slot(SLOT1)),
        ObjectGap::TokenReset,
        &mut h.ledger,
    );
    let p = h.project();
    assert_eq!(
        view(&p, id).lifetime,
        Lifetime::Retired(ObjectGap::TokenReset)
    );
    assert_eq!(view(&p, ib).lifetime, Lifetime::Live, "other slot survives");
    h.model
        .invalidate(AffectedScope::Capture, ObjectGap::Loss, &mut h.ledger);
    let p = h.project();
    assert_eq!(view(&p, ib).lifetime, Lifetime::Retired(ObjectGap::Loss));
    // Global loss voids bootstrap: later success publishes nothing.
    let later = h.run(17, create(SB), 18, ok().result(0, H2));
    let e = h.settle(18);
    assert_eq!(created(&e, later, 0), None);
    assert!(p.gap(ObjectGap::Loss) >= 2);
}

#[test]
fn s2s3_lifecycle_loss_and_prefix_contradiction_ordinary_vs_ambiguous_failure() {
    let mut h = Hist::qualified();
    h.run(1, open_in(slot(SLOT1)), 2, ok().session_out(SA));
    let x = h.run(3, create(SA), 4, ok().result(0, H1));
    h.run(
        5,
        call("C_SetAttributeValue").on(SA).input(0, H1),
        6,
        rv(CkRv::FUNCTION_FAILED),
    );
    h.run(7, destroy(SA, H1), 8, rv(CkRv::FUNCTION_FAILED));
    let effects = h.settle(8);
    let id = created(&effects, x, 0).unwrap();
    assert_eq!(view(&h.project(), id).lifetime, Lifetime::Live);
    h.run(9, destroy(SA, H1), 10, rv(CkRv::GENERAL_ERROR));
    h.settle(10);
    assert_eq!(
        view(&h.project(), id).lifetime,
        Lifetime::Retired(ObjectGap::AmbiguousOutcome)
    );
}

#[test]
fn s2s3_lifecycle_loss_and_prefix_contradiction_downgrades_published_join() {
    let mut h = Hist::qualified();
    h.run(1, open_in(slot(SLOT1)), 2, ok().session_out(SA));
    let x = h.run(3, create(SA), 4, ok().result(0, H1));
    let open_call = h.begin(5, sign_init(SA, H1));
    let effects = h.settle(6);
    let id = created(&effects, x, 0).unwrap();
    assert_eq!(view(&h.project(), id).attribution, Attribution::Valid);
    // The completion contradicts the prefix that declared it open through 6.
    let contradiction = h.done(open_call, 5, ok().mech(MechanismEvidence::Value(ECDSA)));
    assert!(contradiction.effects.contains(&ObjectEffect::Downgraded {
        object: id,
        reason: ObjectGap::PrefixContradiction
    }));
    let p = h.project();
    let v = view(&p, id);
    assert_eq!(
        v.attribution,
        Attribution::Downgraded(ObjectGap::PrefixContradiction)
    );
    assert_eq!(
        v.origin,
        ViewOrigin::Created(CreationFamily::Create),
        "observation retained"
    );
    assert_eq!(
        v.lifetime,
        Lifetime::Retired(ObjectGap::PrefixContradiction)
    );
    assert_eq!(v.key_uses, 0);
    // Dependents cannot use the downgraded join afterwards.
    let later = h.run(
        7,
        sign_init(SA, H1),
        8,
        ok().mech(MechanismEvidence::Value(ECDSA)),
    );
    let e = h.settle(8);
    assert!(
        first_observed(&e, later).is_empty(),
        "no proof until a new bootstrap"
    );
    assert_eq!(view(&h.project(), id).key_uses, 0);
}

#[test]
fn s2s3_lifecycle_loss_and_prefix_contradiction_open_set_mismatch() {
    let mut h = Hist::qualified();
    h.run(1, open_in(slot(SLOT1)), 2, ok().session_out(SA));
    let x = h.run(3, create(SA), 4, ok().result(0, H1));
    let effects = h.settle(4);
    let id = created(&effects, x, 0).unwrap();
    let _open = h.begin(5, sign_init(SA, H1));
    // A prefix through 6 that omits the registered open call.
    let bad = CompleteInputPrefix::reference(base_domain(), RefCut::reference(6), &[], None);
    h.model.settle(bad, &mut h.ledger);
    assert_eq!(
        view(&h.project(), id).attribution,
        Attribution::Downgraded(ObjectGap::PrefixContradiction)
    );
    // A prefix naming an unregistered call is equally contradictory.
    let mut h = Hist::qualified();
    h.run(1, open_in(slot(SLOT1)), 2, ok().session_out(SA));
    let x = h.run(3, create(SA), 4, ok().result(0, H1));
    let id = created(&h.settle(4), x, 0).unwrap();
    let phantom = CompleteInputPrefix::reference(
        base_domain(),
        RefCut::reference(6),
        &[CallKey::reference(5)],
        None,
    );
    h.model.settle(phantom, &mut h.ledger);
    assert_eq!(
        view(&h.project(), id).attribution,
        Attribution::Downgraded(ObjectGap::PrefixContradiction)
    );
}

// ---------------------------------------------------------------------------
// reference_bootstrap_and_unsealed_output
// ---------------------------------------------------------------------------

#[test]
fn s2s3_reference_bootstrap_and_unsealed_output_requires_bootstrap() {
    let mut h = Hist::unqualified();
    h.run(1, open_in(slot(SLOT1)), 2, ok().session_out(SA));
    let x = h.run(3, create(SA), 4, ok().result(0, H1));
    let e = h.settle(4);
    assert_eq!(
        created(&e, x, 0),
        None,
        "an unknown earlier call could affect it"
    );
    for frontier in [5, 6, 7] {
        h.settle(frontier);
    }
    let y = h.run(8, create(SA), 9, ok().result(0, H2));
    let e = h.settle(9);
    assert_eq!(
        created(&e, y, 0),
        None,
        "empty prefixes/timeouts mint no proof"
    );
    let p = h.project();
    assert!(p.objects.is_empty());
    assert!(p.gap(ObjectGap::BootstrapUnproven) >= 2);

    h.rebootstrap(0, 10);
    h.run(11, open_in(slot(SLOT1)), 12, ok().session_out(SB));
    let z = h.run(13, create(SB), 14, ok().result(0, H3));
    let pre = h.run(15, get_size(SB, H4), 16, ok());
    let e = h.settle(16);
    assert!(
        created(&e, z, 0).is_some(),
        "constructed bootstrap permits settlement"
    );
    let preexisting = sole(first_observed(&e, pre));
    assert_eq!(view(&h.project(), preexisting).birth, Birth::Unknown);
}

#[test]
fn s2s3_reference_bootstrap_and_unsealed_output_represented_old_call_still_affects() {
    let mut h = Hist::unqualified();
    h.run(1, open_in(slot(SLOT1)), 2, ok().session_out(SA));
    h.run(3, open_in(slot(SLOT1)), 4, ok().session_out(SB));
    h.settle(4);
    // A call already in progress at the bootstrap boundary is represented.
    let old = h.begin(5, destroy(SB, H1));
    h.rebootstrap(0, 6);
    let x = h.run(7, create(SA), 8, ok().result(0, H1));
    h.done(old, 9, ok());
    let e = h.settle(9);
    assert_eq!(
        created(&e, x, 0),
        None,
        "the represented old destroy overlaps"
    );
    assert_eq!(unresolved(&e, x), Some(ObjectGap::OverlapUncertain));
}

#[test]
fn s2s3_reference_bootstrap_and_unsealed_output_nothing_before_settlement() {
    let mut h = Hist::qualified();
    h.run(1, open_in(slot(SLOT1)), 2, ok().session_out(SA));
    let x = h.begin(3, create(SA));
    let done = h.done(x, 4, ok().result(0, H1));
    assert!(!has_created(&done), "completion stages privately");
    let p = h.project();
    assert!(
        p.objects.is_empty(),
        "no unsettled object ID, birth or metadata"
    );
    assert!(p.sessions.is_empty(), "no unsettled session ID");
    assert_eq!(p.usage.pending_calls, 2);
    let e = h.settle(4);
    assert!(created(&e, x, 0).is_some());
    assert_eq!(
        h.project().usage.pending_calls,
        0,
        "settled tickets are pruned"
    );
}

// ---------------------------------------------------------------------------
// metadata_provenance
// ---------------------------------------------------------------------------

#[test]
fn s2s3_metadata_provenance_requested_and_established_are_separate() {
    let mut h = Hist::qualified();
    h.run(1, open_in(slot(SLOT1)), 2, ok().session_out(SA));
    let req = attrs(&[
        scalar(CKA_CLASS, 4),
        scalar(CKA_KEY_TYPE, 0x1f),
        scalar(CKA_VALUE_LEN, 32),
        scalar(CKA_TOKEN, 0),
    ]);
    let x = h.run(
        3,
        call("C_GenerateKey").on(SA).request(0, req),
        4,
        ok().result(0, H1),
    );
    let partial = attrs(&[
        scalar(CKA_CLASS, 4),
        AttrObservation::unavailable(CKA_KEY_TYPE),
        AttrObservation::size_only(CKA_VALUE_LEN),
    ]);
    h.run(
        5,
        get_attrs(SA, H1),
        6,
        rv(CkRv::ATTRIBUTE_SENSITIVE).attrs(partial),
    );
    let e = h.settle(6);
    let id = created(&e, x, 0).unwrap();
    let p = h.project();
    let v = view(&p, id);
    assert_eq!(
        v.requested.field(SafeAttributeKind::KeyType),
        scalar_field(0x1f)
    );
    assert_eq!(
        v.established.field(SafeAttributeKind::Class),
        scalar_field(4)
    );
    // R2 new-site: the complete creation template promotes type and
    // size at success; the later unavailable/size-only query neither
    // erases them nor needs to re-establish them.
    assert_eq!(
        v.established.field(SafeAttributeKind::KeyType),
        scalar_field(0x1f)
    );
    assert_eq!(
        v.established.field(SafeAttributeKind::ValueLen),
        scalar_field(32)
    );
    assert_eq!(
        v.established.field(SafeAttributeKind::Token),
        FieldState::Unknown
    );
    assert_eq!(
        v.queries[1],
        QueryStatus::Unavailable,
        "KeyType query recorded"
    );
    assert_eq!(
        v.queries[3],
        QueryStatus::SizeOnly,
        "ValueLen query recorded"
    );
    // R2 new-site: the promoted complete triple already labels; the
    // partial query adds nothing.
    assert_eq!(v.label, Some(KeyLabel::Aes { value_len: 32 }));

    // Retry is a new call; it establishes the remaining fields.
    let retry = attrs(&[scalar(CKA_KEY_TYPE, 0x1f), scalar(CKA_VALUE_LEN, 32)]);
    h.run(7, get_attrs(SA, H1), 8, ok().attrs(retry));
    // Unavailable alone does not erase intact previous evidence.
    h.run(
        9,
        get_attrs(SA, H1),
        10,
        ok().attrs(attrs(&[AttrObservation::unavailable(CKA_CLASS)])),
    );
    h.settle(10);
    let p = h.project();
    let v = view(&p, id);
    assert_eq!(
        v.established.field(SafeAttributeKind::Class),
        scalar_field(4)
    );
    assert_eq!(v.queries[0], QueryStatus::Unavailable);
    assert_eq!(v.label, Some(KeyLabel::Aes { value_len: 32 }));

    // Conflict, not last-writer-wins.
    h.run(
        11,
        get_attrs(SA, H1),
        12,
        ok().attrs(attrs(&[scalar(CKA_CLASS, 3)])),
    );
    h.settle(12);
    let p = h.project();
    let v = view(&p, id);
    assert_eq!(
        v.established.field(SafeAttributeKind::Class),
        FieldState::Conflict(Some(FieldValue::Scalar(4))),
        "the earlier value's provenance is retained as history"
    );
    assert_eq!(
        v.label, None,
        "class conflict invalidates the combined label"
    );
}

#[test]
fn s2s3_metadata_provenance_set_attribute_invalidates_current_claims() {
    let mut h = Hist::qualified();
    h.run(1, open_in(slot(SLOT1)), 2, ok().session_out(SA));
    let x = h.run(
        3,
        call("C_GenerateKeyPair").on(SA),
        4,
        ok().result(0, H1).result(1, H2),
    );
    let rsa = attrs(&[
        scalar(CKA_CLASS, 2),
        scalar(CKA_KEY_TYPE, 0),
        scalar(CKA_MODULUS_BITS, 2048),
    ]);
    h.run(5, get_attrs(SA, H1), 6, ok().attrs(rsa));
    h.run(
        7,
        call("C_SetAttributeValue").on(SA).input(0, H1),
        8,
        rv(CkRv::FUNCTION_FAILED),
    );
    let e = h.settle(8);
    let id = created(&e, x, 0).unwrap();
    assert_eq!(
        view(&h.project(), id).label,
        Some(KeyLabel::Rsa { modulus_bits: 2048 })
    );
    h.run(9, call("C_SetAttributeValue").on(SA).input(0, H1), 10, ok());
    h.settle(10);
    let p = h.project();
    let v = view(&p, id);
    assert_eq!(
        v.established.field(SafeAttributeKind::ModulusBits),
        FieldState::Invalidated(Some(FieldValue::Scalar(2048))),
        "history retained, current claim invalidated"
    );
    assert_eq!(v.label, None);
    assert_eq!(v.lifetime, Lifetime::Live);
}

#[test]
fn s2s3_metadata_provenance_curve_and_type_labels() {
    let mut h = Hist::qualified();
    h.run(1, open_in(slot(SLOT1)), 2, ok().session_out(SA));
    let x = h.run(
        3,
        call("C_GenerateKeyPair").on(SA),
        4,
        ok().result(0, H1).result(1, H2),
    );
    let curve = AttrObservation::curve(CKA_EC_PARAMS, &SECP256R1, LinuxLayout::Lp64);
    h.run(5, get_attrs(SA, H1), 6, ok().attrs(attrs(&[curve])));
    let e = h.settle(6);
    let id = created(&e, x, 0).unwrap();
    let other = created(&e, x, 1).unwrap();
    assert_eq!(
        view(&h.project(), id)
            .established
            .field(SafeAttributeKind::EcParams),
        FieldState::Value(FieldValue::Curve(SafeCurve::Secp256r1))
    );
    assert_eq!(
        view(&h.project(), id).label,
        None,
        "curve without key type: no label"
    );
    h.run(
        7,
        get_attrs(SA, H1),
        8,
        ok().attrs(attrs(&[scalar(CKA_KEY_TYPE, 3)])),
    );
    h.settle(8);
    assert_eq!(
        view(&h.project(), id).label,
        Some(KeyLabel::Ec {
            curve: SafeCurve::Secp256r1
        })
    );
    // Mismatched type: an AES key type with a curve yields no label.
    let mismatched = attrs(&[
        scalar(CKA_KEY_TYPE, 0x1f),
        AttrObservation::curve(CKA_EC_PARAMS, &SECP256R1, LinuxLayout::Lp64),
    ]);
    h.run(9, get_attrs(SA, H2), 10, ok().attrs(mismatched));
    h.settle(10);
    assert_eq!(view(&h.project(), other).label, None);
}

/// A private key inherits the size of its pair's public key when both
/// handles come from one successful `C_GenerateKeyPair` return: the
/// private view labels `rsa_2048` although its own modulus query was
/// refused. No new read: the public key's established size is reused.
#[test]
fn s2s3_pair_mate_private_key_inherits_public_size() {
    let mut h = Hist::qualified();
    h.run(1, open_in(slot(SLOT1)), 2, ok().session_out(SA));
    let x = h.run(
        3,
        call("C_GenerateKeyPair").on(SA),
        4,
        ok().result(0, H1).result(1, H2),
    );
    let public = attrs(&[
        scalar(CKA_CLASS, 2),
        scalar(CKA_KEY_TYPE, 0),
        scalar(CKA_MODULUS_BITS, 2048),
    ]);
    h.run(5, get_attrs(SA, H1), 6, ok().attrs(public));
    // The provider refuses CKA_MODULUS_BITS on the private key: it is
    // not an RSA private-key attribute (CKR_ATTRIBUTE_TYPE_INVALID).
    let private = attrs(&[
        scalar(CKA_CLASS, 3),
        scalar(CKA_KEY_TYPE, 0),
        AttrObservation::unavailable(CKA_MODULUS_BITS),
    ]);
    h.run(7, get_attrs(SA, H2), 8, ok().attrs(private));
    let e = h.settle(8);
    created(&e, x, 0).expect("the public mate is created");
    let private_id = created(&e, x, 1).expect("the private mate is created");
    assert_eq!(
        view(&h.project(), private_id).label,
        Some(KeyLabel::Rsa { modulus_bits: 2048 })
    );
}

/// F16 residual (review item 6): pair inheritance stays RSA-only. A
/// generate-pair ML-DSA private key without its own parameter set
/// gets no label even though its public mate established ML-DSA-65:
/// the mate's parameter set never crosses the pair boundary.
#[test]
fn s2s3_pqc_pair_mate_private_key_inherits_no_label() {
    let mut h = Hist::qualified();
    h.run(1, open_in(slot(SLOT1)), 2, ok().session_out(SA));
    let x = h.run(
        3,
        call("C_GenerateKeyPair").on(SA),
        4,
        ok().result(0, H1).result(1, H2),
    );
    let public = attrs(&[
        scalar(CKA_CLASS, 2),
        scalar(CKA_KEY_TYPE, 0x4a),
        scalar(CKA_PARAMETER_SET, 2),
    ]);
    h.run(5, get_attrs(SA, H1), 6, ok().attrs(public));
    let private = attrs(&[
        scalar(CKA_CLASS, 3),
        scalar(CKA_KEY_TYPE, 0x4a),
        AttrObservation::unavailable(CKA_PARAMETER_SET),
    ]);
    h.run(7, get_attrs(SA, H2), 8, ok().attrs(private));
    let e = h.settle(8);
    let public_id = created(&e, x, 0).expect("the public mate is created");
    let private_id = created(&e, x, 1).expect("the private mate is created");
    assert_eq!(
        view(&h.project(), public_id).label,
        Some(KeyLabel::Pqc(PqcCode::MlDsa65)),
        "the mate's own read labels it"
    );
    assert_eq!(
        view(&h.project(), private_id).label,
        None,
        "the private mate inherits no PQC label"
    );
}

/// An unpaired private key never inherits a size: without a pair mate
/// from the same successful return, the view stays unlabeled.
#[test]
fn s2s3_unpaired_private_key_stays_unlabeled() {
    let mut h = Hist::qualified();
    h.run(1, open_in(slot(SLOT1)), 2, ok().session_out(SA));
    let x = h.run(3, create(SA), 4, ok().result(0, H1));
    let private = attrs(&[
        scalar(CKA_CLASS, 3),
        scalar(CKA_KEY_TYPE, 0),
        AttrObservation::unavailable(CKA_MODULUS_BITS),
    ]);
    h.run(5, get_attrs(SA, H1), 6, ok().attrs(private));
    let e = h.settle(6);
    let id = created(&e, x, 0).expect("the created view exists");
    assert_eq!(view(&h.project(), id).label, None);
}

/// A failed `C_GenerateKeyPair` mints no pair: the handles never bind
/// mate views, so a later private-key view on one stays unlabeled.
#[test]
fn s2s3_failed_key_pair_creates_no_inheritable_mate() {
    let mut h = Hist::qualified();
    h.run(1, open_in(slot(SLOT1)), 2, ok().session_out(SA));
    let x = h.run(
        3,
        call("C_GenerateKeyPair").on(SA),
        4,
        rv(CkRv::FUNCTION_FAILED).result(0, H1).result(1, H2),
    );
    let g = h.run(
        5,
        get_attrs(SA, H2),
        6,
        ok().attrs(attrs(&[
            scalar(CKA_CLASS, 3),
            scalar(CKA_KEY_TYPE, 0),
            AttrObservation::unavailable(CKA_MODULUS_BITS),
        ])),
    );
    let e = h.settle(6);
    assert_eq!(created(&e, x, 0), None);
    assert_eq!(created(&e, x, 1), None);
    assert!(!has_created(&e), "a failed creation mints no view");
    let id = sole(first_observed(&e, g));
    assert_eq!(view(&h.project(), id).label, None);
}

#[test]
fn s2s3_metadata_provenance_classifiers_reject_unsupported_values() {
    let l = LinuxLayout::Lp64;
    let i = LinuxLayout::Ilp32;
    assert_eq!(
        AttrObservation::scalar(CKA_CLASS, 8, 4, l).status(),
        QueryStatus::Established
    );
    assert_eq!(
        AttrObservation::scalar(CKA_CLASS, 4, 4, i).status(),
        QueryStatus::Established
    );
    assert_eq!(
        AttrObservation::scalar(CKA_CLASS, 4, 4, l).status(),
        QueryStatus::Malformed
    );
    assert_eq!(
        AttrObservation::scalar(CKA_CLASS, 8, 0x8000_0000, l).status(),
        QueryStatus::Unsupported
    );
    assert_eq!(
        AttrObservation::scalar(CKA_CLASS, 8, 4 | (1 << 32), l).status(),
        QueryStatus::Unsupported
    );
    assert_eq!(
        AttrObservation::scalar(CKA_CLASS | (1 << 32), 8, 4, l).status(),
        QueryStatus::Excluded
    );
    assert_eq!(
        AttrObservation::scalar(CKA_ID, 8, 4, l).status(),
        QueryStatus::Excluded
    );
    assert_eq!(
        AttrObservation::scalar(CKA_TOKEN, 1, 2, l).status(),
        QueryStatus::Unsupported
    );
    assert_eq!(
        AttrObservation::scalar(CKA_EC_PARAMS, 8, 1, l).status(),
        QueryStatus::Malformed
    );
    let mut altered = SECP256R1;
    altered[9] = 0x08;
    assert_eq!(
        AttrObservation::curve(CKA_EC_PARAMS, &altered, l).status(),
        QueryStatus::Unsupported
    );
    assert_eq!(
        AttrObservation::curve(CKA_EC_PARAMS, &SECP256R1[..9], l).status(),
        QueryStatus::Malformed
    );
    // Unsupported results establish nothing on a view.
    let mut h = Hist::qualified();
    h.run(1, open_in(slot(SLOT1)), 2, ok().session_out(SA));
    let seen = h.run(
        3,
        get_attrs(SA, H1),
        4,
        ok().attrs(attrs(&[
            AttrObservation::scalar(CKA_CLASS, 8, 0x8000_0000, l),
            AttrObservation::scalar(CKA_ID, 8, 4, l),
        ])),
    );
    let e = h.settle(4);
    let v = view(&h.project(), sole(first_observed(&e, seen))).clone();
    assert_eq!(
        v.established.field(SafeAttributeKind::Class),
        FieldState::Unknown
    );
    assert_eq!(v.queries[0], QueryStatus::Unsupported);
}

// ---------------------------------------------------------------------------
// bounded_state_and_redaction
// ---------------------------------------------------------------------------

#[test]
fn s2s3_bounded_state_and_redaction_policy_limits() {
    let l = ObjectLimits::policy();
    assert_eq!(l.live_sessions_per_instance, 1_024);
    assert_eq!(l.views_per_instance, 4_096);
    assert_eq!(l.instances, 4_096);
    assert_eq!(l.session_records, 16_384);
    assert_eq!(l.object_records, 65_536);
    assert_eq!(l.pending_calls, 4_096);
    assert_eq!(MAX_ACCESS_RELATIONS, 32, "v3 relation ceiling preserved");
}

#[test]
fn s2s3_bounded_state_and_redaction_one_session_relation_invariant() {
    let mut h = Hist::qualified();
    h.run(1, open_in(slot(SLOT1)), 2, ok().session_out(SA));
    h.run(3, open_in(slot(SLOT1)), 4, ok().session_out(SB));
    h.run(5, create(SA), 6, ok().result(0, H1));
    h.run(7, get_size(SB, H1), 8, ok());
    h.run(9, get_size(SA, H1), 10, ok());
    h.run(11, call("C_FindObjects").on(SB), 12, ok().found(&[H1, H2]));
    h.run(13, destroy(SB, H2), 14, ok());
    h.settle(14);
    let p = h.project();
    assert_eq!(p.objects.len(), 3, "equal handles stay per-session views");
    for v in &p.objects {
        let expected = usize::from(v.lifetime == Lifetime::Live);
        assert_eq!(
            v.accessing_sessions, expected,
            "relations are counted from live bindings: one proven session, none once ended"
        );
        assert!(v.accessing_sessions <= MAX_ACCESS_RELATIONS);
    }
    assert!(p.objects.iter().any(|v| v.accessing_sessions == 0));
}

fn small_limits() -> ObjectLimits {
    ObjectLimits {
        live_sessions_per_instance: 2,
        views_per_instance: 3,
        instances: 2,
        session_records: 3,
        object_records: 4,
        pending_calls: 8,
        ..ObjectLimits::policy()
    }
}

#[test]
fn s2s3_bounded_state_and_redaction_live_sessions_n_and_n_plus_one() {
    let mut h = Hist::with_limits(small_limits());
    let a = h.run(1, open_in(slot(SLOT1)), 2, ok().session_out(SA));
    let b = h.run(3, open_in(slot(SLOT1)), 4, ok().session_out(SB));
    let c = h.run(5, open_in(slot(SLOT1)), 6, ok().session_out(SC));
    let x = h.run(7, create(SC), 8, ok().result(0, H1));
    let e = h.settle(8);
    assert!(
        opened(&e, a).is_some() && opened(&e, b).is_some(),
        "N sessions admitted"
    );
    assert_eq!(opened(&e, c), None, "N+1 live session refused");
    assert_eq!(
        created(&e, x, 0),
        None,
        "calls on a refused session cannot join"
    );
    assert!(h.project().gap(ObjectGap::SessionCapacity) >= 1);
    // Closing one releases live occupancy; records stay counted.
    h.run(9, close(SA), 10, ok());
    let d = h.run(11, open_in(slot(SLOT1)), 12, ok().session_out(SD));
    let e = h.settle(12);
    assert!(
        opened(&e, d).is_some(),
        "third record fits the record budget"
    );
    let d_id = opened(&e, d).unwrap();
    // Ended, settled, unreferenced records are pruned under record pressure
    // (the caps bound occupancy, not lifetime); IDs are never reused.
    h.run(13, close(SB), 14, ok());
    let f = h.run(15, open_in(slot(SLOT1)), 16, ok().session_out(SA));
    let e = h.settle(16);
    let fresh = opened(&e, f).expect("a pruned ended record releases the budget");
    assert!(fresh > d_id, "session IDs are never reused after pruning");
    assert!(h.project().usage.session_records <= 3);
    assert!(h.project().usage.pruned_sessions >= 1);
    // With every record live, capture-wide N+1 is still refused.
    let other = h.add_domain(ObjectDomain::reference(1, 1, 1, 2, 1), true);
    h.run_in(other, 1, open_in(slot(SLOT1)), 2, ok().session_out(SB));
    let g = h.run_in(other, 3, open_in(slot(SLOT1)), 4, ok().session_out(SC));
    let e = h.settle_in(other, 4);
    assert_eq!(
        opened(&e, g),
        None,
        "capture-wide session records at N=3 refuse N+1"
    );
    assert_eq!(h.project().usage.session_records, 3);
}

#[test]
fn s2s3_bounded_state_and_redaction_object_views_and_records() {
    let mut h = Hist::with_limits(small_limits());
    h.run(1, open_in(slot(SLOT1)), 2, ok().session_out(SA));
    let made: Vec<CallToken> = [H1, H2, H3, H4]
        .iter()
        .enumerate()
        .map(|(i, raw)| {
            let b = 3 + 2 * i as u64;
            h.run(b, create(SA), b + 1, ok().result(0, *raw))
        })
        .collect();
    let e = h.settle(10);
    let ids: Vec<Option<ObjectId>> = made.iter().map(|t| created(&e, *t, 0)).collect();
    assert!(ids[..3].iter().all(Option::is_some), "N views per instance");
    assert_eq!(ids[3], None, "N+1 view refused, not evicted");
    assert_eq!(h.project().gap(ObjectGap::ObjectCapacity), 1);
    assert_eq!(h.project().objects.len(), 3);

    // A second instance shares the capture-wide record budget (4).
    let other = h.add_domain(ObjectDomain::reference(1, 1, 1, 2, 1), true);
    h.run_in(other, 1, open_in(slot(SLOT1)), 2, ok().session_out(SA));
    let x = h.run_in(other, 3, create(SA), 4, ok().result(0, H5));
    let y = h.run_in(other, 5, create(SA), 6, ok().result(0, H6));
    let e = h.settle_in(other, 6);
    assert!(created(&e, x, 0).is_some());
    assert_eq!(created(&e, y, 0), None, "capture-wide N+1 refused");
    assert_eq!(h.project().usage.object_records, 4);
    // Positive history survived every refusal.
    let p = h.project();
    for id in ids[..3].iter().flatten() {
        assert_eq!(view(&p, *id).lifetime, Lifetime::Live);
    }
}

#[test]
fn s2s3_bounded_state_and_redaction_instances_and_ids() {
    let mut h = Hist::with_limits(small_limits());
    let second = h.add_domain(ObjectDomain::reference(1, 1, 1, 2, 1), true);
    let third = h.add_domain(ObjectDomain::reference(1, 1, 1, 3, 1), true);
    assert!(h.try_begin_in(0, 1, get_size(SA, H1)).is_ok());
    assert!(h.try_begin_in(second, 1, get_size(SA, H1)).is_ok());
    assert_eq!(
        h.try_begin_in(third, 1, get_size(SA, H1)),
        Err(ObjectGap::UnknownDomain),
        "an unregistered (refused) domain admits no fact"
    );
    assert!(h.project().gap(ObjectGap::InstanceCapacity) >= 1);
    assert_eq!(h.project().usage.domains, 2);

    let limits = ObjectLimits {
        max_object_id: 2,
        max_call_token: 4,
        ..ObjectLimits::policy()
    };
    let mut h = Hist::with_limits(limits);
    let a = h.run(1, create(SA), 2, ok().result(0, H1));
    let b = h.run(3, create(SA), 4, ok().result(0, H2));
    let c = h.run(5, create(SA), 6, ok().result(0, H3));
    let e = h.settle(6);
    assert!(created(&e, a, 0).is_some() && created(&e, b, 0).is_some());
    assert_eq!(
        created(&e, c, 0),
        None,
        "object ID exhaustion refuses, never wraps"
    );
    assert!(h.project().gap(ObjectGap::IdExhausted) >= 1);
    assert!(h.try_begin_in(0, 7, get_size(SA, H1)).is_ok());
    assert_eq!(
        h.try_begin_in(0, 9, get_size(SA, H1)),
        Err(ObjectGap::IdExhausted),
        "call tokens are checked and never recycled"
    );
}

#[test]
fn s2s3_bounded_state_and_redaction_cut_exhaustion() {
    let mut h = Hist::qualified();
    let x = h.run(1, create(SA), 2, ok().result(0, H1));
    let top = CompleteInputPrefix::reference(
        base_domain(),
        RefCut::reference(u64::MAX),
        &[],
        Some(RefCut::reference(0)),
    );
    let effects = h.model.settle(top, &mut h.ledger);
    let id = created(&effects, x, 0).expect("published before exhaustion");
    assert_eq!(
        h.try_begin_in(0, u64::MAX, get_size(SA, H1)),
        Err(ObjectGap::ClosedFrontier),
        "no cut follows the maximum frontier"
    );
    assert_eq!(
        view(&h.project(), id).attribution,
        Attribution::Downgraded(ObjectGap::ClosedFrontier),
        "an unrepresentable call costs coverage"
    );
}

fn scale_origin(
    domain: ObjectDomain,
    cut: u64,
    function: &str,
    session: u64,
    input: Option<u64>,
) -> OriginFact {
    OriginFact {
        domain,
        cut: RefCut::reference(cut),
        key: CallKey::reference(cut),
        entry_ns: cut,
        function: fid(function),
        session: HandleInput::Value(sess(session)),
        inputs: [
            input.map_or(HandleInput::Absent, |raw| HandleInput::Value(obj(raw))),
            HandleInput::Absent,
        ],
        requested: [None, None],
        entry_mechanism: MechanismEvidence::NotCaptured,
        scope: SlotScope::Unknown,
        entry_output: OutputEvidence::NotCaptured,
        // Conservative reference default: the fact's own cut as the
        // thread, so begin/end never match and nesting stays
        // unprovable (today's behavior).
        thread: cut,
    }
}

fn scale_created(cut: u64, raw: u64) -> CompletedFact {
    CompletedFact {
        cut: RefCut::reference(cut),
        end_ns: cut,
        rv: CkRv::OK.0,
        return_mechanism: MechanismEvidence::NotCaptured,
        results: [ResultSlot::Handle(obj(raw)), ResultSlot::NotCaptured],
        session_out: HandleInput::Absent,
        found: FindResult::NotCaptured,
        attributes: None,
        thread: cut,
    }
}

fn count_created(effects: &ObjectEffects) -> usize {
    effects
        .effects
        .iter()
        .filter(|e| matches!(e, ObjectEffect::Created { .. }))
        .count()
}

#[test]
fn s2s3_bounded_state_and_redaction_policy_scale_n_and_n_plus_one() {
    // Policy-scale bounds: 4,096 views per instance across 16 instances
    // reach the capture-wide 65,536 object records; then N+1 per instance,
    // capture-wide and for the 4,096-call pending budget.
    let mut model = ObjectSemantics::new();
    let mut ledger = StagingLedger::new();
    let rss_before = crate::discovery::inventory_workload::rss_bytes();
    let mut created_total = 0usize;
    let mut last_cut = BTreeMap::new();
    for instance in 0..16u64 {
        let domain = ObjectDomain::reference(1, 1, 1, 100 + instance, 1);
        model.register_domain(domain).unwrap();
        let mut cut = 0u64;
        let mut bootstrap = Some(RefCut::reference(0));
        let mut raw = 0u64;
        for session in 0..4u64 {
            for _ in 0..1_024 {
                raw += 1;
                cut += 1;
                let token = model
                    .begin(
                        scale_origin(domain, cut, "C_CreateObject", 0x6600 + session, None),
                        &mut ledger,
                    )
                    .expect("within pending budget");
                cut += 1;
                model.complete(token, scale_created(cut, 0x9000_0000 + raw), &mut ledger);
                if raw.is_multiple_of(64) {
                    let prefix = CompleteInputPrefix::reference(
                        domain,
                        RefCut::reference(cut),
                        &[],
                        bootstrap.take(),
                    );
                    created_total += count_created(&model.settle(prefix, &mut ledger));
                }
            }
        }
        last_cut.insert(instance, cut);
        let usage = model.project().usage;
        assert_eq!(usage.pending_calls, 0);
        assert_eq!(usage.object_records, ((instance + 1) * 4_096) as usize);
    }
    assert_eq!(created_total, 65_536, "N capture-wide object records");
    let usage = model.project().usage;
    assert_eq!(usage.object_records, 65_536);
    assert_eq!(usage.live_sessions, 64);
    let rss_full = crate::discovery::inventory_workload::rss_bytes();

    // Per-instance N+1 (instance 0 already holds 4,096 views).
    let domain = ObjectDomain::reference(1, 1, 1, 100, 1);
    let cut = last_cut[&0];
    let token = model
        .begin(
            scale_origin(domain, cut + 1, "C_CreateObject", 0x6600, None),
            &mut ledger,
        )
        .unwrap();
    model.complete(token, scale_created(cut + 2, 0x9100_0001), &mut ledger);
    let effects = model.settle(
        CompleteInputPrefix::reference(domain, RefCut::reference(cut + 2), &[], None),
        &mut ledger,
    );
    assert_eq!(count_created(&effects), 0, "per-instance N+1 refused");

    // Capture-wide N+1 in a fresh instance.
    let domain = ObjectDomain::reference(1, 1, 1, 999, 1);
    model.register_domain(domain).unwrap();
    let token = model
        .begin(
            scale_origin(domain, 1, "C_CreateObject", 0x6600, None),
            &mut ledger,
        )
        .unwrap();
    model.complete(token, scale_created(2, 0x9999_0001), &mut ledger);
    let effects = model.settle(
        CompleteInputPrefix::reference(
            domain,
            RefCut::reference(2),
            &[],
            Some(RefCut::reference(0)),
        ),
        &mut ledger,
    );
    assert_eq!(count_created(&effects), 0, "capture-wide N+1 refused");
    assert_eq!(model.project().usage.object_records, 65_536);
    assert!(model.project().gap(ObjectGap::ObjectCapacity) >= 2);

    // Pending N/N+1 at policy scale.
    let domain = ObjectDomain::reference(1, 1, 1, 998, 1);
    model.register_domain(domain).unwrap();
    for cut in 1..=4_096u64 {
        model
            .begin(
                scale_origin(domain, cut, "C_GetObjectSize", 0x6600, Some(0x9000_0001)),
                &mut ledger,
            )
            .expect("N pending");
    }
    assert_eq!(model.project().usage.pending_calls, 4_096);
    assert_eq!(
        model.begin(
            scale_origin(domain, 4_097, "C_GetObjectSize", 0x6600, Some(0x9000_0001)),
            &mut ledger
        ),
        Err(ObjectGap::PendingCapacity)
    );
    let rss_after = crate::discovery::inventory_workload::rss_bytes();
    let estimate = model.state_estimate();
    eprintln!(
        "s2s3 policy-scale state: measured RSS delta {} bytes after 65,536 records \
         ({} bytes after +4,096 pending); estimated occupied {} bytes \
         (object records {}, session records {}, bindings {}, pending {}); \
         the estimate is size_of*len, not allocator evidence",
        rss_full.saturating_sub(rss_before),
        rss_after.saturating_sub(rss_before),
        estimate.occupied_bytes,
        estimate.object_records,
        estimate.session_records,
        estimate.live_bindings,
        estimate.pending_calls,
    );
}

/// Every textual form that would reveal one private word.
fn leaked_forms(word: u64) -> Vec<String> {
    vec![
        format!("{word}"),
        format!("{word:x}"),
        format!("{word:X}"),
        format!("{word:#x}"),
    ]
}

fn assert_no_leak(text: &str, words: &[u64]) {
    for word in words {
        for form in leaked_forms(*word) {
            assert!(
                !text.contains(&form),
                "private word leaked into formatted output"
            );
        }
    }
}

#[test]
fn s2s3_bounded_state_and_redaction_sentinel_canaries() {
    let private = [
        SA,
        SB,
        H1,
        H2,
        PHKEY_SENTINEL,
        0xC0FF_EE01,
        0xC0FF_EE02,
        0xC0FF_EE03,
    ];
    let domain = ObjectDomain::reference(0xC0FF_EE01, 0xC0FF_EE02, 0xC0FF_EE03, 1, 1);
    let mut h = Hist::qualified();
    let dom = h.add_domain(domain, true);
    h.run_in(
        dom,
        1,
        open_in(SlotScope::reference_known(0xC0FF_EE02, 7)),
        2,
        ok().session_out(SA),
    );
    h.run_in(dom, 3, create(SA), 4, ok().result(0, H1));
    h.run_in(
        dom,
        5,
        call("C_DeriveKey")
            .on(SA)
            .input(0, H1)
            .mech(MechanismEvidence::Value(SSL3_KEY_MATERIAL)),
        6,
        ok().result(0, PHKEY_SENTINEL),
    );
    h.run_in(
        dom,
        7,
        call("C_GenerateKeyPair").on(SA),
        8,
        ok().result(0, H2).result(1, H2),
    );
    h.run_in(
        dom,
        9,
        get_size(SB, H2),
        10,
        rv(CkRv::SESSION_HANDLE_INVALID),
    );
    let dup = h.try_begin_in(dom, 9, get_size(SB, H2));
    let mut text = String::new();
    text.push_str(&format!("{dup:?}"));
    let effects = h.settle_in(dom, 10);
    let invalidated = h.model.invalidate(
        AffectedScope::Session(domain, sess(SA)),
        ObjectGap::Loss,
        &mut h.ledger,
    );
    let projection = h.project();
    let origin = h.origin(dom, 11, &get_size(SA, H1).input(1, H2));
    let fact = CompletedFact {
        cut: RefCut::reference(12),
        end_ns: 1,
        rv: 0,
        return_mechanism: MechanismEvidence::NotCaptured,
        results: [
            ResultSlot::Handle(obj(H1)),
            ResultSlot::Handle(obj(PHKEY_SENTINEL)),
        ],
        session_out: HandleInput::Value(sess(SB)),
        found: FindResult::handles(&[obj(H1), obj(H2)]),
        attributes: None,
        thread: 12,
    };
    for form in [
        format!("{effects:?}"),
        format!("{effects:#?}"),
        format!("{invalidated:?}"),
        format!("{projection:?}"),
        format!("{projection:#?}"),
        format!("{projection:x?}"),
        format!("{:?}", h.model),
        format!("{:#?}", h.model),
        format!("{origin:?}"),
        format!("{fact:?}"),
        format!("{:?}", AffectedScope::Session(domain, sess(SB))),
        format!(
            "{:?}",
            CompleteInputPrefix::reference(
                domain,
                RefCut::reference(0xC0FF_EE03),
                &[CallKey::reference(0xC0FF_EE03)],
                None
            )
        ),
    ] {
        text.push_str(&form);
    }
    assert_no_leak(&text, &private);
    assert!(text.contains("object#"), "public IDs remain visible");
}

// ---------------------------------------------------------------------------
// Review regressions (Task 2 review round 1). Each trace is the reviewer's.
// ---------------------------------------------------------------------------

/// C1: a proof void must reject snapshots whose begin was already applied.
#[test]
fn s2s3_lifecycle_loss_and_prefix_contradiction_void_rejects_applied_snapshots() {
    let mut h = Hist::qualified();
    h.run(1, open_in(slot(SLOT1)), 2, ok().session_out(SA));
    let c1 = h.begin(3, call("C_FindObjects").on(SB));
    let c0 = h.begin(4, create(SA));
    h.done(c1, 5, ok().found(&[H1]));
    h.settle(5);
    h.model.invalidate(
        AffectedScope::Session(base_domain(), sess(SA)),
        ObjectGap::Loss,
        &mut h.ledger,
    );
    h.run(6, close(SB), 7, ok());
    h.done(c0, 8, ok().result(0, H2));
    let e8 = h.settle(8);
    assert!(
        first_observed(&e8, c1).is_empty(),
        "a snapshot taken before the void cannot publish"
    );
    let p = h.project();
    assert!(p.objects.is_empty());
    assert!(p.sessions.iter().all(|s| s.state != SessionState::Live));
    h.rebootstrap(0, 9);
    let g = h.run(10, get_size(SB, H1), 11, ok());
    let e11 = h.settle(11);
    let v = sole(first_observed(&e11, g));
    let p = h.project();
    assert_eq!(p.objects.len(), 1, "no view survives from the voided era");
    assert_eq!(view(&p, v).references, 1);
    assert_eq!(
        p.session(view(&p, v).session).unwrap().origin,
        SessionOrigin::FirstObserved
    );
}

/// C2: boundary calls on an unknown/unreadable session widen uncertainty.
fn unknown_session_boundary(boundary: Call, done: Done) -> Lifetime {
    let mut h = Hist::qualified();
    h.run(1, open_in(slot(SLOT1)), 2, ok().session_out(SA));
    let seen = h.run(3, get_size(SA, H1), 4, ok());
    h.run(5, boundary, 6, done);
    let e = h.settle(6);
    let id = sole(first_observed(&e, seen));
    view(&h.project(), id).lifetime
}

#[test]
fn s2s3_destroy_other_session_scope_unknown_session_boundaries_widen() {
    let unreadable = |c: Call| {
        let mut c = c;
        c.session = HandleInput::Unreadable;
        c
    };
    for (label, boundary, done) in [
        (
            "destroy GENERAL_ERROR",
            destroy(SB, H1),
            rv(CkRv::GENERAL_ERROR),
        ),
        (
            "destroy DEVICE_REMOVED",
            destroy(SB, H1),
            rv(CkRv::DEVICE_REMOVED),
        ),
        ("destroy PENDING", destroy(SB, H1), rv(CkRv::PENDING)),
        ("close GENERAL_ERROR", close(SB), rv(CkRv::GENERAL_ERROR)),
        ("close DEVICE_REMOVED", close(SB), rv(CkRv::DEVICE_REMOVED)),
        ("logout PENDING", call("C_Logout").on(SB), rv(CkRv::PENDING)),
        ("unreadable-session close", unreadable(close(SB)), ok()),
        (
            "unreadable-session destroy",
            unreadable(destroy(SB, H1)),
            ok(),
        ),
    ] {
        assert!(
            matches!(
                unknown_session_boundary(boundary, done),
                Lifetime::Retired(_)
            ),
            "{label}: possibly affected compatible views become uncertain"
        );
    }
    assert_eq!(
        unknown_session_boundary(destroy(SB, H1), rv(CkRv::FUNCTION_FAILED)),
        Lifetime::Live,
        "an ordinary failure stays a no-effect control"
    );
}

/// I1: removal/corruption return values on ordinary calls.
fn i1_case(code: CkRv) -> (ObjectProjection, ObjectId, ObjectId, ObjectId) {
    let mut h = Hist::qualified();
    h.run(1, open_in(slot(SLOT1)), 2, ok().session_out(SA));
    h.run(3, open_in(slot(SLOT1)), 4, ok().session_out(SB));
    h.run(5, open_in(slot(SLOT2)), 6, ok().session_out(SC));
    let a = h.run(7, get_size(SA, H1), 8, ok());
    let b = h.run(9, get_size(SB, H2), 10, ok());
    let c = h.run(11, get_size(SC, H3), 12, ok());
    h.run(13, sign_init(SA, H1), 14, rv(code));
    let e = h.settle(14);
    let ids = (
        sole(first_observed(&e, a)),
        sole(first_observed(&e, b)),
        sole(first_observed(&e, c)),
    );
    (h.project(), ids.0, ids.1, ids.2)
}

#[test]
fn s2s3_lifecycle_loss_and_prefix_contradiction_removal_return_values() {
    for code in [
        CkRv::DEVICE_REMOVED,
        CkRv::TOKEN_NOT_PRESENT,
        CkRv::DEVICE_ERROR,
    ] {
        let (p, a, b, c) = i1_case(code);
        assert_eq!(
            view(&p, a).lifetime,
            Lifetime::Retired(ObjectGap::DeviceLoss)
        );
        assert_eq!(
            view(&p, b).lifetime,
            Lifetime::Retired(ObjectGap::DeviceLoss)
        );
        assert_eq!(view(&p, c).lifetime, Lifetime::Live, "proven other slot");
        assert_eq!(
            p.session(view(&p, a).session).unwrap().state,
            SessionState::Ended(ObjectGap::DeviceLoss)
        );
        assert_eq!(
            p.session(view(&p, c).session).unwrap().state,
            SessionState::Live
        );
    }
    let (p, a, b, c) = i1_case(CkRv::GENERAL_ERROR);
    assert_eq!(
        view(&p, a).lifetime,
        Lifetime::Retired(ObjectGap::AmbiguousOutcome)
    );
    assert_eq!(
        view(&p, b).lifetime,
        Lifetime::Retired(ObjectGap::AmbiguousOutcome)
    );
    assert_eq!(view(&p, c).lifetime, Lifetime::Live);
    let (p, a, _, c) = i1_case(CkRv::CRYPTOKI_NOT_INITIALIZED);
    assert_eq!(
        view(&p, a).attribution,
        Attribution::Downgraded(ObjectGap::UnseenFinalize),
        "an unseen finalize contradicts the domain's proof"
    );
    assert!(matches!(view(&p, c).lifetime, Lifetime::Retired(_)));
}

/// I3: unrepresentable begins void proof; exact duplicates stay no-ops.
#[test]
fn s2s3_stale_origin_and_dependency_fences_unrepresentable_begin_voids_proof() {
    let mut h = Hist::qualified();
    h.run(1, open_in(slot(SLOT1)), 2, ok().session_out(SA));
    let x = h.run(3, create(SA), 4, ok().result(0, H1));
    let id = created(&h.settle(4), x, 0).unwrap();
    let _pending = h.begin(5, get_size(SA, H1));
    assert_eq!(
        h.try_begin_in(0, 5, get_size(SA, H1)),
        Err(ObjectGap::DuplicateCall)
    );
    assert_eq!(
        view(&h.project(), id).attribution,
        Attribution::Valid,
        "an exact duplicate of an admitted key is a no-op"
    );
    let mut colliding = h.origin(0, 5, &get_size(SA, H1));
    colliding.key = CallKey::reference(99);
    assert_eq!(
        h.model.begin(colliding, &mut h.ledger),
        Err(ObjectGap::MalformedFact)
    );
    assert_eq!(
        view(&h.project(), id).attribution,
        Attribution::Downgraded(ObjectGap::MalformedFact)
    );

    let mut h = Hist::qualified();
    h.run(1, open_in(slot(SLOT1)), 2, ok().session_out(SA));
    let x = h.run(3, create(SA), 4, ok().result(0, H1));
    let id = created(&h.settle(4), x, 0).unwrap();
    let mut late = h.origin(0, 2, &get_size(SA, H1));
    late.key = CallKey::reference(77);
    assert_eq!(
        h.model.begin(late, &mut h.ledger),
        Err(ObjectGap::ClosedFrontier)
    );
    let p = h.project();
    assert_eq!(
        view(&p, id).attribution,
        Attribution::Downgraded(ObjectGap::ClosedFrontier)
    );
    assert_eq!(
        view(&p, id).lifetime,
        Lifetime::Retired(ObjectGap::ClosedFrontier)
    );
}

/// I4: a tombstone that cannot be stored ends the session; a cleared
/// tombstone's charge is not refunded before its clearing settles.
#[test]
fn s2s3_bounded_state_and_redaction_tombstone_capacity() {
    let full = ObjectLimits {
        views_per_instance: 1,
        ..ObjectLimits::policy()
    };
    let mut h = Hist::with_limits(full);
    let open = h.run(1, open_in(slot(SLOT1)), 2, ok().session_out(SA));
    h.run(3, create(SA), 4, ok().result(0, H1));
    h.run(
        5,
        call("C_GenerateKeyPair").on(SA),
        6,
        ok().result(0, H3).result(1, H3),
    );
    let e = h.settle(6);
    let session = opened(&e, open).unwrap();
    assert_eq!(
        h.project().session(session).unwrap().state,
        SessionState::Ended(ObjectGap::ObjectCapacity),
        "an unstorable fence ends the affected session"
    );

    let two = ObjectLimits {
        views_per_instance: 2,
        ..ObjectLimits::policy()
    };
    let mut h = Hist::with_limits(two);
    h.run(1, open_in(slot(SLOT1)), 2, ok().session_out(SA));
    h.run(3, create(SA), 4, ok().result(0, H1));
    h.run(
        5,
        call("C_GenerateKeyPair").on(SA),
        6,
        ok().result(0, H3).result(1, H3),
    );
    h.run(7, destroy(SA, H3), 8, ok());
    let found = h.run(9, call("C_FindObjects").on(SA), 10, ok().found(&[H4]));
    let e = h.settle(10);
    assert!(
        first_observed(&e, found).is_empty(),
        "a tombstone cleared in this replay is not refunded before its clearing settles"
    );
    assert_eq!(unresolved(&e, found), Some(ObjectGap::ObjectCapacity));
}

/// I5: an invalid-handle return ends only the argument it names.
#[test]
fn s2s3_destroy_other_session_scope_invalid_handle_names_its_argument() {
    let mut h = Hist::qualified();
    h.run(1, open_in(slot(SLOT1)), 2, ok().session_out(SA));
    let mut k = Vec::new();
    for (b, raw) in [(3, H1), (5, H2), (7, H3), (9, H4), (11, H5), (13, H6)] {
        k.push(h.run(b, call("C_GenerateKey").on(SA), b + 1, ok().result(0, raw)));
    }
    let wrap = |w: u64, key: u64| call("C_WrapKey").on(SA).input(0, w).input(1, key);
    h.run(15, wrap(H1, H2), 16, rv(CkRv::KEY_HANDLE_INVALID));
    h.run(
        17,
        call("C_SetOperationState").on(SA).input(0, H3).input(1, H4),
        18,
        rv(CkRv::KEY_HANDLE_INVALID),
    );
    h.run(19, wrap(H5, H6), 20, rv(CkRv::WRAPPING_KEY_HANDLE_INVALID));
    let e = h.settle(20);
    let p = h.project();
    let life = |i: usize| view(&p, created(&e, k[i], 0).unwrap()).lifetime;
    assert_eq!(
        life(0),
        Lifetime::Live,
        "the valid wrapping key keeps access"
    );
    assert_eq!(life(1), Lifetime::AccessEnded(ObjectGap::InvalidHandle));
    assert_eq!(
        life(2),
        Lifetime::Retired(ObjectGap::InvalidHandle),
        "ambiguous input"
    );
    assert_eq!(
        life(3),
        Lifetime::Retired(ObjectGap::InvalidHandle),
        "ambiguous input"
    );
    assert_eq!(life(4), Lifetime::AccessEnded(ObjectGap::InvalidHandle));
    assert_eq!(life(5), Lifetime::Live);
}

/// M5: session-ID exhaustion refuses, never wraps.
#[test]
fn s2s3_bounded_state_and_redaction_session_id_exhaustion() {
    let limits = ObjectLimits {
        max_session_id: 1,
        ..ObjectLimits::policy()
    };
    let mut h = Hist::with_limits(limits);
    let a = h.run(1, open_in(slot(SLOT1)), 2, ok().session_out(SA));
    let b = h.run(3, open_in(slot(SLOT1)), 4, ok().session_out(SB));
    let e = h.settle(4);
    assert!(opened(&e, a).is_some());
    assert_eq!(opened(&e, b), None);
    assert_eq!(unresolved(&e, b), Some(ObjectGap::IdExhausted));
    assert_eq!(h.project().sessions.len(), 1);
}

/// M6: null-mechanism cancellation from entry evidence; inconsistent
/// entry/return evidence makes no key association.
#[test]
fn s2s3_null_mechanism_init_cancel_entry_evidence_and_inconsistency() {
    let mut h = Hist::qualified();
    h.run(1, open_in(slot(SLOT1)), 2, ok().session_out(SA));
    let entry_only = h.run(3, sign_init(SA, H2).mech(MechanismEvidence::Null), 4, ok());
    let null_then_value = h.run(
        5,
        sign_init(SA, H3).mech(MechanismEvidence::Null),
        6,
        ok().mech(MechanismEvidence::Value(ECDSA)),
    );
    let value_then_null = h.run(
        7,
        sign_init(SA, H4).mech(MechanismEvidence::Value(ECDSA)),
        8,
        ok().mech(MechanismEvidence::Null),
    );
    let e = h.settle(8);
    for t in [entry_only, null_then_value, value_then_null] {
        assert!(first_observed(&e, t).is_empty(), "no key-B association");
    }
    let p = h.project();
    assert!(p.objects.is_empty());
    assert_eq!(p.gap(ObjectGap::NullMechanismCancel), 1);
    assert_eq!(p.gap(ObjectGap::InconsistentMechanism), 2);
}

/// M7: a refused begin is an in-flight fence; a lost terminal outcome with
/// an upper-bound cut releases fences so proof can resume.
#[test]
fn s2s3_stale_origin_and_dependency_fences_refused_begin_blocks_bootstrap() {
    let limits = ObjectLimits {
        pending_calls: 2,
        ..ObjectLimits::policy()
    };
    let mut h = Hist::with_limits(limits);
    h.run(1, open_in(slot(SLOT1)), 2, ok().session_out(SA));
    let c = h.begin(3, create(SA));
    assert_eq!(
        h.try_begin_in(0, 5, get_size(SA, H9)),
        Err(ObjectGap::PendingCapacity)
    );
    h.done(c, 4, ok().result(0, H1));
    h.settle(4);
    h.rebootstrap(0, 6);
    h.settle(6);
    let early = h.run(7, create(SA), 8, ok().result(0, H2));
    let e = h.settle(8);
    assert_eq!(
        created(&e, early, 0),
        None,
        "the refused call may still be running"
    );
    h.model.outcome_lost(
        LostOutcome::Refused(base_domain(), RefCut::reference(9)),
        &mut h.ledger,
    );
    h.rebootstrap(0, 10);
    h.settle(10);
    let later = h.run(11, create(SA), 12, ok().result(0, H3));
    let e = h.settle(12);
    assert!(
        created(&e, later, 0).is_some(),
        "proof resumes above the bound"
    );

    // A begin refused by contradiction is also a real call that may still
    // be running: ClosedFrontier (a new key at or below the frontier).
    let mut late = h.origin(0, 3, &get_size(SA, H9));
    late.key = CallKey::reference(1_003);
    assert_eq!(
        h.model.begin(late, &mut h.ledger),
        Err(ObjectGap::ClosedFrontier)
    );
    h.rebootstrap(0, 13);
    h.settle(13);
    let blocked = h.run(14, create(SA), 15, ok().result(0, H4));
    let e = h.settle(15);
    assert_eq!(
        created(&e, blocked, 0),
        None,
        "a ClosedFrontier begin may still be running"
    );
    h.model.outcome_lost(
        LostOutcome::Refused(base_domain(), RefCut::reference(16)),
        &mut h.ledger,
    );
    h.rebootstrap(0, 17);
    h.settle(17);
    let resumed = h.run(18, create(SA), 19, ok().result(0, H5));
    let e = h.settle(19);
    assert!(created(&e, resumed, 0).is_some(), "bounded, proof resumes");

    // MalformedFact: a new key colliding with an occupied cut.
    let occupant = h.begin(20, get_size(SA, H9));
    let mut clash = h.origin(0, 20, &get_size(SA, H9));
    clash.key = CallKey::reference(1_020);
    assert_eq!(
        h.model.begin(clash, &mut h.ledger),
        Err(ObjectGap::MalformedFact)
    );
    h.done(occupant, 21, ok());
    h.rebootstrap(0, 22);
    h.settle(22);
    let blocked = h.run(23, create(SA), 24, ok().result(0, H6));
    let e = h.settle(24);
    assert_eq!(
        created(&e, blocked, 0),
        None,
        "a colliding begin may still be running"
    );
    h.model.outcome_lost(
        LostOutcome::Refused(base_domain(), RefCut::reference(25)),
        &mut h.ledger,
    );
    h.rebootstrap(0, 26);
    h.settle(26);
    let resumed = h.run(27, create(SA), 28, ok().result(0, H7));
    let e = h.settle(28);
    assert!(created(&e, resumed, 0).is_some(), "bounded, proof resumes");
}

#[test]
fn s2s3_stale_origin_and_dependency_fences_lost_outcome_releases_ticket() {
    let mut h = Hist::qualified();
    h.run(1, open_in(slot(SLOT1)), 2, ok().session_out(SA));
    let stuck = h.begin(3, create(SA));
    h.model.invalidate(
        AffectedScope::Session(base_domain(), sess(SA)),
        ObjectGap::Loss,
        &mut h.ledger,
    );
    h.rebootstrap(0, 4);
    let refused = h.settle(4);
    assert!(refused.effects.contains(&ObjectEffect::Gap {
        reason: ObjectGap::BootstrapRefused
    }));
    h.model.outcome_lost(
        LostOutcome::Ticket(stuck, RefCut::reference(5)),
        &mut h.ledger,
    );
    for (_, completion, _) in h.domains[0].1.calls.values_mut() {
        if completion.is_none() {
            *completion = Some(5);
        }
    }
    assert_eq!(
        h.project().usage.pending_calls,
        0,
        "the pending slot is freed"
    );
    h.rebootstrap(0, 6);
    let x = h.run(7, create(SA), 8, ok().result(0, H1));
    let e = h.settle(8);
    assert!(created(&e, x, 0).is_some());
    assert!(h.project().gap(ObjectGap::OutcomeLost) >= 1);
}

// ---------------------------------------------------------------------------
// Review round 2 regressions.
// ---------------------------------------------------------------------------

/// Minor 1: the proof generation never wraps; exhaustion ends the domain.
#[test]
fn s2s3_bounded_state_and_redaction_proof_generation_never_wraps() {
    let mut h = Hist::qualified();
    h.run(1, open_in(slot(SLOT1)), 2, ok().session_out(SA));
    h.settle(2);
    h.model.exhaust_generation(base_domain());
    h.model.invalidate(
        AffectedScope::Domain(base_domain()),
        ObjectGap::Loss,
        &mut h.ledger,
    );
    assert_eq!(
        h.try_begin_in(0, 3, create(SA)),
        Err(ObjectGap::DomainEnded),
        "an exhausted proof generation ends the domain instead of wrapping"
    );
    assert!(h.project().gap(ObjectGap::IdExhausted) >= 1);
}

/// Minor 2: a lost-outcome bound below the ticket's own cuts is malformed.
#[test]
fn s2s3_stale_origin_and_dependency_fences_lost_outcome_bound_is_validated() {
    let malformed = |e: &ObjectEffects| {
        e.effects.contains(&ObjectEffect::Gap {
            reason: ObjectGap::MalformedFact,
        })
    };
    let mut h = Hist::qualified();
    h.run(1, open_in(slot(SLOT1)), 2, ok().session_out(SA));
    let open = h.begin(5, create(SA));
    let before = h.project().usage.pending_calls;
    let e = h.model.outcome_lost(
        LostOutcome::Ticket(open, RefCut::reference(4)),
        &mut h.ledger,
    );
    assert!(malformed(&e), "a bound below the begin is rejected");
    assert_eq!(h.project().usage.pending_calls, before, "ticket kept");
    let done = h.begin(7, create(SA));
    h.done(done, 9, ok().result(0, H2));
    let e = h.model.outcome_lost(
        LostOutcome::Ticket(done, RefCut::reference(8)),
        &mut h.ledger,
    );
    assert!(malformed(&e), "a bound below the completion is rejected");
    assert_eq!(h.project().usage.pending_calls, before + 1, "ticket kept");
    let e = h.model.outcome_lost(
        LostOutcome::Ticket(open, RefCut::reference(10)),
        &mut h.ledger,
    );
    assert!(!malformed(&e));
    assert_eq!(h.project().usage.pending_calls, before, "released");
}

/// Minor 4: conservative return-value escalation applies even to an end
/// whose begin was unqualified (it straddles the bootstrap).
fn straddle(code: CkRv) -> (ObjectProjection, ObjectId) {
    let mut h = Hist::unqualified();
    let straddler = h.begin(1, sign_init(SB, H9));
    h.rebootstrap(0, 2);
    let seen = h.run(3, get_size(SA, H1), 4, ok());
    h.done(straddler, 5, rv(code));
    let e = h.settle(5);
    let id = sole(first_observed(&e, seen));
    (h.project(), id)
}

#[test]
fn s2s3_lifecycle_loss_and_prefix_contradiction_straddling_end_escalates() {
    let (p, id) = straddle(CkRv::DEVICE_REMOVED);
    assert_eq!(
        view(&p, id).lifetime,
        Lifetime::Retired(ObjectGap::DeviceLoss),
        "a straddling removal still ends the compatible scope"
    );
    assert_eq!(
        p.session(view(&p, id).session).unwrap().state,
        SessionState::Ended(ObjectGap::DeviceLoss)
    );
    let (p, id) = straddle(CkRv::GENERAL_ERROR);
    assert_eq!(
        view(&p, id).lifetime,
        Lifetime::Retired(ObjectGap::AmbiguousOutcome)
    );
    let (p, id) = straddle(CkRv::CRYPTOKI_NOT_INITIALIZED);
    assert_eq!(
        view(&p, id).attribution,
        Attribution::Downgraded(ObjectGap::UnseenFinalize)
    );
    let (p, id) = straddle(CkRv::FUNCTION_FAILED);
    assert_eq!(view(&p, id).lifetime, Lifetime::Live, "ordinary control");
}

/// Minor 3 / lifetime caps: create->destroy churn far beyond the caps keeps
/// publishing; occupancy stays bounded and IDs are never reused.
fn churn(limits: ObjectLimits, cycles: u64) -> (ObjectSemantics, Vec<ObjectId>, usize) {
    let domain = base_domain();
    let origin = |cut: u64,
                  function: &str,
                  session: HandleInput<SessionHandle>,
                  input: HandleInput<ObjectHandle>,
                  scope: SlotScope| OriginFact {
        domain,
        cut: RefCut::reference(cut),
        key: CallKey::reference(cut),
        entry_ns: cut,
        function: fid(function),
        session,
        inputs: [input, HandleInput::Absent],
        requested: [None, None],
        entry_mechanism: MechanismEvidence::NotCaptured,
        scope,
        entry_output: OutputEvidence::NotCaptured,
        thread: cut,
    };
    let completed =
        |cut: u64, result: ResultSlot, session_out: HandleInput<SessionHandle>| CompletedFact {
            cut: RefCut::reference(cut),
            end_ns: cut,
            rv: CkRv::OK.0,
            return_mechanism: MechanismEvidence::NotCaptured,
            results: [result, ResultSlot::NotCaptured],
            session_out,
            found: FindResult::NotCaptured,
            attributes: None,
            thread: cut,
        };
    let prefix = |cut: u64, bootstrap: Option<u64>| {
        CompleteInputPrefix::reference(
            domain,
            RefCut::reference(cut),
            &[],
            bootstrap.map(RefCut::reference),
        )
    };
    let sa = HandleInput::Value(sess(SA));
    let mut model = ObjectSemantics::with_limits(limits);
    let mut ledger = StagingLedger::new();
    model.register_domain(domain).unwrap();
    let open = model
        .begin(
            origin(
                1,
                "C_OpenSession",
                HandleInput::Absent,
                HandleInput::Absent,
                slot(SLOT1),
            ),
            &mut ledger,
        )
        .unwrap();
    model.complete(open, completed(2, ResultSlot::NotCaptured, sa), &mut ledger);
    model.settle(prefix(2, Some(0)), &mut ledger);
    let mut ids = Vec::new();
    let mut peak = 0;
    for i in 0..cycles {
        let b = 3 + 4 * i;
        let c = model
            .begin(
                origin(
                    b,
                    "C_CreateObject",
                    sa,
                    HandleInput::Absent,
                    SlotScope::Unknown,
                ),
                &mut ledger,
            )
            .unwrap();
        model.complete(
            c,
            completed(b + 1, ResultSlot::Handle(obj(H1)), HandleInput::Absent),
            &mut ledger,
        );
        let d = model
            .begin(
                origin(
                    b + 2,
                    "C_DestroyObject",
                    sa,
                    HandleInput::Value(obj(H1)),
                    SlotScope::Unknown,
                ),
                &mut ledger,
            )
            .unwrap();
        model.complete(
            d,
            completed(b + 3, ResultSlot::NotCaptured, HandleInput::Absent),
            &mut ledger,
        );
        let e = model.settle(prefix(b + 3, None), &mut ledger);
        ids.push(created(&e, c, 0).expect("churn keeps publishing new IDs"));
        if i % 64 == 0 || i + 1 == cycles {
            let usage = model.project().usage;
            assert!(usage.object_records <= limits.views_per_instance);
            assert!(usage.object_records <= limits.object_records);
            peak = peak.max(usage.object_records);
        }
    }
    (model, ids, peak)
}

#[test]
fn s2s3_bounded_state_and_redaction_churn_prunes_settled_records() {
    let limits = ObjectLimits {
        views_per_instance: 4,
        object_records: 6,
        ..ObjectLimits::policy()
    };
    let (model, ids, peak) = churn(limits, 200);
    assert!(
        ids.windows(2).all(|w| w[0] < w[1]),
        "IDs never reused after pruning"
    );
    let usage = model.project().usage;
    assert_eq!(usage.lifetime_objects, 200);
    assert!(usage.pruned_objects >= 196);
    assert!(peak <= 4);
}

#[test]
fn s2s3_bounded_state_and_redaction_churn_at_policy_caps() {
    let (model, ids, peak) = churn(ObjectLimits::policy(), 10_000);
    assert!(ids.windows(2).all(|w| w[0] < w[1]));
    let usage = model.project().usage;
    assert_eq!(usage.lifetime_objects, 10_000);
    assert!(usage.object_records <= 4_096 && peak <= 4_096);
    assert!(usage.pruned_objects >= 10_000 - 4_096);
}

/// Pruning never removes a fence that can still be needed.
#[test]
fn s2s3_bounded_state_and_redaction_pruning_keeps_needed_fences() {
    // A live tombstone survives churn-driven pruning; its dependent still
    // gets DependencyBroken.
    let limits = ObjectLimits {
        views_per_instance: 4,
        object_records: 6,
        ..ObjectLimits::policy()
    };
    let mut h = Hist::with_limits(limits);
    h.run(1, open_in(slot(SLOT1)), 2, ok().session_out(SA));
    h.run(
        3,
        call("C_GenerateKeyPair").on(SA),
        4,
        ok().result(0, H3).result(1, H3),
    );
    h.settle(4);
    for i in 0..20 {
        let b = 5 + 4 * i;
        let c = h.run(b, create(SA), b + 1, ok().result(0, H1));
        h.run(b + 2, destroy(SA, H1), b + 3, ok());
        let e = h.settle(b + 3);
        assert!(created(&e, c, 0).is_some(), "churn keeps publishing");
    }
    let dep = h.run(85, get_size(SA, H3), 86, ok());
    let e = h.settle(86);
    assert!(first_observed(&e, dep).is_empty());
    assert_eq!(unresolved(&e, dep), Some(ObjectGap::DependencyBroken));
    assert_eq!(h.project().usage.tombstones, 1);

    // A retired view whose straddling ticket has not settled is not pruned,
    // even under capture-wide pressure from another domain.
    let limits = ObjectLimits {
        object_records: 2,
        ..ObjectLimits::policy()
    };
    let mut h = Hist::with_limits(limits);
    h.run(1, open_in(slot(SLOT1)), 2, ok().session_out(SA));
    h.run(3, open_in(slot(SLOT1)), 4, ok().session_out(SB));
    let a = h.run(5, create(SA), 6, ok().result(0, H1));
    let id1 = created(&h.settle(6), a, 0).unwrap();
    let x = h.begin(7, get_size(SA, H1));
    h.run(8, destroy(SB, H5), 9, ok());
    let y = h.begin(10, call("C_FindObjects").on(SB));
    h.done(x, 11, ok());
    h.settle(11);
    assert_eq!(
        view(&h.project(), id1).lifetime,
        Lifetime::Retired(ObjectGap::DestroyAlias)
    );
    let other = h.add_domain(ObjectDomain::reference(1, 1, 1, 2, 1), true);
    h.run_in(other, 1, open_in(slot(SLOT1)), 2, ok().session_out(SC));
    let p1 = h.run_in(other, 3, create(SC), 4, ok().result(0, H2));
    let e = h.settle_in(other, 4);
    assert_eq!(created(&e, p1, 0), None, "nothing prunable yet");
    assert!(
        h.project().objects.iter().any(|v| v.id == id1),
        "an unsettled straddler keeps the retired view"
    );
    h.done(y, 12, ok().found(&[]));
    let e = h.settle(12);
    assert!(unresolved(&e, x).is_some(), "the dependent never joins");
    let p2 = h.run_in(other, 5, create(SC), 6, ok().result(0, H2));
    let e = h.settle_in(other, 6);
    let fresh = created(&e, p2, 0).expect("settled records are now prunable");
    assert!(fresh > id1, "IDs never reused");
    assert!(h.project().objects.iter().all(|v| v.id != id1));
}

// ---------------------------------------------------------------------------
// Domain-record pruning (controller ruling: no lifetime domain cap).
// ---------------------------------------------------------------------------

fn churn_domain(n: u64) -> ObjectDomain {
    ObjectDomain::reference(1, 1, 1, 10_000 + n, 1)
}

/// One short-lived process: open, create, settle, then an exec boundary
/// ends the domain. Returns the created view.
fn short_lived(
    model: &mut ObjectSemantics,
    domain: ObjectDomain,
    ledger: &mut StagingLedger,
) -> Option<ObjectId> {
    let origin =
        |cut: u64, function: &str, session: HandleInput<SessionHandle>, scope| OriginFact {
            domain,
            cut: RefCut::reference(cut),
            key: CallKey::reference(cut),
            entry_ns: cut,
            function: fid(function),
            session,
            inputs: [HandleInput::Absent, HandleInput::Absent],
            requested: [None, None],
            entry_mechanism: MechanismEvidence::NotCaptured,
            scope,
            entry_output: OutputEvidence::NotCaptured,
            thread: cut,
        };
    let completed = |cut: u64, result: ResultSlot, session_out| CompletedFact {
        cut: RefCut::reference(cut),
        end_ns: cut,
        rv: CkRv::OK.0,
        return_mechanism: MechanismEvidence::NotCaptured,
        results: [result, ResultSlot::NotCaptured],
        session_out,
        found: FindResult::NotCaptured,
        attributes: None,
        thread: cut,
    };
    let sa = HandleInput::Value(sess(SA));
    let open = model
        .begin(
            origin(1, "C_OpenSession", HandleInput::Absent, slot(SLOT1)),
            &mut *ledger,
        )
        .ok()?;
    model.complete(
        open,
        completed(2, ResultSlot::NotCaptured, sa),
        &mut *ledger,
    );
    let create = model
        .begin(
            origin(3, "C_CreateObject", sa, SlotScope::Unknown),
            &mut *ledger,
        )
        .ok()?;
    model.complete(
        create,
        completed(4, ResultSlot::Handle(obj(H1)), HandleInput::Absent),
        &mut *ledger,
    );
    let effects = model.settle(
        CompleteInputPrefix::reference(
            domain,
            RefCut::reference(4),
            &[],
            Some(RefCut::reference(0)),
        ),
        &mut *ledger,
    );
    model.invalidate(AffectedScope::Domain(domain), ObjectGap::Exec, &mut *ledger);
    created(&effects, create, 0)
}

fn domain_churn(limits: ObjectLimits, domains: u64) -> (ObjectSemantics, Vec<ObjectId>) {
    let mut model = ObjectSemantics::with_limits(limits);
    let mut ledger = StagingLedger::new();
    let mut ids = Vec::new();
    for n in 0..domains {
        let domain = churn_domain(n);
        model
            .register_domain(domain)
            .expect("ended domains are reclaimed under the cap");
        ids.push(short_lived(&mut model, domain, &mut ledger).expect("new domains keep working"));
        if n % 256 == 0 || n + 1 == domains {
            assert!(model.project().usage.domains <= limits.instances);
        }
    }
    (model, ids)
}

#[test]
fn s2s3_bounded_state_and_redaction_domain_churn_small_caps() {
    let limits = ObjectLimits {
        instances: 4,
        ..ObjectLimits::policy()
    };
    let (model, ids) = domain_churn(limits, 100);
    assert!(ids.windows(2).all(|w| w[0] < w[1]), "IDs never reused");
    let usage = model.project().usage;
    assert!(usage.domains <= 4);
    assert!(usage.pruned_domains >= 96);
    assert!(usage.object_records <= 4 && usage.session_records <= 4);
}

#[test]
fn s2s3_bounded_state_and_redaction_domain_churn_at_policy_caps() {
    let (model, ids) = domain_churn(ObjectLimits::policy(), 10_000);
    assert!(ids.windows(2).all(|w| w[0] < w[1]));
    let usage = model.project().usage;
    assert!(usage.domains <= 4_096);
    assert!(usage.pruned_domains >= 10_000 - 4_096);
}

#[test]
fn s2s3_bounded_state_and_redaction_unknown_and_pruned_domains_fail_closed() {
    let limits = ObjectLimits {
        instances: 2,
        ..ObjectLimits::policy()
    };
    let mut model = ObjectSemantics::with_limits(limits);
    let mut ledger = StagingLedger::new();
    let refused_begin =
        |model: &mut ObjectSemantics, domain: ObjectDomain, ledger: &mut StagingLedger| {
            model.begin(
                OriginFact {
                    domain,
                    cut: RefCut::reference(50),
                    key: CallKey::reference(50),
                    entry_ns: 50,
                    function: fid("C_GetObjectSize"),
                    session: HandleInput::Value(sess(SA)),
                    inputs: [HandleInput::Value(obj(H1)), HandleInput::Absent],
                    requested: [None, None],
                    entry_mechanism: MechanismEvidence::NotCaptured,
                    scope: SlotScope::Unknown,
                    entry_output: OutputEvidence::NotCaptured,
                    thread: 50,
                },
                &mut *ledger,
            )
        };
    // A never-registered domain is never created implicitly.
    let stranger = churn_domain(77);
    assert_eq!(
        refused_begin(&mut model, stranger, &mut ledger),
        Err(ObjectGap::UnknownDomain)
    );
    let e = model.settle(
        CompleteInputPrefix::reference(
            stranger,
            RefCut::reference(60),
            &[],
            Some(RefCut::reference(0)),
        ),
        &mut ledger,
    );
    assert!(e.effects.contains(&ObjectEffect::Gap {
        reason: ObjectGap::UnknownDomain
    }));
    assert_eq!(model.project().usage.domains, 0, "no fresh domain");

    // Two short-lived domains end; a third registration prunes them.
    let (a, b, c) = (churn_domain(1), churn_domain(2), churn_domain(3));
    for d in [a, b] {
        model.register_domain(d).unwrap();
        short_lived(&mut model, d, &mut ledger).unwrap();
    }
    model.register_domain(c).unwrap();
    let live = short_lived(&mut model, c, &mut ledger);
    assert!(live.is_some());
    let before = model.project();
    assert_eq!(before.usage.pruned_domains, 2);

    // Late facts for a pruned domain: refused, counted, no state, no join.
    assert_eq!(
        refused_begin(&mut model, a, &mut ledger),
        Err(ObjectGap::DomainPruned)
    );
    let e = model.settle(
        CompleteInputPrefix::reference(a, RefCut::reference(60), &[], Some(RefCut::reference(55))),
        &mut ledger,
    );
    assert!(e.effects.contains(&ObjectEffect::Gap {
        reason: ObjectGap::DomainPruned
    }));
    assert!(!e.effects.iter().any(|x| matches!(
        x,
        ObjectEffect::Created { .. } | ObjectEffect::FirstObserved { .. }
    )));
    model.invalidate(AffectedScope::Domain(a), ObjectGap::Loss, &mut ledger);
    model.invalidate(
        AffectedScope::Session(a, sess(SA)),
        ObjectGap::Loss,
        &mut ledger,
    );
    let e = model.outcome_lost(LostOutcome::Refused(a, RefCut::reference(70)), &mut ledger);
    assert!(e.effects.contains(&ObjectEffect::Gap {
        reason: ObjectGap::DomainPruned
    }));
    assert_eq!(model.register_domain(a), Err(ObjectGap::DomainPruned));
    let after = model.project();
    assert_eq!(after.usage.domains, before.usage.domains);
    assert_eq!(after.objects.len(), before.objects.len());
    assert_eq!(after.sessions.len(), before.sessions.len());
    assert!(after.gap(ObjectGap::DomainPruned) >= 4);
}

#[test]
fn s2s3_bounded_state_and_redaction_domain_with_pending_ticket_is_kept() {
    let limits = ObjectLimits {
        instances: 2,
        ..ObjectLimits::policy()
    };
    let mut h = Hist::with_limits(limits);
    h.run(1, open_in(slot(SLOT1)), 2, ok().session_out(SA));
    let pending = h.begin(3, create(SA));
    // An ended domain is reclaimed; the held domain with a ticket is not.
    let ended = churn_domain(1);
    h.model.register_domain(ended).unwrap();
    short_lived(&mut h.model, ended, &mut h.ledger).unwrap();
    let next = churn_domain(2);
    assert_eq!(h.model.register_domain(next), Ok(()));
    assert_eq!(
        h.model.register_domain(churn_domain(3)),
        Err(ObjectGap::InstanceCapacity),
        "a domain with a pending ticket is never pruned"
    );
    h.done(pending, 4, ok().result(0, H1));
    let e = h.settle(4);
    assert!(
        created(&e, pending, 0).is_some(),
        "the held domain still joins"
    );
}

// ---------------------------------------------------------------------------
// initialize_era (6.07a P4: owner-approved 2026-10-29, merged P4-M1…M6)
// ---------------------------------------------------------------------------

fn init_call() -> Call {
    call("C_Initialize")
}

#[test]
fn s2s3_initialize_first_mint_qualifies_follow_ons() {
    // P4-M3 case (i): a qualified OK on a held, never-initialized,
    // unended domain with independent birth custody mints the era;
    // later begins qualify. A birth bootstrap alone is not a live era.
    let mut h = Hist::qualified();
    let init = h.run(1, init_call(), 2, ok());
    let effects = h.settle(2);
    assert!(
        unresolved(&effects, init).is_none(),
        "the mint publishes no refusal"
    );
    assert_eq!(
        h.project().gap(ObjectGap::UnseenFinalize),
        0,
        "the first success never contradicts"
    );
    let x = h.run(3, create(SA), 4, ok().result(0, H1));
    let effects = h.settle(4);
    let id = created(&effects, x, 0).expect("post-mint creation qualifies");
    assert_eq!(view(&h.project(), id).lifetime, Lifetime::Live);
    // Twin: success itself is not journal authority — an unqualified
    // OK (no independent birth custody) mints nothing.
    let mut h = Hist::unqualified();
    h.run(1, init_call(), 2, ok());
    h.settle(2);
    let x = h.run(3, create(SA), 4, ok().result(0, H1));
    let effects = h.settle(4);
    assert_eq!(created(&effects, x, 0), None);
    assert!(h.project().gap(ObjectGap::BootstrapUnproven) >= 1);
}

#[test]
fn s2s3_initialize_already_is_benign_noop() {
    // P4-M4: ALREADY_INITIALIZED confirms the live era — no mint, no
    // end, no void, no contradiction.
    let mut h = Hist::qualified();
    h.run(1, open_in(slot(SLOT1)), 2, ok().session_out(SA));
    let x = h.run(3, create(SA), 4, ok().result(0, H1));
    h.run(5, init_call(), 6, rv(CkRv::CRYPTOKI_ALREADY_INITIALIZED));
    let effects = h.settle(6);
    let id = created(&effects, x, 0).unwrap();
    let p = h.project();
    assert_eq!(view(&p, id).lifetime, Lifetime::Live);
    assert!(p.sessions.iter().any(|s| s.state == SessionState::Live));
    assert!(
        effects.effects.iter().all(|effect| !matches!(
            effect,
            ObjectEffect::Downgraded { .. }
                | ObjectEffect::Unresolved { .. }
                | ObjectEffect::Gap { .. }
        )),
        "ALREADY disturbs nothing"
    );
    // ... and mints nothing on a pristine domain.
    let mut h = Hist::unqualified();
    h.run(1, init_call(), 2, rv(CkRv::CRYPTOKI_ALREADY_INITIALIZED));
    h.settle(2);
    let x = h.run(3, create(SA), 4, ok().result(0, H1));
    let effects = h.settle(4);
    assert_eq!(created(&effects, x, 0), None, "ALREADY mints no era");
}

#[test]
fn s2s3_initialize_failed_reinit_mints_nothing() {
    // P4-M4: a failed Initialize on a fresh era domain mints nothing.
    let mut h = Hist::qualified();
    h.run(1, open_in(slot(SLOT1)), 2, ok().session_out(SA));
    h.run(3, call("C_Finalize"), 4, ok());
    h.settle(4);
    let era = h.add_domain(ObjectDomain::reference(1, 1, 1, 1, 2), false);
    h.run_in(era, 1, init_call(), 2, rv(CkRv::FUNCTION_FAILED));
    h.settle_in(era, 2);
    let x = h.run_in(era, 3, create(SA), 4, ok().result(0, H1));
    let effects = h.settle_in(era, 4);
    assert_eq!(
        created(&effects, x, 0),
        None,
        "failed re-init mints nothing"
    );
    assert!(h.project().gap(ObjectGap::BootstrapUnproven) >= 1);
}

#[test]
fn s2s3_initialize_finalize_reinit_split() {
    // P4-M3 case (ii): post-Finalize, a qualified OK on the fresh
    // sealed era domain mints the new era; handle-value reuse across
    // eras never merges identities. Reference-model split only: the
    // sealed successor issuance path is finding 2 (pending 6.04).
    let mut h = Hist::qualified();
    h.run(1, init_call(), 2, ok());
    h.settle(2);
    h.run(3, open_in(slot(SLOT1)), 4, ok().session_out(SA));
    let x = h.run(5, create(SA), 6, ok().result(0, H1));
    h.run(7, call("C_Finalize"), 8, ok());
    let effects = h.settle(8);
    let old = created(&effects, x, 0).unwrap();
    assert_eq!(
        view(&h.project(), old).lifetime,
        Lifetime::AccessEnded(ObjectGap::Finalize)
    );
    let era = h.add_domain(ObjectDomain::reference(1, 1, 1, 1, 2), true);
    h.run_in(era, 1, init_call(), 2, ok());
    h.settle_in(era, 2);
    assert_eq!(
        h.project().gap(ObjectGap::UnseenFinalize),
        0,
        "the successor first success mints"
    );
    h.run_in(era, 3, open_in(slot(SLOT1)), 4, ok().session_out(SA));
    let y = h.run_in(era, 5, create(SA), 6, ok().result(0, H1));
    let effects = h.settle_in(era, 6);
    let new = created(&effects, y, 0).expect("re-init mint qualifies the new era");
    assert_ne!(new, old, "handle-value reuse across eras never merges");
    assert_eq!(
        view(&h.project(), new).origin,
        ViewOrigin::Created(CreationFamily::Create)
    );
    assert_eq!(
        h.try_begin_in(0, 9, create(SA)),
        Err(ObjectGap::DomainEnded),
        "the ended era stays ended: no resurrection"
    );
}

#[test]
fn s2s3_initialize_duplicate_ok_contradicts() {
    // P4-M5: a genuine second qualified OK while the era is live
    // contradicts — a conforming provider answers ALREADY there, so OK
    // evidences an unseen Finalize or a nonconforming provider. The
    // first success mints; a birth bootstrap alone contradicts nothing.
    let mut h = Hist::qualified();
    h.run(1, init_call(), 2, ok());
    h.settle(2);
    assert_eq!(
        h.project().gap(ObjectGap::UnseenFinalize),
        0,
        "the first success mints"
    );
    h.run(3, open_in(slot(SLOT1)), 4, ok().session_out(SA));
    let x = h.run(5, create(SA), 6, ok().result(0, H1));
    let before = h.settle(6);
    let id = created(&before, x, 0).unwrap();
    h.run(7, init_call(), 8, ok());
    let effects = h.settle(8);
    assert!(effects.effects.contains(&ObjectEffect::Downgraded {
        object: id,
        reason: ObjectGap::UnseenFinalize
    }));
    assert!(h.project().gap(ObjectGap::UnseenFinalize) >= 1);
    // Post-contradiction proof needs a new bootstrap above the fence.
    let y = h.run(9, create(SA), 10, ok().result(0, H2));
    let effects = h.settle(10);
    assert_eq!(created(&effects, y, 0), None);
    assert!(h.project().gap(ObjectGap::BootstrapUnproven) >= 1);
}

#[test]
fn s2s3_initialize_concurrent_oks_first_mints_second_contradicts() {
    // P4-M5: cut-order-first mints; the concurrent second OK — exempt
    // from mint fencing as a fellow Initialize — then contradicts on
    // the post-mint live era. Both begins carry birth custody.
    let mut h = Hist::qualified();
    let first = h.begin(1, init_call());
    let second = h.begin(2, init_call());
    h.done(first, 4, ok());
    h.done(second, 5, ok());
    let effects = h.settle(5);
    assert!(
        h.project().gap(ObjectGap::UnseenFinalize) >= 1,
        "the second OK contradicts"
    );
    assert!(
        !effects
            .effects
            .iter()
            .any(|effect| matches!(effect, ObjectEffect::Downgraded { .. })),
        "a pristine domain has no joins to downgrade"
    );
    // The contradiction voided the mint: follow-ons stay unproven.
    let x = h.run(6, create(SA), 7, ok().result(0, H1));
    let effects = h.settle(7);
    assert_eq!(created(&effects, x, 0), None);
}

#[test]
fn s2s3_initialize_straddler_fenced_publishes_nothing() {
    // P4-M3: pending/straddling calls are fenced at the mint; their
    // pre-split snapshots never publish across it. Birth custody is
    // present — without the fence the straddler would publish.
    let mut h = Hist::qualified();
    let init = h.begin(1, init_call());
    let straddler = h.begin(2, create(SA));
    h.done(init, 4, ok());
    h.done(straddler, 5, ok().result(0, H1));
    let effects = h.settle(5);
    assert_eq!(
        created(&effects, straddler, 0),
        None,
        "the straddler publishes nothing"
    );
    assert_eq!(
        unresolved(&effects, straddler),
        None,
        "a fenced end replays nothing, not even a gap"
    );
    // The era itself is live for post-split begins.
    let x = h.run(6, create(SA), 7, ok().result(0, H2));
    let effects = h.settle(7);
    assert!(
        created(&effects, x, 0).is_some(),
        "post-split begins qualify"
    );
}

#[test]
fn s2s3_initialize_straddler_fence_is_causal() {
    // P4-M3 causal (finding 4): the mint fences straddlers; without the
    // fence the straddler would publish across the split and a delayed
    // removal would damage the successor. Full effect/gap delta plus the
    // real settlement trace; M5 (fence removal) must fail the boundary
    // assertion while the healthy post-boundary control holds.
    use crate::semantics_objects::trace_settlement_for_test;
    let mut h = Hist::qualified();
    let domain = base_domain();
    // Open first so the straddler and remover have a live session to act
    // on; the session itself predates the mint and stays live.
    h.run(1, open_in(slot(SLOT1)), 2, ok().session_out(SA));
    let init = h.begin(3, init_call());
    let straddler = h.begin(4, create(SA));
    // Delayed removal straddling the mint: begins before the anchor,
    // completes after the successor exists. Its replay would retire
    // the successor view.
    let remover = h.begin(5, destroy(SA, H2));
    h.done(init, 6, ok());
    h.done(straddler, 7, ok().result(0, H1));
    let x = h.begin(8, create(SA));
    h.done(x, 9, ok().result(0, H2));
    h.done(remover, 10, ok());
    let gaps_before = h.project().gap(ObjectGap::BootstrapUnproven);
    let (effects, trace) = trace_settlement_for_test(domain, || h.settle(10));
    // Boundary: the straddler publishes nothing — no Created, no
    // Unresolved, and no new gap. A Gap instead of Unresolved still
    // fails here via the gap delta.
    assert_eq!(
        created(&effects, straddler, 0),
        None,
        "the straddler publishes nothing"
    );
    assert_eq!(
        unresolved(&effects, straddler),
        None,
        "a fenced end replays nothing, not even Unresolved"
    );
    assert_eq!(
        h.project().gap(ObjectGap::BootstrapUnproven),
        gaps_before,
        "a fenced end emits no gap either"
    );
    assert!(
        !effects.effects.iter().any(|effect| matches!(
            effect,
            ObjectEffect::Created { call, .. } if *call == straddler
        )),
        "no Created effect names the straddler"
    );
    assert!(
        !effects.effects.iter().any(|effect| matches!(
            effect,
            ObjectEffect::Unresolved { call, .. } if *call == straddler
        )),
        "no Unresolved effect names the straddler"
    );
    // The delayed remover also replays nothing: the successor view it
    // names stays Live, never retired or destroyed.
    assert_eq!(
        unresolved(&effects, remover),
        None,
        "the fenced remover replays nothing"
    );
    // Settlement trace: fenced calls replay their pre-mint begins
    // (one non-terminal step each) but no terminal end; the mint and
    // the post-split join replay fully.
    let straddler_begins = trace
        .steps
        .iter()
        .filter(|step| step.call == straddler && !step.terminal)
        .count();
    let straddler_ends = trace
        .steps
        .iter()
        .filter(|step| step.call == straddler && step.terminal)
        .count();
    let remover_begins = trace
        .steps
        .iter()
        .filter(|step| step.call == remover && !step.terminal)
        .count();
    let remover_ends = trace
        .steps
        .iter()
        .filter(|step| step.call == remover && step.terminal)
        .count();
    assert_eq!(
        (straddler_begins, straddler_ends),
        (1, 0),
        "the straddler began before the mint but its end never replays"
    );
    assert_eq!(
        (remover_begins, remover_ends),
        (1, 0),
        "the remover began before the mint but its end never replays"
    );
    assert!(
        trace
            .steps
            .iter()
            .any(|step| step.call == init && step.terminal),
        "the mint end replays"
    );
    assert!(
        trace
            .steps
            .iter()
            .any(|step| step.call == x && step.terminal),
        "the post-split end replays"
    );
    // Healthy post-boundary control: the successor qualifies and stays
    // Live despite the delayed remover naming its handle.
    let id = created(&effects, x, 0).expect("post-split begins qualify");
    assert_eq!(
        view(&h.project(), id).lifetime,
        Lifetime::Live,
        "the successor survives the fenced remover"
    );
    assert_eq!(
        h.project().gap(ObjectGap::UnseenFinalize),
        0,
        "the mint itself contradicts nothing"
    );
}

#[test]
fn s2s3_initialize_pending_mints_nothing() {
    // P4-M4: PENDING (Initialize is synchronous) mints nothing.
    let mut h = Hist::unqualified();
    h.run(1, init_call(), 2, rv(CkRv::PENDING));
    h.settle(2);
    let x = h.run(3, create(SA), 4, ok().result(0, H1));
    let effects = h.settle(4);
    assert_eq!(created(&effects, x, 0), None, "PENDING mints nothing");
    assert!(h.project().gap(ObjectGap::BootstrapUnproven) >= 1);
}

#[test]
fn s2s3_initialize_late_completion_after_finalize_is_stale() {
    // P4-M6: a pre-finalize Initialize whose completion stages but
    // never replays before the era ends is dropped with the era (no
    // mint, no join, no contradiction); a late re-delivery of its
    // released ticket is refused as stale.
    let mut h = Hist::qualified();
    h.run(1, open_in(slot(SLOT1)), 2, ok().session_out(SA));
    let x = h.run(3, create(SA), 4, ok().result(0, H1));
    let before = h.settle(4);
    let id = created(&before, x, 0).unwrap();
    let init = h.begin(5, init_call());
    h.run(6, call("C_Finalize"), 7, ok());
    h.done(init, 8, ok());
    h.settle(8);
    assert_eq!(
        view(&h.project(), id).lifetime,
        Lifetime::AccessEnded(ObjectGap::Finalize)
    );
    assert_eq!(
        h.project().gap(ObjectGap::UnseenFinalize),
        0,
        "the dropped Initialize contradicts nothing"
    );
    let late = h.done(init, 9, ok());
    assert!(late.effects.contains(&ObjectEffect::Gap {
        reason: ObjectGap::StaleToken
    }));
    assert_eq!(
        view(&h.project(), id).lifetime,
        Lifetime::AccessEnded(ObjectGap::Finalize),
        "no resurrection"
    );
}

#[test]
fn s2s3_session_handle_reuse_retires_old_mints_new() {
    // 6.07a: opening over a live session word retires the old
    // incarnation (uncertain: the close was never observed) and
    // mints the new one; old views retire, never silently rebind.
    let mut h = Hist::qualified();
    let first = h.run(1, open_in(slot(SLOT1)), 2, ok().session_out(SA));
    let x = h.run(3, create(SA), 4, ok().result(0, H1));
    let second = h.run(5, open_in(slot(SLOT1)), 6, ok().session_out(SA));
    let effects = h.settle(6);
    let s1 = opened(&effects, first).unwrap();
    let s2 = opened(&effects, second).unwrap();
    assert_ne!(s1, s2, "reuse mints a new incarnation");
    let p = h.project();
    assert_eq!(
        p.session(s1).unwrap().state,
        SessionState::Ended(ObjectGap::HandleReuse)
    );
    assert_eq!(p.session(s2).unwrap().state, SessionState::Live);
    let id = created(&effects, x, 0).unwrap();
    assert_eq!(
        view(&p, id).lifetime,
        Lifetime::Retired(ObjectGap::HandleReuse),
        "old views retire"
    );
}

// ---------------------------------------------------------------------------
// F16 (7.05 PQC): parameter-set metadata provenance
// ---------------------------------------------------------------------------

/// F16 RED: hostile-width twins for the parameter-set row (P1) and its
/// PQC key-type qualifier (P2). Healthy shapes establish on both
/// layouts; OR-aliased selectors stay excluded, OR-aliased or
/// out-of-range values stay unsupported, and wrong lengths stay
/// malformed. Raw selectors only: no new-variant reference, so this
/// compiles before GREEN and fails on the Establishment assertions.
#[test]
fn pqc_parameter_set_hostile_width() {
    let l = LinuxLayout::Lp64;
    let i = LinuxLayout::Ilp32;
    // Healthy shapes establish on both layouts: codes 1..=12 for the
    // set, the three PQC key types for the qualifier.
    for (layout, w) in [(l, 8), (i, 4)] {
        for set in 1..=12u64 {
            assert_eq!(
                AttrObservation::scalar(CKA_PARAMETER_SET, w, set, layout).status(),
                QueryStatus::Established,
                "set {set} {layout:?}"
            );
        }
        for key_type in [0x49u64, 0x4a, 0x4b] {
            assert_eq!(
                AttrObservation::scalar(CKA_KEY_TYPE, w, key_type, layout).status(),
                QueryStatus::Established,
                "key type {key_type:#x} {layout:?}"
            );
        }
        // Exact length: one target word, never a short or wide span.
        for len in [0u64, 1, 2, 7, 10, w + 1, 2 * w] {
            assert_eq!(
                AttrObservation::scalar(CKA_PARAMETER_SET, len, 2, layout).status(),
                QueryStatus::Malformed,
                "len {len} {layout:?}"
            );
        }
    }
    // Full-width selector equality: ORed high bits are unknown
    // selectors, on both layouts at each layout's word width.
    for (layout, w) in [(l, 8), (i, 4)] {
        for high in [1u64 << 16, 1u64 << 32] {
            assert_eq!(
                AttrObservation::scalar(CKA_PARAMETER_SET | high, w, 2, layout).status(),
                QueryStatus::Excluded,
                "selector|{high:#x} {layout:?}"
            );
            assert_eq!(
                AttrObservation::scalar(CKA_KEY_TYPE | high, w, 0x4a, layout).status(),
                QueryStatus::Excluded,
                "key-type selector|{high:#x} {layout:?}"
            );
        }
    }
    // Full-width value equality: ORed high bits are unsupported, never
    // narrowed back into the accepted set — including the ia32
    // high-bit reader case (a 4-byte length with a wide value word).
    for (layout, w) in [(l, 8), (i, 4)] {
        for high in [1u64 << 16, 1u64 << 32] {
            assert_eq!(
                AttrObservation::scalar(CKA_PARAMETER_SET, w, 2 | high, layout).status(),
                QueryStatus::Unsupported,
                "set|{high:#x} {layout:?}"
            );
            assert_eq!(
                AttrObservation::scalar(CKA_KEY_TYPE, w, 0x4a | high, layout).status(),
                QueryStatus::Unsupported,
                "key type|{high:#x} {layout:?}"
            );
        }
    }
    // Out-of-range codes refuse on the scalar path, however wide.
    for set in [0u64, 13, 14, 0x100, u32::MAX as u64, u64::MAX] {
        assert_eq!(
            AttrObservation::scalar(CKA_PARAMETER_SET, 8, set, l).status(),
            QueryStatus::Unsupported,
            "set {set:#x}"
        );
    }
    // The parameter set is scalar-only: the curve path never classifies it.
    assert_eq!(
        AttrObservation::curve(CKA_PARAMETER_SET, &[2], l).status(),
        QueryStatus::Malformed,
        "curve path refuses the scalar kind"
    );
}

/// F16 RED: secret-alias twins. The parameter-set selector establishes
/// (the RED member) while the seed, value and id selectors stay
/// excluded at every width, length and value, on both layouts — no
/// read is authorized for them, so nothing classifies however the
/// words look. A hostile caller ORing high bits onto a secret
/// selector, or pointing a parameter-set value word at secrets,
/// changes nothing: exclusion is by selector, classification by
/// finite value membership.
#[test]
fn pqc_parameter_set_secret_alias_twins() {
    let l = LinuxLayout::Lp64;
    let i = LinuxLayout::Ilp32;
    // The RED member: the approved selector establishes its word.
    assert_eq!(
        AttrObservation::scalar(CKA_PARAMETER_SET, 8, 2, l).status(),
        QueryStatus::Established,
        "the parameter-set word establishes"
    );
    assert_eq!(
        AttrObservation::scalar(CKA_KEY_TYPE, 8, 0x4a, l).status(),
        QueryStatus::Established,
        "the PQC qualifier establishes"
    );
    // Secret selectors stay silent: seed, private value, id.
    for layout in [l, i] {
        for selector in [CKA_SEED, CKA_VALUE, CKA_ID] {
            for (len, value) in [(0, 0), (1, 1), (4, 2), (8, 2), (8, u64::MAX)] {
                assert_eq!(
                    AttrObservation::scalar(selector, len, value, layout).status(),
                    QueryStatus::Excluded,
                    "selector {selector:#x} len {len} {layout:?}"
                );
            }
            for high in [1u64 << 16, 1u64 << 32] {
                assert_eq!(
                    AttrObservation::scalar(selector | high, 8, 2, layout).status(),
                    QueryStatus::Excluded,
                    "secret selector|{high:#x} {layout:?}"
                );
            }
            assert_eq!(
                AttrObservation::size_only(selector).status(),
                QueryStatus::Excluded,
                "size-only selector {selector:#x}"
            );
            assert_eq!(
                AttrObservation::unavailable(selector).status(),
                QueryStatus::Excluded,
                "unavailable selector {selector:#x}"
            );
        }
    }
}

// R2 new-site RED: a symmetric key created in-window with a complete
// finite template (class + key type + value length) establishes those
// facts and labels its view once creation succeeds — no attribute
// query needed. Fails today: requested facts never establish, so the
// established fields stay unknown and the label stays None.
#[test]
fn newsite_created_symmetric_key_establishes_and_labels() {
    let mut h = Hist::qualified();
    h.run(1, open_in(slot(SLOT1)), 2, ok().session_out(SA));
    let template = attrs(&[
        scalar(CKA_CLASS, 4),
        scalar(CKA_KEY_TYPE, 0x1f),
        scalar(CKA_VALUE_LEN, 32),
    ]);
    let x = h.run(3, create(SA).request(0, template), 4, ok().result(0, H1));
    let e = h.settle(4);
    let id = created(&e, x, 0).unwrap();
    let p = h.project();
    let v = view(&p, id);
    assert_eq!(
        v.established.field(SafeAttributeKind::Class),
        scalar_field(4),
        "creation result establishes the requested class"
    );
    assert_eq!(
        v.established.field(SafeAttributeKind::KeyType),
        scalar_field(0x1f),
        "creation result establishes the requested key type"
    );
    assert_eq!(
        v.established.field(SafeAttributeKind::ValueLen),
        scalar_field(32),
        "creation result establishes the requested size"
    );
    assert_eq!(
        v.label,
        Some(KeyLabel::Aes { value_len: 32 }),
        "complete creation template labels without a query"
    );
}

// R2 new-site RED: creation promotes finite parameter facts even when
// the template omits the key type (the measured Firefox ephemeral
// keypair shape: curve params, no class/type). The curve establishes,
// but the label stays None: a key type is still required. Fails
// today on the established curve (unknown); the label half pins the
// unchanged completeness rule.
#[test]
fn newsite_created_params_without_type_stay_unlabeled() {
    const X25519_DRAFT: [u8; 11] = [
        0x06, 0x09, 0x2b, 0x06, 0x01, 0x04, 0x01, 0xda, 0x47, 0x0f, 0x01,
    ];
    let mut h = Hist::qualified();
    h.run(1, open_in(slot(SLOT1)), 2, ok().session_out(SA));
    let public = attrs(&[AttrObservation::curve(
        CKA_EC_PARAMS,
        &X25519_DRAFT,
        LinuxLayout::Lp64,
    )]);
    let x = h.run(
        3,
        call("C_GenerateKeyPair").on(SA).request(0, public),
        4,
        ok().result(0, H1).result(1, H2),
    );
    let e = h.settle(4);
    let id = created(&e, x, 0).unwrap();
    let p = h.project();
    let v = view(&p, id);
    assert!(
        matches!(
            v.established.field(SafeAttributeKind::EcParams),
            FieldState::Value(FieldValue::Curve(_))
        ),
        "creation result establishes the requested curve"
    );
    assert_eq!(
        v.label, None,
        "curve without key type: no label (unchanged rule)"
    );
}

// R2 new-site RED: the full HKDF path — a derived HKDF key (class +
// CKK_HKDF + value length) establishes and labels. Fails today:
// the key type and size do not classify and requested facts never
// establish. Asserts through existing API (established fields plus
// label presence); the exact label string is pinned with GREEN.
#[test]
fn newsite_derived_hkdf_key_establishes_and_labels() {
    let mut h = Hist::qualified();
    h.run(1, open_in(slot(SLOT1)), 2, ok().session_out(SA));
    let template = attrs(&[
        scalar(CKA_CLASS, 4),
        scalar(CKA_KEY_TYPE, 0x42),
        scalar(CKA_VALUE_LEN, 48),
    ]);
    let x = h.run(3, create(SA).request(0, template), 4, ok().result(0, H1));
    let e = h.settle(4);
    let id = created(&e, x, 0).unwrap();
    let p = h.project();
    let v = view(&p, id);
    assert_eq!(
        v.established.field(SafeAttributeKind::KeyType),
        scalar_field(0x42),
        "creation result establishes the HKDF key type"
    );
    assert_eq!(
        v.established.field(SafeAttributeKind::ValueLen),
        scalar_field(48),
        "creation result establishes the requested size"
    );
    assert!(
        v.label.is_some(),
        "complete HKDF creation template labels without a query"
    );
}

// Keymeta §6 generic unlisted-type twin: a creation template carrying
// an unlisted key type (`CKK_CHACHA20`, 0x33) promotes only the
// value-length fact — the key type stays unknown and the view never
// labels. The key is then used under `CKM_CHACHA20`: the use counts
// (`key_uses` 1) without labeling and without establishing any
// mechanism-derived fact; the positive use-side family inference is
// Task 3's §4 engine (a reducer-seam twin beside the source twins in
// `key_operation_tests.rs`, since `ObjectView` carries no family).
#[test]
fn newsite_created_chacha20_key_promotes_value_len_without_label() {
    let mut h = Hist::qualified();
    h.run(1, open_in(slot(SLOT1)), 2, ok().session_out(SA));
    let template = attrs(&[
        scalar(CKA_CLASS, 4),
        scalar(CKA_KEY_TYPE, 0x33),
        scalar(CKA_VALUE_LEN, 32),
    ]);
    let x = h.run(3, create(SA).request(0, template), 4, ok().result(0, H1));
    h.run(
        5,
        sign_init(SA, H1),
        6,
        ok().mech(MechanismEvidence::Value(CKM_CHACHA20)),
    );
    let e = h.settle(6);
    let id = created(&e, x, 0).unwrap();
    let p = h.project();
    let v = view(&p, id);
    assert_eq!(
        v.established.field(SafeAttributeKind::KeyType),
        FieldState::Unknown,
        "the unlisted key type promotes nothing"
    );
    assert_eq!(
        v.established.field(SafeAttributeKind::ValueLen),
        scalar_field(32),
        "the finite value length still promotes"
    );
    assert_eq!(v.key_uses, 1, "the use under CKM_CHACHA20 still counts");
    assert_eq!(v.label, None, "a size alone never labels");
}

// Keymeta §6 gap re-proof (R2-doc §7.3): a `C_DeriveKey` HKDF result
// with full entry evidence (listed entry mechanism, matching
// return mechanism, retained result handle) promotes the derived
// view's finite template and labels it. The entry-evidence
// requirement itself persists by design — without retained entry
// evidence the result stays unavailable (see the guarded twins
// above), which belongs to keyrows/void work, not keymeta.
#[test]
fn newsite_derived_hkdf_via_derive_key_promotes() {
    const HKDF_DERIVE: u64 = 0x402a;
    let mut h = Hist::qualified();
    h.run(1, open_in(slot(SLOT1)), 2, ok().session_out(SA));
    h.run(3, call("C_GenerateKey").on(SA), 4, ok().result(0, H1));
    let template = attrs(&[
        scalar(CKA_CLASS, 4),
        scalar(CKA_KEY_TYPE, 0x42),
        scalar(CKA_VALUE_LEN, 48),
    ]);
    let v = MechanismEvidence::Value;
    let x = h.run(
        5,
        call("C_DeriveKey")
            .on(SA)
            .input(0, H1)
            .mech(v(HKDF_DERIVE))
            .request(0, template),
        6,
        ok().mech(v(HKDF_DERIVE)).result(0, H2),
    );
    let e = h.settle(6);
    let id = created(&e, x, 0).unwrap();
    let p = h.project();
    let v = view(&p, id);
    assert_eq!(
        v.established.field(SafeAttributeKind::KeyType),
        scalar_field(0x42),
        "the derive result establishes the HKDF key type"
    );
    assert_eq!(
        v.established.field(SafeAttributeKind::ValueLen),
        scalar_field(48),
        "the derive result establishes the requested size"
    );
    assert_eq!(
        v.label,
        Some(KeyLabel::Hkdf { value_len: 48 }),
        "the derived view labels without a query"
    );
}

// Keymeta §6 generic unlisted-type twin (`CKK_POLY1305`, 0x34),
// through the generate family: same rule — the value length
// promotes, the type stays unknown, the view stays unlabeled.
#[test]
fn newsite_created_poly1305_key_promotes_value_len_without_label() {
    let mut h = Hist::qualified();
    h.run(1, open_in(slot(SLOT1)), 2, ok().session_out(SA));
    let template = attrs(&[
        scalar(CKA_CLASS, 4),
        scalar(CKA_KEY_TYPE, 0x34),
        scalar(CKA_VALUE_LEN, 16),
    ]);
    let x = h.run(
        3,
        call("C_GenerateKey").on(SA).request(0, template),
        4,
        ok().result(0, H1),
    );
    let e = h.settle(4);
    let id = created(&e, x, 0).unwrap();
    let p = h.project();
    let v = view(&p, id);
    assert_eq!(
        v.established.field(SafeAttributeKind::KeyType),
        FieldState::Unknown,
        "the unlisted key type promotes nothing"
    );
    assert_eq!(
        v.established.field(SafeAttributeKind::ValueLen),
        scalar_field(16),
        "the finite value length still promotes"
    );
    assert_eq!(v.label, None, "a size alone never labels");
}

// Keymeta §6 Edwards/Montgomery join (controller KEYMETA-T1 rulings
// 2026-11-16, ruling 1): 0x40 (CKK_EC_EDWARDS) with an established
// ed25519/ed448 curve, and 0x41 (CKK_EC_MONTGOMERY) with an
// established x25519/x448 curve, from the same key's template label
// (both facts are already-captured approved reads; the label is a
// projection). A mismatched curve (Edwards + Montgomery curve, or an
// Edwards/Montgomery type + secp curve), an unestablished curve, or
// an incompatible class (Edwards/Montgomery keys need public_key or
// private_key, like RSA/EC) stays unlabeled while the underlying
// facts keep their established states. The 0x03 + X25519 leg pins
// the unchanged R2 join (any established curve labels under CKK_EC);
// flip it only under a new ruling.
#[test]
fn newsite_created_edwards_montgomery_label_with_matching_curve() {
    const ED25519: [u8; 5] = [0x06, 0x03, 0x2b, 0x65, 0x70];
    const ED448: [u8; 5] = [0x06, 0x03, 0x2b, 0x65, 0x71];
    const X25519: [u8; 5] = [0x06, 0x03, 0x2b, 0x65, 0x6e];
    const X448: [u8; 5] = [0x06, 0x03, 0x2b, 0x65, 0x6f];
    let edwards_25519 = Some(KeyLabel::Ec {
        curve: SafeCurve::Ed25519,
    });
    let edwards_448 = Some(KeyLabel::Ec {
        curve: SafeCurve::Ed448,
    });
    let montgomery_25519 = Some(KeyLabel::Ec {
        curve: SafeCurve::X25519,
    });
    let montgomery_448 = Some(KeyLabel::Ec {
        curve: SafeCurve::X448,
    });
    for (key_type, class, params, curve, expected, case) in [
        (
            0x40u8,
            3u64,
            Some(ED25519.as_slice()),
            Some(SafeCurve::Ed25519),
            edwards_25519,
            "edwards + ed25519 labels",
        ),
        (
            0x40u8,
            2u64,
            Some(ED448.as_slice()),
            Some(SafeCurve::Ed448),
            edwards_448,
            "edwards + ed448 labels",
        ),
        (
            0x41u8,
            3u64,
            Some(X25519.as_slice()),
            Some(SafeCurve::X25519),
            montgomery_25519,
            "montgomery + x25519 labels",
        ),
        (
            0x41u8,
            2u64,
            Some(X448.as_slice()),
            Some(SafeCurve::X448),
            montgomery_448,
            "montgomery + x448 labels",
        ),
        (
            0x40u8,
            3u64,
            Some(X25519.as_slice()),
            Some(SafeCurve::X25519),
            None,
            "edwards + x25519 (mismatch) stays unlabeled",
        ),
        (
            0x41u8,
            3u64,
            Some(ED25519.as_slice()),
            Some(SafeCurve::Ed25519),
            None,
            "montgomery + ed25519 (mismatch) stays unlabeled",
        ),
        (
            0x40u8,
            3u64,
            Some(SECP256R1.as_slice()),
            Some(SafeCurve::Secp256r1),
            None,
            "edwards + secp256r1 (mismatch) stays unlabeled",
        ),
        (
            0x40u8,
            3u64,
            None,
            None,
            None,
            "edwards without a curve (unestablished) stays unlabeled",
        ),
        (
            0x41u8,
            3u64,
            None,
            None,
            None,
            "montgomery without a curve (unestablished) stays unlabeled",
        ),
        (
            0x40u8,
            4u64,
            Some(ED25519.as_slice()),
            Some(SafeCurve::Ed25519),
            None,
            "edwards + ed25519 on a secret_key class stays unlabeled",
        ),
        (
            0x41u8,
            4u64,
            Some(X25519.as_slice()),
            Some(SafeCurve::X25519),
            None,
            "montgomery + x25519 on a secret_key class stays unlabeled",
        ),
        (
            0x03u8,
            3u64,
            Some(X25519.as_slice()),
            Some(SafeCurve::X25519),
            montgomery_25519,
            "ec + x25519 keeps the R2 label",
        ),
    ] {
        let mut h = Hist::qualified();
        h.run(1, open_in(slot(SLOT1)), 2, ok().session_out(SA));
        let mut cells = vec![
            scalar(CKA_CLASS, class),
            scalar(CKA_KEY_TYPE, u64::from(key_type)),
        ];
        if let Some(params) = params {
            cells.push(AttrObservation::curve(
                CKA_EC_PARAMS,
                params,
                LinuxLayout::Lp64,
            ));
        }
        let x = h.run(
            3,
            create(SA).request(0, attrs(&cells)),
            4,
            ok().result(0, H1),
        );
        let e = h.settle(4);
        let id = created(&e, x, 0).unwrap();
        let p = h.project();
        let v = view(&p, id);
        assert_eq!(
            v.established.field(SafeAttributeKind::KeyType),
            scalar_field(u16::from(key_type)),
            "{case}: creation result establishes the requested key type"
        );
        match curve {
            Some(curve) => assert_eq!(
                v.established.field(SafeAttributeKind::EcParams),
                FieldState::Value(FieldValue::Curve(curve)),
                "{case}: creation result establishes the requested curve"
            ),
            None => assert_eq!(
                v.established.field(SafeAttributeKind::EcParams),
                FieldState::Unknown,
                "{case}: no curve fact without a curve attribute"
            ),
        }
        assert_eq!(v.label, expected, "{case}");
    }
}

// Keymeta truncated creation templates (controller KEYMETA-T1
// rulings 2026-11-16, ruling 2): a nine-slot creation template
// promotes from the retained first eight cells only, and the
// truncation itself is recorded on the view. Here the ninth slot
// carries CKA_VALUE_LEN 48 against an in-window 32: the
// first-eight facts establish (the size in slot 3 is a fact), the
// view labels AES-128, the conflicting tail size is unobserved
// (never a conflict), and the view records the truncation so
// unseen fields carry the named reason downstream.
#[test]
fn newsite_created_nine_slot_template_promotes_first_eight_only() {
    let mut h = Hist::qualified();
    h.run(1, open_in(slot(SLOT1)), 2, ok().session_out(SA));
    let template = attrs(&[
        scalar(CKA_CLASS, 4),
        scalar(CKA_KEY_TYPE, 0x1f),
        scalar(CKA_VALUE_LEN, 32),
        scalar(CKA_TOKEN, 1),
        scalar(CKA_MODULUS_BITS, 2048),
        AttrObservation::curve(CKA_EC_PARAMS, &SECP256R1, LinuxLayout::Lp64),
        scalar(CKA_PARAMETER_SET, 1),
        scalar(CKA_ID, 7),
        scalar(CKA_VALUE_LEN, 48),
    ]);
    let x = h.run(3, create(SA).request(0, template), 4, ok().result(0, H1));
    let e = h.settle(4);
    let id = created(&e, x, 0).unwrap();
    let p = h.project();
    let v = view(&p, id);
    assert_eq!(
        v.established.field(SafeAttributeKind::Class),
        scalar_field(4),
        "creation result establishes the first-eight class"
    );
    assert_eq!(
        v.established.field(SafeAttributeKind::KeyType),
        scalar_field(0x1f),
        "creation result establishes the first-eight key type"
    );
    assert_eq!(
        v.established.field(SafeAttributeKind::ValueLen),
        scalar_field(32),
        "the unobserved tail size never conflicts the first-eight size"
    );
    assert_eq!(
        v.established.field(SafeAttributeKind::ModulusBits),
        scalar_field(2048),
        "creation result establishes the first-eight modulus bits"
    );
    assert!(
        matches!(
            v.established.field(SafeAttributeKind::EcParams),
            FieldState::Value(FieldValue::Curve(SafeCurve::Secp256r1))
        ),
        "creation result establishes the first-eight curve"
    );
    assert_eq!(
        v.established.field(SafeAttributeKind::ParameterSet),
        scalar_field(1),
        "creation result establishes the first-eight parameter set"
    );
    assert_eq!(
        v.label,
        Some(KeyLabel::Aes { value_len: 32 }),
        "the first-eight triple labels without a query"
    );
    assert!(
        v.creation_truncated,
        "the nine-slot template records its truncation on the view"
    );
}

// Keymeta truncated creation templates (controller KEYMETA-T1
// rulings 2026-11-16, ruling 2): a finite attribute past the
// eighth slot is unobserved — the size in slot 9 stays unknown
// (never a default, never an absence claim) while the observed
// class and key type still promote. The view records the
// truncation so the unseen size carries the named reason
// downstream; without the size the view stays unlabeled.
#[test]
fn newsite_created_nine_slot_template_tail_size_stays_unknown() {
    let mut h = Hist::qualified();
    h.run(1, open_in(slot(SLOT1)), 2, ok().session_out(SA));
    let template = attrs(&[
        scalar(CKA_CLASS, 4),
        scalar(CKA_KEY_TYPE, 0x1f),
        scalar(CKA_TOKEN, 1),
        scalar(CKA_MODULUS_BITS, 2048),
        AttrObservation::curve(CKA_EC_PARAMS, &SECP256R1, LinuxLayout::Lp64),
        scalar(CKA_PARAMETER_SET, 1),
        scalar(CKA_ID, 7),
        scalar(CKA_ID, 9),
        scalar(CKA_VALUE_LEN, 32),
    ]);
    let x = h.run(3, create(SA).request(0, template), 4, ok().result(0, H1));
    let e = h.settle(4);
    let id = created(&e, x, 0).unwrap();
    let p = h.project();
    let v = view(&p, id);
    assert_eq!(
        v.established.field(SafeAttributeKind::Class),
        scalar_field(4),
        "creation result establishes the observed class"
    );
    assert_eq!(
        v.established.field(SafeAttributeKind::KeyType),
        scalar_field(0x1f),
        "creation result establishes the observed key type"
    );
    assert_eq!(
        v.established.field(SafeAttributeKind::ValueLen),
        FieldState::Unknown,
        "the tail size stays unknown: nothing inferred past slot 8"
    );
    assert!(
        v.creation_truncated,
        "the nine-slot template records its truncation on the view"
    );
    assert_eq!(v.label, None, "an AES key without its size never labels");
}

// Fix round 3: per-kind presence in the retained window is recorded
// even for unclassifiable values. A nine-slot template with
// CKA_VALUE_LEN 100 in-window records the kind as seen (so
// projection names the unsupported reason, never the truncation);
// a complete template with the same cell records seen without
// truncation.
#[test]
fn newsite_created_template_records_seen_kinds_despite_values() {
    use crate::semantics_objects::field_index;
    use p11scope_ebpf_common::object_policy::SafeAttributeKind;
    // Truncated: ValueLen 100 in-window, modulus in the tail.
    let mut h = Hist::qualified();
    h.run(1, open_in(slot(SLOT1)), 2, ok().session_out(SA));
    let template = attrs(&[
        scalar(CKA_CLASS, 4),
        scalar(CKA_KEY_TYPE, 0x1f),
        scalar(CKA_VALUE_LEN, 100),
        scalar(CKA_TOKEN, 1),
        AttrObservation::curve(CKA_EC_PARAMS, &SECP256R1, LinuxLayout::Lp64),
        scalar(CKA_PARAMETER_SET, 1),
        scalar(CKA_ID, 7),
        scalar(CKA_ID, 9),
        scalar(CKA_MODULUS_BITS, 2048),
    ]);
    let x = h.run(3, create(SA).request(0, template), 4, ok().result(0, H1));
    let e = h.settle(4);
    let id = created(&e, x, 0).unwrap();
    let p = h.project();
    let v = view(&p, id);
    assert!(
        v.creation_truncated,
        "the nine-slot template records its truncation"
    );
    assert!(
        v.creation_seen[field_index(SafeAttributeKind::ValueLen)],
        "the in-window unsupported size records as seen"
    );
    assert!(
        !v.creation_seen[field_index(SafeAttributeKind::ModulusBits)],
        "the tail modulus records as never seen"
    );
    assert_eq!(
        v.established.field(SafeAttributeKind::ValueLen),
        FieldState::Unknown,
        "the unclassifiable size never establishes"
    );
    // Complete: the same unsupported cell without truncation.
    let mut h = Hist::qualified();
    h.run(1, open_in(slot(SLOT1)), 2, ok().session_out(SA));
    let template = attrs(&[
        scalar(CKA_CLASS, 4),
        scalar(CKA_KEY_TYPE, 0x1f),
        scalar(CKA_VALUE_LEN, 100),
    ]);
    let x = h.run(3, create(SA).request(0, template), 4, ok().result(0, H1));
    let e = h.settle(4);
    let id = created(&e, x, 0).unwrap();
    let p = h.project();
    let v = view(&p, id);
    assert!(
        !v.creation_truncated,
        "the complete template records no truncation"
    );
    assert!(
        v.creation_seen[field_index(SafeAttributeKind::ValueLen)],
        "the unsupported size records as seen on a complete template"
    );
    assert_eq!(
        v.established.field(SafeAttributeKind::ValueLen),
        FieldState::Unknown,
        "the unclassifiable size never establishes"
    );
}

// Fix round 4 (t3 I1): the curve reason needs a created object whose
// own template was seen. A creation with a captured template records
// `creation_template_seen`; a creation without one (no requested
// list) does not. The slot-1 half of a `C_GenerateKeyPair` records
// `keypair_private`; the slot-0 half does not.
#[test]
fn newsite_created_template_seen_and_pair_half_recorded() {
    // Created with a template: seen, not a private half.
    let mut h = Hist::qualified();
    h.run(1, open_in(slot(SLOT1)), 2, ok().session_out(SA));
    let template = attrs(&[scalar(CKA_CLASS, 3), scalar(CKA_KEY_TYPE, 0x41)]);
    let x = h.run(3, create(SA).request(0, template), 4, ok().result(0, H1));
    let e = h.settle(4);
    let id = created(&e, x, 0).unwrap();
    let p = h.project();
    let v = view(&p, id);
    assert!(
        v.creation_template_seen,
        "a captured template records as seen"
    );
    assert!(!v.keypair_private, "a single creation is no pair half");
    // Created without a template: not seen.
    let mut h = Hist::qualified();
    h.run(1, open_in(slot(SLOT1)), 2, ok().session_out(SA));
    let x = h.run(3, create(SA), 4, ok().result(0, H1));
    let e = h.settle(4);
    let id = created(&e, x, 0).unwrap();
    let p = h.project();
    let v = view(&p, id);
    assert!(!v.creation_template_seen, "no requested list, nothing seen");
    assert!(!v.keypair_private, "a single creation is no pair half");
    // A keypair: slot 0 public, slot 1 private, each with its own
    // template seen.
    let mut h = Hist::qualified();
    h.run(1, open_in(slot(SLOT1)), 2, ok().session_out(SA));
    let public = attrs(&[scalar(CKA_CLASS, 2), scalar(CKA_KEY_TYPE, 0x41)]);
    let private = attrs(&[scalar(CKA_CLASS, 3), scalar(CKA_KEY_TYPE, 0x41)]);
    let x = h.run(
        3,
        call("C_GenerateKeyPair")
            .on(SA)
            .request(0, public)
            .request(1, private),
        4,
        ok().result(0, H1).result(1, H2),
    );
    let e = h.settle(4);
    let public_id = created(&e, x, 0).unwrap();
    let private_id = created(&e, x, 1).unwrap();
    let p = h.project();
    let public_view = view(&p, public_id);
    let private_view = view(&p, private_id);
    assert!(
        public_view.creation_template_seen,
        "the public half saw its template"
    );
    assert!(!public_view.keypair_private, "slot 0 is the public half");
    assert!(
        private_view.creation_template_seen,
        "the private half saw its template"
    );
    assert!(private_view.keypair_private, "slot 1 is the private half");
}

// Fix round 4 (t3 M3): a creation template with a read failure
// records `creation_partly_read` and never `creation_template_seen`;
// its observed cells still promote.
#[test]
fn newsite_created_partly_read_template_records_its_failure() {
    let mut h = Hist::qualified();
    h.run(1, open_in(slot(SLOT1)), 2, ok().session_out(SA));
    let template = AttributeList::with_flags(
        &[scalar(CKA_CLASS, 3), scalar(CKA_KEY_TYPE, 0x41)],
        false,
        true,
    );
    let x = h.run(3, create(SA).request(0, template), 4, ok().result(0, H1));
    let e = h.settle(4);
    let id = created(&e, x, 0).unwrap();
    let p = h.project();
    let v = view(&p, id);
    assert!(v.creation_partly_read, "the read failure is recorded");
    assert!(!v.creation_template_seen, "a failed template is not seen");
    assert!(!v.creation_truncated, "a read failure is not a truncation");
    assert_eq!(
        v.established.field(SafeAttributeKind::KeyType),
        scalar_field(0x41),
        "the observed type still promotes"
    );
}

// Keymeta §6/K5 source twin: a promoted fact never keeps its source
// past a conflict. The AES size promotes with `creation_success`; a
// later query disagreeing on the size conflicts the field, and the
// contradicted value's provenance clears (fail-closed state, never
// a stale `Some` behind the render mask).
#[test]
fn newsite_promoted_field_conflicting_query_clears_source() {
    let mut h = Hist::qualified();
    h.run(1, open_in(slot(SLOT1)), 2, ok().session_out(SA));
    let template = attrs(&[
        scalar(CKA_CLASS, 4),
        scalar(CKA_KEY_TYPE, 0x1f),
        scalar(CKA_VALUE_LEN, 32),
    ]);
    let x = h.run(3, create(SA).request(0, template), 4, ok().result(0, H1));
    h.run(
        5,
        get_attrs(SA, H1),
        6,
        ok().attrs(attrs(&[scalar(CKA_VALUE_LEN, 16)])),
    );
    let e = h.settle(6);
    let id = created(&e, x, 0).unwrap();
    let p = h.project();
    let v = view(&p, id);
    assert_eq!(
        v.established.field(SafeAttributeKind::ValueLen),
        FieldState::Conflict(Some(FieldValue::Scalar(32))),
        "the disagreeing query conflicts the promoted size"
    );
    assert_eq!(
        v.established.source(SafeAttributeKind::ValueLen),
        None,
        "a conflicted field carries no source"
    );
}

// Keymeta §6/K5 source twin: invalidation clears every promoted
// source. A `C_SetAttributeValue` success invalidates the view's
// established facts, and no invalidated slot keeps pointing at its
// old proof.
#[test]
fn newsite_promoted_fields_invalidated_by_set_attributes_clear_sources() {
    let mut h = Hist::qualified();
    h.run(1, open_in(slot(SLOT1)), 2, ok().session_out(SA));
    let template = attrs(&[
        scalar(CKA_CLASS, 4),
        scalar(CKA_KEY_TYPE, 0x1f),
        scalar(CKA_VALUE_LEN, 32),
    ]);
    let x = h.run(3, create(SA).request(0, template), 4, ok().result(0, H1));
    h.run(5, call("C_SetAttributeValue").on(SA).input(0, H1), 6, ok());
    let e = h.settle(6);
    let id = created(&e, x, 0).unwrap();
    let p = h.project();
    let v = view(&p, id);
    for kind in [
        SafeAttributeKind::Class,
        SafeAttributeKind::KeyType,
        SafeAttributeKind::ValueLen,
    ] {
        assert!(
            matches!(v.established.field(kind), FieldState::Invalidated(_)),
            "{kind:?}: the mutation invalidates the promoted fact"
        );
        assert_eq!(
            v.established.source(kind),
            None,
            "{kind:?}: an invalidated field carries no source"
        );
    }
}

// Keymeta §6/K5 source twin: a confirming query keeps the first
// establisher. The AES size promotes with `creation_success`; a
// later query agreeing on the size leaves the value — and its
// promotion source — untouched (a fact never changes source
// silently).
#[test]
fn newsite_confirming_query_keeps_first_establisher_source() {
    let mut h = Hist::qualified();
    h.run(1, open_in(slot(SLOT1)), 2, ok().session_out(SA));
    let template = attrs(&[
        scalar(CKA_CLASS, 4),
        scalar(CKA_KEY_TYPE, 0x1f),
        scalar(CKA_VALUE_LEN, 32),
    ]);
    let x = h.run(3, create(SA).request(0, template), 4, ok().result(0, H1));
    h.run(
        5,
        get_attrs(SA, H1),
        6,
        ok().attrs(attrs(&[scalar(CKA_VALUE_LEN, 32)])),
    );
    let e = h.settle(6);
    let id = created(&e, x, 0).unwrap();
    let p = h.project();
    let v = view(&p, id);
    assert_eq!(
        v.established.field(SafeAttributeKind::ValueLen),
        scalar_field(32),
        "the agreeing query keeps the promoted size"
    );
    assert_eq!(
        v.established.source(SafeAttributeKind::ValueLen),
        Some(FieldSource::CreationSuccess),
        "the agreeing query keeps the promotion source"
    );
}

// Keymeta §6 negative twin: a class-0 data object never labels. The
// finite template facts still establish (class, type, size), but no
// label joins under the data class — for a secret-key type as for
// an asymmetric type.
#[test]
fn newsite_created_data_object_stays_unlabeled() {
    for (key_type, size_selector, size, size_kind, case) in [
        (
            0x1fu16,
            CKA_VALUE_LEN,
            32u64,
            SafeAttributeKind::ValueLen,
            "data object with an AES triple",
        ),
        (
            0x00u16,
            CKA_MODULUS_BITS,
            2048u64,
            SafeAttributeKind::ModulusBits,
            "data object with an RSA triple",
        ),
    ] {
        let mut h = Hist::qualified();
        h.run(1, open_in(slot(SLOT1)), 2, ok().session_out(SA));
        let template = attrs(&[
            scalar(CKA_CLASS, 0),
            scalar(CKA_KEY_TYPE, u64::from(key_type)),
            scalar(size_selector, size),
        ]);
        let x = h.run(3, create(SA).request(0, template), 4, ok().result(0, H1));
        let e = h.settle(4);
        let id = created(&e, x, 0).unwrap();
        let p = h.project();
        let v = view(&p, id);
        assert_eq!(
            v.established.field(SafeAttributeKind::Class),
            scalar_field(0),
            "{case}: creation result establishes the data class"
        );
        assert_eq!(
            v.established.field(SafeAttributeKind::KeyType),
            scalar_field(key_type),
            "{case}: creation result establishes the key type"
        );
        assert_eq!(
            v.established.field(size_kind),
            scalar_field(size as u16),
            "{case}: creation result establishes the size"
        );
        assert_eq!(v.label, None, "{case}: a data object never labels");
    }
}

/// A rendered observations section must qualify downstream: feed
/// it through `scripts/qualify-key-operations.py`'s `check_section`
/// (strict shape plus the version/content gates) and require
/// acceptance. The script path resolves from the crate root, so the
/// check runs wherever the test binary runs.
fn assert_section_qualifies(rendered: &serde_json::Value) {
    run_qualifier_check(rendered, true);
}

/// The bridge is non-vacuous: the same section with its version
/// bumped to v6 (no visible v6 content) must refuse.
fn assert_bumped_v6_section_refuses(rendered: &serde_json::Value) {
    let mut bumped = rendered.clone();
    bumped["version"] = serde_json::json!(6);
    run_qualifier_check(&bumped, false);
}

fn run_qualifier_check(rendered: &serde_json::Value, expect_pass: bool) {
    const DRIVER: &str = r#"
import importlib.util
import json
import sys
spec = importlib.util.spec_from_file_location("r3_qualifier", sys.argv[2])
module = importlib.util.module_from_spec(spec)
spec.loader.exec_module(module)
with open(sys.argv[1], encoding="utf-8") as stream:
    section = json.load(stream)
try:
    module.check_section(section)
except Exception as error:
    print(f"REFUSED: {error}", file=sys.stderr)
    sys.exit(1)
print("QUALIFIED")
"#;
    let root = std::path::PathBuf::from(env!("CARGO_MANIFEST_DIR"));
    let script = root.join("scripts/qualify-key-operations.py");
    assert!(
        script.is_file(),
        "the qualifier script ships with the crate: {}",
        script.display()
    );
    let dir = tempfile::tempdir().expect("qualifier scratch dir");
    let section_path = dir.path().join("section.json");
    std::fs::write(
        &section_path,
        serde_json::to_string(rendered).expect("the section serializes"),
    )
    .expect("write the section");
    let output = std::process::Command::new("python3")
        .args(["-I", "-c", DRIVER])
        .arg(&section_path)
        .arg(&script)
        .output()
        .expect("run the qualifier");
    let stderr = String::from_utf8_lossy(&output.stderr);
    if expect_pass {
        assert!(
            output.status.success(),
            "the committed section qualifies: {stderr}"
        );
    } else {
        assert!(
            !output.status.success() && stderr.contains("REFUSED"),
            "a contentless v6 section refuses: status={} stderr={stderr}",
            output.status
        );
    }
}

// A truncated creation whose established facts are all invalidated
// selects v6 from hidden state alone: the row carries only
// old-vocabulary requested values, invalidated established fields
// (no sources, no reasons) and no label — nothing the qualifier's
// visible-content rule accepts. The version must follow visible
// content: v6 with nothing v6 in it is rejected downstream.
#[test]
fn newsite_truncated_invalidated_row_is_not_contentless_v6() {
    use crate::key_operation_projection::producer::commit;
    use crate::key_operation_projection::{
        OBSERVATIONS_VERSION_V5, is_newsite_curve_name, is_newsite_metadata_label,
        object_observations_json, observations_version,
    };
    use crate::semantics_key_use::{JointStaging, KeyUseReducer};
    let mut h = Hist::qualified();
    h.run(1, open_in(slot(SLOT1)), 2, ok().session_out(SA));
    // All seven safe kinds in the first eight cells (old vocabulary
    // throughout), with a conflicting ninth cell past the window.
    let template = attrs(&[
        scalar(CKA_CLASS, 4),
        scalar(CKA_KEY_TYPE, 0x1f),
        scalar(CKA_VALUE_LEN, 32),
        scalar(CKA_TOKEN, 1),
        scalar(CKA_MODULUS_BITS, 2048),
        AttrObservation::curve(CKA_EC_PARAMS, &SECP256R1, LinuxLayout::Lp64),
        scalar(CKA_PARAMETER_SET, 1),
        scalar(CKA_ID, 7),
        scalar(CKA_VALUE_LEN, 48),
    ]);
    let x = h.run(3, create(SA).request(0, template), 4, ok().result(0, H1));
    h.run(5, call("C_SetAttributeValue").on(SA).input(0, H1), 6, ok());
    let e = h.settle(6);
    let id = created(&e, x, 0).unwrap();
    let projection = h.project();
    let v = view(&projection, id);
    assert!(
        v.creation_truncated,
        "the nine-slot template records its truncation"
    );
    for kind in [
        SafeAttributeKind::Class,
        SafeAttributeKind::KeyType,
        SafeAttributeKind::ValueLen,
        SafeAttributeKind::ModulusBits,
        SafeAttributeKind::EcParams,
        SafeAttributeKind::ParameterSet,
    ] {
        assert!(
            matches!(v.established.field(kind), FieldState::Invalidated(_)),
            "{kind:?}: the mutation invalidates the promoted fact"
        );
        assert_eq!(
            v.established.source(kind),
            None,
            "{kind:?}: an invalidated field carries no source"
        );
    }
    assert_eq!(v.label, None, "no established fact survives to label");
    // The committed section selects no v6 from the hidden truncation
    // flag alone: the version follows visible content, and this row's
    // only newer content is the parameter set, so exactly v5.
    let staging = JointStaging::select_s1_only();
    let keyuse = KeyUseReducer::new();
    let committed = commit(1, &[&staging], &projection, &keyuse);
    assert_eq!(
        observations_version(&committed),
        OBSERVATIONS_VERSION_V5,
        "a row with only pqc-visible content selects exactly v5"
    );
    let rendered = object_observations_json(&committed);
    assert_eq!(
        rendered["objects"].as_array().map(Vec::len),
        Some(1),
        "the created object renders one row"
    );
    let row = &rendered["objects"][0];
    let visible = row["label"].as_str().is_some_and(is_newsite_metadata_label)
        || ["requested", "established"].iter().any(|block| {
            let block = &row[block];
            block["key_type"]["value"] == 66
                || block["value_len"]["value"] == 12
                || block["value_len"]["value"] == 48
                || block["ec_params"]["value"]
                    .as_str()
                    .is_some_and(is_newsite_curve_name)
                || [
                    "class",
                    "key_type",
                    "token",
                    "value_len",
                    "modulus_bits",
                    "ec_params",
                    "parameter_set",
                ]
                .iter()
                .any(|name| {
                    block[name]
                        .get("source")
                        .and_then(serde_json::Value::as_str)
                        == Some("creation_success")
                        || block[name]
                            .get("reason")
                            .is_some_and(|reason| !reason.is_null())
                })
        });
    assert!(
        !visible,
        "the row carries no visible v6 content: version={} row={row}",
        rendered["version"],
    );
    assert_section_qualifies(&rendered);
    assert_bumped_v6_section_refuses(&rendered);
}

// The version follows visible content: a truncated creation whose
// established facts are all invalidated renders old-vocabulary
// requested values, sourceless reasonless invalidated fields and no
// label — nothing v6 — so the committed section selects no v6 from
// the hidden truncation flag alone, and the row downstream never
// faces the v6 visible-content gate with nothing in it.
#[test]
fn newsite_truncated_invalidated_row_selects_version_by_visible_content() {
    use crate::key_operation_projection::producer::commit;
    use crate::key_operation_projection::{
        OBSERVATIONS_VERSION_V5, is_newsite_curve_name, is_newsite_metadata_label,
        object_observations_json, observations_version,
    };
    use crate::semantics_key_use::{JointStaging, KeyUseReducer};
    let mut h = Hist::qualified();
    h.run(1, open_in(slot(SLOT1)), 2, ok().session_out(SA));
    let template = attrs(&[
        scalar(CKA_CLASS, 4),
        scalar(CKA_KEY_TYPE, 0x1f),
        scalar(CKA_VALUE_LEN, 32),
        scalar(CKA_TOKEN, 1),
        scalar(CKA_MODULUS_BITS, 2048),
        AttrObservation::curve(CKA_EC_PARAMS, &SECP256R1, LinuxLayout::Lp64),
        scalar(CKA_PARAMETER_SET, 1),
        scalar(CKA_ID, 7),
        scalar(CKA_VALUE_LEN, 48),
    ]);
    let x = h.run(3, create(SA).request(0, template), 4, ok().result(0, H1));
    h.run(5, call("C_SetAttributeValue").on(SA).input(0, H1), 6, ok());
    let e = h.settle(6);
    let id = created(&e, x, 0).unwrap();
    let projection = h.project();
    let v = view(&projection, id);
    assert!(
        v.creation_truncated,
        "the nine-slot template records its truncation"
    );
    assert_eq!(v.label, None, "no established fact survives to label");
    let staging = JointStaging::select_s1_only();
    let keyuse = KeyUseReducer::new();
    let committed = commit(1, &[&staging], &projection, &keyuse);
    assert_eq!(
        observations_version(&committed),
        OBSERVATIONS_VERSION_V5,
        "a row with only pqc-visible content selects exactly v5"
    );
    let rendered = object_observations_json(&committed);
    assert_eq!(
        rendered["version"], OBSERVATIONS_VERSION_V5,
        "the rendered section carries the content-selected version"
    );
    let row = &rendered["objects"][0];
    let visible = row["label"].as_str().is_some_and(is_newsite_metadata_label)
        || ["requested", "established"].iter().any(|block| {
            let block = &row[block];
            block["key_type"]["value"] == 66
                || block["value_len"]["value"] == 12
                || block["value_len"]["value"] == 48
                || block["ec_params"]["value"]
                    .as_str()
                    .is_some_and(is_newsite_curve_name)
                || [
                    "class",
                    "key_type",
                    "token",
                    "value_len",
                    "modulus_bits",
                    "ec_params",
                    "parameter_set",
                ]
                .iter()
                .any(|name| {
                    block[name]
                        .get("source")
                        .and_then(serde_json::Value::as_str)
                        == Some("creation_success")
                        || block[name]
                            .get("reason")
                            .is_some_and(|reason| !reason.is_null())
                })
        });
    assert!(
        !visible,
        "the row carries no visible v6 content: version={} row={row}",
        rendered["version"],
    );
    assert_section_qualifies(&rendered);
    assert_bumped_v6_section_refuses(&rendered);
}
