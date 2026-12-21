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
