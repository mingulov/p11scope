//! SPDX-License-Identifier: GPL-3.0-or-later
//! SPDX-FileCopyrightText: 2026 Denis Mingulov <denis@mingulov.com>
//! split-from: src/discovery/caller_registry/instance_input.rs

use super::*;
use crate::discovery::caller_registry::RegistryLimits;
use crate::semantics_objects::journal::tests::AttestationFixture;
use crate::semantics_objects::journal::{
    BirthKind, BootstrapReceipt, JournalAdapter, JournalLimits, SessionClosureGrant,
};

const PLAN_TEXT: &str = "per-key tracking is off; this capture keeps S1 mechanisms and API results";
const MECHANISM: u64 = 0x40;
const RV_OK: u64 = 0;
const RV_SIGNATURE_INVALID: u64 = 0xc0;

struct UnlinkedScene {
    registry: CallerRegistry,
    domain: NativeDomainId,
    caller: CallerId,
    module: ModuleKey,
    next_id: u32,
    next_ordinal: u64,
}

impl UnlinkedScene {
    fn new() -> Self {
        let mut registry =
            CallerRegistry::new(RegistryLimits::new(8, 8, 8, 8, 8, 8).expect("limits"));
        let domain = NativeDomainId::try_mint().expect("fresh domain");
        let caller = CallerId(7);
        let module = ModuleKey::Physical {
            dev_major: 1,
            dev_minor: 2,
            ino: 3,
            sha256: None,
        };
        registry.scripted_module_edge(module.clone(), caller);
        Self {
            registry,
            domain,
            caller,
            module,
            next_id: 0,
            next_ordinal: 1,
        }
    }

    fn key(&self, router: u64) -> InstanceKey {
        InstanceKey::scripted(
            self.domain,
            ImageIdentity {
                task_cookie: 100 + router,
                exec_id: 1,
            },
            InstanceId::from_raw(router),
            self.module.clone(),
        )
    }

    fn register(&mut self, router: u64) -> (InstanceKey, RegistryInstanceId) {
        let key = self.key(router);
        let id = RegistryInstanceId::from_raw(self.next_id);
        self.next_id += 1;
        self.registry
            .note_instance(AdmittedInstance::scripted(key.clone(), self.caller));
        self.registry.publish();
        assert!(
            self.registry.feed_mode_for_test(id).is_some(),
            "registration retains the instance"
        );
        (key, id)
    }

    fn observe(&mut self, key: &InstanceKey, facts: SemanticCall) {
        let ordinal = self.next_ordinal;
        self.next_ordinal += 1;
        self.registry
            .observe_instance_semantic(AdmittedInstanceCall::scripted(
                key.clone(),
                self.caller,
                ordinal,
                facts,
            ));
    }
}

fn s1_call(function: &str, rv: u64, mechanism: u64) -> SemanticCall {
    use p11scope_ebpf_common::capture;
    SemanticCall {
        function: function.into(),
        rv,
        session: 7,
        mechanism,
        capture: capture::MECHANISM_VALUE | capture::OUTPUT_NON_NULL,
        ..SemanticCall::default()
    }
}

/// One attested birth receipt, minted like the Joint scenes: real
/// fixture admission, real key attestation, scripted receipt.
fn birth_receipt() -> BootstrapReceipt {
    birth_receipt_with_cut(0)
}

/// Same, with a scripted birth cut (a journal consumption
/// ordinal, never an H0 position).
fn birth_receipt_with_cut(cut: u64) -> BootstrapReceipt {
    let mut fixture = AttestationFixture::new(ImageIdentity {
        task_cookie: 71,
        exec_id: 0,
    });
    let mut adapter = JournalAdapter::new(JournalLimits::policy());
    let grant = SessionClosureGrant::observe(fixture.attachment());
    let _ = adapter.install_closure_grant(&grant);
    let admitted = fixture.admit_function("C_SignInit");
    let proof = adapter.attest_key(&admitted).expect("key attests");
    BootstrapReceipt::scripted(
        proof,
        BirthKind::ExecMarker,
        cut,
        fixture.attachment().generation(),
    )
}

fn edge_semantics(
    scene: &UnlinkedScene,
    id: RegistryInstanceId,
) -> &crate::semantics_edge::EdgeSemantics {
    scene
        .registry
        .instance_semantic_edges()
        .find(|record| record.id == id)
        .expect("edge retained")
        .semantics
        .as_ref()
        .expect("S1 materialized")
}

/// The installed birth receipt on an unlinked attachment selects no
/// Joint feed: the instance stays S1Only, S1 reduces directly, and
/// API returns and mechanisms are exact.
#[test]
fn joint_birth_on_unlinked_journal_installs_no_feed() {
    let mut scene = UnlinkedScene::new();
    scene.registry.note_journal_linked(false);
    let receipt = birth_receipt();
    let key = scene.key(1);
    assert!(
        scene.registry.install_joint_receipt(key.clone(), receipt),
        "install fits the instance bound"
    );
    let (_, id) = scene.register(1);
    assert_eq!(
        scene.registry.feed_mode_for_test(id),
        Some(FeedMode::S1Only),
        "no Joint feed on an unlinked journal"
    );
    assert_eq!(scene.registry.joint_feeds(), 0);
    let calls = [
        s1_call("C_SignInit", RV_OK, MECHANISM),
        s1_call("C_Sign", RV_OK, MECHANISM),
        s1_call("C_VerifyInit", RV_OK, MECHANISM),
        s1_call("C_Verify", RV_SIGNATURE_INVALID, MECHANISM),
    ];
    let mut direct = EdgeSemantics::default();
    for facts in &calls {
        scene.observe(&key, facts.clone());
        let origin = EffectOrigin::from(facts);
        direct.observe_with_effects(facts, &origin, &mut NoSink);
    }
    scene.registry.publish();
    let edge = edge_semantics(&scene, id);
    assert_eq!(
        (edge.calls(), direct.calls()),
        (4, 4),
        "S1 reduced directly, nothing staged"
    );
    assert_eq!(edge.completed(), direct.completed());
    assert_eq!(edge.failed(), direct.failed());
    assert_eq!(
        edge.mechanisms().len(),
        direct.mechanisms().len(),
        "mechanisms exact"
    );
    for (mechanism, row) in direct.mechanisms() {
        let kept = edge
            .mechanisms()
            .get(mechanism)
            .expect("same mechanism row");
        assert_eq!((kept.calls, kept.errors), (row.calls, row.errors));
        assert_eq!(kept.returns, row.returns);
    }
    let record = scene
        .registry
        .instance_semantic_edges()
        .find(|record| record.id == id)
        .expect("edge retained");
    assert_eq!(record.api_returns, Some(4), "API returns exact");
}

/// Backstop twin: a stray grant on an unlinked attachment routes to
/// S1Only, counts, and discloses — and S1 calls still reduce.
#[test]
fn unlinked_stray_grant_backstop_routes_s1only() {
    let mut scene = UnlinkedScene::new();
    scene.registry.note_journal_linked(false);
    let receipt = birth_receipt();
    let key = scene.key(1);
    assert!(scene.registry.install_joint_receipt(key.clone(), receipt));
    let (_, id) = scene.register(1);
    assert_eq!(
        scene.registry.feed_mode_for_test(id),
        Some(FeedMode::S1Only)
    );
    assert_eq!(scene.registry.joint_feeds(), 0);
    assert_eq!(scene.registry.joint_backstop_routed(), 1);
    scene.observe(&key, s1_call("C_Sign", RV_OK, MECHANISM));
    scene.registry.publish();
    let record = scene
        .registry
        .instance_semantic_edges()
        .find(|record| record.id == id)
        .expect("edge retained");
    assert_eq!(
        record.api_returns,
        Some(1),
        "the backstop never drops S1 calls"
    );
    assert_eq!(scene.registry.gaps().len(), 1);
    assert_eq!(scene.registry.gaps()[0].reason, "joint_journal_unavailable");
    assert_eq!(scene.registry.gaps()[0].subject, PLAN_TEXT);
}

/// R-59: one call refused for an unproven instance balances q2 only
/// with the per-call instance-refusal term. A registration refusal
/// pushes the same named gap row but counts nothing: gap repeats
/// are not a call counter.
#[test]
fn refused_instance_call_balances_q2_only_with_the_instance_term() {
    let mut scene = UnlinkedScene::new();
    // A registration refusal pushes the refused-instance row yet
    // counts no call: the row mixes registration and per-call
    // pushes, so it can never serve the equation.
    let stranger = CallerId(99);
    scene
        .registry
        .note_instance(AdmittedInstance::scripted(scene.key(3), stranger));
    scene.registry.publish();
    assert!(
        scene.registry.gaps().iter().any(|gap| {
            gap.subject == "instance semantics refused" && gap.caller == Some(stranger)
        }),
        "the refused registration discloses its gap"
    );
    assert_eq!(
        scene.registry.instance_calls_refused(stranger),
        0,
        "a refused registration counts no refused call"
    );
    assert_eq!(
        scene.registry.instance_calls_refused(scene.caller),
        0,
        "no call refused yet"
    );
    // The one entered call: no instance was ever admitted under its
    // key, so the call refuses for an unproven instance.
    let missing = scene.key(9);
    scene.observe(&missing, s1_call("C_Sign", RV_OK, MECHANISM));
    scene.registry.publish();
    let caller = scene.caller;
    assert!(
        scene.registry.gaps().iter().any(|gap| {
            gap.subject == "instance semantics refused"
                && gap.reason == "instance_unproven"
                && gap.caller == Some(caller)
        }),
        "the refused call discloses instance_unproven"
    );
    let entered = 1u64;
    let api: u64 = scene
        .registry
        .instance_semantic_edges()
        .map(|record| record.api_returns.unwrap_or(0))
        .sum();
    // No lane drains in this scene, so nothing sheds; the equation
    // still names the term it would occupy.
    let shed = 0u64;
    let slot = scene
        .registry
        .gaps()
        .iter()
        .filter(|gap| gap.subject == "semantic input refused" && gap.reason == "slot")
        .count() as u64;
    let inst = scene.registry.instance_calls_refused(caller);
    assert_eq!(api, 0, "the refused call never applies");
    assert_eq!(slot, 0, "no slot refusal staged");
    assert_eq!(inst, 1, "the refused call counts exactly once");
    assert_ne!(
        entered,
        api + shed + slot,
        "without the instance term the call is lost"
    );
    assert_eq!(
        entered,
        api + shed + slot + inst,
        "every entered call is attributed, slot-refused, disclosed-shed or instance-refused"
    );
}

/// The second pre-application refusal: a call for an instance bound
/// to another caller refuses without applying and counts once.
#[test]
fn caller_mismatched_call_counts_as_an_instance_refusal() {
    let mut scene = UnlinkedScene::new();
    let (key, _) = scene.register(1);
    let other = CallerId(11);
    scene
        .registry
        .scripted_module_edge(scene.module.clone(), other);
    scene
        .registry
        .observe_instance_semantic(AdmittedInstanceCall::scripted(
            key,
            other,
            1,
            s1_call("C_Sign", RV_OK, MECHANISM),
        ));
    scene.registry.publish();
    assert!(
        scene.registry.gaps().iter().any(|gap| {
            gap.subject == "instance semantics refused"
                && gap.reason == "caller_unbound"
                && gap.caller == Some(other)
        }),
        "the mismatched call discloses caller_unbound"
    );
    let api: u64 = scene
        .registry
        .instance_semantic_edges()
        .map(|record| record.api_returns.unwrap_or(0))
        .sum();
    assert_eq!(api, 0, "the mismatched call never applies");
    assert_eq!(
        scene.registry.instance_calls_refused(other),
        1,
        "the mismatched call counts exactly once"
    );
    assert_eq!(
        scene.registry.instance_calls_refused(scene.caller),
        0,
        "the bound caller counts nothing"
    );
}

/// The exp-h8-born shape (bare CALL rows, no journal seals) on an
/// unlinked lane publishes at once: one publish drains every staged
/// mutation, no Joint staging waits, S1 is exact, and the
/// observations are immediately available as unavailable.
#[test]
fn unlinked_journal_lane_publishes_without_waiting() {
    let mut scene = UnlinkedScene::new();
    scene.registry.note_journal_linked(false);
    let receipt = birth_receipt();
    let key = scene.key(1);
    assert!(scene.registry.install_joint_receipt(key.clone(), receipt));
    let (_, id) = scene.register(1);
    for facts in [
        s1_call("C_SignInit", RV_OK, MECHANISM),
        s1_call("C_Sign", RV_OK, MECHANISM),
        s1_call("C_SignInit", RV_OK, MECHANISM),
        s1_call("C_Sign", RV_OK, MECHANISM),
    ] {
        scene.observe(&key, facts);
    }
    let applied = scene.registry.publish();
    assert!(applied > 0, "one publish drains the staged lane");
    assert_eq!(
        scene.registry.publish(),
        0,
        "nothing pends behind a second publish: no wedge"
    );
    assert_eq!(scene.registry.joint_feeds(), 0);
    assert_eq!(edge_semantics(&scene, id).calls(), 4);
    let observations = scene.registry.joint_observations(1);
    assert_eq!(
        observations.status,
        crate::key_operation_projection::ObsStatus::Unavailable
    );
    assert_eq!(observations.reason, "journal_unavailable");
}

/// One thousand births on an unlinked lane: every stray routes
/// through the backstop counter, but the lane discloses once.
#[test]
fn unlinked_journal_discloses_once_per_lane() {
    let mut scene = UnlinkedScene::new();
    scene.registry.note_journal_linked(false);
    let receipt = birth_receipt();
    for router in 1..=1000u64 {
        let key = scene.key(router);
        assert!(scene.registry.install_joint_receipt(key.clone(), receipt));
        let (_, id) = scene.register(router);
        assert_eq!(
            scene.registry.feed_mode_for_test(id),
            Some(FeedMode::S1Only)
        );
    }
    assert_eq!(scene.registry.joint_feeds(), 0);
    assert_eq!(scene.registry.joint_backstop_routed(), 1000);
    // Publication drains a snapshot, so a trailing publish proves no
    // further disclosure was staged behind the thousandth birth.
    assert_eq!(scene.registry.publish(), 0, "no trailing disclosure");
    assert_eq!(scene.registry.gaps().len(), 1, "exactly one gap");
    assert_eq!(scene.registry.gaps()[0].reason, "joint_journal_unavailable");
    assert_eq!(scene.registry.gaps()[0].subject, PLAN_TEXT);
    assert_eq!(scene.registry.gap_repeats(), &[1], "disclosed once");
}

/// Healthy twin: the #[cfg(test)] seal stays journal-linked, and a
/// birth receipt on a linked attachment still selects Joint.
#[test]
fn linked_journal_test_seal_still_selects_joint() {
    let fixture = AttestationFixture::new(ImageIdentity {
        task_cookie: 71,
        exec_id: 0,
    });
    assert!(
        fixture.attachment().journal_linked(),
        "the test sealer stays journal-linked for 0.6.0 suites"
    );
    let mut scene = UnlinkedScene::new();
    scene
        .registry
        .note_journal_linked(fixture.attachment().journal_linked());
    let receipt = birth_receipt();
    let key = scene.key(1);
    assert!(scene.registry.install_joint_receipt(key.clone(), receipt));
    let (_, id) = scene.register(1);
    assert_eq!(
        scene.registry.feed_mode_for_test(id),
        Some(FeedMode::Joint),
        "a linked attachment still selects Joint"
    );
    assert_eq!(scene.registry.joint_feeds(), 1);
}

/// Truth table for the batch-wide duplicate skip: an unheld
/// key and an S1Only-held key re-offer (the per-key path
/// would install or defer them); a Joint-held key never does
/// (the per-key path would leave the healthy duplicate
/// final). A key held under another caller reads as held
/// too: its duplicate is final there as well.
#[test]
fn held_feed_probe_skips_only_non_s1only_duplicates() {
    let mut scene = UnlinkedScene::new();
    let fresh = scene.key(1);
    let fresh_input =
        AdmittedInstanceCall::scripted(fresh, scene.caller, 1, s1_call("C_Sign", RV_OK, MECHANISM));
    assert!(
        !scene.registry.held_feed_is_not_s1only(&fresh_input),
        "an unheld key still re-offers"
    );
    let (s1_key, s1_id) = scene.register(2);
    assert_eq!(
        scene.registry.feed_mode_for_test(s1_id),
        Some(FeedMode::S1Only),
        "drained without a receipt"
    );
    let s1_input = AdmittedInstanceCall::scripted(
        s1_key.clone(),
        scene.caller,
        2,
        s1_call("C_Sign", RV_OK, MECHANISM),
    );
    assert!(
        !scene.registry.held_feed_is_not_s1only(&s1_input),
        "an S1Only-held key still re-offers"
    );
    let receipt = birth_receipt();
    let joint_key = scene.key(3);
    assert!(
        scene
            .registry
            .install_joint_receipt(joint_key.clone(), receipt),
        "the grant installs"
    );
    scene
        .registry
        .note_instance(AdmittedInstance::scripted(joint_key.clone(), scene.caller));
    scene.registry.publish();
    assert_eq!(
        scene
            .registry
            .feed_mode_for_test(RegistryInstanceId::from_raw(1)),
        Some(FeedMode::Joint),
        "drained with a receipt on a linked journal"
    );
    let joint_input = AdmittedInstanceCall::scripted(
        joint_key,
        scene.caller,
        3,
        s1_call("C_Sign", RV_OK, MECHANISM),
    );
    assert!(
        scene.registry.held_feed_is_not_s1only(&joint_input),
        "a Joint-held key is a healthy duplicate"
    );
    let foreign_input = AdmittedInstanceCall::scripted(
        s1_key,
        CallerId(99),
        4,
        s1_call("C_Sign", RV_OK, MECHANISM),
    );
    assert!(
        scene.registry.held_feed_is_not_s1only(&foreign_input),
        "a key held under another caller is a final duplicate"
    );
}

/// Truth table for the shared healthy-duplicate probe: only a
/// Joint-held key that can no longer upgrade is final. The
/// upgrade row is the batch-deferral trap: an untouched S1Only
/// key holding its late grant reads held (the grant exception)
/// yet stays upgrade-eligible, so the probe says re-offer —
/// exactly as the per-key path decides.
#[test]
fn healthy_duplicate_probe_reoffers_upgrade_eligible_births() {
    let mut scene = UnlinkedScene::new();
    scene.registry.note_journal_linked(true);
    // Unheld and plain-S1Only keys re-offer.
    let fresh = scene.key(1);
    let fresh_input =
        AdmittedInstanceCall::scripted(fresh, scene.caller, 1, s1_call("C_Sign", RV_OK, MECHANISM));
    assert!(
        !scene.registry.held_feed_is_healthy_duplicate(&fresh_input),
        "an unheld key still re-offers"
    );
    let (plain_key, _) = scene.register(2);
    let plain_input = AdmittedInstanceCall::scripted(
        plain_key,
        scene.caller,
        2,
        s1_call("C_Sign", RV_OK, MECHANISM),
    );
    assert!(
        !scene.registry.held_feed_is_healthy_duplicate(&plain_input),
        "an S1Only-held key without a grant still re-offers"
    );
    // The trap: S1Only plus a held late grant reads held, yet the
    // key upgrades, so it is not a healthy duplicate.
    let late_key = scene.key(3);
    scene
        .registry
        .note_instance(AdmittedInstance::scripted(late_key.clone(), scene.caller));
    scene.registry.publish();
    assert!(
        scene
            .registry
            .install_joint_receipt(late_key.clone(), birth_receipt()),
        "the late grant installs"
    );
    let late_input = AdmittedInstanceCall::scripted(
        late_key,
        scene.caller,
        3,
        s1_call("C_Sign", RV_OK, MECHANISM),
    );
    assert!(
        scene.registry.held_feed_is_not_s1only(&late_input),
        "the held grant flips the S1Only read"
    );
    assert!(
        !scene.registry.held_feed_is_healthy_duplicate(&late_input),
        "an upgrade-eligible birth re-offers"
    );
    // A Joint-held key is the only final duplicate.
    let joint_key = scene.key(4);
    assert!(
        scene
            .registry
            .install_joint_receipt(joint_key.clone(), birth_receipt()),
        "the twin grant installs"
    );
    scene
        .registry
        .note_instance(AdmittedInstance::scripted(joint_key.clone(), scene.caller));
    scene.registry.publish();
    let joint_input = AdmittedInstanceCall::scripted(
        joint_key,
        scene.caller,
        4,
        s1_call("C_Sign", RV_OK, MECHANISM),
    );
    assert!(
        scene.registry.held_feed_is_healthy_duplicate(&joint_input),
        "a Joint-held key is a healthy duplicate"
    );
}

/// Without a linked journal the observations read unavailable with
/// `journal_unavailable`; linked without births keeps 0.6.0's
/// `bootstrap_unavailable`. Status stays unavailable either way.
#[test]
fn reason_is_journal_unavailable_without_linked_journal() {
    use crate::key_operation_projection::{
        ObjectObservations, ObsStatus, object_observations_json,
    };
    let mut scene = UnlinkedScene::new();
    scene.registry.note_journal_linked(false);
    let observations = scene.registry.joint_observations(7);
    assert_eq!(observations.status, ObsStatus::Unavailable);
    assert_eq!(observations.reason, "journal_unavailable");
    assert!(observations.key_operations.is_empty());
    let json = object_observations_json(&observations);
    assert_eq!(json["status"], "unavailable");
    assert_eq!(json["reason"], "journal_unavailable");
    scene.registry.note_journal_linked(true);
    let linked = scene.registry.joint_observations(8);
    assert_eq!(linked.status, ObsStatus::Unavailable);
    assert_eq!(
        linked.reason, "bootstrap_unavailable",
        "linked without births keeps its 0.6.0 meaning"
    );
    let _ = ObjectObservations::unavailable(0, "journal_unavailable");
}

/// The commit entry takes its linkage from the derived `linked`
/// flag, never a literal: the unlinked arm must stay honest if
/// the branch condition ever moves.
#[test]
fn joint_observations_commit_derives_linkage_without_literals() {
    let production = include_str!(concat!(
        env!("CARGO_MANIFEST_DIR"),
        "/src/discovery/caller_registry/instance_input.rs"
    ))
    .split_once("fn joint_observations(")
    .unwrap()
    .1
    .split_once("\n    }\n")
    .unwrap()
    .0;
    assert!(
        production.contains("commit_with_journal_linked("),
        "the commit entry is pinned: {production}"
    );
    assert!(
        !production.contains("false"),
        "linkage derives from the linked flag, not a literal: {production}"
    );
}

/// The birth-capacity latch names the first `Capacity` arm and
/// freezes its table sizes: a later refusal at new sizes must
/// not overwrite it. Diagnostics only; the errors are unchanged.
#[test]
fn birth_capacity_latch_freezes_first_arm() {
    let mut scene = UnlinkedScene::new();
    assert!(scene.registry.first_birth_capacity().is_none());
    scene.registry.reference_instance_limit(1);
    scene.register(0);
    // Stage a second key without draining: the one record fills
    // the limit, so the new row cannot fit.
    let key1 = scene.key(1);
    scene
        .registry
        .note_instance(AdmittedInstance::scripted(key1.clone(), scene.caller));
    let input1 = AdmittedInstanceCall::scripted(key1, scene.caller, 1, s1_call("C_Sign", 0, 0));
    assert!(matches!(
        scene.registry.reserve_admitted_joint_receipt(&input1),
        Err(JointReceiptInstallRefusal::Capacity)
    ));
    let latched = scene
        .registry
        .first_birth_capacity()
        .expect("fits refusal latches");
    assert_eq!(latched.arm, "fits");
    assert_eq!(
        (latched.records, latched.grants, latched.negatives),
        (1, 0, 0)
    );
    // A second refusal at new sizes keeps the first snapshot.
    scene.registry.reference_instance_limit(2);
    scene.register(1);
    let key2 = scene.key(2);
    scene
        .registry
        .note_instance(AdmittedInstance::scripted(key2.clone(), scene.caller));
    let input2 = AdmittedInstanceCall::scripted(key2, scene.caller, 2, s1_call("C_Sign", 0, 0));
    assert!(matches!(
        scene.registry.reserve_admitted_joint_receipt(&input2),
        Err(JointReceiptInstallRefusal::Capacity)
    ));
    let kept = scene.registry.first_birth_capacity().expect("latch sticks");
    assert_eq!(kept.arm, "fits");
    assert_eq!((kept.records, kept.grants, kept.negatives), (1, 0, 0));
}

/// P6 wall: eight staged junk rows ahead of one genuine row
/// must not wall the genuine birth's fits assignment.
/// Scaled-down wall (limit 8, genuine ninth): same code path
/// as the live 4095-row wall. The drain fate per flavor is
/// pinned to document the accounting: bound churn mints
/// (real cap); drain-refused flavors (unbound caller,
/// unidentified module, zero cookie, caller-mismatched
/// re-registration, negative-blocked scope) must neither
/// mint nor consume a genuine row's slot.
#[test]
fn p6_genuine_birth_behind_churn_still_registers() {
    #[derive(Clone, Copy)]
    enum Flavor {
        BoundChurn,
        UnboundCaller,
        UnidentifiedModule,
        CookieZero,
        CallerMismatch,
        NegativeBlocked,
    }
    impl Flavor {
        fn name(self) -> &'static str {
            match self {
                Self::BoundChurn => "bound_churn",
                Self::UnboundCaller => "unbound_caller",
                Self::UnidentifiedModule => "unidentified_module",
                Self::CookieZero => "cookie_zero",
                Self::CallerMismatch => "caller_mismatch",
                Self::NegativeBlocked => "negative_blocked",
            }
        }
        fn junk(self, scene: &UnlinkedScene, i: u64) -> (InstanceKey, CallerId) {
            let image = |task_cookie| ImageIdentity {
                task_cookie,
                exec_id: 1,
            };
            match self {
                Self::BoundChurn => (
                    InstanceKey::scripted(
                        scene.domain,
                        image(777),
                        InstanceId::from_raw(i),
                        scene.module.clone(),
                    ),
                    scene.caller,
                ),
                Self::UnboundCaller => (
                    InstanceKey::scripted(
                        scene.domain,
                        image(777),
                        InstanceId::from_raw(1000 + i),
                        scene.module.clone(),
                    ),
                    CallerId(99),
                ),
                Self::UnidentifiedModule => (
                    InstanceKey::scripted(
                        scene.domain,
                        image(777),
                        InstanceId::from_raw(2000 + i),
                        ModuleKey::Unidentified {
                            path: format!("/junk/{i}"),
                        },
                    ),
                    scene.caller,
                ),
                Self::CookieZero => (
                    InstanceKey::scripted(
                        scene.domain,
                        image(0),
                        InstanceId::from_raw(3000 + i),
                        scene.module.clone(),
                    ),
                    scene.caller,
                ),
                // Same keys the setup pre-minted, re-staged
                // under a stranger: bound and edged, but the
                // drain refuses the caller mismatch.
                Self::CallerMismatch => (
                    InstanceKey::scripted(
                        scene.domain,
                        image(777),
                        InstanceId::from_raw(4000 + i),
                        scene.module.clone(),
                    ),
                    CallerId(99),
                ),
                // Bound and edged like churn, but the setup's
                // negative blocks the whole cookie scope.
                Self::NegativeBlocked => (
                    InstanceKey::scripted(
                        scene.domain,
                        image(777),
                        InstanceId::from_raw(5000 + i),
                        scene.module.clone(),
                    ),
                    scene.caller,
                ),
            }
        }
        /// Flavor setup before staging: limit, edges, records,
        /// negatives. Returns the expected record count after
        /// the final drain.
        fn setup(self, scene: &mut UnlinkedScene) -> usize {
            match self {
                Self::CallerMismatch => {
                    scene.registry.reference_instance_limit(16);
                    scene
                        .registry
                        .scripted_module_edge(scene.module.clone(), CallerId(99));
                    // Pre-mint the junk keys under the genuine
                    // caller, so the staged rows hit by_key
                    // with a mismatched caller.
                    for i in 0..8u64 {
                        let (key, _) = self.junk(scene, i);
                        scene
                            .registry
                            .note_instance(AdmittedInstance::scripted(key, scene.caller));
                    }
                    scene.registry.publish();
                    9
                }
                Self::NegativeBlocked => {
                    scene.registry.reference_instance_limit(8);
                    let module = scene
                        .registry
                        .scripted_module_edge(scene.module.clone(), scene.caller);
                    scene
                        .registry
                        .instance_state
                        .negatives
                        .push(NegativeRecord {
                            domain: scene.domain,
                            cookie: 777,
                            exec: 0,
                            router: 0,
                            module,
                            barrier: 0,
                            reasons: 0,
                            kind: NegativeKind::Task,
                            retirement: Some(InstanceReason::InstanceRetired),
                            authority_exhausted: false,
                        });
                    1
                }
                Self::BoundChurn => {
                    scene.registry.reference_instance_limit(8);
                    8
                }
                _ => {
                    scene.registry.reference_instance_limit(8);
                    1
                }
            }
        }
    }
    for flavor in [
        Flavor::BoundChurn,
        Flavor::UnboundCaller,
        Flavor::UnidentifiedModule,
        Flavor::CookieZero,
        Flavor::CallerMismatch,
        Flavor::NegativeBlocked,
    ] {
        let name = flavor.name();
        let mut scene = UnlinkedScene::new();
        let expected_records = flavor.setup(&mut scene);
        for i in 0..8u64 {
            let (key, caller) = flavor.junk(&scene, i);
            scene
                .registry
                .note_instance(AdmittedInstance::scripted(key, caller));
        }
        let genuine = InstanceKey::scripted(
            scene.domain,
            ImageIdentity {
                task_cookie: 999,
                exec_id: 1,
            },
            InstanceId::from_raw(99999),
            scene.module.clone(),
        );
        scene
            .registry
            .note_instance(AdmittedInstance::scripted(genuine.clone(), scene.caller));
        let input = AdmittedInstanceCall::scripted(
            genuine,
            scene.caller,
            1,
            s1_call("C_Sign", RV_OK, MECHANISM),
        );
        // The wall bites in position() (fits assignment), which
        // needs no origin; the full reserve path also demands a
        // collected origin that scripted inputs cannot carry.
        let mut plan = scene
            .registry
            .joint_registration_plan()
            .expect("plan builds");
        let window = JointRegistrationWindow {
            start: 0,
            end: plan.staged_len,
        };
        let fit = plan.position(&input, &window);
        if name == "bound_churn" {
            // Control: eight bound rows are a real cap; the
            // genuine ninth stays refused (over-commit
            // prevention preserved).
            assert!(
                matches!(fit, Err(JointReceiptInstallRefusal::Capacity)),
                "{name}: real cap still refuses"
            );
        } else {
            match fit {
                Ok(_) => {}
                Err(refusal) => {
                    panic!("{name}: genuine birth behind churn must fit, got {refusal:?}")
                }
            }
        }
        drop(plan);
        scene.registry.publish();
        let records = scene.registry.instance_state.records.len();
        // Bound churn mints (real cap); every drain-refused
        // flavor leaves only mintable rows as records.
        assert_eq!(records, expected_records, "{name}: drain fate");
    }
}

/// Shared lattice, boundary arm: a registration whose boundary
/// names a foreign domain refuses instead of minting, through
/// the same decision the drain and the eviction predicate
/// share. Dropping the arm mints the skewed row.
#[test]
fn registration_lattice_refuses_foreign_domain_boundary() {
    let mut scene = UnlinkedScene::new();
    let foreign = NativeDomainId::try_mint().expect("second domain");
    let key = scene.key(1);
    scene.registry.note_instance(super::registration(
        key,
        scene.caller,
        0,
        Some(super::position(foreign, 1)),
    ));
    scene.registry.publish();
    assert!(
        scene.registry.instance_state.records.is_empty(),
        "a foreign-domain boundary mints nothing"
    );
    assert!(
        scene.registry.registration_refused(scene.caller),
        "the refusal is marked"
    );
    assert!(
        scene
            .registry
            .gaps()
            .iter()
            .any(|gap| gap.reason == "instance_unproven"),
        "the refusal names its reason"
    );
}

/// Shared lattice, held-mismatch arm: re-staging a held key
/// under a different (edged) caller refuses instead of
/// updating. Dropping the arm updates another caller's row.
#[test]
fn registration_lattice_refuses_caller_mismatched_reregistration() {
    let mut scene = UnlinkedScene::new();
    let stranger = CallerId(99);
    let _ = scene
        .registry
        .scripted_module_edge(scene.module.clone(), stranger);
    let (key, _) = scene.register(1);
    scene
        .registry
        .note_instance(AdmittedInstance::scripted(key, stranger));
    scene.registry.publish();
    assert_eq!(
        scene.registry.instance_state.records.len(),
        1,
        "a mismatched re-registration mints nothing"
    );
    assert!(
        scene.registry.registration_refused(stranger),
        "the refusal is marked"
    );
    assert!(
        scene
            .registry
            .gaps()
            .iter()
            .any(|gap| gap.reason == "caller_unbound"),
        "the refusal names its reason"
    );
}

/// Shared lattice, held-retired arm: re-staging a retired row
/// refuses instead of reviving it. The row retires through the
/// production invalidation (no retained negative shadows the
/// arm); dropping the arm updates the dead row.
#[test]
fn registration_lattice_refuses_retired_row_reregistration() {
    let mut scene = UnlinkedScene::new();
    let (key, id) = scene.register(1);
    scene
        .registry
        .invalidate_instance(id, None, InstanceReason::InstanceRetired, true, None);
    assert_eq!(
        scene.registry.instance_lifecycle_for_test(id),
        Some(InstanceLifecycle::Retired),
        "the row retired"
    );
    scene
        .registry
        .note_instance(AdmittedInstance::scripted(key, scene.caller));
    scene.registry.publish();
    assert_eq!(
        scene.registry.instance_state.records.len(),
        1,
        "a retired re-registration mints nothing"
    );
    assert!(
        scene.registry.registration_refused(scene.caller),
        "the refusal is marked"
    );
    assert!(
        scene
            .registry
            .gaps()
            .iter()
            .any(|gap| gap.reason == "instance_retired"),
        "the refusal names its reason"
    );
}

/// Shared lattice, id-overflow arm: a spent id space refuses a
/// fresh key. Dropping the arm accepts into identifier
/// exhaustion.
#[test]
fn registration_lattice_refuses_next_id_overflow() {
    let mut scene = UnlinkedScene::new();
    scene.registry.instance_state.next_id = u32::MAX;
    let outcome = scene.registry.registration_decision(
        RegistrationKey::Fresh {
            domain: scene.domain,
            image: ImageIdentity {
                task_cookie: 101,
                exec_id: 1,
            },
        },
        &scene.module,
        scene.caller,
        None,
        None,
    );
    assert!(
        matches!(
            outcome,
            RegistrationOutcome::Refuse(RegistrationRefusal::NextIdOverflow { .. })
        ),
        "a spent id space refuses"
    );
}

/// The drain's overflow arm keeps its side effects through the
/// shared lattice: the overflowing registration latches global
/// identity exhaustion, invalidates every row uncertain, flags
/// each row exhausted, and names the refusal — minting nothing.
/// Dropping the invalidation leaves rows observed and unflagged.
#[test]
fn registration_drain_overflow_latches_exhaustion_and_invalidates_rows() {
    let mut scene = UnlinkedScene::new();
    let (_, id0) = scene.register(1);
    scene.registry.instance_state.next_id = u32::MAX;
    let key = scene.key(2);
    scene
        .registry
        .note_instance(AdmittedInstance::scripted(key, scene.caller));
    scene.registry.publish();
    assert!(
        scene.registry.instance_state.identity_exhausted,
        "the overflow latches identity exhaustion"
    );
    assert_eq!(
        scene.registry.instance_state.records.len(),
        1,
        "the overflowing registration mints nothing"
    );
    assert_eq!(
        scene.registry.instance_lifecycle_for_test(id0),
        Some(InstanceLifecycle::Uncertain),
        "rows invalidate uncertain"
    );
    assert!(
        scene.registry.instance_state.semantics[&id0].authority_exhausted,
        "rows flag exhausted"
    );
    assert!(
        scene
            .registry
            .gaps()
            .iter()
            .any(|gap| gap.reason == "authority_exhausted"),
        "the refusal names its reason"
    );
}

/// A sighting's coverage registered the instance with no birth
/// (S1Only, untouched); the birth that arrives with its first call
/// selects Joint. The replay frontier stays in the H0 position
/// space: the selection never fences it with the journal-scale
/// cut (41).
#[test]
fn untouched_s1only_registration_selects_joint_on_later_valid_grant() {
    let mut scene = UnlinkedScene::new();
    scene.registry.note_journal_linked(true);
    let key = scene.key(1);
    let (_, id) = scene.register(1);
    assert_eq!(
        scene.registry.feed_mode_for_test(id),
        Some(FeedMode::S1Only),
        "registration without a birth stays S1Only"
    );
    assert_eq!(scene.registry.joint_feeds(), 0);
    scene
        .registry
        .note_instance(AdmittedInstance::scripted(key.clone(), scene.caller));
    assert!(
        scene
            .registry
            .install_joint_receipt(key.clone(), birth_receipt_with_cut(41)),
        "the first-call birth's grant installs"
    );
    scene.registry.publish();
    assert_eq!(
        scene.registry.feed_mode_for_test(id),
        Some(FeedMode::Joint),
        "the untouched feed selects Joint"
    );
    assert_eq!(scene.registry.joint_feeds(), 1);
    assert_eq!(
        scene.registry.feed_frontier_for_test(id),
        Some(0),
        "the frontier is not fenced with a journal cut"
    );
    assert!(
        scene
            .registry
            .joint_feed_targets()
            .any(|target| target.id() == id),
        "the selected feed is a Joint target"
    );
    // Scripted calls here have no H8 owner and fall back direct, so
    // the post-birth staging itself is pinned at the staging seam
    // (key_operation_tests: an upgrade with a journal-scale cut
    // still stages H0 position 1).
}

/// Proof safety twin: once the instance returned a call S1-direct,
/// a later birth must not select Joint (that call predates it and
/// was never journaled under a Joint feed). The feed stays S1Only,
/// the call stays counted once as not attributed, and the refused
/// birth is named.
#[test]
fn touched_s1only_registration_refuses_later_grant_with_named_gap() {
    let mut scene = UnlinkedScene::new();
    scene.registry.note_journal_linked(true);
    let key = scene.key(1);
    let (_, id) = scene.register(1);
    scene.observe(&key, s1_call("C_Sign", RV_OK, MECHANISM));
    scene.registry.publish();
    let unattributed_before = scene.registry.joint_observations(1).unattributed;
    assert!(
        unattributed_before
            .iter()
            .any(|row| row.reason == "started_before_attach" && row.count == 1),
        "the pre-birth call counts once: {unattributed_before:?}"
    );
    scene
        .registry
        .note_instance(AdmittedInstance::scripted(key.clone(), scene.caller));
    assert!(
        scene
            .registry
            .install_joint_receipt(key.clone(), birth_receipt_with_cut(41)),
        "the late grant installs"
    );
    scene.registry.publish();
    assert_eq!(
        scene.registry.feed_mode_for_test(id),
        Some(FeedMode::S1Only),
        "a touched feed never selects Joint late"
    );
    assert_eq!(scene.registry.joint_feeds(), 0);
    scene.registry.publish();
    assert!(
        scene.registry.gaps().iter().any(|gap| gap.subject
            == crate::inventory_present::JOINT_BIRTH_UNAVAILABLE_SUBJECT
            && gap.reason == "joint_birth_after_calls"),
        "the refused late birth is named: {:?}",
        scene.registry.gaps()
    );
    let unattributed_after = scene.registry.joint_observations(2).unattributed;
    assert!(
        unattributed_after
            .iter()
            .any(|row| row.reason == "started_before_attach" && row.count == 1),
        "the pre-birth call still counts exactly once: {unattributed_after:?}"
    );
}

/// Reason twin: an untouched registration invalidated by a barrier
/// loss (zero calls) refuses the late grant too, and the gap names
/// the loss, not calls before the birth.
#[test]
fn invalidated_untouched_registration_names_its_actual_blocker() {
    let mut scene = UnlinkedScene::new();
    scene.registry.note_journal_linked(true);
    let key = scene.key(1);
    let (_, id) = scene.register(1);
    scene
        .registry
        .note_instance_semantic_loss(InstanceSemanticLoss {
            scope: InstanceScope::Exact(key.clone()),
            position: Some(SemanticPosition {
                domain: key.domain,
                ordinal: 1,
            }),
            reason: InstanceReason::SemanticLoss,
        });
    scene.registry.publish();
    assert_eq!(
        scene.registry.instance_state.records[&id].state,
        InstanceLifecycle::Uncertain,
        "the barrier loss invalidates the untouched instance"
    );
    scene
        .registry
        .note_instance(AdmittedInstance::scripted(key.clone(), scene.caller));
    assert!(
        scene
            .registry
            .install_joint_receipt(key.clone(), birth_receipt_with_cut(41)),
        "the late grant installs"
    );
    scene.registry.publish();
    assert_eq!(
        scene.registry.feed_mode_for_test(id),
        Some(FeedMode::S1Only),
        "an invalidated instance never selects Joint late"
    );
    scene.registry.publish();
    let reasons: Vec<_> = scene
        .registry
        .gaps()
        .iter()
        .filter(|gap| gap.subject == crate::inventory_present::JOINT_BIRTH_UNAVAILABLE_SUBJECT)
        .map(|gap| gap.reason.clone())
        .collect();
    assert_eq!(
        reasons,
        ["joint_birth_semantic_loss"],
        "the refused birth names the loss, not calls: {:?}",
        scene.registry.gaps()
    );
}

/// The first original of an untouched S1Only registration that
/// holds this pass's grant is not an S1Only journal subject (its
/// disposal would refuse the very key the late Joint feed seals),
/// exactly as for an unregistered key with a grant. Without the
/// grant, or once touched, it stays an S1Only subject.
#[test]
fn late_grant_original_is_not_an_s1only_subject_until_touched() {
    let mut scene = UnlinkedScene::new();
    scene.registry.note_journal_linked(true);
    let key = scene.key(1);
    let (_, _id) = scene.register(1);
    let call = |ordinal| {
        AdmittedInstanceCall::scripted(
            key.clone(),
            scene.caller,
            ordinal,
            s1_call("C_Sign", RV_OK, MECHANISM),
        )
    };
    assert!(
        scene.registry.admitted_feed_is_s1only(&call(1)),
        "control: an S1Only registration without a grant is an S1Only subject"
    );
    scene
        .registry
        .note_instance(AdmittedInstance::scripted(key.clone(), scene.caller));
    assert!(
        scene
            .registry
            .install_joint_receipt(key.clone(), birth_receipt_with_cut(41)),
        "the late grant installs"
    );
    assert!(
        !scene.registry.admitted_feed_is_s1only(&call(1)),
        "an untouched registration holding a grant is not an S1Only subject"
    );
    scene.registry.publish();

    let mut touched = UnlinkedScene::new();
    touched.registry.note_journal_linked(true);
    let key = touched.key(1);
    touched.register(1);
    touched.observe(&key, s1_call("C_Sign", RV_OK, MECHANISM));
    touched.registry.publish();
    touched
        .registry
        .note_instance(AdmittedInstance::scripted(key.clone(), touched.caller));
    assert!(
        touched
            .registry
            .install_joint_receipt(key.clone(), birth_receipt_with_cut(41))
    );
    assert!(
        touched
            .registry
            .admitted_feed_is_s1only(&AdmittedInstanceCall::scripted(
                key.clone(),
                touched.caller,
                2,
                s1_call("C_Sign", RV_OK, MECHANISM),
            )),
        "a touched registration stays an S1Only subject despite a grant"
    );
}

/// A voided feed's original staged in the pass whose grant the
/// reseed will accept is not an S1-only subject: disposing it would
/// refuse the very key the reseed seals (live, every post-void
/// reseed died DomainTainted on its own traffic). Each reseed gate
/// alone keeps the original an S1-only subject: no grant, a grant
/// below the void fence, or an unhealthy session.
#[test]
fn reseed_grant_original_is_not_an_s1only_subject() {
    // One domain: every grant re-scripts the same proof at a later
    // cut, so only the gate under test can refuse the reseed.
    let base = birth_receipt_with_cut(41);
    let at = |cut| {
        BootstrapReceipt::scripted(base.proof(), base.birth(), cut, base.closure_generation())
    };
    let mut scene = UnlinkedScene::new();
    scene.registry.note_journal_linked(true);
    let key = scene.key(1);
    let (_, id) = scene.register(1);
    scene
        .registry
        .note_instance(AdmittedInstance::scripted(key.clone(), scene.caller));
    assert!(scene.registry.install_joint_receipt(key.clone(), at(41)));
    scene.registry.publish();
    assert_eq!(scene.registry.feed_mode_for_test(id), Some(FeedMode::Joint));
    scene.registry.pose_void_ended_feed_for_test(&key, 50);
    let caller = scene.caller;
    let call = |ordinal| {
        AdmittedInstanceCall::scripted(
            key.clone(),
            caller,
            ordinal,
            s1_call("C_Sign", RV_OK, MECHANISM),
        )
    };
    assert!(
        scene.registry.admitted_feed_is_s1only(&call(60)),
        "control: a voided feed without a grant stages S1-only subjects"
    );

    let reoffer = |scene: &mut UnlinkedScene, cut| {
        scene
            .registry
            .note_instance(AdmittedInstance::scripted(key.clone(), caller));
        assert!(scene.registry.install_joint_receipt(key.clone(), at(cut)));
    };
    reoffer(&mut scene, 45);
    assert!(
        scene.registry.admitted_feed_is_s1only(&call(60)),
        "a below-fence grant will not reseed: the original stays a subject"
    );
    scene.registry.publish();
    assert_eq!(
        scene.registry.feed_mode_for_test(id),
        Some(FeedMode::S1Only)
    );

    scene.registry.pose_session_unhealthy_for_test();
    reoffer(&mut scene, 60);
    assert!(
        scene.registry.admitted_feed_is_s1only(&call(61)),
        "an unhealthy session will not reseed: the original stays a subject"
    );
    scene.registry.publish();
    assert_eq!(
        scene.registry.feed_mode_for_test(id),
        Some(FeedMode::S1Only)
    );

    let mut healthy = UnlinkedScene::new();
    healthy.registry.note_journal_linked(true);
    let key = healthy.key(1);
    let (_, id) = healthy.register(1);
    healthy
        .registry
        .note_instance(AdmittedInstance::scripted(key.clone(), healthy.caller));
    assert!(healthy.registry.install_joint_receipt(key.clone(), at(41)));
    healthy.registry.publish();
    healthy.registry.pose_void_ended_feed_for_test(&key, 50);
    healthy
        .registry
        .note_instance(AdmittedInstance::scripted(key.clone(), healthy.caller));
    assert!(healthy.registry.install_joint_receipt(key.clone(), at(60)));
    assert!(
        !healthy
            .registry
            .admitted_feed_is_s1only(&AdmittedInstanceCall::scripted(
                key.clone(),
                healthy.caller,
                61,
                s1_call("C_Sign", RV_OK, MECHANISM),
            )),
        "the reseed pass's original belongs to the reseeded segment"
    );
    healthy.registry.publish();
    assert_eq!(
        healthy.registry.feed_mode_for_test(id),
        Some(FeedMode::Joint),
        "the predicted reseed is the one the birth applies"
    );
}

/// Grant plus an exempted original that the drain then refuses:
/// the loss staged before the re-registration invalidates the
/// untouched instance, so the upgrade refuses with a named gap,
/// the exempted call still counts once via S1Only, the lane never
/// trips the watchdog, and a second call still progresses.
#[test]
fn late_grant_exempted_original_refused_at_drain_counts_once() {
    let mut scene = UnlinkedScene::new();
    scene.registry.note_journal_linked(true);
    let key = scene.key(1);
    let (_, id) = scene.register(1);
    scene
        .registry
        .note_instance_semantic_loss(InstanceSemanticLoss {
            scope: InstanceScope::Exact(key.clone()),
            position: Some(SemanticPosition {
                domain: key.domain,
                ordinal: 1,
            }),
            reason: InstanceReason::SemanticLoss,
        });
    scene
        .registry
        .note_instance(AdmittedInstance::scripted(key.clone(), scene.caller));
    assert!(
        scene
            .registry
            .install_joint_receipt(key.clone(), birth_receipt_with_cut(41)),
        "the late grant installs"
    );
    let first = AdmittedInstanceCall::scripted(
        key.clone(),
        scene.caller,
        2,
        s1_call("C_Sign", RV_OK, MECHANISM),
    );
    assert!(
        !scene.registry.admitted_feed_is_s1only(&first),
        "the first original is exempted while the grant is held"
    );
    scene.registry.observe_instance_semantic(first);
    scene.registry.publish();
    assert_eq!(
        scene.registry.feed_mode_for_test(id),
        Some(FeedMode::S1Only),
        "the invalidated feed never selects Joint late"
    );
    scene.registry.publish();
    assert!(
        scene.registry.gaps().iter().any(|gap| gap.subject
            == crate::inventory_present::JOINT_BIRTH_UNAVAILABLE_SUBJECT
            && gap.reason == "joint_birth_semantic_loss"),
        "the refused birth names the loss: {:?}",
        scene.registry.gaps()
    );
    let observations = scene.registry.joint_observations(2);
    assert!(
        observations
            .unattributed
            .iter()
            .any(|row| row.reason == "started_before_attach" && row.count == 1),
        "the exempted call counts exactly once: {:?}",
        observations.unattributed
    );
    assert!(
        !observations
            .unattributed
            .iter()
            .any(|row| row.reason == "watchdog_no_progress"),
        "no watchdog trip: {:?}",
        observations.unattributed
    );
    let record = scene
        .registry
        .instance_semantic_edges()
        .find(|record| record.id == id)
        .expect("edge retained");
    assert!(
        !record.feed.watchdog_tripped(),
        "the lane keeps progressing"
    );
    scene
        .registry
        .observe_instance_semantic(AdmittedInstanceCall::scripted(
            key.clone(),
            scene.caller,
            3,
            s1_call("C_Sign", RV_OK, MECHANISM),
        ));
    scene.registry.publish();
    let later = scene.registry.joint_observations(3);
    assert!(
        later
            .unattributed
            .iter()
            .any(|row| row.reason == "started_before_attach" && row.count == 2),
        "a second call still progresses: {:?}",
        later.unattributed
    );
}

/// A filtered late grant for an already-registered key must name a
/// gap: the exempted original was neither disposed as S1Only nor
/// consumed by a Joint feed, so silence would drop the birth.
/// The call still counts once and the lane never trips.
#[test]
fn filtered_late_grant_for_registered_key_names_gap_and_counts_once() {
    let mut scene = UnlinkedScene::new();
    scene.registry.note_journal_linked(true);
    let key = scene.key(1);
    let (_, id) = scene.register(1);
    scene
        .registry
        .note_instance(AdmittedInstance::scripted(key.clone(), scene.caller));
    assert!(
        scene
            .registry
            .install_joint_receipt(key.clone(), birth_receipt_with_cut(41)),
        "the late grant installs"
    );
    {
        let grant = scene
            .registry
            .joint_grants
            .get_mut(&key)
            .expect("grant installed");
        grant.origin = Some(CollectedCallOrigin::scripted(999));
        grant.registration = Some(0);
    }
    let first = AdmittedInstanceCall::scripted(
        key.clone(),
        scene.caller,
        1,
        s1_call("C_Sign", RV_OK, MECHANISM),
    );
    assert!(
        !scene.registry.admitted_feed_is_s1only(&first),
        "the first original is exempted while the grant is held"
    );
    scene.observe(&key, s1_call("C_Sign", RV_OK, MECHANISM));
    scene.registry.publish();
    assert_eq!(
        scene.registry.feed_mode_for_test(id),
        Some(FeedMode::S1Only),
        "a filtered grant never selects Joint"
    );
    scene.registry.publish();
    assert!(
        scene.registry.gaps().iter().any(|gap| gap.subject
            == crate::inventory_present::JOINT_BIRTH_UNAVAILABLE_SUBJECT
            && gap.reason == "joint_birth_original_mismatch"),
        "the filtered birth is named: {:?}",
        scene.registry.gaps()
    );
    let observations = scene.registry.joint_observations(2);
    assert!(
        observations
            .unattributed
            .iter()
            .any(|row| row.reason == "started_before_attach" && row.count == 1),
        "the exempted call counts exactly once: {:?}",
        observations.unattributed
    );
    assert!(
        !observations
            .unattributed
            .iter()
            .any(|row| row.reason == "watchdog_no_progress"),
        "no watchdog trip: {:?}",
        observations.unattributed
    );
    scene.observe(&key, s1_call("C_Sign", RV_OK, MECHANISM));
    scene.registry.publish();
    let later = scene.registry.joint_observations(3);
    assert!(
        later
            .unattributed
            .iter()
            .any(|row| row.reason == "started_before_attach" && row.count == 2),
        "a second call still progresses: {:?}",
        later.unattributed
    );
}

/// The upgrade needs a linked journal: on an unlinked lane the
/// retry grant routes through the backstop, discloses once, and
/// the feed stays S1Only.
#[test]
fn retry_upgrade_refused_on_unlinked_attachment() {
    let mut scene = UnlinkedScene::new();
    scene.registry.note_journal_linked(false);
    let key = scene.key(1);
    let (_, id) = scene.register(1);
    scene
        .registry
        .note_instance(AdmittedInstance::scripted(key.clone(), scene.caller));
    assert!(
        scene
            .registry
            .install_joint_receipt(key.clone(), birth_receipt_with_cut(41)),
        "the retry grant installs"
    );
    scene.registry.publish();
    assert_eq!(
        scene.registry.feed_mode_for_test(id),
        Some(FeedMode::S1Only),
        "no upgrade without a linked journal"
    );
    assert_eq!(scene.registry.joint_feeds(), 0);
    assert_eq!(scene.registry.joint_backstop_routed(), 1);
}

/// A retry grant against an already-Joint feed changes nothing:
/// no second feed is counted and the mode never flaps.
#[test]
fn retry_grant_against_joint_feed_changes_nothing() {
    let mut scene = UnlinkedScene::new();
    scene.registry.note_journal_linked(true);
    let key = scene.key(1);
    assert!(
        scene
            .registry
            .install_joint_receipt(key.clone(), birth_receipt_with_cut(7)),
        "the first grant installs"
    );
    let (_, id) = scene.register(1);
    assert_eq!(scene.registry.feed_mode_for_test(id), Some(FeedMode::Joint));
    assert_eq!(scene.registry.joint_feeds(), 1);
    scene
        .registry
        .note_instance(AdmittedInstance::scripted(key.clone(), scene.caller));
    assert!(
        scene
            .registry
            .install_joint_receipt(key.clone(), birth_receipt_with_cut(41)),
        "the retry grant installs"
    );
    scene.registry.publish();
    assert_eq!(
        scene.registry.feed_mode_for_test(id),
        Some(FeedMode::Joint),
        "a Joint feed never reflaps"
    );
    assert_eq!(scene.registry.joint_feeds(), 1, "no second feed counted");
    assert_eq!(
        scene.registry.feed_frontier_for_test(id),
        Some(0),
        "the first birth keeps its frontier"
    );
}

/// A watchdog-tripped feed never upgrades: the lane is held for
/// exit and no seal will settle again.
#[test]
fn retry_upgrade_refused_after_watchdog_trip() {
    let mut scene = UnlinkedScene::new();
    scene.registry.note_journal_linked(true);
    let key = scene.key(1);
    let (_, id) = scene.register(1);
    scene.registry.note_joint_watchdog_trip();
    scene
        .registry
        .note_instance(AdmittedInstance::scripted(key.clone(), scene.caller));
    assert!(
        scene
            .registry
            .install_joint_receipt(key.clone(), birth_receipt_with_cut(41)),
        "the retry grant installs"
    );
    scene.registry.publish();
    assert_eq!(
        scene.registry.feed_mode_for_test(id),
        Some(FeedMode::S1Only),
        "a tripped feed never upgrades"
    );
    assert_eq!(scene.registry.joint_feeds(), 0);
}

/// The fits gate admits a birth retry for a pristine registered
/// key: the row consumes no new slot (its record already holds
/// one), so the retry path reaches the installer instead of
/// refusing Capacity.
#[test]
fn birth_retry_for_pristine_registered_key_passes_fits() {
    let mut scene = UnlinkedScene::new();
    scene.registry.note_journal_linked(true);
    let key = scene.key(1);
    scene.register(1);
    scene
        .registry
        .note_instance(AdmittedInstance::scripted(key.clone(), scene.caller));
    let input =
        AdmittedInstanceCall::scripted(key, scene.caller, 1, s1_call("C_Sign", RV_OK, MECHANISM));
    let mut plan = scene
        .registry
        .joint_registration_plan()
        .expect("plan builds");
    let window = JointRegistrationWindow {
        start: 0,
        end: plan.staged_len,
    };
    assert!(
        plan.position(&input, &window).is_ok(),
        "a pristine registered row fits its retry"
    );
}

/// ...and a registered key that already returned a call refuses
/// at the fits gate: its late birth could never select Joint.
#[test]
fn birth_retry_for_touched_registered_key_stays_capacity() {
    let mut scene = UnlinkedScene::new();
    scene.registry.note_journal_linked(true);
    let key = scene.key(1);
    scene.register(1);
    scene.observe(&key, s1_call("C_Sign", RV_OK, MECHANISM));
    scene.registry.publish();
    scene
        .registry
        .note_instance(AdmittedInstance::scripted(key.clone(), scene.caller));
    let input =
        AdmittedInstanceCall::scripted(key, scene.caller, 2, s1_call("C_Sign", RV_OK, MECHANISM));
    let mut plan = scene
        .registry
        .joint_registration_plan()
        .expect("plan builds");
    let window = JointRegistrationWindow {
        start: 0,
        end: plan.staged_len,
    };
    assert!(
        matches!(
            plan.position(&input, &window),
            Err(JointReceiptInstallRefusal::Capacity)
        ),
        "a touched row still refuses Capacity"
    );
}

/// ...while a watchdog-tripped registered key still refuses at
/// the fits gate: no grant is reserved for a feed that can
/// never consume it.
#[test]
fn birth_retry_for_tripped_registered_key_stays_capacity() {
    let mut scene = UnlinkedScene::new();
    scene.registry.note_journal_linked(true);
    let key = scene.key(1);
    scene.register(1);
    scene.registry.note_joint_watchdog_trip();
    scene
        .registry
        .note_instance(AdmittedInstance::scripted(key.clone(), scene.caller));
    let input =
        AdmittedInstanceCall::scripted(key, scene.caller, 1, s1_call("C_Sign", RV_OK, MECHANISM));
    let mut plan = scene
        .registry
        .joint_registration_plan()
        .expect("plan builds");
    let window = JointRegistrationWindow {
        start: 0,
        end: plan.staged_len,
    };
    assert!(
        matches!(
            plan.position(&input, &window),
            Err(JointReceiptInstallRefusal::Capacity)
        ),
        "a tripped row still refuses Capacity"
    );
}

/// First-quantum wall: the genuine caller's module and edge
/// exist only as a staged `NoteMapping` ahead of its staged
/// registration (the census stages both; the drain applies
/// the mapping first). The fits priority must see that staged
/// mapping, or the genuine row sorts with the unbound churn
/// by registration order and a full staging window refuses
/// its birth on an otherwise idle registry.
#[test]
fn genuine_birth_with_only_staged_mapping_still_fits() {
    use crate::discovery::caller_registry::{AdmissionState, ModuleInfo};
    let mut scene = UnlinkedScene::new();
    scene.registry.reference_instance_limit(8);
    for i in 0..8u64 {
        let junk = InstanceKey::scripted(
            scene.domain,
            ImageIdentity {
                task_cookie: 777,
                exec_id: 1,
            },
            InstanceId::from_raw(1000 + i),
            scene.module.clone(),
        );
        scene
            .registry
            .note_instance(AdmittedInstance::scripted(junk, CallerId(99)));
    }
    let genuine_caller = CallerId(8);
    let genuine_module = ModuleKey::Physical {
        dev_major: 9,
        dev_minor: 9,
        ino: 99,
        sha256: None,
    };
    scene.registry.note_mapping(
        genuine_caller,
        4242,
        ModuleInfo {
            path: "/genuine/driver.so".into(),
            key: genuine_module.clone(),
            double_loaded: false,
            build_id: None,
            identity_source: None,
            admission: AdmissionState::Admitted,
            admission_class: None,
            admission_endpoints: None,
            admission_reasons: Vec::new(),
        },
        1,
    );
    let genuine = InstanceKey::scripted(
        scene.domain,
        ImageIdentity {
            task_cookie: 999,
            exec_id: 1,
        },
        InstanceId::from_raw(99999),
        genuine_module,
    );
    scene
        .registry
        .note_instance(AdmittedInstance::scripted(genuine.clone(), genuine_caller));
    let input = AdmittedInstanceCall::scripted(
        genuine,
        genuine_caller,
        1,
        s1_call("C_Sign", RV_OK, MECHANISM),
    );
    let mut plan = scene
        .registry
        .joint_registration_plan()
        .expect("plan builds");
    let window = JointRegistrationWindow {
        start: 0,
        end: plan.staged_len,
    };
    let fit = plan.position(&input, &window);
    assert!(
        fit.is_ok(),
        "genuine birth behind churn with a staged mapping must fit, got {fit:?}"
    );
    drop(plan);
    scene.registry.publish();
    assert_eq!(
        scene.registry.instance_state.records.len(),
        1,
        "the drain mints only the genuine row"
    );
}

/// Ordering twin for the staged-mapping priority: a staged-only
/// row blocked by a module-independent retained negative keeps
/// no priority. Domain/Task/Image match without the module id,
/// so the drain refuses the row and the mirror must sort it
/// with the churn; Module/Exact name a drained module id a
/// staged-only module cannot have yet (ids are never reused),
/// so they grant priority as before. Every kind asserts its
/// fits verdict and its drain fate.
#[test]
fn staged_only_row_with_module_independent_negative_keeps_no_priority() {
    use crate::discovery::caller_registry::{AdmissionState, ModuleInfo};
    // (kind, cookie, exec, router, blocked): the Module/Exact
    // negatives match on every field but the module id, so a
    // fits verdict pins the module exclusion precisely.
    for (kind, cookie, exec, router, blocked) in [
        (NegativeKind::Domain, 0, 0, 0, true),
        (NegativeKind::Task, 999, 0, 0, true),
        (NegativeKind::Image, 999, 1, 0, true),
        (NegativeKind::Module, 999, 1, 0, false),
        (NegativeKind::Exact, 999, 1, 99999, false),
    ] {
        let mut scene = UnlinkedScene::new();
        scene.registry.reference_instance_limit(1);
        let module = scene
            .registry
            .scripted_module_edge(scene.module.clone(), scene.caller);
        let junk = InstanceKey::scripted(
            scene.domain,
            ImageIdentity {
                task_cookie: 777,
                exec_id: 1,
            },
            InstanceId::from_raw(1000),
            scene.module.clone(),
        );
        scene
            .registry
            .note_instance(AdmittedInstance::scripted(junk, CallerId(99)));
        let genuine_caller = CallerId(8);
        let genuine_module = ModuleKey::Physical {
            dev_major: 9,
            dev_minor: 9,
            ino: 99,
            sha256: None,
        };
        scene.registry.note_mapping(
            genuine_caller,
            4242,
            ModuleInfo {
                path: "/genuine/driver.so".into(),
                key: genuine_module.clone(),
                double_loaded: false,
                build_id: None,
                identity_source: None,
                admission: AdmissionState::Admitted,
                admission_class: None,
                admission_endpoints: None,
                admission_reasons: Vec::new(),
            },
            1,
        );
        let genuine = InstanceKey::scripted(
            scene.domain,
            ImageIdentity {
                task_cookie: 999,
                exec_id: 1,
            },
            InstanceId::from_raw(99999),
            genuine_module,
        );
        scene
            .registry
            .note_instance(AdmittedInstance::scripted(genuine.clone(), genuine_caller));
        scene
            .registry
            .instance_state
            .negatives
            .push(NegativeRecord {
                domain: scene.domain,
                cookie,
                exec,
                router,
                module,
                barrier: 0,
                reasons: 0,
                kind,
                retirement: Some(InstanceReason::InstanceRetired),
                authority_exhausted: false,
            });
        let input = AdmittedInstanceCall::scripted(
            genuine,
            genuine_caller,
            1,
            s1_call("C_Sign", RV_OK, MECHANISM),
        );
        let mut plan = scene
            .registry
            .joint_registration_plan()
            .expect("plan builds");
        let window = JointRegistrationWindow {
            start: 0,
            end: plan.staged_len,
        };
        let fit = plan.position(&input, &window);
        if blocked {
            assert!(
                matches!(fit, Err(JointReceiptInstallRefusal::Capacity)),
                "{kind:?}: a negative-blocked staged-only row keeps no priority, got {fit:?}"
            );
        } else {
            assert!(
                fit.is_ok(),
                "{kind:?}: a staged-only row no negative can name must fit, got {fit:?}"
            );
        }
        drop(plan);
        scene.registry.publish();
        assert_eq!(
            scene.registry.instance_state.records.len(),
            usize::from(!blocked),
            "{kind:?}: drain fate"
        );
    }
}

/// A birth offered for a touched key whose registration already
/// drained refuses Capacity at the fits gate: its late birth
/// could never select Joint, so no grant is reserved for it.
/// (An untouched held key instead passes the gate: its first
/// call's birth selects Joint in place. A Joint-held duplicate
/// instead names AlreadySelected at the gate above and stays
/// final.) No journal link: linkage must not change the fits
/// verdict for a held key.
#[test]
fn held_touched_key_birth_position_refuses_capacity() {
    let mut scene = UnlinkedScene::new();
    scene.registry.note_journal_linked(false);
    let (key, _) = scene.register(0);
    scene.observe(&key, s1_call("C_Sign", RV_OK, MECHANISM));
    scene.registry.publish();
    scene
        .registry
        .note_instance(AdmittedInstance::scripted(key.clone(), scene.caller));
    let input =
        AdmittedInstanceCall::scripted(key, scene.caller, 1, s1_call("C_Sign", RV_OK, MECHANISM));
    let mut plan = scene
        .registry
        .joint_registration_plan()
        .expect("plan builds");
    let window = JointRegistrationWindow {
        start: 0,
        end: plan.staged_len,
    };
    assert!(
        matches!(
            plan.position(&input, &window),
            Err(JointReceiptInstallRefusal::Capacity)
        ),
        "a touched held key refuses capacity, never selects late"
    );
}

/// A birth offered for a key already holding an installed Joint
/// feed is a healthy duplicate: the production reserve path
/// names it AlreadySelected exactly, never Capacity — a
/// transient verdict would defer, re-offer and evict a feed
/// that never failed. No capacity latch fires: nothing is
/// full. (Touched S1Only-held keys still refuse Capacity at
/// the fits gate, pinned beside this test.)
#[test]
fn held_joint_key_birth_reserve_names_already_selected() {
    let mut scene = UnlinkedScene::new();
    let receipt = birth_receipt();
    let joint_key = scene.key(3);
    assert!(
        scene
            .registry
            .install_joint_receipt(joint_key.clone(), receipt),
        "the grant installs"
    );
    scene
        .registry
        .note_instance(AdmittedInstance::scripted(joint_key.clone(), scene.caller));
    scene.registry.publish();
    assert_eq!(
        scene
            .registry
            .feed_mode_for_test(RegistryInstanceId::from_raw(0)),
        Some(FeedMode::Joint),
        "drained with a receipt on a linked journal"
    );
    assert_eq!(
        scene.registry.joint_feeds(),
        1,
        "the duplicate's feed is installed Joint"
    );
    // Stage the duplicate birth offer for the held key.
    scene
        .registry
        .note_instance(AdmittedInstance::scripted(joint_key.clone(), scene.caller));
    let input = AdmittedInstanceCall::scripted(
        joint_key,
        scene.caller,
        1,
        s1_call("C_Sign", RV_OK, MECHANISM),
    );
    assert!(
        scene.registry.held_feed_is_not_s1only(&input),
        "a Joint-held key is a healthy duplicate"
    );
    assert!(
        matches!(
            scene.registry.reserve_admitted_joint_receipt(&input),
            Err(JointReceiptInstallRefusal::AlreadySelected)
        ),
        "a Joint-held duplicate names its selected feed, never capacity"
    );
    assert!(
        scene.registry.first_birth_capacity().is_none(),
        "a final duplicate latches no capacity arm"
    );
}

/// The birth-capacity latch ignores drained refusals: a touched
/// S1Only-held key refuses Capacity for drain state (it needs
/// no slot), not for a full table, so it must not occupy the
/// first-arm slot. A later genuinely over-limit birth still
/// latches `fits` with its own table sizes.
#[test]
fn birth_capacity_latch_ignores_drained_refusals() {
    let mut scene = UnlinkedScene::new();
    let (key, _) = scene.register(0);
    scene.observe(&key, s1_call("C_Sign", RV_OK, MECHANISM));
    scene.registry.publish();
    scene
        .registry
        .note_instance(AdmittedInstance::scripted(key.clone(), scene.caller));
    let input =
        AdmittedInstanceCall::scripted(key, scene.caller, 1, s1_call("C_Sign", RV_OK, MECHANISM));
    assert!(
        matches!(
            scene.registry.reserve_admitted_joint_receipt(&input),
            Err(JointReceiptInstallRefusal::Capacity)
        ),
        "a touched held key refuses capacity, never selects late"
    );
    assert!(
        scene.registry.first_birth_capacity().is_none(),
        "a drained refusal latches no capacity arm"
    );
    // A genuinely over-limit birth still latches.
    scene.registry.reference_instance_limit(1);
    let fresh = scene.key(1);
    scene
        .registry
        .note_instance(AdmittedInstance::scripted(fresh.clone(), scene.caller));
    let fresh_input =
        AdmittedInstanceCall::scripted(fresh, scene.caller, 2, s1_call("C_Sign", RV_OK, MECHANISM));
    assert!(
        matches!(
            scene.registry.reserve_admitted_joint_receipt(&fresh_input),
            Err(JointReceiptInstallRefusal::Capacity)
        ),
        "an over-limit birth refuses capacity"
    );
    let latched = scene
        .registry
        .first_birth_capacity()
        .expect("a genuine wall latches");
    assert_eq!(latched.arm, "fits");
    assert_eq!(
        (latched.records, latched.grants, latched.negatives),
        (1, 0, 0)
    );
}

/// `position()` authority guards: a wrong caller, a window past
/// the staged end, an unknown key and a first call from another
/// caller all refuse SubjectMismatch before any fits or
/// drain-state verdict. The matching control positions cleanly.
#[test]
fn joint_position_rejects_foreign_plan_inputs() {
    let mut scene = UnlinkedScene::new();
    let key = scene.key(1);
    let strange = scene.key(9);
    scene
        .registry
        .note_instance(AdmittedInstance::scripted(key.clone(), scene.caller));
    let good = AdmittedInstanceCall::scripted(
        key.clone(),
        scene.caller,
        1,
        s1_call("C_Sign", RV_OK, MECHANISM),
    );
    let foreign =
        AdmittedInstanceCall::scripted(key, CallerId(99), 1, s1_call("C_Sign", RV_OK, MECHANISM));
    let unknown = AdmittedInstanceCall::scripted(
        strange,
        scene.caller,
        1,
        s1_call("C_Sign", RV_OK, MECHANISM),
    );
    let mut plan = scene
        .registry
        .joint_registration_plan()
        .expect("plan builds");
    let window = JointRegistrationWindow {
        start: 0,
        end: plan.staged_len,
    };
    assert!(
        plan.position(&good, &window).is_ok(),
        "the staged registration positions"
    );
    assert!(
        matches!(
            plan.position(&foreign, &window),
            Err(JointReceiptInstallRefusal::SubjectMismatch)
        ),
        "a wrong caller never positions"
    );
    let stale = JointRegistrationWindow {
        start: 0,
        end: plan.staged_len + 1,
    };
    assert!(
        matches!(
            plan.position(&good, &stale),
            Err(JointReceiptInstallRefusal::SubjectMismatch)
        ),
        "a window past the staged end is stale"
    );
    assert!(
        matches!(
            plan.position(&unknown, &window),
            Err(JointReceiptInstallRefusal::SubjectMismatch)
        ),
        "an unstaged key never positions"
    );
    drop(plan);
    // A first call from another caller mismatches the staged row.
    let mut scene = UnlinkedScene::new();
    let key = scene.key(1);
    scene
        .registry
        .note_instance(AdmittedInstance::scripted(key.clone(), scene.caller));
    scene
        .registry
        .observe_instance_semantic(AdmittedInstanceCall::scripted(
            key.clone(),
            CallerId(99),
            5,
            s1_call("C_Sign", RV_OK, MECHANISM),
        ));
    let input =
        AdmittedInstanceCall::scripted(key, scene.caller, 1, s1_call("C_Sign", RV_OK, MECHANISM));
    let mut plan = scene
        .registry
        .joint_registration_plan()
        .expect("plan builds");
    let window = JointRegistrationWindow {
        start: 0,
        end: plan.staged_len,
    };
    assert!(
        matches!(
            plan.position(&input, &window),
            Err(JointReceiptInstallRefusal::SubjectMismatch)
        ),
        "a first call from another caller never positions"
    );
}

/// Ordering control for the staged-mapping priority: a
/// mapping staged AFTER the genuine registration applies
/// after it at the drain, so the row still cannot mint and
/// keeps no priority.
#[test]
fn mapping_staged_after_registration_grants_no_priority() {
    use crate::discovery::caller_registry::{AdmissionState, ModuleInfo};
    let mut scene = UnlinkedScene::new();
    scene.registry.reference_instance_limit(8);
    for i in 0..8u64 {
        let junk = InstanceKey::scripted(
            scene.domain,
            ImageIdentity {
                task_cookie: 777,
                exec_id: 1,
            },
            InstanceId::from_raw(1000 + i),
            scene.module.clone(),
        );
        scene
            .registry
            .note_instance(AdmittedInstance::scripted(junk, CallerId(99)));
    }
    let genuine_caller = CallerId(8);
    let genuine_module = ModuleKey::Physical {
        dev_major: 9,
        dev_minor: 9,
        ino: 99,
        sha256: None,
    };
    let genuine = InstanceKey::scripted(
        scene.domain,
        ImageIdentity {
            task_cookie: 999,
            exec_id: 1,
        },
        InstanceId::from_raw(99999),
        genuine_module.clone(),
    );
    scene
        .registry
        .note_instance(AdmittedInstance::scripted(genuine.clone(), genuine_caller));
    scene.registry.note_mapping(
        genuine_caller,
        4242,
        ModuleInfo {
            path: "/genuine/driver.so".into(),
            key: genuine_module,
            double_loaded: false,
            build_id: None,
            identity_source: None,
            admission: AdmissionState::Admitted,
            admission_class: None,
            admission_endpoints: None,
            admission_reasons: Vec::new(),
        },
        1,
    );
    let input = AdmittedInstanceCall::scripted(
        genuine,
        genuine_caller,
        1,
        s1_call("C_Sign", RV_OK, MECHANISM),
    );
    let mut plan = scene
        .registry
        .joint_registration_plan()
        .expect("plan builds");
    let window = JointRegistrationWindow {
        start: 0,
        end: plan.staged_len,
    };
    assert!(
        matches!(
            plan.position(&input, &window),
            Err(JointReceiptInstallRefusal::Capacity)
        ),
        "a late mapping cannot mint the earlier registration at the drain"
    );
}
