//! SPDX-License-Identifier: GPL-3.0-or-later
//! SPDX-FileCopyrightText: 2026 Denis Mingulov
//! split-from: src/discovery/caller_registry/instance_input/journal_unavailable_tests.rs

use super::*;
use crate::discovery::caller_registry::{CALLS_WITHOUT_ROW_SUBJECT, GapClass, NoteKind};

pub(super) const PLAN_TEXT: &str =
    "per-key tracking is off; this capture keeps S1 mechanisms and API results";

pub(super) const RV_SIGNATURE_INVALID: u64 = 0xc0;

pub(super) fn edge_semantics(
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
pub(super) fn joint_birth_on_unlinked_journal_installs_no_feed() {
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
pub(super) fn unlinked_stray_grant_backstop_routes_s1only() {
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
pub(super) fn refused_instance_call_balances_q2_only_with_the_instance_term() {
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
    // The report says so too, with the number and the caller.
    scene.registry.stage_settled_aggregates();
    scene.registry.publish();
    let told: Vec<_> = scene
        .registry
        .gaps()
        .iter()
        .filter(|gap| gap.subject == CALLS_WITHOUT_ROW_SUBJECT)
        .map(|gap| (gap.caller, gap.reason.as_str()))
        .collect();
    assert_eq!(
        told,
        [(
            Some(caller),
            "1 calls: the provider load they used could not be confirmed in time"
        )]
    );
}

/// The second pre-application refusal: a call for an instance bound
/// to another caller refuses without applying and counts once.
#[test]
pub(super) fn caller_mismatched_call_counts_as_an_instance_refusal() {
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
pub(super) fn unlinked_journal_lane_publishes_without_waiting() {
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
pub(super) fn unlinked_journal_discloses_once_per_lane() {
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
pub(super) fn linked_journal_test_seal_still_selects_joint() {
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
pub(super) fn held_feed_probe_skips_only_non_s1only_duplicates() {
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
pub(super) fn healthy_duplicate_probe_reoffers_upgrade_eligible_births() {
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
pub(super) fn reason_is_journal_unavailable_without_linked_journal() {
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
pub(super) fn joint_observations_commit_derives_linkage_without_literals() {
    // Runtime read, not `include_str!` (depcheck cannot map manifest-concat
    // data includes; same bytes).
    let production_text = std::fs::read_to_string(
        std::path::Path::new(env!("CARGO_MANIFEST_DIR"))
            .join("src/discovery/caller_registry/instance_input.rs"),
    )
    .expect("read instance_input.rs fixture");
    let production = production_text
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

/// A call whose mechanism number is withheld still says that there was
/// one: a note counts such calls, and it is not a loss.
#[test]
pub(super) fn a_withheld_mechanism_number_is_counted_in_a_note() {
    let mut scene = UnlinkedScene::new();
    let (key, _) = scene.register(1);
    for ordinal in 1..=2 {
        let call = AdmittedInstanceCall::scripted(
            key.clone(),
            scene.caller,
            ordinal,
            s1_call("C_Sign", RV_OK, MECHANISM),
        )
        .with_hidden_mechanism_for_test();
        scene.registry.observe_instance_semantic(call);
    }
    scene.registry.publish();
    let at = scene
        .registry
        .gaps()
        .iter()
        .position(|gap| gap.subject == "mechanism number not shown")
        .expect("the withheld number is named");
    assert_eq!(scene.registry.gap_repeats()[at], 2);
    assert_eq!(
        scene.registry.gap_classes()[at],
        GapClass::Note(NoteKind::MechanismNotShown)
    );
}
