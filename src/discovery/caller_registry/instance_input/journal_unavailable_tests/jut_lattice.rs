//! SPDX-License-Identifier: GPL-3.0-or-later
//! SPDX-FileCopyrightText: 2026 Denis Mingulov
//! split-from: src/discovery/caller_registry/instance_input/journal_unavailable_tests.rs

use super::*;
use crate::discovery::caller_registry::{AdmissionState, MappingEvidence, ModuleInfo};
use crate::discovery::engine::inventory_coordinator::Admitted;

/// Shared lattice, boundary arm: a registration whose boundary
/// names a foreign domain refuses instead of minting, through
/// the same decision the drain and the eviction predicate
/// share. Dropping the arm mints the skewed row.
#[test]
pub(super) fn registration_lattice_refuses_foreign_domain_boundary() {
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
pub(super) fn registration_lattice_refuses_caller_mismatched_reregistration() {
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
pub(super) fn registration_lattice_refuses_retired_row_reregistration() {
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
pub(super) fn registration_lattice_refuses_next_id_overflow() {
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
pub(super) fn registration_drain_overflow_latches_exhaustion_and_invalidates_rows() {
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
pub(super) fn untouched_s1only_registration_selects_joint_on_later_valid_grant() {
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
pub(super) fn touched_s1only_registration_refuses_later_grant_with_named_gap() {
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

/// A call without key details says "started before attach" only for a
/// program that was running when the capture was ready. One that started
/// later, or whose start is not known, is only "not in key tracking".
#[test]
pub(super) fn a_call_without_birth_is_named_after_the_program_start() {
    let mut scene = UnlinkedScene::new();
    scene.registry.note_journal_linked(true);
    scene.registry.set_semantic_sealed();
    // The scene's caller was there before; 8 has no known start; 9 starts later.
    let (unknown, later) = (CallerId(8), CallerId(9));
    scene
        .registry
        .scripted_module_edge(scene.module.clone(), unknown);
    scene.registry.note_admitted(
        Admitted::for_test_started(later, 9, u64::MAX),
        ModuleInfo {
            path: "/lib/later.so".into(),
            key: scene.module.clone(),
            double_loaded: false,
            build_id: None,
            identity_source: None,
            admission: AdmissionState::Admitted,
            admission_class: None,
            admission_endpoints: Some(1),
            admission_reasons: Vec::new(),
        },
        MappingEvidence::DeepScan,
        100,
    );
    for (router, caller) in [(1, scene.caller), (2, unknown), (3, later)] {
        scene.caller = caller;
        let key = scene.key(router);
        scene.register(router);
        scene.observe(&key, s1_call("C_Sign", RV_OK, MECHANISM));
    }
    scene.registry.publish();
    let rows: Vec<(&str, u64)> = scene
        .registry
        .joint_observations(1)
        .unattributed
        .iter()
        .map(|row| (row.reason, row.count))
        .collect();
    assert_eq!(
        rows,
        vec![("started_before_attach", 1), ("not_in_key_tracking", 2)]
    );
}

/// A scene that knows its caller's start tick and is not sealed yet.
fn unsealed_with_start(tick: u64) -> UnlinkedScene {
    let mut scene = UnlinkedScene::unsealed(8);
    scene.registry.note_journal_linked(true);
    scene.registry.note_admitted(
        Admitted::for_test_started(scene.caller, 7, tick),
        ModuleInfo {
            path: "/lib/scripted.so".into(),
            key: scene.module.clone(),
            double_loaded: false,
            build_id: None,
            identity_source: None,
            admission: AdmissionState::Admitted,
            admission_class: None,
            admission_endpoints: Some(1),
            admission_reasons: Vec::new(),
        },
        MappingEvidence::DeepScan,
        100,
    );
    scene
}

fn unattributed_rows(scene: &UnlinkedScene) -> Vec<(&'static str, u64)> {
    scene
        .registry
        .joint_observations(1)
        .unattributed
        .iter()
        .map(|row| (row.reason, row.count))
        .collect()
}

/// The ready time is stamped after the first feeds may exist: the word is
/// chosen when the rows are read, not when the feed is opened.
#[test]
pub(super) fn a_feed_opened_before_the_seal_still_knows_an_earlier_program() {
    let mut scene = unsealed_with_start(0);
    let key = scene.key(1);
    scene.register(1);
    scene.registry.set_semantic_sealed();
    scene.observe(&key, s1_call("C_Sign", RV_OK, MECHANISM));
    scene.registry.publish();
    assert_eq!(
        unattributed_rows(&scene),
        vec![("started_before_attach", 1)]
    );
}

/// A retired caller's counts keep their word. A call counted before the
/// seal came from a program that was running before the capture was ready.
/// In a capture that never becomes ready nothing is known to be earlier.
#[test]
pub(super) fn folded_counts_keep_the_word_their_program_start_gives() {
    for (tick, sealed_before_fold, seals, expected) in [
        (0, true, true, "started_before_attach"),
        (0, false, true, "started_before_attach"),
        (u64::MAX, true, true, "not_in_key_tracking"),
        (0, false, false, "not_in_key_tracking"),
    ] {
        let mut scene = unsealed_with_start(tick);
        if sealed_before_fold {
            scene.registry.set_semantic_sealed();
        }
        let key = scene.key(1);
        let (_, id) = scene.register(1);
        scene.observe(&key, s1_call("C_Sign", RV_OK, MECHANISM));
        scene.registry.publish();
        assert!(scene.registry.take_instance_for_fold(id).is_some());
        if seals && !sealed_before_fold {
            scene.registry.set_semantic_sealed();
        }
        assert_eq!(
            unattributed_rows(&scene),
            vec![(expected, 1)],
            "tick {tick}, sealed before fold {sealed_before_fold}, seals {seals}"
        );
    }
}

/// A live feed in a capture that never becomes ready claims nothing.
#[test]
pub(super) fn a_capture_that_never_becomes_ready_claims_no_earlier_program() {
    let mut scene = unsealed_with_start(0);
    let key = scene.key(1);
    scene.register(1);
    scene.observe(&key, s1_call("C_Sign", RV_OK, MECHANISM));
    scene.registry.publish();
    assert_eq!(unattributed_rows(&scene), vec![("not_in_key_tracking", 1)]);
}
