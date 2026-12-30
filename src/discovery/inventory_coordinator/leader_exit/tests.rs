//! SPDX-License-Identifier: GPL-3.0-or-later
//! SPDX-FileCopyrightText: 2026 Denis Mingulov
//! split-from: src/discovery/inventory_coordinator/leader_exit.rs

use super::super::tests::NativeScene;
use super::*;

#[test]
fn pending_exit_keeps_custody_then_accepts_a_later_worker_witness() {
    let (mut native, caller) = NativeScene::boxed();
    native
        .scene
        .source
        .set_leader_exit_observation(7, LeaderExitObservation::Unresolved);
    let before = native
        .scene
        .coordinator
        .registry
        .semantic_resource_snapshot()
        .charged_bytes;
    native
        .scene
        .coordinator
        .defer_leader_exit(caller, 7, 1_500, native.domain);
    native
        .scene
        .coordinator
        .retry_pending_leader_exits_with(&mut LeaderExitReadBudget::for_test(128));
    assert!(native.scene.coordinator.adapter.leader_exit_pending(caller));
    assert_eq!(
        native
            .scene
            .coordinator
            .leader_exit
            .pending_leader_exits
            .len(),
        1
    );
    assert_eq!(
        native.scene.coordinator.adapter.live_pin(7).unwrap().1,
        &(7, 500)
    );
    assert!(
        !native
            .scene
            .coordinator
            .adapter
            .record(caller)
            .unwrap()
            .retired
    );
    assert!(
        native
            .scene
            .coordinator
            .registry
            .semantic_resource_snapshot()
            .charged_bytes
            > before
    );
    native
        .scene
        .source
        .set_leader_exit_observation(7, LeaderExitObservation::LiveNonleader);
    native
        .scene
        .coordinator
        .retry_pending_leader_exits_with(&mut LeaderExitReadBudget::for_test(128));
    native.scene.coordinator.commit_batch(false).unwrap();
    assert!(!native.scene.coordinator.adapter.leader_exit_pending(caller));
    assert!(
        native
            .scene
            .coordinator
            .leader_exit
            .pending_leader_exits
            .is_empty()
    );
    assert_eq!(
        native
            .scene
            .coordinator
            .registry
            .semantic_resource_snapshot()
            .charged_bytes,
        before
    );
    assert_eq!(
        native
            .scene
            .coordinator
            .registry
            .gaps()
            .iter()
            .filter(|gap| gap.subject == "leader task link loss")
            .count(),
        1
    );
}

#[test]
fn pending_exit_scheduler_rotates_with_one_fixed_budget() {
    let (mut native, first) = NativeScene::boxed();
    native
        .scene
        .source
        .set_leader_exit_observation(7, LeaderExitObservation::Unresolved);
    native
        .scene
        .coordinator
        .defer_leader_exit(first, 7, 1_500, native.domain);
    for pid in 8..17 {
        native.scene.source.spawn(pid, 500 + u64::from(pid));
        let caller = native
            .scene
            .coordinator
            .adapter
            .admit(pid, ImageAuthority::ScanPinned, 50)
            .unwrap();
        native
            .scene
            .coordinator
            .defer_leader_exit(caller, pid, 1_500, native.domain);
    }
    native
        .scene
        .coordinator
        .retry_pending_leader_exits_with(&mut LeaderExitReadBudget::for_test(0));
    assert_eq!(native.scene.source.leader_exit_queries(), 0);
    assert_eq!(
        native
            .scene
            .coordinator
            .leader_exit
            .pending_leader_exits
            .len(),
        10
    );
    native
        .scene
        .coordinator
        .retry_pending_leader_exits_with(&mut LeaderExitReadBudget::for_test(128));
    assert_eq!(
        native.scene.source.leader_exit_queries(),
        8,
        "at most eight callers in one commit"
    );
    for pid in [15, 16] {
        native
            .scene
            .source
            .set_leader_exit_observation(pid, LeaderExitObservation::LiveNonleader);
    }
    native
        .scene
        .coordinator
        .retry_pending_leader_exits_with(&mut LeaderExitReadBudget::for_test(128));
    assert_eq!(native.scene.source.leader_exit_queries(), 16);
    assert_eq!(
        native
            .scene
            .coordinator
            .leader_exit
            .pending_leader_exits
            .len(),
        8,
        "later callers are served despite unresolved early callers"
    );
}

#[test]
fn pending_exit_storage_refusal_and_stop_keep_semantic_fence() {
    let (mut native, caller) = NativeScene::boxed();
    let charged = native
        .scene
        .coordinator
        .registry
        .semantic_resource_snapshot()
        .charged_bytes;
    native
        .scene
        .coordinator
        .registry
        .reference_semantic_resource_limit(charged);
    native
        .scene
        .coordinator
        .defer_leader_exit(caller, 7, 1_500, native.domain);
    assert!(
        native
            .scene
            .coordinator
            .leader_exit
            .pending_leader_exits
            .is_empty()
    );
    assert!(native.scene.coordinator.adapter.leader_exit_pending(caller));
    native.scene.coordinator.stop();
    assert!(native.scene.coordinator.adapter.leader_exit_pending(caller));
    assert_eq!(
        native.scene.coordinator.adapter.live_pin(7).unwrap().1,
        &(7, 500)
    );
}

#[test]
fn validated_exec_resolves_pending_before_custody_renewal() {
    let (mut native, caller) = NativeScene::boxed();
    native.answer(7, 500, 41);
    native.witness(vec![native.row(41, 1, 7, 100, 0)]);
    native
        .scene
        .source
        .set_leader_exit_observation(7, LeaderExitObservation::Unresolved);
    native
        .scene
        .coordinator
        .defer_leader_exit(caller, 7, 1_500, native.domain);
    native.scene.source.exec(7, 200, "/bin/other");
    native.scene.source.poison_reopen();
    let opens = native.scene.source.reopen_attempts();
    let events = native.witness(vec![native.row(41, 2, 7, 1_600, 1)]);
    let [CallerEvent::ExecRetired { old, new }] = events.as_slice() else {
        panic!("{events:?}");
    };
    assert_eq!(*old, caller);
    assert!(!native.scene.coordinator.adapter.leader_exit_pending(caller));
    assert!(!native.scene.coordinator.adapter.leader_exit_pending(*new));
    assert!(
        native
            .scene
            .coordinator
            .leader_exit
            .pending_leader_exits
            .is_empty()
    );
    assert_eq!(
        native.scene.coordinator.adapter.live_pin(7).unwrap().1,
        &(7, 500)
    );
    assert_eq!(native.scene.source.reopen_attempts(), opens);
    assert!(
        !native
            .scene
            .coordinator
            .registry
            .gaps()
            .iter()
            .any(|gap| gap.subject == "leader task link loss")
    );
}

#[test]
fn stopped_exit_dispositions_share_one_budget_and_retain_no_retry_rows() {
    let (mut native, first) = NativeScene::boxed();
    native.scene.source.spawn(8, 600);
    native
        .scene
        .source
        .set_leader_exit_observation(8, LeaderExitObservation::LiveNonleader);
    let second = native
        .scene
        .coordinator
        .adapter
        .admit(8, ImageAuthority::ScanPinned, 50)
        .unwrap();
    native.scene.coordinator.stop();
    let mut shared_final_work = LeaderExitReadBudget::for_test(1);
    native.scene.coordinator.adjudicate_stopped_leader_exit(
        first,
        7,
        1_500,
        native.domain,
        &mut shared_final_work,
    );
    native.scene.coordinator.adjudicate_stopped_leader_exit(
        second,
        8,
        1_500,
        native.domain,
        &mut shared_final_work,
    );
    native.scene.coordinator.commit_batch(false).unwrap();
    assert_eq!(
        native.scene.source.leader_exit_queries(),
        1,
        "the second record gets no fresh allowance"
    );
    assert!(
        native
            .scene
            .coordinator
            .leader_exit
            .pending_leader_exits
            .is_empty()
    );
    assert!(!native.scene.coordinator.adapter.leader_exit_pending(first));
    assert!(native.scene.coordinator.adapter.leader_exit_pending(second));
    let gaps = native.scene.coordinator.registry.gaps();
    assert_eq!(
        gaps.iter()
            .filter(|gap| gap.caller == Some(first) && gap.subject == "leader task link loss")
            .count(),
        1
    );
    assert_eq!(
        gaps.iter()
            .filter(|gap| gap.caller == Some(second)
                && gap.subject == "main thread ended, whether the program goes on is not known")
            .count(),
        1
    );
    assert_eq!(
        native.scene.coordinator.adapter.live_pin(8).unwrap().1,
        &(8, 600)
    );
}

#[test]
fn stopped_unknown_exit_is_disposed_once_without_later_retry() {
    let (mut native, caller) = NativeScene::boxed();
    native
        .scene
        .source
        .set_leader_exit_observation(7, LeaderExitObservation::Unresolved);
    native.scene.coordinator.stop();
    native.scene.coordinator.adjudicate_stopped_leader_exit(
        caller,
        7,
        1_500,
        native.domain,
        &mut LeaderExitReadBudget::for_test(128),
    );
    native
        .scene
        .source
        .set_leader_exit_observation(7, LeaderExitObservation::LiveNonleader);
    native.scene.coordinator.adjudicate_stopped_leader_exit(
        caller,
        7,
        1_500,
        native.domain,
        &mut LeaderExitReadBudget::for_test(128),
    );
    native.scene.coordinator.commit_batch(false).unwrap();
    assert_eq!(native.scene.source.leader_exit_queries(), 1);
    assert!(
        native
            .scene
            .coordinator
            .leader_exit
            .pending_leader_exits
            .is_empty()
    );
    assert!(native.scene.coordinator.adapter.leader_exit_pending(caller));
    assert!(
        !native
            .scene
            .coordinator
            .registry
            .gaps()
            .iter()
            .any(|gap| gap.subject == "leader task link loss")
    );
}

#[test]
fn production_stop_gate_adjudicates_pending_leader_exits() {
    use crate::inventory_capture::LaneHost;
    // The classic loop stops its host exactly once per run
    // through `LaneHost::stop_coordinator` (in-loop latches plus
    // the post-loop gate); that gate must adjudicate pending
    // leader exits and disclose them before the final commit.
    let (mut native, caller) = NativeScene::boxed();
    native
        .scene
        .source
        .set_leader_exit_observation(7, LeaderExitObservation::Unresolved);
    native
        .scene
        .coordinator
        .defer_leader_exit(caller, 7, 1_500, native.domain);
    assert!(
        !native
            .scene
            .coordinator
            .leader_exit
            .pending_leader_exits
            .is_empty()
    );
    LaneHost::stop_coordinator(&mut native.scene.coordinator);
    assert!(
        native
            .scene
            .coordinator
            .leader_exit
            .pending_leader_exits
            .is_empty()
    );
    // The fence stays: unproved inputs remain refused, disclosed.
    assert!(native.scene.coordinator.adapter.leader_exit_pending(caller));
    // The final commit publishes the staged stop disclosure.
    native.scene.coordinator.commit_batch(false).unwrap();
    let gaps = native.scene.coordinator.registry.gaps();
    assert_eq!(
        gaps.iter()
            .filter(|gap| gap.caller == Some(caller)
                && gap.subject == "main thread ended, whether the program goes on is not known")
            .count(),
        1
    );
    // Idempotent: a second gate records nothing further.
    LaneHost::stop_coordinator(&mut native.scene.coordinator);
    native.scene.coordinator.commit_batch(false).unwrap();
    assert_eq!(
        native
            .scene
            .coordinator
            .registry
            .gaps()
            .iter()
            .filter(
                |gap| gap.subject == "main thread ended, whether the program goes on is not known"
            )
            .count(),
        1
    );
}
