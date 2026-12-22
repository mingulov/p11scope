//! SPDX-License-Identifier: GPL-3.0-or-later
//! SPDX-FileCopyrightText: 2026 Denis Mingulov <denis@mingulov.com>
//! Terminal health must gate both the verification instant and the end cause.

use super::{BTreeSet, finish_prearm_terminal_health, prearm_mapped_engine_with_declared_stamps};
use crate::metrics::KernelEvidence;
use crate::render::{PrearmWatch, PrearmWatchEnd, PrearmWatchState};

#[test]
fn prearm_unknown_terminal_health_stops_at_arm_without_a_later_verification() {
    let kernel = KernelEvidence {
        unknown_cells: 1,
        ..Default::default()
    };
    assert_eq!(
        finish_prearm_terminal_health(kernel, 0, 0),
        PrearmWatch {
            state: PrearmWatchState::Ended,
            since_ns: Some(1000),
            until_ns: Some(1000),
            ended_by: Some(PrearmWatchEnd::HealthLoss),
            changed: None,
        }
    );
}

#[test]
fn prearm_global_gate_preserves_last_proof_without_a_current_module() {
    // Exercise the global gate independently of the per-module health map.
    let (_fixture, mut engine, session, _) = prearm_mapped_engine_with_declared_stamps(900);
    engine.refresh_prearm_liveness(&session, Some(1500));
    let object = *engine.prearm_watch.prearm.watches().keys().next().unwrap();
    assert_eq!(
        engine
            .prearm_watch
            .prearm
            .get(object)
            .unwrap()
            .render()
            .state,
        PrearmWatchState::Armed
    );
    engine.publish.plan.modules.clear();
    let kernel = KernelEvidence {
        unknown_cells: 1 << 13,
        ..Default::default()
    };
    engine.finish_prearm_capture(
        &session,
        PrearmWatchEnd::Stop,
        Some(&BTreeSet::new()),
        &[],
        Some(5000),
        &kernel,
        0,
        None,
        false,
        None,
    );
    assert_eq!(
        engine.prearm_watch.prearm.get(object).unwrap().render(),
        PrearmWatch {
            state: PrearmWatchState::Ended,
            since_ns: Some(900),
            until_ns: Some(1500),
            ended_by: Some(PrearmWatchEnd::HealthLoss),
            changed: None,
        }
    );
}

#[test]
fn prearm_attachment_gate_is_scoped_to_the_watched_module() {
    for own in [true, false] {
        let (_fixture, mut engine, session, declared) =
            prearm_mapped_engine_with_declared_stamps(900);
        engine.refresh_prearm_liveness(&session, Some(1500));
        let slot = if own { declared[0] } else { u32::MAX };
        engine.finish_prearm_capture(
            &session,
            PrearmWatchEnd::ScopeEnd,
            Some(&BTreeSet::new()),
            &[(slot, "attach".into())],
            Some(5000),
            &KernelEvidence::default(),
            0,
            None,
            false,
            None,
        );
        let (state, until_ns, cause) = if own {
            (PrearmWatchState::Ended, 1500, PrearmWatchEnd::HealthLoss)
        } else {
            (PrearmWatchState::ArmedIdle, 5000, PrearmWatchEnd::ScopeEnd)
        };
        assert_eq!(
            super::watched_prearm_record(&engine).watch.unwrap(),
            PrearmWatch {
                state,
                since_ns: Some(900),
                until_ns: Some(until_ns),
                ended_by: Some(cause),
                changed: None,
            }
        );
    }
}

#[test]
fn prearm_unknown_use_cannot_truncate_an_interval_that_never_armed() {
    let fixture = super::DiscoveryLifecycleFixture::start();
    let mut engine = fixture.discover_prearm_before_load();
    let session = super::ScriptedSession::default();
    assert_eq!(
        super::watched_prearm_record(&engine).watch.unwrap().state,
        PrearmWatchState::PinnedUnarmed
    );
    engine.finish_prearm_capture(
        &session,
        PrearmWatchEnd::Stop,
        None,
        &[],
        Some(5000),
        &KernelEvidence::default(),
        0,
        None,
        false,
        None,
    );
    assert_eq!(
        super::watched_prearm_record(&engine).watch.unwrap(),
        PrearmWatch {
            state: PrearmWatchState::Ended,
            since_ns: None,
            until_ns: Some(5000),
            ended_by: Some(PrearmWatchEnd::Stop),
            changed: None,
        }
    );
}

fn identity_close(
    mid_faults: u32,
    terminal_faults: u32,
) -> (crate::render::PrearmWatchState, PrearmWatch) {
    use crate::discovery::identity::pin_check_fault_test::with_faults;
    let (_fixture, mut engine, session, _) = prearm_mapped_engine_with_declared_stamps(900);
    let object = *engine.prearm_watch.prearm.watches().keys().next().unwrap();
    with_faults([(object, mid_faults)], || {
        engine.refresh_prearm_liveness(&session, Some(1500))
    });
    let mid = engine
        .prearm_watch
        .prearm
        .get(object)
        .unwrap()
        .render()
        .state;
    with_faults([(object, terminal_faults)], || {
        engine.finish_prearm_capture(
            &session,
            PrearmWatchEnd::ScopeEnd,
            Some(&BTreeSet::new()),
            &[],
            Some(5000),
            &KernelEvidence::default(),
            0,
            None,
            false,
            None,
        )
    });
    (mid, super::watched_prearm_record(&engine).watch.unwrap())
}

fn identity_interval(state: PrearmWatchState, until: u64, cause: PrearmWatchEnd) -> PrearmWatch {
    PrearmWatch {
        state,
        since_ns: Some(900),
        until_ns: Some(until),
        ended_by: Some(cause),
        changed: None,
    }
}

/// A failed terminal held-fd recheck is unproven identity, never success:
/// the watch cannot advance its bound to the stop, cannot earn idle, and
/// closes `scope_uncertain` at the last proven bound. The healthy twin
/// keeps its idle claim.
#[test]
fn prearm_failed_terminal_identity_recheck_never_proves_idle() {
    assert_eq!(
        identity_close(0, 0),
        (
            PrearmWatchState::Armed,
            identity_interval(PrearmWatchState::ArmedIdle, 5000, PrearmWatchEnd::ScopeEnd)
        )
    );
    assert_eq!(
        identity_close(0, u32::MAX),
        (
            PrearmWatchState::Armed,
            identity_interval(
                PrearmWatchState::Ended,
                1500,
                PrearmWatchEnd::ScopeUncertain
            )
        )
    );
}

/// A link snapshot advances the verified bound only at an instant whose
/// identity recheck succeeded: a mid-capture failure keeps the bound at
/// the arm instant. A later successful recheck re-proves the cumulative
/// pin (the held descriptor still matches its original `(ino, size,
/// ctime)`), so the idle claim survives a transient failure.
#[test]
fn prearm_failed_mid_capture_identity_recheck_cannot_advance_the_bound() {
    assert_eq!(
        identity_close(1, u32::MAX),
        (
            PrearmWatchState::Armed,
            identity_interval(PrearmWatchState::Ended, 900, PrearmWatchEnd::ScopeUncertain)
        )
    );
    assert_eq!(
        identity_close(1, 0),
        (
            PrearmWatchState::Armed,
            identity_interval(PrearmWatchState::ArmedIdle, 5000, PrearmWatchEnd::ScopeEnd)
        )
    );
}

/// Unproven identity is per object: a sibling watch over an object that is
/// no longer pinned (its recheck cannot run) truncates alone, while the
/// proven watch keeps its idle claim through the same close.
#[test]
fn prearm_unproven_identity_is_scoped_to_its_object() {
    let (_fixture, mut engine, session, _) = prearm_mapped_engine_with_declared_stamps(900);
    engine.refresh_prearm_liveness(&session, Some(1500));
    let object = *engine.prearm_watch.prearm.watches().keys().next().unwrap();
    let sibling = crate::discovery::identity::PinnedObjectId(u32::MAX);
    assert!(engine.pinned().check_object_unchanged(sibling).is_err());
    let declared = engine
        .prearm_watch
        .prearm
        .get(object)
        .unwrap()
        .declared()
        .clone();
    engine
        .prearm_watch
        .prearm
        .install_watch_for_test(sibling, crate::prearm_module::PrearmWatch::new(declared));
    engine.finish_prearm_capture(
        &session,
        PrearmWatchEnd::ScopeEnd,
        Some(&BTreeSet::new()),
        &[],
        Some(5000),
        &KernelEvidence::default(),
        0,
        None,
        false,
        None,
    );
    assert_eq!(
        engine.prearm_watch.prearm.get(object).unwrap().render(),
        identity_interval(PrearmWatchState::ArmedIdle, 5000, PrearmWatchEnd::ScopeEnd)
    );
    // The sibling arms in the final link evaluation, so its bound is its
    // own arm instant.
    assert_eq!(
        engine.prearm_watch.prearm.get(sibling).unwrap().render(),
        identity_interval(PrearmWatchState::Ended, 900, PrearmWatchEnd::ScopeUncertain)
    );
}
