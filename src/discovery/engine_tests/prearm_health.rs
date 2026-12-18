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
    let object = *engine.prearm.watches().keys().next().unwrap();
    assert_eq!(
        engine.prearm.get(object).unwrap().render().state,
        PrearmWatchState::Armed
    );
    engine.plan.modules.clear();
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
        engine.prearm.get(object).unwrap().render(),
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
