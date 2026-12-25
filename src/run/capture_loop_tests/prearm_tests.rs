//! SPDX-License-Identifier: GPL-3.0-or-later
//! SPDX-FileCopyrightText: 2026 Denis Mingulov <denis@mingulov.com>
//! Terminal use and health evidence for a real, mapped pre-arm watch.

use super::{CaptureEnd, finish_prearm_terminal, seal_terminal_snapshot, seal_trace_kernel};
use crate::discovery::engine::tests::{
    prearm_mapped_engine_with_declared_stamps, watched_prearm_record,
};
use crate::metrics::{CaptureSnapshot, ConsumerFixture, KernelEvidence, PrearmFault, PrearmRead};
use crate::render::{PrearmWatch, PrearmWatchEnd, PrearmWatchState};

fn interval(state: PrearmWatchState, cause: PrearmWatchEnd, until: Option<u64>) -> PrearmWatch {
    PrearmWatch {
        state,
        since_ns: Some(900),
        until_ns: until,
        ended_by: Some(cause),
        changed: None,
    }
}

fn truncated() -> PrearmWatch {
    interval(
        PrearmWatchState::Ended,
        PrearmWatchEnd::HealthLoss,
        Some(1500),
    )
}

fn idle() -> PrearmWatch {
    interval(
        PrearmWatchState::ArmedIdle,
        PrearmWatchEnd::ScopeEnd,
        Some(5000),
    )
}

fn close_at(read: PrearmRead<'_>, end: CaptureEnd, stop_ns: Option<u64>) -> PrearmWatch {
    let (_fixture, mut engine, session, _) = prearm_mapped_engine_with_declared_stamps(900);
    // Distinguish the last verified bound from both the arm and the stop.
    engine.refresh_prearm_liveness(&session, Some(1500));
    assert_eq!(
        watched_prearm_record(&engine).watch.unwrap().state,
        PrearmWatchState::Armed
    );
    finish_prearm_terminal(
        &mut engine,
        &session,
        &[],
        end,
        read,
        0,
        stop_ns,
        None,
        end == CaptureEnd::Error,
        None,
    );
    watched_prearm_record(&engine).watch.unwrap()
}

fn close(read: PrearmRead<'_>) -> PrearmWatch {
    close_at(read, CaptureEnd::DurationExpired, Some(5000))
}

fn close_snapshot(snapshot: &CaptureSnapshot) -> PrearmWatch {
    close(PrearmRead::from_snapshot(Some(snapshot)))
}

fn zero_row(snapshot: &CaptureSnapshot) {
    let [row] = snapshot.reports() else {
        panic!("expected exactly one row")
    };
    assert_eq!((row.calls, row.errors, row.in_flight), (0, 0, 0));
}

fn scope_truncated() -> PrearmWatch {
    interval(
        PrearmWatchState::Ended,
        PrearmWatchEnd::ScopeUncertain,
        Some(1500),
    )
}

#[test]
fn prearm_every_unread_kernel_cell_truncates() {
    assert_eq!(
        close(PrearmRead::trace(
            &Ok(Vec::new()),
            KernelEvidence::default()
        )),
        idle()
    );
    // Per-bit expected cause: an unread scope/identity cell (cgroup scope,
    // ABI refusals, owner/cookie/root control) is scope uncertainty; every
    // other unread cell, including future bits, is health loss.
    let scope_bits = [4, 8, 9, 10, 11];
    for bit in (0..14).chain([63]) {
        let kernel = KernelEvidence {
            unknown_cells: 1 << bit,
            ..Default::default()
        };
        let want = if scope_bits.contains(&bit) {
            scope_truncated()
        } else {
            truncated()
        };
        assert_eq!(
            close(PrearmRead::trace(&Ok(Vec::new()), kernel)),
            want,
            "unread bit {bit}"
        );
    }
}

/// The terminal sequence of every close path: the global held-fd identity
/// check files its gap, then the watch closes. A persistent `fstat`
/// failure reaches the watch through its own per-object recheck
/// (`scope_uncertain` at the last proven bound); a transient failure the
/// later per-object recheck re-proves keeps the idle claim, because the
/// recheck compares the held descriptor against its original pin.
#[test]
fn prearm_terminal_identity_failure_reaches_the_watch() {
    use crate::discovery::identity::pin_check_fault_test::with_faults;
    for (faults, want) in [(u32::MAX, scope_truncated()), (1, idle())] {
        let (_fixture, mut engine, session, _) = prearm_mapped_engine_with_declared_stamps(900);
        engine.refresh_prearm_liveness(&session, Some(1500));
        let object = *engine.prearm_watch_objects_for_test().first().unwrap();
        with_faults([(object, faults)], || {
            let check = engine.pinned().check_unchanged();
            assert!(check.is_err());
            let mut noted = false;
            assert!(super::terminal_identity_or_gap(|| noted = true, check).is_err());
            assert!(noted);
            engine.note_terminal_identity_check_failed();
            finish_prearm_terminal(
                &mut engine,
                &session,
                &[],
                CaptureEnd::DurationExpired,
                PrearmRead::trace(&Ok(Vec::new()), KernelEvidence::default()),
                0,
                Some(5000),
                None,
                false,
                None,
            );
        });
        assert_eq!(
            watched_prearm_record(&engine).watch.unwrap(),
            want,
            "faults {faults}"
        );
    }
}

#[test]
fn prearm_failed_counter_slot_never_proves_idle() {
    let snapshot = ConsumerFixture::new().quiet_counter(1, Some(PrearmFault::Stats));
    zero_row(&snapshot);
    let record = snapshot.counter_collection().unwrap();
    assert_eq!(record["status"], "fresh");
    assert_eq!(
        record["bank_gaps"],
        serde_json::json!({
            "failed_slots": 1, "health_failed": false, "kernel_failed": false
        })
    );
    assert_eq!(close_snapshot(&snapshot), truncated());
}

#[test]
fn prearm_counter_health_failure_never_proves_idle() {
    let snapshot = ConsumerFixture::new().quiet_counter(1, Some(PrearmFault::Health));
    zero_row(&snapshot);
    assert_eq!(
        snapshot.counter_collection().unwrap()["bank_gaps"],
        serde_json::json!({
            "failed_slots": 0, "health_failed": true, "kernel_failed": false
        })
    );
    assert_eq!(close_snapshot(&snapshot), truncated());
}

#[test]
fn prearm_counter_kernel_failure_never_proves_idle() {
    let snapshot = ConsumerFixture::new().quiet_counter(1, Some(PrearmFault::Kernel));
    zero_row(&snapshot);
    assert_eq!(snapshot.kernel_evidence().unknown_cells, 0x3fff);
    assert!(
        PrearmRead::from_snapshot(Some(&snapshot))
            .reports()
            .is_none()
    );
    assert_eq!(close_snapshot(&snapshot), scope_truncated());
}

#[test]
fn prearm_unread_legacy_stats_never_prove_idle() {
    let snapshot = ConsumerFixture::new().quiet_legacy(Some(PrearmFault::Stats));
    zero_row(&snapshot);
    assert_eq!(
        snapshot.legacy_collection().unwrap(),
        serde_json::json!({
            "unread_stats": 1, "rv_failed": false, "unread_internal": 0, "unknown_evidence": []
        })
    );
    assert_eq!(close_snapshot(&snapshot), truncated());
}

#[test]
fn prearm_exact_counts_survive_auxiliary_legacy_gaps() {
    let mut fixture = ConsumerFixture::new();
    let counter = fixture.quiet_counter(1, None);
    zero_row(&counter);
    assert_eq!(close_snapshot(&counter), idle());
    for fault in [None, Some(PrearmFault::Rvs), Some(PrearmFault::Internal)] {
        let snapshot = fixture.quiet_legacy(fault);
        zero_row(&snapshot);
        assert_eq!(snapshot.has_legacy_gap(), fault.is_some());
        assert_eq!(close_snapshot(&snapshot), idle());
    }
}

#[test]
fn prearm_stale_counter_cannot_extend_a_quiet_baseline() {
    let mut fixture = ConsumerFixture::new();
    let good = fixture.quiet_counter(1, None);
    let stale = fixture
        .terminal(
            p11scope_ebpf_common::CounterMode::Counts,
            1,
            5,
            Some(crate::metrics::ConsumerFault::BankQuarantined),
        )
        .unwrap();
    zero_row(&stale);
    assert_eq!(stale.reports(), good.reports());
    assert_eq!(stale.counter_collection().unwrap()["status"], "stale");
    assert_eq!(close_snapshot(&stale), truncated());
}

#[test]
fn prearm_counter_discontinuity_cannot_prove_uninterrupted_silence() {
    let mut fixture = ConsumerFixture::new();
    fixture.quiet_counter(1, None);
    let changed = fixture.quiet_counter(2, None);
    assert_eq!(changed.counter_collection().unwrap()["discontinuity"], true);
    zero_row(&changed);
    assert_eq!(close_snapshot(&changed), truncated());
}

#[test]
fn prearm_degraded_counter_with_readable_kernel_has_no_use_proof() {
    let snapshot = CaptureSnapshot::degraded_counter(
        "read_rvs",
        KernelEvidence::default(),
        "missing terminal read".into(),
    );
    assert!(snapshot.reports().is_empty());
    assert_eq!(snapshot.kernel_evidence().unknown_cells, 0);
    assert_eq!(close_snapshot(&snapshot), truncated());
}

#[test]
fn prearm_degraded_legacy_snapshot_truncates() {
    let snapshot = CaptureSnapshot::degraded_legacy("legacy_stats", "missing terminal read".into());
    assert_eq!(snapshot.kernel_evidence().unknown_cells, 0x3fff);
    assert!(
        PrearmRead::from_snapshot(Some(&snapshot))
            .reports()
            .is_none()
    );
    assert_eq!(close_snapshot(&snapshot), scope_truncated());
}

#[test]
fn prearm_failed_final_read_cannot_reuse_quiet_rows() {
    let mut fixture = ConsumerFixture::new();
    for good in [
        fixture.quiet_counter(1, None),
        fixture.quiet_legacy(None),
        ConsumerFixture::ordinary_snapshot(true),
    ] {
        let (snapshot, error) =
            seal_terminal_snapshot(Some(&good), Err(anyhow::anyhow!("terminal")));
        assert!(error.is_some());
        assert_eq!(snapshot.reports(), good.reports());
        assert!(
            PrearmRead::from_snapshot(Some(&snapshot))
                .reports()
                .is_none()
        );
        assert_eq!(close_snapshot(&snapshot), truncated());
    }
}

#[test]
fn prearm_events_only_seal_has_no_use_or_health_proof() {
    let (snapshot, error) = seal_terminal_snapshot(None, Err(anyhow::anyhow!("no terminal read")));
    assert!(error.is_some());
    assert!(snapshot.reports().is_empty());
    assert_eq!(close_snapshot(&snapshot), scope_truncated());
    let read = PrearmRead::from_snapshot(Some(&snapshot));
    assert!(read.reports().is_none());
    assert_eq!(
        read.kernel(),
        KernelEvidence {
            unknown_cells: 0x3fff,
            ..Default::default()
        }
    );
}

#[test]
fn prearm_trace_failed_counts_truncate_with_clean_health() {
    let reports = Err(anyhow::anyhow!("terminal STATS"));
    let (kernel, error) =
        seal_trace_kernel(Ok(KernelEvidence::default()), |_| panic!("unexpected gap"));
    assert!(error.is_none());
    let read = PrearmRead::trace(&reports, kernel);
    assert!(read.reports().is_none());
    assert_eq!(close(read), truncated());
}

#[test]
fn prearm_trace_unread_watch_health_truncates() {
    let mut diagnosed = false;
    let (kernel, error) =
        seal_trace_kernel(Err(anyhow::anyhow!("terminal watch")), |_| diagnosed = true);
    assert!(diagnosed);
    assert!(error.is_some());
    assert_eq!(
        close(PrearmRead::trace(&Ok(Vec::new()), kernel)),
        scope_truncated()
    );
    assert_eq!(
        kernel,
        KernelEvidence {
            unknown_cells: 0x3fff,
            ..Default::default()
        }
    );
}

#[test]
fn prearm_trace_preserves_known_kernel_and_observed_use() {
    let measured = KernelEvidence {
        nest_suppressed: 5,
        nest_untracked: 2,
        ..Default::default()
    };
    let (kernel, error) = seal_trace_kernel(Ok(measured), |_| panic!("unexpected gap"));
    assert!(error.is_none());
    assert_eq!(kernel, measured);
    let mut rows = ConsumerFixture::new().quiet_legacy(None).reports().to_vec();
    rows[0].in_flight = 1;
    rows[0].module = None;
    rows[0].target_object = None;
    assert_eq!(
        close(PrearmRead::trace(&Ok(rows), kernel)),
        interval(
            PrearmWatchState::Ended,
            PrearmWatchEnd::ScopeEnd,
            Some(5000)
        )
    );
}

#[test]
fn prearm_owned_profile_missing_read_truncates_without_a_stop_stamp() {
    let read = PrearmRead::from_snapshot(None);
    assert!(read.reports().is_none());
    assert_eq!(
        read.kernel(),
        KernelEvidence {
            unknown_cells: 0x3fff,
            ..Default::default()
        }
    );
    assert_eq!(close_at(read, CaptureEnd::Error, None), scope_truncated());
    let missing = ConsumerFixture::new().quiet_legacy(Some(PrearmFault::Stats));
    assert_eq!(
        close_at(
            PrearmRead::from_snapshot(Some(&missing)),
            CaptureEnd::Error,
            None
        ),
        truncated()
    );
}

#[test]
fn prearm_owned_trace_preserves_independent_read_failures() {
    let (unknown, error) = seal_trace_kernel(Err(anyhow::anyhow!("handoff evidence")), |_| {});
    assert!(error.is_some());
    for (reports, kernel, want) in [
        (
            Err(anyhow::anyhow!("handoff STATS")),
            KernelEvidence::default(),
            truncated(),
        ),
        (Ok(Vec::new()), unknown, scope_truncated()),
    ] {
        assert_eq!(
            close_at(PrearmRead::trace(&reports, kernel), CaptureEnd::Error, None),
            want
        );
    }
    assert_eq!(
        close_at(
            PrearmRead::trace(&Ok(Vec::new()), KernelEvidence::default()),
            CaptureEnd::Error,
            None
        ),
        interval(PrearmWatchState::ArmedIdle, PrearmWatchEnd::Stop, None)
    );
}

#[test]
fn prearm_fresh_legacy_partial_kernel_keeps_counts_and_refuses_idle() {
    let snapshot = ConsumerFixture::new().quiet_legacy(Some(PrearmFault::Kernel));
    zero_row(&snapshot);
    let read = PrearmRead::from_snapshot(Some(&snapshot));
    assert_eq!(read.reports(), Some(snapshot.reports()));
    assert_eq!(read.kernel().unknown_cells, 1 << 13);
    assert_eq!(close(read), truncated());
}

/// The real bank pairing: the RV fault bit always arrives with its
/// `rv_update_failures` loss cell. The application counts stay exact use
/// evidence, and the loss cell still voids the idle claim.
#[test]
fn prearm_counter_rv_lower_bound_preserves_exact_application_counts() {
    let snapshot = ConsumerFixture::new().quiet_counter(1, Some(PrearmFault::Rvs));
    zero_row(&snapshot);
    assert_eq!(
        snapshot.counter_collection().unwrap()["rv_lower_bound"],
        true
    );
    assert_eq!(snapshot.kernel_evidence().rv_update_failures, 1);
    let read = PrearmRead::from_snapshot(Some(&snapshot));
    assert_eq!(read.reports(), Some(snapshot.reports()));
    assert_eq!(read.kernel().rv_update_failures, 1);
    assert_eq!(read.kernel().unknown_cells, 0);
    assert_eq!(close(read), truncated());
}

#[test]
fn prearm_missing_counts_preserve_scope_cause_and_frozen_stop() {
    let kernel = KernelEvidence {
        abi_refusals: 1,
        unknown_cells: 1,
        ..Default::default()
    };
    let reports = Err(anyhow::anyhow!("terminal STATS"));
    let read = PrearmRead::trace(&reports, kernel);
    assert_eq!(
        close_at(read, CaptureEnd::Signal, Some(1200)),
        interval(
            PrearmWatchState::Ended,
            PrearmWatchEnd::ScopeUncertain,
            Some(1200)
        )
    );
}

#[test]
fn prearm_used_modules_never_converts_an_unread_set_to_silence() {
    let (engine, _) = crate::discovery::engine::tests::selection_output_engines();
    let used = |rows| super::prearm_used_modules(rows, engine.plan(), engine.pinned());
    assert_eq!(used(None), None);
    assert_eq!(used(Some(&[])), Some(std::collections::BTreeSet::new()));
}
