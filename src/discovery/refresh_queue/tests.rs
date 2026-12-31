//! SPDX-License-Identifier: GPL-3.0-or-later
//! SPDX-FileCopyrightText: 2026 Denis Mingulov
//! split-from: src/discovery/refresh_queue.rs

use super::*;
use crate::discovery::engine::FAKE_PID_FLOOR;

/// Owner 3b table: the retirement prover maps live state to
/// the one justification it admits, or nothing when the
/// generation is unreadable (fail closed: keep pins + named
/// gap). Untracked views follow their views out (management);
/// provably exited originals carry Exited (reuse proves the
/// original is gone); a live-same generation retires only by
/// management decision (capacity eviction); exec-changed
/// generations carry IdentityChanged. Replace/prune N/A: only
/// successful scans yield refreshed tuples (failures land in
/// `failed_scan_pids` + rows), so their incoming is proven by
/// construction.
#[test]
fn admission_owner3b_retirement_proofs() {
    use super::{RetirementProof, classify_retirement};
    use crate::process::{EndProof, Life};
    let ended = |taken| Life::Ended(EndProof::for_test(1, taken));
    let unreadable = || Life::Unknown("unreadable".to_string());
    // Untracked views follow their views out whatever the pins say.
    for state in [Life::Runs, ended(false), ended(true), unreadable()] {
        assert_eq!(
            classify_retirement(false, state.clone()),
            Some(RetirementProof::OperatorRemoval),
            "untracked: {state:?}"
        );
    }
    // A provably exited original carries Exited; reuse proves
    // the original is gone, so it carries Exited too.
    for state in [ended(false), ended(true)] {
        assert_eq!(
            classify_retirement(true, state.clone()),
            Some(RetirementProof::Exited),
            "gone: {state:?}"
        );
    }
    // A live-same generation retires only by management decision
    // (capacity eviction); re-admit re-proves.
    assert_eq!(
        classify_retirement(true, Life::Runs),
        Some(RetirementProof::OperatorRemoval)
    );
    // An unreadable generation keeps its pins (fail closed).
    assert_eq!(classify_retirement(true, unreadable()), None);
}

/// Move pin (3a1): intake/complete/snapshot/clear round-trip
/// through the seam (consumed renewals take a fresh serial,
/// retries are idempotent; completion drops exactly the serviced
/// set).
#[test]
fn refresh_queue_round_trip() {
    let mut queue = RefreshQueue::new();
    assert!(queue.is_empty());
    let views: Vec<ProcessView> = Vec::new();
    let intake = queue.request(10, Some(100), false, None, &views, false, None);
    assert!(matches!(
        intake,
        RefreshIntake::Accepted {
            serial: 1,
            owner: None,
            inserted: true,
        }
    ));
    let intake = queue.request(10, Some(200), false, None, &views, false, None);
    assert!(
        matches!(
            intake,
            RefreshIntake::Accepted {
                serial: 1,
                inserted: false,
                ..
            }
        ),
        "a retry re-queue retains without a new serial"
    );
    assert_eq!(queue.get(&10).unwrap().first_seen_ns, Some(100));
    let intake = queue.request(10, Some(200), true, None, &views, false, None);
    assert!(
        matches!(
            intake,
            RefreshIntake::Accepted {
                serial: 2,
                inserted: true,
                ..
            }
        ),
        "a consumed renewal bumps the serial"
    );
    let snap = queue.snapshot();
    assert_eq!(snap.get(&10), Some(&2));
    queue.request(20, Some(200), false, None, &views, false, None);
    queue.complete(&snap, &BTreeSet::new());
    assert!(queue.get(&10).is_none());
    assert!(queue.get(&20).is_some());
    let snap = queue.snapshot();
    queue.complete(&snap, &BTreeSet::from([20]));
    assert!(queue.get(&20).is_some(), "failed entries stay queued");
    queue.request(
        30,
        Some(200),
        false,
        Some(ProcessViewId::for_test(7)),
        &views,
        false,
        None,
    );
    queue.clear_for_view(ProcessViewId::for_test(8), 30);
    assert!(queue.get(&30).is_some(), "a foreign view clears nothing");
    queue.clear_for_view(ProcessViewId::for_test(7), 30);
    assert!(queue.get(&30).is_none());
}

/// Move pin (3a1): a full queue relieves one departed ownerless
/// entry for a live waiter; serial exhaustion refuses. (Fake pids
/// have no `/proc` directory and no views, so they relieve
/// deterministically.)
#[test]
fn refresh_queue_relief_and_serial_exhaustion() {
    let mut queue = RefreshQueue::new();
    let views: Vec<ProcessView> = Vec::new();
    for offset in 0..MAX_PENDING_REFRESH {
        let pid = FAKE_PID_FLOOR + offset as u32;
        let intake = queue.request(pid, Some(100), false, None, &views, false, None);
        assert!(matches!(intake, RefreshIntake::Accepted { .. }));
    }
    assert_eq!(queue.len(), MAX_PENDING_REFRESH);
    // The waiter is live (its own view carries it); relief evicts
    // one departed entry and the waiter queues.
    let me = std::process::id();
    let views = vec![ProcessView::open(ProcessViewId::for_test(0), me).unwrap()];
    let intake = queue.request(
        me,
        Some(200),
        false,
        None,
        &views,
        false,
        Some(WaiterProof::LiveView),
    );
    assert!(
        matches!(intake, RefreshIntake::Accepted { .. }),
        "relief evicts a departed entry for the waiter"
    );
    assert_eq!(queue.len(), MAX_PENDING_REFRESH);
    // Serial exhaustion refuses even an existing entry's renewal.
    queue.set_last_serial_for_test(u64::MAX);
    let intake = queue.request(me, Some(200), true, None, &views, false, None);
    assert!(
        matches!(intake, RefreshIntake::SerialsExhausted { .. }),
        "exhausted serials refuse"
    );
}

/// Owner 3a2 table: one queue, one serial rule, one reclaim rule,
/// one relief bound. Consumed records renew (fresh serial, so
/// completion drops exactly the snapshot set) while retry
/// re-queues are idempotent (the exec re-arm protocol pins
/// prepared serials); every insert stamps the renewal clock; a
/// matched exit reclaims only ownerless entries whose every stamp
/// predates it (a successor's renewal and unknown clocks keep the
/// work); relief examines at most one full sweep per pass; the
/// cap stays 256.
#[test]
fn admission_owner3a2_queue_invariants() {
    // Serials: a consumed re-queue bumps, so a request renewed
    // during service survives that service's completion; a retry
    // re-queue is an idempotent signal the service consumes.
    let mut queue = RefreshQueue::new();
    let views: Vec<ProcessView> = Vec::new();
    queue.request(10, Some(100), false, None, &views, false, None);
    let snap = queue.snapshot();
    queue.request(10, Some(100), true, None, &views, false, None);
    assert_eq!(
        queue.snapshot().get(&10),
        Some(&2),
        "a consumed re-queue takes a fresh serial"
    );
    queue.complete(&snap, &BTreeSet::new());
    assert!(
        queue.get(&10).is_some(),
        "renewed-during-service survives completion"
    );
    queue.request(10, Some(100), false, None, &views, false, None);
    assert_eq!(
        queue.snapshot().get(&10),
        Some(&2),
        "a retry re-queue adds no new serial"
    );
    queue.complete(&queue.snapshot(), &BTreeSet::new());
    assert!(
        queue.get(&10).is_none(),
        "an unrenewed retry is consumed by service"
    );
    // Renewal stamps: inserts stamp now; re-queues restamp the
    // renewal clock but keep the scheduling age.
    let mut queue = RefreshQueue::new();
    queue.request(10, Some(100), false, None, &views, false, None);
    assert_eq!(queue.get(&10).unwrap().renewed_ns, Some(100));
    queue.request(10, Some(200), true, None, &views, false, None);
    let renewed = queue.get(&10).unwrap();
    assert_eq!(renewed.first_seen_ns, Some(100));
    assert_eq!(renewed.renewed_ns, Some(200));
    // Reclaim: only ownerless entries whose every stamp predates
    // the matched exit go; successors, unknown clocks and owned
    // entries stay.
    let mut queue = RefreshQueue::new();
    queue.request(11, Some(100), false, None, &views, false, None);
    assert!(queue.reclaim_on_exit(11, 200));
    assert!(queue.get(&11).is_none());
    let mut queue = RefreshQueue::new();
    queue.request(12, Some(100), false, None, &views, false, None);
    queue.request(12, Some(300), true, None, &views, false, None);
    assert!(
        !queue.reclaim_on_exit(12, 200),
        "a successor's renewal keeps the request across a deferred old exit"
    );
    assert!(queue.get(&12).is_some());
    let mut queue = RefreshQueue::new();
    queue.request(13, None, false, None, &views, false, None);
    assert!(
        !queue.reclaim_on_exit(13, 200),
        "unknown clocks keep the work"
    );
    let mut queue = RefreshQueue::new();
    queue.request(
        14,
        Some(100),
        false,
        Some(ProcessViewId::for_test(7)),
        &views,
        false,
        None,
    );
    assert!(
        !queue.reclaim_on_exit(14, 200),
        "owned entries retire with their view"
    );
    // Relief bound: one full sweep per pass; exhaustion refuses
    // even with a victim present; the next pass restores.
    assert_eq!(
        super::RELIEF_SCAN_PER_PASS,
        256,
        "the relief sweep covers the queue once per pass"
    );
    assert_eq!(
        MAX_PENDING_REFRESH, 256,
        "the queue cap stays 256 (pressure #136/#137)"
    );
    let mut queue = RefreshQueue::new();
    assert_eq!(queue.relief_allowance_for_test(), 256);
    // Self sorts first (real pids < 5M fake floor): ownerless,
    // viewless, present in /proc — examined, never evicted.
    let live = std::process::id();
    queue.request(live, Some(100), false, None, &views, false, None);
    queue.request(5_000_000, Some(100), false, None, &views, false, None);
    queue.set_relief_allowance_for_test(1);
    assert_eq!(
        queue.relieve_one(&views, false, Some(WaiterProof::LivePid)),
        None,
        "an exhausted sweep leaves even a present victim unexamined"
    );
    assert_eq!(queue.relief_allowance_for_test(), 0);
    queue.begin_pass();
    assert_eq!(queue.relief_allowance_for_test(), 256);
    assert_eq!(
        queue.relieve_one(&views, false, Some(WaiterProof::LivePid)),
        Some(5_000_000),
        "the next pass examines and evicts the victim"
    );
    assert!(queue.get(&5_000_000).is_none());
}

/// Relief waiter proof table: live proofs grant (evicting the
/// lowest departed victim); dead, ended, and gone proofs skip
/// without touching victims. A bare pid or a dead view is not a
/// waiter.
#[test]
fn relief_waiter_proof_table() {
    use super::WaiterProof::{DeadView, EndedGeneration, Gone, LivePid, LiveView};
    let views: Vec<ProcessView> = Vec::new();
    for (proof, live) in [
        (LiveView, true),
        (LivePid, true),
        (DeadView, false),
        (EndedGeneration, false),
        (Gone, false),
    ] {
        let mut queue = RefreshQueue::new();
        for offset in 0..MAX_PENDING_REFRESH {
            let pid = FAKE_PID_FLOOR + offset as u32;
            let intake = queue.request(pid, Some(100), false, None, &views, false, None);
            assert!(matches!(intake, RefreshIntake::Accepted { .. }));
        }
        assert_eq!(
            queue.relieve_one(&views, false, Some(proof)),
            live.then_some(FAKE_PID_FLOOR),
            "proof {proof:?} grants iff live"
        );
        assert_eq!(
            queue.get(&FAKE_PID_FLOOR).is_some(),
            !live,
            "proof {proof:?} evicts the victim iff live"
        );
    }
}

/// The waiter examination charges the sweep allowance exactly when
/// no retained view names the waiter (a full queue of owned
/// entries has no examinable victim, so only the waiter spends).
#[test]
fn relief_waiter_spend_mirrors_view_presence() {
    use super::WaiterProof::{DeadView, EndedGeneration, Gone, LivePid, LiveView};
    let views: Vec<ProcessView> = Vec::new();
    for (proof, spent) in [
        (LiveView, 0u32),
        (DeadView, 0u32),
        (LivePid, 1u32),
        (EndedGeneration, 1u32),
        (Gone, 1u32),
    ] {
        let mut queue = RefreshQueue::new();
        for offset in 0..MAX_PENDING_REFRESH {
            let pid = FAKE_PID_FLOOR + offset as u32;
            let intake = queue.request(
                pid,
                Some(100),
                false,
                Some(ProcessViewId::for_test(offset as u32)),
                &views,
                false,
                None,
            );
            assert!(matches!(intake, RefreshIntake::Accepted { .. }));
        }
        // Owned entries skip the victim scan for free; only the
        // waiter examination can spend.
        assert_eq!(queue.relieve_one(&views, false, Some(proof)), None);
        assert_eq!(
            queue.relief_allowance_for_test(),
            RELIEF_SCAN_PER_PASS - spent,
            "proof {proof:?} spends iff viewless"
        );
    }
}
