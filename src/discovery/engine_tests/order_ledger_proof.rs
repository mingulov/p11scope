//! SPDX-License-Identifier: GPL-3.0-or-later
//! SPDX-FileCopyrightText: 2026 Denis Mingulov <denis@mingulov.com>
//! The ring proof behind a retirement: each clause that refuses it.

use super::*;

/// L1 (dv2 F1): a same-pid record hooked before a leader exit is
/// still undelivered (`consumed = received + 1`) when the ledger fills
/// past the retire floor and a frame runs. The proof refuses with
/// `Undelivered`, the entry is kept, and the late record — delivered
/// after the pid was recycled — is judged against its exit proof,
/// filing the dropped-work loss instead of reading a live successor.
#[test]
fn order_ledger_retirement_waits_for_undelivered_ring_record() {
    let (mut engine, proc_root) = r2_full_queue_engine(Scope::System);
    engine.frame.frame_work_budget_ns = u64::MAX;
    let pid = FAKE_PID_FLOOR + 500_000;
    // The pid reads live: a recycled successor holds it now, so only
    // the recorded exit proof can prove the late record's generation
    // ended.
    std::fs::create_dir(proc_root.path().join(pid.to_string())).unwrap();
    engine.record_all_leader_exit(pid, 2_500_000);
    for offset in 0..EXIT_ORDER_RETIRE_FLOOR as u32 {
        engine.record_all_leader_exit(FAKE_PID_FLOOR + offset, 1_000 + u64::from(offset));
    }
    assert!(engine.leader_exit.order.exits.len() > EXIT_ORDER_RETIRE_FLOOR);
    // One take left the ring that the Engine never counted; the empty
    // read after it poses a drained ring with an undelivered take.
    let mut late = exec_record_for(pid);
    late.hook_ts_ns = 2_000_000;
    let mut session = ScriptedSession::default();
    session.consumed = 1;
    session.drained_at = Some(1);
    session.dequeues = [Ok(Some(crate::events::DiscoveryItem::Record(late)))].into();
    engine
        .apply_discovery_batch(&mut session, Vec::new(), 0)
        .expect("the empty batch applies");
    assert_eq!(
        last_ring_proof(&engine),
        ExitOrderRingProof::Undelivered {
            consumed: 1,
            received: 0
        },
        "one uncounted take refuses the proof"
    );
    assert!(
        engine.leader_exit.order.exits.contains(&(pid, 2_500_000)),
        "the undelivered record's exit proof survives the refused frame",
    );
    // The late record arrives after the recycle: it stages (a backlog
    // quantum only pulls retained work, never a bare ring), the take
    // gap persists (consumed stays one ahead of received), the entry
    // is kept again, and the waiter's refused refresh drops against
    // its exit proof (EndedGeneration) instead of deferring onto a
    // "live" successor.
    session
        .stage_discovery(1, 0)
        .expect("the late record stages");
    engine
        .service_backlog_quantum(&mut session)
        .expect("the backlog pass pulls the late record");
    assert_eq!(
        last_ring_proof(&engine),
        ExitOrderRingProof::Undelivered {
            consumed: 2,
            received: 1
        },
        "the gap persists through the backlog pull"
    );
    assert!(
        engine.leader_exit.order.exits.contains(&(pid, 2_500_000)),
        "the undelivered record's exit proof survives the backlog frame",
    );
    assert_eq!(
        ring_proofs(&engine, |found| matches!(
            found,
            ExitOrderRingProof::Undelivered { .. }
        )),
        2,
        "both frame starts refuse as Undelivered"
    );
    // The ledger consult, driven directly: dispatch would call this for
    // the unmatched late exec (the pressure divert it may take instead
    // is orthogonal to the proof). The waiter hook predates the kept
    // exit, so the refusal drops against the proof (EndedGeneration).
    drive_waiter_refusal(&mut engine, pid, 2_000_000);
    assert_eq!(
        r2_refusal(&engine, false),
        R2Refusal {
            accepted: false,
            truncated: 1,
            dropped: 0,
            dropped_unknown: 1,
            max_dropped_age_ms: None,
            refresh_rows: vec![super::REFRESH_QUEUE_DROPPED_REASON.to_string()],
        },
        "the late record's refused refresh drops against its exit proof",
    );
}

/// R4 twin (L1 variant): the Engine counted more takes than left the
/// ring (`received > consumed`): an accounting fault. The proof
/// refuses with `OverDelivered`, never `Proven`: exact delivery is
/// `==`, not `>=`. The entry is kept and nothing retires.
#[test]
fn order_ledger_overdelivered_take_refuses_the_proof() {
    let (mut engine, _proc_root) = r2_full_queue_engine(Scope::System);
    engine.frame.frame_work_budget_ns = u64::MAX;
    let pid = FAKE_PID_FLOOR + 500_000;
    engine.record_all_leader_exit(pid, 2_500_000);
    for offset in 0..EXIT_ORDER_RETIRE_FLOOR as u32 {
        engine.record_all_leader_exit(FAKE_PID_FLOOR + offset, 1_000 + u64::from(offset));
    }
    assert!(engine.leader_exit.order.exits.len() > EXIT_ORDER_RETIRE_FLOOR);
    // The Engine counted two takes but only one left the ring: the
    // empty read poses a drained ring with an over-counted take.
    engine.leader_exit.order.received = 2;
    let mut session = ScriptedSession::default();
    session.consumed = 1;
    session.drained_at = Some(1);
    engine
        .apply_discovery_batch(&mut session, Vec::new(), 0)
        .expect("the empty batch applies");
    assert_eq!(
        last_ring_proof(&engine),
        ExitOrderRingProof::OverDelivered {
            consumed: 1,
            received: 2
        },
        "an over-counted take refuses the proof"
    );
    assert!(
        engine.leader_exit.order.exits.contains(&(pid, 2_500_000)),
        "the entry is kept when the proof refuses",
    );
    assert_eq!(
        ring_proofs(&engine, |found| matches!(
            found,
            ExitOrderRingProof::OverDelivered { .. }
        )),
        1,
        "the refusal tallies as OverDelivered"
    );
}

/// Retirement runs only inside a proven frame: direct taps with no
/// frame (hence no ring proof) can never retire, so past the bound exits
/// drop, earlier proofs keep answering, and no dropped exit moves a
/// publication input. Red while taps retire at overflow.
#[test]
fn order_ledger_unproven_feed_keeps_the_earlier_proofs() {
    let mut engine = Engine::empty();
    engine.inputs.scope = Scope::System;
    let base = FAKE_PID_FLOOR + 100_000;
    for offset in 0..MAX_SCAN_PIDS as u32 {
        engine.record_all_leader_exit(base + offset, 1_000 + u64::from(offset));
    }
    assert_eq!(engine.leader_exit.order.exits.len(), MAX_SCAN_PIDS);
    let revision = engine.publish.facts_revision;
    engine.record_all_leader_exit(base + MAX_SCAN_PIDS as u32, 9_000);
    assert_eq!(engine.leader_exit.order.dropped_until, 9_000);
    assert!(
        engine.leader_exit.order.exits.contains(&(base, 1_000)),
        "earlier entries keep proving order past the overflow"
    );
    engine.record_all_leader_exit(base + MAX_SCAN_PIDS as u32 + 1, 9_001);
    assert_eq!(
        engine.publish.facts_revision, revision,
        "a dropped exit moves no publication input"
    );
}

/// L2: an empty read followed by one more delivered dequeue mints
/// no proof (`ConsumedSinceDrain`) and retires nothing: the drain
/// stamp is stale, so the ring may hold an older-hook record behind
/// the delivered one.
#[test]
fn order_ledger_ring_proof_refuses_when_dequeue_follows_the_empty_read() {
    let mut engine = Engine::empty();
    engine.inputs.scope = Scope::System;
    engine.frame.frame_work_budget_ns = u64::MAX;
    for offset in 0..=EXIT_ORDER_RETIRE_FLOOR as u32 {
        engine.record_all_leader_exit(FAKE_PID_FLOOR + offset, 1_000 + u64::from(offset));
    }
    let floor_len = engine.leader_exit.order.exits.len();
    assert!(floor_len > EXIT_ORDER_RETIRE_FLOOR);
    let mut session = ScriptedSession::default();
    session.dequeues = [
        Ok(Some(crate::events::DiscoveryItem::Record(exec_record_for(
            FAKE_PID_FLOOR + 10_000,
        )))),
        Ok(None),
        Ok(Some(crate::events::DiscoveryItem::Record(exec_record_for(
            FAKE_PID_FLOOR + 10_001,
        )))),
    ]
    .into();
    // Hand pulls: the middle empty read stamps the drain, and the
    // third pull delivers past it.
    let mut pulled = Vec::new();
    match session.discovery_dequeue().expect("first pull") {
        Some(crate::events::DiscoveryItem::Record(record)) => pulled.push(record),
        _ => panic!("the first pull delivers"),
    }
    assert!(
        session.discovery_dequeue().expect("empty read").is_none(),
        "the middle pull reads empty"
    );
    match session.discovery_dequeue().expect("third pull") {
        Some(crate::events::DiscoveryItem::Record(record)) => pulled.push(record),
        _ => panic!("the third pull delivers past the stamp"),
    }
    // The middle pull was the empty read: drained_at trails consumed.
    assert_eq!(session.drained_at, Some(1));
    assert_eq!(session.consumed, 2);
    engine
        .apply_discovery_batch(&mut session, pulled, 0)
        .expect("the batch applies");
    assert_eq!(
        last_ring_proof(&engine),
        ExitOrderRingProof::ConsumedSinceDrain,
        "a dequeue past the empty read refuses the proof"
    );
    assert_eq!(
        engine.leader_exit.order.exits.len(),
        floor_len,
        "a refused proof retires nothing"
    );
    assert_eq!(
        ring_proofs(&engine, |found| matches!(
            found,
            ExitOrderRingProof::ConsumedSinceDrain
        )),
        1
    );
}

/// L3: an older-hook record sitting in the staged FIFO mints no proof
/// (`Staged`, ahead of the `Undelivered` its uncharged take also
/// implies); the entry is kept, and the record later gets its exit
/// proof once staged and delivered.
#[test]
fn order_ledger_ring_proof_refuses_with_a_staged_record() {
    let (mut engine, proc_root) = r2_full_queue_engine(Scope::System);
    engine.frame.frame_work_budget_ns = u64::MAX;
    let pid = FAKE_PID_FLOOR + 500_000;
    std::fs::create_dir(proc_root.path().join(pid.to_string())).unwrap();
    engine.record_all_leader_exit(pid, 2_500_000);
    for offset in 0..EXIT_ORDER_RETIRE_FLOOR as u32 {
        engine.record_all_leader_exit(FAKE_PID_FLOOR + offset, 1_000 + u64::from(offset));
    }
    assert!(engine.leader_exit.order.exits.len() > EXIT_ORDER_RETIRE_FLOOR);
    let mut staged_exec = exec_record_for(pid);
    staged_exec.hook_ts_ns = 2_000_000;
    let mut session = ScriptedSession::default();
    session.dequeues = [Ok(Some(crate::events::DiscoveryItem::Record(staged_exec)))].into();
    session.stage_discovery(1, 0).expect("one record stages");
    // The ring drained after the take (a legitimate drained-then-
    // staged state): only the staged FIFO blocks the proof.
    session.drained_at = Some(session.consumed);
    engine
        .apply_discovery_batch(&mut session, Vec::new(), 0)
        .expect("the empty batch applies");
    assert_eq!(
        last_ring_proof(&engine),
        ExitOrderRingProof::Staged,
        "a staged record refuses the proof as Staged, not Undelivered"
    );
    assert!(
        engine.leader_exit.order.exits.contains(&(pid, 2_500_000)),
        "the staged record's exit proof survives the refused frame",
    );
    // The staged record delivers in the next frame: the proof mints,
    // the frame vector fences its pid, and the waiter reads its exit
    // proof (EndedGeneration).
    let staged_item = session
        .discovery_dequeue()
        .expect("staged pop")
        .expect("staged item");
    let staged_record = match staged_item {
        crate::events::DiscoveryItem::Record(record) => record,
        _ => panic!("the staged pop delivers the exec"),
    };
    engine
        .apply_discovery_batch(&mut session, vec![staged_record], 0)
        .expect("the staged batch applies");
    assert_eq!(
        last_ring_proof(&engine),
        ExitOrderRingProof::Proven,
        "the delivered staged record proves the frame"
    );
    assert_eq!(
        ring_proofs(&engine, |found| matches!(found, ExitOrderRingProof::Staged)),
        1
    );
    assert_eq!(
        ring_proofs(&engine, |found| matches!(found, ExitOrderRingProof::Proven)),
        1
    );
    assert_eq!(
        engine.leader_exit.order.exits.len(),
        1,
        "only the fenced pid survives the proven retire"
    );
    assert!(
        engine.leader_exit.order.exits.contains(&(pid, 2_500_000)),
        "the staged record's exit proof survives its own retire",
    );
    // The ledger consult, driven directly (see L1): the waiter hook
    // predates the kept exit, so the refusal drops (EndedGeneration).
    drive_waiter_refusal(&mut engine, pid, 2_000_000);
    assert_eq!(
        r2_refusal(&engine, false),
        R2Refusal {
            accepted: false,
            truncated: 1,
            dropped: 0,
            dropped_unknown: 1,
            max_dropped_age_ms: None,
            refresh_rows: vec![super::REFRESH_QUEUE_DROPPED_REASON.to_string()],
        },
        "the staged record's refused refresh drops against its exit proof",
    );
}

/// L4: no DISCOVERY consumer mints no proof (`NoConsumer`), and a
/// first pull that never observes an empty read mints none either
/// (`NeverDrained`); nothing retires in either case.
#[test]
fn order_ledger_ring_proof_refuses_without_a_drained_consumer() {
    // No consumer: the override poses a session whose consumer was
    // never created.
    let mut engine = Engine::empty();
    engine.inputs.scope = Scope::System;
    engine.frame.frame_work_budget_ns = u64::MAX;
    for offset in 0..=EXIT_ORDER_RETIRE_FLOOR as u32 {
        engine.record_all_leader_exit(FAKE_PID_FLOOR + offset, 1_000 + u64::from(offset));
    }
    let floor_len = engine.leader_exit.order.exits.len();
    let mut session = ScriptedSession::default();
    session.discovery_consumer_absent = true;
    engine
        .apply_discovery_batch(&mut session, Vec::new(), 0)
        .expect("the empty batch applies");
    assert_eq!(
        last_ring_proof(&engine),
        ExitOrderRingProof::NoConsumer,
        "no consumer refuses the proof"
    );
    assert_eq!(
        engine.leader_exit.order.exits.len(),
        floor_len,
        "a refused proof retires nothing"
    );
    assert_eq!(
        ring_proofs(&engine, |found| matches!(
            found,
            ExitOrderRingProof::NoConsumer
        )),
        1,
        "the mint ran and refused"
    );

    // Never drained: a staged backlog fills the whole quantum, so no
    // read observes the ring empty; consumed still equals received.
    let mut engine = Engine::empty();
    engine.inputs.scope = Scope::System;
    engine.frame.frame_work_budget_ns = u64::MAX;
    for offset in 0..=EXIT_ORDER_RETIRE_FLOOR as u32 {
        engine.record_all_leader_exit(FAKE_PID_FLOOR + offset, 1_000 + u64::from(offset));
    }
    let floor_len = engine.leader_exit.order.exits.len();
    let mut session = ScriptedSession::default();
    session.dequeues = (0..LIVE_DISCOVERY_DRAIN_QUANTUM as u32)
        .map(|offset| {
            Ok(Some(crate::events::DiscoveryItem::Record(exec_record_for(
                FAKE_PID_FLOOR + 20_000 + offset,
            ))))
        })
        .collect();
    session
        .stage_discovery(LIVE_DISCOVERY_DRAIN_QUANTUM, 0)
        .expect("a full quantum stages");
    engine
        .service_backlog_quantum(&mut session)
        .expect("the full-quantum pull applies");
    assert_eq!(
        last_ring_proof(&engine),
        ExitOrderRingProof::NeverDrained,
        "a pull that never reads empty refuses the proof"
    );
    assert_eq!(
        engine.leader_exit.order.exits.len(),
        floor_len,
        "a refused proof retires nothing"
    );
    assert_eq!(
        ring_proofs(&engine, |found| matches!(
            found,
            ExitOrderRingProof::NeverDrained
        )),
        1,
        "the mint ran and refused"
    );
}

/// L6: at site A the proof holds while the frame's own
/// just-received vector holds an older-hook record for a ledger pid:
/// the entry survives the retire (the fence), settled siblings retire,
/// and the record is judged `EndedGeneration`.
#[test]
fn order_ledger_frame_retire_keeps_frame_vector_proof() {
    let (mut engine, proc_root) = r2_full_queue_engine(Scope::System);
    engine.frame.frame_work_budget_ns = u64::MAX;
    let pid = FAKE_PID_FLOOR + 500_000;
    std::fs::create_dir(proc_root.path().join(pid.to_string())).unwrap();
    engine.record_all_leader_exit(pid, 2_500_000);
    for offset in 0..EXIT_ORDER_RETIRE_FLOOR as u32 {
        engine.record_all_leader_exit(FAKE_PID_FLOOR + offset, 1_000 + u64::from(offset));
    }
    assert!(engine.leader_exit.order.exits.len() > EXIT_ORDER_RETIRE_FLOOR);
    let mut older = exec_record_for(pid);
    older.hook_ts_ns = 2_000_000;
    let mut session = ScriptedSession::default();
    session.dequeues = [Ok(Some(crate::events::DiscoveryItem::Record(older)))].into();
    let (pulled, malformed) = pull_scripted_records(&mut session);
    assert_eq!(pulled.len(), 1);
    engine
        .apply_discovery_batch(&mut session, pulled, malformed)
        .expect("the fenced batch applies");
    assert_eq!(
        last_ring_proof(&engine),
        ExitOrderRingProof::Proven,
        "the drained frame proves"
    );
    assert_eq!(
        ring_proofs(&engine, |found| matches!(found, ExitOrderRingProof::Proven)),
        1,
        "the fenced frame mints exactly once"
    );
    assert_eq!(
        engine.leader_exit.order.exits.len(),
        1,
        "only the fenced pid survives the proven retire"
    );
    assert!(
        engine.leader_exit.order.exits.contains(&(pid, 2_500_000)),
        "the frame vector fences its pid across the retire",
    );
    // The ledger consult, driven directly (see L1): the waiter hook
    // predates the kept exit, so the refusal drops (EndedGeneration).
    drive_waiter_refusal(&mut engine, pid, 2_000_000);
    assert_eq!(
        r2_refusal(&engine, false),
        R2Refusal {
            accepted: false,
            truncated: 1,
            dropped: 0,
            dropped_unknown: 1,
            max_dropped_age_ms: None,
            refresh_rows: vec![super::REFRESH_QUEUE_DROPPED_REASON.to_string()],
        },
        "the fenced record is judged EndedGeneration",
    );
}

/// L7: L6 through the backlog quantum, both with a fresh pull and with
/// the pending-drain arm: the frame vector fences its pid in each.
#[test]
fn order_ledger_backlog_retire_keeps_frame_vector_proof() {
    // Fresh pull: the record stages, then the quantum pulls the
    // staged transfer plus fresh room (a backlog quantum only pulls
    // retained work, never a bare ring).
    let (mut engine, proc_root) = r2_full_queue_engine(Scope::System);
    engine.frame.frame_work_budget_ns = u64::MAX;
    let pid = FAKE_PID_FLOOR + 500_000;
    std::fs::create_dir(proc_root.path().join(pid.to_string())).unwrap();
    engine.record_all_leader_exit(pid, 2_500_000);
    for offset in 0..EXIT_ORDER_RETIRE_FLOOR as u32 {
        engine.record_all_leader_exit(FAKE_PID_FLOOR + offset, 1_000 + u64::from(offset));
    }
    let mut older = exec_record_for(pid);
    older.hook_ts_ns = 2_000_000;
    let mut session = ScriptedSession::default();
    session.dequeues = [Ok(Some(crate::events::DiscoveryItem::Record(older)))].into();
    session
        .stage_discovery(1, 0)
        .expect("the older-hook record stages");
    engine
        .service_backlog_quantum(&mut session)
        .expect("the fresh pull applies");
    assert_eq!(
        last_ring_proof(&engine),
        ExitOrderRingProof::Proven,
        "the drained fresh pull proves"
    );
    assert_eq!(
        engine.leader_exit.order.exits.len(),
        1,
        "only the fenced pid survives the proven retire"
    );
    assert!(
        engine.leader_exit.order.exits.contains(&(pid, 2_500_000)),
        "the fresh pull fences its pid across the retire",
    );
    assert_eq!(
        ring_proofs(&engine, |found| matches!(found, ExitOrderRingProof::Proven)),
        1,
        "the fresh pull mints exactly once"
    );
    // The ledger consult, driven directly (see L1).
    drive_waiter_refusal(&mut engine, pid, 2_000_000);
    assert_eq!(
        r2_refusal(&engine, false),
        R2Refusal {
            accepted: false,
            truncated: 1,
            dropped: 0,
            dropped_unknown: 1,
            max_dropped_age_ms: None,
            refresh_rows: vec![super::REFRESH_QUEUE_DROPPED_REASON.to_string()],
        },
        "the fresh-pulled record is judged EndedGeneration",
    );

    // Pending-drain arm: the record waits in the pending queue (charged
    // by its original batch, like a real replay); the quantum serves no
    // session reads, so the posed drained state stands. The queue holds
    // 257 records so one still-parked record names a second ledger pid
    // at retire time: the pending-container leg of the predicate must
    // keep it (R8), while the frame vector fences the taken pid.
    let (mut engine, proc_root) = r2_full_queue_engine(Scope::System);
    engine.frame.frame_work_budget_ns = u64::MAX;
    let pid = FAKE_PID_FLOOR + 500_000;
    std::fs::create_dir(proc_root.path().join(pid.to_string())).unwrap();
    engine.record_all_leader_exit(pid, 2_500_000);
    let qpid = FAKE_PID_FLOOR + 500_001;
    engine.record_all_leader_exit(qpid, 2_600_000);
    for offset in 0..EXIT_ORDER_RETIRE_FLOOR as u32 {
        engine.record_all_leader_exit(FAKE_PID_FLOOR + offset, 1_000 + u64::from(offset));
    }
    let mut older = exec_record_for(pid);
    older.hook_ts_ns = 2_000_000;
    engine
        .intake
        .pending_discovery_records
        .push(QueuedDiscoveryRecord {
            record: older,
            terminal_owner: None,
            terminal_exports: Vec::new(),
        });
    // Filler exits for fresh pids: dispatched without refresh requests
    // (no R2 pollution), pinning no ledger entry while taken.
    for offset in 0..255u32 {
        let fpid = FAKE_PID_FLOOR + 700_000 + offset;
        engine
            .intake
            .pending_discovery_records
            .push(QueuedDiscoveryRecord {
                record: exit_record_for(fpid, 3_000_000 + u64::from(offset)),
                terminal_owner: None,
                terminal_exports: Vec::new(),
            });
    }
    engine
        .intake
        .pending_discovery_records
        .push(QueuedDiscoveryRecord {
            record: exit_record_for(qpid, 2_600_000),
            terminal_owner: None,
            terminal_exports: Vec::new(),
        });
    assert_eq!(engine.intake.pending_discovery_records.len(), 257);
    engine.charge_discovery_drain(257, 0);
    let mut session = ScriptedSession::default();
    session.consumed = 257;
    session.drained_at = Some(257);
    engine
        .service_backlog_quantum(&mut session)
        .expect("the pending drain applies");
    assert_eq!(
        last_ring_proof(&engine),
        ExitOrderRingProof::Proven,
        "the drained pending arm proves"
    );
    // P fenced in-hand, Q kept by the pending scan, the 256 ledger
    // fillers evicted, then the 255 taken filler exits redispatched.
    assert_eq!(
        engine.leader_exit.order.exits.len(),
        257,
        "the in-hand fence and the pending scan keep exactly their pids"
    );
    assert!(
        engine.leader_exit.order.exits.contains(&(pid, 2_500_000)),
        "the pending drain fences its pid across the retire",
    );
    assert!(
        engine.leader_exit.order.exits.contains(&(qpid, 2_600_000)),
        "the pending scan keeps the still-parked pid",
    );
    assert_eq!(
        ring_proofs(&engine, |found| matches!(found, ExitOrderRingProof::Proven)),
        1,
        "the pending drain mints exactly once"
    );
    // The ledger consult, driven directly (see L1).
    drive_waiter_refusal(&mut engine, pid, 2_000_000);
    assert_eq!(
        r2_refusal(&engine, false),
        R2Refusal {
            accepted: false,
            truncated: 1,
            dropped: 0,
            dropped_unknown: 1,
            max_dropped_age_ms: None,
            refresh_rows: vec![super::REFRESH_QUEUE_DROPPED_REASON.to_string()],
        },
        "the pending-drained record is judged EndedGeneration",
    );
}

/// L8 (site A): 3 x 1,024 distinct settled exits in batches of 256
/// with a proof each frame file zero overflow rows, tally every proof,
/// and never hold above the steady-state peak. The exact proven count
/// and the peak kill the floor mutants (R12).
#[test]
fn order_ledger_proven_frames_never_file_false_partial() {
    let mut engine = Engine::empty();
    engine.inputs.scope = Scope::System;
    engine.frame.frame_work_budget_ns = u64::MAX;
    let mut session = ScriptedSession::default();
    let mut peak = 0usize;
    for frame in 0..12u32 {
        session.dequeues = (0..256u32)
            .map(|offset| {
                let pid = FAKE_PID_FLOOR + frame * 256 + offset;
                Ok(Some(crate::events::DiscoveryItem::Record(exit_record_for(
                    pid,
                    1_000_000 + u64::from(frame * 256 + offset),
                ))))
            })
            .collect();
        let (pulled, malformed) = pull_scripted_records(&mut session);
        assert_eq!(pulled.len(), 256);
        engine
            .apply_discovery_batch(&mut session, pulled, malformed)
            .expect("the proven batch applies");
        peak = peak.max(engine.leader_exit.order.exits.len());
    }
    let overflows: Vec<_> = engine
        .publish
        .counters
        .object_skips
        .iter()
        .filter(|skip| skip.reason.contains("exit-order ledger overflowed"))
        .collect();
    assert!(
        overflows.is_empty(),
        "proven frames file no overflow: {overflows:?}"
    );
    assert!(
        engine.leader_exit.order.dropped_until == 0,
        "no exit is dropped"
    );
    // Eleven frames mint (the first runs below the floor); the exact
    // count kills the off-by-one floor mutant, and the peak kills a
    // floor raised to the bound.
    assert_eq!(
        ring_proofs(&engine, |found| matches!(found, ExitOrderRingProof::Proven)),
        11
    );
    assert_eq!(
        engine.leader_exit.order.exits.len(),
        256,
        "the steady state holds one batch"
    );
    assert!(
        peak <= 256,
        "the ledger never exceeds one batch: peak {peak}"
    );
}

/// Counted exits of processes that no scope walk ever listed are forgotten
/// once the ring is proven empty and a later walk has started: a busy machine
/// never fills their ledger. The count keeps every one of them. The records are
/// dispatched without the batch's own inventory tick: that one would walk the
/// machine the test runs on and count its processes too.
#[test]
fn counted_exits_before_the_last_walk_are_forgotten_at_the_ring_proof() {
    let listed = FAKE_PID_FLOOR - 1;
    for walks in [true, false] {
        let mut engine = Engine::empty();
        engine.inputs.scope = Scope::System;
        engine.frame.frame_work_budget_ns = u64::MAX;
        let mut session = ScriptedSession::default();
        for frame in 0..12u32 {
            let at = 1_000_000 + u64::from(frame) * 1_000;
            if walks {
                engine.note_scope_walk(&BTreeSet::from([listed]), Some(at), Some(at + 1));
            }
            // The last exit of a frame belongs to the listed process.
            session.dequeues = (0..256u32)
                .map(|offset| {
                    let pid = if offset == 255 {
                        listed
                    } else {
                        FAKE_PID_FLOOR + frame * 256 + offset
                    };
                    Ok(Some(crate::events::DiscoveryItem::Record(exit_record_for(
                        pid,
                        at + 2 + u64::from(offset),
                    ))))
                })
                .collect();
            let (pulled, _) = pull_scripted_records(&mut session);
            engine.note_discovery_received(pulled.len() as u64);
            let queued: Vec<_> = pulled
                .into_iter()
                .map(|record| QueuedDiscoveryRecord {
                    record,
                    terminal_owner: None,
                    terminal_exports: Vec::new(),
                })
                .collect();
            engine.retire_exit_order_at_ring_proof(&session, &queued);
            for queued in &queued {
                engine.dispatch_lifecycle_record(
                    &mut session,
                    &queued.record,
                    &mut PendingViewRetirements::new(),
                );
            }
        }
        assert_eq!(engine.leader_exit.cgroup_ingress_overflow, !walks);
        let held = &engine.leader_exit.unmatched_leader_exit_events;
        if walks {
            assert_eq!(
                engine.pid_descendant_gaps(),
                12 * 256,
                "every exit is counted"
            );
            assert_eq!(
                held.iter().filter(|(pid, _)| *pid == listed).count(),
                12,
                "exits a mark of the listed process can still claim stay"
            );
            assert!(held.len() <= 2 * 256 + 12, "held {}", held.len());
        }
    }
}

/// L8 (site B): the L8 feed through the backlog quantum. Each batch
/// stages 255 records, then the quantum pulls the staged transfers
/// plus fresh room: its 256th dequeue is the terminating empty read.
/// A backlog quantum only pulls retained work, never a bare ring; and
/// a full 256-Some quantum never observes emptiness (I2(b)) — that
/// saturated shape is L9's honest-overflow territory, not this twin's.
/// A 255-batch sits below the 256 floor, so the ledger retires every
/// other frame (510, 255, 510, ...): five proofs, peak 510, final 510.
/// A floor raised to the bound mints nothing and overflows instead.
#[test]
fn order_ledger_proven_backlog_never_files_false_partial() {
    let mut engine = Engine::empty();
    engine.inputs.scope = Scope::System;
    engine.frame.frame_work_budget_ns = u64::MAX;
    let mut session = ScriptedSession::default();
    let mut peak = 0usize;
    for frame in 0..12u32 {
        session.dequeues = (0..255u32)
            .map(|offset| {
                let pid = FAKE_PID_FLOOR + frame * 255 + offset;
                Ok(Some(crate::events::DiscoveryItem::Record(exit_record_for(
                    pid,
                    1_000_000 + u64::from(frame * 255 + offset),
                ))))
            })
            .collect();
        session.stage_discovery(255, 0).expect("the batch stages");
        engine
            .service_backlog_quantum(&mut session)
            .expect("the proven quantum applies");
        peak = peak.max(engine.leader_exit.order.exits.len());
    }
    let overflows: Vec<_> = engine
        .publish
        .counters
        .object_skips
        .iter()
        .filter(|skip| skip.reason.contains("exit-order ledger overflowed"))
        .collect();
    assert!(
        overflows.is_empty(),
        "proven quanta file no overflow: {overflows:?}"
    );
    assert!(
        engine.leader_exit.order.dropped_until == 0,
        "no exit is dropped"
    );
    assert_eq!(
        ring_proofs(&engine, |found| matches!(found, ExitOrderRingProof::Proven)),
        5
    );
    assert_eq!(
        engine.leader_exit.order.exits.len(),
        510,
        "the steady state holds two batches"
    );
    assert!(
        peak <= 510,
        "the ledger never exceeds two batches: peak {peak}"
    );
}

/// One batch may hold more exits than the ledger. They are dispatched after
/// the scope walk of their own pass, which settles each of them, so all are
/// counted and none is dropped. Exits that a mark of the next walk can still
/// claim must stay: then the ledger is really full and says so.
#[test]
fn one_batch_of_counted_exits_may_exceed_the_ledger() {
    const EXITS: u32 = 3 * MAX_SCAN_PIDS as u32;
    for walked_after in [true, false] {
        let mut engine = Engine::empty();
        engine.inputs.scope = Scope::System;
        let walk = if walked_after { 2_000_000 } else { 1_000 };
        let listed = FAKE_PID_FLOOR - 1;
        engine.note_scope_walk(&BTreeSet::from([listed]), Some(walk), Some(walk + 1));
        for offset in 0..EXITS {
            engine.dispatch_lifecycle_record(
                &mut ScriptedSession::default(),
                &exit_record_for(FAKE_PID_FLOOR + offset, 1_000_000 + u64::from(offset)),
                &mut PendingViewRetirements::new(),
            );
        }
        assert_eq!(engine.leader_exit.cgroup_ingress_overflow, !walked_after);
        assert!(engine.leader_exit.unmatched_leader_exit_events.len() <= MAX_SCAN_PIDS);
        if walked_after {
            assert_eq!(engine.pid_descendant_gaps(), u64::from(EXITS));
        }
    }
}
