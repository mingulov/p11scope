//! SPDX-License-Identifier: GPL-3.0-or-later
//! SPDX-FileCopyrightText: 2026 Denis Mingulov <denis@mingulov.com>
//! The exit-order ledger under load: which exits it may forget, and when.

use super::*;
use crate::discovery::engine::leader_exit::{EXIT_ORDER_RETIRE_FLOOR, ExitOrderRingProof};

#[path = "order_ledger_intake.rs"]
mod intake;
#[path = "order_ledger_proof.rs"]
mod proof;

fn last_ring_proof(engine: &Engine) -> ExitOrderRingProof {
    *engine
        .leader_exit
        .order
        .ring_proofs
        .last()
        .expect("a ring proof was tried")
}

fn ring_proofs(engine: &Engine, wanted: impl Fn(&ExitOrderRingProof) -> bool) -> usize {
    let tried = &engine.leader_exit.order.ring_proofs;
    tried.iter().filter(|found| wanted(found)).count()
}

/// Drains a scripted session through `discovery_dequeue` until the
/// first empty read, returning what a frame batch would carry. The
/// drain counts takes and stamps the empty read, exactly like the
/// production pull the ring-proof twins pose.
fn pull_scripted_records(session: &mut ScriptedSession) -> (Vec<DiscoveryRecord>, u64) {
    let mut records = Vec::new();
    let mut malformed = 0u64;
    loop {
        match session.discovery_dequeue().expect("scripted dequeue") {
            Some(crate::events::DiscoveryItem::Record(record)) => records.push(record),
            Some(crate::events::DiscoveryItem::Malformed) => {
                malformed = malformed.saturating_add(1);
            }
            None => break,
        }
    }
    (records, malformed)
}

/// Tops the refresh queue back to full after frames that may have
/// serviced requests: accepted filler requests file no R2, so the next
/// waiter request is refused exactly once. Filler pids live far above
/// every ledger pose in these twins.
fn refill_refresh_queue_full(engine: &mut Engine) {
    let mut filler = 0u32;
    while engine.refresh_queue.len() < MAX_PENDING_REFRESH {
        let pid = FAKE_PID_FLOOR + 900_000 + filler;
        filler += 1;
        assert!(
            engine.request_refresh_consumed(pid, Some(1_000)),
            "filler requests are accepted into room"
        );
    }
}

/// Drives one waiter consult against the exit-order ledger: dispatch
/// would call the same request for the unmatched exec (the pressure
/// divert it may take instead is orthogonal to the proof), but the
/// dispatch above may also have accepted the waiter into serviced
/// room — complete that request first so the consult below is a
/// refusal, not an idempotent retry. Serviced requests file no R2.
fn drive_waiter_refusal(engine: &mut Engine, pid: u32, hook_ts_ns: u64) {
    if let Some(serial) = engine.refresh_request_snapshot().get(&pid) {
        engine.complete_refresh_requests(&BTreeMap::from([(pid, *serial)]), &BTreeSet::new());
    }
    refill_refresh_queue_full(engine);
    assert!(
        engine.refresh_queue.get(&pid).is_none(),
        "the waiter is not already queued"
    );
    assert!(
        !engine.request_refresh_consumed_for_record(pid, Some(3_000_000), hook_ts_ns),
        "the full queue refuses the waiter's refresh"
    );
}

/// Past the bound with every entry still in hand, further exits drop
/// with one honest PARTIAL; earlier entries keep proving order. All
/// 1024 exits arrive in one batch, so each is an undecided in-hand
/// record: retirement can free nothing, and the two triggers file the
/// overflow row exactly once. Bare liveness pins nothing: only an
/// undecided record naming the pid keeps an entry (see the eviction
/// twin below). Red before the causal fence (v1 retirement frees the
/// unviewed dead batch pids, so no PARTIAL files), green after.
#[test]
fn order_ledger_overflow_files_once_and_keeps_earlier_proofs() {
    let (mut engine, _proc_root) = hg2_full_queue_engine();
    engine.frame.frame_work_budget_ns = u64::MAX;
    let base = FAKE_PID_FLOOR + 100_000;
    let mut records = Vec::new();
    for offset in 0..MAX_SCAN_PIDS as u32 {
        records.push(exit_record_for(base + offset, 1_000 + u64::from(offset)));
    }
    records.push(exit_record_for(FAKE_PID_FLOOR + 200_000, 9_000));
    records.push(exit_record_for(FAKE_PID_FLOOR + 200_001, 9_001));
    let mut session = ScriptedSession::default();
    engine
        .apply_discovery_batch(&mut session, records, 0)
        .expect("the pinned batch applies");
    assert_eq!(engine.leader_exit.order.exits.len(), MAX_SCAN_PIDS);
    let overflows: Vec<_> = engine
        .publish
        .counters
        .object_skips
        .iter()
        .filter(|skip| skip.reason.contains("exit-order ledger overflowed"))
        .collect();
    assert_eq!(overflows.len(), 1, "overflow files exactly once");
    assert_eq!(
        overflows[0].subject, "live discovery refresh",
        "the overflow files under its consuming subsystem, leaving ingress counts stable"
    );
    assert!(
        engine.leader_exit.order.exits.contains(&(base, 1_000)),
        "earlier entries keep proving order past the overflow"
    );
}

/// Eviction pins only pids an undecided record names, and only on a
/// ring-drain proof. A viewed live pid, a viewed pid whose process
/// already exited, queued refresh pids and a /proc-live pid with
/// neither view nor queue entry all retire when no record names them;
/// the same pids keep their entries while a pending record names them.
/// Views, queue slots and bare liveness pin nothing: on a busy host
/// views alone can cover the ledger, which would wedge every reuse
/// proof into deferral, and the ledger's sole reader consults it with
/// an in-hand record's hook. No /proc probe runs at any point. The
/// ledger fills past the retire floor (not the cap); two empty site-A
/// frames then pose a stale drain (nothing retires, proof
/// `ConsumedSinceDrain`) and a drained ring (unpinned entries retire,
/// proof `Proven`). The two poses differ only in the drain stamp, so
/// the stale frame kills any retire-without-proof mutant.
#[test]
fn order_ledger_eviction_pins_only_pids_an_undecided_record_names() {
    let mut engine = Engine::empty();
    engine.inputs.scope = Scope::System;
    let own = std::process::id();
    engine.view_table.views.push(
        ProcessView::open(ProcessViewId(7001), own).expect("a view on the live test process"),
    );
    let mut dead_guard = e06_spawn_sleeps(1);
    let dead_pid = dead_guard[0].pid();
    engine.view_table.views.push(
        ProcessView::open(ProcessViewId(7002), dead_pid).expect("a view on the soon-dead child"),
    );
    let queued: Vec<u32> = [71_003, 71_004, 71_005]
        .into_iter()
        .inspect(|pid| {
            engine
                .refresh_queue
                .request(*pid, None, false, None, &[], false, None);
        })
        .collect();
    let parent = std::os::unix::process::parent_id();
    let bare = FAKE_PID_FLOOR + 50_000;
    // Pending records name the viewed live pid, one queued pid and the
    // bare fake pid; the viewed dead pid, the other queued pids and the
    // /proc-live parent stay unnamed by any record.
    for pid in [own, queued[0], bare] {
        let mut exec = exec_record_for(pid);
        exec.hook_ts_ns = 5_000;
        engine
            .intake
            .pending_discovery_records
            .push(QueuedDiscoveryRecord {
                record: exec,
                terminal_owner: None,
                terminal_exports: Vec::new(),
            });
    }
    let legs: Vec<(u32, u64)> = [
        (own, 21_000),
        (dead_pid, 22_000),
        (queued[0], 23_000),
        (queued[1], 23_001),
        (queued[2], 23_002),
        (parent, 24_000),
        (bare, 25_000),
    ]
    .to_vec();
    for (index, (pid, hook)) in legs.iter().copied().enumerate() {
        engine.record_all_leader_exit(pid, hook);
        assert!(
            engine.leader_exit.order.exits.contains(&(pid, hook)),
            "leg entry {index} records"
        );
    }
    dead_guard[0].reap().expect("the viewed child exits");
    assert!(
        !std::path::Path::new(&format!("/proc/{dead_pid}")).exists(),
        "the viewed child is really gone"
    );
    for offset in 0..250u32 {
        engine.record_all_leader_exit(FAKE_PID_FLOOR + offset, 31_000 + u64::from(offset));
    }
    assert!(engine.leader_exit.order.exits.len() > EXIT_ORDER_RETIRE_FLOOR);
    // Ten pulls charged by earlier batches; the drain stamp starts
    // stale (two dequeues past it), then advances to drained. The two
    // frames differ only in that stamp.
    let mut session = ScriptedSession::default();
    session.consumed = 10;
    session.drained_at = Some(7);
    engine.leader_exit.order.received = 10;
    engine
        .apply_discovery_batch(&mut session, Vec::new(), 0)
        .expect("the stale frame applies");
    assert_eq!(
        last_ring_proof(&engine),
        ExitOrderRingProof::ConsumedSinceDrain,
        "a stale drain stamp mints no proof"
    );
    assert_eq!(
        engine.leader_exit.order.exits.len(),
        legs.len() + 250,
        "the stale frame retires nothing"
    );
    // The stale frame took the holder in hand and dispatched it, so
    // re-park the same three records for the drained frame.
    for pid in [own, queued[0], bare] {
        let mut exec = exec_record_for(pid);
        exec.hook_ts_ns = 5_000;
        engine
            .intake
            .pending_discovery_records
            .push(QueuedDiscoveryRecord {
                record: exec,
                terminal_owner: None,
                terminal_exports: Vec::new(),
            });
    }
    session.drained_at = Some(10);
    engine
        .apply_discovery_batch(&mut session, Vec::new(), 0)
        .expect("the drained frame applies");
    assert_eq!(
        last_ring_proof(&engine),
        ExitOrderRingProof::Proven,
        "the drained frame proves"
    );
    assert!(
        !engine
            .publish
            .counters
            .object_skips
            .iter()
            .any(|skip| skip.reason.contains("exit-order ledger overflowed")),
        "unpinned entries retire; no false PARTIAL: {:?}",
        engine.publish.counters.object_skips,
    );
    for (pid, hook) in [(own, 21_000), (queued[0], 23_000), (bare, 25_000)] {
        assert!(
            engine.leader_exit.order.exits.contains(&(pid, hook)),
            "record-named entry ({pid}, {hook}) survives eviction"
        );
    }
    for (pid, hook) in [
        (dead_pid, 22_000),
        (queued[1], 23_001),
        (queued[2], 23_002),
        (parent, 24_000),
    ] {
        assert!(
            !engine.leader_exit.order.exits.contains(&(pid, hook)),
            "recordless entry ({pid}, {hook}) retires: view, queue and /proc pin nothing"
        );
    }
    assert!(
        engine.recorded_exit_at_or_after(bare, 25_000),
        "a kept exit still proves order for its generation"
    );
    assert!(
        !engine.recorded_exit_at_or_after(bare, 25_001),
        "the proof stays exact past the kept exit"
    );
}

/// F2: an exit proof must survive while a same-batch record that needs
/// it is still undispatched. The batch holds a late exec (older hook),
/// its target exit, 1023 filler exits and one trigger: preseed-time
/// retirement at the cap must not erase the proof the late exec's
/// refresh refusal still needs. The fully pinned ledger cannot free
/// room, so the honest overflow files during preseed and the late
/// exec's generation then provably ended. The late pid reads live in
/// the hermetic root (a recycled successor stands there): without the
/// proof the verdict defers as unfinished, so only the surviving proof
/// files the loss. The frame budget is bypassed to isolate the ledger
/// mechanics from H-1 deferral. Red before the causal fence (the
/// refusal defers with no rows), green after.
#[test]
fn order_ledger_pins_proof_for_undispatched_record_in_batch() {
    let (mut engine, proc_root) = hg2_full_queue_engine();
    engine.frame.frame_work_budget_ns = u64::MAX;
    let pid = FAKE_PID_FLOOR + 50_000;
    std::fs::create_dir(proc_root.path().join(pid.to_string())).unwrap();
    let mut late = exec_record_for(pid);
    late.hook_ts_ns = 5_000;
    let mut records = vec![late, exit_record_for(pid, 6_000)];
    for offset in 0..1023u32 {
        records.push(exit_record_for(
            FAKE_PID_FLOOR + 100_000 + offset,
            7_000 + u64::from(offset),
        ));
    }
    records.push(exit_record_for(FAKE_PID_FLOOR + 200_000, 9_000));
    let mut session = ScriptedSession::default();
    engine
        .apply_discovery_batch(&mut session, records, 0)
        .expect("the pinned batch applies");
    assert_eq!(
        r2_refusal(&engine, false),
        R2Refusal {
            accepted: false,
            truncated: 1,
            dropped: 0,
            dropped_unknown: 1,
            max_dropped_age_ms: None,
            refresh_rows: vec![
                "the bounded exit-order ledger overflowed; pid-reuse order proofs past the bound are unavailable"
                    .to_string(),
                super::REFRESH_QUEUE_DROPPED_REASON.to_string(),
            ],
        }
    );
}

/// Backlog-container twin, mechanism-direct: the late record waits in
/// `pending_discovery_records` (undispatched) while the ledger fills
/// past the retire floor; a drained site-A frame takes it in hand and
/// retires. The holder must keep its proof while unpinned fillers
/// retire and free room (no PARTIAL). Re-posed at the retire site:
/// taps no longer retire. (The remainder-in-pending leg, where the
/// take leaves records behind in the container, is L7-pending's.)
#[test]
fn order_ledger_pins_proof_for_record_waiting_in_pending_queue() {
    let mut engine = Engine::empty();
    engine.inputs.scope = Scope::System;
    let pid = FAKE_PID_FLOOR + 50_000;
    let mut late = exec_record_for(pid);
    late.hook_ts_ns = 5_000;
    engine
        .intake
        .pending_discovery_records
        .push(QueuedDiscoveryRecord {
            record: late,
            terminal_owner: None,
            terminal_exports: Vec::new(),
        });
    engine.record_all_leader_exit(pid, 6_000);
    for offset in 0..256u32 {
        engine.record_all_leader_exit(FAKE_PID_FLOOR + 100_000 + offset, 7_000 + u64::from(offset));
    }
    // No pulls yet and nothing charged: the pristine ring poses
    // drained, so the frame proves and retires.
    let mut session = ScriptedSession::default();
    session.drained_at = Some(0);
    engine
        .apply_discovery_batch(&mut session, Vec::new(), 0)
        .expect("the drained frame applies");
    assert_eq!(
        last_ring_proof(&engine),
        ExitOrderRingProof::Proven,
        "the pristine ring proves"
    );
    assert!(
        engine.leader_exit.order.exits.contains(&(pid, 6_000)),
        "the pending record pins its exit proof"
    );
    assert!(
        !engine
            .leader_exit
            .order
            .exits
            .contains(&(FAKE_PID_FLOOR + 100_000, 7_000)),
        "unpinned filler entries still retire"
    );
    assert!(
        !engine
            .publish
            .counters
            .object_skips
            .iter()
            .any(|skip| skip.reason.contains("exit-order ledger overflowed")),
        "retirement freed room; no PARTIAL: {:?}",
        engine.publish.counters.object_skips,
    );
}

/// End-to-end backlog twin: the late record rides the pending queue
/// across backlog quanta while earlier quanta fill the ledger; each
/// quantum's frame-start retire keeps the proof (pinned by the late
/// record itself, whether it already dispatched into the quantum's
/// hand or still waits in the queue) while freeing decided fillers, so
/// no PARTIAL files and the late exec files the R2 dropped loss.
/// Re-posed with a drained session: the 1026 queued records were
/// charged by their original batches, so every quantum proves.
#[test]
fn order_ledger_pins_proof_across_backlog_quanta() {
    let (mut engine, proc_root) = hg2_full_queue_engine();
    engine.frame.frame_work_budget_ns = u64::MAX;
    let pid = FAKE_PID_FLOOR + 50_000;
    std::fs::create_dir(proc_root.path().join(pid.to_string())).unwrap();
    engine.leader_exit.order.received = 1026;
    for offset in 0..1023u32 {
        let exit = exit_record_for(FAKE_PID_FLOOR + 100_000 + offset, 7_000 + u64::from(offset));
        engine
            .intake
            .pending_discovery_records
            .push(QueuedDiscoveryRecord {
                record: exit,
                terminal_owner: None,
                terminal_exports: Vec::new(),
            });
    }
    for record in [
        exit_record_for(pid, 6_000),
        exit_record_for(FAKE_PID_FLOOR + 200_000, 9_000),
    ] {
        engine
            .intake
            .pending_discovery_records
            .push(QueuedDiscoveryRecord {
                record,
                terminal_owner: None,
                terminal_exports: Vec::new(),
            });
    }
    let mut late = exec_record_for(pid);
    late.hook_ts_ns = 5_000;
    engine
        .intake
        .pending_discovery_records
        .push(QueuedDiscoveryRecord {
            record: late,
            terminal_owner: None,
            terminal_exports: Vec::new(),
        });
    assert_eq!(engine.intake.pending_discovery_records.len(), 1026);
    let mut session = ScriptedSession::default();
    session.consumed = 1026;
    session.drained_at = Some(1026);
    loop {
        let outcome = engine
            .service_backlog_quantum(&mut session)
            .expect("quantum applies");
        if !outcome.pending {
            break;
        }
    }
    assert!(
        ring_proofs(&engine, |found| matches!(found, ExitOrderRingProof::Proven)) > 0,
        "the quanta retire behind proofs"
    );
    assert_eq!(
        r2_refusal(&engine, false),
        R2Refusal {
            accepted: false,
            truncated: 1,
            dropped: 0,
            dropped_unknown: 1,
            max_dropped_age_ms: None,
            refresh_rows: vec![super::REFRESH_QUEUE_DROPPED_REASON.to_string()],
        }
    );
}

/// L11 terminal-holder twin: the late exec sits retained (undispatched)
/// while the ledger fills past the retire floor; a drained site-A frame
/// then retires with the holder live. The terminal scan must keep its
/// proof while unpinned fillers retire (no PARTIAL). Mechanism-only:
/// the late record stays retained, so no verdict files here. Re-posed
/// at the retire site: retain-time retirement is gone, and the retain
/// itself charges the intake it takes.
#[test]
fn order_ledger_terminal_retain_pins_proof_for_undispatched_record() {
    let (_fixture, mut engine, _armed, _loader_record, _session) = armed_seed_route(1);
    engine.frame.frame_work_budget_ns = u64::MAX;
    let journal_owner = LoaderContextId::from_case_id(250);
    assert!(
        engine.loader_registry.context(journal_owner).is_none(),
        "the synthetic journal owner collides with nothing"
    );
    engine
        .open_terminal_journal(journal_owner, Vec::new())
        .unwrap();
    let pid = FAKE_PID_FLOOR + 50_000;
    engine.record_all_leader_exit(pid, 6_000);
    for offset in 0..256u32 {
        engine.record_all_leader_exit(FAKE_PID_FLOOR + 100_000 + offset, 7_000 + u64::from(offset));
    }
    let mut late = exec_record_for(pid);
    late.hook_ts_ns = 5_000;
    let received_before = engine.leader_exit.order.received;
    engine
        .retain_terminal_batch([late], false, 0)
        .expect("the terminal batch retains");
    assert_eq!(
        engine.leader_exit.order.received,
        received_before + 1,
        "the retain charges the record it takes"
    );
    // The retained record's pull is posed drained: consumed matches the
    // charged intake, so the frame proves while the holder is live.
    let mut session = ScriptedSession::default();
    session.consumed = engine.leader_exit.order.received;
    session.drained_at = Some(engine.leader_exit.order.received);
    engine
        .apply_discovery_batch(&mut session, Vec::new(), 0)
        .expect("the drained frame applies");
    assert_eq!(
        last_ring_proof(&engine),
        ExitOrderRingProof::Proven,
        "the drained frame proves"
    );
    assert!(
        engine.leader_exit.order.exits.contains(&(pid, 6_000)),
        "the retained record pins its exit proof"
    );
    assert!(
        !engine
            .leader_exit
            .order
            .exits
            .contains(&(FAKE_PID_FLOOR + 100_000, 7_000)),
        "unpinned filler entries still retire"
    );
    assert!(
        !engine
            .publish
            .counters
            .object_skips
            .iter()
            .any(|skip| skip.reason.contains("exit-order ledger overflowed")),
        "retirement freed room; no PARTIAL: {:?}",
        engine.publish.counters.object_skips,
    );
}

/// L11 fresh-divert window: a pass's fresh pull diverts behind the
/// parked suffix and rejoins the pending container; a drained backlog
/// quantum then retires with that holder remainder-parked live. The
/// pending scan keeps the late head's proof while unpinned fillers
/// retire, and the diverted exec's consult then files the R2 dropped
/// loss against the kept entry. Without the holder fence the late
/// head's proof is evicted, the waiter reads LivePid instead of
/// EndedGeneration, relief admits the "live" waiter by evicting a
/// filler, and the dropped-work loss vanishes entirely (1/1 instead of
/// 2/2, not even an unfinished row). Re-posed at the retire site: the
/// ledger fills past the floor (not the cap) and the interim retire
/// runs as a real quantum over a 257-deep queue. The final consult
/// runs through the same waiter-refusal helper as L1/L3/L6/L7: a
/// second dispatch cannot reproduce the rotation choreography once a
/// frame end completes pass 1's serviced slots (re-requests carry
/// fresh serials the pass-1 episode snapshot no longer matches).
#[test]
fn order_ledger_pressure_fresh_divert_survives_later_pass_retirement() {
    let (mut fixture, mut engine, armed, _record, mut session) = armed_seed_route(1);
    engine.frame.frame_work_budget_ns = u64::MAX;
    let proc_root = tempfile::tempdir().expect("hermetic proc root");
    engine.inputs.proc_root = proc_root.path().to_path_buf();
    let pid = engine.view_table.views[0].pid();
    let pid2 = fixture.spawn_peer();
    engine
        .view_table
        .views
        .push(ProcessView::open(ProcessViewId(1), pid2).unwrap());
    engine.view_table.next_view_id = 2;
    engine
        .begin_terminal_drain(armed, Vec::new(), || {
            Err::<(), _>(anyhow::anyhow!("deferred"))
        })
        .unwrap()
        .unwrap_err();
    let head = FAKE_PID_FLOOR + 50_000;
    let sacrifice = FAKE_PID_FLOOR + 51_000;
    assert!(engine.request_refresh_consumed(pid, Some(1_000)));
    assert!(engine.request_refresh_consumed(pid2, Some(1_500)));
    for offset in 0..254u32 {
        assert!(engine.request_refresh_consumed_for_view(
            FAKE_PID_FLOOR + offset,
            Some(2_000 + u64::from(offset)),
            ProcessViewId(1000 + offset),
        ));
        std::fs::create_dir(proc_root.path().join((FAKE_PID_FLOOR + offset).to_string())).unwrap();
    }
    assert_eq!(engine.refresh_queue.len(), MAX_PENDING_REFRESH);
    for live in [pid, pid2, head, sacrifice] {
        std::fs::create_dir(proc_root.path().join(live.to_string())).unwrap();
    }
    engine.record_all_leader_exit(head, 2_500_000);
    engine.record_all_leader_exit(sacrifice, 2_500_000);
    for offset in 0..300u32 {
        engine.record_all_leader_exit(FAKE_PID_FLOOR + 100_000 + offset, 7_000 + u64::from(offset));
    }
    let mut late = exec_record_for(head);
    late.hook_ts_ns = 2_000_000;
    session.dequeues = [Ok(Some(crate::events::DiscoveryItem::Record(late)))].into();
    let consumed_before = session.consumed;
    let received_before = engine.leader_exit.order.received;
    let mut sacrifice_exec = exec_record_for(sacrifice);
    sacrifice_exec.hook_ts_ns = 2_000_000;
    let mut records: Vec<QueuedDiscoveryRecord> = std::iter::once(sacrifice_exec)
        .chain((0..254u32).map(|offset| {
            let mut exec = exec_record_for(FAKE_PID_FLOOR + offset);
            exec.hook_ts_ns = u64::MAX;
            exec
        }))
        .chain(std::iter::once(exit_record_for(
            FAKE_PID_FLOOR + 200_000,
            8_000,
        )))
        .map(|record| QueuedDiscoveryRecord {
            record,
            terminal_owner: None,
            terminal_exports: Vec::new(),
        })
        .collect();
    let mut collect = Engine::collect_discovery_records;
    engine
        .process_discovery_records(
            &mut session,
            &mut records,
            &mut PendingViewRetirements::new(),
            &mut true,
            &mut collect,
            &mut PauseClosure::new(true),
        )
        .expect("pressure service keeps the batch alive");
    assert_eq!(
        engine.pressure.pressure_service_passes, 1,
        "one opportunity runs one selected transaction"
    );
    assert_eq!(
        engine.intake.pending_discovery_records.len(),
        1,
        "the fresh late exec waits behind the dispatched prefix"
    );
    assert_eq!(
        engine.intake.pending_discovery_records[0].record.kind, DISCOVERY_KIND_EXEC,
        "the late exec diverts alone"
    );
    // The pass pulled exactly the late exec and charged exactly it, so
    // the intake invariant holds into the interim frame.
    assert_eq!(
        session.consumed,
        consumed_before + 1,
        "the pass pulls exactly the late exec"
    );
    assert_eq!(
        engine.leader_exit.order.received,
        received_before + 1,
        "the pass charges exactly the divert it takes"
    );
    // The interim retire runs as a backlog quantum over a 257-deep
    // queue: 256 queue-neutral exits ahead of the diverted late exec.
    // The quantum takes the 256-file prefix and dispatches it, so the
    // late exec stays remainder-parked in the container while the
    // frame-start retire fences it. The prefix must not service queue
    // slots (a suffix-exec prefix would complete them at frame end and
    // the next opportunity would admit the late instead of refusing
    // it); exits for fresh pids only tap the ledger, below the cap. An
    // empty site-A apply would take the holder in hand and
    // dispatch-drop it before the next opportunity.
    let late_parked = engine.intake.pending_discovery_records.pop();
    for offset in 0..256u32 {
        engine
            .intake
            .pending_discovery_records
            .push(QueuedDiscoveryRecord {
                record: exit_record_for(
                    FAKE_PID_FLOOR + 300_000 + offset,
                    8_000 + u64::from(offset),
                ),
                terminal_owner: None,
                terminal_exports: Vec::new(),
            });
    }
    engine
        .intake
        .pending_discovery_records
        .push(late_parked.expect("pass 1 parks the late exec"));
    assert_eq!(engine.intake.pending_discovery_records.len(), 257);
    session.drained_at = Some(session.consumed);
    engine
        .service_backlog_quantum(&mut session)
        .expect("the interim quantum applies");
    assert_eq!(
        engine.intake.pending_discovery_records.len(),
        1,
        "the late exec stays remainder-parked across the interim quantum"
    );
    assert_eq!(
        last_ring_proof(&engine),
        ExitOrderRingProof::Proven,
        "the interim quantum proves"
    );
    assert!(
        engine.leader_exit.order.exits.contains(&(head, 2_500_000)),
        "the interim retire keeps the diverted holder's proof"
    );
    assert!(
        !engine
            .leader_exit
            .order
            .exits
            .contains(&(FAKE_PID_FLOOR + 100_000, 7_000)),
        "unpinned filler entries still retire"
    );
    assert!(
        !engine
            .publish
            .counters
            .object_skips
            .iter()
            .any(|skip| skip.reason.contains("exit-order ledger overflowed")),
        "retirement freed room; no PARTIAL: {:?}",
        engine.publish.counters.object_skips,
    );
    // The late waiter consults against the kept entry through the
    // same call dispatch would make for the unmatched exec (the
    // divert it may take instead is orthogonal to the proof).
    drive_waiter_refusal(&mut engine, head, 2_000_000);
    // Two dropped-work units: the sacrifice refused in pass 1 (its
    // own tap is its proof) and the late exec refused against the kept
    // entry (the pending holder kept the head's proof across the
    // interim retire). Without the holder fence the late exec reads
    // LivePid, relief admits it, and its unit vanishes (1/1, no
    // unfinished row).
    assert_eq!(
        r2_refusal(&engine, false),
        R2Refusal {
            accepted: false,
            truncated: 2,
            dropped: 0,
            dropped_unknown: 2,
            max_dropped_age_ms: None,
            refresh_rows: vec![super::REFRESH_QUEUE_DROPPED_REASON.to_string()],
        }
    );
}

/// F2 terminal-dispatch window: `dispatch_terminal_batch` takes the
/// batch out of its only scanned container into a local and dispatches
/// each record through singular dispatch (no wrapper pin), so the
/// batch's pids must pin the ledger across the whole dispatch. Here
/// the batch's exit dropped at retain time (the ledger was full and
/// every entry pinned, so the honest PARTIAL filed): at dispatch its
/// tap is new and retires against the still-full ledger. Without the
/// terminal-dispatch pin the later record's proof is evicted, its
/// waiter reads LivePid instead of EndedGeneration, relief admits it,
/// and the dropped-work loss vanishes. Red before the fix, green
/// after.
#[test]
fn order_ledger_terminal_dispatch_pins_proof_for_later_record() {
    let (_fixture, mut engine, _armed, _loader_record, _session) = armed_seed_route(1);
    engine.frame.frame_work_budget_ns = u64::MAX;
    let proc_root = tempfile::tempdir().expect("hermetic proc root");
    engine.inputs.proc_root = proc_root.path().to_path_buf();
    let journal_owner = LoaderContextId::from_case_id(254);
    assert!(
        engine.loader_registry.context(journal_owner).is_none(),
        "the synthetic journal owner collides with nothing"
    );
    engine
        .open_terminal_journal(journal_owner, Vec::new())
        .unwrap();
    // The refresh queue is full so the later record's waiter runs at
    // dispatch; hookless requests never touch the ledger themselves.
    for offset in 0..256u32 {
        assert!(engine.request_refresh_consumed(
            FAKE_PID_FLOOR + 300_000 + offset,
            Some(1_000 + u64::from(offset)),
        ));
    }
    assert_eq!(engine.refresh_queue.len(), MAX_PENDING_REFRESH);
    // 1023 parked dummies pin every filler exit, so retain-time
    // retirement frees nothing and the batch exit drops honestly.
    for offset in 0..1023u32 {
        engine
            .intake
            .pending_discovery_records
            .push(QueuedDiscoveryRecord {
                record: exec_record_for(FAKE_PID_FLOOR + 100_000 + offset),
                terminal_owner: None,
                terminal_exports: Vec::new(),
            });
    }
    let pid = FAKE_PID_FLOOR + 50_000;
    // The later pid stays live: a successor holds it, so only its exit
    // proof can prove the recorded generation ended.
    std::fs::create_dir(proc_root.path().join(pid.to_string())).unwrap();
    engine.record_all_leader_exit(pid, 6_000);
    for offset in 0..1023u32 {
        engine.record_all_leader_exit(FAKE_PID_FLOOR + 100_000 + offset, 7_000 + u64::from(offset));
    }
    assert_eq!(
        engine.leader_exit.order.exits.len(),
        MAX_SCAN_PIDS,
        "the ledger is full before the retain"
    );
    let mut late = exec_record_for(pid);
    late.hook_ts_ns = 5_000;
    engine
        .retain_terminal_batch(
            [exit_record_for(FAKE_PID_FLOOR + 200_000, 9_000), late],
            true,
            0,
        )
        .expect("the terminal batch retains");
    assert!(
        engine.leader_exit.order.exits.contains(&(pid, 6_000)),
        "the retain pair keeps the later record's proof"
    );
    assert!(
        !engine
            .leader_exit
            .order
            .exits
            .contains(&(FAKE_PID_FLOOR + 200_000, 9_000)),
        "the batch exit drops at retain time: nothing pinned evicts"
    );
    let mut session = ScriptedSession::default();
    engine
        .dispatch_terminal_batch(
            &mut session,
            &mut true,
            &mut PendingViewRetirements::new(),
            &mut PauseClosure::new(true),
        )
        .expect("terminal dispatch runs");
    // The later record's dropped-work loss beside the retain-time
    // overflow PARTIAL. Without the terminal-dispatch pin the exit
    // tap evicts the later proof, relief admits the LivePid waiter,
    // and this unit vanishes (0/0).
    assert_eq!(
        r2_refusal(&engine, false),
        R2Refusal {
            accepted: false,
            truncated: 1,
            dropped: 0,
            dropped_unknown: 1,
            max_dropped_age_ms: None,
            refresh_rows: vec![
                "the bounded exit-order ledger overflowed; pid-reuse order proofs past the bound are unavailable"
                    .to_string(),
                super::REFRESH_QUEUE_DROPPED_REASON.to_string(),
            ],
        }
    );
    assert!(
        engine.leader_exit.order.exits.contains(&(pid, 6_000)),
        "the later proof survives terminal dispatch"
    );
    assert!(
        !engine
            .leader_exit
            .order
            .exits
            .contains(&(FAKE_PID_FLOOR + 200_000, 9_000)),
        "the dropped batch exit stays dropped: retirement freed nothing pinned"
    );
    assert_eq!(
        engine
            .publish
            .counters
            .object_skips
            .iter()
            .filter(|skip| skip.reason.contains("exit-order ledger overflowed"))
            .count(),
        1,
        "the overflow files once across retain and dispatch: {:?}",
        engine.publish.counters.object_skips,
    );
}

/// F4: a repeat overflow files nothing new. The once-guard stops the
/// second dropped exit from dirtying publication inputs again: the
/// deduped row hides this (`object_skips_upsert` keeps one row either
/// way), but each `mark_partial` bumps `facts_revision` and re-drives
/// the batch-tail publication gate. M5 (dropping the once-guard) is
/// killed here, not equivalent.
#[test]
fn order_ledger_repeat_overflow_does_not_dirty_publication_inputs() {
    let mut engine = Engine::empty();
    engine.inputs.scope = Scope::System;
    // Pin all 1024 entries with pending records so nothing retires and
    // both triggers drop past the bound.
    for offset in 0..MAX_SCAN_PIDS as u32 {
        let pid = FAKE_PID_FLOOR + offset;
        engine
            .intake
            .pending_discovery_records
            .push(QueuedDiscoveryRecord {
                record: exec_record_for(pid),
                terminal_owner: None,
                terminal_exports: Vec::new(),
            });
        engine.record_all_leader_exit(pid, 1_000 + u64::from(offset));
    }
    assert_eq!(engine.leader_exit.order.exits.len(), MAX_SCAN_PIDS);
    engine.record_all_leader_exit(FAKE_PID_FLOOR + 50_000, 9_000);
    let revision = engine.publish.facts_revision;
    engine.record_all_leader_exit(FAKE_PID_FLOOR + 50_001, 9_001);
    assert_eq!(
        engine.publish.facts_revision, revision,
        "the once-guard stops the repeat overflow from dirtying publication inputs"
    );
}
