/// The order is a safety matter: an entry probe must go before the return
/// probe that consumes its record, and the lifecycle hooks last.
#[test]
fn detach_order_is_entries_task_returns_others_raw_then_instance_hooks() {
    let steps: [&[ProducerProgram]; 10] = [
        &[
            ProducerProgram::UProbe("p11_entry"),
            ProducerProgram::UProbe("p11_counter_bank_entry"),
        ],
        &[ProducerProgram::UProbe("p11_entry_ia32")],
        &[ProducerProgram::UProbe("p11_entry_template")],
        &[ProducerProgram::UProbe("p11_entry_template_types")],
        &[ProducerProgram::UProbe("p11_entry_template_pair")],
        &[ProducerProgram::BtfTracePoint("task_newtask")],
        &[
            ProducerProgram::UProbe("p11_return"),
            ProducerProgram::UProbe("p11_counter_bank_return"),
        ],
        &[ProducerProgram::UProbe("any_other_probe")],
        &[ProducerProgram::RawTracePoint("sched_process_exit")],
        &[ProducerProgram::InstanceHook("any_hook")],
    ];
    for (rank, step) in steps.iter().enumerate() {
        for producer in *step {
            assert_eq!(
                usize::from(DetachOrder.rank(producer)),
                rank,
                "{producer:?}"
            );
        }
    }
}

#[test]
fn counter_entry_closes_before_return() {
    let order = DetachOrder;
    assert!(
        order.rank(&ProducerProgram::UProbe("p11_counter_bank_entry"))
            < order.rank(&ProducerProgram::UProbe("p11_counter_bank_return"))
    );
    let mut synchronous = Vec::new();
    let failures = crate::attach::detach_selected_with(
        vec![
            (ProducerProgram::UProbe("p11_counter_bank_return"), "return"),
            (ProducerProgram::UProbe("p11_counter_bank_entry"), "entry"),
        ],
        |side| {
            synchronous.push(side);
            Ok(())
        },
    );
    assert!(failures.is_empty());
    assert_eq!(synchronous, ["entry", "return"]);
    assert!(
        order.rank(&ProducerProgram::UProbe("p11_counter_bank_return"))
            < order.rank(&ProducerProgram::RawTracePoint("sched_process_exit"))
    );
}

#[test]
fn counter_keepalive_survives_failed_quarantined_and_abandoned_payloads() {
    use crate::attach::counter_banks::CounterKeepalive;
    use crate::semantics_edge::resources::{SEMANTIC_TRANSITION_SCRATCH, SemanticResourcePool};

    let pool = SemanticResourcePool::reference_limit(4 * 1024 * 1024);
    let held = CounterKeepalive::precharge(&pool.reserver(), 16 * 1024).unwrap();
    let weak = Arc::downgrade(&held);
    let (owned, peer) = std::os::unix::net::UnixStream::pair().unwrap();
    peer.set_nonblocking(true).unwrap();
    let peer = Mutex::new(peer);
    let closing_guard = weak.clone();
    let observed_pool = pool.snapshot().charged_bytes;
    // The actual native FD closes before the guard's final refund. The
    // peer's EOF is independent of a possibly reused process FD number.
    let mut healthy = CleanupWorker::pre_start_with(
        Box::new(move |payload, _| {
            use std::io::Read;
            assert!(closing_guard.upgrade().is_some());
            let mut peer = peer.lock().unwrap();
            assert_eq!(
                peer.read(&mut [0u8; 1]).unwrap_err().kind(),
                std::io::ErrorKind::WouldBlock
            );
            drop(payload.take());
            assert!(closing_guard.upgrade().is_none());
            // The close above proves EOF; the final read runs blocking so
            // it observes the proven close instead of flaking WouldBlock
            // under load on the nonblocking peer.
            peer.set_nonblocking(false).unwrap();
            assert_eq!(peer.read(&mut [0u8; 1]).unwrap(), 0);
            Ok(())
        }),
        Arc::new(|| Duration::ZERO),
    );
    healthy.submit(
        vec![(
            OwnedLink::Multi(vec![Hook::unguarded(owned)]).retain_counter(held),
            ProducerProgram::UProbe("p11_counter_bank_entry"),
        )],
        Arc::default(),
        DetachOrder,
    );
    assert!(healthy.join().completed);
    assert!(weak.upgrade().is_none());
    assert!(observed_pool > pool.snapshot().charged_bytes);
    assert_eq!(pool.snapshot().charged_bytes, SEMANTIC_TRANSITION_SCRATCH);
    let held = CounterKeepalive::precharge(&pool.reserver(), 32 * 1024).unwrap();
    let weak = Arc::downgrade(&held);
    let mut refused = CleanupWorker::pre_start();
    refused.begin_terminal();
    let link = OwnedLink::Multi(Vec::new()).retain_counter(held);
    let failure = refused
        .submit_live(
            vec![(link, ProducerProgram::UProbe("p11_counter_bank_entry"))],
            Arc::default(),
            DetachOrder,
        )
        .unwrap_err();
    assert!(weak.upgrade().is_some());
    assert_eq!(
        pool.snapshot().charged_bytes,
        SEMANTIC_TRANSITION_SCRATCH + 32 * 1024
    );
    refused.retain_unsubmitted(failure);
    let receipt = refused.join();
    assert!(!receipt.completed);
    assert!(
        weak.upgrade().is_some(),
        "failed submission payload owns its charge"
    );
    // Test teardown may reclaim a known non-native empty payload. Production
    // leaves uncertain real links and their keepalive retained for exit.
    refused.unsubmitted.lock().unwrap().clear();
    assert!(weak.upgrade().is_none());
    assert_eq!(pool.snapshot().charged_bytes, SEMANTIC_TRANSITION_SCRATCH);

    let held = CounterKeepalive::precharge(&pool.reserver(), 48 * 1024).unwrap();
    let weak = Arc::downgrade(&held);
    let mut failed = CleanupWorker::pre_start_with(
        Box::new(|_, _| Err("controlled close refusal".into())),
        Arc::new(|| Duration::ZERO),
    );
    failed.submit(
        vec![(
            OwnedLink::Multi(Vec::new()).retain_counter(held),
            ProducerProgram::UProbe("p11_counter_bank_return"),
        )],
        Arc::default(),
        DetachOrder,
    );
    assert!(!failed.join().completed);
    assert!(
        weak.upgrade().is_some(),
        "quarantine owns the counter guard"
    );
    let slot = failed.state.lock().unwrap().quarantined.pop().unwrap();
    let payload = slot.lock().unwrap().payload.take().unwrap();
    drop(failed);
    drop(slot);
    assert!(
        weak.upgrade().is_some(),
        "the abandoned payload carries its own guard"
    );
    drop(payload);
    assert!(weak.upgrade().is_none());
    assert_eq!(pool.snapshot().charged_bytes, SEMANTIC_TRANSITION_SCRATCH);
}

fn multi(role: ProducerProgram) -> (OwnedLink, ProducerProgram) {
    (OwnedLink::Multi(Vec::new()), role)
}

fn single(role: ProducerProgram) -> (OwnedLink, ProducerProgram) {
    (OwnedLink::TestSingle, role)
}

fn scripted_clock(now: Arc<Mutex<Duration>>) -> BoxClock {
    Arc::new(move || *now.lock().unwrap())
}

#[test]
fn cleanup_worker_preserves_detach_order_and_reports_progress() {
    let closed: Arc<Mutex<Vec<ProducerProgram>>> = Arc::new(Mutex::new(Vec::new()));
    let recorder = Arc::clone(&closed);
    let (gate_tx, gate_rx) = std::sync::mpsc::channel::<()>();
    let gate = Mutex::new(Some(gate_rx));
    let now = Arc::new(Mutex::new(Duration::ZERO));
    let mut worker = CleanupWorker::pre_start_with(
        legacy_test_closer(Box::new(move |_link, role| {
            recorder.lock().unwrap().push(role);
            if recorder.lock().unwrap().len() == 1 {
                let gate = gate.lock().unwrap().take().unwrap();
                let _ = gate.recv();
            }
            Ok(())
        })),
        scripted_clock(Arc::clone(&now)),
    );
    worker.submit(
        vec![
            multi(ProducerProgram::RawTracePoint("sched_process_exit")),
            multi(ProducerProgram::UProbe("p11_return")),
            multi(ProducerProgram::UProbe("p11_entry")),
        ],
        Arc::default(),
        DetachOrder,
    );
    let mut progress = worker.progress();
    for _ in 0..1000 {
        progress = worker.progress();
        if progress.attempted == 1 {
            break;
        }
        std::thread::sleep(Duration::from_millis(1));
    }
    assert_eq!(progress.total, 3);
    assert_eq!(
        progress.attempted, 1,
        "mid-way progress must show the first close in flight"
    );
    assert_eq!(progress.remaining, 2);
    assert_eq!(progress.phase, CleanupPhase::Draining);
    gate_tx.send(()).unwrap();
    let receipt = worker.join();
    assert!(receipt.completed);
    assert!(receipt.failures.is_empty());
    assert_eq!(
        *closed.lock().unwrap(),
        vec![
            ProducerProgram::UProbe("p11_entry"),
            ProducerProgram::UProbe("p11_return"),
            ProducerProgram::RawTracePoint("sched_process_exit"),
        ]
    );
}

#[test]
fn cleanup_failure_is_reported_not_swallowed() {
    let mut worker = CleanupWorker::pre_start_with(
        legacy_test_closer(Box::new(|_link, role| {
            if role == ProducerProgram::UProbe("p11_return") {
                Err("close p11_return: bad fd".to_string())
            } else {
                Ok(())
            }
        })),
        scripted_clock(Arc::new(Mutex::new(Duration::ZERO))),
    );
    worker.submit(
        vec![
            multi(ProducerProgram::UProbe("p11_entry")),
            multi(ProducerProgram::UProbe("p11_return")),
        ],
        Arc::default(),
        DetachOrder,
    );
    // `attempted` is published before the closer runs. Wait for its
    // released/uncertain result before inspecting failure progress.
    for _ in 0..1000 {
        if worker.is_done() {
            break;
        }
        std::thread::sleep(Duration::from_millis(1));
    }
    assert!(
        worker.is_done(),
        "both closes must settle before inspection"
    );
    let progress = worker.progress();
    assert_eq!(
        progress.uncertain, 1,
        "the failed close must stay visible in progress"
    );
    let receipt = worker.join();
    assert!(
        !receipt.completed,
        "a failed close must not report completed"
    );
    assert_eq!(receipt.failures.len(), 1);
    assert!(receipt.failures[0].contains("p11_return"));
    assert_eq!(
        (receipt.released, receipt.total, receipt.uncertain),
        (1, 2, 1),
        "the receipt must carry the final counts, got: {receipt:?}"
    );
}

#[test]
fn second_signal_during_cleanup_reports_incomplete_and_exits() {
    let (gate_tx, gate_rx) = std::sync::mpsc::channel::<()>();
    let worker = CleanupWorker::pre_start_with(
        legacy_test_closer(Box::new(move |_link, _| {
            let _ = gate_rx.recv();
            Ok(())
        })),
        scripted_clock(Arc::new(Mutex::new(Duration::from_secs(38)))),
    );
    worker.submit(
        vec![
            multi(ProducerProgram::UProbe("p11_entry")),
            multi(ProducerProgram::UProbe("p11_return")),
        ],
        Arc::default(),
        DetachOrder,
    );
    let mut out = Vec::new();
    let exit = drive_cleanup(worker, || true, &mut out, Duration::from_millis(0));
    let _ = gate_tx.send(());
    match exit {
        CleanupExit::Interrupted(progress) => {
            assert_eq!(progress.total, 2);
        }
        CleanupExit::Completed(_) => {
            panic!("a second signal during cleanup must interrupt with an incomplete receipt")
        }
    }
    let text = String::from_utf8(out).unwrap();
    assert!(
        text.contains("cleanup incomplete"),
        "stderr must say cleanup incomplete, got: {text}"
    );
    assert!(
        text.contains("links released"),
        "stderr must show the progress, got: {text}"
    );
}

/// SG-I7/M11: the second-signal abandon is a typed outcome the stop
/// path returns, never a `process::exit` deep inside the session that
/// skips destructors, post-cleanup reporting and the caller's status.
#[test]
fn a_second_signal_abandons_cleanup_as_a_typed_outcome_not_a_process_exit() {
    let (gate_tx, gate_rx) = std::sync::mpsc::channel::<()>();
    let worker = CleanupWorker::pre_start_with(
        legacy_test_closer(Box::new(move |_link, _| {
            let _ = gate_rx.recv();
            Ok(())
        })),
        scripted_clock(Arc::new(Mutex::new(Duration::from_secs(3)))),
    );
    worker.submit(
        vec![multi(ProducerProgram::UProbe("p11_entry"))],
        Arc::default(),
        DetachOrder,
    );
    let mut out = Vec::new();
    let exit = drive_cleanup(worker, || true, &mut out, Duration::from_millis(0));
    let settled = settle_cleanup_exit(exit);
    let _ = gate_tx.send(());
    assert_eq!(settled, Err(CleanupInterrupted));
    let text = String::from_utf8(out).unwrap();
    assert!(text.contains("cleanup incomplete"), "{text}");
}

#[test]
fn a_completed_cleanup_settles_to_its_close_failures() {
    let worker = CleanupWorker::pre_start_with(
        legacy_test_closer(Box::new(|_link, _| {
            Err("close p11_entry: bad fd".to_string())
        })),
        scripted_clock(Arc::new(Mutex::new(Duration::ZERO))),
    );
    worker.submit(
        vec![multi(ProducerProgram::UProbe("p11_entry"))],
        Arc::default(),
        DetachOrder,
    );
    let mut out = Vec::new();
    let exit = drive_cleanup(worker, || false, &mut out, Duration::from_millis(1));
    let failures = settle_cleanup_exit(exit).expect("no second signal");
    assert_eq!(failures.len(), 1);
    assert!(failures[0].contains("p11_entry"), "{failures:?}");
}

/// M1: completion counts settled closes, not started ones. The last
/// close is gated open: once started it is attempted-but-unsettled,
/// and the worker must not report done until the close finishes.
#[test]
fn cleanup_completion_counts_settled_closes_not_started_ones() {
    let (gate_tx, gate_rx) = std::sync::mpsc::channel::<()>();
    let mut worker = CleanupWorker::pre_start_with(
        legacy_test_closer(Box::new(move |_link, role| {
            if role == ProducerProgram::UProbe("p11_return") {
                let _ = gate_rx.recv();
            }
            Ok(())
        })),
        scripted_clock(Arc::new(Mutex::new(Duration::ZERO))),
    );
    worker.submit(
        vec![
            multi(ProducerProgram::UProbe("p11_entry")),
            multi(ProducerProgram::UProbe("p11_return")),
        ],
        Arc::default(),
        DetachOrder,
    );
    for _ in 0..1000 {
        if worker.progress().attempted == 2 {
            break;
        }
        std::thread::sleep(Duration::from_millis(1));
    }
    let progress = worker.progress();
    assert_eq!(progress.attempted, 2);
    assert!(
        !worker.is_done(),
        "a started-but-unsettled last close is not done: {progress:?}"
    );
    gate_tx.send(()).unwrap();
    let receipt = worker.join();
    assert!(receipt.completed);
}

/// While the worker thread is still closing, try_join reports
/// pending and keeps the SAME worker: same thread, still running.
/// The first call already sent Shutdown: after the gate opens the
/// thread exits on its own and try_join returns the receipt.
#[test]
fn try_join_pending_keeps_worker() {
    let (gate_tx, gate_rx) = std::sync::mpsc::channel::<()>();
    let mut worker = CleanupWorker::pre_start_with(
        legacy_test_closer(Box::new(move |_link, role| {
            if role == ProducerProgram::UProbe("p11_return") {
                let _ = gate_rx.recv();
            }
            Ok(())
        })),
        scripted_clock(Arc::new(Mutex::new(Duration::ZERO))),
    );
    let before = worker.handle.as_ref().map(|handle| handle.thread().id());
    assert!(before.is_some(), "the worker thread is prestarted");
    worker.submit(
        vec![
            multi(ProducerProgram::UProbe("p11_entry")),
            multi(ProducerProgram::UProbe("p11_return")),
        ],
        Arc::default(),
        DetachOrder,
    );
    for _ in 0..1000 {
        if worker.progress().attempted == 2 {
            break;
        }
        std::thread::sleep(Duration::from_millis(1));
    }
    assert_eq!(worker.progress().attempted, 2);
    assert!(
        worker.try_join().is_none(),
        "a started-but-unsettled last close keeps the worker pending"
    );
    assert_eq!(
        worker.handle.as_ref().map(|handle| handle.thread().id()),
        before,
        "a pending try_join keeps the original worker thread"
    );
    assert!(worker.running());
    gate_tx.send(()).unwrap();
    for _ in 0..2000 {
        if worker
            .handle
            .as_ref()
            .is_some_and(|handle| handle.is_finished())
        {
            break;
        }
        std::thread::sleep(Duration::from_millis(1));
    }
    assert!(
        worker
            .handle
            .as_ref()
            .is_some_and(|handle| handle.is_finished()),
        "the first try_join sent Shutdown: the thread exits without join"
    );
    let receipt = worker
        .try_join()
        .expect("try_join joins once the worker thread has exited");
    assert!(receipt.completed);
    assert_eq!(
        (receipt.released, receipt.total, receipt.uncertain),
        (2, 2, 0)
    );
}

/// Once the worker thread has exited, try_join reaps it exactly
/// once and returns the join receipt.
#[test]
fn try_join_joins_once_after_exit() {
    let mut worker = CleanupWorker::pre_start_with(
        legacy_test_closer(Box::new(|_link, _role| Ok(()))),
        scripted_clock(Arc::new(Mutex::new(Duration::ZERO))),
    );
    worker.submit(
        vec![multi(ProducerProgram::UProbe("p11_entry"))],
        Arc::default(),
        DetachOrder,
    );
    let mut receipt = None;
    for _ in 0..2000 {
        receipt = worker.try_join();
        if receipt.is_some() {
            break;
        }
        std::thread::sleep(Duration::from_millis(1));
    }
    let receipt = receipt.expect("try_join joins once the worker exits");
    assert!(receipt.completed);
    assert_eq!(
        (receipt.released, receipt.total, receipt.uncertain),
        (1, 1, 0)
    );
    assert!(
        worker.handle.is_none(),
        "the worker thread is reaped exactly once"
    );
    assert!(worker.original_thread_id().is_none());
}

/// After try_join asked the worker to exit, every submit path
/// refuses and returns the original links, leases and retention.
#[test]
fn try_join_refuses_later_submit_and_returns_ownership() {
    use crate::semantics_edge::resources::SemanticResourcePool;

    let mut worker = CleanupWorker::pre_start_with(
        legacy_test_closer(Box::new(|_link, _role| Ok(()))),
        scripted_clock(Arc::new(Mutex::new(Duration::ZERO))),
    );
    let live = worker
        .submit_live(
            vec![multi(ProducerProgram::UProbe("p11_entry"))],
            Arc::default(),
            DetachOrder,
        )
        .expect("a live submission before shutdown is accepted");
    let _ = worker.try_join();
    assert!(worker.shutdown_sent, "try_join latches the shutdown");
    let failure = worker
        .submit_live(
            vec![multi(ProducerProgram::UProbe("p11_return"))],
            Arc::default(),
            DetachOrder,
        )
        .expect_err("submit_live after try_join is refused");
    assert_eq!(
        failure.links.len(),
        1,
        "the refused live links keep their owner"
    );
    assert!(!failure.message.is_empty());
    let total_before = worker.progress().total;
    worker.submit(
        vec![multi(ProducerProgram::UProbe("p11_return"))],
        Arc::default(),
        DetachOrder,
    );
    assert_eq!(
        worker.progress().total,
        total_before,
        "a refused terminal submit never enters accounting"
    );
    assert_eq!(
        worker.unsubmitted.lock().unwrap().len(),
        1,
        "submit retains its refused failure"
    );
    let pool = SemanticResourcePool::reference_limit(4 * 1024 * 1024);
    let reserve = pool.reserver();
    let bytes = collected_allocation_charge(1, 1).unwrap();
    let retention = CollectedCleanupRetention::new(reserve.reserve(bytes).unwrap(), 1);
    let collected = worker
        .submit_collected(
            vec![multi(ProducerProgram::UProbe("p11_entry"))],
            Arc::default(),
            Arc::clone(&retention),
        )
        .expect_err("submit_collected after try_join is refused");
    assert_eq!(
        collected.links.len(),
        1,
        "the refused collected links keep their owner"
    );
    let release = worker
        .submit_collected_release(Arc::clone(&retention))
        .expect_err("submit_collected_release after try_join is refused");
    assert!(
        !release.message.is_empty(),
        "the refused release keeps its retention: {release:?}"
    );
    drop(live);
    let receipt = worker.join();
    assert!(
        !receipt.completed,
        "refused submissions stay disclosed: {receipt:?}"
    );
}

/// M1: a completed cleanup prints N/N. The last close sleeps past the
/// drive's poll, so a snapshot taken before settlement would catch it
/// in flight and print N-1/N.
#[test]
fn completed_cleanup_prints_n_over_n() {
    let worker = CleanupWorker::pre_start_with(
        legacy_test_closer(Box::new(|_link, role| {
            if role == ProducerProgram::UProbe("p11_return") {
                std::thread::sleep(Duration::from_millis(200));
            }
            Ok(())
        })),
        scripted_clock(Arc::new(Mutex::new(Duration::ZERO))),
    );
    worker.submit(
        vec![
            multi(ProducerProgram::UProbe("p11_entry")),
            multi(ProducerProgram::UProbe("p11_return")),
        ],
        Arc::default(),
        DetachOrder,
    );
    let mut out = Vec::new();
    let exit = drive_cleanup(worker, || false, &mut out, Duration::from_millis(1));
    match exit {
        CleanupExit::Completed(receipt) => {
            assert_eq!(
                (receipt.released, receipt.total, receipt.uncertain),
                (2, 2, 0),
                "the final line renders receipt counts, got: {receipt:?}"
            );
        }
        CleanupExit::Interrupted(_) => {
            panic!("no signal: the drive must complete")
        }
    }
    let text = String::from_utf8(out).unwrap();
    assert!(
        text.contains("cleanup completed, 2/2 links released"),
        "completed cleanup must print N/N, got: {text}"
    );
}

/// M3: a failed ownership transfer qualifies the final line. The
/// transfer-failed link never reaches the worker, but the join
/// receipt folds it into `uncertain` and reports incomplete, so the
/// drive prints "cleanup incomplete" instead of "cleanup completed".
#[test]
fn transfer_failure_qualifies_the_completed_line() {
    let worker = CleanupWorker::pre_start_with(
        legacy_test_closer(Box::new(|_link, _| Ok(()))),
        scripted_clock(Arc::new(Mutex::new(Duration::ZERO))),
    );
    worker.note_transfer_failed(1);
    worker.submit(
        vec![multi(ProducerProgram::UProbe("p11_entry"))],
        Arc::default(),
        DetachOrder,
    );
    let mut out = Vec::new();
    let exit = drive_cleanup(worker, || false, &mut out, Duration::from_millis(1));
    match exit {
        CleanupExit::Completed(receipt) => {
            assert!(
                !receipt.completed,
                "a known transfer failure must not report completed: {receipt:?}"
            );
            assert_eq!(
                (receipt.released, receipt.total, receipt.uncertain),
                (1, 1, 1),
                "got: {receipt:?}"
            );
        }
        CleanupExit::Interrupted(_) => {
            panic!("no signal: the drive must complete")
        }
    }
    let text = String::from_utf8(out).unwrap();
    assert!(
        text.contains("cleanup incomplete, 1/1 links released, 1 uncertain"),
        "got: {text}"
    );
    assert!(
        !text.contains("cleanup completed"),
        "the transfer failure must qualify the line, got: {text}"
    );
}

/// M5: a signal that lands after the last close settles must not
/// rewrite a completed cleanup as incomplete. The drive checks
/// worker completion before the second-signal predicate.
#[test]
fn signal_after_last_close_still_reports_completed() {
    let worker = CleanupWorker::pre_start_with(
        legacy_test_closer(Box::new(|_link, _| Ok(()))),
        scripted_clock(Arc::new(Mutex::new(Duration::ZERO))),
    );
    worker.submit(
        vec![
            multi(ProducerProgram::UProbe("p11_entry")),
            multi(ProducerProgram::UProbe("p11_return")),
        ],
        Arc::default(),
        DetachOrder,
    );
    for _ in 0..1000 {
        if worker.is_done() {
            break;
        }
        std::thread::sleep(Duration::from_millis(1));
    }
    assert!(
        worker.is_done(),
        "the closes must settle before the drive starts"
    );
    let mut out = Vec::new();
    let exit = drive_cleanup(worker, || true, &mut out, Duration::from_millis(1));
    assert!(
        matches!(exit, CleanupExit::Completed(_)),
        "a settled worker must complete despite the pending signal"
    );
    let text = String::from_utf8(out).unwrap();
    assert!(
        text.contains("cleanup completed, 2/2 links released"),
        "got: {text}"
    );
}

/// M1: a second signal during the final close interrupts instead of
/// joining blindly on it. The last close is gated (with a 5 s
/// backstop so the old join-blind shape fails as Completed rather
/// than hanging the suite); the signal arms once the drive had time
/// to reach the final close.
#[test]
fn second_signal_during_final_close_reports_incomplete() {
    let (gate_tx, gate_rx) = std::sync::mpsc::channel::<()>();
    let worker = CleanupWorker::pre_start_with(
        legacy_test_closer(Box::new(move |_link, role| {
            if role == ProducerProgram::UProbe("p11_return") {
                let _ = gate_rx.recv_timeout(Duration::from_secs(5));
            }
            Ok(())
        })),
        scripted_clock(Arc::new(Mutex::new(Duration::ZERO))),
    );
    worker.submit(
        vec![
            multi(ProducerProgram::UProbe("p11_entry")),
            multi(ProducerProgram::UProbe("p11_return")),
        ],
        Arc::default(),
        DetachOrder,
    );
    let start = std::time::Instant::now();
    let mut out = Vec::new();
    let exit = drive_cleanup(
        worker,
        move || start.elapsed() >= Duration::from_millis(100),
        &mut out,
        Duration::from_millis(1),
    );
    let _ = gate_tx.send(());
    match exit {
        CleanupExit::Interrupted(progress) => {
            assert_eq!(progress.attempted, 2, "{progress:?}");
            assert!(
                progress.released + progress.uncertain < progress.total,
                "the final close must still be unsettled: {progress:?}"
            );
        }
        CleanupExit::Completed(_) => {
            panic!("a second signal during the final close must interrupt, not join through it")
        }
    }
    let text = String::from_utf8(out).unwrap();
    assert!(text.contains("cleanup incomplete"), "got: {text}");
}

/// M2: a fast session detaches in well under a second. The drive runs
/// with the production 1 s printed cadence; the first close outlasts
/// the first check but settles within the short first poll, so a
/// drive that sleeps the full interval before re-polling takes the
/// whole second.
#[test]
fn fast_session_detaches_well_under_one_second() {
    let worker = CleanupWorker::pre_start_with(
        legacy_test_closer(Box::new(|_link, role| {
            if role == ProducerProgram::UProbe("p11_entry") {
                std::thread::sleep(Duration::from_millis(10));
            }
            Ok(())
        })),
        scripted_clock(Arc::new(Mutex::new(Duration::ZERO))),
    );
    worker.submit(
        vec![
            multi(ProducerProgram::UProbe("p11_entry")),
            multi(ProducerProgram::UProbe("p11_return")),
        ],
        Arc::default(),
        DetachOrder,
    );
    let mut out = Vec::new();
    // Real clock on purpose: the drive naps through the posed clock
    // without waiting, so posed time would count instant naps, not the
    // wait this test bounds. Ten milliseconds of work against a
    // 500 ms bound holds anywhere.
    let start = std::time::Instant::now();
    let exit = drive_cleanup(worker, || false, &mut out, Duration::from_secs(1));
    let elapsed = start.elapsed();
    assert!(matches!(exit, CleanupExit::Completed(_)));
    assert!(
        elapsed < Duration::from_millis(500),
        "a fast session must not sleep the full 1 s cadence, took {elapsed:?}"
    );
    let text = String::from_utf8(out).unwrap();
    assert!(
        text.contains("cleanup completed, 2/2 links released"),
        "got: {text}"
    );
}

/// M2: the printed cadence stays about once per poll interval on a
/// slow session. Three 150 ms closes under a 100 ms cadence print
/// about four progress lines — neither a line per fast poll nor
/// silence. (The production cadence is 1 s; the 100 ms interval tests
/// the same mechanism without a multi-second test.)
#[test]
fn slow_session_keeps_about_one_line_per_poll_interval() {
    let worker = CleanupWorker::pre_start_with(
        legacy_test_closer(Box::new(|_link, _| {
            std::thread::sleep(Duration::from_millis(150));
            Ok(())
        })),
        scripted_clock(Arc::new(Mutex::new(Duration::ZERO))),
    );
    worker.submit(
        vec![
            multi(ProducerProgram::UProbe("p11_entry")),
            multi(ProducerProgram::UProbe("p11_return")),
            multi(ProducerProgram::RawTracePoint("sched_process_exit")),
        ],
        Arc::default(),
        DetachOrder,
    );
    let mut out = Vec::new();
    let exit = drive_cleanup(worker, || false, &mut out, Duration::from_millis(100));
    assert!(matches!(exit, CleanupExit::Completed(_)));
    let text = String::from_utf8(out).unwrap();
    assert!(
        text.contains("cleanup completed, 3/3 links released"),
        "got: {text}"
    );
    let progress_lines = text
        .lines()
        .filter(|line| line.contains("links released") && !line.contains("cleanup completed"))
        .count();
    assert!(
        (2..=6).contains(&progress_lines),
        "about one line per 100 ms over ~450 ms, got {progress_lines} in: {text}"
    );
}

/// CLI text: default stderr keeps the final completed line only;
/// progress and estimate lines stay behind the diagnostics switch.
#[test]
fn gated_drive_keeps_only_the_final_cleanup_line() {
    let worker = CleanupWorker::pre_start_with(
        legacy_test_closer(Box::new(|_link, _| {
            std::thread::sleep(Duration::from_millis(150));
            Ok(())
        })),
        scripted_clock(Arc::new(Mutex::new(Duration::ZERO))),
    );
    worker.submit(
        vec![
            multi(ProducerProgram::UProbe("p11_entry")),
            multi(ProducerProgram::UProbe("p11_return")),
            multi(ProducerProgram::RawTracePoint("sched_process_exit")),
        ],
        Arc::default(),
        DetachOrder,
    );
    let mut out = Vec::new();
    let exit = drive_cleanup_with_progress(
        worker,
        || false,
        &mut out,
        Duration::from_millis(100),
        false,
    );
    assert!(matches!(exit, CleanupExit::Completed(_)));
    let text = String::from_utf8(out).unwrap();
    assert!(
        text.contains("cleanup completed, 3/3 links released"),
        "got: {text}"
    );
    assert!(
        !text
            .lines()
            .any(|line| line.contains("links released") && !line.contains("cleanup completed")),
        "no progress line by default, got: {text}"
    );
}
