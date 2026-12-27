
/// DR37 cancel budget: a stuck close under the real 1 s printed
/// cadence must still observe a 100 ms expiry within the tick
/// budget, not after a full second sleep. Fails pre-fix at ~1 s.
#[test]
fn cancel_budget_with_real_polling_interrupts_within_budget() {
    let worker = CleanupWorker::pre_start_with(
        legacy_test_closer(Box::new(|_link, _| {
            std::thread::sleep(Duration::from_secs(5));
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
        Duration::from_secs(1),
    );
    let elapsed = start.elapsed();
    match exit {
        CleanupExit::Interrupted(progress) => {
            assert_eq!(progress.total, 2, "{progress:?}");
            assert!(
                progress.released + progress.uncertain < progress.total,
                "the stuck close must still be unsettled: {progress:?}"
            );
        }
        CleanupExit::Completed(_) => {
            panic!("a stuck close past the cancel budget must interrupt, not complete");
        }
    }
    assert!(
        elapsed < Duration::from_millis(500),
        "cancel must return within its tick budget under the real 1 s cadence, took {elapsed:?}"
    );
    let text = String::from_utf8(out).unwrap();
    assert!(text.contains("cleanup incomplete"), "got: {text}");
}

/// A writer that sleeps on every write, simulating sluggish
/// stderr without blocking forever (the truly-blocked positive
/// stays unqualified; the cancel path bypasses stderr entirely).
struct SlowWriter {
    inner: Vec<u8>,
    delay: Duration,
}

impl Write for SlowWriter {
    fn write(&mut self, buf: &[u8]) -> std::io::Result<usize> {
        std::thread::sleep(self.delay);
        self.inner.write(buf)
    }

    fn flush(&mut self) -> std::io::Result<()> {
        self.inner.flush()
    }
}

/// DR37 cancel budget with sluggish diagnostics: slow stderr
/// writes plus a stuck close under the real 1 s cadence must
/// still interrupt within the tick budget. Fails pre-fix at ~1 s.
#[test]
fn cancel_budget_with_slow_stderr_still_interrupts_within_budget() {
    let worker = CleanupWorker::pre_start_with(
        legacy_test_closer(Box::new(|_link, _| {
            std::thread::sleep(Duration::from_secs(5));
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
    let mut out = SlowWriter {
        inner: Vec::new(),
        delay: Duration::from_millis(10),
    };
    let exit = drive_cleanup(
        worker,
        move || start.elapsed() >= Duration::from_millis(100),
        &mut out,
        Duration::from_secs(1),
    );
    let elapsed = start.elapsed();
    assert!(
        matches!(exit, CleanupExit::Interrupted(_)),
        "a stuck close past the cancel budget must interrupt despite slow diagnostics"
    );
    assert!(
        elapsed < Duration::from_millis(500),
        "cancel must stay bounded with slow stderr under the real cadence, took {elapsed:?}"
    );
    let text = String::from_utf8(out.inner).unwrap();
    assert!(text.contains("cleanup incomplete"), "got: {text}");
}

/// Many single links print one up-front stop estimate before the
/// first progress line.
#[test]
fn cleanup_estimate_line_for_many_single_links() {
    let worker = CleanupWorker::pre_start_with(
        legacy_test_closer(Box::new(|_link, _| {
            std::thread::sleep(Duration::from_millis(5));
            Ok(())
        })),
        scripted_clock(Arc::new(Mutex::new(Duration::ZERO))),
    );
    worker.submit(
        (0..40)
            .map(|_| single(ProducerProgram::UProbe("p11_entry")))
            .collect(),
        Arc::default(),
        DetachOrder,
    );
    let mut out = Vec::new();
    let exit = drive_cleanup(worker, || false, &mut out, Duration::from_millis(1));
    assert!(matches!(exit, CleanupExit::Completed(_)));
    let text = String::from_utf8(out).unwrap();
    let estimate: Vec<&str> = text
        .lines()
        .filter(|line| line.contains("probe links one at a time"))
        .collect();
    assert_eq!(estimate.len(), 1, "exactly one estimate line, got: {text}");
    assert!(
        estimate[0].contains("closing 40 probe links"),
        "K=40, got: {}",
        estimate[0]
    );
    assert!(
        estimate[0].contains(&format!(
            "up to about {} s",
            (40 * SINGLE_LINK_CLOSE_MS).div_ceil(1000)
        )),
        "40 links at the measured rate, got: {}",
        estimate[0]
    );
    let first_progress = text
        .lines()
        .position(|line| {
            line.contains("links released")
                && !line.contains("cleanup completed")
                && !line.contains("cleanup incomplete")
        })
        .expect("a slow session prints progress lines");
    let estimate_pos = text
        .lines()
        .position(|line| line.contains("probe links one at a time"))
        .unwrap();
    assert!(
        estimate_pos < first_progress,
        "the estimate precedes the first progress line, got: {text}"
    );
}

/// The most singles that stay below the 2 s floor at the rate of one link:
/// no estimate line.
#[test]
fn cleanup_estimate_line_absent_below_two_seconds() {
    let links = (STOP_ESTIMATE_FLOOR_MS - 1) / SINGLE_LINK_CLOSE_MS;
    let worker = CleanupWorker::pre_start_with(
        legacy_test_closer(Box::new(|_link, _| Ok(()))),
        scripted_clock(Arc::new(Mutex::new(Duration::ZERO))),
    );
    worker.submit(
        (0..links)
            .map(|_| single(ProducerProgram::UProbe("p11_entry")))
            .collect(),
        Arc::default(),
        DetachOrder,
    );
    let mut out = Vec::new();
    let exit = drive_cleanup(worker, || false, &mut out, Duration::from_millis(1));
    assert!(matches!(exit, CleanupExit::Completed(_)));
    let text = String::from_utf8(out).unwrap();
    assert!(
        text.contains(&format!(
            "cleanup completed, {links}/{links} links released"
        )),
        "got: {text}"
    );
    assert!(
        !text.contains("closing "),
        "no estimate below the 2 s floor, got: {text}"
    );
}

/// The estimate counts through Counter wrappers, and a
/// Counter-wrapped Multi is still not single: 40 wrapped singles
/// plus 60 wrapped multis estimate exactly K=40.
#[test]
fn cleanup_estimate_counts_through_counter_wrappers() {
    use crate::attach::counter_banks::CounterKeepalive;
    use crate::semantics_edge::resources::SemanticResourcePool;

    let pool = SemanticResourcePool::reference_limit(4 * 1024 * 1024);
    let held = CounterKeepalive::precharge(&pool.reserver(), 16 * 1024).unwrap();
    let worker = CleanupWorker::pre_start_with(
        legacy_test_closer(Box::new(|_link, _| Ok(()))),
        scripted_clock(Arc::new(Mutex::new(Duration::ZERO))),
    );
    let mut links = Vec::new();
    for _ in 0..40 {
        links.push((
            OwnedLink::TestSingle.retain_counter(Arc::clone(&held)),
            ProducerProgram::UProbe("p11_entry"),
        ));
    }
    for _ in 0..60 {
        links.push((
            OwnedLink::Multi(Vec::new()).retain_counter(Arc::clone(&held)),
            ProducerProgram::UProbe("p11_return"),
        ));
    }
    worker.submit(links, Arc::default(), DetachOrder);
    drop(held);
    let mut out = Vec::new();
    let exit = drive_cleanup(worker, || false, &mut out, Duration::from_millis(1));
    assert!(matches!(exit, CleanupExit::Completed(_)));
    let text = String::from_utf8(out).unwrap();
    let estimate: Vec<&str> = text
        .lines()
        .filter(|line| line.contains("probe links one at a time"))
        .collect();
    assert_eq!(estimate.len(), 1, "exactly one estimate line, got: {text}");
    assert!(
        estimate[0].contains("closing 40 probe links"),
        "wrapped singles count, wrapped multis do not, got: {}",
        estimate[0]
    );
    assert!(
        estimate[0].contains(&format!(
            "up to about {} s",
            (40 * SINGLE_LINK_CLOSE_MS).div_ceil(1000)
        )),
        "40 links at the measured rate, got: {}",
        estimate[0]
    );
}

/// Multi groups close fast and never print the serial-close
/// estimate, however many submit.
#[test]
fn cleanup_estimate_line_absent_for_multi_only() {
    let worker = CleanupWorker::pre_start_with(
        legacy_test_closer(Box::new(|_link, _| Ok(()))),
        scripted_clock(Arc::new(Mutex::new(Duration::ZERO))),
    );
    worker.submit(
        (0..100)
            .map(|_| multi(ProducerProgram::UProbe("p11_entry")))
            .collect(),
        Arc::default(),
        DetachOrder,
    );
    let mut out = Vec::new();
    let exit = drive_cleanup(worker, || false, &mut out, Duration::from_millis(1));
    assert!(matches!(exit, CleanupExit::Completed(_)));
    let text = String::from_utf8(out).unwrap();
    assert!(
        text.contains("cleanup completed, 100/100 links released"),
        "got: {text}"
    );
    assert!(
        !text.contains("closing "),
        "no estimate for Multi-only payloads, got: {text}"
    );
}

/// The up-front estimate does not delay the second-signal abandon:
/// a signal right after the estimate still interrupts promptly with
/// the existing incomplete lines.
#[test]
fn cleanup_estimate_keeps_second_signal_prompt() {
    let (gate_tx, gate_rx) = std::sync::mpsc::channel::<()>();
    let worker = CleanupWorker::pre_start_with(
        legacy_test_closer(Box::new(move |_link, _| {
            let _ = gate_rx.recv();
            Ok(())
        })),
        scripted_clock(Arc::new(Mutex::new(Duration::ZERO))),
    );
    worker.submit(
        (0..40)
            .map(|_| single(ProducerProgram::UProbe("p11_entry")))
            .collect(),
        Arc::default(),
        DetachOrder,
    );
    let mut out = Vec::new();
    let start = std::time::Instant::now();
    let exit = drive_cleanup(worker, || true, &mut out, Duration::from_millis(1));
    let elapsed = start.elapsed();
    let _ = gate_tx.send(());
    match exit {
        CleanupExit::Interrupted(progress) => {
            assert_eq!(progress.total, 40);
        }
        CleanupExit::Completed(_) => {
            panic!("a second signal during cleanup must interrupt with an incomplete receipt")
        }
    }
    assert!(
        elapsed < Duration::from_millis(500),
        "the estimate must not delay the abandon, took {elapsed:?}"
    );
    let text = String::from_utf8(out).unwrap();
    assert!(
        text.contains("closing 40 probe links one at a time"),
        "the estimate prints before the interrupt, got: {text}"
    );
    assert!(
        text.lines().any(|line| {
            line.contains("links released")
                && !line.contains("cleanup completed")
                && !line.contains("cleanup incomplete")
        }),
        "stderr must show the progress, got: {text}"
    );
    assert!(
        text.contains("cleanup incomplete"),
        "stderr must say cleanup incomplete, got: {text}"
    );
}

/// The post-setup shed reaches the worker thread: `shed_to` runs
/// the drop on the worker thread with the given keep, restarts its
/// helpers shed, and the worker still closes afterwards. The injected
/// drop proves the thread and the mask; a stub that never runs it
/// fails here.
#[test]
fn shed_to_drops_the_worker_thread_without_breaking_closes() {
    let seen: Arc<Mutex<Vec<(std::thread::ThreadId, u64)>>> = Arc::new(Mutex::new(Vec::new()));
    let seen_clone = Arc::clone(&seen);
    let drop_fn: super::ShedDropFn = Arc::new(move |keep| {
        seen_clone
            .lock()
            .unwrap()
            .push((std::thread::current().id(), keep));
        Ok(())
    });
    let pool_starter: super::PoolStarter = Arc::new(|operation| ClosePool::start(operation));
    let mut worker = CleanupWorker::pre_start_with_hooks(
        Box::new(|link, _| {
            drop(link.take());
            Ok(())
        }),
        Arc::new(|| Duration::ZERO),
        |task| {
            std::thread::Builder::new()
                .name("p11scope-cleanup".to_string())
                .spawn(task)
        },
        pool_starter,
        drop_fn,
    );
    let expected = worker
        .original_thread_id()
        .expect("prestarted worker has a thread");
    let keep = 0x1234u64;
    worker.shed_to(keep).expect("the worker sheds");
    let seen = seen.lock().unwrap();
    assert_eq!(seen.len(), 1, "the drop must run exactly once");
    assert_eq!(
        seen[0].0, expected,
        "the drop must run on the worker thread"
    );
    assert_eq!(seen[0].1, keep, "the drop must receive the given keep");
    drop(seen);
    worker.submit(
        vec![(
            OwnedLink::Multi(vec![tempfile::tempfile().unwrap().into()]),
            ProducerProgram::UProbe("p11_return"),
        )],
        Arc::default(),
        DetachOrder,
    );
    let receipt = worker.join();
    assert!(receipt.completed, "the shed worker still closes");
}

/// A failed closer-pool restart after the shed refuses live batches
/// with the restart error and quarantines nothing: the session keeps
/// its untouched fallback instead of losing links to a broken pool.
#[test]
fn failed_pool_restart_refuses_live_without_quarantine() {
    let calls = Arc::new(Mutex::new(0usize));
    let calls_clone = Arc::clone(&calls);
    let pool_starter: super::PoolStarter = Arc::new(move |operation| {
        let mut calls = calls_clone.lock().unwrap();
        *calls += 1;
        if *calls == 1 {
            ClosePool::start(operation)
        } else {
            Err("injected pool restart failure".to_string())
        }
    });
    let drop_fn: super::ShedDropFn = Arc::new(|_| Ok(()));
    let mut worker = CleanupWorker::pre_start_with_hooks(
        Box::new(|link, _| {
            drop(link.take());
            Ok(())
        }),
        Arc::new(|| Duration::ZERO),
        |task| {
            std::thread::Builder::new()
                .name("p11scope-cleanup".to_string())
                .spawn(task)
        },
        pool_starter,
        drop_fn,
    );
    assert!(worker.live_admission().is_ok());
    let shed = worker.shed_to(0);
    assert!(
        shed.is_err(),
        "a failed restart must surface through shed_to"
    );
    let admission = worker.live_admission().unwrap_err();
    assert!(
        admission.contains("injected pool restart failure"),
        "live must refuse with the restart error, got: {admission}"
    );
    {
        let state = worker.state.lock().unwrap();
        assert!(
            state.quarantined.is_empty(),
            "no link may quarantine on a refused restart"
        );
        assert!(
            !state.counts_invalid,
            "accounting stays valid when nothing transferred"
        );
        assert_eq!(state.uncertain, 0);
    }
    let failure = worker
        .submit_live(
            vec![(
                OwnedLink::Multi(Vec::new()),
                ProducerProgram::UProbe("p11_entry"),
            )],
            Arc::default(),
            DetachOrder,
        )
        .unwrap_err();
    assert_eq!(failure.links.len(), 1, "the refused payload stays owned");
    assert!(
        worker.state.lock().unwrap().quarantined.is_empty(),
        "a refused live submit quarantines nothing"
    );
    assert!(!worker.join().completed);
}
