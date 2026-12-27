
#[test]
fn owner_terminal_hooks_all_original_owners_enter_the_same_receipt() {
    let file = Arc::new(tempfile::tempfile().unwrap());
    let original = Arc::downgrade(&file);
    let (entered, entered_rx) = std::sync::mpsc::channel();
    let (release, released) = std::sync::mpsc::channel();
    let released = std::sync::Mutex::new(released);
    let closed = Arc::new(std::sync::Mutex::new(Vec::new()));
    let close_log = Arc::clone(&closed);
    let worker = CleanupWorker::pre_start_with(
        Box::new(move |payload, program| {
            if matches!(program, ProducerProgram::InstanceHook(_)) {
                let prior = close_log.lock().unwrap();
                assert!(prior.contains(&ProducerProgram::UProbe("p11_return")));
                assert!(
                    prior.contains(&ProducerProgram::RawTracePoint("sched_process_exit")),
                    "instance hooks retire after registered endpoint/lifecycle producers"
                );
                drop(prior);
                entered.send(()).unwrap();
                let _ = released
                    .lock()
                    .unwrap()
                    .recv_timeout(std::time::Duration::from_secs(5));
            }
            assert!(original.upgrade().unwrap().metadata().is_ok());
            drop(payload.take());
            close_log.lock().unwrap().push(program);
            Ok(())
        }),
        Arc::new(|| std::time::Duration::ZERO),
    );
    let mut registered = vec![
        terminal_fixture_payload(&file, ProducerProgram::UProbe("p11_entry")),
        terminal_fixture_payload(&file, ProducerProgram::UProbe("p11_return")),
        terminal_fixture_payload(&file, ProducerProgram::RawTracePoint("sched_process_exit")),
    ];
    let mut hooks: Vec<_> = INSTANCE_PROGRAMS
        .iter()
        .map(|(program, _)| terminal_fixture_payload(&file, ProducerProgram::InstanceHook(program)))
        .collect();
    let mut failures = submit_terminal_ownership(&worker, Arc::new(vec![file]), |family| {
        std::mem::take(match family {
            TerminalProducerFamily::Registered => &mut registered,
            TerminalProducerFamily::InstanceHooks => &mut hooks,
        })
        .into_iter()
        .map(Ok)
        .collect()
    });
    let hook_started = entered_rx
        .recv_timeout(std::time::Duration::from_millis(200))
        .is_ok();
    let before = worker.progress();
    // Always release and actually join this owned worker before asserting,
    // including the current registered-only RED implementation.
    for _ in INSTANCE_PROGRAMS {
        let _ = release.send(());
    }
    let mut job = OwnedProducerDetach::Pending {
        worker,
        started: std::time::Instant::now(),
        had_work: true,
        progress: cleanup_worker::DetachPollPrinter::new(),
    };
    let mut detached = false;
    let mut out = Vec::new();
    let result = job.drive(&mut failures, &mut detached, &mut 0, || false, &mut out);
    assert!(
        hooks.is_empty(),
        "a completed worker cannot omit the four original instance-hook owners"
    );
    assert!(
        hook_started && before.released < before.total,
        "an actual hook close must remain unsettled until its leaf returns"
    );
    result.unwrap();
    assert!(detached);
    assert!(
        String::from_utf8(out)
            .unwrap()
            .contains("7/7 links released")
    );
}

#[test]
fn owner_terminal_hooks_partial_take_failure_cannot_claim_complete() {
    let file = Arc::new(tempfile::tempfile().unwrap());
    let worker = CleanupWorker::pre_start_with(
        Box::new(|payload, _| {
            drop(payload.take());
            Ok(())
        }),
        Arc::new(|| std::time::Duration::ZERO),
    );
    let mut registered = vec![terminal_fixture_payload(
        &file,
        ProducerProgram::UProbe("p11_entry"),
    )];
    let mut hooks: Vec<_> = INSTANCE_PROGRAMS
        .iter()
        .map(|(program, _)| terminal_fixture_payload(&file, ProducerProgram::InstanceHook(program)))
        .collect();
    let mut refused_original = None;
    let mut failures = submit_terminal_ownership(&worker, Arc::new(vec![file]), |family| {
        if family == TerminalProducerFamily::Registered {
            return std::mem::take(&mut registered)
                .into_iter()
                .map(Ok)
                .collect();
        }
        let mut outcomes: Vec<_> = std::mem::take(&mut hooks).into_iter().map(Ok).collect();
        let refused =
            std::mem::replace(&mut outcomes[1], Err(anyhow!("original hook take refused")));
        // Exactly as a failed Aya take: original owner remains in its
        // registry envelope; the worker never acquires that handle.
        refused_original = refused.ok();
        outcomes
    });
    let mut job = OwnedProducerDetach::Pending {
        worker,
        started: std::time::Instant::now(),
        had_work: true,
        progress: cleanup_worker::DetachPollPrinter::new(),
    };
    let mut detached = false;
    let mut out = Vec::new();
    let result = job.drive(&mut failures, &mut detached, &mut 0, || false, &mut out);
    assert!(
        result.is_err(),
        "one failed original hook take must refuse completed cleanup"
    );
    assert!(!detached && refused_original.is_some());
    let text = String::from_utf8(out).unwrap();
    assert!(
        text.contains("cleanup incomplete") && text.contains("1 uncertain"),
        "{text}"
    );
}

#[test]
fn owner_terminal_prior_live_work_requires_the_original_joined_receipt() {
    let file = std::sync::Arc::new(tempfile::tempfile().unwrap());
    let original = std::sync::Arc::downgrade(&file);
    let worker = CleanupWorker::pre_start_with(
        Box::new(move |payload, _| {
            assert!(original.upgrade().unwrap().metadata().is_ok());
            drop(payload.take());
            Ok(())
        }),
        Arc::new(|| std::time::Duration::ZERO),
    );
    let ticket = worker
        .submit_live(
            vec![(
                OwnedLink::Multi(vec![file.try_clone().unwrap().into()]),
                ProducerProgram::UProbe("p11_entry"),
            )],
            Arc::new(vec![file]),
            DetachOrder,
        )
        .unwrap();
    assert!(worker.has_submissions());
    worker.begin_terminal();
    // The terminal batch can be empty while earlier actual live work
    // still belongs to this exact coordinator and receipt.
    worker.submit(Vec::new(), Arc::default(), DetachOrder);
    let mut job = OwnedProducerDetach::Pending {
        worker,
        started: std::time::Instant::now(),
        had_work: true,
        progress: cleanup_worker::DetachPollPrinter::new(),
    };
    let mut detached = false;
    let mut failures = Vec::new();
    let mut wall = 0;
    let mut out = Vec::new();
    job.drive(&mut failures, &mut detached, &mut wall, || false, &mut out)
        .unwrap();
    assert!(detached && matches!(job, OwnedProducerDetach::Complete));
    assert!(
        String::from_utf8(out.clone())
            .unwrap()
            .contains("1/1 links released")
    );
    job.drive(&mut failures, &mut detached, &mut wall, || true, &mut out)
        .unwrap();
    assert_eq!(
        String::from_utf8(out)
            .unwrap()
            .matches("cleanup completed")
            .count(),
        1
    );
    drop(ticket);
}

#[test]
fn selected_cleanup_poll_keeps_blocked_original_worker_until_joined_receipt() {
    let (release, released) = std::sync::mpsc::channel();
    let released = std::sync::Mutex::new(released);
    let (entered, entered_rx) = std::sync::mpsc::channel();
    let worker = CleanupWorker::pre_start_with(
        Box::new(move |payload, _| {
            entered.send(()).unwrap();
            released
                .lock()
                .unwrap()
                .recv_timeout(std::time::Duration::from_secs(5))
                .unwrap();
            drop(payload.take());
            Ok(())
        }),
        Arc::new(|| std::time::Duration::ZERO),
    );
    worker.submit(
        vec![(
            OwnedLink::Multi(Vec::new()),
            ProducerProgram::UProbe("p11_entry"),
        )],
        Arc::default(),
        DetachOrder,
    );
    entered_rx
        .recv_timeout(std::time::Duration::from_secs(5))
        .unwrap();
    let mut job = OwnedProducerDetach::Pending {
        worker,
        started: std::time::Instant::now(),
        had_work: true,
        progress: cleanup_worker::DetachPollPrinter::new(),
    };
    for _ in 0..4 {
        assert!(
            !job.ready_to_finish(),
            "started close cannot grant settlement"
        );
        assert!(matches!(job, OwnedProducerDetach::Pending { .. }));
    }
    release.send(()).unwrap();
    let deadline = std::time::Instant::now() + std::time::Duration::from_secs(5);
    while !job.ready_to_finish() {
        assert!(std::time::Instant::now() < deadline);
        std::thread::yield_now();
    }
    assert!(
        matches!(job, OwnedProducerDetach::Pending { .. }),
        "readiness must not consume job"
    );
    let mut detached = false;
    job.drive(
        &mut Vec::new(),
        &mut detached,
        &mut 0,
        || false,
        &mut std::io::sink(),
    )
    .unwrap();
    assert!(detached && matches!(job, OwnedProducerDetach::Complete));
}

#[test]
fn owned_detach_poll_preserves_original_worker_and_leases() {
    // A poll before begin is refused without consuming: the Session
    // can still begin its owned detach afterwards.
    let mut idle = OwnedProducerDetach::NotStarted;
    let mut failures = Vec::new();
    let mut detached = false;
    let mut wall = 0;
    let error = idle
        .poll_with_progress(
            &mut failures,
            &mut detached,
            &mut wall,
            &mut std::io::sink(),
            true,
        )
        .expect_err("a poll before begin is refused");
    assert_eq!(format!("{error:#}"), "owned producer detach not begun");
    assert!(
        matches!(idle, OwnedProducerDetach::NotStarted),
        "a refused poll keeps NotStarted for the later begin"
    );
    assert!(!detached && failures.is_empty());

    // A real worker with a blocked closer and a real lease file.
    let file = Arc::new(tempfile::tempfile().unwrap());
    let lease = Arc::downgrade(&file);
    let mut source = Some(terminal_fixture_payload(
        &file,
        ProducerProgram::UProbe("p11_entry"),
    ));
    let (release, released) = std::sync::mpsc::channel();
    let released = std::sync::Mutex::new(released);
    let (entered, entered_rx) = std::sync::mpsc::channel();
    let worker = CleanupWorker::pre_start_with(
        Box::new(move |payload, _| {
            entered.send(()).unwrap();
            released
                .lock()
                .unwrap()
                .recv_timeout(std::time::Duration::from_secs(5))
                .unwrap();
            drop(payload.take());
            Ok(())
        }),
        Arc::new(|| std::time::Duration::ZERO),
    );
    worker.submit(
        source.take().into_iter().collect(),
        Arc::new(vec![file]),
        DetachOrder,
    );
    entered_rx
        .recv_timeout(std::time::Duration::from_secs(5))
        .unwrap();
    let mut job = OwnedProducerDetach::Pending {
        worker,
        started: std::time::Instant::now(),
        had_work: true,
        progress: cleanup_worker::DetachPollPrinter::new(),
    };
    let original = match &job {
        OwnedProducerDetach::Pending { worker, .. } => worker.original_thread_id(),
        _ => None,
    };
    assert!(original.is_some(), "the owned worker thread is prestarted");
    assert!(source.is_none());
    for _ in 0..3 {
        let progress = job
            .poll_with_progress(
                &mut failures,
                &mut detached,
                &mut wall,
                &mut std::io::sink(),
                true,
            )
            .unwrap();
        assert!(
            matches!(progress, ProducerDetachProgress::Pending),
            "a blocked close keeps the owned detach pending"
        );
        match &job {
            OwnedProducerDetach::Pending { worker, .. } => assert_eq!(
                worker.original_thread_id(),
                original,
                "a pending poll keeps the SAME worker thread"
            ),
            _ => panic!("a pending poll must not consume the owned job"),
        }
        assert!(!detached && failures.is_empty());
        assert!(
            lease.upgrade().is_some_and(|file| file.metadata().is_ok()),
            "a pending poll keeps the original leases"
        );
    }
    release.send(()).unwrap();
    let deadline = std::time::Instant::now() + std::time::Duration::from_secs(5);
    loop {
        let progress = job
            .poll_with_progress(
                &mut failures,
                &mut detached,
                &mut wall,
                &mut std::io::sink(),
                true,
            )
            .unwrap();
        if matches!(progress, ProducerDetachProgress::Complete) {
            break;
        }
        assert!(
            std::time::Instant::now() < deadline,
            "the released close must settle"
        );
        std::thread::yield_now();
    }
    assert!(detached && failures.is_empty());
    assert!(matches!(job, OwnedProducerDetach::Complete));
    // Completion is idempotent: a settled poll stays settled.
    let progress = job
        .poll_with_progress(
            &mut failures,
            &mut detached,
            &mut wall,
            &mut std::io::sink(),
            true,
        )
        .unwrap();
    assert!(matches!(progress, ProducerDetachProgress::Complete));
    assert!(detached && matches!(job, OwnedProducerDetach::Complete));

    // An unproved job stays unproved and refuses idempotently.
    let mut job = OwnedProducerDetach::Unproved;
    let mut detached = false;
    assert!(
        job.poll_with_progress(
            &mut failures,
            &mut detached,
            &mut wall,
            &mut std::io::sink(),
            true,
        )
        .is_err(),
        "an unproved poll stays a refusal"
    );
    assert!(!detached && matches!(job, OwnedProducerDetach::Unproved));
}

/// A gated detach job over `singles` single links with a scripted
/// worker clock: polls stay Pending until one release per link.
fn gated_detach_job(
    singles: usize,
) -> (
    OwnedProducerDetach,
    Arc<std::sync::Mutex<std::time::Duration>>,
    std::sync::mpsc::Sender<()>,
) {
    let (release, released) = std::sync::mpsc::channel();
    let released = std::sync::Mutex::new(released);
    let now = Arc::new(std::sync::Mutex::new(std::time::Duration::ZERO));
    let worker_now = Arc::clone(&now);
    let worker = CleanupWorker::pre_start_with(
        Box::new(move |payload, _| {
            released
                .lock()
                .unwrap()
                .recv()
                .expect("one release per link");
            drop(payload.take());
            Ok(())
        }),
        Arc::new(move || *worker_now.lock().unwrap()),
    );
    worker.submit(
        (0..singles)
            .map(|_| (OwnedLink::TestSingle, ProducerProgram::UProbe("p11_entry")))
            .collect(),
        Arc::default(),
        DetachOrder,
    );
    let job = OwnedProducerDetach::Pending {
        worker,
        started: std::time::Instant::now(),
        had_work: true,
        progress: cleanup_worker::DetachPollPrinter::new(),
    };
    (job, now, release)
}

#[test]
fn owned_detach_poll_writes_stop_estimate_once_and_progress_on_cadence() {
    let (mut job, now, release) = gated_detach_job(40);
    let mut failures = Vec::new();
    let mut detached = false;
    let mut wall_ms = 0;
    let mut out = Vec::new();
    // The first pending poll prints only the one-shot estimate.
    let progress = job
        .poll_with_progress(&mut failures, &mut detached, &mut wall_ms, &mut out, true)
        .unwrap();
    assert!(
        matches!(progress, ProducerDetachProgress::Pending),
        "a gated close stays pending"
    );
    assert_eq!(
        String::from_utf8(out.clone()).expect("progress lines are UTF-8"),
        format!(
            "p11scope: closing 40 probe links one at a time (no batched uprobe detach on this kernel); up to about {} s, progress follows\n",
            (40 * crate::attach::SINGLE_LINK_CLOSE_MS).div_ceil(1000)
        ),
        "the first pending poll prints only the one-shot estimate"
    );
    // Half a second in: still no progress line.
    *now.lock().unwrap() = std::time::Duration::from_millis(500);
    let progress = job
        .poll_with_progress(&mut failures, &mut detached, &mut wall_ms, &mut out, true)
        .unwrap();
    assert!(
        matches!(progress, ProducerDetachProgress::Pending),
        "a gated close stays pending"
    );
    let text = String::from_utf8(out.clone()).expect("progress lines are UTF-8");
    assert!(
        !text.contains("cleanup "),
        "no progress before the 1 s cadence: {text:?}"
    );
    // Past one second: the progress line follows, the estimate
    // stays one-shot.
    *now.lock().unwrap() = std::time::Duration::from_secs(2);
    let progress = job
        .poll_with_progress(&mut failures, &mut detached, &mut wall_ms, &mut out, true)
        .unwrap();
    assert!(
        matches!(progress, ProducerDetachProgress::Pending),
        "a gated close stays pending"
    );
    let text = String::from_utf8(out.clone()).expect("progress lines are UTF-8");
    assert!(
        text.contains("p11scope: cleanup 0/40 links released, 2 s\n"),
        "progress follows on cadence: {text:?}"
    );
    assert_eq!(
        text.matches("probe links one at a time").count(),
        1,
        "the estimate stays one-shot"
    );
    // Same second: no duplicate progress.
    let progress = job
        .poll_with_progress(&mut failures, &mut detached, &mut wall_ms, &mut out, true)
        .unwrap();
    assert!(
        matches!(progress, ProducerDetachProgress::Pending),
        "a gated close stays pending"
    );
    let text = String::from_utf8(out.clone()).expect("progress lines are UTF-8");
    assert_eq!(
        text.matches("cleanup ").count(),
        1,
        "no duplicate within the cadence"
    );
    // Release every link and drain to completion (bounded).
    for _ in 0..40 {
        release.send(()).unwrap();
    }
    let deadline = std::time::Instant::now() + std::time::Duration::from_secs(5);
    loop {
        let progress = job
            .poll_with_progress(&mut failures, &mut detached, &mut wall_ms, &mut out, true)
            .unwrap();
        if matches!(progress, ProducerDetachProgress::Complete) {
            break;
        }
        assert!(
            std::time::Instant::now() < deadline,
            "the released close must settle"
        );
        std::thread::yield_now();
    }
    assert!(matches!(job, OwnedProducerDetach::Complete));
    let text = String::from_utf8(out.clone()).expect("progress lines are UTF-8");
    assert_eq!(
        text.matches("probe links one at a time").count(),
        1,
        "one estimate per stop"
    );
    assert_eq!(
        text.matches("cleanup ").count(),
        1,
        "the drain prints no further progress at the same clock"
    );
}

#[test]
fn owned_detach_poll_writes_no_estimate_below_two_second_floor() {
    let (mut job, now, release) = gated_detach_job(1);
    let mut failures = Vec::new();
    let mut detached = false;
    let mut wall_ms = 0;
    let mut out = Vec::new();
    // Below the floor and the cadence: silent.
    let progress = job
        .poll_with_progress(&mut failures, &mut detached, &mut wall_ms, &mut out, true)
        .unwrap();
    assert!(
        matches!(progress, ProducerDetachProgress::Pending),
        "a gated close stays pending"
    );
    let text = String::from_utf8(out.clone()).expect("progress lines are UTF-8");
    assert!(text.is_empty(), "a quick stop stays silent: {text:?}");
    // Past one second: progress follows, still no estimate.
    *now.lock().unwrap() = std::time::Duration::from_secs(2);
    let progress = job
        .poll_with_progress(&mut failures, &mut detached, &mut wall_ms, &mut out, true)
        .unwrap();
    assert!(
        matches!(progress, ProducerDetachProgress::Pending),
        "a gated close stays pending"
    );
    let text = String::from_utf8(out.clone()).expect("progress lines are UTF-8");
    assert!(
        text.contains("p11scope: cleanup 0/1 links released, 2 s\n"),
        "progress follows on cadence: {text:?}"
    );
    assert!(
        !text.contains("probe links one at a time"),
        "no estimate below the 2 s floor: {text:?}"
    );
    // Release the link and drain to completion (bounded).
    release.send(()).unwrap();
    let deadline = std::time::Instant::now() + std::time::Duration::from_secs(5);
    loop {
        let progress = job
            .poll_with_progress(&mut failures, &mut detached, &mut wall_ms, &mut out, true)
            .unwrap();
        if matches!(progress, ProducerDetachProgress::Complete) {
            break;
        }
        assert!(
            std::time::Instant::now() < deadline,
            "the released close must settle"
        );
        std::thread::yield_now();
    }
    assert!(matches!(job, OwnedProducerDetach::Complete));
    let text = String::from_utf8(out.clone()).expect("progress lines are UTF-8");
    assert!(
        !text.contains("probe links one at a time"),
        "no estimate below the 2 s floor: {text:?}"
    );
}

/// CLI text: default stderr keeps the final completed line only, so a
/// pending detach poll without the diagnostics switch stays silent
/// even past the estimate floor and the progress cadence.
#[test]
fn owned_detach_poll_stays_silent_without_progress_switch() {
    let (mut job, now, release) = gated_detach_job(40);
    let mut failures = Vec::new();
    let mut detached = false;
    let mut wall_ms = 0;
    let mut out = Vec::new();
    for now_ms in [0, 500, 2_000] {
        *now.lock().unwrap() = std::time::Duration::from_millis(now_ms);
        let progress = job
            .poll_with_progress(&mut failures, &mut detached, &mut wall_ms, &mut out, false)
            .unwrap();
        assert!(
            matches!(progress, ProducerDetachProgress::Pending),
            "a gated close stays pending at {now_ms} ms"
        );
    }
    let text = String::from_utf8(out.clone()).expect("progress lines are UTF-8");
    assert!(
        text.is_empty(),
        "no estimate or progress without the switch: {text:?}"
    );
    for _ in 0..40 {
        release.send(()).unwrap();
    }
    let deadline = std::time::Instant::now() + std::time::Duration::from_secs(5);
    loop {
        let progress = job
            .poll_with_progress(&mut failures, &mut detached, &mut wall_ms, &mut out, false)
            .unwrap();
        if matches!(progress, ProducerDetachProgress::Complete) {
            break;
        }
        assert!(
            std::time::Instant::now() < deadline,
            "the released close must settle"
        );
        std::thread::yield_now();
    }
    assert!(matches!(job, OwnedProducerDetach::Complete));
    let text = String::from_utf8(out).expect("progress lines are UTF-8");
    assert!(
        text.is_empty(),
        "settling a polled detach prints nothing by default: {text:?}"
    );
}

#[test]
fn owner_terminal_interrupted_job_cannot_turn_empty_into_success() {
    let (release, released) = std::sync::mpsc::channel();
    let released = std::sync::Mutex::new(released);
    let (entered, entered_rx) = std::sync::mpsc::channel();
    let (done, done_rx) = std::sync::mpsc::channel();
    let worker = CleanupWorker::pre_start_with_spawn(
        Box::new(move |payload, _| {
            entered.send(()).unwrap();
            let _ = released
                .lock()
                .unwrap()
                .recv_timeout(std::time::Duration::from_secs(5));
            drop(payload.take());
            Ok(())
        }),
        Arc::new(|| std::time::Duration::ZERO),
        |task| {
            Ok(std::thread::spawn(move || {
                task();
                let _ = done.send(());
            }))
        },
    );
    worker.submit(
        vec![(
            OwnedLink::Multi(vec![tempfile::tempfile().unwrap().into()]),
            ProducerProgram::UProbe("p11_return"),
        )],
        Arc::default(),
        DetachOrder,
    );
    entered_rx
        .recv_timeout(std::time::Duration::from_secs(2))
        .unwrap();
    let progress = worker.progress();
    assert_eq!(
        (progress.attempted, progress.released, progress.remaining),
        (1, 0, 0)
    );
    let mut job = OwnedProducerDetach::Pending {
        worker,
        started: std::time::Instant::now(),
        had_work: true,
        progress: cleanup_worker::DetachPollPrinter::new(),
    };
    let mut detached = false;
    let mut failures = Vec::new();
    let mut wall = 0;
    let result = job.drive(
        &mut failures,
        &mut detached,
        &mut wall,
        || true,
        &mut Vec::new(),
    );
    // Drain every actual test-owned close/coordinator before asserting.
    release.send(()).unwrap();
    done_rx
        .recv_timeout(std::time::Duration::from_secs(2))
        .unwrap();
    assert!(result.unwrap_err().is::<CleanupInterrupted>());
    assert!(!detached && matches!(job, OwnedProducerDetach::Unproved));
    assert!(
        job.drive(
            &mut failures,
            &mut detached,
            &mut wall,
            || false,
            &mut Vec::new()
        )
        .is_err()
    );
    assert!(!detached);
    assert!(
        !job.ready_to_finish(),
        "abandoned cleanup cannot become retry permission"
    );
}

#[test]
fn owner_terminal_partial_transfer_and_close_failure_stay_unproved() {
    for mode in 0..3 {
        let worker = CleanupWorker::pre_start_with(
            Box::new(move |payload, _| {
                drop(payload.take());
                match mode {
                    0 => Ok(()),
                    1 => Err("injected close failure".into()),
                    _ => panic!("injected close panic"),
                }
            }),
            Arc::new(|| std::time::Duration::ZERO),
        );
        let mut failures = Vec::new();
        if mode == 0 {
            worker.note_transfer_failed(1);
            failures.push("original Aya registry transfer refused".into());
        }
        worker.submit(
            vec![(
                OwnedLink::Multi(Vec::new()),
                ProducerProgram::UProbe("p11_entry"),
            )],
            Arc::default(),
            DetachOrder,
        );
        let mut job = OwnedProducerDetach::Pending {
            worker,
            started: std::time::Instant::now(),
            had_work: true,
            progress: cleanup_worker::DetachPollPrinter::new(),
        };
        let mut detached = false;
        let mut wall = 0;
        assert!(
            job.drive(
                &mut failures,
                &mut detached,
                &mut wall,
                || false,
                &mut Vec::new()
            )
            .is_err()
        );
        assert!(!detached && !failures.is_empty());
        assert!(
            job.drive(
                &mut failures,
                &mut detached,
                &mut wall,
                || false,
                &mut Vec::new()
            )
            .is_err()
        );
        assert!(!detached);
    }
}

#[test]
fn failed_then_empty_detach_stays_uncertain_and_refuses_new_links() {
    let failures = vec!["detach failed".into()];
    let mut detached = false;
    assert!(
        finish_producer_detach(&mut detached, &failures, Err(anyhow!("detach failed"))).is_err()
    );
    assert!(!detached);
    assert!(finish_producer_detach(&mut detached, &failures, Ok(())).is_err());
    assert!(!detached);
    assert_eq!(
        events::poll_quantum(detached),
        Some(events::LIVE_POLL_QUANTUM)
    );
    let mut clean = false;
    finish_producer_detach(&mut clean, &[], Ok(())).unwrap();
    assert_eq!(
        events::poll_quantum(clean),
        Some(events::TERMINAL_DRAIN_BOUND)
    );
    assert!(attachment_admission(&failures, true).is_err());
    attachment_admission(&failures, false).unwrap();
}

#[test]
fn quarantine_admits_slots_outside_the_failed_index() {
    // Ruling JK-22a: one detach failure quarantines only its own slot.
    let quarantine: std::collections::BTreeSet<DetachQuarantine> =
        [DetachQuarantine::Slot(7)].into_iter().collect();
    let reasons: std::collections::BTreeMap<DetachQuarantine, String> = [(
        DetachQuarantine::Slot(7),
        "detaching p11_return: link not found".to_string(),
    )]
    .into_iter()
    .collect();
    // The failed index itself stays refused, with its reason.
    let refused =
        attachment_admission_for(&quarantine, &reasons, &ProposedAttachment::Slots(vec![7]))
            .unwrap_err()
            .to_string();
    assert!(refused.contains("slot 7"), "{refused}");
    assert!(refused.contains("detaching p11_return"), "{refused}");
    // Unrelated targets admit.
    attachment_admission_for(
        &quarantine,
        &reasons,
        &ProposedAttachment::Slots(vec![8, 9]),
    )
    .expect("unrelated slots admit");
    attachment_admission_for(&quarantine, &reasons, &ProposedAttachment::None)
        .expect("an empty proposal admits");
}

#[test]
fn quarantine_admits_dynamic_hooks_outside_the_failed_identity() {
    let failed = DetachQuarantine::Dynamic {
        context: 1,
        object: PinnedObjectId(3),
        file_offset: 0x1000,
        cookie: 0x5555,
    };
    let quarantine: std::collections::BTreeSet<DetachQuarantine> =
        [failed.clone()].into_iter().collect();
    let reasons: std::collections::BTreeMap<DetachQuarantine, String> = [(
        failed,
        "detaching dl_debug_state: link not found".to_string(),
    )]
    .into_iter()
    .collect();
    let same = ProposedAttachment::Dynamic {
        context: 1,
        object: PinnedObjectId(3),
        file_offset: 0x1000,
        cookie: 0x5555,
    };
    let refused = attachment_admission_for(&quarantine, &reasons, &same)
        .unwrap_err()
        .to_string();
    assert!(refused.contains("quarantined"), "{refused}");
    assert!(refused.contains("detaching dl_debug_state"), "{refused}");
    // A different cookie is a different hook: it admits, as do slots
    // and diagnostic probes, which share no bookkeeping with it.
    let other_cookie = ProposedAttachment::Dynamic {
        context: 1,
        object: PinnedObjectId(3),
        file_offset: 0x1000,
        cookie: 0x5556,
    };
    attachment_admission_for(&quarantine, &reasons, &other_cookie)
        .expect("an unrelated hook admits");
    attachment_admission_for(&quarantine, &reasons, &ProposedAttachment::Slots(vec![7]))
        .expect("slots admit beside a dynamic quarantine");
    attachment_admission_for(&quarantine, &reasons, &ProposedAttachment::Diagnostic)
        .expect("a diagnostic probe admits beside a dynamic quarantine");
}
