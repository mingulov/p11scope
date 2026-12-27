
#[test]
fn hold_joint_lane_for_exit_keeps_the_insert_delta_after_interrupted_finish() {
    // An interrupted Finish: the machine polled the insert counter
    // (baseline advanced, delta undisclosed) and yielded before the
    // mismatch read; the terminal hold's tuple read sees unchanged
    // totals. The held summary must carry the insert delta, not drop
    // it, and one named gap must cover both counters.
    let mut coordinator = coordinator();
    let mut lane = joint_lane(WindDownIo::completing(), false);
    lane.install_test_io(Box::new(HoldStashStub {
        insert: std::collections::VecDeque::from([3]),
        tuple: std::collections::VecDeque::from([(3, 1)]),
        ..Default::default()
    }));
    assert_eq!(
        lane.poll_length_stash_insert_loss(),
        Some(3),
        "the interrupted insert poll reads the rise"
    );
    let mut display = None;
    let mut warn = WarnSink {
        display: &mut display,
    };
    let (_, summary) = ClassicDriver::hold_joint_lane_for_exit(
        lane,
        &mut coordinator,
        "test hold",
        "joint work abandoned for exit",
        &mut warn,
        None,
    );
    assert_eq!(
        (
            summary.length_insert_failures,
            summary.length_stash_mismatches
        ),
        (3, 1),
        "the held summary keeps the undisclosed insert delta"
    );
    let staged: Vec<_> = coordinator
        .registry()
        .staged_scope_gaps_for_test()
        .into_iter()
        .filter(|(subject, _)| subject == "key sizes lost some lengths")
        .collect();
    let published = coordinator
        .registry()
        .gaps()
        .iter()
        .filter(|gap| gap.subject == "key sizes lost some lengths")
        .count();
    assert_eq!(
        staged.len() + published,
        1,
        "one named gap covers both counters"
    );
}

#[test]
fn hold_joint_lane_for_exit_recovers_after_failed_mismatch_read() {
    // A failed mismatch read latches unknown; the terminal hold's
    // tuple read recovers the mismatch counter while the insert
    // delta is still undisclosed. The held summary must carry both
    // counters, with one named gap plus one unknown gap.
    let mut coordinator = coordinator();
    let mut lane = joint_lane(WindDownIo::completing(), false);
    lane.install_test_io(Box::new(HoldStashStub {
        insert: std::collections::VecDeque::from([3]),
        mismatch_fail: std::collections::VecDeque::from([true]),
        tuple: std::collections::VecDeque::from([(3, 1)]),
        ..Default::default()
    }));
    assert_eq!(
        lane.poll_length_stash_insert_loss(),
        Some(3),
        "the interrupted insert poll reads the rise"
    );
    assert_eq!(
        lane.poll_length_stash_mismatch_loss(),
        None,
        "the posed mismatch read fails"
    );
    let mut display = None;
    let mut warn = WarnSink {
        display: &mut display,
    };
    let (_, summary) = ClassicDriver::hold_joint_lane_for_exit(
        lane,
        &mut coordinator,
        "test hold",
        "joint work abandoned for exit",
        &mut warn,
        None,
    );
    assert_eq!(
        (
            summary.length_insert_failures,
            summary.length_stash_mismatches
        ),
        (3, 1),
        "the held summary keeps the insert delta across the failure"
    );
    let staged = coordinator.registry().staged_scope_gaps_for_test();
    let named_staged = staged
        .iter()
        .filter(|(subject, _)| subject == "key sizes lost some lengths")
        .count();
    let unknown_staged = staged
        .iter()
        .filter(|(subject, _)| subject == "key sizes loss unknown")
        .count();
    let named_published = coordinator
        .registry()
        .gaps()
        .iter()
        .filter(|gap| gap.subject == "key sizes lost some lengths")
        .count();
    let unknown_published = coordinator
        .registry()
        .gaps()
        .iter()
        .filter(|gap| gap.subject == "key sizes loss unknown")
        .count();
    assert_eq!(
        (
            named_staged + named_published,
            unknown_staged + unknown_published
        ),
        (1, 1),
        "one named gap plus one unknown gap"
    );
}

#[test]
fn dropped_winding_lane_retains_the_decoder_total_for_the_tail() {
    // A promotion lane still winding down at driver drop is held
    // for exit with its live drain intact but unreachable: the
    // drop snapshots the posed total first, ahead of the tails.
    let mut coordinator = coordinator();
    let headless = headless_display();
    {
        let mut driver = driver_with_display(&mut coordinator, headless.display);
        let mut lane = joint_lane(WindDownIo::completing(), false);
        lane.set_scripted_decoder_malformed_for_test(Some(5));
        driver.selected_mut().retire(RetiringDomain::winding(LaneSeat::new(Some(lane)), true));
    }
    assert_eq!(
        coordinator.joint_decoder_diagnosis(),
        Some(5),
        "the drop retains the winding lane's posed total"
    );
}

#[test]
fn resolve_joint_decoder_malformed_prefers_live_then_retained() {
    // The tails read the seated lane's live drain while it
    // answers, else the last release snapshot, else unknown.
    let mut coordinator = coordinator();
    let mut live = joint_lane(WindDownIo::completing(), false);
    live.set_scripted_decoder_malformed_for_test(Some(7));
    coordinator.note_joint_decoder_malformed(Some(3));
    assert_eq!(
        resolve_joint_decoder_malformed(Some(&live), &coordinator),
        Some(7),
        "the live drain wins over a retained snapshot"
    );
    let quiet = joint_lane(WindDownIo::completing(), false);
    assert_eq!(
        resolve_joint_decoder_malformed(Some(&quiet), &coordinator),
        Some(3),
        "a drain-less seated lane falls back to the snapshot"
    );
    assert_eq!(
        resolve_joint_decoder_malformed(None, &coordinator),
        Some(3),
        "a released lane falls back to the snapshot"
    );
    coordinator.note_joint_decoder_malformed(None);
    assert_eq!(
        resolve_joint_decoder_malformed(None, &coordinator),
        None,
        "no lane and no snapshot reads unknown"
    );
}

#[test]
fn joint_poll_commit_legacy_lane_keeps_sync_commit() {
    // Lock-in: a legacy lane's poll_commit is today's sync commit
    // plus Published, with no Joint flag, begin or poll.
    let mut coordinator = coordinator();
    let headless = headless_display();
    let mut driver = driver_with_display(&mut coordinator, headless.display);
    driver.seat_mut().install(wind_down_lane(WindDownIo::completing()));
    let outcome = driver.poll_commit(true);
    assert!(
        matches!(
            outcome,
            Ok(crate::inventory_capture::PassCommitProgress::Published)
        ),
        "a legacy commit publishes at once"
    );
    assert_eq!(driver.spies().commit_calls, 1, "one sync commit runs");
    assert!(
        !driver.seat().commit_pending(),
        "a legacy commit pends nothing"
    );
    assert_eq!(
        driver
            .seat()
            .lane()
            .expect("lane stays seated")
            .joint_commit_begin_calls_for_test(),
        0,
        "a legacy commit never begins"
    );
    assert_eq!(driver.spies().joint_commit_polls, 0, "a legacy commit never polls");
}

#[test]
fn classic_driver_forwards_acquisition_handle_to_coordinator_commit() {
    // The production driver hands the loop's acquisition handle
    // to the coordinator commit entry unchanged: `Some` forwards
    // its domain, `None` stays explicitly handle-less.
    use crate::discovery::engine::inventory::image_guard::ScriptedAcquisition;
    let mut coordinator = coordinator();
    let headless = headless_display();
    let mut driver = driver_with_display(&mut coordinator, headless.display);
    let domain = crate::attach::capture::NativeDomainId::mint();
    let mut acquisition = ScriptedAcquisition::new(domain);
    let _ = take_last_commit_acquisition_for_test();
    let outcome = driver.poll_commit_with_acquisition(true, Some(&mut acquisition));
    assert!(
        matches!(
            outcome,
            Ok(crate::inventory_capture::PassCommitProgress::Published)
        ),
        "the handled poll publishes"
    );
    assert_eq!(
        take_last_commit_acquisition_for_test(),
        Some(Some(domain)),
        "the coordinator commit saw the forwarded handle"
    );
    let outcome = driver.poll_commit_with_acquisition(false, None);
    assert!(
        matches!(
            outcome,
            Ok(crate::inventory_capture::PassCommitProgress::Published)
        ),
        "the handle-less poll publishes"
    );
    assert_eq!(
        take_last_commit_acquisition_for_test(),
        Some(None),
        "the coordinator commit saw no handle"
    );
}

#[test]
fn joint_poll_commit_pending_repolls_without_rebeginning() {
    // Begin-once lock-in (the E1 rewrites kept the fail-the-call
    // parts superseded but must keep this): a commit still Pending
    // is re-polled without a new begin. Only the first call
    // carries engine_changed; every call polls.
    use crate::discovery::engine::inventory_coordinator::BatchReceipt;
    let mut coordinator = coordinator();
    let headless = headless_display();
    let mut driver = driver_with_display(&mut coordinator, headless.display);
    let mut lane = joint_lane(WindDownIo::completing(), false);
    lane.set_scripted_joint_begin_for_test(Some(Ok(())));
    lane.set_scripted_commit_poll_queue_for_test(vec![
        Ok(JointCommitProgress::Pending),
        Ok(JointCommitProgress::Pending),
        Ok(JointCommitProgress::Published(BatchReceipt {
            engine_facts: 0,
            engine_published: 0,
            registry_facts: 0,
            registry_published: 0,
            registry_applied: 0,
        })),
    ]);
    driver.seat_mut().install(lane);
    // The first call carries the engine change, begins once, and
    // polls Pending; the commit pends across the call.
    let first = driver.poll_commit(true);
    assert!(
        matches!(
            first,
            Ok(crate::inventory_capture::PassCommitProgress::Pending)
        ),
        "a pending poll stays pending"
    );
    assert!(
        driver.seat().commit_pending(),
        "a begun commit pends across hooks"
    );
    assert_eq!(
        driver
            .seat()
            .lane()
            .expect("lane stays seated")
            .joint_commit_begin_calls_for_test(),
        1,
        "begin runs once per publication"
    );
    assert_eq!(driver.spies().joint_commit_polls, 1, "the first call polls once");
    // Retries pass false and resume polling without re-beginning.
    let second = driver.poll_commit(false);
    assert!(
        matches!(
            second,
            Ok(crate::inventory_capture::PassCommitProgress::Pending)
        ),
        "the resumed poll still pends"
    );
    assert!(
        driver.seat().commit_pending(),
        "the commit still pends between calls"
    );
    assert_eq!(
        driver
            .seat()
            .lane()
            .expect("lane stays seated")
            .joint_commit_begin_calls_for_test(),
        1,
        "retries never re-begin"
    );
    assert_eq!(driver.spies().joint_commit_polls, 2, "every call polls");
    let third = driver.poll_commit(false);
    assert!(
        matches!(
            third,
            Ok(crate::inventory_capture::PassCommitProgress::Published)
        ),
        "the final poll publishes"
    );
    assert!(
        !driver.seat().commit_pending(),
        "a published commit pends nothing"
    );
    assert_eq!(
        driver
            .seat()
            .lane()
            .expect("lane stays seated")
            .joint_commit_begin_calls_for_test(),
        1,
        "one publication begins exactly once"
    );
    assert_eq!(driver.spies().joint_commit_polls, 3, "all three calls polled");
    assert_eq!(driver.spies().commit_calls, 0, "no legacy commit on the Joint path");
    assert!(
        gaps(&mut driver)
            .iter()
            .all(|gap| gap.0 != "semantic lane stopped"),
        "a healthy commit discloses no lane stop"
    );
}

#[test]
fn joint_service_runs_during_slow_scan_and_staged_retry() {
    use std::cell::Cell;
    use std::rc::Rc;
    let mut coordinator = coordinator();
    let headless = headless_display();
    let mut driver = driver_with_display(&mut coordinator, headless.display);
    // A Joint lane with a freshly staged quantum: the legacy path
    // would hold hooks behind the staged gate and retry the commit
    // at the 1 s staleness deadline; the Joint path services every
    // hook instead, without waiting out the staged age.
    let ticks = Rc::new(Cell::new(0));
    let mut io = WindDownIo::completing();
    io.ticks = Rc::clone(&ticks);
    let mut lane = joint_lane(io, false);
    lane.note_semantic_staged();
    driver.seat_mut().install(lane);
    driver.seat_mut().set_staged(true);
    // Thirty hooks is about 300 ms at the 10 ms service cadence:
    // the same hook body the loop runs while a collection blocks.
    for _ in 0..30 {
        driver.on_tick();
    }
    let lane = driver.seat().lane().expect("lane stays seated");
    assert_eq!(
        lane.joint_service_calls_for_test(),
        30,
        "every hook services the Joint lane (contract: at least 20)"
    );
    assert_eq!(
        driver.spies().commit_calls, 0,
        "no staged-commit retry on the Joint path"
    );
    assert_eq!(ticks.get(), 0, "no legacy lane tick on the Joint path");
    assert!(
        driver.seat().staged(),
        "Joint service leaves the staged flag alone"
    );
    assert!(
        lane.staged_semantic_age()
            .is_some_and(|age| age < STAGED_SEMANTIC_MAX_AGE),
        "the staged age stays under 1 s: never waited out"
    );
}

/// Identity output must never wait on a lock a detached worker may hold.
///
/// A system-collection worker wedged in session creation holds
/// `IdentityShared` across the blocking creation, and abandonment detaches
/// it without releasing the mutex. These twins hold that same lock on a
/// holder thread (modelling the detached worker, whose hold is the locked
/// region of `take_session_for_pass`), stop the run before any collection,
/// and demand that classic and dashboard output still return with the named
/// gap instead of hanging behind the held lock.
///
/// Runs a full system inventory with the identity state optionally held, on
/// an owned thread bounded by timeouts: whether the run finished before the
/// release, its exit result, and its rendered report bytes. The release is
/// the positive control (the hang is the output lock, not the fixture).
fn run_inventory_with_identity_state(
    dashboard: bool,
    hold: bool,
) -> (bool, anyhow::Result<i32>, Vec<u8>) {
    use std::os::fd::FromRawFd as _;
    use std::sync::{
        Arc,
        atomic::{AtomicBool, Ordering},
        mpsc,
    };
    let shared = Arc::new(std::sync::Mutex::new(
        crate::inspect_system::IdentityRunShared::new(
            crate::cli::IdentityBackendSelection::Auto,
            Box::new(crate::inspect_system::LiveIdentityChecks),
        ),
    ));
    let held = Arc::new(AtomicBool::new(false));
    let holder = hold.then(|| {
        let (release_tx, release_rx) = mpsc::channel::<()>();
        let handle = std::thread::spawn({
            let shared = Arc::clone(&shared);
            let held = Arc::clone(&held);
            move || {
                let _guard = shared.lock().unwrap();
                held.store(true, Ordering::SeqCst);
                let _ = release_rx.recv();
            }
        });
        (handle, release_tx)
    });
    if hold {
        for _ in 0..500 {
            if held.load(Ordering::SeqCst) {
                break;
            }
            std::thread::sleep(std::time::Duration::from_millis(10));
        }
        assert!(
            held.load(Ordering::SeqCst),
            "the holder takes the lock immediately"
        );
    }
    let (done_tx, done_rx) = mpsc::channel();
    let worker = std::thread::spawn({
        let shared = Arc::clone(&shared);
        move || {
            let dir = private_tempdir();
            let report = dir.path().join("report.json");
            let mut stdout = Vec::new();
            // The dashboard twin needs a terminal to take over; drain the
            // master so display writes never block the run instead.
            let mut pty_master = -1;
            let mut pty_slave = -1;
            if dashboard {
                assert_eq!(
                    unsafe {
                        libc::openpty(
                            &mut pty_master,
                            &mut pty_slave,
                            std::ptr::null_mut(),
                            std::ptr::null(),
                            std::ptr::null(),
                        )
                    },
                    0
                );
                let drain = unsafe { std::fs::File::from_raw_fd(pty_master) };
                std::thread::spawn(move || {
                    use std::io::Read as _;
                    let mut drain = drain;
                    let mut sink = [0u8; 8192];
                    loop {
                        match drain.read(&mut sink) {
                            Ok(0) | Err(_) => break,
                            Ok(_) => {}
                        }
                    }
                });
            }
            let _pty_slave =
                (pty_slave >= 0).then(|| unsafe { std::fs::File::from_raw_fd(pty_slave) });
            let io = if dashboard {
                crate::inventory_dashboard::DashboardIo {
                    output: pty_slave,
                    input: None,
                    account: None,
                    stderr_fd: 2,
                    stderr: crate::inventory_dashboard::StderrRoute::Leave,
                }
            } else {
                crate::inventory_dashboard::DashboardIo::stdio()
            };
            let result = run_with_terminal_budget(
                InspectScope::System,
                &[],
                &[],
                &[],
                &[],
                &HookRegistry::builtin(),
                true,
                Some(1),
                None,
                inventory_endpoint_budget(None).unwrap(),
                None,
                Some(&report),
                dashboard,
                None,
                None,
                None,
                None,
                CaptureMode::Scan,
                crate::attach::BackendSelection::Singles,
                None,
                false,
                &|| true,
                &|| false,
                dashboard,
                &mut WriterStdout(&mut stdout),
                &io,
                DiagnosticRequest::disabled(),
                None,
                &|| Ok(crate::attach::MultiCapableHost::for_test()),
                None,
                None,
                false,
                false,
                false,
                Some(shared),
            );
            let bytes = std::fs::read(&report).unwrap_or_default();
            let _ = done_tx.send((result, bytes));
        }
    });
    let first = done_rx.recv_timeout(std::time::Duration::from_secs(30));
    let in_time = first.is_ok();
    if let Some((holder, release_tx)) = holder {
        drop(release_tx);
        holder.join().expect("the holder joins after the release");
    }
    let outcome = first
        .ok()
        .or_else(|| {
            done_rx
                .recv_timeout(std::time::Duration::from_secs(60))
                .ok()
        })
        .expect("releasing the held state must free the run");
    worker
        .join()
        .expect("the run thread joins after the release");
    (in_time, outcome.0, outcome.1)
}

fn assert_identity_output_survives_held_identity_state(dashboard: bool) {
    let (in_time, result, bytes) = run_inventory_with_identity_state(dashboard, true);
    assert!(
        in_time,
        "output must return while the identity state is still held"
    );
    let code = result.expect("the run succeeds with gaps");
    assert_eq!(code, 0);
    let document: serde_json::Value = serde_json::from_slice(&bytes).expect("a rendered report");
    let gaps = document["gaps"].as_array().cloned().unwrap_or_default();
    assert!(
        gaps.iter().any(|gap| gap["subject"]
            == crate::inspect_system::IDENTITY_SUMMARY_UNAVAILABLE_SUBJECT
            && gap["reason"] == crate::inspect_system::identity_summary_unavailable_reason()),
        "the identity gap discloses the omitted summary: {gaps:?}"
    );
}

fn assert_identity_output_keeps_free_identity_state(dashboard: bool) {
    let (in_time, result, bytes) = run_inventory_with_identity_state(dashboard, false);
    assert!(in_time, "the healthy run finishes");
    let code = result.expect("the run succeeds");
    assert_eq!(code, 0);
    let document: serde_json::Value = serde_json::from_slice(&bytes).expect("a rendered report");
    assert_eq!(
        document["observation"]["identity"]["backend"], "userspace",
        "the free state's summary renders"
    );
    let gaps = document["gaps"].as_array().cloned().unwrap_or_default();
    assert!(
        gaps.iter().all(
            |gap| gap["subject"] != crate::inspect_system::IDENTITY_SUMMARY_UNAVAILABLE_SUBJECT
        ),
        "no spurious unavailable gap on a healthy run: {gaps:?}"
    );
}

#[test]
fn classic_output_returns_while_identity_state_is_held() {
    assert_identity_output_survives_held_identity_state(false);
}

#[test]
fn dashboard_output_returns_while_identity_state_is_held() {
    assert_identity_output_survives_held_identity_state(true);
}

#[test]
fn classic_output_keeps_free_identity_state() {
    assert_identity_output_keeps_free_identity_state(false);
}

#[test]
fn dashboard_output_keeps_free_identity_state() {
    assert_identity_output_keeps_free_identity_state(true);
}

#[test]
fn a_failed_insert_read_latches_the_unknown_length_loss() {
    let mut lane = joint_lane(WindDownIo::completing(), false);
    lane.install_test_io(Box::new(HoldStashStub {
        insert: std::collections::VecDeque::from([3]),
        insert_fail: std::collections::VecDeque::from([true]),
        ..Default::default()
    }));
    assert_eq!(lane.poll_length_stash_insert_loss(), None);
    assert!(lane.take_length_loss_unknown(), "the failure is kept");
    assert_eq!(
        lane.poll_length_stash_insert_loss(),
        Some(3),
        "the next good read tells the whole rise"
    );
}
