
/// A requested timeout kill of a live child is a normal end: the
/// settlement marks it so the run exits 0, while the child's own
/// signal status stays exact for the death note. A child that
/// already exited keeps its own status unmarked.
#[test]
fn requested_timeout_kill_marks_a_live_child_reaped_by_signal() {
    let signals = SignalState::new();
    // Live sleeper, timeout expiry with the kill requested: marked.
    let mut child = spawn("/bin/sleep", &["10"]);
    child.release().unwrap();
    assert!(child.still_running());
    let mut retained = Some(child);
    let mut pending = None;
    let mut exit_code = None;
    let mut requested_kill = false;
    let mut still_running = false;
    settle_owned_child(
        &mut retained,
        CaptureEnd::DurationExpired,
        true,
        true,
        &signals,
        &mut pending,
        &mut exit_code,
        &mut requested_kill,
        &mut still_running,
    )
    .unwrap();
    assert_eq!(exit_code, Some(128 + libc::SIGTERM));
    assert!(!still_running);
    assert!(
        requested_kill,
        "a requested kill of a live child must be marked"
    );
    // Exited child, same end: its own status, unmarked.
    let mut child = spawn("/bin/true", &[]);
    child.release().unwrap();
    wait_until(
        || !child.still_running(),
        "target fixture never reached its exit state",
    );
    let mut retained = Some(child);
    let mut pending = None;
    let mut exit_code = None;
    let mut requested_kill = false;
    let mut still_running = false;
    settle_owned_child(
        &mut retained,
        CaptureEnd::DurationExpired,
        true,
        true,
        &signals,
        &mut pending,
        &mut exit_code,
        &mut requested_kill,
        &mut still_running,
    )
    .unwrap();
    assert_eq!(exit_code, Some(0));
    assert!(!still_running);
    assert!(
        !requested_kill,
        "a child that exited on its own keeps its status unmarked"
    );
}

/// A child that answers the timeout SIGTERM by voluntarily exiting
/// with a high status keeps its own status unmarked: only a death
/// by the observer's signal is a requested kill, never a voluntary
/// exit, however high its code.
#[test]
fn requested_timeout_kill_must_not_claim_a_voluntary_high_exit() {
    let signals = SignalState::new();
    let mut child = spawn("/bin/sh", &["-c", "trap 'exit 200' TERM; sleep 10"]);
    child.release().unwrap();
    // Let the shell install its TERM trap and start sleeping, so the
    // timeout SIGTERM below answers with a voluntary exit, not a race
    // against startup.
    std::thread::sleep(Duration::from_millis(500));
    assert!(child.still_running());
    let mut retained = Some(child);
    let mut pending = None;
    let mut exit_code = None;
    let mut requested_kill = false;
    let mut still_running = false;
    settle_owned_child(
        &mut retained,
        CaptureEnd::DurationExpired,
        true,
        true,
        &signals,
        &mut pending,
        &mut exit_code,
        &mut requested_kill,
        &mut still_running,
    )
    .unwrap();
    assert_eq!(exit_code, Some(200));
    assert!(!still_running);
    assert!(
        !requested_kill,
        "a voluntary exit keeps its status unmarked even above 128"
    );
}

/// A child killed from outside the observer keeps its real signal
/// status unmarked: an external SIGKILL stays exit 137 and an
/// external SIGTERM stays exit 143, neither claimed as a requested
/// timeout kill. The initial probe reaps both before the observer
/// sends any signal of its own.
#[test]
fn requested_timeout_kill_must_not_claim_an_externally_killed_child() {
    for (signal, want) in [
        (libc::SIGKILL, 128 + libc::SIGKILL),
        (libc::SIGTERM, 128 + libc::SIGTERM),
    ] {
        let signals = SignalState::new();
        let mut child = spawn("/bin/sleep", &["10"]);
        let pid = child.pid();
        child.release().unwrap();
        assert!(child.still_running());
        // SAFETY: signals the exact owned child only, from outside
        // the observer's own settlement path; the pid cannot be
        // reused while the child is unreaped.
        assert_eq!(unsafe { libc::kill(pid as libc::pid_t, signal) }, 0);
        wait_until(
            || !child.still_running(),
            "externally killed fixture never reported dead",
        );
        let mut retained = Some(child);
        let mut pending = None;
        let mut exit_code = None;
        let mut requested_kill = false;
        let mut still_running = false;
        settle_owned_child(
            &mut retained,
            CaptureEnd::DurationExpired,
            true,
            true,
            &signals,
            &mut pending,
            &mut exit_code,
            &mut requested_kill,
            &mut still_running,
        )
        .unwrap();
        assert_eq!(exit_code, Some(want));
        assert!(!still_running);
        assert!(
            !requested_kill,
            "an external signal death keeps its status unmarked"
        );
    }
}

/// The run's process exit code: a requested timeout kill and a
/// handed-back child are observer success; otherwise the child's
/// own status, as a shell would report it.
#[test]
fn run_exit_code_maps_requested_kills_and_handoffs_to_success() {
    let outcome = |child_exit_code: Option<i32>, requested_timeout_kill: bool| OwnedRunOutcome {
        child_exit_code,
        requested_timeout_kill,
        child_still_running: child_exit_code.is_none(),
        child_pid: 4242,
        error_handoff: false,
        evidence: render::tests::evidence(),
    };
    assert_eq!(
        outcome(Some(128 + libc::SIGTERM), true).exit_code(),
        0,
        "a requested timeout kill is a normal end"
    );
    assert_eq!(
        outcome(None, false).exit_code(),
        0,
        "a handed-back child stays success"
    );
    assert_eq!(outcome(Some(0), false).exit_code(), 0);
    assert_eq!(outcome(Some(1), false).exit_code(), 1);
    assert_eq!(
        outcome(Some(128 + libc::SIGTERM), false).exit_code(),
        128 + libc::SIGTERM,
        "an unrequested signal death keeps the child's status"
    );
}

#[test]
fn run_tree_kind_word_names_common_denials() {
    use std::io::ErrorKind;
    for (kind, word) in [
        (ErrorKind::PermissionDenied, "permission denied"),
        (ErrorKind::NotFound, "not found"),
        (ErrorKind::ReadOnlyFilesystem, "read-only filesystem"),
        (ErrorKind::AlreadyExists, "already exists"),
    ] {
        assert_eq!(super::io_kind_word(kind), word, "{kind:?}");
    }
    assert_eq!(super::io_kind_word(ErrorKind::TimedOut), "I/O error");
}

#[test]
fn run_tree_gap_reason_words_io_failures() {
    let denied = anyhow::anyhow!(std::io::Error::new(
        std::io::ErrorKind::PermissionDenied,
        "mkdir"
    ));
    assert_eq!(
        super::run_tree_gap_reason("the run cgroup could not be created", &denied),
        "the run cgroup could not be created (permission denied); \
             only the started command is observed"
    );
    let verify = anyhow::anyhow!("process 4242 did not land in its cgroup");
    assert_eq!(
        super::run_tree_gap_reason(
            "the started command could not be placed in the run cgroup",
            &verify
        ),
        "the started command could not be placed in the run cgroup; \
             only the started command is observed"
    );
}

#[test]
fn run_tree_unretained_child_degrades_only_cgroup_scope() {
    let cgroup = crate::attach::Scope::Cgroup {
        id: 1,
        path: "/".into(),
        dir: std::sync::Arc::new(std::fs::File::open("/").unwrap()),
    };
    assert_eq!(
        super::run_tree_unretained_gap(&cgroup, false),
        Some(crate::render::RUN_TREE_DEGRADED)
    );
    assert_eq!(super::run_tree_unretained_gap(&cgroup, true), None);
    assert_eq!(
        super::run_tree_unretained_gap(&crate::attach::Scope::Pid(4242), false),
        None
    );
    assert_eq!(
        super::run_tree_unretained_gap(&crate::attach::Scope::System, true),
        None
    );
}

#[test]
fn run_tree_scope_or_exact_degrades_off_a_non_cgroup_dir() {
    // A placed group that is not a cgroup v2 scope (here tmpfs)
    // falls back to the exact child PID with the scope-build gap;
    // the group is retired for cleanup-only (it may still hold the
    // placed child) and its dir goes once the holder drops.
    let base = tempfile::tempdir().unwrap();
    let group = crate::scope::RunCgroup::create(base.path()).unwrap();
    let path = group.path().to_path_buf();
    let (scope, active, retired, gap) = super::run_tree_scope_or_exact(4242, group);
    assert!(
        matches!(scope, crate::attach::Scope::Pid(pid) if pid == 4242),
        "degraded scope names the child exactly"
    );
    assert!(active.is_none(), "no active group on the exact path");
    let retired = retired.expect("the placed group is retired for cleanup");
    assert_eq!(retired.path(), path, "the retired group is the placed one");
    let reason = gap.expect("the scope-build gap is named");
    assert_eq!(
        reason,
        crate::render::RUN_TREE_DEGRADED,
        "the scope-build gap is finite vocabulary; the step prints on stderr"
    );
    assert!(
        path.exists(),
        "the retired dir survives until its holder drops"
    );
    drop(retired);
    assert!(!path.exists(), "dropping the retired group removes the dir");
}

#[test]
fn run_tree_survivors_gap_names_handed_back_members() {
    assert_eq!(
        super::run_tree_survivors_gap(Ok(0)),
        (Some(0), None),
        "an empty tree at run end is a measured zero, not a gap"
    );
    // The gap reasons are finite vocabulary (schema v3): the count
    // rides beside the reason in `run_tree_handed_back`, never in it.
    for survivors in [1, 3] {
        assert_eq!(
            super::run_tree_survivors_gap(Ok(survivors)),
            (
                Some(survivors),
                Some(crate::render::RUN_TREE_SURVIVORS.to_string())
            )
        );
    }
    let (count, gap) = super::run_tree_survivors_gap(Err(std::io::Error::new(
        std::io::ErrorKind::NotFound,
        "cgroup.procs",
    )));
    assert_eq!(count, None, "an unread membership is unknown, never zero");
    assert_eq!(
        gap.as_deref(),
        Some(crate::render::RUN_TREE_MEMBERSHIP_UNKNOWN)
    );
}

/// I1: a quiesce failure after `--duration` without
/// `--kill-on-timeout` settles with the loop's real end, so the live
/// child is handed back (never reaped, and never SIGKILLed by a skipped
/// settlement's `Drop`). A failed loop settles through the same
/// observer-side handoff. The real `settle_owned_child` runs behind the
/// combiner with a real sleeper child.
#[test]
fn quiesce_error_after_duration_expiry_hands_back_the_living_child() {
    for loop_failed in [false, true] {
        let mut child = spawn("/bin/sleep", &["10"]);
        let pid = child.pid();
        child.release().unwrap();
        let signals = SignalState::new();
        let mut retained = Some(child);
        let mut pending = None;
        let mut exit_code = None;
        let mut requested_kill = false;
        let mut still_running = false;
        let mut detached = false;
        let published = std::cell::Cell::new(false);
        let loop_result: Result<CaptureEnd, ObserverFatal> = if loop_failed {
            Err(ObserverFatal::for_test("loop failure".to_string()))
        } else {
            Ok(CaptureEnd::DurationExpired)
        };
        let error = finish_quiesce_error(
            anyhow::anyhow!("quiesce failure"),
            loop_result,
            &mut (),
            |_| {},
            |_, end| {
                settle_owned_child(
                    &mut retained,
                    end,
                    true,
                    false,
                    &signals,
                    &mut pending,
                    &mut exit_code,
                    &mut requested_kill,
                    &mut still_running,
                )
                .map(|_| ())
            },
            |_| {
                published.set(true);
                Ok(())
            },
            |_| {
                detached = true;
                Ok(())
            },
        );
        assert!(detached, "loop_failed={loop_failed}");
        // Every settled end publishes from partial state, a failed
        // loop included: the report names what is unknown.
        assert!(published.get(), "loop_failed={loop_failed}");
        let message = format!("{error:#}");
        if loop_failed {
            assert!(
                message.contains("loop failure") && message.contains("quiesce failure"),
                "either error dropped: {message}"
            );
            // An Error settlement hands the live child back, never
            // kills it; the handoff commits, so nothing stays pending.
            assert_eq!(exit_code, None);
            assert!(still_running);
            assert!(pending.is_none());
            assert!(retained.is_none());
            assert_eq!(
                unsafe { libc::kill(pid as libc::pid_t, libc::SIGKILL) },
                0,
                "the failed loop killed the observed program"
            );
            let mut status = 0;
            assert_eq!(
                unsafe { libc::waitpid(pid as libc::pid_t, &mut status, 0) },
                pid as libc::pid_t
            );
        } else {
            assert_eq!(message, "quiesce failure");
            assert_eq!(exit_code, None);
            assert!(still_running);
            let mut pending = pending.expect("the live child must be handed back");
            assert_eq!(pending.pid(), pid);
            assert!(pending.still_running());
            pending.terminate_and_reap().unwrap();
        }
    }
}

/// A quiesce failure behind a failed loop still seals what was
/// captured, whatever ended the capture (a signal, the child's own
/// exit, a failed live tick): calls happened, so the view shows
/// them and names the failed loop as a gap filed before the seal.
/// Both errors stay in the chain.
#[test]
fn quiesce_error_behind_a_failed_loop_still_publishes() {
    let gap = std::cell::Cell::new(false);
    let published = std::cell::Cell::new(false);
    let error = finish_quiesce_error(
        anyhow::anyhow!("terminal quiescence failed"),
        Err(ObserverFatal::for_test("loop failure".to_string())),
        &mut (),
        |_| gap.set(true),
        |_, _| Ok(()),
        |_| {
            assert!(gap.get(), "the loop gap must be filed before the seal");
            published.set(true);
            Ok(())
        },
        |_| Ok(()),
    );
    assert!(
        published.get(),
        "a failed loop must still publish: {error:#}"
    );
    let message = format!("{error:#}");
    assert!(
        message.contains("loop failure") && message.contains("terminal quiescence"),
        "either error dropped: {message}"
    );
}

/// Healthy handoff twin: the step succeeds, so its full report
/// publishes and the outcome is success. Control for the failure
/// twin below: the seam publishes on both arms.
#[test]
fn owned_handoff_healthy_twin_publishes() {
    let full = std::cell::Cell::new(false);
    let outcome = drive_owned_handoff_with(
        &mut (),
        |_| Ok(()),
        |_| panic!("a healthy handoff files no gap"),
        |_| panic!("a healthy handoff settles in the capture loop, not here"),
        |_| {
            full.set(true);
            Ok(())
        },
        |_| panic!("a healthy handoff never seals a partial report"),
        |_| panic!("a healthy handoff detaches after the loop, not here"),
    );
    outcome.expect("a healthy handoff succeeds");
    assert!(full.get(), "the healthy twin must publish its report");
}

/// Failure handoff twin: the step fails after probes attached, so a
/// partial report naming the failed step still seals from whatever
/// was captured, and the original error returns the run nonzero.
/// Settlement still runs first and producers still detach.
#[test]
fn owned_handoff_failure_twin_publishes_partial_and_returns_err() {
    let gap = std::cell::Cell::new(false);
    let settled = std::cell::Cell::new(false);
    let published = std::cell::Cell::new(false);
    let detached = std::cell::Cell::new(false);
    let outcome = drive_owned_handoff_with(
        &mut (),
        |_| Err(anyhow::anyhow!("run: exec handoff cancelled")),
        |_| gap.set(true),
        |_| {
            assert!(gap.get(), "the handoff gap must be filed before settlement");
            settled.set(true);
            Ok(())
        },
        |_| panic!("a failed handoff never publishes a full report"),
        |_| {
            assert!(settled.get(), "settlement gates the partial seal");
            published.set(true);
            Ok(())
        },
        |_| {
            detached.set(true);
            Ok(())
        },
    );
    let error = outcome.expect_err("a failed handoff must still fail the run");
    assert!(gap.get(), "the failed step must file its named gap");
    assert!(settled.get(), "the child must still settle");
    assert!(
        published.get(),
        "a failed handoff must still publish its partial report: {error:#}"
    );
    assert!(detached.get(), "producers must still detach");
    assert!(
        format!("{error:#}").contains("exec handoff cancelled"),
        "the original error must stay the outer error: {error:#}"
    );
}

/// Each handoff seal files its own step sentence: the profile seal
/// says the report holds the capture, the trace seal says the trace
/// holds it. Swapping the two constants between the seals reddens
/// this test; the schema-membership pin above cannot see that swap.
#[test]
fn owned_handoff_step_reason_matches_its_seal() {
    let profile = crate::test_support::split_sources::item_body(
        "src/run.rs",
        "fn seal_owned_handoff_profile",
    );
    let trace =
        crate::test_support::split_sources::item_body("src/run.rs", "fn seal_owned_handoff_trace");
    assert!(
        profile.contains("HANDOFF_REASON_STEP_PROFILE"),
        "the profile seal must file the report sentence"
    );
    assert!(
        !profile.contains("HANDOFF_REASON_STEP_TRACE"),
        "the profile seal must not file the trace sentence"
    );
    assert!(
        trace.contains("HANDOFF_REASON_STEP_TRACE"),
        "the trace seal must file the trace sentence"
    );
    assert!(
        !trace.contains("HANDOFF_REASON_STEP_PROFILE"),
        "the trace seal must not file the report sentence"
    );
}

/// The trace handoff seal drains the reaped child's tail the way the
/// profile seal does: tail events at handoff stream through the trace
/// reducer ahead of the EVENTS drain, a completed tail retires, and
/// every other outcome files its named gap — never silently lost.
/// Deleting any outcome arm, or draining the tail after EVENTS,
/// reddens this test.
#[test]
fn owned_handoff_trace_seal_drains_the_original_root_tail() {
    let seal =
        crate::test_support::split_sources::item_body("src/run.rs", "fn seal_owned_handoff_trace");
    assert!(
        seal.contains("drain_original_root_events("),
        "the trace handoff seal must drain the reaped child's tail"
    );
    assert!(
        seal.contains("apply_original_root_retirement("),
        "a completed tail must retire its processes"
    );
    let tail = seal
        .find("drain_original_root_events(")
        .expect("the tail drain call");
    let events = seal.find("drain_trace_events(").expect("the EVENTS drain");
    assert!(
        tail < events,
        "the tail must drain ahead of the EVENTS ring, as the terminal path does"
    );
    assert!(
        seal.contains("OriginalRootDrain::Cancelled"),
        "the seal must handle a cancelled tail drain"
    );
    assert!(
        seal.contains("HANDOFF_REASON_TAIL_CANCELLED"),
        "a cancelled tail must file its named gap"
    );
    assert!(
        seal.contains("HANDOFF_REASON_TAIL_DRAIN"),
        "a failed tail drain must file its named gap"
    );
    assert!(
        seal.contains("HANDOFF_REASON_TAIL_RETIRE"),
        "a failed tail retirement must file its named gap"
    );
}

/// Both handoff seals handle the root-tail deadline abandon in its own
/// arm: the deadline reason (never relabeled as a cancellation) and the
/// `deadline` stderr token, while the cancelled arm keeps its own
/// reason. Deleting either deadline arm, or filing the cancelled
/// reason in it, fails here.
#[test]
fn owned_handoff_seals_file_the_tail_deadline_in_its_own_arm() {
    let window = |item: &str| -> &'static str {
        crate::test_support::split_sources::item_body("src/run.rs", item)
    };
    let arm = |seal: &'static str, variant: &str| -> &'static str {
        let head = format!("Ok(OriginalRootDrain::{variant} {{");
        let (_, rest) = seal
            .split_once(head.as_str())
            .unwrap_or_else(|| panic!("the seal lost its {variant} arm"));
        let next = ["Ok(OriginalRootDrain::", "Err("]
            .iter()
            .filter_map(|marker| rest.find(marker))
            .min()
            .expect("a following arm");
        &rest[..next]
    };
    for (mode, seal) in [
        ("profile", window("fn seal_owned_handoff_profile")),
        ("trace", window("fn seal_owned_handoff_trace")),
    ] {
        assert_eq!(
            seal.matches("OriginalRootDrain::DeadlineAbandoned").count(),
            1,
            "{mode}: one deadline arm"
        );
        let deadline = arm(seal, "DeadlineAbandoned");
        assert!(
            deadline.contains("reason: HANDOFF_REASON_TAIL_DEADLINE")
                && !deadline.contains("HANDOFF_REASON_TAIL_CANCELLED"),
            "{mode}: the deadline arm files the deadline reason"
        );
        assert!(
            deadline.contains("root_tail_incomplete: deadline;")
                && deadline.contains("name: HANDOFF_GAP_ORIGINAL_ROOT_TAIL"),
            "{mode}: the deadline arm names itself under the tail subject"
        );
        let cancelled = arm(seal, "Cancelled");
        assert!(
            cancelled.contains("reason: HANDOFF_REASON_TAIL_CANCELLED")
                && !cancelled.contains("HANDOFF_REASON_TAIL_DEADLINE"),
            "{mode}: the cancelled arm keeps the cancelled reason"
        );
    }
}

/// The handoff failure happens before any loop starts, so its gap
/// names the failed handoff step — never the capture loop.
#[test]
fn owned_handoff_gap_names_the_step_not_the_loop() {
    let seal = crate::test_support::split_sources::item_body(
        "src/run.rs",
        "fn finish_owned_handoff_error",
    );
    assert!(
        seal.contains("note_handoff_failure("),
        "the handoff gap must name the failed step"
    );
    assert!(
        !seal.contains("note_capture_loop_failure()"),
        "no loop ever ran at handoff"
    );
}

/// The engine loss for a handoff failure carries the seal's own
/// sentence: a profile handoff says the report holds the capture,
/// a trace handoff says the trace holds it. Swapping the match
/// arms reddens this test.
#[test]
fn owned_handoff_failure_passes_its_kind_sentence() {
    let seal = crate::test_support::split_sources::item_body(
        "src/run.rs",
        "fn finish_owned_handoff_error",
    );
    assert!(
        seal.contains("Kind::Profile => HANDOFF_REASON_STEP_PROFILE"),
        "a profile handoff must record the report sentence"
    );
    assert!(
        seal.contains("Kind::Trace => HANDOFF_REASON_STEP_TRACE"),
        "a trace handoff must record the trace sentence"
    );
}

/// Settlement-failure twin: when settlement itself fails, no partial
/// report publishes here (the child's disposition is unknown, and the
/// settlement-gate lane owns that report), producers still detach,
/// and the original handoff error returns the run nonzero.
#[test]
fn owned_handoff_settlement_failure_skips_publication() {
    let gap = std::cell::Cell::new(false);
    let settled = std::cell::Cell::new(false);
    let published = std::cell::Cell::new(false);
    let detached = std::cell::Cell::new(false);
    let outcome = drive_owned_handoff_with(
        &mut (),
        |_| Err(anyhow::anyhow!("run: exec handoff cancelled")),
        |_| gap.set(true),
        |_| {
            settled.set(true);
            Err(anyhow::anyhow!(
                "run: settling the original child: test-forced"
            ))
        },
        |_| panic!("a failed handoff never publishes a full report"),
        |_| {
            published.set(true);
            Ok(())
        },
        |_| {
            detached.set(true);
            Ok(())
        },
    );
    let error = outcome.expect_err("a failed handoff must still fail the run");
    assert!(gap.get(), "the failed step must file its named gap");
    assert!(settled.get(), "settlement must still run");
    assert!(
        !published.get(),
        "a failed settlement must skip publication here"
    );
    assert!(detached.get(), "producers must still detach");
    let message = format!("{error:#}");
    assert!(
        message.contains("exec handoff cancelled"),
        "the original error must stay the outer error: {message}"
    );
    assert!(
        message.contains("settling the original child"),
        "the settlement failure must be retained: {message}"
    );
}

/// The four owned-handoff failure sites (pause-arm lifecycle,
/// pause-arm retire, exec barrier release, post-release
/// revalidation) seal through the handoff helper, never a bare
/// settlement without publication. Each arm is pinned individually:
/// reverting any one arm to the bare settlement reddens this test.
#[test]
fn owned_handoff_failures_seal_a_partial_report() {
    let handoff =
        crate::test_support::split_sources::item_body("src/run.rs", "fn run_owned_inner_with_host");
    assert!(
        handoff.contains("finish_owned_handoff_error("),
        "handoff failures must seal a partial report"
    );
    assert_eq!(
        handoff.matches("finish_owned_handoff_error(").count(),
        4,
        "pause-arm lifecycle, pause-arm retire, release and revalidation sites must all seal"
    );
    assert!(
        !handoff.contains("finish_capture_error("),
        "no handoff arm may settle without sealing its partial report"
    );
    for (step, want) in [
        ("HANDOFF_STEP_PAUSE_ARM", 2),
        ("HANDOFF_STEP_EXEC", 1),
        ("HANDOFF_STEP_POST_RELEASE", 1),
    ] {
        assert_eq!(
            handoff.matches(step).count(),
            want,
            "{step} must name its handoff arm"
        );
    }
}

/// A poisoned terminal discovery batch degrades to the recorded gap
/// with the committed plan at any stop (a signal, the child's own
/// exit, the duration): calls happened, so the report is sealed
/// with the named gap instead of ending the view with no document.
#[test]
fn terminal_discovery_failure_degrades_to_a_gap() {
    let gap = std::cell::Cell::new(false);
    let changed = seal_terminal_discovery_or_gap(
        || gap.set(true),
        || Err(anyhow::anyhow!("slot 0 refers to unknown candidate module")),
    );
    assert!(gap.get(), "the failure must file its named gap");
    assert!(changed.unwrap(), "the seal syncs to the committed plan");
}

/// Twin: a TYPED observer-fatal in terminal discovery files the
/// named gap (named and counted in the report), then propagates to
/// the deferring caller — terminal draining and publication still
/// run, and the fatal returns after publication. It is never
/// degraded to a silent gap-only outcome.
#[test]
fn terminal_discovery_fatal_gaps_then_reraises_for_deferral() {
    let gap = std::cell::Cell::new(false);
    let result: Result<bool> = seal_terminal_discovery_or_gap(
        || gap.set(true),
        || {
            Err(anyhow::Error::from(ObserverFatal::for_test(
                "terminal probe".to_string(),
            )))
        },
    );
    let error = result.expect_err("a typed fatal propagates");
    assert!(
        error.is::<ObserverFatal>(),
        "the outer error stays typed: {error:#}"
    );
    assert!(
        gap.get(),
        "the fatal is named and counted in the report before it propagates"
    );
}

/// Fatal-naming twin (fix6): the shared terminal-fatal consumer
/// files the named gap row plus the fatal's identity and hands the
/// typed fatal back. All three production seal sites route through
/// it, so none can skip the naming.
#[test]
fn terminal_discovery_fatal_after_gap_names_and_counts_once() {
    let mut engine = crate::discovery::engine::Engine::empty_for_test();
    let fatal = terminal_discovery_fatal_after_gap(
        &mut engine,
        true,
        ObserverFatal::for_test("naming probe".to_string()),
    );
    assert!(
        format!("{fatal:#}").contains("naming probe"),
        "the handed-back fatal keeps its identity: {fatal:#}"
    );
    let skips = engine.object_skips_for_test();
    assert_eq!(skips.len(), 2, "gap row plus fatal row: {skips:?}");
    assert!(
        skips.iter().any(|skip| skip.reason
            == "the terminal discovery batch could not be published; terminal work is unfinished"),
        "the named gap row is filed: {skips:?}"
    );
    assert!(
        skips
            .iter()
            .any(|skip| skip.reason.contains("naming probe")),
        "the fatal's identity rides the report: {skips:?}"
    );
}

/// The program shows but the record of its exec never comes, and the time for
/// the start runs out meanwhile. The program runs, so it is left alone.
#[test]
fn a_missing_exec_record_does_not_kill_the_program_at_the_start_deadline() {
    // A busy machine can use up a short limit before the program has even
    // started. That start says nothing about the record: try a longer one.
    let mut limits = [500, 2_000, 8_000, 30_000].map(Duration::from_millis).into_iter();
    loop {
        let limit = limits.next().expect("the program starts within 30 s");
        let mut child = spawn("/bin/sleep", &["60"]);
        let deadline = Instant::now() + limit;
        let released = child.release_until_recorded(deadline, || None, || Some(false));
        if matches!(released, Err(ExecHandoffError::Deadline)) && !child.exec_confirmed {
            child.terminate_and_reap().unwrap();
            continue;
        }
        released.unwrap();
        assert!(Instant::now() > deadline, "the start deadline passed in the wait");
        assert!(child.exec_confirmed && child.released && child.still_running());
        child.terminate_and_reap().unwrap();
        break;
    }
}

/// An operator stop while only the record is missing is the ordinary stop of
/// a running program: it gets the signal and ends by itself.
#[test]
fn a_stop_during_the_wait_for_the_exec_record_is_graceful() {
    let signals = SignalState::new();
    let mut child = spawn("/bin/sleep", &["60"]);
    let mut asked = 0;
    let recorded = || {
        asked += 1;
        if asked == 3 {
            signals.observe(libc::SIGTERM);
        }
        Some(false)
    };
    let deadline = Instant::now() + EXEC_HANDOFF_TIMEOUT;
    let error = child
        .release_until_recorded(deadline, || signals.first_signal(), recorded)
        .unwrap_err();
    assert!(matches!(error, ExecHandoffError::Cancelled(libc::SIGTERM)), "{error}");
    assert!(child.exec_confirmed && child.still_running());
    assert_eq!(
        settle_after_signal_with_grace(&mut child, &signals, TERM_GRACE).unwrap(),
        ChildOutcome::Exited(128 + libc::SIGTERM)
    );
}

/// Nobody can look at the program (`/proc` with `hidepid`). It runs, so it is
/// not killed; the record of its exec is still waited for.
#[test]
fn a_program_that_proc_does_not_show_starts() {
    let mut child = spawn("/bin/sleep", &["60"]);
    child.scripted_looks = [ProgramLook::Unseen; 3].into();
    let mut asked = 0;
    let recorded = || {
        asked += 1;
        Some(asked == 4)
    };
    let deadline = Instant::now() + EXEC_HANDOFF_TIMEOUT;
    child
        .release_until_recorded(deadline, || None, recorded)
        .unwrap();
    assert!(child.scripted_looks.is_empty());
    assert_eq!((asked, child.program), (4, Some(ProgramLook::Unseen)));
    assert!(child.exec_confirmed && child.still_running());
    child.terminate_and_reap().unwrap();
}
