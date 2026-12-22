
/// The exit-1 flag follows the settlement it reads: only a capture
/// error that handed a live child back sets it. Settlement returns a
/// note exactly for a live handback, so the setter's inputs are
/// driven here for a live and an exited child on both observer-side
/// ends, and the setter and the abort's note clearing are pinned to
/// their exact predicates.
#[test]
fn the_error_handoff_flag_and_abort_note_follow_the_settlement() {
    for end in [CaptureEnd::Error, CaptureEnd::LimitReached] {
        for live in [true, false] {
            let case = format!("{end:?}/live={live}");
            let mut child = spawn("/bin/sleep", &["30"]);
            let pid = child.pid();
            child.release().unwrap();
            wait_until(
                || child.exec_confirmed || !child.still_running(),
                "exec never confirmed",
            );
            if !live {
                // SAFETY: signaling the exact owned child only.
                assert_eq!(unsafe { libc::kill(pid as libc::pid_t, libc::SIGKILL) }, 0);
                wait_until(|| !child.still_running(), "the child never died");
            }
            let signals = SignalState::new();
            let mut retained = Some(child);
            let mut pending = None;
            let mut exit_code = None;
            let mut requested_kill = false;
            let mut still_running = false;
            let note = settle_owned_child(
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
            .unwrap();
            let error_handoff = end == CaptureEnd::Error && note.is_some();
            assert_eq!(note.is_some(), live, "{case}: a note means a live handback");
            assert_eq!(still_running, live, "{case}");
            assert_eq!(
                error_handoff,
                end == CaptureEnd::Error && live,
                "{case}: only a capture error that handed back exits 1"
            );
            if live {
                // SAFETY: signaling and reaping the exact handed-back child.
                assert_eq!(unsafe { libc::kill(pid as libc::pid_t, libc::SIGKILL) }, 0);
                let mut status = 0;
                assert_eq!(
                    unsafe { libc::waitpid(pid as libc::pid_t, &mut status, 0) },
                    pid as libc::pid_t,
                    "{case}"
                );
            } else {
                assert_eq!(exit_code, Some(128 + libc::SIGKILL), "{case}");
            }
        }
    }
    let finish = crate::test_support::split_sources::item_body("src/run.rs", "Owned::finish");
    assert_eq!(
        finish
            .matches("self.error_handoff = end == CaptureEnd::Error && note.is_some();")
            .count(),
        1,
        "the setter must read exactly the settlement predicate driven above"
    );
    absent_elsewhere(
        "self.error_handoff = end",
        &["Owned::finish"],
        "the setter must read exactly the settlement predicate driven above",
    );
    let abort =
        crate::test_support::split_sources::item_body("src/run.rs", "fn abort_pending_and_name");
    let clear = abort
        .find(
            "if had_pending && !matches!(aborted, Ok(true)) {\n        owned.handoff_note = None;",
        )
        .expect("a staged child the abort did not hand back drops its note");
    let emit = abort
        .find("emit_stored_handoff_note(owned);")
        .expect("the abort names what survived");
    assert!(clear < emit, "the note is dropped before it can print");
}

/// A handed-back child after a capture error is an observer failure:
/// exit 1, whatever the child's own (absent) status says.
#[test]
fn an_error_handoff_exits_one() {
    let outcome = OwnedRunOutcome {
        child_exit_code: None,
        requested_timeout_kill: false,
        child_still_running: true,
        child_pid: 4242,
        error_handoff: true,
        evidence: render::tests::evidence(),
    };
    assert_eq!(outcome.exit_code(), 1);
}

/// A started command the run neither reaped nor handed off is named;
/// once reaped it is not.
#[test]
fn an_unsettled_started_child_is_named() {
    let mut child = spawn("/bin/sleep", &["30"]);
    let pid = child.pid();
    child.release().unwrap();
    wait_until(
        || child.exec_confirmed || !child.still_running(),
        "exec never confirmed",
    );
    let note = unsettled_child_note(&child).expect("a live started child is named");
    assert!(note.contains(&format!("pid {pid}")), "{note}");
    child.terminate_and_reap().unwrap();
    assert_eq!(unsettled_child_note(&child), None);
}

/// Every error return after the capture loop names a child it hands
/// back: the abort of a staged duration handoff and an already
/// committed observer-end handoff both print through one helper on
/// both error closures; a handed-back child after a capture error
/// exits 1; and a released child the run neither reaped nor handed
/// off is named when the run's state is dropped on an error return.
#[test]
fn error_returns_name_every_handed_back_child() {
    use crate::test_support::split_sources as ss;
    let owned = ss::item_body("src/run.rs", "fn run_owned_inner_with_host");
    let after_loop = owned
        .split_once("let evidence = run_loop(")
        .expect("run_owned's capture loop")
        .1
        .split_once("// A signalled death is reported as one.")
        .unwrap()
        .0;
    assert_eq!(
        after_loop
            .matches("abort_pending_and_name(&mut owned)")
            .count(),
        2,
        "both error closures abort through the naming helper"
    );
    let _ = ss::item_body("src/run.rs", "fn abort_pending_handoff");
    let exit = ss::item_body("src/run.rs", "OwnedRunOutcome::exit_code");
    assert!(
        exit.contains("self.error_handoff"),
        "a handed-back child after a capture error exits 1"
    );
    let drop_owned = ss::item_body("src/run.rs", "Owned::drop");
    assert!(
        drop_owned.contains("unsettled_child_note"),
        "dropping the run state names an unsettled child"
    );
}

/// Every settlement that can commit a handoff names the survivor on
/// stderr exactly once: the stored note is taken by one helper, which
/// the error paths, both quiesce-error settle closures, an error-end
/// loop settlement and the terminal block all call. No site reads the
/// note directly, so none can drop or repeat it.
#[test]
fn every_handoff_settlement_prints_the_stored_note_once() {
    let take = crate::test_support::split_sources::item_body(
        "src/run.rs",
        "fn take_committed_handoff_note",
    );
    assert_eq!(
        take.matches("handoff_note.take()").count(),
        1,
        "one helper takes the stored note"
    );
    absent_elsewhere(
        "handoff_note.take()",
        &["fn take_committed_handoff_note"],
        "one helper takes the stored note",
    );
    crate::test_support::split_sources::assert_absent_in_run(
        "handoff_note.as_deref()",
        "no site reads the stored note directly",
    );
    for item in ["fn capture_profile", "fn capture_trace"] {
        let body = crate::test_support::capture_text::body(item);
        let mut quiesce_sites = 0;
        for call in body.split("finish_quiesce_error(").skip(1) {
            if call.starts_with("\n") {
                quiesce_sites += 1;
                let head: String = call.chars().take(700).collect();
                assert!(
                    head.contains("settle_after_quiesce_error("),
                    "a quiesce-error settle closure must name its survivor: {head}"
                );
            }
        }
        assert_eq!(quiesce_sites, 1, "profile and trace quiesce-error sites");
    }
    assert!(
        crate::test_support::split_sources::item_body("src/run.rs", "fn settle_after_quiesce_error")
            .contains("emit_stored_handoff_note(owned)"),
        "the shared quiesce-error settlement must name its survivor"
    );
    let settle_loop =
        crate::test_support::split_sources::item_body("src/run.rs", "fn finish_capture_loop");
    assert!(
        settle_loop.contains("if end == CaptureEnd::Error"),
        "an error end settled by the loop names its survivor at settlement"
    );
    assert!(settle_loop.contains("emit_stored_handoff_note(owned)"));
}

/// The SIGKILL probe can never leave its sleeper behind: a guard armed
/// as soon as the orphan's pid is known kills and reaps it on every
/// exit path, panics included, and the fixture expires on its own if
/// the whole test binary is killed.
#[test]
fn sigkill_probe_cleans_up_its_orphan_on_every_exit_path() {
    let probe = crate::test_support::split_sources::item_body(
        "src/run.rs",
        "fn sigkill_of_the_observer_resumes_a_stopped_owned_child",
    );
    let read = probe.find("let orphan = u32::from_ne_bytes(pid);").unwrap();
    let guard = probe
        .find("let mut orphan_guard = ChildKillGuard::new(orphan as libc::pid_t);")
        .expect("the probe arms a kill guard for its orphan");
    assert!(guard > read, "the guard is armed once the pid is known");
    assert!(
        probe[read..guard].lines().count() <= 3,
        "nothing may panic between learning the pid and arming the guard"
    );
    assert!(
        probe.contains("build_bounded_sleeper(fixture_dir.path(), 120)"),
        "the probe fixture expires on its own"
    );
}

/// A stop the operator requested still settles through the signal path
/// on an observer-side end: the forwarded signal reaches the child.
#[test]
fn capture_error_with_operator_stop_still_forwards_the_signal() {
    let mut child = spawn("/bin/sleep", &["30"]);
    child.release().unwrap();
    let signals = SignalState::new();
    signals.observe(libc::SIGTERM);
    let mut retained = Some(child);
    let mut pending = None;
    let mut exit_code = None;
    let mut requested_kill = false;
    let mut still_running = true;
    settle_owned_child(
        &mut retained,
        CaptureEnd::Error,
        true,
        false,
        &signals,
        &mut pending,
        &mut exit_code,
        &mut requested_kill,
        &mut still_running,
    )
    .unwrap();
    assert_eq!(exit_code, Some(128 + libc::SIGTERM));
    assert!(!still_running);
    assert!(!requested_kill);
}

/// A child that already exited keeps its own status on an observer-side
/// end: the settlement reaps, it never signals.
#[test]
fn capture_error_reaps_an_already_exited_child() {
    let mut child = spawn("/bin/true", &[]);
    child.release().unwrap();
    wait_until(
        || !child.still_running(),
        "the true child never exited on its own",
    );
    let signals = SignalState::new();
    let mut retained = Some(child);
    let mut pending = None;
    let mut exit_code = None;
    let mut requested_kill = false;
    let mut still_running = true;
    settle_owned_child(
        &mut retained,
        CaptureEnd::Error,
        true,
        false,
        &signals,
        &mut pending,
        &mut exit_code,
        &mut requested_kill,
        &mut still_running,
    )
    .unwrap();
    assert_eq!(exit_code, Some(0));
    assert!(!still_running);
    assert!(!requested_kill);
}

/// An observer-side end over a child still behind its pre-exec
/// barrier kills it where it stands: the command never ran, so there
/// is nothing to hand back and nothing is ever staged.
#[test]
fn capture_error_kills_an_unreleased_child_where_it_stands() {
    let child = spawn("/bin/sleep", &["30"]);
    wait_for_session_leader(&child);
    // NOTE: deliberately unreleased.
    let signals = SignalState::new();
    let mut retained = Some(child);
    let mut pending = None;
    let mut exit_code = None;
    let mut requested_kill = false;
    let mut still_running = true;
    let note = settle_owned_child(
        &mut retained,
        CaptureEnd::Error,
        true,
        false,
        &signals,
        &mut pending,
        &mut exit_code,
        &mut requested_kill,
        &mut still_running,
    )
    .unwrap();
    assert_eq!(note, None);
    assert_eq!(exit_code, Some(128 + libc::SIGKILL));
    assert!(!still_running);
    assert!(!requested_kill);
    assert!(pending.is_none());
    let child = retained.as_ref().expect("the settled child");
    assert!(child.is_reaped(), "a pre-exec kill must be reaped");
}

/// Dropping a released child detaches it without killing: the panic path
/// leaves the observed program running for init to adopt.
#[test]
fn dropping_a_released_child_leaves_it_running() {
    let mut child = spawn("/bin/sleep", &["30"]);
    let pid = child.pid();
    child.release().unwrap();
    drop(child);
    // Still our unreaped child, so kill(pid, 0) proves it survived.
    assert_eq!(
        unsafe { libc::kill(pid as libc::pid_t, 0) },
        0,
        "dropping the owner killed the released command"
    );
    assert_eq!(unsafe { libc::kill(pid as libc::pid_t, libc::SIGKILL) }, 0);
    let mut status = 0;
    assert_eq!(
        unsafe { libc::waitpid(pid as libc::pid_t, &mut status, 0) },
        pid as libc::pid_t
    );
}

/// Dropping a released child the pause holds stopped resumes it
/// before detaching: the survivor is never left in T.
#[test]
fn dropping_a_stopped_released_child_resumes_it() {
    let mut child = spawn("/bin/sleep", &["30"]);
    let pid = child.pid();
    child.release().unwrap();
    child.pin().send_signal(libc::SIGSTOP).unwrap();
    wait_until(
        || original_child_is_stopped(child.pin().pidfd().unwrap()),
        "the released child never stopped",
    );
    drop(child);
    wait_until(
        || child_stat_state(pid) != Some('T'),
        "dropping the owner left the released command stopped",
    );
    // Still our unreaped child, so kill(pid, 0) proves it survived.
    assert_eq!(
        unsafe { libc::kill(pid as libc::pid_t, 0) },
        0,
        "dropping the owner killed the released command"
    );
    assert_eq!(unsafe { libc::kill(pid as libc::pid_t, libc::SIGKILL) }, 0);
    let mut status = 0;
    assert_eq!(
        unsafe { libc::waitpid(pid as libc::pid_t, &mut status, 0) },
        pid as libc::pid_t
    );
}

/// A pre-exec child never ran the command: dropping it still kills it
/// where it stands, so nothing can release it late.
#[test]
fn dropping_an_unreleased_child_still_kills_it_where_it_stands() {
    let child = spawn("/bin/sleep", &["30"]);
    let pid = child.pid();
    wait_for_session_leader(&child);
    drop(child);
    let mut status = 0;
    let waited = unsafe { libc::waitpid(pid as libc::pid_t, &mut status, libc::WNOHANG) };
    assert_eq!(waited, -1);
    assert_eq!(
        io::Error::last_os_error().raw_os_error(),
        Some(libc::ECHILD)
    );
}

/// A terminal failure hands a live staged child back instead of killing
/// it: the observed program outlives the failed capture.
#[test]
fn terminal_failure_hands_off_a_live_staged_child() {
    let mut child = spawn("/bin/sleep", &["30"]);
    let pid = child.pid();
    child.release().unwrap();
    let mut pending = None;
    assert_eq!(
        stage_handoff(&mut Some(child), &mut pending).unwrap(),
        ChildOutcome::TimedOutRunning
    );

    let error = combine_handoff_failure(
        anyhow!("terminal failed"),
        abort_pending_handoff(&mut pending).map(|_| ()),
    );
    let rendered = format!("{error:#}");
    assert!(rendered.contains("terminal failed"), "{rendered}");
    assert!(pending.is_none(), "pending handoff was not settled");

    // Still our unreaped child, so kill(pid, 0) proves it survived.
    assert_eq!(
        unsafe { libc::kill(pid as libc::pid_t, 0) },
        0,
        "aborting the handoff killed the observed program"
    );
    assert_eq!(unsafe { libc::kill(pid as libc::pid_t, libc::SIGKILL) }, 0);
    let mut status = 0;
    assert_eq!(
        unsafe { libc::waitpid(pid as libc::pid_t, &mut status, 0) },
        pid as libc::pid_t
    );

    let synthetic = combine_handoff_failure(
        anyhow!("commit failed"),
        Err(anyhow!("aborting pending handoff failed")),
    );
    let synthetic_rendered = format!("{synthetic:#}");
    assert!(
        synthetic_rendered.contains("commit failed"),
        "{synthetic_rendered}"
    );
    assert!(
        synthetic_rendered.contains("aborting pending handoff failed"),
        "{synthetic_rendered}"
    );
}

/// A staged child that exited on its own is reaped, never signalled.
#[test]
fn terminal_failure_reaps_an_exited_staged_child() {
    let mut child = spawn("/bin/sleep", &["30"]);
    let pid = child.pid();
    child.release().unwrap();
    let mut pending = None;
    assert_eq!(
        stage_handoff(&mut Some(child), &mut pending).unwrap(),
        ChildOutcome::TimedOutRunning
    );
    assert_eq!(unsafe { libc::kill(pid as libc::pid_t, libc::SIGKILL) }, 0);
    wait_until(
        || !pending.as_ref().unwrap().pin.still_the_same(),
        "the staged child never died from the direct kill",
    );

    let error = combine_handoff_failure(
        anyhow!("terminal failed"),
        abort_pending_handoff(&mut pending).map(|_| ()),
    );
    let rendered = format!("{error:#}");
    assert!(rendered.contains("terminal failed"), "{rendered}");
    assert!(pending.is_none(), "pending handoff was not settled");

    let mut status = 0;
    let waited = unsafe { libc::waitpid(pid as libc::pid_t, &mut status, libc::WNOHANG) };
    assert_eq!(waited, -1);
    assert_eq!(
        io::Error::last_os_error().raw_os_error(),
        Some(libc::ECHILD)
    );
}

/// The probe reports its own parent-death signal, then sleeps so the
/// parent can settle it. Written inline like the backend.c precedent.
const PARENT_DEATH_PROBE_C: &str = r#"
#include <stdio.h>
#include <sys/prctl.h>
#include <unistd.h>
#ifndef PR_GET_PDEATHSIG
#define PR_GET_PDEATHSIG 2
#endif
int main(int argc, char **argv) {
    int signal_number = -1;
    if (argc != 2) return 4;
    if (prctl(PR_GET_PDEATHSIG, &signal_number) != 0) return 2;
    FILE *stream = fopen(argv[1], "w");
    if (stream == 0) return 3;
    if (fprintf(stream, "%d\n", signal_number) < 0) return 3;
    if (fclose(stream) != 0) return 3;
    sleep(30);
    return 0;
}
"#;

/// Compiles the parent-death probe and spawns it with or without the
/// test-only SIGKILL arm, returning the signal it reports for itself.
fn probe_parent_death_signal(production: bool) -> i32 {
    let directory = tempfile::tempdir().unwrap();
    let source = directory.path().join("pdeathsig_probe.c");
    let binary = directory.path().join("pdeathsig_probe");
    let report = directory.path().join("pdeathsig.report");
    std::fs::write(&source, PARENT_DEATH_PROBE_C).unwrap();
    assert!(
        std::process::Command::new("gcc")
            .args(["-O2", "-Wall", "-Wextra", "-Werror", "-o"])
            .arg(&binary)
            .arg(&source)
            .status()
            .unwrap()
            .success(),
        "the parent-death probe did not compile"
    );
    let mut child = if production {
        spawn_with_production_parent_death(
            binary.into_os_string(),
            vec![report.clone().into_os_string()],
        )
        .unwrap()
    } else {
        OwnedChild::spawn(
            binary.into_os_string(),
            vec![report.clone().into_os_string()],
        )
        .unwrap()
    };
    child.release().unwrap();
    let deadline = Instant::now() + Duration::from_secs(10);
    let reported = loop {
        if let Ok(text) = std::fs::read_to_string(&report)
            && !text.trim().is_empty()
        {
            break text.trim().to_string();
        }
        assert!(
            Instant::now() < deadline,
            "the probe never reported its parent-death signal"
        );
        std::thread::sleep(Duration::from_millis(5));
    };
    child.terminate_and_reap().unwrap();
    reported.parse().unwrap()
}

/// The production spawn arms SIGCONT: a pause-held child resumes when
/// the observer dies, and a running child never notices.
#[test]
fn production_parent_death_signal_is_sigcont() {
    assert_eq!(probe_parent_death_signal(true), libc::SIGCONT);
}

/// Control: the test-only arm stays SIGKILL, so abrupt test deaths
/// still clean up their fixtures.
#[test]
fn test_parent_death_signal_stays_sigkill() {
    assert_eq!(probe_parent_death_signal(false), libc::SIGKILL);
}

#[test]
fn root_fence_seed_requires_exact_owner_and_reap_and_retains_until_abort() {
    let domain = crate::events::EventsDomain::test_standin(88);
    let mut child = Some(spawn("/bin/true", &[]));
    let weak = std::sync::Arc::downgrade(&child.as_ref().unwrap().pin);
    let mut seed = Some(crate::attach::RootSeed::test_acknowledgement(
        child.as_ref().unwrap(),
        domain,
    ));
    assert!(
        OriginalRootExit::take(&mut child, &mut seed)
            .unwrap()
            .is_none()
    );
    let mut other = Some(spawn("/bin/true", &[]));
    assert!(OriginalRootExit::take(&mut other, &mut seed).is_err());
    child.as_mut().unwrap().release().unwrap();
    assert!(
        child
            .as_ref()
            .unwrap()
            .pin()
            .wait_ready(Some(Duration::from_secs(1)))
            .unwrap()
    );
    assert!(
        OriginalRootExit::take(&mut child, &mut seed)
            .unwrap()
            .is_none(),
        "readiness before the exact reap must not mint the witness"
    );
    child.as_mut().unwrap().terminate_and_reap().unwrap();
    let mut code = None;
    let mut running = true;
    let error = record_settlement_result(
        child.as_ref().unwrap(),
        Err(anyhow!("group-signaling failed")),
        &mut code,
        &mut running,
    )
    .unwrap_err();
    assert!(error.to_string().contains("group-signaling failed"));
    assert!(code.is_some());
    assert!(!running);
    let exit = OriginalRootExit::take(&mut child, &mut seed)
        .unwrap()
        .unwrap();
    assert!(child.is_none() && seed.is_none());
    assert!(weak.upgrade().is_some());
    drop(exit);
    assert!(weak.upgrade().is_none());
}

#[test]
fn root_fence_live_handoff_and_unseeded_reap_have_no_witness() {
    let mut child = Some(spawn("/bin/sleep", &["10"]));
    let mut seed = Some(crate::attach::RootSeed::test_acknowledgement(
        child.as_ref().unwrap(),
        crate::events::EventsDomain::test_standin(90),
    ));
    child.as_mut().unwrap().release().unwrap();
    let mut pending = None;
    assert_eq!(
        stage_handoff(&mut child, &mut pending).unwrap(),
        ChildOutcome::TimedOutRunning
    );
    assert!(
        OriginalRootExit::take(&mut child, &mut seed)
            .unwrap()
            .is_none()
    );
    assert!(pending.as_ref().unwrap().still_running());
    let mut child = Some(spawn("/bin/true", &[]));
    child.as_mut().unwrap().terminate_and_reap().unwrap();
    assert!(
        OriginalRootExit::take(&mut child, &mut None)
            .unwrap()
            .is_none()
    );
    assert!(child.as_ref().unwrap().is_reaped());
}

#[test]
fn root_fence_proc_fallback_refuses_and_completed_token_retains_owner() {
    let domain = crate::events::EventsDomain::test_standin(91);
    let mut child = Some(spawn("/bin/true", &[]));
    child.as_mut().unwrap().terminate_and_reap().unwrap();
    let original = child.as_ref().unwrap().pin.clone();
    child.as_mut().unwrap().pin =
        std::sync::Arc::new(PidPin::test_proc_only(child.as_ref().unwrap().pid()));
    let mut seed = Some(crate::attach::RootSeed::test_acknowledgement(
        child.as_ref().unwrap(),
        domain.clone(),
    ));
    assert!(OriginalRootExit::take(&mut child, &mut seed).is_err());
    child.as_mut().unwrap().pin = original;
    let weak = std::sync::Arc::downgrade(&child.as_ref().unwrap().pin);
    let mut seed = Some(crate::attach::RootSeed::test_acknowledgement(
        child.as_ref().unwrap(),
        domain.clone(),
    ));
    let exit = OriginalRootExit::take(&mut child, &mut seed)
        .unwrap()
        .unwrap();
    let mut tail = crate::events::OwnedRootTail::new(exit, Instant::now() + Duration::from_secs(1));
    let mut drain =
        crate::events::EventDrain::over_domain(crate::events::root_fence_tests::source([]), domain);
    drain.begin_root_tail(&mut tail).unwrap();
    drain.poll_root_tail(&mut tail, 1, |_| Ok(())).unwrap();
    let completed = tail.complete().unwrap();
    drop(drain);
    assert!(weak.upgrade().is_some());
    drop(completed);
    assert!(weak.upgrade().is_none());
}

#[test]
fn root_fence_settlement_retains_original_owner_after_exact_reap() {
    let mut child = spawn("/bin/true", &[]);
    child.release().unwrap();
    let fd = child.pin().pidfd().unwrap().as_raw_fd();
    let mut pending = None;
    let mut exit_code = None;
    let mut requested_kill = false;
    let mut running = false;
    let mut retained = Some(child);
    settle_owned_child(
        &mut retained,
        CaptureEnd::TargetExit,
        true,
        true,
        &SignalState::new(),
        &mut pending,
        &mut exit_code,
        &mut requested_kill,
        &mut running,
    )
    .unwrap();
    assert!(exit_code.is_some());
    // Only lifetime observation of this test's own original descriptor.
    assert_ne!(
        unsafe { libc::fcntl(fd, libc::F_GETFD) },
        -1,
        "settlement dropped the original owner before its EVENTS fence"
    );
}

/// An unreadable exit observation at finish invalidates the selection
/// coverage instead of failing the run: only a proven exit after a
/// target end closes coverage naturally, and an `Interrupted` poll
/// from a second signal must not veto the report teardown owes.
#[test]
fn finish_observation_failure_invalidates_coverage_without_vetoing_finish() {
    assert!(finish_observation_natural_exit(
        CaptureEnd::TargetExit,
        Ok(true)
    ));
    for end in [
        CaptureEnd::Signal,
        CaptureEnd::DurationExpired,
        CaptureEnd::LimitReached,
        CaptureEnd::Error,
    ] {
        assert!(
            !finish_observation_natural_exit(end, Ok(true)),
            "only a target end closes coverage naturally: {end:?}"
        );
    }
    assert!(!finish_observation_natural_exit(
        CaptureEnd::TargetExit,
        Ok(false)
    ));
    for observation in [
        "cannot check whether original pid 7 exited: Interrupted system call (os error 4)",
        "original pidfd poll failed: revents=0x18",
    ] {
        assert!(
            !finish_observation_natural_exit(CaptureEnd::TargetExit, Err(observation.to_string())),
            "an unreadable pin proves no exit: {observation}"
        );
    }
}

#[test]
fn owned_disposition_records_every_capture_end_state() {
    let cases = [
        (
            "/bin/true",
            CaptureEnd::TargetExit,
            true,
            false,
            None,
            Some(0),
        ),
        (
            "/bin/sleep",
            CaptureEnd::Signal,
            true,
            false,
            Some(libc::SIGTERM),
            Some(128 + libc::SIGTERM),
        ),
        (
            "/bin/sleep",
            CaptureEnd::LimitReached,
            true,
            false,
            None,
            None,
        ),
        ("/bin/sleep", CaptureEnd::Error, true, false, None, None),
        (
            "/bin/sleep",
            CaptureEnd::DurationExpired,
            true,
            false,
            None,
            None,
        ),
        // A failed pause cleanup is an observer failure: without
        // --kill-on-timeout an expired duration hands the live child
        // back like any observer-side end, never kills it.
        (
            "/bin/sleep",
            CaptureEnd::DurationExpired,
            false,
            false,
            None,
            None,
        ),
        // With --kill-on-timeout the requested kill still lands,
        // whether or not the pause cleanup succeeded.
        (
            "/bin/sleep",
            CaptureEnd::DurationExpired,
            false,
            true,
            None,
            Some(128 + libc::SIGTERM),
        ),
        (
            "/bin/sleep",
            CaptureEnd::DurationExpired,
            true,
            true,
            None,
            Some(128 + libc::SIGTERM),
        ),
    ];

    for (program, end, cleanup_ok, kill_on_timeout, signal, expected_exit) in cases {
        let mut args = Vec::new();
        if program == "/bin/sleep" {
            args.push("10".to_string());
        }
        let mut child = spawn(
            program,
            &args.iter().map(String::as_str).collect::<Vec<_>>(),
        );
        let pid = child.pid();
        child.release().unwrap();
        if end == CaptureEnd::TargetExit {
            wait_until(
                || !child.still_running(),
                "target fixture never reached its exit state",
            );
        }
        let signals = SignalState::new();
        if let Some(signal) = signal {
            signals.observe(signal);
        }
        let mut pending = None;
        let mut exit_code = None;
        let mut requested_kill = false;
        let mut still_running = false;
        let mut retained = Some(child);
        settle_owned_child(
            &mut retained,
            end,
            cleanup_ok,
            kill_on_timeout,
            &signals,
            &mut pending,
            &mut exit_code,
            &mut requested_kill,
            &mut still_running,
        )
        .unwrap();
        assert_eq!(exit_code, expected_exit, "{program} {end:?}");
        assert_eq!(still_running, expected_exit.is_none(), "{program} {end:?}");
        assert_eq!(
            pending.is_some(),
            end == CaptureEnd::DurationExpired && cleanup_ok && !kill_on_timeout
        );
        if let Some(mut pending) = pending {
            assert!(pending.still_running());
            assert_eq!(pending.pid(), pid);
            pending.terminate_and_reap().unwrap();
        } else if still_running {
            // A committed handoff is no longer owned: settle the
            // survivor by PID so no case leaks a live sleeper.
            assert_eq!(
                unsafe { libc::kill(pid as libc::pid_t, libc::SIGKILL) },
                0,
                "{program} {end:?}"
            );
            let mut status = 0;
            assert_eq!(
                unsafe { libc::waitpid(pid as libc::pid_t, &mut status, 0) },
                pid as libc::pid_t,
                "{program} {end:?}"
            );
        }
    }
}
