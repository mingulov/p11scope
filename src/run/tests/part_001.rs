
static ACTUAL_SIGNAL_TEST: Mutex<()> = Mutex::new(());

/// Class guard: whoever installs stop handlers (or dances
/// dispositions) in a test holds this. It locks
/// `ACTUAL_SIGNAL_TEST` and marks this thread; `install_stop_flag`
/// asserts the mark (all profiles), so an unguarded install fails loudly
/// instead of racing a fidelity test's dispositions. Shared
/// crate-wide for tests: external cells that drive owned runs,
/// and re-exec children that cannot inherit the mark, hold it in
/// their own process.
pub(crate) struct ActualSignalTestGuard {
    _lock: std::sync::MutexGuard<'static, ()>,
}
impl ActualSignalTestGuard {
    pub(crate) fn hold() -> Self {
        let lock = ACTUAL_SIGNAL_TEST.lock().unwrap();
        super::SIGNAL_TEST_HOLDING.with(|held| held.set(true));
        Self { _lock: lock }
    }
}
impl Drop for ActualSignalTestGuard {
    fn drop(&mut self) {
        super::SIGNAL_TEST_HOLDING.with(|held| held.set(false));
    }
}
/// Installing without the guard panics (the class guard
/// fires before any registration, so no handler is installed).
#[test]
fn installing_without_the_guard_panics() {
    let result = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
        let _ = super::install_stop_flag();
    }));
    assert!(result.is_err(), "unguarded install must panic");
}
/// CLI text: a newcomer-queue line reporting drops is a real
/// warning, so it stays on default stderr; diagnostics emit every
/// timing line.
#[test]
fn timing_summaries_keep_newcomer_drops_and_diagnostics() {
    let summaries = vec![
            "p11scope: timing: stages: scan 6ms".to_string(),
            "p11scope: timing: newcomer queue: admitted 1 (max/mean age 2ms/1ms), pending 0 (oldest -), dropped 2 (max age -)".to_string(),
        ];
    assert_eq!(
        timing_summaries_to_emit(&summaries, false, 2, false),
        vec![&summaries[1]],
    );
    assert_eq!(
        timing_summaries_to_emit(&summaries, true, 0, false),
        vec![&summaries[0], &summaries[1]],
    );
}

// Newcomer stall (RED): a queue line for a stalled queue (pending
// past the stall bound, nothing dropped) is a real warning and
// stays on default stderr; a pending-but-young queue keeps the
// all-clear gate.
#[test]
fn timing_summaries_keep_stalled_newcomer_queue_at_default() {
    let summaries = vec![
            "p11scope: timing: stages: scan 6ms".to_string(),
            "p11scope: timing: newcomer queue: admitted 1 (max/mean age 2ms/1ms), pending 66 (oldest 6916817ms), dropped 0 (max age -)".to_string(),
        ];
    assert_eq!(
        timing_summaries_to_emit(&summaries, false, 0, true),
        vec![&summaries[1]],
    );
    assert_eq!(
        timing_summaries_to_emit(&summaries, false, 0, false),
        Vec::<&String>::new(),
    );
}
/// CLI text: the newcomer-queue line names unknown drops beside
/// known ones, so a line the gate keeps for unknown drops alone
/// never reads "dropped 0". With no unknown drops the shape is
/// unchanged; the oracle's `pending N (oldest …)` substring stays
/// on the line either way.
#[test]
fn timing_summary_lines_show_unknown_drops() {
    let line_for = |dropped: u64, dropped_unknown: u64| {
        let scheduling = render::SchedulingEvidence {
            newcomer_queue: render::NewcomerQueueEvidence {
                admitted: 1,
                max_admitted_age_ms: Some(2),
                mean_admitted_age_ms: Some(1),
                pending: 0,
                oldest_pending_age_ms: None,
                dropped,
                dropped_unknown,
                max_dropped_age_ms: None,
                ..Default::default()
            },
            ..Default::default()
        };
        timing_summary_lines(&scheduling)
            .into_iter()
            .find(|line| line.contains("timing: newcomer queue:"))
            .expect("newcomer line")
    };
    let unknown_only = line_for(0, 3);
    assert!(
        unknown_only.contains("(+3 unknown)"),
        "unknown drops print beside known ones: {unknown_only}"
    );
    assert!(
        unknown_only.contains("pending 0 (oldest n/a)"),
        "the oracle substring stays: {unknown_only}"
    );
    let both = line_for(2, 1);
    assert!(
        both.contains("dropped 2 (+1 unknown)"),
        "known and unknown drops print together: {both}"
    );
    let known_only = line_for(2, 0);
    assert!(
        !known_only.contains("unknown"),
        "no unknown suffix without unknown drops: {known_only}"
    );
}
/// F7: `run --quiet` frames are header, totals and coverage only —
/// no function table, no Evidence, no `-v` hint. Mirrors
/// `render::tests::quiet_live_frame_keeps_header_totals_coverage_only`
/// from run's perspective (run renders through the shared live
/// frame); a quiet-shape regression in the shared renderer would
/// break run's quiet output here as well as there.
#[test]
fn run_quiet_frame_keeps_header_totals_coverage_only() {
    use crate::attach::CapturePolicy;
    use crate::render::tests::evidence;
    use p11scope_ebpf_common::{CounterMode, LATENCY_BUCKETS};
    use std::collections::BTreeMap;
    use std::time::Duration;
    let report = crate::metrics::SlotReport {
        file_offset: 0,
        target_object: None,
        ordinals: Vec::new(),
        unnamed_reasons: Vec::new(),
        names: vec!["C_Sign".into()],
        aliased: false,
        semantic_authorized: true,
        argument_reads: crate::metrics::ArgumentReads::Always,
        module: None,
        module_ambiguous: false,
        module_unresolved: false,
        mode: CounterMode::Latency,
        calls: 10,
        errors: 0,
        in_flight: 0,
        total_ns: 0,
        max_ns: 0,
        buckets: [0; LATENCY_BUCKETS],
        rv_counts: Default::default(),
        internal_calls: 0,
    };
    let mut ev = evidence();
    ev.event_loss = 12;
    ev.verdict();
    let out = crate::render::live_scoped_with_verbosity(
        &[report],
        &ev,
        Duration::ZERO,
        "/opt/p11.so",
        "profile",
        CapturePolicy::Allowlisted,
        "pid",
        &BTreeMap::new(),
        crate::cli::TextVerbosity::Quiet,
    );
    assert!(out.contains("p11scope - PID scope"), "{out}");
    assert!(out.contains("10 completed calls;"), "{out}");
    assert!(out.contains("coverage: partial"), "{out}");
    assert!(!out.contains("FUNCTION"), "{out}");
    assert!(!out.contains("Evidence:"), "{out}");
    assert!(!out.contains(crate::cli::VERBOSE_HINT), "{out}");
}
/// The timing summary wraps to short prefixed stderr lines: every line
/// stays greppable under `p11scope: timing:`, every token of the old
/// single line survives, and the oracle's `pending N (oldest X)`
/// substring stays on one physical line.
#[test]
fn timing_summary_wraps_to_short_prefixed_lines() {
    let rss = |kb: u64| render::ResourceSampleEvidence {
        rss_kb: Some(kb),
        ..Default::default()
    };
    let scheduling = render::SchedulingEvidence {
        stage_ms: render::StageMs {
            scan: 6,
            pin: 1,
            bind: 0,
            plan: 0,
            merge: 0,
            projection: 0,
            attach: 7,
            drain: 1,
            cleanup: 0,
        },
        stage_unknown_clock: 0,
        longest_op: render::LongestOpEvidence {
            stage: Some("attach"),
            op: Some("attach_dynamic_loader"),
            duration_ms: Some(7),
        },
        inter_drain_gap: render::InterDrainGapEvidence {
            samples: 6693,
            p50_ms: Some(2),
            p99_ms: Some(2),
            max_ms: Some(2),
        },
        newcomer_queue: render::NewcomerQueueEvidence {
            admitted: 0,
            max_admitted_age_ms: None,
            mean_admitted_age_ms: None,
            pending: 3,
            oldest_pending_age_ms: Some(12),
            dropped: 0,
            max_dropped_age_ms: None,
            ..Default::default()
        },
        tail_publishes: 0,
        tail_skips: 14,
        resource: render::ResourceEvidence {
            start: rss(32524),
            readiness: rss(65684),
            end: rss(74068),
            max_rss_kb: Some(74068),
            ..Default::default()
        },
        ..Default::default()
    };
    let lines = timing_summary_lines(&scheduling);
    assert!(lines.len() >= 3, "one long line became several: {lines:?}");
    for line in &lines {
        assert!(
            line.starts_with("p11scope: timing: "),
            "every line stays prefixed: {line:?}"
        );
        assert!(
            line.len() <= 160,
            "every line stays short enough to read: {line:?}"
        );
    }
    assert!(
        lines
            .iter()
            .any(|line| line.contains("pending 3 (oldest 12ms)")),
        "the oracle substring stays on one physical line: {lines:?}"
    );
    let joined = lines.join("\n");
    for token in [
        "scan=6ms",
        "cleanup=0ms",
        "no stage=0ms",
        "unknown-clock spans: 0",
        "longest op: attach/attach_dynamic_loader@7ms",
        "2ms/2ms/2ms (6693 samples)",
        "tails: 0 published, 14 skipped",
        "rss start/readiness/end/max: 32524/65684/74068/74068 kB",
    ] {
        assert!(joined.contains(token), "token survives the wrap: {token}");
    }
}
fn spawn(program: &str, args: &[&str]) -> OwnedChild {
    OwnedChild::spawn(
        OsString::from(program),
        args.iter().map(OsString::from).collect(),
    )
    .unwrap()
}
fn wait_for_session_leader(child: &OwnedChild) {
    let deadline = Instant::now() + Duration::from_secs(2);
    while unsafe { libc::getsid(child.pid() as libc::pid_t) } != child.pid() as libc::pid_t {
        assert!(
            Instant::now() < deadline,
            "child never entered its private session"
        );
        std::thread::sleep(Duration::from_millis(1));
    }
}
fn wait_until(predicate: impl FnMut() -> bool, message: &str) {
    wait_until_with_timeout(predicate, Duration::from_secs(2), message);
}
fn wait_until_with_timeout(mut predicate: impl FnMut() -> bool, timeout: Duration, message: &str) {
    let deadline = Instant::now() + timeout;
    while !predicate() {
        assert!(Instant::now() < deadline, "{message}");
        std::thread::sleep(Duration::from_millis(1));
    }
}
fn duplicate_fd(fd: BorrowedFd<'_>) -> OwnedFd {
    // SAFETY: F_DUPFD_CLOEXEC duplicates the retained live descriptor and
    // returns a separately owned descriptor on success.
    let duplicate = unsafe { libc::fcntl(fd.as_raw_fd(), libc::F_DUPFD_CLOEXEC, 3) };
    assert!(
        duplicate >= 0,
        "duplicating the original pidfd: {}",
        io::Error::last_os_error()
    );
    // SAFETY: successful F_DUPFD_CLOEXEC returned a new owned descriptor.
    unsafe { OwnedFd::from_raw_fd(duplicate) }
}
fn original_child_is_stopped(pidfd: BorrowedFd<'_>) -> bool {
    // SAFETY: zeroed siginfo_t is the documented waitid output buffer.
    let mut info: libc::siginfo_t = unsafe { std::mem::zeroed() };
    // SAFETY: P_PIDFD consumes only the borrowed descriptor value and
    // WNOWAIT observes without consuming the eventual exit status.
    let waited = unsafe {
        libc::waitid(
            libc::P_PIDFD,
            pidfd.as_raw_fd() as libc::id_t,
            &mut info,
            libc::WSTOPPED | libc::WNOWAIT | libc::WNOHANG,
        )
    };
    assert_eq!(
        waited,
        0,
        "observing stopped original child: {}",
        io::Error::last_os_error()
    );
    // SAFETY: waitid initialized the CLD_STOPPED siginfo union fields.
    unsafe {
        info.si_pid() != 0 && info.si_code == libc::CLD_STOPPED && info.si_status() == libc::SIGSTOP
    }
}

fn release_for_cancellation_regression(
    child: &mut OwnedChild,
    deadline: Instant,
    signals: &SignalState,
    pending: impl FnMut(),
) -> String {
    match child.release_until_with_pending(deadline, || signals.first_signal(), pending) {
        Ok(()) => "exec".into(),
        Err(ExecHandoffError::Exec(error)) => format!("exec-error({})", error.errno),
        Err(ExecHandoffError::Cancelled(signal)) => format!("cancelled({signal})"),
        Err(ExecHandoffError::Deadline) => "deadline".into(),
        Err(ExecHandoffError::Io { phase, source }) => format!("io({phase}: {source})"),
    }
}

fn rescue_original_pidfd(fd: i32, rescued: &std::sync::atomic::AtomicBool) -> io::Result<()> {
    rescued.store(true, Ordering::SeqCst);
    // SAFETY: the caller supplies the retained original pidfd; the syscall
    // borrows it only for this exact-child signal operation.
    let sent = unsafe {
        libc::syscall(
            libc::SYS_pidfd_send_signal,
            fd,
            libc::SIGKILL,
            std::ptr::null::<libc::siginfo_t>(),
            0,
        )
    };
    if sent == 0 {
        Ok(())
    } else {
        Err(io::Error::last_os_error())
    }
}

#[test]
fn stopped_preexec_release_observes_actual_sigterm_before_rescue() {
    let _signal_guard = ActualSignalTestGuard::hold();
    let signals = install_stop_flag().unwrap();
    let directory = tempfile::tempdir().unwrap();
    let marker = directory.path().join("ran");
    let mut child = spawn("/usr/bin/touch", &[marker.to_str().unwrap()]);
    wait_for_session_leader(&child);
    let rescue_pidfd = duplicate_fd(child.pin().pidfd().unwrap());
    child.pin().send_signal(libc::SIGSTOP).unwrap();
    wait_until(
        || original_child_is_stopped(rescue_pidfd.as_fd()),
        "the original child never entered the stopped pre-exec state",
    );
    assert!(!marker.exists());

    let release_returned = Arc::new(std::sync::atomic::AtomicBool::new(false));
    let rescued = Arc::new(std::sync::atomic::AtomicBool::new(false));
    let cleanup_done = Arc::new(std::sync::atomic::AtomicBool::new(false));
    let release_returned_for_rescue = Arc::clone(&release_returned);
    let rescued_for_thread = Arc::clone(&rescued);
    let cleanup_done_for_rescue = Arc::clone(&cleanup_done);
    let rescue = std::thread::spawn(move || -> io::Result<()> {
        let release_deadline = Instant::now() + Duration::from_millis(150);
        while !release_returned_for_rescue.load(Ordering::SeqCst)
            && Instant::now() < release_deadline
        {
            std::thread::sleep(Duration::from_millis(1));
        }
        if !release_returned_for_rescue.load(Ordering::SeqCst) {
            rescue_original_pidfd(rescue_pidfd.as_raw_fd(), &rescued_for_thread)?;
        }
        let cleanup_deadline = Instant::now() + Duration::from_secs(2);
        while !cleanup_done_for_rescue.load(Ordering::SeqCst) && Instant::now() < cleanup_deadline {
            std::thread::sleep(Duration::from_millis(1));
        }
        if !cleanup_done_for_rescue.load(Ordering::SeqCst) {
            rescue_original_pidfd(rescue_pidfd.as_raw_fd(), &rescued_for_thread)?;
        }
        Ok(())
    });

    let (released_tx, released_rx) = std::sync::mpsc::sync_channel(1);
    let (pending_tx, pending_rx) = std::sync::mpsc::sync_channel(1);
    let signals_for_release = Arc::clone(&signals);
    let release_returned_for_thread = Arc::clone(&release_returned);
    let release = std::thread::spawn(move || {
        let result = release_for_cancellation_regression(
            &mut child,
            Instant::now() + Duration::from_secs(1),
            &signals_for_release,
            || {
                let _ = pending_tx.try_send(());
            },
        );
        release_returned_for_thread.store(true, Ordering::SeqCst);
        released_tx.send((result, child)).unwrap();
    });
    pending_rx
        .recv_timeout(Duration::from_secs(1))
        .expect("release never reached the actual exec-reader pending boundary");
    // SAFETY: SIGTERM is handled by the installed atomic-only handler.
    assert_eq!(unsafe { libc::raise(libc::SIGTERM) }, 0);
    let (result, mut child) = released_rx
        .recv_timeout(Duration::from_secs(2))
        .expect("release did not return even after retained-pidfd rescue");
    assert_eq!(signals.first_signal(), Some(libc::SIGTERM));
    let exit = settle_after_signal_with_grace(&mut child, &signals, Duration::from_millis(20))
        .expect("settling the exact original child after release cancellation");
    cleanup_done.store(true, Ordering::SeqCst);
    release.join().unwrap();
    rescue.join().unwrap().unwrap();

    assert!(
        !rescued.load(Ordering::SeqCst),
        "old release loop required retained-original-pidfd rescue; result after rescue was {result}"
    );
    assert_eq!(result, "cancelled(15)");
    assert_eq!(exit, ChildOutcome::Exited(128 + libc::SIGKILL));
    assert!(child.is_reaped());
    assert!(!marker.exists());
}

#[test]
fn rescue_accounting_precedes_and_retains_signal_failure() {
    let rescued = std::sync::atomic::AtomicBool::new(false);
    let error = rescue_original_pidfd(-1, &rescued).unwrap_err();
    assert!(rescued.load(Ordering::SeqCst));
    assert_eq!(error.raw_os_error(), Some(libc::EBADF));
}

#[test]
fn pending_cancellation_never_releases_the_owned_command() {
    let directory = tempfile::tempdir().unwrap();
    let marker = directory.path().join("ran");
    let mut child = spawn("/usr/bin/touch", &[marker.to_str().unwrap()]);
    let signals = SignalState::new();
    signals.observe(libc::SIGINT);

    assert!(matches!(
        child.release_until(Instant::now() + Duration::from_secs(1), || signals
            .first_signal()),
        Err(ExecHandoffError::Cancelled(libc::SIGINT))
    ));
    let exit = child
        .terminate_with_grace(Duration::from_millis(20))
        .unwrap();

    assert!([127, 128 + libc::SIGTERM, 128 + libc::SIGKILL].contains(&exit));
    assert!(child.is_reaped());
    assert!(!child.released);
    assert!(!marker.exists());
    assert!(child.hand_off_running().is_err());
}

#[test]
fn stopped_preexec_handoff_deadline_is_independent_and_settles_exact_child() {
    let directory = tempfile::tempdir().unwrap();
    let marker = directory.path().join("ran");
    let mut child = spawn("/usr/bin/touch", &[marker.to_str().unwrap()]);
    wait_for_session_leader(&child);
    child.pin().send_signal(libc::SIGSTOP).unwrap();
    wait_until(
        || original_child_is_stopped(child.pin().pidfd().unwrap()),
        "the original child never stopped behind the barrier",
    );
    let started = Instant::now();
    assert!(matches!(
        child.release_until(started + Duration::from_millis(40), || None),
        Err(ExecHandoffError::Deadline)
    ));
    assert!(started.elapsed() < Duration::from_millis(500));
    assert!(!child.released);
    assert!(child.hand_off_running().is_err());

    assert_eq!(
        child
            .terminate_with_grace(Duration::from_millis(20))
            .unwrap(),
        128 + libc::SIGKILL
    );
    assert!(child.is_reaped());
    assert!(!marker.exists());
}
