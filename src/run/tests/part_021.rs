
/// `run` owns its stop signals before it forks: the flag install is
/// the first statement of `run_owned`, so a signal during the owned
/// startup below is observed at the first poll instead of hitting
/// the default disposition. Install-before-inner is also enforced
/// by construction — `run_owned` is the only caller of
/// `run_owned_inner`, which takes the installed flag as a
/// parameter — so this tripwire guards only against a slow step
/// being added ahead of the install.
#[test]
fn run_owns_stop_signals_before_fork() {
    let item = crate::test_support::split_sources::item_body("src/run.rs", "fn run_owned");
    let body = item
        .split_once("pub fn run_owned(args: &RunArgs) -> Result<OwnedRunOutcome> {")
        .unwrap()
        .1;
    let first = body
        .lines()
        .map(str::trim)
        .find(|line| !line.is_empty() && !line.starts_with("//"))
        .unwrap();
    assert!(
        first.contains("install_stop_flag()"),
        "run must own stop signals before its first step: {first}"
    );
    // Install-before-inner is by construction: the only production
    // caller passes the installed flag in, so no caller can reach
    // the fork without it.
    let _ = crate::test_support::split_sources::item_body("src/run.rs", "fn run_owned_inner");
    assert_eq!(
        item.matches("run_owned_inner(").count(),
        1,
        "run_owned must stay the only caller of run_owned_inner (def + call)"
    );
    absent_elsewhere(
        "run_owned_inner(",
        &["fn run_owned"],
        "run_owned must stay the only caller of run_owned_inner (def + call)",
    );
}

/// The stop flag is installed before the first slow startup step
/// and every stage checks it before attach: a signal in the
/// policy/pidns/view/host/preflight/discovery window ends startup
/// with the named error, never the default disposition.
#[test]
fn capture_checks_each_startup_stage_before_attach() {
    let body = crate::test_support::split_sources::item_body("src/run.rs", "fn capture_with_host");
    let at = |needle: &str| {
        assert_eq!(body.matches(needle).count(), 1, "{needle}");
        body.find(needle).unwrap()
    };
    let install = at("install_stop_flag()");
    let policy = at("capture_policy(");
    assert!(
        install < policy,
        "stop flag installed after the first startup step"
    );
    let attach = at("start_session(");
    for stage in [
        "Policy",
        "Pidns",
        "NamedView",
        "HostProbe",
        "UretprobePreflight",
        "Discovery",
    ] {
        let check = at(&format!(
            "refuse_if_interrupted_at_stage(&stop, StartupStage::{stage})"
        ));
        assert!(install < check, "{stage} checked before the flag exists");
        assert!(check < attach, "{stage} checked only after attach");
    }
}

/// Exercises the interrupt path directly, with no real signal sent:
/// once the flag `signal_hook::flag::register` would set is set, a
/// capture loop must stop on the very next tick regardless of
/// `--duration` — the same "stop, then finalize" branch a real
/// SIGINT drives.
#[test]
fn should_stop_on_interrupt_regardless_of_duration() {
    let interrupted = SignalState::new();
    assert!(!should_stop(&interrupted, Duration::from_secs(0), None));
    assert!(!should_stop(
        &interrupted,
        Duration::from_secs(0),
        Some(Duration::from_secs(3600))
    ));

    interrupted.observe(libc::SIGINT);
    assert!(
        should_stop(&interrupted, Duration::from_secs(0), None),
        "no --duration set at all"
    );
    assert!(
        should_stop(
            &interrupted,
            Duration::from_secs(0),
            Some(Duration::from_secs(3600))
        ),
        "must stop immediately even mid-way through a long --duration"
    );
}

#[test]
fn should_stop_still_honors_duration_elapsing_without_an_interrupt() {
    let interrupted = SignalState::new();
    assert!(should_stop(
        &interrupted,
        Duration::from_secs(10),
        Some(Duration::from_secs(5))
    ));
    // The boundary itself ends the loop: at exactly the duration
    // the interval has elapsed.
    assert!(should_stop(
        &interrupted,
        Duration::from_secs(5),
        Some(Duration::from_secs(5))
    ));
    assert!(!should_stop(
        &interrupted,
        Duration::from_secs(4),
        Some(Duration::from_secs(5))
    ));
}

/// Stall notes fire on drops, then stay quiet for five seconds so a
/// sustained stall does not flood stderr.
#[test]
fn sink_notes_fire_once_per_quiet_window() {
    let drops = crate::sink::SinkDrops {
        timeouts: 1,
        dropped_bytes: 10,
        stall_ms: 250,
        cancelled_sheds: 0,
    };
    let idle = crate::sink::SinkDrops::default();
    let noted = Instant::now();
    assert!(sink_note_due(&drops, None, noted));
    assert!(!sink_note_due(&idle, None, noted));
    assert!(!sink_note_due(
        &drops,
        Some(noted),
        noted + Duration::from_secs(1)
    ));
    assert!(sink_note_due(
        &drops,
        Some(noted),
        noted + Duration::from_secs(5)
    ));
}

/// Buffering is transparent: bytes through a buffered sink flush out
/// verbatim, so batching trace writes cannot garble the stream.
#[test]
fn buffered_sink_preserves_bytes_verbatim() {
    let mut direct = Vec::new();
    let mut buffered = buffered_sink(Vec::new());
    for line in ["CAPTURE privacy=allowlisted\n", "LOST 3 events\n"] {
        direct.write_all(line.as_bytes()).unwrap();
        buffered.write_all(line.as_bytes()).unwrap();
    }
    buffered.flush().unwrap();
    assert_eq!(buffered.into_inner().unwrap(), direct);
}

/// A real SIGTERM (raised in-process after the handler is installed) sets
/// the same stop flag Ctrl-C sets, so `should_stop` returns true on the
/// next tick instead of the default disposition killing the capture
/// mid-write.
#[test]
fn sigterm_sets_the_stop_flag() {
    let _signal_guard = ActualSignalTestGuard::hold();
    let stop = install_stop_flag().unwrap();
    assert!(!should_stop(&stop, Duration::ZERO, None));
    // SAFETY: raise() with a handled signal; the handler only sets atomics.
    assert_eq!(unsafe { libc::raise(libc::SIGTERM) }, 0);
    assert!(should_stop(&stop, Duration::ZERO, None));
    assert_eq!(stop.first_signal(), Some(libc::SIGTERM));
    assert_eq!(stop.sigint_deliveries(), 0);
}

/// The pause coordinator's cancellation reads the same stop flag
/// the loops poll: an accepted stop cancels a bounded pause cycle
/// instead of sleeping through it.
#[test]
fn pause_cancellation_follows_the_stop_flag() {
    let quiet = SignalState::new();
    assert_eq!(cancelled_by(&quiet)(), Ok(false));
    let interrupted = SignalState::new();
    interrupted.observe(libc::SIGTERM);
    assert_eq!(cancelled_by(&interrupted)(), Ok(true));
}

/// S5/S9 twin: the final stdout report after the stop that ended
/// capture. The observed stop raises the shared cancel flag, so a
/// stalled reader gets a prompt bounded shed — whatever fits is
/// delivered first, the rest drops with counters — instead of a
/// waited-out flush. The shed never fails the flush itself: drops
/// surface through counters, not errors.
#[test]
fn final_stdout_after_a_stop_sheds_a_stalled_reader_with_counters() {
    use crate::sink::SinkWriter;
    use std::io::Write as _;
    use std::os::unix::net::UnixStream;
    // The loop-ending stop, observed before the final publish.
    let interrupted = SignalState::new();
    interrupted.observe(libc::SIGINT);
    // A stalled reader: fill the pipe, then hold it.
    let (writer, reader) = UnixStream::pair().unwrap();
    let mut filler = writer.try_clone().unwrap();
    filler.set_nonblocking(true).unwrap();
    let chunk = vec![7u8; 65536];
    while filler.write(&chunk).is_ok() {}
    drop(filler);
    let mut sink = SinkWriter::new(writer).unwrap();
    sink.watch_stop(interrupted.stop_token());
    sink.begin_tick(Duration::from_millis(250));
    let payload = vec![8u8; 4096];
    sink.write_all(&payload).unwrap();
    sink.flush().unwrap();
    let drops = sink.take_drops();
    assert_eq!(drops.timeouts, 1);
    assert_eq!(drops.dropped_bytes, payload.len() as u64);
    assert_eq!(
        drops.cancelled_sheds, 1,
        "a stopped final flush must take the cancel path, not the budget path"
    );
    drop(reader);
}

/// Capture stdout construction stays centralized: every production
/// capture sink is built by a watched constructor (wired inside,
/// pinned behaviorally), the capture opener wires what `open`
/// returns, and no raw sink construction remains in this file's
/// production code — a new unwired sink fails these counts. The
/// discovery engine keeps its single direct wiring (it defers
/// remaining frame work on stop; shedding is the sinks' job).
/// Stop tokens flow only from the single stop state: the token
/// type is minted in one place and the state itself is built
/// once. Comment lines are discounted like the architecture
/// guards, so commenting out a call fails instead of passing.
#[test]
fn capture_stdout_construction_stays_watched_and_counted() {
    use crate::test_support::split_sources as ss;
    let count_in = |item: &str, needle: &str| {
        code_lines(ss::item_body("src/run.rs", item))
            .iter()
            .filter(|line| line.contains(needle))
            .count()
    };
    // The two handoff seals build watched stdout sinks; the opener
    // and the trace fallback build watched null sinks.
    for item in [
        "fn seal_owned_handoff_profile",
        "fn seal_owned_handoff_trace",
    ] {
        assert_eq!(
            count_in(item, "watched_stdout_sink("),
            1,
            "seal constructions"
        );
    }
    for item in ["fn open_capture_stdout", "fn seal_owned_handoff_trace"] {
        assert_eq!(
            count_in(item, "watched_null_sink("),
            1,
            "null-fallback constructions"
        );
    }
    absent_elsewhere(
        "watched_stdout_sink(",
        &[
            "fn seal_owned_handoff_profile",
            "fn seal_owned_handoff_trace",
        ],
        "seal constructions",
    );
    absent_elsewhere(
        "watched_null_sink(",
        &["fn open_capture_stdout", "fn seal_owned_handoff_trace"],
        "null-fallback constructions",
    );
    // No raw sink construction survives in production: a bypass
    // mutant adding any of these fails here.
    // No bare sink calls: every `stdout_sink(`/`null_sink(` occurrence
    // sits inside a `watched_` one, so the two totals pin the zero bare
    // remainder (each watched call contributes exactly one raw match).
    ss::assert_count_in_run("stdout_sink(", 2, "watched stdout sinks");
    ss::assert_count_in_run("watched_stdout_sink(", 2, "watched stdout sinks");
    ss::assert_count_in_run("null_sink(", 2, "watched null sinks");
    ss::assert_count_in_run("watched_null_sink(", 2, "watched null sinks");
    ss::assert_absent_in_run("SinkWriter::new(", "raw SinkWriter::new(");
    ss::assert_absent_in_run("sink_on_fd(", "dashboard-only sink_on_fd(");
    ss::assert_absent_in_run("without_flag_change(", "raw without_flag_change(");
    // The opener wires whatever `open` returns with the token it
    // was passed (never unwrapped: sinks hold the token opaquely),
    // and the engine keeps its single direct wiring with the exact
    // shared token. The engine call is a bare statement, so only an
    // exact full line matches it: a dead branch reindents, a comment
    // prefixes, and a fresh flag rewords — all fail. (Every other
    // wiring is a `let` binding whose removal or commenting breaks
    // compilation, or a watched constructor pinned behaviorally.)
    assert_eq!(
        count_in("fn run_loop", "set_cancel_flag("),
        1,
        "direct wirings"
    );
    assert_eq!(
        count_in("fn open_capture_stdout", "watch_stop("),
        1,
        "opener token wiring"
    );
    assert_eq!(
        code_lines(ss::item_body("src/run.rs", "fn run_loop"))
            .iter()
            .filter(|line| {
                line.len() - line.trim_start().len() == 4
                    && line.trim() == "engine.set_cancel_flag(interrupted.stop_token());"
            })
            .count(),
        1,
        "engine wiring as one live statement with the exact shared token"
    );
    absent_elsewhere("set_cancel_flag(", &["fn run_loop"], "direct wirings");
    absent_elsewhere(
        "watch_stop(",
        &["fn open_capture_stdout"],
        "opener token wiring",
    );
    // Tokens originate only in `stop_token` (the struct definition
    // plus its single construction): fabricating one anywhere else
    // in this file fails here, and other modules cannot name the
    // private field at all.
    let _ = ss::item_body("src/run.rs", "struct StopToken");
    assert_eq!(
        count_in("SignalState::stop_token", "StopToken("),
        1,
        "token mint sites"
    );
    absent_elsewhere(
        "StopToken(",
        &["SignalState::stop_token"],
        "token mint sites",
    );
    // Exactly one production stop state exists (the install in
    // `install_stop_flag_for`); the other three constructions are
    // the cfg(test) loop helper and the two cfg(test) token
    // minters, which a production decoy state would push to five.
    for item in [
        "fn install_stop_flag_for",
        "fn run_profile_loop_for_test",
        "fn mint_test_stop_token",
        "fn mint_observable_test_stop",
    ] {
        assert_eq!(
            count_in(item, "SignalState::new()"),
            1,
            "stop-state constructions"
        );
    }
    absent_elsewhere(
        "SignalState::new()",
        &[
            "fn install_stop_flag_for",
            "fn run_profile_loop_for_test",
            "fn mint_test_stop_token",
            "fn mint_observable_test_stop",
        ],
        "stop-state constructions",
    );
}

/// The engine takes the shared stop flag before the capture
/// dispatch, so discovery can see a stop while the capture runs.
/// Wiring moved after the dispatch fails here (moved-late mutant).
#[test]
fn engine_takes_the_stop_flag_before_the_capture_dispatch() {
    let body = crate::test_support::split_sources::item_body("src/run.rs", "fn run_loop");
    let wire = body
        .find("engine.set_cancel_flag(interrupted.stop_token());")
        .expect("engine wiring exists");
    let dispatch = body
        .find("let evidence = match kind {")
        .expect("capture dispatch exists");
    assert!(
        wire < dispatch,
        "engine wiring moved after the capture dispatch"
    );
}

/// A stop observed on a capture tick ends the loop by signal —
/// over an already-elapsed duration too — so the terminal path
/// below seals the report for a signal end. No stop, no end.
#[test]
fn capture_end_maps_an_observed_stop_to_a_signal_end() {
    let engine = Engine::empty_for_test();
    let duration = Some(Duration::from_secs(1));
    let interrupted = SignalState::new();
    interrupted.observe(libc::SIGINT);
    for elapsed in [Duration::ZERO, Duration::from_secs(5)] {
        assert!(
            matches!(
                capture_end(&engine, None, &interrupted, elapsed, duration).unwrap(),
                Some(CaptureEnd::Signal)
            ),
            "a stop at elapsed {elapsed:?} must end by signal"
        );
    }
    let quiet = SignalState::new();
    assert!(
        capture_end(&engine, None, &quiet, Duration::ZERO, duration)
            .unwrap()
            .is_none(),
        "no stop and no elapsed duration must not end the loop"
    );
}

/// Reads one signal's current disposition without changing it.
fn signal_disposition(signal: libc::c_int) -> libc::sighandler_t {
    // SAFETY: zeroed sigaction is the documented output buffer, and a
    // null new action reads the current disposition without installing.
    let mut current: libc::sigaction = unsafe { std::mem::zeroed() };
    let read = unsafe { libc::sigaction(signal, std::ptr::null(), &mut current) };
    assert_eq!(read, 0, "reading the disposition of signal {signal}");
    current.sa_sigaction
}

/// Sets one signal's disposition to `SIG_DFL` or `SIG_IGN` only.
fn set_disposition(signal: libc::c_int, disposition: libc::sighandler_t) {
    // SAFETY: zeroed sigaction with an empty mask and no flags, naming
    // only the default or ignore disposition for a valid signal.
    let mut action: libc::sigaction = unsafe { std::mem::zeroed() };
    action.sa_sigaction = disposition;
    let installed = unsafe { libc::sigaction(signal, &action, std::ptr::null_mut()) };
    assert_eq!(installed, 0, "setting signal {signal} to {disposition}");
}

/// Restores a saved disposition when the scope ends, even on failure,
/// so one signal test cannot poison the next. The whole `sigaction` is
/// saved — handler, mask and flags — so the restore is exact
/// (PD-T7-M5). Best effort: a restore failure must not panic from
/// `Drop`.
struct RestoreDisposition {
    signal: libc::c_int,
    previous: libc::sigaction,
}

impl RestoreDisposition {
    fn save(signal: libc::c_int) -> Self {
        Self {
            signal,
            previous: full_sigaction(signal),
        }
    }
}

impl Drop for RestoreDisposition {
    fn drop(&mut self) {
        // SAFETY: the saved action came from a live `sigaction` read of
        // the same signal.
        unsafe {
            libc::sigaction(self.signal, &self.previous, std::ptr::null_mut());
        }
    }
}

fn full_sigaction(signal: libc::c_int) -> libc::sigaction {
    // SAFETY: as in `signal_disposition`: a read-only query.
    let mut current: libc::sigaction = unsafe { std::mem::zeroed() };
    let read = unsafe { libc::sigaction(signal, std::ptr::null(), &mut current) };
    assert_eq!(read, 0, "reading the disposition of signal {signal}");
    current
}

/// PD-T7-M5: the guard restores the whole saved `sigaction` — handler,
/// mask and flags — not the handler alone with a zeroed mask/flags.
#[test]
fn restore_disposition_restores_the_whole_saved_sigaction() {
    let _signal_guard = ActualSignalTestGuard::hold();
    // SIGUSR2: no p11scope path installs or reads it.
    let signal = libc::SIGUSR2;
    let original = full_sigaction(signal);
    // SAFETY: a valid ignore action with one mask bit and SA_RESTART.
    let mut custom: libc::sigaction = unsafe { std::mem::zeroed() };
    custom.sa_sigaction = libc::SIG_IGN;
    custom.sa_flags = libc::SA_RESTART;
    unsafe {
        libc::sigemptyset(&mut custom.sa_mask);
        libc::sigaddset(&mut custom.sa_mask, libc::SIGUSR1);
        assert_eq!(libc::sigaction(signal, &custom, std::ptr::null_mut()), 0);
    }
    {
        let _restore = RestoreDisposition::save(signal);
        set_disposition(signal, libc::SIG_DFL);
    }
    let restored = full_sigaction(signal);
    // SAFETY: put the test process back exactly as it was.
    unsafe {
        libc::sigaction(signal, &original, std::ptr::null_mut());
    }
    assert_eq!(restored.sa_sigaction, libc::SIG_IGN);
    assert_ne!(restored.sa_flags & libc::SA_RESTART, 0, "flags dropped");
    assert_eq!(
        unsafe { libc::sigismember(&restored.sa_mask, libc::SIGUSR1) },
        1,
        "mask dropped"
    );
}

/// One full `/proc/<pid>/status` signal mask (`SigCgt`, `SigIgn`).
fn signal_mask(pid: &str, field: &str) -> u64 {
    let status = std::fs::read_to_string(format!("/proc/{pid}/status")).unwrap();
    let mask = status
        .lines()
        .find_map(|line| line.strip_prefix(field)?.strip_prefix(':'))
        .unwrap_or_else(|| panic!("/proc/{pid}/status has no {field}"));
    u64::from_str_radix(mask.trim(), 16).unwrap()
}

/// Whether this process currently ignores SIGHUP, via `/proc`.
fn sighup_ignored_in_own_status() -> bool {
    let status = std::fs::read_to_string("/proc/self/status").unwrap();
    let mask = status
        .lines()
        .find_map(|line| line.strip_prefix("SigIgn:"))
        .expect("/proc/self/status has no SigIgn");
    u64::from_str_radix(mask.trim(), 16).unwrap() & (1 << (libc::SIGHUP - 1)) != 0
}

/// F-T4-4: a real SIGHUP (raised in-process after the handler is
/// installed) stops a capture through exactly the SIGTERM path: the
/// same recorded identity, the same forwarded signal, the same exit
/// status — and a child the pause holds stopped is resumed first, so
/// it dies by the forwarded SIGTERM (143) instead of stranding in T
/// or burning grace into SIGKILL (137).
#[test]
fn sighup_stops_the_capture_like_sigterm_and_resumes_a_held_child() {
    let _signal_guard = ActualSignalTestGuard::hold();
    // Never depend on the runner's inherited dispositions: the suite
    // itself may run under a SIGHUP-ignoring parent. Only an ignore is
    // reset — signal_hook installs its OS handler once per process, so
    // a raw reset to default after another test installed would
    // silently disarm the hangup while the registry still claims it.
    if signal_disposition(libc::SIGHUP) == libc::SIG_IGN {
        set_disposition(libc::SIGHUP, libc::SIG_DFL);
    }
    let stop = install_stop_flag().unwrap();
    let caught = signal_disposition(libc::SIGHUP);
    assert!(
        caught != libc::SIG_DFL && caught != libc::SIG_IGN,
        "SIGHUP must be caught before a real hangup is raised at this process"
    );
    assert!(!should_stop(&stop, Duration::ZERO, None));
    let fixture_dir = tempfile::tempdir().unwrap();
    let sleeper = build_sleeper(fixture_dir.path());
    let sleeper = sleeper.to_str().unwrap();
    let mut child = spawn(sleeper, &[]);
    child.release().unwrap();
    // SAFETY: signals the exact owned child only, never this process
    // group; the hangup below goes to this thread via raise().
    unsafe { libc::kill(child.pid() as libc::pid_t, libc::SIGSTOP) };
    wait_until(
        || child_is_stopped(child.pid()),
        "the fixture child never entered the stopped state",
    );
    // SAFETY: raise() with a handled signal; the handler only sets atomics.
    assert_eq!(unsafe { libc::raise(libc::SIGHUP) }, 0);
    assert!(should_stop(&stop, Duration::ZERO, None));
    assert_eq!(stop.first_signal(), Some(libc::SIGTERM));
    assert_eq!(stop.sigint_deliveries(), 0);
    assert!(stop.cancel_flag().load(Ordering::SeqCst));
    assert_eq!(
        settle_after_signal_with_grace(&mut child, &stop, Duration::from_millis(300)).unwrap(),
        ChildOutcome::Exited(128 + libc::SIGTERM)
    );
    assert!(child.is_reaped());
}

/// F-T4-4: the hangup-install decision installs over the default
/// disposition and preserves an inherited ignore. Pure, so no real
/// hangup is needed.
#[test]
fn hangup_handler_installs_over_the_default_disposition_only() {
    assert!(should_install_hangup_handler(libc::SIG_DFL));
    assert!(!should_install_hangup_handler(libc::SIG_IGN));
}

/// F-T4-4: an inherited SIGHUP ignore (`nohup`) survives the stop-flag
/// install: the hangup handler is installed only over the default
/// disposition, so the capture keeps running after logout. No real
/// hangup is sent; the disposition is read back directly.
#[test]
fn inherited_sighup_ignore_survives_stop_flag_install() {
    let _signal_guard = ActualSignalTestGuard::hold();
    let _restore = RestoreDisposition::save(libc::SIGHUP);
    set_disposition(libc::SIGHUP, libc::SIG_IGN);
    let _stop = install_stop_flag().unwrap();
    assert_eq!(
        signal_disposition(libc::SIGHUP),
        libc::SIG_IGN,
        "installing the stop flag must not replace an inherited SIGHUP ignore"
    );
    assert!(
        sighup_ignored_in_own_status(),
        "SigIgn lost the SIGHUP bit across the stop-flag install"
    );
}

/// The capture twin of the inventory #11 test: a failed
/// stop-handler registration fails startup with a named error,
/// never a silent drop. An invalid signal stands in for an
/// uninstallable one.
#[test]
fn install_stop_flag_names_a_failed_handler_registration() {
    let error = match install_stop_flag_for(&[-1]) {
        Ok(_) => panic!("installing a handler for an invalid signal must fail"),
        Err(error) => error,
    };
    let text = format!("{error:#}");
    assert!(text.contains("installing handler for signal -1"), "{text}");
}

/// Audit test 4: the inventory twin — an inherited SIGHUP ignore
/// survives the inventory stop-flag install, so `nohup p11scope
/// inventory ... &` keeps going after logout. A real hangup is
/// then ignored by the kernel and the run is not stopped.
#[test]
fn inventory_stop_flag_preserves_an_inherited_sighup_ignore() {
    let _signal_guard = ACTUAL_SIGNAL_TEST.lock().unwrap();
    let _restore = RestoreDisposition::save(libc::SIGHUP);
    set_disposition(libc::SIGHUP, libc::SIG_IGN);
    let flag = crate::inventory_dashboard::StopFlag::install().unwrap();
    assert_eq!(
        signal_disposition(libc::SIGHUP),
        libc::SIG_IGN,
        "installing the inventory stop flag must not replace an inherited SIGHUP ignore"
    );
    assert!(
        sighup_ignored_in_own_status(),
        "SigIgn lost the SIGHUP bit across the inventory stop-flag install"
    );
    // SAFETY: SIGHUP is ignored; the delivery is a no-op.
    assert_eq!(unsafe { libc::raise(libc::SIGHUP) }, 0);
    assert!(
        !flag.stopped(),
        "an ignored hangup must not stop the inventory run"
    );
}

/// #6: `note_outputs_attempted` answers whether a stop was already
/// counted — the detach hint reads `again` after a counted stop
/// and `twice` after a `--duration` end. The whole body runs in an
/// isolated child through the shared helper: an armed, counted
/// flag must never linger in the suite process, where a stray
/// hangup would exit it at once.
#[test]
fn note_outputs_attempted_reports_a_previously_counted_stop() {
    const TEST: &str = "run::tests::note_outputs_attempted_reports_a_previously_counted_stop";
    if !crate::test_support::isolation::enter(TEST, "note-counted-stop") {
        return;
    }
    // A duration end counts no stop: the hint reads `twice`. No
    // handlers installed, no signals raised.
    let fresh = crate::inventory_dashboard::StopFlag::test_without_handlers();
    assert!(!fresh.note_outputs_attempted());
    // A counted stop reads `again`.
    let flag = crate::inventory_dashboard::StopFlag::install().unwrap();
    // SAFETY: raising a signal whose handler is installed.
    unsafe { libc::raise(libc::SIGINT) };
    assert!(flag.stopped());
    assert!(flag.note_outputs_attempted());
}

/// F-T4-5: the owned command starts with SIGPIPE at its default. The
/// Rust runtime ignores SIGPIPE and an ignored disposition survives
/// `execve`, so without the reset the observed program sees EPIPE
/// errors instead of dying by SIGPIPE (and a shell cannot un-ignore
/// it) — unlike the same command under `std::process::Command`.
#[test]
fn owned_command_starts_with_default_sigpipe() {
    let fixture_dir = tempfile::tempdir().unwrap();
    let sleeper = build_sleeper(fixture_dir.path());
    let sleeper = sleeper.to_str().unwrap();
    let mut child = spawn(sleeper, &[]);
    child.release().unwrap();
    assert_eq!(
        signal_mask(&child.pid().to_string(), "SigIgn") & (1 << (libc::SIGPIPE - 1)),
        0,
        "the owned command inherited the observer's ignored SIGPIPE"
    );
    child.terminate_and_reap().unwrap();
}

/// Clears the captured startup dispositions when the scope ends, even
/// on failure, so one fidelity test cannot poison the next.
struct ClearStartupDispositions;

impl Drop for ClearStartupDispositions {
    fn drop(&mut self) {
        clear_startup_signal_dispositions_for_test();
    }
}

/// Fidelity rule: the owned command inherits exactly the dispositions
/// p11scope itself inherited for every signal p11scope changes. Under
/// an observer started with SIGHUP and SIGINT ignored, both stay
/// ignored in the child; started normally, none are. SIGPIPE is the
/// exception: it always resets to the default, matching
/// `std::process::Command`. The stop-flag install itself is not run
/// here: the child reads only the captured startup state.
#[test]
fn owned_command_inherits_ignored_stop_dispositions() {
    let _signal_guard = ActualSignalTestGuard::hold();
    let _restore_int = RestoreDisposition::save(libc::SIGINT);
    let _restore_hup = RestoreDisposition::save(libc::SIGHUP);
    let _clear_store = ClearStartupDispositions;
    let fixture_dir = tempfile::tempdir().unwrap();
    let sleeper = build_sleeper(fixture_dir.path());
    let sleeper = sleeper.to_str().unwrap();

    // An observer started with SIGHUP and SIGINT ignored.
    set_disposition(libc::SIGINT, libc::SIG_IGN);
    set_disposition(libc::SIGHUP, libc::SIG_IGN);
    capture_startup_signal_dispositions();
    let mut ignored = spawn(sleeper, &[]);
    ignored.release().unwrap();
    let ignored_mask = signal_mask(&ignored.pid().to_string(), "SigIgn");
    assert_eq!(
        ignored_mask & (1 << (libc::SIGINT - 1)),
        1 << (libc::SIGINT - 1),
        "the owned command lost the observer's inherited SIGINT ignore"
    );
    assert_eq!(
        ignored_mask & (1 << (libc::SIGHUP - 1)),
        1 << (libc::SIGHUP - 1),
        "the owned command lost the observer's inherited SIGHUP ignore"
    );
    assert_eq!(
        ignored_mask & (1 << (libc::SIGTERM - 1)),
        0,
        "the owned command ignores SIGTERM it did not inherit ignored"
    );
    assert_eq!(
        ignored_mask & (1 << (libc::SIGPIPE - 1)),
        0,
        "SIGPIPE must reset to default even under an ignoring observer"
    );
    ignored.terminate_and_reap().unwrap();

    // The same child started normally: nothing ignored.
    set_disposition(libc::SIGINT, libc::SIG_DFL);
    set_disposition(libc::SIGHUP, libc::SIG_DFL);
    capture_startup_signal_dispositions();
    let mut normal = spawn(sleeper, &[]);
    normal.release().unwrap();
    let normal_mask = signal_mask(&normal.pid().to_string(), "SigIgn");
    for signal in [libc::SIGINT, libc::SIGTERM, libc::SIGHUP, libc::SIGPIPE] {
        assert_eq!(
            normal_mask & (1 << (signal - 1)),
            0,
            "the normally started command ignores signal {signal}"
        );
    }
    normal.terminate_and_reap().unwrap();
}

/// Raw `sigaction` write for the forked fidelity observer, which must
/// not panic: sets one signal to `SIG_DFL` or `SIG_IGN`, reporting
/// success.
fn try_set_disposition(signal: libc::c_int, disposition: libc::sighandler_t) -> bool {
    // SAFETY: zeroed sigaction with an empty mask and no flags, naming
    // only the default or ignore disposition for a valid signal.
    let mut action: libc::sigaction = unsafe { std::mem::zeroed() };
    action.sa_sigaction = disposition;
    unsafe { libc::sigaction(signal, &action, std::ptr::null_mut()) == 0 }
}

/// Raw `sigaction` read for the forked fidelity observer: one signal's
/// current disposition, or `None` when unreadable.
fn try_signal_disposition(signal: libc::c_int) -> Option<libc::sighandler_t> {
    // SAFETY: zeroed sigaction is the documented output buffer, and a
    // null new action reads the current disposition without installing.
    let mut current: libc::sigaction = unsafe { std::mem::zeroed() };
    if unsafe { libc::sigaction(signal, std::ptr::null(), &mut current) } != 0 {
        return None;
    }
    Some(current.sa_sigaction)
}

/// One `/proc/<pid>/status` signal mask for the forked fidelity
/// observer, or `None` when the process is gone or the field is
/// unreadable.
fn try_signal_mask(pid: u32, field: &str) -> Option<u64> {
    let status = std::fs::read_to_string(format!("/proc/{pid}/status")).ok()?;
    let mask = status
        .lines()
        .find_map(|line| line.strip_prefix(field)?.strip_prefix(':'))?;
    u64::from_str_radix(mask.trim(), 16).ok()
}

/// Best-effort pipe write for the forked fidelity observer: raw `write`
/// on the borrowed descriptor, so no `File` borrow crosses the exit
/// closures. Short writes and errors are ignored — the exit code alone
/// fails the test; the report only carries diagnostics.
fn observer_write(fd: libc::c_int, bytes: &[u8]) {
    let mut written = 0;
    while written < bytes.len() {
        // SAFETY: fd is the live pipe writer; the slice pointer and
        // length name the unwritten tail.
        let done =
            unsafe { libc::write(fd, bytes[written..].as_ptr().cast(), bytes.len() - written) };
        if done <= 0 {
            break;
        }
        written += done as usize;
    }
}

/// Session-leader wait for the forked fidelity observer: true once the
/// pre-exec child has run `setsid` (after restoring its dispositions),
/// false on a 2 s deadline.
fn try_wait_for_session_leader(pid: u32) -> bool {
    let deadline = Instant::now() + Duration::from_secs(2);
    // SAFETY: getsid with a pid only.
    while unsafe { libc::getsid(pid as libc::pid_t) } != pid as libc::pid_t {
        if Instant::now() >= deadline {
            return false;
        }
        std::thread::sleep(Duration::from_millis(1));
    }
    true
}

/// The isolated observer's stand-in caught handler. `signal_hook`
/// installs its trampoline once per signal per process: when the test
/// binary already owns a signal, the fork child's `install_stop_flag`
/// only appends a registry action and the OS disposition stays as the
/// child set it. The child then pins this empty handler instead, so the
/// observer's spawn-time dispositions are deterministic (caught) in
/// every suite order. Nothing is ever delivered to it.
extern "C" fn isolated_observer_caught_shim(_signal: libc::c_int) {}

/// Pins the caught shim above on one signal for the forked fidelity
/// observer, reporting success.
fn pin_caught_shim(signal: libc::c_int) -> bool {
    // SAFETY: zeroed sigaction with an empty mask and no flags, naming
    // the empty shim for a valid signal.
    let mut action: libc::sigaction = unsafe { std::mem::zeroed() };
    action.sa_sigaction = isolated_observer_caught_shim as *const () as libc::sighandler_t;
    unsafe { libc::sigaction(signal, &action, std::ptr::null_mut()) == 0 }
}

/// Close every descriptor a raw fork of this multi-threaded test binary
/// inherited but stdio and the report pipe (DR-RUN-FD): a sibling test's
/// descriptors, an OwnedChild handoff pipe in flight included, would
/// otherwise stay open for as long as the fork child runs.
fn close_inherited_in_test_fork(writer: &File) {
    // SAFETY: called first in the fork child; raw syscalls on stack data.
    if let Err(errno) = unsafe { close_inherited_descriptors([writer.as_raw_fd()], true) } {
        // SAFETY: _exit runs no destructors and flushes nothing.
        unsafe { libc::_exit(100 + errno.clamp(0, 27)) };
    }
}
