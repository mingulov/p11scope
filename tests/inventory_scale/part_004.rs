
#[test]
fn churn_stop_waits_for_exits_after_backlog() {
    // Twin: a descheduled pump can consume pass 0 and pass 1 in one tick
    // before the kill signals land. The pre-kill pass 1 must not satisfy
    // the stop: only a later pass carrying both exit observations does.
    let dir = tmp("inventory-churn-guard-stop-backlog");
    let mut condition = scripted_churn_condition(&dir);
    std::fs::write(
        &condition.events,
        format!(
            "{}{}{}",
            guard_admitted_line(GUARD_CHURN_A),
            guard_pass_marker_line(0),
            guard_pass_marker_line(1)
        ),
    )
    .unwrap();
    std::fs::write(
        condition.ready.join("churn-c.ready"),
        format!("READY {}\n", GUARD_CHURN_C),
    )
    .unwrap();
    condition.pump();
    assert!(condition.killed, "kill latch fires on churn-A admission");
    assert_eq!(condition.kill_admitting_pass, Some(0));
    assert_eq!(condition.last_pass, Some(1));
    assert!(condition.churn_c.is_some(), "churn-C birth is visible");
    assert!(condition.exited.is_empty(), "no exit observed yet");
    assert!(
        !condition.settled_for_stop(),
        "a later pass without either exit observation must not stop"
    );
    let mut later = std::fs::read_to_string(&condition.events).unwrap();
    later.push_str(&guard_exit_line(GUARD_ANCHOR));
    later.push_str(&guard_exit_line(GUARD_CHURN_A));
    later.push_str(&guard_pass_marker_line(2));
    std::fs::write(&condition.events, later).unwrap();
    condition.pump();
    assert!(
        condition.settled_for_stop(),
        "both exits carried by a later pass stop the run"
    );
}

#[test]
fn churn_stop_needs_both_exits_not_one() {
    // Twin: a pass published after the kill request may have scanned
    // before the signals took effect. Zero exits, then one exit, must
    // each veto the stop on their own; only both exits stop it.
    let dir = tmp("inventory-churn-guard-stop-exits");
    let mut condition = scripted_churn_condition(&dir);
    std::fs::write(
        &condition.events,
        format!(
            "{}{}",
            guard_admitted_line(GUARD_CHURN_A),
            guard_pass_marker_line(0)
        ),
    )
    .unwrap();
    std::fs::write(
        condition.ready.join("churn-c.ready"),
        format!("READY {}\n", GUARD_CHURN_C),
    )
    .unwrap();
    condition.pump();
    assert!(condition.killed, "kill latch fires on churn-A admission");
    assert_eq!(condition.kill_admitting_pass, Some(0));
    let mut stream = std::fs::read_to_string(&condition.events).unwrap();
    stream.push_str(&guard_pass_marker_line(1));
    std::fs::write(&condition.events, &stream).unwrap();
    condition.pump();
    assert_eq!(condition.last_pass, Some(1));
    assert!(
        !condition.settled_for_stop(),
        "a post-request pass without exits must not stop"
    );
    stream.push_str(&guard_exit_line(GUARD_ANCHOR));
    stream.push_str(&guard_pass_marker_line(2));
    std::fs::write(&condition.events, &stream).unwrap();
    condition.pump();
    assert!(
        !condition.settled_for_stop(),
        "one exit observation must not stop without the other"
    );
    // Commit barrier: both exit rows alone are not a commit. The writer
    // flushes per line, so the rows and their marker land as separate
    // appends; the pump can read the rows and pause before the marker.
    {
        use std::io::Write as _;
        let mut file = std::fs::OpenOptions::new()
            .append(true)
            .open(&condition.events)
            .unwrap();
        file.write_all(guard_exit_line(GUARD_CHURN_A).as_bytes())
            .unwrap();
    }
    condition.pump();
    assert!(
        condition.exited.contains(&GUARD_ANCHOR) && condition.exited.contains(&GUARD_CHURN_A),
        "both exit rows are consumed before their marker"
    );
    assert_eq!(
        condition.exit_observing_pass, None,
        "both exit rows alone are not a commit"
    );
    assert!(
        !condition.settled_for_stop(),
        "both exit rows without their marker must not stop"
    );
    assert_eq!(
        condition.last_pass,
        Some(2),
        "no new pass commits before its marker"
    );
    {
        use std::io::Write as _;
        let mut file = std::fs::OpenOptions::new()
            .append(true)
            .open(&condition.events)
            .unwrap();
        file.write_all(guard_pass_marker_line(3).as_bytes())
            .unwrap();
    }
    condition.pump();
    assert_eq!(
        condition.exit_observing_pass,
        Some(3),
        "the ordinary marker commits the staged exits at pass 3"
    );
    assert!(
        condition.settled_for_stop(),
        "both exit observations stop the run"
    );
}

#[test]
fn churn_stop_refuses_exits_buffered_before_kill_request() {
    // Twin: both exits land buffered in the same tick as the admitting
    // row, before any kill request. The attempt latch fires, but the
    // pre-request deaths must not satisfy the stop, and a later marker
    // with no new observations must not commit them either — whether
    // the fixture identity check refuses the signals or (scripted)
    // reports success. The refused leg pins eligibility; the success
    // leg pins the pre-request baseline refusal.
    for signal_outcome in [false, true] {
        let dir = tmp(&format!(
            "inventory-churn-guard-stop-buffered-{signal_outcome}"
        ));
        let mut condition = scripted_churn_condition(&dir);
        condition.signal_outcome = Some(signal_outcome);
        std::fs::write(
            &condition.events,
            format!(
                "{}{}",
                guard_admitted_line(GUARD_ANCHOR),
                guard_pass_marker_line(0)
            ),
        )
        .unwrap();
        condition.pump();
        assert!(
            !condition.killed,
            "anchor admission alone leaves the kill latch clear (signals {signal_outcome})"
        );
        assert_eq!(condition.last_pass, Some(0));
        std::fs::write(
            condition.ready.join("churn-c.ready"),
            format!("READY {}\n", GUARD_CHURN_C),
        )
        .unwrap();
        let mut buffered = std::fs::read_to_string(&condition.events).unwrap();
        buffered.push_str(&guard_admitted_line(GUARD_CHURN_A));
        buffered.push_str(&guard_pass_marker_line(1));
        buffered.push_str(&guard_exit_line(GUARD_ANCHOR));
        buffered.push_str(&guard_exit_line(GUARD_CHURN_A));
        buffered.push_str(&guard_pass_marker_line(2));
        std::fs::write(&condition.events, &buffered).unwrap();
        condition.pump();
        assert!(
            condition.killed,
            "kill latch fires on churn-A admission (signals {signal_outcome})"
        );
        assert_eq!(condition.kill_admitting_pass, Some(1));
        assert_eq!(
            condition.kill_signalled, signal_outcome,
            "eligibility tracks the injected signal outcome"
        );
        assert!(condition.churn_c.is_some(), "churn-C birth is visible");
        assert!(
            condition.exited.contains(&GUARD_ANCHOR) && condition.exited.contains(&GUARD_CHURN_A),
            "both buffered exits are consumed in the request tick"
        );
        assert_eq!(
            condition.exit_observing_pass, None,
            "no pass observes post-request exits yet (signals {signal_outcome})"
        );
        assert!(
            !condition.settled_for_stop(),
            "exits committed before the kill request must not stop (signals {signal_outcome})"
        );
        buffered.push_str(&guard_pass_marker_line(3));
        std::fs::write(&condition.events, &buffered).unwrap();
        condition.pump();
        assert!(
            !condition.settled_for_stop(),
            "a later marker with no new observations must not commit pre-request deaths (signals {signal_outcome})"
        );
    }
}

#[test]
fn churn_stop_ignores_terminal_marker() {
    // Twin: a native stop batch can carry exits under a final marker
    // that scans nothing and reuses the last ordinary pass number. The
    // terminal commit must not satisfy the scan gate: no last-pass
    // move, no exit-observing latch, no stop.
    let dir = tmp("inventory-churn-guard-stop-terminal");
    let mut condition = scripted_churn_condition(&dir);
    std::fs::write(
        &condition.events,
        format!(
            "{}{}{}",
            guard_admitted_line(GUARD_CHURN_A),
            guard_pass_marker_line(0),
            guard_pass_marker_line(1)
        ),
    )
    .unwrap();
    std::fs::write(
        condition.ready.join("churn-c.ready"),
        format!("READY {}\n", GUARD_CHURN_C),
    )
    .unwrap();
    condition.pump();
    assert!(condition.killed, "kill latch fires on churn-A admission");
    assert_eq!(condition.kill_admitting_pass, Some(0));
    assert_eq!(condition.last_pass, Some(1));
    let mut terminal = std::fs::read_to_string(&condition.events).unwrap();
    terminal.push_str(&guard_exit_line(GUARD_ANCHOR));
    terminal.push_str(&guard_exit_line(GUARD_CHURN_A));
    terminal.push_str(&guard_terminal_marker_line(1));
    std::fs::write(&condition.events, &terminal).unwrap();
    condition.pump();
    assert!(
        condition.exited.contains(&GUARD_ANCHOR) && condition.exited.contains(&GUARD_CHURN_A),
        "both exits are consumed under the terminal marker"
    );
    assert_eq!(
        condition.last_pass,
        Some(1),
        "a terminal marker never advances the last pass"
    );
    assert_eq!(
        condition.exit_observing_pass, None,
        "a terminal marker cannot satisfy the scan gate"
    );
    assert!(
        !condition.settled_for_stop(),
        "exits under a terminal marker must not stop"
    );
}

#[test]
fn churn_pump_trips_rotation_tripwire_on_rename_regrow() {
    // Twin: rotation renames the file and a new file regrows. When the
    // regrown file is already at least as long as the consumed offset,
    // the length check alone misses the replacement; the device/inode
    // change must still latch `rotated`.
    let dir = tmp("inventory-churn-guard-rotation-rename");
    let mut condition = scripted_churn_condition(&dir);
    let initial = format!(
        "{}{}",
        guard_admitted_line(GUARD_CHURN_A),
        guard_pass_marker_line(0)
    );
    std::fs::write(&condition.events, &initial).unwrap();
    condition.pump();
    assert!(condition.killed, "kill latch fires on churn-A admission");
    assert!(!condition.rotated, "a growing stream trips nothing");
    let consumed = condition.offset;
    std::fs::rename(&condition.events, dir.join("events.jsonl.1")).unwrap();
    let mut regrow = format!(
        "{}{}{}",
        guard_admitted_line(GUARD_CHURN_B),
        guard_pass_marker_line(1),
        guard_pass_marker_line(2)
    );
    while (regrow.len() as u64) < consumed {
        regrow.push_str(&guard_pass_marker_line(2));
    }
    std::fs::write(&condition.events, &regrow).unwrap();
    condition.pump();
    assert!(
        condition.rotated,
        "a rename with regrow to the consumed offset latches rotated"
    );
}

// ---------------------------------------------------------------------------
// E2 review twins: failed signal requests, same-tick admitting markers,
// and mixed pre/post-request exits.
// ---------------------------------------------------------------------------

fn live_admitted_line(pid: u32, exe: &str) -> String {
    format!(
        "{{\"kind\":\"caller_event\",\"event\":{{\"event\":\"admitted\",\"identity_context\":{{\"caller\":{{\"pid\":{pid},\"executable\":{{\"path\":\"{exe}\"}}}}}}}}}}\n"
    )
}

fn live_exit_line(pid: u32, exe: &str) -> String {
    format!(
        "{{\"kind\":\"caller_event\",\"event\":{{\"event\":\"exited\",\"identity_context\":{{\"caller\":{{\"pid\":{pid},\"executable\":{{\"path\":\"{exe}\"}}}}}}}}}}\n"
    )
}

/// An owned `sleep` fixture that dies with the test process and is
/// reaped on drop, so a failing twin leaks neither processes nor zombies.
fn spawn_owned_sleep() -> support::ChildGuard {
    let mut cmd = Command::new("sleep");
    cmd.arg("300")
        .stdin(Stdio::null())
        .stdout(Stdio::null())
        .stderr(Stdio::null());
    cmd.die_with_parent();
    support::ChildGuard::new(cmd.spawn().expect("sleep fixture spawns"))
}

/// Drive one live-branch signal-request case over owned `sleep`
/// fixtures: the request tick admits churn-A under pass 0, both exit
/// rows arrive under pass 1, and `fail` selects the request returning
/// the kernel's `-1/ESRCH` (`Some(true)` fails churn-A's first request,
/// `Some(false)` fails the anchor's second request, `None` succeeds
/// both as the positive control).
fn signal_request_case(case: &str, fail: Option<bool>) {
    let dir = tmp(&format!("inventory-churn-review-{case}"));
    let anchor = spawn_owned_sleep();
    let churn_a = spawn_owned_sleep();
    let churn_b = spawn_owned_sleep();
    let churn_c = spawn_owned_sleep();
    let anchor_pid = anchor.child.id();
    let churn_a_pid = churn_a.child.id();
    let churn_b_pid = churn_b.child.id();
    let churn_c_pid = churn_c.child.id();
    let sleep_exe = std::fs::read_link(format!("/proc/{anchor_pid}/exe"))
        .unwrap()
        .to_string_lossy()
        .into_owned();
    assert!(
        pid_is_driver(anchor_pid, &sleep_exe) && pid_is_driver(churn_a_pid, &sleep_exe),
        "{case}: both signalled fixtures pass the real executable checks"
    );
    let fail_pid = match fail {
        Some(true) => Some(churn_a_pid),
        Some(false) => Some(anchor_pid),
        None => None,
    };
    let mut condition = scripted_churn_condition(&dir);
    for (name, pid) in [
        ("anchor.ready", anchor_pid),
        ("churn-a.ready", churn_a_pid),
        ("churn-b.ready", churn_b_pid),
        ("churn-c.ready", churn_c_pid),
    ] {
        std::fs::write(condition.ready.join(name), format!("READY {pid}\n")).unwrap();
    }
    condition.driver_exe = sleep_exe.clone();
    condition.signal_outcome = None;
    condition.signal_shim = Some(SignalShim { fail_pid });
    assert_unallocatable_probe_refuses();
    std::fs::write(
        &condition.events,
        format!(
            "{}{}",
            live_admitted_line(churn_a_pid, &sleep_exe),
            guard_pass_marker_line(0)
        ),
    )
    .unwrap();
    condition.pump();
    assert!(
        condition.killed,
        "{case}: kill latch fires on churn-A admission"
    );
    assert_eq!(condition.kill_admitting_pass, Some(0));
    assert!(
        condition.churn_c.is_some(),
        "{case}: churn-C birth is visible"
    );
    let expected_requests = match fail {
        Some(true) => vec![(churn_a_pid, -1), (anchor_pid, 0)],
        Some(false) => vec![(churn_a_pid, 0), (anchor_pid, -1)],
        None => vec![(churn_a_pid, 0), (anchor_pid, 0)],
    };
    assert_eq!(
        condition.signal_requests, expected_requests,
        "{case}: both requests run in order with their own outcomes"
    );
    let mut later = std::fs::read_to_string(&condition.events).unwrap();
    later.push_str(&live_exit_line(anchor_pid, &sleep_exe));
    later.push_str(&live_exit_line(churn_a_pid, &sleep_exe));
    later.push_str(&guard_pass_marker_line(1));
    std::fs::write(&condition.events, &later).unwrap();
    condition.pump();
    assert!(
        condition.exited.contains(&anchor_pid) && condition.exited.contains(&churn_a_pid),
        "{case}: both exit rows are consumed under the later marker"
    );
    assert_eq!(
        condition.last_pass,
        Some(1),
        "{case}: the later marker commits"
    );
    if fail.is_some() {
        assert!(
            !condition.kill_signalled,
            "{case}: a failed request vetoes stop eligibility"
        );
        assert_eq!(
            condition.exit_observing_pass, None,
            "{case}: no exit-observing pass latches without eligibility"
        );
        assert!(
            !condition.settled_for_stop(),
            "{case}: a failed request must not stop"
        );
    } else {
        assert!(
            condition.kill_signalled,
            "{case}: two successful requests grant stop eligibility"
        );
        assert_eq!(
            condition.exit_observing_pass,
            Some(1),
            "{case}: the later marker commits both post-request exits"
        );
        assert!(
            condition.settled_for_stop(),
            "{case}: two successful requests plus the committed exits stop the run"
        );
    }
}

#[test]
fn review_churn_a_request_failed() {
    // Twin: churn-A's (first) signal request fails with the kernel's
    // -1/ESRCH — the fixture exits between the identity check and its
    // syscall — while the anchor's (second) request succeeds. Both
    // requests still run in order, and the failure vetoes stop
    // eligibility: no exit-pass latch and no progress stop once both
    // exit rows arrive under the later ordinary marker.
    signal_request_case("churn-a-request-failed", Some(true));
}

#[test]
fn review_anchor_request_failed() {
    // Twin: the anchor's (second) signal request fails with the
    // kernel's -1/ESRCH while churn-A's (first) request succeeds. The
    // failure vetoes stop eligibility exactly like a failed first
    // request: no exit-pass latch and no progress stop.
    signal_request_case("anchor-request-failed", Some(false));
}

#[test]
fn review_both_requests_succeed() {
    // Positive control: both live-branch requests succeed, so stop
    // eligibility latches and the later ordinary marker commits both
    // post-request exits into a progress stop.
    signal_request_case("both-requests-succeed", None);
}

#[test]
fn review_preceding_marker_in_admission_tick() {
    // Twin: the admission tick's own read already holds an earlier
    // ordinary marker (pass 0 admitted the anchor) before churn-A's
    // admission row. The admitting pass resolves at the admission row
    // from the most recent preceding marker — pass 1 — not from the
    // pre-tick snapshot (pass 0) the fallback would derive.
    let dir = tmp("inventory-churn-review-preceding-marker");
    let mut condition = scripted_churn_condition(&dir);
    std::fs::write(
        &condition.events,
        format!(
            "{}{}{}{}",
            guard_admitted_line(GUARD_ANCHOR),
            guard_pass_marker_line(0),
            guard_admitted_line(GUARD_CHURN_A),
            guard_pass_marker_line(1)
        ),
    )
    .unwrap();
    condition.pump();
    assert!(condition.killed, "kill latch fires on churn-A admission");
    assert_eq!(condition.last_pass, Some(1));
    assert_eq!(
        condition.kill_admitting_pass,
        Some(1),
        "same-tick preceding marker admits churn-A at pass 1, not the pre-tick snapshot"
    );
}

#[test]
fn review_mixed_pre_and_post_request_exits() {
    // Twin: one fixture's exit is already consumed when the kill
    // request fires while the other's arrives under a later ordinary
    // marker, in both orientations. Scripted success keeps eligibility
    // true, so only the per-fixture baseline refusal vetoes the latch:
    // each orientation pins one predicate, and removing either single
    // predicate latches the other fixture's post-request exit.
    for (pre, post, slug, label) in [
        (
            GUARD_ANCHOR,
            GUARD_CHURN_A,
            "anchor-pre",
            "anchor pre-request, churn-A post-request",
        ),
        (
            GUARD_CHURN_A,
            GUARD_ANCHOR,
            "churn-a-pre",
            "churn-A pre-request, anchor post-request",
        ),
    ] {
        let dir = tmp(&format!("inventory-churn-review-mixed-{slug}"));
        let mut condition = scripted_churn_condition(&dir);
        std::fs::write(
            &condition.events,
            format!(
                "{}{}",
                guard_admitted_line(GUARD_ANCHOR),
                guard_pass_marker_line(0)
            ),
        )
        .unwrap();
        condition.pump();
        assert!(
            !condition.killed,
            "({label}) admission without churn-A leaves the kill latch clear"
        );
        assert!(
            condition
                .exited
                .iter()
                .all(|pid| condition.admitted.contains(pid)),
            "({label}) fixture feed emitted an exit before its admission"
        );
        std::fs::write(
            condition.ready.join("churn-c.ready"),
            format!("READY {}\n", GUARD_CHURN_C),
        )
        .unwrap();
        // The request tick buffers churn-A's admission and its marker
        // first, then the selected pre-request exit and the next marker:
        // the exit is consumed after its admission but before the kill
        // check runs past the drain, so the request-time baseline refuses
        // it — the real backlog shape, where churn-A is admitted first
        // and exits before the request tick can issue signals.
        let mut tick = std::fs::read_to_string(&condition.events).unwrap();
        tick.push_str(&guard_admitted_line(GUARD_CHURN_A));
        tick.push_str(&guard_pass_marker_line(1));
        tick.push_str(&guard_exit_line(pre));
        tick.push_str(&guard_pass_marker_line(2));
        std::fs::write(&condition.events, &tick).unwrap();
        condition.pump();
        assert!(
            condition.killed,
            "({label}) kill latch fires on churn-A admission"
        );
        assert_eq!(condition.kill_admitting_pass, Some(1));
        assert!(
            condition.kill_signalled,
            "({label}) scripted success keeps stop eligibility"
        );
        assert!(
            condition.churn_c.is_some(),
            "({label}) churn-C birth is visible"
        );
        assert!(
            condition
                .exited
                .iter()
                .all(|pid| condition.admitted.contains(pid)),
            "({label}) the request tick admits before it exits"
        );
        tick.push_str(&guard_exit_line(post));
        tick.push_str(&guard_pass_marker_line(3));
        std::fs::write(&condition.events, &tick).unwrap();
        condition.pump();
        assert!(
            condition.exited.contains(&pre) && condition.exited.contains(&post),
            "({label}) both exits are consumed under the later marker"
        );
        assert_eq!(
            condition.last_pass,
            Some(3),
            "({label}) the later marker commits"
        );
        assert_eq!(
            condition.exit_observing_pass, None,
            "({label}) the pre-request exit vetoes the latch"
        );
        assert!(
            !condition.settled_for_stop(),
            "({label}) a pre-request exit must not stop"
        );
        tick.push_str(&guard_pass_marker_line(4));
        std::fs::write(&condition.events, &tick).unwrap();
        condition.pump();
        assert!(
            !condition.settled_for_stop(),
            "({label}) a bare later marker must not commit the pre-request exit"
        );
    }
}

// ---------------------------------------------------------------------------
// C1: slow output — backpressure delays, never loses.
// ---------------------------------------------------------------------------

#[test]
fn slow_stdout_reader_gets_exact_bytes() {
    let _guard = serial_guard();
    let fd_scope = FdScope::open("slow-output command run");
    let dir = tmp("inventory-slow-e2");
    let ready = dir.join("ready");
    let driver = gcc(
        &dir,
        "driver",
        &fixture_source("catalog-driver.c"),
        &["-O2", "-Wall", "-Wextra", "-Werror"],
        &["-ldl"],
    );
    let matrix = matrix_source();
    let mut provs = Vec::new();
    for (index, minor) in [40, 41, 42, 43].iter().enumerate() {
        provs.push(gcc(
            &dir,
            &format!("is-s{index}.so"),
            &matrix,
            &["-shared", "-fPIC", &format!("-DLEGACY_MINOR={minor}")],
            &[],
        ));
    }
    let prov_list = provs
        .iter()
        .map(|p| p.to_string_lossy().into_owned())
        .collect::<Vec<_>>()
        .join(" ");
    // The observer's stdout is a 4 KiB FIFO: a ~400 KiB document cannot
    // fit, so a stalled reader genuinely backpressures the writer.
    let fifo = dir.join("out.fifo");
    let fifo_c = std::ffi::CString::new(fifo.to_str().unwrap()).unwrap();
    assert_eq!(
        unsafe { libc::mkfifo(fifo_c.as_ptr(), 0o600) },
        0,
        "mkfifo succeeds"
    );
    let stderr_log = dir.join("stderr.log");
    let mut child = {
        let mut cmd = Command::new("sh");
        cmd.arg(fixture_source("inventory-scale-observe.sh"))
            .arg("--system")
            .args([
                "--json",
                "--capture",
                "scan",
                "--identity-backend",
                "userspace",
                "--max-scan-pids",
                "4096",
            ])
            .env("INV_DRIVER", &driver)
            .env("INV_COUNT", "48")
            .env("INV_PROVIDERS", &prov_list)
            .env("INV_READY", &ready)
            .env("INV_OUT", &fifo)
            .env("P11SCOPE_BIN", env!("CARGO_BIN_EXE_p11scope"))
            .stdin(Stdio::null())
            .stdout(Stdio::null())
            .stderr(std::fs::File::create(&stderr_log).unwrap());
        // `cmd` drops here: the parent's copy of the child's stderr
        // file must not outlive the spawn (the FD scope below counts
        // it otherwise).
        cmd.die_with_parent();
        cmd.spawn().unwrap()
    };
    let pid = child.id();
    // Opening the read end unblocks the observer's already-waiting
    // write end; shrinking the pipe to one page arms backpressure.
    use std::os::fd::AsRawFd as _;
    let fifo_file = std::fs::File::open(&fifo).unwrap();
    assert_eq!(
        unsafe { libc::fcntl(fifo_file.as_raw_fd(), libc::F_SETPIPE_SZ, 4096) },
        4096,
        "the FIFO shrinks to one page"
    );
    let mut peak = 0u64;
    let sample_peak = |peak: &mut u64| {
        if let Ok(status) = std::fs::read_to_string(format!("/proc/{pid}/status")) {
            for line in status.lines() {
                if let Some(rest) = line.strip_prefix("VmHWM:")
                    && let Some(kb) = rest
                        .split_whitespace()
                        .next()
                        .and_then(|n| n.parse::<u64>().ok())
                {
                    *peak = (*peak).max(kb * 1024);
                }
            }
        }
    };
    // The first bytes prove the scan finished and the writer entered
    // its write phase; then the reader stalls 3s. A writer that is
    // still alive afterwards was blocked on the full pipe — engagement
    // proven, with no flake direction (an unblocked writer would exit).
    use std::io::Read as _;
    let mut reader = std::io::BufReader::new(fifo_file);
    let mut first = [0u8; 16];
    reader.read_exact(&mut first).unwrap();
    assert_eq!(&first[..2], b"{\n", "the document starts streaming");
    sample_peak(&mut peak);
    // Child-side FD oracle for the stalled writer: its FD set stays
    // stable across the stall — no leak while blocked on
    // backpressure. The helper exec'd the observer, so `pid` IS the
    // writer.
    let child_fds = || {
        std::fs::read_dir(format!("/proc/{pid}/fd"))
            .unwrap()
            .count()
    };
    let fds_before = child_fds();
    std::thread::sleep(Duration::from_secs(3));
    sample_peak(&mut peak);
    let fds_after = child_fds();
    assert!(
        child.try_wait().unwrap().is_none(),
        "the writer stalls on the unread pipe (backpressure engaged)"
    );
    assert_eq!(
        fds_after, fds_before,
        "the stalled writer's FD set stays stable across the stall"
    );
    let mut body = first.to_vec();
    reader.read_to_end(&mut body).unwrap();
    sample_peak(&mut peak);
    let output = child.wait_with_output().unwrap();
    let stderr = std::fs::read_to_string(&stderr_log).unwrap();
    assert!(
        output.status.success(),
        "slow run exits 0: {:?} {stderr}",
        output.status,
    );
    assert_stderr_honest(&stderr);
    assert!(
        peak < OBSERVER_RSS_BOUND_BYTES,
        "observer peak RSS {peak} stays within {OBSERVER_RSS_BOUND_BYTES}"
    );
    let mut pids = Vec::new();
    for entry in std::fs::read_dir(&ready).unwrap() {
        let path = entry.unwrap().path();
        if path.extension().and_then(|e| e.to_str()) == Some("ready") {
            pids.push(ready_pid(&path));
        }
    }
    let guard = FixtureGuard { pids };
    // Eventual exactness: the stalled-then-drained bytes are the whole
    // valid document, ledger and all.
    let text = String::from_utf8(body).unwrap();
    let doc: Value = serde_json::from_str(&text).unwrap();
    assert_eq!(doc["schema"], "p11scope/inventory/v1");
    let owned_pids: Vec<u32> = doc["callers"]
        .as_array()
        .unwrap()
        .iter()
        .filter(|caller| {
            guard
                .pids
                .contains(&(caller["pid"].as_u64().unwrap() as u32))
        })
        .map(|caller| caller["pid"].as_u64().unwrap() as u32)
        .collect();
    assert_eq!(owned_pids.len(), 48);
    assert_subset_ledger(
        &doc,
        &owned_pids,
        &["is-s0.so", "is-s1.so", "is-s2.so", "is-s3.so"],
        192,
    );
    assert_settled_consistent(&doc);
    drop(reader);
    fd_scope.assert_delta(0);
    drop(guard);
}

// ---------------------------------------------------------------------------
// C1: unwritable `-o` is a hard error, never empty success.
// ---------------------------------------------------------------------------

#[test]
fn unwritable_out_is_a_hard_error_not_success() {
    let _guard = serial_guard();
    // Fail-fast before any scan: no fixtures needed, any pid scans
    // nothing because `-o` creation fails first.
    let me = std::process::id();
    let output = Command::new(env!("CARGO_BIN_EXE_p11scope"))
        .args(["inventory", "--pid"])
        .arg(me.to_string())
        .args(["--json", "--capture", "scan", "-o", "/dev/full"])
        .stdin(Stdio::null())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .unwrap()
        .wait_with_output()
        .unwrap();
    assert!(
        !output.status.success(),
        "unwritable -o must fail, got {:?}",
        output.status,
    );
    assert!(
        output.stdout.is_empty(),
        "no document on stdout for a failed run"
    );
    let stderr = String::from_utf8_lossy(&output.stderr);
    assert!(
        stderr.contains("opening inventory report") || stderr.contains("/dev/full"),
        "stderr names the failed sink: {stderr:?}"
    );
}
