
/// A stdout reader that goes away mid-run (`head -c` exits) never
/// stalls capture: the observer sheds with counters, reports the
/// loss on stderr, still commits its `-o` report, and exits 1.
#[test]
fn event_log_dash_reports_a_closed_stdout_and_keeps_the_report() {
    use std::io::Read as _;
    use std::os::unix::ffi::OsStrExt as _;
    use std::os::unix::fs::OpenOptionsExt as _;
    let _guard = serial_guard();
    let dir = tmp("inventory-command-event-epipe");
    let ready = dir.join("epipe.ready");
    let driver = gcc(
        &dir,
        "epipe-driver",
        &fixture_source("catalog-driver.c"),
        &["-O2", "-Wall", "-Wextra", "-Werror"],
        &["-ldl"],
    );
    let prov = gcc(
        &dir,
        "epipe-prov.so",
        &matrix_source(),
        &["-shared", "-fPIC", "-DLEGACY_MINOR=40"],
        &[],
    );
    let private = private_dir();
    let document_path = private.path().join("epipe.json");
    let fifo = dir.join("events.fifo");
    let name = std::ffi::CString::new(fifo.as_os_str().as_bytes()).unwrap();
    assert_eq!(unsafe { libc::mkfifo(name.as_ptr(), 0o600) }, 0);
    // Hold the read end open so the observer's stdout redirect
    // succeeds; the test drops it after the first event bytes.
    let mut read_end = std::fs::OpenOptions::new()
        .read(true)
        .custom_flags(libc::O_NONBLOCK)
        .open(&fifo)
        .unwrap();
    let child = Command::new("sh")
        .arg(fixture_source("inventory-observe-pid.sh"))
        .args(["--capture", "scan", "--duration", "4s", "-o"])
        .arg(&document_path)
        .arg("--event-log")
        .arg("-")
        .env("INV_DRIVER", &driver)
        .env("INV_MODE", "plain")
        .env("INV_PROV", &prov)
        .env("INV_READY", &ready)
        .env("INV_OUT", &fifo)
        .env("P11SCOPE_BIN", env!("CARGO_BIN_EXE_p11scope"))
        .stdin(Stdio::null())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .current_dir(&dir)
        .spawn()
        .unwrap();
    let mut prefix = Vec::new();
    let deadline = Instant::now() + Duration::from_secs(30);
    while Instant::now() < deadline && !prefix.contains(&b'\n') {
        let mut chunk = [0u8; 256];
        match read_end.read(&mut chunk) {
            Ok(n) => prefix.extend_from_slice(&chunk[..n]),
            Err(error) if error.kind() == std::io::ErrorKind::WouldBlock => {}
            Err(error) => panic!("reading the event fifo failed: {error}"),
        }
        std::thread::sleep(Duration::from_millis(50));
    }
    let end = prefix
        .iter()
        .position(|byte| *byte == b'\n')
        .expect("no event line arrived in 30s");
    let first: Value =
        serde_json::from_slice(&prefix[..end]).expect("the first stdout line is an event");
    assert_eq!(first["schema"], "p11scope/inventory-events/v1");
    assert_eq!(first["kind"], "started");
    drop(read_end);
    let output = child.wait_with_output().unwrap();
    let text = std::fs::read_to_string(&ready).unwrap();
    let pid: u32 = text.split_whitespace().nth(1).unwrap().parse().unwrap();
    let _fixture = FixtureGuard { pids: vec![pid] };
    assert!(
        !dir.join("-").exists(),
        "`--event-log -` must not create a file named `-`"
    );
    assert_eq!(
        output.status.code(),
        Some(1),
        "a shed stream fails the command: {output:?}"
    );
    let stderr = String::from_utf8_lossy(&output.stderr);
    assert!(stderr.contains("shed"), "the loss is reported: {stderr}");
    let doc: Value =
        serde_json::from_str(&std::fs::read_to_string(&document_path).unwrap()).unwrap();
    assert_eq!(doc["schema"], "p11scope/inventory/v1");
    assert_eq!(doc["scope"], format!("pid:{pid}"));
}

/// `--event-interval` adds periodic `totals` snapshots to the file
/// stream: versioned lines, one per due pass, carrying the current
/// report counts.
#[test]
fn event_interval_adds_periodic_totals_to_the_file_stream() {
    let _guard = serial_guard();
    let dir = tmp("inventory-command-event-totals");
    let ready = dir.join("totals.ready");
    let driver = gcc(
        &dir,
        "totals-driver",
        &fixture_source("catalog-driver.c"),
        &["-O2", "-Wall", "-Wextra", "-Werror"],
        &["-ldl"],
    );
    let prov = gcc(
        &dir,
        "totals-prov.so",
        &matrix_source(),
        &["-shared", "-fPIC", "-DLEGACY_MINOR=40"],
        &[],
    );
    let private = private_dir();
    let stream_path = private.path().join("totals.jsonl");
    let output = Command::new("sh")
        .arg(fixture_source("inventory-observe-pid.sh"))
        .args(["--capture", "scan", "--duration", "5s"])
        .arg("--event-log")
        .arg(&stream_path)
        .arg("--event-interval")
        .arg("2s")
        .env("INV_DRIVER", &driver)
        .env("INV_MODE", "plain")
        .env("INV_PROV", &prov)
        .env("INV_READY", &ready)
        .env("INV_OUT", dir.join("totals.out"))
        .env("P11SCOPE_BIN", env!("CARGO_BIN_EXE_p11scope"))
        .stdin(Stdio::null())
        .current_dir(&dir)
        .output()
        .unwrap();
    let text = std::fs::read_to_string(&ready).unwrap();
    let pid: u32 = text.split_whitespace().nth(1).unwrap().parse().unwrap();
    let _fixture = FixtureGuard { pids: vec![pid] };
    assert!(
        output.status.success(),
        "observe failed: {}",
        String::from_utf8_lossy(&output.stderr)
    );
    let lines: Vec<Value> = std::fs::read_to_string(&stream_path)
        .unwrap()
        .lines()
        .map(|line| serde_json::from_str(line).unwrap())
        .collect();
    let totals: Vec<&Value> = lines
        .iter()
        .filter(|line| line["kind"] == "totals")
        .collect();
    // Passes tick about every second; a 2s cadence over 5s lands a
    // couple of snapshots, never a burst and never none.
    assert!(
        (1..=4).contains(&totals.len()),
        "expected a couple of totals, got {}",
        totals.len()
    );
    let mut last_pass = 0u64;
    let mut last_at = 0u64;
    for line in &totals {
        assert_eq!(line["schema"], "p11scope/inventory-events/v1");
        let pass = line["event"]["pass"].as_u64().unwrap();
        assert!(pass > last_pass, "totals passes increase: {line}");
        // A totals trails its pass marker: it carries that pass's
        // number, not the completed-pass count.
        let position = lines.iter().position(|row| row == *line).unwrap();
        let marker = lines[..position]
            .iter()
            .rev()
            .find(|row| row["kind"] == "pass_committed")
            .expect("a totals trails its pass marker");
        assert_eq!(
            marker["event"]["pass"].as_u64().unwrap(),
            pass,
            "totals.pass trails its pass_committed: {line} vs {marker}"
        );
        assert_eq!(
            line["event"]["passes"].as_u64().unwrap(),
            pass + 1,
            "totals.passes counts completed passes: {line}"
        );
        last_pass = pass;
        let at_ns = line["at_ns"].as_u64().unwrap();
        if last_at != 0 {
            assert!(
                at_ns - last_at >= 2_000_000_000,
                "totals keep the cadence: {line}"
            );
        }
        last_at = at_ns;
        for section in [
            "callers",
            "modules",
            "edges",
            "entries",
            "key_operations",
            "deferred",
            "stream",
            "stdout_lost",
        ] {
            assert!(line["event"].get(section).is_some(), "{line}");
        }
    }
}

/// `--event-log -` beside `--json` or `--dashboard` is refused up
/// front (exit 2), before anything is observed.
#[test]
fn event_log_dash_refuses_stdout_rivals_up_front() {
    for rival in ["--json", "--dashboard"] {
        let output = Command::new(env!("CARGO_BIN_EXE_p11scope"))
            .args(["inventory", "--pid", "1", "--event-log", "-", rival])
            .output()
            .unwrap();
        assert_eq!(output.status.code(), Some(2), "{rival}: {output:?}");
        assert!(output.stdout.is_empty(), "{rival}: {output:?}");
        let refusal = String::from_utf8(output.stderr).unwrap();
        assert!(
            refusal.contains("--event-log - owns stdout"),
            "{rival}: {refusal}"
        );
    }
}

/// `--event-log -` with stdout closed still succeeds: the runtime
/// presents a closed stdout as `/dev/null`, so the stream is
/// discarded while the summary lands on stderr and nothing sheds.
/// `sh -c 'exec ... >&-'` closes fd 1 without unsafe `pre_exec`.
/// The observer scans its own pid, which needs no privileges.
/// Only an unacquirable stdout fails fast (an unsupported fd type,
/// a named FIFO with no reader, or an unwritable pipe/terminal);
/// an anonymous readerless pipe sheds instead, and closed stdout
/// reads as `/dev/null`.
#[test]
fn event_log_dash_with_closed_stdout_discards_the_stream_and_succeeds() {
    let pid = std::process::id().to_string();
    let output = Command::new("sh")
        .args(["-c", "exec \"$0\" \"$@\" >&-"])
        .arg(env!("CARGO_BIN_EXE_p11scope"))
        .args([
            "inventory",
            "--pid",
            &pid,
            "--capture",
            "scan",
            "--event-log",
            "-",
        ])
        .stdin(Stdio::null())
        .output()
        .unwrap();
    assert!(
        output.status.success(),
        "a closed stdout discards the stream: {output:?}"
    );
    assert!(output.stdout.is_empty(), "{output:?}");
    let stderr = String::from_utf8(output.stderr).unwrap();
    assert!(
        stderr.contains("--event-log - owns stdout"),
        "the move is announced: {stderr}"
    );
    assert!(
        stderr.contains(&format!("inventory pid:{pid} (")),
        "the text summary moved to stderr: {stderr}"
    );
    assert!(
        !stderr.contains("opening inventory event stream on stdout failed"),
        "no open failure: {stderr}"
    );
}

/// A `-v` summary larger than 64 KiB under `--event-log -` arrives
/// on stderr byte-identical to the plain-stdout run: the move uses
/// the same bounded rule as stdout, not a truncated diagnostic.
#[test]
fn event_log_dash_moves_large_verbose_summary_to_stderr_byte_identical() {
    let _guard = serial_guard();
    let dir = tmp("inventory-command-event-stderr-large");
    let driver = gcc(
        &dir,
        "large-driver",
        &fixture_source("catalog-driver.c"),
        &["-O2", "-Wall", "-Wextra", "-Werror"],
        &["-ldl"],
    );
    let template = gcc(
        &dir,
        "large-template.so",
        &matrix_source(),
        &["-shared", "-fPIC", "-DLEGACY_MINOR=40"],
        &[],
    );
    let many = dir.join("many");
    std::fs::create_dir_all(&many).unwrap();
    let mut providers = Vec::new();
    for index in 0..150 {
        let dest = many.join(format!("prov-{index:03}.so"));
        std::fs::copy(&template, &dest).unwrap();
        providers.push(dest);
    }
    let ready = dir.join("large.ready");
    let child = Command::new(&driver)
        .arg("--ready")
        .arg(&ready)
        .arg("--call")
        .arg("--sleep")
        .arg("60")
        .args(&providers)
        .stdin(Stdio::null())
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .die_with_parent()
        .spawn()
        .unwrap();
    let mut live = LiveDriver {
        child: Some(child),
        pid: 0,
    };
    let deadline = Instant::now() + Duration::from_secs(30);
    let pid = loop {
        if let Ok(text) = std::fs::read_to_string(&ready)
            && let Some(pid) = text.split_whitespace().nth(1)
        {
            break pid.parse::<u32>().unwrap();
        }
        assert!(Instant::now() < deadline, "fixture never became ready");
        std::thread::sleep(Duration::from_millis(50));
    };
    {
        let child = live.child.as_mut().expect("the driver owns its child");
        assert_eq!(pid, child.id(), "ready pid is the spawned driver");
    }
    live.pid = pid;
    let pid_text = pid.to_string();
    // Plain run: the summary owns stdout.
    let plain = Command::new(env!("CARGO_BIN_EXE_p11scope"))
        .args(["inventory", "--pid", &pid_text, "--capture", "scan", "-v"])
        .stdin(Stdio::null())
        .output()
        .unwrap();
    assert!(
        plain.status.success(),
        "plain run failed: {}",
        String::from_utf8_lossy(&plain.stderr)
    );
    assert!(
        plain.stdout.len() > 65536,
        "the fixture must exceed one sink buffer: {} bytes",
        plain.stdout.len()
    );
    // Moved run: events own stdout, the summary moves to stderr.
    let moved = Command::new(env!("CARGO_BIN_EXE_p11scope"))
        .args([
            "inventory",
            "--pid",
            &pid_text,
            "--capture",
            "scan",
            "-v",
            "--event-log",
            "-",
        ])
        .stdin(Stdio::null())
        .output()
        .unwrap();
    assert!(
        moved.status.success(),
        "moved run failed: {}",
        String::from_utf8_lossy(&moved.stderr)
    );
    let body = String::from_utf8(moved.stdout).unwrap();
    assert!(
        body.lines().count() >= 3,
        "started, a pass marker and ended"
    );
    let stderr = String::from_utf8(moved.stderr).unwrap();
    let marker = format!("inventory pid:{pid} (");
    let start = stderr
        .find(&marker)
        .expect("the text summary moved to stderr");
    assert_eq!(
        &stderr.as_bytes()[start..],
        plain.stdout.as_slice(),
        "the moved summary is byte-identical to the plain run"
    );
}

/// A failed stderr move fails the command: with stderr refusing
/// bytes (`/dev/full`), the run exits 1 and still commits `-o`.
#[test]
fn event_log_dash_stderr_move_failure_fails_the_command() {
    let _guard = serial_guard();
    let dir = tmp("inventory-command-event-stderr-full");
    let ready = dir.join("full.ready");
    let driver = gcc(
        &dir,
        "full-driver",
        &fixture_source("catalog-driver.c"),
        &["-O2", "-Wall", "-Wextra", "-Werror"],
        &["-ldl"],
    );
    let prov = gcc(
        &dir,
        "full-prov.so",
        &matrix_source(),
        &["-shared", "-fPIC", "-DLEGACY_MINOR=40"],
        &[],
    );
    let child = Command::new(&driver)
        .arg("--ready")
        .arg(&ready)
        .arg("--call")
        .arg("--sleep")
        .arg("60")
        .arg(&prov)
        .stdin(Stdio::null())
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .die_with_parent()
        .spawn()
        .unwrap();
    let mut live = LiveDriver {
        child: Some(child),
        pid: 0,
    };
    let deadline = Instant::now() + Duration::from_secs(30);
    let pid = loop {
        if let Ok(text) = std::fs::read_to_string(&ready)
            && let Some(pid) = text.split_whitespace().nth(1)
        {
            break pid.parse::<u32>().unwrap();
        }
        assert!(Instant::now() < deadline, "fixture never became ready");
        std::thread::sleep(Duration::from_millis(50));
    };
    {
        let child = live.child.as_mut().expect("the driver owns its child");
        assert_eq!(pid, child.id(), "ready pid is the spawned driver");
    }
    live.pid = pid;
    let private = private_dir();
    let document_path = private.path().join("full.json");
    let stream_path = dir.join("full.jsonl");
    let stream_out = std::fs::File::create(&stream_path).unwrap();
    let full = std::fs::File::create("/dev/full").unwrap();
    let status = Command::new(env!("CARGO_BIN_EXE_p11scope"))
        .args(["inventory", "--pid", &pid.to_string(), "--capture", "scan"])
        .arg("-o")
        .arg(&document_path)
        .arg("--event-log")
        .arg("-")
        .stdin(Stdio::null())
        .stdout(stream_out)
        .stderr(full)
        .status()
        .unwrap();
    assert_eq!(status.code(), Some(1), "a failed move exits 1");
    let doc: Value =
        serde_json::from_str(&std::fs::read_to_string(&document_path).unwrap()).unwrap();
    assert_eq!(doc["schema"], "p11scope/inventory/v1");
}

/// A second SIGINT cancels the stderr summary move exactly like the stdout
/// rule. Stderr is a pipe pre-filled to capacity and never read, so the
/// move stalls with zero bytes accepted; two SIGINTs after the duration
/// stop end it with 1 promptly (well under the 5 s no-progress window). The
/// failure notice itself sheds on the full pipe (the product's documented
/// best-effort diagnostic rule): the drained pipe holds only the filler,
/// which proves the total stall. The same run with healthy stderr exits
/// 0 (twin phase). The cancelled message text is pinned by the slow-reader
/// twin below, where a draining reader lets the notice land.
#[test]
fn event_log_dash_stderr_move_cancelled_by_later_signal() {
    use std::io::{Read as _, Write as _};
    use std::os::fd::AsRawFd as _;
    let _guard = serial_guard();
    let dir = tmp("inventory-command-event-stderr-cancel");
    let driver = gcc(
        &dir,
        "cancel-driver",
        &fixture_source("catalog-driver.c"),
        &["-O2", "-Wall", "-Wextra", "-Werror"],
        &["-ldl"],
    );
    let template = gcc(
        &dir,
        "cancel-template.so",
        &matrix_source(),
        &["-shared", "-fPIC", "-DLEGACY_MINOR=40"],
        &[],
    );
    let many = dir.join("many");
    std::fs::create_dir_all(&many).unwrap();
    let mut providers = Vec::new();
    for index in 0..24 {
        let dest = many.join(format!("prov-{index:03}.so"));
        std::fs::copy(&template, &dest).unwrap();
        providers.push(dest);
    }
    let ready = dir.join("cancel.ready");
    let _ = std::fs::remove_file(&ready);
    let child = Command::new(&driver)
        .arg("--ready")
        .arg(&ready)
        .arg("--call")
        .arg("--sleep")
        .arg("120")
        .args(&providers)
        .stdin(Stdio::null())
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .die_with_parent()
        .spawn()
        .unwrap();
    let live = LiveDriver::adopt(child, &ready, "cancel", Duration::from_secs(30));
    let pid_text = live.pid.to_string();

    // Twin: healthy stderr exits 0; the summary size pins the stall window.
    let twin_out = dir.join("twin.out");
    let twin_err = dir.join("twin.err");
    let twin = Command::new(env!("CARGO_BIN_EXE_p11scope"))
        .args([
            "inventory",
            "--pid",
            &pid_text,
            "--capture",
            "scan",
            "--duration",
            "2s",
            "--event-log",
            "-",
        ])
        .stdin(Stdio::null())
        .stdout(std::fs::File::create(&twin_out).unwrap())
        .stderr(std::fs::File::create(&twin_err).unwrap())
        .status()
        .unwrap();
    assert!(twin.success(), "healthy stderr exits 0");
    let twin_stderr = std::fs::read(&twin_err).unwrap();
    let marker = format!("inventory pid:{} (", live.pid);
    assert!(
        std::str::from_utf8(&twin_stderr).unwrap().contains(&marker),
        "the text summary moved to stderr"
    );

    // Stall: stderr is a pipe pre-filled to capacity.
    let (read, write) = std::io::pipe().expect("pipe");
    let mut stderr_read = std::fs::File::from(std::os::fd::OwnedFd::from(read));
    let stderr_write = std::fs::File::from(std::os::fd::OwnedFd::from(write));
    assert_eq!(
        unsafe {
            libc::fcntl(
                stderr_write.as_raw_fd(),
                libc::F_SETPIPE_SZ,
                65536 as libc::c_int,
            )
        },
        65536
    );
    // SAFETY: the fd is an open pipe end owned by the test.
    let flags = unsafe { libc::fcntl(stderr_write.as_raw_fd(), libc::F_GETFL) };
    assert!(flags >= 0);
    assert_eq!(
        unsafe {
            libc::fcntl(
                stderr_write.as_raw_fd(),
                libc::F_SETFL,
                flags | libc::O_NONBLOCK,
            )
        },
        0
    );
    let chunk = [0x58u8; 4096];
    let mut filled = 0usize;
    let mut prefill = &stderr_write;
    while prefill.write_all(&chunk).is_ok() {
        filled += chunk.len();
    }
    assert_eq!(filled, 65536, "stderr starts pre-filled to capacity");
    // Restore blocking mode: the child inherits this description, and only
    // the test's prefill needed nonblocking I/O.
    assert_eq!(
        unsafe { libc::fcntl(stderr_write.as_raw_fd(), libc::F_SETFL, flags) },
        0
    );
    let stream_path = dir.join("cancel.jsonl");
    let mut stalled = Command::new(env!("CARGO_BIN_EXE_p11scope"))
        .args([
            "inventory",
            "--pid",
            &pid_text,
            "--capture",
            "scan",
            "--duration",
            "2s",
            "--event-log",
            "-",
        ])
        .stdin(Stdio::null())
        .stdout(std::fs::File::create(&stream_path).unwrap())
        .stderr(Stdio::from(stderr_write))
        .die_with_parent()
        .spawn()
        .unwrap();
    // The `ended` record proves the duration stop settled; the stderr move
    // stalls from here (the pipe is full).
    let mut ended_at = None;
    let deadline = Instant::now() + Duration::from_secs(30);
    while Instant::now() < deadline {
        let stream = std::fs::read_to_string(&stream_path).unwrap_or_default();
        if stream.contains("\"kind\":\"ended\"") {
            ended_at = Some(Instant::now());
            break;
        }
        assert!(
            stalled.try_wait().unwrap().is_none(),
            "the stalled run must still be in its no-progress window"
        );
        std::thread::sleep(Duration::from_millis(25));
    }
    let ended_at = ended_at.expect("ended reached the healthy event file");
    // The pipe stays unread: the move stalls with zero bytes accepted.
    stop_twice(&mut stalled, &mut || {
        std::thread::sleep(Duration::from_millis(5))
    });
    let signalled_at = Instant::now();
    assert!(
        signalled_at - ended_at < Duration::from_secs(1),
        "the signal lands inside the 5 s stall window"
    );
    let status = stalled.wait().unwrap();
    let exit_after_signal = signalled_at.elapsed();
    assert_eq!(status.code(), Some(1), "a cancelled move exits 1");
    assert!(
        exit_after_signal < Duration::from_secs(3),
        "a second signal cancels the move promptly ({exit_after_signal:?}, well under 5 s)"
    );
    let mut drained = Vec::new();
    stderr_read.read_to_end(&mut drained).unwrap();
    assert_eq!(
        drained.len(),
        65536,
        "the stalled move accepted zero bytes and every diagnostic shed"
    );
    assert!(
        !drained
            .windows(b"inventory stderr failed".len())
            .any(|window| window == b"inventory stderr failed"),
        "a stopped stderr sheds the failure notice"
    );
}

/// The first stop leaves the output alone: the run is ending anyway. The
/// second one, later than the 100 ms in which two count as one, cuts it.
/// A busy machine can be slow to deliver the first: a second one sent before
/// that merges with it and cuts nothing. So the second waits until the first
/// is delivered, then past the 100 ms. `wait` runs in each step of that wait.
fn stop_twice(child: &mut std::process::Child, wait: &mut dyn FnMut()) {
    for stop in 0..2 {
        assert!(
            child.try_wait().unwrap().is_none(),
            "stop {stop}: the output is still being written"
        );
        // SAFETY: the child was alive just now and is not reaped; a signal to
        // a live observer only stops output, it never kills the process (the
        // second-signal exit arms after output attempts finish).
        assert_eq!(
            unsafe { libc::kill(child.id() as libc::pid_t, libc::SIGINT) },
            0
        );
        if stop == 0 {
            while stop_signal_waits(child.id()) {
                wait();
            }
            let delivered = Instant::now();
            while delivered.elapsed() < Duration::from_millis(150) {
                wait();
            }
        }
    }
}

/// Whether a SIGINT sent to the process is still waiting to be delivered.
fn stop_signal_waits(pid: u32) -> bool {
    let status = std::fs::read_to_string(format!("/proc/{pid}/status")).unwrap_or_default();
    status
        .lines()
        .filter_map(|line| line.strip_prefix("ShdPnd:"))
        .any(|mask| u64::from_str_radix(mask.trim(), 16).unwrap() & (1 << (libc::SIGINT - 1)) != 0)
}

/// A second SIGINT cancels the stderr summary move even while a slow reader
/// keeps accepting a few bytes (there is no total deadline, so without the
/// cancel check the move would ride out the trickle). Stderr is a 4 KiB
/// pipe drained at ~20 KiB/s; the ~70 KiB verbose summary moves for several
/// seconds, two SIGINTs land mid-move, and the run exits 1 having delivered
/// a prefix: the summary head arrived but most bytes never did. Without the
/// signal check the same run exits 0 with the whole summary delivered.
/// (The one-shot failure notice itself races the move's refill and usually
/// sheds here; its exact text is pinned at the unit seam instead.)
#[test]
fn event_log_dash_stderr_move_cancelled_under_slow_reader() {
    use std::io::Read as _;
    use std::os::fd::AsRawFd as _;
    let _guard = serial_guard();
    let dir = tmp("inventory-command-event-stderr-trickle");
    let driver = gcc(
        &dir,
        "trickle-driver",
        &fixture_source("catalog-driver.c"),
        &["-O2", "-Wall", "-Wextra", "-Werror"],
        &["-ldl"],
    );
    let template = gcc(
        &dir,
        "trickle-template.so",
        &matrix_source(),
        &["-shared", "-fPIC", "-DLEGACY_MINOR=40"],
        &[],
    );
    let many = dir.join("many");
    std::fs::create_dir_all(&many).unwrap();
    let mut providers = Vec::new();
    for index in 0..150 {
        let dest = many.join(format!("prov-{index:03}.so"));
        std::fs::copy(&template, &dest).unwrap();
        providers.push(dest);
    }
    let ready = dir.join("trickle.ready");
    let _ = std::fs::remove_file(&ready);
    let child = Command::new(&driver)
        .arg("--ready")
        .arg(&ready)
        .arg("--call")
        .arg("--sleep")
        .arg("180")
        .args(&providers)
        .stdin(Stdio::null())
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .die_with_parent()
        .spawn()
        .unwrap();
    let live = LiveDriver::adopt(child, &ready, "trickle", Duration::from_secs(30));
    let pid_text = live.pid.to_string();

    // Twin: healthy stderr exits 0; the summary must exceed one sink
    // buffer so the paced move runs for seconds.
    let twin_out = dir.join("twin.out");
    let twin_err = dir.join("twin.err");
    let twin = Command::new(env!("CARGO_BIN_EXE_p11scope"))
        .args([
            "inventory",
            "--pid",
            &pid_text,
            "--capture",
            "scan",
            "-v",
            "--duration",
            "2s",
            "--event-log",
            "-",
        ])
        .stdin(Stdio::null())
        .stdout(std::fs::File::create(&twin_out).unwrap())
        .stderr(std::fs::File::create(&twin_err).unwrap())
        .status()
        .unwrap();
    assert!(twin.success(), "healthy stderr exits 0");
    let twin_stderr = std::fs::read(&twin_err).unwrap();
    let marker = format!("inventory pid:{} (", live.pid);
    let start = std::str::from_utf8(&twin_stderr)
        .unwrap()
        .find(&marker)
        .expect("the text summary moved to stderr");
    let summary_len = twin_stderr.len() - start;
    assert!(
        summary_len > 65536,
        "the fixture must exceed one sink buffer: {} bytes",
        summary_len
    );

    // Stall: stderr is a 4 KiB pipe drained at ~20 KiB/s, so the move
    // takes seconds while every write makes progress (the 5 s
    // no-progress window never expires).
    let (read, write) = std::io::pipe().expect("pipe");
    let stderr_read = std::fs::File::from(std::os::fd::OwnedFd::from(read));
    let stderr_write = std::fs::File::from(std::os::fd::OwnedFd::from(write));
    assert_eq!(
        unsafe {
            libc::fcntl(
                stderr_write.as_raw_fd(),
                libc::F_SETPIPE_SZ,
                4096 as libc::c_int,
            )
        },
        4096
    );
    // SAFETY: the fd is an open pipe end owned by the test.
    let flags = unsafe { libc::fcntl(stderr_read.as_raw_fd(), libc::F_GETFL) };
    assert!(flags >= 0);
    // SAFETY: the same owned fd; the write end keeps its own flags.
    assert_eq!(
        unsafe {
            libc::fcntl(
                stderr_read.as_raw_fd(),
                libc::F_SETFL,
                flags | libc::O_NONBLOCK,
            )
        },
        0
    );
    // The test itself is the slow reader: the move gets no further than the
    // steps below read, however slow or fast the machine is.
    let mut stderr_read = stderr_read;
    let mut drained = Vec::new();
    let mut read_a_little = move |drained: &mut Vec<u8>| {
        let mut chunk = [0u8; 512];
        match stderr_read.read(&mut chunk) {
            Ok(n) => drained.extend_from_slice(&chunk[..n]),
            Err(error) => assert_eq!(error.kind(), std::io::ErrorKind::WouldBlock),
        }
        std::thread::sleep(Duration::from_millis(25));
    };
    let stream_path = dir.join("trickle.jsonl");
    let mut stalled = Command::new(env!("CARGO_BIN_EXE_p11scope"))
        .args([
            "inventory",
            "--pid",
            &pid_text,
            "--capture",
            "scan",
            "-v",
            "--duration",
            "2s",
            "--event-log",
            "-",
        ])
        .stdin(Stdio::null())
        .stdout(std::fs::File::create(&stream_path).unwrap())
        .stderr(Stdio::from(stderr_write))
        .die_with_parent()
        .spawn()
        .unwrap();
    // The `ended` record proves the duration stop settled; the paced move
    // starts here.
    let mut ended = false;
    let deadline = Instant::now() + Duration::from_secs(30);
    while Instant::now() < deadline {
        let stream = std::fs::read_to_string(&stream_path).unwrap_or_default();
        if stream.contains("\"kind\":\"ended\"") {
            ended = true;
            break;
        }
        assert!(
            stalled.try_wait().unwrap().is_none(),
            "the paced run must still be moving its summary"
        );
        read_a_little(&mut drained);
    }
    assert!(ended, "ended reached the healthy event file");
    // Mid-move: signal once the summary's first line has reached the reader.
    let delivered = |drained: &[u8]| drained.windows(marker.len()).any(|w| w == marker.as_bytes());
    while !delivered(&drained) {
        assert!(
            stalled.try_wait().unwrap().is_none(),
            "the move ended before its first line"
        );
        read_a_little(&mut drained);
    }
    stop_twice(&mut stalled, &mut || read_a_little(&mut drained));
    // Read on at the same pace: a move that was not cancelled completes.
    let status = loop {
        if let Some(status) = stalled.try_wait().unwrap() {
            break status;
        }
        read_a_little(&mut drained);
    };
    assert_eq!(status.code(), Some(1), "a cancelled move exits 1");
    // What the pipe still holds.
    loop {
        let before = drained.len();
        read_a_little(&mut drained);
        if drained.len() == before {
            break;
        }
    }
    // The cancel cut the move short: far fewer bytes than the twin's full
    // stderr arrived (a completed move delivers all of it). Steady progress
    // rules out the no-progress path, so the cut is the second signal.
    assert!(
        drained.len() < start + summary_len - 10_000,
        "the cancel cut the move short ({} of {} stderr bytes)",
        drained.len(),
        start + summary_len
    );
    assert!(
        String::from_utf8_lossy(&drained).contains(&marker),
        "the move started delivering before the cancel"
    );
}
