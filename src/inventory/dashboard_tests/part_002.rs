
#[test]
fn unicode_and_control_paths_render_safely() {
    let mut harness = harness();
    let spec = ScaleSpec {
        name: "dash-unicode",
        callers: 1,
        modules: 1,
        edges_per_caller: 1,
        endpoints_per_module: 4,
        first_pid: 81_000,
    };
    harness.stage_scale(&spec);
    harness.commit();
    // Poison the rendered strings: controls, CSI, and wide chars.
    let mut presentation = {
        let document = harness.render();
        let started = document["observation"]["started_ns"].as_u64().unwrap();
        let ended = document["observation"]["ended_ns"].as_u64().unwrap();
        Presentation::capture_dashboard(
            harness.coordinator(),
            "workload",
            started,
            ended,
            1,
            ended,
            1,
        )
    };
    presentation.callers[0].exe.as_mut().unwrap().path =
        Some("/tmp/\x07evil-\x1b[1m-\u{009b}CSI-\u{7f}del".to_string());
    presentation.modules[0].paths = vec!["/lib/日本語プロバイダー\x00.so".to_string()];
    let frame = DisplayFrame {
        presentation: Arc::new(presentation),
        log: LogTail::bounded().snapshot(),
    };
    let bytes = render_frame(
        &frame,
        Viewport {
            width: 80,
            height: 24,
        },
        &DashboardState::new(),
    );
    // Valid UTF-8, char-boundary truncation, and no control injection:
    // every ESC is ours, no other C0 survives (outside newlines).
    let text = String::from_utf8(bytes.clone()).expect("frames are valid UTF-8");
    assert_own_escapes_only(&bytes);
    for byte in bytes.iter() {
        if byte.is_ascii_control() {
            assert!(
                *byte == b'\n' || *byte == 0x1b,
                "raw control byte {byte:#x} reached the terminal"
            );
        }
    }
    // Legitimate non-ASCII survives (escaped, never stripped).
    assert!(text.contains("日本語"), "{text}");
    // ... and the same frame crosses a REAL pty unchanged apart
    // from the kernel's \n -> \r\n translation: no control
    // injection, no ESC added or lost, legitimate text intact.
    let mut pty = Pty::open();
    pty.set_winsize(80, 24);
    pty.slave.write_all(&bytes).unwrap();
    pty.slave.flush().unwrap();
    let seen = pty.read_until(b"q quit", Duration::from_secs(5));
    let crossed = String::from_utf8(seen).expect("pty output stays valid UTF-8");
    let crossed = crossed.replace("\r\n", "\n");
    assert_own_escapes_only(crossed.as_bytes());
    for byte in crossed.bytes() {
        if byte.is_ascii_control() {
            assert!(
                byte == b'\n' || byte == 0x1b,
                "raw control byte {byte:#x} crossed the pty"
            );
        }
    }
    assert!(crossed.contains("日本語"), "{crossed}");
    assert_eq!(
        crossed.bytes().filter(|byte| *byte == 0x1b).count(),
        bytes.iter().filter(|byte| **byte == 0x1b).count(),
        "pty traversal adds or drops no escapes"
    );
}

#[test]
fn truncate_cell_never_splits_chars() {
    assert_eq!(truncate_cell("abc", 5), "abc");
    assert_eq!(truncate_cell("abc", 3), "abc");
    assert_eq!(truncate_cell("abcd", 3), "...");
    assert_eq!(truncate_cell("日本語", 2), "..");
    assert_eq!(truncate_cell("a", 0), "");
    assert_eq!(truncate_cell("", 4), "");
}

#[test]
fn truncate_path_tail_keeps_the_distinguishing_tail() {
    // Fits already return unchanged: no marker on whole paths.
    assert_eq!(truncate_path_tail("/a/b.so", 20), "/a/b.so");
    assert_eq!(truncate_path_tail("", 4), "");
    // Long paths keep their tail at a `/` boundary.
    assert_eq!(
        truncate_path_tail("/separate/physical/providers/provider.so", 28),
        ".../providers/provider.so"
    );
    assert_eq!(
        truncate_path_tail("/separate/physical/providers/provider.so", 33),
        ".../providers/provider.so"
    );
    // A tail without a `/` in range keeps the char cut.
    assert_eq!(
        truncate_path_tail("/averylongdirectoryname", 10),
        "...oryname"
    );
    // Wide chars never split and the cell never overflows.
    assert_eq!(truncate_path_tail("/lib/日本語.so", 10), "...本語.so");
    assert_eq!(truncate_path_tail("日本語", 2), "..");
    assert_eq!(truncate_path_tail("abcd", 3), "...");
    assert_eq!(truncate_path_tail("a", 0), "");
    // The `module ` prefix and the physical reference survive; the
    // path keeps its tail between them.
    assert_eq!(
        identity_path_cell(
            "module ",
            "/separate/physical/providers/provider.so",
            "",
            "m0",
            40
        ),
        "module .../providers/provider.so [m0]"
    );
    assert_eq!(
        identity_path_cell("module ", "/a/b.so", "", "m1", 40),
        "module /a/b.so [m1]"
    );
    // Suffix-aware cells truncate only the path and keep the `[dev ...]`
    // / origin suffix only when it fits: the file name and `[mN]` id win
    // over the suffix, rows stay distinct via the id.
    assert_eq!(
        identity_path_cell(
            "module ",
            "/separate/physical/providers/provider.so",
            " [dev 8:1 ino 100000]",
            "m0",
            80
        ),
        "module /separate/physical/providers/provider.so [dev 8:1 ino 100000] [m0]"
    );
    assert_eq!(
        identity_path_cell(
            "module ",
            "/separate/physical/providers/provider.so",
            " [dev 8:1 ino 100000]",
            "m0",
            60
        ),
        "module /separate/physical/providers/provider.so [m0]"
    );
    assert_eq!(
        identity_path_cell(
            "module ",
            "/separate/physical/providers/provider.so",
            " [dev 8:1 ino 100000]",
            "m0",
            40
        ),
        "module .../providers/provider.so [m0]"
    );
    // A path containing ` [` is never split: the structured suffix is
    // the only droppable part.
    let tricky = identity_path_cell(
        "module ",
        "/tmp/we [ird]/providers/provider.so",
        " [dev 8:1 ino 7]",
        "m2",
        40,
    );
    assert!(
        tricky.contains("provider.so") && tricky.contains("[m2]"),
        "{tricky}"
    );
    assert!(!tricky.contains("[dev"), "{tricky}");
}

#[test]
fn key_parsing_maps_navigation_promotion_quit_and_nothing_else() {
    fn scripted(bytes: &[u8]) -> Option<Key> {
        let mut remaining = bytes.to_vec();
        poll_key_from(&mut |into: &mut [u8]| {
            if remaining.is_empty() || into.is_empty() {
                return false;
            }
            let take = into.len().min(remaining.len());
            // Split multi-byte arrivals one byte at a time (a slow
            // terminal may deliver ESC [ A across reads).
            into[0] = remaining.remove(0);
            for slot in into.iter_mut().skip(1).take(take.saturating_sub(1)) {
                if remaining.is_empty() {
                    break;
                }
                *slot = remaining.remove(0);
            }
            true
        })
    }
    assert_eq!(scripted(b"q"), Some(Key::Quit));
    assert_eq!(scripted(b"Q"), Some(Key::Quit));
    assert_eq!(scripted(b"\x03"), Some(Key::Quit));
    assert_eq!(scripted(b"\x1b"), Some(Key::Quit));
    assert_eq!(scripted(b"k"), Some(Key::Up));
    assert_eq!(scripted(b"j"), Some(Key::Down));
    assert_eq!(scripted(b"\x1b[A"), Some(Key::Up));
    assert_eq!(scripted(b"\x1b[B"), Some(Key::Down));
    assert_eq!(scripted(b""), None);
    assert_eq!(scripted(b"d"), Some(Key::Promote));
    assert_eq!(scripted(b"D"), Some(Key::Promote));
    assert_eq!(scripted(b"x"), Some(Key::CancelPromotion));
    assert_eq!(scripted(b"X"), Some(Key::CancelPromotion));
    assert_eq!(scripted(b"z"), None);
    assert_eq!(scripted(b"\x1b[C"), None);
    assert_eq!(scripted(b"\t"), Some(Key::Detail));
}

#[test]
fn dashboard_on_off_capture_totals_identical_with_measured_overhead() {
    // E3 RISK GATE (in-crate): matched dashboard-on vs dashboard-off
    // runs over the SAME workload — capture totals identical, overhead
    // measured and reported (no claimed number without its
    // measurement). No time assertion: timing is evidence, and an
    // assertion on wall time would be load-flaky by construction.
    fn run_off() -> (serde_json::Value, Duration) {
        let mut harness = harness();
        let spec = ScaleSpec {
            name: "risk-gate",
            callers: 512,
            modules: 512,
            edges_per_caller: 8,
            endpoints_per_module: 4,
            first_pid: 82_000,
        };
        let start = Instant::now();
        harness.stage_scale(&spec);
        harness.commit();
        let document = harness.render();
        (document, start.elapsed())
    }
    fn run_on() -> (serde_json::Value, Duration, u64) {
        let mut harness = harness();
        let spec = ScaleSpec {
            name: "risk-gate",
            callers: 512,
            modules: 512,
            edges_per_caller: 8,
            endpoints_per_module: 4,
            first_pid: 82_000,
        };
        let start = Instant::now();
        harness.stage_scale(&spec);
        harness.commit();
        let document = harness.render();
        // The dashboard path: immutable capture through the bounded
        // handoff, then frames at several scroll positions.
        let started = document["observation"]["started_ns"].as_u64().unwrap();
        let ended = document["observation"]["ended_ns"].as_u64().unwrap();
        let presentation = Presentation::capture_dashboard(
            harness.coordinator(),
            "workload",
            started,
            ended,
            1,
            ended,
            ended.saturating_sub(started),
        );
        let handoff = DisplayHandoff::new();
        let mut tail = LogTail::bounded();
        tail.push("p11scope: pass 0: risk-gate run");
        handoff.offer(Arc::new(presentation), tail.snapshot());
        let frame = handoff.take().expect("offered frame");
        let viewport = Viewport {
            width: 80,
            height: 24,
        };
        let mut bytes_total = 0;
        for scroll in 0..10 {
            let mut state = DashboardState::new();
            for _ in 0..scroll {
                state.scroll_down(frame.presentation.edges.len());
            }
            bytes_total += render_frame(&frame, viewport, &state).len();
        }
        // Rendering must not mutate capture: re-render and compare.
        let again = harness.render();
        assert_eq!(document, again, "frames never mutate capture");
        (document, start.elapsed(), bytes_total as u64)
    }
    let (off, off_time) = run_off();
    let (on, on_time, frame_bytes) = run_on();
    // Identical ledgers first (readable diffs), then full-document
    // equality modulo wall-clock readings (the two runs own separate
    // capture clocks; every count, identity, state, and gap is pinned).
    let ledger = ScaleSpec {
        name: "risk-gate",
        callers: 512,
        modules: 512,
        edges_per_caller: 8,
        endpoints_per_module: 4,
        first_pid: 82_000,
    }
    .expected_ledger();
    crate::discovery::inventory_workload::assert_ledger(&off, &ledger);
    crate::discovery::inventory_workload::assert_ledger(&on, &ledger);
    let mut off_norm = off.clone();
    let mut on_norm = on.clone();
    normalize_timestamps(&mut off_norm);
    normalize_timestamps(&mut on_norm);
    assert_eq!(on_norm, off_norm, "dashboard-on/off capture identical");
    let overhead = on_time.saturating_sub(off_time);
    eprintln!(
        "risk gate (512 callers/512 modules/4096 edges, 10 frames): off={off_time:?} on={on_time:?} overhead={overhead:?} frame_bytes={frame_bytes}"
    );
}

/// Null every wall-clock reading so two matched runs compare on
/// counts, identities, states, and gaps — never on clock values.
fn normalize_timestamps(value: &mut serde_json::Value) {
    match value {
        serde_json::Value::Object(map) => {
            for (key, child) in map.iter_mut() {
                if key.ends_with("_ns") {
                    *child = serde_json::Value::Null;
                } else {
                    normalize_timestamps(child);
                }
            }
        }
        serde_json::Value::Array(items) => {
            for item in items {
                normalize_timestamps(item);
            }
        }
        _ => {}
    }
}

// ---------------------------------------------------------------------------
// REAL PTY tests: frames travel through a kernel pty pair (output
// processing, winsize, restoration sequences included).
// ---------------------------------------------------------------------------

/// A kernel pty pair for dashboard I/O tests.
struct Pty {
    master: File,
    slave: File,
}

impl Pty {
    fn open() -> Self {
        let mut master_fd: RawFd = -1;
        let mut slave_fd: RawFd = -1;
        let outcome = unsafe {
            libc::openpty(
                &mut master_fd,
                &mut slave_fd,
                std::ptr::null_mut(),
                std::ptr::null_mut(),
                std::ptr::null_mut(),
            )
        };
        assert_eq!(
            outcome,
            0,
            "openpty failed: {}",
            std::io::Error::last_os_error()
        );
        assert!(master_fd >= 0 && slave_fd >= 0);
        // Nonblocking master: reads poll with a deadline instead of
        // hanging the suite when an expectation fails.
        let flags = unsafe { libc::fcntl(master_fd, libc::F_GETFL) };
        unsafe {
            libc::fcntl(master_fd, libc::F_SETFL, flags | libc::O_NONBLOCK);
        }
        Self {
            master: unsafe { File::from_raw_fd(master_fd) },
            slave: unsafe { File::from_raw_fd(slave_fd) },
        }
    }

    fn set_winsize(&self, cols: u16, rows: u16) {
        let size = libc::winsize {
            ws_row: rows,
            ws_col: cols,
            ws_xpixel: 0,
            ws_ypixel: 0,
        };
        let outcome = unsafe { libc::ioctl(self.master.as_raw_fd(), libc::TIOCSWINSZ, &size) };
        assert_eq!(outcome, 0, "TIOCSWINSZ failed");
    }

    /// Read the master until `needle` appears or the deadline passes;
    /// returns everything read (pty output processing included).
    fn read_until(&mut self, needle: &[u8], timeout: Duration) -> Vec<u8> {
        use std::io::Read as _;
        let deadline = Instant::now() + timeout;
        let mut collected = Vec::new();
        let mut chunk = [0u8; 4096];
        while Instant::now() < deadline {
            match self.master.read(&mut chunk) {
                Ok(0) => std::thread::sleep(Duration::from_millis(10)),
                Ok(n) => {
                    collected.extend_from_slice(&chunk[..n]);
                    if collected.windows(needle.len()).any(|w| w == needle) {
                        return collected;
                    }
                }
                Err(error) if error.kind() == std::io::ErrorKind::WouldBlock => {
                    std::thread::sleep(Duration::from_millis(10));
                }
                Err(error) => panic!("pty master read failed: {error}"),
            }
        }
        panic!(
            "pty read timed out waiting for {needle:?}; got {} bytes: {collected:?}",
            collected.len()
        );
    }
}

#[test]
fn pty_frame_roundtrip_resize_and_layout() {
    let mut pty = Pty::open();
    pty.set_winsize(80, 24);
    let queried = Viewport::from_fd(pty.slave.as_raw_fd()).expect("pty winsize queries");
    assert_eq!(
        queried,
        Viewport {
            width: 80,
            height: 24
        }
    );
    let presentation = varied_presentation();
    let frame = frame_for(&presentation);
    let bytes = render_frame(&frame, queried, &DashboardState::new());
    pty.slave.write_all(&bytes).unwrap();
    pty.slave.flush().unwrap();
    // The footer's quit hint proves the whole frame crossed the pty.
    let seen = pty.read_until(b"q quit", Duration::from_secs(5));
    // Pty output processing translates \n to \r\n; normalize and
    // the bytes are exactly the rendered frame.
    let text = String::from_utf8_lossy(&seen).replace("\r\n", "\n");
    let expected = String::from_utf8_lossy(&bytes);
    assert!(
        text.contains(&expected[..expected.len().min(200)]),
        "frame head crossed intact"
    );
    assert!(text.contains("coverage:"), "{text}");
    // Resize to a small terminal: the SAME snapshot degrades.
    pty.set_winsize(60, 20);
    let small = Viewport::from_fd(pty.slave.as_raw_fd()).expect("resized winsize queries");
    assert_eq!(
        small,
        Viewport {
            width: 60,
            height: 20
        }
    );
    let bytes = render_frame(&frame, small, &DashboardState::new());
    pty.slave.write_all(&bytes).unwrap();
    pty.slave.flush().unwrap();
    // The whole minimal frame (its footer is its last row): its header
    // alone can arrive in a read before its coverage line does.
    let seen = pty.read_until(b"q quit", Duration::from_secs(5));
    let text = String::from_utf8_lossy(&seen).replace("\r\n", "\n");
    assert!(text.contains("minimal"), "{text}");
    assert!(text.contains("coverage:"), "{text}");
    assert!(text.contains("application "), "{text}");
    assert!(text.contains("module "), "{text}");
}

#[test]
fn pty_terminal_writer_restores_on_clean_and_error_paths() {
    // Clean path: enter, frame, drop — exit sequences follow content.
    let mut pty = Pty::open();
    pty.set_winsize(80, 24);
    {
        let mut writer = TerminalWriter::open(pty.slave.as_raw_fd()).unwrap();
        writer.enter().unwrap();
        let presentation = varied_presentation();
        let frame = frame_for(&presentation);
        let bytes = render_frame(
            &frame,
            Viewport {
                width: 80,
                height: 24,
            },
            &DashboardState::new(),
        );
        writer.frame(&bytes).unwrap();
        assert_eq!(writer.account().frames_written, 1);
    }
    let seen = pty.read_until(b"\x1b[?1049l", Duration::from_secs(5));
    let text = String::from_utf8_lossy(&seen);
    let enter = text.find("\x1b[?1049h").expect("enter sequence");
    let frame_at = text.find("p11scope inventory").expect("frame content");
    let exit = text.find("\x1b[?1049l").expect("exit sequence");
    assert!(enter < frame_at && frame_at < exit, "enter < frame < exit");
    assert!(text.contains("\x1b[?25l"), "cursor hidden");
    assert!(text.contains("\x1b[?25h"), "cursor restored");
    // Error path: a fallible scope returns Err through the writer —
    // restoration still lands (Drop runs on `?`).
    let mut pty = Pty::open();
    let outcome: std::io::Result<()> = (|| {
        let mut writer = TerminalWriter::open(pty.slave.as_raw_fd())?;
        writer.enter()?;
        writer.frame(b"partial")?;
        Err(std::io::Error::other("injected dashboard failure"))
    })();
    assert!(outcome.is_err());
    let seen = pty.read_until(b"\x1b[?1049l", Duration::from_secs(5));
    assert!(seen.windows(b"\x1b[?25h".len()).any(|w| w == b"\x1b[?25h"));
}

/// Fills the pty until its slave refuses more (nobody reads the master).
/// The kernel moves buffered output on asynchronously, which can reopen a
/// little room after a refusal: refill until a pass after a pause takes
/// nothing.
fn fill(pty: &Pty) {
    use std::io::Write as _;
    let mut filler = pty.slave.try_clone().unwrap();
    let flags = unsafe { libc::fcntl(filler.as_raw_fd(), libc::F_GETFL) };
    unsafe {
        libc::fcntl(filler.as_raw_fd(), libc::F_SETFL, flags | libc::O_NONBLOCK);
    }
    loop {
        let mut took = 0;
        while let Ok(wrote) = filler.write(&[b'.'; 1024]) {
            if wrote == 0 {
                break;
            }
            took += wrote;
        }
        if took == 0 {
            break;
        }
        std::thread::sleep(Duration::from_millis(50));
    }
    unsafe {
        libc::fcntl(filler.as_raw_fd(), libc::F_SETFL, flags);
    }
}

/// Reads whatever the master holds now, until it stays empty for `quiet`.
fn drain(pty: &mut Pty, quiet: Duration) -> Vec<u8> {
    use std::io::Read as _;
    let mut collected = Vec::new();
    let mut chunk = [0u8; 4096];
    let mut idle_since = Instant::now();
    while idle_since.elapsed() < quiet {
        match pty.master.read(&mut chunk) {
            Ok(n) if n > 0 => {
                collected.extend_from_slice(&chunk[..n]);
                idle_since = Instant::now();
            }
            _ => std::thread::sleep(Duration::from_millis(5)),
        }
    }
    collected
}

/// C5.3: a terminal that stops reading costs each frame at most the write
/// budget; its frames shed with counters, and the screen is still restored
/// once it reads again.
#[test]
fn pty_a_stalled_terminal_sheds_frames_within_the_write_budget() {
    let mut pty = Pty::open();
    let mut writer = TerminalWriter::open(pty.slave.as_raw_fd()).unwrap();
    writer.enter().unwrap();
    fill(&pty);
    let frame = vec![b'F'; 4096];
    for _ in 0..20 {
        let began = Instant::now();
        writer.frame(&frame).unwrap();
        let took = began.elapsed();
        assert!(
            took < FRAME_WRITE_BUDGET + Duration::from_millis(40),
            "a stalled frame write took {took:?}"
        );
    }
    let account = writer.account();
    assert_eq!(account.frames_written, 0, "{account:?}");
    assert_eq!(account.frames_shed, 20, "{account:?}");
    assert_eq!(account.bytes_shed, 20 * 4096, "{account:?}");
    // The reader comes back: the restore reaches it whole.
    let reader = std::thread::spawn(move || {
        let seen = pty.read_until(b"\x1b[?1049l", Duration::from_secs(5));
        (pty, seen)
    });
    assert!(writer.restore(), "{:?}", writer.account());
    let (_pty, seen) = reader.join().unwrap();
    assert!(
        seen.windows(4).any(|w| w == b"\x18\x1b[?"),
        "CAN before the restore"
    );
    assert!(
        !seen.contains(&b'F'),
        "no shed frame byte reached the terminal"
    );
}

/// C5.3: a frame the terminal took only in part is counted cut, and the
/// next frame starts with CAN (aborting the cut escape sequence) before
/// its full repaint.
#[test]
fn pty_a_frame_cut_short_is_repaired_by_the_next() {
    let mut pty = Pty::open();
    let mut writer = TerminalWriter::open(pty.slave.as_raw_fd()).unwrap();
    fill(&pty);
    // Free a little room, less than the frame.
    let mut freed = 0;
    let mut chunk = [0u8; 512];
    while freed < 1024 {
        use std::io::Read as _;
        match pty.master.read(&mut chunk) {
            Ok(n) => freed += n,
            Err(_) => std::thread::sleep(Duration::from_millis(5)),
        }
    }
    writer.frame(&[b'A'; 32 * 1024]).unwrap();
    let account = writer.account();
    assert_eq!(
        (account.frames_shed, account.frames_cut),
        (1, 1),
        "{account:?}"
    );
    assert!(account.bytes_shed > 0 && account.bytes_shed < 32 * 1024);
    drain(&mut pty, Duration::from_millis(100));
    writer.frame(b"BBBB").unwrap();
    let seen = drain(&mut pty, Duration::from_millis(100));
    assert!(
        seen.ends_with(b"\x18BBBB"),
        "{:?}",
        String::from_utf8_lossy(&seen)
    );
    assert_eq!(writer.account().frames_written, 1);
    // Repaired: the frame after it carries no prefix.
    writer.frame(b"CCCC").unwrap();
    let seen = drain(&mut pty, Duration::from_millis(100));
    assert_eq!(seen, b"CCCC");
}

/// Review N1: a sustained stall cuts a frame, then sheds the next ones
/// whole; the repair is still owed, so the first frame written after the
/// stall starts with CAN.
#[test]
fn pty_a_repair_survives_frames_shed_whole_after_a_cut() {
    let mut pty = Pty::open();
    let mut writer = TerminalWriter::open(pty.slave.as_raw_fd()).unwrap();
    fill(&pty);
    let mut freed = 0;
    let mut chunk = [0u8; 512];
    while freed < 1024 {
        use std::io::Read as _;
        match pty.master.read(&mut chunk) {
            Ok(n) => freed += n,
            Err(_) => std::thread::sleep(Duration::from_millis(5)),
        }
    }
    writer.frame(&[b'A'; 32 * 1024]).unwrap();
    fill(&pty);
    writer.frame(&[b'X'; 4096]).unwrap();
    writer.frame(&[b'X'; 4096]).unwrap();
    let account = writer.account();
    assert_eq!(
        (
            account.frames_shed,
            account.frames_cut,
            account.frames_written
        ),
        (3, 1, 0),
        "{account:?}"
    );
    drain(&mut pty, Duration::from_millis(100));
    writer.frame(b"BBBB").unwrap();
    let seen = drain(&mut pty, Duration::from_millis(100));
    assert!(
        seen.ends_with(b"\x18BBBB"),
        "{:?}",
        String::from_utf8_lossy(&seen)
    );
}

/// C5.3, the display under its loop: with a terminal that never reads,
/// every service tick still returns within the frame budget (keys never
/// wait either), frames shed with counters, and the display restores the
/// screen once the terminal reads again. The ticks run on their own
/// thread: a blocking write would hang it, and the watchdog fails the
/// test instead of the suite.
#[test]
fn pty_display_ticks_never_wait_on_a_stalled_terminal() {
    let mut pty = Pty::open();
    pty.set_winsize(200, 60);
    let output = pty.slave.as_raw_fd();
    let input = pty.slave.try_clone().unwrap();
    let input_fd = input.as_raw_fd();
    fill(&pty);
    let (done, finished) = std::sync::mpsc::channel();
    let ticker = std::thread::spawn(move || {
        let io = DashboardIo {
            output,
            input: Some(input_fd),
            account: None,
            stderr_fd: 2,
            stderr: StderrRoute::Leave,
        };
        let mut display = Display::open(&io, "pid:1").unwrap();
        let presentation = varied_presentation();
        let mut durations = Vec::new();
        let began = Instant::now();
        let mut ticks = 0;
        // At least 1.5 s and at least 75 ticks: a loaded host stretches the
        // 20 ms sleeps, which must not starve the tick count. A tick that
        // blocks on the stalled terminal is still caught by the 10 s
        // receive below and by the slowest-tick bound.
        while began.elapsed() < Duration::from_millis(1500) || ticks < 75 {
            // A pass about every 10 ticks, as the 1 s cadence over 20 ms
            // ticks would offer (scaled down).
            if ticks % 10 == 0 {
                display.offer(presentation.clone());
            }
            ticks += 1;
            let tick = Instant::now();
            display.tick();
            durations.push(tick.elapsed());
            std::thread::sleep(Duration::from_millis(20));
        }
        let account = display.account();
        done.send((durations, account)).unwrap();
        // Restore once the reader is back (the main thread drains).
        display.restore();
        let restored = display.account().terminal.restored;
        drop(input);
        restored
    });
    let (mut durations, account) = finished
        .recv_timeout(Duration::from_secs(10))
        .expect("a display tick blocked on the stalled terminal");
    durations.sort();
    // The typical tick stays within the frame budget. A single tick may be
    // delayed by the scheduler on a loaded host, but never for anything like
    // a blocking write to the stalled terminal.
    let median = durations[durations.len() / 2];
    let slowest = *durations.last().expect("ticks ran");
    assert!(
        median < FRAME_WRITE_BUDGET + Duration::from_millis(40),
        "median tick {median:?}"
    );
    assert!(slowest < Duration::from_secs(1), "slowest tick {slowest:?}");
    assert!(account.ticks >= 50, "{account:?}");
    // The typical tick is judged above by its median; a single gap may be
    // stretched by the scheduler on a loaded host, never by a write that
    // waits on the stalled terminal (seconds).
    assert!(account.longest_gap < Duration::from_secs(1), "{account:?}");
    assert!(
        account.longest_pass_gap < Duration::from_secs(1),
        "{account:?}"
    );
    assert!(account.terminal.frames_shed >= 3, "{account:?}");
    assert_eq!(account.terminal.frames_written, 0, "{account:?}");
    let seen = pty.read_until(b"\x1b[?1049l", Duration::from_secs(5));
    assert!(ticker.join().unwrap(), "restore reached the terminal");
    assert!(
        seen.windows(6).any(|w| w == b"\x1b[?25h"),
        "cursor restored"
    );
}

/// C5.3: restoring the screen on a terminal that never reads again waits
/// at most the restore budget, then sheds the sequence and says so.
#[test]
fn pty_a_restore_on_a_terminal_that_never_reads_is_bounded() {
    let pty = Pty::open();
    let fd = pty.slave.as_raw_fd();
    let (done, finished) = std::sync::mpsc::channel();
    std::thread::spawn(move || {
        let mut writer = TerminalWriter::open(fd).unwrap();
        writer.enter().unwrap();
        fill(&pty);
        let began = Instant::now();
        let restored = writer.restore();
        done.send((restored, began.elapsed())).unwrap();
        drop(pty);
    });
    // Fixed bounds (not derived from the budget): the documented 1 s.
    let (restored, took) = finished
        .recv_timeout(Duration::from_secs(10))
        .expect("the restore blocked on a terminal that never reads");
    assert!(!restored, "nothing could reach the terminal");
    assert!(took < Duration::from_millis(1250), "{took:?}");
}

/// Review L1: a restore the terminal shed is tried once more (after the
/// report): a terminal that reads again gets the whole sequence, CAN
/// first; a restore that went through is never repeated.
#[test]
fn pty_a_shed_restore_is_retried_once() {
    let pty = Pty::open();
    let mut writer = TerminalWriter::open(pty.slave.as_raw_fd()).unwrap();
    writer.enter().unwrap();
    fill(&pty);
    assert!(!writer.restore(), "nothing could reach the terminal");
    let reader = std::thread::spawn(move || {
        let mut pty = pty;
        let seen = pty.read_until(b"\x1b[?1049l", Duration::from_secs(5));
        (pty, seen)
    });
    assert!(
        writer.retry_restore(Duration::from_secs(5)),
        "{:?}",
        writer.account()
    );
    let (mut pty, seen) = reader.join().unwrap();
    assert!(
        seen.ends_with(RESTORE_SCREEN),
        "the whole sequence, CAN first"
    );
    let account = writer.account();
    assert!(account.restored && account.restore_retried, "{account:?}");
    assert!(writer.retry_restore(Duration::from_secs(5)));
    assert!(drain(&mut pty, Duration::from_millis(100)).is_empty());
    // A restore that went through first time is not retried.
    let mut pty = Pty::open();
    let mut writer = TerminalWriter::open(pty.slave.as_raw_fd()).unwrap();
    writer.enter().unwrap();
    assert!(writer.restore());
    drain(&mut pty, Duration::from_millis(100));
    assert!(writer.retry_restore(Duration::from_secs(5)));
    assert!(!writer.account().restore_retried);
    assert!(drain(&mut pty, Duration::from_millis(100)).is_empty());
}

/// C5.3: the stop's closing lines share one budget on a stderr that does
/// not read: past it each line is shed after the floor wait, counted.
#[test]
fn notices_on_a_stalled_stderr_share_one_budget() {
    let mut fds = [0; 2];
    assert_eq!(unsafe { libc::pipe(fds.as_mut_ptr()) }, 0);
    let (reader, writer) = unsafe { (File::from_raw_fd(fds[0]), File::from_raw_fd(fds[1])) };
    let mut sink =
        crate::sink::SinkWriter::new(crate::sink::StdoutInner::File(writer.try_clone().unwrap()))
            .unwrap();
    // Fill the pipe through the sink's own nonblocking description.
    {
        use std::io::Write as _;
        let mut filler = writer;
        while filler.write(&[b'.'; 4096]).is_ok() {}
    }
    sink.take_drops();
    let (done, finished) = std::sync::mpsc::channel();
    std::thread::spawn(move || {
        let mut notices = Notices::over(sink, Duration::from_millis(200));
        let began = Instant::now();
        for line in 0..5 {
            notices.line(&format!("notice {line}"));
        }
        done.send((notices.shed(), began.elapsed())).unwrap();
    });
    let (shed, took) = finished
        .recv_timeout(Duration::from_secs(5))
        .expect("a notice blocked on the stalled stderr");
    assert_eq!(shed, 5);
    assert!(took < Duration::from_millis(500), "{took:?}");
    drop(reader);
}
