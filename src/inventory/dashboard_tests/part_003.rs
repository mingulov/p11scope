
/// Review N2: once the shared budget is spent on a stalled stderr, a
/// later line still gets its floor wait, so a stderr that reads again
/// takes it.
#[test]
fn notices_reach_a_stderr_that_reads_again_after_the_budget_is_spent() {
    use std::io::Read as _;
    let fds = crate::test_support::cloexec_pipe();
    let (mut reader, writer) = unsafe { (File::from_raw_fd(fds[0]), File::from_raw_fd(fds[1])) };
    let sink =
        crate::sink::SinkWriter::new(crate::sink::StdoutInner::File(writer.try_clone().unwrap()))
            .unwrap();
    {
        use std::io::Write as _;
        let mut filler = writer;
        while filler.write(&[b'.'; 4096]).is_ok() {}
    }
    let mut notices = Notices::over(sink, Duration::from_millis(20));
    notices.line("shed while stalled");
    assert_eq!(notices.shed(), 1);
    // The reader drains everything it was sent.
    let mut chunk = [0u8; 65536];
    let flags = unsafe { libc::fcntl(reader.as_raw_fd(), libc::F_GETFL) };
    unsafe {
        libc::fcntl(reader.as_raw_fd(), libc::F_SETFL, flags | libc::O_NONBLOCK);
    }
    while reader.read(&mut chunk).is_ok_and(|read| read > 0) {}
    notices.line("delivered once it reads");
    assert_eq!((notices.written(), notices.shed()), (1, 1));
    let read = reader.read(&mut chunk).unwrap();
    assert_eq!(&chunk[..read], b"delivered once it reads\n");
}

/// C5.3: the loop's last stretch, from its last tick to the stop, counts
/// as a service gap (a pass that held the loop until the stop is not
/// hidden by the missing next tick).
#[test]
fn pty_the_stretch_before_the_stop_counts_as_a_gap() {
    let pty = Pty::open();
    let io = DashboardIo {
        output: pty.slave.as_raw_fd(),
        input: None,
        account: None,
        stderr_fd: 2,
        stderr: StderrRoute::Leave,
    };
    let mut display = Display::open(&io, "pid:1").unwrap();
    display.tick();
    std::thread::sleep(Duration::from_millis(150));
    display.restore();
    let account = display.account();
    assert!(
        account.longest_gap >= Duration::from_millis(150),
        "{account:?}"
    );
}

/// A stand-in for the process's stderr (review M1): a file only this
/// test writes, behind an fd of its own (the test process's fd 2 is
/// never touched).
struct FakeStderr {
    file: File,
    fd: std::os::fd::OwnedFd,
}

impl FakeStderr {
    fn open() -> Self {
        let file = tempfile::tempfile().unwrap();
        let fd = file.try_clone().unwrap().into();
        Self { file, fd }
    }

    fn raw(&self) -> RawFd {
        self.fd.as_raw_fd()
    }

    /// A writer of the process's stderr (a scan diagnostic, a panic).
    fn write(&self, line: &str) {
        let bytes = format!("{line}\n");
        let wrote = unsafe { libc::write(self.raw(), bytes.as_ptr().cast(), bytes.len()) };
        assert_eq!(wrote, bytes.len() as isize);
    }

    fn text(&self) -> String {
        use std::io::{Read as _, Seek as _};
        let mut file = &self.file;
        file.rewind().unwrap();
        let mut text = String::new();
        file.read_to_string(&mut text).unwrap();
        text
    }
}

fn display_over(pty: &Pty, stderr: &FakeStderr, route: StderrRoute) -> Display {
    let io = DashboardIo {
        output: pty.slave.as_raw_fd(),
        input: None,
        account: None,
        stderr_fd: stderr.raw(),
        stderr: route,
    };
    Display::open(&io, "pid:1").unwrap()
}

/// Review M1: a stderr that is the terminal is captured while the screen
/// is up, and at the restore everything it held (also what arrived after
/// the last pass) and every pass warning is replayed on the real stderr,
/// which is then back in place. Progress lines are not replayed.
#[test]
fn pty_a_captured_stderr_is_replayed_on_the_real_stderr_at_the_restore() {
    let pty = Pty::open();
    let stderr = FakeStderr::open();
    let mut display = display_over(&pty, &stderr, StderrRoute::Capture);
    stderr.write("discovery: a stray diagnostic");
    display.warn("p11scope: pass failed, continuing without its scan");
    display.log("p11scope: pass 1: 1 scanned");
    display.offer(varied_presentation());
    stderr.write("discovery: after the last pass");
    assert_eq!(stderr.text(), "", "nothing reached the real stderr yet");
    display.restore();
    let text = stderr.text();
    assert!(
        text.starts_with("p11scope: stderr while the dashboard ran (3 lines):\n"),
        "{text}"
    );
    for kept in [
        "discovery: a stray diagnostic\n",
        "p11scope: pass failed, continuing without its scan\n",
        "discovery: after the last pass\n",
    ] {
        assert!(text.contains(kept), "{kept:?} in {text}");
    }
    assert!(!text.contains("pass 1:"), "{text}");
    let account = display.account().stderr;
    assert_eq!(
        (
            account.route,
            account.replayed,
            account.dropped,
            account.undrained
        ),
        (StderrRoute::Capture, 3, 0, false),
        "{account:?}"
    );
    // The stderr fd is back on the real stderr.
    stderr.write("after the restore");
    assert!(stderr.text().ends_with("after the restore\n"));
}

/// The save-then-capture twin: the observer saves its stdio descriptions
/// at startup, then the dashboard captures a terminal stderr. A
/// diagnostic written while the capture runs must land in the capture —
/// never bypass it through the saved copy. The child owns fd 2 (a fresh
/// `OnceLock`, a pty stderr), so only it may run this.
const STDIO_CAPTURE_CHILD: &str = "P11SCOPE_DASHBOARD_STDIO_CHILD";
const STDIO_CAPTURE_LINE: &str = "dashboard-stdio-twin marker";

fn stdio_capture_child() {
    if std::env::var(STDIO_CAPTURE_CHILD).is_err() {
        return;
    }
    let mut pty = Pty::open();
    // SAFETY: `dup2` of our own pty slave onto fd 2.
    assert_eq!(unsafe { libc::dup2(pty.slave.as_raw_fd(), 2) }, 2);
    // fd 2 is the terminal, as in production: the save preserves it.
    let mut stat: libc::stat = unsafe { std::mem::zeroed() };
    assert_eq!(unsafe { libc::fstat(2, &raw mut stat) }, 0);
    assert_eq!(stat.st_mode & libc::S_IFMT, libc::S_IFCHR);
    crate::sink::preserve_stdio_private_descriptions();
    let capture = StderrCapture::begin(2).expect("capture begins on the pty stderr");
    crate::sink::try_stderr_line(STDIO_CAPTURE_LINE).expect("diagnostic writes");
    let end = capture.finish(Duration::from_secs(5));
    println!(
        "captured while the save was active: {:?} (drained={})",
        end.lines, end.drained
    );
    assert!(
        end.lines.iter().any(|line| line == STDIO_CAPTURE_LINE),
        "the capture must hold the diagnostic, not bypass it to the saved pty: {:?}",
        end.lines
    );
    // And the bypass target — the pty itself — must not have seen it.
    let leaked = drain(&mut pty, Duration::from_millis(100));
    assert!(
        !leaked
            .windows(STDIO_CAPTURE_LINE.len())
            .any(|bytes| bytes == STDIO_CAPTURE_LINE.as_bytes()),
        "the diagnostic bypassed the capture to the pty: {:?}",
        String::from_utf8_lossy(&leaked)
    );
    println!("STDIO_CAPTURE_OK");
    std::process::exit(0);
}

/// Class table: `StderrCapture::finish` waits at most its bound for the
/// reader, even when a held pipe write end (an inheriting child's) keeps
/// EOF away — it reports `drained: false` instead of hanging. The finish
/// runs on its own thread with an outer timeout, so a regression to an
/// unbounded wait fails instead of hanging the suite.
#[test]
fn stderr_capture_finish_returns_within_its_bound_while_the_pipe_stays_open() {
    // A scratch fd to capture (production captures fd 2); /dev/null
    // keeps the save/restore off the real stderr.
    let scratch = File::open("/dev/null").expect("scratch fd");
    let fd = scratch.as_raw_fd();
    let capture = StderrCapture::begin(fd).expect("capture begins");
    // SAFETY: `dup` of our own captured fd; the extra pipe write end
    // stays open like an inheriting child's would.
    let held = unsafe { libc::dup(fd) };
    assert!(held >= 0, "the hold succeeds");
    // SAFETY: `held` is a fresh owned descriptor, closed on drop.
    let held = unsafe { File::from_raw_fd(held) };
    let wait = Duration::from_millis(50);
    let (done_tx, done_rx) = std::sync::mpsc::channel();
    let start = Instant::now();
    std::thread::spawn(move || {
        let end = capture.finish(wait);
        let _ = done_tx.send(end.drained);
    });
    let drained = done_rx
        .recv_timeout(Duration::from_secs(5))
        .expect("finish returns within its bound while the pipe stays open");
    let elapsed = start.elapsed();
    assert!(!drained, "the held pipe reports undrained, not a hang");
    assert!(
        elapsed < Duration::from_secs(5),
        "finish stays near its bound ({elapsed:?})"
    );
    drop(held);
}

#[test]
fn pty_a_saved_stdio_copy_does_not_bypass_the_stderr_capture() {
    stdio_capture_child();
    let module = module_path!().split_once("::").unwrap().1;
    let output = std::process::Command::new(std::env::current_exe().unwrap())
        .args([
            "--exact",
            &format!("{module}::pty_a_saved_stdio_copy_does_not_bypass_the_stderr_capture"),
            "--nocapture",
        ])
        .env(STDIO_CAPTURE_CHILD, "1")
        .stdout(std::process::Stdio::piped())
        .output()
        .unwrap();
    assert!(
        output.status.success(),
        "the capture must hold the diagnostic: {output:?}"
    );
    assert!(
        String::from_utf8_lossy(&output.stdout).contains("STDIO_CAPTURE_OK"),
        "the child never confirmed the capture: {output:?}"
    );
}

/// Review M1 (F8): a panic under the dashboard writes its message into the
/// capture; the unwind restores the screen and replays it.
#[test]
fn pty_a_panic_message_survives_the_dashboard() {
    let pty = Pty::open();
    let stderr = FakeStderr::open();
    let unwound = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
        let _display = display_over(&pty, &stderr, StderrRoute::Capture);
        // What the panic hook writes to the process's stderr.
        stderr.write("thread 'main' panicked at src/inventory/mod.rs:1:1:");
        stderr.write("an injected invariant failure");
        panic!("an injected invariant failure");
    }));
    assert!(unwound.is_err());
    let text = stderr.text();
    assert!(
        text.contains(
            "thread 'main' panicked at src/inventory/mod.rs:1:1:\nan injected invariant failure\n"
        ),
        "{text}"
    );
}

/// Review M1: a stderr that is not the terminal (`2>file`) is left alone,
/// and the log lines (progress and warnings) are mirrored to it as they
/// come, like the classic path's.
#[test]
fn pty_a_stderr_file_gets_the_log_lines_as_they_come() {
    let pty = Pty::open();
    let stderr = FakeStderr::open();
    let mut display = display_over(&pty, &stderr, StderrRoute::Mirror);
    stderr.write("discovery: a direct diagnostic");
    display.log("p11scope: pass 1: 1 scanned");
    display.warn("p11scope: pass 3: caller c0 exited");
    display.offer(varied_presentation());
    assert_eq!(
        stderr.text(),
        "discovery: a direct diagnostic\np11scope: pass 1: 1 scanned\n\
         p11scope: pass 3: caller c0 exited\n"
    );
    display.restore();
    assert_eq!(stderr.text().lines().count(), 3, "nothing replayed twice");
    let account = display.account().stderr;
    assert_eq!(
        (account.mirrored, account.mirror_shed),
        (2, 0),
        "{account:?}"
    );
}

/// Review M1 (L3): a stderr pipe nobody reads (its reopen fails with
/// ENXIO, a write would be EPIPE) sheds the closing lines with counts and
/// never panics or blocks.
#[test]
fn notices_on_a_readerless_stderr_shed_without_panicking() {
    let fds = crate::test_support::cloexec_pipe();
    let (reader, writer) = unsafe { (File::from_raw_fd(fds[0]), File::from_raw_fd(fds[1])) };
    // Opened while the reader is there; the reader then goes away.
    let mut late = Notices::on_fd(writer.as_raw_fd(), Duration::from_millis(100));
    crate::test_support::close_read_end(reader, &writer);
    let mut early = Notices::on_fd(writer.as_raw_fd(), Duration::from_millis(100));
    for line in 0..3 {
        late.line(&format!("closing line {line}"));
        early.line(&format!("closing line {line}"));
    }
    assert_eq!((late.written(), late.shed()), (0, 3));
    assert_eq!((early.written(), early.shed()), (0, 3));
}

#[test]
fn pty_raw_mode_roundtrips_without_touching_stdin() {
    let pty = Pty::open();
    let fd = pty.slave.as_raw_fd();
    let mut before: libc::termios = unsafe { std::mem::zeroed() };
    assert_eq!(unsafe { libc::tcgetattr(fd, &mut before) }, 0);
    {
        let guard = RawModeGuard::enter_fd(fd).unwrap().expect("slave is a tty");
        let mut raw: libc::termios = unsafe { std::mem::zeroed() };
        assert_eq!(unsafe { libc::tcgetattr(fd, &mut raw) }, 0);
        assert_eq!(raw.c_lflag & libc::ICANON, 0, "canonical off");
        assert_eq!(raw.c_lflag & libc::ECHO, 0, "echo off");
        assert_eq!(raw.c_lflag & libc::ISIG, 0, "signal-chars off");
        assert_ne!(raw.c_oflag & libc::OPOST, 0, "output processing kept");
        drop(guard);
    }
    let mut after: libc::termios = unsafe { std::mem::zeroed() };
    assert_eq!(unsafe { libc::tcgetattr(fd, &mut after) }, 0);
    assert_eq!(
        (
            before.c_iflag,
            before.c_oflag,
            before.c_cflag,
            before.c_lflag
        ),
        (after.c_iflag, after.c_oflag, after.c_cflag, after.c_lflag),
        "termios restored exactly"
    );
    // Non-terminals decline raw mode instead of failing.
    let tmp = tempfile::NamedTempFile::new().unwrap();
    assert!(RawModeGuard::enter_fd(tmp.as_raw_fd()).unwrap().is_none());
}

#[test]
fn pty_large_inventory_renders_through_bounded_views() {
    // E1 scale: 4096 callers + 4096 modules through an 80×24 window.
    let mut harness = harness();
    let spec = ScaleSpec {
        name: "dash-scale",
        callers: 4096,
        modules: 4096,
        edges_per_caller: 1,
        endpoints_per_module: 4,
        first_pid: 90_000,
    };
    harness.stage_scale(&spec);
    harness.commit();
    let document = harness.render();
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
    assert_eq!(presentation.callers.len(), 4096);
    assert_eq!(presentation.modules.len(), 4096);
    assert_eq!(presentation.edges.len(), 4096);
    let frame = frame_for(&presentation);
    let bytes = render_frame(
        &frame,
        Viewport {
            width: 80,
            height: 24,
        },
        &DashboardState::new(),
    );
    // Bounded: exactly the viewport, however large the capture.
    let text = frame_text(&bytes);
    assert_eq!(text.split('\n').count(), 24);
    assert!(text.contains("4096 callers"), "{text}");
    assert!(text.contains("4096 edges"), "{text}");
    assert!(text.contains("more below"), "{text}");
    // ... and the bounded frame crosses a real pty intact.
    let mut pty = Pty::open();
    pty.set_winsize(80, 24);
    pty.slave.write_all(&bytes).unwrap();
    pty.slave.flush().unwrap();
    let seen = pty.read_until(b"q quit", Duration::from_secs(10));
    let text = String::from_utf8_lossy(&seen).replace("\r\n", "\n");
    assert!(text.contains("4096 callers"), "{text}");
    assert!(text.contains("more below"), "{text}");
    // Scrolling traverses without narrowing totals.
    let mut scrolled = DashboardState::new();
    for _ in 0..4000 {
        scrolled.scroll_down(4096);
    }
    let bytes = render_frame(
        &frame,
        Viewport {
            width: 80,
            height: 24,
        },
        &scrolled,
    );
    let text = frame_text(&bytes);
    assert!(text.contains("4096 edges"), "{text}");
    assert!(text.contains("^ +"), "{text}");
}

#[test]
fn starved_windows_stay_honest_about_showing_nothing() {
    // A room too small for even the minimal block shows the honest
    // line (never bare markers), and the range names 0-0 (never an
    // edge the frame does not show).
    let presentation = varied_presentation();
    assert!(!presentation.edges.is_empty());
    let (lines, shown) = render_edge_window(&presentation, 80, 2, 0, false, None);
    assert_eq!(shown, 0);
    assert_eq!(
        lines,
        vec!["(no edges fit here; scroll or enlarge the terminal)".to_string()]
    );
    assert_eq!(visible_item_range(0, 13, 3), (0, 0));
    assert_eq!(visible_item_range(0, 0, 0), (0, 0));
    // The normal path is unchanged: counts, not scroll arithmetic.
    assert_eq!(visible_item_range(2, 13, 1), (2, 3));
    // Sanity: the same fixture shows edges once the room suffices.
    let (_, shown) = render_edge_window(&presentation, 80, 7, 0, false, None);
    assert!(shown > 0);
}

/// Capture the harness state as a presentation (the varied tail,
/// factored for the detail-page fixtures).
fn capture_presentation(harness: &Harness) -> Presentation {
    let document = harness.render();
    let started = document["observation"]["started_ns"].as_u64().unwrap();
    let ended = document["observation"]["ended_ns"].as_u64().unwrap();
    let passes = document["observation"]["passes"].as_u64().unwrap();
    Presentation::capture_dashboard(
        harness.coordinator(),
        "workload",
        started,
        ended,
        passes,
        ended,
        ended.saturating_sub(started),
    )
}

/// One caller, one edge, one completed sign: the observed edge the
/// detail pages page over. Returns the presentation plus the
/// evidence counters the JSON carries (the pages must match them).
fn observed_presentation() -> Presentation {
    let mut harness = harness();
    let spec = ScaleSpec {
        name: "dash-detail",
        callers: 1,
        modules: 1,
        edges_per_caller: 1,
        endpoints_per_module: 1,
        first_pid: 81_000,
    };
    harness.stage_scale(&spec);
    harness.commit();
    let caller = harness.coordinator().adapter().live_id(81_000).unwrap();
    let key = ModuleKey::known(crate::discovery::identity::KernelFileIdentity::scripted(8, 1, 100_000), Some("sha000000".into()));
    let init = SemanticCall {
        function: "C_SignInit".into(),
        rv: 0,
        session: 7,
        mechanism: 0x1087,
        capture: p11scope_ebpf_common::capture::MECHANISM_VALUE
            | p11scope_ebpf_common::capture::OUTPUT_NON_NULL,
        ts_ns: 100,
        ..SemanticCall::default()
    };
    let op = SemanticCall {
        function: "C_Sign".into(),
        rv: 0,
        session: 7,
        capture: p11scope_ebpf_common::capture::MECHANISM_NONE
            | p11scope_ebpf_common::capture::OUTPUT_NON_NULL,
        ts_ns: 110,
        ..SemanticCall::default()
    };
    harness.observe_semantic(caller, &key, init);
    harness.observe_semantic(caller, &key, op);
    harness.coordinator_mut().registry_mut().record_gap(RegistryGap {
        caller: None,
        module: None,
        pid: None,
        subject: "detail probe gap".into(),
        reason: "the gaps page must show this row verbatim even when it wraps across two eighty-column terminal lines".into(),
        budget: None,
        units: None,
    });
    harness.commit();
    capture_presentation(&harness)
}

/// The gaps-page content lines for gap `head` (the `gap i/n …`
/// line), whitespace-normalized the way word-wrap reflows: words in
/// order, single spaces. Equals the snapshot gap line when the page
/// shows the gap whole.
fn normalized_gap_content(text: &str, head: &str) -> String {
    let clean = text.replace("\x1b[K", "");
    let mut lines = clean.lines().skip_while(|line| *line != head);
    assert_eq!(lines.next(), Some(head));
    let content: Vec<&str> = lines.take_while(|line| line.starts_with(' ')).collect();
    assert!(!content.is_empty(), "gap {head} shows its text");
    content
        .join(" ")
        .split_whitespace()
        .collect::<Vec<_>>()
        .join(" ")
}

#[test]
fn detail_pages_keep_shaved_facts_reachable_at_80x14() {
    // F6: the summary shaves counters and gap rows behind explicit
    // markers at 80x14; the evidence page shows all nine counters
    // and the gaps page the wrapped gap row — every fact reachable
    // across frames, every frame honest about its window.
    let presentation = observed_presentation();
    assert_eq!(presentation.edges.len(), 1);
    assert_eq!(presentation.gaps.len(), 1);
    let frame = frame_for(&presentation);
    let viewport = Viewport {
        width: 80,
        height: 14,
    };
    let mut summary = DashboardState::new();
    assert_eq!(summary.detail, DetailPage::Summary);
    let text = frame_text(&render_frame(&frame, viewport, &summary));
    assert!(text.contains("evidence +9 hidden"), "{text}");
    // The gap row fits but truncates mid-reason: the summary names
    // the gap, the gaps page below carries its whole text.
    assert!(text.contains("gap [detail probe gap]"), "{text}");
    assert!(!text.contains("eighty-column terminal lines"), "{text}");
    assert!(text.contains("--- edges 1-1 of 1 [summary]"), "{text}");
    assert!(
        text.contains("scroll 0/0 | showing edges 1-1 of 1 | j/k scroll, tab details, q quit"),
        "{text}"
    );
    summary.next_detail();
    assert_eq!(summary.detail, DetailPage::Evidence);
    let text = frame_text(&render_frame(&frame, viewport, &summary));
    assert!(!text.contains("no edges fit"), "{text}");
    assert_eq!(text.matches("ev ").count(), 9, "{text}");
    for short in [
        "reconc",
        "cancel_amb",
        "cancel_flags",
        "op_imports",
        "auth_amb",
        "cap_fail",
        "async_dup",
        "async_evict",
        "unmatch_close",
    ] {
        assert!(text.contains(&format!("ev {short}=0")), "{text}");
    }
    assert!(!text.contains("hidden"), "{text}");
    // The evidence page carries the edge's full coverage label (the
    // summary shows only the compact entries form).
    assert!(text.contains("coverage unknown (scan only)"), "{text}");
    assert!(text.contains("--- edges 1-1 of 1 [evidence]"), "{text}");
    summary.next_detail();
    assert_eq!(summary.detail, DetailPage::Gaps);
    let text = frame_text(&render_frame(&frame, viewport, &summary));
    assert!(text.contains("gap 1/1 caller * module *"), "{text}");
    assert_eq!(
        normalized_gap_content(&text, "gap 1/1 caller * module *"),
        "gap [detail probe gap] the gaps page must show this row verbatim even when it wraps across two eighty-column terminal lines",
    );
    assert!(text.contains("--- gaps 1-1 of 1 [gaps]"), "{text}");
    assert!(
        text.contains("scroll 0/0 | showing gaps 1-1 of 1 | j/k scroll, tab details, q quit"),
        "{text}"
    );
    summary.next_detail();
    assert_eq!(summary.detail, DetailPage::Summary);
}

#[test]
fn gaps_page_lists_gaps_that_name_no_edge() {
    // F6: a caller-qualified gap for a caller with no edge rides no
    // summary block; the gaps ledger lists it with attribution.
    let mut harness = harness();
    let spec = ScaleSpec {
        name: "dash-orphan-gap",
        callers: 1,
        modules: 1,
        edges_per_caller: 1,
        endpoints_per_module: 1,
        first_pid: 82_000,
    };
    harness.stage_scale(&spec);
    harness.commit();
    harness
        .coordinator_mut()
        .registry_mut()
        .record_gap(RegistryGap {
        caller: Some(CallerId(7)),
        module: None,
        pid: Some(82_009),
        subject: "caller capacity exhausted".into(),
        reason:
            "the registry retains at most 3 callers (requested caller 4); the mapping was dropped"
                .into(),
        budget: Some(BudgetRefusal {
            resource: "callers",
            limit: 3,
            requested: 4,
        }),
        units: None,
    });
    harness.commit();
    let presentation = capture_presentation(&harness);
    assert_eq!(presentation.edges.len(), 1);
    assert_eq!(presentation.gaps.len(), 1);
    let frame = frame_for(&presentation);
    let viewport = Viewport {
        width: 80,
        height: 14,
    };
    let summary = DashboardState::new();
    let text = frame_text(&render_frame(&frame, viewport, &summary));
    assert!(
        !text.contains("caller capacity exhausted"),
        "no summary block rides an edgeless gap: {text}"
    );
    let mut gaps = DashboardState::new();
    gaps.next_detail();
    gaps.next_detail();
    assert_eq!(gaps.detail, DetailPage::Gaps);
    let text = frame_text(&render_frame(&frame, viewport, &gaps));
    assert!(
        text.contains("gap 1/1 caller c7 module * pid 82009"),
        "{text}"
    );
    assert_eq!(
        normalized_gap_content(&text, "gap 1/1 caller c7 module * pid 82009"),
        "gap [caller capacity exhausted] the registry retains at most 3 callers (requested caller 4); the mapping was dropped (budget callers: limit 3, requested 4)",
    );
}

#[test]
fn dashboard_gap_scroll_survives_redraw() {
    // F6c: the production redraw clamp runs through the page-aware
    // helper — a gaps-page scroll stays put across redraws even
    // when the edge count is smaller (the old edge-count clamp
    // dragged every such scroll back to gap zero, and stranded
    // every later gap when no edge existed at all).
    for edges_per_caller in [0, 1] {
        let mut harness = harness();
        let spec = ScaleSpec {
            name: "dash-gap-clamp",
            callers: 1,
            modules: 1,
            edges_per_caller,
            endpoints_per_module: 1,
            first_pid: 84_000,
        };
        harness.stage_scale(&spec);
        harness.commit();
        for index in 0..4 {
            harness
                .coordinator_mut()
                .registry_mut()
                .record_gap(RegistryGap {
                    caller: None,
                    module: None,
                    pid: None,
                    subject: format!("gap probe {index}"),
                    reason: format!("retained gap {index} of the redraw-clamp probe"),
                    budget: None,
                    units: None,
                });
        }
        harness.commit();
        let presentation = capture_presentation(&harness);
        assert_eq!(presentation.edges.len(), edges_per_caller);
        assert_eq!(presentation.gaps.len(), 4);
        let frame = frame_for(&presentation);
        let viewport = Viewport {
            width: 80,
            height: 14,
        };
        let mut state = DashboardState::new();
        state.next_detail();
        state.next_detail();
        assert_eq!(state.detail, DetailPage::Gaps);
        // Scroll to the last gap exactly like the production key
        // handler (page total, not the edge count).
        for _ in 0..3 {
            state.scroll_down(state.items_total(&presentation));
        }
        assert_eq!(state.scroll, 3);
        let text = frame_text(&render_frame(&frame, viewport, &state));
        assert!(
            text.contains("gap 4/4"),
            "edges={edges_per_caller} last gap reachable: {text}"
        );
        // The old redraw clamp, for contrast: with fewer edges than
        // gaps it collapses the scroll (the reported defect).
        let mut collapsed = state;
        collapsed.clamp(presentation.edges.len());
        assert_eq!(
            collapsed.scroll, 0,
            "edges={edges_per_caller} the edge-count clamp strands gap 4/4"
        );
        // The production redraw clamp preserves the gaps scroll.
        state.clamp_to_presentation(&presentation);
        assert_eq!(
            state.scroll, 3,
            "edges={edges_per_caller} redraw keeps gap 4/4"
        );
        let text = frame_text(&render_frame(&frame, viewport, &state));
        assert!(
            text.contains("gap 4/4"),
            "edges={edges_per_caller} last gap still shown: {text}"
        );
        assert!(text.contains("--- gaps 4-4 of 4 [gaps]"), "{text}");
    }
}
