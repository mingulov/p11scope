
#[test]
fn retired_event_failure_and_incomplete_stdout_remain_independent() {
    use crate::inventory_output::StdoutFailure;
    struct Incomplete {
        cancelled: bool,
        called: bool,
        total: usize,
    }
    impl FinalStdout for Incomplete {
        fn begin_finalization(&mut self) {}
        fn write_document(&mut self, bytes: &[u8]) -> StdoutResult {
            self.called = true;
            self.total = bytes.len();
            Err(StdoutFailure {
                accepted: 3,
                total: bytes.len(),
                reason: if self.cancelled {
                    StdoutFailureReason::Cancelled
                } else {
                    StdoutFailureReason::NoProgress
                },
            })
        }
    }
    let mut coordinator = coordinator();
    coordinator.commit_batch(false).unwrap();
    let view = Presentation::capture(&coordinator, "system", 1, 2, 1);
    for cancelled in [false, true] {
        for (json, silent_text) in [(true, false), (false, false), (false, true)] {
            let mut stdout = Incomplete {
                cancelled,
                called: false,
                total: 0,
            };
            let mut stream = EventLogState {
                writer: None,
                first_error: Some(
                    "p11scope: inventory event log pass publication failed: injected".into(),
                ),
                stdout_loss: None,
                stdout_requested: false,
                lost: (0, 0),
                lost_kind: None,
            };
            let result = finish_output(
                None,
                &mut stream,
                &mut StreamState::new(),
                &view,
                json,
                silent_text,
                &mut stdout,
                None,
                None,
            );
            let requested = json || !silent_text;
            assert_eq!(result.exit_code(), 1);
            assert_eq!(result.event_log_confirmed, Some(false));
            assert_eq!(result.report_committed, None);
            assert_eq!(stdout.called, requested);
            assert_eq!(result.stdout_cancelled(), requested && cancelled);
            let mut notices = Vec::new();
            result.notices(None, &mut |line| notices.push(line.to_string()));
            assert!(
                !notices
                    .iter()
                    .any(|line| line.contains("stdout complete") || line.contains("report saved"))
            );
            if requested {
                assert!(notices.iter().any(|line| line.contains(&format!(
                    "accepted 3 of {} bytes; remaining {} not written",
                    stdout.total,
                    stdout.total - 3
                ))));
                assert_eq!(result.failures.len(), 2);
                assert_eq!(
                    result
                        .stdout_result
                        .as_ref()
                        .unwrap()
                        .as_ref()
                        .unwrap_err()
                        .accepted,
                    3
                );
            } else {
                assert!(result.stdout_result.is_none());
                assert_eq!(result.failures.len(), 1);
            }
        }
    }
}

/// Requested sinks settle before stdout is allowed to acquire or cancel.
/// This remains a strict normal-host gate; output ancestor trust is intact.
#[test]
fn requested_sinks_precede_incomplete_stdout() {
    use crate::inventory_events::EventFault;
    use crate::inventory_output::StdoutFailure;
    struct Check<'a> {
        cancelled: bool,
        verify: &'a dyn Fn(&[u8]),
        called: bool,
    }
    impl FinalStdout for Check<'_> {
        fn begin_finalization(&mut self) {}
        fn write_document(&mut self, bytes: &[u8]) -> StdoutResult {
            self.called = true;
            (self.verify)(bytes);
            Err(StdoutFailure {
                accepted: 3,
                total: bytes.len(),
                reason: if self.cancelled {
                    StdoutFailureReason::Cancelled
                } else {
                    StdoutFailureReason::NoProgress
                },
            })
        }
    }
    let mut coordinator = coordinator();
    coordinator.commit_batch(false).unwrap();
    let view = Presentation::capture(&coordinator, "system", 1, 2, 1);
    for event_failed in [false, true] {
        for report_failed in [false, true] {
            for cancelled in [false, true] {
                for (json, silent) in [(true, false), (false, false), (false, true)] {
                    let dir = private_tempdir();
                    let report = dir.path().join("report.json");
                    let old = dir.path().join("old.json");
                    std::fs::write(&old, b"prior report").unwrap();
                    let sink = AtomicFile::create(&report).unwrap();
                    if report_failed {
                        std::os::unix::fs::symlink(&old, &report).unwrap();
                    }
                    let events = dir.path().join("events.jsonl");
                    let attempts = std::rc::Rc::new(std::cell::RefCell::new(Vec::new()));
                    let mut writer = EventWriter::create(&events, 1 << 20, 2).unwrap();
                    writer.fault = Some(EventFault {
                        kind: if event_failed { "ended" } else { "never" },
                        final_pass_only: false,
                        after_ended: false,
                        attempts: attempts.clone(),
                    });
                    let verify = |bytes: &[u8]| {
                        assert!(
                            attempts.borrow().iter().any(|kind| kind == "ended"),
                            "stdout started before the requested event completion attempt"
                        );
                        if report_failed {
                            assert_eq!(std::fs::read(&old).unwrap(), b"prior report");
                            assert!(
                                std::fs::symlink_metadata(&report)
                                    .unwrap()
                                    .file_type()
                                    .is_symlink()
                            );
                        } else {
                            let committed = std::fs::read(&report).unwrap();
                            let document: serde_json::Value =
                                serde_json::from_slice(&committed).unwrap();
                            assert_eq!(document["schema"], DOC_ID);
                            if json {
                                assert_eq!(committed, bytes);
                            }
                        }
                        let kept: Vec<String> = std::fs::read_dir(dir.path())
                            .unwrap()
                            .map(|entry| entry.unwrap().file_name().to_string_lossy().into_owned())
                            .filter(|name| name.starts_with(".p11scope."))
                            .collect();
                        if report_failed {
                            // New handover contract (approved assertion
                            // change): a refused commit keeps the finished
                            // capture in its temp beside the destination,
                            // never deleted — so stdout must see the kept
                            // capture, not a disposed temp.
                            assert_eq!(
                                kept.len(),
                                1,
                                "stdout started without the refused capture kept"
                            );
                            let kept_bytes = std::fs::read(dir.path().join(&kept[0])).unwrap();
                            let kept_document: serde_json::Value =
                                serde_json::from_slice(&kept_bytes).unwrap();
                            assert_eq!(kept_document["schema"], DOC_ID);
                            if json {
                                assert_eq!(kept_bytes, bytes);
                            }
                        } else {
                            assert!(
                                kept.is_empty(),
                                "stdout started before the report attempt disposed its temp file"
                            );
                        }
                    };
                    let mut stdout = Check {
                        cancelled,
                        verify: &verify,
                        called: false,
                    };
                    let result = finish_output(
                        Some(sink),
                        &mut EventLogState::new(Some(writer)),
                        &mut StreamState::new(),
                        &view,
                        json,
                        silent,
                        &mut stdout,
                        None,
                        None,
                    );
                    let requested = json || !silent;
                    assert_eq!(stdout.called, requested);
                    assert_eq!(result.event_log_confirmed, Some(!event_failed));
                    assert_eq!(result.report_committed, Some(!report_failed));
                    assert_eq!(result.stdout_cancelled(), cancelled && requested);
                    assert_eq!(
                        result.exit_code(),
                        i32::from(requested || event_failed || report_failed)
                    );
                    let mut notices = Vec::new();
                    result.notices(None, &mut |line| notices.push(line.to_string()));
                    assert!(!notices.iter().any(|line| line.contains("stdout complete")));
                    assert_eq!(
                        notices.iter().any(|line| line.contains("report saved")),
                        !report_failed && result.exit_code() != 0
                    );
                    // New handover contract (approved assertion change):
                    // a refused commit keeps the finished capture in its
                    // temp beside the destination and names it in the -o
                    // failure line; no other failure path uses that wording.
                    if report_failed {
                        let kept: Vec<String> = std::fs::read_dir(dir.path())
                            .unwrap()
                            .map(|entry| entry.unwrap().file_name().to_string_lossy().into_owned())
                            .filter(|name| name.starts_with(".p11scope."))
                            .collect();
                        assert_eq!(kept.len(), 1, "the refused capture is kept, not deleted");
                        assert!(
                            result.failures.iter().any(|failure| {
                                failure.contains(&kept[0]) && failure.contains("report not deleted")
                            }),
                            "the -o failure names the kept temp: {:?}",
                            result.failures
                        );
                    } else {
                        assert!(
                            !result
                                .failures
                                .iter()
                                .any(|failure| failure.contains("report not deleted")),
                            "no kept temp without a refused commit: {:?}",
                            result.failures
                        );
                    }
                }
            }
        }
    }
}

/// A cancelled final stdout must not add five seconds of screen retry.
/// Only the owned child uses the PTY; the parent watchdog never resumes it.
#[test]
fn dashboard_cancelled_stdout_skips_restore_wait() {
    use std::os::fd::{AsRawFd, FromRawFd};
    use std::process::{Command, Stdio};
    if let Some(dir) = std::env::var_os("P11SCOPE_DASHBOARD_CANCEL_CHILD") {
        let dir = PathBuf::from(dir);
        struct Cancelled {
            begins: usize,
        }
        impl FinalStdout for Cancelled {
            fn begin_finalization(&mut self) {
                self.begins += 1;
            }
            fn write_document(&mut self, bytes: &[u8]) -> StdoutResult {
                assert_eq!(self.begins, 1);
                Err(crate::inventory_output::StdoutFailure {
                    accepted: 0,
                    total: bytes.len(),
                    reason: StdoutFailureReason::Cancelled,
                })
            }
        }
        let notices = std::fs::File::create(dir.join("notices")).unwrap();
        let account = std::rc::Rc::new(std::cell::Cell::new(None));
        let terminal = DashboardIo {
            output: 0,
            input: Some(0),
            account: Some(account.clone()),
            stderr_fd: notices.as_raw_fd(),
            stderr: StderrRoute::Leave,
        };
        let stop = || {
            assert_eq!(unsafe { libc::tcflow(0, libc::TCOOFF) }, 0);
            true
        };
        let result = run_with_terminal(
            InspectScope::System,
            &[],
            &HookRegistry::builtin(),
            true,
            Some(1),
            None,
            None,
            None,
            true,
            None,
            None,
            None,
            None,
            CaptureMode::Scan,
            crate::attach::BackendSelection::Auto,
            &stop,
            &|| false,
            true,
            &mut Cancelled { begins: 0 },
            &terminal,
        )
        .unwrap();
        assert_eq!(result, 1);
        let terminal = account.take().unwrap().terminal;
        assert!(terminal.restore_retried && !terminal.restored);
        std::fs::write(dir.join("finished"), b"cancelled; restore retry shed\n").unwrap();
        std::process::exit(0);
    }
    let deadline = Instant::now() + Duration::from_millis(4500);
    let dir = private_tempdir();
    let mut master = -1;
    let mut slave = -1;
    assert_eq!(
        unsafe {
            libc::openpty(
                &mut master,
                &mut slave,
                std::ptr::null_mut(),
                std::ptr::null(),
                std::ptr::null(),
            )
        },
        0
    );
    let _master = unsafe { std::fs::File::from_raw_fd(master) };
    let slave = unsafe { std::fs::File::from_raw_fd(slave) };
    let mut saved = std::mem::MaybeUninit::uninit();
    assert_eq!(
        unsafe { libc::tcgetattr(slave.as_raw_fd(), saved.as_mut_ptr()) },
        0
    );
    let saved = unsafe { saved.assume_init() };
    struct Owned(std::process::Child);
    impl Drop for Owned {
        fn drop(&mut self) {
            let _ = self.0.kill();
            let _ = self.0.wait();
        }
    }
    let mut child = Owned(
        Command::new(std::env::current_exe().unwrap())
            .args([
                "--exact",
                "inventory::tests::dashboard_cancelled_stdout_skips_restore_wait",
                "--nocapture",
                "--test-threads=1",
            ])
            .env("P11SCOPE_DASHBOARD_CANCEL_CHILD", dir.path())
            .stdin(Stdio::from(slave.try_clone().unwrap()))
            .stdout(Stdio::null())
            .stderr(Stdio::null())
            .die_with_parent()
            .spawn()
            .unwrap(),
    );
    let status = loop {
        if let Some(status) = child.0.try_wait().unwrap() {
            break status;
        }
        assert!(
            Instant::now() < deadline,
            "cancelled stdout waited for the five-second screen retry"
        );
        std::thread::sleep(Duration::from_millis(10));
    };
    assert!(
        status.success(),
        "dashboard cancellation child failed: {status}"
    );
    assert!(dir.path().join("finished").exists());
    let mut actual = std::mem::MaybeUninit::uninit();
    assert_eq!(
        unsafe { libc::tcgetattr(slave.as_raw_fd(), actual.as_mut_ptr()) },
        0
    );
    let actual = unsafe { actual.assume_init() };
    assert_eq!(
        actual.c_lflag, saved.c_lflag,
        "saved input termios was not restored"
    );
    assert_eq!(actual.c_cc, saved.c_cc);
    // The cell has finished while output is stopped. Resume only in owned cleanup.
    assert_eq!(unsafe { libc::tcflow(slave.as_raw_fd(), libc::TCOON) }, 0);
}

/// Only this owned subprocess aliases stdout/stderr onto its own PTY.
/// A blocked warning must fail the parent watchdog, never be rescued into
/// a passing final-output control.
#[test]
fn namespace_warning_on_stopped_shared_pty_reaches_finalization() {
    namespace_warning_output_control(true, false);
}

#[test]
fn namespace_warning_on_stopped_shared_pty_without_report_reaches_finalization() {
    namespace_warning_output_control(false, false);
}

#[test]
fn namespace_warning_only_on_stopped_shared_pty_without_report_reaches_finalization() {
    namespace_warning_output_control(false, true);
}

fn namespace_warning_output_control(with_report: bool, isolate_progress: bool) {
    use std::os::fd::{AsRawFd, FromRawFd};
    use std::process::{Command, Stdio};
    if let Some(dir) = std::env::var_os("P11SCOPE_NAMESPACE_OUTPUT_CHILD") {
        let dir = PathBuf::from(dir);
        // A separate warning-only control isolates default scan progress.
        // The default-path control retains the progress diagnostics.
        if isolate_progress {
            crate::inspect_system::set_progress_lines_for_test(false);
        }
        // stdin is the owned inherited slave. The libtest banner was sent
        // to /dev/null before this child-only descriptor redirection.
        assert_eq!(unsafe { libc::dup2(0, 1) }, 1);
        assert_eq!(unsafe { libc::dup2(0, 2) }, 2);
        std::fs::write(dir.join("ready"), b"warning-path\n").unwrap();
        let report = dir.join("report.json");
        let finalized = dir.join("finalized");
        let code =
            crate::pidns::test_seam::with_numbering(crate::pidns::test_seam::nested(), || {
                run_with_writer(
                    InspectScope::System,
                    &[],
                    &HookRegistry::builtin(),
                    true,
                    Some(1),
                    None,
                    None,
                    with_report.then_some(report.as_path()),
                    false,
                    None,
                    None,
                    None,
                    None,
                    CaptureMode::Scan,
                    crate::attach::BackendSelection::Auto,
                    &|| false,
                    &|| {
                        std::fs::write(&finalized, b"output-attempts\n").unwrap();
                        false
                    },
                    false,
                    &mut FdStdout::new(1, &|| 0),
                )
            });
        let code = match code {
            Ok(code) => code,
            Err(error) => {
                std::fs::write(dir.join("error.txt"), format!("{error:#}")).unwrap();
                2
            }
        };
        std::process::exit(code);
    }
    struct OwnedChild(std::process::Child);
    impl Drop for OwnedChild {
        fn drop(&mut self) {
            if self.0.try_wait().ok().flatten().is_none() {
                let _ = self.0.kill();
                let _ = self.0.wait();
            }
        }
    }
    for stopped in [true, false] {
        let dir = private_tempdir();
        let deadline = Instant::now() + Duration::from_secs(9);
        let mut master_fd = -1;
        let mut slave_fd = -1;
        assert_eq!(
            unsafe {
                libc::openpty(
                    &mut master_fd,
                    &mut slave_fd,
                    std::ptr::null_mut(),
                    std::ptr::null(),
                    std::ptr::null(),
                )
            },
            0
        );
        let mut master = unsafe { std::fs::File::from_raw_fd(master_fd) };
        let slave = unsafe { std::fs::File::from_raw_fd(slave_fd) };
        let mut attrs = unsafe { std::mem::zeroed::<libc::termios>() };
        assert_eq!(unsafe { libc::tcgetattr(slave.as_raw_fd(), &mut attrs) }, 0);
        attrs.c_oflag &= !(libc::OPOST | libc::ONLCR);
        assert_eq!(
            unsafe { libc::tcsetattr(slave.as_raw_fd(), libc::TCSANOW, &attrs) },
            0
        );
        if stopped {
            assert_eq!(unsafe { libc::tcflow(slave.as_raw_fd(), libc::TCOOFF) }, 0);
        }
        let flags = unsafe { libc::fcntl(master.as_raw_fd(), libc::F_GETFL) };
        assert_eq!(
            unsafe { libc::fcntl(master.as_raw_fd(), libc::F_SETFL, flags | libc::O_NONBLOCK) },
            0
        );
        let mut bytes = Vec::new();
        let mut buf = [0; 4096];
        use std::io::Read;
        let mut child = OwnedChild(Command::new(std::env::current_exe().unwrap())
                .args(["--exact", if with_report { "inventory::tests::namespace_warning_on_stopped_shared_pty_reaches_finalization" }
                    else if isolate_progress { "inventory::tests::namespace_warning_only_on_stopped_shared_pty_without_report_reaches_finalization" }
                    else { "inventory::tests::namespace_warning_on_stopped_shared_pty_without_report_reaches_finalization" },
                    "--nocapture", "--test-threads=1"])
                .env("P11SCOPE_NAMESPACE_OUTPUT_CHILD", dir.path())
                .stdin(Stdio::from(slave.try_clone().unwrap()))
                .stdout(Stdio::null()).stderr(Stdio::null()).die_with_parent().spawn().unwrap());
        let status = loop {
            if !stopped {
                while let Ok(n) = master.read(&mut buf) {
                    if n == 0 {
                        break;
                    }
                    bytes.extend_from_slice(&buf[..n]);
                }
            }
            if let Some(status) = child.0.try_wait().unwrap() {
                break status;
            }
            assert!(
                Instant::now() < deadline,
                "namespace warning watchdog: stopped={stopped}; owned child killed/reaped on failure"
            );
            std::thread::sleep(Duration::from_millis(10));
        };
        assert!(
            dir.path().join("ready").exists(),
            "child never reached warning path"
        );
        assert_eq!(
            status.code(),
            Some(i32::from(stopped)),
            "child failure: {}",
            std::fs::read_to_string(dir.path().join("error.txt")).unwrap_or_default()
        );
        assert!(
            dir.path().join("finalized").is_file(),
            "warning path skipped output finalization"
        );
        if with_report {
            let document: serde_json::Value =
                serde_json::from_slice(&std::fs::read(dir.path().join("report.json")).unwrap())
                    .unwrap();
            assert!(
                document["gaps"]
                    .as_array()
                    .unwrap()
                    .iter()
                    .any(|gap| gap["subject"] == "pid namespace"),
                "{document}"
            );
        }
        // Output resumes only after the observer exited. Drain the healthy
        // companion to retain the warning text; stalled success never
        // depends on this cleanup.
        if stopped {
            assert_eq!(unsafe { libc::tcflow(slave.as_raw_fd(), libc::TCOON) }, 0);
        }
        drop(slave);
        while let Ok(n) = master.read(&mut buf) {
            if n == 0 {
                break;
            }
            bytes.extend_from_slice(&buf[..n]);
        }
        if !stopped {
            if !isolate_progress {
                // Scan-stage progress is verbose-only since CLI-1; the
                // default path's marker is the pass-0 headline.
                let text = String::from_utf8_lossy(&bytes);
                assert!(
                    text.contains("p11scope: pass 0:"),
                    "default pass headline missing: {text}"
                );
            }
            assert!(
                String::from_utf8_lossy(&bytes).contains("PID namespace"),
                "namespace warning missing: {}",
                String::from_utf8_lossy(&bytes)
            );
            if !with_report {
                let start = bytes.windows(2).position(|bytes| bytes == b"{\n").unwrap();
                let document: serde_json::Value = serde_json::from_slice(&bytes[start..]).unwrap();
                assert!(
                    document["gaps"]
                        .as_array()
                        .unwrap()
                        .iter()
                        .any(|gap| gap["subject"] == "pid namespace")
                );
            }
        }
        eprintln!(
            "namespace-output: stopped={stopped}, report_requested={with_report}, watchdog=false, exit={status}, output attempts finished"
        );
    }
}

#[test]
fn final_event_append_or_sync_failure_preserves_report_and_stdout() {
    for after_ended in [false, true] {
        let mut coordinator = coordinator();
        coordinator.commit_batch(false).unwrap();
        let presentation = Presentation::capture(&coordinator, "system", 1, 2, 1);
        let dir = private_tempdir();
        let events = dir.path().join("events.jsonl");
        let report = dir.path().join("report.json");
        let mut writer = EventWriter::create(&events, 1 << 20, 2).unwrap();
        let fault = event_fault("ended", after_ended);
        let attempts = fault.attempts.clone();
        writer.fault = Some(fault);
        let mut stdout = Vec::new();
        let result = finish_output(
            Some(AtomicFile::create(&report).unwrap()),
            &mut EventLogState::new(Some(writer)),
            &mut StreamState::new(),
            &presentation,
            true,
            false,
            &mut WriterStdout(&mut stdout),
            None,
            None,
        );
        assert_eq!(result.exit_code(), 1);
        assert_eq!(result.event_log_confirmed, Some(false));
        assert_eq!(result.report_committed, Some(true));
        assert_eq!(result.stdout_result.as_ref().map(Result::is_ok), Some(true));
        assert_eq!(result.failures.len(), 1);
        assert!(result.failures[0].contains("event log completion"));
        assert!(
            report.exists(),
            "closing event failure discarded -o: {result:?}"
        );
        assert_eq!(std::fs::read(report).unwrap(), stdout);
        // Both the `ended` append and the sync fault retire the
        // writer: the snapshot after the tail says `failed`.
        let document: serde_json::Value = serde_json::from_slice(&stdout).unwrap();
        assert_eq!(
            document["event_output"],
            serde_json::json!({
                "status": "failed", "lines_lost": 0, "bytes_lost": 0,
                "reason": "event_log_error",
            }),
            "after_ended={after_ended}"
        );
        assert_eq!(
            attempts
                .borrow()
                .iter()
                .filter(|kind| *kind == "ended")
                .count(),
            1
        );
        assert_eq!(
            event_records(&events)
                .iter()
                .filter(|record| record["kind"] == "ended")
                .count(),
            usize::from(after_ended)
        );
    }
}

struct BrokenStdout {
    writes: usize,
}
impl std::io::Write for BrokenStdout {
    fn write(&mut self, _: &[u8]) -> std::io::Result<usize> {
        self.writes += 1;
        Err(std::io::Error::new(
            std::io::ErrorKind::BrokenPipe,
            "injected stdout failure",
        ))
    }
    fn flush(&mut self) -> std::io::Result<()> {
        Ok(())
    }
}

#[test]
fn report_commit_failure_preserves_destination_and_completes_other_sinks() {
    let mut coordinator = coordinator();
    coordinator.commit_batch(false).unwrap();
    let presentation = Presentation::capture(&coordinator, "system", 1, 2, 1);
    let dir = private_tempdir();
    let report = dir.path().join("report.json");
    let old = dir.path().join("old.json");
    std::fs::write(&old, "old report").unwrap();
    let sink = AtomicFile::create(&report).unwrap();
    std::os::unix::fs::symlink(&old, &report).unwrap();
    let events = dir.path().join("events.jsonl");
    let writer = EventWriter::create(&events, 1 << 20, 2).unwrap();
    let mut stdout = Vec::new();
    let result = finish_output(
        Some(sink),
        &mut EventLogState::new(Some(writer)),
        &mut StreamState::new(),
        &presentation,
        true,
        false,
        &mut WriterStdout(&mut stdout),
        None,
        None,
    );
    assert_eq!(result.exit_code(), 1);
    assert_eq!(result.event_log_confirmed, Some(true));
    assert_eq!(result.report_committed, Some(false));
    assert_eq!(result.stdout_result.as_ref().map(Result::is_ok), Some(true));
    let mut notices = Vec::new();
    result.notices(None, &mut |line| notices.push(line.to_string()));
    assert!(notices.iter().any(|line| line.contains("-o report failed")));
    assert!(!notices.iter().any(|line| line.contains("report saved")));
    assert!(
        !stdout.is_empty(),
        "report failure suppressed stdout: {result:?}"
    );
    assert_eq!(std::fs::read_to_string(&old).unwrap(), "old report");
    assert!(
        std::fs::symlink_metadata(&report)
            .unwrap()
            .file_type()
            .is_symlink()
    );
    assert_eq!(event_records(&events).last().unwrap()["kind"], "ended");
    // New handover contract (approved assertion change): a final-name
    // security refusal keeps the finished capture in its temp beside
    // the destination — never deleted, without a recovery-dir
    // fallback — and names it in the -o failure line.
    let kept: Vec<String> = std::fs::read_dir(dir.path())
        .unwrap()
        .map(|entry| entry.unwrap().file_name().to_string_lossy().into_owned())
        .filter(|name| name.starts_with(".p11scope."))
        .collect();
    assert_eq!(kept.len(), 1, "the refused capture is kept, not deleted");
    assert_eq!(
        std::fs::read(dir.path().join(&kept[0])).unwrap(),
        stdout,
        "the kept temp holds the finished capture"
    );
    assert!(
        result
            .failures
            .iter()
            .any(|failure| failure.contains(&kept[0]) && failure.contains("report not deleted")),
        "the -o failure names the kept temp: {:?}",
        result.failures
    );
}

#[test]
fn event_and_stdout_failures_still_commit_the_report() {
    let mut coordinator = coordinator();
    coordinator.commit_batch(false).unwrap();
    let presentation = Presentation::capture(&coordinator, "system", 1, 2, 1);
    let dir = private_tempdir();
    let report = dir.path().join("report.json");
    let events = dir.path().join("events.jsonl");
    let mut writer = EventWriter::create(&events, 1 << 20, 2).unwrap();
    writer.fault = Some(event_fault("ended", false));
    let mut stdout = BrokenStdout { writes: 0 };
    let result = finish_output(
        Some(AtomicFile::create(&report).unwrap()),
        &mut EventLogState::new(Some(writer)),
        &mut StreamState::new(),
        &presentation,
        true,
        false,
        &mut WriterStdout(&mut stdout),
        None,
        None,
    );
    assert_eq!(result.exit_code(), 1);
    assert_eq!(result.event_log_confirmed, Some(false));
    assert_eq!(result.report_committed, Some(true));
    assert_eq!(
        result.stdout_result.as_ref().map(Result::is_ok),
        Some(false)
    );
    assert_eq!(result.failures.len(), 2);
    assert!(result.failures[0].contains("event log completion"));
    assert!(result.failures[1].contains("stdout failed"));
    let mut notices = Vec::new();
    result.notices(None, &mut |line| notices.push(line.to_string()));
    assert!(notices.iter().any(|line| line.contains("report saved")));
    assert!(
        report.exists(),
        "two sink errors suppressed the report: {result:?}"
    );
    assert!(stdout.writes > 0);
}

#[test]
fn returned_stdout_failure_exits_nonzero_with_healthy_event_and_report() {
    let dir = private_tempdir();
    let events = dir.path().join("events.jsonl");
    let report = dir.path().join("report.json");
    let finalized = std::cell::Cell::new(false);
    let mut stdout = BrokenStdout { writes: 0 };
    let result = run_with_terminal(
        InspectScope::Pid(std::process::id()),
        &[],
        &HookRegistry::builtin(),
        true,
        None,
        None,
        None,
        Some(&report),
        false,
        Some(&events),
        None,
        None,
        None,
        CaptureMode::Scan,
        crate::attach::BackendSelection::Auto,
        &|| false,
        &|| {
            finalized.set(true);
            false
        },
        false,
        &mut WriterStdout(&mut stdout),
        &DashboardIo::stdio(),
    );
    assert_eq!(result.unwrap(), 1);
    assert!(finalized.get());
    assert!(stdout.writes > 0);
    let document: serde_json::Value =
        serde_json::from_slice(&std::fs::read(report).unwrap()).unwrap();
    assert_eq!(document["schema"], DOC_ID);
    assert_eq!(event_records(&events).last().unwrap()["kind"], "ended");
}
