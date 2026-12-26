
/// A task name can hold a newline: the metered start-time reader
/// reads the whole stat record and parses past the name, so a live
/// task renamed `c2\nworker` still proves its start time.
#[test]
fn metered_start_time_reads_past_a_newline_in_the_task_name() {
    let (expected, metered) = std::thread::spawn(|| {
        let name = std::ffi::CString::new("c2\nworker").unwrap();
        // SAFETY: PR_SET_NAME reads a NUL-terminated name of this thread.
        assert_eq!(unsafe { libc::prctl(libc::PR_SET_NAME, name.as_ptr()) }, 0);
        // SAFETY: gettid has no preconditions.
        let tid = unsafe { libc::gettid() } as u32;
        let stat = std::fs::read(format!("/proc/{tid}/stat")).unwrap();
        assert!(
            stat.iter().filter(|byte| **byte == b'\n').count() >= 2,
            "the task name holds a newline"
        );
        let expected = crate::process::process_start_time(tid).unwrap();
        let metered = scopekit_procfs::metered::metered_start_time(tid, &mut || true)
            .expect("an unmetered read is never refused")
            .ok();
        (expected, metered)
    })
    .join()
    .unwrap();
    assert_eq!(metered, Some(expected));
}

/// An interrupted open is one attempt: no retry under its two units,
/// no close for a descriptor that never opened, and an error result.
#[test]
fn metered_open_interrupted_is_one_attempt() {
    use scopekit_procfs::metered::{MeteredFile, NativeOp, syscall_test};
    let before = syscall_test::count();
    let mut admitted = 0u64;
    syscall_test::fail_nth(NativeOp::Open, 0, libc::EINTR);
    let opened = MeteredFile::open("/proc/self/stat", &mut || {
        admitted += 1;
        true
    });
    syscall_test::disarm();
    assert!(
        matches!(opened, Some(Err(_))),
        "an interrupted open is an error"
    );
    drop(opened);
    assert_eq!(syscall_test::since(before), vec![NativeOp::Open]);
    assert_eq!(admitted, 2, "the open bought its close");
}

/// fd-2 capture for the decode-line gate twins (mirrors the
/// learned-pin capture in engine_tests). Held under the
/// crate-wide verbosity guard, which serializes every fd capture
/// in the test process.
struct DecodeGateStderrCapture {
    saved: std::os::fd::OwnedFd,
}

impl DecodeGateStderrCapture {
    fn start(path: &std::path::Path) -> (Self, std::fs::File) {
        use std::os::unix::io::{AsRawFd as _, FromRawFd as _};
        let file = std::fs::File::create(path).expect("stderr capture file");
        // SAFETY: dup of the stderr fd; checked return.
        let saved_raw = unsafe { libc::dup(2) };
        assert!(saved_raw >= 0, "dup stderr");
        // SAFETY: owned dup from the checked call above.
        let saved = unsafe { std::os::fd::OwnedFd::from_raw_fd(saved_raw) };
        // SAFETY: flush C streams before swapping the fd.
        unsafe {
            libc::fflush(std::ptr::null_mut());
        }
        // SAFETY: stderr (fd 2) redirected to the capture file; checked.
        let redirected = unsafe { libc::dup2(file.as_raw_fd(), 2) };
        assert_eq!(redirected, 2, "redirect stderr");
        (Self { saved }, file)
    }
}

impl Drop for DecodeGateStderrCapture {
    fn drop(&mut self) {
        use std::os::unix::io::AsRawFd as _;
        // SAFETY: restore stderr from the saved dup; best effort.
        unsafe {
            libc::fflush(std::ptr::null_mut());
            libc::dup2(self.saved.as_raw_fd(), 2);
        }
    }
}

/// Restores `P11SCOPE_CAPTURE_DIAGNOSTICS` on drop. Held under the
/// crate-wide verbosity guard, which serializes every writer and
/// reader of this gate's inputs for the test process.
struct DecodeGateDiagnosticsEnv {
    previous: Option<std::ffi::OsString>,
}

impl DecodeGateDiagnosticsEnv {
    fn set(value: &str) -> Self {
        let previous = std::env::var_os("P11SCOPE_CAPTURE_DIAGNOSTICS");
        // SAFETY: confinement per the struct doc; restored on drop.
        unsafe {
            std::env::set_var("P11SCOPE_CAPTURE_DIAGNOSTICS", value);
        }
        Self { previous }
    }

    fn cleared() -> Self {
        let previous = std::env::var_os("P11SCOPE_CAPTURE_DIAGNOSTICS");
        // SAFETY: confinement per the struct doc; restored on drop.
        unsafe {
            std::env::remove_var("P11SCOPE_CAPTURE_DIAGNOSTICS");
        }
        Self { previous }
    }
}

impl Drop for DecodeGateDiagnosticsEnv {
    fn drop(&mut self) {
        // SAFETY: confinement per the struct doc.
        unsafe {
            match &self.previous {
                Some(value) => std::env::set_var("P11SCOPE_CAPTURE_DIAGNOSTICS", value),
                None => std::env::remove_var("P11SCOPE_CAPTURE_DIAGNOSTICS"),
            }
        }
    }
}

/// A pid no test scans: the decode-scan gate twin drives a scan
/// request for it, so the captured line is this test's own even
/// when other scan tests run concurrently.
const DECODE_GATE_MAGIC_PID: u32 = 424_242;
