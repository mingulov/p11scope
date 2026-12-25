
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

/// Source text with `//` comment lines dropped and string and char
/// literals blanked, so a scan sees code only.
fn code_only(source: &str) -> String {
    let mut out = String::with_capacity(source.len());
    for line in source.lines() {
        if line.trim_start().starts_with("//") {
            out.push('\n');
            continue;
        }
        let mut chars = line.chars().peekable();
        while let Some(ch) = chars.next() {
            match ch {
                '"' => {
                    out.push('"');
                    while let Some(inner) = chars.next() {
                        if inner == '\\' {
                            chars.next();
                        } else if inner == '"' {
                            break;
                        }
                    }
                    out.push('"');
                }
                '/' if chars.peek() == Some(&'/') => break,
                _ => out.push(ch),
            }
        }
        out.push('\n');
    }
    out
}

/// The body (braces included) of the first `fn name` in `code`.
fn fn_body<'a>(code: &'a str, name: &str) -> &'a str {
    let start = [format!("fn {name}("), format!("fn {name}<")]
        .iter()
        .filter_map(|signature| code.find(signature.as_str()))
        .min()
        .unwrap_or_else(|| panic!("fn {name} is present"));
    let open = start + code[start..].find('{').expect("a body");
    let mut depth = 0usize;
    for (offset, ch) in code[open..].char_indices() {
        match ch {
            '{' => depth += 1,
            '}' => {
                depth -= 1;
                if depth == 0 {
                    return &code[open..=open + offset];
                }
            }
            _ => {}
        }
    }
    panic!("fn {name} body is closed");
}

/// Every raw syscall token the guard below recognises: opens and
/// file reads (whose `File` drop is a close), metadata calls,
/// readlinks (std's `read_link` retries a full buffer), polls and
/// their retry wrappers, generation probes and native calls.
const RAW_SYSCALL_TOKENS: [&str; 17] = [
    "std::fs::",
    "File::open",
    "OpenOptions",
    "read_link",
    ".metadata()",
    "libc::",
    "read_to_string",
    "read_to_end",
    ".read(",
    "process_start_time",
    "still_the_same",
    "run_while_same",
    "pidfd_ready",
    "poll_pidfd_once",
    "exe_target(",
    "unsafe",
    "drop(",
];

/// The admitted native calls the metered primitives issue, each
/// through the one counting shim (`native`), one per unit. The
/// prepaid close (`NativeOp::Close`) is bought by its open.
const METERED_OPERATIONS: [&str; 11] = [
    "native(NativeOp::Open,",
    "native(NativeOp::Read,",
    "native(NativeOp::Pread,",
    "native(NativeOp::Readlink,",
    "native(NativeOp::Poll,",
    "native(NativeOp::Fstat,",
    "native(NativeOp::Fstatfs,",
    "native(NativeOp::Stat,",
    "native(NativeOp::Statx,",
    "native(NativeOp::Getdents,",
    "native(NativeOp::Kill,",
];

/// The kernel entry points the primitives may reach, only inside a
/// `native(..)` call: std's wrappers retry (`File::open` loops on
/// `EINTR`, `read_link` grows its buffer) and so never appear.
const NATIVE_SYSCALLS: [&str; 12] = [
    "libc::open(",
    "libc::read(",
    "libc::pread(",
    "libc::close(",
    "libc::readlink(",
    "libc::poll(",
    "libc::fstat(",
    "libc::fstatfs(",
    "libc::stat(",
    "libc::statx(",
    "libc::syscall(",
    "libc::kill(",
];

/// Errno inspection an audited caller may not use: a failed call is
/// unknown, never a proof that a process or link is gone.
const PROOF_FORBIDDEN: [&str; 3] = ["ErrorKind", ".kind()", "raw_os_error"];

/// Byte spans of every `native(` call's argument list in `code`.
fn native_spans(code: &str) -> Vec<(usize, usize)> {
    let mut spans = Vec::new();
    for (at, _) in code.match_indices("native(") {
        if code[..at]
            .chars()
            .last()
            .is_some_and(|ch| ch.is_alphanumeric() || ch == '_')
        {
            continue;
        }
        let open = at + "native".len();
        let mut depth = 0usize;
        for (offset, ch) in code[open..].char_indices() {
            match ch {
                '(' => depth += 1,
                ')' => {
                    depth -= 1;
                    if depth == 0 {
                        spans.push((open, open + offset));
                        break;
                    }
                }
                _ => {}
            }
        }
    }
    spans
}

/// Every `fn` body (name, body) in `code`, in source order.
fn all_fn_bodies(code: &str) -> Vec<(String, &str)> {
    let mut bodies = Vec::new();
    for (at, _) in code.match_indices("fn ") {
        if at > 0
            && code[..at]
                .chars()
                .last()
                .is_some_and(|ch| ch.is_alphanumeric() || ch == '_')
        {
            continue;
        }
        let name: String = code[at + 3..]
            .chars()
            .take_while(|ch| ch.is_alphanumeric() || *ch == '_')
            .collect();
        let after = code[at + 3 + name.len()..].chars().next();
        if name.is_empty() || !matches!(after, Some('(' | '<')) {
            continue;
        }
        // A declaration without a body (a trait method) ends at a
        // `;` outside parentheses and brackets; a definition opens
        // its body with the first `{` there.
        let mut depth = 0i32;
        let mut has_body = false;
        for ch in code[at..].chars() {
            match ch {
                '(' | '[' => depth += 1,
                ')' | ']' => depth -= 1,
                '{' if depth == 0 => {
                    has_body = true;
                    break;
                }
                ';' if depth == 0 => break,
                _ => {}
            }
        }
        if !has_body {
            continue;
        }
        bodies.push((name.clone(), fn_body(&code[at..], &name)));
    }
    bodies
}

/// Ordered admission walk that records, rather than panics on, every
/// operation with no unspent admitted unit before it.
fn admission_violations(
    what: &str,
    body: &str,
    admits: &[&str],
    operations: &[&str],
) -> Vec<String> {
    let mut events: Vec<(usize, bool, &str)> = Vec::new();
    for admit in admits {
        events.extend(body.match_indices(admit).map(|(at, _)| (at, true, *admit)));
    }
    for operation in operations {
        events.extend(
            body.match_indices(operation)
                .map(|(at, _)| (at, false, *operation)),
        );
    }
    events.sort_unstable();
    let mut units = 0usize;
    let mut violations = Vec::new();
    for (at, admit, token) in events {
        if admit {
            units += 1;
        } else if units == 0 {
            violations.push(format!(
                "{what}: `{token}` at byte {at} has no admitted unit"
            ));
        } else {
            units -= 1;
        }
    }
    violations
}

/// Every system call of a resumed scan is counted against its budget, and
/// a failed one is never read as proof that something is gone.
///
/// This reads source on purpose. The counted tests see only the calls made
/// through the metered primitives, so a bare `std::fs` read in a caller
/// would pass them, and a clippy ban cannot be drawn around these functions
/// alone: the same std calls are ordinary in the rest of the product.
#[test]
fn resume_io_sites_admit_every_syscall() {
    let mut violations: Vec<String> = Vec::new();

    // The primitives: each native call is admitted first and goes through
    // the counting shim.
    let primitives = code_only(crate::test_support::split_sources::production(
        "crates/shared/scopekit-procfs/src/metered.rs",
    ));
    let spans = native_spans(&primitives);
    for syscall in NATIVE_SYSCALLS {
        for (at, _) in primitives.match_indices(syscall) {
            if !spans.iter().any(|(start, end)| *start < at && at < *end) {
                violations.push(format!("metered: `{syscall}` bypasses the counting shim"));
            }
        }
    }
    let mut operations = 0usize;
    for (name, body) in all_fn_bodies(&primitives) {
        operations += METERED_OPERATIONS
            .iter()
            .map(|op| body.matches(op).count())
            .sum::<usize>();
        violations.extend(admission_violations(
            &format!("metered::{name}"),
            body,
            &["admit()"],
            &METERED_OPERATIONS,
        ));
    }
    assert!(
        operations >= METERED_OPERATIONS.len(),
        "the walk found only {operations} native calls"
    );

    // The callers: no raw call and no errno read at all.
    let audited: [(&str, &[&str]); 6] = [
        (
            "src/discovery/scan.rs",
            &[
                "resume_view_exec",
                "cursor_file_key_for",
                "reread_table_extent",
                "reserve",
                "verdict",
            ],
        ),
        (
            "src/discovery/identity.rs",
            &[
                "filesystem_without_unique_inodes_metered",
                "file_inodes_are_unique_metered",
                "metered_find_line",
            ],
        ),
        (
            "src/process.rs",
            &[
                "life_metered",
                "metered_closing_proof",
                "cold_closing_proof",
            ],
        ),
        (
            "crates/shared/scopekit-process/src/pin.rs",
            &["metered_pid_generation"],
        ),
        (
            "src/discovery/scan_pass.rs",
            &["decode_generation_live_cached", "admit_resume_syscall"],
        ),
        (
            "src/process/view_filesystem.rs",
            &[
                "metered_cold_closing_proof",
                "metered_task",
                "metered_task_ids",
                "metered_leader_at_z",
                "metered_group_current",
            ],
        ),
    ];
    for (file, names) in audited {
        let code = code_only(crate::test_support::split_sources::production(file));
        let bodies = all_fn_bodies(&code);
        for name in names {
            let found: Vec<&str> = bodies
                .iter()
                .filter(|(fn_name, _)| fn_name == name)
                .map(|(_, body)| *body)
                .collect();
            if found.is_empty() {
                violations.push(format!("{file}: fn {name} is missing"));
            }
            for body in found {
                for token in RAW_SYSCALL_TOKENS.iter().chain(&PROOF_FORBIDDEN) {
                    if body.contains(token) {
                        violations.push(format!("{file}::{name}: `{token}`"));
                    }
                }
            }
        }
    }
    assert!(
        violations.is_empty(),
        "{} unmetered site(s):\n{}",
        violations.len(),
        violations.join("\n")
    );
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
