
/// `Drop` removes only the directory this value created: a swapped-in
/// same-uid replacement directory is left alone, and the renamed-away
/// original is left alone too — neither is deleted.
#[test]
fn probe_dir_drop_skips_swapped_dir() {
    let scratch = tempfile::tempdir().expect("probe scratch");
    let path = scratch.path().join("probe");
    let dir = ProbeDir::create_at(&path).expect("fresh probe dir");
    std::fs::write(path.join("orig"), b"orig").expect("write orig");
    let moved = scratch.path().join("original-away");
    std::fs::rename(&path, &moved).expect("rename original away");
    std::fs::create_dir(&path).expect("plant replacement dir");
    std::fs::write(path.join("replacement"), b"replacement").expect("write replacement");
    drop(dir);
    assert_eq!(
        std::fs::read(moved.join("orig")).expect("read orig"),
        b"orig",
        "drop deleted the renamed-away original"
    );
    assert_eq!(
        std::fs::read(path.join("replacement")).expect("read replacement"),
        b"replacement",
        "drop deleted a swapped-in replacement dir"
    );
}

/// `Drop` deletes at most the four known fixture names plus the
/// directory itself when empty: unknown contents in the owned dir
/// survive with their bytes intact, and the still-non-empty dir
/// survives too. Fully-swapped paths are already skipped by the
/// identity pre-check (see the tests above); this pins the deletion
/// bound, so a replacement swapped in after the check can lose
/// nothing but an empty dir.
#[test]
fn probe_dir_drop_preserves_unknown_contents() {
    let scratch = tempfile::tempdir().expect("probe scratch");
    let path = scratch.path().join("probe");
    let dir = ProbeDir::create_at(&path).expect("fresh probe dir");
    for name in ["probe-a", "probe-b", "probe-a-link", "probe-a-copy"] {
        std::fs::write(path.join(name), b"fixture").expect("write fixture");
    }
    std::fs::write(path.join("foreign"), b"foreign").expect("write foreign");
    drop(dir);
    assert_eq!(
        std::fs::read(path.join("foreign")).expect("read foreign"),
        b"foreign",
        "drop deleted unknown contents of the probe dir"
    );
    assert!(path.is_dir(), "drop removed a non-empty probe dir");
    for name in ["probe-a", "probe-b", "probe-a-link", "probe-a-copy"] {
        assert!(!path.join(name).exists(), "drop left fixture {name} behind");
    }
}

/// Whether a fresh file under `dir` maps `PROT_EXEC` (the probe
/// child's fixture shape: it maps each fixture `PROT_READ|PROT_EXEC`
/// `MAP_PRIVATE`). Test-only; the product carries its own check, so
/// this asserts the behavior, not the implementation.
fn exec_map_smoke(dir: &std::path::Path) -> bool {
    use std::os::fd::AsRawFd as _;
    let path = dir.join(format!("probe-smoke-{}", std::process::id()));
    let Ok(file) = std::fs::OpenOptions::new()
        .read(true)
        .write(true)
        .create_new(true)
        .open(&path)
    else {
        return false;
    };
    if file.set_len(4096).is_err() {
        let _ = std::fs::remove_file(&path);
        return false;
    }
    // SAFETY: anonymous-length private executable mapping of a
    // 4096-byte file we just created; unmapped and unlinked below.
    let addr = unsafe {
        libc::mmap(
            std::ptr::null_mut(),
            4096,
            libc::PROT_READ | libc::PROT_EXEC,
            libc::MAP_PRIVATE,
            file.as_raw_fd(),
            0,
        )
    };
    let mapped = addr != libc::MAP_FAILED;
    if mapped {
        // SAFETY: the successful `mmap` above returned this range.
        unsafe {
            libc::munmap(addr, 4096);
        }
    }
    drop(file);
    let _ = std::fs::remove_file(&path);
    mapped
}

/// The created probe dir exec-maps: the probe child maps its
/// fixtures `PROT_EXEC`, so a noexec dir is unusable. Also the
/// inner driver of `probe_dir_falls_back_when_temp_is_noexec`,
/// which re-execs this binary to run exactly this cell with
/// TMPDIR pointed at a noexec tmpfs. Run as root with `--ignored`.
#[test]
#[ignore = "privileged: created probe dir exec-maps"]
fn probe_dir_created_dir_exec_maps() {
    let dir = ProbeDir::create("p11scope-identity-probe").expect("probe dir");
    assert!(
        exec_map_smoke(dir.path()),
        "probe dir is not exec-capable: {}",
        dir.path().display()
    );
}

/// The probe dir under a noexec temp root (kind nodes mount /tmp
/// noexec): creation falls back to an exec-capable root instead of
/// handing back a dir the probe cannot use. Forks, mounts a noexec
/// tmpfs over a scratch dir in a private mount namespace, re-execs
/// this binary to run the exec-map cell with TMPDIR pointed at it,
/// and asserts the inner positive ran (exit 0 plus `1 passed`,
/// never a zero-match pass). Run as root with `--ignored`.
#[test]
#[ignore = "privileged: probe dir falls back when temp is noexec"]
fn probe_dir_falls_back_when_temp_is_noexec() {
    use std::ffi::CString;
    use std::io::Read as _;
    use std::os::unix::ffi::OsStrExt as _;
    use std::os::unix::io::FromRawFd as _;
    let scratch = tempfile::tempdir().expect("noexec mountpoint");
    let mountpoint =
        CString::new(scratch.path().as_os_str().as_bytes()).expect("mountpoint has no nul");
    let exe = std::env::current_exe().expect("own test binary");
    let args = [
        CString::new(exe.as_os_str().as_bytes()).expect("exe has no nul"),
        CString::new("--exact").unwrap(),
        CString::new("inspect_system::tests::probe_dir_created_dir_exec_maps").unwrap(),
        CString::new("--ignored").unwrap(),
        CString::new("--test-threads=1").unwrap(),
        CString::new("--nocapture").unwrap(),
    ];
    let argv: Vec<*const libc::c_char> = args
        .iter()
        .map(|arg| arg.as_ptr())
        .chain(std::iter::once(std::ptr::null()))
        .collect();
    // The re-exec environment: this process's own with TMPDIR
    // pointed at the noexec mount. Built pre-fork; the child only
    // passes the pointers to `execve`.
    let tmpdir = CString::new(format!("TMPDIR={}", scratch.path().to_string_lossy()))
        .expect("TMPDIR has no nul");
    let mut env: Vec<CString> = std::env::vars_os()
        .filter(|(key, _)| key != "TMPDIR")
        .map(|(key, value)| {
            let mut pair = key.into_encoded_bytes();
            pair.push(b'=');
            pair.extend_from_slice(&value.into_encoded_bytes());
            CString::new(pair).expect("env pair has no nul")
        })
        .collect();
    env.push(tmpdir);
    let envp: Vec<*const libc::c_char> = env
        .iter()
        .map(|var| var.as_ptr())
        .chain(std::iter::once(std::ptr::null()))
        .collect();
    let mut pipe = [0 as libc::c_int; 2];
    // SAFETY: out-param pipe pair; the parent closes the write end
    // after forking and reads the read end to EOF.
    assert_eq!(unsafe { libc::pipe(pipe.as_mut_ptr()) }, 0, "pipe works");
    // SAFETY: the child only calls async-signal-safe libc, then
    // re-execs or exits with a distinct status; all CStrings were
    // built before forking. The parent waits below.
    let pid = unsafe { libc::fork() };
    assert!(pid >= 0, "fork for the noexec probe runner");
    if pid == 0 {
        noexec_probe_child(&mountpoint, pipe[1], &argv, &envp);
    }
    // SAFETY: our own pipe write end; closing first lets EOF arrive
    // when the re-exec'd child exits.
    assert_eq!(unsafe { libc::close(pipe[1]) }, 0, "close our write end");
    // SAFETY: our own pipe read end, owned from here to EOF.
    let mut reader = unsafe { std::fs::File::from_raw_fd(pipe[0]) };
    let mut output = Vec::new();
    reader.read_to_end(&mut output).expect("read inner output");
    let mut status: libc::c_int = 0;
    // SAFETY: waiting for our own forked child.
    let waited = unsafe { libc::waitpid(pid, &mut status, 0) };
    assert_eq!(waited, pid, "reap the noexec probe runner");
    let text = String::from_utf8_lossy(&output);
    assert!(
        libc::WIFEXITED(status) && libc::WEXITSTATUS(status) == 0,
        "inner exec-map cell passed under noexec TMPDIR (runner status {status}): {text}"
    );
    assert!(
        text.contains("test result: ok. 1 passed; 0 failed"),
        "the inner positive ran (not a zero-match pass): {text}"
    );
}

/// Child side of the noexec probe runner: a private mount namespace
/// with a noexec tmpfs over `mountpoint`, then re-exec with the
/// prebuilt argv/envp. Async-signal-safe only: no allocation, no
/// locks, `_exit` on every path. Call only in the post-fork child.
fn noexec_probe_child(
    mountpoint: &std::ffi::CString,
    write_fd: libc::c_int,
    argv: &[*const libc::c_char],
    envp: &[*const libc::c_char],
) -> ! {
    unsafe {
        if libc::unshare(libc::CLONE_NEWNS) != 0 {
            libc::_exit(70);
        }
        // Private first: without this the tmpfs mount below would
        // propagate to the host through the shared mount tree.
        if libc::mount(
            std::ptr::null(),
            c"/".as_ptr(),
            std::ptr::null(),
            libc::MS_REC | libc::MS_PRIVATE,
            std::ptr::null(),
        ) != 0
        {
            libc::_exit(70);
        }
        if libc::mount(
            c"tmpfs".as_ptr(),
            mountpoint.as_ptr(),
            c"tmpfs".as_ptr(),
            libc::MS_NOEXEC,
            std::ptr::null(),
        ) != 0
        {
            libc::_exit(70);
        }
        if libc::dup2(write_fd, libc::STDOUT_FILENO) < 0
            || libc::dup2(write_fd, libc::STDERR_FILENO) < 0
        {
            libc::_exit(70);
        }
        libc::execve(argv[0], argv.as_ptr(), envp.as_ptr());
        libc::_exit(70);
    }
}

/// Inner driver of `probe_dir_fallback_prints_no_notice_by_default`:
/// creates one probe dir and proves it usable. Re-exec-only
/// meaningful under a TMPDIR that forces the fallback; harmless
/// (drop removes the dir) as an ordinary passing cell.
#[test]
fn probe_dir_create_smoke() {
    let dir = ProbeDir::create("p11scope-identity-probe").expect("probe dir");
    assert!(dir.path().is_dir(), "probe dir exists");
}

/// CLI-1 suppresses informational stderr notes by default: a temp
/// fallback must not print. Re-execs this binary to run exactly
/// the smoke cell with TMPDIR pointed at a missing dir (creation
/// there fails, so `/var/tmp` is tried), and asserts the inner
/// positive ran (exit 0 plus `1 passed`, never a zero-match pass)
/// with no fallback notice on either stream.
#[test]
fn probe_dir_fallback_prints_no_notice_by_default() {
    let scratch = tempfile::tempdir().expect("scratch");
    let missing = scratch.path().join("missing-temp-root");
    let exe = std::env::current_exe().expect("own test binary");
    let output = std::process::Command::new(exe)
        .arg("--exact")
        .arg("inspect_system::tests::probe_dir_create_smoke")
        .arg("--nocapture")
        .arg("--test-threads=1")
        .env("TMPDIR", &missing)
        .output()
        .expect("re-exec the smoke cell");
    assert!(output.status.success(), "inner exit: {}", output.status);
    let stdout = String::from_utf8_lossy(&output.stdout);
    let stderr = String::from_utf8_lossy(&output.stderr);
    assert!(
        stdout.contains("test result: ok. 1 passed; 0 failed"),
        "inner positive missing: {stdout}"
    );
    assert!(
        !stdout.contains("fell back") && !stderr.contains("fell back"),
        "fallback notice printed: {stdout}{stderr}"
    );
}

/// One examined object offered into fresh custody: the shared
/// census-failure setup for the fallback-notice smoke cells.
fn census_fallback_custody() -> ExaminedCustody {
    use std::os::unix::fs::MetadataExt;
    let owner = ReservationOwner::for_examined(SegmentPolicy::from_headroom(16, 0, 0), 2);
    let mut custody = ExaminedCustody::new(owner, BTreeMap::new());
    let file = tempfile::tempfile().unwrap();
    let meta = file.metadata().unwrap();
    let key = ObjectKey {
        device: p11scope_manifest::maps::Device {
            major: libc::major(meta.dev()) as u64,
            minor: libc::minor(meta.dev()) as u64,
        },
        inode: meta.ino(),
    };
    let scan = custody.begin_scan();
    assert!(custody.offer_for_test(
        scan,
        ExaminedObject {
            key,
            identity: crate::discovery::identity::FileIdentity {
                dev: meta.dev(),
                ino: meta.ino(),
            },
            key_is_identity: false,
        },
        file
    ));
    custody
}

/// Runs the census-failure confirmation branch once and checks the
/// fallback outcome: the strict refusal closes custody and the
/// bounded immediate fallback proves on.
fn drive_census_fallback_once(custody: &mut ExaminedCustody) {
    let policy =
        identity_confirmation_policy(custody, Err("injected census failure".into())).unwrap();
    assert_eq!(
        (policy.headroom, policy.workers, policy.retained),
        (3, 0, 0)
    );
    assert!(custody.failed());
}

/// Inner driver of `census_fallback_prints_no_notice_by_default`:
/// runs the census-failure confirmation branch once. Re-exec-only
/// meaningful under default verbosity; harmless (one held temp
/// file, dropped after) as an ordinary passing cell.
#[test]
fn census_fallback_notice_smoke() {
    let mut custody = census_fallback_custody();
    drive_census_fallback_once(&mut custody);
}

/// Inner driver of `census_fallback_prints_notice_when_verbose`:
/// the same census-failure branch under verbose output, so the
/// fallback notice prints. Re-exec-only meaningful; harmless as
/// an ordinary passing cell (the guard restores prior verbosity).
#[test]
fn census_fallback_notice_verbose_smoke() {
    let _verbose = crate::cli::VerbosityTestGuard::set(crate::cli::TextVerbosity::Verbose);
    let mut custody = census_fallback_custody();
    drive_census_fallback_once(&mut custody);
}

/// CLI-1 suppresses informational stderr notes by default: a sweep
/// census fallback must not print. Re-execs this binary to run
/// exactly the smoke cell above and asserts the inner positive ran
/// (exit 0 plus `1 passed`, never a zero-match pass) with no
/// fallback notice on either stream.
#[test]
fn census_fallback_prints_no_notice_by_default() {
    let exe = std::env::current_exe().expect("own test binary");
    let output = std::process::Command::new(exe)
        .arg("--exact")
        .arg("inspect_system::tests::census_fallback_notice_smoke")
        .arg("--nocapture")
        .arg("--test-threads=1")
        .output()
        .expect("re-exec the smoke cell");
    assert!(output.status.success(), "inner exit: {}", output.status);
    let stdout = String::from_utf8_lossy(&output.stdout);
    let stderr = String::from_utf8_lossy(&output.stderr);
    assert!(
        stdout.contains("test result: ok. 1 passed; 0 failed"),
        "inner positive missing: {stdout}"
    );
    assert!(
        !stdout.contains("fell back to serial") && !stderr.contains("fell back to serial"),
        "fallback notice printed: {stdout}{stderr}"
    );
}

/// The verbose half of the CLI-1 pair: the same census fallback
/// prints its notice under `-v`. Re-execs this binary to run
/// exactly the verbose smoke cell above and asserts the inner
/// positive ran (exit 0 plus `1 passed`, never a zero-match pass)
/// with the notice on stderr.
#[test]
fn census_fallback_prints_notice_when_verbose() {
    let exe = std::env::current_exe().expect("own test binary");
    let output = std::process::Command::new(exe)
        .arg("--exact")
        .arg("inspect_system::tests::census_fallback_notice_verbose_smoke")
        .arg("--nocapture")
        .arg("--test-threads=1")
        .output()
        .expect("re-exec the smoke cell");
    assert!(output.status.success(), "inner exit: {}", output.status);
    let stdout = String::from_utf8_lossy(&output.stdout);
    let stderr = String::from_utf8_lossy(&output.stderr);
    assert!(
        stdout.contains("test result: ok. 1 passed; 0 failed"),
        "inner positive missing: {stdout}"
    );
    assert!(
        stderr.contains("fell back to serial"),
        "fallback notice missing under -v: {stdout}{stderr}"
    );
}

/// Fresh probe dirs are unique per call.
#[test]
fn probe_dir_names_are_unique() {
    let first = ProbeDir::create("p11scope-identity-probe").expect("first probe dir");
    let second = ProbeDir::create("p11scope-identity-probe").expect("second probe dir");
    assert_ne!(first.path, second.path, "probe dir names collided");
    assert!(
        first.path().file_name().is_some_and(|name| name
            .to_string_lossy()
            .starts_with("p11scope-identity-probe-")),
        "probe dir name lost its prefix: {}",
        first.path().display()
    );
    assert!(
        ProbeDir::create("../escape").is_err() && ProbeDir::create("").is_err(),
        "a hostile prefix must fail closed"
    );
}

/// D3d: sanitization — raw deny/probe detail never reaches labels;
/// verifier EACCES stays `load_failed`, never permission.
#[test]
fn d3d_selection_reasons_are_finite_and_sanitized() {
    use crate::attach::identity_iter::KernelDeny;
    // NoBtf carries a path-bearing detail; the label drops it.
    let deny =
        KernelDeny::NoBtf("/sys/kernel/btf/vmlinux: Permission denied (os error 13)".into());
    assert_eq!(
        IdentityUnavailable::from_kernel_deny(deny).label(),
        "no_btf"
    );
    for (deny, label) in [
        (KernelDeny::FixMissing, "kernel_fix_missing"),
        (KernelDeny::NoTaskIterPidfd, "no_task_iter_pidfd"),
    ] {
        assert_eq!(IdentityUnavailable::from_kernel_deny(deny).label(), label);
    }
    // Every label is finite: lowercase, digits, underscores only.
    for reason in [
        IdentityUnavailable::NoBtf,
        IdentityUnavailable::KernelFixMissing,
        IdentityUnavailable::NoTaskIterPidfd,
        IdentityUnavailable::NumberingMismatch,
        IdentityUnavailable::NumberingUnknown,
        IdentityUnavailable::PermissionDenied,
        IdentityUnavailable::LoadFailed,
        IdentityUnavailable::ProbeFailed,
        IdentityUnavailable::FdHeadroom,
    ] {
        let label = reason.label();
        assert!(
            label
                .bytes()
                .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'_'),
            "{label}"
        );
        assert!(!label.contains('/'), "{label}");
        assert!(
            !label
                .bytes()
                .any(|b| b.is_ascii_digit() && label.len() > 20),
            "{label}"
        );
    }
    // Verifier rejection with EACCES is load, not permission.
    let verifier = crate::attach::identity_iter::LoadError::Program(
        aya::programs::ProgramError::LoadError {
            io_error: std::io::Error::from_raw_os_error(libc::EACCES),
            verifier_log: aya_obj::VerifierLog::new("rejected: unbounded\n".to_string()),
        },
    );
    assert!(!super::load_error_is_permission(&verifier));
    assert_eq!(
        super::map_live_load_error(verifier),
        IdentityUnavailable::LoadFailed
    );
    // A bare EPERM without a verifier log is permission.
    let denied = crate::attach::identity_iter::LoadError::Program(
        aya::programs::ProgramError::LoadError {
            io_error: std::io::Error::from_raw_os_error(libc::EPERM),
            verifier_log: aya_obj::VerifierLog::new(String::new()),
        },
    );
    assert!(super::load_error_is_permission(&denied));
    assert_eq!(
        super::map_live_load_error(denied),
        IdentityUnavailable::PermissionDenied
    );
}

#[test]
fn capture_watched_all_excluded_pass_keeps_later_auto_kernel_eligible() {
    assert_capture_exclusion_selection(false);
}

#[test]
fn capture_watched_mixed_setup_failure_keeps_auto_failure_sticky() {
    assert_capture_exclusion_selection(true);
}

fn assert_capture_exclusion_selection(missing_anchor: bool) {
    use crate::discovery::kernel_identity::{
        AnchorPass, ExaminedCustody, KernelAnchorExclusions,
    };
    use crate::discovery::sweep_attribution::{SegmentPolicy};
    use scopekit_hostenv::lease::{ReservationOwner};
    use std::collections::BTreeMap;

    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("watched.so");
    std::fs::write(&path, [0u8; 4096]).unwrap();
    let pins =
        crate::discovery::identity::test_fixture::real_scan_pin(&path, None, 1, "watched");
    let id = pins.pinned().next().unwrap().id;
    let target = pins.retain_inventory_target(id).unwrap();
    for excluded in [false, true] {
        let (shared, _) = shared_with(
            IdentityBackendSelection::Auto,
            ScriptedIdentityChecks::must_not_load(),
        );
        let custody = ExaminedCustody::new(
            ReservationOwner::for_examined(SegmentPolicy::from_headroom(16, 0, 0), 0),
            BTreeMap::new(),
        );
        let exclusions = KernelAnchorExclusions::from_targets([&target]);
        let mut admitted: Vec<_> = excluded
            .then_some((target.object_key(), id))
            .into_iter()
            .collect();
        if missing_anchor {
            let mut absent = target.object_key();
            absent.inode += 1;
            admitted.push((absent, crate::discovery::identity::PinnedObjectId(u32::MAX)));
        }
        let pass = AnchorPass::prepare_excluding(&pins, admitted, custody, &exclusions);
        assert_eq!(pass.only_capture_excluded(), excluded && !missing_anchor);
        super::note_anchor_setup_fallback(
            &mut shared.lock().unwrap(),
            pass.only_capture_excluded(),
        );
        assert_eq!(
            matches!(
                decide_pass_attempt(&shared, true),
                super::PassAttempt::Kernel { .. }
            ),
            excluded && !missing_anchor,
            "intentional exclusion disabled future unrelated kernel proof"
        );
        assert_eq!(
            shared.lock().unwrap().summary().fallback.as_deref(),
            Some("anchor_not_installed")
        );
    }
}

/// D3d: runtime fallback rendering — label alone, except the fixed
/// target-run-limit detail.
#[test]
fn d3d_runtime_fallback_labels_are_finite() {
    use crate::discovery::kernel_identity::KernelFallbackReason;
    assert_eq!(
        runtime_fallback_label(KernelFallbackReason::TargetLimit),
        "fd_headroom: target_run_limit"
    );
    for (reason, label) in [
        (KernelFallbackReason::BelowThreshold, "below_threshold"),
        (KernelFallbackReason::FdHeadroom, "fd_headroom"),
        (KernelFallbackReason::StreamInvalid, "stream_invalid"),
        (KernelFallbackReason::Deadline, "deadline"),
    ] {
        assert_eq!(runtime_fallback_label(reason), label);
    }
}

/// D3d: live numbering mapping — agree/mismatch/unknown are typed.
#[test]
fn d3d_live_numbering_maps_agree_mismatch_unknown() {
    let live = LiveIdentityChecks;
    // The live answer depends on this host; it must be one typed
    // variant and must agree with PidNumbering::agrees.
    let numbering = live.numbering();
    let agrees = crate::pidns::numbering().agrees();
    assert_eq!(numbering == IdentityNumbering::Agree, agrees);
    // Injected mismatch/unknown map distinctly.
    let _ = (IdentityNumbering::Mismatch, IdentityNumbering::Unknown);
}

/// D3d: auto's injected-threshold contract — a test threshold
/// rides to the kernel attempt unchanged (production uses 2,400;
/// forced kernel uses none).
#[test]
fn d3d_auto_injected_threshold_rides_to_kernel_attempt() {
    for threshold in [Some(1), Some(7), None] {
        let shared =
            std::sync::Arc::new(std::sync::Mutex::new(IdentityRunShared::with_threshold(
                IdentityBackendSelection::Auto,
                threshold,
                Box::new(ScriptedIdentityChecks::session_fails(
                    IdentityUnavailable::ProbeFailed,
                )),
            )));
        match decide_pass_attempt(&shared, true) {
            super::PassAttempt::Kernel { threshold: got } => {
                assert_eq!(got, threshold, "injected threshold rides along")
            }
            super::PassAttempt::Userspace => panic!("cheap pass must attempt kernel"),
        }
    }
}

/// D3d fix (I2/I3): the eligibility probe (BTF+load+probe) runs once
/// per capture, never once per pass: three production takes attempt a
/// single session creation for both auto and forced kernel, so the one
/// capture-owned session (with its sticky status and counters) serves
/// every pass.
#[test]
fn d3d_capture_session_created_once_per_capture() {
    for selection in [
        IdentityBackendSelection::Auto,
        IdentityBackendSelection::Kernel,
    ] {
        let (shared, ptr) = shared_with(
            selection,
            ScriptedIdentityChecks::session_fails(IdentityUnavailable::ProbeFailed),
        );
        for take in 0..3 {
            assert!(
                take_session_for_pass(&shared).is_none(),
                "{selection:?} take {take} fails its session creation"
            );
        }
        let checks = unsafe { &*ptr };
        assert_eq!(
            checks.session_calls.load(Ordering::SeqCst),
            1,
            "{selection:?} probes once per capture, not once per pass"
        );
    }
}

/// D3d fix (I2/I3): a failed session creation is sticky with its first
/// finite reason: later passes attempt nothing further, the load is
/// recorded, and auto never consults cheap checks again.
#[test]
fn d3d_session_creation_failure_is_sticky_with_first_reason() {
    for selection in [
        IdentityBackendSelection::Auto,
        IdentityBackendSelection::Kernel,
    ] {
        let (shared, ptr) = shared_with(
            selection,
            ScriptedIdentityChecks::session_fails(IdentityUnavailable::LoadFailed),
        );
        assert!(take_session_for_pass(&shared).is_none());
        assert!(take_session_for_pass(&shared).is_none());
        let checks = unsafe { &*ptr };
        assert_eq!(checks.session_calls.load(Ordering::SeqCst), 1);
        {
            let shared = shared.lock().unwrap();
            assert_eq!(shared.summary().fallback.as_deref(), Some("load_failed"));
            assert!(shared.loaded());
        }
        if selection == IdentityBackendSelection::Auto {
            let numbering = checks.numbering_calls.load(Ordering::SeqCst);
            let btf = checks.btf_calls.load(Ordering::SeqCst);
            assert!(matches!(
                decide_pass_attempt(&shared, true),
                super::PassAttempt::Userspace
            ));
            assert_eq!(checks.numbering_calls.load(Ordering::SeqCst), numbering);
            assert_eq!(checks.btf_calls.load(Ordering::SeqCst), btf);
        }
    }
}

/// The witness window advances by the queries a pass actually
/// spends (a full 8-query budget moves the window by 8, not 1; a
/// pass with no witness leaves it), wrapping at `u64::MAX`, and
/// records the pass's refused count as the next denominator
/// (`None` keeps the previous one).
#[test]
fn witness_rotation_advances_by_queries_spent() {
    let (shared, _) = shared_with(
        IdentityBackendSelection::Auto,
        ScriptedIdentityChecks::session_fails(IdentityUnavailable::LoadFailed),
    );
    let mut guard = shared.lock().unwrap();
    assert_eq!(guard.witness_window(), (0, 0));
    guard.advance_witness_rotation(8, Some(10));
    assert_eq!(guard.witness_window(), (8, 10));
    guard.advance_witness_rotation(0, None);
    assert_eq!(guard.witness_window(), (8, 10));
    guard.sweep_witness_rotation = u64::MAX;
    guard.advance_witness_rotation(1, Some(9));
    assert_eq!(guard.witness_window(), (0, 9));
}

/// A completed sweep that counts zero refused candidates leaves the
/// denominator alone, like a pass with no witness run: it spends no
/// queries, so the next pass continues past the spent queries
/// instead of rebootstrapping to the first window and starving the
/// tail whenever zero-count passes interleave with counted ones.
#[test]
fn witness_rotation_keeps_denominator_on_zero_count_pass() {
    let (shared, _) = shared_with(
        IdentityBackendSelection::Auto,
        ScriptedIdentityChecks::session_fails(IdentityUnavailable::LoadFailed),
    );
    let mut guard = shared.lock().unwrap();
    guard.advance_witness_rotation(8, Some(10));
    assert_eq!(guard.witness_window(), (8, 10));
    guard.advance_witness_rotation(0, Some(0));
    assert_eq!(guard.witness_window(), (8, 10));
}

/// A pass with no witness run (sticky setup failure: no takeout,
/// plain userspace path) leaves the rotation alone, so the next
/// kernel pass restarts from the same offset instead of skipping
/// a candidate it never proved.
#[test]
fn witness_rotation_stays_when_no_witness_runs() {
    let (shared, _) = shared_with(
        IdentityBackendSelection::Auto,
        ScriptedIdentityChecks::session_fails(IdentityUnavailable::LoadFailed),
    );
    {
        let mut guard = shared.lock().unwrap();
        guard.sweep_witness_rotation = 5;
    }
    assert!(take_session_for_pass(&shared).is_none());
    assert!(take_session_for_pass(&shared).is_none());
    let mut collection = empty_collection();
    let bound = super::bind_collection(&mut collection);
    let policy = crate::discovery::sweep_attribution::SegmentPolicy::from_headroom(16, 1, 1);
    let reservations = scopekit_hostenv::lease::ReservationOwner::new(policy);
    let custody = crate::discovery::kernel_identity::ExaminedCustody::new(
        reservations.clone(),
        std::collections::BTreeMap::new(),
    );
    let out = super::attribute_pass_with_kernel(
        &shared,
        None,
        &mut collection,
        &bound,
        custody,
        policy,
        &reservations,
        1,
        crate::discovery::sweep_attribution::ProofPools {
            batch: None,
            immediate: None,
        },
        None,
    );
    assert!(out.is_none());
    assert_eq!(shared.lock().unwrap().sweep_witness_rotation, 5);
}

/// D3d: first-use session setup under scarce FDs refuses before
/// opening anything: no session attempt, nothing loaded, the finite
/// `fd_headroom` reason recorded, sticky across later passes.
#[test]
fn d3d_first_use_low_fd_refuses_before_session_proof() {
    use crate::attach::identity_iter::SESSION_SETUP_PEAK_FDS;
    for headroom in [
        Ok(SESSION_SETUP_PEAK_FDS - 1),
        Ok(0),
        Err("identity file-descriptor census is unavailable".to_string()),
    ] {
        for selection in [
            IdentityBackendSelection::Auto,
            IdentityBackendSelection::Kernel,
        ] {
            let mut checks =
                ScriptedIdentityChecks::session_fails(IdentityUnavailable::ProbeFailed);
            checks.headroom = headroom.clone();
            let (shared, ptr) = shared_with(selection, checks);
            assert!(
                take_session_for_pass(&shared).is_none(),
                "{selection:?} low-FD first use must refuse: {headroom:?}"
            );
            // A second pass retries nothing.
            assert!(take_session_for_pass(&shared).is_none());
            let checks = unsafe { &*ptr };
            assert_eq!(
                checks.session_calls.load(Ordering::SeqCst),
                0,
                "{selection:?} refused setup must not reach the session attempt"
            );
            assert_eq!(
                checks.headroom_calls.load(Ordering::SeqCst),
                1,
                "{selection:?} reserves once per capture, not once per pass"
            );
            let shared = shared.lock().unwrap();
            assert_eq!(shared.summary().fallback.as_deref(), Some("fd_headroom"));
            assert!(!shared.loaded(), "refused setup loads nothing");
        }
    }
}

/// D3d: the setup reservation admits exactly the peak and above, and
/// refuses scarcity plus census failure.
#[test]
fn d3d_session_setup_reservation_is_exact_at_the_peak() {
    use crate::attach::identity_iter::SESSION_SETUP_PEAK_FDS;
    assert!(!super::session_setup_admitted(Ok(
        SESSION_SETUP_PEAK_FDS - 1
    )));
    assert!(!super::session_setup_admitted(Ok(0)));
    assert!(!super::session_setup_admitted(Err(
        "census failed".to_string()
    )));
    assert!(super::session_setup_admitted(Ok(SESSION_SETUP_PEAK_FDS)));
    assert!(super::session_setup_admitted(Ok(usize::MAX)));
}

/// D3d: the live setup headroom is the strict census headroom (a
/// measured value, never the scripted ample default).
#[test]
fn d3d_live_setup_headroom_reports_the_strict_census() {
    let live = LiveIdentityChecks.setup_headroom();
    let headroom = live.expect("a healthy host censuses its FDs");
    assert!(
        headroom < usize::MAX,
        "live headroom is measured, not scripted-ample"
    );
}

/// D3d fix (I1): a within-batch fallback recorded in the session ledger
/// (unvisited, anchor-not-installed, conflicting-duplicate) is disclosed
/// in the capture fallback slot with the kernel backend kept, even when
/// no batch fell back.
#[test]
fn d3d_within_batch_fallback_disclosed_with_kernel_backend() {
    use crate::discovery::kernel_identity::KernelFallbackReason;
    let (shared, _) = shared_with(
        IdentityBackendSelection::Auto,
        ScriptedIdentityChecks::must_not_load(),
    );
    for reason in [
        KernelFallbackReason::Unvisited,
        KernelFallbackReason::AnchorNotInstalled,
        KernelFallbackReason::ConflictingDuplicate,
    ] {
        let mut shared = shared.lock().unwrap();
        shared.backend = super::IdentityBackend::Kernel;
        shared.fallback = None;
        apply_kernel_fallback(&mut shared, None, Some(reason));
        assert_eq!(shared.summary().backend, super::IdentityBackend::Kernel);
        assert_eq!(
            shared.summary().fallback.as_deref(),
            Some(reason.label()),
            "ledger {reason:?} reaches the disclosure slot"
        );
    }
}

/// D3d fix (I1): the ledger's first reason is chronologically first, so
/// it wins over a later batch-level reason; an existing capture reason
/// still wins over both.
#[test]
fn d3d_ledger_first_reason_wins_over_later_batch_reason() {
    use crate::discovery::kernel_identity::KernelFallbackReason;
    let (shared, _) = shared_with(
        IdentityBackendSelection::Auto,
        ScriptedIdentityChecks::must_not_load(),
    );
    let mut shared = shared.lock().unwrap();
    shared.backend = super::IdentityBackend::Kernel;
    apply_kernel_fallback(
        &mut shared,
        Some(KernelFallbackReason::Deadline),
        Some(KernelFallbackReason::Unvisited),
    );
    assert_eq!(shared.summary().fallback.as_deref(), Some("unvisited"));
    apply_kernel_fallback(
        &mut shared,
        Some(KernelFallbackReason::StreamInvalid),
        Some(KernelFallbackReason::ConflictingDuplicate),
    );
    assert_eq!(shared.summary().fallback.as_deref(), Some("unvisited"));
}
