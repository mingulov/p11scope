
    #[test]
    fn scoped_target_paths_reject_parent_traversal_before_open() {
        let mut group = ColdLeaderSubject::spawn(1);
        group.leave_leader();
        let pin = PidPin::open(group.pid()).unwrap();
        let mut work = CaptureWorkBudget::default();
        let proof = ViewFilesystem::open(&pin, &mut work).unwrap();
        for path in ["relative", "/../outside", "/owned/../../outside"] {
            let error = proof
                .open_rooted_detailed(Path::new(path))
                .unwrap_err()
                .reason;
            assert!(error.contains("without parent traversal"), "{error}");
        }
        proof.validate(&mut work).unwrap();
        group.call_three();
    }

    /// A transiently refused open repeats identically until one attempt
    /// succeeds: pressure, then a signal, then the file.
    #[test]
    fn transient_open_retries_pressure_and_signals_then_succeeds() {
        use std::io::{Error, ErrorKind};
        let mut scripted = [
            Err::<(), _>(Error::new(ErrorKind::WouldBlock, "EAGAIN")),
            Err(Error::from_raw_os_error(libc::EINTR)),
            Err(Error::from_raw_os_error(libc::ENOMEM)),
        ]
        .into_iter();
        let mut calls = 0;
        let result = retry_transient_open(|| {
            calls += 1;
            match scripted.next() {
                Some(Err(error)) => Err(error),
                _ => Ok(7),
            }
        });
        assert_eq!(result.unwrap(), 7);
        assert_eq!(calls, 4);
    }

    /// A persistently pressured kernel stays fail-fast: the bound caps the
    /// attempts and the last pressure error reports unchanged.
    #[test]
    fn transient_open_gives_up_after_the_bound() {
        use std::io::{Error, ErrorKind};
        let mut calls = 0u32;
        let error = retry_transient_open(|| {
            calls += 1;
            Err::<(), _>(Error::from_raw_os_error(libc::EAGAIN))
        })
        .expect_err("exhausted retries must propagate");
        assert_eq!(error.kind(), ErrorKind::WouldBlock);
        assert_eq!(calls, crate::process::TRANSIENT_PROBE_RETRIES + 1);
    }

    /// Only pressure and signals retry: a missing path, a refusal, or a
    /// directory where a file belongs reports on the first attempt.
    #[test]
    fn transient_open_fails_fast_on_permanent_errors() {
        use std::io::{Error, ErrorKind};
        for kind in [
            ErrorKind::NotFound,
            ErrorKind::PermissionDenied,
            ErrorKind::IsADirectory,
        ] {
            let mut calls = 0;
            let error = retry_transient_open(|| {
                calls += 1;
                Err::<(), _>(Error::new(kind, "permanent"))
            })
            .expect_err("a permanent failure must propagate");
            assert_eq!(error.kind(), kind);
            assert_eq!(calls, 1, "{kind:?} must not retry");
        }
    }
    /// The host fallback retries only resolution failures from the
    /// target-root open (a missing path under a chroot); any other
    /// errno never reaches the host.
    #[test]
    fn host_fallback_opens_only_on_resolution_errnos() {
        for errno in [libc::ENOENT, libc::ENOTDIR, libc::EXDEV, libc::ELOOP] {
            assert!(
                is_resolution_errno(errno),
                "errno {errno} must allow the fallback"
            );
        }
        for errno in [
            libc::EACCES,
            libc::EPERM,
            libc::EINVAL,
            libc::ENOMEM,
            libc::EBUSY,
        ] {
            assert!(
                !is_resolution_errno(errno),
                "errno {errno} must never reach the host"
            );
        }
    }

    /// The host fallback opens with `RESOLVE_NO_MAGICLINKS`, so a
    /// `/proc/self/fd`-style magic link is refused instead of followed;
    /// ordinary host files still open, and the absolute/no-`..`
    /// precondition applies again.
    #[test]
    fn host_fallback_open_refuses_magic_links() {
        use std::os::unix::io::AsRawFd as _;
        let held = std::fs::File::open("/dev/null").unwrap();
        let magic = format!("/proc/self/fd/{}", held.as_raw_fd());
        let error = ViewFilesystem::open_host_regular(Path::new(&magic)).unwrap_err();
        assert!(
            error.contains("Too many levels of symbolic links") || error.contains("os error 40"),
            "a magic link must be refused, not followed: {error}"
        );
        for path in ["relative", "/../outside", "/owned/../../outside"] {
            let error = ViewFilesystem::open_host_regular(Path::new(path)).unwrap_err();
            assert!(error.contains("without parent traversal"), "{error}");
        }
        let exe = std::env::current_exe().unwrap();
        ViewFilesystem::open_host_regular(&exe).expect("an ordinary host file opens");
        // v0.8.0: no object cap remains, so the over-cap test binary
        // itself is the positive control now.
        ViewFilesystem::open_host_object(&exe).expect("a host object opens at any size");
        ViewFilesystem::open_host_object(Path::new("/bin/sh"))
            .expect("a small host object still opens");
    }

    /// A precondition refusal carries no resolution errno, so the host
    /// fallback never runs after it; a large object is no refusal at
    /// all in v0.8.0 and opens directly.
    #[test]
    fn target_precondition_failure_carries_no_resolution_errno() {
        let mut group = ColdLeaderSubject::spawn(1);
        group.leave_leader();
        let pin = PidPin::open(group.pid()).unwrap();
        let mut work = CaptureWorkBudget::default();
        let proof = ViewFilesystem::open(&pin, &mut work).unwrap();
        let precondition = proof
            .open_rooted_detailed(Path::new("/../outside"))
            .unwrap_err();
        assert!(
            precondition.reason.contains("without parent traversal"),
            "{precondition:?}"
        );
        assert_eq!(precondition.resolution_errno, None);
        let large = group.program.with_file_name("large-sparse-no-fallback");
        let file = std::fs::File::create(&large).unwrap();
        let len = 600 * 1024 * 1024u64;
        file.set_len(len).unwrap();
        assert_eq!(
            proof
                .open_rooted_object_detailed(&large)
                .unwrap()
                .metadata()
                .unwrap()
                .len(),
            len
        );
        proof.validate(&mut work).unwrap();
        group.call_three();
    }

    /// A live local view with only its retained root id flipped foreign: a
    /// chroot-like gate (foreign root, shared mount namespace) without
    /// needing root. The namespace half stays real; the flipped id is
    /// display-only here, so the held root fd still serves real opens.
    fn foreign_root_shared_namespace_view<'a>(
        pin: &'a PidPin,
        work: &mut CaptureWorkBudget,
    ) -> ViewFilesystem<'a> {
        let mut proof = ViewFilesystem::open(pin, work).unwrap();
        proof
            .cold
            .as_mut()
            .expect("leave_leader proves a cold view")
            .filesystem
            .root_id
            .inode ^= 1;
        proof
    }

    /// The gate lives at the call site: a real non-resolution failure in a
    /// gated view never retries on the host — the original reason is
    /// preserved byte-identical. `/bin/sh` would open on the host if the
    /// gate leaked, so a preserved error proves no retry was attempted.
    #[test]
    fn gated_view_skips_the_host_fallback_for_non_resolution_failures() {
        let mut group = ColdLeaderSubject::spawn(1);
        group.leave_leader();
        let pin = PidPin::open(group.pid()).unwrap();
        let mut work = CaptureWorkBudget::default();
        let proof = foreign_root_shared_namespace_view(&pin, &mut work);
        let failure = proof
            .open_rooted_detailed(Path::new("/../outside"))
            .unwrap_err();
        assert_eq!(failure.resolution_errno, None);
        let error = proof
            .open_mapped_fallback(Path::new("/bin/sh"), failure.clone(), false)
            .unwrap_err();
        assert_eq!(error.reason, failure.reason);
        assert!(
            !error.reason.contains("(host-root fallback:"),
            "a non-resolution failure must never retry: {}",
            error.reason
        );
        group.call_three();
    }

    /// Twin: a real resolution failure in the same gated view retries, and
    /// the call site retries through `open_host_regular` — an ordinary host
    /// file opens, while a magic link is refused with ELOOP, never followed
    /// to "not a regular file".
    #[test]
    fn gated_view_retries_resolution_failures_through_the_host_opener() {
        use std::os::unix::io::AsRawFd as _;
        let mut group = ColdLeaderSubject::spawn(1);
        group.leave_leader();
        let pin = PidPin::open(group.pid()).unwrap();
        let mut work = CaptureWorkBudget::default();
        let proof = foreign_root_shared_namespace_view(&pin, &mut work);
        let missing = proof
            .open_rooted_detailed(Path::new("/definitely/not/under/any/root"))
            .unwrap_err();
        assert_eq!(missing.resolution_errno, Some(libc::ENOENT));
        proof
            .open_mapped_fallback(Path::new("/bin/sh"), missing, false)
            .expect("a resolution failure in a gated view retries on the host");
        let missing = proof
            .open_rooted_detailed(Path::new("/definitely/not/under/any/root"))
            .unwrap_err();
        let held = std::fs::File::open("/dev/null").unwrap();
        let magic = format!("/proc/self/fd/{}", held.as_raw_fd());
        let error = proof
            .open_mapped_fallback(Path::new(&magic), missing, false)
            .unwrap_err();
        assert!(
            error.reason.contains("(host-root fallback:"),
            "a resolution failure must attempt the host fallback: {}",
            error.reason
        );
        assert!(
            error.reason.contains("Too many levels of symbolic links")
                || error.reason.contains("os error 40"),
            "the call site must refuse magic links (ELOOP): {}",
            error.reason
        );
        assert!(
            !error.reason.contains("not a regular file"),
            "the call site must not follow the link: {}",
            error.reason
        );
        group.call_three();
    }
