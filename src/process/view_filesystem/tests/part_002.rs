
    #[test]
    fn scoped_target_paths_reject_parent_traversal_before_open() {
        let _posed = crate::clock::posed::pose();
        let mut group = ColdLeaderSubject::spawn(1);
        group.leave_leader();
        let pin = PidPin::open(group.pid()).unwrap();
        let mut work = CaptureWorkBudget::default();
        let proof = ViewFilesystem::open(&pin, &mut work).unwrap();
        for path in ["relative", "/../outside", "/owned/../../outside"] {
            let error = proof
                .open_rooted_detailed(Path::new(path))
                .unwrap_err()
                .reason()
                .to_owned();
            assert!(error.contains("without parent traversal"), "{error}");
        }
        proof.validate(&mut work).unwrap();
        group.call_three();
    }

    /// A precondition refusal carries no resolution errno, so the host
    /// fallback never runs after it; a large object is no refusal at
    /// all in v0.8.0 and opens directly.
    #[test]
    fn target_precondition_failure_carries_no_resolution_errno() {
        let _posed = crate::clock::posed::pose();
        let mut group = ColdLeaderSubject::spawn(1);
        group.leave_leader();
        let pin = PidPin::open(group.pid()).unwrap();
        let mut work = CaptureWorkBudget::default();
        let proof = ViewFilesystem::open(&pin, &mut work).unwrap();
        let precondition = proof
            .open_rooted_detailed(Path::new("/../outside"))
            .unwrap_err();
        assert!(
            precondition.reason().contains("without parent traversal"),
            "{precondition:?}"
        );
        assert_eq!(precondition.resolution_errno(), None);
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
        let _posed = crate::clock::posed::pose();
        let mut group = ColdLeaderSubject::spawn(1);
        group.leave_leader();
        let pin = PidPin::open(group.pid()).unwrap();
        let mut work = CaptureWorkBudget::default();
        let proof = foreign_root_shared_namespace_view(&pin, &mut work);
        let failure = proof
            .open_rooted_detailed(Path::new("/../outside"))
            .unwrap_err();
        assert_eq!(failure.resolution_errno(), None);
        let error = proof
            .open_mapped_fallback(Path::new("/bin/sh"), failure.clone())
            .unwrap_err();
        assert_eq!(error.reason, failure.reason());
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
        let _posed = crate::clock::posed::pose();
        let mut group = ColdLeaderSubject::spawn(1);
        group.leave_leader();
        let pin = PidPin::open(group.pid()).unwrap();
        let mut work = CaptureWorkBudget::default();
        let proof = foreign_root_shared_namespace_view(&pin, &mut work);
        let missing = proof
            .open_rooted_detailed(Path::new("/definitely/not/under/any/root"))
            .unwrap_err();
        assert_eq!(missing.resolution_errno(), Some(libc::ENOENT));
        proof
            .open_mapped_fallback(Path::new("/bin/sh"), missing)
            .expect("a resolution failure in a gated view retries on the host");
        let missing = proof
            .open_rooted_detailed(Path::new("/definitely/not/under/any/root"))
            .unwrap_err();
        let held = std::fs::File::open("/dev/null").unwrap();
        let magic = format!("/proc/self/fd/{}", held.as_raw_fd());
        let error = proof
            .open_mapped_fallback(Path::new(&magic), missing)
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
