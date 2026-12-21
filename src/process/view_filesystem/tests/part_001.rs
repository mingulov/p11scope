
    #[test]
    fn host_fallback_gate_needs_a_foreign_root_in_a_shared_namespace() {
        let home = (1u64, 2u64);
        let away = (3u64, 4u64);
        let ns_a = MountNamespaceId {
            device: 5,
            inode: 6,
        };
        let ns_b = MountNamespaceId {
            device: 7,
            inode: 8,
        };
        assert!(host_fallback_allowed(away, home, ns_a, ns_a));
        assert!(!host_fallback_allowed(home, home, ns_a, ns_a));
        assert!(!host_fallback_allowed(away, home, ns_a, ns_b));
        assert!(!host_fallback_allowed(home, home, ns_a, ns_b));
        // Live negative control: this test's own root and namespace never
        // qualify, however the host numbers them.
        let root = observer_root_identity().unwrap();
        let namespace = observer_mount_namespace().unwrap();
        assert!(!host_fallback_allowed(root, root, namespace, namespace));
    }

    /// The extracted fallback decision: a resolution failure in a gated
    /// view retries; a non-resolution failure in the same gated view never
    /// does (the errno half of the gate), nor does any failure in an
    /// ungated view or with an unstated identity.
    #[test]
    fn fallback_allowed_needs_a_resolution_failure_in_a_gated_view() {
        let home = (1u64, 2u64);
        let away = (3u64, 4u64);
        let ns_a = MountNamespaceId {
            device: 5,
            inode: 6,
        };
        let ns_b = MountNamespaceId {
            device: 7,
            inode: 8,
        };
        let resolution = RootedOpenFailure {
            reason:
                "opening object within retained target root: No such file or directory (os error 2)"
                    .into(),
            resolution_errno: Some(libc::ENOENT),
            errno: Some(libc::ENOENT),
        };
        let refused = RootedOpenFailure {
            reason: "target-root object is not a regular file".into(),
            resolution_errno: None,
            errno: None,
        };
        let denied = RootedOpenFailure {
            reason: "opening object within retained target root: Permission denied (os error 13)"
                .into(),
            resolution_errno: Some(libc::EACCES),
            errno: Some(libc::EACCES),
        };
        // Healthy: a resolution failure in a gated view retries.
        assert!(fallback_allowed(
            &resolution,
            Some(away),
            Some(home),
            ns_a,
            Some(ns_a)
        ));
        // The errno half: neither a refusal without errno nor a
        // non-resolution errno retries in the same gated view.
        assert!(!fallback_allowed(
            &refused,
            Some(away),
            Some(home),
            ns_a,
            Some(ns_a)
        ));
        assert!(!fallback_allowed(
            &denied,
            Some(away),
            Some(home),
            ns_a,
            Some(ns_a)
        ));
        // The view half: a resolution failure never retries under the
        // observer's own root, in a foreign mount namespace, or with an
        // unstated identity.
        assert!(!fallback_allowed(
            &resolution,
            Some(home),
            Some(home),
            ns_a,
            Some(ns_a)
        ));
        assert!(!fallback_allowed(
            &resolution,
            Some(away),
            Some(home),
            ns_a,
            Some(ns_b)
        ));
        assert!(!fallback_allowed(
            &resolution,
            None,
            Some(home),
            ns_a,
            Some(ns_a)
        ));
        assert!(!fallback_allowed(
            &resolution,
            Some(away),
            None,
            ns_a,
            Some(ns_a)
        ));
        assert!(!fallback_allowed(
            &resolution,
            Some(away),
            Some(home),
            ns_a,
            None
        ));
    }

    /// The stored gap reason: only a retained-root open failure gains
    /// the target-root suffix; precondition and same-root failures keep
    /// their exact wording.
    #[test]
    fn gap_reason_suffixes_only_retained_root_failures_under_a_foreign_root() {
        let retained = "opening object within retained target root: No such process (os error 3)";
        let foreign = MappedOpenError {
            reason: retained.into(),
            foreign_target_root: Some("/proc/99999/fdinfo".into()),
            errno: Some(libc::ESRCH),
        };
        assert_eq!(
            foreign.gap_reason(),
            "opening object within retained target root: No such process (os error 3) \
             (target root /proc/99999/fdinfo differs from the observer root)"
        );
        for (reason, root) in [
            (
                "target-root object is not a regular file",
                Some("/proc/99999/fdinfo"),
            ),
            (
                "target-root object requires an absolute path without parent traversal",
                Some("/proc/99999/fdinfo"),
            ),
            (retained, None),
        ] {
            let failure = MappedOpenError {
                reason: reason.into(),
                foreign_target_root: root.map(str::to_string),
                errno: None,
            };
            assert_eq!(failure.gap_reason(), reason);
        }
    }

    #[test]
    fn capture_stop_precedes_the_local_filesystem_cutoff() {
        use crate::discovery::scan::{CollectionWork, SCAN_DEADLINE_REASON};

        let mut expired = CaptureWorkBudget::default();
        expired.set_deadline(Some(0));
        assert_eq!(
            spend(&mut expired, Instant::now(), 1).unwrap_err(),
            SCAN_DEADLINE_REASON
        );
        assert_eq!(expired.stopped_reason(), Some(SCAN_DEADLINE_REASON));
        assert_eq!(expired.attempted_io_bytes(), 0);
        assert_eq!(expired.work_units_count(), 0);

        let mut cancelled = CaptureWorkBudget::default();
        cancelled.set_collection_work(CollectionWork::new(|_| false));
        let error = spend(&mut cancelled, Instant::now(), 1).unwrap_err();
        assert_eq!(Some(error.as_str()), cancelled.stopped_reason());
        assert_eq!(cancelled.attempted_io_bytes(), 0);
        assert_eq!(cancelled.work_units_count(), 0);
    }

    #[test]
    fn a_local_filesystem_cutoff_does_not_stop_a_healthy_capture() {
        let mut work = CaptureWorkBudget::default();
        work.set_deadline(Some(u64::MAX));
        assert_eq!(
            spend(&mut work, Instant::now(), 1).unwrap_err(),
            "cold process filesystem proof deadline exhausted"
        );
        assert_eq!(work.stopped_reason(), None);
        assert_eq!(work.work_units_count(), 0);
        spend(&mut work, Instant::now() + PROOF_GRACE, 1).unwrap();
        assert_eq!(work.work_units_count(), 1);
        assert_eq!(work.attempted_io_bytes(), 0);
    }

    #[test]
    fn an_absent_leader_namespace_still_proves_the_survivor_filesystem() {
        let mut group = ColdLeaderSubject::spawn(1);
        let pin = PidPin::open(group.pid()).unwrap();
        let expected = mount_namespace_id_io(group.pid()).unwrap();
        let mut work = CaptureWorkBudget::default();
        assert!(!ViewFilesystem::open(&pin, &mut work).unwrap().is_cold());
        group.leave_leader();
        assert_eq!(
            mount_namespace_id_io(group.pid()).unwrap_err().kind(),
            io::ErrorKind::NotFound
        );
        let filesystem = ViewFilesystem::open(&pin, &mut work).unwrap();
        assert!(filesystem.is_cold());
        assert_eq!(filesystem.namespace(), expected);
        filesystem.validate(&mut work).unwrap();
        group.call_three();
    }

    #[test]
    fn a_denied_warm_namespace_is_not_cold_absence() {
        // Keep real original pidfd custody and run the actual acquisition
        // body, replacing only this one typed namespace syscall result.
        // Unlike a PID-1 fixture, this denial is also meaningful as root.
        let group = ColdLeaderSubject::spawn(1);
        let pin = PidPin::open(group.pid()).unwrap();
        assert!(pin.pidfd().is_ok());
        let mut work = CaptureWorkBudget::default();
        let healthy = ViewFilesystem::open(&pin, &mut work).unwrap();
        assert!(!healthy.is_cold());
        assert_eq!(
            healthy.namespace(),
            mount_namespace_id_io(group.pid()).unwrap()
        );
        drop(healthy);
        for errno in [libc::EACCES, libc::EPERM, libc::EIO] {
            let mut work = CaptureWorkBudget::default();
            let observed_z = std::cell::Cell::new(false);
            let error = ViewFilesystem::open_before_with_namespace(
                &pin,
                false,
                &mut work,
                Instant::now() + PROOF_GRACE,
                || observed_z.set(true),
                |pid| {
                    assert_eq!(pid, group.pid());
                    Err(io::Error::from_raw_os_error(errno))
                },
            )
            .err()
            .expect("a denied namespace never mints a filesystem proof");
            assert_eq!(
                error,
                format!(
                    "cannot identify process mount namespace: {}",
                    io::Error::from_raw_os_error(errno)
                )
            );
            assert!(!observed_z.get(), "denial cannot mint the cold boundary");
            assert_eq!(work.attempted_io_bytes(), 0, "no cold metadata was read");
            assert_eq!(
                work.work_units_count(),
                1,
                "only the warm lookup was charged"
            );
            assert_eq!(pin.original_exited(), Ok(false));
        }
        assert!(
            !ViewFilesystem::open(&pin, &mut CaptureWorkBudget::default())
                .unwrap()
                .is_cold()
        );
    }

    fn assert_real_census_boundary(workers: u32) {
        let mut group = ColdLeaderSubject::spawn(workers);
        group.leave_leader();
        let pin = PidPin::open(group.pid()).unwrap();
        let original = pin.open_proc_dir().unwrap();
        let mut expected = group.tids.clone();
        expected.sort_unstable();
        assert_eq!(expected.len(), workers as usize);
        let mut work = CaptureWorkBudget::default();
        let deadline = cold_filesystem_deadline(&work);
        let started = Instant::now();
        let census = task_ids(&original, &mut work, deadline);
        match workers {
            128 => assert_eq!(census.unwrap(), expected, "every real member is retained"),
            129 => {
                let error = census.unwrap_err();
                assert!(error.contains("member capacity 128 exhausted"), "{error}");
                assert!(error.contains("namespace remains unproven"), "{error}");
            }
            _ => panic!("this fixture checks exactly the 128/129 boundary"),
        }
        assert!(
            Instant::now() < deadline,
            "census must finish in its real cutoff"
        );
        assert!(
            work.stopped_reason().is_none(),
            "capacity is a local refusal"
        );
        assert_eq!(pin.original_exited(), Ok(false));
        eprintln!(
            "R56 census: actual_nonleaders={workers}, elapsed={:?}",
            started.elapsed()
        );
        group.call_three();
        drop(group);
        assert_eq!(
            pin.original_exited(),
            Ok(true),
            "the owned subject is reaped"
        );
    }

    #[test]
    fn cold_census_accepts_all_128_live_nonleaders() {
        assert_real_census_boundary(128);
    }

    #[test]
    fn cold_census_refuses_129_live_nonleaders_without_truncation() {
        assert_real_census_boundary(129);
    }

    #[test]
    fn cold_fd_pressure_refuses_recovers_and_releases_owned_descriptors() {
        use std::collections::BTreeSet;
        const TEST: &str = "process::view_filesystem::tests::cold_fd_pressure_refuses_recovers_and_releases_owned_descriptors";
        let Some(parent) = crate::test_support::isolation::child_key(TEST) else {
            let key = std::process::id().to_string();
            crate::test_support::isolation::run_child(TEST, &key);
            return;
        };
        let parent: u32 = parent.parse().expect("the parent pid key");
        // SAFETY: getppid reads the current process's parent; no ownership changes.
        assert_eq!(unsafe { libc::getppid() } as u32, parent);

        fn identity(fd: i32) -> (u64, u64, u32) {
            let mut stat = std::mem::MaybeUninit::<libc::stat>::uninit();
            // SAFETY: fstat writes one valid stat on success and never takes FD ownership.
            assert_eq!(unsafe { libc::fstat(fd, stat.as_mut_ptr()) }, 0);
            // SAFETY: the successful fstat above initialized every stat field.
            let stat = unsafe { stat.assume_init() };
            (stat.st_dev, stat.st_ino, stat.st_mode)
        }
        fn assert_closed(fd: i32) {
            // SAFETY: query only; no descriptor is opened or closed by fcntl.
            let result = unsafe { libc::fcntl(fd, libc::F_GETFD) };
            let error = io::Error::last_os_error();
            assert_eq!(result, -1, "owned FD {fd} must have closed");
            assert_eq!(error.raw_os_error(), Some(libc::EBADF));
        }
        fn exhausted(anchor: &std::fs::File) {
            assert_eq!(
                anchor.try_clone().unwrap_err().raw_os_error(),
                Some(libc::EMFILE)
            );
        }

        let mut group = ColdLeaderSubject::spawn(1);
        let mut warm = ColdLeaderSubject::spawn(1);
        group.leave_leader();
        let pin = PidPin::open(group.pid()).unwrap();
        let original_pidfd = pin.pidfd.as_ref().unwrap().as_raw_fd();
        let mut work = CaptureWorkBudget::default();
        let proof = ViewFilesystem::open(&pin, &mut work).unwrap();
        proof.validate(&mut work).unwrap();
        let maps = proof.open_maps().unwrap();
        let namespace = proof.namespace();
        let held_fds = {
            let cold = proof.cold.as_ref().unwrap();
            assert_eq!(cold.members.len(), 1);
            vec![
                cold.original.directory.as_raw_fd(),
                cold.members[0].directory.as_raw_fd(),
                cold.filesystem._namespace.as_raw_fd(),
                cold.filesystem.root.as_raw_fd(),
                maps.as_raw_fd(),
            ]
        };
        let held_set: BTreeSet<_> = held_fds.iter().copied().collect();
        assert_eq!(held_set.len(), 5);
        let held_references: Vec<_> = held_fds
            .iter()
            .map(|fd| {
                (
                    *fd,
                    identity(*fd),
                    std::fs::read_link(format!("/proc/self/fd/{fd}")).unwrap(),
                )
            })
            .collect();
        let anchor = tempfile::tempfile().unwrap();
        let anchor_identity = identity(anchor.as_raw_fd());
        let highest_owned_fd = held_fds
            .iter()
            .copied()
            .chain([anchor.as_raw_fd()])
            .max()
            .unwrap();
        let mut limit = crate::test_support::isolation::FdLimitGuard::lower_soft_at_most(256);
        assert!(
            crate::test_support::isolation::FdLimitGuard::current().rlim_cur
                > highest_owned_fd as libc::rlim_t + 16
        );
        let mut fillers = Vec::new();
        loop {
            match anchor.try_clone() {
                Ok(file) => {
                    assert!(fillers.len() < 256);
                    fillers.push(file);
                }
                Err(error) => {
                    assert_eq!(error.raw_os_error(), Some(libc::EMFILE));
                    break;
                }
            }
        }
        let filler_fds: BTreeSet<_> = fillers.iter().map(AsRawFd::as_raw_fd).collect();
        assert!(filler_fds.len() >= 2);
        assert!(
            Instant::now() < proof.cold.as_ref().unwrap().deadline,
            "FD acquisition is tested inside the unchanged proof cutoff"
        );
        assert_eq!(
            proof.open_maps().unwrap_err().raw_os_error(),
            Some(libc::EMFILE)
        );
        for (fd, expected, _) in &held_references {
            assert_eq!(identity(*fd), *expected);
        }

        // Exactly two owned slots permit a partial cold acquisition, then
        // force its next descriptor open to refuse. No /proc FD census runs.
        let released: BTreeSet<_> = fillers
            .iter()
            .rev()
            .take(2)
            .map(AsRawFd::as_raw_fd)
            .collect();
        drop(fillers.pop().unwrap());
        drop(fillers.pop().unwrap());
        let mut retry_work = CaptureWorkBudget::default();
        let refusal = ViewFilesystem::open(&pin, &mut retry_work)
            .err()
            .expect("FD pressure must refuse acquisition");
        assert!(
            refusal.contains(&io::Error::from_raw_os_error(libc::EMFILE).to_string()),
            "{refusal}"
        );
        assert!(
            retry_work.stopped_reason().is_none(),
            "FD refusal must not fake a budget stop"
        );
        assert!(
            retry_work.attempted_io_bytes() > 0,
            "the failed constructor must reach partial metadata acquisition"
        );
        assert_eq!(
            pin.original_exited(),
            Ok(false),
            "resource pressure does not end the group"
        );
        for fd in &released {
            assert_closed(*fd);
        }
        let returned: Vec<_> = (0..2).map(|_| anchor.try_clone().unwrap()).collect();
        assert_eq!(
            returned
                .iter()
                .map(AsRawFd::as_raw_fd)
                .collect::<BTreeSet<_>>(),
            released
        );
        exhausted(&anchor);
        for (fd, expected, _) in &held_references {
            assert_eq!(identity(*fd), *expected, "refusal preserves the held proof");
        }

        drop(maps);
        drop(proof);
        for fd in &held_fds {
            assert_closed(*fd);
        }
        let reclaimed: Vec<_> = (0..5).map(|_| anchor.try_clone().unwrap()).collect();
        assert_eq!(
            reclaimed
                .iter()
                .map(AsRawFd::as_raw_fd)
                .collect::<BTreeSet<_>>(),
            held_set
        );
        exhausted(&anchor);
        for file in fillers.iter().chain(&returned).chain(&reclaimed) {
            assert_eq!(
                identity(file.as_raw_fd()),
                anchor_identity,
                "reused slots still hold only the owned anchor"
            );
        }
        eprintln!(
            "R56 FD pressure: retained={held_references:?}, owned_fillers={}, partial_slots_returned=2, retained_slots_returned=5",
            filler_fds.len()
        );
        drop(reclaimed);
        drop(returned);
        drop(fillers);
        limit.restore();
        for fd in filler_fds.union(&held_set) {
            assert_closed(*fd);
        }

        // Reuse the actual allowance after the resource refusal; no reset
        // refunds the partial acquisition's reads or work.
        {
            let fresh = ViewFilesystem::open(&pin, &mut retry_work).unwrap();
            assert_eq!(fresh.namespace(), namespace);
            fresh.validate(&mut retry_work).unwrap();
            let maps = crate::discovery::scan::read_maps_or_refuse(
                fresh.open_maps().unwrap(),
                &mut retry_work,
                crate::attach::monotonic_ns,
            )
            .unwrap();
            assert!(!maps.is_empty());
            fresh.validate(&mut retry_work).unwrap();
        }
        let warm_view =
            ProcessView::open_with_budget(ProcessViewId(310), warm.pid(), &mut retry_work).unwrap();
        warm_view
            .with_filesystem(&mut retry_work, |filesystem, budget| {
                assert!(!filesystem.is_cold());
                let maps = crate::discovery::scan::read_maps_or_refuse(
                    filesystem.open_maps().unwrap(),
                    budget,
                    crate::attach::monotonic_ns,
                )?;
                assert!(!maps.is_empty());
                Ok(())
            })
            .unwrap();
        let warm_pidfd = warm_view.pin.pidfd.as_ref().unwrap().as_raw_fd();
        group.call_three();
        warm.leave_leader();
        warm.call_three();
        drop(group);
        drop(warm);
        assert_eq!(pin.original_exited(), Ok(true));
        assert_eq!(warm_view.original_exited(), Ok(true));
        drop(warm_view);
        drop(pin);
        assert_closed(warm_pidfd);
        assert_closed(original_pidfd);
        let anchor_fd = anchor.as_raw_fd();
        drop(anchor);
        assert_closed(anchor_fd);
    }

    #[test]
    fn exiting_or_dead_task_metadata_never_proves_a_live_member() {
        let mut task = Task {
            birth: 7,
            state: b'S',
            flags: 0,
        };
        assert!(task.live(), "a sleeping nonexiting member remains useful");
        task.flags = 4; // Linux PF_EXITING, independently fixed by the task ABI.
        assert!(!task.live(), "a live-looking state cannot waive PF_EXITING");
        task.flags = 0;
        task.state = b'Z';
        assert!(!task.live(), "a zombie cannot serve the live filesystem");
    }

    #[test]
    fn a_live_foreign_tgid_cannot_replace_a_retained_member_directory() {
        let mut group = ColdLeaderSubject::spawn(2);
        group.leave_leader();
        let pin = PidPin::open(group.pid()).unwrap();
        let mut work = CaptureWorkBudget::default();
        let mut proof = ViewFilesystem::open(&pin, &mut work).unwrap();
        let cold = proof.cold.as_mut().unwrap();
        // Keep the original census and supply an actual live proc directory.
        // Matching its birth reaches the independent Tgid check, rather than
        // succeeding only because the generation check refused first.
        let foreign = std::fs::File::open("/proc/self").unwrap().into();
        let member = &mut cold.members[1];
        let original_directory = std::mem::replace(&mut member.directory, foreign);
        let original_birth = std::mem::replace(
            &mut member.birth,
            process_start_time(std::process::id()).unwrap(),
        );
        let error = cold.validate(&mut work).unwrap_err();
        assert!(error.contains("group membership"), "{error}");

        let member = &mut cold.members[1];
        member.directory = original_directory;
        member.birth = original_birth;
        cold.validate(&mut work)
            .expect("the original healthy member still proves the same group");
        group.call_three();
    }

    #[test]
    fn rooted_fifo_is_rejected_without_readable_open_side_effects() {
        for cold in [false, true] {
            let mut group = ColdLeaderSubject::spawn(1);
            if cold {
                group.leave_leader();
            }
            let pin = PidPin::open(group.pid()).unwrap();
            let mut work = CaptureWorkBudget::default();
            let proof = ViewFilesystem::open(&pin, &mut work).unwrap();
            let fifo = group.program.with_file_name("replacement-fifo");
            let path = std::ffi::CString::new(fifo.as_os_str().as_encoded_bytes()).unwrap();
            // SAFETY: internally owned path and ordinary user-only FIFO mode.
            assert_eq!(unsafe { libc::mkfifo(path.as_ptr(), 0o600) }, 0);
            // SAFETY: inotify returns a new owned fd, no target opens occur.
            let fd = unsafe { libc::inotify_init1(libc::IN_NONBLOCK | libc::IN_CLOEXEC) };
            assert!(fd >= 0);
            let mut watcher = std::fs::File::from(unsafe { OwnedFd::from_raw_fd(fd) });
            // SAFETY: live inotify fd, owned path, finite event mask.
            assert!(
                unsafe {
                    libc::inotify_add_watch(watcher.as_raw_fd(), path.as_ptr(), libc::IN_OPEN)
                } >= 0
            );
            assert!(
                proof
                    .open_rooted_detailed(&fifo)
                    .unwrap_err()
                    .reason
                    .contains("not a regular file")
            );
            let mut events = [0u8; 512];
            let read = watcher.read(&mut events);
            assert!(
                matches!(read, Err(ref error) if error.kind() == io::ErrorKind::WouldBlock),
                "O_PATH rejection must not invoke a readable FIFO open: {read:?}, cold={cold}"
            );
            proof.validate(&mut work).unwrap();
            if !cold {
                group.leave_leader();
            }
            group.call_three();
        }
    }

    #[test]
    fn rooted_regular_symlink_and_replacement_keep_the_pinned_inode() {
        for cold in [false, true] {
            let mut group = ColdLeaderSubject::spawn(1);
            if cold {
                group.leave_leader();
            }
            let pin = PidPin::open(group.pid()).unwrap();
            let mut work = CaptureWorkBudget::default();
            let proof = ViewFilesystem::open(&pin, &mut work).unwrap();
            let regular = group.program.with_file_name("ordinary-object");
            let alias = group.program.with_file_name("provider-alias");
            std::fs::write(&regular, b"original regular inode").unwrap();
            std::os::unix::fs::symlink(&regular, &alias).unwrap();
            for path in [&regular, &alias] {
                let mut file = proof.open_rooted_detailed(path).unwrap();
                let mut body = String::new();
                file.read_to_string(&mut body).unwrap();
                assert_eq!(body, "original regular inode");
            }

            let pinned = proof.pin_rooted_regular_detailed(&alias).unwrap();
            let held = pinned.metadata().unwrap();
            std::fs::rename(&regular, regular.with_extension("held")).unwrap();
            let replacement =
                std::ffi::CString::new(regular.as_os_str().as_encoded_bytes()).unwrap();
            // SAFETY: owned pathname; replacement occurs after the regular pin.
            assert_eq!(unsafe { libc::mkfifo(replacement.as_ptr(), 0o600) }, 0);
            let mut file = ViewFilesystem::open_pinned_regular(&pinned).unwrap();
            let actual = file.metadata().unwrap();
            assert_eq!((actual.dev(), actual.ino()), (held.dev(), held.ino()));
            let mut body = String::new();
            file.read_to_string(&mut body).unwrap();
            assert_eq!(body, "original regular inode");
            assert!(
                proof
                    .open_rooted_detailed(&alias)
                    .unwrap_err()
                    .reason
                    .contains("not a regular file")
            );
            proof.validate(&mut work).unwrap();
            if !cold {
                group.leave_leader();
            }
            group.call_three();
        }
    }

    /// v0.8.0: mapped objects open at any size. A sparse file past the
    /// old 512 MiB object cap opens through both the plain and the
    /// object entry, exactly like a small one.
    #[test]
    fn rooted_object_opens_past_the_old_size_cap() {
        let mut group = ColdLeaderSubject::spawn(1);
        group.leave_leader();
        let pin = PidPin::open(group.pid()).unwrap();
        let mut work = CaptureWorkBudget::default();
        let proof = ViewFilesystem::open(&pin, &mut work).unwrap();
        let large = group.program.with_file_name("large-sparse-object");
        let file = std::fs::File::create(&large).unwrap();
        let len = 600 * 1024 * 1024u64;
        file.set_len(len).unwrap();
        for opened in [
            proof.open_rooted_detailed(&large).unwrap(),
            proof.open_rooted_object_detailed(&large).unwrap(),
        ] {
            assert_eq!(opened.metadata().unwrap().len(), len);
        }
        proof.validate(&mut work).unwrap();
        group.call_three();
    }

    #[test]
    fn an_expired_shared_snapshot_cutoff_is_not_renewed_for_a_pid() {
        let mut group = ColdLeaderSubject::spawn(1);
        group.leave_leader();
        let mut work = CaptureWorkBudget::default();
        let called = std::cell::Cell::new(false);
        let expired = Instant::now() - Duration::from_millis(1);
        assert!(
            with_cold_snapshot_filesystem(group.pid(), &mut work, expired, |_, _| {
                called.set(true);
                Ok(())
            })
            .is_err()
        );
        assert!(
            !called.get(),
            "a spent stage cannot perform another PID read"
        );
        let deadline = cold_filesystem_deadline(&work);
        with_cold_snapshot_filesystem(group.pid(), &mut work, deadline, |filesystem, _| {
            filesystem.open_maps().map_err(|error| error.to_string())?;
            called.set(true);
            Ok(())
        })
        .unwrap();
        assert!(called.get(), "a fresh explicit stage still works");
        group.call_three();
    }

    #[test]
    #[cfg(target_pointer_width = "64")]
    fn cold_filesystem_reads_actual_sparse_table_and_target_root_object() {
        use std::os::unix::fs::FileExt;
        for workers in [1, 2] {
            let mut group = ColdLeaderSubject::spawn(workers);
            group.leave_leader();
            let pin = PidPin::open(group.pid()).unwrap();
            let mut work = CaptureWorkBudget::default();
            let proof = ViewFilesystem::open(&pin, &mut work).unwrap();
            proof.validate(&mut work).unwrap();
            let memory = proof
                .open_memory()
                .expect("the proven member serves the shared address space");
            let mut body = [0; 8 + 68 * 8];
            memory
                .read_exact_at(&mut body, group.table_address)
                .unwrap();
            assert_eq!(body[..2], [3, 2]);
            assert_ne!(u64::from_le_bytes(body[8..16].try_into().unwrap()), 0);
            assert!(body[16..].iter().all(|byte| *byte == 0));
            let object = proof
                .open_rooted_detailed(&group.program)
                .expect("the held target root opens its actual provider");
            let actual = object.metadata().unwrap();
            let expected = group.program.metadata().unwrap();
            assert_eq!(
                (actual.dev(), actual.ino()),
                (expected.dev(), expected.ino())
            );
            // The retained mapped-file proof re-checks the member's Tgid
            // through the shared parser: identify the program, or fail only
            // at the privileged map_files follow (EPERM unprivileged).
            let member_tid = proof.cold.as_ref().unwrap().members[0].tid;
            let maps = std::fs::read_to_string(format!("/proc/{member_tid}/maps")).unwrap();
            let program = group.program.to_string_lossy();
            let (start, end) = maps
                .lines()
                .find_map(|line| {
                    let mut fields = line.split_whitespace();
                    let range = fields.next()?;
                    if fields.last()? != program {
                        return None;
                    }
                    let (start, end) = range.split_once('-')?;
                    let hex = |h: &str| u64::from_str_radix(h, 16).ok();
                    Some((hex(start)?, hex(end)?))
                })
                .expect("the member maps its program");
            let mut probe_work = CaptureWorkBudget::default();
            match proof.mapped_file_metadata(start, end, &mut probe_work) {
                Ok(mapped) => assert_eq!(
                    (mapped.dev(), mapped.ino()),
                    (expected.dev(), expected.ino())
                ),
                Err(error) if error.kind() == std::io::ErrorKind::PermissionDenied => {}
                Err(error) => panic!("unexpected mapped-file failure: {error}"),
            }
            proof.validate(&mut work).unwrap();
            group.call_three();
        }
    }

    #[test]
    fn second_worker_namespace_root_and_unreadable_facts_cannot_be_skipped() {
        let mut group = ColdLeaderSubject::spawn(2);
        group.leave_leader();
        let pin = PidPin::open(group.pid()).unwrap();
        for change in 0..4 {
            let mut work = CaptureWorkBudget::default();
            let proof = ViewFilesystem::open(&pin, &mut work).unwrap();
            let cold = proof.cold.as_ref().unwrap();
            let second = cold.members[1].tid;
            let error = cold
                .validate_with(&mut work, &mut |member, work, deadline| {
                    let mut facts = filesystem_at(member, work, deadline)?;
                    if member.tid == second {
                        match change {
                            0 => facts.namespace_id.inode ^= 1,
                            1 => facts.root_id.inode ^= 1,
                            2 => facts.root_id.mount ^= 1,
                            _ => return Err("scripted second-worker metadata refusal".into()),
                        }
                    }
                    Ok(facts)
                })
                .unwrap_err();
            assert!(
                error.contains(if change == 3 {
                    "metadata refusal"
                } else {
                    "ambiguous"
                }),
                "{error}"
            );
            cold.validate(&mut work)
                .expect("a refusal leaves real healthy custody usable");
        }
        group.call_three();
    }

    #[test]
    fn changed_member_birth_cannot_reuse_original_group_authority() {
        let mut group = ColdLeaderSubject::spawn(2);
        group.leave_leader();
        let pin = PidPin::open(group.pid()).unwrap();
        let mut work = CaptureWorkBudget::default();
        let mut proof = ViewFilesystem::open(&pin, &mut work).unwrap();
        proof.cold.as_mut().unwrap().members[1].birth ^= 1;
        assert!(
            proof
                .validate(&mut work)
                .unwrap_err()
                .contains("generation")
        );
        assert_eq!(
            pin.original_exited(),
            Ok(false),
            "a live group pin does not waive a changed member"
        );
        drop(proof);
        ViewFilesystem::open(&pin, &mut work)
            .unwrap()
            .validate(&mut work)
            .unwrap();
        group.call_three();
    }

    #[test]
    fn actual_member_exit_refuses_old_proof_while_another_worker_keeps_group_alive() {
        let mut group = ColdLeaderSubject::spawn(2);
        group.leave_leader();
        let pin = PidPin::open(group.pid()).unwrap();
        let mut work = CaptureWorkBudget::default();
        let proof = ViewFilesystem::open(&pin, &mut work).unwrap();
        group.exit_one_worker();
        assert_eq!(pin.original_exited(), Ok(false));
        assert!(
            proof.validate(&mut work).is_err(),
            "pidfd unreadiness cannot waive a disappeared member"
        );
        drop(proof);
        ViewFilesystem::open(&pin, &mut work)
            .unwrap()
            .validate(&mut work)
            .unwrap();
        group.call_three();
    }
