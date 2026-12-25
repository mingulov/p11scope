    /// A loader pin verifies its live incarnation and refuses every
    /// other shape: a changed start time (exit or PID reuse, however
    /// the pid was reallocated), a changed mount namespace, and an
    /// unallocated pid. Each trigger refuses even though the pid
    /// itself may still name a live process.
    #[test]
    fn loader_pid_pin_verifies_the_live_self_and_rejects_a_changed_incarnation() {
        let live = LoaderPid::for_self_for_test().expect("pin the live test process");
        assert_eq!(live.verify(), Ok(()));
        let reused = LoaderPid::for_test(
            live.pid(),
            live.start_time_for_test().wrapping_add(1),
            live.mount_namespace_for_test(),
        );
        assert_eq!(reused.verify(), Err(LoaderPidMismatch::ExitedOrReused));
        let moved_namespace = {
            let namespace = live.mount_namespace_for_test();
            LoaderPid::for_test(
                live.pid(),
                live.start_time_for_test(),
                MountNamespaceId {
                    device: namespace.device ^ 1,
                    inode: namespace.inode,
                },
            )
        };
        assert_eq!(
            moved_namespace.verify(),
            Err(LoaderPidMismatch::NamespaceChanged)
        );
        assert_eq!(
            LoaderPid::dead_for_test(u32::MAX).verify(),
            Err(LoaderPidMismatch::ExitedOrReused)
        );
    }

    #[test]
    fn tracker_tasks_row_moves_with_admission() {
        let domain = crate::events::EventsDomain::test_standin(7);
        let id = domain.id();
        let mut tracker = Tracker::for_producer(domain, 100);
        assert_eq!(tracker.memory_tasks_row().len, 0);
        let image = |cookie: u64| p11scope_ebpf_common::ImageIdentity {
            task_cookie: cookie,
            exec_id: 1,
        };
        assert!(tracker.admit_history(id, 4242, image(1), 0).0.is_some());
        assert!(tracker.admit_history(id, 4243, image(2), 0).0.is_some());
        assert_eq!(tracker.memory_tasks_row().len, 2);
        // Re-admitting a live cookie admits no second task.
        assert!(tracker.admit_history(id, 4242, image(1), 0).0.is_some());
        assert_eq!(tracker.memory_tasks_row().len, 2);
        assert!(tracker.memory_tasks_row().bytes > 0);
    }

    #[test]
    fn mountinfo_is_read_only_after_the_fd_is_open_with_retained_rechecks() {
        let events = RefCell::new(Vec::new());
        let (opened, mountinfo) = open_then_mountinfo_checked(
            || {
                events.borrow_mut().push("check");
                Ok(())
            },
            || {
                events.borrow_mut().push("open");
                Ok(17)
            },
            || {
                events.borrow_mut().push("mountinfo");
                Ok::<String, String>("17 1 8:1 / / rw - ext4 /dev/root rw\n".into())
            },
        )
        .unwrap();

        assert_eq!(opened, 17);
        assert!(mountinfo.starts_with("17 1 8:1"));
        assert_eq!(
            *events.borrow(),
            ["check", "open", "check", "mountinfo", "check"],
            "a table read before the fd open, or without both later rechecks, can authorize the wrong mount"
        );
    }

    #[test]
    fn a_changed_mount_namespace_after_open_is_rejected_before_table_use() {
        let retained = MountNamespaceId {
            device: 1,
            inode: 11,
        };
        let changed = MountNamespaceId {
            device: 1,
            inode: 12,
        };
        let checks = Cell::new(0);
        let table_reads = Cell::new(0);
        let error = open_then_mountinfo_checked(
            || {
                let current = if checks.get() == 0 { retained } else { changed };
                checks.set(checks.get() + 1);
                ensure_same_mount_namespace(retained, current)
            },
            || Ok(()),
            || {
                table_reads.set(table_reads.get() + 1);
                Ok(String::new())
            },
        )
        .expect_err("a namespace switch after open must fail closed");

        assert!(error.contains("mount namespace changed"), "{error}");
        assert_eq!(checks.get(), 2, "the fd open needs an immediate recheck");
        assert_eq!(
            table_reads.get(),
            0,
            "a changed view must not supply a table"
        );
    }

    /// Mutation caught: deleting either generation check around a target operation
    /// would let the caller continue to its next `/proc/<pid>` action after reuse.
    #[test]
    fn a_generation_change_stops_before_the_next_target_action() {
        let checks = Cell::new(0);
        let actions = Cell::new(0);
        let first = run_while_same_with(
            || {
                checks.set(checks.get() + 1);
                checks.get() == 1
            },
            || actions.set(actions.get() + 1),
        );
        let mut later_action = false;
        if first.is_ok() {
            later_action = true;
        }

        assert!(
            first.is_err(),
            "a change during the action must fail closed"
        );
        assert_eq!(checks.get(), 2, "the action needs pre/post checks");
        assert_eq!(actions.get(), 1, "only the guarded action may have run");
        assert!(
            !later_action,
            "no later target action may follow the mismatch"
        );
    }

    #[test]
    fn nofile_raise_is_monotonic_and_reports_a_usable_budget() {
        fn soft_limit() -> libc::rlim_t {
            let mut limit = libc::rlimit {
                rlim_cur: 0,
                rlim_max: 0,
            };
            // SAFETY: same valid-pointer pattern as raise_nofile.
            assert_eq!(
                unsafe { libc::getrlimit(libc::RLIMIT_NOFILE, &mut limit) },
                0
            );
            limit.rlim_cur
        }
        let before = soft_limit();
        let budget = raise_nofile().expect("raise reports a budget");
        assert!(
            soft_limit() >= before,
            "raise must never shrink the soft limit"
        );
        assert!(
            budget >= 64,
            "budget must cover the descriptors a run keeps free: {budget}"
        );
    }

    #[test]
    fn process_view_records_its_monotonic_admission_boundary() {
        let before = crate::attach::monotonic_ns().unwrap();
        let view = ProcessView::open(ProcessViewId::for_test(7), std::process::id()).unwrap();
        let after = crate::attach::monotonic_ns().unwrap();

        assert!((before..=after).contains(&view.admitted_ns()));
    }

    #[test]
    fn lifecycle_event_must_follow_this_exact_view_admission() {
        let view = ProcessView::open(ProcessViewId::for_test(8), std::process::id()).unwrap();

        assert!(!view.matches_lifecycle_event(view.pid(), view.admitted_ns().saturating_sub(1),));
        assert!(!view.matches_lifecycle_event(view.pid().wrapping_add(1), u64::MAX));
        assert!(view.matches_lifecycle_event(view.pid(), view.admitted_ns()));
    }

    #[test]
    fn admission_clock_is_read_only_after_identity_validation() {
        let order = Cell::new(0);
        let (retained, admitted_ns) = validated_with_admission_time(
            || {
                order.set(1);
                Ok("new generation")
            },
            || {
                assert_eq!(order.get(), 1);
                Some(2)
            },
        )
        .unwrap();

        assert_eq!(retained, "new generation");
        assert_eq!(admitted_ns, 2);
        assert!(1 < admitted_ns, "an older generation event is excluded");
    }
