
    /// Re-read preemption twin (finding 2): a healable stop during the
    /// mount-table re-read preempts the first missing-mount error — the
    /// stop is transient-global and must wait, while any other re-read
    /// failure keeps the first error unchanged.
    #[test]
    fn stopped_re_read_preempts_with_the_stop() {
        let file = open_regular(Path::new("/bin/sh")).unwrap();
        let observer = mapping_file_key(&file).unwrap();
        assert_ne!(
            observer.mount_id, 999999,
            "fixture assumes the fd's mount row is absent from the stale table"
        );
        let stale = "999999 1 8:1 / /other rw - ext4 /dev/other rw\n";
        let stops = [
            WORK_CEILING_REASON,
            SCAN_DEADLINE_REASON,
            SCAN_CLOCK_REASON,
            IO_CEILING_REASON,
            TABLE_WINDOW_CEILING_REASON,
            INTERFACE_WINDOW_CEILING_REASON,
        ];
        for stop in stops {
            for error in [
                stop.to_string(),
                crate::discovery::scan::mount_table_read_reason(7, stop),
            ] {
                let rereads = RefCell::new(0usize);
                let outcome = identity_of_in_mountinfo_with_reread(
                    &file,
                    stale,
                    &mut CaptureWorkBudget::default(),
                    |_| {
                        *rereads.borrow_mut() += 1;
                        Err(error.clone())
                    },
                )
                .expect_err("a stopped re-read fails");
                assert_eq!(*rereads.borrow(), 1, "the table is re-read exactly once");
                assert_eq!(
                    outcome, error,
                    "a healable [{stop}] preempts the missing-mount error"
                );
            }
        }
    }

    /// Re-read preemption at the cached-table site: a stop during the
    /// retry read surfaces as the stop (bare here — a proof step trips
    /// first), never as the missing mount the retry was chasing.
    #[test]
    fn identity_in_cached_table_stop_during_reread_preempts() {
        let view = ProcessView::open(ProcessViewId::for_test(25), std::process::id()).unwrap();
        let file = open_regular(Path::new("/bin/sh")).unwrap();
        let observer = mapping_file_key(&file).unwrap();
        assert_ne!(
            observer.mount_id, 999999,
            "fixture assumes the fd's mount row is absent from the stale table"
        );
        let stale = "999999 1 8:1 / /other rw - ext4 /dev/other rw\n";
        let first = identity_of_in_mountinfo(&file, stale, &mut CaptureWorkBudget::default());
        assert!(
            matches!(&first, Err(error) if is_missing_mount_id_error(error)),
            "premise: the first resolution misses the mount"
        );
        let mut mounts = MountTableCache::default();
        let mut budget = CaptureWorkBudget::with_work_ceiling(1);
        assert!(budget.charge(1));
        let error = identity_in_cached_table(&view, &file, first, &mut mounts, &mut budget)
            .expect_err("a stopped re-read fails");
        assert_eq!(
            error, WORK_CEILING_REASON,
            "the stop preempts the missing-mount error"
        );
    }

    /// Channel twin (finding 2): a mount-table read failure inside the
    /// retained-key lookup propagates as the error (bare here — a proof
    /// step trips first), never masked or defaulted.
    #[test]
    fn retained_object_key_cached_propagates_a_mount_table_stop() {
        let view = ProcessView::open(ProcessViewId::for_test(26), std::process::id()).unwrap();
        let file = open_regular(Path::new("/bin/sh")).unwrap();
        let mut mounts = MountTableCache::default();
        let mut budget = CaptureWorkBudget::with_work_ceiling(1);
        assert!(budget.charge(1));
        let error = retained_object_key_cached(&view, &file, &mut mounts, &mut budget)
            .expect_err("a stopped read fails");
        assert_eq!(error, WORK_CEILING_REASON, "the stop propagates bare");
    }

    #[test]
    fn other_resolution_errors_do_not_re_read_the_table() {
        let file = open_regular(Path::new("/bin/sh")).unwrap();
        let observer = mapping_file_key(&file).unwrap();
        // The mount row is present but corrupt: no re-read can heal it.
        let corrupt = format!(
            "{} 1 not-a-device / /target rw - ext4 /dev/target rw\n",
            observer.mount_id
        );
        let rereads = RefCell::new(0usize);
        let mut budget = CaptureWorkBudget::default();
        let error = identity_of_in_mountinfo_with_reread(&file, &corrupt, &mut budget, |_| {
            *rereads.borrow_mut() += 1;
            Ok(corrupt.clone())
        })
        .expect_err("an invalid mount device must still fail");
        assert_eq!(*rereads.borrow(), 0, "only a missing mount id retries");
        assert!(
            error.contains("invalid mount device"),
            "unexpected error: {error}"
        );
    }

    #[test]
    fn a_foreign_mount_id_resolves_through_the_loader_table() {
        let file = open_regular(Path::new("/bin/sh")).unwrap();
        let observer = mapping_file_key(&file).unwrap();
        // A retained table that names every mount except this fd's own:
        // the shape a private mount namespace leaves behind.
        let stale = "999999 1 8:1 / /other rw - ext4 /dev/other rw\n";
        let (found, table) = identity_with_loader_fallback(
            &file,
            Some(stale),
            Some(LoaderPid::for_self_for_test().expect("pin the live test process")),
            &mut CaptureWorkBudget::default(),
        )
        .expect("the loader table must heal the foreign mount id");
        assert_eq!(found.mount_id, observer.mount_id);
        assert_eq!(
            (found.device_major, found.device_minor),
            (observer.device_major, observer.device_minor),
            "the key must resolve in the loader table, not the stale one"
        );
        assert_eq!(found.inode, observer.inode, "inode still comes from fstat");
        // The file's place below an overlay is looked up in this table.
        let table = table.expect("the table that names the mount");
        let mount = format!("{} ", observer.mount_id);
        assert!(table.lines().any(|row| row.starts_with(&mount)), "{table}");
    }

    /// A different live process that sees the same mount must not
    /// satisfy the loader fallback: the lookup is bound to the loading
    /// process's incarnation, not to any pid whose table names the
    /// mount id: accepting the substitute would misattribute the file.
    #[test]
    fn a_substituted_loader_sharing_the_mount_must_not_resolve() {
        struct LiveChild(std::process::Child);
        impl Drop for LiveChild {
            fn drop(&mut self) {
                let _ = self.0.kill();
                let _ = self.0.wait();
            }
        }
        let file = open_regular(Path::new("/bin/sh")).unwrap();
        let observer = mapping_file_key(&file).unwrap();
        // A retained table that names every mount except this fd's own:
        // the shape a private mount namespace leaves behind.
        let stale = "999999 1 8:1 / /other rw - ext4 /dev/other rw\n";
        // A substitute: another live process in the shared mount
        // namespace, never the loader — its table names the same mount.
        // The pin claims the substitute's pid with a different
        // incarnation's start time: exactly what a PID reuse leaves
        // behind, without waiting for the kernel to recycle the number.
        let substitute = LiveChild(
            std::process::Command::new("sleep")
                .arg("30")
                .stdin(std::process::Stdio::null())
                .stdout(std::process::Stdio::null())
                .stderr(std::process::Stdio::null())
                .spawn()
                .expect("spawn a substitute process sharing the mount namespace"),
        );
        let pid = substitute.0.id();
        let pin = LoaderPid::for_test(
            pid,
            crate::process::process_start_time(pid)
                .expect("read the substitute start time")
                .wrapping_add(1),
            crate::process::mount_namespace_id(pid).expect("read the substitute mount namespace"),
        );
        let error = identity_with_loader_fallback(
            &file,
            Some(stale),
            Some(pin),
            &mut CaptureWorkBudget::default(),
        )
        .expect_err("a substituted loader must not resolve the foreign mount id");
        assert_eq!(
            error,
            format!(
                "mapping identity unavailable: fd mount {} is missing from the mount table",
                observer.mount_id
            ),
            "a refused substitution keeps the first error text byte-for-byte"
        );
    }

    /// A loader that exited after the drain pinned it refuses the
    /// lookup: the pin's incarnation is gone, so its table — even if
    /// the pid number already named another process — is never read.
    #[test]
    fn an_exited_loader_pin_refuses_the_lookup() {
        let file = open_regular(Path::new("/bin/sh")).unwrap();
        let observer = mapping_file_key(&file).unwrap();
        let stale = "999999 1 8:1 / /other rw - ext4 /dev/other rw\n";
        let mut child = std::process::Command::new("sleep")
            .arg("30")
            .stdin(std::process::Stdio::null())
            .stdout(std::process::Stdio::null())
            .stderr(std::process::Stdio::null())
            .spawn()
            .expect("spawn a short-lived loader");
        let pid = child.id();
        let pin = LoaderPid::for_test(
            pid,
            crate::process::process_start_time(pid).expect("read the loader start time"),
            crate::process::mount_namespace_id(pid).expect("read the loader mount namespace"),
        );
        child.kill().expect("stop the loader before the lookup");
        child.wait().expect("reap the loader before the lookup");
        let error = identity_with_loader_fallback(
            &file,
            Some(stale),
            Some(pin),
            &mut CaptureWorkBudget::default(),
        )
        .expect_err("an exited loader must not resolve the foreign mount id");
        assert_eq!(
            error,
            format!(
                "mapping identity unavailable: fd mount {} is missing from the mount table",
                observer.mount_id
            ),
            "a refused exit keeps the first error text byte-for-byte"
        );
    }

    /// The pin refusal names its trigger without naming the pid: exit
    /// or reuse, and namespace departure, refuse with distinct finite
    /// reasons (the fallback caller still keeps the first error text).
    #[test]
    fn loader_pin_mismatch_names_the_refusal_trigger() {
        let file = open_regular(Path::new("/bin/sh")).unwrap();
        let mut budget = CaptureWorkBudget::default();
        assert_eq!(
            identity_of_in_loader_table(&file, &LoaderPid::dead_for_test(u32::MAX), &mut budget,)
                .unwrap_err(),
            "loader process exited or its pid was reused; mount lookup refused",
        );
        let live = LoaderPid::for_self_for_test().expect("pin the live test process");
        let namespace = live.mount_namespace_for_test();
        let moved_pin = LoaderPid::for_test(
            live.pid(),
            live.start_time_for_test(),
            MountNamespaceId {
                device: namespace.device ^ 1,
                inode: namespace.inode,
            },
        );
        assert_eq!(
            identity_of_in_loader_table(&file, &moved_pin, &mut budget,).unwrap_err(),
            "loader process left its mount namespace; mount lookup refused",
        );
    }

    /// The pin brackets the lookup on both sides: a loader that was
    /// alive at the pre-check but is gone after the table read still
    /// refuses — its row is never trusted. The injected verifier runs
    /// exactly twice, before the open and after the resolution.
    #[test]
    fn loader_pin_brackets_the_lookup_before_and_after() {
        let file = open_regular(Path::new("/bin/sh")).unwrap();
        let pin = LoaderPid::for_self_for_test().expect("pin the live test process");
        let mut budget = CaptureWorkBudget::default();
        let mut calls = 0;
        let error = identity_of_in_loader_table_with_verifier(&file, &pin, &mut budget, |_| {
            calls += 1;
            if calls == 1 {
                Ok(())
            } else {
                Err("injected post-lookup exit".to_string())
            }
        })
        .expect_err("a loader lost mid-lookup must not resolve");
        assert_eq!(error, "injected post-lookup exit");
        assert_eq!(calls, 2, "the pin is proved before and after the lookup");
    }

    /// A mount table with `decoys` non-matching rows and the fd's match
    /// as the final row: decoy ids sit far above any real mount id, and
    /// the builder refuses to emit a decoy that collides with the match.
    fn mount_table_with_match_last(mount_id: &str, decoys: usize) -> String {
        let mut table = String::new();
        for index in 0..decoys {
            let id = 1_000_000u64 + index as u64;
            assert_ne!(
                id.to_string(),
                mount_id,
                "decoys must not match the fd mount"
            );
            table.push_str(&format!(
                "{id} 1 8:1 / /decoy{index} rw - ext4 /dev/decoy rw\n"
            ));
        }
        table.push_str(&format!(
            "{mount_id} 1 9:9 / /target rw - ext4 /dev/target rw\n"
        ));
        table
    }

    /// The exact-id scan strides like the table read: 131 rows take
    /// three credits (64/64/3) with one stop poll between each pair of
    /// strides, and the match on the last row still resolves.
    #[test]
    fn exact_mount_scan_strides_64_rows_per_credit() {
        let file = open_regular(Path::new("/bin/sh")).unwrap();
        let mount_id = fd_mount_id(&file).unwrap();
        let table = mount_table_with_match_last(&mount_id, 130);
        let mut budget = CaptureWorkBudget::default();
        let mut polls = 0;
        let key = mapping_file_key_in_mountinfo_metered_with(&file, &table, &mut budget, |_| {
            polls += 1;
            None
        })
        .expect("the match on the last row must resolve");
        assert_eq!((key.device_major, key.device_minor), (9, 9));
        assert_eq!(polls, 2, "one stop poll between each pair of strides");
        assert_eq!(
            budget.work_units_count(),
            1 + 64 + 64 + 3 + 1,
            "fdinfo row, three strides, delegate re-read: {}",
            budget.work_units_count()
        );
    }

    /// A stop landing between two scan strides refuses with only the
    /// finished strides charged: tripping on the first inter-stride
    /// poll charges the fdinfo row plus the first 64-row stride, and
    /// the match later in the table is never reached.
    #[test]
    fn exact_mount_scan_stop_between_strides_refuses() {
        let file = open_regular(Path::new("/bin/sh")).unwrap();
        let mount_id = fd_mount_id(&file).unwrap();
        let table = mount_table_with_match_last(&mount_id, 130);
        let mut budget = CaptureWorkBudget::default();
        let mut polls = 0;
        let error = mapping_file_key_in_mountinfo_metered_with(&file, &table, &mut budget, |_| {
            polls += 1;
            (polls == 1).then_some(crate::discovery::scan::SCAN_DEADLINE_REASON)
        })
        .unwrap_err();
        assert_eq!(error, crate::discovery::scan::SCAN_DEADLINE_REASON);
        assert_eq!(
            budget.work_units_count(),
            1 + 64,
            "fdinfo row plus the first 64-row stride: {}",
            budget.work_units_count()
        );
    }

    /// 64 rows resolve in a single credit with no inter-stride poll;
    /// the 65th row opens a second credit with one poll between.
    #[test]
    fn exact_mount_scan_strides_on_the_64_row_boundary() {
        let file = open_regular(Path::new("/bin/sh")).unwrap();
        let mount_id = fd_mount_id(&file).unwrap();
        for (decoys, polls_want, units_want) in [(63, 0, 1 + 64 + 1), (64, 1, 1 + 64 + 1 + 1)] {
            let table = mount_table_with_match_last(&mount_id, decoys);
            let mut budget = CaptureWorkBudget::default();
            let mut polls = 0;
            mapping_file_key_in_mountinfo_metered_with(&file, &table, &mut budget, |_| {
                polls += 1;
                None
            })
            .expect("the boundary match must resolve");
            assert_eq!(polls, polls_want, "decoys: {decoys}");
            assert_eq!(budget.work_units_count(), units_want, "decoys: {decoys}");
        }
    }

    /// A budget exhausted mid-scan refuses the resolution: with only
    /// 70 units left, the fdinfo row and the first stride fit, and the
    /// second stride names the work ceiling.
    #[test]
    fn exact_mount_scan_budget_exhaustion_refuses() {
        let file = open_regular(Path::new("/bin/sh")).unwrap();
        let mount_id = fd_mount_id(&file).unwrap();
        let table = mount_table_with_match_last(&mount_id, 130);
        let mut budget = CaptureWorkBudget::default();
        assert!(budget.charge(budget.work_ceiling() - 70));
        let error =
            mapping_file_key_in_mountinfo_metered_with(&file, &table, &mut budget, |_| None)
                .unwrap_err();
        assert_eq!(error, crate::discovery::scan::WORK_CEILING_REASON);
    }

    /// A match on the first row stops after the first stride: no later
    /// stride is read, charged, or stop-polled, however long the table.
    #[test]
    fn exact_mount_scan_stops_at_the_first_match() {
        let file = open_regular(Path::new("/bin/sh")).unwrap();
        let mount_id = fd_mount_id(&file).unwrap();
        let mut table = format!("{mount_id} 1 9:9 / /target rw - ext4 /dev/target rw\n");
        for index in 0..130 {
            table.push_str(&format!(
                "{} 1 8:1 / /decoy{index} rw - ext4 /dev/decoy rw\n",
                1_000_000u64 + index
            ));
        }
        let mut budget = CaptureWorkBudget::default();
        let mut polls = 0;
        let key = mapping_file_key_in_mountinfo_metered_with(&file, &table, &mut budget, |_| {
            polls += 1;
            None
        })
        .expect("the first-row match must resolve");
        assert_eq!((key.device_major, key.device_minor), (9, 9));
        assert_eq!(polls, 0, "no second stride, no inter-stride poll");
        assert_eq!(
            budget.work_units_count(),
            1 + 64 + 1,
            "fdinfo row, one stride, delegate re-read: {}",
            budget.work_units_count()
        );
    }

    /// INV-2 visit bound: an exhausted allowance refuses before visiting
    /// any row or reading fdinfo. Zero remaining units must visit zero
    /// rows and issue zero fdinfo reads.
    #[test]
    fn exact_mount_scan_zero_allowance_visits_nothing() {
        reset_exact_scan_counters_for_test();
        let file = open_regular(Path::new("/bin/sh")).unwrap();
        let mount_id = fd_mount_id(&file).unwrap();
        let table = mount_table_with_match_last(&mount_id, 130);
        let mut budget = CaptureWorkBudget::default();
        assert!(budget.charge(budget.work_ceiling()));
        let error =
            mapping_file_key_in_mountinfo_metered_with(&file, &table, &mut budget, |_| None)
                .unwrap_err();
        assert_eq!(error, crate::discovery::scan::WORK_CEILING_REASON);
        assert_eq!(
            exact_rows_visited_for_test(),
            0,
            "no row visited without allowance: {}",
            exact_rows_visited_for_test()
        );
        assert_eq!(
            metered_fdinfo_calls_for_test(),
            0,
            "no fdinfo read without allowance: {}",
            metered_fdinfo_calls_for_test()
        );
    }

    /// INV-2 seam bound: the exact-id scan itself refuses before
    /// visiting any row when the allowance is exactly exhausted (no
    /// sticky stop yet). Driving the seam directly with zero remaining
    /// units must visit zero rows.
    #[test]
    fn exact_mount_scan_seam_refuses_before_visiting_any_row() {
        reset_exact_scan_counters_for_test();
        let file = open_regular(Path::new("/bin/sh")).unwrap();
        let mount_id = fd_mount_id(&file).unwrap();
        let table = mount_table_with_match_last(&mount_id, 130);
        let mut budget = CaptureWorkBudget::default();
        assert!(budget.charge(budget.work_ceiling()));
        assert!(budget.stopped_reason().is_none());
        let error =
            scan_mount_table_for_row_with(&table, &mount_id, &mut budget, |_| None).unwrap_err();
        assert_eq!(error, crate::discovery::scan::WORK_CEILING_REASON);
        assert_eq!(
            exact_rows_visited_for_test(),
            0,
            "no row visited without allowance: {}",
            exact_rows_visited_for_test()
        );
    }

    /// INV-2 twins: 64 rows visit 64 with no inter-stride poll; the 65th
    /// row visits 65 with one poll between. Visit counts equal charged
    /// rows exactly.
    #[test]
    fn exact_mount_scan_64_65_row_twins_visit_rows_per_credit() {
        let file = open_regular(Path::new("/bin/sh")).unwrap();
        let mount_id = fd_mount_id(&file).unwrap();
        for (decoys, polls_want, units_want, rows_want) in
            [(63, 0, 1 + 64 + 1, 64), (64, 1, 1 + 64 + 1 + 1, 65)]
        {
            reset_exact_scan_counters_for_test();
            let table = mount_table_with_match_last(&mount_id, decoys);
            let mut budget = CaptureWorkBudget::default();
            let mut polls = 0;
            mapping_file_key_in_mountinfo_metered_with(&file, &table, &mut budget, |_| {
                polls += 1;
                None
            })
            .expect("the twin match must resolve");
            assert_eq!(polls, polls_want, "decoys: {decoys}");
            assert_eq!(budget.work_units_count(), units_want, "decoys: {decoys}");
            assert_eq!(exact_rows_visited_for_test(), rows_want, "decoys: {decoys}");
            assert_eq!(
                metered_fdinfo_calls_for_test(),
                1,
                "one fdinfo read per resolution: decoys {decoys}"
            );
        }
    }

    /// INV-2 stop bound: tripping on the first inter-stride poll visits
    /// only the finished stride. 131 rows stopping at poll 1 visit 64
    /// rows, charge fdinfo plus 64, and never reach the later match.
    #[test]
    fn exact_mount_scan_stop_between_strides_visits_only_finished_stride() {
        reset_exact_scan_counters_for_test();
        let file = open_regular(Path::new("/bin/sh")).unwrap();
        let mount_id = fd_mount_id(&file).unwrap();
        let table = mount_table_with_match_last(&mount_id, 130);
        let mut budget = CaptureWorkBudget::default();
        let mut polls = 0;
        let error = mapping_file_key_in_mountinfo_metered_with(&file, &table, &mut budget, |_| {
            polls += 1;
            (polls == 1).then_some(crate::discovery::scan::SCAN_DEADLINE_REASON)
        })
        .unwrap_err();
        assert_eq!(error, crate::discovery::scan::SCAN_DEADLINE_REASON);
        assert_eq!(
            budget.work_units_count(),
            1 + 64,
            "fdinfo row plus the first 64-row stride: {}",
            budget.work_units_count()
        );
        assert_eq!(
            exact_rows_visited_for_test(),
            64,
            "only the finished stride is visited: {}",
            exact_rows_visited_for_test()
        );
    }

    /// INV-2 lookahead bound: an exhausted allowance refuses before
    /// scanning any row byte, not just before counting the visit. A
    /// 100 KiB first row with zero remaining units must scan zero
    /// bytes and zero terminators — the iterator lookahead that finds
    /// the row end is itself scan work.
    #[test]
    fn exact_mount_scan_zero_allowance_scans_no_row_bytes() {
        reset_exact_scan_counters_for_test();
        let file = open_regular(Path::new("/bin/sh")).unwrap();
        let mount_id = fd_mount_id(&file).unwrap();
        let long_row = format!(
            "9000001 1 8:1 / /{} rw - ext4 /dev/decoy rw\n",
            "x".repeat(100_000)
        );
        let table = format!("{long_row}{}", mount_table_with_match_last(&mount_id, 2));
        let mut budget = CaptureWorkBudget::default();
        assert!(budget.charge(budget.work_ceiling()));
        assert!(budget.stopped_reason().is_none());
        let error =
            scan_mount_table_for_row_with(&table, &mount_id, &mut budget, |_| None).unwrap_err();
        assert_eq!(error, crate::discovery::scan::WORK_CEILING_REASON);
        assert_eq!(
            exact_rows_visited_for_test(),
            0,
            "no row visited without allowance: {}",
            exact_rows_visited_for_test()
        );
        assert_eq!(
            exact_bytes_scanned_for_test(),
            0,
            "no row byte scanned without allowance: {}",
            exact_bytes_scanned_for_test()
        );
        assert_eq!(
            exact_newlines_scanned_for_test(),
            0,
            "no terminator scanned without allowance: {}",
            exact_newlines_scanned_for_test()
        );
    }

    /// The scan seam counts every examined byte and terminator: two
    /// decoys plus the last-row match pin exact literals for rows,
    /// bytes, newlines, and charged units.
    #[test]
    fn exact_mount_scan_counts_scanned_bytes_and_terminators() {
        reset_exact_scan_counters_for_test();
        let file = open_regular(Path::new("/bin/sh")).unwrap();
        let mount_id = fd_mount_id(&file).unwrap();
        let table = mount_table_with_match_last(&mount_id, 2);
        let mut budget = CaptureWorkBudget::default();
        let row = scan_mount_table_for_row_with(&table, &mount_id, &mut budget, |_| None)
            .expect("the last-row match must resolve")
            .expect("the match row is found");
        assert_eq!(
            row,
            format!("{mount_id} 1 9:9 / /target rw - ext4 /dev/target rw")
        );
        assert_eq!(
            exact_rows_visited_for_test(),
            3,
            "two decoys plus the match: {}",
            exact_rows_visited_for_test()
        );
        assert_eq!(
            exact_bytes_scanned_for_test(),
            table.len() as u64,
            "every table byte examined once: {}",
            exact_bytes_scanned_for_test()
        );
        assert_eq!(
            exact_newlines_scanned_for_test(),
            3,
            "every row terminator examined: {}",
            exact_newlines_scanned_for_test()
        );
        assert_eq!(budget.work_units_count(), 3);
    }

    /// Row shapes match `str::lines`: a CRLF terminator is consumed
    /// and stripped, so the returned match carries no carriage return
    /// and every consumed byte is counted exactly once.
    #[test]
    fn exact_mount_scan_strips_a_crlf_terminator() {
        reset_exact_scan_counters_for_test();
        let file = open_regular(Path::new("/bin/sh")).unwrap();
        let mount_id = fd_mount_id(&file).unwrap();
        assert_ne!("9000001", mount_id, "decoys must not match the fd mount");
        let table = format!(
            "9000001 1 8:1 / /decoy rw - ext4 /dev/decoy rw\r\n{mount_id} 1 9:9 / /target rw - ext4 /dev/target rw\r\n"
        );
        let mut budget = CaptureWorkBudget::default();
        let row = scan_mount_table_for_row_with(&table, &mount_id, &mut budget, |_| None)
            .expect("the CRLF match must resolve")
            .expect("the match row is found");
        assert_eq!(
            row,
            format!("{mount_id} 1 9:9 / /target rw - ext4 /dev/target rw")
        );
        assert_eq!(exact_rows_visited_for_test(), 2);
        assert_eq!(exact_bytes_scanned_for_test(), table.len() as u64);
        assert_eq!(exact_newlines_scanned_for_test(), 2);
        assert_eq!(budget.work_units_count(), 2);
    }

    /// A final partial row without a terminator still resolves, and an
    /// empty table resolves nothing with no scan at all.
    #[test]
    fn exact_mount_scan_resolves_an_unterminated_final_row() {
        reset_exact_scan_counters_for_test();
        let file = open_regular(Path::new("/bin/sh")).unwrap();
        let mount_id = fd_mount_id(&file).unwrap();
        assert_ne!("9000001", mount_id, "decoys must not match the fd mount");
        let table = format!(
            "9000001 1 8:1 / /decoy rw - ext4 /dev/decoy rw\n{mount_id} 1 9:9 / /target rw - ext4 /dev/target rw"
        );
        let mut budget = CaptureWorkBudget::default();
        let row = scan_mount_table_for_row_with(&table, &mount_id, &mut budget, |_| None)
            .expect("the unterminated match must resolve")
            .expect("the match row is found");
        assert_eq!(
            row,
            format!("{mount_id} 1 9:9 / /target rw - ext4 /dev/target rw")
        );
        assert_eq!(exact_rows_visited_for_test(), 2);
        assert_eq!(exact_bytes_scanned_for_test(), table.len() as u64);
        assert_eq!(exact_newlines_scanned_for_test(), 1);
        assert_eq!(budget.work_units_count(), 2);

        reset_exact_scan_counters_for_test();
        let mut budget = CaptureWorkBudget::default();
        assert_eq!(
            scan_mount_table_for_row_with("", &mount_id, &mut budget, |_| None).unwrap(),
            None
        );
        assert_eq!(exact_rows_visited_for_test(), 0);
        assert_eq!(exact_bytes_scanned_for_test(), 0);
        assert_eq!(exact_newlines_scanned_for_test(), 0);
        assert_eq!(budget.work_units_count(), 0);
    }

    /// INV-2 byte bound: one row credit must not cover a 100 KiB first
    /// row. A single matching row of 100 KiB with one unit left refuses
    /// after its first 8 KiB byte stride instead of scanning the whole
    /// row for one credit.
    #[test]
    fn exact_mount_scan_one_credit_refuses_a_100kib_first_row() {
        reset_exact_scan_counters_for_test();
        let file = open_regular(Path::new("/bin/sh")).unwrap();
        let mount_id = fd_mount_id(&file).unwrap();
        let table = format!(
            "{mount_id} 1 9:9 / /{} rw - ext4 /dev/target rw\n",
            "x".repeat(100_000)
        );
        assert!(
            table.len() > 100_000,
            "the first row must exceed one byte stride by far: {}",
            table.len()
        );
        let mut budget = CaptureWorkBudget::default();
        assert!(budget.charge(budget.work_ceiling() - 1));
        let error =
            scan_mount_table_for_row_with(&table, &mount_id, &mut budget, |_| None).unwrap_err();
        assert_eq!(error, crate::discovery::scan::WORK_CEILING_REASON);
        assert_eq!(
            exact_rows_visited_for_test(),
            1,
            "the row credit is spent before its byte stride refuses: {}",
            exact_rows_visited_for_test()
        );
        assert_eq!(
            exact_bytes_scanned_for_test(),
            8 * 1024,
            "only the first byte stride is scanned on one credit: {}",
            exact_bytes_scanned_for_test()
        );
        assert_eq!(
            exact_newlines_scanned_for_test(),
            0,
            "the terminator past the stride is never reached: {}",
            exact_newlines_scanned_for_test()
        );
    }

    /// INV-2 stop bound inside a row: a stop landing during a long
    /// first row refuses instead of scanning the whole row between
    /// inter-stride polls. Tripping on the first poll must refuse a
    /// 100 KiB first-row match after at most one byte stride.
    #[test]
    fn exact_mount_scan_stop_during_long_first_row_refuses() {
        reset_exact_scan_counters_for_test();
        let file = open_regular(Path::new("/bin/sh")).unwrap();
        let mount_id = fd_mount_id(&file).unwrap();
        let table = format!(
            "{mount_id} 1 9:9 / /{} rw - ext4 /dev/target rw\n",
            "x".repeat(100_000)
        );
        let mut budget = CaptureWorkBudget::default();
        let mut polls = 0;
        let error = scan_mount_table_for_row_with(&table, &mount_id, &mut budget, |_| {
            polls += 1;
            (polls == 1).then_some(crate::discovery::scan::SCAN_DEADLINE_REASON)
        })
        .unwrap_err();
        assert_eq!(error, crate::discovery::scan::SCAN_DEADLINE_REASON);
        assert_eq!(polls, 1, "the byte stride polls the stop: {polls}");
        assert_eq!(
            exact_bytes_scanned_for_test(),
            8 * 1024,
            "only the first byte stride is scanned before the stop: {}",
            exact_bytes_scanned_for_test()
        );
        assert_eq!(
            exact_newlines_scanned_for_test(),
            0,
            "the terminator past the stop is never reached: {}",
            exact_newlines_scanned_for_test()
        );
    }

    /// INV-2 byte-stride twins: a row totalling exactly 8 KiB scanned
    /// bytes charges its row credit only, while one byte more charges
    /// an additional byte credit with one stop poll. Sizes and totals
    /// are literals.
    #[test]
    fn exact_mount_scan_8kib_twins_charge_byte_strides() {
        let file = open_regular(Path::new("/bin/sh")).unwrap();
        let mount_id = fd_mount_id(&file).unwrap();
        let prefix = format!("{mount_id} 1 9:9 / /");
        let suffix = " rw - ext4 /dev/target rw\n";
        for (total_want, units_want, polls_want) in [(8 * 1024, 1, 0), (8 * 1024 + 1, 2, 1)] {
            reset_exact_scan_counters_for_test();
            let fill = total_want - prefix.len() - suffix.len();
            let table = format!("{prefix}{}{suffix}", "x".repeat(fill));
            assert_eq!(table.len(), total_want, "total: {total_want}");
            let mut budget = CaptureWorkBudget::default();
            let mut polls = 0;
            let row = scan_mount_table_for_row_with(&table, &mount_id, &mut budget, |_| {
                polls += 1;
                None
            })
            .expect("the twin match must resolve")
            .expect("the twin row is found");
            assert_eq!(row, table.trim_end_matches('\n'), "total: {total_want}");
            assert_eq!(budget.work_units_count(), units_want, "total: {total_want}");
            assert_eq!(polls, polls_want, "total: {total_want}");
            assert_eq!(
                exact_bytes_scanned_for_test(),
                total_want as u64,
                "total: {total_want}"
            );
            assert_eq!(exact_newlines_scanned_for_test(), 1, "total: {total_want}");
        }
    }

    /// The shared parser receives a bounded row: a 100 KiB match still
    /// resolves to its device, but the delegate input is truncated to
    /// one byte stride so its whole-row re-read stays within its one
    /// credit.
    #[test]
    fn exact_mount_scan_delegate_receives_a_bounded_row() {
        reset_exact_scan_counters_for_test();
        let file = open_regular(Path::new("/bin/sh")).unwrap();
        let mount_id = fd_mount_id(&file).unwrap();
        let table = format!(
            "{mount_id} 1 9:9 / /{} rw - ext4 /dev/target rw\n",
            "x".repeat(100_000)
        );
        let mut budget = CaptureWorkBudget::default();
        let key = mapping_file_key_in_mountinfo_metered_with(&file, &table, &mut budget, |_| None)
            .expect("the long match must resolve with ample budget");
        assert_eq!((key.device_major, key.device_minor), (9, 9));
        assert!(
            delegate_row_len_for_test() <= 8 * 1024,
            "the delegate input stays within one byte stride: {}",
            delegate_row_len_for_test()
        );
    }

    /// Healthy parity: the metered resolver agrees with the shared
    /// parser on an ordinary short-row table.
    #[test]
    fn exact_mount_scan_metered_matches_unmetered_on_healthy_table() {
        let file = open_regular(Path::new("/bin/sh")).unwrap();
        let mount_id = fd_mount_id(&file).unwrap();
        let table = mount_table_with_match_last(&mount_id, 5);
        let mut budget = CaptureWorkBudget::default();
        let metered =
            mapping_file_key_in_mountinfo_metered_with(&file, &table, &mut budget, |_| None)
                .expect("the metered healthy table must resolve");
        let unmetered = mapping_file_key_in_mountinfo(&file, &table)
            .expect("the shared healthy table must resolve");
        assert_eq!(metered, unmetered);
    }

    /// Exhaustion through the threaded resolution path (not just the
    /// scan seam): the production caller charges its own budget, so a
    /// spent allowance refuses with the prefixed ceiling reason.
    #[test]
    fn threaded_mount_resolution_budget_exhaustion_refuses() {
        let file = open_regular(Path::new("/bin/sh")).unwrap();
        let mount_id = fd_mount_id(&file).unwrap();
        let table = mount_table_with_match_last(&mount_id, 130);
        let mut budget = CaptureWorkBudget::default();
        assert!(budget.charge(budget.work_ceiling() - 70));
        let error = identity_of_in_mountinfo(&file, &table, &mut budget).unwrap_err();
        assert_eq!(
            error,
            format!(
                "mapping identity unavailable: {}",
                crate::discovery::scan::WORK_CEILING_REASON
            )
        );
    }

    #[test]
    fn a_gone_loader_keeps_the_observer_error() {
        let file = open_regular(Path::new("/bin/sh")).unwrap();
        let observer = mapping_file_key(&file).unwrap();
        let stale = "999999 1 8:1 / /other rw - ext4 /dev/other rw\n";
        let error = identity_with_loader_fallback(
            &file,
            Some(stale),
            Some(LoaderPid::dead_for_test(u32::MAX)),
            &mut CaptureWorkBudget::default(),
        )
        .expect_err("a loader that is already gone must still fail");
        assert_eq!(
            error,
            format!(
                "mapping identity unavailable: fd mount {} is missing from the mount table",
                observer.mount_id
            ),
            "a failed fallback keeps the first error text byte-for-byte"
        );
    }

    #[test]
    fn a_foreign_mount_id_without_a_loader_keeps_the_observer_error() {
        let file = open_regular(Path::new("/bin/sh")).unwrap();
        let observer = mapping_file_key(&file).unwrap();
        let stale = "999999 1 8:1 / /other rw - ext4 /dev/other rw\n";
        let error = identity_with_loader_fallback(
            &file,
            Some(stale),
            None,
            &mut CaptureWorkBudget::default(),
        )
        .expect_err("no loader pid means no fallback");
        assert_eq!(
            error,
            format!(
                "mapping identity unavailable: fd mount {} is missing from the mount table",
                observer.mount_id
            ),
            "operator pins keep today's error text byte-for-byte"
        );
    }
