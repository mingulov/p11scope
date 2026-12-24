
    /// Terminal-stop twin at the parked slot (finding 5): a collection
    /// stop discards with its reason — it never parks the fd and bytes
    /// across a stop the capture will not heal.
    #[test]
    fn collection_stops_discard_the_mount_table_without_parking() {
        let pool = crate::semantics_edge::resources::SemanticResourcePool::default();
        let grant = pool.reserver();
        let parking = Some(&grant);
        let table = compact_mount_table();
        let pid = 4242;
        let mut budget = CaptureWorkBudget::new(crate::discovery::scan::ScanLimits {
            per_object_bytes: u64::MAX,
            total_bytes: u64::MAX,
        });
        budget
            .pass_owner()
            .set_scan_stop(crate::discovery::scan::COLLECTION_STOP_REASON);
        let slot = std::sync::Mutex::new(None);
        let before = pool.snapshot();
        let error = read_view_mountinfo_resumable(
            pid,
            &slot,
            parking,
            |_| false,
            &mut budget,
            || std::fs::File::open(table.path()),
        )
        .expect_err("a collection stop refuses");
        assert_eq!(
            error,
            crate::discovery::scan::mount_table_read_reason(
                pid,
                crate::discovery::scan::COLLECTION_STOP_REASON
            ),
            "the refusal names the stop"
        );
        assert!(
            slot.lock().unwrap().is_none(),
            "a terminal stop never parks its fd"
        );
        let after = pool.snapshot();
        assert_eq!(
            (after.charged_bytes, after.refused),
            (before.charged_bytes, before.refused),
            "a terminal stop leases no bytes and counts no refusal"
        );
    }

    /// Accessor twin (finding 3): the grant and slot predicates track the
    /// view exactly — granted-but-empty, parked, and resumed states.
    #[test]
    fn parked_mount_table_predicates_track_grant_and_slot() {
        let view = parking_view();
        assert!(
            view.mount_table_parking_granted(),
            "a granted view reports its grant"
        );
        assert!(
            !view.has_parked_mount_table(),
            "nothing parked before the first read"
        );
        let witness = MountChangeWitness::new();
        let expected = std::fs::read_to_string("/proc/self/mountinfo").unwrap();
        assert!(
            expected.len() as u64 > 2 * (MOUNT_LEG + 1),
            "non-vacuous: the host table spans several legs"
        );
        mount_pass(&view, MOUNT_LEG, |_| false).expect_err("pass 1 parks at the leg");
        assert!(
            view.has_parked_mount_table(),
            "the parked read reports its slot"
        );
        let mut text = None;
        for _ in 0..(expected.len() as u64 / MOUNT_LEG + 2) {
            if let Ok(done) = mount_pass(&view, MOUNT_LEG, |_| false) {
                text = Some(done);
                break;
            }
        }
        let text = text.expect("the parked read completes");
        assert!(!view.has_parked_mount_table(), "the completed read unparks");
        if !witness.changed() {
            assert_eq!(text, expected, "the resumed table is the whole table");
        }
        let plain = ProcessView::open(ProcessViewId::for_test(3), std::process::id()).unwrap();
        assert!(
            !plain.mount_table_parking_granted(),
            "an ungranted view reports no grant"
        );
        assert!(
            !plain.has_parked_mount_table(),
            "an ungranted view never parks"
        );
    }

    #[test]
    fn changed_generation_discards_the_parked_table_and_never_splices() {
        let view = parking_view();
        let reads = mountinfo_reads_for_test();
        let discards = mountinfo_discards_for_test();
        for _ in 0..3 {
            let error = mount_pass(&view, MOUNT_LEG, |_| true).unwrap_err();
            assert!(
                error.contains(crate::discovery::scan::MOUNTINFO_RESUME_REASON),
                "{error}"
            );
            assert_eq!(
                view.parked_mount_table_bytes_for_test(),
                Some(MOUNT_LEG + 1),
                "a discarded read restarts from byte zero"
            );
        }
        assert_eq!(
            mountinfo_discards_for_test() - discards,
            2,
            "passes 2 and 3 discard"
        );
        assert_eq!(
            mountinfo_reads_for_test() - reads,
            3,
            "each restart opens a fresh table"
        );
    }

    thread_local! {
        static DETECTOR_CALLS: Cell<u32> = const { Cell::new(0) };
    }

    /// Unchanged at the resume check, changed at the post-EOF check.
    fn changed_on_second_call(_: &std::fs::File) -> bool {
        DETECTOR_CALLS.with(|calls| {
            calls.set(calls.get() + 1);
            calls.get() == 2
        })
    }

    #[test]
    fn a_change_during_the_final_pass_discards_the_resumed_table() {
        let view = parking_view();
        // A compact pinned table: its size cannot change between the
        // reads below, so the leg sits exactly two bytes under it on any
        // host, busy or not.
        let table = compact_mount_table();
        let _pinned = view_filesystem::pin_mountinfo_for_test(table.path());
        let size = std::fs::read(table.path()).unwrap().len() as u64;
        // Pass one parks at a leg just under the table; pass two finishes.
        let leg = size - 2;
        assert!(mount_pass(&view, leg, |_| false).is_err());
        assert!(view.parked_mount_table_bytes_for_test().is_some());
        DETECTOR_CALLS.with(|calls| calls.set(0));
        let discards = mountinfo_discards_for_test();
        let error = mount_pass(&view, leg, changed_on_second_call).unwrap_err();
        assert!(
            error.contains(crate::discovery::scan::MOUNTINFO_GENERATION_CHANGED_REASON),
            "{error}"
        );
        assert_eq!(DETECTOR_CALLS.with(Cell::get), 2);
        assert_eq!(mountinfo_discards_for_test() - discards, 1);
        assert_eq!(view.parked_mount_table_bytes_for_test(), None);
    }
