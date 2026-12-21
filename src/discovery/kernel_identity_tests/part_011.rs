
    #[test]
    fn witness_start_rotates_the_budget_across_passes() {
        // Ten swept callers share one watched overlay key with a
        // budget of 8: the first pass joins the first eight, and the
        // next pass starts eight later (one spent budget), so the
        // last two callers join instead of starving every pass.
        let (pins, index, one) = world();
        let entries = one[0].1.clone();
        let sweep: Vec<(u32, Vec<MapEntry>)> =
            (0..10).map(|i| (PID + i, entries.clone())).collect();
        let reads = Arc::new(Mutex::new(Vec::new()));
        let (mut witness, _) = ScriptedSweepWitness::new(WitnessVerdict::SameFile);
        let first = run_with_witness(
            &sweep,
            &index,
            &pins,
            super::RunFailure::AnchorNotInstalled,
            &reads,
            &mut witness,
            0,
            10,
        );
        assert_eq!(
            overlay_joined(&first),
            (PID..PID + 8).collect::<Vec<_>>(),
            "{:?}",
            first.member_losses
        );
        let mut losers: Vec<u32> = first.member_losses.keys().copied().collect();
        losers.sort_unstable();
        assert_eq!(losers, [PID + 8, PID + 9], "{:?}", first.member_losses);
        // The second pass slides the window by one spent budget: the
        // last two callers join with the first six, and the seventh
        // and eighth keep the loss.
        let reads = Arc::new(Mutex::new(Vec::new()));
        let (mut witness, calls) = ScriptedSweepWitness::new(WitnessVerdict::SameFile);
        let second = run_with_witness(
            &sweep,
            &index,
            &pins,
            super::RunFailure::AnchorNotInstalled,
            &reads,
            &mut witness,
            8,
            10,
        );
        let mut expected: Vec<u32> = (PID..PID + 6).chain(PID + 8..PID + 10).collect();
        expected.sort_unstable();
        assert_eq!(
            overlay_joined(&second),
            expected,
            "{:?}",
            second.member_losses
        );
        let mut losers: Vec<u32> = second.member_losses.keys().copied().collect();
        losers.sort_unstable();
        assert_eq!(losers, [PID + 6, PID + 7], "{:?}", second.member_losses);
        // Window members prove in stable sweep order (the window
        // selects the set, not the query order).
        let queried: Vec<u32> = calls.lock().unwrap().iter().map(|call| call.0).collect();
        assert_eq!(
            queried,
            vec![
                PID,
                PID + 1,
                PID + 2,
                PID + 3,
                PID + 4,
                PID + 5,
                PID + 8,
                PID + 9,
            ]
        );
    }

    #[test]
    fn witness_start_rotates_across_the_whole_pass() {
        // Twenty refused callers in two segments of ten: with a start
        // of 8 (one spent budget), the pass proves sweep positions
        // 8..16 — across the segment boundary — instead of rotating
        // each segment locally (which would re-prove the first segment
        // and starve the second every pass).
        let (pins, index, one) = world();
        let entries = one[0].1.clone();
        let sweep: Vec<(u32, Vec<MapEntry>)> =
            (0..20).map(|i| (PID + i, entries.clone())).collect();
        let reads = Arc::new(Mutex::new(Vec::new()));
        let (mut witness, calls) = ScriptedSweepWitness::new(WitnessVerdict::SameFile);
        let out = run_with_witness_headroom(
            &sweep,
            &index,
            &pins,
            super::RunFailure::AnchorNotInstalled,
            &reads,
            &mut witness,
            8,
            20,
            15,
        );
        assert_eq!(
            overlay_joined(&out),
            (PID + 8..PID + 16).collect::<Vec<_>>(),
            "{:?}",
            out.member_losses
        );
        let mut losers: Vec<u32> = out.member_losses.keys().copied().collect();
        losers.sort_unstable();
        let mut expected: Vec<u32> = (PID..PID + 8).chain(PID + 16..PID + 20).collect();
        expected.sort_unstable();
        assert_eq!(losers, expected, "{:?}", out.member_losses);
        assert_eq!(
            calls.lock().unwrap().len(),
            8,
            "one spent budget proves exactly eight callers"
        );
        assert_eq!(
            calls.lock().unwrap()[0].0,
            PID + 8,
            "the window starts at the eighth caller"
        );
    }

    #[test]
    fn partial_kernel_answer_samefile_joins_without_overlay_read() {
        // A partial kernel answer (overlay ranges only) qualifies for
        // the witness exactly like the unavailable run: SameFile joins
        // without reading the overlay range.
        let (pins, index, sweep) = world();
        let reads = Arc::new(Mutex::new(Vec::new()));
        let (mut witness, calls) = ScriptedSweepWitness::new(WitnessVerdict::SameFile);
        let mut hook = KernelRefusedHook::new();
        let out = run_with_hook(
            &sweep,
            &index,
            &pins,
            &reads,
            &mut hook,
            &mut witness,
            false,
            false,
            None,
            0,
            1,
        );
        assert_eq!(out.members.len(), 1, "{:?}", out.member_losses);
        let mut keys: Vec<_> = out.members[0].objects.iter().map(|o| o.key).collect();
        keys.sort();
        let mut expected = vec![key(OVERLAY_INO), key(PLAIN_INO)];
        expected.sort();
        assert_eq!(keys, expected, "{:?}", out.member_losses);
        assert!(out.losses.is_empty(), "{:?}", out.member_losses);
        assert_eq!(
            reads.lock().unwrap().as_slice(),
            &[(PID, PLAIN_RANGE.0, PLAIN_RANGE.1)],
            "the witness joins without reading the overlay range"
        );
        assert_eq!(
            calls.lock().unwrap().as_slice(),
            &[(PID, key(OVERLAY_INO), vec![OVERLAY_RANGE])],
            "one witness query for the refused overlay key"
        );
        // Control: the same partial answer without the witness keeps
        // the named loss on the overlay key.
        let reads = Arc::new(Mutex::new(Vec::new()));
        let make_io = || MixedIo {
            reads: reads.clone(),
            plain_only: false,
            two_overlay_ranges: false,
            plain_below_pid: None,
        };
        let policy = SegmentPolicy::from_headroom(16, 1, sweep.len());
        let owner = ReservationOwner::new(policy);
        let mut budget = CaptureWorkBudget::default();
        let mut hook = KernelRefusedHook::new();
        let before = attribute_unselected_with_segment_proof(
            &sweep,
            &BTreeSet::new(),
            &BTreeSet::new(),
            &index,
            &mut budget,
            policy,
            &owner,
            1,
            &make_io,
            &mut hook,
        );
        assert_eq!(before.members.len(), 1, "{:?}", before.member_losses);
        let keys: Vec<_> = before.members[0].objects.iter().map(|o| o.key).collect();
        assert_eq!(keys, [key(PLAIN_INO)], "{:?}", before.member_losses);
        let labels: Vec<&str> = before.losses.keys().map(|loss| loss.label()).collect();
        assert_eq!(
            labels,
            ["overlay_kernel_unavailable"],
            "{:?}",
            before.member_losses
        );
    }

    #[test]
    fn idle_promotion_witnesses_the_refused_overlay() {
        // The examined mapping vanished between the reads, so the Idle
        // preparation promotes; the promotion's witness proves the live
        // overlay key and both live keys join with no overlay reads.
        let (pins, index, sweep) = promotion_world();
        let reads = Arc::new(Mutex::new(Vec::new()));
        let (mut witness, calls) = ScriptedSweepWitness::new(WitnessVerdict::SameFile);
        let mut hook = OverlayOnlyHook;
        let out = run_with_hook(
            &sweep,
            &index,
            &pins,
            &reads,
            &mut hook,
            &mut witness,
            false,
            false,
            None,
            0,
            1,
        );
        assert_eq!(out.members.len(), 1, "{:?}", out.member_losses);
        let mut keys: Vec<_> = out.members[0].objects.iter().map(|o| o.key).collect();
        keys.sort();
        let mut expected = vec![key(OVERLAY_INO), key(PLAIN_INO)];
        expected.sort();
        assert_eq!(keys, expected, "{:?}", out.member_losses);
        assert!(out.losses.is_empty(), "{:?}", out.member_losses);
        assert_eq!(
            reads.lock().unwrap().as_slice(),
            &[
                (PID, EXAMINED_RANGE.0, EXAMINED_RANGE.1),
                (PID, PLAIN_RANGE.0, PLAIN_RANGE.1),
            ],
            "the examined read reports the mapping gone, then the promotion reads plain"
        );
        assert_eq!(
            calls.lock().unwrap().as_slice(),
            &[(PID, key(OVERLAY_INO), vec![OVERLAY_RANGE])],
            "exactly the promotion queries the witness"
        );
        // Control: the same promotion without the witness keeps the
        // named loss on the live overlay key.
        let reads = Arc::new(Mutex::new(Vec::new()));
        let make_io = || MixedIo {
            reads: reads.clone(),
            plain_only: false,
            two_overlay_ranges: false,
            plain_below_pid: None,
        };
        let policy = SegmentPolicy::from_headroom(16, 1, sweep.len());
        let owner = ReservationOwner::new(policy);
        let mut budget = CaptureWorkBudget::default();
        let mut hook = OverlayOnlyHook;
        let before = attribute_unselected_with_segment_proof(
            &sweep,
            &BTreeSet::new(),
            &BTreeSet::new(),
            &index,
            &mut budget,
            policy,
            &owner,
            1,
            &make_io,
            &mut hook,
        );
        assert_eq!(before.members.len(), 1, "{:?}", before.member_losses);
        let keys: Vec<_> = before.members[0].objects.iter().map(|o| o.key).collect();
        assert_eq!(keys, [key(PLAIN_INO)], "{:?}", before.member_losses);
        let labels: Vec<&str> = before.losses.keys().map(|loss| loss.label()).collect();
        assert_eq!(
            labels,
            ["overlay_kernel_unavailable"],
            "{:?}",
            before.member_losses
        );
    }

    #[test]
    fn capture_excluded_failed_install_userspace_path_keeps_loss() {
        // Control: today's failed-install path (pure userspace sweep)
        // reads the overlay range and then refuses it, while the plain
        // key joins.
        let (_pins, index, sweep) = world();
        let reads = Arc::new(Mutex::new(Vec::new()));
        let out = run_policy(&sweep, &index, &reads);
        assert_eq!(out.members.len(), 1, "{:?}", out.member_losses);
        let keys: Vec<_> = out.members[0].objects.iter().map(|o| o.key).collect();
        assert_eq!(keys, [key(PLAIN_INO)], "{:?}", out.member_losses);
        let labels: Vec<&str> = out.losses.keys().map(|loss| loss.label()).collect();
        assert_eq!(
            labels,
            ["overlay_kernel_unavailable"],
            "{:?}",
            out.member_losses
        );
        assert!(
            reads
                .lock()
                .unwrap()
                .contains(&(PID, OVERLAY_RANGE.0, OVERLAY_RANGE.1)),
            "the userspace path reads the overlay range and then refuses: {:?}",
            reads.lock().unwrap()
        );
    }

    #[test]
    fn capture_excluded_failed_install_refused_hook_joins() {
        // The production refused hook marks exactly the overlay ranges,
        // so the witness joins them without userspace reads while the
        // plain key proves from userspace as before.
        let (pins, index, sweep) = world();
        let reads = Arc::new(Mutex::new(Vec::new()));
        let (mut witness, calls) = ScriptedSweepWitness::new(WitnessVerdict::SameFile);
        let mut hook = super::AnchorRefusedHook::new(&index);
        let out = run_with_hook(
            &sweep,
            &index,
            &pins,
            &reads,
            &mut hook,
            &mut witness,
            false,
            false,
            None,
            0,
            1,
        );
        assert_eq!(out.members.len(), 1, "{:?}", out.member_losses);
        let mut keys: Vec<_> = out.members[0].objects.iter().map(|o| o.key).collect();
        keys.sort();
        let mut expected = vec![key(OVERLAY_INO), key(PLAIN_INO)];
        expected.sort();
        assert_eq!(keys, expected, "{:?}", out.member_losses);
        assert!(out.losses.is_empty(), "{:?}", out.member_losses);
        assert_eq!(
            reads.lock().unwrap().as_slice(),
            &[(PID, PLAIN_RANGE.0, PLAIN_RANGE.1)],
            "the witness joins without reading the overlay range"
        );
        assert_eq!(
            calls.lock().unwrap().as_slice(),
            &[(PID, key(OVERLAY_INO), vec![OVERLAY_RANGE])],
            "one witness query for the refused overlay key"
        );
    }

    #[test]
    fn failed_install_dispatch_sends_only_excluded_rows_to_the_witness() {
        // The production failed-install dispatch: an only-capture-excluded
        // pass proves its refused overlay key through the witness (join,
        // one query, no overlay-range read, refused count reported back
        // for the window), while any other failed install reads from
        // userspace and keeps the named loss with no query and no count.
        let (pins, index, sweep) = world();
        let reads = Arc::new(Mutex::new(Vec::new()));
        let (mut witness, calls) = ScriptedSweepWitness::new(WitnessVerdict::SameFile);
        let (out, refused) = run_failed_install(true, &sweep, &index, &pins, &reads, &mut witness);
        assert_eq!(out.members.len(), 1, "{:?}", out.member_losses);
        let mut keys: Vec<_> = out.members[0].objects.iter().map(|o| o.key).collect();
        keys.sort();
        let mut expected = vec![key(OVERLAY_INO), key(PLAIN_INO)];
        expected.sort();
        assert_eq!(keys, expected, "{:?}", out.member_losses);
        assert!(out.losses.is_empty(), "{:?}", out.member_losses);
        assert_eq!(
            reads.lock().unwrap().as_slice(),
            &[(PID, PLAIN_RANGE.0, PLAIN_RANGE.1)],
            "the witness joins without reading the overlay range"
        );
        assert_eq!(
            calls.lock().unwrap().as_slice(),
            &[(PID, key(OVERLAY_INO), vec![OVERLAY_RANGE])],
            "one witness query for the refused overlay key"
        );
        assert_eq!(
            refused,
            Some(1),
            "the witness route reports its refused count"
        );
        // The same shape without the exclusion reads the overlay range
        // and then refuses it, with no witness query and no count.
        let reads = Arc::new(Mutex::new(Vec::new()));
        let (mut witness, calls) = ScriptedSweepWitness::new(WitnessVerdict::SameFile);
        let (out, refused) = run_failed_install(false, &sweep, &index, &pins, &reads, &mut witness);
        assert_eq!(out.members.len(), 1, "{:?}", out.member_losses);
        let keys: Vec<_> = out.members[0].objects.iter().map(|o| o.key).collect();
        assert_eq!(keys, [key(PLAIN_INO)], "{:?}", out.member_losses);
        let labels: Vec<&str> = out.losses.keys().map(|loss| loss.label()).collect();
        assert_eq!(
            labels,
            ["overlay_kernel_unavailable"],
            "{:?}",
            out.member_losses
        );
        assert!(
            reads
                .lock()
                .unwrap()
                .contains(&(PID, OVERLAY_RANGE.0, OVERLAY_RANGE.1)),
            "the plain path reads the overlay range and then refuses: {:?}",
            reads.lock().unwrap()
        );
        assert!(
            calls.lock().unwrap().is_empty(),
            "the plain route runs no witness query"
        );
        assert_eq!(refused, None, "the plain route reports no refused count");
    }

    #[test]
    fn capture_excluded_failed_install_plain_only_answers_userspace() {
        // A batch with no overlay key answers plain userspace: the
        // plain key joins with no witness query.
        let (pins, index, sweep) = world();
        let plain_sweep: Vec<(u32, Vec<MapEntry>)> = sweep
            .iter()
            .map(|(pid, entries)| (*pid, entries[1..].to_vec()))
            .collect();
        let reads = Arc::new(Mutex::new(Vec::new()));
        let (mut witness, calls) = ScriptedSweepWitness::new(WitnessVerdict::SameFile);
        let mut hook = super::AnchorRefusedHook::new(&index);
        let out = run_with_hook(
            &plain_sweep,
            &index,
            &pins,
            &reads,
            &mut hook,
            &mut witness,
            true,
            false,
            None,
            0,
            0,
        );
        assert_eq!(out.members.len(), 1, "{:?}", out.member_losses);
        let keys: Vec<_> = out.members[0].objects.iter().map(|o| o.key).collect();
        assert_eq!(keys, [key(PLAIN_INO)], "{:?}", out.member_losses);
        assert!(out.losses.is_empty(), "{:?}", out.member_losses);
        assert_eq!(
            reads.lock().unwrap().as_slice(),
            &[(PID, PLAIN_RANGE.0, PLAIN_RANGE.1)]
        );
        assert!(
            calls.lock().unwrap().is_empty(),
            "a batch with no overlay key takes no witness query"
        );
    }

    #[test]
    fn one_key_with_two_ranges_carries_both_to_the_witness() {
        // The #4 call-site twin: one overlay key spans two refused
        // ranges, so the single witness query carries both ranges (never
        // a first-range-only proof). A join covers both ranges; a refusal
        // leaves both refused with the named loss.
        let (pins, index) = world_with(Vec::new());
        let sweep = vec![(
            PID,
            vec![
                entry(OVERLAY_RANGE, OVERLAY_INO, "/opt/overlay.so"),
                entry(OVERLAY_RANGE2, OVERLAY_INO, "/opt/overlay.so"),
                entry(PLAIN_RANGE, PLAIN_INO, "/opt/plain.so"),
            ],
        )];
        let both = vec![OVERLAY_RANGE, OVERLAY_RANGE2];
        // Join: SameFile covers both ranges with one two-range query and
        // no overlay-range read, while the plain key joins from userspace.
        let reads = Arc::new(Mutex::new(Vec::new()));
        let (mut witness, calls) = ScriptedSweepWitness::new(WitnessVerdict::SameFile);
        let mut hook = super::AnchorRefusedHook::new(&index);
        let out = run_with_hook(
            &sweep,
            &index,
            &pins,
            &reads,
            &mut hook,
            &mut witness,
            false,
            true,
            None,
            0,
            1,
        );
        assert_eq!(out.members.len(), 1, "{:?}", out.member_losses);
        let mut keys: Vec<_> = out.members[0].objects.iter().map(|o| o.key).collect();
        keys.sort();
        let mut expected = vec![key(OVERLAY_INO), key(PLAIN_INO)];
        expected.sort();
        assert_eq!(keys, expected, "{:?}", out.member_losses);
        assert!(out.losses.is_empty(), "{:?}", out.member_losses);
        assert_eq!(
            reads.lock().unwrap().as_slice(),
            &[(PID, PLAIN_RANGE.0, PLAIN_RANGE.1)],
            "the witness joins without reading either overlay range"
        );
        assert_eq!(
            calls.lock().unwrap().as_slice(),
            &[(PID, key(OVERLAY_INO), both.clone())],
            "one witness query carries both refused ranges of the key"
        );
        // Refuse: another-file leaves both ranges refused (no partial
        // join) with the named loss and no overlay-range read.
        let reads = Arc::new(Mutex::new(Vec::new()));
        let (mut witness, calls) = ScriptedSweepWitness::new(WitnessVerdict::OtherFile);
        let mut hook = super::AnchorRefusedHook::new(&index);
        let out = run_with_hook(
            &sweep,
            &index,
            &pins,
            &reads,
            &mut hook,
            &mut witness,
            false,
            true,
            None,
            0,
            1,
        );
        assert_eq!(out.members.len(), 1, "{:?}", out.member_losses);
        let keys: Vec<_> = out.members[0].objects.iter().map(|o| o.key).collect();
        assert_eq!(keys, [key(PLAIN_INO)], "{:?}", out.member_losses);
        let labels: Vec<&str> = out.losses.keys().map(|loss| loss.label()).collect();
        assert_eq!(
            labels,
            ["overlay_kernel_unavailable"],
            "{:?}",
            out.member_losses
        );
        assert_eq!(
            reads.lock().unwrap().as_slice(),
            &[(PID, PLAIN_RANGE.0, PLAIN_RANGE.1)]
        );
        assert_eq!(
            calls.lock().unwrap().as_slice(),
            &[(PID, key(OVERLAY_INO), both)],
            "the refused query still carries both ranges of the key"
        );
    }

    #[test]
    fn witness_window_covers_refused_not_sweep_positions() {
        // Sparse shape: 20 swept pids, only the last 9 refuse (the
        // rest prove plain userspace). The window walks over the 9
        // refused candidates, not over the 20 sweep positions: with a
        // start of 16 over 9 refused, the loser is the 7th refused
        // caller (pid+17), not the pid a sweep-position rotation
        // would drop (pid+15).
        let (pins, index) = world_with(Vec::new());
        let full = vec![
            entry(OVERLAY_RANGE, OVERLAY_INO, "/opt/overlay.so"),
            entry(PLAIN_RANGE, PLAIN_INO, "/opt/plain.so"),
        ];
        let plain = vec![entry(PLAIN_RANGE, PLAIN_INO, "/opt/plain.so")];
        let sweep: Vec<(u32, Vec<MapEntry>)> = (0..20)
            .map(|i| {
                if PID + i < PID + 11 {
                    (PID + i, plain.clone())
                } else {
                    (PID + i, full.clone())
                }
            })
            .collect();
        let reads = Arc::new(Mutex::new(Vec::new()));
        let (mut witness, calls) = ScriptedSweepWitness::new(WitnessVerdict::SameFile);
        let mut hook = OverlayOnlyHook;
        let out = run_with_hook(
            &sweep,
            &index,
            &pins,
            &reads,
            &mut hook,
            &mut witness,
            false,
            false,
            Some(PID + 11),
            16,
            9,
        );
        let mut expected: Vec<u32> = (PID + 11..PID + 17).chain(PID + 18..PID + 20).collect();
        expected.sort_unstable();
        assert_eq!(overlay_joined(&out), expected, "{:?}", out.member_losses);
        let mut losers: Vec<u32> = out.member_losses.keys().copied().collect();
        losers.sort_unstable();
        assert_eq!(losers, [PID + 17], "{:?}", out.member_losses);
        let queried: Vec<u32> = calls.lock().unwrap().iter().map(|call| call.0).collect();
        assert_eq!(
            queried,
            vec![
                PID + 11,
                PID + 12,
                PID + 13,
                PID + 14,
                PID + 15,
                PID + 16,
                PID + 18,
                PID + 19,
            ],
            "the window proves refused callers in sweep order, skipping only pid+17"
        );
    }
