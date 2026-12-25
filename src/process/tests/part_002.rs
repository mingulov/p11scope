    /// The shared whole-group exit proof: a reaped pid proves the end
    /// under either pin, while a live process, a reused pid and a
    /// zombie leader with live members stay unproven under either pin.
    #[test]
    fn whole_group_proof_covers_reaped_but_not_live_reused_or_zombie_leader() {
        use crate::process::cold_view_tests::ColdLeaderSubject;
        let live = std::process::id();
        let pidfd_live = ProcessView::open(ProcessViewId::for_test(90), live).unwrap();
        assert!(!matches!(pidfd_live.life_within(None), crate::process::Life::Ended(_)));
        let fallback_live =
            start_time_pinned_process_view_for_test(ProcessViewId::for_test(91), live).unwrap();
        assert!(!matches!(fallback_live.life_within(None), crate::process::Life::Ended(_)));
        let reused = reused_process_view_for_test(ProcessViewId::for_test(92), live).unwrap();
        assert!(
            !matches!(reused.life_within(None), crate::process::Life::Ended(_)),
            "pid reuse is not an exit"
        );

        let mut group = ColdLeaderSubject::spawn(1);
        group.leave_leader();
        let zombie = group.pid();
        assert!(main_thread_finished(zombie));
        let pidfd_zombie = ProcessView::open(ProcessViewId::for_test(93), zombie).unwrap();
        assert!(
            !matches!(pidfd_zombie.life_within(None), crate::process::Life::Ended(_)),
            "a live member keeps the group unproven"
        );
        let fallback_zombie =
            start_time_pinned_process_view_for_test(ProcessViewId::for_test(94), zombie).unwrap();
        assert!(
            !matches!(fallback_zombie.life_within(None), crate::process::Life::Ended(_)),
            "a fallback pin cannot prove past a zombie leader"
        );
        group.call_three();

        for weak in [false, true] {
            let mut child = Command::new("sleep")
                .arg("30")
                .die_with_parent()
                .spawn()
                .unwrap();
            let pid = child.id();
            let view = if weak {
                start_time_pinned_process_view_for_test(ProcessViewId::for_test(95), pid).unwrap()
            } else {
                ProcessView::open(ProcessViewId::for_test(96), pid).unwrap()
            };
            child.kill().unwrap();
            child.wait().unwrap();
            assert!(number_is_free(pid), "the pid names no process");
            assert!(
                matches!(view.life_within(None), crate::process::Life::Ended(_)),
                "a reaped pid proves the end (fallback: {weak})"
            );
        }
    }

    /// A non-leader TID is not a process scope: opening a view on it is
    /// refused, so the kill arm can never prove a thread gone while its
    /// group lives. The TID scope stays unsupported; the helper only
    /// ever sees TGID views.
    #[test]
    fn process_view_open_on_a_non_leader_tid_is_refused() {
        use crate::process::cold_view_tests::ColdLeaderSubject;
        let group = ColdLeaderSubject::spawn(1);
        let tid = group.tids[0];
        assert_ne!(tid, group.pid(), "the fixture names a real member tid");
        assert!(
            std::fs::metadata(format!("/proc/{}/task/{tid}", group.pid())).is_ok(),
            "the member thread is live"
        );
        assert!(
            ProcessView::open(ProcessViewId::for_test(97), tid).is_err(),
            "a non-leader TID view is refused"
        );
    }
