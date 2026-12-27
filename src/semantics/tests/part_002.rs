
    #[test]
    fn two_cgroups_produce_two_separate_breakdown_entries() {
        let mut s = State::with_policy(
            &test_plan(),
            crate::attach::CapturePolicy::UnsafeUnvalidatedMetadata,
        );
        // Two containers sharing one node-wide attach: same mechanism,
        // different cgroup ids, must not collapse into one entry.
        s.observe(&with_cgroup(
            ev(100, 2, fnkind::INIT_WITH_MECH, 10, 0x250, 0, 100),
            111,
        )); // C_SignInit, cgroup 111
        s.observe(&with_cgroup(
            ev(100, 3, fnkind::SESSION_ARG0, 99, MECH_NONE, 0, 50),
            111,
        )); // C_Sign on a different, never-Init'd session -- orphan, no mechanism
        s.observe(&with_cgroup(
            ev(200, 2, fnkind::INIT_WITH_MECH, 20, 0x251, 7, 30),
            222,
        )); // C_SignInit, cgroup 222, fails

        assert_eq!(s.cgroups().len(), 2, "two distinct cgroup ids, two entries");

        let cg111 = s.cgroups().get(&111).expect("cgroup 111 present");
        assert_eq!(cg111.calls, 2, "both events observed under cgroup 111");
        assert_eq!(cg111.errors, 0);
        let m111 = cg111
            .mechanisms
            .get(&0x250)
            .expect("mechanism 0x250 attributed to cgroup 111");
        assert_eq!(m111.calls, 1, "only the Init call names a mechanism here");
        assert_eq!(m111.errors, 0);

        let cg222 = s.cgroups().get(&222).expect("cgroup 222 present");
        assert_eq!(cg222.calls, 1);
        assert_eq!(
            cg222.errors, 1,
            "the failed Init counts as an error at the cgroup level too"
        );
        let m222 = cg222
            .mechanisms
            .get(&0x251)
            .expect("mechanism 0x251 attributed to cgroup 222");
        assert_eq!(m222.calls, 1);
        assert_eq!(m222.errors, 1);
    }

    #[test]
    fn one_shared_cgroup_produces_one_breakdown_entry() {
        let mut s = State::new(&test_plan());
        s.observe(&with_cgroup(
            ev(100, 0, fnkind::OPEN_SESSION, 10, MECH_NONE, 0, 5),
            111,
        ));
        s.observe(&with_cgroup(
            ev(100, 2, fnkind::INIT_WITH_MECH, 10, 0x250, 0, 100),
            111,
        )); // C_SignInit
        s.observe(&with_cgroup(
            ev(100, 3, fnkind::SESSION_ARG0, 10, MECH_NONE, 0, 200),
            111,
        )); // C_Sign, attributed to 0x250

        assert_eq!(s.cgroups().len(), 1, "one cgroup id, one entry");
        let cg = s.cgroups().get(&111).unwrap();
        assert_eq!(
            cg.calls, 3,
            "every observed event, not just mechanism-attributed ones"
        );
        assert_eq!(cg.errors, 0);
        assert_eq!(cg.mechanisms.len(), 1);
        let m = cg.mechanisms.get(&0x250).unwrap();
        assert_eq!(
            m.calls, 2,
            "the init call and the following op both attributed"
        );
        assert_eq!(m.errors, 0);
    }

    #[test]
    fn inactive_slots_and_expected_exit_preserve_lifetime_aggregates() {
        let mut plan = test_plan();
        let process = ProcessKey::from_pid(100);
        let mut state = State::with_policy(
            &plan,
            crate::attach::CapturePolicy::UnsafeUnvalidatedMetadata,
        );

        state.observe_process(
            process,
            &with_cgroup(ev(100, 0, fnkind::OPEN_SESSION, 10, MECH_NONE, 0, 5), 73),
        );
        state.observe_process(
            process,
            &with_cgroup(ev(100, 2, fnkind::INIT_WITH_MECH, 10, 0x250, 0, 100), 73),
        );
        state.observe_process(process, &ev_template(100, &[0x01], 1, 0, 0));
        state.observe_process(process, &login_ev(100, 1));

        let mechanisms = state.mechanisms().clone();
        let templates = state.templates().clone();
        let logins = state.logins().clone();
        let sessions = state.sessions();
        let cgroups = state.cgroups().clone();
        assert!(!mechanisms.is_empty());
        assert!(!templates.is_empty());
        assert!(!logins.is_empty());
        assert_eq!(sessions.opened, 1);
        assert!(!cgroups.is_empty());

        let allocated = plan.slots.len() as u32;
        for slot in 0..allocated {
            plan.deactivate(slot);
        }
        state.sync_plan(&plan);

        assert_eq!(state.mechanisms(), &mechanisms);
        assert_eq!(state.templates(), &templates);
        assert_eq!(state.logins(), &logins);
        assert_eq!(state.sessions(), sessions);
        assert_eq!(state.cgroups(), &cgroups);
        assert_eq!(state.semantic_evidence().state_reconciliations, 0);

        let calls_before = state.mechanisms()[&0x250].calls;
        state.observe_process(
            process,
            &with_cgroup(ev(100, 3, fnkind::SESSION_ARG0, 10, MECH_NONE, 0, 200), 73),
        );
        assert_eq!(
            state.mechanisms()[&0x250].calls,
            calls_before + 1,
            "the queued call still uses the retired slot's frozen descriptor"
        );

        let mechanisms_after_trailing = state.mechanisms().clone();
        let templates_after_trailing = state.templates().clone();
        let logins_after_trailing = state.logins().clone();
        let cgroups_after_trailing = state.cgroups().clone();
        assert_eq!(state.retire_process(process), 1);
        assert_eq!(state.mechanisms(), &mechanisms_after_trailing);
        assert_eq!(state.templates(), &templates_after_trailing);
        assert_eq!(state.logins(), &logins_after_trailing);
        assert_eq!(state.cgroups(), &cgroups_after_trailing);
        assert_eq!(state.sessions().opened, sessions.opened);
        assert_eq!(state.sessions().closed, sessions.closed + 1);
        assert_eq!(state.semantic_evidence().state_reconciliations, 0);
    }

    #[test]
    fn empty_descriptor_invalidation_does_not_report_reconciliation() {
        let mut plan = test_plan();
        let mut state = State::new(&plan);

        plan.slots[0].descriptor_index = 0;
        plan.slots[0].semantics = p11scope_ebpf_common::SlotSemantics::COUNT_ONLY;
        plan.slots[0].semantic_authorized = false;
        plan.slots[0].semantic_ambiguous = true;
        state.sync_plan(&plan);

        assert_eq!(state.semantic_evidence().state_reconciliations, 0);
    }

    #[test]
    fn sync_plan_purges_every_process_for_a_slot_downgraded_to_count_only() {
        let mut plan = test_plan();
        plan.slots[1].module_ids = vec![ModuleId(1)];
        let mut state = State::new(&plan);
        let first = ProcessKey::from_pid(100);
        let second = ProcessKey::from_pid(200);
        state.observe_process(first, &ev(100, 0, fnkind::OPEN_SESSION, 1, MECH_NONE, 0, 1));
        state.observe_process(
            second,
            &ev(200, 0, fnkind::OPEN_SESSION, 2, MECH_NONE, 0, 1),
        );
        let second_module_session = SessionRef {
            module: ModuleId(1),
            handle: 9,
        };
        state.open.insert(
            (second, second_module_session),
            SessionInfo {
                pseudonym: 1,
                slot: 1,
                opened: Default::default(),
                fork_safe: false,
            },
        );
        assert!(state.has_process_state(first));
        assert!(state.has_process_state(second));

        plan.slots[0].descriptor_index = 0;
        plan.slots[0].semantics = p11scope_ebpf_common::SlotSemantics::COUNT_ONLY;
        plan.slots[0].semantic_authorized = false;
        plan.slots[0].semantic_ambiguous = true;
        plan.slots[0].module_ids = vec![ModuleId(0), ModuleId(1)];
        state.sync_plan(&plan);

        assert!(!state.has_process_state(first));
        assert!(!state.has_process_state(second));
        assert!(
            !state.open.contains_key(&(second, second_module_session)),
            "a newly ambiguous co-owner's prior process state is purged too"
        );
        assert!(state.mechanisms().is_empty());
        assert!(state.templates().is_empty());
        assert!(state.logins().is_empty());
        assert_eq!(state.semantic_evidence().state_reconciliations, 1);
    }

    #[test]
    fn sync_plan_treats_sticky_module_ambiguity_as_count_only() {
        let mut plan = test_plan();
        let descriptor = plan.slots[0].descriptor_index;
        let mut state = State::new(&plan);
        let process = ProcessKey::from_pid(100);
        state.observe_process(
            process,
            &ev(100, 0, fnkind::OPEN_SESSION, 1, MECH_NONE, 0, 1),
        );
        assert!(state.has_process_state(process));

        let mut shared = plan.slots.clone();
        shared[0].module_ids.push(ModuleId(1));
        let candidate = AttachPlan::from_slots(shared);
        assert!(plan.latch_ambiguity_from(&candidate));
        state.sync_plan(&plan);

        assert_eq!(plan.slots[0].descriptor_index, descriptor);
        assert_ne!(
            plan.slots[0].semantics,
            p11scope_ebpf_common::SlotSemantics::COUNT_ONLY
        );
        assert_eq!(
            state.slots[0].as_ref().unwrap().semantics,
            p11scope_ebpf_common::SlotSemantics::COUNT_ONLY
        );
        assert!(!state.has_process_state(process));
        state.observe_process(
            process,
            &ev(100, 0, fnkind::OPEN_SESSION, 2, MECH_NONE, 0, 2),
        );
        assert!(
            !state.has_process_state(process),
            "the still-attached old cookie is consumed without semantic state"
        );
    }

    /// F-5: a COUNT_ONLY slot renamed `unknown` → `C_Sign` (a later live
    /// return names a heuristic table) changes presentation only. Nothing
    /// semantic ever came from the slot, so no aggregate may be purged and
    /// no reconciliation may be claimed.
    #[test]
    fn presentation_only_rename_of_a_count_only_slot_keeps_aggregates() {
        let mut plan = test_plan();
        plan.slots.truncate(1);
        plan.slots[0].names = vec![crate::plan::UNKNOWN_FUNCTION_NAME.into()];
        plan.slots[0].semantic_authorized = false;
        plan.slots[0].semantics = p11scope_ebpf_common::SlotSemantics::COUNT_ONLY;
        plan.slots[0].descriptor_index = 0;
        plan.entries_seen = 1;
        let mut state = State::new(&plan);
        for pid in [100, 101, 102] {
            state.observe(&Event {
                cgroup_id: 7,
                ..ev(pid, 0, fnkind::SESSION_ARG0, 1, MECH_NONE, 0, 10)
            });
        }
        assert_eq!(state.cgroups()[&7].calls, 3);

        plan.slots[0].names = vec!["C_Sign".into()];
        state.sync_plan(&plan);

        assert_eq!(
            state.cgroups().get(&7).map(|cgroup| cgroup.calls),
            Some(3),
            "a presentation-only rename must not purge event-derived aggregates"
        );
        assert_eq!(state.semantic_evidence().state_reconciliations, 0);
    }
