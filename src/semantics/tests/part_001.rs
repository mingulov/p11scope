
    mod fnkind {
        pub const INIT_WITH_MECH: u32 = 1;
        pub const OPEN_SESSION: u32 = 2;
        pub const SESSION_ARG0: u32 = 3;
        pub const LOGIN: u32 = 4;
        pub const TEMPLATE_ARG1: u32 = 5;
    }

    fn pid_tgid(pid: u32) -> u64 {
        ((pid as u64) << 32) | 0xABCD
    }

    fn ev(
        pid: u32,
        slot: u32,
        _kind: u32,
        session: u64,
        mechanism: u64,
        rv: u64,
        duration_ns: u64,
    ) -> Event {
        Event {
            ts_ns: 0,
            duration_ns,
            pid_tgid: pid_tgid(pid),
            cgroup_id: 0,
            session,
            mechanism,
            capture: if mechanism == MECH_NONE {
                capture::MECHANISM_NONE
            } else {
                capture::MECHANISM_VALUE
            },
            rv,
            p0: 0,
            p1: 0,
            p2: 0,
            slot,
            user_type: USER_TYPE_NONE,
            shape: 0,
            attr_types: [0; 8],
            attr_count: 0,
            attr_total: 0,
            attr_bools: 0,
            attr_bools_seen: 0,
            ..Event::default()
        }
    }

    fn login_ev(pid: u32, user_type: u32) -> Event {
        Event {
            ts_ns: 0,
            duration_ns: 10,
            pid_tgid: pid_tgid(pid),
            cgroup_id: 0,
            session: SESSION_NONE,
            mechanism: MECH_NONE,
            rv: 0,
            p0: 0,
            p1: 0,
            p2: 0,
            slot: 5,
            user_type,
            shape: 0,
            attr_types: [0; 8],
            attr_count: 0,
            attr_total: 0,
            attr_bools: 0,
            attr_bools_seen: 0,
            ..Event::default()
        }
    }

    fn slot(index: u32, names: &[&str], _kind: u32) -> Slot {
        let names = names.iter().map(|s| s.to_string()).collect::<Vec<_>>();
        let aliased = names.len() >= 2;
        let (descriptor_index, semantic_ambiguous) = crate::kinds::descriptor_index(&names);
        let semantics = crate::kinds::DESCRIPTORS[descriptor_index as usize];
        Slot {
            index,
            descriptor_index,
            object: crate::plan::TEST_PINNED_OBJECT,
            object_path: "/opt/p11.so".into(),
            file_offset: index as u64 * 0x10,
            names,
            aliased,
            semantics,
            semantic_authorized: true,
            semantic_ambiguous,
            fork_safe: false,
            module_ids: vec![crate::plan::ModuleId(0)],
        }
    }

    // Slot layout shared by the tests below:
    // 0 C_OpenSession   1 C_CloseSession   2 C_SignInit
    // 3 C_Sign          4 C_SignFinal      5 C_Login
    // 6 C_FindObjectsInit (template)
    fn test_plan() -> AttachPlan {
        let mut plan = AttachPlan::from_slots(vec![
            slot(0, &["C_OpenSession"], fnkind::OPEN_SESSION),
            slot(1, &["C_CloseSession"], fnkind::SESSION_ARG0),
            slot(2, &["C_SignInit"], fnkind::INIT_WITH_MECH),
            slot(3, &["C_Sign"], fnkind::SESSION_ARG0),
            slot(4, &["C_SignFinal"], fnkind::SESSION_ARG0),
            slot(5, &["C_Login"], fnkind::LOGIN),
            slot(6, &["C_FindObjectsInit"], fnkind::TEMPLATE_ARG1),
        ]);
        plan.entries_seen = 7;
        plan
    }

    #[test]
    fn unverified_count_only_slot_creates_no_semantic_state() {
        let mut plan = test_plan();
        plan.slots.truncate(1);
        plan.slots[0].semantic_authorized = false;
        plan.slots[0].semantics = p11scope_ebpf_common::SlotSemantics::COUNT_ONLY;
        plan.slots[0].descriptor_index = 0;
        plan.entries_seen = 1;
        let mut state = State::new(&plan);
        let hostile = Event {
            slot: 0,
            pid_tgid: pid_tgid(100),
            cgroup_id: 7,
            session: 0xdead_beef,
            mechanism: 0x1087,
            capture: capture::MECHANISM_VALUE,
            user_type: 1,
            shape: shape::GCM,
            p0: 0xa11c_e000_0000_0001,
            p1: 0xa11c_e000_0000_0002,
            p2: 0xa11c_e000_0000_0003,
            attr_types: [0x100; 8],
            attr_count: 8,
            attr_total: 9,
            attr_bools: 0xff,
            attr_bools_seen: 0xff,
            rv: CkRv::PENDING.0,
            ..Event::default()
        };

        state.observe(&hostile);

        assert_eq!(state.cgroups()[&7].calls, 1, "aggregate evidence remains");
        assert!(state.mechanisms().is_empty());
        assert_eq!(state.sessions(), SessionStats::default());
        assert!(state.logins().is_empty());
        assert!(state.templates().is_empty());
        assert_eq!(state.pending_at_end(), 0);
    }

    /// An `*Init` event carrying a decoded (or not-decoded) parameter shape.
    fn ev_shape(
        pid: u32,
        session: u64,
        mechanism: u64,
        rv: u64,
        shape_code: u32,
        params: (u64, u64, u64),
    ) -> Event {
        let (p0, p1, p2) = params;
        Event {
            ts_ns: 0,
            duration_ns: 10,
            pid_tgid: pid_tgid(pid),
            cgroup_id: 0,
            session,
            mechanism,
            capture: capture::MECHANISM_VALUE,
            rv,
            p0,
            p1,
            p2,
            slot: 2,
            user_type: USER_TYPE_NONE,
            shape: shape_code,
            attr_types: [0; 8],
            attr_count: 0,
            attr_total: 0,
            attr_bools: 0,
            attr_bools_seen: 0,
            ..Event::default()
        }
    }

    /// A `C_FindObjectsInit`-shaped template event on slot 6.
    fn ev_template(
        pid: u32,
        attr_types: &[u64],
        attr_total: u32,
        attr_bools: u32,
        attr_bools_seen: u32,
    ) -> Event {
        let mut types = [0u64; 8];
        for (i, &t) in attr_types.iter().enumerate() {
            types[i] = t;
        }
        Event {
            ts_ns: 0,
            duration_ns: 10,
            pid_tgid: pid_tgid(pid),
            cgroup_id: 0,
            session: 10,
            mechanism: MECH_NONE,
            rv: 0,
            p0: 0,
            p1: 0,
            p2: 0,
            slot: 6,
            user_type: USER_TYPE_NONE,
            shape: 0,
            attr_types: types,
            attr_count: attr_types.len() as u32,
            attr_total,
            attr_bools,
            attr_bools_seen,
            ..Event::default()
        }
    }

    #[test]
    fn open_close_balance_and_peak_concurrent() {
        let mut s = State::new(&test_plan());
        s.observe(&ev(100, 0, fnkind::OPEN_SESSION, 10, MECH_NONE, 0, 5)); // open A
        s.observe(&ev(100, 0, fnkind::OPEN_SESSION, 20, MECH_NONE, 0, 5)); // open B
        s.observe(&ev(100, 1, fnkind::SESSION_ARG0, 10, MECH_NONE, 0, 5)); // close A

        let stats = s.sessions();
        assert_eq!(stats.opened, 2);
        assert_eq!(stats.closed, 1);
        assert_eq!(stats.peak_concurrent, 2, "both sessions were open at once");
        assert_eq!(s.unmatched_closes(), 0);
    }

    #[test]
    fn close_without_matching_open_is_unmatched_evidence() {
        let mut s = State::new(&test_plan());
        s.observe(&ev(100, 1, fnkind::SESSION_ARG0, 99, MECH_NONE, 0, 5)); // close, never opened

        assert_eq!(s.unmatched_closes(), 1);
        assert_eq!(
            s.sessions().closed,
            0,
            "an unmatched close must not inflate the balance"
        );
    }

    #[test]
    fn init_then_operational_call_attributes_to_same_mechanism() {
        let mut s = State::new(&test_plan());
        s.observe(&ev(100, 0, fnkind::OPEN_SESSION, 10, MECH_NONE, 0, 5));
        s.observe(&ev(100, 2, fnkind::INIT_WITH_MECH, 10, 0x250, 0, 100)); // C_SignInit
        s.observe(&ev(100, 3, fnkind::SESSION_ARG0, 10, MECH_NONE, 0, 200)); // C_Sign

        let m = s.mechanisms().get(&0x250).expect("mechanism recorded");
        assert_eq!(m.calls, 2, "the init call and the following op both count");
        assert_eq!(m.errors, 0);
        assert_eq!(m.buckets.iter().sum::<u64>(), 2);
        assert_eq!(s.orphan_ops(), 0);
    }

    #[test]
    fn operational_call_with_no_active_init_is_orphan() {
        let mut s = State::new(&test_plan());
        s.observe(&ev(100, 0, fnkind::OPEN_SESSION, 10, MECH_NONE, 0, 5));
        s.observe(&ev(100, 3, fnkind::SESSION_ARG0, 10, MECH_NONE, 0, 200)); // C_Sign, no prior Init

        assert_eq!(s.orphan_ops(), 1);
        assert!(
            s.mechanisms().is_empty(),
            "an orphan op names no mechanism - never a guess"
        );
    }

    #[test]
    fn init_records_op_and_exact_latency_totals() {
        let mut s = State::new(&test_plan());
        s.observe(&ev(100, 2, fnkind::INIT_WITH_MECH, 10, 0x250, 0, 100)); // C_SignInit, 100ns
        s.observe(&ev(100, 2, fnkind::INIT_WITH_MECH, 10, 0x250, 0, 300)); // C_SignInit again, 300ns

        let m = s.mechanisms().get(&0x250).unwrap();
        assert_eq!(m.ops.iter().collect::<Vec<_>>(), vec!["sign"]);
        assert_eq!(m.total_ns, 400);
        assert_eq!(m.max_ns, 300);
    }

    #[test]
    fn init_with_failed_mechanism_read_clears_the_stale_binding() {
        let mut s = State::new(&test_plan());
        s.observe(&ev(100, 0, fnkind::OPEN_SESSION, 10, MECH_NONE, 0, 5));
        s.observe(&ev(100, 2, fnkind::INIT_WITH_MECH, 10, 0x250, 0, 100)); // C_SignInit binds 0x250
        // A second Init whose pMechanism read failed (kernel reports
        // MECH_NONE) must drop that binding, not leave 0x250 bound.
        s.observe(&ev(100, 2, fnkind::INIT_WITH_MECH, 10, MECH_NONE, 0, 10));
        s.observe(&ev(100, 3, fnkind::SESSION_ARG0, 10, MECH_NONE, 0, 50)); // C_Sign

        assert_eq!(
            s.orphan_ops(),
            1,
            "must not inherit the stale 0x250 binding"
        );
        let m = s.mechanisms().get(&0x250).unwrap();
        assert_eq!(m.calls, 1, "only the first, successful Init is recorded");
    }

    #[test]
    fn failed_init_records_the_mechanism_but_does_not_bind_the_operation() {
        let mut s = State::with_policy(
            &test_plan(),
            crate::attach::CapturePolicy::UnsafeUnvalidatedMetadata,
        );
        s.observe(&ev(100, 0, fnkind::OPEN_SESSION, 10, MECH_NONE, 0, 5));
        s.observe(&ev(100, 2, fnkind::INIT_WITH_MECH, 10, 0x250, 0, 100)); // C_SignInit succeeds, binds 0x250
        // This deliberately reverses the old single-binding workaround:
        // a failed Init leaves the provider's existing operation intact.
        s.observe(&ev(100, 2, fnkind::INIT_WITH_MECH, 10, 0x251, 7, 10)); // C_SignInit fails, rv=7
        s.observe(&ev(100, 3, fnkind::SESSION_ARG0, 10, MECH_NONE, 0, 50)); // C_Sign

        assert_eq!(
            s.orphan_ops(),
            0,
            "a failed Init preserves the active binding"
        );
        let m250 = s.mechanisms().get(&0x250).unwrap();
        assert_eq!(
            m250.calls, 2,
            "the later Sign remains attributed to the active operation"
        );
        let m251 = s
            .mechanisms()
            .get(&0x251)
            .expect("the failed attempt is still evidence");
        assert_eq!(m251.calls, 1);
        assert_eq!(m251.errors, 1);
    }

    #[test]
    fn state_memory_lens_moves_with_observed_calls() {
        let mut s = State::with_policy(
            &test_plan(),
            crate::attach::CapturePolicy::UnsafeUnvalidatedMetadata,
        );
        let before = s.memory_lens();
        assert_eq!(before.mechanisms.len, 0);
        assert_eq!(before.open.len, 0);
        assert_eq!(before.active_ops.len, 0);
        s.observe(&ev(100, 0, fnkind::OPEN_SESSION, 10, MECH_NONE, 0, 5));
        s.observe(&ev(100, 2, fnkind::INIT_WITH_MECH, 10, 0x250, 0, 100));
        s.observe(&login_ev(100, 1));
        let mut find = ev(100, 6, fnkind::TEMPLATE_ARG1, 10, MECH_NONE, 0, 10);
        find.attr_types = [1, 2, 0, 0, 0, 0, 0, 0];
        find.attr_count = 2;
        find.attr_total = 2;
        s.observe(&find);
        let after = s.memory_lens();
        assert_eq!(after.mechanisms.len, 1);
        assert_eq!(after.logins.len, 1);
        assert_eq!(after.templates.len, 1);
        assert_eq!(after.attr_types.len, 2);
        assert_eq!(after.open.len, 1);
        assert_eq!(after.active_ops.len, 1);
        assert_eq!(after.next_pseudonym.len, 1);
        assert!(after.open.bytes > 0);
        assert_eq!(s.memory_process_keys().len(), 1);
    }

    #[test]
    fn state_memory_lens_reads_every_owned_map() {
        let mut s = State::with_policy(&test_plan(), crate::attach::CapturePolicy::Allowlisted);
        let zero = s.memory_lens();
        for row in [
            zero.param_combos,
            zero.attr_types,
            zero.by_module,
            zero.cgroup_mechanisms,
            zero.cgroup_retained_paths,
            zero.mechanisms,
            zero.templates,
            zero.logins,
            zero.cgroups,
            zero.mech_shapes,
            zero.reduced,
            zero.open,
            zero.active_ops,
            zero.next_pseudonym,
            zero.find_active,
            zero.pending,
            zero.detached,
            zero.inherited_ambiguous,
        ] {
            assert_eq!(row.len, 0);
        }
        assert!(s.memory_process_keys().is_empty());

        let process = ProcessKey::from_pid(4242);
        let session = SessionRef {
            module: ModuleId(0),
            handle: 10,
        };
        s.mechanisms.insert(0x250, MechStat::default());
        s.mechanisms
            .get_mut(&0x250)
            .expect("inserted row")
            .param_combos
            .insert((1, 2, 3, 4), 1);
        s.mechanisms
            .get_mut(&0x250)
            .expect("inserted row")
            .by_module
            .insert(ModuleId(0), MechCallStat::default());
        let mut template = TemplateStat::default();
        template.attr_types.insert(7);
        s.templates.insert((6, 0), template);
        s.logins.insert(1, 1);
        s.cgroups.insert(0xC0, CgroupStat::default());
        s.cgroups
            .get_mut(&0xC0)
            .expect("inserted row")
            .mechanisms
            .insert(0x250, MechCallStat::default());
        s.cgroup_retained_paths
            .insert(0xC0, "group/test.slice".to_string());
        s.mech_shapes.insert(0x250, 1);
        s.reduced_histories.insert(process);
        s.open.insert(
            (process, session),
            SessionInfo {
                pseudonym: 1,
                slot: 0,
                opened: Default::default(),
                fork_safe: false,
            },
        );
        s.active_ops.insert(
            (process, session, 1),
            Binding {
                mechanism: 0x250,
                fork_safe: false,
                unregistered: false,
                standard_layout: false,
            },
        );
        s.next_pseudonym.insert(process, 2);
        s.find_active.insert((process, session));
        let pending = Pending {
            event: ev(4242, 3, fnkind::SESSION_ARG0, 10, MECH_NONE, 0, 5),
            meta: SlotMeta {
                names: vec!["C_Sign".to_string()],
                aliased: false,
                semantics: p11scope_ebpf_common::SlotSemantics::COUNT_ONLY,
                function_id: None,
                fork_safe: false,
                module: ModuleId(0),
                module_ids: vec![ModuleId(0)],
                standard_layout: false,
            },
            started_ns: 0,
            sequence: 0,
        };
        s.pending.insert((process, session, 9), pending.clone());
        s.detached.insert(
            (ModuleId(0), 1, 2, 3, 4),
            Detached {
                pending,
                owner: Some((process, session)),
                process,
                collided: false,
            },
        );
        s.inherited_ambiguous.insert((process, session));

        let lens = s.memory_lens();
        assert_eq!(lens.param_combos.len, 1);
        assert_eq!(lens.attr_types.len, 1);
        assert_eq!(lens.by_module.len, 1);
        assert_eq!(lens.cgroup_mechanisms.len, 1);
        assert_eq!(lens.cgroup_retained_paths.len, 1);
        assert_eq!(lens.mechanisms.len, 1);
        assert_eq!(lens.templates.len, 1);
        assert_eq!(lens.logins.len, 1);
        assert_eq!(lens.cgroups.len, 1);
        assert_eq!(lens.mech_shapes.len, 1);
        assert_eq!(lens.reduced.len, 1);
        assert_eq!(lens.open.len, 1);
        assert_eq!(lens.active_ops.len, 1);
        assert_eq!(lens.next_pseudonym.len, 1);
        assert_eq!(lens.find_active.len, 1);
        assert_eq!(lens.pending.len, 1);
        assert_eq!(lens.detached.len, 1);
        assert_eq!(lens.inherited_ambiguous.len, 1);
        assert_eq!(s.memory_process_keys(), vec![process]);
    }

    #[test]
    fn memory_process_keys_includes_detached_only_process() {
        let mut s = State::with_policy(&test_plan(), crate::attach::CapturePolicy::Allowlisted);
        assert!(s.memory_process_keys().is_empty());
        // The process owns no R12 row anywhere else: only a floating
        // (ownerless, joinable) detached record names it.
        let process = ProcessKey::from_pid(4242);
        s.detached.insert(
            (ModuleId(0), 1, 2, 3, 4),
            Detached {
                pending: Pending {
                    event: ev(4242, 3, fnkind::SESSION_ARG0, 10, MECH_NONE, 0, 5),
                    meta: SlotMeta {
                        names: vec!["C_Sign".to_string()],
                        aliased: false,
                        semantics: p11scope_ebpf_common::SlotSemantics::COUNT_ONLY,
                        function_id: None,
                        fork_safe: false,
                        module: ModuleId(0),
                        module_ids: vec![ModuleId(0)],
                        standard_layout: false,
                    },
                    started_ns: 0,
                    sequence: 0,
                },
                owner: None,
                process,
                collided: false,
            },
        );
        assert_eq!(s.memory_process_keys(), vec![process]);
    }

    /// Blocker 2 twin: one dead-owned `next_pseudonym` row plus one
    /// live-owned `open` row. The sample builds one live-pid set and
    /// reports dead-owned ROW counts (not just processes) with bytes.
    #[test]
    fn memory_sample_counts_dead_owned_rows_per_map() {
        let mut s = State::with_policy(&test_plan(), crate::attach::CapturePolicy::Allowlisted);
        let dead = ProcessKey::from_pid(4242);
        let live = ProcessKey::from_pid(4343);
        s.next_pseudonym.insert(dead, 2);
        s.open.insert(
            (
                live,
                SessionRef {
                    module: ModuleId(0),
                    handle: 10,
                },
            ),
            SessionInfo {
                pseudonym: 1,
                slot: 0,
                opened: Default::default(),
                fork_safe: false,
            },
        );
        // One live pid set per pass: 4343 live, 4242 dead.
        let (live_count, dead_count, dead_lens, _sample_us) = s.memory_sample(&|pid| pid == 4343);
        assert_eq!((live_count, dead_count), (1, 1));
        assert_eq!(dead_lens.next_pseudonym_dead.len, 1);
        assert!(dead_lens.next_pseudonym_dead.bytes > 0);
        assert_eq!(dead_lens.open_dead.len, 0);
        assert_eq!(dead_lens.open_dead.bytes, 0);
        assert_eq!(dead_lens.reduced_dead.len, 0);
        // Pids collected directly as u32, no intermediate ProcessKey vec.
        let pids = s.memory_process_pids();
        assert_eq!(pids, BTreeSet::from([4242, 4343]));
    }

    #[test]
    fn policy_output_safe_rejected_init_is_not_a_mechanism_request() {
        let mut s = State::with_policy(&test_plan(), crate::attach::CapturePolicy::Allowlisted);
        let rejected = Event {
            mechanism: 0x251,
            rv: CkRv::ARGUMENTS_BAD.0,
            capture: capture::MECHANISM_VALUE,
            ..ev(100, 2, fnkind::INIT_WITH_MECH, 10, MECH_NONE, 0, 10)
        };
        s.observe(&rejected);

        assert!(s.mechanisms().is_empty());
    }

    #[test]
    fn policy_output_unsafe_rejected_init_keeps_legacy_request_attribution() {
        let mut s = State::with_policy(
            &test_plan(),
            crate::attach::CapturePolicy::UnsafeUnvalidatedMetadata,
        );
        let rejected = Event {
            mechanism: 0x251,
            rv: CkRv::ARGUMENTS_BAD.0,
            capture: capture::MECHANISM_VALUE,
            ..ev(100, 2, fnkind::INIT_WITH_MECH, 10, MECH_NONE, 0, 10)
        };
        s.observe(&rejected);

        assert_eq!(s.mechanisms()[&0x251].errors, 1);
    }

    #[test]
    fn policy_output_safe_mode_does_not_record_disabled_metadata() {
        let mut s = State::with_policy(&test_plan(), crate::attach::CapturePolicy::Allowlisted);
        s.observe(&ev_shape(
            100,
            10,
            0x1087,
            CkRv::OK.0,
            shape::GCM,
            (12, 0, 128),
        ));
        s.observe(&ev_template(
            100,
            &[0x01],
            1,
            p11scope_ebpf_common::attr_bool::TOKEN,
            p11scope_ebpf_common::attr_bool::TOKEN,
        ));

        assert!(s.templates().is_empty());
        assert!(s.mechanisms()[&0x1087].param_combos.is_empty());
        assert_eq!(s.shape_decode_failures(), 0);
        assert_eq!(s.total_shape_decode_failures(), 0);
    }

    #[test]
    fn vendor_mechanism_id_survives_verbatim() {
        let mut s = State::new(&test_plan());
        let vendor_id: u64 = 0x80001042;
        s.observe(&ev(100, 2, fnkind::INIT_WITH_MECH, 10, vendor_id, 0, 100));

        assert!(s.mechanisms().contains_key(&vendor_id));
        assert_eq!(format!("{vendor_id:#x}"), "0x80001042");
    }

    #[test]
    fn two_pids_do_not_share_pseudonyms_or_session_state() {
        let mut s = State::new(&test_plan());
        // Same raw handle value (5), different pids — must not collide.
        s.observe(&ev(100, 0, fnkind::OPEN_SESSION, 5, MECH_NONE, 0, 5));
        s.observe(&ev(200, 0, fnkind::OPEN_SESSION, 5, MECH_NONE, 0, 5));

        assert_eq!(s.sessions().opened, 2);
        assert_eq!(s.sessions().peak_concurrent, 2);
        // Each pid gets its own first-seen numbering, independently.
        assert_eq!(s.session_pseudonym(100, 0, 5), Some(1));
        assert_eq!(s.session_pseudonym(200, 0, 5), Some(1));

        // Closing pid 100's session must not touch pid 200's.
        s.observe(&ev(100, 1, fnkind::SESSION_ARG0, 5, MECH_NONE, 0, 5));
        assert_eq!(s.sessions().closed, 1);
        assert_eq!(s.unmatched_closes(), 0);

        // A second close from pid 100 on the same (already-closed) handle
        // is unmatched — it must not borrow pid 200's still-open session.
        s.observe(&ev(100, 1, fnkind::SESSION_ARG0, 5, MECH_NONE, 0, 5));
        assert_eq!(s.unmatched_closes(), 1);

        s.observe(&ev(200, 1, fnkind::SESSION_ARG0, 5, MECH_NONE, 0, 5));
        assert_eq!(s.sessions().closed, 2);
        assert_eq!(
            s.unmatched_closes(),
            1,
            "pid 200's valid close must not be miscounted"
        );
    }

    #[test]
    fn final_call_clears_the_active_operation() {
        let mut s = State::new(&test_plan());
        s.observe(&ev(100, 0, fnkind::OPEN_SESSION, 10, MECH_NONE, 0, 5));
        s.observe(&ev(100, 2, fnkind::INIT_WITH_MECH, 10, 0x250, 0, 100)); // C_SignInit
        s.observe(&ev(100, 4, fnkind::SESSION_ARG0, 10, MECH_NONE, 0, 50)); // C_SignFinal
        // No Init in between — this must now be an orphan.
        s.observe(&ev(100, 3, fnkind::SESSION_ARG0, 10, MECH_NONE, 0, 50)); // C_Sign

        let m = s.mechanisms().get(&0x250).unwrap();
        assert_eq!(m.calls, 2, "init + final, not the post-final orphan");
        assert_eq!(s.orphan_ops(), 1);
    }

    #[test]
    fn login_records_user_type_counts_only() {
        let mut s = State::new(&test_plan());
        s.observe(&login_ev(100, 1));
        s.observe(&login_ev(100, 0));
        s.observe(&login_ev(100, 1));

        assert_eq!(s.logins().get(&1), Some(&2));
        assert_eq!(s.logins().get(&0), Some(&1));
    }

    #[test]
    fn distinct_param_combos_are_recorded_with_their_own_counts() {
        let mut s = State::with_policy(
            &test_plan(),
            crate::attach::CapturePolicy::UnsafeUnvalidatedMetadata,
        );
        // Same mechanism, same combo, twice.
        s.observe(&ev_shape(
            100,
            10,
            0x0D,
            0,
            shape::RSA_PKCS_PSS,
            (0x270, 1, 32),
        ));
        s.observe(&ev_shape(
            100,
            10,
            0x0D,
            0,
            shape::RSA_PKCS_PSS,
            (0x270, 1, 32),
        ));
        // Same mechanism, a different salt length: a distinct combo, not an
        // average or a "latest wins" overwrite.
        s.observe(&ev_shape(
            100,
            10,
            0x0D,
            0,
            shape::RSA_PKCS_PSS,
            (0x270, 1, 64),
        ));

        let m = s.mechanisms().get(&0x0D).unwrap();
        assert_eq!(m.param_combos.len(), 2, "two distinct combos, not merged");
        assert_eq!(
            m.param_combos.get(&(shape::RSA_PKCS_PSS, 0x270, 1, 32)),
            Some(&2)
        );
        assert_eq!(
            m.param_combos.get(&(shape::RSA_PKCS_PSS, 0x270, 1, 64)),
            Some(&1)
        );
        assert_eq!(m.init_no_shape, 0);
    }

    #[test]
    fn shape_decode_failures_only_count_mechanisms_that_decoded_at_least_once() {
        let mut s = State::with_policy(
            &test_plan(),
            crate::attach::CapturePolicy::UnsafeUnvalidatedMetadata,
        );
        // Mechanism 0x1087 (GCM) decodes once, then fails to decode once —
        // the failure is now interesting evidence.
        s.observe(&ev_shape(100, 10, 0x1087, 0, shape::GCM, (12, 0, 128)));
        s.observe(&ev_shape(100, 10, 0x1087, 0, shape::NONE, (0, 0, 0)));
        // Mechanism 0x9999 never decodes at all — an ordinary id-only
        // mechanism, not a failure.
        s.observe(&ev_shape(100, 10, 0x9999, 0, shape::NONE, (0, 0, 0)));

        assert_eq!(s.shape_decode_failures(), 1);
        let gcm = s.mechanisms().get(&0x1087).unwrap();
        assert_eq!(gcm.init_no_shape, 1);
        let unshaped = s.mechanisms().get(&0x9999).unwrap();
        assert_eq!(unshaped.init_no_shape, 1);
        assert!(unshaped.param_combos.is_empty());
    }

    #[test]
    fn total_decode_failure_is_invisible_without_mech_shapes_but_visible_with_it() {
        let mut s = State::with_policy(
            &test_plan(),
            crate::attach::CapturePolicy::UnsafeUnvalidatedMetadata,
        );
        // 0x1087 has a published GCM shape, but every observed call fails
        // to decode — the total-failure case Finding 1 flagged.
        s.observe(&ev_shape(100, 10, 0x1087, 0, shape::NONE, (0, 0, 0)));
        s.observe(&ev_shape(100, 10, 0x1087, 0, shape::NONE, (0, 0, 0)));

        // Without set_mech_shapes, this mechanism looks identical to an
        // ordinary id-only mechanism — the old, narrower signal.
        assert_eq!(s.shape_decode_failures(), 0);
        assert_eq!(s.total_shape_decode_failures(), 0);

        // Once the published-shape set is known, both counters see it.
        s.set_mech_shapes(BTreeMap::from([(0x1087, shape::GCM)]));
        assert_eq!(s.shape_decode_failures(), 2, "both failed calls now count");
        assert_eq!(
            s.total_shape_decode_failures(),
            1,
            "one mechanism id, wholly failed - the completeness-gating count"
        );
    }

    #[test]
    fn mechanism_with_no_published_shape_never_counts_as_a_total_failure() {
        let mut s = State::with_policy(
            &test_plan(),
            crate::attach::CapturePolicy::UnsafeUnvalidatedMetadata,
        );
        s.observe(&ev_shape(100, 10, 0x9999, 0, shape::NONE, (0, 0, 0)));
        // 0x9999 is not in the diagnostic shape set at all.
        s.set_mech_shapes(BTreeMap::from([(0x1087, shape::GCM)]));

        assert_eq!(s.total_shape_decode_failures(), 0);
        assert_eq!(s.shape_decode_failures(), 0);
    }

    #[test]
    fn template_attribute_types_and_policy_booleans_render_the_tristate_unambiguously() {
        use p11scope_ebpf_common::attr_bool;

        let mut s = State::with_policy(
            &test_plan(),
            crate::attach::CapturePolicy::UnsafeUnvalidatedMetadata,
        );
        // Call 1: CKA_TOKEN (0x01) true, CKA_PRIVATE (0x02) present-but-false.
        s.observe(&ev_template(
            100,
            &[0x01, 0x02],
            2,
            attr_bool::TOKEN,
            attr_bool::TOKEN | attr_bool::PRIVATE,
        ));
        // Call 2: CKA_SIGN (0x108) never appears at all — must stay absent
        // from both true and false, not default to false.
        s.observe(&ev_template(
            100,
            &[0x01],
            1,
            attr_bool::TOKEN,
            attr_bool::TOKEN,
        ));

        let t = s.templates().get(&(6, 0)).expect("slot 6 recorded");
        assert_eq!(t.names, vec!["C_FindObjectsInit".to_string()]);
        assert!(!t.aliased);
        assert_eq!(t.attr_types, BTreeSet::from([0x01, 0x02]));
        assert_eq!(
            t.bools_true & attr_bool::TOKEN,
            attr_bool::TOKEN,
            "seen and true"
        );
        assert_eq!(
            t.bools_false & attr_bool::PRIVATE,
            attr_bool::PRIVATE,
            "seen and false"
        );
        assert_eq!(
            t.bools_true & attr_bool::SIGN,
            0,
            "never present - not true"
        );
        assert_eq!(
            t.bools_false & attr_bool::SIGN,
            0,
            "never present - not false either"
        );
        assert!(!t.truncated);
    }

    #[test]
    fn template_truncation_is_recorded_per_call_and_surfaced_by_the_aggregate_accessor() {
        let mut s = State::with_policy(
            &test_plan(),
            crate::attach::CapturePolicy::UnsafeUnvalidatedMetadata,
        );
        assert!(!s.templates_truncated(), "nothing observed yet");

        // attr_total (10) > attr_count (8, the MAX_ATTRS cap already applied
        // by ev_template's slice length) — a template longer than the cap.
        s.observe(&ev_template(100, &[0x01; 8], 10, 0, 0));

        assert!(s.templates_truncated());
        let t = s.templates().get(&(6, 0)).unwrap();
        assert!(t.truncated);
    }

    /// Sets `cgroup_id` on an already-built event — every other test
    /// helper hardcodes `cgroup_id: 0` since they predate this field
    /// mattering to anything.
    fn with_cgroup(mut e: Event, cgroup_id: u64) -> Event {
        e.cgroup_id = cgroup_id;
        e
    }
