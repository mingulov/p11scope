
    /// Unassigned vendor-block gap, the codebase's unknown-vendor
    /// sentinel: exact registry membership never admits it.
    const UNREGISTERED_SENTINEL: u64 = 0xCE53_43A9;

    #[test]
    fn unregistered_mechanism_id_is_listed_with_its_call_count() {
        // The per-mechanism stats path aggregates by verbatim id; an
        // id the BPF return path publishes with the unregistered bit
        // lands on a row with its call count, like any other value.
        let p = plan(&["C_SignInit"]);
        let mut state = State::new(&p);
        let mut first = mechanism(&p, "C_SignInit", 7, UNREGISTERED_SENTINEL, 0);
        first.capture |= capture::MECHANISM_UNREGISTERED;
        let mut second = first;
        second.duration_ns = 200;
        state.observe(&first);
        state.observe(&second);

        assert_eq!(state.mechanisms().len(), 1);
        let stat = &state.mechanisms()[&UNREGISTERED_SENTINEL];
        assert_eq!(stat.calls, 2);
        assert_eq!(stat.errors, 0);
    }

    #[test]
    fn unregistered_flag_is_sticky_once_observed() {
        // Membership is fixed per capture; if one id were ever observed
        // both ways, the row stays unregistered — surfacing the producer
        // inconsistency toward the evidence total, never hiding it.
        let p = plan(&["C_SignInit"]);
        let mut state = State::new(&p);
        let mut flagged = mechanism(&p, "C_SignInit", 7, UNREGISTERED_SENTINEL, 0);
        flagged.capture |= capture::MECHANISM_UNREGISTERED;
        state.observe(&flagged);
        state.observe(&mechanism(&p, "C_SignInit", 7, UNREGISTERED_SENTINEL, 0));
        assert!(state.mechanisms()[&UNREGISTERED_SENTINEL].unregistered);
    }

    #[test]
    fn wider_than_32bit_id_withheld_by_the_bound_leaves_no_row() {
        // The BPF return path publishes only ids <= 0xFFFFFFFF: a
        // wider word arrives without MECHANISM_VALUE (mechanism word
        // untouched, still MECH_NONE), and the seam must not fabricate
        // a row for it — the occurrence survives only in the evidence
        // total the BPF side bumped. Characterization guard for the
        // userspace half of withholding: it passes with and without
        // the bound, and fails if a row is ever fabricated from a
        // mechanism-less event.
        let p = plan(&["C_SignInit"]);
        let mut state = State::new(&p);
        let mut withheld = mechanism(&p, "C_SignInit", 7, MECH_NONE, 0);
        withheld.capture = (withheld.capture & !capture::MECHANISM_MASK) | capture::MECHANISM_NONE;
        state.observe(&withheld);

        assert!(state.mechanisms().is_empty());
        assert!(state.cgroups()[&withheld.cgroup_id].mechanisms.is_empty());
    }

    #[test]
    fn unregistered_mechanism_refused_by_state_budget_counts_a_disclosed_drop() {
        // The mechanisms map shares the capture's state key budget:
        // a refused unregistered id never appears, and the refusal is
        // counted in `semantic_state_drops` (rendered as semantic state
        // gaps, forcing PARTIAL), never silently dropped.
        let p = plan(&["C_SignInit"]);
        let mut state = State::with_limit(&p, 0);
        let mut init = mechanism(&p, "C_SignInit", 7, UNREGISTERED_SENTINEL, 0);
        init.capture |= capture::MECHANISM_UNREGISTERED;
        state.observe(&init);

        assert!(state.mechanisms().is_empty());
        assert!(state.semantic_evidence().semantic_state_drops > 0);
    }

    #[test]
    fn mechanism_table_caps_distinct_ids() {
        // The per-id table is bounded: past 256 distinct ids further ids
        // shed with an explicit overflow count instead of growing the table.
        let p = plan(&["C_SignInit"]);
        let mut state = State::new(&p);
        for i in 0..300u64 {
            state.observe(&mechanism(&p, "C_SignInit", 7, 0x1_0000 + i, 0));
        }
        assert_eq!(state.mechanisms().len(), MAX_MECHANISMS);
        // One overflow count per shed observation: 300 distinct ids, the
        // first 256 admitted, the remaining 44 shed.
        assert_eq!(state.semantic_evidence().mechanism_id_overflow, 44);
        assert!(
            state.mechanisms().contains_key(&0x1_0000),
            "first admitted id stays"
        );
        assert!(
            !state.mechanisms().contains_key(&(0x1_0000 + 299)),
            "last shed id keeps no row"
        );
    }

    #[test]
    fn mechanism_overflow_counts_repeat_sheds_without_new_rows() {
        // Repeat observations on admitted ids accumulate calls; repeat
        // observations on a shed id shed again — the count tracks shed
        // observations, not shed ids.
        let p = plan(&["C_SignInit"]);
        let mut state = State::new(&p);
        for i in 0..256u64 {
            state.observe(&mechanism(&p, "C_SignInit", 7, 0x1_0000 + i, 0));
        }
        assert_eq!(state.semantic_evidence().mechanism_id_overflow, 0);
        state.observe(&mechanism(&p, "C_SignInit", 7, 0x1_0000, 0));
        state.observe(&mechanism(&p, "C_SignInit", 7, 0x2_0000, 0));
        state.observe(&mechanism(&p, "C_SignInit", 7, 0x2_0000, 0));
        assert_eq!(state.mechanisms()[&0x1_0000].calls, 2);
        assert_eq!(state.mechanisms().len(), MAX_MECHANISMS);
        assert!(!state.mechanisms().contains_key(&0x2_0000));
        assert_eq!(state.semantic_evidence().mechanism_id_overflow, 2);
    }

    #[test]
    fn mechanism_cap_sheds_op_attributed_binding_after_init_shed() {
        // Twin of the init-path cap tests for the operations-path cap
        // site: a 257th id shed at init time still leaves its session
        // binding behind, and the later operational call attributed
        // through that binding must shed again — not grow a 257th row.
        let p = plan(&["C_SignInit", "C_Sign"]);
        let mut state = State::new(&p);
        for i in 0..256u64 {
            state.observe(&mechanism(&p, "C_SignInit", 7, 0x1_0000 + i, 0));
        }
        assert_eq!(state.mechanisms().len(), MAX_MECHANISMS);
        assert_eq!(state.semantic_evidence().mechanism_id_overflow, 0);

        // The 257th init sheds its row but binds the fresh session.
        state.observe(&mechanism(&p, "C_SignInit", 4242, 0x2_0000, 0));
        assert_eq!(state.mechanisms().len(), MAX_MECHANISMS);
        assert!(!state.mechanisms().contains_key(&0x2_0000));
        assert_eq!(state.semantic_evidence().mechanism_id_overflow, 1);

        // The operational call finds that binding (no orphan) and sheds
        // a second observation instead of adding a row.
        state.observe(&event(&p, "C_Sign", 4242, 0));
        assert_eq!(state.orphan_ops(), 0);
        assert_eq!(state.mechanisms().len(), MAX_MECHANISMS);
        assert!(!state.mechanisms().contains_key(&0x2_0000));
        assert_eq!(state.semantic_evidence().mechanism_id_overflow, 2);
    }

    /// Two providers sharing one process: slots 0/2 (`C_SignInit`/`C_Sign`)
    /// on module 0, slots 1/3 on module 1, each pair on its own pinned
    /// object — the seam per-provider mechanism attribution is recorded.
    fn two_module_plan() -> AttachPlan {
        let slot = |index: u32, name: &str, module: u32, object: u32, file_offset: u64| Slot {
            index,
            descriptor_index: crate::kinds::function_id(name).unwrap() + 1,
            object: crate::discovery::identity::PinnedObjectId(object),
            object_path: format!("/opt/p{module}.so"),
            file_offset,
            names: vec![name.into()],
            aliased: false,
            semantics: crate::kinds::descriptor(name).unwrap(),
            semantic_authorized: true,
            semantic_ambiguous: false,
            fork_safe: false,
            module_ids: vec![crate::plan::ModuleId(module)],
        };
        AttachPlan::from_slots(vec![
            slot(0, "C_SignInit", 0, 42, 0x10),
            slot(1, "C_SignInit", 1, 43, 0x10),
            slot(2, "C_Sign", 0, 42, 0x20),
            slot(3, "C_Sign", 1, 43, 0x20),
        ])
    }

    /// Two `C_SignInit` slots with no sole owner: slot 0 unclaimed,
    /// slot 1 claimed by two modules.
    fn unowned_plan() -> AttachPlan {
        let slot = |index: u32, module_ids: Vec<crate::plan::ModuleId>| Slot {
            index,
            descriptor_index: crate::kinds::function_id("C_SignInit").unwrap() + 1,
            object: crate::plan::TEST_PINNED_OBJECT,
            object_path: "/opt/p11.so".into(),
            file_offset: index as u64 * 0x10,
            names: vec!["C_SignInit".into()],
            aliased: false,
            semantics: crate::kinds::descriptor("C_SignInit").unwrap(),
            semantic_authorized: true,
            semantic_ambiguous: false,
            fork_safe: false,
            module_ids,
        };
        AttachPlan::from_slots(vec![
            slot(0, vec![]),
            slot(1, vec![crate::plan::ModuleId(0), crate::plan::ModuleId(1)]),
        ])
    }

    /// A mechanism-carrying event aimed at an explicit slot: two slots
    /// may share one name across providers, so name lookup alone cannot
    /// address them.
    fn mechanism_at(
        plan: &AttachPlan,
        name: &str,
        slot: u32,
        session: u64,
        mechanism_id: u64,
        rv: u64,
    ) -> Event {
        let mut ev = mechanism(plan, name, session, mechanism_id, rv);
        ev.slot = slot;
        ev
    }

    /// An operational event aimed at an explicit slot: no mechanism of
    /// its own, attributed through the session binding like
    /// [`event`] shapes it.
    fn op_at(plan: &AttachPlan, name: &str, slot: u32, session: u64, rv: u64) -> Event {
        let mut ev = event(plan, name, session, rv);
        ev.slot = slot;
        ev
    }

    #[test]
    fn mechanism_calls_and_errors_split_by_provider_module() {
        let p = two_module_plan();
        let mut state = State::new(&p);
        // Same session handle on both providers: sessions are
        // module-scoped, so each Init binds its own provider. Every
        // single-part `C_Sign` consumes its binding, so each op gets a
        // fresh Init first. Each observation lands on its own event's
        // slot module — Inits and ops alike.
        state.observe(&mechanism_at(&p, "C_SignInit", 0, 7, 0x1087, 0));
        state.observe(&op_at(&p, "C_Sign", 2, 7, 0));
        state.observe(&mechanism_at(&p, "C_SignInit", 0, 7, 0x1087, 0));
        state.observe(&op_at(&p, "C_Sign", 2, 7, CkRv::GENERAL_ERROR.0));
        state.observe(&mechanism_at(&p, "C_SignInit", 1, 7, 0x1087, 0));
        state.observe(&op_at(&p, "C_Sign", 3, 7, 0));

        let row = &state.mechanisms()[&0x1087];
        assert_eq!(row.calls, 6);
        assert_eq!(row.errors, 1);
        assert_eq!(row.by_module[&crate::plan::ModuleId(0)].calls, 4);
        assert_eq!(row.by_module[&crate::plan::ModuleId(0)].errors, 1);
        assert_eq!(row.by_module[&crate::plan::ModuleId(1)].calls, 2);
        assert_eq!(row.by_module[&crate::plan::ModuleId(1)].errors, 0);
    }

    #[test]
    fn mechanism_without_sole_owner_module_counts_row_only() {
        // Neither an unclaimed slot nor a doubly claimed slot names a
        // provider, and neither grows a provider cell. The unclaimed
        // slot's Init still counts in the capture-wide row; the doubly
        // claimed slot is count-only by construction
        // (`effective_semantics`), so it records nothing at all.
        let p = unowned_plan();
        let mut state = State::new(&p);
        state.observe(&mechanism_at(&p, "C_SignInit", 0, 7, 0x1087, 0));
        state.observe(&mechanism_at(&p, "C_SignInit", 1, 7, 0x1087, 0));

        let row = &state.mechanisms()[&0x1087];
        assert_eq!(row.calls, 1);
        assert!(
            row.by_module.is_empty(),
            "no sole owner, no provider cell: {row:?}"
        );
    }

    #[test]
    fn module_cells_share_the_state_key_budget() {
        // The provider breakdown takes its keys from the same shared
        // budget as every other semantic map: a refused cell records
        // nothing, counts a disclosed drop, and retained keys stay
        // within the limit. Limit 3 admits the history, cgroup and row
        // keys of the first event and refuses the module cell.
        let p = plan(&["C_SignInit"]);
        let mut state = State::with_limit(&p, 3);
        state.observe(&mechanism(&p, "C_SignInit", 7, 0x1087, 0));

        let row = state
            .mechanisms()
            .get(&0x1087)
            .expect("row admitted before its breakdown");
        assert_eq!(row.calls, 1);
        assert!(
            row.by_module.is_empty(),
            "refused cell records nothing: {row:?}"
        );
        assert!(state.semantic_evidence().semantic_state_drops > 0);
        assert!(
            state.retained_dynamic_keys() <= 3,
            "retained {} keys",
            state.retained_dynamic_keys()
        );
    }

    #[test]
    fn pending_mechanism_init_records_no_row_or_cell_until_completion() {
        // PENDING diverts to the async queue upstream of every
        // mechanism recorder (`observe_process`): the queued Init
        // records no row and no provider cell, and its completion is
        // recorded once with the final `rv`.
        let p = plan(&["C_SignInit", "C_AsyncComplete"]);
        let mut state = State::new(&p);
        state.observe(&mechanism(&p, "C_SignInit", 7, 0x1087, CkRv::PENDING.0));
        assert!(
            state.mechanisms().get(&0x1087).is_none(),
            "a PENDING Init queues, it does not record"
        );
        assert_eq!(state.pending_at_end(), 1);

        let mut complete = event(&p, "C_AsyncComplete", 7, CkRv::OK.0);
        complete.target_function = crate::kinds::function_id("C_SignInit").unwrap();
        complete.async_value = CkRv::OK.0;
        state.observe(&complete);

        assert_eq!(state.pending_at_end(), 0);
        let row = &state.mechanisms()[&0x1087];
        assert_eq!((row.calls, row.errors), (1, 0));
        let cell = &row.by_module[&crate::plan::ModuleId(0)];
        assert_eq!((cell.calls, cell.errors), (1, 0));
    }

    #[test]
    fn module_cell_refused_while_cgroup_cell_admitted() {
        // Limit-4 twin of `module_cells_share_the_state_key_budget`:
        // the first event admits history, cgroup, row and
        // cgroup-mechanism keys (1-4) and refuses only the module
        // cell, so the cgroup cell's presence plus the module cell's
        // absence pins module-specific refusal. The drop count stays
        // unpinned: `apply_init`'s binding admission also refuses.
        let p = plan(&["C_SignInit"]);
        let mut state = State::with_limit(&p, 4);
        state.observe(&mechanism(&p, "C_SignInit", 7, 0x1087, 0));

        let row = state
            .mechanisms()
            .get(&0x1087)
            .expect("row admitted before its breakdown");
        assert_eq!(row.calls, 1);
        assert!(
            row.by_module.is_empty(),
            "refused module cell records nothing: {row:?}"
        );
        let cgroup_cell = state.cgroups()[&0]
            .mechanisms
            .get(&0x1087)
            .expect("cgroup cell admitted before the module cell");
        assert_eq!((cgroup_cell.calls, cgroup_cell.errors), (1, 0));
        assert!(state.semantic_evidence().semantic_state_drops > 0);
        assert!(
            state.retained_dynamic_keys() <= 4,
            "retained {} keys",
            state.retained_dynamic_keys()
        );
    }

    #[test]
    fn purge_modules_drops_the_provider_breakdown_with_its_rows() {
        let p = two_module_plan();
        let mut state = State::new(&p);
        state.observe(&mechanism_at(&p, "C_SignInit", 0, 7, 0x1087, 0));
        state.observe(&mechanism_at(&p, "C_SignInit", 1, 7, 0x1087, 0));
        assert_eq!(state.mechanisms()[&0x1087].by_module.len(), 2);

        state.purge_modules(&BTreeSet::from([crate::plan::ModuleId(0)]));
        assert!(state.mechanisms().is_empty());

        state.observe(&mechanism_at(&p, "C_SignInit", 0, 7, 0x1087, 0));
        let row = &state.mechanisms()[&0x1087];
        assert_eq!(row.calls, 1);
        assert_eq!(row.by_module.len(), 1);
        assert_eq!(row.by_module[&crate::plan::ModuleId(0)].calls, 1);
    }

    #[test]
    fn history_loss_saturates_and_capacity_open_remains_observed() {
        let p = plan(&["C_OpenSession"]);
        let mut state = State::with_limit(&p, 0);
        state.observe_process(ProcessKey::history(1, 90, 0, 100), &open(&p, 7, 3));
        assert_eq!(state.sessions().opened, 1);
        assert_eq!(state.sessions().closed, 0);
        assert_eq!(state.sessions().peak_concurrent, 0);
        assert!(state.semantic_evidence().semantic_state_drops > 0);
        state.evidence.semantic_history_drops = u64::MAX;
        state.reject_history(&open(&p, 7, 3));
        assert_eq!(state.semantic_evidence().semantic_history_drops, u64::MAX);
        assert_eq!(state.sessions().opened, 1);
    }

    fn plan(names: &[&str]) -> AttachPlan {
        plan_with_fork(names, false)
    }

    /// Every slot in these single-module plans belongs to `ModuleId(0)`.
    fn sess(handle: u64) -> SessionRef {
        SessionRef {
            module: crate::plan::ModuleId(0),
            handle,
        }
    }

    fn plan_with_fork(names: &[&str], fork_safe: bool) -> AttachPlan {
        let mut plan = AttachPlan::from_slots(
            names
                .iter()
                .enumerate()
                .map(|(index, name)| Slot {
                    index: index as u32,
                    descriptor_index: crate::kinds::function_id(name).unwrap() + 1,
                    object: crate::plan::TEST_PINNED_OBJECT,
                    object_path: "/opt/p11.so".into(),
                    file_offset: index as u64 * 16,
                    names: vec![(*name).into()],
                    aliased: false,
                    semantics: crate::kinds::descriptor(name).unwrap(),
                    semantic_authorized: true,
                    semantic_ambiguous: false,
                    fork_safe,
                    module_ids: vec![crate::plan::ModuleId(0)],
                })
                .collect(),
        );
        plan.entries_seen = names.len();
        plan
    }

    fn event(plan: &AttachPlan, name: &str, session: u64, rv: u64) -> Event {
        let slot = plan
            .slots
            .iter()
            .find(|slot| slot.names == [name])
            .unwrap()
            .index;
        Event {
            ts_ns: 100,
            duration_ns: 10,
            pid_tgid: 100u64 << 32,
            session,
            mechanism: MECH_NONE,
            rv,
            slot,
            capture: capture::MECHANISM_NONE | capture::OUTPUT_NON_NULL,
            target_function: FUNCTION_NONE,
            ..Event::default()
        }
    }

    fn mechanism(plan: &AttachPlan, name: &str, session: u64, mechanism: u64, rv: u64) -> Event {
        Event {
            mechanism,
            capture: capture::MECHANISM_VALUE | capture::OUTPUT_NON_NULL,
            ..event(plan, name, session, rv)
        }
    }

    fn open(plan: &AttachPlan, session: u64, slot_id: u64) -> Event {
        Event {
            slot_id,
            ..event(plan, "C_OpenSession", session, CkRv::OK.0)
        }
    }

    #[test]
    fn concurrent_operations_and_unrelated_calls_never_cross_attribute() {
        let p = plan(&[
            "C_SignInit",
            "C_DigestInit",
            "C_Sign",
            "C_DigestUpdate",
            "C_GenerateRandom",
        ]);
        let mut state = State::new(&p);
        state.observe(&mechanism(&p, "C_SignInit", 7, 0x101, 0));
        state.observe(&mechanism(&p, "C_DigestInit", 7, 0x250, 0));
        state.observe(&event(&p, "C_GenerateRandom", 7, 0));
        state.observe(&event(&p, "C_Sign", 7, 0));
        state.observe(&event(&p, "C_DigestUpdate", 7, 0));

        assert_eq!(state.mechanisms()[&0x101].calls, 2);
        assert_eq!(state.mechanisms()[&0x250].calls, 2);
        assert_eq!(state.orphan_ops(), 0);
        assert!(!state.active_ops.contains_key(&(
            ProcessKey::from_pid(100),
            sess(7),
            operation::SIGN
        )));
        assert!(state.active_ops.contains_key(&(
            ProcessKey::from_pid(100),
            sess(7),
            operation::DIGEST
        )));
    }

    #[test]
    fn object_search_and_close_all_follow_their_own_lifecycle() {
        let p = plan(&[
            "C_OpenSession",
            "C_SignInit",
            "C_FindObjectsInit",
            "C_FindObjectsFinal",
            "C_SignFinal",
            "C_CloseAllSessions",
        ]);
        let mut state = State::new(&p);
        state.observe(&open(&p, 10, 1));
        state.observe(&open(&p, 20, 2));
        state.observe(&mechanism(&p, "C_SignInit", 10, 0x101, 0));
        state.observe(&event(&p, "C_FindObjectsInit", 10, 0));
        state.observe(&event(&p, "C_FindObjectsFinal", 10, 0));
        state.observe(&event(&p, "C_SignFinal", 10, 0));
        let mut close_all = event(&p, "C_CloseAllSessions", SESSION_NONE, 0);
        close_all.slot_id = 1;
        state.observe(&close_all);

        assert_eq!(state.mechanisms()[&0x101].calls, 2);
        assert_eq!(state.sessions().closed, 1);
        // Slot 0 is this plan's C_OpenSession.
        assert!(state.session_pseudonym(100, 0, 10).is_none());
        assert!(state.session_pseudonym(100, 0, 20).is_some());
    }

    #[test]
    fn init_null_unreadable_and_failure_rules_are_distinct() {
        let p = plan(&["C_SignInit", "C_Sign", "C_MessageSignInit"]);
        let process = ProcessKey::from_pid(100);
        let mut state = State::new(&p);
        state.observe(&mechanism(&p, "C_SignInit", 7, 0x101, 0));
        state.observe(&mechanism(
            &p,
            "C_SignInit",
            7,
            0x102,
            CkRv::OPERATION_ACTIVE.0,
        ));
        assert_eq!(
            state.active_ops[&(process, sess(7), operation::SIGN)].mechanism,
            0x101
        );

        let null_failed = Event {
            capture: capture::MECHANISM_NULL,
            ..event(&p, "C_SignInit", 7, CkRv::ARGUMENTS_BAD.0)
        };
        state.observe(&null_failed);
        assert!(
            state
                .active_ops
                .contains_key(&(process, sess(7), operation::SIGN))
        );

        let null_ok = Event {
            capture: capture::MECHANISM_NULL,
            ..event(&p, "C_SignInit", 7, 0)
        };
        state.observe(&null_ok);
        assert!(
            !state
                .active_ops
                .contains_key(&(process, sess(7), operation::SIGN))
        );

        state.observe(&mechanism(&p, "C_SignInit", 7, 0x103, 0));
        let unreadable = Event {
            capture: capture::MECHANISM_UNREADABLE,
            ..event(&p, "C_SignInit", 7, 0)
        };
        state.observe(&unreadable);
        assert!(
            !state
                .active_ops
                .contains_key(&(process, sess(7), operation::SIGN))
        );

        let invalid_null = Event {
            capture: capture::MECHANISM_NULL,
            ..event(&p, "C_MessageSignInit", 7, 0)
        };
        state.observe(&invalid_null);
        assert_eq!(state.semantic_evidence().semantic_capture_failures, 1);
    }

    #[test]
    fn output_and_update_termination_buckets_match_the_standard_contract() {
        let p = plan(&[
            "C_VerifyInit",
            "C_Verify",
            "C_VerifyRecoverInit",
            "C_VerifyRecover",
            "C_EncryptInit",
            "C_EncryptUpdate",
            "C_DigestInit",
            "C_DigestKey",
            "C_SignInit",
            "C_SignUpdate",
            "C_DigestEncryptUpdate",
        ]);
        let process = ProcessKey::from_pid(100);
        let mut state = State::new(&p);

        state.observe(&mechanism(&p, "C_VerifyInit", 7, 1, 0));
        state.observe(&event(&p, "C_Verify", 7, CkRv::BUFFER_TOO_SMALL.0));
        assert!(
            !state
                .active_ops
                .contains_key(&(process, sess(7), operation::VERIFY))
        );

        state.observe(&mechanism(&p, "C_VerifyRecoverInit", 7, 2, 0));
        let query = Event {
            capture: capture::OUTPUT_NULL,
            ..event(&p, "C_VerifyRecover", 7, 0)
        };
        state.observe(&query);
        assert!(
            state
                .active_ops
                .contains_key(&(process, sess(7), operation::VERIFY_RECOVER))
        );
        state.observe(&event(&p, "C_VerifyRecover", 7, 0));
        assert!(
            !state
                .active_ops
                .contains_key(&(process, sess(7), operation::VERIFY_RECOVER))
        );

        state.observe(&mechanism(&p, "C_EncryptInit", 7, 3, 0));
        state.observe(&event(&p, "C_EncryptUpdate", 7, CkRv::BUFFER_TOO_SMALL.0));
        assert!(
            state
                .active_ops
                .contains_key(&(process, sess(7), operation::ENCRYPT))
        );

        state.observe(&mechanism(&p, "C_DigestInit", 7, 4, 0));
        state.observe(&event(&p, "C_DigestKey", 7, CkRv::KEY_HANDLE_INVALID.0));
        assert!(
            state
                .active_ops
                .contains_key(&(process, sess(7), operation::DIGEST))
        );

        state.observe(&mechanism(&p, "C_SignInit", 7, 5, 0));
        state.observe(&event(&p, "C_SignUpdate", 7, CkRv::DATA_LEN_RANGE.0));
        assert!(
            !state
                .active_ops
                .contains_key(&(process, sess(7), operation::SIGN))
        );

        state.observe(&mechanism(&p, "C_SignInit", 7, 5, 0));
        state.observe(&event(
            &p,
            "C_DigestEncryptUpdate",
            7,
            CkRv::GENERAL_ERROR.0,
        ));
        assert!(
            state
                .active_ops
                .contains_key(&(process, sess(7), operation::DIGEST))
        );
        assert!(
            state
                .active_ops
                .contains_key(&(process, sess(7), operation::ENCRYPT))
        );
    }

    #[test]
    fn direct_key_mechanisms_and_keypair_template_roles_are_independent() {
        let names = [
            "C_GenerateKey",
            "C_GenerateKeyPair",
            "C_WrapKey",
            "C_UnwrapKey",
            "C_DeriveKey",
            "C_EncapsulateKey",
            "C_DecapsulateKey",
            "C_WrapKeyAuthenticated",
            "C_UnwrapKeyAuthenticated",
        ];
        let p = plan(&names);
        let mut state =
            State::with_policy(&p, crate::attach::CapturePolicy::UnsafeUnvalidatedMetadata);
        for (index, name) in names.iter().enumerate() {
            let mut ev = mechanism(&p, name, 7, 0x8000_0000 + index as u64, 0);
            if *name == "C_GenerateKeyPair" {
                ev.attr_types[0] = 0x104;
                ev.attr_count = 1;
                ev.attr_total = 1;
                ev.attr_types1[0] = 0x108;
                ev.attr_count1 = 1;
                ev.attr_total1 = 1;
            }
            state.observe(&ev);
        }
        assert_eq!(state.mechanisms().len(), names.len());
        assert!(state.active_ops.is_empty());
        assert_eq!(state.templates()[&(1, 0)].role, Some("public"));
        assert_eq!(state.templates()[&(1, 1)].role, Some("private"));
        assert!(state.templates()[&(1, 0)].attr_types.contains(&0x104));
        assert!(state.templates()[&(1, 1)].attr_types.contains(&0x108));
    }

    #[test]
    fn authentication_cancel_restore_and_reconciliation_are_explicit_evidence() {
        let p = plan(&[
            "C_OpenSession",
            "C_SignInit",
            "C_Sign",
            "C_Login",
            "C_Logout",
            "C_SessionCancel",
            "C_SetOperationState",
        ]);
        let process = ProcessKey::from_pid(100);
        let mut state = State::new(&p);
        state.observe(&open(&p, 7, 3));
        state.observe(&mechanism(&p, "C_SignInit", 7, 1, 0));

        let mut failed_login = event(&p, "C_Login", 7, CkRv::PIN_INCORRECT.0);
        failed_login.user_type = 1;
        state.observe(&failed_login);
        assert!(state.logins().is_empty());
        assert!(
            state
                .active_ops
                .contains_key(&(process, sess(7), operation::SIGN))
        );

        let mut context_login = event(&p, "C_Login", 7, 0);
        context_login.user_type = 2;
        state.observe(&context_login);
        assert!(
            state
                .active_ops
                .contains_key(&(process, sess(7), operation::SIGN))
        );

        let mut cancel = event(&p, "C_SessionCancel", 7, CkRv::OPERATION_CANCEL_FAILED.0);
        cancel.flags = CKF_SIGN | CKF_DIGEST;
        state.observe(&cancel);
        assert!(
            !state
                .active_ops
                .contains_key(&(process, sess(7), operation::SIGN))
        );
        assert_eq!(state.semantic_evidence().session_cancel_ambiguities, 1);

        state.observe(&mechanism(&p, "C_SignInit", 7, 2, 0));
        state.observe(&event(&p, "C_SetOperationState", 7, 0));
        assert!(
            !state
                .active_ops
                .contains_key(&(process, sess(7), operation::SIGN))
        );
        assert_eq!(state.semantic_evidence().operation_state_imports, 1);

        state.observe(&mechanism(&p, "C_SignInit", 7, 3, 0));
        state.observe(&event(&p, "C_Sign", 7, CkRv::OPERATION_NOT_INITIALIZED.0));
        assert_eq!(state.semantic_evidence().state_reconciliations, 1);

        state.observe(&mechanism(&p, "C_SignInit", 7, 4, 0));
        let mut login = event(&p, "C_Login", 7, 0);
        login.user_type = 1;
        state.observe(&login);
        assert_eq!(state.logins()[&1], 1);
        assert_eq!(state.semantic_evidence().auth_state_ambiguities, 1);
    }

    /// A successful context-specific `C_LoginUser` (user type 2) is the
    /// v3 spelling of the exempt `C_Login`/2 case: it authenticates one
    /// operation context and must preserve every session's operations
    /// on the slot — never the slot-wide clear a normal login applies.
    #[test]
    fn context_specific_login_user_preserves_slot_operations() {
        let p = plan(&["C_OpenSession", "C_SignInit", "C_Sign", "C_LoginUser"]);
        let process = ProcessKey::from_pid(100);
        let mut state = State::new(&p);
        state.observe(&open(&p, 7, 3));
        state.observe(&open(&p, 9, 3));
        state.observe(&mechanism(&p, "C_SignInit", 9, 1, 0));
        assert!(
            state
                .active_ops
                .contains_key(&(process, sess(9), operation::SIGN))
        );
        let mut login = event(&p, "C_LoginUser", 7, 0);
        login.user_type = 2;
        state.observe(&login);
        assert!(
            state
                .active_ops
                .contains_key(&(process, sess(9), operation::SIGN)),
            "a context-specific C_LoginUser on session 7 must not clear session 9's operation"
        );
        assert_eq!(state.semantic_evidence().auth_state_ambiguities, 0);
    }

    /// A `C_AsyncComplete` names only the function, never the async id,
    /// so two detached operations of one function owned by one session
    /// make the completion ambiguous: it is refused as an orphan with
    /// both records kept — never applied to the first match.
    #[test]
    fn ambiguous_async_completion_refuses_instead_of_completing_first() {
        let p = plan(&[
            "C_OpenSession",
            "C_SignInit",
            "C_AsyncGetID",
            "C_AsyncComplete",
        ]);
        let sign_init = crate::kinds::function_id("C_SignInit").unwrap();
        let mut state = State::new(&p);
        state.observe(&open(&p, 7, 3));
        state.observe(&mechanism(&p, "C_SignInit", 7, 0x101, CkRv::PENDING.0));
        let mut first_id = event(&p, "C_AsyncGetID", 7, CkRv::OK.0);
        first_id.target_function = sign_init;
        first_id.async_value = 42;
        state.observe(&first_id);
        state.observe(&mechanism(&p, "C_SignInit", 7, 0x102, CkRv::PENDING.0));
        let mut second_id = event(&p, "C_AsyncGetID", 7, CkRv::OK.0);
        second_id.target_function = sign_init;
        second_id.async_value = 43;
        state.observe(&second_id);
        assert_eq!(
            state.detached.len(),
            2,
            "two async ids of one function on one session"
        );
        assert_eq!(state.pending_at_end(), 2);

        let mut complete = event(&p, "C_AsyncComplete", 7, CkRv::OK.0);
        complete.target_function = sign_init;
        complete.async_value = CkRv::OK.0;
        state.observe(&complete);
        assert_eq!(
            state.detached.len(),
            2,
            "an ambiguous completion keeps both records"
        );
        assert_eq!(state.semantic_evidence().async_orphans, 1);
        assert!(
            state.mechanisms().is_empty(),
            "an ambiguous completion publishes neither operation"
        );
    }

    /// A live pending operation and a detached id of one function owned
    /// by one session make a completion just as ambiguous as two
    /// detached ids: it is refused as an orphan with both records kept
    /// — never applied pending-first.
    #[test]
    fn pending_and_detached_completion_refuses_instead_of_completing_pending() {
        let p = plan(&[
            "C_OpenSession",
            "C_SignInit",
            "C_AsyncGetID",
            "C_AsyncComplete",
        ]);
        let sign_init = crate::kinds::function_id("C_SignInit").unwrap();
        let mut state = State::new(&p);
        state.observe(&open(&p, 7, 3));
        state.observe(&mechanism(&p, "C_SignInit", 7, 0x101, CkRv::PENDING.0));
        let mut id = event(&p, "C_AsyncGetID", 7, CkRv::OK.0);
        id.target_function = sign_init;
        id.async_value = 42;
        state.observe(&id);
        state.observe(&mechanism(&p, "C_SignInit", 7, 0x102, CkRv::PENDING.0));
        assert_eq!(state.detached.len(), 1);
        assert_eq!(state.pending_at_end(), 2);

        let mut complete = event(&p, "C_AsyncComplete", 7, CkRv::OK.0);
        complete.target_function = sign_init;
        complete.async_value = CkRv::OK.0;
        state.observe(&complete);
        assert_eq!(
            state.pending_at_end(),
            2,
            "an ambiguous completion keeps the pending and detached records"
        );
        assert_eq!(state.detached.len(), 1);
        assert_eq!(state.semantic_evidence().async_orphans, 1);
        assert!(
            state.mechanisms().is_empty(),
            "an ambiguous completion publishes neither operation"
        );
    }
