
    #[test]
    fn async_pending_complete_detach_join_and_open_apply_once() {
        let p = plan(&[
            "C_OpenSession",
            "C_CloseSession",
            "C_SignInit",
            "C_SignFinal",
            "C_AsyncComplete",
            "C_AsyncGetID",
            "C_AsyncJoin",
        ]);
        let process = ProcessKey::from_pid(100);
        let mut state = State::new(&p);

        let mut pending_open = open(&p, 7, 3);
        pending_open.rv = CkRv::PENDING.0;
        pending_open.capture |= capture::ASYNC_SESSION;
        state.observe(&pending_open);
        assert_eq!(state.pending_at_end(), 1);
        let mut complete_open = event(&p, "C_AsyncComplete", 7, 0);
        complete_open.target_function = crate::kinds::function_id("C_OpenSession").unwrap();
        complete_open.async_value = CkRv::OK.0;
        state.observe(&complete_open);
        assert_eq!(state.sessions().opened, 1);
        assert_eq!(state.sessions().async_opened, 1);

        let mut pending_init = mechanism(&p, "C_SignInit", 7, 0x101, CkRv::PENDING.0);
        pending_init.ts_ns = 200;
        state.observe(&pending_init);
        let mut complete_init = event(&p, "C_AsyncComplete", 7, 0);
        complete_init.target_function = crate::kinds::function_id("C_SignInit").unwrap();
        // CK_ASYNC_DATA.ulValue is an output size, not the completed CK_RV.
        complete_init.async_value = CkRv::GENERAL_ERROR.0;
        complete_init.ts_ns = 300;
        state.observe(&complete_init);
        assert!(
            state
                .active_ops
                .contains_key(&(process, sess(7), operation::SIGN))
        );

        let mut pending_final = event(&p, "C_SignFinal", 7, CkRv::PENDING.0);
        pending_final.ts_ns = 400;
        state.observe(&pending_final);
        let mut get_id = event(&p, "C_AsyncGetID", 7, 0);
        get_id.target_function = crate::kinds::function_id("C_SignFinal").unwrap();
        get_id.async_value = 42;
        state.observe(&get_id);
        state.observe(&event(&p, "C_CloseSession", 7, 0));

        state.observe(&open(&p, 8, 3));
        let mut join = event(&p, "C_AsyncJoin", 8, 0);
        join.target_function = crate::kinds::function_id("C_SignFinal").unwrap();
        join.async_value = 42;
        state.observe(&join);
        let mut complete_final = event(&p, "C_AsyncComplete", 8, 0);
        complete_final.target_function = crate::kinds::function_id("C_SignFinal").unwrap();
        complete_final.async_value = CkRv::OK.0;
        complete_final.ts_ns = 500;
        state.observe(&complete_final);
        assert_eq!(state.pending_at_end(), 0);
        assert!(
            !state
                .active_ops
                .contains_key(&(process, sess(8), operation::SIGN))
        );

        state.observe(&complete_final);
        assert_eq!(state.semantic_evidence().async_orphans, 1);
    }

    /// HI-2: cross-CPU reorder can commit a session close ahead of an
    /// in-flight async GET_ID; the GET_ID must not destroy the pending op
    /// because the later completion still applies without `open`.
    #[test]
    fn async_get_id_after_close_keeps_the_op_completable() {
        let p = plan(&[
            "C_OpenSession",
            "C_CloseSession",
            "C_SignFinal",
            "C_AsyncGetID",
            "C_AsyncComplete",
        ]);
        let mut state = State::new(&p);

        state.observe(&open(&p, 7, 3));
        state.observe(&event(&p, "C_CloseSession", 7, 0));
        // Reordered: the op start arrives after the close committed.
        state.observe(&event(&p, "C_SignFinal", 7, CkRv::PENDING.0));
        assert_eq!(state.pending_at_end(), 1);

        let mut get_id = event(&p, "C_AsyncGetID", 7, 0);
        get_id.target_function = crate::kinds::function_id("C_SignFinal").unwrap();
        get_id.async_value = 42;
        state.observe(&get_id);
        assert_eq!(state.semantic_evidence().async_target_failures, 1);
        assert_eq!(
            state.pending_at_end(),
            1,
            "a GET_ID past close must not strand a completable op"
        );

        let mut complete = event(&p, "C_AsyncComplete", 7, 0);
        complete.target_function = crate::kinds::function_id("C_SignFinal").unwrap();
        complete.async_value = CkRv::OK.0;
        state.observe(&complete);
        assert_eq!(state.pending_at_end(), 0);
        assert_eq!(state.semantic_evidence().async_orphans, 0);
    }

    #[test]
    fn async_complete_uses_its_return_value_and_consumes_failed_completions() {
        let p = plan(&["C_SignInit", "C_AsyncComplete"]);
        let process = ProcessKey::from_pid(100);
        let mut state = State::new(&p);

        state.observe(&mechanism(&p, "C_SignInit", 7, 0x101, CkRv::PENDING.0));
        let mut complete = event(&p, "C_AsyncComplete", 7, CkRv::GENERAL_ERROR.0);
        complete.target_function = crate::kinds::function_id("C_SignInit").unwrap();
        complete.async_value = CkRv::OK.0;
        state.observe(&complete);

        assert_eq!(state.pending_at_end(), 0);
        assert!(
            !state
                .active_ops
                .contains_key(&(process, sess(7), operation::SIGN))
        );
        assert_eq!(state.mechanisms()[&0x101].errors, 1);
    }

    #[test]
    fn session_cancel_removes_detached_find_init() {
        let p = plan(&[
            "C_OpenSession",
            "C_FindObjectsInit",
            "C_AsyncGetID",
            "C_SessionCancel",
        ]);
        let mut state = State::new(&p);
        state.observe(&open(&p, 7, 3));
        state.observe(&event(&p, "C_FindObjectsInit", 7, CkRv::PENDING.0));

        let mut get_id = event(&p, "C_AsyncGetID", 7, CkRv::OK.0);
        get_id.target_function = crate::kinds::function_id("C_FindObjectsInit").unwrap();
        get_id.async_value = 42;
        state.observe(&get_id);
        assert_eq!(state.pending_at_end(), 1);

        let mut cancel = event(&p, "C_SessionCancel", 7, CkRv::OK.0);
        cancel.flags = CKF_FIND_OBJECTS;
        state.observe(&cancel);
        assert_eq!(state.pending_at_end(), 0);
    }

    #[test]
    fn conclusive_find_objects_error_clears_search_presence() {
        let p = plan(&["C_FindObjectsInit", "C_FindObjects"]);
        let process = ProcessKey::from_pid(100);
        let mut state = State::new(&p);
        state.observe(&event(&p, "C_FindObjectsInit", 7, CkRv::OK.0));
        assert!(state.find_active.contains(&(process, sess(7))));

        state.observe(&event(
            &p,
            "C_FindObjects",
            7,
            CkRv::OPERATION_NOT_INITIALIZED.0,
        ));
        assert!(!state.find_active.contains(&(process, sess(7))));
        assert_eq!(state.semantic_evidence().state_reconciliations, 1);
    }

    #[test]
    fn hostile_semantic_cardinality_is_bounded_and_reported() {
        let p = plan(&[
            "C_OpenSession",
            "C_SignInit",
            "C_GenerateKey",
            "C_Login",
            "C_FindObjectsInit",
        ]);
        let mut state = State::with_limit(&p, 12);
        for value in 0..100u64 {
            let mut opened = open(&p, value + 1, value);
            opened.cgroup_id = value;
            state.observe(&opened);

            let mut init = mechanism(&p, "C_SignInit", value + 1, value, 0);
            init.shape = shape::RSA_PKCS_PSS;
            init.p0 = value;
            state.observe(&init);

            let mut template = mechanism(&p, "C_GenerateKey", value + 1, value, 0);
            template.attr_types[0] = value;
            template.attr_count = 1;
            template.attr_total = 1;
            state.observe(&template);

            let mut login = event(&p, "C_Login", value + 1, 0);
            login.user_type = value as u32;
            state.observe(&login);
            state.observe(&event(&p, "C_FindObjectsInit", value + 1, 0));
        }

        assert!(state.semantic_evidence().semantic_state_drops > 0);
        assert!(
            state.retained_dynamic_keys() <= 12,
            "retained {} keys",
            state.retained_dynamic_keys()
        );
    }

    #[test]
    fn state_key_budget_meets_the_churn_floor() {
        // kind churn (451 pods) exhausted the 16,384 monotonic key
        // budget, so only 98 pods got cgroup rows: long runs must not
        // go blind, and the default budget floor is 262,144 keys per
        // capture. Reads the constructed default, so the wiring that
        // selects the limit is pinned too, not just the constant.
        let p = plan(&["C_Sign"]);
        let budget = State::new(&p).key_limit();
        assert!(
            budget >= 262_144,
            "default budget {budget} below the 262144 churn floor"
        );
    }

    #[test]
    fn churn_wave_admits_every_pod_cgroup_cell() {
        // Churn twin: 20,000 pods (one history + one cgroup key each)
        // must all fit the widened budget with zero refused
        // admissions. Fails on the 16,384 budget with drops and
        // missing rows, exactly the kind-churn blindness.
        let p = plan(&["C_Sign"]);
        let mut state = State::new(&p);
        const PODS: u64 = 20_000;
        for pod in 0..PODS {
            let mut call = event(&p, "C_Sign", pod + 1, CkRv::OK.0);
            call.pid_tgid = (1000 + pod) << 32;
            call.cgroup_id = pod;
            state.observe(&call);
        }
        assert_eq!(
            state.cgroups().len(),
            PODS as usize,
            "every churn pod keeps its cgroup row"
        );
        assert_eq!(
            state.semantic_evidence().semantic_state_drops,
            0,
            "a fitting churn wave refuses nothing"
        );
    }

    #[test]
    fn churn_past_the_widened_budget_still_counts_drops() {
        // Failure twin: past the widened budget the seam still refuses
        // honestly — refused cells record nothing and every refusal is
        // counted, never silently dropped.
        let p = plan(&["C_Sign"]);
        let mut state = State::new(&p);
        const PODS: u64 = 140_000;
        for pod in 0..PODS {
            let mut call = event(&p, "C_Sign", pod + 1, CkRv::OK.0);
            call.pid_tgid = (1000 + pod) << 32;
            call.cgroup_id = pod;
            state.observe(&call);
        }
        assert!(
            state.cgroups().len() < PODS as usize,
            "an over-budget wave cannot admit every row"
        );
        assert!(
            state.semantic_evidence().semantic_state_drops > 0,
            "over-budget refusals stay counted"
        );
        assert!(
            state.retained_dynamic_keys() <= MAX_STATE_KEYS,
            "retained {} keys over the {} budget",
            state.retained_dynamic_keys(),
            MAX_STATE_KEYS
        );
    }

    #[test]
    fn short_lived_session_churn_returns_live_state_keys() {
        // Retirement twin: churning short-lived sessions — each with
        // an operation and a find — must not consume the admission
        // budget: every close returns the session's live keys. Report
        // rows stay kept and counted, never evicted for budget. Fails
        // while retirement never gives keys back: 40 cycles need
        // ~120 live keys against a 12-key budget although at most one
        // session is ever live.
        let p = plan(&[
            "C_OpenSession",
            "C_CloseSession",
            "C_SignInit",
            "C_Sign",
            "C_FindObjectsInit",
            "C_FindObjectsFinal",
        ]);
        let mut state = State::with_limit(&p, 12);
        for session in 1..=40u64 {
            state.observe(&open(&p, session, 1));
            state.observe(&mechanism(&p, "C_SignInit", session, 0x101, 0));
            state.observe(&event(&p, "C_Sign", session, 0));
            state.observe(&event(&p, "C_FindObjectsInit", session, 0));
            state.observe(&event(&p, "C_FindObjectsFinal", session, 0));
            state.observe(&event(&p, "C_CloseSession", session, CkRv::OK.0));
        }
        assert_eq!(
            state.semantic_evidence().semantic_state_drops,
            0,
            "closed sessions return their keys, so churn refuses nothing"
        );
        assert!(state.open.is_empty(), "no session left live");
        assert!(state.active_ops.is_empty(), "no op left live");
        assert!(state.find_active.is_empty(), "no find left live");
        assert_eq!(
            state.cgroups().len(),
            1,
            "the cgroup report row stays kept, not evicted for budget"
        );
        assert_eq!(
            state.mechanisms().len(),
            1,
            "the mechanism report row stays kept"
        );
        assert_eq!(
            state.state_keys,
            state.retained_dynamic_keys(),
            "every retained key is counted exactly once"
        );
    }

    #[test]
    fn retiring_a_process_returns_its_live_state_keys() {
        // Process-exit twin: `retire_process` frees the process's open
        // sessions, active ops, find state and pseudonym counter, and
        // each freed entry returns its budget key — while history and
        // report rows stay kept and counted. Fails while retirement
        // never gives keys back: the freed keys stay spent.
        let p = plan(&["C_OpenSession", "C_SignInit", "C_FindObjectsInit"]);
        let process = ProcessKey::from_pid(100);
        let mut state = State::with_limit(&p, 12);
        state.observe(&open(&p, 7, 1));
        state.observe(&mechanism(&p, "C_SignInit", 7, 0x101, 0));
        state.observe(&event(&p, "C_FindObjectsInit", 7, 0));
        assert_eq!(
            state.state_keys, 9,
            "history + cgroup + open + counter + op + find + row + 2 cells"
        );
        state.retire_process(process);
        assert!(!state.has_process_state(process));
        assert_eq!(state.cgroups().len(), 1, "the cgroup row stays");
        assert_eq!(state.mechanisms().len(), 1, "the mechanism row stays");
        assert_eq!(
            state.state_keys, 5,
            "only history + cgroup + row + 2 cells stay counted"
        );
        assert_eq!(
            state.state_keys,
            state.retained_dynamic_keys(),
            "every retained key is counted exactly once"
        );
    }

    #[test]
    fn retire_processes_sweeps_each_process_like_retire_process() {
        // Batch twin for the exit path: one `retire_processes` call
        // frees every listed process's live maps exactly as
        // `retire_process` would — open, ops, finds, pending, detached
        // ids, ambiguous inherits, pseudonym counters — each open
        // session counts closed, and each `reduced_histories` entry is
        // removed. Fails while the batch retire is unwired: nothing is
        // swept and the count stays zero. The detached/ambiguous rows
        // are planted directly (no cheap observed path creates them);
        // exact key accounting stays pinned by the observed-only refund
        // twin.
        let p = plan(&["C_OpenSession", "C_SignInit", "C_Sign", "C_FindObjectsInit"]);
        let a = ProcessKey::from_pid(100);
        let b = ProcessKey::from_pid(101);
        let mut state = State::new(&p);
        state.observe(&open(&p, 7, 1));
        state.observe(&mechanism(&p, "C_SignInit", 7, 0x101, 0));
        state.observe(&event(&p, "C_FindObjectsInit", 7, 0));
        state.observe(&event(&p, "C_Sign", 7, CkRv::PENDING.0));
        // Orphan rows on never-opened handles: no open session covers
        // them, so only the batch retains free them.
        state.observe(&mechanism(&p, "C_SignInit", 99, 0x101, 0));
        state.observe(&event(&p, "C_FindObjectsInit", 98, 0));
        state.observe(&event(&p, "C_Sign", 97, CkRv::PENDING.0));
        let mut b_open = open(&p, 8, 1);
        b_open.pid_tgid = 101u64 << 32;
        state.observe(&b_open);
        let detached_pending = Pending {
            event: event(&p, "C_Sign", 7, 0),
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
        state.detached.insert(
            (ModuleId(0), 1, 2, 3, 4),
            Detached {
                pending: detached_pending.clone(),
                owner: Some((a, sess(7))),
                process: a,
                collided: false,
            },
        );
        // A floating id: ownerless and joinable, still the scope's own.
        state.detached.insert(
            (ModuleId(0), 5, 6, 7, 8),
            Detached {
                pending: detached_pending,
                owner: None,
                process: a,
                collided: false,
            },
        );
        state.inherited_ambiguous.insert((a, sess(7)));
        state.inherited_ambiguous.insert((a, sess(96)));
        assert!(state.has_process_state(a));
        assert!(state.has_process_state(b));
        assert_eq!(state.sessions().closed, 0);
        // Both the session-covered rows and the orphans exist before
        // the sweep; the post-sweep zeros below pin both paths.
        let before = state.memory_lens();
        assert_eq!(before.active_ops.len, 2);
        assert_eq!(before.find_active.len, 2);
        assert_eq!(before.pending.len, 2);
        assert_eq!(before.detached.len, 2);
        assert_eq!(before.inherited_ambiguous.len, 2);
        let swept = state.retire_processes(&BTreeSet::from([a, b]));
        assert_eq!(swept, 2, "both processes held swept state");
        assert!(!state.has_process_state(a));
        assert!(!state.has_process_state(b));
        assert_eq!(
            state.sessions().closed,
            2,
            "each open session counts closed"
        );
        let lens = state.memory_lens();
        for (name, len) in [
            ("R10", lens.reduced.len),
            ("open", lens.open.len),
            ("active_ops", lens.active_ops.len),
            ("next_pseudonym", lens.next_pseudonym.len),
            ("find_active", lens.find_active.len),
            ("pending", lens.pending.len),
            ("detached", lens.detached.len),
            ("inherited_ambiguous", lens.inherited_ambiguous.len),
        ] {
            assert_eq!(len, 0, "the batch sweep frees every {name} row");
        }
    }

    #[test]
    fn exit_then_history_retire_refunds_exactly_once() {
        // Refund twin: an exit retire plus a history retire of the same
        // key refunds the R10 entry exactly once — the batch removal
        // refunds only on actual removal — in both orders, and repeating
        // either retire refunds nothing further. The history path keeps
        // R10 (only the exit path frees it), so no second refund exists
        // to double-spend; the gate below pins the batch side.
        let p = plan(&["C_OpenSession", "C_SignInit"]);
        let process = ProcessKey::from_pid(100);
        for exit_first in [false, true] {
            let mut state = State::with_limit(&p, 64);
            state.observe(&open(&p, 7, 1));
            assert_eq!(
                state.state_keys, 4,
                "R10 + cgroup + open session + pseudonym counter"
            );
            assert!(state.reduced_histories.contains(&process));
            if exit_first {
                state.retire_processes(&BTreeSet::from([process]));
                state.retire_process(process);
            } else {
                state.retire_process(process);
                state.retire_processes(&BTreeSet::from([process]));
            }
            assert!(!state.has_process_state(process));
            assert!(
                !state.reduced_histories.contains(&process),
                "the exit path frees R10 in both orders"
            );
            assert_eq!(
                state.state_keys, 1,
                "only the cgroup report row stays counted"
            );
            assert_eq!(
                state.state_keys,
                state.retained_dynamic_keys(),
                "every retained key is counted exactly once"
            );
            let settled = state.state_keys;
            state.retire_processes(&BTreeSet::from([process]));
            state.retire_process(process);
            assert_eq!(
                state.state_keys, settled,
                "repeating a retire refunds nothing"
            );
        }
    }

    #[test]
    fn every_live_state_removal_returns_its_budget_key() {
        // Site twin: every path that drops live state — session
        // cancel, operation-state import, error reconciliation,
        // null-mechanism unbind, close-all, finalize, fork-ambiguity
        // decay and process exit — returns exactly the keys it frees.
        // Report rows stay kept and counted throughout. Fails while any
        // removal site spends budget without returning it.
        let p = plan(&[
            "C_OpenSession",
            "C_SignInit",
            "C_Sign",
            "C_FindObjectsInit",
            "C_SessionCancel",
            "C_SetOperationState",
            "C_CloseAllSessions",
            "C_Finalize",
        ]);
        let process = ProcessKey::from_pid(100);
        let child = ProcessKey::from_pid(101);
        let child2 = ProcessKey::from_pid(102);
        let mut state = State::with_limit(&p, 64);
        state.observe(&open(&p, 7, 1));
        state.observe(&mechanism(&p, "C_SignInit", 7, 0x101, 0));
        state.observe(&event(&p, "C_FindObjectsInit", 7, 0));
        // Fork-ambiguity decay: the retired child's entry frees
        // through the sweep, the observing child's through its event.
        state.fork_process(process, child);
        state.retire_process(child);
        state.fork_process(process, child2);
        state.observe_process(child2, &event(&p, "C_Sign", 7, 0));
        assert_eq!(state.semantic_evidence().fork_state_ambiguities, 1);
        // Cancel clears the op and the find.
        let mut cancel = event(&p, "C_SessionCancel", 7, CkRv::OK.0);
        cancel.flags = CKF_SIGN | CKF_FIND_OBJECTS;
        state.observe(&cancel);
        assert!(state.active_ops.is_empty());
        assert!(state.find_active.is_empty());
        // Operation-state import clears rebound ops.
        state.observe(&mechanism(&p, "C_SignInit", 7, 0x101, 0));
        state.observe(&event(&p, "C_SetOperationState", 7, 0));
        assert!(state.active_ops.is_empty());
        // Error reconciliation drops the rebound op.
        state.observe(&mechanism(&p, "C_SignInit", 7, 0x101, 0));
        state.observe(&event(&p, "C_Sign", 7, CkRv::OPERATION_NOT_INITIALIZED.0));
        assert!(state.active_ops.is_empty());
        // A null-mechanism bind failure unbinds the rebound op.
        state.observe(&mechanism(&p, "C_SignInit", 7, 0x101, 0));
        let null_ok = Event {
            capture: capture::MECHANISM_NULL,
            ..event(&p, "C_SignInit", 7, 0)
        };
        state.observe(&null_ok);
        assert!(state.active_ops.is_empty());
        // Close-all retires the session; finalize retires the reopened
        // module scope; process exit retires the rest.
        let mut close_all = event(&p, "C_CloseAllSessions", SESSION_NONE, 0);
        close_all.slot_id = 1;
        state.observe(&close_all);
        assert!(state.open.is_empty());
        state.observe(&open(&p, 9, 1));
        state.observe(&mechanism(&p, "C_SignInit", 9, 0x101, 0));
        state.observe(&event(&p, "C_Finalize", SESSION_NONE, 0));
        assert!(!state.has_process_state(process));
        state.retire_process(process);
        state.retire_process(child2);
        assert_eq!(
            state.semantic_evidence().semantic_state_drops,
            0,
            "returned keys keep this scale fitting"
        );
        assert_eq!(state.cgroups().len(), 1, "the cgroup row stays");
        assert_eq!(state.mechanisms().len(), 1, "the mechanism row stays");
        assert_eq!(
            state.state_keys, 7,
            "only 3 histories + cgroup + row + 2 cells stay counted"
        );
        assert_eq!(
            state.state_keys,
            state.retained_dynamic_keys(),
            "every retained key is counted exactly once"
        );
    }

    #[test]
    fn refused_hidden_ambiguity_purges_unchanged_second_owner_state() {
        assert_hidden_ambiguity_purges_unchanged_second_owner_state(false, false);
    }

    #[test]
    fn inactive_refused_hidden_ambiguity_purges_unchanged_second_owner_state() {
        assert_hidden_ambiguity_purges_unchanged_second_owner_state(true, false);
    }

    #[test]
    fn inactive_committed_hidden_ambiguity_purges_unchanged_second_owner_state() {
        assert_hidden_ambiguity_purges_unchanged_second_owner_state(true, true);
    }

    fn assert_hidden_ambiguity_purges_unchanged_second_owner_state(
        deactivate: bool,
        commit_shared: bool,
    ) {
        let a = ModuleId(0);
        let c = ModuleId(1);
        let process = ProcessKey::from_pid(100);
        let mut slots = plan(&[
            "C_OpenSession", // K, currently owned only by A.
            "C_OpenSession", // Unique C target used to open sessions.
            "C_SignInit",
            "C_SignFinal",
            "C_AsyncGetID",
            "C_CloseSession",
        ])
        .slots;
        for slot in &mut slots[1..] {
            slot.module_ids = vec![c];
        }
        let mut current = AttachPlan::from_slots(slots);
        current.entries_seen = 6;
        let descriptor = current.slots[0].descriptor_index;
        let mut state = State::new(&current);
        let mut tracer = crate::trace::Tracer::new(&current);

        state.observe_process(process, &open(&current, 10, 1));
        for session in [20, 21] {
            let mut opened = open(&current, session, 2);
            opened.slot = 1;
            state.observe_process(process, &opened);
        }
        state.observe_process(process, &mechanism(&current, "C_SignInit", 20, 0x101, 0));
        state.observe_process(
            process,
            &event(&current, "C_SignFinal", 20, CkRv::PENDING.0),
        );
        let mut get_id = event(&current, "C_AsyncGetID", 20, CkRv::OK.0);
        get_id.target_function = crate::kinds::function_id("C_SignFinal").unwrap();
        get_id.async_value = 42;
        state.observe_process(process, &get_id);
        state.observe_process(
            process,
            &event(&current, "C_SignFinal", 21, CkRv::PENDING.0),
        );

        assert!(state.has_scope_state(process, Some(a)));
        assert!(state.has_scope_state(process, Some(c)));
        assert!(!state.active_ops.is_empty());
        assert_eq!(state.pending.len(), 1);
        assert_eq!(state.detached.len(), 1);

        let mut shared = current.slots.clone();
        shared[0].descriptor_index = 0;
        shared[0].semantics = p11scope_ebpf_common::SlotSemantics::COUNT_ONLY;
        shared[0].semantic_authorized = false;
        shared[0].semantic_ambiguous = true;
        shared[0].module_ids = vec![a, c];
        let refused = AttachPlan::from_slots(shared);
        assert_eq!(refused.slots[0].descriptor_index, 0);
        if commit_shared {
            current = refused;
        } else {
            assert!(current.latch_ambiguity_from(&refused));
        }
        if deactivate {
            current.deactivate(0);
            assert!(!current.is_active(0));
        }

        state.sync_plan(&current);
        tracer.sync_plan(&current);

        assert_eq!(
            current.slots[0].descriptor_index,
            if commit_shared { 0 } else { descriptor }
        );
        if commit_shared {
            assert_eq!(current.slots[0].module_ids, [a, c]);
        } else {
            assert_eq!(current.slots[0].module_ids, [a]);
        }
        assert_eq!(current.module_of_slot(0), None);
        assert!(!state.has_scope_state(process, Some(a)));
        assert!(!state.has_scope_state(process, Some(c)));
        assert!(state.open.is_empty());
        assert!(state.active_ops.is_empty());
        assert!(state.pending.is_empty());
        assert!(state.detached.is_empty());
        assert_eq!(state.sessions(), SessionStats::default());
        assert!(!state.has_process_state(process));

        let reconciliations = state.semantic_evidence().state_reconciliations;
        state.sync_plan(&current);
        assert_eq!(
            state.semantic_evidence().state_reconciliations,
            reconciliations,
            "an already-latched snapshot does not purge again"
        );

        let line = tracer.on_event_process(
            &event(&current, "C_CloseSession", 20, CkRv::OK.0),
            process,
            &mut state,
        );
        assert!(!line.contains("sess#"), "stale C pseudonym leaked: {line}");
        assert!(!state.has_process_state(process));
    }

    #[test]
    fn cgroup_label_root_retains_sighting_path_across_removal() {
        use std::os::unix::fs::MetadataExt as _;
        // Churn twin: the cgroup exists at first sighting, then the pod
        // exits and its cgroup is removed; the retained path must still
        // name it at report time.
        let root = tempfile::tempdir().unwrap();
        let dir = root
            .path()
            .join("kubepods.slice")
            .join("kubepods-pod12345678_1234_abcd_9876_1234567890ab.slice")
            .join(format!("cri-containerd-{}.scope", "c".repeat(64)));
        std::fs::create_dir_all(&dir).unwrap();
        let id = std::fs::metadata(&dir).unwrap().ino();
        let p = plan(&["C_Sign"]);
        let mut state = State::new(&p);
        state.set_cgroup_label_root(root.path().to_path_buf());
        let mut ev = event(&p, "C_Sign", 7, CkRv::OK.0);
        ev.cgroup_id = id;
        state.observe(&ev);
        // The pod exits; its cgroup is removed before the report.
        std::fs::remove_dir_all(root.path().join("kubepods.slice")).unwrap();
        assert_eq!(
            state.retained_cgroup_path(id).as_deref(),
            Some(dir.strip_prefix(root.path()).unwrap().to_str().unwrap())
        );
    }

    #[test]
    fn cgroup_label_root_unset_retains_nothing() {
        // Healthy twin: without a label root the state keeps no paths;
        // report-time resolution behaves exactly as before.
        let p = plan(&["C_Sign"]);
        let mut state = State::new(&p);
        let mut ev = event(&p, "C_Sign", 7, CkRv::OK.0);
        ev.cgroup_id = 424242;
        state.observe(&ev);
        assert_eq!(state.retained_cgroup_path(424242), None);
        assert!(state.cgroups().contains_key(&424242));
    }

    #[test]
    fn reject_unadmitted_counts_calls_per_cgroup() {
        // Events whose process missed admission still count their
        // calls under their cgroup, marked unadmitted for the
        // per-pod missed grouping.
        let p = plan(&["C_Sign"]);
        let mut state = State::new(&p);
        let mut ev = event(&p, "C_Sign", 7, CkRv::OK.0);
        ev.event_type = p11scope_ebpf_common::event_type::CALL;
        ev.cgroup_id = 777;
        state.reject_unadmitted(&ev);
        state.reject_unadmitted(&ev);
        let row = &state.cgroups()[&777];
        assert_eq!(row.calls, 2);
        assert_eq!(row.unadmitted, 2);
    }

    #[test]
    fn reject_history_leaves_unadmitted_at_zero() {
        // Twin: the foreign-domain/non-CALL rejection path counts
        // calls but never marks them unadmitted.
        let p = plan(&["C_Sign"]);
        let mut state = State::new(&p);
        let mut ev = event(&p, "C_Sign", 7, CkRv::OK.0);
        ev.event_type = p11scope_ebpf_common::event_type::CALL;
        ev.cgroup_id = 778;
        state.reject_history(&ev);
        let row = &state.cgroups()[&778];
        assert_eq!(row.calls, 1);
        assert_eq!(row.unadmitted, 0);
    }
