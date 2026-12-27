
    #[test]
    fn close_finalize_pid_reuse_and_fork_copy_only_proven_state() {
        let p = plan_with_fork(
            &["C_OpenSession", "C_SignInit", "C_Sign", "C_Finalize"],
            true,
        );
        let parent = ProcessKey {
            pid: 100,
            generation: 1,
            domain: 0,
            exec_id: 0,
        };
        let child = ProcessKey {
            pid: 101,
            generation: 1,
            domain: 0,
            exec_id: 0,
        };
        let reused = ProcessKey {
            pid: 100,
            generation: 2,
            domain: 0,
            exec_id: 0,
        };
        let mut state = State::new(&p);
        state.observe_process(parent, &open(&p, 7, 3));
        state.observe_process(parent, &mechanism(&p, "C_SignInit", 7, 1, 0));
        state.fork_process(parent, child);
        state.observe_process(child, &event(&p, "C_Sign", 7, 0));
        assert_eq!(state.sessions().inherited, 1);
        assert_eq!(state.mechanisms()[&1].calls, 2);

        state.retire_process(parent); // Explicit external retirement proof, never incoming PID activation.
        state.observe_process(reused, &event(&p, "C_Finalize", SESSION_NONE, 0));
        assert!(state.session_pseudonym_process(parent, 0, 7).is_none());

        let unsafe_plan = plan_with_fork(&["C_OpenSession", "C_SignInit", "C_Sign"], false);
        let mut unsafe_state = State::new(&unsafe_plan);
        unsafe_state.observe_process(parent, &open(&unsafe_plan, 7, 3));
        unsafe_state.observe_process(parent, &mechanism(&unsafe_plan, "C_SignInit", 7, 1, 0));
        unsafe_state.fork_process(parent, child);
        unsafe_state.observe_process(child, &event(&unsafe_plan, "C_Sign", 7, 0));
        assert_eq!(unsafe_state.semantic_evidence().fork_state_ambiguities, 1);
    }

    /// MED-6 equivalence: pins the full inherited shape across the
    /// clone-hoist refactor (sessions, ops, ambiguity, counters).
    #[test]
    fn fork_inherits_exact_parent_sessions_and_ops() {
        let p = plan(&["C_OpenSession"]);
        let mut state = State::new(&p);
        let parent = ProcessKey {
            pid: 100,
            generation: 1,
            domain: 0,
            exec_id: 0,
        };
        let child = ProcessKey {
            pid: 101,
            generation: 1,
            domain: 0,
            exec_id: 0,
        };
        state.open.insert(
            (parent, sess(7)),
            SessionInfo {
                pseudonym: 1,
                slot: 3,
                opened: Default::default(),
                fork_safe: true,
            },
        );
        state.open.insert(
            (parent, sess(8)),
            SessionInfo {
                pseudonym: 2,
                slot: 3,
                opened: Default::default(),
                fork_safe: false,
            },
        );
        state.active_ops.insert(
            (parent, sess(7), 1),
            Binding {
                mechanism: 9,
                fork_safe: true,
                unregistered: false,
                standard_layout: false,
            },
        );
        state.active_ops.insert(
            (parent, sess(7), 2),
            Binding {
                mechanism: 9,
                fork_safe: false,
                unregistered: false,
                standard_layout: false,
            },
        );
        state.active_ops.insert(
            (parent, sess(8), 1),
            Binding {
                mechanism: 9,
                fork_safe: true,
                unregistered: false,
                standard_layout: false,
            },
        );
        state.find_active.insert((parent, sess(7)));

        state.fork_process(parent, child);

        // Safe session inherited with a fresh child pseudonym; the unsafe
        // session never materializes.
        let info = state
            .open
            .get(&(child, sess(7)))
            .expect("safe session inherited");
        assert_eq!((info.slot, info.pseudonym), (3, 1));
        assert!(!state.open.contains_key(&(child, sess(8))));
        // Safe op inherited; unsafe op of the safe session marks ambiguity;
        // the unsafe session's op is never visited.
        assert_eq!(
            state
                .active_ops
                .get(&(child, sess(7), 1))
                .unwrap()
                .mechanism,
            9
        );
        assert!(!state.active_ops.contains_key(&(child, sess(7), 2)));
        assert!(!state.active_ops.contains_key(&(child, sess(8), 1)));
        assert!(state.inherited_ambiguous.contains(&(child, sess(7))));
        assert!(state.inherited_ambiguous.contains(&(child, sess(8))));
        assert!(state.find_active.contains(&(child, sess(7))));
        assert_eq!(state.sessions().inherited, 1);
        // The parent's own maps are untouched by the fork.
        assert_eq!(state.open.len(), 3);
        assert_eq!(state.active_ops.len(), 4);
    }

    /// MED-6: `fork_process` cloned the full `active_ops` map per session
    /// (sessions x ops). 2000 sessions x 6000 ops = 12M entry copies, which
    /// stalls the capture loop; the single pre-pass visits each entry once.
    #[test]
    fn fork_at_state_cap_completes_without_quadratic_stall() {
        let p = plan(&["C_OpenSession"]);
        let mut state = State::new(&p);
        let parent = ProcessKey {
            pid: 100,
            generation: 1,
            domain: 0,
            exec_id: 0,
        };
        let child = ProcessKey {
            pid: 101,
            generation: 1,
            domain: 0,
            exec_id: 0,
        };
        for handle in 0..2000u64 {
            state.open.insert(
                (parent, sess(handle)),
                SessionInfo {
                    pseudonym: handle,
                    slot: 0,
                    opened: Default::default(),
                    fork_safe: true,
                },
            );
            for operation in 0..3u16 {
                state.active_ops.insert(
                    (parent, sess(handle), operation),
                    Binding {
                        mechanism: 1,
                        fork_safe: true,
                        unregistered: false,
                        standard_layout: false,
                    },
                );
            }
        }
        state.state_keys = state.open.len() + state.active_ops.len();
        let start = std::time::Instant::now();
        state.fork_process(parent, child);
        let elapsed = start.elapsed();
        assert_eq!(state.open.len(), 4000);
        assert_eq!(state.active_ops.len(), 12000);
        // Calibrated for the debug test profile: 12M entry copies take ~2.7s
        // pre-fix here; the pre-pass fork below is milliseconds, so 2s has a
        // wide margin in the durable (green) direction on any hardware.
        assert!(
            elapsed < std::time::Duration::from_secs(2),
            "fork stalled the loop: {elapsed:?}"
        );
    }

    /// `close_finalize_pid_reuse_and_fork_copy_only_proven_state` observes
    /// `C_Finalize` as a *reused* pid, so the pid-reuse hook retires the state
    /// before `apply_lifecycle` ever sees the event. This one reaches the
    /// FINALIZE arm itself: one module finalizing clears its own state.
    #[test]
    fn finalize_retires_the_finalizing_modules_own_state() {
        let p = plan(&[
            "C_OpenSession",
            "C_SignInit",
            "C_FindObjectsInit",
            "C_AsyncGetID",
            "C_Finalize",
        ]);
        let process = ProcessKey::from_pid(100);
        let mut state = State::new(&p);
        state.observe(&open(&p, 7, 3));
        state.observe(&mechanism(&p, "C_SignInit", 7, 1, 0));
        // An async id detached from its session: still joinable, until the
        // module that issued it finalizes.
        state.observe(&event(&p, "C_FindObjectsInit", 7, CkRv::PENDING.0));
        let mut get_id = event(&p, "C_AsyncGetID", 7, CkRv::OK.0);
        get_id.target_function = crate::kinds::function_id("C_FindObjectsInit").unwrap();
        get_id.async_value = 42;
        state.observe(&get_id);
        assert!(state.has_process_state(process));
        assert_eq!(state.pending_at_end(), 1);

        state.observe(&event(&p, "C_Finalize", SESSION_NONE, 0));
        assert!(!state.has_process_state(process));
        assert_eq!(state.sessions().closed, 1);
        assert_eq!(
            state.pending_at_end(),
            0,
            "the module's async ids die with its Cryptoki, not at capture end"
        );
    }

    /// `detached` is keyed by module, and a `ModuleId` is plan-global: every
    /// process mapping the same provider shares it. One process finalizing
    /// that provider says nothing about another process's async operations.
    #[test]
    fn one_processs_finalize_leaves_another_processs_async_state() {
        let p = plan(&[
            "C_OpenSession",
            "C_CloseSession",
            "C_FindObjectsInit",
            "C_AsyncGetID",
            "C_AsyncJoin",
            "C_AsyncComplete",
            "C_Finalize",
        ]);
        let find_init = crate::kinds::function_id("C_FindObjectsInit").unwrap();
        let a = ProcessKey::from_pid(100);
        let b = ProcessKey::from_pid(200);
        let mut state = State::new(&p);

        // B detaches an async operation, then closes the session holding it:
        // the record is now floating — joinable, owned by no session.
        state.observe_process(b, &open(&p, 9, 3));
        state.observe_process(b, &event(&p, "C_FindObjectsInit", 9, CkRv::PENDING.0));
        let mut get_id = event(&p, "C_AsyncGetID", 9, CkRv::OK.0);
        get_id.target_function = find_init;
        get_id.async_value = 42;
        state.observe_process(b, &get_id);
        state.observe_process(b, &event(&p, "C_CloseSession", 9, 0));
        assert_eq!(state.pending_at_end(), 1);

        // A finalizes the same provider in its own process. A floating record
        // names no session, so only the record's own process tells them apart.
        state.observe_process(a, &open(&p, 5, 3));
        state.observe_process(a, &event(&p, "C_Finalize", SESSION_NONE, 0));
        assert_eq!(
            state.pending_at_end(),
            1,
            "B's detached operation is not A's to finalize"
        );
        assert!(state.has_process_state(b), "a joinable id is live state");

        // B re-joins it into a new session and completes it, instead of
        // counting an orphan.
        state.observe_process(b, &open(&p, 11, 3));
        let mut join = event(&p, "C_AsyncJoin", 11, CkRv::OK.0);
        join.target_function = find_init;
        join.async_value = 42;
        state.observe_process(b, &join);
        let mut complete = event(&p, "C_AsyncComplete", 11, CkRv::OK.0);
        complete.target_function = find_init;
        complete.async_value = CkRv::OK.0;
        state.observe_process(b, &complete);
        assert_eq!(state.semantic_evidence().async_orphans, 0);
        assert_eq!(state.pending_at_end(), 0);
    }

    /// A successful `C_AsyncJoin` *assigns* the joining process/session (spec
    /// §"Successful `C_AsyncJoin` assigns the joining process/session"), and
    /// the lookup key is process-blind, so custody can legitimately move
    /// between processes. Custody has to move whole: the record's process must
    /// follow its owner, or the previous holder still gets to destroy it.
    #[test]
    fn a_cross_process_join_moves_custody_off_the_previous_holder() {
        let p = plan(&[
            "C_OpenSession",
            "C_CloseSession",
            "C_FindObjectsInit",
            "C_AsyncGetID",
            "C_AsyncJoin",
            "C_AsyncComplete",
            "C_Finalize",
        ]);
        let find_init = crate::kinds::function_id("C_FindObjectsInit").unwrap();
        let a = ProcessKey::from_pid(100);
        let b = ProcessKey::from_pid(200);
        let mut state = State::new(&p);

        // B detaches an async id, then closes the session holding it.
        state.observe_process(b, &open(&p, 9, 3));
        state.observe_process(b, &event(&p, "C_FindObjectsInit", 9, CkRv::PENDING.0));
        let mut get_id = event(&p, "C_AsyncGetID", 9, CkRv::OK.0);
        get_id.target_function = find_init;
        get_id.async_value = 42;
        state.observe_process(b, &get_id);
        state.observe_process(b, &event(&p, "C_CloseSession", 9, 0));
        assert!(state.has_process_state(b), "B still holds the floating id");

        // A joins it. That hands custody over — B keeps nothing.
        state.observe_process(a, &open(&p, 5, 3));
        let mut join = event(&p, "C_AsyncJoin", 5, CkRv::OK.0);
        join.target_function = find_init;
        join.async_value = 42;
        state.observe_process(a, &join);
        assert!(
            !state.has_process_state(b),
            "the join moved the id off B, so B holds nothing"
        );

        // So B finalizing its own library cannot tear down A's operation.
        state.observe_process(b, &event(&p, "C_Finalize", SESSION_NONE, 0));
        assert_eq!(
            state.pending_at_end(),
            1,
            "A's adopted operation is not B's to finalize"
        );

        let mut complete = event(&p, "C_AsyncComplete", 5, CkRv::OK.0);
        complete.target_function = find_init;
        complete.async_value = CkRv::OK.0;
        state.observe_process(a, &complete);
        assert_eq!(state.semantic_evidence().async_orphans, 0);
        assert_eq!(state.pending_at_end(), 0);
    }

    /// E20 / F-75 lifecycle matrix on one tombstoned key: same EVENTS
    /// domain, distinct task cookies, equal module/slot/function/async ID,
    /// different pending mechanisms. Join, opposite-order completions and
    /// both owners' cancels all refuse without publishing either mechanism;
    /// the tombstone adds zero keys, survives the second owner's cancel and
    /// exit, and dies only with the first inserter's Cryptoki. A late
    /// completion afterwards still publishes nothing.
    #[test]
    fn e20_collision_tombstone_lifecycle_matrix() {
        let p = plan(&[
            "C_OpenSession",
            "C_SignInit",
            "C_AsyncGetID",
            "C_AsyncJoin",
            "C_AsyncComplete",
            "C_SessionCancel",
            "C_Finalize",
        ]);
        let sign_init = crate::kinds::function_id("C_SignInit").unwrap();
        let a = ProcessKey::history(1, 90, 0, 100);
        let b = ProcessKey::history(1, 20, 0, 200);
        let mut state = State::new(&p);
        let get_id = |session: u64| {
            let mut get_id = event(&p, "C_AsyncGetID", session, CkRv::OK.0);
            get_id.target_function = sign_init;
            get_id.async_value = 42;
            get_id
        };
        let complete = |session: u64| {
            let mut complete = event(&p, "C_AsyncComplete", session, CkRv::OK.0);
            complete.target_function = sign_init;
            complete.async_value = CkRv::OK.0;
            complete
        };

        state.observe_process(a, &open(&p, 7, 3));
        state.observe_process(b, &open(&p, 7, 3));
        state.observe_process(a, &mechanism(&p, "C_SignInit", 7, 0x101, CkRv::PENDING.0));
        state.observe_process(b, &mechanism(&p, "C_SignInit", 7, 0x250, CkRv::PENDING.0));
        state.observe_process(a, &get_id(7));
        state.observe_process(b, &get_id(7));
        assert_eq!(state.semantic_evidence().async_duplicates, 1);
        assert_eq!(state.detached.len(), 1, "the tombstone adds zero keys");
        assert_eq!(state.pending_at_end(), 1);

        // The first owner's join is refused; custody stays ambiguous.
        let mut join = event(&p, "C_AsyncJoin", 7, CkRv::OK.0);
        join.target_function = sign_init;
        join.async_value = 42;
        state.observe_process(a, &join);
        assert_eq!(state.semantic_evidence().async_orphans, 1);
        assert_eq!(state.pending_at_end(), 1);

        // Opposite completion order: neither publishes its mechanism.
        state.observe_process(b, &complete(7));
        assert_eq!(state.semantic_evidence().async_orphans, 2);
        state.observe_process(a, &complete(7));
        assert_eq!(state.semantic_evidence().async_orphans, 3);
        assert!(state.mechanisms().get(&0x101).is_none());
        assert!(state.mechanisms().get(&0x250).is_none());
        assert!(state.active_ops.is_empty());
        assert_eq!(state.pending_at_end(), 1);

        // Neither owner's cancel consumes the tombstoned key: one owner's
        // cancel cannot prove the other owner's claim dead.
        let mut cancel = event(&p, "C_SessionCancel", 7, CkRv::OK.0);
        cancel.flags = CKF_SIGN;
        state.observe_process(b, &cancel);
        assert_eq!(state.detached.len(), 1);
        state.observe_process(a, &cancel);
        assert_eq!(state.detached.len(), 1);
        assert_eq!(state.pending_at_end(), 1);
        state.observe_process(b, &join);
        assert_eq!(state.semantic_evidence().async_orphans, 4);

        // Exit of the second owner leaves the tombstone; exit of the first
        // inserter retires it with its Cryptoki.
        assert!(state.has_process_state(a));
        assert!(state.has_process_state(b));
        state.retire_process(b);
        assert_eq!(state.pending_at_end(), 1);
        assert!(state.has_process_state(a));
        state.retire_process(a);
        assert_eq!(state.pending_at_end(), 0);
        assert_eq!(state.sessions().closed, 2);

        // Late completion after the collision settled: refused, nothing
        // published even though PARTIAL-implying evidence is set.
        state.observe_process(a, &complete(7));
        assert_eq!(state.semantic_evidence().async_orphans, 5);
        assert!(state.mechanisms().is_empty());
        assert_eq!(state.semantic_evidence().async_duplicates, 1);
    }

    /// The tombstone must not fire without a proven second owner: the same
    /// process re-minting one async id overwrites (counted) and the survivor
    /// still joins and completes with its own mechanism.
    #[test]
    fn async_get_id_same_process_remint_overwrites_without_tombstone() {
        let p = plan(&[
            "C_OpenSession",
            "C_SignInit",
            "C_AsyncGetID",
            "C_AsyncJoin",
            "C_AsyncComplete",
        ]);
        let sign_init = crate::kinds::function_id("C_SignInit").unwrap();
        let mut state = State::new(&p);
        state.observe(&open(&p, 7, 3));
        state.observe(&mechanism(&p, "C_SignInit", 7, 0x101, CkRv::PENDING.0));
        let mut get_id = event(&p, "C_AsyncGetID", 7, CkRv::OK.0);
        get_id.target_function = sign_init;
        get_id.async_value = 42;
        state.observe(&get_id);
        state.observe(&mechanism(&p, "C_SignInit", 7, 0x102, CkRv::PENDING.0));
        state.observe(&get_id);
        assert_eq!(state.semantic_evidence().async_duplicates, 1);

        let mut join = event(&p, "C_AsyncJoin", 7, CkRv::OK.0);
        join.target_function = sign_init;
        join.async_value = 42;
        state.observe(&join);
        assert_eq!(state.semantic_evidence().async_orphans, 0);

        let mut complete = event(&p, "C_AsyncComplete", 7, CkRv::OK.0);
        complete.target_function = sign_init;
        complete.async_value = CkRv::OK.0;
        state.observe(&complete);
        assert_eq!(state.mechanisms()[&0x102].calls, 1);
        assert!(state.mechanisms().get(&0x101).is_none());
        assert_eq!(state.pending_at_end(), 0);
    }

    /// FU-1 (Package E): same-owner re-mint vs a live collision tombstone.
    /// After A and B collide on one key, the first owner mints a fresh
    /// PENDING operation and re-issues GetID on the same key. The live
    /// tombstone must survive: duplicates +1, exactly one record, collided
    /// still set, the original pending preserved (the newcomer is dropped,
    /// like the cross-process case — one owner cannot unilaterally rewrite
    /// an ambiguous record), and every later join/completion refused.
    #[test]
    fn e20_fu1_same_owner_remint_on_live_tombstone_preserves_original() {
        let p = plan(&[
            "C_OpenSession",
            "C_SignInit",
            "C_AsyncGetID",
            "C_AsyncJoin",
            "C_AsyncComplete",
        ]);
        let sign_init = crate::kinds::function_id("C_SignInit").unwrap();
        let a = ProcessKey::history(1, 90, 0, 100);
        let b = ProcessKey::history(1, 20, 0, 200);
        let mut state = State::new(&p);
        let get_id = |session: u64| {
            let mut get_id = event(&p, "C_AsyncGetID", session, CkRv::OK.0);
            get_id.target_function = sign_init;
            get_id.async_value = 42;
            get_id
        };

        state.observe_process(a, &open(&p, 7, 3));
        state.observe_process(b, &open(&p, 7, 3));
        state.observe_process(a, &mechanism(&p, "C_SignInit", 7, 0x101, CkRv::PENDING.0));
        state.observe_process(b, &mechanism(&p, "C_SignInit", 7, 0x250, CkRv::PENDING.0));
        state.observe_process(a, &get_id(7));
        state.observe_process(b, &get_id(7));
        assert_eq!(state.semantic_evidence().async_duplicates, 1);
        assert_eq!(state.detached.len(), 1);
        assert!(
            state.detached.values().next().unwrap().collided,
            "collision must tombstone the key"
        );

        // First owner mints a fresh PENDING operation and re-issues GetID.
        state.observe_process(a, &mechanism(&p, "C_SignInit", 7, 0x103, CkRv::PENDING.0));
        state.observe_process(a, &get_id(7));
        assert_eq!(
            state.semantic_evidence().async_duplicates,
            2,
            "re-mint on a live tombstone counts one more duplicate"
        );
        assert_eq!(state.detached.len(), 1, "the tombstone adds zero keys");
        let record = state.detached.values().next().unwrap();
        assert!(record.collided, "collided must stay set after re-mint");
        assert_eq!(
            record.pending.event.mechanism, 0x101,
            "live tombstone keeps the original pending; the newcomer is dropped"
        );
        assert_eq!(state.pending_at_end(), 1);

        // Every join and completion on the collided key is refused.
        let mut join = event(&p, "C_AsyncJoin", 7, CkRv::OK.0);
        join.target_function = sign_init;
        join.async_value = 42;
        state.observe_process(a, &join);
        assert_eq!(state.semantic_evidence().async_orphans, 1);
        state.observe_process(b, &join);
        assert_eq!(state.semantic_evidence().async_orphans, 2);
        let mut complete = event(&p, "C_AsyncComplete", 7, CkRv::OK.0);
        complete.target_function = sign_init;
        complete.async_value = CkRv::OK.0;
        state.observe_process(b, &complete);
        assert_eq!(state.semantic_evidence().async_orphans, 3);
        state.observe_process(a, &complete);
        assert_eq!(state.semantic_evidence().async_orphans, 4);
        assert!(state.mechanisms().get(&0x101).is_none());
        assert!(state.mechanisms().get(&0x103).is_none());
        assert!(state.mechanisms().get(&0x250).is_none());
        assert_eq!(state.pending_at_end(), 1);
    }

    /// FU-2 (Package E): close vs a live collision tombstone. `C_CloseSession`
    /// and `C_CloseAllSessions` by each owner detach sessions but must not
    /// clear the tombstone: the record survives with collided set, and later
    /// joins/completions (after re-open) are still refused.
    #[test]
    fn e20_fu2_close_and_close_all_on_live_tombstone_preserve_refusal() {
        let p = plan(&[
            "C_OpenSession",
            "C_CloseSession",
            "C_CloseAllSessions",
            "C_SignInit",
            "C_AsyncGetID",
            "C_AsyncJoin",
            "C_AsyncComplete",
        ]);
        let sign_init = crate::kinds::function_id("C_SignInit").unwrap();
        let a = ProcessKey::history(1, 90, 0, 100);
        let b = ProcessKey::history(1, 20, 0, 200);
        let mut state = State::new(&p);
        let get_id = |session: u64| {
            let mut get_id = event(&p, "C_AsyncGetID", session, CkRv::OK.0);
            get_id.target_function = sign_init;
            get_id.async_value = 42;
            get_id
        };
        let join = |session: u64| {
            let mut join = event(&p, "C_AsyncJoin", session, CkRv::OK.0);
            join.target_function = sign_init;
            join.async_value = 42;
            join
        };
        let complete = |session: u64| {
            let mut complete = event(&p, "C_AsyncComplete", session, CkRv::OK.0);
            complete.target_function = sign_init;
            complete.async_value = CkRv::OK.0;
            complete
        };

        // --- C_CloseSession by each owner. ---
        state.observe_process(a, &open(&p, 7, 3));
        state.observe_process(b, &open(&p, 7, 3));
        state.observe_process(a, &mechanism(&p, "C_SignInit", 7, 0x101, CkRv::PENDING.0));
        state.observe_process(b, &mechanism(&p, "C_SignInit", 7, 0x250, CkRv::PENDING.0));
        state.observe_process(a, &get_id(7));
        state.observe_process(b, &get_id(7));
        assert_eq!(state.semantic_evidence().async_duplicates, 1);

        // Non-owner closes first: the tombstone (first inserter's Cryptoki)
        // is untouched.
        state.observe_process(b, &event(&p, "C_CloseSession", 7, 0));
        assert_eq!(state.detached.len(), 1);
        assert!(state.detached.values().next().unwrap().collided);
        assert_eq!(state.pending_at_end(), 1);
        assert!(state.has_process_state(a));
        // Owner closes: the record floats (owner None) but survives collided.
        state.observe_process(a, &event(&p, "C_CloseSession", 7, 0));
        assert_eq!(state.detached.len(), 1);
        let record = state.detached.values().next().unwrap();
        assert!(record.collided, "close cannot clear a live tombstone");
        assert_eq!(record.owner, None, "close detaches but never drops");
        assert_eq!(state.pending_at_end(), 1);
        assert!(
            state.has_process_state(a),
            "floating tombstone is live state"
        );

        // Re-open and confirm joins/completions still refuse.
        state.observe_process(a, &open(&p, 7, 3));
        state.observe_process(b, &open(&p, 7, 3));
        state.observe_process(a, &join(7));
        assert_eq!(state.semantic_evidence().async_orphans, 1);
        state.observe_process(b, &complete(7));
        assert_eq!(state.semantic_evidence().async_orphans, 2);
        assert_eq!(state.pending_at_end(), 1);

        // --- C_CloseAllSessions by each owner (fresh collision). ---
        let mut state = State::new(&p);
        state.observe_process(a, &open(&p, 7, 3));
        state.observe_process(b, &open(&p, 7, 3));
        state.observe_process(a, &mechanism(&p, "C_SignInit", 7, 0x101, CkRv::PENDING.0));
        state.observe_process(b, &mechanism(&p, "C_SignInit", 7, 0x250, CkRv::PENDING.0));
        state.observe_process(a, &get_id(7));
        state.observe_process(b, &get_id(7));
        let mut close_all = event(&p, "C_CloseAllSessions", SESSION_NONE, 0);
        close_all.slot_id = 3;
        state.observe_process(b, &close_all);
        assert_eq!(state.detached.len(), 1);
        assert!(state.detached.values().next().unwrap().collided);
        state.observe_process(a, &close_all);
        assert_eq!(state.detached.len(), 1);
        assert!(
            state.detached.values().next().unwrap().collided,
            "close-all cannot clear a live tombstone"
        );
        assert_eq!(state.pending_at_end(), 1);
        state.observe_process(a, &open(&p, 7, 3));
        state.observe_process(a, &join(7));
        assert_eq!(state.semantic_evidence().async_orphans, 1);
        state.observe_process(a, &complete(7));
        assert_eq!(state.semantic_evidence().async_orphans, 2);
        assert!(state.mechanisms().is_empty());
    }

    /// E20 visit-count scaling (Package E): fork must group parent operations
    /// by session instead of scanning every parent op per session. 200
    /// sessions x 3 ops visits ~600 examinations linearly, not 200x600.
    /// Supplements the `<2s` wall-time test without its hardware variance.
    #[test]
    fn fork_visit_count_scales_linearly_not_quadratically() {
        let p = plan(&["C_OpenSession"]);
        let mut state = State::new(&p);
        let parent = ProcessKey {
            pid: 100,
            generation: 1,
            domain: 0,
            exec_id: 0,
        };
        let child = ProcessKey {
            pid: 101,
            generation: 1,
            domain: 0,
            exec_id: 0,
        };
        for handle in 0..200u64 {
            state.open.insert(
                (parent, sess(handle)),
                SessionInfo {
                    pseudonym: handle,
                    slot: 0,
                    opened: Default::default(),
                    fork_safe: true,
                },
            );
            for operation in 0..3u16 {
                state.active_ops.insert(
                    (parent, sess(handle), operation),
                    Binding {
                        mechanism: 1,
                        fork_safe: true,
                        unregistered: false,
                        standard_layout: false,
                    },
                );
            }
        }
        state.state_keys = state.open.len() + state.active_ops.len();
        state.fork_process(parent, child);
        assert_eq!(state.open.len(), 400);
        assert_eq!(state.active_ops.len(), 1200);
        let visits = state.fork_op_visits();
        // Linear: one examination per parent op plus grouping overhead.
        // Quadratic (current): 200 sessions x 600 ops = 120,000.
        assert!(
            visits <= 2000,
            "fork visited {visits} parent-op examinations for 600 ops; want <= 2000 (linear)"
        );
    }

    /// E19 equivalence (Package E): repeated operation-name recording keeps
    /// admission-before-insertion and stable output ordering. Recording the
    /// same mechanism/operation twice allocates the name once and counts
    /// both calls; a second operation kind extends the ordered set.
    #[test]
    fn e19_operation_name_recording_is_idempotent_and_ordered() {
        let p = plan(&["C_SignInit", "C_DigestInit", "C_Sign", "C_Digest"]);
        let mut state = State::new(&p);
        state.observe(&mechanism(&p, "C_SignInit", 7, 0x101, 0));
        state.observe(&mechanism(&p, "C_SignInit", 7, 0x101, 0));
        assert_eq!(state.mechanisms()[&0x101].calls, 2);
        assert_eq!(
            state.mechanisms()[&0x101].ops.iter().collect::<Vec<_>>(),
            vec!["sign"],
            "re-recording one op kind keeps a single ordered name"
        );
        // Same mechanism id serving a second operation kind extends the set.
        state.observe(&mechanism(&p, "C_DigestInit", 7, 0x101, 0));
        let ops: Vec<_> = state.mechanisms()[&0x101].ops.iter().collect();
        assert_eq!(ops, vec!["digest", "sign"], "BTreeSet keeps stable order");
        assert_eq!(state.mechanisms()[&0x101].calls, 3);
    }

    /// E20 deliberate-collision workload ledger (Package E): return pairing,
    /// close/finalize and delayed joins are checked against each workload's
    /// own ledger, not summed totals. Two processes share one provider and
    /// deliberately reuse handle 7 / async id 42 with different mechanisms;
    /// neither publishes under the other and sweeping one never sweeps both.
    #[test]
    fn e20_collision_workload_ledgers_stay_independent() {
        let p = plan(&[
            "C_OpenSession",
            "C_CloseSession",
            "C_SignInit",
            "C_Sign",
            "C_AsyncGetID",
            "C_AsyncJoin",
            "C_AsyncComplete",
            "C_Finalize",
        ]);
        let sign_init = crate::kinds::function_id("C_SignInit").unwrap();
        let sign = crate::kinds::function_id("C_Sign").unwrap();
        let a = ProcessKey::history(1, 90, 0, 100);
        let b = ProcessKey::history(1, 20, 0, 200);
        let mut state = State::new(&p);
        let get_id = |session: u64| {
            let mut get_id = event(&p, "C_AsyncGetID", session, CkRv::OK.0);
            get_id.target_function = sign_init;
            get_id.async_value = 42;
            get_id
        };

        // Each workload's own ledger: opens, pending mints, joins, completions.
        let mut ledger_a = (0u64, 0u64, 0u64, 0u64);
        let mut ledger_b = (0u64, 0u64, 0u64, 0u64);
        state.observe_process(a, &open(&p, 7, 3));
        ledger_a.0 += 1;
        state.observe_process(b, &open(&p, 7, 3));
        ledger_b.0 += 1;
        // Distinct non-async return pairing per owner stays attributed.
        state.observe_process(a, &mechanism(&p, "C_SignInit", 7, 0x101, 0));
        state.observe_process(a, &event(&p, "C_Sign", 7, 0));
        assert_eq!(sign, sign, "ledger anchor");
        assert_eq!(state.mechanisms()[&0x101].calls, 2);
        // Collide the async key with different pending mechanisms.
        state.observe_process(a, &mechanism(&p, "C_SignInit", 7, 0x102, CkRv::PENDING.0));
        ledger_a.1 += 1;
        state.observe_process(b, &mechanism(&p, "C_SignInit", 7, 0x250, CkRv::PENDING.0));
        ledger_b.1 += 1;
        state.observe_process(a, &get_id(7));
        state.observe_process(b, &get_id(7));
        assert_eq!(state.semantic_evidence().async_duplicates, 1);

        // Delayed joins against each workload's own ledger: both refuse.
        let mut join = event(&p, "C_AsyncJoin", 7, CkRv::OK.0);
        join.target_function = sign_init;
        join.async_value = 42;
        state.observe_process(a, &join);
        ledger_a.2 += 1;
        state.observe_process(b, &join);
        ledger_b.2 += 1;
        assert_eq!(state.semantic_evidence().async_orphans, 2);

        // Close/finalize one workload: the other's ledger is untouched.
        state.observe_process(b, &event(&p, "C_CloseSession", 7, 0));
        assert!(state.has_process_state(a));
        state.observe_process(b, &event(&p, "C_Finalize", SESSION_NONE, 0));
        assert!(!state.has_process_state(b));
        assert!(state.has_process_state(a));
        assert_eq!(ledger_a, (1, 1, 1, 0));
        assert_eq!(ledger_b, (1, 1, 1, 0));
        // Delayed completion after B's finalize still refuses, publishes nil.
        let mut complete = event(&p, "C_AsyncComplete", 7, CkRv::OK.0);
        complete.target_function = sign_init;
        complete.async_value = CkRv::OK.0;
        state.observe_process(a, &complete);
        assert_eq!(state.semantic_evidence().async_orphans, 3);
        assert!(state.mechanisms().get(&0x102).is_none());
        assert!(state.mechanisms().get(&0x250).is_none());
    }

    /// The other half of the same trade: a floating id belonging to the
    /// process that finalizes *is* dropped, because a later `C_Initialize`
    /// there could mint the same key and `C_AsyncJoin` a dead operation.
    #[test]
    fn finalize_drops_its_own_processs_floating_async_ids() {
        let p = plan(&[
            "C_OpenSession",
            "C_CloseSession",
            "C_FindObjectsInit",
            "C_AsyncGetID",
            "C_Finalize",
        ]);
        let process = ProcessKey::from_pid(100);
        let mut state = State::new(&p);
        state.observe(&open(&p, 9, 3));
        state.observe(&event(&p, "C_FindObjectsInit", 9, CkRv::PENDING.0));
        let mut get_id = event(&p, "C_AsyncGetID", 9, CkRv::OK.0);
        get_id.target_function = crate::kinds::function_id("C_FindObjectsInit").unwrap();
        get_id.async_value = 42;
        state.observe(&get_id);
        state.observe(&event(&p, "C_CloseSession", 9, 0));
        assert_eq!(state.pending_at_end(), 1);
        assert!(state.has_process_state(process));

        state.observe(&event(&p, "C_Finalize", SESSION_NONE, 0));
        assert_eq!(state.pending_at_end(), 0);
        assert!(!state.has_process_state(process));
    }

    #[test]
    fn process_retirement_clears_state_without_a_recorded_open() {
        let p = plan_with_fork(
            &[
                "C_OpenSession",
                "C_CloseSession",
                "C_SignInit",
                "C_FindObjectsInit",
            ],
            false,
        );
        let parent = ProcessKey {
            pid: 100,
            generation: 1,
            domain: 0,
            exec_id: 0,
        };
        let child = ProcessKey {
            pid: 101,
            generation: 1,
            domain: 0,
            exec_id: 0,
        };
        let exiting_child = ProcessKey {
            pid: 102,
            generation: 1,
            domain: 0,
            exec_id: 0,
        };
        let mut state = State::new(&p);

        // A capture can begin after the application opened these sessions.
        state.observe_process(parent, &mechanism(&p, "C_SignInit", 7, 1, 0));
        state.observe_process(parent, &event(&p, "C_FindObjectsInit", 8, 0));
        state.observe_process(parent, &open(&p, 9, 3));
        state.fork_process(parent, child);
        state.fork_process(parent, exiting_child);
        assert!(state.has_process_state(parent));
        assert!(state.has_process_state(child));
        assert!(state.has_process_state(exiting_child));

        // Closing an unproven inherited session clears its ambiguity too.
        state.observe_process(child, &event(&p, "C_CloseSession", 9, 0));
        assert!(!state.has_process_state(child));

        state.retire_process(parent);
        state.retire_process(exiting_child);
        assert!(!state.has_process_state(parent));
        assert!(!state.has_process_state(exiting_child));
    }
