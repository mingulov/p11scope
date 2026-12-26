
    fn call(function: &str, session: u64, rv: u64, ts_ns: u64) -> SemanticCall {
        SemanticCall {
            function: function.into(),
            rv,
            session,
            ts_ns,
            ..SemanticCall::default()
        }
    }

    fn init_call(function: &str, session: u64, mechanism: u64, ts_ns: u64) -> SemanticCall {
        SemanticCall {
            function: function.into(),
            session,
            mechanism,
            capture: p11scope_ebpf_common::capture::MECHANISM_VALUE
                | p11scope_ebpf_common::capture::OUTPUT_NON_NULL,
            ts_ns,
            ..SemanticCall::default()
        }
    }

    fn origin(function: &str, session: u64, ts_ns: u64) -> EffectOrigin {
        EffectOrigin {
            function: function.into(),
            session,
            ts_ns,
        }
    }

    fn joint_feed() -> JointStaging {
        JointStaging::select_joint_for_test()
    }

    fn unknown_sums(keyuse: &KeyUseReducer) -> [u64; 4] {
        let mut sums = [0u64; 4];
        for row in keyuse.unknown_counters().iter() {
            sums[0] += row.completed;
            sums[1] += row.failed;
            sums[2] += row.cancelled;
            sums[3] += row.unknown;
        }
        sums
    }

    #[test]
    fn feed_disposal_finalize_with_65_truncated_opens_is_resumable() {
        let pool = SemanticResourcePool::default();
        let mut ledger = StagingLedger::with_resources(pool.reserver());
        ledger.prepare_capacity().unwrap();
        let mut fallback = StagingLedger::with_resources(pool.reserver());
        fallback.prepare_capacity().unwrap();
        let mut feed = joint_feed();
        let instance =
            crate::discovery::caller_registry::instance_input::RegistryInstanceId::from_raw(7);
        for position in 1..=65u64 {
            let session = 1000 + position;
            feed.stage(
                init_call("C_SignInit", session, 0x000d, 100 + position),
                origin("C_SignInit", session, 100 + position),
                position,
                &mut ledger,
            )
            .unwrap();
        }
        assert_eq!(feed.staged_len(), 65);
        let mut cursor = FeedDisposalCursor::new(instance, true);
        let mut keyuse = KeyUseReducer::new();
        let mut polls = 0;
        let mut max_spent = 0;
        let mut sum_spent = 0;
        let mut sum_reads = 0;
        loop {
            ledger.reset_test_leaf_reads_for_test();
            ledger.reset_test_slot_visits_for_test();
            fallback.reset_test_leaf_reads_for_test();
            fallback.reset_test_slot_visits_for_test();
            let mut gate = LeafBudget::new(64);
            let done = cursor.poll(
                &mut feed,
                &mut ledger,
                Some(&mut fallback),
                &mut keyuse,
                &mut gate,
            );
            let spent = gate.spent();
            let reads = ledger.test_leaf_reads_for_test()
                + ledger.test_slot_visits_for_test()
                + fallback.test_leaf_reads_for_test()
                + fallback.test_slot_visits_for_test();
            assert!(spent <= 64, "poll {polls} spent {spent} above 64");
            assert!(
                reads <= spent,
                "poll {polls} reads {reads} above debited {spent}"
            );
            max_spent = max_spent.max(spent);
            sum_spent += spent;
            sum_reads += reads;
            polls += 1;
            if done {
                break;
            }
            assert!(polls < 512, "the 65-open disposal must complete");
        }
        assert!(polls > 2, "65 opens need several credits, got {polls}");
        assert_eq!(max_spent, 64, "at least one full credit is exercised");
        assert!(sum_reads <= sum_spent);
        assert_eq!(feed.staged_len(), 0);
        assert_eq!(feed.history_disposed(), 65);
        assert_eq!(unknown_sums(&keyuse)[3], 65, "65 truncated Unknown rows");
        assert_eq!(unknown_sums(&keyuse)[2], 0, "no Cancelled rows here");
        assert_eq!(ledger.staged(), 0, "every H9 released");
        assert_eq!(
            fallback.census(),
            0,
            "every fallback association released exactly once"
        );
    }

    /// Disposal is conservative unbound: without seal evidence the
    /// Started drain carries `internal=false` always, so disposed
    /// heads (including NSS self-test inner calls after a void) read
    /// `unbound`-family reasons, never `same_thread_nested`.
    #[test]
    fn feed_disposal_is_conservative_unbound_never_nested() {
        let pool = SemanticResourcePool::default();
        let mut ledger = StagingLedger::with_resources(pool.reserver());
        ledger.prepare_capacity().unwrap();
        let mut fallback = StagingLedger::with_resources(pool.reserver());
        fallback.prepare_capacity().unwrap();
        let mut feed = joint_feed();
        let instance =
            crate::discovery::caller_registry::instance_input::RegistryInstanceId::from_raw(31);
        for position in 1..=4u64 {
            let session = 3000 + position;
            feed.stage(
                init_call("C_SignInit", session, 0x000d, 100 + position),
                origin("C_SignInit", session, 100 + position),
                position,
                &mut ledger,
            )
            .unwrap();
        }
        let mut cursor = FeedDisposalCursor::new(instance, true);
        let mut keyuse = KeyUseReducer::new();
        let mut polls = 0;
        loop {
            let mut gate = LeafBudget::new(64);
            let done = cursor.poll(
                &mut feed,
                &mut ledger,
                Some(&mut fallback),
                &mut keyuse,
                &mut gate,
            );
            polls += 1;
            if done {
                break;
            }
            assert!(polls < 64, "the disposal must complete");
        }
        assert_eq!(unknown_sums(&keyuse)[3], 4, "four truncated Unknown rows");
        let nested_at = UNKNOWN_REASONS
            .iter()
            .position(|reason| *reason == SAME_THREAD_NESTED_REASON)
            .expect("the frozen vocabulary names nesting");
        for (cat_at, category) in UNKNOWN_CATEGORIES.iter().enumerate() {
            let at = cat_at * UNKNOWN_REASONS.len() + nested_at;
            let row = &keyuse.unknown_counters()[at];
            assert_eq!(
                row.unknown + row.completed + row.failed + row.cancelled,
                0,
                "category {category} keeps no nested rows"
            );
        }
    }

    #[test]
    fn feed_disposal_c_finalize_head_with_65_machines_retires_resumably() {
        let pool = SemanticResourcePool::default();
        let mut ledger = StagingLedger::with_resources(pool.reserver());
        ledger.prepare_capacity().unwrap();
        let mut fallback = StagingLedger::with_resources(pool.reserver());
        fallback.prepare_capacity().unwrap();
        let mut feed = joint_feed();
        let instance =
            crate::discovery::caller_registry::instance_input::RegistryInstanceId::from_raw(9);
        for position in 1..=65u64 {
            let session = 2000 + position;
            feed.stage(
                init_call("C_SignInit", session, 0x000d, 100 + position),
                origin("C_SignInit", session, 100 + position),
                position,
                &mut ledger,
            )
            .unwrap();
        }
        feed.stage(
            call("C_Finalize", p11scope_ebpf_common::SESSION_NONE, 0, 1000),
            origin("C_Finalize", p11scope_ebpf_common::SESSION_NONE, 1000),
            66,
            &mut ledger,
        )
        .unwrap();
        assert_eq!(feed.staged_len(), 66);
        let mut cursor = FeedDisposalCursor::new(instance, true);
        let mut keyuse = KeyUseReducer::new();
        let mut polls = 0;
        let mut max_spent = 0;
        let mut sum_spent = 0;
        let mut sum_reads = 0;
        loop {
            ledger.reset_test_leaf_reads_for_test();
            ledger.reset_test_slot_visits_for_test();
            fallback.reset_test_leaf_reads_for_test();
            fallback.reset_test_slot_visits_for_test();
            let mut gate = LeafBudget::new(64);
            let done = cursor.poll(
                &mut feed,
                &mut ledger,
                Some(&mut fallback),
                &mut keyuse,
                &mut gate,
            );
            let spent = gate.spent();
            let reads = ledger.test_leaf_reads_for_test()
                + ledger.test_slot_visits_for_test()
                + fallback.test_leaf_reads_for_test()
                + fallback.test_slot_visits_for_test();
            assert!(spent <= 64, "poll {polls} spent {spent} above 64");
            assert!(
                reads <= spent,
                "poll {polls} reads {reads} above debited {spent}"
            );
            max_spent = max_spent.max(spent);
            sum_spent += spent;
            sum_reads += reads;
            polls += 1;
            if done {
                break;
            }
            assert!(polls < 1024, "the finalize retire must complete");
        }
        assert!(polls > 2, "65 retires need several credits, got {polls}");
        assert_eq!(max_spent, 64, "at least one full credit is exercised");
        assert!(sum_reads <= sum_spent);
        assert_eq!(feed.staged_len(), 0);
        assert_eq!(feed.history_disposed(), 66);
        assert_eq!(
            unknown_sums(&keyuse)[2],
            65,
            "the 65 retired opens close Cancelled (not Unknown)"
        );
        assert_eq!(ledger.staged(), 0, "every H9 released");
        assert_eq!(
            fallback.census(),
            0,
            "every fallback association released exactly once"
        );
    }

    #[test]
    fn feed_disposal_last_unit_unlink_retains_lease_until_pop() {
        let pool = SemanticResourcePool::default();
        let mut ledger = StagingLedger::with_resources(pool.reserver());
        ledger.prepare_capacity().unwrap();
        let mut fallback = StagingLedger::with_resources(pool.reserver());
        fallback.prepare_capacity().unwrap();
        let mut feed = joint_feed();
        let instance =
            crate::discovery::caller_registry::instance_input::RegistryInstanceId::from_raw(11);
        feed.stage(
            init_call("C_SignInit", 3001, 0x000d, 100),
            origin("C_SignInit", 3001, 100),
            1,
            &mut ledger,
        )
        .unwrap();
        let mut cursor = FeedDisposalCursor::new(instance, true);
        let mut keyuse = KeyUseReducer::new();
        let pool_before = pool.snapshot().charged_bytes;
        let mut unlink_polls = 0;
        loop {
            let mut gate = LeafBudget::new(1);
            let done = cursor.poll(
                &mut feed,
                &mut ledger,
                Some(&mut fallback),
                &mut keyuse,
                &mut gate,
            );
            assert!(!done, "one-unit credits cannot finish a head plus finalize");
            unlink_polls += 1;
            assert!(unlink_polls < 64, "the unlink must complete");
            if cursor.pending_lease_bytes_for_test().is_some() {
                break;
            }
        }
        assert_eq!(feed.staged_len(), 1, "the head stays staged");
        assert_eq!(
            pool.snapshot().charged_bytes,
            pool_before,
            "no pool refund while the payload lives"
        );
        pool.reference_set_limit(pool.snapshot().charged_bytes);
        assert!(
            fallback.mint_keyassoc(16).is_err(),
            "exact-fit: no room while the H9 lease is retained"
        );
        let mut gate = LeafBudget::new(64);
        let done = cursor.poll(
            &mut feed,
            &mut ledger,
            Some(&mut fallback),
            &mut keyuse,
            &mut gate,
        );
        let _ = done;
        assert_eq!(feed.staged_len(), 0, "the pop drops the payload");
        assert_eq!(
            cursor.pending_lease_bytes_for_test(),
            None,
            "the drop refunds the retained lease"
        );
        assert!(
            pool.snapshot().charged_bytes < pool_before,
            "the pop refunds the pool charge"
        );
        pool.reference_set_limit(usize::MAX);
        assert!(
            fallback.mint_keyassoc(16).is_ok(),
            "room returns once the payload drops"
        );
    }

    /// Queued disposal `Ended` handling matches the synchronous arm
    /// exactly (same closes, unknown summaries, evidence, refusals;
    /// ledger releases deferred FIFO without loss): random opens then
    /// random terminals, sync vs queued + budgeted drain, over 50
    /// seeds. Guards the duplicated `Ended` arm against drift.
    #[test]
    fn queued_ended_matches_synchronous_observe() {
        use crate::semantics_edge::OperationId;
        for seed in 0..50u64 {
            let mut snapshots = Vec::new();
            for path in 0..2 {
                let mut state = seed.wrapping_add(0xabcd_ef01_2345_6789);
                let mut next = || {
                    state ^= state >> 12;
                    state ^= state << 25;
                    state ^= state >> 27;
                    state = state.wrapping_mul(0x2545_f491_4f6c_dd1d);
                    state
                };
                let pool = SemanticResourcePool::default();
                let mut fallback = StagingLedger::with_resources(pool.reserver());
                fallback.prepare_capacity().unwrap();
                let instance =
                    crate::discovery::caller_registry::instance_input::RegistryInstanceId::from_raw(
                        (100 + seed) as u32,
                    );
                let mut keyuse = KeyUseReducer::new();
                let opens = 1 + (next() % 20);
                let mut ids = Vec::new();
                for ordinal in 0..opens {
                    let id = OperationId::from_ordinal_for_test(1 + ordinal);
                    ids.push(id);
                    let effect = OperationEffect::Started {
                        id,
                        category: "sign",
                        mechanism: Some(0x000d),
                        key_receipt: None,
                        origin: origin("C_SignInit", 1, 100 + ordinal),
                        internal: false,
                    };
                    keyuse.observe_effect_from_stage(instance, &effect, None, Some(&mut fallback), None);
                }
                let mut queue = VecDeque::new();
                for id in &ids {
                    if next().is_multiple_of(4) {
                        continue;
                    }
                    let outcome = match next() % 4 {
                        0 => OperationOutcome::Completed,
                        1 => OperationOutcome::Failed,
                        2 => OperationOutcome::Cancelled,
                        _ => OperationOutcome::Unknown,
                    };
                    if path == 0 {
                        let effect = OperationEffect::Ended {
                            id: *id,
                            category: "sign",
                            outcome,
                            origin: origin("C_Sign", 1, 500),
                            length: None,
                            corroboration: None,
                        };
                        keyuse.observe_effect_from_stage(instance, &effect, None, Some(&mut fallback), None);
                    } else {
                        keyuse.observe_ended_queued_for_disposal(
                            instance, id, &outcome, &None, &None, &mut queue,
                        );
                    }
                }
                if path == 1 {
                    while let Some(ticket) = queue.pop_front() {
                        let mut cursor = fallback.release_assoc_cursor(ticket);
                        loop {
                            let mut gate = LeafBudget::new(64);
                            let (done, result) = fallback.release_step(&mut cursor, &mut gate);
                            if done {
                                drop(result);
                                break;
                            }
                        }
                    }
                }
                snapshots.push((
                    unknown_sums(&keyuse),
                    fallback.census(),
                    fallback.charged_bytes(),
                    keyuse.evidence(),
                    keyuse.open().len(),
                    keyuse.refused_opens().len(),
                    pool.snapshot().charged_bytes,
                ));
            }
            assert_eq!(
                snapshots[1], snapshots[0],
                "seed {seed}: queued + drain matches sync"
            );
        }
    }

    /// A replacement's queued release drains before its mint starts:
    /// with room for exactly one association, an Ended close followed
    /// by a Started must free the old ticket before the new mint
    /// reserves, so the mint succeeds exactly like the synchronous
    /// release-then-mint order instead of refusing on pool pressure.
    #[test]
    fn effect_drain_releases_before_started_mint() {
        use crate::semantics_edge::OperationId;
        let tag = "drain-fifo";
        let pool = SemanticResourcePool::default();
        let mut fallback = StagingLedger::with_resources(pool.reserver());
        fallback.prepare_capacity().unwrap();
        let assoc_bytes = std::mem::size_of::<OpenKeyUse>() as u64;
        let one_assoc =
            assoc_bytes as usize + crate::semantics_edge::resources::OWNED_ALLOCATION_PADDING;
        pool.reference_set_limit(pool.snapshot().charged_bytes + one_assoc);
        let instance =
            crate::discovery::caller_registry::instance_input::RegistryInstanceId::from_raw(37);
        let mut cursor = FeedDisposalCursor::new(instance, true);
        let old = OperationId::from_ordinal_for_test(1);
        let started_old = OperationEffect::Started {
            id: old,
            category: "sign",
            mechanism: Some(0x000d),
            key_receipt: None,
            origin: origin("C_SignInit", 5001, 100),
            internal: false,
        };
        cursor
            .preserved
            .as_mut()
            .expect("joint keeps reducers")
            .observe_effect_from_stage(instance, &started_old, None, Some(&mut fallback), None);
        assert_eq!(fallback.census(), 1, "{tag}: the old assoc is live");
        assert!(
            fallback.mint_keyassoc(16).is_err(),
            "{tag}: premise: no room for a second assoc while the old lives"
        );
        let new = OperationId::from_ordinal_for_test(2);
        cursor.pending_effects.push_back(OperationEffect::Ended {
            id: old,
            category: "sign",
            outcome: OperationOutcome::Cancelled,
            origin: origin("C_SignInit", 5001, 200),
            length: None,
            corroboration: None,
        });
        cursor.pending_effects.push_back(OperationEffect::Started {
            id: new,
            category: "sign",
            mechanism: Some(0x000d),
            key_receipt: None,
            origin: origin("C_SignInit", 5001, 200),
            internal: false,
        });
        let mut polls = 0usize;
        loop {
            let mut gate = LeafBudget::new(64);
            if cursor.poll_effect_drain(Some(&mut fallback), &mut gate) {
                break;
            }
            polls += 1;
            assert!(polls < 64, "{tag}: the drain must complete");
        }
        let preserved = cursor.preserved.as_ref().expect("joint keeps reducers");
        assert_eq!(
            preserved.evidence().rows_refused,
            0,
            "{tag}: the replacement mint succeeds after the release"
        );
        assert!(
            preserved.open().contains_key(&(instance, new)),
            "{tag}: the new operation is open"
        );
        assert!(
            !preserved.open().contains_key(&(instance, old)),
            "{tag}: the replaced operation closed"
        );
        assert_eq!(
            fallback.census(),
            1,
            "{tag}: the old ticket freed exactly once; the new one lives"
        );
        assert!(
            cursor.assoc_queue.is_empty() && cursor.assoc_release.is_none(),
            "{tag}: no release strands behind the mint"
        );
    }

    fn pending_call(session: u64, ts_ns: u64) -> SemanticCall {
        SemanticCall {
            function: "C_SignUpdate".into(),
            rv: pkcs11_types::CkRv::PENDING.0,
            session,
            ts_ns,
            ..SemanticCall::default()
        }
    }

    /// Drive one feed disposal to completion with `budget`-unit
    /// polls, asserting `reads <= spent <= budget` every poll over ALL
    /// unified counters (reservation leaves + slot visits on both
    /// ledgers, staged-queue peeks/pops, throwaway edge reads, final
    /// absorb rows). Returns (polls, total spent, total reads).
    fn drive_disposal_checked(
        cursor: &mut FeedDisposalCursor,
        feed: &mut JointStaging,
        ledger: &mut StagingLedger,
        fallback: &mut StagingLedger,
        keyuse: &mut KeyUseReducer,
        budget: usize,
        tag: &str,
    ) -> (usize, usize, usize) {
        let mut polls = 0usize;
        let (mut total_spent, mut total_reads) = (0usize, 0usize);
        loop {
            ledger.reset_test_leaf_reads_for_test();
            ledger.reset_test_slot_visits_for_test();
            fallback.reset_test_leaf_reads_for_test();
            fallback.reset_test_slot_visits_for_test();
            feed.reset_test_feed_reads_for_test();
            cursor.reset_throwaway_edge_reads_for_test();
            keyuse.reset_test_absorb_reads_for_test();
            let mut gate = LeafBudget::new(budget);
            let done = cursor.poll(feed, ledger, Some(&mut *fallback), keyuse, &mut gate);
            let spent = gate.spent();
            let reads = ledger.test_leaf_reads_for_test()
                + ledger.test_slot_visits_for_test()
                + fallback.test_leaf_reads_for_test()
                + fallback.test_slot_visits_for_test()
                + feed.test_feed_reads_for_test()
                + cursor.throwaway_edge_reads_for_test()
                + keyuse.test_absorb_reads_for_test();
            assert!(
                spent <= budget,
                "{tag} poll {polls} spent {spent} above {budget}"
            );
            assert!(
                reads <= spent,
                "{tag} poll {polls} reads {reads} above debited {spent}"
            );
            total_spent += spent;
            total_reads += reads;
            polls += 1;
            if done {
                break;
            }
            assert!(polls < 4096, "{tag}: the disposal must complete");
        }
        (polls, total_spent, total_reads)
    }

    /// Drive one feed disposal to completion with 64-unit polls,
    /// asserting the reservation-level `reads <= spent <= 64` every
    /// poll (budgeted leaves + slot visits + sync-walk reads on both
    /// ledgers). Returns (polls, total sync-walk reads): the budgeted
    /// disposal must never walk synchronously, so the total is zero
    /// after the fix.
    fn drive_disposal_reservation_checked(
        cursor: &mut FeedDisposalCursor,
        feed: &mut JointStaging,
        ledger: &mut StagingLedger,
        fallback: &mut StagingLedger,
        keyuse: &mut KeyUseReducer,
        tag: &str,
    ) -> (usize, usize) {
        let mut polls = 0usize;
        let mut total_sync = 0usize;
        loop {
            ledger.reset_test_leaf_reads_for_test();
            ledger.reset_test_slot_visits_for_test();
            ledger.reset_test_preflight_reads_for_test();
            fallback.reset_test_leaf_reads_for_test();
            fallback.reset_test_slot_visits_for_test();
            fallback.reset_test_preflight_reads_for_test();
            let mut gate = LeafBudget::new(64);
            let done = cursor.poll(feed, ledger, Some(&mut *fallback), keyuse, &mut gate);
            let spent = gate.spent();
            let sync =
                ledger.test_preflight_reads_for_test() + fallback.test_preflight_reads_for_test();
            let reads = ledger.test_leaf_reads_for_test()
                + ledger.test_slot_visits_for_test()
                + fallback.test_leaf_reads_for_test()
                + fallback.test_slot_visits_for_test()
                + sync;
            assert!(spent <= 64, "{tag} poll {polls} spent {spent} above 64");
            assert!(
                reads <= spent,
                "{tag} poll {polls} reservation reads {reads} above debited {spent}"
            );
            total_sync += sync;
            polls += 1;
            if done {
                break;
            }
            assert!(polls < 4096, "{tag}: the disposal must complete");
        }
        (polls, total_sync)
    }

    /// Context-specific `C_Login` must not retire the slot's
    /// operations: sync and feed disposal agree exactly (terminal
    /// reason/count/order) for context-specific OK (exempt), ordinary
    /// OK (retires), ordinary PIN_LOCKED (retires) and
    /// context-specific PIN_LOCKED (retires: the exemption needs OK).
    #[test]
    fn feed_disposal_login_scope_matches_synchronous_observe() {
        use pkcs11_types::CkRv;
        for (user_type, rv, retired) in [
            (2u32, CkRv::OK.0, false),
            (1u32, CkRv::OK.0, true),
            (1u32, CkRv::PIN_LOCKED.0, true),
            (2u32, CkRv::PIN_LOCKED.0, true),
        ] {
            let tag = format!("user_type={user_type} rv={rv:#x}");
            let heads = [
                call("C_OpenSession", 7, CkRv::OK.0, 100),
                init_call("C_SignInit", 7, 0x000d, 110),
                SemanticCall {
                    function: "C_Login".into(),
                    session: 7,
                    user_type,
                    rv,
                    ts_ns: 120,
                    ..SemanticCall::default()
                },
                call("C_SignFinal", 7, CkRv::OK.0, 130),
            ];
            let instance =
                crate::discovery::caller_registry::instance_input::RegistryInstanceId::from_raw(21);
            let mut sync_edge = EdgeSemantics::default();
            let mut sync_keyuse = KeyUseReducer::new();
            let sync_pool = SemanticResourcePool::default();
            let mut sync_fallback = StagingLedger::with_resources(sync_pool.reserver());
            sync_fallback.prepare_capacity().unwrap();
            let mut sync_effects = Vec::new();
            for head in &heads {
                let head_origin = EffectOrigin {
                    function: head.function.clone(),
                    session: head.session,
                    ts_ns: head.ts_ns,
                };
                let mut effects = Vec::new();
                sync_edge.observe_with_effects(head, &head_origin, &mut effects);
                for effect in &effects {
                    sync_keyuse.observe_effect_from_stage(instance, effect, None, Some(&mut sync_fallback), None);
                }
                sync_effects.extend(effects);
            }
            let mut started = 0;
            let mut ended = Vec::new();
            for effect in &sync_effects {
                match effect {
                    OperationEffect::Started { .. } => started += 1,
                    OperationEffect::Ended { outcome, .. } => ended.push(*outcome),
                    _ => panic!("{tag}: unexpected sync effect"),
                }
            }
            if retired {
                assert_eq!(
                    (started, ended.as_slice()),
                    (1, [OperationOutcome::Cancelled].as_slice()),
                    "{tag}: sync retires the active sign"
                );
            } else {
                assert_eq!(
                    (started, ended.as_slice()),
                    (1, [OperationOutcome::Completed].as_slice()),
                    "{tag}: sync completes the active sign"
                );
            }
            let pool = SemanticResourcePool::default();
            let mut ledger = StagingLedger::with_resources(pool.reserver());
            ledger.prepare_capacity().unwrap();
            let mut fallback = StagingLedger::with_resources(pool.reserver());
            fallback.prepare_capacity().unwrap();
            let mut feed = joint_feed();
            for (index, head) in heads.iter().enumerate() {
                let head_origin = EffectOrigin {
                    function: head.function.clone(),
                    session: head.session,
                    ts_ns: head.ts_ns,
                };
                feed.stage(head.clone(), head_origin, (index + 1) as u64, &mut ledger)
                    .unwrap();
            }
            let mut cursor = FeedDisposalCursor::new(instance, true);
            let mut keyuse = KeyUseReducer::new();
            let mut polls = 0;
            loop {
                let mut gate = LeafBudget::new(64);
                let done = cursor.poll(
                    &mut feed,
                    &mut ledger,
                    Some(&mut fallback),
                    &mut keyuse,
                    &mut gate,
                );
                polls += 1;
                if done {
                    break;
                }
                assert!(polls < 64, "{tag}: the disposal must complete");
            }
            assert_eq!(feed.staged_len(), 0, "{tag}");
            assert_eq!(feed.history_disposed(), 4, "{tag}");
            assert_eq!(
                unknown_sums(&keyuse),
                unknown_sums(&sync_keyuse),
                "{tag}: terminal counts match sync"
            );
            assert_eq!(
                keyuse.evidence(),
                sync_keyuse.evidence(),
                "{tag}: evidence matches sync"
            );
            assert_eq!(
                (fallback.census(), fallback.charged_bytes()),
                (sync_fallback.census(), sync_fallback.charged_bytes()),
                "{tag}: fallback custody matches sync"
            );
            assert_eq!(keyuse.open().len(), 0, "{tag}: every open closed");
            assert_eq!(keyuse.refused_opens().len(), 0, "{tag}: nothing refused");
        }
    }

    /// 256 staged PENDING calls admit with no eviction: every poll
    /// keeps its edge reads within its debit, the final completes
    /// the bound machine, and the independently counted edge visits
    /// are exactly route + capture per admission (no scan) plus the
    /// finalize invalidation popping all 256 pendings.
    #[test]
    fn feed_disposal_256_staged_pending_admits_without_eviction() {
        let tag = "pending-256";
        let pool = SemanticResourcePool::default();
        let mut ledger = StagingLedger::with_resources(pool.reserver());
        ledger.prepare_capacity().unwrap();
        let mut fallback = StagingLedger::with_resources(pool.reserver());
        fallback.prepare_capacity().unwrap();
        let mut feed = joint_feed();
        let instance =
            crate::discovery::caller_registry::instance_input::RegistryInstanceId::from_raw(23);
        feed.stage(
            init_call("C_SignInit", 1, 0x000d, 100),
            origin("C_SignInit", 1, 100),
            1,
            &mut ledger,
        )
        .unwrap();
        for session in 1..=256u64 {
            feed.stage(
                pending_call(session, 100 + session),
                origin("C_SignUpdate", session, 100 + session),
                1 + session,
                &mut ledger,
            )
            .unwrap();
        }
        feed.stage(
            call("C_SignFinal", 1, 0, 500),
            origin("C_SignFinal", 1, 500),
            258,
            &mut ledger,
        )
        .unwrap();
        assert_eq!(feed.staged_len(), 258);
        let mut cursor = FeedDisposalCursor::new(instance, true);
        let mut keyuse = KeyUseReducer::new();
        let mut edge_reads = 0usize;
        let mut polls = 0usize;
        loop {
            cursor.reset_throwaway_edge_reads_for_test();
            let mut gate = LeafBudget::new(64);
            let done = cursor.poll(
                &mut feed,
                &mut ledger,
                Some(&mut fallback),
                &mut keyuse,
                &mut gate,
            );
            let spent = gate.spent();
            let throwaway = cursor.throwaway_edge_reads_for_test();
            assert!(spent <= 64, "{tag} poll {polls} spent {spent} above 64");
            assert!(
                throwaway <= spent,
                "{tag} poll {polls} edge reads {throwaway} above debited {spent}"
            );
            edge_reads += throwaway;
            polls += 1;
            if done {
                break;
            }
            assert!(polls < 4096, "{tag}: the disposal must complete");
        }
        // One SIGN bit per PENDING: route lookup + origin capture +
        // insert, no scan at exactly the bound (256 <=
        // MAX_EDGE_PENDING), then the finalize invalidation pops all
        // 256 pendings.
        assert_eq!(
            crate::semantics_edge::MAX_EDGE_PENDING,
            256,
            "the twin poses exactly the bound"
        );
        assert_eq!(
            edge_reads,
            256 * 3 + 256,
            "{tag}: 256 admissions x (route + capture + insert) + 256 finalize pops"
        );
        assert_eq!(feed.staged_len(), 0, "{tag}");
        assert_eq!(feed.history_disposed(), 258, "{tag}");
        assert_eq!(
            unknown_sums(&keyuse),
            [1, 0, 0, 0],
            "{tag}: the final completes the bound machine"
        );
        assert_eq!(ledger.staged(), 0, "{tag}: every H9 released");
        assert_eq!(fallback.census(), 0, "{tag}: the assoc released");
    }
