
    /// The 257th staged PENDING evicts exactly the oldest record: the
    /// scan visits every record once (257 visits) with the poll's edge
    /// reads inside its debit, the evicted origin's live machine ends
    /// Unknown, the later final finds no machine, and the finalize
    /// invalidation pops the 256 survivors.
    #[test]
    fn feed_disposal_257th_staged_pending_evicts_oldest_resumably() {
        let tag = "pending-257";
        let pool = SemanticResourcePool::default();
        let mut ledger = StagingLedger::with_resources(pool.reserver());
        ledger.prepare_capacity().unwrap();
        let mut fallback = StagingLedger::with_resources(pool.reserver());
        fallback.prepare_capacity().unwrap();
        let mut feed = joint_feed();
        let instance =
            crate::discovery::caller_registry::instance_input::RegistryInstanceId::from_raw(25);
        feed.stage(
            init_call("C_SignInit", 1, 0x000d, 100),
            origin("C_SignInit", 1, 100),
            1,
            &mut ledger,
        )
        .unwrap();
        for session in 1..=257u64 {
            feed.stage(
                pending_call(session, 100 + session),
                origin("C_SignUpdate", session, 100 + session),
                1 + session,
                &mut ledger,
            )
            .unwrap();
        }
        feed.stage(
            call("C_SignFinal", 1, 0, 600),
            origin("C_SignFinal", 1, 600),
            259,
            &mut ledger,
        )
        .unwrap();
        assert_eq!(feed.staged_len(), 259);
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
        // 257 admissions x (route + capture + insert) + one
        // 257-record oldest scan + the victim removal + the evicted
        // origin's liveness check + its visit + terminal + the
        // finalize invalidation popping the 256 survivors: exactly
        // one eviction.
        assert_eq!(
            edge_reads,
            257 * 3 + 257 + 1 + 1 + 2 + 256,
            "{tag}: one 257-visit scan, one victim removal, one Unknown end, 256 finalize pops"
        );
        assert!(polls > 6, "{tag}: the scan spans several credits");
        assert_eq!(feed.staged_len(), 0, "{tag}");
        assert_eq!(feed.history_disposed(), 259, "{tag}");
        assert_eq!(
            unknown_sums(&keyuse),
            [0, 0, 0, 1],
            "{tag}: the evicted machine ends Unknown; the final finds nothing"
        );
        assert_eq!(ledger.staged(), 0, "{tag}: every H9 released");
        assert_eq!(fallback.census(), 0, "{tag}: the assoc released");
    }

    /// Sequential fallback churn leaves 32 live tickets in bucket 105,
    /// so the head's mint (ticket 15,509) walks 65 leaves (head + 32
    /// candidates + 32 nexts): the drain debits every one through the
    /// shared budget across polls instead of exceeding a whole credit.
    #[test]
    fn feed_disposal_fallback_mint_with_long_bucket_is_resumable() {
        let tag = "mint-churn";
        let pool = SemanticResourcePool::default();
        let mut ledger = StagingLedger::with_resources(pool.reserver());
        ledger.prepare_capacity().unwrap();
        let mut fallback = StagingLedger::with_resources(pool.reserver());
        fallback.prepare_capacity().unwrap();
        assert_eq!(
            StagingLedger::assoc_bucket_for_test(15_509),
            105,
            "the churn target bucket is pinned"
        );
        let bytes = std::mem::size_of::<crate::semantics_key_use::OpenKeyUse>() as u64;
        let mut retained = 0usize;
        for ticket in 1..15_509u64 {
            let minted = fallback.mint_keyassoc(bytes).unwrap();
            assert_eq!(minted, ticket, "sequential tickets");
            if StagingLedger::assoc_bucket_for_test(ticket) == 105 {
                retained += 1;
            } else {
                fallback.release_keyassoc(ticket);
            }
        }
        assert_eq!(retained, 32, "32 live tickets collide in bucket 105");
        assert_eq!(fallback.census(), 32);
        let mut feed = joint_feed();
        let instance =
            crate::discovery::caller_registry::instance_input::RegistryInstanceId::from_raw(27);
        feed.stage(
            init_call("C_SignInit", 4001, 0x000d, 100),
            origin("C_SignInit", 4001, 100),
            1,
            &mut ledger,
        )
        .unwrap();
        let mut cursor = FeedDisposalCursor::new(instance, true);
        let mut keyuse = KeyUseReducer::new();
        let (polls, sync) = drive_disposal_reservation_checked(
            &mut cursor,
            &mut feed,
            &mut ledger,
            &mut fallback,
            &mut keyuse,
            tag,
        );
        assert!(polls > 1, "{tag}: the 65-leaf walk spans credits");
        assert_eq!(sync, 0, "{tag}: no sync walk in the budgeted drain");
        assert_eq!(feed.staged_len(), 0, "{tag}");
        assert_eq!(feed.history_disposed(), 1, "{tag}");
        assert_eq!(
            unknown_sums(&keyuse),
            [0, 0, 0, 1],
            "{tag}: the truncated open closes Unknown"
        );
        assert_eq!(
            fallback.census(),
            32,
            "{tag}: survivors stay; the head assoc released exactly once"
        );
        assert_eq!(
            fallback.charged_bytes(),
            32 * bytes,
            "{tag}: exact survivor custody"
        );
        assert_eq!(ledger.staged(), 0, "{tag}: the H9 released");
    }

    /// First use of a cold fallback prepares its table before the
    /// credited polls (the caller prepares, as disposal start does in
    /// production): the head mints, preserves and releases normally
    /// with every poll inside its debit and no refusal.
    #[test]
    fn feed_disposal_cold_fallback_prepares_before_credited_polls() {
        let tag = "mint-first-use";
        let pool = SemanticResourcePool::default();
        let mut ledger = StagingLedger::with_resources(pool.reserver());
        ledger.prepare_capacity().unwrap();
        let mut fallback = StagingLedger::with_resources(pool.reserver());
        assert!(
            !fallback.is_prepared_for_test(),
            "{tag}: premise: the fallback starts cold"
        );
        fallback.prepare_capacity().unwrap();
        let mut feed = joint_feed();
        let instance =
            crate::discovery::caller_registry::instance_input::RegistryInstanceId::from_raw(29);
        feed.stage(
            init_call("C_SignInit", 4002, 0x000d, 100),
            origin("C_SignInit", 4002, 100),
            1,
            &mut ledger,
        )
        .unwrap();
        let mut cursor = FeedDisposalCursor::new(instance, true);
        let mut keyuse = KeyUseReducer::new();
        let (_, sync) = drive_disposal_reservation_checked(
            &mut cursor,
            &mut feed,
            &mut ledger,
            &mut fallback,
            &mut keyuse,
            tag,
        );
        assert_eq!(sync, 0, "{tag}: no sync walk in the budgeted drain");
        assert_eq!(feed.staged_len(), 0, "{tag}");
        assert_eq!(feed.history_disposed(), 1, "{tag}");
        assert_eq!(
            keyuse.evidence().rows_refused,
            0,
            "{tag}: the prepared mint succeeds"
        );
        assert_eq!(
            unknown_sums(&keyuse),
            [0, 0, 0, 1],
            "{tag}: the truncated open closes Unknown"
        );
        assert_eq!(fallback.census(), 0, "{tag}: the assoc released");
        assert_eq!(ledger.staged(), 0, "{tag}: the H9 released");
    }

    /// An unprepared fallback refuses honestly without a table: the
    /// refused row closes Unknown at finalize with explicit
    /// evidence, inside every poll's debit, and no ticket or vacancy
    /// is consumed.
    #[test]
    fn feed_disposal_unprepared_fallback_refuses_honestly() {
        let tag = "mint-unprepared";
        let pool = SemanticResourcePool::default();
        let mut ledger = StagingLedger::with_resources(pool.reserver());
        ledger.prepare_capacity().unwrap();
        let mut fallback = StagingLedger::with_resources(pool.reserver());
        assert!(
            !fallback.is_prepared_for_test(),
            "{tag}: premise: the fallback stays cold"
        );
        let mut feed = joint_feed();
        let instance =
            crate::discovery::caller_registry::instance_input::RegistryInstanceId::from_raw(41);
        feed.stage(
            init_call("C_SignInit", 4007, 0x000d, 100),
            origin("C_SignInit", 4007, 100),
            1,
            &mut ledger,
        )
        .unwrap();
        let mut cursor = FeedDisposalCursor::new(instance, true);
        let mut keyuse = KeyUseReducer::new();
        let (_, sync) = drive_disposal_reservation_checked(
            &mut cursor,
            &mut feed,
            &mut ledger,
            &mut fallback,
            &mut keyuse,
            tag,
        );
        assert_eq!(sync, 0, "{tag}: no sync walk in the budgeted drain");
        assert_eq!(feed.staged_len(), 0, "{tag}");
        assert_eq!(
            keyuse.evidence().rows_refused,
            1,
            "{tag}: exactly one refused row"
        );
        assert_eq!(
            unknown_sums(&keyuse),
            [0, 0, 0, 1],
            "{tag}: the refused open closes Unknown"
        );
        assert_eq!(fallback.census(), 0, "{tag}: no assoc minted");
        assert_eq!(ledger.staged(), 0, "{tag}: the H9 released");
    }

    /// The final preserved-summary absorb debits its fold across
    /// polls: one leaf per fixed-summary row plus one for the
    /// evidence fold (139 absorbs), every poll inside its debit.
    #[test]
    fn feed_disposal_final_absorb_debits_across_polls() {
        let tag = "final-absorb";
        let pool = SemanticResourcePool::default();
        let mut ledger = StagingLedger::with_resources(pool.reserver());
        ledger.prepare_capacity().unwrap();
        let mut fallback = StagingLedger::with_resources(pool.reserver());
        fallback.prepare_capacity().unwrap();
        let mut feed = joint_feed();
        let instance =
            crate::discovery::caller_registry::instance_input::RegistryInstanceId::from_raw(43);
        feed.stage(
            init_call("C_SignInit", 4008, 0x000d, 100),
            origin("C_SignInit", 4008, 100),
            1,
            &mut ledger,
        )
        .unwrap();
        let mut cursor = FeedDisposalCursor::new(instance, true);
        let mut keyuse = KeyUseReducer::new();
        let mut polls = 0usize;
        let mut total_absorb = 0usize;
        loop {
            keyuse.reset_test_absorb_reads_for_test();
            let mut gate = LeafBudget::new(64);
            let done = cursor.poll(
                &mut feed,
                &mut ledger,
                Some(&mut fallback),
                &mut keyuse,
                &mut gate,
            );
            assert!(gate.spent() <= 64, "{tag} poll {polls} spent above 64");
            total_absorb += keyuse.test_absorb_reads_for_test();
            polls += 1;
            if done {
                break;
            }
            assert!(polls < 4096, "{tag}: the disposal must complete");
        }
        assert!(polls > 3, "{tag}: the absorb spans several credits");
        assert_eq!(
            total_absorb,
            UNKNOWN_BUCKETS + 1,
            "{tag}: one leaf per summary row plus the evidence fold"
        );
        assert_eq!(
            unknown_sums(&keyuse),
            [0, 0, 0, 1],
            "{tag}: the truncated open closes Unknown"
        );
    }

    /// A pool-full fallback mint refuses the open without consuming
    /// a ticket: the refused row closes Unknown at finalize with
    /// explicit evidence, inside every poll's debit. The fallback
    /// ledger holds a dedicated exact-fit pool (a shared pool would
    /// regain room from the head's own H9 refund before the mint).
    #[test]
    fn feed_disposal_pool_refusal_refuses_open_without_ticket() {
        let tag = "mint-pool-refusal";
        let pool = SemanticResourcePool::default();
        let mut ledger = StagingLedger::with_resources(pool.reserver());
        ledger.prepare_capacity().unwrap();
        let mint_pool = SemanticResourcePool::default();
        let mut fallback = StagingLedger::with_resources(mint_pool.reserver());
        fallback.prepare_capacity().unwrap();
        mint_pool.reference_set_limit(mint_pool.snapshot().charged_bytes);
        let mut feed = joint_feed();
        let instance =
            crate::discovery::caller_registry::instance_input::RegistryInstanceId::from_raw(31);
        feed.stage(
            init_call("C_SignInit", 4003, 0x000d, 100),
            origin("C_SignInit", 4003, 100),
            1,
            &mut ledger,
        )
        .unwrap();
        let mut cursor = FeedDisposalCursor::new(instance, true);
        let mut keyuse = KeyUseReducer::new();
        let (_, sync) = drive_disposal_reservation_checked(
            &mut cursor,
            &mut feed,
            &mut ledger,
            &mut fallback,
            &mut keyuse,
            tag,
        );
        assert_eq!(sync, 0, "{tag}: no sync walk in the budgeted drain");
        assert_eq!(feed.staged_len(), 0, "{tag}");
        assert_eq!(
            unknown_sums(&keyuse),
            [0, 0, 0, 1],
            "{tag}: the refused open closes Unknown"
        );
        assert_eq!(
            keyuse.evidence().rows_refused,
            1,
            "{tag}: exactly one refused row"
        );
        assert_eq!(fallback.census(), 0, "{tag}: no assoc minted");
        mint_pool.reference_set_limit(usize::MAX);
        let ticket = fallback.mint_keyassoc(16).unwrap();
        assert_eq!(ticket, 1, "{tag}: the refusal consumed no ticket");
        fallback.release_keyassoc(ticket);
    }

    /// Shared-pool custody across a refused mint: the popped head's H9
    /// lease stays retained while its association mint walks a long
    /// bucket across credits, so an exact-fit shared pool refuses the
    /// mint (no room until the H9 refunds after the drain). The freed
    /// H9 room alone fits the association, so only retention refuses.
    #[test]
    fn feed_disposal_shared_pool_h9_lease_held_through_refused_mint() {
        let tag = "h9-shared-refusal";
        let pool = SemanticResourcePool::default();
        let mut ledger = StagingLedger::with_resources(pool.reserver());
        ledger.prepare_capacity().unwrap();
        let mut fallback = StagingLedger::with_resources(pool.reserver());
        fallback.prepare_capacity().unwrap();
        assert_eq!(
            StagingLedger::assoc_bucket_for_test(15_509),
            105,
            "the churn target bucket is pinned"
        );
        let assoc_bytes = std::mem::size_of::<OpenKeyUse>() as u64;
        let mut retained = 0usize;
        for ticket in 1..15_509u64 {
            let minted = fallback.mint_keyassoc(assoc_bytes).unwrap();
            assert_eq!(minted, ticket, "sequential tickets");
            if StagingLedger::assoc_bucket_for_test(ticket) == 105 {
                retained += 1;
            } else {
                fallback.release_keyassoc(ticket);
            }
        }
        assert_eq!(retained, 32, "32 live tickets collide in bucket 105");
        assert_eq!(fallback.census(), 32);
        let mut feed = joint_feed();
        let instance =
            crate::discovery::caller_registry::instance_input::RegistryInstanceId::from_raw(33);
        feed.stage(
            init_call("C_SignInit", 4005, 0x000d, 100),
            origin("C_SignInit", 4005, 100),
            1,
            &mut ledger,
        )
        .unwrap();
        let head_bytes = feed
            .staged_head_charged_bytes_for_test()
            .expect("one head staged");
        assert!(
            head_bytes >= assoc_bytes,
            "{tag}: premise: the freed H9 room ({head_bytes}) fits the assoc ({assoc_bytes})"
        );
        pool.reference_set_limit(pool.snapshot().charged_bytes);
        assert!(
            fallback.mint_keyassoc(16).is_err(),
            "{tag}: exact-fit: no room while the H9 is held"
        );
        let mut cursor = FeedDisposalCursor::new(instance, true);
        let mut keyuse = KeyUseReducer::new();
        let pool_held = pool.snapshot().charged_bytes;
        let mut polls = 0usize;
        let mut saw_inflight = false;
        loop {
            let mut gate = LeafBudget::new(64);
            let done = cursor.poll(
                &mut feed,
                &mut ledger,
                Some(&mut fallback),
                &mut keyuse,
                &mut gate,
            );
            assert!(gate.spent() <= 64, "{tag} poll {polls} spent above 64");
            if feed.staged_len() == 0 && cursor.has_inflight_drain_for_test() {
                saw_inflight = true;
                assert!(
                    cursor.pending_lease_bytes_for_test().is_some(),
                    "{tag} poll {polls}: the H9 lease stays retained across the mint yield"
                );
                assert_eq!(
                    pool.snapshot().charged_bytes,
                    pool_held,
                    "{tag} poll {polls}: no pool refund while the mint is in flight"
                );
            }
            polls += 1;
            if done {
                break;
            }
            assert!(polls < 4096, "{tag}: the disposal must complete");
        }
        assert!(saw_inflight, "{tag}: the 65-leaf walk must yield mid-mint");
        assert_eq!(feed.staged_len(), 0, "{tag}");
        assert_eq!(
            keyuse.evidence().rows_refused,
            1,
            "{tag}: exactly one refused row"
        );
        assert_eq!(
            unknown_sums(&keyuse),
            [0, 0, 0, 1],
            "{tag}: the refused open closes Unknown"
        );
        assert_eq!(
            fallback.census(),
            32,
            "{tag}: survivors stay; no assoc minted"
        );
        assert!(
            pool.snapshot().charged_bytes < pool_held,
            "{tag}: the H9 refunds after the drain"
        );
        let ticket = fallback.mint_keyassoc(assoc_bytes).unwrap();
        assert_eq!(ticket, 15_509, "{tag}: the refusal consumed no ticket");
        fallback.release_keyassoc(ticket);
    }

    /// Shared-pool custody across a committed mint: the popped head's
    /// H9 lease stays retained while its association mint walks a long
    /// bucket across credits, and refunds only after the mint commits.
    /// The pool never drops below its held charge while the drain is
    /// in flight.
    #[test]
    fn feed_disposal_shared_pool_h9_lease_held_through_committed_mint() {
        let tag = "h9-shared-commit";
        let pool = SemanticResourcePool::default();
        let mut ledger = StagingLedger::with_resources(pool.reserver());
        ledger.prepare_capacity().unwrap();
        let mut fallback = StagingLedger::with_resources(pool.reserver());
        fallback.prepare_capacity().unwrap();
        assert_eq!(
            StagingLedger::assoc_bucket_for_test(15_509),
            105,
            "the churn target bucket is pinned"
        );
        let assoc_bytes = std::mem::size_of::<OpenKeyUse>() as u64;
        let mut retained = 0usize;
        for ticket in 1..15_509u64 {
            let minted = fallback.mint_keyassoc(assoc_bytes).unwrap();
            assert_eq!(minted, ticket, "sequential tickets");
            if StagingLedger::assoc_bucket_for_test(ticket) == 105 {
                retained += 1;
            } else {
                fallback.release_keyassoc(ticket);
            }
        }
        assert_eq!(retained, 32, "32 live tickets collide in bucket 105");
        assert_eq!(fallback.census(), 32);
        let mut feed = joint_feed();
        let instance =
            crate::discovery::caller_registry::instance_input::RegistryInstanceId::from_raw(35);
        feed.stage(
            init_call("C_SignInit", 4006, 0x000d, 100),
            origin("C_SignInit", 4006, 100),
            1,
            &mut ledger,
        )
        .unwrap();
        let mut cursor = FeedDisposalCursor::new(instance, true);
        let mut keyuse = KeyUseReducer::new();
        let pool_held = pool.snapshot().charged_bytes;
        let mut polls = 0usize;
        let mut saw_inflight = false;
        loop {
            let mut gate = LeafBudget::new(64);
            let done = cursor.poll(
                &mut feed,
                &mut ledger,
                Some(&mut fallback),
                &mut keyuse,
                &mut gate,
            );
            assert!(gate.spent() <= 64, "{tag} poll {polls} spent above 64");
            if feed.staged_len() == 0 && cursor.has_inflight_drain_for_test() {
                saw_inflight = true;
                assert!(
                    cursor.pending_lease_bytes_for_test().is_some(),
                    "{tag} poll {polls}: the H9 lease stays retained across the mint yield"
                );
                assert!(
                    pool.snapshot().charged_bytes >= pool_held,
                    "{tag} poll {polls}: no early refund while the drain is in flight"
                );
            }
            polls += 1;
            if done {
                break;
            }
            assert!(polls < 4096, "{tag}: the disposal must complete");
        }
        assert!(saw_inflight, "{tag}: the 65-leaf walk must yield mid-mint");
        assert_eq!(feed.staged_len(), 0, "{tag}");
        assert_eq!(
            keyuse.evidence().rows_refused,
            0,
            "{tag}: no refusal with room"
        );
        assert_eq!(
            unknown_sums(&keyuse),
            [0, 0, 0, 1],
            "{tag}: the truncated open closes Unknown"
        );
        assert_eq!(
            fallback.census(),
            32,
            "{tag}: survivors stay; the head assoc released exactly once"
        );
        assert_eq!(ledger.staged(), 0, "{tag}: the H9 released");
    }

    /// A staged replacement resolves identically on every credit
    /// schedule: with room for exactly one association, the second
    /// Init's Ended close frees the old ticket before its Started
    /// mints, so every uniform schedule from 56 to 64 units matches
    /// the synchronous release-then-mint oracle exactly (refusals,
    /// terminals, custody, ticket sequence).
    #[test]
    fn feed_disposal_replacement_matches_sync_on_every_schedule() {
        let tag = "replacement-schedule";
        let assoc_bytes = std::mem::size_of::<OpenKeyUse>() as u64;
        let one_assoc =
            assoc_bytes as usize + crate::semantics_edge::resources::OWNED_ALLOCATION_PADDING;
        // Premise on a scratch pair: the sizing holds exactly one
        // assoc (a second mint refuses while the first lives).
        {
            let scratch_pool = SemanticResourcePool::default();
            let mut scratch = StagingLedger::with_resources(scratch_pool.reserver());
            scratch.prepare_capacity().unwrap();
            scratch_pool.reference_set_limit(scratch_pool.snapshot().charged_bytes + one_assoc);
            let first = scratch.mint_keyassoc(assoc_bytes).unwrap();
            assert_eq!(first, 1, "{tag}: premise: first mint fits");
            assert!(
                scratch.mint_keyassoc(assoc_bytes).is_err(),
                "{tag}: premise: second mint refuses while the first lives"
            );
            scratch.release_keyassoc(first);
        }
        let heads = [
            init_call("C_SignInit", 5001, 0x000d, 100),
            init_call("C_SignInit", 5001, 0x000d, 200),
            call("C_SignFinal", 5001, pkcs11_types::CkRv::OK.0, 300),
        ];
        let instance =
            crate::discovery::caller_registry::instance_input::RegistryInstanceId::from_raw(39);
        // Synchronous oracle: release-then-mint per effect, same
        // exactly-one pool sizing.
        let sync_pool = SemanticResourcePool::default();
        let mut sync_fallback = StagingLedger::with_resources(sync_pool.reserver());
        sync_fallback.prepare_capacity().unwrap();
        sync_pool.reference_set_limit(sync_pool.snapshot().charged_bytes + one_assoc);
        let mut sync_edge = EdgeSemantics::default();
        let mut sync_keyuse = KeyUseReducer::new();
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
        }
        let sync_snapshot = (
            unknown_sums(&sync_keyuse),
            sync_keyuse.evidence().rows_refused,
            sync_keyuse.evidence().refused_terminals,
            sync_keyuse.evidence().partial,
            sync_keyuse.open().len(),
            sync_fallback.census(),
            sync_fallback.charged_bytes(),
        );
        assert_eq!(
            sync_snapshot,
            ([1, 0, 1, 0], 0, 0, false, 0, 0, 0),
            "{tag}: sync closes the replaced Cancelled and the final Completed"
        );
        let sync_ticket = sync_fallback.mint_keyassoc(assoc_bytes).unwrap();
        assert_eq!(sync_ticket, 3, "{tag}: sync consumed two tickets");
        for budget in 56..=64usize {
            let stag = format!("{tag}-b{budget}");
            let pool = SemanticResourcePool::default();
            let mut ledger = StagingLedger::with_resources(pool.reserver());
            ledger.prepare_capacity().unwrap();
            let mint_pool = SemanticResourcePool::default();
            let mut fallback = StagingLedger::with_resources(mint_pool.reserver());
            fallback.prepare_capacity().unwrap();
            mint_pool.reference_set_limit(mint_pool.snapshot().charged_bytes + one_assoc);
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
            drive_disposal_checked(
                &mut cursor,
                &mut feed,
                &mut ledger,
                &mut fallback,
                &mut keyuse,
                budget,
                &stag,
            );
            let snapshot = (
                unknown_sums(&keyuse),
                keyuse.evidence().rows_refused,
                keyuse.evidence().refused_terminals,
                keyuse.evidence().partial,
                keyuse.open().len(),
                fallback.census(),
                fallback.charged_bytes(),
            );
            assert_eq!(
                snapshot, sync_snapshot,
                "{stag}: schedule {budget} matches the sync oracle"
            );
            let ticket = fallback.mint_keyassoc(assoc_bytes).unwrap();
            assert_eq!(
                ticket, sync_ticket,
                "{stag}: schedule {budget} consumed the sync ticket sequence"
            );
            assert_eq!(ledger.staged(), 0, "{stag}: every H9 released");
        }
    }

    /// Budgeted Started drain matches the synchronous Started arm
    /// exactly (same rows, unknowns, evidence, refusals, custody):
    /// random starts incl. duplicates, pool-full mints and churned
    /// buckets, sync vs capture + 3-unit budgeted drain, over 50
    /// seeds. Guards the duplicated Started arm against drift. The
    /// disposal only ever drains receipt-less starts (its throwaway
    /// observes without receipts); the drain mirrors the full arm.
    /// Three units is the smallest drainable granule: the walk
    /// advances one leaf per unit, but the atomic commit needs its
    /// pop plus both index-link head reads together (a short grant
    /// restores the slot and retries idempotently).
    #[test]
    fn started_drain_matches_synchronous_observe() {
        use crate::semantics_edge::OperationId;
        use crate::semantics_objects::journal::MintStepOutcome;
        for seed in 0..50u64 {
            let mut snapshots = Vec::new();
            for path in 0..2 {
                let mut state = seed.wrapping_add(0x51ed_1eed_51ed_1eed);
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
                let bytes = size_of::<OpenKeyUse>() as u64;
                for _ in 0..(next() % 24) {
                    let ticket = fallback.mint_keyassoc(bytes).unwrap();
                    if next().is_multiple_of(3) {
                        fallback.release_keyassoc(ticket);
                    }
                }
                match next() % 3 {
                    0 => pool.reference_set_limit(pool.snapshot().charged_bytes),
                    1 => {
                        let room = 2
                            * (bytes as usize
                                + crate::semantics_edge::resources::OWNED_ALLOCATION_PADDING);
                        pool.reference_set_limit(pool.snapshot().charged_bytes + room);
                    }
                    _ => {}
                }
                let instance =
                    crate::discovery::caller_registry::instance_input::RegistryInstanceId::from_raw(
                        (200 + seed) as u32,
                    );
                let mut keyuse = KeyUseReducer::new();
                let starts = 1 + (next() % 12);
                for ordinal in 0..starts {
                    let id = OperationId::from_ordinal_for_test(1 + (next() % 8));
                    let category = match next() % 4 {
                        0 => "sign",
                        1 => "generate_key",
                        2 => "digest",
                        _ => "encrypt",
                    };
                    let effect = OperationEffect::Started {
                        id,
                        category,
                        mechanism: (next().is_multiple_of(2)).then_some(0x000d),
                        key_receipt: None,
                        origin: origin("C_SignInit", 1, 100 + ordinal),
                        internal: false,
                    };
                    if path == 0 {
                        keyuse.observe_effect_from_stage(instance, &effect, None, Some(&mut fallback), None);
                    } else {
                        let OperationEffect::Started {
                            id,
                            category,
                            mechanism,
                            key_receipt,
                            origin,
                            internal,
                        } = effect
                        else {
                            unreachable!("constructed Started");
                        };
                        let started = keyuse.drain_started_pre(
                            instance,
                            id,
                            category,
                            mechanism,
                            key_receipt,
                            origin.ts_ns,
                            internal,
                            Some(&fallback),
                        );
                        let Some(mut started) = started else {
                            continue;
                        };
                        let mut iters = 0;
                        loop {
                            let mut gate = LeafBudget::new(3);
                            match fallback.mint_step(&mut started.mint, &mut gate) {
                                MintStepOutcome::Yield => {
                                    iters += 1;
                                    assert!(iters < 100_000, "seed {seed}: the mint must commit");
                                }
                                MintStepOutcome::Done(Ok(ticket)) => {
                                    keyuse.drain_started_post(started, ticket);
                                    break;
                                }
                                MintStepOutcome::Done(Err(_)) => {
                                    keyuse.refuse(
                                        started.key,
                                        started.instance,
                                        started.category,
                                        started.started_ts_ns,
                                        started.mechanism,
                                        started.internal,
                                    );
                                    break;
                                }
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
                    keyuse.aggregates().len(),
                    pool.snapshot().charged_bytes,
                ));
            }
            assert_eq!(
                snapshots[1], snapshots[0],
                "seed {seed}: budgeted drain matches sync"
            );
        }
    }
