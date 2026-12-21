
    fn key(value: u64) -> RoleKey {
        RoleKey {
            namespace: 7,
            value,
        }
    }

    #[test]
    fn resource_reservations_release_requires_all_roles_and_merged_aliases() {
        let mut table = ReservationTable::try_new(2).unwrap();
        assert!(!table.reservation_is_released(ReservationId(0)));
        assert!(!table.reservation_is_released(ReservationId(1)));
        let a = table.insert(Role::Raw, key(1), None, 1, ()).unwrap();
        let b = table.insert(Role::H9Staged, key(2), None, 1, ()).unwrap();
        table.merge(a, b).unwrap();
        for role in [Role::H8Open, Role::Model, Role::Association] {
            table.insert(role, key(1), Some(b), 1, ()).unwrap();
        }
        assert!(!table.reservation_is_released(a));
        assert!(!table.reservation_is_released(b));
        for role in [Role::Raw, Role::H8Open, Role::Model, Role::H9Staged] {
            table
                .release(role, key(if role == Role::H9Staged { 2 } else { 1 }))
                .unwrap();
            assert!(!table.reservation_is_released(a));
            assert!(!table.reservation_is_released(b));
        }
        table.release(Role::Association, key(1)).unwrap();
        assert!(table.reservation_is_released(a));
        assert!(table.reservation_is_released(b));
        let next = table.insert(Role::Raw, key(1), None, 1, ()).unwrap();
        assert!(next != a && next != b);
        assert!(!table.reservation_is_released(next));
        assert!(table.reservation_is_released(a));
        assert!(table.reservation_is_released(b));
        assert!(!table.reservation_is_released(ReservationId(table.next + 1)));
        assert!(!table.reservation_is_released(ReservationId(0)));
    }

    #[test]
    fn resource_reservations_1024_same_operations_keep_five_physical_roles() {
        let mut table = ReservationTable::try_new(1_024).unwrap();
        let (_, allocations, bytes) = crate::test_alloc::count_allocs_during(|| {
            for value in 1..=1_024 {
                let id = table.insert(Role::Raw, key(value), None, 1, ()).unwrap();
                for (role, bytes) in [
                    (Role::H8Open, 2),
                    (Role::Model, 3),
                    (Role::H9Staged, 4),
                    (Role::Association, 5),
                ] {
                    assert_eq!(table.insert(role, key(value), Some(id), bytes, ()), Ok(id));
                }
            }
        });
        assert_eq!((allocations, bytes), (0, 0));
        assert_eq!((table.census(), table.bytes()), (1_024, 15_360));
        let (_, allocations, bytes) = crate::test_alloc::count_allocs_during(|| {
            assert_eq!(
                table.preflight(Role::Raw, key(1_025), None, 1),
                Err(Refusal::Full)
            );
        });
        assert_eq!((allocations, bytes), (0, 0));
        for value in 1..=1_024 {
            table.release(Role::H8Open, key(value)).unwrap();
        }
        assert_eq!((table.census(), table.bytes()), (1_024, 13_312));
        for role in [Role::Raw, Role::Model, Role::H9Staged, Role::Association] {
            for value in 1..=1_024 {
                table.release(role, key(value)).unwrap();
            }
        }
        assert_eq!((table.census(), table.bytes()), (0, 0));
    }

    #[test]
    fn resource_reservations_join_at_logical_limit_and_refuse_role_replay() {
        let mut table = ReservationTable::try_new(1).unwrap();
        let id = table.insert(Role::H8Open, key(1), None, 20, ()).unwrap();
        assert_eq!(table.preflight(Role::Model, key(99), Some(id), 30), Ok(()));
        table
            .insert(Role::Model, key(99), Some(id), 30, ())
            .unwrap();
        assert_eq!(
            table.insert(Role::Model, key(100), Some(id), 30, ()),
            Err(Refusal::Replay)
        );
        assert_eq!((table.census(), table.bytes()), (1, 50));
        table.release(Role::H8Open, key(1)).unwrap();
        assert_eq!((table.census(), table.bytes()), (1, 30));
        table.release(Role::Model, key(99)).unwrap();
        assert_eq!(
            table.insert(Role::Model, key(99), Some(id), 30, ()),
            Err(Refusal::Foreign)
        );
        let new = table.insert(Role::H8Open, key(1), None, 20, ()).unwrap();
        assert_ne!(new, id, "slot reuse cannot reuse reservation identities");
    }

    #[test]
    fn resource_reservations_proven_merge_preserves_aliases_and_physical_charges() {
        let mut table = ReservationTable::try_new(2).unwrap();
        let a = table.insert(Role::H8Open, key(1), None, 20, ()).unwrap();
        let b = table.insert(Role::H9Staged, key(2), None, 30, ()).unwrap();
        let merged = table.merge(a, b).unwrap();
        assert_eq!((table.census(), table.bytes()), (1, 50));
        assert_eq!(
            table.insert(Role::Model, key(3), Some(b), 40, ()),
            Ok(merged)
        );
        let c = table.insert(Role::H8Open, key(4), None, 10, ()).unwrap();
        assert_eq!(table.merge(merged, c), Err(Refusal::Replay));
        assert_eq!((table.census(), table.bytes()), (2, 100));
        table.release(Role::H8Open, key(1)).unwrap();
        assert_eq!((table.census(), table.bytes()), (2, 80));
        table.release(Role::H9Staged, key(2)).unwrap();
        table.release(Role::Model, key(3)).unwrap();
        assert_eq!((table.census(), table.bytes()), (1, 10));
    }

    #[test]
    fn resource_reservations_transfer_is_count_neutral_and_failure_preserves_source() {
        let mut table = ReservationTable::try_new(1).unwrap();
        let id = table.insert(Role::H9Staged, key(1), None, 40, ()).unwrap();
        let (same, old_bytes, ()) = table
            .transfer(Role::H9Staged, key(1), Role::Association, key(2), 50, ())
            .unwrap();
        assert_eq!((same, old_bytes), (id, 40));
        assert_eq!((table.census(), table.bytes()), (1, 50));
        assert_eq!(table.population(Role::H9Staged), 0);
        assert_eq!(table.population(Role::Association), 1);
        assert_eq!(
            table.transfer(Role::H9Staged, key(1), Role::Model, key(3), 60, ()),
            Err(Refusal::Foreign)
        );
        assert_eq!((table.census(), table.bytes()), (1, 50));
    }

    #[test]
    fn resource_reservations_table_has_one_exact_prepaid_allocation() {
        let expected = ReservationTable::<()>::allocation_bytes(1_024).unwrap();
        let (table, allocations, bytes) = crate::test_alloc::count_allocs_during(|| {
            ReservationTable::<()>::try_new(1_024).unwrap()
        });
        assert_eq!((allocations, bytes), (1, expected));
        assert_eq!(table.slots.capacity(), 1_024);
    }

    #[test]
    fn resource_reservations_staging_capacity_keeps_one_exact_prepaid_allocation() {
        // The production staging table keeps one prepaid allocation whose
        // bytes match the current layout (single-allocation plus
        // accounting consistency). This does not pin the layout size
        // itself: byte parity across revisions is checked by comparing
        // the measured `allocation_bytes` (1,081,344 for 4,096 `()`
        // slots here) rather than by this oracle.
        use crate::semantics_objects::journal::MAX_UNSETTLED_STAGED;

        let expected = ReservationTable::<()>::allocation_bytes(MAX_UNSETTLED_STAGED).unwrap();
        let (table, allocations, bytes) = crate::test_alloc::count_allocs_during(|| {
            ReservationTable::<()>::try_new(MAX_UNSETTLED_STAGED).unwrap()
        });
        assert_eq!((allocations, bytes), (1, expected));
        assert_eq!(table.slots.capacity(), MAX_UNSETTLED_STAGED);
    }

    #[test]
    fn resource_reservations_transfer_retains_old_physical_charge_until_drop() {
        struct Charge<'a> {
            live: &'a std::cell::Cell<usize>,
            bytes: usize,
        }
        impl Drop for Charge<'_> {
            fn drop(&mut self) {
                self.live.set(self.live.get() - self.bytes);
            }
        }
        let live = std::cell::Cell::new(0);
        let charge = |bytes| {
            live.set(live.get() + bytes);
            Charge { live: &live, bytes }
        };
        let mut table = ReservationTable::try_new(1).unwrap();
        let id = table
            .insert(Role::H9Staged, key(1), None, 40, charge(40))
            .unwrap();
        let (_, _, deferred) = table
            .transfer(
                Role::H9Staged,
                key(1),
                Role::Association,
                key(2),
                50,
                charge(50),
            )
            .unwrap();
        assert_eq!((table.census(), table.bytes(), live.get()), (1, 50, 90));
        assert!(matches!(
            table.insert(Role::Association, key(3), Some(id), 60, charge(60)),
            Err(Refusal::Replay)
        ));
        assert_eq!(
            live.get(),
            90,
            "a failed sibling role returns only its prospective charge"
        );
        drop(deferred);
        assert_eq!(
            live.get(),
            50,
            "the old physical copy decides when its charge ends"
        );
        drop(table);
        assert_eq!(live.get(), 0);
    }

    #[test]
    fn resource_reservations_exhaustion_and_byte_overflow_preserve_original_roles() {
        let mut table = ReservationTable::try_new(2).unwrap();
        let id = table
            .insert(Role::Raw, key(1), None, usize::MAX, ())
            .unwrap();
        assert_eq!(
            table.insert(Role::H8Open, key(1), Some(id), 1, ()),
            Err(Refusal::Full)
        );
        assert_eq!((table.census(), table.bytes()), (1, usize::MAX));
        table.next = u64::MAX;
        assert_eq!(
            table.insert(Role::Raw, key(2), None, 0, ()),
            Err(Refusal::Full)
        );
        assert_eq!(table.insert(Role::Model, key(1), Some(id), 0, ()), Ok(id));
        assert_eq!(table.population(Role::Raw), 1);
        assert_eq!(table.population(Role::Model), 1);
    }

    #[test]
    fn joint_keepup_reservation_lookups_are_bounded_at_full_occupancy() {
        let mut table = ReservationTable::try_new(1_024).unwrap();
        for value in 1..=1_024 {
            let id = table.insert(Role::Raw, key(value), None, 1, ()).unwrap();
            for (role, bytes) in [
                (Role::H8Open, 2),
                (Role::Model, 3),
                (Role::H9Staged, 4),
                (Role::Association, 5),
            ] {
                table.insert(role, key(value), Some(id), bytes, ()).unwrap();
            }
        }
        table.reset_test_slot_visits_for_test();
        let mut lookups = 0;
        for value in (1..=1_024u64).step_by(7) {
            for role in [
                Role::Raw,
                Role::H8Open,
                Role::Model,
                Role::H9Staged,
                Role::Association,
            ] {
                assert!(table.reservation(role, key(value)).is_some());
                assert!(table.member_bytes(role, key(value)).is_some());
                lookups += 2;
            }
        }
        let visits = table.test_slot_visits_for_test();
        assert!(
            visits < lookups * 64,
            "indexed lookups must not scan the table: {visits} visits for {lookups} lookups"
        );
    }

    #[test]
    fn joint_keepup_reservation_staging_capacity_lookups_and_allocation_stay_bounded() {
        // Production staging capacity: the ledger's 4,096-slot table
        // must stay indexed like the 1,024 table, not fall back to
        // linear scans (measured: 44% of the service core in key_slot
        // at 5k calls/s x 4 endpoints, 15-27% ring loss).
        use crate::semantics_objects::journal::MAX_UNSETTLED_STAGED;

        let capacity = MAX_UNSETTLED_STAGED;
        let mut table = ReservationTable::try_new(capacity).unwrap();
        table.reset_test_slot_visits_for_test();
        let mut ids = Vec::new();
        for value in 1..=(capacity as u64) {
            let id = table.insert(Role::Raw, key(value), None, 1, ()).unwrap();
            for (role, bytes) in [
                (Role::H8Open, 2),
                (Role::Model, 3),
                (Role::H9Staged, 4),
                (Role::Association, 5),
            ] {
                table.insert(role, key(value), Some(id), bytes, ()).unwrap();
            }
            ids.push(id);
        }
        let fill_visits = table.test_slot_visits_for_test();
        assert!(
            fill_visits < capacity * 5 * 64,
            "staging-capacity allocation must not scan the table: {fill_visits} visits"
        );
        table.reset_test_slot_visits_for_test();
        let mut lookups = 0;
        for value in (1..=(capacity as u64)).step_by(7) {
            for role in [
                Role::Raw,
                Role::H8Open,
                Role::Model,
                Role::H9Staged,
                Role::Association,
            ] {
                assert!(table.reservation(role, key(value)).is_some());
                assert!(table.member_bytes(role, key(value)).is_some());
                lookups += 2;
            }
        }
        for id in ids.iter().step_by(7) {
            assert!(table.id_slot_for_test(*id).is_some());
            lookups += 1;
        }
        let visits = table.test_slot_visits_for_test();
        assert!(
            visits < lookups * 64,
            "staging-capacity lookups must not scan the table: {visits} visits for {lookups} lookups"
        );
    }

    #[test]
    fn oversized_table_probe_counts_linear_fallback_exactly() {
        // One slot past the intrusive-index cutoff the probes walk
        // the table linearly: the owner's measured fallback for
        // oversized tables (production stays at 4,096 indexed). The
        // walk is linear by decision, so pin its count exactly — a
        // miss visits every slot, a hit visits its slot plus one —
        // on both the key and the id probe.
        let capacity = MAX_INDEXED + 1;
        let mut table = ReservationTable::try_new(capacity).unwrap();
        let id = table.insert(Role::Raw, key(1), None, 1, ()).unwrap();
        table.reset_test_slot_visits_for_test();
        assert!(table.reservation(Role::Raw, key(9_999_999)).is_none());
        assert_eq!(
            table.test_slot_visits_for_test(),
            capacity,
            "a fallback key miss counts every slot"
        );
        let hit = table
            .key_slot_for_test(Role::Raw, key(1))
            .expect("inserted row probes");
        table.reset_test_slot_visits_for_test();
        assert!(table.reservation(Role::Raw, key(1)).is_some());
        assert_eq!(
            table.test_slot_visits_for_test(),
            hit + 1,
            "a fallback key hit counts its slot plus one"
        );
        table.reset_test_slot_visits_for_test();
        assert!(table.id_slot_for_test(ReservationId(9_999_999)).is_none());
        assert_eq!(
            table.test_slot_visits_for_test(),
            capacity,
            "a fallback id miss counts every slot"
        );
        let id_hit = table.id_slot_for_test(id).expect("inserted id probes");
        table.reset_test_slot_visits_for_test();
        assert!(table.id_slot_for_test(id).is_some());
        assert_eq!(
            table.test_slot_visits_for_test(),
            id_hit + 1,
            "a fallback id hit counts its slot plus one"
        );
    }

    #[test]
    fn resource_reservations_index_matches_linear_model() {
        use crate::semantics_objects::journal::tests::KeepupRng;

        fn check(
            table: &ReservationTable<()>,
            capacity: usize,
            pairs: &[(Role, RoleKey)],
            ids: &[ReservationId],
        ) {
            for (role, key) in pairs {
                assert_eq!(
                    table.key_slot_for_test(*role, *key),
                    table.key_slot_linear_for_test(*role, *key),
                    "key lookup matches the linear scan"
                );
            }
            for id in ids {
                assert_eq!(
                    table.id_slot_for_test(*id),
                    table.id_slot_linear_for_test(*id),
                    "id lookup matches the linear scan"
                );
            }
            assert_eq!(
                table.free_list_len_for_test() + table.census(),
                capacity,
                "the free list accounts every slot"
            );
        }

        fn fuzz(capacity: usize, seed: u64, ops: usize) {
            let mut table = ReservationTable::try_new(capacity).unwrap();
            let mut rng = KeepupRng::new(seed);
            let roles = [
                Role::Raw,
                Role::H8Open,
                Role::Model,
                Role::H9Staged,
                Role::Association,
            ];
            let mut pairs: Vec<(Role, RoleKey)> = Vec::new();
            let mut ids: Vec<ReservationId> = Vec::new();
            let track = |pairs: &mut Vec<(Role, RoleKey)>, pair: (Role, RoleKey)| {
                if !pairs.contains(&pair) {
                    pairs.push(pair);
                }
            };
            for _ in 0..ops {
                match rng.below(100) {
                    0..60 => {
                        let pair = (roles[rng.below(5) as usize], key(1 + rng.below(24)));
                        track(&mut pairs, pair);
                        let existing = if !ids.is_empty() && rng.below(2) == 0 {
                            Some(ids[rng.below(ids.len() as u64) as usize])
                        } else {
                            None
                        };
                        if let Ok(id) =
                            table.insert(pair.0, pair.1, existing, rng.below(9) as usize, ())
                        {
                            ids.push(id);
                        }
                    }
                    60..75 => {
                        let pair = (roles[rng.below(5) as usize], key(1 + rng.below(24)));
                        track(&mut pairs, pair);
                        let _ = table.release(pair.0, pair.1);
                    }
                    75..83 => {
                        if ids.len() >= 2 {
                            let a = ids[rng.below(ids.len() as u64) as usize];
                            let b = ids[rng.below(ids.len() as u64) as usize];
                            let _ = table.merge(a, b);
                        }
                    }
                    83..90 => {
                        let from = (roles[rng.below(5) as usize], key(1 + rng.below(24)));
                        let to = (roles[rng.below(5) as usize], key(1 + rng.below(24)));
                        track(&mut pairs, from);
                        track(&mut pairs, to);
                        let _ =
                            table.transfer(from.0, from.1, to.0, to.1, rng.below(9) as usize, ());
                    }
                    90..93 => {
                        table.release_role(roles[rng.below(5) as usize]);
                    }
                    _ => {
                        let _ = (table.census(), table.bytes());
                    }
                }
                check(&table, capacity, &pairs, &ids);
            }
        }
        fuzz(8, 0x1bd9_1f16_39b1_2c4d, 600);
        fuzz(1_024, 0x9e37_79b9_7f4a_7c15, 200);
        fuzz(
            crate::semantics_objects::journal::MAX_UNSETTLED_STAGED,
            0x2b99_5f3c_8d41_e6a7,
            60,
        );
    }

    #[test]
    fn resource_reservations_unindexed_capacity_keeps_linear_scans() {
        // Past MAX_INDEXED (codes past the u16 link range) the table
        // keeps the old scans: behavior is identical, only the cost
        // differs. Exercises the fallback.
        let mut table = ReservationTable::try_new(MAX_INDEXED + 1).unwrap();
        assert!(!table.indexed());
        let a = table.insert(Role::Raw, key(1), None, 1, ()).unwrap();
        let b = table.insert(Role::Model, key(2), None, 1, ()).unwrap();
        table.merge(a, b).unwrap();
        table.insert(Role::H8Open, key(3), Some(a), 2, ()).unwrap();
        assert_eq!(table.key_slot_for_test(Role::Raw, key(1)), Some(0));
        assert_eq!(table.key_slot_for_test(Role::Model, key(2)), Some(0));
        assert_eq!(table.key_slot_for_test(Role::H8Open, key(3)), Some(0));
        assert_eq!(table.id_slot_for_test(b), Some(0));
        table.release(Role::Raw, key(1)).unwrap();
        table.release(Role::Model, key(2)).unwrap();
        table.release(Role::H8Open, key(3)).unwrap();
        assert_eq!((table.census(), table.bytes()), (0, 0));
        table.release_role(Role::Raw);
    }

    #[test]
    fn resource_reservations_unindexed_budgeted_pop_scans_linearly() {
        // Unindexed tables keep no free list: the budgeted pop scans
        // for a vacancy (one leaf per visited slot) instead of
        // refusing Full. A refused charge yields with nothing taken
        // (the retry resumes past the visited head); only a truly
        // full table refuses, after full coverage.
        let mut table = ReservationTable::<()>::try_new(MAX_INDEXED + 1).unwrap();
        assert!(!table.indexed());
        let mut gate = LeafBudget::new(0);
        let mut resume = 0;
        assert_eq!(
            table.budgeted_free_pop(&mut resume, &mut gate),
            FreePopOutcome::Yield
        );
        assert_eq!(gate.spent(), 0, "a refused charge reads nothing");
        assert_eq!(resume, 0, "a refused first charge visits nothing");
        let mut gate = LeafBudget::new(64);
        let mut resume = 0;
        assert_eq!(
            table.budgeted_free_pop(&mut resume, &mut gate),
            FreePopOutcome::Slot(0)
        );
        assert_eq!(gate.spent(), 1, "the fresh vacancy costs one visit");
        assert_eq!(resume, 1, "a taken vacancy advances the scan past it");
        table.init_fresh_operation(0);
        let mut gate = LeafBudget::new(64);
        let mut resume = 0;
        assert_eq!(
            table.budgeted_free_pop(&mut resume, &mut gate),
            FreePopOutcome::Slot(1)
        );
        assert_eq!(gate.spent(), 2, "one occupied head plus its vacancy");
        table.free_restore(1);
        let mut gate = LeafBudget::new(1);
        let mut resume = 0;
        assert_eq!(
            table.budgeted_free_pop(&mut resume, &mut gate),
            FreePopOutcome::Yield
        );
        assert_eq!(gate.spent(), 1, "the one credit dies on the occupied head");
        assert_eq!(resume, 1, "the yield saves its next visit");
    }

    #[test]
    fn resource_reservations_unindexed_budgeted_pop_resumes_past_the_credit_window() {
        // A vacancy past the 64-credit window must stay reachable: the
        // scan resumes across retries instead of re-scanning from zero
        // forever (a Yield without progress wedges the minting
        // disposal, which re-polls with a fresh gate per credit).
        let mut table = ReservationTable::<()>::try_new(MAX_INDEXED + 1).unwrap();
        assert!(!table.indexed());
        for at in 0..64 {
            table.init_fresh_operation(at);
        }
        assert_eq!(table.census(), 64);
        let mut found = None;
        let mut resume = 0;
        for retry in 0..300 {
            let mut gate = LeafBudget::new(64);
            match table.budgeted_free_pop(&mut resume, &mut gate) {
                FreePopOutcome::Slot(at) => {
                    found = Some(at);
                    break;
                }
                FreePopOutcome::Full => {
                    panic!("a vacancy at slot 64 must not refuse Full");
                }
                FreePopOutcome::Yield => {
                    assert!(gate.spent() <= 64, "retry {retry} spent above INV-2");
                }
            }
        }
        assert_eq!(found, Some(64), "the retry scan reaches the vacancy");
    }

    #[test]
    fn resource_reservations_unindexed_budgeted_pop_refuses_full_table_with_bounded_retries() {
        // A truly full unindexed table refuses Full after bounded
        // 64-credit retries — full coverage across calls — instead of
        // yielding forever (no 64-credit gate covers 13,107 slots at
        // once, so one call can never prove fullness alone).
        let mut table = ReservationTable::<()>::try_new(MAX_INDEXED + 1).unwrap();
        assert!(!table.indexed());
        for at in 0..MAX_INDEXED + 1 {
            table.init_fresh_operation(at);
        }
        assert_eq!(table.census(), MAX_INDEXED + 1);
        let mut refused = false;
        let mut resume = 0;
        for retry in 0..300 {
            let mut gate = LeafBudget::new(64);
            match table.budgeted_free_pop(&mut resume, &mut gate) {
                FreePopOutcome::Full => {
                    refused = true;
                    break;
                }
                FreePopOutcome::Slot(at) => {
                    panic!("a full table must not offer slot {at}");
                }
                FreePopOutcome::Yield => {
                    assert!(gate.spent() <= 64, "retry {retry} spent above INV-2");
                }
            }
        }
        assert!(refused, "bounded retries cover the full table and refuse");
    }

    #[test]
    fn resource_reservations_unindexed_budgeted_pop_restores_from_its_own_index() {
        // The restore protocol: after a pop advances past its slot,
        // the caller resets the scan to the restored slot and the
        // retry re-takes it (the mint's link-grant yield). Three-way
        // distinguishing setup: slot 0 stays occupied, so the first
        // pop takes slot 1; the retry must re-take slot 1 (no reset
        // would stride to slot 2) in exactly one leaf (a reset to
        // zero would re-scan the occupied slot 0 first).
        let mut table = ReservationTable::<()>::try_new(MAX_INDEXED + 1).unwrap();
        assert!(!table.indexed());
        table.init_fresh_operation(0);
        let mut gate = LeafBudget::new(64);
        let mut resume = 0;
        assert_eq!(
            table.budgeted_free_pop(&mut resume, &mut gate),
            FreePopOutcome::Slot(1)
        );
        assert_eq!(resume, 2, "a taken vacancy advances the scan past it");
        table.free_restore(1);
        resume = 1;
        let mut gate = LeafBudget::new(64);
        assert_eq!(
            table.budgeted_free_pop(&mut resume, &mut gate),
            FreePopOutcome::Slot(1),
            "the restored slot re-scans from its own index"
        );
        assert_eq!(
            gate.spent(),
            1,
            "the own-index retry visits only the restored slot"
        );
    }

    #[test]
    fn resource_reservations_high_slot_release_preserves_colliding_chain_across_reuse() {
        // Three same-bucket Association keys with the middle member in
        // high slot 4,095: releasing it (plus its Raw sibling) must
        // sever exactly its links, so the two survivors stay reachable
        // with their exact IDs and bytes after slot 4,095 is reused for
        // an Association key in another bucket. Pins the severed-chain
        // gap a high-slot unlink skip would leave.
        use crate::semantics_objects::journal::MAX_UNSETTLED_STAGED;

        let mut table = ReservationTable::try_new(MAX_UNSETTLED_STAGED).unwrap();
        for value in 1..=4_094u64 {
            let id = table.insert(Role::Raw, key(value), None, 1, ()).unwrap();
            assert_eq!(id.0, value);
        }
        let bucket_of = |value| ReservationTable::<()>::key_bucket(Role::Association, key(value));
        let bucket = bucket_of(200_001);
        let mut colliding = vec![200_001u64];
        for value in 200_002..300_000u64 {
            if bucket_of(value) == bucket {
                colliding.push(value);
                if colliding.len() == 3 {
                    break;
                }
            }
        }
        assert_eq!(colliding.len(), 3, "three same-bucket Association keys");
        let (a_assoc, b_assoc, c_assoc) = (colliding[0], colliding[1], colliding[2]);
        let (a_raw, b_raw, c_raw) = (100_001u64, 100_002u64, 100_003u64);
        let a_id = table.insert(Role::Raw, key(a_raw), None, 10, ()).unwrap();
        assert_eq!(a_id.0, 4_095);
        assert_eq!(
            table.insert(Role::Association, key(a_assoc), Some(a_id), 20, ()),
            Ok(a_id)
        );
        assert_eq!(
            table.key_slot_for_test(Role::Association, key(a_assoc)),
            Some(4_094)
        );
        let b_id = table.insert(Role::Raw, key(b_raw), None, 10, ()).unwrap();
        assert_eq!(b_id.0, 4_096);
        assert_eq!(
            table.insert(Role::Association, key(b_assoc), Some(b_id), 20, ()),
            Ok(b_id)
        );
        assert_eq!(
            table.key_slot_for_test(Role::Association, key(b_assoc)),
            Some(4_095)
        );
        table.release(Role::Raw, key(1)).unwrap();
        assert_eq!(table.reservation(Role::Raw, key(1)), None);
        let c_id = table.insert(Role::Raw, key(c_raw), None, 10, ()).unwrap();
        assert_eq!(c_id.0, 4_097);
        assert_eq!(
            table.insert(Role::Association, key(c_assoc), Some(c_id), 20, ()),
            Ok(c_id)
        );
        assert_eq!(
            table.key_slot_for_test(Role::Association, key(c_assoc)),
            Some(0)
        );
        table
            .release(Role::Association, key(b_assoc))
            .expect("the high-slot member releases");
        table.release(Role::Raw, key(b_raw)).unwrap();
        assert_eq!(table.reservation(Role::Association, key(b_assoc)), None);
        assert_eq!(table.member_bytes(Role::Association, key(b_assoc)), None);
        assert_eq!(table.reservation(Role::Raw, key(b_raw)), None);
        assert_eq!(
            table.reservation(Role::Association, key(a_assoc)),
            Some(a_id)
        );
        assert_eq!(
            table.member_bytes(Role::Association, key(a_assoc)),
            Some(20)
        );
        assert_eq!(table.member_bytes(Role::Raw, key(a_raw)), Some(10));
        assert_eq!(
            table.reservation(Role::Association, key(c_assoc)),
            Some(c_id)
        );
        assert_eq!(
            table.member_bytes(Role::Association, key(c_assoc)),
            Some(20)
        );
        assert_eq!(table.member_bytes(Role::Raw, key(c_raw)), Some(10));
        let mut d_assoc = 300_001u64;
        while bucket_of(d_assoc) == bucket {
            d_assoc += 1;
        }
        let d_raw = 100_004u64;
        let d_id = table.insert(Role::Raw, key(d_raw), None, 11, ()).unwrap();
        assert_eq!(d_id.0, 4_098);
        assert_eq!(
            table.key_slot_for_test(Role::Raw, key(d_raw)),
            Some(4_095),
            "the replacement reuses the freed high slot"
        );
        assert_eq!(
            table.insert(Role::Association, key(d_assoc), Some(d_id), 21, ()),
            Ok(d_id)
        );
        assert_eq!(
            table.reservation(Role::Association, key(a_assoc)),
            Some(a_id)
        );
        assert_eq!(
            table.member_bytes(Role::Association, key(a_assoc)),
            Some(20)
        );
        assert_eq!(table.member_bytes(Role::Raw, key(a_raw)), Some(10));
        assert_eq!(table.id_slot_for_test(a_id), Some(4_094));
        assert_eq!(
            table.reservation(Role::Association, key(c_assoc)),
            Some(c_id)
        );
        assert_eq!(
            table.member_bytes(Role::Association, key(c_assoc)),
            Some(20)
        );
        assert_eq!(table.member_bytes(Role::Raw, key(c_raw)), Some(10));
        assert_eq!(table.id_slot_for_test(c_id), Some(0));
        assert_eq!(table.reservation(Role::Association, key(b_assoc)), None);
        assert_eq!(table.reservation(Role::Raw, key(b_raw)), None);
        assert!(table.reservation_is_released(b_id));
        assert_eq!(
            table.reservation(Role::Association, key(d_assoc)),
            Some(d_id)
        );
        assert_eq!(
            table.member_bytes(Role::Association, key(d_assoc)),
            Some(21)
        );
        assert_eq!(table.member_bytes(Role::Raw, key(d_raw)), Some(11));
        assert_eq!(table.id_slot_for_test(d_id), Some(4_095));
    }
