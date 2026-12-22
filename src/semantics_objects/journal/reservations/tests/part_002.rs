
    #[test]
    fn resource_reservations_literal_13106_exercises_last_slot_and_highest_lane() {
        // Literal cutover pin (13,106 indexed, 13,107 linear): fill
        // 13,106, merge four single-role donors into last slot 13,105 so
        // it holds five aliases (id lane 4) and the Association role
        // (key lane 4, node code 65,529), release every alias, refuse a
        // new ID after minting u64::MAX, and verify the literal 13,107
        // fallback.
        assert_eq!(MAX_INDEXED, 13_106);
        let mut table = ReservationTable::try_new(13_106).unwrap();
        assert!(table.indexed());
        for value in 1..=13_101u64 {
            table.insert(Role::Raw, key(value), None, 1, ()).unwrap();
        }
        let h8 = table
            .insert(Role::H8Open, key(500_001), None, 2, ())
            .unwrap();
        let model = table
            .insert(Role::Model, key(500_002), None, 3, ())
            .unwrap();
        let staged = table
            .insert(Role::H9Staged, key(500_003), None, 4, ())
            .unwrap();
        let assoc = table
            .insert(Role::Association, key(500_004), None, 5, ())
            .unwrap();
        let target = table.insert(Role::Raw, key(500_005), None, 1, ()).unwrap();
        assert_eq!(
            table.key_slot_for_test(Role::Raw, key(500_005)),
            Some(13_105)
        );
        let head = table.merge(target, h8).unwrap();
        assert_eq!(head, target);
        assert_eq!(table.merge(head, model).unwrap(), target);
        assert_eq!(table.merge(target, staged).unwrap(), target);
        assert_eq!(table.merge(target, assoc).unwrap(), target);
        assert_eq!((table.census(), table.bytes()), (13_102, 13_101 + 15));
        for (role, value) in [
            (Role::Raw, 500_005),
            (Role::H8Open, 500_001),
            (Role::Model, 500_002),
            (Role::H9Staged, 500_003),
            (Role::Association, 500_004),
        ] {
            assert_eq!(
                table.key_slot_for_test(role, key(value)),
                Some(13_105),
                "last slot holds every lane"
            );
        }
        for id in [target, h8, model, staged, assoc] {
            assert_eq!(
                table.id_slot_for_test(id),
                Some(13_105),
                "last slot holds every alias through lane 4"
            );
        }
        assert_eq!(
            table.reservation(Role::Association, key(500_004)),
            Some(target)
        );
        for (role, value) in [
            (Role::Raw, 500_005),
            (Role::H8Open, 500_001),
            (Role::Model, 500_002),
            (Role::H9Staged, 500_003),
            (Role::Association, 500_004),
        ] {
            table.release(role, key(value)).unwrap();
        }
        assert_eq!((table.census(), table.bytes()), (13_101, 13_101));
        for id in [target, h8, model, staged, assoc] {
            assert!(table.reservation_is_released(id));
        }
        table.next = u64::MAX;
        assert_eq!(
            table.insert(Role::Raw, key(600_001), None, 1, ()),
            Err(Refusal::Full)
        );
        let mut fallback = ReservationTable::try_new(13_107).unwrap();
        assert!(!fallback.indexed());
        let a = fallback.insert(Role::Raw, key(1), None, 1, ()).unwrap();
        let b = fallback.insert(Role::Model, key(2), None, 1, ()).unwrap();
        fallback.merge(a, b).unwrap();
        fallback
            .insert(Role::H8Open, key(3), Some(a), 2, ())
            .unwrap();
        assert_eq!(fallback.key_slot_for_test(Role::Raw, key(1)), Some(0));
        assert_eq!(fallback.id_slot_for_test(b), Some(0));
        fallback.release(Role::Raw, key(1)).unwrap();
        fallback.release(Role::Model, key(2)).unwrap();
        fallback.release(Role::H8Open, key(3)).unwrap();
        assert_eq!((fallback.census(), fallback.bytes()), (0, 0));
        // Bulk release at the last linear slot (13,106): the sweep
        // must not encode a node code for the unindexed table.
        let mut last = ReservationTable::try_new(13_107).unwrap();
        assert!(!last.indexed());
        let first = last.insert(Role::Raw, key(1), None, 1, ()).unwrap();
        for value in 2..=13_106u64 {
            last.insert(Role::Raw, key(value), None, 1, ()).unwrap();
        }
        let doomed = last
            .insert(Role::H8Open, key(500_001), None, 2, ())
            .unwrap();
        assert_eq!(
            last.key_slot_for_test(Role::H8Open, key(500_001)),
            Some(13_106)
        );
        last.release_role(Role::H8Open);
        assert_eq!(last.population(Role::H8Open), 0);
        assert_eq!(
            last.reservation(Role::H8Open, key(500_001)),
            None,
            "the last-slot H8 membership is gone"
        );
        assert!(last.reservation_is_released(doomed));
        assert_eq!((last.census(), last.bytes()), (13_106, 13_106));
        assert_eq!(
            last.reservation(Role::Raw, key(1)),
            Some(first),
            "preserved members stay reachable"
        );
        assert_eq!(last.member_bytes(Role::Raw, key(13_106)), Some(1));
    }

    #[test]
    fn resource_reservations_void_credit_counts_every_visit_and_link_read() {
        // 512 standalone H8 members in the 4,096 staging table force
        // multi-credit cleanup at 64 units. Each step's independently
        // counted slot visits plus link reads (bucket-head,
        // predecessor and target-successor loads across the key and
        // id chains) must not exceed its credit, and the reported
        // spent must match that count. The same void driven one unit
        // at a time must also stay within one read per step.
        const BULK: u64 = 512;
        const BASE: u64 = 500_000;
        for budget in [64usize, 1usize] {
            let mut table = ReservationTable::try_new(4_096).unwrap();
            for ordinal in 0..BULK {
                table
                    .insert(
                        Role::H8Open,
                        RoleKey {
                            namespace: 0,
                            value: BASE + ordinal,
                        },
                        None,
                        10,
                        (),
                    )
                    .unwrap();
            }
            assert_eq!(table.population(Role::H8Open), BULK as usize);
            let mut cursor = ReleaseRoleCursor::new();
            let mut steps = 0;
            let mut saw_partial = false;
            loop {
                table.reset_test_leaf_reads_for_test();
                let mut gate = LeafBudget::new(budget);
                let done = table.release_role_step(Role::H8Open, &mut cursor, &mut gate);
                let spent = gate.spent();
                let actual = table.test_leaf_reads_for_test();
                assert!(
                    spent <= budget,
                    "credit {budget} reported {spent} above its budget"
                );
                assert!(
                    actual <= budget,
                    "credit {budget} performed {actual} leaf reads \
                     (reported {spent})"
                );
                assert_eq!(
                    spent, actual,
                    "credit {budget} must debit every leaf read it performs"
                );
                steps += 1;
                if done {
                    break;
                }
                saw_partial = true;
                assert!(steps < 20_000, "the void sweep must complete");
            }
            assert!(
                saw_partial,
                "credit {budget} must need several steps for 512 H8"
            );
            assert_eq!(table.population(Role::H8Open), 0);
            assert_eq!((table.census(), table.bytes()), (0, 0));
        }
    }

    #[test]
    fn resource_reservations_key_nonhead_unlink_counts_single_head_read() {
        // Two colliding key members: unlinking the non-head with
        // budget 1 must debit exactly the one head load it performs.
        const BASE: u64 = 500_000;
        let mut seen = std::collections::HashMap::new();
        let mut pair = None;
        for ordinal in 0..20_000u64 {
            let candidate = RoleKey {
                namespace: 0,
                value: BASE + ordinal,
            };
            let bucket = ReservationTable::<()>::key_bucket(Role::H8Open, candidate);
            if let Some(prev) = seen.get(&bucket) {
                pair = Some((*prev, BASE + ordinal));
                break;
            }
            seen.insert(bucket, BASE + ordinal);
        }
        let (first, second) = pair.expect("colliding keys exist");
        let mut table = ReservationTable::try_new(16).unwrap();
        let key_first = RoleKey {
            namespace: 0,
            value: first,
        };
        let key_second = RoleKey {
            namespace: 0,
            value: second,
        };
        table.insert(Role::H8Open, key_first, None, 10, ()).unwrap();
        table
            .insert(Role::H8Open, key_second, None, 10, ())
            .unwrap();
        let at_first = table.key_slot_for_test(Role::H8Open, key_first).unwrap();
        let at_second = table.key_slot_for_test(Role::H8Open, key_second).unwrap();
        let bucket = ReservationTable::<()>::key_bucket(Role::H8Open, key_first);
        assert_eq!(
            bucket,
            ReservationTable::<()>::key_bucket(Role::H8Open, key_second),
            "the pair collides"
        );
        assert_eq!(
            table.key_heads[bucket],
            node_code(at_second, 1),
            "the second insert is the head"
        );
        let mut pending = PendingUnlink {
            plane: KEY_LINKS,
            bucket,
            node: node_code(at_first, 1),
            prev: INDEX_NONE,
            splice_ready: false,
        };
        table.reset_test_leaf_reads_for_test();
        let mut gate = LeafBudget::new(1);
        let done = table.chain_unlink_step(&mut pending, &mut gate);
        let spent = gate.spent();
        let actual = table.test_leaf_reads_for_test();
        assert!(!done, "budget 1 cannot finish a non-head splice");
        assert_eq!(spent, 1, "one debit for the head load");
        assert_eq!(actual, 1, "exactly one head load occurs");
    }

    #[test]
    fn resource_reservations_id_nonhead_unlink_counts_single_head_read() {
        // Two colliding alias identities: unlinking the non-head alias
        // with budget 1 must debit exactly the one head load it performs.
        let mut table = ReservationTable::try_new(256).unwrap();
        let mut seen = std::collections::HashMap::new();
        let mut pair = None;
        for value in 1..=200u64 {
            let id = table.insert(Role::Raw, key(value), None, 1, ()).unwrap();
            let bucket = ReservationTable::<()>::id_bucket(id);
            if let Some(prev) = seen.get(&bucket) {
                pair = Some((*prev, id));
                break;
            }
            seen.insert(bucket, id);
        }
        let (first, second) = pair.expect("sequential identities collide");
        let at_first = table.id_slot_for_test(first).unwrap();
        let at_second = table.id_slot_for_test(second).unwrap();
        let bucket = ReservationTable::<()>::id_bucket(first);
        assert_eq!(
            bucket,
            ReservationTable::<()>::id_bucket(second),
            "the pair collides"
        );
        assert_eq!(
            table.id_heads[bucket],
            node_code(at_second, 0),
            "the second insert is the head"
        );
        let mut pending = PendingUnlink {
            plane: ID_LINKS,
            bucket,
            node: node_code(at_first, 0),
            prev: INDEX_NONE,
            splice_ready: false,
        };
        table.reset_test_leaf_reads_for_test();
        let mut gate = LeafBudget::new(1);
        let done = table.chain_unlink_step(&mut pending, &mut gate);
        let spent = gate.spent();
        let actual = table.test_leaf_reads_for_test();
        assert!(!done, "budget 1 cannot finish a non-head splice");
        assert_eq!(spent, 1, "one debit for the head load");
        assert_eq!(actual, 1, "exactly one head load occurs");
    }

    /// Deterministic xorshift64* (no dependency): the property test's
    /// fuzz PRNG over mixed-lane fixtures.
    fn xorshift_next(state: &mut u64) -> u64 {
        let mut x = *state;
        x ^= x >> 12;
        x ^= x << 25;
        x ^= x >> 27;
        *state = x;
        x.wrapping_mul(0x2545_f491_4f6c_dd1d)
    }

    #[test]
    fn resource_reservations_property_mixed_lane_reads_never_exceed_debited() {
        let roles = [
            Role::Raw,
            Role::H8Open,
            Role::Model,
            Role::H9Staged,
            Role::Association,
        ];
        for seed in 0..100u64 {
            let mut rng = seed
                .wrapping_mul(0x9e37_79b9_7f4a_7c15)
                .wrapping_add(0x1234_5678_9abc_def1);
            let capacity = [16usize, 256, 4_096][(xorshift_next(&mut rng) % 3) as usize];
            let fills = (xorshift_next(&mut rng) % (capacity.min(256) as u64)) as usize + 1;
            let mut table = ReservationTable::try_new(capacity).unwrap();
            let mut present: Vec<(Role, RoleKey)> = Vec::new();
            for _ in 0..fills {
                let role = roles[(xorshift_next(&mut rng) % 5) as usize];
                let key = RoleKey {
                    namespace: xorshift_next(&mut rng) % 4,
                    value: (xorshift_next(&mut rng) % 50_000) + 1,
                };
                if table.insert(role, key, None, 1, ()).is_ok() {
                    present.push((role, key));
                }
            }
            let budget = [0usize, 1, 2, 63, 64, 65, 128][(xorshift_next(&mut rng) % 7) as usize];
            let target = if !present.is_empty() && xorshift_next(&mut rng).is_multiple_of(2) {
                let pick = (xorshift_next(&mut rng) % present.len() as u64) as usize;
                present[pick]
            } else {
                (
                    roles[(xorshift_next(&mut rng) % 5) as usize],
                    RoleKey {
                        namespace: xorshift_next(&mut rng) % 4,
                        value: 900_000 + (xorshift_next(&mut rng) % 50_000),
                    },
                )
            };
            let mut cursor = table.single_release_cursor(target.0, target.1);
            let mut steps = 0;
            let mut sum_spent = 0usize;
            let mut sum_reads = 0usize;
            loop {
                table.reset_test_leaf_reads_for_test();
                let mut gate = LeafBudget::new(budget);
                let (done, _) = table.release_single_step(&mut cursor, &mut gate);
                let spent = gate.spent();
                let reads = table.test_leaf_reads_for_test();
                assert_eq!(
                    spent, reads,
                    "seed {seed}: spent {spent} must equal reads {reads}"
                );
                assert!(
                    spent <= budget,
                    "seed {seed}: spent {spent} above credit {budget}"
                );
                assert!(
                    reads <= spent,
                    "seed {seed}: reads {reads} above debited {spent}"
                );
                sum_spent += spent;
                sum_reads += reads;
                steps += 1;
                if done {
                    break;
                }
                assert!(
                    steps < 20_000,
                    "seed {seed}: the budgeted release must complete"
                );
                if budget == 0 {
                    break;
                }
            }
            assert_eq!(
                sum_reads, sum_spent,
                "seed {seed}: total reads must equal total debited"
            );
            let sweep_role = roles[(xorshift_next(&mut rng) % 5) as usize];
            let mut sweep = ReleaseRoleCursor::new();
            let mut sweep_steps = 0;
            loop {
                table.reset_test_leaf_reads_for_test();
                let mut gate = LeafBudget::new(budget);
                let done = table.release_role_step(sweep_role, &mut sweep, &mut gate);
                let spent = gate.spent();
                let reads = table.test_leaf_reads_for_test();
                assert_eq!(
                    spent, reads,
                    "seed {seed}: sweep spent {spent} must equal reads {reads}"
                );
                assert!(
                    spent <= budget,
                    "seed {seed}: sweep spent {spent} above credit {budget}"
                );
                sweep_steps += 1;
                if done {
                    break;
                }
                assert!(
                    sweep_steps < 40_000,
                    "seed {seed}: the budgeted sweep must complete"
                );
                if budget == 0 {
                    break;
                }
            }
        }
    }

    /// Slice one budgeted fn's body out of this file's source: from
    /// its definition to the next item (any visibility), so the scan
    /// never bleeds into neighbors.
    fn budgeted_fn_body<'a>(source: &'a str, name: &str) -> &'a str {
        let start = source.find(name).expect("budgeted fn present");
        let rest = &source[start..];
        let end = ["\n    fn ", "\n    pub(super) fn ", "\n    pub(crate) fn "]
            .iter()
            .filter_map(|marker| rest.find(marker))
            .min()
            .map(|offset| start + offset)
            .unwrap_or(source.len());
        &source[start..end]
    }

    /// The one direct-read detector for budgeted bodies and fixtures:
    /// counts lines with a head/link read outside the gate. `heads[`
    /// subsumes `key_heads[`/`id_heads[` and also catches a real
    /// aliased read (`let heads = &self.key_heads; ... heads[b]`);
    /// plain writes (`] =`, not `] ==`) are allowed (splices perform
    /// no read); comment lines are skipped. Occupied-list loads count
    /// too: a bare `self.occ_head`/`self.occ_tail` load and a slot-link
    /// read (`slots[` with `.occ_prev`/`.occ_next`) are direct, while
    /// the gate call (`budgeted_occ_head`), retained snapshot
    /// neighbors (`snapshot.occ_*`, `pending.occ_*`), struct field
    /// plumbing, mutable borrows for the write-only unlink helper
    /// (`&mut self.occ_head`/`tail`), and splice writes are allowed.
    fn count_direct_reads(body: &str) -> usize {
        let mut direct_reads = 0;
        for line in body.lines() {
            let trimmed = line.trim();
            if trimmed.starts_with("///") || trimmed.starts_with("//") {
                continue;
            }
            for marker in ["heads[", ".next["] {
                if let Some(at) = line.find(marker) {
                    let after = &line[at + marker.len()..];
                    // A splice assignment (`heads[b] = node`) writes
                    // without reading; an equality comparison
                    // (`heads[b] == node`) starts with the same three
                    // bytes but reads, so only a `=` not followed by
                    // a second `=` exempts the line.
                    let is_write = match after.find("] =") {
                        None => false,
                        Some(pos) => !after[pos + 3..].starts_with('='),
                    };
                    if !is_write {
                        direct_reads += 1;
                    }
                }
            }
            // Occupied-list head/tail: a bare load reads outside the
            // gate; mutable borrows pass the links for write-only
            // splicing and the gate call bills its own load.
            if !line.contains("budgeted_occ_head")
                && !line.contains("&mut self.occ_head")
                && !line.contains("&mut self.occ_tail")
                && (line.contains("self.occ_head") || line.contains("self.occ_tail"))
            {
                direct_reads += 1;
            }
            // Occupied-list slot links: a slot read bills through the
            // snapshot gate, so any slot-link load in a driver is
            // direct. Retained `snapshot.occ_*`/`pending.occ_*` and
            // field plumbing carry no `slots[` and stay allowed; a
            // splice write (`=`, not `==`) performs no read.
            if line.contains("slots[") && (line.contains(".occ_prev") || line.contains(".occ_next"))
            {
                let is_write = [".occ_prev", ".occ_next"].iter().any(|marker| {
                    line.find(marker).is_some_and(|at| {
                        let after = line[at + marker.len()..].trim_start();
                        after.starts_with('=') && !after[1..].starts_with('=')
                    })
                });
                if !is_write {
                    direct_reads += 1;
                }
            }
        }
        direct_reads
    }

    /// The budgeted paths must read heads/links only through the
    /// single pre-debit gate (the `budgeted_*` vocabulary below):
    /// direct head/link READS in a budgeted driver fail this test
    /// (writes are allowed: splices perform no read). This catches
    /// the review's repeat-read mutation
    /// (`black_box(heads[bucket])` with debits unchanged): the extra
    /// load appears as a direct read and fails the scan.
    #[test]
    fn budgeted_paths_use_only_the_debiting_accessor() {
        let source = crate::test_support::split_sources::read(
            "src/semantics_objects/journal/reservations.rs",
        );
        for name in [
            "fn release_single_step",
            "fn release_role_step",
            "fn chain_unlink_step",
            "fn mint_walk_step",
        ] {
            let body = budgeted_fn_body(source, name);
            assert!(
                body.contains("budgeted_head")
                    || body.contains("budgeted_next")
                    || body.contains("budgeted_match")
                    || body.contains("budgeted_slot_key")
                    || body.contains("budgeted_slot_snapshot")
                    || body.contains("chain_unlink_step"),
                "{name} must go through the debiting gate"
            );
            assert_eq!(
                count_direct_reads(body),
                0,
                "{name} must not read heads/links outside the gate"
            );
        }
    }

    /// The scanner above must catch a forced extra head load: a fake
    /// budgeted body with `black_box(heads[bucket])` and unchanged
    /// debits fails the same detector, as does a realistic aliased
    /// mutation (`let heads = &self.key_heads;` plus the extra load).
    #[test]
    fn budgeted_accessor_scan_catches_a_repeated_head_read() {
        let fake = r#"
    fn release_single_step(&mut self) {
        let head = heads[bucket];
        pending.prev = std::hint::black_box(heads[pending.bucket]);
        spent += 1;
    }
"#;
        assert_eq!(
            count_direct_reads(fake),
            2,
            "the fake body has two direct reads"
        );
        let aliased = r#"
    fn release_role_step(&mut self) {
        let heads = &self.key_heads;
        let head = heads[bucket];
        pending.prev = std::hint::black_box(heads[pending.bucket]);
        spent += 1;
    }
"#;
        assert_eq!(
            count_direct_reads(aliased),
            2,
            "a real aliased head load is still a direct read"
        );
        let compared = r#"
    fn chain_unlink_step(&mut self) {
        let same = std::hint::black_box(heads[bucket] == successor);
        spent += 1;
    }
"#;
        assert_eq!(
            count_direct_reads(compared),
            1,
            "an equality comparison still reads the head"
        );
        let assigned = r#"
    fn chain_unlink_step(&mut self) {
        heads[bucket] = successor;
        spent += 1;
    }
"#;
        assert_eq!(
            count_direct_reads(assigned),
            0,
            "a splice write performs no read"
        );
    }

    /// The scanner above must catch a forced extra occupied-list load:
    /// a fake budgeted body with `black_box(self.occ_head)` and
    /// unchanged debits fails the same detector, as does a slot-link
    /// reload — while the gate call, retained snapshot neighbors, and
    /// write-only unlink borrows stay allowed.
    #[test]
    fn budgeted_accessor_scan_catches_a_repeated_occ_read() {
        let fake_head = r#"
    fn release_role_step(&mut self) {
        let _probe = std::hint::black_box(self.occ_head);
        spent += 1;
    }
"#;
        assert_eq!(
            count_direct_reads(fake_head),
            1,
            "the fake body has one direct occ-head read"
        );
        let fake_link = r#"
    fn release_single_step(&mut self) {
        let prev = std::hint::black_box(self.slots[at].occ_prev);
        spent += 1;
    }
"#;
        assert_eq!(
            count_direct_reads(fake_link),
            1,
            "a slot-link reload is still a direct read"
        );
        let allowed = r#"
    fn release_single_step(&mut self) {
        let Some(head) = self.budgeted_occ_head(gate) else {
            return false;
        };
        Self::occ_unlink_known(
            &mut self.occ_head,
            &mut self.occ_tail,
            &mut self.slots,
            at,
            snapshot.occ_prev,
            snapshot.occ_next,
        );
        spent += 1;
    }
"#;
        assert_eq!(
            count_direct_reads(allowed),
            0,
            "the gate, retained neighbors and unlink borrows perform no direct read"
        );
        let splice_write = r#"
    fn occ_unlink_known(head: &mut u32, slots: &mut [TableSlot<()>]) {
        slots[prev as usize].occ_next = next;
        spent += 1;
    }
"#;
        assert_eq!(
            count_direct_reads(splice_write),
            0,
            "a splice write performs no read"
        );
    }

    /// Budgeted release subcursors share one mutable gate: the single
    /// release step must not mint a fresh gate, the ledger step must
    /// take the gate (not a bare budget), and the feed disposal must
    /// not debit subcursor work after it returns.
    #[test]
    fn budgeted_release_paths_share_one_gate() {
        let reservations = crate::test_support::split_sources::read(
            "src/semantics_objects/journal/reservations.rs",
        );
        let body = budgeted_fn_body(reservations, "fn release_single_step");
        assert!(
            !body.contains("LeafBudget::new"),
            "release_single_step must share the caller's gate, not mint one"
        );
        let ledger =
            crate::test_support::split_sources::read("src/semantics_objects/journal/ledger.rs");
        let start = ledger
            .find("fn release_step")
            .expect("ledger release step present");
        let rest = &ledger[start..];
        let end = rest
            .find("\n    fn ")
            .map(|offset| start + offset)
            .unwrap_or(ledger.len());
        let body = &ledger[start..end];
        assert!(
            body.contains("&mut LeafBudget"),
            "ledger release_step must take the shared mutable gate"
        );
        let keyuse = crate::test_support::split_sources::read("src/semantics_key_use.rs");
        assert!(
            !keyuse.contains("for _ in 0..used"),
            "the feed disposal must not debit subcursor work after return"
        );
    }

    /// Budgeted release drivers must not re-read a slot after its
    /// charged visit: vacancy and alias facts come from the charged
    /// visit's retained snapshot, never from a post-unlink reload.
    /// Occupied-list neighbors likewise come from the snapshot via
    /// `occ_unlink_known`, never from the re-reading `occ_unlink`.
    #[test]
    fn budgeted_release_paths_fold_slot_rereads_into_charged_visits() {
        let source = crate::test_support::split_sources::read(
            "src/semantics_objects/journal/reservations.rs",
        );
        for name in ["fn release_single_step", "fn release_role_step"] {
            let body = budgeted_fn_body(source, name);
            assert!(
                !body.contains("slot_is_vacant("),
                "{name} must not reload vacancy after its charged visit"
            );
            assert!(
                !body.contains(".operation.as_ref()"),
                "{name} must not reload the slot after its charged visit"
            );
            assert!(
                !body.contains("occ_unlink("),
                "{name} must not reload occupied links after its charged visit \
                 (use occ_unlink_known with retained neighbors)"
            );
        }
    }

    #[test]
    fn resource_reservations_void_sweep_visits_occupied_slots_only() {
        // Three H8 members plus one Model sibling in the 4,096 staging
        // table: the sweep must bill the occupied slots (plus the head
        // load and the members' link reads), not the vacant capacity
        // — one 64-unit credit completes it, every H8 gone, the
        // sibling untouched.
        let mut table = ReservationTable::try_new(4_096).unwrap();
        for ordinal in 0..3u64 {
            table
                .insert(Role::H8Open, key(500_000 + ordinal), None, 10, ())
                .unwrap();
        }
        table
            .insert(Role::Model, key(600_000), None, 20, ())
            .unwrap();
        assert_eq!(table.population(Role::H8Open), 3);
        let mut cursor = ReleaseRoleCursor::new();
        table.reset_test_leaf_reads_for_test();
        let mut gate = LeafBudget::new(64);
        let done = table.release_role_step(Role::H8Open, &mut cursor, &mut gate);
        let spent = gate.spent();
        assert!(done, "a 4-operation sparse void completes in one credit");
        assert!(
            spent < 64,
            "the sparse void bills its occupied slots, not the capacity: {spent}"
        );
        assert_eq!(
            spent,
            table.test_leaf_reads_for_test(),
            "every billed leaf was read"
        );
        assert_eq!(table.population(Role::H8Open), 0);
        assert_eq!(table.population(Role::Model), 1);
        assert_eq!(table.member_bytes(Role::Model, key(600_000)), Some(20));
        assert_eq!((table.census(), table.bytes()), (1, 20));
    }

    #[test]
    fn resource_reservations_occupied_list_tracks_live_operations() {
        // The sweep walks the occupied list, so listing must match
        // liveness exactly across insert, merge, release and a void
        // sweep (vacated slots leave, survivors stay, order aside).
        let listed = |table: &ReservationTable<()>| {
            let mut slots = Vec::new();
            let mut node = table.occ_head;
            while node != OCC_NONE {
                slots.push(node as usize);
                node = table.slots[node as usize].occ_next;
            }
            slots.sort_unstable();
            slots
        };
        let live = |table: &ReservationTable<()>| {
            table
                .slots
                .iter()
                .enumerate()
                .filter_map(|(at, slot)| slot.operation.is_some().then_some(at))
                .collect::<Vec<_>>()
        };
        let mut table = ReservationTable::try_new(64).unwrap();
        let a = table.insert(Role::Raw, key(1), None, 1, ()).unwrap();
        let b = table.insert(Role::Model, key(2), None, 1, ()).unwrap();
        table.insert(Role::H8Open, key(3), None, 1, ()).unwrap();
        assert_eq!(listed(&table), live(&table));
        table.merge(a, b).unwrap();
        assert_eq!(listed(&table), live(&table));
        table.release(Role::H8Open, key(3)).unwrap();
        assert_eq!(listed(&table), live(&table));
        table.release_role(Role::Raw);
        assert_eq!(listed(&table), live(&table));
        table.release(Role::Model, key(2)).unwrap();
        assert_eq!(listed(&table), live(&table));
        assert!(live(&table).is_empty());
        assert_eq!(table.census(), 0);
    }
