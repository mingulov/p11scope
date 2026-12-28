
#[test]
fn same_plan_consumption_precedes_first_native_allocation() {
    for cut in [false, true] {
        let pool = SemanticResourcePool::reference_limit(64 * 1024 * 1024);
        let mut directory = BankDirectory::counts_growth_v2();
        let mut io = GrowthIo::new(&pool);
        let mut history = plan(1);
        let charged = pool.snapshot().charged_bytes;
        io.failure = Some(if cut { "allocate-cut" } else { "allocate" });
        if cut {
            // Stop at the replaceable native boundary before it can mutate
            // a map. Inspect the SAME plan after unwinding, not a shadow
            // plan or a test-side consumption call.
            let result = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
                directory.stage_with(
                    &mut io,
                    &mut history,
                    growth_reservation(),
                    &pool.reserver(),
                )
            }));
            assert!(result.is_err());
            assert_eq!(io.trace, ["validate", "observe", "retain", "allocate"]);
            assert!(matches!(
                directory.positions[0].state,
                PositionState::Pending
            ));
            assert!(history.is_active(0));
        } else {
            assert_eq!(
                directory.stage_with(
                    &mut io,
                    &mut history,
                    growth_reservation(),
                    &pool.reserver()
                ),
                BankPublication::RolledBack {
                    transaction: 1,
                    extent: BankExtent { first: 0, end: 1 },
                    reason: BankRefusal::Native,
                }
            );
            assert_eq!(
                io.trace,
                ["validate", "observe", "retain", "allocate", "observe"]
            );
            assert!(matches!(
                directory.positions[0].state,
                PositionState::NeverPublishedRetired
            ));
            assert!(!history.is_active(0));
        }
        assert_eq!(history.counter_consumed_end(), 1, "allocation cut {cut}");
        assert_eq!(history.slots.len(), 1);
        assert_eq!(directory.allocated_high_water(), 1);
        assert_eq!(directory.next_transaction, NonZeroU64::new(2));
        assert!(directory.published_indices().next().is_none());
        assert!(io.maps.is_empty() && io.outer.is_empty() && io.routes.is_empty());
        assert!(io.commits.is_empty() && io.attempted.is_empty());
        assert_eq!(io.held.len(), 1);
        // Literal envelope: 1,048,576 retained + 65,536 metadata.
        assert_eq!(pool.snapshot().charged_bytes, charged + 1_114_112);
    }
}

fn same_plan_clean_rollback_keeps_holes(compact: bool) {
    for failure in ["entry", "commit"] {
        let pool = SemanticResourcePool::reference_limit(64 * 1024 * 1024);
        let mut directory = BankDirectory::counts_growth_v2();
        let mut io = GrowthIo::new(&pool);
        let mut history = plan(1);
        assert!(matches!(
            directory.stage_with(
                &mut io,
                &mut history,
                growth_reservation(),
                &pool.reserver()
            ),
            BankPublication::Published { transaction: 1, .. }
        ));
        let old = io.routes[&0];
        history.extend_exact(plan(3)).unwrap();
        let before = history.slots.clone();
        let charged = pool.snapshot().charged_bytes;
        io.next_stage();
        io.failure = (failure == "entry").then_some("entry");
        io.commit_absent = failure == "commit";
        assert_eq!(
            directory.stage_with(
                &mut io,
                &mut history,
                growth_reservation(),
                &pool.reserver()
            ),
            BankPublication::RolledBack {
                transaction: 2,
                extent: BankExtent { first: 1, end: 3 },
                reason: if failure == "entry" {
                    BankRefusal::Links
                } else {
                    BankRefusal::Commit
                },
            },
            "failure {failure}, compact {compact}"
        );
        assert_eq!(history.counter_consumed_end(), 3);
        assert_eq!(history.slots, before);
        assert!(history.is_active(0) && !history.is_active(1) && !history.is_active(2));
        assert_eq!(directory.allocated_high_water(), 3);
        assert_eq!(directory.next_transaction, NonZeroU64::new(3));
        assert_eq!(directory.published_indices().collect::<Vec<_>>(), [0]);
        assert!(
            directory.positions[1..]
                .iter()
                .all(|position| matches!(position.state, PositionState::NeverPublishedRetired))
        );
        assert_eq!(io.routes, BTreeMap::from([(0, old)]));
        assert_eq!(io.maps, BTreeMap::from([(0, 101)]));
        assert_eq!(io.outer, BTreeMap::from([(0, 101)]));
        assert_eq!(io.providers, BTreeSet::from([0]));
        assert_eq!(io.entries, BTreeSet::from([0]));
        assert_eq!(io.returns, BTreeSet::from([0]));
        assert!(!io.trace.contains(&"remove-bank"));
        assert_eq!(io.held.len(), 2);
        assert_eq!(pool.snapshot().charged_bytes, charged + 1_114_112);
        if compact {
            assert_eq!(
                history.excise_unlinked_tail_cells(1, &BTreeSet::from([1, 2, 99])),
                [0, 1, 2]
            );
        } else {
            history.withdraw_unlinked_additions(1);
        }
        assert_eq!(history.slots, before);
        assert_eq!(history.counter_consumed_end(), 3);
        assert!(history.validate_slot_index().is_ok());

        let delta = history.extend_exact(plan(3)).unwrap();
        assert_eq!(
            delta.new.iter().map(|slot| slot.index).collect::<Vec<_>>(),
            [3, 4]
        );
        assert!(delta.replace.is_empty() && delta.retire.is_empty());
        assert_eq!(physical(&history.slots[1]), physical(&history.slots[3]));
        assert_eq!(physical(&history.slots[2]), physical(&history.slots[4]));
        assert!(!history.is_active(1) && !history.is_active(2));
        io.failure = None;
        io.commit_absent = false;
        io.next_stage();
        assert_eq!(
            directory.stage_with(
                &mut io,
                &mut history,
                growth_reservation(),
                &pool.reserver()
            ),
            BankPublication::Published {
                transaction: 3,
                extent: BankExtent { first: 3, end: 5 }
            }
        );
        assert_eq!(history.counter_consumed_end(), 5);
        assert_eq!(directory.allocated_high_water(), 5);
        assert_eq!(directory.published_indices().collect::<Vec<_>>(), [0, 3, 4]);
        assert_eq!(io.routes.keys().copied().collect::<Vec<_>>(), [0, 3, 4]);
        assert_eq!(io.routes[&0], old);
        assert_eq!(
            (
                io.routes[&3].bank,
                io.routes[&3].cell,
                io.routes[&3].transaction
            ),
            (0, 3, 3)
        );
        assert_eq!(
            (
                io.routes[&4].bank,
                io.routes[&4].cell,
                io.routes[&4].transaction
            ),
            (0, 4, 3)
        );
        assert!(!io.trace.contains(&"allocate") && !io.trace.contains(&"inner"));
        assert_eq!(directory.validate_read_plan(&history), Ok(()));
    }
}

#[test]
fn same_plan_rollback_withdrawal_keeps_holes_and_retries_fresh_ordinals() {
    same_plan_clean_rollback_keeps_holes(false);
}

#[test]
fn same_plan_rollback_compaction_keeps_holes_and_retries_fresh_ordinals() {
    same_plan_clean_rollback_keeps_holes(true);
}

#[test]
fn same_plan_postattempt_uncertainty_retains_floor_and_paid_identities() {
    for case in 0..4 {
        let pool = SemanticResourcePool::reference_limit(64 * 1024 * 1024);
        let mut directory = BankDirectory::counts_growth_v2();
        let mut io = GrowthIo::new(&pool);
        let mut history = plan(1);
        assert!(matches!(
            directory.stage_with(
                &mut io,
                &mut history,
                growth_reservation(),
                &pool.reserver()
            ),
            BankPublication::Published { transaction: 1, .. }
        ));
        let old = io.routes[&0];
        history.extend_exact(plan(2)).unwrap();
        let charged = pool.snapshot().charged_bytes;
        io.next_stage();
        match case {
            0 => io.commit_wrong = true,
            1 => io.commit_unreadable = true,
            2 => io.damage = Some((2, GrowthDamage::Provider)),
            _ => {
                io.commit_absent = true;
                io.failure = Some("retire");
            }
        }
        assert_eq!(
            directory.stage_with(
                &mut io,
                &mut history,
                growth_reservation(),
                &pool.reserver()
            ),
            BankPublication::Quarantined {
                transaction: 2,
                extent: BankExtent { first: 1, end: 2 }
            },
            "uncertainty {case}"
        );
        assert_eq!(history.counter_consumed_end(), 2);
        assert!(history.is_active(0) && history.is_active(1));
        assert_eq!(directory.allocated_high_water(), 2);
        assert_eq!(directory.next_transaction, NonZeroU64::new(3));
        assert!(matches!(
            directory.positions[1].state,
            PositionState::Pending
        ));
        assert_eq!(directory.published_indices().collect::<Vec<_>>(), [0]);
        assert_eq!(io.maps, BTreeMap::from([(0, 101)]));
        assert_eq!(io.outer, BTreeMap::from([(0, 101)]));
        assert_eq!(io.routes[&0], old);
        assert_eq!(io.entries, BTreeSet::from([0, 1]));
        assert_eq!(io.returns, BTreeSet::from([0, 1]));
        assert_eq!(io.held.len(), 2);
        assert_eq!(pool.snapshot().charged_bytes, charged + 1_114_112);
        assert!(!io.trace.contains(&"remove-bank"));
        if case == 3 {
            assert_eq!(io.routes.keys().copied().collect::<Vec<_>>(), [0]);
            assert!(io.trace.contains(&"remove-route") && io.trace.contains(&"retire-entry"));
        } else {
            assert_eq!(io.routes.keys().copied().collect::<Vec<_>>(), [0, 1]);
            assert!(!io.trace.contains(&"remove-route") && !io.trace.contains(&"retire-entry"));
        }
        io.next_stage();
        assert_eq!(
            directory.stage_with(
                &mut io,
                &mut history,
                growth_reservation(),
                &pool.reserver()
            ),
            BankPublication::Refused(BankRefusal::Quarantined)
        );
        assert!(io.trace.is_empty());
        assert_eq!(history.counter_consumed_end(), 2);
        assert_eq!(
            directory.validate_read_plan(&history),
            Err(BankRefusal::Quarantined)
        );
    }
}

#[test]
fn same_plan_success_consumes_once_and_keeps_inactive_published_history() {
    let pool = SemanticResourcePool::reference_limit(64 * 1024 * 1024);
    let mut directory = BankDirectory::counts_growth_v2();
    let mut io = GrowthIo::new(&pool);
    let mut history = plan(1);
    assert_eq!(
        directory.stage_with(
            &mut io,
            &mut history,
            growth_reservation(),
            &pool.reserver()
        ),
        BankPublication::Published {
            transaction: 1,
            extent: BankExtent { first: 0, end: 1 }
        }
    );
    assert_eq!(history.counter_consumed_end(), 1);
    let old = io.routes[&0];
    history.extend_exact(plan(2)).unwrap();
    history.deactivate(0);
    io.next_stage();
    assert_eq!(
        directory.stage_with(
            &mut io,
            &mut history,
            growth_reservation(),
            &pool.reserver()
        ),
        BankPublication::Published {
            transaction: 2,
            extent: BankExtent { first: 1, end: 2 }
        }
    );
    assert_eq!(history.counter_consumed_end(), 2);
    assert!(!history.is_active(0) && history.is_active(1));
    assert_eq!(directory.published_indices().collect::<Vec<_>>(), [0, 1]);
    assert_eq!(directory.validate_read_plan(&history), Ok(()));
    assert_eq!(io.routes[&0], old);
    assert_eq!(
        io.trace,
        [
            "validate", "observe", "retain", "route", "return", "entry", "verify", "commit",
            "verify", "observe"
        ]
    );
    let charged = pool.snapshot().charged_bytes;
    io.next_stage();
    assert_eq!(
        directory.stage_with(
            &mut io,
            &mut history,
            growth_reservation(),
            &pool.reserver()
        ),
        BankPublication::Refused(BankRefusal::Allocated)
    );
    assert!(io.trace.is_empty());
    assert_eq!(history.counter_consumed_end(), 2);
    assert_eq!(directory.allocated_high_water(), 2);
    assert_eq!(directory.next_transaction, NonZeroU64::new(3));
    assert_eq!(io.held.len(), 2);
    assert_eq!(pool.snapshot().charged_bytes, charged);
}

#[test]
fn same_plan_floor_mismatch_refuses_rebuilt_input_before_io() {
    let pool = SemanticResourcePool::reference_limit(64 * 1024 * 1024);
    let mut directory = BankDirectory::counts_growth_v2();
    let mut io = GrowthIo::new(&pool);
    let mut history = plan(1);
    assert!(matches!(
        directory.stage_with(
            &mut io,
            &mut history,
            growth_reservation(),
            &pool.reserver()
        ),
        BankPublication::Published { transaction: 1, .. }
    ));
    let old = io.routes[&0];
    let charged = pool.snapshot().charged_bytes;
    let mut rebuilt = plan(2);
    io.next_stage();
    assert_eq!(
        directory.stage_with(
            &mut io,
            &mut rebuilt,
            growth_reservation(),
            &pool.reserver()
        ),
        BankPublication::Refused(BankRefusal::Topology)
    );
    assert!(io.trace.is_empty());
    assert_eq!(rebuilt.counter_consumed_end(), 0);
    assert_eq!(history.counter_consumed_end(), 1);
    assert_eq!(directory.allocated_high_water(), 1);
    assert_eq!(directory.next_transaction, NonZeroU64::new(2));
    assert_eq!(directory.published_indices().collect::<Vec<_>>(), [0]);
    assert_eq!(io.routes, BTreeMap::from([(0, old)]));
    assert_eq!(io.held.len(), 1);
    assert_eq!(pool.snapshot().charged_bytes, charged);
}

#[test]
fn scaled_charge_refusal_precedes_every_native_operation() {
    let mut failures = Vec::new();
    for case in 0..8 {
        let mut bad = growth_reservation();
        match case {
            0 => bad.retained_bytes = 48, // One cell at two CPUs, not a full512-cell bank.
            1 => bad.transient_bytes = 1,
            2 => bad.metadata_bytes = 1,
            3 => bad.file_descriptors = 1,
            4 => bad.retained_bytes = usize::MAX,
            5 => bad.metadata_bytes = usize::MAX,
            6 => bad.metadata_bytes = 0,
            _ => bad.file_descriptors = 0,
        }
        failures.push((2, bad));
    }
    failures.extend([
        (0, growth_reservation()),
        (usize::MAX, growth_reservation()),
    ]);
    for (cpus, bad) in failures {
        let pool = SemanticResourcePool::reference_limit(64 * 1024 * 1024);
        let mut directory = BankDirectory::counts_growth_v2();
        let mut io = GrowthIo::new(&pool);
        io.cpus = cpus;
        let charged = pool.snapshot().charged_bytes;
        assert!(matches!(
            directory.stage_with(&mut io, &mut plan(1), bad, &pool.reserver()),
            BankPublication::Refused(BankRefusal::Budget | BankRefusal::Topology)
        ));
        assert!(io.trace.is_empty() && io.maps.is_empty() && io.routes.is_empty());
        assert_eq!(pool.snapshot().charged_bytes, charged);
        assert_eq!(directory.allocated_high_water(), 0);
    }
    // At1024 possible CPUs a whole bank needs12,582,912 payload bytes.
    // The one-cell amount is only24,576: metadata and FD headroom are
    // deliberately ample, so forgetting the other511 cells is causal.
    // The fixed kernel maps alone (623,282,176 bytes at P=1024, RV plus
    // START plus STATS plus the three nesting maps) exceed the 256 MiB
    // cap, so even the funded envelope refuses the memory cap here.
    let geometry = BankGeometry::checked(CounterMode::Counts, 16, 512).unwrap();
    assert_eq!(geometry.bank_payload_bytes(1024), Ok(12_582_912));
    for enough in [false, true] {
        let pool = SemanticResourcePool::reference_limit(128 * 1024 * 1024);
        let baseline = pool.snapshot().charged_bytes;
        let mut directory = BankDirectory::counts_growth_v2();
        let mut io = GrowthIo::new(&pool);
        io.cpus = 1024;
        let envelope = BankReservation {
            retained_bytes: if enough {
                32 * 1024 * 1024
            } else {
                1024 * 1024
            },
            transient_bytes: 8 * 1024 * 1024,
            metadata_bytes: 1024 * 1024,
            file_descriptors: 65_536,
        };
        let result = directory.stage_with(&mut io, &mut plan(1), envelope, &pool.reserver());
        if enough {
            assert_eq!(
                result,
                BankPublication::Refused(BankRefusal::BudgetExhausted {
                    resource: "counter-memory-limit",
                    // fixed 623,282,176 plus one Counts bank 12,582,912.
                    needed: 635_865_088,
                    available: 268_435_456,
                }),
                "funded P=1024 refuses the kernel map cap: {result:?}"
            );
            assert!(io.trace.is_empty() && io.maps.is_empty());
            assert!(io.routes.is_empty(), "no route survives the refusal");
            assert_eq!(directory.allocated_high_water(), 0);
            assert_eq!(pool.snapshot().charged_bytes, baseline);
        } else {
            assert_eq!(result, BankPublication::Refused(BankRefusal::Budget));
            assert!(io.trace.is_empty() && io.maps.is_empty());
            assert!(io.routes.is_empty(), "no route survives the refusal");
            assert_eq!(directory.allocated_high_water(), 0);
            assert_eq!(pool.snapshot().charged_bytes, baseline);
        }
    }
    let pool = SemanticResourcePool::reference_limit(64 * 1024 * 1024);
    let mut directory = BankDirectory::counts_growth_v2();
    let mut io = GrowthIo::new(&pool);
    let mut history = plan(1);
    assert!(matches!(
        directory.stage_with(
            &mut io,
            &mut history,
            growth_reservation(),
            &pool.reserver()
        ),
        BankPublication::Published { .. }
    ));
    history.extend_exact(plan(2)).unwrap();
    let old = io.routes[&0];
    let charged = pool.snapshot().charged_bytes;
    io.next_stage();
    let refused = SemanticResourcePool::reference_limit(SEMANTIC_TRANSITION_SCRATCH);
    assert_eq!(
        directory.stage_with(
            &mut io,
            &mut history,
            growth_reservation(),
            &refused.reserver()
        ),
        BankPublication::Refused(BankRefusal::Budget)
    );
    assert!(io.trace.is_empty());
    assert_eq!(io.routes[&0], old);
    assert_eq!(pool.snapshot().charged_bytes, charged);
    assert_eq!(directory.published_indices().collect::<Vec<_>>(), [0]);
}

#[test]
fn full_width_transaction_commit_rejects_high32_alias() {
    let high = 0x1_0000_0007;
    let commit = CountsBankCommit {
        first: 0,
        end: 1,
        configuration: 0x0200_0018_0010_0200,
    };
    let route = CountsBankRoute {
        transaction: 7,
        first: 0,
        end: 1,
        bank: 0,
        cell: 0,
        inner_id: 101,
        reserved_zero: 0,
    };
    assert!(
        StagedExtent::checked(
            NonZeroU64::new(high).unwrap(),
            commit,
            vec![(0, route)],
            vec![(0, 101)]
        )
        .is_err()
    );
    for missing_high in [false, true] {
        let pool = SemanticResourcePool::reference_limit(64 * 1024 * 1024);
        let mut directory = BankDirectory::counts_growth_v2();
        directory.next_transaction = NonZeroU64::new(high);
        let mut io = GrowthIo::new(&pool);
        io.commits.insert(7, commit);
        io.commit_absent = missing_high;
        let publication = directory.stage_with(
            &mut io,
            &mut plan(1),
            growth_reservation(),
            &pool.reserver(),
        );
        assert_eq!(io.commits[&7], commit);
        if missing_high {
            assert!(matches!(publication, BankPublication::RolledBack { .. }));
            assert!(io.routes.is_empty() && io.maps.is_empty());
            assert!(!io.commits.contains_key(&high));
            assert!(directory.published_indices().next().is_none());
        } else {
            assert!(
                matches!(publication, BankPublication::Published { transaction, .. } if transaction == high)
            );
            assert_eq!(io.routes[&0].transaction, high);
            assert_eq!(io.commits[&high], commit);
            assert_eq!(directory.published_indices().collect::<Vec<_>>(), [0]);
        }
    }
}

#[test]
fn fixed_counter_roots_resolve_abis_then_attach_returns_before_entries() {
    use crate::attach::{
        CapturePolicy, StaticRoots, attach_targets_observed_with_roots, pid_continuity,
    };
    use scopekit_elf::ElfAbi;
    use std::cell::RefCell;

    let slots = plan(2).slots;
    let calls = RefCell::new(Vec::new());
    let outcome = attach_targets_observed_with_roots(
        &slots,
        CapturePolicy::Counter(CounterMode::Counts),
        false,
        StaticRoots::CounterBanks,
        Some(CounterMode::Counts),
        |slot| {
            calls.borrow_mut().push(("abi", slot.index));
            Ok(ElfAbi::Lp64)
        },
        |program, slot, _| {
            calls.borrow_mut().push((program, slot.index));
            pid_continuity::NativeAttempt {
                started_ns: Some(1),
                result: Ok(()),
            }
        },
        |_| Some(2),
    )
    .unwrap();
    assert!(outcome.failures.is_empty());
    assert_eq!(outcome.completed.len(), 2);
    assert_eq!(
        calls.into_inner(),
        vec![
            ("abi", 0),
            ("abi", 1),
            ("p11_counter_bank_return", 0),
            ("p11_counter_bank_return", 1),
            ("p11_counter_bank_entry", 0),
            ("p11_counter_bank_entry", 1),
        ]
    );
    let mut attached = false;
    let refused = attach_targets_observed_with_roots(
        &slots,
        CapturePolicy::AggregateOnly,
        false,
        StaticRoots::CounterBanks,
        Some(CounterMode::Counts),
        |_| Ok(ElfAbi::Ilp32),
        |_, _, _| {
            attached = true;
            pid_continuity::NativeAttempt {
                started_ns: None,
                result: Ok(()),
            }
        },
        |_| None,
    );
    assert!(refused.is_err(), "this bounded host proof is LP64 only");
    assert!(!attached, "all ABI validation precedes the first link");
    let mut legacy_attached = false;
    let legacy_refused = attach_targets_observed_with_roots(
        &slots,
        CapturePolicy::AggregateOnly,
        false,
        StaticRoots::CounterBanks,
        Some(CounterMode::Counts),
        |_| Ok(ElfAbi::Lp64),
        |_, _, _| {
            legacy_attached = true;
            pid_continuity::NativeAttempt {
                started_ns: None,
                result: Ok(()),
            }
        },
        |_| None,
    );
    assert!(
        legacy_refused.is_err(),
        "legacy aggregate policy must not take bank roots"
    );
    assert!(!legacy_attached, "policy refusal precedes the first link");
    let mut mismatched_attached = false;
    let mismatched = attach_targets_observed_with_roots(
        &slots,
        CapturePolicy::Counter(CounterMode::Timestamps),
        false,
        StaticRoots::CounterBanks,
        Some(CounterMode::Counts),
        |_| Ok(ElfAbi::Lp64),
        |_, _, _| {
            mismatched_attached = true;
            pid_continuity::NativeAttempt {
                started_ns: None,
                result: Ok(()),
            }
        },
        |_| None,
    );
    assert!(
        mismatched.is_err(),
        "a timestamps policy must not take counts bank roots"
    );
    assert!(!mismatched_attached, "mode refusal precedes the first link");
}

fn provider_custody(first: Option<RetainedInventoryTarget>) -> NativeCustody {
    NativeCustody {
        banks: std::array::from_fn(|_| None),
        providers: vec![first, None, None],
        charges: Vec::new(),
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum CommitAck {
    Absent,
    Present(BankCommit),
    Unreadable,
}

#[derive(Default)]
struct Native {
    trace: Vec<&'static str>,
    inners: BTreeMap<u32, u32>,
    metadata: BTreeMap<u32, BankMetadata>,
    commits: BTreeMap<u64, BankCommit>,
    entries: BTreeSet<u32>,
    returns: BTreeSet<u32>,
    held: Vec<ResourceLease>,
    acknowledgements: Vec<CommitAck>,
    attempted: BTreeSet<u64>,
    fail: Option<&'static str>,
    foreign_inner: Option<u32>,
    failed_delete: bool,
    failed_retire: bool,
    provider_guard: Option<(PinnedObjects, NativeCustody)>,
}

impl BankIo for Native {
    fn possible_cpus(&self) -> usize {
        2
    }
    fn validate_targets(
        &mut self,
        slots: &[Slot],
        published: &[u32],
        fresh: BankExtent,
        _old_capacity: usize,
    ) -> Result<(), BankRefusal> {
        self.trace.push("validate");
        if let Some((pins, custody)) = &self.provider_guard {
            validate_provider_union(slots, published, fresh, pins, custody, false)?;
        }
        Ok(())
    }

    fn retain_charge(&mut self, charge: ResourceLease) {
        self.held.push(charge);
    }

    fn allocate_bank(&mut self, slot: u32, all_slots: &[Slot]) -> Result<u32, BankRefusal> {
        assert!(
            !self.held.is_empty(),
            "precharge precedes native allocation"
        );
        self.trace.push("allocate");
        if self.fail == Some("allocate") {
            return Err(BankRefusal::Native);
        }
        if self.foreign_inner == Some(slot) {
            self.inners.insert(slot, 99);
        }
        if let Some((pins, custody)) = &mut self.provider_guard {
            let target = all_slots.get(slot as usize).ok_or(BankRefusal::Topology)?;
            custody.providers[slot as usize] = Some(
                pins.retain_inventory_target(target.object)
                    .map_err(|_| BankRefusal::Ownership)?,
            );
        }
        Ok(slot + 1)
    }

    fn insert_inner(&mut self, slot: u32, expected_id: u32) -> Result<(), BankRefusal> {
        self.trace.push("inner");
        if self.inners.contains_key(&slot) {
            return Err(BankRefusal::Quarantined);
        }
        self.inners.insert(slot, expected_id);
        Ok(())
    }

    fn insert_route(&mut self, slot: u32, route: CountsBankRoute) -> Result<(), BankRefusal> {
        self.trace.push("metadata");
        if self.fail == Some("metadata") || self.metadata.contains_key(&slot) {
            return Err(BankRefusal::Native);
        }
        let metadata = legacy_route(slot, route)?;
        self.metadata.insert(slot, metadata);
        Ok(())
    }

    fn attach_inactive(&mut self, slots: &[Slot]) -> Result<(), BankRefusal> {
        assert!(slots.iter().all(|slot| {
            let metadata = self.metadata[&slot.index];
            !self.commits.contains_key(&metadata.transaction)
        }));
        self.trace.push("return");
        self.returns.extend(slots.iter().map(|slot| slot.index));
        self.trace.push("entry");
        if self.fail == Some("entry") {
            return Err(BankRefusal::Links);
        }
        self.entries.extend(slots.iter().map(|slot| slot.index));
        Ok(())
    }

    fn verify_candidate(
        &mut self,
        expected: &StagedExtent,
        all_slots: &[Slot],
        published: &[u32],
    ) -> CandidateCheck {
        self.trace.push("verify");
        assert_eq!(all_slots.len(), expected.commit.end as usize);
        if let Some((pins, custody)) = &self.provider_guard {
            let fresh = BankExtent {
                first: expected.commit.first,
                end: expected.commit.end,
            };
            if validate_provider_union(all_slots, published, fresh, pins, custody, true).is_err() {
                return CandidateCheck::Contradictory;
            }
        }
        for &(slot, route) in &expected.routes {
            let Ok(wire) = legacy_route(slot, route) else {
                return CandidateCheck::Contradictory;
            };
            if self.metadata.get(&slot) != Some(&wire)
                || self.inners.get(&route.bank) != Some(&route.inner_id)
                || !expected.bank_ids.contains(&(route.bank, route.inner_id))
                || !self.entries.contains(&slot)
                || !self.returns.contains(&slot)
            {
                return CandidateCheck::Contradictory;
            }
        }
        CandidateCheck::Exact
    }

    fn insert_commit(
        &mut self,
        transaction: u64,
        commit: CountsBankCommit,
    ) -> Result<(), BankRefusal> {
        let commit = legacy_commit(commit)?;
        self.trace.push("commit");
        self.attempted.insert(transaction);
        assert!(!self.commits.contains_key(&transaction));
        if self.fail != Some("commit-absent") {
            self.commits.insert(transaction, commit);
        }
        if self.fail == Some("commit-absent") || self.fail == Some("commit-ack-lost") {
            Err(BankRefusal::Commit)
        } else {
            Ok(())
        }
    }

    fn observe_commit(
        &mut self,
        transaction: u64,
        expected: CountsBankCommit,
    ) -> CommitObservation {
        self.trace.push("ack");
        let acknowledgement =
            if self.attempted.contains(&transaction) && !self.acknowledgements.is_empty() {
                self.acknowledgements.remove(0)
            } else {
                match self.commits.get(&transaction) {
                    Some(commit) => CommitAck::Present(*commit),
                    None => CommitAck::Absent,
                }
            };
        match acknowledgement {
            CommitAck::Absent => CommitObservation::Absent,
            CommitAck::Present(actual) if legacy_commit(expected) == Ok(actual) => {
                CommitObservation::Exact
            }
            CommitAck::Present(_) => CommitObservation::Contradictory,
            CommitAck::Unreadable => CommitObservation::Unreadable,
        }
    }

    fn remove_route_owned(
        &mut self,
        slot: u32,
        expected: CountsBankRoute,
    ) -> Result<(), BankRefusal> {
        let expected = legacy_route(slot, expected)?;
        self.trace.push("remove-metadata");
        if self.failed_delete || self.metadata.get(&slot) != Some(&expected) {
            return Err(BankRefusal::Ownership);
        }
        self.metadata.remove(&slot);
        Ok(())
    }

    fn remove_new_bank_owned(&mut self, slot: u32, expected_id: u32) -> Result<(), BankRefusal> {
        self.trace.push("remove-inner");
        if self.failed_delete || self.inners.get(&slot) != Some(&expected_id) {
            return Err(BankRefusal::Ownership);
        }
        self.inners.remove(&slot);
        Ok(())
    }

    fn retire_links(&mut self, slots: &[Slot]) -> Result<(), BankRefusal> {
        self.trace.push("retire-links");
        if self.failed_retire {
            Err(BankRefusal::Links)
        } else {
            for slot in slots {
                self.entries.remove(&slot.index);
                self.returns.remove(&slot.index);
            }
            Ok(())
        }
    }
}
