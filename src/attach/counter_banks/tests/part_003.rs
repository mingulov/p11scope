
#[test]
fn partial_bank_extent_stays_inactive_until_complete_ack() {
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
    let old = io.routes[&0];
    history.extend_exact(plan(2)).unwrap();
    io.next_stage();
    assert!(matches!(
        directory.stage_with(
            &mut io,
            &mut history,
            growth_reservation(),
            &pool.reserver()
        ),
        BankPublication::Published { .. }
    ));
    assert_eq!(io.maps, BTreeMap::from([(0, 101)]));
    assert!(
        !io.trace.contains(&"allocate"),
        "a partial bank is shared, never replaced"
    );
    assert_eq!(io.routes[&0], old);
    assert_eq!(
        (
            io.routes[&1].bank,
            io.routes[&1].cell,
            io.routes[&1].inner_id
        ),
        (0, 1, 101)
    );
    let checks: Vec<_> = io
        .trace
        .iter()
        .enumerate()
        .filter(|(_, step)| **step == "verify")
        .map(|(at, _)| at)
        .collect();
    let commit = io.trace.iter().position(|step| *step == "commit").unwrap();
    assert_eq!(checks.len(), 2);
    assert!(checks[0] < commit && commit < checks[1]);
    assert_eq!(directory.published_indices().collect::<Vec<_>>(), [0, 1]);
    for at in [1, 2] {
        for damage in [
            GrowthDamage::RouteId,
            GrowthDamage::OuterId,
            GrowthDamage::Provider,
            GrowthDamage::EntrySide,
            GrowthDamage::ReturnSide,
            GrowthDamage::Unreadable,
        ] {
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
            let old = io.routes[&0];
            history.extend_exact(plan(2)).unwrap();
            io.next_stage();
            io.damage = Some((at, damage));
            assert!(
                matches!(
                    directory.stage_with(
                        &mut io,
                        &mut history,
                        growth_reservation(),
                        &pool.reserver()
                    ),
                    BankPublication::Quarantined { .. }
                ),
                "check {at}: {damage:?}"
            );
            assert_eq!(io.routes[&0], old);
            assert_eq!(io.maps[&0], 101);
            assert!(!io.trace.contains(&"remove-route") && !io.trace.contains(&"remove-bank"));
            assert_eq!(
                io.trace.contains(&"commit"),
                at == 2,
                "bad precommit read must prevent activation"
            );
            assert!(!io.held.is_empty());
            assert_eq!(
                directory.validate_read_plan(&history),
                Err(BankRefusal::Quarantined)
            );
        }
    }
    for unreadable in [false, true] {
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
        io.next_stage();
        io.commit_unreadable = unreadable;
        io.commit_wrong = !unreadable;
        assert!(matches!(
            directory.stage_with(
                &mut io,
                &mut history,
                growth_reservation(),
                &pool.reserver()
            ),
            BankPublication::Quarantined { .. }
        ));
        assert_eq!(io.routes.len(), 2);
        assert_eq!(io.maps[&0], 101);
        assert!(!io.trace.contains(&"remove-route") && !io.trace.contains(&"remove-bank"));
        assert!(!io.held.is_empty());
    }
    // ENOENT alone cannot authorize cleanup after an attempted commit:
    // the complete candidate must still have the same ownership facts.
    for damage in [
        None,
        Some(GrowthDamage::Provider),
        Some(GrowthDamage::EntrySide),
        Some(GrowthDamage::ReturnSide),
        Some(GrowthDamage::Unreadable),
    ] {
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
        let old = io.routes[&0];
        history.extend_exact(plan(2)).unwrap();
        io.next_stage();
        io.commit_absent = true;
        io.damage = damage.map(|kind| (2, kind));
        let publication = directory.stage_with(
            &mut io,
            &mut history,
            growth_reservation(),
            &pool.reserver(),
        );
        assert_eq!(io.checks, 2, "post-insert check with {damage:?}");
        assert_eq!(io.routes[&0], old);
        assert_eq!(io.maps[&0], 101);
        assert!(!io.commits.contains_key(&2));
        assert!(
            !io.trace.contains(&"remove-bank"),
            "shared old bank is retained"
        );
        assert!(!io.held.is_empty());
        if damage.is_none() {
            assert!(matches!(publication, BankPublication::RolledBack { .. }));
            assert_eq!(io.routes.keys().copied().collect::<Vec<_>>(), [0]);
            assert!(io.trace.contains(&"remove-route"));
            assert!(!directory.quarantined);
        } else {
            assert!(
                matches!(publication, BankPublication::Quarantined { .. }),
                "{damage:?}"
            );
            assert_eq!(io.routes.len(), 2);
            assert!(!io.trace.contains(&"remove-route"));
            assert!(!io.trace.contains(&"retire-entry") && !io.trace.contains(&"retire-return"));
            // Restoring observable facts cannot revive an owner whose
            // post-insert acknowledgement was already contradictory.
            io.damage = None;
            io.providers.insert(1);
            io.entries.insert(1);
            io.returns.insert(1);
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
            assert_eq!(
                directory.validate_read_plan(&history),
                Err(BankRefusal::Quarantined)
            );
        }
    }
}

#[test]
fn consumed_rollback_holes_preserve_historical_positions() {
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
    let old = io.routes[&0];
    history.extend_exact(plan(2)).unwrap();
    io.next_stage();
    io.commit_absent = true;
    assert!(matches!(
        directory.stage_with(
            &mut io,
            &mut history,
            growth_reservation(),
            &pool.reserver()
        ),
        BankPublication::RolledBack { .. }
    ));
    assert_eq!(directory.allocated_high_water(), 2);
    assert_eq!(io.routes.keys().copied().collect::<Vec<_>>(), [0]);
    assert!(
        !io.trace.contains(&"remove-bank"),
        "rollback must preserve the shared old bank"
    );
    io.next_stage();
    assert!(matches!(
        directory.stage_with(
            &mut io,
            &mut history,
            growth_reservation(),
            &pool.reserver()
        ),
        BankPublication::Refused(BankRefusal::Allocated)
    ));
    assert!(io.trace.is_empty());
    assert!(!history.is_active(1));
    assert_eq!(history.counter_consumed_end(), 2);
    history.extend_exact(plan(2)).unwrap();
    assert_eq!(
        history
            .slots
            .iter()
            .map(|slot| slot.index)
            .collect::<Vec<_>>(),
        [0, 1, 2]
    );
    assert!(!history.is_active(1) && history.is_active(2));
    assert_eq!(physical(&history.slots[1]), physical(&history.slots[2]));
    io.next_stage();
    io.commit_absent = false;
    assert!(matches!(
        directory.stage_with(
            &mut io,
            &mut history,
            growth_reservation(),
            &pool.reserver()
        ),
        BankPublication::Published { .. }
    ));
    assert_eq!(directory.allocated_high_water(), 3);
    assert_eq!(directory.published_indices().collect::<Vec<_>>(), [0, 2]);
    assert_eq!(io.routes.keys().copied().collect::<Vec<_>>(), [0, 2]);
    assert_eq!(io.routes[&0], old);
    assert_eq!((io.routes[&2].bank, io.routes[&2].cell), (0, 2));
    // The actual transaction consumes this same plan; retries keep the hole.
    assert_eq!(history.counter_consumed_end(), 3);
}

#[test]
fn same_plan_preflight_refusals_leave_history_and_native_state_unchanged() {
    for case in 0..8 {
        let pool = SemanticResourcePool::reference_limit(64 * 1024 * 1024);
        let mut directory = BankDirectory::counts_growth_v2();
        let mut io = GrowthIo::new(&pool);
        let mut history = plan(1);
        let mut envelope = growth_reservation();
        let reason = match case {
            0 => {
                history = AttachPlan::from_slots(vec![slot(0, 1)]);
                BankRefusal::Shape(BankShapeCause::PlanNotCounters)
            }
            1 => {
                history.slots[0].index = 1;
                BankRefusal::Topology
            }
            2 => {
                history = plan(2);
                history.slots[1].object = history.slots[0].object;
                BankRefusal::Topology
            }
            3 => {
                history.deactivate(0);
                BankRefusal::Topology
            }
            4 => {
                envelope.retained_bytes = 48;
                BankRefusal::Budget
            }
            5 => {
                io.cpus = 0;
                BankRefusal::Topology
            }
            6 => {
                io.target_refusal = Some(BankRefusal::Ownership);
                BankRefusal::Ownership
            }
            _ => {
                // Native preflight also owns CPU/stop/backend continuity.
                io.target_refusal = Some(BankRefusal::Topology);
                BankRefusal::Topology
            }
        };
        let before = history.slots.clone();
        let active: Vec<_> = (0..history.slots.len())
            .map(|index| history.is_active(index as u32))
            .collect();
        let charged = pool.snapshot().charged_bytes;
        assert_eq!(
            directory.stage_with(&mut io, &mut history, envelope, &pool.reserver()),
            BankPublication::Refused(reason),
            "preflight case {case}"
        );
        assert_eq!(history.counter_consumed_end(), 0, "case {case}");
        assert_eq!(history.slots, before, "case {case}");
        assert_eq!(
            (0..history.slots.len())
                .map(|index| history.is_active(index as u32))
                .collect::<Vec<_>>(),
            active,
            "case {case}"
        );
        assert_eq!(directory.allocated_high_water(), 0);
        assert_eq!(directory.next_transaction, NonZeroU64::new(1));
        assert!(directory.budget.is_none() && !directory.quarantined);
        assert!(
            io.trace
                .iter()
                .all(|step| matches!(*step, "validate" | "observe"))
        );
        assert!(io.maps.is_empty() && io.outer.is_empty() && io.routes.is_empty());
        assert!(io.commits.is_empty() && io.attempted.is_empty());
        assert!(io.providers.is_empty() && io.entries.is_empty() && io.returns.is_empty());
        assert!(io.held.is_empty());
        assert_eq!(pool.snapshot().charged_bytes, charged);
    }
}

#[test]
fn counter_growth_stages_fresh_adopted_plan_after_prefix() {
    // The Engine growth seam: the candidate plan is rebuilt fresh
    // (unconsumed) and adopts the staged prefix from the directory
    // high-water before staging its tail — the same adopt
    // `Session::stage_counter_growth` performs. The fresh tail must
    // publish exactly its extent.
    let (_fixture, pins, first, second, _) = growth_provider_fixture();
    let pool = SemanticResourcePool::reference_limit(64 * 1024 * 1024);
    let keepalive = CounterKeepalive::precharge_with_geometry(
        &pool.reserver(),
        16 * 1024 * 1024,
        BankGeometry::checked(CounterMode::Counts, 16, 512).unwrap(),
    )
    .unwrap();
    let policy =
        crate::plan::AdmissionPolicy::counters(crate::capacity::CounterBudget::new(8192).unwrap());
    let mut history = AttachPlan::from_slots_with_policy(vec![first.clone()], policy).unwrap();
    let mut directory = BankDirectory::counts_growth_v2();
    let mut io = GrowthIo::new(&pool);
    io.target_store = Some(&pins);
    io.provider_owner = Some(&keepalive.custody);
    assert!(matches!(
        directory.stage_with(
            &mut io,
            &mut history,
            growth_reservation(),
            &pool.reserver()
        ),
        BankPublication::Published { extent, .. }
            if extent == BankExtent { first: 0, end: 1 }
    ));
    let mut candidate = AttachPlan::from_slots_with_policy(vec![first, second], policy).unwrap();
    assert_eq!(candidate.counter_consumed_end(), 0);
    candidate.adopt_counter_consumed(1).unwrap();
    io.next_stage();
    assert!(matches!(
        directory.stage_with(
            &mut io,
            &mut candidate,
            growth_reservation(),
            &pool.reserver()
        ),
        BankPublication::Published { extent, .. }
            if extent == BankExtent { first: 1, end: 2 }
    ));
    assert_eq!(candidate.counter_consumed_end(), 2);
    assert_eq!(directory.published_indices().collect::<Vec<_>>(), [0, 1]);
}

#[test]
fn counter_growth_fresh_plan_without_adopt_refuses_without_publish() {
    // Failure twin: without the adopt, the fresh candidate's consumed
    // floor disagrees with the directory and staging refuses before
    // any native work, leaving the published prefix intact.
    let (_fixture, pins, first, second, _) = growth_provider_fixture();
    let pool = SemanticResourcePool::reference_limit(64 * 1024 * 1024);
    let keepalive = CounterKeepalive::precharge_with_geometry(
        &pool.reserver(),
        16 * 1024 * 1024,
        BankGeometry::checked(CounterMode::Counts, 16, 512).unwrap(),
    )
    .unwrap();
    let policy =
        crate::plan::AdmissionPolicy::counters(crate::capacity::CounterBudget::new(8192).unwrap());
    let mut history = AttachPlan::from_slots_with_policy(vec![first.clone()], policy).unwrap();
    let mut directory = BankDirectory::counts_growth_v2();
    let mut io = GrowthIo::new(&pool);
    io.target_store = Some(&pins);
    io.provider_owner = Some(&keepalive.custody);
    assert!(matches!(
        directory.stage_with(
            &mut io,
            &mut history,
            growth_reservation(),
            &pool.reserver()
        ),
        BankPublication::Published { .. }
    ));
    let mut candidate = AttachPlan::from_slots_with_policy(vec![first, second], policy).unwrap();
    io.next_stage();
    let (publication, check) = directory.stage_with_detailed(
        &mut io,
        &mut candidate,
        growth_reservation(),
        &pool.reserver(),
    );
    assert_eq!(publication, BankPublication::Refused(BankRefusal::Topology));
    assert_eq!(
        check,
        Some("counter plan consumed prefix differs from the staged length")
    );
    assert_eq!(candidate.counter_consumed_end(), 0);
    assert_eq!(directory.published_indices().collect::<Vec<_>>(), [0]);
    assert_eq!(io.routes.len(), 1, "no fresh route was inserted");
}

#[test]
fn counter_growth_ceiling_refusal_carries_requested_and_ceiling_counts() {
    // The growth seam checks the plan budget before building bank
    // extents, so the 8,193rd endpoint refuses with the budget (and
    // its counts) instead of a shape error. In-budget plans pass
    // through to the extent shape check.
    let growth = BankGeometry::checked(CounterMode::Counts, 16, 512).unwrap();
    let budget = crate::capacity::CounterBudget::new(8192).unwrap();
    assert_eq!(
        counter_growth_ceiling_refusal(8193, budget, growth),
        Some(BankRefusal::BudgetExhausted {
            resource: COUNTER_ENDPOINT_CEILING_RESOURCE,
            needed: 8193,
            available: 8192,
        })
    );
    assert_eq!(counter_growth_ceiling_refusal(8192, budget, growth), None);
    assert_eq!(counter_growth_ceiling_refusal(512, budget, growth), None);
    // The tighter of the budget and the geometry wins: a small budget
    // on the growth geometry refuses at the budget.
    let small = crate::capacity::CounterBudget::new(512).unwrap();
    assert_eq!(
        counter_growth_ceiling_refusal(513, small, growth),
        Some(BankRefusal::BudgetExhausted {
            resource: COUNTER_ENDPOINT_CEILING_RESOURCE,
            needed: 513,
            available: 512,
        })
    );
    assert_eq!(counter_growth_ceiling_refusal(512, small, growth), None);
}

#[test]
fn counter_stage_check_names_inactive_fresh_slots() {
    // The a2-7a root shape: loader arming retired every endpoint, so the
    // Engine stages an all-inactive plan and the refusal must name it.
    let pool = SemanticResourcePool::reference_limit(64 * 1024 * 1024);
    let mut directory = BankDirectory::counts_growth_v2();
    let mut io = GrowthIo::new(&pool);
    let mut history = plan(2);
    history.deactivate(0);
    history.deactivate(1);
    let (publication, check) = directory.stage_with_detailed(
        &mut io,
        &mut history,
        growth_reservation(),
        &pool.reserver(),
    );
    assert_eq!(publication, BankPublication::Refused(BankRefusal::Topology));
    assert_eq!(check, Some("counter plan has inactive fresh slots"));
    // The bare twin is unchanged: same value, no name in the value.
    io.next_stage();
    assert_eq!(
        directory.stage_with(
            &mut io,
            &mut history,
            growth_reservation(),
            &pool.reserver()
        ),
        BankPublication::Refused(BankRefusal::Topology)
    );
    assert!(matches!(
        directory.stage_with(
            &mut io,
            &mut history,
            growth_reservation(),
            &pool.reserver()
        ),
        BankPublication::Refused(BankRefusal::Topology)
    ));
}

#[test]
fn counter_stage_check_names_non_dense_indices() {
    let pool = SemanticResourcePool::reference_limit(64 * 1024 * 1024);
    let mut directory = BankDirectory::counts_growth_v2();
    let mut io = GrowthIo::new(&pool);
    let mut history = plan(1);
    history.slots[0].index = 1;
    let (publication, check) = directory.stage_with_detailed(
        &mut io,
        &mut history,
        growth_reservation(),
        &pool.reserver(),
    );
    assert_eq!(publication, BankPublication::Refused(BankRefusal::Topology));
    assert_eq!(check, Some("counter plan slot indices are not dense"));
}

#[test]
fn counter_stage_check_names_duplicate_endpoints() {
    let pool = SemanticResourcePool::reference_limit(64 * 1024 * 1024);
    let mut directory = BankDirectory::counts_growth_v2();
    let mut io = GrowthIo::new(&pool);
    let mut history = plan(2);
    history.slots[1].object = history.slots[0].object;
    let (publication, check) = directory.stage_with_detailed(
        &mut io,
        &mut history,
        growth_reservation(),
        &pool.reserver(),
    );
    assert_eq!(publication, BankPublication::Refused(BankRefusal::Topology));
    assert_eq!(check, Some("counter plan has duplicate physical endpoints"));
}

#[test]
fn counter_stage_check_names_consumed_mismatch() {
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
    io.next_stage();
    let mut fresh = plan(2);
    let (publication, check) =
        directory.stage_with_detailed(&mut io, &mut fresh, growth_reservation(), &pool.reserver());
    assert_eq!(publication, BankPublication::Refused(BankRefusal::Topology));
    assert_eq!(
        check,
        Some("counter plan consumed prefix differs from the staged length")
    );
}

#[test]
fn counter_stage_check_names_budget_mismatch() {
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
    io.next_stage();
    let mut other = AttachPlan::from_slots_with_policy(
        vec![slot(0, 1)],
        crate::plan::AdmissionPolicy::counters(crate::capacity::CounterBudget::new(1024).unwrap()),
    )
    .unwrap();
    let (publication, check) =
        directory.stage_with_detailed(&mut io, &mut other, growth_reservation(), &pool.reserver());
    assert_eq!(publication, BankPublication::Refused(BankRefusal::Topology));
    assert_eq!(
        check,
        Some("counter plan budget differs from the staged budget")
    );
}

#[test]
fn counter_stage_check_names_key_mismatch() {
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
    io.next_stage();
    let mut other = AttachPlan::from_slots_with_policy(
        vec![slot(0, 2)],
        crate::plan::AdmissionPolicy::counters(crate::capacity::CounterBudget::new(8192).unwrap()),
    )
    .unwrap();
    other.consume_counter_extent(0, 1).unwrap();
    let (publication, check) =
        directory.stage_with_detailed(&mut io, &mut other, growth_reservation(), &pool.reserver());
    assert_eq!(publication, BankPublication::Refused(BankRefusal::Topology));
    assert_eq!(check, Some("counter plan slot differs from the staged key"));
}

#[test]
fn counter_stage_check_names_scripted_target_refusal() {
    // The fake names its script so tests can pin the IO half of the
    // check channel end to end.
    let pool = SemanticResourcePool::reference_limit(64 * 1024 * 1024);
    let mut directory = BankDirectory::counts_growth_v2();
    let mut io = GrowthIo::new(&pool);
    io.target_refusal = Some(BankRefusal::Topology);
    let mut history = plan(1);
    let (publication, check) = directory.stage_with_detailed(
        &mut io,
        &mut history,
        growth_reservation(),
        &pool.reserver(),
    );
    assert_eq!(publication, BankPublication::Refused(BankRefusal::Topology));
    assert_eq!(check, Some("scripted target refusal"));
}

#[test]
fn counter_stage_check_stays_empty_without_topology() {
    // Non-Topology refusals name themselves and carry no check name.
    let pool = SemanticResourcePool::reference_limit(64 * 1024 * 1024);
    let mut directory = BankDirectory::counts_growth_v2();
    let mut io = GrowthIo::new(&pool);
    io.target_refusal = Some(BankRefusal::Ownership);
    let mut history = plan(1);
    let (publication, check) = directory.stage_with_detailed(
        &mut io,
        &mut history,
        growth_reservation(),
        &pool.reserver(),
    );
    assert_eq!(
        publication,
        BankPublication::Refused(BankRefusal::Ownership)
    );
    assert_eq!(check, None);
    io.next_stage();
    io.target_refusal = None;
    let mut detailed = AttachPlan::from_slots(vec![slot(0, 1)]);
    let (publication, check) = directory.stage_with_detailed(
        &mut io,
        &mut detailed,
        growth_reservation(),
        &pool.reserver(),
    );
    assert_eq!(
        publication,
        BankPublication::Refused(BankRefusal::Shape(BankShapeCause::PlanNotCounters))
    );
    assert_eq!(check, None);
}

#[test]
fn counter_scope_admission_covers_process_and_machine_scopes() {
    // Cgroup/system sessions stage through the same seam: their links
    // are offset-based (scope-independent counts) with membership
    // enforced by the in-BPF scope gate. The diagnostic-only
    // calling-process scope is never a session scope.
    use aya::programs::uprobe::UProbeScope;
    use std::num::NonZeroU32;
    assert!(super::counter_scope_admitted(UProbeScope::OneProcess(
        NonZeroU32::new(7).unwrap()
    )));
    assert!(
        super::counter_scope_admitted(UProbeScope::AllProcesses),
        "cgroup/system sessions stage through the same seam"
    );
    assert!(!super::counter_scope_admitted(UProbeScope::CallingProcess));
}

#[test]
fn native_target_gate_names_each_predicate_in_order() {
    // Each predicate names its own failure, the first failure wins,
    // and a clear gate passes.
    assert_eq!(
        native_target_gate(true, true, true, true, Some(2), 2),
        Err("counter session is stopping or detached")
    );
    assert_eq!(
        native_target_gate(false, false, true, true, Some(2), 2),
        Err("counter banks backend differs from the session backend")
    );
    assert_eq!(
        native_target_gate(false, true, false, true, Some(2), 2),
        Err("counter session scope is not one process or all processes")
    );
    assert_eq!(
        native_target_gate(false, true, true, false, Some(2), 2),
        Err("counter pinned provider changed")
    );
    assert_eq!(
        native_target_gate(false, true, true, true, Some(3), 2),
        Err("counter CPU count changed since preparation")
    );
    assert_eq!(
        native_target_gate(true, false, false, false, None, 2),
        Err("counter session is stopping or detached")
    );
    assert_eq!(
        native_target_gate(false, true, true, true, Some(2), 2),
        Ok(())
    );
}

#[test]
fn same_plan_initial_commit_anomalies_quarantine_without_consumption() {
    for observation in [
        CommitObservation::Exact,
        CommitObservation::Contradictory,
        CommitObservation::Unreadable,
    ] {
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
        let before = history.slots.clone();
        let charged = pool.snapshot().charged_bytes;
        io.next_stage();
        match observation {
            CommitObservation::Exact | CommitObservation::Contradictory => {
                io.commits.insert(
                    2,
                    CountsBankCommit {
                        first: 1,
                        end: 2,
                        configuration: if observation == CommitObservation::Exact {
                            0x0200_0018_0010_0200
                        } else {
                            0x0200_0018_0010_0201
                        },
                    },
                );
            }
            CommitObservation::Unreadable => io.initial_unreadable = true,
            CommitObservation::Absent => unreachable!(),
        }
        let commits = io.commits.clone();
        assert_eq!(
            directory.stage_with(
                &mut io,
                &mut history,
                growth_reservation(),
                &pool.reserver()
            ),
            BankPublication::Refused(BankRefusal::Quarantined),
            "initial {observation:?}"
        );
        assert!(directory.quarantined);
        assert_eq!(directory.allocated_high_water(), 1);
        assert_eq!(directory.next_transaction, NonZeroU64::new(2));
        assert_eq!(directory.published_indices().collect::<Vec<_>>(), [0]);
        assert_eq!(history.counter_consumed_end(), 1);
        assert_eq!(history.slots, before);
        assert!(history.is_active(0) && history.is_active(1));
        assert_eq!(io.trace, ["validate", "observe"]);
        assert_eq!(io.maps, BTreeMap::from([(0, 101)]));
        assert_eq!(io.outer, BTreeMap::from([(0, 101)]));
        assert_eq!(io.routes, BTreeMap::from([(0, old)]));
        assert_eq!(io.commits, commits);
        assert_eq!(io.attempted, BTreeSet::from([1]));
        assert_eq!(io.providers, BTreeSet::from([0]));
        assert_eq!(io.entries, BTreeSet::from([0]));
        assert_eq!(io.returns, BTreeSet::from([0]));
        assert_eq!(io.held.len(), 1);
        assert_eq!(pool.snapshot().charged_bytes, charged);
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
        assert_eq!(
            directory.validate_read_plan(&history),
            Err(BankRefusal::Quarantined)
        );
    }
}
