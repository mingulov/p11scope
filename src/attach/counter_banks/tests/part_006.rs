
#[test]
fn one_process_singles_8192_fd_admission_fits_existing_soft_limit() {
    let (_fixture, pins, first, _, _) = growth_provider_fixture();
    for cpus in [2, 12] {
        for caller_fds in [1_048_576, 65_536] {
            let pool = SemanticResourcePool::reference_limit(256 * 1024 * 1024);
            let mut directory = BankDirectory::counts_growth_v2();
            let mut history = AttachPlan::from_slots_with_policy(
                (0..8192)
                    .map(|index| {
                        let mut selected = first.clone();
                        selected.index = index;
                        selected.file_offset = 0x1000 + 16 * u64::from(index);
                        selected
                    })
                    .collect(),
                crate::plan::AdmissionPolicy::counters(
                    crate::capacity::CounterBudget::new(8192).unwrap(),
                ),
            )
            .unwrap();
            let mut io = GrowthIo::new(&pool);
            io.cpus = cpus;
            io.target_store = Some(&pins);
            io.fd_stage_snapshot = Some(Ok(FdSnapshot {
                soft_limit: FdLimit::Finite(65_536),
                observed_open: 100,
            }));
            // A deliberate first-allocation refusal isolates admission;
            // this control creates no native links or 8192-row model maps.
            io.failure = Some("allocate");
            let charged = pool.snapshot().charged_bytes;
            let outcome = directory.stage_with(
                &mut io,
                &mut history,
                BankReservation {
                    retained_bytes: 64 * 1024 * 1024,
                    transient_bytes: 64 * 1024 * 1024,
                    metadata_bytes: 16 * 1024 * 1024,
                    file_descriptors: caller_fds,
                },
                &pool.reserver(),
            );
            assert_eq!(
                outcome,
                BankPublication::RolledBack {
                    transaction: 1,
                    extent: BankExtent {
                        first: 0,
                        end: 8192
                    },
                    reason: BankRefusal::Native,
                },
                "OneProcess/Singles must admit the 8192-fresh/16-map FD demand under the existing 65536 soft limit; cpus={cpus}, caller_fds={caller_fds}, trace={:?}",
                io.trace
            );
            assert_eq!(
                io.trace,
                [
                    "validate", "fd-query", "observe", "retain", "allocate", "observe"
                ]
            );
            assert_eq!(
                stage_requirements(
                    BankGeometry::checked(CounterMode::Counts, 16, 512).unwrap(),
                    &history.slots,
                    BankExtent {
                        first: 0,
                        end: 8192
                    },
                    0,
                    cpus,
                    16,
                    0,
                    16,
                )
                .unwrap()
                .3,
                16_401,
                "8192 fresh pairs +16 maps +one transient perf FD"
            );
            assert_eq!(history.counter_consumed_end(), 8192);
            assert!((0..8192).all(|index| !history.is_active(index)));
            assert_eq!(directory.allocated_high_water(), 8192);
            assert_eq!(directory.next_transaction, NonZeroU64::new(2));
            assert_eq!(directory.published_indices().count(), 0);
            assert!(!directory.quarantined);
            assert!(io.maps.is_empty() && io.outer.is_empty() && io.routes.is_empty());
            assert!(io.commits.is_empty() && io.entries.is_empty() && io.returns.is_empty());
            assert_eq!(io.held.len(), 1, "the attempted extent remains paid");
            assert_eq!(pool.snapshot().charged_bytes, charged + 80 * 1024 * 1024);
        }
    }
}

#[test]
fn one_process_singles_fd_charge_uses_fresh_extent_and_shared_provider_fds() {
    use std::os::fd::AsRawFd;
    let (_fixture, pins, first, _, _) = growth_provider_fixture();
    let held = pins.retain_inventory_target(first.object).unwrap();
    let shared = held.share();
    let original_fd = pins.file_for(first.object).unwrap().as_raw_fd();
    assert_eq!(held.borrowed_file_and_digest().0.as_raw_fd(), original_fd);
    assert_eq!(shared.borrowed_file_and_digest().0.as_raw_fd(), original_fd);
    let provider_bytes = held.retained_copy_allocation_charge().unwrap() * 4;
    assert!(provider_bytes > 0);
    let slots: Vec<_> = (0..513)
        .map(|index| {
            let mut selected = first.clone();
            selected.index = index;
            selected.file_offset = 0x1000 + 16 * u64::from(index);
            selected
        })
        .collect();
    let geometry = BankGeometry::checked(CounterMode::Counts, 16, 512).unwrap();
    let fresh = BankExtent {
        first: 512,
        end: 513,
    };
    let mut retained = Vec::new();
    for cpus in [2, 12] {
        let bare = stage_requirements(geometry, &slots, fresh, 512, cpus, 1, 0, 16).unwrap();
        let owned =
            stage_requirements(geometry, &slots, fresh, 512, cpus, 1, provider_bytes, 16).unwrap();
        assert_eq!(
            bare.3, 4,
            "one fresh pair, one new bank, one transient perf FD"
        );
        assert_eq!(owned.3, 4, "retained File owners share the original FD");
        assert_eq!(owned.0, bare.0 + provider_bytes);
        retained.push(bare.0);
    }
    assert_eq!(
        retained[1] - retained[0],
        122_880,
        "the full512-cell bank still charges 24 bytes across all additional possible CPUs"
    );
    assert_eq!(
        stage_requirements(geometry, &slots, fresh, 512, usize::MAX, 1, 0, 16),
        Err(BankRefusal::Budget),
        "CPU map-byte arithmetic must still refuse checked overflow"
    );
}

#[test]
fn one_process_singles_fd_preflight_preserves_publication_at_headroom_boundary() {
    use std::os::fd::AsRawFd;
    for (label, caller_fds, snapshot, refusal) in [
        (
            "OS exact fit",
            128,
            Ok(FdSnapshot {
                soft_limit: FdLimit::Finite(103),
                observed_open: 100,
            }),
            None,
        ),
        (
            "caller exact fit",
            3,
            Ok(FdSnapshot {
                soft_limit: FdLimit::Finite(103),
                observed_open: 100,
            }),
            None,
        ),
        (
            "caller one short",
            2,
            Ok(FdSnapshot {
                soft_limit: FdLimit::Finite(103),
                observed_open: 100,
            }),
            Some(BankRefusal::Budget),
        ),
        (
            "OS one short",
            128,
            Ok(FdSnapshot {
                soft_limit: FdLimit::Finite(102),
                observed_open: 100,
            }),
            Some(BankRefusal::BudgetExhausted {
                resource: "file descriptors",
                needed: 103,
                available: 102,
            }),
        ),
        (
            "unreadable",
            128,
            Err(BankRefusal::Native),
            Some(BankRefusal::Native),
        ),
        (
            "finite checked overflow",
            128,
            Ok(FdSnapshot {
                soft_limit: FdLimit::Finite(u64::MAX),
                observed_open: u64::MAX - 2,
            }),
            Some(BankRefusal::Budget),
        ),
        (
            "unlimited exact arithmetic fit",
            128,
            Ok(FdSnapshot {
                soft_limit: FdLimit::Unlimited,
                observed_open: u64::MAX - 3,
            }),
            None,
        ),
        (
            "unlimited checked overflow",
            128,
            Ok(FdSnapshot {
                soft_limit: FdLimit::Unlimited,
                observed_open: u64::MAX - 2,
            }),
            Some(BankRefusal::Budget),
        ),
    ] {
        let (_fixture, pins, first, second, _) = growth_provider_fixture();
        let pool = SemanticResourcePool::reference_limit(64 * 1024 * 1024);
        let keepalive = CounterKeepalive::precharge_with_geometry(
            &pool.reserver(),
            16 * 1024 * 1024,
            BankGeometry::checked(CounterMode::Counts, 16, 512).unwrap(),
        )
        .unwrap();
        let policy = crate::plan::AdmissionPolicy::counters(
            crate::capacity::CounterBudget::new(8192).unwrap(),
        );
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
            BankPublication::Published { transaction: 1, .. }
        ));
        let old = io.routes[&0];
        let old_fd = keepalive.custody.lock().unwrap().providers[0]
            .as_ref()
            .unwrap()
            .borrowed_file_and_digest()
            .0
            .as_raw_fd();
        history
            .extend_exact(AttachPlan::from_slots_with_policy(vec![first, second], policy).unwrap())
            .unwrap();
        let before = history.slots.clone();
        let charged = pool.snapshot().charged_bytes;
        let mut envelope = growth_reservation();
        envelope.file_descriptors = caller_fds;
        io.next_stage();
        // Existing open descriptors already include the old pair, map and
        // pinned providers. Only this fresh pair + transient FD needs room.
        io.fd_stage_snapshot = Some(snapshot);
        let result = directory.stage_with(&mut io, &mut history, envelope, &pool.reserver());
        assert_eq!(
            io.trace.iter().filter(|&&step| step == "fd-query").count(),
            usize::from(caller_fds >= 3),
            "{label}"
        );
        assert_eq!(io.routes[&0], old, "{label}");
        assert_eq!(io.maps, BTreeMap::from([(0, 101)]));
        assert_eq!(io.outer, BTreeMap::from([(0, 101)]));
        assert!(!directory.quarantined);
        let custody = keepalive.custody.lock().unwrap();
        assert_eq!(
            custody.providers[0]
                .as_ref()
                .unwrap()
                .borrowed_file_and_digest()
                .0
                .as_raw_fd(),
            old_fd
        );
        if let Some(reason) = refusal {
            assert_eq!(result, BankPublication::Refused(reason), "{label}");
            assert_eq!(history.counter_consumed_end(), 1);
            assert_eq!(history.slots, before);
            assert!(history.is_active(0) && history.is_active(1));
            assert_eq!(directory.allocated_high_water(), 1);
            assert_eq!(directory.next_transaction, NonZeroU64::new(2));
            assert_eq!(directory.published_indices().collect::<Vec<_>>(), [0]);
            assert!(
                io.trace
                    .iter()
                    .all(|step| matches!(*step, "validate" | "fd-query"))
            );
            assert_eq!(io.routes, BTreeMap::from([(0, old)]));
            assert_eq!(io.providers, BTreeSet::from([0]));
            assert_eq!(io.entries, BTreeSet::from([0]));
            assert_eq!(io.returns, BTreeSet::from([0]));
            assert_eq!(
                io.commits,
                BTreeMap::from([(
                    1,
                    CountsBankCommit {
                        first: 0,
                        end: 1,
                        configuration: COUNTS_GROWTH_V2_CONFIG
                    }
                )])
            );
            assert_eq!(io.attempted, BTreeSet::from([1]));
            assert_eq!(custody.charges.len(), 1);
            assert!(custody.providers[1].is_none());
            assert_eq!(pool.snapshot().charged_bytes, charged);
        } else {
            assert_eq!(
                result,
                BankPublication::Published {
                    transaction: 2,
                    extent: BankExtent { first: 1, end: 2 }
                },
                "{label}"
            );
            assert_eq!(history.counter_consumed_end(), 2);
            assert_eq!(directory.published_indices().collect::<Vec<_>>(), [0, 1]);
            assert_eq!(custody.charges.len(), 2);
            assert!(custody.providers[1].is_some());
            assert_eq!(pool.snapshot().charged_bytes, charged + 1_114_112);
            let query = io
                .trace
                .iter()
                .position(|&step| step == "fd-query")
                .unwrap();
            let observe = io.trace.iter().position(|&step| step == "observe").unwrap();
            let retain = io.trace.iter().position(|&step| step == "retain").unwrap();
            assert!(query < observe && observe < retain);
        }
    }
}

#[test]
fn fd_budget_refusal_names_resource_with_needed_and_available() {
    // Small-host shape: a 512-endpoint first stage charges 512 * 2 links
    // + 1 bank + 1 transient = 1026 FDs, which already exceeds a soft
    // RLIMIT_NOFILE of 1024 before counting observed-open FDs. The
    // refusal must name the resource and both numbers, in print and value.
    let pool = SemanticResourcePool::reference_limit(64 * 1024 * 1024);
    let mut directory = BankDirectory::counts_growth_v2();
    let mut history = plan(1);
    let mut io = GrowthIo::new(&pool);
    assert!(matches!(
        directory.stage_with(
            &mut io,
            &mut history,
            growth_reservation(),
            &pool.reserver()
        ),
        BankPublication::Published { transaction: 1, .. }
    ));
    history.extend_exact(plan(2)).unwrap();
    io.next_stage();
    io.fd_preflight = Some((
        1026,
        Ok(FdSnapshot {
            soft_limit: FdLimit::Finite(1024),
            observed_open: 40,
        }),
    ));
    let result = directory.stage_with(
        &mut io,
        &mut history,
        growth_reservation(),
        &pool.reserver(),
    );
    assert_eq!(
        result,
        BankPublication::Refused(BankRefusal::BudgetExhausted {
            resource: "file descriptors",
            needed: 1066,
            available: 1024,
        })
    );
    let printed = format!("{result:?}");
    assert!(
        printed.contains("file descriptors")
            && printed.contains("1066")
            && printed.contains("1024"),
        "{printed}"
    );
}

#[test]
fn counter_map_memory_table_reports_fixed_per_bank_and_ceiling() {
    use super::{
        COUNTER_MAP_MEMORY_LIMIT, check_counter_map_memory, counter_affordable_banks,
        counter_affordable_endpoints, counter_bank_map_bytes, counter_fixed_map_bytes,
    };
    let modes = [
        CounterMode::Counts,
        CounterMode::Timestamps,
        CounterMode::Latency,
    ];
    let cpus_list = [1usize, 4, 12, 64, 128, 172, 256];
    // One literal per-bank count: a `+ cpus` scaling mutant reads
    // self-consistently everywhere else in this table, so the literal
    // is what kills it directly.
    assert_eq!(
        counter_bank_map_bytes(CounterMode::Counts, 12).unwrap(),
        147_456,
        "512 cells * 24 value bytes * 12 CPUs"
    );
    println!("mode P fixed per_bank banks endpoints total");
    for mode in modes {
        for cpus in cpus_list {
            let fixed = counter_fixed_map_bytes(cpus).unwrap();
            let per_bank = counter_bank_map_bytes(mode, cpus).unwrap();
            let banks = counter_affordable_banks(mode, cpus).unwrap();
            let endpoints = counter_affordable_endpoints(mode, cpus).unwrap();
            assert_eq!(endpoints, banks * 512, "{mode:?} P={cpus}");
            assert!(banks <= 16, "{mode:?} P={cpus}: {banks} banks");
            let total = fixed
                .checked_add(banks.checked_mul(per_bank).unwrap())
                .unwrap();
            assert!(
                total <= COUNTER_MAP_MEMORY_LIMIT,
                "{mode:?} P={cpus}: {total} > {COUNTER_MAP_MEMORY_LIMIT}"
            );
            if banks < 16 {
                let next = fixed
                    .checked_add((banks + 1).checked_mul(per_bank).unwrap())
                    .unwrap();
                assert!(
                    next > COUNTER_MAP_MEMORY_LIMIT,
                    "{mode:?} P={cpus}: next {next} still fits"
                );
                let refusal = check_counter_map_memory(mode, cpus, banks + 1);
                assert!(
                    matches!(
                        refusal,
                        Err(BankRefusal::BudgetExhausted {
                            resource: "counter-memory-limit",
                            ..
                        })
                    ),
                    "{mode:?} P={cpus}: {refusal:?}"
                );
            }
            assert!(
                check_counter_map_memory(mode, cpus, banks).is_ok(),
                "{mode:?} P={cpus}: affordable {banks} banks must fit"
            );
            println!(
                "{} {cpus} {fixed} {per_bank} {banks} {endpoints} {total}",
                mode.name()
            );
        }
    }
}

#[test]
fn counter_fixed_map_bytes_match_configured_payload() {
    if env!("P11SCOPE_COUNTER_OBJECTS_ENABLED") != "1" {
        return;
    }
    for mode in [
        CounterMode::Counts,
        CounterMode::Timestamps,
        CounterMode::Latency,
    ] {
        let embedded = super::counter_object_for_mode(mode);
        let object = aya_obj::Object::parse(embedded).unwrap();
        for cpus in [1usize, 12, 256] {
            let mut fixed = 0usize;
            for name in [
                "RV_COUNTS",
                "START",
                "STATS",
                "SLOT_OBJECT",
                "NEST",
                "INTERNAL",
            ] {
                let map = object.maps.get(name).unwrap();
                fixed = fixed
                    .checked_add(super::configured_payload(map, cpus).unwrap())
                    .unwrap();
            }
            assert_eq!(
                super::counter_fixed_map_bytes(cpus).unwrap(),
                fixed,
                "{mode:?} P={cpus}: fixed must equal the configured payload"
            );
        }
        let stats = object.maps.get("STATS").unwrap();
        assert_eq!(stats.value_size(), 24, "{mode:?} aggregate template");
    }
}

#[test]
fn counter_map_memory_preflight_names_mode_cpus_and_ceiling() {
    use super::{counter_affordable_endpoints, counter_bank_map_bytes, counter_fixed_map_bytes};
    for (mode, cpus) in [
        (CounterMode::Counts, 256usize),
        (CounterMode::Timestamps, 256),
        (CounterMode::Latency, 256),
        (CounterMode::Latency, 12),
    ] {
        let fixed = counter_fixed_map_bytes(cpus).unwrap();
        let per_bank = counter_bank_map_bytes(mode, cpus).unwrap();
        let ceiling = counter_affordable_endpoints(mode, cpus).unwrap();
        assert!(
            super::check_counter_endpoints_fit(mode, cpus, ceiling).is_ok(),
            "{mode:?} P={cpus}: ceiling {ceiling} must fit"
        );
        if ceiling < 8192 {
            let refusal = super::check_counter_endpoints_fit(mode, cpus, ceiling + 1)
                .expect_err("N+1 must refuse");
            for word in [
                "counter-memory-limit",
                mode.name(),
                &cpus.to_string(),
                &fixed.to_string(),
                &per_bank.to_string(),
                &ceiling.to_string(),
            ] {
                assert!(
                    refusal.contains(word),
                    "{mode:?} P={cpus}: message names {word}: {refusal}"
                );
            }
        }
    }
}

#[test]
fn counter_preflight_names_ceiling_before_preparation() {
    // The S4 preflight names the requested count and charges nothing:
    // refusal happens before preparation with the pool untouched.
    let pool = SemanticResourcePool::reference_limit(64 * 1024 * 1024);
    let baseline = pool.snapshot().charged_bytes;
    for (mode, cpus, requested) in [
        (CounterMode::Counts, 12usize, 8193usize),
        (CounterMode::Latency, 490usize, 1usize),
    ] {
        let ceiling = super::counter_affordable_endpoints(mode, cpus).unwrap();
        assert!(
            requested > ceiling,
            "{mode:?} P={cpus}: requested {requested} must exceed ceiling {ceiling}"
        );
        let refusal = super::check_counter_endpoints_fit(mode, cpus, requested)
            .expect_err("over-ceiling request must refuse");
        assert!(
            refusal.starts_with("counter-memory-limit:"),
            "{mode:?} P={cpus}: {refusal}"
        );
        assert!(
            refusal.contains(&format!("(requested {requested})")),
            "{mode:?} P={cpus}: refusal names the requested count: {refusal}"
        );
    }
    assert_eq!(pool.snapshot().charged_bytes, baseline);
}

#[test]
fn counter_memory_growth_to_ceiling_then_n_plus_one_refuses() {
    use super::{BankExtent, BankGeometry, counter_affordable_endpoints};
    let mode = CounterMode::Latency;
    let cpus = 256usize;
    let ceiling = counter_affordable_endpoints(mode, cpus).unwrap();
    assert!(
        ceiling > 512 && ceiling < 8192 && ceiling.is_multiple_of(512),
        "latency P=256 must have a partial ceiling, got {ceiling}"
    );
    let pool = SemanticResourcePool::reference_limit(1024 * 1024 * 1024);
    let mut directory = BankDirectory::growth_v2_for(mode);
    let mut history = plan(512);
    let mut io = GrowthIo::new(&pool);
    io.cpus = cpus;
    let envelope_for = |all: usize, first: u32, end: u32, old_capacity: usize, new_banks: usize| {
        let all_plan = plan(all as u32);
        estimate_counter_stage_reservation(
            mode,
            16,
            512,
            &all_plan.slots,
            first,
            end,
            old_capacity,
            cpus,
            new_banks,
            0,
            None,
        )
        .unwrap()
    };
    assert!(matches!(
        directory.stage_with(
            &mut io,
            &mut history,
            envelope_for(512, 0, 512, 0, 1),
            &pool.reserver()
        ),
        BankPublication::Published { extent, .. }
            if extent == BankExtent { first: 0, end: 512 }
    ));
    history.extend_exact(plan(ceiling as u32)).unwrap();
    io.next_stage();
    let banks_after_first = 1usize;
    let banks_after_second = ceiling / 512;
    assert!(matches!(
        directory.stage_with(
            &mut io,
            &mut history,
            envelope_for(
                ceiling,
                512,
                ceiling as u32,
                512,
                banks_after_second - banks_after_first
            ),
            &pool.reserver()
        ),
        BankPublication::Published { extent, .. }
            if extent == BankExtent { first: 512, end: ceiling as u32 }
    ));
    let published_before: Vec<u32> = directory.published_indices().collect();
    assert_eq!(published_before.len(), ceiling);
    history.extend_exact(plan(ceiling as u32 + 1)).unwrap();
    io.next_stage();
    let result = directory.stage_with(
        &mut io,
        &mut history,
        envelope_for(ceiling + 1, ceiling as u32, ceiling as u32 + 1, ceiling, 1),
        &pool.reserver(),
    );
    assert!(
        matches!(
            result,
            BankPublication::Refused(BankRefusal::BudgetExhausted {
                resource: "counter-memory-limit",
                ..
            })
        ),
        "N+1 must refuse the memory cap: {result:?}"
    );
    let published_after: Vec<u32> = directory.published_indices().collect();
    assert_eq!(
        published_after, published_before,
        "the published prefix stays intact"
    );
    assert_eq!(io.routes.len(), ceiling, "routes keep the prefix");
    assert_eq!(
        directory.allocated_high_water(),
        ceiling,
        "no hole consumes the refused extent"
    );
    let geometry = BankGeometry::checked(mode, 16, 512).unwrap();
    let _ = geometry;
}

#[test]
fn counter_growth_cannot_consume_terminal_reserve() {
    use super::{
        counter_read_storage_bytes, counter_read_transient_bytes, counter_snapshot_bytes_for,
        counter_terminal_reserve_bytes,
    };
    let mode = CounterMode::Counts;
    let cpus = 2usize;
    // The old 45 MiB plus the 3 MiB terminal cleanup raise (1 to 4 MiB):
    // available-after-hold stays byte-identical, so every margin below
    // evaluates exactly as before.
    let pool = SemanticResourcePool::reference_limit(48 * 1024 * 1024);
    let terminal = counter_terminal_reserve_bytes(mode, cpus).unwrap();
    assert!(
        terminal > 30 * 1024 * 1024,
        "the terminal hold must dominate: {terminal}"
    );
    let _hold = pool.reserver().reserve(terminal).unwrap();
    let mut directory = BankDirectory::growth_v2_for(mode);
    let mut history = plan(512);
    let mut io = GrowthIo::new(&pool);
    io.cpus = cpus;
    let first_plan = plan(512);
    let first_envelope = estimate_counter_stage_reservation(
        mode,
        16,
        512,
        &first_plan.slots,
        0,
        512,
        0,
        cpus,
        1,
        0,
        None,
    )
    .unwrap();
    assert!(matches!(
        directory.stage_with(&mut io, &mut history, first_envelope, &pool.reserver()),
        BankPublication::Published { extent, .. }
            if extent == BankExtent { first: 0, end: 512 }
    ));
    let second_plan = plan(1024);
    let second_need = estimate_counter_stage_reservation(
        mode,
        16,
        512,
        &second_plan.slots,
        512,
        1024,
        512,
        cpus,
        1,
        0,
        None,
    )
    .unwrap();
    let available = pool.snapshot().limit_bytes - pool.snapshot().charged_bytes;
    let second_charge =
        second_need.retained_bytes + second_need.metadata_bytes + second_need.transient_bytes;
    assert!(
        second_charge > available,
        "the second stage must need the reserve: {second_charge} > {available}"
    );
    history.extend_exact(plan(1024)).unwrap();
    io.next_stage();
    let result = directory.stage_with(&mut io, &mut history, second_need, &pool.reserver());
    assert_eq!(
        result,
        BankPublication::Refused(BankRefusal::Budget),
        "growth needing the reserve refuses Budget: {result:?}"
    );
    let published: Vec<u32> = directory.published_indices().collect();
    assert_eq!(published.len(), 512, "the published prefix stays intact");
    assert_eq!(io.routes.len(), 512, "routes keep the prefix");
    assert_eq!(directory.allocated_high_water(), 512);
    let small_transient = counter_read_transient_bytes(mode, cpus, 12, 8192, 512).unwrap();
    let small_storage = counter_read_storage_bytes(512, 12).unwrap();
    let small_snapshot = counter_snapshot_bytes_for(512, 512).unwrap();
    let fresh = small_transient + small_storage + small_snapshot;
    let available_after = pool.snapshot().limit_bytes - pool.snapshot().charged_bytes;
    assert!(
        fresh <= available_after,
        "the terminal fresh must fit: {fresh} <= {available_after}"
    );
    pool.reserver().reserve(fresh).unwrap();
}

#[test]
fn counter_terminal_cleanup_constant_dominates_derived_bound() {
    use super::super::{OwnedLink, ProducerProgram};
    // Both backends retire at most two owned links per endpoint: Singles
    // carries an entry and a return uprobe per endpoint (the budgets FD
    // row charges 2*published), and Multi staging reserves at most two
    // leaves per endpoint (`counter_multi_requirements`).
    let links: usize = 2 * 8192;
    // Worker batch: the terminal transfer push-grows one Vec of owned
    // links; old+new backing coexist during a doubling, so twice the
    // final backing plus one allocation padding dominates the peak.
    let batch = links
        .checked_mul(size_of::<(OwnedLink, ProducerProgram)>())
        .and_then(|final_backing| final_backing.checked_mul(2))
        .and_then(|peak| peak.checked_add(OWNED_ALLOCATION_PADDING))
        .unwrap();
    // One `retain_counter` box per transferred link, padded each.
    let boxes = links
        .checked_mul(
            size_of::<OwnedLink>()
                .checked_add(OWNED_ALLOCATION_PADDING)
                .unwrap(),
        )
        .unwrap();
    // One transient single-link transfer Vec at a time.
    let transient = size_of::<OwnedLink>()
        .checked_add(OWNED_ALLOCATION_PADDING)
        .unwrap();
    // Retirement leases: at most one Arc per slot.
    let leases = 8192usize
        .checked_mul(size_of::<std::sync::Arc<std::fs::File>>())
        .and_then(|n| n.checked_add(2 * OWNED_ALLOCATION_PADDING))
        .unwrap();
    // Receipt, worker batch and channel command: fixed small structs and
    // fixed worker-level strings. The production closer is infallible
    // (`drop` only), so no per-close failure string can accrue; map close
    // and keepalive drop free their precharged backing without allocating.
    let receipts = 4096usize;
    let bound = batch
        .checked_add(boxes)
        .and_then(|n| n.checked_add(transient))
        .and_then(|n| n.checked_add(leases))
        .and_then(|n| n.checked_add(receipts))
        .unwrap();
    assert!(
        super::COUNTER_TERMINAL_CLEANUP_BYTES >= bound,
        "cleanup constant {} must dominate derived {bound} (batch {batch}, boxes {boxes}, transient {transient}, leases {leases}, receipts {receipts})",
        super::COUNTER_TERMINAL_CLEANUP_BYTES
    );
}

#[test]
fn counter_budgets_pin_each_field_against_scripted_session() {
    let owned = growth_owned_history(false);
    assert_eq!(
        owned
            .banks
            .directory
            .lock()
            .unwrap()
            .published_indices()
            .collect::<Vec<_>>(),
        [0, 2]
    );
    let budgets = owned.banks.budgets(5).unwrap();
    assert_eq!(budgets.endpoints.published, 2);
    assert_eq!(budgets.endpoints.holes, 1);
    assert_eq!(budgets.endpoints.ceiling, 8192);
    assert_eq!(budgets.rv_keys.used, 5);
    assert_eq!(budgets.rv_keys.limit, 65536);
    assert_eq!(budgets.start.limit, 16384);
    assert_eq!(budgets.fd.projected, 6);
    let mut limit = libc::rlimit {
        rlim_cur: 0,
        rlim_max: 0,
    };
    assert_eq!(
        unsafe { libc::getrlimit(libc::RLIMIT_NOFILE, &mut limit) },
        0
    );
    if limit.rlim_cur == libc::RLIM_INFINITY {
        assert_eq!(budgets.fd.soft, None);
    } else {
        assert_eq!(budgets.fd.soft, Some(limit.rlim_cur));
    }
    let fixed = super::counter_fixed_map_bytes(2).unwrap();
    let per_bank = super::counter_bank_map_bytes(CounterMode::Counts, 2).unwrap();
    assert_eq!(budgets.memory.charged, fixed + per_bank);
    assert_eq!(budgets.memory.limit, super::COUNTER_MAP_MEMORY_LIMIT);
}

#[test]
fn counter_budgets_multi_omits_singles_extra_fd() {
    let owned = growth_owned_history_with_backend(
        CounterMode::Counts,
        false,
        super::super::AttachBackend::Multi,
    );
    assert_eq!(
        owned
            .banks
            .directory
            .lock()
            .unwrap()
            .published_indices()
            .collect::<Vec<_>>(),
        [0, 2]
    );
    let budgets = owned.banks.budgets(5).unwrap();
    assert_eq!(budgets.endpoints.published, 2);
    assert_eq!(budgets.endpoints.holes, 1);
    assert_eq!(budgets.endpoints.ceiling, 8192);
    // Parent §3 FD row: Singles projects 2*published + banks + 1 (the
    // twin above pins 6); Multi projects 2*published + banks, no extra.
    assert_eq!(budgets.fd.projected, 5);
}
