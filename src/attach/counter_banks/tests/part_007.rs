
#[test]
fn counter_bank_multi_storage_remains_paid_after_clean_rollback() {
    use super::super::RegisteredLink;
    for short in [None, Some(0), Some(1), Some(2)] {
        let (_fixture, pins, first, second, _) = growth_provider_fixture();
        let pool = SemanticResourcePool::reference_limit(256 * 1024 * 1024);
        let initial = pool.snapshot().charged_bytes;
        let geometry = BankGeometry::checked(CounterMode::Counts, 16, 512).unwrap();
        let keepalive =
            CounterKeepalive::precharge_with_geometry(&pool.reserver(), 16 * 1024 * 1024, geometry)
                .unwrap();
        let mut links: Vec<RegisteredLink> = ["p11_counter_bank_return", "p11_counter_bank_entry"]
            .into_iter()
            .map(|program| RegisteredLink::MultiUProbe {
                program,
                slots: vec![0],
                fds: vec![tempfile::tempfile().unwrap().into()],
                registration: None,
            })
            .collect::<Box<[_]>>()
            .into_vec();
        let original_fds: Vec<_> = links
            .iter()
            .flat_map(|link| match link {
                RegisteredLink::MultiUProbe { fds, .. } => {
                    fds.iter().map(std::os::fd::AsRawFd::as_raw_fd).collect::<Vec<_>>()
                }
                _ => unreachable!(),
            })
            .collect();
        let old_capacity = links.capacity();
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
        history
            .extend_exact(AttachPlan::from_slots_with_policy(vec![first, second], policy).unwrap())
            .unwrap();
        let fresh = BankExtent { first: 1, end: 2 };
        let fresh_slots = &history.slots[1..];
        let provider_bytes = pins
            .retained_target_copy_allocation_charge(fresh_slots[0].object)
            .unwrap()
            .checked_mul(4)
            .unwrap();
        let base = stage_requirements(
            geometry,
            &history.slots,
            fresh,
            directory.positions.capacity(),
            2,
            0,
            provider_bytes,
            16,
        )
        .unwrap();
        let extra: (usize, usize, usize) =
            counter_multi_requirements(fresh_slots, links.len(), links.capacity()).unwrap();
        assert!(extra.0 > 0 && extra.1 > 0 && extra.2 > 0);
        if short.is_none() {
            let large_slots: Vec<_> = (0..8192)
                .map(|index| {
                    let mut slot = fresh_slots[0].clone();
                    slot.index = index;
                    slot.file_offset = 0x1000 + 16 * u64::from(index);
                    slot
                })
                .collect();
            let large: (usize, usize, usize) =
                counter_multi_requirements(&large_slots, 0, 0).unwrap();
            assert!(
                large.0.checked_add(large.2).unwrap()
                    >= 16_384
                        * (size_of::<RegisteredLink>()
                            + size_of::<u32>()
                            + size_of::<std::os::fd::OwnedFd>()
                            + 2 * OWNED_ALLOCATION_PADDING),
                "8192 worst-bisect pairs must pay all retained leaf headers/member/FD backing"
            );
            assert!(
                large.1 >= 8192 * (2 * size_of::<(u64, u64)>() + 2 * size_of::<usize>()),
                "return/entry sites and overlapping bisect indices need real transient backing"
            );
            let mut wide = fresh_slots.to_vec();
            wide[0].names[0].reserve(4096);
            let extra_name = wide[0].names[0].capacity() - fresh_slots[0].names[0].capacity();
            let wide_charge: (usize, usize, usize) =
                counter_multi_requirements(&wide, links.len(), links.capacity()).unwrap();
            assert!(
                wide_charge.1 >= extra.1 + extra_name,
                "a cloned group member must charge its deep name backing"
            );
        }
        assert!(
            extra.0 + extra.2
                >= 4 * size_of::<RegisteredLink>()
                    + 2 * (size_of::<u32>() + size_of::<std::os::fd::OwnedFd>())
                    + 4 * OWNED_ALLOCATION_PADDING,
            "new registry backing and both possible leaf member/FD vectors need retained payment"
        );
        assert!(
            extra.1 >= old_capacity * size_of::<RegisteredLink>(),
            "old/new backing overlap must remain paid"
        );
        let overflow: Result<(usize, usize, usize), BankRefusal> =
            counter_multi_requirements(fresh_slots, usize::MAX, usize::MAX);
        assert_eq!(overflow, Err(BankRefusal::Budget));
        let mut envelope = BankReservation {
            retained_bytes: base.0.checked_add(extra.0).unwrap(),
            transient_bytes: base.1.checked_add(extra.1).unwrap(),
            metadata_bytes: base.2.checked_add(extra.2).unwrap(),
            file_descriptors: base.3,
        };
        match short {
            Some(0) => envelope.retained_bytes -= 1,
            Some(1) => envelope.transient_bytes -= 1,
            Some(2) => envelope.metadata_bytes -= 1,
            None => {}
            _ => unreachable!(),
        }
        let charged = pool.snapshot().charged_bytes;
        io.next_stage();
        io.failure = Some("entry");
        io.counter_multi_storage = Some((&mut links, envelope));
        let result = directory.stage_with(&mut io, &mut history, envelope, &pool.reserver());
        if short.is_some() {
            assert_eq!(result, BankPublication::Refused(BankRefusal::Budget));
            assert!(io.trace.iter().all(|step| *step == "validate"));
            assert_eq!(history.counter_consumed_end(), 1);
            assert!(history.is_active(1));
            assert_eq!(directory.allocated_high_water(), 1);
            assert_eq!(directory.next_transaction, NonZeroU64::new(2));
            assert_eq!(keepalive.custody.lock().unwrap().charges.len(), 1);
            assert_eq!(pool.snapshot().charged_bytes, charged);
        } else {
            assert_eq!(
                result,
                BankPublication::RolledBack {
                    transaction: 2,
                    extent: fresh,
                    reason: BankRefusal::Links
                }
            );
            assert_eq!(history.counter_consumed_end(), 2);
            assert!(!history.is_active(1));
            assert_eq!(directory.next_transaction, NonZeroU64::new(3));
            assert_eq!(keepalive.custody.lock().unwrap().charges.len(), 2);
            assert_eq!(
                pool.snapshot().charged_bytes,
                charged + envelope.charges().unwrap().0,
                "clean rollback refunds scratch, never the retained extent lease paying registry backing"
            );
        }
        assert_eq!(directory.published_indices().collect::<Vec<_>>(), [0]);
        assert_eq!(io.routes, BTreeMap::from([(0, old)]));
        assert_eq!(io.entries, BTreeSet::from([0]));
        assert_eq!(io.returns, BTreeSet::from([0]));
        drop(io);
        assert_eq!(links.len(), 2);
        if short.is_some() {
            assert_eq!(links.capacity(), old_capacity);
        } else {
            assert!(links.capacity() >= 4 && links.capacity() > old_capacity);
        }
        assert!(
            original_fds
                .iter()
                .all(|fd| unsafe { libc::fcntl(*fd, libc::F_GETFD) } >= 0)
        );
        drop(links);
        assert!(
            pool.snapshot().charged_bytes > initial,
            "releasing registry storage alone cannot refund retained history"
        );
        drop(keepalive);
        assert_eq!(pool.snapshot().charged_bytes, initial);
    }
}

#[test]
fn counter_bank_explicit_backend_is_fixed_before_loading() {
    use super::super::{AttachBackend, BackendSelection, RegisteredLink};
    // API pins: a requested backend creates a NEW Session; no existing
    // Session or setter participates. The old constructor remains Singles.
    let _: fn(&Scope, &[u8], BankReservation, &SemanticResourceReserver) -> Result<Session> =
        Session::prepare_counter_banks;
    let _: fn(
        &Scope,
        &[u8],
        BankReservation,
        &SemanticResourceReserver,
        AttachBackend,
    ) -> Result<Session> = Session::prepare_counter_banks_with_backend;
    let _load_for_backend =
        |preparation: &CounterPreparation<'_>, ebpf: &mut Ebpf, backend: AttachBackend| {
            preparation.validate_and_load(ebpf, backend)
        };
    let singles = super::super::select_session_backend(
        BackendSelection::Singles,
        true,
        || panic!("Singles must not probe Multi"),
        || panic!("Singles must not probe the Multi PID filter"),
    )
    .unwrap();
    assert_eq!(singles.backend, AttachBackend::Singles);
    let refused = super::super::select_session_backend(
        BackendSelection::Multi,
        true,
        || panic!("PID scope uses its PID gate"),
        || Err("actual PID-filter gate refused".into()),
    );
    assert!(
        refused.is_err(),
        "forced Multi cannot silently select Singles"
    );
    let activated = std::cell::Cell::new(false);
    let refusal_before_activation =
        super::super::activate_after_preparation_with(refused.map(|_| ()), || {
            activated.set(true);
            Ok(())
        });
    assert!(refusal_before_activation.is_err() && !activated.get());
    let selected = super::super::select_session_backend(
        BackendSelection::Multi,
        true,
        || panic!("PID scope uses its PID gate"),
        || Ok(()),
    )
    .unwrap();
    assert_eq!(selected.backend, AttachBackend::Multi);
    assert!(selected.fallback.is_none());
    for backend in [AttachBackend::Singles, AttachBackend::Multi] {
        let pool = SemanticResourcePool::reference_limit(64 * 1024 * 1024);
        let geometry = BankGeometry::checked(CounterMode::Counts, 16, 512).unwrap();
        let banks = CounterBanks {
            directory: Arc::new(Mutex::new(BankDirectory::counts_growth_v2())),
            keepalive: CounterKeepalive::precharge_with_geometry(
                &pool.reserver(),
                16 * 1024 * 1024,
                geometry,
            )
            .unwrap(),
            cpus: 2,
            geometry,
            link_staging: Arc::new(AtomicU64::new(0)),
            terminal: None,
            detail_child_ring_bytes: crate::run::resolve_detail_child_ring_bytes(None),
            last_check: None,
            backend,
        };
        let foreign = if backend == AttachBackend::Singles {
            AttachBackend::Multi
        } else {
            AttachBackend::Singles
        };
        assert_eq!(banks.backend, backend);
        let validate_backend =
            |value: AttachBackend| -> Result<(), BankRefusal> { banks.validate_backend(value) };
        let validate_unlinked =
            |value: AttachBackend, links: &[RegisteredLink]| -> Result<(), BankRefusal> {
                banks.validate_unlinked_backend(value, links)
            };
        assert_eq!(validate_backend(backend), Ok(()));
        assert_eq!(validate_backend(foreign), Err(BankRefusal::Topology));
        assert_eq!(validate_unlinked(backend, &[]), Ok(()));
        assert_eq!(validate_unlinked(foreign, &[]), Err(BankRefusal::Topology));
        let links = vec![RegisteredLink::MultiUProbe {
            program: "p11_counter_bank_entry",
            slots: vec![0],
            fds: vec![tempfile::tempfile().unwrap().into()],
            registration: None,
        }];
        assert_eq!(
            validate_unlinked(backend, &links),
            Err(BankRefusal::Allocated),
            "constructor admission cannot reuse an active registry"
        );
        let activated = std::cell::Cell::new(false);
        let active_owner =
            validate_unlinked(backend, &links).map_err(|reason| anyhow::anyhow!("{reason:?}"));
        let refused = super::super::activate_after_preparation_with(active_owner, || {
            activated.set(true);
            Ok(())
        });
        assert!(refused.is_err() && !activated.get());
        assert_eq!(
            validate_backend(backend),
            Ok(()),
            "ordinary later appends keep their healthy old links"
        );
        assert!(super::super::loads_with_multi_flag(
            AttachBackend::Multi,
            "p11_counter_bank_entry",
            false
        ));
        assert!(super::super::loads_with_multi_flag(
            AttachBackend::Multi,
            "p11_counter_bank_return",
            false
        ));
        assert!(!super::super::loads_with_multi_flag(
            AttachBackend::Singles,
            "p11_counter_bank_entry",
            false
        ));
        assert!(!super::super::loads_with_multi_flag(
            AttachBackend::Singles,
            "p11_counter_bank_return",
            false
        ));
    }
}

#[test]
fn format2_charge_holders_cover_8192_nonempty_extents() {
    let pool = SemanticResourcePool::reference_limit(64 * 1024 * 1024);
    let charged = pool.snapshot().charged_bytes;
    let geometry = BankGeometry::checked(CounterMode::Counts, 16, 512).unwrap();
    assert!(
        CounterKeepalive::precharge_with_geometry(&pool.reserver(), 32 * 1024, geometry).is_err(),
        "even 8192 lease holders alone exceed this request; reject before allocation"
    );
    assert_eq!(pool.snapshot().charged_bytes, charged);
    let held =
        CounterKeepalive::precharge_with_geometry(&pool.reserver(), 16 * 1024 * 1024, geometry)
            .unwrap();
    let baseline = pool.snapshot().charged_bytes;
    {
        let mut custody = held.custody.lock().unwrap();
        assert!(custody.charges.capacity() >= 8192);
        assert!(custody.providers.capacity() >= 8192);
        let storage = custody.charges.as_ptr();
        for transaction in 1..=8192 {
            custody.retain_charge(pool.reserver().reserve(1).unwrap());
            assert_eq!(
                custody.charges.as_ptr(),
                storage,
                "handoff {transaction} allocated after the floor"
            );
            assert_eq!(custody.charges.len(), transaction);
            assert_eq!(pool.snapshot().charged_bytes, baseline + transaction);
        }
    }
    assert_eq!(
        pool.snapshot().charged_bytes,
        charged + 16 * 1024 * 1024 + 8192
    );
    drop(held);
    assert_eq!(pool.snapshot().charged_bytes, charged);
}

#[test]
fn format2_partial_bank_retains_each_provider() {
    let (_dir, pins, first, second, digest) = growth_provider_fixture();
    let pool = SemanticResourcePool::reference_limit(64 * 1024 * 1024);
    let owner = CounterKeepalive::precharge_with_geometry(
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
    io.provider_owner = Some(&owner.custody);
    assert!(matches!(
        directory.stage_with(
            &mut io,
            &mut history,
            growth_reservation(),
            &pool.reserver()
        ),
        BankPublication::Published { transaction: 1, .. }
    ));
    history
        .extend_exact(
            AttachPlan::from_slots_with_policy(vec![first.clone(), second.clone()], policy)
                .unwrap(),
        )
        .unwrap();
    io.next_stage();
    assert!(matches!(
        directory.stage_with(
            &mut io,
            &mut history,
            growth_reservation(),
            &pool.reserver()
        ),
        BankPublication::Published { transaction: 2, .. }
    ));
    assert!(
        !io.trace.contains(&"allocate"),
        "new provider shares the already allocated bank"
    );
    assert_eq!(
        (
            io.routes[&1].bank,
            io.routes[&1].cell,
            io.routes[&1].inner_id
        ),
        (0, 1, 101)
    );
    let provider = io
        .trace
        .iter()
        .position(|&step| step == "retain-provider")
        .unwrap();
    let first_link = io.trace.iter().position(|&step| step == "return").unwrap();
    assert!(provider < first_link);
    let mut custody = owner.custody.lock().unwrap();
    assert_eq!(custody.charges.len(), 2);
    for target in [&first, &second] {
        let retained = custody.providers[target.index as usize].as_ref().unwrap();
        assert_eq!(retained.abi(), scopekit_elf::ElfAbi::Lp64);
        assert_eq!(retained.check_unchanged(), Ok(true));
        assert!(retained.same_object_as(&pins, target.object));
        let (file, sha256) = retained.borrowed_file_and_digest();
        assert!(Arc::ptr_eq(&file, &pins.file_for(target.object).unwrap()));
        assert_eq!(sha256, digest);
    }
    let mut foreign = first;
    foreign.object = second.object;
    assert_eq!(
        custody.retain_targets(&[foreign], &pins),
        Err(BankRefusal::Ownership)
    );
    assert!(
        custody.providers[0]
            .as_ref()
            .unwrap()
            .same_object_as(&pins, history.slots[0].object)
    );
}

#[test]
fn format2_view_preserves_holes_and_retained_identity() {
    use crate::discovery::identity::test_fixture::real_scan_pin;
    let owned = growth_owned_history(false);
    let empty = PinnedObjects::empty();
    let snapshot = owned
        .banks
        .published_snapshot(&owned.history, &empty, &owned.pool.reserver())
        .unwrap();
    assert_eq!(snapshot.original_indices(), [0, 2]);
    assert_eq!(snapshot.validate_plan(&owned.history), Ok(()));
    assert!(
        !owned.history.is_active(0) && !owned.history.is_active(1) && owned.history.is_active(2)
    );
    assert!(
        owned.banks.keepalive.custody.lock().unwrap().providers[1].is_some(),
        "the omitted hole deliberately has retained identity; only Directory authority omits it"
    );
    for index in [0, 2] {
        let proof = owned.banks.keepalive.custody.lock().unwrap().providers[index].take();
        assert!(proof.is_some());
        assert_eq!(
            snapshot.validate_plan(&owned.history),
            Err(BankRefusal::Ownership)
        );
        assert!(
            matches!(
                owned
                    .banks
                    .published_snapshot(&owned.history, &empty, &owned.pool.reserver()),
                Err(BankRefusal::Ownership)
            ),
            "missing published proof {index} must not prune the row"
        );
        owned.banks.keepalive.custody.lock().unwrap().providers[index] = proof;
    }
    let hole = owned.banks.keepalive.custody.lock().unwrap().providers[1].take();
    assert!(hole.is_some());
    assert_eq!(
        owned
            .banks
            .published_snapshot(&owned.history, &empty, &owned.pool.reserver())
            .unwrap()
            .original_indices(),
        [0, 2]
    );
    let first_path = owned.dir.path().join("first-provider.so");
    let same = real_scan_pin(&first_path, None, 20, &owned.digest);
    assert_eq!(
        owned
            .banks
            .published_snapshot(&owned.history, &same, &owned.pool.reserver())
            .unwrap()
            .original_indices(),
        [0, 2]
    );
    let foreign_path = owned.dir.path().join("foreign-provider.so");
    std::fs::copy(&first_path, &foreign_path).unwrap();
    let foreign = real_scan_pin(&foreign_path, None, 21, &owned.digest);
    assert!(
        matches!(
            owned
                .banks
                .published_snapshot(&owned.history, &foreign, &owned.pool.reserver()),
            Err(BankRefusal::Ownership)
        ),
        "present foreign ID 0 must never use missing-pin fallback"
    );
    let mut relabelled = owned.history.clone();
    relabelled.slots[0].object = PinnedObjectId(u32::MAX);
    assert_eq!(
        snapshot.validate_plan(&relabelled),
        Err(BankRefusal::Topology)
    );
    let refused = SemanticResourcePool::reference_limit(SEMANTIC_TRANSITION_SCRATCH);
    assert!(matches!(
        owned
            .banks
            .published_snapshot(&owned.history, &empty, &refused.reserver()),
        Err(BankRefusal::Budget)
    ));
    assert_eq!(
        refused.snapshot().charged_bytes,
        SEMANTIC_TRANSITION_SCRATCH
    );
    std::fs::write(first_path, b"changed retained provider").unwrap();
    assert_eq!(
        snapshot.validate_plan(&owned.history),
        Err(BankRefusal::Ownership)
    );
    assert!(
        matches!(
            owned
                .banks
                .published_snapshot(&owned.history, &empty, &owned.pool.reserver()),
            Err(BankRefusal::Ownership)
        ),
        "retained FD mutation cannot become historical success"
    );
}

/// Bank geometry is fixed and profile-independent: every release
/// build carries the same format2 bank objects.
#[test]
fn format2_preparation_rejects_mixed_profiles_before_lifecycle() {
    assert_eq!(env!("P11SCOPE_COUNTER_OBJECTS_ENABLED"), "1");
    assert_eq!(
        env!("P11SCOPE_COUNTER_OBJECTS_OUTPUTS"),
        "counts-bank-growth-v2,timestamps-bank-growth-v2,latency-bank-growth-v2"
    );
    let path = std::path::Path::new(env!("OUT_DIR"))
        .join("counter-bank-growth-v2")
        .join("p11scope-ebpf-counts-bank-growth-v2");
    let bytes = std::fs::read(path).expect("compile the actual selected format2 artifact");
    let parsed = aya_obj::Object::parse(&bytes).unwrap();
    for (name, expected) in [
        ("COUNTER_BANKS", (13, 4, 4, 16, 128)),
        ("COUNTER_BANK_META", (1, 4, 32, 8192, 128)),
        ("COUNTER_BANK_COMMIT", (1, 8, 16, 8192, 128)),
        ("RV_COUNTS", (5, 16, 8, 65536, 0)),
        ("SLOT_FILE", (2, 4, 4, 8192, 128)),
        ("STATS", (6, 4, 24, 512, 0)),
        ("START", (1, 16, 288, 16384, 0)),
    ] {
        let map = parsed.maps.get(name).expect("actual required format2 map");
        assert_eq!(
            (
                map.map_type(),
                map.key_size(),
                map.value_size(),
                map.max_entries(),
                map.map_flags()
            ),
            expected,
            "actual emitted {name}"
        );
    }
    let inner = parsed.maps["COUNTER_BANKS"].inner().unwrap();
    assert_eq!(
        (
            inner.map_type(),
            inner.key_size(),
            inner.value_size(),
            inner.max_entries(),
            inner.map_flags()
        ),
        (6, 4, 24, 512, 0)
    );
    drop(parsed);
    // These are explicit request ceilings, not allocations of a GiB or
    // evidence that any native map/program has loaded successfully.
    let pool = SemanticResourcePool::reference_limit(4 * 1024 * 1024 * 1024);
    let envelope = BankReservation {
        retained_bytes: 1024 * 1024 * 1024,
        transient_bytes: 512 * 1024 * 1024,
        metadata_bytes: 64 * 1024 * 1024,
        file_descriptors: 1_048_576,
    };
    let preparation = CounterPreparation::new(&bytes, envelope, &pool.reserver());
    assert!(
        preparation.is_ok(),
        "actual valid format2 preparation: {:?}",
        preparation.err()
    );
    // Ordinary bytes and malformed bytes must fail at the same real
    // constructor before the actual constructor's lifecycle boundary.
    for wrong in [crate::EBPF_OBJECT, &b"not an ELF object"[..]] {
        let charged = pool.snapshot().charged_bytes;
        let activated = std::cell::Cell::new(false);
        let preparation = CounterPreparation::new(wrong, envelope, &pool.reserver());
        let result = super::super::activate_after_preparation_with(preparation.map(|_| ()), || {
            activated.set(true);
            Ok(())
        });
        assert!(result.is_err());
        assert!(
            !activated.get(),
            "wrong actual shape must never reach lifecycle attachment"
        );
        assert_eq!(pool.snapshot().charged_bytes, charged);
    }
}

/// Bank geometry is fixed and profile-independent: every release
/// build carries the same format2 bank objects.
#[test]
fn format2_preparation_charges_custody_and_payload_together() {
    assert_eq!(env!("P11SCOPE_COUNTER_OBJECTS_ENABLED"), "1");
    assert_eq!(
        env!("P11SCOPE_COUNTER_OBJECTS_OUTPUTS"),
        "counts-bank-growth-v2,timestamps-bank-growth-v2,latency-bank-growth-v2"
    );
    let bytes = std::fs::read(
        std::path::Path::new(env!("OUT_DIR"))
            .join("counter-bank-growth-v2/p11scope-ebpf-counts-bank-growth-v2"),
    )
    .unwrap();
    let parsed = aya_obj::Object::parse(&bytes).unwrap();
    let cpus = aya::util::nr_cpus().unwrap();
    let payload = parsed
        .maps
        .values()
        .try_fold(0usize, |total, map| {
            total.checked_add(configured_payload(map, cpus)?)
        })
        .unwrap();
    let old_floor = payload
        + size_of::<CounterBanks>()
        + size_of::<CounterKeepalive>()
        + size_of::<Session>()
        + 16 * OWNED_ALLOCATION_PADDING;
    // This actual object needs 8192 provider holders AND 8192 consumed
    // extent leases, alongside every configured map. The old floor already
    // includes CounterKeepalive inline; count only its backing/Arc here.
    let combined_floor = old_floor
        + 8192 * (size_of::<Option<RetainedInventoryTarget>>() + size_of::<ResourceLease>())
        + 2 * size_of::<usize>()
        + 3 * OWNED_ALLOCATION_PADDING;
    let transient = bytes.len().checked_mul(32).unwrap();
    // The Counts object selects the Counts geometry, so preparation holds
    // the same terminal figure production reserves for it.
    let terminal = super::counter_terminal_reserve_bytes(CounterMode::Counts, cpus).unwrap();
    drop(parsed);
    for (one_short, healthy) in [(0, true), (1, false)] {
        let pool = SemanticResourcePool::reference_limit(4 * 1024 * 1024 * 1024);
        let baseline = pool.snapshot().charged_bytes;
        let envelope = BankReservation {
            retained_bytes: combined_floor - 1 - one_short,
            transient_bytes: transient,
            metadata_bytes: 1,
            file_descriptors: 1_048_576,
        };
        assert!(
            envelope.retained_bytes >= old_floor,
            "both twins satisfy the old payload-only minimum"
        );
        let preparation = CounterPreparation::new(&bytes, envelope, &pool.reserver());
        if healthy {
            assert!(
                preparation.is_ok(),
                "exact combined fit: {:?}",
                preparation.as_ref().err()
            );
            assert_eq!(
                pool.snapshot().charged_bytes,
                baseline + combined_floor + transient + terminal
            );
        } else {
            assert!(
                preparation.is_err(),
                "one byte short cannot independently spend one charge on maps and custody"
            );
            assert_eq!(pool.snapshot().charged_bytes, baseline);
        }
        drop(preparation);
        assert_eq!(pool.snapshot().charged_bytes, baseline);
    }
}

#[test]
fn bank_mode_artifacts_select_exactly_three_growth_v2_modes() {
    for (token, object, value_bytes, configuration) in [
        (
            "counts-bank-growth-v2",
            "p11scope-ebpf-counts-bank-growth-v2",
            24u32,
            0x0200_0018_0010_0200u64,
        ),
        (
            "timestamps-bank-growth-v2",
            "p11scope-ebpf-timestamps-bank-growth-v2",
            40u32,
            0x0200_0028_0010_0200u64,
        ),
        (
            "latency-bank-growth-v2",
            "p11scope-ebpf-latency-bank-growth-v2",
            296u32,
            0x0200_0128_0010_0200u64,
        ),
    ] {
        let artifact = bank_mode_artifact(token).unwrap();
        assert_eq!(artifact.token, token);
        assert_eq!(artifact.object, object);
        assert_eq!(artifact.value_bytes, value_bytes);
        assert_eq!(artifact.configuration, configuration);
    }
    for bad in [
        "",
        "counts-bank-proof",
        "counts-bank-growth-v3",
        "Counts-Bank-Growth-v2",
        "counts-bank-growth-v2,timestamps-bank-growth-v2,latency-bank-growth-v2",
    ] {
        assert!(
            matches!(
                bank_mode_artifact(bad),
                Err(BankRefusal::Shape(BankShapeCause::TestArtifactUnknown))
            ),
            "{bad:?}"
        );
    }
}

fn format2_object_maps(inner_value: u32) -> BTreeMap<&'static str, aya_obj::Map> {
    let mut maps = BTreeMap::new();
    for (name, expected) in FORMAT2_MAPS {
        maps.insert(
            name,
            aya_obj::Map::new_from_params(
                expected.map_type as u32,
                expected.key_size,
                expected.value_size,
                expected.max_entries,
                expected.flags,
            ),
        );
    }
    let aya_obj::Map::Legacy(outer) = maps.get_mut("COUNTER_BANKS").unwrap() else {
        unreachable!();
    };
    outer.inner_def = Some(aya_obj::maps::bpf_map_def {
        map_type: 6,
        key_size: 4,
        value_size: inner_value,
        max_entries: 512,
        ..Default::default()
    });
    maps
}

#[test]
fn bank_geometry_selects_exactly_three_modes_and_legacy() {
    // Token twins: exactly the three growth tokens plus legacy.
    for (token, mode, configuration) in [
        (
            "counts-bank-growth-v2",
            CounterMode::Counts,
            COUNTS_GROWTH_V2_CONFIG,
        ),
        (
            "timestamps-bank-growth-v2",
            CounterMode::Timestamps,
            TIMESTAMPS_GROWTH_V2_CONFIG,
        ),
        (
            "latency-bank-growth-v2",
            CounterMode::Latency,
            LATENCY_GROWTH_V2_CONFIG,
        ),
    ] {
        let geometry = BankGeometry::selected(token).unwrap();
        assert_eq!(geometry.mode(), mode);
        assert_eq!(geometry.configuration, configuration);
        assert_eq!((geometry.banks, geometry.cells), (16, 512));
        assert_eq!(geometry.limit(), 8192);
        // The configuration word carries the per-cell value size.
        assert_eq!((configuration >> 32) & 0xffff, mode.stats_bytes());
        assert_eq!(BankGeometry::checked(mode, 16, 512).unwrap(), geometry);
    }
    let legacy = BankGeometry::selected("counts-bank-proof").unwrap();
    assert!(legacy.is_legacy());
    assert_eq!(legacy.mode(), CounterMode::Counts);
    assert_eq!(legacy.configuration, BANK_CONFIG);
    for bad in [
        "",
        "counts-bank-growth-v3",
        "Counts-Bank-Growth-v2",
        "timestamps-bank-growth-v3",
        "counts-bank-growth-v2,timestamps-bank-growth-v2,latency-bank-growth-v2",
        "latency-bank-growth-v2,timestamps-bank-growth-v2",
    ] {
        assert!(
            matches!(
                BankGeometry::selected(bad),
                Err(BankRefusal::Shape(BankShapeCause::UnknownProfile))
            ),
            "{bad:?}"
        );
    }
    for mode in [
        CounterMode::Counts,
        CounterMode::Timestamps,
        CounterMode::Latency,
    ] {
        for (banks, cells) in [(0, 512), (16, 0), (2, 1), (17, 512), (16, 513)] {
            assert!(
                BankGeometry::checked(mode, banks, cells).is_err(),
                "{mode:?} {banks}x{cells}"
            );
        }
    }
    // Value-size twins: the inner bank template must match the mode, and
    // the legacy aggregate template stays 24 bytes in every bank object.
    for mode in [
        CounterMode::Counts,
        CounterMode::Timestamps,
        CounterMode::Latency,
    ] {
        let geometry = BankGeometry::checked(mode, 16, 512).unwrap();
        let value = mode.stats_bytes() as u32;
        let maps = format2_object_maps(value);
        assert_eq!(
            validate_object_maps(geometry, |name| maps.get(name)),
            Ok(())
        );
        for wrong in [24u32, 40, 296] {
            if wrong == value {
                continue;
            }
            let maps = format2_object_maps(wrong);
            assert_eq!(
                validate_object_maps(geometry, |name| maps.get(name)),
                Err(BankRefusal::Shape(BankShapeCause::InnerTemplateShape)),
                "{mode:?} must refuse a {wrong}-byte inner template"
            );
        }
        let mut maps = format2_object_maps(value);
        let aya_obj::Map::Legacy(outer) = maps.get_mut("COUNTER_BANKS").unwrap() else {
            unreachable!();
        };
        outer.inner_def = None;
        assert_eq!(
            validate_object_maps(geometry, |name| maps.get(name)),
            Err(BankRefusal::Shape(BankShapeCause::InnerTemplateMissing)),
            "{mode:?} must refuse a missing inner template"
        );
    }
    let mut maps = format2_object_maps(40);
    let aya_obj::Map::Legacy(stats) = maps.get_mut("STATS").unwrap() else {
        unreachable!();
    };
    stats.def.value_size = 40;
    assert_eq!(
        validate_object_maps(
            BankGeometry::checked(CounterMode::Timestamps, 16, 512).unwrap(),
            |name| maps.get(name)
        ),
        Err(BankRefusal::Shape(BankShapeCause::StatsShape)),
        "a timestamps-shaped aggregate map cannot relabel the bank template"
    );
}
