
#[test]
fn staging_precharges_before_native_mutation_and_links_return_first() {
    let pool = SemanticResourcePool::reference_limit(4 * 1024 * 1024);
    let mut directory = BankDirectory::default();
    let mut native = Native::default();
    assert!(matches!(
        directory.stage_with(&mut native, &mut plan(2), reservation(), &pool.reserver()),
        BankPublication::Published {
            extent: BankExtent { first: 0, end: 2 },
            ..
        }
    ));
    let return_at = native
        .trace
        .iter()
        .position(|step| *step == "return")
        .unwrap();
    let entry_at = native
        .trace
        .iter()
        .position(|step| *step == "entry")
        .unwrap();
    let commit_at = native
        .trace
        .iter()
        .position(|step| *step == "commit")
        .unwrap();
    assert!(return_at < entry_at && entry_at < commit_at);
    assert!(pool.snapshot().charged_bytes > SEMANTIC_TRANSITION_SCRATCH);

    // The actual Session gate must remain closed outside the transaction,
    // and a refused overlapping admission must not clear the first guard.
    let banks = CounterBanks {
        geometry: BankGeometry::legacy(),
        directory: Arc::new(Mutex::new(BankDirectory::default())),
        keepalive: CounterKeepalive::precharge(&pool.reserver(), 4096).unwrap(),
        cpus: 2,
        backend: super::super::AttachBackend::Singles,
        link_staging: Arc::new(AtomicU64::new(0)),
        terminal: None,
        detail_child_ring_bytes: crate::run::resolve_detail_child_ring_bytes(None),
        last_check: None,
    };
    let targets = plan(2).slots;
    assert!(!banks.permits_link_stage(&targets));
    let stage = banks.begin_link_stage(2).unwrap();
    assert!(banks.permits_link_stage(&targets));
    assert!(!banks.permits_link_stage(&targets[..1]));
    assert!(banks.begin_link_stage(1).is_err());
    assert!(banks.permits_link_stage(&targets));
    drop(stage);
    assert!(!banks.permits_link_stage(&targets));

    let refused = SemanticResourcePool::reference_limit(SEMANTIC_TRANSITION_SCRATCH);
    let mut native = Native::default();
    let mut directory = BankDirectory::default();
    assert_eq!(
        directory.stage_with(
            &mut native,
            &mut plan(1),
            reservation(),
            &refused.reserver()
        ),
        BankPublication::Refused(BankRefusal::Budget)
    );
    assert!(native.trace.is_empty());
    assert_eq!(directory.legacy_published_mask().unwrap(), 0);
    drop(native);
}

#[test]
fn exact_commit_ack_publishes_once_and_preserves_old_routes() {
    let pool = SemanticResourcePool::reference_limit(4 * 1024 * 1024);
    let mut directory = BankDirectory::default();
    let mut native = Native::default();
    let mut history = plan(1);
    let BankPublication::Published {
        transaction: old,
        extent: BankExtent { first: 0, end: 1 },
    } = directory.stage_with(&mut native, &mut history, reservation(), &pool.reserver())
    else {
        panic!("first real transaction did not publish");
    };
    let original = native.metadata[&0];
    history.extend_exact(plan(2)).unwrap();
    native.fail = Some("commit-ack-lost");
    let BankPublication::Published {
        transaction: new,
        extent: BankExtent { first: 1, end: 2 },
    } = directory.stage_with(&mut native, &mut history, reservation(), &pool.reserver())
    else {
        panic!("matching readback must resolve lost syscall acknowledgement");
    };
    assert!(new > old);
    assert_eq!(native.metadata[&0], original);
    assert_eq!(original.transaction, old);
    assert_eq!(native.metadata[&1].transaction, new);
    assert_eq!(native.commits[&old].mask, 1);
    assert_eq!(native.commits[&new].mask, 2);
    assert_eq!(directory.legacy_published_mask().unwrap(), 3);
    assert!(directory.validate_read_plan(&history).is_ok());

    let before = native.trace.len();
    history.slots[0].object = PinnedObjectId(99);
    assert_eq!(
        directory.stage_with(&mut native, &mut history, reservation(), &pool.reserver()),
        BankPublication::Refused(BankRefusal::Topology)
    );
    assert_eq!(
        native.trace.len(),
        before,
        "mismatch precedes native mutation"
    );
    assert_eq!(directory.legacy_published_mask().unwrap(), 3);
}

#[test]
fn absent_commit_rolls_back_only_candidate_owned_keys() {
    let pool = SemanticResourcePool::reference_limit(4 * 1024 * 1024);
    for failure in ["metadata", "entry", "commit-absent"] {
        let mut directory = BankDirectory::default();
        let mut native = Native {
            fail: Some(failure),
            ..Native::default()
        };
        let mut history = plan(2);
        assert!(
            matches!(
                directory.stage_with(&mut native, &mut history, reservation(), &pool.reserver()),
                BankPublication::RolledBack { .. }
            ),
            "{failure}"
        );
        assert!(native.inners.is_empty(), "{failure}");
        assert!(native.metadata.is_empty(), "{failure}");
        assert!(native.commits.is_empty(), "{failure}");
        assert_eq!(directory.legacy_published_mask().unwrap(), 0);
        assert!(
            !native.held.is_empty(),
            "cleanup custody retains the charge"
        );
        let before = native.trace.len();
        assert!(matches!(
            directory.stage_with(&mut native, &mut history, reservation(), &pool.reserver()),
            BankPublication::Refused(BankRefusal::Allocated)
        ));
        assert_eq!(
            native.trace.len(),
            before,
            "allocated positions are never revived"
        );
    }
    let mut directory = BankDirectory::default();
    let mut native = Native {
        foreign_inner: Some(0),
        ..Native::default()
    };
    assert!(matches!(
        directory.stage_with(&mut native, &mut plan(1), reservation(), &pool.reserver()),
        BankPublication::Quarantined { .. }
    ));
    assert_eq!(native.inners.get(&0), Some(&99));
    assert!(!native.trace.contains(&"remove-inner"));
    assert!(!native.trace.contains(&"commit"));
    assert_eq!(
        directory.validate_read_plan(&plan(1)),
        Err(BankRefusal::Quarantined)
    );
}

#[test]
fn ambiguous_ack_retains_custody_and_refuses_reads() {
    let pool = SemanticResourcePool::reference_limit(4 * 1024 * 1024);
    for acknowledgement in [
        CommitAck::Unreadable,
        CommitAck::Present(BankCommit {
            mask: 2,
            configuration: BANK_CONFIG,
        }),
        CommitAck::Present(BankCommit {
            mask: 1,
            configuration: BANK_CONFIG ^ 1,
        }),
    ] {
        let mut directory = BankDirectory::default();
        let mut native = Native {
            acknowledgements: vec![acknowledgement],
            ..Native::default()
        };
        let mut history = plan(1);
        assert!(matches!(
            directory.stage_with(&mut native, &mut history, reservation(), &pool.reserver()),
            BankPublication::Quarantined { .. }
        ));
        assert_eq!(native.inners.len(), 1);
        assert_eq!(native.metadata.len(), 1);
        assert!(!native.held.is_empty());
        assert!(!native.trace.contains(&"remove-inner"));
        assert_eq!(
            directory.validate_read_plan(&history),
            Err(BankRefusal::Quarantined)
        );
        history.extend_exact(plan(2)).unwrap();
        let before = native.trace.len();
        assert_eq!(
            directory.stage_with(&mut native, &mut history, reservation(), &pool.reserver()),
            BankPublication::Refused(BankRefusal::Quarantined)
        );
        assert_eq!(native.trace.len(), before);
    }
    let mut directory = BankDirectory::default();
    let mut native = Native {
        fail: Some("commit-absent"),
        failed_delete: true,
        ..Native::default()
    };
    assert!(matches!(
        directory.stage_with(&mut native, &mut plan(1), reservation(), &pool.reserver()),
        BankPublication::Quarantined { .. }
    ));
    assert!(!native.inners.is_empty());
    assert!(!native.held.is_empty());
    assert_eq!(
        directory.validate_read_plan(&plan(1)),
        Err(BankRefusal::Quarantined)
    );
    let mut directory = BankDirectory::default();
    let mut native = Native {
        fail: Some("commit-absent"),
        failed_retire: true,
        ..Native::default()
    };
    assert!(matches!(
        directory.stage_with(&mut native, &mut plan(1), reservation(), &pool.reserver()),
        BankPublication::Quarantined { .. }
    ));
    assert!(
        !native.held.is_empty(),
        "uncertain real link close retains all charges"
    );
    assert_eq!(
        directory.validate_read_plan(&plan(1)),
        Err(BankRefusal::Quarantined)
    );
}

#[test]
fn native_limits_and_transaction_exhaustion_refuse_before_mutation() {
    let pool = SemanticResourcePool::reference_limit(4 * 1024 * 1024);
    let mut native = Native::default();
    let mut directory = BankDirectory::default();
    assert_eq!(
        directory.stage_with(&mut native, &mut plan(3), reservation(), &pool.reserver()),
        BankPublication::Refused(BankRefusal::Shape(BankShapeCause::PlanBudgetMismatch)),
    );
    let mut aliases = plan(2);
    aliases.slots[1].object = aliases.slots[0].object;
    assert_eq!(
        directory.stage_with(&mut native, &mut aliases, reservation(), &pool.reserver()),
        BankPublication::Refused(BankRefusal::Topology),
    );
    assert!(native.trace.is_empty());
    let mut history = plan(1);
    directory.next_transaction = std::num::NonZeroU64::new(u64::MAX);
    assert!(matches!(
        directory.stage_with(&mut native, &mut history, reservation(), &pool.reserver()),
        BankPublication::Published {
            transaction: u64::MAX,
            ..
        }
    ));
    history.extend_exact(plan(2)).unwrap();
    let before = native.trace.len();
    assert_eq!(
        directory.stage_with(&mut native, &mut history, reservation(), &pool.reserver()),
        BankPublication::Refused(BankRefusal::Exhausted),
    );
    assert_eq!(native.trace.len(), before);
    history.deactivate(1);
    history.withdraw_unlinked_additions(1);
    assert_eq!(history.counter_consumed_end(), 1);
    assert_eq!(history.slots.len(), 1);
    assert!(directory.validate_read_plan(&history).is_ok());
    assert_eq!(directory.legacy_published_mask().unwrap(), 1);
}

#[test]
fn retained_provider_prefix_binds_independent_stores_before_staging_or_reading() {
    use crate::discovery::identity::test_fixture::real_scan_pin;
    let dir = tempfile::tempdir().unwrap();
    let old_path = dir.path().join("old-provider.so");
    let foreign_path = dir.path().join("foreign-provider.so");
    std::fs::write(&old_path, b"identical owned provider bytes").unwrap();
    std::fs::write(&foreign_path, b"identical owned provider bytes").unwrap();
    let old = real_scan_pin(&old_path, None, 1, "same-content-digest");
    let same = real_scan_pin(&old_path, None, 2, "same-content-digest");
    let foreign = real_scan_pin(&foreign_path, None, 3, "same-content-digest");
    let id = old.pinned().next().unwrap().id;
    assert_eq!(same.pinned().next().unwrap().id, id);
    assert_eq!(foreign.pinned().next().unwrap().id, id);
    let mut selected_slot = slot(0, 1);
    selected_slot.object = id;
    let policy =
        crate::plan::AdmissionPolicy::counters(crate::capacity::CounterBudget::new(8192).unwrap());
    let mut selected = AttachPlan::from_slots_with_policy(vec![selected_slot], policy).unwrap();
    let retained = [Some(old.retain_inventory_target(id).unwrap()), None];
    for pins in [&old, &same] {
        assert_eq!(
            validate_provider_slots(&selected.slots, pins, 1, |index| {
                retained[index as usize].as_ref()
            }),
            Ok(()),
            "a fresh pin store of the same opened provider is valid"
        );
    }
    assert_eq!(
        validate_provider_slots(&selected.slots, &foreign, 1, |index| {
            retained[index as usize].as_ref()
        }),
        Err(BankRefusal::Ownership),
        "same local ID, offset and content do not identify the held file"
    );
    assert_eq!(
        validate_provider_slots(&selected.slots, &same, 1, |_| None),
        Err(BankRefusal::Ownership),
        "read labeling requires the actual retained prefix proof"
    );

    let pool = SemanticResourcePool::reference_limit(4 * 1024 * 1024);
    let mut directory = BankDirectory::default();
    let mut native = Native {
        provider_guard: Some((old, retained)),
        ..Native::default()
    };
    assert!(matches!(
        directory.stage_with(&mut native, &mut selected, reservation(), &pool.reserver()),
        BankPublication::Published {
            transaction: 1,
            extent: BankExtent { first: 0, end: 1 }
        }
    ));
    // A separately built store now assigns zero to a foreign provider and
    // one to the original provider. Numeric prefix checks alone accept it.
    let mut switched = foreign;
    assert!(switched.absorb(same).is_empty());
    assert_eq!(switched.pinned().count(), 2);
    let mut appended_slot = slot(1, 2);
    appended_slot.object = switched
        .pinned()
        .map(|pin| pin.id)
        .find(|&id| id != selected.slots[0].object)
        .unwrap();
    let appended =
        AttachPlan::from_slots_with_policy(vec![selected.slots[0].clone(), appended_slot], policy)
            .unwrap();
    selected.extend_exact(appended).unwrap();
    let bindings = native.provider_guard.as_mut().unwrap();
    bindings.0 = switched;
    let charged = pool.snapshot().charged_bytes;
    let before = native.trace.len();
    assert_eq!(
        directory.stage_with(&mut native, &mut selected, reservation(), &pool.reserver()),
        BankPublication::Refused(BankRefusal::Ownership)
    );
    assert_eq!(directory.legacy_published_mask().unwrap(), 1);
    assert_eq!(directory.allocated_high_water(), 1);
    assert_eq!(directory.next_transaction.unwrap().get(), 2);
    assert_eq!(native.metadata.len(), 1);
    assert_eq!(native.commits.len(), 1);
    assert_eq!(native.held.len(), 1);
    assert_eq!(pool.snapshot().charged_bytes, charged);
    assert!(!native.trace[before..].iter().any(|step| {
        matches!(
            *step,
            "allocate" | "inner" | "metadata" | "return" | "entry" | "commit"
        )
    }));
    let mut restored = real_scan_pin(&old_path, None, 4, "same-content-digest");
    assert!(
        restored
            .absorb(real_scan_pin(&foreign_path, None, 5, "same-content-digest"))
            .is_empty()
    );
    native.provider_guard.as_mut().unwrap().0 = restored;
    assert!(matches!(
        directory.stage_with(&mut native, &mut selected, reservation(), &pool.reserver()),
        BankPublication::Published {
            transaction: 2,
            extent: BankExtent { first: 1, end: 2 }
        }
    ));
    assert_eq!(native.metadata[&0].transaction, 1);
    assert_eq!(native.commits[&1].mask, 1);
}

#[test]
fn physical_endpoint_duplicates_refuse_even_with_distinct_local_ids() {
    use crate::discovery::identity::test_fixture::real_scan_pin;
    use scopekit_procfs::maps::{Device, ObjectKey};
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("provider.so");
    std::fs::write(&path, b"one owned kernel file through two mapping keys").unwrap();
    let mut pins = real_scan_pin(&path, None, 1, "provider-digest");
    let old = pins.pinned().next().unwrap().id;
    let retained = pins.retain_inventory_target(old).unwrap();
    let alias = real_scan_pin(
        &path,
        Some(ObjectKey {
            device: Device {
                major: 0,
                minor: 4021,
            },
            inode: 987654,
        }),
        2,
        "provider-digest",
    );
    assert!(pins.absorb(alias).is_empty());
    let ids: Vec<_> = pins.pinned().map(|pin| pin.id).collect();
    assert_eq!(ids.len(), 2);
    assert_ne!(ids[0], ids[1]);
    assert!(retained.same_object_as(&pins, ids[1]));
    let mut duplicate_slots = vec![slot(0, 1), slot(1, 2)];
    duplicate_slots[0].object = ids[0];
    duplicate_slots[1].object = ids[1];
    let duplicate = AttachPlan::from_slots_with_policy(
        duplicate_slots,
        crate::plan::AdmissionPolicy::counters(crate::capacity::CounterBudget::new(8192).unwrap()),
    )
    .unwrap();
    let pool = SemanticResourcePool::reference_limit(4 * 1024 * 1024);
    let mut native = Native {
        provider_guard: Some((pins, [Some(retained), None])),
        ..Native::default()
    };
    let mut directory = BankDirectory::default();
    let mut first = AttachPlan::from_slots_with_policy(
        duplicate.slots[..1].to_vec(),
        duplicate.admission_policy(),
    )
    .unwrap();
    assert!(matches!(
        directory.stage_with(&mut native, &mut first, reservation(), &pool.reserver()),
        BankPublication::Published {
            extent: BankExtent { first: 0, end: 1 },
            ..
        }
    ));
    first.extend_exact(duplicate).unwrap();
    let before = native.trace.len();
    assert_eq!(
        directory.stage_with(&mut native, &mut first, reservation(), &pool.reserver()),
        BankPublication::Refused(BankRefusal::Ownership)
    );
    assert_eq!(directory.legacy_published_mask().unwrap(), 1);
    assert_eq!(directory.allocated_high_water(), 1);
    assert_eq!(native.commits.len(), 1);
    assert!(!native.trace[before..].contains(&"allocate"));
    let (pins, retained) = native.provider_guard.as_ref().unwrap();
    first.slots[1].file_offset += 8;
    assert_eq!(
        validate_provider_slots(&first.slots, pins, 1, |index| {
            retained[index as usize].as_ref()
        }),
        Ok(()),
        "different offsets in the same provider remain different endpoints"
    );
}

fn reader_metadata(name: &str) -> Result<super::super::ExactMapMetadata, BankRefusal> {
    let (kind, key, value, entries, flags) = match name {
        "COUNTER_BANKS" => (MapType::HashOfMaps, 4, 4, 2, 128),
        "COUNTER_BANK_META" => (MapType::Hash, 4, 24, 2, 128),
        "COUNTER_BANK_COMMIT" => (MapType::Hash, 8, 16, 2, 128),
        "COUNTER_BANK_FAULT" => (MapType::PerCpuArray, 4, 8, 1, 0),
        "COUNTER_HEALTH" => (MapType::PerCpuArray, 4, 8, 2, 0),
        "STATS" => (MapType::PerCpuArray, 4, 24, 512, 0),
        "RV_COUNTS" => (MapType::PerCpuHash, 16, 8, 4096, 0),
        "START" => (MapType::Hash, 16, 288, 16384, 0),
        _ => {
            return Err(BankRefusal::Shape(
                BankShapeCause::TestReaderMetadataUnknown,
            ));
        }
    };
    Ok(super::super::map_metadata(kind, key, value, entries, flags))
}

/// Detail-window children keep the pre-v0.7.0 4 MiB ring unless the
/// session names `--ring-bytes`; the banks carry the one resolver's
/// value, and the loader sets it from the session's `ring_bytes`.
#[test]
fn detail_child_ring_follows_the_one_resolver() {
    let pool = SemanticResourcePool::reference_limit(64 * 1024 * 1024);
    assert_eq!(
        reader_banks(&pool).detail_child_ring_bytes(),
        crate::run::DETAIL_CHILD_RING_BYTES
    );
    assert_eq!(crate::run::DETAIL_CHILD_RING_BYTES, 4 * 1024 * 1024);
    assert_eq!(
        reader_banks(&pool)
            .with_detail_child_ring_bytes(None)
            .detail_child_ring_bytes(),
        4 * 1024 * 1024
    );
    assert_eq!(
        reader_banks(&pool)
            .with_detail_child_ring_bytes(Some(1 << 26))
            .detail_child_ring_bytes(),
        1 << 26
    );
    let attach = crate::test_support::split_sources::read("src/attach.rs");
    assert_eq!(
        attach
            .matches(concat!(".with_detail_child_", "ring_bytes(ring_bytes)"))
            .count(),
        1,
        "the loader sizes detail children from the session's --ring-bytes"
    );
}

fn reader_banks(pool: &SemanticResourcePool) -> CounterBanks {
    CounterBanks {
        geometry: BankGeometry::legacy(),
        directory: Arc::new(Mutex::new(BankDirectory::default())),
        keepalive: CounterKeepalive::precharge(&pool.reserver(), 4096).unwrap(),
        cpus: 2,
        backend: super::super::AttachBackend::Singles,
        link_staging: Arc::new(AtomicU64::new(0)),
        terminal: None,
        detail_child_ring_bytes: crate::run::resolve_detail_child_ring_bytes(None),
        last_check: None,
    }
}

pub(in crate::attach) fn growth_provider_fixture()
-> (tempfile::TempDir, PinnedObjects, Slot, Slot, String) {
    use crate::discovery::identity::test_fixture::real_scan_pin;
    use sha2::Digest;
    let dir = tempfile::tempdir().unwrap();
    let first_path = dir.path().join("first-provider.so");
    let second_path = dir.path().join("second-provider.so");
    let bytes = b"same owned provider bytes, distinct opened kernel files";
    std::fs::write(&first_path, bytes).unwrap();
    std::fs::write(&second_path, bytes).unwrap();
    let digest = scopekit_heldfile::hex(&sha2::Sha256::digest(bytes));
    let mut pins = real_scan_pin(&first_path, None, 1, &digest);
    let first_id = pins.pinned().next().unwrap().id;
    assert!(
        pins.absorb(real_scan_pin(&second_path, None, 2, &digest))
            .is_empty()
    );
    let second_id = pins
        .pinned()
        .map(|pin| pin.id)
        .find(|&id| id != first_id)
        .unwrap();
    let mut first = slot(0, 1);
    first.object = first_id;
    first.object_path = first_path.to_str().unwrap().into();
    let mut second = slot(1, 2);
    second.object = second_id;
    second.object_path = second_path.to_str().unwrap().into();
    (dir, pins, first, second, digest)
}

struct GrowthOwnedHistory {
    dir: tempfile::TempDir,
    history: AttachPlan,
    banks: CounterBanks,
    pool: SemanticResourcePool,
    digest: String,
}

fn growth_owned_history(last_slot: bool) -> GrowthOwnedHistory {
    growth_owned_history_for(CounterMode::Counts, last_slot)
}

fn growth_owned_history_for(mode: CounterMode, last_slot: bool) -> GrowthOwnedHistory {
    growth_owned_history_with_backend(mode, last_slot, super::super::AttachBackend::Singles)
}

fn growth_owned_history_with_backend(
    mode: CounterMode,
    last_slot: bool,
    backend: super::super::AttachBackend,
) -> GrowthOwnedHistory {
    let (dir, pins, first, second, digest) = growth_provider_fixture();
    let pool = SemanticResourcePool::reference_limit(256 * 1024 * 1024);
    let geometry = BankGeometry::checked(mode, 16, 512).unwrap();
    let keepalive =
        CounterKeepalive::precharge_with_geometry(&pool.reserver(), 16 * 1024 * 1024, geometry)
            .unwrap();
    let policy =
        crate::plan::AdmissionPolicy::counters(crate::capacity::CounterBudget::new(8192).unwrap());
    let mut history = AttachPlan::from_slots_with_policy(vec![first.clone()], policy).unwrap();
    let mut directory = BankDirectory::growth_v2_for(mode);
    let mut io = GrowthIo::new(&pool);
    io.target_store = Some(&pins);
    io.provider_owner = Some(&keepalive.custody);
    let envelope = BankReservation {
        retained_bytes: 32 * 1024 * 1024,
        transient_bytes: 64 * 1024 * 1024,
        metadata_bytes: 8 * 1024 * 1024,
        file_descriptors: 131_072,
    };
    assert!(matches!(
        directory.stage_with(&mut io, &mut history, envelope, &pool.reserver()),
        BankPublication::Published { transaction: 1, .. }
    ));
    let mut candidate = vec![first.clone()];
    for index in 1..if last_slot { 8191 } else { 2 } {
        let mut addition = second.clone();
        addition.index = index;
        addition.file_offset = 0x80 + 16 * u64::from(index - 1);
        candidate.push(addition);
    }
    history
        .extend_exact(AttachPlan::from_slots_with_policy(candidate, policy).unwrap())
        .unwrap();
    io.next_stage();
    if last_slot {
        // Burn a real Directory extent before the first new map can be
        // created. This is a host model, not 8192 native attachments.
        io.failure = Some("allocate");
    } else {
        io.commit_absent = true;
    }
    assert!(matches!(
        directory.stage_with(&mut io, &mut history, envelope, &pool.reserver()),
        BankPublication::RolledBack { transaction: 2, .. }
    ));
    io.next_stage();
    io.failure = None;
    io.commit_absent = false;
    history
        .extend_exact(AttachPlan::from_slots_with_policy(vec![first, second], policy).unwrap())
        .unwrap();
    assert!(matches!(
        directory.stage_with(&mut io, &mut history, envelope, &pool.reserver()),
        BankPublication::Published { transaction: 3, .. }
    ));
    history.deactivate(0);
    let last = if last_slot { 8191 } else { 2 };
    assert_eq!(directory.published_indices().collect::<Vec<_>>(), [0, last]);
    assert_eq!(history.counter_consumed_end(), last + 1);
    drop(io);
    GrowthOwnedHistory {
        dir,
        history,
        banks: CounterBanks {
            geometry,
            directory: Arc::new(Mutex::new(directory)),
            keepalive,
            cpus: 2,
            backend,
            link_staging: Arc::new(AtomicU64::new(0)),
            terminal: None,
            detail_child_ring_bytes: crate::run::resolve_detail_child_ring_bytes(None),
            last_check: None,
        },
        pool,
        digest,
    }
}

/// Actual Directory publication/rollback and real retained files supply
/// the charged selection. Only map/link I/O above it is replaced.
pub(crate) fn growth_snapshot_fixture(
    last_slot: bool,
) -> (
    tempfile::TempDir,
    AttachPlan,
    super::CounterPublishedSnapshot,
    SemanticResourcePool,
) {
    growth_snapshot_fixture_for(CounterMode::Counts, last_slot)
}

/// The same charged selection for a timing preparation. The publication
/// shape is mode-independent; only the geometry word differs.
pub(crate) fn growth_snapshot_fixture_for(
    mode: CounterMode,
    last_slot: bool,
) -> (
    tempfile::TempDir,
    AttachPlan,
    super::CounterPublishedSnapshot,
    SemanticResourcePool,
) {
    let owned = growth_owned_history_for(mode, last_slot);
    let snapshot = owned
        .banks
        .published_snapshot(
            &owned.history,
            &PinnedObjects::empty(),
            &owned.pool.reserver(),
        )
        .unwrap();
    (owned.dir, owned.history, snapshot, owned.pool)
}

#[test]
fn format2_fd_headroom_preflight_preserves_existing_publication() {
    for (label, required, snapshot, refusal) in [
        (
            "finite exact fit",
            24,
            Ok(FdSnapshot {
                soft_limit: FdLimit::Finite(124),
                observed_open: 100,
            }),
            None,
        ),
        (
            "finite one short",
            24,
            Ok(FdSnapshot {
                soft_limit: FdLimit::Finite(123),
                observed_open: 100,
            }),
            Some(BankRefusal::BudgetExhausted {
                resource: "file descriptors",
                needed: 124,
                available: 123,
            }),
        ),
        (
            "unreadable",
            24,
            Err(BankRefusal::Native),
            Some(BankRefusal::Native),
        ),
        (
            "finite overflow",
            24,
            Ok(FdSnapshot {
                soft_limit: FdLimit::Finite(u64::MAX),
                observed_open: u64::MAX - 23,
            }),
            Some(BankRefusal::Budget),
        ),
        (
            "unlimited healthy",
            24,
            Ok(FdSnapshot {
                soft_limit: FdLimit::Unlimited,
                observed_open: 100,
            }),
            None,
        ),
        (
            "unlimited overflow",
            24,
            Ok(FdSnapshot {
                soft_limit: FdLimit::Unlimited,
                observed_open: u64::MAX - 23,
            }),
            Some(BankRefusal::Budget),
        ),
        (
            "zero request",
            0,
            Ok(FdSnapshot {
                soft_limit: FdLimit::Unlimited,
                observed_open: 100,
            }),
            Some(BankRefusal::Budget),
        ),
    ] {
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
        let old = io.routes[&0];
        history.extend_exact(plan(2)).unwrap();
        let slots = history.slots.clone();
        let charged = pool.snapshot().charged_bytes;
        io.next_stage();
        // An explicit 24-FD request isolates OS arithmetic from the caller's
        // 128-FD allowance. The actual fresh-extent calculation is covered
        // separately below; only OS headroom differs across these twins.
        io.fd_preflight = Some((required, snapshot));
        let result = directory.stage_with(
            &mut io,
            &mut history,
            growth_reservation(),
            &pool.reserver(),
        );
        assert_eq!(
            io.trace.iter().filter(|&&step| step == "fd-query").count(),
            usize::from(required != 0),
            "{label}"
        );
        if let Some(reason) = refusal {
            assert_eq!(result, BankPublication::Refused(reason), "{label}");
            assert_eq!(history.counter_consumed_end(), 1);
            assert_eq!(history.slots, slots);
            assert!(history.is_active(0) && history.is_active(1));
            assert_eq!(directory.allocated_high_water(), 1);
            assert_eq!(directory.next_transaction, NonZeroU64::new(2));
            assert_eq!(directory.published_indices().collect::<Vec<_>>(), [0]);
            assert!(!directory.quarantined);
            assert!(
                io.trace
                    .iter()
                    .all(|step| matches!(*step, "validate" | "fd-query"))
            );
            assert_eq!(io.maps, BTreeMap::from([(0, 101)]));
            assert_eq!(io.outer, BTreeMap::from([(0, 101)]));
            assert_eq!(io.routes, BTreeMap::from([(0, old)]));
            assert_eq!(io.providers, BTreeSet::from([0]));
            assert_eq!(io.entries, BTreeSet::from([0]));
            assert_eq!(io.returns, BTreeSet::from([0]));
            assert_eq!(io.commits.len(), 1);
            assert_eq!(io.attempted, BTreeSet::from([1]));
            assert_eq!(io.held.len(), 1);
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
            assert_eq!(io.routes[&0], old);
            assert_eq!(io.held.len(), 2);
            assert_eq!(pool.snapshot().charged_bytes, charged + 1_114_112);
            let query = io
                .trace
                .iter()
                .position(|&step| step == "fd-query")
                .unwrap();
            let observe = io.trace.iter().position(|&step| step == "observe").unwrap();
            assert!(query < observe);
        }
    }
}
