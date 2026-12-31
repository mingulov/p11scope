
/// A promotion Finish drains to Q without entering the Engine
/// (OD-11): three exit records and one birth before Q are counted
/// and dropped, the engine's collected-finish entry is never
/// called, and the Finish still publishes. The twin without the
/// flag enters the engine. Engine facts have no test reader, so
/// the zero-call count (the only engine entry on this path) plus
/// the twin control carry the untouched-engine claim.
#[test]
fn joint_machine_promotion_finish_never_enters_engine() {
    use crate::discovery::engine::inventory_coordinator::JointCommitProgress;
    for promotion in [true, false] {
        let child = OwnedStoppedChild::new();
        let exited_pid = child.id();
        drop(child);
        let mut fixture = MachineScene::new(1);
        fixture.prime(1);
        fixture.enable_finish_fixture(vec![
            finish_discovery_bytes(exited_pid, 100),
            finish_discovery_bytes(exited_pid, 101),
            finish_discovery_bytes(exited_pid, 102),
            finish_exec_bytes(exited_pid, 103),
        ]);
        if promotion {
            fixture
                .scene
                .real
                .scene
                .coordinator
                .set_promotion_finish(true);
        }
        fixture.begin_finish().unwrap();
        let mut published = 0;
        for _ in 0..512 {
            match fixture.poll_finish(64) {
                Ok(JointCommitProgress::Published(_)) => {
                    published += 1;
                    break;
                }
                Ok(JointCommitProgress::Pending) => {}
                Err(reason) => {
                    assert!(!promotion, "promotion must publish, not refuse: {reason:?}");
                }
            }
        }
        let coordinator = &fixture.scene.real.scene.coordinator;
        if promotion {
            assert_eq!(published, 1, "promotion publishes");
            assert_eq!(
                coordinator.engine_collected_finish_calls(),
                0,
                "promotion never enters the engine"
            );
            assert_eq!(
                coordinator.promotion_records_discarded(),
                4,
                "3 exits + 1 birth counted and dropped"
            );
        } else {
            assert!(
                coordinator.engine_collected_finish_calls() > 0,
                "the twin without the flag enters the engine"
            );
        }
    }
}

/// Promotion ignores shared engine backlog (N2): seeded engine
/// work stays outstanding and untouched while the promotion
/// publishes past it.
#[test]
fn joint_machine_promotion_finish_ignores_shared_engine_backlog() {
    use crate::discovery::engine::inventory_coordinator::JointCommitProgress;
    let mut fixture = MachineScene::new(1);
    fixture.prime(1);
    fixture.enable_finish_fixture(Vec::new());
    fixture
        .scene
        .real
        .scene
        .coordinator
        .seed_collected_finish_work_for_test(crate::process::ProcessViewId::for_test(4243));
    let (held_before, outstanding_before) = fixture
        .scene
        .real
        .scene
        .coordinator
        .reference_collected_finish_discovery_backlog(0);
    assert!(
        outstanding_before,
        "the seeded work is outstanding before the finish"
    );
    fixture
        .scene
        .real
        .scene
        .coordinator
        .set_promotion_finish(true);
    fixture.begin_finish().unwrap();
    let mut published = 0;
    for _ in 0..512 {
        match fixture
            .poll_finish(64)
            .expect("promotion polls must succeed")
        {
            JointCommitProgress::Published(_) => {
                published += 1;
                break;
            }
            JointCommitProgress::Pending => {}
        }
    }
    assert_eq!(published, 1, "promotion publishes past the backlog");
    let coordinator = &fixture.scene.real.scene.coordinator;
    assert_eq!(
        coordinator.engine_collected_finish_calls(),
        0,
        "promotion never enters the engine"
    );
    let (held_after, outstanding_after) =
        coordinator.reference_collected_finish_discovery_backlog(0);
    assert!(
        outstanding_after,
        "the seeded work is still outstanding: ignored and untouched"
    );
    assert_eq!(
        held_after, held_before,
        "the seeded intent and pending exit are unchanged afterwards"
    );
    assert!(
        !fixture.machine.finish_disposition_required(),
        "finish_disposition_required() stays false past the backlog"
    );
    assert_eq!(
        coordinator.promotion_records_discarded(),
        0,
        "the empty discovery drains nothing"
    );
}
/// The Binding reservation arithmetic pins: exact element sizes the pool
/// charges multiply, the pool limit, and the pinned-toolchain `collect`
/// growth law the per-receipt instance charge relies on. Any layout or
/// toolchain drift must re-audit the reservation, never silently squeeze it.
#[test]
fn joint_machine_receipt_model_sizes_and_collect_growth() {
    use std::mem::size_of;
    assert_eq!(size_of::<crate::discovery::instances::InstanceId>(), 8);
    // 488 + 32: the retained target carries the entry's probed maps key
    // (pre-6.8 overlay split rendering). +40 (packet 6.13): the entry
    // carries the per-object change-bracket cells (`last_ok_ns`/
    // `detected_ns`, +32) and the pre-arm raw-source marker (+8;
    // `changed` packs into the bool tail). +8 (F12 fs-identity): the
    // entry carries the held fd's own `st_dev` (`fd_dev`) so snapshot
    // twins on one mount separate. +8 (handle table): the entry's
    // filed handle carries its table row id (`TableHandle`).
    // +16 (function starts): the entry carries the proven function-entry
    // offsets (`Entry.function_starts`, an `Arc<[u64]>` fat pointer), the
    // strict bind's target-safety witness for uncorroborated entries.
    // +56: the program file that the scan read with this image.
    // +8: the shared list of names of a file that has several.
    // +56: the opened file that hooks are set through, with its proof.
    // +8: the proof that all copies of an opened file share.
    // +8: the kernel's key of the opened file, which all its copies share.
    // +8: what the owners of one hooked file tell each other.
    // +8: the names of that file, which hear when its hooks have to leave.
    // +8: the same in the opened file that hooks are set through, which looks up
    // its file below an overlay there.
    // +16 (R82 file birth): the identity carries the file's birth, so a
    // remembered answer tells a successor under reused numbers apart.
    // Re-audited: the worst-case 1,024-partition transaction below
    // still binds within the 160 MiB pool at this size, so the
    // reservation holds.
    assert_eq!(
        size_of::<crate::semantic_capture::CurrentPartitionReceipt>(),
        752
    );
    assert_eq!(size_of::<crate::semantic_capture::TickOutcome>(), 784);
    assert_eq!(size_of::<crate::inventory_semantics::LaneNegative>(), 16);
    // 128 + 40 (B17 W2 ruled disclosure quadrant: one drained
    // disclosures Vec, 24 B, plus the two capture-monotonic router
    // count snapshots, 2 x 8 B). Same justified shape as the
    // previous +40 (awaiting/shed floors + exhaustion over the 88 B
    // base). +8 (take-drain shed: one carried u32 plus alignment).
    // The terminal drain commits each batch before it takes the next, so
    // one batch is held at a time.
    assert_eq!(size_of::<crate::inventory_semantics::SemanticBatch>(), 176);
    assert_eq!(size_of::<crate::semantic_capture::Endpoint>(), 16);
    assert_eq!(
        size_of::<crate::semantics_edge::resources::ResourceLease>(),
        16
    );
    assert_eq!(
        crate::semantics_edge::resources::OWNED_ALLOCATION_PADDING,
        32
    );
    assert_eq!(
        crate::semantics_edge::resources::SEMANTIC_RESOURCE_LIMIT,
        160 * 1024 * 1024
    );
    assert_eq!(crate::discovery::instances::MAX_INSTANCES, 4_096);
    assert_eq!(crate::discovery::instances::MAX_PENDING, 1_024);
    assert_eq!(crate::inventory_semantics::MAX_LANE_NEGATIVES, 64);
    // The exact `collect` shape `InstanceRouter::current_instances` uses to
    // build a receipt's id list: filter_map over partition pairs. Capacity
    // stays within twice the length plus one minimal allocation.
    for len in 0..=4_096usize {
        let partitions: Vec<(u64, Option<u64>)> =
            (0..len as u64).map(|base| (base, Some(base))).collect();
        let ids: Vec<u64> = partitions.iter().filter_map(|(_, id)| *id).collect();
        assert_eq!(ids.len(), len);
        assert!(
            ids.capacity() <= 2 * len + 4,
            "len={len} cap={} exceeds the pinned growth law",
            ids.capacity()
        );
    }
}

/// A full H0 transaction at the widest system-scale spread must bind: 1,024
/// pending call records (the most the collector holds) over 1,024 distinct
/// caller partitions across five callers publish through the real collected
/// machine within the shared 160 MiB semantic pool. Receipts are minted per
/// partition, never per record, so this is the most receipts one Binding
/// pass can accumulate.
#[test]
fn joint_machine_full_transaction_binds_at_system_partition_spread() {
    const PARTITIONS: usize = crate::discovery::instances::MAX_PENDING;
    let children = [
        OwnedStoppedChild::new(),
        OwnedStoppedChild::new(),
        OwnedStoppedChild::new(),
        OwnedStoppedChild::new(),
    ];
    let mut fixture = MachineScene::new(1);
    let pid = std::process::id();
    let mut pids = vec![pid];
    for (offset, child) in children.iter().enumerate() {
        let caller_pid = child.id();
        fixture.scene.real.bind(
            caller_pid,
            ImageIdentity {
                task_cookie: 100 + offset as u64,
                exec_id: 0,
            },
            0,
        );
        pids.push(caller_pid);
    }
    // One transaction holds at most RAW_CAPACITY wire pulls; the scripted
    // ring reports a 4,096-byte window, so at most 511 wire records may be
    // queued at any consumption cut. Feed the ring while the collector is
    // backlogged, exactly as producers refill a live ring during a pass.
    fixture.scene.drain.source_mut().bound = 4_096;
    let mut pushed_calls = 0usize;
    let push_call = |fixture: &mut MachineScene, index: usize| {
        // One fresh caller image per record, round-robin over the callers:
        // distinct (cookie, exec, slot) partitions, the widest spread one
        // transaction can carry.
        let record_pid = pids[index % pids.len()];
        fixture
            .scene
            .real
            .h0
            .0
            .borrow_mut()
            .io
            .targets
            .get_mut(&record_pid)
            .unwrap()
            .1 = ImageIdentity {
            task_cookie: 1_000 + index as u64,
            exec_id: 0,
        };
        fixture
            .scene
            .push(record_pid, 0, "C_CreateObject", index as u64 + 1);
    };
    for index in 0..255 {
        push_call(&mut fixture, index);
        pushed_calls += 1;
    }
    assert_eq!(fixture.scene.drain.source_mut().remaining(), 510);
    let limit = crate::semantics_edge::resources::SEMANTIC_RESOURCE_LIMIT;
    let mut peak_charged = 0usize;
    let mut max_current = 0usize;
    let mut max_entries = 0usize;
    let mut all_receipts_named = true;
    let mut services = 0usize;
    let mut pulls = 0usize;
    let mut published = false;
    for _ in 0..8192 {
        let charged = fixture
            .scene
            .real
            .scene
            .coordinator
            .registry()
            .semantic_resource_snapshot()
            .charged_bytes;
        peak_charged = peak_charged.max(charged);
        if let Some(prepared) = fixture
            .scene
            .real
            .scene
            .coordinator
            .prepared_semantic_batch()
        {
            // Births consume the prepared receipts as they install, so the
            // first prepared view holds the complete accumulated set.
            max_current = max_current.max(prepared.current_receipts().len());
            max_entries = max_entries.max(prepared.entry_count());
            all_receipts_named &= prepared
                .current_receipts()
                .iter()
                .all(|receipt| !receipt.instances().is_empty());
        }
        // Single-wire pulls while collecting keep the backlog true so all
        // 1,024 calls accumulate into one transaction; wider budgets after.
        let collecting = matches!(
            fixture.machine.diagnostic_snapshot_for_test().0,
            "Idle" | "Collecting"
        );
        let work = if collecting { 1 } else { 1024 };
        match fixture.service(work) {
            Ok(crate::inventory_semantics::JointServiceProgress::Published) => {
                services += 1;
                published = true;
                break;
            }
            Ok(crate::inventory_semantics::JointServiceProgress::Pending) => {
                services += 1;
                if collecting {
                    pulls += 1;
                    if pulls % 2 == 1 && pushed_calls < PARTITIONS {
                        push_call(&mut fixture, pushed_calls);
                        pushed_calls += 1;
                    }
                }
            }
            Err(reason) => {
                panic!(
                    "a full 1,024-partition transaction must bind within the semantic pool: \
                     refused {reason:?} at {:?} after {services} services, peak_charged={peak_charged}",
                    fixture.machine.diagnostic_snapshot_for_test(),
                );
            }
        }
    }
    assert_eq!(
        pushed_calls, PARTITIONS,
        "all 1,024 calls fed into the single transaction"
    );
    assert!(published, "the full transaction must publish");
    let charged = fixture
        .scene
        .real
        .scene
        .coordinator
        .registry()
        .semantic_resource_snapshot()
        .charged_bytes;
    peak_charged = peak_charged.max(charged);
    eprintln!(
        "machine_scale partitions={PARTITIONS} callers={} services={services} \
         max_current={max_current} max_entries={max_entries} peak_charged={peak_charged} limit={limit}",
        pids.len(),
    );
    assert!(
        peak_charged < limit,
        "peak {peak_charged} must stay under the shared semantic pool {limit}"
    );
    assert_eq!(
        max_current, PARTITIONS,
        "one current-partition receipt per distinct input partition"
    );
    assert_eq!(max_entries, PARTITIONS, "one admission per completed call");
    assert!(
        all_receipts_named,
        "every minted receipt names its partition's instances"
    );
    assert_eq!(fixture.scene.drain.source_mut().remaining(), 0);
}

/// A genuinely exhausted pool still refuses at Binding with the named storage
/// reason before any watched text is copied or custody moves. The
/// partition-sized bound must never turn this into unbounded allocation.
#[test]
fn joint_machine_binding_precharge_still_refuses_an_exhausted_pool() {
    let mut fixture = MachineScene::new(1);
    fixture
        .scene
        .push(std::process::id(), 0, "C_CreateObject", 1);
    for _ in 0..16 {
        fixture.service(1).unwrap();
        if fixture.machine.report_preparation_pending_for_test() {
            break;
        }
    }
    assert!(fixture.machine.report_preparation_pending_for_test());
    let identity = fixture
        .machine
        .retained_raw_for_test()
        .unwrap()
        .h0_identity();
    let coordinator = &fixture.scene.real.scene.coordinator;
    let snapshot = coordinator.registry().semantic_resource_snapshot();
    let reserve = coordinator.registry().semantic_storage_reserver();
    let hold = reserve
        .reserve(snapshot.limit_bytes - snapshot.charged_bytes)
        .unwrap();
    let (result, allocations, _) = crate::test_alloc::count_allocs_during(|| fixture.service(1));
    assert_eq!(result, Err(SemanticRefusal::ProviderStorage));
    assert_eq!(
        allocations, 0,
        "the exhausted real pool refuses before any watched Entry copy"
    );
    assert!(
        fixture
            .machine
            .retained_raw_for_test()
            .unwrap()
            .h0_identity()
            == identity
    );
    assert_eq!(
        fixture.machine.diagnostic_snapshot_for_test().0,
        "Binding",
        "the refused original stays in Binding for disposal, never half-bound"
    );
    // The latch holds: a retry without disposal refuses identically.
    assert_eq!(fixture.service(1), Err(SemanticRefusal::ProviderStorage));
    drop(hold);
}

/// The common spread: 1,024 records sharing 64 caller partitions still mint
/// one receipt per partition, not per record. The reservation must size by
/// the 64 partitions; the records-times bound refuses this shape too.
#[test]
fn joint_machine_shared_partitions_mint_one_receipt_each() {
    const RECORDS: usize = 1_024;
    const PARTITIONS: usize = 64;
    let children = [OwnedStoppedChild::new(), OwnedStoppedChild::new()];
    let mut fixture = MachineScene::new(1);
    let pid = std::process::id();
    let mut pids = vec![pid];
    for (offset, child) in children.iter().enumerate() {
        let caller_pid = child.id();
        fixture.scene.real.bind(
            caller_pid,
            ImageIdentity {
                task_cookie: 100 + offset as u64,
                exec_id: 0,
            },
            0,
        );
        pids.push(caller_pid);
    }
    fixture.scene.drain.source_mut().bound = 4_096;
    let mut pushed_calls = 0usize;
    let push_call = |fixture: &mut MachineScene, index: usize| {
        // Sixteen records share each caller image; the image stays with
        // one caller so no exec churn retires anything mid-pass.
        let partition = index % PARTITIONS;
        let record_pid = pids[partition % pids.len()];
        fixture
            .scene
            .real
            .h0
            .0
            .borrow_mut()
            .io
            .targets
            .get_mut(&record_pid)
            .unwrap()
            .1 = ImageIdentity {
            task_cookie: 1_000 + partition as u64,
            exec_id: 0,
        };
        fixture
            .scene
            .push(record_pid, 0, "C_CreateObject", index as u64 + 1);
    };
    for index in 0..255 {
        push_call(&mut fixture, index);
        pushed_calls += 1;
    }
    let limit = crate::semantics_edge::resources::SEMANTIC_RESOURCE_LIMIT;
    let mut peak_charged = 0usize;
    let mut max_current = 0usize;
    let mut pulls = 0usize;
    let mut published = false;
    for _ in 0..8192 {
        let charged = fixture
            .scene
            .real
            .scene
            .coordinator
            .registry()
            .semantic_resource_snapshot()
            .charged_bytes;
        peak_charged = peak_charged.max(charged);
        if let Some(prepared) = fixture
            .scene
            .real
            .scene
            .coordinator
            .prepared_semantic_batch()
        {
            max_current = max_current.max(prepared.current_receipts().len());
        }
        let collecting = matches!(
            fixture.machine.diagnostic_snapshot_for_test().0,
            "Idle" | "Collecting"
        );
        let work = if collecting { 1 } else { 1024 };
        match fixture.service(work) {
            Ok(crate::inventory_semantics::JointServiceProgress::Published) => {
                published = true;
                break;
            }
            Ok(crate::inventory_semantics::JointServiceProgress::Pending) => {
                if collecting {
                    pulls += 1;
                    if pulls % 2 == 1 && pushed_calls < RECORDS {
                        push_call(&mut fixture, pushed_calls);
                        pushed_calls += 1;
                    }
                }
            }
            Err(reason) => {
                panic!(
                    "1,024 records over 64 partitions must bind: refused {reason:?} at {:?}",
                    fixture.machine.diagnostic_snapshot_for_test(),
                );
            }
        }
    }
    assert_eq!(pushed_calls, RECORDS);
    assert!(published, "the shared-partition transaction must publish");
    eprintln!(
        "machine_shared records={RECORDS} partitions={PARTITIONS} max_current={max_current} \
         peak_charged={peak_charged} limit={limit}"
    );
    assert!(
        peak_charged < limit,
        "peak {peak_charged} must stay under the shared semantic pool {limit}"
    );
    assert_eq!(
        max_current, PARTITIONS,
        "one receipt per distinct partition, not per record"
    );
    assert_eq!(fixture.scene.drain.source_mut().remaining(), 0);
}

/// Collected H0 must expire pin-less calls instead of retaining them for a
/// binding that cannot arrive mid-transaction. Five hundred pending records
/// from post-attach callers without scan targets stall AwaitH0 on the
/// retaining code (no progress, no refusal, work 505/0); after the fix they
/// expire as unobserved and the transaction publishes.
#[test]
fn joint_machine_collected_pinless_post_attach_expires_not_stalls() {
    const RECORDS: usize = 505;
    const CALLERS: usize = 4;
    let mut fixture = MachineScene::new(1);
    // Separate the lane-attach stamp from the child starts by far more
    // than the tick granularity, so retention is deterministic.
    std::thread::sleep(std::time::Duration::from_millis(100));
    let bound_children: Vec<OwnedStoppedChild> =
        (0..CALLERS).map(|_| OwnedStoppedChild::new()).collect();
    for (offset, child) in bound_children.iter().enumerate() {
        fixture.scene.real.bind(
            child.id(),
            ImageIdentity {
                task_cookie: 200 + offset as u64,
                exec_id: 0,
            },
            0,
        );
    }
    // Record callers stay unmapped and unbound (the binder never reaches
    // them); their push-only targets carry the BPF-tagged images and are
    // removed before the first H0 tick. Bound callers keep their targets
    // for the binder refreshes and later birth checks.
    let record_children: Vec<OwnedStoppedChild> =
        (0..CALLERS).map(|_| OwnedStoppedChild::new()).collect();
    let mut pids = Vec::with_capacity(CALLERS);
    for child in record_children.iter() {
        let caller_pid = child.id();
        let dummy_pin = fixture.scene.real.h0.0.borrow().io.targets[&std::process::id()]
            .0
            .clone();
        fixture.scene.real.h0.0.borrow_mut().io.targets.insert(
            caller_pid,
            (
                dummy_pin,
                ImageIdentity {
                    task_cookie: 300,
                    exec_id: 0,
                },
            ),
        );
        pids.push(caller_pid);
    }
    fixture.scene.drain.source_mut().bound = 4_096;
    let mut pushed_calls = 0usize;
    let push_call = |fixture: &mut MachineScene, index: usize| {
        let record_pid = pids[index % pids.len()];
        fixture
            .scene
            .real
            .h0
            .0
            .borrow_mut()
            .io
            .targets
            .get_mut(&record_pid)
            .unwrap()
            .1 = ImageIdentity {
            task_cookie: 2_000 + index as u64,
            exec_id: 0,
        };
        fixture
            .scene
            .push(record_pid, 0, "C_CreateObject", index as u64 + 1);
    };
    for index in 0..255 {
        push_call(&mut fixture, index);
        pushed_calls += 1;
    }
    let mut targets_cleared = false;
    let mut services = 0usize;
    let mut pulls = 0usize;
    let mut published = false;
    for _ in 0..2048 {
        let phase = fixture.machine.diagnostic_snapshot_for_test().0;
        let collecting = matches!(phase, "Idle" | "Collecting");
        // Step Binding with a unit budget so it lands in AwaitH0 without
        // ticking; the record-only targets drop after the binder's
        // refreshes and before the first H0 tick, like a production tick
        // over unreached callers. Bound targets stay for birth checks.
        if phase == "AwaitH0" && !targets_cleared {
            let mut held = fixture.scene.real.h0.0.borrow_mut();
            for pid in pids.iter() {
                held.io.targets.remove(pid);
            }
            targets_cleared = true;
        }
        let work = if collecting || phase == "Binding" {
            1
        } else {
            1024
        };
        match fixture.service(work) {
            Ok(crate::inventory_semantics::JointServiceProgress::Published) => {
                published = true;
                break;
            }
            Ok(crate::inventory_semantics::JointServiceProgress::Pending) => {
                services += 1;
                if collecting {
                    pulls += 1;
                    if pulls % 2 == 1 && pushed_calls < RECORDS {
                        push_call(&mut fixture, pushed_calls);
                        pushed_calls += 1;
                    }
                }
            }
            Err(reason) => {
                panic!(
                    "pin-less post-attach calls must expire, not refuse: \
                     {reason:?} at {:?} after {services} services",
                    fixture.machine.diagnostic_snapshot_for_test(),
                );
            }
        }
    }
    assert_eq!(pushed_calls, RECORDS, "all calls fed");
    assert!(targets_cleared, "record targets dropped before H0 ticks");
    assert!(
        published,
        "the pin-less transaction must publish after expiry, not stall in {:?}",
        fixture.machine.diagnostic_snapshot_for_test(),
    );
    assert_eq!(fixture.scene.drain.source_mut().remaining(), 0);
}

/// A persistently refused scan is an honest deadline wait, not a stall:
/// refused-scan passes never trip the no-progress guard. The transaction
/// stays in AwaitH0 past the old 16-pass bound and publishes at the job
/// deadline with the waiter disclosed as unobserved. (Replaces the
/// refuse-within-bound expectation per the controller ruling.)
#[test]
fn joint_machine_h0_persistent_refusal_publishes_at_deadline() {
    let mut fixture = MachineScene::new(1);
    let pid = std::process::id();
    fixture.scene.push(pid, 0, "C_CreateObject", 1);
    fixture.scene.real.h0.0.borrow_mut().io.script.fail_file = Some(0);
    for pass in 0..20 {
        match fixture.service(1024) {
            Ok(crate::inventory_semantics::JointServiceProgress::Published) => {
                panic!("must not publish before the deadline (pass {pass})");
            }
            Ok(crate::inventory_semantics::JointServiceProgress::Pending) => {
                assert_eq!(
                    fixture.machine.h0_guard_trip_for_test(),
                    None,
                    "refused passes must never trip the guard (pass {pass})",
                );
            }
            Err(reason) => {
                panic!(
                    "a refused scan inside its deadline must not refuse: \
                     {reason:?} at {:?} after {pass} passes",
                    fixture.machine.diagnostic_snapshot_for_test(),
                );
            }
        }
    }
    assert_eq!(
        fixture.machine.diagnostic_snapshot_for_test().0,
        "AwaitH0",
        "the deadline wait stays in AwaitH0",
    );
    fixture
        .scene
        .real
        .h0
        .0
        .borrow_mut()
        .io
        .script
        .advance_now(std::time::Duration::from_secs(3));
    for pass in 0..50 {
        match fixture.service(1024) {
            Ok(crate::inventory_semantics::JointServiceProgress::Published) => return,
            Ok(crate::inventory_semantics::JointServiceProgress::Pending) => {}
            Err(reason) => {
                panic!(
                    "must publish at the deadline with shed disclosure: \
                     {reason:?} at {:?} after {pass} passes",
                    fixture.machine.diagnostic_snapshot_for_test(),
                );
            }
        }
    }
    panic!(
        "must publish at the deadline, still {:?}",
        fixture.machine.diagnostic_snapshot_for_test(),
    );
}

/// An honest slow drain must never trip the no-progress guard: scans
/// refused for a while (jobs still inside their deadline) and then
/// accepted before the deadline must publish. Refused-scan passes are
/// honest waits, not idle.
#[test]
fn joint_machine_h0_slow_drain_with_transient_refusal_publishes() {
    let mut fixture = MachineScene::new(1);
    let pid = std::process::id();
    fixture.scene.push(pid, 0, "C_CreateObject", 1);
    fixture.scene.real.h0.0.borrow_mut().io.script.fail_file = Some(0);
    for pass in 0..20 {
        match fixture.service(1024) {
            Ok(crate::inventory_semantics::JointServiceProgress::Published) => {
                panic!("must not publish while every scan refuses (pass {pass})");
            }
            Ok(crate::inventory_semantics::JointServiceProgress::Pending) => {}
            Err(reason) => {
                panic!(
                    "a transient refusal inside its deadline must not trip the guard: \
                     {reason:?} at {:?} after {pass} passes",
                    fixture.machine.diagnostic_snapshot_for_test(),
                );
            }
        }
    }
    fixture.scene.real.h0.0.borrow_mut().io.script.fail_file = None;
    for pass in 0..50 {
        match fixture.service(1024) {
            Ok(crate::inventory_semantics::JointServiceProgress::Published) => return,
            Ok(crate::inventory_semantics::JointServiceProgress::Pending) => {}
            Err(reason) => {
                panic!(
                    "must publish after scans accept: {reason:?} at {:?} after {pass} passes",
                    fixture.machine.diagnostic_snapshot_for_test(),
                );
            }
        }
    }
    panic!(
        "must publish after a transient refusal, still {:?}",
        fixture.machine.diagnostic_snapshot_for_test(),
    );
}
