
#[test]
fn a_stopped_collection_exec_needs_the_original_task_before_retirement() {
    for ticket in [0, 42, 41] {
        let (mut native, caller) = NativeScene::with_collection_admission_window();
        native.answer(7, 500, 41);
        native.scene.coordinator.stop();
        let at = native.stamps.tick();
        let mut drain = exec_hook_drain(native.domain, at, 125);
        drain.records[0].binding_id = ticket;
        let receipt = native.stage(NativeBatch::Lifecycle(drain));
        let adapter = &native.scene.coordinator.adapter;
        if ticket == 41 {
            assert!(
                matches!(receipt.events.as_slice(), [CallerEvent::Retired { id, .. }] if *id == caller)
            );
            assert!(adapter.record(caller).unwrap().retired);
            assert_eq!(adapter.live_id(7), None);
        } else {
            assert!(
                receipt.events.is_empty(),
                "ticket={ticket}: {:?}",
                receipt.events
            );
            assert!(!adapter.record(caller).unwrap().retired);
            assert_eq!(adapter.live_id(7), Some(caller));
        }
        assert_eq!(adapter.len(), 1, "stop never admits a successor");
        assert!(native.scene.coordinator.successor.pending_successors.is_empty());
        assert_eq!(native.cookies.queries, usize::from(ticket != 0));
    }
}

#[test]
fn a_held_image_keeps_the_collection_exec_on_the_row_proven_path() {
    let (mut native, caller) = NativeScene::with_collection_admission_window();
    native.answer(7, 500, 41);
    native.witness(vec![native.row(41, 1, 7, 210, 0)]);
    assert!(
        native
            .scene
            .coordinator
            .binder
            .holds_image(native.domain, caller)
    );
    let queries = native.cookies.queries;
    let at = native.stamps.tick();
    let mut drain = exec_hook_drain(native.domain, at, 125);
    drain.records[0].binding_id = 41;
    let receipt = native.stage(NativeBatch::Lifecycle(drain));
    assert!(receipt.events.is_empty(), "{:?}", receipt.events);
    assert_eq!(native.scene.coordinator.adapter.live_id(7), Some(caller));
    assert!(
        !native
            .scene
            .coordinator
            .adapter
            .record(caller)
            .unwrap()
            .retired
    );
    assert!(
        native
            .scene
            .coordinator
            .binder
            .holds_image(native.domain, caller)
    );
    assert_eq!(
        native.cookies.queries, queries,
        "held image bypasses the shortcut"
    );
}

#[test]
fn a_collection_exec_without_comparable_clocks_queries_no_ticket() {
    let (mut native, caller) = NativeScene::with_collection_admission_window();
    native.answer(7, 500, 41);
    native.scene.coordinator.leader_exit.exit_clocks_comparable = false;
    let at = native.stamps.tick();
    let mut drain = exec_hook_drain(native.domain, at, 125);
    drain.records[0].binding_id = 41;
    let receipt = native.stage(NativeBatch::Lifecycle(drain));
    assert!(receipt.events.is_empty(), "{:?}", receipt.events);
    assert_eq!(native.scene.coordinator.adapter.live_id(7), Some(caller));
    assert!(
        !native
            .scene
            .coordinator
            .adapter
            .record(caller)
            .unwrap()
            .retired
    );
    assert_eq!(native.cookies.queries, 0);
}

#[test]
fn a_queued_old_exec_cannot_retire_a_reused_pid_inside_collection() {
    for ticket in [0, 41] {
        let (mut native, original) = NativeScene::new();
        native.scene.coordinator.engine.inputs.scope = Scope::System;
        native.scene.coordinator.leader_exit.exit_clocks_comparable = true;
        let mut queued_old_exec = exec_hook_drain(native.domain, 300, 125);
        queued_old_exec.records[0].binding_id = ticket;
        native.scene.source.spawn(7, 700);
        native.scene.coordinator.adapter.reconcile_detected(
            &[7].into_iter().collect(),
            &mut |_| ImageAuthority::ScanPinned,
            50,
            &mut || Some(200),
        );
        let replacement = native.scene.coordinator.adapter.live_id(7).unwrap();
        assert_ne!(replacement, original);
        let adapter = &native.scene.coordinator.adapter;
        assert!(adapter.record(original).unwrap().retired);
        let record = adapter.record(replacement).unwrap();
        assert_eq!(record.start_time, Some(700));
        assert_eq!((record.first_seen_ns, record.admitted_ns), (50, 200));
        native.answer(7, 700, 99);
        let queries = native.cookies.queries;
        let receipt = native.stage(NativeBatch::Lifecycle(queued_old_exec));
        assert!(
            receipt.events.is_empty(),
            "old task ticket={ticket}: {:?}",
            receipt.events
        );
        let adapter = &native.scene.coordinator.adapter;
        assert_eq!(adapter.live_id(7), Some(replacement));
        assert!(!adapter.record(replacement).unwrap().retired);
        assert_eq!(native.cookies.queries - queries, usize::from(ticket != 0));
    }
}

#[test]
fn a_stale_exec_hook_mints_no_successor() {
    // A hook that predates the live incarnation's admission is the
    // old image's delayed record (or a reused pid's): minting would
    // retire a live caller for another process's exec.
    let (mut native, caller) = NativeScene::new();
    native.answer(7, 500, 41);
    native.scene.coordinator.leader_exit.exit_clocks_comparable = true;
    let at = native.stamps.tick();
    let mut drain = DiscoveryBatch::scripted(native.domain, Vec::new(), at);
    // SAFETY: DiscoveryRecord contains only integer fields; this is the
    // same fixed, zero-reserved lifecycle wire shape the real producer emits.
    let mut record: p11scope_ebpf_common::DiscoveryRecord = unsafe { std::mem::zeroed() };
    record.hook_ts_ns = 40;
    record.pid_tgid = (7u64 << 32) | 7u64;
    record.kind = p11scope_ebpf_common::DISCOVERY_KIND_EXEC;
    drain.records.push(record);
    let receipt = native.stage(NativeBatch::Lifecycle(drain));
    assert!(receipt.events.is_empty(), "{:?}", receipt.events);
    let adapter = &native.scene.coordinator.adapter;
    assert!(!adapter.record(caller).unwrap().retired);
    assert_eq!(adapter.live_id(7), Some(caller));
}

#[test]
fn an_exec_without_comparable_clocks_mints_no_successor() {
    // Without comparable clocks a hook cannot be ordered against the
    // admission: minting could retire a live caller for a stale hook,
    // so the successor is refused (fail-closed) and disclosed.
    let (mut native, caller) = NativeScene::new();
    native.answer(7, 500, 41);
    native.scene.coordinator.leader_exit.exit_clocks_comparable = false;
    let at = native.stamps.tick();
    let mut drain = DiscoveryBatch::scripted(native.domain, Vec::new(), at);
    // SAFETY: DiscoveryRecord contains only integer fields; this is the
    // same fixed, zero-reserved lifecycle wire shape the real producer emits.
    let mut record: p11scope_ebpf_common::DiscoveryRecord = unsafe { std::mem::zeroed() };
    record.hook_ts_ns = at;
    record.pid_tgid = (7u64 << 32) | 7u64;
    record.kind = p11scope_ebpf_common::DISCOVERY_KIND_EXEC;
    drain.records.push(record);
    let receipt = native.stage(NativeBatch::Lifecycle(drain));
    assert!(receipt.events.is_empty(), "{:?}", receipt.events);
    assert!(
        !native
            .scene
            .coordinator
            .adapter
            .record(caller)
            .unwrap()
            .retired
    );
    native.scene.coordinator.commit_batch(false).unwrap();
    assert!(
        native
            .scene
            .coordinator
            .registry
            .gaps()
            .iter()
            .any(|gap| gap.subject == "successor admission refused without comparable clocks"),
        "{:?}",
        native.scene.coordinator.registry.gaps()
    );
}

#[test]
fn an_exec_without_a_live_answer_mints_no_successor() {
    // The cookie query through the held pin cannot answer: the current
    // image is unproven, so the old incarnation retires (the hook
    // proved its end) without a successor, disclosed. (A `NoCookie`
    // answer is liveness, not this case: see
    // `an_exec_hook_mints_while_the_leader_holds_no_ticket_yet`.)
    let (mut native, caller) = NativeScene::new();
    native.unavailable_answer(7, 500);
    native.scene.coordinator.leader_exit.exit_clocks_comparable = true;
    let at = native.stamps.tick();
    let mut drain = DiscoveryBatch::scripted(native.domain, Vec::new(), at);
    // SAFETY: DiscoveryRecord contains only integer fields; this is the
    // same fixed, zero-reserved lifecycle wire shape the real producer emits.
    let mut record: p11scope_ebpf_common::DiscoveryRecord = unsafe { std::mem::zeroed() };
    record.hook_ts_ns = at;
    record.pid_tgid = (7u64 << 32) | 7u64;
    record.kind = p11scope_ebpf_common::DISCOVERY_KIND_EXEC;
    drain.records.push(record);
    let receipt = native.stage(NativeBatch::Lifecycle(drain));
    let [CallerEvent::Retired { id, .. }] = receipt.events.as_slice() else {
        panic!("the proved end retires honestly: {:?}", receipt.events);
    };
    assert_eq!(*id, caller);
    assert!(
        native
            .scene
            .coordinator
            .adapter
            .record(caller)
            .unwrap()
            .retired
    );
    native.scene.coordinator.commit_batch(false).unwrap();
    assert!(
        native
            .scene
            .coordinator
            .registry
            .gaps()
            .iter()
            .any(|gap| gap.subject == "successor admission refused without a live image"),
        "{:?}",
        native.scene.coordinator.registry.gaps()
    );
}

#[test]
fn a_second_exec_hook_mints_no_second_successor() {
    // The first hook mints and retires; the replayed hook predates the
    // successor's admission, so it is stale and mints nothing.
    let (mut native, caller) = NativeScene::new();
    native.answer(7, 500, 41);
    native.scene.coordinator.leader_exit.exit_clocks_comparable = true;
    let at = native.stamps.tick();
    let mut drain = DiscoveryBatch::scripted(native.domain, Vec::new(), at);
    // SAFETY: DiscoveryRecord contains only integer fields; this is the
    // same fixed, zero-reserved lifecycle wire shape the real producer emits.
    let mut record: p11scope_ebpf_common::DiscoveryRecord = unsafe { std::mem::zeroed() };
    record.hook_ts_ns = at;
    record.pid_tgid = (7u64 << 32) | 7u64;
    record.kind = p11scope_ebpf_common::DISCOVERY_KIND_EXEC;
    drain.records.push(record);
    let first = native.stage(NativeBatch::Lifecycle(drain));
    let [CallerEvent::ExecRetired { new, .. }] = first.events.as_slice() else {
        panic!("the first hook must mint: {:?}", first.events);
    };
    let successor = *new;
    assert_ne!(successor, caller);
    let at2 = native.stamps.tick();
    let mut replay = DiscoveryBatch::scripted(native.domain, Vec::new(), at2);
    // SAFETY: DiscoveryRecord contains only integer fields; this is the
    // same fixed, zero-reserved lifecycle wire shape the real producer emits.
    let mut record2: p11scope_ebpf_common::DiscoveryRecord = unsafe { std::mem::zeroed() };
    record2.hook_ts_ns = at;
    record2.pid_tgid = (7u64 << 32) | 7u64;
    record2.kind = p11scope_ebpf_common::DISCOVERY_KIND_EXEC;
    replay.records.push(record2);
    let second = native.stage(NativeBatch::Lifecycle(replay));
    assert!(second.events.is_empty(), "{:?}", second.events);
    assert_eq!(native.scene.coordinator.adapter.live_id(7), Some(successor));
}

/// One `EXEC` lifecycle record for `pid` stamped `hook_ts_ns`, drained
/// at `at`.
fn exec_hook_drain_for_pid(
    domain: NativeDomainId,
    pid: u32,
    at: u64,
    hook_ts_ns: u64,
) -> DiscoveryBatch {
    let mut drain = DiscoveryBatch::scripted(domain, Vec::new(), at);
    // SAFETY: DiscoveryRecord contains only integer fields; this is the
    // same fixed, zero-reserved lifecycle wire shape the real producer emits.
    let mut record: p11scope_ebpf_common::DiscoveryRecord = unsafe { std::mem::zeroed() };
    record.hook_ts_ns = hook_ts_ns;
    record.pid_tgid = (u64::from(pid) << 32) | u64::from(pid);
    record.kind = p11scope_ebpf_common::DISCOVERY_KIND_EXEC;
    drain.records.push(record);
    drain
}

/// One `EXEC` lifecycle record for pid 7 stamped `hook_ts_ns`, drained
/// at `at`.
pub(super) fn exec_hook_drain(domain: NativeDomainId, at: u64, hook_ts_ns: u64) -> DiscoveryBatch {
    let mut drain = DiscoveryBatch::scripted(domain, Vec::new(), at);
    // SAFETY: DiscoveryRecord contains only integer fields; this is the
    // same fixed, zero-reserved lifecycle wire shape the real producer emits.
    let mut record: p11scope_ebpf_common::DiscoveryRecord = unsafe { std::mem::zeroed() };
    record.hook_ts_ns = hook_ts_ns;
    record.pid_tgid = (7u64 << 32) | 7u64;
    record.kind = p11scope_ebpf_common::DISCOVERY_KIND_EXEC;
    drain.records.push(record);
    drain
}

/// The expected terminal wording for `confirmed` short-lived
/// never-scanned processes with no untracked overflow.
fn short_lived_gap_reason(confirmed: u64) -> String {
    format!(
        "{confirmed} short-lived process(es) started and exited before any scan could \
             examine them; their provider mappings are unknown; any calls to an \
             already-watched provider are counted only as module-level unidentified use"
    )
}

/// `EXEC` hooks for pids no scan pass ever enumerates must be counted
/// at the terminal disclosure, never cleared silently: short-lived
/// programs that run between passes are scan-invisible by timing, and
/// clearing their hooks at each apply leaves them gap-silent too.
#[test]
fn mid_capture_exec_newcomers_never_enumerated_are_counted_not_silenced() {
    let (mut native, caller) = NativeScene::new();
    for pid in [9u32, 10] {
        let at = native.stamps.tick();
        native.stage(NativeBatch::Lifecycle(exec_hook_drain_for_pid(
            native.domain,
            pid,
            at,
            at,
        )));
    }
    // Two full passes enumerate only the long-lived pid 7: both
    // newcomers miss two consecutive enumerations.
    for _ in 0..2 {
        let generation = native
            .scene
            .coordinator
            .adapter
            .record(caller)
            .map(|record| crate::inspect_system::MemberGeneration {
                start_time: record.start_time,
                exe: record.exe.clone(),
            });
        let catalog = capture_catalog(&native.scene.pins, &[&native.scene.path], 7, generation);
        native.scene.coordinator.apply_catalog(
            catalog,
            &mut UnavailableImageGuard,
            &mut native.cookies,
            u64::MAX,
            native.stamps.tick(),
        );
        native.scene.coordinator.commit_batch(false).unwrap();
    }
    native.scene.coordinator.note_post_pass_exec_newcomers();
    native.scene.coordinator.commit_batch(false).unwrap();
    let gaps = native.scene.coordinator.registry.gaps();
    let short = gaps
        .iter()
        .find(|gap| gap.subject == "short-lived processes never scanned");
    let Some(gap) = short else {
        panic!(
            "two never-enumerated exec newcomers must be counted: {:?}",
            native.gap_subjects()
        );
    };
    assert_eq!(gap.reason, short_lived_gap_reason(2));
    assert!(
        !native
            .gap_subjects()
            .contains(&"discovery coverage ended before stop".to_string()),
        "mid-capture deaths are not post-pass newcomers: {:?}",
        native.gap_subjects()
    );
}

/// N churn cycles of short-lived processes must not retain their
/// native-discovery state for the whole capture: a real pass past the
/// grace prunes each departed generation's EXEC stash and ordering
/// instant, so the structures stay bounded by the live set instead of
/// growing with every fork.
#[test]
fn departed_process_exec_state_is_pruned_at_the_pass_seam() {
    let (mut native, caller) = NativeScene::new();
    const CHURN: u32 = 64;
    let mut last = 0;
    for index in 0..CHURN {
        let at = native.stamps.tick();
        last = at;
        let pid = 60_000 + index;
        let mut drain = DiscoveryBatch::scripted(native.domain, Vec::new(), at);
        // SAFETY: DiscoveryRecord contains only integer fields; this is
        // the same fixed EXEC wire shape the producer emits.
        let mut record: p11scope_ebpf_common::DiscoveryRecord = unsafe { std::mem::zeroed() };
        record.kind = p11scope_ebpf_common::DISCOVERY_KIND_EXEC;
        record.pid_tgid = (u64::from(pid) << 32) | u64::from(pid);
        record.hook_ts_ns = at;
        record.binding_id = 9_000 + u64::from(index);
        record.pointers[0] = 8;
        record.pointers[1] = 99;
        drain.records.push(record);
        native.stage(NativeBatch::Lifecycle(drain));
    }
    assert_eq!(
        native.scene.coordinator.exec_exe_len_for_test(),
        CHURN as usize
    );
    assert_eq!(
        native.scene.coordinator.binder.exec_instants_for_test(),
        CHURN as usize
    );
    let generation = native
        .scene
        .coordinator
        .adapter
        .record(caller)
        .map(|record| crate::inspect_system::MemberGeneration {
            start_time: record.start_time,
            exe: record.exe.clone(),
        });
    // The grace runs from the first pass that observes the exit, not
    // from the old EXEC instant: one pass records it, a later pass
    // past the grace prunes. Every EXEC here is older than the grace
    // when the first pass observes the exits, so a grace measured
    // from the EXEC instant would prune here instead of keeping.
    let first = last + super::EXEC_STATE_GRACE_NS + 1_000;
    let catalog = capture_catalog(
        &native.scene.pins,
        &[&native.scene.path],
        7,
        generation.clone(),
    );
    native.scene.coordinator.apply_catalog(
        catalog,
        &mut UnavailableImageGuard,
        &mut native.cookies,
        u64::MAX,
        first,
    );
    assert_eq!(
        native.scene.coordinator.exec_exe_len_for_test(),
        CHURN as usize,
        "the first exit observation starts the grace"
    );
    assert_eq!(
        native.scene.coordinator.binder.exec_instants_for_test(),
        CHURN as usize,
        "the first exit observation starts the binder grace too"
    );
    let now = first + super::EXEC_STATE_GRACE_NS + 1;
    let catalog = capture_catalog(&native.scene.pins, &[&native.scene.path], 7, generation);
    native.scene.coordinator.apply_catalog(
        catalog,
        &mut UnavailableImageGuard,
        &mut native.cookies,
        u64::MAX,
        now,
    );
    assert_eq!(
        native.scene.coordinator.exec_exe_len_for_test(),
        0,
        "departed EXEC stashes must be pruned by the pass"
    );
    assert_eq!(
        native.scene.coordinator.binder.exec_instants_for_test(),
        0,
        "departed exec instants must be pruned by the pass"
    );
}

/// Cgroup-scope passes open the same native lane, so their commit
/// seam must prune departed native state too. Without it the
/// per-ever EXEC stash and ordering instants grow under churn for
/// the whole cgroup capture.
#[test]
fn cgroup_pass_prunes_departed_native_state() {
    let (_fixture, _child, mut coordinator) = cgroup_os_scene();
    let domain = NativeDomainId::mint();
    coordinator
        .binder
        .note_exec_coverage(ExecCoverage::scripted(domain, 0));
    let at = 1_000u64;
    // A pid no scripted or real source holds: gone by construction.
    let departed = 4_000_001u32;
    let batch = DiscoveryBatch::scripted(domain, vec![exec_record(41, departed, at, 8, 99)], at);
    coordinator.binder.absorb_lifecycle(&batch);
    coordinator.exec_stash.exec_exe.insert(
        DomainCookie::new(domain, 41),
        StashedExec {
            id: scopekit_identity::KernelExeId::from_record(8, 99),
            hook_ts_ns: at,
            pid_host: departed,
            gone_since: None,
        },
    );
    assert_eq!(coordinator.binder.exec_instants_for_test(), 1);
    assert_eq!(coordinator.exec_stash.exec_exe.len(), 1);
    // The first pass observes the exit and starts the grace.
    let _ = cgroup_pass(
        &mut coordinator,
        CgroupWalkState::default(),
        CgroupWalkLimits::default(),
        at + 1,
    );
    assert_eq!(coordinator.binder.exec_instants_for_test(), 1);
    assert_eq!(coordinator.exec_stash.exec_exe.len(), 1);
    let _ = cgroup_pass(
        &mut coordinator,
        CgroupWalkState::default(),
        CgroupWalkLimits::default(),
        at + 1 + EXEC_STATE_GRACE_NS,
    );
    assert_eq!(
        coordinator.binder.exec_instants_for_test(),
        0,
        "a cgroup pass past the grace prunes a departed exec instant"
    );
    assert_eq!(
        coordinator.exec_stash.exec_exe.len(),
        0,
        "a cgroup pass past the grace prunes a departed EXEC stash"
    );
}

/// A generalised `Dropped` pair target is bounded by its absolute
/// base, and an exact per-class aggregate keeps the count: the sum
/// of every dropped base before the prune equals the sum after it.
#[test]
fn departed_dropped_pair_bases_prune_into_the_exact_class_aggregate() {
    let (mut native, _caller) = NativeScene::new();
    let first = PairKey {
        image: DomainCookie::scripted(native.domain, 41),
        exec: 1,
        object: 0,
    };
    let second = PairKey {
        image: DomainCookie::scripted(native.domain, 42),
        exec: 1,
        object: 0,
    };
    native.scene.coordinator.pairs.pair_targets.insert(
        first,
        PairTarget::Dropped {
            base: 20,
            base_since: 1_000,
            pid: 7,
            owner_start: None,
        },
    );
    native.scene.coordinator.pairs.pair_targets.insert(
        second,
        PairTarget::Dropped {
            base: 7,
            base_since: 1_000,
            pid: 7,
            owner_start: None,
        },
    );
    let before = 27u64 + native.scene.coordinator.dropped_pair_base_total_for_test();
    native
        .scene
        .coordinator
        .prune_departed_native_state(1_000 + EXEC_STATE_GRACE_NS);
    assert!(
        !native.scene.coordinator.pairs.pair_targets.contains_key(&first)
            && !native.scene.coordinator.pairs.pair_targets.contains_key(&second),
        "departed dropped pair targets leave the map"
    );
    let after = native
        .scene
        .coordinator
        .pairs.pair_targets
        .values()
        .filter_map(|target| match target {
            PairTarget::Dropped { base, .. } => Some(*base),
            _ => None,
        })
        .sum::<u64>()
        + native.scene.coordinator.dropped_pair_base_total_for_test();
    assert_eq!(after, before, "sum before equals sum after the prune");
    assert_eq!(
        native.scene.coordinator.dropped_pair_base_total_for_test(),
        27,
        "the aggregate holds exactly the pruned bases"
    );
    assert_eq!(
        native.scene.coordinator.dropped_pair_tombstones_for_test(),
        2,
        "both exact bases stay available to a late revival"
    );
}

/// The pair prune keeps its grace: a freshly dropped pair is still
/// live accounting state, not departed history.
#[test]
fn fresh_dropped_pair_bases_survive_the_grace() {
    let (mut native, _caller) = NativeScene::new();
    let key = PairKey {
        image: DomainCookie::scripted(native.domain, 41),
        exec: 1,
        object: 0,
    };
    native.scene.coordinator.pairs.pair_targets.insert(
        key,
        PairTarget::Dropped {
            base: 9,
            base_since: 5_000,
            pid: 7,
            owner_start: None,
        },
    );
    native
        .scene
        .coordinator
        .prune_departed_native_state(5_000 + EXEC_STATE_GRACE_NS - 1);
    assert!(
        native.scene.coordinator.pairs.pair_targets.contains_key(&key),
        "a within-grace dropped pair keeps its exact base"
    );
    assert_eq!(
        native.scene.coordinator.dropped_pair_base_total_for_test(),
        0
    );
}

/// H0 image proofs outlive neither their binding nor the pass: only
/// a live binding ticket can ever read one.
#[test]
fn proven_image_proofs_are_pruned_with_their_bindings() {
    let (mut native, _caller) = NativeScene::new();
    native
        .scene
        .coordinator
        .semantic_tail.proven_images
        .insert((native.domain, 9), 9);
    assert_eq!(native.scene.coordinator.proven_image_count(), 1);
    native
        .scene
        .coordinator
        .prune_departed_native_state(native.stamps.tick());
    assert_eq!(
        native.scene.coordinator.proven_image_count(),
        0,
        "a proof with no live binding ticket is never read"
    );
}

/// A rendered, proven-exited caller row retires into counted
/// aggregates; a row not yet rendered keeps its facts, a live row
/// is never retired, and an exec-retired row backing an edge folds
/// that edge into the departed aggregate exactly.
#[test]
fn rendered_exited_caller_rows_retire_into_counted_aggregates() {
    let (mut native, live) = NativeScene::new();
    native.scene.source.spawn(8, 800);
    let exited = native
        .scene
        .coordinator
        .adapter
        .admit(
            8,
            crate::discovery::caller_registry::ImageAuthority::ScanPinned,
            100,
        )
        .unwrap();
    native
        .scene
        .coordinator
        .adapter
        .exec_transition_scoped(exited, 200);
    assert!(
        native
            .scene
            .coordinator
            .adapter
            .record(exited)
            .is_some_and(|record| record.retired)
    );
    assert_eq!(
        native
            .scene
            .coordinator
            .retire_rendered_callers(300, None)
            .retired,
        0,
        "an unrendered row keeps its facts"
    );
    assert!(
        native.scene.coordinator.adapter.record(exited).is_some(),
        "an unrendered row keeps its facts"
    );
    native.scene.source.spawn(9, 900);
    let fresh = native
        .scene
        .coordinator
        .adapter
        .admit(
            9,
            crate::discovery::caller_registry::ImageAuthority::ScanPinned,
            100,
        )
        .unwrap();
    native
        .scene
        .coordinator
        .note_rendered_callers(&[exited, live, fresh]);
    assert_eq!(
        native
            .scene
            .coordinator
            .retire_rendered_callers(400, None)
            .retired,
        1,
        "only the proven-exited rendered row retires"
    );
    assert!(
        native.scene.coordinator.adapter.record(exited).is_none(),
        "the retired row leaves the adapter"
    );
    assert!(
        native.scene.coordinator.adapter.record(live).is_some(),
        "a live rendered row stays"
    );
    assert!(
        native.scene.coordinator.adapter.record(fresh).is_some(),
        "a live rendered row with no edge stays"
    );
    assert_eq!(
        native.scene.coordinator.retired_caller_rows_for_test(),
        1,
        "the retirement is counted, never silent"
    );
    // An exec-retired caller that still backs an edge retires by
    // folding: the edge row's facts move into the per-module
    // departed aggregate exactly (controller ruling: exited
    // callers with attributed calls must not hold a retained
    // slot forever).
    let live_edges: Vec<_> = native
        .scene
        .coordinator
        .registry
        .edges_of(live)
        .map(|edge| (edge.module, edge.entry_count))
        .collect();
    assert!(
        !live_edges.is_empty(),
        "the scene stages an edge for the live caller"
    );
    let before = native.scene.coordinator.registry.departed_totals();
    assert_eq!(
        before.edges, 0,
        "the edgeless first retirement folded no edge"
    );
    native
        .scene
        .coordinator
        .adapter
        .exec_transition_scoped(live, 500);
    native.scene.coordinator.note_rendered_callers(&[live]);
    let receipt = native.scene.coordinator.retire_rendered_callers(600, None);
    assert_eq!(
        receipt.retired, 1,
        "an exec-retired caller backing a rendered edge folds"
    );
    assert!(
        native.scene.coordinator.adapter.record(live).is_none(),
        "the folded row leaves the adapter"
    );
    assert_eq!(
        receipt.folded_edges.len() as u64,
        live_edges.len() as u64,
        "every backed edge folds"
    );
    let after = native.scene.coordinator.registry.departed_totals();
    assert_eq!(
        after.edges - before.edges,
        live_edges.len() as u64,
        "the folded edges land in the departed aggregate"
    );
    assert_eq!(
        after.entries - before.entries,
        live_edges.iter().map(|(_, entries)| entries).sum::<u64>(),
        "the folded entries land in the departed aggregate"
    );
    assert_eq!(
        native.scene.coordinator.registry.edges_of(live).count(),
        0,
        "no edge row survives its caller's fold"
    );
    assert_eq!(
        native.scene.coordinator.retired_caller_rows_for_test(),
        2,
        "both retirements are counted, never silent"
    );
}

// ==================== v0.7.2 F5: bounded fold scans ====================

/// Admit one scripted caller and retire it through exec transition.
fn stage_exited_caller(native: &mut NativeScene, pid: u32, now_ns: u64) -> CallerId {
    native.scene.source.spawn(pid, 1000 + u64::from(pid));
    let id = native
        .scene
        .coordinator
        .adapter
        .admit(
            pid,
            crate::discovery::caller_registry::ImageAuthority::ScanPinned,
            now_ns,
        )
        .unwrap();
    native
        .scene
        .coordinator
        .adapter
        .exec_transition_scoped(id, now_ns + 10);
    id
}
