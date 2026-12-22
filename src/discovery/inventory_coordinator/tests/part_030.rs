
/// H6 slice 2: leader exit with live sibling keeps original custody and
/// explicit link loss; later EXEC in the same and a later batch restores
/// useful endpoints. Whole-group death and delayed pre-admission EXEC
/// for reused PID cannot attach. Owned-initial-exec acknowledgement
/// happens exactly once.
#[test]
fn automatic_exec_live_group_exit_then_exec_recovers() {
    // Leader exit with a live sibling: explicit link loss once, custody
    // kept, no tombstone, sibling untouched.
    let (mut native, leader) = NativeScene::new();
    native.scene.source.spawn(8, 600);
    let sibling = native
        .scene
        .coordinator
        .adapter
        .admit(8, ImageAuthority::ScanPinned, 150)
        .unwrap();
    native.answer(7, 500, 41);
    native.answer(8, 600, 42);
    native.witness(vec![native.row(41, 1, 7, 100, 0)]);
    native.witness(vec![native.row(42, 1, 8, 200, 0)]);
    // SAFETY: DiscoveryRecord contains only integer fields.
    let mut exit_record: p11scope_ebpf_common::DiscoveryRecord = unsafe { std::mem::zeroed() };
    exit_record.hook_ts_ns = 1_500;
    exit_record.pid_tgid = (u64::from(7u32) << 32) | u64::from(7u32);
    exit_record.kind = p11scope_ebpf_common::DISCOVERY_KIND_LEADER_EXIT;
    let receipt = native.stage(NativeBatch::Lifecycle(DiscoveryBatch::scripted(
        native.domain,
        vec![exit_record],
        native.stamps.tick(),
    )));
    assert!(receipt.events.is_empty(), "{:?}", receipt.events);
    native.scene.coordinator.commit_batch(false).unwrap();
    let adapter = &native.scene.coordinator.adapter;
    assert_eq!(adapter.live_id(7), Some(leader), "custody kept");
    assert_eq!(adapter.live_pin(7).unwrap().1, &(7, 500));
    assert!(!adapter.record(leader).unwrap().retired, "no tombstone");
    assert_eq!(
        adapter.live_id(8),
        Some(sibling),
        "the live sibling is untouched"
    );
    let losses = native
        .gap_subjects()
        .iter()
        .filter(|subject| subject.as_str() == "leader task link loss")
        .count();
    assert_eq!(losses, 1, "explicit link loss, recorded once");
    // A replayed exit, an unknown pid, and a truly dead caller add no
    // further link-loss record.
    let receipt = native.stage(NativeBatch::Lifecycle(DiscoveryBatch::scripted(
        native.domain,
        vec![exit_record],
        native.stamps.tick(),
    )));
    assert!(receipt.events.is_empty());
    native.scene.coordinator.commit_batch(false).unwrap();
    assert_eq!(
        native
            .gap_subjects()
            .iter()
            .filter(|subject| subject.as_str() == "leader task link loss")
            .count(),
        1,
        "link loss is recorded once per incarnation"
    );

    // Later EXEC in the next cycle restores useful endpoints.
    native.scene.source.exec(7, 200, "/bin/other");
    let events = native.witness(vec![native.row(41, 2, 7, 1_600, 1)]);
    let [CallerEvent::ExecRetired { old, new }] = events.as_slice() else {
        panic!("EXEC after link loss must recover: {events:?}");
    };
    assert_eq!(*old, leader);
    let successor = *new;
    assert_eq!(native.scene.coordinator.adapter.live_id(7), Some(successor));
    native.scene.project(7, 1_700);
    native.scene.coordinator.commit_batch(false).unwrap();
    native.answer(7, 500, 41);
    native.witness(vec![native.row(41, 2, 7, 1_800, 0)]);
    // The recovery row binds the successor (useful endpoints). Its pair
    // stays count-dropped by the proving row's unbound decision — the
    // pre-existing C7 dropped-pair rule, unchanged by this slice — so
    // the edge reads witnessed, not counted.
    assert_eq!(
        native.scene.coverage(successor),
        UseCoverage::Witnessed { first_ns: 1_800 },
        "the successor serves useful endpoints"
    );
    let census = native.scene.coordinator.registry.witness_census();
    assert_eq!(census.bound, 3, "leader, sibling, and successor rows bind");
    assert_eq!(
        census.unbound.get(&UnboundReason::ExecTransition),
        Some(&1),
        "only the proving row stays unbound"
    );
    assert_eq!(
        native.scene.coverage(leader),
        UseCoverage::Counted {
            since_ns: 100,
            lossy: false,
            pid_exit: false
        },
        "the old image keeps its count"
    );

    // Later EXEC in a later batch (after unrelated work) recovers too.
    let (mut later, leader) = NativeScene::new();
    later.scene.source.spawn(8, 600);
    later
        .scene
        .coordinator
        .adapter
        .admit(8, ImageAuthority::ScanPinned, 150)
        .unwrap();
    later.answer(7, 500, 41);
    later.answer(8, 600, 42);
    later.witness(vec![later.row(41, 1, 7, 100, 0)]);
    let mut exit_record: p11scope_ebpf_common::DiscoveryRecord = unsafe { std::mem::zeroed() };
    exit_record.hook_ts_ns = 1_500;
    exit_record.pid_tgid = (u64::from(7u32) << 32) | u64::from(7u32);
    exit_record.kind = p11scope_ebpf_common::DISCOVERY_KIND_LEADER_EXIT;
    later.stage(NativeBatch::Lifecycle(DiscoveryBatch::scripted(
        later.domain,
        vec![exit_record],
        later.stamps.tick(),
    )));
    later.scene.coordinator.commit_batch(false).unwrap();
    later.witness(vec![later.row(42, 1, 8, 1_550, 0)]);
    later.scene.source.exec(7, 200, "/bin/other");
    let events = later.witness(vec![later.row(41, 2, 7, 1_600, 1)]);
    assert!(
        matches!(events.as_slice(), [CallerEvent::ExecRetired { old, .. }] if *old == leader),
        "EXEC in a later batch must recover: {events:?}"
    );

    // Whole-group death twin: both incarnations exit, the pid is reused
    // by a fresh generation, and a delayed pre-admission EXEC for the
    // old incarnation cannot attach to anything.
    let (mut dead, leader) = NativeScene::new();
    dead.scene.source.spawn(8, 600);
    dead.scene
        .coordinator
        .adapter
        .admit(8, ImageAuthority::ScanPinned, 150)
        .unwrap();
    dead.answer(7, 500, 41);
    dead.witness(vec![dead.row(41, 1, 7, 100, 0)]);
    let proving = dead.row(41, 2, 7, 1_600, 1);
    let delayed = dead.binder_only(vec![proving]);
    assert_eq!(delayed.len(), 1, "one transition captured pre-death");
    dead.scene.source.kill(7);
    dead.scene.source.kill(8);
    let events = dead.scene.coordinator.adapter.reconcile(
        &BTreeSet::new(),
        &mut |_| ImageAuthority::ScanPinned,
        2_000,
    );
    assert_eq!(events.len(), 2, "{events:?}");
    assert!(
        events
            .iter()
            .all(|event| matches!(event, CallerEvent::Exited { .. })),
        "whole-group death exits every incarnation: {events:?}"
    );
    dead.scene
        .coordinator
        .apply_reconcile_events(&events, 2_000);
    dead.scene.coordinator.commit_batch(false).unwrap();
    dead.scene.source.spawn(7, 900);
    let observed: BTreeSet<u32> = [7].into_iter().collect();
    let events = dead.scene.coordinator.adapter.reconcile(
        &observed,
        &mut |_| ImageAuthority::ScanPinned,
        2_100,
    );
    let [CallerEvent::Admitted { id }] = events.as_slice() else {
        panic!("the reused pid admits fresh: {events:?}");
    };
    let fresh = *id;
    assert_ne!(fresh, leader);
    let adapter = &dead.scene.coordinator.adapter;
    let record = adapter.record(fresh).unwrap();
    assert_eq!(record.start_time, Some(900));
    assert_eq!(record.incarnation, 1);
    dead.scene
        .coordinator
        .apply_reconcile_events(&events, 2_100);
    dead.scene.coordinator.commit_batch(false).unwrap();
    assert!(
        dead.scene
            .coordinator
            .registry
            .edges()
            .all(|edge| edge.caller != fresh),
        "the fresh incarnation inherits no history"
    );
    let stale = dead.scene.coordinator.apply_exec_transition(
        delayed[0],
        &mut dead.cookies,
        2_200,
        &mut || Some(2_200),
    );
    assert!(
        stale.is_empty(),
        "a delayed transition for a dead caller attaches nothing: {stale:?}"
    );
    assert_eq!(dead.scene.coordinator.adapter.live_id(7), Some(fresh));
    assert_eq!(dead.scene.coordinator.adapter.len(), 3);

    // Owned-initial-exec acknowledgement happens exactly once: the
    // initial image binds without emitting, the real exec emits one
    // transition, and a replay emits nothing further.
    let (mut once, leader) = NativeScene::new();
    once.answer(7, 500, 41);
    assert!(
        once.binder_only(vec![once.row(41, 1, 7, 100, 0)])
            .is_empty(),
        "the initial image binds; it never transitions"
    );
    let emitted = once.binder_only(vec![once.row(41, 2, 7, 1_100, 1)]);
    assert_eq!(emitted.len(), 1, "the real exec emits one transition");
    assert_eq!(emitted[0].caller(), leader);
    assert!(
        once.binder_only(vec![once.row(41, 2, 7, 1_100, 1)])
            .is_empty(),
        "a replayed proof emits no second transition"
    );
    let events = once.scene.coordinator.apply_exec_transition(
        emitted[0],
        &mut once.cookies,
        1_200,
        &mut || Some(1_200),
    );
    assert!(
        matches!(events.as_slice(), [CallerEvent::ExecRetired { old, .. }] if *old == leader),
        "{events:?}"
    );
    let again = once.scene.coordinator.apply_exec_transition(
        emitted[0],
        &mut once.cookies,
        1_300,
        &mut || Some(1_300),
    );
    assert!(
        again.is_empty(),
        "one successor per ended caller: {again:?}"
    );
    assert_eq!(once.scene.coordinator.adapter.len(), 2);
}

/// H6 stale attribution: a leader exit whose hook predates the live
/// caller's admission is the old image's delayed record, never the
/// live incarnation's link loss — PID equality alone cannot select
/// it. A delayed old-image exit and a reused-PID exit both stay
/// silent; a fresh exit still records exactly once.
#[test]
fn stale_leader_exits_never_cut_a_later_incarnation() {
    fn exit_record(pid: u32, hook_ts_ns: u64) -> p11scope_ebpf_common::DiscoveryRecord {
        // SAFETY: DiscoveryRecord contains only integer fields.
        let mut record: p11scope_ebpf_common::DiscoveryRecord = unsafe { std::mem::zeroed() };
        record.hook_ts_ns = hook_ts_ns;
        record.pid_tgid = (u64::from(pid) << 32) | u64::from(pid);
        record.kind = p11scope_ebpf_common::DISCOVERY_KIND_LEADER_EXIT;
        record
    }
    fn link_losses(native: &NativeScene) -> usize {
        native
            .gap_subjects()
            .iter()
            .filter(|subject| subject.as_str() == "leader task link loss")
            .count()
    }

    // Delayed old-image exit: the hook predates pid 7's admission
    // at 50, so it records nothing on the live incarnation.
    let (mut native, _leader) = NativeScene::new();
    native.answer(7, 500, 41);
    native.witness(vec![native.row(41, 1, 7, 100, 0)]);
    let receipt = native.stage(NativeBatch::Lifecycle(DiscoveryBatch::scripted(
        native.domain,
        vec![exit_record(7, 40)],
        native.stamps.tick(),
    )));
    assert!(receipt.events.is_empty());
    native.scene.coordinator.commit_batch(false).unwrap();
    assert_eq!(link_losses(&native), 0, "a pre-admission exit stays silent");
    // Control: a fresh exit for the live incarnation still records.
    let receipt = native.stage(NativeBatch::Lifecycle(DiscoveryBatch::scripted(
        native.domain,
        vec![exit_record(7, 1_500)],
        native.stamps.tick(),
    )));
    assert!(receipt.events.is_empty());
    native.scene.coordinator.commit_batch(false).unwrap();
    assert_eq!(link_losses(&native), 1, "a fresh exit still records once");

    // Reused PID: pid 7 exits, the pid is reused by a fresh
    // generation admitted at 2,100, and the old image's delayed
    // exit (hook 1,500) lands on nothing.
    let (mut reused, _leader) = NativeScene::new();
    reused.scene.source.kill(7);
    let events = reused.scene.coordinator.adapter.reconcile(
        &BTreeSet::new(),
        &mut |_| ImageAuthority::ScanPinned,
        2_000,
    );
    reused
        .scene
        .coordinator
        .apply_reconcile_events(&events, 2_000);
    reused.scene.coordinator.commit_batch(false).unwrap();
    reused.scene.source.spawn(7, 900);
    reused.scene.source.set_leader_exit_observation(
        7,
        crate::process::leader_exit::LeaderExitObservation::LiveNonleader,
    );
    let observed: BTreeSet<u32> = [7].into_iter().collect();
    let events = reused.scene.coordinator.adapter.reconcile(
        &observed,
        &mut |_| ImageAuthority::ScanPinned,
        2_100,
    );
    let [CallerEvent::Admitted { id }] = events.as_slice() else {
        panic!("the reused pid admits fresh: {events:?}");
    };
    let fresh = *id;
    reused
        .scene
        .coordinator
        .apply_reconcile_events(&events, 2_100);
    reused.scene.coordinator.commit_batch(false).unwrap();
    assert_eq!(reused.scene.coordinator.adapter.live_id(7), Some(fresh));
    let receipt = reused.stage(NativeBatch::Lifecycle(DiscoveryBatch::scripted(
        reused.domain,
        vec![exit_record(7, 1_500)],
        reused.stamps.tick(),
    )));
    assert!(receipt.events.is_empty());
    reused.scene.coordinator.commit_batch(false).unwrap();
    assert_eq!(
        link_losses(&reused),
        0,
        "the old image's delayed exit never cuts the fresh incarnation"
    );
    // Control: a fresh exit for the new incarnation still records.
    let receipt = reused.stage(NativeBatch::Lifecycle(DiscoveryBatch::scripted(
        reused.domain,
        vec![exit_record(7, 2_500)],
        reused.stamps.tick(),
    )));
    assert!(receipt.events.is_empty());
    reused.scene.coordinator.commit_batch(false).unwrap();
    assert_eq!(link_losses(&reused), 1, "a fresh exit still records once");
}

/// H6 stale attribution, same pass: the pass starts at 2_000, the old
/// leader exits (hook 2_050), the pid is reused, ONE reconcile retires
/// the old incarnation and admits the successor, then the held exit
/// stages. The exit predates the successor's admission detection, so
/// it stays silent: no link-loss gap and no tail uncertainty on the
/// successor (the cut's two inputs; only bound callers fill the tail,
/// and scripted scenes cannot bind, so the gap is the discriminating
/// half). A pass-start boundary accepts this exit.
#[test]
fn same_pass_reuse_admission_refuses_the_old_exit() {
    fn exit_record(pid: u32, hook_ts_ns: u64) -> p11scope_ebpf_common::DiscoveryRecord {
        // SAFETY: DiscoveryRecord contains only integer fields.
        let mut record: p11scope_ebpf_common::DiscoveryRecord = unsafe { std::mem::zeroed() };
        record.hook_ts_ns = hook_ts_ns;
        record.pid_tgid = (u64::from(pid) << 32) | u64::from(pid);
        record.kind = p11scope_ebpf_common::DISCOVERY_KIND_LEADER_EXIT;
        record
    }
    fn link_losses(native: &NativeScene) -> usize {
        native
            .gap_subjects()
            .iter()
            .filter(|subject| subject.as_str() == "leader task link loss")
            .count()
    }

    let (mut reused, _leader) = NativeScene::new();
    reused.scene.source.kill(7);
    reused.scene.source.spawn(7, 900);
    reused.scene.source.set_leader_exit_observation(
        7,
        crate::process::leader_exit::LeaderExitObservation::LiveNonleader,
    );
    let observed: BTreeSet<u32> = [7].into_iter().collect();
    let events = reused.scene.coordinator.adapter.reconcile_detected(
        &observed,
        &mut |_| ImageAuthority::ScanPinned,
        2_000,
        &mut || Some(2_100),
    );
    let [CallerEvent::Reused { new, .. }] = events.as_slice() else {
        panic!("one pass retires the old incarnation and admits the reuse: {events:?}");
    };
    let fresh = *new;
    let record = reused.scene.coordinator.adapter.record(fresh).unwrap();
    assert_eq!(
        record.first_seen_ns, 2_000,
        "the pass clock stamps first-seen"
    );
    assert_eq!(
        record.admitted_ns, 2_100,
        "detection time stamps the admission boundary"
    );
    reused
        .scene
        .coordinator
        .apply_reconcile_events(&events, 2_000);
    reused.scene.coordinator.commit_batch(false).unwrap();
    assert_eq!(reused.scene.coordinator.adapter.live_id(7), Some(fresh));
    let receipt = reused.stage(NativeBatch::Lifecycle(DiscoveryBatch::scripted(
        reused.domain,
        vec![exit_record(7, 2_050)],
        reused.stamps.tick(),
    )));
    assert!(receipt.events.is_empty());
    reused.scene.coordinator.commit_batch(false).unwrap();
    assert_eq!(
        link_losses(&reused),
        0,
        "the same-pass old exit stays silent"
    );
    assert!(
        !reused.scene.coordinator.semantic_tail.tail_uncertain.contains(&fresh),
        "no false semantic cut fences the successor"
    );
    // Control: a fresh exit for the successor still records.
    let receipt = reused.stage(NativeBatch::Lifecycle(DiscoveryBatch::scripted(
        reused.domain,
        vec![exit_record(7, 2_500)],
        reused.stamps.tick(),
    )));
    assert!(receipt.events.is_empty());
    reused.scene.coordinator.commit_batch(false).unwrap();
    assert_eq!(link_losses(&reused), 1, "a fresh exit still records once");
}

/// H6 stale attribution, turnover during reconciliation (F7a):
/// two incarnations admitted in one sweep each stamp after their
/// own validation. Pid 7 reuses and pid 8 exec-changes; the sweep
/// meets 7 first (2100) then 8 (2200). An old exit for pid 8 at
/// 2150 predates 8's admission and stays silent; a fresh exit at
/// 2500 still records. A sweep-start sample shared across both
/// admissions cuts the successor (link loss 1 vs 0).
#[test]
fn turnover_during_reconciliation_stamps_each_admission_after_its_validation() {
    fn exit_record(pid: u32, hook_ts_ns: u64) -> p11scope_ebpf_common::DiscoveryRecord {
        // SAFETY: DiscoveryRecord contains only integer fields.
        let mut record: p11scope_ebpf_common::DiscoveryRecord = unsafe { std::mem::zeroed() };
        record.hook_ts_ns = hook_ts_ns;
        record.pid_tgid = (u64::from(pid) << 32) | u64::from(pid);
        record.kind = p11scope_ebpf_common::DISCOVERY_KIND_LEADER_EXIT;
        record
    }
    fn link_losses(native: &NativeScene) -> usize {
        native
            .gap_subjects()
            .iter()
            .filter(|subject| subject.as_str() == "leader task link loss")
            .count()
    }

    let (mut scene, _leader) = NativeScene::new();
    scene.scene.source.spawn(8, 600);
    scene.scene.source.set_leader_exit_observation(
        8,
        crate::process::leader_exit::LeaderExitObservation::LiveNonleader,
    );
    let observed8: BTreeSet<u32> = [7, 8].into_iter().collect();
    let events = scene.scene.coordinator.adapter.reconcile(
        &observed8,
        &mut |_| ImageAuthority::ScanPinned,
        100,
    );
    scene.scene.coordinator.apply_reconcile_events(&events, 100);
    scene.scene.coordinator.commit_batch(false).unwrap();
    // Mid-sweep turnover: pid 7 reuses (new generation), pid 8
    // execs (same generation, new image). The sweep meets 7 first.
    scene.scene.source.kill(7);
    scene.scene.source.spawn(7, 900);
    scene.scene.source.set_leader_exit_observation(
        7,
        crate::process::leader_exit::LeaderExitObservation::LiveNonleader,
    );
    scene.scene.source.exec(8, 200, "/bin/driver2");
    let observed: BTreeSet<u32> = [7, 8].into_iter().collect();
    // The detection clock advances mid-sweep: pid 7's successor
    // stamps 2100, pid 8's 2200.
    let mut stamps = [2_100, 2_200].into_iter();
    let events = scene.scene.coordinator.adapter.reconcile_detected(
        &observed,
        &mut |_| ImageAuthority::ScanPinned,
        2_000,
        &mut || stamps.next(),
    );
    assert_eq!(events.len(), 2, "{events:?}");
    let [first, second] = events.as_slice() else {
        panic!("two successors admit in sweep order: {events:?}");
    };
    let (fresh7, fresh8) = match (first, second) {
        (CallerEvent::Reused { new: fresh7, .. }, CallerEvent::ExecRetired { new: fresh8, .. }) => {
            (*fresh7, *fresh8)
        }
        _ => panic!("pid 7 reuses first, pid 8 execs second: {events:?}"),
    };
    let record7 = scene.scene.coordinator.adapter.record(fresh7).unwrap();
    let record8 = scene.scene.coordinator.adapter.record(fresh8).unwrap();
    assert_eq!(
        record7.admitted_ns, 2_100,
        "the first admission stamps its own detection"
    );
    assert_eq!(
        record8.admitted_ns, 2_200,
        "the mid-sweep admission stamps after its own validation, not the sweep start"
    );
    scene
        .scene
        .coordinator
        .apply_reconcile_events(&events, 2_000);
    scene.scene.coordinator.commit_batch(false).unwrap();
    // The pid-8 successor was detected after pid 7's, so an exit
    // at 2150 predates its admission and stays silent.
    let receipt = scene.stage(NativeBatch::Lifecycle(DiscoveryBatch::scripted(
        scene.domain,
        vec![exit_record(8, 2_150)],
        scene.stamps.tick(),
    )));
    assert!(receipt.events.is_empty());
    scene.scene.coordinator.commit_batch(false).unwrap();
    assert_eq!(
        link_losses(&scene),
        0,
        "the mid-sweep old exit stays silent"
    );
    // Control: a fresh exit for the successor still records.
    let receipt = scene.stage(NativeBatch::Lifecycle(DiscoveryBatch::scripted(
        scene.domain,
        vec![exit_record(8, 2_500)],
        scene.stamps.tick(),
    )));
    assert!(receipt.events.is_empty());
    scene.scene.coordinator.commit_batch(false).unwrap();
    assert_eq!(link_losses(&scene), 1, "a fresh exit still records once");
}

/// H6 stale attribution, detection-clock failure (F7a): when the
/// per-incarnation stamp cannot read the clock, the incarnation
/// stamps zero (the guard never filters it) and the coordinator
/// takes the gap fallback explicitly — never a silent pass-start
/// stamp. Exits then record unfiltered with one unvalidated-clocks
/// gap.
#[test]
fn detection_clock_failure_takes_the_gap_fallback_explicitly() {
    fn exit_record(pid: u32, hook_ts_ns: u64) -> p11scope_ebpf_common::DiscoveryRecord {
        // SAFETY: DiscoveryRecord contains only integer fields.
        let mut record: p11scope_ebpf_common::DiscoveryRecord = unsafe { std::mem::zeroed() };
        record.hook_ts_ns = hook_ts_ns;
        record.pid_tgid = (u64::from(pid) << 32) | u64::from(pid);
        record.kind = p11scope_ebpf_common::DISCOVERY_KIND_LEADER_EXIT;
        record
    }

    let (mut scene, _leader) = NativeScene::new();
    scene.scene.source.kill(7);
    scene.scene.source.spawn(7, 900);
    scene.scene.source.set_leader_exit_observation(
        7,
        crate::process::leader_exit::LeaderExitObservation::LiveNonleader,
    );
    let observed: BTreeSet<u32> = [7].into_iter().collect();
    let events = scene.scene.coordinator.adapter.reconcile_detected(
        &observed,
        &mut |_| ImageAuthority::ScanPinned,
        2_000,
        &mut || None,
    );
    let [CallerEvent::Reused { new, .. }] = events.as_slice() else {
        panic!("the reuse admits despite the clock failure: {events:?}");
    };
    let fresh = *new;
    let record = scene.scene.coordinator.adapter.record(fresh).unwrap();
    assert_eq!(
        record.admitted_ns, 0,
        "clock failure stamps zero, never the silent pass-start 2000"
    );
    assert!(
        scene
            .scene
            .coordinator
            .adapter
            .take_detection_clock_failed(),
        "the failure flag is set for the coordinator"
    );
    // Production takes the gap fallback explicitly here.
    scene.scene.coordinator.leader_exit.exit_clocks_comparable = false;
    scene
        .scene
        .coordinator
        .apply_reconcile_events(&events, 2_000);
    scene.scene.coordinator.commit_batch(false).unwrap();
    let receipt = scene.stage(NativeBatch::Lifecycle(DiscoveryBatch::scripted(
        scene.domain,
        vec![exit_record(7, 100)],
        scene.stamps.tick(),
    )));
    assert!(receipt.events.is_empty());
    scene.scene.coordinator.commit_batch(false).unwrap();
    let subjects = scene.gap_subjects();
    assert_eq!(
        subjects
            .iter()
            .filter(|subject| subject.as_str() == "leader task link loss")
            .count(),
        1,
        "the exit records unfiltered: {subjects:?}"
    );
    assert_eq!(
        subjects
            .iter()
            .filter(|subject| subject.as_str() == "leader-exit clocks unvalidated")
            .count(),
        1,
        "one gap notes the unvalidated clocks: {subjects:?}"
    );
}

/// H6 stale attribution, exec successor: the native transition path
/// admits with a fresh boundary already, so a pre-transition exit
/// stays silent and a fresh one records. Pins the exec path while
/// the scan path moves to detection time.
#[test]
fn exec_successor_admission_refuses_the_pre_transition_exit() {
    fn exit_record(pid: u32, hook_ts_ns: u64) -> p11scope_ebpf_common::DiscoveryRecord {
        // SAFETY: DiscoveryRecord contains only integer fields.
        let mut record: p11scope_ebpf_common::DiscoveryRecord = unsafe { std::mem::zeroed() };
        record.hook_ts_ns = hook_ts_ns;
        record.pid_tgid = (u64::from(pid) << 32) | u64::from(pid);
        record.kind = p11scope_ebpf_common::DISCOVERY_KIND_LEADER_EXIT;
        record
    }
    fn link_losses(native: &NativeScene) -> usize {
        native
            .gap_subjects()
            .iter()
            .filter(|subject| subject.as_str() == "leader task link loss")
            .count()
    }

    let (mut native, leader) = NativeScene::new();
    native.answer(7, 500, 41);
    assert!(
        native
            .binder_only(vec![native.row(41, 1, 7, 100, 0)])
            .is_empty(),
        "the initial image binds; it never transitions"
    );
    let emitted = native.binder_only(vec![native.row(41, 2, 7, 1_100, 1)]);
    assert_eq!(emitted.len(), 1, "the real exec emits one transition");
    let events = native.scene.coordinator.apply_exec_transition(
        emitted[0],
        &mut native.cookies,
        1_200,
        &mut || Some(1_200),
    );
    let [CallerEvent::ExecRetired { old, new }] = events.as_slice() else {
        panic!("the transition retires the old incarnation: {events:?}");
    };
    assert_eq!(*old, leader);
    let fresh = *new;
    native
        .scene
        .coordinator
        .apply_reconcile_events(&events, 1_200);
    native.scene.coordinator.commit_batch(false).unwrap();
    assert_eq!(native.scene.coordinator.adapter.live_id(7), Some(fresh));
    let receipt = native.stage(NativeBatch::Lifecycle(DiscoveryBatch::scripted(
        native.domain,
        vec![exit_record(7, 1_100)],
        native.stamps.tick(),
    )));
    assert!(receipt.events.is_empty());
    native.scene.coordinator.commit_batch(false).unwrap();
    assert_eq!(
        link_losses(&native),
        0,
        "the pre-transition exit stays silent"
    );
    assert!(
        !native.scene.coordinator.semantic_tail.tail_uncertain.contains(&fresh),
        "no false semantic cut fences the successor"
    );
    // Control: a fresh exit for the successor still records.
    let receipt = native.stage(NativeBatch::Lifecycle(DiscoveryBatch::scripted(
        native.domain,
        vec![exit_record(7, 1_500)],
        native.stamps.tick(),
    )));
    assert!(receipt.events.is_empty());
    native.scene.coordinator.commit_batch(false).unwrap();
    assert_eq!(link_losses(&native), 1, "a fresh exit still records once");
}

/// H6 stale attribution, native retained successor (F7a): the
/// supplied `now_ns` may be a stale pass-start stamp, so admission
/// samples the detection clock after validation instead. A clock
/// failure stamps zero and takes the gap fallback explicitly
/// through the commit path — before subsequent exit attribution.
#[test]
fn native_successor_admission_samples_detection_after_validation() {
    fn exit_record(pid: u32, hook_ts_ns: u64) -> p11scope_ebpf_common::DiscoveryRecord {
        // SAFETY: DiscoveryRecord contains only integer fields.
        let mut record: p11scope_ebpf_common::DiscoveryRecord = unsafe { std::mem::zeroed() };
        record.hook_ts_ns = hook_ts_ns;
        record.pid_tgid = (u64::from(pid) << 32) | u64::from(pid);
        record.kind = p11scope_ebpf_common::DISCOVERY_KIND_LEADER_EXIT;
        record
    }

    // Earlier supplied timestamp: the boundary is the fresh
    // detection sample, never the stale pass-start stamp.
    let (mut stale, _leader) = NativeScene::new();
    stale.answer(7, 500, 41);
    assert!(
        stale
            .binder_only(vec![stale.row(41, 1, 7, 100, 0)])
            .is_empty()
    );
    let emitted = stale.binder_only(vec![stale.row(41, 2, 7, 1_100, 1)]);
    let events = stale.scene.coordinator.apply_exec_transition(
        emitted[0],
        &mut stale.cookies,
        1_200,
        &mut || Some(5_000),
    );
    let [CallerEvent::ExecRetired { new, .. }] = events.as_slice() else {
        panic!("the transition must commit: {events:?}");
    };
    let record = stale
        .scene
        .coordinator
        .adapter
        .record(*new)
        .expect("the successor is recorded");
    assert_eq!(
        record.admitted_ns, 5_000,
        "detection sampled after validation, not the stale supplied 1200"
    );
    assert_eq!(
        record.first_seen_ns, 1_200,
        "scan-window semantics keep the supplied stamp"
    );

    // Clock failure: zero stamp plus the explicit gap fallback,
    // propagated by the commit path itself — then the old exit
    // records unfiltered, never silently suppressed.
    let (mut failed, _leader) = NativeScene::new();
    failed.answer(7, 500, 41);
    assert!(
        failed
            .binder_only(vec![failed.row(41, 1, 7, 100, 0)])
            .is_empty()
    );
    let emitted = failed.binder_only(vec![failed.row(41, 2, 7, 1_100, 1)]);
    let events = failed.scene.coordinator.apply_exec_transition(
        emitted[0],
        &mut failed.cookies,
        1_200,
        &mut || None,
    );
    let [CallerEvent::ExecRetired { new, .. }] = events.as_slice() else {
        panic!("admission still commits on clock failure: {events:?}");
    };
    let record = failed
        .scene
        .coordinator
        .adapter
        .record(*new)
        .expect("the successor is recorded");
    assert_eq!(
        record.admitted_ns, 0,
        "clock failure stamps zero, never the silent pass-start 1200"
    );
    assert!(
        !failed.scene.coordinator.leader_exit.exit_clocks_comparable,
        "the commit path propagates the failure into the gap fallback"
    );
    failed
        .scene
        .coordinator
        .apply_reconcile_events(&events, 1_200);
    failed.scene.coordinator.commit_batch(false).unwrap();
    let receipt = failed.stage(NativeBatch::Lifecycle(DiscoveryBatch::scripted(
        failed.domain,
        vec![exit_record(7, 100)],
        failed.stamps.tick(),
    )));
    assert!(receipt.events.is_empty());
    failed.scene.coordinator.commit_batch(false).unwrap();
    let subjects = failed.gap_subjects();
    assert_eq!(
        subjects
            .iter()
            .filter(|subject| subject.as_str() == "leader task link loss")
            .count(),
        1,
        "the exit records unfiltered: {subjects:?}"
    );
    assert_eq!(
        subjects
            .iter()
            .filter(|subject| subject.as_str() == "leader-exit clocks unvalidated")
            .count(),
        1,
        "one gap notes the unvalidated clocks: {subjects:?}"
    );
}

/// The live clock test's oracle as a helper: identical namespaces
/// plus a zero monotonic offset read comparable, anything else
/// (or anything unreadable) reads unvalidated. Fully absent files
/// compare: no time namespaces, one origin (a `CONFIG_TIME_NS=n`
/// kernel exposes none of them).
///
/// The oracle keeps its own verdict (including its lenient offsets
/// scan) so it stays an independent cross-check of production's
/// strict parse; it shares only the read classification
/// ([`TimeNsRead`](crate::attach::TimeNsRead): exactly `ENOENT`
/// reads absent).
fn oracle_clock_verdict(
    active: crate::attach::TimeNsRead<&std::path::PathBuf>,
    children: crate::attach::TimeNsRead<&std::path::PathBuf>,
    offsets: crate::attach::TimeNsRead<&str>,
) -> bool {
    use crate::attach::TimeNsRead::{Absent, Present, Unreadable};
    if matches!((&active, &children, &offsets), (Absent, Absent, Absent)) {
        return true;
    }
    if matches!(
        (&active, &children, &offsets),
        (Unreadable, _, _)
            | (_, Unreadable, _)
            | (_, _, Unreadable)
            | (Absent, _, _)
            | (_, Absent, _)
            | (_, _, Absent)
    ) {
        return false;
    }
    let (Present(active), Present(children), Present(offsets)) = (active, children, offsets) else {
        unreachable!("every non-present shape returned above");
    };
    if active != children {
        return false;
    }
    offsets
        .lines()
        .find_map(|line| {
            let mut fields = line.split_whitespace();
            if fields.next()? != "monotonic" {
                return None;
            }
            let (sec, nsec) = (fields.next()?, fields.next()?);
            Some(sec.parse::<i64>().ok()? == 0 && nsec.parse::<i64>().ok()? == 0)
        })
        .unwrap_or(false)
}

/// The oracle's inputs under a `/proc/self`-shaped root, read through
/// the shared readers (exactly `ENOENT` reads absent). The live test
/// passes `/proc/self`; the wiring test passes an empty dir, which
/// reads exactly like a `CONFIG_TIME_NS=n` kernel.
fn oracle_clock_inputs_under(
    root: &std::path::Path,
) -> (
    crate::attach::TimeNsRead<std::path::PathBuf>,
    crate::attach::TimeNsRead<std::path::PathBuf>,
    crate::attach::TimeNsRead<String>,
) {
    let path = |leaf: &str| {
        root.join(leaf)
            .to_str()
            .expect("test proc roots are UTF-8")
            .to_string()
    };
    (
        crate::attach::read_ns_link(&path("ns/time")),
        crate::attach::read_ns_link(&path("ns/time_for_children")),
        crate::attach::read_ns_offsets(&path("timens_offsets")),
    )
}
