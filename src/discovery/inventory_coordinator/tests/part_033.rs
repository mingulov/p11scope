
#[test]
fn automatic_exec_failed_exec_preserves_live_call() {
    use crate::inspect_system::demotion_retirement_producer_tests::OwnedStoppedChild;

    // A failed exec emits no lifecycle record: the producer hooks
    // sched_process_exec, which fires only after the new image
    // installs. At the coordinator the failure is covered absence
    // — complete drains carrying no record, an unchanged image,
    // continued same-image use — and the live call continues
    // exactly: no successor, no cut, no rearm; the in-flight
    // return still matches and following complete calls remain
    // positive. Leader and nonleader attempts are indistinguishable
    // here (rows and records key callers by tgid); the nonleader
    // leg adds sibling exec activity to prove per-tgid isolation.

    // Leader attempt, covered absence: the call entered before the
    // attempt completes on the original caller, and following
    // calls stay positive.
    {
        let (mut native, caller) = NativeScene::boxed();
        native.answer(7, 500, 41);
        assert!(
            native
                .witness(vec![native.row(41, 1, 7, 100, 0)])
                .is_empty()
        );
        assert_eq!(
            native.scene.coverage(caller),
            UseCoverage::Counted {
                since_ns: 100,
                lossy: false,
                pid_exit: false
            },
            "the entered call binds and counts"
        );
        // The failed exec: a complete drain carrying no record for
        // this tgid — covered absence, not missing data.
        let receipt = native.stage(NativeBatch::Lifecycle(DiscoveryBatch::scripted(
            native.domain,
            Vec::new(),
            native.stamps.tick(),
        )));
        assert!(receipt.events.is_empty(), "{:?}", receipt.events);
        native.scene.coordinator.commit_batch(false).unwrap();
        // The in-flight return still matches the original caller.
        native.counts_read(Vec::new(), vec![(41, 1, 0, 5)]);
        native.scene.coordinator.commit_batch(false).unwrap();
        let edge = native
            .scene
            .coordinator
            .registry
            .edges()
            .find(|edge| edge.caller == caller)
            .expect("the live call keeps its edge");
        assert_eq!(edge.entry_count, 5, "the return lands on the original");
        assert_eq!(
            native.scene.coverage(caller),
            UseCoverage::Counted {
                since_ns: 100,
                lossy: false,
                pid_exit: false
            }
        );
        // Following complete calls remain positive.
        assert!(
            native
                .witness(vec![native.row(41, 1, 7, 300, 0)])
                .is_empty()
        );
        native.counts_read(Vec::new(), vec![(41, 1, 0, 9)]);
        native.scene.coordinator.commit_batch(false).unwrap();
        let edge = native
            .scene
            .coordinator
            .registry
            .edges()
            .find(|edge| edge.caller == caller)
            .expect("the live call keeps its edge");
        assert_eq!(edge.entry_count, 9);
        assert_eq!(edge.mapping, MappingState::Mapped, "no cut");
        assert_eq!(native.scene.coordinator.adapter.live_id(7), Some(caller));
        assert_eq!(native.scene.coordinator.adapter.len(), 1, "no successor");
        assert!(
            native.scene.coordinator.successor.pending_successors.is_empty(),
            "no rearm"
        );
        assert!(
            native
                .scene
                .coordinator
                .binder
                .take_transitions()
                .is_empty(),
            "no ended-incarnation proof"
        );
    }

    // Nonleader attempt with sibling exec activity: our tgid shows
    // covered absence while a sibling really execs. Our live call
    // continues untouched; only the sibling's old proof is refused.
    {
        let (mut native, caller) = NativeScene::boxed();
        native.scene.source.spawn(8, 600);
        let sibling = native
            .scene
            .coordinator
            .adapter
            .admit(8, ImageAuthority::ScanPinned, 150)
            .unwrap();
        native.answer(7, 500, 41);
        native.answer(8, 600, 42);
        assert!(
            native
                .witness(vec![native.row(41, 1, 7, 100, 0)])
                .is_empty()
        );
        assert!(
            native
                .witness(vec![native.row(42, 1, 8, 200, 0)])
                .is_empty()
        );
        // SAFETY: DiscoveryRecord contains only integer fields.
        let mut exec_record: p11scope_ebpf_common::DiscoveryRecord = unsafe { std::mem::zeroed() };
        exec_record.hook_ts_ns = 250;
        exec_record.pid_tgid = (u64::from(8u32) << 32) | u64::from(8u32);
        exec_record.kind = p11scope_ebpf_common::DISCOVERY_KIND_EXEC;
        let receipt = native.stage(NativeBatch::Lifecycle(DiscoveryBatch::scripted(
            native.domain,
            vec![exec_record],
            native.stamps.tick(),
        )));
        assert!(receipt.events.is_empty(), "{:?}", receipt.events);
        native.scene.coordinator.commit_batch(false).unwrap();
        // Our in-flight return still matches; following calls stay
        // positive, exactly as in the leader leg.
        native.counts_read(Vec::new(), vec![(41, 1, 0, 5)]);
        native.scene.coordinator.commit_batch(false).unwrap();
        assert!(
            native
                .witness(vec![native.row(41, 1, 7, 300, 0)])
                .is_empty()
        );
        native.counts_read(Vec::new(), vec![(41, 1, 0, 9)]);
        native.scene.coordinator.commit_batch(false).unwrap();
        let edge = native
            .scene
            .coordinator
            .registry
            .edges()
            .find(|edge| edge.caller == caller)
            .expect("the live call keeps its edge");
        assert_eq!(edge.entry_count, 9);
        assert_eq!(
            native.scene.coverage(caller),
            UseCoverage::Counted {
                since_ns: 100,
                lossy: false,
                pid_exit: false
            }
        );
        // Control: the sibling's record landed — a new proof for
        // the sibling is refused — while its established row
        // attribution continues: a bare hint never evicts it.
        {
            use crate::discovery::native_binding::CallerLookup;
            let coordinator = &native.scene.coordinator;
            let lookup = &coordinator.adapter as &dyn CallerLookup<(u32, u64)>;
            assert!(
                matches!(
                    coordinator.binder.sight_current_binding(
                        CurrentBindingRequest {
                            caller: sibling,
                            pid: 8,
                            image: DomainCookie::scripted(native.domain, 42),
                            exec_id: 1,
                        },
                        lookup,
                        &mut native.cookies,
                    ),
                    Err(UnboundReason::ExecAfterAdmission)
                ),
                "the sibling record refuses new sibling proofs"
            );
        }
        assert!(
            native
                .witness(vec![native.row(42, 1, 8, 400, 0)])
                .is_empty()
        );
        let census = native.scene.coordinator.registry.witness_census();
        assert_eq!(
            census.bound, 4,
            "established attribution continues: {census:?}"
        );
        assert!(
            census.unbound.is_empty(),
            "a hint alone unbinds nothing established: {census:?}"
        );
        assert_eq!(native.scene.coordinator.adapter.live_id(7), Some(caller));
        assert_eq!(native.scene.coordinator.adapter.live_id(8), Some(sibling));
        assert_eq!(native.scene.coordinator.adapter.len(), 2, "no successor");
        assert!(
            native.scene.coordinator.successor.pending_successors.is_empty(),
            "no rearm"
        );
        assert!(
            native
                .scene
                .coordinator
                .binder
                .take_transitions()
                .is_empty(),
            "a hint alone proves no ended incarnation"
        );
    }

    // Real failed execve in both the leader and a nonleader thread:
    // execve returns, the image never changes, no record exists.
    // Against real custody the coordinator mints no phantom
    // successor and cuts nothing.
    {
        let dir = tempfile::tempdir().unwrap();
        std::fs::write(
            dir.path().join("fail-exec.c"),
            r#"#define _GNU_SOURCE
#include <errno.h>
#include <pthread.h>
#include <signal.h>
#include <unistd.h>
static void *try_exec(void *arg) {
    (void)arg;
    char *const argv[] = {"/x", NULL};
    char *const envp[] = {NULL};
    execve("/nonexistent-p11scope-failed-exec", argv, envp);
    return (void *)(long)errno;
}
int main(void) {
    pthread_t tid;
    if (pthread_create(&tid, NULL, try_exec, NULL) != 0) return 2;
    void *thread_errno = 0;
    pthread_join(tid, &thread_errno);
    char *const argv[] = {"/x", NULL};
    char *const envp[] = {NULL};
    execve("/nonexistent-p11scope-failed-exec", argv, envp);
    int main_errno = errno;
    if (thread_errno == 0 || main_errno == 0) return 3;
    kill(getpid(), SIGSTOP);
    for (;;) pause();
}
"#,
        )
        .unwrap();
        let bin = gcc(
            dir.path(),
            "fail-exec",
            &dir.path().join("fail-exec.c"),
            &["-O2", "-Wall", "-Wextra", "-Werror", "-pthread"],
            &[],
        );
        let mut command = std::process::Command::new(&bin);
        let child = OwnedStoppedChild::spawn_stopped(&mut command, |_| {});
        let pid = child.id();
        let fixture = tempfile::tempdir().unwrap();
        std::fs::write(fixture.path().join("cgroup.procs"), format!("{pid}\n")).unwrap();
        let mut coordinator = boxed_cgroup_coordinator(fixture.path(), Vec::new());
        let admitted = cgroup_pass(
            &mut coordinator,
            CgroupWalkState::default(),
            CgroupWalkLimits::default(),
            1_000,
        );
        assert_eq!(admitted.admitted, 1);
        let caller = coordinator.adapter.live_id(pid).unwrap();
        let before = coordinator.adapter.record(caller).unwrap().clone();
        // Rows plus a covered-absence drain against real custody
        // retire nothing.
        let domain = NativeDomainId::mint();
        let mut identity = OneTicket { domain, ticket: 41 };
        coordinator
            .binder
            .note_exec_coverage(ExecCoverage::scripted(domain, 0));
        let stamps = Stamps::from(before.first_seen_ns);
        let object = AttachObjectId::scripted(0);
        assert!(
            stage_os_rows(
                &mut coordinator,
                &mut identity,
                &stamps,
                domain,
                vec![WitnessRow::scripted(
                    domain,
                    41,
                    1,
                    object,
                    EndpointId(0),
                    pid,
                    before.first_seen_ns + 100
                )],
                before.first_seen_ns + 10,
            )
            .is_empty()
        );
        let receipt = coordinator.stage_native(
            NativeBatch::Lifecycle(DiscoveryBatch::scripted(domain, Vec::new(), stamps.tick())),
            &mut identity,
            before.first_seen_ns + 20,
        );
        assert!(receipt.events.is_empty(), "{:?}", receipt.events);
        coordinator.commit_batch(false).unwrap();
        assert_eq!(coordinator.adapter.live_id(pid), Some(caller));
        assert_eq!(coordinator.adapter.len(), 1, "no successor");
        assert!(coordinator.successor.pending_successors.is_empty(), "no rearm");
        assert!(
            coordinator.binder.take_transitions().is_empty(),
            "no ended-incarnation proof"
        );
        let after = coordinator.adapter.record(caller).unwrap();
        assert_eq!(after.start_time, before.start_time);
        assert_eq!(after.exe, before.exe, "the failed exec changed no image");
        assert!(!after.retired, "no cut");
    }

    // Successful twin: the same live call with real proof retires
    // instead — old live operations end frozen, and a new instance
    // recovers.
    {
        let (mut native, caller) = NativeScene::boxed();
        native.answer(7, 500, 41);
        assert!(
            native
                .witness(vec![native.row(41, 1, 7, 100, 0)])
                .is_empty()
        );
        native.scene.source.exec(7, 200, "/bin/other");
        let events = native.witness(vec![native.row(41, 2, 7, 1_600, 1)]);
        let [CallerEvent::ExecRetired { old, new }] = events.as_slice() else {
            panic!("real proof must recover: {events:?}");
        };
        assert_eq!(*old, caller);
        let successor = *new;
        let old_edge = native
            .scene
            .coordinator
            .registry
            .edges()
            .find(|edge| edge.caller == caller)
            .expect("the old edge stays retained");
        assert_eq!(
            old_edge.mapping,
            MappingState::Ended,
            "the cut ends old use"
        );
        assert_eq!(old_edge.entry_count, 1);
        // A late count of the old program is its own: the key holds the
        // exec number. The successor does not move.
        native.counts_read(Vec::new(), vec![(41, 1, 0, 9)]);
        native.scene.coordinator.commit_batch(false).unwrap();
        let old_edge = native
            .scene
            .coordinator
            .registry
            .edges()
            .find(|edge| edge.caller == caller)
            .expect("the old edge stays retained");
        assert_eq!(old_edge.entry_count, 9);
        assert!(
            native
                .scene
                .coordinator
                .registry
                .edges()
                .all(|edge| edge.caller != successor),
            "the old program's calls invent no successor edge"
        );
        // The new instance recovers: project its modules, then it
        // binds, then counts growth.
        native.scene.project(7, 1_700);
        native.scene.coordinator.commit_batch(false).unwrap();
        native.answer(7, 500, 41);
        assert!(
            native
                .witness(vec![native.row(41, 2, 7, 1_800, 0)])
                .is_empty()
        );
        assert!(
            matches!(
                native.scene.coverage(successor),
                UseCoverage::Counted { lossy: false, .. }
            ),
            "the successor serves useful endpoints"
        );
        let endpoint = native.scene.delta.endpoints[0];
        let mut growth =
            WitnessRow::scripted(native.domain, 41, 2, endpoint.object, endpoint.id, 7, 1_900);
        growth.entry_count = 2;
        assert!(native.witness(vec![growth]).is_empty());
        let successor_edge = native
            .scene
            .coordinator
            .registry
            .edges()
            .find(|edge| edge.caller == successor)
            .expect("the successor has an edge");
        assert_eq!(
            successor_edge.entry_count, 2,
            "the proving read and the growth after it"
        );
        assert_eq!(
            native.scene.coverage(successor),
            UseCoverage::Counted {
                since_ns: 1_071,
                lossy: false,
                pid_exit: false
            },
            "the new instance recovers counted use from the proving read"
        );
    }
}

#[test]
fn a_row_naming_another_object_for_its_endpoint_never_stages() {
    let (mut native, caller) = NativeScene::new();
    native.answer(7, 500, 41);
    let endpoint = native.scene.delta.endpoints[0];
    let row = WitnessRow::scripted(
        native.domain,
        41,
        1,
        crate::discovery::inventory_attach_set::AttachObjectId::scripted(
            endpoint.object.index() + 1,
        ),
        endpoint.id,
        7,
        100,
    );
    native.witness(vec![row]);
    assert!(!native.scene.coverage(caller).is_witnessed());
    assert_eq!(native.module_unbound(), None);
    assert!(
        native
            .gap_subjects()
            .contains(&"native witness without a module".to_string())
    );
}

#[test]
fn a_transition_for_a_caller_the_scan_lane_already_retired_changes_nothing() {
    let (mut native, caller) = NativeScene::new();
    native.answer(7, 500, 41);
    let first = native.row(41, 1, 7, 100, 0);
    native.witness(vec![first]);
    // The later image's row is read while the caller is still live ...
    let later = native.row(41, 2, 7, 1_100, 1);
    native.read(vec![later]);
    // ... then the scan lane sees the exe change and splits first.
    native.scene.source.exec(7, 200, "/bin/other");
    let observed: BTreeSet<u32> = [7].into_iter().collect();
    let events = native.scene.coordinator.adapter.reconcile(
        &observed,
        &mut |_| ImageAuthority::ScanPinned,
        1_200,
    );
    let [CallerEvent::ExecRetired { new: successor, .. }] = events.as_slice() else {
        panic!("{events:?}");
    };
    let successor = *successor;
    let mut native_events = native.drain().events;
    native_events.extend(native.read(Vec::new()).events);
    assert!(native_events.is_empty(), "{native_events:?}");
    let adapter = &native.scene.coordinator.adapter;
    assert!(adapter.record(caller).unwrap().retired);
    assert_eq!(adapter.live_id(7), Some(successor));
    assert_eq!(adapter.len(), 2, "no extra incarnation was minted");
}

#[test]
fn an_owner_whose_caller_already_retired_gets_no_exec_proof() {
    let mut coordinator = coordinator();
    let pid = std::process::id();
    let now = crate::discovery::caller_registry::now_ns();
    let caller = coordinator
        .test_open_native_owner(pid, fixture_image(pid).unwrap(), &mut FixtureImages, now)
        .unwrap();
    let domain = NativeDomainId::mint();
    let mut identity = OneTicket { domain, ticket: 41 };
    let object = crate::discovery::inventory_attach_set::AttachObjectId::scripted(0);
    let stamps = Stamps::from(now);
    coordinator
        .binder
        .note_exec_coverage(ExecCoverage::scripted(domain, 0));
    let read = |rows: Vec<WitnessRow>| stamps.read(domain, rows);
    let drain = || stamps.drain(domain);
    let bound = WitnessRow::scripted(domain, 41, 1, object, EndpointId(0), pid, now + 1);
    for batch in [read(vec![bound]), drain(), read(Vec::new())] {
        coordinator.stage_native(batch, &mut identity, now + 10);
    }
    // The later image's row is read while the caller is live; then the
    // caller retires before the row's horizon arrives.
    let later = WitnessRow::scripted(domain, 41, 2, object, EndpointId(1), pid, now + 2);
    coordinator.stage_native(read(vec![later]), &mut identity, now + 10);
    coordinator
        .adapter_mut()
        .hand_off_exec(caller, now + 11)
        .unwrap()
        .unwrap();
    let mut events = Vec::new();
    for batch in [drain(), read(Vec::new())] {
        events.extend(
            coordinator
                .stage_native(batch, &mut identity, now + 12)
                .events,
        );
    }
    assert!(events.is_empty(), "{events:?}");
    coordinator.commit_batch(false).unwrap();
    assert!(
        !coordinator
            .registry()
            .gaps()
            .iter()
            .any(|gap| gap.subject == "native exec proof not applied"),
        "a retired incarnation's owner is never sent a proof"
    );
}

/// A scene whose pid 7 (start 500) was admitted and mapped at 100,
/// before the native lane's exec coverage began at 200.
fn pre_activation_scene() -> (NativeScene, CallerId) {
    let mut scene = CaptureScene::new(2);
    scene.source.spawn(7, 500);
    let caller = scene
        .coordinator
        .adapter
        .admit(7, ImageAuthority::ScanPinned, 100)
        .unwrap();
    scene.project(7, 110);
    scene.coordinator.commit_batch(false).unwrap();
    (NativeScene::over(scene, 200), caller)
}

fn empty_pass(native: &mut NativeScene, start_ns: u64) -> PassReport {
    let report = native.scene.coordinator.observe_empty_pass(
        &mut UnavailableImageGuard,
        &mut native.cookies,
        "scripted pass",
        start_ns,
    );
    native.scene.coordinator.commit_batch(false).unwrap();
    report
}

/// C1 (C4 review), end to end: X admitted at 100 (foo maps M); T execs
/// bar at 150, unrecorded; coverage begins at 200; bar's row at 210
/// answers X's ticket. It waits for the revalidation pass, which sees
/// bar's exe: the row is a coverage gap and nothing joins X.
#[test]
fn a_caller_that_exec_d_before_coverage_never_joins_through_the_coordinator() {
    let (mut native, caller) = pre_activation_scene();
    native.scene.source.exec(7, 200, "/bin/bar");
    native.answer(7, 500, 41);
    let row = native.row(41, 2, 7, 210, 0);
    native.witness(vec![row]);
    let census = native.scene.coordinator.registry.witness_census().clone();
    assert_eq!((census.pending, census.bound), (1, 0), "waits for the pass");

    // A pass that started before the coverage start does not qualify,
    // even though its reconcile already retired X as exec'd.
    let report = empty_pass(&mut native, 150);
    assert!(
        report
            .events
            .iter()
            .any(|event| matches!(event, CallerEvent::ExecRetired { old, .. } if *old == caller)),
        "{:?}",
        report.events
    );
    assert_eq!(native.scene.coordinator.binder.census().pending, 1);

    empty_pass(&mut native, 250);
    let census = native.scene.coordinator.registry.witness_census().clone();
    assert_eq!((census.pending, census.bound), (0, 0));
    assert_eq!(
        census.unbound.get(&UnboundReason::ExecCoverageGap),
        Some(&1)
    );
    assert!(!native.scene.coverage(caller).is_witnessed());
    let unbound = native.module_unbound().expect("module-level positive use");
    assert_eq!(unbound.reasons.get("exec_coverage_gap"), Some(&1));
}

/// C1 named boundary, end to end: without an exe change the pass
/// revalidates X, and the row binds to it.
#[test]
fn a_caller_unchanged_since_before_coverage_binds_after_the_pass() {
    let (mut native, caller) = pre_activation_scene();
    native.answer(7, 500, 41);
    let row = native.row(41, 2, 7, 210, 0);
    native.witness(vec![row]);
    assert!(!native.scene.coverage(caller).is_witnessed());
    let report = empty_pass(&mut native, 250);
    assert!(report.events.is_empty(), "{:?}", report.events);
    assert_eq!(
        native.scene.coverage(caller),
        UseCoverage::Counted {
            since_ns: 210,
            lossy: false,
            pid_exit: false
        }
    );
}

/// The revalidation also runs on a full scan pass (`apply_catalog`),
/// not only on an observation-less one.
#[test]
fn a_full_scan_pass_revalidates_a_caller_from_before_coverage() {
    let (mut native, caller) = pre_activation_scene();
    native.answer(7, 500, 41);
    let row = native.row(41, 2, 7, 210, 0);
    native.witness(vec![row]);
    assert!(!native.scene.coverage(caller).is_witnessed());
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
    let report = native.scene.coordinator.apply_catalog(
        catalog,
        &mut UnavailableImageGuard,
        &mut native.cookies,
        u64::MAX,
        250,
    );
    assert!(report.events.is_empty(), "{:?}", report.events);
    native.scene.coordinator.commit_batch(false).unwrap();
    assert_eq!(
        native.scene.coverage(caller),
        UseCoverage::Counted {
            since_ns: 210,
            lossy: false,
            pid_exit: false
        }
    );
}

/// Clock-flag sync: the pin query already sees the exit but
/// reconcile has not retired the record yet, so the row waits for
/// the revalidation pass with a retained proof. The detection
/// clock then fails on an unrelated admission; the next (empty)
/// pass takes the flag and its revalidation decision — before any
/// staged batch — leaves the row unbound. Fails if the pass
/// clears only the coordinator copy (the binder would bind).
#[test]
fn a_revalidation_after_a_detection_clock_failure_leaves_the_retained_row_unbound() {
    let (mut native, caller) = pre_activation_scene();
    native.query_answer(7, 500, CookieQuery::Exited);
    let row = native.row(41, 2, 7, 210, 0);
    native.witness(vec![row]);
    let census = native.scene.coordinator.registry.witness_census().clone();
    assert_eq!((census.pending, census.bound), (1, 0), "waits for the pass");
    // The detection clock fails on an unrelated admission: the flag
    // stands until the next pass takes it. (No peek: taking would
    // clear it. A pass on unmutated code proves the flag was set —
    // without it the binder copy stays true and the row binds.)
    native.scene.source.spawn(8, 600);
    let observed: BTreeSet<u32> = [7, 8].into_iter().collect();
    let events = native.scene.coordinator.adapter.reconcile_detected(
        &observed,
        &mut |_| ImageAuthority::ScanPinned,
        240,
        &mut || None,
    );
    native
        .scene
        .coordinator
        .apply_reconcile_events(&events, 240);
    empty_pass(&mut native, 250);
    let census = native.scene.coordinator.registry.witness_census().clone();
    assert_eq!((census.pending, census.bound), (0, 0));
    assert_eq!(
        census.unbound.get(&UnboundReason::CallerExited),
        Some(&1),
        "the pass revalidated and only the clocks gate held the row"
    );
    assert!(!native.scene.coverage(caller).is_witnessed());
}

/// Same sync through a full scan pass (`apply_catalog`): the pass
/// takes the failure flag and its revalidation leaves the retained
/// row unbound.
#[test]
fn a_full_scan_pass_after_a_detection_clock_failure_leaves_the_retained_row_unbound() {
    let (mut native, caller) = pre_activation_scene();
    native.query_answer(7, 500, CookieQuery::Exited);
    let row = native.row(41, 2, 7, 210, 0);
    native.witness(vec![row]);
    let census = native.scene.coordinator.registry.witness_census().clone();
    assert_eq!((census.pending, census.bound), (1, 0), "waits for the pass");
    native.scene.source.spawn(8, 600);
    let observed: BTreeSet<u32> = [7, 8].into_iter().collect();
    let events = native.scene.coordinator.adapter.reconcile_detected(
        &observed,
        &mut |_| ImageAuthority::ScanPinned,
        240,
        &mut || None,
    );
    native
        .scene
        .coordinator
        .apply_reconcile_events(&events, 240);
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
        250,
    );
    native.scene.coordinator.commit_batch(false).unwrap();
    let census = native.scene.coordinator.registry.witness_census().clone();
    assert_eq!((census.pending, census.bound), (0, 0));
    assert_eq!(
        census.unbound.get(&UnboundReason::CallerExited),
        Some(&1),
        "the pass revalidated and only the clocks gate held the row"
    );
    assert!(!native.scene.coverage(caller).is_witnessed());
}

/// C5.1 carry (C5.2 review): a read proves a clean instant only when it
/// completes a gap-free CALLER_USE sweep, and that instant is the health
/// read of the batch the sweep began in — a bounded read that stopped
/// mid-sweep may have left a use dated before its stamp unvisited.
#[test]
fn only_a_completed_gap_free_sweep_proves_a_clean_read() {
    let (mut scene, caller) = watched_scene(7, 500);
    assert_eq!(last_clean(&scene), Some(200));
    // A sweep begins at 250 and stops at its row bound.
    let mut partial = witness_batch();
    partial.health_read_ns = 250;
    partial.sweep_completed = false;
    partial.row_bound_reached = true;
    scene.coordinator.note_witness_batch(&partial);
    assert_eq!(last_clean(&scene), Some(200));
    // It completes at 280: every row present at 250 was visited.
    let mut rest = witness_batch();
    rest.health_read_ns = 280;
    scene.coordinator.note_witness_batch(&rest);
    assert_eq!(last_clean(&scene), Some(250));
    // A sweep that completes with skipped rows proves nothing.
    let mut gaps = witness_batch();
    gaps.health_read_ns = 290;
    gaps.sweep_gaps = true;
    scene.coordinator.note_witness_batch(&gaps);
    assert_eq!(last_clean(&scene), Some(250));
    // A terminal read that stopped mid-sweep never extends the interval.
    let mut terminal = witness_batch();
    terminal.health_read_ns = 295;
    terminal.sweep_completed = false;
    terminal.deadline_reached = true;
    scene.coordinator.note_witness_batch(&terminal);
    scene.coordinator.end_capture_coverage(300);
    scene.coordinator.registry.publish();
    assert_eq!(
        scene.coverage(caller),
        crate::discovery::caller_registry::UseCoverage::WatchedNoUse {
            since_ns: 100,
            until_ns: Some(250),
        }
    );
}

// ---- DR-LIVE-LABEL-LAG: a pending first-use row reads unknown ----

/// The shared presentation over a native scene's coordinator: the one
/// view JSON and the event stream read (per-pass activity signal).
fn presented(native: &NativeScene) -> crate::inventory_present::Presentation {
    crate::inventory_present::Presentation::capture(
        &native.scene.coordinator,
        "system",
        0,
        3_000,
        3,
    )
}

/// While the binder holds a pending row of the watched caller's pid
/// on the edge's module, the edge presents unknown (`activity
/// unknown`, `entries ?`); the staged watch is untouched, so the row
/// still binds and counts the same edge once decided.
#[test]
fn a_pending_first_use_row_presents_the_edge_as_unknown_until_it_binds() {
    use crate::discovery::caller_registry::EntryObservation;
    use crate::inventory_present::{Activity, entries_display};
    let (mut native, caller) = watched_native();
    native.answer(7, 500, 41);
    let row = native.row(41, 1, 7, 200, 0);
    native.read(vec![row]);
    native.scene.coordinator.commit_batch(false).unwrap();
    let census = native.scene.coordinator.registry.witness_census().clone();
    assert_eq!((census.pending, census.bound), (1, 0));
    // The staged watch stands: the overlay is presentation only.
    assert!(watched(&native.scene.coverage(caller)));
    let presentation = presented(&native);
    let edge = presentation
        .edges
        .iter()
        .find(|edge| edge.caller == caller)
        .expect("the caller has a presented edge");
    assert_eq!(
        edge.coverage,
        UseCoverage::Unknown(UnknownReason::PendingFirstUse)
    );
    assert_eq!(edge.activity, Activity::Unknown);
    assert_eq!(entries_display(edge), "?");
    assert_eq!(
        edge.entry_observation,
        EntryObservation::UnknownUnavailable.label()
    );
    let payload = crate::inventory::edge_json(edge);
    assert_eq!(payload["entries"]["coverage"]["state"], "unknown");
    assert_eq!(
        payload["entries"]["coverage"]["reason"],
        "pending_first_use"
    );
    // The horizons arrive: the row binds and the edge is counted.
    native.drain();
    native.read(Vec::new());
    native.scene.coordinator.commit_batch(false).unwrap();
    let census = native.scene.coordinator.registry.witness_census().clone();
    assert_eq!((census.pending, census.bound), (0, 1));
    assert_eq!(
        native.scene.coverage(caller),
        UseCoverage::Counted {
            since_ns: 200,
            lossy: false,
            pid_exit: false
        }
    );
    let presentation = presented(&native);
    let edge = presentation
        .edges
        .iter()
        .find(|edge| edge.caller == caller)
        .expect("the caller has a presented edge");
    assert_eq!(
        edge.coverage,
        UseCoverage::Counted {
            since_ns: 200,
            lossy: false,
            pid_exit: false
        }
    );
    assert_eq!(edge.activity, Activity::RecentlyObserved);
}

/// A row still pending at finish unbinds and downgrades the watch, as
/// today: the edge presents the staged unknown, never the transient one.
#[test]
fn a_row_unbound_at_finish_presents_the_staged_unknown() {
    let (mut native, caller) = watched_native();
    native.answer(7, 500, 41);
    let row = native.row(41, 1, 7, 200, 0);
    native.read(vec![row]);
    let receipt = native.stage(NativeBatch::Finish {
        domain: native.domain,
    });
    assert_eq!(receipt.decided, 1);
    native.scene.coordinator.commit_batch(false).unwrap();
    let census = native.scene.coordinator.registry.witness_census().clone();
    assert_eq!(census.pending, 0);
    assert_eq!(
        native.scene.coverage(caller),
        UseCoverage::Unknown(UnknownReason::UseBeforeAdmission)
    );
    let presentation = presented(&native);
    let edge = presentation
        .edges
        .iter()
        .find(|edge| edge.caller == caller)
        .expect("the caller has a presented edge");
    assert_eq!(
        edge.coverage,
        UseCoverage::Unknown(UnknownReason::UseBeforeAdmission)
    );
}
