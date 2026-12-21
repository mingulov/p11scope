
/// H6 slice 3 oracle 1: "Queue old loader/selection work and old
/// pending/Joined CALLs around EXEC and physical cut. Original contexts
/// survive until required dispatch; old facts are historical or unknown,
/// never successor registration/live S1 or wrong trace name. Fresh
/// successor Init/Sign completes; a healthy no-gap long operation survives
/// ordinary refresh."
///
/// Engine loader dispatch around EXEC is pinned where it lives (the
/// preserved `frame_deferred_loader_records_*` selectors and the slice-1
/// oracles); this integrated oracle pins the coordinator-observable half:
/// staged old facts publish with old attribution, fence under the cut,
/// and never register or complete as the successor.
#[test]
fn automatic_exec_late_old_records_keep_only_old_authority() {
    use crate::discovery::engine::tests::detailed_proof_driver as trace_driver;

    let mut conv = Box::new(ConversionScene::new());
    let pid = std::process::id();
    let detailed = conv.detailed();
    let old = conv.caller;
    let old_image = conv.image;
    let (r0, r1) = (conv.ids[0], conv.ids[1]);

    // Old pending CALLs queue before EXEC: registered and staged, but
    // unpublished (publication ordering: invisible until commit).
    let coverage0 = conv.coverage(vec![r0]);
    conv.register(&coverage0, r0, 1_100, None);
    conv.feed(
        conv.evidence(1, r0, conv.init_slot, conv.init_event(1_110)),
        CallStanding::Current(&coverage0),
        None,
    );
    assert_eq!(
        conv.scene.coordinator.registry().instances().count(),
        0,
        "staged old facts stay invisible until publication"
    );

    // The proven EXEC wave: the old incarnation retires, the successor
    // admits on original custody, and the staged old Init publishes with
    // old attribution in the same window.
    let events = h6_wave(&mut conv, detailed, vec![(7, 2, pid, 1_500)], 2_000);
    let [CallerEvent::ExecRetired { old: retired, new }] = events.as_slice() else {
        panic!("the proven EXEC must retire exactly once: {events:?}");
    };
    assert_eq!(*retired, old);
    let successor = *new;
    assert_ne!(successor, old, "no caller ID is reused");
    let adapter = conv.scene.coordinator.adapter();
    assert!(adapter.record(old).unwrap().retired);
    assert_eq!(adapter.live_id(pid), Some(successor));
    assert_eq!(
        adapter.record(successor).unwrap().start_time,
        adapter.record(old).unwrap().start_time,
        "original process custody survives the handoff"
    );
    assert_eq!(
        conv.scene.coordinator.registry().instances().count(),
        1,
        "the original context survives until its required dispatch"
    );
    assert_eq!(
        conv.edge_rows(),
        vec![(Some(1), 0, true, 1, 0)],
        "the lone old Init publishes with old attribution, retired with its image"
    );
    assert_eq!(
        conv.edge_reasons(0),
        vec![InstanceReason::InstanceRetired],
        "the ended image retires its live operation honestly"
    );

    // The genuine cut for the ended authority: exactly one gap, one
    // boundary, and the old record fenced with its flesh intact.
    conv.prove_and_mark_tail();
    conv.lane.script_cut_barrier(5);
    conv.commit_with_lane();
    assert_eq!(
        conv.lane.take_recorded_gaps().len(),
        1,
        "one proven bound caller mints exactly one gap"
    );
    assert_eq!(
        conv.lane.take_last_conversion_barrier(),
        Some(5),
        "the cut carries its timeline boundary"
    );
    assert_eq!(conv.edge_rows(), vec![(Some(1), 0, true, 1, 0)]);
    assert_eq!(
        conv.edge_reasons(0),
        vec![
            InstanceReason::SemanticLoss,
            InstanceReason::InstanceRetired
        ],
        "negatives stage before the retirement they fence"
    );
    // An empty commit mints no standing cut: never cut every frame.
    conv.commit_with_lane();
    assert!(conv.lane.take_recorded_gaps().is_empty());

    // The old Sign under the cut boundary: historical-only, never a live
    // completion of a new operation.
    conv.feed(
        conv.evidence(2, r0, conv.sign_slot, conv.sign_event(1_120)),
        CallStanding::Current(&coverage0),
        Some(5),
    );
    conv.commit_with_lane();
    assert_eq!(
        conv.edge_rows()[0],
        (Some(2), 1, true, 1, 0),
        "old facts under the cut stay historical-only"
    );

    // The successor binds fresh through ordinary pass work.
    h6_map(&mut conv, successor, pid, 2_100);
    set_sight(3_005);
    conv.scene
        .bind_image(detailed, vec![(7, 2, pid, 2_500)], 3_000);
    let module = conv.scene.module.clone();
    let new_image = h6_successor_image(2);
    assert_eq!(
        conv.scene.bind(successor, &module, detailed, new_image),
        Ok(())
    );

    // Old coverage can never register the successor; only the successor's
    // own fresh coverage registers under its binding.
    let succ_binding_image = conv
        .scene
        .coordinator
        .semantic_bindings()
        .get(successor)
        .unwrap()
        .image();
    assert_eq!(succ_binding_image, new_image);
    let new_coverage =
        LaneCoverage::scripted(detailed, new_image, conv.endpoint(conv.init_slot), vec![r1]);
    {
        let binding = conv
            .scene
            .coordinator
            .semantic_bindings()
            .get(successor)
            .unwrap();
        assert_eq!(
            refusal(admit_registration_from_coverage(
                &coverage0,
                binding,
                conv.lane.subset(),
                r0,
                3_100,
                None
            )),
            Err(ConversionRefusal::Custody),
            "old coverage never registers the successor"
        );
    }
    h6_register(&mut conv, successor, &new_coverage, r1, 3_100, None);

    // Old evidence can never convert as the successor's live call.
    let old_sign = CallEvidence::scripted(
        detailed,
        old_image,
        3,
        r0,
        Some(conv.endpoint(conv.sign_slot)),
        conv.sign_event(3_110),
    );
    {
        let binding = conv
            .scene
            .coordinator
            .semantic_bindings()
            .get(successor)
            .unwrap();
        assert_eq!(
            refusal(admit_call_from_evidence(
                old_sign,
                binding,
                conv.lane.subset(),
                CallStanding::Current(&new_coverage),
                None,
            )),
            Err(ConversionRefusal::Custody),
            "old evidence never converts as the successor's live call"
        );
    }

    // Fresh successor Init/Sign completes above the boundary: it reduces
    // through the fence while the inherited cut stays disclosed.
    let succ_init = CallEvidence::scripted(
        detailed,
        new_image,
        6,
        r1,
        Some(conv.endpoint(conv.init_slot)),
        conv.init_event(3_120),
    );
    h6_feed(
        &mut conv,
        successor,
        succ_init,
        CallStanding::Current(&new_coverage),
        None,
    );
    let succ_sign = CallEvidence::scripted(
        detailed,
        new_image,
        7,
        r1,
        Some(conv.endpoint(conv.sign_slot)),
        conv.sign_event(3_130),
    );
    h6_feed(
        &mut conv,
        successor,
        succ_sign,
        CallStanding::Current(&new_coverage),
        None,
    );
    conv.commit_with_lane();
    assert!(conv.lane.take_recorded_gaps().is_empty());
    assert_eq!(
        conv.edge_rows()[1],
        (Some(2), 0, true, 1, 1),
        "fresh successor calls reduce; the inherited cut stays disclosed"
    );
    assert_eq!(
        conv.instance_states()[1],
        InstanceLifecycle::Observed,
        "reducing flesh revives the successor record"
    );

    // A late old Init after the successor completed counts but never
    // restarts: the old operation stays fenced.
    conv.feed(
        conv.evidence(1, r0, conv.init_slot, conv.init_event(3_210)),
        CallStanding::Current(&coverage0),
        None,
    );
    conv.commit_with_lane();
    assert_eq!(
        conv.edge_rows()[0],
        (Some(3), 2, true, 1, 0),
        "late old calls count but never restart"
    );

    // Publication ordering holds end to end: one more empty commit
    // publishes nothing twice.
    let rows_before = conv.edge_rows();
    conv.commit_with_lane();
    assert_eq!(conv.edge_rows(), rows_before);
    assert!(conv.lane.take_recorded_gaps().is_empty());

    // Trace names: H0/S1 evidence never mints a name. The successor
    // completed S1 above, yet its trace key is still unknown: only a
    // fresh verified seed names it, and the old key keeps the old name.
    let (mut engine, mut io) = trace_driver::fixture();
    trace_driver::seed(&mut engine, &mut io);
    assert_eq!(trace_driver::calls(&io, 20, 11, 0), 1);
    io.cookie.set(Some(11));
    assert!(trace_driver::service(&mut engine, &mut io).is_empty());
    trace_driver::empty(&io);
    let mut first = trace_driver::service(&mut engine, &mut io);
    assert_eq!(first.len(), 1);
    let receipt0 = first.pop().unwrap();
    let key0 = receipt0.key();
    assert_eq!(receipt0.path(), "/owned/fixture");
    let mut store = crate::trace_identity::TraceIdentityStore::new(io.proof.clone());
    store.admit(receipt0).unwrap();
    let key1 = crate::semantics::ProcessKey { exec_id: 1, ..key0 };
    assert_eq!(
        store.lookup(key1, 30).path(),
        None,
        "the successor key stays unknown until its own seed verifies"
    );
    // The successor seed verifies on later evidence; both names then hold.
    assert_eq!(trace_driver::calls(&io, 60, 11, 1), 1);
    assert!(trace_driver::service(&mut engine, &mut io).is_empty());
    trace_driver::empty(&io);
    let mut second = trace_driver::service(&mut engine, &mut io);
    assert_eq!(
        second.len(),
        1,
        "the successor seed verifies on fresh proof"
    );
    let boundary1 = second[0].eligible_after_ns();
    let receipt1 = second.pop().unwrap();
    assert_eq!(receipt1.key(), key1);
    store.admit(receipt1).unwrap();
    assert_eq!(
        store.lookup(key1, boundary1 + 1).path(),
        Some("/owned/fixture")
    );
    assert_eq!(
        store.lookup(key0, 20).path(),
        Some("/owned/fixture"),
        "the old key keeps the old name after the successor verifies"
    );

    // A healthy no-gap long operation survives ordinary refresh: Init,
    // ordinary witness/lifecycle service with no gap, then Sign completes
    // cleanly with no cut and no boundary.
    let mut healthy = Box::new(ConversionScene::new());
    let hr = healthy.ids[4];
    let hcoverage = healthy.coverage(vec![hr]);
    healthy.register(&hcoverage, hr, 1_100, None);
    healthy.feed(
        healthy.evidence(11, hr, healthy.init_slot, healthy.init_event(1_110)),
        CallStanding::Current(&hcoverage),
        None,
    );
    let hpid = std::process::id();
    let hdetailed = healthy.detailed();
    let hevents = h6_wave(&mut healthy, hdetailed, vec![(7, 1, hpid, 1_500)], 2_000);
    assert!(
        hevents.is_empty(),
        "ordinary refresh proves no transition: {hevents:?}"
    );
    healthy.commit_with_lane();
    assert!(healthy.lane.take_recorded_gaps().is_empty());
    assert_eq!(healthy.lane.take_last_conversion_barrier(), None);
    healthy.feed(
        healthy.evidence(12, hr, healthy.sign_slot, healthy.sign_event(2_110)),
        CallStanding::Current(&hcoverage),
        None,
    );
    healthy.commit_with_lane();
    assert_eq!(
        healthy.edge_rows(),
        vec![(Some(2), 0, false, 1, 1)],
        "the healthy long operation completes with no loss"
    );
    assert!(healthy.lane.take_recorded_gaps().is_empty());
}

/// H6 slice 3 oracle 2: "Three actual/proven image transitions reuse
/// physical addresses/session values. A renewal during apply survives
/// older serial completion, stale candidates refuse, skipped intervals
/// are visible and final stable image recovers. No duplicate API returns,
/// caller IDs or recycled instance IDs."
///
/// Every transition here is binder-proven (a later sequence of the same
/// held ticket, never a bare hint); the ticket, session values and
/// endpoint slots repeat on every image, so any cross-image confusion
/// would mistarget a live operation.
#[test]
fn automatic_exec_rapid_chain_preserves_newer_request() {
    let mut conv = Box::new(ConversionScene::new());
    let pid = std::process::id();
    let detailed = conv.detailed();
    let c1 = conv.caller;
    let (r0, r1, r3) = (conv.ids[0], conv.ids[1], conv.ids[3]);

    // Image 1 completes a proven pair before the chain: proven returns
    // keep their old attribution through everything below.
    let coverage1 = conv.coverage(vec![r0]);
    conv.register(&coverage1, r0, 1_100, None);
    conv.feed(
        conv.evidence(1, r0, conv.init_slot, conv.init_event(1_110)),
        CallStanding::Current(&coverage1),
        None,
    );
    conv.feed(
        conv.evidence(2, r0, conv.sign_slot, conv.sign_event(1_120)),
        CallStanding::Current(&coverage1),
        None,
    );
    conv.commit();
    assert_eq!(conv.edge_rows(), vec![(Some(2), 0, false, 1, 1)]);

    // T1 (exec 1 -> 2): the successor binds fresh and stages an Init that
    // is still in flight when the renewal arrives.
    let events = h6_wave(&mut conv, detailed, vec![(7, 2, pid, 1_500)], 2_000);
    let [CallerEvent::ExecRetired { old, new }] = events.as_slice() else {
        panic!("T1 must retire exactly once: {events:?}");
    };
    assert_eq!(
        (*old, *new),
        (c1, conv.scene.coordinator.adapter().live_id(pid).unwrap())
    );
    let c2 = *new;
    h6_map(&mut conv, c2, pid, 2_100);
    set_sight(3_005);
    conv.scene
        .bind_image(detailed, vec![(7, 2, pid, 2_500)], 3_000);
    let module = conv.scene.module.clone();
    let image2 = h6_successor_image(2);
    assert_eq!(conv.scene.bind(c2, &module, detailed, image2), Ok(()));
    let coverage2 =
        LaneCoverage::scripted(detailed, image2, conv.endpoint(conv.init_slot), vec![r1]);
    h6_register(&mut conv, c2, &coverage2, r1, 3_100, None);
    let c2_init = CallEvidence::scripted(
        detailed,
        image2,
        6,
        r1,
        Some(conv.endpoint(conv.init_slot)),
        conv.init_event(3_120),
    );
    h6_feed(
        &mut conv,
        c2,
        c2_init,
        CallStanding::Current(&coverage2),
        None,
    );

    // T2 renewal during apply (exec 2 -> 3): the newer request is
    // serviced while the older image's in-flight work settles. The older
    // serial's completion disturbs nothing newer.
    let events = h6_wave(&mut conv, detailed, vec![(7, 3, pid, 3_500)], 4_000);
    let [CallerEvent::ExecRetired { old, new }] = events.as_slice() else {
        panic!("T2 must retire exactly once: {events:?}");
    };
    assert_eq!(*old, c2, "the renewal retires the current incarnation");
    let c3 = *new;
    {
        let adapter = conv.scene.coordinator.adapter();
        assert!(adapter.record(c1).unwrap().retired);
        assert!(adapter.record(c2).unwrap().retired);
        assert_eq!(adapter.live_id(pid), Some(c3));
    }
    assert_eq!(
        conv.edge_rows()[1],
        (Some(1), 0, true, 1, 0),
        "the renewed image retires its in-flight work honestly"
    );
    assert_eq!(conv.edge_reasons(1), vec![InstanceReason::InstanceRetired]);

    // C3 binds its own image before the next renewal: the chain holds
    // (7,3), so the following jump transitions from a proven image.
    let bind3 = h6_wave(&mut conv, detailed, vec![(7, 3, pid, 4_050)], 4_100);
    assert!(
        bind3.is_empty(),
        "first sight binds, never transitions: {bind3:?}"
    );

    // Stale candidates refuse: the retired caller binds no newer image,
    // and replayed exec-2 rows prove no second successor.
    let image3 = h6_successor_image(3);
    assert_eq!(
        conv.scene.bind(c2, &module, detailed, image3),
        Err(SemanticBindingRefusal::NoLiveCaller),
        "a retired caller binds no newer image"
    );
    let gaps_before = conv.gap_pairs().len();
    let stale = h6_wave(&mut conv, detailed, vec![(7, 2, pid, 4_500)], 5_000);
    assert!(
        stale.is_empty(),
        "delayed proof creates no second successor: {stale:?}"
    );
    assert_eq!(
        conv.scene.coordinator.adapter().live_id(pid),
        Some(c3),
        "the live incarnation is undisturbed by stale rows"
    );
    assert_eq!(
        conv.scene.coordinator.adapter().len(),
        3,
        "no phantom incarnation was minted"
    );
    assert_eq!(
        conv.gap_pairs().len(),
        gaps_before,
        "stale rows refuse silently without new disclosure"
    );

    // T3 with a skip (exec 3 -> 5): exec 4 is never observed.
    let events = h6_wave(&mut conv, detailed, vec![(7, 5, pid, 5_500)], 6_000);
    let [CallerEvent::ExecRetired { old, new }] = events.as_slice() else {
        panic!("T3 must retire exactly once: {events:?}");
    };
    assert_eq!(*old, c3);
    let c4 = *new;
    // The skipped interval stays visible as an interval, never as a
    // phantom: exactly the four proven incarnations exist, with no
    // caller, instance record or edge claiming the unobserved exec, and
    // the retirement linkage still chains through the jump.
    {
        let adapter = conv.scene.coordinator.adapter();
        assert_eq!(adapter.len(), 4, "no phantom incarnation for exec 4");
        let incarnations: Vec<u32> = [c1, c2, c3, c4]
            .iter()
            .map(|caller| adapter.record(*caller).unwrap().incarnation)
            .collect();
        assert_eq!(incarnations, vec![0, 1, 2, 3]);
        assert_eq!(adapter.live_id(pid), Some(c4));
    }
    assert_eq!(
        conv.scene.coordinator.registry().instances().count(),
        2,
        "no instance record claims the skipped image"
    );

    // The final stable image recovers: it binds, and its Init/Sign pair
    // (reused session values and slots, fresh tokens) completes.
    h6_map(&mut conv, c4, pid, 6_100);
    set_sight(7_005);
    conv.scene
        .bind_image(detailed, vec![(7, 5, pid, 6_500)], 7_000);
    let image5 = h6_successor_image(5);
    assert_eq!(conv.scene.bind(c4, &module, detailed, image5), Ok(()));
    let coverage5 =
        LaneCoverage::scripted(detailed, image5, conv.endpoint(conv.init_slot), vec![r3]);
    h6_register(&mut conv, c4, &coverage5, r3, 7_100, None);
    let c4_init = CallEvidence::scripted(
        detailed,
        image5,
        16,
        r3,
        Some(conv.endpoint(conv.init_slot)),
        conv.init_event(7_120),
    );
    h6_feed(
        &mut conv,
        c4,
        c4_init,
        CallStanding::Current(&coverage5),
        None,
    );
    let c4_sign = CallEvidence::scripted(
        detailed,
        image5,
        17,
        r3,
        Some(conv.endpoint(conv.sign_slot)),
        conv.sign_event(7_130),
    );
    h6_feed(
        &mut conv,
        c4,
        c4_sign,
        CallStanding::Current(&coverage5),
        None,
    );
    conv.commit();
    assert_eq!(
        conv.edge_rows()[2],
        (Some(2), 0, false, 1, 1),
        "the stable image recovers cleanly with no cut in this chain"
    );

    // No duplicate API returns, caller IDs or recycled instance IDs.
    let records: Vec<_> = conv.scene.coordinator.registry().instances().collect();
    assert_eq!(records.len(), 3, "one record per proven image, no phantoms");
    let mut ids: Vec<_> = records.iter().map(|record| record.id).collect();
    ids.sort();
    ids.dedup();
    assert_eq!(ids.len(), 3, "no instance ID is recycled");
    let mut owners: Vec<_> = records.iter().map(|record| record.caller).collect();
    owners.sort();
    let mut expected = [c1, c2, c4];
    expected.sort();
    assert_eq!(
        owners, expected,
        "each record keeps its own image's caller, never reattributed"
    );
    let callers = [c1, c2, c3, c4];
    assert_eq!(
        conv.scene.coordinator.adapter().len(),
        4,
        "exactly the four proven incarnations exist"
    );
    for (index, caller) in callers.iter().enumerate() {
        assert_eq!(
            conv.scene
                .coordinator
                .adapter()
                .record(*caller)
                .unwrap()
                .incarnation,
            index as u32,
            "incarnations advance exactly once per proven transition"
        );
    }
    let api_total: u64 = conv
        .edge_rows()
        .iter()
        .map(|(returns, _, _, _, _)| returns.unwrap_or(0))
        .sum();
    assert_eq!(
        api_total, 5,
        "every fed call returns exactly once: no duplicates, no drops"
    );
}

/// H6 slice 3: a reaped `/bin/sleep` child for caller-budget legs.
struct H6Child(std::process::Child);

impl H6Child {
    fn spawn() -> Self {
        use crate::discovery::caller_registry::{ExeIdentity, read_exe_identity};
        use std::os::unix::fs::MetadataExt;

        let target = std::fs::canonicalize("/bin/sleep").unwrap();
        let metadata = std::fs::metadata(&target).unwrap();
        let expected = ExeIdentity {
            dev: metadata.dev(),
            ino: metadata.ino(),
            mtime_secs: metadata.mtime(),
            mtime_nanos: metadata.mtime_nsec(),
            path: Some(target.to_string_lossy().into_owned()),
        };
        // Keep the reaping guard even if readiness fails. A just-spawned
        // child can still expose this test binary before its exec completes;
        // admitting that image makes the capacity retry spend another slot.
        let mut child = Self(
            std::process::Command::new("/bin/sleep")
                .arg("30")
                .die_with_parent()
                .spawn()
                .unwrap(),
        );
        let started = std::time::Instant::now();
        loop {
            let observed = read_exe_identity(child.pid());
            if observed.as_ref() == Some(&expected) {
                return child;
            }
            if let Some(status) = child.0.try_wait().unwrap() {
                panic!(
                    "sleep child {} exited before its expected image: status={status}, expected={expected:?}, observed={observed:?}",
                    child.pid()
                );
            }
            if started.elapsed() >= std::time::Duration::from_secs(10) {
                panic!(
                    "sleep child {} never reached its expected image: expected={expected:?}, observed={observed:?}",
                    child.pid()
                );
            }
            std::thread::sleep(std::time::Duration::from_millis(1));
        }
    }

    fn pid(&self) -> u32 {
        self.0.id()
    }
}

impl Drop for H6Child {
    fn drop(&mut self) {
        let _ = self.0.kill();
        let _ = self.0.wait();
    }
}
