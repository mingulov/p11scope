
/// H6 slice 2: poison the numeric-PID reopen path; the successful
/// same-process successor still admits using original custody. Changed
/// process, wrong original Arc/domain, stale owner/revision and
/// mismatched current receipt refuse. Inventory and Detailed colliding
/// numeric cookies do not join. Replayed/delayed second-domain
/// transition creates no second successor.
#[test]
fn automatic_exec_successor_keeps_original_custody() {
    // Scenes are boxed below: each coordinator value is ~54 KiB and
    // debug builds retain every local's stack slot, so the oracle's
    // scenes live on the heap to fit the default test stack.
    use crate::discovery::native_binding::CallerLookup;
    let pid = std::process::id();
    let now = crate::discovery::caller_registry::now_ns();

    // Native proof with reopen poisoned: the successor admits on the
    // original held pin, with no numeric reopen attempted.
    {
        let (mut native, caller) = NativeScene::boxed();
        native.scene.source.exec(7, 200, "/bin/other");
        native.scene.source.poison_reopen();
        let opens_before = native.scene.source.reopen_attempts();
        native.answer(7, 500, 41);
        let first = native.row(41, 1, 7, 100, 0);
        native.witness(vec![first]);
        let later = native.row(41, 2, 7, 1_100, 1);
        let events = native.witness(vec![later]);
        let [CallerEvent::ExecRetired { old, new }] = events.as_slice() else {
            panic!("poisoned reopen must still admit the successor: {events:?}");
        };
        assert_eq!(*old, caller);
        let adapter = &native.scene.coordinator.adapter;
        assert!(adapter.record(caller).unwrap().retired);
        assert_eq!(adapter.live_id(7), Some(*new));
        let successor = adapter.record(*new).unwrap();
        assert_eq!(successor.start_time, Some(500), "same process");
        assert_eq!(successor.incarnation, 1);
        assert_eq!(
            successor.exe.as_ref().unwrap().path.as_deref(),
            Some("/bin/other"),
            "the successor carries the current image"
        );
        let (_, pin) = adapter.live_pin(7).unwrap();
        assert_eq!(*pin, (7, 500), "the original held pin moves over");
        assert_eq!(
            native.scene.source.reopen_attempts(),
            opens_before,
            "no numeric-PID reopen during the handoff"
        );
        assert_eq!(
            native.scene.coverage(caller),
            UseCoverage::Counted {
                since_ns: 100,
                lossy: false,
                pid_exit: false
            },
            "the old image keeps its count"
        );
    }

    // Scan-proven exec with reopen poisoned: same retained custody.
    {
        let (mut scan, caller) = NativeScene::boxed();
        scan.scene.source.exec(7, 200, "/bin/other");
        scan.scene.source.poison_reopen();
        let opens_before = scan.scene.source.reopen_attempts();
        let observed: BTreeSet<u32> = [7].into_iter().collect();
        let events = scan.scene.coordinator.adapter.reconcile(
            &observed,
            &mut |_| ImageAuthority::ScanPinned,
            1_200,
        );
        let [CallerEvent::ExecRetired { old, new }] = events.as_slice() else {
            panic!("poisoned scan handoff must still admit: {events:?}");
        };
        assert_eq!(*old, caller);
        let adapter = &scan.scene.coordinator.adapter;
        assert_eq!(adapter.live_id(7), Some(*new));
        assert_eq!(adapter.live_pin(7).unwrap().1, &(7, 500));
        assert_eq!(
            scan.scene.source.reopen_attempts(),
            opens_before,
            "scan handoff never reopens by PID"
        );
    }

    // Same-file reexec: the scan lane sees no change and splits
    // nothing; actual native evidence still establishes the transition.
    {
        let (mut same, caller) = NativeScene::boxed();
        same.scene.source.poison_reopen();
        let observed: BTreeSet<u32> = [7].into_iter().collect();
        let events = same.scene.coordinator.adapter.reconcile(
            &observed,
            &mut |_| ImageAuthority::ScanPinned,
            1_200,
        );
        assert!(events.is_empty(), "{events:?}");
        assert_eq!(same.scene.coordinator.adapter.live_id(7), Some(caller));
        same.answer(7, 500, 41);
        same.witness(vec![same.row(41, 1, 7, 100, 0)]);
        let events = same.witness(vec![same.row(41, 2, 7, 1_100, 1)]);
        assert!(
            matches!(events.as_slice(), [CallerEvent::ExecRetired { old, .. }] if *old == caller),
            "{events:?}"
        );
        let adapter = &same.scene.coordinator.adapter;
        let successor = adapter.record(adapter.live_id(7).unwrap()).unwrap();
        assert_eq!(
            successor.exe,
            adapter.record(caller).unwrap().exe,
            "same-file successor keeps the shared exe identity"
        );
    }

    // Changed process refuses: a dead pin ends the old incarnation but
    // mints no successor, attempts no reopen, and the reused pid later
    // admits fresh with no inherited history.
    {
        let (mut dead, caller) = NativeScene::boxed();
        dead.scene.source.poison_reopen();
        dead.scene.source.kill(7);
        let opens_before = dead.scene.source.reopen_attempts();
        let events = dead.scene.coordinator.adapter.exec_transition(
            caller,
            &mut |_| ImageAuthority::ScanPinned,
            2_000,
        );
        let [
            CallerEvent::AdmitFailed {
                pid,
                reason,
                budget,
            },
        ] = events.as_slice()
        else {
            panic!("a dead pin must refuse the successor: {events:?}");
        };
        assert_eq!(*pid, 7);
        assert!(
            reason.contains("custody lost"),
            "the refusal names custody, not a pin failure: {reason}"
        );
        assert_eq!(*budget, None);
        assert_eq!(
            dead.scene.source.reopen_attempts(),
            opens_before,
            "no reopen is attempted without custody"
        );
        let adapter = &dead.scene.coordinator.adapter;
        assert!(adapter.record(caller).unwrap().retired);
        assert_eq!(adapter.live_id(7), None);
        assert_eq!(adapter.len(), 1, "no successor incarnation was minted");
    }

    // Caller budget N/N+1 at the shared reservation: N works, N+1
    // refuses with the exact requested occupancy.
    {
        let (mut full, caller) = NativeScene::boxed();
        full.scene.coordinator.adapter.set_max_callers(2);
        full.scene.source.spawn(8, 600);
        full.scene
            .coordinator
            .adapter
            .admit(8, ImageAuthority::ScanPinned, 60)
            .unwrap();
        let events = full.scene.coordinator.adapter.exec_transition(
            caller,
            &mut |_| ImageAuthority::ScanPinned,
            2_000,
        );
        let [CallerEvent::AdmitFailed { budget, .. }] = events.as_slice() else {
            panic!("a full budget must refuse the successor: {events:?}");
        };
        assert_eq!(
            budget.unwrap(),
            BudgetRefusal {
                resource: "callers",
                limit: 2,
                requested: 3,
            }
        );
        assert_eq!(
            full.scene.coordinator.adapter.admit_refused(),
            1,
            "the refusal counts exactly once"
        );
        let (mut roomy, caller) = NativeScene::boxed();
        roomy.scene.coordinator.adapter.set_max_callers(3);
        roomy.scene.source.spawn(8, 600);
        roomy
            .scene
            .coordinator
            .adapter
            .admit(8, ImageAuthority::ScanPinned, 60)
            .unwrap();
        let events = roomy.scene.coordinator.adapter.exec_transition(
            caller,
            &mut |_| ImageAuthority::ScanPinned,
            2_000,
        );
        assert!(
            matches!(events.as_slice(), [CallerEvent::ExecRetired { .. }]),
            "{events:?}"
        );
        assert_eq!(roomy.scene.coordinator.adapter.len(), 3);
    }

    // Mismatched current-image queries refuse: wrong exec, wrong pid,
    // foreign domain, and a post-admission exec record.
    {
        let (mut current, caller) = NativeScene::boxed();
        current.answer(7, 500, 41);
        current.witness(vec![current.row(41, 1, 7, 100, 0)]);
        let image = DomainCookie::scripted(current.domain, 41);
        let request = |exec_id: u64, pid: u32| CurrentBindingRequest {
            caller,
            pid,
            image,
            exec_id,
        };
        let sight = |scene: &mut NativeScene, req: CurrentBindingRequest| {
            let coordinator = &scene.scene.coordinator;
            let lookup = &coordinator.adapter as &dyn CallerLookup<(u32, u64)>;
            coordinator
                .binder
                .sight_current_binding(req, lookup, &mut scene.cookies)
        };
        // CurrentBindingSighting carries no Debug by design; match instead.
        let refused = |scene: &mut NativeScene, req: CurrentBindingRequest| match sight(scene, req)
        {
            Err(reason) => reason,
            Ok(_) => panic!("a mismatched current image must refuse"),
        };
        assert_eq!(
            refused(&mut current, request(2, 7)),
            UnboundReason::ExecAmbiguous,
            "a mismatched exec refuses"
        );
        assert_eq!(
            refused(&mut current, request(1, 999)),
            UnboundReason::NoLiveCaller,
            "a mismatched pid refuses"
        );
        let foreign = DomainCookie::scripted(NativeDomainId::mint(), 41);
        assert_eq!(
            refused(
                &mut current,
                CurrentBindingRequest {
                    caller,
                    pid: 7,
                    image: foreign,
                    exec_id: 1
                }
            ),
            UnboundReason::EvidenceIncomplete,
            "a foreign domain proves nothing here"
        );
        current
            .scene
            .coordinator
            .binder
            .set_current_binding_clock(|| Some(1_005));
        let sighted = match sight(&mut current, request(1, 7)) {
            Ok(sighted) => sighted,
            Err(reason) => panic!("the matched current image must sight: {reason:?}"),
        };
        assert!(
            matches!(
                current
                    .scene
                    .coordinator
                    .binder
                    .check_current_binding(&sighted),
                CurrentBindingCheck::Proven
            ),
            "the matched current image proves"
        );
        // SAFETY: DiscoveryRecord contains only integer fields.
        let mut exec_record: p11scope_ebpf_common::DiscoveryRecord = unsafe { std::mem::zeroed() };
        exec_record.hook_ts_ns = 60;
        exec_record.pid_tgid = (u64::from(7u32) << 32) | u64::from(7u32);
        exec_record.kind = p11scope_ebpf_common::DISCOVERY_KIND_EXEC;
        let at = current.stamps.tick();
        current.stage(NativeBatch::Lifecycle(DiscoveryBatch::scripted(
            current.domain,
            vec![exec_record],
            at,
        )));
        assert_eq!(
            refused(&mut current, request(1, 7)),
            UnboundReason::ExecAfterAdmission,
            "an exec record after admission refuses the old proof"
        );
    }

    // Colliding numeric cookies across domains never join: a Detailed
    // transition for pid 7 leaves the Inventory-bound pid 8 alone, and
    // pid 8 keeps binding its own ticket afterwards.
    {
        let (mut split, caller) = NativeScene::boxed();
        let detailed = split.domain;
        split.scene.source.spawn(8, 600);
        let caller8 = split
            .scene
            .coordinator
            .adapter
            .admit(8, ImageAuthority::ScanPinned, 150)
            .unwrap();
        let inventory = NativeDomainId::mint();
        split
            .scene
            .coordinator
            .binder
            .note_exec_coverage(ExecCoverage::scripted(inventory, 0));
        split.cookies.answers.insert(
            ((8, 600), inventory),
            CookieQuery::Cookie(DomainCookie::scripted(inventory, 41)),
        );
        let endpoint = split.scene.delta.endpoints[0];
        let bind8 = WitnessRow::scripted(inventory, 41, 1, endpoint.object, endpoint.id, 8, 200);
        split.stage(split.stamps.read(inventory, vec![bind8]));
        split.stage(split.stamps.drain(inventory));
        split.stage(split.stamps.read(inventory, Vec::new()));
        split.scene.coordinator.commit_batch(false).unwrap();
        assert_eq!(
            split.scene.coordinator.binder.census().bound,
            1,
            "pid 8 binds ticket 41 in the Inventory domain"
        );
        split.answer(7, 500, 41);
        split.witness(vec![split.row(41, 1, 7, 100, 0)]);
        let events = split.witness(vec![split.row(41, 2, 7, 1_100, 1)]);
        assert!(
            matches!(events.as_slice(), [CallerEvent::ExecRetired { old, .. }] if *old == caller),
            "{events:?}"
        );
        assert_eq!(
            split.scene.coordinator.adapter.live_id(8),
            Some(caller8),
            "the Detailed transition touches no Inventory caller"
        );
        assert_eq!(
            split.scene.coordinator.adapter.live_id(7).unwrap(),
            match events.as_slice() {
                [CallerEvent::ExecRetired { new, .. }] => *new,
                _ => unreachable!(),
            }
        );
        let _ = detailed;
    }

    // Held handoff, changed process: the generation turns over while
    // the handoff is held, so commit refuses with custody lost and the
    // handoff is consumed without minting.
    {
        let (mut held, caller) = NativeScene::boxed();
        held.answer(7, 500, 41);
        held.witness(vec![held.row(41, 1, 7, 100, 0)]);
        let captured = held.binder_only(vec![held.row(41, 2, 7, 1_100, 1)]);
        assert_eq!(captured.len(), 1);
        assert!(
            held.scene
                .coordinator
                .mint_pending_successor(captured[0], 1_200)
                .is_some()
        );
        assert!(
            held.scene
                .coordinator
                .successor.pending_successors
                .contains_key(&caller),
            "the handoff is held, not committed"
        );
        held.scene.source.kill(7);
        held.scene.source.spawn(7, 900);
        let events = held.scene.coordinator.commit_pending_successor(
            caller,
            ImageAuthority::ScanPinned,
            1_300,
            &mut crate::attach::monotonic_ns,
        );
        let [CallerEvent::AdmitFailed { reason, .. }] = events.as_slice() else {
            panic!("a turned-over generation must refuse: {events:?}");
        };
        assert!(reason.contains("custody lost"), "{reason}");
        assert!(
            held.scene.coordinator.successor.pending_successors.is_empty(),
            "a refused handoff is consumed"
        );
        assert_eq!(held.scene.coordinator.adapter.live_id(7), None);
        assert_eq!(held.scene.coordinator.adapter.len(), 1);
    }

    // Held handoff, newer image: a second exec before commit rejects
    // the stale candidate; the renewed request services separately.
    {
        let (mut stale, caller) = NativeScene::boxed();
        stale.answer(7, 500, 41);
        stale.witness(vec![stale.row(41, 1, 7, 100, 0)]);
        let captured = stale.binder_only(vec![stale.row(41, 2, 7, 1_100, 1)]);
        stale
            .scene
            .coordinator
            .mint_pending_successor(captured[0], 1_200)
            .unwrap();
        stale.scene.source.exec(7, 300, "/bin/newer");
        let events = stale.scene.coordinator.commit_pending_successor(
            caller,
            ImageAuthority::ScanPinned,
            1_300,
            &mut crate::attach::monotonic_ns,
        );
        let [CallerEvent::AdmitFailed { reason, .. }] = events.as_slice() else {
            panic!("a newer image before commit must refuse: {events:?}");
        };
        assert!(reason.contains("newer image"), "{reason}");
    }

    // Held handoff, clean commit: the manually held handoff commits to
    // exactly one successor on original custody.
    {
        let (mut manual, caller) = NativeScene::boxed();
        manual.answer(7, 500, 41);
        manual.witness(vec![manual.row(41, 1, 7, 100, 0)]);
        let captured = manual.binder_only(vec![manual.row(41, 2, 7, 1_100, 1)]);
        manual
            .scene
            .coordinator
            .mint_pending_successor(captured[0], 1_200)
            .unwrap();
        let events = manual.scene.coordinator.commit_pending_successor(
            caller,
            ImageAuthority::ScanPinned,
            1_300,
            &mut crate::attach::monotonic_ns,
        );
        let [CallerEvent::ExecRetired { old, new }] = events.as_slice() else {
            panic!("a clean held handoff must commit: {events:?}");
        };
        assert_eq!(*old, caller);
        assert_eq!(manual.scene.coordinator.adapter.live_id(7), Some(*new));
        assert!(manual.scene.coordinator.successor.pending_successors.is_empty());
        assert!(
            manual
                .scene
                .coordinator
                .mint_pending_successor(captured[0], 1_400)
                .is_none(),
            "no second handoff for an ended caller"
        );
    }

    // Delayed proof from a second domain allocates no second
    // successor: both transitions name the old incarnation, the first
    // commits, and the replayed/delayed remainder changes nothing.
    {
        let (mut two, caller) = NativeScene::boxed();
        let second = NativeDomainId::mint();
        two.scene
            .coordinator
            .binder
            .note_exec_coverage(ExecCoverage::scripted(second, 0));
        two.cookies.answers.insert(
            ((7, 500), second),
            CookieQuery::Cookie(DomainCookie::scripted(second, 41)),
        );
        two.answer(7, 500, 41);
        two.witness(vec![two.row(41, 1, 7, 100, 0)]);
        let endpoint = two.scene.delta.endpoints[0];
        let other = WitnessRow::scripted(second, 41, 1, endpoint.object, endpoint.id, 7, 100);
        two.stage(two.stamps.read(second, vec![other]));
        two.stage(two.stamps.drain(second));
        two.stage(two.stamps.read(second, Vec::new()));
        two.scene.coordinator.commit_batch(false).unwrap();
        let first = two.binder_only(vec![two.row(41, 2, 7, 1_100, 1)]);
        assert_eq!(first.len(), 1);
        let proving = WitnessRow::scripted(second, 41, 2, endpoint.object, endpoint.id, 7, 1_100);
        let batches = [
            two.stamps.read(second, vec![proving]),
            two.stamps.drain(second),
            two.stamps.read(second, Vec::new()),
        ];
        for batch in batches {
            match batch {
                NativeBatch::Witness(read) => {
                    let coordinator = &mut two.scene.coordinator;
                    coordinator.binder.absorb_witnesses(
                        &read,
                        &coordinator.adapter,
                        &mut two.cookies,
                    );
                }
                NativeBatch::Lifecycle(drain) => {
                    two.scene.coordinator.binder.absorb_lifecycle(&drain);
                }
                _ => unreachable!("scripted read/drain only"),
            }
        }
        let delayed = two.scene.coordinator.binder.take_transitions();
        assert_eq!(delayed.len(), 1, "the second domain proves independently");
        assert_eq!(delayed[0].caller(), caller);
        let events = two.scene.coordinator.apply_exec_transition(
            first[0],
            &mut two.cookies,
            1_200,
            &mut || Some(1_200),
        );
        assert!(
            matches!(events.as_slice(), [CallerEvent::ExecRetired { old, .. }] if *old == caller),
            "{events:?}"
        );
        let events = two.scene.coordinator.apply_exec_transition(
            delayed[0],
            &mut two.cookies,
            1_300,
            &mut || Some(1_300),
        );
        assert!(events.is_empty(), "delayed proof mints nothing: {events:?}");
        let events = two.scene.coordinator.apply_exec_transition(
            first[0],
            &mut two.cookies,
            1_400,
            &mut || Some(1_400),
        );
        assert!(
            events.is_empty(),
            "replayed proof mints nothing: {events:?}"
        );
        assert_eq!(two.scene.coordinator.adapter.len(), 2);
    }

    // Stale owner refuses the handoff: a desynced owner mapping ends
    // the old incarnation without minting, and the real owner is
    // untouched.
    {
        let mut stale_owner = boxed_os_coordinator(pid);
        let caller = stale_owner
            .test_open_native_owner(pid, fixture_image(pid).unwrap(), &mut FixtureImages, now)
            .unwrap();
        let owner = stale_owner.owner_of(caller).unwrap();
        stale_owner.native_owners.owners.insert(caller, ProcessViewId::for_test(999_999));
        let domain = NativeDomainId::mint();
        let mut identity = OneTicket { domain, ticket: 41 };
        let object = crate::discovery::inventory_attach_set::AttachObjectId::scripted(0);
        let stamps = Stamps::from(now);
        stale_owner
            .binder
            .note_exec_coverage(ExecCoverage::scripted(domain, 0));
        let mut stage = |coordinator: &mut InventoryCoordinator<OsProcessSource>,
                         rows: Vec<WitnessRow>| {
            let mut events = Vec::new();
            for batch in [
                stamps.read(domain, rows),
                stamps.drain(domain),
                stamps.read(domain, Vec::new()),
            ] {
                events.extend(
                    coordinator
                        .stage_native(batch, &mut identity, now + 10)
                        .events,
                );
            }
            events
        };
        assert!(
            stage(
                &mut stale_owner,
                vec![WitnessRow::scripted(
                    domain,
                    41,
                    1,
                    object,
                    EndpointId(0),
                    pid,
                    now + 1
                )]
            )
            .is_empty()
        );
        let events = stage(
            &mut stale_owner,
            vec![WitnessRow::scripted(
                domain,
                41,
                2,
                object,
                EndpointId(1),
                pid,
                now + 2,
            )],
        );
        assert!(
            matches!(events.as_slice(), [CallerEvent::Retired { id, .. }] if *id == caller),
            "a stale owner retires without a successor: {events:?}"
        );
        stale_owner.commit_batch(false).unwrap();
        assert!(
            stale_owner
                .registry()
                .gaps()
                .iter()
                .any(|gap| gap.subject == "native exec proof not applied"),
            "the stale handoff records its refusal"
        );
        assert_eq!(stale_owner.adapter.live_id(pid), None);
        assert_eq!(stale_owner.adapter.len(), 1);
        assert_eq!(
            stale_owner
                .engine
                .inventory_owner_epochs(owner)
                .unwrap()
                .image_state,
            ImageCheck::Exact,
            "the real owner is untouched by the desync"
        );
    }

    // Exhausted owner revision refuses permanently with history
    // intact: the old incarnation retires, nothing is minted, and the
    // owner stays readable.
    {
        let mut exhausted = boxed_os_coordinator(pid);
        let object = crate::discovery::inventory_attach_set::AttachObjectId::scripted(0);
        let stamps = Stamps::from(now);
        let caller = exhausted
            .test_open_native_owner(pid, fixture_image(pid).unwrap(), &mut FixtureImages, now)
            .unwrap();
        let owner = exhausted.owner_of(caller).unwrap();
        exhausted.engine.test_exhaust_owner_revision(owner).unwrap();
        let domain = NativeDomainId::mint();
        let mut identity = OneTicket { domain, ticket: 41 };
        exhausted
            .binder
            .note_exec_coverage(ExecCoverage::scripted(domain, 0));
        let mut stage = |coordinator: &mut InventoryCoordinator<OsProcessSource>,
                         rows: Vec<WitnessRow>| {
            let mut events = Vec::new();
            for batch in [
                stamps.read(domain, rows),
                stamps.drain(domain),
                stamps.read(domain, Vec::new()),
            ] {
                events.extend(
                    coordinator
                        .stage_native(batch, &mut identity, now + 10)
                        .events,
                );
            }
            events
        };
        assert!(
            stage(
                &mut exhausted,
                vec![WitnessRow::scripted(
                    domain,
                    41,
                    1,
                    object,
                    EndpointId(0),
                    pid,
                    now + 1
                )]
            )
            .is_empty()
        );
        let events = stage(
            &mut exhausted,
            vec![WitnessRow::scripted(
                domain,
                41,
                2,
                object,
                EndpointId(1),
                pid,
                now + 2,
            )],
        );
        assert!(
            matches!(events.as_slice(), [CallerEvent::Retired { id, .. }] if *id == caller),
            "an exhausted revision retires without a successor: {events:?}"
        );
        exhausted.commit_batch(false).unwrap();
        assert!(
            exhausted
                .registry()
                .gaps()
                .iter()
                .any(|gap| gap.subject == "native exec proof not applied"),
            "the exhausted handoff records its refusal"
        );
        assert!(exhausted.engine.inventory_owner_epochs(owner).is_ok());
    }

    // Stop wins before successor admission: a held handoff releases
    // its custody at stop and no commit follows.
    {
        let (mut held_stop, caller) = NativeScene::boxed();
        held_stop.answer(7, 500, 41);
        held_stop.witness(vec![held_stop.row(41, 1, 7, 100, 0)]);
        let captured = held_stop.binder_only(vec![held_stop.row(41, 2, 7, 1_100, 1)]);
        held_stop
            .scene
            .coordinator
            .mint_pending_successor(captured[0], 1_200)
            .unwrap();
        held_stop.scene.coordinator.stop();
        assert!(
            held_stop.scene.coordinator.successor.pending_successors.is_empty(),
            "stop releases held handoffs"
        );
        assert!(
            held_stop
                .scene
                .coordinator
                .commit_pending_successor(caller, ImageAuthority::ScanPinned, 1_300, &mut || Some(
                    1_300
                ),)
                .is_empty(),
            "no commit after the release"
        );
        held_stop.scene.coordinator.commit_batch(false).unwrap();
        assert!(
            held_stop
                .gap_subjects()
                .iter()
                .any(|subject| subject == "held exec handoffs released at stop"),
            "the release is recorded"
        );
    }

    // Stop wins before successor admission and new scans: the proved
    // old incarnation still retires, no successor is minted, new
    // passes refuse without consuming a pass number, and staged facts
    // still drain.
    {
        let (mut stopped, caller) = NativeScene::boxed();
        stopped.answer(7, 500, 41);
        stopped.witness(vec![stopped.row(41, 1, 7, 100, 0)]);
        stopped.scene.coordinator.stop();
        stopped.scene.coordinator.stop();
        let events = stopped.witness(vec![stopped.row(41, 2, 7, 1_100, 1)]);
        assert!(
            matches!(events.as_slice(), [CallerEvent::Retired { id, .. }] if *id == caller),
            "stop retires the proved caller without a successor: {events:?}"
        );
        assert_eq!(stopped.scene.coordinator.adapter.live_id(7), None);
        assert_eq!(stopped.scene.coordinator.adapter.len(), 1);
        let passes_before = stopped.scene.coordinator.passes();
        let report = stopped.scene.coordinator.observe_empty_pass(
            &mut super::inventory::UnavailableImageGuard,
            &mut stopped.cookies,
            "post-stop pass",
            1_500,
        );
        assert_eq!(report.scanned, 0);
        assert!(report.events.is_empty());
        assert_eq!(report.pass, passes_before);
        assert_eq!(
            stopped.scene.coordinator.passes(),
            passes_before,
            "a refused pass consumes no pass number"
        );
        stopped.scene.coordinator.commit_batch(false).unwrap();
        let subjects = stopped.gap_subjects();
        for want in [
            "successor admission refused while stopped",
            "scan refused after stop",
        ] {
            assert!(
                subjects.iter().any(|subject| subject == want),
                "the refusal is recorded: {subjects:?}"
            );
        }
    }
}

/// A normal single-thread exit reaches sched_process_exit before
/// exit_notify makes its pidfd readable. The source's still-held pin
/// scripts that interval; it is not a positive live-worker witness.
#[test]
fn automatic_exec_single_thread_exit_before_pidfd_ready_has_no_link_loss() {
    let (mut native, caller) = NativeScene::boxed();
    native.scene.source.set_leader_exit_observation(
        7,
        crate::process::leader_exit::LeaderExitObservation::Unresolved,
    );
    native.scene.source.poison_reopen();
    let opens_before = native.scene.source.reopen_attempts();
    // SAFETY: DiscoveryRecord contains only integer fields.
    let mut record: p11scope_ebpf_common::DiscoveryRecord = unsafe { std::mem::zeroed() };
    record.hook_ts_ns = 1_500;
    record.pid_tgid = (u64::from(7u32) << 32) | u64::from(7u32);
    record.kind = p11scope_ebpf_common::DISCOVERY_KIND_LEADER_EXIT;

    // The ordinary exit is not complete yet: the original pin still
    // holds, but no non-leader liveness proof has been supplied.
    let receipt = native.stage(NativeBatch::Lifecycle(DiscoveryBatch::scripted(
        native.domain,
        vec![record],
        native.stamps.tick(),
    )));
    assert!(receipt.events.is_empty(), "{:?}", receipt.events);
    native.scene.coordinator.commit_batch(false).unwrap();
    let adapter = &native.scene.coordinator.adapter;
    assert_eq!(adapter.live_id(7), Some(caller), "original custody stays");
    assert_eq!(adapter.live_pin(7).unwrap().1, &(7, 500));
    assert!(!adapter.record(caller).unwrap().retired, "no tombstone");

    // Now the same ordinary exit completes. A later empty lifecycle
    // pass must not leave an irreversible false worker-loss history.
    native.scene.source.kill(7);
    let receipt = native.drain();
    assert!(receipt.events.is_empty(), "{:?}", receipt.events);
    native.scene.coordinator.commit_batch(false).unwrap();
    assert_eq!(
        native.scene.source.reopen_attempts(),
        opens_before,
        "exit adjudication never reopens the numeric PID"
    );
    assert!(
        native
            .scene
            .coordinator
            .registry
            .gaps()
            .iter()
            .all(|gap| gap.caller != Some(caller) || gap.subject != "leader task link loss"),
        "a held pin during ordinary exit is not evidence of surviving workers: {:?}",
        native.scene.coordinator.registry.gaps(),
    );
}
