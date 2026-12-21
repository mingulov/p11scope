
/// H6 slice 3 oracle 3: "N requests/credits/owner reservations work; N+1
/// refuses with one finite gap and no eviction of protected owners.
/// Exercise failed pin duplication, scan, detach/attach, postcheck,
/// receipt, clock/serial exhaustion and stop at every stage. Retry and
/// stop release owned resources exactly once; healthy recovery still
/// progresses under backlog."
///
/// Every N/N+1 leg below asserts at the actual shared reservation (the
/// admission API and its exact occupancy accounting), never at a
/// container length alone.
#[test]
fn automatic_exec_recovery_budget_failure_and_stop_are_finite() {
    use crate::discovery::caller_registry::ProcessSource;
    use crate::discovery::engine::tests::detailed_proof_driver as trace_driver;

    // Caller budget N/N+1 at the shared reservation: 2 works, the
    // 3rd (the exec successor) refuses with the exact occupancy.
    {
        let mut conv = Box::new(ConversionScene::new());
        let pid = std::process::id();
        let detailed = conv.detailed();
        let c1 = conv.caller;
        let child_started = std::time::Instant::now();
        let mut child = H6Child::spawn();
        let sibling = conv
            .scene
            .coordinator
            .adapter_mut()
            .admit(child.pid(), ImageAuthority::ScanPinned, 60)
            .unwrap();
        let retained_sibling_exe = conv
            .scene
            .coordinator
            .adapter()
            .record(sibling)
            .unwrap()
            .exe
            .clone();
        conv.scene.coordinator.adapter_mut().set_max_callers(2);
        let events = h6_wave(&mut conv, detailed, vec![(7, 2, pid, 1_500)], 2_000);
        let [
            CallerEvent::AdmitFailed {
                pid: failed,
                reason,
                budget,
            },
        ] = events.as_slice()
        else {
            panic!("a full budget must refuse the successor: {events:?}");
        };
        assert_eq!(*failed, pid);
        assert!(
            reason.contains("post-exec re-admission failed"),
            "the refusal names the recovery stage: {reason}"
        );
        assert_eq!(
            budget.unwrap(),
            BudgetRefusal {
                resource: "callers",
                limit: 2,
                requested: 3,
            },
            "N+1 refuses with the exact requested occupancy"
        );
        assert_eq!(
            conv.scene.coordinator.adapter().admit_refused(),
            1,
            "the refusal counts exactly once"
        );
        // The image end is fact (the old retires) but no successor is
        // minted, and the protected live sibling is untouched: no
        // eviction, no disturbance.
        {
            let adapter = conv.scene.coordinator.adapter();
            assert!(adapter.record(c1).unwrap().retired);
            assert_eq!(adapter.live_id(pid), None);
            assert!(!adapter.record(sibling).unwrap().retired);
            assert_eq!(adapter.live_id(child.pid()), Some(sibling));
            assert_eq!(adapter.len(), 2);
        }
        // Retry after room frees: the pid re-admits fresh through the
        // ordinary scan path, binds its image, and completes S1. The
        // refused handoff held nothing: a stop now records no held
        // release.
        conv.scene.coordinator.adapter_mut().set_max_callers(3);
        let observed: std::collections::BTreeSet<u32> = [pid, child.pid()].into_iter().collect();
        let current_sibling_exe = OsProcessSource.exe_identity(child.pid());
        let sibling_pin_same = conv
            .scene
            .coordinator
            .adapter()
            .live_pin(child.pid())
            .map(|(_, pin)| pin.still_the_same());
        let child_elapsed = child_started.elapsed();
        let readmitted = {
            let scene = &mut conv.scene;
            scene.coordinator.adapter_mut().reconcile(
                &observed,
                &mut |_| ImageAuthority::ScanPinned,
                2_500,
            )
        };
        let child_status = child.0.try_wait();
        assert!(
            matches!(readmitted.as_slice(), [CallerEvent::Admitted { .. }]),
            "the live pid re-admits fresh: {readmitted:?}; sibling={sibling:?}, \
             retained_exe={retained_sibling_exe:?}, current_exe={current_sibling_exe:?}, \
             pin_same={sibling_pin_same:?}, child_status={child_status:?}, \
             child_elapsed={child_elapsed:?}"
        );
        let fresh = conv.scene.coordinator.adapter().live_id(pid).unwrap();
        assert_ne!(fresh, c1, "the fresh admission mints a new caller");
        h6_map(&mut conv, fresh, pid, 2_600);
        set_sight(3_005);
        conv.scene
            .bind_image(detailed, vec![(7, 3, pid, 2_700)], 3_000);
        let module = conv.scene.module.clone();
        let image3 = h6_successor_image(3);
        assert_eq!(conv.scene.bind(fresh, &module, detailed, image3), Ok(()));
        let coverage = LaneCoverage::scripted(
            detailed,
            image3,
            conv.endpoint(conv.init_slot),
            vec![conv.ids[2]],
        );
        let router = conv.ids[2];
        h6_register(&mut conv, fresh, &coverage, router, 3_100, None);
        let init = CallEvidence::scripted(
            detailed,
            image3,
            21,
            router,
            Some(conv.endpoint(conv.init_slot)),
            conv.init_event(3_120),
        );
        h6_feed(
            &mut conv,
            fresh,
            init,
            CallStanding::Current(&coverage),
            None,
        );
        let sign = CallEvidence::scripted(
            detailed,
            image3,
            22,
            router,
            Some(conv.endpoint(conv.sign_slot)),
            conv.sign_event(3_130),
        );
        h6_feed(
            &mut conv,
            fresh,
            sign,
            CallStanding::Current(&coverage),
            None,
        );
        conv.commit();
        assert_eq!(
            conv.edge_rows()[0],
            (Some(2), 0, false, 1, 1),
            "the retried image recovers cleanly"
        );
        let gaps_before = conv.gap_pairs().len();
        conv.scene.coordinator.stop();
        assert_eq!(
            conv.gap_pairs().len(),
            gaps_before,
            "the refused handoff held nothing to release"
        );
    }

    // Semantic binding cap N/N+1: the first binding holds, the second
    // refuses Capacity, the protected binding is never evicted, and room
    // lets the retry through.
    {
        let mut conv = Box::new(ConversionScene::new());
        let detailed = conv.detailed();
        let child = H6Child::spawn();
        let candidate = conv
            .scene
            .coordinator
            .adapter_mut()
            .admit(child.pid(), ImageAuthority::ScanPinned, 60)
            .unwrap();
        h6_map(&mut conv, candidate, child.pid(), 70);
        conv.scene.answer(child.pid(), detailed, 9);
        set_sight(1_005);
        conv.scene
            .bind_image(detailed, vec![(9, 1, child.pid(), 100)], 1_000);
        conv.scene
            .coordinator
            .semantic_bindings_mut()
            .reference_limit(1);
        let module = conv.scene.module.clone();
        let image = ImageIdentity {
            task_cookie: 9,
            exec_id: 1,
        };
        assert_eq!(
            conv.scene.bind(candidate, &module, detailed, image),
            Err(SemanticBindingRefusal::Capacity),
            "N+1 refuses at the shared binding reservation"
        );
        assert_eq!(
            conv.scene.coordinator.semantic_bindings().len(),
            1,
            "the refusal mints no binding"
        );
        assert!(
            conv.scene
                .coordinator
                .semantic_bindings()
                .get(conv.caller)
                .is_some(),
            "the protected binding is never evicted"
        );
        conv.scene
            .coordinator
            .semantic_bindings_mut()
            .reference_limit(2);
        assert_eq!(conv.scene.bind(candidate, &module, detailed, image), Ok(()));
        assert_eq!(conv.scene.coordinator.semantic_bindings().len(), 2);
    }

    // Semantic queue N/N+1: one ordinary quantum stages; the second
    // refuses with exactly one finite backpressure gap, and the first
    // still finalizes on commit.
    {
        let mut conv = Box::new(ConversionScene::new());
        let detailed = conv.detailed();
        conv.scene
            .coordinator
            .stage_semantic_batch(SemanticBatch::scripted(detailed, Vec::new(), 100));
        conv.scene
            .coordinator
            .stage_semantic_batch(SemanticBatch::scripted(detailed, Vec::new(), 110));
        conv.commit_with_lane();
        let backpressure = conv
            .gap_pairs()
            .iter()
            .filter(|(subject, _)| subject == "semantic collection backpressure")
            .count();
        assert_eq!(
            backpressure,
            1,
            "N+1 refuses with one finite gap: {:?}",
            conv.gap_pairs()
        );
        assert!(conv.lane.take_recorded_gaps().is_empty());
        conv.scene
            .coordinator
            .stage_semantic_batch(SemanticBatch::scripted(detailed, Vec::new(), 120));
        conv.commit_with_lane();
        let backpressure = conv
            .gap_pairs()
            .iter()
            .filter(|(subject, _)| subject == "semantic collection backpressure")
            .count();
        assert_eq!(backpressure, 1, "the published quantum clears the queue");
    }

    // Lane negatives N/N+1 at the actual reservation: 64 stage, the
    // 65th refuses the whole batch.
    {
        let conv = ConversionScene::new();
        let domain = conv.detailed();
        let sixty_four = vec![LaneNegative::CutBarrier { ordinal: 1 }; 64];
        assert!(
            SemanticBatch::from_tick_report(
                domain,
                crate::semantic_capture::TickReport::default(),
                sixty_four,
                100,
            )
            .is_ok(),
            "N lane negatives stage"
        );
        let sixty_five = vec![LaneNegative::CutBarrier { ordinal: 1 }; 65];
        assert_eq!(
            SemanticBatch::from_tick_report(
                domain,
                crate::semantic_capture::TickReport::default(),
                sixty_five,
                100,
            )
            .map(|_| ()),
            Err(SemanticRefusal::Unavailable),
            "N+1 refuses the whole batch"
        );
    }

    // Trace pool N/N+1 at the shared reservation: the pool fills to
    // its exact cap; in-flight work still completes (it holds its own
    // reservation), new seeding defers while full (never drops), and
    // releasing the filler lets recovery proceed with exact accounting.
    {
        let (mut engine, mut io) = trace_driver::fixture();
        trace_driver::seed(&mut engine, &mut io);
        assert_eq!(trace_driver::calls(&io, 20, 11, 0), 1);
        io.cookie.set(Some(11));
        assert!(trace_driver::service(&mut engine, &mut io).is_empty());
        trace_driver::empty(&io);
        let mut first = trace_driver::service(&mut engine, &mut io);
        assert_eq!(first.len(), 1);
        let mut store = crate::trace_identity::TraceIdentityStore::new(io.proof.clone());
        store.admit(first.pop().unwrap()).unwrap();
        assert_eq!(
            io.proof.usage(),
            (2, 28),
            "the store receipt plus the engine's pending re-seed"
        );
        let filler: Vec<_> = (0..16_382).map(|_| io.proof.reserve(0).unwrap()).collect();
        assert_eq!(io.proof.usage(), (16_384, 28));
        assert!(matches!(
            io.proof.reserve(0),
            Err(crate::attach::detailed_identity::TraceProofUnknown::Budget)
        ));
        // The in-flight re-seed completes under the full pool on fresh
        // successor evidence: the cap gates new reservations, never
        // reserved work.
        let mut second = Vec::new();
        for _ in 0..6 {
            assert_eq!(trace_driver::calls(&io, io.proof.test_time() + 1, 11, 1), 1);
            trace_driver::empty(&io);
            second.extend(trace_driver::service(&mut engine, &mut io));
            if !second.is_empty() {
                break;
            }
        }
        assert_eq!(second.len(), 1, "reserved work completes at capacity");
        // No new seed starts while the pool is full: service defers.
        assert_eq!(io.proof.usage(), (16_384, 28));
        for _ in 0..3 {
            assert!(
                trace_driver::service(&mut engine, &mut io).is_empty(),
                "new seeding defers at capacity, never drops"
            );
        }
        assert_eq!(io.proof.usage(), (16_384, 28));
        drop(filler);
        assert_eq!(
            io.proof.usage(),
            (2, 28),
            "the filler releases exactly once"
        );
        trace_driver::service(&mut engine, &mut io);
        assert_eq!(io.proof.usage(), (3, 42), "recovery re-seeds after release");
        store.admit(second.pop().unwrap()).unwrap();
        drop(store);
        drop(engine);
        assert_eq!(io.proof.usage(), (0, 0));
    }

    // Failed attach, pin duplication and scan, each finite with history
    // intact; the retry reuses the one stored pin and succeeds.
    {
        use crate::discovery::native_binding::UnboundReason;

        let mut conv = Box::new(ConversionScene::new());
        let detailed = conv.detailed();
        let child = H6Child::spawn();
        let candidate = conv
            .scene
            .coordinator
            .adapter_mut()
            .admit(child.pid(), ImageAuthority::ScanPinned, 60)
            .unwrap();
        conv.scene.answer(child.pid(), detailed, 9);
        set_sight(1_005);
        conv.scene
            .bind_image(detailed, vec![(9, 1, child.pid(), 100)], 1_000);
        let module = conv.scene.module.clone();
        let image = ImageIdentity {
            task_cookie: 9,
            exec_id: 1,
        };
        // Attach: the mapping is not established yet.
        assert_eq!(
            conv.scene.bind(candidate, &module, detailed, image),
            Err(SemanticBindingRefusal::MappingIncomplete),
            "unmapped candidates refuse before any pin work"
        );
        assert_eq!(conv.scene.coordinator.semantic_bindings().len(), 1);
        h6_map(&mut conv, candidate, child.pid(), 1_100);
        // Pin duplication: the identity reports the process exited.
        conv.scene
            .identity
            .answers
            .insert((child.pid(), detailed), CookieQuery::Exited);
        assert_eq!(
            conv.scene.bind(candidate, &module, detailed, image),
            Err(SemanticBindingRefusal::ImageUnproven(
                UnboundReason::CallerExited
            )),
            "a dead process fails pin duplication honestly"
        );
        assert_eq!(conv.scene.coordinator.semantic_bindings().len(), 1);
        // Scan: the identity is temporarily unavailable.
        conv.scene.identity.answers.insert(
            (child.pid(), detailed),
            CookieQuery::Unavailable("scripted scan outage".into()),
        );
        assert_eq!(
            conv.scene.bind(candidate, &module, detailed, image),
            Err(SemanticBindingRefusal::ImageUnproven(
                UnboundReason::CookieUnavailable
            )),
            "an unavailable scan fails without minting"
        );
        assert_eq!(conv.scene.coordinator.semantic_bindings().len(), 1);
        // Retry with proof present succeeds on the one stored pin, and
        // re-proof reuses that same Arc: retries never re-duplicate.
        conv.scene.identity.answers.insert(
            (child.pid(), detailed),
            CookieQuery::Cookie(DomainCookie::scripted(detailed, 9)),
        );
        assert_eq!(conv.scene.bind(candidate, &module, detailed, image), Ok(()));
        assert_eq!(conv.scene.coordinator.semantic_bindings().len(), 2);
        let first_pin = conv
            .scene
            .coordinator
            .semantic_bindings()
            .get(candidate)
            .unwrap()
            .pin();
        assert_eq!(conv.scene.bind(candidate, &module, detailed, image), Ok(()));
        let second_pin = conv
            .scene
            .coordinator
            .semantic_bindings()
            .get(candidate)
            .unwrap()
            .pin();
        assert!(
            std::sync::Arc::ptr_eq(&first_pin, &second_pin),
            "re-proof shares the stored pin, never duplicates it"
        );
    }

    // Failed postcheck in the exec context: the cut fails, semantic
    // authority ends permanently for the domain, and broad Inventory
    // continues.
    {
        let mut conv = Box::new(ConversionScene::new());
        let pid = std::process::id();
        let detailed = conv.detailed();
        let events = h6_wave(&mut conv, detailed, vec![(7, 2, pid, 1_500)], 2_000);
        let [CallerEvent::ExecRetired { new, .. }] = events.as_slice() else {
            panic!("the proven EXEC must retire: {events:?}");
        };
        let successor = *new;
        h6_map(&mut conv, successor, pid, 2_100);
        set_sight(3_005);
        conv.scene
            .bind_image(detailed, vec![(7, 2, pid, 2_500)], 3_000);
        let module = conv.scene.module.clone();
        assert_eq!(
            conv.scene
                .bind(successor, &module, detailed, h6_successor_image(2)),
            Ok(())
        );
        conv.prove_and_mark_tail();
        conv.lane.fail_cut_once();
        conv.lane.script_cut_barrier(9);
        conv.commit_with_lane();
        let ended = conv
            .gap_pairs()
            .iter()
            .filter(|(subject, _)| subject == "semantic authority ended for domain")
            .count();
        assert_eq!(
            ended,
            1,
            "the failed cut ends authority once: {:?}",
            conv.gap_pairs()
        );
        // New semantic authority refuses permanently afterwards.
        conv.scene
            .coordinator
            .stage_semantic_batch(SemanticBatch::scripted(detailed, Vec::new(), 3_200));
        conv.commit_with_lane();
        let refused = conv
            .gap_pairs()
            .iter()
            .filter(|(subject, _)| subject == "semantic batch refused for an ended domain")
            .count();
        assert_eq!(
            refused,
            1,
            "ended domains refuse new batches: {:?}",
            conv.gap_pairs()
        );
        // Broad Inventory continues: the retired old edge keeps its
        // retained history while the successor edge stays mapped.
        let mid = conv
            .scene
            .coordinator
            .registry()
            .module_id_for(&conv.scene.module.clone())
            .unwrap();
        assert_eq!(
            conv.scene
                .coordinator
                .registry()
                .edge(conv.caller, mid)
                .unwrap()
                .mapping,
            MappingState::Ended,
            "the retired old edge keeps its ended history"
        );
        assert_eq!(
            conv.scene
                .coordinator
                .registry()
                .edge(successor, mid)
                .unwrap()
                .mapping,
            MappingState::Mapped,
            "the successor edge stays mapped through the semantic failure"
        );
    }

    // Clock/serial exhaustion: a sentinel loss observation exhausts the
    // proof ledger permanently. New reservations and seeds refuse with
    // LifecycleLoss while every proven fact stands.
    {
        let (mut engine, mut io) = trace_driver::fixture();
        trace_driver::seed(&mut engine, &mut io);
        assert_eq!(trace_driver::calls(&io, 20, 11, 0), 1);
        io.cookie.set(Some(11));
        assert!(trace_driver::service(&mut engine, &mut io).is_empty());
        trace_driver::empty(&io);
        let mut first = trace_driver::service(&mut engine, &mut io);
        assert_eq!(first.len(), 1);
        let mut store = crate::trace_identity::TraceIdentityStore::new(io.proof.clone());
        let receipt0 = first.pop().unwrap();
        let key0 = receipt0.key();
        store.admit(receipt0).unwrap();
        assert_eq!(store.lookup(key0, 20).path(), Some("/owned/fixture"));
        let usage_before = io.proof.usage();
        let exhausted = engine
            .with_trace_frame(&mut io, |_, io, work| {
                Ok(io.proof.test_refresh_read(work, Ok(u64::MAX)).is_err())
            })
            .unwrap();
        assert!(exhausted, "the sentinel loss observation fails the read");
        assert!(matches!(
            io.proof.reserve(0),
            Err(crate::attach::detailed_identity::TraceProofUnknown::LifecycleLoss)
        ));
        let view =
            crate::process::ProcessView::open(crate::process::ProcessViewId(0), std::process::id())
                .unwrap();
        assert!(matches!(
            io.proof.can_seed(&view),
            Err(crate::attach::detailed_identity::TraceProofUnknown::LifecycleLoss)
        ));
        assert_eq!(
            io.proof.usage(),
            usage_before,
            "accounting freezes at exhaustion"
        );
        assert_eq!(
            store.lookup(key0, 20).path(),
            Some("/owned/fixture"),
            "proven facts stand through exhaustion"
        );
    }

    // Stop is finite and exact: new scans, exec admissions and retries
    // refuse; staged lifecycle/semantic facts still drain; stop releases
    // exactly once.
    {
        let mut conv = Box::new(ConversionScene::new());
        let pid = std::process::id();
        let detailed = conv.detailed();
        let c1 = conv.caller;
        let child = H6Child::spawn();
        let sibling = conv
            .scene
            .coordinator
            .adapter_mut()
            .admit(child.pid(), ImageAuthority::ScanPinned, 60)
            .unwrap();
        h6_map(&mut conv, sibling, child.pid(), 70);
        conv.scene.answer(child.pid(), detailed, 9);
        set_sight(1_005);
        conv.scene
            .bind_image(detailed, vec![(9, 1, child.pid(), 100)], 1_000);
        let module = conv.scene.module.clone();
        let image9 = ImageIdentity {
            task_cookie: 9,
            exec_id: 1,
        };
        assert_eq!(conv.scene.bind(sibling, &module, detailed, image9), Ok(()));
        let sibling_custody = conv
            .scene
            .coordinator
            .adapter()
            .shared_semantic_custody(sibling)
            .unwrap();

        let gaps_before = conv.gap_pairs().len();
        let passes_before = conv.scene.coordinator.passes();
        conv.scene.coordinator.stop();
        assert_eq!(
            conv.gap_pairs().len(),
            gaps_before,
            "an unheld stop records no release"
        );
        // New scans refuse after stop.
        let mut guard = crate::discovery::engine::inventory::UnavailableImageGuard;
        let report = {
            let scene = &mut conv.scene;
            scene
                .coordinator
                .scan_pass(
                    &crate::discovery::engine::inventory_coordinator::InventoryScope::Pid(pid),
                    None,
                    &mut guard,
                    &mut scene.identity,
                    6_000,
                    5_000,
                )
                .unwrap()
        };
        assert_eq!(report.scanned, 0, "refused scans scan nothing");
        assert!(!report.engine_changed);
        assert!(report.events.is_empty());
        assert_eq!(
            conv.scene.coordinator.passes(),
            passes_before,
            "refused scans consume no pass number"
        );
        conv.commit_with_lane();
        let refused_scans = conv
            .gap_pairs()
            .iter()
            .filter(|(subject, _)| subject == "scan refused after stop")
            .count();
        assert_eq!(
            refused_scans,
            1,
            "one finite scan refusal: {:?}",
            conv.gap_pairs()
        );
        // Staged lifecycle facts still drain. This independent /bin/sleep
        // is not a zombie leader with a live worker: its held pidfd alone
        // cannot turn an injected exit into a survivor-loss claim.
        // SAFETY: DiscoveryRecord contains only integer fields.
        let mut exit_record: p11scope_ebpf_common::DiscoveryRecord = unsafe { std::mem::zeroed() };
        exit_record.hook_ts_ns = 5_500;
        exit_record.pid_tgid = (u64::from(child.pid()) << 32) | u64::from(child.pid());
        exit_record.kind = p11scope_ebpf_common::DISCOVERY_KIND_LEADER_EXIT;
        {
            let scene = &mut conv.scene;
            let batch = DiscoveryBatch::scripted(detailed, vec![exit_record], 5_600);
            let receipt = scene.coordinator.stage_native(
                NativeBatch::Lifecycle(batch),
                &mut scene.identity,
                5_601,
            );
            assert!(receipt.events.is_empty());
            scene.coordinator.commit_batch(false).unwrap();
        }
        let link_loss = conv
            .gap_pairs()
            .iter()
            .filter(|(subject, _)| subject == "leader task link loss")
            .count();
        assert_eq!(
            link_loss, 0,
            "an ordinary live child is not a proven survivor group"
        );
        assert_eq!(
            conv.gap_pairs()
                .iter()
                .filter(|(subject, _)| subject == "leader exit status unresolved at stop")
                .count(),
            1,
            "the drained unproved hook has one explicit final uncertainty"
        );
        let adapter = conv.scene.coordinator.adapter();
        assert!(
            adapter.leader_exit_pending(sibling),
            "unproved semantic authority stays fenced"
        );
        assert_eq!(adapter.live_id(child.pid()), Some(sibling));
        assert!(
            !adapter.record(sibling).unwrap().retired,
            "no invented tombstone"
        );
        assert!(
            Arc::ptr_eq(
                &sibling_custody,
                &adapter.shared_semantic_custody(sibling).unwrap()
            ),
            "the exact original custody is retained"
        );
        // Exec admissions refuse after stop: the old retires, no
        // successor is minted, no retry is scheduled.
        let events = h6_wave(&mut conv, detailed, vec![(7, 2, pid, 5_700)], 5_800);
        let [CallerEvent::Retired { id, .. }] = events.as_slice() else {
            panic!("a stopped EXEC retires without a successor: {events:?}");
        };
        assert_eq!(*id, c1);
        {
            let adapter = conv.scene.coordinator.adapter();
            assert_eq!(adapter.live_id(pid), None);
            assert_eq!(adapter.len(), 2, "no successor incarnation was minted");
        }
        let refused_admission = conv
            .gap_pairs()
            .iter()
            .filter(|(subject, _)| subject == "successor admission refused while stopped")
            .count();
        assert_eq!(refused_admission, 1);
        // Semantic absorption still drains: a staged quantum finalizes
        // and clears after stop.
        conv.scene
            .coordinator
            .stage_semantic_batch(SemanticBatch::scripted(detailed, Vec::new(), 5_900));
        conv.commit_with_lane();
        conv.scene
            .coordinator
            .stage_semantic_batch(SemanticBatch::scripted(detailed, Vec::new(), 5_910));
        conv.commit_with_lane();
        let backpressure = conv
            .gap_pairs()
            .iter()
            .filter(|(subject, _)| subject == "semantic collection backpressure")
            .count();
        assert_eq!(backpressure, 0, "staged quanta keep finalizing after stop");
        // Stop releases exactly once: a second stop adds nothing.
        let gaps_mid = conv.gap_pairs().len();
        conv.scene.coordinator.stop();
        assert_eq!(conv.gap_pairs().len(), gaps_mid);
    }

    // Held handoffs release exactly once at stop: the cgroup control
    // holds-then-commits, while the stopped handoff releases without
    // ever minting its successor.
    {
        let mut scene = Box::new(CgroupScene::new());
        let pid = scene.child.id();
        let detailed = scene.lane.domain();
        let mut identity = ScriptedPidIdentity::default();
        identity.answers.insert(
            (pid, detailed),
            CookieQuery::Cookie(DomainCookie::scripted(detailed, 7)),
        );
        let c1 = scene.caller;
        // T1 holds silently: the old retires with no successor yet.
        let events = h6_native_wave(
            &mut scene.coordinator,
            &mut identity,
            detailed,
            vec![(7, 2, pid, 2_500)],
            3_000,
        );
        let [CallerEvent::Retired { id, .. }] = events.as_slice() else {
            panic!("a held handoff retires silently: {events:?}");
        };
        assert_eq!(*id, c1);
        assert_eq!(scene.coordinator.adapter().live_id(pid), None);
        assert_eq!(scene.coordinator.adapter().len(), 1);
        // Control: the next transaction commits the held successor.
        let outcome = scene.pass(CgroupWalkLimits::default(), 4_000);
        assert_eq!(outcome, ScopedCollectionOutcome::Complete);
        let c2 = scene.coordinator.adapter().live_id(pid).unwrap();
        assert_ne!(c2, c1, "the held handoff commits its successor");
        // T2 binds, then holds again.
        let bound = h6_native_wave(
            &mut scene.coordinator,
            &mut identity,
            detailed,
            vec![(7, 2, pid, 4_500)],
            5_000,
        );
        assert!(bound.is_empty(), "first sight binds: {bound:?}");
        let events = h6_native_wave(
            &mut scene.coordinator,
            &mut identity,
            detailed,
            vec![(7, 3, pid, 5_500)],
            6_000,
        );
        assert!(
            matches!(events.as_slice(), [CallerEvent::Retired { .. }]),
            "the second handoff holds: {events:?}"
        );
        assert_eq!(scene.coordinator.adapter().live_id(pid), None);
        // Stop releases the held handoff exactly once.
        let gaps_before = scene.gap_pairs().len();
        scene.coordinator.stop();
        scene.coordinator.commit_batch(false).unwrap();
        let released = scene.gap_pairs()[gaps_before..]
            .iter()
            .filter(|(subject, _)| subject == "held exec handoffs released at stop")
            .count();
        assert_eq!(
            released,
            1,
            "one finite held release: {:?}",
            scene.gap_pairs()
        );
        // No collection applies afterwards: the gate holds, and no
        // successor was ever minted for the released handoff.
        let collection = scene
            .coordinator
            .cgroup_collector(
                CgroupWalkState::default(),
                CgroupWalkLimits::default(),
                CollectionControl::new(None),
                None,
                crate::scope::inventory_cgroup::CollectionProgress::new(),
            )
            .unwrap()();
        let refused = scene.coordinator.apply_cgroup_collection(collection, 7_000);
        assert!(
            refused.is_err_and(|error| format!("{error:#}").contains("coordinator stopped")),
            "post-stop collections refuse at the gate"
        );
        assert_eq!(scene.coordinator.adapter().live_id(pid), None);
        assert_eq!(
            scene.coordinator.adapter().len(),
            2,
            "no successor was ever minted for the released handoff"
        );
        let gaps_mid = scene.gap_pairs().len();
        scene.coordinator.stop();
        scene.coordinator.commit_batch(false).unwrap();
        assert_eq!(
            scene.gap_pairs().len(),
            gaps_mid,
            "the second stop releases nothing twice"
        );
    }

    // Healthy recovery progresses under backlog: the semantic queue is
    // saturated when the EXEC lands, yet the successor still commits,
    // binds and completes S1.
    {
        let mut conv = Box::new(ConversionScene::new());
        let pid = std::process::id();
        let detailed = conv.detailed();
        let c1 = conv.caller;
        let events = h6_wave(&mut conv, detailed, vec![(7, 2, pid, 1_500)], 2_000);
        let [CallerEvent::ExecRetired { old, new }] = events.as_slice() else {
            panic!("the proven EXEC must retire: {events:?}");
        };
        assert_eq!(
            (*old, *new),
            (c1, conv.scene.coordinator.adapter().live_id(pid).unwrap())
        );
        let successor = *new;
        // Saturate the semantic queue before recovery runs.
        conv.scene
            .coordinator
            .stage_semantic_batch(SemanticBatch::scripted(detailed, Vec::new(), 2_100));
        conv.scene
            .coordinator
            .stage_semantic_batch(SemanticBatch::scripted(detailed, Vec::new(), 2_110));
        // Recovery proceeds through ordinary work anyway.
        h6_map(&mut conv, successor, pid, 2_200);
        set_sight(3_005);
        conv.scene
            .bind_image(detailed, vec![(7, 2, pid, 2_500)], 3_000);
        let module = conv.scene.module.clone();
        let image2 = h6_successor_image(2);
        assert_eq!(
            conv.scene.bind(successor, &module, detailed, image2),
            Ok(())
        );
        let coverage = LaneCoverage::scripted(
            detailed,
            image2,
            conv.endpoint(conv.init_slot),
            vec![conv.ids[0]],
        );
        let router = conv.ids[0];
        h6_register(&mut conv, successor, &coverage, router, 3_100, None);
        let init = CallEvidence::scripted(
            detailed,
            image2,
            31,
            router,
            Some(conv.endpoint(conv.init_slot)),
            conv.init_event(3_120),
        );
        h6_feed(
            &mut conv,
            successor,
            init,
            CallStanding::Current(&coverage),
            None,
        );
        let sign = CallEvidence::scripted(
            detailed,
            image2,
            32,
            router,
            Some(conv.endpoint(conv.sign_slot)),
            conv.sign_event(3_130),
        );
        h6_feed(
            &mut conv,
            successor,
            sign,
            CallStanding::Current(&coverage),
            None,
        );
        conv.commit_with_lane();
        assert_eq!(
            conv.edge_rows(),
            vec![(Some(2), 0, false, 1, 1)],
            "recovery completes S1 under backlog"
        );
        let backpressure = conv
            .gap_pairs()
            .iter()
            .filter(|(subject, _)| subject == "semantic collection backpressure")
            .count();
        assert_eq!(
            backpressure, 1,
            "the backlog refusal stands disclosed exactly once"
        );
        assert!(conv.lane.take_recorded_gaps().is_empty());
    }

    // Runtime wiring: with the stop already requested, the classic loop
    // latches the host gate and runs zero passes — no new scan, attach,
    // or successor work — stopping its host exactly once.
    {
        use crate::inventory_capture::{
            CollectJob, LaneHost, LoopClock, NativeLane, PassDriver, Publish,
            run_classic_finalizing,
        };

        struct H6Pin;
        struct H6Targets;
        impl crate::attach::inventory::capture::CaptureTargets for H6Targets {
            fn target(
                &self,
                _object: AttachObjectId,
            ) -> Option<&crate::discovery::identity::RetainedInventoryTarget> {
                None
            }
        }
        struct H6Host {
            stops: usize,
            targets: H6Targets,
        }
        impl LaneHost<H6Pin> for H6Host {
            fn begin_capture_coverage(
                &mut self,
                _scope: crate::attach::inventory::capture::CaptureScopeCoverage,
            ) {
            }
            fn abandon_capture_coverage(&mut self) {}
            fn note_extend_receipt(
                &mut self,
                _receipt: &crate::attach::inventory::capture::ExtendReceipt,
                _kind: crate::discovery::engine::inventory_coordinator::ReceiptKind,
            ) {
            }
            fn note_capture_custody(
                &mut self,
                _custody: &crate::attach::inventory::capture::ScopeCustody,
            ) {
            }
            fn take_target_delta(&mut self) -> crate::discovery::inventory_attach_set::TargetDelta {
                crate::discovery::inventory_attach_set::TargetDelta::default()
            }
            fn capture_targets(&self) -> &dyn crate::attach::inventory::capture::CaptureTargets {
                &self.targets
            }
            fn stage_native(
                &mut self,
                _batch: NativeBatch,
                _identity: &mut dyn NativeIdentity<H6Pin>,
                _now_ns: u64,
            ) -> crate::discovery::engine::inventory_coordinator::NativeReceipt {
                crate::discovery::engine::inventory_coordinator::NativeReceipt::default()
            }
            fn end_capture_coverage(&mut self, _at_ns: u64) {}
            fn note_native_lane(&mut self) {}
            fn note_scope_gap(&mut self, _subject: String, _reason: String) {}
            fn note_refresh_loss(&mut self, _reason: String) {}
            fn stop_coordinator(&mut self) {
                self.stops += 1;
            }
        }
        struct H6NoLane;
        impl NativeIdentity<H6Pin> for H6NoLane {
            fn owner_image(&mut self, _pid: u32) -> Option<BoundImage> {
                unreachable!("the wiring probe runs without a lane")
            }
            fn query_cookie(&mut self, _domain: NativeDomainId, _pin: &H6Pin) -> CookieQuery {
                unreachable!("the wiring probe runs without a lane")
            }
        }
        impl crate::inventory_capture::CaptureLane<H6Pin> for H6NoLane {
            fn domain(&self) -> NativeDomainId {
                unreachable!("the wiring probe runs without a lane")
            }
            fn scope_coverage(&self) -> crate::attach::inventory::capture::CaptureScopeCoverage {
                unreachable!("the wiring probe runs without a lane")
            }
            fn extend(
                &mut self,
                _delta: crate::discovery::inventory_attach_set::TargetDelta,
                _targets: &dyn crate::attach::inventory::capture::CaptureTargets,
                _window: crate::attach::inventory::capture::ExtendWindow,
            ) -> crate::attach::inventory::capture::ExtendReceipt {
                unreachable!("the wiring probe runs without a lane")
            }
            fn service_discovery(
                &mut self,
                _window: crate::attach::inventory::capture::ReadWindow,
            ) -> DiscoveryBatch {
                unreachable!("the wiring probe runs without a lane")
            }
            fn read_witnesses(
                &mut self,
                _window: crate::attach::inventory::capture::ReadWindow,
            ) -> WitnessBatch {
                unreachable!("the wiring probe runs without a lane")
            }
            fn begin_stop(&mut self) {
                unreachable!("the wiring probe runs without a lane")
            }
            fn poll_retirement(&mut self, _deadline: std::time::Instant) -> anyhow::Result<bool> {
                unreachable!("the wiring probe runs without a lane")
            }
            fn cleanup(&self) -> Option<crate::attach::inventory::capture::CleanupSummary> {
                unreachable!("the wiring probe runs without a lane")
            }
        }
        struct H6Driver {
            host: H6Host,
            collects: usize,
            applies: usize,
            commits: usize,
        }
        impl PassDriver<H6Pin> for H6Driver {
            type Host = H6Host;
            fn host(&mut self) -> &mut H6Host {
                &mut self.host
            }
            fn collector(&mut self) -> CollectJob {
                self.collects += 1;
                CollectJob::Legacy {
                    job: Box::new(|| Err(anyhow::anyhow!("no collection in the wiring probe"))),
                    progress: crate::scope::inventory_cgroup::CollectionProgress::new(),
                }
            }
            fn apply(
                &mut self,
                _collected: crate::inventory_capture::CollectedPass,
                _identity: &mut dyn NativeIdentity<H6Pin>,
                _now_ns: u64,
            ) -> anyhow::Result<crate::discovery::engine::inventory_coordinator::PassReport>
            {
                self.applies += 1;
                Ok(
                    crate::discovery::engine::inventory_coordinator::PassReport {
                        pass: self.applies as u64,
                        scanned: 0,
                        maps_matched: 0,
                        native_callers: 0,
                        scan_callers: 0,
                        engine_changed: false,
                        pending_refresh: Vec::new(),
                        events: Vec::new(),
                        timings: crate::timing::StageTimings::new(),
                    },
                )
            }
            fn commit(&mut self, _engine_changed: bool) -> anyhow::Result<()> {
                self.commits += 1;
                Ok(())
            }
        }

        let mut driver = H6Driver {
            host: H6Host {
                stops: 0,
                targets: H6Targets,
            },
            collects: 0,
            applies: 0,
            commits: 0,
        };
        let stop = || true;
        let clock = LoopClock {
            deadline: None,
            stop: &stop,
            now: &std::time::Instant::now,
            interval: std::time::Duration::from_secs(60),
            tick: std::time::Duration::from_millis(10),
            collection_tick: std::time::Duration::from_millis(10),
        };
        let mut stop_publications = 0;
        let outcome = run_classic_finalizing(
            &mut driver,
            None::<NativeLane<H6NoLane>>,
            &clock,
            None,
            &mut |_, point| {
                if matches!(point, Publish::Stop { .. }) {
                    stop_publications += 1;
                }
                Ok(())
            },
        );
        assert!(outcome.error.is_none());
        assert!(outcome.stopped.is_none());
        assert_eq!(driver.collects, 0, "no new scan after a pre-requested stop");
        assert_eq!(
            driver.applies, 0,
            "no apply, so no attach or successor work"
        );
        assert_eq!(
            driver.commits, 1,
            "only the zero-pass diagnostic gap publishes"
        );
        assert_eq!(
            stop_publications, 1,
            "the diagnostic gap streams under one terminal marker"
        );
        assert_eq!(
            driver.host.stops, 1,
            "the latch stops the host exactly once"
        );
    }
}
