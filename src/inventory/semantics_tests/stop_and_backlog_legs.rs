// SPDX-License-Identifier: GPL-3.0-or-later
// SPDX-FileCopyrightText: 2026 Denis Mingulov
// The stop and backlog legs of the finite-failure oracle.

use super::*;

/// Held handoffs release exactly once at stop: the cgroup control
/// holds-then-commits, while the stopped handoff releases without
/// ever minting its successor.
pub(super) fn held_handoffs_release_once_at_stop() {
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
            scopekit_cgroup::walk::CollectionProgress::new(),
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

/// Healthy recovery progresses under backlog: the semantic queue is
/// saturated when the EXEC lands, yet the successor still commits,
/// binds and completes S1.
pub(super) fn recovery_progresses_under_backlog() {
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

/// Runtime wiring: with the stop already requested, the classic loop
/// latches the host gate and runs zero passes — no new scan, attach,
/// or successor work — stopping its host exactly once.
pub(super) fn requested_stop_runs_no_pass() {
    use crate::inventory_capture::{
        CollectJob, LaneHost, LoopClock, NativeLane, PassDriver, Publish, run_classic_finalizing,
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
        fn backend(&self) -> crate::attach::AttachWay {
            crate::attach::AttachWay::singles()
        }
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
                progress: scopekit_cgroup::walk::CollectionProgress::new(),
            }
        }
        fn apply(
            &mut self,
            _collected: crate::inventory_capture::CollectedPass,
            _identity: &mut dyn NativeIdentity<H6Pin>,
            _now_ns: u64,
        ) -> anyhow::Result<crate::discovery::engine::inventory_coordinator::PassReport> {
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
        second_stop: &|| false,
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
