
#[test]
fn cgroup_review_exec_between_collect_and_apply_invalidates_stale_job() {
    let child = crate::inspect_system::demotion_retirement_producer_tests::OwnedStoppedChild::new();
    let pid = child.id();
    let mut scene = CaptureScene::new(2);
    scene.source.spawn_matching_process(pid);
    let birth = scene.source.start_time(pid).unwrap();
    let caller = scene
        .coordinator
        .adapter
        .admit(pid, ImageAuthority::ScanPinned, 50)
        .unwrap();
    scene.project(pid, 60);
    scene.coordinator.commit_batch(false).unwrap();
    std::fs::write(scene._dir.path().join("cgroup.procs"), format!("{pid}\n")).unwrap();
    scene.coordinator.engine.scope = crate::scope::cgroup(scene._dir.path()).unwrap();
    scene
        .coordinator
        .begin_capture_coverage(CaptureScopeCoverage::Cgroup);
    scene.attach_all(100, ScopeCustody::CgroupHeld);
    let mut native = NativeScene::over(scene, 0);
    native.answer(pid, birth, 41);
    native.witness(vec![native.row(41, 1, pid, 100, 0)]);
    let collection = native
        .scene
        .coordinator
        .cgroup_collector(
            CgroupWalkState::default(),
            CgroupWalkLimits::default(),
            CollectionControl::new(None),
            None,
            crate::scope::inventory_cgroup::CollectionProgress::new(),
        )
        .unwrap()();
    assert!(
        collection
            .preparation(pid)
            .is_some_and(|preparation| preparation.check()),
        "the collected transaction is usable before EXEC invalidation"
    );
    let before = native
        .scene
        .coordinator
        .adapter
        .record(caller)
        .unwrap()
        .exe
        .clone();
    native.witness(vec![native.row(41, 2, pid, 200, 1)]);
    native
        .scene
        .coordinator
        .apply_cgroup_collection(collection, 2_000)
        .unwrap();
    native.scene.coordinator.commit_batch(false).unwrap();
    assert_eq!(
        native.scene.source.exe_identity(pid),
        before,
        "same scalar executable identity cannot reconstruct the invalidated proof"
    );
    assert!(
        native
            .scene
            .coordinator
            .adapter
            .record(caller)
            .unwrap()
            .retired
    );
    assert_eq!(native.scene.coordinator.adapter.live_id(pid), None);
    assert_eq!(native.scene.coordinator.adapter.len(), 1);
    assert_eq!(
        native
            .scene
            .coordinator
            .registry
            .edges()
            .find(|edge| edge.caller == caller)
            .unwrap()
            .mapping,
        MappingState::Ended
    );
    let stale = native.scene.coordinator.take_cgroup_completion().unwrap();
    assert_eq!(stale.admitted, 0);
    assert_ne!(stale.outcome, ScopedCollectionOutcome::Complete);
    let fresh = native
        .scene
        .coordinator
        .cgroup_collector(
            stale.state,
            CgroupWalkLimits::default(),
            CollectionControl::new(None),
            None,
            crate::scope::inventory_cgroup::CollectionProgress::new(),
        )
        .unwrap()();
    native
        .scene
        .coordinator
        .apply_cgroup_collection(fresh, 4_000)
        .unwrap();
    native.scene.coordinator.commit_batch(false).unwrap();
    let fresh = native.scene.coordinator.take_cgroup_completion().unwrap();
    assert_eq!(
        fresh.admitted, 1,
        "a fresh next job can authorize the current image"
    );
    assert_ne!(native.scene.coordinator.adapter.live_id(pid), Some(caller));
    assert_eq!(native.scene.coordinator.adapter.len(), 2);
    assert!(
        native
            .scene
            .coordinator
            .adapter
            .record(caller)
            .unwrap()
            .retired
    );
}

#[test]
fn pid_reuse_within_a_pass_is_never_watched_and_demotes_the_original() {
    // I2/M10: coverage is scoped by incarnation (pid + start time), and
    // a custody loss ends watches already staged in the same batch (no
    // clean read proved them, so they read unknown; C5.2 D2).
    let mut scene = CaptureScene::new(2);
    scene.source.spawn(7, 500);
    let original = scene
        .coordinator
        .adapter
        .admit(7, ImageAuthority::ScanPinned, 50)
        .unwrap();
    scene
        .coordinator
        .begin_capture_coverage(incarnation(7, 500));
    scene.attach_all(100, ScopeCustody::PidHeld);
    scene.project(7, 120);
    scene.coordinator.registry.publish();
    assert_eq!(
        scene.coverage(original),
        crate::discovery::caller_registry::UseCoverage::WatchedNoUse {
            since_ns: 100,
            until_ns: None
        }
    );

    // Within the next pass the original exits and pid 7 is reused.
    scene.source.kill(7);
    scene.source.spawn(7, 600);
    let observed: BTreeSet<u32> = [7].into();
    let events =
        scene
            .coordinator
            .adapter
            .reconcile(&observed, &mut |_| ImageAuthority::ScanPinned, 130);
    let reused = match events.as_slice() {
        [crate::discovery::caller_registry::CallerEvent::Reused { old, new }] => {
            assert_eq!(*old, original);
            *new
        }
        other => panic!("expected one reuse, got {other:?}"),
    };
    // The pass stages the reused pid's edge, then (later in the same
    // batch) the facade's custody poll reports the loss.
    scene.project(7, 140);
    assert_eq!(
        scene.coordinator.capture_scope_verdict(reused, 7),
        ScopeVerdict::Outside,
        "a reused pid is another incarnation"
    );
    scene
        .coordinator
        .note_capture_custody(&ScopeCustody::PidLost {
            at_ns: 125,
            reason: "PID custody lost: the PID target exited".into(),
        });
    scene.coordinator.registry.publish();
    assert!(
        !watched(&scene.coverage(reused)),
        "{:?}",
        scene.coverage(reused)
    );
    assert!(
        lost_with(&scene.coverage(original), "PID target exited"),
        "{:?}",
        scene.coverage(original)
    );
    assert!(
        scene
            .coordinator
            .registry
            .gaps()
            .iter()
            .any(|gap| gap.subject == "native capture scope custody unproven"),
    );
    // A later pass still never watches the reused incarnation.
    scene.project(7, 160);
    scene.coordinator.registry.publish();
    assert!(!watched(&scene.coverage(reused)));
}

#[test]
fn a_nonleader_exec_before_the_first_pass_never_reads_watched() {
    // I2/M10: the exec record arrives after the first projection staged
    // a watch in the same batch; the custody end wins (no clean read
    // proved the watch), and every later pass reads the exec loss.
    let mut scene = CaptureScene::new(2);
    scene.source.spawn(9, 700);
    scene.source.exec(9, 200, "/bin/successor");
    let caller = scene
        .coordinator
        .adapter
        .admit(9, ImageAuthority::ScanPinned, 50)
        .unwrap();
    scene
        .coordinator
        .begin_capture_coverage(incarnation(9, 700));
    scene.attach_all(100, ScopeCustody::PidHeld);
    scene.project(9, 120);
    scene
        .coordinator
        .note_capture_custody(&ScopeCustody::PidUnproven {
            at_ns: 90,
            reason: "an exec of the PID target was observed".into(),
        });
    scene.coordinator.registry.publish();
    assert!(
        lost_with(&scene.coverage(caller), "exec"),
        "{:?}",
        scene.coverage(caller)
    );
    scene.project(9, 140);
    scene.coordinator.registry.publish();
    assert!(lost_with(&scene.coverage(caller), "exec"));
    // A start time that cannot be proven never matches either.
    let mut blind = CaptureScene::new(1);
    blind.source.spawn(11, 800);
    let other = blind
        .coordinator
        .adapter
        .admit(11, ImageAuthority::ScanPinned, 50)
        .unwrap();
    blind
        .coordinator
        .begin_capture_coverage(CaptureScopeCoverage::Pid(ScopeIncarnation {
            pid: 11,
            start_time: None,
        }));
    assert_eq!(
        blind.coordinator.capture_scope_verdict(other, 11),
        ScopeVerdict::Unproven
    );
}

#[test]
fn a_second_image_of_the_scope_incarnation_is_not_the_bound_caller() {
    let mut scene = CaptureScene::new(1);
    scene.source.spawn(5, 300);
    let first = scene
        .coordinator
        .adapter
        .admit(5, ImageAuthority::ScanPinned, 50)
        .unwrap();
    scene
        .coordinator
        .begin_capture_coverage(incarnation(5, 300));
    assert_eq!(
        scene.coordinator.capture_scope_verdict(first, 5),
        ScopeVerdict::Inside
    );
    scene.source.exec(5, 201, "/bin/next");
    let observed: BTreeSet<u32> = [5].into();
    let events =
        scene
            .coordinator
            .adapter
            .reconcile(&observed, &mut |_| ImageAuthority::ScanPinned, 60);
    let [crate::discovery::caller_registry::CallerEvent::ExecRetired { new, .. }] =
        events.as_slice()
    else {
        panic!("expected an exec retirement: {events:?}");
    };
    assert_eq!(
        scene.coordinator.capture_scope_verdict(*new, 5),
        ScopeVerdict::LaterImage
    );
}

#[test]
fn health_and_changed_objects_withhold_demote_or_restart_watches() {
    let mut scene = CaptureScene::new(2);
    scene.source.spawn(7, 500);
    let caller = scene
        .coordinator
        .adapter
        .admit(7, ImageAuthority::ScanPinned, 50)
        .unwrap();
    scene
        .coordinator
        .begin_capture_coverage(incarnation(7, 500));
    // I5: unproven health withholds the first watch; it is not sticky.
    let mut unproven = witness_batch();
    unproven.health_unproven = Some("native capture health was unreadable".into());
    scene.coordinator.note_witness_batch(&unproven);
    scene.attach_all(100, ScopeCustody::PidHeld);
    scene.project(7, 120);
    scene.coordinator.registry.publish();
    assert!(!watched(&scene.coverage(caller)));
    scene.coordinator.note_witness_batch(&witness_batch());
    scene.project(7, 130);
    scene.coordinator.registry.publish();
    assert!(watched(&scene.coverage(caller)));
    // Closure 2: a rise demotes the interval (dated at the baseline);
    // a new interval starts only from the detecting read.
    let mut rose = witness_batch();
    rose.health_regression = Some("native capture health counters rose: EVIDENCE[3] 0->1".into());
    rose.health_baseline_ns = 125;
    rose.health_read_ns = 160;
    scene.coordinator.note_witness_batch(&rose);
    scene.coordinator.registry.publish();
    assert!(lost_with(&scene.coverage(caller), "EVIDENCE[3]"));
    scene.project(7, 170);
    scene.coordinator.registry.publish();
    assert_eq!(
        scene.coverage(caller),
        crate::discovery::caller_registry::UseCoverage::WatchedNoUse {
            since_ns: 160,
            until_ns: None
        },
        "the restarted watch never covers the baseline..detection window"
    );
    // M8: a provider modified in place makes its module unknown.
    let mut changed = witness_batch();
    changed.changed_objects = vec![scene.delta.endpoints[0].object];
    scene.coordinator.note_witness_batch(&changed);
    scene.project(7, 180);
    scene.coordinator.registry.publish();
    assert!(
        lost_with(&scene.coverage(caller), "modified in place"),
        "{:?}",
        scene.coverage(caller)
    );
}

#[test]
fn stop_freezes_watches_at_the_last_clean_read() {
    // Closure 1/4: stop never wipes no-use; each watch ends at the last
    // proven-clean read, an unproven terminal read never extends it,
    // and a watch no clean read proved reads unknown.
    let mut scene = CaptureScene::new(1);
    scene.source.spawn(8, 510);
    let caller = scene
        .coordinator
        .adapter
        .admit(8, ImageAuthority::ScanPinned, 50)
        .unwrap();
    scene
        .coordinator
        .begin_capture_coverage(incarnation(8, 510));
    scene.attach_all(100, ScopeCustody::PidHeld);
    scene.project(8, 120);
    let mut clean = witness_batch();
    clean.health_read_ns = 200;
    scene.coordinator.note_witness_batch(&clean);
    let mut terminal = witness_batch();
    terminal.health_read_ns = 280;
    terminal.health_unproven = Some("native capture health was unreadable".into());
    terminal.unsettled = true;
    scene.coordinator.note_witness_batch(&terminal);
    scene.coordinator.end_capture_coverage(300);
    scene.coordinator.registry.publish();
    let frozen = crate::discovery::caller_registry::UseCoverage::WatchedNoUse {
        since_ns: 100,
        until_ns: Some(200),
    };
    assert_eq!(scene.coverage(caller), frozen);
    scene.project(8, 320);
    scene.coordinator.registry.publish();
    assert_eq!(
        scene.coverage(caller),
        frozen,
        "nothing restarts after stop"
    );

    let mut unproved = CaptureScene::new(1);
    unproved.source.spawn(9, 520);
    let caller = unproved
        .coordinator
        .adapter
        .admit(9, ImageAuthority::ScanPinned, 50)
        .unwrap();
    unproved
        .coordinator
        .begin_capture_coverage(incarnation(9, 520));
    unproved.attach_all(100, ScopeCustody::PidHeld);
    unproved.project(9, 120);
    unproved.coordinator.end_capture_coverage(300);
    unproved.coordinator.registry.publish();
    assert!(
        lost_with(&unproved.coverage(caller), "clean health read"),
        "{:?}",
        unproved.coverage(caller)
    );
}

#[test]
fn stop_reprojects_coverage_for_endpoints_attached_after_the_last_projection() {
    // Projection lag: the last apply projects coverage before the
    // final extend attaches its endpoints. An edge that extend fully
    // attaches must read watched after stop, never `not_attached`.
    let mut scene = CaptureScene::new(1);
    scene.source.spawn(8, 510);
    let caller = scene
        .coordinator
        .adapter
        .admit(8, ImageAuthority::ScanPinned, 50)
        .unwrap();
    scene
        .coordinator
        .begin_capture_coverage(incarnation(8, 510));
    scene.project(8, 120);
    scene.attach_all(150, ScopeCustody::PidHeld);
    let mut clean = witness_batch();
    clean.health_read_ns = 200;
    scene.coordinator.note_witness_batch(&clean);
    scene.coordinator.end_capture_coverage(300);
    scene.coordinator.registry.publish();
    assert_eq!(
        scene.coverage(caller),
        crate::discovery::caller_registry::UseCoverage::WatchedNoUse {
            since_ns: 150,
            until_ns: Some(200),
        }
    );
}

#[test]
fn stop_keeps_coverage_already_projected_before_the_final_extend() {
    // Healthy twin: the endpoints attach before the last projection,
    // so the edge already reads watched; the stop re-projection keeps
    // that interval instead of disturbing it.
    let mut scene = CaptureScene::new(1);
    scene.source.spawn(8, 510);
    let caller = scene
        .coordinator
        .adapter
        .admit(8, ImageAuthority::ScanPinned, 50)
        .unwrap();
    scene
        .coordinator
        .begin_capture_coverage(incarnation(8, 510));
    scene.attach_all(100, ScopeCustody::PidHeld);
    scene.project(8, 120);
    let mut clean = witness_batch();
    clean.health_read_ns = 200;
    scene.coordinator.note_witness_batch(&clean);
    scene.coordinator.end_capture_coverage(300);
    scene.coordinator.registry.publish();
    assert_eq!(
        scene.coverage(caller),
        crate::discovery::caller_registry::UseCoverage::WatchedNoUse {
            since_ns: 100,
            until_ns: Some(200),
        }
    );
}

/// A scene with one caller watched since 100 and a clean read at 200.
fn watched_scene(pid: u32, start: u64) -> (CaptureScene, CallerId) {
    let mut scene = CaptureScene::new(1);
    scene.source.spawn(pid, start);
    let caller = scene
        .coordinator
        .adapter
        .admit(pid, ImageAuthority::ScanPinned, 50)
        .unwrap();
    scene
        .coordinator
        .begin_capture_coverage(incarnation(pid, start));
    scene.attach_all(100, ScopeCustody::PidHeld);
    scene.project(pid, 120);
    let mut clean = witness_batch();
    clean.health_read_ns = 200;
    scene.coordinator.note_witness_batch(&clean);
    (scene, caller)
}

fn last_clean(scene: &CaptureScene) -> Option<u64> {
    scene.coordinator.coverage.capture.as_ref().unwrap().last_clean_ns
}

#[test]
fn nothing_noted_after_stop_touches_a_frozen_interval() {
    // Closure 2 I-1: the normal end of a --pid run. The target exits
    // after stop; the terminal batch carries the lost custody, dated
    // at the last held poll (before the clean read's stamp).
    let (mut scene, caller) = watched_scene(7, 500);
    scene.coordinator.end_capture_coverage(300);
    scene.coordinator.registry.publish();
    let frozen = crate::discovery::caller_registry::UseCoverage::WatchedNoUse {
        since_ns: 100,
        until_ns: Some(200),
    };
    assert_eq!(scene.coverage(caller), frozen);
    let mut terminal = witness_batch();
    terminal.health_read_ns = 310;
    terminal.health_regression =
        Some("native capture health counters rose: EVIDENCE[0] 0->1".into());
    terminal.health_baseline_ns = 150;
    terminal.custody = ScopeCustody::PidLost {
        at_ns: 199,
        reason: "PID custody lost: the PID target exited".into(),
    };
    scene.coordinator.note_witness_batch(&terminal);
    scene
        .coordinator
        .note_capture_custody(&ScopeCustody::PidUnproven {
            at_ns: 150,
            reason: "an exec of the PID target was observed".into(),
        });
    scene.coordinator.note_extend_receipt(
        &ExtendReceipt {
            custody: Some(ScopeCustody::PidLost {
                at_ns: 199,
                reason: "PID custody lost".into(),
            }),
            ..ExtendReceipt::default()
        },
        ReceiptKind::Pass,
    );
    scene.project(7, 320);
    scene.coordinator.registry.publish();
    assert_eq!(scene.coverage(caller), frozen, "a post-stop note wiped it");
    assert_eq!(last_clean(&scene), Some(200));
}

#[test]
fn a_clean_read_never_claims_past_its_custody_proof() {
    // Closure 2 I-1(b): the custody poll precedes the health stamp.
    let (mut scene, _) = watched_scene(7, 500);
    let mut read = witness_batch();
    read.health_read_ns = 260;
    read.custody_proven_ns = Some(240);
    scene.coordinator.note_witness_batch(&read);
    assert_eq!(last_clean(&scene), Some(240));
}

#[test]
fn each_clean_read_gate_blocks_the_clean_instant() {
    // Closure 2 M-1: unproven health, a rise, unheld custody, and an
    // already-unproven capture each keep the last clean instant.
    let gated: [fn(&mut WitnessBatch); 3] = [
        |batch| batch.health_unproven = Some("unreadable".into()),
        |batch| batch.health_regression = Some("EVIDENCE[1] 0->1".into()),
        |batch| {
            batch.custody = ScopeCustody::PidUnproven {
                at_ns: 250,
                reason: "leader exited".into(),
            }
        },
    ];
    for gate in gated {
        let (mut scene, _) = watched_scene(7, 500);
        let mut read = witness_batch();
        read.health_read_ns = 260;
        gate(&mut read);
        scene.coordinator.note_witness_batch(&read);
        assert_eq!(last_clean(&scene), Some(200), "{read:?}");
    }
    let (mut scene, _) = watched_scene(7, 500);
    scene
        .coordinator
        .note_capture_custody(&ScopeCustody::PidUnproven {
            at_ns: 210,
            reason: "ring loss".into(),
        });
    let mut read = witness_batch();
    read.health_read_ns = 260;
    scene.coordinator.note_witness_batch(&read);
    assert_eq!(
        last_clean(&scene),
        Some(200),
        "an unproven capture is never clean again"
    );
}

// ---- Task 6 C5.2: settle native reads at stop ----

fn frozen(since_ns: u64, until_ns: u64) -> crate::discovery::caller_registry::UseCoverage {
    crate::discovery::caller_registry::UseCoverage::WatchedNoUse {
        since_ns,
        until_ns: Some(until_ns),
    }
}

#[test]
fn a_custody_loss_before_stop_freezes_watches_at_the_last_clean_read() {
    // C5.2 D2: watch at 100, clean read at 200, custody lost at 250,
    // stop at 300 → `WatchedNoUse{100, Some(200)}`, not a demotion.
    let (mut scene, caller) = watched_scene(7, 500);
    scene
        .coordinator
        .note_capture_custody(&ScopeCustody::PidLost {
            at_ns: 250,
            reason: "PID custody lost: the PID target exited".into(),
        });
    scene.coordinator.registry.publish();
    assert_eq!(scene.coverage(caller), frozen(100, 200));
    assert!(
        scene
            .coordinator
            .registry
            .gaps()
            .iter()
            .any(|gap| gap.subject == "native capture scope custody unproven"
                && gap.reason.contains("PID target exited")
                && gap
                    .reason
                    .contains("earlier of the custody instant and the last clean read")),
        "the custody loss is disclosed with what it ends"
    );
    scene.project(7, 280);
    scene.coordinator.end_capture_coverage(300);
    scene.project(7, 320);
    scene.coordinator.registry.publish();
    assert_eq!(scene.coverage(caller), frozen(100, 200), "stop keeps it");

    // A loss dated before the last clean read (an exec record serviced
    // after that read) ends the interval at the loss.
    let (mut scene, caller) = watched_scene(9, 510);
    scene
        .coordinator
        .note_capture_custody(&ScopeCustody::PidUnproven {
            at_ns: 150,
            reason: "an exec of the PID target was observed".into(),
        });
    scene.coordinator.end_capture_coverage(300);
    scene.coordinator.registry.publish();
    assert_eq!(scene.coverage(caller), frozen(100, 150));

    // Review fix 1: an undecodable record dated at the last proven
    // drain (60, before the watch) leaves no clean interval at all.
    let (mut scene, caller) = watched_scene(11, 520);
    scene
        .coordinator
        .note_capture_custody(&ScopeCustody::PidUnproven {
            at_ns: 60,
            reason: "a lifecycle record was lost: short DISCOVERY record".into(),
        });
    scene.coordinator.end_capture_coverage(300);
    scene.coordinator.registry.publish();
    assert!(
        lost_with(&scene.coverage(caller), "short DISCOVERY record")
            && lost_with(
                &scene.coverage(caller),
                "no clean read proved the watch before native capture scope custody became unproven"
            ),
        "{:?}",
        scene.coverage(caller)
    );
}

#[test]
fn a_clean_read_never_claims_past_the_lifecycle_drain_horizon() {
    // C5.2 closure I-1: drained at 1000, a record reserved at 1010,
    // clean terminal read at 1020, stop at 1030: the interval ends at
    // 1000, so the loss found after stop (dated >= 1000) is outside it.
    let (mut scene, caller) = watched_scene(7, 500);
    let mut terminal = witness_batch();
    terminal.health_read_ns = 1020;
    terminal.lifecycle_proven_ns = 1000;
    scene.coordinator.note_witness_batch(&terminal);
    assert_eq!(last_clean(&scene), Some(1000));
    scene.coordinator.end_capture_coverage(1030);
    scene.coordinator.registry.publish();
    assert_eq!(scene.coverage(caller), frozen(100, 1000));

    // D2, PID: the only clean read is capped at a drain at 60, before
    // the watch began, so a later exit at 200 never freezes {100, 200}.
    let mut scene = CaptureScene::new(1);
    scene.source.spawn(9, 510);
    let caller = scene
        .coordinator
        .adapter
        .admit(9, ImageAuthority::ScanPinned, 50)
        .unwrap();
    scene
        .coordinator
        .begin_capture_coverage(incarnation(9, 510));
    scene.attach_all(100, ScopeCustody::PidHeld);
    scene.project(9, 120);
    let mut read = witness_batch();
    read.health_read_ns = 200;
    read.lifecycle_proven_ns = 60;
    scene.coordinator.note_witness_batch(&read);
    assert_eq!(last_clean(&scene), Some(60));
    scene
        .coordinator
        .note_capture_custody(&ScopeCustody::PidLost {
            at_ns: 200,
            reason: "PID custody lost: the PID target exited".into(),
        });
    scene.coordinator.registry.publish();
    assert!(
        lost_with(&scene.coverage(caller), "PID target exited"),
        "{:?}",
        scene.coverage(caller)
    );
}

#[test]
fn a_system_lifecycle_loss_is_a_sticky_demotion() {
    // C5.2 D4: DISCOVERY loss in system scope may hide an exec or exit
    // of any watched caller: every watch demotes, and none restarts.
    let mut scene = CaptureScene::new(1);
    scene.source.spawn(7, 500);
    let caller = scene
        .coordinator
        .adapter
        .admit(7, ImageAuthority::ScanPinned, 50)
        .unwrap();
    scene
        .coordinator
        .begin_capture_coverage(CaptureScopeCoverage::System);
    scene.attach_all(100, ScopeCustody::System);
    scene.project(7, 120);
    let mut clean = witness_batch();
    clean.custody = ScopeCustody::System;
    clean.health_read_ns = 200;
    scene.coordinator.note_witness_batch(&clean);
    scene.coordinator.registry.publish();
    assert!(watched(&scene.coverage(caller)));
    let mut lost = witness_batch();
    lost.custody = ScopeCustody::System;
    lost.health_read_ns = 260;
    lost.lifecycle_loss = Some(crate::attach::capture::LifecycleLoss {
        at_ns: 200,
        reason: "the lifecycle ring lost records (DISCOVERY ring loss 0 -> 3)".into(),
    });
    scene.coordinator.note_witness_batch(&lost);
    scene.coordinator.registry.publish();
    assert!(
        lost_with(&scene.coverage(caller), "ring loss"),
        "{:?}",
        scene.coverage(caller)
    );
    assert_eq!(last_clean(&scene), Some(200), "a lossy read is not clean");
    assert!(
        scene
            .coordinator
            .registry
            .gaps()
            .iter()
            .any(
                |gap| gap.subject == "native capture lifecycle evidence lost"
                    && gap.reason.contains("no watch starts again in this capture")
                    && !gap.reason.contains("may start")
            ),
        "{:?}",
        scene.coordinator.registry.gaps()
    );
    // Sticky: a later clean read and projection never restart a watch.
    let mut later = witness_batch();
    later.custody = ScopeCustody::System;
    later.health_read_ns = 280;
    scene.coordinator.note_witness_batch(&later);
    scene.project(7, 290);
    scene.coordinator.end_capture_coverage(300);
    scene.coordinator.registry.publish();
    assert!(
        lost_with(&scene.coverage(caller), "ring loss"),
        "{:?}",
        scene.coverage(caller)
    );
}

#[test]
fn a_saturated_pair_set_withholds_the_watch() {
    // C5.2 pair precondition: once the seen set is full, or a row went
    // unrecorded, no read proves no-use: no watch starts and no read
    // extends one.
    let saturations: [fn(&mut WitnessBatch); 2] = [
        |batch| batch.seen_rows = batch.pair_limit,
        |batch| batch.unrecorded_rows = 1,
    ];
    for saturate in saturations {
        let (mut scene, caller) = watched_scene(7, 500);
        let mut read = witness_batch();
        read.health_read_ns = 260;
        saturate(&mut read);
        scene.coordinator.note_witness_batch(&read);
        assert_eq!(last_clean(&scene), Some(200), "{read:?}");
        scene.coordinator.end_capture_coverage(300);
        scene.coordinator.registry.publish();
        assert_eq!(scene.coverage(caller), frozen(100, 200), "{read:?}");

        let mut scene = CaptureScene::new(1);
        scene.source.spawn(8, 510);
        let caller = scene
            .coordinator
            .adapter
            .admit(8, ImageAuthority::ScanPinned, 50)
            .unwrap();
        scene
            .coordinator
            .begin_capture_coverage(incarnation(8, 510));
        let mut read = witness_batch();
        saturate(&mut read);
        scene.coordinator.note_witness_batch(&read);
        scene.attach_all(100, ScopeCustody::PidHeld);
        scene.project(8, 120);
        scene.coordinator.registry.publish();
        assert!(
            !watched(&scene.coverage(caller)),
            "{read:?}: {:?}",
            scene.coverage(caller)
        );
    }
}

// ---- Task 6 C4: native witness binding through the coordinator ----

type ScriptedPin = (u32, u64);

/// Scripted cookie answers per (pin, domain); never a host read.
#[derive(Default)]
pub(super) struct ScriptedCookies {
    answers: std::collections::HashMap<(ScriptedPin, NativeDomainId), CookieQuery>,
    pub(super) queries: usize,
}

impl NativeIdentity<ScriptedPin> for ScriptedCookies {
    fn owner_image(&mut self, _: u32) -> Option<BoundImage> {
        None
    }

    fn query_cookie(&mut self, domain: NativeDomainId, pin: &ScriptedPin) -> CookieQuery {
        self.queries += 1;
        self.answers
            .get(&(*pin, domain))
            .cloned()
            .unwrap_or(CookieQuery::NoCookie)
    }
}

use crate::attach::capture::{CookieQuery, DomainCookie, ExecCoverage};
use crate::discovery::caller_registry::{UnboundUse, UseCoverage};

/// Facade stamps for scripted native batches: strictly increasing, so
/// each batch follows the one staged before it.
pub(super) struct Stamps(std::cell::Cell<u64>);

impl Stamps {
    pub(super) fn from(start: u64) -> Self {
        Self(std::cell::Cell::new(start))
    }

    pub(super) fn tick(&self) -> u64 {
        let at = self.0.get() + 10;
        self.0.set(at);
        at
    }

    /// One readable witness read of `domain`: health at the stamp, rows
    /// read just after it.
    pub(super) fn read(&self, domain: NativeDomainId, rows: Vec<WitnessRow>) -> NativeBatch {
        let at = self.tick();
        let mut read = witness_batch();
        read.domain = domain;
        read.rows = rows;
        read.health.discovery_counters = Some([0; 5]);
        read.health_read_ns = at;
        read.rows_anchor_ns = at + 1;
        read.rows_read_ns = at + 1;
        read.counts_read_ns = at + 1;
        NativeBatch::Witness(Box::new(read))
    }

    /// One complete lifecycle drain of `domain`.
    pub(super) fn drain(&self, domain: NativeDomainId) -> NativeBatch {
        NativeBatch::Lifecycle(DiscoveryBatch::scripted(domain, Vec::new(), self.tick()))
    }
}

pub(super) struct NativeScene {
    pub(super) scene: CaptureScene,
    pub(super) domain: NativeDomainId,
    pub(super) cookies: ScriptedCookies,
    pub(super) stamps: Stamps,
}
