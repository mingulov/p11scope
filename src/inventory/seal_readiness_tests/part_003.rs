
/// `--cgroup` attempts the deferred seal after each pass's commit
/// (the commit absorbed this pass's lowering, the mint's sources,
/// so the legacy apply hook is too early there): eight stable
/// peeks seat over the run's cgroup scope, with the seal line and
/// the scan-derived provenance, exactly like the legacy path. The
/// recorded start scope proves the lane carries the cgroup's BPF
/// membership gate, never a widened system scope.
#[test]
fn cgroup_finish_pass_attempts_seal_and_seats_over_stable_set() {
    use super::promotion_driver_tests::{driver_with_display, headless_display};
    use crate::discovery::identity::PinnedObjectId;
    use std::collections::BTreeSet;
    take_sealed_for_test();
    let mut coordinator = coordinator();
    let headless = headless_display();
    let mut driver = driver_with_display(&mut coordinator, headless.display);
    *driver.scope_mut() = InventoryRunScope::Cgroup;
    *driver.cgroup_mut() = Some(CgroupDriverState::new(None, None).expect("cgroup driver state builds"));
    let root = tempfile::tempdir().expect("cgroup root");
    driver.scan_seal_mut().set_scope(Scope::Cgroup {
        id: 7,
        path: root.path().to_path_buf(),
        dir: std::sync::Arc::new(std::fs::File::open(root.path()).expect("cgroup dir")),
    });
    driver.scan_seal_mut().set_pending(true);
    let one: BTreeSet<PinnedObjectId> = BTreeSet::from([PinnedObjectId(0)]);
    let peeks = vec![Some(one); super::SCAN_SEAL_STABLE_PEEKS as usize];
    let attempts = peeks.len();
    let mut report = PassReport {
        pass: 0,
        scanned: 0,
        maps_matched: 0,
        native_callers: 0,
        scan_callers: 0,
        engine_changed: false,
        pending_refresh: Vec::new(),
        events: Vec::new(),
        timings: crate::timing::StageTimings::new(),
    };
    // Drained inside the guard: its drop clears recordings so a
    // twin that returns early cannot leak into the next test.
    let start_scopes = seal_startup_test::with_peek(
        peeks,
        vec![some_preparation(), some_preparation()],
        Some(Ok(joint_lane(WindDownIo::completing(), false))),
        || {
            for n in 1..attempts {
                driver.coordinator_mut().pose_cgroup_completion_for_test(
                    crate::inspect_system::inventory_cgroup::ScopedCollectionOutcome::Complete,
                );
                driver.finish_pass(&mut report).expect("finish consumes");
                assert!(driver.seat().is_empty(), "attempt {n} still settles");
                assert!(driver.scan_seal().pending(), "attempt {n} keeps pending");
            }
            driver.coordinator_mut().pose_cgroup_completion_for_test(
                crate::inspect_system::inventory_cgroup::ScopedCollectionOutcome::Complete,
            );
            driver.finish_pass(&mut report).expect("finish consumes");
            seal_startup_test::take_start_scopes()
        },
    );
    assert!(
        driver.seat().lane().is_some_and(|lane| lane.is_live()),
        "the stable cgroup set seats"
    );
    assert!(!driver.scan_seal().pending(), "a seated lane clears the flag");
    assert_eq!(
        take_sealed_for_test(),
        vec![SEAL_LINE_KEY_OPERATIONS.to_string()],
        "the seating notes the seal line once"
    );
    assert_eq!(
        gaps_for_subject(driver.coordinator_mut(), "semantic subset scan-derived").len(),
        1,
        "the seated scan-derived lane discloses its provenance once"
    );
    assert!(
        matches!(start_scopes.as_slice(), [Scope::Cgroup { id: 7, .. }]),
        "the lane started over the run's cgroup scope: {start_scopes:?}"
    );
}

/// The post-commit hook is cgroup-only: a legacy pass attempts in
/// `apply`, so its `finish_pass` must not attempt again (a second
/// attempt would consume the scripted start behind the test).
#[test]
fn legacy_finish_pass_attempts_no_seal() {
    use super::promotion_driver_tests::{driver_with_display, headless_display};
    take_sealed_for_test();
    let mut coordinator = coordinator();
    let headless = headless_display();
    let mut driver = driver_with_display(&mut coordinator, headless.display);
    driver.scan_seal_mut().set_pending(true);
    let mut report = PassReport {
        pass: 0,
        scanned: 0,
        maps_matched: 0,
        native_callers: 0,
        scan_callers: 0,
        engine_changed: false,
        pending_refresh: Vec::new(),
        events: Vec::new(),
        timings: crate::timing::StageTimings::new(),
    };
    let untouched = seal_startup_test::with(
        vec![some_preparation()],
        Some(Err(SemanticRefusal::Unavailable)),
        || {
            driver.finish_pass(&mut report).expect("finish consumes");
            seal_startup_test::take_prepared().is_some()
                && seal_startup_test::take_start_verdict().is_some()
        },
    );
    assert!(untouched, "legacy finish_pass mints and starts nothing");
    assert!(driver.seat().is_empty());
    assert!(driver.scan_seal().pending(), "legacy finish keeps pending");
}

/// Stop-boundary twin: a cancelled cgroup completion with a
/// latched operator stop must still be consumed, but the eighth
/// stable peek must not start a new seal — starting a capture
/// during teardown violates the coordinator's no-new-start stop
/// contract.
#[test]
fn cgroup_finish_pass_operator_stop_must_not_start_new_seal() {
    use super::promotion_driver_tests::{driver_with_display, headless_display};
    use crate::discovery::identity::PinnedObjectId;
    use std::collections::BTreeSet;
    use std::sync::Arc;
    use std::sync::atomic::{AtomicBool, Ordering};
    take_sealed_for_test();
    let mut coordinator = coordinator();
    let headless = headless_display();
    let mut driver = driver_with_display(&mut coordinator, headless.display);
    *driver.scope_mut() = InventoryRunScope::Cgroup;
    let source = Arc::new(AtomicBool::new(false));
    *driver.cgroup_mut() = Some(
        CgroupDriverState::new(None, Some(crate::run::StopToken::over(&source)))
            .expect("cgroup driver state builds"),
    );
    let root = tempfile::tempdir().expect("cgroup root");
    driver.scan_seal_mut().set_scope(Scope::Cgroup {
        id: 7,
        path: root.path().to_path_buf(),
        dir: std::sync::Arc::new(std::fs::File::open(root.path()).expect("cgroup dir")),
    });
    driver.scan_seal_mut().set_pending(true);
    let one: BTreeSet<PinnedObjectId> = BTreeSet::from([PinnedObjectId(0)]);
    let peeks = vec![Some(one); super::SCAN_SEAL_STABLE_PEEKS as usize];
    let attempts = peeks.len();
    let mut report = PassReport {
        pass: 0,
        scanned: 0,
        maps_matched: 0,
        native_callers: 0,
        scan_callers: 0,
        engine_changed: false,
        pending_refresh: Vec::new(),
        events: Vec::new(),
        timings: crate::timing::StageTimings::new(),
    };
    let start_scopes = seal_startup_test::with_peek(
        peeks,
        vec![some_preparation(), some_preparation()],
        Some(Ok(joint_lane(WindDownIo::completing(), false))),
        || {
            for _ in 1..attempts {
                driver.coordinator_mut().pose_cgroup_completion_for_test(
                    crate::inspect_system::inventory_cgroup::ScopedCollectionOutcome::Cancelled(
                        scopekit_cgroup::walk::CollectionStop::OperatorStop,
                    ),
                );
                driver.finish_pass(&mut report).expect("finish consumes");
            }
            // Ctrl-C lands after the seventh stable peek: the run
            // control latches the stop before the eighth finish.
            source.store(true, Ordering::SeqCst);
            driver.coordinator_mut().pose_cgroup_completion_for_test(
                crate::inspect_system::inventory_cgroup::ScopedCollectionOutcome::Cancelled(
                    scopekit_cgroup::walk::CollectionStop::OperatorStop,
                ),
            );
            driver.finish_pass(&mut report).expect("finish consumes");
            seal_startup_test::take_start_scopes()
        },
    );
    assert!(
        driver.seat().is_empty(),
        "a stopped cgroup must not start a new lane"
    );
    assert!(
        driver.scan_seal().pending(),
        "the unattempted seal stays pending for the terminal disclosure"
    );
    assert!(
        take_sealed_for_test().is_empty(),
        "no seal line without a start"
    );
    assert!(
        start_scopes.is_empty(),
        "a stopped cgroup must not start a new lane: {start_scopes:?}"
    );
    assert!(
        driver.coordinator_mut().take_cgroup_completion().is_none(),
        "the owned completion is still consumed"
    );
}

/// Stop-boundary twins: a frozen Completed outcome does not prove
/// the run is still active — publication suspension, a stop
/// request, and a reached collection deadline each forbid the new
/// seal attempt on their own, while the owned completion still
/// publishes.
#[test]
fn cgroup_finish_pass_stopped_completed_must_not_start_new_seal() {
    use super::promotion_driver_tests::{driver_with_display, headless_display};
    use crate::discovery::identity::PinnedObjectId;
    use std::collections::BTreeSet;
    for variant in ["suspended", "stop_requested", "deadline"] {
        take_sealed_for_test();
        let mut coordinator = coordinator();
        let headless = headless_display();
        let mut driver = driver_with_display(&mut coordinator, headless.display);
        *driver.scope_mut() = InventoryRunScope::Cgroup;
        if variant == "deadline" {
            let past = std::time::Instant::now()
                .checked_sub(std::time::Duration::from_secs(60))
                .expect("a past collection deadline");
            *driver.cgroup_mut() = Some(CgroupDriverState::new(Some(past), None).expect("cgroup driver state builds"));
        } else {
            *driver.cgroup_mut() = Some(CgroupDriverState::new(None, None).expect("cgroup driver state builds"));
        }
        let root = tempfile::tempdir().expect("cgroup root");
        driver.scan_seal_mut().set_scope(Scope::Cgroup {
            id: 7,
            path: root.path().to_path_buf(),
            dir: std::sync::Arc::new(std::fs::File::open(root.path()).expect("cgroup dir")),
        });
        driver.scan_seal_mut().set_pending(true);
        if variant == "suspended" {
            driver.on_publication_suspended();
        }
        if variant == "stop_requested" {
            driver.stop_mut().request();
        }
        let one: BTreeSet<PinnedObjectId> = BTreeSet::from([PinnedObjectId(0)]);
        let peeks = vec![Some(one); super::SCAN_SEAL_STABLE_PEEKS as usize];
        let attempts = peeks.len();
        let mut report = PassReport {
            pass: 0,
            scanned: 0,
            maps_matched: 0,
            native_callers: 0,
            scan_callers: 0,
            engine_changed: false,
            pending_refresh: Vec::new(),
            events: Vec::new(),
            timings: crate::timing::StageTimings::new(),
        };
        let start_scopes = seal_startup_test::with_peek(
            peeks,
            vec![some_preparation(), some_preparation()],
            Some(Ok(joint_lane(WindDownIo::completing(), false))),
            || {
                for _ in 0..attempts {
                    driver.coordinator_mut().pose_cgroup_completion_for_test(
                        crate::inspect_system::inventory_cgroup::ScopedCollectionOutcome::Complete,
                    );
                    driver.finish_pass(&mut report).expect("finish consumes");
                }
                seal_startup_test::take_start_scopes()
            },
        );
        assert!(
            driver.seat().is_empty(),
            "{variant}: a stopped cgroup must not start a new lane"
        );
        assert!(
            driver.scan_seal().pending(),
            "{variant}: the unattempted seal stays pending for the terminal disclosure"
        );
        assert!(
            take_sealed_for_test().is_empty(),
            "{variant}: no seal line without a start"
        );
        assert!(
            start_scopes.is_empty(),
            "{variant}: a stopped cgroup must not start a new lane: {start_scopes:?}"
        );
        assert!(
            driver.coordinator_mut().take_cgroup_completion().is_none(),
            "{variant}: the owned completion is still consumed"
        );
    }
}

/// F1 late-stop twin (settle/operator stop): the run control is
/// still active when the eighth finish starts, but Ctrl-C lands
/// while the eighth peek returns — after the hook-entry sample
/// and before the first start. No new seal may start; the owned
/// Complete completion still publishes.
#[test]
fn review_stop_during_settle_must_not_start() {
    use super::promotion_driver_tests::{driver_with_display, headless_display};
    use crate::discovery::identity::PinnedObjectId;
    use scopekit_cgroup::walk::CollectionStop;
    use std::collections::BTreeSet;
    use std::sync::Arc;
    use std::sync::atomic::{AtomicBool, Ordering};
    take_sealed_for_test();
    let mut coordinator = coordinator();
    let headless = headless_display();
    let mut driver = driver_with_display(&mut coordinator, headless.display);
    *driver.scope_mut() = InventoryRunScope::Cgroup;
    let source = Arc::new(AtomicBool::new(false));
    *driver.cgroup_mut() = Some(
        CgroupDriverState::new(None, Some(crate::run::StopToken::over(&source)))
            .expect("cgroup driver state builds"),
    );
    let root = tempfile::tempdir().expect("cgroup root");
    driver.scan_seal_mut().set_scope(Scope::Cgroup {
        id: 7,
        path: root.path().to_path_buf(),
        dir: std::sync::Arc::new(std::fs::File::open(root.path()).expect("cgroup dir")),
    });
    driver.scan_seal_mut().set_pending(true);
    let one: BTreeSet<PinnedObjectId> = BTreeSet::from([PinnedObjectId(0)]);
    let peeks = vec![Some(one); super::SCAN_SEAL_STABLE_PEEKS as usize];
    let attempts = peeks.len();
    let mut report = PassReport {
        pass: 0,
        scanned: 0,
        maps_matched: 0,
        native_callers: 0,
        scan_callers: 0,
        engine_changed: false,
        pending_refresh: Vec::new(),
        events: Vec::new(),
        timings: crate::timing::StageTimings::new(),
    };
    let start_scopes = seal_startup_test::with_peek_queue(
        peeks,
        refused_attempt_preparations(),
        vec![
            Err(SemanticRefusal::Unavailable),
            Err(SemanticRefusal::Unavailable),
        ],
        || {
            for _ in 1..attempts {
                driver.coordinator_mut().pose_cgroup_completion_for_test(
                    crate::inspect_system::inventory_cgroup::ScopedCollectionOutcome::Complete,
                );
                driver.finish_pass(&mut report).expect("finish consumes");
            }
            // The run control is still active here: the stop
            // latches only while the eighth peek returns.
            assert_eq!(
                driver
                    .cgroup()
                    .as_ref()
                    .expect("cgroup state")
                    .control
                    .check(),
                Ok(()),
                "the run control is active before the eighth peek"
            );
            let hook_source = Arc::clone(&source);
            let hook_control = driver
                .cgroup()
                .as_ref()
                .expect("cgroup state")
                .control
                .clone();
            seal_startup_test::queue_peek_hook(Box::new(move || {
                hook_source.store(true, Ordering::SeqCst);
                assert_eq!(
                    hook_control.check(),
                    Err(CollectionStop::OperatorStop),
                    "the eighth peek latches the operator stop"
                );
            }));
            driver.coordinator_mut().pose_cgroup_completion_for_test(
                crate::inspect_system::inventory_cgroup::ScopedCollectionOutcome::Complete,
            );
            driver.finish_pass(&mut report).expect("finish consumes");
            seal_startup_test::take_start_scopes()
        },
    );
    assert!(
        start_scopes.is_empty(),
        "a stop during settle must not start a new seal: {start_scopes:?}"
    );
    assert!(
        driver.seat().is_empty(),
        "a stop during settle seats no lane"
    );
    assert!(
        driver.scan_seal().pending(),
        "the unattempted seal stays pending for the terminal disclosure"
    );
    assert!(
        take_sealed_for_test().is_empty(),
        "no seal line without a start"
    );
    assert!(
        driver.coordinator_mut().take_cgroup_completion().is_none(),
        "the owned completion is still consumed"
    );
}

/// F1 late-stop twin (settle/deadline): like the operator-stop
/// twin, but the collection deadline lapses while the eighth
/// peek returns. An already-expired deadline at entry would not
/// exercise this path; the injected clock crosses it mid-seal.
#[test]
fn review_deadline_during_settle_must_not_start() {
    use super::promotion_driver_tests::{driver_with_display, headless_display};
    use crate::discovery::identity::PinnedObjectId;
    use scopekit_cgroup::walk::{
        CgroupWalkLimits, CgroupWalkState, CollectionControl, CollectionStop,
    };
    use std::collections::BTreeSet;
    use std::sync::{Arc, Mutex};
    use std::time::{Duration, Instant};
    take_sealed_for_test();
    let mut coordinator = coordinator();
    let headless = headless_display();
    let mut driver = driver_with_display(&mut coordinator, headless.display);
    *driver.scope_mut() = InventoryRunScope::Cgroup;
    let tick = Arc::new(Mutex::new(Instant::now()));
    let deadline = tick
        .lock()
        .expect("test clock")
        .checked_add(Duration::from_secs(60))
        .expect("a future collection deadline");
    let clock_tick = Arc::clone(&tick);
    let control = CollectionControl::with_clock(Some(deadline), move || {
        *clock_tick.lock().expect("test clock")
    });
    *driver.cgroup_mut() = Some(CgroupDriverState {
        continuation: Some(CgroupWalkState::default()),
        limits: CgroupWalkLimits::default(),
        control: control.clone(),
        deadline: Some(deadline),
        observer: None,
        last_outcome: None,
        resume: SnapshotResumeLedger::default(),
    });
    let root = tempfile::tempdir().expect("cgroup root");
    driver.scan_seal_mut().set_scope(Scope::Cgroup {
        id: 7,
        path: root.path().to_path_buf(),
        dir: std::sync::Arc::new(std::fs::File::open(root.path()).expect("cgroup dir")),
    });
    driver.scan_seal_mut().set_pending(true);
    let one: BTreeSet<PinnedObjectId> = BTreeSet::from([PinnedObjectId(0)]);
    let peeks = vec![Some(one); super::SCAN_SEAL_STABLE_PEEKS as usize];
    let attempts = peeks.len();
    let mut report = PassReport {
        pass: 0,
        scanned: 0,
        maps_matched: 0,
        native_callers: 0,
        scan_callers: 0,
        engine_changed: false,
        pending_refresh: Vec::new(),
        events: Vec::new(),
        timings: crate::timing::StageTimings::new(),
    };
    let start_scopes = seal_startup_test::with_peek_queue(
        peeks,
        refused_attempt_preparations(),
        vec![
            Err(SemanticRefusal::Unavailable),
            Err(SemanticRefusal::Unavailable),
        ],
        || {
            for _ in 1..attempts {
                driver.coordinator_mut().pose_cgroup_completion_for_test(
                    crate::inspect_system::inventory_cgroup::ScopedCollectionOutcome::Complete,
                );
                driver.finish_pass(&mut report).expect("finish consumes");
            }
            assert_eq!(
                control.check(),
                Ok(()),
                "the run control is active before the eighth peek"
            );
            let hook_tick = Arc::clone(&tick);
            let hook_control = control.clone();
            seal_startup_test::queue_peek_hook(Box::new(move || {
                let past = deadline
                    .checked_add(Duration::from_secs(1))
                    .expect("past the deadline");
                *hook_tick.lock().expect("test clock") = past;
                assert_eq!(
                    hook_control.check(),
                    Err(CollectionStop::Deadline),
                    "the eighth peek latches the collection deadline"
                );
            }));
            driver.coordinator_mut().pose_cgroup_completion_for_test(
                crate::inspect_system::inventory_cgroup::ScopedCollectionOutcome::Complete,
            );
            driver.finish_pass(&mut report).expect("finish consumes");
            seal_startup_test::take_start_scopes()
        },
    );
    assert!(
        start_scopes.is_empty(),
        "a deadline during settle must not start a new seal: {start_scopes:?}"
    );
    assert!(
        driver.seat().is_empty(),
        "a deadline during settle seats no lane"
    );
    assert!(
        driver.scan_seal().pending(),
        "the unattempted seal stays pending for the terminal disclosure"
    );
    assert!(
        take_sealed_for_test().is_empty(),
        "no seal line without a start"
    );
    assert!(
        driver.coordinator_mut().take_cgroup_completion().is_none(),
        "the owned completion is still consumed"
    );
}

/// F1 late-stop twin (journal start/ordinary retry): the stop
/// latches while the first scripted journal attempt returns its
/// refusal. That already-started attempt finishes its
/// disposition, but the ordinary fallback is a later attempt and
/// must not begin.
#[test]
fn review_stop_during_journal_start_must_not_retry() {
    use super::promotion_driver_tests::{driver_with_display, headless_display};
    use crate::discovery::identity::PinnedObjectId;
    use scopekit_cgroup::walk::CollectionStop;
    use std::collections::BTreeSet;
    use std::sync::Arc;
    use std::sync::atomic::{AtomicBool, Ordering};
    take_sealed_for_test();
    let mut coordinator = coordinator();
    let headless = headless_display();
    let mut driver = driver_with_display(&mut coordinator, headless.display);
    *driver.scope_mut() = InventoryRunScope::Cgroup;
    let source = Arc::new(AtomicBool::new(false));
    *driver.cgroup_mut() = Some(
        CgroupDriverState::new(None, Some(crate::run::StopToken::over(&source)))
            .expect("cgroup driver state builds"),
    );
    let root = tempfile::tempdir().expect("cgroup root");
    driver.scan_seal_mut().set_scope(Scope::Cgroup {
        id: 7,
        path: root.path().to_path_buf(),
        dir: std::sync::Arc::new(std::fs::File::open(root.path()).expect("cgroup dir")),
    });
    driver.scan_seal_mut().set_pending(true);
    let one: BTreeSet<PinnedObjectId> = BTreeSet::from([PinnedObjectId(0)]);
    let peeks = vec![Some(one); super::SCAN_SEAL_STABLE_PEEKS as usize];
    let attempts = peeks.len();
    let mut report = PassReport {
        pass: 0,
        scanned: 0,
        maps_matched: 0,
        native_callers: 0,
        scan_callers: 0,
        engine_changed: false,
        pending_refresh: Vec::new(),
        events: Vec::new(),
        timings: crate::timing::StageTimings::new(),
    };
    let start_scopes = seal_startup_test::with_peek_queue(
        peeks,
        refused_attempt_preparations(),
        vec![
            Err(SemanticRefusal::Unavailable),
            Err(SemanticRefusal::Unavailable),
        ],
        || {
            for _ in 1..attempts {
                driver.coordinator_mut().pose_cgroup_completion_for_test(
                    crate::inspect_system::inventory_cgroup::ScopedCollectionOutcome::Complete,
                );
                driver.finish_pass(&mut report).expect("finish consumes");
            }
            assert_eq!(
                driver
                    .cgroup()
                    .as_ref()
                    .expect("cgroup state")
                    .control
                    .check(),
                Ok(()),
                "the run control is active before the eighth peek"
            );
            let hook_source = Arc::clone(&source);
            let hook_control = driver
                .cgroup()
                .as_ref()
                .expect("cgroup state")
                .control
                .clone();
            seal_startup_test::queue_start_hook(Box::new(move || {
                hook_source.store(true, Ordering::SeqCst);
                assert_eq!(
                    hook_control.check(),
                    Err(CollectionStop::OperatorStop),
                    "the journal start latches the operator stop"
                );
            }));
            driver.coordinator_mut().pose_cgroup_completion_for_test(
                crate::inspect_system::inventory_cgroup::ScopedCollectionOutcome::Complete,
            );
            driver.finish_pass(&mut report).expect("finish consumes");
            seal_startup_test::take_start_scopes()
        },
    );
    assert_eq!(
        start_scopes.len(),
        1,
        "a stop during the journal start must not retry ordinary: {start_scopes:?}"
    );
    assert!(
        driver.seat().is_empty(),
        "a refused journal start seats no lane"
    );
    assert!(
        driver.scan_seal().pending(),
        "the unseated seal stays pending for the terminal disclosure"
    );
    assert!(
        take_sealed_for_test().is_empty(),
        "no seal line without a sealed start"
    );
    assert!(
        driver.coordinator_mut().take_cgroup_completion().is_none(),
        "the owned completion is still consumed"
    );
}

/// `--cgroup` attempts the seal like every scope now: a pending
/// seal with peeks discloses the settle it missed, never a
/// scope-specific "did not run".
#[test]
fn unseated_scan_seal_cgroup_attempts_like_system() {
    use super::promotion_driver_tests::{driver_with_display, headless_display};
    use crate::discovery::identity::PinnedObjectId;
    use std::collections::BTreeSet;
    take_sealed_for_test();
    let mut coordinator = coordinator();
    let headless = headless_display();
    let mut driver = driver_with_display(&mut coordinator, headless.display);
    driver.scan_seal_mut().set_pending(true);
    *driver.scope_mut() = InventoryRunScope::Cgroup;
    *driver.scan_seal_mut().settle_mut() = super::ScanSealSettle::primed(BTreeSet::from([PinnedObjectId(0)]), 1);
    let passes = driver.coordinator().passes();
    assert!(
        driver.disclose_unseated_scan_seal(),
        "the terminal run discloses the unseated seal"
    );
    let gaps = gaps_for_subject(driver.coordinator_mut(), "key operations unavailable");
    assert_eq!(gaps.len(), 1, "exactly one terminal gap: {gaps:?}");
    assert_eq!(gaps[0].1, super::unseated_scan_seal_reason(passes, 1));
}

/// A seated lane discloses nothing: the seal seated, so no terminal
/// gap may second-guess it.
#[test]
fn seated_scan_seal_discloses_nothing() {
    use super::promotion_driver_tests::{driver_with_display, headless_display};
    use crate::discovery::identity::PinnedObjectId;
    use std::collections::BTreeSet;
    take_sealed_for_test();
    let mut coordinator = coordinator();
    let headless = headless_display();
    let mut driver = driver_with_display(&mut coordinator, headless.display);
    driver.scan_seal_mut().set_pending(true);
    let scope = InspectScope::Pid(std::process::id());
    let one: BTreeSet<PinnedObjectId> = BTreeSet::from([PinnedObjectId(0)]);
    let peeks = vec![Some(one); super::SCAN_SEAL_STABLE_PEEKS as usize];
    seal_startup_test::with_peek(
        peeks,
        vec![some_preparation(), some_preparation()],
        Some(Ok(joint_lane(WindDownIo::completing(), false))),
        || {
            for _ in 0..super::SCAN_SEAL_STABLE_PEEKS {
                driver.attempt_deferred_scan_seal(Scope::from(scope));
            }
        },
    );
    assert!(
        driver.seat().lane().is_some_and(|lane| lane.is_live()),
        "the confirmed set seats"
    );
    assert!(
        !driver.disclose_unseated_scan_seal(),
        "a seated seal discloses nothing"
    );
    assert!(
        gaps_for_subject(driver.coordinator_mut(), "key operations unavailable").is_empty(),
        "a seated seal leaves no terminal gap"
    );
}

/// A refused mint already disclosed its own remedy; the terminal
/// pass must not stack a second "key operations unavailable" gap
/// beside it.
#[test]
fn refused_scan_seal_keeps_its_own_gap() {
    use super::promotion_driver_tests::{driver_with_display, headless_display};
    take_sealed_for_test();
    let mut coordinator = coordinator();
    let headless = headless_display();
    let mut driver = driver_with_display(&mut coordinator, headless.display);
    driver.scan_seal_mut().set_pending(true);
    driver.coordinator_mut().note_scope_gap(
        "key operations unavailable".into(),
        "subset refused (incomplete_provider); rerun with --manifest <manifest.json>".into(),
    );
    // The refusal published with its pass commit, as in production.
    assert_eq!(
        gaps_for_subject(driver.coordinator_mut(), "key operations unavailable").len(),
        1,
        "the refused mint disclosed its remedy"
    );
    assert!(
        !driver.disclose_unseated_scan_seal(),
        "an already-disclosed seal discloses nothing new"
    );
    assert_eq!(
        gaps_for_subject(driver.coordinator_mut(), "key operations unavailable").len(),
        1,
        "no second gap stacks beside the refusal"
    );
}

/// A mint that refused silently (nothing discovered yet): no subset,
/// no codes, no gap — the scan mint retries per pass by design.
fn silent_preparation() -> SubsetPreparation {
    SubsetPreparation {
        subset: None,
        refusals: Vec::new(),
    }
}

fn coordinator() -> InventoryCoordinator<OsProcessSource> {
    InventoryCoordinator::new(
        Scope::Pid(std::process::id()),
        crate::discovery::hooks::HookRegistry::builtin(),
        Vec::new(),
        vec![],
        OsProcessSource,
        crate::discovery::caller_registry::RegistryLimits::default_limits(),
    )
    .expect("test coordinator builds")
}

/// A scripted subset, like the wind-down lane's: the preparations
/// carry real subset values without attesting manifests.
fn scripted_subset() -> AttestedSubset {
    use crate::discovery::identity::PinnedObjectId;
    let slot = crate::plan::Slot {
        index: 0,
        descriptor_index: crate::kinds::function_id("C_SignInit").unwrap() + 1,
        object: PinnedObjectId(0),
        object_path: "/stub-provider.so".into(),
        file_offset: 0x1200,
        names: vec!["C_SignInit".into()],
        aliased: false,
        semantics: crate::kinds::descriptor("C_SignInit").unwrap(),
        semantic_authorized: true,
        semantic_ambiguous: false,
        fork_safe: true,
        module_ids: vec![crate::plan::ModuleId(0)],
    };
    AttestedSubset::scripted(
        crate::plan::AttachPlan::from_slots(vec![slot]),
        crate::discovery::identity::PinnedObjects::empty(),
        std::collections::BTreeMap::from([(
            PinnedObjectId(0),
            std::collections::BTreeSet::from([0]),
        )]),
    )
}

fn some_preparation() -> SubsetPreparation {
    SubsetPreparation {
        subset: Some(scripted_subset()),
        refusals: Vec::new(),
    }
}

fn gaps_for_subject(
    coordinator: &mut InventoryCoordinator<OsProcessSource>,
    subject: &str,
) -> Vec<(String, String)> {
    coordinator.registry_mut().publish();
    coordinator
        .registry()
        .gaps()
        .iter()
        .map(|gap| (gap.subject.clone(), gap.reason.clone()))
        .filter(|(candidate, _)| candidate == subject)
        .collect()
}

/// One subject's gap reasons with their repeat counts, in order.
/// The registry aggregates identical emissions as repeats, so a
/// distinct-row count alone cannot tell one emission from many.
fn gaps_with_repeats_for_subject(
    coordinator: &mut InventoryCoordinator<OsProcessSource>,
    subject: &str,
) -> Vec<(String, u64)> {
    coordinator.registry_mut().publish();
    coordinator
        .registry()
        .gaps()
        .iter()
        .zip(coordinator.registry().gap_repeats().iter())
        .filter(|(gap, _)| gap.subject == subject)
        .map(|(gap, repeats)| (gap.reason.clone(), *repeats))
        .collect()
}

#[test]
fn seal_line_present_once_on_sealed_path() {
    // Isolate from lines other tests on this thread noted: the
    // recorder is thread-local and every read drains.
    take_sealed_for_test();
    // A live start that seals notes exactly one line with the
    // exact wording.
    let mut coordinator = coordinator();
    let scope = Scope::Pid(std::process::id());
    let lane = seal_startup_test::with(
        vec![some_preparation(), some_preparation()],
        Some(Ok(joint_lane(WindDownIo::completing(), false))),
        || {
            start_semantic_lane(
                &mut coordinator,
                &scope,
                crate::attach::BackendSelection::Auto,
                false,
                false,
                None,
            )
        },
    );
    assert!(lane.is_some(), "the scripted seal seats a lane");
    assert_eq!(
        take_sealed_for_test(),
        vec![SEAL_LINE.to_string()],
        "exactly one seal line with the exact wording"
    );
}

/// O1: a refused journal start falls through to an ordinary lane
/// whose seal line says key operations are unavailable — never the
/// recorded-only-with-the-flag hint when the flag was passed.
#[test]
fn seal_line_says_unavailable_when_the_journal_refused() {
    // Isolate from lines other tests on this thread noted: the
    // recorder is thread-local and every read drains.
    take_sealed_for_test();
    let mut coordinator = coordinator();
    let scope = Scope::Pid(std::process::id());
    let lane = seal_startup_test::with_start_queue(
        vec![
            some_preparation(),
            some_preparation(),
            some_preparation(),
            some_preparation(),
        ],
        vec![
            Err(SemanticRefusal::Unavailable),
            Ok(wind_down_lane(WindDownIo::completing())),
        ],
        || {
            start_semantic_lane(
                &mut coordinator,
                &scope,
                crate::attach::BackendSelection::Auto,
                true,
                false,
                None,
            )
        },
    );
    assert!(lane.is_some(), "the ordinary retry seats a lane");
    assert_eq!(
        take_sealed_for_test(),
        vec![SEAL_LINE_KEY_OPERATIONS_REFUSED.to_string()],
        "the refused request says unavailable, not flag-missing"
    );
}
