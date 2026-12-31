
/// Twin with a wide return window: the stop lands after the collection
/// completed but before the loop receives it, and several collection
/// ticks run in between. A tick must not reach back into the returned
/// worker's control and cancel the completed pass 0 (the race CI hit
/// under coverage), so the scanned caller still publishes.
#[test]
fn cgroup_runtime_stop_after_return_survives_collection_ticks() {
    let (_fixture, _child, mut coordinator) = cgroup_provider_scene();
    let stop = Arc::new(AtomicBool::new(false));
    let control = CollectionControl::new(None);
    let mut driver = ObservedDriver::new(&mut coordinator, control.clone());
    let worker_stop = stop.clone();
    driver.wrapper = Some(Box::new(move |job| {
        Box::new(move || {
            let collection = job();
            worker_stop.store(true, Ordering::SeqCst);
            // The test clock ticks every millisecond: hold the result
            // long enough that ticks always run inside the window.
            std::thread::sleep(Duration::from_millis(30));
            collection
        })
    }));
    let window_ticks = Arc::new(AtomicUsize::new(0));
    let (tick_stop, tick_count) = (stop.clone(), Arc::clone(&window_ticks));
    driver.tick = Some(Box::new(move || {
        if tick_stop.load(Ordering::SeqCst) {
            tick_count.fetch_add(1, Ordering::SeqCst);
        }
    }));
    let result = run_classic_finalizing::<PidPin, _, FacadeLane>(
        &mut driver,
        None,
        &clock(&|| stop.load(Ordering::SeqCst)),
        None,
        &mut |_, _| Ok(()),
    );
    assert!(result.error.is_none());
    assert_eq!(driver.collections.load(Ordering::SeqCst), 1);
    assert!(
        window_ticks.load(Ordering::SeqCst) > 0,
        "collection ticks must run inside the return window"
    );
    assert_eq!(control.check(), Err(CollectionStop::OperatorStop));
    assert_kept_completed_pass0(&mut driver);
}

/// The completed pass-0 collection published: its caller is present, no
/// incomplete-transaction gap was recorded, and the stopped run never
/// took the staged delta.
fn assert_kept_completed_pass0(driver: &mut ObservedDriver<'_>) {
    assert_eq!(driver.inner.coordinator().registry().caller_count(), 1);
    assert!(
        !driver
            .inner
            .coordinator()
            .registry()
            .gaps()
            .iter()
            .any(|gap| gap.subject == "cgroup scope transaction incomplete"),
        "a completed pass 0 records no incomplete-transaction gap"
    );
    assert!(
        !driver
            .inner
            .coordinator_mut()
            .take_target_delta()
            .endpoints
            .is_empty(),
        "the completed commit stages its delta; the stopped run takes nothing"
    );
}

/// Ctrl-C twin of the return window: the operator stop arrives through
/// the shared signal source (which reaches the forked worker control
/// directly, without any tick) after pass 0's collection returned. The
/// completed collection's outcome is frozen at return, so apply still
/// publishes the scanned caller and the run still ends on the stop.
#[test]
fn cgroup_runtime_operator_stop_after_return_keeps_completed_pass0() {
    let (_fixture, _child, mut coordinator) = cgroup_provider_scene();
    let source = Arc::new(AtomicBool::new(false));
    let control = CollectionControl::new(None).with_operator_stop_source(Arc::clone(&source));
    let mut driver = ObservedDriver::new(&mut coordinator, control.clone());
    let worker_source = Arc::clone(&source);
    driver.wrapper = Some(Box::new(move |job| {
        Box::new(move || {
            let collection = job();
            worker_source.store(true, Ordering::SeqCst);
            std::thread::sleep(Duration::from_millis(30));
            collection
        })
    }));
    let window_ticks = Arc::new(AtomicUsize::new(0));
    let (tick_source, tick_count) = (Arc::clone(&source), Arc::clone(&window_ticks));
    driver.tick = Some(Box::new(move || {
        if tick_source.load(Ordering::SeqCst) {
            tick_count.fetch_add(1, Ordering::SeqCst);
        }
    }));
    let result = run_classic_finalizing::<PidPin, _, FacadeLane>(
        &mut driver,
        None,
        &clock(&|| source.load(Ordering::SeqCst)),
        None,
        &mut |_, _| Ok(()),
    );
    assert!(result.error.is_none());
    assert_eq!(driver.collections.load(Ordering::SeqCst), 1);
    assert!(
        window_ticks.load(Ordering::SeqCst) > 0,
        "collection ticks must run inside the return window"
    );
    assert_eq!(control.check(), Err(CollectionStop::OperatorStop));
    assert_kept_completed_pass0(&mut driver);
}

/// Stop-boundary twin of the operator-stop-after-return scenario,
/// through the real collector, apply, commit, operator-stop source
/// and finalizing loop: the completed pass-0 collection still
/// publishes its caller, but the terminal finish must not start a
/// new seal — the eighth stable peek arrives after the operator
/// stop latched. Refusal verdicts stand in at the BPF-start
/// boundary, so no BPF is loaded either way.
#[test]
fn cgroup_runtime_operator_stop_drain_attempts_no_new_seal() {
    use crate::discovery::engine::inventory_coordinator::semantics::{
        AttestedSubset, SubsetPreparation,
    };
    use crate::discovery::identity::PinnedObjectId;
    use crate::inventory_semantics::SemanticRefusal;
    use std::collections::{BTreeMap, BTreeSet};
    fn scripted_preparation() -> SubsetPreparation {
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
        SubsetPreparation {
            subset: Some(AttestedSubset::scripted(
                crate::plan::AttachPlan::from_slots(vec![slot]),
                crate::discovery::identity::PinnedObjects::empty(),
                BTreeMap::from([(PinnedObjectId(0), BTreeSet::from([0]))]),
            )),
            refusals: Vec::new(),
        }
    }
    let (_fixture, _child, mut coordinator) = cgroup_provider_scene();
    let source = Arc::new(AtomicBool::new(false));
    let control = CollectionControl::new(None).with_operator_stop_source(Arc::clone(&source));
    let mut driver = ObservedDriver::new(&mut coordinator, control.clone());
    // One more stable peek seats: the settle state is primed, the
    // start itself must never run past the stop.
    driver.inner.scan_seal_mut().set_pending(true);
    let one: BTreeSet<PinnedObjectId> = BTreeSet::from([PinnedObjectId(0)]);
    *driver.inner.scan_seal_mut().settle_mut() = super::ScanSealSettle::primed(one.clone(), super::SCAN_SEAL_STABLE_PEEKS - 1);
    let worker_source = Arc::clone(&source);
    driver.wrapper = Some(Box::new(move |job| {
        Box::new(move || {
            let collection = job();
            worker_source.store(true, Ordering::SeqCst);
            std::thread::sleep(Duration::from_millis(30));
            collection
        })
    }));
    let preparations = (0..8).map(|_| scripted_preparation()).collect::<Vec<_>>();
    let verdicts = (0..4)
        .map(|_| Err(SemanticRefusal::Unavailable))
        .collect::<Vec<_>>();
    let (result, start_scopes) =
        super::seal_startup_test::with_peek_queue(vec![Some(one)], preparations, verdicts, || {
            let result = run_classic_finalizing::<PidPin, _, FacadeLane>(
                &mut driver,
                None,
                &clock(&|| source.load(Ordering::SeqCst)),
                None,
                &mut |_, _| Ok(()),
            );
            (result, super::seal_startup_test::take_start_scopes())
        });
    assert!(result.error.is_none());
    assert_eq!(driver.collections.load(Ordering::SeqCst), 1);
    assert_eq!(control.check(), Err(CollectionStop::OperatorStop));
    assert_kept_completed_pass0(&mut driver);
    assert!(
        driver.inner.seat().is_empty(),
        "the stop drain seats no lane"
    );
    assert!(
        start_scopes.is_empty(),
        "the stop drain attempts no new seal: {start_scopes:?}"
    );
}

#[test]
fn cgroup_runtime_spawn_failure_never_runs_collection_inline() {
    let (_fixture, _child, mut coordinator) = cgroup_provider_scene();
    let executed = Arc::new(AtomicUsize::new(0));
    let mut driver = ObservedDriver::new(&mut coordinator, CollectionControl::new(None));
    let worker_executed = executed.clone();
    driver.wrapper = Some(Box::new(move |job| {
        Box::new(move || {
            worker_executed.fetch_add(1, Ordering::SeqCst);
            job()
        })
    }));
    let result = worker_spawn_test::fail_next(|| {
        run_classic_finalizing::<PidPin, _, FacadeLane>(
            &mut driver,
            None,
            &clock(&|| false),
            None,
            &mut |_, _| Ok(()),
        )
    });
    assert_eq!(
        executed.load(Ordering::SeqCst),
        0,
        "a failed scoped worker never executes inline"
    );
    assert!(
        result
            .error
            .is_some_and(|error| error.to_string() == CgroupJobFailure::Spawn.reason())
    );
    assert_eq!(driver.inner.coordinator().registry().caller_count(), 0);
    assert!(
        driver
            .inner
            .coordinator()
            .registry()
            .gaps()
            .iter()
            .any(|gap| gap.reason == CgroupJobFailure::Spawn.reason())
    );
}

#[test]
fn cgroup_runtime_no_duration_consumes_delayed_events_and_continuation_once() {
    let (_fixture, _child, mut coordinator) = cgroup_provider_scene();
    let mut driver = ObservedDriver::new(&mut coordinator, CollectionControl::new(None));
    let mut published = Vec::new();
    let result = run_classic_finalizing::<PidPin, _, FacadeLane>(
        &mut driver,
        None,
        &clock(&|| false),
        None,
        &mut |driver, publication| {
            if let Publish::Pass { report, .. } = publication {
                assert!(driver.inner.coordinator().registry().edges().next().is_some());
                published.push((
                    report.scan_callers,
                    report
                        .events
                        .iter()
                        .filter(|event| matches!(event, CallerEvent::Admitted { .. }))
                        .count(),
                ));
            }
            Ok(())
        },
    );
    assert!(result.error.is_none());
    assert_eq!(
        driver.collections.load(Ordering::SeqCst),
        1,
        "None deadline means one useful snapshot"
    );
    assert_eq!(
        published,
        vec![(1, 1)],
        "report uses validated callers and delayed admission events"
    );
    assert!(driver.inner.cgroup().as_ref().unwrap().continuation.is_some());
    assert!(
        driver.inner.coordinator_mut().take_cgroup_completion().is_none(),
        "original completion was consumed exactly once"
    );
}

/// Compile C sources with gcc into the test tmp dir.
fn gcc_fixture(
    dir: &std::path::Path,
    out: &str,
    sources: &[&std::path::Path],
    args: &[&str],
    libs: &[&str],
) -> PathBuf {
    let bin = dir.join(out);
    let mut cmd = std::process::Command::new("gcc");
    cmd.args(args).arg("-o").arg(&bin).args(sources).args(libs);
    assert!(
        cmd.status().unwrap().success(),
        "gcc failed for {out}: {cmd:?}"
    );
    bin
}

/// A cgroup scene whose single provider carries `bytes` of
/// file-backed data plus one hook export: past any single 1M-unit
/// pass allowance, so a snapshot must resume across passes to find
/// it. Mirrors the small provider scene with a haskoki-class object.
fn big_data_cgroup_scene(
    bytes: usize,
) -> (
    tempfile::TempDir,
    crate::inspect_system::demotion_retirement_producer_tests::OwnedStoppedChild,
    InventoryCoordinator<OsProcessSource>,
) {
    use crate::inspect_system::demotion_retirement_producer_tests::OwnedStoppedChild;
    let dir = tempfile::tempdir().unwrap();
    let manifest = PathBuf::from(env!("CARGO_MANIFEST_DIR"));
    let source = dir.path().join("big-data.c");
    std::fs::write(
        &source,
        format!(
            "/* {bytes} bytes of file-backed data. */\n\
             __attribute__((used)) static const unsigned char fixture_blob[{bytes}] = {{1}};\n"
        ),
    )
    .unwrap();
    // The blob rides with a real hook implementation, so the driver's
    // `--call` surface succeeds exactly as on the small provider.
    let matrix = manifest.join("crates/discover/tests/fixture/version_matrix.c");
    let provider = gcc_fixture(
        dir.path(),
        "big-data.so",
        &[source.as_path(), matrix.as_path()],
        &["-shared", "-fPIC", "-DLEGACY_MINOR=40"],
        &[],
    );
    gcc_fixture(
        dir.path(),
        "scoped-driver",
        &[manifest.join("tests/fixtures/catalog-driver.c").as_path()],
        &["-O2", "-Wall", "-Wextra", "-Werror"],
        &["-ldl"],
    );
    let ready = dir.path().join("ready");
    let child = OwnedStoppedChild::spawn_stopped(
        std::process::Command::new(dir.path().join("scoped-driver"))
            .arg("--ready")
            .arg(&ready)
            .arg("--call")
            .arg(&provider)
            .stdin(std::process::Stdio::null())
            .stdout(std::process::Stdio::null())
            .stderr(std::process::Stdio::null()),
        |pid| {
            let deadline = std::time::Instant::now() + std::time::Duration::from_secs(5);
            while !ready.exists() {
                assert!(
                    std::time::Instant::now() < deadline,
                    "owned provider child did not finish startup"
                );
                std::thread::sleep(std::time::Duration::from_millis(1));
            }
            // SAFETY: pid names the child retained by spawn_stopped.
            assert_eq!(unsafe { libc::kill(pid as libc::pid_t, libc::SIGSTOP) }, 0);
        },
    );
    std::fs::write(dir.path().join("cgroup.procs"), format!("{}\n", child.id())).unwrap();
    let mut coordinator = InventoryCoordinator::new(
        crate::scope::cgroup(dir.path()).unwrap(),
        HookRegistry::builtin(),
        vec![provider],
        vec![],
        OsProcessSource,
        crate::discovery::caller_registry::RegistryLimits::default_limits(),
    )
    .unwrap();
    coordinator.begin_capture_coverage(crate::attach::capture::CaptureScopeCoverage::Cgroup);
    (dir, child, coordinator)
}

/// A snapshot (no deadline) over a haskoki-class member runs follow-up
/// passes while decode progress is unfinished, then converges: the
/// provider is found, no stale exhaustion verdict survives, and the
/// terminal shows no in-progress gap. This pins resume, not fit: a
/// single-pass snapshot fails the collection count.
#[test]
fn cgroup_runtime_snapshot_resumes_across_passes_until_converged() {
    const BIG_DATA_BYTES: usize = 12 << 20;
    const PASS_CAP: usize = 10;
    let (_fixture, _child, mut coordinator) = big_data_cgroup_scene(BIG_DATA_BYTES);
    let mut driver = ObservedDriver::new(&mut coordinator, CollectionControl::new(None));
    let mut publications = 0;
    let result = run_classic_finalizing::<PidPin, _, FacadeLane>(
        &mut driver,
        None,
        &clock(&|| false),
        None,
        &mut |_, publication| {
            if matches!(publication, Publish::Pass { .. }) {
                publications += 1;
            }
            Ok(())
        },
    );
    assert!(result.error.is_none(), "{:?}", result.error);
    let collections = driver.collections.load(Ordering::SeqCst);
    assert!(
        collections >= 2,
        "a haskoki-class member cannot fit one 1M pass: {collections} collection ran"
    );
    assert!(
        collections <= PASS_CAP,
        "the resumed snapshot must terminate: {collections} collections ran"
    );
    assert_eq!(
        publications, collections,
        "every resumed pass publishes: {publications} of {collections}"
    );
    assert!(
        driver.inner.coordinator().registry().edges().next().is_some(),
        "the resumed snapshot must find the provider"
    );
    assert!(
        !driver
            .inner
            .coordinator()
            .registry()
            .gaps()
            .iter()
            .any(|gap| gap.subject == "cgroup scope transaction incomplete"
                && gap.reason.contains("shared work allowance exhausted")),
        "no stale exhaustion verdict survives the converged snapshot: {:?}",
        driver.inner.coordinator().registry().gaps()
    );
    assert!(
        !driver
            .inner
            .coordinator()
            .registry()
            .gaps()
            .iter()
            .any(|gap| gap.subject == "scan_in_progress"),
        "no stale in-progress row survives in terminal history: {:?}",
        driver.inner.coordinator().registry().gaps()
    );
    assert!(
        driver.inner.coordinator().live_scan_progress_gap().is_none(),
        "the converged snapshot shows no in-progress gap"
    );
}

/// One posed cursor key for the snapshot resume rule: identity only.
fn resume_key(
    pid: u32,
    start_time: u64,
    inode: u64,
) -> crate::discovery::scan_pass::DecodeCursorKey {
    let file = std::fs::File::open("/bin/sh").unwrap();
    crate::discovery::scan_pass::DecodeCursorKey {
        pid,
        start_time,
        file: crate::discovery::scan::InspectedFileKey {
            device: scopekit_procfs::maps::Device { major: 8, minor: 1 },
            inode,
            stamp: scopekit_identity::Stamp::joined(7, scopekit_identity::file::change::pin_of(&file).unwrap(), None),
        },
        exec: None,
    }
}

/// One posed committed progress: layout hash plus frontiers, decoded
/// count and completion.
fn resume_progress(
    layout: u64,
    tables: (usize, u64),
    interfaces: (usize, u64),
    tables_decoded: usize,
    complete: bool,
) -> crate::discovery::scan_pass::CommittedCursorProgress {
    crate::discovery::scan_pass::CommittedCursorProgress {
        layout,
        tables: crate::discovery::scan_pass::SweepFrontier {
            snapshot: tables.0,
            word: tables.1,
        },
        interfaces: crate::discovery::scan_pass::SweepFrontier {
            snapshot: interfaces.0,
            word: interfaces.1,
        },
        tables_decoded,
        complete,
    }
}

/// One posed resume position: every cursor recorded in one pass.
type PosedResumePosition = std::collections::BTreeMap<
    crate::discovery::scan_pass::DecodeCursorKey,
    crate::discovery::scan_pass::CommittedCursorProgress,
>;

/// Pose one resume position from cursor entries.
fn resume_position(
    entries: Vec<(
        crate::discovery::scan_pass::DecodeCursorKey,
        crate::discovery::scan_pass::CommittedCursorProgress,
    )>,
) -> PosedResumePosition {
    entries.into_iter().collect()
}

/// Record one posed pass into the ledger's posed history exactly like
/// the cursor store (begin the pass, record every cursor), then hand the
/// ledger the pass's observation exactly like `finish_pass`.
fn observe_posed(driver: &mut ClassicDriver<'_>, position: &PosedResumePosition) {
    let ledger = &mut driver.cgroup_mut().as_mut().unwrap().resume;
    ledger.posed.begin_pass();
    for (key, progress) in position {
        ledger.posed.record(key, progress);
    }
    let observation = crate::discovery::scan_pass::ResumeObservation {
        unfinished: position.values().any(|progress| !progress.complete),
        raised: ledger.posed.raised(),
        history_refused: ledger.posed.refused(),
    };
    ledger.observe(observation);
}

/// Pose one decision on a driver: a fresh history and ledger whose whole
/// decided history is `prev`, then the real observation of `last`, so
/// single-step poses read like an adjacent rule while the decision runs
/// the real history. The spent settle grant carries over.
fn pose_resume(
    driver: &mut ClassicDriver<'_>,
    last: PosedResumePosition,
    prev: PosedResumePosition,
) {
    let cgroup = driver.cgroup_mut().as_mut().unwrap();
    let settle_granted = cgroup.resume.settle_granted;
    cgroup.resume = SnapshotResumeLedger {
        settle_granted,
        ..SnapshotResumeLedger::default()
    };
    observe_posed(driver, &prev);
    observe_posed(driver, &last);
}

/// Record and observe one pass position, then decide: the multi-pass
/// twins drive sequences through this so every decision reads the real
/// retained history.
fn pass_resume(driver: &mut ClassicDriver<'_>, last: PosedResumePosition) -> bool {
    observe_posed(driver, &last);
    driver.snapshot_resume_pending()
}

/// The snapshot settle grant is single-use across churn: a convergence
/// after unfinished work grants the one settle pass; unfinished work
/// that returns afterwards resumes once more through the
/// first-unfinished rule; the next convergence ends the snapshot
/// instead of settling again.
#[test]
fn cgroup_snapshot_settle_grant_is_single_use_across_churn() {
    use crate::inspect_system::inventory_cgroup::{ScopedCollectionGap, ScopedCollectionOutcome};
    use scopekit_cgroup::walk::CgroupIncomplete;
    let work_limit = ScopedCollectionOutcome::Incomplete(ScopedCollectionGap::Membership(
        CgroupIncomplete::WorkLimit,
    ));
    let (_fixture, _child, mut coordinator) = cgroup_provider_scene();
    let mut driver = ObservedDriver::new(&mut coordinator, CollectionControl::new(None));
    driver.inner.cgroup_mut().as_mut().unwrap().last_outcome = Some(work_limit);
    let some = || {
        resume_position(vec![(
            resume_key(7, 9, 11),
            resume_progress(100, (0, 360), (0, 0), 4, false),
        )])
    };
    let none = || resume_position(vec![]);
    pose_resume(&mut driver.inner, none(), some());
    assert!(
        driver.inner.snapshot_resume_pending(),
        "the first convergence grants the settle pass"
    );
    pose_resume(&mut driver.inner, some(), none());
    assert!(
        driver.inner.snapshot_resume_pending(),
        "returned unfinished work resumes once more"
    );
    pose_resume(&mut driver.inner, none(), some());
    assert!(
        !driver.inner.snapshot_resume_pending(),
        "the spent grant denies a second settle"
    );
}

/// The snapshot resume rule, posed state by state: only a work stop
/// resumes; unfinished same-cursor progress continues the scan
/// (completion, decoded tables or lexicographic sweep frontiers under
/// the same layout — never churn: new, removed or relaid-out cursors,
/// and never a cycle through disjoint positions); a converged scan
/// with no bind budget gets exactly one settle pass; duration runs,
/// stops and every other outcome keep the single snapshot.
#[test]
fn cgroup_snapshot_resume_rule_answers_posed_states() {
    use crate::inspect_system::inventory_cgroup::{ScopedCollectionGap, ScopedCollectionOutcome};
    use scopekit_cgroup::walk::CgroupIncomplete;
    let work_limit = || {
        ScopedCollectionOutcome::Incomplete(ScopedCollectionGap::Membership(
            CgroupIncomplete::WorkLimit,
        ))
    };
    let (_fixture, _child, mut coordinator) = cgroup_provider_scene();
    let mut driver = ObservedDriver::new(&mut coordinator, CollectionControl::new(None));
    driver.inner.cgroup_mut().as_mut().unwrap().last_outcome = Some(work_limit());
    let k1 = resume_key(7, 9, 11);
    let k2 = resume_key(7, 9, 12);
    let base = resume_progress(100, (0, 360), (0, 0), 4, false);
    // Nothing unfinished never resumes.
    pose_resume(
        &mut driver.inner,
        resume_position(vec![]),
        resume_position(vec![]),
    );
    assert!(!driver.inner.snapshot_resume_pending());
    // The first unfinished pass always resumes.
    pose_resume(
        &mut driver.inner,
        resume_position(vec![(k1.clone(), base)]),
        resume_position(vec![]),
    );
    assert!(driver.inner.snapshot_resume_pending());
    // Each same-cursor advance resumes on its own: decoded tables,
    // table snapshots, table words, interface words.
    let prev = resume_position(vec![(k1.clone(), base)]);
    for (progress, what) in [
        (
            resume_progress(100, (0, 360), (0, 0), 5, false),
            "decoded tables",
        ),
        (
            resume_progress(100, (1, 360), (0, 0), 4, false),
            "table snapshots",
        ),
        (
            resume_progress(100, (0, 361), (0, 0), 4, false),
            "table words",
        ),
        (
            resume_progress(100, (0, 360), (0, 1), 4, false),
            "interface words",
        ),
    ] {
        pose_resume(
            &mut driver.inner,
            resume_position(vec![(k1.clone(), progress)]),
            prev.clone(),
        );
        assert!(driver.inner.snapshot_resume_pending(), "{what} must resume");
    }
    // Completion resumes while other work stays unfinished.
    pose_resume(
        &mut driver.inner,
        resume_position(vec![
            (k1.clone(), resume_progress(100, (0, 360), (0, 0), 4, true)),
            (k2.clone(), base),
        ]),
        resume_position(vec![(k1.clone(), base), (k2.clone(), base)]),
    );
    assert!(driver.inner.snapshot_resume_pending());
    // An unchanged position stalls: a full fresh allowance moved
    // nothing, so the snapshot ends honestly.
    pose_resume(
        &mut driver.inner,
        resume_position(vec![(k1.clone(), base)]),
        resume_position(vec![(k1.clone(), base)]),
    );
    assert!(!driver.inner.snapshot_resume_pending());
    // Churn never resumes: new cursors ...
    pose_resume(
        &mut driver.inner,
        resume_position(vec![(k1.clone(), base), (k2.clone(), base)]),
        resume_position(vec![(k1.clone(), base)]),
    );
    assert!(
        !driver.inner.snapshot_resume_pending(),
        "new cursors are churn, not progress"
    );
    // ... removed cursors ...
    pose_resume(
        &mut driver.inner,
        resume_position(vec![(k1.clone(), base)]),
        resume_position(vec![(k1.clone(), base), (k2.clone(), base)]),
    );
    assert!(
        !driver.inner.snapshot_resume_pending(),
        "removed cursors are churn, not progress"
    );
    // ... relaid-out cursors, even at further frontiers ...
    pose_resume(
        &mut driver.inner,
        resume_position(vec![(
            k1.clone(),
            resume_progress(200, (9, 999), (9, 999), 99, false),
        )]),
        resume_position(vec![(k1.clone(), base)]),
    );
    assert!(
        !driver.inner.snapshot_resume_pending(),
        "a relaid-out cursor never resumes"
    );
    // ... and disjoint bounded positions never cycle either way.
    let a = resume_position(vec![(
        k1.clone(),
        resume_progress(100, (0, 900), (0, 0), 1, false),
    )]);
    let b = resume_position(vec![(
        k2.clone(),
        resume_progress(100, (0, 950), (0, 0), 1, false),
    )]);
    pose_resume(&mut driver.inner, b.clone(), a.clone());
    assert!(
        !driver.inner.snapshot_resume_pending(),
        "disjoint positions must not cycle"
    );
    pose_resume(&mut driver.inner, a, b);
    assert!(
        !driver.inner.snapshot_resume_pending(),
        "disjoint positions must not cycle back"
    );
    // A regressed frontier (a fresh restart behind the old frontier)
    // never resumes either.
    pose_resume(
        &mut driver.inner,
        resume_position(vec![(
            k1.clone(),
            resume_progress(100, (0, 359), (0, 0), 4, false),
        )]),
        resume_position(vec![(k1.clone(), base)]),
    );
    assert!(!driver.inner.snapshot_resume_pending());
    // A converged scan with no bind budget gets one settle pass.
    pose_resume(
        &mut driver.inner,
        resume_position(vec![]),
        resume_position(vec![(k1.clone(), base)]),
    );
    assert!(driver.inner.snapshot_resume_pending());
    // Two consecutive no-progress passes end the snapshot: the grant
    // is spent.
    pose_resume(
        &mut driver.inner,
        resume_position(vec![]),
        resume_position(vec![]),
    );
    assert!(!driver.inner.snapshot_resume_pending());
    // A scan that fits pass zero with no bind budget left still
    // settles once (no previous position to compare against).
    driver.inner.cgroup_mut().as_mut().unwrap().resume.settle_granted = false;
    let cgroup = driver.inner.cgroup().as_ref().unwrap();
    assert!(cgroup.resume.settle_pending(1));
    assert!(!cgroup.resume.settle_pending(2));
    // Only a work stop resumes: a complete transaction and any
    // other incomplete outcome keep the single snapshot, even
    // with unfinished progress posed.
    pose_resume(
        &mut driver.inner,
        resume_position(vec![(
            k1.clone(),
            resume_progress(100, (0, 361), (0, 0), 4, false),
        )]),
        resume_position(vec![(k1.clone(), base)]),
    );
    driver.inner.cgroup_mut().as_mut().unwrap().last_outcome = Some(ScopedCollectionOutcome::Complete);
    assert!(!driver.inner.snapshot_resume_pending());
    driver.inner.cgroup_mut().as_mut().unwrap().last_outcome = Some(ScopedCollectionOutcome::Incomplete(
        ScopedCollectionGap::ScanIncomplete,
    ));
    assert!(!driver.inner.snapshot_resume_pending());
    // Duration runs, stops and a latched control never resume.
    driver.inner.cgroup_mut().as_mut().unwrap().last_outcome = Some(work_limit());
    assert!(driver.inner.snapshot_resume_pending());
    *driver.inner.deadline_mut() = Some(std::time::Instant::now() + std::time::Duration::from_secs(60));
    assert!(!driver.inner.snapshot_resume_pending());
    *driver.inner.deadline_mut() = None;
    driver.inner.stop_mut().request();
    assert!(!driver.inner.snapshot_resume_pending());
    driver.inner.stop_mut().pose_requested(false);
    assert!(driver.inner.snapshot_resume_pending());
    driver.inner.cgroup().as_ref().unwrap().control.cancel();
    assert!(!driver.inner.snapshot_resume_pending());
}

/// Overlapping same-key cursor cycles stall: two cursors alternating
/// table frontiers (900,950) and (950,900) grant while ground is
/// uncovered, then stall in both directions once the high-water covers
/// every frontier. An adjacent comparison grants all 32 transitions.
#[test]
fn cgroup_snapshot_resume_refuses_overlapping_cursor_cycles() {
    use crate::inspect_system::inventory_cgroup::{ScopedCollectionGap, ScopedCollectionOutcome};
    use scopekit_cgroup::walk::CgroupIncomplete;
    let work_limit = ScopedCollectionOutcome::Incomplete(ScopedCollectionGap::Membership(
        CgroupIncomplete::WorkLimit,
    ));
    for swapped in [false, true] {
        let (_fixture, _child, mut coordinator) = cgroup_provider_scene();
        let mut driver = ObservedDriver::new(&mut coordinator, CollectionControl::new(None));
        driver.inner.cgroup_mut().as_mut().unwrap().last_outcome = Some(work_limit);
        let k1 = resume_key(7, 9, 11);
        let k2 = resume_key(7, 9, 12);
        let at = |w1: u64, w2: u64| {
            let (w1, w2) = if swapped { (w2, w1) } else { (w1, w2) };
            resume_position(vec![
                (k1.clone(), resume_progress(100, (0, w1), (0, 0), 4, false)),
                (k2.clone(), resume_progress(100, (0, w2), (0, 0), 4, false)),
            ])
        };
        let s1 = at(900, 950);
        let s2 = at(950, 900);
        assert!(
            pass_resume(&mut driver.inner, s1.clone()),
            "swapped={swapped}: the first unfinished pass resumes"
        );
        assert!(
            pass_resume(&mut driver.inner, s2.clone()),
            "swapped={swapped}: the first uncovered advance grants once"
        );
        for round in 0..16 {
            assert!(
                !pass_resume(&mut driver.inner, s1.clone()),
                "swapped={swapped} round {round}: covered ground stalls"
            );
            assert!(
                !pass_resume(&mut driver.inner, s2.clone()),
                "swapped={swapped} round {round}: the cycle never re-admits"
            );
        }
    }
}

/// The high-water survives temporary disappearance: a cursor that
/// leaves for a pass and returns to covered ground stalls, while a
/// return past the retained high-water resumes.
#[test]
fn cgroup_snapshot_resume_retains_high_water_across_disappearance() {
    use crate::inspect_system::inventory_cgroup::{ScopedCollectionGap, ScopedCollectionOutcome};
    use scopekit_cgroup::walk::CgroupIncomplete;
    let work_limit = ScopedCollectionOutcome::Incomplete(ScopedCollectionGap::Membership(
        CgroupIncomplete::WorkLimit,
    ));
    let (_fixture, _child, mut coordinator) = cgroup_provider_scene();
    let mut driver = ObservedDriver::new(&mut coordinator, CollectionControl::new(None));
    driver.inner.cgroup_mut().as_mut().unwrap().last_outcome = Some(work_limit);
    let k1 = resume_key(7, 9, 11);
    let k2 = resume_key(7, 9, 12);
    let at = |w1: Option<u64>, w2: u64| {
        let mut entries = Vec::new();
        if let Some(w1) = w1 {
            entries.push((k1.clone(), resume_progress(100, (0, w1), (0, 0), 4, false)));
        }
        entries.push((k2.clone(), resume_progress(100, (0, w2), (0, 0), 4, false)));
        resume_position(entries)
    };
    assert!(pass_resume(&mut driver.inner, at(Some(900), 500)));
    assert!(
        pass_resume(&mut driver.inner, at(None, 600)),
        "the remaining cursor still advances while its sibling is gone"
    );
    assert!(
        !pass_resume(&mut driver.inner, at(Some(900), 600)),
        "a return to covered ground stalls even after a disappearance"
    );
    assert!(
        pass_resume(&mut driver.inner, at(Some(950), 600)),
        "a return past the retained high-water resumes"
    );
}
