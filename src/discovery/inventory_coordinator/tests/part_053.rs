/// A scene with one exec handoff held for pid 7, and the caller it ended.
fn held_handoff() -> (Box<NativeScene>, CallerId) {
    let (mut held, caller) = NativeScene::boxed();
    held.answer(7, 500, 41);
    held.witness(vec![held.row(41, 1, 7, 100, 0)]);
    let captured = held.binder_only(vec![held.row(41, 2, 7, 1_100, 1)]);
    held.scene
        .coordinator
        .mint_pending_successor(captured[0], 1_200)
        .expect("one handoff");
    (held, caller)
}

#[test]
fn a_held_handoff_stays_while_nothing_can_be_told_and_commits_when_it_runs() {
    let (mut held, caller) = held_handoff();
    held.scene.source.untellable(7);
    held.scene.coordinator.release_dead_handoffs();
    assert!(
        held.scene
            .coordinator
            .successor
            .held()
            .contains_key(&caller),
        "nothing says the process ended: the handoff stays"
    );
    held.scene.source.unblind(7);
    let events = held.scene.coordinator.commit_pending_successor(
        caller,
        ImageAuthority::ScanPinned,
        1_300,
        &mut crate::attach::monotonic_ns,
    );
    assert!(
        matches!(events.as_slice(), [CallerEvent::ExecRetired { .. }]),
        "{events:?}"
    );
}

#[test]
fn a_held_handoff_goes_once_the_process_is_known_to_have_ended() {
    let (mut held, caller) = held_handoff();
    held.scene.source.untellable(7);
    held.scene.coordinator.release_dead_handoffs();
    held.scene.source.kill(7);
    held.scene.coordinator.release_dead_handoffs();
    assert!(
        !held
            .scene
            .coordinator
            .successor
            .held()
            .contains_key(&caller)
    );
}

/// A commit that cannot check the process refuses, and does not call it ended.
#[test]
fn a_commit_that_cannot_check_the_process_does_not_say_it_ended() {
    let (mut held, caller) = held_handoff();
    held.scene.source.untellable(7);
    let events = held.scene.coordinator.commit_pending_successor(
        caller,
        ImageAuthority::ScanPinned,
        1_300,
        &mut crate::attach::monotonic_ns,
    );
    let [CallerEvent::AdmitFailed { reason, .. }] = events.as_slice() else {
        panic!("nothing is set up unchecked: {events:?}");
    };
    assert!(!reason.contains("exited"), "{reason}");
}

/// A pair that still waits for a second proof is not taken back because its
/// process cannot be checked: that would leave its calls out of the row. It
/// waits until the question is answered.
#[test]
fn an_unproven_pair_waits_while_nothing_can_be_told_about_its_process() {
    let (mut native, live) = NativeScene::new();
    let key = PairKey::scripted(native.domain, 600, 0, 0);
    native.scene.coordinator.pairs.pair_targets.insert(
        key,
        PairTarget::scripted_bound(
            live,
            ModuleKey::known(crate::discovery::identity::KernelFileIdentity::scripted(8, 1, 7400), None),
            0,
            10,
            10,
        ),
    );
    let mut recovery = PairRecovery::scripted(live, 0, ModuleId(3));
    recovery.script_proven_again();
    recovery.script_reads(10, 16, 10);
    native
        .scene
        .coordinator
        .recovery
        .recoveries
        .insert(key, recovery);
    native.scene.coordinator.recovery.recovery_order.push(key);
    let still_bound = |native: &mut NativeScene| {
        native
            .scene
            .coordinator
            .reconcile_count_eligibility(&mut native.cookies, &mut RecoveryWorkBudget::new());
        matches!(
            native.scene.coordinator.pairs.pair_targets.get(&key),
            Some(PairTarget::Bound { .. })
        )
    };
    native.scene.source.untellable(7);
    assert!(still_bound(&mut native), "nothing says it ended");
    native.scene.source.kill(7);
    assert!(!still_bound(&mut native), "a known end takes the pair back");
}

/// The real source, except that it cannot tell anything while asked not to.
struct UntellableSource(std::rc::Rc<std::cell::Cell<bool>>);

impl crate::discovery::caller_registry::ProcessSource for UntellableSource {
    type Pin = crate::process::PidPin;

    fn open(&mut self, pid: u32) -> Result<Self::Pin, String> {
        OsProcessSource.open(pid)
    }
    fn life(&self, pin: &Self::Pin) -> crate::process::Life {
        match self.0.get() {
            true => crate::process::Life::Unknown("scripted unreadable record".into()),
            false => OsProcessSource.life(pin),
        }
    }
    fn start_time(&self, pid: u32) -> Option<u64> {
        OsProcessSource.start_time(pid)
    }
    fn exe_identity(&self, pid: u32) -> Option<crate::discovery::caller_registry::ExeIdentity> {
        OsProcessSource.exe_identity(pid)
    }
    fn gone(&self, pid: u32) -> bool {
        OsProcessSource.gone(pid)
    }
    fn proven_exited(&self, pid: u32) -> bool {
        OsProcessSource.proven_exited(pid)
    }
    fn leader_proven_live(&self, pid: u32, pin: &Self::Pin) -> bool {
        OsProcessSource.leader_proven_live(pid, pin)
    }
}

fn untellable_cgroup_coordinator(
    dir: &std::path::Path,
    providers: Vec<PathBuf>,
    untold: &std::rc::Rc<std::cell::Cell<bool>>,
) -> Box<InventoryCoordinator<UntellableSource>> {
    let mut coordinator = InventoryCoordinator::new(
        crate::scope::cgroup(dir).unwrap(),
        HookRegistry::builtin(),
        providers,
        vec![],
        UntellableSource(untold.clone()),
        RegistryLimits::default_limits(),
    )
    .unwrap();
    coordinator.begin_capture_coverage(CaptureScopeCoverage::Cgroup);
    Box::new(coordinator)
}

/// A held handoff that meets a fresh collection while its process cannot be
/// checked stays held, and the next collection commits it.
#[test]
fn a_scoped_handoff_stays_while_nothing_can_be_told_and_commits_later() {
    use crate::inspect_system::demotion_retirement_producer_tests::OwnedStoppedChild;
    use std::time::{Duration, Instant};

    let untold = std::rc::Rc::new(std::cell::Cell::new(false));
    let build = tempfile::tempdir().unwrap();
    let manifest = PathBuf::from(env!("CARGO_MANIFEST_DIR"));
    let provider = gcc(
        build.path(),
        "scoped-provider.so",
        &manifest.join("crates/discover/tests/fixture/version_matrix.c"),
        &["-shared", "-fPIC", "-DLEGACY_MINOR=40"],
        &[],
    );
    gcc(
        build.path(),
        "scoped-driver",
        &manifest.join("tests/fixtures/catalog-driver.c"),
        &["-O2", "-Wall", "-Wextra", "-Werror"],
        &["-ldl"],
    );
    let driver = build.path().join("scoped-driver");
    let fixture = tempfile::tempdir().unwrap();
    let ready = fixture.path().join("ready");
    let child = OwnedStoppedChild::with_command(&format!(
        "kill -STOP $$; exec {} --ready {} --call {}",
        driver.display(),
        ready.display(),
        provider.display()
    ));
    let pid = child.id();
    std::fs::write(fixture.path().join("cgroup.procs"), format!("{pid}\n")).unwrap();
    let mut coordinator =
        untellable_cgroup_coordinator(fixture.path(), vec![provider.clone()], &untold);
    let control = CollectionControl::new(None);
    let collect = |coordinator: &mut InventoryCoordinator<UntellableSource>,
                   control: &CollectionControl| {
        coordinator
            .cgroup_collector(
                CgroupWalkState::default(),
                CgroupWalkLimits::default(),
                control.clone(),
                None,
                scopekit_cgroup::walk::CollectionProgress::new(),
            )
            .unwrap()()
    };
    // Collection 1 (shell image): admit the old incarnation.
    let collection = collect(&mut coordinator, &control);
    coordinator
        .apply_cgroup_collection(collection, 1_000)
        .unwrap();
    coordinator.commit_batch(false).unwrap();
    let completion = coordinator.take_cgroup_completion().unwrap();
    assert_eq!(completion.outcome, ScopedCollectionOutcome::Complete);
    assert_eq!(completion.admitted, 1);
    let old = coordinator.adapter.live_id(pid).unwrap();
    // A transaction collected and applied before the proof: once
    // the proof lands it carries the stale fence, so it cannot
    // commit the handoff even though it walked a live member.
    let stale = collect(&mut coordinator, &control);
    coordinator.apply_cgroup_collection(stale, 2_000).unwrap();
    assert_eq!(coordinator.adapter.live_id(pid), Some(old));
    let shell_exe = OsProcessSource.exe_identity(pid);
    // Exec into the provider driver; STOP deterministically after.
    // SAFETY: these signals address only the retained owned child.
    assert_eq!(unsafe { libc::kill(pid as libc::pid_t, libc::SIGCONT) }, 0);
    let deadline = Instant::now() + Duration::from_secs(10);
    while OsProcessSource.exe_identity(pid) == shell_exe || !ready.exists() {
        assert!(
            Instant::now() < deadline,
            "owned child did not exec into the driver"
        );
        std::thread::sleep(Duration::from_millis(1));
    }
    assert_eq!(unsafe { libc::kill(pid as libc::pid_t, libc::SIGSTOP) }, 0);
    let deadline = Instant::now() + Duration::from_secs(5);
    loop {
        let mut status = 0;
        // SAFETY: pid names only this retained owned child.
        let waited = unsafe {
            libc::waitpid(
                pid as libc::pid_t,
                &mut status,
                libc::WUNTRACED | libc::WNOHANG,
            )
        };
        assert!(waited >= 0 && Instant::now() < deadline);
        if waited == pid as libc::pid_t && libc::WIFSTOPPED(status) {
            break;
        }
        std::thread::sleep(Duration::from_millis(1));
    }
    // The proof lands while the stale transaction is applied:
    // the old image ends, the handoff is held, and the stale
    // transaction is fenced off from committing it.
    let domain = NativeDomainId::mint();
    let mut identity = OneTicket { domain, ticket: 41 };
    coordinator
        .binder
        .note_exec_coverage(ExecCoverage::scripted(domain, 0));
    let seen = coordinator.adapter.record(old).unwrap().first_seen_ns;
    let stamps = Stamps::from(seen);
    let mut stage = |coordinator: &mut InventoryCoordinator<UntellableSource>,
                     rows: Vec<WitnessRow>| {
        let mut events = Vec::new();
        for batch in [
            stamps.read(domain, rows),
            stamps.drain(domain),
            stamps.read(domain, Vec::new()),
        ] {
            events.extend(
                coordinator
                    .stage_native(batch, &mut identity, seen + 10)
                    .events,
            );
        }
        events
    };
    let object = AttachObjectId::scripted(0);
    let seen_at = |t: u64| seen + t;
    assert!(
        stage(
            &mut coordinator,
            vec![WitnessRow::scripted(
                domain,
                41,
                1,
                object,
                EndpointId(0),
                pid,
                seen_at(100)
            )]
        )
        .is_empty()
    );
    let events = stage(
        &mut coordinator,
        vec![WitnessRow::scripted(
            domain,
            41,
            2,
            object,
            EndpointId(1),
            pid,
            seen_at(200),
        )],
    );
    assert!(
        matches!(
            events.as_slice(),
            [CallerEvent::Retired { id, .. }] if *id == old
        ),
        "{events:?}"
    );
    coordinator.commit_batch(false).unwrap();
    assert!(
        coordinator.successor.pending_successors.contains_key(&old),
        "the stale transaction holds the handoff without committing"
    );
    assert_eq!(coordinator.adapter.live_id(pid), None);
    let completion = coordinator.take_cgroup_completion().unwrap();
    assert_ne!(
        completion.outcome,
        ScopedCollectionOutcome::Complete,
        "the stale transaction proves nothing"
    );
    untold.set(true);
    let blind = collect(&mut coordinator, &control);
    coordinator.apply_cgroup_collection(blind, 3_000).unwrap();
    coordinator.commit_batch(false).unwrap();
    coordinator.take_cgroup_completion().unwrap();
    assert!(
        coordinator.successor.pending_successors.contains_key(&old),
        "nothing says the process ended"
    );
    untold.set(false);
    let fresh = collect(&mut coordinator, &control);
    coordinator.apply_cgroup_collection(fresh, 4_000).unwrap();
    coordinator.commit_batch(false).unwrap();
    let completion = coordinator.take_cgroup_completion().unwrap();
    assert!(
        completion.events.iter().any(|event| matches!(
            event,
            CallerEvent::ExecRetired { old: ended, .. } if *ended == old
        )),
        "{:?}",
        completion.events
    );
}
