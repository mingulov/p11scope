
/// The same departure with the reaped pid still listed: still no member,
/// so still a zero-mapper retire. A generation-lost view (a live reused
/// pid) never vouches; that arm needs pid reuse and has no deterministic
/// fixture (named in the lane report).
#[test]
fn cgroup_refresh_listed_dead_pid_departs_without_a_window() {
    let (engine, retired) = cgroup_refresh_retire(true);
    assert!(
        engine.coverage_retire_windows().is_empty(),
        "{:?}",
        engine.coverage_retire_windows()
    );
    assert_eq!(engine.coverage_retired_slots(), 0);
    assert!(!retire_skip_filed(&engine));
    assert_eq!(engine.coverage_retire_parked(), retired);
}

/// Probe SoftHSM (Debian then Fedora paths); panic loudly when absent —
/// the B1 refresh twins need a real provider the real scan decodes,
/// never a skip.
fn b1_softhsm_path() -> std::path::PathBuf {
    for candidate in [
        "/usr/lib/x86_64-linux-gnu/softhsm/libsofthsm2.so",
        "/usr/lib64/pkcs11/libsofthsm2.so",
    ] {
        let path = std::path::PathBuf::from(candidate);
        if path.is_file() {
            return path;
        }
    }
    panic!("SoftHSM not installed (probed Debian and Fedora paths)");
}

/// A long-lived holder mapping the real SoftHSM provider (no calls,
/// just the mapping): `python3 -c` loads it with ctypes, then sleeps.
/// Returns the child once it has parked in its sleep with the provider
/// mapped. The park (`wchan == nanosleep`) proves the one-liner reached
/// `time.sleep`, so startup — including the ctypes dlopen — is done and
/// no mutator is left to trip the engine's bracketed acquisition.
/// Appearance alone is not readiness: frozen maps can confirm a
/// descheduled mid-startup child, and a refused initial scan admits an
/// empty view that polling never rescans on a reused dirty view ID
/// (the v0.7.2 CI flake).
fn b1_softhsm_holder() -> ParkedSleep {
    let child = ParkedSleep::spawn_parked(
        std::process::Command::new("python3")
            .args([
                "-c",
                "import ctypes, sys, time; ctypes.CDLL(sys.argv[1]); time.sleep(600)",
            ])
            .arg(b1_softhsm_path()),
    );
    let maps = std::fs::read_to_string(format!("/proc/{}/maps", child.pid()))
        .expect("read the holder maps");
    assert!(
        maps.contains("libsofthsm2.so"),
        "a parked holder maps SoftHSM"
    );
    child
}

/// Tick 0 of the B1 refresh twins: admit the first SoftHSM holder
/// through the real refresh path. Returns the engine, the reused
/// session, the live scope dir, the attached module ids, the live
/// holder (the caller kills it) and the attached endpoint count.
fn cgroup_refresh_admit_first() -> (
    Engine,
    ScriptedSession,
    tempfile::TempDir,
    std::collections::BTreeSet<crate::plan::ModuleId>,
    ParkedSleep,
    usize,
) {
    let mut engine = Engine::empty();
    let dir = tempfile::tempdir().expect("a scope directory");
    engine.inputs.scope = crate::scope::cgroup(dir.path()).expect("open scope directory");
    engine.turnover.max_scan_pids = 1024;
    engine.scheduler.set_tick_quantum_ns_for_test(u64::MAX);
    let mut session = ScriptedSession::with_records([], 0);
    let first = b1_softhsm_holder();
    std::fs::write(
        dir.path().join("cgroup.procs"),
        format!("{}\n", first.pid()),
    )
    .expect("a cgroup.procs");
    cgroup_refresh_until_cover(&mut engine, &mut session);
    assert!(
        engine.view_table.views.iter().any(|view| view.pid() == first.pid()),
        "premise: tick 0 admitted the first holder"
    );
    let attached: Vec<u32> = engine
        .publish.plan
        .slots
        .iter()
        .filter(|slot| engine.publish.plan.is_active(slot.index))
        .map(|slot| slot.index)
        .collect();
    assert!(
        !attached.is_empty(),
        "premise: tick 0 attached the provider"
    );
    let retired: std::collections::BTreeSet<crate::plan::ModuleId> =
        engine.publish.plan.slots[0].module_ids.iter().copied().collect();
    assert!(!retired.is_empty(), "premise: the slot names its module");
    let endpoints = attached.len();
    for slot in attached {
        session.scripted_stamps.entry(slot).or_insert(1);
    }
    (engine, session, dir, retired, first, endpoints)
}

/// Tick 1 of the B1 refresh twins: the only mapper exits and the real
/// refresh path parks its zero-mapper retire (no window, no row, no
/// count). Returns the engine, the reused session, the live scope dir
/// (kept alive for later ticks), the retired module ids and the
/// retired endpoint count.
fn cgroup_refresh_park() -> (
    Engine,
    ScriptedSession,
    tempfile::TempDir,
    std::collections::BTreeSet<crate::plan::ModuleId>,
    usize,
) {
    let (mut engine, mut session, dir, retired, first, endpoints) = cgroup_refresh_admit_first();
    first.close();
    std::fs::write(dir.path().join("cgroup.procs"), String::new()).expect("a cgroup.procs");
    refresh_inventory_with(&mut engine, &mut session);
    assert!(
        engine.view_table.views.is_empty(),
        "premise: the refresh retired the only view"
    );
    assert!(
        engine
            .publish.plan
            .slots
            .iter()
            .all(|slot| !engine.publish.plan.is_active(slot.index)),
        "premise: the refresh retired the provider's live slots"
    );
    assert!(
        engine.coverage_retire_windows().is_empty(),
        "premise: the zero-mapper retire parked"
    );
    assert_eq!(
        engine.coverage_retire_parked(),
        retired,
        "premise: parked for its module"
    );
    (engine, session, dir, retired, endpoints)
}

/// Refresh until the provider has live cover again (bounded):
/// newcomer admission pipelines over ticks (a scan can defer a tick),
/// so the B1 twins wait for the re-attach they assert about instead
/// of assuming its tick. Fails loudly when cover never returns.
/// Returns the per-tick apply counts; the completion tick's count pins
/// the no-follow-up shape (the seam suppresses the loader-arm apply).
fn cgroup_refresh_until_cover_counted(
    engine: &mut Engine,
    session: &mut ScriptedSession,
) -> Vec<usize> {
    let mut counts = Vec::new();
    engine.apply_knobs.capture_candidates_for_test = true;
    for _ in 0..6 {
        engine.apply_knobs.captured_candidates_for_test.clear();
        refresh_inventory_with(engine, session);
        counts.push(engine.apply_knobs.captured_candidates_for_test.len());
        if engine
            .publish.plan
            .slots
            .iter()
            .any(|slot| engine.publish.plan.is_active(slot.index))
        {
            engine.apply_knobs.capture_candidates_for_test = false;
            return counts;
        }
    }
    engine.apply_knobs.capture_candidates_for_test = false;
    // Fail loudly with the typed evidence: per-tick apply counts plus the
    // state that tells a refused scan (mapping-changed skips with an
    // admitted-but-empty view) from a starved admission (no applies at
    // all). A refused initial scan on a reused dirty view ID never
    // recovers (polling skips dirty views), so the holders above prove
    // park, not just appearance.
    eprintln!(
        "cover-timeout counts={counts:?} views={:?} modules={} active={} skips={:?}",
        engine
            .view_table.views
            .iter()
            .map(ProcessView::pid)
            .collect::<Vec<_>>(),
        engine.publish.modules.len(),
        engine
            .publish.plan
            .slots
            .iter()
            .filter(|slot| engine.publish.plan.is_active(slot.index))
            .count(),
        engine.publish.counters.object_skips,
    );
    panic!("cover never returned within 6 ticks");
}

fn cgroup_refresh_until_cover(engine: &mut Engine, session: &mut ScriptedSession) {
    cgroup_refresh_until_cover_counted(engine, session);
}

/// B1 twin (1), red: a parked retire plus a same-tick admit and
/// re-attach through the real refresh path, on a tick with no
/// follow-up (the seam skips the loader-arm phase, like the
/// production tick whose tail never runs). The mapper rides only as
/// an extra_view: its scans commit in the apply but its view joins
/// `self.views` after it. Only the post-push settlement can promote:
/// removing it leaves the park and no window. Passes with one window
/// from the detach instant, closed at the re-attach, the row and an
/// exact endpoint count — and a later idle tick leaves its end
/// untouched.
#[test]
fn cgroup_refresh_admit_and_reattach_promotes_parked_retire_closed_at_reattach() {
    let (mut engine, mut session, dir, retired, endpoints) = cgroup_refresh_park();
    let mapper = b1_softhsm_holder();
    let mapper_pid = mapper.pid();
    std::fs::write(dir.path().join("cgroup.procs"), format!("{mapper_pid}\n"))
        .expect("a cgroup.procs");
    engine.tick.skip_tick_arm_for_test = true;
    let counts = cgroup_refresh_until_cover_counted(&mut engine, &mut session);
    assert_eq!(
        counts.last(),
        Some(&1),
        "premise: the completion tick ran only the admit apply, no follow-up: {counts:?}"
    );
    assert!(
        engine.view_table.views.iter().any(|view| view.pid() == mapper_pid),
        "premise: the refresh admitted the mapper"
    );
    let windows = engine.coverage_retire_windows();
    assert_eq!(windows.len(), retired.len(), "one window: {windows:?}");
    for window in &windows {
        assert_eq!(
            window.modules, retired,
            "the window attributes to the retired module"
        );
        assert!(
            window.end_ns.is_some(),
            "the re-attach closed the window: {window:?}"
        );
        assert!(
            window.end_ns.unwrap() >= window.start_ns,
            "the window never ends before it starts: {window:?}"
        );
    }
    let closed_end = windows[0].end_ns;
    assert_eq!(
        engine.coverage_retired_slots(),
        endpoints as u64,
        "every retired endpoint counted once"
    );
    assert!(
        retire_skip_filed(&engine),
        "the coverage-retired row is filed"
    );
    assert!(
        engine.coverage_retire_parked().is_empty(),
        "promotion drained the park"
    );
    for module in &retired {
        assert_eq!(record_retire_windows(&engine, *module).len(), 1);
    }
    // An idle tick with the mapper still listed leaves the closed
    // window untouched: its end is the re-attach, not a later apply.
    refresh_inventory_with(&mut engine, &mut session);
    let windows = engine.coverage_retire_windows();
    assert_eq!(
        windows.len(),
        retired.len(),
        "no second window: {windows:?}"
    );
    assert_eq!(windows[0].end_ns, closed_end, "the end is the re-attach");
    mapper.close();
}

/// B1 twin (1b), red: the park and the admit share one tick (the common
/// sequential-client shape: A exits while B is already listed), with
/// no follow-up (seam, see twin (1)). The replay parks before B's
/// scans commit, the apply admits and re-attaches B, and only the
/// post-push settlement can promote. The completion tick runs the
/// replay plus the admit when nothing defers (2), else the admit
/// alone (1).
#[test]
fn cgroup_refresh_same_tick_exit_and_admit_discloses_until_reattach() {
    let (mut engine, mut session, dir, retired, first, endpoints) = cgroup_refresh_admit_first();
    let mapper = b1_softhsm_holder();
    let mapper_pid = mapper.pid();
    first.close();
    std::fs::write(dir.path().join("cgroup.procs"), format!("{mapper_pid}\n"))
        .expect("a cgroup.procs");
    engine.tick.skip_tick_arm_for_test = true;
    let counts = cgroup_refresh_until_cover_counted(&mut engine, &mut session);
    assert!(
        counts.last().is_some_and(|count| *count <= 2),
        "premise: the completion tick ran no follow-up apply: {counts:?}"
    );
    assert!(
        engine.view_table.views.iter().any(|view| view.pid() == mapper_pid),
        "premise: the refresh admitted the mapper"
    );
    let windows = engine.coverage_retire_windows();
    assert_eq!(windows.len(), retired.len(), "one window: {windows:?}");
    for window in &windows {
        assert_eq!(window.modules, retired);
        assert!(
            window.end_ns.is_some(),
            "closed at the re-attach: {window:?}"
        );
    }
    assert_eq!(engine.coverage_retired_slots(), endpoints as u64);
    assert!(retire_skip_filed(&engine));
    assert!(engine.coverage_retire_parked().is_empty());
    mapper.close();
}

/// B1 twin (2), red: the mapper admitted with no follow-up (seam,
/// see twin (1)) exits before the next tick. Only the post-push
/// settlement can promote, so removing it leaves the park parked and
/// the exit undisclosed. Passes with the closed window surviving the
/// exit; the exit tick parks the mapper's own exit, like twin (a).
#[test]
fn cgroup_refresh_short_lived_mapper_leaves_a_disclosed_window() {
    let (mut engine, mut session, dir, retired, endpoints) = cgroup_refresh_park();
    let mapper = b1_softhsm_holder();
    let mapper_pid = mapper.pid();
    std::fs::write(dir.path().join("cgroup.procs"), format!("{mapper_pid}\n"))
        .expect("a cgroup.procs");
    engine.tick.skip_tick_arm_for_test = true;
    let counts = cgroup_refresh_until_cover_counted(&mut engine, &mut session);
    assert_eq!(
        counts.last(),
        Some(&1),
        "premise: the completion tick ran only the admit apply, no follow-up: {counts:?}"
    );
    let windows = engine.coverage_retire_windows();
    assert_eq!(
        windows.len(),
        retired.len(),
        "premise: one window: {windows:?}"
    );
    assert!(
        windows[0].end_ns.is_some(),
        "premise: closed at the re-attach: {:?}",
        windows[0]
    );
    let (start_ns, end_ns) = (windows[0].start_ns, windows[0].end_ns);
    mapper.close();
    std::fs::write(dir.path().join("cgroup.procs"), String::new()).expect("a cgroup.procs");
    for slot in engine
        .publish.plan
        .slots
        .iter()
        .map(|slot| slot.index)
        .collect::<Vec<_>>()
    {
        session.scripted_stamps.entry(slot).or_insert(1);
    }
    refresh_inventory_with(&mut engine, &mut session);
    let windows = engine.coverage_retire_windows();
    assert_eq!(
        windows.len(),
        retired.len(),
        "the exit left the window undisclosed or duplicated: {windows:?}"
    );
    assert_eq!(windows[0].start_ns, start_ns, "the detach instant is kept");
    assert_eq!(windows[0].end_ns, end_ns, "the re-attach end is kept");
    assert_eq!(
        engine.coverage_retired_slots(),
        endpoints as u64,
        "every retired endpoint counted once"
    );
    assert!(retire_skip_filed(&engine));
    assert_eq!(
        engine.coverage_retire_parked(),
        retired,
        "the mapper's own exit parks like twin (a)"
    );
}

/// A plan listing is no mapper (audit H1b, the manifest-held getter
/// cell): the candidate still lists the retired module (a manifest keeps
/// its object planned) but no scan the candidate keeps maps it, so the
/// proven exit parks the retire. Twin of
/// `exit_proof_with_a_remaining_mapper_keeps_the_lossy_window`, whose
/// candidate keeps the live scan.
#[test]
fn exit_proof_with_a_plan_listing_but_no_scan_parks_the_retire() {
    let (_child, mut engine, modules) = engine_with_one_accepted_provider();
    let mut candidate = peer_candidate(&mut engine, &modules);
    candidate.delta.retire.push(engine.publish.plan.slots[0].clone());
    candidate.plan.deactivate(0);
    let retired: std::collections::BTreeSet<crate::plan::ModuleId> =
        engine.publish.plan.slots[0].module_ids.iter().copied().collect();
    let objects: std::collections::BTreeSet<_> = candidate
        .plan
        .modules
        .iter()
        .filter(|module| retired.contains(&module.id))
        .map(|module| module.object)
        .collect();
    assert!(
        !objects.is_empty(),
        "premise: the candidate still lists the module"
    );
    candidate
        .modules
        .retain(|module| !objects.contains(&module.object));
    let mut session = ScriptedSession::default();
    session
        .scripted_stamps
        .insert(engine.publish.plan.slots[0].index, 1);
    engine
        .apply_candidate_with_ended(
            &mut session,
            candidate,
            &mut true,
            false,
            &[],
            None,
            Some(&retired),
        )
        .unwrap();
    assert!(!engine.publish.plan.is_active(0), "premise: the slot retired");
    assert!(
        engine.coverage_retire_windows().is_empty(),
        "{:?}",
        engine.coverage_retire_windows()
    );
    assert!(!retire_skip_filed(&engine));
    assert_eq!(engine.coverage_retire_parked(), retired);
}

/// One accepted provider whose final `p11_return` close the test holds
/// open until the returned guard drops (no timeout: the close stays
/// pending for as long as the test keeps the guard), with the global
/// native retirement already handed off to the worker.
fn held_open_retirement() -> (Case, impl Drop) {
    struct ReleaseOnDrop(Arc<(Mutex<bool>, Condvar)>);
    impl Drop for ReleaseOnDrop {
        fn drop(&mut self) {
            *self.0.0.lock().unwrap() = true;
            self.0.1.notify_all();
        }
    }
    let mut case = Case::new();
    let hold = Arc::new((Mutex::new(false), Condvar::new()));
    let gate = Arc::clone(&hold);
    let (sender, entered) = mpsc::channel();
    case.session.global_retirement = Some(RefCell::new(RetirementFixture::new(
        &case.engine.publish.plan.slots,
        &case.engine.publish.pinned,
        Box::new(move |owned: OwnedLink, producer| {
            if producer == ProducerProgram::UProbe("p11_return") {
                sender.send(()).map_err(|error| error.to_string())?;
                let (lock, changed) = &*gate;
                let _released = changed
                    .wait_while(lock.lock().unwrap(), |released| !*released)
                    .map_err(|error| error.to_string())?;
            }
            drop(owned);
            Ok(())
        }),
    )));
    case.entered = entered;
    case.hold_pending();
    (case, ReleaseOnDrop(hold))
}

/// The kill-leg wait fails by name when the actual close is held open
/// past the settle deadline: the named message carries this tick's and
/// the accumulated waits, so a never-finishing close is never mistaken
/// for slow admission.
#[test]
#[should_panic(expected = "twin: the global native retirement did not settle within 120s (tick 3:")]
fn kill_leg_wait_names_a_close_held_open_past_the_settle_deadline() {
    use crate::discovery::engine::pressure_native_tests::{
        RetirementWaits, wait_for_global_retirement,
    };
    let (mut case, _release) = held_open_retirement();
    assert!(case.engine.retire.pending_global_retirement.is_some());
    let mut waits = RetirementWaits::default();
    wait_for_global_retirement(&mut case.engine, &mut case.session, &mut waits, 3, "twin");
}

/// Healthy twins of the kill-leg wait: nothing pending waits nothing and
/// records nothing; a close that finishes is waited out through the
/// production poll and recorded, and the barrier clears.
#[test]
fn kill_leg_wait_records_only_actual_pending_closes() {
    use crate::discovery::engine::pressure_native_tests::{
        RetirementWaits, wait_for_global_retirement,
    };
    let (mut case, release) = held_open_retirement();
    let mut idle = Engine::empty();
    let mut waits = RetirementWaits::default();
    let none = wait_for_global_retirement(&mut idle, &mut case.session, &mut waits, 0, "idle");
    assert_eq!(none, Duration::ZERO);
    assert_eq!(
        waits,
        RetirementWaits::default(),
        "no pending close, no wait"
    );
    drop(release);
    let waited =
        wait_for_global_retirement(&mut case.engine, &mut case.session, &mut waits, 1, "held");
    assert!(case.engine.retire.pending_global_retirement.is_none());
    assert!(waits.polls >= 1, "the pending close was polled: {waits:?}");
    assert_eq!(waits.total, waited, "the one wait is the whole record");
    let again = wait_for_global_retirement(
        &mut case.engine,
        &mut case.session,
        &mut waits,
        2,
        "settled",
    );
    assert_eq!(again, Duration::ZERO);
    assert_eq!(waits.total, waited, "a settled barrier adds no wait");
}

/// Freed-slot admission: a newcomer that arrives while a retired slot's
/// links detach on the cleanup worker waits behind that global
/// retirement (a pending batch owns the whole candidate boundary), however
/// many frames run, and admits on the first frame after the worker
/// settles. The wait is bounded by the worker's actual close, never by a
/// frame count: the deterministic half of the live freed-slot leg.
#[test]
fn async_global_newcomer_waits_for_the_detach_then_admits_on_the_settling_frame() {
    let mut case = Case::new();
    // A busy machine may use up a tick's scan time, which puts newcomers off.
    case.engine.scheduler.set_tick_quantum_ns_for_test(u64::MAX);
    let scope = case.bounded_scope();
    let peers = e06_spawn_sleeps(1);
    let newcomer = peers[0].pid();
    let candidate = case.candidate();
    let outcome = case
        .engine
        .apply_candidate(&mut case.session, candidate, &mut true, false, &[])
        .unwrap();
    assert_eq!(outcome.disposition, ApplyDisposition::Deferred);
    case.entered.recv_timeout(Duration::from_secs(2)).unwrap();
    e06_write_listing(scope.path(), &[case.child.pid(), newcomer]);
    let admitted = |engine: &Engine| engine.view_table.views.iter().any(|view| view.pid() == newcomer);
    let scans = case.engine.turnover.deep_scans;
    for frame in 0..40 {
        case.engine
            .drain_discovery_shallow_from(&mut case.session, false)
            .unwrap();
        case.engine
            .service_backlog_quantum(&mut case.session)
            .unwrap();
        assert!(
            case.engine.retire.pending_global_retirement.is_some(),
            "frame {frame}: the worker still holds the detach"
        );
        assert!(
            !admitted(&case.engine),
            "frame {frame}: no newcomer admits behind a pending retirement"
        );
    }
    assert_eq!(
        case.engine.turnover.deep_scans, scans,
        "a blocked frame scans nothing it would have to discard"
    );
    case.release();
    wait_for(|| {
        case.session
            .global_retirement
            .as_ref()
            .unwrap()
            .borrow()
            .released()
            == 2
    });
    assert!(
        case.engine.retire.pending_global_retirement.is_some(),
        "the worker finished but the engine has not polled yet: settlement happens at the next service call"
    );
    let outcome = case
        .engine
        .service_backlog_quantum(&mut case.session)
        .unwrap();
    assert!(outcome.progressed);
    assert!(case.engine.retire.pending_global_retirement.is_none());
    assert!(case.engine.take_immediate_exec_recovery_frame());
    case.engine
        .drain_discovery_shallow_from(&mut case.session, false)
        .unwrap();
    assert!(
        admitted(&case.engine),
        "the newcomer admits on the first frame after the worker settles"
    );
}

/// Deterministic-twin Refused arm (binding ruling 17:58): when the
/// worker fails the closes, the engine quarantines — the head stays
/// deferred, the exact partial row is filed, nothing admits, and the
/// ticket stays parked.
#[test]
fn async_global_newcomer_stays_deferred_when_the_detach_refuses() {
    let mut case = Case::with_close_failure(true);
    let scope = case.bounded_scope();
    let peers = e06_spawn_sleeps(1);
    let newcomer = peers[0].pid();
    let admitted = |engine: &Engine| engine.view_table.views.iter().any(|view| view.pid() == newcomer);
    let quarantined = |engine: &Engine| {
        engine.publish.counters.object_skips.iter().any(|skip| {
            skip.subject == "global native retirement"
                && skip.reason
                    == "original static ownership remains uncertain; replacement admission is blocked"
        })
    };
    let candidate = case.candidate();
    let outcome = case
        .engine
        .apply_candidate(&mut case.session, candidate, &mut true, false, &[])
        .unwrap();
    assert_eq!(outcome.disposition, ApplyDisposition::Deferred);
    assert!(case.engine.retire.pending_global_retirement.is_some());
    case.entered.recv_timeout(Duration::from_secs(2)).unwrap();
    e06_write_listing(scope.path(), &[case.child.pid(), newcomer]);
    case.release();
    wait_for(|| {
        case.session
            .global_retirement
            .as_ref()
            .unwrap()
            .borrow_mut()
            .poll(case.engine.retire.pending_global_retirement.as_ref().unwrap())
            == crate::attach::RetirementPoll::Refused
    });
    for frame in 0..10 {
        case.engine
            .drain_discovery_shallow_from(&mut case.session, false)
            .unwrap();
        case.engine
            .service_backlog_quantum(&mut case.session)
            .unwrap();
        assert!(
            !admitted(&case.engine),
            "frame {frame}: nothing admits behind a refused detach"
        );
        assert!(
            case.engine.retire.pending_global_retirement.is_some(),
            "frame {frame}: the refused ticket stays parked"
        );
        if quarantined(&case.engine) {
            break;
        }
    }
    assert!(
        quarantined(&case.engine),
        "the refused detach files its quarantine row"
    );
    for frame in 0..5 {
        case.engine
            .drain_discovery_shallow_from(&mut case.session, false)
            .unwrap();
        case.engine
            .service_backlog_quantum(&mut case.session)
            .unwrap();
        assert!(
            !admitted(&case.engine),
            "hold {frame}: the quarantine sticks"
        );
        assert!(
            case.engine.retire.pending_global_retirement.is_some(),
            "hold {frame}: the refused ticket stays parked"
        );
    }
}

/// Refresh-skip gate twin (B2a): a batch that arrives with
/// retirements already queued skips the inventory refresh — the
/// `pending_retirements` gate is independent, not redundant with the
/// ticket barrier. The collected-finish budget is exhausted, so the
/// batch's conservative replay is really skipped and the queued id
/// (synthetic: never resolved, never detached) persists to the gate;
/// no ticket exists anywhere. Releasing the budget lets the replay
/// drain it and the next batch refreshes again.
#[test]
fn async_global_pending_retirements_alone_skip_the_refresh() {
    let mut case = Case::new();
    let _scope = case.bounded_scope();
    case.engine
        .retire.pending_retirements
        .insert(ProcessViewId::for_test(u32::MAX));
    case.engine.graph.collected_finish_actions = Some(0);
    assert!(
        case.engine.retire.pending_global_retirement.is_none(),
        "premise: no ticket"
    );
    let passes = case.engine.newcomer.inventory_passes;
    let scans = case.engine.turnover.deep_scans;
    apply_ordinary_batch(&mut case.engine, &mut case.session, Vec::new()).unwrap();
    assert_eq!(
        case.engine.newcomer.inventory_passes, passes,
        "a queued retirement skips the refresh"
    );
    assert_eq!(
        case.engine.turnover.deep_scans, scans,
        "a skipped refresh scans nothing"
    );
    assert!(
        case.engine.retire.pending_global_retirement.is_none(),
        "no ticket parks"
    );
    assert!(
        !case.engine.retire.pending_retirements.is_empty(),
        "the skipped replay retains the queue"
    );
    // Releasing the budget lets the replay drain the queue, and the
    // next batch refreshes again.
    case.engine.graph.collected_finish_actions = None;
    apply_ordinary_batch(&mut case.engine, &mut case.session, Vec::new()).unwrap();
    assert!(
        case.engine.retire.pending_retirements.is_empty(),
        "the replay drains the trivial queue"
    );
    assert!(
        case.engine.retire.pending_global_retirement.is_none(),
        "still no ticket"
    );
    assert_eq!(
        case.engine.newcomer.inventory_passes,
        passes + 1,
        "a clean batch refreshes"
    );
}

/// Apply entry-guard twin (B2c): while a global retirement ticket is
/// pending, a direct newcomer apply defers at the candidate-boundary
/// guard — nothing commits, nothing admits. The guard is the final
/// owner of the pending-batch invariant, behind every caller.
#[test]
fn async_global_apply_defers_behind_a_pending_ticket() {
    let mut case = Case::new();
    let _scope = case.bounded_scope();
    // Establish the ticket exactly like the live leg: the first apply
    // retires a slot and its detach pends on the worker.
    let candidate = case.candidate();
    let outcome = case
        .engine
        .apply_candidate(&mut case.session, candidate, &mut true, false, &[])
        .unwrap();
    assert_eq!(outcome.disposition, ApplyDisposition::Deferred);
    assert!(
        case.engine.retire.pending_global_retirement.is_some(),
        "premise: the detach parks its ticket"
    );
    case.entered.recv_timeout(Duration::from_secs(2)).unwrap();
    // A fresh peer-newcomer candidate against the post-ticket engine:
    // the first apply deactivated its slot, so the peer plus the
    // re-planned slot allocate anew (no count pinned — the Deferred
    // verdict below is the assertion). Nothing here detaches, so only
    // the entry guard can defer it.
    let mut pins = case.engine.publish.pinned.clone();
    let skipped = pins.absorb(pin_test_modules(&case.engine.view_table.views[0], &case.modules[1..2]));
    let newcomer = case
        .engine
        .live_candidate(pins, case.modules.clone(), skipped)
        .unwrap();
    let views_before = case.engine.view_table.views.len();
    let outcome = case
        .engine
        .apply_candidate(&mut case.session, newcomer, &mut true, false, &[])
        .unwrap();
    assert_eq!(
        outcome.disposition,
        ApplyDisposition::Deferred,
        "a pending batch owns the whole candidate boundary"
    );
    assert_eq!(
        case.engine.view_table.views.len(),
        views_before,
        "nothing admits behind the ticket"
    );
    // Teardown settles the worker exactly like the twin, so nothing hangs.
    case.release();
    wait_for(|| {
        case.session
            .global_retirement
            .as_ref()
            .unwrap()
            .borrow()
            .released()
            == 2
    });
    let outcome = case
        .engine
        .service_backlog_quantum(&mut case.session)
        .unwrap();
    assert!(outcome.progressed);
    assert!(case.engine.retire.pending_global_retirement.is_none());
}

/// Learned-staging barrier twin (B2c callers): while a global
/// retirement ticket is pending, learned staging keeps its latch and
/// attaches nothing — the caller never reaches its apply.
#[test]
fn async_global_learned_staging_keeps_its_latch_behind_a_pending_ticket() {
    let mut case = Case::new();
    case.engine.learn.learned_unapplied = true;
    case.hold_pending();
    let attached = case.session.attached_slots.iter().sum::<usize>();
    case.engine.apply_learned_staging(&mut case.session);
    assert!(
        case.engine.learn.learned_unapplied,
        "the latch survives the ticket"
    );
    assert_eq!(
        case.session.attached_slots.iter().sum::<usize>(),
        attached,
        "nothing attaches behind the ticket"
    );
    assert!(case.engine.retire.pending_global_retirement.is_some());
    case.release();
    wait_for(|| {
        case.engine
            .service_backlog_quantum(&mut case.session)
            .unwrap();
        case.engine.retire.pending_global_retirement.is_none()
    });
}

/// Conservative-replay twin (B2c callers): while a global retirement
/// ticket is pending, the replay's apply defers at the entry guard and
/// retains its queue — nothing commits, nothing drains.
#[test]
fn async_global_conservative_replay_defers_behind_a_pending_ticket() {
    let mut case = Case::new();
    let view = case.engine.view_table.views[0].id();
    case.engine.retire.pending_retirements.insert(view);
    case.hold_pending();
    let mut additions = true;
    let outcome = case.engine.replay_pending_conservative(
        &mut case.session,
        &mut additions,
        &mut PendingViewRetirements::new(),
    );
    assert_eq!(
        outcome.disposition,
        ApplyDisposition::Deferred,
        "a pending batch owns the replay boundary too"
    );
    assert!(
        !additions,
        "a deferred replay closes the tick for additions"
    );
    assert!(
        case.engine.retire.pending_retirements.contains(&view),
        "the deferred replay retains its queue"
    );
    assert!(case.engine.retire.pending_global_retirement.is_some());
    case.release();
    wait_for(|| {
        case.engine
            .service_backlog_quantum(&mut case.session)
            .unwrap();
        case.engine.retire.pending_global_retirement.is_none()
    });
}
