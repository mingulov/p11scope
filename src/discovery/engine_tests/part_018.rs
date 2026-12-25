
impl SettledChild {
    pub(super) fn spawn() -> Self {
        use std::io::Read as _;

        let mut child = std::process::Command::new("sh")
            .args(["-c", "printf 'ok\\n'; read _"])
            .stdin(std::process::Stdio::piped())
            .stdout(std::process::Stdio::piped())
            .stderr(std::process::Stdio::null())
            .die_with_parent()
            .spawn()
            .expect("spawn settled child");
        let stdin = child.stdin.take();
        let mut stdout = child.stdout.take().expect("settled child stdout");
        let mut buf = [0u8; 3];
        stdout
            .read_exact(&mut buf)
            .expect("settled child signaled post-startup readiness");
        assert_eq!(&buf, b"ok\n", "unexpected settled child readiness banner");
        Self {
            child,
            _stdin: stdin,
            live: true,
        }
    }

    pub(super) fn pid(&self) -> u32 {
        self.child.id()
    }

    pub(super) fn id(&self) -> u32 {
        self.pid()
    }

    pub(super) fn maps(&self) -> Vec<MapEntry> {
        parse_maps(
            &std::fs::read(format!("/proc/{}/maps", self.pid())).expect("read settled child maps"),
        )
        .expect("parse settled child maps")
    }

    pub(super) fn exe_path(&self) -> PathBuf {
        std::fs::read_link(format!("/proc/{}/exe", self.pid()))
            .expect("read settled child exe link")
    }

    pub(super) fn kill(&mut self) -> std::io::Result<()> {
        self._stdin = None;
        self.child.kill()
    }

    pub(super) fn wait(&mut self) -> std::io::Result<std::process::ExitStatus> {
        let status = self.child.wait()?;
        self.live = false;
        Ok(status)
    }
}

impl Drop for SettledChild {
    fn drop(&mut self) {
        self._stdin = None;
        if self.live {
            let _ = self.child.kill();
            let _ = self.child.wait();
            self.live = false;
        }
    }
}

/// fix5 twin (CI run 43274912275 mt-system v6.18.58, 346d2c875): a live
/// view whose loader arm is denied by a SIBLING's silent proven-exit abort
/// must retry, not record unbound. The loader candidate spans every
/// module, so a stale dead sibling aborts the shared apply at steady
/// state (empty delta); the victim's arm binds nothing, yet the `Changed`
/// outcome used to file a sticky `(view, Unbound)` — `unavailable=1` that
/// no later bind cleared. The deferred arm records nothing, queues its
/// rescan+re-arm, and leaves the aggregate exactly zero.
#[test]
fn sibling_silent_abort_defers_loader_arm_without_recording() {
    let (mut sibling, mut engine, _modules) = engine_with_one_accepted_provider();
    let sibling_id = ProcessViewId::for_test(3);
    let mut victim = SettledChild::spawn();
    let victim_pid = victim.id();
    let victim_id = ProcessViewId::for_test(4);
    engine
        .view_table.views
        .push(ProcessView::open(victim_id, victim_pid).unwrap());
    engine.view_table.ids.set_next(5);
    engine.inputs.scope = Scope::Pid(victim_pid);
    // Zombie, not reaped: the pid stays held (no reuse race) while the
    // generation reads stale, the pin proves the exit, and the pid reads
    // dead — the exact silent-abort conjuncts. The kill is async: wait
    // for the zombie state before asserting staleness.
    sibling.inner_mut().kill().unwrap();
    let sibling_pid = sibling.pid();
    let deadline = std::time::Instant::now() + std::time::Duration::from_secs(5);
    while !process::main_thread_finished(sibling_pid) && std::time::Instant::now() < deadline {
        std::thread::sleep(std::time::Duration::from_millis(5));
    }
    assert!(
        process::main_thread_finished(sibling_pid),
        "the killed sibling is unreaped"
    );
    assert!(
        !engine.view_table.views[0].still_the_same(),
        "the zombied sibling reads stale"
    );
    assert_eq!(engine.view_table.views[0].original_exited(), Ok(true));
    assert!(process::look(sibling_pid).gone());
    assert!(
        engine.view_table.views[1].still_the_same(),
        "the victim stays a live generation"
    );

    let mut session = ScriptedSession::default();
    let mut pending = PendingViewRetirements::new();
    let mut additions_allowed = true;
    let armed = engine.arm_loader_or_partial(1, &mut session, &mut additions_allowed, &mut pending);
    victim.kill().unwrap();
    victim.wait().unwrap();
    sibling.inner_mut().wait().unwrap();
    armed.expect("a sibling-denied arm of a live view defers, it does not fail");

    assert!(
        !additions_allowed,
        "the silent abort closed the tick: the denial fired"
    );
    assert!(
        engine
            .publish.counters
            .noise
            .lines()
            .iter()
            .any(|line| line.contains("candidate generation exited before mutation")),
        "the abort stayed on the silent path: {:?}",
        engine.publish.counters.noise.lines()
    );
    assert!(
        engine.publish.counters.object_skips.is_empty(),
        "a silent denial marks nothing: {:?}",
        engine.publish.counters.object_skips
    );
    assert!(
        engine.getter.loader_contexts.is_empty(),
        "a denied arm records no loader context: {:?}",
        engine.getter.loader_contexts
    );
    assert!(
        engine.loader_registry.ids_for_view(victim_id).is_empty(),
        "nothing bound and nothing stuck prepared: the re-arm starts clean"
    );
    assert!(
        engine.refresh_queue.contains_key(&victim_pid),
        "the deferred arm queues its rescan+re-arm: {:?}",
        engine.refresh_queue
    );
    assert_eq!(
        engine.loader_discovery(),
        render::LoaderDiscovery::default(),
        "the aggregate stays exactly zero"
    );
    assert_eq!(
        pending.get(&sibling_id),
        Some(&RetirementCause::ExpectedRemoval),
        "the proven exit retires as an expected end, so the re-arm binds clean: {pending:?}"
    );
}

/// fix5 hardening twin: a later successful bind replaces a stale
/// `(view, Unbound)` entry instead of leaving it sticky. The aggregate
/// counts contexts, not attempts: once the view owns a live loader
/// context it must not also count as unavailable. The entry the denied
/// arm recorded (loud paths still record) clears on the retry's bind.
#[test]
fn bound_loader_arm_replaces_a_stale_unbound_entry() {
    use scopekit_elf::SymbolFact;

    let view = ProcessViewId::for_test(6);
    let mut engine = Engine::empty();
    engine.record_loader_arm(view, false);
    assert_eq!(
        engine.loader_discovery().strategies.unavailable,
        1,
        "precondition: the denied arm recorded unbound"
    );
    let spec = LoaderContextSpec {
        view,
        loader: PinnedObjectId(9),
        mapping: Some(MapEntry {
            start: 0x4000,
            end: 0x5000,
            file_offset: 0x2000,
            permissions: *b"r-xp",
            device: scopekit_procfs::maps::Device { major: 8, minor: 1 },
            inode: 7,
            raw_path: Some(b"/lib/ld.so".to_vec()),
        }),
        hook: SymbolFact {
            virtual_address: 0x2100,
            file_offset: 0x2100,
        },
        state_address: None,
    };
    let first = engine.loader_registry.preflight(spec.clone()).unwrap();
    let first = engine.loader_registry.prepare(first).unwrap();
    engine.loader_registry.mark_attached(first).unwrap();
    engine.record_loader_arm(view, false);

    let aggregate = engine.loader_discovery();
    assert_eq!(
        aggregate.strategies.unavailable, 0,
        "the bind replaces the stale unbound entry"
    );
    assert_eq!(aggregate.strategies.debug_state_every_hit, 1);
    assert_eq!(aggregate.dlopen_timing.unproven, 1);
    assert_eq!(aggregate.dlopen_timing.none, 0);
    assert_eq!(
        engine.publish.counters.object_skips.len(),
        1,
        "the unkeyed disclosure still stands: only the aggregate moves to current truth"
    );
}

/// fix5 guard twin (no hiding real gaps): the same sibling-denied shape,
/// but the stale sibling is a LIVE reused pid, so the abort stays loud —
/// and the victim's arm still records its unbound gap under the disclosed
/// cause. Only the silent abort defers; every loud denial records.
#[test]
fn sibling_loud_abort_still_records_the_loader_gap() {
    let (mut sibling, mut engine, _modules) = engine_with_one_accepted_provider();
    let sibling_id = ProcessViewId::for_test(3);
    let sibling_pid = sibling.pid();
    engine.view_table.views[0] =
        crate::process::reused_process_view_for_test(sibling_id, sibling_pid).unwrap();
    let mut victim = SettledChild::spawn();
    let victim_pid = victim.id();
    let victim_id = ProcessViewId::for_test(4);
    engine
        .view_table.views
        .push(ProcessView::open(victim_id, victim_pid).unwrap());
    engine.view_table.ids.set_next(5);
    engine.inputs.scope = Scope::Pid(victim_pid);
    assert!(
        sibling.inner_mut().try_wait().unwrap().is_none(),
        "the reused sibling pid stays live, so the abort stays loud"
    );
    assert!(
        !engine.view_table.views[0].still_the_same(),
        "the reused sibling reads stale"
    );
    assert!(
        engine.view_table.views[1].still_the_same(),
        "the victim stays a live generation"
    );

    let mut session = ScriptedSession::default();
    let mut pending = PendingViewRetirements::new();
    let mut additions_allowed = true;
    let armed = engine.arm_loader_or_partial(1, &mut session, &mut additions_allowed, &mut pending);
    victim.kill().unwrap();
    victim.wait().unwrap();
    sibling.close();
    armed.expect("a loud-denied arm still returns");

    assert!(
        !additions_allowed,
        "the loud abort closed the tick: the denial fired"
    );
    assert!(
        engine.publish.counters.object_skips.iter().any(|skip| {
            skip.reason
                == "candidate generation changed before mutation; canonical identity, plan, and links were unchanged"
        }),
        "the dropped candidate keeps its named mark: {:?}",
        engine.publish.counters.object_skips
    );
    assert!(
        engine
            .publish.counters
            .noise
            .lines()
            .iter()
            .all(|line| !line.contains("candidate generation exited before mutation")),
        "no silence note on the loud path: {:?}",
        engine.publish.counters.noise.lines()
    );
    let aggregate = engine.loader_discovery();
    assert_eq!(
        aggregate.strategies.unavailable, 1,
        "a loud denial still records its gap"
    );
    assert_eq!(aggregate.dlopen_timing.none, 1);
    assert_eq!(aggregate.strategies.debug_state_every_hit, 0);
    assert_eq!(
        pending.get(&sibling_id),
        Some(&RetirementCause::ExpectedRemoval),
        "the proven exit retires as an expected end: {pending:?}"
    );
    assert!(
        engine.loader_registry.ids_for_view(victim_id).is_empty(),
        "the loud denial binds nothing either: the gap is the record"
    );
}

/// fix7 twin (codex fix5 F1, new-slot cleanup branch): a loader arm
/// whose own apply closes the tick through a failed new-slot cleanup
/// detach must record its gap, not defer silently. The first batch
/// fails the peer attach with a working cleanup (tick stays open,
/// the peer module publishes with its slot deactivated); the arm's
/// retry fails the attach AND its cleanup, closing the tick loudly.
/// Accepted + closed + loud cleanup takes the record path.
#[test]
fn new_slot_cleanup_detach_failure_still_records_loader_gap() {
    let (sibling, mut engine, modules) = engine_with_one_accepted_provider();
    let view_id = engine.view_table.views[0].id();
    let batch = peer_candidate(&mut engine, &modules);
    let mut session = ScriptedSession::default();
    session.fail_target_slots([1]);
    let mut additions = true;
    let outcome = engine
        .apply_candidate(&mut session, batch, &mut additions, false, &[])
        .unwrap();
    assert!(outcome.accepted(), "the failed attach still accepts");
    assert!(
        additions,
        "a cleaned-up attach failure leaves the tick open"
    );
    assert!(!outcome.detach_failed);
    assert!(
        !engine.publish.plan.is_active(1),
        "the failed peer slot deactivates for rediscovery"
    );
    assert_eq!(
        engine.publish.modules.len(),
        2,
        "the failed module still publishes, so the arm rediscovers it"
    );

    let mut session = ScriptedSession::default();
    session.fail_target_slots([2]);
    session.fail_slot_detaches([false, true]);
    let mut additions_allowed = true;
    let armed = engine.arm_loader_or_partial(
        0,
        &mut session,
        &mut additions_allowed,
        &mut PendingViewRetirements::new(),
    );
    sibling.close();

    armed.expect("a loud-denied arm still returns");

    assert!(
        !additions_allowed,
        "the failed cleanup closed the tick: the denial fired"
    );
    assert_eq!(
        session.attached_slots,
        [1],
        "the arm attempted the rediscovered slot"
    );
    assert_eq!(
        session.detached_slots,
        [0, 1],
        "the initial detach ran, then the failed cleanup"
    );
    assert_eq!(
        session.failed_cleanup_slot_indices,
        [vec![2]],
        "the failed cleanup targeted the rediscovered slot"
    );
    assert!(
        engine.publish.counters.object_skips.iter().any(|skip| {
            skip.reason == "a partial new-slot detach failed once and was not retried"
        }),
        "the failed cleanup keeps its named mark: {:?}",
        engine.publish.counters.object_skips
    );
    let aggregate = engine.loader_discovery();
    assert_eq!(
        aggregate.strategies.unavailable, 1,
        "a cleanup detach failure owes its loader-gap record"
    );
    assert_eq!(aggregate.dlopen_timing.none, 1);
    assert!(
        !engine.getter.loader_contexts.is_empty(),
        "the record path files the unbound context"
    );
    assert!(
        engine.loader_registry.ids_for_view(view_id).is_empty(),
        "the loud denial binds nothing: the gap is the record"
    );
}

/// fix7 twin (codex fix5 F1, replacement cleanup branch): a loader
/// arm whose own apply closes the tick through a failed replacement
/// cleanup detach must record its gap, not defer silently. Slot 0
/// carries an exact descriptor (as in the U-07 replacement tests), so
/// the arm's rebuilt candidate downgrades and replaces it; the
/// replacement's cleanup detach fails loudly.
#[test]
fn replacement_detach_failure_still_records_loader_gap() {
    let (sibling, mut engine, _modules) = engine_with_one_accepted_provider();
    let descriptor = crate::kinds::function_id("C_Initialize").unwrap() + 1;
    let accepted = &mut engine.publish.plan.slots[0];
    accepted.descriptor_index = descriptor;
    accepted.semantics = crate::kinds::DESCRIPTORS[descriptor as usize];
    accepted.semantic_authorized = true;
    accepted.semantic_ambiguous = false;
    engine.publish.plan.validate_slot_index().unwrap();
    let mut victim = SettledChild::spawn();
    let victim_pid = victim.id();
    let victim_id = ProcessViewId::for_test(4);
    engine
        .view_table.views
        .push(ProcessView::open(victim_id, victim_pid).unwrap());
    engine.view_table.ids.set_next(5);
    engine.inputs.scope = Scope::Pid(victim_pid);
    assert!(
        engine.view_table.views[1].still_the_same(),
        "the victim stays a live generation"
    );

    let mut session = ScriptedSession::default();
    session.fail_replacement_detaches([true]);
    let mut additions_allowed = true;
    let armed = engine.arm_loader_or_partial(
        1,
        &mut session,
        &mut additions_allowed,
        &mut PendingViewRetirements::new(),
    );
    victim.kill().unwrap();
    victim.wait().unwrap();
    sibling.close();

    armed.expect("a loud-denied arm still returns");

    assert!(
        !additions_allowed,
        "the failed replacement cleanup closed the tick"
    );
    assert_eq!(
        session.replaced_slot_indices,
        [vec![0]],
        "the arm's candidate replaced the downgraded slot"
    );
    assert!(
        engine.publish.counters.object_skips.iter().any(|skip| {
            skip.reason == "a partial replacement detach failed once and additions were blocked"
        }),
        "the failed replacement keeps its named mark: {:?}",
        engine.publish.counters.object_skips
    );
    let aggregate = engine.loader_discovery();
    assert_eq!(
        aggregate.strategies.unavailable, 1,
        "a replacement detach failure owes its loader-gap record"
    );
    assert_eq!(aggregate.dlopen_timing.none, 1);
    assert!(
        !engine.getter.loader_contexts.is_empty(),
        "the record path files the unbound context"
    );
    assert!(
        engine.loader_registry.ids_for_view(victim_id).is_empty(),
        "the loud denial binds nothing: the gap is the record"
    );
}

/// fix7 twin (codex fix5 F1, replacement error branch): a loader arm
/// whose replacement fails outright after a detach failure must
/// record its gap, not defer silently. Same downgrade setup as the
/// replacement-cleanup twin, but the session reports the whole
/// replacement failed with fresh detach bookkeeping behind it.
#[test]
fn failed_replacement_with_detach_failure_still_records_loader_gap() {
    let (sibling, mut engine, _modules) = engine_with_one_accepted_provider();
    let descriptor = crate::kinds::function_id("C_Initialize").unwrap() + 1;
    let accepted = &mut engine.publish.plan.slots[0];
    accepted.descriptor_index = descriptor;
    accepted.semantics = crate::kinds::DESCRIPTORS[descriptor as usize];
    accepted.semantic_authorized = true;
    accepted.semantic_ambiguous = false;
    engine.publish.plan.validate_slot_index().unwrap();
    let mut victim = SettledChild::spawn();
    let victim_pid = victim.id();
    let victim_id = ProcessViewId::for_test(4);
    engine
        .view_table.views
        .push(ProcessView::open(victim_id, victim_pid).unwrap());
    engine.view_table.ids.set_next(5);
    engine.inputs.scope = Scope::Pid(victim_pid);
    assert!(
        engine.view_table.views[1].still_the_same(),
        "the victim stays a live generation"
    );

    let mut session = ScriptedSession::default();
    session.fail_replacements([true]);
    let mut additions_allowed = true;
    let armed = engine.arm_loader_or_partial(
        1,
        &mut session,
        &mut additions_allowed,
        &mut PendingViewRetirements::new(),
    );
    victim.kill().unwrap();
    victim.wait().unwrap();
    sibling.close();

    armed.expect("a loud-denied arm still returns");

    assert!(!additions_allowed, "the failed replacement closed the tick");
    assert_eq!(
        session.replaced_slot_indices,
        [vec![0]],
        "the arm's candidate attempted the downgraded slot"
    );
    assert!(
        engine.publish.counters.object_skips.iter().any(|skip| {
            skip.reason == "one or more downgraded exact targets could not be replaced"
        }),
        "the failed replacement keeps its named mark: {:?}",
        engine.publish.counters.object_skips
    );
    let aggregate = engine.loader_discovery();
    assert_eq!(
        aggregate.strategies.unavailable, 1,
        "a failed replacement owes its loader-gap record"
    );
    assert_eq!(aggregate.dlopen_timing.none, 1);
    assert!(
        !engine.getter.loader_contexts.is_empty(),
        "the record path files the unbound context"
    );
    assert!(
        engine.loader_registry.ids_for_view(victim_id).is_empty(),
        "the loud denial binds nothing: the gap is the record"
    );
}

/// fix7 twin (spark fix5 F1, intended second disjunct): an arm that
/// accepts into an already-closed tick still defers without
/// recording. A sibling batch fails its one-shot detach before any
/// mutation (loud mark, no session failure recorded, tick closed);
/// the victim's arm then accepts into the closed tick. Only the
/// sibling's loud mark stands; the arm queues its re-arm and files
/// nothing. Removing the accepted+closed disjunct must fail this
/// twin (spark M4).
#[test]
fn sibling_closed_tick_still_defers_loader_arm_without_recording() {
    let (sibling, mut engine, modules) = engine_with_one_accepted_provider();
    let mut victim = SettledChild::spawn();
    let victim_pid = victim.id();
    let victim_id = ProcessViewId::for_test(4);
    engine
        .view_table.views
        .push(ProcessView::open(victim_id, victim_pid).unwrap());
    engine.view_table.ids.set_next(5);
    engine.inputs.scope = Scope::Pid(victim_pid);
    assert!(
        engine.view_table.views[1].still_the_same(),
        "the victim stays a live generation"
    );

    let mut session = ScriptedSession::default();
    let mut additions_allowed = true;
    let batch = peer_candidate(&mut engine, &modules);
    session.fail_slot_detaches_before_mutation([true]);
    let batch_outcome = engine
        .apply_candidate(&mut session, batch, &mut additions_allowed, false, &[])
        .unwrap();
    assert!(
        batch_outcome.accepted(),
        "the sibling batch accepts despite its failed detach"
    );
    assert!(
        batch_outcome.detach_failed,
        "the one-shot detach failure is flagged on its own outcome"
    );
    assert!(
        !additions_allowed,
        "the sibling batch closed the tick: the cascade is armed"
    );

    let armed = engine.arm_loader_or_partial(
        1,
        &mut session,
        &mut additions_allowed,
        &mut PendingViewRetirements::new(),
    );
    victim.kill().unwrap();
    victim.wait().unwrap();
    sibling.close();

    armed.expect("an accepted-into-closed arm defers, it does not fail");

    assert_eq!(
        engine.publish.counters.object_skips.len(),
        1,
        "only the sibling's loud mark stands: {:?}",
        engine.publish.counters.object_skips
    );
    assert_eq!(
        engine.publish.counters.object_skips[0].reason,
        "a one-shot detach failed; additions and replacements were blocked for this cycle"
    );
    assert!(
        engine.getter.loader_contexts.is_empty(),
        "an accepted-into-closed arm records no loader context: {:?}",
        engine.getter.loader_contexts
    );
    assert!(
        engine.loader_registry.ids_for_view(victim_id).is_empty(),
        "nothing bound and nothing stuck prepared: the re-arm starts clean"
    );
    assert!(
        engine.refresh_queue.contains_key(&victim_pid),
        "the deferred arm queues its rescan+re-arm: {:?}",
        engine.refresh_queue
    );
    assert_eq!(
        engine.loader_discovery(),
        render::LoaderDiscovery::default(),
        "the aggregate stays exactly zero"
    );
}

#[test]
fn loader_budget_refusals_keep_named_causes_and_fail_closed_cleanup() {
    const TEST: &str = "discovery::engine::tests::loader_budget_refusals_keep_named_causes_and_fail_closed_cleanup";
    if !crate::test_support::isolation::enter(TEST, "loader-budget-refusals") {
        return;
    }
    let (fixture, view, _module, _pins) = loaded_seed_provider();
    let pid = fixture.child.id();
    // Pin /proc/<pid>/mountinfo on this thread to a snapshot of the target's
    // live table so background host mount events cannot shift the 1-byte cuts
    // (nor fire POLLPRI re-reads inside MountTableCache) between calibration and
    // each arm(...) call.
    let mountinfo_snapshot = std::fs::read(format!("/proc/{pid}/mountinfo")).unwrap();
    assert!(!mountinfo_snapshot.is_empty());
    let mut pinned_mountinfo = tempfile::NamedTempFile::new().unwrap();
    std::io::Write::write_all(&mut pinned_mountinfo, &mountinfo_snapshot).unwrap();
    let _mountinfo_guard = crate::process::pin_mountinfo_for_test(pinned_mountinfo.path());
    let per_object_bytes = ScanLimits::default().per_object_bytes;
    let mut sizing_budget = CaptureWorkBudget::new(ScanLimits {
        per_object_bytes,
        total_bytes: u64::MAX,
    });
    let locator = Engine::loader_locator(&view, &mut sizing_budget)
        .unwrap()
        .unwrap();
    let loader_subject = locator.authority.loader_path.display().to_string();
    let locator_bytes = sizing_budget.attempted_io_bytes();
    let loader_target_path = PathBuf::from(format!(
        "/proc/{pid}/root{}",
        locator.authority.loader_path.display()
    ));
    let mut mount_budget = CaptureWorkBudget::new(ScanLimits {
        per_object_bytes,
        total_bytes: u64::MAX,
    });
    open_view_object(&view, &loader_target_path, &mut mount_budget).unwrap();
    let hash_start = locator_bytes
        .checked_add(mount_budget.attempted_io_bytes())
        .unwrap();
    let loader_module = mapped_object(
        &view,
        &locator.authority.loader_maps[0],
        &locator.authority.loader_path,
    );
    let (loader_pins, calibration_skips) = pin_scanned_view_objects(
        &view,
        std::slice::from_ref(&loader_module),
        &mut sizing_budget,
    )
    .unwrap();
    assert!(calibration_skips.is_empty(), "{calibration_skips:?}");
    let loader_id = loader_pins
        .id_for_scanned(&loader_module, loader_module.key, &loader_module.path)
        .expect("calibration must pin the exact mapped loader");
    let loader_snapshot = read_elf_snapshot(
        &loader_pins
            .file_for(loader_id)
            .expect("the calibration pin retains its loader file"),
        &mut sizing_budget,
    )
    .unwrap();
    let hook = loader_snapshot
        .defined_symbol("_dl_debug_state")
        .unwrap()
        .filter(|hook| loader_snapshot.is_executable_offset(hook.file_offset))
        .expect("the calibration loader must expose its executable hook");
    assert!(unique_mapping_for_offset(&locator.authority.loader_maps, hook.file_offset).is_ok());
    let candidate_bytes = sizing_budget.attempted_io_bytes();
    let revalidated = Engine::loader_locator(&view, &mut sizing_budget)
        .unwrap()
        .unwrap();
    assert_eq!(revalidated.authority, locator.authority);
    assert!(revalidated.maps.contains(&locator.authority.loader_maps[0]));
    let revalidation_bytes = sizing_budget.attempted_io_bytes();
    assert!(
        locator_bytes < candidate_bytes && candidate_bytes < revalidation_bytes,
        "L={locator_bytes} C={candidate_bytes} R={revalidation_bytes}"
    );
    assert!(
        locator_bytes < hash_start && hash_start < candidate_bytes,
        "the calibration must place the hash between L={locator_bytes} and C={candidate_bytes}; H={hash_start}"
    );

    let arm = |total_bytes| {
        let view = ProcessView::open(ProcessViewId::for_test(0), pid).unwrap();
        let mut engine = Engine::empty();
        engine.inputs.scope = Scope::Pid(pid);
        engine.view_table.views.push(view);
        engine.budget = CaptureWorkBudget::new(ScanLimits {
            per_object_bytes,
            total_bytes,
        });
        let mut session = ScriptedSession::default();
        let mut pending = PendingViewRetirements::new();
        let result = engine.arm_loader_or_partial(0, &mut session, &mut true, &mut pending);
        (engine, pending, session, result)
    };
    let assert_named_io_cause = |engine: &Engine| {
        assert!(
            engine
                .publish.counters
                .object_skips
                .iter()
                .any(|skip| skip.reason.contains(IO_CEILING_REASON)),
            "{:?}",
            engine.publish.counters.object_skips
        );
        assert!(engine.publish.counters.object_skips.iter().all(|skip| {
            !skip.reason.contains("process generation changed")
                && !skip.reason.contains("named process generation changed")
        }));
    };

    let pin_cut = locator_bytes.checked_add(1).unwrap();
    let (pin_engine, pin_pending, pin_session, pin_result) = arm(pin_cut);
    assert!(!pin_result.unwrap());
    assert_eq!(pin_session.dynamic_loader_attach_calls, 0);
    assert_eq!(pin_engine.budget.attempted_io_bytes(), pin_cut);
    assert_eq!(pin_pending.get(&ProcessViewId::for_test(0)), None);
    assert!(
        pin_engine
            .loader_registry
            .ids_for_view(ProcessViewId::for_test(0))
            .is_empty()
    );
    // Healable budget pressure defers the pin (named cause, pending
    // retry on a fresh budget) instead of refusing it: a refusal would
    // reject the loader key, nuking every member's loader arming under
    // churn (a global pause/learn blackout for transient pressure).
    let exact_pin_reason = format!("cannot read pid {pid}'s mount table: {IO_CEILING_REASON}");
    let deferred_pin_reason = format!("{loader_subject}: {exact_pin_reason}");
    assert!(
        pin_engine.publish.counters.object_skips.iter().any(|skip| {
            skip.subject == PIN_WAIT_SUBJECT
                && skip.reason.starts_with(&deferred_pin_reason)
                && skip.reason.contains("waits for the next tick")
        }),
        "missing deferred pin skip ({loader_subject:?}, {deferred_pin_reason:?}) in {:?} (L={locator_bytes}, pin_cut={pin_cut})",
        pin_engine.publish.counters.object_skips
    );
    assert_named_io_cause(&pin_engine);

    let snapshot_cut = candidate_bytes.checked_sub(1).unwrap();
    let (snapshot_engine, snapshot_pending, snapshot_session, snapshot_result) = arm(snapshot_cut);
    assert!(!snapshot_result.unwrap());
    assert_eq!(snapshot_session.dynamic_loader_attach_calls, 0);
    assert_eq!(snapshot_engine.budget.attempted_io_bytes(), snapshot_cut);
    assert_eq!(snapshot_pending.get(&ProcessViewId::for_test(0)), None);
    assert!(
        snapshot_engine
            .loader_registry
            .ids_for_view(ProcessViewId::for_test(0))
            .is_empty()
    );
    assert_named_io_cause(&snapshot_engine);

    let hash_cut = hash_start.checked_add(1).unwrap();
    let (hash_engine, hash_pending, hash_session, hash_result) = arm(hash_cut);
    assert!(!hash_result.unwrap());
    assert_eq!(hash_session.dynamic_loader_attach_calls, 0);
    assert_eq!(hash_engine.budget.attempted_io_bytes(), hash_cut);
    assert_eq!(hash_pending.get(&ProcessViewId::for_test(0)), None);
    assert!(
        hash_engine
            .loader_registry
            .ids_for_view(ProcessViewId::for_test(0))
            .is_empty()
    );
    assert_named_io_cause(&hash_engine);

    let (pre_engine, pre_pending, pre_session, pre_result) = arm(candidate_bytes);
    assert!(!pre_result.unwrap());
    assert_eq!(pre_session.dynamic_loader_attach_calls, 0);
    assert_eq!(pre_engine.budget.attempted_io_bytes(), candidate_bytes);
    assert_named_io_cause(&pre_engine);
    assert_eq!(
        pre_pending.get(&ProcessViewId::for_test(0)),
        Some(&RetirementCause::ExecRefresh)
    );
    assert!(
        pre_engine
            .loader_registry
            .ids_for_view(ProcessViewId::for_test(0))
            .is_empty()
    );

    // One byte beyond the calibrated precheck admits one byte of the repeated
    // postcheck snapshot, then refuses it whole after the loader link was added.
    let postcheck_cut = revalidation_bytes.checked_add(1).unwrap();
    let (mut post_engine, mut post_pending, mut post_session, post_result) = arm(postcheck_cut);
    assert!(!post_result.unwrap());
    assert_eq!(post_session.dynamic_loader_attach_calls, 1);
    assert_eq!(post_engine.budget.attempted_io_bytes(), postcheck_cut);
    assert_named_io_cause(&post_engine);
    assert_eq!(
        post_pending.get(&ProcessViewId::for_test(0)),
        Some(&RetirementCause::ExecRefresh)
    );
    let contexts = post_engine.loader_registry.ids_for_view(ProcessViewId::for_test(0));
    assert_eq!(
        contexts.len(),
        1,
        "L={locator_bytes} C={candidate_bytes} R={revalidation_bytes} attempted={} skips={:?}",
        post_engine.budget.attempted_io_bytes(),
        post_engine.publish.counters.object_skips
    );
    let context = contexts[0];
    assert!(
        post_engine
            .loader_registry
            .context(context)
            .unwrap()
            .was_attached
    );
    assert!(post_engine.view_table.views[0].still_the_same());
    assert_eq!(
        post_engine.active_loader_hook_count(&post_session),
        0,
        "a live view with a failed arm postcheck is not ready"
    );
    let mut additions_allowed = true;
    let mut collect = Engine::collect_discovery_records;
    let mut closure = PauseClosure::new(true);
    let mut no_terminal_selection_handoffs = TerminalSelectionHandoffs::new();
    let (_, complete) = post_engine
        .retire_loader_contexts(
            ProcessViewId::for_test(0),
            &mut no_terminal_selection_handoffs,
            &mut post_session,
            &mut additions_allowed,
            &mut post_pending,
            &mut collect,
            &mut closure,
        )
        .unwrap();
    assert!(complete);
    assert_eq!(post_session.detached, [context]);
    assert!(post_session.dynamic_loader_links.is_empty());
    assert!(post_engine.loader_registry.context(context).is_none());
}

/// One stopped dynamic `/bin/sh` child for the shared-loader arming cells.
struct StoppedShell(std::process::Child);

impl StoppedShell {
    fn spawn() -> Self {
        // `StoppedShell` spelled out (not `Self`) so the custody gate
        // sees the guard marker textually.
        let mut child = StoppedShell(
            std::process::Command::new("/bin/sh")
                .args(["-c", "printf R; kill -STOP $$"])
                .stdout(std::process::Stdio::piped())
                .spawn()
                .unwrap(),
        );
        let mut ready = [0_u8; 1];
        std::io::Read::read_exact(child.0.stdout.as_mut().unwrap(), &mut ready).unwrap();
        assert_eq!(ready, *b"R");
        let pid = child.0.id() as libc::pid_t;
        let mut status = 0;
        // SAFETY: this process is the parent of the exact unreaped child.
        assert_eq!(
            unsafe { libc::waitpid(pid, &mut status, libc::WUNTRACED) },
            pid
        );
        assert!(libc::WIFSTOPPED(status));
        child
    }
}
