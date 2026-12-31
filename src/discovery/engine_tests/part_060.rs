
/// #1 (A1 sibling). A replacement skipped by the `else` branch — the
/// generation was already lost during the new-target attach, so the
/// replacement's precheck never even runs — must not strand the surviving
/// owner either. Newcomer B exits inside the new-target attach itself
/// (after its precheck, before its postcheck); the retained owner A's
/// downgraded slots are deactivated with their old links detached. A is
/// retained, admitted, neither stale nor newcomer, so without a queued
/// refresh no later tick ever rescans it. A must be requested again, and a
/// later tick must rebuild and re-attach it — active WITH links (no U-07
/// active-without-link window), exactly once (no spin).
#[test]
fn a_replacement_skipped_by_an_attach_phase_loss_recovers_the_surviving_owner() {
    let dir = tempfile::tempdir().expect("a fixture directory");
    let first = system_scope_build_fixture(dir.path(), "u07-else-owner");
    let second = system_scope_build_fixture(dir.path(), "u07-else-newcomer");
    let driver = system_scope_build_driver(dir.path());
    let owner_a = system_scope_spawn_loaded(&driver, &first);
    let (mut engine, scope) = u07_engine(&[owner_a.pid()], &[first.clone(), second.clone()]);
    let mut session = ScriptedSession::default();
    // Tick 1 admits A; its provider slots attach with links.
    u07_tick(&mut engine, &mut session, &mut true);
    assert!(
        engine.view_table.views.iter().any(|view| view.pid() == owner_a.pid()),
        "tick 1 admits A"
    );
    let (active, _) = u07_provider_slots(&engine, "u07-else-owner.so");
    assert!(!active.is_empty(), "tick 1 attaches A's provider slots");
    assert!(!session.attached_slots.is_empty(), "tick 1 links A's slots");
    // Stand in for the authorized identity corroboration would supply (C1
    // precedent): exact-authorized slots the next rebuild downgrades.
    let descriptor = crate::kinds::function_id("C_Initialize").unwrap() + 1;
    for index in &active {
        let slot = &mut engine.publish.plan.slots[*index as usize];
        slot.descriptor_index = descriptor;
        slot.semantics = crate::kinds::DESCRIPTORS[descriptor as usize];
        slot.semantic_authorized = true;
        slot.semantic_ambiguous = false;
    }
    engine.publish.plan.validate_slot_index().unwrap();

    // Tick 2 admits newcomer B, whose candidate downgrades A's exact slots.
    // B exits inside the new-target attach — after its precheck, before its
    // postcheck — so the attach-phase loss skips the replacement in the
    // `else` branch, before the replacement precheck runs.
    let mut newcomer_b = system_scope_spawn_loaded(&driver, &second);
    u07_name_members(scope.path(), &[owner_a.pid(), newcomer_b.pid()]);
    session.lose_generation_at_attach(newcomer_b.pid());
    let attached_before_tick2: usize = session.attached_slots.iter().sum();
    let mut additions = true;
    u07_tick(&mut engine, &mut session, &mut additions);
    // The seam killed and reaped it: its guard must not signal the pid again.
    // SAFETY: signal 0 only probes whether the pid still exists.
    newcomer_b.live = unsafe { libc::kill(newcomer_b.pid() as libc::pid_t, 0) } == 0;

    assert!(!additions, "the generation lost mid-attach closes the tick");
    assert!(
        session.attached_slots.iter().sum::<usize>() > attached_before_tick2,
        "the new-target attach ran before the generation was lost"
    );
    assert!(
        !engine.publish.counters.object_skips.contains(&u07_partial(
            "live discovery replacement",
            "a process generation changed before downgraded exact targets were replaced; they were deactivated",
        )),
        "tick 2 skips the replacement in the else branch, not the precheck None arm: {:?}",
        engine.publish.counters.object_skips
    );
    assert!(
        engine.publish.counters.object_skips.contains(&u07_partial(
            "live discovery replacement",
            "additions had already closed or a generation was lost before downgraded exact targets were replaced; they were deactivated",
        )),
        "the else branch records its deactivation explicitly, like the None arm: {:?}",
        engine.publish.counters.object_skips
    );
    let (active, _) = u07_provider_slots(&engine, "u07-else-owner.so");
    assert!(
        active.is_empty(),
        "the skipped replacement deactivates A's slots"
    );
    assert!(
        engine
            .view_table.views
            .iter()
            .all(|view| view.pid() != newcomer_b.pid()),
        "B never joins the retained views"
    );
    assert!(
        engine.refresh_queue.contains_key(&owner_a.pid()),
        "the surviving owner is requested again"
    );

    // Tick 3 recovers A: its slots are active WITH links again, and the
    // recovery consumes the re-request.
    u07_name_members(scope.path(), &[owner_a.pid()]);
    let attached_before: usize = session.attached_slots.iter().sum();
    u07_tick(&mut engine, &mut session, &mut true);
    let (active, _) = u07_provider_slots(&engine, "u07-else-owner.so");
    assert!(
        !active.is_empty(),
        "the recovery tick re-attaches A's slots"
    );
    assert!(
        session.attached_slots.iter().sum::<usize>() > attached_before,
        "A's slots are active with links, not merely reactivated"
    );
    assert!(
        !engine.refresh_queue.contains_key(&owner_a.pid()),
        "the recovery consumes the re-request"
    );

    // No spin: tick 4 attaches nothing further for A.
    let attached_before: usize = session.attached_slots.iter().sum();
    u07_tick(&mut engine, &mut session, &mut true);
    assert_eq!(
        session.attached_slots.iter().sum::<usize>(),
        attached_before,
        "one consumed re-request per event: no re-request loop"
    );
    let (active, _) = u07_provider_slots(&engine, "u07-else-owner.so");
    assert!(!active.is_empty(), "A stays attached");
}

/// G3 (F3 sibling). Startup export attach needs the skipped-view retry too.
/// Two views are armed with exports unattached; the earlier view's
/// generation is lost during startup export attach, closing additions
/// before the later view's work runs. The later view is left armed with
/// hooks absent and — without the retry — no refresh queued, yet startup
/// still succeeds. It must be requested again, and the next tick must
/// attach its exports: exactly one live loader context, no double-arm.
#[test]
fn startup_export_attach_retries_the_view_a_lost_generation_skipped() {
    let dir = tempfile::tempdir().expect("a fixture directory");
    let first = system_scope_build_fixture(dir.path(), "u07-g3-first");
    let second = system_scope_build_fixture(dir.path(), "u07-g3-second");
    let driver = system_scope_build_driver(dir.path());
    let mut earlier = system_scope_spawn_loaded(&driver, &first);
    let (mut engine, scope) = u07_engine(&[earlier.pid()], &[first.clone(), second.clone()]);
    let mut session = ScriptedSession::default();
    // Ticks 1 and 2 admit one view each, armed but with exports unattached:
    // the scripted failures record no links, like a startup that armed its
    // loaders but has not attached exports yet.
    session.fail_dynamic_attach_for(earlier.pid());
    u07_tick(&mut engine, &mut session, &mut true);
    let earlier_view = engine
        .view_table.views
        .iter()
        .find(|view| view.pid() == earlier.pid())
        .map(ProcessView::id)
        .expect("tick 1 admits the earlier view");
    let later = system_scope_spawn_loaded(&driver, &second);
    session.fail_dynamic_attach_for(later.pid());
    u07_name_members(scope.path(), &[earlier.pid(), later.pid()]);
    u07_tick(&mut engine, &mut session, &mut true);
    let later_view = engine
        .view_table.views
        .iter()
        .find(|view| view.pid() == later.pid())
        .map(ProcessView::id)
        .expect("tick 2 admits the later view");
    assert_eq!(
        engine.view_table.views.iter().map(ProcessView::id).collect::<Vec<_>>(),
        vec![earlier_view, later_view],
        "startup export attach runs in admission order"
    );
    assert!(
        session.dynamic_attach_calls.is_empty(),
        "admission leaves both views' exports unattached"
    );
    assert_eq!(
        engine.loader_registry.ids_for_view(earlier_view).len(),
        1,
        "admission arms the earlier view exactly once"
    );
    assert_eq!(
        engine.loader_registry.ids_for_view(later_view).len(),
        1,
        "admission arms the later view exactly once"
    );
    let objects_of = |engine: &Engine, provider: &str| -> BTreeSet<PinnedObjectId> {
        engine
            .publish.plan
            .slots
            .iter()
            .filter(|slot| slot.object_path.ends_with(provider))
            .map(|slot| slot.object)
            .collect()
    };

    // Startup export attach: the earlier view ends inside its own export
    // attachment, closing additions before the later view's work runs.
    session.clear_dynamic_attach_failures();
    session.lose_generation_at_dynamic_attach(earlier.pid());
    let mut additions = true;
    engine.attach_initial_exports(
        &mut session,
        &mut additions,
        &mut PendingViewRetirements::new(),
        &mut PauseClosure::new(true),
    );
    // The seam killed and reaped it: its guard must not signal the pid again.
    // SAFETY: signal 0 only probes whether the pid still exists.
    earlier.live = unsafe { libc::kill(earlier.pid() as libc::pid_t, 0) } == 0;
    let earlier_objects = objects_of(&engine, "u07-g3-first.so");
    let later_objects = objects_of(&engine, "u07-g3-second.so");

    assert!(
        !additions,
        "the generation lost inside export work closes startup attach"
    );
    assert_eq!(
        session.dynamic_attach_calls.len(),
        1,
        "only the earlier view's first export attached before the kill"
    );
    assert!(
        session
            .dynamic_attach_calls
            .iter()
            .all(|call| earlier_objects.contains(&call.object)),
        "none of the later view's exports attached: {:?}",
        session.dynamic_attach_calls
    );
    assert!(!later_objects.is_empty(), "the later view stays published");
    assert!(
        !engine.loader_registry.ids_for_view(later_view).is_empty(),
        "the later view stays armed through the skipped startup attach"
    );
    assert!(
        engine.refresh_queue.contains_key(&later.pid()),
        "the view skipped by the lost startup generation is requested again"
    );

    // The recovery tick attaches the later view's exports without re-arming it.
    u07_name_members(scope.path(), &[later.pid()]);
    let calls_before = session.dynamic_attach_calls.len();
    u07_tick(&mut engine, &mut session, &mut true);
    let later_objects = objects_of(&engine, "u07-g3-second.so");
    assert!(
        session.dynamic_attach_calls[calls_before..]
            .iter()
            .any(|call| later_objects.contains(&call.object)),
        "the recovery tick attaches the later view's exports"
    );
    let live_contexts = engine
        .loader_registry
        .ids_for_view(later_view)
        .into_iter()
        .filter(|context| !engine.loader_registry.is_tombstoned(*context))
        .count();
    assert_eq!(
        live_contexts, 1,
        "the recovery does not double-arm the loader"
    );
    assert!(
        !engine.refresh_queue.contains_key(&later.pid()),
        "the recovery consumes the refresh request"
    );
    let (active, _) = u07_provider_slots(&engine, "u07-g3-second.so");
    assert!(!active.is_empty(), "the later view stays published");
}

/// U-07 fix round 2 (C1). A downgraded exact target is replaced by detaching
/// its old link with the retirements and attaching the replacement last. A
/// candidate view that ends between the new-target attach and the
/// replacement's generation precheck (here inside the failed-slot detach,
/// the only session call in that window) fails that precheck. The
/// replacement then did nothing: its target stayed active with no link, and
/// only session start would ever link it again. The target must be left
/// inactive with an explicit failure. Slot 0's exact descriptor is set on
/// the plan directly, standing in for the authorized identity that
/// corroboration would supply; the rebuilt candidate downgrades it.
#[test]
fn a_generation_lost_before_replacement_leaves_the_detached_targets_inactive() {
    let (kept, mut engine, modules) = engine_with_one_accepted_provider();
    let descriptor = crate::kinds::function_id("C_Initialize").unwrap() + 1;
    let accepted = &mut engine.publish.plan.slots[0];
    accepted.descriptor_index = descriptor;
    accepted.semantics = crate::kinds::DESCRIPTORS[descriptor as usize];
    accepted.semantic_authorized = true;
    accepted.semantic_ambiguous = false;
    engine.publish.plan.validate_slot_index().unwrap();

    // A second candidate view, whose own provider is new; it is killed and
    // reaped inside the apply's second detach. The test never waits on it.
    let _lost_guard = spawn_execed_sleep();
    let lost = _lost_guard.pid();
    let lost_view = ProcessView::open(ProcessViewId::for_test(4), lost).unwrap();
    engine.view_table.ids.set_next(5);
    let lost_module = child_provider_modules(&lost_view)[1].clone();
    let lost_pins = pin_test_modules(&lost_view, std::slice::from_ref(&lost_module));
    engine.view_table.views.push(lost_view);
    let mut pins = engine.publish.pinned.clone();
    let skipped = pins.absorb(lost_pins);
    let candidate = engine
        .live_candidate(pins, vec![modules[0].clone(), lost_module], skipped)
        .unwrap();
    assert_eq!(
        candidate.delta.replace.len(),
        1,
        "the candidate downgrades slot 0"
    );
    assert_eq!(
        candidate.delta.new.len(),
        1,
        "the second view's provider is new"
    );
    let replaced = candidate.delta.replace[0].index;
    let sites = [&candidate.delta.replace[0], &candidate.delta.new[0]]
        .map(|slot| (slot.object, slot.file_offset));
    let mut session = ScriptedSession::default();
    session.lose_generations_at_detach([None, Some(lost)]);
    let mut additions = true;

    let outcome = engine
        .apply_candidate(&mut session, candidate, &mut additions, false, &[])
        .unwrap();
    for (object, offset) in sites {
        assert!(
            outcome
                .static_failure_targets
                .iter()
                .any(|target| target.hook.object == object && target.hook.file_offset == offset),
            "the replaced and the new slot are both owed by exact site: {:?}",
            outcome.static_failure_targets
        );
    }

    assert_eq!(
        session.detached_slot_indices.first(),
        Some(&vec![replaced]),
        "the replaced target's old link was detached first"
    );
    assert_eq!(
        session.attached_slots,
        [1],
        "the new target attached before the generation was lost"
    );
    assert!(
        !engine.publish.plan.is_active(replaced),
        "a target whose old link was detached and never replaced must not stay active"
    );
    assert!(
        engine.publish.counters.object_skips.contains(&u07_partial(
            "live discovery replacement",
            "a process generation changed before downgraded exact targets were replaced; they were deactivated",
        )),
        "the unreplaced target is an explicit failure: {:?}",
        engine.publish.counters.object_skips
    );
    assert!(!additions, "the lost generation closes the tick");
    kept.close();
}

/// Replays one queued retirement through `replay_pending_conservative` on
/// `engine_with_one_accepted_provider`, whose accepted provider stays in the
/// replay's candidate: the retired view is `retired`, not the provider's.
fn u07_replay(
    engine: &mut Engine,
    session: &mut ScriptedSession,
    retired: ProcessViewId,
) -> (ApplyOutcome, bool) {
    engine.retire.pending_retirements.insert(retired);
    let mut additions = true;
    let outcome = engine.replay_pending_conservative(
        session,
        &mut additions,
        &mut PendingViewRetirements::new(),
    );
    (outcome, additions)
}

/// U-07 fix round 1 (Minor 3a). A clean replay leaves the tick open, but a
/// replay whose preflight refuses it committed nothing and still closes the
/// tick; its retirement stays queued.
#[test]
fn a_refused_conservative_replay_closes_the_tick() {
    let (child, mut engine, _) = engine_with_one_accepted_provider();
    let retired = ProcessViewId::for_test(9);
    let mut session = ScriptedSession::default();
    session.refuse_preflights([true]);

    let (outcome, additions) = u07_replay(&mut engine, &mut session, retired);

    assert!(outcome.refused(), "the preflight refused the replay");
    assert!(!additions, "a refused replay closes the tick");
    assert_eq!(
        engine.retire.pending_retirements,
        [retired].into_iter().collect(),
        "the refused retirement stays queued"
    );
    assert!(
        session.attached_slots.is_empty(),
        "the replay attached nothing"
    );
    child.close();
}

/// U-07 fix round 1 (Minor 3a). A replay whose candidate loses a generation
/// during its detach commits only a conservative retirement, and still
/// closes the tick.
#[test]
fn a_retired_conservative_replay_closes_the_tick() {
    for held in [false, true] {
        let (child, mut engine, _) = engine_with_one_accepted_provider();
        if held {
            engine.unseen.new_programs_are_held(FAKE_PID);
        }
        let mut session = ScriptedSession::default();
        // The accepted provider's process ends inside the replay's detach; the
        // seam kills and reaps it.
        session.lose_generations_at_detach([Some(child.pid())]);

        let (outcome, additions) =
            u07_replay(&mut engine, &mut session, ProcessViewId::for_test(9));

        assert_eq!(
            outcome.disposition,
            ApplyDisposition::ConservativeRetirement,
            "the lost generation retired the replay's candidate"
        );
        assert!(!additions, "a retired replay closes the tick");
        // A program that was held at each file without hooks lost no call.
        assert_eq!(
            engine.publish.counters.object_skips.contains(&u07_partial(
                "live discovery generation",
                "a process generation changed after link mutation; its targets were retired before context cleanup",
            )),
            !held,
            "{:?}",
            engine.publish.counters.object_skips
        );
        assert!(
            session.attached_slots.is_empty(),
            "the replay attached nothing"
        );
    }
}

/// U-07 fix round 1 (Minor 3b). A replay whose conservative candidate cannot
/// be rebuilt closes the tick and keeps its retirement queued.
#[test]
fn a_conservative_replay_that_cannot_be_rebuilt_closes_the_tick() {
    let (child, mut engine, _) = engine_with_one_accepted_provider();
    let retired = ProcessViewId::for_test(9);
    // The capture-lifetime module registry no longer maps the accepted
    // provider bijectively, so no candidate over it can be rebuilt. Remove
    // its reverse mapping: another process's first mapped object can have
    // the same physical identity and is not a distinct-key sentinel.
    let owner = engine.publish.plan.module_of_slot(0).unwrap();
    let removed = engine
        .publish.capture_facts
        .module_keys
        .remove(&owner)
        .expect("the accepted owner has a registered physical identity");
    assert_eq!(engine.publish.capture_facts.module_ids.get(&removed), Some(&owner));
    let mut session = ScriptedSession::default();

    let (outcome, additions) = u07_replay(&mut engine, &mut session, retired);

    assert!(outcome.refused(), "nothing was applied");
    assert!(!additions, "an unrebuildable replay closes the tick");
    assert_eq!(
        engine.retire.pending_retirements,
        [retired].into_iter().collect(),
        "the retirement stays queued"
    );
    assert!(
        engine.publish.counters.object_skips.contains(&u07_partial(
            "live discovery transaction",
            "a pending conservative candidate could not be rebuilt and remains queued",
        )),
        "{:?}",
        engine.publish.counters.object_skips
    );
    assert!(
        session.detached_slots.is_empty() && session.attached_slots.is_empty(),
        "no link was touched"
    );
    child.close();
}

/// U-07 fix round 1 (Minor 3b). A replay whose conservative candidate cannot
/// be applied closes the tick and keeps its retirement queued.
#[test]
fn a_conservative_replay_that_cannot_be_applied_closes_the_tick() {
    let (child, mut engine, _) = engine_with_one_accepted_provider();
    let retired = ProcessViewId::for_test(9);
    // The accepted manifest history lost its source ordinals, so the replay's
    // publication preflight refuses before any link mutation.
    engine.inputs.manifest_ordinals.push(0);
    let mut session = ScriptedSession::default();

    let (outcome, additions) = u07_replay(&mut engine, &mut session, retired);

    assert!(outcome.refused(), "nothing was applied");
    assert!(!additions, "an inapplicable replay closes the tick");
    assert_eq!(
        engine.retire.pending_retirements,
        [retired].into_iter().collect(),
        "the retirement stays queued"
    );
    assert!(
        engine.publish.counters.object_skips.contains(&u07_partial(
            "live discovery transaction",
            "a pending conservative candidate could not be applied and remains queued",
        )),
        "{:?}",
        engine.publish.counters.object_skips
    );
    assert!(
        session.detached_slots.is_empty() && session.attached_slots.is_empty(),
        "no link was touched"
    );
    child.close();
}

#[test]
fn view_id_ceiling_follows_max_scan_pids() {
    let mut engine = Engine::empty();
    engine.turnover.max_scan_pids = 300;
    engine.view_table.ids.set_next(256);
    assert!(engine.allocate_view_id().is_ok());
    engine.turnover.max_scan_pids = 256;
    assert!(engine.allocate_view_id().is_err());
}

/// A2-T2 coverage: the `retain_view_id` path pins the retained ID value
/// (the allocator floor advances past it) and the interpolated ceiling
/// message names the effective value byte-exactly.
#[test]
fn retain_view_id_advances_the_floor_and_names_the_ceiling() {
    let mut engine = Engine::empty();
    engine.turnover.max_scan_pids = 2;
    engine.retain_view_id(ProcessViewId::for_test(1)).unwrap();
    assert_eq!(engine.view_table.ids.next(), 2);
    assert!(engine.allocate_view_id().is_err());
    let error = engine.retain_view_id(ProcessViewId::for_test(2)).unwrap_err();
    assert_eq!(
        error.to_string(),
        "capture process-view capacity 2 is exhausted"
    );
}

fn current_mount_namespace() -> crate::process::MountNamespaceId {
    let metadata = std::fs::metadata("/proc/self/ns/mnt").unwrap();
    crate::process::MountNamespaceId {
        device: metadata.dev(),
        inode: metadata.ino(),
    }
}

fn reconcile_for_test(
    modules: &[ScannedModule],
    pinned: &mut PinnedObjects,
) -> Vec<ReconciledModule> {
    let (modules, _, skipped) = reconcile_scanned_modules(modules, pinned);
    assert!(skipped.is_empty(), "{skipped:?}");
    modules
}

fn lifecycle_discovered(views: Vec<ProcessView>) -> Engine {
    let mut discovered = Engine::empty();
    for view in &views {
        discovered.retain_view_id(view.id()).unwrap();
    }
    discovered.view_table.views = views;
    discovered
}

fn discovered_from_inputs(
    views: Vec<ProcessView>,
    scan_modules: Vec<ScannedModule>,
    scan_pins: PinnedObjects,
    manifest_inputs: Vec<ManifestInput>,
) -> Engine {
    let mut discovered = lifecycle_discovered(views);
    let view = scan_modules
        .first()
        .expect("test scan input has one process view")
        .view;
    discovered.view_table.scan_inputs.insert(
        view,
        ScanInput {
            modules: scan_modules,
            pins: scan_pins,
            counters: DiscoveryCounters::default(),
        },
    );
    discovered.inputs.manifest_inputs = manifest_inputs;
    rebuild_discovered(&mut discovered).unwrap();
    discovered
}

struct ScanManifestFixture {
    path: PathBuf,
    file: std::fs::File,
    mapping: *mut libc::c_void,
    length: usize,
    _directory: tempfile::TempDir,
}

impl ScanManifestFixture {
    fn new() -> Self {
        use std::os::fd::AsRawFd as _;

        let directory = tempfile::tempdir().unwrap();
        let path = directory.path().join("scan-manifest.so");
        build_fixture_so(&path, FIXTURE_ORIGINAL);
        let file = scopekit_heldfile::open_object(&path).unwrap();
        let length = usize::try_from(file.metadata().unwrap().len()).unwrap();
        assert!(
            (1..=1 << 20).contains(&length),
            "owned ELF fixture must stay small"
        );
        // SAFETY: the held regular file covers this read-only mapping. This
        // guard retains its file and path and owns the range until Drop.
        let mapping = unsafe {
            libc::mmap(
                std::ptr::null_mut(),
                length,
                libc::PROT_READ,
                libc::MAP_PRIVATE,
                file.as_raw_fd(),
                0,
            )
        };
        assert_ne!(mapping, libc::MAP_FAILED);
        Self {
            path,
            file,
            mapping,
            length,
            _directory: directory,
        }
    }

    fn scanned_module(&self, view: &ProcessView) -> ScannedModule {
        use std::os::unix::ffi::OsStrExt as _;

        let maps = scopekit_procfs::maps_read::read_maps_file("/proc/self/maps").unwrap();
        let mapping = maps
            .iter()
            .find(|mapping| (mapping.start..mapping.end).contains(&(self.mapping as u64)))
            .expect("the owned ELF mapping remains live");
        assert_eq!(
            mapping.raw_path.as_deref(),
            Some(self.path.as_os_str().as_bytes())
        );
        mapped_object(view, mapping, &self.path)
    }
}

impl Drop for ScanManifestFixture {
    fn drop(&mut self) {
        // SAFETY: this guard exclusively owns the successful mapping and
        // releases it once, before closing the file and removing its directory.
        let result = unsafe { libc::munmap(self.mapping, self.length) };
        if !std::thread::panicking() {
            assert_eq!(result, 0, "owned ELF mapping cleanup failed");
        }
    }
}

#[test]
fn scan_manifest_fixture_keeps_a_small_owned_mapping_and_real_pin_identity() {
    use sha2::Digest as _;
    use std::os::unix::fs::MetadataExt as _;

    let kernel_file = |pins: &PinnedObjects, id| {
        let metadata = pins.file_for(id).unwrap().metadata().unwrap();
        (metadata.dev(), metadata.ino())
    };
    let (path, key) = {
        let fixture = ScanManifestFixture::new();
        assert_ne!(fixture.path, std::env::current_exe().unwrap());
        let (_, modules, pins, input) = same_object_scan_and_manifest(&fixture, 0x40);
        assert_eq!(modules[0].path, fixture.path.display().to_string());
        let scan = pins.pinned().next().unwrap();
        let manifest = input.pins.pinned().next().unwrap();
        let expected = sha2::Sha256::digest(std::fs::read(&fixture.path).unwrap())
            .iter()
            .map(|byte| format!("{byte:02x}"))
            .collect::<String>();
        assert_eq!(scan.sha256, expected);
        assert_eq!(manifest.sha256, expected);
        let held = fixture.file.metadata().unwrap();
        let held = (held.dev(), held.ino());
        assert_eq!(kernel_file(&pins, scan.id), held);
        assert_eq!(kernel_file(&input.pins, manifest.id), held);

        let (_, later_modules, later_pins, _) = same_object_scan_and_manifest(&fixture, 0x80);
        assert_eq!(modules[0].key, later_modules[0].key);
        let later = later_pins.pinned().next().unwrap();
        assert_eq!(kernel_file(&later_pins, later.id), held);
        assert!(pins.check_unchanged().unwrap());

        let copy = fixture._directory.path().join("same-bytes.so");
        std::fs::copy(&fixture.path, &copy).unwrap();
        let copy_pins = pin_as_manifest_object(copy.to_str().unwrap());
        let copied = copy_pins.pinned().next().unwrap();
        assert_eq!(copied.sha256, expected);
        assert_ne!(kernel_file(&copy_pins, copied.id), held);
        (fixture.path.clone(), modules[0].key)
    };
    assert!(!path.exists(), "owned fixture directory was not removed");
    let maps = scopekit_procfs::maps_read::read_maps_file("/proc/self/maps").unwrap();
    assert!(
        maps.iter().all(|mapping| ObjectKey::of(mapping) != key),
        "owned fixture mapping survived its guard"
    );
}

fn same_object_scan_and_manifest(
    fixture: &ScanManifestFixture,
    scan_offset: u64,
) -> (
    ProcessView,
    Vec<ScannedModule>,
    PinnedObjects,
    ManifestInput,
) {
    let view = ProcessView::open(ProcessViewId::for_test(0), std::process::id()).unwrap();
    let mut modules = vec![fixture.scanned_module(&view)];
    let mut pins = pin_test_module(&view, &modules[0]);
    assert_eq!(modules.len(), 1);
    let summary = pins.pinned().next().unwrap();
    modules[0].decoder_abi = Some(pins.abi_for(summary.id).unwrap());
    let (path, key, sha256) = (
        summary.path.to_string(),
        summary.key,
        summary.sha256.to_string(),
    );
    modules[0].tables.push(ScannedTable {
        version: (2, 40),
        walk: "full",
        entries: vec![ScannedEntry {
            name: "C_Sign",
            object: key,
            object_path: path.clone(),
            file_offset: scan_offset,
        }],
        null_entries: vec![],
        unpinned: vec![],
        address: 0x7000,
        file_offset: Some(0),
        live_return: false,
        manifest_supported: false,
        extension_impossible: false,
    });
    // The pushed entry postdates pinning; prove it too.
    pins.prove_scanned_entries_for_test(&modules);
    let manifest = manifest_naming(&path, Some(sha256));
    let input = ManifestInput {
        path: PathBuf::from("manifest.json"),
        pins: pin_as_manifest_object(&path),
        manifest,
        stale: Vec::new(),
    };
    (view, modules, pins, input)
}

/// Hermetic stand-in for the old `/bin/sh` + `/bin/ls` copies: host shell
/// layouts drift (this host's dash has TEXT at file 0x4000, outside the
/// replacement's X ranges), which broke the stale tests' assumption that
/// manifest-time offsets stay valid under the replacement file. The marker
/// yields the standard `gcc -shared` layout (R-X at file 0x1000); staleness
/// triggers by identity change (appended byte), never by host layout.
const FIXTURE_ORIGINAL: &str = "ORIGINAL-0001";

fn build_fixture_so(path: &Path, marker: &str) {
    let source = path.with_extension("c");
    std::fs::write(
            &source,
            format!(
                "const char p11scope_fixture_marker[] = \"{marker}\";\nint p11scope_fixture_entry(void) {{ return 0; }}\n"
            ),
        )
        .unwrap();
    // Compile aside, then copy over the target: like the old
    // `std::fs::copy("/bin/ls", …)` replacement, this truncates in place
    // and keeps the inode stable, which the stale tests' key matching
    // requires (`gcc -o` would unlink and recreate with a new inode).
    let built = path.with_extension("build.so");
    assert!(
        std::process::Command::new("gcc")
            .args(["-shared", "-fPIC", "-o"])
            .arg(&built)
            .arg(&source)
            .status()
            .unwrap()
            .success()
    );
    std::fs::copy(&built, path).unwrap();
}

/// Like [`build_fixture_so`], but the fixture also defines the bootstrap:
/// a scan entry forwarding `C_GetFunctionList` into this object verifies
/// against its own exports (F2 fail-closed contract), so the stale-object
/// fixtures that carry such a forward must genuinely define it.
fn build_fixture_so_with_bootstrap(path: &Path, marker: &str) {
    let source = path.with_extension("c");
    std::fs::write(
            &source,
            format!(
                "const char p11scope_fixture_marker[] = \"{marker}\";\nint p11scope_fixture_entry(void) {{ return 0; }}\nvoid *C_GetFunctionList(void) {{ return 0; }}\n"
            ),
        )
        .unwrap();
    // Compile aside, then copy over the target: truncates in place and keeps
    // the inode stable, which the stale tests' key matching requires.
    let built = path.with_extension("build.so");
    assert!(
        std::process::Command::new("gcc")
            .args(["-shared", "-fPIC", "-o"])
            .arg(&built)
            .arg(&source)
            .status()
            .unwrap()
            .success()
    );
    std::fs::copy(&built, path).unwrap();
}

/// The file offset at which `path` defines `C_GetFunctionList`, read with
/// the same export walk bind verifies a forwarded bootstrap against.
fn fixture_bootstrap_offset(path: &Path) -> u64 {
    let file = std::fs::File::open(path).unwrap();
    scopekit_elf::exports_matching(&file, &["C_GetFunctionList"])
        .unwrap()
        .into_iter()
        .find_map(|(name, offset)| (name == "C_GetFunctionList").then_some(offset))
        .expect("the fixture must define the bootstrap")
}

fn object_facts(path: &Path) -> (ObjectKey, p11scope_manifest::identity::ObjectIdentity, u64) {
    let file = scopekit_heldfile::open_object(path).unwrap();
    let mapping = p11scope_manifest::identity::mapping_file_key(&file).unwrap();
    let inspected = p11scope_manifest::identity::inspect_file(&file).unwrap();
    (
        ObjectKey {
            device: scopekit_procfs::maps::Device {
                major: mapping.device_major,
                minor: mapping.device_minor,
            },
            inode: mapping.inode,
        },
        inspected.identity,
        inspected.function_starts[0],
    )
}

/// Where the functions of a fixture file start: a manifest place anywhere else
/// gets no hook.
fn function_starts(path: &Path) -> Vec<u64> {
    let file = scopekit_heldfile::open_object(path).unwrap();
    let inspected = p11scope_manifest::identity::inspect_file(&file).unwrap();
    inspected.function_starts
}

fn replace_fixture_with_changed_elf(path: &Path) {
    let before = object_facts(path);
    let mut file = std::fs::OpenOptions::new().append(true).open(path).unwrap();
    file.write_all(&[0]).unwrap();
    let after = object_facts(path);
    assert_eq!(before.2, after.2, "fixture executable layout changed");
    assert_ne!(before.1, after.1, "fixture identity did not change");
}

fn valid_manifest_for(paths: &[PathBuf], targets: &[u32]) -> Manifest {
    use p11scope_manifest::manifest::*;

    assert_eq!(targets.len(), 67);
    let facts: Vec<_> = paths.iter().map(|path| object_facts(path)).collect();
    Manifest {
        schema: SCHEMA.to_string(),
        module_path: paths[0].display().to_string(),
        objects: paths
            .iter()
            .zip(&facts)
            .enumerate()
            .map(|(id, (path, (_, identity, _)))| ObjectRecord {
                id: id as u32,
                path: path.display().to_string(),
                identity: identity.clone(),
            })
            .collect(),
        provenance_objects: paths
            .iter()
            .zip(&facts)
            .map(|(path, (key, identity, _))| ProvenanceObject {
                path: path.display().to_string(),
                device_major: key.device.major,
                device_minor: key.device.minor,
                inode: key.inode,
                identity: identity.clone(),
            })
            .collect(),
        interface_list: Acquisition::Absent,
        surfaces: vec![SurfaceRecord {
            source: SurfaceSource::LegacyFunctionList,
            acquisition: Acquisition::Ok,
            version: Some(Version { major: 2, minor: 0 }),
            walk: WalkOutcome::Full,
            functions: pkcs11_module::FUNCTION_LIST_FIELDS[..67]
                .iter()
                .zip(targets)
                .map(|(field, object)| FunctionRecord {
                    name: field.name.into(),
                    resolution: Resolution::Resolved {
                        object: *object,
                        file_offset: facts[*object as usize].2,
                    },
                })
                .collect(),
        }],
        vendor_interfaces: vec![],
        alias_groups: vec![],
        selection_evidence: Default::default(),
        getters: Vec::new(),
    }
}
