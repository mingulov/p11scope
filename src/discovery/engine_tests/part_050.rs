
/// An over-cap inventory tick that admits nothing must not rebuild any
/// candidate once committed state is rebuild-stable. Two provider-free peers
/// fill a 2-view cgroup capture; a third live peer holds a refresh request
/// but no slot, and sits out reconcile selection on cooldown so no sweep
/// admits it. The first ordinary tick builds twice and its commit
/// stabilizes; the second tick reconciles over an empty pool and admits
/// nothing; a fourth peer joins for the third tick, which stays ordinary
/// and idle and must rebuild nothing. The tick twin pins the third tick's
/// shape at (0, 2), which excludes the early return there and proves the
/// fast path did the skipping.
#[test]
fn idle_inventory_tick_at_view_capacity_rebuilds_no_candidates() {
    let first = ParkedSleep::spawn_unparked(std::process::Command::new("sleep").arg("600"));

    wait_sleep_child_settled(first.pid());
    let second = ParkedSleep::spawn_unparked(std::process::Command::new("sleep").arg("600"));

    wait_sleep_child_settled(second.pid());
    let waiting = ParkedSleep::spawn_unparked(std::process::Command::new("sleep").arg("600"));

    let fourth = ParkedSleep::spawn_unparked(std::process::Command::new("sleep").arg("600"));

    let (p1, p2, p3, p4) = (first.pid(), second.pid(), waiting.pid(), fourth.pid());
    assert!(p3 < p4, "spawn order pins pid order");
    let (mut engine, dir) = engine_over_cgroup_naming(&[p1, p2, p3]);
    // Rebuild counts, not wall-time budgets, are under test: an infinite
    // tick quantum keeps deep-scan admission deterministic under load.
    engine.scheduler.set_tick_quantum_ns_for_test(u64::MAX);
    engine.turnover.max_scan_pids = 2;
    engine
        .view_table.views
        .push(ProcessView::open(ProcessViewId::for_test(0), p1).unwrap());
    engine
        .view_table.views
        .push(ProcessView::open(ProcessViewId::for_test(1), p2).unwrap());
    engine.view_table.ids.set_next(2);
    assert!(engine.request_refresh_consumed(p3, Some(1_000)));
    // The waiter sits out reconcile selection on cooldown (reconcile pools
    // exclude cooling pids without bypass), so sweeps find an empty pool
    // while ordinary ticks still see its queued request.
    engine.scheduler.note_evicted(p3);
    let serial = engine.refresh_queue[&p3].serial;
    let before = loader_planning_operation_counts(&engine);
    let scans_before = engine.turnover.deep_scans;
    refresh_inventory_once(&mut engine);
    assert_eq!(
        loader_planning_operation_counts(&engine),
        (before.0 + 2, before.1 + 2),
        "the first tick builds twice and its commit stabilizes"
    );
    let settled = loader_planning_operation_counts(&engine);
    // The second tick reconciles over an empty pool: the cooling waiter
    // sits out the selection, the sweep admits nothing, and the tick takes
    // the early return without building or probing.
    refresh_inventory_once(&mut engine);
    assert_eq!(
        loader_planning_operation_counts(&engine),
        settled,
        "an empty-handed reconcile takes the early return"
    );
    assert_eq!(
        engine.turnover.deep_scans, scans_before,
        "the reconcile selects nothing from the empty pool"
    );
    assert_eq!(engine.turnover.probationary_completions, 0, "nobody probed");
    assert_eq!(
        engine.refresh_queue.get(&p3).map(|request| request.serial),
        Some(serial),
        "the waiter's request survives the sweep unconsumed"
    );
    // A fourth peer joins for the third tick, which is ordinary and idle
    // with rebuild stability verified: it runs the build phase and the fast
    // path skips both rebuilds. The tick twin pins the same shape at
    // (0, 2): early return is excluded.
    let listing: String = [p1, p2, p3, p4]
        .iter()
        .map(|pid| format!("{pid}\n"))
        .collect();
    std::fs::write(dir.path().join("cgroup.procs"), listing).expect("a cgroup.procs");
    assert!(engine.request_refresh_consumed(p4, Some(1_500)));
    refresh_inventory_once(&mut engine);
    assert_eq!(
        loader_planning_operation_counts(&engine),
        settled,
        "a stable idle tick must not rebuild candidates"
    );
    assert_eq!(
        engine.turnover.deep_scans, scans_before,
        "the ordinary tick selects nothing without free slots"
    );
    assert_eq!(
        engine.refresh_queue.get(&p3).map(|request| request.serial),
        Some(serial),
        "the waiter's request stays queued with its serial"
    );
    assert_eq!(
        engine.refresh_queue.get(&p4).map(|request| request.serial),
        Some(serial + 1),
        "the fresh slotless request stays queued with its serial"
    );
    assert_eq!(engine.view_table.views.len(), 2);
    assert!(engine.view_table.views.iter().any(|view| view.pid() == p1));
    assert!(engine.view_table.views.iter().any(|view| view.pid() == p2));
    for sleeper in [first, second, waiting, fourth] {
        sleeper.close();
    }
}

/// Tick-level evidence equality for the unchanged-tick twin: every admission,
/// refusal and gap decision the two engines reached. Timing-derived evidence
/// (stage spans, newcomer ages) and pure performance memos (the loader plan
/// cache) are excluded by design: the fast path records fewer spans, and the
/// cache is cleared on both paths (at build on the fast path, at commit on
/// the full path), so it carries no tick decision.
fn assert_tick_evidence_equal(fast: &Engine, full: &Engine) {
    assert_eq!(fast.publish.plan, full.publish.plan);
    let mut fast_discovery = serde_json::to_value(&fast.publish.discovery).unwrap();
    let mut full_discovery = serde_json::to_value(&full.publish.discovery).unwrap();
    // Scan durations are wall time, not decisions; each engine scanned for
    // real on its own clock.
    fast_discovery.as_object_mut().unwrap().remove("scan_ms");
    full_discovery.as_object_mut().unwrap().remove("scan_ms");
    assert_eq!(fast_discovery, full_discovery);
    assert_eq!(fast.interface_selection(&Default::default()), full.interface_selection(&Default::default()));
    assert_eq!(fast.publish.counters.corroboration, full.publish.counters.corroboration);
    assert_eq!(
        fast.publish.counters.manifest_fallbacks,
        full.publish.counters.manifest_fallbacks
    );
    assert_eq!(fast.publish.counters.object_skips, full.publish.counters.object_skips);
    assert_eq!(fast.selection.selection_claims, full.selection.selection_claims);
    assert_eq!(fast.selection.selection_tables, full.selection.selection_tables);
    assert_eq!(fast.publish.modules, full.publish.modules);
    assert_eq!(fast.publish.pinned.pinned().count(), full.publish.pinned.pinned().count());
    for pin in fast.publish.pinned.pinned() {
        assert!(fast.publish.pinned.exactly_matches(pin.id, &full.publish.pinned, pin.id));
        assert_eq!(fast.publish.pinned.sources(pin.id), full.publish.pinned.sources(pin.id));
    }
    assert_eq!(fast.retire.pending_rejected_keys, full.retire.pending_rejected_keys);
    assert_eq!(
        fast.refresh_queue.snapshot_map_for_test(),
        full.refresh_queue.snapshot_map_for_test()
    );
    assert_eq!(
        fast.view_table.views
            .iter()
            .map(|view| (view.id(), view.pid()))
            .collect::<Vec<_>>(),
        full.view_table.views
            .iter()
            .map(|view| (view.id(), view.pid()))
            .collect::<Vec<_>>()
    );
    assert_eq!(fast.intake.discovery_truncated, full.intake.discovery_truncated);
    assert_eq!(
        fast.newcomer.newcomer_ages.dropped_unknown,
        full.newcomer.newcomer_ages.dropped_unknown
    );
    assert_eq!(fast.loader.loader_arms, full.loader.loader_arms);
    for view in fast.view_table.views.iter() {
        assert_eq!(
            fast.loader_registry.ids_for_view(view.id()),
            full.loader_registry.ids_for_view(view.id())
        );
    }
    assert_eq!(fast.publish.facts_revision, full.publish.facts_revision);
    assert_eq!(fast.publish.published_facts_revision, full.publish.published_facts_revision);
    // Whole-struct: a later added field is compared automatically. Scan
    // durations are wall time, not decisions; each engine scanned for real
    // on its own clock.
    let mut fast_history = fast.publish.capture_facts.history.clone();
    let mut full_history = full.publish.capture_facts.history.clone();
    fast_history.scan_ms = 0;
    full_history.scan_ms = 0;
    assert_eq!(fast_history, full_history);
}

/// Rotation eviction displaces views outside the candidate's `removed` set
/// (they already left `self.views` during selection), so the
/// unchanged-tick gate cannot see the displacement: without clearing,
/// a tick that evicts but admits nothing would fast-path on committed
/// pins a rebuild would no longer derive.
#[test]
fn exploratory_eviction_clears_rebuild_stability() {
    let sleeps = e06_spawn_sleeps(2);
    let mut pids: Vec<u32> = sleeps.iter().map(|sleep| sleep.pid()).collect();
    pids.sort_unstable();
    let (mut engine, _scope) = engine_over_cgroup_naming(&pids);
    engine.scheduler.set_tick_quantum_ns_for_test(u64::MAX);
    refresh_inventory_once(&mut engine);
    // The admission owes each newcomer one prompt re-verify; a tick
    // services it, so no queued work shields the views below.
    refresh_inventory_once(&mut engine);
    let victim = engine
        .view_table.views
        .iter()
        .find(|view| engine.exploratory_evictable(view.id()))
        .expect("a provider-free sleep view is evictable")
        .id();
    // Simulate the verified stability a converged commit would leave.
    engine.publish.plan_rebuild_stable = true;
    engine.evict_exploratory_views(&BTreeSet::from([victim]));
    assert!(
        !engine.view_table.views.iter().any(|view| view.id() == victim),
        "eviction displaced the victim"
    );
    assert!(
        !engine.publish.plan_rebuild_stable,
        "rotation eviction forces the next tick onto the full rebuild path"
    );
}

/// A static program's view whose only provider evidence is its manifest
/// getter owner is not exploratory ballast (twin: its provider-free
/// sibling stays evictable). Any removal that still finds the owner hands
/// it to the next Session pass for detach, and a reused view id never
/// inherits it or its settled state.
#[test]
fn a_view_owning_manifest_getter_hooks_is_never_evicted_and_its_id_inherits_nothing() {
    let sleeps = e06_spawn_sleeps(2);
    let mut pids: Vec<u32> = sleeps.iter().map(|sleep| sleep.pid()).collect();
    pids.sort_unstable();
    let (mut engine, _scope) = engine_over_cgroup_naming(&pids);
    engine.scheduler.set_tick_quantum_ns_for_test(u64::MAX);
    refresh_inventory_once(&mut engine);
    // The admission owes each newcomer one prompt re-verify; a tick
    // services it, so no queued work shields the views below.
    refresh_inventory_once(&mut engine);
    let evictable: Vec<ProcessViewId> = engine
        .view_table.views
        .iter()
        .map(|view| view.id())
        .filter(|id| engine.exploratory_evictable(*id))
        .collect();
    assert!(
        evictable.len() >= 2,
        "two evictable sleep views: {evictable:?}"
    );
    let (owner, sibling) = (evictable[0], evictable[1]);
    let context = LoaderContextId::view_owned(0).unwrap();
    engine.getter.view_getter_contexts.insert(owner, context);
    engine.getter.getter_sites_settled.insert(owner);
    // The owner's C_GetInterface selection, open; twin: another
    // context's open selection.
    let generation = NonZeroU64::new(1).unwrap();
    let binding = |id, context| SelectionBindingFact {
        id,
        context,
        view: owner,
        object: PinnedObjectId(1),
        file_offset: 0,
        hook_id: 0,
        abi: HookAbi::Interface,
        attached: true,
        retired: false,
        provider: plan::ModuleId(0),
        observed: false,
        answers: 0,
        coverage: SelectionCoverageState::OwnedOpen(generation),
    };
    let other = LoaderContextId::view_owned(1).unwrap();
    engine.selection.selection_bindings.insert(1, binding(1, context));
    engine.selection.selection_bindings.insert(2, binding(2, other));
    assert!(
        !engine.exploratory_evictable(owner),
        "a getter owner is not ballast"
    );
    assert!(
        engine.exploratory_evictable(sibling),
        "twin: the sibling still is"
    );
    assert!(!engine.exploratory_evictable_views().contains(&owner));

    // Rotation never evicts it, even when asked to.
    engine.evict_exploratory_views(&BTreeSet::from([owner, sibling]));
    assert!(engine.view_table.views.iter().any(|view| view.id() == owner));
    assert!(!engine.view_table.views.iter().any(|view| view.id() == sibling));
    assert_eq!(engine.manifest_getter_context_cached(owner), Some(context));

    // Any other removal path that releases the id without retiring the
    // owner first.
    engine.release_view_id(owner);
    assert!(!engine.getter.view_getter_contexts.contains_key(&owner));
    assert!(!engine.getter.getter_sites_settled.contains(&owner));
    assert_eq!(engine.getter.orphaned_getter_contexts, vec![context]);
    // Its selection fails closed at release, as a retirement's does; the
    // other context's selection is untouched.
    let released = &engine.selection.selection_bindings[&1];
    assert!(released.retired);
    assert_eq!(released.coverage, SelectionCoverageState::Uncovered);
    let kept = &engine.selection.selection_bindings[&2];
    assert!(!kept.retired);
    assert_eq!(kept.coverage, SelectionCoverageState::OwnedOpen(generation));
    // A later view on the same id starts with no owner and no settled
    // state, so its getters are attached afresh under a new owner id.
    assert!(engine.manifest_getter_context_cached(owner).is_none());
    // The next getter attach pass detaches the orphaned owner exactly once.
    engine.inputs.manifests = vec![with_getters(
        manifest_naming("/nonexistent/static-provider", None),
        &[("C_GetInterface", 0, 0x80)],
    )];
    let mut session = ScriptedSession::default();
    let mut additions_allowed = true;
    engine.attach_manifest_getters(owner, &mut session, &mut additions_allowed);
    assert_eq!(session.detached, vec![context]);
    assert!(additions_allowed);
    assert!(engine.getter.orphaned_getter_contexts.is_empty());
    engine.attach_manifest_getters(owner, &mut session, &mut additions_allowed);
    assert_eq!(session.detached, vec![context]);
}

/// `manifest` with `getters` added, each `(name, object, file_offset)`.
fn with_getters(mut manifest: Manifest, getters: &[(&str, u32, u64)]) -> Manifest {
    manifest
        .getters
        .extend(getters.iter().map(|(name, object, file_offset)| {
            p11scope_manifest::manifest::GetterRecord {
                name: (*name).into(),
                resolution: Resolution::Resolved {
                    object: *object,
                    file_offset: *file_offset,
                },
            }
        }));
    manifest
}

/// Lets a test outside this module name an accepted manifest getter.
pub(crate) fn accept_a_manifest_getter(engine: &mut Engine) {
    engine.inputs.manifests.push(with_getters(
        manifest_naming("/nonexistent/static-provider", None),
        &[("C_GetFunctionList", 0, 0x80)],
    ));
}

/// A settled view's getter pass reads no maps; retirement reopens it.
#[test]
fn a_settled_view_skips_the_getter_maps_read_until_retirement() {
    let fixture = ScanManifestFixture::new();
    let (view, modules, pins, mut input) = same_object_scan_and_manifest(&fixture, 0x40);
    input.manifest = with_getters(input.manifest, &[("C_GetFunctionList", 0, 0x80)]);
    let id = view.id();
    let mut engine = discovered_from_inputs(vec![view], modules, pins, vec![input]);
    let mut session = ScriptedSession::default();
    let mut additions_allowed = true;
    let mut pass = |engine: &mut Engine| {
        let before = engine.budget.attempted_io_bytes();
        let outcome = engine.attach_manifest_getters(id, &mut session, &mut additions_allowed);
        assert_eq!(outcome, (false, true, false, false));
        engine.budget.attempted_io_bytes() > before
    };
    assert!(pass(&mut engine), "the first pass reads the maps");
    assert!(engine.getter.getter_sites_settled.contains(&id));
    assert!(!pass(&mut engine), "a settled view reads nothing");
    let mut closure = PauseClosure::new(true);
    engine.retire_view_getter_context(id, &mut ScriptedSession::default(), &mut true, &mut closure);
    assert!(!engine.getter.getter_sites_settled.contains(&id));
    assert!(pass(&mut engine), "retirement reopens it");
}

/// A finished scan of the getter's object does not hide the getter
/// site: it stays hooked behind the always-named window (twin: the same
/// object mapped without execute permission offers no site).
#[test]
fn a_finished_scan_keeps_a_mapped_getter_site() {
    use std::os::fd::AsRawFd as _;
    let fixture = ScanManifestFixture::new();
    let (view, modules, pins, mut input) = same_object_scan_and_manifest(&fixture, 0x40);
    input.manifest = with_getters(input.manifest, &[("C_GetFunctionList", 0, 0x80)]);
    let id = view.id();
    let mut engine = discovered_from_inputs(vec![view], modules, pins, vec![input]);
    for module in &mut engine.publish.modules {
        module.scanned.tables_scan_finished = true;
        module.scanned.tables_decode_stopped = false;
    }
    assert!(
        engine.publish.modules.iter().any(|module| module
            .scanned
            .tables
            .iter()
            .any(|table| !table.live_return))
    );
    assert!(engine.manifest_getter_sites(id).unwrap().is_empty());
    // SAFETY: a private read-execute mapping of the held fixture file,
    // unmapped below before the fixture drops.
    let mapping = unsafe {
        libc::mmap(
            std::ptr::null_mut(),
            fixture.length,
            libc::PROT_READ | libc::PROT_EXEC,
            libc::MAP_PRIVATE,
            fixture.file.as_raw_fd(),
            0,
        )
    };
    assert_ne!(mapping, libc::MAP_FAILED);
    let sites = engine.manifest_getter_sites(id).unwrap();
    // SAFETY: the successful mapping above, released once.
    assert_eq!(unsafe { libc::munmap(mapping, fixture.length) }, 0);
    let object = engine.publish.modules[0].object;
    assert_eq!(sites, vec![(object, 0x80, "C_GetFunctionList".to_string())]);
}

/// The C_GetInterface export fact belongs to the getter's own object: a
/// getter located in a dependency grants nothing to the provider.
#[test]
fn an_interface_getter_credits_only_its_own_object() {
    let fixture = ScanManifestFixture::new();
    let (view, modules, pins, input) = same_object_scan_and_manifest(&fixture, 0x40);
    let engine = discovered_from_inputs(vec![view], modules, pins, vec![input]);
    // The accepted manifest carries this capture's pinned identities.
    let mut manifest = engine.inputs.manifests[0].clone();
    let object = engine.publish.modules[0].object;
    let dependency = "/nonexistent/libdependency.so";
    let mut record = manifest.objects[0].clone();
    record.id = 1;
    record.path = dependency.into();
    manifest.objects.push(record);
    let mut provenance = manifest.provenance_objects[0].clone();
    provenance.path = dependency.into();
    provenance.inode += 1;
    manifest.provenance_objects.push(provenance);
    let own = with_getters(manifest.clone(), &[("C_GetInterface", 0, 0x80)]);
    assert!(locates_interface_getter_in(&own, &engine.publish.pinned, object));
    let elsewhere = with_getters(manifest.clone(), &[("C_GetInterface", 1, 0x80)]);
    assert!(!locates_interface_getter_in(
        &elsewhere,
        &engine.publish.pinned,
        object
    ));
    let legacy = with_getters(manifest, &[("C_GetFunctionList", 0, 0x80)]);
    assert!(!locates_interface_getter_in(
        &legacy,
        &engine.publish.pinned,
        object
    ));
}

/// Each manifest describing one object is judged on its own and the
/// object keeps the weakest reading: a getter-only manifest is agreed only
/// where a decoded table holds its getter, never by a sibling's walk or a
/// sibling's getter, and it never manufactures a conflict.
#[test]
fn every_manifest_on_one_object_is_corroborated_on_its_own() {
    let corroboration = |getters: &[u64], walking: bool| {
        let fixture = ScanManifestFixture::new();
        let (view, mut modules, pins, mut input) = same_object_scan_and_manifest(&fixture, 0x40);
        // A table confirms a getter only where it holds that name.
        modules[0].tables[0].entries[0].name = "C_GetFunctionList";
        for function in &mut input.manifest.surfaces[0].functions {
            if function.name == "C_Sign" {
                function.name = "C_GetFunctionList".into();
            }
        }
        let getter_only = |offset: u64| {
            let mut manifest =
                with_getters(input.manifest.clone(), &[("C_GetFunctionList", 0, offset)]);
            manifest.surfaces.clear();
            assert!(crate::manifest_input::is_getter_only(&manifest));
            ManifestInput {
                path: PathBuf::from(format!("getter-{offset:#x}.json")),
                manifest,
                pins: input.pins.clone(),
                stale: Vec::new(),
            }
        };
        let mut inputs: Vec<ManifestInput> = getters.iter().map(|o| getter_only(*o)).collect();
        if walking {
            inputs.insert(0, input);
        }
        let mut engine = discovered_from_inputs(vec![view], modules, pins, inputs);
        blinded_attach_time_corroboration(&mut engine);
        engine.publish_current_capture_facts().unwrap();
        assert_eq!(engine.publish.discovery.conflicts, 0, "getters={getters:?}");
        engine.publish.discovery.modules[0].corroboration.clone()
    };
    // The walk agrees; a getter-only sibling whose getter the table holds.
    assert_eq!(corroboration(&[0x40], true), ["agreed"]);
    // The sibling's getter is not in the table: it is not corroborated,
    // and the object does not read agreed on the walk's word.
    assert_eq!(corroboration(&[0x80], true), ["uncorroborated"]);
    // Two getter-only manifests: one getter in the table does not vouch
    // for the other manifest.
    assert_eq!(corroboration(&[0x40], false), ["agreed"]);
    assert_eq!(corroboration(&[0x40, 0x80], false), ["uncorroborated"]);
}

/// A dynamically linked program in a multi-process scope that owns no
/// provider module stays unarmed; one that maps a manifest getter's
/// object needs its loader armed for the getter's owner, so it is ungated
/// and rescanned instead of failing the getter.
#[test]
fn a_gated_dynamic_view_with_manifest_getters_is_armed_on_the_next_scan() {
    let sleeps = e06_spawn_sleeps(1);
    let pids: Vec<u32> = sleeps.iter().map(|sleep| sleep.pid()).collect();
    let (mut engine, _scope) = engine_over_cgroup_naming(&pids);
    engine.scheduler.set_tick_quantum_ns_for_test(u64::MAX);
    refresh_inventory_once(&mut engine);
    let view = engine.view_table.views[0].id();
    let pid = engine.view_table.views[0].pid();
    assert!(engine.loader_arming_gated(view), "provider-free: gated");
    assert!(engine.loader_registry.ids_for_view(view).is_empty());
    engine.refresh_queue.remove_for_test(&pid);
    let owner = engine.manifest_getter_context(view);
    assert!(owner.is_ok(), "{:?}", owner.err());
    assert!(engine.manifest_getter_context_cached(view).is_none());
    assert!(!engine.loader_arming_gated(view), "the getter ungates it");
    assert!(engine.refresh_queue.contains_key(&pid));
    // The requested scan arms its loader, which then owns the getters.
    refresh_inventory_once(&mut engine);
    assert!(
        !engine.loader_registry.ids_for_view(view).is_empty(),
        "the next scan armed the getter view's loader"
    );
    // A released id does not carry the ungating to a later view.
    engine.release_view_id(view);
    assert!(!engine.getter.getter_loader_views.contains(&view));
}

/// The first executable file mapping of `pid`: its path and the file
/// offset where that mapping starts.
fn executable_file_mapping(pid: u32) -> (String, u64) {
    let maps = std::fs::read_to_string(format!("/proc/{pid}/maps")).unwrap();
    maps.lines()
        .find_map(|line| {
            let fields: Vec<&str> = line.split_whitespace().collect();
            (fields.len() >= 6 && fields[1].contains('x') && fields[5].starts_with('/')).then(
                || {
                    (
                        fields[5].to_string(),
                        u64::from_str_radix(fields[2], 16).unwrap(),
                    )
                },
            )
        })
        .expect("an executable file mapping")
}

/// One sleeping member of a scanned cgroup and a manifest that names only a
/// getter in the member's executable: nothing is attached yet, and no loader
/// view is marked.
struct GetterOnly {
    engine: Engine,
    view: ProcessViewId,
    pid: u32,
    _sleeps: Vec<SystemScopeChildGuard>,
    _scope: tempfile::TempDir,
}

fn getter_only_scene() -> GetterOnly {
    let sleeps = e06_spawn_sleeps(1);
    let pids: Vec<u32> = sleeps.iter().map(|sleep| sleep.pid()).collect();
    let (mut engine, scope) = engine_over_cgroup_naming(&pids);
    engine.scheduler.set_tick_quantum_ns_for_test(u64::MAX);
    refresh_inventory_once(&mut engine);
    let view = engine.view_table.views[0].id();
    let pid = engine.view_table.views[0].pid();
    let (path, offset) = executable_file_mapping(pid);
    let (manifest, pins) = manifest_and_pins_for(&path);
    let mut manifest = with_getters(manifest, &[("C_GetFunctionList", 0, offset + 0x10)]);
    manifest.surfaces.clear();
    assert!(crate::manifest_input::is_getter_only(&manifest));
    let _ = engine.publish.pinned.absorb(pins);
    engine.inputs.manifests = vec![manifest];
    engine.inputs.manifest_ordinals = vec![0];
    GetterOnly {
        engine,
        view,
        pid,
        _sleeps: sleeps,
        _scope: scope,
    }
}

/// End to end through the tick: a dynamically linked process in a cgroup
/// scope maps an accepted getter manifest's object and owns no provider.
/// The first pass asks for its loader, the next scan arms it, and the
/// getter attaches under that loader context. A process that was running
/// at capture start and never returned from its hooked getter is named
/// at capture end (twin: a getter return clears it).
#[test]
fn a_gated_dynamic_getter_view_attaches_under_its_armed_loader() {
    let GetterOnly { mut engine, view, pid, _sleeps, _scope, .. } = getter_only_scene();
    engine.getter.startup_views.insert(view);
    assert!(engine.loader_arming_gated(view));

    let mut session = ScriptedSession::with_records([], 0);
    session.dynamic_attach_reports_added = true;
    engine.request_refresh(pid, None);
    refresh_inventory_with(&mut engine, &mut session);
    assert!(
        engine.getter.getter_loader_views.contains(&view),
        "the first pass asks for the getter view's loader"
    );
    assert!(engine.loader_registry.ids_for_view(view).is_empty());
    refresh_inventory_with(&mut engine, &mut session);
    let contexts = engine.loader_registry.ids_for_view(view);
    assert_eq!(contexts.len(), 1, "the next scan armed its loader");
    assert!(
        session
            .dynamic_export_links
            .iter()
            .any(|link| link.0 == contexts[0]),
        "the getter attached under the loader context: {:?}",
        session.dynamic_export_links
    );
    assert!(engine.manifest_getter_context_cached(view).is_none());
    assert!(engine.getter.getter_unreturned.contains(&view));

    let named = |engine: &Engine| {
        engine
            .publish.counters
            .object_skips
            .iter()
            .any(|skip| skip.reason == GETTER_NO_RETURN)
    };
    let mut returned = engine.getter.getter_unreturned.clone();
    engine.note_getter_return(pid, crate::attach::monotonic_ns().unwrap());
    assert!(engine.getter.getter_unreturned.is_empty(), "a return clears it");
    engine.settle_frame_deferrals_at_capture_end();
    assert!(!named(&engine));
    engine.getter.getter_unreturned.append(&mut returned);
    engine.settle_frame_deferrals_at_capture_end();
    assert!(
        named(&engine),
        "a startup view that never returned is named"
    );
}

/// The unreturned-getter cause is named only when the memory scan found
/// no file-backed table in the getter's program object: a scanned static
/// table already counts calls through a table fetched before the capture
/// (twin: the same view without its scanned table is named).
#[test]
fn an_unreturned_getter_with_a_scanned_table_names_nothing() {
    for scanned in [true, false] {
        let fixture = ScanManifestFixture::new();
        let (view, modules, pins, mut input) = same_object_scan_and_manifest(&fixture, 0x40);
        input.manifest = with_getters(input.manifest, &[("C_GetFunctionList", 0, 0x80)]);
        let id = view.id();
        let mut engine = discovered_from_inputs(vec![view], modules, pins, vec![input]);
        assert!(
            engine.publish.modules.iter().any(|module| module
                .scanned
                .tables
                .iter()
                .any(|table| !table.live_return))
        );
        if !scanned {
            for module in &mut engine.publish.modules {
                module.scanned.tables.clear();
            }
        }
        engine.getter.getter_unreturned.insert(id);
        engine.settle_frame_deferrals_at_capture_end();
        let named = engine
            .publish.counters
            .object_skips
            .iter()
            .any(|skip| skip.reason == GETTER_NO_RETURN);
        assert_eq!(named, !scanned, "scanned table present: {scanned}");
    }
}

/// A loader hit can map a manifest getter's object into a tracked
/// process; the record-path scan owes the view a getter pass, paid by a
/// tick without a rescan even when the tick has nothing else to do (twin:
/// without a getter manifest nothing settles).
#[test]
fn a_loader_record_scan_owes_a_getter_pass_when_getters_are_accepted() {
    for getters in [false, true] {
        let (_fixture, mut engine, _context, mut record, mut session) = armed_seed_route(1);
        record.announced_count = 0;
        if getters {
            accept_a_manifest_getter(&mut engine);
        }
        let pid = engine.view_table.views[0].pid();
        let view = engine.view_table.views[0].id();
        engine.refresh_queue.clear_for_test();
        apply_ordinary_batch(&mut engine, &mut session, vec![record]).unwrap();
        assert_eq!(engine.loader.loader_records_accepted, 1);
        // The batch's own tick pays the debt the record scan owed, although
        // a named-pid tick with no refresh request does nothing else.
        assert!(engine.getter.getter_pass_owed.is_empty(), "getters={getters}");
        assert_eq!(
            engine.getter.getter_sites_settled.contains(&view),
            getters,
            "getters={getters}: the owed getter pass ran"
        );
        // No rescan: it would retire the loader context with its deferred
        // scans (seen live as a named loader memory discovery loss).
        assert!(
            !engine.refresh_queue.contains_key(&pid),
            "getters={getters}"
        );
        // A debt a spent frame carried over is paid by a later quiet tick.
        engine.getter.getter_sites_settled.remove(&view);
        engine.getter.getter_pass_owed.insert(view);
        refresh_inventory_with(&mut engine, &mut session);
        assert!(engine.getter.getter_pass_owed.is_empty(), "getters={getters}");
        assert_eq!(
            engine.getter.getter_sites_settled.contains(&view),
            getters,
            "getters={getters}: the owed pass ran on the quiet tick"
        );
        assert!(
            !engine.refresh_queue.contains_key(&pid),
            "getters={getters}"
        );
        engine.getter.getter_pass_owed.insert(view);
        engine.release_view_id(view);
        assert!(
            engine.getter.getter_pass_owed.is_empty(),
            "release clears the debt"
        );
    }
}

/// A scope tick with nothing removed, refreshed or new still runs an owed
/// getter pass; without getters accepted there is nothing to settle.
#[test]
fn a_quiet_scope_tick_runs_an_owed_getter_pass() {
    for getters in [false, true] {
        let sleeps = e06_spawn_sleeps(1);
        let pids: Vec<u32> = sleeps.iter().map(|sleep| sleep.pid()).collect();
        let (mut engine, _scope) = engine_over_cgroup_naming(&pids);
        engine.scheduler.set_tick_quantum_ns_for_test(u64::MAX);
        refresh_inventory_once(&mut engine);
        let view = engine.view_table.views[0].id();
        engine.refresh_queue.clear_for_test();
        if getters {
            accept_a_manifest_getter(&mut engine);
        }
        assert!(!engine.getter.getter_sites_settled.contains(&view));
        engine.getter.getter_pass_owed.insert(view);
        refresh_inventory_once(&mut engine);
        assert!(engine.getter.getter_pass_owed.is_empty(), "getters={getters}");
        assert_eq!(
            engine.getter.getter_sites_settled.contains(&view),
            getters,
            "getters={getters}"
        );
    }
}

/// A kept slot that shares an attach group with retired ones has no
/// narrowed ended-pid proof: the ended original's whole proof detaches the
/// group with no new physical gap, and the candidate deactivates the kept
/// slot with it, so no slot stays active without a link.
#[test]
fn an_ended_pid_retirement_keeping_a_grouped_slot_deactivates_it() {
    let (mut fixture, mut engine, mut session) = continuity_route();
    session
        .pid_continuity
        .as_ref()
        .unwrap()
        .borrow_mut()
        .group_all();
    let slots = engine.publish.plan.slots.clone();
    assert!(
        slots.len() >= 2,
        "the route needs a kept and a retired slot"
    );
    let kept = slots[0].index;
    let retired = slots[1..].to_vec();
    fixture.child.kill().unwrap();
    fixture.child.wait().unwrap();
    let owner = engine.view_table.views.remove(0);
    assert!(
        session
            .prepare_ended_pid_retirement(&owner, &retired)
            .is_none(),
        "premise: a grouped subset has no narrowed proof"
    );
    let proof = session
        .prepare_ended_pid_retirement(&owner, &slots)
        .unwrap();
    let ended = PendingEndedPidRetirement { owner, proof };
    let mut plan = engine.publish.plan.clone();
    for slot in &retired {
        plan.deactivate(slot.index);
    }
    assert!(plan.is_active(kept));
    let candidate = LiveCandidate {
        pinned: std::mem::replace(&mut engine.publish.pinned, PinnedObjects::empty()),
        modules: Vec::new(),
        plan,
        delta: plan::AttachDelta {
            new: Vec::new(),
            replace: Vec::new(),
            retire: retired,
        },
        views: BTreeSet::new(),
        corroboration: Vec::new(),
        manifest_fallbacks: Vec::new(),
        selection_claims: BTreeMap::new(),
        selection_tables: BTreeMap::new(),
        selection_admission: None,
        manifest_selection_admissions: Vec::new(),
        manifest_inventory_slots: BTreeMap::new(),
        loader_plan_proof: None,
        exec_preservations: Vec::new(),
        exec_completions: Vec::new(),
        asked_getters: BTreeSet::new(),
        built_by_full_rebuild: false,
        left_out: false,
        modules_unchanged: false,
    };
    let outcome = engine
        .apply_candidate_with_ended(
            &mut session,
            candidate,
            &mut true,
            true,
            &[],
            Some(&ended),
            None,
        )
        .unwrap();
    assert!(!outcome.detach_failed);
    assert_eq!(
        engine.publish.plan.active_slot_count(),
        0,
        "the kept grouped slot is deactivated with the whole proof"
    );
    assert!(
        session
            .pid_continuity
            .as_ref()
            .unwrap()
            .borrow()
            .identities()
            .is_empty(),
        "the whole group detached"
    );
    assert_eq!(session.physical_gap_summary().episodes, 0);
}
