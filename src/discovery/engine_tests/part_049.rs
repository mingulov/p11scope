
/// A split the probe does not render exactly is not a join: the miss stays,
/// and both pins resolve as before.
#[test]
fn manifest_join_keeps_the_miss_when_the_probe_refuses_the_split() {
    use crate::discovery::identity::test_fixture::{FakeSelfMappingProbe, PATH as PROVIDER_PATH};
    let (_dir, manifest, mut pinned, _maps_key, fd_key, _file) = split_manifest_join_fixture();
    assert_eq!(manifest_module_object(&manifest, &pinned), None);
    let manifest_before = pinned.id_for_path(PROVIDER_PATH);
    assert!(manifest_before.is_some());
    let mut budget = CaptureWorkBudget::default();
    let probe = FakeSelfMappingProbe::new(true, Some(fd_key));
    refile_recorded_aliases(&manifest, &mut pinned, &mut budget, &probe);
    assert_eq!(
        manifest_module_object(&manifest, &pinned),
        None,
        "a split the probe renders elsewhere stays a miss"
    );
    assert_eq!(
        pinned.id_for_path(PROVIDER_PATH),
        manifest_before,
        "a refused re-filing leaves the pins untouched"
    );
}

/// The pre-6.8 overlayfs pre-arm join, forged: a scan pin filed under the
/// maps/backing key and a pre-arm pin for the same file under the opened
/// fd's overlay key, as `pin_scanned_object` and `pin_prearm_objects` file
/// them. The pre-arm pin carries the pin-time probe's maps rendering, and
/// both pins are backed by one real file.
fn split_prearm_join_fixture() -> (
    tempfile::TempDir,
    ScannedModule,
    PinnedObjects,
    PrearmInput,
    scopekit_procfs::maps::ObjectKey,
    scopekit_procfs::maps::ObjectKey,
) {
    use crate::discovery::identity::test_fixture::{
        PATH as PROVIDER_PATH, split_prearm_pin, split_scan_pin,
    };
    let dir = tempfile::tempdir().unwrap();
    let file = overlay_backing_file(&dir, "provider.so");
    let maps_key = overlay_key(21);
    let fd_key = overlay_key(41);
    let module = overlay_module(maps_key);
    let mut scan = split_scan_pin(maps_key, fd_key, OVERLAY_SHA, 1);
    overlay_reback(&mut scan, &file);
    own_all_raws(&mut scan);
    let mut prearm_pins = split_prearm_pin(fd_key, maps_key, OVERLAY_SHA, 1);
    overlay_reback(&mut prearm_pins, &file);
    let prearm = PrearmInput {
        pins: prearm_pins.clone(),
        inputs: vec![PrearmPinnedInput {
            path: PROVIDER_PATH.to_string(),
            opened_at: Some(PROVIDER_PATH.into()),
            led_elsewhere: crate::discovery::identity::LedElsewhere::No,
            changed_copy: false,
            key: fd_key,
            proved: vec![("C_Initialize".to_string(), 0x1000)],
            non_executable: Vec::new(),
        }],
    };
    (dir, module, scan, prearm, maps_key, fd_key)
}

/// On a pre-6.8 overlay split the scan and the `--prearm-module` pin of one
/// provider file must resolve to one provider with both sources, exactly as
/// on >= 6.8 where the maps/fd identity agrees and the two collapse at
/// absorb. Today the two objects keep converging timing keys into
/// `bind_plan_module_ids`, which bails before the capture is ready.
#[test]
fn scan_and_prearm_for_one_split_file_build_one_provider() {
    use crate::discovery::identity::test_fixture::PATH as PROVIDER_PATH;
    let (_dir, module, scan_pins, prearm, maps_key, fd_key) = split_prearm_join_fixture();
    let view = module.view;
    let mut discovered = lifecycle_discovered(Vec::new());
    discovered.view_table.scan_inputs.insert(
        view,
        ScanInput {
            modules: vec![module],
            pins: scan_pins,
            counters: DiscoveryCounters::default(),
        },
    );
    discovered.inputs.prearm_input = Some(prearm);
    match rebuild_discovered(&mut discovered) {
        Ok(()) => {}
        Err(error) => panic!("expected one merged provider, rebuild bailed: {error:#}"),
    }
    assert_eq!(
        discovered.publish.plan.modules.len(),
        1,
        "scan and pre-arm of one file plan one provider"
    );
    assert_eq!(discovered.publish.plan.modules[0].source, "scan+prearm");
    assert!(
        discovered.publish.plan.modules[0].corroborated,
        "two independent sources describing one object agree"
    );
    let object = discovered.publish.plan.modules[0].object;
    assert_eq!(
        discovered.publish.pinned.summary(object).unwrap().key,
        maps_key,
        "the scan pin's maps key stays canonical downstream"
    );
    assert_eq!(
        discovered.publish.pinned.sources(object),
        vec!["scan", "prearm"],
        "the re-filed pin carries both authorities, as on >= 6.8"
    );
    assert_eq!(
        discovered.publish.pinned.id_for_prearm(fd_key, PROVIDER_PATH),
        Some(object),
        "the pre-arm alias resolves to the scan pin under its own key"
    );
}

/// The live twin of the initial-build join: pre-armed before any mapping,
/// then the target maps the file on a pre-6.8 overlay split. The live
/// candidate must join the late scan pin onto the pre-arm pin instead of
/// bailing on two objects with converging timing keys.
#[test]
fn live_scan_for_a_prearmed_split_file_joins_one_provider() {
    let (_dir, module, scan_pins, prearm, maps_key, _fd_key) = split_prearm_join_fixture();
    let mut discovered = lifecycle_discovered(Vec::new());
    discovered.inputs.prearm_input = Some(prearm);
    rebuild_discovered(&mut discovered).unwrap();
    assert_eq!(
        discovered.publish.plan.modules.len(),
        1,
        "pre-arm alone plans its provider before any mapping"
    );
    let mut candidate_pins = discovered.publish.pinned.clone();
    let absorbed = candidate_pins.absorb(scan_pins);
    assert!(
        absorbed.is_empty(),
        "the late scan pin files without ambiguity: {absorbed:?}"
    );
    let candidate = match discovered.live_candidate(candidate_pins, vec![module], Vec::new()) {
        Ok(candidate) => candidate,
        Err(error) => panic!("expected one joined provider, live rebuild bailed: {error:#}"),
    };
    assert_eq!(
        candidate.plan.modules.len(),
        1,
        "the late scan and the pre-arm plan one provider"
    );
    assert_eq!(candidate.plan.modules[0].source, "scan+prearm");
    let object = candidate.plan.modules[0].object;
    assert_eq!(
        candidate.pinned.summary(object).unwrap().key,
        maps_key,
        "the scan pin's maps key stays canonical downstream"
    );
    assert_eq!(
        candidate.pinned.sources(object),
        vec!["scan", "prearm"],
        "the joined pin carries both authorities, as on >= 6.8"
    );
}

/// Characterization twin: two genuinely distinct files with identical bytes
/// keep today's behavior — two providers, no join. The split re-filing must
/// never merge on digest alone.
#[test]
fn scan_and_prearm_for_distinct_same_content_files_keep_two_providers() {
    use crate::discovery::identity::test_fixture::{
        INODE, PATH as PROVIDER_PATH, split_prearm_pin, split_scan_pin,
    };
    let dir = tempfile::tempdir().unwrap();
    let scan_file = overlay_backing_file(&dir, "provider.so");
    let prearm_file = overlay_backing_file(&dir, "other.so");
    let maps_key = overlay_key(21);
    let fd_key = overlay_key(41);
    // A different file with the same bytes: its own inode under both the
    // maps rendering and the opened fd.
    let other_inode = INODE + 1;
    let other_maps_key = scopekit_procfs::maps::ObjectKey {
        device: maps_key.device,
        inode: other_inode,
    };
    let other_fd_key = scopekit_procfs::maps::ObjectKey {
        device: Device {
            major: 0,
            minor: 41,
        },
        inode: other_inode,
    };
    assert_ne!(fd_key, other_fd_key);
    let module = overlay_module(maps_key);
    let mut scan = split_scan_pin(maps_key, fd_key, OVERLAY_SHA, 1);
    overlay_reback(&mut scan, &scan_file);
    own_all_raws(&mut scan);
    let mut prearm_pins = split_prearm_pin(other_fd_key, other_maps_key, OVERLAY_SHA, 1);
    overlay_reback(&mut prearm_pins, &prearm_file);
    let view = module.view;
    let mut discovered = lifecycle_discovered(Vec::new());
    discovered.view_table.scan_inputs.insert(
        view,
        ScanInput {
            modules: vec![module],
            pins: scan,
            counters: DiscoveryCounters::default(),
        },
    );
    discovered.inputs.prearm_input = Some(PrearmInput {
        pins: prearm_pins.clone(),
        inputs: vec![PrearmPinnedInput {
            path: PROVIDER_PATH.to_string(),
            opened_at: Some(PROVIDER_PATH.into()),
            led_elsewhere: crate::discovery::identity::LedElsewhere::No,
            changed_copy: false,
            key: other_fd_key,
            proved: vec![("C_Initialize".to_string(), 0x1000)],
            non_executable: Vec::new(),
        }],
    });
    rebuild_discovered(&mut discovered).unwrap();
    assert_eq!(
        discovered.publish.plan.modules.len(),
        2,
        "distinct files plan distinct providers"
    );
    let mut sources: Vec<&str> = discovered
        .publish.plan
        .modules
        .iter()
        .map(|module| module.source)
        .collect();
    sources.sort_unstable();
    assert_eq!(sources, vec!["prearm", "scan"]);
    let scan_object = discovered.publish.modules[0].object;
    let prearm_object = discovered
        .publish.pinned
        .id_for_prearm(other_fd_key, PROVIDER_PATH)
        .expect("the pre-arm alias keeps resolving");
    assert_ne!(
        scan_object, prearm_object,
        "a distinct file never joins the scan pin"
    );
}

/// On pre-6.8 the split pre-arm alias re-files onto its scan pin, so the
/// engine merge, plan lowering and every per-function join resolve one
/// provider exactly as on >= 6.8.
#[test]
fn prearm_join_refiles_a_pre68_overlay_split_onto_its_scan_pin() {
    use crate::discovery::identity::test_fixture::{
        PATH as PROVIDER_PATH, split_prearm_pin, split_scan_pin,
    };
    let dir = tempfile::tempdir().unwrap();
    let file = overlay_backing_file(&dir, "provider.so");
    let maps_key = overlay_key(21);
    let fd_key = overlay_key(41);
    let mut scan = split_scan_pin(maps_key, fd_key, OVERLAY_SHA, 1);
    overlay_reback(&mut scan, &file);
    own_all_raws(&mut scan);
    let mut prearm = split_prearm_pin(fd_key, maps_key, OVERLAY_SHA, 1);
    overlay_reback(&mut prearm, &file);
    own_all_raws(&mut prearm);
    let mut pinned = scan;
    assert!(pinned.absorb(prearm).is_empty());
    let module = overlay_module(maps_key);
    let scan_id = pinned
        .id_for_scanned(&module, maps_key, PROVIDER_PATH)
        .expect("the scan pin files under the maps key");
    assert_ne!(
        pinned.id_for_prearm(fd_key, PROVIDER_PATH),
        Some(scan_id),
        "the split files two objects"
    );
    pinned.refile_split_prearm_alias(PROVIDER_PATH);
    assert_eq!(
        pinned.id_for_prearm(fd_key, PROVIDER_PATH),
        Some(scan_id),
        "the re-filed alias resolves to the scan pin under its own key"
    );
    assert_eq!(
        pinned.summary(scan_id).unwrap().key,
        maps_key,
        "the scan pin's maps key stays canonical downstream"
    );
    assert_eq!(
        pinned.sources(scan_id),
        vec!["scan", "prearm"],
        "the re-filed pin carries both authorities, as on >= 6.8"
    );
    assert_eq!(
        pinned.id_for_path(PROVIDER_PATH),
        Some(scan_id),
        "one alias names the provider after re-filing"
    );
    assert_eq!(pinned.pinned().count(), 1, "one object survives the join");
}

/// The >= 6.8 shape needs no re-filing: maps and fd agree, so the absorb
/// already merged the pre-arm alias onto the scan pin, and the re-file is
/// a no-op that leaves the joined pins untouched.
#[test]
fn prearm_join_is_a_noop_once_the_alias_shares_its_scan_pin() {
    use crate::discovery::identity::test_fixture::{
        PATH as PROVIDER_PATH, prearm_pin, split_scan_pin,
    };
    let key = overlay_key(21);
    let scan = split_scan_pin(key, key, OVERLAY_SHA, 1);
    let prearm = prearm_pin(key, OVERLAY_SHA, 1);
    let mut pinned = scan;
    assert!(pinned.absorb(prearm).is_empty());
    let joined = pinned
        .id_for_prearm(key, PROVIDER_PATH)
        .expect("the absorb joins the agreeing alias");
    assert_eq!(pinned.sources(joined), vec!["scan", "prearm"]);
    assert_eq!(pinned.pinned().count(), 1);
    pinned.refile_split_prearm_alias(PROVIDER_PATH);
    assert_eq!(
        pinned.id_for_prearm(key, PROVIDER_PATH),
        Some(joined),
        "an already-joined alias never moves"
    );
    assert_eq!(pinned.sources(joined), vec!["scan", "prearm"]);
    assert_eq!(pinned.pinned().count(), 1);
}

/// A manifest alias may share the fd-keyed entry with the pre-arm alias.
/// The manifest twin refuses a shared entry, so the engine re-files
/// pre-arm first; then both aliases share one scan pin.
#[test]
fn prearm_and_manifest_aliases_share_one_scan_pin_after_split_refiling() {
    use crate::discovery::identity::test_fixture::{
        FakeSelfMappingProbe, PATH as PROVIDER_PATH, split_prearm_pin,
    };
    let (_dir, manifest, mut pinned, maps_key, fd_key, file) = split_manifest_join_fixture();
    let mut prearm = split_prearm_pin(fd_key, maps_key, OVERLAY_SHA, 1);
    // The pre-arm half is the same file as the scan/manifest halves, so it
    // shares their backing file (and pin-time device), as in production.
    overlay_reback(&mut prearm, &file);
    assert!(pinned.absorb(prearm).is_empty());
    let manifest_object = pinned
        .id_for_manifest(fd_key, PROVIDER_PATH)
        .expect("the manifest alias files under the fd key");
    assert_eq!(
        pinned.id_for_prearm(fd_key, PROVIDER_PATH),
        Some(manifest_object),
        "the pre-arm pin merges onto the manifest pin's fd-keyed entry"
    );
    // Manifest first refuses: the shared entry cannot retire either alias
    // alone. This pins why the engine re-files pre-arm first.
    let mut reversed = pinned.clone();
    let mut budget = CaptureWorkBudget::default();
    let probe = FakeSelfMappingProbe::new(true, Some(maps_key));
    refile_recorded_aliases(&manifest, &mut reversed, &mut budget, &probe);
    assert_eq!(
        manifest_module_object(&manifest, &reversed),
        None,
        "the shared entry refuses the manifest move"
    );
    assert_eq!(
        reversed.id_for_prearm(fd_key, PROVIDER_PATH),
        Some(manifest_object),
        "a refused re-filing leaves the pre-arm alias untouched"
    );
    // Pre-arm first joins all three aliases onto the scan pin.
    pinned.refile_split_prearm_alias(PROVIDER_PATH);
    refile_recorded_aliases(&manifest, &mut pinned, &mut budget, &probe);
    let found = manifest_module_object(&manifest, &pinned)
        .expect("the manifest alias joins after pre-arm moved");
    assert_eq!(
        pinned.id_for_prearm(fd_key, PROVIDER_PATH),
        Some(found),
        "both operator aliases resolve to the scan pin"
    );
    assert_eq!(
        pinned.sources(found),
        vec!["scan", "manifest", "prearm"],
        "the joined pin carries all three authorities"
    );
    assert_eq!(
        pinned.id_for_path(PROVIDER_PATH),
        Some(found),
        "one object names the provider after re-filing"
    );
    assert_eq!(pinned.pinned().count(), 1);
}

#[test]
fn loader_pin_collision_cannot_commit_a_plan_with_missing_pin_id() {
    let (plan, pins) = plan_with_pins(1, 0);
    assert!(candidate_identity_is_complete(&plan, &[], &pins));
    assert!(
        !candidate_identity_is_complete(&plan, &[], &PinnedObjects::empty()),
        "a collision-rejected ID cannot remain in an active plan"
    );
}

fn pin_test_module(view: &ProcessView, module: &ScannedModule) -> PinnedObjects {
    let mut budget = CaptureWorkBudget::new(ScanLimits {
        per_object_bytes: u64::MAX,
        total_bytes: u64::MAX,
    });
    let (mut pins, skipped) =
        pin_scanned_view_objects(view, std::slice::from_ref(module), &mut budget).unwrap();
    assert!(skipped.is_empty(), "{skipped:?}");
    // Synthetic entries use fake offsets; prove them so strict binds keep
    // working for engine-logic tests.
    pins.prove_scanned_entries_for_test(std::slice::from_ref(module));
    pins
}

/// Populated provider history over distinct real held files. The bytes and
/// asserted digests agree across files; the opened identities remain distinct.
struct LoaderPlanningFixture {
    dir: tempfile::TempDir,
    raw: Vec<ScannedModule>,
    provider_pins: PinnedObjects,
    loader: ScannedModule,
    loader_pins: PinnedObjects,
    local_loader: PinnedObjectId,
    warm_loader: ScannedModule,
    warm_loader_pins: PinnedObjects,
    local_warm_loader: PinnedObjectId,
}

impl LoaderPlanningFixture {
    fn new() -> Self {
        use crate::discovery::identity::test_fixture::real_scan_pin;
        let dir = tempfile::tempdir().unwrap();
        let mut raw = Vec::new();
        let mut provider_pins = PinnedObjects::empty();
        for (minor, name, count) in [
            (220, "provider.so", 3),
            (222, "peer.so", 3),
            (224, "refused.so", p11scope_ebpf_common::MAX_SLOTS + 1),
        ] {
            let path = dir.path().join(name);
            let _file = overlay_backing_file(&dir, name);
            let mut module = overlay_module(overlay_key(minor));
            module.path = path.display().to_string();
            module.tables[0].entries = overlay_entries(&module, first_offsets(count));
            let pins = real_scan_pin(&path, Some(module.key), minor + 1, OVERLAY_SHA);
            assert!(provider_pins.absorb(pins).is_empty());
            raw.push(module);
        }
        own_all_raws(&mut provider_pins);
        let make_loader = |minor, name, sha256| {
            let path = dir.path().join(name);
            let _file = overlay_backing_file(&dir, name);
            let mut loader = overlay_module(overlay_key(minor));
            loader.path = path.display().to_string();
            loader.tables.clear();
            loader.exports.clear();
            let mut pins = real_scan_pin(&path, Some(loader.key), minor + 1, sha256);
            // Production scans attach scan ownership at pin time; the live
            // rebind restores the scan pin layer from it, so the fixture
            // carries the same row or full-path ticks drop the loader view.
            record_scan_ownership(&mut pins, loader.view, loader.key, &loader.path);
            let (_, skips) = bind_scanned_modules(std::slice::from_ref(&loader), &mut pins);
            assert!(skips.is_empty());
            let local = pins
                .id_for_scanned(&loader, loader.key, &loader.path)
                .unwrap();
            (loader, pins, local)
        };
        let (loader, loader_pins, local_loader) = make_loader(221, "loader.so", "eeeeeeee");
        let (warm_loader, warm_loader_pins, local_warm_loader) =
            make_loader(226, "initial-loader.so", "ffffffff");
        // Synthetic entries use fake offsets; prove them so strict binds keep
        // working for engine-logic tests.
        provider_pins.prove_scanned_entries_for_test(&raw);
        Self {
            dir,
            raw,
            provider_pins,
            loader,
            loader_pins,
            local_loader,
            warm_loader,
            warm_loader_pins,
            local_warm_loader,
        }
    }

    fn engine(&self) -> Engine {
        let mut engine = self.cold_engine();
        self.warm(&mut engine);
        engine
    }

    fn warm(&self, engine: &mut Engine) {
        if !engine
            .view_table.views
            .iter()
            .any(|view| view.id() == self.warm_loader.view)
        {
            engine
                .view_table.views
                .push(ProcessView::open(self.warm_loader.view, std::process::id()).unwrap());
        }
        let before_plan = engine.publish.plan.clone();
        let before_discovery = engine.publish.discovery.clone();
        let (candidate, loader) = engine
            .loader_candidate(
                self.warm_loader.view,
                &self.warm_loader,
                &self.warm_loader_pins,
                self.local_warm_loader,
                Vec::new(),
            )
            .unwrap();
        assert!(loader.is_some());
        apply_loader_planning_candidate(engine, candidate);
        assert_eq!(engine.publish.plan, before_plan);
        assert_eq!(engine.publish.discovery, before_discovery);
    }

    fn cold_engine(&self) -> Engine {
        let mut pins = self.provider_pins.clone();
        let (modules, skips) = bind_scanned_modules(&self.raw, &mut pins);
        assert!(skips.is_empty());
        let mut engine = Engine::empty();
        engine.inputs.scope = Scope::System;
        engine.publish.plan = plan::build_from_sources_scoped(
            &modules,
            &[],
            &pins,
            false,
            plan::AdmissionScope::Shared,
            false,
        );
        engine.publish.pinned = pins;
        engine.publish.modules = modules;
        engine
            .publish.capture_facts
            .bind_plan_module_ids(&mut engine.publish.plan, &engine.publish.modules, &[], &engine.publish.pinned)
            .unwrap();
        for view in self
            .raw
            .iter()
            .map(|module| module.view)
            .chain([self.loader.view, self.warm_loader.view])
        {
            engine
                .view_table.views
                .push(ProcessView::open(view, std::process::id()).unwrap());
        }
        // A real consumed-EXEC refusal is historical input to both paired
        // engines: the 257th names a gone pid, so it is dropped with loss
        // (run-path R2).
        let mut pending = PendingViewRetirements::new();
        for offset in 0..=MAX_PENDING_REFRESH as u32 {
            engine.dispatch_lifecycle_record(
                &mut ScriptedSession::default(),
                &exec_record_for(FAKE_PID_FLOOR + offset),
                &mut pending,
            );
        }
        engine.refresh_queue.clear_for_test();
        engine.publish_current_capture_facts().unwrap();
        // Settle through the ordinary candidate transaction before measuring
        // loader-only work; projection alone does not populate every planning
        // input of this manually constructed initial provider plan.
        let raw = engine
            .publish.modules
            .iter()
            .map(|module| module.scanned.clone())
            .collect();
        let candidate = engine
            .live_candidate(engine.publish.pinned.clone(), raw, Vec::new())
            .unwrap();
        apply_loader_planning_candidate(&mut engine, candidate);
        assert_eq!(engine.publish.plan.active_slot_count(), 6);
        assert_eq!(engine.publish.discovery.modules.len(), 2);
        assert_eq!(engine.publish.discovery.modules_skipped.len(), 1);
        assert_eq!(engine.intake.discovery_truncated, 1);
        assert!(
            engine
                .publish.counters
                .object_skips
                .iter()
                .any(|skip| skip.subject == "live discovery refresh"
                    && skip.reason == super::REFRESH_QUEUE_DROPPED_REASON),
            "the refusal history rides the dropped row"
        );
        engine
    }

    fn candidate(&self, engine: &mut Engine, full: bool) -> (LiveCandidate, PinnedObjectId) {
        let (candidate, loader) = if full {
            let mut pins = engine.publish.pinned.clone();
            let skips = pins.absorb(self.loader_pins.clone());
            assert!(skips.is_empty());
            let raw = engine
                .publish.modules
                .iter()
                .map(|module| module.scanned.clone())
                .collect();
            let mut candidate = engine.live_candidate(pins, raw, skips).unwrap();
            candidate.views.insert(self.loader.view);
            let loader =
                candidate
                    .pinned
                    .id_for_scanned(&self.loader, self.loader.key, &self.loader.path);
            (candidate, loader)
        } else {
            engine
                .loader_candidate(
                    self.loader.view,
                    &self.loader,
                    &self.loader_pins,
                    self.local_loader,
                    Vec::new(),
                )
                .unwrap()
        };
        let loader = loader.expect("the exact loader pin survives");
        assert!(
            self.loader_pins
                .exactly_matches(self.local_loader, &candidate.pinned, loader)
        );
        (candidate, loader)
    }
}

fn loader_planning_operation_counts(engine: &Engine) -> (u64, u64) {
    let count = |name| {
        engine
            .stage_timings()
            .ops()
            .iter()
            .find(|(op, _, _)| *op == name)
            .map_or(0, |(_, _, count)| *count)
    };
    (count("bind_live_modules"), count("rebuild_live_plan"))
}

fn apply_loader_planning_candidate(engine: &mut Engine, candidate: LiveCandidate) -> ApplyOutcome {
    let mut additions_allowed = true;
    let outcome = engine
        .apply_candidate(
            &mut ScriptedSession::default(),
            candidate,
            &mut additions_allowed,
            false,
            &[],
        )
        .unwrap();
    assert_eq!(outcome.disposition, ApplyDisposition::Accepted);
    assert!(additions_allowed);
    outcome
}

fn assert_loader_planning_evidence_equal(left: &Engine, right: &Engine) {
    assert_eq!(left.publish.plan, right.publish.plan);
    assert_eq!(
        serde_json::to_value(&left.publish.discovery).unwrap(),
        serde_json::to_value(&right.publish.discovery).unwrap()
    );
    assert_eq!(left.interface_selection(), right.interface_selection());
    assert_eq!(left.publish.counters.corroboration, right.publish.counters.corroboration);
    assert_eq!(
        left.publish.counters.manifest_fallbacks,
        right.publish.counters.manifest_fallbacks
    );
    assert_eq!(left.selection.selection_claims, right.selection.selection_claims);
    assert_eq!(left.selection.selection_tables, right.selection.selection_tables);
    assert_eq!(left.intake.discovery_truncated, right.intake.discovery_truncated);
    assert_eq!(
        left.newcomer.newcomer_ages.dropped_unknown,
        right.newcomer.newcomer_ages.dropped_unknown
    );
    assert_eq!(
        left.publish.capture_facts.history.decoded,
        right.publish.capture_facts.history.decoded
    );
    assert_eq!(left.publish.modules, right.publish.modules);
    assert_eq!(left.publish.pinned.pinned().count(), right.publish.pinned.pinned().count());
    for pin in left.publish.pinned.pinned() {
        assert!(left.publish.pinned.exactly_matches(pin.id, &right.publish.pinned, pin.id));
        assert_eq!(left.publish.pinned.sources(pin.id), right.publish.pinned.sources(pin.id));
        assert!(std::sync::Arc::ptr_eq(
            &left.publish.pinned.file_for(pin.id).unwrap(),
            &right.publish.pinned.file_for(pin.id).unwrap()
        ));
    }
}

#[test]
fn loader_pin_reuse_uses_full_path_before_stationary_warmup() {
    let fixture = LoaderPlanningFixture::new();
    let mut engine = fixture.cold_engine();
    let mut reference = fixture.cold_engine();
    let old_plan = engine.publish.plan.clone();
    let before = loader_planning_operation_counts(&engine);
    let (candidate, _) = fixture.candidate(&mut engine, false);
    let (full, _) = fixture.candidate(&mut reference, true);
    let outcome = apply_loader_planning_candidate(&mut engine, candidate);
    let full_outcome = apply_loader_planning_candidate(&mut reference, full);
    assert_eq!(outcome.changed, full_outcome.changed);
    assert_eq!(engine.publish.plan, old_plan);
    assert_loader_planning_evidence_equal(&engine, &reference);
    assert_eq!(
        loader_planning_operation_counts(&engine),
        (before.0 + 1, before.1 + 1)
    );
}

#[test]
fn loader_pin_reuse_carries_one_stationary_snapshot_across_applies() {
    let fixture = LoaderPlanningFixture::new();
    let mut engine = fixture.engine();
    let mut reference = fixture.engine();
    let before = loader_planning_operation_counts(&engine);
    for _ in 0..3 {
        let (candidate, _) = fixture.candidate(&mut engine, false);
        let (full, _) = fixture.candidate(&mut reference, true);
        let outcome = apply_loader_planning_candidate(&mut engine, candidate);
        let full_outcome = apply_loader_planning_candidate(&mut reference, full);
        assert_eq!(outcome.changed, full_outcome.changed);
        assert_loader_planning_evidence_equal(&engine, &reference);
        let cache = engine.publish.loader_plan_cache.as_ref().unwrap();
        assert_eq!(cache.revision, engine.publish.published_facts_revision);
        assert_eq!(cache.plan.slots.len(), engine.publish.plan.slots.len());
        assert_eq!(cache.plan.surfaces.len(), 2);
        assert_eq!(engine.publish.plan.surfaces.len(), 3);
        assert_eq!(loader_planning_operation_counts(&engine), before);
    }
}

#[test]
fn loader_pin_reuse_invalidates_on_standalone_projection_and_failed_publication() {
    let fixture = LoaderPlanningFixture::new();
    for failed_publication in [false, true] {
        let mut engine = fixture.engine();
        assert!(engine.publish.loader_plan_cache.is_some());
        let revision = engine.publish.facts_revision;
        if failed_publication {
            // Reach the actual merge's manifest/ordinal preflight failure.
            engine.inputs.manifest_ordinals.push(0);
            assert!(engine.publish_current_capture_facts().is_err());
            engine.inputs.manifest_ordinals.clear();
        } else {
            engine.project_capture_facts();
        }
        assert_eq!(engine.publish.facts_revision, revision);
        assert_eq!(engine.publish.facts_revision, engine.publish.published_facts_revision);
        assert!(engine.publish.loader_plan_cache.is_none());
        let before = loader_planning_operation_counts(&engine);
        let (candidate, _) = fixture.candidate(&mut engine, false);
        apply_loader_planning_candidate(&mut engine, candidate);
        assert_eq!(
            loader_planning_operation_counts(&engine),
            (before.0 + 1, before.1 + 1)
        );
        assert!(engine.publish.loader_plan_cache.is_some());
        assert_eq!(engine.publish.plan.active_slot_count(), 6);
        assert_eq!(
            engine.intake.discovery_truncated, 1,
            "only the fixture's historical refusal"
        );
    }
}

#[test]
fn loader_pin_reuse_invalidates_on_full_planning_and_initial_rebuild() {
    let fixture = LoaderPlanningFixture::new();
    for initial_rebuild in [false, true] {
        let mut engine = fixture.engine();
        assert!(engine.publish.loader_plan_cache.is_some());
        if initial_rebuild {
            // The initial inventory inputs are empty in this live fixture.
            // Rebuilding replaces the provider input set before publication.
            rebuild_discovered(&mut engine).unwrap();
            assert!(engine.publish.modules.is_empty());
            assert_eq!(engine.publish.plan.active_slot_count(), 0);
        } else {
            engine
                .live_candidate(engine.publish.pinned.clone(), fixture.raw.clone(), Vec::new())
                .unwrap();
        }
        assert!(engine.publish.loader_plan_cache.is_none());
        let before = loader_planning_operation_counts(&engine);
        let (candidate, _) = fixture.candidate(&mut engine, false);
        assert!(candidate_identity_is_complete(
            &candidate.plan,
            &candidate.modules,
            &candidate.pinned
        ));
        assert_eq!(
            loader_planning_operation_counts(&engine),
            (before.0 + 1, before.1 + 1)
        );
    }
}

#[test]
fn loader_pin_reuse_does_not_carry_across_a_later_dirty_mutation() {
    let fixture = LoaderPlanningFixture::new();
    let mut engine = fixture.engine();
    engine.mark_partial("loader cache control", "repeated dirty input");
    engine.publish_current_capture_facts().unwrap();
    fixture.warm(&mut engine);
    assert!(engine.publish.loader_plan_cache.is_some());
    let published_plan = engine.publish.plan.clone();
    let discovery = engine.publish.discovery.clone();
    let before = loader_planning_operation_counts(&engine);
    let (candidate, _) = fixture.candidate(&mut engine, false);
    assert_eq!(loader_planning_operation_counts(&engine), before);

    // A repeated marker preserves final public fields but still follows a
    // genuine later mutation. Equality alone cannot carry the earlier proof.
    engine.mark_partial("loader cache control", "repeated dirty input");
    apply_loader_planning_candidate(&mut engine, candidate);
    assert_eq!(engine.publish.plan, published_plan);
    assert_eq!(engine.publish.discovery, discovery);
    assert!(engine.publish.loader_plan_cache.is_none());
    let (candidate, _) = fixture.candidate(&mut engine, false);
    apply_loader_planning_candidate(&mut engine, candidate);
    assert_eq!(
        loader_planning_operation_counts(&engine),
        (before.0 + 1, before.1 + 1)
    );
    assert!(engine.publish.loader_plan_cache.is_some());
}
