
/// The other way a derived conflict can be replaced rather than revoked.
/// Only three of the version-matrix provider's thirteen tables live in
/// file-backed data; the other ten are built at run time in `.bss`, so a
/// scan that differs early and agrees once more of the object is decoded
/// is reachable. The later agreement is the better reading of the module,
/// but it does not unsay that the two sources once decoded different
/// targets.
#[test]
fn a_derived_conflict_stays_counted_when_a_later_scan_agrees() {
    let fixture = ScanManifestFixture::new();
    let (view, modules, pins, input) = same_object_scan_and_manifest(&fixture, 0x80);
    let mut engine = discovered_from_inputs(vec![view], modules, pins, vec![input]);
    blinded_attach_time_corroboration(&mut engine);
    engine.publish_current_capture_facts().unwrap();
    assert_eq!(engine.publish.discovery.conflicts, 1);
    assert_eq!(engine.publish.discovery.modules[0].corroboration, vec!["conflict"]);
    // The same object, decoded again with the targets now agreeing.
    let (_, agreeing, agreeing_pins, agreeing_input) =
        same_object_scan_and_manifest(&fixture, 0x40);
    let agreed = discovered_from_inputs(
        vec![ProcessView::open(ProcessViewId::for_test(0), std::process::id()).unwrap()],
        agreeing,
        agreeing_pins,
        vec![agreeing_input],
    );
    engine.publish.plan = agreed.publish.plan;
    engine.publish.pinned = agreed.publish.pinned;
    engine.publish.modules = agreed.publish.modules;
    engine.inputs.manifests = agreed.inputs.manifests;
    engine.inputs.manifest_ordinals = agreed.inputs.manifest_ordinals;
    blinded_attach_time_corroboration(&mut engine);
    engine
        .publish.capture_facts
        .bind_plan_module_ids(
            &mut engine.publish.plan,
            &engine.publish.modules,
            &engine.inputs.manifests,
            &engine.publish.pinned,
        )
        .unwrap();
    engine.publish_current_capture_facts().unwrap();
    assert_eq!(
        engine.publish.discovery.modules[0].corroboration,
        vec!["agreed"],
        "the better-informed reading wins the module's own record"
    );
    assert_eq!(
        engine.publish.discovery.conflicts, 1,
        "a disagreement the capture really observed is never decremented"
    );
    assert_eq!(engine.publish.discovery.uncorroborated, 0);
}

/// The guard the re-derivation turns on: a provider the scan never reached
/// — the only source that ever described it is the manifest — is still
/// uncorroborated at capture end, and must stay that way.
#[test]
fn a_provider_the_scan_never_reached_stays_uncorroborated() {
    let fixture = ScanManifestFixture::new();
    let (_, modules, pins, input) = same_object_scan_and_manifest(&fixture, 0x80);
    let object = pins.pinned().next().unwrap();
    let manifest_only = pin_as_manifest_object(object.path);
    let owned = manifest_only.pinned().next().unwrap().id;
    assert_eq!(
        manifest_only.sources(owned),
        ["manifest"],
        "the fixture must have no scan alias"
    );
    let counters = DiscoveryCounters {
        uncorroborated: 1,
        corroboration: vec![([owned].into_iter().collect(), "uncorroborated")],
        ..DiscoveryCounters::default()
    };
    let reconciled = bind_scanned_modules(&modules, &mut pins.clone()).0;
    assert!(
        recorroborate_at_capture_end(
            &manifest_only,
            &reconciled,
            std::slice::from_ref(&input.manifest),
            &counters,
        )
        .is_empty(),
        "nothing is mapped in scope to corroborate against"
    );
}

#[test]
fn capture_facts_keep_each_accepted_manifest_ordinal_once() {
    let (_, pins) = pinned_owned_fixture();
    let summary = pins.pinned().next().unwrap();
    let path = summary.path.to_string();
    let sha256 = summary.sha256.to_string();
    let input = |name| ManifestInput {
        path: PathBuf::from(name),
        manifest: manifest_naming(&path, Some(sha256.clone())),
        pins: pin_as_manifest_object(&path),
        stale: Vec::new(),
    };
    let mut engine = lifecycle_discovered(Vec::new());
    engine.inputs.manifest_inputs = vec![input("first.json"), input("second.json")];
    rebuild_discovered(&mut engine).unwrap();
    engine.publish_current_capture_facts().unwrap();
    assert_eq!(engine.publish.plan.entries_seen, 2);
    assert_eq!(engine.publish.plan.surfaces.len(), 2);
    engine.publish_current_capture_facts().unwrap();
    assert_eq!(engine.publish.plan.entries_seen, 2, "one refresh does not recount");
    assert_eq!(
        engine.publish.plan.surfaces.len(),
        2,
        "one refresh does not duplicate"
    );
}

#[test]
fn capture_fact_proof_tombstones_block_later_positive_refresh() {
    let (mut engine, _, object, _) = engine_with_overlay(52);
    engine
        .publish.capture_facts
        .bind_plan_module_ids(&mut engine.publish.plan, &engine.publish.modules, &[], &engine.publish.pinned)
        .unwrap();
    let module = engine.publish.plan.modules[0].id;
    engine.publish.plan.modules[0].corroborated = true;
    engine.publish.counters.corroboration = vec![([object].into_iter().collect(), "agreed")];
    engine.publish.counters.manifest_fallbacks.push(ManifestFallback {
        manifest: 0,
        object: 0,
        reason: ManifestStaleReason::IdentityMismatch,
        replacement: object,
        proof: BoundFallbackProof {
            module: object,
            tables: Vec::new(),
            required_targets: BTreeMap::new(),
        },
    });
    engine.publish_current_capture_facts().unwrap();
    assert!(engine.publish.discovery.modules[0].corroborated);
    assert_eq!(engine.publish.discovery.manifest_object_fallbacks.len(), 1);
    engine
        .publish.capture_facts
        .invalidate_discovery_proofs([module], [(0, 0)]);
    engine.publish_current_capture_facts().unwrap();
    assert!(!engine.publish.discovery.modules[0].corroborated);
    assert_eq!(
        engine.publish.discovery.modules[0].corroboration,
        ["uncorroborated"]
    );
    assert!(engine.publish.discovery.manifest_object_fallbacks.is_empty());
}

/// The discovery module row carries the copy-up layer marker exactly
/// when its pinned object is the witness-proven pre-copy-up side of
/// the pair.
#[test]
fn discovery_row_marks_only_the_pre_copy_up_object() {
    let (plan, mut pins) = plan_with_pins(2, 0);
    let (plain, _) = discovery_evidence(
        &plan,
        &pins,
        &DiscoveryCounters::default(),
        &crate::prearm_module::PrearmState::empty(),
        &BTreeMap::new(),
    );
    assert_eq!(plain.modules.len(), 1);
    assert_eq!(plain.modules[0].layer, None);
    crate::discovery::identity::test_fixture::mark_pre_copy_up(&mut pins);
    let (marked, _) = discovery_evidence(
        &plan,
        &pins,
        &DiscoveryCounters::default(),
        &crate::prearm_module::PrearmState::empty(),
        &BTreeMap::new(),
    );
    assert_eq!(
        marked.modules[0].layer,
        Some(crate::render::ModuleLayer::PreCopyUp)
    );
}

/// A planned module whose pin vanished before evidence rendered
/// (file churn between planning and publication) files a named,
/// counted gap instead of panicking the live render path.
#[test]
fn discovery_evidence_without_a_pin_for_a_planned_object_files_a_gap() {
    let mut plan = plan_with(2, 0);
    // Distinct pinless objects and paths per slot, so each dropped
    // row files its own distinguishable gap.
    plan.slots[0].object_path = "/opt/p11-a.so".to_string();
    plan.slots[1].object = crate::discovery::identity::PinnedObjectId(43);
    plan.slots[1].object_path = "/opt/p11-b.so".to_string();
    let pins = crate::discovery::identity::PinnedObjects::empty();
    let (evidence, gaps) = discovery_evidence(
        &plan,
        &pins,
        &DiscoveryCounters::default(),
        &crate::prearm_module::PrearmState::empty(),
        &BTreeMap::new(),
    );
    assert!(
        evidence.modules.is_empty(),
        "an unrenderable module leaves no row: {:?}",
        evidence.modules
    );
    // Two slots + one module identity, all pinless: one named gap
    // each, in render order with exact text, so the loss is counted,
    // not just present.
    let reasons: Vec<(&str, &str)> = gaps
        .iter()
        .map(|gap| (gap.skip.subject.as_str(), gap.skip.reason.as_str()))
        .collect();
    assert_eq!(
        reasons,
        vec![
            (
                "planned provider object",
                "planned object '/opt/p11-a.so' lost its comparable pin before evidence rendered; its calls are unattributed",
            ),
            (
                "planned provider object",
                "planned object '/opt/p11-b.so' lost its comparable pin before evidence rendered; its calls are unattributed",
            ),
            (
                "planned provider object",
                "planned object '/opt/p11.so' lost its comparable pin before evidence rendered; its calls are unattributed",
            ),
        ],
        "every dropped row files its exact gap: {gaps:?}"
    );
}

/// Projection fold: a learned note under the fd key attaches to its
/// planned same-file scan row across the overlay split (first_loaded_by
/// set), instead of missing the row by key.
#[test]
fn discovery_evidence_folds_a_split_learned_note_onto_its_row() {
    let (engine, _, fd_key, _) = split_terminal_state();
    let learned = BTreeMap::from([(fd_key, split_note())]);
    let (evidence, _) = discovery_evidence(
        &engine.publish.plan,
        &engine.publish.pinned,
        &DiscoveryCounters::default(),
        &crate::prearm_module::PrearmState::empty(),
        &learned,
    );
    assert_eq!(evidence.modules.len(), 1);
    assert!(
        evidence.modules[0].first_loaded_by.is_some(),
        "the split note attaches to its same-file row"
    );
}

/// Projection refusal: a learned note under the adopted key with a
/// live divergent claimant never attaches to the projected row — the
/// exact projection consults the same identity authority as the
/// terminal. The refused note stays filed and publishes its gapped
/// record at terminal time instead of vanishing.
#[test]
fn discovery_evidence_refuses_an_exact_note_with_a_divergent_claimant() {
    use crate::discovery::identity::test_fixture::{
        PATH, SHA, backing_file, mark_pre_copy_up, overlay, reback, split_prearm_pin,
    };
    let fd_key = overlay(41);
    let dir = tempfile::tempdir().unwrap();
    let file = backing_file(&dir, "provider.so");
    let other = backing_file(&dir, "other.so");
    let mut pins = split_prearm_pin(fd_key, fd_key, SHA, 1);
    reback(&mut pins, &file);
    let e_id = pins.pinned().next().expect("the pin").id;
    let mut twin = split_prearm_pin(fd_key, fd_key, "deadbeef", 1);
    reback(&mut twin, &other);
    mark_pre_copy_up(&mut twin);
    assert!(pins.absorb(twin).is_empty());
    assert_eq!(
        pins.pinned().count(),
        2,
        "the divergent claimant pair-files beside the adopted pin"
    );
    let mut plan = plan_with(0, 0);
    plan.modules[0].object = e_id;
    plan.modules[0].key = fd_key;
    plan.modules[0].path = PATH.to_string();
    let learned = BTreeMap::from([(fd_key, split_note())]);
    let (evidence, _) = discovery_evidence(
        &plan,
        &pins,
        &DiscoveryCounters::default(),
        &crate::prearm_module::PrearmState::empty(),
        &learned,
    );
    assert_eq!(evidence.modules.len(), 1, "the adopted row projects");
    assert!(
        evidence.modules[0].first_loaded_by.is_none(),
        "a divergent exact-key claimant must not take the note"
    );
    // End to end: the refused note publishes its gapped record at
    // terminal time instead of vanishing.
    let mut engine = Engine::empty();
    engine.publish.pinned = pins;
    engine.publish.plan = plan;
    engine.learn.learned_notes = learned;
    engine.publish.discovery.modules = evidence.modules;
    engine.publish_terminal_learned_records();
    assert_eq!(
        engine.publish.discovery.modules.len(),
        2,
        "the refused note keeps its own record"
    );
    let ghost = &engine.publish.discovery.modules[1];
    assert!(
        ghost.first_loaded_by.is_some(),
        "the record carries the refused note"
    );
    assert!(
        ghost.skipped.iter().any(|skip| {
            skip.name == crate::render::LEARNED_SKIP_SUBJECT
                && skip.reason == crate::report_reasons::LEARNED_NOTE_AMBIGUOUS_REASON
        }),
        "the record names its ambiguity gap: {:?}",
        ghost.skipped
    );
}

/// Projection exact attach: a learned note under the adopted key
/// attaches to the planned row even though the scan object carries
/// no split proof — the exact arm needs no split to cross.
#[test]
fn discovery_evidence_attaches_an_exact_note_for_an_unproven_scan_object() {
    let (engine, scan_id, _, maps_key) = split_terminal_state();
    let learned = BTreeMap::from([(maps_key, split_note())]);
    let (evidence, _) = discovery_evidence(
        &engine.publish.plan,
        &engine.publish.pinned,
        &DiscoveryCounters::default(),
        &crate::prearm_module::PrearmState::empty(),
        &learned,
    );
    assert_eq!(evidence.modules.len(), 1, "the adopted row projects");
    assert!(
        evidence.modules[0].first_loaded_by.is_some(),
        "the exact note attaches without split proof"
    );
    assert_eq!(
        engine.publish.plan.modules[0].object, scan_id,
        "the test adopts the scan object"
    );
}

/// No-data-loss twin: a note for a genuinely different file never
/// attaches to the planned row.
#[test]
fn discovery_evidence_keeps_a_distinct_learned_note_off_the_row() {
    use crate::discovery::identity::test_fixture::{INODE, overlay};
    use scopekit_procfs::maps::ObjectKey;
    let (engine, _, _, _) = split_terminal_state();
    let other_fd_key = ObjectKey {
        device: overlay(41).device,
        inode: INODE + 1,
    };
    let learned = BTreeMap::from([(other_fd_key, split_note())]);
    let (evidence, _) = discovery_evidence(
        &engine.publish.plan,
        &engine.publish.pinned,
        &DiscoveryCounters::default(),
        &crate::prearm_module::PrearmState::empty(),
        &learned,
    );
    assert_eq!(evidence.modules.len(), 1);
    assert!(
        evidence.modules[0].first_loaded_by.is_none(),
        "a foreign note never attaches to the row"
    );
}

/// A planned slot whose object lost its pin drops from its module's
/// objects with a gap, while the module row itself still renders.
#[test]
fn discovery_evidence_without_a_pin_for_a_planned_slot_files_a_gap() {
    use crate::discovery::identity::test_fixture::pin_set;
    let key = ObjectKey {
        device: scopekit_procfs::maps::Device { major: 8, minor: 1 },
        inode: 42,
    };
    let pins = pin_set(&[(key, "sha-module", 7)], false);
    let module_id = pins.pinned().next().unwrap().id;
    let mut plan = plan_with(2, 0);
    plan.modules[0].object = module_id;
    plan.modules[0].key = key;
    plan.modules[0].path = "/opt/p11.so".to_string();
    // Slot 0 keeps a pin; slot 1 names an object the pin set lost.
    plan.slots[0].object = module_id;
    plan.slots[0].object_path = "/opt/p11.so".to_string();
    plan.slots[1].object = crate::discovery::identity::PinnedObjectId(424242);
    plan.slots[1].object_path = "/opt/p11-gone.so".to_string();
    let (evidence, gaps) = discovery_evidence(
        &plan,
        &pins,
        &DiscoveryCounters::default(),
        &crate::prearm_module::PrearmState::empty(),
        &BTreeMap::new(),
    );
    assert_eq!(evidence.modules.len(), 1, "the module row renders");
    assert!(
        evidence.modules[0]
            .objects
            .iter()
            .all(|object| object.path != "/opt/p11-gone.so"),
        "the pinless slot object leaves the row: {:?}",
        evidence.modules[0].objects
    );
    assert_eq!(
        gaps.iter()
            .map(|gap| (gap.skip.subject.as_str(), gap.skip.reason.as_str()))
            .collect::<Vec<_>>(),
        vec![(
            "planned provider object",
            "planned object '/opt/p11-gone.so' lost its comparable pin before evidence rendered; its calls are unattributed",
        )],
        "one exact gap for the one dropped object: {gaps:?}"
    );
}

/// A missing module pin drops pin-bearing slot rows too: each
/// dropped row files its own gap — the module gap plus one per
/// live slot object naming its path — so no rendered row vanishes
/// silently when its module cannot render.
#[test]
fn discovery_evidence_without_a_module_pin_gaps_its_live_slot_rows() {
    use crate::discovery::identity::test_fixture::pin_set;
    let key_a = ObjectKey {
        device: scopekit_procfs::maps::Device { major: 8, minor: 1 },
        inode: 42,
    };
    let key_b = ObjectKey {
        device: scopekit_procfs::maps::Device { major: 8, minor: 1 },
        inode: 43,
    };
    let pins = pin_set(&[(key_a, "sha-a", 7), (key_b, "sha-b", 7)], false);
    let mut ids = pins.pinned().map(|pin| pin.id);
    let (id_a, id_b) = (ids.next().unwrap(), ids.next().unwrap());
    let mut plan = plan_with(2, 0);
    plan.modules[0].object = crate::discovery::identity::PinnedObjectId(424242);
    plan.modules[0].path = "/opt/p11.so".to_string();
    plan.slots[0].object = id_a;
    plan.slots[0].object_path = "/opt/p11-a.so".to_string();
    plan.slots[1].object = id_b;
    plan.slots[1].object_path = "/opt/p11-b.so".to_string();
    let (evidence, gaps) = discovery_evidence(
        &plan,
        &pins,
        &DiscoveryCounters::default(),
        &crate::prearm_module::PrearmState::empty(),
        &BTreeMap::new(),
    );
    assert!(
        evidence.modules.is_empty(),
        "an unrenderable module leaves no row: {:?}",
        evidence.modules
    );
    let reasons: Vec<(&str, &str)> = gaps
        .iter()
        .map(|gap| (gap.skip.subject.as_str(), gap.skip.reason.as_str()))
        .collect();
    assert_eq!(
        reasons,
        vec![
            (
                "planned provider object",
                "planned slot object '/opt/p11-a.so' dropped with its unrenderable module; its calls are unattributed",
            ),
            (
                "planned provider object",
                "planned slot object '/opt/p11-b.so' dropped with its unrenderable module; its calls are unattributed",
            ),
            (
                "planned provider object",
                "planned object '/opt/p11.so' lost its comparable pin before evidence rendered; its calls are unattributed",
            ),
        ],
        "the module gap plus one gap per dropped live slot row: {gaps:?}"
    );
}

/// A manifest fallback whose replacement pin is gone files a named
/// gap instead of silently dropping its row; rendered rows plus gaps
/// still cover every fallback. Fails while the arm skips pinless
/// replacements.
#[test]
fn missing_fallback_replacement_files_a_named_gap() {
    use crate::discovery::identity::test_fixture::pin_set;
    let key_plan = ObjectKey {
        device: scopekit_procfs::maps::Device { major: 8, minor: 1 },
        inode: 42,
    };
    let key_repl = ObjectKey {
        device: scopekit_procfs::maps::Device { major: 8, minor: 1 },
        inode: 43,
    };
    let mut pins = pin_set(
        &[(key_plan, "sha-plan", 7), (key_repl, "sha-repl", 7)],
        false,
    );
    let ids: Vec<_> = pins.pinned().map(|pin| pin.id).collect();
    let (plan_id, replacement) = (ids[0], ids[1]);
    let mut plan = plan_with(2, 0);
    plan.modules[0].object = plan_id;
    for slot in &mut plan.slots {
        slot.object = plan_id;
    }
    let mut counters = DiscoveryCounters::default();
    counters.manifest_fallbacks.push(ManifestFallback {
        manifest: 0,
        object: 3,
        reason: ManifestStaleReason::IdentityMismatch,
        replacement,
        proof: BoundFallbackProof {
            module: replacement,
            tables: Vec::new(),
            required_targets: BTreeMap::new(),
        },
    });
    // Control: the pinned replacement renders its row with no gap.
    let (evidence, gaps) = discovery_evidence(
        &plan,
        &pins,
        &counters,
        &crate::prearm_module::PrearmState::empty(),
        &BTreeMap::new(),
    );
    assert_eq!(evidence.manifest_object_fallbacks.len(), 1);
    assert!(gaps.is_empty(), "no gap while pinned: {gaps:?}");
    // Fault: the replacement pin is lost after the retain filters.
    pins.remove_pin_for_test(replacement);
    let (evidence, gaps) = discovery_evidence(
        &plan,
        &pins,
        &counters,
        &crate::prearm_module::PrearmState::empty(),
        &BTreeMap::new(),
    );
    assert!(
        evidence.manifest_object_fallbacks.is_empty(),
        "the pinless row cannot render"
    );
    let reasons: Vec<(&str, &str)> = gaps
        .iter()
        .map(|gap| (gap.skip.subject.as_str(), gap.skip.reason.as_str()))
        .collect();
    assert_eq!(
        reasons,
        vec![(
            "manifest object fallback",
            "manifest 0 object 3 lost its replacement pin before evidence rendered; the fallback row is unattributed",
        )],
        "one named gap names the lost replacement: {gaps:?}"
    );
}

/// Pin loss degrades at render instead of refusing the merge: a
/// planned module or active slot object without a pin still
/// resolves, and the evidence carries a named gap for the dropped
/// rows while the other modules publish. Fails while the resolve
/// refuses pinless plan objects.
#[test]
fn resolve_merge_inputs_accepts_pinless_plan_objects() {
    use crate::discovery::identity::test_fixture::pin_set;
    let key = ObjectKey {
        device: scopekit_procfs::maps::Device { major: 8, minor: 1 },
        inode: 42,
    };
    let pins = pin_set(&[(key, "sha-module", 7)], false);
    let present = pins.pinned().next().unwrap().id;
    let missing = crate::discovery::identity::PinnedObjectId(424242);
    let facts = CaptureFacts::default();
    // Module identity without a pin resolves; the render gaps it.
    let mut plan = plan_with(2, 0);
    plan.modules[0].object = missing;
    plan.modules[0].path = "/opt/p11.so".to_string();
    plan.slots[0].object = present;
    plan.slots[1].object = present;
    facts
        .resolve_merge_inputs(&plan, &pins, &[], &[], &[])
        .expect("a pinless module resolves for degraded render");
    // Active slot object without a pin resolves too.
    plan.modules[0].object = present;
    plan.slots[1].object = missing;
    plan.slots[1].object_path = "/opt/p11-gone.so".to_string();
    facts
        .resolve_merge_inputs(&plan, &pins, &[], &[], &[])
        .expect("a pinless slot resolves for degraded render");
    // Complete pins still pass.
    plan.slots[1].object = present;
    facts
        .resolve_merge_inputs(&plan, &pins, &[], &[], &[])
        .expect("complete pins resolve");
}

#[test]
fn discovery_pair_rows_share_the_merge_view_key() {
    // Both rows of a witness-proven copy-up pair publish the merge
    // path and the shared merge-view key; each row's sha256 is its
    // own file's digest and only the lower row carries the layer
    // marker — digest and layer tell the two rows apart
    // (observed-profile-v3 copy-up section).
    use crate::discovery::identity::test_fixture::{mark_pre_copy_up, pin_set, repath_single_pin};
    let key = ObjectKey {
        device: scopekit_procfs::maps::Device {
            major: 0,
            minor: 140,
        },
        inode: 100,
    };
    let merge = "/merged/libsofthsm2.so";
    let mut upper = pin_set(&[(key, "sha-u", 1)], false);
    let mut lower = pin_set(&[(key, "sha-l", 2)], false);
    mark_pre_copy_up(&mut lower);
    repath_single_pin(&mut upper, merge);
    repath_single_pin(&mut lower, merge);
    let mut pins = crate::discovery::identity::PinnedObjects::empty();
    assert!(pins.absorb(upper).is_empty());
    assert!(pins.absorb(lower).is_empty());
    assert_eq!(pins.pinned().count(), 2);
    let upper_id = pins.pinned().find(|pin| pin.sha256 == "sha-u").unwrap().id;
    let lower_id = pins.pinned().find(|pin| pin.sha256 == "sha-l").unwrap().id;
    let mut plan = plan_with(2, 0);
    let mut upper_module = plan.modules[0].clone();
    upper_module.id = plan::ModuleId(0);
    upper_module.object = upper_id;
    upper_module.key = key;
    upper_module.path = merge.to_string();
    let mut lower_module = plan.modules[0].clone();
    lower_module.id = plan::ModuleId(1);
    lower_module.object = lower_id;
    lower_module.key = key;
    lower_module.path = merge.to_string();
    plan.modules = vec![upper_module, lower_module];
    plan.slots[0].object = upper_id;
    plan.slots[0].module_ids = vec![plan::ModuleId(0)];
    plan.slots[0].object_path = merge.to_string();
    plan.slots[1].object = lower_id;
    plan.slots[1].module_ids = vec![plan::ModuleId(1)];
    plan.slots[1].object_path = merge.to_string();
    let (evidence, _) = discovery_evidence(
        &plan,
        &pins,
        &DiscoveryCounters::default(),
        &crate::prearm_module::PrearmState::empty(),
        &BTreeMap::new(),
    );
    assert_eq!(evidence.modules.len(), 2);
    let upper_row = evidence
        .modules
        .iter()
        .find(|row| row.sha256.as_deref() == Some("sha-u"))
        .unwrap();
    let lower_row = evidence
        .modules
        .iter()
        .find(|row| row.sha256.as_deref() == Some("sha-l"))
        .unwrap();
    assert_eq!(upper_row.dev, lower_row.dev, "shared merge-view device");
    assert_eq!(upper_row.ino, lower_row.ino, "shared merge-view inode");
    assert_eq!(upper_row.path, lower_row.path, "shared merge path");
    assert_eq!(upper_row.build_id, lower_row.build_id, "same build id");
    assert_eq!(upper_row.layer, None, "no marker on the upper row");
    assert_eq!(
        lower_row.layer,
        Some(crate::render::ModuleLayer::PreCopyUp),
        "layer marks the lower row"
    );
}

#[test]
fn current_discovery_never_reads_an_inactive_slots_retired_pin() {
    let (mut plan, pins) = plan_with_pins(2, 0);
    plan.slots[1].object = PinnedObjectId(u32::MAX);
    plan.deactivate(1);
    let (evidence, _) = discovery_evidence(
        &plan,
        &pins,
        &DiscoveryCounters::default(),
        &crate::prearm_module::PrearmState::empty(),
        &BTreeMap::new(),
    );
    assert_eq!(evidence.modules[0].objects.len(), 1);
}

#[test]
fn capture_facts_keep_all_decoded_occurrences_for_a_capacity_refusal() {
    let mut raw = overlay_module(overlay_key(53));
    raw.tables[0].entries = (0..=p11scope_ebpf_common::MAX_SLOTS)
        .map(|index| ScannedEntry {
            name: "C_Sign",
            object: raw.key,
            object_path: raw.path.clone(),
            file_offset: 8 * u64::from(index),
        })
        .collect();
    let mut pins = overlay_pins(&[(raw.key, OVERLAY_SHA, 1)]);
    own_all_raws(&mut pins);
    let (modules, skipped) = bind_scanned_modules(std::slice::from_ref(&raw), &mut pins);
    assert!(skipped.is_empty(), "{skipped:?}");
    let mut engine = Engine::empty();
    engine.publish.plan = plan::build_from_reconciled_modules(&modules);
    engine.publish.pinned = pins;
    engine.publish.modules = modules;
    engine
        .publish.capture_facts
        .bind_plan_module_ids(&mut engine.publish.plan, &engine.publish.modules, &[], &engine.publish.pinned)
        .unwrap();
    engine.publish_current_capture_facts().unwrap();
    assert_eq!(
        engine.publish.plan.entries_seen,
        p11scope_ebpf_common::MAX_SLOTS as usize + 1
    );
    assert!(engine.publish.plan.slots.is_empty());
    assert_eq!(engine.publish.plan.modules_skipped.len(), 1);
    assert!(engine.publish.discovery.modules.is_empty());
    assert_eq!(engine.publish.discovery.modules_skipped.len(), 1);
    engine.publish.plan = plan::build_from_reconciled_modules(&[]);
    engine.publish.pinned = PinnedObjects::empty();
    engine.publish.modules.clear();
    engine.publish_current_capture_facts().unwrap();
    assert_eq!(
        engine.publish.plan.entries_seen,
        p11scope_ebpf_common::MAX_SLOTS as usize + 1
    );
    assert_eq!(engine.publish.discovery.modules_skipped.len(), 1);
}
fn exec_record_for(pid: u32) -> DiscoveryRecord {
    let mut record: DiscoveryRecord = unsafe { std::mem::zeroed() };
    record.kind = DISCOVERY_KIND_EXEC;
    record.pid_tgid = u64::from(pid) << 32;
    record.hook_ts_ns = crate::attach::monotonic_ns().unwrap_or(0);
    record
}

/// H-1. A live frame applied every record, scan, arm and attach it was given
/// with no clock check, so one frame could run for seconds (5.6 s measured)
/// while EVENTS, signals, pause stops and first-use attach all waited. A
/// frame now stops dispatching once its work budget is spent, and the rest
/// of its records wait — in ring order, never dropped — for the next frame,
/// ahead of anything newer.
#[test]
fn a_live_frame_past_its_work_budget_defers_the_rest_in_order() {
    let (mut engine, _scope) = engine_over_cgroup_naming(&[]);
    engine.frame.frame_work_budget_ns = 0;
    let mut session = ScriptedSession::default();
    session.dequeues = (1..=5)
        .map(|pid| {
            Ok(Some(crate::events::DiscoveryItem::Record(exec_record_for(
                FAKE_PID_FLOOR + pid,
            ))))
        })
        .collect();
    engine.drain_discovery_from(&mut session).unwrap();
    assert_eq!(
        engine.pending_discovery_records_for_test(),
        5,
        "an exhausted frame dispatches nothing more and drops nothing"
    );
    let order: Vec<u32> = engine
        .intake.pending_discovery_records
        .iter()
        .map(|queued| (queued.record.pid_tgid >> 32) as u32)
        .collect();
    assert_eq!(
        order,
        (FAKE_PID_FLOOR + 1..=FAKE_PID_FLOOR + 5).collect::<Vec<_>>()
    );
    engine.frame.frame_work_budget_ns = LIVE_FRAME_WORK_BUDGET_NS;
    engine.drain_discovery_from(&mut session).unwrap();
    assert_eq!(
        engine.pending_discovery_records_for_test(),
        0,
        "the next frame applies them first"
    );
}

/// Empty-churn fast path: removals, refreshes and admissions that carry no
/// modules (old or new) cannot change the plan, so the tick reuses the
/// committed candidate instead of running the full O(retained) rebuild that
/// starves the EVENTS drain for hundreds of ms on system scope. With the full
/// rebuild forced to fail, the empty tick still succeeds and carries the new
/// view IDs for the apply path.
#[test]
fn empty_churn_reuses_the_committed_candidate() {
    let retained: Vec<ProcessView> = (0..10)
        .map(|id| ProcessView::open(ProcessViewId::for_test(id), std::process::id()).unwrap())
        .collect();
    let mut engine = lifecycle_discovered(retained);
    engine.publish.plan_rebuild_stable = true;
    engine.apply_knobs.fail_full_candidate_rebuild_for_test = true;
    let removed: BTreeSet<ProcessViewId> =
        [ProcessViewId::for_test(0), ProcessViewId::for_test(1)].into_iter().collect();
    let refreshed: Vec<(ProcessViewId, Vec<ScannedModule>, PinnedObjects)> = [2, 3]
        .into_iter()
        .map(|id| (ProcessViewId::for_test(id), Vec::new(), PinnedObjects::empty()))
        .collect();
    let new_views: Vec<(ProcessView, Vec<ScannedModule>, PinnedObjects)> = (10..15)
        .map(|id| {
            (
                ProcessView::open(ProcessViewId::for_test(id), std::process::id()).unwrap(),
                Vec::new(),
                PinnedObjects::empty(),
            )
        })
        .collect();
    let candidate = engine
        .inventory_candidate(
            &removed,
            &refreshed,
            &new_views,
            Vec::new(),
            &BTreeSet::new(),
        )
        .expect("empty churn reuses the committed candidate");
    assert!(
        candidate.delta.new.is_empty()
            && candidate.delta.replace.is_empty()
            && candidate.delta.retire.is_empty(),
        "no plan change: {:?}",
        candidate.delta
    );
    for (view, _, _) in &new_views {
        assert!(
            candidate.views.contains(&view.id()),
            "new view IDs ride along for the apply path: {:?}",
            candidate.views
        );
    }
}
