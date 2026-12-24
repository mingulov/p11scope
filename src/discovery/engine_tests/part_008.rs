
/// A stable same-file load count exonerates: two scans that both see
/// the same two loads observed no new instance. Pins the carve-out —
/// only a count *change* keeps the hit unresolved.
#[test]
fn stable_same_file_load_count_resolves_benignly() {
    let (_fixture, mut engine, _context, _record, session) = armed_seed_route(1);
    engine.update_counter_snapshot(&session).unwrap();
    let view = engine.view_table.views[0].id();
    let mount_namespace = engine.view_table.views[0].mount_namespace();
    let module = ScannedModule {
        table_decode_attempted: false,
        key_is_identity: false,
        module_hint: None,
        mapped_identity: None,
        view,
        mount_namespace,
        key: ObjectKey {
            device: scopekit_procfs::maps::Device { major: 8, minor: 1 },
            inode: 42,
        },
        double_loaded: true,
        same_file_loads: 2,
        pre_copy_up: None,
        path: "/opt/p.so".into(),
        tables_scan_finished: false,
        tables_decode_stopped: false,
        decoder_abi: None,
        exports: vec![],
        tables: vec![],
        interfaces: vec![],
    };
    for class in [
        LoaderHitClass::Announced(1),
        LoaderHitClass::Consistent { resolving: None },
    ] {
        let retained = vec![module.clone()];
        let found = vec![module.clone()];
        engine.classify_loader_record_scan(view, class, &retained, &found, true);
    }
    assert_eq!(engine.loader_discovery().hits, 1);
    assert_eq!(
        engine.loader_discovery().benign_hits,
        2,
        "a stable double-load count observed no new instance"
    );
}

/// An incomplete scan proves nothing: truncating skips, budget stops, new
/// refusals and unavailability already fail closed in the scan's own
/// verdict, and the classifier returns early on it even when the visible
/// mappings show no change.
#[test]
fn incomplete_loader_record_scan_keeps_its_hit_unresolved() {
    let (_fixture, mut engine, _context, _record, session) = armed_seed_route(1);
    engine.update_counter_snapshot(&session).unwrap();
    let view = engine.view_table.views[0].id();
    let mount_namespace = engine.view_table.views[0].mount_namespace();
    let module = ScannedModule {
        table_decode_attempted: false,
        key_is_identity: false,
        module_hint: None,
        mapped_identity: None,
        view,
        mount_namespace,
        key: ObjectKey {
            device: scopekit_procfs::maps::Device { major: 8, minor: 1 },
            inode: 42,
        },
        double_loaded: false,
        same_file_loads: 1,
        pre_copy_up: None,
        path: "/opt/p.so".into(),
        tables_scan_finished: false,
        tables_decode_stopped: false,
        decoder_abi: None,
        exports: vec![],
        tables: vec![],
        interfaces: vec![],
    };
    // No mapping change at all: only the incomplete verdict keeps this lossy.
    let retained = vec![module.clone()];
    let found = vec![module];
    engine.classify_loader_record_scan(
        view,
        LoaderHitClass::Consistent { resolving: None },
        &retained,
        &found,
        false,
    );
    assert_eq!(engine.loader_discovery().hits, 1);
    assert_eq!(
        engine.loader_discovery().benign_hits,
        0,
        "an incomplete scan never exonerates, even with no visible change"
    );
}

/// The live `found_complete` plumbing: a record-path scan that reports
/// incomplete keeps its hit unresolved through dispatch, even with no
/// mapping change. Uses the real batch route with a forced incomplete
/// verdict — a mutant hardcoding `true` at the classify call site
/// exonerates here.
#[test]
fn incomplete_record_scan_keeps_its_hit_unresolved_through_dispatch() {
    let (_fixture, mut engine, _context, mut record, mut session) =
        armed_seed_route_with_retained_provider(1);
    record.announced_count = 0; // RT_CONSISTENT, unmatched: a failed/refcount open.
    engine.loader.loader_force_record_scan_incomplete = true;
    apply_ordinary_batch(&mut engine, &mut session, vec![record]).unwrap();
    assert_eq!(engine.loader.loader_records_accepted, 1);
    assert!(
        !engine.publish.modules.is_empty(),
        "vacuous unless the scan still observes the retained provider"
    );
    assert_eq!(engine.loader_discovery().hits, 1);
    assert_eq!(
        engine.loader_discovery().benign_hits,
        0,
        "an incomplete record-path scan never exonerates, even with no visible change"
    );
}

/// Pause proof through the real batch path: a pause-owned batch marks its
/// held loader record, so the rescan's new provider still resolves
/// benignly. Pins `note_record_protection` and the held-record handoff,
/// not just the classifier's paused branch.
#[test]
fn pause_owned_batch_loader_record_exonerates_through_real_marking() {
    let (_fixture, mut engine, _context, mut record, mut session) = armed_seed_route(1);
    engine.publish.modules.clear();
    record.announced_count = 0;
    let view = engine.view_table.views[0].id();
    engine.set_pause_owned_batch(true);
    apply_ordinary_batch(&mut engine, &mut session, vec![record]).unwrap();
    engine.set_pause_owned_batch(false);
    assert_eq!(engine.loader.loader_records_accepted, 1);
    assert!(
        !engine.publish.modules.is_empty(),
        "vacuous unless the scan rediscovers the provider"
    );
    assert!(
        engine.loader.paused_loader_views.contains(&view),
        "the real marking must record the held view as paused"
    );
    assert_eq!(engine.loader_discovery().hits, 1);
    assert_eq!(
        engine.loader_discovery().benign_hits,
        1,
        "a genuinely held record exonerates even a new provider"
    );
}

/// The always-held direction through the real batch path: an ordinary
/// (non-pause-owned) batch marks its loader record unheld, so a new
/// provider stays unresolved. A marking that held every record would
/// false-complete here.
#[test]
fn ordinary_batch_loader_record_marks_its_view_unpaused() {
    let (_fixture, mut engine, _context, mut record, mut session) = armed_seed_route(1);
    engine.publish.modules.clear();
    record.announced_count = 0;
    let view = engine.view_table.views[0].id();
    apply_ordinary_batch(&mut engine, &mut session, vec![record]).unwrap();
    assert_eq!(engine.loader.loader_records_accepted, 1);
    assert!(
        !engine.publish.modules.is_empty(),
        "vacuous unless the scan rediscovers the provider"
    );
    assert!(
        engine.loader.unpaused_loader_views.contains(&view),
        "the real marking must record the unheld view as unpaused"
    );
    assert_eq!(engine.loader_discovery().hits, 1);
    assert_eq!(
        engine.loader_discovery().benign_hits,
        0,
        "an unheld new provider is never benign"
    );
}

/// F4: a frame that defers work delays it, it does not drop it, so the
/// deferral is a scheduling fact (`scheduling.discovery_deferrals`), never an
/// observation-loss skip. Only work still deferred when the capture ends —
/// never completed by the terminal drain — is a loss.
#[test]
fn a_frame_deferral_is_scheduling_evidence_and_loss_only_if_never_completed() {
    let (mut engine, _scope) = engine_over_cgroup_naming(&[]);
    engine.frame.frame_work_budget_ns = 0;
    let mut session = ScriptedSession::default();
    session.dequeues = [Ok(Some(crate::events::DiscoveryItem::Record(
        exec_record_for(FAKE_PID_FLOOR + 20),
    )))]
    .into();
    engine.drain_discovery_from(&mut session).unwrap();
    assert_eq!(engine.discovery_deferrals(), 1);
    assert!(
        engine
            .publish.counters
            .object_skips
            .iter()
            .all(|skip| skip.subject != "live discovery frame"),
        "a deferral is not a loss: {:?}",
        engine.publish.counters.object_skips
    );
    engine.frame.frame_work_budget_ns = LIVE_FRAME_WORK_BUDGET_NS;
    engine.drain_discovery_from(&mut session).unwrap();
    engine.settle_frame_deferrals_at_capture_end();
    assert!(
        engine
            .publish.counters
            .object_skips
            .iter()
            .all(|skip| skip.subject != "live discovery frame"),
        "completed deferred work lost nothing"
    );
    // The terminal drain dispatches deferred records first, so a capture
    // whose terminal drain completes has nothing left to settle either.
    engine.frame.frame_work_budget_ns = 0;
    let mut deferred = ScriptedSession::default();
    deferred.dequeues = [Ok(Some(crate::events::DiscoveryItem::Record(
        exec_record_for(FAKE_PID_FLOOR + 21),
    )))]
    .into();
    engine.drain_discovery_from(&mut deferred).unwrap();
    assert_eq!(engine.discovery_deferrals(), 2);
    assert_eq!(engine.pending_discovery_records_for_test(), 1);
    engine
        .drain_discovery_terminal_from(&mut ScriptedSession::default())
        .unwrap();
    assert_eq!(
        engine.pending_discovery_records_for_test(),
        0,
        "the terminal drain dispatches deferred records"
    );
    engine.settle_frame_deferrals_at_capture_end();
    assert!(
        engine
            .publish.counters
            .object_skips
            .iter()
            .all(|skip| skip.subject != "live discovery frame"),
        "terminal-completed deferred work lost nothing: {:?}",
        engine.publish.counters.object_skips
    );
    // Work still deferred when the capture ends — never completed by the
    // terminal drain — is a loss, published exactly once.
    engine.frame.frame_work_budget_ns = 0;
    let mut unfinished = ScriptedSession::default();
    unfinished.dequeues = [Ok(Some(crate::events::DiscoveryItem::Record(
        exec_record_for(FAKE_PID_FLOOR + 22),
    )))]
    .into();
    engine.drain_discovery_from(&mut unfinished).unwrap();
    assert_eq!(engine.pending_discovery_records_for_test(), 1);
    engine.settle_frame_deferrals_at_capture_end();
    engine.settle_frame_deferrals_at_capture_end();
    assert_eq!(
        engine
            .publish.counters
            .object_skips
            .iter()
            .filter(|skip| {
                skip.subject == "live discovery frame" && skip.reason == UNFINISHED_DEFERRAL_LOSS
            })
            .count(),
        1,
        "unfinished deferred work publishes exactly once: {:?}",
        engine.publish.counters.object_skips
    );
}

/// H-1: an operator stop is checked between items too. A frame that sees
/// the cancel flag defers its remaining work instead of finishing it, so the
/// loop's end check runs a frame sooner.
#[test]
fn a_live_frame_defers_its_work_once_the_capture_is_interrupted() {
    let (mut engine, _scope) = engine_over_cgroup_naming(&[]);
    engine.frame.frame_work_budget_ns = LIVE_FRAME_WORK_BUDGET_NS;
    engine.set_cancel_flag(crate::run::mint_test_stop_token(true));
    let mut session = ScriptedSession::default();
    session.dequeues = [Ok(Some(crate::events::DiscoveryItem::Record(
        exec_record_for(FAKE_PID_FLOOR + 10),
    )))]
    .into();
    engine.drain_discovery_from(&mut session).unwrap();
    assert_eq!(engine.pending_discovery_records_for_test(), 1);
    // F4: an operator-stop deferral is the same scheduling fact as a
    // budget deferral — counted, never a loss.
    assert_eq!(engine.discovery_deferrals(), 1);
    assert!(
        engine
            .publish.counters
            .object_skips
            .iter()
            .all(|skip| skip.subject != "live discovery frame"),
        "an operator-stop deferral is not a loss: {:?}",
        engine.publish.counters.object_skips
    );
}

/// H-1: deferred loader memory scans are serviced only while the frame's
/// budget lasts; the rest stay pending for the next frame instead of being
/// scanned past the budget.
#[test]
fn deferred_loader_scans_wait_for_a_frame_with_budget() {
    let (_fixture, mut engine, _context, mut record, mut session) = armed_seed_route(1);
    record.announced_count = 1;
    apply_ordinary_batch(&mut engine, &mut session, vec![record]).unwrap();
    assert_eq!(engine.loader.pending_loader_scans.len(), 1);
    let scans_before = engine.loader.loader_memory_scan_attempts;
    engine.frame.frame_work_budget_ns = 0;
    engine.drain_discovery_from(&mut session).unwrap();
    assert_eq!(engine.loader.pending_loader_scans.len(), 1, "still pending");
    assert_eq!(engine.loader.loader_memory_scan_attempts, scans_before);
    engine.frame.frame_work_budget_ns = LIVE_FRAME_WORK_BUDGET_NS;
    engine.drain_discovery_from(&mut session).unwrap();
    assert!(
        engine.loader.pending_loader_scans.is_empty(),
        "serviced next frame"
    );
    assert_eq!(engine.loader.loader_memory_scan_attempts, scans_before + 1);
}

/// RB-2: a live frame applied one 256-item quantum and left the rest for
/// the next frame, a second later. With the ring now staged every tick, a
/// host producing more lifecycle records than that per second only moved its
/// loss from the kernel ring to the staging FIFO. One frame now takes up to
/// sixteen quanta, in ring order.
#[test]
fn one_live_frame_applies_many_quanta_in_ring_order() {
    // An empty cgroup scope: the frame's inventory pass has nothing to scan.
    let (mut engine, _scope) = engine_over_cgroup_naming(&[]);
    let backlog = 3 * LIVE_DISCOVERY_DRAIN_QUANTUM + 17;
    let mut session = ScriptedSession::default();
    session.dequeues = (0..backlog)
        .map(|_| Ok(Some(crate::events::DiscoveryItem::Malformed)))
        .collect();
    engine.drain_discovery_from(&mut session).unwrap();
    assert!(session.dequeues.is_empty(), "the frame drained the backlog");
    assert_eq!(engine.intake.malformed_discovery, backlog as u64);
    let mut session = ScriptedSession::default();
    let beyond = LIVE_DISCOVERY_FRAME_QUANTA * LIVE_DISCOVERY_DRAIN_QUANTUM + 5;
    session.dequeues = (0..beyond)
        .map(|_| Ok(Some(crate::events::DiscoveryItem::Malformed)))
        .collect();
    engine.drain_discovery_from(&mut session).unwrap();
    assert_eq!(session.dequeues.len(), 5, "a frame stops at its bound");
}

/// RB-2: capture start arms every retained view's loader one by one — a
/// locator scan, a plan rebuild and an attach each — while the lifecycle
/// producers are live and nothing drained the discovery ring. It is staged
/// after every view now, so a long startup no longer overflows it.
#[test]
fn capture_start_stages_the_discovery_ring_between_armed_views() {
    let views: Vec<_> = (0..3)
        .map(|id| ProcessView::open(ProcessViewId::for_test(id), std::process::id()).unwrap())
        .collect();
    let mut engine = lifecycle_discovered(views);
    engine.inputs.scope = Scope::System;
    let mut session = ScriptedSession::default();
    let (fatal, _) = engine.arm_initial_views(
        &mut session,
        &mut true,
        &mut PendingViewRetirements::new(),
        &|| false,
    );
    assert!(fatal.is_none());
    assert_eq!(session.stage_calls, 3, "one stage after every view");
}

/// GT-5. A cgroup or system capture without `--module` admits in value
/// order (`plan::AdmissionScope::Shared`); a named process, or a capture the
/// operator aimed with `--module`, keeps first-come admission. A shared
/// capture whose every discovered module is refused still starts — the
/// refusal is published, and a later provider can still be admitted — where
/// a named capture that can attach nothing fails at startup as before.
#[test]
fn shared_scope_capture_starts_when_every_module_is_refused() {
    let (cgroup, _dir) = engine_over_cgroup_naming(&[]);
    assert_eq!(cgroup.admission_scope(), plan::AdmissionScope::Shared);
    let mut system = Engine::empty();
    system.inputs.scope = Scope::System;
    assert_eq!(system.admission_scope(), plan::AdmissionScope::Shared);
    system.inputs.module_hints = vec!["/usr/lib/softhsm/libsofthsm2.so".into()];
    assert_eq!(system.admission_scope(), plan::AdmissionScope::Named);
    assert_eq!(
        Engine::empty().admission_scope(),
        plan::AdmissionScope::Named
    );
    let mut raw = overlay_module(overlay_key(57));
    raw.tables[0].entries =
        overlay_entries(&raw, first_offsets(p11scope_ebpf_common::MAX_SLOTS + 1));
    let mut pins = overlay_pins(&[(raw.key, OVERLAY_SHA, 1)]);
    own_all_raws(&mut pins);
    let (modules, skipped) = bind_scanned_modules(std::slice::from_ref(&raw), &mut pins);
    assert!(skipped.is_empty(), "{skipped:?}");
    let mut tombstones = BTreeSet::new();
    let mut build = |scope| {
        build_current_plan(
            &modules,
            &[],
            &[],
            &pins,
            &mut DiscoveryCounters::default(),
            &mut tombstones,
            &BTreeSet::new(),
            0,
            0,
            false,
            scope,
            false,
            p11scope_ebpf_common::MAX_SLOTS,
        )
    };
    let error = build(plan::AdmissionScope::Named).expect_err("nothing to attach");
    assert!(
        error.to_string().contains("leaving nothing to attach"),
        "{error:#}"
    );
    let shared = build(plan::AdmissionScope::Shared).expect("a shared capture still starts");
    assert_eq!(shared.admission_scope(), plan::AdmissionScope::Shared);
    assert!(shared.slots.is_empty());
    assert_eq!(shared.modules_skipped.len(), 1);
    assert!(
        shared.modules_skipped[0].reason.ends_with(
            "; to capture one provider, name it with --module <path>; to free slots, exclude \
             an unneeded module with --exclude-module <name>"
        ),
        "{:?}",
        shared.modules_skipped[0]
    );
}

/// A proxy closure array with no published table, mapped alone in a
/// running process before the proxy loads any provider below it (`profile
/// --pid` on such a process). The startup build goes through
/// `build_current_plan`: the capture must start with the closure named as a
/// PARTIAL gap — never a capacity refusal, since nothing is in use — and a
/// provider the process loads later is admitted whole while the closure
/// stays at zero slots.
#[test]
fn named_capture_starts_beside_an_unpublished_closure_alone() {
    let mut closure = p11kit_like_64_table_module();
    // No interface links any table: nothing is published, every table is
    // an unresolved lookalike.
    closure.interfaces.clear();
    let mut pins = overlay_pins(&[(closure.key, OVERLAY_SHA, 1)]);
    own_all_raws(&mut pins);
    let mut engine = Engine::empty();
    engine.publish.pinned = pins;
    let (modules, skipped) =
        bind_scanned_modules(std::slice::from_ref(&closure), &mut engine.publish.pinned);
    assert!(skipped.is_empty(), "{skipped:?}");
    let closure_object = modules[0].object;
    let mut counters = DiscoveryCounters::default();
    let plan = build_current_plan(
        &modules,
        &[],
        &[],
        &engine.publish.pinned,
        &mut counters,
        &mut BTreeSet::new(),
        &BTreeSet::new(),
        0,
        0,
        false,
        plan::AdmissionScope::Named,
        false,
        p11scope_ebpf_common::MAX_SLOTS,
    )
    .expect("a named capture beside an unpublished closure alone starts");
    assert!(plan.slots.is_empty(), "the closure takes no slot");
    assert_eq!(plan.modules_skipped.len(), 1, "{:?}", plan.modules_skipped);
    let gap = &plan.modules_skipped[0];
    assert!(
        plan::is_closure_array_refusal(&gap.reason),
        "named as a closure gap: {}",
        gap.reason
    );
    assert!(
        !gap.reason.contains("attach slots are available") && !gap.reason.contains("more;"),
        "nothing is in use, so the gap is not a capacity refusal: {}",
        gap.reason
    );
    assert!(
        gap.reason.contains("is published yet"),
        "names why nothing attached: {}",
        gap.reason
    );
    assert_eq!(
        evidence_verdict(&plan, &engine.publish.pinned, &counters).completeness,
        "PARTIAL",
        "the named gap forces PARTIAL"
    );
    engine.publish.plan = plan;
    engine.publish.modules = modules;
    engine.publish.counters = counters;
    // The process loads a provider below the proxy: a later live rebuild
    // admits it whole, and the closure stays at zero slots.
    let mut provider = overlay_module(overlay_key(58));
    provider.tables[0].entries = overlay_entries(&provider, first_offsets(68));
    let mut candidate_pins = engine.publish.pinned.clone();
    let mut provider_pins = overlay_pins(&[(provider.key, "c3a91d07", 1)]);
    own_all_raws(&mut provider_pins);
    let skipped = candidate_pins.absorb(provider_pins);
    candidate_pins.prove_scanned_entries_for_test(&[closure.clone(), provider.clone()]);
    let candidate = engine
        .live_candidate(
            candidate_pins,
            vec![closure.clone(), provider.clone()],
            skipped,
        )
        .expect("the later provider's rebuild");
    let provider_object = candidate
        .pinned
        .id_for_scanned(&provider, provider.key, &provider.path)
        .expect("the provider is pinned");
    assert_ne!(provider_object, closure_object, "two distinct objects");
    let slots_of = |object| {
        candidate
            .plan
            .slots
            .iter()
            .filter(|slot| slot.object == object)
            .count()
    };
    assert_eq!(
        slots_of(provider_object),
        68,
        "the provider is admitted whole"
    );
    assert_eq!(slots_of(closure_object), 0, "the closure stays at zero");
    assert!(
        candidate
            .plan
            .modules_skipped
            .iter()
            .any(|skip| plan::is_closure_array_refusal(&skip.reason)
                && skip.reason.contains("is published yet")),
        "the closure gap stays named: {:?}",
        candidate.plan.modules_skipped
    );
}

/// Healthy twins of the startup rule above. With nothing mapped a named
/// capture starts empty, as before; a real capacity refusal that leaves
/// nothing to attach still stops the capture, even beside an unpublished
/// closure, and names that refusal rather than the closure.
#[test]
fn named_capture_startup_twins_beside_an_unpublished_closure() {
    let build = |modules: &[ReconciledModule], pins: &PinnedObjects| {
        build_current_plan(
            modules,
            &[],
            &[],
            pins,
            &mut DiscoveryCounters::default(),
            &mut BTreeSet::new(),
            &BTreeSet::new(),
            0,
            0,
            false,
            plan::AdmissionScope::Named,
            false,
            p11scope_ebpf_common::MAX_SLOTS,
        )
    };
    let empty = build(&[], &PinnedObjects::empty()).expect("nothing mapped still starts");
    assert!(empty.slots.is_empty() && empty.modules_skipped.is_empty());
    let mut closure = p11kit_like_64_table_module();
    closure.interfaces.clear();
    let mut oversized = overlay_module(overlay_key(58));
    oversized.tables[0].entries = overlay_entries(
        &oversized,
        first_offsets(p11scope_ebpf_common::MAX_SLOTS + 1),
    );
    let mut pins = overlay_pins(&[(closure.key, OVERLAY_SHA, 1)]);
    let mut oversized_pins = overlay_pins(&[(oversized.key, "c3a91d07", 1)]);
    own_all_raws(&mut pins);
    own_all_raws(&mut oversized_pins);
    assert!(pins.absorb(oversized_pins).is_empty());
    let (modules, skipped) = bind_scanned_modules(&[oversized, closure], &mut pins);
    assert!(skipped.is_empty(), "{skipped:?}");
    let error = build(&modules, &pins).expect_err("a real capacity refusal leaves nothing");
    let text = error.to_string();
    assert!(text.contains("leaving nothing to attach"), "{text}");
    assert!(
        text.contains(&format!(
            "module needs {} more",
            p11scope_ebpf_common::MAX_SLOTS + 1
        )),
        "names the provider's capacity refusal, not the closure: {text}"
    );
}

#[test]
fn capture_facts_keep_a_manifest_only_capacity_refusal() {
    let (_, pins) = pinned_owned_fixture();
    let summary = pins.pinned().next().unwrap();
    let path = summary.path.to_string();
    let mut manifest = manifest_naming(&path, Some(summary.sha256.to_string()));
    let function = manifest.surfaces[0].functions[0].clone();
    manifest.surfaces[0].functions = (0..=p11scope_ebpf_common::MAX_SLOTS)
        .map(|index| {
            let mut function = function.clone();
            function.resolution = Resolution::Resolved {
                object: 0,
                file_offset: 8 * u64::from(index),
            };
            function
        })
        .collect();
    let manifest_pins = pin_as_manifest_object(&path);
    retarget_to_pins(&mut manifest, &[], &PinnedObjects::empty(), &manifest_pins);
    let (mut engine, _, _, _) = engine_with_overlay(55);
    assert!(engine.publish.pinned.absorb(manifest_pins).is_empty());
    engine.inputs.manifests = vec![manifest];
    engine.inputs.manifest_ordinals = vec![0];
    let mut counters = DiscoveryCounters::default();
    engine.publish.plan = build_current_plan(
        &engine.publish.modules,
        &engine.inputs.manifests,
        &[],
        &engine.publish.pinned,
        &mut counters,
        &mut engine
            .publish.capture_facts
            .visible_history_mut()
            .scan_gap_tombstones,
        &BTreeSet::new(),
        0,
        0,
        false,
        plan::AdmissionScope::Named,
        false,
        p11scope_ebpf_common::MAX_SLOTS,
    )
    .unwrap();
    engine.publish.counters = counters;
    engine
        .publish.capture_facts
        .bind_plan_module_ids(
            &mut engine.publish.plan,
            &engine.publish.modules,
            &engine.inputs.manifests,
            &engine.publish.pinned,
        )
        .unwrap();
    assert_eq!(engine.publish.plan.modules_skipped.len(), 1);
    engine.publish_current_capture_facts().unwrap();
    assert_eq!(
        engine.publish.plan.entries_seen,
        p11scope_ebpf_common::MAX_SLOTS as usize + 2
    );
    assert_eq!(engine.publish.plan.slots.len(), 1);
    assert_eq!(engine.publish.plan.modules_skipped.len(), 1);
    assert_eq!(engine.publish.discovery.modules_skipped.len(), 1);
    assert_eq!(engine.publish.discovery.modules.len(), 1);
}

/// The overlay provider's table listing one `C_Sign` entry at each of
/// `offsets` in its own object.
fn overlay_entries(
    raw: &ScannedModule,
    offsets: impl IntoIterator<Item = u64>,
) -> Vec<ScannedEntry> {
    offsets
        .into_iter()
        .map(|file_offset| ScannedEntry {
            name: "C_Sign",
            object: raw.key,
            object_path: raw.path.clone(),
            file_offset,
        })
        .collect()
}

/// Offsets `0, 8, …` of the first `count` entries.
fn first_offsets(count: u32) -> impl Iterator<Item = u64> {
    (0..count).map(|index| 8 * u64::from(index))
}

/// An engine whose published plan admitted one overlay provider on
/// `admitted` endpoints, and that provider's raw scan.
fn engine_admitting_overlay(minor: u64, admitted: u32) -> (Engine, ScannedModule) {
    let mut raw = overlay_module(overlay_key(minor));
    raw.tables[0].entries = overlay_entries(&raw, first_offsets(admitted));
    let mut pins = overlay_pins(&[(raw.key, OVERLAY_SHA, 1)]);
    own_all_raws(&mut pins);
    // Synthetic entries use fake offsets; prove them so strict live binds
    // keep working for engine-logic tests.
    pins.prove_scanned_entries_for_test(std::slice::from_ref(&raw));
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
    assert_eq!(engine.publish.plan.active_slot_count(), admitted as usize);
    (engine, raw)
}
fn publication_operation_counts(engine: &Engine) -> (u64, u64) {
    let count = |name| {
        engine
            .stage_timings()
            .ops()
            .iter()
            .find(|(op, _, _)| *op == name)
            .map_or(0, |(_, _, count)| *count)
    };
    (count("merge_facts"), count("project_facts"))
}
fn retained_publication_engine(minor: u64, admitted: u32) -> (Engine, ScannedModule) {
    let (mut engine, raw) = engine_admitting_overlay(minor, admitted);
    engine
        .view_table.views
        .push(ProcessView::open(raw.view, std::process::id()).unwrap());
    (engine, raw)
}
fn apply_publication_candidate(engine: &mut Engine, raw: &ScannedModule) -> ApplyOutcome {
    // Synthetic entries use fake offsets; prove them so the strict live bind
    // accepts this candidate the way the test intends.
    engine
        .publish.pinned
        .prove_scanned_entries_for_test(std::slice::from_ref(raw));
    let candidate = engine
        .live_candidate(engine.publish.pinned.clone(), vec![raw.clone()], Vec::new())
        .unwrap();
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

#[test]
fn candidate_publication_is_not_repeated_by_unchanged_batch_tail() {
    let (mut engine, mut raw) = retained_publication_engine(210, 1);
    engine.mark_partial("publication control", "an earlier observed discovery gap");
    raw.tables[0].entries = overlay_entries(&raw, first_offsets(2));
    let before = publication_operation_counts(&engine);
    let outcome = apply_publication_candidate(&mut engine, &raw);
    assert!(
        outcome.changed,
        "consumers still resynchronize after growth"
    );
    assert_eq!(engine.publish.discovery.modules.len(), 1);
    assert_eq!(engine.publish.plan.active_slot_count(), 2);
    assert_eq!(engine.publish.plan.entries_seen, 2);
    assert_eq!(engine.publish.capture_facts.history.decoded.len(), 2);
    assert!(engine.publish.plan.skipped.iter().any(|skip| {
        skip.subject == "publication control" && skip.reason == "an earlier observed discovery gap"
    }));
    let published = publication_operation_counts(&engine);
    assert_eq!(published, (before.0 + 1, before.1 + 1));
    let discovery = serde_json::to_value(&engine.publish.discovery).unwrap();
    let plan = engine.publish.plan.clone();
    engine.publish_batch_tail(outcome.changed).unwrap();
    assert_eq!(publication_operation_counts(&engine), published);
    assert_eq!(serde_json::to_value(&engine.publish.discovery).unwrap(), discovery);
    assert_eq!(engine.publish.plan, plan);
    assert!(outcome.changed);
    assert_eq!(engine.publish.published_facts_revision, engine.publish.facts_revision);
}

/// Characterization (§8.3): the merge assigns occurrence indices per
/// exact target key in input order and iterates them in sorted-key
/// order. Unsorted input with one aliased offset pins the exact
/// assignment the allocation fixes must reproduce.
#[test]
fn merge_assigns_occurrence_indices_in_sorted_key_order() {
    let mut raw = overlay_module(overlay_key(210));
    let entry = |file_offset| ScannedEntry {
        name: "C_Sign",
        object: raw.key,
        object_path: raw.path.clone(),
        file_offset,
    };
    raw.tables[0].entries = vec![entry(8), entry(0), entry(8)];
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
    let targets: Vec<(String, u64, usize)> = engine
        .publish.capture_facts
        .history
        .decoded
        .iter()
        .filter_map(|occurrence| match occurrence {
            DecodedOccurrence::Target {
                name,
                file_offset,
                occurrence,
                ..
            } => Some((name.to_string(), *file_offset, *occurrence)),
            _ => None,
        })
        .collect();
    assert_eq!(
        targets,
        vec![
            ("C_Sign".to_string(), 0, 0),
            ("C_Sign".to_string(), 8, 0),
            ("C_Sign".to_string(), 8, 1),
        ]
    );
}
