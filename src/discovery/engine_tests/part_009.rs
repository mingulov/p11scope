#[test]
fn publication_reuse_preserves_later_dirty_inputs() {
    // This existing overlay fixture's mount ID is minor + 1. Minor 6
    // therefore shares the manifest fixture's exact mount ID 7.
    let (mut engine, raw) = retained_publication_engine(6, 1);
    apply_publication_candidate(&mut engine, &raw);
    engine.publish_batch_tail(false).unwrap();
    let before = publication_operation_counts(&engine);
    engine.mark_partial("later publication gap", "later evidence must survive reuse");
    engine.publish_batch_tail(false).unwrap();
    assert_eq!(
        publication_operation_counts(&engine),
        (before.0 + 1, before.1 + 1)
    );
    assert!(engine.publish.plan.skipped.iter().any(|skip| {
        skip.subject == "later publication gap"
            && skip.reason == "later evidence must survive reuse"
    }));
    let before = publication_operation_counts(&engine);
    let prior_scan_ms = engine.publish.discovery.scan_ms;
    engine.absorb_scan_counters(DiscoveryCounters {
        scan_ms: 17,
        scan_unavailable: Some("later scan unavailable"),
        ..DiscoveryCounters::default()
    });
    engine.publish_batch_tail(false).unwrap();
    assert_eq!(
        publication_operation_counts(&engine),
        (before.0 + 1, before.1 + 1)
    );
    assert_eq!(engine.publish.discovery.scan_ms, prior_scan_ms + 17);
    assert_eq!(
        engine.publish.discovery.scan_unavailable.as_deref(),
        Some("later scan unavailable")
    );
    // An exact additional pin source changes public object evidence while
    // leaving all provider plan fields and physical target keys identical.
    let object = engine.publish.modules[0].object;
    assert_eq!(engine.publish.pinned.sources(object), ["scan"]);
    let mut pins = engine.publish.pinned.clone();
    let skips = pins.absorb(crate::discovery::identity::test_fixture::manifest_pin(
        raw.key,
        OVERLAY_SHA,
        1,
    ));
    assert!(skips.is_empty(), "{skips:?}");
    assert_eq!(pins.sources(object), ["scan", "manifest"]);
    let candidate = engine
        .live_candidate(pins, vec![raw.clone()], Vec::new())
        .unwrap();
    assert_eq!(candidate.plan, engine.publish.plan);
    let before = publication_operation_counts(&engine);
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
    assert!(!outcome.changed, "pin source evidence is not plan equality");
    assert_eq!(
        publication_operation_counts(&engine),
        (before.0 + 1, before.1 + 1)
    );
    assert_eq!(
        engine.publish.discovery.modules[0].objects[0].sources,
        ["scan", "manifest"]
    );
    let published = publication_operation_counts(&engine);
    engine.publish_batch_tail(outcome.changed).unwrap();
    assert_eq!(publication_operation_counts(&engine), published);
}

#[test]
fn publication_reuse_preserves_refusal_and_overflow_history() {
    let admitted = p11scope_ebpf_common::MAX_SLOTS - 1;
    let (mut engine, raw) = retained_publication_engine(211, admitted);
    engine.inputs.scope = Scope::System;
    engine.selection.broad_admit = true;
    let mut pending = PendingViewRetirements::new();
    for offset in 0..MAX_PENDING_REFRESH as u32 {
        engine.dispatch_lifecycle_record(
            &mut ScriptedSession::default(),
            &exec_record_for(FAKE_PID_FLOOR + offset),
            &mut pending,
        );
    }
    // Hermetic newcomer: the overflowing EXEC must name an impossible pid
    // (no /proc entry on any host), so relief can never admit it.
    let overflow_pid = FAKE_PID_FLOOR + 10_000;
    assert!(
        overflow_pid >= FAKE_PID_FLOOR,
        "the overflow newcomer must sit above every real pid"
    );
    engine.dispatch_lifecycle_record(
        &mut ScriptedSession::default(),
        &exec_record_for(overflow_pid),
        &mut pending,
    );
    assert_eq!(engine.intake.discovery_truncated, 1);
    assert_eq!(engine.newcomer.newcomer_ages.dropped_unknown, 1);
    // The next successful provider transaction models recovery, after the
    // earlier queued work has completed. It must not clear the earlier
    // refusal's dropped row.
    engine.refresh_queue.clear_for_test();
    let mut grown = raw.clone();
    grown.tables[0].entries = overlay_entries(&raw, first_offsets(admitted + 2));
    let mut later = raw.tables[0].clone();
    later.file_offset = Some(8);
    later.address += 8;
    for (fresh_later, high_water) in [(3, 5), (5, 7), (1, 7)] {
        later.entries = overlay_entries(
            &raw,
            first_offsets(admitted + 2 + fresh_later).skip((admitted + 2) as usize),
        );
        grown.tables = vec![grown.tables[0].clone(), later.clone()];
        let outcome = apply_publication_candidate(&mut engine, &grown);
        assert_eq!(engine.publish.plan.active_slot_count(), admitted as usize);
        assert_eq!(engine.publish.plan.slots.len(), admitted as usize);
        assert_eq!(engine.publish.discovery.modules_skipped.len(), 1);
        assert!(
            engine.publish.discovery.modules_skipped[0]
                .reason
                .starts_with(&format!("admitted module needs {high_water} more;")),
            "{:?}",
            engine.publish.discovery.modules_skipped
        );
        assert_eq!(engine.capture_facts().discovery_truncated, 1);
        assert_eq!(engine.newcomer.newcomer_ages.dropped_unknown, 1);
        assert!(engine.publish.plan.skipped.iter().any(|skip| {
            skip.subject == "live discovery refresh"
                && skip.reason == super::REFRESH_QUEUE_DROPPED_REASON
        }));
        let published = publication_operation_counts(&engine);
        let discovery = serde_json::to_value(&engine.publish.discovery).unwrap();
        let plan = engine.publish.plan.clone();
        engine.publish_batch_tail(outcome.changed).unwrap();
        assert_eq!(publication_operation_counts(&engine), published);
        assert_eq!(serde_json::to_value(&engine.publish.discovery).unwrap(), discovery);
        assert_eq!(engine.publish.plan, plan);
    }
}

#[test]
fn staged_publication_does_not_complete_the_public_revision() {
    let (mut engine, raw) = retained_publication_engine(212, 1);
    engine.publish_batch_tail(false).unwrap();
    let public_revision = engine.publish.published_facts_revision;
    let public_discovery = serde_json::to_value(&engine.publish.discovery).unwrap();
    let before = publication_operation_counts(&engine);
    let snapshot = engine.begin_start_capture_attempt().unwrap();
    engine.mark_partial(&raw.path, "staged acquisition gap");
    engine.publish_batch_tail(true).unwrap();
    assert_eq!(engine.publish.published_facts_revision, public_revision);
    assert_ne!(engine.publish.facts_revision, public_revision);
    assert_eq!(
        serde_json::to_value(&engine.publish.discovery).unwrap(),
        public_discovery
    );
    assert_eq!(
        publication_operation_counts(&engine),
        (before.0 + 2, before.1)
    );
    engine
        .finish_start_capture_attempt(snapshot, Ok(()))
        .unwrap();
    assert_eq!(engine.publish.published_facts_revision, engine.publish.facts_revision);
    assert!(
        engine
            .publish.plan
            .skipped
            .iter()
            .any(|skip| skip.reason == "staged acquisition gap")
    );
    let published = publication_operation_counts(&engine);
    engine.publish_batch_tail(true).unwrap();
    assert_eq!(publication_operation_counts(&engine), published);
}

#[test]
fn failed_publication_keeps_the_revision_dirty() {
    let (mut engine, _) = retained_publication_engine(213, 1);
    engine.publish_batch_tail(false).unwrap();
    let public_revision = engine.publish.published_facts_revision;
    let discovery = serde_json::to_value(&engine.publish.discovery).unwrap();
    engine.mark_partial("publication failure control", "unpublished later input");
    engine.inputs.manifest_ordinals.push(0); // No parallel manifest: the real merge refuses.
    let before = publication_operation_counts(&engine);
    engine
        .publish_batch_tail(false)
        .expect("a failing tail drops the pass instead of aborting");
    assert!(
        engine.publish.counters.object_skips.iter().any(|skip| {
            skip.subject == "live inventory pass" && skip.reason.contains("dropped")
        }),
        "a counted named gap records the dropped tail: {:?}",
        engine.publish.counters.object_skips
    );
    assert_eq!(engine.publish.published_facts_revision, public_revision);
    assert_ne!(engine.publish.facts_revision, public_revision);
    assert_eq!(serde_json::to_value(&engine.publish.discovery).unwrap(), discovery);
    assert_eq!(
        publication_operation_counts(&engine),
        (before.0 + 1, before.1)
    );
    engine.inputs.manifest_ordinals.clear();
    engine.note_facts_mutated();
    engine.publish_batch_tail(false).unwrap();
    assert_eq!(engine.publish.published_facts_revision, engine.publish.facts_revision);
    assert!(
        engine
            .publish.plan
            .skipped
            .iter()
            .any(|skip| skip.reason == "unpublished later input")
    );
    let published = publication_operation_counts(&engine);
    engine.publish_batch_tail(true).unwrap();
    assert_eq!(publication_operation_counts(&engine), published);
}

#[test]
fn failed_start_does_not_leave_unpublished_state_clean() {
    let (mut engine, _) = retained_publication_engine(214, 1);
    engine.publish_batch_tail(false).unwrap();
    let discovery = serde_json::to_value(&engine.publish.discovery).unwrap();
    let public_revision = engine.publish.published_facts_revision;
    let snapshot = engine.begin_start_capture_attempt().unwrap();
    engine.mark_partial("failed start control", "failure remains public evidence");
    engine.publish_current_capture_facts().unwrap();
    assert_eq!(engine.publish.published_facts_revision, public_revision);
    let failure: Result<()> =
        engine.finish_start_capture_attempt(snapshot, Err(anyhow!("startup control failure")));
    assert_eq!(failure.unwrap_err().to_string(), "startup control failure");
    assert!(engine.publish.capture_facts.staged.is_none());
    assert_ne!(engine.publish.published_facts_revision, engine.publish.facts_revision);
    assert_eq!(serde_json::to_value(&engine.publish.discovery).unwrap(), discovery);
    engine.publish_batch_tail(false).unwrap();
    assert_eq!(engine.publish.published_facts_revision, engine.publish.facts_revision);
    assert!(
        engine
            .publish.plan
            .skipped
            .iter()
            .any(|skip| skip.reason == "failure remains public evidence")
    );
}

#[test]
fn publication_reuse_preserves_later_ambiguity() {
    let (mut engine, raw) = retained_publication_engine(215, 1);
    apply_publication_candidate(&mut engine, &raw);
    engine.publish_batch_tail(false).unwrap();
    let mut shared = engine.publish.plan.slots[0].clone();
    shared.module_ids.push(plan::ModuleId(99));
    let candidate = plan::AttachPlan::from_slots(vec![shared]);
    let changed = engine.latch_candidate_ambiguity(&candidate);
    assert!(changed);
    let before = publication_operation_counts(&engine);
    engine.publish_batch_tail(changed).unwrap();
    assert_eq!(
        publication_operation_counts(&engine),
        (before.0 + 1, before.1 + 1)
    );
    assert_eq!(engine.publish.discovery.module_ambiguous, 1);
    assert_eq!(engine.publish.plan.module_of_slot(0), None);
    assert_eq!(engine.publish.published_facts_revision, engine.publish.facts_revision);
}

/// The ambiguity latch mutates plan state outside commits, so it clears
/// rebuild stability like any other committed-plan mutation.
#[test]
fn ambiguity_latch_clears_rebuild_stability() {
    let (mut engine, raw) = retained_publication_engine(215, 1);
    apply_publication_candidate(&mut engine, &raw);
    let mut shared = engine.publish.plan.slots[0].clone();
    shared.module_ids.push(plan::ModuleId(99));
    let candidate = plan::AttachPlan::from_slots(vec![shared]);
    engine.publish.plan_rebuild_stable = true;
    assert!(engine.latch_candidate_ambiguity(&candidate));
    assert!(
        !engine.publish.plan_rebuild_stable,
        "the latch clears rebuild stability"
    );
}

/// One live rebuild of `raw`, committed and published the way an accepted
/// candidate is; returns its link delta.
fn commit_live_rebuild(engine: &mut Engine, raw: &ScannedModule) -> plan::AttachDelta {
    // Synthetic entries use fake offsets; prove them so the strict live bind
    // accepts this candidate the way the test intends.
    engine
        .publish.pinned
        .prove_scanned_entries_for_test(std::slice::from_ref(raw));
    let candidate = engine
        .live_candidate(engine.publish.pinned.clone(), vec![raw.clone()], Vec::new())
        .unwrap();
    engine.publish.plan = candidate.plan;
    engine.publish.pinned = candidate.pinned;
    engine.publish.modules = candidate.modules;
    engine.publish_current_capture_facts().unwrap();
    candidate.delta
}

/// G-03 through the engine: an admitted provider whose live growth does not
/// fit stays discovered with every endpoint it had, and the same growth seen
/// again publishes one omission record for it, not a growing list — the
/// evidence says the provider is partially covered, never that it is gone.
#[test]
fn a_grown_provider_stays_discovered_and_its_refused_growth_is_published_once() {
    let admitted = p11scope_ebpf_common::MAX_SLOTS - 1;
    let (mut engine, raw) = engine_admitting_overlay(62, admitted);
    let path = raw.path.clone();
    let mut grown = raw.clone();
    grown.tables[0].entries = overlay_entries(&raw, first_offsets(admitted + 2));
    for _ in 0..2 {
        let delta = commit_live_rebuild(&mut engine, &grown);
        assert!(delta.new.is_empty(), "{:?}", delta.new);
        assert!(delta.replace.is_empty());
        assert!(
            delta.retire.is_empty(),
            "{} admitted endpoints retired",
            delta.retire.len()
        );
    }
    assert_eq!(engine.publish.plan.slots.len(), admitted as usize);
    assert_eq!(engine.publish.plan.active_slot_count(), admitted as usize);
    assert_eq!(
        engine.publish.discovery.modules.len(),
        1,
        "the grown provider stays discovered"
    );
    assert_eq!(
        engine.publish.discovery.modules_skipped.len(),
        1,
        "{:?}",
        engine.publish.discovery.modules_skipped
    );
    let omission = &engine.publish.discovery.modules_skipped[0];
    assert_eq!(omission.name, path);
    assert!(
        omission.reason.starts_with("admitted module needs 2 more;"),
        "{omission:?}"
    );
    assert_eq!(engine.publish.plan.modules_skipped.len(), 1);
}

/// G-03: a provider whose refused growth grows further publishes the larger
/// omission — still one record for the module, never the stale first one.
#[test]
fn a_larger_growth_replaces_the_published_growth_omission() {
    let admitted = p11scope_ebpf_common::MAX_SLOTS - 1;
    let (mut engine, raw) = engine_admitting_overlay(63, admitted);
    let mut grown = raw.clone();
    grown.tables[0].entries = overlay_entries(&raw, first_offsets(admitted + 2));
    commit_live_rebuild(&mut engine, &grown);
    assert!(
        engine.publish.discovery.modules_skipped[0]
            .reason
            .starts_with("admitted module needs 2 more;"),
        "{:?}",
        engine.publish.discovery.modules_skipped
    );
    grown.tables[0].entries = overlay_entries(&raw, first_offsets(admitted + 5));
    let delta = commit_live_rebuild(&mut engine, &grown);
    assert!(delta.new.is_empty() && delta.replace.is_empty() && delta.retire.is_empty());
    assert_eq!(
        engine.publish.discovery.modules_skipped.len(),
        1,
        "{:?}",
        engine.publish.discovery.modules_skipped
    );
    let omission = &engine.publish.discovery.modules_skipped[0];
    assert!(
        omission.reason.starts_with("admitted module needs 5 more;"),
        "{omission:?}"
    );
    assert_eq!(
        engine.publish.plan.modules_skipped,
        [plan::Skipped {
            subject: omission.name.clone(),
            reason: omission.reason.clone(),
        }]
    );
}

/// G-03: omission exposure is capture history. A growth whose omission later
/// shrinks keeps publishing the largest omission the capture saw: the calls
/// through the endpoints omitted earlier were missed all the same.
#[test]
fn a_smaller_later_growth_keeps_the_larger_published_omission() {
    let admitted = p11scope_ebpf_common::MAX_SLOTS - 1;
    let (mut engine, raw) = engine_admitting_overlay(65, admitted);
    let mut grown = raw.clone();
    grown.tables[0].entries = overlay_entries(&raw, first_offsets(admitted + 5));
    commit_live_rebuild(&mut engine, &grown);
    grown.tables[0].entries = overlay_entries(&raw, first_offsets(admitted + 2));
    let delta = commit_live_rebuild(&mut engine, &grown);
    assert!(delta.new.is_empty() && delta.replace.is_empty() && delta.retire.is_empty());
    assert_eq!(
        engine.publish.discovery.modules_skipped.len(),
        1,
        "{:?}",
        engine.publish.discovery.modules_skipped
    );
    let omission = &engine.publish.discovery.modules_skipped[0];
    assert!(
        omission.reason.starts_with("admitted module needs 5 more;"),
        "{omission:?}"
    );
    assert_eq!(
        engine.publish.plan.modules_skipped,
        [plan::Skipped {
            subject: omission.name.clone(),
            reason: omission.reason.clone(),
        }]
    );
}

/// G-03: a module whose growth was omitted and that is later refused whole —
/// its sources list none of the endpoints it had any more — is published as
/// refused, not left reading "partially covered".
#[test]
fn a_later_whole_refusal_replaces_a_published_growth_omission() {
    let admitted = p11scope_ebpf_common::MAX_SLOTS - 1;
    let (mut engine, raw) = engine_admitting_overlay(64, admitted);
    let mut grown = raw.clone();
    grown.tables[0].entries = overlay_entries(&raw, first_offsets(admitted + 2));
    commit_live_rebuild(&mut engine, &grown);
    assert!(plan::is_growth_omission(
        &engine.publish.discovery.modules_skipped[0].reason
    ));
    // The provider changed: it lists only the two endpoints it never had.
    let mut changed = raw.clone();
    changed.tables[0].entries =
        overlay_entries(&raw, first_offsets(admitted + 2).skip(admitted as usize));
    let delta = commit_live_rebuild(&mut engine, &changed);
    assert_eq!(delta.retire.len(), admitted as usize);
    assert!(delta.new.is_empty());
    assert_eq!(engine.publish.plan.active_slot_count(), 0);
    assert_eq!(
        engine.publish.discovery.modules_skipped.len(),
        1,
        "{:?}",
        engine.publish.discovery.modules_skipped
    );
    let refusal = &engine.publish.discovery.modules_skipped[0];
    assert!(
        refusal.reason.starts_with("module needs 2 more;")
            && refusal.reason.contains("refusing to attach a prefix")
            && refusal.reason.contains("--module")
            && refusal.reason.contains("--exclude-module"),
        "{refusal:?}"
    );
    assert!(!plan::is_growth_omission(&refusal.reason), "{refusal:?}");
}

/// PD-T6-1: whole refusals are a high-water mark too. A module refused whole
/// that later needs more publishes the larger need, and a later smaller need
/// keeps it: what the capture could not attach is history.
#[test]
fn a_larger_whole_refusal_replaces_the_published_whole_refusal() {
    let admitted = p11scope_ebpf_common::MAX_SLOTS - 1;
    let (mut engine, raw) = engine_admitting_overlay(66, admitted);
    let mut changed = raw.clone();
    let mut refuse_needing = |engine: &mut Engine, needed: u32| {
        changed.tables[0].entries = overlay_entries(
            &raw,
            first_offsets(admitted + needed).skip(admitted as usize),
        );
        commit_live_rebuild(engine, &changed);
        assert_eq!(
            engine.publish.discovery.modules_skipped.len(),
            1,
            "{:?}",
            engine.publish.discovery.modules_skipped
        );
        engine.publish.discovery.modules_skipped[0].reason.clone()
    };
    let first = refuse_needing(&mut engine, 2);
    assert!(first.starts_with("module needs 2 more;"), "{first}");
    let larger = refuse_needing(&mut engine, 5);
    assert!(larger.starts_with("module needs 5 more;"), "{larger}");
    let smaller = refuse_needing(&mut engine, 3);
    assert!(
        smaller.starts_with("module needs 5 more;"),
        "a smaller later need keeps the larger one: {smaller}"
    );
    assert_eq!(engine.publish.plan.active_slot_count(), 0);
}

/// PA-5 I1: a later prefix record replaces an earlier whole-refusal record
/// for the same closure module in the engine history the report renders.
/// Without this the report says "not attached" while the prefix counts.
/// This pins the replacement rule that `merge_current` applies: a known
/// whole-refusal reason plus a new prefix reason for one module replaces.
#[test]
fn a_later_closure_prefix_replaces_the_earlier_whole_refusal() {
    // Real planner reason shapes (from `plan::tests`): a whole refusal names
    // the lookalike tables with the first-plan wording, and a prefix names
    // its covered templates. Same subject, same module.
    let whole = "module needs 6283 more; only 512 attach slots are available; 68 are in use \
         (68 active, 0 retired; held by /opt/p11-kit-trust.so 68) - refusing to attach a prefix \
         of its 64 lookalike function tables (a proxy closure array is admitted whole, as a prefix \
         when mapped before the capture's first plan, or as published tables)";
    let prefix = "2 of 64 template tables attached; calls through the others are not counted (closure_prefix)";
    assert!(
        plan::is_closure_array_refusal(whole),
        "whole refusal recognized"
    );
    assert!(
        !plan::is_closure_array_prefix(whole),
        "whole refusal is not a prefix"
    );
    assert!(plan::is_closure_array_prefix(prefix), "prefix recognized");
    assert!(
        !plan::is_closure_array_refusal(prefix),
        "prefix is not a whole refusal"
    );
    // The `merge_current` rule: known whole-refusal + new prefix => replace.
    let replaces = plan::is_closure_array_refusal(whole) && plan::is_closure_array_prefix(prefix);
    assert!(
        replaces,
        "a later prefix replaces the earlier whole refusal"
    );
    // And not the reverse: a known prefix is never replaced by a whole refusal.
    let reverse = plan::is_closure_array_refusal(prefix) && plan::is_closure_array_prefix(whole);
    assert!(!reverse, "a whole refusal never replaces a prefix");
}

/// JK-22a: a later provider-prefix record replaces an earlier whole-refusal
/// record for the same provider module in the engine history the report
/// renders — and a later whole refusal never replaces a published prefix.
/// Real planner outputs both times: a crowded shared-scope publish refuses
/// the heuristic provider whole, and the corroborated rescan admits its
/// leading tables as a prefix under the same crowd.
#[test]
fn a_later_provider_prefix_replaces_the_earlier_whole_refusal() {
    use plan::AdmissionScope;
    let free = 112usize;
    let filled = p11scope_ebpf_common::MAX_SLOTS as usize - free;
    // The filler crowds the budget identically in every publish.
    let mut filler = overlay_module(overlay_key(58));
    filler.tables[0].entries = overlay_entries(&filler, first_offsets(filled as u32));
    filler.tables[0].live_return = true;
    // The provider's three tables (150 endpoints): heuristic at first, so
    // the crowded publish refuses it whole; the rescan corroborates its
    // leading table, so the same crowd admits a 100-endpoint prefix.
    let provider_key = overlay_key(59);
    // Both modules keep the fixture path pinning reconciles by; the filler
    // is admitted, so the provider owns the only skip record either way.
    let provider_scan = |published: bool| {
        let mut provider = overlay_module(provider_key);
        let base = provider.tables[0].clone();
        provider.tables = (0..3)
            .map(|table| {
                let mut candidate = base.clone();
                candidate.address = 0x7000 + table * 0x1000;
                candidate.file_offset = Some(table * 0x1000);
                candidate.live_return = published && table == 0;
                candidate.entries = (0..50)
                    .map(|entry| ScannedEntry {
                        name: "C_Sign",
                        object: provider_key,
                        object_path: provider.path.clone(),
                        file_offset: (table * 50 + entry) * 8,
                    })
                    .collect();
                candidate
            })
            .collect();
        provider
    };
    let publish = |engine: &mut Engine, scans: &[ScannedModule]| {
        let entries: Vec<(scopekit_procfs::maps::ObjectKey, &str, i64)> = scans
            .iter()
            .map(|scan| (scan.key, OVERLAY_SHA, 1))
            .collect();
        let mut pins = overlay_pins(&entries);
        own_all_raws(&mut pins);
        let (modules, skipped) = bind_scanned_modules(scans, &mut pins);
        assert!(skipped.is_empty(), "{skipped:?}");
        let plan = plan::build_from_sources_scoped(
            &modules,
            &[],
            &pins,
            false,
            AdmissionScope::Shared,
            false,
        );
        engine.publish.plan = plan;
        engine.publish.pinned = pins;
        engine.publish.modules = modules;
        engine
            .publish.capture_facts
            .bind_plan_module_ids(&mut engine.publish.plan, &engine.publish.modules, &[], &engine.publish.pinned)
            .unwrap();
        engine.publish_current_capture_facts().unwrap();
    };
    let mut engine = Engine::empty();
    // Crowded: the heuristic provider is refused whole.
    publish(&mut engine, &[filler.clone(), provider_scan(false)]);
    assert_eq!(engine.publish.plan.slots.len(), filled, "only the filler attached");
    assert_eq!(
        engine.publish.discovery.modules_skipped.len(),
        1,
        "{:?}",
        engine.publish.discovery.modules_skipped
    );
    let whole = &engine.publish.discovery.modules_skipped[0];
    assert_eq!(whole.name, OVERLAY_PATH);
    assert_eq!(
        plan::whole_refusal_needed_count(&whole.reason),
        Some(150),
        "refused whole with its complete demand: {}",
        whole.reason
    );
    assert!(
        !plan::is_provider_prefix(&whole.reason),
        "never a prefix: {}",
        whole.reason
    );
    // Corroborated: the same crowd admits the leading-tables prefix, and
    // the prefix replaces the stale whole refusal in capture history.
    publish(&mut engine, &[filler.clone(), provider_scan(true)]);
    assert_eq!(
        engine.publish.plan.slots.len(),
        filled + 100,
        "the prefix attached beside the filler"
    );
    assert_eq!(
        engine.publish.discovery.modules_skipped.len(),
        1,
        "{:?}",
        engine.publish.discovery.modules_skipped
    );
    let prefix = &engine.publish.discovery.modules_skipped[0];
    assert_eq!(prefix.name, OVERLAY_PATH);
    assert!(
        prefix.reason.contains("100 of 150 endpoints attached")
            && plan::is_provider_prefix(&prefix.reason),
        "the prefix replaces the whole refusal: {}",
        prefix.reason
    );
    // And not the reverse: republishing the crowded whole refusal keeps
    // the prefix as the capture's record.
    publish(&mut engine, &[filler.clone(), provider_scan(false)]);
    assert_eq!(
        engine.publish.discovery.modules_skipped.len(),
        1,
        "{:?}",
        engine.publish.discovery.modules_skipped
    );
    assert!(
        plan::is_provider_prefix(&engine.publish.discovery.modules_skipped[0].reason),
        "a whole refusal never replaces a prefix: {}",
        engine.publish.discovery.modules_skipped[0].reason
    );
}

/// I-A (tier-3 review of port3 fix1): a capacity lowering and a growth
/// omission for one module keep separate high-water entries — neither
/// replaces nor blocks the other, in either arrival order. Both plans
/// below are real planner outputs for the same provider: one tick
/// lowers its returning semantics at capacity, another omits its
/// fresh growth; the capture history must count both gaps either way.
#[test]
fn capacity_lowering_and_growth_omission_keep_separate_high_water_marks() {
    use plan::AdmissionScope;
    let a_key = overlay_key(66);
    let filler_key = overlay_key(67);
    let mut pins = overlay_pins(&[(a_key, OVERLAY_SHA, 1), (filler_key, OVERLAY_SHA, 1)]);
    own_all_raws(&mut pins);
    let pristine_a = overlay_module(a_key);
    let pristine_filler = overlay_module(filler_key);
    let a_obj = pins
        .id_for_scanned(&pristine_a, a_key, OVERLAY_PATH)
        .expect("the provider pin resolves");
    let filler_obj = pins
        .id_for_scanned(&pristine_filler, filler_key, OVERLAY_PATH)
        .expect("the filler pin resolves");
    let sole_complete = |scan: ScannedModule, object: PinnedObjectId| {
        let names: Vec<&str> = pkcs11_module::FUNCTION_LIST_FIELDS
            .iter()
            .map(|field| field.name)
            .collect();
        assert_eq!(names.len(), 68);
        let entries: Vec<ScannedEntry> = names
            .into_iter()
            .enumerate()
            .map(|(index, name)| ScannedEntry {
                name,
                object: scan.key,
                object_path: scan.path.clone(),
                file_offset: 0x1000 + index as u64 * 8,
            })
            .collect();
        let exports: std::sync::Arc<[(String, u64)]> = std::sync::Arc::from(
            entries
                .iter()
                .map(|entry| (entry.name.to_string(), entry.file_offset))
                .collect::<Vec<_>>(),
        );
        ReconciledModule {
            exports,
            getter_present: false,
            witness_fault: false,
            object,
            entry_objects: vec![vec![object; entries.len()]],
            forward_verified: vec![vec![false; entries.len()]],
            scanned: ScannedModule {
                table_decode_attempted: false,
                tables_scan_finished: true,
                tables_decode_stopped: false,
                tables: vec![ScannedTable {
                    version: (2, 40),
                    walk: "full",
                    entries,
                    null_entries: vec![],
                    unpinned: vec![],
                    address: 0x7000,
                    file_offset: Some(0),
                    live_return: false,
                    manifest_supported: false,
                    extension_impossible: false,
                }],
                ..scan
            },
        }
    };
    let provider = |scan: ScannedModule, object: PinnedObjectId, entries: usize| {
        let table_entries: Vec<ScannedEntry> = (0..entries)
            .map(|entry| ScannedEntry {
                name: "C_Sign",
                object: scan.key,
                object_path: scan.path.clone(),
                file_offset: entry as u64 * 8,
            })
            .collect();
        ReconciledModule {
            exports: Default::default(),
            getter_present: false,
            witness_fault: false,
            object,
            entry_objects: vec![vec![object; entries]],
            forward_verified: vec![vec![false; entries]],
            scanned: ScannedModule {
                table_decode_attempted: false,
                tables: vec![ScannedTable {
                    version: (2, 40),
                    walk: "full",
                    entries: table_entries,
                    null_entries: vec![],
                    unpinned: vec![],
                    address: 0x10_0000,
                    file_offset: Some(0),
                    live_return: true,
                    manifest_supported: false,
                    extension_impossible: false,
                }],
                ..scan
            },
        }
    };
    let count_only_copy = |module: &ReconciledModule| {
        let mut copy = module.clone();
        copy.scanned.tables_scan_finished = false;
        for table in &mut copy.scanned.tables {
            table.live_return = false;
            table.manifest_supported = false;
        }
        copy
    };
    let empty = PinnedObjects::empty();
    let build = |modules: &[ReconciledModule]| {
        plan::build_from_sources_scoped(modules, &[], &empty, false, AdmissionScope::Named, false)
    };
    let filler = provider(
        pristine_filler.clone(),
        filler_obj,
        p11scope_ebpf_common::MAX_SLOTS as usize - 68,
    );
    let a_sem = sole_complete(pristine_a.clone(), a_obj);
    // One tick lowers the provider's returning semantics at capacity.
    let mut plan_lower = build(&[filler.clone(), count_only_copy(&a_sem)]);
    assert_eq!(
        plan_lower.slots.len(),
        p11scope_ebpf_common::MAX_SLOTS as usize
    );
    let retired = plan_lower.rebuild_from_sources(std::slice::from_ref(&filler), &[], &empty);
    plan_lower.extend_exact(retired).unwrap();
    assert_eq!(plan_lower.retired_slots().len(), 68);
    let remembered = plan_lower.retired_keys().clone();
    plan_lower.set_revivable(remembered);
    let rebuilt = plan_lower.rebuild_from_sources(&[filler.clone(), a_sem.clone()], &[], &empty);
    plan_lower.extend_exact(rebuilt).unwrap();
    let lower_records: Vec<_> = plan_lower.refused_modules_typed().collect();
    assert_eq!(lower_records.len(), 1, "{lower_records:?}");
    assert_eq!(lower_records[0].0, a_obj);
    assert_eq!(lower_records[0].2, plan::RefusalKind::CapacityLowering);
    assert!(
        plan::is_capacity_lowering(&lower_records[0].1.reason),
        "real lowering record: {}",
        lower_records[0].1.reason
    );
    // Another tick omits the same provider's fresh growth instead.
    let mut a_grown = a_sem.clone();
    a_grown.scanned.tables[0]
        .entries
        .extend((68..108u64).map(|index| ScannedEntry {
            name: "C_Sign",
            object: a_key,
            object_path: OVERLAY_PATH.into(),
            file_offset: 0x1000 + index * 8,
        }));
    a_grown.entry_objects[0].extend([a_obj; 40]);
    a_grown.forward_verified[0].extend([false; 40]);
    let mut plan_omit = build(&[filler, a_sem]);
    assert_eq!(
        plan_omit.slots.len(),
        p11scope_ebpf_common::MAX_SLOTS as usize
    );
    let snapshot = build(std::slice::from_ref(&a_grown));
    plan_omit.extend_exact(snapshot).unwrap();
    let omit_records: Vec<_> = plan_omit.refused_modules_typed().collect();
    assert_eq!(omit_records.len(), 1, "{omit_records:?}");
    assert_eq!(omit_records[0].0, a_obj);
    assert_eq!(omit_records[0].2, plan::RefusalKind::GrowthOmission);
    assert_eq!(
        plan::growth_omitted_count(&omit_records[0].1.reason),
        Some(40),
        "real omission record: {}",
        omit_records[0].1.reason
    );
    // Both orders: the lowering never replaces or blocks the omission.
    let timing = pins.owned_timing_key(a_obj).unwrap();
    for (label, first, second) in [
        ("lowering first", &plan_lower, &plan_omit),
        ("omission first", &plan_omit, &plan_lower),
    ] {
        let mut facts = CaptureFacts::default();
        facts.resolve_module_id(&timing).unwrap();
        let counters = DiscoveryCounters::default();
        let merge = |facts: &mut CaptureFacts, plan: &plan::AttachPlan| {
            facts
                .merge_current(
                    plan,
                    &pins,
                    &[],
                    &[],
                    &[],
                    &counters,
                    &crate::prearm_module::PrearmState::empty(),
                    &BTreeMap::new(),
                )
                .unwrap();
        };
        merge(&mut facts, first);
        merge(&mut facts, second);
        let mut published = plan::build_from_reconciled_modules(&[]);
        facts.apply_to_plan(&mut published);
        let reasons: Vec<&str> = published
            .modules_skipped
            .iter()
            .map(|skipped| skipped.reason.as_str())
            .collect();
        assert_eq!(
            reasons.len(),
            2,
            "{label}: both gaps are counted: {reasons:?}"
        );
        assert!(
            reasons
                .iter()
                .any(|reason| plan::is_growth_omission(reason)),
            "{label}: the omission survives: {reasons:?}"
        );
        assert!(
            reasons
                .iter()
                .any(|reason| plan::is_capacity_lowering(reason)),
            "{label}: the lowering survives: {reasons:?}"
        );
        let kinds: Vec<plan::RefusalKind> = facts
            .history
            .refusals
            .values()
            .map(|(_, kind)| *kind)
            .collect();
        assert_eq!(
            kinds,
            [plan::RefusalKind::GrowthOmission],
            "{label}: the refusal entry keeps the omission"
        );
    }
}
