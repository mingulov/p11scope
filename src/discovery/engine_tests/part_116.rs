
/// Omission gaps stay silent when the omitted object has no live
/// claimant left: the victim's view is fully retired and dropped, so
/// its rows are retirement, not unattributed use. Fails while
/// construction files pin-loss gaps for unclaimed rows.
#[test]
fn candidate_build_with_dropped_owner_files_no_omission_gap() {
    let (mut engine, victim, _healthy, victim_reconciled) =
        committed_two_provider_engine_with_pin_loss();
    let victim_view = victim_reconciled.scanned.view;
    engine.view_table.views.retain(|view| view.id() != victim_view);
    assert!(
        engine.view_table.views.iter().all(|view| view.id() != victim_view),
        "the victim's view is gone"
    );
    let raw_b = overlay_module(overlay_key(87));
    let candidate = engine
        .live_candidate(engine.publish.pinned.clone(), vec![raw_b], Vec::new())
        .expect("construction admits the degraded candidate");
    assert!(
        candidate.pinned.summary(victim).is_none(),
        "the victim stays pinless in the candidate"
    );
    let gaps: Vec<&str> = engine
        .publish.capture_facts
        .history
        .losses
        .values()
        .filter(|loss| loss.reason.contains("lost its comparable pin"))
        .map(|loss| loss.reason.as_str())
        .collect();
    assert!(
        gaps.is_empty(),
        "a dropped owner's rows retire silently: {gaps:?}"
    );
}

/// Sole-complete-shaped reconciled module over an overlay pin: 68-entry
/// own-object table with agreeing exports. A finished scan grants
/// standard layout; an unfinished one only re-proves it (carry).
fn sole_table_module(
    key: ObjectKey,
    view: ProcessViewId,
    object: PinnedObjectId,
    finished: bool,
) -> ReconciledModule {
    let names: Vec<&str> = pkcs11_module::FUNCTION_LIST_FIELDS
        .iter()
        .map(|field| field.name)
        .collect();
    assert_eq!(names.len(), 68, "sole-complete shape needs 68 functions");
    let entries: Vec<ScannedEntry> = names
        .into_iter()
        .enumerate()
        .map(|(index, name)| ScannedEntry {
            name,
            object: key,
            object_path: OVERLAY_PATH.into(),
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
            key_is_identity: false,
            module_hint: None,
            mapped_identity: None,
            double_loaded: false,
            same_file_loads: 1,
            pre_copy_up: None,
            view,
            mount_namespace: crate::process::MountNamespaceId {
                device: 1,
                inode: key.device.minor,
            },
            key,
            path: OVERLAY_PATH.into(),
            tables_scan_finished: finished,
            tables_decode_stopped: !finished,
            decoder_abi: Some(scopekit_elf::ElfAbi::Lp64),
            exports: vec!["C_GetFunctionList".into()],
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
            interfaces: vec![],
        },
    }
}

/// A carried module that loses its pin after the build refuses
/// like all fresh input: the victim's verified sole-complete table
/// re-proves unfinished across the rebuild (carry: no delta entry,
/// module retained), but the freshly bound module without a pin
/// fails both predicates, so preflight refuses and committed state
/// is preserved. Fails while a carried pinless module slips past
/// the guard.
#[test]
fn candidate_carry_with_pin_loss_refuses() {
    let key_v = overlay_key(86);
    let key_h = overlay_key(87);
    let view_v = ProcessViewId::for_test(86);
    let view_h = ProcessViewId::for_test(87);
    let dir = tempfile::tempdir().expect("backing dir");
    let mut pins = overlay_pins(&[(key_v, OVERLAY_SHA, 1)]);
    overlay_reback(&mut pins, &overlay_backing_file(&dir, "a.so"));
    let mut pins_h = overlay_pins(&[(key_h, OVERLAY_SHA, 2)]);
    overlay_reback(&mut pins_h, &overlay_backing_file(&dir, "b.so"));
    record_scan_ownership(&mut pins, view_v, key_v, OVERLAY_PATH);
    record_scan_ownership(&mut pins_h, view_h, key_h, OVERLAY_PATH);
    assert!(pins.absorb(pins_h).is_empty());
    let id_v = pins
        .pinned()
        .find(|summary| summary.key == key_v)
        .expect("victim pin")
        .id;
    let victim_finished = sole_table_module(key_v, view_v, id_v, true);
    let victim_unfinished = sole_table_module(key_v, view_v, id_v, false);
    let raw_h = overlay_module(key_h);
    pins.set_pin_exports_for_test(id_v, victim_finished.exports.to_vec());
    pins.prove_scanned_entries_for_test(&[
        victim_finished.scanned.clone(),
        victim_unfinished.scanned.clone(),
        raw_h.clone(),
    ]);
    // Default-bind the victim once so the strict rebind at construction
    // finds retained inputs; the committed plan below still uses the
    // hand-built sole shape (default bind cannot mint agreeing exports).
    let (setup_rec, skipped) =
        bind_scanned_modules(&[victim_finished.scanned.clone(), raw_h.clone()], &mut pins);
    assert!(skipped.is_empty(), "{skipped:?}");
    assert_eq!(setup_rec.len(), 2, "setup binds victim and healthy");
    let healthy_rec = vec![setup_rec[1].clone()];
    let mut engine = Engine::empty();
    engine
        .view_table.views
        .push(ProcessView::open(view_v, std::process::id()).unwrap());
    engine
        .view_table.views
        .push(ProcessView::open(view_h, std::process::id()).unwrap());
    engine.publish.plan = plan::build_from_reconciled_modules(&[victim_finished, healthy_rec[0].clone()]);
    engine.publish.pinned = pins;
    engine.publish.modules = healthy_rec.clone();
    engine
        .publish.modules
        .insert(0, sole_table_module(key_v, view_v, id_v, true));
    engine
        .publish.capture_facts
        .bind_plan_module_ids(&mut engine.publish.plan, &engine.publish.modules, &[], &engine.publish.pinned)
        .unwrap();
    engine.publish_current_capture_facts().unwrap();
    let victim_module = engine
        .publish.plan
        .modules
        .iter()
        .find(|m| m.object == id_v)
        .expect("the victim is planned")
        .clone();
    let victim_slots: Vec<_> = engine
        .publish.plan
        .slots
        .iter()
        .filter(|slot| slot.module_ids == vec![victim_module.id])
        .collect();
    assert_eq!(victim_slots.len(), 68, "the victim plans 68 sole slots");
    assert!(
        victim_slots.iter().all(|slot| slot.semantic_authorized),
        "the finished scan grants semantics"
    );
    assert!(
        victim_slots.iter().all(|slot| {
            engine
                .publish.plan
                .standard_layout_slots_for_test()
                .contains(&slot.index)
        }),
        "the victim slots carry standard layout"
    );
    // The rescan re-proves the verified table unfinished: extend
    // carries all 68 slots with no delta entry while the module stays
    // planned. A pinless rescan could never bind, so carry plus a
    // missing pin is reachable only as post-build staleness — and the
    // carried module was freshly bound, so both predicates refuse it.
    engine.publish.modules.clear();
    let candidate = engine
        .live_candidate(
            engine.publish.pinned.clone(),
            vec![victim_unfinished.scanned.clone(), raw_h],
            Vec::new(),
        )
        .expect("construction admits the carried candidate");
    for op in candidate
        .delta
        .new
        .iter()
        .chain(candidate.delta.replace.iter())
        .chain(candidate.delta.retire.iter())
    {
        assert_ne!(op.object, id_v, "the carried victim takes no delta entry");
    }
    assert!(
        candidate.plan.modules.iter().any(|m| m.object == id_v),
        "the carried victim stays in the candidate plan"
    );
    engine.publish.pinned.remove_pin_for_test(id_v);
    assert!(
        !candidate_identity_is_complete(&candidate.plan, &candidate.modules, &engine.publish.pinned),
        "the whole-candidate predicate refuses the carried pinless module"
    );
    assert!(
        !candidate_mutation_inputs_are_complete(
            &candidate.modules,
            &candidate.delta,
            &engine.publish.pinned
        ),
        "the mutation-input predicate refuses the freshly bound pinless module"
    );
    let stale = LiveCandidate {
        pinned: engine.publish.pinned.clone(),
        modules: candidate.modules.clone(),
        plan: candidate.plan.clone(),
        delta: plan::AttachDelta {
            new: candidate.delta.new.clone(),
            replace: candidate.delta.replace.clone(),
            retire: candidate.delta.retire.clone(),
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
    let err = engine
        .preflight_candidate_publication(&stale)
        .expect_err("preflight refuses the carried pinless module");
    assert!(
        format!("{err:#}").contains("pinned identity"),
        "the refusal names identity: {err:#}"
    );
    let kept: Vec<_> = engine
        .publish.plan
        .slots
        .iter()
        .filter(|slot| {
            slot.module_ids == vec![victim_module.id] && engine.publish.plan.is_active(slot.index)
        })
        .collect();
    assert_eq!(kept.len(), 68, "refusal preserves the committed slots");
    assert!(
        kept.iter().all(|slot| slot.descriptor_index != 0),
        "refusal preserves the committed descriptors"
    );
}

/// Unmapped omission with a live view files (fail closed): the
/// victim's view retired through production removal, which drops its
/// raw link, while an unrelated view lives — the gap discloses the
/// uncertainty. Pins the multi-view retired-owner limitation: a
/// spurious but conservative gap, never misattribution.
#[test]
fn candidate_build_with_retired_owner_files_fail_closed_gap() {
    let (mut engine, victim, _healthy, victim_reconciled) =
        committed_two_provider_engine_with_pin_loss();
    let victim_view = victim_reconciled.scanned.view;
    engine
        .publish.pinned
        .retire_view_only_if_proven_gone(victim_view, RetirementProof::OperatorRemoval);
    engine.view_table.views.retain(|view| view.id() != victim_view);
    let victim_key = engine
        .publish.plan
        .modules
        .iter()
        .find(|m| m.object == victim)
        .expect("the victim stays planned")
        .key;
    assert!(
        engine.publish.pinned.raw_owner_views(&victim_key).is_empty(),
        "retirement drops the raw view link"
    );
    let raw_b = overlay_module(overlay_key(87));
    engine
        .live_candidate(engine.publish.pinned.clone(), vec![raw_b], Vec::new())
        .expect("construction admits the degraded candidate");
    let gaps: Vec<&str> = engine
        .publish.capture_facts
        .history
        .losses
        .values()
        .filter(|loss| loss.reason.contains("lost its comparable pin"))
        .map(|loss| loss.reason.as_str())
        .collect();
    assert_eq!(
        gaps.len(),
        1,
        "unmapped omission with a live view files: {gaps:?}"
    );
}

/// Candidate preflight with a pinless committed-plan module passes
/// instead of bailing: only fresh mutation inputs need exact pins.
/// Fails while preflight refuses the whole candidate on staleness.
#[test]
fn preflight_passes_pinless_plan_module() {
    let (engine, victim, healthy, _) = committed_two_provider_engine_with_pin_loss();
    let candidate = LiveCandidate {
        pinned: engine.publish.pinned.clone(),
        modules: Vec::new(),
        plan: engine.publish.plan.clone(),
        delta: plan::AttachDelta {
            new: Vec::new(),
            replace: Vec::new(),
            retire: Vec::new(),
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
    assert!(candidate.pinned.summary(victim).is_none());
    assert!(candidate.pinned.summary(healthy).is_some());
    engine
        .preflight_candidate_publication(&candidate)
        .expect("preflight passes the degraded candidate");
}

/// A pinless freshly reconciled module still refuses the candidate:
/// attach inputs without exact identity never proceed. Control that
/// pins the preserved refusal on both the current and narrowed
/// predicate.
#[test]
fn fresh_module_without_pin_still_refuses_candidate() {
    let (engine, victim, _, victim_reconciled) = committed_two_provider_engine_with_pin_loss();
    let candidate = LiveCandidate {
        pinned: engine.publish.pinned.clone(),
        modules: vec![victim_reconciled],
        plan: engine.publish.plan.clone(),
        delta: plan::AttachDelta {
            new: Vec::new(),
            replace: Vec::new(),
            retire: Vec::new(),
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
    assert!(candidate.pinned.summary(victim).is_none());
    let err = engine
        .preflight_candidate_publication(&candidate)
        .expect_err("fresh pinless input still refuses");
    assert!(
        format!("{err:#}").contains("pinned identity"),
        "the refusal names identity: {err:#}"
    );
}

/// Applying a candidate over a pinless committed plan publishes the
/// healthy rows plus the victim gap: the victim is never attached
/// without identity, and the healthy module keeps flowing.
#[test]
fn candidate_apply_publishes_healthy_rows_plus_victim_gap() {
    let (mut engine, victim, healthy, _) = committed_two_provider_engine_with_pin_loss();
    let victim_path = engine.publish.plan.modules[0].path.clone();
    let healthy_id = engine.publish.plan.modules[1].id;
    let raw_b = overlay_module(overlay_key(87));
    let candidate = engine
        .live_candidate(engine.publish.pinned.clone(), vec![raw_b], Vec::new())
        .expect("construction admits the degraded candidate");
    let mut session = ScriptedSession::default();
    let mut additions = true;
    engine
        .apply_candidate(&mut session, candidate, &mut additions, false, &[])
        .expect("the degraded candidate applies");
    engine.publish_batch_tail(false).unwrap();
    let ids: Vec<_> = engine
        .publish.discovery
        .modules
        .iter()
        .map(|module| module.id)
        .collect();
    assert!(
        ids.contains(&healthy_id),
        "the healthy module publishes: {ids:?}"
    );
    let expected = format!(
        "planned object '{}' lost its comparable pin before evidence rendered; its calls are unattributed",
        victim_path
    );
    let gaps: Vec<(&str, &str)> = engine
        .publish.capture_facts
        .history
        .losses
        .values()
        .filter(|loss| loss.reason.contains("lost its comparable pin"))
        .map(|loss| (loss.subject.as_str(), loss.reason.as_str()))
        .collect();
    assert_eq!(
        gaps,
        vec![("planned provider object", expected.as_str())],
        "one exact gap names the omitted victim"
    );
    assert!(
        engine.publish.pinned.summary(victim).is_none(),
        "the victim never regained a pin through the apply"
    );
    assert!(
        engine.publish.pinned.summary(healthy).is_some(),
        "the healthy pin is untouched"
    );
}

/// Drives rounds until one more pass with `error` has dropped (bounded):
/// an incidental healthy round under load only costs an extra round.
fn drop_one_more_pass(
    engine: &mut Engine,
    session: &mut ScriptedSession,
    pid: u32,
    error: &str,
    forced: bool,
) {
    let before = engine.dropped_pass_count_for_test(error);
    for _round in 0..12 {
        assert!(engine.request_refresh(pid, None));
        if forced {
            engine.apply_knobs.fail_next_apply_for_test = true;
        }
        apply_ordinary_batch(engine, session, vec![]).expect("a dropped pass still returns Ok");
        if engine.dropped_pass_count_for_test(error) > before {
            return;
        }
    }
    panic!("no pass dropped with {error:?} within twelve rounds");
}

fn published_inventory_pass_gaps(engine: &Engine) -> Vec<&Skipped> {
    engine
        .publish.plan
        .skipped
        .iter()
        .filter(|skip| skip.subject == "live inventory pass")
        .collect()
}

/// However many passes drop, the published plan (which the capture JSON
/// `evidence.skipped` maps one to one) holds exactly one dropped-pass
/// gap, and its reason stays the first drop's text: every publishing
/// layer keys gaps by subject plus reason and only adds, so a rewritten
/// reason would publish one entry per drop.
#[test]
fn repeated_drops_publish_exactly_one_fixed_gap() {
    const ERROR: &str = "test-forced apply failure";
    let child = ParkedSleep::spawn_parked(std::process::Command::new("sleep").arg("600"));

    let pid = child.pid();
    let (mut engine, _dir) = engine_over_cgroup_naming(&[pid]);
    let mut session = ScriptedSession::with_records([], 0);
    apply_ordinary_batch(&mut engine, &mut session, vec![]).unwrap();
    assert_eq!(engine.view_table.views.len(), 1);
    engine.scheduler.set_tick_quantum_ns_for_test(u64::MAX);
    drop_one_more_pass(&mut engine, &mut session, pid, ERROR, true);
    let first: Vec<Skipped> = published_inventory_pass_gaps(&engine)
        .into_iter()
        .cloned()
        .collect();
    assert_eq!(
        first.len(),
        1,
        "the first drop publishes its gap: {first:?}"
    );
    assert!(
        first[0].reason.starts_with("pass ")
            && first[0].reason.ends_with(&format!("dropped: {ERROR}")),
        "{first:?}"
    );
    for _ in 0..3 {
        drop_one_more_pass(&mut engine, &mut session, pid, ERROR, true);
    }
    assert_eq!(engine.dropped_pass_count_for_test(ERROR), 4);
    let (first_pass, last_pass) = engine.dropped_pass_span_for_test(ERROR).unwrap();
    assert!(
        last_pass > first_pass,
        "later drops are counted internally: passes {first_pass}..{last_pass}"
    );
    let published = published_inventory_pass_gaps(&engine);
    assert_eq!(
        published.len(),
        1,
        "one published gap however many passes drop: {:?}",
        engine.publish.plan.skipped
    );
    assert_eq!(
        *published[0], first[0],
        "the published reason is never rewritten"
    );
    let internal: Vec<_> = engine
        .publish.counters
        .object_skips
        .iter()
        .filter(|skip| skip.subject == "live inventory pass")
        .collect();
    assert_eq!(internal, vec![&first[0]], "one internal gap as well");
    let projected = crate::render::capture_skipped_out(published[0]);
    assert_eq!(
        (projected.name.as_str(), projected.reason.as_str()),
        ("discovery subject", "discovery unavailable"),
        "the dropped-pass gap itself projects to a schema reason"
    );
    child.close();
}

/// Drops with different error texts share the one fixed gap: the first
/// drop's text is published and never replaced; each error keeps its own
/// internal count.
#[test]
fn drops_with_different_errors_share_the_one_fixed_gap() {
    const APPLY: &str = "test-forced apply failure";
    const POISON: &str = "test-forced poisoned candidate failure";
    let child = ParkedSleep::spawn_parked(std::process::Command::new("sleep").arg("600"));

    let pid = child.pid();
    let (mut engine, _dir) = engine_over_cgroup_naming(&[pid]);
    let mut session = ScriptedSession::with_records([], 0);
    apply_ordinary_batch(&mut engine, &mut session, vec![]).unwrap();
    assert_eq!(engine.view_table.views.len(), 1);
    engine.scheduler.set_tick_quantum_ns_for_test(u64::MAX);
    drop_one_more_pass(&mut engine, &mut session, pid, APPLY, true);
    let first: Vec<Skipped> = published_inventory_pass_gaps(&engine)
        .into_iter()
        .cloned()
        .collect();
    assert_eq!(first.len(), 1, "{first:?}");
    drop_one_more_pass(&mut engine, &mut session, pid, APPLY, true);
    engine.apply_knobs.fail_candidate_with_pid_for_test = Some(pid);
    drop_one_more_pass(&mut engine, &mut session, pid, POISON, false);
    drop_one_more_pass(&mut engine, &mut session, pid, POISON, false);
    assert_eq!(engine.dropped_pass_count_for_test(APPLY), 2);
    assert_eq!(engine.dropped_pass_count_for_test(POISON), 2);
    let published = published_inventory_pass_gaps(&engine);
    assert_eq!(
        published.len(),
        1,
        "one published gap across error texts: {:?}",
        engine.publish.plan.skipped
    );
    assert_eq!(*published[0], first[0], "the first drop's text stays");
    child.close();
}

/// An idle tick (nothing requested, nothing changed) also resets the
/// consecutive-drop chain.
#[test]
fn idle_tick_resets_the_consecutive_drop_chain() {
    const ERROR: &str = "test-forced apply failure";
    let child = ParkedSleep::spawn_parked(std::process::Command::new("sleep").arg("600"));

    let pid = child.pid();
    let (mut engine, _dir) = engine_over_cgroup_naming(&[pid]);
    let mut session = ScriptedSession::with_records([], 0);
    apply_ordinary_batch(&mut engine, &mut session, vec![]).unwrap();
    engine.scheduler.set_tick_quantum_ns_for_test(u64::MAX);
    drop_one_more_pass(&mut engine, &mut session, pid, ERROR, true);
    assert_eq!(engine.newcomer.consecutive_dropped_passes, 1);
    assert!(
        engine.refresh_queue.is_empty() || engine.refresh_queue.contains_key(&pid),
        "only the dropped request may wait"
    );
    engine.refresh_queue.clear_for_test();
    apply_ordinary_batch(&mut engine, &mut session, vec![]).unwrap();
    assert_eq!(
        engine.newcomer.consecutive_dropped_passes, 0,
        "an idle tick breaks the chain"
    );
    child.close();
}

/// A healthy tick resets the consecutive-drop chain: drop, healthy,
/// drop, drop still keeps the serviced request queued for retry.
#[test]
fn healthy_tick_resets_the_consecutive_drop_chain() {
    const ERROR: &str = "test-forced apply failure";
    let child = ParkedSleep::spawn_parked(std::process::Command::new("sleep").arg("600"));

    let pid = child.pid();
    let (mut engine, _dir) = engine_over_cgroup_naming(&[pid]);
    let mut session = ScriptedSession::with_records([], 0);
    apply_ordinary_batch(&mut engine, &mut session, vec![]).unwrap();
    engine.scheduler.set_tick_quantum_ns_for_test(u64::MAX);
    drop_one_more_pass(&mut engine, &mut session, pid, ERROR, true);
    assert_eq!(engine.newcomer.consecutive_dropped_passes, 1);
    let mut healthy = false;
    for _round in 0..12 {
        assert!(engine.request_refresh(pid, None));
        apply_ordinary_batch(&mut engine, &mut session, vec![]).unwrap();
        if !engine.refresh_queue.contains_key(&pid) {
            healthy = true;
            break;
        }
    }
    assert!(healthy, "a healthy tick completes the request");
    assert_eq!(engine.dropped_pass_count_for_test(ERROR), 1);
    assert_eq!(
        engine.newcomer.consecutive_dropped_passes, 0,
        "the healthy tick breaks the chain"
    );
    drop_one_more_pass(&mut engine, &mut session, pid, ERROR, true);
    drop_one_more_pass(&mut engine, &mut session, pid, ERROR, true);
    assert_eq!(engine.newcomer.consecutive_dropped_passes, 2);
    assert!(
        engine.refresh_queue.contains_key(&pid),
        "two drops after a healthy tick still retain the request for retry"
    );
    child.close();
}

/// Only tick drops count toward the consecutive-drop chain: a dropped
/// batch-tail publication must not shorten the tick retry window.
#[test]
fn dropped_tail_does_not_count_toward_the_tick_drop_chain() {
    let (mut engine, _raw) = retained_publication_engine(213, 1);
    engine.publish_batch_tail(false).unwrap();
    engine.inputs.manifest_ordinals.push(0); // No parallel manifest: the real merge refuses.
    engine.note_facts_mutated(); // Force the merge attempt the drop needs.
    engine
        .publish_batch_tail(false)
        .expect("a dropped tail still returns Ok");
    assert!(
        engine
            .publish.counters
            .object_skips
            .iter()
            .any(|skip| skip.subject == "live inventory pass"),
        "the tail drop is recorded: {:?}",
        engine.publish.counters.object_skips
    );
    assert_eq!(engine.newcomer.consecutive_dropped_passes, 0);
}

fn admission_gaps(engine: &Engine) -> Vec<&Skipped> {
    engine
        .publish.plan
        .skipped
        .iter()
        .filter(|skip| skip.subject == "live process admission")
        .collect()
}

/// A not-yet-admitted process whose own data breaks the tick candidate
/// is held back alone, with one named gap, while the pass commits the
/// rest: a healthy process that appears later is still admitted, and no
/// dropped-pass gap is recorded for the isolated failure. The gap keeps
/// the capture from claiming complete coverage.
#[test]
fn poisoned_newcomer_is_held_back_and_a_healthy_late_process_is_admitted() {
    let kept = ParkedSleep::spawn_parked(std::process::Command::new("sleep").arg("600"));

    let kept_pid = kept.pid();
    let (mut engine, dir) = engine_over_cgroup_naming(&[kept_pid]);
    let mut session = ScriptedSession::with_records([], 0);
    apply_ordinary_batch(&mut engine, &mut session, vec![]).unwrap();
    assert_eq!(engine.view_table.views.len(), 1);
    engine.scheduler.set_tick_quantum_ns_for_test(u64::MAX);
    let poison = ParkedSleep::spawn_unparked(std::process::Command::new("sleep").arg("600"));
    wait_sleep_child_parked(poison.pid());

    let poison_pid = poison.pid();
    std::fs::write(
        dir.path().join("cgroup.procs"),
        format!("{kept_pid}\n{poison_pid}\n"),
    )
    .unwrap();
    engine.apply_knobs.fail_candidate_with_pid_for_test = Some(poison_pid);
    for _round in 0..3 {
        apply_ordinary_batch(&mut engine, &mut session, vec![])
            .expect("a broken newcomer never aborts the capture");
    }
    let healthy = ParkedSleep::spawn_unparked(std::process::Command::new("sleep").arg("600"));
    wait_sleep_child_parked(healthy.pid());

    let healthy_pid = healthy.pid();
    std::fs::write(
        dir.path().join("cgroup.procs"),
        format!("{kept_pid}\n{poison_pid}\n{healthy_pid}\n"),
    )
    .unwrap();
    let mut admitted = false;
    for _round in 0..12 {
        apply_ordinary_batch(&mut engine, &mut session, vec![])
            .expect("a broken newcomer never aborts the capture");
        if engine.view_table.views.iter().any(|view| view.pid() == healthy_pid) {
            admitted = true;
            break;
        }
    }
    let pids: Vec<_> = engine.view_table.views.iter().map(ProcessView::pid).collect();
    assert!(
        admitted,
        "the healthy late process is admitted despite the broken one: {pids:?} {:?}",
        engine.publish.plan.skipped
    );
    assert!(pids.contains(&kept_pid), "{pids:?}");
    assert!(
        !pids.contains(&poison_pid),
        "the broken process stays held back: {pids:?}"
    );
    for _round in 0..3 {
        apply_ordinary_batch(&mut engine, &mut session, vec![]).unwrap();
    }
    assert!(!engine.view_table.views.iter().any(|view| view.pid() == poison_pid));
    assert_eq!(
        admission_gaps(&engine).len(),
        1,
        "one named gap for held-back processes: {:?}",
        engine.publish.plan.skipped
    );
    assert!(
        engine.held_back_count_for_test() >= 1,
        "the hold is counted"
    );
    assert!(
        published_inventory_pass_gaps(&engine).is_empty(),
        "an isolated failure commits the pass instead of dropping it: {:?}",
        engine.publish.plan.skipped
    );
    let projected: Vec<_> = admission_gaps(&engine)
        .into_iter()
        .map(crate::render::capture_skipped_out)
        .collect();
    assert_eq!(projected[0].reason, "discovery unavailable");
}

/// A `sleep` child parked before return: every caller admits it through
/// isolation passes with exact strike/gap assertions.
fn sleeping_child() -> ParkedSleep {
    ParkedSleep::spawn_parked(std::process::Command::new("sleep").arg("600"))
}

fn write_procs(dir: &tempfile::TempDir, pids: &[u32]) {
    let listing: String = pids.iter().map(|pid| format!("{pid}\n")).collect();
    std::fs::write(dir.path().join("cgroup.procs"), listing).unwrap();
}

fn settled_engine_over(kept: u32) -> (Engine, tempfile::TempDir, ScriptedSession) {
    let (mut engine, dir) = engine_over_cgroup_naming(&[kept]);
    let mut session = ScriptedSession::with_records([], 0);
    // The scan quantum is wall time: a busy machine can use it up before the
    // first process is scanned, which then waits for the next tick.
    engine.scheduler.set_tick_quantum_ns_for_test(u64::MAX);
    apply_ordinary_batch(&mut engine, &mut session, vec![]).unwrap();
    assert_eq!(engine.view_table.views.len(), 1);
    (engine, dir, session)
}

fn view_pids(engine: &Engine) -> Vec<u32> {
    engine.view_table.views.iter().map(ProcessView::pid).collect()
}

/// The isolation path proper: a healthy and a broken newcomer arrive in
/// the same enumeration, so one failing pass holds back the broken one
/// and commits the healthy one in that same pass.
#[test]
fn same_pass_isolation_admits_the_healthy_newcomer_and_holds_the_broken_one() {
    let kept = sleeping_child();
    let healthy = sleeping_child();
    let poison = sleeping_child();
    let (kept_pid, healthy_pid, poison_pid) = (kept.pid(), healthy.pid(), poison.pid());
    let (mut engine, dir, mut session) = settled_engine_over(kept_pid);
    engine.apply_knobs.fail_candidate_with_pid_for_test = Some(poison_pid);
    write_procs(&dir, &[kept_pid, healthy_pid, poison_pid]);
    apply_ordinary_batch(&mut engine, &mut session, vec![]).expect("the pass commits");
    let pids = view_pids(&engine);
    assert!(
        pids.contains(&healthy_pid),
        "the healthy newcomer commits in the failing pass: {pids:?} {:?}",
        engine.publish.plan.skipped
    );
    assert!(!pids.contains(&poison_pid), "{pids:?}");
    assert_eq!(engine.held_back_strikes_for_test(poison_pid), Some(1));
    assert_eq!(engine.held_back_strikes_for_test(healthy_pid), None);
    assert_eq!(engine.held_back_total_for_test(), 1);
    assert_eq!(
        admission_gaps(&engine).len(),
        1,
        "{:?}",
        engine.publish.plan.skipped
    );
    assert!(
        published_inventory_pass_gaps(&engine).is_empty(),
        "{:?}",
        engine.publish.plan.skipped
    );
}

/// A held process is retried after its delay: a second isolation
/// doubles the strike count and keeps the one gap; once its data stops
/// breaking the pass it is admitted and the hold is removed.
#[test]
fn held_back_process_is_retried_and_admitted_once_healthy() {
    let kept = sleeping_child();
    let poison = sleeping_child();
    let (kept_pid, poison_pid) = (kept.pid(), poison.pid());
    let (mut engine, dir, mut session) = settled_engine_over(kept_pid);
    engine.apply_knobs.fail_candidate_with_pid_for_test = Some(poison_pid);
    write_procs(&dir, &[kept_pid, poison_pid]);
    apply_ordinary_batch(&mut engine, &mut session, vec![]).unwrap();
    assert_eq!(engine.held_back_strikes_for_test(poison_pid), Some(1));
    let mut retried = false;
    for _round in 0..24 {
        apply_ordinary_batch(&mut engine, &mut session, vec![]).unwrap();
        if engine.held_back_strikes_for_test(poison_pid) == Some(2) {
            retried = true;
            break;
        }
    }
    assert!(retried, "the hold is retried after its delay");
    assert!(!view_pids(&engine).contains(&poison_pid));
    assert_eq!(
        admission_gaps(&engine).len(),
        1,
        "{:?}",
        engine.publish.plan.skipped
    );
    assert_eq!(
        engine.held_back_total_for_test(),
        1,
        "one process, counted once"
    );
    engine.apply_knobs.fail_candidate_with_pid_for_test = None;
    let mut admitted = false;
    for _round in 0..48 {
        apply_ordinary_batch(&mut engine, &mut session, vec![]).unwrap();
        if view_pids(&engine).contains(&poison_pid) {
            admitted = true;
            break;
        }
    }
    assert!(admitted, "the healed process is admitted on its next retry");
    apply_ordinary_batch(&mut engine, &mut session, vec![]).unwrap();
    assert_eq!(engine.held_back_count_for_test(), 0, "the hold is removed");
    assert_eq!(admission_gaps(&engine).len(), 1, "the gap stays as history");
}
