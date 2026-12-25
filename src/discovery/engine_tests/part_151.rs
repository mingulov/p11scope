
/// Twin S2 (initial build seam): at initial build a pin retires
/// between bind and evidence. Mid-build retirement is uninjectable
/// end-to-end, so this drives the exact S2 loop body on transplanted
/// initial-build state: the just-bound module resolves its baseline
/// and settles once re-pinned, while the orphan slot — never in the
/// registry — stays skipped without a note.
#[test]
fn pin_omission_initial_build_seam_settles_module_keeps_slot() {
    let (built, dep_object, publisher) = committed_engine_with_dependency_slot();
    // Transplant initial-build state: the built plan/pins/views on a
    // fresh engine (empty module registry, empty history).
    let mut engine = Engine::empty();
    engine.publish.plan = built.publish.plan;
    engine.publish.pinned = built.publish.pinned;
    engine.view_table.views = built.view_table.views;
    // Bind-then-retire, as the initial build would: the publisher is
    // bound, then its pin and the slot pin retire before evidence; the
    // slot was never bound (slots never enter the registry). The
    // publisher's aliased own-slot is deactivated to isolate the module
    // window plus the orphan-slot window.
    let publisher_timing = engine
        .publish.pinned
        .owned_timing_key(publisher.object)
        .expect("publisher pinned at bind");
    engine
        .publish.capture_facts
        .module_ids
        .insert(publisher_timing.clone(), publisher.id);
    engine
        .publish.capture_facts
        .module_keys
        .insert(publisher.id, publisher_timing);
    engine.publish.pinned.remove_pin_for_test(publisher.object);
    engine.publish.pinned.remove_pin_for_test(dep_object);
    let own_slot = engine
        .publish.plan
        .slots
        .iter()
        .find(|slot| slot.object == publisher.object)
        .expect("publisher own-slot planned")
        .index;
    engine.publish.plan.deactivate(own_slot);
    // The exact S2 loop body (rebuild_discovered): evidence, then file
    // plus record per gap.
    let (discovery, pin_gaps) = discovery_evidence(
        &engine.publish.plan,
        &engine.publish.pinned,
        &engine.publish.counters,
        &engine.prearm_watch.prearm,
        &BTreeMap::new(),
    );
    engine.publish.discovery = discovery;
    for gap in pin_gaps {
        if let Some(provenance) = gap.provenance {
            engine.publish.capture_facts.record_pin_omission(
                &engine.publish.plan,
                provenance,
                &gap.skip,
                gap.slot_baseline,
                gap.dropped_slot,
            );
        }
        engine
            .publish.capture_facts
            .visible_history_mut()
            .losses
            .entry((gap.skip.subject.clone(), gap.skip.reason.clone()))
            .or_insert(gap.skip);
    }
    assert_eq!(
        engine.publish.capture_facts.pin_omission_windows.len(),
        2,
        "module window plus orphan-slot window"
    );
    let module_window = engine
        .publish.capture_facts
        .pin_omission_windows
        .iter()
        .find(|window| window.provenance.slot_index.is_none())
        .expect("module window recorded");
    assert!(
        matches!(module_window.baseline, OmissionBaseline::Identity(_)),
        "just-bound module resolves its baseline"
    );
    let slot_window = engine
        .publish.capture_facts
        .pin_omission_windows
        .iter()
        .find(|window| window.provenance.slot_index.is_some())
        .expect("slot window recorded");
    assert!(
        matches!(slot_window.baseline, OmissionBaseline::Unprovable),
        "orphan slot resolves no baseline"
    );
    // Both heal identically; only the baselined module settles.
    let fresh_module = overlay_pins(&[(publisher.key, OVERLAY_SHA, 2)]);
    assert!(engine.publish.pinned.absorb(fresh_module).is_empty());
    let fresh_slot = overlay_pins(&[(overlay_key(88), DEP_SHA, 3)]);
    assert!(engine.publish.pinned.absorb(fresh_slot).is_empty());
    engine.settle_terminal_drain();
    assert!(
        victim_history_gaps(&engine, &publisher.path).is_empty(),
        "module gap withdrawn"
    );
    assert_eq!(
        victim_history_gaps(&engine, DEP_PATH).len(),
        1,
        "slot gap stands"
    );
    let notes = engine.settled_pin_omission_notes();
    assert_eq!(notes.len(), 1, "module note only");
    assert_eq!(notes[0].path, publisher.path);
}

/// Twin F4a (rollback voids staged windows): a start attempt's staged
/// merge files S1, then the attempt fails: rollback discards the staged
/// window with its staged skip, and the retry publishes cleanly with no
/// phantom note.
#[test]
fn pin_omission_failed_start_discards_staged_window() {
    let (mut engine, victim_row) = pinless_committed_row_engine();
    let snapshot = engine.begin_start_capture_attempt().unwrap();
    assert_eq!(
        engine.publish.capture_facts.pin_omission_windows.len(),
        1,
        "staged merge files the window"
    );
    assert!(
        engine.publish.capture_facts.staged.is_some(),
        "the attempt stages history"
    );
    let failure: Result<()> =
        engine.finish_start_capture_attempt(snapshot, Err(anyhow!("startup control failure")));
    assert_eq!(failure.unwrap_err().to_string(), "startup control failure");
    assert!(
        engine.publish.capture_facts.staged.is_none(),
        "rollback clears the stage"
    );
    assert!(
        engine.publish.capture_facts.pin_omission_windows.is_empty(),
        "rollback discards the staged window"
    );
    assert!(
        victim_history_gaps(&engine, &victim_row.path).is_empty(),
        "the staged skip is voided too"
    );
    // Retry: the restored plan retired the pinless row, so nothing
    // re-files and settle publishes no phantom note.
    let snapshot = engine.begin_start_capture_attempt().unwrap();
    engine
        .finish_start_capture_attempt(snapshot, Ok(()))
        .unwrap();
    assert!(
        engine.publish.capture_facts.pin_omission_windows.is_empty(),
        "retry files nothing"
    );
    engine.settle_terminal_drain();
    assert!(
        engine.settled_pin_omission_notes().is_empty(),
        "no phantom note"
    );
}

/// Twin F4b (rollback voids staged rejoins): a pre-existing window's
/// pin heals, a start attempt's staged merge observes the rejoin, then
/// the attempt fails: the staged observation is voided (the window
/// survives un-rejoined), and the committed retry observes it for real
/// and settles to a note.
#[test]
fn pin_omission_failed_start_voids_staged_rejoin_retry_heals() {
    let (mut engine, victim) = omitted_victim_engine();
    heal_victim_pin(&mut engine, &victim);
    assert!(
        engine.publish.capture_facts.pin_omission_windows[0]
            .rejoined
            .is_none(),
        "no rejoin before any merge observes the heal"
    );
    let snapshot = engine.begin_start_capture_attempt().unwrap();
    assert!(
        engine.publish.capture_facts.pin_omission_windows[0]
            .rejoined
            .is_some(),
        "the staged merge observes the rejoin"
    );
    let failure: Result<()> =
        engine.finish_start_capture_attempt(snapshot, Err(anyhow!("startup control failure")));
    assert_eq!(failure.unwrap_err().to_string(), "startup control failure");
    assert_eq!(
        engine.publish.capture_facts.pin_omission_windows.len(),
        1,
        "the pre-existing window survives"
    );
    assert!(
        engine.publish.capture_facts.pin_omission_windows[0]
            .rejoined
            .is_none(),
        "rollback voids the staged rejoin"
    );
    // Retry commits: the observation stands and the window settles.
    let snapshot = engine.begin_start_capture_attempt().unwrap();
    engine
        .finish_start_capture_attempt(snapshot, Ok(()))
        .unwrap();
    assert!(
        engine.publish.capture_facts.pin_omission_windows[0]
            .rejoined
            .is_some(),
        "the committed merge observes the rejoin"
    );
    engine.settle_terminal_drain();
    assert!(
        victim_history_gaps(&engine, &victim.path).is_empty(),
        "gap withdrawn"
    );
    assert_eq!(
        engine.settled_pin_omission_notes().len(),
        1,
        "one proof note"
    );
}

/// Twin F4c (restore renders no S3 gaps): on a fresh engine a failed
/// start attempt reaches the restore-render branch (a view left, no
/// history yet): restore retires the pinless row before evidence, so
/// the S3 loop files nothing and no window survives. Guards the
/// retire-first invariant the S3 deadness proof relies on.
#[test]
fn pin_omission_failed_start_restore_renders_no_slot_gaps() {
    let (built, dep_object, publisher) = committed_engine_with_dependency_slot();
    let mut engine = Engine::empty();
    engine.publish.plan = built.publish.plan;
    engine.publish.pinned = built.publish.pinned;
    engine.view_table.views = built.view_table.views;
    engine.publish.pinned.remove_pin_for_test(publisher.object);
    engine.publish.pinned.remove_pin_for_test(dep_object);
    let snapshot = engine.begin_start_capture_attempt().unwrap();
    assert!(
        !engine.publish.capture_facts.pin_omission_windows.is_empty(),
        "staged merge files windows"
    );
    // A view leaves during the attempt, so restore re-renders.
    let dropped_view = engine.view_table.views.pop().expect("two views committed").id();
    let failure: Result<()> =
        engine.finish_start_capture_attempt(snapshot, Err(anyhow!("startup control failure")));
    assert_eq!(failure.unwrap_err().to_string(), "startup control failure");
    assert_eq!(engine.view_table.views.len(), 1, "one view left");
    assert_ne!(engine.view_table.views[0].id(), dropped_view);
    assert!(
        engine.publish.capture_facts.history.modules.is_empty()
            && engine.publish.capture_facts.history.decoded.is_empty(),
        "fresh history: the restore-render branch ran"
    );
    assert!(
        !engine
            .publish.plan
            .modules
            .iter()
            .any(|module| module.id == publisher.id),
        "restore retires the pinless row before evidence"
    );
    assert!(
        engine.publish.capture_facts.pin_omission_windows.is_empty(),
        "S3 files nothing"
    );
    assert!(
        engine
            .publish.capture_facts
            .history
            .losses
            .values()
            .all(|loss| !loss.reason.contains("lost its comparable pin")
                && !loss.reason.contains("dropped with its unrenderable module")),
        "no pin-omission gaps survive"
    );
}

/// Twin CLK (clock ordering): a window whose stamps are absent keeps
/// its skip, so a failed clock read (0) can never emit a
/// schema-invalid note. White-box — the monotonic clock is not
/// injectable — so a healed production window is re-stamped: first an
/// absent omission stamp (isolates the presence guard: ordering alone
/// would pass 0 <= rejoin), then an absent rejoin stamp, then a
/// nonzero-disordered rejoin stamp (impossible from a monotonic clock;
/// proves the ordering guard executes).
#[test]
fn pin_omission_absent_stamps_keep_skip() {
    let (mut engine, victim) = omitted_victim_engine();
    heal_victim_pin(&mut engine, &victim);
    engine.publish_current_capture_facts().unwrap();
    assert!(
        engine.publish.capture_facts.pin_omission_windows[0]
            .rejoined
            .is_some(),
        "the identical heal records a rejoin"
    );
    let omitted = engine.publish.capture_facts.pin_omission_windows[0].omitted_ns;
    assert_ne!(omitted, 0, "the clock read at filing");
    engine.publish.capture_facts.pin_omission_windows[0].omitted_ns = 0;
    engine.settle_terminal_drain();
    assert_eq!(
        victim_history_gaps(&engine, &victim.path).len(),
        1,
        "absent omission stamp keeps the skip"
    );
    assert!(
        engine.settled_pin_omission_notes().is_empty(),
        "no note without proof"
    );
    engine.publish.capture_facts.pin_omission_windows[0].omitted_ns = omitted;
    engine.publish.capture_facts.pin_omission_windows[0]
        .rejoined
        .as_mut()
        .expect("rejoin recorded")
        .ns = 0;
    engine.settle_terminal_drain();
    assert_eq!(
        victim_history_gaps(&engine, &victim.path).len(),
        1,
        "absent rejoin stamp keeps the skip"
    );
    assert!(
        engine.settled_pin_omission_notes().is_empty(),
        "no note without proof"
    );
    engine.publish.capture_facts.pin_omission_windows[0]
        .rejoined
        .as_mut()
        .expect("rejoin recorded")
        .ns = u64::MAX;
    engine.settle_terminal_drain();
    assert_eq!(
        victim_history_gaps(&engine, &victim.path).len(),
        1,
        "disordered rejoin stamp keeps the skip"
    );
    assert!(
        engine.settled_pin_omission_notes().is_empty(),
        "no note without proof"
    );
}

/// Twin P (propagation): settled notes ride `evidence_for` into the
/// terminal `Evidence`, so the render path carries what settlement
/// proved.
#[test]
fn pin_omission_notes_propagate_through_evidence_for() {
    let (mut engine, victim) = omitted_victim_engine();
    heal_victim_pin(&mut engine, &victim);
    engine.settle_terminal_drain();
    assert_eq!(
        engine.settled_pin_omission_notes().len(),
        1,
        "settlement proves one note"
    );
    let state = semantics::State::new(engine.plan());
    let ev = crate::run::evidence_for(
        &engine,
        engine.capture_facts(),
        0,
        false,
        false,
        Default::default(),
        render::ObjectCaptureEvidence::for_build(cfg!(feature = "stub-object-attributes")),
        &[],
        &Default::default(),
        &[],
        crate::metrics::KernelEvidence::default(),
        crate::process::TrackingEvidence::default(),
        0,
        &state,
        false,
        true,
        Default::default(),
        0,
        None,
        None,
        render::SchedulingEvidence::default(),
        None,
        None,
        0,
        None,
    );
    assert_eq!(ev.pin_omission_notes.len(), 1, "evidence carries the note");
    assert_eq!(ev.pin_omission_notes[0].path, victim.path);
    assert_eq!(ev.pin_omission_notes[0].sha256, OVERLAY_SHA);
}

/// Provenance: pinless rows file gaps that carry their settlement
/// re-identification (module, object, key, slot), in render order.
#[test]
fn pin_omission_gaps_carry_settlement_provenance() {
    let mut plan = plan_with(2, 0);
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
    assert!(evidence.modules.is_empty(), "no row renders pinless");
    assert_eq!(gaps.len(), 3, "two slots plus the module identity");
    let slot_a = gaps[0].provenance.as_ref().expect("slot gap provenanced");
    assert_eq!(slot_a.module_id, plan::ModuleId(0));
    assert_eq!(slot_a.object, plan.slots[0].object);
    assert_eq!(slot_a.key, None);
    assert_eq!(slot_a.slot_index, Some(plan.slots[0].index));
    assert_eq!(slot_a.path, "/opt/p11-a.so");
    let slot_b = gaps[1].provenance.as_ref().expect("slot gap provenanced");
    assert_eq!(slot_b.object, plan.slots[1].object);
    assert_eq!(slot_b.slot_index, Some(plan.slots[1].index));
    assert_eq!(slot_b.path, "/opt/p11-b.so");
    let module = gaps[2].provenance.as_ref().expect("module gap provenanced");
    assert_eq!(module.module_id, plan.modules[0].id);
    assert_eq!(module.object, plan.modules[0].object);
    assert_eq!(module.key, Some(plan.modules[0].key));
    assert_eq!(module.slot_index, None);
    assert_eq!(module.path, plan.modules[0].path);
}

/// Twin 7 (shared entry): two windows filed under one history entry
/// settle only together. The module window proves, but its same-path
/// slot window names a rebound object, so the entry stands with no
/// note at all.
#[test]
fn pin_omission_shared_entry_needs_every_window_proven() {
    let (mut engine, victim) = omitted_victim_engine();
    heal_victim_pin(&mut engine, &victim);
    let healthy = engine.publish.plan.modules[1].clone();
    let slot = engine
        .publish.plan
        .slots
        .iter()
        .find(|slot| slot.module_ids.contains(&healthy.id))
        .cloned()
        .expect("healthy slot planned");
    let stale_victim = victim_history_gaps(&engine, &victim.path);
    assert_eq!(stale_victim.len(), 1, "module gap filed");
    let (subject, reason) = (stale_victim[0].0.clone(), stale_victim[0].1.clone());
    let skip = Skipped {
        subject: subject.clone(),
        reason: reason.clone(),
    };
    // Same history entry (same victim path), but the window names the
    // stale pinless object id for the healthy slot with no baseline: an
    // unprovable window that never settles while the module window does.
    let pinless = victim.object;
    assert!(
        engine.publish.pinned.summary(pinless).is_none(),
        "stale id stays pinless"
    );
    engine.publish.capture_facts.record_pin_omission(
        &engine.publish.plan,
        PinGapProvenance {
            module_id: healthy.id,
            object: pinless,
            key: None,
            slot_index: Some(slot.index),
            path: victim.path.clone(),
        },
        &skip,
        None,
        false,
    );
    assert_eq!(
        engine.publish.capture_facts.pin_omission_windows.len(),
        2,
        "both windows recorded"
    );
    engine.settle_terminal_drain();
    assert_eq!(
        victim_history_gaps(&engine, &victim.path).len(),
        1,
        "shared entry stands"
    );
    assert!(
        engine.settled_pin_omission_notes().is_empty(),
        "no partial note"
    );
    assert_eq!(
        engine.publish.capture_facts.pin_omission_windows.len(),
        2,
        "both windows stay queued"
    );
}

/// Twin 8 (re-filing): a second filing of the same omission keeps the
/// earliest window, and the healed omission still settles.
#[test]
fn pin_omission_refiling_keeps_earliest_window() {
    let (mut engine, victim) = omitted_victim_engine();
    let first_omitted = engine.publish.capture_facts.pin_omission_windows[0].omitted_ns;
    // The apply dropped the victim row; restore it so the second
    // candidate re-files the same omission (deduped: same history key,
    // object and slot).
    restore_victim_row(&mut engine, &victim);
    let raw_b = overlay_module(overlay_key(87));
    engine
        .live_candidate(engine.publish.pinned.clone(), vec![raw_b], Vec::new())
        .expect("reconstruction admits the degraded candidate again");
    assert_eq!(
        engine.publish.capture_facts.pin_omission_windows.len(),
        1,
        "re-filing dedupes"
    );
    assert_eq!(
        engine.publish.capture_facts.pin_omission_windows[0].omitted_ns, first_omitted,
        "earliest window wins"
    );
    heal_victim_pin(&mut engine, &victim);
    engine.settle_terminal_drain();
    assert!(
        victim_history_gaps(&engine, &victim.path).is_empty(),
        "gap withdrawn"
    );
    assert_eq!(
        engine.settled_pin_omission_notes().len(),
        1,
        "one proof note"
    );
}

/// Twin 8b (movement latch): a loss that arrives after the first filing
/// and is withdrawn before settle still moved during the window — the
/// committed merge that observed it latches — so the skip stands.
#[test]
fn pin_omission_transient_loss_observed_mid_window_keeps_skip() {
    let (mut engine, victim) = omitted_victim_engine();
    // A transient entry loss arrives after the first filing. The apply
    // dropped the victim row, so restore it first and the loss lands on
    // the committed row like a live entry skip would.
    restore_victim_row(&mut engine, &victim);
    engine
        .publish.plan
        .modules
        .iter_mut()
        .find(|module| module.id == victim.id)
        .expect("victim row")
        .skipped
        .push(Skipped {
            subject: "test entry".into(),
            reason: "test transient loss".into(),
        });
    // A committed projection merge observes the drifted surface.
    engine.publish_current_capture_facts().unwrap();
    assert!(
        engine.publish.capture_facts.pin_omission_windows[0].loss_moved,
        "the sweep latches the observed movement"
    );
    // The transient loss withdraws and the pin heals, but the latch
    // stands: the surface moved during the window.
    engine
        .publish.plan
        .modules
        .iter_mut()
        .find(|module| module.id == victim.id)
        .expect("victim row")
        .skipped
        .pop();
    heal_victim_pin(&mut engine, &victim);
    engine.settle_terminal_drain();
    assert_eq!(
        victim_history_gaps(&engine, &victim.path).len(),
        1,
        "gap stands"
    );
    assert!(
        engine.settled_pin_omission_notes().is_empty(),
        "no note without proof"
    );
}

/// Committed engine with a pinless row present: the row is pinned,
/// the registry bound to the live pin (as admission would), then the
/// pin dropped and the aliased victim slots deactivated, so a merge
/// files S1 against the registry baseline. Shared by the S1 and F4
/// twins.
fn pinless_committed_row_engine() -> (Engine, plan::ModuleSummary) {
    let (mut engine, victim, _healthy, _) = committed_two_provider_engine_with_pin_loss();
    let victim_row_pre = engine
        .publish.plan
        .modules
        .iter()
        .find(|module| module.object == victim)
        .cloned()
        .expect("victim stays planned");
    heal_victim_pin(&mut engine, &victim_row_pre);
    engine.bind_plan_module_ids_for_test();
    let victim_row = engine
        .publish.plan
        .modules
        .iter()
        .find(|module| module.id == victim_row_pre.id)
        .cloned()
        .expect("victim stays planned");
    engine.publish.pinned.remove_pin_for_test(victim_row.object);
    assert!(
        engine.publish.capture_facts.pin_omission_windows.is_empty(),
        "no window before any merge omits"
    );
    // The fixture aliases slot and module objects; deactivate the
    // victim slots to isolate the module window.
    let victim_slots: Vec<u32> = engine
        .publish.plan
        .slots
        .iter()
        .filter(|slot| slot.module_ids.contains(&victim_row.id))
        .map(|slot| slot.index)
        .collect();
    for index in victim_slots {
        engine.publish.plan.deactivate(index);
    }
    (engine, victim_row)
}

/// Twin 9 (merge render path): a projection merge over a pinless
/// committed row files the same gap with the same provenance, baselined
/// on the stable module registry, and it settles identically once the
/// pin heals.
#[test]
fn pin_omission_merge_render_path_settles_identically() {
    let (mut engine, victim_row) = pinless_committed_row_engine();
    engine.publish_current_capture_facts().unwrap();
    assert_eq!(
        engine.publish.capture_facts.pin_omission_windows.len(),
        1,
        "projection merge records the window"
    );
    assert!(
        matches!(
            engine.publish.capture_facts.pin_omission_windows[0].baseline,
            OmissionBaseline::Identity(_)
        ),
        "S1 resolves the registry baseline"
    );
    assert_eq!(
        victim_history_gaps(&engine, &victim_row.path).len(),
        1,
        "projection merge files the gap"
    );
    heal_victim_pin(&mut engine, &victim_row);
    engine.settle_terminal_drain();
    assert!(
        victim_history_gaps(&engine, &victim_row.path).is_empty(),
        "gap withdrawn"
    );
    assert_eq!(
        engine.settled_pin_omission_notes().len(),
        1,
        "one proof note"
    );
}

/// Twin 10 (commit observes the rejoin): a live candidate carrying
/// the healed pin records nothing at construction; once applied, the
/// commit sweep observes the rejoin in canonical state. The pin dropped
/// again before settle (retirement) still leaves the recorded rejoin
/// proving the omission healed.
#[test]
fn pin_omission_rejoin_survives_later_pin_drop() {
    let (mut engine, victim) = omitted_victim_engine();
    heal_victim_pin(&mut engine, &victim);
    let healed_object = engine
        .publish.plan
        .modules
        .iter()
        .find(|module| module.id == victim.id)
        .expect("restored row")
        .object;
    let raw_b = overlay_module(overlay_key(87));
    let candidate = engine
        .live_candidate(engine.publish.pinned.clone(), vec![raw_b], Vec::new())
        .expect("reconstruction admits the healed candidate");
    assert!(
        engine.publish.capture_facts.pin_omission_windows[0]
            .rejoined
            .is_none(),
        "construction records no rejoin"
    );
    let mut session = ScriptedSession::default();
    let mut additions = true;
    engine
        .apply_candidate(&mut session, candidate, &mut additions, false, &[])
        .expect("the healed candidate applies");
    assert!(
        engine.publish.capture_facts.pin_omission_windows[0]
            .rejoined
            .is_some(),
        "commit records the rejoin"
    );
    engine.publish.pinned.remove_pin_for_test(healed_object);
    engine.settle_terminal_drain();
    assert!(
        victim_history_gaps(&engine, &victim.path).is_empty(),
        "gap withdrawn"
    );
    assert_eq!(
        engine.settled_pin_omission_notes().len(),
        1,
        "one proof note"
    );
    assert_eq!(engine.settled_pin_omission_notes()[0].sha256, OVERLAY_SHA);
}

/// Twin 10b (commit carries the heal): the healing pin exists only in
/// the candidate store, but this candidate COMMITS, so the commit sweep
/// observes the rejoin in canonical state; the pin dropped before
/// settle still leaves the recorded rejoin proving the heal. Isolates
/// the finalize sweep from the settle sweep.
#[test]
fn pin_omission_committed_candidate_rejoin_survives_later_pin_drop() {
    let (mut engine, victim) = omitted_victim_engine();
    let mut candidate_pins = engine.publish.pinned.clone();
    let fresh = overlay_pins(&[(victim.key, OVERLAY_SHA, 1)]);
    assert!(candidate_pins.absorb(fresh).is_empty());
    let raw_b = overlay_module(overlay_key(87));
    let candidate = engine
        .live_candidate(candidate_pins, vec![raw_b], Vec::new())
        .expect("construction admits the healing candidate");
    assert!(
        engine.publish.capture_facts.pin_omission_windows[0]
            .rejoined
            .is_none(),
        "construction records no rejoin"
    );
    let mut session = ScriptedSession::default();
    let mut additions = true;
    engine
        .apply_candidate(&mut session, candidate, &mut additions, false, &[])
        .expect("the healing candidate applies");
    assert!(
        engine.publish.capture_facts.pin_omission_windows[0]
            .rejoined
            .is_some(),
        "commit records the rejoin"
    );
    let committed = engine
        .publish.pinned
        .pinned()
        .find(|summary| summary.key == victim.key)
        .map(|summary| summary.id)
        .expect("healing pin committed");
    engine.publish.pinned.remove_pin_for_test(committed);
    engine.settle_terminal_drain();
    assert!(
        victim_history_gaps(&engine, &victim.path).is_empty(),
        "gap withdrawn"
    );
    assert_eq!(
        engine.settled_pin_omission_notes().len(),
        1,
        "one proof note"
    );
}

/// Twin LD (loader-deferred commit): S4 filed by a degraded build that
/// is never applied (trial lifecycle: filing is fail-closed at
/// construction), leaving committed state untouched and
/// deferral-eligible — no drops, no retired slots, no revision dirt.
/// Then a stationary loader candidate carrying a merge-invisible extra
/// pin (an unrelated file: present in candidate, absent from committed,
/// unreferenced by any row) commits with publication DEFERRED
/// (merge/project counts unadvanced — no merge runs), so only the
/// finalize commit sweep can record the rejoin, observing the persisted
/// victim pin. The victim pin dropped before settle still leaves the
/// recorded rejoin proving the heal. Kills drop-finalize-sweep: without
/// it nothing ever observes the pin on the no-merge path.
///
/// Why persistence, not a gained healing pin: a same-identity absorb
/// merges (alias collapse — no second row), a changed-identity absorb
/// refuses (ambiguity), and the stationary proof forbids pre-proof
/// non-loader extras outright, so no deferred commit can gain a healing
/// pin as a distinct row. The deferred path observes pre-existing pins;
/// this twin pins exactly that.
#[test]
fn pin_omission_deferred_loader_commit_records_rejoin() {
    let fixture = LoaderPlanningFixture::new();
    let (mut engine, _full) = clean_deferral_pair(&fixture);
    let victim_row = engine
        .publish.plan
        .modules
        .iter()
        .find(|module| module.path.ends_with("provider.so"))
        .cloned()
        .expect("provider row planned");
    // Phase 1: file S4 without applying (committed keeps the row and
    // pin; nothing retires, nothing dirties, deferral stays reachable).
    let mut degraded_pins = engine.publish.pinned.clone();
    degraded_pins.remove_pin_for_test(victim_row.object);
    let victim_view = engine
        .publish.modules
        .iter()
        .find(|module| module.object == victim_row.object)
        .expect("victim reconciled")
        .scanned
        .view;
    let raws: Vec<ScannedModule> = engine
        .publish.modules
        .iter()
        .map(|module| module.scanned.clone())
        .filter(|module| module.view != victim_view)
        .collect();
    assert!(!raws.is_empty(), "peer scans remain to carry the candidate");
    engine
        .live_candidate(degraded_pins, raws, Vec::new())
        .expect("construction admits the degraded candidate");
    assert_eq!(
        engine.publish.capture_facts.pin_omission_windows.len(),
        1,
        "S4 files one window"
    );
    assert!(
        matches!(
            engine.publish.capture_facts.pin_omission_windows[0].baseline,
            OmissionBaseline::Identity(_)
        ),
        "S4 baselines the committed pin"
    );
    assert!(
        engine.publish.capture_facts.pin_omission_windows[0]
            .rejoined
            .is_none(),
        "construction records no rejoin"
    );
    // Phase 2: stationary loader candidate plus a merge-invisible extra
    // (fresh key, unreferenced): the extra rides the deferred commit
    // without disturbing any deferral leg.
    let (mut candidate, _) = fixture.candidate(&mut engine, false);
    assert!(
        candidate.loader_plan_proof.is_some(),
        "stationary loader proof computed"
    );
    let extra_key = overlay_key(250);
    let extra = overlay_pins(&[(extra_key, "dummy1", 9)]);
    assert!(candidate.pinned.absorb(extra).is_empty());
    assert!(
        candidate
            .pinned
            .pinned()
            .any(|summary| summary.key == extra_key),
        "extra rides the candidate"
    );
    assert!(
        engine
            .publish.pinned
            .pinned()
            .all(|summary| summary.key != extra_key),
        "extra absent from committed"
    );
    let counts = publish_operation_counts(&engine);
    apply_loader_planning_candidate(&mut engine, candidate);
    assert_eq!(
        publish_operation_counts(&engine),
        counts,
        "loader commit defers publication: no merge, no project"
    );
    assert!(
        engine
            .publish.pinned
            .pinned()
            .any(|summary| summary.key == extra_key),
        "extra committed"
    );
    assert!(
        engine.publish.capture_facts.pin_omission_windows[0]
            .rejoined
            .is_some(),
        "commit records the rejoin"
    );
    let committed = engine
        .publish.pinned
        .pinned()
        .find(|summary| summary.key == victim_row.key)
        .map(|summary| summary.id)
        .expect("victim pin committed");
    engine.publish.pinned.remove_pin_for_test(committed);
    engine.settle_terminal_drain();
    assert!(
        victim_history_gaps(&engine, &victim_row.path).is_empty(),
        "gap withdrawn"
    );
    let notes = engine.settled_pin_omission_notes();
    assert_eq!(notes.len(), 1, "one proof note");
    assert_eq!(notes[0].path, victim_row.path);
    assert_eq!(notes[0].sha256, OVERLAY_SHA);
}
