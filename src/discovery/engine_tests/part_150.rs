
/// Restore the victim's committed row as a later rebuild would: the
/// stable module id is reused for the same file
/// (`bind_plan_module_ids` resolves by timing key, not object id).
fn restore_victim_row(engine: &mut Engine, victim: &plan::ModuleSummary) {
    if engine
        .publish.plan
        .modules
        .iter()
        .any(|module| module.id == victim.id)
    {
        return;
    }
    engine.publish.plan.modules.push(victim.clone());
}

/// Re-pin the victim's file under a fresh id (as a later scan would) and
/// re-resolve the restored row to it, mirroring a rebuild adopting the
/// re-pinned object. Key and digest are the victim's own.
fn heal_victim_pin(engine: &mut Engine, victim: &plan::ModuleSummary) {
    restore_victim_row(engine, victim);
    let fresh = overlay_pins(&[(victim.key, OVERLAY_SHA, 1)]);
    let absorb_skips = engine.publish.pinned.absorb(fresh);
    assert!(
        absorb_skips.is_empty(),
        "re-pin absorbs cleanly: {absorb_skips:?}"
    );
    let restored = engine
        .publish.pinned
        .pinned()
        .find(|summary| summary.key == victim.key)
        .map(|summary| summary.id)
        .expect("the re-pinned object resolves");
    let row = engine
        .publish.plan
        .modules
        .iter_mut()
        .find(|module| module.id == victim.id)
        .expect("victim row survives");
    row.object = restored;
}

/// Twin 1 (healed): a transient omission with no loss settles to a note.
/// The re-pin lands under a fresh id, pinning the design decision that
/// windows anchor on the file's full opened identity (timing key),
/// never the object id.
#[test]
fn pin_omission_healed_with_no_loss_settles_to_note() {
    let (mut engine, victim) = omitted_victim_engine();
    assert_eq!(
        victim_history_gaps(&engine, &victim.path).len(),
        1,
        "omission filed"
    );
    assert_eq!(
        engine.publish.capture_facts.pin_omission_windows.len(),
        1,
        "one window recorded"
    );
    assert_eq!(
        victim_plan_skips(&engine, &victim.path),
        1,
        "gap published to plan.skipped"
    );
    heal_victim_pin(&mut engine, &victim);
    engine.settle_terminal_drain();
    assert!(
        victim_history_gaps(&engine, &victim.path).is_empty(),
        "gap withdrawn from history"
    );
    assert_eq!(
        victim_plan_skips(&engine, &victim.path),
        0,
        "gap withdrawn from plan"
    );
    assert!(
        engine.publish.capture_facts.pin_omission_windows.is_empty(),
        "window drained"
    );
    let notes = engine.settled_pin_omission_notes();
    assert_eq!(notes.len(), 1, "one proof note");
    let note = &notes[0];
    assert_eq!(note.kind, render::PIN_OMISSION_NOTE_KIND);
    assert_eq!(note.path, victim.path);
    assert_eq!(note.dev, (victim.key.device.major, victim.key.device.minor));
    assert_eq!(note.ino, victim.key.inode);
    assert_eq!(note.sha256, OVERLAY_SHA);
    assert!(note.settled_ns >= note.omitted_ns, "window runs forward");
    assert!(
        note.rejoined_ns >= note.omitted_ns && note.rejoined_ns <= note.settled_ns,
        "rejoin lands inside the window: omitted={} rejoined={} settled={}",
        note.omitted_ns,
        note.rejoined_ns,
        note.settled_ns
    );
    assert_eq!(note.duration_ns, note.rejoined_ns - note.omitted_ns);
    assert_eq!(
        note.module_entries_skipped_at_omission, note.module_entries_skipped_at_settle,
        "entry losses unmoved"
    );
    assert_eq!(
        note.module_history_skips_at_omission, note.module_history_skips_at_settle,
        "history skips unmoved"
    );
    assert_eq!(
        note.module_refused_at_omission, note.module_refused_at_settle,
        "refusal unmoved"
    );
    assert_eq!(
        note.module_lowered_at_omission, note.module_lowered_at_settle,
        "lowering unmoved"
    );
}

/// Twin 2a (loss moved): a module entry skipped during the window keeps
/// the skip, even though the pin healed.
#[test]
fn pin_omission_with_entry_loss_keeps_skip() {
    let (mut engine, victim) = omitted_victim_engine();
    heal_victim_pin(&mut engine, &victim);
    engine
        .publish.plan
        .modules
        .iter_mut()
        .find(|module| module.id == victim.id)
        .expect("victim row")
        .skipped
        .push(Skipped {
            subject: "test entry".into(),
            reason: "test entry loss during the window".into(),
        });
    engine.settle_terminal_drain();
    assert_eq!(
        victim_history_gaps(&engine, &victim.path).len(),
        1,
        "gap stands"
    );
    assert_eq!(victim_plan_skips(&engine, &victim.path), 1, "plan keeps it");
    assert!(
        engine.settled_pin_omission_notes().is_empty(),
        "no note without proof"
    );
    assert_eq!(
        engine.publish.capture_facts.pin_omission_windows.len(),
        1,
        "window stays queued"
    );
}

/// Twin 2b (loss moved): a history skip filed for the module during the
/// window keeps the skip.
#[test]
fn pin_omission_with_history_skip_keeps_skip() {
    let (mut engine, victim) = omitted_victim_engine();
    heal_victim_pin(&mut engine, &victim);
    engine.publish.capture_facts.visible_history_mut().skips.insert(
        DecodedOccurrence::ScanSkip {
            module: victim.id,
            subject: "test".into(),
            reason: "test history loss during the window".into(),
            occurrence: 9999,
        },
        Skipped {
            subject: "test".into(),
            reason: "test history loss during the window".into(),
        },
    );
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

/// Twin 2c (loss moved): a refusal recorded for the module during the
/// window keeps the skip.
#[test]
fn pin_omission_with_refusal_keeps_skip() {
    let (mut engine, victim) = omitted_victim_engine();
    heal_victim_pin(&mut engine, &victim);
    engine.publish.capture_facts.visible_history_mut().refusals.insert(
        victim.id,
        (
            Skipped {
                subject: "test".into(),
                reason: "test refusal during the window".into(),
            },
            plan::RefusalKind::GrowthOmission,
        ),
    );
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

/// Twin 2d (loss moved): a lowering recorded for the module during the
/// window keeps the skip.
#[test]
fn pin_omission_with_lowering_keeps_skip() {
    let (mut engine, victim) = omitted_victim_engine();
    heal_victim_pin(&mut engine, &victim);
    engine.publish.capture_facts.visible_history_mut().lowerings.insert(
        victim.id,
        Skipped {
            subject: "test".into(),
            reason: "test lowering during the window".into(),
        },
    );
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

/// Twin 2e (replacement masked): a refusal present at filing is
/// replaced by a different refusal record before settle (same module,
/// still refused): the full-record endpoint differs, so the skip stands.
/// A boolean endpoint check would miss this.
#[test]
fn pin_omission_with_replaced_refusal_keeps_skip() {
    let (mut engine, victim, _healthy, _) = committed_two_provider_engine_with_pin_loss();
    let victim_row_pre = engine
        .publish.plan
        .modules
        .iter()
        .find(|module| module.object == victim)
        .cloned()
        .expect("victim stays planned");
    heal_victim_pin(&mut engine, &victim_row_pre);
    let victim_row = engine
        .publish.plan
        .modules
        .iter()
        .find(|module| module.id == victim_row_pre.id)
        .cloned()
        .expect("victim stays planned");
    // A refusal already on record before the omission files.
    engine.publish.capture_facts.visible_history_mut().refusals.insert(
        victim_row.id,
        (
            Skipped {
                subject: "test".into(),
                reason: "test whole refusal at filing".into(),
            },
            plan::RefusalKind::CapacityWhole,
        ),
    );
    let raw_b = overlay_module(overlay_key(87));
    let mut candidate_pins = engine.publish.pinned.clone();
    candidate_pins.remove_pin_for_test(victim_row.object);
    let candidate = engine
        .live_candidate(candidate_pins, vec![raw_b], Vec::new())
        .expect("construction admits the degraded candidate");
    let mut session = ScriptedSession::default();
    let mut additions = true;
    engine
        .apply_candidate(&mut session, candidate, &mut additions, false, &[])
        .expect("the degraded candidate applies");
    engine.publish_batch_tail(false).unwrap();
    assert!(
        engine.publish.capture_facts.pin_omission_windows[0]
            .refusal
            .is_some(),
        "the filing snapshot keeps the refusal record"
    );
    // A later prefix record replaces the whole-refusal record (PA-5):
    // still refused, but a different record.
    engine.publish.capture_facts.visible_history_mut().refusals.insert(
        victim_row.id,
        (
            Skipped {
                subject: "test".into(),
                reason: "test prefix replacement before settle".into(),
            },
            plan::RefusalKind::ProviderPrefix,
        ),
    );
    heal_victim_pin(&mut engine, &victim_row);
    engine.settle_terminal_drain();
    assert_eq!(
        victim_history_gaps(&engine, &victim_row.path).len(),
        1,
        "gap stands"
    );
    assert!(
        engine.settled_pin_omission_notes().is_empty(),
        "no note without proof"
    );
}

/// Twin 3 (never regained): no pin at capture end keeps the skip, and a
/// second settlement judges the same way.
#[test]
fn pin_omission_without_pin_keeps_skip() {
    let (mut engine, victim) = omitted_victim_engine();
    restore_victim_row(&mut engine, &victim);
    engine.settle_terminal_drain();
    assert_eq!(
        victim_history_gaps(&engine, &victim.path).len(),
        1,
        "gap stands"
    );
    assert_eq!(victim_plan_skips(&engine, &victim.path), 1, "plan keeps it");
    assert!(
        engine.settled_pin_omission_notes().is_empty(),
        "no note without proof"
    );
    engine.settle_terminal_drain();
    assert_eq!(
        victim_history_gaps(&engine, &victim.path).len(),
        1,
        "re-settlement still keeps it"
    );
}

/// Twin 4a (identity changed): the plan row re-keys to a different file
/// during the window, so the healed pin is not the same identity.
#[test]
fn pin_omission_with_changed_plan_key_keeps_skip() {
    let (mut engine, victim) = omitted_victim_engine();
    heal_victim_pin(&mut engine, &victim);
    engine
        .publish.plan
        .modules
        .iter_mut()
        .find(|module| module.id == victim.id)
        .expect("victim row")
        .key = overlay_key(99);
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

/// Twin 4b (identity changed): the pin the row re-resolves to names a
/// different file than the omitted row did.
#[test]
fn pin_omission_with_changed_pin_key_keeps_skip() {
    let (mut engine, victim) = omitted_victim_engine();
    restore_victim_row(&mut engine, &victim);
    let foreign = overlay_pins(&[(overlay_key(99), OVERLAY_SHA, 1)]);
    assert!(engine.publish.pinned.absorb(foreign).is_empty());
    let rebound = engine
        .publish.pinned
        .pinned()
        .find(|summary| summary.key == overlay_key(99))
        .map(|summary| summary.id)
        .expect("the foreign pin resolves");
    engine
        .publish.plan
        .modules
        .iter_mut()
        .find(|module| module.id == victim.id)
        .expect("victim row")
        .object = rebound;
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

/// Twin 4c (identity diverged): the key is rejected during the window.
#[test]
fn pin_omission_with_rejected_key_keeps_skip() {
    let (mut engine, victim) = omitted_victim_engine();
    heal_victim_pin(&mut engine, &victim);
    engine.publish.pinned.reject_key_for_test(victim.key);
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

/// Twin 4d (identity diverged): the key's pin rotates during the window.
#[test]
fn pin_omission_with_superseded_key_keeps_skip() {
    let (mut engine, victim) = omitted_victim_engine();
    heal_victim_pin(&mut engine, &victim);
    engine.publish.pinned.supersede_key_for_test(victim.key);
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

/// Twin 4e (identity diverged): the key goes ambiguous during the window.
#[test]
fn pin_omission_with_ambiguous_key_keeps_skip() {
    let (mut engine, victim) = omitted_victim_engine();
    heal_victim_pin(&mut engine, &victim);
    engine.publish.pinned.mark_key_ambiguous_for_test(victim.key);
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

/// Dependency file identity for the S5 twins: a file distinct from
/// both providers, with its own digest.
const DEP_SHA: &str = "dep1sha2";
const DEP_PATH: &str = "/opt/dep.so";

/// Committed engine with a dependency slot: provider B's table carries
/// an entry pointing into a dependency file with its own pin. This is
/// the only production S5 shape — a candidate cannot keep a pinless
/// module row (bind bails), so an orphan slot's object is always
/// distinct from its publisher's. Returns the engine, the dependency
/// object id and the publisher row.
fn committed_engine_with_dependency_slot() -> (Engine, PinnedObjectId, plan::ModuleSummary) {
    committed_engine_with_dependency_slot_and_collisions(&[])
}

/// The dependency fixture plus publisher entries at the given offsets of the
/// publisher's own file: the same offset probed in both files.
fn committed_engine_with_dependency_slot_and_collisions(
    collisions: &[u64],
) -> (Engine, PinnedObjectId, plan::ModuleSummary) {
    let raw_a = overlay_module(overlay_key(86));
    let mut raw_b = overlay_module(overlay_key(87));
    let dep_key = overlay_key(88);
    raw_b.tables[0].entries.push(ScannedEntry {
        name: "C_CloseSession",
        object: dep_key,
        object_path: DEP_PATH.into(),
        file_offset: 0x2000,
    });
    for (position, offset) in collisions.iter().enumerate() {
        raw_b.tables[0].entries.push(ScannedEntry {
            name: if position == 0 {
                "C_OpenSession"
            } else {
                "C_GetSessionInfo"
            },
            object: raw_b.key,
            object_path: OVERLAY_PATH.into(),
            file_offset: *offset,
        });
    }
    let view_a = raw_a.view;
    let view_b = raw_b.view;
    let mut pins = overlay_pins(&[(raw_a.key, OVERLAY_SHA, 1)]);
    let pins_b = overlay_pins(&[(raw_b.key, OVERLAY_SHA, 2)]);
    // The dependency pin files the raw that resolves B's dependency
    // entry: B's mount namespace with the dependency's own key/path.
    let mut dep_module = raw_b.clone();
    dep_module.key = dep_key;
    dep_module.path = DEP_PATH.into();
    let pins_d = overlay_view_pin(&dep_module, dep_key.device.minor + 1, DEP_SHA, 3, true);
    assert!(pins.absorb(pins_b).is_empty());
    assert!(pins.absorb(pins_d).is_empty());
    record_scan_ownership(&mut pins, view_a, raw_a.key, OVERLAY_PATH);
    record_scan_ownership(&mut pins, view_b, raw_b.key, OVERLAY_PATH);
    record_scan_ownership(&mut pins, view_b, dep_key, DEP_PATH);
    pins.prove_scanned_entries_for_test(&[raw_a.clone(), raw_b.clone()]);
    let (modules, skipped) = bind_scanned_modules(&[raw_a, raw_b], &mut pins);
    assert!(skipped.is_empty(), "{skipped:?}");
    assert_eq!(modules.len(), 2, "both providers reconcile");
    let mut engine = Engine::empty();
    engine
        .view_table.views
        .push(ProcessView::open(view_a, std::process::id()).unwrap());
    engine
        .view_table.views
        .push(ProcessView::open(view_b, std::process::id()).unwrap());
    engine.publish.plan = plan::build_from_reconciled_modules(&modules);
    engine.publish.pinned = pins;
    engine.publish.modules = modules;
    engine
        .publish.capture_facts
        .bind_plan_module_ids(&mut engine.publish.plan, &engine.publish.modules, &[], &engine.publish.pinned)
        .unwrap();
    engine.publish_current_capture_facts().unwrap();
    assert!(
        engine.publish.capture_facts.pin_omission_windows.is_empty(),
        "no window before any merge omits"
    );
    let publisher = engine.publish.plan.modules[1].clone();
    let dep_slot = engine
        .publish.plan
        .slots
        .iter()
        .find(|slot| slot.object_path == DEP_PATH)
        .cloned()
        .expect("dependency slot planned");
    assert_eq!(dep_slot.object_path, DEP_PATH);
    assert!(
        dep_slot.module_ids.contains(&publisher.id),
        "the publisher claims the dependency slot"
    );
    assert!(
        engine.publish.pinned.summary(dep_slot.object).is_some(),
        "dependency slot pinned"
    );
    assert_ne!(
        dep_slot.object, publisher.object,
        "slot object distinct from publisher"
    );
    (engine, dep_slot.object, publisher)
}

/// Builds the S5 twin candidate: both providers rescanned, B's new scan
/// without the dependency entry, the dependency pin removed from the
/// candidate pins. Committed reconciled modules are cleared first so
/// the missing entry cannot ride along as carried; extend still retains
/// the committed slot (retiring at most), so the S5 absence check spares
/// it — the candidate documents the unreachable shape.
fn slot_rescan_candidate(engine: &mut Engine, dep_object: PinnedObjectId) -> LiveCandidate {
    engine.publish.modules.clear();
    let raw_a = overlay_module(overlay_key(86));
    let raw_b = overlay_module(overlay_key(87));
    let mut candidate_pins = engine.publish.pinned.clone();
    candidate_pins.remove_pin_for_test(dep_object);
    engine
        .live_candidate(candidate_pins, vec![raw_a, raw_b], Vec::new())
        .expect("construction admits the slot-dropping candidate")
}

/// Twin 5 (dropped slot heals): a projection merge over a pinless
/// module with a pin-bearing dependency slot files the module gap plus
/// the dropped-slot context gap through the real merge path; the module
/// re-pin (same identity, fresh id) settles both, and the slot note
/// carries the slot's own identity, not the module's.
#[test]
fn pin_omission_dropped_slot_heals_with_module_through_merge() {
    let (mut engine, dep_object, publisher) = committed_engine_with_dependency_slot();
    let dep_slot = engine
        .publish.plan
        .slots
        .iter()
        .find(|slot| slot.object == dep_object)
        .cloned()
        .expect("dependency slot planned");
    // Drop the publisher's pin only: the module row goes pinless while
    // its dependency slot stays pinned. Reconciled modules clear (the
    // merge preflight pin-gates fresh scans; the committed plan still
    // carries the pinless row, which degrades at render, never refuses).
    // The publisher's aliased own-slot is deactivated so this twin
    // isolates the module window plus the dropped-slot window.
    engine.publish.pinned.remove_pin_for_test(publisher.object);
    engine.publish.modules.clear();
    let own_slot = engine
        .publish.plan
        .slots
        .iter()
        .find(|slot| slot.object == publisher.object)
        .expect("publisher own-slot planned")
        .index;
    engine.publish.plan.deactivate(own_slot);
    engine.publish_current_capture_facts().unwrap();
    assert_eq!(
        engine.publish.capture_facts.pin_omission_windows.len(),
        2,
        "module gap plus dropped-slot gap"
    );
    let dropped = engine
        .publish.capture_facts
        .pin_omission_windows
        .iter()
        .find(|window| window.provenance.slot_index == Some(dep_slot.index))
        .expect("dropped-slot window recorded");
    assert_eq!(dropped.provenance.object, dep_object);
    assert_eq!(dropped.provenance.path, DEP_PATH);
    assert!(
        matches!(dropped.baseline, OmissionBaseline::DroppedSlot { .. }),
        "dropped slot carries slot plus module baselines"
    );
    assert_eq!(
        victim_dropped_slot_gaps(&engine, DEP_PATH).len(),
        1,
        "dropped-slot gap filed"
    );
    // Re-pin the publisher file (a later scan would): same full
    // identity under a fresh object id.
    let fresh = overlay_pins(&[(publisher.key, OVERLAY_SHA, 2)]);
    assert!(engine.publish.pinned.absorb(fresh).is_empty());
    let rebound = engine
        .publish.pinned
        .pinned()
        .find(|summary| summary.key == publisher.key)
        .map(|summary| summary.id)
        .expect("the re-pinned publisher resolves");
    assert_ne!(
        rebound, publisher.object,
        "the re-pin mints a fresh id for the same file"
    );
    engine.settle_terminal_drain();
    assert!(
        victim_dropped_slot_gaps(&engine, DEP_PATH).is_empty(),
        "slot gap withdrawn"
    );
    assert!(
        victim_history_gaps(&engine, &publisher.path).is_empty(),
        "module gap withdrawn"
    );
    assert!(
        engine.publish.capture_facts.pin_omission_windows.is_empty(),
        "windows drained"
    );
    let notes = engine.settled_pin_omission_notes();
    assert_eq!(notes.len(), 2, "module note plus slot note");
    let slot_note = notes
        .iter()
        .find(|note| note.path == DEP_PATH)
        .expect("slot note names the slot path");
    assert_eq!(slot_note.sha256, DEP_SHA, "slot note names the slot file");
    assert_eq!(slot_note.ino, overlay_key(88).inode);
}

/// Twin 5b (dropped slot changed): the module heals but the dropped
/// slot's file re-pins with different bytes, so module healing alone
/// never settles the slot-object skip: the module note publishes, the
/// slot gap stands.
#[test]
fn pin_omission_dropped_slot_with_changed_bytes_keeps_skip() {
    let (mut engine, dep_object, publisher) = committed_engine_with_dependency_slot();
    engine.publish.pinned.remove_pin_for_test(publisher.object);
    engine.publish.modules.clear();
    let own_slot = engine
        .publish.plan
        .slots
        .iter()
        .find(|slot| slot.object == publisher.object)
        .expect("publisher own-slot planned")
        .index;
    engine.publish.plan.deactivate(own_slot);
    engine.publish_current_capture_facts().unwrap();
    assert_eq!(
        engine.publish.capture_facts.pin_omission_windows.len(),
        2,
        "module gap plus dropped-slot gap"
    );
    // The module heals identically; the slot file comes back with
    // different bytes under the same device/inode.
    let fresh = overlay_pins(&[(publisher.key, OVERLAY_SHA, 2)]);
    assert!(engine.publish.pinned.absorb(fresh).is_empty());
    engine.publish.pinned.remove_pin_for_test(dep_object);
    let changed = overlay_pins(&[(overlay_key(88), "changed1", 3)]);
    assert!(engine.publish.pinned.absorb(changed).is_empty());
    engine.settle_terminal_drain();
    assert!(
        victim_history_gaps(&engine, &publisher.path).is_empty(),
        "module gap withdrawn"
    );
    assert_eq!(
        victim_dropped_slot_gaps(&engine, DEP_PATH).len(),
        1,
        "slot gap stands"
    );
    let notes = engine.settled_pin_omission_notes();
    assert_eq!(notes.len(), 1, "module note only");
    assert_eq!(notes[0].path, publisher.path);
}

/// Twin 5c (dropped module stays): the module never heals while its
/// pin-bearing slot persists, so both gaps stand: slot persistence
/// alone settles nothing without the module's rejoin.
#[test]
fn pin_omission_dropped_slot_without_module_heal_keeps_skip() {
    let (mut engine, _, publisher) = committed_engine_with_dependency_slot();
    engine.publish.pinned.remove_pin_for_test(publisher.object);
    engine.publish.modules.clear();
    let own_slot = engine
        .publish.plan
        .slots
        .iter()
        .find(|slot| slot.object == publisher.object)
        .expect("publisher own-slot planned")
        .index;
    engine.publish.plan.deactivate(own_slot);
    engine.publish_current_capture_facts().unwrap();
    assert_eq!(
        engine.publish.capture_facts.pin_omission_windows.len(),
        2,
        "module gap plus dropped-slot gap"
    );
    engine.settle_terminal_drain();
    assert_eq!(
        victim_history_gaps(&engine, &publisher.path).len(),
        1,
        "module gap stands"
    );
    assert_eq!(
        victim_dropped_slot_gaps(&engine, DEP_PATH).len(),
        1,
        "slot gap stands"
    );
    assert!(
        engine.settled_pin_omission_notes().is_empty(),
        "no note without proof"
    );
}

/// Twin 5d (S1 orphan slot stays): a projection merge over a pinless
/// slot of a kept module files the orphan-slot gap with no baseline
/// (the module registry never names slots), so the healed slot still
/// keeps its skip. Reversed killing: fails if anything settles a
/// baseline-free window.
#[test]
fn pin_omission_merge_orphan_slot_without_baseline_keeps_skip() {
    let (mut engine, dep_object, _) = committed_engine_with_dependency_slot();
    // Drop the slot pin only: the publisher stays pinned. Reconciled
    // modules clear (the preflight pin-gates decoded entries too).
    engine.publish.pinned.remove_pin_for_test(dep_object);
    engine.publish.modules.clear();
    engine.publish_current_capture_facts().unwrap();
    assert_eq!(
        engine.publish.capture_facts.pin_omission_windows.len(),
        1,
        "orphan-slot gap only"
    );
    assert!(
        matches!(
            engine.publish.capture_facts.pin_omission_windows[0].baseline,
            OmissionBaseline::Unprovable
        ),
        "orphan slot resolves no baseline"
    );
    assert_eq!(
        victim_history_gaps(&engine, DEP_PATH).len(),
        1,
        "orphan-slot gap filed"
    );
    // The slot heals identically, but sameness was never provable.
    let fresh = overlay_pins(&[(overlay_key(88), DEP_SHA, 3)]);
    assert!(engine.publish.pinned.absorb(fresh).is_empty());
    engine.settle_terminal_drain();
    assert_eq!(
        victim_history_gaps(&engine, DEP_PATH).len(),
        1,
        "slot gap stands"
    );
    assert!(
        engine.settled_pin_omission_notes().is_empty(),
        "no note without proof"
    );
}

/// Twin 5e (S5 block logic): the live orphan-slot filing helper, driven
/// directly with a hand-built candidate that drops the dependency slot
/// (the shape no production extend produces): it files the window with
/// the committed slot pin as baseline, its guards spare pinned,
/// published-absent and retained slots, and the filed shape settles
/// once the slot re-pins.
#[test]
fn pin_omission_live_slot_filing_helper_files_and_settles() {
    let (mut engine, dep_object, publisher) = committed_engine_with_dependency_slot();
    let dep_slot = engine
        .publish.plan
        .slots
        .iter()
        .find(|slot| slot.object == dep_object)
        .cloned()
        .expect("dependency slot planned");
    // A candidate that drops the dependency slot index while keeping
    // the publisher, pinless for the slot.
    let mut candidate_plan = engine.publish.plan.clone();
    candidate_plan
        .slots
        .retain(|slot| slot.object != dep_object);
    let mut candidate_pins = engine.publish.pinned.clone();
    candidate_pins.remove_pin_for_test(dep_object);
    let mut gaps = Vec::new();
    engine.file_live_slot_omissions(
        &candidate_plan,
        &candidate_pins,
        &BTreeSet::new(),
        &mut gaps,
    );
    assert_eq!(gaps.len(), 1, "one slot gap filed");
    assert_eq!(
        engine.publish.capture_facts.pin_omission_windows.len(),
        1,
        "one window recorded"
    );
    let window = &engine.publish.capture_facts.pin_omission_windows[0];
    assert_eq!(window.provenance.slot_index, Some(dep_slot.index));
    assert_eq!(window.provenance.object, dep_object);
    assert_eq!(window.provenance.path, DEP_PATH);
    assert!(
        matches!(window.baseline, OmissionBaseline::Identity(_)),
        "S5 baselines the committed slot pin"
    );
    // Guards: a retained index, a pinned slot and a missing publisher
    // all spare the slot.
    let retained_plan = engine.publish.plan.clone();
    let mut spare = Vec::new();
    engine.file_live_slot_omissions(
        &retained_plan,
        &candidate_pins,
        &BTreeSet::new(),
        &mut spare,
    );
    assert!(spare.is_empty(), "retained index files nothing");
    let pinned_pins = engine.publish.pinned.clone();
    let mut spare = Vec::new();
    engine.file_live_slot_omissions(&candidate_plan, &pinned_pins, &BTreeSet::new(), &mut spare);
    assert!(spare.is_empty(), "pinned slot files nothing");
    let mut orphan_plan = candidate_plan.clone();
    orphan_plan
        .modules
        .retain(|module| module.id != publisher.id);
    let mut spare = Vec::new();
    engine.file_live_slot_omissions(&orphan_plan, &candidate_pins, &BTreeSet::new(), &mut spare);
    assert!(spare.is_empty(), "missing publisher files nothing");
    assert_eq!(
        engine.publish.capture_facts.pin_omission_windows.len(),
        1,
        "guards record nothing"
    );
    // File the gap into history (as the production call site does): the
    // filed shape settles once the slot re-pins identically.
    for gap in gaps {
        engine
            .publish.capture_facts
            .history
            .losses
            .entry((gap.subject.clone(), gap.reason.clone()))
            .or_insert(gap);
    }
    assert_eq!(
        victim_history_gaps(&engine, DEP_PATH).len(),
        1,
        "slot gap filed"
    );
    let fresh = overlay_pins(&[(overlay_key(88), DEP_SHA, 3)]);
    assert!(engine.publish.pinned.absorb(fresh).is_empty());
    engine.settle_terminal_drain();
    assert!(
        victim_history_gaps(&engine, DEP_PATH).is_empty(),
        "slot gap withdrawn"
    );
    let notes = engine.settled_pin_omission_notes();
    assert_eq!(notes.len(), 1, "one proof note");
    assert_eq!(notes[0].path, DEP_PATH);
    assert_eq!(notes[0].sha256, DEP_SHA);
}

/// Twin 5f (S5 never files live): a live candidate that rescans without
/// the dependency entry retains the slot (extend retires at most), so
/// the S5 absence check spares it and no window is filed. Kills
/// condition mutants that would file for retained slots.
#[test]
fn pin_omission_live_candidate_retains_slot_without_filing() {
    let (mut engine, dep_object, _) = committed_engine_with_dependency_slot();
    let dep_slot = engine
        .publish.plan
        .slots
        .iter()
        .find(|slot| slot.object == dep_object)
        .cloned()
        .expect("dependency slot planned");
    let candidate = slot_rescan_candidate(&mut engine, dep_object);
    assert!(
        candidate
            .plan
            .slots
            .iter()
            .any(|slot| slot.index == dep_slot.index),
        "extend retains the committed slot index"
    );
    assert!(
        engine.publish.capture_facts.pin_omission_windows.is_empty(),
        "no live omission window filed"
    );
    assert!(
        victim_history_gaps(&engine, DEP_PATH).is_empty(),
        "no slot gap filed"
    );
}
