
#[test]
fn generational_rescan_drops_without_owned_run() {
    // No owned run: the rescanned-empty view's drop is authoritative
    // (unload), not a scan gap — modules and slots retire even while
    // newcomers wait. The pin stays resolvable (inert without modules).
    let dir = tempfile::tempdir().expect("scope dir");
    std::fs::write(dir.path().join("cgroup.procs"), "").expect("cgroup.procs");
    let cgroup = crate::scope::cgroup(dir.path()).expect("scope");
    for scope in [crate::attach::Scope::System, cgroup] {
        let (mut engine, _, object, _) = engine_with_overlay(78);
        engine.inputs.scope = scope.clone();
        assert!(engine.owned_run.owned_run_pid.is_none(), "no owned run ({scope:?})");
        engine
            .publish.capture_facts
            .bind_plan_module_ids(&mut engine.publish.plan, &engine.publish.modules, &[], &engine.publish.pinned)
            .unwrap();
        assert!(
            engine.publish.plan.is_active(0),
            "the fixture starts attached for {scope:?}"
        );
        engine.mark_newcomer_arrival(424242, Some(1));
        let view = engine.publish.modules[0].scanned.view;
        let refreshed = vec![(view, Vec::new(), PinnedObjects::empty())];
        let empty: BTreeSet<ProcessViewId> = BTreeSet::new();
        let dropped = engine
            .inventory_candidate(&empty, &refreshed, &[], Vec::new(), &empty)
            .unwrap();
        assert!(
            !dropped.plan.is_active(0),
            "no owned run retires the rescanned-empty slots ({scope:?})"
        );
        assert!(
            dropped.plan.modules.is_empty(),
            "the dropped module leaves the plan ({scope:?})"
        );
        assert!(
            dropped.pinned.summary(object).is_some(),
            "the pin stays resolvable (inert without modules) ({scope:?})"
        );
    }
}

#[test]
fn generational_candidate_carries_active_provider_across_empty_rescan() {
    // A rescan that yields no tables (scan gap): the refreshed view's old
    // modules must not take the attached slots down with them in an owned
    // run, where member turnover is expected by design.
    let dir = tempfile::tempdir().expect("scope dir");
    std::fs::write(dir.path().join("cgroup.procs"), "").expect("cgroup.procs");
    let cgroup = crate::scope::cgroup(dir.path()).expect("scope");
    let (mut engine, _, object, _) = engine_with_overlay(74);
    engine.inputs.scope = cgroup;
    engine.owned_run.owned_run_pid = Some(424242);
    engine
        .publish.capture_facts
        .bind_plan_module_ids(&mut engine.publish.plan, &engine.publish.modules, &[], &engine.publish.pinned)
        .unwrap();
    assert!(engine.publish.plan.is_active(0), "the fixture starts attached");
    let view = engine.publish.modules[0].scanned.view;
    let refreshed = vec![(view, Vec::new(), PinnedObjects::empty())];
    let empty: BTreeSet<ProcessViewId> = BTreeSet::new();
    let carried = engine
        .inventory_candidate(&empty, &refreshed, &[], Vec::new(), &empty)
        .unwrap();
    assert!(
        carried.plan.is_active(0),
        "an owned run keeps attached slots across an empty rescan"
    );
    assert!(
        !carried.plan.modules.is_empty(),
        "the provider module survives the rescan"
    );
    assert!(
        carried.pinned.summary(object).is_some(),
        "the pin survives with the slots"
    );
    assert!(carried.delta.retire.is_empty(), "no retire on a scan gap");
}

#[test]
fn owned_run_conservative_replay_carries_active_provider_across_retirement() {
    // A conservative replay that retires the last offering view (wave
    // turnover: the old generation exited before the successor was
    // admitted) must not take the attached slots down with it. Cgroup
    // scope only: a cgroup is a closed membership, so waiting newcomers
    // are member turnover.
    let dir = tempfile::tempdir().expect("scope dir");
    std::fs::write(dir.path().join("cgroup.procs"), "").expect("cgroup.procs");
    let cgroup = crate::scope::cgroup(dir.path()).expect("scope");
    let (mut engine, _, object, _) = engine_with_overlay(75);
    engine.inputs.scope = cgroup;
    engine.owned_run.owned_run_pid = Some(424242);
    engine
        .publish.capture_facts
        .bind_plan_module_ids(&mut engine.publish.plan, &engine.publish.modules, &[], &engine.publish.pinned)
        .unwrap();
    assert!(engine.publish.plan.is_active(0), "the fixture starts attached");
    let view = engine.publish.modules[0].scanned.view;
    let retirements: BTreeSet<ProcessViewId> = BTreeSet::from([view]);
    let keys: BTreeSet<ObjectKey> = BTreeSet::new();
    let carried = engine.conservative_candidate(&retirements, &keys).unwrap();
    assert!(
        carried.plan.is_active(0),
        "cgroup scope keeps attached slots when a replay retires their view"
    );
    assert!(
        !carried.plan.modules.is_empty(),
        "the provider module survives the replay"
    );
    assert!(
        carried.pinned.summary(object).is_some(),
        "the pin survives with the slots"
    );
    assert!(
        carried.delta.retire.is_empty(),
        "no retire without an accepted removal decision"
    );
}

#[test]
fn system_conservative_replay_retires_despite_waiting_newcomers() {
    // System scope has ambient churn: waiting newcomers prove nothing, so
    // an authoritative departure retires natively even while newcomers
    // wait (async native-retirement handoff intact).
    let (mut engine, _, _, _) = engine_with_overlay(77);
    engine.inputs.scope = crate::attach::Scope::System;
    engine
        .publish.capture_facts
        .bind_plan_module_ids(&mut engine.publish.plan, &engine.publish.modules, &[], &engine.publish.pinned)
        .unwrap();
    assert!(engine.publish.plan.is_active(0), "the fixture starts attached");
    engine.mark_newcomer_arrival(424242, Some(1));
    let view = engine.publish.modules[0].scanned.view;
    let retirements: BTreeSet<ProcessViewId> = BTreeSet::from([view]);
    let keys: BTreeSet<ObjectKey> = BTreeSet::new();
    let replayed = engine.conservative_candidate(&retirements, &keys).unwrap();
    assert!(
        !replayed.plan.is_active(0),
        "system scope retires the departed view's slots"
    );
    assert!(
        !replayed.delta.retire.is_empty(),
        "the departure retires through the delta"
    );
}

#[test]
fn plain_cgroup_conservative_replay_retires_despite_waiting_newcomers() {
    // No owned run: the authoritative departure retires natively even
    // while newcomers wait (async native-retirement handoff intact).
    let dir = tempfile::tempdir().expect("scope dir");
    std::fs::write(dir.path().join("cgroup.procs"), "").expect("cgroup.procs");
    let cgroup = crate::scope::cgroup(dir.path()).expect("scope");
    let (mut engine, _, _, _) = engine_with_overlay(79);
    engine.inputs.scope = cgroup;
    assert!(engine.owned_run.owned_run_pid.is_none(), "plain cgroup, no owned run");
    engine
        .publish.capture_facts
        .bind_plan_module_ids(&mut engine.publish.plan, &engine.publish.modules, &[], &engine.publish.pinned)
        .unwrap();
    assert!(engine.publish.plan.is_active(0), "the fixture starts attached");
    engine.mark_newcomer_arrival(424242, Some(1));
    let view = engine.publish.modules[0].scanned.view;
    let retirements: BTreeSet<ProcessViewId> = BTreeSet::from([view]);
    let keys: BTreeSet<ObjectKey> = BTreeSet::new();
    let replayed = engine.conservative_candidate(&retirements, &keys).unwrap();
    assert!(
        !replayed.plan.is_active(0),
        "a plain cgroup departure retires its slots"
    );
    assert!(
        !replayed.delta.retire.is_empty(),
        "the departure retires through the delta"
    );
}

#[test]
fn pid_conservative_replay_retires_when_the_named_view_exits() {
    let (mut engine, _, _, _) = engine_with_overlay(76);
    engine.inputs.scope = Scope::Pid(std::process::id());
    engine
        .publish.capture_facts
        .bind_plan_module_ids(&mut engine.publish.plan, &engine.publish.modules, &[], &engine.publish.pinned)
        .unwrap();
    assert!(engine.publish.plan.is_active(0), "the fixture starts attached");
    // Pid scope keeps plain removal so an exited target retires (U-14):
    // no generational carry applies here.
    let view = engine.publish.modules[0].scanned.view;
    let retirements: BTreeSet<ProcessViewId> = BTreeSet::from([view]);
    let keys: BTreeSet<ObjectKey> = BTreeSet::new();
    let replayed = engine.conservative_candidate(&retirements, &keys).unwrap();
    assert!(
        !replayed.plan.is_active(0),
        "pid scope retires the named target's slots"
    );
    assert!(
        !replayed.delta.retire.is_empty(),
        "the exit retires through the delta"
    );
}

#[test]
fn replay_freshen_marks_unadmitted_listing_pids_only() {
    // A conservative replay freshens newcomer marks from a live listing
    // (getter-debt passes replay before the admission window marks), so
    // the carry gate sees successors spawned since the last window.
    // Admitted pids are never re-marked.
    // No process can have a number above the kernel's limit.
    let [first, second] = [0, 1].map(|n| FAKE_PID_FLOOR + n);
    let dir = tempfile::tempdir().expect("scope dir");
    std::fs::write(dir.path().join("cgroup.procs"), format!("{first}\n{second}\n")).expect("cgroup.procs");
    let cgroup = crate::scope::cgroup(dir.path()).expect("scope");
    let (mut engine, _, _, _) = engine_with_overlay(82);
    engine.inputs.scope = cgroup;
    assert!(
        engine.newcomer.newcomer_first_seen.is_empty(),
        "the fixture starts unmarked"
    );
    engine.freshen_newcomer_marks();
    assert!(
        engine.newcomer.newcomer_first_seen.contains_key(&first),
        "unadmitted listing pids mark"
    );
    assert!(
        engine.newcomer.newcomer_first_seen.contains_key(&second),
        "unadmitted listing pids mark"
    );
}

#[test]
fn replay_freshen_skips_held_back_and_dead_tracked_pids() {
    // The replay freshen applies the admission window's own newcomer
    // filter: held-back pids (still waiting for a retry pass) and pids
    // with no possible arrival (a tracked generation with no live
    // process here) are never re-marked — only true newcomers mark.
    // No process can have a number above the kernel's limit, so these
    // stay dead whatever the other tests start.
    let [fresh, held, tracked] = [0, 1, 2].map(|n| FAKE_PID_FLOOR + n);
    let dir = tempfile::tempdir().expect("scope dir");
    std::fs::write(dir.path().join("cgroup.procs"), format!("{fresh}\n{held}\n{tracked}\n"))
        .expect("cgroup.procs");
    let cgroup = crate::scope::cgroup(dir.path()).expect("scope");
    let (mut engine, _, _, _) = engine_with_overlay(82);
    engine.inputs.scope = cgroup;
    engine.newcomer.held_back.insert(
        held,
        HeldBack {
            strikes: 1,
            retry_pass: u64::MAX,
            start_time: None,
        },
    );
    engine.cgroup.admitted_cgroup_pid_counts.insert(tracked, 1);
    engine.freshen_newcomer_marks();
    assert!(
        engine.newcomer.newcomer_first_seen.contains_key(&fresh),
        "a true newcomer still marks"
    );
    assert!(
        !engine.newcomer.newcomer_first_seen.contains_key(&held),
        "a held-back pid is never re-marked"
    );
    assert!(
        !engine.newcomer.newcomer_first_seen.contains_key(&tracked),
        "a tracked pid with no live process is never re-marked"
    );
}

#[test]
fn loader_resolve_set_adds_committed_objects_in_cgroup_scope() {
    // Loader assembly keeps the loader id plus committed provider objects
    // resolvable in cgroup scope (a validated scan assembles a global
    // candidate, so its purge must not drop the identity assembled
    // modules need to bind); other scopes keep loader-only.
    let loader = PinnedObjectId(99);
    let dir = tempfile::tempdir().expect("scope dir");
    std::fs::write(dir.path().join("cgroup.procs"), "").expect("cgroup.procs");
    let cgroup = crate::scope::cgroup(dir.path()).expect("scope");
    let (mut engine, _, object, _) = engine_with_overlay(80);
    engine
        .publish.capture_facts
        .bind_plan_module_ids(&mut engine.publish.plan, &engine.publish.modules, &[], &engine.publish.pinned)
        .unwrap();
    assert_ne!(object, loader, "fixture ids are distinct");
    engine.inputs.scope = cgroup;
    let preserve = engine.loader_resolve_set(loader);
    assert!(preserve.contains(&loader), "loader always resolves");
    assert!(
        preserve.contains(&object),
        "cgroup scope also resolves committed providers"
    );
    engine.inputs.scope = crate::attach::Scope::System;
    assert_eq!(
        engine.loader_resolve_set(loader),
        vec![loader],
        "system scope resolves loader-only"
    );
}

#[test]
fn bind_drops_an_active_slot_whose_module_vanished_instead_of_aborting() {
    let mut facts = CaptureFacts::default();
    let mut plan = plan_with(1, 0);
    plan.modules.clear();
    let losses = facts
        .bind_plan_module_ids(&mut plan, &[], &[], &PinnedObjects::empty())
        .unwrap();
    assert_eq!(losses.len(), 1);
    assert_eq!(losses[0].slot, 0);
    assert_eq!(losses[0].why, SlotLoss::NoOwner);
    assert!(!plan.is_active(0), "the orphaned slot is dropped, not kept");
    let skip = slot_binding_loss_skip(&losses[0]);
    assert_eq!(skip.subject, "discovery plan binding");
    assert!(
        skip.reason.contains("slot 0 dropped"),
        "the gap names the dropped slot: {:?}",
        skip.reason
    );
}

/// A file under two ids: its function is counted once, and everything else that
/// is new comes in. The slot that counts already is the one that stays.
#[test]
fn a_second_slot_on_one_place_is_left_out_and_the_others_come_in() {
    use crate::discovery::identity::test_fixture::real_scan_pin;
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("provider.so");
    std::fs::write(&path, b"one file under two maps keys").unwrap();
    let mut pinned = real_scan_pin(&path, None, 1, "provider-digest");
    let first = pinned.pinned().next().unwrap().id;
    let alias = ObjectKey {
        device: Device {
            major: 0,
            minor: 4021,
        },
        inode: 987654,
    };
    assert!(
        pinned
            .absorb(real_scan_pin(&path, Some(alias), 2, "provider-digest"))
            .is_empty()
    );
    let second = pinned.pinned().map(|pin| pin.id).find(|id| *id != first);
    let second = second.unwrap();
    let plan_of = |places: &[(PinnedObjectId, u64)]| {
        let slots = places.iter().zip(0..).map(|(&(object, file_offset), index)| {
            let mut slot = plan_with(1, 0).slots.remove(0);
            (slot.index, slot.object, slot.file_offset) = (index, object, file_offset);
            slot.module_ids.clear();
            slot
        });
        plan::AttachPlan::from_slots(slots.collect())
    };
    for kept in [first, second] {
        let mut engine = Engine::empty();
        engine.publish.plan = plan_of(&[(kept, 64)]);
        let mut rebuilt = plan_of(&[(first, 64), (second, 64), (second, 128)]);
        let losses = engine
            .publish
            .number_modules(&mut rebuilt, &[], &[], &pinned)
            .unwrap();
        let of_place: Vec<_> = losses
            .iter()
            .filter(|loss| loss.why == SlotLoss::SecondOnItsPlace)
            .collect();
        assert_eq!(of_place.len(), 1, "{losses:?}");
        let left_out = &rebuilt.slots[of_place[0].slot as usize];
        assert_ne!(left_out.object, kept);
        assert_eq!(left_out.file_offset, 64);
        assert!(slot_binding_loss_skip(of_place[0]).reason.contains("counts the same function"));
        assert!(rebuilt.is_active(2));
    }
}

#[test]
fn fresh_build_bind_loss_extends_without_aborting_and_keeps_the_gap() {
    let mut facts = CaptureFacts::default();
    let mut rebuilt = plan_with(1, 0);
    rebuilt.modules.clear();
    let losses = facts
        .bind_plan_module_ids(&mut rebuilt, &[], &[], &PinnedObjects::empty())
        .unwrap();
    assert_eq!(losses.len(), 1);
    assert_eq!(losses[0].slot, 0);
    assert_eq!(losses[0].why, SlotLoss::NoOwner);
    let skip = slot_binding_loss_skip(&losses[0]);
    assert_eq!(skip.subject, "discovery plan binding");
    assert!(
        skip.reason.contains("slot 0 dropped"),
        "the gap names the dropped slot: {:?}",
        skip.reason
    );
    let mut committed = plan_with(1, 0);
    let result = committed.extend_exact_with_stable_module_ids(rebuilt);
    assert!(
        result.is_ok(),
        "a bind loss on the fresh-build path must degrade with a gap, not abort: {:?}",
        result.as_ref().err()
    );
    let delta = result.unwrap();
    assert_eq!(
        committed.active_slot_count(),
        0,
        "the dropped slot stays retired, not resurrected as active"
    );
    assert!(
        !committed.is_active(0),
        "the dropped slot retires in the committed plan"
    );
    assert_eq!(
        delta.retire.len(),
        1,
        "the extend retires the dropped slot instead of dropping it silently"
    );
    assert_eq!(
        delta.retire[0].index, 0,
        "the extend retires the dropped slot"
    );
    assert!(
        delta.new.is_empty(),
        "the dropped slot is not resurrected as a new slot: {:?}",
        delta.new
    );
}

#[test]
fn retired_rebuilt_slot_does_not_consume_extension_capacity_at_the_detailed_limit() {
    let capacity = p11scope_ebpf_common::MAX_SLOTS as usize;
    let mut committed = plan_with(capacity, 0);
    committed.deactivate((capacity - 1) as u32);
    assert_eq!(committed.active_slot_count(), capacity - 1);
    let mut rebuilt = committed.clone();
    // Bind-loss shape with a key the committed plan never indexed: the slot
    // would count as an addition if it were active, so the old counter
    // refused the extend at the limit.
    rebuilt.slots[capacity - 1].file_offset = capacity as u64 * 8;
    let result = committed.extend_exact_with_stable_module_ids(rebuilt);
    assert!(
        result.is_ok(),
        "a retired rebuilt slot must not consume extension capacity: {:?}",
        result.as_ref().err()
    );
    let delta = result.unwrap();
    assert!(
        delta.new.is_empty(),
        "no slot is added at the limit: {:?}",
        delta.new
    );
    assert!(
        delta.retire.is_empty(),
        "no committed slot retires: {:?}",
        delta.retire
    );
    assert_eq!(committed.active_slot_count(), capacity - 1);
    assert_eq!(committed.slots.len(), capacity);
}

#[test]
fn retire_prunes_vanished_owners_and_retires_orphaned_dependency_slots() {
    let key_a = overlay_key(80);
    let key_b = overlay_key(81);
    let raw_a = overlay_module(key_a);
    let mut raw_b = overlay_module(key_b);
    raw_b.mount_namespace = raw_a.mount_namespace;
    raw_b.tables[0].entries[0].object = key_a;
    raw_b.tables[0].entries.push(ScannedEntry {
        name: "C_CloseSession",
        object: key_a,
        object_path: OVERLAY_PATH.into(),
        file_offset: 0x2000,
    });
    let mut pins = overlay_view_pin(&raw_a, 999, OVERLAY_SHA, 1, true);
    let mut pins_b = overlay_view_pin(&raw_b, 1000, OVERLAY_SHA, 1, true);
    own_all_raws(&mut pins);
    own_all_raws(&mut pins_b);
    let absorb_skips = pins.absorb(pins_b);
    assert!(absorb_skips.is_empty(), "{absorb_skips:?}");
    // View B's table references view A's file: its scan pins the entry
    // object too, so both views own the shared raw.
    own_all_raws_under(&mut pins, raw_b.view);
    let (modules_a, skipped_a) = bind_scanned_modules(std::slice::from_ref(&raw_a), &mut pins);
    assert!(skipped_a.is_empty(), "{skipped_a:?}");
    let (modules_b, skipped_b) = bind_scanned_modules(std::slice::from_ref(&raw_b), &mut pins);
    assert!(skipped_b.is_empty(), "{skipped_b:?}");
    let modules = [modules_a, modules_b].concat();
    let mut plan = plan::build_from_reconciled_modules(&modules);
    assert_eq!(plan.modules.len(), 2);
    assert_eq!(plan.slots.len(), 2);
    let shared = plan
        .slots
        .iter()
        .find(|slot| slot.file_offset == 0x1000)
        .unwrap()
        .clone();
    assert_eq!(shared.module_ids.len(), 2, "both providers claim 0x1000");
    let sole = plan
        .slots
        .iter()
        .find(|slot| slot.file_offset == 0x2000)
        .unwrap()
        .clone();
    assert_eq!(sole.module_ids.len(), 1, "only B claims 0x2000");
    pins.retire_view_only_if_proven_gone(raw_b.view, RetirementProof::Exited);
    assert!(pins.summary(modules[1].object).is_none());
    assert!(pins.summary(shared.object).is_some());
    let retired = plan.retire_unpinned_targets(&pins, plan.slots.len());
    assert_eq!(retired.len(), 1);
    assert_eq!(retired[0].file_offset, 0x2000);
    assert!(!plan.is_active(sole.index));
    assert!(plan.is_active(shared.index));
    assert_eq!(plan.modules.len(), 1);
    let survivors = &plan.slots[shared.index as usize].module_ids;
    assert_eq!(survivors.len(), 1, "the vanished co-owner is pruned");
    assert_eq!(*survivors, vec![plan.modules[0].id]);
}

#[test]
fn accepted_capture_facts_survive_empty_and_deduplicate_exact_reload() {
    let (mut engine, _, _, _) = engine_with_overlay(40);
    engine
        .publish.capture_facts
        .bind_plan_module_ids(&mut engine.publish.plan, &engine.publish.modules, &[], &engine.publish.pinned)
        .unwrap();
    let first_plan = engine.publish.plan.clone();
    let first_pins = engine.publish.pinned.clone();
    let first_modules = engine.publish.modules.clone();
    engine.publish_current_capture_facts().unwrap();
    assert_eq!(engine.publish.plan.entries_seen, 1);
    assert_eq!(engine.publish.plan.surfaces.len(), 1);
    assert_eq!(engine.publish.discovery.modules.len(), 1);
    let empty = engine
        .live_candidate(PinnedObjects::empty(), Vec::new(), Vec::new())
        .unwrap();
    engine.publish.plan = empty.plan;
    engine.publish.pinned = empty.pinned;
    engine.publish.modules = empty.modules;
    engine.publish_current_capture_facts().unwrap();
    assert_eq!(engine.publish.plan.entries_seen, 1);
    assert_eq!(engine.publish.plan.surfaces.len(), 1);
    assert_eq!(engine.publish.discovery.modules.len(), 1);
    engine.publish.plan = first_plan;
    engine.publish.pinned = first_pins;
    engine.publish.modules = first_modules;
    engine.publish_current_capture_facts().unwrap();
    assert_eq!(engine.publish.plan.entries_seen, 1, "exact reload is not recounted");
    assert_eq!(engine.publish.plan.surfaces.len(), 1, "surface is not duplicated");
    assert_eq!(engine.publish.discovery.modules.len(), 1);
    let (different, _, _, _) = engine_with_overlay(41);
    engine.publish.plan = different.publish.plan;
    engine.publish.pinned = different.publish.pinned;
    engine.publish.modules = different.publish.modules;
    engine
        .publish.capture_facts
        .bind_plan_module_ids(&mut engine.publish.plan, &engine.publish.modules, &[], &engine.publish.pinned)
        .unwrap();
    engine.publish_current_capture_facts().unwrap();
    assert_eq!(engine.publish.plan.entries_seen, 2);
    assert_eq!(engine.publish.plan.surfaces.len(), 2);
    assert_eq!(engine.publish.discovery.modules.len(), 2);
}

#[test]
fn accepted_capture_facts_publish_scanned_interface_surfaces() {
    let (mut engine, _, _, _) = engine_with_overlay(45);
    engine.publish.modules[0].scanned.interfaces.push(ScannedInterface {
        index: 0,
        name_class: "exact_standard",
        name_lossy: None,
        name_private: None,
        flags: 0,
        table: Some(0),
    });
    engine.publish.plan = plan::build_from_reconciled_modules(&engine.publish.modules);
    engine
        .publish.capture_facts
        .bind_plan_module_ids(&mut engine.publish.plan, &engine.publish.modules, &[], &engine.publish.pinned)
        .unwrap();
    engine.publish_current_capture_facts().unwrap();
    assert_eq!(engine.publish.plan.surfaces.len(), 2);
    assert_eq!(
        engine.publish.plan.surfaces[1].source,
        "interface[0] exact_standard"
    );
    engine.publish_current_capture_facts().unwrap();
    assert_eq!(engine.publish.plan.surfaces.len(), 2, "surface is not duplicated");
}

#[test]
fn accepted_capture_facts_retain_a_changed_table_at_the_same_position() {
    let (mut engine, _, _, _) = engine_with_overlay(42);
    engine
        .publish.capture_facts
        .bind_plan_module_ids(&mut engine.publish.plan, &engine.publish.modules, &[], &engine.publish.pinned)
        .unwrap();
    engine.publish_current_capture_facts().unwrap();
    engine.publish.modules[0].scanned.tables[0].version = (3, 0);
    engine.publish.plan.modules[0].tables[0].version = (3, 0);
    engine.publish_current_capture_facts().unwrap();
    assert_eq!(
        engine.publish.discovery.modules[0]
            .tables
            .iter()
            .map(|table| table.version)
            .collect::<Vec<_>>(),
        [(2, 40), (3, 0)]
    );
    engine.publish_current_capture_facts().unwrap();
    assert_eq!(engine.publish.discovery.modules[0].tables.len(), 2);
}

#[test]
fn later_same_path_table_retires_pre_attachment_scan_losses() {
    let (mut engine, _, _, _) = engine_with_overlay(43);
    engine
        .publish.capture_facts
        .bind_plan_module_ids(&mut engine.publish.plan, &engine.publish.modules, &[], &engine.publish.pinned)
        .unwrap();
    let attached_plan = engine.publish.plan.clone();
    let attached_pinned = engine.publish.pinned.clone();
    let attached_modules = engine.publish.modules.clone();
    let path = attached_modules[0].scanned.path.clone();
    let not_mapped = Skipped {
        subject: path.clone(),
        reason: crate::discovery::scan::HINT_NOT_MAPPED_REASON.into(),
    };
    let empty_scan = Skipped {
        subject: path,
        reason: "no function table was found in its file-backed data".into(),
    };
    let same_path_other = Skipped {
        subject: attached_modules[0].scanned.path.clone(),
        reason: "provider identity changed".into(),
    };
    let initial_set_timing = Skipped {
        subject: "owned initial-set discovery".into(),
        reason: "the empty timing catalog leaves initial-set capture unproven".into(),
    };
    let unmatched = Skipped {
        subject: "/opt/other-p11.so".into(),
        reason: crate::discovery::scan::HINT_NOT_MAPPED_REASON.into(),
    };
    engine.publish.counters.object_skips = vec![
        not_mapped.clone(),
        empty_scan.clone(),
        same_path_other.clone(),
        initial_set_timing.clone(),
        unmatched.clone(),
    ];
    engine.publish.plan = plan::build_from_reconciled_modules(&[]);
    engine.publish.pinned = PinnedObjects::empty();
    engine.publish.modules.clear();
    engine.publish_current_capture_facts().unwrap();
    engine.publish.plan = attached_plan;
    engine.publish.pinned = attached_pinned;
    engine.publish.modules = attached_modules;
    engine.publish_current_capture_facts().unwrap();
    assert_eq!(
        engine.publish.plan.skipped,
        vec![
            unmatched.clone(),
            same_path_other.clone(),
            initial_set_timing.clone()
        ],
        "only non-scan-gap losses remain"
    );
    assert!(!engine.publish.plan.skipped.contains(&not_mapped));
    assert!(!engine.publish.plan.skipped.contains(&empty_scan));
    engine.publish.plan = plan::build_from_reconciled_modules(&[]);
    engine.publish.pinned = PinnedObjects::empty();
    engine.publish.modules.clear();
    engine.publish_current_capture_facts().unwrap();
    assert_eq!(
        engine.publish.plan.skipped,
        vec![unmatched, same_path_other, initial_set_timing],
        "a later empty publication does not resurrect retired scan gaps"
    );
    let rendered = engine
        .publish.plan
        .skipped
        .iter()
        .map(render::capture_skipped_out)
        .collect::<Vec<_>>();
    assert_eq!(rendered.len(), 3);
    assert!(rendered.iter().all(|skip| {
        skip.name == "discovery subject" && skip.reason == "discovery unavailable"
    }));
}

#[test]
fn capture_fact_stage_publishes_once_or_rolls_back_whole() {
    let (mut engine, _, _, _) = engine_with_overlay(50);
    engine
        .publish.capture_facts
        .bind_plan_module_ids(&mut engine.publish.plan, &engine.publish.modules, &[], &engine.publish.pinned)
        .unwrap();
    engine.publish_current_capture_facts().unwrap();
    assert_eq!(engine.publish.discovery.modules.len(), 1);
    let (different, _, _, _) = engine_with_overlay(51);
    engine.publish.capture_facts.begin_stage().unwrap();
    engine.publish.plan = different.publish.plan.clone();
    engine.publish.pinned = different.publish.pinned.clone();
    engine.publish.modules = different.publish.modules.clone();
    engine
        .publish.capture_facts
        .bind_plan_module_ids(&mut engine.publish.plan, &engine.publish.modules, &[], &engine.publish.pinned)
        .unwrap();
    engine.publish_current_capture_facts().unwrap();
    assert_eq!(
        engine.publish.discovery.modules.len(),
        1,
        "the stage is not published before successful return"
    );
    engine.publish.capture_facts.rollback_stage();
    engine.publish.capture_facts.apply_to_plan(&mut engine.publish.plan);
    engine.publish.discovery = engine.publish.capture_facts.discovery(&engine.publish.plan, &[], &[]);
    assert_eq!(
        engine.publish.discovery.modules.len(),
        1,
        "late failure publishes nothing"
    );
    assert_eq!(engine.publish.plan.entries_seen, 1);
    engine.publish.capture_facts.begin_stage().unwrap();
    engine.publish_current_capture_facts().unwrap();
    engine.publish.capture_facts.commit_stage().unwrap();
    engine.project_capture_facts();
    assert_eq!(engine.publish.discovery.modules.len(), 2);
    assert_eq!(engine.publish.plan.entries_seen, 2);
}

/// `table_entries` counts an exact target occurrence once however many
/// sources decoded it (`docs/schema/observed-profile-v3.md`: "A `--manifest`
/// overlapping a scanned module does not add a second count for the same
/// exact target occurrence; distinct claims and true repeated occurrences
/// remain separate"). The planner already merges that way; publication must
/// not undo it by counting the scan's target and the manifest's function as
/// two entries.
#[test]
fn capture_facts_count_a_corroborated_entry_once_across_both_surfaces() {
    let fixture = ScanManifestFixture::new();
    let (view, modules, pins, input) = same_object_scan_and_manifest(&fixture, 0x40);
    let mut engine = discovered_from_inputs(vec![view], modules, pins, vec![input]);
    assert_eq!(engine.publish.plan.entries_seen, 1, "the planner counts it once");
    assert_eq!(engine.publish.plan.surfaces.len(), 2, "one scan and one manifest");
    engine.publish_current_capture_facts().unwrap();
    assert_eq!(
        engine.publish.plan.entries_seen, 1,
        "the corroborating manifest must not add a second count"
    );
    assert_eq!(
        engine.publish.plan.surfaces.len(),
        2,
        "each source keeps its own surface record"
    );
    // The other direction: a manifest claim the scan did not decode is a
    // distinct entry, not a duplicate of the one it did.
    let (view, modules, pins, input) = same_object_scan_and_manifest(&fixture, 0x80);
    let mut engine = discovered_from_inputs(vec![view], modules, pins, vec![input]);
    assert_eq!(engine.publish.plan.entries_seen, 2);
    engine.publish_current_capture_facts().unwrap();
    assert_eq!(
        engine.publish.plan.entries_seen, 2,
        "a distinct claim stays a distinct entry"
    );
}

/// The attach-time reconciliation is the only thing that ever derives a
/// §4.12 outcome, and on a target held on a barrier it runs before the
/// provider is mapped: it sees no scan, records `uncorroborated`, and the
/// live path never revisits it. Rewinds the recorded counters to exactly
/// that blind state and leaves the scan facts the capture ended up with.
fn blinded_attach_time_corroboration(engine: &mut Engine) {
    engine.publish.counters.conflicts = 0;
    engine.publish.counters.uncorroborated = 1;
    engine.publish.counters.corroboration = vec![(
        engine.publish.plan.modules.iter().map(|m| m.object).collect(),
        "uncorroborated",
    )];
    for module in &mut engine.publish.plan.modules {
        module.corroborated = false;
    }
}

/// §4.12 is judged by capture end, not by what the attach-time scan
/// happened to see (design §4.12: corroboration happens "whenever the
/// object is mapped in scope — scan **or a live export record**"; schema:
/// `uncorroborated` means "not mapped in scope, or no scan"). A provider
/// the target only maps after the observer attached is corroborated by the
/// end, and the blind attach-time outcome is stale.
#[test]
fn a_manifest_the_scan_only_reaches_later_is_corroborated_by_capture_end() {
    // Differing targets: the manifest records 0x40, the scan decodes 0x80.
    let fixture = ScanManifestFixture::new();
    let (view, modules, pins, input) = same_object_scan_and_manifest(&fixture, 0x80);
    let mut engine = discovered_from_inputs(vec![view], modules, pins, vec![input]);
    blinded_attach_time_corroboration(&mut engine);
    engine.publish_current_capture_facts().unwrap();
    assert_eq!(
        engine.publish.discovery.conflicts, 1,
        "both sources decoded targets in one object and they differ"
    );
    assert_eq!(
        engine.publish.discovery.uncorroborated, 0,
        "nothing is uncorroborated: the scan reached this object by capture end"
    );
    let module = &engine.publish.discovery.modules[0];
    assert!(module.corroborated, "{module:?}");
    assert_eq!(module.corroboration, vec!["conflict"], "{module:?}");
}

/// Same seam, agreeing sources: the re-derivation must report the outcome
/// it actually derives, not "corroborated somehow".
#[test]
fn a_late_scan_that_agrees_is_recorded_as_agreed_not_as_a_conflict() {
    let fixture = ScanManifestFixture::new();
    let (view, modules, pins, input) = same_object_scan_and_manifest(&fixture, 0x40);
    let mut engine = discovered_from_inputs(vec![view], modules, pins, vec![input]);
    blinded_attach_time_corroboration(&mut engine);
    engine.publish_current_capture_facts().unwrap();
    assert_eq!(engine.publish.discovery.conflicts, 0);
    assert_eq!(engine.publish.discovery.uncorroborated, 0);
    let module = &engine.publish.discovery.modules[0];
    assert!(module.corroborated, "{module:?}");
    assert_eq!(module.corroboration, vec!["agreed"], "{module:?}");
}

/// Corroboration is a capture-*lifetime* fact, so it survives the ordinary
/// churn of a `--cgroup` capture: `pkcs11-check --isolation file` retires a
/// view per exiting subprocess, and a publication whose pin set no longer
/// holds the scan's decoded tables is less informed, not newer evidence
/// that nothing corroborated the manifest. Observed live before this was
/// held: `corroboration: ["agreed", "uncorroborated"]` beside
/// `corroborated: true` and `discovery_uncorroborated: 1`.
#[test]
fn a_derived_corroboration_survives_a_later_less_informed_publication() {
    let fixture = ScanManifestFixture::new();
    let (view, modules, pins, input) = same_object_scan_and_manifest(&fixture, 0x80);
    let mut engine = discovered_from_inputs(vec![view], modules, pins, vec![input]);
    blinded_attach_time_corroboration(&mut engine);
    engine.publish_current_capture_facts().unwrap();
    assert_eq!(engine.publish.discovery.modules[0].corroboration, vec!["conflict"]);
    // The scan's view is gone; the manifest still describes the object.
    engine.publish.modules.clear();
    engine.publish_current_capture_facts().unwrap();
    let module = &engine.publish.discovery.modules[0];
    assert_eq!(module.corroboration, vec!["conflict"], "{module:?}");
    assert!(module.corroborated, "{module:?}");
    assert_eq!(engine.publish.discovery.conflicts, 1);
    assert_eq!(engine.publish.discovery.uncorroborated, 0);
}

/// A corroboration tombstone is a gap of its own, and it must survive every
/// later publication however many *other* modules hold a derived
/// corroboration. Also the only cover for the tombstone-revokes-derived
/// path: a derived corroboration is already inside the blind attach-time
/// count, so revoking it restores that contribution rather than adding a
/// second one.
#[test]
fn a_tombstone_gap_survives_another_modules_derived_corroboration() {
    let fixture = ScanManifestFixture::new();
    let (view, modules, pins, input) = same_object_scan_and_manifest(&fixture, 0x80);
    let mut engine = discovered_from_inputs(vec![view], modules, pins, vec![input]);
    blinded_attach_time_corroboration(&mut engine);
    engine.publish_current_capture_facts().unwrap();
    let derived = engine.publish.discovery.modules[0].id;
    assert_eq!(
        engine.publish.discovery.uncorroborated, 0,
        "the blind attach-time outcome is re-derived at capture end"
    );
    assert_eq!(
        engine.publish.discovery.conflicts, 1,
        "the two sources decoded different targets in one object"
    );
    // A second provider, corroborated when the plan was built: it is not in
    // the blind attach-time count, so revoking its proof is a new gap.
    let second = plan::ModuleId(derived.0 + 1);
    let mut attach_corroborated = merged_module(vec!["scan", "manifest"]);
    attach_corroborated.id = second;
    attach_corroborated.corroborated = true;
    attach_corroborated.corroboration = vec!["agreed"];
    engine
        .publish.capture_facts
        .history
        .modules
        .insert(second, attach_corroborated);
    engine
        .publish.capture_facts
        .invalidate_discovery_proofs([second], []);
    engine.publish_current_capture_facts().unwrap();
    assert_eq!(
        engine.publish.discovery.uncorroborated, 1,
        "the revoked proof is a gap the document must report"
    );
    engine.publish_current_capture_facts().unwrap();
    assert_eq!(
        engine.publish.discovery.uncorroborated, 1,
        "a tombstone gap is not absorbed by another module's re-derivation"
    );
    // Revoking the derived module's own proof restores exactly its blind
    // attach-time contribution — it must not be counted twice.
    engine
        .publish.capture_facts
        .invalidate_discovery_proofs([derived], []);
    engine.publish_current_capture_facts().unwrap();
    assert_eq!(
        engine.publish.discovery.uncorroborated, 2,
        "both providers are uncorroborated now, and neither is double-counted"
    );
    // Corroboration is revocable; a disagreement is not. The two sources
    // did decode different targets, and no later retirement unsays it —
    // an attach-derived conflict survives its module's tombstone through
    // the high-water base, and a capture-end-derived one must too.
    assert_eq!(
        engine.publish.discovery.conflicts, 1,
        "a derived conflict is sticky: revoking the proof cannot lower it"
    );
}
