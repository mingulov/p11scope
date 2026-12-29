//! SPDX-License-Identifier: GPL-3.0-or-later
//! SPDX-FileCopyrightText: 2026 Denis Mingulov
//! Retry, release and capture end of owed hooks.

use super::*;

/// Static payment matrix: seeds pay by exact slot, by module timing
/// key across re-pins, or by the owe-time object id when no key
/// resolved; anything else is kept. The open batch below attaches the
/// seed slot through production; each case then owes one synthetic
/// seed against that exact committed state.
#[test]
fn static_payment_matches_exact_slots_and_keys() {
    use crate::discovery::identity::PinnedObjectId;

    let (_fixture, mut engine, record, mut session, view, _pid) = closed_loader_record_route();
    apply_ordinary_batch(&mut engine, &mut session, vec![record]).unwrap();
    assert!(
        engine.attach_debt.closed_skip_debt.is_empty(),
        "control: the open batch owes nothing"
    );
    let (object, file_offset) = session
        .attached_requests
        .iter()
        .flatten()
        .map(|(_, object, fo)| (*object, *fo))
        .next()
        .expect("control: the open batch attached a static slot");
    let key = engine
        .publish
        .pinned
        .owned_timing_key(object)
        .expect("control: the attached object has a timing key");
    assert_ne!(object, PinnedObjectId(u32::MAX));
    assert!(
        engine.publish.plan.slots.iter().all(|slot| {
            !engine.publish.plan.is_active(slot.index)
                || (slot.object, slot.file_offset) != (object, file_offset + 1)
        }),
        "control: no active slot sits at the +1 probe offset"
    );

    // Exact seed: paid.
    owe_skip_work(
        &mut engine,
        view,
        false,
        false,
        false,
        BTreeSet::new(),
        vec![StoredSeed {
            name: "C_GetFunctionList",
            hook: BlockedHookIdentity {
                key: Some(key.clone()),
                object,
                file_offset,
            },
        }],
    );
    engine.settle_attach_debt(&ScriptedSession::default(), None);
    assert!(
        engine.attach_debt.closed_skip_debt.is_empty(),
        "exact seed paid"
    );

    // Wrong offset: kept.
    owe_skip_work(
        &mut engine,
        view,
        false,
        false,
        false,
        BTreeSet::new(),
        vec![StoredSeed {
            name: "C_GetFunctionList",
            hook: BlockedHookIdentity {
                key: Some(key.clone()),
                object,
                file_offset: file_offset + 1,
            },
        }],
    );
    engine.settle_attach_debt(&ScriptedSession::default(), None);
    assert!(
        engine.attach_debt.closed_skip_debt.contains_key(&view),
        "wrong offset kept"
    );
    engine.attach_debt.closed_skip_debt.clear();

    // Key-only match with a stale object id (the re-pin path): paid.
    owe_skip_work(
        &mut engine,
        view,
        false,
        false,
        false,
        BTreeSet::new(),
        vec![StoredSeed {
            name: "C_GetFunctionList",
            hook: BlockedHookIdentity {
                key: Some(key.clone()),
                object: PinnedObjectId(u32::MAX),
                file_offset,
            },
        }],
    );
    engine.settle_attach_debt(&ScriptedSession::default(), None);
    assert!(
        engine.attach_debt.closed_skip_debt.is_empty(),
        "key match pays across re-pins"
    );

    // Keyless with a numeric match: paid by the fallback.
    owe_skip_work(
        &mut engine,
        view,
        false,
        false,
        false,
        BTreeSet::new(),
        vec![StoredSeed {
            name: "C_GetFunctionList",
            hook: BlockedHookIdentity {
                key: None,
                object,
                file_offset,
            },
        }],
    );
    engine.settle_attach_debt(&ScriptedSession::default(), None);
    assert!(
        engine.attach_debt.closed_skip_debt.is_empty(),
        "keyless numeric match paid"
    );

    // Keyless without a numeric match: kept.
    owe_skip_work(
        &mut engine,
        view,
        false,
        false,
        false,
        BTreeSet::new(),
        vec![StoredSeed {
            name: "C_GetFunctionList",
            hook: BlockedHookIdentity {
                key: None,
                object,
                file_offset: file_offset + 1,
            },
        }],
    );
    engine.settle_attach_debt(&ScriptedSession::default(), None);
    assert!(
        engine.attach_debt.closed_skip_debt.contains_key(&view),
        "keyless mismatch kept"
    );
    engine.attach_debt.closed_skip_debt.clear();

    // Exact target: paid.
    owe_skip_work(
        &mut engine,
        view,
        false,
        false,
        false,
        BTreeSet::from([static_target(Some(key.clone()), object, file_offset)]),
        Vec::new(),
    );
    engine.settle_attach_debt(&ScriptedSession::default(), None);
    assert!(
        engine.attach_debt.closed_skip_debt.is_empty(),
        "exact target paid"
    );

    // Same module, a sibling offset that was never attempted: kept.
    // The attached slot must not pay for a hook site it is not.
    owe_skip_work(
        &mut engine,
        view,
        false,
        false,
        false,
        BTreeSet::from([static_target(Some(key.clone()), object, file_offset + 1)]),
        Vec::new(),
    );
    engine.settle_attach_debt(&ScriptedSession::default(), None);
    assert!(
        engine.attach_debt.closed_skip_debt.contains_key(&view),
        "sibling offset kept"
    );
    engine.attach_debt.closed_skip_debt.clear();

    // Key-only match with a stale object id (the re-pin path): paid.
    owe_skip_work(
        &mut engine,
        view,
        false,
        false,
        false,
        BTreeSet::from([static_target(
            Some(key.clone()),
            PinnedObjectId(u32::MAX),
            file_offset,
        )]),
        Vec::new(),
    );
    engine.settle_attach_debt(&ScriptedSession::default(), None);
    assert!(
        engine.attach_debt.closed_skip_debt.is_empty(),
        "key match pays across re-pins"
    );

    // Keyless with a numeric match: paid by the fallback.
    owe_skip_work(
        &mut engine,
        view,
        false,
        false,
        false,
        BTreeSet::from([static_target(None, object, file_offset)]),
        Vec::new(),
    );
    engine.settle_attach_debt(&ScriptedSession::default(), None);
    assert!(
        engine.attach_debt.closed_skip_debt.is_empty(),
        "keyless numeric match paid"
    );

    // Keyless without a numeric match: kept.
    owe_skip_work(
        &mut engine,
        view,
        false,
        false,
        false,
        BTreeSet::from([static_target(None, object, file_offset + 1)]),
        Vec::new(),
    );
    engine.settle_attach_debt(&ScriptedSession::default(), None);
    assert!(
        engine.attach_debt.closed_skip_debt.contains_key(&view),
        "keyless mismatch kept"
    );
    engine.attach_debt.closed_skip_debt.clear();

    // A foreign module's target is kept.
    let (_other_fixture, other_engine, _other_session) = initial_export_route();
    let other_module = other_engine.publish.modules[0].clone();
    let other_key = other_engine
        .publish
        .pinned
        .owned_timing_key(other_module.object)
        .expect("the other module has a timing key");
    owe_skip_work(
        &mut engine,
        view,
        false,
        false,
        false,
        BTreeSet::from([static_target(
            Some(other_key),
            other_module.object,
            file_offset,
        )]),
        Vec::new(),
    );
    engine.settle_attach_debt(&ScriptedSession::default(), None);
    assert!(
        engine.attach_debt.closed_skip_debt.contains_key(&view),
        "foreign target kept"
    );
    engine.attach_debt.closed_skip_debt.clear();
}

/// A second closed batch re-owes without duplicating stored seeds,
/// and its tail requests the fresh skip again.
#[test]
fn second_closed_batch_reowes_without_duplicating_seeds() {
    let (_fixture, mut engine, record, mut session, view, pid) = closed_loader_record_route();
    let _ = apply_closed_batch(&mut engine, &mut session, vec![record]);
    assert_eq!(
        skipped_export_requests(),
        vec![(view, SkipOrigin::BatchTailClosed)]
    );
    assert_eq!(
        engine.attach_debt.owe_tick_blocked_static_calls_for_test, 0,
        "the first closed batch runs no tick apply"
    );
    session.counters.loader_hits = 2;
    let _ = apply_closed_batch(&mut engine, &mut session, vec![record]);
    assert_eq!(
        engine.attach_debt.owe_tick_blocked_static_calls_for_test, 1,
        "the second closed batch re-owes its blocked static"
    );
    let owed = engine
        .attach_debt
        .closed_skip_debt
        .get(&view)
        .expect("the second closed scan owes again");
    assert!(
        !owed.tail_request_owed && owed.exports.is_owed(),
        "re-owed, request spent: {owed:?}"
    );
    assert_eq!(owed.static_seeds.len(), 3, "seeds dedup: {owed:?}");
    assert_eq!(
        skipped_export_requests(),
        vec![
            // One for the counter of each getter.
            (view, SkipOrigin::TickStaticClosed),
            (view, SkipOrigin::TickStaticClosed),
            (view, SkipOrigin::TickStaticClosed),
            (view, SkipOrigin::BatchTailClosed)
        ],
        "the fresh skip is requested again, by the tick owe and the tail"
    );
    assert!(engine.refresh_queue.contains_key(&pid));
    engine.settle_frame_deferrals_at_capture_end();
    assert_eq!(unretried_skip_rows(&engine), 1);
}

/// The tick static owe maps blocked exact targets to their views by
/// the publisher half, requests every still-live mapped view at once
/// (a static-only block has no export half for the tail to see), and
/// owes nothing for a target no committed module carries.
#[test]
fn tick_blocked_static_owes_exact_views() {
    let (_fixture, mut engine, _session) = initial_export_route();
    let view = engine.view_table.views[0].id();
    let pid = engine.view_table.views[0].pid();
    let module = engine.publish.modules[0].clone();
    let key = engine
        .publish
        .pinned
        .owned_timing_key(module.object)
        .expect("the committed module has a timing key");
    let target = static_target(Some(key.clone()), module.object, 0x40);
    let _ = skipped_export_requests();
    engine.owe_tick_blocked_static(&BTreeSet::from([target.clone()]));
    assert_eq!(
        engine.attach_debt.closed_skip_debt.get(&view),
        Some(&ClosedSkipDebt {
            tail_request_owed: false,
            static_targets: BTreeSet::from([target]),
            ..ClosedSkipDebt::default()
        }),
        "exact view, no tail request: {:?}",
        engine.attach_debt.closed_skip_debt
    );
    assert_eq!(
        skipped_export_requests(),
        vec![(view, SkipOrigin::TickStaticClosed)],
        "the tick owe requests the live view itself"
    );
    assert!(
        engine.refresh_queue.contains_key(&pid),
        "the request is queued for the next tick"
    );
    engine.settle_frame_deferrals_at_capture_end();
    assert_eq!(
        unretried_skip_rows(&engine),
        1,
        "targets-only debt is named"
    );
    assert!(engine.attach_debt.closed_skip_debt.is_empty());
    // A target whose publisher half no committed module carries owes
    // nothing, even with a real timing key: neither the object nor the
    // key matches (keys embed the pin identity, so a foreign engine's
    // key never matches).
    use crate::discovery::identity::PinnedObjectId;

    let (_other_fixture, other_engine, _other_session) = initial_export_route();
    let other_module = other_engine.publish.modules[0].clone();
    let other_key = other_engine
        .publish
        .pinned
        .owned_timing_key(other_module.object)
        .expect("the other module has a timing key");
    assert!(
        engine
            .publish
            .modules
            .iter()
            .all(|module| module.object != PinnedObjectId(u32::MAX)),
        "control: the probe object is absent"
    );
    let _ = skipped_export_requests();
    engine.owe_tick_blocked_static(&BTreeSet::from([static_target(
        Some(other_key),
        PinnedObjectId(u32::MAX),
        0x40,
    )]));
    assert!(
        engine.attach_debt.closed_skip_debt.is_empty(),
        "unmatched targets owe nothing: {:?}",
        engine.attach_debt.closed_skip_debt
    );
    assert!(
        skipped_export_requests().is_empty(),
        "unmatched targets request nothing"
    );
    // A stale publisher object with this engine's timing key still
    // attributes through the key fallback (the re-pin path): the
    // publisher half names the committed module by key.
    let _ = skipped_export_requests();
    engine.owe_tick_blocked_static(&BTreeSet::from([static_target(
        Some(key.clone()),
        PinnedObjectId(u32::MAX),
        0x40,
    )]));
    assert_eq!(
        engine
            .attach_debt
            .closed_skip_debt
            .get(&view)
            .map(|debt| debt
                .static_targets
                .iter()
                .any(|target| target.publisher.key.as_ref() == Some(&key))),
        Some(true),
        "the publisher key attributes across a re-pin: {:?}",
        engine.attach_debt.closed_skip_debt
    );
    assert_eq!(
        skipped_export_requests(),
        vec![(view, SkipOrigin::TickStaticClosed)],
        "the fallback-attributed target is requested"
    );
    engine.attach_debt.closed_skip_debt.clear();
    // Direct bookings union target sets across calls.
    let first = static_target(None, module.object, 0x40);
    let second = static_target(None, module.object, 0x80);
    owe_skip_work(
        &mut engine,
        view,
        false,
        false,
        false,
        BTreeSet::from([first.clone()]),
        Vec::new(),
    );
    owe_skip_work(
        &mut engine,
        view,
        false,
        false,
        false,
        BTreeSet::from([second.clone()]),
        Vec::new(),
    );
    assert_eq!(
        engine
            .attach_debt
            .closed_skip_debt
            .get(&view)
            .map(|debt| &debt.static_targets),
        Some(&BTreeSet::from([first, second])),
        "target bookings union"
    );
}

/// The refreshed wrapper pays the getter half it attempts: a getter
/// debt recovered by an open refreshed attach names no false loss.
#[test]
fn refreshed_attach_pays_getter_debt() {
    use crate::discovery::engine::resume_arm::REFUSE_GETTER_MAPS_READ_FOR_TEST;
    use scopekit_elf::SymbolFact;

    let fixture = ScanManifestFixture::new();
    let (view, modules, pins, mut input) = same_object_scan_and_manifest(&fixture, 0x40);
    input.manifest = with_getters(input.manifest, &[("C_GetFunctionList", 0, 0x80)]);
    let id = view.id();
    let mut engine = discovered_from_inputs(vec![view], modules, pins, vec![input]);
    let loader = engine.publish.modules[0].object;
    let prepared = engine
        .loader_registry
        .preflight(LoaderContextSpec {
            view: id,
            loader,
            mapping: None,
            hook: SymbolFact {
                virtual_address: 0x70,
                file_offset: 0x70,
            },
            state_address: None,
        })
        .expect("preflight a test context");
    let context = engine.loader_registry.prepare(prepared).expect("prepare");
    engine
        .loader_registry
        .mark_attached(context)
        .expect("mark attached");
    engine.getter.startup_arms_attempted.insert(id);
    REFUSE_GETTER_MAPS_READ_FOR_TEST.with(|flag| flag.set(true));
    let mut session = ScriptedSession::default();
    let mut additions = false;
    engine.attach_initial_exports(
        &mut session,
        &mut additions,
        &mut PendingViewRetirements::new(),
        &mut PauseClosure::new(true),
    );
    assert_eq!(
        engine.attach_debt.closed_skip_debt.get(&id),
        Some(&owed_debt(false, false, true)),
        "the closed startup owes its getter skip"
    );
    let mut additions = true;
    let outcome = engine.attach_refreshed_exports(id, &mut session, &mut additions);
    assert!(
        !outcome.2,
        "the open refreshed attach attempted both halves"
    );
    assert!(
        engine.attach_debt.closed_skip_debt.is_empty(),
        "the wrapper pays getter debt: {:?}",
        engine.attach_debt.closed_skip_debt
    );
    engine.settle_frame_deferrals_at_capture_end();
    assert_eq!(unretried_skip_rows(&engine), 0);
}

/// A closed owed getter pass owes the getter skip it leaves undone.
#[test]
fn closed_owed_getter_pass_owes_getter_skip() {
    use crate::discovery::engine::resume_arm::REFUSE_GETTER_MAPS_READ_FOR_TEST;
    use scopekit_elf::SymbolFact;

    let fixture = ScanManifestFixture::new();
    let (view, modules, pins, mut input) = same_object_scan_and_manifest(&fixture, 0x40);
    input.manifest = with_getters(input.manifest, &[("C_GetFunctionList", 0, 0x80)]);
    let id = view.id();
    let mut engine = discovered_from_inputs(vec![view], modules, pins, vec![input]);
    let loader = engine.publish.modules[0].object;
    let prepared = engine
        .loader_registry
        .preflight(LoaderContextSpec {
            view: id,
            loader,
            mapping: None,
            hook: SymbolFact {
                virtual_address: 0x70,
                file_offset: 0x70,
            },
            state_address: None,
        })
        .expect("preflight a test context");
    let context = engine.loader_registry.prepare(prepared).expect("prepare");
    engine
        .loader_registry
        .mark_attached(context)
        .expect("mark attached");
    assert!(
        !engine.getter.getter_sites_settled.contains(&id),
        "control: the getter sites are unsettled, so the pass reads maps"
    );
    REFUSE_GETTER_MAPS_READ_FOR_TEST.with(|flag| flag.set(true));
    engine.getter.getter_pass_owed.insert(id);
    let mut session = ScriptedSession::default();
    let mut additions = false;
    engine.run_owed_getter_passes(
        &mut session,
        &mut additions,
        &mut PendingViewRetirements::new(),
        &mut PauseClosure::new(true),
        &mut BTreeSet::new(),
    );
    assert!(!REFUSE_GETTER_MAPS_READ_FOR_TEST.with(std::cell::Cell::get));
    assert_eq!(
        engine.attach_debt.closed_skip_debt.get(&id),
        Some(&owed_debt(false, false, true)),
        "the closed owed pass owes its getter skip"
    );
    engine.settle_frame_deferrals_at_capture_end();
    assert_eq!(unretried_skip_rows(&engine), 1);
}

/// Seed replay places stored seeds into the tick candidate for live
/// views with their module owner, and stays silent otherwise: a
/// stale view gets no replay, and a dropped module owner files no
/// row (the debt keeps for a later tick or the capture-end row).
#[test]
fn replay_places_seeds_only_for_live_owned_modules() {
    let (mut fixture, mut engine, record, mut session, view, _pid) = closed_loader_record_route();
    let _ = apply_closed_batch(&mut engine, &mut session, vec![record]);
    let owed = engine.attach_debt.closed_skip_debt.get(&view);
    let owed = owed.expect("the closed scan owes its skip");
    let seeds: Vec<_> = (owed.static_seeds.iter())
        .map(|seed| seed.hook.file_offset)
        .collect();
    let modules: Vec<_> = engine
        .publish
        .modules
        .iter()
        .map(|module| module.scanned.clone())
        .collect();
    let pins = engine.publish.pinned.clone();
    // Live: the seed is replayed into the candidate.
    let candidate = engine
        .inventory_candidate(
            &BTreeSet::new(),
            &[(view, modules.clone(), pins.clone())],
            &[],
            Vec::new(),
            &BTreeSet::new(),
        )
        .unwrap();
    assert_eq!(
        candidate
            .delta
            .new
            .iter()
            .map(|slot| slot.file_offset)
            .collect::<Vec<_>>(),
        seeds,
        "exactly the stored seeds are replayed"
    );
    // Stale: no replay, silently.
    fixture.child.kill().expect("kill the fixture child");
    fixture.child.wait().expect("reap the fixture child");
    assert!(
        !engine.view_table.views[0].still_the_same(),
        "non-vacuous: the view is stale"
    );
    let skips_before = engine.publish.counters.object_skips.len();
    let candidate = engine
        .inventory_candidate(
            &BTreeSet::new(),
            &[(view, modules, pins.clone())],
            &[],
            Vec::new(),
            &BTreeSet::new(),
        )
        .unwrap();
    assert!(
        candidate.delta.new.is_empty(),
        "no replay for a stale view: {:?}",
        candidate.delta.new
    );
    assert_eq!(
        engine.publish.counters.object_skips.len(),
        skips_before,
        "the stale skip files no row"
    );
    // Dropped module owner: silent (the debt keeps).
    engine
        .inventory_candidate(
            &BTreeSet::new(),
            &[(view, Vec::new(), pins)],
            &[],
            Vec::new(),
            &BTreeSet::new(),
        )
        .unwrap();
    assert_eq!(
        engine.publish.counters.object_skips.len(),
        skips_before,
        "a dropped owner files no row"
    );
    assert!(
        engine.attach_debt.closed_skip_debt.contains_key(&view),
        "the debt keeps for a later tick or capture end"
    );
}

/// An open re-attempt that fails keeps the static debt: the failure's
/// own row names the cause, and the capture-end row names the
/// persistence. Both rows are true; paying on attempt would drop the
/// second.
#[test]
fn failed_seed_reattach_keeps_static_debt() {
    let (_fixture, mut engine, record, mut session, view, _pid) = closed_loader_record_route();
    let _ = apply_closed_batch(&mut engine, &mut session, vec![record]);
    let owed = engine
        .attach_debt
        .closed_skip_debt
        .get(&view)
        .cloned()
        .expect("the closed scan owes its skip");
    assert_eq!(owed.static_seeds.len(), 3);
    let seed_fo = owed.static_seeds[0].hook.file_offset;
    session.fail_target_slots([0]);
    let attach_calls_before = session.attached_requests.len();
    apply_ordinary_batch(&mut engine, &mut session, Vec::new()).unwrap();
    let tick_fos: Vec<u64> = session.attached_requests[attach_calls_before..]
        .iter()
        .flatten()
        .map(|(_, _, fo)| *fo)
        .collect();
    assert!(
        tick_fos.contains(&seed_fo),
        "the failing re-attempt ran: {tick_fos:?}"
    );
    let owed = engine
        .attach_debt
        .closed_skip_debt
        .get(&view)
        .expect("the failed re-attempt keeps the debt");
    assert!(
        !owed.static_seeds.is_empty(),
        "the seed stays owed: {owed:?}"
    );
    assert_eq!(
        engine.attach_debt.owe_tick_blocked_static_calls_for_test, 0,
        "open applies never tick-owe, even when slots fail"
    );
    session.fail_target_slots([]);
    engine.settle_frame_deferrals_at_capture_end();
    assert_eq!(
        unretried_skip_rows(&engine),
        1,
        "the persistence is named beside the failure's own row"
    );
}

/// F1 (review probe, permanent): a closed loader-record skip followed
/// by a real process exit before any retry still names the loss. The
/// window between the skip and the exit was live and unhooked; the
/// exit answers future execution, not that elapsed window.
#[test]
fn exit_before_retry_does_not_silence_unpaid_skip() {
    let (mut fixture, mut engine, record, mut session, view, _pid) = closed_loader_record_route();
    let _ = apply_closed_batch(&mut engine, &mut session, vec![record]);
    assert!(
        engine.attach_debt.closed_skip_debt.contains_key(&view),
        "the closed scan owes its skip"
    );
    fixture.child.kill().unwrap();
    fixture.child.wait().unwrap();
    assert!(engine.exit_proven(view), "control: the exit is proven");
    engine.settle_frame_deferrals_at_capture_end();
    assert_eq!(unretried_skip_rows(&engine), 1);
    assert!(engine.attach_debt.closed_skip_debt.is_empty());
}

/// F1 (review probe, permanent): releasing the debtor through the
/// production closed-record route files the row at once; capture end
/// then finds no debt and files nothing more.
#[test]
fn release_before_capture_end_files_unpaid_skip() {
    let (_fixture, mut engine, record, mut session, view, _pid) = closed_loader_record_route();
    let _ = apply_closed_batch(&mut engine, &mut session, vec![record]);
    assert!(
        engine.attach_debt.closed_skip_debt.contains_key(&view),
        "the closed scan owes its skip"
    );
    engine.release_view_id(view);
    assert!(engine.attach_debt.closed_skip_debt.is_empty());
    assert_eq!(unretried_skip_rows(&engine), 1);
    engine.settle_frame_deferrals_at_capture_end();
    assert_eq!(unretried_skip_rows(&engine), 1);
}
