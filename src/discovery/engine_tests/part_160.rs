
/// Handles the record of [`selection_candidate_route`]; `true` when its claim
/// is accepted.
fn claims_the_selection(
    engine: &mut Engine,
    session: &mut ScriptedSession,
    queued: &QueuedDiscoveryRecord,
) -> bool {
    let outcome = engine
        .process_selection_record_inner(
            queued,
            Some((session, &mut true, &mut PendingViewRetirements::new())),
        )
        .expect("the record is handled");
    let counted = engine
        .publish
        .capture_facts
        .history
        .selections
        .iter()
        .any(|tuple| tuple.authority == SelectionAuthority::SelectionCountOnly);
    assert_eq!(outcome.changed(), counted);
    counted
}

/// The key of the table that [`selection_candidate_route`] returns.
fn returned_table_key(engine: &Engine) -> SelectionTableKey {
    let binding = engine
        .selection
        .selection_bindings
        .values()
        .next()
        .expect("one binding");
    SelectionTableKey {
        view: binding.view,
        provider: engine
            .publish
            .pinned
            .owned_timing_key(binding.object)
            .expect("the provider is pinned"),
        version: SelectionVersionClass::V3_0,
        flags: 0,
    }
}

/// A refused table in one process stops no claim of another: the calls of the
/// other one are attached, and the report still says the selection is
/// incomplete.
#[test]
fn a_refused_table_of_another_process_stops_no_claim() {
    let (_fixture, mut engine, mut session, queued) = selection_candidate_route();
    let mut other = returned_table_key(&engine);
    other.view = ProcessViewId::for_test(4_000);
    engine.refuse_conflicting_selection(&other, "twin conflict in another process");
    assert!(claims_the_selection(&mut engine, &mut session, &queued));
    let slot = engine
        .publish
        .plan
        .slots
        .iter()
        .find(|slot| slot.file_offset == 0x100)
        .expect("the selected function has a slot");
    assert!(engine.publish.plan.is_active(slot.index), "it is attached");
    assert!(engine.interface_selection(&Default::default()).selection_truncated);
}

/// A table that conflicted stays refused; one refused for another reason is
/// accepted with a new complete proof, but not without end.
#[test]
fn a_refused_table_needs_new_proof_and_a_conflicting_one_stays_refused() {
    let (_fixture, mut engine, mut session, queued) = selection_candidate_route();
    let key = returned_table_key(&engine);
    engine.refuse_conflicting_selection(&key, "twin conflict");
    assert!(!claims_the_selection(&mut engine, &mut session, &queued));
    assert!(engine.interface_selection(&Default::default()).selection_truncated);

    for (refusals, accepted) in [(1, true), (4, false)] {
        let (_fixture, mut engine, mut session, queued) = selection_candidate_route();
        let key = returned_table_key(&engine);
        for _ in 0..refusals {
            engine.refuse_selection_authority_for(&key, "twin refusal");
        }
        assert_eq!(
            claims_the_selection(&mut engine, &mut session, &queued),
            accepted,
            "after {refusals} refusals"
        );
        assert!(engine.interface_selection(&Default::default()).selection_truncated);
    }
}

/// An inventory cut short may lack the table a result matches, so it stops
/// every claim.
#[test]
fn a_truncated_selection_inventory_stops_claims() {
    let (_fixture, mut engine, mut session, queued) = selection_candidate_route();
    engine
        .publish
        .capture_facts
        .history
        .selection_inventory_truncated = true;
    assert!(!claims_the_selection(&mut engine, &mut session, &queued));
}

/// One kernel loss: a record from before it proves nothing, one made after it
/// is accepted.
fn loss_stops_only_older_records(lose: fn(&mut CounterSnapshot)) {
    for (later, accepted) in [(false, false), (true, true)] {
        let (_fixture, mut engine, mut session, mut queued) = selection_candidate_route();
        let before = crate::attach::monotonic_ns().expect("the clock reads");
        lose(&mut session.counters);
        engine.update_counter_snapshot(&session).unwrap();
        let after = crate::attach::monotonic_ns().expect("the clock reads");
        queued.record.hook_ts_ns = if later { after + 1 } else { before };
        // The same counters read again are no new loss.
        engine.update_counter_snapshot(&session).unwrap();
        assert_eq!(
            claims_the_selection(&mut engine, &mut session, &queued),
            accepted,
            "later: {later}"
        );
    }
}

#[test]
fn a_lost_discovery_record_stops_only_claims_from_older_records() {
    loss_stops_only_older_records(|counters| counters.ring_loss += 1);
}

#[test]
fn a_failed_bounded_read_stops_only_claims_from_older_records() {
    loss_stops_only_older_records(|counters| counters.export_bounded_read_failures += 1);
}

#[test]
fn a_refused_abi_stops_only_claims_from_older_records() {
    loss_stops_only_older_records(|counters| counters.abi_refusals += 1);
}

/// A lost entry state may still be taken by a call on a hook that existed
/// then, however late it returns. A hook made later cannot hold it.
#[test]
fn a_lost_entry_state_stops_the_hooks_that_existed_then() {
    for (newer, accepted) in [(false, false), (true, true)] {
        let (_fixture, mut engine, mut session, mut queued) = selection_candidate_route();
        let existing = engine.selection.next_selection_binding_id;
        if newer {
            // As if the hook of this record did not exist yet.
            engine.selection.next_selection_binding_id = Some(queued.record.binding_id);
        }
        session.counters.export_state_failures += 1;
        engine.update_counter_snapshot(&session).unwrap();
        engine.selection.next_selection_binding_id = existing;
        queued.record.hook_ts_ns = u64::MAX - 1;
        assert_eq!(
            claims_the_selection(&mut engine, &mut session, &queued),
            accepted,
            "newer hook: {newer}"
        );
    }
}

/// Counters that went backwards were refused: what was lost is unknown.
#[test]
fn unreadable_loss_counters_stop_the_claims_they_may_reach() {
    let (_fixture, mut engine, mut session, mut queued) = selection_candidate_route();
    engine.publish.counter_snapshot.loader_hits = 2;
    session.counters.loader_hits = 1;
    engine.update_counter_snapshot(&session).unwrap();
    queued.record.hook_ts_ns = u64::MAX - 1;
    assert!(!claims_the_selection(&mut engine, &mut session, &queued));
}
