/// What the report says when it is closed: calls in rows, and calls that a
/// gap tells with their number.
fn calls_told(scene: &MachineScene) -> (u64, u64) {
    use crate::discovery::caller_registry::CALLS_WITHOUT_ROW_SUBJECT;
    let registry = scene.scene.real.scene.coordinator.registry();
    let gaps = registry.settled_gaps_for_test().iter();
    let named = gaps.filter(|gap| {
        gap.subject == CALLS_WITHOUT_ROW_SUBJECT
            || gap.subject.starts_with("semantic calls unrouted")
                && gap.subject != crate::discovery::caller_registry::UNROUTED_CALLER_SUBJECT
    });
    let calls = |reason: &str| -> u64 {
        let number = reason.split(' ').next().unwrap();
        number.parse().unwrap_or_else(|_| panic!("no number: {reason}"))
    };
    (
        scene.api_returns_total(),
        named.map(|gap| calls(&gap.reason)).sum(),
    )
}

/// A recording can be given up in every phase of its work: the finish is
/// refused there, or a report it made is not taken. Some calls are then in
/// the phase, some in the state behind it and three still in the ring. Where
/// they were does not matter: the report tells of every call that was made.
#[test]
fn a_recording_given_up_in_any_phase_tells_every_call() {
    use CellState::*;
    let mut untold = Vec::new();
    for (state, merge_refused) in [
        (J0, false),
        (J1, false),
        (J2, false),
        (J3, false),
        (J4, false),
        (J4, true),
        (J5, false),
        (J6, false),
        (J7, false),
        (J8, false),
        (J10, false),
    ] {
        let mut scene = scene_for(state);
        let phase = phase_of(&scene);
        if merge_refused {
            scene.machine.reference_refuse_pending_q_merge_once();
            let refused = (0..8).find_map(|_| scene.service(1).err());
            assert_eq!(refused, Some(SemanticRefusal::ProviderStorage), "{phase}");
            assert_eq!(phase_of(&scene), phase);
        }
        let taken = scene.scene.drain.calls_taken();
        for at in 0..3 {
            scene
                .scene
                .push(std::process::id(), 0, "C_CreateObject", 900 + at);
        }
        let frame = scene.machine.take_abandoned_frame();
        let real = &mut scene.scene.real;
        let coordinator = &mut real.scene.coordinator;
        coordinator
            .registry_mut()
            .count_calls_of_ring(taken.clone());
        real.lane
            .note_joint_finish_failure(SemanticRefusal::Unavailable);
        coordinator.abandon_unfinished_joint_publication(
            &mut real.lane,
            frame,
            "given up".to_string(),
        );
        let rows = p11scope_ebpf_common::object_wire::publish_object_descriptors();
        let end = crate::events::event_drain_positions(&scene.scene.drain).producer;
        let until = Instant::now() + Duration::from_secs(5);
        assert!(crate::inventory_semantics::read_to_end(
            &mut scene.scene.drain,
            Some(&rows),
            end,
            until
        ));
        let batch = real
            .lane
            .abandon_finish_for_exit(coordinator, "given up")
            .expect("the finish is given up");
        coordinator.stage_semantic_batch(batch);
        coordinator
            .commit_batch_with_semantics(false, Some(&mut real.lane))
            .expect("the last commit");
        coordinator.disclose_settled_aggregates_for_final();
        coordinator.commit_batch(false).expect("the closing commit");
        let left = coordinator.registry().calls_untold();
        // What the calls were, before anybody read them.
        let made = scene.scene.drain.source_mut().calls_pushed;
        assert_eq!(taken.get(), made, "{phase}: calls left in the ring");
        let (rows, named) = calls_told(&scene);
        eprintln!("{phase} {merge_refused}: made {made} rows {rows} named {named}");
        if (rows + named, left) != (made, 0) {
            untold.push((phase, merge_refused, made, rows, named));
        }
    }
    assert!(untold.is_empty(), "made, rows, named: {untold:#?}");
}

/// A recording that ends in order has all its calls in rows, and says
/// nothing of calls it could not tell.
#[test]
fn a_recording_that_ends_in_order_misses_no_call() {
    use crate::discovery::caller_registry::CALLS_WITHOUT_ROW_SUBJECT;
    let mut scene = scene_for(CellState::J10);
    let taken = scene.scene.drain.calls_taken();
    let coordinator = &mut scene.scene.real.scene.coordinator;
    coordinator
        .registry_mut()
        .count_calls_of_ring(taken.clone());
    scene.finish_published();
    let coordinator = &mut scene.scene.real.scene.coordinator;
    coordinator.disclose_settled_aggregates_for_final();
    coordinator.commit_batch(false).expect("the closing commit");
    assert_eq!(coordinator.registry().calls_untold(), 0);
    let made = scene.scene.drain.source_mut().calls_pushed;
    assert_ne!(made, 0);
    assert_eq!((taken.get(), calls_told(&scene)), (made, (made, 0)));
    let registry = scene.scene.real.scene.coordinator.registry();
    let rows = registry.settled_gaps_for_test().iter();
    let missing: Vec<_> = rows
        .filter(|gap| gap.subject == CALLS_WITHOUT_ROW_SUBJECT)
        .collect();
    assert!(missing.is_empty(), "{missing:?}");
}
