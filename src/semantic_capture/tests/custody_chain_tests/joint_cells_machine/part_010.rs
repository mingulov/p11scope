/// One call is in flight when the key history starts, so the program's image
/// is refused for it. With a cgroup only a recorded call says the program is a
/// member, so its later calls must still bind it: the refusal costs the key
/// history and nothing else.
#[test]
fn a_call_in_flight_at_the_start_costs_only_the_key_history_of_its_program() {
    let mut scene = pregrant_scene();
    scene.scene.real.scene.coordinator.set_cgroup_scope_for_test();
    publish_empty_first_quantum(&mut scene);
    let pid = std::process::id();
    // A record's time is its number times 1,000 ns. The setup call is older
    // than this test process, so it binds nobody; the wait needs it. The
    // calls in question are made now, by this process.
    let now = crate::attach::monotonic_ns().expect("a test clock reads") / 1_000;
    push_ordinary_payload(&mut scene, pid, "C_GetFunctionList", 1);
    let in_flight = push_begin(&mut scene, pid, "C_Initialize", now + 1);
    assert_eq!(
        drive_collecting_quiescent(&mut scene),
        "Collecting",
        "it waits for the call's end"
    );
    // The bound of that wait has passed: the call is still running.
    scene.machine.set_pregrant_first_poll_for_test(Some(
        std::time::Instant::now() - std::time::Duration::from_secs(2),
    ));
    assert!(drive_until_closed(&mut scene, 64), "the quantum closes");
    scene.published();
    let coordinator = &scene.scene.real.scene.coordinator;
    assert_eq!(coordinator.semantic_bindings().len(), 0);
    assert_pregrant_loss_disclosed(&scene.scene.real.scene, 1);

    scene.scene.drain.source_mut().push_record(in_flight.to_vec());
    scene.scene.push(pid, 0, "C_Initialize", now + 2);
    scene.scene.push(pid, 0, "C_Initialize", now + 3);
    reach_any(&mut scene, &["BindingKeys"]);
    let coordinator = &scene.scene.real.scene.coordinator;
    assert_eq!(
        coordinator.semantic_bindings().len(),
        1,
        "the program is bound by its own call: {:?}",
        coordinator.registry().gaps()
    );
    scene.published();
    let coordinator = &scene.scene.real.scene.coordinator;
    let api_total: u64 =
        crate::semantic_capture::tests::custody_chain_tests::operation_edge_rows(
            &scene.scene.real.scene,
        )
        .iter()
        .filter_map(|row| row.0)
        .sum();
    assert!(
        api_total >= 2,
        "the later calls are recorded: {api_total}; {:?}",
        coordinator.registry().gaps()
    );
}
