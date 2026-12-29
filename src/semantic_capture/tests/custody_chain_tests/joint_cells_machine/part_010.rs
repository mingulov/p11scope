/// One call is in flight when the key history starts, so the program's image
/// is refused for it. With a cgroup only a recorded call says the program is a
/// member, so its later calls must still bind it: the refusal costs the key
/// history and nothing else.
#[test]
fn a_call_in_flight_at_the_start_costs_only_the_key_history_of_its_program() {
    let mut scene =
        MachineScene::with_initial_files_and_functions(1, &[0], &["C_SignInit"], false);
    scene.scene.real.scene.coordinator.set_cgroup_scope_for_test();
    publish_empty_first_quantum(&mut scene);
    let pid = std::process::id();
    let in_flight = push_begin(&mut scene, pid, "C_SignInit", 1);
    assert!(drive_until_closed(&mut scene, 64), "the quantum closes");
    scene.published();
    let coordinator = &scene.scene.real.scene.coordinator;
    assert_eq!(coordinator.semantic_bindings().len(), 0);
    assert_pregrant_loss_disclosed(&scene.scene.real.scene, 1);

    scene.scene.drain.source_mut().push_record(in_flight.to_vec());
    scene.scene.push(pid, 0, "C_SignInit", 2);
    scene.scene.push(pid, 0, "C_SignInit", 3);
    for _ in 0..64 {
        scene.service(1).expect("the later calls are serviced");
    }
    scene.published();

    let coordinator = &scene.scene.real.scene.coordinator;
    assert_eq!(
        coordinator.semantic_bindings().len(),
        1,
        "the program is bound by its own call: {:?}",
        coordinator.registry().gaps()
    );
    let api_total: u64 =
        crate::semantic_capture::tests::custody_chain_tests::operation_edge_rows(
            &scene.scene.real.scene,
        )
        .iter()
        .filter_map(|row| row.0)
        .sum();
    assert!(
        api_total >= 2,
        "sessions and mechanisms of the later calls are recorded: {api_total}; {:?}",
        coordinator.registry().gaps()
    );
}
