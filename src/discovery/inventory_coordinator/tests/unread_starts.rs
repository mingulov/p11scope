/// The application (pid 7) made calls, so its image is held, and a pass read
/// it. What it starts in its place is staged by the test.
fn held_application() -> NativeScene {
    let (mut native, caller) = NativeScene::new();
    native.scene.coordinator.engine.inputs.scope = Scope::Pid(7);
    native.scene.coordinator.engine.open_unseen_book();
    native.scene.coordinator.leader_exit.exit_clocks_comparable = true;
    native.answer(7, 500, 41);
    let first = native.row(41, 1, 7, 100, 0);
    native.witness(vec![first]);
    let generation = native.scene.coordinator.adapter.record(caller).map(|record| {
        crate::inspect_system::MemberGeneration {
            start_time: record.start_time,
            exe: record.exe.clone(),
        }
    });
    let catalog = capture_catalog(&native.scene.pins, &[&native.scene.path], 7, generation);
    native.scene.coordinator.apply_catalog(
        catalog,
        &mut UnavailableImageGuard,
        &mut native.cookies,
        u64::MAX,
        native.stamps.tick(),
    );
    native.scene.coordinator.commit_batch(false).unwrap();
    assert!(native.scene.coordinator.binder.holds_image(native.domain, caller));
    native
}

/// Stages one record of pid 7 that is just made.
fn stage_now(native: &mut NativeScene, kind: u8) {
    let at = crate::attach::monotonic_ns().unwrap();
    let mut drain = exec_hook_drain(native.domain, at, at);
    drain.records[0].kind = kind;
    native.stage(NativeBatch::Lifecycle(drain));
}

/// The programs named at the stop, when nobody runs any more.
fn named_at_the_stop(native: &mut NativeScene) -> p11scope_unseen::Unseen {
    native.scene.source.kill(7);
    native.scene.coordinator.commit_batch(false).unwrap();
    native.scene.coordinator.note_unseen_at_stop(&[], 0);
    native.scene.coordinator.engine.unseen.report().clone()
}

/// No pass looks between the start of the tool and its end.
#[test]
fn a_tool_that_a_calling_application_starts_is_named() {
    let mut native = held_application();
    stage_now(&mut native, p11scope_ebpf_common::DISCOVERY_KIND_EXEC);
    stage_now(&mut native, p11scope_ebpf_common::DISCOVERY_KIND_LEADER_EXIT);
    let named = named_at_the_stop(&mut native);
    assert_eq!(named, p11scope_unseen::Unseen::new(&[7], &[], 0));
}

#[test]
fn a_calling_application_that_only_ends_is_not_named() {
    let mut native = held_application();
    stage_now(&mut native, p11scope_ebpf_common::DISCOVERY_KIND_LEADER_EXIT);
    let named = named_at_the_stop(&mut native);
    assert_eq!(named, p11scope_unseen::Unseen::default());
}

/// The row "successor admission refused" stands for the tool: it is not named
/// a second time. The next one that ends is.
#[test]
fn a_tool_with_a_row_of_its_own_is_not_named_twice() {
    let (mut native, _) = NativeScene::new();
    native.scene.coordinator.engine.inputs.scope = Scope::Pid(7);
    native.scene.coordinator.engine.open_unseen_book();
    native.answer(7, 500, 41);
    native.scene.coordinator.leader_exit.exit_clocks_comparable = true;
    stage_now(&mut native, p11scope_ebpf_common::DISCOVERY_KIND_EXEC);
    native.scene.coordinator.commit_batch(false).unwrap();
    assert_eq!(
        native.gap_subjects(),
        ["successor admission refused with a stale staging clock"]
    );
    let mut starts_another = native.scene.coordinator.engine.unseen.clone();
    stage_now(&mut native, p11scope_ebpf_common::DISCOVERY_KIND_LEADER_EXIT);
    let named = named_at_the_stop(&mut native);
    assert_eq!(named, p11scope_unseen::Unseen::default());
    let at = crate::attach::monotonic_ns().unwrap();
    starts_another.started(7, at, true);
    starts_another.ended(7, at + 1, true, BTreeSet::new);
    assert_eq!(starts_another.report().total(), 1);
}

/// The row "held exec handoff released" names the tool that ended. What the
/// process started after that one has no row.
#[test]
fn a_tool_with_a_released_handoff_is_not_named_twice() {
    for (started, named_too) in [(1_150, false), (1_250, true)] {
        let (mut held, _) = held_handoff();
        let coordinator = &mut held.scene.coordinator;
        coordinator.engine.inputs.scope = Scope::Pid(7);
        coordinator.engine.open_unseen_book();
        coordinator.leader_exit.exit_clocks_comparable = true;
        coordinator.engine.unseen.started(7, started, true);
        assert!(coordinator.engine.unseen.waits(7));
        held.scene.source.kill(7);
        held.scene.coordinator.release_dead_handoffs();
        assert_eq!(held.scene.coordinator.engine.unseen.waits(7), named_too);
    }
}
