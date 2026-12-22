/// JK-19b stage 1 (U1): the lift grace is pass-counted, so finalize
/// batches alone never expire it. The same late production bind as the
/// stays-S1 twin above, but with 32 publications and zero pass
/// advances between the shed and the bind: the exact bind still lifts
/// the shed-taint and the image gains a Joint feed. The bind named
/// joint_image_refused while the image was still refused, so the gap
/// row stays as residue while the feed tracks from the lift on.
#[test]
fn joint_machine_late_bind_within_pass_grace_lifts_shed_taint() {
    let mut fixture = MachineScene::new(1);
    fixture.prime(1);
    std::thread::sleep(std::time::Duration::from_millis(100));
    let foreign = push_unbound_foreign_call(&mut fixture, 2, true);
    fixture.scene.push(std::process::id(), 0, "C_SignInit", 3);
    fixture.published_labeled("other-caller-refused", None);
    // Thirty-two finalizes with no pass advance: a batch-counted grace
    // would expire here, the pass-counted one stays young.
    for i in 0..32u64 {
        fixture
            .scene
            .push(std::process::id(), 0, "C_SignInit", 100 + i);
        fixture.published_labeled(&format!("grace-{i}"), None);
    }
    let caller = super::super::sem1_feed::admit_mapped(&mut fixture.scene.real, foreign.id());
    super::super::sem1_feed::production_bind(
        &mut fixture.scene.real,
        caller,
        foreign.id(),
        FOREIGN,
    );
    fixture.scene.push(foreign.id(), 0, "C_SignInit", 4);
    fixture.scene.push(foreign.id(), 0, "C_SignInit", 5);
    fixture.published_labeled("late-binding", None);
    let registry = fixture.scene.real.scene.coordinator.registry();
    assert_eq!(
        registry.joint_feeds(),
        2,
        "the late-bound image gains a Joint feed"
    );
    assert!(
        registry.gaps().iter().any(|gap| gap.caller == Some(caller)
            && gap.subject == crate::inventory_present::JOINT_BIRTH_UNAVAILABLE_SUBJECT
            && gap.reason == "joint_image_refused"),
        "the lifted image keeps its refused gap row: {:?}",
        registry.gaps()
    );
    assert!(
        !fixture
            .scene
            .real
            .scene
            .coordinator
            .joint_capture()
            .adapter()
            .image_tainted_for_test((FOREIGN.task_cookie, FOREIGN.exec_id)),
        "the exact bind within the pass grace lifts the shed-taint"
    );
}

/// JK-19b stage 1 (U2, lift edge): a production bind two passes after
/// the shed-taint still lifts it — the pass grace is three, so
/// `passes - first_pass == 2` stays young. The image gains a Joint
/// feed, and the bind-while-refused gap row stays as residue.
#[test]
fn joint_machine_bind_two_passes_after_shed_lifts_taint() {
    let mut fixture = MachineScene::new(1);
    fixture.prime(1);
    std::thread::sleep(std::time::Duration::from_millis(100));
    let foreign = push_unbound_foreign_call(&mut fixture, 2, true);
    fixture.scene.push(std::process::id(), 0, "C_SignInit", 3);
    fixture.published_labeled("other-caller-refused", None);
    advance_passes(&mut fixture, 2);
    let caller = super::super::sem1_feed::admit_mapped(&mut fixture.scene.real, foreign.id());
    super::super::sem1_feed::production_bind(
        &mut fixture.scene.real,
        caller,
        foreign.id(),
        FOREIGN,
    );
    fixture.scene.push(foreign.id(), 0, "C_SignInit", 4);
    fixture.scene.push(foreign.id(), 0, "C_SignInit", 5);
    fixture.published_labeled("late-binding", None);
    let registry = fixture.scene.real.scene.coordinator.registry();
    assert_eq!(
        registry.joint_feeds(),
        2,
        "the image bound two passes after its shed gains a Joint feed"
    );
    assert!(
        registry.gaps().iter().any(|gap| gap.caller == Some(caller)
            && gap.subject == crate::inventory_present::JOINT_BIRTH_UNAVAILABLE_SUBJECT
            && gap.reason == "joint_image_refused"),
        "the lifted image keeps its refused gap row: {:?}",
        registry.gaps()
    );
    assert!(
        !fixture
            .scene
            .real
            .scene
            .coordinator
            .joint_capture()
            .adapter()
            .image_tainted_for_test((FOREIGN.task_cookie, FOREIGN.exec_id)),
        "a bind two passes after the shed lifts the shed-taint"
    );
}

/// JK-19b stage 1 (F1 quiet-pass pin): the lift is judged at the
/// binding event, not at the next finalize. A production bind two
/// passes after the shed-taint lifts even when one more (quiet) pass
/// advances before the first post-bind batch: measuring at the later
/// finalize would compute a difference of three and wrongly expire a
/// timely bind. Kills a finalize-time grace clock.
#[test]
fn joint_machine_timely_bind_then_quiet_pass_still_lifts_taint() {
    let mut fixture = MachineScene::new(1);
    fixture.prime(1);
    std::thread::sleep(std::time::Duration::from_millis(100));
    let foreign = push_unbound_foreign_call(&mut fixture, 2, true);
    fixture.scene.push(std::process::id(), 0, "C_SignInit", 3);
    fixture.published_labeled("other-caller-refused", None);
    advance_passes(&mut fixture, 2);
    let caller = super::super::sem1_feed::admit_mapped(&mut fixture.scene.real, foreign.id());
    super::super::sem1_feed::production_bind(
        &mut fixture.scene.real,
        caller,
        foreign.id(),
        FOREIGN,
    );
    // One quiet pass between the timely bind and the first post-bind
    // batch: the lift must already have happened at the bind.
    advance_passes(&mut fixture, 1);
    fixture.scene.push(foreign.id(), 0, "C_SignInit", 4);
    fixture.scene.push(foreign.id(), 0, "C_SignInit", 5);
    fixture.published_labeled("late-binding", None);
    let registry = fixture.scene.real.scene.coordinator.registry();
    assert_eq!(
        registry.joint_feeds(),
        2,
        "a bind two passes after its shed stays timely even when the next batch is quiet for one more pass"
    );
    assert!(
        !fixture
            .scene
            .real
            .scene
            .coordinator
            .joint_capture()
            .adapter()
            .image_tainted_for_test((FOREIGN.task_cookie, FOREIGN.exec_id)),
        "the timely bind lifts before the quiet pass"
    );
}

/// JK-19b stage 1 (U2, expiry edge): a production bind three passes
/// after the shed-taint never lifts it — `passes - first_pass == 3`
/// is expired. The image stays S1, named, and the existing bound feed
/// is untouched.
#[test]
fn joint_machine_bind_three_passes_after_shed_stays_s1_named() {
    let mut fixture = MachineScene::new(1);
    fixture.prime(1);
    std::thread::sleep(std::time::Duration::from_millis(100));
    let foreign = push_unbound_foreign_call(&mut fixture, 2, true);
    fixture.scene.push(std::process::id(), 0, "C_SignInit", 3);
    fixture.published_labeled("other-caller-refused", None);
    advance_passes(&mut fixture, 3);
    let caller = super::super::sem1_feed::admit_mapped(&mut fixture.scene.real, foreign.id());
    super::super::sem1_feed::production_bind(
        &mut fixture.scene.real,
        caller,
        foreign.id(),
        FOREIGN,
    );
    fixture.scene.push(foreign.id(), 0, "C_SignInit", 4);
    fixture.scene.push(foreign.id(), 0, "C_SignInit", 5);
    fixture.published_labeled("late-binding", None);
    let registry = fixture.scene.real.scene.coordinator.registry();
    assert_eq!(
        registry.joint_feeds(),
        1,
        "the image bound three passes after its shed never gains a Joint feed"
    );
    assert!(
        registry.gaps().iter().any(|gap| gap.caller == Some(caller)
            && gap.subject == crate::inventory_present::JOINT_BIRTH_UNAVAILABLE_SUBJECT
            && gap.reason == "joint_image_refused"),
        "the late binding names why it stays S1: {:?}",
        registry.gaps()
    );
    assert!(
        fixture
            .scene
            .real
            .scene
            .coordinator
            .joint_capture()
            .adapter()
            .image_tainted_for_test((FOREIGN.task_cookie, FOREIGN.exec_id)),
        "a bind three passes after the shed never lifts"
    );
}
