
fn later_cached_calls_refresh_current_owner_proof(selection: Selection) {
    let mut scene = AdmissionScene::new(selection);
    scene.prepare_without_cookie();
    scene.observe_entry();
    for _ in 0..3 {
        scene.pass();
    }
    scene.assert_admitted();
    let original = scene.coordinator.registry().instances().next().unwrap().id;
    let validations = scene.h0.0.borrow().validations;
    let pid = scene.child.id();
    scene
        .h0
        .0
        .borrow_mut()
        .io
        .held
        .enqueue(pid, 0, "C_SignInit", 0x000d, 0);
    scene
        .h0
        .0
        .borrow_mut()
        .io
        .held
        .enqueue(pid, 0, "C_Sign", 0, 0);
    scene.pass();

    scene.assert_admitted();
    assert_eq!(
        scene
            .coordinator
            .registry()
            .instances()
            .map(|record| record.id)
            .collect::<Vec<_>>(),
        vec![original],
        "later calls must retain the same admitted instance"
    );
    let rows: Vec<_> = scene
        .coordinator
        .registry()
        .instance_semantic_edges()
        .map(|row| {
            (
                row.api_returns,
                row.historical_only_returns,
                row.lossy,
                row.semantics.as_ref().map_or(0, |s| s.completed()),
            )
        })
        .collect();
    assert_eq!(
        rows,
        vec![(Some(2), 0, false, 1)],
        "an unchanged live owner needs a fresh same-publication receipt"
    );
    assert!(
        scene.h0.0.borrow().validations > validations,
        "the finalizer must validate the new H0 receipt"
    );
    assert!(
        scene
            .coordinator
            .registry()
            .edges_of(scene.caller())
            .all(|edge| edge.entry_count == 0),
        "semantic calls must not invent Inventory physical counts"
    );
}

#[test]
fn owner_admission_pid_later_cached_calls_refresh_current_owner_proof() {
    later_cached_calls_refresh_current_owner_proof(Selection::Pid);
}

#[test]
fn owner_admission_cgroup_later_cached_calls_refresh_current_owner_proof() {
    later_cached_calls_refresh_current_owner_proof(Selection::Cgroup);
}

#[test]
fn owner_admission_cached_returns_without_current_proof_keep_historical_standing() {
    let mut scene = AdmissionScene::new(Selection::Pid);
    scene.prepare_without_cookie();
    scene.observe_entry();
    for _ in 0..3 {
        scene.pass();
    }
    scene.assert_admitted();
    // The real H0 scan now has no current Detailed image to prove. A cached
    // Joined route still counts the calls, but cannot mint current coverage.
    scene.h0.0.borrow_mut().io.current = None;
    let pid = scene.child.id();
    scene
        .h0
        .0
        .borrow_mut()
        .io
        .held
        .enqueue(pid, 0, "C_SignInit", 0x000d, 0);
    scene
        .h0
        .0
        .borrow_mut()
        .io
        .held
        .enqueue(pid, 0, "C_Sign", 0, 0);
    scene.pass();
    let row = scene
        .coordinator
        .registry()
        .instance_semantic_edges()
        .next()
        .unwrap();
    assert_eq!(row.api_returns, Some(2));
    assert!(row.lossy);
    assert_eq!(
        row.semantics
            .as_ref()
            .map_or(0, |reducer| reducer.completed()),
        0,
        "cached Joined calls without same-publication owner coverage stay historical"
    );
}
#[test]
fn owner_admission_cgroup_uses_current_member_permit() {
    admission_positive(Selection::Cgroup);
}

#[test]
fn owner_admission_failed_cgroup_admission_retry_retains_h0_arc() {
    let mut scene = AdmissionScene::new(Selection::Cgroup);
    scene.prepare_without_cookie();
    scene.observe_entry();
    let membership = scene.dir.path().join("cgroup.procs");
    scene.h0.0.borrow_mut().after_refresh =
        Some(Box::new(move |_| std::fs::write(membership, "").unwrap()));
    scene.pass();
    let first = scene
        .h0
        .0
        .borrow()
        .last_effective
        .clone()
        .expect("the in-scope preparation must run H0 before the final membership sample");
    assert_eq!(
        scene.coordinator.semantic_bindings().len(),
        0,
        "leaving after owner preparation refuses admission"
    );
    assert_eq!(scene.coordinator.registry().instances().count(), 0);
    std::fs::write(
        scene.dir.path().join("cgroup.procs"),
        format!("{}\n", scene.child.id()),
    )
    .unwrap();
    for _ in 0..3 {
        scene.pass();
    }
    scene.assert_admitted();
    assert!(Arc::ptr_eq(
        &first,
        &scene
            .coordinator
            .semantic_bindings()
            .get(scene.caller())
            .unwrap()
            .pin()
    ));
}

#[test]
fn owner_admission_cgroup_cancellation_after_refresh_refuses_publication() {
    let mut scene = AdmissionScene::new(Selection::Cgroup);
    scene.prepare_without_cookie();
    scene.observe_entry();
    let control = scene.control.clone();
    scene.h0.0.borrow_mut().after_refresh = Some(Box::new(move |_| control.cancel()));
    scene.pass();
    assert_eq!(
        scene.h0.0.borrow().accepted,
        1,
        "calibrated owner scan precedes cancellation"
    );
    assert_eq!(scene.coordinator.semantic_bindings().len(), 0);
    assert_eq!(scene.coordinator.registry().instances().count(), 0);
}

#[derive(Clone, Copy, Debug)]
enum OwnerRefusal {
    Domain,
    Arc,
    Attachment,
    Image,
    Epoch,
    Expired,
}

fn install_owner_refusal(scene: &mut AdmissionScene, refusal: OwnerRefusal) -> HeldProviders {
    // Retain a genuinely different physical file even for the attachment
    // refusal; equal local coordinates never become an ownership substitute.
    let other = HeldProviders::new(1);
    let other_target = other
        .subset
        .pins()
        .retain_inventory_target(*other.subset.required().keys().next().unwrap())
        .unwrap();
    scene.h0.0.borrow_mut().after_refresh = Some(Box::new(move |owned| match refusal {
        OwnerRefusal::Domain => owned.io.held.script.domain = NativeDomainId::mint(),
        OwnerRefusal::Arc => {
            let binding = owned.capture.bindings.get_mut(&7).unwrap();
            binding.pin = Arc::new(binding.pin.try_clone().unwrap());
        }
        OwnerRefusal::Attachment => owned.io.held.watched[0] = other_target,
        OwnerRefusal::Image => {
            owned.io.current = Some(ImageIdentity {
                task_cookie: 7,
                exec_id: 2,
            })
        }
        OwnerRefusal::Epoch => owned.io.held.script.local += 1,
        OwnerRefusal::Expired => owned.io.held.script.now += Duration::from_secs(3),
    }));
    other
}

fn refuse_changed_owner_proof(refusal: OwnerRefusal) {
    let mut scene = AdmissionScene::new(Selection::Pid);
    scene.prepare_without_cookie();
    scene.observe_entry();
    let _other = install_owner_refusal(&mut scene, refusal);
    scene.pass();
    assert_eq!(
        scene.h0.0.borrow().accepted,
        1,
        "{refusal:?}: positive owner scan calibrated before refusal"
    );
    assert_eq!(
        scene.coordinator.semantic_bindings().len(),
        0,
        "{refusal:?}"
    );
    assert_eq!(
        scene.coordinator.registry().instances().count(),
        0,
        "{refusal:?}"
    );
    assert_eq!(
        scene
            .coordinator
            .registry()
            .instance_semantic_edges()
            .count(),
        0,
        "{refusal:?}"
    );
}

#[test]
fn owner_admission_h0_refusal_controls_are_calibrated() {
    for (refusal, expected) in [
        (OwnerRefusal::Domain, CurrentReceiptRefusal::Domain),
        (OwnerRefusal::Arc, CurrentReceiptRefusal::Custody),
        (OwnerRefusal::Attachment, CurrentReceiptRefusal::Attachment),
        (OwnerRefusal::Image, CurrentReceiptRefusal::Epoch),
        (OwnerRefusal::Epoch, CurrentReceiptRefusal::Epoch),
        (OwnerRefusal::Expired, CurrentReceiptRefusal::Deadline),
    ] {
        let mut scene = AdmissionScene::new(Selection::Pid);
        scene.prepare_without_cookie();
        scene.observe_entry();
        let _other = install_owner_refusal(&mut scene, refusal);
        assert_eq!(scene.refresh_direct().0, vec![image(7)]);
        let mut owned = scene.h0.0.borrow_mut();
        let receipt = owned.stash.take().pop().unwrap();
        let AdmissionH0 { capture, io, .. } = &mut *owned;
        assert_eq!(
            capture.validate_current_with(io, &receipt, &mut TickReport::default()),
            Err(expected),
            "{refusal:?}"
        );
    }
}

#[test]
fn owner_admission_refuses_foreign_domain() {
    refuse_changed_owner_proof(OwnerRefusal::Domain);
}
#[test]
fn owner_admission_refuses_reduplicated_arc() {
    refuse_changed_owner_proof(OwnerRefusal::Arc);
}
#[test]
fn owner_admission_refuses_replaced_attachment() {
    refuse_changed_owner_proof(OwnerRefusal::Attachment);
}
#[test]
fn owner_admission_refuses_changed_full_image() {
    refuse_changed_owner_proof(OwnerRefusal::Image);
}
#[test]
fn owner_admission_refuses_stale_epochs() {
    refuse_changed_owner_proof(OwnerRefusal::Epoch);
}
#[test]
fn owner_admission_refuses_expired_receipt() {
    refuse_changed_owner_proof(OwnerRefusal::Expired);
}

#[test]
fn owner_admission_first_publication_preserves_validation_gap() {
    let mut scene = AdmissionScene::new(Selection::Pid);
    scene.prepare_without_cookie();
    scene.observe_entry();
    scene.h0.0.borrow_mut().fault_on_validation = true;
    scene.pass();
    assert_eq!(scene.h0.0.borrow().accepted, 1);
    assert_eq!(
        scene.h0.0.borrow().validation_negatives,
        1,
        "the first accepted receipt encounters a real H0 fault-era invalidation"
    );
    assert_eq!(scene.coordinator.registry().instances().count(), 0);
    assert!(
        scene
            .coordinator
            .registry()
            .gaps()
            .iter()
            .any(|gap| gap.subject == "semantic receipt refused"),
        "a refused first publication must retain its finite negative disclosure"
    );
}

#[test]
fn owner_admission_cgroup_final_sample_cuts_old_operation_before_queued_return() {
    let mut scene = AdmissionScene::new(Selection::Cgroup);
    scene.prepare_without_cookie();
    scene.observe_entry();
    let pid = scene.child.id();
    scene.h0.0.borrow_mut().after_refresh = Some(Box::new(move |owned| {
        owned.io.held.enqueue(pid, 0, "C_SignInit", 0x000d, 0);
    }));
    for _ in 0..3 {
        scene.pass();
    }
    scene.assert_admitted();
    let row = scene
        .coordinator
        .registry()
        .instance_semantic_edges()
        .next()
        .unwrap();
    assert!(row.semantics.as_ref().unwrap().has_live_operations());
    assert_eq!(scene.h0.0.borrow().capture.continuity_cuts(), 0);

    // The eligible return is already resolved and staged before the real
    // collection's final membership sample rejects this formerly bound caller.
    assert_eq!(scene.refresh_direct().0, vec![image(7)]);
    scene
        .h0
        .0
        .borrow_mut()
        .io
        .held
        .enqueue(pid, 0, "C_Sign", 0, 0);
    let batch = scene
        .lane
        .as_mut()
        .unwrap()
        .tick(
            scene
                .coordinator
                .semantic_bindings_mut()
                .bindings_for_tick(),
        )
        .unwrap();
    scene.coordinator.stage_semantic_batch(batch);
    let collected = scene.collect();
    std::fs::write(scene.dir.path().join("cgroup.procs"), "").unwrap();
    scene.apply(collected);
    assert_eq!(
        scene.h0.0.borrow().capture.continuity_cuts(),
        1,
        "one failed scope publication must consume the physical-gap cut once"
    );
    let row = scene
        .coordinator
        .registry()
        .instance_semantic_edges()
        .next()
        .unwrap();
    assert!(row.lossy);
    let reducer = row.semantics.as_ref().unwrap();
    assert!(
        !reducer.has_live_operations(),
        "an owner-valid receipt cannot preserve an out-of-scope operation"
    );
    assert_eq!(
        reducer.completed(),
        0,
        "the queued pre-cut return cannot complete after scope refusal"
    );
    assert_eq!(reducer.unknown(), 1);

    // Owner-valid evidence outside the selected scope must remain unable to
    // register current coverage on a later tick, even without a collection.
    assert_eq!(scene.refresh_direct().0, vec![image(7)]);
    let batch = scene
        .lane
        .as_mut()
        .unwrap()
        .tick(
            scene
                .coordinator
                .semantic_bindings_mut()
                .bindings_for_tick(),
        )
        .unwrap();
    assert!(scene.h0.0.borrow().io.tick_pins.is_empty());
    scene.coordinator.stage_semantic_batch(batch);
    scene
        .coordinator
        .commit_batch_with_semantics(false, scene.lane.as_mut())
        .unwrap();
    assert!(
        !scene
            .coordinator
            .semantic_bindings()
            .get(scene.caller())
            .unwrap()
            .scope_current()
    );
    assert!(
        scene
            .coordinator
            .registry()
            .instances()
            .all(|instance| instance.state
                != crate::discovery::caller_registry::instance_input::InstanceLifecycle::Observed)
    );
    scene.pass();
    assert_eq!(
        scene.h0.0.borrow().capture.continuity_cuts(),
        1,
        "continued absence cannot mint another cut for the suspended episode"
    );

    let original = scene
        .coordinator
        .semantic_bindings()
        .get(scene.caller())
        .unwrap()
        .pin();
    std::fs::write(scene.dir.path().join("cgroup.procs"), format!("{pid}\n")).unwrap();
    scene.h0.0.borrow_mut().after_refresh = Some(Box::new(move |owned| {
        owned.io.held.enqueue(pid, 0, "C_SignInit", 0x000d, 0);
        owned.io.held.enqueue(pid, 0, "C_Sign", 0, 0);
    }));
    for _ in 0..3 {
        scene.pass();
    }
    let restored = scene
        .coordinator
        .semantic_bindings()
        .get(scene.caller())
        .unwrap();
    assert!(restored.scope_current());
    assert!(Arc::ptr_eq(&original, &restored.pin()));
    assert_eq!(scene.h0.0.borrow().capture.continuity_cuts(), 1);
    assert_eq!(
        scene
            .coordinator
            .registry()
            .instance_semantic_edges()
            .filter_map(|row| row.semantics.as_ref())
            .map(|reducer| reducer.completed())
            .sum::<u64>(),
        1,
        "only a fresh same-incarnation permit and owner receipt recover useful operations"
    );
}

#[test]
fn owner_admission_failed_scope_then_same_executable_new_image_refuses_old_caller() {
    let mut scene = AdmissionScene::new(Selection::Cgroup);
    scene.prepare_without_cookie();
    scene.observe_entry();
    let old = scene.caller();
    let membership = scene.dir.path().join("cgroup.procs");
    let path = membership.clone();
    scene.h0.0.borrow_mut().after_refresh = Some(Box::new(move |_| {
        std::fs::write(path, "").unwrap();
    }));
    scene.pass();
    assert_eq!(scene.h0.0.borrow().accepted, 1);
    assert_eq!(scene.coordinator.semantic_bindings().len(), 0);
    std::fs::write(&membership, format!("{}\n", scene.child.id())).unwrap();
    // Same real executable and birth; only actual Detailed full-image I/O
    // reports the exec change. It must not overwrite the old incarnation.
    scene.h0.0.borrow_mut().io.current = Some(ImageIdentity {
        task_cookie: 7,
        exec_id: 2,
    });
    for _ in 0..3 {
        scene.pass();
    }
    assert_eq!(scene.caller(), old);
    assert_eq!(
        scene.coordinator.semantic_bindings().len(),
        0,
        "a later Detailed exec cannot attach to the old scan-pinned CallerId"
    );
    assert_eq!(scene.coordinator.registry().instances().count(), 0);
}

#[test]
fn owner_admission_rejected_validation_remembers_first_accepted_image() {
    let mut scene = AdmissionScene::new(Selection::Pid);
    scene.prepare_without_cookie();
    scene.observe_entry();
    let old = scene.caller();
    let _other = install_owner_refusal(&mut scene, OwnerRefusal::Image);
    scene.pass();
    assert_eq!(scene.h0.0.borrow().accepted, 1);
    assert_eq!(scene.coordinator.semantic_bindings().len(), 0);
    assert_eq!(scene.coordinator.registry().instances().count(), 0);
    // H0 accepted exec 1 before owner validation observed exec 2. A later
    // successful refresh must not silently join exec 2 to the old CallerId.
    for _ in 0..3 {
        scene.pass();
    }
    assert_eq!(scene.caller(), old);
    assert_eq!(
        scene.coordinator.semantic_bindings().len(),
        0,
        "post-scan refusal must retain accepted full-image history"
    );
    assert_eq!(scene.coordinator.registry().instances().count(), 0);
}

#[test]
fn owner_admission_rejected_first_scope_cuts_unread_pre_refusal_calls() {
    let mut scene = AdmissionScene::new(Selection::Cgroup);
    scene.prepare_without_cookie();
    scene.observe_entry();
    let pid = scene.child.id();
    let unread = Rc::new(RefCell::new(None));
    let delayed = unread.clone();
    let membership = scene.dir.path().join("cgroup.procs");
    scene.h0.0.borrow_mut().after_refresh = Some(Box::new(move |owned| {
        // Actual return records from the accepted image remain unread by H0,
        // as a ring reader may deliver old records in a later quantum.
        owned.io.held.enqueue(pid, 0, "C_SignInit", 0x000d, 0);
        owned.io.held.enqueue(pid, 0, "C_Sign", 0, 0);
        *delayed.borrow_mut() = Some(std::mem::take(&mut owned.io.held.script.records));
        std::fs::write(membership, "").unwrap();
    }));
    scene.pass();
    assert_eq!(scene.h0.0.borrow().accepted, 1);
    assert_eq!(scene.coordinator.semantic_bindings().len(), 0);
    assert_eq!(scene.coordinator.registry().instances().count(), 0);
    assert_eq!(unread.borrow().as_ref().unwrap().len(), 2);

    std::fs::write(scene.dir.path().join("cgroup.procs"), format!("{pid}\n")).unwrap();
    scene.h0.0.borrow_mut().after_refresh = Some(Box::new(move |owned| {
        // New owner coverage must not make the old fault-era pair current.
        owned.io.held.script.records = unread.borrow_mut().take().unwrap();
    }));
    for _ in 0..3 {
        scene.pass();
    }
    scene.assert_admitted();
    assert_eq!(
        scene
            .coordinator
            .registry()
            .instance_semantic_edges()
            .filter_map(|row| row.semantics.as_ref())
            .map(|reducer| reducer.completed())
            .sum::<u64>(),
        0,
        "a rejected first scope admission must fence unread old operations"
    );
    assert_eq!(scene.h0.0.borrow().capture.continuity_cuts(), 1);

    let original = scene
        .coordinator
        .semantic_bindings()
        .get(scene.caller())
        .unwrap()
        .pin();
    assert_eq!(scene.refresh_direct().0, vec![image(7)]);
    {
        let mut owned = scene.h0.0.borrow_mut();
        assert_eq!(owned.io.held.script.last_health.fault, 1);
        owned.io.held.enqueue(pid, 0, "C_SignInit", 0x000d, 0);
        owned.io.held.enqueue(pid, 0, "C_Sign", 0, 0);
    }
    scene.pass();
    assert!(Arc::ptr_eq(
        &original,
        &scene
            .coordinator
            .semantic_bindings()
            .get(scene.caller())
            .unwrap()
            .pin()
    ));
    assert_eq!(scene.h0.0.borrow().capture.continuity_cuts(), 1);
    assert_eq!(
        scene
            .coordinator
            .registry()
            .instance_semantic_edges()
            .filter_map(|row| row.semantics.as_ref())
            .map(|reducer| reducer.completed())
            .sum::<u64>(),
        1,
        "a real fresh receipt and fault-1 pair recover useful same-custody work"
    );
}

#[test]
fn owner_admission_fresh_scope_after_expiry_separates_loss_episodes() {
    let mut scene = AdmissionScene::new(Selection::Cgroup);
    scene.prepare_without_cookie();
    scene.observe_entry();
    let pid = scene.child.id();
    let membership = scene.dir.path().join("cgroup.procs");
    let leave = membership.clone();
    scene.h0.0.borrow_mut().after_refresh =
        Some(Box::new(move |_| std::fs::write(leave, "").unwrap()));
    scene.pass();
    assert_eq!(scene.h0.0.borrow().accepted, 1);
    assert_eq!(scene.h0.0.borrow().capture.continuity_cuts(), 1);
    assert_eq!(scene.coordinator.semantic_bindings().len(), 0);
    let original = scene.h0.0.borrow().last_effective.clone().unwrap();
    for _ in 0..2 {
        scene.pass();
    }
    assert_eq!(scene.h0.0.borrow().capture.continuity_cuts(), 1);
    assert_eq!(scene.h0.0.borrow().accepted, 1);

    std::fs::write(&membership, format!("{pid}\n")).unwrap();
    scene.h0.0.borrow_mut().after_refresh = Some(Box::new(|owned| {
        // Time advances only forward. Expiry refuses this receipt without
        // ending H0; a later actual refresh has its own newly minted deadline.
        owned.io.held.script.now += Duration::from_secs(3);
    }));
    for _ in 0..3 {
        scene.pass();
        if scene.h0.0.borrow().accepted > 1 {
            break;
        }
    }
    assert_eq!(scene.h0.0.borrow().accepted, 2);
    assert_eq!(
        scene.h0.0.borrow().last_validation_refusal,
        Some(CurrentReceiptRefusal::Deadline)
    );
    assert_eq!(scene.coordinator.semantic_bindings().len(), 0);
    assert_eq!(scene.coordinator.registry().instances().count(), 0);
    assert!(
        scene.coordinator.registry().gaps().iter().any(|gap| {
            gap.subject == "semantic admission refused"
                && gap.reason == "provider_instance_unproven:admission_validation"
        }),
        "owner refusal is reached only after the exact scope/custody guard passed"
    );
    assert_eq!(scene.h0.0.borrow().capture.continuity_cuts(), 1);
    assert!(Arc::ptr_eq(
        &original,
        scene.h0.0.borrow().last_effective.as_ref().unwrap()
    ));

    let unread = Rc::new(RefCell::new(None));
    let delayed = unread.clone();
    let leave = membership.clone();
    scene.h0.0.borrow_mut().after_refresh = Some(Box::new(move |owned| {
        assert_eq!(owned.io.held.script.last_health.fault, 1);
        owned.io.held.enqueue(pid, 0, "C_SignInit", 0x000d, 0);
        owned.io.held.enqueue(pid, 0, "C_Sign", 0, 0);
        *delayed.borrow_mut() = Some(std::mem::take(&mut owned.io.held.script.records));
        std::fs::write(leave, "").unwrap();
    }));
    scene.pass();
    assert_eq!(scene.h0.0.borrow().accepted, 3);
    assert_eq!(scene.coordinator.semantic_bindings().len(), 0);
    assert_eq!(unread.borrow().as_ref().unwrap().len(), 2);
    let after_second_loss = scene.h0.0.borrow().capture.continuity_cuts();
    for _ in 0..2 {
        scene.pass();
    }
    assert_eq!(
        scene.h0.0.borrow().capture.continuity_cuts(),
        after_second_loss,
        "repeated absence must not invent another loss episode"
    );

    std::fs::write(&membership, format!("{pid}\n")).unwrap();
    scene.h0.0.borrow_mut().after_refresh = Some(Box::new(move |owned| {
        owned.io.held.script.records = unread.borrow_mut().take().unwrap();
    }));
    for _ in 0..3 {
        scene.pass();
    }
    scene.assert_admitted();
    assert_eq!(
        scene
            .coordinator
            .registry()
            .instance_semantic_edges()
            .filter_map(|row| row.semantics.as_ref())
            .map(|reducer| reducer.completed())
            .sum::<u64>(),
        0,
        "the second genuine scope loss must fence unchanged unread fault-1 calls"
    );
    assert_eq!(scene.h0.0.borrow().capture.continuity_cuts(), 2);

    assert_eq!(scene.refresh_direct().0, vec![image(7)]);
    {
        let mut owned = scene.h0.0.borrow_mut();
        assert_eq!(owned.io.held.script.last_health.fault, 2);
        owned.io.held.enqueue(pid, 0, "C_SignInit", 0x000d, 0);
        owned.io.held.enqueue(pid, 0, "C_Sign", 0, 0);
    }
    scene.pass();
    assert_eq!(
        scene
            .coordinator
            .registry()
            .instance_semantic_edges()
            .filter_map(|row| row.semantics.as_ref())
            .map(|reducer| reducer.completed())
            .sum::<u64>(),
        1,
        "a fresh real fault-2 receipt recovers useful work"
    );
    assert!(Arc::ptr_eq(
        &original,
        &scene
            .coordinator
            .semantic_bindings()
            .get(scene.caller())
            .unwrap()
            .pin()
    ));
    assert_eq!(scene.h0.0.borrow().capture.continuity_cuts(), 2);
}
