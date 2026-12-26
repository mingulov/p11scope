
/// Healthy twin of the empty-plan restore test with manifest-shaped
/// semantic slots: the restore site must shed argument-read authority
/// before flipping to Counters, keeping identities and names, and the
/// demoted plan must validate.
#[test]
fn counter_retain_restore_demotes_semantic_slots_before_policy_flip() {
    let mut engine = Engine::empty_for_test();
    engine.publish.plan = detailed_semantic_plan();
    assert!(
        engine
            .publish.plan
            .slots
            .iter()
            .any(|slot| slot.descriptor_index != 0),
        "precondition: the restore plan carries semantic slots"
    );
    let before: Vec<(u32, PinnedObjectId, u64, Vec<String>)> = engine
        .publish.plan
        .slots
        .iter()
        .map(|slot| {
            (
                slot.index,
                slot.object,
                slot.file_offset,
                slot.names.clone(),
            )
        })
        .collect();
    let budget = crate::capacity::CounterBudget::new(8192).unwrap();
    engine.restore_counters_policy_after_retain(budget).unwrap();
    assert!(
        matches!(
            engine.publish.plan.admission_policy(),
            plan::AdmissionPolicy::Counters(kept) if kept == budget
        ),
        "the retained plan is re-admitted under the unchanged start budget"
    );
    for slot in &engine.publish.plan.slots {
        assert_eq!(slot.descriptor_index, 0, "slot {} demoted", slot.index);
        assert_eq!(slot.semantics, crate::kinds::DESCRIPTORS[0]);
        assert!(
            !slot.semantic_authorized,
            "slot {} unauthorized",
            slot.index
        );
    }
    assert_eq!(
        engine.publish.plan.slots.len(),
        before.len(),
        "demotion keeps every slot"
    );
    for (slot, (index, object, offset, names)) in engine.publish.plan.slots.iter().zip(before.iter()) {
        assert_eq!(&slot.index, index);
        assert_eq!(&slot.object, object);
        assert_eq!(&slot.file_offset, offset);
        assert_eq!(&slot.names, names, "names survive for selection");
    }
    engine
        .publish.plan
        .validate_slot_index()
        .expect("a demoted plan validates under Counters");
}
