
#[test]
fn borrowed_projection_metadata_matches_exact_lookups_and_empty_twins() {
    let mut plan = build_from_reconciled_modules(&[scanned_with(TEST_OBJECT, "/owned.so", [0x10])]);
    let slot = plan.slots[0].clone();
    plan.object_identities.insert(
        slot.object,
        TargetObject {
            dev: (8, 1),
            ino: 42,
            identity: crate::discovery::identity::KernelFileIdentity::scripted(8, 1, 42),
            sha256: Some("11".repeat(32)),
        },
    );
    let ordinals: Vec<_> = plan.borrowed_ordinals_of(&slot).collect();
    assert_eq!(ordinals, plan.ordinals_of(&slot));
    assert!(!ordinals.is_empty());
    assert_eq!(plan.ordinal_count(&slot), ordinals.len());
    assert!(std::ptr::eq(
        plan.borrowed_target_object_of(&slot).unwrap(),
        plan.object_identities.get(&slot.object).unwrap(),
    ));
    let mut absent = slot.clone();
    absent.file_offset += 1;
    assert_eq!(plan.ordinal_count(&absent), 0);
    assert_eq!(plan.borrowed_ordinals_of(&absent).count(), 0);
    absent.object = PinnedObjectId(u32::MAX);
    assert!(plan.borrowed_target_object_of(&absent).is_none());
}

/// CLI text: an unnamed slot reads as `function #<ordinal>
/// (unnamed)` — a positional handle, never `unknown#<ordinal>`
/// jargon — and `function@0x<offset> (unnamed)` when no ordinal
/// reaches it. Named slots keep their names.
#[test]
fn presented_label_names_unnamed_slots_as_function_number() {
    let unnamed = vec![UNKNOWN_FUNCTION_NAME.to_string()];
    let ordinal = |ordinal| SlotOrdinal {
        table_file_offset: None,
        ordinal,
    };
    assert_eq!(
        presented_label(&unnamed, &[ordinal(12)], 0x250),
        "function #12 (unnamed)"
    );
    assert_eq!(
        presented_label(&unnamed, &[ordinal(5), ordinal(3)], 0x250),
        "function #3 (unnamed)|function #5 (unnamed)"
    );
    assert_eq!(
        presented_label(&unnamed, &[], 0x250),
        "function@0x250 (unnamed)"
    );
    let named = vec!["C_Sign".to_string()];
    assert_eq!(presented_label(&named, &[ordinal(12)], 0x250), "C_Sign");
}
