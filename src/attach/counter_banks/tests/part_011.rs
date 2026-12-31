
/// One provider file, held under the opened file's own key, with a plan that
/// names it by the key maps shows (overlayfs before Linux 6.8).
#[test]
fn a_held_file_stays_bound_when_the_plan_names_it_by_its_maps_key() {
    use crate::discovery::identity::test_fixture::prove_maps_key;
    let (_dir, mut pins, first, second, digest) = growth_provider_fixture();
    let own = [&first, &second].map(|slot| pins.summary(slot.object).unwrap().key);
    let shown = |inode| {
        let mut key = own[0];
        key.device.major += 1;
        key.inode = inode;
        key
    };
    prove_maps_key(&mut pins, first.object, shown(14));
    let bound = |slot: &Slot, planned: &Slot, key: scopekit_procfs::maps::ObjectKey, sha256: &str| {
        let mut plan = AttachPlan::from_slots(vec![first.clone(), second.clone()]);
        plan.set_target_object_for_test(
            slot.object,
            crate::plan::TargetObject {
                dev: (key.device.major, key.device.minor),
                ino: key.inode,
                identity: pins.summary(planned.object).unwrap().identity(),
                sha256: Some(sha256.into()),
            },
        );
        let held = pins.retain_inventory_target(slot.object).unwrap();
        retained_binding(slot, Some(&plan), Some(&pins), &held).is_ok()
    };
    assert!(bound(&first, &first, own[0], &digest));
    assert!(bound(&first, &first, shown(14), &digest));
    assert!(!bound(&first, &first, shown(14), "other bytes"));
    // The same bytes in another file, whatever numbers the plan shows for it.
    assert!(bound(&second, &second, own[1], &digest));
    assert!(!bound(&second, &first, shown(14), &digest));
    assert!(!bound(&second, &first, own[1], &digest));
}

/// The container ends in which a file was seen first. The plan was made before,
/// under numbers that nobody has any more.
#[test]
fn a_held_file_stays_bound_when_the_container_of_its_first_name_ends() {
    use crate::discovery::identity::test_fixture::{end_view, folded_two_views_in_order};
    use crate::discovery::inventory_attach_set::tests as fx;
    let dir = tempfile::tempdir().unwrap();
    let lib = fx::provider(&dir, "lib.so", "provider-bytes");
    let mut pins = folded_two_views_in_order(&lib, [102, 104], "sha-a");
    let lower = |pins: &PinnedObjects| {
        let budget = crate::capacity::InventoryBudget::new(4096, 4096 * 8).unwrap();
        let policy = crate::plan::AdmissionPolicy::Inventory(budget);
        fx::lower(&[fx::module(pins, &lib, &fx::offsets(2))], pins, policy)
    };
    let plan = lower(&pins);
    let slot = &plan.slots[0];
    let before = plan.target_object_of(slot).unwrap();
    end_view(&mut pins, 102);
    let held = pins.retain_inventory_target(slot.object).unwrap();
    let bound = |plan: &AttachPlan| retained_binding(slot, Some(plan), Some(&pins), &held).is_ok();
    assert!(bound(&plan), "it is the same file");

    // The next plan has it under the other numbers, and as the same file.
    let next = lower(&pins);
    let after = next.target_object_of(&next.slots[0]).unwrap();
    assert_ne!((before.dev, before.ino), (after.dev, after.ino));
    assert_eq!(before, after);

    // A written copy with the same numbers is another file.
    let mut copy = plan.clone();
    let sha256 = Some("sha-copy".into());
    copy.set_target_object_for_test(slot.object, crate::plan::TargetObject { sha256, ..before });
    assert!(!bound(&copy));
}
