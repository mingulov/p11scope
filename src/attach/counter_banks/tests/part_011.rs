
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
    let bound = |slot: &Slot, key: scopekit_procfs::maps::ObjectKey, sha256: &str| {
        let mut plan = AttachPlan::from_slots(vec![first.clone(), second.clone()]);
        plan.set_target_object_for_test(
            slot.object,
            crate::plan::TargetObject {
                dev: (key.device.major, key.device.minor),
                ino: key.inode,
                identity: pins.summary(slot.object).unwrap().identity(),
                sha256: Some(sha256.into()),
            },
        );
        let held = pins.retain_inventory_target(slot.object).unwrap();
        retained_binding(slot, Some(&plan), Some(&pins), &held).is_ok()
    };
    assert!(bound(&first, own[0], &digest));
    assert!(bound(&first, shown(14), &digest));
    assert!(!bound(&first, shown(14), "other bytes"));
    assert!(!bound(&first, shown(15), &digest));
    // The same bytes in another file, which nothing proved to be shown there.
    assert!(bound(&second, own[1], &digest));
    assert!(!bound(&second, shown(14), &digest));
    assert!(!bound(&second, own[0], &digest));
}
