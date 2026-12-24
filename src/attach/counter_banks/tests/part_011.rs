
#[test]
fn counter_detail_bind_revalidates_live_identity() {
    // Bind-time re-validation without banks access: an in-place
    // rewrite between reserve and bind refuses Changed (live file
    // checks on the retained clones), while a forged reservation
    // whose child names another file refuses Foreign. Both keep
    // their windows closeable: the refusal never drops the lease.
    let dir = tempfile::tempdir().unwrap();
    let path = toggle_provider(&dir, "provider.so", b"toggle bind provider bytes");
    let objects =
        crate::discovery::identity::test_fixture::real_scan_pin(&path, None, 1, "toggle-digest");
    let object = objects.pinned().next().unwrap().id;
    let pool = SemanticResourcePool::reference_limit(64 * 1024 * 1024);
    let mut history = toggle_object_plan(object, 513);
    let banks = stage_toggle_banks(&pool, &objects, &mut history);
    let child_slots = history.slots[512..513].to_vec();
    let reservation = banks
        .reserve_detail_window(
            super::BroadToggleFacts {
                generation: NonZeroU64::new(7).unwrap(),
                stopped: false,
            },
            &history,
            &objects,
            512,
            child_slots.as_slice(),
            41,
            &pool.reserver(),
        )
        .unwrap();
    let window = reservation.bind_generation(9);
    window
        .validate_live_match()
        .expect("an unchanged window validates");
    std::fs::write(&path, b"toggle bind provider bytes, rewritten").unwrap();
    assert_eq!(
        window.validate_live_match().unwrap_err(),
        super::DetailToggleRefusal::Changed,
        "a rewrite between reserve and bind refuses"
    );
    // The refused window still closes with true marks: validation
    // refuses the match, never the close.
    let (lineage, _) = window
        .close(&banks, NonZeroU64::new(7).unwrap(), 87)
        .unwrap();
    assert_eq!(
        (lineage.broad_read_seq_before, lineage.broad_read_seq_after),
        (41, 87)
    );
    // Forged foreign retention: the child clone names another
    // file than the broad share was proved against. Fresh
    // fixtures: the scene above rewrote its provider file.
    let fresh_dir = tempfile::tempdir().unwrap();
    let fresh_path = toggle_provider(&fresh_dir, "provider.so", b"toggle bind fresh bytes");
    let fresh_objects = crate::discovery::identity::test_fixture::real_scan_pin(
        &fresh_path,
        None,
        1,
        "toggle-fresh",
    );
    let fresh_object = fresh_objects.pinned().next().unwrap().id;
    let fresh_pool = SemanticResourcePool::reference_limit(64 * 1024 * 1024);
    let mut fresh_history = toggle_object_plan(fresh_object, 513);
    let fresh_banks = stage_toggle_banks(&fresh_pool, &fresh_objects, &mut fresh_history);
    let foreign_dir = tempfile::tempdir().unwrap();
    let foreign_path = toggle_provider(
        &foreign_dir,
        "foreign.so",
        b"toggle bind foreign provider bytes",
    );
    let foreign_objects = crate::discovery::identity::test_fixture::real_scan_pin(
        &foreign_path,
        None,
        1,
        "toggle-foreign",
    );
    let fresh_slots = fresh_history.slots[9..10].to_vec();
    let reservation = fresh_banks
        .reserve_detail_window(
            super::BroadToggleFacts {
                generation: NonZeroU64::new(7).unwrap(),
                stopped: false,
            },
            &fresh_history,
            &fresh_objects,
            9,
            fresh_slots.as_slice(),
            41,
            &fresh_pool.reserver(),
        )
        .unwrap();
    let window = reservation.bind_generation(9);
    let foreign_key = crate::plan::AttachKey {
        object: foreign_objects.pinned().next().unwrap().id,
        file_offset: 0x80 + 9 * 0x10,
    };
    // Same-module forgery: identical marks and selection, but the
    // retained child target names another kernel file.
    let foreign_id = foreign_objects.pinned().next().unwrap().id;
    let forged = super::CounterDetailWindow {
        before: window.mark_before().clone(),
        selected: window.selected(),
        physical: window.physical(),
        detail_generation: window.detail_generation(),
        child_keys: vec![foreign_key],
        child_targets: vec![(
            foreign_id,
            foreign_objects.retain_inventory_target(foreign_id).unwrap(),
        )],
        broad: fresh_banks.keepalive.custody.lock().unwrap().providers[9]
            .as_ref()
            .unwrap()
            .share(),
        admission: None,
        _charge: fresh_pool.reserver().reserve(1).unwrap(),
    };
    drop(window);
    assert_eq!(
        forged.validate_live_match().unwrap_err(),
        super::DetailToggleRefusal::Foreign,
        "a child naming another file refuses Foreign at bind"
    );
    let (lineage, _) = forged
        .close(&fresh_banks, NonZeroU64::new(7).unwrap(), 87)
        .unwrap();
    assert_eq!(
        (lineage.broad_read_seq_before, lineage.broad_read_seq_after),
        (41, 87),
        "the refused window still closes with true marks"
    );
}

#[test]
fn counter_detail_bind_after_selected_retirement_closes_with_indices_drift() {
    // Retirement between reserve and bind is invisible to the bind
    // (no live directory at that seam — a documented gap): the
    // bind succeeds on owned data, and the close discloses the
    // retirement as Indices drift with real seqs. Never silent,
    // never fabricated.
    let dir = tempfile::tempdir().unwrap();
    let path = toggle_provider(&dir, "provider.so", b"toggle retire provider bytes");
    let objects =
        crate::discovery::identity::test_fixture::real_scan_pin(&path, None, 1, "toggle-digest");
    let object = objects.pinned().next().unwrap().id;
    let pool = SemanticResourcePool::reference_limit(64 * 1024 * 1024);
    let mut history = toggle_object_plan(object, 513);
    let banks = stage_toggle_banks(&pool, &objects, &mut history);
    let child_slots = history.slots[512..513].to_vec();
    let reservation = banks
        .reserve_detail_window(
            super::BroadToggleFacts {
                generation: NonZeroU64::new(7).unwrap(),
                stopped: false,
            },
            &history,
            &objects,
            512,
            child_slots.as_slice(),
            41,
            &pool.reserver(),
        )
        .unwrap();
    banks.directory.lock().unwrap().positions[512].state =
        super::PositionState::NeverPublishedRetired;
    let window = reservation.bind_generation(9);
    window
        .validate_live_match()
        .expect("retirement is invisible to the owned-data bind");
    let (lineage, drift) = window
        .close(&banks, NonZeroU64::new(7).unwrap(), 87)
        .unwrap();
    assert_eq!(lineage.broad_mark_before.indices.len(), 513);
    assert_eq!(lineage.broad_mark_after.indices.len(), 512);
    assert!(
        matches!(drift, Some(super::DetailToggleDrift::Indices { .. })),
        "the retired selection discloses Indices drift: {drift:?}"
    );
    assert_eq!(
        (lineage.broad_read_seq_before, lineage.broad_read_seq_after),
        (41, 87)
    );
}

#[test]
fn counter_detail_close_on_quarantined_banks_refuses_without_lineage() {
    // A quarantined close refuses with no lineage at all: the
    // driver records an explicit close_refused ledger entry
    // instead. The after-mark is never fabricated from dead locks.
    let dir = tempfile::tempdir().unwrap();
    let path = toggle_provider(&dir, "provider.so", b"toggle close-quarantine bytes");
    let objects =
        crate::discovery::identity::test_fixture::real_scan_pin(&path, None, 1, "toggle-digest");
    let object = objects.pinned().next().unwrap().id;
    let pool = SemanticResourcePool::reference_limit(64 * 1024 * 1024);
    let mut history = toggle_object_plan(object, 513);
    let banks = stage_toggle_banks(&pool, &objects, &mut history);
    let child_slots = history.slots[512..513].to_vec();
    let reservation = banks
        .reserve_detail_window(
            super::BroadToggleFacts {
                generation: NonZeroU64::new(7).unwrap(),
                stopped: false,
            },
            &history,
            &objects,
            512,
            child_slots.as_slice(),
            41,
            &pool.reserver(),
        )
        .unwrap();
    let window = reservation.bind_generation(9);
    poison_toggle_mutex(&banks.directory);
    assert_eq!(
        window
            .close(&banks, NonZeroU64::new(7).unwrap(), 87)
            .unwrap_err(),
        super::DetailToggleRefusal::Quarantined
    );
}

#[test]
fn counter_detail_retention_covers_only_the_selected_child() {
    // Retention must cover the selected subset only: a small child
    // selected from a store with many unrelated pins retains just
    // its own objects, never the whole store.
    let dir = tempfile::tempdir().unwrap();
    let path = toggle_provider(&dir, "provider.so", b"toggle retention provider bytes");
    let mut objects =
        crate::discovery::identity::test_fixture::real_scan_pin(&path, None, 1, "toggle-digest");
    for index in 0..32 {
        let other = toggle_provider(
            &dir,
            &format!("unrelated-{index}.so"),
            b"toggle unrelated provider bytes",
        );
        let pins = crate::discovery::identity::test_fixture::real_scan_pin(
            &other,
            None,
            1,
            "toggle-unrelated",
        );
        assert!(
            objects.absorb(pins).is_empty(),
            "distinct files merge without skips"
        );
    }
    let object = objects
        .pinned()
        .find(|pin| pin.path.ends_with("provider.so"))
        .unwrap()
        .id;
    assert_eq!(
        objects.pinned().count(),
        33,
        "the premise: one provider plus 32 unrelated pins"
    );
    let pool = SemanticResourcePool::reference_limit(64 * 1024 * 1024);
    let mut history = toggle_object_plan(object, 513);
    let banks = stage_toggle_banks(&pool, &objects, &mut history);
    let child_slots = history.slots[512..513].to_vec();
    let before = pool.snapshot().charged_bytes;
    let reservation = banks
        .reserve_detail_window(
            super::BroadToggleFacts {
                generation: NonZeroU64::new(7).unwrap(),
                stopped: false,
            },
            &history,
            &objects,
            512,
            child_slots.as_slice(),
            41,
            &pool.reserver(),
        )
        .unwrap();
    let wide_charge = pool.snapshot().charged_bytes - before;
    assert_eq!(
        reservation.child_targets.len(),
        1,
        "retention holds the selected object only, not the whole store"
    );
    assert_eq!(
        reservation.child_targets[0].0, object,
        "the retained target is the selected provider"
    );
    reservation.abandon();
    // Absorbing 32 MORE unrelated pins into the same store changes
    // neither the retained set nor the charge: retention is bounded
    // to the selected subset, never to the store.
    for index in 32..64 {
        let other = toggle_provider(
            &dir,
            &format!("extra-{index}.so"),
            b"toggle extra unrelated bytes",
        );
        let pins = crate::discovery::identity::test_fixture::real_scan_pin(
            &other,
            None,
            1,
            "toggle-extra",
        );
        assert!(
            objects.absorb(pins).is_empty(),
            "distinct files merge without skips"
        );
    }
    assert_eq!(objects.pinned().count(), 65, "the store doubled");
    let before = pool.snapshot().charged_bytes;
    let again = banks
        .reserve_detail_window(
            super::BroadToggleFacts {
                generation: NonZeroU64::new(7).unwrap(),
                stopped: false,
            },
            &history,
            &objects,
            512,
            child_slots.as_slice(),
            41,
            &pool.reserver(),
        )
        .unwrap();
    assert_eq!(
        pool.snapshot().charged_bytes - before,
        wide_charge,
        "doubling the unrelated pins charges not one byte more"
    );
    assert_eq!(
        again.child_targets.len(),
        1,
        "doubling the unrelated pins retains not one object more"
    );
    again.abandon();
}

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
