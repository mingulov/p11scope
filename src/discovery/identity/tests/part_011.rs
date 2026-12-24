
    /// The rotation carries the proof flags the ordinary merge carries: a
    /// collapse stays sticky and the pin-time maps rendering survives
    /// under the same full mapping, on both the rotating and the stale
    /// branch.
    #[test]
    fn absorbing_rotation_carries_collapse_and_maps_rendering() {
        let key = ObjectKey {
            device: Device { major: 8, minor: 1 },
            inode: INODE,
        };
        let rendered = ObjectKey {
            device: Device {
                major: 0,
                minor: 77,
            },
            inode: INODE + 9,
        };
        for stale in [false, true] {
            let dir = tempfile::tempdir().unwrap();
            let (mut acc, mut scan) = rotation_pair(&dir, key, false, false);
            let kept = acc.pinned().next().unwrap().id;
            if stale {
                // The kept pin is the newer one: the scan is a stale look.
                acc.by_id.get_mut(&kept).unwrap().pin = scan.by_id.values().next().unwrap().pin;
                let mut older = plain_prearm_pin(key, "aaaaaaaa", 0);
                std::mem::swap(
                    &mut scan.by_id.values_mut().next().unwrap().pin,
                    &mut older.by_id.values_mut().next().unwrap().pin,
                );
            }
            for entry in scan.by_id.values_mut() {
                entry.collapsed = true;
                entry.probed_maps_key = Some(rendered);
            }
            assert!(acc.absorb(scan).is_empty());
            assert_eq!(acc.supersedes(key), !stale, "stale={stale}");
            let kept_entry = acc.by_id.get(&kept).unwrap();
            assert!(kept_entry.collapsed, "stale={stale}: the collapse carries");
            assert_eq!(
                kept_entry.probed_maps_key,
                Some(rendered),
                "stale={stale}: the maps rendering carries"
            );
        }
    }

    /// Two pin sets that differ only in a recorded rotation are different
    /// content: staging G1 plus a rotated scan G2 is not staging G2 plus a
    /// merged scan G2.
    #[test]
    fn same_pin_content_distinguishes_superseded_keys() {
        let key = ObjectKey {
            device: Device { major: 8, minor: 1 },
            inode: INODE,
        };
        let one = image_pins(&[(key, "aaaaaaaa", 2)]);
        let mut rotated = one.clone();
        assert!(one.same_pin_content(&rotated));
        rotated.superseded_keys.insert(key);
        assert!(
            !one.same_pin_content(&rotated),
            "a recorded rotation is content"
        );
        assert!(!rotated.same_pin_content(&one), "in both directions");
    }

    #[test]
    fn absorbing_stale_rotation_observation_merges_without_superseding() {
        // A rotation observation older than the kept pin (a delayed scan
        // meeting a fresher staging) must not move the pin backwards:
        // its raw merges onto the kept entry, silently, with no marker
        // and no rejection.
        let key = ObjectKey {
            device: Device { major: 8, minor: 1 },
            inode: INODE,
        };
        let dir = tempfile::tempdir().unwrap();
        let file = backing_file(&dir, "provider.so");
        let mut staged = plain_prearm_pin(key, "aaaaaaaa", 2);
        reback(&mut staged, &file);
        let mut acc = PinnedObjects::empty();
        assert!(acc.absorb(staged).is_empty());
        let kept = acc.pinned().next().unwrap().id;
        let mut scan = image_pins(&[(key, "aaaaaaaa", 1)]);
        reback(&mut scan, &file);
        let staged_mapping = acc.by_id.values().next().unwrap().mapping;
        scan.by_id.values_mut().next().unwrap().mapping = staged_mapping;
        let skipped = acc.absorb(scan);
        assert!(!acc.rejects(key), "a stale look is not a collision");
        assert!(!acc.supersedes(key), "a stale look records no rotation");
        assert!(skipped.is_empty(), "{skipped:?}");
        assert!(acc.by_id.contains_key(&kept), "the id is stable");
        assert_eq!(
            acc.by_id.get(&kept).unwrap().pin.parts().2,
            (2, 7),
            "the pin never moves backwards"
        );
        assert_eq!(
            acc.raw_to_id.values().filter(|id| **id == kept).count(),
            2,
            "the stale raw merges onto the kept id"
        );
        assert_eq!(acc.pinned().count(), 1, "one file, one object");
    }

    #[test]
    fn absorbing_supersede_markers_carry_through_absorb() {
        // Supersede markers travel with the pins: absorbing a set that
        // superseded a key marks the key here too, whichever commit path
        // the pins take.
        let key = ObjectKey {
            device: Device { major: 8, minor: 1 },
            inode: INODE,
        };
        let dir = tempfile::tempdir().unwrap();
        let file = backing_file(&dir, "provider.so");
        let mut staged = plain_prearm_pin(key, "aaaaaaaa", 1);
        reback(&mut staged, &file);
        let mut rotated = PinnedObjects::empty();
        assert!(rotated.absorb(staged).is_empty());
        let mut scan = image_pins(&[(key, "aaaaaaaa", 2)]);
        reback(&mut scan, &file);
        let staged_mapping = rotated.by_id.values().next().unwrap().mapping;
        scan.by_id.values_mut().next().unwrap().mapping = staged_mapping;
        assert!(rotated.absorb(scan).is_empty());
        assert!(rotated.supersedes(key), "the rotation is recorded");
        let mut acc = PinnedObjects::empty();
        let skipped = acc.absorb(rotated);
        assert!(skipped.is_empty(), "{skipped:?}");
        assert!(acc.supersedes(key), "the marker carries through absorb");
    }

    #[test]
    fn absorbing_rotation_with_several_kept_identities_fails_closed() {
        // In-place rotation needs a unique target: several kept
        // identities under one key fail closed even when every side
        // matches (unreachable through absorb — the pair arm only files
        // pre-involved seconds — so this crafts the shape directly).
        let key = ObjectKey {
            device: Device { major: 8, minor: 1 },
            inode: INODE,
        };
        let dir = tempfile::tempdir().unwrap();
        let file = backing_file(&dir, "provider.so");
        let mut staged = plain_prearm_pin(key, "aaaaaaaa", 1);
        reback(&mut staged, &file);
        let mut acc = PinnedObjects::empty();
        assert!(acc.absorb(staged).is_empty());
        let twin = acc.by_id.values().next().unwrap().clone();
        acc.by_id.insert(PinnedObjectId(424242), twin);
        let mut scan = image_pins(&[(key, "aaaaaaaa", 2)]);
        reback(&mut scan, &file);
        let staged_mapping = acc.by_id.values().next().unwrap().mapping;
        scan.by_id.values_mut().next().unwrap().mapping = staged_mapping;
        let skipped = acc.absorb(scan);
        assert!(acc.rejects(key), "several kept identities fail closed");
        assert!(!acc.supersedes(key), "no rotation without a unique target");
        assert!(!skipped.is_empty(), "the rejection is disclosed");
    }

    #[test]
    fn absorbing_same_generation_scan_merges_into_the_staged_pin() {
        // Control: without rotation (equal pins) the scan merges into
        // the staged pin instead of conflicting — the mount views agree,
        // so only a stepped ctime can reach the supersede arm.
        let key = ObjectKey {
            device: Device { major: 8, minor: 1 },
            inode: INODE,
        };
        let dir = tempfile::tempdir().unwrap();
        let file = backing_file(&dir, "provider.so");
        let mut staged = plain_prearm_pin(key, "aaaaaaaa", 1);
        reback(&mut staged, &file);
        let mut acc = PinnedObjects::empty();
        assert!(acc.absorb(staged).is_empty());
        let mut scan = image_pins(&[(key, "aaaaaaaa", 1)]);
        reback(&mut scan, &file);
        let staged_mapping = acc.by_id.values().next().unwrap().mapping;
        scan.by_id.values_mut().next().unwrap().mapping = staged_mapping;
        let skipped = acc.absorb(scan);
        assert!(!acc.rejects(key), "one generation never collides");
        assert!(!acc.supersedes(key), "a merge is not a rotation");
        assert_eq!(acc.pinned().count(), 1, "the generation merges");
        assert!(skipped.is_empty(), "a merge files no skip: {skipped:?}");
    }

    /// A pre-arm proof with a same-generation scan merged onto it is
    /// scan-covered even though its representative raw is the pre-arm
    /// alias: a later direct staging of the next generation (same file,
    /// same bytes, stepped ctime) rotates in place and keeps the scan
    /// custody, never rejecting the key and evicting the object.
    #[test]
    fn absorbing_rotation_after_scan_merge_keeps_scan_custody_alive() {
        let key = ObjectKey {
            device: Device { major: 8, minor: 1 },
            inode: INODE,
        };
        let dir = tempfile::tempdir().unwrap();
        let file = backing_file(&dir, "provider.so");
        let mut staged = plain_prearm_pin(key, "aaaaaaaa", 1);
        reback(&mut staged, &file);
        let mut acc = PinnedObjects::empty();
        assert!(acc.absorb(staged).is_empty());
        let kept = acc.pinned().next().unwrap().id;
        let staged_mapping = acc.by_id.values().next().unwrap().mapping;
        let mut scan = image_pins(&[(key, "aaaaaaaa", 1)]);
        reback(&mut scan, &file);
        scan.by_id.values_mut().next().unwrap().mapping = staged_mapping;
        assert!(acc.absorb(scan).is_empty(), "generation 1 merges");
        assert!(
            acc.by_id.get(&kept).unwrap().raw.mount_namespace.is_none(),
            "the representative stays the pre-arm alias"
        );
        let scan_raws: Vec<RawObjectInstance> = acc
            .raw_to_id
            .iter()
            .filter(|(raw, id)| **id == kept && raw.mount_namespace.is_some())
            .map(|(raw, _)| raw.clone())
            .collect();
        assert_eq!(
            scan_raws.len(),
            1,
            "the scan alias is filed under the kept id"
        );
        let mut second = plain_prearm_pin(key, "aaaaaaaa", 2);
        reback(&mut second, &file);
        second.by_id.values_mut().next().unwrap().mapping = staged_mapping;
        let skipped = acc.absorb(second);
        assert!(!acc.rejects(key), "scan custody must not be evicted");
        assert!(skipped.is_empty(), "{skipped:?}");
        assert!(acc.supersedes(key), "the rotation is recorded");
        assert!(acc.by_id.contains_key(&kept), "the id is stable");
        assert_eq!(
            acc.by_id.get(&kept).unwrap().pin.parts().2,
            (2, 7),
            "generation 2 rotates in"
        );
        assert_eq!(
            acc.raw_to_id.get(&scan_raws[0]),
            Some(&kept),
            "the scan alias keeps routing to the kept id"
        );
        // Control: without the scan alias two point-in-time proofs still
        // fail closed.
        let dir = tempfile::tempdir().unwrap();
        let file = backing_file(&dir, "provider.so");
        let mut first = plain_prearm_pin(key, "aaaaaaaa", 1);
        reback(&mut first, &file);
        let mut acc = PinnedObjects::empty();
        assert!(acc.absorb(first).is_empty());
        let mut second = plain_prearm_pin(key, "aaaaaaaa", 2);
        reback(&mut second, &file);
        assert!(!acc.absorb(second).is_empty());
        assert!(acc.rejects(key), "proof versus proof fails closed");
    }

    /// Drives the divergent-spelling rotation shape: the pre-arm proof
    /// files generation 1 under `prearm_spelling`, a same-generation
    /// scan merges under `scan_spelling`, and generation 2 stages under
    /// the scan spelling. The rotation accepts the incoming path (it
    /// exactly matches a filed alias of the kept id) and keeps the scan
    /// custody; the representative stays the pre-arm alias throughout.
    fn assert_rotation_accepts_a_retained_scan_spelling(
        prearm_spelling: &str,
        scan_spelling: &str,
    ) {
        let key = ObjectKey {
            device: Device { major: 8, minor: 1 },
            inode: INODE,
        };
        let dir = tempfile::tempdir().unwrap();
        let file = backing_file(&dir, "provider.so");
        let mut staged = plain_prearm_pin(key, "aaaaaaaa", 1);
        reback(&mut staged, &file);
        repath_single_pin(&mut staged, prearm_spelling);
        let mut acc = PinnedObjects::empty();
        assert!(acc.absorb(staged).is_empty());
        let kept = acc.pinned().next().unwrap().id;
        let staged_mapping = acc.by_id.values().next().unwrap().mapping;
        let mut scan = image_pins(&[(key, "aaaaaaaa", 1)]);
        reback(&mut scan, &file);
        scan.by_id.values_mut().next().unwrap().mapping = staged_mapping;
        repath_single_pin(&mut scan, scan_spelling);
        assert!(acc.absorb(scan).is_empty(), "generation 1 merges");
        let spellings: std::collections::BTreeSet<String> = acc
            .raw_to_id
            .iter()
            .filter(|(_, id)| **id == kept)
            .map(|(raw, _)| raw.path.clone())
            .collect();
        assert_eq!(spellings.len(), 2, "both spellings file under the kept id");
        assert!(
            spellings.contains(prearm_spelling) && spellings.contains(scan_spelling),
            "the filed spellings are the divergent pair: {spellings:?}"
        );
        assert!(
            acc.by_id.get(&kept).unwrap().raw.mount_namespace.is_none(),
            "the representative stays the pre-arm alias"
        );
        let mut second = plain_prearm_pin(key, "aaaaaaaa", 2);
        reback(&mut second, &file);
        second.by_id.values_mut().next().unwrap().mapping = staged_mapping;
        repath_single_pin(&mut second, scan_spelling);
        let skipped = acc.absorb(second);
        assert!(!acc.rejects(key), "scan custody must not be evicted");
        assert!(skipped.is_empty(), "{skipped:?}");
        assert!(acc.supersedes(key), "the rotation is recorded");
        assert!(acc.by_id.contains_key(&kept), "the id is stable");
        assert_eq!(
            acc.by_id.get(&kept).unwrap().pin.parts().2,
            (2, 7),
            "generation 2 rotates in"
        );
        assert!(
            acc.raw_to_id.iter().any(|(raw, id)| *id == kept
                && raw.mount_namespace.is_some()
                && raw.path == scan_spelling),
            "the scan spelling keeps routing to the kept id"
        );
    }

    #[test]
    fn absorbing_rotation_accepts_a_retained_scan_spelling_lib() {
        // Pre-arm representative `/usr/lib`, scan and incoming `/lib`.
        assert_rotation_accepts_a_retained_scan_spelling(
            "/usr/lib/softhsm/libsofthsm2.so",
            "/lib/softhsm/libsofthsm2.so",
        );
    }

    #[test]
    fn absorbing_rotation_accepts_a_retained_scan_spelling_usr_lib() {
        // The inverse order: pre-arm representative `/lib`, scan and
        // incoming `/usr/lib`.
        assert_rotation_accepts_a_retained_scan_spelling(
            "/lib/softhsm/libsofthsm2.so",
            "/usr/lib/softhsm/libsofthsm2.so",
        );
    }

    #[test]
    fn absorbing_rotation_under_an_unretained_spelling_still_rejects() {
        // True rename in the alias context: the pre-arm proof files
        // under `/usr/lib`, the same-generation scan merges under
        // `/lib`, and generation 2 stages under a third spelling that
        // matches no retained alias. The rotation fails closed through
        // the collision path instead of superseding.
        let key = ObjectKey {
            device: Device { major: 8, minor: 1 },
            inode: INODE,
        };
        let dir = tempfile::tempdir().unwrap();
        let file = backing_file(&dir, "provider.so");
        let mut staged = plain_prearm_pin(key, "aaaaaaaa", 1);
        reback(&mut staged, &file);
        repath_single_pin(&mut staged, "/usr/lib/softhsm/libsofthsm2.so");
        let mut acc = PinnedObjects::empty();
        assert!(acc.absorb(staged).is_empty());
        let staged_mapping = acc.by_id.values().next().unwrap().mapping;
        let mut scan = image_pins(&[(key, "aaaaaaaa", 1)]);
        reback(&mut scan, &file);
        scan.by_id.values_mut().next().unwrap().mapping = staged_mapping;
        repath_single_pin(&mut scan, "/lib/softhsm/libsofthsm2.so");
        assert!(acc.absorb(scan).is_empty(), "generation 1 merges");
        let mut second = plain_prearm_pin(key, "aaaaaaaa", 2);
        reback(&mut second, &file);
        second.by_id.values_mut().next().unwrap().mapping = staged_mapping;
        repath_single_pin(&mut second, "/opt/renamed/libsofthsm2.so");
        let skipped = acc.absorb(second);
        assert!(acc.rejects(key), "an unretained spelling fails closed");
        assert!(!acc.supersedes(key), "no supersede across a rename");
        assert_eq!(acc.pinned().count(), 0);
        assert!(!skipped.is_empty(), "the rejection is disclosed");
    }

    #[test]
    fn btrfs_snapshot_twins_with_same_mapping_pin_and_digest_do_not_merge() {
        // The Btrfs snapshot shape: one mount, one shared mount-table
        // device, a kept inode number, size, change time and content —
        // so the same MappingFileKey, Pin and digest — but two kernel
        // files on two subvolumes. Every identity join must refuse;
        // merging would attach probes to one copy while the other copy's
        // callers stay unseen. The subvolume devices are forged: the host
        // filesystem gives both backing files one device, while on Btrfs
        // each subvolume has its own anonymous device from fstat.
        let key = ObjectKey {
            device: Device {
                major: 0,
                minor: 23,
            },
            inode: 257,
        };
        let dir = tempfile::tempdir().unwrap();
        let mut first = image_pins(&[(key, "aaaaaaaa", 1)]);
        reback(&mut first, &backing_file(&dir, "first.so"));
        let mut second = image_pins(&[(key, "aaaaaaaa", 1)]);
        reback(&mut second, &backing_file(&dir, "second.so"));
        first.by_id.values_mut().next().unwrap().fd_dev = 0x51;
        second.by_id.values_mut().next().unwrap().fd_dev = 0x52;

        let first_id = first.pinned().next().unwrap().id;
        let second_id = second.pinned().next().unwrap().id;
        let mut merged = Vec::new();
        if first.exactly_matches(first_id, &second, second_id) {
            merged.push("exactly_matches");
        }
        let retained = RetainedInventoryTarget {
            entry: first.by_id.get(&first_id).unwrap().clone(),
            changed: std::cell::Cell::new(false),
        };
        if retained.same_object_as(&second, second_id) {
            merged.push("same_object_as");
        }
        if first.owned_timing_key(first_id) == second.owned_timing_key(second_id) {
            merged.push("owned_timing_key");
        }
        let first_targets = BTreeSet::from([(first_id, 0u64)]);
        let second_targets = BTreeSet::from([(second_id, 0u64)]);
        if first.exactly_same_targets(&first_targets, &second, &second_targets) {
            merged.push("exactly_same_targets");
        }
        let skipped = first.absorb(second);
        if first.pinned().count() != 0 || skipped.len() != 1 {
            merged.push("absorb");
        }
        assert!(
            merged.is_empty(),
            "snapshot twins merged at: {}",
            merged.join(", ")
        );
    }

    #[test]
    fn same_file_opened_twice_with_same_device_still_merges() {
        // Healthy twin of the snapshot test above: the same file seen
        // twice carries one mapping, one pin-time device, one pin and one
        // digest, so every identity join still merges.
        let key = ObjectKey {
            device: Device {
                major: 0,
                minor: 23,
            },
            inode: 257,
        };
        let dir = tempfile::tempdir().unwrap();
        let file = backing_file(&dir, "provider.so");
        let mut first = image_pins(&[(key, "aaaaaaaa", 1)]);
        reback(&mut first, &file);
        let mut second = image_pins(&[(key, "aaaaaaaa", 1)]);
        reback(&mut second, &file);

        let first_id = first.pinned().next().unwrap().id;
        let second_id = second.pinned().next().unwrap().id;
        assert!(first.exactly_matches(first_id, &second, second_id));
        let retained = RetainedInventoryTarget {
            entry: first.by_id.get(&first_id).unwrap().clone(),
            changed: std::cell::Cell::new(false),
        };
        assert!(retained.same_object_as(&second, second_id));
        assert_eq!(
            first.owned_timing_key(first_id),
            second.owned_timing_key(second_id)
        );
        let first_targets = BTreeSet::from([(first_id, 0u64)]);
        let second_targets = BTreeSet::from([(second_id, 0u64)]);
        assert!(first.exactly_same_targets(&first_targets, &second, &second_targets));
        // A getter-only manifest is corroborated by a scan whose tables hold
        // one of its getters at that place; an empty claim or a getter the
        // tables lack shares nothing.
        let scan_targets = BTreeSet::from([(first_id, 0u64), (first_id, 0x40)]);
        assert!(!first.exactly_same_targets(&scan_targets, &second, &second_targets));
        assert!(first.shares_targets(&scan_targets, &second, &second_targets));
        let partly = BTreeSet::from([(second_id, 0u64), (second_id, 0x80)]);
        assert!(first.shares_targets(&scan_targets, &second, &partly));
        assert!(!first.shares_targets(&scan_targets, &second, &BTreeSet::new()));
        assert!(!first.shares_targets(
            &scan_targets,
            &second,
            &BTreeSet::from([(second_id, 0x80u64)])
        ));
        let skipped = first.absorb(second);
        assert!(skipped.is_empty(), "{skipped:?}");
        assert_eq!(first.pinned().count(), 1);
    }

    #[test]
    fn absorbing_same_key_unavailable_digest_still_rejects() {
        // One kernel file both sides — but one side never hashed, so the bytes
        // are unproven and the group still rejects.
        let key = ObjectKey {
            device: Device { major: 8, minor: 1 },
            inode: INODE,
        };
        let dir = tempfile::tempdir().unwrap();
        let file = backing_file(&dir, "provider.so");
        let mut first = image_pins(&[(key, "aaaaaaaa", 1)]);
        reback(&mut first, &file);
        let mut second = image_pins(&[(key, "", 1)]);
        reback(&mut second, &file);
        second.by_id.values_mut().next().unwrap().mapping.mount_id += 1;

        let skipped = first.absorb(second);

        assert_eq!(first.pinned().count(), 0);
        assert_eq!(ambiguity_count(&skipped), 1, "{skipped:?}");
    }

    #[test]
    fn owned_timing_key_matches_only_the_full_opened_identity() {
        let first_key = ObjectKey {
            device: Device { major: 8, minor: 1 },
            inode: INODE,
        };
        let other_key = ObjectKey {
            device: Device { major: 8, minor: 1 },
            inode: INODE + 1,
        };
        let first = image_pins(&[(first_key, "aaaaaaaa", 1)]);
        let mut shifted = image_pins(&[(other_key, "bbbbbbbb", 2)]);
        assert!(
            shifted
                .absorb(image_pins(&[(first_key, "aaaaaaaa", 1)]))
                .is_empty()
        );
        let changed = image_pins(&[(first_key, "cccccccc", 1)]);

        let first_id = first.pinned().next().unwrap().id;
        let shifted_id = shifted
            .pinned()
            .find(|pin| pin.key == first_key)
            .unwrap()
            .id;
        let changed_id = changed.pinned().next().unwrap().id;

        assert_ne!(
            first_id, shifted_id,
            "the fixture uses different allocators"
        );
        assert_eq!(
            first.owned_timing_key(first_id),
            shifted.owned_timing_key(shifted_id),
            "capture-local numeric IDs do not define timing ownership"
        );
        assert_ne!(
            first.owned_timing_key(first_id),
            changed.owned_timing_key(changed_id),
            "an unequal full opened identity cannot inherit timing"
        );
    }

    #[test]
    fn fresh_view_aggregation_restores_the_stable_original_pin_in_both_orders() {
        let key = ObjectKey {
            device: Device { major: 8, minor: 1 },
            inode: INODE,
        };
        let mut stable_module = module(key);
        stable_module.view = ProcessViewId::for_test(1);
        stable_module.mount_namespace.inode = 1;
        let mut stale_module = stable_module.clone();
        stale_module.view = ProcessViewId::for_test(2);
        stale_module.mount_namespace.inode = 2;
        // A stale view disagreeing on one key is a genuine collision: two files.
        let dir = tempfile::tempdir().unwrap();
        let mut stable = view_pin(&stable_module, 11, "aaaaaaaa", 1, false);
        reback(&mut stable, &backing_file(&dir, "stable.so"));
        let mut stale = view_pin(&stale_module, 12, "aaaaaaaa", 1, false);
        reback(&mut stale, &backing_file(&dir, "stale.so"));
        let original = stable
            .attach_path_for(stable.pinned().next().unwrap().id)
            .unwrap();

        for sources in [vec![&stable, &stale], vec![&stale, &stable]] {
            let (rejected, skipped) = PinnedObjects::aggregate_views(sources);
            assert_eq!(rejected.pinned().count(), 0);
            assert_eq!(ambiguity_count(&skipped), 1, "{skipped:?}");
        }

        let (mut rebuilt, skipped) = PinnedObjects::aggregate_views([&stable]);
        assert!(skipped.is_empty(), "{skipped:?}");
        own_all_raws(&mut rebuilt);
        let (modules, collapsed, lost) =
            reconcile_scanned_modules(std::slice::from_ref(&stable_module), &mut rebuilt);
        assert_eq!((collapsed, lost.len()), (0, 0), "{lost:?}");
        let plan = crate::plan::build_from_reconciled_modules(&modules);
        assert_eq!(plan.slots.len(), 1);
        assert_eq!(
            rebuilt.attach_path_for(plan.slots[0].object).unwrap(),
            original,
            "the retry must reuse the originally opened stable fd"
        );
        assert!(
            rebuilt
                .id_for_scanned(&stable_module, stable_module.key, &stable_module.path)
                .is_some(),
            "the stable raw alias must be rebuilt"
        );
    }

    #[test]
    fn fresh_view_aggregation_recomputes_collision_evidence_from_survivors() {
        let key = ObjectKey {
            device: Device { major: 8, minor: 1 },
            inode: INODE,
        };
        let source = |view, mapping_mount_id| {
            let mut module = module(key);
            module.view = ProcessViewId::for_test(view);
            module.mount_namespace.inode = u64::from(view);
            view_pin(&module, mapping_mount_id, "aaaaaaaa", 1, false)
        };
        // Views colliding on one key are genuinely distinct files.
        let dir = tempfile::tempdir().unwrap();
        let mut stable = source(1, 11);
        reback(&mut stable, &backing_file(&dir, "stable.so"));
        let mut stale = source(2, 12);
        reback(&mut stale, &backing_file(&dir, "stale.so"));
        let mut remaining_collision = source(3, 13);
        reback(
            &mut remaining_collision,
            &backing_file(&dir, "remaining.so"),
        );

        let (_, initial) = PinnedObjects::aggregate_views([&stable, &stale]);
        assert_eq!(ambiguity_count(&initial), 1, "{initial:?}");

        let (restored, after_retirement) = PinnedObjects::aggregate_views([&stable]);
        assert_eq!(restored.pinned().count(), 1);
        assert_eq!(
            ambiguity_count(&after_retirement),
            0,
            "stale-view-caused collision evidence leaked into the retry"
        );

        let (still_rejected, remaining) =
            PinnedObjects::aggregate_views([&stable, &remaining_collision]);
        assert_eq!(still_rejected.pinned().count(), 0);
        assert_eq!(
            ambiguity_count(&remaining),
            1,
            "a collision between retained views must remain PARTIAL"
        );
    }

    #[test]
    fn fresh_view_aggregation_drops_retired_overlay_uncertainty_and_keeps_one_slot() {
        let stable_module = module(overlay(102));
        let stale_module = module(overlay(104));
        let stable = view_pin(&stable_module, 103, SHA, 1, true);
        let stale = view_pin(&stale_module, 105, SHA, 1, true);

        let (mut initial, mut initial_lost) = PinnedObjects::aggregate_views([&stable, &stale]);
        own_all_raws(&mut initial);
        let (modules, collapsed, lost) =
            reconcile_scanned_modules(&[stable_module.clone(), stale_module], &mut initial);
        initial_lost.extend(lost);
        assert_eq!(collapsed, 1);
        assert_eq!(
            crate::plan::build_from_reconciled_modules(&modules)
                .slots
                .len(),
            1
        );
        assert!(
            initial_lost
                .iter()
                .any(|skip| skip.reason.contains("cannot prove physical identity")),
            "{initial_lost:?}"
        );

        let (mut rebuilt, mut after_retirement) = PinnedObjects::aggregate_views([&stable]);
        own_all_raws(&mut rebuilt);
        let (modules, collapsed, lost) = reconcile_scanned_modules(&[stable_module], &mut rebuilt);
        after_retirement.extend(lost);
        assert_eq!(collapsed, 0);
        assert_eq!(
            crate::plan::build_from_reconciled_modules(&modules)
                .slots
                .len(),
            1
        );
        assert!(
            after_retirement
                .iter()
                .all(|skip| !skip.reason.contains("cannot prove physical identity")),
            "retired overlay uncertainty leaked into the retry: {after_retirement:?}"
        );
    }

    #[test]
    /// Controller ruling 11:38 (1): an unavailable pin failure never
    /// rejects a key group that already has a proven pin. The failed
    /// observation files its named skip; the proven peer stays pinned
    /// and admitted, with no ambiguity (ambiguity needs a proven
    /// collision).
    fn an_unavailable_identity_keeps_its_proven_peer_and_files_a_named_skip() {
        let key = ObjectKey {
            device: Device { major: 8, minor: 1 },
            inode: INODE,
        };
        for unavailable_first in [false, true] {
            let mut source = image_pins(&[(key, "aaaaaaaa", 1)]);
            let entry = source.by_id.pop_first().unwrap().1;
            let raw = entry.raw.clone();
            let mut pinned = PinnedObjects::empty();
            let mut skipped = Vec::new();
            if unavailable_first {
                record_scanned_candidate(
                    &mut pinned,
                    ProcessViewId::for_test(0),
                    raw.clone(),
                    Err(PinOutcome::Unproven {
                        cause: UnprovenCause::IdentityUnreadable,
                        reason: "mapping identity unavailable".to_string(),
                    }),
                    &mut skipped,
                    true,
                );
            }
            record_scanned_candidate(
                &mut pinned,
                ProcessViewId::for_test(0),
                raw.clone(),
                Ok(entry),
                &mut skipped,
                true,
            );
            if !unavailable_first {
                record_scanned_candidate(
                    &mut pinned,
                    ProcessViewId::for_test(0),
                    raw,
                    Err(PinOutcome::Unproven {
                        cause: UnprovenCause::IdentityUnreadable,
                        reason: "mapping identity unavailable".to_string(),
                    }),
                    &mut skipped,
                    true,
                );
            }
            assert_eq!(
                pinned.pinned().count(),
                1,
                "the proven peer survives the unavailable observation"
            );
            assert!(
                !pinned.rejects(key),
                "the key stays admitted without a proven collision"
            );
            let mut aggregate = PinnedObjects::empty();
            skipped.extend(aggregate.absorb(pinned));
            assert_eq!(aggregate.pinned().count(), 1);
            assert!(
                skipped
                    .iter()
                    .any(|skip| skip.reason.contains("mapping identity unavailable")),
                "the failed observation keeps its named skip: {skipped:?}"
            );
            assert!(
                skipped
                    .iter()
                    .all(|skip| !skip.reason.contains("physical identity is ambiguous")),
                "no ambiguity without a proven collision: {skipped:?}"
            );
        }
    }

    /// Twin (regression): a pin that fails for a view which died mid-pin
    /// is loss, not forgery evidence: it must not come back refused
    /// (refusals reject the whole key, silently dropping every live
    /// view's coverage of the file under churn).
    #[test]
    fn dead_view_pin_failure_is_not_a_refusal() {
        let mut child = std::process::Command::new("sleep")
            .arg("30")
            .spawn()
            .unwrap();
        let pid = child.id();
        let view = ProcessView::open(ProcessViewId::for_test(7), pid).unwrap();
        child.kill().unwrap();
        child.wait().unwrap();
        assert_eq!(
            view.original_exited(),
            Ok(true),
            "the fixture view died before its pin"
        );
        let key = ObjectKey {
            device: Device { major: 8, minor: 1 },
            inode: INODE,
        };
        let mut module = module(key);
        module.path = "/nonexistent-v072-gone-test/libnope.so".into();
        let raw = RawObjectInstance::scanned(&module, key, &module.path).unwrap();
        let mut mounts = MountTableCache::default();
        let mut budget = CaptureWorkBudget::default();
        let outcome = pin_scanned_object(
            &view,
            raw,
            None,
            None,
            &|_| Err("test pinned identity never runs on a failed open".into()),
            &mut mounts,
            &mut budget,
        );
        assert!(
            !matches!(outcome, Err(PinOutcome::Unproven { .. })),
            "a dead view's pin failure must not refuse (it would reject a live key): {:?}",
            outcome.as_ref().map(|_| ()),
        );
    }

    /// Twin (control): the same failing pin on a live view still
    /// refuses, preserving fail-closed behavior where forgery evidence
    /// is possible.
    #[test]
    fn live_view_pin_failure_still_refuses() {
        let view = ProcessView::open(ProcessViewId::for_test(7), std::process::id()).unwrap();
        let key = ObjectKey {
            device: Device { major: 8, minor: 1 },
            inode: INODE,
        };
        let mut module = module(key);
        module.path = "/nonexistent-v072-gone-test/libnope.so".into();
        let raw = RawObjectInstance::scanned(&module, key, &module.path).unwrap();
        let mut mounts = MountTableCache::default();
        let mut budget = CaptureWorkBudget::default();
        let outcome = pin_scanned_object(
            &view,
            raw,
            None,
            None,
            &|_| Err("test pinned identity never runs on a failed open".into()),
            &mut mounts,
            &mut budget,
        );
        assert!(
            matches!(outcome, Err(PinOutcome::Unproven { .. })),
            "a live view's pin failure must keep refusing: {:?}",
            outcome.as_ref().map(|_| ()),
        );
    }

    /// Twin (regression): a pin that fails only because the capture
    /// discovery budget is exhausted must wait for a fresh budget, like
    /// handle exhaustion does — never refuse (refusals reject the whole
    /// key, silently dropping every live view's coverage of the file
    /// under churn).
    /// Twin: a budget refusal against a zero cap is futile, not
    /// transient — no fresh pass can ever admit it — so it refuses
    /// (fail fast, named) instead of waiting forever in limbo.
    #[test]
    fn futile_zero_cap_budget_refusal_still_refuses() {
        let view = ProcessView::open(ProcessViewId::for_test(9), std::process::id()).unwrap();
        let (path, key) = maps_libc_line(std::process::id());
        let mut module = module(key);
        module.path = path;
        let raw = RawObjectInstance::scanned(&module, key, &module.path).unwrap();
        let mut mounts = MountTableCache::default();
        let mut budget = CaptureWorkBudget::with_work_ceiling(0);
        let outcome = pin_scanned_object(
            &view,
            raw,
            None,
            None,
            &|_| Err("test pinned identity never runs on a stopped budget".into()),
            &mut mounts,
            &mut budget,
        );
        assert!(
            matches!(outcome, Err(PinOutcome::Unproven { .. })),
            "a zero work cap can never heal, so it must refuse (fail fast): {:?}",
            outcome.as_ref().map(|_| ()),
        );
    }
