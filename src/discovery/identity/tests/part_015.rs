
    #[test]
    fn absorbing_reconciled_view_claims_remaps_their_capture_local_ids() {
        let real = |minor| ObjectKey {
            device: Device { major: 8, minor },
            inode: INODE + minor,
        };
        let first_module = module(real(1));
        let mut first = image_pins(&[(real(1), "aaaaaaaa", 1)]);
        own_all_raws(&mut first);
        reconcile_scanned_modules(std::slice::from_ref(&first_module), &mut first);

        let incoming_module = module(real(17));
        let mut incoming = image_pins(&[(real(17), "bbbbbbbb", 2)]);
        own_all_raws(&mut incoming);
        reconcile_scanned_modules(std::slice::from_ref(&incoming_module), &mut incoming);
        first.absorb(incoming);

        let incoming_id = first
            .pinned()
            .find(|pin| pin.key == real(17))
            .expect("incoming pin survives")
            .id;
        assert_eq!(
            first
                .view_claims(ProcessViewId::for_test(17))
                .expect("incoming view claims survive")
                .pins,
            vec![incoming_id, incoming_id],
            "ownership kept the incoming set's pre-absorb ID"
        );
    }

    #[test]
    fn absorbing_one_view_claims_twice_stacks_no_further_copies() {
        let real = |minor| ObjectKey {
            device: Device { major: 8, minor },
            inode: INODE + minor,
        };
        let first_module = module(real(1));
        let mut first = image_pins(&[(real(1), "aaaaaaaa", 1)]);
        reconcile_scanned_modules(std::slice::from_ref(&first_module), &mut first);

        let incoming_module = module(real(17));
        let mut incoming = image_pins(&[(real(17), "bbbbbbbb", 2)]);
        reconcile_scanned_modules(std::slice::from_ref(&incoming_module), &mut incoming);
        first.absorb(incoming.clone());
        let snapshot = |set: &PinnedObjects| {
            let claims = set
                .view_claims(ProcessViewId::for_test(17))
                .expect("incoming view claims survive");
            (
                claims.tables.clone(),
                claims.targets.clone(),
                claims.pins.clone(),
            )
        };
        let after_first = snapshot(&first);
        assert!(
            !after_first.0.is_empty() && !after_first.1.is_empty() && !after_first.2.is_empty(),
            "the first absorb files table, target and pin claims to compare against"
        );
        first.absorb(incoming);
        assert_eq!(
            snapshot(&first),
            after_first,
            "re-absorbing one pin set files no further claim copies"
        );
    }

    #[test]
    fn rejecting_a_late_collision_removes_stale_view_claims() {
        let key = ObjectKey {
            device: Device { major: 8, minor: 1 },
            inode: INODE,
        };
        let first_module = module(key);
        // A late collision is a genuinely different file disagreeing on one key.
        let dir = tempfile::tempdir().unwrap();
        let mut first = image_pins(&[(key, "aaaaaaaa", 1)]);
        reback(&mut first, &backing_file(&dir, "first.so"));
        own_all_raws(&mut first);
        reconcile_scanned_modules(std::slice::from_ref(&first_module), &mut first);

        let mut collision = image_pins(&[(key, "aaaaaaaa", 1)]);
        reback(&mut collision, &backing_file(&dir, "collision.so"));
        collision
            .by_id
            .values_mut()
            .next()
            .unwrap()
            .mapping
            .mount_id += 1;
        first.absorb(collision);

        let claims = first
            .view_claims(first_module.view)
            .expect("the accepted view remains represented");
        assert!(claims.tables.is_empty(), "stale table IDs: {claims:?}");
        assert!(claims.targets.is_empty(), "stale target IDs: {claims:?}");
        assert!(claims.pins.is_empty(), "stale pin IDs: {claims:?}");
    }

    /// Fixture pins bypass `record_scanned_candidate`, which attaches raw
    /// ownership at pin time in production. Restore the production shape so
    /// the cycle below exercises states real scans can reach.
    fn assert_pins_consistent(step: &str, pins: &PinnedObjects) {
        let by_id: BTreeSet<_> = pins.by_id.keys().copied().collect();
        let mut claimed = BTreeSet::new();
        for claims in pins.ownership.values() {
            claimed.extend(claims.tables.iter().copied());
            claimed.extend(claims.targets.iter().map(|(id, _)| *id));
            claimed.extend(claims.pins.iter().copied());
        }
        for id in &claimed {
            assert!(
                by_id.contains(id),
                "[{step}] claimed id {id:?} missing from by_id"
            );
        }
        for (raw, id) in &pins.raw_to_id {
            assert!(
                by_id.contains(id),
                "raw {raw:?} maps to an id missing from by_id: {id:?}"
            );
        }
        for raws in pins.raw_ownership.values() {
            for raw in raws {
                assert!(
                    pins.raw_to_id.contains_key(raw),
                    "owned raw {raw:?} missing from raw_to_id"
                );
            }
        }
        let manifest_backed: BTreeSet<_> = pins
            .raw_to_id
            .iter()
            .filter_map(|(raw, id)| raw.mount_namespace.is_none().then_some(*id))
            .collect();
        for id in by_id {
            assert!(
                claimed.contains(&id) || manifest_backed.contains(&id),
                "by_id id {id:?} is neither claimed nor manifest-backed"
            );
        }
    }

    /// MED-4: `replace_view_pins` retains `by_id` by surviving raws, so any
    /// raw-ownership gap would strand dangling claim ids (and stale owned
    /// raws). Production scans always attach raw ownership at pin time, but
    /// the replace path must not trust that: it scrubs both maps for ids its
    /// retain drops, mirroring `remove_view`.
    #[test]
    fn replace_absorb_remove_cycles_keep_claims_and_pins_consistent() {
        let real = |minor| ObjectKey {
            device: Device { major: 8, minor },
            inode: INODE + minor,
        };
        let first_module = module(real(1));
        let mut pins = image_pins(&[(real(1), "aaaaaaaa", 1)]);
        own_all_raws(&mut pins);
        reconcile_scanned_modules(std::slice::from_ref(&first_module), &mut pins);
        assert_pins_consistent("reconcile", &pins);

        let second_module = module(real(17));
        let mut incoming = image_pins(&[(real(17), "bbbbbbbb", 2)]);
        own_all_raws(&mut incoming);
        reconcile_scanned_modules(std::slice::from_ref(&second_module), &mut incoming);
        pins.absorb(incoming);
        assert_pins_consistent("absorb", &pins);

        let mut rescan = image_pins(&[(real(1), "aaaaaaaa", 1)]);
        own_all_raws(&mut rescan);
        reconcile_scanned_modules(std::slice::from_ref(&first_module), &mut rescan);
        pins.replace_view_pins_proven(
            first_module.view,
            rescan,
            &[],
            RetirementProof::IdentityChanged,
        );
        assert_pins_consistent("replace", &pins);

        // The gap shape: raw ownership lost while claims survive (never from
        // production scans, but the replace path must survive it anyway).
        // View 17 keeps its claims while its id loses every owned raw.
        pins.raw_ownership.clear();
        pins.replace_view_pins_proven(
            first_module.view,
            PinnedObjects::empty(),
            &[],
            RetirementProof::IdentityChanged,
        );
        assert_pins_consistent("replace-after-gap", &pins);
        assert!(
            pins.by_id.is_empty() && pins.raw_to_id.is_empty(),
            "unowned pins are collected, not stranded"
        );

        pins.retire_view_only_if_proven_gone(second_module.view, RetirementProof::Exited);
        assert_pins_consistent("remove", &pins);
    }

    /// C1b: only a key naming exactly one proven opened object may match a
    /// sweep. Rejected keys never do; one file seen through two mounts does,
    /// and every name of a file the kernel says is one.
    #[test]
    fn sweep_match_keys_name_exactly_one_proven_object() {
        let plain = pin_set(&[(overlay(1), SHA, 1)], false);
        let keys: Vec<ObjectKey> = plain.sweep_match_keys().into_keys().collect();
        assert_eq!(keys, vec![overlay(1)]);

        let_kernel_say_for_test(ScriptedAnswer::OneFile);
        let mut collapsed = pins(&[
            (overlay(1), SHA, 1),
            (overlay(2), SHA, 1),
            (overlay(3), "cc", 9),
        ]);
        let (count, _) = fold_same_kernel_files(&mut collapsed);
        assert_eq!(count, 1);
        let keys: Vec<ObjectKey> = collapsed.sweep_match_keys().into_keys().collect();
        assert_eq!(
            keys,
            vec![overlay(1), overlay(2), overlay(3)],
            "both names of the one file match"
        );

        let key = overlay(1);
        let view = |id: u32, mount: u64, overlay: bool| {
            let mut scanned = module(key);
            scanned.view = ProcessViewId::for_test(id);
            scanned.mount_namespace.inode = u64::from(id) + 100;
            view_pin(&scanned, mount, SHA, 1, overlay)
        };
        let dir = tempfile::tempdir().unwrap();

        // One kernel file through two mounts: the same-open-file proof.
        let shared = backing_file(&dir, "shared.so");
        let mut first = view(1, 11, false);
        reback(&mut first, &shared);
        let mut second = view(2, 12, false);
        reback(&mut second, &shared);
        let (merged, skipped) = PinnedObjects::aggregate_views([&first, &second]);
        assert!(skipped.is_empty(), "{skipped:?}");
        assert_eq!(merged.sweep_match_keys().len(), 1);

        // Two kernel files under one key on overlay: both are held, and the key
        // names none of them.
        let_kernel_say_for_test(ScriptedAnswer::Apart);
        let mut left = view(3, 13, true);
        reback(&mut left, &backing_file(&dir, "left.so"));
        let mut right = view(4, 14, true);
        reback(&mut right, &backing_file(&dir, "right.so"));
        let (aliased, _) = PinnedObjects::aggregate_views([&left, &right]);
        assert_eq!(aliased.pinned().count(), 2);
        assert!(aliased.sweep_match_keys().is_empty());

        // Two kernel files under one key off overlay: rejected.
        let mut one = view(5, 15, false);
        reback(&mut one, &backing_file(&dir, "one.so"));
        let mut two = view(6, 16, false);
        reback(&mut two, &backing_file(&dir, "two.so"));
        let (rejected, _) = PinnedObjects::aggregate_views([&one, &two]);
        assert!(rejected.rejects(key));
        assert!(rejected.sweep_match_keys().is_empty());
    }

    /// C1b defense in depth: `reject_key` drops a rejected key's raw
    /// aliases and insertion never files one key under two objects, so
    /// these states are unreachable through the public API today. The
    /// sweep-match filter must still fail closed on each of them by
    /// itself, never relying on those invariants.
    #[test]
    fn sweep_match_keys_fail_closed_on_states_the_invariants_forbid() {
        let id_of = |pins: &PinnedObjects, key: ObjectKey| {
            pins.raw_to_id
                .iter()
                .find_map(|(raw, id)| (raw.key == key).then_some(*id))
                .expect("a raw alias under the key")
        };
        let alias_raw = |pins: &PinnedObjects, key: ObjectKey| {
            let (raw, _) = pins.raw_to_id.first_key_value().expect("one scan raw");
            RawObjectInstance { key, ..raw.clone() }
        };

        // One key filed under two objects.
        let mut two_objects = pin_set(&[(overlay(1), SHA, 1), (overlay(2), "bb", 2)], false);
        assert_eq!(two_objects.sweep_match_keys().len(), 2);
        let other = id_of(&two_objects, overlay(2));
        let raw = alias_raw(&two_objects, overlay(1));
        let raw = RawObjectInstance {
            path: format!("{}.second", raw.path),
            ..raw
        };
        two_objects.raw_to_id.insert(raw, other);
        // overlay(2)'s object is now filed under two keys as well.
        assert!(
            two_objects.sweep_match_keys().is_empty(),
            "a key naming two objects never matches"
        );

        // One object filed under a second key (not collapsed): neither key.
        let mut aliased = pin_set(&[(overlay(1), SHA, 1)], false);
        let id = id_of(&aliased, overlay(1));
        let raw = alias_raw(&aliased, overlay(5));
        aliased.raw_to_id.insert(raw, id);
        assert!(
            aliased.sweep_match_keys().is_empty(),
            "an object aliased under another key matches under neither"
        );

        // A rejected key whose raw alias was (wrongly) left behind.
        let mut rejected = pin_set(&[(overlay(1), SHA, 1)], false);
        rejected.rejected_keys.insert(overlay(1));
        assert!(
            rejected.sweep_match_keys().is_empty(),
            "a rejected key never matches"
        );
    }

    /// The held side of the C1b comparison is the kernel's `vm_file` of a
    /// self-mapping, never `fstat`: with the privilege it equals the
    /// `map_files` identity of any other mapping of the same file (on
    /// btrfs `fstat` agrees too; on pre-6.8 overlayfs it would not, which
    /// is why it is not used); without it, both sides fail closed.
    #[test]
    fn a_key_is_its_files_identity_only_on_an_allowlisted_filesystem() {
        let key = ObjectKey {
            device: Device { major: 8, minor: 1 },
            inode: 42,
        };
        let on = |identity, fs_magic| MappedFile { identity, fs_magic }.key_is_identity(key);
        let same = StatFileId::from_word(libc::makedev(8, 1), 42, None);
        // ext2/3/4, XFS, squashfs, EROFS: exactly the allowlist.
        for magic in [0xef53, 0x5846_5342, 0x7371_7368, 0xe0f5_e1e2] {
            assert!(on(same, Some(magic)), "{magic:#x}");
        }
        // tmpfs (wrapping 32-bit inode numbers without inode64), btrfs,
        // overlayfs, bcachefs, FUSE, NFS, an unknown and an unread magic
        // always prove per range.
        for magic in [
            Some(0x0102_1994),
            Some(0x9123_683e),
            Some(0x794c_7630),
            Some(0xca45_1a4e),
            Some(0x6573_5546),
            Some(0x6969),
            Some(0x1234_5678),
            None,
        ] {
            assert!(!on(same, magic), "{magic:?}");
        }
        // The identity must be the key: another device or inode proves.
        assert!(!on(StatFileId::from_word(37, 42, None), Some(0xef53)));
        assert!(!on(
            StatFileId::from_word(libc::makedev(8, 1), 43, None),
            Some(0xef53)
        ));
    }

    #[test]
    fn retained_mapped_identity_keeps_the_original_file_and_rejects_changes() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("held.so");
        let other = dir.path().join("other.so");
        std::fs::write(&path, "same bytes").unwrap();
        std::fs::copy(&path, &other).unwrap();
        let mut pins = test_fixture::real_scan_pin(&path, None, 1, "digest");
        let entry = pins.by_id.values_mut().next().unwrap();
        // Script only the privileged calibration result. Its device differs
        // from fstat, ensuring reuse returns that proof, not a new identity
        // invented from a path, raw maps key or the lookup metadata.
        let calibrated = MappedFile {
            identity: StatFileId::from_word(37, 9, None),
            fs_magic: Some(0x9123_683e),
        };
        entry.mapped = Some(calibrated);
        let original = Arc::downgrade(entry.file.arc());
        let id = pins.by_id.keys().next().copied().unwrap();
        let target = pins.retain_inventory_target(id).unwrap();
        let snapshot = RetainedMappedIdentities::from_targets([&target, &target]);
        assert_eq!(snapshot.files.len(), 1, "aliases share one retained proof");
        drop(target);
        drop(pins);
        assert!(original.upgrade().is_some(), "the original Arc stays held");

        let reopened = std::fs::File::open(&path).unwrap();
        assert_eq!(snapshot.identity_for(&reopened), Some(calibrated));
        assert_eq!(
            snapshot.identity_for(&std::fs::File::open(&other).unwrap()),
            None
        );
        // The held inode changes through a second open descriptor.
        let writer = std::fs::OpenOptions::new()
            .write(true)
            .open(format!("/proc/self/fd/{}", reopened.as_raw_fd()))
            .unwrap();
        writer.set_len(32).unwrap();
        assert_eq!(snapshot.identity_for(&reopened), None);
        std::fs::rename(&other, &path).unwrap();
        assert_eq!(
            snapshot.identity_for(&std::fs::File::open(&path).unwrap()),
            None
        );
        drop(snapshot);
        assert!(original.upgrade().is_none());
    }

    #[test]
    fn retained_mapped_identity_refuses_overlay_unknown_and_unproved_files() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("held.so");
        std::fs::write(&path, "provider").unwrap();
        let mut pins = test_fixture::real_scan_pin(&path, None, 1, "digest");
        let id = pins.by_id.keys().next().copied().unwrap();
        let file = std::fs::File::open(&path).unwrap();
        for (magic, overlay, expected) in [
            (Some(0xef53), false, true),
            (Some(0x9123_683e), false, true),
            (Some(0xef53), true, false),
            (Some(0x794c_7630), false, false),
            (Some(0x0102_1994), false, false),
            (Some(0x6573_5546), false, false),
            (Some(0x1234_5678), false, false),
            (None, false, false),
        ] {
            let entry = pins.by_id.get_mut(&id).unwrap();
            entry.mapped = Some(MappedFile {
                identity: StatFileId::from_word(37, 9, None),
                fs_magic: magic,
            });
            entry.overlay = overlay;
            let target = pins.retain_inventory_target(id).unwrap();
            let snapshot = RetainedMappedIdentities::from_targets([&target]);
            assert_eq!(
                snapshot.identity_for(&file).is_some(),
                expected,
                "{magic:?}, overlay={overlay}"
            );
        }
        pins.by_id.get_mut(&id).unwrap().mapped = None;
        let target = pins.retain_inventory_target(id).unwrap();
        assert!(
            RetainedMappedIdentities::from_targets([&target])
                .files
                .is_empty()
        );
    }

    /// A scan and another reading give one file two keys. It is one file for
    /// every question also when it was touched between the two readings.
    #[test]
    fn a_file_touched_between_two_readings_is_one_file_under_both_keys() {
        use super::test_fixture::{
            FakeSelfMappingProbe, PATH, SHA, backing_file, manifest_pin, overlay, reback, repath_single_pin,
            split_prearm_pin, split_scan_pin,
        };
        let (fd_key, maps_key) = (overlay(41), overlay(21));
        let dir = tempfile::tempdir().unwrap();
        let file = backing_file(&dir, "provider.so");
        let both = |mut second: PinnedObjects| {
            let mut pins = split_scan_pin(maps_key, fd_key, SHA, 1);
            reback(&mut pins, &file);
            reback(&mut second, &file);
            assert!(pins.absorb(second).is_empty());
            let ids: Vec<_> = pins.pinned().map(|it| it.id).collect();
            assert_eq!(ids.len(), 2);
            (pins, ids[0], ids[1])
        };
        for time in [1, 2] {
            let (mut pins, scan, prearm) = both(split_prearm_pin(fd_key, maps_key, SHA, time));
            assert_eq!(pins.note_owner_groups(fd_key).len(), 1, "{time}");
            assert_eq!(pins.split_proof_target(prearm, &[scan]), Some(scan), "{time}");
            assert_eq!(pins.resolve_exact_note_target(fd_key, &[prearm]), Some(prearm), "{time}");
            let at = |id, offset| BTreeSet::from([(id, offset)]);
            assert!(pins.exactly_same_targets(&at(scan, 8), &pins, &at(prearm, 8)), "{time}");
            assert!(pins.shares_targets(&at(scan, 8), &pins, &at(prearm, 8)), "{time}");
            assert!(!pins.shares_targets(&at(scan, 8), &pins, &at(prearm, 9)), "{time}");
            pins.refile_split_prearm_alias(PATH);
            assert_eq!(pins.pinned().map(|it| it.id).collect::<Vec<_>>(), [scan], "{time}");

            let (mut pins, scan, _) = both(manifest_pin(fd_key, SHA, time));
            let probe = FakeSelfMappingProbe::new(true, Some(maps_key));
            let mut budget = crate::discovery::scan::CaptureWorkBudget::default();
            pins.refile_split_manifest_alias(maps_key, PATH, &mut budget, &probe);
            assert_eq!(pins.pinned().map(|it| it.id).collect::<Vec<_>>(), [scan], "{time}");

            // A learned file whose number names two objects.
            let mut pins = split_prearm_pin(fd_key, maps_key, SHA, 1);
            reback(&mut pins, &file);
            let mut second = split_scan_pin(maps_key, fd_key, SHA, 1);
            reback(&mut second, &file);
            assert!(pins.absorb(second).is_empty());
            let mut late = split_prearm_pin(fd_key, maps_key, SHA, time);
            reback(&mut late, &file);
            repath_single_pin(&mut late, "/lib/other-path.so");
            for entry in late.by_id.values_mut() {
                entry.probed_maps_key = None;
            }
            assert!(pins.absorb(late).is_empty());
            let named = pins.pinned().find(|it| it.key == fd_key).unwrap().id;
            assert_eq!(pins.live_note_owners(fd_key).len(), 2, "{time}");
            assert_eq!(pins.note_owner_groups(fd_key).len(), 1, "{time}");
            assert_eq!(pins.resolve_exact_note_target(fd_key, &[named]), Some(named), "{time}");
        }
    }
