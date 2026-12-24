
    #[test]
    fn retained_mount_table_controls_manifest_mapping_identity() {
        let file = open_object(Path::new("/bin/sh")).unwrap();
        let observer =
            identity_of_manifest(&file, None, &mut CaptureWorkBudget::default()).unwrap();
        let target_major = observer.device_major.saturating_add(1);
        let target_minor = observer.device_minor.saturating_add(1);
        let target_mountinfo = format!(
            "{} 1 {target_major}:{target_minor} / /target rw - ext4 /dev/target rw\n",
            observer.mount_id
        );

        let retained = identity_of_manifest(
            &file,
            Some(&target_mountinfo),
            &mut CaptureWorkBudget::default(),
        )
        .unwrap();
        assert_eq!(retained.mount_id, observer.mount_id);
        assert_eq!(
            (retained.device_major, retained.device_minor),
            (target_major, target_minor),
            "manifest identity must use the retained view table, not observer mountinfo"
        );
        assert_eq!(retained.inode, observer.inode);
    }

    #[test]
    fn raw_grouping_normalizes_path_aliases_but_keeps_mount_namespaces_distinct() {
        let key = overlay(102);
        let mut plain = module(key);
        plain.path = "/usr/lib/softhsm/libsofthsm2.so".into();
        let mut alias = plain.clone();
        alias.path = "/usr/lib/./softhsm/../softhsm/libsofthsm2.so".into();
        assert_eq!(
            RawObjectInstance::scanned(&plain, key, &plain.path),
            RawObjectInstance::scanned(&alias, key, &alias.path)
        );

        alias.mount_namespace.inode += 1;
        assert_ne!(
            RawObjectInstance::scanned(&plain, key, &plain.path),
            RawObjectInstance::scanned(&alias, key, &alias.path)
        );
    }

    #[test]
    fn absorbing_same_open_file_once_rejected_as_incomparable_merges() {
        // Both fixtures open /dev/null: one kernel file seen through two mount
        // tables is the cross-namespace shape, so it merges. The genuine
        // collision assertions this test used to carry moved to
        // absorbing_same_key_distinct_files_still_rejects_the_collision_group.
        let key = ObjectKey {
            device: Device { major: 8, minor: 1 },
            inode: INODE,
        };
        let mut first = image_pins(&[(key, "aaaaaaaa", 1)]);
        let mut second = image_pins(&[(key, "aaaaaaaa", 1)]);
        second.by_id.values_mut().next().unwrap().mapping.mount_id += 1;

        let skipped = first.absorb(second);

        assert_eq!(first.pinned().count(), 1, "{skipped:?}");
        assert!(skipped.is_empty(), "{skipped:?}");
    }

    #[test]
    fn absorbing_same_open_file_across_mount_namespaces_merges() {
        let key = ObjectKey {
            device: Device { major: 8, minor: 1 },
            inode: INODE,
        };
        let dir = tempfile::tempdir().unwrap();
        // Two mount tables, one kernel file: each view opened the same path.
        let first_file = backing_file(&dir, "provider.so");
        let second_file = Arc::new(std::fs::File::open(dir.path().join("provider.so")).unwrap());
        let mut first = image_pins(&[(key, "aaaaaaaa", 1)]);
        reback(&mut first, &first_file);
        let mut second = image_pins(&[(key, "aaaaaaaa", 1)]);
        reback(&mut second, &second_file);
        second.by_id.values_mut().next().unwrap().mapping.mount_id += 1;

        let skipped = first.absorb(second);

        assert_eq!(first.pinned().count(), 1, "{skipped:?}");
        assert!(skipped.is_empty(), "{skipped:?}");
    }

    /// A same-file merge preserves the dropped entry's pin-time maps
    /// rendering on the kept entry: one file in one mount renders one way,
    /// so the proof stays true for the kept fd and the split re-filing
    /// reads it there.
    #[test]
    fn absorbing_same_file_preserves_the_probed_maps_rendering() {
        use super::test_fixture::{PATH, SHA, manifest_pin, overlay, split_prearm_pin};
        let fd_key = overlay(41);
        let maps_key = overlay(21);
        let mut kept = manifest_pin(fd_key, SHA, 1);
        let id = kept.id_for_manifest(fd_key, PATH).unwrap();
        assert!(
            !kept.object_matches_key(
                id,
                maps_key.device.major,
                maps_key.device.minor,
                maps_key.inode
            ),
            "no maps rendering before the merge"
        );
        let incoming = split_prearm_pin(fd_key, maps_key, SHA, 1);
        assert!(kept.absorb(incoming).is_empty());
        assert!(
            kept.object_matches_key(
                id,
                maps_key.device.major,
                maps_key.device.minor,
                maps_key.inode
            ),
            "the kept entry answers the proved maps rendering after the merge"
        );
    }

    /// A late same-file scan pin joins its split pre-arm object at absorb
    /// (run-tree learned shapes on pre-6.8 overlayfs): the pre-arm entry
    /// carries the pin-time maps proof, so the scan's maps key merges into
    /// the kept object instead of minting a second one — which re-keyed the
    /// provider mid-run, retired every attached slot and opened a ~1 s
    /// probe outage while workers kept calling.
    #[test]
    fn absorbing_split_scan_pin_merges_into_probed_prearm_object() {
        use super::test_fixture::{
            PATH, SHA, backing_file, overlay, reback, split_prearm_pin, split_scan_pin,
        };
        let fd_key = overlay(41);
        let maps_key = overlay(21);
        let dir = tempfile::tempdir().unwrap();
        let file = backing_file(&dir, "provider.so");
        let mut kept = split_prearm_pin(fd_key, maps_key, SHA, 1);
        reback(&mut kept, &file);
        let id = kept
            .id_for_prearm(fd_key, PATH)
            .expect("pre-arm files under the fd key");
        let mut scan = split_scan_pin(maps_key, fd_key, SHA, 1);
        reback(&mut scan, &file);
        let skipped = kept.absorb(scan);
        assert!(
            skipped.is_empty(),
            "proved same-file merge files no skip: {skipped:?}"
        );
        assert_eq!(
            kept.pinned().count(),
            1,
            "one file stays one object across the split"
        );
        assert_eq!(
            kept.id_for_prearm(fd_key, PATH),
            Some(id),
            "the fd key still routes to the kept object"
        );
        assert!(
            kept.raw_keys_for(id).contains(&maps_key),
            "the maps domain resolves on the kept object"
        );
        assert_eq!(
            kept.summary(id).map(|pin| pin.key),
            Some(maps_key),
            "the entry re-keys with its raw: retargeting and merges read maps-canonical"
        );
    }

    /// The same for a file that a manifest names. A second object for it
    /// would fail every later candidate: "candidate contains the same exact
    /// provider more than once".
    #[test]
    fn a_scan_joins_the_manifest_object_only_with_the_proof_of_its_maps_key() {
        use super::test_fixture::{
            PATH, SHA, backing_file, manifest_pin, overlay, reback, split_scan_pin,
        };
        let (fd_key, maps_key) = (overlay(41), overlay(21));
        let dir = tempfile::tempdir().unwrap();
        let file = backing_file(&dir, "provider.so");
        let other = backing_file(&dir, "same-bytes.so");
        for (proven, scanned, count) in [
            (Some(maps_key), &file, 1),
            (Some(overlay(22)), &file, 2),
            (None, &file, 2),
            (Some(maps_key), &other, 2),
        ] {
            let mut kept = manifest_pin(fd_key, SHA, 1);
            reback(&mut kept, &file);
            let id = kept.id_for_manifest(fd_key, PATH).unwrap();
            kept.by_id.get_mut(&id).unwrap().probed_maps_key = proven;
            let before = RetainedInventoryTarget {
                entry: kept.by_id[&id].clone(),
                changed: std::cell::Cell::new(false),
            };
            let mut scan = split_scan_pin(maps_key, fd_key, SHA, 1);
            reback(&mut scan, scanned);
            if !std::sync::Arc::ptr_eq(scanned, &file) {
                for entry in scan.by_id.values_mut() {
                    entry.mapping.mount_id += 1;
                }
            }
            assert!(kept.absorb(scan).is_empty());
            assert_eq!(kept.pinned().count(), count, "{proven:?}");
            assert_eq!(kept.id_for_manifest(fd_key, PATH), Some(id));
            let key = if count == 1 { maps_key } else { fd_key };
            assert_eq!(kept.summary(id).unwrap().key, key);
            // Hooks that hold the file from before still belong to it.
            let named = |key: ObjectKey| {
                before.matches_key((key.device.major, key.device.minor), key.inode)
            };
            assert!(named(key));
            assert_eq!(named(maps_key), proven == Some(maps_key));
        }
    }

    /// Characterization twin: a different file under the same maps device
    /// keeps today's behavior — two objects, no join. The split merge must
    /// never fire on the device or the digest alone.
    #[test]
    fn absorbing_split_scan_pin_for_a_different_file_keeps_two_objects() {
        use super::test_fixture::{
            INODE, SHA, backing_file, overlay, reback, split_prearm_pin, split_scan_pin,
        };
        let fd_key = overlay(41);
        let maps_key = overlay(21);
        let dir = tempfile::tempdir().unwrap();
        let file = backing_file(&dir, "provider.so");
        let other = backing_file(&dir, "other.so");
        let mut kept = split_prearm_pin(fd_key, maps_key, SHA, 1);
        reback(&mut kept, &file);
        // Same bytes, same maps device, but its own inode under both the
        // maps rendering and the opened fd.
        let other_inode = INODE + 1;
        let other_maps_key = scopekit_procfs::maps::ObjectKey {
            device: maps_key.device,
            inode: other_inode,
        };
        let other_fd_key = scopekit_procfs::maps::ObjectKey {
            device: fd_key.device,
            inode: other_inode,
        };
        let mut scan = split_scan_pin(other_maps_key, other_fd_key, SHA, 1);
        reback(&mut scan, &other);
        let skipped = kept.absorb(scan);
        assert!(
            skipped.is_empty(),
            "a clean split files no skip: {skipped:?}"
        );
        assert_eq!(
            kept.pinned().count(),
            2,
            "distinct files never join across the split"
        );
    }

    /// Guard twin (F1): same proved maps key, distinct file — the
    /// `ordinary_identity_equal` conjunct must refuse the join. Without it
    /// the arm would alias two overlay instances rendering one key.
    #[test]
    fn absorbing_split_scan_pin_with_same_maps_key_but_different_file_keeps_two_objects() {
        use super::test_fixture::{
            INODE, PATH, SHA, backing_file, overlay, reback, split_prearm_pin, split_scan_pin,
        };
        let fd_key = overlay(41);
        let maps_key = overlay(21);
        let dir = tempfile::tempdir().unwrap();
        let file = backing_file(&dir, "provider.so");
        let other = backing_file(&dir, "other.so");
        let mut kept = split_prearm_pin(fd_key, maps_key, SHA, 1);
        reback(&mut kept, &file);
        let kept_id = kept
            .id_for_prearm(fd_key, PATH)
            .expect("pre-arm files under the fd key");
        // Same maps key as the kept proof, but a different kernel file
        // (own inode under the opened fd, same bytes).
        let other_fd_key = scopekit_procfs::maps::ObjectKey {
            device: fd_key.device,
            inode: INODE + 1,
        };
        let mut scan = split_scan_pin(maps_key, other_fd_key, SHA, 1);
        reback(&mut scan, &other);
        let skipped = kept.absorb(scan);
        assert!(
            skipped.is_empty(),
            "a clean split files no skip: {skipped:?}"
        );
        assert_eq!(
            kept.pinned().count(),
            2,
            "distinct files never join even under one proved maps key"
        );
        assert_eq!(
            kept.summary(kept_id).map(|pin| pin.key),
            Some(fd_key),
            "the kept entry stays fd-keyed when identity refuses"
        );
    }

    /// Guard twin: same proved maps key and same file, but a different
    /// digest — the digest conjunct must refuse the join.
    #[test]
    fn absorbing_split_scan_pin_with_same_maps_key_but_different_digest_keeps_two_objects() {
        use super::test_fixture::{
            PATH, SHA, backing_file, overlay, reback, split_prearm_pin, split_scan_pin,
        };
        let fd_key = overlay(41);
        let maps_key = overlay(21);
        let dir = tempfile::tempdir().unwrap();
        let file = backing_file(&dir, "provider.so");
        let mut kept = split_prearm_pin(fd_key, maps_key, SHA, 1);
        reback(&mut kept, &file);
        let kept_id = kept
            .id_for_prearm(fd_key, PATH)
            .expect("pre-arm files under the fd key");
        let mut scan = split_scan_pin(maps_key, fd_key, "deadbeef", 1);
        reback(&mut scan, &file);
        let skipped = kept.absorb(scan);
        assert!(
            skipped.is_empty(),
            "a clean split files no skip: {skipped:?}"
        );
        assert_eq!(
            kept.pinned().count(),
            2,
            "a digest mismatch never joins even under one proved maps key"
        );
        assert_eq!(
            kept.summary(kept_id).map(|pin| pin.key),
            Some(fd_key),
            "the kept entry stays fd-keyed when the digest refuses"
        );
    }

    /// Guard twin: same proved maps key and same file, but a different pin
    /// (ctime) — the pin conjunct must refuse the join.
    #[test]
    fn absorbing_split_scan_pin_with_same_maps_key_but_different_pin_keeps_two_objects() {
        use super::test_fixture::{
            PATH, SHA, backing_file, overlay, reback, split_prearm_pin, split_scan_pin,
        };
        let fd_key = overlay(41);
        let maps_key = overlay(21);
        let dir = tempfile::tempdir().unwrap();
        let file = backing_file(&dir, "provider.so");
        let mut kept = split_prearm_pin(fd_key, maps_key, SHA, 1);
        reback(&mut kept, &file);
        let kept_id = kept
            .id_for_prearm(fd_key, PATH)
            .expect("pre-arm files under the fd key");
        let mut scan = split_scan_pin(maps_key, fd_key, SHA, 2);
        reback(&mut scan, &file);
        let skipped = kept.absorb(scan);
        assert!(
            skipped.is_empty(),
            "a clean split files no skip: {skipped:?}"
        );
        assert_eq!(
            kept.pinned().count(),
            2,
            "a pin mismatch never joins even under one proved maps key"
        );
        assert_eq!(
            kept.summary(kept_id).map(|pin| pin.key),
            Some(fd_key),
            "the kept entry stays fd-keyed when the pin refuses"
        );
    }

    /// Guard twin: same proved maps key and same file, but a different
    /// held-fd device — the fd_dev conjunct must refuse the join.
    #[test]
    fn absorbing_split_scan_pin_with_same_maps_key_but_different_fd_dev_keeps_two_objects() {
        use super::test_fixture::{
            PATH, SHA, backing_file, overlay, reback, split_prearm_pin, split_scan_pin,
        };
        let fd_key = overlay(41);
        let maps_key = overlay(21);
        let dir = tempfile::tempdir().unwrap();
        let file = backing_file(&dir, "provider.so");
        let mut kept = split_prearm_pin(fd_key, maps_key, SHA, 1);
        reback(&mut kept, &file);
        let kept_id = kept
            .id_for_prearm(fd_key, PATH)
            .expect("pre-arm files under the fd key");
        let mut scan = split_scan_pin(maps_key, fd_key, SHA, 1);
        reback(&mut scan, &file);
        for entry in scan.by_id.values_mut() {
            entry.fd_dev = entry.fd_dev.wrapping_add(1);
        }
        let skipped = kept.absorb(scan);
        assert!(
            skipped.is_empty(),
            "a clean split files no skip: {skipped:?}"
        );
        assert_eq!(
            kept.pinned().count(),
            2,
            "an fd_dev mismatch never joins even under one proved maps key"
        );
        assert_eq!(
            kept.summary(kept_id).map(|pin| pin.key),
            Some(fd_key),
            "the kept entry stays fd-keyed when fd_dev refuses"
        );
    }

    /// Ambiguity twin: two pre-arm entries proving the same maps key for
    /// the same file — the exactly-one-match arm must abstain and keep
    /// the split (fail closed), filing the scan as a third object.
    #[test]
    fn absorbing_split_scan_pin_with_two_matching_prearm_entries_keeps_split() {
        use super::test_fixture::{
            SHA, backing_file, overlay, reback, split_prearm_pin, split_scan_pin,
        };
        let fd_key = overlay(41);
        let other_fd_key = overlay(42);
        let maps_key = overlay(21);
        let dir = tempfile::tempdir().unwrap();
        let file = backing_file(&dir, "provider.so");
        let mut kept = split_prearm_pin(fd_key, maps_key, SHA, 1);
        reback(&mut kept, &file);
        let mut second = split_prearm_pin(other_fd_key, maps_key, SHA, 1);
        reback(&mut second, &file);
        // Same complete opened-file identity as the first pre-arm entry
        // (same mapping, pin, digest, device): both prove the maps key
        // for the scan, so the arm faces genuine ambiguity.
        for entry in second.by_id.values_mut() {
            entry.mapping.device_major = fd_key.device.major;
            entry.mapping.device_minor = fd_key.device.minor;
            entry.mapping.inode = fd_key.inode;
        }
        assert!(
            kept.absorb(second).is_empty(),
            "two fd keys file two pre-arm objects"
        );
        assert_eq!(kept.pinned().count(), 2, "two proved pre-arm entries");
        let mut scan = split_scan_pin(maps_key, fd_key, SHA, 1);
        reback(&mut scan, &file);
        let skipped = kept.absorb(scan);
        assert!(
            skipped.is_empty(),
            "ambiguity falls through to the split, filing no skip: {skipped:?}"
        );
        assert_eq!(
            kept.pinned().count(),
            3,
            "ambiguous proofs never join: the scan files beside both"
        );
    }

    /// Idempotency twin (B1): after the split merge, re-absorbing the
    /// same pre-arm pin and re-filing must leave one object with one
    /// pre-arm raw per path. Live learned staging re-absorbs pinned
    /// pre-arm pins on every candidate; a second pre-arm raw would make
    /// the refile refuse the repair.
    #[test]
    fn absorbing_split_merge_reabsorbs_prearm_idempotently() {
        use super::test_fixture::{
            PATH, SHA, backing_file, overlay, reback, split_prearm_pin, split_scan_pin,
        };
        let fd_key = overlay(41);
        let maps_key = overlay(21);
        let dir = tempfile::tempdir().unwrap();
        let file = backing_file(&dir, "provider.so");
        let mut kept = split_prearm_pin(fd_key, maps_key, SHA, 1);
        reback(&mut kept, &file);
        let id = kept
            .id_for_prearm(fd_key, PATH)
            .expect("pre-arm files under the fd key");
        let mut scan = split_scan_pin(maps_key, fd_key, SHA, 1);
        reback(&mut scan, &file);
        assert!(kept.absorb(scan).is_empty());
        assert_eq!(kept.pinned().count(), 1, "the split merges once");
        let prearm_count = kept
            .raw_to_id
            .iter()
            .filter(|(raw, _)| raw.mount_namespace.is_none() && raw.prearm && raw.path == PATH)
            .count();
        assert_eq!(prearm_count, 1, "one pre-arm raw per path after the merge");
        let mut again = split_prearm_pin(fd_key, maps_key, SHA, 1);
        reback(&mut again, &file);
        let _ = kept.absorb(again);
        kept.refile_split_prearm_alias(PATH);
        assert_eq!(
            kept.pinned().count(),
            1,
            "re-absorb plus refile stays one object"
        );
        assert_eq!(
            kept.id_for_prearm(fd_key, PATH),
            Some(id),
            "the fd key still routes to the kept object"
        );
    }

    /// The runtime post-rekey split shape without merging: the scan pin
    /// files first, then the fd-keyed pre-arm pin files beside it (a
    /// late learned staging after the live object re-keyed
    /// maps-canonical). Returns the pins plus the scan object's id.
    fn unmerged_split_pair(
        fd_key: ObjectKey,
        maps_key: ObjectKey,
        prearm_file: &std::sync::Arc<std::fs::File>,
        scan_file: &std::sync::Arc<std::fs::File>,
    ) -> (PinnedObjects, PinnedObjectId) {
        use super::test_fixture::{SHA, reback, split_prearm_pin, split_scan_pin};
        let mut scan = split_scan_pin(maps_key, fd_key, SHA, 1);
        reback(&mut scan, scan_file);
        let mut pins = PinnedObjects::empty();
        assert!(pins.absorb(scan).is_empty());
        let mut prearm = split_prearm_pin(fd_key, maps_key, SHA, 1);
        reback(&mut prearm, prearm_file);
        assert!(pins.absorb(prearm).is_empty());
        assert_eq!(pins.pinned().count(), 2, "the split files two objects");
        let scan_id = pins
            .pinned()
            .find(|pin| pin.key == maps_key)
            .expect("the scan object files under the maps key")
            .id;
        (pins, scan_id)
    }

    /// A learned note under the fd key joins its planned same-file scan
    /// object across the overlay split (the pre-6.8 ghost row): the
    /// pin-time self-mapping proof plus complete opened-file identity
    /// resolve it to the planned object.
    #[test]
    fn split_note_resolves_to_planned_same_file_object() {
        use super::test_fixture::{backing_file, overlay};
        let fd_key = overlay(41);
        let maps_key = overlay(21);
        let dir = tempfile::tempdir().unwrap();
        let file = backing_file(&dir, "provider.so");
        let (pins, scan_id) = unmerged_split_pair(fd_key, maps_key, &file, &file);
        assert_eq!(
            pins.resolve_split_note_target(fd_key, &[scan_id]),
            Some(scan_id),
            "the fd-keyed note resolves to the planned scan object"
        );
    }

    /// Characterization twin: a note for a genuinely different file
    /// (own keys under both domains) never resolves to the planned
    /// object — it keeps its own terminal row, in both directions.
    #[test]
    fn split_note_for_a_distinct_file_resolves_to_nothing() {
        use super::test_fixture::{INODE, backing_file, overlay};
        use scopekit_procfs::maps::ObjectKey;
        let fd_key = overlay(41);
        let maps_key = overlay(21);
        let dir = tempfile::tempdir().unwrap();
        let file = backing_file(&dir, "provider.so");
        let other = backing_file(&dir, "other.so");
        let (mut pins, _) = unmerged_split_pair(fd_key, maps_key, &file, &file);
        let other_inode = INODE + 1;
        let other_fd_key = ObjectKey {
            device: fd_key.device,
            inode: other_inode,
        };
        let other_maps_key = ObjectKey {
            device: maps_key.device,
            inode: other_inode,
        };
        let (other_pins, _) = unmerged_split_pair(other_fd_key, other_maps_key, &other, &other);
        assert!(pins.absorb(other_pins).is_empty());
        assert_eq!(pins.pinned().count(), 4, "two files stay four objects");
        let scan_id = pins
            .pinned()
            .find(|pin| pin.key == maps_key)
            .expect("file A's scan object")
            .id;
        let other_scan_id = pins
            .pinned()
            .find(|pin| pin.key == other_maps_key)
            .expect("file B's scan object")
            .id;
        assert_eq!(
            pins.resolve_split_note_target(other_fd_key, &[scan_id]),
            None,
            "the other file's note never resolves to this plan"
        );
        assert_eq!(
            pins.resolve_split_note_target(fd_key, &[other_scan_id]),
            None,
            "this file's note never resolves to the other plan"
        );
    }

    /// Guard twin (btrfs shape): same proved maps key, same inode
    /// number and bytes, but a different held-fd device — the identity
    /// conjuncts must refuse the join, so the note keeps its own row.
    #[test]
    fn split_note_with_same_maps_key_but_different_file_resolves_to_nothing() {
        use super::test_fixture::{SHA, backing_file, overlay, reback, split_prearm_pin};
        let fd_key = overlay(41);
        let other_fd_key = overlay(42);
        let maps_key = overlay(21);
        let dir = tempfile::tempdir().unwrap();
        let file = backing_file(&dir, "provider.so");
        let other = backing_file(&dir, "other.so");
        let (mut pins, scan_id) = unmerged_split_pair(fd_key, maps_key, &file, &file);
        let mut foreign = split_prearm_pin(other_fd_key, maps_key, SHA, 1);
        reback(&mut foreign, &other);
        for entry in foreign.by_id.values_mut() {
            entry.fd_dev = entry.fd_dev.wrapping_add(1);
        }
        assert!(pins.absorb(foreign).is_empty());
        assert_eq!(
            pins.resolve_split_note_target(other_fd_key, &[scan_id]),
            None,
            "a different file never resolves even under one proved maps key"
        );
    }

    /// Without the pin-time self-mapping proof there is no split to
    /// resolve: the note keeps its own row (fail closed).
    #[test]
    fn split_note_without_pintime_proof_resolves_to_nothing() {
        use super::test_fixture::{SHA, backing_file, overlay, prearm_pin, reback, split_scan_pin};
        let fd_key = overlay(41);
        let maps_key = overlay(21);
        let dir = tempfile::tempdir().unwrap();
        let file = backing_file(&dir, "provider.so");
        let mut scan = split_scan_pin(maps_key, fd_key, SHA, 1);
        reback(&mut scan, &file);
        let mut pins = PinnedObjects::empty();
        assert!(pins.absorb(scan).is_empty());
        let mut prearm = prearm_pin(fd_key, SHA, 1);
        reback(&mut prearm, &file);
        assert!(pins.absorb(prearm).is_empty());
        assert_eq!(pins.pinned().count(), 2, "the split files two objects");
        let scan_id = pins
            .pinned()
            .find(|pin| pin.key == maps_key)
            .expect("the scan object")
            .id;
        assert_eq!(
            pins.resolve_split_note_target(fd_key, &[scan_id]),
            None,
            "an unproven note never resolves"
        );
    }

    /// The identity delegation: same proved maps key and same file
    /// shape, but a different digest — the digest conjunct must refuse
    /// the join, so the note keeps its own row.
    #[test]
    fn split_note_with_digest_mismatch_resolves_to_nothing() {
        use super::test_fixture::{backing_file, overlay};
        let fd_key = overlay(41);
        let maps_key = overlay(21);
        let dir = tempfile::tempdir().unwrap();
        let file = backing_file(&dir, "provider.so");
        let (mut pins, scan_id) = unmerged_split_pair(fd_key, maps_key, &file, &file);
        pins.by_id.get_mut(&scan_id).expect("scan entry").sha256 = "deadbeef".into();
        assert_eq!(
            pins.resolve_split_note_target(fd_key, &[scan_id]),
            None,
            "a digest mismatch never resolves"
        );
    }

    /// Ambiguity twin: two planned scan objects proving the same maps
    /// key with the same identity (filed by hand — the absorb would
    /// merge them) — the exactly-one-match arm must abstain (fail
    /// closed). Unplanned twins never count: with one planned object
    /// the same pins resolve.
    #[test]
    fn split_note_with_two_matching_targets_resolves_to_nothing() {
        use super::test_fixture::{SHA, backing_file, overlay, reback, split_scan_pin};
        let fd_key = overlay(41);
        let maps_key = overlay(21);
        let dir = tempfile::tempdir().unwrap();
        let file = backing_file(&dir, "provider.so");
        let (mut pins, scan_id) = unmerged_split_pair(fd_key, maps_key, &file, &file);
        let mut twin = split_scan_pin(maps_key, fd_key, SHA, 1);
        reback(&mut twin, &file);
        let (_, entry) = twin.by_id.pop_first().unwrap();
        let raw = entry.raw.clone();
        let twin_id = PinnedObjectId(pins.next_id);
        pins.next_id = pins.next_id.checked_add(1).expect("test id space");
        pins.by_id.insert(twin_id, entry);
        pins.raw_to_id.insert(raw, twin_id);
        assert_eq!(
            pins.resolve_split_note_target(fd_key, &[scan_id, twin_id]),
            None,
            "ambiguous targets never resolve"
        );
        assert_eq!(
            pins.resolve_split_note_target(fd_key, &[scan_id]),
            Some(scan_id),
            "one planned target resolves; the unplanned twin never counts"
        );
    }

    /// A planned target across a heuristic collapse never resolves:
    /// the collapse proves no physical identity, so the note keeps
    /// its own row (fail closed).
    #[test]
    fn split_note_to_a_collapsed_target_resolves_to_nothing() {
        use super::test_fixture::{backing_file, overlay};
        let fd_key = overlay(41);
        let maps_key = overlay(21);
        let dir = tempfile::tempdir().unwrap();
        let file = backing_file(&dir, "provider.so");
        let (mut pins, scan_id) = unmerged_split_pair(fd_key, maps_key, &file, &file);
        pins.by_id.get_mut(&scan_id).expect("scan entry").collapsed = true;
        assert_eq!(
            pins.resolve_split_note_target(fd_key, &[scan_id]),
            None,
            "a collapsed target never resolves"
        );
    }

    /// A collapsed note pin never resolves either (same fail-closed
    /// rule on the candidate side).
    #[test]
    fn split_note_from_a_collapsed_pin_resolves_to_nothing() {
        use super::test_fixture::{backing_file, overlay};
        let fd_key = overlay(41);
        let maps_key = overlay(21);
        let dir = tempfile::tempdir().unwrap();
        let file = backing_file(&dir, "provider.so");
        let (mut pins, scan_id) = unmerged_split_pair(fd_key, maps_key, &file, &file);
        let fd_id = pins
            .pinned()
            .find(|pin| pin.key == fd_key)
            .expect("the fd object")
            .id;
        pins.by_id.get_mut(&fd_id).expect("fd entry").collapsed = true;
        assert_eq!(
            pins.resolve_split_note_target(fd_key, &[scan_id]),
            None,
            "a collapsed pin never resolves"
        );
    }

    /// Key-filter twin: identical opened-file identity (through
    /// honestly-unknown mount ids) but a maps key that misses the
    /// proved rendering — the key filter must refuse the join, so the
    /// note keeps its own row. (The stray's raw steals the fd filing
    /// in the raw map, so the stray is the unique owner and only the
    /// key filter stands between it and the join.)
    #[test]
    fn split_note_with_identity_but_key_miss_resolves_to_nothing() {
        use super::test_fixture::{SHA, backing_file, overlay, reback, split_prearm_pin};
        use p11scope_manifest::identity::MappingFileKey;
        let fd_key = overlay(41);
        let maps_key = overlay(21);
        let dir = tempfile::tempdir().unwrap();
        let file = backing_file(&dir, "provider.so");
        let (mut pins, scan_id) = unmerged_split_pair(fd_key, maps_key, &file, &file);
        for entry in pins.by_id.values_mut() {
            entry.mapping.mount_id = 0;
            entry.probed_maps_key = None;
        }
        let mut stray = split_prearm_pin(fd_key, maps_key, SHA, 1);
        reback(&mut stray, &file);
        for entry in stray.by_id.values_mut() {
            entry.mapping = MappingFileKey {
                mount_id: 0,
                device_major: fd_key.device.major,
                device_minor: fd_key.device.minor,
                inode: fd_key.inode,
            };
            entry.probed_maps_key = Some(overlay(22));
        }
        let (_, entry) = stray.by_id.pop_first().unwrap();
        let raw = entry.raw.clone();
        let stray_id = PinnedObjectId(pins.next_id);
        pins.next_id = pins.next_id.checked_add(1).expect("test id space");
        pins.by_id.insert(stray_id, entry);
        pins.raw_to_id.insert(raw, stray_id);
        assert_eq!(
            pins.resolve_split_note_target(fd_key, &[scan_id]),
            None,
            "a proved rendering that misses the target key never resolves"
        );
    }

    /// An unproven pin never resolves even to an fd-keyed planned
    /// target it is otherwise identical to: without the pin-time
    /// proof there is no split to cross (fail closed). Exact matching
    /// catches this shape in production before the resolver runs; the
    /// resolver still refuses it alone.
    #[test]
    fn split_note_without_proof_never_resolves_to_an_fd_keyed_target() {
        use super::test_fixture::{backing_file, overlay};
        let fd_key = overlay(41);
        let maps_key = overlay(21);
        let dir = tempfile::tempdir().unwrap();
        let file = backing_file(&dir, "provider.so");
        let (mut pins, _) = unmerged_split_pair(fd_key, maps_key, &file, &file);
        let fd_id = pins
            .pinned()
            .find(|pin| pin.key == fd_key)
            .expect("the fd object")
            .id;
        pins.by_id
            .get_mut(&fd_id)
            .expect("fd entry")
            .probed_maps_key = None;
        assert_eq!(
            pins.resolve_split_note_target(fd_key, &[fd_id]),
            None,
            "an unproven pin never resolves, whatever the target"
        );
    }

    /// A note key under proven collision never resolves: the key is
    /// poisoned (two proven entries contradicted under it), so the
    /// note keeps its own row even beside a valid pin and target.
    #[test]
    fn split_note_under_proven_collision_resolves_to_nothing() {
        use super::test_fixture::{backing_file, overlay, prearm_pin, reback};
        let fd_key = overlay(41);
        let maps_key = overlay(21);
        let dir = tempfile::tempdir().unwrap();
        let file = backing_file(&dir, "provider.so");
        let (mut pins, scan_id) = unmerged_split_pair(fd_key, maps_key, &file, &file);
        let mut divergent = prearm_pin(fd_key, "deadbeef", 1);
        reback(&mut divergent, &file);
        let _ = pins.absorb(divergent);
        assert!(
            pins.rejected_keys.contains(&fd_key),
            "setup: the divergent pin poisons the fd key"
        );
        assert_eq!(
            pins.resolve_split_note_target(fd_key, &[scan_id]),
            None,
            "a poisoned key never resolves"
        );
    }

    /// The rejection guard itself: a rejected note key with live
    /// entries still filed under it (a planning-scratch routing mark
    /// surviving onto a live set) never resolves, even though a pin
    /// and a target would otherwise match.
    #[test]
    fn split_note_with_rejected_key_but_live_entries_resolves_to_nothing() {
        use super::test_fixture::{backing_file, overlay};
        let fd_key = overlay(41);
        let maps_key = overlay(21);
        let dir = tempfile::tempdir().unwrap();
        let file = backing_file(&dir, "provider.so");
        let (mut pins, scan_id) = unmerged_split_pair(fd_key, maps_key, &file, &file);
        pins.rejected_keys.insert(fd_key);
        assert_eq!(
            pins.resolve_split_note_target(fd_key, &[scan_id]),
            None,
            "a rejected key never resolves while entries live under it"
        );
    }

    /// The merged/re-keyed split shape: the pre-arm pin files first and
    /// the scan pin merges into it, so one object files under the maps
    /// key and retains the fd key as its pre-arm alias. Returns the pins
    /// plus the merged object's id.
    fn merged_split_pair(
        fd_key: ObjectKey,
        maps_key: ObjectKey,
        file: &std::sync::Arc<std::fs::File>,
    ) -> (PinnedObjects, PinnedObjectId) {
        use super::test_fixture::{SHA, reback, split_prearm_pin, split_scan_pin};
        let mut pins = split_prearm_pin(fd_key, maps_key, SHA, 1);
        reback(&mut pins, file);
        let mut scan = split_scan_pin(maps_key, fd_key, SHA, 1);
        reback(&mut scan, file);
        assert!(pins.absorb(scan).is_empty());
        assert_eq!(pins.pinned().count(), 1, "the split merges once");
        let merged_id = pins.pinned().next().expect("the merged object").id;
        assert_eq!(
            pins.pinned().next().expect("the merged object").key,
            maps_key,
            "the merged entry re-keys maps-canonical"
        );
        (pins, merged_id)
    }

    /// The refiled split shape: the scan pin files first, the fd-keyed
    /// pre-arm pin files beside it, then the live refile moves the fd
    /// alias onto the scan object and retires the emptied fd entry.
    /// Returns the pins plus the scan object's id.
    fn refiled_split_pair(
        fd_key: ObjectKey,
        maps_key: ObjectKey,
        file: &std::sync::Arc<std::fs::File>,
    ) -> (PinnedObjects, PinnedObjectId) {
        use super::test_fixture::PATH;
        let (mut pins, scan_id) = unmerged_split_pair(fd_key, maps_key, file, file);
        pins.refile_split_prearm_alias(PATH);
        assert_eq!(
            pins.pinned().count(),
            1,
            "the refile joins and retires the fd entry"
        );
        let survivor = pins.pinned().next().expect("the joined object").id;
        assert_eq!(survivor, scan_id, "the scan object keeps the alias");
        assert_eq!(
            pins.id_for_prearm(fd_key, PATH),
            Some(scan_id),
            "the fd alias routes to the scan object"
        );
        (pins, scan_id)
    }

    /// A learned note under the fd key joins its planned same-file
    /// object after the absorb merged and re-keyed it: the join follows
    /// the fd alias through the identity owner instead of requiring a
    /// canonical fd pin.
    #[test]
    fn split_note_resolves_through_a_merged_rekeyed_object() {
        use super::test_fixture::{backing_file, overlay};
        let fd_key = overlay(41);
        let maps_key = overlay(21);
        let dir = tempfile::tempdir().unwrap();
        let file = backing_file(&dir, "provider.so");
        let (pins, merged_id) = merged_split_pair(fd_key, maps_key, &file);
        assert_eq!(
            pins.resolve_split_note_target(fd_key, &[merged_id]),
            Some(merged_id),
            "the fd-keyed note resolves to the merged object"
        );
    }

    /// A learned note under the fd key joins its planned same-file
    /// object after the live refile moved the fd alias onto the scan
    /// object and retired the fd entry: no fd pin remains, only the
    /// alias record on the planned object.
    #[test]
    fn split_note_resolves_through_a_refiled_alias_after_retire() {
        use super::test_fixture::{backing_file, overlay};
        let fd_key = overlay(41);
        let maps_key = overlay(21);
        let dir = tempfile::tempdir().unwrap();
        let file = backing_file(&dir, "provider.so");
        let (pins, scan_id) = refiled_split_pair(fd_key, maps_key, &file);
        assert_eq!(
            pins.resolve_split_note_target(fd_key, &[scan_id]),
            Some(scan_id),
            "the fd-keyed note resolves through the retained alias"
        );
    }
