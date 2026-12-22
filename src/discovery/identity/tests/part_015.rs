
    #[test]
    fn overlay_merge_rejects_a_mixed_incoming_group() {
        let key = overlay(102);
        // The incoming group observes the key through another table: another
        // file than the receiver's, so the join must reject.
        let dir = tempfile::tempdir().unwrap();
        let mut receiver = pins(&[(key, SHA, 1)]);
        reback(&mut receiver, &backing_file(&dir, "receiver.so"));
        let mut incoming = pins(&[(key, SHA, 1)]);
        let incoming_file = backing_file(&dir, "incoming.so");
        reback(&mut incoming, &incoming_file);
        incoming
            .by_id
            .values_mut()
            .next()
            .expect("incoming scan pin")
            .mapping
            .mount_id += 1;
        let mut incoming_manifest = manifest_pins(key, SHA, 1);
        reback(&mut incoming_manifest, &incoming_file);
        incoming_manifest
            .by_id
            .values_mut()
            .next()
            .expect("incoming manifest pin")
            .mapping
            .mount_id += 1;
        assert!(incoming.absorb(incoming_manifest).is_empty());
        own_all_raws(&mut incoming);
        let id = incoming
            .id_for_scanned(&module(key), key, PATH)
            .expect("incoming scan alias");
        assert_eq!(incoming.sources(id), ["scan", "manifest"]);

        let skipped = receiver.absorb(incoming);

        assert_eq!(
            receiver.pinned().count(),
            0,
            "a mixed incoming group must not use overlay equality to join a scan-only peer"
        );
        assert_eq!(ambiguity_count(&skipped), 1, "{skipped:?}");
    }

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
                .view_claims(ProcessViewId(17))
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
                .view_claims(ProcessViewId(17))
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
    /// sweep. Collapsed overlay instances, same-key heuristic aliases, and
    /// rejected keys never do; one file seen through two mounts does.
    #[test]
    fn sweep_match_keys_name_exactly_one_proven_object() {
        let plain = pin_set(&[(overlay(1), SHA, 1)], false);
        let keys: Vec<ObjectKey> = plain.sweep_match_keys().into_keys().collect();
        assert_eq!(keys, vec![overlay(1)]);

        // Two overlay instances collapsed by the heuristic: neither key.
        let mut collapsed = pins(&[
            (overlay(1), SHA, 1),
            (overlay(2), SHA, 1),
            (overlay(3), "cc", 9),
        ]);
        let (count, _) = canonicalize_scanned_overlays(&mut collapsed);
        assert_eq!(count, 1);
        let keys: Vec<ObjectKey> = collapsed.sweep_match_keys().into_keys().collect();
        assert_eq!(
            keys,
            vec![overlay(3)],
            "only the uncollapsed instance matches"
        );

        let key = overlay(1);
        let view = |id: u32, mount: u64, overlay: bool| {
            let mut scanned = module(key);
            scanned.view = ProcessViewId(id);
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

        // Two kernel files under one key on overlay: the heuristic alias.
        let mut left = view(3, 13, true);
        reback(&mut left, &backing_file(&dir, "left.so"));
        let mut right = view(4, 14, true);
        reback(&mut right, &backing_file(&dir, "right.so"));
        let (aliased, _) = PinnedObjects::aggregate_views([&left, &right]);
        assert_eq!(aliased.pinned().count(), 1, "the heuristic merged them");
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
        let same = FileIdentity {
            dev: libc::makedev(8, 1),
            ino: 42,
        };
        // ext2/3/4, XFS, squashfs, EROFS: exactly the allowlist.
        for magic in [0xef53, 0x5846_5342, 0x7371_7368, 0xe0f5_e1e2] {
            assert!(on(same, Some(magic)), "{magic:#x}");
        }
        assert_eq!(KEY_IS_IDENTITY_FILESYSTEMS.len(), 4);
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
        assert!(!on(FileIdentity { dev: 37, ino: 42 }, Some(0xef53)));
        assert!(!on(
            FileIdentity {
                dev: libc::makedev(8, 1),
                ino: 43
            },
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
            identity: FileIdentity { dev: 37, ino: 9 },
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
        for (magic, overlay, collapsed, expected) in [
            (Some(0xef53), false, false, true),
            (Some(0x9123_683e), false, false, true),
            (Some(0xef53), true, false, false),
            (Some(0xef53), false, true, false),
            (Some(0x794c_7630), false, false, false),
            (Some(0x0102_1994), false, false, false),
            (Some(0x6573_5546), false, false, false),
            (Some(0x1234_5678), false, false, false),
            (None, false, false, false),
        ] {
            let entry = pins.by_id.get_mut(&id).unwrap();
            entry.mapped = Some(MappedFile {
                identity: FileIdentity { dev: 37, ino: 9 },
                fs_magic: magic,
            });
            entry.overlay = overlay;
            entry.collapsed = collapsed;
            let target = pins.retain_inventory_target(id).unwrap();
            let snapshot = RetainedMappedIdentities::from_targets([&target]);
            assert_eq!(
                snapshot.identity_for(&file).is_some(),
                expected,
                "{magic:?}, overlay={overlay}, collapsed={collapsed}"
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

    #[test]
    fn a_retained_pin_reuses_calibration_but_still_checks_the_scanned_file() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("libpinned.so");
        std::fs::copy("/bin/sh", &path).unwrap();
        let file = std::fs::File::open(&path).unwrap();
        let mapping = mapping_file_key(&file).unwrap();
        let view = ProcessView::open(ProcessViewId(0), std::process::id()).unwrap();
        let calibrated = MappedFile {
            identity: FileIdentity { dev: 37, ino: 9 },
            fs_magic: Some(0x9123_683e),
        };
        let mut module = test_fixture::module(object_key(mapping));
        module.view = view.id();
        module.mount_namespace = view.mount_namespace();
        module.path = path.display().to_string();
        module.tables.clear();
        module.mapped_identity = Some(calibrated.identity);
        let (pins, skipped) = pin_scanned_view_objects_with(
            &view,
            std::slice::from_ref(&module),
            &mut CaptureWorkBudget::default(),
            &|_| Ok(calibrated),
            None,
            Filing::Untracked,
            &mut Vec::new(),
        )
        .unwrap();
        assert!(skipped.is_empty(), "{skipped:?}");
        let id = pins.pinned().next().unwrap().id;
        let target = pins.retain_inventory_target(id).unwrap();
        let reusable = pins.by_id[&id].reusable_mapped_file().is_some();
        let probes = std::cell::Cell::new(0);
        let probe = |_: &std::fs::File| {
            probes.set(probes.get() + 1);
            Ok(calibrated)
        };
        let mut budget = CaptureWorkBudget::default()
            .with_retained_mapped_identities(RetainedMappedIdentities::from_targets([&target]));
        let (reused, skipped) = pin_scanned_view_objects_with(
            &view,
            std::slice::from_ref(&module),
            &mut budget,
            &probe,
            None,
            Filing::Untracked,
            &mut Vec::new(),
        )
        .unwrap();
        assert!(skipped.is_empty(), "{skipped:?}");
        assert_eq!(probes.get(), usize::from(!reusable));
        // Sweep matching uses the same retained proof, without a third probe.
        if reusable {
            assert_eq!(
                reused.object_mapped_identity(reused.pinned().next().unwrap().id),
                Ok(calibrated)
            );
        }
        module.mapped_identity = Some(FileIdentity { dev: 47, ino: 9 });
        let (refused, skipped) = pin_scanned_view_objects_with(
            &view,
            &[module],
            &mut budget,
            &probe,
            None,
            Filing::Untracked,
            &mut Vec::new(),
        )
        .unwrap();
        assert_eq!(probes.get(), 2 * usize::from(!reusable));
        assert_eq!(refused.pinned().count(), 0);
        assert!(
            skipped
                .iter()
                .any(|skip| skip.reason.contains("identity_mismatch"))
        );
    }

    /// File one real object with a scripted mapped proof, like
    /// `a_retained_pin_reuses_calibration_but_still_checks_the_scanned_file`.
    /// Returns the filed pins, their id and the scanned module.
    fn file_with_scripted_proof(
        path: &std::path::Path,
        calibrated: MappedFile,
    ) -> (PinnedObjects, PinnedObjectId, ScannedModule) {
        let file = std::fs::File::open(path).unwrap();
        let mapping = mapping_file_key(&file).unwrap();
        let view = ProcessView::open(ProcessViewId(0), std::process::id()).unwrap();
        let mut module = test_fixture::module(object_key(mapping));
        module.view = view.id();
        module.mount_namespace = view.mount_namespace();
        module.path = path.display().to_string();
        module.tables.clear();
        module.mapped_identity = Some(calibrated.identity);
        let (pins, skipped) = pin_scanned_view_objects_with(
            &view,
            std::slice::from_ref(&module),
            &mut CaptureWorkBudget::default(),
            &|_| Ok(calibrated),
            None,
            Filing::Untracked,
            &mut Vec::new(),
        )
        .unwrap();
        assert!(skipped.is_empty(), "{skipped:?}");
        let id = pins.pinned().next().unwrap().id;
        (pins, id, module)
    }

    /// A uniquely-numbered tmpfs file (/dev/shm, inode64 on any modern
    /// kernel) with a scripted tmpfs proof. Fails loudly without /dev/shm:
    /// the reuse under test needs a real tmpfs mount.
    fn tmpfs_pinnable_object(name: &str) -> (tempfile::TempDir, std::path::PathBuf) {
        let dir = tempfile::tempdir_in("/dev/shm").unwrap();
        let path = dir.path().join(name);
        std::fs::copy("/bin/sh", &path).unwrap();
        (dir, path)
    }

    #[test]
    fn tmpfs_unique_inode_pin_reuses_mapped_proof_without_reprobing() {
        let (_dir, path) = tmpfs_pinnable_object("libpinned.so");
        let calibrated = MappedFile {
            identity: FileIdentity { dev: 37, ino: 9 },
            fs_magic: Some(TMPFS_SUPER_MAGIC),
        };
        let (pins, id, module) = file_with_scripted_proof(&path, calibrated);
        // The entry site: a pin-unchanged unique-inode tmpfs proof reuses.
        assert!(pins.by_id[&id].reusable_mapped_file().is_some());
        // The lender site: the next pass borrows it without a fresh probe.
        let target = pins.retain_inventory_target(id).unwrap();
        let probes = std::cell::Cell::new(0);
        let probe = |_: &std::fs::File| {
            probes.set(probes.get() + 1);
            Ok(calibrated)
        };
        let view = ProcessView::open(ProcessViewId(0), std::process::id()).unwrap();
        let mut budget = CaptureWorkBudget::default()
            .with_retained_mapped_identities(RetainedMappedIdentities::from_targets([&target]));
        let (reused, skipped) = pin_scanned_view_objects_with(
            &view,
            std::slice::from_ref(&module),
            &mut budget,
            &probe,
            None,
            Filing::Untracked,
            &mut Vec::new(),
        )
        .unwrap();
        assert!(skipped.is_empty(), "{skipped:?}");
        assert_eq!(probes.get(), 0);
        // Sweep matching uses the same retained proof, still probeless.
        assert_eq!(
            reused.object_mapped_identity(reused.pinned().next().unwrap().id),
            Ok(calibrated)
        );
        assert_eq!(probes.get(), 0);
    }

    #[test]
    fn tmpfs_pin_change_forces_a_fresh_mapped_probe() {
        let (_dir, path) = tmpfs_pinnable_object("libchanging.so");
        let calibrated = MappedFile {
            identity: FileIdentity { dev: 37, ino: 9 },
            fs_magic: Some(TMPFS_SUPER_MAGIC),
        };
        let (pins, id, _) = file_with_scripted_proof(&path, calibrated);
        assert!(pins.by_id[&id].reusable_mapped_file().is_some());
        // Any content change moves size/ctime, so the pin no longer matches.
        use std::io::Write as _;
        std::fs::OpenOptions::new()
            .append(true)
            .open(&path)
            .unwrap()
            .write_all(b"x")
            .unwrap();
        assert!(pins.by_id[&id].reusable_mapped_file().is_none());
    }

    #[test]
    fn tmpfs_overlay_entry_keeps_fresh_mapped_probes() {
        let (_dir, path) = tmpfs_pinnable_object("liboverlay.so");
        let calibrated = MappedFile {
            identity: FileIdentity { dev: 37, ino: 9 },
            fs_magic: Some(TMPFS_SUPER_MAGIC),
        };
        let (mut pins, id, _) = file_with_scripted_proof(&path, calibrated);
        assert!(pins.by_id[&id].reusable_mapped_file().is_some());
        pins.by_id.get_mut(&id).unwrap().overlay = true;
        assert!(pins.by_id[&id].reusable_mapped_file().is_none());
    }

    #[test]
    fn unknown_stored_magic_never_reuses_mapped_proof() {
        let (_dir, path) = tmpfs_pinnable_object("lib9p.so");
        let calibrated = MappedFile {
            identity: FileIdentity { dev: 37, ino: 9 },
            // 9P (V9FS_SUPER_MAGIC): retention needs the proof itself to
            // be tmpfs, not just the fd under it.
            fs_magic: Some(0x0102_1997),
        };
        let (pins, id, _) = file_with_scripted_proof(&path, calibrated);
        assert!(pins.by_id[&id].reusable_mapped_file().is_none());
    }

    #[test]
    fn the_pin_refuses_a_reopened_file_that_is_not_the_one_the_scan_read() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("libpinned.so");
        std::fs::copy("/bin/sh", &path).unwrap();
        let file = std::fs::File::open(&path).unwrap();
        let mapping = mapping_file_key(&file).unwrap();
        let view = ProcessView::open(ProcessViewId(0), std::process::id()).unwrap();
        let read = FileIdentity { dev: 37, ino: 9 };
        let module = |mapped_identity| ScannedModule {
            table_decode_attempted: false,
            key_is_identity: false,
            module_hint: None,
            mapped_identity,
            double_loaded: false,
            same_file_loads: 1,
            pre_copy_up: None,
            view: view.id(),
            mount_namespace: view.mount_namespace(),
            key: ObjectKey {
                device: Device {
                    major: mapping.device_major,
                    minor: mapping.device_minor,
                },
                inode: mapping.inode,
            },
            path: path.display().to_string(),
            tables_scan_finished: false,
            tables_decode_stopped: false,
            decoder_abi: None,
            exports: Vec::new(),
            tables: Vec::new(),
            interfaces: Vec::new(),
        };
        let pin = |module: ScannedModule, pinned: Result<FileIdentity, String>| {
            let mut budget = CaptureWorkBudget::default();
            let (objects, skipped) = pin_scanned_view_objects_with(
                &view,
                std::slice::from_ref(&module),
                &mut budget,
                &|_| {
                    pinned.clone().map(|identity| MappedFile {
                        identity,
                        fs_magic: None,
                    })
                },
                None,
                Filing::Untracked,
                &mut Vec::new(),
            )
            .unwrap();
            (objects.pinned().count(), skipped)
        };

        // Same maps key, but the path now resolves to another subvolume's
        // file (btrfs): refused, never pinned as the scanned object.
        let (count, skipped) = pin(module(Some(read)), Ok(FileIdentity { dev: 47, ino: 9 }));
        assert_eq!(count, 0);
        assert_eq!(skipped.len(), 1, "{skipped:?}");
        assert!(
            skipped[0].reason.contains("identity_mismatch"),
            "{skipped:?}"
        );
        // The file the scan read: pinned.
        let (count, skipped) = pin(module(Some(read)), Ok(read));
        assert_eq!((count, skipped.len()), (1, 0), "{skipped:?}");
        // An unreadable pin side keeps the key check as the proof.
        let (count, skipped) = pin(module(Some(read)), Err("EPERM".into()));
        assert_eq!((count, skipped.len()), (1, 0), "{skipped:?}");
        // No scanned identity (map_files unreadable at scan time): key only.
        let (count, skipped) = pin(module(None), Ok(FileIdentity { dev: 47, ino: 9 }));
        assert_eq!((count, skipped.len()), (1, 0), "{skipped:?}");
    }

    /// DR-C1b-3: a stat relative to the held `map_files` directory reads
    /// exactly what the full-path stat reads — the followed `vm_file`'s
    /// identity as root, the same `EPERM` unprivileged — and a range that
    /// is not one mapping is not found either way.
    #[test]
    fn a_held_map_files_directory_reads_what_the_path_reads() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("libdirfd.so");
        std::fs::write(&path, vec![0x5au8; 8192]).unwrap();
        let file = std::fs::File::open(&path).unwrap();
        // SAFETY: a private read-only page of a valid fd, unmapped below.
        let base = unsafe {
            libc::mmap(
                std::ptr::null_mut(),
                4096,
                libc::PROT_READ,
                libc::MAP_PRIVATE,
                file.as_raw_fd(),
                0,
            )
        };
        assert_ne!(base, libc::MAP_FAILED);
        let _guard = SelfMapping { base, len: 4096 };
        let start = base as u64;
        let pid = std::process::id();
        let held = MapFilesDir::open(pid).expect("the own map_files directory opens");
        for (low, high) in [(start, start + 4096), (start, start + 8192)] {
            let by_path = map_files_identity(pid, low, high);
            let by_dir = held.identity(low, high);
            match (&by_path, &by_dir) {
                (Ok(path_identity), Ok(dir_identity)) => {
                    assert_eq!(path_identity, dir_identity);
                    assert_eq!(dir_identity.ino, file.metadata().unwrap().ino());
                }
                (Err(path_error), Err(dir_error)) => {
                    assert_eq!(path_error.raw_os_error(), dir_error.raw_os_error());
                    assert_ne!(dir_error.raw_os_error(), Some(libc::ENOSYS));
                }
                _ => panic!("the two reads disagree: {by_path:?} vs {by_dir:?}"),
            }
        }
    }

    /// The stack-rendered `map_files` entry name is exactly what
    /// `format!("{start:x}-{end:x}")` produces, NUL-terminated with no
    /// interior NUL: every hex width, realistic mapping bounds, the `u64`
    /// extremes, and a deterministic pseudo-random sweep.
    #[test]
    fn stack_map_files_names_match_format() {
        fn check(start: u64, end: u64) {
            let mut name = [0u8; MAP_FILES_NAME_LEN];
            let len = write_map_files_name(start, end, &mut name);
            let expected = format!("{start:x}-{end:x}");
            assert_eq!(&name[..len], expected.as_bytes(), "{start:x}-{end:x}");
            assert_eq!(name[len], 0, "missing NUL terminator");
            assert!(
                !name[..len].contains(&0),
                "interior NUL in {start:x}-{end:x}"
            );
            assert_eq!(
                std::ffi::CStr::from_bytes_with_nul(&name[..len + 1])
                    .unwrap()
                    .to_str()
                    .unwrap(),
                expected
            );
        }

        let mut edges = vec![
            0,
            1,
            9,
            10,
            15,
            16,
            17,
            255,
            256,
            4095,
            4096,
            0x400000,
            0x7f0000000000,
            0x7fffffffffff,
            u64::MAX - 1,
            u64::MAX,
        ];
        for width in 0..16u32 {
            let bound = 1u64 << (4 * width);
            edges.extend([bound.saturating_sub(1), bound]);
            if width < 15 {
                edges.push(bound + 1);
            }
        }
        for &start in &edges {
            for &end in &edges {
                check(start, end);
            }
        }
        let mut state = 0x1234_5678_9abc_def1u64;
        for _ in 0..20_000 {
            let mut next = || {
                state ^= state << 13;
                state ^= state >> 7;
                state ^= state << 17;
                state
            };
            check(next(), next());
        }
    }

    /// Heap allocations per 1,000 `map_files` entry names, `format!` +
    /// `CString` vs the stack writer (C7 A2 measurement; the counter is
    /// per thread, so this runs in the default suite; `--nocapture`
    /// prints the counts).
    #[test]
    fn map_files_name_allocation_count_per_thousand() {
        let (_, old_allocs, old_bytes) = crate::test_alloc::count_allocs_during(|| {
            for i in 0..1000u64 {
                let start = 0x7f00_0000_0000 + i * 0x1000;
                let name = std::ffi::CString::new(format!("{start:x}-{:x}", start + 0x1000))
                    .map_err(std::io::Error::other)
                    .unwrap();
                std::hint::black_box(name);
            }
        });
        let (_, stack_allocs, stack_bytes) = crate::test_alloc::count_allocs_during(|| {
            for i in 0..1000u64 {
                let start = 0x7f00_0000_0000 + i * 0x1000;
                let mut name = [0u8; MAP_FILES_NAME_LEN];
                let len = write_map_files_name(start, start + 0x1000, &mut name);
                std::hint::black_box((name, len));
            }
        });
        println!("format per 1000 names: {old_allocs} allocs, {old_bytes} bytes");
        println!("stack per 1000 names: {stack_allocs} allocs, {stack_bytes} bytes");
        assert!(
            old_allocs >= 1000,
            "format! + CString allocates per name: {old_allocs}"
        );
        assert_eq!(
            (stack_allocs, stack_bytes),
            (0, 0),
            "the stack writer must not allocate"
        );
    }

    /// Indicative wall time per `map_files` entry name, `format!` +
    /// `CString` vs the stack writer (a criterion-free loop, not a
    /// benchmark; run single-threaded:
    /// `test -- --ignored map_files_name_timing --test-threads=1 --nocapture`).
    #[test]
    #[ignore = "manual: indicative map_files-name timing loop, no pass/fail bar; run by hand single-threaded"]
    fn map_files_name_timing_per_thousand() {
        use std::time::Instant;

        const ROUNDS: u64 = 100_000;
        let start = Instant::now();
        for i in 0..ROUNDS {
            let bound = 0x7f00_0000_0000 + i * 0x1000;
            let name = std::ffi::CString::new(format!("{bound:x}-{:x}", bound + 0x1000))
                .map_err(std::io::Error::other)
                .unwrap();
            std::hint::black_box(name);
        }
        let old = start.elapsed();
        let start = Instant::now();
        for i in 0..ROUNDS {
            let bound = 0x7f00_0000_0000 + i * 0x1000;
            let mut name = [0u8; MAP_FILES_NAME_LEN];
            let len = write_map_files_name(bound, bound + 0x1000, &mut name);
            std::hint::black_box((name, len));
        }
        let stack = start.elapsed();
        println!(
            "format per 1000 names: {:.1} ns/name",
            old.as_nanos() as f64 / ROUNDS as f64
        );
        println!(
            "stack per 1000 names: {:.1} ns/name",
            stack.as_nanos() as f64 / ROUNDS as f64
        );
    }

    #[test]
    fn the_held_side_is_the_self_mapped_vm_file_and_fails_closed_unprivileged() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("libheld.so");
        std::fs::write(&path, vec![0x5au8; 8192]).unwrap();
        let held = std::fs::File::open(&path).unwrap();
        let empty_path = dir.path().join("empty.so");
        std::fs::write(&empty_path, b"").unwrap();
        assert!(self_mapped_identity(&std::fs::File::open(&empty_path).unwrap()).is_err());
        // An independent mapping of the same file, as a target would hold.
        let other = std::fs::File::open(&path).unwrap();
        // SAFETY: a private read-only page of a valid fd, unmapped below.
        let base = unsafe {
            libc::mmap(
                std::ptr::null_mut(),
                4096,
                libc::PROT_READ,
                libc::MAP_PRIVATE,
                other.as_raw_fd(),
                4096,
            )
        };
        assert_ne!(base, libc::MAP_FAILED);
        let _guard = SelfMapping { base, len: 4096 };
        let start = base as u64;
        let target = map_files_identity(std::process::id(), start, start + 4096);
        match self_mapped_identity(&held) {
            Ok(identity) => {
                assert_eq!(target.unwrap(), identity, "one file, one vm_file identity");
                let metadata = held.metadata().unwrap();
                assert_eq!(identity.ino, metadata.ino());
                // The same entry's statfs is the held file's filesystem.
                let mut buf = std::mem::MaybeUninit::<libc::statfs>::uninit();
                // SAFETY: a valid fd; `buf` is read only on success.
                assert_eq!(
                    unsafe { libc::fstatfs(held.as_raw_fd(), buf.as_mut_ptr()) },
                    0
                );
                // SAFETY: initialized by the successful `fstatfs`.
                // `f_type` is signed on glibc and unsigned on musl; the magic fits both.
                #[allow(clippy::unnecessary_cast)]
                let magic = (unsafe { buf.assume_init().f_type }) as u64 & 0xffff_ffff;
                assert_eq!(self_mapped_file(&held).unwrap().fs_magic, Some(magic));
            }
            Err(error) => {
                // Unprivileged: following map_files is EPERM on both sides.
                assert!(error.contains("Operation not permitted"), "{error}");
                assert_eq!(
                    target.unwrap_err().raw_os_error(),
                    Some(libc::EPERM),
                    "the target side fails closed the same way"
                );
            }
        }
    }
