// SPDX-License-Identifier: GPL-3.0-or-later
// SPDX-FileCopyrightText: 2026 Denis Mingulov

    // Static rows of the one-file table (no change): btrfs, overlays,
    // xino, bind mounts, hard links, map_files, image twins, tmpfs, SMB.
    /// The recorded btrfs pair: maps renders the filesystem device for a file
    /// whose stat shows its subvolume's anonymous device.
    fn btrfs_maps_key() -> ObjectKey {
        ObjectKey {
            device: Device { major: 0, minor: 35 },
            inode: 45_598,
        }
    }

    fn subvol_dev(minor: u32) -> u64 {
        libc::makedev(0, minor)
    }

    fn btrfs_mapping(mount_id: u64) -> MappingFileKey {
        MappingFileKey {
            mount_id,
            device_major: 0,
            device_minor: 35,
            inode: 45_598,
        }
    }

    /// A view pin with the forged maps key, backed by a real file it stands
    /// on. The pin and proof are live (what `repin` reads); the key, mapping
    /// and device are the forged numbers under test.
    fn forged_pin(key: ObjectKey, sha: &str, file: &Arc<std::fs::File>) -> PinnedObjects {
        let mut pins = view_pin(&module(key), key.device.minor + 1, sha, 1, false);
        reback(&mut pins, file);
        super::test_fixture::pin_as_opened(&mut pins);
        pins
    }

    fn set_mount(pins: &mut PinnedObjects, mapping: MappingFileKey, fd_dev: u64, overlay: bool) {
        for entry in pins.by_id.values_mut() {
            entry.mapping = mapping;
            entry.fd_dev = fd_dev;
            entry.overlay = overlay;
        }
    }

    /// Re-files the single pin under another mount namespace, so same-key
    /// twins do not share one raw.
    fn review_single_pin(pins: &mut PinnedObjects, mount: MountNamespaceId) {
        let (mut raw, id) = pins.raw_to_id.pop_first().expect("one raw to review");
        raw.mount_namespace = Some(mount);
        let entry = pins.by_id.get_mut(&id).expect("entry for the raw");
        entry.raw.mount_namespace = Some(mount);
        pins.raw_to_id.insert(raw, id);
    }

    fn row_btrfs_stat_maps_split(
        row: &TableRow,
        dir: &tempfile::TempDir,
        first: First,
        when: When,
    ) {
        assert_eq!(when, When::Still);
        let at = cell_name(row, first, when);
        let path = dir.path().join("lib.so");
        std::fs::write(&path, "p11scope-fixture:shared-provider-bytes").unwrap();
        let one = Arc::new(std::fs::File::open(&path).unwrap());
        let two = Arc::new(std::fs::File::open(&path).unwrap());
        let key = btrfs_maps_key();
        let mut a = forged_pin(key, SHA, &one);
        set_mount(&mut a, btrfs_mapping(21), subvol_dev(37), false);
        let mut b = forged_pin(key, SHA, &two);
        set_mount(&mut b, btrfs_mapping(21), subvol_dev(37), false);
        review_single_pin(&mut b, MountNamespaceId { device: 1, inode: 99 });
        let mut pinned = PinnedObjects::empty();
        let mut known = Vec::new();
        match first {
            First::A => {
                absorb(&mut pinned, a, &at);
                absorb(&mut pinned, b, &at);
            }
            First::B => {
                absorb(&mut pinned, b, &at);
                absorb(&mut pinned, a, &at);
            }
        }
        // Apart is scripted: the numbers join on their own, the kernel is
        // never asked. Both views stay filed under the one object.
        look(&mut pinned, &mut known, row.before, &at);
        look(&mut pinned, &mut known, row.before, &at);
        assert_eq!(pinned.raw_to_id.len(), 2, "{at}: both views stay filed");
        assert_eq!(known.len(), 1, "{at}: one identity");
    }

    fn row_btrfs_same_ino_two_subvols(
        row: &TableRow,
        dir: &tempfile::TempDir,
        first: First,
        when: When,
    ) {
        assert_eq!(when, When::Still);
        let at = cell_name(row, first, when);
        let f1 = backing_file(dir, "a.so");
        let f2 = backing_file(dir, "b.so");
        let key = btrfs_maps_key();
        let mut a = forged_pin(key, SHA, &f1);
        set_mount(&mut a, btrfs_mapping(21), subvol_dev(37), false);
        super::test_fixture::repath_single_pin(&mut a, "/subvol-a/lib.so");
        let mut b = forged_pin(key, SHA, &f2);
        set_mount(&mut b, btrfs_mapping(22), subvol_dev(47), false);
        super::test_fixture::repath_single_pin(&mut b, "/subvol-b/lib.so");
        let mut pinned = PinnedObjects::empty();
        let mut known = Vec::new();
        let skipped = match first {
            First::A => {
                absorb(&mut pinned, a, &at);
                absorb(&mut pinned, b, &at)
            }
            First::B => {
                absorb(&mut pinned, b, &at);
                absorb(&mut pinned, a, &at)
            }
        };
        // Two files, never one: one maps key cannot attribute calls to
        // two files, so the whole key is refused loudly instead of joined.
        assert!(!skipped.is_empty(), "{at}: the refusal must be loud");
        look(&mut pinned, &mut known, row.before, &at);
        look(&mut pinned, &mut known, row.before, &at);
        assert!(pinned.raw_to_id.is_empty(), "{at}: nothing stays filed");
    }

    fn row_overlay_pre68(row: &TableRow, dir: &tempfile::TempDir, first: First, when: When) {
        assert_eq!(when, When::Still);
        let at = cell_name(row, first, when);
        let backing = ObjectKey {
            device: Device { major: 0, minor: 21 },
            inode: INODE,
        };
        let fd = overlay(102);
        let f1 = backing_file(dir, "a.so");
        let f2 = backing_file(dir, "b.so");
        let mut prearm = split_prearm_pin(fd, backing, SHA, 1);
        reback(&mut prearm, &f1);
        super::test_fixture::pin_as_opened(&mut prearm);
        let mut scan = view_pin(&module(backing), 103, SHA, 1, true);
        reback(&mut scan, &f2);
        super::test_fixture::pin_as_opened(&mut scan);
        let mut pinned = PinnedObjects::empty();
        let mut known = Vec::new();
        match first {
            First::A => {
                absorb(&mut pinned, prearm, &at);
                absorb(&mut pinned, scan, &at);
            }
            First::B => {
                absorb(&mut pinned, scan, &at);
                absorb(&mut pinned, prearm, &at);
            }
        }
        // The scan pin joins at absorb through the probed key: no transient
        // second object. (Prearm-first only; scan-first joins at the fold.)
        let staged = match first {
            First::A => 1,
            First::B => 2,
        };
        assert_eq!(pinned.by_id.len(), staged, "{at}: joined at absorb");
        look(&mut pinned, &mut known, row.before, &at);
        look(&mut pinned, &mut known, row.before, &at);
        assert!(
            pinned.by_id.values().all(|entry| entry.has_names()),
            "{at}: both views stay known"
        );
    }

    fn row_overlay_post68_agree(
        row: &TableRow,
        dir: &tempfile::TempDir,
        first: First,
        when: When,
    ) {
        assert_eq!(when, When::Still);
        let at = cell_name(row, first, when);
        let fd = overlay(102);
        let f1 = backing_file(dir, "a.so");
        let f2 = backing_file(dir, "b.so");
        let mut a = forged_pin(fd, SHA, &f1);
        set_mount(
            &mut a,
            MappingFileKey {
                mount_id: 102,
                device_major: 0,
                device_minor: 102,
                inode: INODE,
            },
            libc::makedev(0, 102),
            true,
        );
        let mut b = forged_pin(fd, SHA, &f2);
        set_mount(
            &mut b,
            MappingFileKey {
                mount_id: 102,
                device_major: 0,
                device_minor: 102,
                inode: INODE,
            },
            libc::makedev(0, 102),
            true,
        );
        review_single_pin(&mut b, MountNamespaceId { device: 1, inode: 99 });
        let mut pinned = PinnedObjects::empty();
        let mut known = Vec::new();
        match first {
            First::A => {
                absorb(&mut pinned, a, &at);
                absorb(&mut pinned, b, &at);
            }
            First::B => {
                absorb(&mut pinned, b, &at);
                absorb(&mut pinned, a, &at);
            }
        }
        look(&mut pinned, &mut known, row.before, &at);
        look(&mut pinned, &mut known, row.before, &at);
        assert!(
            pinned.by_id.values().all(|entry| entry.has_names()),
            "{at}: both views stay known"
        );
    }

    fn row_two_overlays_one_lower(
        row: &TableRow,
        dir: &tempfile::TempDir,
        first: First,
        when: When,
    ) {
        assert_eq!(when, When::Still);
        let at = cell_name(row, first, when);
        let mut pinned = stage_overlay_pair(dir, first, &at);
        let mut known = Vec::new();
        look(&mut pinned, &mut known, row.before, &at);
        look(&mut pinned, &mut known, row.before, &at);
        assert!(
            pinned.by_id.values().all(|entry| entry.has_names()),
            "{at}: both views stay known"
        );
    }

    fn row_xino_off_same_numbers(
        row: &TableRow,
        dir: &tempfile::TempDir,
        first: First,
        when: When,
    ) {
        xino_off_copy(row, dir, first, when, SHA);
    }

    fn row_xino_off_written_copy(
        row: &TableRow,
        dir: &tempfile::TempDir,
        first: First,
        when: When,
    ) {
        xino_off_copy(row, dir, first, when, "cccccccc");
    }

    fn xino_off_copy(
        row: &TableRow,
        dir: &tempfile::TempDir,
        first: First,
        when: When,
        digest: &str,
    ) {
        assert_eq!(when, When::Still);
        let at = cell_name(row, first, when);
        let key = overlay(102);
        let mapping = MappingFileKey {
            mount_id: 102,
            device_major: 0,
            device_minor: 102,
            inode: INODE,
        };
        let f1 = backing_file(dir, "a.so");
        let f2 = backing_file(dir, "b.so");
        let mut a = forged_pin(key, SHA, &f1);
        set_mount(&mut a, mapping, libc::makedev(0, 102), true);
        let mut b = forged_pin(key, digest, &f2);
        set_mount(&mut b, mapping, libc::makedev(0, 102), true);
        review_single_pin(&mut b, MountNamespaceId { device: 1, inode: 99 });
        if digest != SHA {
            // The kernel showed that it is the file below the copy.
            super::test_fixture::mark_pre_copy_up(&mut a);
        }
        let mut pinned = PinnedObjects::empty();
        let mut known = Vec::new();
        match first {
            First::A => {
                absorb(&mut pinned, a, &at);
                absorb(&mut pinned, b, &at);
            }
            First::B => {
                absorb(&mut pinned, b, &at);
                absorb(&mut pinned, a, &at);
            }
        }
        // Same number, two files: the kernel tells them apart
        // and the copy is filed beside the original.
        look(&mut pinned, &mut known, row.before, &at);
        look(&mut pinned, &mut known, row.before, &at);
        apart_entries(&pinned, &at);
        let identities: BTreeSet<_> = pinned.pinned().map(|it| it.identity()).collect();
        assert_eq!(identities.len(), 1, "{at}: only the bytes tell them apart");
    }

    fn row_xino_on_composed_numbers(
        row: &TableRow,
        dir: &tempfile::TempDir,
        first: First,
        when: When,
    ) {
        assert_eq!(when, When::Still);
        let at = cell_name(row, first, when);
        let f1 = backing_file(dir, "a.so");
        let f2 = backing_file(dir, "b.so");
        let mut a = forged_pin(overlay(102), SHA, &f1);
        set_mount(
            &mut a,
            MappingFileKey {
                mount_id: 102,
                device_major: 0,
                device_minor: 102,
                inode: INODE,
            },
            libc::makedev(0, 102),
            true,
        );
        let mut b = forged_pin(overlay(104), SHA, &f2);
        set_mount(
            &mut b,
            MappingFileKey {
                mount_id: 104,
                device_major: 0,
                device_minor: 104,
                inode: INODE,
            },
            libc::makedev(0, 104),
            true,
        );
        let mut pinned = PinnedObjects::empty();
        let mut known = Vec::new();
        match first {
            First::A => {
                absorb(&mut pinned, a, &at);
                absorb(&mut pinned, b, &at);
            }
            First::B => {
                absorb(&mut pinned, b, &at);
                absorb(&mut pinned, a, &at);
            }
        }
        look(&mut pinned, &mut known, row.before, &at);
        look(&mut pinned, &mut known, row.before, &at);
        apart_entries(&pinned, &at);
        quiet(&mut pinned, &at);
    }

    fn row_bind_mount_two_mount_ids(
        row: &TableRow,
        dir: &tempfile::TempDir,
        first: First,
        when: When,
    ) {
        assert_eq!(when, When::Still);
        let at = cell_name(row, first, when);
        let path = dir.path().join("lib.so");
        std::fs::write(&path, "p11scope-fixture:shared-provider-bytes").unwrap();
        let one = Arc::new(std::fs::File::open(&path).unwrap());
        let two = Arc::new(std::fs::File::open(&path).unwrap());
        let key = overlay(102);
        let mut a = forged_pin(key, SHA, &one);
        set_mount(
            &mut a,
            MappingFileKey {
                mount_id: 21,
                device_major: 0,
                device_minor: 102,
                inode: INODE,
            },
            libc::makedev(0, 102),
            true,
        );
        let mut b = forged_pin(key, SHA, &two);
        set_mount(
            &mut b,
            MappingFileKey {
                mount_id: 22,
                device_major: 0,
                device_minor: 102,
                inode: INODE,
            },
            libc::makedev(0, 102),
            true,
        );
        review_single_pin(&mut b, MountNamespaceId { device: 1, inode: 99 });
        let mut pinned = PinnedObjects::empty();
        let mut known = Vec::new();
        match first {
            First::A => {
                absorb(&mut pinned, a, &at);
                absorb(&mut pinned, b, &at);
            }
            First::B => {
                absorb(&mut pinned, b, &at);
                absorb(&mut pinned, a, &at);
            }
        }
        // One number for both mounts: the same maps key selects both mounts'
        // ranges, so both raws stay filed under the one object.
        look(&mut pinned, &mut known, row.before, &at);
        look(&mut pinned, &mut known, row.before, &at);
        assert_eq!(pinned.raw_to_id.len(), 2, "{at}: both mounts stay filed");
    }

    fn row_hard_link(row: &TableRow, dir: &tempfile::TempDir, first: First, when: When) {
        assert_eq!(when, When::Still);
        let at = cell_name(row, first, when);
        let f1 = backing_file(dir, "a.so");
        let other = dir.path().join("b.so");
        std::fs::hard_link(dir.path().join("a.so"), &other).unwrap();
        use std::os::unix::fs::MetadataExt;
        assert!(f1.metadata().unwrap().nlink() >= 2, "{at}: the link is real");
        let meta = f1.metadata().unwrap();
        let key = ObjectKey {
            device: Device {
                major: u64::from(libc::major(meta.dev())),
                minor: u64::from(libc::minor(meta.dev())),
            },
            inode: meta.ino(),
        };
        let mapping = MappingFileKey {
            mount_id: 31,
            device_major: key.device.major,
            device_minor: key.device.minor,
            inode: meta.ino(),
        };
        let f2 = Arc::new(std::fs::File::open(&other).unwrap());
        let mut a = forged_pin(key, SHA, &f1);
        set_mount(&mut a, mapping, meta.dev(), false);
        super::test_fixture::repath_single_pin(
            &mut a,
            dir.path().join("a.so").to_str().unwrap(),
        );
        let mut b = forged_pin(key, SHA, &f2);
        set_mount(&mut b, mapping, meta.dev(), false);
        super::test_fixture::repath_single_pin(&mut b, other.to_str().unwrap());
        let mut pinned = PinnedObjects::empty();
        let mut known = Vec::new();
        match first {
            First::A => {
                absorb(&mut pinned, a, &at);
                absorb(&mut pinned, b, &at);
            }
            First::B => {
                absorb(&mut pinned, b, &at);
                absorb(&mut pinned, a, &at);
            }
        }
        // Apart is scripted: the shared number joins on its own, the kernel
        // is never asked.
        look(&mut pinned, &mut known, row.before, &at);
        look(&mut pinned, &mut known, row.before, &at);
        assert_eq!(pinned.raw_to_id.len(), 2, "{at}: both names stay filed");
    }

    fn row_map_files_like_for_like(
        row: &TableRow,
        dir: &tempfile::TempDir,
        first: First,
        when: When,
    ) {
        assert_eq!((first, when), (First::A, When::Still));
        let at = cell_name(row, first, when);
        let file = backing_file(dir, "lib.so");
        let mut pins = forged_pin(btrfs_maps_key(), SHA, &file);
        set_mount(&mut pins, btrfs_mapping(21), subvol_dev(37), false);
        let id = pins.pinned().next().unwrap().id;
        let ino = pins.by_id[&id].pin.parts().0;
        // A map_files stat names the stat domain (subvolume device, file
        // number): it meets the held file. The maps rendering of the same
        // file (filesystem device) must not.
        let held = FileId {
            numbers: scopekit_identity::file::keys::StatFileId::from_word(
                subvol_dev(37),
                ino,
                None,
            ),
            kernel: None,
        };
        assert!(pins.is_file(id, &held), "{at}: the map_files stat meets");
        let maps = FileId {
            numbers: scopekit_identity::file::keys::StatFileId::from_word(
                libc::makedev(0, 35),
                ino,
                None,
            ),
            kernel: None,
        };
        assert!(!pins.is_file(id, &maps), "{at}: maps numbers must not meet");
        let stranger = FileId {
            numbers: scopekit_identity::file::keys::StatFileId::from_word(
                subvol_dev(37),
                ino + 1,
                None,
            ),
            kernel: None,
        };
        assert!(!pins.is_file(id, &stranger), "{at}: another file must not meet");
    }

    fn row_two_mounts_identical_images(
        row: &TableRow,
        dir: &tempfile::TempDir,
        first: First,
        when: When,
    ) {
        assert_eq!(when, When::Still);
        let at = cell_name(row, first, when);
        let f1 = backing_file(dir, "a.so");
        let f2 = backing_file(dir, "b.so");
        let a_key = ObjectKey {
            device: Device { major: 7, minor: 0 },
            inode: 11,
        };
        let b_key = ObjectKey {
            device: Device { major: 7, minor: 1 },
            inode: 11,
        };
        let mut a = forged_pin(a_key, SHA, &f1);
        set_mount(
            &mut a,
            MappingFileKey {
                mount_id: 41,
                device_major: 7,
                device_minor: 0,
                inode: 11,
            },
            libc::makedev(7, 0),
            false,
        );
        let mut b = forged_pin(b_key, SHA, &f2);
        set_mount(
            &mut b,
            MappingFileKey {
                mount_id: 42,
                device_major: 7,
                device_minor: 1,
                inode: 11,
            },
            libc::makedev(7, 1),
            false,
        );
        let mut pinned = PinnedObjects::empty();
        let mut known = Vec::new();
        match first {
            First::A => {
                absorb(&mut pinned, a, &at);
                absorb(&mut pinned, b, &at);
            }
            First::B => {
                absorb(&mut pinned, b, &at);
                absorb(&mut pinned, a, &at);
            }
        }
        // Equal bytes on different superblocks are two kernel files; the
        // content test alone must never merge them.
        look(&mut pinned, &mut known, row.before, &at);
        look(&mut pinned, &mut known, row.before, &at);
        apart_entries(&pinned, &at);
        quiet(&mut pinned, &at);
    }

    fn row_tmpfs_repeating_numbers(
        row: &TableRow,
        dir: &tempfile::TempDir,
        first: First,
        when: When,
    ) {
        assert_eq!(when, When::Still);
        let at = cell_name(row, first, when);
        scopekit_identity::file::opened::fake::let_numbers_repeat((7, 7));
        let key = ObjectKey {
            device: Device { major: 0, minor: 27 },
            inode: 219,
        };
        let mapping = MappingFileKey {
            mount_id: 51,
            device_major: 0,
            device_minor: 27,
            inode: 219,
        };
        let f1 = backing_file(dir, "a.so");
        let f2 = backing_file(dir, "b.so");
        let mut a = forged_pin(key, SHA, &f1);
        set_mount(&mut a, mapping, libc::makedev(0, 27), false);
        let mut b = forged_pin(key, SHA, &f2);
        set_mount(&mut b, mapping, libc::makedev(0, 27), false);
        review_single_pin(&mut b, MountNamespaceId { device: 1, inode: 99 });
        let mut pinned = PinnedObjects::empty();
        let mut known = Vec::new();
        let skipped = match first {
            First::A => {
                absorb(&mut pinned, a, &at);
                absorb(&mut pinned, b, &at)
            }
            First::B => {
                absorb(&mut pinned, b, &at);
                absorb(&mut pinned, a, &at)
            }
        };
        // OneFile is scripted, but no question may be asked: repeating
        // numbers prove nothing, so the second file is refused loudly and
        // the first goes on alone.
        assert!(!skipped.is_empty(), "{at}: the refusal must be loud");
        look(&mut pinned, &mut known, row.before, &at);
        look(&mut pinned, &mut known, row.before, &at);
        assert_eq!(pinned.raw_to_id.len(), 1, "{at}: only the first stays filed");
    }

    fn row_smb_bytes_decide(row: &TableRow, dir: &tempfile::TempDir, first: First, when: When) {
        assert_eq!(when, When::Still);
        let at = cell_name(row, first, when);
        scopekit_identity::file::opened::fake::let_numbers_repeat((7, 7));
        let key = ObjectKey {
            device: Device { major: 0, minor: 27 },
            inode: 219,
        };
        let f1 = backing_file(dir, "a.so");
        let f2 = backing_file(dir, "b.so");
        let mut a = forged_pin(key, SHA, &f1);
        set_mount(
            &mut a,
            MappingFileKey {
                mount_id: 51,
                device_major: 0,
                device_minor: 27,
                inode: 219,
            },
            libc::makedev(0, 27),
            false,
        );
        let mut b = forged_pin(key, "ffffffff", &f2);
        set_mount(
            &mut b,
            MappingFileKey {
                mount_id: 51,
                device_major: 0,
                device_minor: 27,
                inode: 219,
            },
            libc::makedev(0, 27),
            false,
        );
        review_single_pin(&mut b, MountNamespaceId { device: 1, inode: 99 });
        let mut pinned = PinnedObjects::empty();
        let mut known = Vec::new();
        let (skipped, digest) = match first {
            First::A => {
                absorb(&mut pinned, a, &at);
                (absorb(&mut pinned, b, &at), SHA)
            }
            First::B => {
                absorb(&mut pinned, b, &at);
                (absorb(&mut pinned, a, &at), "ffffffff")
            }
        };
        // The first one is not mixed with other bytes under its number.
        assert!(!skipped.is_empty(), "{at}: the refusal must be loud");
        look(&mut pinned, &mut known, row.before, &at);
        look(&mut pinned, &mut known, row.before, &at);
        assert_eq!(pinned.pinned().next().unwrap().sha256, digest, "{at}");
        assert_eq!(pinned.raw_to_id.len(), 1, "{at}: only the first stays filed");
    }

