// SPDX-License-Identifier: GPL-3.0-or-later
// SPDX-FileCopyrightText: 2026 Denis Mingulov

    // Timed rows of the one-file table (a change comes): copy-ups, the
    // Changed latch, rename, replace, rewrite, inode reuse, container end.
    /// The two-overlays pair of the fifth row, absorbed in first-seen
    /// order. The backing files live in `dir`; their handles are dropped,
    /// so dropped names are truly gone.
    fn stage_overlay_pair(dir: &tempfile::TempDir, first: First, at: &str) -> PinnedObjects {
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
        match first {
            First::A => {
                absorb(&mut pinned, a, at);
                absorb(&mut pinned, b, at);
            }
            First::B => {
                absorb(&mut pinned, b, at);
                absorb(&mut pinned, a, at);
            }
        }
        pinned
    }

    /// The number of an upper copy: (0,104,16) is recorded for the copy-up
    /// in the two-containers scene; (0,102,16) is its constructed mirror.
    fn copy_key(minor: u32) -> ObjectKey {
        ObjectKey {
            device: Device {
                major: 0,
                minor: u64::from(minor),
            },
            inode: 16,
        }
    }

    /// Copies `name` up: new bytes on disk plus a fresh standing pin of the
    /// changed path under the copy's number. Each container's copy carries
    /// its own bytes, so two copies never share a digest here (equal-bytes
    /// copies are the xino rows' case).
    fn copy_up(
        pinned: &mut PinnedObjects,
        dir: &tempfile::TempDir,
        name: &str,
        key: ObjectKey,
        mount_id: u64,
        digest: &str,
        at: &str,
    ) {
        let path = dir.path().join(name);
        std::fs::write(&path, format!("p11scope-fixture:changed-copy-bytes-{digest}")).unwrap();
        let file = Arc::new(std::fs::File::open(&path).unwrap());
        let mut fresh = forged_pin(key, digest, &file);
        set_mount(
            &mut fresh,
            MappingFileKey {
                mount_id,
                device_major: 0,
                device_minor: key.device.minor,
                inode: 16,
            },
            libc::makedev(0, u32::try_from(key.device.minor).unwrap()),
            true,
        );
        absorb(pinned, fresh, at);
    }

    fn row_copy_up_of_second(
        row: &TableRow,
        dir: &tempfile::TempDir,
        first: First,
        when: When,
    ) {
        let at = cell_name(row, first, when);
        let mut pinned = stage_overlay_pair(dir, first, &at);
        let mut known = Vec::new();
        match when {
            When::Still => panic!("{at}: timed row"),
            When::Before => {
                copy_up(&mut pinned, dir, "b.so", copy_key(104), 104, "cccccccc", &at);
                look(&mut pinned, &mut known, row.after, &at);
                look(&mut pinned, &mut known, row.after, &at);
            }
            When::Between => {
                look(&mut pinned, &mut known, row.before, &at);
                copy_up(&mut pinned, dir, "b.so", copy_key(104), 104, "cccccccc", &at);
                look(&mut pinned, &mut known, row.after, &at);
            }
            When::After => {
                look(&mut pinned, &mut known, row.before, &at);
                look(&mut pinned, &mut known, row.before, &at);
                copy_up(&mut pinned, dir, "b.so", copy_key(104), 104, "cccccccc", &at);
                look(&mut pinned, &mut known, row.after, &at);
            }
        }
        assert_eq!(known.len(), 2, "{at}: the original plus the copy");
        if when != When::Before {
            // Both containers name the original, and the second one shows its copy
            // now: what a program there loads under the old number is the copy.
            let original = the_original(&pinned);
            for (key, shown) in [(overlay(102), true), (overlay(104), false)] {
                assert!(pinned.is_known_under(original, key), "{at}: {key:?}");
                assert_eq!(pinned.is_shown_under(original, key), shown, "{at}: {key:?}");
            }
            assert!(!pinned.is_known_under(original, copy_key(104)), "{at}");
        }
    }

    fn the_original(pinned: &PinnedObjects) -> PinnedObjectId {
        pinned.pinned().find(|it| it.sha256 == SHA).unwrap().id
    }

    fn row_copy_up_of_first(
        row: &TableRow,
        dir: &tempfile::TempDir,
        first: First,
        when: When,
    ) {
        let at = cell_name(row, first, when);
        let mut pinned = stage_overlay_pair(dir, first, &at);
        let mut known = Vec::new();
        // The R69 row: the first-seen name is the one that goes. The file
        // goes on under the other name, but its identity stays the first.
        let (name, key, mount) = match first {
            First::A => ("a.so", copy_key(102), 102),
            First::B => ("b.so", copy_key(104), 104),
        };
        match when {
            When::Still => panic!("{at}: timed row"),
            When::Before => {
                copy_up(&mut pinned, dir, name, key, mount, "cccccccc", &at);
                look(&mut pinned, &mut known, row.after, &at);
                look(&mut pinned, &mut known, row.after, &at);
            }
            When::Between => {
                look(&mut pinned, &mut known, row.before, &at);
                copy_up(&mut pinned, dir, name, key, mount, "cccccccc", &at);
                look(&mut pinned, &mut known, row.after, &at);
            }
            When::After => {
                look(&mut pinned, &mut known, row.before, &at);
                look(&mut pinned, &mut known, row.before, &at);
                copy_up(&mut pinned, dir, name, key, mount, "cccccccc", &at);
                look(&mut pinned, &mut known, row.after, &at);
            }
        }
        assert_eq!(known.len(), 2, "{at}: the original plus the copy");
    }

    fn row_copy_up_twice(row: &TableRow, dir: &tempfile::TempDir, first: First, when: When) {
        let at = cell_name(row, first, when);
        let mut pinned = stage_overlay_pair(dir, first, &at);
        let mut known = Vec::new();
        let twice = |pinned: &mut PinnedObjects| {
            copy_up(pinned, dir, "a.so", copy_key(102), 102, "cccccccc", &at);
            copy_up(pinned, dir, "b.so", copy_key(104), 104, "dddddddd", &at);
        };
        match when {
            When::Still => panic!("{at}: timed row"),
            When::Before => {
                twice(&mut pinned);
                look(&mut pinned, &mut known, row.after, &at);
                look(&mut pinned, &mut known, row.after, &at);
            }
            When::Between => {
                look(&mut pinned, &mut known, row.before, &at);
                twice(&mut pinned);
                look(&mut pinned, &mut known, row.after, &at);
            }
            When::After => {
                look(&mut pinned, &mut known, row.before, &at);
                look(&mut pinned, &mut known, row.before, &at);
                twice(&mut pinned);
                look(&mut pinned, &mut known, row.after, &at);
            }
        }
        assert_eq!(known.len(), 3, "{at}: the original plus both copies");
    }

    fn row_changed_name_stays_changed(
        row: &TableRow,
        dir: &tempfile::TempDir,
        first: First,
        when: When,
    ) {
        assert_eq!(first, First::A);
        let at = cell_name(row, first, when);
        let file = backing_file(dir, "lib.so");
        let mut pinned = forged_pin(overlay(102), SHA, &file);
        set_mount(
            &mut pinned,
            MappingFileKey {
                mount_id: 102,
                device_major: 0,
                device_minor: 102,
                inode: INODE,
            },
            libc::makedev(0, 102),
            true,
        );
        drop(file);
        let mut known = Vec::new();
        // Custody starts while the file is proven; only then it changes.
        let id = pinned.pinned().next().unwrap().id;
        let mut held = pinned.retain_inventory_target(id).unwrap();
        assert_eq!(held.file_answer(), Ok(FileAnswer::Proven), "{at}: proven first");
        let rewrite = |dir: &tempfile::TempDir| {
            std::fs::write(
                dir.path().join("lib.so"),
                "p11scope-fixture:changed-copy-bytes-longer",
            )
            .unwrap();
        };
        let changed_twice = |held: &mut RetainedInventoryTarget, at: &str| {
            assert_eq!(held.file_answer(), Ok(FileAnswer::Changed), "{at}: changed once");
            held.entry.repin();
            assert_eq!(
                held.file_answer(),
                Ok(FileAnswer::Changed),
                "{at}: changed still, even re-read"
            );
        };
        match when {
            When::Still => panic!("{at}: timed row"),
            When::Before => {
                rewrite(dir);
                look(&mut pinned, &mut known, row.after, &at);
                changed_twice(&mut held, &at);
                look(&mut pinned, &mut known, row.after, &at);
            }
            When::Between => {
                look(&mut pinned, &mut known, row.before, &at);
                rewrite(dir);
                changed_twice(&mut held, &at);
                look(&mut pinned, &mut known, row.after, &at);
            }
            When::After => {
                look(&mut pinned, &mut known, row.before, &at);
                look(&mut pinned, &mut known, row.before, &at);
                rewrite(dir);
                changed_twice(&mut held, &at);
                look(&mut pinned, &mut known, row.after, &at);
            }
        }
    }

    /// A plain pin keyed by the live numbers of its backing file.
    fn live_pin(dir: &tempfile::TempDir, name: &str, sha: &str) -> (PinnedObjects, ObjectKey) {
        use std::os::unix::fs::MetadataExt;
        let path = dir.path().join(name);
        let file = match std::fs::File::open(&path) {
            Ok(file) => Arc::new(file),
            Err(_) => backing_file(dir, name),
        };
        let meta = file.metadata().unwrap();
        let key = ObjectKey {
            device: Device {
                major: u64::from(libc::major(meta.dev())),
                minor: u64::from(libc::minor(meta.dev())),
            },
            inode: meta.ino(),
        };
        let mut pins = forged_pin(key, sha, &file);
        set_mount(
            &mut pins,
            MappingFileKey {
                mount_id: 61,
                device_major: key.device.major,
                device_minor: key.device.minor,
                inode: meta.ino(),
            },
            meta.dev(),
            false,
        );
        super::test_fixture::repath_single_pin(
            &mut pins,
            dir.path().join(name).to_str().unwrap(),
        );
        (pins, key)
    }

    fn row_rename_same_file(row: &TableRow, dir: &tempfile::TempDir, first: First, when: When) {
        assert_eq!(first, First::A);
        let at = cell_name(row, first, when);
        let (staged, _) = live_pin(dir, "lib.so", SHA);
        let mut pinned = PinnedObjects::empty();
        absorb(&mut pinned, staged, &at);
        let mut known = Vec::new();
        // A program loads it under the new name after that.
        let rename = |pinned: &mut PinnedObjects| {
            std::fs::rename(dir.path().join("lib.so"), dir.path().join("moved.so")).unwrap();
            let (moved, _) = live_pin(dir, "moved.so", SHA);
            assert!(absorb(pinned, moved, &at).is_empty(), "{at}: it is the known file");
        };
        match when {
            When::Still => panic!("{at}: timed row"),
            When::Before => {
                rename(&mut pinned);
                look(&mut pinned, &mut known, row.after, &at);
                look(&mut pinned, &mut known, row.after, &at);
            }
            When::Between => {
                look(&mut pinned, &mut known, row.before, &at);
                rename(&mut pinned);
                look(&mut pinned, &mut known, row.after, &at);
            }
            When::After => {
                look(&mut pinned, &mut known, row.before, &at);
                look(&mut pinned, &mut known, row.before, &at);
                rename(&mut pinned);
                look(&mut pinned, &mut known, row.after, &at);
            }
        }
    }

    fn row_replaced_same_path(
        row: &TableRow,
        dir: &tempfile::TempDir,
        first: First,
        when: When,
    ) {
        assert_eq!(first, First::A);
        use std::os::unix::fs::MetadataExt;
        let at = cell_name(row, first, when);
        let (staged, old_key) = live_pin(dir, "lib.so", SHA);
        let mut pinned = PinnedObjects::empty();
        absorb(&mut pinned, staged, &at);
        let mut known = Vec::new();
        let replace = |pinned: &mut PinnedObjects, dir: &tempfile::TempDir, at: &str| {
            let fresh = dir.path().join("fresh.so");
            std::fs::write(&fresh, "p11scope-fixture:replacement-bytes").unwrap();
            std::fs::rename(&fresh, dir.path().join("lib.so")).unwrap();
            let file = Arc::new(std::fs::File::open(dir.path().join("lib.so")).unwrap());
            let meta = file.metadata().unwrap();
            assert_ne!(meta.ino(), old_key.inode, "{at}: the numbers are new");
            let key = ObjectKey {
                device: Device {
                    major: u64::from(libc::major(meta.dev())),
                    minor: u64::from(libc::minor(meta.dev())),
                },
                inode: meta.ino(),
            };
            let mut pins = forged_pin(key, "dddddddd", &file);
            set_mount(
                &mut pins,
                MappingFileKey {
                    mount_id: 61,
                    device_major: key.device.major,
                    device_minor: key.device.minor,
                    inode: meta.ino(),
                },
                meta.dev(),
                false,
            );
            super::test_fixture::repath_single_pin(
                &mut pins,
                dir.path().join("lib.so").to_str().unwrap(),
            );
            absorb(pinned, pins, at);
        };
        match when {
            When::Still => panic!("{at}: timed row"),
            When::Before => {
                replace(&mut pinned, dir, &at);
                look(&mut pinned, &mut known, row.after, &at);
                look(&mut pinned, &mut known, row.after, &at);
            }
            When::Between => {
                look(&mut pinned, &mut known, row.before, &at);
                replace(&mut pinned, dir, &at);
                look(&mut pinned, &mut known, row.after, &at);
            }
            When::After => {
                look(&mut pinned, &mut known, row.before, &at);
                look(&mut pinned, &mut known, row.before, &at);
                replace(&mut pinned, dir, &at);
                look(&mut pinned, &mut known, row.after, &at);
            }
        }
        assert_eq!(known.len(), 2, "{at}: the old file plus the new one");
    }

    fn row_rewrite_in_place(
        row: &TableRow,
        dir: &tempfile::TempDir,
        first: First,
        when: When,
    ) {
        assert_eq!(first, First::A);
        use std::os::unix::fs::MetadataExt;
        let at = cell_name(row, first, when);
        let (staged, key) = live_pin(dir, "lib.so", SHA);
        let mut pinned = PinnedObjects::empty();
        absorb(&mut pinned, staged, &at);
        let mut known = Vec::new();
        let rewrite = |pinned: &mut PinnedObjects, dir: &tempfile::TempDir, at: &str| {
            std::fs::write(dir.path().join("lib.so"), "p11scope-fixture:new-bytes-here").unwrap();
            let file = Arc::new(std::fs::File::open(dir.path().join("lib.so")).unwrap());
            let meta = file.metadata().unwrap();
            assert_eq!(meta.ino(), key.inode, "{at}: one file, new bytes");
            let mut pins = forged_pin(key, "dddddddd", &file);
            set_mount(
                &mut pins,
                MappingFileKey {
                    mount_id: 61,
                    device_major: key.device.major,
                    device_minor: key.device.minor,
                    inode: meta.ino(),
                },
                meta.dev(),
                false,
            );
            super::test_fixture::repath_single_pin(
                &mut pins,
                dir.path().join("lib.so").to_str().unwrap(),
            );
            absorb(pinned, pins, at)
        };
        // One kernel file with new bytes: the stale object is evicted, no
        // second object is filed beside it, and the new reading is filed
        // as a rewrite of the key. The next pass re-pins the new bytes.
        let evicted = |pinned: &mut PinnedObjects, at: &str| {
            let (_, rows) = fold_same_kernel_files(pinned);
            let _ = rows;
            let objects = pinned.pinned().count();
            assert_eq!(objects, 0, "{at}: the stale object is evicted");
            assert!(pinned.rewritten().contains_key(&key), "{at}: filed as rewritten");
        };
        match when {
            When::Still => panic!("{at}: timed row"),
            When::Before => {
                let skipped = rewrite(&mut pinned, dir, &at);
                assert!(!skipped.is_empty(), "{at}: the refusal must be loud");
                evicted(&mut pinned, &at);
                evicted(&mut pinned, &at);
            }
            When::Between => {
                look(&mut pinned, &mut known, row.before, &at);
                let skipped = rewrite(&mut pinned, dir, &at);
                assert!(!skipped.is_empty(), "{at}: the refusal must be loud");
                evicted(&mut pinned, &at);
            }
            When::After => {
                look(&mut pinned, &mut known, row.before, &at);
                look(&mut pinned, &mut known, row.before, &at);
                let skipped = rewrite(&mut pinned, dir, &at);
                assert!(!skipped.is_empty(), "{at}: the refusal must be loud");
                evicted(&mut pinned, &at);
            }
        }
        pinned.admit_rewritten(key);
        let file = Arc::new(std::fs::File::open(dir.path().join("lib.so")).unwrap());
        let mut fresh = forged_pin(key, "dddddddd", &file);
        set_mount(
            &mut fresh,
            MappingFileKey {
                mount_id: 61,
                device_major: key.device.major,
                device_minor: key.device.minor,
                inode: key.inode,
            },
            file.metadata().unwrap().dev(),
            false,
        );
        super::test_fixture::repath_single_pin(
            &mut fresh,
            dir.path().join("lib.so").to_str().unwrap(),
        );
        absorb(&mut pinned, fresh, &at);
        let mut known = Vec::new();
        look(&mut pinned, &mut known, 1, &at);
        assert_eq!(
            pinned.by_id.values().next().unwrap().sha256,
            "dddddddd",
            "{at}: the new bytes are filed"
        );
    }

    fn row_ino_reuse_after_delete(
        row: &TableRow,
        dir: &tempfile::TempDir,
        first: First,
        when: When,
    ) {
        assert_eq!(first, First::A);
        let at = cell_name(row, first, when);
        let (staged, key) = live_pin(dir, "lib.so", SHA);
        let mapping = MappingFileKey {
            mount_id: 61,
            device_major: key.device.major,
            device_minor: key.device.minor,
            inode: key.inode,
        };
        let fd_dev = staged.by_id.values().next().unwrap().fd_dev;
        let mut pinned = PinnedObjects::empty();
        absorb(&mut pinned, staged, &at);
        let mut known = Vec::new();
        // The adversarial edge: the new file reuses the number AND the
        // bytes are copied back identically. Numbers plus bytes alone
        // must never join across time.
        let reuse = |pinned: &mut PinnedObjects, dir: &tempfile::TempDir, at: &str| {
            std::fs::remove_file(dir.path().join("lib.so")).unwrap();
            std::fs::write(dir.path().join("lib.so"), "p11scope-fixture:shared-provider-bytes")
                .unwrap();
            let file = Arc::new(std::fs::File::open(dir.path().join("lib.so")).unwrap());
            let mut pins = forged_pin(key, SHA, &file);
            set_mount(&mut pins, mapping, fd_dev, false);
            super::test_fixture::repath_single_pin(
                &mut pins,
                dir.path().join("lib.so").to_str().unwrap(),
            );
            absorb(pinned, pins, at)
        };
        let evicted = |pinned: &mut PinnedObjects, at: &str| {
            // After the contradiction the key is evicted: nothing survives
            // to be stable, and the loud refusal is the assertion.
            let (_, rows) = fold_same_kernel_files(pinned);
            let _ = rows;
            let objects = pinned.pinned().count();
            assert_eq!(objects, 0, "{at}: the contradicting key is evicted");
            assert!(pinned.raw_to_id.is_empty(), "{at}: nothing stays filed");
        };
        match when {
            When::Still => panic!("{at}: timed row"),
            When::Before => {
                let skipped = reuse(&mut pinned, dir, &at);
                assert!(!skipped.is_empty(), "{at}: the refusal must be loud");
                evicted(&mut pinned, &at);
                evicted(&mut pinned, &at);
            }
            When::Between => {
                look(&mut pinned, &mut known, row.before, &at);
                let skipped = reuse(&mut pinned, dir, &at);
                assert!(!skipped.is_empty(), "{at}: the refusal must be loud");
                evicted(&mut pinned, &at);
            }
            When::After => {
                look(&mut pinned, &mut known, row.before, &at);
                look(&mut pinned, &mut known, row.before, &at);
                let skipped = reuse(&mut pinned, dir, &at);
                assert!(!skipped.is_empty(), "{at}: the refusal must be loud");
                evicted(&mut pinned, &at);
            }
        }
    }

    fn row_container_ends(row: &TableRow, dir: &tempfile::TempDir, first: First, when: When) {
        let at = cell_name(row, first, when);
        let mut pinned = stage_overlay_pair(dir, first, &at);
        let mut known = Vec::new();
        // The first-seen container ends and takes its name: the file goes
        // on under the other name, but its identity stays the first.
        let first_key = match first {
            First::A => overlay(102),
            First::B => overlay(104),
        };
        let end = |pinned: &mut PinnedObjects| {
            pinned.raw_to_id.retain(|raw, _| raw.key != first_key);
        };
        match when {
            When::Still | When::Before => panic!("{at}: the file must be seen first"),
            When::Between => {
                look(&mut pinned, &mut known, row.before, &at);
                end(&mut pinned);
                look(&mut pinned, &mut known, row.after, &at);
            }
            When::After => {
                look(&mut pinned, &mut known, row.before, &at);
                look(&mut pinned, &mut known, row.before, &at);
                end(&mut pinned);
                look(&mut pinned, &mut known, row.after, &at);
            }
        }
        assert_eq!(pinned.raw_to_id.len(), 1, "{at}: one name goes on");
    }
