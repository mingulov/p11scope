    /// Two paths to files with the same bytes, each pinned as it is now.
    fn two_real_files(dir: &tempfile::TempDir, keys: [ObjectKey; 2]) -> PinnedObjects {
        let mut both = PinnedObjects::empty();
        for key in keys {
            let mut one = pins(&[(key, SHA, 1)]);
            let name = format!("{}.so", key.device.minor);
            let path = dir.path().join(&name);
            let file = if path.exists() {
                Arc::new(std::fs::File::open(&path).unwrap())
            } else {
                backing_file(dir, &name)
            };
            reback(&mut one, &file);
            for entry in one.by_id.values_mut() {
                entry.repin();
            }
            assert!(both.absorb(one).is_empty());
        }
        own_all_raws(&mut both);
        both
    }

    fn change(dir: &tempfile::TempDir, key: ObjectKey) {
        let path = dir.path().join(format!("{}.so", key.device.minor));
        std::fs::write(path, "a copy that was changed in one container").unwrap();
    }

    #[test]
    fn without_an_answer_the_files_stay_apart_and_it_is_told() {
        let_kernel_say_for_test(ScriptedAnswer::Unavailable(SHA));
        let dir = tempfile::tempdir().unwrap();
        let mut pinned = two_real_files(&dir, [overlay(102), overlay(104)]);

        let (folded, rows) = fold_same_kernel_files(&mut pinned);
        assert_eq!((folded, rows.len(), pinned.pinned().count()), (0, 1, 2));
        // The report recognises the row that is really made here.
        assert_eq!(
            crate::render::capture_skipped_out(&rows[0]).reason,
            crate::render::SHARED_OVERLAY_UNCERTAINTY,
            "{rows:?}"
        );
        // It stays true, and it is said, until there is an answer.
        let (folded, rows) = fold_same_kernel_files(&mut pinned);
        assert_eq!((folded, rows.len(), pinned.pinned().count()), (0, 1, 2));
    }

    /// A copy made before the kernel was asked gets the same answer.
    #[test]
    fn a_copy_of_the_files_is_folded_as_well() {
        let_kernel_say_for_test(ScriptedAnswer::OneFile);
        let dir = tempfile::tempdir().unwrap();
        let mut pinned = two_real_files(&dir, [overlay(102), overlay(104)]);
        let mut copy = pinned.clone();
        assert_eq!(fold_same_kernel_files(&mut pinned).0, 1);
        assert_eq!(fold_same_kernel_files(&mut copy).0, 1);
    }

    /// Kernels before 6.8 show both containers' file under one number.
    #[test]
    fn one_number_for_two_openings_is_a_question_for_the_kernel() {
        let key = overlay(102);
        for (answer, objects) in [
            (ScriptedAnswer::OneFile, 1),
            (ScriptedAnswer::Apart, 0),
            (ScriptedAnswer::Unavailable(SHA), 0),
        ] {
            let_kernel_say_for_test(answer);
            let dir = tempfile::tempdir().unwrap();
            let opened = |name: &str, namespace| {
                let mut container = module(key);
                container.mount_namespace.inode = namespace;
                let mut pins = view_pin(&container, namespace, SHA, 1, true);
                reback(&mut pins, &backing_file(&dir, name));
                super::test_fixture::pin_as_opened(&mut pins);
                own_all_raws(&mut pins);
                pins
            };
            let mut pinned = opened("a.so", 1);
            let rows = pinned.absorb(opened("b.so", 2));
            assert_eq!(pinned.by_id.len(), objects, "{answer:?}: {rows:?}");
            assert_eq!(rows.is_empty(), objects == 1, "{answer:?}: {rows:?}");
        }
    }

    #[test]
    fn files_without_an_answer_do_not_hold_up_the_others() {
        let_kernel_say_for_test(ScriptedAnswer::Unavailable(SHA));
        let mut pinned = pins(&[
            (overlay(102), SHA, 1),
            (overlay(104), SHA, 1),
            (overlay(106), "ffffffff", 1),
            (overlay(108), "ffffffff", 1),
        ]);
        own_all_raws(&mut pinned);
        let (folded, rows) = fold_same_kernel_files(&mut pinned);
        assert_eq!((folded, rows.len(), pinned.pinned().count()), (1, 1, 3));
    }

    #[test]
    fn a_file_goes_on_until_its_last_name_shows_another_one() {
        let_kernel_say_for_test(ScriptedAnswer::OneFile);
        let dir = tempfile::tempdir().unwrap();
        let (a, b) = (overlay(102), overlay(104));
        let mut pinned = two_real_files(&dir, [a, b]);
        assert_eq!(fold_same_kernel_files(&mut pinned).0, 1);
        let id = pinned.pinned().next().unwrap().id;
        let shown = pinned.by_id[&id].names.list().iter().map(|name| (name.fd_dev, name.pin.parts().0)).collect::<Vec<_>>();
        let is_shown = |pinned: &PinnedObjects| -> Vec<bool> {
            shown.iter().map(|it| pinned.is_shown_as(id, *it)).collect()
        };
        assert_eq!(is_shown(&pinned), [true, true]);
        // A program of either container is found by its keys and identity.
        let watched = pinned.retain_inventory_target(id).unwrap();
        let mapped_as = |changed: bool| -> Vec<_> {
            let shown = watched.names().mapped_as(changed);
            shown.iter().map(|it| (it.dev, it.ino)).collect()
        };
        let mut keys = watched.names().maps_keys();
        keys.sort();
        assert_eq!(keys, [a, b]);
        assert_eq!(mapped_as(false), shown);

        change(&dir, a);
        assert_eq!(pinned.check_unchanged(), Ok(true));
        // The changed copy is not this object any more.
        assert_eq!(is_shown(&pinned), [false, true]);
        assert_eq!((mapped_as(false), mapped_as(true)), (shown[1..].to_vec(), shown.clone()));
        // Whoever is told so must not read or hook the changed file.
        let read = |file: Arc<std::fs::File>| {
            let mut bytes = [0; 8];
            std::os::unix::fs::FileExt::read_exact_at(&*file, &mut bytes, 0).unwrap();
            bytes
        };
        assert_eq!(&read(pinned.file_for(id).unwrap()), b"p11scope");
        let target = pinned.retain_inventory_target(id).unwrap();
        assert_eq!(target.check_unchanged(), Ok(true));
        assert_eq!(&read(target.borrowed_file_and_digest().0), b"p11scope");
        assert_eq!(
            std::fs::read(target.attach_path()).unwrap()[..8],
            *b"p11scope"
        );
        fold_same_kernel_files(&mut pinned);
        assert_eq!(pinned.pinned().map(|it| (it.id, it.key)).collect::<Vec<_>>(), [(id, b)]);

        change(&dir, b);
        assert_eq!(pinned.check_unchanged(), Ok(false));
    }

    #[test]
    fn a_name_that_nobody_uses_any_more_is_dropped() {
        let_kernel_say_for_test(ScriptedAnswer::OneFile);
        let dir = tempfile::tempdir().unwrap();
        let (a, b) = (overlay(102), overlay(104));
        let mut pinned = two_real_files(&dir, [a, b]);
        assert_eq!(fold_same_kernel_files(&mut pinned).0, 1);
        assert!(pinned.by_id.values().all(|entry| entry.has_names()));

        pinned.raw_to_id.retain(|raw, _| raw.key != a);
        fold_same_kernel_files(&mut pinned);

        let entry = pinned.by_id.values().next().unwrap();
        assert_eq!(entry.raw.key, b);
        assert!(!entry.has_names());
    }

    /// `inventory` reports a file under its key, so the key must not depend on
    /// which path a pass opened first.
    #[test]
    fn every_pass_finds_the_file_under_the_name_it_had_before() {
        let_kernel_say_for_test(ScriptedAnswer::OneFile);
        let dir = tempfile::tempdir().unwrap();
        let (a, b) = (overlay(102), overlay(104));
        let mut before = two_real_files(&dir, [a, b]);
        assert_eq!(fold_newly_opened(&mut before).0, 1);
        let key = before.pinned().next().unwrap().key;

        for order in [[b, a], [a, b]] {
            let mut pass = two_real_files(&dir, order);
            assert_eq!(fold_newly_opened(&mut pass).0, 1);
            assert_eq!(pass.pinned().map(|it| it.key).collect::<Vec<_>>(), [key]);
        }
        // Also when a pass sees only the other path.
        let mut pass = PinnedObjects::empty();
        for (id, entry) in two_real_files(&dir, [b, a]).by_id {
            if entry.raw.key == b {
                pass.raw_to_id.insert(entry.raw.clone(), id);
                pass.by_id.insert(id, entry);
            }
        }
        fold_newly_opened(&mut pass);
        assert_eq!(pass.pinned().map(|it| it.key).collect::<Vec<_>>(), [key]);
    }
