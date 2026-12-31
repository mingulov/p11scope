// SPDX-License-Identifier: GPL-3.0-or-later
// SPDX-FileCopyrightText: 2026 Denis Mingulov

    /// Two paths to files with the same bytes, each pinned as it is now.
    fn two_real_files<const N: usize>(dir: &tempfile::TempDir, keys: [ObjectKey; N]) -> PinnedObjects {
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
            crate::report_reasons::SHARED_OVERLAY_UNCERTAINTY,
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
            (ScriptedAnswer::Apart, 2),
            (ScriptedAnswer::Unavailable(SHA), 1),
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
            let told = !matches!(answer, ScriptedAnswer::Unavailable(_));
            assert_eq!(rows.is_empty(), told, "{answer:?}: {rows:?}");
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

    /// Pins that know only the programs of the second container report the file
    /// as those that know all, whether these are still there or come again.
    #[test]
    fn pins_of_one_program_do_not_rename_the_file_for_the_others() {
        let_kernel_say_for_test(ScriptedAnswer::OneFile);
        for others_stay in [true, false] {
            let dir = tempfile::tempdir().unwrap();
            let (a, b) = (overlay(102), overlay(104));
            let mut all = two_real_files(&dir, [a, b]);
            assert_eq!(fold_newly_opened(&mut all).0, 1);
            let known = all.pinned().next().unwrap().key;
            let other = if known == a { b } else { a };
            let mut one = all.clone();
            one.raw_to_id.retain(|raw, _| raw.key == other);
            let all = others_stay.then_some(all);
            fold_same_kernel_files(&mut one);
            let id = one.pinned().next().unwrap().id;
            assert_eq!(one.summary(id).unwrap().key, other);
            let reported = if others_stay { known } else { other };
            assert_eq!(one.reported_key(id), Some(reported));

            let mut next = two_real_files(&dir, [b, a]);
            assert_eq!(fold_newly_opened(&mut next).0, 1);
            assert_eq!(next.pinned().next().unwrap().key, known);
            assert_eq!(one.reported_key(id), Some(known));
            drop(all);
        }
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

    /// Kernels before 6.8 show the number of the file below an overlay in maps,
    /// not the one that `stat` shows for the path that was named. A report has
    /// the one from maps, though the named path was opened first.
    #[test]
    fn a_file_named_in_advance_is_reported_under_the_number_that_maps_show() {
        let_kernel_say_for_test(ScriptedAnswer::OneFile);
        let dir = tempfile::tempdir().unwrap();
        let (stat, maps) = (overlay(102), overlay(22));
        let one = |key: ObjectKey, named: bool| {
            let mut pinned = two_real_files(&dir, [stat, maps]);
            pinned.by_id.retain(|_, entry| entry.raw.key == key);
            pinned.raw_to_id.retain(|raw, _| raw.key == key);
            if named {
                pinned.raw_ownership.clear();
                pinned.raw_to_id.clear();
                let (id, entry) = pinned.by_id.iter_mut().next().unwrap();
                entry.raw = RawObjectInstance::manifest(key, entry.path.clone()).unwrap();
                entry.probed_maps_key = Some(maps);
                pinned.raw_to_id.insert(entry.raw.clone(), *id);
            }
            fold_newly_opened(&mut pinned);
            pinned
        };
        let named = one(stat, true);
        let id = named.pinned().next().unwrap().id;
        assert_eq!(named.reported_key(id), Some(maps), "before any program");
        // Twice: the program that has the library ends, and another one comes.
        for _ in 0..2 {
            let pass = one(maps, false);
            let shown: Vec<_> = pass.pinned().map(|it| (it.id, it.key)).collect();
            assert_eq!(shown.iter().map(|it| it.1).collect::<Vec<_>>(), [maps]);
            assert_eq!(pass.reported_key(shown[0].0), Some(maps));
            assert_eq!(named.reported_key(id), Some(maps));
            assert!(pass.exactly_matches(shown[0].0, &named, id));
        }
    }

    /// Every report shows a file under the number that programs see in their maps.
    /// Before 6.8 that is the number below the overlay, and the mount has another
    /// one: `inventory` once showed that, and nobody could find the library by it.
    #[test]
    fn the_identity_shows_the_number_that_maps_show_and_compares_by_the_mount() {
        let_kernel_say_for_test(ScriptedAnswer::OneFile);
        let dir = tempfile::tempdir().unwrap();
        let (mount, maps) = (overlay(42), overlay(22));
        let shown = |pinned: &PinnedObjects| {
            let identity = pinned.pinned().next().unwrap().identity();
            (identity, identity.json_device_inode())
        };
        let expected = serde_json::json!({
            "device": {"major": maps.device.major, "minor": maps.device.minor},
            "inode": maps.inode,
        });

        // A program has it mapped: the scan found it under the number in its maps.
        let mut mapped = two_real_files(&dir, [maps, mount]);
        mapped.by_id.retain(|_, entry| entry.raw.key == maps);
        mapped.raw_to_id.retain(|raw, _| raw.key == maps);
        for entry in mapped.by_id.values_mut() {
            entry.mapping.device_major = mount.device.major;
            entry.mapping.device_minor = mount.device.minor;
        }
        let (by_program, json) = shown(&mapped);
        assert_eq!(json, expected);
        assert_eq!(
            by_program.to_string(),
            format!("dev {}:{} inode {}", maps.device.major, maps.device.minor, maps.inode)
        );

        // It was named in advance, and the probe told what maps will show.
        let mut named = mapped.clone();
        let_files_be_new_for_test(&mut named);
        for entry in named.by_id.values_mut() {
            entry.raw.key = mount;
            entry.probed_maps_key = Some(maps);
        }
        let (by_name, json) = shown(&named);
        assert_eq!(json, expected);
        assert_eq!(by_name, by_program, "the shown number decides nothing");
        assert_eq!(by_name.cmp(&by_program), std::cmp::Ordering::Equal);
    }

    /// One file that was named in advance by two paths, as for two containers.
    /// The paths are links, so that another file there leaves the old one alone.
    fn named_by_two_paths(dir: &tempfile::TempDir) -> (PinnedObjects, PinnedObjectId, [String; 2]) {
        let_kernel_say_for_test(ScriptedAnswer::OneFile);
        let keys = [overlay(102), overlay(104)];
        let mut pinned = two_real_files(dir, keys);
        let paths = keys.map(|key| {
            let file = dir.path().join(format!("{}.so", key.device.minor));
            let path = dir.path().join(format!("named-{}.so", key.device.minor));
            std::os::unix::fs::symlink(file, &path).unwrap();
            path.to_str().unwrap().to_string()
        });
        pinned.raw_ownership.clear();
        for (id, entry) in &mut pinned.by_id {
            pinned.raw_to_id.remove(&entry.raw);
            let at = keys.iter().position(|key| *key == entry.raw.key).unwrap();
            entry.raw = RawObjectInstance::prearm(keys[at], paths[at].clone()).unwrap();
            entry.path = paths[at].clone();
            pinned.raw_to_id.insert(entry.raw.clone(), *id);
        }
        assert_eq!(fold_same_kernel_files(&mut pinned).0, 1);
        let id = pinned.pinned().next().unwrap().id;
        (pinned, id, paths)
    }

    /// The operator's inputs for the named paths of `pinned`.
    fn named_inputs(pinned: &PinnedObjects) -> Vec<PrearmPinnedInput> {
        let named = pinned.raw_to_id.keys().filter(|raw| raw.prearm);
        named
            .map(|raw| PrearmPinnedInput {
                path: raw.path.clone(),
                opened_at: Some(raw.path.clone().into()),
                led_elsewhere: LedElsewhere::No,
                key: raw.key,
                proved: Vec::new(),
                non_executable: Vec::new(),
            })
            .collect()
    }

    fn look_at_named(pinned: &PinnedObjects, id: PinnedObjectId) -> NamedAnswer {
        let inputs = &named_inputs(pinned);
        pinned.named_provider_answer(id, inputs)
    }

    fn lost_paths(answer: &NamedAnswer) -> Vec<(&str, Option<&str>)> {
        let lost = answer.lost.iter();
        lost.map(|it| (it.path.as_str(), it.unknown.as_deref())).collect()
    }

    fn put_another_file_at(dir: &tempfile::TempDir, path: &str, bytes: &str) {
        let new = dir.path().join("new.so");
        std::fs::write(&new, bytes).unwrap();
        std::fs::rename(new, path).unwrap();
    }

    #[test]
    fn another_file_at_one_of_two_named_paths_is_told() {
        for at in 0..2 {
            let dir = tempfile::tempdir().unwrap();
            let (pinned, id, paths) = named_by_two_paths(&dir);
            let before = look_at_named(&pinned, id);
            assert_eq!((&before.file, before.lost.len()), (&Ok(FileAnswer::Proven), 0));
            assert!(!pinned.provider_changed(), "nothing was replaced");

            put_another_file_at(&dir, &paths[at], "a new version of the library");
            // The object, its hooks and the other container's calls go on.
            let after = look_at_named(&pinned, id);
            assert_eq!(after.file, Ok(FileAnswer::Proven));
            assert_eq!(pinned.change_bracket(id), None);
            assert_eq!(lost_paths(&after), [(paths[at].as_str(), None)]);
            assert!(pinned.provider_changed(), "path {at} leads to another file");
        }
    }

    /// A container that ended loses no calls, so its path is no loss.
    #[test]
    fn a_named_path_that_is_gone_is_not_told() {
        let dir = tempfile::tempdir().unwrap();
        let (pinned, id, paths) = named_by_two_paths(&dir);
        for path in paths {
            std::fs::remove_file(path).unwrap();
            let answer = look_at_named(&pinned, id);
            assert_eq!(answer.file, Ok(FileAnswer::Proven));
            assert_eq!(lost_paths(&answer), []);
            assert!(!pinned.provider_changed());
        }
    }

    /// The library in one container was replaced, and the container was stopped
    /// before the capture ended. Programs there may have used the new file.
    #[test]
    fn a_path_that_led_to_another_file_and_is_gone_is_told() {
        let dir = tempfile::tempdir().unwrap();
        let (pinned, id, paths) = named_by_two_paths(&dir);
        change(&dir, overlay(104));
        std::fs::remove_file(&paths[1]).unwrap();
        let answer = look_at_named(&pinned, id);
        assert_eq!(answer.file, Ok(FileAnswer::Proven));
        assert_eq!(lost_paths(&answer), [(paths[1].as_str(), None)]);
    }

    /// The file is as it was, but the path no longer has it: something else may
    /// have been there before the path was gone.
    #[test]
    fn a_file_that_was_taken_from_its_path_is_not_known_to_be_unused() {
        let dir = tempfile::tempdir().unwrap();
        let (pinned, id, paths) = named_by_two_paths(&dir);
        for name in pinned.by_id[&id].names.list().iter_mut() {
            name.overlay = false;
        }
        std::fs::remove_file(dir.path().join("104.so")).unwrap();
        let answer = look_at_named(&pinned, id);
        assert_eq!(answer.file, Ok(FileAnswer::Proven));
        let lost = lost_paths(&answer);
        assert_eq!(lost.iter().map(|it| it.0).collect::<Vec<_>>(), [&paths[1]]);
        assert!(lost[0].1.unwrap().contains("removed or replaced"), "{lost:?}");
        assert!(!pinned.provider_changed());
    }

    /// The path is a link that is pointed at a new version. The old file stays as
    /// it was, so only a look at the path can tell.
    #[test]
    fn a_link_that_led_to_another_file_is_told_after_it_is_gone() {
        for (bytes, seen) in [
            (Some("a new version of the library"), "for some time"),
            (None, "may have led to another file"),
        ] {
            for comes_back in [false, true] {
                let dir = tempfile::tempdir().unwrap();
                let (pinned, id, paths) = named_by_two_paths(&dir);
                let mut inputs = named_inputs(&pinned);
                look_at_named_paths(&pinned, &mut inputs);
                assert!(inputs.iter().all(|it| it.led_elsewhere == LedElsewhere::No));

                let old = std::fs::read_link(&paths[1]).unwrap();
                let same_bytes = std::fs::read_to_string(&paths[0]).unwrap();
                put_another_file_at(&dir, &paths[1], bytes.unwrap_or(&same_bytes));
                look_at_named_paths(&pinned, &mut inputs);
                std::fs::remove_file(&paths[1]).unwrap();
                if comes_back {
                    std::os::unix::fs::symlink(old, &paths[1]).unwrap();
                }
                look_at_named_paths(&pinned, &mut inputs);

                let named = &inputs[..];
                let answer = pinned.named_provider_answer(id, named);
                assert_eq!(answer.file, Ok(FileAnswer::Proven));
                let lost = lost_paths(&answer);
                if comes_back && bytes.is_none() {
                    assert_eq!(lost, [], "as after a restart of the container");
                    continue;
                }
                assert_eq!(lost.iter().map(|it| it.0).collect::<Vec<_>>(), [&paths[1]]);
                assert!(lost[0].1.unwrap().contains(seen), "{lost:?}");
            }
        }
    }

    /// The path of a file that a program loaded is one in its container. On the
    /// host another file can be there, or none.
    #[test]
    fn only_paths_that_the_operator_named_are_looked_at() {
        for by_operator in [true, false] {
            let dir = tempfile::tempdir().unwrap();
            let (pinned, id, paths) = named_by_two_paths(&dir);
            for path in &paths {
                put_another_file_at(&dir, path, "what the host has there");
            }
            let mut inputs = named_inputs(&pinned);
            for input in inputs.iter_mut().filter(|_| !by_operator) {
                input.opened_at = None;
            }
            let named = &inputs[..];
            let answer = pinned.named_provider_answer(id, named);
            let want = if by_operator { FileAnswer::Changed } else { FileAnswer::Proven };
            assert_eq!(answer.file, Ok(want));
            assert_eq!(lost_paths(&answer), []);
        }
    }

    /// With `--pid` the path is below the root of that process. The process ends
    /// and takes the path along, but nobody replaced the file.
    #[test]
    fn a_path_in_a_process_that_ended_is_no_changed_file() {
        let mut child = std::process::Command::new("true").spawn().unwrap();
        let pid = child.id();
        child.wait().unwrap();
        let key = ObjectKey { device: Device { major: 8, minor: 1 }, inode: INODE };
        let dir = tempfile::tempdir().unwrap();
        let (mut pinned, path, _file) = staged_real_pin(&dir, "provider.so", key);
        for entry in pinned.by_id.values_mut() {
            entry.overlay = false;
        }
        let id = pinned.pinned().next().unwrap().id;
        let (mut raw, _) = pinned.raw_to_id.map.pop_first().unwrap();
        raw.path = path.to_str().unwrap().into();
        pinned.raw_to_id.insert(raw, id);
        let mut inputs = named_inputs(&pinned);
        for (opened_at, want) in [
            (format!("/proc/{pid}/root{}", path.display()), FileAnswer::Proven),
            (format!("/proc/self/root{}.other", path.display()), FileAnswer::Changed),
        ] {
            inputs[0].opened_at = Some(opened_at.into());
            let named = &inputs[..];
            assert_eq!(pinned.named_provider_answer(id, named).file, Ok(want));
        }
    }

    /// A container that was started again shows the file under other numbers.
    /// Whether it is the file only the kernel can tell.
    #[test]
    fn other_numbers_at_a_named_path_are_a_question_for_the_kernel() {
        for (answer, told) in [
            (ScriptedAnswer::OneFile, None),
            (ScriptedAnswer::Apart, Some(None)),
            (ScriptedAnswer::Unavailable(SHA), Some(Some("scripted"))),
        ] {
            let dir = tempfile::tempdir().unwrap();
            let (pinned, id, paths) = named_by_two_paths(&dir);
            let bytes = std::fs::read_to_string(&paths[0]).unwrap();
            put_another_file_at(&dir, &paths[1], &bytes);
            let_kernel_say_for_test(answer);
            let one = look_at_named(&pinned, id);
            assert_eq!(one.file, Ok(FileAnswer::Proven));
            let lost = lost_paths(&one).into_iter().map(|it| it.1).next();
            assert_eq!(lost, told, "{answer:?}");
            assert_eq!(pinned.provider_changed(), told == Some(None), "{answer:?}");

            // The same at every path decides about the file itself.
            put_another_file_at(&dir, &paths[0], &bytes);
            let for_all = look_at_named(&pinned, id).file;
            match told {
                None => assert_eq!(for_all, Ok(FileAnswer::Proven)),
                Some(None) => assert_eq!(for_all, Ok(FileAnswer::Changed)),
                Some(Some(_)) => assert!(for_all.is_err(), "{for_all:?}"),
            }
        }
    }

    /// The operator chose a backend that loads no BPF: the kernel would say here
    /// that nothing changed, but it is not asked.
    #[test]
    fn the_kernel_is_not_asked_when_the_operator_does_not_want_it() {
        let dir = tempfile::tempdir().unwrap();
        let (pinned, id, paths) = named_by_two_paths(&dir);
        let bytes = std::fs::read_to_string(&paths[0]).unwrap();
        put_another_file_at(&dir, &paths[1], &bytes);
        let inputs = &named_inputs(&pinned);
        do_not_ask_kernel();
        let answer = pinned.named_provider_answer(id, inputs);
        assert_eq!(answer.file, Ok(FileAnswer::Proven));
        assert_eq!(lost_paths(&answer), [(paths[1].as_str(), Some(KERNEL_NOT_ASKED))]);

        // Nothing is known about the files any more.
        let_kernel_say_for_test(ScriptedAnswer::OneFile);
        do_not_ask_kernel();
        let mut two = two_real_files(&dir, [overlay(102), overlay(104)]);
        assert_eq!(fold_newly_opened(&mut two).1.len(), 1);
        assert_eq!(two.pinned().count(), 2);
        // Files that got no identity meanwhile are one when it is asked.
        let_kernel_say_for_test(ScriptedAnswer::OneFile);
        let mut two = two_real_files(&dir, [overlay(102), overlay(104)]);
        assert_eq!(fold_newly_opened(&mut two).1.len(), 0);
        assert_eq!(two.pinned().count(), 1);
    }

    /// A container touched its library, so its overlay shows a copy with the same
    /// number and bytes. Programs that loaded the library before still have the
    /// old file. The kernel tells them apart, and the copy gets hooks beside it as
    /// soon as each has a name of its own.
    #[test]
    fn a_copy_that_the_kernel_names_is_an_object_beside_the_file_before() {
        let_kernel_say_for_test(ScriptedAnswer::Apart);
        let dir = tempfile::tempdir().unwrap();
        let key = overlay(102);
        let opened = |name: &str| {
            let mut pins = super::test_fixture::prearm_pin(key, SHA, 1);
            reback(&mut pins, &backing_file(&dir, name));
            super::test_fixture::pin_as_opened(&mut pins);
            pins
        };
        let mut pinned = opened("before.so");
        let before = pinned.pinned().next().unwrap().id;
        std::fs::write(dir.path().join("before.so"), "no name shows the old file now").unwrap();

        let copy = opened("copy.so");
        let rows = pinned.absorb(copy.clone());
        let reasons: Vec<_> = rows.iter().map(|row| row.reason.as_str()).collect();
        assert_eq!(reasons, [crate::report_reasons::SECOND_COPY_REASON]);
        assert_eq!(pinned.pinned().count(), 1);

        let path = super::test_fixture::PATH;
        let mut proven = copy;
        let shown = format!("{path} (changed copy)");
        super::test_fixture::repath_single_pin(&mut proven, &shown);
        assert_eq!(pinned.absorb(proven), vec![]);
        assert_eq!(pinned.id_for_prearm(key, path), Some(before));
        let copy = pinned.id_for_prearm(key, &shown).unwrap();
        assert_ne!(copy, before);
        assert_eq!(pinned.pinned().count(), 2);
        assert!(!pinned.rejects(key));
    }

    /// A scan that meets the copy gives it hooks as well.
    #[test]
    fn a_scan_that_meets_a_named_copy_gives_it_hooks() {
        let_kernel_say_for_test(ScriptedAnswer::Apart);
        let dir = tempfile::tempdir().unwrap();
        let key = overlay(102);
        let mut pinned = super::test_fixture::prearm_pin(key, SHA, 1);
        reback(&mut pinned, &backing_file(&dir, "before.so"));
        super::test_fixture::pin_as_opened(&mut pinned);
        std::fs::write(dir.path().join("before.so"), "no name shows the old file now").unwrap();

        let mut scanned = view_pin(&module(key), 1, SHA, 1, true);
        reback(&mut scanned, &backing_file(&dir, "copy.so"));
        super::test_fixture::pin_as_opened(&mut scanned);
        own_all_raws(&mut scanned);

        assert_eq!(pinned.absorb(scanned), vec![]);
        assert_eq!(pinned.pinned().count(), 2);
    }

    /// The times of the original were read after the touch, so they are those of
    /// the copy. Then a scan meets the copy, under the numbers that `maps` shows
    /// before Linux 6.8.
    #[test]
    fn an_original_with_the_times_of_its_copy_is_not_joined_with_it() {
        let_kernel_say_for_test(ScriptedAnswer::Apart);
        let dir = tempfile::tempdir().unwrap();
        let _file = backing_file(&dir, "lib.so");
        let key = overlay(67);
        let named = |ino| {
            kernel_key::let_kernel_name_files(move |_| {
                let key = p11scope_ebpf_common::MemberFileKey { dev: 0x42, ino };
                Some(kernel_key::KernelFile::new(key, 0xef53))
            })
        };
        let opened = |mut pins: PinnedObjects| {
            let file = std::fs::File::open(dir.path().join("lib.so")).unwrap();
            reback(&mut pins, &Arc::new(file));
            super::test_fixture::pin_as_opened(&mut pins);
            for entry in pins.by_id.values_mut() {
                entry.overlay = true;
                entry.kernel_file().unwrap();
            }
            pins
        };
        let original = named(173);
        let mut pinned = opened(super::test_fixture::prearm_pin(key, SHA, 1));
        drop(original);
        let _copy = named(181);
        let shown = format!("{} (changed copy)", super::test_fixture::PATH);
        let mut copy = super::test_fixture::prearm_pin(key, SHA, 1);
        super::test_fixture::repath_single_pin(&mut copy, &shown);
        pinned.absorb(opened(copy));
        fold_same_kernel_files(&mut pinned);
        assert_eq!(pinned.pinned().count(), 2);
        let mut in_maps = overlay(66);
        in_maps.inode = 181;
        pinned.absorb(opened(super::test_fixture::split_scan_pin(in_maps, key, SHA, 1)));
        fold_same_kernel_files(&mut pinned);
        assert_eq!(pinned.pinned().count(), 2);
    }

    /// The copy that a container changed has the numbers of the old file.
    #[test]
    fn a_changed_copy_at_a_named_path_is_told() {
        let dir = tempfile::tempdir().unwrap();
        let (pinned, id, paths) = named_by_two_paths(&dir);
        change(&dir, overlay(104));
        let answer = look_at_named(&pinned, id);
        assert_eq!(answer.file, Ok(FileAnswer::Proven));
        assert_eq!(lost_paths(&answer), [(paths[1].as_str(), None)]);
    }

    /// The file goes by a container's path, and that container changes its copy.
    /// At this moment the path on the host is read again after a `chmod`.
    #[test]
    fn a_name_that_is_read_again_keeps_the_file_going() {
        for host_changed in [false, true] {
            let_kernel_say_for_test(ScriptedAnswer::OneFile);
            let dir = tempfile::tempdir().unwrap();
            let (container, host) = (overlay(102), overlay(104));
            let mut pinned = two_real_files(&dir, [container, host]);
            for entry in pinned.by_id.values_mut() {
                let mut digest = scopekit_heldfile::hash::RunningDigest::default();
                digest.update(&std::fs::read(dir.path().join("104.so")).unwrap());
                entry.sha256 = digest.finish();
                entry.overlay = entry.raw.key == container;
            }
            assert_eq!(fold_same_kernel_files(&mut pinned).0, 1);
            let entry = pinned.by_id.values().next().unwrap();
            assert_eq!(entry.raw.key, container);
            change(&dir, container);
            if host_changed {
                change(&dir, host);
            } else {
                use std::os::unix::fs::PermissionsExt;
                let mode = std::fs::Permissions::from_mode(0o700);
                std::fs::set_permissions(dir.path().join("104.so"), mode).unwrap();
            }

            let first = entry.ask_for(std::time::Duration::ZERO).unwrap();
            let end = crate::clock::now() + std::time::Duration::from_secs(30);
            let last = entry.ask_until(end).unwrap();
            let shown = entry.standing().raw.key;
            if host_changed {
                assert_eq!((first, last), (FileAnswer::Changed, FileAnswer::Changed));
            } else {
                assert_eq!((first, last), (FileAnswer::Reading, FileAnswer::Proven));
                assert_eq!(shown, host);
            }
        }
    }

    /// One file on a file system that nothing is known about, opened through two
    /// mounts. The numbers agree and prove nothing.
    fn opened_through_two_mounts(digests: [&str; 2], times: [i64; 2]) -> [PinnedObjects; 2] {
        [0, 1].map(|at| {
            let mut one = pins(&[(overlay(21), digests[at], times[at])]);
            reback(&mut one, &Arc::new(std::fs::File::open("/proc/version").unwrap()));
            for entry in one.by_id.values_mut() {
                entry.overlay = false;
                entry.path = format!("/mount-{at}/provider.so");
                entry.mapping.mount_id += at as u64;
            }
            one
        })
    }

    #[test]
    fn numbers_that_prove_nothing_are_a_question_for_the_kernel() {
        for (answer, objects, lost, told) in [
            (ScriptedAnswer::OneFile, 1, 0, 0),
            (ScriptedAnswer::Apart, 0, 1, 0),
            // Refusing both would lose the library. A caller that gives up when
            // an object is lost must go on here.
            (ScriptedAnswer::Unavailable(SHA), 1, 0, 1),
        ] {
            let_kernel_say_for_test(answer);
            let [mut pinned, again] = opened_through_two_mounts([SHA, SHA], [1, 1]);
            let skipped = pinned.absorb(again);
            assert_eq!(skipped.len(), lost, "{answer:?}: {skipped:?}");
            assert_eq!(pinned.pinned().count(), objects, "{answer:?}");
            let (_, rows) = fold_same_kernel_files(&mut pinned);
            assert_eq!(rows.len(), told, "{answer:?}: {rows:?}");
        }
    }

    /// The answer belongs to the opened files, so a later pass does not ask.
    #[test]
    fn the_kernel_is_asked_once_about_two_opened_files() {
        for (answer, other, sameness) in [
            (ScriptedAnswer::OneFile, ScriptedAnswer::Apart, Sameness::Same),
            (ScriptedAnswer::Apart, ScriptedAnswer::OneFile, Sameness::Different),
        ] {
            let_kernel_say_for_test(answer);
            let [one, two] = opened_through_two_mounts([SHA, SHA], [1, 1]);
            let entry = |pins: &PinnedObjects| pins.by_id.values().next().unwrap().clone();
            let (one, two) = (entry(&one), entry(&two));
            assert_eq!(one.sameness(&two), sameness);
            with_seen_script(other);
            assert_eq!(one.sameness(&two), sameness);
            assert_eq!(two.sameness(&one), sameness);
        }
    }

    /// Nobody knows whether the file with the new bytes is the old one. That is
    /// no reason to refuse it for good.
    #[test]
    fn a_file_with_other_bytes_comes_in_again_when_nobody_knows_whether_it_is_the_same() {
        let_kernel_say_for_test(ScriptedAnswer::Unavailable(SHA));
        let [mut pinned, newer] = opened_through_two_mounts([SHA, "bbbbbbbb"], [1, 2]);
        pinned.absorb(newer);
        assert!(pinned.rewritten().contains_key(&overlay(21)));
    }

    #[test]
    fn files_the_kernel_must_not_be_asked_about_are_named() {
        let dir = tempfile::tempdir().unwrap();
        let mut two = two_real_files(&dir, [overlay(102), overlay(104)]);
        do_not_ask_kernel();
        let rows = fold_newly_opened(&mut two).1;
        assert_eq!(rows.len(), 1, "{rows:?}");
        assert_eq!(
            crate::render::capture_skipped_out(&rows[0]).reason,
            crate::report_reasons::SHARED_OVERLAY_UNCERTAINTY
        );
        let mut one = pins(&[(overlay(102), "bbbbbbbb", 1)]);
        assert!(fold_newly_opened(&mut one).1.is_empty());
    }

    /// A container touches its copy of the library, and after that a program in
    /// another container loads the shared file. A call may now count at both, so
    /// it is said when the kernel is not asked. No answer is scripted here.
    #[test]
    fn a_file_that_was_touched_is_not_left_out_of_the_question() {
        do_not_ask_kernel();
        let dir = tempfile::tempdir().unwrap();
        let mut pinned = two_real_files(&dir, [overlay(102)]);
        assert_eq!(fold_same_kernel_files(&mut pinned).1.len(), 0);
        let path = dir.path().join("102.so");
        let mode = std::os::unix::fs::PermissionsExt::from_mode(0o700);
        std::fs::set_permissions(path, mode).unwrap();
        assert!(!pinned.by_id.values().next().unwrap().own_stands());

        assert!(pinned.absorb(two_real_files(&dir, [overlay(104)])).is_empty());
        for _ in 0..2 {
            let (folded, rows) = fold_same_kernel_files(&mut pinned);
            assert_eq!((folded, rows.len(), pinned.pinned().count()), (0, 1, 2));
        }
    }

    /// Also about two files under one number: whoever compares them files no row
    /// of its own, so the next pass has it.
    #[test]
    fn a_pair_without_an_answer_is_told_by_the_next_pass() {
        do_not_ask_kernel();
        let [one, two] = opened_through_two_mounts([SHA, SHA], [1, 1]);
        let entry = |pins: &PinnedObjects| pins.by_id.values().next().unwrap().clone();
        assert_eq!(entry(&one).sameness(&entry(&two)), Sameness::CannotTell);
        assert_eq!(fold_same_kernel_files(&mut PinnedObjects::empty()).1.len(), 1);
    }

    /// Two pin sets see one file through two containers in opposite orders,
    /// each folded without the other (separate threads, as passes whose
    /// earlier names did not survive): the file still gets one identity.
    /// Two identities would file two modules, two records and two rows for
    /// one file at every join below.
    #[test]
    fn two_sets_with_opposite_first_sights_mint_one_identity() {
        fn fold(order: [ObjectKey; 2]) -> KernelFileIdentity {
            std::thread::Builder::new()
                .spawn(move || {
                    let_kernel_say_for_test(ScriptedAnswer::OneFile);
                    let dir = tempfile::tempdir().unwrap();
                    let mut pinned = two_real_files(&dir, order);
                    let (folded, rows) = fold_same_kernel_files(&mut pinned);
                    assert_eq!((folded, rows.len(), pinned.pinned().count()), (1, 0, 1));
                    pinned.identity(pinned.pinned().next().unwrap().id).unwrap()
                })
                .unwrap()
                .join()
                .unwrap()
        }
        let (a, b) = (overlay(102), overlay(104));
        assert_eq!(
            fold([a, b]),
            fold([b, a]),
            "the order of first sight must not mint two identities"
        );
    }
