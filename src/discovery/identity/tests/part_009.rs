
    #[test]
    fn reproof_covers_entry_target_dependencies() {
        // A module whose table entry points into a distinct dependency
        // reproves only when the dependency merges too.
        let key = ObjectKey {
            device: Device { major: 8, minor: 1 },
            inode: INODE,
        };
        let dependency = ObjectKey {
            device: Device { major: 8, minor: 1 },
            inode: INODE + 1,
        };
        let retained = image_pins(&[(key, "aaaaaaaa", 1), (dependency, "bbbbbbbb", 1)]);
        let fresh = image_pins(&[(key, "aaaaaaaa", 1), (dependency, "bbbbbbbb", 1)]);
        let mut scanned = module(key);
        scanned.tables[0].entries[0].object = dependency;
        assert!(
            retained.fresh_pins_reprove(&fresh, &[scanned]),
            "a merged dependency is part of the reproof"
        );
    }

    #[test]
    fn reproof_refuses_a_rewritten_digest() {
        let key = ObjectKey {
            device: Device { major: 8, minor: 1 },
            inode: INODE,
        };
        let retained = image_pins(&[(key, "aaaaaaaa", 1)]);
        let fresh = image_pins(&[(key, "bbbbbbbb", 1)]);
        assert!(
            !retained.fresh_pins_reprove(&fresh, &[module(key)]),
            "a changed digest is not a reproof"
        );
    }

    #[test]
    fn reproof_refuses_same_key_distinct_files() {
        // The btrfs-clone shape: identical bytes and pins, two kernel files.
        let key = ObjectKey {
            device: Device { major: 8, minor: 1 },
            inode: INODE,
        };
        let dir = tempfile::tempdir().unwrap();
        let mut retained = image_pins(&[(key, "aaaaaaaa", 1)]);
        reback(&mut retained, &backing_file(&dir, "first.so"));
        let mut fresh = image_pins(&[(key, "aaaaaaaa", 1)]);
        reback(&mut fresh, &backing_file(&dir, "second.so"));
        fresh.by_id.values_mut().next().unwrap().mapping.mount_id += 1;
        assert!(
            !retained.fresh_pins_reprove(&fresh, &[module(key)]),
            "equal maps keys over distinct files are not a reproof"
        );
    }

    #[test]
    fn reproof_refuses_without_a_fresh_pin() {
        // A pin failure never silently inherits the retained identity.
        let key = ObjectKey {
            device: Device { major: 8, minor: 1 },
            inode: INODE,
        };
        let retained = image_pins(&[(key, "aaaaaaaa", 1)]);
        assert!(
            !retained.fresh_pins_reprove(&PinnedObjects::empty(), &[module(key)]),
            "an unpinned observation is not a reproof"
        );
    }

    #[test]
    fn reproof_refuses_an_unretained_fresh_raw() {
        // A fresh observation naming a raw the retained set never filed
        // (a new dependency) is not a reproof: the ordinary identity
        // path must reconcile it instead.
        let key = ObjectKey {
            device: Device { major: 8, minor: 1 },
            inode: INODE,
        };
        let dependency = ObjectKey {
            device: Device { major: 8, minor: 1 },
            inode: INODE + 1,
        };
        let retained = image_pins(&[(key, "aaaaaaaa", 1)]);
        let fresh = image_pins(&[(key, "aaaaaaaa", 1), (dependency, "bbbbbbbb", 1)]);
        let mut scanned = module(key);
        scanned.tables[0].entries[0].object = dependency;
        assert!(
            !retained.fresh_pins_reprove(&fresh, &[scanned]),
            "a fresh raw outside the retained set is not a reproof"
        );
    }

    #[test]
    fn reproof_refuses_a_same_file_moved_path() {
        // Same key, same pin, same digest — but the fresh observation
        // files under a path the retained set never saw. The identity
        // may still merge there, but it is not this observation's reproof.
        let key = ObjectKey {
            device: Device { major: 8, minor: 1 },
            inode: INODE,
        };
        let moved = "/usr/lib/moved/libsofthsm2.so";
        let retained = image_pins(&[(key, "aaaaaaaa", 1)]);
        let mut fresh = image_pins(&[(key, "aaaaaaaa", 1)]);
        test_fixture::repath_single_pin(&mut fresh, moved);
        let mut scanned = module(key);
        scanned.path = moved.into();
        scanned.tables[0].entries[0].object_path = moved.into();
        assert!(
            !retained.fresh_pins_reprove(&fresh, &[scanned]),
            "a moved path is not a reproof of the old observation"
        );
    }

    #[test]
    fn contradiction_accepts_agreeing_module_and_dependency() {
        let key = ObjectKey {
            device: Device { major: 8, minor: 1 },
            inode: INODE,
        };
        let dependency = ObjectKey {
            device: Device { major: 8, minor: 1 },
            inode: INODE + 1,
        };
        let retained = image_pins(&[(key, "aaaaaaaa", 1), (dependency, "bbbbbbbb", 1)]);
        let fresh = image_pins(&[(key, "aaaaaaaa", 1), (dependency, "bbbbbbbb", 1)]);
        for pins in [&retained, &fresh] {
            assert!(pins.raw_to_id.keys().any(|raw| raw.key == key));
            assert!(pins.raw_to_id.keys().any(|raw| raw.key == dependency));
        }
        let mut scanned = module(key);
        scanned.tables[0].entries[0].object = dependency;
        assert!(
            !retained.fresh_pins_contradict_module(&fresh, &scanned),
            "agreeing fresh pins contradict nothing"
        );
    }

    #[test]
    fn contradiction_flags_a_rewritten_digest() {
        let key = ObjectKey {
            device: Device { major: 8, minor: 1 },
            inode: INODE,
        };
        let retained = image_pins(&[(key, "aaaaaaaa", 1)]);
        let fresh = image_pins(&[(key, "bbbbbbbb", 1)]);
        assert!(
            retained.fresh_pins_contradict_module(&fresh, &module(key)),
            "a changed digest is a contradiction"
        );
    }

    /// The file is as it was, and yet the two readings found other bytes: one
    /// of them met it half written.
    #[test]
    fn a_file_that_is_being_written_contradicts_what_was_read_before() {
        use crate::discovery::identity::test_fixture::real_scan_pin;
        let_kernel_say_for_test(ScriptedAnswer::OneFile);
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("lib.so");
        std::fs::write(&path, "library").unwrap();
        let mut held = real_scan_pin(&path, None, 1, "half");
        let seen = real_scan_pin(&path, None, 1, "whole");
        let key = held.pinned().next().unwrap().key;
        let relation = {
            let one = |pins: &PinnedObjects| pins.by_id.values().next().unwrap().clone();
            p11scope_providers::Relation::between(&one(&held), &one(&seen))
        };
        assert_eq!(relation, p11scope_providers::Relation::Changing);

        let mut scanned = module(key);
        scanned.path = path.to_str().unwrap().into();
        scanned.tables.clear();
        assert!(held.fresh_pins_contradict_module(&seen, &scanned));
        assert!(!held.fresh_pins_contradict_module(&held, &scanned));
        // The hooks leave, and the file is read again.
        held.absorb(seen);
        assert!(held.rewritten().contains_key(&key));
        assert_eq!(held.pinned().count(), 0);
    }

    #[test]
    fn contradiction_flags_a_disproved_dependency() {
        // The owning module still agrees; only the entry target's file
        // changed. The module closure is still contradicted.
        let key = ObjectKey {
            device: Device { major: 8, minor: 1 },
            inode: INODE,
        };
        let dependency = ObjectKey {
            device: Device { major: 8, minor: 1 },
            inode: INODE + 1,
        };
        let retained = image_pins(&[(key, "aaaaaaaa", 1), (dependency, "bbbbbbbb", 1)]);
        let fresh = image_pins(&[(key, "aaaaaaaa", 1), (dependency, "cccccccc", 1)]);
        let mut scanned = module(key);
        scanned.tables[0].entries[0].object = dependency;
        assert!(
            retained.fresh_pins_contradict_module(&fresh, &scanned),
            "a disproved dependency contradicts its module"
        );
    }

    #[test]
    fn contradiction_ignores_missing_evidence() {
        // No fresh pin at all: missing evidence, never a disproof.
        let key = ObjectKey {
            device: Device { major: 8, minor: 1 },
            inode: INODE,
        };
        let dependency = ObjectKey {
            device: Device { major: 8, minor: 1 },
            inode: INODE + 1,
        };
        let retained = image_pins(&[(key, "aaaaaaaa", 1)]);
        assert!(
            !retained.fresh_pins_contradict_module(&PinnedObjects::empty(), &module(key)),
            "an unpinned observation is not a contradiction"
        );
        // A fresh pin for a raw the retained set never filed (a new
        // dependency): the ordinary identity path must reconcile it,
        // the incomplete scan must not refuse on it.
        let retained = image_pins(&[(key, "aaaaaaaa", 1)]);
        let fresh = image_pins(&[(key, "aaaaaaaa", 1), (dependency, "bbbbbbbb", 1)]);
        assert!(fresh.raw_to_id.keys().any(|raw| raw.key == dependency));
        assert!(retained.raw_to_id.keys().all(|raw| raw.key != dependency));
        let mut scanned = module(key);
        scanned.tables[0].entries[0].object = dependency;
        assert!(
            !retained.fresh_pins_contradict_module(&fresh, &scanned),
            "an unretained fresh raw is not a contradiction"
        );
    }

    #[test]
    fn absorbing_same_key_copyup_pair_keeps_both_proven_files() {
        // The copy-up shape: one maps key names two kernel files — the
        // plain upper observation and the witness-proven pre-copy-up
        // lower observation. The proven pair keeps both (routed by
        // digest through their separate raws), unlike the unproven
        // btrfs collision above. Either absorb order pairs.
        let key = ObjectKey {
            device: Device { major: 8, minor: 1 },
            inode: INODE,
        };
        let dir = tempfile::tempdir().unwrap();
        let upper_file = backing_file(&dir, "upper.so");
        let lower_file = backing_file(&dir, "lower.so");
        for upper_first in [true, false] {
            let mut upper = image_pins(&[(key, "aaaaaaaa", 1)]);
            reback(&mut upper, &upper_file);
            let mut lower = image_pins(&[(key, "bbbbbbbb", 2)]);
            reback(&mut lower, &lower_file);
            test_fixture::pin_as_opened(&mut lower);
            mark_pre_copy_up(&mut lower);
            // The file system below names its files, unlike the overlay.
            lower.by_id.values_mut().next().unwrap().mapped = Some(MappedFile {
                identity: StatFileId::from_word(37, 9),
                fs_magic: Some(0xef53),
            });
            let (mut receiver, donor) = if upper_first {
                (upper, lower)
            } else {
                (lower, upper)
            };
            let skipped = receiver.absorb(donor);
            assert!(
                skipped.is_empty(),
                "upper_first={upper_first}: the proven pair absorbs silently: {skipped:?}"
            );
            assert_eq!(
                receiver.pinned().count(),
                2,
                "upper_first={upper_first}: both proven files stay pinned"
            );
            let mut summaries: Vec<_> = receiver.pinned().collect();
            summaries.sort_by(|left, right| left.sha256.cmp(right.sha256));
            assert_eq!(summaries[0].sha256, "aaaaaaaa");
            assert!(!summaries[0].pre_copy_up);
            assert_eq!(summaries[1].sha256, "bbbbbbbb");
            assert!(summaries[1].pre_copy_up);
            // Lookups route by proof: the pre module resolves the lower
            // pin, the plain module the upper pin.
            own_all_raws(&mut receiver);
            let mut lower_module = module(key);
            lower_module.pre_copy_up = Some(0);
            let mut upper_module = module(key);
            upper_module.pre_copy_up = None;
            let lower_id = receiver
                .id_for_scanned(&lower_module, key, &lower_module.path.clone())
                .expect("the pre module resolves");
            let upper_id = receiver
                .id_for_scanned(&upper_module, key, &upper_module.path.clone())
                .expect("the plain module resolves");
            assert_ne!(lower_id, upper_id, "upper_first={upper_first}");
            // In a sweep the key names the copy, and that one its file below.
            assert_eq!(receiver.sweep_match_keys().get(&key), Some(&upper_id));
            assert_eq!(receiver.file_below(upper_id), Some(lower_id));
            assert_eq!(receiver.file_below(lower_id), None);
            assert!(receiver.overlay_file(lower_id).is_some());
            assert_eq!(receiver.summary(lower_id).unwrap().sha256, "bbbbbbbb");
            assert_eq!(receiver.summary(upper_id).unwrap().sha256, "aaaaaaaa");
        }
    }

    #[test]
    fn absorbing_third_identity_under_copyup_pair_refuses_only_the_newcomer() {
        // A proven pair admits exactly two: a third same-locus identity
        // (an upper rewritten mid-capture, or an unproven alias) is
        // refused with its own reason while the proven pair stays.
        let key = ObjectKey {
            device: Device { major: 8, minor: 1 },
            inode: INODE,
        };
        let dir = tempfile::tempdir().unwrap();
        let mut pair = image_pins(&[(key, "aaaaaaaa", 1)]);
        reback(&mut pair, &backing_file(&dir, "upper.so"));
        let mut lower = image_pins(&[(key, "bbbbbbbb", 2)]);
        reback(&mut lower, &backing_file(&dir, "lower.so"));
        mark_pre_copy_up(&mut lower);
        assert!(pair.absorb(lower).is_empty());
        assert_eq!(pair.pinned().count(), 2);
        let mut third = image_pins(&[(key, "cccccccc", 3)]);
        reback(&mut third, &backing_file(&dir, "third.so"));
        let skipped = pair.absorb(third);
        assert_eq!(pair.pinned().count(), 2, "the proven pair stays");
        assert_eq!(skipped.len(), 1, "{skipped:?}");
        assert!(
            skipped[0]
                .reason
                .contains(FileRefusal::ThirdFile.text()),
            "the newcomer keeps its own reason: {}",
            skipped[0].reason
        );
        assert!(!pair.rejects(key), "the key is not poisoned");
    }

    #[test]
    fn pre_copyup_pin_without_a_current_candidate_refuses_without_nuking() {
        // The pin recomputes the scan's candidate list from the target's
        // mount table and reopens the proven index. Here no overlay row
        // covers the path, so the proven index is gone: the lower pin is
        // refused with its own reason while the plain upper pin for the
        // same key stays — the failure never nukes the key.
        let directory = tempfile::tempdir().unwrap();
        let path = directory.path().join("upper.so");
        std::fs::copy("/bin/sh", &path).unwrap();
        let file = open_object(&path).unwrap();
        let mapping = mapping_file_key(&file).unwrap();
        let key = object_key(mapping);
        let view = ProcessView::open(ProcessViewId::for_test(0), std::process::id()).unwrap();
        let mut upper = test_fixture::module(key);
        upper.view = view.id();
        upper.mount_namespace = view.mount_namespace();
        upper.path = path.display().to_string();
        upper.tables.clear();
        let mut lower = upper.clone();
        lower.pre_copy_up = Some(0);
        lower.mapped_identity = self_mapped_file(&file).ok().map(|mapped| mapped.identity);
        let (pinned, skipped) =
            pin_scanned_view_objects(&view, &[upper, lower], &mut CaptureWorkBudget::default())
                .unwrap();
        assert_eq!(pinned.pinned().count(), 1, "the upper pin stays");
        assert!(
            !pinned.pinned().next().unwrap().sha256.is_empty(),
            "the kept pin hashed"
        );
        assert_eq!(skipped.len(), 1, "{skipped:?}");
        assert!(
            skipped[0]
                .reason
                .contains("not in the target's mount table"),
            "the lower pin keeps its own reason: {}",
            skipped[0].reason
        );
        assert!(!pinned.rejects(key), "the key is not poisoned");
    }

    #[test]
    fn absorbing_second_pre_copyup_refuses_only_the_newcomer() {
        // Two pre-copy-up observations for one locus (the lower file
        // re-pinned) never form a pair: the first-proven lower stays,
        // the newcomer is refused.
        let key = ObjectKey {
            device: Device { major: 8, minor: 1 },
            inode: INODE,
        };
        let dir = tempfile::tempdir().unwrap();
        let mut first = image_pins(&[(key, "bbbbbbbb", 2)]);
        reback(&mut first, &backing_file(&dir, "lower.so"));
        mark_pre_copy_up(&mut first);
        let mut second = image_pins(&[(key, "cccccccc", 3)]);
        reback(&mut second, &backing_file(&dir, "relowered.so"));
        mark_pre_copy_up(&mut second);
        let skipped = first.absorb(second);
        assert_eq!(first.pinned().count(), 1, "the first-proven lower stays");
        assert_eq!(
            first.pinned().next().unwrap().sha256,
            "bbbbbbbb",
            "first wins, deterministically"
        );
        assert_eq!(skipped.len(), 1, "{skipped:?}");
        assert!(
            skipped[0]
                .reason
                .contains(FileRefusal::OtherFile.text()),
            "the newcomer keeps its own reason: {}",
            skipped[0].reason
        );
        assert!(!first.rejects(key), "the key is not poisoned");
    }

    /// U (plain), U' (plain, different digest) and L (proven pre) for
    /// one locus, in every arrival order: each order keeps a pair
    /// (first plain wins) and refuses only the extra plain — the key
    /// is never poisoned, so pair admission is order-free. The two
    /// refusal texts differ by path (version skew before the proof,
    /// pair-full after it) but the pinned set never does.
    #[test]
    fn absorbing_copyup_triple_pairs_in_every_arrival_order() {
        let key = ObjectKey {
            device: Device { major: 8, minor: 1 },
            inode: INODE,
        };
        let dir = tempfile::tempdir().unwrap();
        let upper = backing_file(&dir, "upper.so");
        let upper2 = backing_file(&dir, "upper2.so");
        let lower = backing_file(&dir, "lower.so");
        // (sha, ctime, file, pre): U, U', L.
        let specs = [
            ("aaaaaaaa", 1, &upper, false),
            ("cccccccc", 1, &upper2, false),
            ("bbbbbbbb", 2, &lower, true),
        ];
        let orders: [[usize; 3]; 6] = [
            [0, 1, 2],
            [0, 2, 1],
            [1, 0, 2],
            [1, 2, 0],
            [2, 0, 1],
            [2, 1, 0],
        ];
        for order in orders {
            let mut acc = PinnedObjects::empty();
            let mut skipped = Vec::new();
            for index in order {
                let (sha, ctime, file, pre) = specs[index];
                let mut pins = image_pins(&[(key, sha, ctime)]);
                reback(&mut pins, file);
                if pre {
                    mark_pre_copy_up(&mut pins);
                }
                skipped.extend(acc.absorb(pins));
            }
            let kept: Vec<_> = acc.pinned().collect();
            assert_eq!(kept.len(), 2, "order {order:?} keeps a pair");
            assert!(
                kept.iter()
                    .any(|pin| pin.pre_copy_up && pin.sha256 == "bbbbbbbb"),
                "order {order:?} keeps the proven pre"
            );
            let first_plain = order
                .iter()
                .map(|index| specs[*index].0)
                .find(|sha| *sha != "bbbbbbbb")
                .unwrap();
            assert!(
                kept.iter()
                    .any(|pin| !pin.pre_copy_up && pin.sha256 == first_plain),
                "order {order:?} keeps the first plain"
            );
            assert_eq!(skipped.len(), 1, "order {order:?}: {skipped:?}");
            assert!(
                [FileRefusal::OtherFile, FileRefusal::ThirdFile]
                    .iter()
                    .any(|refusal| skipped[0].reason == refusal.text()),
                "order {order:?}: the extra plain is refused, not silent: {}",
                skipped[0].reason
            );
            assert!(!acc.rejects(key), "order {order:?} poisons the key");
        }
    }

    /// A copy-up that changes no bytes still admits the pair on the
    /// pre-copy-up marker alone: two rows sharing path identity, key,
    /// and digest, differing only by layer downstream.
    #[test]
    fn byte_identical_copyup_pair_admits_two_rows_sharing_the_digest() {
        let key = ObjectKey {
            device: Device { major: 8, minor: 1 },
            inode: INODE,
        };
        let dir = tempfile::tempdir().unwrap();
        let upper = backing_file(&dir, "upper.so");
        let lower = backing_file(&dir, "lower.so");
        // The same digest on both sides: chmod/touch semantics.
        let mut plain = image_pins(&[(key, "dddddddd", 1)]);
        reback(&mut plain, &upper);
        test_fixture::pin_as_opened(&mut plain);
        let mut acc = PinnedObjects::empty();
        assert!(acc.absorb(plain).is_empty());
        let mut pre = image_pins(&[(key, "dddddddd", 2)]);
        reback(&mut pre, &lower);
        test_fixture::pin_as_opened(&mut pre);
        mark_pre_copy_up(&mut pre);
        assert!(acc.absorb(pre).is_empty());
        let kept: Vec<_> = acc.pinned().collect();
        assert_eq!(kept.len(), 2, "the byte-identical pair admits both rows");
        assert!(
            kept.iter().all(|pin| pin.sha256 == "dddddddd"),
            "both rows share the digest"
        );
        assert_eq!(
            kept.iter().filter(|pin| pin.pre_copy_up).count(),
            1,
            "exactly one row is the proven pre"
        );
        assert!(!acc.rejects(key), "the shared digest poisons nothing");
    }

    /// A key rejected in one view (a same-digest collision) still
    /// files a witness-proven pre observation from another view, in
    /// both absorb orders: the carried rejection refuses plains but
    /// never drops the proven pre.
    #[test]
    fn absorbing_carried_rejection_spares_the_proven_pre() {
        let key = ObjectKey {
            device: Device { major: 8, minor: 1 },
            inode: INODE,
        };
        let dir = tempfile::tempdir().unwrap();
        let first_file = backing_file(&dir, "first.so");
        let second_file = backing_file(&dir, "second.so");
        let lower_file = backing_file(&dir, "lower.so");
        let rejected_view = || {
            let mut first = image_pins(&[(key, "aaaaaaaa", 1)]);
            reback(&mut first, &first_file);
            let mut second = image_pins(&[(key, "aaaaaaaa", 1)]);
            reback(&mut second, &second_file);
            second.by_id.values_mut().next().unwrap().mapping.mount_id += 1;
            let mut view = PinnedObjects::empty();
            view.absorb(first);
            view.absorb(second);
            assert!(view.rejects(key));
            assert_eq!(view.pinned().count(), 0);
            view
        };
        let proven_view = || {
            let mut proven = image_pins(&[(key, "bbbbbbbb", 2)]);
            reback(&mut proven, &lower_file);
            mark_pre_copy_up(&mut proven);
            proven
        };
        // Proven into rejected: the pre files lone under the rejected key.
        let mut acc = rejected_view();
        acc.absorb(proven_view());
        let kept: Vec<_> = acc.pinned().collect();
        assert_eq!(
            kept.len(),
            1,
            "the proven pre files despite the carried rejection"
        );
        assert!(kept[0].pre_copy_up && kept[0].sha256 == "bbbbbbbb");
        assert!(acc.rejects(key), "the key stays rejected for plains");
        // A later plain is still refused under the carried rejection.
        let mut late = image_pins(&[(key, "cccccccc", 3)]);
        reback(&mut late, &backing_file(&dir, "late.so"));
        acc.absorb(late);
        assert_eq!(
            acc.pinned().count(),
            1,
            "a later plain never pairs under a rejected key"
        );
        // Rejected into proven: the carried rejection spares the kept pre.
        let mut acc = proven_view();
        acc.absorb(rejected_view());
        let kept: Vec<_> = acc.pinned().collect();
        assert_eq!(kept.len(), 1, "the carried rejection spares the kept pre");
        assert!(kept[0].pre_copy_up && kept[0].sha256 == "bbbbbbbb");
        assert!(acc.rejects(key), "the carried rejection is still recorded");
    }

    /// U and U' share a digest but are different files (a forgery) and
    /// L is the proven pre: every arrival order ends with L lone and
    /// the key rejected — proof-first keeps the pair only until the
    /// forgery lands, then fails closed without dropping the proof.
    #[test]
    fn absorbing_forged_third_under_pair_rejects_but_spares_the_pre() {
        let key = ObjectKey {
            device: Device { major: 8, minor: 1 },
            inode: INODE,
        };
        let dir = tempfile::tempdir().unwrap();
        let upper = backing_file(&dir, "upper.so");
        let upper2 = backing_file(&dir, "upper2.so");
        let lower = backing_file(&dir, "lower.so");
        // (sha, ctime, file, pre, remap): U, U' (forged twin), L.
        let specs = [
            ("aaaaaaaa", 1, &upper, false, false),
            ("aaaaaaaa", 1, &upper2, false, true),
            ("bbbbbbbb", 2, &lower, true, false),
        ];
        let orders: [[usize; 3]; 6] = [
            [0, 1, 2],
            [0, 2, 1],
            [1, 0, 2],
            [1, 2, 0],
            [2, 0, 1],
            [2, 1, 0],
        ];
        for order in orders {
            let mut acc = PinnedObjects::empty();
            for index in order {
                let (sha, ctime, file, pre, remap) = specs[index];
                let mut pins = image_pins(&[(key, sha, ctime)]);
                reback(&mut pins, file);
                if remap {
                    pins.by_id.values_mut().next().unwrap().mapping.mount_id += 1;
                }
                if pre {
                    mark_pre_copy_up(&mut pins);
                }
                acc.absorb(pins);
            }
            let kept: Vec<_> = acc.pinned().collect();
            assert_eq!(kept.len(), 1, "order {order:?} keeps only the proven pre");
            assert!(
                kept[0].pre_copy_up && kept[0].sha256 == "bbbbbbbb",
                "order {order:?} keeps L"
            );
            assert!(acc.rejects(key), "order {order:?} rejects the forged key");
        }
    }

    /// The same kernel file re-pinned with a different digest is a
    /// rewrite under a held observation, not version skew: the kept
    /// digest no longer matches the file, so the key still rejects.
    #[test]
    fn absorbing_rewritten_same_file_still_rejects() {
        let key = ObjectKey {
            device: Device { major: 8, minor: 1 },
            inode: INODE,
        };
        let dir = tempfile::tempdir().unwrap();
        let file = backing_file(&dir, "provider.so");
        let mut first = image_pins(&[(key, "aaaaaaaa", 1)]);
        reback(&mut first, &file);
        let mut second = image_pins(&[(key, "bbbbbbbb", 2)]);
        reback(&mut second, &file);
        let mut acc = PinnedObjects::empty();
        assert!(acc.absorb(first).is_empty());
        let skipped = acc.absorb(second);
        assert!(acc.rejects(key));
        assert_eq!(acc.pinned().count(), 0);
        assert!(!skipped.is_empty(), "the rewrite is disclosed, not silent");
        assert!(acc.rewritten().keys().eq([&key]));

        // Once it is let in again it is a file like any other.
        acc.admit_rewritten(key);
        let mut again = image_pins(&[(key, "bbbbbbbb", 2)]);
        reback(&mut again, &file);
        assert!(acc.absorb(again).is_empty());
        assert!(!acc.rejects(key));
        assert_eq!(acc.pinned().count(), 1);
        assert_eq!(acc.pinned().next().unwrap().sha256, "bbbbbbbb");
    }

    /// It does not matter which state of the file comes in first. Of two readings
    /// of one state that differ, one met the file half written: it is read again
    /// as well.
    #[test]
    fn a_rewrite_is_proved_in_both_orders() {
        let key = ObjectKey {
            device: Device { major: 8, minor: 1 },
            inode: INODE,
        };
        let dir = tempfile::tempdir().unwrap();
        let file = backing_file(&dir, "provider.so");
        let state = |sha: &str, is_now: bool| {
            let mut pins = image_pins(&[(key, sha, 1)]);
            reback(&mut pins, &file);
            if is_now {
                let entry = pins.by_id.values_mut().next().unwrap();
                entry.repin();
            }
            pins
        };
        for (first, second) in [(false, true), (true, false), (true, true)] {
            let mut pins = state("aaaaaaaa", first);
            pins.absorb(state("bbbbbbbb", second));
            assert!(pins.rejects(key));
            assert!(pins.rewritten().contains_key(&key), "{first} {second}");
        }
    }

    /// Two files that show one device and inode are never taken for one file
    /// that was rewritten, whichever set brings the contradiction in.
    #[test]
    fn two_files_under_one_key_are_not_a_rewrite() {
        let key = ObjectKey {
            device: Device { major: 8, minor: 1 },
            inode: INODE,
        };
        let dir = tempfile::tempdir().unwrap();
        let files = [backing_file(&dir, "a.so"), backing_file(&dir, "b.so")];
        let pinned = |sha: &str, ctime, file| {
            let mut pins = image_pins(&[(key, sha, ctime)]);
            reback(&mut pins, file);
            pins.by_id.values_mut().next().unwrap().mapping.mount_id += ctime as u64;
            pins
        };
        // Equal digests, so that the refusal is the one for two files.
        let mut two = pinned("aaaaaaaa", 1, &files[0]);
        two.absorb(pinned("aaaaaaaa", 2, &files[1]));
        assert!(two.rejects(key) && two.rewritten().is_empty());

        let mut one = pinned("aaaaaaaa", 1, &files[0]);
        one.absorb(pinned("bbbbbbbb", 2, &files[0]));
        assert!(one.rejects(key) && one.rewritten().contains_key(&key));
        for (mut first, second) in [(two.clone(), one.clone()), (one, two)] {
            first.absorb(second);
            assert!(first.rejects(key));
            assert!(first.rewritten().is_empty());
        }
    }

    #[test]
    fn absorbing_same_file_same_digest_rotated_ctime_supersedes_the_stale_pin() {
        // The churn shape: generation 1 staged (a pre-arm proof), then a
        // live scan observes generation 2 of the same file with identical
        // bytes and a stepped ctime. The stale pin is superseded (rotated
        // in place under the kept id), never a group rejection: one touched file is not
        // an identity collision, and the key must stay routable so the
        // attach races on.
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
        let mut scan = image_pins(&[(key, "aaaaaaaa", 2)]);
        reback(&mut scan, &file);
        // The scan resolves the same mount view as the staging (one
        // file, one mount): align the forged mount ids.
        let staged_mapping = acc.by_id.values().next().unwrap().mapping;
        scan.by_id.values_mut().next().unwrap().mapping = staged_mapping;
        let kept = acc.pinned().next().unwrap().id;
        let skipped = acc.absorb(scan);
        assert!(!acc.rejects(key), "a touched file is not a collision");
        assert!(acc.supersedes(key), "the rotation is recorded");
        assert!(skipped.is_empty(), "supersede files no skip: {skipped:?}");
        assert_eq!(acc.pinned().count(), 1, "the fresh generation routes");
        assert!(acc.by_id.contains_key(&kept), "the id is stable");
        let routed = acc
            .sweep_match_keys()
            .get(&key)
            .copied()
            .expect("the key routes the fresh pin");
        assert_eq!(routed, kept, "the sweep routes the kept id");
        assert_eq!(
            acc.by_id.get(&routed).unwrap().pin.parts().2,
            (2, 7),
            "generation 2 is kept"
        );
        assert_eq!(
            acc.raw_to_id.values().filter(|id| **id == kept).count(),
            2,
            "staged and scan raws share the kept id"
        );
    }

    /// Sets every entry's pin to its backing file's real `fstat`, so the
    /// held-fd check judges the file as it is now (the forged fixture
    /// pins never match a real file).
    fn repin_to_backing_file(pins: &mut PinnedObjects) {
        for entry in pins.by_id.values_mut() {
            entry.repin();
        }
    }

    /// A metadata-only change (bytes identical, ctime stepped), like
    /// `touch -m` on a provider file.
    fn step_mtime(path: &std::path::Path, secs: u64) {
        std::fs::OpenOptions::new()
            .write(true)
            .open(path)
            .unwrap()
            .set_modified(std::time::SystemTime::UNIX_EPOCH + std::time::Duration::from_secs(secs))
            .unwrap();
    }

    /// One staged provider pinned at its real current `fstat`, plus the
    /// scan observation of the same file a later absorb rotates in.
    fn staged_real_pin(
        dir: &tempfile::TempDir,
        name: &str,
        key: ObjectKey,
    ) -> (PinnedObjects, std::path::PathBuf, Arc<std::fs::File>) {
        let path = dir.path().join(name);
        let file = backing_file(dir, name);
        let mut staged = plain_prearm_pin(key, "aaaaaaaa", 1);
        reback(&mut staged, &file);
        repin_to_backing_file(&mut staged);
        (staged, path, file)
    }

    fn rotating_scan_for(
        acc: &PinnedObjects,
        key: ObjectKey,
        file: &Arc<std::fs::File>,
    ) -> PinnedObjects {
        let mut scan = image_pins(&[(key, "aaaaaaaa", 2)]);
        reback(&mut scan, file);
        let staged_mapping = acc.by_id.values().next().unwrap().mapping;
        scan.by_id.values_mut().next().unwrap().mapping = staged_mapping;
        repin_to_backing_file(&mut scan);
        scan
    }

    /// Other bytes: the size shows it at once.
    fn grow(path: &std::path::Path) {
        use std::io::Write as _;
        let mut file = std::fs::OpenOptions::new().append(true).open(path).unwrap();
        file.write_all(b"x").unwrap();
    }

    /// New metadata alone is not a change: the check does not pass, but no
    /// history is kept, and a scan that read the same bytes again proves the
    /// file for every holder.
    #[test]
    fn new_metadata_is_no_change_once_a_scan_read_the_same_bytes() {
        let key = ObjectKey {
            device: Device { major: 8, minor: 1 },
            inode: INODE,
        };
        let dir = tempfile::tempdir().unwrap();
        let (staged, path, file) = staged_real_pin(&dir, "provider.so", key);
        let mut acc = PinnedObjects::empty();
        assert!(acc.absorb(staged).is_empty());
        let kept = acc.pinned().next().unwrap().id;
        let held = acc.retain_inventory_target(kept).unwrap();
        step_mtime(&path, 1_000_000);
        assert_eq!(acc.check_unchanged(), Ok(false));
        assert_eq!(acc.object_answer(kept), Ok(FileAnswer::Reading));
        let scan = rotating_scan_for(&acc, key, &file);
        assert!(acc.absorb(scan).is_empty());
        assert_eq!(acc.check_unchanged(), Ok(true));
        assert_eq!(held.check_unchanged(), Ok(true), "the hooks' copy follows");
        assert!(!acc.provider_changed());
        assert!(acc.change_bracket(kept).is_none());
    }

    /// The churn freeze, at its seam: a detected change latches the
    /// history (the report's provider-changed flag and the per-object
    /// bracket), but the live-attach gate judges the pins as they are now.
    /// Once an in-place rotation re-proves the file, the check passes again on the set and on the candidate
    /// clones built from it; the history stays latched on both.
    #[test]
    fn check_unchanged_passes_again_once_a_rotation_reproves_the_pin() {
        let key = ObjectKey {
            device: Device { major: 8, minor: 1 },
            inode: INODE,
        };
        let dir = tempfile::tempdir().unwrap();
        let (staged, path, file) = staged_real_pin(&dir, "provider.so", key);
        let mut acc = PinnedObjects::empty();
        assert!(acc.absorb(staged).is_empty());
        assert_eq!(
            acc.check_unchanged(),
            Ok(true),
            "the fresh staging validates"
        );
        assert!(!acc.provider_changed());
        grow(&path);
        assert_eq!(
            acc.check_unchanged(),
            Ok(false),
            "the changed file fails the held-fd check"
        );
        assert!(acc.provider_changed(), "the detection latches the history");
        let kept = acc.pinned().next().unwrap().id;
        let bracket = acc
            .change_bracket(kept)
            .expect("the detection is bracketed");
        let scan = rotating_scan_for(&acc, key, &file);
        assert!(acc.absorb(scan).is_empty());
        assert!(acc.supersedes(key), "the scan rotates the pin in place");
        assert_eq!(
            acc.check_unchanged(),
            Ok(true),
            "the re-proved pin passes the live-attach gate"
        );
        let candidate = acc.clone();
        assert_eq!(
            candidate.check_unchanged(),
            Ok(true),
            "a candidate clone judges the same current pins"
        );
        assert!(acc.provider_changed(), "the history stays latched");
        assert!(candidate.provider_changed(), "clones carry the history");
        let after = acc.change_bracket(kept).expect("the bracket stays");
        assert_eq!(
            (after.last_ok_ns, after.detected_ns, after.previous_ino),
            (
                bracket.last_ok_ns,
                bracket.detected_ns,
                bracket.previous_ino
            ),
            "the first detection keeps its bracket: a later pass never moves last-ok"
        );
    }

    /// Without a re-proof a stale pin keeps refusing: every check re-reads
    /// the held fd and refuses, on the set and on its clones, and repeated
    /// detections neither move the first bracket nor advance last-ok.
    #[test]
    fn check_unchanged_keeps_refusing_a_stale_pin_without_reproof() {
        let key = ObjectKey {
            device: Device { major: 8, minor: 1 },
            inode: INODE,
        };
        let dir = tempfile::tempdir().unwrap();
        let (staged, path, _file) = staged_real_pin(&dir, "provider.so", key);
        let mut acc = PinnedObjects::empty();
        assert!(acc.absorb(staged).is_empty());
        assert_eq!(acc.check_unchanged(), Ok(true));
        grow(&path);
        assert_eq!(acc.check_unchanged(), Ok(false));
        let kept = acc.pinned().next().unwrap().id;
        let first = acc
            .change_bracket(kept)
            .expect("the detection is bracketed");
        assert_eq!(
            acc.check_unchanged(),
            Ok(false),
            "a stale pin keeps refusing"
        );
        assert_eq!(
            acc.clone().check_unchanged(),
            Ok(false),
            "and so do its clones"
        );
        let again = acc.change_bracket(kept).expect("the bracket stays");
        assert_eq!(
            (again.last_ok_ns, again.detected_ns),
            (first.last_ok_ns, first.detected_ns),
            "repeated detections keep the first bracket"
        );
        assert!(acc.provider_changed());
    }

    /// Target custody follows the same gate: a stale pin refuses its
    /// retention, and once a rotation re-proves it the object retains
    /// again even though the set's history stays latched (the counter and
    /// selected attach paths need this custody to attach at all).
    #[test]
    fn retain_inventory_target_judges_the_object_as_it_is_now() {
        let key = ObjectKey {
            device: Device { major: 8, minor: 1 },
            inode: INODE,
        };
        let dir = tempfile::tempdir().unwrap();
        let (staged, path, file) = staged_real_pin(&dir, "provider.so", key);
        let mut acc = PinnedObjects::empty();
        assert!(acc.absorb(staged).is_empty());
        let kept = acc.pinned().next().unwrap().id;
        assert!(
            acc.retain_inventory_target(kept).is_ok(),
            "a fresh pin retains"
        );
        grow(&path);
        assert_eq!(acc.check_unchanged(), Ok(false));
        assert!(
            acc.retain_inventory_target(kept).is_err(),
            "a stale pin refuses custody"
        );
        let scan = rotating_scan_for(&acc, key, &file);
        assert!(acc.absorb(scan).is_empty());
        assert!(acc.provider_changed(), "the history stays latched");
        let retained = acc
            .retain_inventory_target(kept)
            .expect("the re-proved pin retains");
        assert_eq!(retained.check_unchanged(), Ok(true));
    }

    /// A changed object that left the set (here: a rewrite under the same
    /// key fails closed and evicts it) no longer blocks the objects that
    /// stayed: the gate judges what is pinned now, while the history keeps
    /// the change for the report.
    #[test]
    fn check_unchanged_judges_only_objects_still_pinned() {
        let stale_key = ObjectKey {
            device: Device { major: 8, minor: 1 },
            inode: INODE,
        };
        let other_key = ObjectKey {
            device: Device { major: 8, minor: 1 },
            inode: INODE + 1,
        };
        let dir = tempfile::tempdir().unwrap();
        let (stale, stale_path, stale_file) = staged_real_pin(&dir, "stale.so", stale_key);
        let (other, _other_path, _other_file) = staged_real_pin(&dir, "other.so", other_key);
        let mut acc = PinnedObjects::empty();
        assert!(acc.absorb(stale).is_empty());
        assert!(acc.absorb(other).is_empty());
        assert_eq!(acc.pinned().count(), 2);
        grow(&stale_path);
        assert_eq!(acc.check_unchanged(), Ok(false));
        let mut rewrite = image_pins(&[(stale_key, "bbbbbbbb", 2)]);
        reback(&mut rewrite, &stale_file);
        repin_to_backing_file(&mut rewrite);
        assert!(!acc.absorb(rewrite).is_empty(), "the rewrite is disclosed");
        assert!(acc.rejects(stale_key), "the rewrite fails closed");
        assert_eq!(acc.pinned().count(), 1, "only the unchanged object stays");
        assert_eq!(
            acc.check_unchanged(),
            Ok(true),
            "the object that stayed is judged on its own pin"
        );
        assert!(acc.provider_changed(), "the history keeps the change");
    }
