
    #[test]
    fn pin_range_verdict_matches_scan_guard_arms() {
        // The per-range verdict shared with the scan-side guard: equal
        // callers on overlayfs (or an unproven filesystem) need the
        // witness, equality proves elsewhere, a proven different file
        // is a stranger, and unreadable ranges skip best-effort.
        use crate::discovery::sweep_attribution::is_caller_range;
        use scopekit_identity::file::guard::{RangeProofVerdict, range_proof_verdict};
        let range_proof_verdict =
            |held: &MappedFile, entry: &MapEntry, mapped: &std::io::Result<StatFileId>| {
                range_proof_verdict(held, is_caller_range(entry), mapped, &mut || {})
            };
        let key = ObjectKey {
            device: Device { major: 8, minor: 1 },
            inode: INODE,
        };
        let held = StatFileId::from_word(0x801, INODE);
        let caller = pin_proof_entry(0x1000, key, Some("/lib/prov.so"), b"r-xp");
        let data = pin_proof_entry(0x2000, key, Some("/lib/prov.so"), b"r--p");
        let text = pin_proof_entry(0x3000, key, Some("/lib/plain"), b"r-xp");
        let overlay = MappedFile {
            identity: held,
            fs_magic: Some(scopekit_identity::file::allowlist::OVERLAYFS_SUPER_MAGIC),
        };
        let unknown = MappedFile {
            identity: held,
            fs_magic: None,
        };
        let ext4 = MappedFile {
            identity: held,
            fs_magic: Some(0xef53),
        };
        let equal: std::io::Result<StatFileId> = Ok(held);
        let stranger: std::io::Result<StatFileId> = Ok(pin_stranger(held));
        let denied: std::io::Result<StatFileId> =
            Err(std::io::Error::from_raw_os_error(libc::EACCES));
        let unmapped: std::io::Result<StatFileId> = Err(std::io::Error::new(
            std::io::ErrorKind::NotFound,
            "scripted unmapped range",
        ));
        assert_eq!(
            range_proof_verdict(&overlay, &caller, &equal),
            RangeProofVerdict::NeedsWitness,
            "an equal overlay caller needs the witness"
        );
        assert_eq!(
            range_proof_verdict(&unknown, &caller, &equal),
            RangeProofVerdict::NeedsWitness,
            "an equal caller on an unproven filesystem needs the witness"
        );
        assert_eq!(
            range_proof_verdict(&ext4, &caller, &equal),
            RangeProofVerdict::Proven,
            "equality proves off overlayfs"
        );
        assert_eq!(
            range_proof_verdict(&overlay, &data, &equal),
            RangeProofVerdict::Proven,
            "a non-caller range needs no witness"
        );
        assert_eq!(
            range_proof_verdict(&overlay, &text, &equal),
            RangeProofVerdict::Proven,
            "an executable non-provider mapping is not a caller"
        );
        assert_eq!(
            range_proof_verdict(&ext4, &caller, &stranger),
            RangeProofVerdict::Stranger(pin_stranger(held)),
            "a proven different file is a stranger"
        );
        assert_eq!(
            range_proof_verdict(&overlay, &caller, &denied),
            RangeProofVerdict::Skipped,
            "a refused capability skips best-effort"
        );
        assert_eq!(
            range_proof_verdict(&overlay, &caller, &unmapped),
            RangeProofVerdict::Skipped,
            "an unreadable range skips best-effort"
        );
    }

    #[test]
    fn unresolved_fd_comparison_accepts_equal_keys_and_refuses_strangers() {
        let file = open_regular(Path::new("/bin/sh")).unwrap();
        let metadata = file.metadata().unwrap();
        let fd_key = ObjectKey {
            device: Device {
                major: u64::from(libc::major(metadata.dev())),
                minor: u64::from(libc::minor(metadata.dev())),
            },
            inode: metadata.ino(),
        };
        let mut budget = CaptureWorkBudget::default();
        // Equal keys accept without consulting the probe.
        assert!(check_unresolved_key(&file,
            fd_key,
            fd_key,
            &mut budget).is_ok());
        // A maps key the kernel never renders this fd at refuses: the
        // probe runs and reports no match.
        let stranger = ObjectKey {
            device: Device {
                major: 0,
                minor: 999,
            },
            inode: INODE,
        };
        assert!(!check_unresolved_key(&file,
            fd_key,
            stranger,
            &mut budget).is_ok());
    }

    #[test]
    fn pin_proof_assembly_splices_the_opened_range_in_maps_order() {
        // The fallback reads the opened range first, then every sibling;
        // the proof must run in maps order with the opened index known.
        // Opened middle: the already-read identity lands back at its
        // maps position, siblings keep theirs.
        let (key, path, _, held) = pin_proof_setup();
        let entries = [
            pin_proof_entry(0x1000, key, Some(&path), b"r-xp"),
            pin_proof_entry(0x2000, key, Some(&path), b"r--p"),
            pin_proof_entry(0x3000, key, Some("/lib/other.so"), b"r-xp"),
        ];
        let group: Vec<&MapEntry> = entries.iter().collect();
        let first: &MapEntry = group[1];
        let marker = pin_stranger(held);
        let siblings = vec![(group[0], Ok(held)), (group[2], Ok(held))];
        let (proof, opened) =
            pin_proof_assembly(&group, 1, first, Ok(marker), siblings).expect("maps order splices");
        assert_eq!(opened, 1, "the opened index survives the splice");
        let starts: Vec<u64> = proof.iter().map(|(entry, _)| entry.start).collect();
        assert_eq!(starts, vec![0x1000, 0x2000, 0x3000], "maps order restored");
        for (slot, entry) in proof.iter().zip(group.iter()) {
            assert!(
                std::ptr::eq(slot.0, *entry),
                "slot {:x} keeps its range",
                entry.start
            );
        }
        assert_eq!(
            proof[opened].1.as_ref().ok(),
            Some(&marker),
            "the already-read identity lands at the opened slot"
        );
    }

    #[test]
    fn pin_proof_assembly_holds_at_first_and_last_positions() {
        // Opened first splices at the head, opened last appends: no
        // off-by-one at either end.
        let (key, path, _, held) = pin_proof_setup();
        let entries = [
            pin_proof_entry(0x1000, key, Some(&path), b"r-xp"),
            pin_proof_entry(0x2000, key, Some(&path), b"r--p"),
        ];
        let group: Vec<&MapEntry> = entries.iter().collect();
        let (head, opened) =
            pin_proof_assembly(&group, 0, group[0], Ok(held), vec![(group[1], Ok(held))])
                .expect("opened-first splices");
        assert_eq!(opened, 0);
        assert_eq!(head.len(), 2);
        assert!(std::ptr::eq(head[0].0, group[0]));
        assert!(std::ptr::eq(head[1].0, group[1]));
        let (tail, opened) =
            pin_proof_assembly(&group, 1, group[1], Ok(held), vec![(group[0], Ok(held))])
                .expect("opened-last splices");
        assert_eq!(opened, 1);
        assert_eq!(tail.len(), 2);
        assert!(std::ptr::eq(tail[0].0, group[0]));
        assert!(std::ptr::eq(tail[1].0, group[1]));
    }

    #[test]
    fn pin_proof_assembly_rejects_an_opened_range_outside_its_group() {
        // A racing VMA that left its group — or a wrong opened index —
        // fails closed instead of proving under a stale key.
        let (key, path, _, held) = pin_proof_setup();
        let entries = [
            pin_proof_entry(0x1000, key, Some(&path), b"r-xp"),
            pin_proof_entry(0x2000, key, Some(&path), b"r--p"),
        ];
        let group: Vec<&MapEntry> = entries.iter().collect();
        // Same values, another allocation: pointer identity decides.
        let elsewhere = [pin_proof_entry(0x2000, key, Some(&path), b"r--p")];
        let foreign: &MapEntry = &elsewhere[0];
        assert!(
            pin_proof_assembly(&group, 1, foreign, Ok(held), vec![(group[0], Ok(held))]).is_none(),
            "a foreign range pointer fails closed"
        );
        assert!(
            pin_proof_assembly(&group, 0, group[1], Ok(held), vec![(group[1], Ok(held))]).is_none(),
            "an opened index that misses its range fails closed"
        );
        assert!(
            pin_proof_assembly(&group, 7, group[0], Ok(held), vec![(group[1], Ok(held))]).is_none(),
            "an out-of-range opened index fails closed"
        );
    }

    #[test]
    fn pin_proof_assembly_rejects_misordered_or_short_siblings() {
        // The splice trusts no caller threading: siblings must be
        // exactly the group's other ranges in order.
        let (key, path, _, held) = pin_proof_setup();
        let entries = [
            pin_proof_entry(0x1000, key, Some(&path), b"r-xp"),
            pin_proof_entry(0x2000, key, Some(&path), b"r--p"),
            pin_proof_entry(0x3000, key, Some("/lib/other.so"), b"r-xp"),
        ];
        let group: Vec<&MapEntry> = entries.iter().collect();
        assert!(
            pin_proof_assembly(
                &group,
                1,
                group[1],
                Ok(held),
                vec![(group[2], Ok(held)), (group[0], Ok(held))]
            )
            .is_none(),
            "swapped siblings fail closed"
        );
        assert!(
            pin_proof_assembly(&group, 1, group[1], Ok(held), vec![(group[0], Ok(held))]).is_none(),
            "a dropped sibling fails closed"
        );
    }

    #[test]
    /// Controller ruling 11:38 (1): unavailable observations never
    /// reject, so later local ones publish no ambiguity category —
    /// only proven collisions do.
    fn unavailable_observations_across_aggregate_and_local_publish_no_ambiguity() {
        let key = ObjectKey {
            device: Device { major: 8, minor: 1 },
            inode: INODE,
        };
        let mut aggregate = PinnedObjects::empty();
        let mut skipped = Vec::new();

        let (first, first_skips) = unavailable_pins(key, &[1]);
        skipped.extend(first_skips);
        skipped.extend(aggregate.absorb(first));
        assert_eq!(aggregate.pinned().count(), 0);
        assert_eq!(ambiguity_count(&skipped), 0);

        let (later, later_skips) = unavailable_pins(key, &[2, 3]);
        skipped.extend(later_skips);
        skipped.extend(aggregate.absorb(later));

        assert_eq!(aggregate.pinned().count(), 0);
        assert!(
            !aggregate.rejects(key),
            "the key stays admitted without a proven collision"
        );
        assert_eq!(
            ambiguity_count(&skipped),
            0,
            "no ambiguity without a proven collision: {skipped:?}"
        );
    }

    #[test]
    /// Controller ruling 11:38 (1): unavailable observations never
    /// reject, so later per-view ones publish no capture-wide
    /// ambiguity category — only proven collisions do.
    fn unavailable_observations_from_later_views_publish_no_capture_wide_ambiguity() {
        let key = ObjectKey {
            device: Device { major: 8, minor: 1 },
            inode: INODE,
        };
        let mut aggregate = PinnedObjects::empty();
        let mut skipped = Vec::new();

        for views in [[10, 11], [20, 21]] {
            let (local, local_skips) = unavailable_pins(key, &views);
            skipped.extend(local_skips);
            skipped.extend(aggregate.absorb(local));
        }

        assert_eq!(aggregate.pinned().count(), 0);
        assert!(
            !aggregate.rejects(key),
            "the key stays admitted without a proven collision"
        );
        assert_eq!(
            ambiguity_count(&skipped),
            0,
            "no ambiguity without a proven collision: {skipped:?}"
        );
    }

    #[test]
    /// Controller ruling 11:38 (1): unavailable observations never
    /// reject, so distinct keys with unavailable members publish no
    /// ambiguity categories — only proven collisions do.
    fn unavailable_observations_on_distinct_keys_publish_no_ambiguity() {
        let first = ObjectKey {
            device: Device { major: 8, minor: 1 },
            inode: INODE,
        };
        let second = ObjectKey {
            device: Device { major: 8, minor: 2 },
            inode: INODE + 1,
        };
        let mut aggregate = PinnedObjects::empty();
        let mut skipped = Vec::new();
        for (key, views) in [(first, [1, 2]), (second, [3, 4])] {
            let (local, local_skips) = unavailable_pins(key, &views);
            skipped.extend(local_skips);
            skipped.extend(aggregate.absorb(local));
        }

        assert!(
            !aggregate.rejects(first) && !aggregate.rejects(second),
            "both keys stay admitted without a proven collision"
        );
        assert_eq!(
            ambiguity_count(&skipped),
            0,
            "no ambiguity without a proven collision: {skipped:?}"
        );
    }

    /// Twin (V1/B3 killing test): a contradiction rejection survives
    /// absorb into the committed set — the committed key rejects, the
    /// peer pin stops resolving, and exactly one bounded ambiguity
    /// row publishes.
    #[test]
    fn contradiction_rejection_survives_absorb_into_the_committed_set() {
        let key = ObjectKey {
            device: Device { major: 8, minor: 1 },
            inode: INODE,
        };
        let module_w = module(key);
        // Committed: W holds a proven pin for K.
        let mut committed = view_pin(&module_w, 1, SHA, 1, false);
        test_fixture::record_scan_ownership(&mut committed, module_w.view, key, PATH);
        assert!(
            committed.id_for_scanned(&module_w, key, PATH).is_some(),
            "W's pin resolves before the merge"
        );
        // Scratch: V refuses K, then contradicts itself by filing it.
        let mut source = image_pins(&[(key, "aaaaaaaa", 1)]);
        let entry = source.by_id.pop_first().unwrap().1;
        let raw = entry.raw.clone();
        let mut scratch = PinnedObjects::empty();
        let mut scratch_skips = Vec::new();
        record_scanned_candidate(
            &mut scratch,
            ProcessViewId::for_test(211),
            raw.clone(),
            Err(PinOutcome::Unproven {
                cause: UnprovenCause::OpenFailed,
                reason: "TEST refused".to_string(),
            }),
            &mut scratch_skips,
            false,
        );
        record_scanned_candidate(
            &mut scratch,
            ProcessViewId::for_test(211),
            raw,
            Ok(entry),
            &mut scratch_skips,
            false,
        );
        assert!(
            scratch.rejects(key),
            "the scratch store contradicts itself before the merge"
        );
        let mut all_skips = scratch_skips;
        all_skips.extend(committed.absorb(scratch));
        assert!(
            committed.rejects(key),
            "the contradiction rejects the committed key"
        );
        assert!(
            committed.id_for_scanned(&module_w, key, PATH).is_none(),
            "W's pin stops resolving after the merge"
        );
        assert_eq!(
            ambiguity_count(&all_skips),
            1,
            "exactly one bounded ambiguity row: {all_skips:?}"
        );
    }

    /// Twin (V3/B4 killing test): retiring a view drops its scan
    /// records with its claims — a reused numeric view ID resolves
    /// nothing through the previous generation's custody, even while
    /// a live peer owns the identical raw.
    #[test]
    fn reused_view_id_resolves_nothing_through_retired_scan_records() {
        let key = ObjectKey {
            device: Device { major: 8, minor: 1 },
            inode: INODE,
        };
        let r = ProcessViewId::for_test(41);
        let l = ProcessViewId::for_test(42);
        let w = ProcessViewId::for_test(43);
        let module_for = |view| {
            let mut m = module(key);
            m.view = view;
            m
        };
        // R and L share one pin.
        let mut pins = PinnedObjects::empty();
        let mut skipped = Vec::new();
        for view in [r, l] {
            let filed = view_pin(&module_for(view), 1, SHA, 1, false);
            let entry = filed.by_id.values().next().unwrap().clone();
            let raw = entry.raw.clone();
            record_scanned_candidate(&mut pins, view, raw, Ok(entry), &mut skipped, true);
        }
        assert_eq!(pins.pinned().count(), 1, "R and L share one pin");
        let id = pins
            .id_for_scanned(&module_for(r), key, PATH)
            .expect("R resolves through its live records");
        // Retire R with carry, then L.
        pins.retire_view_except_proven(r, RetirementProof::Exited, &BTreeSet::from([id]));
        pins.retire_view_only_if_proven_gone(l, RetirementProof::Exited);
        // W pins the same raw again.
        let filed = view_pin(&module_for(w), 1, SHA, 1, false);
        let entry = filed.by_id.values().next().unwrap().clone();
        let raw = entry.raw.clone();
        record_scanned_candidate(&mut pins, w, raw.clone(), Ok(entry), &mut skipped, true);
        // The new generation under the reused ID R proves nothing:
        // its own pin stays unreadable, so it files a skip. (The
        // unavailable cause is the non-scrubbing failure here: a
        // scrubbing refusal would remove W's routing too.)
        record_scanned_candidate(
            &mut pins,
            r,
            raw,
            Err(PinOutcome::Unproven {
                cause: UnprovenCause::IdentityUnreadable,
                reason: "mapping identity unavailable: mount table unreadable".to_string(),
            }),
            &mut skipped,
            true,
        );
        assert!(
            pins.id_for_scanned(&module_for(r), key, PATH).is_none(),
            "the reused ID resolves nothing through retired records"
        );
    }

    /// Twin (V4 killing test): refusal marks belong to one process
    /// generation — retiring a view prunes its marks, so a reused
    /// numeric ID files cleanly and never contradiction-nukes a live
    /// peer's pin.
    #[test]
    fn reused_view_id_after_a_refusal_files_without_contradiction() {
        let key = ObjectKey {
            device: Device { major: 8, minor: 1 },
            inode: INODE,
        };
        let v = ProcessViewId::for_test(51);
        let w = ProcessViewId::for_test(52);
        let mut module_w = module(key);
        module_w.view = w;
        let mut pins = PinnedObjects::empty();
        let mut skipped = Vec::new();
        // W holds a proven pin for K...
        let filed = view_pin(&module_w, 1, SHA, 1, false);
        let entry_w = filed.by_id.values().next().unwrap().clone();
        record_scanned_candidate(
            &mut pins,
            w,
            entry_w.raw.clone(),
            Ok(entry_w.clone()),
            &mut skipped,
            true,
        );
        // ...while V refuses K from its own unfiled raw, then retires
        // without ever filing (the early-return path).
        let mut module_v = module(key);
        module_v.view = v;
        module_v.mount_namespace = MountNamespaceId {
            device: 1,
            inode: 100,
        };
        let raw_v = RawObjectInstance::scanned(&module_v, key, "/v/lib.so").unwrap();
        record_scanned_candidate(
            &mut pins,
            v,
            raw_v,
            Err(PinOutcome::Unproven {
                cause: UnprovenCause::OpenFailed,
                reason: "TEST refused".to_string(),
            }),
            &mut skipped,
            true,
        );
        assert_eq!(
            pins.refused_keys,
            BTreeSet::from([(v, key)]),
            "V's refusal is marked"
        );
        pins.retire_view_only_if_proven_gone(v, RetirementProof::Exited);
        // The successor generation under V files K for the same file.
        record_scanned_candidate(
            &mut pins,
            v,
            entry_w.raw.clone(),
            Ok(entry_w),
            &mut skipped,
            true,
        );
        assert!(
            skipped
                .iter()
                .all(|skip| !skip.reason.contains("contradicts filed")),
            "no contradiction gap: {skipped:?}"
        );
        assert!(
            pins.id_for_scanned(&module_w, key, PATH).is_some(),
            "W's pin survives the successor's filing"
        );
        assert_eq!(
            pins.pinned().count(),
            1,
            "the identical proof merges onto W's pin"
        );

        // Second leg: a view that filed (ownership present) and
        // refused another key prunes its marks on that path too.
        let key2 = ObjectKey {
            device: Device { major: 8, minor: 2 },
            inode: INODE + 1,
        };
        let key3 = ObjectKey {
            device: Device { major: 8, minor: 3 },
            inode: INODE + 2,
        };
        let mut pins = PinnedObjects::empty();
        let mut skipped = Vec::new();
        let mut module2 = module(key2);
        module2.view = v;
        let filed = view_pin(&module2, 1, SHA, 1, false);
        let entry2 = filed.by_id.values().next().unwrap().clone();
        record_scanned_candidate(
            &mut pins,
            v,
            entry2.raw.clone(),
            Ok(entry2),
            &mut skipped,
            true,
        );
        let mut module3 = module(key3);
        module3.view = v;
        module3.mount_namespace = MountNamespaceId {
            device: 1,
            inode: 100,
        };
        let raw3 = RawObjectInstance::scanned(&module3, key3, "/v/other.so").unwrap();
        record_scanned_candidate(
            &mut pins,
            v,
            raw3,
            Err(PinOutcome::Unproven {
                cause: UnprovenCause::OpenFailed,
                reason: "TEST refused".to_string(),
            }),
            &mut skipped,
            true,
        );
        assert!(pins.ownership.contains_key(&v), "V holds ownership");
        assert_eq!(
            pins.refused_keys,
            BTreeSet::from([(v, key3)]),
            "V's refusal is marked"
        );
        pins.retire_view_only_if_proven_gone(v, RetirementProof::Exited);
        assert!(
            pins.refused_keys.is_empty(),
            "retirement prunes the marks: {:?}",
            pins.refused_keys
        );
    }

    /// A proven collision — two proven entries contradicting under one
    /// raw key — still rejects the key globally with exactly one
    /// bounded ambiguity row, even across a retained plain pin, and
    /// never publishes it twice.
    #[test]
    fn proven_collisions_publish_bounded_ambiguity_once() {
        let key = ObjectKey {
            device: Device { major: 8, minor: 1 },
            inode: INODE,
        };
        let dir = tempfile::tempdir().unwrap();
        // The fresh side contradicts itself: same digest, two files.
        let mut first = image_pins(&[(key, "aaaaaaaa", 1)]);
        reback(&mut first, &backing_file(&dir, "first.so"));
        let mut second = image_pins(&[(key, "aaaaaaaa", 1)]);
        reback(&mut second, &backing_file(&dir, "second.so"));
        second.by_id.values_mut().next().unwrap().mapping.mount_id += 1;
        let mut fresh_skipped = first.absorb(second);
        assert!(first.rejects(key), "the fresh collision rejects its key");
        assert_eq!(first.pinned().count(), 0);
        assert_eq!(ambiguity_count(&fresh_skipped), 1, "{fresh_skipped:?}");

        // The retained plain pin does not suppress the proven
        // collision when the fresh side merges under it.
        let mut retained = image_pins(&[(key, "aaaaaaaa", 1)]);
        reback(&mut retained, &backing_file(&dir, "retained.so"));
        let mut merged_skipped = retained.absorb(first);
        assert!(retained.rejects(key), "the proven collision replays");
        assert_eq!(retained.pinned().count(), 0);
        assert!(
            !retained.sweep_match_keys().contains_key(&key),
            "a rejected key never matches"
        );

        // Exactly one ambiguity row across every merge, with the
        // fixed public text and no private content.
        fresh_skipped.append(&mut merged_skipped);
        let ambiguity: Vec<_> = fresh_skipped
            .iter()
            .filter(|skip| skip.reason.contains("physical identity is ambiguous"))
            .collect();
        assert_eq!(ambiguity.len(), 1, "{fresh_skipped:?}");
        let public = crate::render::capture_skipped_out(ambiguity[0]);
        assert_eq!(
            public.reason,
            "physical identity is ambiguous; the collision group was not attached"
        );
        let rendered = serde_json::to_string(&public).unwrap();
        // Restoration (controller ruling 18:58, B): the leak checks
        // below judge the rendered ambiguity row itself, never an empty
        // or unrelated rendering.
        assert!(
            rendered.contains("physical identity is ambiguous"),
            "the rendered row is the ambiguity row: {rendered}"
        );
        for private in [
            "first.so",
            "second.so",
            "retained.so",
            dir.path().to_str().unwrap(),
        ] {
            assert!(
                !rendered.contains(private),
                "the public ambiguity row leaks {private}: {rendered}"
            );
        }

        // A second merge publishes nothing again.
        let again = retained.absorb(PinnedObjects::empty());
        assert!(
            again
                .iter()
                .all(|skip| !skip.reason.contains("physical identity is ambiguous")),
            "no second ambiguity row: {again:?}"
        );
    }

    /// Proven collisions publish per key: two independent collision
    /// groups produce exactly two bounded ambiguity rows, never one
    /// merged row that hides a key.
    #[test]
    fn distinct_proven_collision_keys_each_publish_once() {
        let dir = tempfile::tempdir().unwrap();
        let mut aggregate = PinnedObjects::empty();
        let mut skipped = Vec::new();
        let mut keys = Vec::new();
        for (n, (inode, first_name, second_name)) in [
            (INODE, "first-a.so", "second-a.so"),
            (INODE + 1, "first-b.so", "second-b.so"),
        ]
        .into_iter()
        .enumerate()
        {
            let key = ObjectKey {
                device: Device { major: 8, minor: 1 },
                inode,
            };
            keys.push(key);
            let mut first = image_pins(&[(key, "aaaaaaaa", 1)]);
            reback(&mut first, &backing_file(&dir, first_name));
            let mut second = image_pins(&[(key, "aaaaaaaa", 1)]);
            reback(&mut second, &backing_file(&dir, second_name));
            second.by_id.values_mut().next().unwrap().mapping.mount_id += 1;
            skipped.extend(first.absorb(second));
            // Restoration (controller ruling 18:58, C): the local
            // collision rejects its key before the aggregate merge, and
            // each key publishes its own row as it merges.
            assert!(first.rejects(key), "the local collision rejects {key:?}");
            skipped.extend(aggregate.absorb(first));
            assert_eq!(
                ambiguity_count(&skipped),
                n + 1,
                "key {n} publishes its own row: {skipped:?}"
            );
        }
        assert!(
            keys.iter().all(|key| aggregate.rejects(*key)),
            "both collisions replay into the aggregate"
        );
        assert_eq!(
            ambiguity_count(&skipped),
            2,
            "each proven collision key publishes once: {skipped:?}"
        );
    }

    #[test]
    fn same_raw_key_overlay_candidates_keep_the_explicit_partial_exception() {
        let key = ObjectKey {
            device: Device {
                major: 0,
                minor: 102,
            },
            inode: INODE,
        };
        // Two overlay instances are two files; one file would take the
        // same-open-file path instead of the overlay exception below.
        let dir = tempfile::tempdir().unwrap();
        let mut first = pins(&[(key, SHA, 1)]);
        reback(&mut first, &backing_file(&dir, "first.so"));
        let mut second = pins(&[(key, SHA, 1)]);
        reback(&mut second, &backing_file(&dir, "second.so"));
        second.by_id.values_mut().next().unwrap().mapping.mount_id += 1;

        let skipped = first.absorb(second);

        assert_eq!(first.pinned().count(), 1, "the overlay exception regressed");
        assert_eq!(skipped.len(), 1, "{skipped:?}");
        assert!(
            skipped[0]
                .reason
                .contains("cannot prove physical identity across overlay instances"),
            "{skipped:?}"
        );
    }

    #[test]
    fn manifest_attestation_cannot_cross_a_scan_only_overlay_collapse() {
        let a = module(overlay(102));
        let b = module(overlay(104));
        let mut pinned = pins(&[(a.key, SHA, 1), (b.key, SHA, 1)]);
        own_all_raws(&mut pinned);

        let (_, collapsed, initial_uncertainty) =
            reconcile_scanned_modules(&[a.clone(), b.clone()], &mut pinned);
        assert_eq!(collapsed, 1);
        assert_eq!(initial_uncertainty.len(), 1, "{initial_uncertainty:?}");

        assert!(pinned.absorb(manifest_pins(b.key, SHA, 1)).is_empty());
        let (scanned, _, _) = reconcile_scanned_modules(&[a.clone(), b.clone()], &mut pinned);
        let scan_id = pinned
            .id_for_scanned(&a, a.key, &a.path)
            .expect("canonical scan pin");
        let manifest_id = pinned
            .id_for_manifest(b.key, PATH)
            .expect("exact manifest pin");
        let plan = crate::plan::build_from_sources(&scanned, &[manifest_for(b.key)], &pinned);
        let scan_slot = plan
            .slots
            .iter()
            .find(|slot| slot.object == scan_id)
            .expect("scan overlay slot");

        assert!(
            !scan_slot.semantic_authorized,
            "an exact manifest for overlay B must not authorize uncertain scan peer A"
        );
        assert_eq!(
            scan_slot.semantics,
            p11scope_ebpf_common::SlotSemantics::COUNT_ONLY
        );
        let manifest_slot = plan
            .slots
            .iter()
            .find(|slot| slot.object == manifest_id)
            .expect("manifest B remains a distinct pinned object");
        assert!(manifest_slot.semantic_authorized);
        assert_ne!(scan_id, manifest_id);
    }

    #[test]
    fn same_raw_key_overlay_exception_never_crosses_sources_in_either_absorb_order() {
        let key = overlay(102);
        // Two sources observing one key through different tables are two files;
        // one file would merge instead of exercising the cross-source reject.
        let dir = tempfile::tempdir().unwrap();
        let scan_file = backing_file(&dir, "scan.so");
        let manifest_file = backing_file(&dir, "manifest.so");
        for manifest_first in [false, true] {
            let mut scan = pins(&[(key, SHA, 1)]);
            reback(&mut scan, &scan_file);
            let mut manifest = manifest_pins(key, SHA, 1);
            reback(&mut manifest, &manifest_file);
            manifest
                .by_id
                .values_mut()
                .next()
                .expect("manifest entry")
                .mapping
                .mount_id += 1;
            let (mut first, second) = if manifest_first {
                (manifest, scan)
            } else {
                (scan, manifest)
            };

            let skipped = first.absorb(second);

            assert_eq!(
                first.pinned().count(),
                0,
                "cross-source overlay fallback must reject the same raw key ({manifest_first})"
            );
            assert_eq!(ambiguity_count(&skipped), 1, "{skipped:?}");
        }
    }

    #[test]
    fn overlay_merge_rejects_a_scan_peer_when_the_candidate_has_a_manifest_alias() {
        let key = overlay(102);
        // The peer from another mount table is another file; the same file
        // would merge instead of exercising the mixed-group reject.
        let dir = tempfile::tempdir().unwrap();
        let candidate = backing_file(&dir, "candidate.so");
        let mut pinned = pins(&[(key, SHA, 1)]);
        reback(&mut pinned, &candidate);
        // The scan and manifest halves are one file, so they share one
        // backing file (and pin-time device), as in production.
        let mut manifest = manifest_pins(key, SHA, 1);
        reback(&mut manifest, &candidate);
        assert!(pinned.absorb(manifest).is_empty());
        own_all_raws(&mut pinned);
        let id = pinned
            .id_for_scanned(&module(key), key, PATH)
            .expect("exact scan alias");
        assert_eq!(pinned.sources(id), ["scan", "manifest"]);

        let mut peer = pins(&[(key, SHA, 1)]);
        reback(&mut peer, &backing_file(&dir, "peer.so"));
        peer.by_id
            .values_mut()
            .next()
            .expect("scan peer")
            .mapping
            .mount_id += 1;
        let skipped = pinned.absorb(peer);

        assert_eq!(
            pinned.pinned().count(),
            0,
            "a mixed candidate group must not receive another scan peer through overlay equality"
        );
        assert_eq!(ambiguity_count(&skipped), 1, "{skipped:?}");
    }
