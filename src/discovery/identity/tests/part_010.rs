
    /// A file with new times and the bytes it had is the one that is held,
    /// through whichever mount or path it is seen now.
    #[test]
    fn a_touched_file_stays_the_same_object_however_it_is_seen() {
        let key = ObjectKey {
            device: Device { major: 8, minor: 1 },
            inode: INODE,
        };
        let dir = tempfile::tempdir().unwrap();
        let file = backing_file(&dir, "provider.so");
        type Seen = fn(&mut PinnedObjects);
        let cases: [(&str, Seen); 3] = [
            ("the same way", |_| {}),
            ("through another mount", |pins| {
                pins.by_id.values_mut().next().unwrap().mapping.mount_id += 1;
            }),
            ("under a new path", |pins| {
                repath_single_pin(pins, "/usr/lib/softhsm/libsofthsm2-moved.so");
            }),
        ];
        for scanned in [false, true] {
            for (case, change) in cases {
                let mut acc = plain_prearm_pin(key, "aaaaaaaa", 1);
                reback(&mut acc, &file);
                let id = acc.pinned().next().unwrap().id;
                let mut second = if scanned {
                    image_pins(&[(key, "aaaaaaaa", 2)])
                } else {
                    plain_prearm_pin(key, "aaaaaaaa", 2)
                };
                reback(&mut second, &file);
                change(&mut second);
                let skipped = acc.absorb(second);
                assert!(skipped.is_empty(), "{case}: {skipped:?}");
                assert!(!acc.rejects(key) && acc.supersedes(key), "{case}");
                assert_eq!(acc.pinned().map(|it| it.id).collect::<Vec<_>>(), [id], "{case}");
                assert_eq!(acc.by_id[&id].pin.parts().2, (2, 7), "{case}: the new times count");
            }
        }
    }

    #[test]
    fn absorbing_unhashed_rotation_sides_still_rejects() {
        // A rotation both sides must hash: an empty digest proves no
        // bytes, so an unhashed side fails closed whichever side it is
        // on (either side alone, or both).
        for (kept_sha, scan_sha) in [("aaaaaaaa", ""), ("", "aaaaaaaa"), ("", "")] {
            let key = ObjectKey {
                device: Device { major: 8, minor: 1 },
                inode: INODE,
            };
            let dir = tempfile::tempdir().unwrap();
            let file = backing_file(&dir, "provider.so");
            let mut staged = plain_prearm_pin(key, kept_sha, 1);
            reback(&mut staged, &file);
            let mut acc = PinnedObjects::empty();
            assert!(acc.absorb(staged).is_empty());
            let mut scan = image_pins(&[(key, scan_sha, 2)]);
            reback(&mut scan, &file);
            let staged_mapping = acc.by_id.values().next().unwrap().mapping;
            scan.by_id.values_mut().next().unwrap().mapping = staged_mapping;
            let skipped = acc.absorb(scan);
            assert!(
                acc.rejects(key),
                "unhashed side {kept_sha:?}/{scan_sha:?} rejects"
            );
            assert!(!acc.supersedes(key), "no supersede without two digests");
            assert_eq!(acc.pinned().count(), 0);
            assert!(!skipped.is_empty(), "the rejection is disclosed");
        }
    }

    /// The file that is held, now proven to lie below a changed copy, is still
    /// that file; the proof stays, whichever of the two came first.
    #[test]
    fn a_file_that_is_proven_below_a_copy_stays_the_same_object() {
        let key = ObjectKey {
            device: Device { major: 8, minor: 1 },
            inode: INODE,
        };
        let dir = tempfile::tempdir().unwrap();
        let file = backing_file(&dir, "provider.so");
        for proof_first in [false, true] {
            let mut acc = plain_prearm_pin(key, "aaaaaaaa", 1);
            reback(&mut acc, &file);
            let mut scan = image_pins(&[(key, "aaaaaaaa", 2)]);
            reback(&mut scan, &file);
            mark_pre_copy_up(if proof_first { &mut acc } else { &mut scan });
            let skipped = acc.absorb(scan);
            assert!(skipped.is_empty(), "{skipped:?}");
            assert!(!acc.rejects(key));
            let below: Vec<_> = acc.by_id.values().map(|it| it.pre_copy_up).collect();
            assert_eq!(below, [true], "proof first: {proof_first}");
        }
    }

    #[test]
    fn absorbing_same_mapping_distinct_files_still_rejects() {
        // Same maps key, same mount view, same digest, stepped ctime —
        // but two kernel files (non-unique inode numbers, or a forgery):
        // same_kernel_file refuses, so the group fails closed.
        let key = ObjectKey {
            device: Device { major: 8, minor: 1 },
            inode: INODE,
        };
        let dir = tempfile::tempdir().unwrap();
        let mut staged = plain_prearm_pin(key, "aaaaaaaa", 1);
        reback(&mut staged, &backing_file(&dir, "first.so"));
        let mut acc = PinnedObjects::empty();
        assert!(acc.absorb(staged).is_empty());
        let mut scan = image_pins(&[(key, "aaaaaaaa", 2)]);
        reback(&mut scan, &backing_file(&dir, "second.so"));
        let staged_mapping = acc.by_id.values().next().unwrap().mapping;
        scan.by_id.values_mut().next().unwrap().mapping = staged_mapping;
        let skipped = acc.absorb(scan);
        assert!(acc.rejects(key), "distinct files fail closed");
        assert!(!acc.supersedes(key), "no supersede across files");
        assert_eq!(acc.pinned().count(), 0);
        assert!(!skipped.is_empty(), "the rejection is disclosed");
    }

    /// Distinct, ordered proof instants for the rotation fixtures (the
    /// kept pin's verification precedes the incoming one), far from any
    /// real `CLOCK_MONOTONIC` reading so an absorb-time stamp never
    /// matches by accident.
    const ROTATION_KEPT_PROOF_NS: u64 = 1_000;
    const ROTATION_INCOMING_PROOF_NS: u64 = 2_000;

    #[test]
    fn absorbing_supersede_rotates_in_place_and_keeps_custody() {
        // In-place rotation: the kept id survives with the fresh pin and
        // merged raws; view ownership, claims and proven targets for it
        // are preserved (never scrubbed), while the rotation is recorded.
        // No slot retires and no second object is minted for one file.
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
        let kept_raw = acc.raw_to_id.iter().next().unwrap().0.clone();
        let view = crate::process::ProcessViewId::for_test(7);
        acc.raw_ownership
            .entry(view)
            .or_default()
            .file_fresh(kept_raw.clone());
        acc.ownership.entry(view).or_default().pins.push(kept);
        acc.ownership
            .entry(view)
            .or_default()
            .targets
            .push((kept, 0x1000));
        acc.proven_targets.insert((kept, 0x1000));
        let mut scan = image_pins(&[(key, "aaaaaaaa", 2)]);
        reback(&mut scan, &file);
        let staged_mapping = acc.by_id.values().next().unwrap().mapping;
        scan.by_id.values_mut().next().unwrap().mapping = staged_mapping;
        acc.by_id
            .get(&kept)
            .unwrap()
            .last_ok_ns
            .set(Some(ROTATION_KEPT_PROOF_NS));
        scan.by_id
            .values()
            .next()
            .unwrap()
            .last_ok_ns
            .set(Some(ROTATION_INCOMING_PROOF_NS));
        let skipped = acc.absorb(scan);
        assert!(!acc.rejects(key), "a touched file is not a collision");
        assert!(acc.supersedes(key), "the rotation is recorded");
        assert!(skipped.is_empty(), "{skipped:?}");
        assert!(acc.by_id.contains_key(&kept), "the id is stable");
        assert_eq!(
            acc.by_id.get(&kept).unwrap().pin.parts().2,
            (2, 7),
            "the pin rotates in place"
        );
        assert_eq!(
            acc.by_id.get(&kept).unwrap().last_ok_ns.get(),
            Some(ROTATION_INCOMING_PROOF_NS),
            "the rotated pin's proof is the incoming verification instant"
        );
        assert_eq!(
            acc.raw_to_id.get(&kept_raw),
            Some(&kept),
            "the kept raw survives"
        );
        assert_eq!(
            acc.raw_to_id.values().filter(|id| **id == kept).count(),
            2,
            "the scan raw merges onto the kept id"
        );
        assert!(
            acc.raw_ownership
                .get(&view)
                .is_some_and(|raws| raws.contains(&kept_raw)),
            "the kept raw ownership survives"
        );
        for claims in acc.ownership.values() {
            assert!(claims.pins.contains(&kept), "kept pin claims survive");
            assert!(
                claims.targets.iter().any(|(id, _)| *id == kept),
                "kept target claims survive"
            );
        }
        assert!(
            acc.proven_targets.contains(&(kept, 0x1000)),
            "kept proven targets survive"
        );
        assert_eq!(acc.pinned().count(), 1, "one file, one object");
    }

    /// Two scan views in different mount namespaces rotated onto one
    /// id, with custody filed through the production scan-aliasing path
    /// on both sides (raw row plus pin claim, as the run-learned commit
    /// does: absorb, then `alias_scanned_module_under`). View B carries
    /// a distinct mount namespace, so its raw differs from A's and the
    /// newcomer removal below must drain exactly that raw.
    struct TwoViewCustody {
        acc: PinnedObjects,
        kept: PinnedObjectId,
        raw_a: RawObjectInstance,
        raw_b: RawObjectInstance,
        module_a: ScannedModule,
        view_a: crate::process::ProcessViewId,
        view_b: crate::process::ProcessViewId,
    }

    fn aliased_two_view_rotation(dir: &tempfile::TempDir) -> TwoViewCustody {
        let key = ObjectKey {
            device: Device { major: 8, minor: 1 },
            inode: INODE,
        };
        let file = backing_file(dir, "provider.so");
        let view_a = crate::process::ProcessViewId::for_test(11);
        let view_b = crate::process::ProcessViewId::for_test(12);
        let mut module_a = module(key);
        module_a.view = view_a;
        let mut module_b = module(key);
        module_b.view = view_b;
        module_b.mount_namespace = crate::process::MountNamespaceId {
            device: 1,
            inode: 424242,
        };
        let mut first = view_pin(&module_a, key.device.minor + 1, "aaaaaaaa", 1, false);
        reback(&mut first, &file);
        let raw_a = first.raw_to_id.keys().next().unwrap().clone();
        let mut acc = PinnedObjects::empty();
        assert!(acc.absorb(first).is_empty());
        let kept = acc.pinned().next().unwrap().id;
        acc.alias_scanned_module_under_capped(&module_a, view_a, usize::MAX);
        let mut second = view_pin(&module_b, key.device.minor + 1, "aaaaaaaa", 2, false);
        reback(&mut second, &file);
        let kept_mapping = acc.by_id.values().next().unwrap().mapping;
        second.by_id.values_mut().next().unwrap().mapping = kept_mapping;
        let raw_b = second.raw_to_id.keys().next().unwrap().clone();
        assert_ne!(raw_a, raw_b, "two namespaces file two raws");
        let skipped = acc.absorb(second);
        assert!(!acc.rejects(key), "a touched file is not a collision");
        assert!(acc.supersedes(key), "the rotation is recorded");
        assert!(skipped.is_empty(), "{skipped:?}");
        assert!(acc.by_id.contains_key(&kept), "the id is stable");
        assert_eq!(acc.raw_to_id.get(&raw_a), Some(&kept), "A's raw survives");
        assert_eq!(acc.raw_to_id.get(&raw_b), Some(&kept), "B's raw merges");
        acc.alias_scanned_module_under_capped(&module_b, view_b, usize::MAX);
        assert!(
            acc.module_aliased_under(&module_a, view_a),
            "the long-lived view stays aliased"
        );
        assert!(
            acc.module_aliased_under(&module_b, view_b),
            "the newcomer view is aliased before removal"
        );
        TwoViewCustody {
            acc,
            kept,
            raw_a,
            raw_b,
            module_a,
            view_a,
            view_b,
        }
    }

    #[test]
    fn absorbing_rotation_across_views_survives_newcomer_view_removal() {
        // Two scan views share one provider file: the long-lived view A
        // pins generation 1, the newcomer view B observes generation 2.
        // The rotation merges B's raw onto A's kept id; removing B then
        // prunes only B's raw — the fresh object, its alias and A's
        // module aliasing survive (no eviction orphans them).
        let dir = tempfile::tempdir().unwrap();
        let custody = aliased_two_view_rotation(&dir);
        let TwoViewCustody {
            mut acc,
            kept,
            raw_a,
            raw_b,
            module_a,
            view_a,
            view_b,
        } = custody;
        // The newcomer view goes: only its raw is pruned.
        let removed = acc.retire_view_only_if_proven_gone(view_b, RetirementProof::Exited);
        assert!(removed.is_some(), "the newcomer view removal must execute");
        assert!(
            removed.unwrap().pins.contains(&kept),
            "the retired claims name the kept id"
        );
        assert!(
            acc.by_id.contains_key(&kept),
            "the fresh object survives newcomer removal"
        );
        assert_eq!(
            acc.raw_to_id.get(&raw_a),
            Some(&kept),
            "the long-lived alias survives"
        );
        assert!(
            !acc.raw_to_id.contains_key(&raw_b),
            "the newcomer raw is pruned"
        );
        assert!(
            acc.module_aliased_under(&module_a, view_a),
            "the long-lived view stays aliased after newcomer removal"
        );
        assert!(
            !acc.raw_ownership.contains_key(&view_b),
            "the retired view files no raw rows"
        );
        assert_eq!(acc.pinned().count(), 1, "one file, one object");
    }

    #[test]
    fn absorbing_rotation_shared_alias_survives_newcomer_view_removal() {
        // Same-namespace views share one scan raw (a raw carries no
        // view): A pins generation 1, newcomer B observes generation 2,
        // both file custody through the production aliasing path.
        // Removing B must prune nothing — the shared raw stays retained
        // through A — while B's own ownership rows drop.
        let key = ObjectKey {
            device: Device { major: 8, minor: 1 },
            inode: INODE,
        };
        let dir = tempfile::tempdir().unwrap();
        let file = backing_file(&dir, "provider.so");
        let view_a = crate::process::ProcessViewId::for_test(11);
        let view_b = crate::process::ProcessViewId::for_test(12);
        let mut module_a = module(key);
        module_a.view = view_a;
        let mut module_b = module(key);
        module_b.view = view_b;
        let mut first = view_pin(&module_a, key.device.minor + 1, "aaaaaaaa", 1, false);
        reback(&mut first, &file);
        let raw_a = first.raw_to_id.keys().next().unwrap().clone();
        let mut acc = PinnedObjects::empty();
        assert!(acc.absorb(first).is_empty());
        let kept = acc.pinned().next().unwrap().id;
        acc.alias_scanned_module_under_capped(&module_a, view_a, usize::MAX);
        let mut second = view_pin(&module_b, key.device.minor + 1, "aaaaaaaa", 2, false);
        reback(&mut second, &file);
        let kept_mapping = acc.by_id.values().next().unwrap().mapping;
        second.by_id.values_mut().next().unwrap().mapping = kept_mapping;
        let raw_b = second.raw_to_id.keys().next().unwrap().clone();
        assert_eq!(raw_a, raw_b, "one namespace files one shared raw");
        let skipped = acc.absorb(second);
        assert!(!acc.rejects(key), "a touched file is not a collision");
        assert!(acc.supersedes(key), "the rotation is recorded");
        assert!(skipped.is_empty(), "{skipped:?}");
        acc.alias_scanned_module_under_capped(&module_b, view_b, usize::MAX);
        let removed = acc.retire_view_only_if_proven_gone(view_b, RetirementProof::Exited);
        assert!(removed.is_some(), "the newcomer view removal must execute");
        assert!(
            acc.by_id.contains_key(&kept),
            "the fresh object survives newcomer removal"
        );
        assert_eq!(
            acc.raw_to_id.get(&raw_a),
            Some(&kept),
            "the shared alias survives through the long-lived view"
        );
        assert!(
            acc.module_aliased_under(&module_a, view_a),
            "the long-lived view stays aliased after newcomer removal"
        );
        assert!(
            !acc.raw_ownership.contains_key(&view_b),
            "the retired view files no raw rows"
        );
        assert_eq!(acc.pinned().count(), 1, "one file, one object");
    }

    #[test]
    fn absorbing_rotation_newcomer_view_excepted_keep_spares_its_raw() {
        // The except-carry shape: the newcomer view retires with the
        // kept id in the keep set, so its raw is spared by the keep
        // disjunct even though no surviving view files it.
        let dir = tempfile::tempdir().unwrap();
        let custody = aliased_two_view_rotation(&dir);
        let TwoViewCustody {
            mut acc,
            kept,
            raw_a,
            raw_b,
            module_a,
            view_a,
            view_b,
        } = custody;
        let removed = acc.retire_view_except_proven(
            view_b,
            RetirementProof::Exited,
            &std::collections::BTreeSet::from([kept]),
        );
        assert!(removed.is_some(), "the newcomer view removal must execute");
        assert!(
            acc.by_id.contains_key(&kept),
            "the kept object stays resolvable"
        );
        assert_eq!(
            acc.raw_to_id.get(&raw_b),
            Some(&kept),
            "the excepted newcomer raw is spared"
        );
        assert_eq!(
            acc.raw_to_id.get(&raw_a),
            Some(&kept),
            "the long-lived alias survives"
        );
        assert!(
            acc.module_aliased_under(&module_a, view_a),
            "the long-lived view stays aliased"
        );
        assert_eq!(acc.pinned().count(), 1, "one file, one object");
    }

    #[test]
    fn absorbing_rotation_unowned_id_drains_its_retained_raw() {
        // No dangling raw-to-id rows: the long-lived view's claims are
        // dropped first (the post-bind scrub shape), so when the
        // newcomer view retires the kept id is unowned and both the id
        // and its still-filed raws drain, even the raw the surviving
        // view still files. Module aliasing then fails closed.
        let dir = tempfile::tempdir().unwrap();
        let custody = aliased_two_view_rotation(&dir);
        let TwoViewCustody {
            mut acc,
            kept,
            raw_a,
            raw_b,
            module_a,
            view_a,
            view_b,
        } = custody;
        acc.drop_view_claims(view_a);
        let removed = acc.retire_view_only_if_proven_gone(view_b, RetirementProof::Exited);
        assert!(removed.is_some(), "the newcomer view removal must execute");
        assert!(
            !acc.by_id.contains_key(&kept),
            "the unowned id is collected"
        );
        assert!(
            !acc.raw_to_id.contains_key(&raw_a),
            "the unowned id drains its retained raw"
        );
        assert!(
            !acc.raw_to_id.contains_key(&raw_b),
            "the newcomer raw is pruned"
        );
        assert!(
            !acc.module_aliased_under(&module_a, view_a),
            "aliasing fails closed once the raw drains"
        );
        assert_eq!(acc.pinned().count(), 0, "nothing is stranded");
    }

    #[test]
    fn prearm_alias_survives_its_only_view_retirement() {
        // Pre-arm aliases are view-independent operator inputs (like
        // manifest aliases): when the only claiming view retires, the
        // namespace-less retained chain keeps the id resolvable instead
        // of collecting it as unowned.
        let key = ObjectKey {
            device: Device { major: 8, minor: 1 },
            inode: INODE,
        };
        let dir = tempfile::tempdir().unwrap();
        let file = backing_file(&dir, "provider.so");
        let view = crate::process::ProcessViewId::for_test(11);
        let mut staged = plain_prearm_pin(key, "aaaaaaaa", 1);
        reback(&mut staged, &file);
        let mut acc = PinnedObjects::empty();
        assert!(acc.absorb(staged).is_empty());
        let id = acc.pinned().next().unwrap().id;
        let raw = acc.raw_to_id.keys().next().unwrap().clone();
        assert!(
            raw.mount_namespace.is_none(),
            "the pre-arm alias files namespace-less"
        );
        acc.ownership.entry(view).or_default().pins.push(id);
        let removed = acc.retire_view_only_if_proven_gone(view, RetirementProof::Exited);
        assert!(removed.is_some(), "the retirement must execute");
        assert!(
            acc.by_id.contains_key(&id),
            "the pre-arm id survives its only view's retirement"
        );
        assert_eq!(
            acc.raw_to_id.get(&raw),
            Some(&id),
            "the pre-arm alias stays filed"
        );
        assert_eq!(acc.pinned().count(), 1, "one file, one object");
    }

    #[test]
    fn manifest_alias_survives_its_only_view_retirement() {
        // Manifest aliases file namespace-less like pre-arm aliases,
        // so the same retained chain keeps the id resolvable when its
        // only claiming view retires (no overlay rotation is involved:
        // a single absorb, then the retirement).
        let key = ObjectKey {
            device: Device { major: 8, minor: 1 },
            inode: INODE,
        };
        let dir = tempfile::tempdir().unwrap();
        let file = backing_file(&dir, "provider.so");
        let view = crate::process::ProcessViewId::for_test(11);
        let mut staged = manifest_pin(key, "aaaaaaaa", 1);
        reback(&mut staged, &file);
        let mut acc = PinnedObjects::empty();
        assert!(acc.absorb(staged).is_empty());
        let id = acc.pinned().next().unwrap().id;
        let raw = acc.raw_to_id.keys().next().unwrap().clone();
        assert!(
            raw.mount_namespace.is_none(),
            "the manifest alias files namespace-less"
        );
        acc.ownership.entry(view).or_default().pins.push(id);
        let removed = acc.retire_view_only_if_proven_gone(view, RetirementProof::Exited);
        assert!(removed.is_some(), "the retirement must execute");
        assert!(
            acc.by_id.contains_key(&id),
            "the manifest id survives its only view's retirement"
        );
        assert_eq!(
            acc.raw_to_id.get(&raw),
            Some(&id),
            "the manifest alias stays filed"
        );
        assert_eq!(acc.pinned().count(), 1, "one file, one object");
    }

    #[test]
    fn unrelated_retirement_spares_claimless_carried_pins() {
        // Unowned is computed from the REMOVED view's claims only: a
        // carried (claimless) pin that the removed view never claimed
        // cannot be collected by its retirement. (This is the mechanism
        // that makes provider-free eviction of claimless exploratory
        // views safe for carried coverage: empty claims prune nothing.)
        let key = ObjectKey {
            device: Device { major: 8, minor: 1 },
            inode: INODE,
        };
        let dir = tempfile::tempdir().unwrap();
        let file = backing_file(&dir, "provider.so");
        let view_v = crate::process::ProcessViewId::for_test(11);
        let view_w = crate::process::ProcessViewId::for_test(12);
        let mut module_v = module(key);
        module_v.view = view_v;
        let mut pins = view_pin(&module_v, key.device.minor + 1, "aaaaaaaa", 1, false);
        reback(&mut pins, &file);
        let carried_raw = pins.raw_to_id.keys().next().unwrap().clone();
        let mut acc = PinnedObjects::empty();
        assert!(acc.absorb(pins).is_empty());
        let carried = acc.pinned().next().unwrap().id;
        acc.alias_scanned_module_under_capped(&module_v, view_v, usize::MAX);
        acc.drop_view_claims(view_v);
        assert!(
            acc.view_claims(view_v).is_none(),
            "the carried view files no claims"
        );
        acc.ownership.entry(view_w).or_default();
        let removed = acc.retire_view_only_if_proven_gone(view_w, RetirementProof::Exited);
        assert!(removed.is_some(), "the retirement must execute");
        assert!(
            acc.by_id.contains_key(&carried),
            "the unrelated retirement spares the carried pin"
        );
        assert_eq!(
            acc.raw_to_id.get(&carried_raw),
            Some(&carried),
            "the carried alias stays filed"
        );
        assert_eq!(acc.pinned().count(), 1, "one file, one object");
    }

    #[test]
    fn drop_view_claims_bumps_revision_once_per_claimed_drop() {
        // Revision discipline: dropping a claimed view bumps the
        // membership revision (pin sweeps must re-run); dropping an
        // already claimless view is a no-op that bumps nothing.
        let key = ObjectKey {
            device: Device { major: 8, minor: 1 },
            inode: INODE,
        };
        let dir = tempfile::tempdir().unwrap();
        let file = backing_file(&dir, "provider.so");
        let view = crate::process::ProcessViewId::for_test(11);
        let mut module_v = module(key);
        module_v.view = view;
        let mut pins = view_pin(&module_v, key.device.minor + 1, "aaaaaaaa", 1, false);
        reback(&mut pins, &file);
        let mut acc = PinnedObjects::empty();
        assert!(acc.absorb(pins).is_empty());
        acc.alias_scanned_module_under_capped(&module_v, view, usize::MAX);
        assert!(
            acc.view_claims(view).is_some(),
            "the fixture files claims before the drop"
        );
        let before = acc.revision();
        acc.drop_view_claims(view);
        assert_eq!(
            acc.revision(),
            before + 1,
            "dropping a claimed view bumps the revision"
        );
        assert!(
            acc.view_claims(view).is_none(),
            "the drop removes the view's claims"
        );
        acc.drop_view_claims(view);
        assert_eq!(
            acc.revision(),
            before + 1,
            "dropping an already claimless view bumps nothing"
        );
    }

    /// The kept staging and the incoming scan of one touched file, with
    /// the mount ids aligned (one file, one mount) and the given overlay
    /// flags on each side.
    fn rotation_pair(
        dir: &tempfile::TempDir,
        key: ObjectKey,
        kept_overlay: bool,
        incoming_overlay: bool,
    ) -> (PinnedObjects, PinnedObjects) {
        let file = backing_file(dir, "provider.so");
        let mut staged = plain_prearm_pin(key, "aaaaaaaa", 1);
        reback(&mut staged, &file);
        for entry in staged.by_id.values_mut() {
            entry.overlay = kept_overlay;
        }
        let mut acc = PinnedObjects::empty();
        assert!(acc.absorb(staged).is_empty());
        let mut scan = image_pins(&[(key, "aaaaaaaa", 2)]);
        reback(&mut scan, &file);
        let staged_mapping = acc.by_id.values().next().unwrap().mapping;
        for entry in scan.by_id.values_mut() {
            entry.mapping = staged_mapping;
            entry.overlay = incoming_overlay;
        }
        (acc, scan)
    }

    /// The times of a file on an overlay can be those of a changed copy, so they
    /// never replace the ones that were pinned.
    #[test]
    fn new_times_on_an_overlay_do_not_replace_the_pinned_ones() {
        let key = ObjectKey {
            device: Device { major: 8, minor: 1 },
            inode: INODE,
        };
        for (kept_overlay, incoming_overlay) in [(true, true), (true, false), (false, true)] {
            let dir = tempfile::tempdir().unwrap();
            let (mut acc, scan) = rotation_pair(&dir, key, kept_overlay, incoming_overlay);
            let case = format!("kept_overlay={kept_overlay} incoming_overlay={incoming_overlay}");
            acc.absorb(scan);
            assert!(!acc.rejects(key) && !acc.supersedes(key), "{case}");
            let times: Vec<_> = acc.by_id.values().map(|it| it.pin.parts().2).collect();
            assert_eq!(times, [(1, 7)], "{case}");
        }
        // Control: the same pair without overlay rotates.
        let dir = tempfile::tempdir().unwrap();
        let (mut acc, scan) = rotation_pair(&dir, key, false, false);
        assert!(acc.absorb(scan).is_empty());
        assert!(acc.supersedes(key), "the plain pair rotates");
    }

    /// An object already seen changed keeps its first bracket through a
    /// rotation: the window never starts after the change or after its
    /// own end, and the incoming proof instant never overwrites it. The
    /// pin still rotates, so the live gate judges the re-proved pin.
    #[test]
    fn absorbing_rotation_keeps_a_latched_change_bracket() {
        let key = ObjectKey {
            device: Device { major: 8, minor: 1 },
            inode: INODE,
        };
        let dir = tempfile::tempdir().unwrap();
        let (mut acc, scan) = rotation_pair(&dir, key, false, false);
        let kept = acc.pinned().next().unwrap().id;
        acc.by_id
            .get(&kept)
            .unwrap()
            .last_ok_ns
            .set(Some(ROTATION_KEPT_PROOF_NS));
        // The forged pin never matches the backing file: the held-fd check
        // detects a change and latches this object.
        assert_eq!(acc.check_unchanged(), Ok(false));
        let before = acc.change_bracket(kept).expect("the change is bracketed");
        assert_eq!(before.last_ok_ns, ROTATION_KEPT_PROOF_NS);
        assert!(before.detected_ns >= before.last_ok_ns);
        let incoming_late = before.detected_ns.saturating_add(1_000_000_000);
        scan.by_id
            .values()
            .next()
            .unwrap()
            .last_ok_ns
            .set(Some(incoming_late));
        assert!(acc.absorb(scan).is_empty());
        assert!(acc.supersedes(key), "the pin rotates");
        assert_eq!(
            acc.by_id.get(&kept).unwrap().pin.parts().2,
            (2, 7),
            "the rotated pin is kept"
        );
        let after = acc.change_bracket(kept).expect("the bracket stays");
        assert_eq!(
            (after.last_ok_ns, after.detected_ns, after.previous_ino),
            (before.last_ok_ns, before.detected_ns, before.previous_ino),
            "the first bracket is untouched"
        );
        assert!(
            after.last_ok_ns <= after.detected_ns,
            "the window is ordered"
        );
        assert!(acc.provider_changed(), "the history stays latched");
    }
