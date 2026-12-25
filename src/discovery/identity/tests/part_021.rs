
    #[test]
    fn conservative_tree_bound_covers_std_btree_allocations() {
        fn tight_nodes(entries: usize) -> usize {
            if entries == 0 {
                0
            } else {
                1 + (entries - 1) / 5
            }
        }
        fn expected_bytes<K, V>(entries: usize) -> usize {
            fn align8(bytes: usize) -> usize {
                (bytes + 7) & !7
            }
            let node = 16
                + align8(std::mem::size_of::<K>() * 11)
                + align8(std::mem::size_of::<V>() * 11)
                + 12 * 8
                + crate::semantics_edge::resources::OWNED_ALLOCATION_PADDING;
            tight_nodes(entries) * node
        }
        fn ascending(n: usize) -> Vec<u64> {
            (0..n as u64).collect()
        }
        fn descending(n: usize) -> Vec<u64> {
            (0..n as u64).rev().collect()
        }
        fn xorshifted(n: usize) -> Vec<u64> {
            let mut keys: Vec<u64> = (0..n as u64).collect();
            let mut state = 0x9E3779B97F4A7C15u64;
            for i in (1..n).rev() {
                state ^= state >> 12;
                state ^= state << 25;
                state ^= state >> 27;
                let j = (state.wrapping_mul(0x2545F4914F6CDD1D) >> 32) as usize % (i + 1);
                keys.swap(i, j);
            }
            keys
        }
        fn check_cover<K: Ord, V>(
            entries: usize,
            order: &[u64],
            mut key: impl FnMut(u64) -> K,
            mut value: impl FnMut(u64) -> V,
        ) {
            let bound = conservative_pin_tree_bytes::<K, V>(entries)
                .expect("tight bound fits for the test sizes");
            assert_eq!(
                bound,
                expected_bytes::<K, V>(entries),
                "tight node count for {entries} entries"
            );
            let (map, peak) = crate::test_alloc::requested_peak_during(|| {
                let mut map = std::collections::BTreeMap::new();
                for k in order {
                    map.insert(key(*k), value(*k));
                }
                map
            });
            assert_eq!(map.len(), entries, "all test keys inserted");
            assert!(!peak.incomplete, "allocation probe stayed complete");
            assert_eq!(peak.failed_requests, 0, "no failed test allocations");
            if entries == 0 {
                assert_eq!(peak.live_blocks, 0, "empty map allocates nothing");
            } else {
                assert!(peak.live_blocks > 0, "nonempty map retains nodes");
                assert!(peak.peak_bytes > 0, "nonempty map requests bytes");
            }
            let need = peak
                .peak_bytes
                .max(peak.live_bytes)
                .max(peak.realloc_overlap_bytes);
            assert!(
                bound >= need,
                "bound {bound} covers heap {need} for {entries} entries"
            );
            drop(map);
        }
        fn check_half_removed<K: Ord, V>(
            entries: usize,
            mut key: impl FnMut(u64) -> K,
            mut value: impl FnMut(u64) -> V,
        ) {
            let remaining = entries / 2;
            let full = conservative_pin_tree_bytes::<K, V>(entries)
                .expect("tight bound fits for the test sizes");
            assert_eq!(
                full,
                expected_bytes::<K, V>(entries),
                "tight node count for {entries} entries"
            );
            let rest = conservative_pin_tree_bytes::<K, V>(remaining)
                .expect("tight bound fits for the test sizes");
            assert_eq!(
                rest,
                expected_bytes::<K, V>(remaining),
                "tight node count for {remaining} entries"
            );
            let (map, peak) = crate::test_alloc::requested_peak_during(|| {
                let mut map = std::collections::BTreeMap::new();
                for k in 0..entries as u64 {
                    map.insert(key(k), value(k));
                }
                for k in (0..entries as u64).filter(|k| k % 2 == 0) {
                    map.remove(&key(k));
                }
                map
            });
            assert_eq!(map.len(), remaining, "half the test keys removed");
            assert!(!peak.incomplete, "allocation probe stayed complete");
            assert_eq!(peak.failed_requests, 0, "no failed test allocations");
            assert!(
                full >= peak.peak_bytes.max(peak.realloc_overlap_bytes),
                "full bound {full} covers insertion peak {}",
                peak.peak_bytes.max(peak.realloc_overlap_bytes),
            );
            assert!(
                rest >= peak.live_bytes,
                "remaining bound {rest} covers live {}",
                peak.live_bytes,
            );
            drop(map);
        }
        for entries in [0, 1, 5, 11, 12, 64, 4096] {
            for order in [ascending(entries), descending(entries), xorshifted(entries)] {
                check_cover::<u64, u64>(entries, &order, |k| k, |k| k.wrapping_mul(3));
                check_cover::<u64, ()>(entries, &order, |k| k, |_| ());
                check_cover::<u64, [u64; 16]>(entries, &order, |k| k, |k| [k; 16]);
                check_cover::<[u64; 4], [u64; 4]>(entries, &order, |k| [k, 0, 1, 2], |k| [k; 4]);
            }
            if entries >= 2 {
                check_half_removed::<u64, u64>(entries, |k| k, |k| k);
                check_half_removed::<u64, ()>(entries, |k| k, |_| ());
                check_half_removed::<u64, [u64; 16]>(entries, |k| k, |k| [k; 16]);
                check_half_removed::<[u64; 4], [u64; 4]>(entries, |k| [k, 0, 1, 2], |k| [k; 4]);
            }
        }
        #[repr(align(16))]
        struct OverAligned;
        assert!(
            conservative_pin_tree_bytes::<OverAligned, u64>(1).is_none(),
            "over-aligned keys refuse"
        );
        assert!(
            conservative_pin_tree_bytes::<u64, OverAligned>(1).is_none(),
            "over-aligned values refuse"
        );
        assert!(
            conservative_pin_tree_bytes::<u64, u64>(usize::MAX).is_none(),
            "huge maps refuse instead of wrapping"
        );
    }

    #[test]
    fn conservative_installed_reclaim_releases_session_shared_exports() {
        use crate::semantics_edge::resources::SemanticResourcePool;
        // A Session-held clone of retired exports is released by dropping our
        // share; reclaim completes and the holder keeps its data.
        {
            let (_dir, mut source, _) = conservative_cursor_fixture();
            let pool = SemanticResourcePool::default();
            let reserve = pool.reserver();
            let selection = conservative_selection(
                &pool,
                BTreeSet::from([ProcessViewId::for_test(2), ProcessViewId::for_test(3)]),
                BTreeSet::new(),
            );
            let id_for = |provider: &str| {
                source
                    .by_id
                    .iter()
                    .find(|(_, entry)| entry.path.contains(provider))
                    .map(|(id, _)| *id)
                    .unwrap()
            };
            let id_r1 = id_for("provider-1");
            let id_r2 = id_for("provider-2");
            source.by_id.get_mut(&id_r1).unwrap().exports = Arc::from(vec![
                ("session-shared-r1-first".repeat(8), 11),
                ("session-shared-r1-second".repeat(8), 22),
            ]);
            source.by_id.get_mut(&id_r2).unwrap().exports =
                Arc::from(vec![("session-shared-r2-only".repeat(16), 33)]);
            let outside_r1 = source.by_id.get(&id_r1).unwrap().exports.clone();
            let outside_r2 = source.by_id.get(&id_r2).unwrap().exports.clone();
            assert_eq!(
                Arc::strong_count(&outside_r1),
                2,
                "old entry plus the Session holder"
            );
            assert_eq!(
                Arc::strong_count(&outside_r2),
                2,
                "old entry plus the Session holder"
            );
            let mut cursor = PinnedConservativeCursor::new();
            finish_conservative_copy(&source, &mut cursor, &selection, &reserve);
            let count = cursor.retired_entry_count().unwrap();
            let mut handoff = RetiredFileHandoff::reserve(count, &reserve).unwrap();
            let mut canonical = source;
            let backing = cursor.install_ready(&mut canonical).unwrap();
            let outcome = drive_pins_installed_reclaim(
                &mut cursor,
                &canonical,
                &selection,
                &mut handoff,
                &reserve,
            );
            assert!(outcome.is_ok(), "shared exports release: {outcome:?}");
            assert_eq!(handoff.len_for_test(), 2, "files hand off, exports do not");
            assert_eq!(Arc::strong_count(&outside_r1), 1);
            assert_eq!(Arc::strong_count(&outside_r2), 1);
            assert_eq!(outside_r1.len(), 2);
            assert!(outside_r1.iter().all(|(text, _)| !text.is_empty()));
            assert!(outside_r1[0].0.starts_with("session-shared-r1-first"));
            assert_eq!(outside_r2.len(), 1);
            assert!(outside_r2[0].0.starts_with("session-shared-r2-only"));
            drop(canonical);
            drop(backing);
            drop(handoff);
        }
        // An unknown Weak still refuses; dropping it lets the exclusive drain
        // finish.
        {
            let (_dir, mut source, _) = conservative_cursor_fixture();
            let pool = SemanticResourcePool::default();
            let reserve = pool.reserver();
            let selection = conservative_selection(
                &pool,
                BTreeSet::from([ProcessViewId::for_test(2), ProcessViewId::for_test(3)]),
                BTreeSet::new(),
            );
            let id_r1 = source
                .by_id
                .iter()
                .find(|(_, entry)| entry.path.contains("provider-1"))
                .map(|(id, _)| *id)
                .unwrap();
            source.by_id.get_mut(&id_r1).unwrap().exports =
                Arc::from(vec![("weak-guarded-export".repeat(8), 1)]);
            let mut cursor = PinnedConservativeCursor::new();
            finish_conservative_copy(&source, &mut cursor, &selection, &reserve);
            let count = cursor.retired_entry_count().unwrap();
            let mut handoff = RetiredFileHandoff::reserve(count, &reserve).unwrap();
            let mut canonical = source;
            let backing = cursor.install_ready(&mut canonical).unwrap();
            let weak = Arc::downgrade(
                &cursor
                    .installed_output_for_test()
                    .unwrap()
                    .by_id
                    .get(&id_r1)
                    .unwrap()
                    .exports,
            );
            let refused = drive_pins_installed_reclaim(
                &mut cursor,
                &canonical,
                &selection,
                &mut handoff,
                &reserve,
            );
            assert!(matches!(refused, Err(GraphRefusal::Identity)));
            assert_eq!(handoff.len_for_test(), 1);
            assert!(weak.upgrade().is_some(), "refused exports keep their data");
            drop(weak);
            let outcome = drive_pins_installed_reclaim(
                &mut cursor,
                &canonical,
                &selection,
                &mut handoff,
                &reserve,
            );
            assert!(
                outcome.is_ok(),
                "drain finishes after Weak drops: {outcome:?}"
            );
            assert_eq!(handoff.len_for_test(), 2);
            drop(canonical);
            drop(backing);
            drop(handoff);
        }
    }

    #[test]
    fn scanned_installed_reclaim_releases_session_shared_exports() {
        use crate::semantics_edge::resources::SemanticResourcePool;
        // A Session-held clone of a retired module's exports is released by
        // dropping our share; reclaim completes and the holder keeps its data.
        {
            let (_dir, mut source, modules) = conservative_cursor_fixture();
            let id_r = source
                .by_id
                .iter()
                .find(|(_, entry)| entry.path.contains("provider-2"))
                .map(|(id, _)| *id)
                .unwrap();
            source.by_id.get_mut(&id_r).unwrap().exports = Arc::from(vec![
                ("session-shared-module-first".repeat(8), 11),
                ("session-shared-module-second".repeat(16), 22),
                ("session-shared-module-third".repeat(32), 33),
            ]);
            let mut old_pins = source.clone();
            old_pins.reset_derived_claims();
            let (old_modules, _) = bind_scanned_modules(&modules, &mut old_pins);
            drop(old_pins);
            assert!(old_modules.iter().any(|module| module.object == id_r));
            source.by_id.get_mut(&id_r).unwrap().exports =
                Arc::from(vec![("live-successor-export".into(), 44)]);
            let outside = old_modules
                .iter()
                .find(|module| module.object == id_r)
                .unwrap()
                .exports
                .clone();
            assert_eq!(
                Arc::strong_count(&outside),
                2,
                "old module plus the Session holder"
            );
            let pool = SemanticResourcePool::default();
            let reserve = pool.reserver();
            let selection =
                conservative_selection(&pool, BTreeSet::from([ProcessViewId::for_test(3)]), BTreeSet::new());
            let mut pins = PinnedConservativeCursor::new();
            finish_conservative_copy(&source, &mut pins, &selection, &reserve);
            assert!(!pins.pinned().unwrap().by_id.contains_key(&id_r));
            let rows: Vec<ScannedModule> = modules
                .iter()
                .filter(|module| module.view != ProcessViewId::for_test(3))
                .cloned()
                .collect();
            assert_eq!(rows.len(), 3);
            let (mut input, _) = retained_rebind_inputs(&pool, &rows, false);
            let mut rebind = ScannedRebindCursor::new();
            finish_scanned_rebind(&mut pins, &mut input, &mut rebind, &reserve);
            assert!(input.is_none());
            let count = pins.retired_entry_count();
            assert_eq!(count, Some(1), "one retired claim bounds the handoff");
            let mut handoff = RetiredFileHandoff::reserve(count.unwrap(), &reserve).unwrap();
            let mut canonical = source;
            let mut canonical_modules = old_modules;
            let pins_backing = pins.install_ready(&mut canonical).unwrap();
            let modules_backing = rebind.install_ready(&mut canonical_modules).unwrap();
            let outcome = drive_rebind_installed_reclaim(
                &mut rebind,
                &mut pins,
                &canonical,
                &mut handoff,
                &reserve,
            );
            assert!(
                outcome.is_ok(),
                "shared module exports release: {outcome:?}"
            );
            assert_eq!(
                handoff.len_for_test(),
                0,
                "module exports never enter the file handoff"
            );
            assert_eq!(pins.installed_state_for_test(), (true, true));
            assert_eq!(Arc::strong_count(&outside), 1);
            assert_eq!(outside.len(), 3);
            assert!(outside.iter().all(|(text, _)| !text.is_empty()));
            assert!(outside[0].0.starts_with("session-shared-module-first"));
            let outcome = drive_pins_installed_reclaim(
                &mut pins,
                &canonical,
                &selection,
                &mut handoff,
                &reserve,
            );
            assert!(outcome.is_ok(), "retired file still hands off: {outcome:?}");
            assert_eq!(handoff.len_for_test(), 1);
            drop(canonical);
            drop(canonical_modules);
            drop(pins_backing);
            drop(modules_backing);
            drop(handoff);
        }
        // An unknown Weak still refuses; dropping it lets the exclusive drain
        // finish.
        {
            let (_dir, mut source, modules) = conservative_cursor_fixture();
            let id_r = source
                .by_id
                .iter()
                .find(|(_, entry)| entry.path.contains("provider-2"))
                .map(|(id, _)| *id)
                .unwrap();
            source.by_id.get_mut(&id_r).unwrap().exports = Arc::from(vec![
                ("weak-guarded-module-first".repeat(8), 11),
                ("weak-guarded-module-second".repeat(8), 22),
            ]);
            let mut old_pins = source.clone();
            old_pins.reset_derived_claims();
            let (old_modules, _) = bind_scanned_modules(&modules, &mut old_pins);
            drop(old_pins);
            source.by_id.get_mut(&id_r).unwrap().exports =
                Arc::from(vec![("live-successor-export".into(), 44)]);
            let probe = old_modules
                .iter()
                .find(|module| module.object == id_r)
                .unwrap()
                .exports
                .clone();
            assert_eq!(Arc::strong_count(&probe), 2);
            drop(probe);
            let weak = Arc::downgrade(
                &old_modules
                    .iter()
                    .find(|module| module.object == id_r)
                    .unwrap()
                    .exports,
            );
            let pool = SemanticResourcePool::default();
            let reserve = pool.reserver();
            let selection =
                conservative_selection(&pool, BTreeSet::from([ProcessViewId::for_test(3)]), BTreeSet::new());
            let mut pins = PinnedConservativeCursor::new();
            finish_conservative_copy(&source, &mut pins, &selection, &reserve);
            let rows: Vec<ScannedModule> = modules
                .iter()
                .filter(|module| module.view != ProcessViewId::for_test(3))
                .cloned()
                .collect();
            let (mut input, _) = retained_rebind_inputs(&pool, &rows, false);
            let mut rebind = ScannedRebindCursor::new();
            finish_scanned_rebind(&mut pins, &mut input, &mut rebind, &reserve);
            let count = pins.retired_entry_count().unwrap();
            let mut handoff = RetiredFileHandoff::reserve(count, &reserve).unwrap();
            let mut canonical = source;
            let mut canonical_modules = old_modules;
            let pins_backing = pins.install_ready(&mut canonical).unwrap();
            let modules_backing = rebind.install_ready(&mut canonical_modules).unwrap();
            let refused = drive_rebind_installed_reclaim(
                &mut rebind,
                &mut pins,
                &canonical,
                &mut handoff,
                &reserve,
            );
            assert!(matches!(refused, Err(GraphRefusal::Identity)));
            assert_eq!(handoff.len_for_test(), 0);
            assert!(weak.upgrade().is_some(), "refused exports keep their data");
            drop(weak);
            let outcome = drive_rebind_installed_reclaim(
                &mut rebind,
                &mut pins,
                &canonical,
                &mut handoff,
                &reserve,
            );
            assert!(
                outcome.is_ok(),
                "drain finishes after Weak drops: {outcome:?}"
            );
            assert_eq!(handoff.len_for_test(), 0);
            let outcome = drive_pins_installed_reclaim(
                &mut pins,
                &canonical,
                &selection,
                &mut handoff,
                &reserve,
            );
            assert!(outcome.is_ok(), "retired file still hands off: {outcome:?}");
            assert_eq!(handoff.len_for_test(), 1);
            drop(canonical);
            drop(canonical_modules);
            drop(pins_backing);
            drop(modules_backing);
            drop(handoff);
        }
    }

    #[test]
    fn test_fixture_record_scan_ownership_adds_product_shape_ownership() {
        let shared_file = tempfile::NamedTempFile::new().unwrap();
        std::io::Write::write_all(&mut &shared_file, &[0x7fu8; 4096]).unwrap();
        let shared_path = shared_file.path().to_path_buf();
        let shared_path_text = shared_path.to_str().unwrap().to_string();
        let keys: Vec<ObjectKey> = (0..2u64)
            .map(|index| ObjectKey {
                device: Device {
                    major: 8,
                    minor: index,
                },
                inode: 1000 + index,
            })
            .collect();
        let mut pins = PinnedObjects::empty();
        for (index, key) in keys.iter().enumerate() {
            let absorbed = pins.absorb(test_fixture::real_scan_pin(
                &shared_path,
                Some(*key),
                index as u64,
                "0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef",
            ));
            assert!(absorbed.is_empty(), "distinct keys absorb cleanly");
        }
        assert!(pins.ownership.is_empty(), "absorb bypasses scan ownership");
        assert!(
            pins.raw_ownership.is_empty(),
            "absorb bypasses raw ownership"
        );
        for (index, key) in keys.iter().enumerate() {
            test_fixture::record_scan_ownership(
                &mut pins,
                ProcessViewId::for_test(index as u32),
                *key,
                &shared_path_text,
            );
        }
        assert_eq!(pins.ownership.len(), 2);
        assert_eq!(pins.raw_ownership.len(), 2);
        for (index, key) in keys.iter().enumerate() {
            let view = ProcessViewId::for_test(index as u32);
            let claims = pins.ownership.get(&view).unwrap();
            assert_eq!(claims.pins.len(), 1);
            let raws = pins.raw_ownership.get(&view).unwrap();
            assert_eq!(raws.len(), 1);
            let raw = raws.iter().next().unwrap();
            assert_eq!(raw.key, *key);
            assert_eq!(pins.raw_to_id.get(raw).copied(), Some(claims.pins[0]));
        }
    }

    /// The subset pinning path files manifest-only pins with no scan join
    /// and no refile pass: on a pre-6.8 overlayfs split the probed maps
    /// key must replace the fd raw at pin time, or every later exact join
    /// misses and the refresh universe stays empty (6.6.157 guests bind
    /// nothing). The fd raw is replaced (not kept alongside): the helper
    /// records maps-domain keys, so no downstream join needs the fd key,
    /// and a second manifest raw would break path resolution uniqueness.
    #[test]
    fn manifest_pinning_files_the_probed_maps_alias_on_split() {
        use super::test_fixture::{PATH, SHA, manifest_pin, overlay};
        let fd_key = overlay(41);
        let maps_key = overlay(21);
        let mut pins = manifest_pin(fd_key, SHA, 1);
        let id = pins
            .id_for_manifest(fd_key, PATH)
            .expect("manifest pin files under the fd key");
        assert_eq!(
            pins.id_for_manifest(maps_key, PATH),
            None,
            "no maps alias before the probe files it"
        );
        pins.refile_manifest_raw_onto_maps_key(id, maps_key, PATH);
        assert_eq!(
            pins.id_for_manifest(maps_key, PATH),
            Some(id),
            "the probed maps alias joins"
        );
        assert_eq!(
            pins.id_for_manifest(fd_key, PATH),
            None,
            "the fd raw is replaced, not kept alongside"
        );
        assert!(
            pins.raw_keys_for(id).contains(&maps_key),
            "the maps domain resolves"
        );
        assert_eq!(
            pins.summary(id).map(|pin| pin.key),
            Some(maps_key),
            "the entry re-keys with its raw: retargeting and merges read the entry"
        );
    }

    /// Path resolution stays unique through the split: one path names one
    /// object even when the probe re-keys its raw.
    #[test]
    fn manifest_maps_alias_keeps_path_resolution_unique() {
        use super::test_fixture::{PATH, SHA, manifest_pin, overlay};
        let fd_key = overlay(41);
        let maps_key = overlay(21);
        let mut pins = manifest_pin(fd_key, SHA, 1);
        let id = pins.id_for_manifest(fd_key, PATH).unwrap();
        pins.refile_manifest_raw_onto_maps_key(id, maps_key, PATH);
        assert_eq!(
            pins.id_for_path(PATH),
            Some(id),
            "one path still names one object after the re-key"
        );
    }

    /// A maps key already claimed by another object must not be stolen:
    /// the alias files nothing and the prior resolution stands.
    #[test]
    fn manifest_maps_alias_refuses_a_claimed_key() {
        use super::test_fixture::{PATH, SHA, manifest_pin, overlay};
        let fd_key = overlay(41);
        let maps_key = overlay(21);
        let mut pins = manifest_pin(fd_key, SHA, 1);
        let id = pins.id_for_manifest(fd_key, PATH).unwrap();
        let other = manifest_pin(
            maps_key,
            "claimed0000000000000000000000000000000000000000000000000000000000",
            2,
        );
        assert!(pins.absorb(other).is_empty());
        let other_id = pins.id_for_manifest(maps_key, PATH).unwrap();
        assert_ne!(id, other_id);
        pins.refile_manifest_raw_onto_maps_key(id, maps_key, PATH);
        assert_eq!(
            pins.id_for_manifest(maps_key, PATH),
            Some(other_id),
            "the claimed key keeps its owner"
        );
        assert_eq!(
            pins.raw_keys_for(id),
            vec![fd_key],
            "no alias filed on conflict"
        );
    }

    /// Equal keys file nothing: the fd alias already resolves.
    #[test]
    fn manifest_maps_alias_ignores_equal_keys() {
        use super::test_fixture::{PATH, SHA, manifest_pin, overlay};
        let fd_key = overlay(41);
        let mut pins = manifest_pin(fd_key, SHA, 1);
        let id = pins.id_for_manifest(fd_key, PATH).unwrap();
        pins.refile_manifest_raw_onto_maps_key(id, fd_key, PATH);
        assert_eq!(pins.raw_keys_for(id), vec![fd_key]);
    }

    /// A re-key for a path the id never filed mints nothing: the probe
    /// must not fabricate a path association.
    #[test]
    fn manifest_maps_alias_refuses_an_unowned_path() {
        use super::test_fixture::{PATH, SHA, manifest_pin, overlay};
        let fd_key = overlay(41);
        let maps_key = overlay(21);
        let mut pins = manifest_pin(fd_key, SHA, 1);
        let id = pins.id_for_manifest(fd_key, PATH).unwrap();
        pins.refile_manifest_raw_onto_maps_key(id, maps_key, "/other/path.so");
        assert_eq!(
            pins.id_for_manifest(fd_key, PATH),
            Some(id),
            "the owned raw is untouched"
        );
        assert_eq!(
            pins.id_for_manifest(maps_key, "/other/path.so"),
            None,
            "no path association is minted"
        );
    }

    #[test]
    fn one_bad_manifest_object_keeps_the_good_pin() {
        // Never-stop: one bad object must not abort the whole capture.
        // RED: currently Err(Fatal), dropping the good pin.
        let dir = tempfile::tempdir().unwrap();
        let good = dir.path().join("good.so");
        std::fs::copy("/bin/sh", &good).unwrap();
        let bad_dir = dir.path().join("bad-dir");
        std::fs::create_dir(&bad_dir).unwrap();
        let file = std::fs::File::open(&good).unwrap();
        let inspected = inspect_file_with_reader_exporting(
            &file,
            |file, bytes, offset| file.read_at(bytes, offset),
            &standard_function_names(),
        )
        .unwrap();
        let key = object_key(mapping_file_key(&file).unwrap());
        let mut manifest = manifest_for(key);
        manifest.schema = p11scope_manifest::manifest::SCHEMA.into();
        manifest.module_path = good.to_str().unwrap().into();
        manifest.objects[0].path = manifest.module_path.clone();
        manifest.objects[0].identity = inspected.identity.clone();
        manifest.provenance_objects[0].path = manifest.module_path.clone();
        manifest.provenance_objects[0].device_major = key.device.major;
        manifest.provenance_objects[0].device_minor = key.device.minor;
        manifest.provenance_objects[0].inode = key.inode;
        manifest.provenance_objects[0].identity = inspected.identity.clone();
        let bad_ino = std::fs::metadata(&bad_dir).unwrap().ino();
        manifest.objects.push(ObjectRecord {
            id: 1,
            path: bad_dir.to_str().unwrap().into(),
            identity: inspected.identity.clone(),
        });
        manifest.provenance_objects.push(ProvenanceObject {
            path: bad_dir.to_str().unwrap().into(),
            device_major: 0,
            device_minor: 0,
            inode: bad_ino,
            identity: inspected.identity.clone(),
        });
        manifest.surfaces[0].functions[0].resolution = Resolution::NullPointer;
        assert!(validate_structure(&manifest).is_empty());
        let pinning = pin_manifest_objects_deferred(&manifest)
            .expect("one bad object must not abort good pins");
        assert_eq!(pinning.pins.pinned().count(), 1);
        assert!(pinning.stale.is_empty());
        assert_eq!(pinning.skipped.len(), 1);
        assert_eq!(pinning.skipped[0].subject, bad_dir.to_str().unwrap());
        assert!(
            pinning.skipped[0]
                .reason
                .starts_with("manifest object unavailable"),
            "{}",
            pinning.skipped[0].reason
        );
    }

    #[test]
    fn two_good_manifest_objects_pin_together() {
        // Healthy twin: full coverage unchanged when every object pins.
        let dir = tempfile::tempdir().unwrap();
        let first = dir.path().join("first.so");
        let second = dir.path().join("second.so");
        std::fs::copy("/bin/sh", &first).unwrap();
        std::fs::copy("/bin/sh", &second).unwrap();
        let file = std::fs::File::open(&first).unwrap();
        let inspected = inspect_file_with_reader_exporting(
            &file,
            |file, bytes, offset| file.read_at(bytes, offset),
            &standard_function_names(),
        )
        .unwrap();
        let key = object_key(mapping_file_key(&file).unwrap());
        let second_file = std::fs::File::open(&second).unwrap();
        let second_inspected = inspect_file_with_reader_exporting(
            &second_file,
            |file, bytes, offset| file.read_at(bytes, offset),
            &standard_function_names(),
        )
        .unwrap();
        let second_key = object_key(mapping_file_key(&second_file).unwrap());
        let mut manifest = manifest_for(key);
        manifest.schema = p11scope_manifest::manifest::SCHEMA.into();
        manifest.module_path = first.to_str().unwrap().into();
        manifest.objects[0].path = manifest.module_path.clone();
        manifest.objects[0].identity = inspected.identity.clone();
        manifest.provenance_objects[0].path = manifest.module_path.clone();
        manifest.provenance_objects[0].device_major = key.device.major;
        manifest.provenance_objects[0].device_minor = key.device.minor;
        manifest.provenance_objects[0].inode = key.inode;
        manifest.provenance_objects[0].identity = inspected.identity.clone();
        manifest.objects.push(ObjectRecord {
            id: 1,
            path: second.to_str().unwrap().into(),
            identity: second_inspected.identity.clone(),
        });
        manifest.provenance_objects.push(ProvenanceObject {
            path: second.to_str().unwrap().into(),
            device_major: second_key.device.major,
            device_minor: second_key.device.minor,
            inode: second_key.inode,
            identity: second_inspected.identity.clone(),
        });
        manifest.surfaces[0].functions[0].resolution = Resolution::NullPointer;
        assert!(validate_structure(&manifest).is_empty());
        let pinning = pin_manifest_objects_deferred(&manifest).expect("two good objects pin");
        assert!(pinning.stale.is_empty());
        assert!(pinning.skipped.is_empty());
        assert_eq!(pinning.pins.pinned().count(), 2);
    }

    #[test]
    fn one_bad_prearm_path_keeps_the_good_pins() {
        // Never-stop: one bad --prearm-module path must not abort the rest.
        // RED: currently Err(Fatal), dropping the good pins.
        let dir = tempfile::tempdir().unwrap();
        let good = dir.path().join("good.so");
        std::fs::copy("/bin/sh", &good).unwrap();
        let bad_dir = dir.path().join("bad-dir");
        std::fs::create_dir(&bad_dir).unwrap();
        let mut budget = crate::discovery::scan::CaptureWorkBudget::default();
        let bad_path = bad_dir.clone();
        let pinning = pin_prearm_objects_in_views_with_budget(
            &[good.clone(), bad_dir],
            &[],
            None,
            0,
            0,
            &mut budget,
        )
        .expect("one bad prearm path must not abort good pins");
        assert_eq!(pinning.pins.pinned().count(), 1);
        assert_eq!(pinning.inputs.len(), 1);
        assert_eq!(pinning.skipped.len(), 1);
        assert_eq!(pinning.skipped[0].subject, bad_path.to_string_lossy());
        assert!(
            pinning.skipped[0]
                .reason
                .starts_with("prearm object unavailable"),
            "{}",
            pinning.skipped[0].reason
        );
    }

    #[test]
    fn two_good_prearm_paths_pin_together() {
        // Healthy twin: full coverage unchanged when every path pins.
        let dir = tempfile::tempdir().unwrap();
        let first = dir.path().join("first.so");
        let second = dir.path().join("second.so");
        std::fs::copy("/bin/sh", &first).unwrap();
        std::fs::copy("/bin/sh", &second).unwrap();
        let mut budget = crate::discovery::scan::CaptureWorkBudget::default();
        let pinning =
            pin_prearm_objects_in_views_with_budget(&[first, second], &[], None, 0, 0, &mut budget)
                .expect("two good prearm paths pin");
        assert_eq!(pinning.pins.pinned().count(), 2);
        assert_eq!(pinning.inputs.len(), 2);
        assert!(pinning.skipped.is_empty());
    }

    /// A learned file pins through its held fd (`/proc/self/fd/N`) while
    /// the record carries the readlink display path: the open never
    /// re-resolves a pathname, and identity still resolves under the
    /// display spelling.
    #[test]
    fn prearm_pin_request_opens_fd_path_but_records_display() {
        use std::os::unix::fs::MetadataExt;
        use std::os::unix::io::AsRawFd;
        let dir = tempfile::tempdir().unwrap();
        let library = dir.path().join("learned.so");
        std::fs::copy("/bin/sh", &library).unwrap();
        let held = std::fs::File::open(&library).unwrap();
        let open = std::path::PathBuf::from(format!("/proc/self/fd/{}", held.as_raw_fd()));
        let display = library.to_string_lossy().into_owned();
        let mut budget = crate::discovery::scan::CaptureWorkBudget::default();
        let pinning = pin_prearm_requests_in_views_with_budget(
            &[PrearmPinRequest::open_with_display(
                open,
                display.clone(),
                None,
            )],
            &[],
            None,
            0,
            0,
            &mut budget,
            Filing::Untracked,
        )
        .expect("the held fd pins");
        assert!(pinning.skipped.is_empty(), "{:?}", pinning.skipped);
        assert_eq!(pinning.inputs.len(), 1);
        assert_eq!(pinning.inputs[0].path, display);
        assert_eq!(pinning.inputs[0].opened_at, None, "the operator did not name it");
        let object = pinning
            .pins
            .id_for_prearm(pinning.inputs[0].key, &pinning.inputs[0].path)
            .expect("identity resolves under the display spelling");
        let pin = pinning.pins.summary(object).expect("pinned");
        let held_meta = held.metadata().unwrap();
        assert_eq!(pin.key.inode, held_meta.ino());
    }

    /// A retained pin over one file plus a second view's pin over the same
    /// file, with the retained proof's filesystem magic injected. The
    /// scripted `mapped` proof keeps the share twins filesystem-independent:
    /// reading it live would pin TMPDIR's filesystem instead of the
    /// allowlist boundary. `None` leaves the retained pin unproven.
    fn share_pair_for(
        path: &Path,
        magic: Option<u64>,
    ) -> (PinnedObjects, PinnedObjectId, PinnedObjects, PinnedObjectId) {
        let sha = "0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef";
        let mut retained = test_fixture::real_scan_pin(path, None, 0, sha);
        if let Some(entry) = retained.by_id.values_mut().next() {
            let metadata = entry.file.metadata().unwrap();
            entry.mapped = magic.map(|fs_magic| MappedFile {
                identity: StatFileId::from_word(metadata.dev(), metadata.ino()),
                fs_magic: Some(fs_magic),
            });
        }
        let incoming = test_fixture::real_scan_pin(path, None, 1, sha);
        let retained_id = *retained.by_id.keys().next().unwrap();
        let incoming_id = *incoming.by_id.keys().next().unwrap();
        (retained, retained_id, incoming, incoming_id)
    }

    /// Re-prove a fixture entry as a second view's pin: a fresh open of
    /// the same file (what another view's pin worker would hold) with
    /// scripted unique inodes — the filesystem seam, like
    /// `share_pair_for`'s scripted mapped magic. Every other proof bit
    /// comes straight from the fixture entry.
    fn reprove_for_test(entry: &Entry) -> ProvedEntry {
        ProvedEntry {
            file: entry.file.try_clone().expect("fixture fd dups"),
            meta: EntryMeta::from_entry(entry, true),
        }
    }
