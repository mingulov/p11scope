
    #[test]
    fn extract_proof_pins_carries_own_and_entry_pins_without_verdicts() {
        // Proof-scoped extraction: the own file entry (by object id)
        // plus the table-entry dependency entries (by content),
        // with their raw mappings — and nothing else (no foreign
        // entries, no rejections, no claims). An unknown object
        // extracts to nothing; a missing entry dependency merely
        // skips.
        use std::collections::BTreeSet;
        let key = overlay(880);
        let dep = overlay(881);
        let mut main = module(key);
        main.tables[0].entries.push(ScannedEntry {
            name: "C_Dependency",
            object: dep,
            object_path: PATH.into(),
            file_offset: 0x2200,
        });
        let mut store = PinnedObjects::empty();
        assert!(
            store
                .absorb(view_pin(&main, 8800, SHA, 1, false))
                .is_empty()
        );
        // One scan, one mount namespace: the dependency pin files
        // under the proving main's namespace, as production scans
        // do, so the entry raw resolves to it.
        let mut dep_module = module(dep);
        dep_module.mount_namespace = main.mount_namespace;
        assert!(
            store
                .absorb(view_pin(&dep_module, 8801, SHA, 1, false))
                .is_empty()
        );
        let foreign = overlay(882);
        assert!(
            store
                .absorb(view_pin(&module(foreign), 8802, SHA, 1, false))
                .is_empty()
        );
        store.reapply_rejected_keys(&BTreeSet::from([overlay(883)]));
        let own_id = store
            .id_for_scanned(&main, main.key, &main.path)
            .expect("the own file resolves");
        let dep_id = store
            .id_for_scanned(&main, dep, PATH)
            .expect("the entry dependency resolves");
        let foreign_id = store
            .id_for_scanned(&module(foreign), foreign, PATH)
            .expect("the foreign file resolves in the source");
        let extracted = store
            .extract_proof_pins(own_id, &main)
            .expect("the own file extracts");
        assert!(
            extracted.summary(own_id).is_some(),
            "the extraction carries the own file"
        );
        assert!(
            extracted.summary(dep_id).is_some(),
            "the extraction carries the entry dependency"
        );
        assert!(
            extracted.summary(foreign_id).is_none(),
            "the extraction carries no foreign entry"
        );
        assert_eq!(
            extracted.id_for_scanned(&main, main.key, &main.path),
            Some(own_id),
            "the own raw resolves in the extraction"
        );
        assert!(
            extracted.rejected_keys.is_empty(),
            "the extraction carries no verdicts"
        );
        assert!(
            extracted.ownership.is_empty(),
            "the extraction carries no claims"
        );
        assert_eq!(
            extracted.next_id, store.next_id,
            "the extraction preserves the id upper bound"
        );
        // An unknown object extracts to nothing, and a missing
        // dependency merely skips.
        assert!(
            PinnedObjects::empty()
                .extract_proof_pins(own_id, &main)
                .is_none(),
            "an unresolvable own file extracts to nothing"
        );
        assert!(
            store
                .extract_proof_pins(PinnedObjectId(4242), &main)
                .is_none(),
            "an unknown object extracts to nothing"
        );
        let mut store = PinnedObjects::empty();
        assert!(
            store
                .absorb(view_pin(&main, 8803, SHA, 1, false))
                .is_empty()
        );
        let solo_id = store
            .id_for_scanned(&main, main.key, &main.path)
            .expect("the solo file resolves");
        let partial = store
            .extract_proof_pins(solo_id, &main)
            .expect("the own file still extracts");
        let partial_own = partial
            .id_for_scanned(&main, main.key, &main.path)
            .expect("the own raw resolves in the partial extraction");
        assert!(
            partial.summary(partial_own).is_some(),
            "the partial extraction carries the own file"
        );
        assert!(
            partial.id_for_scanned(&main, dep, PATH).is_none(),
            "the missing dependency merely skips"
        );
    }

    #[test]
    fn extract_proof_pins_collects_every_wanted_id() {
        // Several wanted ids (the own file plus two table-entry
        // dependencies) extract together: every wanted entry and raw
        // mapping lands, foreign entries stay behind. Guards the
        // one-pass rewrite: a dropped wanted id loses an entry here.
        use std::collections::BTreeSet;
        let key = overlay(890);
        let dep_a = overlay(891);
        let dep_b = overlay(892);
        let mut main = module(key);
        main.tables[0].entries.push(ScannedEntry {
            name: "C_Dependency_A",
            object: dep_a,
            object_path: PATH.into(),
            file_offset: 0x2200,
        });
        main.tables[0].entries.push(ScannedEntry {
            name: "C_Dependency_B",
            object: dep_b,
            object_path: PATH.into(),
            file_offset: 0x2300,
        });
        let mut store = PinnedObjects::empty();
        assert!(
            store
                .absorb(view_pin(&main, 8900, SHA, 1, false))
                .is_empty()
        );
        // One scan, one mount namespace: each dependency pin files
        // under the proving main's namespace, as production scans
        // do, so the entry raws resolve to them.
        let mut dep_module_a = module(dep_a);
        dep_module_a.mount_namespace = main.mount_namespace;
        assert!(
            store
                .absorb(view_pin(&dep_module_a, 8901, SHA, 1, false))
                .is_empty()
        );
        let mut dep_module_b = module(dep_b);
        dep_module_b.mount_namespace = main.mount_namespace;
        assert!(
            store
                .absorb(view_pin(&dep_module_b, 8902, SHA, 1, false))
                .is_empty()
        );
        let foreign = overlay(893);
        assert!(
            store
                .absorb(view_pin(&module(foreign), 8903, SHA, 1, false))
                .is_empty()
        );
        let own_id = store
            .id_for_scanned(&main, main.key, &main.path)
            .expect("the own file resolves");
        let dep_a_id = store
            .id_for_scanned(&main, dep_a, PATH)
            .expect("dependency A resolves");
        let dep_b_id = store
            .id_for_scanned(&main, dep_b, PATH)
            .expect("dependency B resolves");
        let foreign_id = store
            .id_for_scanned(&module(foreign), foreign, PATH)
            .expect("the foreign file resolves in the source");
        let extracted = store
            .extract_proof_pins(own_id, &main)
            .expect("the own file extracts");
        let wanted = BTreeSet::from([own_id, dep_a_id, dep_b_id]);
        let extracted_ids: BTreeSet<PinnedObjectId> = extracted.by_id.keys().copied().collect();
        assert_eq!(
            extracted_ids, wanted,
            "the extraction carries exactly the wanted entries"
        );
        let mapped_ids: BTreeSet<PinnedObjectId> = extracted.raw_to_id.values().copied().collect();
        assert_eq!(
            mapped_ids, wanted,
            "the extraction maps exactly the wanted raws"
        );
        assert!(
            extracted.summary(foreign_id).is_none(),
            "the extraction carries no foreign entry"
        );
        assert!(
            extracted
                .id_for_scanned(&module(foreign), foreign, PATH)
                .is_none(),
            "the foreign raw resolves nowhere in the extraction"
        );
    }

    #[test]
    fn raw_aliased_ids_covers_owned_and_global_aliases_only() {
        // The prebuilt reclaim set: view-owned raws and global
        // (mount-namespace-less) raws name their objects; a raw
        // neither owned nor global names nothing.
        use std::collections::BTreeSet;
        let key = overlay(890);
        let main = module(key);
        let mut store = PinnedObjects::empty();
        assert!(
            store
                .absorb(view_pin(&main, 8900, SHA, 1, false))
                .is_empty()
        );
        let owned_id = store
            .id_for_scanned(&main, main.key, &main.path)
            .expect("the own file resolves");
        let view = crate::process::ProcessViewId::for_test(90);
        store
            .raw_ownership
            .entry(view)
            .or_default()
            .file_fresh(RawObjectInstance::scanned(&main, main.key, &main.path).unwrap());
        let global_key = overlay(891);
        let global_module = module(global_key);
        assert!(
            store
                .absorb(view_pin(&global_module, 8901, SHA, 1, false))
                .is_empty()
        );
        let global_id = store
            .id_for_scanned(&global_module, global_module.key, &global_module.path)
            .expect("the global file resolves");
        // Globalize its raw in place (production global raws come
        // from manifest/prearm pins; the shape is what matters).
        let global_raw =
            RawObjectInstance::scanned(&global_module, global_module.key, &global_module.path)
                .unwrap();
        let mut globalized = global_raw.clone();
        globalized.mount_namespace = None;
        store.raw_to_id.remove(&global_raw);
        store.raw_to_id.insert(globalized, global_id);
        let lone_key = overlay(892);
        let lone_module = module(lone_key);
        assert!(
            store
                .absorb(view_pin(&lone_module, 8902, SHA, 1, false))
                .is_empty()
        );
        let lone_id = store
            .id_for_scanned(&lone_module, lone_module.key, &lone_module.path)
            .expect("the lone file resolves");
        let aliased = store.raw_aliased_ids();
        assert_eq!(
            aliased,
            BTreeSet::from([owned_id, global_id]),
            "owned and global raws alias; the lone raw aliases nothing"
        );
        assert!(!aliased.contains(&lone_id), "the lone id stays reclaimable");
    }

    #[test]
    fn a_question_about_some_views_equals_removing_the_others_one_by_one() {
        // One changed file, claimed by every choice of four owners, once
        // with a global raw: the answer is "unchanged" exactly when the
        // file leaves with the views that are not asked about.
        let owners = [1, 2, 3, 4].map(crate::process::ProcessViewId::for_test);
        let without = BTreeSet::from([owners[0], owners[1]]);
        let main = module(overlay(895));
        let raw = RawObjectInstance::scanned(&main, main.key, &main.path).unwrap();
        let mut unchanged = 0;
        for case in 0..16 * 3 * 2 {
            let (claimed, kind, global) = (case % 16, case / 16 % 3, case / 48 == 1);
            let mut store = view_pin(&main, 8903, SHA, 1, false);
            let id = store.raw_to_id[&raw];
            for (bit, owner) in owners.into_iter().enumerate() {
                if claimed & (1 << bit) == 0 {
                    continue;
                }
                let claims = store.ownership.entry(owner).or_default();
                match kind {
                    0 => claims.tables.push(id),
                    1 => claims.targets.extend([(id, 1), (id, 2)]),
                    _ => claims.pins.push(id),
                }
                store
                    .raw_ownership
                    .entry(owner)
                    .or_default()
                    .file_fresh(raw.clone());
            }
            if global {
                let mut globalized = raw.clone();
                globalized.mount_namespace = None;
                store.raw_to_id.insert(globalized, id);
            }
            let removed = without
                .iter()
                .fold(store.clone(), |rest, view| rest.without_view(*view));
            let answer = store.unchanged_without(&without);
            assert_eq!(answer, removed.check_unchanged().unwrap(), "case {case}");
            assert!(!store.provider_changed(), "asking records nothing");
            unchanged += usize::from(answer);
        }
        assert_eq!(unchanged, 9, "claimed by one or both others, not global");
    }

    #[test]
    fn proving_pins_conflict_checks_own_and_entry_digests() {
        // Target-identity check: any shared raw observation (the
        // module's own file or a table-entry dependency) with both
        // digests present and unequal conflicts, so the harvest
        // refuses instead of aliasing against a different file.
        // Identical digests, missing entries and missing digests
        // never conflict (a missing digest proves no change).
        let key = overlay(893);
        let dep = overlay(894);
        let mut main = module(key);
        // Only the pushed dependency names a table entry: the
        // fixture's own-keyed entry would re-cover the own raw
        // through the entry loop and mask the own-leg mutant.
        main.tables[0].entries.clear();
        main.tables[0].entries.push(ScannedEntry {
            name: "C_Dependency",
            object: dep,
            object_path: PATH.into(),
            file_offset: 0x2200,
        });
        let mut dep_module = module(dep);
        dep_module.mount_namespace = main.mount_namespace;
        let store_for = |own_sha: &str, dep_sha: &str| {
            let mut store = PinnedObjects::empty();
            assert!(
                store
                    .absorb(view_pin(&main, 8930, own_sha, 1, false))
                    .is_empty()
            );
            assert!(
                store
                    .absorb(view_pin(&dep_module, 8931, dep_sha, 1, false))
                    .is_empty()
            );
            store
        };
        let own_a = "a1".repeat(32);
        let own_b = "b2".repeat(32);
        let dep_a = "c3".repeat(32);
        let dep_b = "d4".repeat(32);
        let source = store_for(&own_a, &dep_a);
        assert!(
            store_for(&own_b, &dep_a).proving_pins_conflict(&source, &main),
            "a different own-file digest conflicts"
        );
        assert!(
            store_for(&own_a, &dep_b).proving_pins_conflict(&source, &main),
            "a different entry-dep digest conflicts"
        );
        assert!(
            !store_for(&own_a, &dep_a).proving_pins_conflict(&source, &main),
            "identical digests never conflict"
        );
        assert!(
            !PinnedObjects::empty().proving_pins_conflict(&source, &main),
            "missing target entries never conflict"
        );
        assert!(
            !store_for("", "").proving_pins_conflict(&source, &main),
            "missing digests never conflict"
        );
    }

    fn refused_by_fallback() -> Result<Entry, PinOutcome> {
        Err(PinOutcome::Unproven {
            cause: UnprovenCause::FallbackRefused,
            reason: "map_files range refused".to_string(),
        })
    }
