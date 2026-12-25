
#[test]
fn a_module_past_512_endpoints_is_admitted_under_inventory_but_not_detailed() {
    let dir = tempfile::tempdir().unwrap();
    let big = provider(&dir, "big.so", "provider-big");
    let pins = pass_pins(&[(&big, "sha-big")]);
    // Past Detailed capacity in both profiles: 600 clears the
    // default 512 slots, while the wide profile's 2,112 slots need
    // a bigger module. Both stay under the 4,096-endpoint inventory
    // budget below.
    let endpoints = if cfg!(feature = "wide-detailed-2112") {
        2200u64
    } else {
        600u64
    };
    let modules = [module(&pins, &big, &offsets(endpoints))];

    let detailed = lower(&modules, &pins, AdmissionPolicy::detailed());
    assert_eq!(detailed.refused_modules().count(), 1);
    assert!(detailed.slots.is_empty());

    let mut set = InventoryAttachSet::new(budget(4096));
    let policy = AdmissionPolicy::Inventory(set.budget());
    let outcome = set.absorb(&lower(&modules, &pins, policy), &pins);
    assert_eq!(outcome.delta.endpoints.len(), endpoints as usize);
    assert_eq!(
        outcome.delta.endpoints.last().map(|endpoint| endpoint.id.0),
        Some((endpoints - 1) as u32)
    );
    assert_eq!(
        outcome.verdicts.get(&module_key(&big, "sha-big")),
        Some(&AttachVerdict::Admitted {
            endpoints: endpoints as usize,
            reasons: vec![]
        })
    );
    // A Detailed lowering is not this set's input: every module is
    // refused by name and nothing is added.
    let mut other = InventoryAttachSet::new(budget(4096));
    let outcome = other.absorb(&detailed, &pins);
    assert_eq!(other.len(), 0);
    assert!(matches!(
        outcome.verdicts.get(&module_key(&big, "sha-big")),
        Some(AttachVerdict::Refused { reason }) if reason.contains("Inventory policy")
    ));
}

#[test]
fn a_relowered_plan_with_reordered_slots_does_not_renumber() {
    let dir = tempfile::tempdir().unwrap();
    let a = provider(&dir, "a.so", "provider-a");
    let b = provider(&dir, "b.so", "provider-b");
    let mut set = InventoryAttachSet::new(budget(4096));
    let policy = AdmissionPolicy::Inventory(set.budget());

    let pins = pass_pins(&[(&a, "sha-a"), (&b, "sha-b")]);
    let modules = [
        module(&pins, &a, &offsets(4)),
        module(&pins, &b, &offsets(3)),
    ];
    let first_plan = lower_named(&modules, &pins, policy);
    set.absorb(&first_plan, &pins);
    let before = ids_by_target(&set);
    assert_eq!(before.len(), 7);

    let mut reversed_a = offsets(4);
    reversed_a.reverse();
    let mut reversed_b = offsets(3);
    reversed_b.reverse();
    let pins = pass_pins(&[(&b, "sha-b"), (&a, "sha-a")]);
    let modules = [
        module(&pins, &b, &reversed_b),
        module(&pins, &a, &reversed_a),
    ];
    let second_plan = lower_named(&modules, &pins, policy);
    let order = |plan: &AttachPlan| -> Vec<(String, u64)> {
        plan.slots
            .iter()
            .map(|slot| (slot.object_path.clone(), slot.file_offset))
            .collect()
    };
    assert_ne!(
        order(&first_plan),
        order(&second_plan),
        "precondition: the relowered plan orders its slots differently"
    );
    let outcome = set.absorb(&second_plan, &pins);
    assert!(outcome.delta.is_empty(), "{:?}", outcome.delta);
    assert_eq!(ids_by_target(&set), before);
}

#[test]
fn a_rewritten_file_is_hooked_as_a_new_one_and_the_old_one_is_not_extended() {
    let dir = tempfile::tempdir().unwrap();
    let a = provider(&dir, "a.so", "provider-a-v1");
    let mut set = InventoryAttachSet::new(budget(4096));
    let policy = AdmissionPolicy::Inventory(set.budget());

    let pins = pass_pins(&[(&a, "sha-v1")]);
    let modules = [module(&pins, &a, &offsets(3))];
    set.absorb(&lower(&modules, &pins, policy), &pins);
    assert_eq!(set.len(), 3);

    // Rewritten in place: same inode and raw key, new size, ctime and
    // digest, and one more endpoint.
    let inode = module_key(&a, "sha-v1").object.inode;
    std::fs::write(&a, "provider-a-v2-longer").unwrap();
    assert_eq!(module_key(&a, "sha-v2").object.inode, inode);
    for pass in 0..2 {
        let pins = pass_pins(&[(&a, "sha-v2")]);
        let modules = [module(&pins, &a, &offsets(4))];
        let outcome = set.absorb(&lower(&modules, &pins, policy), &pins);
        let new = outcome.delta.endpoints.iter();
        assert!(new.clone().all(|endpoint| endpoint.object.index() == 1));
        assert_eq!(new.count(), if pass == 0 { 4 } else { 0 });
        assert_eq!(set.len(), 3 + 4);
        assert!(matches!(
            outcome.verdicts.get(&module_key(&a, "sha-v2")),
            Some(AttachVerdict::Admitted { endpoints: 4, .. })
        ));
        let changed: Vec<&AttachGap> = outcome
            .gaps
            .iter()
            .filter(|gap| gap.subject == CHANGED_SUBJECT)
            .collect();
        assert_eq!(changed.len(), usize::from(pass == 0), "{:?}", outcome.gaps);
        assert!(changed.iter().all(|gap| !gap.reason.contains("a.so")));
    }
}

/// One pass's pin store holding a witness-proven copy-up pair:
/// the upper file under its own key plus the lower file forged
/// under the same key and marked proven, both filed under the
/// merge path like production. The pins absorb silently (the pair
/// rule), so the caller gets the aggregate.
fn copyup_pair_pins(upper: &Path, lower: &Path) -> (PinnedObjects, ObjectKey) {
    use crate::discovery::identity::test_fixture::{
        mark_pre_copy_up, real_scan_pin, repath_single_pin,
    };
    let mut pins = PinnedObjects::empty();
    assert!(
        pins.absorb(real_scan_pin(upper, None, 1, "sha-u"))
            .is_empty()
    );
    let key = pins.pinned().next().unwrap().key;
    let mut lower_pins = real_scan_pin(lower, Some(key), 1, "sha-l");
    mark_pre_copy_up(&mut lower_pins);
    repath_single_pin(&mut lower_pins, upper.to_str().unwrap());
    assert!(pins.absorb(lower_pins).is_empty());
    assert_eq!(pins.pinned().count(), 2);
    (pins, key)
}

fn id_of_sha(pins: &PinnedObjects, sha256: &str) -> PinnedObjectId {
    pins.pinned()
        .find(|summary| summary.sha256 == sha256)
        .unwrap()
        .id
}

/// A scanned module for one side of a copy-up pair, looked up by
/// digest (both sides share the merge path, so path lookup cannot
/// tell them apart). `pre` marks the module the way the scan that
/// proved it would.
fn copyup_module(
    pins: &PinnedObjects,
    merge: &Path,
    sha256: &str,
    offsets: &[u64],
    pre: Option<u32>,
) -> ReconciledModule {
    copyup_module_for(pins, merge, id_of_sha(pins, sha256), offsets, pre)
}

/// A pair module for an explicitly addressed plan object: same-digest
/// joint pairs hold two summaries under one digest, which
/// [`id_of_sha`] cannot tell apart.
fn copyup_module_for(
    pins: &PinnedObjects,
    merge: &Path,
    object: PinnedObjectId,
    offsets: &[u64],
    pre: Option<u32>,
) -> ReconciledModule {
    let key = pins.summary(object).unwrap().key;
    let merge = merge.to_str().unwrap().to_string();
    let entries: Vec<ScannedEntry> = offsets
        .iter()
        .map(|file_offset| ScannedEntry {
            name: "C_Sign",
            object: key,
            object_path: merge.clone(),
            file_offset: *file_offset,
        })
        .collect();
    let entry_objects = offsets.iter().map(|_| object).collect();
    ReconciledModule {
        exports: Default::default(),
        getter_present: false,
        witness_fault: false,
        object,
        entry_objects: vec![entry_objects],
        forward_verified: vec![vec![false; offsets.len()]],
        scanned: ScannedModule {
            table_decode_attempted: false,
            key_is_identity: false,
            module_hint: None,
            mapped_identity: None,
            double_loaded: false,
            same_file_loads: 1,
            pre_copy_up: pre,
            view: ProcessViewId::for_test(0),
            mount_namespace: MountNamespaceId {
                device: 1,
                inode: 1,
            },
            key,
            path: merge,
            tables_scan_finished: false,
            tables_decode_stopped: false,
            decoder_abi: Some(ElfAbi::Lp64),
            exports: vec!["C_GetFunctionList".into()],
            tables: vec![ScannedTable {
                version: (2, 40),
                walk: "full",
                entries,
                null_entries: vec![],
                unpinned: vec![],
                address: 0x7000,
                file_offset: Some(0),
                live_return: false,
                manifest_supported: false,
                extension_impossible: false,
            }],
            interfaces: vec![],
        },
    }
}

#[test]
fn copyup_pair_admits_both_sides_under_one_key() {
    // One maps key names two kernel files — the plain upper
    // observation and the witness-proven pre-copy-up lower
    // observation. The set admits both (routed by digest through
    // the pass's proven pair), in either plan order, instead of
    // blocking the second as a changed identity.
    let dir = tempfile::tempdir().unwrap();
    let upper_path = provider(&dir, "upper.so", "provider-upper");
    let lower_path = provider(&dir, "lower.so", "provider-lower");
    for lower_first in [false, true] {
        let mut set = InventoryAttachSet::new(budget(4096));
        let policy = AdmissionPolicy::Inventory(set.budget());
        let (pins, key) = copyup_pair_pins(&upper_path, &lower_path);
        let upper_module = copyup_module(&pins, &upper_path, "sha-u", &offsets(3), None);
        let lower_module = copyup_module(&pins, &upper_path, "sha-l", &offsets(3), Some(0));
        let modules = if lower_first {
            vec![lower_module, upper_module]
        } else {
            vec![upper_module, lower_module]
        };
        let outcome = set.absorb(&lower(&modules, &pins, policy), &pins);
        assert_eq!(set.len(), 6, "lower_first={lower_first}");
        for sha in ["sha-u", "sha-l"] {
            let module_key = AttachModuleKey {
                object: key,
                sha256: sha.to_string(),
            };
            match outcome.verdicts.get(&module_key) {
                Some(AttachVerdict::Admitted { endpoints, .. }) => {
                    assert_eq!(*endpoints, 3, "lower_first={lower_first}");
                }
                other => panic!("lower_first={lower_first}: {sha} must be admitted: {other:?}"),
            }
        }
        assert!(
            outcome.gaps.is_empty(),
            "lower_first={lower_first}: no gaps: {:?}",
            outcome.gaps
        );
    }
}

#[test]
fn copyup_spanning_pass_admits_upper_via_aggregate_link() {
    // A capture spanning the copy-up: pass 1 pins the lower file
    // plain (pre-copy-up state) and retains it; pass 2 re-pins the
    // lower (now witness-proven pre) and the upper under the same
    // key. The pass aggregate pairs them, so the set admits the
    // upper as a companion instead of blocking it as a changed
    // identity — and records no changed gap.
    use crate::discovery::identity::test_fixture::real_scan_pin;
    let dir = tempfile::tempdir().unwrap();
    let upper_path = provider(&dir, "upper.so", "provider-upper");
    let lower_path = provider(&dir, "lower.so", "provider-lower");
    let mut set = InventoryAttachSet::new(budget(4096));
    let policy = AdmissionPolicy::Inventory(set.budget());
    let merge = upper_path.to_str().unwrap();
    // Pass 1: the lower file, plain, under the key the merged path
    // renders (forged onto the upper's key).
    let key = pass_pins(&[(&upper_path, "sha-u")])
        .pinned()
        .next()
        .unwrap()
        .key;
    let mut pins1 = PinnedObjects::empty();
    assert!(
        pins1
            .absorb(real_scan_pin(&lower_path, Some(key), 1, "sha-l"))
            .is_empty()
    );
    // Re-path under the merge path like production (both passes
    // observe the same merged path).
    crate::discovery::identity::test_fixture::repath_single_pin(&mut pins1, merge);
    let pass1 = set.absorb(
        &lower(
            &[copyup_module(
                &pins1,
                &upper_path,
                "sha-l",
                &offsets(3),
                None,
            )],
            &pins1,
            policy,
        ),
        &pins1,
    );
    match pass1.verdicts.get(&AttachModuleKey {
        object: key,
        sha256: "sha-l".to_string(),
    }) {
        Some(AttachVerdict::Admitted { endpoints, .. }) => assert_eq!(*endpoints, 3),
        other => panic!("pass 1 must retain the lower file: {other:?}"),
    }
    // Pass 2: the aggregate pairs the re-proven lower with the upper.
    let (pins2, key2) = copyup_pair_pins(&upper_path, &lower_path);
    assert_eq!(key, key2, "both passes render the same key");
    let upper_module = copyup_module(&pins2, &upper_path, "sha-u", &offsets(3), None);
    let lower_module = copyup_module(&pins2, &upper_path, "sha-l", &offsets(3), Some(0));
    let pass2 = set.absorb(
        &lower(&[upper_module, lower_module], &pins2, policy),
        &pins2,
    );
    assert_eq!(set.len(), 6, "both sides attach");
    for sha in ["sha-u", "sha-l"] {
        let module_key = AttachModuleKey {
            object: key,
            sha256: sha.to_string(),
        };
        match pass2.verdicts.get(&module_key) {
            Some(AttachVerdict::Admitted { .. }) => {}
            other => panic!("pass 2 must admit {sha} as a companion: {other:?}"),
        }
    }
    assert!(pass2.gaps.is_empty(), "no changed gap: {:?}", pass2.gaps);
}

#[test]
fn copyup_lone_pre_without_companion_blocks_without_marking() {
    // A pre-copy-up observation whose companion is not in this pass
    // (the fresh side went unscanned) is refused — but the retained
    // object is not marked changed, so a later proven pass admits
    // both sides. The deferral keeps its own reason, never the
    // changed-identity gap.
    use crate::discovery::identity::test_fixture::{mark_pre_copy_up, real_scan_pin};
    let dir = tempfile::tempdir().unwrap();
    let upper_path = provider(&dir, "upper.so", "provider-upper");
    let lower_path = provider(&dir, "lower.so", "provider-lower");
    let mut set = InventoryAttachSet::new(budget(4096));
    let policy = AdmissionPolicy::Inventory(set.budget());
    let (pair_pins, key) = copyup_pair_pins(&upper_path, &lower_path);
    // Pass 1: the upper side alone, retained plain.
    let mut pins1 = PinnedObjects::empty();
    assert!(
        pins1
            .absorb(real_scan_pin(&upper_path, None, 1, "sha-u"))
            .is_empty()
    );
    let pass1 = set.absorb(
        &lower(
            &[copyup_module(
                &pins1,
                &upper_path,
                "sha-u",
                &offsets(3),
                None,
            )],
            &pins1,
            policy,
        ),
        &pins1,
    );
    assert!(matches!(
        pass1.verdicts.get(&AttachModuleKey {
            object: key,
            sha256: "sha-u".to_string(),
        }),
        Some(AttachVerdict::Admitted { .. })
    ));
    // Pass 2: the lone proven lower, no companion in the aggregate.
    let mut pins2 = PinnedObjects::empty();
    let mut lone = real_scan_pin(&lower_path, Some(key), 1, "sha-l");
    mark_pre_copy_up(&mut lone);
    crate::discovery::identity::test_fixture::repath_single_pin(
        &mut lone,
        upper_path.to_str().unwrap(),
    );
    assert!(pins2.absorb(lone).is_empty());
    let pass2 = set.absorb(
        &lower(
            &[copyup_module(
                &pins2,
                &upper_path,
                "sha-l",
                &offsets(3),
                Some(0),
            )],
            &pins2,
            policy,
        ),
        &pins2,
    );
    match pass2.verdicts.get(&AttachModuleKey {
        object: key,
        sha256: "sha-l".to_string(),
    }) {
        Some(AttachVerdict::Refused { reason }) => assert!(
            reason.contains("no proven companion in this pass"),
            "the deferral keeps its own reason: {reason}"
        ),
        other => panic!("the lone lower must be refused: {other:?}"),
    }
    assert_eq!(set.len(), 3, "nothing new attaches");
    assert_eq!(
        pass2.gaps.len(),
        1,
        "the refusal is disclosed: {:?}",
        pass2.gaps
    );
    assert_eq!(pass2.gaps[0].subject, REFUSED_SUBJECT);
    assert!(
        !pass2.gaps.iter().any(|gap| gap.subject == CHANGED_SUBJECT),
        "no changed gap: {:?}",
        pass2.gaps
    );
    // Pass 3: the proven pair admits both — the retained upper was
    // never poisoned.
    let upper_module = copyup_module(&pair_pins, &upper_path, "sha-u", &offsets(3), None);
    let lower_module = copyup_module(&pair_pins, &upper_path, "sha-l", &offsets(3), Some(0));
    let pass3 = set.absorb(
        &lower(&[upper_module, lower_module], &pair_pins, policy),
        &pair_pins,
    );
    for sha in ["sha-u", "sha-l"] {
        assert!(
            matches!(
                pass3.verdicts.get(&AttachModuleKey {
                    object: key,
                    sha256: sha.to_string(),
                }),
                Some(AttachVerdict::Admitted { .. })
            ),
            "pass 3 admits {sha} after the deferral"
        );
    }
    assert_eq!(set.len(), 6);
    assert!(pass3.gaps.is_empty());
}

#[test]
fn copyup_third_identity_under_pair_refuses_without_disturbing_it() {
    // A key already naming a proven pair refuses a third identity
    // (an upper rewritten mid-capture) without marking either side:
    // the pair keeps its endpoints, the newcomer keeps its own
    // reason, and no changed gap is recorded.
    use crate::discovery::identity::test_fixture::real_scan_pin;
    let dir = tempfile::tempdir().unwrap();
    let upper_path = provider(&dir, "upper.so", "provider-upper");
    let lower_path = provider(&dir, "lower.so", "provider-lower");
    let third_path = provider(&dir, "third.so", "provider-third");
    let mut set = InventoryAttachSet::new(budget(4096));
    let policy = AdmissionPolicy::Inventory(set.budget());
    let (pair_pins, key) = copyup_pair_pins(&upper_path, &lower_path);
    let upper_module = copyup_module(&pair_pins, &upper_path, "sha-u", &offsets(3), None);
    let lower_module = copyup_module(&pair_pins, &upper_path, "sha-l", &offsets(3), Some(0));
    let pass1 = set.absorb(
        &lower(&[upper_module, lower_module], &pair_pins, policy),
        &pair_pins,
    );
    assert_eq!(set.len(), 6);
    assert!(pass1.gaps.is_empty());
    // Pass 2: only the rewritten upper, forged under the same key.
    let mut pins2 = PinnedObjects::empty();
    assert!(
        pins2
            .absorb(real_scan_pin(&third_path, Some(key), 1, "sha-t"))
            .is_empty()
    );
    crate::discovery::identity::test_fixture::repath_single_pin(
        &mut pins2,
        upper_path.to_str().unwrap(),
    );
    let pass2 = set.absorb(
        &lower(
            &[copyup_module(
                &pins2,
                &upper_path,
                "sha-t",
                &offsets(3),
                None,
            )],
            &pins2,
            policy,
        ),
        &pins2,
    );
    match pass2.verdicts.get(&AttachModuleKey {
        object: key,
        sha256: "sha-t".to_string(),
    }) {
        Some(AttachVerdict::Refused { reason }) => assert!(
            reason.contains("already names a witness-proven copy-up pair"),
            "the newcomer keeps its own reason: {reason}"
        ),
        other => panic!("the third identity must be refused: {other:?}"),
    }
    assert_eq!(set.len(), 6, "the pair keeps its endpoints");
    assert_eq!(
        pass2.gaps.len(),
        1,
        "the refusal is disclosed: {:?}",
        pass2.gaps
    );
    assert_eq!(pass2.gaps[0].subject, REFUSED_SUBJECT);
    assert!(
        !pass2.gaps.iter().any(|gap| gap.subject == CHANGED_SUBJECT),
        "no changed gap: {:?}",
        pass2.gaps
    );
    // Pass 3: the pair still resolves Known — neither side was marked.
    let upper_module = copyup_module(&pair_pins, &upper_path, "sha-u", &offsets(3), None);
    let lower_module = copyup_module(&pair_pins, &upper_path, "sha-l", &offsets(3), Some(0));
    let pass3 = set.absorb(
        &lower(&[upper_module, lower_module], &pair_pins, policy),
        &pair_pins,
    );
    assert_eq!(set.len(), 6);
    assert!(pass3.gaps.is_empty());
}

#[test]
fn pair_proof_admission_notes_branch_and_both_digests() {
    // Pass 1 retains the plain upper; pass 2 re-resolves the full
    // pair aggregate, so the pre lower links as a companion. The
    // note names the pair-proof branch with both digests and the
    // proof direction.
    let dir = tempfile::tempdir().unwrap();
    let upper_path = provider(&dir, "upper.so", "provider-upper");
    let lower_path = provider(&dir, "lower.so", "provider-lower");
    let mut set = InventoryAttachSet::new(budget(4096));
    let policy = AdmissionPolicy::Inventory(set.budget());
    let (pair_pins, key) = copyup_pair_pins(&upper_path, &lower_path);
    let pass1 = set.absorb(
        &lower(
            &[copyup_module(
                &pair_pins,
                &upper_path,
                "sha-u",
                &offsets(3),
                None,
            )],
            &pair_pins,
            policy,
        ),
        &pair_pins,
    );
    assert!(
        matches!(
            pass1.verdicts.get(&AttachModuleKey {
                object: key,
                sha256: "sha-u".to_string(),
            }),
            Some(AttachVerdict::Admitted { .. })
        ),
        "pass 1 retains the upper"
    );
    let pass2 = set.absorb(
        &lower(
            &[
                copyup_module(&pair_pins, &upper_path, "sha-u", &offsets(3), None),
                copyup_module(&pair_pins, &upper_path, "sha-l", &offsets(3), Some(0)),
            ],
            &pair_pins,
            policy,
        ),
        &pair_pins,
    );
    let proof = pass2
        .decisions
        .notes
        .iter()
        .find(|note| note.branch == "copyup-pair-proof")
        .expect("a pair-proof note");
    assert_eq!(proof.key, key);
    assert_eq!(proof.retained.as_deref(), Some("sha-u"));
    assert_eq!(proof.incoming, "sha-l");
    assert!(proof.incoming_pre);
    assert_eq!(proof.direction, Some(PairLinkDirection::RetainedPlain));
    assert_eq!(proof.endpoints, None);
}

#[test]
fn fresh_non_pair_admission_notes_content_branch() {
    // A first-seen object notes its fresh-by-content branch with
    // its digest, even with no pair anywhere: every Fresh names
    // itself.
    let dir = tempfile::tempdir().unwrap();
    let path = provider(&dir, "fresh.so", "provider");
    let pins = pass_pins(&[(&path, "sha-a")]);
    let mut set = InventoryAttachSet::new(budget(4096));
    let outcome = set.absorb(
        &lower(
            &[module(&pins, &path, &offsets(2))],
            &pins,
            AdmissionPolicy::Inventory(set.budget()),
        ),
        &pins,
    );
    let note = outcome
        .decisions
        .notes
        .iter()
        .find(|note| note.branch == "fresh-by-content")
        .expect("a fresh-by-content note");
    assert_eq!(note.retained, None);
    assert_eq!(note.incoming, "sha-a");
    assert!(!note.incoming_pre);
    assert_eq!(note.direction, None);
    assert_eq!(note.endpoints, None);
}

#[test]
fn steady_non_pair_pass_notes_nothing() {
    // The same non-pair plan twice: the second pass resolves
    // Known under a key with no pre-copy-up observation, so it
    // notes nothing — steady passes stay quiet.
    let dir = tempfile::tempdir().unwrap();
    let path = provider(&dir, "steady.so", "provider");
    let pins = pass_pins(&[(&path, "sha-a")]);
    let mut set = InventoryAttachSet::new(budget(4096));
    let plan = lower(
        &[module(&pins, &path, &offsets(2))],
        &pins,
        AdmissionPolicy::Inventory(set.budget()),
    );
    set.absorb(&plan, &pins);
    let pass2 = set.absorb(&plan, &pins);
    assert!(
        pass2.decisions.notes.is_empty(),
        "steady non-pair passes note nothing: {:?}",
        pass2.decisions.notes
    );
    assert_eq!(pass2.decisions.dropped, 0);
}

#[test]
fn pair_module_verdicts_note_endpoints() {
    // Both pair modules admitted in one pass: each verdict notes
    // its module digest with its endpoint count.
    let dir = tempfile::tempdir().unwrap();
    let upper_path = provider(&dir, "upper.so", "provider-upper");
    let lower_path = provider(&dir, "lower.so", "provider-lower");
    let mut set = InventoryAttachSet::new(budget(4096));
    let policy = AdmissionPolicy::Inventory(set.budget());
    let (pair_pins, key) = copyup_pair_pins(&upper_path, &lower_path);
    let pass1 = set.absorb(
        &lower(
            &[
                copyup_module(&pair_pins, &upper_path, "sha-u", &offsets(3), None),
                copyup_module(&pair_pins, &upper_path, "sha-l", &offsets(3), Some(0)),
            ],
            &pair_pins,
            policy,
        ),
        &pair_pins,
    );
    for sha in ["sha-u", "sha-l"] {
        let verdict = pass1
            .decisions
            .notes
            .iter()
            .find(|note| note.branch == "verdict-admitted" && note.incoming == sha)
            .unwrap_or_else(|| panic!("a verdict note for {sha}: {:?}", pass1.decisions.notes));
        assert_eq!(verdict.key, key);
        assert_eq!(verdict.retained, None);
        assert_eq!(verdict.endpoints, Some(3));
    }
}

#[test]
fn lone_lower_refusal_notes_no_companion_branch() {
    // Pass 1 retains the plain upper; pass 2 brings only the
    // proven lower, which refuses for want of a companion. The
    // note names the refused pairing with both digests.
    use crate::discovery::identity::test_fixture::{
        mark_pre_copy_up, real_scan_pin, repath_single_pin,
    };
    let dir = tempfile::tempdir().unwrap();
    let upper_path = provider(&dir, "upper.so", "provider-upper");
    let lower_path = provider(&dir, "lower.so", "provider-lower");
    let mut set = InventoryAttachSet::new(budget(4096));
    let policy = AdmissionPolicy::Inventory(set.budget());
    let (pair_pins, key) = copyup_pair_pins(&upper_path, &lower_path);
    let pass1 = set.absorb(
        &lower(
            &[copyup_module(
                &pair_pins,
                &upper_path,
                "sha-u",
                &offsets(3),
                None,
            )],
            &pair_pins,
            policy,
        ),
        &pair_pins,
    );
    assert!(
        pass1
            .decisions
            .notes
            .iter()
            .all(|note| note.branch != "blocked-no-companion"),
        "no refusal before the lone lower arrives: {:?}",
        pass1.decisions.notes
    );
    let mut pins2 = PinnedObjects::empty();
    let mut lone = real_scan_pin(&lower_path, Some(key), 1, "sha-l");
    mark_pre_copy_up(&mut lone);
    repath_single_pin(&mut lone, upper_path.to_str().unwrap());
    assert!(pins2.absorb(lone).is_empty());
    let pass2 = set.absorb(
        &lower(
            &[copyup_module(
                &pins2,
                &upper_path,
                "sha-l",
                &offsets(3),
                Some(0),
            )],
            &pins2,
            policy,
        ),
        &pins2,
    );
    let note = pass2
        .decisions
        .notes
        .iter()
        .find(|note| note.branch == "blocked-no-companion")
        .expect("a no-companion note");
    assert_eq!(note.key, key);
    assert_eq!(note.retained.as_deref(), Some("sha-u"));
    assert_eq!(note.incoming, "sha-l");
    assert!(note.incoming_pre);
    assert_eq!(note.direction, None);
    assert_eq!(note.endpoints, None);
}

#[test]
fn pair_known_resolutions_note_identity_branch() {
    // A retained pair re-resolving Known still notes under its
    // pair-relevant key: the note shows the identity match with
    // the agreed digest.
    let dir = tempfile::tempdir().unwrap();
    let upper_path = provider(&dir, "upper.so", "provider-upper");
    let lower_path = provider(&dir, "lower.so", "provider-lower");
    let mut set = InventoryAttachSet::new(budget(4096));
    let policy = AdmissionPolicy::Inventory(set.budget());
    let (pair_pins, key) = copyup_pair_pins(&upper_path, &lower_path);
    let plan = lower(
        &[
            copyup_module(&pair_pins, &upper_path, "sha-u", &offsets(3), None),
            copyup_module(&pair_pins, &upper_path, "sha-l", &offsets(3), Some(0)),
        ],
        &pair_pins,
        policy,
    );
    let pass1 = set.absorb(&plan, &pair_pins);
    assert!(
        pass1
            .decisions
            .notes
            .iter()
            .all(|note| note.branch != "known-by-identity"),
        "fresh admissions note no identity match: {:?}",
        pass1.decisions.notes
    );
    let pass2 = set.absorb(&plan, &pair_pins);
    for sha in ["sha-u", "sha-l"] {
        let note = pass2
            .decisions
            .notes
            .iter()
            .find(|note| note.branch == "known-by-identity" && note.incoming == sha)
            .unwrap_or_else(|| panic!("a known note for {sha}: {:?}", pass2.decisions.notes));
        assert_eq!(note.key, key);
        assert_eq!(note.retained.as_deref(), Some(sha));
    }
}

#[test]
fn third_identity_refusal_notes_pair_full_branch() {
    // A third identity under a proven pair key refuses without
    // disturbing the pair, and notes the pair-full branch with
    // the refused digest.
    use crate::discovery::identity::test_fixture::real_scan_pin;
    let dir = tempfile::tempdir().unwrap();
    let upper_path = provider(&dir, "upper.so", "provider-upper");
    let lower_path = provider(&dir, "lower.so", "provider-lower");
    let third_path = provider(&dir, "third.so", "provider-third");
    let mut set = InventoryAttachSet::new(budget(4096));
    let policy = AdmissionPolicy::Inventory(set.budget());
    let (pair_pins, key) = copyup_pair_pins(&upper_path, &lower_path);
    let pass1 = set.absorb(
        &lower(
            &[
                copyup_module(&pair_pins, &upper_path, "sha-u", &offsets(3), None),
                copyup_module(&pair_pins, &upper_path, "sha-l", &offsets(3), Some(0)),
            ],
            &pair_pins,
            policy,
        ),
        &pair_pins,
    );
    assert!(
        pass1
            .decisions
            .notes
            .iter()
            .all(|note| note.branch != "blocked-pair-full"),
        "no pair-full refusal while the pair admits: {:?}",
        pass1.decisions.notes
    );
    let mut pins2 = PinnedObjects::empty();
    assert!(
        pins2
            .absorb(real_scan_pin(&third_path, Some(key), 1, "sha-t"))
            .is_empty()
    );
    crate::discovery::identity::test_fixture::repath_single_pin(
        &mut pins2,
        upper_path.to_str().unwrap(),
    );
    let pass2 = set.absorb(
        &lower(
            &[copyup_module(
                &pins2,
                &upper_path,
                "sha-t",
                &offsets(3),
                None,
            )],
            &pins2,
            policy,
        ),
        &pins2,
    );
    let note = pass2
        .decisions
        .notes
        .iter()
        .find(|note| note.branch == "blocked-pair-full")
        .expect("a pair-full note");
    assert_eq!(note.key, key);
    assert_eq!(note.retained, None);
    assert_eq!(note.incoming, "sha-t");
    assert!(!note.incoming_pre);
}
