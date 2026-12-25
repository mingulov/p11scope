
/// A same-digest pair aggregate (the D1 same-bytes shape): the
/// plain upper and the proven lower name one digest under one
/// key. Returns the pins, the key, and the (plain, proven) plan
/// object ids.
fn same_digest_pair_pins(
    upper: &Path,
    lower: &Path,
) -> (PinnedObjects, ObjectKey, PinnedObjectId, PinnedObjectId) {
    use crate::discovery::identity::test_fixture::{
        mark_pre_copy_up, real_scan_pin, repath_single_pin,
    };
    let mut pins = PinnedObjects::empty();
    assert!(
        pins.absorb(real_scan_pin(upper, None, 1, "sha-s"))
            .is_empty()
    );
    let key = pins.pinned().next().unwrap().key;
    let plain = pins.pinned().next().unwrap().id;
    let mut lower_pins = real_scan_pin(lower, Some(key), 1, "sha-s");
    mark_pre_copy_up(&mut lower_pins);
    repath_single_pin(&mut lower_pins, upper.to_str().unwrap());
    assert!(pins.absorb(lower_pins).is_empty());
    assert_eq!(pins.pinned().count(), 2);
    let proven = pins
        .pinned()
        .find(|summary| summary.pre_copy_up)
        .unwrap()
        .id;
    assert_ne!(plain, proven, "the pair needs two plan objects");
    (pins, key, plain, proven)
}

#[test]
fn joint_same_digest_pair_refuses_plain_when_pre_first() {
    // Trip-8 shape, pre slot first: both sides arrive in one pass
    // under an empty key with one digest. No pair proof can link
    // them, so the plain side is refused exactly like a
    // sequential pass refuses it — only the pre side's endpoints
    // attach.
    let dir = tempfile::tempdir().unwrap();
    let upper_path = provider(&dir, "upper.so", "provider-upper");
    let lower_path = provider(&dir, "lower.so", "provider-lower");
    let mut set = InventoryAttachSet::new(budget(4096));
    let policy = AdmissionPolicy::Inventory(set.budget());
    let (pins, key, plain, proven) = same_digest_pair_pins(&upper_path, &lower_path);
    let plan = lower(
        &[
            copyup_module_for(&pins, &upper_path, proven, &offsets(3), Some(0)),
            copyup_module_for(&pins, &upper_path, plain, &offsets(3), None),
        ],
        &pins,
        policy,
    );
    let pass1 = set.absorb(&plan, &pins);
    assert_eq!(set.len(), 3, "only the pre side's endpoints attach");
    assert!(
        pass1.decisions.notes.iter().any(|note| {
            note.branch == "fresh-by-content" && note.incoming_pre && note.incoming == "sha-s"
        }),
        "the pre side admits fresh: {:?}",
        pass1.decisions.notes
    );
    assert!(
        pass1
            .decisions
            .notes
            .iter()
            .all(|note| { note.branch != "fresh-by-content" || note.incoming_pre }),
        "no plain fresh note survives arbitration: {:?}",
        pass1.decisions.notes
    );
    let refused = pass1
        .decisions
        .notes
        .iter()
        .find(|note| note.branch == "blocked-no-companion")
        .expect("the plain side refuses for want of a companion");
    assert_eq!(refused.key, key);
    assert_eq!(refused.retained.as_deref(), Some("sha-s"));
    assert_eq!(refused.incoming, "sha-s");
    assert!(!refused.incoming_pre);
    assert_eq!(
        pass1
            .decisions
            .notes
            .iter()
            .filter(|note| note.branch == "blocked-no-companion")
            .count(),
        1,
        "one refusal note per plain object, not one per endpoint: {:?}",
        pass1.decisions.notes
    );
    // The joint pass admits the module: the pre side's admission
    // stands with the plain side's refusal disclosed beside it
    // (after-1 showed the refusal overwriting the admission).
    match pass1.verdicts.get(&AttachModuleKey {
        object: key,
        sha256: "sha-s".to_string(),
    }) {
        Some(AttachVerdict::Admitted { endpoints, reasons }) => {
            assert_eq!(*endpoints, 3);
            assert!(
                reasons
                    .iter()
                    .any(|reason| reason.contains("same-pass verdict read refused")),
                "the joint refusal is disclosed beside the admission: {reasons:?}"
            );
        }
        other => panic!("the joint pass must admit the module: {other:?}"),
    }
    // The next pass converges to the sequential steady shape.
    let pass2 = set.absorb(&plan, &pins);
    assert_eq!(set.len(), 3, "the plain side stays refused");
    assert!(
        pass2
            .decisions
            .notes
            .iter()
            .any(|note| { note.branch == "known-by-identity" && note.incoming_pre }),
        "the pre side resolves known: {:?}",
        pass2.decisions.notes
    );
    assert!(
        pass2
            .decisions
            .notes
            .iter()
            .any(|note| { note.branch == "blocked-no-companion" && !note.incoming_pre }),
        "the plain side refuses again: {:?}",
        pass2.decisions.notes
    );
}

#[test]
fn joint_same_digest_pair_refuses_plain_when_plain_first() {
    // Same joint pair, plain slot first: the plan order must not
    // matter — the plain side is still the refused one, and only
    // the pre side's endpoints attach.
    let dir = tempfile::tempdir().unwrap();
    let upper_path = provider(&dir, "upper.so", "provider-upper");
    let lower_path = provider(&dir, "lower.so", "provider-lower");
    let mut set = InventoryAttachSet::new(budget(4096));
    let policy = AdmissionPolicy::Inventory(set.budget());
    let (pins, key, plain, proven) = same_digest_pair_pins(&upper_path, &lower_path);
    let plan = lower(
        &[
            copyup_module_for(&pins, &upper_path, plain, &offsets(3), None),
            copyup_module_for(&pins, &upper_path, proven, &offsets(3), Some(0)),
        ],
        &pins,
        policy,
    );
    let pass1 = set.absorb(&plan, &pins);
    assert_eq!(set.len(), 3, "only the pre side's endpoints attach");
    let refused = pass1
        .decisions
        .notes
        .iter()
        .find(|note| note.branch == "blocked-no-companion" && !note.incoming_pre)
        .expect("the plain side refuses for want of a companion");
    assert_eq!(refused.key, key);
    assert_eq!(refused.retained.as_deref(), Some("sha-s"));
    assert_eq!(refused.incoming, "sha-s");
    assert_eq!(
        pass1
            .decisions
            .notes
            .iter()
            .filter(|note| note.branch == "blocked-no-companion")
            .count(),
        1,
        "one refusal note per plain object, not one per endpoint: {:?}",
        pass1.decisions.notes
    );
    // Same merged verdict the other plan order reports: the
    // admission stands with the refusal disclosed.
    match pass1.verdicts.get(&AttachModuleKey {
        object: key,
        sha256: "sha-s".to_string(),
    }) {
        Some(AttachVerdict::Admitted { endpoints, reasons }) => {
            assert_eq!(*endpoints, 3);
            assert!(
                reasons
                    .iter()
                    .any(|reason| reason.contains("same-pass verdict read refused")),
                "the joint refusal is disclosed beside the admission: {reasons:?}"
            );
        }
        other => panic!("the joint pass must admit the module: {other:?}"),
    }
}

#[test]
fn joint_divergent_pair_still_admits_both() {
    // Divergent digests with the pre/plain split are exactly what
    // the pair proof links: a joint divergent pair keeps both
    // sides — the arbitration only quiets the unprovable
    // same-digest shape.
    let dir = tempfile::tempdir().unwrap();
    let upper_path = provider(&dir, "upper.so", "provider-upper");
    let lower_path = provider(&dir, "lower.so", "provider-lower");
    let mut set = InventoryAttachSet::new(budget(4096));
    let policy = AdmissionPolicy::Inventory(set.budget());
    let (pair_pins, _) = copyup_pair_pins(&upper_path, &lower_path);
    let plan = lower(
        &[
            copyup_module(&pair_pins, &upper_path, "sha-u", &offsets(3), None),
            copyup_module(&pair_pins, &upper_path, "sha-l", &offsets(3), Some(0)),
        ],
        &pair_pins,
        policy,
    );
    let pass1 = set.absorb(&plan, &pair_pins);
    assert_eq!(set.len(), 6, "both divergent sides admit");
    assert!(
        pass1
            .decisions
            .notes
            .iter()
            .all(|note| !note.branch.starts_with("blocked-")),
        "nothing refuses: {:?}",
        pass1.decisions.notes
    );
}

#[test]
fn decision_log_caps_and_counts_overflow() {
    // Past the cap, notes drop and `dropped` counts them.
    let dir = tempfile::tempdir().unwrap();
    let path = provider(&dir, "capped.so", "provider");
    let pins = pass_pins(&[(&path, "sha-a")]);
    let key = pins.pinned().next().unwrap().key;
    let mut log = DecisionLog::default();
    for _ in 0..DecisionLog::CAP + 5 {
        log.push(AttachDecisionNote {
            key,
            path: path.to_str().unwrap().to_string(),
            branch: "fresh-by-content",
            retained: None,
            incoming: "sha-a".to_string(),
            incoming_pre: false,
            direction: None,
            endpoints: None,
        });
    }
    assert_eq!(log.notes.len(), DecisionLog::CAP);
    assert_eq!(log.dropped, 5);
}

#[test]
fn copyup_pair_key_routes_same_file_by_content() {
    // Under a pair key, an observation of a file retained under
    // another key still routes by content to its object — it is
    // not misread as a divergent third identity.
    use crate::discovery::identity::test_fixture::real_scan_pin;
    let dir = tempfile::tempdir().unwrap();
    let upper_path = provider(&dir, "upper.so", "provider-upper");
    let lower_path = provider(&dir, "lower.so", "provider-lower");
    let other_path = provider(&dir, "other.so", "provider-other");
    let mut set = InventoryAttachSet::new(budget(4096));
    let policy = AdmissionPolicy::Inventory(set.budget());
    // Pass 1: the pair plus the other file (under its own key),
    // all admitted into one aggregate.
    let mut pins1 = PinnedObjects::empty();
    assert!(
        pins1
            .absorb(real_scan_pin(&upper_path, None, 1, "sha-u"))
            .is_empty()
    );
    let key = pins1.pinned().next().unwrap().key;
    let mut lower_replay = real_scan_pin(&lower_path, Some(key), 1, "sha-l");
    crate::discovery::identity::test_fixture::mark_pre_copy_up(&mut lower_replay);
    crate::discovery::identity::test_fixture::repath_single_pin(
        &mut lower_replay,
        upper_path.to_str().unwrap(),
    );
    assert!(pins1.absorb(lower_replay).is_empty());
    assert!(
        pins1
            .absorb(real_scan_pin(&other_path, None, 1, "sha-o"))
            .is_empty()
    );
    assert_eq!(pins1.pinned().count(), 3);
    let upper_module = copyup_module(&pins1, &upper_path, "sha-u", &offsets(3), None);
    let lower_module = copyup_module(&pins1, &upper_path, "sha-l", &offsets(3), Some(0));
    let other_module = copyup_module(&pins1, &other_path, "sha-o", &offsets(3), None);
    let pass1 = set.absorb(
        &lower(&[upper_module, lower_module, other_module], &pins1, policy),
        &pins1,
    );
    assert_eq!(set.len(), 9);
    assert!(pass1.gaps.is_empty());
    // Pass 2: the other file observed under the pair key (a second
    // view of the same file) routes to its retained object.
    let mut pins2 = PinnedObjects::empty();
    assert!(
        pins2
            .absorb(real_scan_pin(&other_path, Some(key), 1, "sha-o"))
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
                "sha-o",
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
        sha256: "sha-o".to_string(),
    }) {
        Some(AttachVerdict::Admitted { .. }) => {}
        other => panic!("the same file must route by content: {other:?}"),
    }
    assert_eq!(set.len(), 9, "no duplicate endpoints attach");
    assert!(pass2.gaps.is_empty(), "no gaps: {:?}", pass2.gaps);
}

#[test]
fn copyup_pair_key_records_at_most_two_members() {
    // The content-routed view under a pair key still resolves
    // Known (see copyup_pair_key_routes_same_file_by_content) —
    // but the set records at most two members per key, never a
    // third alias view.
    use crate::discovery::identity::test_fixture::{
        mark_pre_copy_up, real_scan_pin, repath_single_pin,
    };
    let dir = tempfile::tempdir().unwrap();
    let upper_path = provider(&dir, "upper.so", "provider-upper");
    let lower_path = provider(&dir, "lower.so", "provider-lower");
    let other_path = provider(&dir, "other.so", "provider-other");
    let mut set = InventoryAttachSet::new(budget(4096));
    let policy = AdmissionPolicy::Inventory(set.budget());
    let mut pins1 = PinnedObjects::empty();
    assert!(
        pins1
            .absorb(real_scan_pin(&upper_path, None, 1, "sha-u"))
            .is_empty()
    );
    let key = pins1.pinned().next().unwrap().key;
    let mut lower_replay = real_scan_pin(&lower_path, Some(key), 1, "sha-l");
    mark_pre_copy_up(&mut lower_replay);
    repath_single_pin(&mut lower_replay, upper_path.to_str().unwrap());
    assert!(pins1.absorb(lower_replay).is_empty());
    assert!(
        pins1
            .absorb(real_scan_pin(&other_path, None, 1, "sha-o"))
            .is_empty()
    );
    assert_eq!(pins1.pinned().count(), 3);
    let upper_module = copyup_module(&pins1, &upper_path, "sha-u", &offsets(3), None);
    let lower_module = copyup_module(&pins1, &upper_path, "sha-l", &offsets(3), Some(0));
    let other_module = copyup_module(&pins1, &other_path, "sha-o", &offsets(3), None);
    let pass1 = set.absorb(
        &lower(&[upper_module, lower_module, other_module], &pins1, policy),
        &pins1,
    );
    assert!(pass1.gaps.is_empty());
    assert_eq!(set.by_raw.get(&key).map_or(0, Vec::len), 2);
    // Pass 2: the other file observed under the pair key routes
    // Known — without growing the member list.
    let mut pins2 = PinnedObjects::empty();
    assert!(
        pins2
            .absorb(real_scan_pin(&other_path, Some(key), 1, "sha-o"))
            .is_empty()
    );
    repath_single_pin(&mut pins2, upper_path.to_str().unwrap());
    let pass2 = set.absorb(
        &lower(
            &[copyup_module(
                &pins2,
                &upper_path,
                "sha-o",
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
        sha256: "sha-o".to_string(),
    }) {
        Some(AttachVerdict::Admitted { .. }) => {}
        other => panic!("the same file must route by content: {other:?}"),
    }
    assert_eq!(
        set.by_raw.get(&key).map_or(0, Vec::len),
        2,
        "no third member recorded"
    );
}

#[test]
fn copyup_pair_key_refuses_a_rewritten_upper_third_member() {
    // A rewritten upper re-pinned with the proven lower still in
    // the pass proves a third member for the pair key; the set
    // refuses it instead of growing the key, leaving the pair
    // undisturbed (no changed gap: the proven side is never
    // poisoned by the unproven rewrite).
    use crate::discovery::identity::test_fixture::{
        mark_pre_copy_up, real_scan_pin, repath_single_pin,
    };
    let dir = tempfile::tempdir().unwrap();
    let upper_path = provider(&dir, "upper.so", "provider-upper");
    let lower_path = provider(&dir, "lower.so", "provider-lower");
    let upper2_path = provider(&dir, "upper2.so", "provider-upper-v2");
    let mut set = InventoryAttachSet::new(budget(4096));
    let policy = AdmissionPolicy::Inventory(set.budget());
    let (pair_pins, key) = copyup_pair_pins(&upper_path, &lower_path);
    let upper_module = copyup_module(&pair_pins, &upper_path, "sha-u", &offsets(3), None);
    let lower_module = copyup_module(&pair_pins, &upper_path, "sha-l", &offsets(3), Some(0));
    let pass1 = set.absorb(
        &lower(&[upper_module, lower_module], &pair_pins, policy),
        &pair_pins,
    );
    assert!(pass1.gaps.is_empty());
    // Pass 2 re-pins the rewritten upper with the proven lower.
    let merge = upper_path.to_str().unwrap();
    let mut pins2 = PinnedObjects::empty();
    let mut rewritten = real_scan_pin(&upper2_path, Some(key), 1, "sha-u2");
    repath_single_pin(&mut rewritten, merge);
    assert!(pins2.absorb(rewritten).is_empty());
    let mut lower2 = real_scan_pin(&lower_path, Some(key), 1, "sha-l");
    mark_pre_copy_up(&mut lower2);
    repath_single_pin(&mut lower2, merge);
    assert!(pins2.absorb(lower2).is_empty());
    assert_eq!(pins2.pinned().count(), 2);
    let pass2 = set.absorb(
        &lower(
            &[copyup_module(
                &pins2,
                &upper_path,
                "sha-u2",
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
        sha256: "sha-u2".to_string(),
    }) {
        Some(AttachVerdict::Refused { reason }) => assert!(
            reason.contains("already names a witness-proven copy-up pair"),
            "the third member keeps the pair reason: {reason}"
        ),
        other => panic!("the rewritten upper must be refused: {other:?}"),
    }
    assert_eq!(
        set.by_raw.get(&key).map_or(0, Vec::len),
        2,
        "the pair keeps two members"
    );
    assert_eq!(set.len(), 6, "the pair keeps its endpoints");
    assert_eq!(
        pass2.gaps.len(),
        1,
        "the refusal is disclosed: {:?}",
        pass2.gaps
    );
    assert_eq!(pass2.gaps[0].subject, REFUSED_SUBJECT);
}

#[test]
fn module_members_name_each_admitted_modules_endpoints_and_stay_bounded() {
    // Budget 8: membership bound 32. P holds 8 endpoints; seven
    // forwarders each target all eight (8 memberships each).
    let dir = tempfile::tempdir().unwrap();
    let p = provider(&dir, "p.so", "provider-p");
    let forwarders: Vec<PathBuf> = (0..7)
        .map(|index| provider(&dir, &format!("f{index}.so"), &format!("forwarder-{index}")))
        .collect();
    let mut set = InventoryAttachSet::new(budget(8));
    let policy = AdmissionPolicy::Inventory(set.budget());
    let mut files: Vec<(&Path, String)> = vec![(p.as_path(), "sha-p".into())];
    files.extend(
        forwarders
            .iter()
            .enumerate()
            .map(|(index, path)| (path.as_path(), format!("sha-f{index}"))),
    );
    let borrowed: Vec<(&Path, &str)> = files
        .iter()
        .map(|(path, sha)| (*path, sha.as_str()))
        .collect();
    let pins = pass_pins(&borrowed);
    let targets: Vec<(&Path, u64)> = offsets(8).into_iter().map(|o| (p.as_path(), o)).collect();
    let mut modules = vec![module(&pins, &p, &offsets(8))];
    modules.extend(
        forwarders
            .iter()
            .map(|path| module_with_targets(&pins, path, &targets)),
    );
    let outcome = set.absorb(&lower_named(&modules, &pins, policy), &pins);
    assert_eq!(set.len(), 8, "shared targets are one endpoint each");
    let all: Vec<EndpointId> = (0..8).map(EndpointId).collect();
    assert_eq!(
        set.module_members(&key_in(&pins, &p)),
        Some(ModuleMembers::Known(&all))
    );
    let recorded = forwarders
        .iter()
        .filter(|path| {
            matches!(
                set.module_members(&key_in(&pins, path)),
                Some(ModuleMembers::Known(members)) if members == all.as_slice()
            )
        })
        .count();
    let unrecorded = forwarders
        .iter()
        .filter(|path| set.module_members(&key_in(&pins, path)) == Some(ModuleMembers::Unrecorded))
        .count();
    assert_eq!(
        (recorded, unrecorded),
        (3, 4),
        "32 memberships fit, then none"
    );
    assert!(set.memberships <= 32);
    for path in &forwarders {
        assert!(
            matches!(
                outcome.verdicts.get(&key_in(&pins, path)),
                Some(AttachVerdict::Admitted { endpoints: 8, reasons }) if reasons.is_empty()
            ),
            "an unrecorded membership never changes admission"
        );
    }
    // The reverse index is exactly the recorded memberships: each
    // endpoint lists P and the three recorded forwarders, never an
    // unrecorded one.
    let recorded_keys: BTreeSet<AttachModuleKey> = std::iter::once(&p)
        .chain(forwarders.iter())
        .map(|path| key_in(&pins, path))
        .filter(|key| matches!(set.module_members(key), Some(ModuleMembers::Known(_))))
        .collect();
    assert_eq!(recorded_keys.len(), 4);
    for endpoint in &all {
        let listed: BTreeSet<AttachModuleKey> =
            set.modules_with_member(*endpoint).cloned().collect();
        assert_eq!(listed, recorded_keys, "endpoint {endpoint:?}");
    }
    assert_eq!(set.modules_with_member(EndpointId(8)).count(), 0);
    // A second pass re-records the same memberships: no duplicates.
    set.absorb(&lower_named(&modules, &pins, policy), &pins);
    assert_eq!(set.modules_with_member(EndpointId(0)).count(), 4);
    assert!(set.memberships <= 32);
}

#[test]
fn the_reverse_membership_follows_a_module_whose_demand_shrinks() {
    // A module re-lowered with fewer targets keeps its endpoints in the
    // set, but its membership (and so what a witness of the dropped
    // endpoint is use of) is the current one.
    let dir = tempfile::tempdir().unwrap();
    let p = provider(&dir, "p.so", "provider-p");
    let mut set = InventoryAttachSet::new(budget(8));
    let policy = AdmissionPolicy::Inventory(set.budget());
    let pins = pass_pins(&[(p.as_path(), "sha-p")]);
    let key = key_in(&pins, &p);
    let wide = [module(&pins, &p, &offsets(2))];
    set.absorb(&lower_named(&wide, &pins, policy), &pins);
    assert_eq!(set.modules_with_member(EndpointId(1)).count(), 1);
    let narrow = [module(&pins, &p, &offsets(1))];
    set.absorb(&lower_named(&narrow, &pins, policy), &pins);
    assert_eq!(
        set.module_members(&key),
        Some(ModuleMembers::Known(&[EndpointId(0)]))
    );
    assert_eq!(
        set.modules_with_member(EndpointId(0)).collect::<Vec<_>>(),
        vec![&key]
    );
    assert_eq!(
        set.modules_with_member(EndpointId(1)).count(),
        0,
        "a dropped member never stays indexed"
    );
}

#[test]
fn a_shared_target_never_grants_partial_admission_to_a_new_module() {
    let dir = tempfile::tempdir().unwrap();
    let a = provider(&dir, "a.so", "provider-a");
    let b = provider(&dir, "b.so", "provider-b");
    let c = provider(&dir, "c.so", "provider-c");
    let mut set = InventoryAttachSet::new(budget(5));
    let policy = AdmissionPolicy::Inventory(set.budget());

    let pins = pass_pins(&[(&a, "sha-a"), (&c, "sha-c")]);
    let modules = [
        module(&pins, &a, &offsets(3)),
        module(&pins, &c, &offsets(2)),
    ];
    set.absorb(&lower_named(&modules, &pins, policy), &pins);
    assert_eq!(set.len(), 5);

    // C has exited. B shares A's first target and needs one of its own:
    // the lowering admits it (3 + 1 of 5), the lifetime budget cannot.
    let pins = pass_pins(&[(&a, "sha-a"), (&b, "sha-b")]);
    let shared = offsets(3)[0];
    let modules = [
        module(&pins, &a, &offsets(3)),
        module_with_targets(&pins, &b, &[(&a, shared), (&b, 0x4000)]),
    ];
    let plan = lower_named(&modules, &pins, policy);
    assert_eq!(plan.refused_modules().count(), 0, "the lowering admits B");
    let outcome = set.absorb(&plan, &pins);
    assert!(outcome.delta.is_empty(), "{:?}", outcome.delta);
    let Some(AttachVerdict::Refused { reason }) = outcome.verdicts.get(&key_in(&pins, &b)) else {
        panic!(
            "B was never admitted, so it is refused: {:?}",
            outcome.verdicts
        );
    };
    assert!(reason.contains("needs 1 more endpoint"), "{reason}");
    assert_eq!(set.module_endpoints(&key_in(&pins, &b)), None);
    assert_eq!(set.module_endpoints(&key_in(&pins, &a)), Some(3));
}

#[test]
fn the_module_record_cap_refuses_by_name() {
    let dir = tempfile::tempdir().unwrap();
    let a = provider(&dir, "a.so", "provider-a");
    let b = provider(&dir, "b.so", "provider-b");
    let c = provider(&dir, "c.so", "provider-c");
    let mut set = InventoryAttachSet::new(budget(2));
    let policy = AdmissionPolicy::Inventory(set.budget());

    let pins = pass_pins(&[(&a, "sha-a"), (&b, "sha-b"), (&c, "sha-c")]);
    let target = offsets(1)[0];
    let modules = [
        module(&pins, &a, &[target]),
        module(&pins, &b, &[target]),
        // C needs no new endpoint: its only target is A's.
        module_with_targets(&pins, &c, &[(&a, target)]),
    ];
    let plan = lower_named(&modules, &pins, policy);
    assert_eq!(plan.refused_modules().count(), 0);
    let outcome = set.absorb(&plan, &pins);
    assert_eq!(set.len(), 2);
    let Some(AttachVerdict::Refused { reason }) = outcome.verdicts.get(&key_in(&pins, &c)) else {
        panic!("C must be refused: {:?}", outcome.verdicts);
    };
    assert!(reason.contains("2 of 2 module records"), "{reason}");
    assert_eq!(outcome.gaps.len(), 1, "{:?}", outcome.gaps);
    assert_eq!(outcome.gaps[0].budget, Some((MODULE_RESOURCE, 2, 3)));
}

#[test]
fn a_failed_retention_leaves_the_set_unchanged() {
    let dir = tempfile::tempdir().unwrap();
    let x = provider(&dir, "x.so", "provider-x");
    let y = provider(&dir, "y.so", "provider-y");
    let mut set = InventoryAttachSet::new(budget(4096));
    let policy = AdmissionPolicy::Inventory(set.budget());

    // The module targets its own object and a dependency; the
    // dependency changes between pinning and retention.
    let pins = pass_pins(&[(&x, "sha-x"), (&y, "sha-y")]);
    let modules = [module_with_targets(
        &pins,
        &x,
        &[(&x, 0x1000), (&x, 0x1010), (&y, 0x2000)],
    )];
    let plan = lower_named(&modules, &pins, policy);
    std::fs::write(&y, "provider-y-rewritten").unwrap();
    let outcome = set.absorb(&plan, &pins);
    assert!(outcome.delta.is_empty(), "{:?}", outcome.delta);
    assert_eq!(set.len(), 0);
    assert!(
        set.target(AttachObjectId(0)).is_none(),
        "no object retained"
    );
    let Some(AttachVerdict::Refused { reason }) = outcome.verdicts.get(&key_in(&pins, &x)) else {
        panic!("the module must be refused: {:?}", outcome.verdicts);
    };
    assert!(reason.contains("changed before retention"), "{reason}");
    assert_eq!(outcome.gaps.len(), 1, "{:?}", outcome.gaps);
}

#[test]
fn the_same_object_proof_needs_the_same_kernel_file() {
    let dir = tempfile::tempdir().unwrap();
    let a = provider(&dir, "a.so", "provider-a");
    let b = provider(&dir, "b.so", "provider-a");
    let pins = pass_pins(&[(&a, "sha-a")]);
    let retained = pins.retain_inventory_target(id_of(&pins, &a)).unwrap();

    // Another mount view of `a`: the fstat pair proves one file.
    let view = view_pins(&a, 4242, 2, "sha-a");
    assert!(retained.same_object_as(&view, id_of(&view, &a)));
    // The same pin, digest and view, backed by another kernel file.
    let mut forged = view_pins(&a, 4242, 2, "sha-a");
    crate::discovery::identity::test_fixture::reback(
        &mut forged,
        &std::sync::Arc::new(std::fs::File::open(&b).unwrap()),
    );
    assert_eq!(
        forged.content_key(id_of(&forged, &a)),
        view.content_key(id_of(&view, &a))
    );
    assert!(!retained.same_object_as(&forged, id_of(&forged, &a)));

    // Through the set: the forged view is never merged onto `a`'s
    // retained object or endpoints.
    let mut set = InventoryAttachSet::new(budget(4096));
    let policy = AdmissionPolicy::Inventory(set.budget());
    let modules = [module(&pins, &a, &offsets(3))];
    set.absorb(&lower(&modules, &pins, policy), &pins);
    let before = ids_by_target(&set);
    let modules = [module(&forged, &a, &offsets(3))];
    let outcome = set.absorb(&lower(&modules, &forged, policy), &forged);
    assert_ne!(
        outcome.verdicts.get(&key_in(&forged, &a)),
        Some(&AttachVerdict::Admitted {
            endpoints: 3,
            reasons: vec![]
        }),
        "a content match on another kernel file is not the retained object"
    );
    assert_eq!(ids_by_target(&set), before);
}

#[test]
fn an_in_place_change_seen_only_through_a_proven_view_is_a_new_file() {
    let dir = tempfile::tempdir().unwrap();
    let a = provider(&dir, "a.so", "provider-a-v1");
    let mut set = InventoryAttachSet::new(budget(4096));
    let policy = AdmissionPolicy::Inventory(set.budget());

    let pins = pass_pins(&[(&a, "sha-v1")]);
    let modules = [module(&pins, &a, &offsets(3))];
    set.absorb(&lower(&modules, &pins, policy), &pins);
    // The container view, proven once.
    let view = view_pins(&a, 4242, 2, "sha-v1");
    let modules = [module(&view, &a, &offsets(3))];
    assert!(
        set.absorb(&lower(&modules, &view, policy), &view)
            .delta
            .is_empty()
    );

    // Rewritten in place, then seen only through that view.
    std::fs::write(&a, "provider-a-v2-longer").unwrap();
    let view = view_pins(&a, 4242, 2, "sha-v2");
    let modules = [module(&view, &a, &offsets(3))];
    let outcome = set.absorb(&lower(&modules, &view, policy), &view);
    assert_eq!(outcome.delta.endpoints.len(), 3, "{:?}", outcome.delta);
    assert_eq!(set.len(), 3 + 3);
    assert!(
        outcome
            .gaps
            .iter()
            .any(|gap| gap.subject == CHANGED_SUBJECT),
        "{:?}",
        outcome.gaps
    );
}

/// The proven container view key of `path`: the raw key `view_pins`
/// files it under.
fn view_key(path: &Path) -> ObjectKey {
    view_pins(path, 4242, 2, "unused")
        .pinned()
        .next()
        .unwrap()
        .key
}

#[test]
fn an_object_changed_later_in_the_same_pass_is_not_extended() {
    let dir = tempfile::tempdir().unwrap();
    let a = provider(&dir, "a.so", "provider-a");
    let link = dir.path().join("a-view.so");
    std::fs::hard_link(&a, &link).unwrap();
    let mut set = InventoryAttachSet::new(budget(4096));
    let policy = AdmissionPolicy::Inventory(set.budget());

    let pins = pass_pins(&[(&a, "sha-a")]);
    let modules = [module(&pins, &a, &offsets(3))];
    set.absorb(&lower_named(&modules, &pins, policy), &pins);
    let view = view_pins(&a, 4242, 2, "sha-a");
    let modules = [module(&view, &a, &offsets(3))];
    set.absorb(&lower_named(&modules, &view, policy), &view);

    // One pass: `a` pinned under its own key (identical, resolved
    // first), then rewritten in place mid-pass and pinned again under
    // its proven view key — the same kernel file, a new identity.
    let mut pins = pass_pins(&[(&a, "sha-a")]);
    std::fs::write(&a, "provider-a-rewritten-mid-pass").unwrap();
    let mut rewritten = PinnedObjects::empty();
    assert!(
        rewritten
            .absorb(real_scan_pin(&link, Some(view_key(&a)), 2, "sha-a2"))
            .is_empty()
    );
    assert!(pins.absorb(rewritten).is_empty());
    let modules = [
        module(&pins, &a, &offsets(4)),
        module(&pins, &link, &offsets(3)),
    ];
    let plan = lower_named(&modules, &pins, policy);
    assert_eq!(plan.slots[0].object, id_of(&pins, &a), "a resolves first");
    let outcome = set.absorb(&plan, &pins);
    let mut new = outcome.delta.endpoints.iter();
    assert!(
        new.all(|endpoint| endpoint.object.index() == 1),
        "{:?}",
        outcome.delta
    );
    assert_eq!(set.len(), 3 + 3);
    assert!(matches!(
        outcome.verdicts.get(&key_in(&pins, &a)),
        Some(AttachVerdict::Refused { .. })
    ));
    assert_eq!(
        outcome
            .gaps
            .iter()
            .filter(|gap| gap.subject == CHANGED_SUBJECT)
            .count(),
        1,
        "{:?}",
        outcome.gaps
    );
}
