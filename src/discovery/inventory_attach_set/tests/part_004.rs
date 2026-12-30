#[test]
fn an_impostor_under_a_stale_alias_key_leaves_the_object_extendable() {
    let dir = tempfile::tempdir().unwrap();
    let a = provider(&dir, "a.so", "provider-a");
    let b = provider(&dir, "b.so", "provider-b");
    let mut set = InventoryAttachSet::new(budget(4096));
    let policy = AdmissionPolicy::Inventory(set.budget());

    let pins = pass_pins(&[(&a, "sha-a")]);
    let modules = [module(&pins, &a, &offsets(3))];
    set.absorb(&lower_named(&modules, &pins, policy), &pins);
    let view = view_pins(&a, 4242, 2, "sha-a");
    let modules = [module(&view, &a, &offsets(3))];
    set.absorb(&lower_named(&modules, &view, policy), &view);
    assert_eq!(set.len(), 3);

    // The container is gone and its overlay device recycled: another
    // file now answers under `a`'s recorded alias key, in the same pass
    // that grows `a` by one endpoint.
    let mut pins = pass_pins(&[(&a, "sha-a")]);
    let mut impostor = PinnedObjects::empty();
    assert!(
        impostor
            .absorb(real_scan_pin(&b, Some(view_key(&a)), 3, "sha-b"))
            .is_empty()
    );
    assert!(pins.absorb(impostor).is_empty());
    let modules = [
        module(&pins, &a, &offsets(4)),
        module(&pins, &b, &offsets(2)),
    ];
    let outcome = set.absorb(&lower_named(&modules, &pins, policy), &pins);
    assert!(
        !outcome
            .gaps
            .iter()
            .any(|gap| gap.subject == CHANGED_SUBJECT),
        "a stale alias is not a changed object: {:?}",
        outcome.gaps
    );
    assert_eq!(
        outcome.verdicts.get(&key_in(&pins, &a)),
        Some(&AttachVerdict::Admitted {
            endpoints: 4,
            reasons: vec![]
        }),
        "the original object stays extendable"
    );
    assert_eq!(
        outcome.verdicts.get(&key_in(&pins, &b)),
        Some(&AttachVerdict::Admitted {
            endpoints: 2,
            reasons: vec![]
        }),
        "the impostor is its own object"
    );
    assert_eq!(set.len(), 6);
    let objects: BTreeSet<AttachObjectId> =
        set.endpoints().map(|endpoint| endpoint.object).collect();
    assert_eq!(objects.len(), 2, "never merged onto a's endpoints");

    // A later pass of `a` alone still extends nothing it already holds.
    let pins = pass_pins(&[(&a, "sha-a")]);
    let modules = [module(&pins, &a, &offsets(4))];
    let outcome = set.absorb(&lower_named(&modules, &pins, policy), &pins);
    assert!(outcome.delta.is_empty(), "{:?}", outcome.delta);
}

#[test]
fn refusal_gaps_are_deduplicated_per_kind_and_bounded() {
    let dir = tempfile::tempdir().unwrap();
    let a = provider(&dir, "a.so", "provider-a");
    let b = provider(&dir, "b.so", "provider-b");
    let c = provider(&dir, "c.so", "provider-c");
    let mut set = InventoryAttachSet::new(budget(8));
    let policy = AdmissionPolicy::Inventory(set.budget());
    let refusals = |outcome: &AbsorbOutcome| -> usize {
        outcome
            .gaps
            .iter()
            .filter(|gap| gap.subject == REFUSED_SUBJECT)
            .count()
    };

    let pins = pass_pins(&[(&a, "sha-a")]);
    let modules = [module(&pins, &a, &offsets(4))];
    set.absorb(&lower_named(&modules, &pins, policy), &pins);

    // B: a retention refusal (changed between pin and retention).
    let pins = pass_pins(&[(&b, "sha-b")]);
    let modules = [module(&pins, &b, &offsets(3))];
    let plan = lower_named(&modules, &pins, policy);
    std::fs::write(&b, "provider-b-rewritten").unwrap();
    assert_eq!(refusals(&set.absorb(&plan, &pins)), 1);

    // B again, now an endpoint-budget refusal behind C: another kind,
    // another gap; the same kind on the next pass, none.
    for expected in [1, 0] {
        let pins = pass_pins(&[(&c, "sha-c"), (&b, "sha-b")]);
        let modules = [
            module(&pins, &c, &offsets(2)),
            module(&pins, &b, &offsets(3)),
        ];
        let outcome = set.absorb(&lower_named(&modules, &pins, policy), &pins);
        assert_eq!(refusals(&outcome), expected, "{:?}", outcome.gaps);
        assert!(matches!(
            outcome.verdicts.get(&key_in(&pins, &b)),
            Some(AttachVerdict::Refused { .. })
        ));
    }
    assert_eq!(set.len(), 6);

    // Distinct refusals past the memo bound (8): one overflow gap, then
    // nothing more, while every verdict still names its refusal.
    let mut gaps = 0;
    let mut overflow = 0;
    for index in 0..12 {
        let d = provider(&dir, &format!("d{index}.so"), &format!("provider-d{index}"));
        let pins = pass_pins(&[(&d, "sha-d")]);
        let modules = [module(&pins, &d, &offsets(3))];
        let outcome = set.absorb(&lower_named(&modules, &pins, policy), &pins);
        assert!(matches!(
            outcome.verdicts.get(&key_in(&pins, &d)),
            Some(AttachVerdict::Refused { .. })
        ));
        gaps += refusals(&outcome);
        overflow += outcome
            .gaps
            .iter()
            .filter(|gap| gap.subject == GAP_OVERFLOW_SUBJECT)
            .count();
    }
    // Two memo entries were used above: B, once per refusal kind.
    assert_eq!(gaps, 8 - 2);
    assert_eq!(overflow, 1);
}

#[test]
fn a_stale_alias_of_a_changed_object_is_dropped_not_blocked() {
    let dir = tempfile::tempdir().unwrap();
    let a = provider(&dir, "a.so", "provider-a");
    let b = provider(&dir, "b.so", "provider-b");
    let mut set = InventoryAttachSet::new(budget(4096));
    let policy = AdmissionPolicy::Inventory(set.budget());

    let pins = pass_pins(&[(&a, "sha-a")]);
    let modules = [module(&pins, &a, &offsets(3))];
    set.absorb(&lower_named(&modules, &pins, policy), &pins);
    let view = view_pins(&a, 4242, 2, "sha-a");
    let modules = [module(&view, &a, &offsets(3))];
    set.absorb(&lower_named(&modules, &view, policy), &view);
    let alias = view_key(&a);

    // `a` is rewritten in place and seen under its own key: changed.
    std::fs::write(&a, "provider-a-rewritten").unwrap();
    let pins = pass_pins(&[(&a, "sha-a2")]);
    let modules = [module(&pins, &a, &offsets(3))];
    let outcome = set.absorb(&lower_named(&modules, &pins, policy), &pins);
    assert!(
        outcome
            .gaps
            .iter()
            .any(|gap| gap.subject == CHANGED_SUBJECT),
        "{:?}",
        outcome.gaps
    );

    // Then another file answers under `a`'s recycled alias key: it is
    // its own object, beside the old and the new `a`.
    let mut impostor = PinnedObjects::empty();
    assert!(
        impostor
            .absorb(real_scan_pin(&b, Some(alias), 3, "sha-b"))
            .is_empty()
    );
    let modules = [module(&impostor, &b, &offsets(2))];
    let outcome = set.absorb(&lower_named(&modules, &impostor, policy), &impostor);
    assert_eq!(
        outcome.verdicts.get(&key_in(&impostor, &b)),
        Some(&AttachVerdict::Admitted {
            endpoints: 2,
            reasons: vec![]
        }),
        "{:?}",
        outcome.gaps
    );
    assert_eq!(set.len(), 3 + 3 + 2);
}

#[test]
fn refusal_counters_feed_the_budget_rows() {
    let dir = tempfile::tempdir().unwrap();
    let a = provider(&dir, "a.so", "provider-a");
    let b = provider(&dir, "b.so", "provider-b");
    let c = provider(&dir, "c.so", "provider-c");
    let mut set = InventoryAttachSet::new(budget(8));
    let policy = AdmissionPolicy::Inventory(set.budget());
    // A takes 6; later B alone needs 4 (the lowering admits it) and the
    // lifetime budget refuses it, once per pass.
    let pins = pass_pins(&[(&a, "sha-a")]);
    let modules = [module(&pins, &a, &offsets(6))];
    set.absorb(&lower_named(&modules, &pins, policy), &pins);
    for _ in 0..2 {
        let pins = pass_pins(&[(&b, "sha-b")]);
        let modules = [module(&pins, &b, &offsets(4))];
        set.absorb(&lower_named(&modules, &pins, policy), &pins);
    }
    assert_eq!(set.endpoint_refusals(), 2);
    assert_eq!(set.module_record_refusals(), 0);
    assert_eq!(set.module_records(), 1);

    // Budget 2: A and B take one record each; C (only A's target)
    // is refused on the module-record cap.
    let mut set = InventoryAttachSet::new(budget(2));
    let policy = AdmissionPolicy::Inventory(set.budget());
    let pins = pass_pins(&[(&a, "sha-a"), (&b, "sha-b"), (&c, "sha-c")]);
    let target = offsets(1)[0];
    let modules = [
        module(&pins, &a, &[target]),
        module(&pins, &b, &[target]),
        module_with_targets(&pins, &c, &[(&a, target)]),
    ];
    set.absorb(&lower_named(&modules, &pins, policy), &pins);
    assert_eq!(set.module_record_refusals(), 1);
    assert_eq!(set.endpoint_refusals(), 0);
    assert_eq!(set.module_records(), 2);
}
#[test]
fn demotion_retirement_membership_revision_exhaustion_is_sticky() {
    let dir = tempfile::tempdir().unwrap();
    let a = provider(&dir, "a.so", "provider-a");
    let pins = pass_pins(&[(&a, "sha-a")]);
    let mut set = InventoryAttachSet::new(budget(8));
    let policy = AdmissionPolicy::Inventory(set.budget());
    let plan = lower_named(&[module(&pins, &a, &offsets(2))], &pins, policy);
    set.absorb(&plan, &pins);
    set.count_revision = AttachRevision(Some(u64::MAX));
    set.absorb(&plan, &pins);
    assert!(
        set.count_revision.0.is_some(),
        "equivalent observations do not consume revisions"
    );
    let changed = lower_named(&[module(&pins, &a, &offsets(1))], &pins, policy);
    set.absorb(&changed, &pins);
    for _ in 0..3 {
        let revision = set.count_revision();
        assert!(matches!(
            set.count_membership_page(None, revision, 128),
            Err(CountMembershipRefusal::Exhausted)
        ));
        set.absorb(&plan, &pins);
    }
    assert!(
        set.count_revision.0.is_none(),
        "actual mutation exhaustion cannot wrap or recover"
    );
}

/// Keymeta Task 7 single-info-function rule (spec §17.4): the
/// slot's name set is exactly one of the three info functions →
/// that kind; an info/info alias, an info/non-info alias, a
/// non-info set, or an empty set → usage-only (`None`, with the
/// aliased-info cases reported through the attach-side gap).
#[test]
fn info_kind_for_slot_names_pins_the_single_info_function_rule() {
    use p11scope_ebpf_common::inventory_info::{
        INFO_KIND_MECHANISM, INFO_KIND_PROVIDER, INFO_KIND_TOKEN,
    };
    let names = |list: &[&str]| list.iter().map(|name| name.to_string()).collect::<Vec<_>>();
    for (list, expected) in [
        (names(&["C_GetInfo"]), Some(INFO_KIND_PROVIDER)),
        (names(&["C_GetTokenInfo"]), Some(INFO_KIND_TOKEN)),
        (names(&["C_GetMechanismInfo"]), Some(INFO_KIND_MECHANISM)),
        // Duplicates collapse: the set is still exactly one.
        (names(&["C_GetInfo", "C_GetInfo"]), Some(INFO_KIND_PROVIDER)),
    ] {
        assert_eq!(info_kind_for_slot_names(&list), expected, "{list:?}");
    }
    for list in [
        names(&[]),
        names(&["C_Sign"]),
        names(&["C_GetInfo", "C_GetTokenInfo"]),
        names(&["C_GetInfo", "C_GetMechanismInfo", "C_GetTokenInfo"]),
        names(&["C_GetInfo", "C_Sign"]),
        names(&["C_GetTokenInfo", "unknown"]),
        names(&["c_getinfo"]),
    ] {
        assert_eq!(info_kind_for_slot_names(&list), None, "{list:?}");
    }
}

/// Keymeta Task 7 (spec §17.4): absorb carries endpoint kinds and
/// counts aliased info endpoints — slots whose names involve an
/// info function without resolving to exactly one keep the usage
/// entry and report the named `info_aliased_endpoint` gap. (Slot
/// names stand in for the operator-authorized claim a
/// manifest-backed lowering would produce, which is exactly the
/// input `absorb` reads.)
#[test]
fn absorb_counts_aliased_info_endpoints() {
    use p11scope_ebpf_common::inventory_info::INFO_KIND_TOKEN;
    let dir = tempfile::tempdir().unwrap();
    let policy = AdmissionPolicy::Inventory(budget(64));
    let a = provider(&dir, "a.so", "provider-a");
    let pins = pass_pins(&[(&a, "sha-a")]);
    let modules = [module(&pins, &a, &[0x1000, 0x1010, 0x1020])];
    let mut plan = lower_named(&modules, &pins, policy);
    for index in 0..plan.slots.len() {
        if !plan.is_active(index as u32) {
            continue;
        }
        let offset = plan.slots[index].file_offset;
        plan.slots[index].names = match offset {
            0x1000 => vec!["C_GetInfo".to_string(), "C_Sign".to_string()],
            0x1010 => vec!["C_GetTokenInfo".to_string()],
            _ => vec!["C_Sign".to_string()],
        };
    }
    let mut set = InventoryAttachSet::new(budget(64));
    set.set_info_capture(true);
    let outcome = set.absorb(&plan, &pins);
    assert_eq!(outcome.delta.endpoints.len(), 3);
    assert_eq!(outcome.delta.endpoints[0].info_kind, None);
    assert_eq!(outcome.delta.endpoints[1].info_kind, Some(INFO_KIND_TOKEN));
    assert_eq!(outcome.delta.endpoints[2].info_kind, None);
    assert_eq!(outcome.info_aliased, 1);
}

/// Keymeta Task 7 (spec §17.7): info capture is off unless the
/// operator opts in — a fresh set recognizes no info functions,
/// so info-named slots stay plain usage endpoints and count no
/// alias gap.
#[test]
fn absorb_without_info_capture_keeps_usage_endpoints() {
    let dir = tempfile::tempdir().unwrap();
    let policy = AdmissionPolicy::Inventory(budget(64));
    let a = provider(&dir, "a.so", "provider-a");
    let pins = pass_pins(&[(&a, "sha-a")]);
    let modules = [module(&pins, &a, &[0x1000, 0x1010, 0x1020])];
    let mut plan = lower_named(&modules, &pins, policy);
    for index in 0..plan.slots.len() {
        if !plan.is_active(index as u32) {
            continue;
        }
        let offset = plan.slots[index].file_offset;
        plan.slots[index].names = match offset {
            0x1000 => vec!["C_GetInfo".to_string(), "C_Sign".to_string()],
            0x1010 => vec!["C_GetTokenInfo".to_string()],
            _ => vec!["C_Sign".to_string()],
        };
    }
    let mut set = InventoryAttachSet::new(budget(64));
    let outcome = set.absorb(&plan, &pins);
    assert_eq!(outcome.delta.endpoints.len(), 3);
    assert!(
        outcome
            .delta
            .endpoints
            .iter()
            .all(|endpoint| endpoint.info_kind.is_none()),
        "off means no info kinds: {:?}",
        outcome.delta.endpoints,
    );
    assert_eq!(outcome.info_aliased, 0);
}

/// Keymeta Task 7 revocation (spec §17.4): a later pass that adds
/// a conflicting name at a retained endpoint revokes INFO there —
/// the retained kind clears to usage-only and the alias gap
/// counts once. A stable uncontested endpoint in the same pass
/// keeps its kind and counts nothing.
#[test]
fn absorb_revokes_info_when_a_later_pass_adds_an_alias() {
    use p11scope_ebpf_common::inventory_info::{INFO_KIND_PROVIDER, INFO_KIND_TOKEN};
    let dir = tempfile::tempdir().unwrap();
    let policy = AdmissionPolicy::Inventory(budget(64));
    let a = provider(&dir, "a.so", "provider-a");
    // Pass 1: two clean single-info-function slots.
    let pins = pass_pins(&[(&a, "sha-a")]);
    let modules = [module(&pins, &a, &[0x1000, 0x1010])];
    let mut plan = lower_named(&modules, &pins, policy);
    for index in 0..plan.slots.len() {
        if !plan.is_active(index as u32) {
            continue;
        }
        let offset = plan.slots[index].file_offset;
        plan.slots[index].names = match offset {
            0x1000 => vec!["C_GetTokenInfo".to_string()],
            _ => vec!["C_GetInfo".to_string()],
        };
    }
    let mut set = InventoryAttachSet::new(budget(64));
    set.set_info_capture(true);
    let first = set.absorb(&plan, &pins);
    assert_eq!(first.delta.endpoints.len(), 2);
    assert_eq!(first.delta.endpoints[0].info_kind, Some(INFO_KIND_TOKEN));
    assert_eq!(first.delta.endpoints[1].info_kind, Some(INFO_KIND_PROVIDER));
    assert_eq!(first.info_aliased, 0);
    // Pass 2: a conflicting name lands at 0x1000; 0x1010 stays clean.
    let pins = pass_pins(&[(&a, "sha-a")]);
    let modules = [module(&pins, &a, &[0x1000, 0x1010])];
    let mut plan = lower_named(&modules, &pins, policy);
    for index in 0..plan.slots.len() {
        if !plan.is_active(index as u32) {
            continue;
        }
        let offset = plan.slots[index].file_offset;
        plan.slots[index].names = match offset {
            0x1000 => vec!["C_GetTokenInfo".to_string(), "C_GetInfo".to_string()],
            _ => vec!["C_GetInfo".to_string()],
        };
    }
    let second = set.absorb(&plan, &pins);
    assert!(
        second.delta.endpoints.is_empty(),
        "a conflict adds no endpoints"
    );
    assert_eq!(
        second.info_aliased, 1,
        "a later conflict counts the alias gap once"
    );
    assert_eq!(
        set.endpoints[0].info_kind, None,
        "the conflicted endpoint revokes to usage-only"
    );
    assert_eq!(
        set.endpoints[1].info_kind,
        Some(INFO_KIND_PROVIDER),
        "the stable uncontested endpoint keeps its kind"
    );
}

/// Two libraries, `good.so` and `bad.so`, pinned and lowered; `rewrite`
/// writes new bytes to `bad.so` between the pinning and the hooks.
fn pass_of_two(
    dir: &tempfile::TempDir,
    policy: AdmissionPolicy,
    rewrite: bool,
) -> (PinnedObjects, AttachPlan, PathBuf, PathBuf) {
    let good = dir.path().join("good.so");
    let bad = dir.path().join("bad.so");
    let pins = pass_pins(&[(&good, "sha-good"), (&bad, "sha-bad")]);
    let modules = [
        module(&pins, &good, &[0x1000, 0x1010]),
        module(&pins, &bad, &[0x2000]),
    ];
    let plan = lower_named(&modules, &pins, policy);
    if rewrite {
        std::fs::write(&bad, "provider-bad-rewritten").unwrap();
    }
    (pins, plan, good, bad)
}

fn two_libraries() -> (tempfile::TempDir, InventoryAttachSet, AdmissionPolicy) {
    let dir = tempfile::tempdir().unwrap();
    provider(&dir, "good.so", "provider-good");
    provider(&dir, "bad.so", "provider-bad");
    let set = InventoryAttachSet::new(budget(4096));
    let policy = AdmissionPolicy::Inventory(set.budget());
    (dir, set, policy)
}

/// The cgroup pass: every read first, then the plan is taken over.
fn prepared_pass(
    set: &mut InventoryAttachSet,
    plan: &AttachPlan,
    pins: &PinnedObjects,
) -> AbsorbOutcome {
    set.prepare_absorption(pins, |_| true)
        .expect("one file never ends the preparation of the pass")
        .absorb(plan, pins, |_| true)
        .expect("a file left out on purpose is known at the commit")
}

/// The files that get hooks, one entry per endpoint.
fn hooked(set: &InventoryAttachSet, outcome: &AbsorbOutcome) -> Vec<(PathBuf, u64)> {
    outcome
        .delta
        .endpoints
        .iter()
        .map(|endpoint| {
            (
                PathBuf::from(set.target(endpoint.object).unwrap().path()),
                endpoint.file_offset,
            )
        })
        .collect()
}

#[test]
fn a_cgroup_pass_leaves_out_one_bad_file_like_the_pass_without_cgroup() {
    let (dir, mut set, policy) = two_libraries();
    let (pins, plan, good, bad) = pass_of_two(&dir, policy, true);
    let outcome = prepared_pass(&mut set, &plan, &pins);
    assert_eq!(
        hooked(&set, &outcome),
        [(good.clone(), 0x1000), (good.clone(), 0x1010)]
    );

    let mut plain = InventoryAttachSet::new(budget(4096));
    let without = plain.absorb(&plan, &pins);
    assert_eq!(outcome.verdicts, without.verdicts);
    assert_eq!(outcome.gaps, without.gaps);
    assert_eq!(outcome.gaps.len(), 1, "{:?}", outcome.gaps);
    assert!(
        outcome.gaps[0].reason.contains("bad.so")
            && outcome.gaps[0].reason.contains("changed before retention"),
        "{}",
        outcome.gaps[0].reason
    );
    let Some(AttachVerdict::Admitted { endpoints: 2, .. }) =
        outcome.verdicts.get(&key_in(&pins, &good))
    else {
        panic!("the good library is counted: {:?}", outcome.verdicts);
    };

    // Still bad in the next pass: not named a second time.
    let again = prepared_pass(&mut set, &plan, &pins);
    assert!(again.gaps.is_empty(), "{:?}", again.gaps);
    assert!(again.delta.is_empty(), "{:?}", again.delta);

    // Good again, pinned afresh: counted.
    let pins = pass_pins(&[(&good, "sha-good"), (&bad, "sha-bad-2")]);
    let modules = [
        module(&pins, &good, &[0x1000, 0x1010]),
        module(&pins, &bad, &[0x2000]),
    ];
    let next = prepared_pass(&mut set, &lower_named(&modules, &pins, policy), &pins);
    assert_eq!(hooked(&set, &next), [(bad, 0x2000)]);
    assert!(next.gaps.is_empty(), "{:?}", next.gaps);
}

#[test]
fn a_cgroup_pass_with_only_good_files_hooks_them_all() {
    let (dir, mut set, policy) = two_libraries();
    let (pins, plan, good, bad) = pass_of_two(&dir, policy, false);
    let outcome = prepared_pass(&mut set, &plan, &pins);
    assert_eq!(
        hooked(&set, &outcome),
        [(good.clone(), 0x1000), (good, 0x1010), (bad, 0x2000)]
    );
    assert!(outcome.gaps.is_empty(), "{:?}", outcome.gaps);
}

#[test]
fn a_left_out_file_of_another_aggregate_is_still_refused() {
    let (dir, mut set, policy) = two_libraries();
    let (pins, _, _, _) = pass_of_two(&dir, policy, false);
    let (other, plan, _, _) = pass_of_two(&dir, policy, true);
    let prepared = set.prepare_absorption(&pins, |_| true).unwrap();
    assert!(prepared.absorb(&plan, &other, |_| true).is_err());
    assert_eq!(set.len(), 0);
}

/// Libraries with that many endpoints each, in discovery order: the attach
/// set, the stored key plus the maps key of each (mappers and `by_raw`
/// still count rows), and all their endpoints in ID order.
pub(crate) fn libraries(
    sizes: &[u64],
) -> (
    tempfile::TempDir,
    InventoryAttachSet,
    Vec<(AttachModuleKey, ObjectKey)>,
    Vec<AttachEndpoint>,
) {
    let dir = tempfile::tempdir().unwrap();
    let files: Vec<(PathBuf, String)> = (0..sizes.len())
        .map(|n| {
            let path = provider(&dir, &format!("l{n}.so"), &format!("provider-{n}"));
            (path, format!("sha-{n}"))
        })
        .collect();
    let borrowed: Vec<(&Path, &str)> = files
        .iter()
        .map(|(path, sha)| (path.as_path(), sha.as_str()))
        .collect();
    let pins = pass_pins(&borrowed);
    let modules: Vec<_> = files
        .iter()
        .zip(sizes)
        .map(|((path, _), size)| module(&pins, path, &offsets(*size)))
        .collect();
    let mut set = InventoryAttachSet::new(budget(32768));
    let policy = AdmissionPolicy::Inventory(set.budget());
    let absorbed = set.absorb(&lower(&modules, &pins, policy), &pins);
    let keys = files
        .iter()
        .map(|(path, _)| (key_in(&pins, path), object_key(path)))
        .collect();
    (dir, set, keys, absorbed.delta.endpoints)
}

/// The user named this library.
fn name(set: &mut InventoryAttachSet, key: &AttachModuleKey) {
    set.named.paths.insert("named".into());
    set.keep_named(key, "named");
}

/// The libraries (by place in discovery order) in the order in which their
/// links come, one entry for each run of endpoints of one library.
fn turns(endpoints: &[AttachEndpoint]) -> Vec<u32> {
    endpoints
        .chunk_by(|one, next| one.object == next.object)
        .map(|run| run[0].object.0)
        .collect()
}

#[test]
fn a_named_small_library_is_hooked_before_everything_else() {
    // The library the user named is found last, after p11-kit that 200
    // processes map and a small one that more processes use.
    for backend in [AttachBackend::Multi, AttachBackend::Singles] {
        let (_dir, mut set, keys, mut endpoints) = libraries(&[6734, 40, 68]);
        set.note_mappers(
            true,
            [
                (&keys[0].1, 200),
                (&keys[1].1, 9),
                (&keys[2].1, 1),
            ],
        );
        name(&mut set, &keys[2].0);
        set.sort_drain_order(&mut endpoints, backend);
        let named = set.by_raw[&keys[2].1][0];
        let done = endpoints
            .iter()
            .rposition(|endpoint| endpoint.object == named)
            .unwrap();
        assert_eq!(endpoints[0].object, named, "{backend:?}");
        // All at once in one link, or three of four single links.
        let most = if backend == AttachBackend::Multi {
            68
        } else {
            68 * 4 / 3
        };
        assert!(done < most, "{backend:?}: {done}");
        assert_eq!(endpoints.len(), 6734 + 40 + 68);
    }
}

#[test]
fn a_named_giant_does_not_keep_the_others_waiting() {
    let (_dir, mut set, keys, mut endpoints) = libraries(&[6734, 40, 68]);
    name(&mut set, &keys[0].0);
    set.sort_drain_order(&mut endpoints, AttachBackend::Multi);
    assert_eq!(turns(&endpoints)[..4], [0, 1, 0, 2]);
}

#[test]
fn every_large_library_moves_on_in_each_round() {
    let (_dir, mut set, keys, mut waiting) = libraries(&[2000, 2000, 2000, 2000]);
    let mapped: Vec<_> = keys.iter().map(|key| (&key.1, 30)).collect();
    set.note_mappers(true, mapped);
    let link = 96;
    // Each round has time for two links only.
    let mut served = Vec::new();
    for _ in 0..4 {
        set.sort_drain_order(&mut waiting, AttachBackend::Multi);
        let done: Vec<_> = waiting.drain(..2 * link).collect();
        served.extend(turns(&done));
    }
    assert_eq!(served, [0, 1, 2, 3, 0, 1, 2, 3]);
    // With time for more, each gets one link before one gets the rest.
    set.sort_drain_order(&mut waiting, AttachBackend::Multi);
    assert_eq!(turns(&waiting)[..4], [0, 1, 2, 3]);
}

#[test]
fn a_library_nobody_maps_waits_behind_those_in_use_but_not_for_ever() {
    let (_dir, mut set, keys, mut endpoints) = libraries(&[20, 300, 300]);
    set.note_mappers(true, [(&keys[1].1, 1), (&keys[2].1, 1)]);
    set.sort_drain_order(&mut endpoints, AttachBackend::Multi);
    assert_eq!(turns(&endpoints), [1, 0, 1, 2]);
}

/// A package update replaces the library the user named: the new file has the
/// first place too.
#[test]
fn a_named_library_that_is_replaced_keeps_the_first_place() {
    for named in [false, true] {
        let dir = tempfile::tempdir().unwrap();
        let sign = provider(&dir, "sign.so", "provider-1");
        let mut set = InventoryAttachSet::new(budget(32768));
        let policy = AdmissionPolicy::Inventory(set.budget());
        let pins = pass_pins(&[(&sign, "sha-1")]);
        let plan = lower(&[module(&pins, &sign, &offsets(68))], &pins, policy);
        if named {
            set.absorb_named(&plan, &pins);
        } else {
            set.absorb(&plan, &pins);
        }
        let update = provider(&dir, "update.so", "provider-2");
        std::fs::rename(&update, &sign).unwrap();
        let small = provider(&dir, "small.so", "provider-3");
        let pins = pass_pins(&[(&small, "sha-3"), (&sign, "sha-2")]);
        let modules = [
            module(&pins, &small, &offsets(40)),
            module(&pins, &sign, &offsets(68)),
        ];
        let absorbed = set.absorb(&lower(&modules, &pins, policy), &pins);
        let mut endpoints = absorbed.delta.endpoints;
        assert_eq!(endpoints.len(), 40 + 68);
        set.sort_drain_order(&mut endpoints, AttachBackend::Multi);
        let new = set.by_raw[&object_key(&sign)][0];
        assert_eq!(endpoints[0].object == new, named);
    }
}

/// Before Linux 6.8, maps shows a file on an overlay under another number than
/// `stat`. A library that was named and one that a scan found are one module
/// under the pin's identity, whatever maps shows.
#[test]
fn a_named_library_is_the_module_that_a_scan_finds() {
    let dir = tempfile::tempdir().unwrap();
    let a = provider(&dir, "a.so", "provider-a");
    let mut set = InventoryAttachSet::new(budget(4096));
    let policy = AdmissionPolicy::Inventory(set.budget());
    let mut named = pass_pins(&[(&a, "sha-a")]);
    let maps = view_key(&a);
    crate::discovery::identity::let_maps_show_for_test(&mut named, maps);
    let modules = [module(&named, &a, &offsets(3))];
    let outcome = set.absorb(&lower_named(&modules, &named, policy), &named);
    let shown: Vec<_> = outcome.verdicts.keys().cloned().collect();
    assert_eq!(shown, [key_in(&named, &a)]);
}

/// Files with these contents, each with one function, and the plan over them.
/// The last one is rewritten before the preparation.
fn pass_of_many(
    dir: &tempfile::TempDir,
    policy: AdmissionPolicy,
    contents: &[String],
) -> (PinnedObjects, AttachPlan) {
    let paths: Vec<PathBuf> = contents
        .iter()
        .enumerate()
        .map(|(index, bytes)| provider(dir, &format!("p{index}.so"), bytes))
        .collect();
    let files: Vec<(&Path, &str)> = paths
        .iter()
        .zip(contents)
        .map(|(path, bytes)| (path.as_path(), bytes.as_str()))
        .collect();
    let pins = pass_pins(&files);
    let modules: Vec<ReconciledModule> = paths
        .iter()
        .map(|path| module(&pins, path, &[0x1000]))
        .collect();
    let plan = lower_named(&modules, &pins, policy);
    std::fs::write(paths.last().unwrap(), "rewritten since the scan").unwrap();
    (pins, plan)
}

/// How many of `count` files are hooked, and the work the preparation took.
fn hooked_of_many(count: usize) -> (usize, usize) {
    let dir = tempfile::tempdir().unwrap();
    let mut set = InventoryAttachSet::new(budget(4096));
    let policy = AdmissionPolicy::Inventory(set.budget());
    let contents: Vec<String> = (0..count).map(|index| format!("library-{index}")).collect();
    let (pins, plan) = pass_of_many(&dir, policy, &contents);
    let mut used = 0;
    let prepared = set
        .prepare_absorption(&pins, |units| {
            used += units;
            true
        })
        .expect("the number of files never ends the preparation");
    let outcome = prepared.absorb(&plan, &pins, |_| true).unwrap();
    (hooked(&set, &outcome).len(), used)
}

#[test]
fn a_cgroup_pass_hooks_more_files_than_any_preparation_ceiling() {
    for count in [513, 1_100] {
        let (hooked, used) = hooked_of_many(count);
        assert_eq!(hooked, count - 1, "all but the rewritten one");
        assert!(used < count * 40, "{count} files took {used} units");
    }
}

/// What happens to a library between two passes, while the capture reads its
/// counts once.
#[derive(Clone, Copy)]
enum Between {
    /// Written over before the reading, and its first bytes are back after it.
    Restored,
    /// Touched in the upper layer of a container.
    TouchedCopy,
}

/// The pass has opened the library when a container touches it, and compares it with
/// the known ones after that.
#[test]
fn a_library_touched_during_a_pass_keeps_its_hooks_until_the_next_one() {
    use crate::discovery::identity::{
        ScriptedAnswer, let_files_be_on_an_overlay_for_test, let_kernel_say_for_test,
    };
    let_kernel_say_for_test(ScriptedAnswer::OneFile);
    for is_cgroup in [false, true] {
        let dir = tempfile::tempdir().unwrap();
        let path = provider(&dir, "lib.so", "first");
        let mut set = InventoryAttachSet::new(budget(4096));
        let policy = AdmissionPolicy::Inventory(set.budget());
        let open = || {
            let mut pins = real_scan_pin(&path, None, 1, "sha-first");
            let_files_be_on_an_overlay_for_test(&mut pins);
            pins
        };
        let compare = |set: &mut InventoryAttachSet, pins: &PinnedObjects| {
            let id = pins.pinned().next().unwrap().id;
            let module = copyup_module_for(pins, &path, id, &offsets(3), None);
            let plan = lower(&[module], pins, policy);
            let outcome = match is_cgroup {
                true => prepared_pass(set, &plan, pins),
                false => set.absorb(&plan, pins),
            };
            outcome.gaps.iter().any(|gap| gap.subject == CHANGED_SUBJECT)
        };
        assert!(!compare(&mut set, &open()));
        let old = set.target(AttachObjectId(0)).unwrap().share();
        let opened = open();
        std::thread::sleep(std::time::Duration::from_millis(40));
        let mode = std::fs::metadata(&path).unwrap().permissions();
        std::fs::set_permissions(&path, mode).unwrap();
        assert_eq!(old.check_unchanged(), Ok(false));

        let is_ended = compare(&mut set, &opened);
        assert!(!is_ended && !old.has_ended(), "nothing comes in their place");
        assert_eq!(set.len(), 3);
        assert!(compare(&mut set, &open()) && old.has_ended());
        assert_eq!(set.len(), 6, "hooked anew");
    }
}

/// One library through a pass, a change that a reading of the counts notices,
/// and three more passes. In the end its present hooks have to count.
fn counted_after(between: Between, is_cgroup: bool) {
    use crate::discovery::identity::{
        ScriptedAnswer, let_files_be_on_an_overlay_for_test, let_kernel_say_for_test,
    };
    let_kernel_say_for_test(ScriptedAnswer::OneFile);
    let dir = tempfile::tempdir().unwrap();
    let path = provider(&dir, "lib.so", "first");
    let mut set = InventoryAttachSet::new(budget(4096));
    let policy = AdmissionPolicy::Inventory(set.budget());
    let pass = |set: &mut InventoryAttachSet| {
        let mut pins = real_scan_pin(&path, None, 1, "sha-first");
        if matches!(between, Between::TouchedCopy) {
            let_files_be_on_an_overlay_for_test(&mut pins);
        }
        let id = pins.pinned().next().unwrap().id;
        let plan = lower(
            &[copyup_module_for(&pins, &path, id, &offsets(3), None)],
            &pins,
            policy,
        );
        let outcome = if is_cgroup {
            prepared_pass(set, &plan, &pins)
        } else {
            set.absorb(&plan, &pins)
        };
        let gaps = outcome.gaps.iter().map(|gap| gap.subject.clone());
        gaps.collect::<Vec<_>>()
    };
    assert!(pass(&mut set).is_empty());
    // The capture holds its own copy of the file for the hooks that it set.
    let old = set.target(AttachObjectId(0)).unwrap().share();
    assert_eq!(old.check_unchanged(), Ok(true));
    // The next change gets another time.
    let wait = || std::thread::sleep(std::time::Duration::from_millis(40));
    wait();
    match between {
        Between::Restored => std::fs::write(&path, "other, longer").unwrap(),
        Between::TouchedCopy => {
            let mode = std::fs::metadata(&path).unwrap().permissions();
            std::fs::set_permissions(&path, mode).unwrap();
        }
    }
    assert_eq!(old.check_unchanged(), Ok(false));
    if matches!(between, Between::Restored) {
        wait();
        std::fs::write(&path, "first").unwrap();
    }
    let gaps = pass(&mut set);
    assert_eq!(set.len(), 6, "the file is hooked anew: {gaps:?}");
    assert_eq!(gaps, [CHANGED_SUBJECT], "the change is named");
    let new = set.target(AttachObjectId(1)).unwrap().share();
    assert_eq!(new.check_unchanged(), Ok(true), "its calls count");
    assert_eq!(old.check_unchanged(), Ok(false), "and count once");
    let module = set.modules.keys().next().unwrap().clone();
    let hooks: Vec<_> = (0..6).map(EndpointId).collect();
    for _ in 0..2 {
        // Calls that the old hooks counted can still wait for their program.
        for hook in &hooks {
            let theirs: Vec<_> = set.modules_with_member(*hook).collect();
            assert_eq!(theirs, [&module], "{hook:?}");
        }
        let now = set.module_members(&module);
        assert_eq!(now, Some(ModuleMembers::Known(&hooks[3..])));
        assert_eq!(set.memberships, 6, "what is kept is limited");
        assert!(pass(&mut set).is_empty());
        assert_eq!(set.len(), 6, "a quiet pass adds nothing");
    }
}

#[test]
fn a_library_restored_after_its_change_was_noticed_is_counted_again() {
    counted_after(Between::Restored, false);
    counted_after(Between::Restored, true);
}

#[test]
fn a_changed_copy_touched_again_is_counted_again() {
    counted_after(Between::TouchedCopy, false);
    counted_after(Between::TouchedCopy, true);
}

/// A file that got new hooks can be proven once more, by another name of it.
/// The old hooks stay out all the same, or each call would count twice.
#[test]
fn every_owner_of_a_file_learns_that_new_hooks_replace_its_own() {
    use crate::discovery::identity::FileAnswer;
    let dir = tempfile::tempdir().unwrap();
    let path = provider(&dir, "lib.so", "first");
    let pins = pass_pins(&[(&path, "sha-first")]);
    let kept = pins.retain_inventory_target(id_of(&pins, &path)).unwrap();
    let of_capture = kept.share();
    assert_eq!(of_capture.file_answer(), Ok(FileAnswer::Proven));
    assert!(!kept.is_lost());
    kept.end();
    assert_eq!(of_capture.file_answer(), Ok(FileAnswer::Changed));
}

/// R69: one file seen through two container views (the same inode under two
/// overlay device numbers) is one module: when a later pass admits the same
/// endpoints under the second view's key, each endpoint still resolves to
/// exactly one admitted module. Today the first view's record keeps its
/// membership, so a count's endpoint resolves to two modules and no row
/// takes any call ("their endpoint is shared by 2 admitted modules").
#[test]
fn one_file_under_two_overlay_numbers_keeps_one_module_per_endpoint() {
    use crate::discovery::identity::{
        ScriptedAnswer, let_files_be_on_an_overlay_for_test, let_kernel_say_for_test,
    };
    let_kernel_say_for_test(ScriptedAnswer::OneFile);
    let dir = tempfile::tempdir().unwrap();
    let lib = provider(&dir, "lib.so", "provider-bytes");
    let mut set = InventoryAttachSet::new(budget(4096));
    let policy = AdmissionPolicy::Inventory(set.budget());
    // The first pass sees the file through the first container's view.
    let mut first = view_pins(&lib, 102, 11, "sha-a");
    let_files_be_on_an_overlay_for_test(&mut first);
    let plan = lower(&[module(&first, &lib, &offsets(2))], &first, policy);
    let outcome = set.absorb(&plan, &first);
    assert!(outcome.gaps.is_empty(), "{:?}", outcome.gaps);
    // The second pass sees the same file, same bytes, through the second view.
    let mut second = view_pins(&lib, 104, 12, "sha-a");
    let_files_be_on_an_overlay_for_test(&mut second);
    let plan = lower(&[module(&second, &lib, &offsets(2))], &second, policy);
    let outcome = set.absorb(&plan, &second);
    assert!(outcome.gaps.is_empty(), "{:?}", outcome.gaps);
    for id in 0..2 {
        let members: Vec<_> = set.modules_with_member(EndpointId(id)).collect();
        assert_eq!(members.len(), 1, "endpoint {id} is in {members:?}");
    }
}

/// One file first held, then reported by a scan, is one entry before and
/// after: `reported` is a fact of the entry that turns true, not a second
/// name beside the held-only key. Two entries would split the counts (two
/// module records for one file), the membership (every endpoint in two
/// modules), the single-owner verdict (two keys name two owners) and the
/// witness (a count's endpoint resolves to two admitted modules).
#[test]
fn a_file_first_held_then_reported_has_one_entry() {
    let dir = tempfile::tempdir().unwrap();
    let lib = provider(&dir, "lib.so", "provider-bytes");
    let mut set = InventoryAttachSet::new(budget(4096));
    let policy = AdmissionPolicy::Inventory(set.budget());
    // The first pass holds the file with no scan rendering yet.
    let held = held_pins(&lib, "sha-a");
    let hid = id_of(&held, &lib);
    assert!(!held.was_reported(hid), "the first pass holds only");
    let plan = lower(&[module(&held, &lib, &offsets(2))], &held, policy);
    let outcome = set.absorb(&plan, &held);
    assert!(outcome.gaps.is_empty(), "{:?}", outcome.gaps);
    assert_eq!(set.module_records(), 1, "one entry while held");
    assert_eq!(set.module_endpoints(&key_in(&held, &lib)), Some(2));
    // The second pass reports the same file, same bytes, same identity.
    let scan = pass_pins(&[(&lib, "sha-a")]);
    let sid = id_of(&scan, &lib);
    assert!(scan.was_reported(sid), "the second pass reports");
    assert_eq!(
        scan.summary(sid).unwrap().identity,
        held.summary(hid).unwrap().identity,
        "one file keeps its identity"
    );
    let plan = lower(&[module(&scan, &lib, &offsets(2))], &scan, policy);
    let outcome = set.absorb(&plan, &scan);
    assert!(outcome.gaps.is_empty(), "{:?}", outcome.gaps);
    assert_eq!(outcome.verdicts.len(), 1, "{:?}", outcome.verdicts);
    assert_eq!(set.module_records(), 1, "one entry once reported");
    assert_eq!(set.len(), 2, "the scan pass reuses the held endpoints");
    let key = key_in(&scan, &lib);
    assert_eq!(set.module_endpoints(&key), Some(2), "same counts");
    assert_eq!(
        set.module_members(&key),
        Some(ModuleMembers::Known(&[EndpointId(0), EndpointId(1)])),
        "same membership"
    );
    for id in 0..2 {
        let members: Vec<_> = set.modules_with_member(EndpointId(id)).collect();
        assert_eq!(members.len(), 1, "endpoint {id} is in {members:?}");
    }
    let object = set.endpoint(EndpointId(0)).unwrap().object;
    assert!(set.had_one_owner(object), "one file has one owner");
}
