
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
    // its own object, never blocked by `a`'s changed mark.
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
    assert_eq!(set.len(), 5);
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

/// Keymeta Task 7 (spec §17.7, control): an opted-in set
/// recognizes info functions exactly as before — clean slots
/// take kinds, aliased slots stay usage and count the gap.
#[test]
fn absorb_with_info_capture_recognizes_info_endpoints() {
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
