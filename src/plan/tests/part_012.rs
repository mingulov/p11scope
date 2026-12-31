
/// The first table's three fresh keys already fail, but the whole group
/// wants five: aliases/views/overlap dedup, equal offsets on distinct
/// objects stay distinct, and another admitted module's key costs no slot.
#[test]
fn whole_module_demand_unions_later_tables_views_aliases_and_shared_targets() {
    let existing = provider_with_tables(201, "/opt/existing.so", 1, MAX_SLOTS as usize - 2, true);
    // Heuristic: class orders the corroborated crowder first at any
    // width, so the demand union is what the refusal reports.
    let mut refused = provider_with_tables(202, "/opt/refused.so", 2, 4, false);
    replace_table_targets(
        &mut refused,
        0,
        &[
            ("C_Sign", 202, 0x10),
            ("C_Sign", 202, 0x20),
            ("C_Sign", 202, 0x30),
            ("C_Sign", 201, 0),
        ],
    );
    replace_table_targets(
        &mut refused,
        1,
        &[
            ("C_Sign", 202, 0x30),
            ("C_Sign", 202, 0x40),
            ("C_Verify", 202, 0x40),
            ("C_Sign", 203, 0x40),
        ],
    );
    let mut repeated_view = refused.clone();
    repeated_view.scanned.view = ProcessViewId::for_test(99);
    let plan = scoped_plan(&[refused, repeated_view, existing], AdmissionScope::Shared);

    assert_eq!(plan.slots.len(), MAX_SLOTS as usize - 2);
    assert_eq!(plan.modules.len(), 1, "no refused prefix or duplicate view");
    assert_eq!(plan.modules_skipped.len(), 1);
    let refusal = refusal_of(&plan, "/opt/refused.so").unwrap();
    assert!(
        refusal.reason.starts_with("module needs 5 more;"),
        "{refusal:?}"
    );
}

#[test]
fn whole_module_demand_preserves_the_shared_reserve() {
    let reserve = shared_scope_reserve(MAX_SLOTS as usize);
    let open = MAX_SLOTS as usize - reserve;
    let existing = provider_with_tables(211, "/opt/existing.so", 1, open - 2, false);
    let refused = provider_with_tables(212, "/opt/refused.so", 2, 3, false);
    let plan = scoped_plan(&[existing, refused], AdmissionScope::Shared);

    assert_eq!(plan.slots.len(), open - 2);
    let refusal = refusal_of(&plan, "/opt/refused.so").unwrap();
    assert!(
        refusal.reason.starts_with("module needs 6 more;"),
        "{refusal:?}"
    );
    assert!(
        refusal.reason.contains(&format!("{reserve} are reserved")),
        "{refusal:?}"
    );
}

/// Broad admission requires the scan union too, even when a manifest
/// subset has already failed before any scan-table demand is considered.
#[test]
fn whole_module_demand_unions_scan_after_an_early_manifest_refusal() {
    let mut scan = provider_with_tables(42, "/opt/p11.so", 2, 3, false);
    replace_table_targets(
        &mut scan,
        0,
        &[
            ("C_Sign", 42, 0),
            ("C_Sign", 42, 0x100000),
            ("C_Verify", 42, 0x100008),
        ],
    );
    replace_table_targets(
        &mut scan,
        1,
        &[
            ("C_Sign", 42, 0x100008),
            ("C_Sign", 42, 0x100010),
            ("C_Verify", 42, 0),
        ],
    );
    let manifest = manifest_with(
        (0..=MAX_SLOTS)
            .map(|index| resolved("C_Sign", u64::from(index) * 8))
            .collect(),
    );
    let plan = build_from_sources_with(
        &[scan],
        &[manifest],
        &[],
        |key, _| u32::try_from(key.inode).ok().map(PinnedObjectId),
        |_, _| true,
        None,
        None,
        ExistingAllocation {
            slots: 0,
            active: &BTreeMap::new(),
            revivable: &BTreeMap::new(),
            retired_keys: &BTreeMap::new(),
            retired_slots: &BTreeSet::new(),
            prior_slots: &[],
            prior_identities: &BTreeMap::new(),
            owned: &BTreeMap::new(),
            first_plan: None,
            first_plan_had_provider: false,
        },
        true,
        AdmissionPolicy::detailed(),
        AdmissionScope::Named,
        false,
    );

    assert!(plan.slots.is_empty() && plan.modules.is_empty());
    assert_eq!(plan.modules_skipped.len(), 1);
    assert!(
        plan.modules_skipped[0]
            .reason
            .starts_with(&format!("module needs {} more;", MAX_SLOTS + 4)),
        "{:?}",
        plan.modules_skipped
    );
}

#[test]
fn whole_module_demand_excludes_scan_targets_without_a_valid_table() {
    let existing = provider_with_tables(221, "/opt/existing.so", 1, MAX_SLOTS as usize - 2, true);
    // Heuristic: class orders the corroborated crowder first at any
    // width, so the demand union is what the refusal reports.
    let refused = provider_with_tables(222, "/opt/refused.so", 2, 3, false);
    // A target without a table is an export place (decision 154): it is
    // built, so it is part of the demand. One naming a table the scan does
    // not have is never built and never asked for.
    let mut lowered = lower_scanned(&refused);
    for (table, offset) in [(None, 0x9000), (Some(2), 0xa000)] {
        let mut stray = lower_scanned(&refused).targets.remove(0);
        stray.table = table;
        stray.file_offset = offset;
        lowered.targets.push(stray);
    }
    lowered.entries_seen = lowered.targets.len();
    let plan = merge(
        vec![lower_scanned(&existing), lowered],
        0,
        "absent".into(),
        &BTreeMap::new(),
        ExistingAllocation {
            slots: 0,
            active: &BTreeMap::new(),
            revivable: &BTreeMap::new(),
            retired_keys: &BTreeMap::new(),
            retired_slots: &BTreeSet::new(),
            prior_slots: &[],
            prior_identities: &BTreeMap::new(),
            owned: &BTreeMap::new(),
            first_plan: None,
            first_plan_had_provider: false,
        },
        false,
        AdmissionPolicy::detailed(),
        AdmissionScope::Shared,
        false,
    );

    let refusal = refusal_of(&plan, "/opt/refused.so").unwrap();
    assert!(
        refusal.reason.starts_with("module needs 7 more;"),
        "{refusal:?}"
    );
    assert_eq!(plan.slots.len(), MAX_SLOTS as usize - 2);
}

#[test]
fn whole_module_demand_keeps_named_heuristic_subset_reporting() {
    let existing = provider_with_tables(231, "/opt/existing.so", 1, MAX_SLOTS as usize - 2, false);
    // Four tables stay a heuristic object (five would be a closure array,
    // decided whole): the K4 prefix and spill below are the heuristic rule.
    let refused = provider_with_tables(232, "/opt/refused.so", 4, 3, false);
    let named = scoped_plan(&[existing, refused.clone()], AdmissionScope::Named);
    let refusal = refusal_of(&named, "/opt/refused.so").unwrap();
    assert!(
        refusal.reason.starts_with("module needs 3 more;"),
        "{refusal:?}"
    );
    assert_eq!(named.slots.len(), MAX_SLOTS as usize - 2);

    let prefix = scoped_plan(std::slice::from_ref(&refused), AdmissionScope::Named);
    assert_eq!(
        prefix.slots.len(),
        12,
        "K4 admits its strongest four tables"
    );
    assert_eq!(prefix.uncorroborated_candidates, 0);
    assert!(prefix.modules_skipped.is_empty());

    // A heuristic object still takes a strongest-prefix subset with spill
    // when the budget, not the cap, runs out.
    let cramped = provider_with_tables(233, "/opt/cramped.so", 1, MAX_SLOTS as usize - 4, false);
    let subset = scoped_plan(&[cramped, refused], AdmissionScope::Named);
    assert_eq!(subset.slots.len(), MAX_SLOTS as usize - 1);
    assert_eq!(subset.uncorroborated_candidates, 3);
    assert!(subset.modules_skipped.is_empty());
}

/// Retired keys cost fresh lifetime slots if they reappear. A failed
/// growth keeps all old physical IDs and reports its nine-key union once.
#[test]
fn whole_module_demand_preserves_growth_and_retired_occupancy() {
    let existing = provider_with_tables(241, "/opt/existing.so", 1, MAX_SLOTS as usize - 12, true);
    let owner = provider_with_tables(242, "/opt/grown.so", 2, 2, true);
    let ended = provider_with_tables(243, "/opt/ended.so", 1, 4, true);
    let mut plan = scoped_plan(
        &[existing.clone(), owner.clone(), ended],
        AdmissionScope::Shared,
    );
    let without_ended = plan.rebuild_from_sources(
        &[existing.clone(), owner.clone()],
        &[],
        &PinnedObjects::empty(),
    );
    assert_eq!(plan.extend_exact(without_ended).unwrap().retire.len(), 4);
    let previous = plan.slots.clone();
    let mut grown = owner;
    replace_table_targets(
        &mut grown,
        0,
        &[
            ("C_Sign", 242, 0),
            ("C_Sign", 242, 8),
            ("C_Sign", 242, 0x10000),
            ("C_Sign", 242, 0x10008),
            ("C_Sign", 242, 0x10010),
            ("C_Sign", 242, 0x10018),
            ("C_Sign", 242, 0x10020),
        ],
    );
    replace_table_targets(
        &mut grown,
        1,
        &[
            ("C_Sign", 242, 16),
            ("C_Sign", 242, 24),
            ("C_Sign", 242, 0x10020),
            ("C_Sign", 242, 0x20000),
            ("C_Verify", 242, 0x20000),
            ("C_Sign", 242, 0x20008),
            ("C_Sign", 242, 0x20010),
            ("C_Sign", 241, 0),
            ("C_Sign", 243, 0),
        ],
    );

    for _ in 0..2 {
        let rebuilt = plan.rebuild_from_sources(
            &[existing.clone(), grown.clone()],
            &[],
            &PinnedObjects::empty(),
        );
        assert_eq!(rebuilt.modules_skipped.len(), 1);
        let omission = refusal_of(&rebuilt, "/opt/grown.so").unwrap();
        assert!(
            omission.reason.starts_with("admitted module needs 9 more;"),
            "{omission:?}"
        );
        assert!(omission.reason.contains("4 retired"), "{omission:?}");
        assert!(
            omission.reason.contains("kept its 4 attached endpoints"),
            "{omission:?}"
        );
        let delta = plan.extend_exact(rebuilt).unwrap();
        assert!(delta.new.is_empty() && delta.replace.is_empty() && delta.retire.is_empty());
        assert_eq!(plan.slots, previous, "no old identity or decoder changes");
        assert_eq!(plan.active_slot_count(), MAX_SLOTS as usize - 8);
        assert_eq!(
            plan.refused_modules().count(),
            1,
            "one omission across retries"
        );
    }
}

const P11_KIT: &str = "/usr/lib/x86_64-linux-gnu/libp11-kit.so.0.4.8";
const TRUST: &str = "/usr/lib/x86_64-linux-gnu/pkcs11/p11-kit-trust.so";
const SOFTHSM: &str = "/usr/lib/softhsm/libsofthsm2.so";

/// GT-5, the stock-desktop shape: an ambient `libp11-kit` decoding 64
/// closure tables, ambient `p11-kit-trust`, and the SoftHSM2 the workload
/// uses, all heuristic. Both scopes admit both single-table providers in
/// every discovery order. PA-5 C1, extended to shared scope by JK-22a:
/// the late-start closure takes a reserve-capped prefix immediately in
/// both scopes.
#[test]
fn shared_scope_admits_single_table_providers_ahead_of_a_proxy_closure_array() {
    let p11_kit = provider_with_tables(31, P11_KIT, 64, 103, false);
    let trust = provider_with_tables(32, TRUST, 1, 68, false);
    let softhsm = provider_with_tables(33, SOFTHSM, 1, 68, false);
    // 136 in use: default stops 2 tables short of the reserve, wide
    // stops at the K4 per-object cap.
    let tables = if cfg!(feature = "wide-detailed-2112") {
        4
    } else {
        2
    };

    let mixed = [p11_kit.clone(), trust.clone(), softhsm.clone()];
    let named = scoped_plan(&mixed, AdmissionScope::Named);
    assert_eq!(named.admission_scope(), AdmissionScope::Named);
    assert_eq!(slots_of(&named, 32), 68, "named scope admits p11-kit-trust");
    assert_eq!(slots_of(&named, 33), 68, "named scope admits SoftHSM");
    assert_eq!(
        slots_of(&named, 31),
        0,
        "published-only after providers ({tables} tables unused)"
    );
    let named_refusal = refusal_of(&named, P11_KIT).expect("gap reported");
    assert!(
        is_closure_awaiting_publication(&named_refusal.reason),
        "{}",
        named_refusal.reason
    );

    let orders = [
        [&p11_kit, &trust, &softhsm],
        [&p11_kit, &softhsm, &trust],
        [&trust, &p11_kit, &softhsm],
        [&trust, &softhsm, &p11_kit],
        [&softhsm, &p11_kit, &trust],
        [&softhsm, &trust, &p11_kit],
    ];
    for order in orders {
        let modules: Vec<_> = order.into_iter().cloned().collect();
        let shared = scoped_plan(&modules, AdmissionScope::Shared);
        let label: Vec<_> = modules.iter().map(|module| module.object.0).collect();

        assert_eq!(shared.admission_scope(), AdmissionScope::Shared);
        assert_eq!(
            slots_of(&shared, 33),
            68,
            "SoftHSM admitted whole: {label:?}"
        );
        assert_eq!(
            slots_of(&shared, 32),
            68,
            "p11-kit-trust admitted: {label:?}"
        );
        // Route A: shared scope is published-only too — the closure
        // takes no slots in any discovery order, even after settling.
        assert_eq!(
            slots_of(&shared, 31),
            0,
            "shared closure published-only ({tables} unused): {label:?}"
        );
        let refusal = refusal_of(&shared, P11_KIT).expect("gap reported");
        assert!(
            is_closure_awaiting_publication(&refusal.reason),
            "{:?}",
            refusal.reason
        );
        let settled = shared.rebuild_from_sources(&modules, &[], &PinnedObjects::empty());
        assert_eq!(
            slots_of(&settled, 31),
            0,
            "shared closure stays published-only: {label:?}"
        );
        assert!(
            refusal_of(&settled, P11_KIT)
                .is_some_and(|gap| is_closure_awaiting_publication(&gap.reason)),
            "still awaiting publication: {label:?}"
        );
    }
}

/// Route A: shared scope admits only published tables for a
/// late-start closure array. Backends attach exactly as before; the
/// unpublished layer carries the awaiting-publication gap.
#[test]
fn shared_scope_keeps_late_start_closure_published_only_behind_backends() {
    let p11_kit = provider_with_tables(31, P11_KIT, 64, 103, false);
    let trust = provider_with_tables(32, TRUST, 1, 68, false);
    let softhsm = provider_with_tables(33, SOFTHSM, 1, 68, false);
    let mixed = [p11_kit, trust, softhsm];
    let shared = scoped_plan(&mixed, AdmissionScope::Shared);
    // 136 in use: default stops 2 tables short of the reserve, wide
    // stops at the K4 per-object cap — the same prefix named scope
    // admits under each profile.
    let tables = if cfg!(feature = "wide-detailed-2112") {
        4
    } else {
        2
    };

    assert_eq!(shared.admission_scope(), AdmissionScope::Shared);
    assert_eq!(slots_of(&shared, 32), 68, "p11-kit-trust admitted whole");
    assert_eq!(slots_of(&shared, 33), 68, "SoftHSM admitted whole");
    assert_eq!(
        slots_of(&shared, 31),
        0,
        "shared closure published-only ({tables} tables unused)"
    );
    let refusal = refusal_of(&shared, P11_KIT).expect("gap reported");
    assert!(
        is_closure_awaiting_publication(&refusal.reason),
        "{}",
        refusal.reason
    );
}

/// Healthy twin: a shared-scope closure array whose complete target
/// union fits one standard function list is still admitted whole
/// beside a provider, with no gap — the bounded whole (unnamed,
/// already-loaded, no provider loss ahead).
#[test]
fn shared_scope_admits_a_small_closure_array_whole_beside_a_provider() {
    let family = provider_with_tables(41, "/opt/small-closure.so", 5, 3, false);
    let sidecar = provider_with_tables(42, "/opt/sidecar.so", 1, 68, false);
    let shared = scoped_plan(&[family, sidecar], AdmissionScope::Shared);

    assert_eq!(slots_of(&shared, 42), 68, "provider admitted first");
    assert_eq!(
        slots_of(&shared, 41),
        15,
        "closure admitted whole, not a prefix"
    );
    assert_eq!(shared.uncorroborated_candidates, 0);
    assert!(
        shared.modules_skipped.is_empty(),
        "whole admission carries no gap: {:?}",
        shared.modules_skipped
    );
}

/// Named scope defers a proxy closure array behind real providers: a
/// heuristic backend admitted in every discovery order, and the
/// Detailed closure attaches only published tables (none here).
#[test]
fn named_scope_admits_a_heuristic_provider_ahead_of_a_proxy_closure_array() {
    let p11_kit = provider_with_tables(31, P11_KIT, 64, 103, false);
    let trust = provider_with_tables(32, TRUST, 1, 68, false);
    for modules in [&[p11_kit.clone(), trust.clone()], &[trust, p11_kit]] {
        let named = scoped_plan(modules, AdmissionScope::Named);
        let label: Vec<_> = modules.iter().map(|module| module.object.0).collect();

        assert_eq!(named.admission_scope(), AdmissionScope::Named);
        assert_eq!(
            slots_of(&named, 32),
            68,
            "the backend is admitted: {label:?}"
        );
        assert_eq!(
            slots_of(&named, 31),
            0,
            "published-only after the backend: {label:?}"
        );
        let refusal = refusal_of(&named, P11_KIT).expect("gap reported");
        assert!(
            is_closure_awaiting_publication(&refusal.reason),
            "{}",
            refusal.reason
        );
        assert_eq!(
            named.uncorroborated_candidates, 64,
            "every unpublished template is evidence, never slots: {label:?}"
        );
    }
}

/// The corroborated twin: a backend with publication evidence is admitted
/// ahead of the closure array too, in every discovery order; the
/// Detailed closure attaches only published tables (none here).
#[test]
fn named_scope_admits_a_corroborated_provider_ahead_of_a_proxy_closure_array() {
    let p11_kit = provider_with_tables(31, P11_KIT, 64, 103, false);
    let trust = provider_with_tables(32, TRUST, 1, 68, true);
    for modules in [&[p11_kit.clone(), trust.clone()], &[trust, p11_kit]] {
        let named = scoped_plan(modules, AdmissionScope::Named);
        let label: Vec<_> = modules.iter().map(|module| module.object.0).collect();

        assert_eq!(slots_of(&named, 32), 68, "corroborated backend: {label:?}");
        assert_eq!(
            slots_of(&named, 31),
            0,
            "published-only after the backend: {label:?}"
        );
        let refusal = refusal_of(&named, P11_KIT).expect("gap: {label:?}");
        assert!(
            is_closure_awaiting_publication(&refusal.reason),
            "{}",
            refusal.reason
        );
    }
}

/// The live `trust list` shape: the closure family, p11-kit-trust and
/// SoftHSM, all heuristic. Both backends are admitted in every discovery
/// order; the Detailed closure attaches only published tables (none
/// here), so it takes no room beside them.
#[test]
fn named_scope_admits_both_backends_ahead_of_a_proxy_closure_array() {
    let p11_kit = provider_with_tables(31, P11_KIT, 64, 103, false);
    let trust = provider_with_tables(32, TRUST, 1, 68, false);
    let softhsm = provider_with_tables(33, SOFTHSM, 1, 68, false);
    let orders = [
        [&p11_kit, &trust, &softhsm],
        [&p11_kit, &softhsm, &trust],
        [&trust, &p11_kit, &softhsm],
        [&trust, &softhsm, &p11_kit],
        [&softhsm, &p11_kit, &trust],
        [&softhsm, &trust, &p11_kit],
    ];
    for order in orders {
        let modules: Vec<_> = order.into_iter().cloned().collect();
        let named = scoped_plan(&modules, AdmissionScope::Named);
        let label: Vec<_> = modules.iter().map(|module| module.object.0).collect();

        assert_eq!(slots_of(&named, 32), 68, "p11-kit-trust: {label:?}");
        assert_eq!(slots_of(&named, 33), 68, "SoftHSM: {label:?}");
        assert_eq!(
            slots_of(&named, 31),
            0,
            "published-only after backends: {label:?}"
        );
        assert_eq!(named.modules_skipped.len(), 1, "{label:?}");
        let refusal = refusal_of(&named, P11_KIT).expect("gap: {label:?}");
        assert!(
            is_closure_awaiting_publication(&refusal.reason),
            "{}",
            refusal.reason
        );
    }
}

/// Route A (publication-driven admission): a Detailed forwarding
/// layer attaches only the tables a live return actually published,
/// in every scope and arrival order. Unpublished templates take no
/// slots and never crowd out the backend beside them; the layer
/// reads as awaiting publication, never as a prefix or whole.
#[test]
fn detailed_closure_array_attaches_only_published_tables() {
    let backend = provider_with_tables(32, TRUST, 1, 68, false);
    for scope in [AdmissionScope::Named, AdmissionScope::Shared] {
        let unpublished = provider_with_tables(31, P11_KIT, 64, 103, false);
        let plan = scoped_plan(&[unpublished, backend.clone()], scope);
        assert_eq!(slots_of(&plan, 32), 68, "backend whole: {scope:?}");
        assert_eq!(slots_of(&plan, 31), 0, "no heuristic slots: {scope:?}");
        let refusal = refusal_of(&plan, P11_KIT).expect("named gap: {scope:?}");
        assert!(
            is_closure_awaiting_publication(&refusal.reason),
            "awaiting publication, not a prefix: {}",
            refusal.reason
        );
    }
    // One published table attaches exactly its own endpoints; the
    // other 63 templates stay unattached.
    let mut published = provider_with_tables(31, P11_KIT, 64, 3, false);
    published.scanned.tables[0].live_return = true;
    let plan = scoped_plan(&[published, backend], AdmissionScope::Named);
    assert_eq!(slots_of(&plan, 32), 68, "backend whole beside published");
    assert_eq!(slots_of(&plan, 31), 3, "only the published table attaches");
}

/// A small closure family is still a closure array — five lookalike
/// tables never take a strongest-four prefix — but whole admission
/// needs a provider beside it in the first plan (PA-9/C1): alone it is
/// refused whole even though it would fit, beside a provider it is
/// admitted whole.
#[test]
fn named_scope_admits_a_small_closure_array_whole_only_beside_a_provider() {
    let family = provider_with_tables(41, "/opt/small-closure.so", 5, 3, false);
    let sidecar = provider_with_tables(42, "/opt/sidecar.so", 1, 68, false);

    let alone = scoped_plan(std::slice::from_ref(&family), AdmissionScope::Named);
    assert_eq!(slots_of(&alone, 41), 0, "alone takes no whole, no prefix");
    assert!(
        refusal_of(&alone, "/opt/small-closure.so").is_some(),
        "alone is refused whole, never silent: {:?}",
        alone.modules_skipped
    );

    let beside = scoped_plan(&[family, sidecar], AdmissionScope::Named);
    assert_eq!(slots_of(&beside, 42), 68, "provider admitted first");
    assert_eq!(slots_of(&beside, 41), 15, "admitted whole, not a K4 prefix");
    assert_eq!(beside.uncorroborated_candidates, 0);
    assert!(beside.modules_skipped.is_empty());
}

/// Bounded-whole ceiling twin: a 105-target unnamed layer beside a
/// provider is one target over a standard function list, so it stays
/// published-only (awaiting publication) instead of admitting whole.
#[test]
fn named_scope_keeps_105_target_closure_published_only_beside_a_provider() {
    let family = provider_with_tables(41, "/opt/small-closure.so", 5, 21, false);
    let sidecar = provider_with_tables(42, "/opt/sidecar.so", 1, 68, false);
    let beside = scoped_plan(&[family, sidecar], AdmissionScope::Named);

    assert_eq!(slots_of(&beside, 42), 68, "provider admitted first");
    assert_eq!(
        slots_of(&beside, 41),
        0,
        "105 targets exceed the bounded whole"
    );
    assert_eq!(beside.uncorroborated_candidates, 5);
    let refusal = refusal_of(&beside, "/opt/small-closure.so").expect("gap reported");
    assert!(
        is_closure_awaiting_publication(&refusal.reason),
        "{}",
        refusal.reason
    );
}

/// Bounded-whole loss twin: a fitting unnamed layer behind a refused
/// provider admits nothing whole — a provider loss ahead blocks the
/// bounded whole like it blocks the prefix.
#[test]
fn named_scope_refuses_small_closure_whole_when_a_provider_is_refused() {
    let filled = MAX_SLOTS as usize - 135;
    let filler = provider_with_tables(50, "/opt/filler.so", 1, filled, true);
    let trust = provider_with_tables(32, TRUST, 1, 68, false);
    let crowded = provider_with_tables(33, SOFTHSM, 1, 68, false);
    let family = provider_with_tables(41, "/opt/small-closure.so", 5, 3, false);
    let modules = [filler, trust, crowded, family];
    let named = scoped_plan(&modules, AdmissionScope::Named);

    assert_eq!(slots_of(&named, 50), filled);
    assert_eq!(slots_of(&named, 32), 68);
    assert_eq!(slots_of(&named, 33), 0, "provider crowded out");
    assert_eq!(slots_of(&named, 41), 0, "no whole behind a loss");
    assert!(refusal_of(&named, SOFTHSM).is_some());
    let refusal = refusal_of(&named, "/opt/small-closure.so").expect("closure gap reported");
    assert!(
        is_closure_awaiting_publication(&refusal.reason),
        "published-only behind a refused provider: {}",
        refusal.reason
    );
    assert!(
        !refusal.reason.contains("--module"),
        "published-only refusal names no module remedy: {}",
        refusal.reason
    );
}

/// Part 0: a closure array is refused whole when a real provider was
/// refused ahead of it — leftover room goes to providers first, and a
/// prefix behind a loss would hide the crowding. (Closure-alone prefix
/// is pinned by `named_scope_admits_closure_prefix_when_no_provider_competes`.)
#[test]
fn named_scope_refuses_closure_whole_when_a_provider_is_refused() {
    let filled = MAX_SLOTS as usize - 135;
    let filler = provider_with_tables(50, "/opt/filler.so", 1, filled, true);
    let trust = provider_with_tables(32, TRUST, 1, 68, false);
    let crowded = provider_with_tables(33, SOFTHSM, 1, 68, false);
    let p11_kit = provider_with_tables(31, P11_KIT, 64, 103, false);
    let modules = [filler, trust, crowded, p11_kit];
    let named = scoped_plan(&modules, AdmissionScope::Named);

    assert_eq!(slots_of(&named, 50), filled);
    assert_eq!(slots_of(&named, 32), 68);
    assert_eq!(slots_of(&named, 33), 0, "provider crowded out");
    assert_eq!(slots_of(&named, 31), 0, "no prefix behind a loss");
    assert!(refusal_of(&named, SOFTHSM).is_some());
    let refusal = refusal_of(&named, P11_KIT).expect("closure gap reported");
    assert!(
        is_closure_awaiting_publication(&refusal.reason),
        "published-only beside a refused provider: {}",
        refusal.reason
    );
    assert!(
        !refusal.reason.contains("--module"),
        "published-only refusal names no module remedy: {}",
        refusal.reason
    );
}

/// F1 quiescence plus reserve, the reviewer's two-step rebuild: a
/// closure-first pass, then `[closure, trust, softhsm]`. Both backends
/// are admitted in every provider order; the closure alone in the first
/// plan takes no prefix (PA-9/C1), so nothing is held against them.
#[test]
fn closure_first_rebuild_admits_both_backends_in_every_provider_order() {
    let p11_kit = provider_with_tables(31, P11_KIT, 64, 103, false);
    let trust = provider_with_tables(32, TRUST, 1, 68, false);
    let softhsm = provider_with_tables(33, SOFTHSM, 1, 68, false);
    let first = scoped_plan(std::slice::from_ref(&p11_kit), AdmissionScope::Named);
    assert_eq!(slots_of(&first, 31), 0, "closure alone takes no prefix");
    let orders = [
        [&p11_kit, &trust, &softhsm],
        [&p11_kit, &softhsm, &trust],
        [&trust, &p11_kit, &softhsm],
        [&trust, &softhsm, &p11_kit],
        [&softhsm, &p11_kit, &trust],
        [&softhsm, &trust, &p11_kit],
    ];
    for order in orders {
        let modules: Vec<_> = order.into_iter().cloned().collect();
        let rebuilt = first.rebuild_from_sources(&modules, &[], &PinnedObjects::empty());
        let label: Vec<_> = modules.iter().map(|module| module.object.0).collect();

        assert_eq!(slots_of(&rebuilt, 32), 68, "p11-kit-trust: {label:?}");
        assert_eq!(slots_of(&rebuilt, 33), 68, "SoftHSM: {label:?}");
        assert_eq!(
            slots_of(&rebuilt, 31),
            0,
            "closure alone in the first plan never prefixes: {label:?}"
        );
        assert!(
            refusal_of(&rebuilt, P11_KIT).is_some(),
            "closure refused whole, never silent: {label:?}"
        );
    }
}

/// Route A: a Detailed closure takes no slots at all (published-only),
/// so a provider arriving later always fits beside it.
#[test]
fn published_only_closure_leaves_room_for_a_later_provider() {
    let p11_kit = provider_with_tables(31, P11_KIT, 64, 103, false);
    let trust = provider_with_tables(32, TRUST, 1, 68, false);
    let softhsm = provider_with_tables(33, SOFTHSM, 1, 68, false);
    let first = scoped_plan(&[p11_kit.clone(), trust.clone()], AdmissionScope::Named);

    assert_eq!(slots_of(&first, 32), 68, "provider admitted first");
    assert_eq!(slots_of(&first, 31), 0, "published-only takes no slots");
    let refusal = refusal_of(&first, P11_KIT).expect("gap reported");
    assert!(
        is_closure_awaiting_publication(&refusal.reason),
        "{}",
        refusal.reason
    );

    let rebuilt =
        first.rebuild_from_sources(&[p11_kit, trust, softhsm], &[], &PinnedObjects::empty());
    assert_eq!(slots_of(&rebuilt, 33), 68, "later provider fits");
    assert_eq!(slots_of(&rebuilt, 31), 0, "still published-only");
}

/// PA-5 C1: a mid-capture closure never takes a heuristic prefix, even
/// after the set settles. The provider is admitted at once; the closure
/// stays refused whole (no published tables here), never silent.
#[test]
fn closure_waits_one_pass_while_providers_are_still_arriving() {
    let p11_kit = provider_with_tables(31, P11_KIT, 64, 103, false);
    let trust = provider_with_tables(32, TRUST, 1, 68, false);
    let empty = scoped_plan(&[], AdmissionScope::Named);
    let arriving = empty.rebuild_from_sources(
        &[p11_kit.clone(), trust.clone()],
        &[],
        &PinnedObjects::empty(),
    );

    assert_eq!(slots_of(&arriving, 32), 68, "new provider admitted at once");
    assert_eq!(
        slots_of(&arriving, 31),
        0,
        "mid-capture closure takes no prefix"
    );
    assert!(
        refusal_of(&arriving, P11_KIT).is_some(),
        "closure refused whole, never silent"
    );

    let settled = arriving.rebuild_from_sources(&[p11_kit, trust], &[], &PinnedObjects::empty());
    assert_eq!(slots_of(&settled, 32), 68);
    assert_eq!(
        slots_of(&settled, 31),
        0,
        "mid-capture closure never prefixes, even settled"
    );
    assert!(
        refusal_of(&settled, P11_KIT).is_some(),
        "whole refusal persists, never a prefix"
    );
}

/// Route A: with no prefix taking room, a later provider that fits
/// beside the first is admitted — the crowding the prefix caused is
/// gone, and the closure still takes nothing.
#[test]
fn later_provider_fits_beside_published_only_closure() {
    let p11_kit = provider_with_tables(31, P11_KIT, 64, 103, false);
    let small = provider_with_tables(32, "/opt/small.so", 1, 68, false);
    let big = provider_with_tables(33, "/opt/big.so", 1, 250, false);
    let first = scoped_plan(&[p11_kit.clone(), small.clone()], AdmissionScope::Named);
    assert_eq!(slots_of(&first, 32), 68, "provider admitted first");
    assert_eq!(slots_of(&first, 31), 0, "published-only immediate");
    let rebuilt = first.rebuild_from_sources(&[p11_kit, small, big], &[], &PinnedObjects::empty());

    assert_eq!(slots_of(&rebuilt, 33), 250, "later provider now fits");
    assert_eq!(slots_of(&rebuilt, 31), 0, "closure still takes nothing");
}

/// Route A: only the publication-authorized table of a closure
/// attaches; its heuristic templates are counted as uncorroborated
/// evidence, never slots. No prefix partial is reported — but an
/// already-loaded unnamed layer that spills unpublished templates
/// names its covered tables as a published-only partial, never
/// silent: templates handed out before the capture started can
/// still be called.
#[test]
fn closure_attaches_only_its_authorized_table_with_published_only_partial() {
    let filler = provider_with_tables(50, "/opt/filler.so", 1, 200, true);
    let mut closure = provider_with_tables(31, P11_KIT, 65, 68, false);
    closure.scanned.tables[64].live_return = true;
    let first = scoped_plan(&[filler, closure], AdmissionScope::Named);

    assert_eq!(slots_of(&first, 50), 200);
    assert_eq!(slots_of(&first, 31), 68, "only the authorized table");
    assert_eq!(
        first.uncorroborated_candidates, 64,
        "64 heuristic templates are evidence only"
    );
    let partial = refusal_of(&first, P11_KIT).expect("published-only partial reported");
    assert!(
        partial.reason.contains("1 of 65 template tables attached")
            && partial
                .reason
                .contains("calls through the others are not counted"),
        "{}",
        partial.reason
    );
    assert!(
        is_closure_array_prefix(&partial.reason),
        "partial renders partially covered: {}",
        partial.reason
    );
}

/// Route A: an authorized table attaches while every heuristic
/// template stays evidence only. An already-loaded unnamed layer
/// reports its covered table ("1 of 65"), never a "0 of M"
/// partial: a pass that attaches nothing refuses whole instead.
#[test]
fn published_only_closure_never_reports_zero_of_m_as_partial() {
    use crate::discovery::scan::{ScannedEntry, ScannedTable};

    let filler = provider_with_tables(50, "/opt/filler.so", 1, 250, true);
    // 64 heuristic templates too big to fit beside the filler under
    // either ceiling, plus one authorized table that still fits.
    let mut closure = provider_with_tables(31, P11_KIT, 64, 200, false);
    let key = scanned_key(PinnedObjectId(31));
    closure.scanned.tables.push(ScannedTable {
        version: (2, 40),
        walk: "full",
        entries: (0..68)
            .map(|entry| ScannedEntry {
                name: "C_Sign",
                object: key,
                object_path: P11_KIT.into(),
                file_offset: ((64 * 200 + entry) * 8) as u64,
            })
            .collect(),
        null_entries: vec![],
        unpinned: vec![],
        address: 0x10_0000 + 64 * 0x1000,
        file_offset: Some(64 * 0x1000),
        live_return: true,
        manifest_supported: false,
        extension_impossible: false,
    });
    closure.entry_objects.push(vec![closure.object; 68]);
    closure.forward_verified.push(vec![false; 68]);
    let first = scoped_plan(&[filler, closure], AdmissionScope::Named);

    assert_eq!(slots_of(&first, 50), 250);
    assert_eq!(
        slots_of(&first, 31),
        68,
        "only the authorized table attaches"
    );
    let partial = refusal_of(&first, P11_KIT).expect("published-only partial reported");
    assert!(
        partial.reason.contains("1 of 65 template tables attached")
            && partial
                .reason
                .contains("calls through the others are not counted"),
        "{}",
        partial.reason
    );
    assert!(
        !partial.reason.contains("0 of "),
        "never a zero-covered partial: {}",
        partial.reason
    );
}
