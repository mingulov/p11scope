
/// Shared scope admits the small provider before the big one: two
/// corroborated groups where only one fits whole, the big group
/// holding the smaller `(dev, inode)` key — inode luck must not
/// decide what a capture sees.
#[test]
fn shared_scope_admits_small_provider_before_big() {
    let big_demand = MAX_SLOTS as usize - 112;
    let small_demand = 200;
    let big = provider_with_tables(71, "/opt/big.so", 1, big_demand, true);
    let small = provider_with_tables(72, "/opt/small.so", 1, small_demand, true);
    let shared = scoped_plan(&[big, small], AdmissionScope::Shared);
    assert_eq!(
        slots_of(&shared, 72),
        small_demand,
        "the small provider admits whole"
    );
    assert_eq!(slots_of(&shared, 71), 0, "the big provider does not fit");
    let refusal = refusal_of(&shared, "/opt/big.so").expect("whole refusal reported");
    assert_eq!(
        whole_refusal_needed_count(&refusal.reason),
        Some(big_demand),
        "the complete fresh demand: {}",
        refusal.reason
    );
}

/// Counters keep their complete union: an over-budget module is
/// refused whole, never attached in part.
#[test]
fn partial_admission_refuses_counters_modules_whole() {
    let policy = AdmissionPolicy::counters(crate::capacity::CounterBudget::new(100).unwrap());
    let filler = provider_with_tables(61, "/opt/filler.so", 1, 60, true);
    let provider = provider_with_tables(62, "/opt/counter.so", 1, 68, false);
    let plan =
        build_from_sources_for_policy(&[filler, provider], &[], &PinnedObjects::empty(), policy);
    assert_eq!(slots_of(&plan, 61), 60, "filler admitted whole");
    assert_eq!(slots_of(&plan, 62), 0, "nothing attaches");
    let refusal = refusal_of(&plan, "/opt/counter.so").expect("whole refusal reported");
    assert!(
        !is_partial_coverage(&refusal.reason),
        "a counter module is refused whole: {}",
        refusal.reason
    );
}

/// The published-union exception to the strongest-table rule: a fresh
/// shared-scope provider whose corroborated (published) tables together
/// exceed the remaining budget is refused whole even when its strongest
/// single published table fits. Published tables stay atomic.
#[test]
fn shared_scope_refuses_a_provider_whose_published_union_exceeds_the_budget_whole() {
    // Small-first decides the filler before the published module, so
    // the filler stays small and the union stays big: the union
    // exceeds the remaining budget, but either table alone fits.
    let filler = provider_with_tables(51, "/opt/filler.so", 1, 150, true);
    let published = provider_with_tables(52, "/opt/published.so", 2, 1000, true);
    let shared = scoped_plan(&[filler, published], AdmissionScope::Shared);

    assert_eq!(slots_of(&shared, 51), 150, "filler admitted whole");
    assert_eq!(
        slots_of(&shared, 52),
        0,
        "the published union is refused whole"
    );
    let refusal = refusal_of(&shared, "/opt/published.so").expect("whole refusal reported");
    assert_eq!(
        whole_refusal_needed_count(&refusal.reason),
        Some(2000),
        "the complete fresh demand: {}",
        refusal.reason
    );
    assert!(
        !is_provider_prefix(&refusal.reason),
        "the remainder is not a named prefix gap: {}",
        refusal.reason
    );
}

/// The provider-prefix classifier must not false-positive on a whole
/// refusal whose holder path names the tag: holder paths are
/// target-controlled labels interpolated verbatim into the refusal.
#[test]
fn provider_prefix_classifier_ignores_holder_paths_naming_the_tag() {
    let whole = "module needs 150 more; only 512 attach slots are available; 400 are in use \
             (400 active, 0 retired; held by /opt/(provider_prefix)/lib.so 400) - refusing to attach \
             a prefix; to capture one provider, name it with --module <path>; to free slots, exclude \
             an unneeded module with --exclude-module <name>";
    assert!(
        whole_refusal_needed_count(whole).is_some(),
        "the pin is a whole refusal: {whole}"
    );
    assert!(
        !is_provider_prefix(whole),
        "a holder path naming the tag is not a prefix: {whole}"
    );
    for prefix in [
        "100 of 150 endpoints attached; calls through the others are not counted (provider_prefix)",
        "300 of 600 endpoints attached; calls through the others are not counted; 128 are reserved \
             for providers with a corroborated function table (provider_prefix)",
    ] {
        assert!(
            is_provider_prefix(prefix),
            "a planner prefix stays recognized: {prefix}"
        );
    }
}

/// The shared partial-coverage classifier joins the three partial
/// kinds — growth omission, closure prefix, provider prefix — and
/// refuses every whole shape, including a holder path naming a tag.
#[test]
fn partial_coverage_classifier_joins_the_three_partial_kinds() {
    for partial in [
        "admitted module needs 2 more; only 512 attach slots are available; 511 are in use - \
             2 endpoints not attached; kept its 511 attached endpoints",
        "2 of 67 template tables attached; calls through the others are not counted (closure_prefix)",
        "300 of 600 endpoints attached; calls through the others are not counted (provider_prefix)",
    ] {
        assert!(
            is_partial_coverage(partial),
            "a partial gap must classify partial: {partial}"
        );
    }
    for whole in [
        "module needs 150 more; only 512 attach slots are available; 400 are in use \
             (400 active, 0 retired; held by /opt/(provider_prefix)/lib.so 400) - refusing to attach \
             a prefix",
        "module needs 150 more; only 512 attach slots are available; 400 are in use \
             (400 active, 0 retired; held by /opt/template tables attached; calls through the others \
             are not counted/lib.so 400) - refusing to attach a prefix",
        "module needs 5966 more; only 512 attach slots are available - refusing to attach a prefix \
             of its 67 lookalike function tables (a proxy closure array is admitted whole, as a prefix \
             when mapped before the capture's first plan beside a provider or named by the operator, or \
             as published tables)",
        "a proxy closure array alone in the capture's first plan, or mapped during the capture, \
             attaches only its published tables, and none of its 67 lookalike function tables is \
             published yet (a proxy closure array is admitted whole, as a prefix when mapped before \
             the capture's first plan beside a provider or named by the operator, or as published tables)",
    ] {
        assert!(
            !is_partial_coverage(whole),
            "a whole refusal must not classify partial: {whole}"
        );
    }
}

/// Healthy twin: a shared-scope provider that fits whole is still
/// admitted whole with no gap — the prefix path only runs when whole
/// does not fit.
#[test]
fn shared_scope_admits_an_exact_fit_provider_whole_without_a_gap() {
    let filler = provider_with_tables(51, "/opt/filler.so", 1, 300, true);
    let exact = provider_with_tables(52, "/opt/exact.so", 1, 84, false);
    let shared = scoped_plan(&[filler, exact], AdmissionScope::Shared);

    assert_eq!(slots_of(&shared, 51), 300, "filler admitted whole");
    assert_eq!(slots_of(&shared, 52), 84, "exact fit admitted whole");
    assert!(
        shared.modules_skipped.is_empty(),
        "whole admission carries no gap: {:?}",
        shared.modules_skipped
    );
}

/// Controller ruling (remedies): a provider refused whole names its
/// remedies in the reason itself — terminal text and JSON share it —
/// in every scope: `--module` to capture it alone, `--exclude-module`
/// to free slots. Every pinned fact stays.
#[test]
fn provider_refusal_names_module_and_exclude_remedies_in_every_scope() {
    // Small-first decides the filler before the crowded module in
    // both scopes, so the filler stays small and the crowded demand
    // stays big.
    let crowded_demand = MAX_SLOTS as usize - 112;
    let filler = provider_with_tables(51, "/opt/filler.so", 1, 150, true);
    let crowded = provider_with_tables(52, "/opt/crowded.so", 1, crowded_demand, true);
    let modules = [filler, crowded];
    for scope in [AdmissionScope::Named, AdmissionScope::Shared] {
        let plan = scoped_plan(&modules, scope);
        assert_eq!(slots_of(&plan, 52), 0, "{scope:?}: refused whole");
        let refusal = refusal_of(&plan, "/opt/crowded.so").expect("refused whole");
        assert!(
            refusal.reason.contains("--module"),
            "{scope:?}: {}",
            refusal.reason
        );
        assert!(
            refusal.reason.contains("--exclude-module"),
            "{scope:?}: {}",
            refusal.reason
        );
        assert!(
            refusal
                .reason
                .contains(&format!("module needs {crowded_demand} more")),
            "{scope:?}: {}",
            refusal.reason
        );
        assert!(
            refusal.reason.contains("refusing to attach a prefix"),
            "{scope:?}: {}",
            refusal.reason
        );
    }
}

/// Controller ruling (remedies): `--counter-mode counts` is named only
/// for metrics captures without an explicit counter mode. The
/// inspect/inventory builders never set the flag, so their reasons never
/// name it.
#[test]
fn provider_refusal_names_counter_mode_only_for_metrics_captures() {
    // Small-first decides the filler before the crowded module in
    // both scopes, so the filler stays small and the crowded demand
    // stays big.
    let filler = provider_with_tables(51, "/opt/filler.so", 1, 150, true);
    let crowded = provider_with_tables(52, "/opt/crowded.so", 1, MAX_SLOTS as usize - 112, true);
    let modules = [filler, crowded];
    for scope in [AdmissionScope::Named, AdmissionScope::Shared] {
        let plain = scoped_plan(&modules, scope);
        let refusal = refusal_of(&plain, "/opt/crowded.so").expect("refused whole");
        assert!(
            !refusal.reason.contains("--counter-mode"),
            "{scope:?}: {}",
            refusal.reason
        );
        let metrics = scoped_plan_with_counter_hint(&modules, scope);
        let refusal = refusal_of(&metrics, "/opt/crowded.so").expect("refused whole");
        assert!(
            refusal.reason.contains("--counter-mode counts"),
            "{scope:?}: {}",
            refusal.reason
        );
    }
    for (label, plan) in [
        (
            "for_policy",
            build_from_sources_for_policy(
                &modules,
                &[],
                &PinnedObjects::empty(),
                AdmissionPolicy::detailed(),
            ),
        ),
        (
            "for_policy_scoped",
            build_from_sources_for_policy_scoped(
                &modules,
                &[],
                &PinnedObjects::empty(),
                AdmissionPolicy::detailed(),
                AdmissionScope::Shared,
            ),
        ),
    ] {
        let refusal = refusal_of(&plan, "/opt/crowded.so").expect("refused whole");
        assert!(
            !refusal.reason.contains("--counter-mode"),
            "{label}: {}",
            refusal.reason
        );
    }
}

/// Controller ruling (remedies): a refused closure array keeps its
/// specialized text. The gap line already says where its forwarded calls
/// are counted, so the provider remedies are not named there — not even
/// under a metrics capture.
#[test]
fn closure_array_refusal_keeps_its_specialized_text_without_new_remedies() {
    // A crowded-out provider disables the Part 0 prefix, so the closure
    // array is refused whole in both scopes.
    let filled = MAX_SLOTS as usize - 112;
    let filler = provider_with_tables(51, "/opt/filler.so", 1, filled, true);
    let crowded = provider_with_tables(52, "/opt/crowded.so", 1, 150, true);
    let closure = provider_with_tables(31, P11_KIT, 64, 103, false);
    let modules = [filler, crowded, closure];
    for scope in [AdmissionScope::Named, AdmissionScope::Shared] {
        for (label, plan) in [
            ("plain", scoped_plan(&modules, scope)),
            ("metrics", scoped_plan_with_counter_hint(&modules, scope)),
        ] {
            let refusal = refusal_of(&plan, P11_KIT).expect("closure refused whole");
            assert!(
                refusal.reason.contains("lookalike function tables"),
                "{scope:?}/{label}: {}",
                refusal.reason
            );
            assert!(
                !refusal.reason.contains("--exclude-module"),
                "{scope:?}/{label}: {}",
                refusal.reason
            );
            assert!(
                !refusal.reason.contains("--counter-mode"),
                "{scope:?}/{label}: {}",
                refusal.reason
            );
        }
    }
}

/// Uncorroborated modules leave the shared-scope reserve free, and a
/// corroborated provider arriving later in the capture is admitted into
/// it. The refusal says the reserve is why.
#[test]
fn shared_scope_reserve_holds_room_for_a_later_corroborated_provider() {
    let reserve = shared_scope_reserve(MAX_SLOTS as usize);
    assert_eq!(
        reserve,
        (MAX_SLOTS as usize / 4).max(104),
        "a quarter of the budget, never under one whole 3.2 function list"
    );
    let open = MAX_SLOTS as usize - reserve;
    // Three equal halves: small-first decides all three by key
    // order, the first two tile the open budget exactly, and the
    // reserve refuses the third.
    let half = open / 2;
    let first = provider_with_tables(61, "/opt/ambient-a.so", 1, half, false);
    let second = provider_with_tables(62, "/opt/ambient-b.so", 1, half, false);
    let third = provider_with_tables(63, "/opt/ambient-c.so", 1, half, false);
    let ambient = [first, second, third];

    let mut plan = scoped_plan(&ambient, AdmissionScope::Shared);
    assert_eq!(
        plan.slots.len(),
        open,
        "heuristic modules stop at the reserve"
    );
    assert_eq!(slots_of(&plan, 63), 0);
    let refusal = refusal_of(&plan, "/opt/ambient-c.so").expect("refused at the reserve");
    assert!(
        refusal.reason.contains(&format!(
            "{open} are in use ({open} active, 0 retired; held by /opt/ambient-a.so {}, \
                 /opt/ambient-b.so {}); {reserve} are reserved for providers with a \
                 corroborated function table - refusing to attach a prefix;",
            open / 2,
            open / 2
        )),
        "{}",
        refusal.reason
    );

    let late = provider_with_tables(64, "/opt/late-provider.so", 1, reserve, true);
    let mut all = ambient.to_vec();
    all.push(late);
    let rebuilt = plan.rebuild_from_sources(&all, &[], &PinnedObjects::empty());
    assert_eq!(rebuilt.admission_scope(), AdmissionScope::Shared);
    assert_eq!(
        slots_of(&rebuilt, 64),
        reserve,
        "the late corroborated provider takes the reserve"
    );
    assert_eq!(
        slots_of(&rebuilt, 63),
        0,
        "the reserve stays closed to heuristics"
    );
    let delta = plan.extend_exact(rebuilt).unwrap();
    assert_eq!(delta.new.len(), reserve);
    assert_eq!(plan.slots.len(), MAX_SLOTS as usize);
}

/// A capacity refusal says how many allocated slots are live and how many
/// are retired — lifetime cells reused only when a cleared exact target
/// reclaims them — and which modules hold the live ones. Named scope with
/// retired churn keeps the Detailed reserve (initial builds keep no
/// reserve); the ending names the reserve and the remedies.
#[test]
fn capacity_refusal_names_active_and_retired_slots_and_their_holders() {
    let capacity = MAX_SLOTS as usize;
    let reserve = shared_scope_reserve(capacity);
    let kept = provider_with_tables(71, "/opt/kept.so", 1, capacity - 212, false);
    let ended = provider_with_tables(72, "/opt/ended.so", 1, 200, false);
    let late = provider_with_tables(73, "/opt/late.so", 1, 20, false);
    let mut plan = scoped_plan(&[kept.clone(), ended], AdmissionScope::Named);
    assert_eq!(plan.slots.len(), capacity - 12);
    let without_ended =
        plan.rebuild_from_sources(std::slice::from_ref(&kept), &[], &PinnedObjects::empty());
    let delta = plan.extend_exact(without_ended).unwrap();
    assert_eq!(delta.retire.len(), 200);

    let rebuilt = plan.rebuild_from_sources(&[kept, late], &[], &PinnedObjects::empty());

    let refusal = refusal_of(&rebuilt, "/opt/late.so").expect("refused");
    assert_eq!(
        refusal.reason,
        format!(
            "module needs 20 more; only {capacity} attach slots are available; {} are in \
                 use ({} active, 200 retired; held by /opt/kept.so {}); {reserve} are reserved \
                 for providers with a corroborated function table - refusing to attach a prefix; \
                 to capture one provider, name it with --module <path>; to free slots, exclude \
                 an unneeded module with --exclude-module <name>",
            capacity - 12,
            capacity - 212,
            capacity - 212,
        )
    );
}

/// An NSS-softokn-shaped provider: every table named by a standard
/// interface triple, so each carries publication evidence. `live_return`
/// stays false: linkage alone must authorize.
fn provider_with_linked_tables(
    inode: u32,
    path: &str,
    tables: usize,
    entries: usize,
) -> ReconciledModule {
    use crate::discovery::scan::ScannedInterface;

    let mut module = provider_with_tables(inode, path, tables, entries, false);
    module.scanned.interfaces = (0..tables)
        .map(|index| ScannedInterface {
            index,
            name_class: "exact_standard",
            name_lossy: Some("PKCS 11".into()),
            name_private: Some(b"PKCS 11".to_vec()),
            flags: 0,
            table: Some(index),
        })
        .collect();
    module
}

fn opaque_fifth_publication() -> ReconciledModule {
    let mut module = provider_with_tables(91, "/opt/opaque-published.so", 5, 1, false);
    for table in &mut module.scanned.tables {
        table.null_entries = pkcs11_module::FUNCTION_LIST_FIELDS
            .iter()
            .filter(|field| field.name != "C_Sign")
            .map(|field| field.name)
            .collect();
    }
    module.scanned.tables[4].live_return = true;
    module.scanned.interfaces.push(ScannedInterface {
        index: 0,
        name_class: "other",
        name_lossy: None,
        name_private: Some(b"OTHER".to_vec()),
        flags: 0,
        table: Some(4),
    });
    module
}

/// An opaque live-return publication admits its table without granting
/// semantic permission: the slots stay count-only and unauthorized.
/// Without the publication the five lookalikes are a closure array and
/// decide whole beside a provider — admitted whole here, since they
/// fit — with every name still `unknown` (alone they take no whole
/// under PA-9/C1).
#[test]
fn opaque_publication_admits_without_semantic_permission() {
    let observed = opaque_fifth_publication();
    let name_score = TableEvidenceScore {
        linked: false,
        live_return: false,
        manifest: false,
        exports: false,
        full_walk: true,
    };
    assert!(!table_name_authorized(&name_score));
    assert!(crate::discovery::scan::table_observation_authorized(
        &observed.scanned.tables[4],
        &name_score
    ));
    let plan = build_from_reconciled_modules(std::slice::from_ref(&observed));
    assert_eq!(plan.slots.len(), 5);
    assert_eq!(plan.uncorroborated_candidates, 0);
    assert!(
        plan.slots
            .iter()
            .all(|slot| !slot.semantic_authorized && slot.descriptor_index == 0)
    );

    let mut raw = observed;
    raw.scanned.tables[4].live_return = false;
    assert!(!crate::discovery::scan::table_observation_authorized(
        &raw.scanned.tables[4],
        &name_score
    ));
    // Closure-alone takes no whole under PA-9/C1, so the unobserved
    // shape decides beside a provider: whole, with unknown names.
    let sidecar = provider_with_tables(90, "/opt/sidecar.so", 1, 68, false);
    let plan = build_from_reconciled_modules(&[raw, sidecar]);
    assert_eq!(slots_of(&plan, 91), 5);
    assert_eq!(slots_of(&plan, 90), 68);
    assert_eq!(plan.uncorroborated_candidates, 0);
    assert!(
        plan.slots
            .iter()
            .filter(|slot| slot.object == PinnedObjectId(91))
            .all(|slot| slot.names == [UNKNOWN_FUNCTION_NAME] && !slot.semantic_authorized)
    );
}

#[test]
fn observed_publication_survives_a_stronger_unobserved_view_of_the_same_table() {
    let mut observed = opaque_fifth_publication();
    observed.scanned.tables[4].walk = "known_prefix";
    observed.scanned.tables[4]
        .null_entries
        .retain(|name| *name != "C_GetInfo");
    observed.scanned.tables[4].unpinned.push(Skipped {
        subject: "C_GetInfo".into(),
        reason: "unmapped".into(),
    });
    let mut raw = opaque_fifth_publication();
    raw.scanned.tables[4].live_return = false;
    raw.scanned.view = ProcessViewId::for_test(7);
    for modules in [[observed.clone(), raw.clone()], [raw, observed]] {
        let pieces: Vec<_> = modules.iter().map(lower_scanned).collect();
        let (class, lookalikes) = admission_class(&pieces);
        assert_eq!(class, AdmissionClass::Corroborated);
        assert_eq!(lookalikes, 4);
        let plan = build_from_reconciled_modules(&modules);
        assert_eq!(plan.slots.len(), 5);
        assert_eq!(plan.uncorroborated_candidates, 0);
    }
}

/// The multiple-interface/closure-array precedence problem: a provider
/// whose tables all carry publication evidence is corroborated however
/// many tables it has. Only *unresolved* lookalikes count toward the
/// closure-array threshold — the K4 cap and the closure-array class are
/// both about unresolved tables (module docs), and `Corroborated` reads
/// "at least one table with publication evidence".
#[test]
fn interface_linked_tables_do_not_count_as_closure_lookalikes() {
    let nss = provider_with_linked_tables(81, "/opt/nss-softokn.so", 6, 10);
    let (class, lookalikes) = admission_class(&[lower_scanned(&nss)]);
    assert_eq!(class, AdmissionClass::Corroborated);
    assert_eq!(lookalikes, 0);
}

/// The behavioral half of the precedence fix: in a shared scope the
/// corroborated multi-table provider admits ahead of a proxy closure
/// array in every discovery order. Within one class the fewer-table
/// object decides first, so the closure array carries fewer tables
/// than the provider: pre-fix both are closure arrays and the provider
/// loses; post-fix evidence beats count.
#[test]
fn shared_scope_admits_a_corroborated_multi_table_provider_ahead_of_closure_arrays() {
    let open = MAX_SLOTS as usize - shared_scope_reserve(MAX_SLOTS as usize);
    // The closure array fits on its own but not beside the provider.
    // Wide profile: the open pool grows to 1,584, so the closure
    // carries more entries per table; the table count stays below
    // the provider's, keeping the within-class order under test.
    let entries = if cfg!(feature = "wide-detailed-2112") {
        310
    } else {
        64
    };
    let closure = provider_with_tables(82, P11_KIT, 5, entries, false);
    let combined = 5 * entries + 6 * 11;
    assert_eq!(
        combined,
        if cfg!(feature = "wide-detailed-2112") {
            1616
        } else {
            386
        }
    );
    assert!(
        (5 * entries..combined).contains(&open),
        "the margin the test needs"
    );
    let nss = provider_with_linked_tables(83, "/opt/nss-softokn.so", 6, 11);
    for modules in [&[nss.clone(), closure.clone()], &[closure, nss]] {
        let plan = scoped_plan(modules, AdmissionScope::Shared);
        assert_eq!(slots_of(&plan, 83), 66, "the provider admits whole");
        // Route A: the Detailed closure attaches only published
        // tables (none), so it takes no slots beside the provider.
        assert_eq!(slots_of(&plan, 82), 0, "shared closure published-only");
        let refusal = refusal_of(&plan, P11_KIT).expect("gap reported");
        assert!(
            is_closure_awaiting_publication(&refusal.reason),
            "{}",
            refusal.reason
        );
        let settled = plan.rebuild_from_sources(modules, &[], &PinnedObjects::empty());
        assert_eq!(
            slots_of(&settled, 82),
            0,
            "shared closure stays published-only"
        );
        assert!(
            refusal_of(&settled, P11_KIT)
                .is_some_and(|gap| is_closure_awaiting_publication(&gap.reason)),
            "still awaiting publication, never a whole refusal"
        );
        assert!(
            refusal_of(&settled, "/opt/nss-softokn.so").is_none(),
            "the provider is admitted, never refused"
        );
    }
}

/// Unresolved lookalikes still dominate a mixed object: two linked
/// tables beside sixty bare decodes stay a closure array, and the
/// refusal counts the lookalikes (60), not the linked tables.
#[test]
fn unresolved_tables_still_make_a_mixed_object_a_closure_array() {
    let mut mixed = provider_with_tables(84, "/opt/mixed-array.so", 62, 1, false);
    mixed.scanned.interfaces = vec![
        crate::discovery::scan::ScannedInterface {
            index: 0,
            name_class: "exact_standard",
            name_lossy: Some("PKCS 11".into()),
            name_private: Some(b"PKCS 11".to_vec()),
            flags: 0,
            table: Some(0),
        },
        crate::discovery::scan::ScannedInterface {
            index: 1,
            name_class: "exact_standard",
            name_lossy: Some("PKCS 11".into()),
            name_private: Some(b"PKCS 11".to_vec()),
            flags: 0,
            table: Some(1),
        },
    ];
    let (class, lookalikes) = admission_class(&[lower_scanned(&mixed)]);
    assert_eq!(class, AdmissionClass::ClosureArray);
    assert_eq!(lookalikes, 60);
}

const OPENSC: &str = "/usr/lib/x86_64-linux-gnu/opensc-pkcs11.so";

/// PA-5 C1 main twin (reviewer's probe): a closure-first pass, then
/// trust, softhsm and opensc(104), each in its own rebuild with quiet
/// rebuilds in between. All three must be admitted in full in `run`,
/// Detailed and named scope; the mid-capture closure takes no prefix.
#[test]
fn closure_first_then_three_backends_each_in_own_rebuild_admits_all() {
    let p11_kit = provider_with_tables(31, P11_KIT, 64, 103, false);
    let trust = provider_with_tables(32, TRUST, 1, 68, false);
    let softhsm = provider_with_tables(33, SOFTHSM, 1, 68, false);
    let opensc = provider_with_tables(34, OPENSC, 1, 104, false);
    let empty = scoped_plan(&[], AdmissionScope::Named);
    let first =
        empty.rebuild_from_sources(std::slice::from_ref(&p11_kit), &[], &PinnedObjects::empty());
    let quiet =
        first.rebuild_from_sources(std::slice::from_ref(&p11_kit), &[], &PinnedObjects::empty());
    let with_trust = quiet.rebuild_from_sources(
        &[p11_kit.clone(), trust.clone()],
        &[],
        &PinnedObjects::empty(),
    );
    let quiet = with_trust.rebuild_from_sources(
        &[p11_kit.clone(), trust.clone()],
        &[],
        &PinnedObjects::empty(),
    );
    let with_softhsm = quiet.rebuild_from_sources(
        &[p11_kit.clone(), trust.clone(), softhsm.clone()],
        &[],
        &PinnedObjects::empty(),
    );
    let quiet = with_softhsm.rebuild_from_sources(
        &[p11_kit.clone(), trust.clone(), softhsm.clone()],
        &[],
        &PinnedObjects::empty(),
    );
    let all = quiet.rebuild_from_sources(
        &[p11_kit, trust, softhsm, opensc],
        &[],
        &PinnedObjects::empty(),
    );
    assert_eq!(slots_of(&all, 32), 68, "trust admitted in full");
    assert_eq!(slots_of(&all, 33), 68, "softhsm admitted in full");
    assert_eq!(
        slots_of(&all, 34),
        104,
        "opensc admitted in full, not starved by the prefix"
    );
    assert_eq!(
        slots_of(&all, 31),
        0,
        "mid-capture closure takes no heuristic prefix"
    );
}

/// PA-9/C1 twin (reviewer's `--pid` probe): the capture attaches to a
/// running process with libp11-kit mapped but its backends not yet
/// loaded, so the first plan holds the closure alone. The closure takes
/// no heuristic prefix — published tables only, like a mid-capture one —
/// and every backend arriving later in one rebuild still fits: 68/68/104
/// with the closure at 0, never the held 309 that starved the third
/// backend ("needs 104 more … 445 in use … held by libp11-kit 309").
#[test]
fn closure_alone_in_first_plan_leaves_room_for_backends_arriving_together() {
    let p11_kit = provider_with_tables(31, P11_KIT, 64, 103, false);
    let trust = provider_with_tables(32, TRUST, 1, 68, false);
    let softhsm = provider_with_tables(33, SOFTHSM, 1, 68, false);
    let opensc = provider_with_tables(34, OPENSC, 1, 104, false);
    let first = scoped_plan(std::slice::from_ref(&p11_kit), AdmissionScope::Named);
    let rebuilt = first.rebuild_from_sources(
        &[p11_kit, trust, softhsm, opensc],
        &[],
        &PinnedObjects::empty(),
    );
    // The backends first: starvation is what this twin guards, so it
    // must be the first failure a regression shows.
    assert_eq!(slots_of(&rebuilt, 32), 68, "trust fits");
    assert_eq!(slots_of(&rebuilt, 33), 68, "softhsm fits");
    assert_eq!(slots_of(&rebuilt, 34), 104, "opensc fits, not starved");
    assert_eq!(
        slots_of(&rebuilt, 31),
        0,
        "closure stays at published-only, never a held prefix"
    );
    assert_eq!(slots_of(&first, 31), 0, "closure alone takes no prefix");
    assert!(
        refusal_of(&first, P11_KIT).is_some(),
        "closure alone is refused whole, never silent: {:?}",
        first.modules_skipped
    );
}

/// PA-9/C1 twin, lazy-start shape: the first plan holds the closure
/// alone, and each backend arrives in its own rebuild (one lazy `dlopen`
/// at a time). Each is admitted in full; the closure never prefixes.
#[test]
fn closure_alone_in_first_plan_leaves_room_for_backends_arriving_lazily() {
    let p11_kit = provider_with_tables(31, P11_KIT, 64, 103, false);
    let trust = provider_with_tables(32, TRUST, 1, 68, false);
    let softhsm = provider_with_tables(33, SOFTHSM, 1, 68, false);
    let opensc = provider_with_tables(34, OPENSC, 1, 104, false);
    let first = scoped_plan(std::slice::from_ref(&p11_kit), AdmissionScope::Named);
    let with_trust = first.rebuild_from_sources(
        &[p11_kit.clone(), trust.clone()],
        &[],
        &PinnedObjects::empty(),
    );
    // Backends before the closure at every step: starvation is the
    // first failure a regression shows.
    assert_eq!(slots_of(&with_trust, 32), 68, "trust admitted in full");
    assert_eq!(slots_of(&with_trust, 31), 0, "no prefix after trust");
    let with_softhsm = with_trust.rebuild_from_sources(
        &[p11_kit.clone(), trust.clone(), softhsm.clone()],
        &[],
        &PinnedObjects::empty(),
    );
    assert_eq!(slots_of(&with_softhsm, 33), 68, "softhsm admitted in full");
    assert_eq!(slots_of(&with_softhsm, 32), 68, "trust stays attached");
    assert_eq!(slots_of(&with_softhsm, 31), 0, "no prefix after softhsm");
    let all = with_softhsm.rebuild_from_sources(
        &[p11_kit, trust, softhsm, opensc],
        &[],
        &PinnedObjects::empty(),
    );
    assert_eq!(slots_of(&all, 34), 104, "opensc admitted in full");
    assert_eq!(slots_of(&all, 33), 68, "softhsm stays attached");
    assert_eq!(slots_of(&all, 32), 68, "trust stays attached");
    assert_eq!(slots_of(&all, 31), 0, "no prefix after opensc");
    assert_eq!(slots_of(&first, 31), 0, "closure alone takes no prefix");
}

/// Remote-client exception: an operator-named closure alone in the
/// first plan keeps its reserve-capped prefix.
#[test]
fn named_closure_alone_in_first_plan_keeps_its_prefix() {
    let mut p11_kit = provider_with_tables(31, P11_KIT, 64, 103, false);
    p11_kit.scanned.module_hint = Some(std::path::PathBuf::from(P11_KIT));
    let first = scoped_plan(std::slice::from_ref(&p11_kit), AdmissionScope::Named);
    let tables = named_closure_prefix_tables();
    assert_eq!(
        slots_of(&first, 31),
        tables * 103,
        "the named closure keeps its prefix"
    );
    let partial = refusal_of(&first, P11_KIT).expect("prefix partial reported");
    assert!(
        partial
            .reason
            .contains(&format!("{tables} of 64 template tables attached")),
        "{}",
        partial.reason
    );
}

/// PA-9/C1 guard: only a provider the first plan admitted onto a slot
/// grants the late-start prefix. A provider refused whole beside the
/// closure leaves it as alone as no provider: once that provider is
/// gone, the closure still admits only its published tables (none
/// here), and the backend arriving after it is admitted in full.
#[test]
fn refused_provider_in_first_plan_grants_the_closure_no_prefix() {
    let big = provider_with_tables(50, "/opt/big.so", 1, MAX_SLOTS as usize + 88, false);
    let p11_kit = provider_with_tables(31, P11_KIT, 64, 103, false);
    let trust = provider_with_tables(32, TRUST, 1, 68, false);
    let first = scoped_plan(&[big, p11_kit.clone()], AdmissionScope::Named);
    assert_eq!(slots_of(&first, 50), 0, "oversized provider refused whole");
    assert_eq!(slots_of(&first, 31), 0, "no prefix behind the loss");
    let alone =
        first.rebuild_from_sources(std::slice::from_ref(&p11_kit), &[], &PinnedObjects::empty());
    let refusal = refusal_of(&alone, P11_KIT).expect("closure gap stays named");
    assert!(
        is_closure_awaiting_publication(&refusal.reason),
        "published-only, nothing published: {}",
        refusal.reason
    );
    assert_eq!(
        slots_of(&alone, 31),
        0,
        "a refused provider is no provider: no late-start prefix"
    );
    let later = alone.rebuild_from_sources(&[p11_kit, trust], &[], &PinnedObjects::empty());
    assert_eq!(
        slots_of(&later, 32),
        68,
        "the later backend is admitted in full"
    );
    assert_eq!(slots_of(&later, 31), 0, "the closure stays at zero");
}

/// The unpublished-closure gap states no demand: nothing is refused for
/// capacity, so the text never claims slots are short. The `--module`
/// remedy is still named (with its narrowing effect): naming grants
/// the remote-client prefix.
#[test]
fn unpublished_closure_gap_states_no_capacity_demand() {
    let p11_kit = provider_with_tables(31, P11_KIT, 64, 103, false);
    let first = scoped_plan(std::slice::from_ref(&p11_kit), AdmissionScope::Named);
    let gap = refusal_of(&first, P11_KIT).expect("closure gap named");
    assert!(
        is_closure_awaiting_publication(&gap.reason),
        "{}",
        gap.reason
    );
    assert!(is_closure_array_refusal(&gap.reason), "{}", gap.reason);
    assert!(
        !gap.reason.contains("more;") && !gap.reason.contains("are available"),
        "no capacity demand: {}",
        gap.reason
    );
    assert!(
        gap.reason.contains(
            "naming it with --module <path> attaches its leading-templates prefix but \
                 narrows discovery to the named modules"
        ),
        "--module only with its narrowing effect: {}",
        gap.reason
    );
    // Beside refused providers the closure is still published-only:
    // awaiting publication, never a capacity refusal.
    let filler = provider_with_tables(50, "/opt/filler.so", 1, MAX_SLOTS as usize - 135, true);
    let trust = provider_with_tables(32, TRUST, 1, 68, false);
    let crowded = provider_with_tables(33, SOFTHSM, 1, 68, false);
    let named = scoped_plan(&[filler, trust, crowded, p11_kit], AdmissionScope::Named);
    let refused = refusal_of(&named, P11_KIT).expect("closure gap reported");
    assert!(
        is_closure_awaiting_publication(&refused.reason),
        "{}",
        refused.reason
    );
}

/// The typed refusal kind survives a reason rewording: renaming every
/// gap's display text does not change the awaiting decision. The kind is
/// set at merge time, never re-derived.
#[test]
fn refusal_kind_survives_a_reason_rewording() {
    let p11_kit = provider_with_tables(31, P11_KIT, 64, 103, false);
    let mut first = scoped_plan(std::slice::from_ref(&p11_kit), AdmissionScope::Named);
    assert_eq!(first.modules_skipped.len(), 1);
    assert!(first.object_awaits_publication(PinnedObjectId(31)));
    for skipped in &mut first.modules_skipped {
        skipped.reason = "a reworded gap that names no rule".to_string();
    }
    for (_, skipped, _) in &mut first.refused_module_objects {
        skipped.reason = "a reworded gap that names no rule".to_string();
    }
    assert!(first.object_awaits_publication(PinnedObjectId(31)));
    // The rewording defeats the text oracle, so the decisions above
    // cannot be reading the wording.
    assert!(
        !is_closure_awaiting_publication(&first.modules_skipped[0].reason),
        "rewording must defeat the text oracle"
    );
}
