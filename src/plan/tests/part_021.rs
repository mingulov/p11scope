
/// Reclaim drops the whole derivation at once and returns the bytes it
/// was charged for.
#[test]
fn conservative_reclaim_drops_everything_and_returns_the_reservation() {
    use crate::discovery::identity::GraphStep;
    use crate::semantics_edge::resources::SemanticResourcePool;

    let surviving = [scanned_with(TEST_OBJECT, "/retained.so", [0x10])];
    let old = build_from_reconciled_modules(&surviving);
    let pins = PinnedObjects::empty();
    let mut stable = |object: PinnedObjectId| Some(ModuleId(object.0));
    let pool = SemanticResourcePool::default();
    let reserve = pool.reserver();
    let baseline = pool.snapshot().charged_bytes;
    let mut cursor = ConservativePlanCursor::new();
    let sources = ConservativePlanSources::new(&surviving, &[], &pins, false);
    assert_eq!(
        old.poll_conservative_rebuild(sources, &mut stable, &mut cursor, &reserve, 100_000)
            .unwrap(),
        GraphStep::Ready
    );
    assert!(cursor.plan().is_some());
    assert!(pool.snapshot().charged_bytes > baseline);

    cursor.reclaim();
    assert!(cursor.plan().is_none());
    assert!(cursor.delta().is_none());
    assert_eq!(pool.snapshot().charged_bytes, baseline);
}

/// Every merge record carries its typed kind: awaiting-publication,
/// whole, closure prefix, provider prefix, and growth omission.
#[test]
fn refusal_kind_pins_every_merge_record() {
    let kind_of = |plan: &AttachPlan, object: u32| {
        plan.refused_modules_typed()
            .find(|(o, _, _)| o.0 == object)
            .map(|(_, _, kind)| kind)
    };
    // Awaiting: an unnamed closure alone.
    let lone = provider_with_tables(31, P11_KIT, 64, 103, false);
    let awaiting = scoped_plan(std::slice::from_ref(&lone), AdmissionScope::Named);
    assert_eq!(
        kind_of(&awaiting, 31),
        Some(RefusalKind::AwaitingPublication)
    );
    // Whole: a named closure whose prefix a refused provider blocks,
    // beside that provider's own whole refusal.
    let big = provider_with_tables(32, "/opt/big.so", 1, MAX_SLOTS as usize + 88, false);
    let mut blocked = provider_with_tables(31, P11_KIT, 64, 103, false);
    blocked.scanned.module_hint = Some(std::path::PathBuf::from(P11_KIT));
    let empty = scoped_plan(&[], AdmissionScope::Named);
    let whole = empty.rebuild_from_sources(&[big, blocked], &[], &PinnedObjects::empty());
    assert_eq!(kind_of(&whole, 32), Some(RefusalKind::CapacityWhole));
    assert_eq!(kind_of(&whole, 31), Some(RefusalKind::CapacityWhole));
    // Closure prefix: a named closure alone.
    let mut named = provider_with_tables(31, P11_KIT, 64, 103, false);
    named.scanned.module_hint = Some(std::path::PathBuf::from(P11_KIT));
    let prefix = scoped_plan(std::slice::from_ref(&named), AdmissionScope::Named);
    assert_eq!(
        slots_of(&prefix, 31),
        named_closure_prefix_tables() * 103,
        "the named prefix attaches"
    );
    assert_eq!(kind_of(&prefix, 31), Some(RefusalKind::ClosurePrefix));
    // Provider prefix: a crowded shared-scope corroborated provider.
    // Small-first decides the filler before the mixed module, so the
    // filler stays small and the mixed demand stays big.
    let filler = provider_with_tables(51, "/opt/filler.so", 1, 150, true);
    let mut mixed = provider_with_tables(52, "/opt/mixed.so", 3, 700, false);
    mixed.scanned.tables[0].live_return = true;
    let shared = scoped_plan(&[filler, mixed], AdmissionScope::Shared);
    assert_eq!(kind_of(&shared, 52), Some(RefusalKind::ProviderPrefix));
    // Growth omission: a changed provider whose growth does not fit.
    let existing = PinnedObjectId(10);
    let (plan, _) = grown_provider(existing, "/proc/self/fd/10", MAX_SLOTS - 1, 0);
    let still_listed = MAX_SLOTS - 11;
    let changed = scanned_with(
        scanned_key(existing),
        "/proc/self/fd/10",
        (0..still_listed)
            .map(|index| u64::from(index) * 8)
            .chain([u64::from(MAX_SLOTS) * 8, u64::from(MAX_SLOTS + 1) * 8]),
    );
    let rebuilt = plan.rebuild_from_sources(&[changed], &[], &PinnedObjects::empty());
    assert_eq!(kind_of(&rebuilt, 10), Some(RefusalKind::GrowthOmission));
}

/// The Detailed closure note states the Route A rule: published tables
/// attach, and only an operator-named layer keeps a prefix. The retired
/// first-plan prefix rule is gone from user output.
#[test]
fn detailed_closure_note_states_published_only_without_the_first_plan_prefix() {
    let p11_kit = provider_with_tables(31, P11_KIT, 64, 103, false);
    let first = scoped_plan(std::slice::from_ref(&p11_kit), AdmissionScope::Named);
    let gap = refusal_of(&first, P11_KIT).expect("closure gap named");
    assert!(
        is_closure_awaiting_publication(&gap.reason),
        "{}",
        gap.reason
    );
    assert!(
        gap.reason
            .contains("as a prefix when named by the operator"),
        "the note states the named exception without the retired first-plan rule: {}",
        gap.reason
    );
    assert!(
        !gap.reason.contains("beside a provider"),
        "the retired first-plan prefix rule is gone from user output: {}",
        gap.reason
    );
}

/// The whole-policy closure note states whole admission: no prefix
/// exists under Inventory/Counters/broad, so none is claimed.
#[test]
fn whole_policy_closure_note_states_whole_admission() {
    let closure = provider_with_tables(92, "/opt/heuristic.so", 64, 103, false);
    let inventory = build_from_test_sources_with_policy(
        std::slice::from_ref(&closure),
        &[],
        inventory_policy(100),
    );
    assert_eq!(inventory.modules_skipped.len(), 1);
    let refusal = &inventory.modules_skipped[0];
    assert!(
        refusal
            .reason
            .contains("admitted whole under this capture policy"),
        "the whole-policy note states whole admission: {}",
        refusal.reason
    );
    assert!(
        !refusal.reason.contains("as a prefix"),
        "no prefix exists under whole admission: {}",
        refusal.reason
    );
}

/// Named exception ordering: a named closure admitted in an earlier
/// pass (309 held) crowds a named two-table provider arriving later:
/// its first table attaches, the second spills (known cost of the
/// remote-client exception, disclosed by the prefix partial).
#[test]
fn named_prefix_from_an_earlier_pass_crowds_a_later_named_provider() {
    let mut closure = provider_with_tables(31, P11_KIT, 64, 103, false);
    closure.scanned.module_hint = Some(std::path::PathBuf::from(P11_KIT));
    // One later table fits beside the held prefix, the second spills.
    let late_entries = MAX_SLOTS as usize - named_closure_prefix_tables() * 103 - 50;
    let mut later = provider_with_tables(32, "/opt/late.so", 2, late_entries, false);
    later.scanned.module_hint = Some(std::path::PathBuf::from("/opt/late.so"));
    let first = scoped_plan(std::slice::from_ref(&closure), AdmissionScope::Named);
    let tables = named_closure_prefix_tables();
    assert_eq!(slots_of(&first, 31), tables * 103, "named prefix immediate");
    assert_eq!(first.uncorroborated_candidates, 64 - tables as u64);
    let rebuilt = first.rebuild_from_sources(&[closure, later], &[], &PinnedObjects::empty());
    assert_eq!(slots_of(&rebuilt, 32), late_entries, "first table attaches");
    assert_eq!(rebuilt.uncorroborated_candidates, 65 - tables as u64);
    assert!(refusal_of(&rebuilt, "/opt/late.so").is_none());
    assert_eq!(slots_of(&rebuilt, 31), tables * 103, "held prefix kept");
}

/// Late-start twin (`--pid` on a running process): the closure and
/// providers are all mapped before the first plan. Providers admit
/// whole; the Detailed closure attaches only published tables.
#[test]
fn late_start_first_plan_keeps_closure_published_only_after_providers() {
    let p11_kit = provider_with_tables(31, P11_KIT, 64, 103, false);
    let trust = provider_with_tables(32, TRUST, 1, 68, false);
    let softhsm = provider_with_tables(33, SOFTHSM, 1, 68, false);
    let mixed = [p11_kit, trust, softhsm];
    let first = scoped_plan(&mixed, AdmissionScope::Named);
    assert_eq!(slots_of(&first, 32), 68, "trust admitted");
    assert_eq!(slots_of(&first, 33), 68, "softhsm admitted");
    assert_eq!(
        slots_of(&first, 31),
        0,
        "late-start closure published-only after providers"
    );
    let refusal = refusal_of(&first, P11_KIT).expect("gap reported");
    assert!(
        is_closure_awaiting_publication(&refusal.reason),
        "{}",
        refusal.reason
    );
}

/// Route A twin: the shared-scope Detailed closure holds no slots,
/// so a later corroborated provider fits beside it.
#[test]
fn shared_scope_published_only_closure_leaves_room_for_later_provider() {
    let p11_kit = provider_with_tables(31, P11_KIT, 64, 103, false);
    let trust = provider_with_tables(32, TRUST, 1, 68, false);
    let softhsm = provider_with_tables(33, SOFTHSM, 1, 68, false);
    let opensc = provider_with_tables(34, OPENSC, 1, 104, true);
    let mixed = [p11_kit.clone(), trust.clone(), softhsm.clone()];
    // Default stops 2 tables short of the reserve, wide stops at K4.
    let tables = if cfg!(feature = "wide-detailed-2112") {
        4
    } else {
        2
    };
    let first = scoped_plan(&mixed, AdmissionScope::Shared);
    let settled = first.rebuild_from_sources(&mixed, &[], &PinnedObjects::empty());
    assert_eq!(
        slots_of(&settled, 31),
        0,
        "shared closure published-only ({tables} tables unused)"
    );
    let later = settled.rebuild_from_sources(
        &[p11_kit, trust, softhsm, opensc],
        &[],
        &PinnedObjects::empty(),
    );
    assert_eq!(
        slots_of(&later, 34),
        104,
        "later corroborated provider fits in shared scope"
    );
    assert_eq!(slots_of(&later, 31), 0, "still published-only");
    let gap = refusal_of(&later, P11_KIT).expect("gap reported");
    assert!(
        is_closure_awaiting_publication(&gap.reason),
        "{}",
        gap.reason
    );
}

/// PA-5 C1 published-tables-only twin: a mid-capture closure admits only
/// its publication-authorized tables, never the heuristic prefix.
#[test]
fn mid_capture_closure_admits_only_its_published_tables() {
    let mut closure = provider_with_tables(31, P11_KIT, 65, 68, false);
    closure.scanned.tables[64].live_return = true;
    let empty = scoped_plan(&[], AdmissionScope::Named);
    let first =
        empty.rebuild_from_sources(std::slice::from_ref(&closure), &[], &PinnedObjects::empty());
    assert_eq!(
        slots_of(&first, 31),
        68,
        "only the published table attaches, no heuristic prefix"
    );
    assert!(
        refusal_of(&first, P11_KIT).is_none(),
        "published-only admission carries no prefix record: {:?}",
        first.modules_skipped
    );
    assert_eq!(
        first.uncorroborated_candidates, 64,
        "the 64 heuristic templates spill as evidence"
    );
}

/// M6 twin: an unnamed mid-capture closure refused whole names `--module`
/// as the way to get the prefix, in every arrival order. Still
/// recognized as a closure refusal, so the terminal report keeps its
/// forwarding hint.
#[test]
fn unnamed_mid_capture_closure_refusal_names_module_remedy() {
    let closure = provider_with_tables(31, P11_KIT, 64, 103, false);
    let empty = scoped_plan(&[], AdmissionScope::Named);
    let first =
        empty.rebuild_from_sources(std::slice::from_ref(&closure), &[], &PinnedObjects::empty());
    assert_eq!(slots_of(&first, 31), 0, "no prefix, no published tables");
    let refusal = refusal_of(&first, P11_KIT).expect("gap recorded");
    assert!(
        refusal.reason.contains("--module"),
        "names the prefix remedy: {}",
        refusal.reason
    );
    assert!(
        refusal.reason.contains("in a detailed capture"),
        "published-only in every arrival order: {}",
        refusal.reason
    );
    assert!(
        is_closure_awaiting_publication(&refusal.reason),
        "awaiting publication: {}",
        refusal.reason
    );
}

/// M6 guard: a named closure refused whole (its prefix blocked by a
/// refused provider ahead of it) carries no `--module` remedy — the
/// operator already named it.
#[test]
fn named_closure_refused_whole_carries_no_module_remedy() {
    let big = provider_with_tables(32, "/opt/big.so", 1, MAX_SLOTS as usize + 88, false);
    let mut closure = provider_with_tables(31, P11_KIT, 64, 103, false);
    closure.scanned.module_hint = Some(std::path::PathBuf::from(P11_KIT));
    let empty = scoped_plan(&[], AdmissionScope::Named);
    let rebuilt = empty.rebuild_from_sources(&[big, closure], &[], &PinnedObjects::empty());
    assert_eq!(slots_of(&rebuilt, 32), 0, "oversized provider refused");
    assert_eq!(slots_of(&rebuilt, 31), 0, "prefix blocked behind the loss");
    let refusal = refusal_of(&rebuilt, P11_KIT).expect("whole refusal recorded");
    assert!(
        !refusal.reason.contains("--module"),
        "no remedy for an already-named closure: {}",
        refusal.reason
    );
    assert!(
        is_closure_array_refusal(&refusal.reason),
        "still recognized as a closure refusal: {}",
        refusal.reason
    );
}

/// Route A: a mid-capture closure whose opened file matched a
/// `--module` path still attaches only published tables.
#[test]
fn mid_capture_closure_named_by_module_gets_prefix() {
    let mut closure = provider_with_tables(31, P11_KIT, 64, 103, false);
    closure.scanned.module_hint = Some(std::path::PathBuf::from(P11_KIT));
    let empty = scoped_plan(&[], AdmissionScope::Named);
    let first =
        empty.rebuild_from_sources(std::slice::from_ref(&closure), &[], &PinnedObjects::empty());
    let tables = named_closure_prefix_tables();
    assert_eq!(
        slots_of(&first, 31),
        tables * 103,
        "the named mid-capture prefix"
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

/// Several `--module` paths: the named non-closure module is
/// admitted first and in full; the named closure takes its
/// reserve-capped prefix in the remaining budget — either order.
#[test]
fn two_module_paths_admit_provider_first_then_closure_prefix() {
    for order in ["closure-first", "provider-first"] {
        let mut closure = provider_with_tables(31, P11_KIT, 64, 103, false);
        closure.scanned.module_hint = Some(std::path::PathBuf::from(P11_KIT));
        let mut provider = provider_with_tables(33, SOFTHSM, 1, 68, false);
        provider.scanned.module_hint = Some(std::path::PathBuf::from(SOFTHSM));
        let input = if order == "closure-first" {
            vec![closure, provider]
        } else {
            vec![provider, closure]
        };
        let empty = scoped_plan(&[], AdmissionScope::Named);
        let settled = empty.rebuild_from_sources(&input, &[], &PinnedObjects::empty());
        let tables = named_closure_prefix_tables();
        assert_eq!(
            slots_of(&settled, 33),
            68,
            "the named provider is admitted in full: {order}"
        );
        assert_eq!(
            slots_of(&settled, 31),
            tables * 103,
            "the named closure prefixes after the provider: {order}"
        );
        assert!(
            refusal_of(&settled, SOFTHSM).is_none(),
            "the provider carries no refusal: {:?}",
            settled.modules_skipped
        );
        let partial = refusal_of(&settled, P11_KIT).expect("prefix partial reported");
        assert!(
            partial
                .reason
                .contains(&format!("{tables} of 64 template tables attached")),
            "{}",
            partial.reason
        );
    }
}

/// The stop-time owned copy preserves the operator-named signal
/// (copy fidelity — the removal-only cursor never re-admits), and a
/// later rebuild over settled providers applies published-only to
/// named and unnamed Detailed closures alike. Generic object
/// identity only — no provider names, offsets or symbols.
#[test]
fn stop_time_copy_preserves_the_signal_that_rebuild_applies() {
    let provider = provider_with_tables(33, SOFTHSM, 1, 68, false);
    let mut named = provider_with_tables(31, P11_KIT, 64, 103, false);
    named.scanned.module_hint = Some(std::path::PathBuf::from(P11_KIT));
    let unnamed = provider_with_tables(31, P11_KIT, 64, 103, false);
    // The stop-time owned copy keeps the scan-time signal.
    assert!(
        own_piece(lower_scanned(&named)).module_named,
        "the stop-time copy keeps the operator-named signal"
    );
    assert!(
        !own_piece(lower_scanned(&unnamed)).module_named,
        "an unnamed closure stays unnamed through the stop-time copy"
    );
    // Providers settled in the first plan; the closure arrives later.
    let settled = scoped_plan(std::slice::from_ref(&provider), AdmissionScope::Named);
    assert_eq!(slots_of(&settled, 33), 68, "the provider settles whole");
    // Named: the reserve-capped prefix after the provider.
    let rebuilt =
        settled.rebuild_from_sources(&[provider.clone(), named], &[], &PinnedObjects::empty());
    let tables = named_closure_prefix_tables();
    assert_eq!(slots_of(&rebuilt, 33), 68, "the provider stays whole");
    assert_eq!(
        slots_of(&rebuilt, 31),
        tables * 103,
        "the named closure takes its prefix in the later rebuild"
    );
    let partial = refusal_of(&rebuilt, P11_KIT).expect("prefix partial reported");
    assert!(
        partial
            .reason
            .contains(&format!("{tables} of 64 template tables attached")),
        "{}",
        partial.reason
    );
    // Unnamed: C1 published-only, never the prefix.
    let mut lone = provider_with_tables(31, P11_KIT, 65, 68, false);
    lone.scanned.tables[64].live_return = true;
    assert!(
        !own_piece(lower_scanned(&lone)).module_named,
        "the C1 closure stays unnamed through the stop-time copy"
    );
    let settled = scoped_plan(std::slice::from_ref(&provider), AdmissionScope::Named);
    let rebuilt = settled.rebuild_from_sources(&[provider, lone], &[], &PinnedObjects::empty());
    assert_eq!(
        slots_of(&rebuilt, 31),
        68,
        "only the published table attaches, no heuristic prefix"
    );
    assert!(
        refusal_of(&rebuilt, P11_KIT).is_none(),
        "published-only admission carries no prefix record: {:?}",
        rebuilt.modules_skipped
    );
    assert_eq!(
        rebuilt.uncorroborated_candidates, 64,
        "the 64 heuristic templates spill as evidence"
    );
}

/// PA-5 I4 twin (reviewer's panic probe): an empty-target leading table
/// (all entries unpinned) with nothing published. Route A admits
/// nothing and must record the whole refusal instead of panicking or
/// emitting a "0 of M" partial.
#[test]
fn empty_leading_table_with_nothing_published_falls_through_to_whole_refusal() {
    let filler = provider_with_tables(50, "/opt/filler.so", 1, 300, true);
    let mut closure = provider_with_tables(31, P11_KIT, 64, 100, false);
    let moved: Vec<Skipped> = closure.scanned.tables[0]
        .entries
        .iter()
        .map(|_| Skipped {
            subject: P11_KIT.to_string(),
            reason: "entry target not pinned".to_string(),
        })
        .collect();
    closure.scanned.tables[0].entries.clear();
    closure.scanned.tables[0].unpinned = moved;
    closure.entry_objects[0].clear();
    closure.forward_verified[0].clear();
    let first = scoped_plan(&[filler.clone(), closure.clone()], AdmissionScope::Named);
    let settled = first.rebuild_from_sources(&[filler, closure], &[], &PinnedObjects::empty());
    assert!(
        !settled
            .modules_skipped
            .iter()
            .any(|s| s.reason.starts_with("0 of ")),
        "never a zero partial: {:?}",
        settled.modules_skipped
    );
    // Late-start closure (in the first plan) with no admitted tables:
    // the whole refusal, not a prefix.
    let refusal = refusal_of(&settled, P11_KIT).expect("whole refusal recorded");
    assert!(
        is_closure_array_refusal(&refusal.reason),
        "falls through to the whole refusal: {}",
        refusal.reason
    );
}

/// Churn twin: shared scope, the last process mapping the closure
/// exits (empty input) and another starts (mixed input again). The
/// Detailed closure holds no slots across the churn.
#[test]
fn shared_scope_closure_churn_holds_published_only() {
    let p11_kit = provider_with_tables(31, P11_KIT, 64, 103, false);
    let trust = provider_with_tables(32, TRUST, 1, 68, true);
    let mixed = [p11_kit.clone(), trust.clone()];
    // Default stops 3 tables short of the reserve, wide stops at K4.
    let tables = if cfg!(feature = "wide-detailed-2112") {
        4
    } else {
        3
    };
    let mut plan = scoped_plan(&mixed, AdmissionScope::Shared);
    plan = plan.rebuild_from_sources(&mixed, &[], &PinnedObjects::empty());
    let settled = plan.slots.len();
    assert_eq!(
        slots_of(&plan, 31),
        0,
        "published-only beside the backend ({tables} tables unused)"
    );
    for _ in 1..=3 {
        plan = plan.rebuild_from_sources(&[], &[], &PinnedObjects::empty());
        plan = plan.rebuild_from_sources(&mixed, &[], &PinnedObjects::empty());
        plan = plan.rebuild_from_sources(&mixed, &[], &PinnedObjects::empty());
    }
    assert_eq!(
        slots_of(&plan, 31),
        0,
        "churned closure stays published-only in shared scope"
    );
    assert_eq!(
        plan.slots.len(),
        settled,
        "churn spends no fresh slots: settled {settled}, now {}",
        plan.slots.len()
    );
}

#[test]
fn plan_token_poison_is_refused_by_the_fence() {
    use crate::discovery::identity::{GraphRefusal, GraphStep};
    use crate::semantics_edge::resources::SemanticResourcePool;

    let retained = scanned_with(TEST_OBJECT, "/retained.so", [0x10]);
    let retired_key = ObjectKey {
        device: Device { major: 8, minor: 1 },
        inode: 43,
    };
    let retired = scanned_with(retired_key, "/retired.so", [0x20]);
    let old = build_from_reconciled_modules(&[retained.clone(), retired]);
    assert_eq!(old.slots.len(), 2);
    let surviving = [retained];
    let pins = PinnedObjects::empty();
    let mut stable = |object: PinnedObjectId| Some(ModuleId(object.0));
    let pool = SemanticResourcePool::default();
    let reserve = pool.reserver();

    // Mid-stream poison trips the fence on the next credit.
    let mut poisoned = old.clone();
    let mut cursor = ConservativePlanCursor::new();
    let sources = ConservativePlanSources::new(&surviving, &[], &pins, false);
    let first = poisoned
        .poll_conservative_rebuild(sources, &mut stable, &mut cursor, &reserve, 1)
        .unwrap();
    assert_eq!(first, GraphStep::Advanced);
    poisoned.poison_token_for_test();
    let sources = ConservativePlanSources::new(&surviving, &[], &pins, false);
    let err = poisoned
        .poll_conservative_rebuild(sources, &mut stable, &mut cursor, &reserve, 1)
        .unwrap_err();
    assert!(matches!(err, GraphRefusal::SourceChanged));

    // A pre-poisoned plan is refused at the first credit, before measuring.
    let mut poisoned = old.clone();
    poisoned.poison_token_for_test();
    let mut cursor = ConservativePlanCursor::new();
    let sources = ConservativePlanSources::new(&surviving, &[], &pins, false);
    let err = poisoned
        .poll_conservative_rebuild(sources, &mut stable, &mut cursor, &reserve, 1)
        .unwrap_err();
    assert!(matches!(err, GraphRefusal::SourceChanged));
    assert!(cursor.plan().is_none());
    assert!(cursor.required_bytes().is_none());
}

#[test]
fn plan_tree_bound_covers_std_btree_allocations() {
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
        let bound = plan_tree_bytes::<K, V>(entries).expect("tight bound fits");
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
        let full = plan_tree_bytes::<K, V>(entries).expect("tight bound fits");
        assert_eq!(
            full,
            expected_bytes::<K, V>(entries),
            "tight node count for {entries} entries"
        );
        let rest = plan_tree_bytes::<K, V>(remaining).expect("tight bound fits");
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
        matches!(
            plan_tree_bytes::<OverAligned, u64>(1),
            Err(crate::discovery::identity::GraphRefusal::Overflow)
        ),
        "over-aligned keys refuse"
    );
    assert!(
        matches!(
            plan_tree_bytes::<u64, OverAligned>(1),
            Err(crate::discovery::identity::GraphRefusal::Overflow)
        ),
        "over-aligned values refuse"
    );
    assert!(
        plan_tree_bytes::<u64, u64>(usize::MAX).is_err(),
        "huge maps refuse instead of wrapping"
    );
}
