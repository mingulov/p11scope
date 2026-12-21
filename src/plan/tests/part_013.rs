
/// An already-loaded unnamed closure with one published table and
/// spilled unpublished templates names its covered table — "1 of
/// 64 template tables attached" — instead of staying silent:
/// templates handed out before the capture started can still be
/// called. Slots, spill and the typed kind keep their Route A
/// values; only the gap record is new.
#[test]
fn already_loaded_unnamed_closure_reports_published_only_partial() {
    let sidecar = provider_with_tables(32, "/opt/sidecar.so", 1, 1, false);
    let mut closure = provider_with_tables(31, P11_KIT, 64, 104, false);
    closure.scanned.tables[63].live_return = true;
    let first = scoped_plan(&[sidecar, closure], AdmissionScope::Named);

    assert_eq!(slots_of(&first, 32), 1, "sidecar provider beside");
    assert_eq!(slots_of(&first, 31), 104, "only the published table");
    assert_eq!(
        first.uncorroborated_candidates, 63,
        "63 unpublished templates are evidence only"
    );
    let partial = refusal_of(&first, P11_KIT).expect("published-only partial reported");
    assert!(
        partial.reason.contains("1 of 64 template tables attached")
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
    let kind = first
        .refused_modules_typed()
        .find(|(object, _, _)| object.0 == 31)
        .map(|(_, _, kind)| kind);
    assert_eq!(kind, Some(RefusalKind::ClosurePrefix));
}

/// Boundary: a mid-capture unnamed closure (alone in the first
/// plan) that spills unpublished templates reports no partial —
/// its templates were not handed out before the capture started,
/// so only the already-loaded spill is a gap.
#[test]
fn mid_capture_unnamed_closure_spills_without_a_partial() {
    let mut closure = provider_with_tables(31, P11_KIT, 64, 104, false);
    closure.scanned.tables[63].live_return = true;
    let first = scoped_plan(std::slice::from_ref(&closure), AdmissionScope::Named);

    assert_eq!(slots_of(&first, 31), 104, "only the published table");
    assert_eq!(
        first.uncorroborated_candidates, 63,
        "63 unpublished templates are evidence only"
    );
    assert!(
        refusal_of(&first, P11_KIT).is_none(),
        "no partial for a mid-capture spill: {:?}",
        first.modules_skipped
    );
}

/// Boundary: a named closure whose prefix is blocked by a refused
/// provider ahead of it falls through to published-only with spill —
/// and stays silent. The partial gap is briefed unnamed-only, so the
/// named layer's covered table is not a gap. Every other gate
/// conjunct holds here (a published-only pass, late start via the
/// admitted sidecar, 63 spilled templates), pinning `!closure_named`.
#[test]
fn named_closure_falling_through_to_published_only_stays_silent() {
    let sidecar = provider_with_tables(32, "/opt/sidecar.so", 1, 1, false);
    let big = provider_with_tables(33, "/opt/big.so", 1, MAX_SLOTS as usize + 88, false);
    let mut closure = provider_with_tables(31, P11_KIT, 64, 103, false);
    closure.scanned.module_hint = Some(std::path::PathBuf::from(P11_KIT));
    closure.scanned.tables[63].live_return = true;
    let first = scoped_plan(&[sidecar, big, closure], AdmissionScope::Named);

    assert_eq!(slots_of(&first, 32), 1, "sidecar provider beside");
    assert_eq!(slots_of(&first, 33), 0, "oversized provider refused");
    assert_eq!(slots_of(&first, 31), 103, "only the published table");
    assert_eq!(
        first.uncorroborated_candidates, 63,
        "63 unpublished templates are evidence only"
    );
    assert!(
        refusal_of(&first, "/opt/big.so").is_some(),
        "the loss ahead is what blocks the prefix: {:?}",
        first.modules_skipped
    );
    assert!(
        refusal_of(&first, P11_KIT).is_none(),
        "no partial for a named fall-through: {:?}",
        first.modules_skipped
    );
    assert_eq!(
        first.modules_skipped.len(),
        1,
        "only the big provider's whole refusal: {:?}",
        first.modules_skipped
    );
}

/// Boundary: an already-loaded unnamed closure that re-admits every
/// table — kept endpoints re-attached in the kept-only retry after a
/// refused growth, nothing spilled — reports no partial. A first-pass
/// published-only closure always spills (the classifier only routes
/// modules with more than four unresolved tables here), so full
/// re-admission is the only no-spill shape; it must never read as an
/// "M of M" gap. Pins the spill conjunct.
#[test]
fn already_loaded_unnamed_closure_readmitting_every_table_reports_no_partial() {
    let sidecar = provider_with_tables(32, "/opt/sidecar.so", 1, 1, false);
    let mut named = provider_with_tables(31, P11_KIT, 64, 3, false);
    named.scanned.module_hint = Some(std::path::PathBuf::from(P11_KIT));
    let first = scoped_plan(&[sidecar, named], AdmissionScope::Named);
    assert_eq!(slots_of(&first, 31), 192, "every table attached whole");
    assert!(
        first.modules_skipped.is_empty(),
        "whole admission names no gap: {:?}",
        first.modules_skipped
    );

    let sidecar = provider_with_tables(32, "/opt/sidecar.so", 1, 1, false);
    let unnamed = provider_with_tables(31, P11_KIT, 64, 3, false);
    let rebuilt = first.rebuild_from_sources(&[sidecar, unnamed], &[], &PinnedObjects::empty());
    assert_eq!(slots_of(&rebuilt, 32), 1, "sidecar kept");
    assert_eq!(slots_of(&rebuilt, 31), 192, "every kept table re-admitted");
    assert_eq!(
        rebuilt.uncorroborated_candidates, 0,
        "nothing spilled in the kept-only retry"
    );
    assert!(
        refusal_of(&rebuilt, P11_KIT).is_none(),
        "no M-of-M partial for a full re-admission: {:?}",
        rebuilt.modules_skipped
    );
    assert!(
        rebuilt.modules_skipped.is_empty(),
        "no gap record at all: {:?}",
        rebuilt.modules_skipped
    );
}

/// Route A: with no prefix holding room, a provider's later growth
/// is admitted whole instead of omitted behind the closure.
#[test]
fn provider_growth_admitted_whole_beside_published_only_closure() {
    let p11_kit = provider_with_tables(31, P11_KIT, 64, 103, false);
    let small = provider_with_tables(32, "/opt/small.so", 1, 68, false);
    let first = scoped_plan(&[p11_kit.clone(), small.clone()], AdmissionScope::Named);
    assert_eq!(slots_of(&first, 32), 68);
    assert_eq!(slots_of(&first, 31), 0, "published-only immediate");
    let settled = first.rebuild_from_sources(&[p11_kit, small], &[], &PinnedObjects::empty());
    assert_eq!(slots_of(&settled, 31), 0, "still published-only");
    let grown = provider_with_tables(32, "/opt/small.so", 1, 250, false);
    let closure = provider_with_tables(31, P11_KIT, 64, 103, false);
    let rebuilt = settled.rebuild_from_sources(&[closure, grown], &[], &PinnedObjects::empty());
    assert_eq!(slots_of(&rebuilt, 32), 250, "growth admitted whole");
    assert_eq!(slots_of(&rebuilt, 31), 0, "closure still takes nothing");
    assert!(refusal_of(&rebuilt, "/opt/small.so").is_none());
}

/// Remote-client exception: an operator-named closure array alone
/// keeps its leading-templates prefix (the p11-kit remote client
/// counts through its attached templates once named with
/// `--module`; its published table races any export probe).
#[test]
fn named_scope_admits_closure_prefix_when_no_provider_competes() {
    let mut p11_kit = provider_with_tables(31, P11_KIT, 64, 103, false);
    p11_kit.scanned.module_hint = Some(std::path::PathBuf::from(P11_KIT));
    let named = scoped_plan(std::slice::from_ref(&p11_kit), AdmissionScope::Named);

    let tables = named_closure_prefix_tables();
    assert_eq!(
        slots_of(&named, 31),
        tables * 103,
        "leading-templates prefix"
    );
    assert_eq!(named.modules_skipped.len(), 1);
    let partial = refusal_of(&named, P11_KIT).expect("prefix partial reported");
    assert!(
        partial
            .reason
            .contains(&format!("{tables} of 64 template tables attached")),
        "{}",
        partial.reason
    );
}

/// Healthy control: a named-scope single provider with no closure family
/// is admitted exactly as before.
#[test]
fn named_scope_single_provider_without_a_closure_family_is_unchanged() {
    let trust = provider_with_tables(32, TRUST, 1, 68, false);
    let named = scoped_plan(std::slice::from_ref(&trust), AdmissionScope::Named);

    assert_eq!(slots_of(&named, 32), 68);
    assert_eq!(named.uncorroborated_candidates, 0);
    assert!(named.modules_skipped.is_empty());
}

/// JK-22a: a corroborated provider that also decodes two heuristic
/// lookalikes gets a prefix in both scopes (its published table plus
/// one heuristic table, the other spilled). The named-scope K4 prefix
/// carries no gap record; the shared-scope prefix carries a named
/// `provider_prefix` partial gap with needed versus attached endpoints.
/// A corroborated module is not held out of the reserve in either case.
#[test]
fn shared_scope_admits_a_provider_prefix_with_a_named_gap() {
    let filled = MAX_SLOTS as usize - 112;
    let filler = provider_with_tables(51, "/opt/filler.so", 1, filled, true);
    let mut mixed = provider_with_tables(52, "/opt/mixed.so", 3, 50, false);
    mixed.scanned.tables[0].live_return = true;
    let modules = [filler, mixed];

    let named = scoped_plan(&modules, AdmissionScope::Named);
    assert_eq!(slots_of(&named, 52), 100, "named scope: a two-table prefix");
    assert_eq!(named.uncorroborated_candidates, 1);
    assert!(named.modules_skipped.is_empty());

    let shared = scoped_plan(&modules, AdmissionScope::Shared);
    assert_eq!(slots_of(&shared, 51), filled);
    assert_eq!(
        slots_of(&shared, 52),
        100,
        "shared scope: the same two-table prefix, never zero"
    );
    let partial = refusal_of(&shared, "/opt/mixed.so").expect("prefix partial");
    assert!(
        partial.reason.contains("100 of 150 endpoints attached")
            && partial.reason.contains("(provider_prefix)"),
        "{}",
        partial.reason
    );
    assert!(
        !partial.reason.contains("are reserved"),
        "a corroborated module is not held out of the reserve: {}",
        partial.reason
    );
}

/// JK-22a: a shared-scope provider whose whole union does not fit but
/// whose leading tables do is admitted on that prefix — never refused
/// whole — with a named `provider_prefix` partial gap stating needed
/// versus attached endpoints. Whole refusal stays only for a provider
/// whose strongest table does not fit within its reserve-aware budget,
/// or whose corroborated (published) tables together do not fit.
#[test]
fn shared_scope_admits_a_provider_prefix_when_whole_does_not_fit() {
    let filled = MAX_SLOTS as usize - 112;
    let filler = provider_with_tables(51, "/opt/filler.so", 1, filled, true);
    let mut mixed = provider_with_tables(52, "/opt/mixed.so", 3, 50, false);
    mixed.scanned.tables[0].live_return = true;
    let shared = scoped_plan(&[filler, mixed], AdmissionScope::Shared);

    assert_eq!(slots_of(&shared, 51), filled, "filler admitted whole");
    // 112 free: whole (150) does not fit, but the published table plus
    // one heuristic table (100) does; the third spills.
    assert_eq!(
        slots_of(&shared, 52),
        100,
        "shared provider takes the prefix that fits, never zero"
    );
    let partial = refusal_of(&shared, "/opt/mixed.so").expect("prefix partial reported");
    assert!(
        partial.reason.contains("100 of 150 endpoints attached"),
        "needed versus attached: {}",
        partial.reason
    );
    assert!(
        partial.reason.contains("(provider_prefix)"),
        "the remainder carries the named gap: {}",
        partial.reason
    );
    assert!(
        is_provider_prefix(&partial.reason),
        "recognized as a provider prefix: {}",
        partial.reason
    );
    assert!(
        !is_growth_omission(&partial.reason)
            && whole_refusal_needed_count(&partial.reason).is_none(),
        "neither a growth omission nor a whole refusal: {}",
        partial.reason
    );
}

/// The rc16 desktop census as merge inputs: host softokn 212 and
/// opensc 105 corroborated, snap softokn 212 corroborated, trust 68
/// and nssckbi 68 heuristic — one table each, inodes in decision
/// order. Shared by the refusal reproduction and its wide-build
/// sibling so the two assert over the same standing set.
fn desktop_census_modules() -> [ReconciledModule; 5] {
    [
        provider_with_tables(71, "/opt/libsoftokn3.so", 1, 212, true),
        provider_with_tables(72, "/opt/opensc-pkcs11.so", 1, 105, true),
        provider_with_tables(73, "/opt/snap-libsoftokn3.so", 1, 212, true),
        provider_with_tables(74, "/opt/p11-kit-trust.so", 1, 68, false),
        provider_with_tables(75, "/opt/libnssckbi.so", 1, 68, false),
    ]
}

/// Desktop census (rc16 runs #5/#6): host softokn 212 + opensc 105
/// are admitted and snap softokn 212, p11-kit-trust 68 and nssckbi
/// 68 are refused whole at the 512-slot budget — the reproduction
/// the attach-slot fix turns green via its wide-build sibling.
#[cfg(not(feature = "wide-detailed-2112"))]
#[test]
fn desktop_census_refuses_snap_softokn_and_trust_at_512() {
    let census = desktop_census_modules();
    for (module, class) in census.iter().zip([
        "corroborated",
        "corroborated",
        "corroborated",
        "heuristic",
        "heuristic",
    ]) {
        assert_eq!(
            classify_scanned_object(std::slice::from_ref(module)).0,
            class,
            "the deciding class of {}",
            module.scanned.path
        );
    }
    let plan = scoped_plan(&census, AdmissionScope::Shared);
    assert_eq!(slots_of(&plan, 71), 212, "host softokn admitted whole");
    assert_eq!(slots_of(&plan, 72), 105, "opensc admitted whole");
    assert_eq!(plan.slots.len(), 317, "317 in use, as in rc16");
    assert_eq!(plan.modules_skipped.len(), 3, "{:?}", plan.modules_skipped);
    for (path, needed) in [
        ("/opt/snap-libsoftokn3.so", 212),
        ("/opt/p11-kit-trust.so", 68),
        ("/opt/libnssckbi.so", 68),
    ] {
        let refusal = refusal_of(&plan, path).expect("a whole refusal");
        assert_eq!(
            whole_refusal_needed_count(&refusal.reason),
            Some(needed),
            "the complete fresh demand: {}",
            refusal.reason
        );
    }
    let trust = refusal_of(&plan, "/opt/p11-kit-trust.so").expect("trust refused");
    assert!(
        trust.reason.contains("are reserved"),
        "317 + 68 = 385 exceeds the 384 heuristic ceiling: {}",
        trust.reason
    );
}

/// Wide-build sibling of the desktop census: at the default
/// 2,112-slot budget every standing provider of the rc16 set is
/// admitted — 665 slots, no refusal.
#[cfg(feature = "wide-detailed-2112")]
#[test]
fn desktop_census_admits_every_provider_at_default_width() {
    let census = desktop_census_modules();
    let plan = scoped_plan(&census, AdmissionScope::Shared);
    assert_eq!(slots_of(&plan, 71), 212, "host softokn admitted whole");
    assert_eq!(slots_of(&plan, 72), 105, "opensc admitted whole");
    assert_eq!(slots_of(&plan, 73), 212, "snap softokn admitted whole");
    assert_eq!(slots_of(&plan, 74), 68, "trust admitted whole");
    assert_eq!(slots_of(&plan, 75), 68, "nssckbi admitted whole");
    assert_eq!(plan.slots.len(), 665, "the whole standing set fits");
    assert!(
        plan.modules_skipped.is_empty(),
        "no refusal at the wide budget: {:?}",
        plan.modules_skipped
    );
}

/// Fedora churn shape: opensc 105 + softhsm 68 stay while a 241-slot
/// file leaves; the rebuild carries 414 lifetime slots and refuses
/// p11-kit-trust 68 although the 173 active endpoints plus 68 would
/// fit — no retired slot is cleared for reuse here, and the different
/// path/identity forbids cross-file reclaim, so churn starves later
/// admissions. Only the 512 build can show it: the wide budget fits
/// 414 + 68 under its heuristic ceiling.
#[cfg(not(feature = "wide-detailed-2112"))]
#[test]
fn churn_retired_slots_starve_trust() {
    let opensc = provider_with_tables(81, "/opt/opensc-pkcs11.so", 1, 105, true);
    let softhsm = provider_with_tables(82, "/opt/libsofthsm2.so", 1, 68, true);
    let churn = provider_with_tables(83, "/opt/churn-pkcs11.so", 1, 241, true);
    let trust = provider_with_tables(84, "/opt/p11-kit-trust.so", 1, 68, false);
    let first = scoped_plan(
        &[opensc.clone(), softhsm.clone(), churn],
        AdmissionScope::Shared,
    );
    assert_eq!(first.slots.len(), 414, "opensc + softhsm + churn");
    let rebuilt =
        first.rebuild_from_sources(&[opensc, softhsm, trust], &[], &PinnedObjects::empty());
    assert_eq!(slots_of(&rebuilt, 81), 105, "opensc kept");
    assert_eq!(slots_of(&rebuilt, 82), 68, "softhsm kept");
    let refusal =
        refusal_of(&rebuilt, "/opt/p11-kit-trust.so").expect("trust refused by dead slots");
    assert_eq!(
        whole_refusal_needed_count(&refusal.reason),
        Some(68),
        "the complete fresh demand: {}",
        refusal.reason
    );
}

/// F2 RED twin (slot reclaim): same-file short-lived churn in a shared
/// capture must not starve a later exact table. Thirty-two generations
/// of the same 68-entry provider file (same ObjectKey, new pin IDs)
/// retire quiescent (revivable), then the exact table reappears on a
/// new pin for the same file. It must attach (reusing retired
/// indices), not refuse for dead slots. Covers both 512 and 2112
/// ceilings (8 and 32 generations fill them).
#[test]
fn slot_reclaim_same_file_churn_then_exact_shared() {
    let gen1 = provider_with_tables(82, "/opt/libsofthsm2.so", 1, 68, true);
    let mut plan = scoped_plan(std::slice::from_ref(&gen1), AdmissionScope::Shared);
    assert_eq!(plan.slots.len(), 68, "gen1 admits");
    plan.object_identities
        .insert(PinnedObjectId(82), test_identity(82, "sha-churn"));
    for generation in 1u32..32u32 {
        let rebuilt = plan.rebuild_from_sources(&[], &[], &PinnedObjects::empty());
        plan.extend_exact(rebuilt).unwrap();
        plan.revivable.clone_from(&plan.retired_keys);
        let mut churn = provider_with_tables(82, "/opt/libsofthsm2.so", 1, 68, true);
        let pin = PinnedObjectId(100 + generation);
        churn.object = pin;
        churn.entry_objects = vec![vec![pin; 68]];
        let identities = BTreeMap::from([(pin, test_identity(82, "sha-churn"))]);
        let rebuilt = plan.rebuild_from_sources_with_identities(
            std::slice::from_ref(&churn),
            &[],
            &identities,
        );
        plan.extend_exact(rebuilt).unwrap();
    }
    let rebuilt = plan.rebuild_from_sources(&[], &[], &PinnedObjects::empty());
    plan.extend_exact(rebuilt).unwrap();
    let live_objects: BTreeSet<_> = plan
        .slots
        .iter()
        .map(|slot| slot.object)
        .chain(plan.modules.iter().map(|module| module.object))
        .collect();
    assert!(
        plan.object_identities
            .keys()
            .all(|object| live_objects.contains(object)),
        "identities are bounded to live and retired cells"
    );
    let live_keys: BTreeSet<_> = plan.slots.iter().map(AttachKey::of).collect();
    assert!(
        plan.slot_ordinals.keys().all(|key| live_keys.contains(key)),
        "ordinals are bounded to live and retired cells"
    );
    plan.revivable.clone_from(&plan.retired_keys);
    let mut exact = provider_with_tables(82, "/opt/libsofthsm2.so", 1, 68, true);
    exact.object = PinnedObjectId(84);
    exact.entry_objects = vec![vec![PinnedObjectId(84); 68]];
    let identities = BTreeMap::from([(PinnedObjectId(84), test_identity(82, "sha-churn"))]);
    let rebuilt =
        plan.rebuild_from_sources_with_identities(std::slice::from_ref(&exact), &[], &identities);
    assert!(
        rebuilt.modules_skipped.is_empty(),
        "exact attaches after same-file churn (F2): {:?}",
        rebuilt.modules_skipped
    );
    assert_eq!(
        rebuilt
            .slots
            .iter()
            .filter(|slot| slot.object == PinnedObjectId(84))
            .count(),
        68,
        "exact gets 68 slots"
    );
    plan.extend_exact(rebuilt).unwrap();
    assert_eq!(
        plan.active_slot_count(),
        68,
        "exact active, calls countable"
    );
    assert_eq!(plan.module_ambiguous, 0, "one module owns the cells");
}

/// F2 companion RED (reserve): heuristic churn in a named capture must
/// leave the reserve for a later exact table. Thirty-two heuristic
/// generations (distinct files) retire, then the exact corroborated
/// table arrives. Covers both ceilings.
#[test]
fn slot_reclaim_heuristic_churn_named_leaves_reserve_for_exact() {
    let gen1 = provider_with_tables(85, "/opt/churn1.so", 1, 68, false);
    let mut plan = scoped_plan(std::slice::from_ref(&gen1), AdmissionScope::Named);
    assert_eq!(plan.slots.len(), 68, "gen1 heuristic admits");
    for generation in 1u32..32u32 {
        let rebuilt = plan.rebuild_from_sources(&[], &[], &PinnedObjects::empty());
        plan.extend_exact(rebuilt).unwrap();
        let churn = provider_with_tables(
            200 + generation,
            &format!("/opt/churn{generation}.so"),
            1,
            68,
            false,
        );
        let rebuilt =
            plan.rebuild_from_sources(std::slice::from_ref(&churn), &[], &PinnedObjects::empty());
        plan.extend_exact(rebuilt).unwrap();
    }
    let rebuilt = plan.rebuild_from_sources(&[], &[], &PinnedObjects::empty());
    plan.extend_exact(rebuilt).unwrap();
    let exact = provider_with_tables(82, "/opt/libsofthsm2.so", 1, 68, true);
    let rebuilt =
        plan.rebuild_from_sources(std::slice::from_ref(&exact), &[], &PinnedObjects::empty());
    assert!(
        rebuilt.modules_skipped.is_empty(),
        "exact admits after heuristic churn (reserve): {:?}",
        rebuilt.modules_skipped
    );
    assert_eq!(
        rebuilt
            .slots
            .iter()
            .filter(|slot| slot.object == PinnedObjectId(82))
            .count(),
        68,
        "exact gets 68 slots"
    );
}

/// I3: the named reserve arms on endpoints that departed, not on failed
/// attaches. A still-listed inactive endpoint is retried, so a provider
/// that fits the raw budget is admitted; once the departed keys leave the
/// discovery input, the reserve refuses a newcomer that would cross the
/// reserve-free ceiling.
#[test]
fn named_reserve_arms_on_departed_endpoints_not_failed_attaches() {
    let ceiling = MAX_SLOTS as usize - shared_scope_reserve(MAX_SLOTS as usize);
    let filler = provider_with_tables(51, "/opt/filler.so", 1, ceiling - 30, true);
    let busy = provider_with_tables(52, "/opt/busy.so", 1, 30, false);
    let mut plan = scoped_plan(&[filler.clone(), busy.clone()], AdmissionScope::Named);
    assert_eq!(plan.slots.len(), ceiling);
    for position in 0..plan.slots.len() {
        if plan.slots[position].object == PinnedObjectId(52) {
            plan.deactivate(position as u32);
        }
    }
    assert_eq!(plan.active_slot_count(), ceiling - 30);
    // Failed attaches: the 30 endpoints are still listed, so the reserve
    // is not armed and a newcomer that fits the raw budget is admitted.
    let late = provider_with_tables(53, "/opt/late.so", 1, 20, false);
    let rebuilt = plan.rebuild_from_sources(
        &[filler.clone(), busy.clone(), late.clone()],
        &[],
        &PinnedObjects::empty(),
    );
    assert!(
        rebuilt.modules_skipped.is_empty(),
        "a still-listed retry does not arm the reserve: {:?}",
        rebuilt.modules_skipped
    );
    assert_eq!(slots_of(&rebuilt, 53), 20, "the newcomer is admitted");
    plan.extend_exact(rebuilt).unwrap();
    // The busy provider departs: the next extend retires its endpoints
    // and remembers them as churn.
    let rebuilt = plan.rebuild_from_sources(
        &[filler.clone(), late.clone()],
        &[],
        &PinnedObjects::empty(),
    );
    plan.extend_exact(rebuilt).unwrap();
    assert_eq!(
        plan.retired_slots.len(),
        60,
        "the departure is remembered beside the failed-attach holes"
    );
    // Now a new heuristic provider crosses the reserve-free ceiling and
    // is refused whole with the named-reserve wording.
    let newcomer = provider_with_tables(54, "/opt/newcomer.so", 1, 40, false);
    let rebuilt =
        plan.rebuild_from_sources(&[filler, late, newcomer], &[], &PinnedObjects::empty());
    let skipped = refusal_of(&rebuilt, "/opt/newcomer.so").expect("reserve refusal");
    assert!(
        skipped.reason.contains("are reserved"),
        "the named reserve refuses the newcomer: {}",
        skipped.reason
    );
    plan.extend_exact(rebuilt).unwrap();
    assert_eq!(plan.active_slot_count(), ceiling - 30 + 20);
}

/// An already-admitted heuristic module keeps its active endpoints but
/// its *new* growth never enters the shared corroborated reserve. The
/// first plan fills the reserve-free ceiling exactly (1,574 corroborated
/// plus 10 heuristic = 1,584); a rescan that re-lists those 10 and adds
/// a 528-entry second table attaches only the kept 10. Without the
/// reserve on kept growth the module would consume the whole reserve and
/// reach MAX_SLOTS (2,112).
#[test]
fn slot_reclaim_shared_heuristic_growth_stays_out_of_reserve() {
    let capacity = MAX_SLOTS as usize;
    let reserve = shared_scope_reserve(MAX_SLOTS as usize);
    let ceiling = capacity - reserve;
    let filler = provider_with_tables(51, "/opt/filler.so", 1, ceiling - 10, true);
    let initial = provider_with_tables(52, "/opt/grown.so", 1, 10, false);
    let mut plan = scoped_plan(&[filler.clone(), initial], AdmissionScope::Shared);
    assert_eq!(
        plan.slots.len(),
        ceiling,
        "the first plan fills the reserve-free ceiling"
    );
    let mut grown = provider_with_tables(52, "/opt/grown.so", 2, 10, false);
    let growth: Vec<(&'static str, u32, u64)> = (0..reserve)
        .map(|entry| ("C_Sign", 52, 0x10_0000 + entry as u64 * 8))
        .collect();
    replace_table_targets(&mut grown, 1, &growth);
    let rebuilt = plan.rebuild_from_sources(&[filler, grown], &[], &PinnedObjects::empty());
    assert_eq!(
        rebuilt.slots.len(),
        ceiling,
        "heuristic kept-growth stays at capacity - reserve"
    );
    assert_eq!(
        slots_of(&rebuilt, 52),
        10,
        "the module keeps its already-admitted endpoints"
    );
    let omission = refusal_of(&rebuilt, "/opt/grown.so").expect("growth omission recorded");
    assert!(
        is_growth_omission(&omission.reason),
        "the reserve refusal is a growth omission: {}",
        omission.reason
    );
    assert_eq!(
        growth_omitted_count(&omission.reason),
        Some(reserve),
        "the whole new table is omitted: {}",
        omission.reason
    );
    let delta = plan.extend_exact(rebuilt).unwrap();
    assert_eq!(delta.new.len(), 0, "no fresh slot is minted");
    assert_eq!(plan.slots.len(), ceiling, "no slot burns into the reserve");
    assert_eq!(
        plan.active_slot_count(),
        ceiling,
        "every admitted endpoint stays active"
    );
}

/// Pin migration RED (coverage): same-file pin churn without quiescence
/// must not retire gap. Gen1 active (68, pin 82, same file), then Gen2
/// same file new pin (83, same ObjectKey/path/offsets/names) arrives with
/// Gen1 still active (no rebuild-empty retire, no revivable set — links
/// still attached, file-based shared). It must migrate in place (lifetime
/// stays 68, active 68, no retire/new delta, object IDs update to new pin,
/// counts continue), not retire+admit fresh (136 lifetime, 68 retire + 68
/// new, blind gap with detach/attach).
#[test]
fn slot_reclaim_pin_migration_same_file_no_gap() {
    let gen1 = provider_with_tables(82, "/opt/libsofthsm2.so", 1, 68, true);
    let mut plan = scoped_plan(std::slice::from_ref(&gen1), AdmissionScope::Shared);
    assert_eq!(plan.slots.len(), 68, "gen1 admits");
    assert_eq!(plan.active_slot_count(), 68, "gen1 active");
    plan.object_identities
        .insert(PinnedObjectId(82), test_identity(82, "sha-migrate"));
    let mut gen2 = provider_with_tables(82, "/opt/libsofthsm2.so", 1, 68, true);
    gen2.object = PinnedObjectId(83);
    gen2.entry_objects = vec![vec![PinnedObjectId(83); 68]];
    let identities = BTreeMap::from([(PinnedObjectId(83), test_identity(82, "sha-migrate"))]);
    let rebuilt =
        plan.rebuild_from_sources_with_identities(std::slice::from_ref(&gen2), &[], &identities);
    assert!(
        rebuilt.modules_skipped.is_empty(),
        "gen2 same-file admits: {:?}",
        rebuilt.modules_skipped
    );
    let delta = plan.extend_exact(rebuilt).unwrap();
    assert_eq!(delta.retire.len(), 0, "no retire gap on pin migration");
    assert_eq!(delta.new.len(), 0, "no fresh slots on pin migration");
    assert_eq!(plan.slots.len(), 68, "lifetime stays 68 via migration");
    assert_eq!(
        plan.active_slot_count(),
        68,
        "stays active, calls countable"
    );
    assert!(
        plan.slots
            .iter()
            .all(|slot| slot.object == PinnedObjectId(83)),
        "object IDs migrate to new pin"
    );
}

/// Semantic pin migration RED (coverage): same-file pin churn with semantic
/// slots (non-zero descriptors, authorized names) must migrate without false
/// ambiguity. Gen1 active semantic (68, pin 82, same file, descriptors 1),
/// then Gen2 same file new pin (83, same ObjectKey/path/offsets/names/
/// descriptors) arrives with Gen1 still active (no revivable, links still
/// attached). It must migrate in place (lifetime 68, active 68, no retire/new,
/// object IDs 83, module_ambiguous 0 via same-file stable IDs), not retire+admit
/// fresh (136 lifetime, 68+68 delta) due to fresh ModuleIds causing Ambiguous
/// on semantic descriptors.
#[test]
fn slot_reclaim_pin_migration_semantic_no_ambiguity() {
    let gen1 = provider_with_tables(82, "/opt/libsofthsm2.so", 1, 68, true);
    let mut plan = scoped_plan(std::slice::from_ref(&gen1), AdmissionScope::Shared);
    assert_eq!(plan.slots.len(), 68, "gen1 admits");
    plan.object_identities
        .insert(PinnedObjectId(82), test_identity(82, "sha-semantic"));
    let descriptor = crate::kinds::function_id("C_Sign").unwrap() + 1;
    let semantics = crate::kinds::DESCRIPTORS[descriptor as usize];
    for slot in &mut plan.slots {
        slot.descriptor_index = descriptor;
        slot.semantics = semantics;
        slot.semantic_authorized = true;
    }
    assert_eq!(plan.active_slot_count(), 68, "gen1 active semantic");
    let mut gen2 = provider_with_tables(82, "/opt/libsofthsm2.so", 1, 68, true);
    gen2.object = PinnedObjectId(83);
    gen2.entry_objects = vec![vec![PinnedObjectId(83); 68]];
    let identities = BTreeMap::from([(PinnedObjectId(83), test_identity(82, "sha-semantic"))]);
    let mut rebuilt =
        plan.rebuild_from_sources_with_identities(std::slice::from_ref(&gen2), &[], &identities);
    assert!(
        rebuilt.modules_skipped.is_empty(),
        "gen2 same-file admits: {:?}",
        rebuilt.modules_skipped
    );
    for slot in &mut rebuilt.slots {
        slot.descriptor_index = descriptor;
        slot.semantics = semantics;
        slot.semantic_authorized = true;
    }
    let delta = plan.extend_exact(rebuilt).unwrap();
    assert_eq!(delta.retire.len(), 0, "no retire gap on semantic migration");
    assert_eq!(delta.new.len(), 0, "no fresh slots on semantic migration");
    assert_eq!(plan.slots.len(), 68, "lifetime stays 68 via migration");
    assert_eq!(plan.active_slot_count(), 68, "stays active");
    assert_eq!(
        plan.module_ambiguous, 0,
        "no false ambiguity via stable IDs"
    );
    assert!(
        plan.slots
            .iter()
            .all(|slot| slot.object == PinnedObjectId(83)),
        "object IDs migrate to new pin"
    );
}

/// One retired cell may be reoccupied by exactly one returning target
/// per rebuild. Two pins of the same verified file arrive together
/// after the old generation retired: the first rides the retired
/// indices, the second is charged fresh (no aliasing, no overwritten
/// slot, no double-claimed position).
#[test]
fn slot_reclaim_never_claims_one_retired_cell_twice() {
    let gen1 = provider_with_tables(82, "/opt/libsofthsm2.so", 1, 68, true);
    let mut plan = scoped_plan(std::slice::from_ref(&gen1), AdmissionScope::Shared);
    plan.object_identities
        .insert(PinnedObjectId(82), test_identity(82, "sha-twin"));
    let rebuilt = plan.rebuild_from_sources(&[], &[], &PinnedObjects::empty());
    plan.extend_exact(rebuilt).unwrap();
    plan.revivable.clone_from(&plan.retired_keys);
    assert_eq!(plan.retired_slots.len(), 68, "the old generation retired");
    let mut first = provider_with_tables(82, "/opt/libsofthsm2.so", 1, 68, true);
    first.object = PinnedObjectId(90);
    first.entry_objects = vec![vec![PinnedObjectId(90); 68]];
    let mut second = provider_with_tables(82, "/opt/libsofthsm2.so", 1, 68, true);
    second.object = PinnedObjectId(91);
    second.entry_objects = vec![vec![PinnedObjectId(91); 68]];
    let identities = BTreeMap::from([
        (PinnedObjectId(90), test_identity(82, "sha-twin")),
        (PinnedObjectId(91), test_identity(82, "sha-twin")),
    ]);
    let rebuilt = plan.rebuild_from_sources_with_identities(&[first, second], &[], &identities);
    assert_eq!(
        rebuilt.reclaimed.len(),
        68,
        "one pin rides the retired cells, the other pays fresh"
    );
    let positions: BTreeSet<_> = rebuilt.reclaimed.values().copied().collect();
    assert_eq!(positions.len(), 68, "no retired position is ticketed twice");
    let delta = plan.extend_exact(rebuilt).unwrap();
    let indices: BTreeSet<u32> = delta.new.iter().map(|slot| slot.index).collect();
    assert_eq!(
        indices.len(),
        delta.new.len(),
        "every returning target gets its own index"
    );
    assert_eq!(plan.slots.len(), 136, "68 reclaimed + 68 fresh");
    assert_eq!(plan.slot_by_key.len(), 136, "every key has one slot");
    plan.validate_slot_index().expect("a consistent slot index");
}

/// A ticket issued for a table that spilled is not a claim: it must not
/// consume the retired position or mark its key claimed, so a later group
/// in the same merge can still reoccupy that position. Group A's second
/// heuristic table spills against the reserve and targets object 92; group
/// B is another pin of the same file whose own key is reclaimable to that
/// retired cell.
#[test]
fn slot_reclaim_spilled_ticket_does_not_block_a_later_group() {
    let capacity = MAX_SLOTS as usize;
    let ceiling = capacity - shared_scope_reserve(MAX_SLOTS as usize);
    let old = provider_with_tables(82, "/opt/obj92.so", 1, 1, false);
    let mut plan = scoped_plan(std::slice::from_ref(&old), AdmissionScope::Named);
    plan.object_identities
        .insert(PinnedObjectId(82), test_identity(82, "sha-spill"));
    let rebuilt = plan.rebuild_from_sources(&[], &[], &PinnedObjects::empty());
    plan.extend_exact(rebuilt).unwrap();
    plan.revivable.clone_from(&plan.retired_keys);
    assert_eq!(plan.retired_slots.len(), 1, "the old generation retired");

    // The retired cell counts in the in-use total, so the filler leaves
    // room for one fresh table below the ceiling, not two.
    let filler = provider_with_tables(51, "/opt/filler.so", 1, ceiling - 3, true);
    let mut spanning = provider_with_tables(90, "/opt/a.so", 2, 1, false);
    replace_table_targets(
        &mut spanning,
        1,
        &[("C_Sign", 92, 0), ("C_Sign", 92, 8), ("C_Sign", 92, 16)],
    );
    let later = provider_with_tables(91, "/opt/obj92.so", 1, 1, false);
    let identities = BTreeMap::from([
        (PinnedObjectId(91), test_identity(82, "sha-spill")),
        (PinnedObjectId(92), test_identity(82, "sha-spill")),
    ]);
    let rebuilt =
        plan.rebuild_from_sources_with_identities(&[filler, spanning, later], &[], &identities);
    let phantom = AttachKey {
        object: PinnedObjectId(92),
        file_offset: 0,
    };
    let later_key = AttachKey {
        object: PinnedObjectId(91),
        file_offset: 0,
    };
    assert!(
        !rebuilt.reclaimed.contains_key(&phantom),
        "the spilled table's ticket is not committed: {:?}",
        rebuilt.reclaimed
    );
    assert_eq!(
        rebuilt.reclaimed.get(&later_key),
        Some(&0),
        "the later pin claims the retired position: {:?}",
        rebuilt.reclaimed
    );
    let delta = plan.extend_exact(rebuilt).unwrap();
    assert!(
        delta.new.iter().any(|slot| slot.index == 0),
        "the retired index is reoccupied, not a fresh slot: {:?}",
        delta.new.iter().map(|slot| slot.index).collect::<Vec<_>>()
    );
    assert_eq!(
        plan.slots.len(),
        ceiling - 1,
        "no fresh slot is minted beside the reclaimed cell"
    );
    assert_eq!(
        plan.active_slot_count(),
        ceiling - 1,
        "every admitted endpoint stays active"
    );
    assert!(plan.retired_slots.is_empty(), "nothing stays retired");
}
