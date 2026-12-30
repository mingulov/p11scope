
/// Edge-sizing twin: one caller with 200 edges sorts last behind
/// 1,023 single-credit siblings. A stop inside the edge sizing
/// must abort the plan partway — bounded sizing visits with the
/// waiter's evidence intact — and the quiet resumes defer it past
/// the credit boundary first, then fold it exactly once.
#[test]
fn fold_edge_heavy_last_caller_sizing_aborts_and_defers_exact() {
    const EDGES: u64 = 200;
    const SIBLINGS: u32 = 1023;
    let (mut native, _live) = NativeScene::new();
    let domain = native.domain;
    let mut ids = Vec::new();
    for caller in 0..SIBLINGS {
        let id = stage_exited_caller(&mut native, 5030 + caller, 100);
        native.scene.coordinator.binder.stage_cookie_for_test(
            domain,
            10_000 + u64::from(caller),
            0,
            Some(id),
        );
        ids.push(id);
    }
    let heavy = stage_exited_caller(&mut native, 5030 + SIBLINGS, 100);
    for edge in 0..EDGES {
        native
            .scene
            .coordinator
            .registry_mut()
            .scripted_module_edge(
                ModuleKey::known(crate::discovery::identity::KernelFileIdentity::scripted(8, 1, 7000 + edge), None),
                heavy,
            );
    }
    ids.push(heavy);
    assert_eq!(
        ids.iter().max(),
        Some(&heavy),
        "the edge-heavy caller sorts last, past its affordable window"
    );
    native.scene.coordinator.note_rendered_callers(&ids);
    // Quiet through the entry gate and the 47 scan laps (1,024
    // rendered + 1,024 candidates + 1,023 cookies), tripped at the
    // next check: the second sizing lap over the 200 edges.
    let checks = std::cell::Cell::new(0u64);
    let stop = || {
        checks.set(checks.get() + 1);
        checks.get() > 49
    };
    assert_eq!(
        native
            .scene
            .coordinator
            .retire_rendered_callers_with_stop(300, None, &stop)
            .retired,
        0,
        "a stop inside the edge sizing folds nothing"
    );
    let visits = native.scene.coordinator.fold_edge_sizing_visits_for_test();
    assert!(
        (1..EDGES).contains(&visits),
        "the sizing scan aborts partway on stop, after {visits} of {EDGES}"
    );
    assert_eq!(checks.get(), 50, "the trip fires at the second sizing lap");
    assert!(
        native.scene.coordinator.adapter.record(heavy).is_some(),
        "no row folds on the aborted pass"
    );
    assert_eq!(
        native.scene.coordinator.registry().edges_of(heavy).count(),
        EDGES as usize,
        "the waiter's edges stay live past the trip"
    );
    assert_eq!(
        native.scene.coordinator.rendered_len_for_test(),
        1024,
        "every row waits out the stop in the carry"
    );
    // The quiet resume folds the siblings and defers the heavy
    // caller past the credit boundary with its evidence intact.
    assert_eq!(
        native
            .scene
            .coordinator
            .retire_rendered_callers(400, None)
            .retired,
        u64::from(SIBLINGS),
        "one remaining credit does not admit 4 credits of edge work"
    );
    assert!(
        native.scene.coordinator.adapter.record(heavy).is_some(),
        "the edge-heavy caller waits past the credit boundary"
    );
    assert_eq!(
        native.scene.coordinator.registry().edges_of(heavy).count(),
        EDGES as usize,
        "the waiting row keeps its edges"
    );
    assert_eq!(
        native.scene.coordinator.rendered_len_for_test(),
        1,
        "exactly one row waits past the cap"
    );
    // The final resume folds it exactly once.
    assert_eq!(
        native
            .scene
            .coordinator
            .retire_rendered_callers(500, None)
            .retired,
        1,
        "the remainder resumes without a re-note"
    );
    assert!(
        native.scene.coordinator.adapter.record(heavy).is_none(),
        "the heavy row eventually folds"
    );
    assert_eq!(
        native.scene.coordinator.registry().edges_of(heavy).count(),
        0,
        "every heavy edge folds"
    );
    assert_eq!(
        native.scene.coordinator.rendered_len_for_test(),
        0,
        "no row waits past the resume"
    );
    assert_eq!(
        native.scene.coordinator.retired_caller_rows_for_test(),
        1024,
        "every row publishes exactly once"
    );
}

/// Summary-sizing twin: one caller with 500 count-ownership
/// summaries sorts last behind 1,023 single-credit siblings. The
/// admission cost must count the summaries: the waiter defers past
/// the credit boundary with its summaries intact, then folds
/// exactly once with every summary removed.
#[test]
fn fold_summary_heavy_last_caller_defers_and_cleans_exact() {
    const SUMMARIES: u32 = 500;
    const SIBLINGS: u32 = 1023;
    let (mut native, _live) = NativeScene::new();
    let domain = native.domain;
    let mut ids = Vec::new();
    for caller in 0..SIBLINGS {
        let id = stage_exited_caller(&mut native, 5030 + caller, 100);
        native.scene.coordinator.binder.stage_cookie_for_test(
            domain,
            10_000 + u64::from(caller),
            0,
            Some(id),
        );
        ids.push(id);
    }
    let heavy = stage_exited_caller(&mut native, 5030 + SIBLINGS, 100);
    for object in 0..SUMMARIES {
        assert!(
            native
                .scene
                .coordinator
                .pairs.count_ownership
                .register_pair(heavy, object, 0),
            "the summary fits"
        );
    }
    ids.push(heavy);
    assert_eq!(
        ids.iter().max(),
        Some(&heavy),
        "the summary-heavy caller sorts last, past its affordable window"
    );
    native.scene.coordinator.note_rendered_callers(&ids);
    assert_eq!(
        native
            .scene
            .coordinator
            .retire_rendered_callers(300, None)
            .retired,
        u64::from(SIBLINGS),
        "one remaining credit does not admit 8 credits of summary work"
    );
    assert!(
        native.scene.coordinator.adapter.record(heavy).is_some(),
        "the summary-heavy caller waits past the credit boundary"
    );
    assert_eq!(
        native
            .scene
            .coordinator
            .pairs.count_ownership
            .summary_count_for_test(heavy),
        SUMMARIES as usize,
        "the waiting row keeps its summaries"
    );
    assert_eq!(
        native.scene.coordinator.rendered_len_for_test(),
        1,
        "exactly one row waits past the cap"
    );
    assert_eq!(
        native
            .scene
            .coordinator
            .fold_summary_sizing_visits_for_test(),
        u64::from(SUMMARIES),
        "planning sizes every summary"
    );
    assert_eq!(
        native
            .scene
            .coordinator
            .retire_rendered_callers(400, None)
            .retired,
        1,
        "the remainder resumes without a re-note"
    );
    assert!(
        native.scene.coordinator.adapter.record(heavy).is_none(),
        "the heavy row eventually folds"
    );
    assert_eq!(
        native
            .scene
            .coordinator
            .pairs.count_ownership
            .summary_count_for_test(heavy),
        0,
        "the fold removes every summary"
    );
    assert_eq!(
        native.scene.coordinator.rendered_len_for_test(),
        0,
        "no row waits past the resume"
    );
    assert_eq!(
        native.scene.coordinator.retired_caller_rows_for_test(),
        1024,
        "every row publishes exactly once"
    );
}

/// Stage one exited caller with exact member counts for a staged-cutoff
/// twin: `binder` cookie sequences plus small counts of every other
/// member kind. The helper leaves the registry unpublished and the
/// row unnoted; the twin publishes and notes.
#[allow(clippy::too_many_arguments)]
fn stage_cutoff_caller(
    native: &mut NativeScene,
    pid: u32,
    binder: u64,
    targets: u64,
    recoveries: u64,
    edges: u64,
    instances: u64,
    summaries: u32,
) -> CallerId {
    let domain = native.domain;
    // Globally keyed members (sequences, pairs, instances) salt by pid
    // so two heavies share one scene without colliding; edges and
    // summaries key per caller already.
    let salt = u64::from(pid) * 1_000_000;
    let heavy = stage_exited_caller(native, pid, 100);
    for sequence in 0..binder {
        native.scene.coordinator.binder.stage_cookie_for_test(
            domain,
            salt + 100 + sequence,
            sequence,
            Some(heavy),
        );
    }
    for target in 0..targets {
        let key = PairKey::scripted(domain, salt + 500 + target, target, target as u32);
        native.scene.coordinator.pairs.pair_targets.insert(
            key,
            PairTarget::scripted_bound(
                heavy,
                ModuleKey::known(crate::discovery::identity::KernelFileIdentity::scripted(8, 1, 7000), None),
                0,
                10,
                10,
            ),
        );
        native.scene.coordinator.recovery.recovery_order.push(key);
    }
    for recovery in 0..recoveries {
        let key = PairKey::scripted(domain, salt + 1500 + recovery, recovery, recovery as u32);
        native
            .scene
            .coordinator
            .recovery.recoveries
            .insert(key, PairRecovery::scripted(heavy, 0, ModuleId(3)));
        native.scene.coordinator.recovery.recovery_order.push(key);
    }
    for edge in 0..edges {
        native
            .scene
            .coordinator
            .registry_mut()
            .scripted_module_edge(
                ModuleKey::known(crate::discovery::identity::KernelFileIdentity::scripted(8, 1, 7000 + edge), None),
                heavy,
            );
    }
    for slot in 0..instances {
        let key = crate::discovery::caller_registry::instance_input::InstanceKey::scripted(
            domain,
            p11scope_ebpf_common::ImageIdentity {
                task_cookie: salt + 300 + slot,
                exec_id: 1,
            },
            crate::discovery::instances::InstanceId::from_raw(salt + 7 + slot),
            ModuleKey::known(crate::discovery::identity::KernelFileIdentity::scripted(8, 1, 7000), None),
        );
        native.scene.coordinator.registry_mut().note_instance(
            crate::discovery::caller_registry::instance_input::AdmittedInstance::scripted(
                key, heavy,
            ),
        );
    }
    for object in 0..summaries {
        assert!(
            native
                .scene
                .coordinator
                .pairs.count_ownership
                .register_pair(heavy, object, 0),
            "the summary fits"
        );
    }
    heavy
}

/// Admission-cost twin: a 63-unit caller costs exactly one credit
/// and folds beside 1,022 single-credit siblings, while a 64-unit
/// caller costs two and waits for the next window. Every member of
/// the admitted callers folds exactly once — the charged
/// cardinality covers the actual per-member passes.
#[test]
fn fold_admitted_caller_near_credit_boundary_applies_each_member_once() {
    const SIBLINGS: u32 = 1022;
    let (mut native, _live) = NativeScene::new();
    let domain = native.domain;
    let mut ids = Vec::new();
    for caller in 0..SIBLINGS {
        let id = stage_exited_caller(&mut native, 5030 + caller, 100);
        native.scene.coordinator.binder.stage_cookie_for_test(
            domain,
            10_000 + u64::from(caller),
            0,
            Some(id),
        );
        ids.push(id);
    }
    // A: 20 sequences + 5 targets + 5 recoveries + 20 edges +
    // 8 instances + 5 summaries = 63 units = 1 credit.
    let heavy_a = stage_cutoff_caller(&mut native, 7000, 20, 5, 5, 20, 8, 5);
    // B: the same plus one summary = 64 units = 2 credits.
    let heavy_b = stage_cutoff_caller(&mut native, 7001, 20, 5, 5, 20, 8, 6);
    ids.push(heavy_a);
    ids.push(heavy_b);
    assert_eq!(
        ids.iter().max(),
        Some(&heavy_b),
        "the boundary callers sort last, A before B"
    );
    native.scene.coordinator.registry_mut().publish();
    native.scene.coordinator.note_rendered_callers(&ids);
    assert_eq!(
        native
            .scene
            .coordinator
            .retire_rendered_callers(300, None)
            .retired,
        u64::from(SIBLINGS) + 1,
        "one credit admits the 63-unit caller beside its siblings"
    );
    assert!(
        native.scene.coordinator.adapter.record(heavy_b).is_some(),
        "the 64-unit caller waits past the credit boundary"
    );
    let owners = native
        .scene
        .coordinator
        .binder
        .cookie_bound_owners_for_test();
    assert_eq!(owners.len(), 20, "the waiting row keeps its sequences");
    assert!(
        owners.iter().all(|owner| *owner == heavy_b),
        "no other row loses evidence to the pass"
    );
    assert_eq!(
        native.scene.coordinator.fold_edge_commit_visits_for_test(),
        20,
        "each admitted edge folds exactly once"
    );
    assert_eq!(
        native
            .scene
            .coordinator
            .fold_instance_commit_visits_for_test(),
        8,
        "each admitted instance folds exactly once"
    );
    assert_eq!(
        native
            .scene
            .coordinator
            .pairs.count_ownership
            .summary_fold_visits_for_test(),
        5,
        "each admitted summary clears exactly once"
    );
    assert_eq!(
        native
            .scene
            .coordinator
            .binder
            .fold_sequence_visits_for_test(),
        u64::from(SIBLINGS) + 20,
        "each admitted sequence clears exactly once"
    );
    assert_eq!(
        native.scene.coordinator.fold_pair_drop_visits_for_test(),
        5,
        "each admitted target drops exactly once"
    );
    assert_eq!(
        native.scene.coordinator.fold_pair_settle_visits_for_test(),
        5,
        "each admitted recovery settles exactly once"
    );
    assert_eq!(
        native
            .scene
            .coordinator
            .fold_commit_identity_inserts_for_test(),
        20,
        "the admitted fold names the caller once per touched module"
    );
    assert_eq!(
        native
            .scene
            .coordinator
            .retire_rendered_callers(400, None)
            .retired,
        1,
        "the remainder resumes without a re-note"
    );
    assert!(
        native.scene.coordinator.adapter.record(heavy_b).is_none(),
        "the waiting row eventually folds"
    );
    assert_eq!(
        native.scene.coordinator.fold_edge_commit_visits_for_test(),
        40,
        "both boundary callers fold each edge exactly once"
    );
    assert_eq!(
        native
            .scene
            .coordinator
            .fold_instance_commit_visits_for_test(),
        16,
        "both boundary callers fold each instance exactly once"
    );
    assert_eq!(
        native
            .scene
            .coordinator
            .pairs.count_ownership
            .summary_fold_visits_for_test(),
        11,
        "both boundary callers clear each summary exactly once"
    );
    assert_eq!(
        native
            .scene
            .coordinator
            .binder
            .fold_sequence_visits_for_test(),
        u64::from(SIBLINGS) + 40,
        "both boundary callers clear each sequence exactly once"
    );
    assert_eq!(
        native.scene.coordinator.retired_callers(),
        u64::from(SIBLINGS) + 2,
        "every row publishes exactly once"
    );
    let totals = native.scene.coordinator.registry().departed_totals();
    assert_eq!(
        (totals.edges, totals.instances_folded),
        (40, 16),
        "the boundary folds aggregate every member"
    );
}

/// Identity-charge twin: two 62-member callers differ only in
/// distinct touched modules — A names one module (one edge plus
/// one instance on that edge's module), B names two (two edges
/// plus one instance sharing the first). Each departed-identity
/// write costs one admission unit, so A totals 63 units (1
/// credit) and B totals 64 (2 credits): beside 1,022
/// single-credit siblings A folds while B waits with every row
/// untouched, proving the next credit is reserved before any
/// mutation. Without the charge both cost one credit and fold.
#[test]
fn fold_identity_charge_tips_credit_boundary_before_any_mutation() {
    const SIBLINGS: u32 = 1022;
    let (mut native, _live) = NativeScene::new();
    let domain = native.domain;
    let mut ids = Vec::new();
    for caller in 0..SIBLINGS {
        let id = stage_exited_caller(&mut native, 5030 + caller, 100);
        native.scene.coordinator.binder.stage_cookie_for_test(
            domain,
            10_000 + u64::from(caller),
            0,
            Some(id),
        );
        ids.push(id);
    }
    // A: 60 sequences + 1 edge + 1 instance on that edge's
    // module = 62 members + 1 identity = 63 units = 1 credit.
    let heavy_a = stage_cutoff_caller(&mut native, 7000, 60, 0, 0, 1, 1, 0);
    // B: 59 sequences + 2 edges + 1 instance sharing the first
    // edge's module = 62 members + 2 identities = 64 units =
    // 2 credits.
    let heavy_b = stage_cutoff_caller(&mut native, 7001, 59, 0, 0, 2, 1, 0);
    ids.push(heavy_a);
    ids.push(heavy_b);
    assert_eq!(
        ids.iter().max(),
        Some(&heavy_b),
        "the boundary callers sort last, A before B"
    );
    native.scene.coordinator.registry_mut().publish();
    native.scene.coordinator.note_rendered_callers(&ids);
    assert_eq!(
        native
            .scene
            .coordinator
            .retire_rendered_callers(300, None)
            .retired,
        u64::from(SIBLINGS) + 1,
        "one remaining credit admits the 63-unit caller but not the 64-unit one"
    );
    assert!(
        native.scene.coordinator.adapter.record(heavy_b).is_some(),
        "the 64-unit caller waits past the credit boundary"
    );
    // The wait costs nothing: B keeps every row and no identity
    // names it.
    let owners = native
        .scene
        .coordinator
        .binder
        .cookie_bound_owners_for_test();
    assert_eq!(owners.len(), 59, "the waiting row keeps its sequences");
    assert!(
        owners.iter().all(|owner| *owner == heavy_b),
        "no other row loses evidence to the pass"
    );
    assert_eq!(
        native
            .scene
            .coordinator
            .registry()
            .edges_of(heavy_b)
            .count(),
        2,
        "the waiting row keeps its edges"
    );
    assert_eq!(
        native
            .scene
            .coordinator
            .registry()
            .instances()
            .filter(|record| record.caller == heavy_b)
            .count(),
        1,
        "the waiting row keeps its instance"
    );
    assert_eq!(
        native
            .scene
            .coordinator
            .fold_commit_identity_inserts_for_test(),
        1,
        "only the admitted caller's single identity lands"
    );
    assert_eq!(
        native
            .scene
            .coordinator
            .fold_identity_insert_marks_for_test(),
        &[(1, 0)],
        "the admitted identity lands while its module's first edge folds"
    );
    let totals = native.scene.coordinator.registry().departed_totals();
    assert_eq!(
        (totals.edges, totals.instances_folded),
        (1, 1),
        "the pass aggregates only the admitted caller's members"
    );
    assert_eq!(
        native
            .scene
            .coordinator
            .retire_rendered_callers(400, None)
            .retired,
        1,
        "the remainder resumes without a re-note"
    );
    assert!(
        native.scene.coordinator.adapter.record(heavy_b).is_none(),
        "the waiting row eventually folds"
    );
    assert_eq!(
        native
            .scene
            .coordinator
            .fold_commit_identity_inserts_for_test(),
        3,
        "both boundary callers name one identity per touched module"
    );
    assert_eq!(
        native
            .scene
            .coordinator
            .fold_identity_insert_marks_for_test(),
        &[(1, 0), (2, 1), (3, 1)],
        "each identity lands while its module's first member folds"
    );
    let totals = native.scene.coordinator.registry().departed_totals();
    assert_eq!(
        (totals.edges, totals.instances_folded),
        (3, 2),
        "both boundary folds aggregate every member"
    );
    assert_eq!(
        native.scene.coordinator.retired_callers(),
        u64::from(SIBLINGS) + 2,
        "every row publishes exactly once"
    );
}

/// Oversized-deferral twin: a 70,014-member caller carrying every
/// member kind (sequences, pair targets, recoveries, edges,
/// semantic instances, summaries) defers under its counted gap
/// while a fitting caller staged after it still folds the same
/// pass — the deferral never pins the queue. Both passes fold
/// nothing of the oversized row: every row and its evidence stay
/// live, repeats count the run's deferrals, and only the
/// sibling's members aggregate.
/// v0.7.2 I5: the oversized-fold deferral keeps the caller and its
/// evidence in inventory, so it records no loss: it is a typed
/// note, and the presentation carries it under `notes`, never under
/// `gaps`. RED before the fix: the row was a loss gap (PARTIAL).
#[test]
fn fold_oversized_deferral_is_a_typed_note() {
    use crate::discovery::caller_registry::{GapClass, NoteKind};
    let (mut native, _live) = NativeScene::new();
    let heavy = stage_cutoff_caller(&mut native, 5030, 70_000, 3, 2, 4, 3, 2);
    native.scene.coordinator.registry_mut().publish();
    native.scene.coordinator.note_rendered_callers(&[heavy]);
    assert_eq!(
        native
            .scene
            .coordinator
            .retire_rendered_callers(300, None)
            .retired,
        0
    );
    native.scene.coordinator.registry_mut().publish();
    let registry = native.scene.coordinator.registry();
    let rows: Vec<_> = registry
        .gaps()
        .iter()
        .zip(registry.gap_classes())
        .filter(|(gap, _)| gap.subject == FOLD_DEFERRED_OVERSIZED_SUBJECT)
        .map(|(gap, class)| (gap.caller, *class))
        .collect();
    assert_eq!(
        rows,
        vec![(Some(heavy), GapClass::Note(NoteKind::FoldDeferredOversized))]
    );
    let presentation = crate::inventory_present::Presentation::capture(
        &native.scene.coordinator,
        "system",
        0,
        1,
        1,
    );
    assert!(
        presentation
            .gaps
            .iter()
            .all(|gap| gap.subject != FOLD_DEFERRED_OVERSIZED_SUBJECT),
        "{:?}",
        presentation.gaps
    );
    assert_eq!(
        presentation
            .notes
            .iter()
            .map(|note| (note.kind, note.subject.as_str(), note.reason.as_str()))
            .collect::<Vec<_>>(),
        vec![(
            NoteKind::FoldDeferredOversized,
            FOLD_DEFERRED_OVERSIZED_SUBJECT,
            FOLD_DEFERRED_OVERSIZED_REASON
        )]
    );
}
