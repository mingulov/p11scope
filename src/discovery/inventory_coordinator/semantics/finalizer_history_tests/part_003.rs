
#[test]
fn two_unrouted_drains_aggregate_into_one_counted_row() {
    // Per-drain unrouted sheds used to land one gap row per
    // distinct shed count; repeated drains now sum into one
    // counted row per (subject, bindings).
    const BOUND: u64 = 41;
    let (mut coordinator, mut lane, domain) = drop_test_lanes();
    coordinator
        .semantic_bindings
        .insert(SemanticCallerBinding::scripted(
            CallerId(9),
            ModuleKey::physical(7, 7, 777, None, "/bound/provider.so"),
            domain,
            ImageIdentity {
                task_cookie: BOUND,
                exec_id: 1,
            },
            Arc::new(PidPin::test_proc_only(1234)),
        ))
        .unwrap();
    for (base_ns, positions) in [(130u64, vec![2u64, 3]), (140, vec![4, 5, 6])] {
        let outcomes: Vec<TickOutcome> = positions
            .into_iter()
            .map(|position| unrouted_call(domain, 77, position))
            .collect();
        let report = TickReport::scripted_with_disposition(outcomes, Vec::new(), None, None, false);
        let batch = SemanticBatch::from_tick_report(domain, report, Vec::new(), base_ns).unwrap();
        coordinator.stage_semantic_batch(batch);
        coordinator
            .commit_batch_with_semantics(false, Some(&mut lane))
            .unwrap();
    }
    // Both drains shed other-caller calls with one binding: one
    // row, 2 + 3 = 5 calls.
    // Settle: accumulated sheds disclose before the row assertion.
    coordinator.registry_mut().stage_settled_aggregates();
    coordinator.registry_mut().publish();
    let rows: Vec<_> = coordinator
        .registry()
        .gaps()
        .iter()
        .filter(|gap| gap.subject == "semantic calls unrouted from other callers")
        .collect();
    assert_eq!(rows.len(), 1, "{:?}", coordinator.registry().gaps());
    assert!(
        rows[0].reason.starts_with("5 calls shed without a route ("),
        "summed: {}",
        rows[0].reason
    );
    assert_eq!(unrouted_gap_calls(&coordinator), 5);
}

/// One unrouted call with an explicit exec id.
fn unrouted_call_exec(
    domain: NativeDomainId,
    cookie: u64,
    exec_id: u64,
    position: u64,
) -> TickOutcome {
    use crate::discovery::instances::UnknownReason;
    let event = Event {
        pid_tgid: (4242u64 << 32) | 4242,
        image: ImageIdentity {
            task_cookie: cookie,
            exec_id,
        },
        ..Event::default()
    };
    TickOutcome::Call(RoutedCall::scripted(
        domain,
        crate::events::DecodedEventRecord {
            joint_resource: None,
            base: crate::semantic_capture::event_record_with_routing(
                event,
                InstanceStamp::default(),
                0x2200,
            ),
            object: None,
        },
        Route::Unknown(UnknownReason::Unobserved),
        None,
        Some(position),
    ))
}

fn bind_image(
    coordinator: &mut InventoryCoordinator<OsProcessSource>,
    domain: NativeDomainId,
    caller: u32,
    image: ImageIdentity,
) {
    coordinator
        .semantic_bindings
        .insert(SemanticCallerBinding::scripted(
            CallerId(caller),
            ModuleKey::physical(7, 7, 777, None, "/bound/provider.so"),
            domain,
            image,
            Arc::new(PidPin::test_proc_only(1234)),
        ))
        .unwrap();
}

fn admit_history(
    coordinator: &mut InventoryCoordinator<OsProcessSource>,
    domain: NativeDomainId,
    caller: u32,
    image: ImageIdentity,
) {
    coordinator.semantic_bindings.admission_images.insert(
        CallerId(caller),
        SemanticAdmissionHistory {
            domain,
            image,
            incarnation: 1,
            generation: crate::inspect_system::MemberGeneration {
                start_time: None,
                exe: None,
            },
            pin: Arc::new(PidPin::test_proc_only(1234)),
            initial_scope_cut: false,
            pending_gap: None,
        },
    );
}

#[test]
fn refused_other_caller_sheds_after_its_own_binding_keep_the_bound_history() {
    use crate::semantics_objects::journal::H3DispositionEvidence;
    // The live intruder shape: a foreign caller's first unrouted
    // calls prove it another caller; tainted at once, its lift
    // window expires unbound, so its image stays refused in the
    // journal and it can never join Joint. It then binds (S1 only,
    // named). A later unrouted
    // call of that same image is still provably not the bound Joint
    // caller's: it must dispose, not barrier, even though its own
    // binding and admission history now hold its cookie.
    let (mut coordinator, mut lane, domain) = drop_test_lanes();
    let foreign = ImageIdentity {
        task_cookie: 77,
        exec_id: 3,
    };
    bind_image(
        &mut coordinator,
        domain,
        9,
        ImageIdentity {
            task_cookie: 41,
            exec_id: 1,
        },
    );
    let first = commit_outcomes(
        &mut coordinator,
        &mut lane,
        domain,
        vec![
            invalidation_at(
                domain,
                crate::semantic_capture::InvalidationScope::CoverageFailed,
                1,
            ),
            unrouted_call(domain, 77, 2),
            unrouted_call(domain, 77, 3),
        ],
    );
    assert!(
        matches!(
            first,
            H3DispositionEvidence::Clean {
                staged_max: 3,
                pending_floor: None
            }
        ),
        "the unbound foreign sheds dispose as before: {first:?}"
    );
    // JK-19b: the foreign sheds dispose AND taint at once.
    // Quiet batches past the bounded grace expire the lift window,
    // and only then is the never-bound image permanently refused
    // (a late bind no longer lifts).
    for position in 10u64..30u64 {
        commit_outcomes(
            &mut coordinator,
            &mut lane,
            domain,
            vec![invalidation_at(
                domain,
                crate::semantic_capture::InvalidationScope::CoverageFailed,
                position,
            )],
        );
    }
    assert!(
        coordinator
            .joint_capture
            .adapter()
            .image_refused((foreign.task_cookie, foreign.exec_id)),
        "the foreign image is refused in the journal once its grace expires unbound"
    );
    bind_image(&mut coordinator, domain, 10, foreign);
    admit_history(&mut coordinator, domain, 10, foreign);
    let second = commit_outcomes(
        &mut coordinator,
        &mut lane,
        domain,
        vec![
            invalidation_at(
                domain,
                crate::semantic_capture::InvalidationScope::CoverageFailed,
                4,
            ),
            unrouted_call(domain, 77, 5),
        ],
    );
    // staged_max rode to 29 on the grace batches above; the point
    // stands: the refused shed disposes with no barrier floor.
    assert!(
        matches!(
            second,
            H3DispositionEvidence::Clean {
                staged_max: 29,
                pending_floor: None
            }
        ),
        "a refused caller's later shed must not barrier the bound history: {second:?}"
    );
    // Every shed is still shed and disclosed, under the
    // other-callers subject; the totals do not move.
    assert_eq!(lane.shed_calls_disclosed(), 3);
    // Settle: accumulated sheds disclose before the row assertion.
    coordinator.registry_mut().stage_settled_aggregates();
    coordinator.registry_mut().publish();
    assert_eq!(unrouted_gap_calls(&coordinator), 3);
    assert_eq!(unrouted_subject_calls(&coordinator, OTHER), 3);
    assert_eq!(unrouted_subject_calls(&coordinator, BLOCKING), 0);
}

#[test]
fn bound_other_caller_without_a_refusal_still_barriers() {
    use crate::semantics_objects::journal::H3DispositionEvidence;
    // Twin: a second bound caller that was never refused in the
    // journal could still hold Joint history, so its unrouted call
    // is a bound caller's own loss and barriers as today.
    let (mut coordinator, mut lane, domain) = drop_test_lanes();
    bind_image(
        &mut coordinator,
        domain,
        9,
        ImageIdentity {
            task_cookie: 41,
            exec_id: 1,
        },
    );
    bind_image(
        &mut coordinator,
        domain,
        10,
        ImageIdentity {
            task_cookie: 77,
            exec_id: 3,
        },
    );
    let evidence = commit_outcomes(
        &mut coordinator,
        &mut lane,
        domain,
        vec![
            invalidation_at(
                domain,
                crate::semantic_capture::InvalidationScope::CoverageFailed,
                1,
            ),
            unrouted_call(domain, 77, 2),
        ],
    );
    assert!(
        matches!(evidence, H3DispositionEvidence::StagedLoss { barrier: 2 }),
        "an unrefused bound caller's shed still barriers: {evidence:?}"
    );
    assert_eq!(lane.shed_calls_disclosed(), 1);
    // Settle: accumulated sheds disclose before the row assertion.
    coordinator.registry_mut().stage_settled_aggregates();
    coordinator.registry_mut().publish();
    assert_eq!(unrouted_subject_calls(&coordinator, BLOCKING), 1);
}

#[test]
fn refused_image_sheds_still_barrier_beside_an_unrefused_same_cookie_binding() {
    use crate::semantics_objects::journal::H3DispositionEvidence;
    // Twin: the refused image (77, exec 3) sheds again, but an
    // unrefused binding now holds the same cookie at a later exec.
    // An exec keeps the cookie, so that binding could own the
    // call: fail closed and barrier.
    let (mut coordinator, mut lane, domain) = drop_test_lanes();
    bind_image(
        &mut coordinator,
        domain,
        9,
        ImageIdentity {
            task_cookie: 41,
            exec_id: 1,
        },
    );
    let first = commit_outcomes(
        &mut coordinator,
        &mut lane,
        domain,
        vec![
            invalidation_at(
                domain,
                crate::semantic_capture::InvalidationScope::CoverageFailed,
                1,
            ),
            unrouted_call(domain, 77, 2),
        ],
    );
    assert!(
        matches!(
            first,
            H3DispositionEvidence::Clean {
                staged_max: 2,
                pending_floor: None
            }
        ),
        "the unbound foreign shed disposes and refuses its image: {first:?}"
    );
    bind_image(
        &mut coordinator,
        domain,
        10,
        ImageIdentity {
            task_cookie: 77,
            exec_id: 9,
        },
    );
    let second = commit_outcomes(
        &mut coordinator,
        &mut lane,
        domain,
        vec![unrouted_call_exec(domain, 77, 3, 5)],
    );
    assert!(
        matches!(second, H3DispositionEvidence::StagedLoss { barrier: 5 }),
        "a same-cookie unrefused binding could own the shed: {second:?}"
    );
    assert_eq!(lane.shed_calls_disclosed(), 2);
}

#[test]
fn refused_other_caller_shed_beside_an_unknown_shed_still_barriers() {
    use crate::semantics_objects::journal::H3DispositionEvidence;
    // Twin: in one batch, a refused caller's shed disposes while
    // an unknown-image shed (cookie 0) still barriers at its own
    // position. Forgiving the foreign position never forgives an
    // unknown one beside it.
    let (mut coordinator, mut lane, domain) = drop_test_lanes();
    let foreign = ImageIdentity {
        task_cookie: 77,
        exec_id: 3,
    };
    bind_image(
        &mut coordinator,
        domain,
        9,
        ImageIdentity {
            task_cookie: 41,
            exec_id: 1,
        },
    );
    commit_outcomes(
        &mut coordinator,
        &mut lane,
        domain,
        vec![
            invalidation_at(
                domain,
                crate::semantic_capture::InvalidationScope::CoverageFailed,
                1,
            ),
            unrouted_call(domain, 77, 2),
        ],
    );
    // JK-19b: expire the lift window before the S1-only bind, so
    // the bind does not lift and the later shed below still
    // exercises the refused-image disposal path.
    for position in 10u64..30u64 {
        commit_outcomes(
            &mut coordinator,
            &mut lane,
            domain,
            vec![invalidation_at(
                domain,
                crate::semantic_capture::InvalidationScope::CoverageFailed,
                position,
            )],
        );
    }
    bind_image(&mut coordinator, domain, 10, foreign);
    let evidence = commit_outcomes(
        &mut coordinator,
        &mut lane,
        domain,
        vec![unrouted_call(domain, 77, 5), unrouted_call(domain, 0, 6)],
    );
    assert!(
        matches!(evidence, H3DispositionEvidence::StagedLoss { barrier: 6 }),
        "the unknown shed barriers at its own position: {evidence:?}"
    );
    assert_eq!(lane.shed_calls_disclosed(), 3);
    // Settle: accumulated sheds disclose before the row assertion.
    coordinator.registry_mut().stage_settled_aggregates();
    coordinator.registry_mut().publish();
    assert_eq!(unrouted_gap_calls(&coordinator), 3);
}

#[test]
fn shed_taint_lifts_when_image_binds_within_grace() {
    use crate::semantics_objects::journal::H3DispositionEvidence;
    // JK-19b healthy twin (browser-bootstrap): background bound
    // (41); a new image (77) sheds before it binds. Its sheds
    // dispose AND taint at once (today's timing, so bound seals
    // never wait). It binds within grace, so its shed-taint lifts
    // and its later shed barriers as its own loss.
    let (mut coordinator, mut lane, domain) = drop_test_lanes();
    bind_image(
        &mut coordinator,
        domain,
        9,
        ImageIdentity {
            task_cookie: 41,
            exec_id: 1,
        },
    );
    let first = commit_outcomes(
        &mut coordinator,
        &mut lane,
        domain,
        vec![
            invalidation_at(
                domain,
                crate::semantic_capture::InvalidationScope::CoverageFailed,
                1,
            ),
            unrouted_call(domain, 77, 2),
            unrouted_call(domain, 77, 3),
        ],
    );
    assert!(
        matches!(
            first,
            H3DispositionEvidence::Clean {
                staged_max: 3,
                pending_floor: None
            }
        ),
        "shed-tainted sheds dispose without barrier: {first:?}"
    );
    assert!(
        coordinator.joint_capture.adapter().image_refused((77, 3)),
        "shed-taints still land at once"
    );
    bind_image(
        &mut coordinator,
        domain,
        10,
        ImageIdentity {
            task_cookie: 77,
            exec_id: 3,
        },
    );
    let second = commit_outcomes(
        &mut coordinator,
        &mut lane,
        domain,
        vec![
            invalidation_at(
                domain,
                crate::semantic_capture::InvalidationScope::CoverageFailed,
                4,
            ),
            unrouted_call(domain, 77, 5),
        ],
    );
    assert!(
        !coordinator.joint_capture.adapter().image_refused((77, 3)),
        "binding within grace lifts the shed-taint"
    );
    assert!(
        matches!(second, H3DispositionEvidence::StagedLoss { barrier: 5 }),
        "the bound image's own shed barriers as its loss: {second:?}"
    );
}

#[test]
fn shed_taint_stays_when_image_binds_after_grace() {
    // JK-19b expiry pin: background bound (41); a new image (77)
    // sheds (tainted at once) and never binds within grace. A late
    // bind after expiry does NOT lift: fail closed, today's outcome.
    let (mut coordinator, mut lane, domain) = drop_test_lanes();
    bind_image(
        &mut coordinator,
        domain,
        9,
        ImageIdentity {
            task_cookie: 41,
            exec_id: 1,
        },
    );
    commit_outcomes(
        &mut coordinator,
        &mut lane,
        domain,
        vec![
            invalidation_at(
                domain,
                crate::semantic_capture::InvalidationScope::CoverageFailed,
                1,
            ),
            unrouted_call(domain, 77, 2),
        ],
    );
    assert!(
        coordinator.joint_capture.adapter().image_refused((77, 3)),
        "shed-taints still land at once"
    );
    let mut position = 10u64;
    for _ in 0..32u64 {
        commit_outcomes(
            &mut coordinator,
            &mut lane,
            domain,
            vec![invalidation_at(
                domain,
                crate::semantic_capture::InvalidationScope::CoverageFailed,
                position,
            )],
        );
        position += 1;
    }
    bind_image(
        &mut coordinator,
        domain,
        10,
        ImageIdentity {
            task_cookie: 77,
            exec_id: 3,
        },
    );
    commit_outcomes(
        &mut coordinator,
        &mut lane,
        domain,
        vec![invalidation_at(
            domain,
            crate::semantic_capture::InvalidationScope::CoverageFailed,
            position,
        )],
    );
    assert!(
        coordinator.joint_capture.adapter().image_refused((77, 3)),
        "a bind after grace expiry never lifts"
    );
}

#[test]
fn review_shed_taint_wrong_exec_binding_stays_refused() {
    // JK-19b F2: a binding for another exec of the same process must
    // not lift a never-bound image's shed-taint. Background (41, 1)
    // bound; image (77, 3) sheds (tainted at once); exec 4 of cookie
    // 77 binds; a finalize within grace must leave (77, 3) refused.
    let (mut coordinator, mut lane, domain) = drop_test_lanes();
    bind_image(
        &mut coordinator,
        domain,
        9,
        ImageIdentity {
            task_cookie: 41,
            exec_id: 1,
        },
    );
    commit_outcomes(
        &mut coordinator,
        &mut lane,
        domain,
        vec![
            invalidation_at(
                domain,
                crate::semantic_capture::InvalidationScope::CoverageFailed,
                1,
            ),
            unrouted_call(domain, 77, 2),
        ],
    );
    assert!(
        coordinator.joint_capture.adapter().image_refused((77, 3)),
        "shed-taints still land at once"
    );
    bind_image(
        &mut coordinator,
        domain,
        10,
        ImageIdentity {
            task_cookie: 77,
            exec_id: 4,
        },
    );
    commit_outcomes(
        &mut coordinator,
        &mut lane,
        domain,
        vec![invalidation_at(
            domain,
            crate::semantic_capture::InvalidationScope::CoverageFailed,
            10,
        )],
    );
    assert!(
        coordinator.joint_capture.adapter().image_refused((77, 3)),
        "a binding of exec 4 must not lift never-bound exec 3"
    );
}

#[test]
fn review_shed_taint_wrong_exec_history_stays_refused() {
    // JK-19b F2 twin, other ownership branch: admission history for
    // another exec of the same process must not lift a never-bound
    // image's shed-taint either.
    let (mut coordinator, mut lane, domain) = drop_test_lanes();
    bind_image(
        &mut coordinator,
        domain,
        9,
        ImageIdentity {
            task_cookie: 41,
            exec_id: 1,
        },
    );
    commit_outcomes(
        &mut coordinator,
        &mut lane,
        domain,
        vec![
            invalidation_at(
                domain,
                crate::semantic_capture::InvalidationScope::CoverageFailed,
                1,
            ),
            unrouted_call(domain, 77, 2),
        ],
    );
    assert!(
        coordinator.joint_capture.adapter().image_refused((77, 3)),
        "shed-taints still land at once"
    );
    admit_history(
        &mut coordinator,
        domain,
        10,
        ImageIdentity {
            task_cookie: 77,
            exec_id: 4,
        },
    );
    commit_outcomes(
        &mut coordinator,
        &mut lane,
        domain,
        vec![invalidation_at(
            domain,
            crate::semantic_capture::InvalidationScope::CoverageFailed,
            10,
        )],
    );
    assert!(
        coordinator.joint_capture.adapter().image_refused((77, 3)),
        "admission history of exec 4 must not lift never-bound exec 3"
    );
}

/// Gap reasons by subject for the two unrouted subjects.
fn unrouted_subject_calls(
    coordinator: &InventoryCoordinator<OsProcessSource>,
    subject: &str,
) -> u64 {
    let registry = coordinator.registry();
    registry
        .settled_gaps_for_test()
        .iter()
        .zip(registry.gap_repeats().iter())
        .filter(|(gap, _)| gap.subject == subject)
        .map(|(gap, repeats)| {
            let count: u64 = gap
                .reason
                .split_whitespace()
                .next()
                .and_then(|first| first.parse().ok())
                .unwrap();
            count * repeats
        })
        .sum()
}

fn bind_cookie(
    coordinator: &mut InventoryCoordinator<OsProcessSource>,
    domain: NativeDomainId,
    cookie: u64,
) {
    coordinator
        .semantic_bindings
        .insert(SemanticCallerBinding::scripted(
            CallerId(9),
            ModuleKey::physical(7, 7, 777, None, "/bound/provider.so"),
            domain,
            ImageIdentity {
                task_cookie: cookie,
                exec_id: 1,
            },
            Arc::new(PidPin::test_proc_only(1234)),
        ))
        .unwrap();
}

fn commit_outcomes(
    coordinator: &mut InventoryCoordinator<OsProcessSource>,
    lane: &mut AttestedSemanticLane,
    domain: NativeDomainId,
    outcomes: Vec<TickOutcome>,
) -> crate::semantics_objects::journal::H3DispositionEvidence {
    let report = TickReport::scripted_with_disposition(outcomes, Vec::new(), None, None, false);
    let batch = SemanticBatch::from_tick_report(domain, report, Vec::new(), 130).unwrap();
    coordinator.stage_semantic_batch(batch);
    coordinator
        .commit_batch_with_semantics(false, Some(lane))
        .unwrap();
    coordinator.take_h3_disposition()
}

fn invalidation_at(
    domain: NativeDomainId,
    scope: crate::semantic_capture::InvalidationScope,
    position: u64,
) -> TickOutcome {
    TickOutcome::Invalidation(crate::semantic_capture::Invalidation::scripted(
        domain,
        scope,
        Some(position),
    ))
}

const BLOCKING: &str = "semantic calls unrouted";
const OTHER: &str = "semantic calls unrouted from other callers";
const NOTE: &str = PRE_BINDING_OTHER_CALLERS;

/// Pre-binding hold: `cookies` are two unrouted calls at positions 2
/// and 3 before any binding exists; then the first binding (cookie
/// `bound`) appears and a quiet batch resolves the hold. Returns the
/// evidence before and after the binding.
fn pre_binding_case(
    cookies: [u64; 2],
    bound: u64,
    limit: Option<usize>,
) -> (
    InventoryCoordinator<OsProcessSource>,
    AttestedSemanticLane,
    crate::semantics_objects::journal::H3DispositionEvidence,
    crate::semantics_objects::journal::H3DispositionEvidence,
) {
    use crate::semantic_capture::InvalidationScope;
    let (mut coordinator, mut lane, domain) = drop_test_lanes();
    coordinator.semantic_finalizer = Some(SessionFinalizerState::new(domain));
    if let Some(limit) = limit {
        coordinator
            .semantic_finalizer
            .as_mut()
            .unwrap()
            .reference_pre_binding_limit(limit);
    }
    let before = commit_outcomes(
        &mut coordinator,
        &mut lane,
        domain,
        vec![
            invalidation_at(domain, InvalidationScope::CoverageFailed, 1),
            unrouted_call(domain, cookies[0], 2),
            unrouted_call(domain, cookies[1], 3),
        ],
    );
    assert_eq!(lane.shed_calls_disclosed(), 2, "held calls count at once");
    bind_cookie(&mut coordinator, domain, bound);
    let after = commit_outcomes(
        &mut coordinator,
        &mut lane,
        domain,
        vec![invalidation_at(
            domain,
            InvalidationScope::CoverageFailed,
            4,
        )],
    );
    assert_eq!(lane.shed_calls_disclosed(), 2, "resolution never recounts");
    // Settle: accumulated sheds disclose one immutable row per
    // key before the row assertions below.
    coordinator.registry_mut().stage_settled_aggregates();
    coordinator.registry_mut().publish();
    let total = unrouted_subject_calls(&coordinator, BLOCKING)
        + unrouted_subject_calls(&coordinator, OTHER);
    assert_eq!(total, 2, "every held call is disclosed exactly once");
    (coordinator, lane, before, after)
}

#[test]
fn pre_binding_unrouted_calls_of_another_caller_are_forgiven_at_the_first_binding() {
    use crate::semantics_objects::journal::H3DispositionEvidence;
    let (coordinator, _lane, before, after) = pre_binding_case([77, 78], 41, None);
    assert!(
        matches!(
            before,
            H3DispositionEvidence::Clean {
                staged_max: 3,
                pending_floor: None
            }
        ),
        "held positions are provisionally disposed, never barriered before a binding: {before:?}"
    );
    assert!(
        matches!(
            after,
            H3DispositionEvidence::Clean {
                staged_max: 4,
                pending_floor: None
            }
        ),
        "the first binding proves another caller: {after:?}"
    );
    // Disclosed at once as shed, then noted as other callers'.
    assert_eq!(unrouted_subject_calls(&coordinator, BLOCKING), 2);
    assert_eq!(unrouted_subject_calls(&coordinator, NOTE), 2);
}

#[test]
fn pre_binding_unrouted_calls_matching_the_first_binding_dispose_without_barrier() {
    use crate::semantics_objects::journal::H3DispositionEvidence;
    // The bound caller's own pre-binding sheds were already
    // disposed as fenced loss in the journal before any key
    // existed; at its binding they dispose here too (never a
    // barrier, never a refusal of its own image). The other
    // caller's sheds in the same hold still resolve as other
    // callers'. Shed totals are unchanged: both calls stay
    // disclosed under the blocking subject from shed time.
    let (coordinator, _lane, _before, after) = pre_binding_case([77, 41], 41, None);
    assert!(
        matches!(
            after,
            H3DispositionEvidence::Clean {
                staged_max: 4,
                pending_floor: None
            }
        ),
        "own pre-binding sheds dispose at the binding: {after:?}"
    );
    assert_eq!(unrouted_subject_calls(&coordinator, BLOCKING), 2);
    assert_eq!(unrouted_subject_calls(&coordinator, NOTE), 0);
    // Pure own-cookie hold: same disposal, and the other-caller
    // subject never sees the bound caller's own sheds.
    let (coordinator, _lane, _before, after) = pre_binding_case([41, 41], 41, None);
    assert!(
        matches!(
            after,
            H3DispositionEvidence::Clean {
                staged_max: 4,
                pending_floor: None
            }
        ),
        "pure own pre-binding sheds dispose at the binding: {after:?}"
    );
    assert_eq!(unrouted_subject_calls(&coordinator, BLOCKING), 2);
    assert_eq!(unrouted_subject_calls(&coordinator, OTHER), 0);
    assert_eq!(unrouted_subject_calls(&coordinator, NOTE), 0);
}

#[test]
fn pre_binding_unrouted_calls_without_an_image_barrier_at_once() {
    use crate::semantics_objects::journal::H3DispositionEvidence;
    let (coordinator, _lane, before, after) = pre_binding_case([0, 77], 41, None);
    assert!(
        matches!(before, H3DispositionEvidence::StagedLoss { barrier: 2 }),
        "an unknown image is never held: {before:?}"
    );
    assert!(
        matches!(after, H3DispositionEvidence::StagedLoss { barrier: 2 }),
        "the unknown call's barrier stands after the binding: {after:?}"
    );
    // Only the call with a known, different image is noted.
    assert_eq!(unrouted_subject_calls(&coordinator, BLOCKING), 2);
    assert_eq!(unrouted_subject_calls(&coordinator, NOTE), 1);
}
