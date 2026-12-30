#[test]
fn shed_taint_stays_when_image_binds_after_grace() {
    // JK-19b expiry pin: background bound (41); a new image (77)
    // sheds (tainted at once) and never binds within grace. A late
    // bind after expiry does NOT lift: fail closed, today's outcome.
        // The grace is pass-counted: real pass applies expire it.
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
        apply_own_passes(&mut coordinator, 4);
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
                3,
        )],
    );
    assert!(
        coordinator.joint_capture.adapter().image_refused((77, 3)),
        "a bind after grace expiry never lifts"
    );
}

    #[test]
    fn shed_taint_expires_after_three_passes_with_zero_batches() {
        // JK-19b stage 1 (U3): the lift grace expires AT the pass
        // advance with zero finalize batches. Background (41) bound;
        // image (77) sheds (tainted at once); three real passes apply
        // with no batch; the entry is already gone right after the
        // third advance; the bind at first_pass + 3 never lifts.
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
        apply_own_passes(&mut coordinator, 3);
        assert!(
            coordinator.admission.grace.is_empty(),
            "the expired entry drops at the pass advance, with zero batches"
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
        assert!(
            coordinator.joint_capture.adapter().image_refused((77, 3)),
            "a bind three passes after the shed never lifts"
        );
    }

    #[test]
    fn shed_taint_lift_ignores_stale_entry() {
        // JK-19b stage 1 (F1 defense pin): the lift judges timeliness
        // itself instead of trusting the sweep alone, so an entry that
        // somehow survived past grace (a future advance site bypassing
        // `advance_pass_clock`) still never lifts. A stale entry is
        // planted directly (the sweep would have dropped a real one);
        // the bind leaves the image refused. Kills `<=` in the lift.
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
        apply_own_passes(&mut coordinator, 3);
        // The sweep dropped the real entry; plant a stale one with the
        // same first pass to prove the lift re-checks timeliness.
        let stale_first = coordinator.scan_pass.passes.saturating_sub(3);
        coordinator
            .admission
            .grace
            .insert((DomainCookie::new(domain, 77), 3), stale_first);
        bind_image(
            &mut coordinator,
            domain,
            10,
            ImageIdentity {
                task_cookie: 77,
                exec_id: 3,
            },
        );
        assert!(
            coordinator.joint_capture.adapter().image_refused((77, 3)),
            "a stale lift entry never lifts, even at the bind event"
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
            ModuleKey::known(crate::discovery::identity::KernelFileIdentity::scripted(7, 7, 777), None),
            domain,
            ImageIdentity {
                task_cookie: cookie,
                exec_id: 1,
            },
            Arc::new(PidPin::test_proc_only(1234)),
        ))
        .unwrap();
}

    /// Apply `count` real passes for the test process (real Pid catalog,
    /// apply, bare commit) without staging any semantic batch: the pass
    /// clock moves while no finalize batch runs.
    fn apply_own_passes(coordinator: &mut InventoryCoordinator<OsProcessSource>, count: usize) {
        let pid = std::process::id();
        for _ in 0..count {
            let catalog = coordinator.collector(
                crate::discovery::engine::inventory_coordinator::InventoryScope::Pid(pid),
                None,
                scopekit_cgroup::walk::CollectionProgress::new(),
            )()
            .expect("a real catalog for the test process");
            coordinator.apply_catalog(
                catalog,
                &mut crate::discovery::engine::inventory::UnavailableImageGuard,
                &mut crate::discovery::native_binding::ScanOnlyIdentity,
                u64::MAX,
                crate::discovery::caller_registry::now_ns(),
            );
            coordinator.commit_batch(false).unwrap();
        }
    }

fn commit_outcomes(
    coordinator: &mut InventoryCoordinator<OsProcessSource>,
    lane: &mut AttestedSemanticLane,
    domain: NativeDomainId,
    outcomes: Vec<TickOutcome>,
) -> crate::semantics_objects::journal::H3DispositionEvidence {
    let records = outcomes.len();
    stage_outcomes(coordinator, lane, domain, outcomes);
    // The journal reads the records of a batch after its calls are judged.
    let journal = coordinator.joint_capture.adapter_mut();
    journal.read_records_for_test(records);
    coordinator.take_h3_disposition()
}

/// The calls of a batch are judged; the journal has not read its records.
fn stage_outcomes(
    coordinator: &mut InventoryCoordinator<OsProcessSource>,
    lane: &mut AttestedSemanticLane,
    domain: NativeDomainId,
    outcomes: Vec<TickOutcome>,
) {
    let report = TickReport::scripted_with_disposition(outcomes, Vec::new(), None, None, false);
    let batch = SemanticBatch::from_tick_report(domain, report, Vec::new(), 130).unwrap();
    coordinator.stage_semantic_batch(batch);
    coordinator
        .commit_batch_with_semantics(false, Some(lane))
        .unwrap();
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
const NAMED: &str = crate::discovery::caller_registry::UNROUTED_CALLER_SUBJECT;
const NO_ROW: &str = crate::discovery::caller_registry::CALLS_WITHOUT_ROW_SUBJECT;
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
    // The binding is of another program run of that task: no name is given.
    assert_eq!(unrouted_subject_calls(&coordinator, NAMED), 0);
}

/// Calls of a bound process that no scan could prove are lost for its key
/// history. The report names that process, once, with their number.
#[test]
fn unrouted_calls_of_a_known_process_name_it_once() {
    let (mut coordinator, mut lane, domain) = drop_test_lanes();
    coordinator.semantic_finalizer = Some(SessionFinalizerState::new(domain));
    // The program run the calls come from.
    let image = ImageIdentity {
        task_cookie: 41,
        exec_id: 3,
    };
    bind_image(&mut coordinator, domain, 9, image);
    for (first, second) in [(2, 3), (4, 5)] {
        commit_outcomes(
            &mut coordinator,
            &mut lane,
            domain,
            vec![
                unrouted_call(domain, 41, first),
                unrouted_call(domain, 77, second),
            ],
        );
    }
    coordinator.registry_mut().stage_settled_aggregates();
    coordinator.registry_mut().publish();
    let named: Vec<_> = coordinator
        .registry()
        .settled_gaps_for_test()
        .iter()
        .filter(|gap| gap.subject == NAMED)
        .cloned()
        .collect();
    assert_eq!(named.len(), 1, "{named:?}");
    assert_eq!(named[0].caller, Some(CallerId(9)));
    assert_eq!(
        named[0].reason,
        "2 calls: no scan proved the provider load they used"
    );
}

/// One call of `unrouted_call`'s program that found its provider load.
fn joined_call(domain: NativeDomainId, cookie: u64, position: u64) -> TickOutcome {
    let event = Event {
        image: ImageIdentity {
            task_cookie: cookie,
            exec_id: 3,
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
        Route::Joined(InstanceId::from_raw(1)),
        None,
        Some(position),
    ))
}

/// What the report says of the calls of one process that have no row:
/// subject and reason.
fn missing_calls_of(
    coordinator: &mut InventoryCoordinator<OsProcessSource>,
    caller: CallerId,
) -> Vec<(String, String)> {
    coordinator.registry_mut().stage_settled_aggregates();
    coordinator.registry_mut().publish();
    let gaps = coordinator.registry().settled_gaps_for_test();
    gaps.iter()
        .filter(|gap| gap.caller == Some(caller) && (gap.subject == NAMED || gap.subject == NO_ROW))
        .map(|gap| (gap.subject.clone(), gap.reason.clone()))
        .collect()
}

/// A batch is dropped with calls in it. The report names the process of those
/// with no proven provider load. The others would have got a row, so only
/// their number is left.
#[test]
fn calls_of_a_dropped_batch_name_their_process() {
    let expected = [(
        NAMED.to_string(),
        "2 calls: no scan proved the provider load they used".to_string(),
    )];
    let untold = |coordinator: &InventoryCoordinator<OsProcessSource>| -> Vec<_> {
        let gaps = coordinator.registry().settled_gaps_for_test();
        gaps.iter()
            .filter(|gap| gap.subject == NO_ROW)
            .map(|gap| (gap.caller, gap.pid, gap.reason.clone()))
            .collect()
    };
    let number = "3 calls were read but could not be told when the recording ended";
    let number = [(None, None, number.to_string())];
    let six_taken = |coordinator: &mut InventoryCoordinator<OsProcessSource>| {
        let taken = crate::events::CallsTaken::default();
        taken.add(6);
        coordinator.registry_mut().count_calls_of_ring(taken);
    };
    let image = ImageIdentity {
        task_cookie: 41,
        exec_id: 3,
    };
    let calls = |domain| {
        let outcomes = vec![
            unrouted_call(domain, 41, 2),
            joined_call(domain, 41, 3),
            unrouted_call(domain, 77, 4),
            joined_call(domain, 77, 6),
            joined_call(domain, 0, 7),
            unrouted_call(domain, 41, 5),
        ];
        let report = TickReport::scripted_with_disposition(outcomes, Vec::new(), None, None, false);
        SemanticBatch::from_tick_report(domain, report, Vec::new(), 130).unwrap()
    };
    // Given up with the publication that stood before it.
    let (mut coordinator, mut lane, domain) = drop_test_lanes();
    coordinator.semantic_finalizer = Some(SessionFinalizerState::new(domain));
    bind_image(&mut coordinator, domain, 9, image);
    six_taken(&mut coordinator);
    coordinator.stage_semantic_batch(calls(domain));
    coordinator.abandon_stranded_semantic_batches(&mut lane);
    assert_eq!(lane.shed_calls_disclosed(), 3);
    assert_eq!(missing_calls_of(&mut coordinator, CallerId(9)), expected);
    assert_eq!(untold(&coordinator), number);
    // Refused when it came, and told by the next commit.
    let (mut coordinator, mut lane, domain) = drop_test_lanes();
    coordinator.semantic_finalizer = Some(SessionFinalizerState::new(domain));
    bind_image(&mut coordinator, domain, 9, image);
    coordinator.joint_domain.refused_semantic_domains.insert(domain);
    six_taken(&mut coordinator);
    coordinator.stage_semantic_batch(calls(domain));
    coordinator
        .commit_batch_with_semantics(false, Some(&mut lane))
        .unwrap();
    assert_eq!(lane.shed_calls_disclosed(), 3);
    assert_eq!(missing_calls_of(&mut coordinator, CallerId(9)), expected);
    assert_eq!(untold(&coordinator), number);
}

/// The key history of the only process is refused, and a scan then misses the
/// provider load of its calls. They hold up no key, and they are its own: the
/// report names it and tells of no other caller.
#[test]
fn unrouted_calls_of_a_process_with_a_refused_key_history_are_its_own() {
    let (mut coordinator, mut lane, domain) = drop_test_lanes();
    coordinator.semantic_finalizer = Some(SessionFinalizerState::new(domain));
    let image = ImageIdentity {
        task_cookie: 41,
        exec_id: 3,
    };
    bind_image(&mut coordinator, domain, 9, image);
    coordinator.joint_capture.adapter_mut().taint_image_for_test((41, 3));
    let calls = vec![unrouted_call(domain, 41, 2), unrouted_call(domain, 41, 3)];
    commit_outcomes(&mut coordinator, &mut lane, domain, calls);
    assert_eq!(
        missing_calls_of(&mut coordinator, CallerId(9)),
        [(
            NAMED.to_string(),
            "2 calls: no scan proved the provider load they used".to_string()
        )]
    );
    assert_eq!(unrouted_subject_calls(&coordinator, BLOCKING), 2);
    assert_eq!(unrouted_subject_calls(&coordinator, OTHER), 0);
    // The key section still counts them as calls it could not attribute.
    assert_eq!(coordinator.registry().foreign_unrouted_calls(), 2);
}

/// A call of a function that key operations cannot use gets no row, so the
/// report names the process with it.
#[test]
fn a_call_with_a_refused_record_names_its_process() {
    let (mut coordinator, mut lane, domain) = drop_test_lanes();
    coordinator.semantic_finalizer = Some(SessionFinalizerState::new(domain));
    let image = ImageIdentity {
        task_cookie: 41,
        exec_id: 3,
    };
    bind_image(&mut coordinator, domain, 9, image);
    let calls = vec![joined_call(domain, 41, 2), joined_call(domain, 41, 3)];
    commit_outcomes(&mut coordinator, &mut lane, domain, calls);
    assert_eq!(
        missing_calls_of(&mut coordinator, CallerId(9)),
        [(
            NO_ROW.to_string(),
            "2 calls: the function they called could not be matched to a key operation"
                .to_string()
        )]
    );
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
