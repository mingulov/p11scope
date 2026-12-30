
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
            ModuleKey::known(crate::discovery::identity::KernelFileIdentity::scripted(7, 7, 777), None),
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
            ModuleKey::known(crate::discovery::identity::KernelFileIdentity::scripted(7, 7, 777), None),
            domain,
            image,
            Arc::new(PidPin::test_proc_only(1234)),
        ))
        .unwrap();
        // Production `bind_semantic_caller*` lifts at the accept event;
        // the scripted insert drives the same production helper.
        coordinator.accept_late_binding(domain, image);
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
        // Production `consume_semantic_admission` lifts at the accept
        // event; the scripted insert drives the same production helper.
        coordinator.accept_late_binding(domain, image);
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
        // JK-19b: the foreign sheds dispose AND taint at once. Real
        // passes past the pass-counted grace expire the lift window,
    // and only then is the never-bound image permanently refused
    // (a late bind no longer lifts).
        apply_own_passes(&mut coordinator, 4);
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
        // Passes stage nothing: staged_max is the final batch's own
        // positions, and the point stands — the refused shed disposes
        // with no barrier floor.
    assert!(
        matches!(
            second,
            H3DispositionEvidence::Clean {
                    staged_max: 5,
                pending_floor: None
            }
        ),
        "a refused caller's later shed must not barrier the bound history: {second:?}"
    );
    // Every shed is still shed and disclosed. The one made after its binding
    // is no longer told as another caller's: the report names the process.
    assert_eq!(lane.shed_calls_disclosed(), 3);
    // Settle: accumulated sheds disclose before the row assertion.
    coordinator.registry_mut().stage_settled_aggregates();
    coordinator.registry_mut().publish();
    assert_eq!(unrouted_gap_calls(&coordinator), 3);
    assert_eq!(unrouted_subject_calls(&coordinator, OTHER), 2);
    assert_eq!(unrouted_subject_calls(&coordinator, BLOCKING), 1);
    assert_eq!(unrouted_subject_calls(&coordinator, NAMED), 1);
    assert_eq!(coordinator.registry().foreign_unrouted_calls(), 3);
}

/// A bound process loses a call. That ends its own key histories when the
/// journal follows one, and never those of another process.
#[test]
fn a_lost_call_ends_only_the_histories_of_its_own_process() {
    use crate::semantics_objects::journal::H3DispositionEvidence;
    const SIGNER: ImageIdentity = ImageIdentity {
        task_cookie: 41,
        exec_id: 1,
    };
    const TOOL: ImageIdentity = ImageIdentity {
        task_cookie: 77,
        exec_id: 3,
    };
    // The program the journal follows of the tool's process: none, this one,
    // or the one it ran before its exec.
    for (followed, whole) in [(None, true), (Some(3), false), (Some(2), false)] {
        let (mut coordinator, mut lane, domain) = drop_test_lanes();
        bind_image(&mut coordinator, domain, 9, SIGNER);
        bind_image(&mut coordinator, domain, 10, TOOL);
        let journal = coordinator.joint_capture.adapter_mut();
        journal.begin_history_for_test((SIGNER.task_cookie, SIGNER.exec_id));
        if let Some(exec_id) = followed {
            journal.begin_history_for_test((TOOL.task_cookie, exec_id));
        }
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
                unrouted_call(domain, TOOL.task_cookie, 2),
            ],
        );
        assert!(
            matches!(
                evidence,
                H3DispositionEvidence::Clean {
                    staged_max: 2,
                    pending_floor: None
                }
            ),
            "the signer's history has no part in the tool's loss: {evidence:?}"
        );
        let ending = coordinator.joint_capture.adapter().ending_histories_for_test();
        let own = [TOOL.task_cookie];
        assert_eq!(ending, if whole { &[][..] } else { &own }, "{followed:?}");
        // The call is named for its process either way.
        assert_eq!(lane.shed_calls_disclosed(), 1);
        coordinator.registry_mut().stage_settled_aggregates();
        coordinator.registry_mut().publish();
        assert_eq!(unrouted_subject_calls(&coordinator, BLOCKING), 1);
        assert_eq!(unrouted_subject_calls(&coordinator, OTHER), 0);
    }
}

/// The records of the quantum with the loss are read after its calls are
/// judged, so the process is let in with the next one, not with the same.
#[test]
fn a_bound_process_enters_key_tracking_behind_its_lost_call() {
    let (mut coordinator, mut lane, domain) = drop_test_lanes();
    let tool = ImageIdentity {
        task_cookie: 77,
        exec_id: 3,
    };
    bind_image(&mut coordinator, domain, 10, tool);
    commit_outcomes(
        &mut coordinator,
        &mut lane,
        domain,
        vec![unrouted_call(domain, 77, 2)],
    );
    let refused = |coordinator: &InventoryCoordinator<OsProcessSource>| {
        coordinator
            .joint_capture
            .adapter()
            .image_refused((tool.task_cookie, tool.exec_id))
    };
    assert!(refused(&coordinator), "its records of this quantum are dropped");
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
    assert!(!refused(&coordinator), "its history may begin");
}

/// A scan binds the process between the refusal and the reading of its lost
/// call: the record of that call must still find it refused.
#[test]
fn a_binding_does_not_accept_a_process_before_its_lost_call_is_read() {
    let (mut coordinator, mut lane, domain) = drop_test_lanes();
    let tool = ImageIdentity {
        task_cookie: 77,
        exec_id: 3,
    };
    let refused = |coordinator: &InventoryCoordinator<OsProcessSource>| {
        coordinator.joint_capture.adapter().image_refused((77, 3))
    };
    let signer = ImageIdentity {
        task_cookie: 41,
        exec_id: 1,
    };
    bind_image(&mut coordinator, domain, 9, signer);
    let coverage = |position| {
        let failed = crate::semantic_capture::InvalidationScope::CoverageFailed;
        invalidation_at(domain, failed, position)
    };
    let lost = vec![coverage(1), unrouted_call(domain, 77, 2)];
    stage_outcomes(&mut coordinator, &mut lane, domain, lost);
    assert!(refused(&coordinator));
    bind_image(&mut coordinator, domain, 10, tool);
    assert!(refused(&coordinator), "its call is still to be read");
    coordinator.joint_capture.adapter_mut().read_records_for_test(2);
    commit_outcomes(&mut coordinator, &mut lane, domain, vec![coverage(3)]);
    assert!(!refused(&coordinator), "its history may begin");
}

/// Without another call there is no next batch: the passes let it in.
#[test]
fn a_quiet_bound_process_is_not_refused_for_good() {
    let (mut coordinator, mut lane, domain) = drop_test_lanes();
    let tool = ImageIdentity {
        task_cookie: 77,
        exec_id: 3,
    };
    bind_image(&mut coordinator, domain, 10, tool);
    commit_outcomes(
        &mut coordinator,
        &mut lane,
        domain,
        vec![unrouted_call(domain, 77, 2)],
    );
    assert!(coordinator.joint_capture.adapter().image_refused((77, 3)));
    apply_own_passes(&mut coordinator, 4);
    assert!(!coordinator.joint_capture.adapter().image_refused((77, 3)));
}

/// So many processes wait for their binding that the list is full: a process
/// that is bound already still gets its key tracking back.
#[test]
fn a_full_waiting_list_does_not_refuse_a_bound_process_for_good() {
    let (mut coordinator, mut lane, domain) = drop_test_lanes();
    let tool = ImageIdentity {
        task_cookie: 77,
        exec_id: 3,
    };
    bind_image(&mut coordinator, domain, 10, tool);
    let pass = coordinator.scan_pass.number();
    for other in 0..MAX_PENDING as u64 {
        let key = (DomainCookie::new(domain, 1_000 + other), 1);
        coordinator.admission.grace.insert(key, pass);
    }
    commit_outcomes(
        &mut coordinator,
        &mut lane,
        domain,
        vec![unrouted_call(domain, 77, 2)],
    );
    assert!(coordinator.joint_capture.adapter().image_refused((77, 3)));
    apply_own_passes(&mut coordinator, 4);
    assert!(!coordinator.joint_capture.adapter().image_refused((77, 3)));
}

/// The journal found another reason to refuse the process meanwhile. It was
/// bound before, so only this row says why it has no keys.
#[test]
fn a_bound_process_that_stays_refused_is_named() {
    let (mut coordinator, mut lane, domain) = drop_test_lanes();
    let tool = ImageIdentity {
        task_cookie: 77,
        exec_id: 3,
    };
    bind_image(&mut coordinator, domain, 10, tool);
    commit_outcomes(
        &mut coordinator,
        &mut lane,
        domain,
        vec![unrouted_call(domain, 77, 2)],
    );
    let journal = coordinator.joint_capture.adapter_mut();
    journal.taint_image_for_test((77, 3));
    apply_own_passes(&mut coordinator, 4);
    assert!(coordinator.joint_capture.adapter().image_refused((77, 3)));
    coordinator.registry_mut().publish();
    let gaps = coordinator.registry().gaps();
    let named = gaps
        .iter()
        .filter(|gap| gap.caller == Some(CallerId(10)) && gap.reason == JOINT_IMAGE_REFUSED)
        .count();
    assert_eq!(named, 1, "{gaps:?}");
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
        // exercises the refused-image disposal path. The grace is
        // pass-counted: real pass applies expire it.
        apply_own_passes(&mut coordinator, 4);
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
    // and its later shed is a loss of its own history.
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
    let journal = coordinator.joint_capture.adapter_mut();
    assert!(
        !journal.image_refused((77, 3)),
        "binding within grace lifts the shed-taint"
    );
    journal.begin_history_for_test((77, 3));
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
        "a followed process is not refused for its loss"
    );
    assert!(
        matches!(
            second,
            H3DispositionEvidence::Clean {
                staged_max: 5,
                pending_floor: None
            }
        ),
        "nobody else has a part in it: {second:?}"
    );
    let ending = coordinator.joint_capture.adapter().ending_histories_for_test();
    assert_eq!(ending, [77], "the bound image's own shed is its loss");
}

/// A process that was refused once has a key history by now. A call it loses
/// leaves a hole in that history, whatever became of the old refusal.
#[test]
fn a_lost_call_of_a_followed_process_ends_its_history_also_after_an_old_refusal() {
    use crate::semantics_objects::journal::H3DispositionEvidence;
    for fence_passed in [true, false] {
        let (mut coordinator, mut lane, domain) = drop_test_lanes();
        let signer = ImageIdentity {
            task_cookie: 41,
            exec_id: 1,
        };
        let server = ImageIdentity {
            task_cookie: 77,
            exec_id: 3,
        };
        bind_image(&mut coordinator, domain, 9, signer);
        bind_image(&mut coordinator, domain, 10, server);
        commit_outcomes(
            &mut coordinator,
            &mut lane,
            domain,
            vec![unrouted_call(domain, 77, 2)],
        );
        let journal = coordinator.joint_capture.adapter_mut();
        assert!(journal.image_refused((77, 3)));
        if fence_passed {
            journal.void_all_read_for_test();
            assert!(journal.taint_lifts_at_fence_for_test((77, 3)));
        }
        journal.begin_history_for_test((77, 3));
        // The waiting list no longer holds it, so the mark stays.
        coordinator.admission.grace.clear();
        let evidence = commit_outcomes(
            &mut coordinator,
            &mut lane,
            domain,
            vec![unrouted_call(domain, 77, 3)],
        );
        assert!(
            matches!(evidence, H3DispositionEvidence::Clean { staged_max: 3, .. }),
            "{fence_passed}: {evidence:?}"
        );
        let ending = coordinator.joint_capture.adapter().ending_histories_for_test();
        assert_eq!(ending, [77], "{fence_passed}");
        // They are its own calls, not those of an unknown other.
        assert_eq!(coordinator.registry().foreign_unrouted_calls(), 0);
        assert_eq!(
            missing_calls_of(&mut coordinator, CallerId(10)),
            [(
                NAMED.to_string(),
                "2 calls: no scan proved the provider load they used".to_string()
            )]
        );
        assert_eq!(unrouted_subject_calls(&coordinator, OTHER), 0);
    }
}

/// The fence passed the first refusal of a process, which loses a call again
/// and is bound right after: that is a late binding like any other.
#[test]
fn a_process_refused_again_behind_the_fence_may_still_bind_in_time() {
    let (mut coordinator, mut lane, domain) = drop_test_lanes();
    let signer = ImageIdentity {
        task_cookie: 41,
        exec_id: 1,
    };
    let server = ImageIdentity {
        task_cookie: 77,
        exec_id: 3,
    };
    bind_image(&mut coordinator, domain, 9, signer);
    for position in [2, 3] {
        commit_outcomes(
            &mut coordinator,
            &mut lane,
            domain,
            vec![unrouted_call(domain, 77, position)],
        );
        if position == 2 {
            let journal = coordinator.joint_capture.adapter_mut();
            journal.void_all_read_for_test();
            apply_own_passes(&mut coordinator, 4);
        }
    }
    let refused = |coordinator: &InventoryCoordinator<OsProcessSource>| {
        coordinator.joint_capture.adapter().image_refused((77, 3))
    };
    assert!(refused(&coordinator));
    bind_image(&mut coordinator, domain, 10, server);
    assert!(!refused(&coordinator));
}
