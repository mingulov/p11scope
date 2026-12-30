/// A second backpressure drop merges into the pending shadow instead
/// of overwriting it: the floor stays the minimum shed position and
/// exhaustion ORs, so the next mint voids the known loss (H3Loss)
/// instead of stalling on a raised floor (H3Pending). Both floor
/// orders plus the exhausted-then-clean order pin the merge; the
/// pending shadow is the exact typed record after every drop.
#[test]
fn second_semantic_drop_merges_floor_and_exhaustion() {
    use crate::semantic_capture::{Invalidation, InvalidationScope};

    let (mut coordinator, _lane, domain) = drop_test_lanes();
    let dropped = |position: u64, exhausted: bool| {
        SemanticBatch::from_tick_report(
            domain,
            TickReport::scripted_with_disposition(
                vec![TickOutcome::Invalidation(Invalidation::scripted(
                    domain,
                    InvalidationScope::CoverageFailed,
                    Some(position),
                ))],
                Vec::new(),
                None,
                None,
                exhausted,
            ),
            Vec::new(),
            130,
        )
        .expect("scripted drop respects lane bounds")
    };
    let pending = |coordinator: &InventoryCoordinator<OsProcessSource>| {
        coordinator
            .semantic_finalizer
            .as_ref()
            .expect("namespace retained")
            .pending_drop
    };

    // Rising floors, exhaustion on the second: the min floor stays.
    coordinator.semantic_finalizer = Some(SessionFinalizerState::new(domain));
    coordinator.record_semantic_drop(&dropped(5, false));
    assert_eq!(
        pending(&coordinator),
        Some((5, false)),
        "the first drop shadows its floor"
    );
    coordinator.record_semantic_drop(&dropped(9, true));
    assert_eq!(
        pending(&coordinator),
        Some((5, true)),
        "the second drop keeps the min floor and ORs exhaustion"
    );

    // Falling floors, exhaustion on the first: neither is lost.
    coordinator.semantic_finalizer = Some(SessionFinalizerState::new(domain));
    coordinator.record_semantic_drop(&dropped(9, true));
    coordinator.record_semantic_drop(&dropped(5, false));
    assert_eq!(
        pending(&coordinator),
        Some((5, true)),
        "order never raises the floor or clears exhaustion"
    );

    // A clean batch after an exhausted drop keeps the exhaustion.
    coordinator.semantic_finalizer = Some(SessionFinalizerState::new(domain));
    coordinator.record_semantic_drop(&dropped(7, true));
    coordinator.record_semantic_drop(&dropped(7, false));
    assert_eq!(
        pending(&coordinator),
        Some((7, true)),
        "a later clean drop never clears exhaustion"
    );

    // A single drop still shadows exactly (no merge partner).
    coordinator.semantic_finalizer = Some(SessionFinalizerState::new(domain));
    coordinator.record_semantic_drop(&dropped(4, false));
    assert_eq!(
        pending(&coordinator),
        Some((4, false)),
        "one drop shadows its own floor"
    );
}

/// Rising floors, no exhaustion: two drops merge to the low floor
/// and the real finalization plus a real seal void the known loss.
/// The typed evidence carries the merged barrier, and the seal
/// verdict is `H3Loss` with its void acknowledgement, recorded
/// fence and exactly one per-key degrade — never the `H3Pending`
/// stall an overwritten (raised) floor would leave.
#[test]
fn merged_drop_shadow_voids_known_loss_at_the_seal() {
    use super::joint::{PreparedH3, PreparedSemanticBatch};
    use crate::discovery::caller_registry::instance_input::JointRegistrationWindow;
    use crate::semantic_capture::{Invalidation, InvalidationScope};
    use crate::semantics_objects::journal::tests::seal_h3_verdict_for_test;
    use crate::semantics_objects::journal::{H3DispositionEvidence, JournalGap};

    let (mut coordinator, _lane, domain) = drop_test_lanes();
    let dropped = |position: u64| {
        SemanticBatch::from_tick_report(
            domain,
            TickReport::scripted_with_disposition(
                vec![TickOutcome::Invalidation(Invalidation::scripted(
                    domain,
                    InvalidationScope::CoverageFailed,
                    Some(position),
                ))],
                Vec::new(),
                None,
                None,
                false,
            ),
            Vec::new(),
            130,
        )
        .expect("scripted drop respects lane bounds")
    };
    coordinator.semantic_finalizer = Some(SessionFinalizerState::new(domain));
    coordinator.record_semantic_drop(&dropped(5));
    coordinator.record_semantic_drop(&dropped(9));
    // No shadow assertion here: the sibling test pins the writer
    // (and kills its revert). This twin pins the outcome: the
    // verdict assertion runs first so a raised floor fails as the
    // H3Pending stall it is, not as a barrier mismatch.
    let prepared = PreparedSemanticBatch::new(
        domain,
        Vec::new(),
        Vec::new(),
        JointRegistrationWindow::scripted_empty(),
        PreparedH3 {
            negatives: Vec::new(),
            staged_positions: Vec::new(),
            awaiting_floor: None,
            shed_floor: None,
            exhausted: false,
            refused_late: Default::default(),
        },
    );
    coordinator.finish_semantic_preparation(prepared, None);
    let evidence = coordinator
        .semantic_finalizer
        .as_ref()
        .expect("namespace retained")
        .h3_pending
        .clone()
        .expect("finalization mints H3 evidence");
    assert_eq!(
        seal_h3_verdict_for_test(evidence.clone(), 6),
        (JournalGap::H3Loss, Some(6), Some(2), 1),
        "known loss voids (ack, fence, one per-key degrade), never stalls pending"
    );
    assert!(
        matches!(evidence, H3DispositionEvidence::StagedLoss { barrier: 5 }),
        "the merged barrier is the low floor: {evidence:?}"
    );
}

fn shed_test_batch(domain: NativeDomainId, refused: u32, stale: u32) -> SemanticBatch {
    let mut report = TickReport::scripted(Vec::new(), Vec::new());
    report.take_refresh_shed = refused;
    report.take_refresh_stale = stale;
    SemanticBatch::from_tick_report(domain, report, Vec::new(), 130).unwrap()
}

fn staged_shed_filings(
    coordinator: &InventoryCoordinator<OsProcessSource>,
) -> Vec<(
    String,
    u64,
    Option<crate::discovery::caller_registry::NoteKind>,
)> {
    coordinator.registry().staged_aggregated_shed_for_test()
}

#[test]
fn stage_ended_domain_drop_records_take_refresh_shed() {
    // A batch refused for an ended domain drops before the stage
    // drain: its carried shed still records immediately, refusals
    // as the loss filing and stale interests as the note filing.
    let (mut coordinator, _lane, domain) = drop_test_lanes();
    coordinator.semantic_finalizer = Some(SessionFinalizerState::new(domain));
    coordinator
        .joint_domain
        .refused_semantic_domains
        .insert(domain);
    coordinator.stage_semantic_batch(shed_test_batch(domain, 3, 2));
    assert_eq!(
        staged_shed_filings(&coordinator),
        vec![
            ("refresh interests refused".to_string(), 3, None),
            (
                "refresh interests shed".to_string(),
                2,
                Some(crate::discovery::caller_registry::NoteKind::RefreshInterestsShed),
            ),
        ],
        "the ended-domain drop discloses both counters"
    );
}

#[test]
fn stage_foreign_drop_records_take_refresh_shed_bare() {
    // A foreign batch drops before the stage drain and outside any
    // same-domain namespace: its carried shed still discloses
    // through the lane-wide aggregates (never silent).
    let (mut coordinator, _lane, domain) = drop_test_lanes();
    coordinator.semantic_finalizer = Some(SessionFinalizerState::new(domain));
    let foreign = NativeDomainId::mint();
    assert_ne!(foreign, domain);
    coordinator.stage_semantic_batch(shed_test_batch(foreign, 2, 1));
    assert_eq!(
        staged_shed_filings(&coordinator),
        vec![
            ("refresh interests refused".to_string(), 2, None),
            (
                "refresh interests shed".to_string(),
                1,
                Some(crate::discovery::caller_registry::NoteKind::RefreshInterestsShed),
            ),
        ],
        "the foreign drop discloses both counters"
    );
}

#[test]
fn stage_backpressure_drop_records_take_refresh_shed() {
    // The stage drain runs before the backpressure check, so a
    // backpressure-dropped batch records its carried shed
    // immediately instead of losing it with the batch.
    let (mut coordinator, _lane, domain) = drop_test_lanes();
    let occupying = SemanticBatch::scripted(domain, Vec::new(), 120);
    coordinator.stage_semantic_batch(occupying);
    coordinator.stage_semantic_batch(shed_test_batch(domain, 4, 1));
    assert_eq!(
        staged_shed_filings(&coordinator),
        vec![
            ("refresh interests refused".to_string(), 4, None),
            (
                "refresh interests shed".to_string(),
                1,
                Some(crate::discovery::caller_registry::NoteKind::RefreshInterestsShed),
            ),
        ],
        "the backpressure drop discloses both counters"
    );
}

#[test]
fn finalize_no_lane_drop_keeps_recorded_take_shed() {
    // Staged batches are drained at stage-in, so a no-lane
    // finalize drop carries nothing new: exactly the stage-time
    // row stands, neither doubled nor lost.
    let (mut coordinator, _lane, domain) = drop_test_lanes();
    coordinator.stage_semantic_batch(shed_test_batch(domain, 3, 2));
    coordinator.finalize_semantic_batches(None);
    assert_eq!(
        staged_shed_filings(&coordinator).len(),
        2,
        "the no-lane drop adds no filing and loses none",
    );
}

#[test]
fn abandon_stranded_batch_keeps_recorded_take_shed() {
    // Same invariant at abandon: the staged batch was drained at
    // stage-in, so abandoning it records nothing further.
    let (mut coordinator, mut lane, domain) = drop_test_lanes();
    coordinator.stage_semantic_batch(shed_test_batch(domain, 3, 2));
    coordinator.abandon_stranded_semantic_batches(&mut lane);
    assert_eq!(
        staged_shed_filings(&coordinator).len(),
        2,
        "the abandon drop adds no filing and loses none",
    );
}

#[test]
fn prepare_ended_domain_drop_keeps_recorded_take_shed() {
    // A batch staged while live (shed recorded) but finalized
    // after its domain ended: preparation sees a drained batch,
    // so exactly the stage-time filings apply — one loss row and
    // one note row, neither doubled nor lost.
    let (mut coordinator, mut lane, domain) = drop_test_lanes();
    coordinator.stage_semantic_batch(shed_test_batch(domain, 3, 2));
    coordinator
        .joint_domain
        .refused_semantic_domains
        .insert(domain);
    coordinator
        .commit_batch_with_semantics(false, Some(&mut lane))
        .unwrap();
    assert_eq!(
        staged_shed_filings(&coordinator).len(),
        0,
        "the commit applies the stage-time filings"
    );
    // Settle: accumulated sheds disclose before the row assertion.
    coordinator.registry_mut().stage_settled_aggregates();
    coordinator.registry_mut().publish();
    let gaps = coordinator.registry().gaps();
    let loss: Vec<_> = gaps
        .iter()
        .filter(|gap| gap.subject == "refresh interests refused")
        .collect();
    let note: Vec<_> = gaps
        .iter()
        .filter(|gap| gap.subject == "refresh interests shed")
        .collect();
    assert_eq!(loss.len(), 1, "the loss row applies once: {gaps:?}");
    assert_eq!(note.len(), 1, "the note row applies once: {gaps:?}");
    assert_eq!(
        loss[0].reason,
        "3 refresh interests refused at the take boundary (requeue- or ingress-refused)",
        "the loss row names the refused count: {}",
        loss[0].reason
    );
    assert_eq!(
        note[0].reason,
        "2 refresh interests shed at the take boundary (stale, moved or custody-lost)",
        "the note row names the stale count: {}",
        note[0].reason
    );
}

#[test]
fn churn_with_only_stale_interests_is_not_partial() {
    // Three ticks of stale-only churn fold into one note row;
    // no loss gap fires, so the verdict never goes PARTIAL.
    let (mut coordinator, _lane, domain) = drop_test_lanes();
    for stale in [3u32, 2u32, 1u32] {
        coordinator.stage_semantic_batch(shed_test_batch(domain, 0, stale));
    }
    coordinator.registry_mut().publish();
    // Settle: accumulated sheds disclose before the row assertion.
    coordinator.registry_mut().stage_settled_aggregates();
    coordinator.registry_mut().publish();
    let gaps = coordinator.registry().gaps();
    assert!(
        gaps.iter()
            .all(|gap| gap.subject != "refresh interests refused"),
        "stale churn files no loss row: {gaps:?}"
    );
    let note: Vec<_> = gaps
        .iter()
        .filter(|gap| gap.subject == "refresh interests shed")
        .collect();
    assert_eq!(note.len(), 1, "one note row stands: {gaps:?}");
    assert_eq!(
        note[0].reason,
        "6 refresh interests shed at the take boundary (stale, moved or custody-lost)",
        "the note sums every tick: {}",
        note[0].reason
    );
    let classes = coordinator.registry().gap_classes();
    let index = gaps
        .iter()
        .position(|gap| gap.subject == "refresh interests shed")
        .expect("the note row stands");
    assert_eq!(
        classes[index],
        crate::discovery::caller_registry::GapClass::Note(
            crate::discovery::caller_registry::NoteKind::RefreshInterestsShed
        ),
        "the note never counts toward PARTIAL"
    );
}

#[test]
fn refused_interest_fires_the_loss_row() {
    // One refused interest fires the aggregate loss row: refusals
    // stay loss gaps and PARTIAL contributors.
    let (mut coordinator, _lane, domain) = drop_test_lanes();
    coordinator.stage_semantic_batch(shed_test_batch(domain, 1, 0));
    coordinator.registry_mut().publish();
    // Settle: accumulated sheds disclose before the row assertion.
    coordinator.registry_mut().stage_settled_aggregates();
    coordinator.registry_mut().publish();
    let gaps = coordinator.registry().gaps();
    let loss: Vec<_> = gaps
        .iter()
        .filter(|gap| gap.subject == "refresh interests refused")
        .collect();
    assert_eq!(loss.len(), 1, "one loss row stands: {gaps:?}");
    assert_eq!(
        loss[0].reason,
        "1 refresh interests refused at the take boundary (requeue- or ingress-refused)",
        "the loss row names the refused count: {}",
        loss[0].reason
    );
    let classes = coordinator.registry().gap_classes();
    let index = gaps
        .iter()
        .position(|gap| gap.subject == "refresh interests refused")
        .expect("the loss row stands");
    assert_eq!(
        classes[index],
        crate::discovery::caller_registry::GapClass::Loss,
        "a refusal stays a loss"
    );
}

#[test]
fn prepare_ended_domain_drop_counts_unjoined_calls_into_shed() {
    use crate::discovery::instances::UnknownReason;
    // A batch staged while live but finalized after its domain ended
    // sheds its unjoined calls directly at preparation.
    let (mut coordinator, mut lane, domain) = drop_test_lanes();
    let batch = drop_test_batch(
        domain,
        vec![
            Route::Joined(InstanceId::from_raw(1)),
            Route::Unknown(UnknownReason::Unobserved),
            Route::Pending,
        ],
    );
    coordinator.stage_semantic_batch(batch);
    coordinator
        .joint_domain
        .refused_semantic_domains
        .insert(domain);
    coordinator
        .commit_batch_with_semantics(false, Some(&mut lane))
        .unwrap();
    assert_eq!(
        lane.shed_calls_disclosed(),
        2,
        "the refused preparation sheds unknown plus pending once"
    );
    assert_eq!(
        unrouted_gap_reasons(&coordinator),
        vec![(
            "2 calls shed from a dropped ended_domain batch (pending=1 unobserved=1) with 0 bindings"
                .to_string(),
            1
        )],
        "the drop shed keeps its drop label and route labels"
    );
}

#[test]
fn finalizer_mints_h3_disposition_from_complete_state() {
    // C5: the actual finalizer derives H3 disposition from staged
    // outcomes plus route-waiting/unpublished floors — never a bare
    // maximum token — and the coordinator stores it for the seal.
    use crate::semantic_capture::Invalidation;
    use crate::semantics_objects::journal::H3DispositionEvidence;

    let pid = std::process::id();
    let mut coordinator = InventoryCoordinator::new(
        Scope::Pid(pid),
        HookRegistry::builtin(),
        Vec::new(),
        vec![],
        OsProcessSource,
        RegistryLimits::default_limits(),
    )
    .unwrap();
    let fixture = ProviderFixture::new();
    let mut lane =
        AttestedSemanticLane::start(fixture.subset(), &Scope::Pid(pid), BackendSelection::Auto)
            .expect("shell lane starts");
    let detailed = lane.domain();
    let commit = |coordinator: &mut InventoryCoordinator<OsProcessSource>,
                  lane: &mut AttestedSemanticLane,
                  report: TickReport| {
        let batch = SemanticBatch::from_tick_report(detailed, report, Vec::new(), 130).unwrap();
        coordinator.stage_semantic_batch(batch);
        coordinator
            .commit_batch_with_semantics(false, Some(lane))
            .unwrap();
        coordinator.take_h3_disposition()
    };
    let invalidation = |position: u64| {
        TickOutcome::Invalidation(Invalidation::scripted(
            detailed,
            crate::semantic_capture::InvalidationScope::CoverageFailed,
            Some(position),
        ))
    };
    // A later staged outcome while earlier routing pends: the
    // maximum is 2 but position 1 is undisposed, and the evidence
    // says so instead of claiming 2 disposed.
    let evidence = commit(
        &mut coordinator,
        &mut lane,
        TickReport::scripted_with_disposition(
            vec![invalidation(2)],
            Vec::new(),
            Some(1),
            None,
            false,
        ),
    );
    assert!(matches!(
        evidence,
        H3DispositionEvidence::Clean {
            staged_max: 2,
            pending_floor: Some(1),
        }
    ));
    // The maximum is monotone over previous evidence; the pending
    // floor is always the current one.
    let evidence = commit(
        &mut coordinator,
        &mut lane,
        TickReport::scripted_with_disposition(vec![invalidation(1)], Vec::new(), None, None, false),
    );
    assert!(matches!(
        evidence,
        H3DispositionEvidence::Clean {
            staged_max: 2,
            pending_floor: None,
        }
    ));
    // A shed position never certifies: the minimum shed is a loss
    // barrier, even above the staged maximum.
    let evidence = commit(
        &mut coordinator,
        &mut lane,
        TickReport::scripted_with_disposition(
            vec![invalidation(4)],
            Vec::new(),
            None,
            Some(9),
            false,
        ),
    );
    assert!(matches!(
        evidence,
        H3DispositionEvidence::StagedLoss { barrier: 9 }
    ));
}

#[test]
fn finalizer_loss_persists_until_seal_acknowledges() {
    // Carryover 5 + N1: a minted loss barrier is never overwritten
    // by a later clean batch before the seal consumes it; only the
    // seal's explicit void acknowledgement releases the next mint
    // into Clean.
    use crate::semantic_capture::Invalidation;
    use crate::semantics_objects::journal::H3DispositionEvidence;

    let pid = std::process::id();
    let mut coordinator = InventoryCoordinator::new(
        Scope::Pid(pid),
        HookRegistry::builtin(),
        Vec::new(),
        vec![],
        OsProcessSource,
        RegistryLimits::default_limits(),
    )
    .unwrap();
    let fixture = ProviderFixture::new();
    let mut lane =
        AttestedSemanticLane::start(fixture.subset(), &Scope::Pid(pid), BackendSelection::Auto)
            .expect("shell lane starts");
    let detailed = lane.domain();
    let commit = |coordinator: &mut InventoryCoordinator<OsProcessSource>,
                  lane: &mut AttestedSemanticLane,
                  report: TickReport| {
        let batch = SemanticBatch::from_tick_report(detailed, report, Vec::new(), 130).unwrap();
        coordinator.stage_semantic_batch(batch);
        coordinator
            .commit_batch_with_semantics(false, Some(lane))
            .unwrap();
        coordinator.take_h3_disposition()
    };
    let invalidation = |position: u64| {
        TickOutcome::Invalidation(Invalidation::scripted(
            detailed,
            crate::semantic_capture::InvalidationScope::CoverageFailed,
            Some(position),
        ))
    };
    let loss = commit(
        &mut coordinator,
        &mut lane,
        TickReport::scripted_with_disposition(
            vec![invalidation(4)],
            Vec::new(),
            None,
            Some(9),
            false,
        ),
    );
    assert!(matches!(
        loss,
        H3DispositionEvidence::StagedLoss { barrier: 9 }
    ));
    // A later clean batch must not overwrite the unconsumed loss.
    let still = commit(
        &mut coordinator,
        &mut lane,
        TickReport::scripted_with_disposition(
            vec![invalidation(10)],
            Vec::new(),
            None,
            None,
            false,
        ),
    );
    assert!(
        matches!(still, H3DispositionEvidence::StagedLoss { barrier: 9 }),
        "unconsumed loss survives a clean batch: {still:?}"
    );
    // The seal's void acknowledgement releases the next mint into
    // Clean, restarting the maximum above the voided barrier.
    coordinator.acknowledge_h3_void(10);
    let released = commit(
        &mut coordinator,
        &mut lane,
        TickReport::scripted_with_disposition(
            vec![invalidation(11)],
            Vec::new(),
            None,
            None,
            false,
        ),
    );
    assert!(
        matches!(
            released,
            H3DispositionEvidence::Clean {
                staged_max: 11,
                pending_floor: None,
            }
        ),
        "acknowledged loss releases into Clean: {released:?}"
    );
}

// Namespace controls over the existing H3 algorithm fixture. The lane's
// native I/O is substituted: these are not installed Session qualification.
fn namespace_report(domain: NativeDomainId, position: u64) -> TickReport {
    TickReport::scripted_with_disposition(
        vec![TickOutcome::Invalidation(
            crate::semantic_capture::Invalidation::scripted(
                domain,
                crate::semantic_capture::InvalidationScope::CoverageFailed,
                Some(position),
            ),
        )],
        Vec::new(),
        None,
        None,
        false,
    )
}

fn namespace_commit(
    coordinator: &mut InventoryCoordinator<OsProcessSource>,
    lane: &mut AttestedSemanticLane,
    position: u64,
) -> crate::semantics_objects::journal::H3DispositionEvidence {
    let batch = SemanticBatch::from_tick_report(
        lane.domain(),
        namespace_report(lane.domain(), position),
        Vec::new(),
        130,
    )
    .unwrap();
    coordinator.stage_semantic_batch(batch);
    coordinator
        .commit_batch_with_semantics(false, Some(lane))
        .unwrap();
    coordinator.take_h3_disposition()
}

#[test]
fn h3_session_namespace_refuses_new_lane_before_old_completion() {
    use crate::semantics_objects::journal::H3DispositionEvidence;
    let pid = std::process::id();
    let mut coordinator = InventoryCoordinator::new(
        Scope::Pid(pid),
        HookRegistry::builtin(),
        Vec::new(),
        vec![],
        OsProcessSource,
        RegistryLimits::default_limits(),
    )
    .unwrap();
    let fixture = ProviderFixture::new();
    let mut a =
        AttestedSemanticLane::start(fixture.subset(), &Scope::Pid(pid), BackendSelection::Auto)
            .unwrap();
    let mut b =
        AttestedSemanticLane::start(fixture.subset(), &Scope::Pid(pid), BackendSelection::Auto)
            .unwrap();
    assert_ne!(a.domain(), b.domain());
    assert!(matches!(
        namespace_commit(&mut coordinator, &mut a, 9),
        H3DispositionEvidence::Clean {
            staged_max: 9,
            pending_floor: None
        }
    ));
    let foreign = namespace_commit(&mut coordinator, &mut b, 1);
    assert!(
        matches!(
            foreign,
            H3DispositionEvidence::Clean {
                staged_max: 0,
                pending_floor: None
            }
        ),
        "without complete-A proof B must not mint using A's numeric finalizer namespace: {foreign:?}"
    );
}

#[test]
fn h3_session_namespace_foreign_drop_cannot_poison_active_lane() {
    use crate::semantics_objects::journal::H3DispositionEvidence;
    let pid = std::process::id();
    let mut coordinator = InventoryCoordinator::new(
        Scope::Pid(pid),
        HookRegistry::builtin(),
        Vec::new(),
        vec![],
        OsProcessSource,
        RegistryLimits::default_limits(),
    )
    .unwrap();
    let fixture = ProviderFixture::new();
    let mut a =
        AttestedSemanticLane::start(fixture.subset(), &Scope::Pid(pid), BackendSelection::Auto)
            .unwrap();
    let b = AttestedSemanticLane::start(fixture.subset(), &Scope::Pid(pid), BackendSelection::Auto)
        .unwrap();
    assert!(matches!(
        namespace_commit(&mut coordinator, &mut a, 3),
        H3DispositionEvidence::Clean {
            staged_max: 3,
            pending_floor: None
        }
    ));
    let batch = SemanticBatch::from_tick_report(
        b.domain(),
        namespace_report(b.domain(), 99),
        Vec::new(),
        130,
    )
    .unwrap();
    coordinator.stage_semantic_batch(batch);
    coordinator
        .commit_batch_with_semantics(false, Some(&mut a))
        .unwrap();
    let fresh = namespace_commit(&mut coordinator, &mut a, 4);
    assert!(
        matches!(
            fresh,
            H3DispositionEvidence::Clean {
                staged_max: 4,
                pending_floor: None
            }
        ),
        "foreign dropped work must not insert numeric loss into A's finalizer namespace: {fresh:?}"
    );
}

/// One unrouted call whose record carries `cookie` as its image.
fn unrouted_call(domain: NativeDomainId, cookie: u64, position: u64) -> TickOutcome {
    use crate::discovery::instances::UnknownReason;
    let event = Event {
        pid_tgid: (4242u64 << 32) | 4242,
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
        Route::Unknown(UnknownReason::Unobserved),
        None,
        Some(position),
    ))
}

/// Calls disclosed by every unrouted gap, whatever its subject.
fn unrouted_gap_calls(coordinator: &InventoryCoordinator<OsProcessSource>) -> u64 {
    let registry = coordinator.registry();
    registry
        .settled_gaps_for_test()
        .iter()
        .zip(registry.gap_repeats().iter())
        .filter(|(gap, _)| gap.subject.starts_with("semantic calls unrouted"))
        .map(|(gap, repeats)| {
            let count: u64 = gap
                .reason
                .split_whitespace()
                .next()
                .and_then(|first| first.parse().ok())
                .expect("unrouted gaps lead with their call count");
            count * repeats
        })
        .sum()
}

#[test]
fn unrouted_calls_of_a_provably_other_caller_keep_the_bound_history() {
    use crate::semantic_capture::Invalidation;
    use crate::semantics_objects::journal::H3DispositionEvidence;
    // A bound Joint caller holds image cookie 41. Unrouted calls whose
    // record proves another caller (a different nonzero cookie of the
    // same domain) are still shed and disclosed, but no longer stand
    // as an H3 loss barrier for the bound caller. An unknown image
    // (cookie 0) or the bound caller's own image still barriers.
    const BOUND: u64 = 41;
    for (cookie, other) in [(77u64, true), (0, false), (BOUND, false)] {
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
        let report = TickReport::scripted_with_disposition(
            vec![
                TickOutcome::Invalidation(Invalidation::scripted(
                    domain,
                    crate::semantic_capture::InvalidationScope::CoverageFailed,
                    Some(1),
                )),
                unrouted_call(domain, cookie, 2),
                unrouted_call(domain, cookie, 3),
            ],
            Vec::new(),
            None,
            None,
            false,
        );
        let batch = SemanticBatch::from_tick_report(domain, report, Vec::new(), 130).unwrap();
        coordinator.stage_semantic_batch(batch);
        coordinator
            .commit_batch_with_semantics(false, Some(&mut lane))
            .unwrap();
        let evidence = coordinator.take_h3_disposition();
        if other {
            assert!(
                matches!(
                    evidence,
                    H3DispositionEvidence::Clean {
                        staged_max: 3,
                        pending_floor: None
                    }
                ),
                "another caller's unrouted calls leave the bound history whole: {evidence:?}"
            );
        } else {
            assert!(
                matches!(evidence, H3DispositionEvidence::StagedLoss { barrier: 2 }),
                "an unknown or bound image still barriers (cookie {cookie}): {evidence:?}"
            );
        }
        // The published loss is the same either way: both calls are
        // shed and disclosed.
        assert_eq!(lane.shed_calls_disclosed(), 2, "cookie {cookie}");
        // Settle: accumulated sheds disclose before the row assertion.
        coordinator.registry_mut().stage_settled_aggregates();
        coordinator.registry_mut().publish();
        assert_eq!(unrouted_gap_calls(&coordinator), 2, "cookie {cookie}");
        // Only a provably other caller's sheds count as foreign
        // for the key-operation unattributed counters.
        assert_eq!(
            coordinator.registry().foreign_unrouted_calls(),
            if other { 2 } else { 0 },
            "cookie {cookie}"
        );
    }
}
