
/// Retain the actual accepted graph and native FD worker before any debt is
/// introduced. Only real lifecycle/collision handling and Engine service may
/// select its originals for retirement. The guard releases a blocked closer
/// before field destruction on every assertion/error path.
struct CollectedFinishGraphCase {
    child: SystemScopeChildGuard,
    engine: Engine,
    session: ScriptedSession,
    release: std::sync::Arc<(std::sync::Mutex<bool>, std::sync::Condvar)>,
    entered: std::sync::mpsc::Receiver<()>,
    returned: std::sync::mpsc::Receiver<()>,
    view: ProcessViewId,
    admission: ViewAdmission,
    original_slot: plan::Slot,
    original_owner: plan::ModuleId,
}

impl CollectedFinishGraphCase {
    fn new(fail_return: bool) -> Self {
        let (child, mut engine, _) = engine_with_one_accepted_provider();
        let child = SystemScopeChildGuard::new(child.into_inner());
        engine.inputs.scope = Scope::System;
        let view = engine.view_table.views[0].id();
        let admission = engine.view_table.views[0].view_admission();
        let original_slot = engine.publish.plan.slots[0].clone();
        let original_owner = engine.publish.plan.module_of_slot(original_slot.index).unwrap();
        let release =
            std::sync::Arc::new((std::sync::Mutex::new(false), std::sync::Condvar::new()));
        let gate = std::sync::Arc::clone(&release);
        let (entered_sender, entered) = std::sync::mpsc::channel();
        let (returned_sender, returned) = std::sync::mpsc::channel();
        let retirement = crate::attach::RetirementFixture::new_collected(
            &engine.publish.plan.slots,
            &engine.publish.pinned,
            Box::new(move |owned, producer| {
                if producer == crate::attach::ProducerProgram::UProbe("p11_return") {
                    entered_sender.send(()).map_err(|error| error.to_string())?;
                    let (lock, changed) = &*gate;
                    let released = changed
                        .wait_timeout_while(
                            lock.lock().unwrap(),
                            std::time::Duration::from_secs(5),
                            |ready| !*ready,
                        )
                        .map_err(|error| error.to_string())?;
                    if !*released.0 {
                        return Err("owned graph retirement release deadline".into());
                    }
                    returned_sender
                        .send(())
                        .map_err(|error| error.to_string())?;
                    if fail_return {
                        return Err("actual graph return closer refused".into());
                    }
                }
                drop(owned);
                Ok(())
            }),
        );
        let mut session = ScriptedSession::default();
        session.global_retirement = Some(std::cell::RefCell::new(retirement));
        Self {
            child,
            engine,
            session,
            release,
            entered,
            returned,
            view,
            admission,
            original_slot,
            original_owner,
        }
    }

    fn release(&self) {
        *self.release.0.lock().unwrap() = true;
        self.release.1.notify_all();
    }

    fn service(&mut self, work: usize) -> BacklogOutcome {
        self.engine
            .service_collected_finish_records(&mut self.session, Vec::new(), 0, work)
            .unwrap()
    }

    fn assert_original_pending(&mut self) {
        Self::assert_original_pending_in(
            &mut self.engine,
            &self.session,
            self.view,
            &self.admission,
            &self.original_slot,
            self.original_owner,
        );
    }

    fn assert_original_pending_in(
        engine: &mut Engine,
        session: &ScriptedSession,
        view: ProcessViewId,
        admission: &ViewAdmission,
        original_slot: &plan::Slot,
        original_owner: plan::ModuleId,
    ) {
        assert!(engine.view_table.views.iter().any(|owner| {
            owner.id() == view && owner.view_admission().same_allocation(admission)
        }));
        assert!(engine.publish.pinned.view_claims(view).is_some());
        assert!(engine.publish.pinned.summary(original_slot.object).is_some());
        assert!(
            engine
                .publish.modules
                .iter()
                .any(|module| module.scanned.view == view)
        );
        assert_eq!(
            engine.publish.plan.module_of_slot(original_slot.index),
            Some(original_owner)
        );
        assert_eq!(engine.publish.plan.slots, std::slice::from_ref(original_slot));
        let probe = engine.allocate_view_id().unwrap();
        assert_ne!(probe, view, "the original graph owner ID is still held");
        engine.release_view_id(probe);
        assert_eq!(engine.turnover.deep_scans, 0);
        assert!(session.attached_slots.is_empty());
        assert!(session.dynamic_attach_calls.is_empty());
        assert!(session.replaced_slot_indices.is_empty());
    }

    fn reach_native_handoff(&mut self) {
        let view = self.view;
        let admission = self.admission.clone();
        let original_slot = self.original_slot.clone();
        let original_owner = self.original_owner;
        drive_graph_until(
            &mut self.engine,
            &mut self.session,
            |engine, session, outcome| {
                assert!(outcome.pending, "the actual return closer is still blocked");
                Self::assert_original_pending_in(
                    engine,
                    session,
                    view,
                    &admission,
                    &original_slot,
                    original_owner,
                );
                session.global_retirement.as_ref().unwrap().borrow().begins != 0
            },
        );
        self.entered
            .recv_timeout(std::time::Duration::from_secs(2))
            .unwrap();
        assert!(
            self.session
                .global_retirement
                .as_ref()
                .unwrap()
                .borrow()
                .blocking()
        );
        assert_eq!(
            self.session
                .global_retirement
                .as_ref()
                .unwrap()
                .borrow()
                .begins,
            1
        );
        for _ in 0..4 {
            assert!(self.service(1).pending);
            self.assert_original_pending();
            assert_eq!(
                self.session
                    .global_retirement
                    .as_ref()
                    .unwrap()
                    .borrow()
                    .begins,
                1
            );
        }
    }
}

impl Drop for CollectedFinishGraphCase {
    fn drop(&mut self) {
        self.release();
    }
}

#[test]
fn collected_session_requires_original_q() {
    let err = super::require_original_q(None)
        .err()
        .expect("a missing Q must be refused");
    assert_eq!(err.to_string(), "collected retirement needs the original Q");
    let (child, engine, _) = engine_with_one_accepted_provider();
    let _guard = SystemScopeChildGuard::new(child.into_inner());
    let fixture = crate::attach::RetirementFixture::new_collected(
        &engine.publish.plan.slots,
        &engine.publish.pinned,
        Box::new(|owned, _| {
            drop(owned);
            Ok(())
        }),
    );
    let q = fixture
        .collected_q()
        .expect("new_collected mints the original Q");
    let out = super::require_original_q(Some(q)).unwrap();
    assert!(std::ptr::eq(out, q));
}

#[test]
fn collected_retirement_is_physical_matches_backend() {
    use super::EngineSession as _;
    assert!(
        ScriptedSession::default().collected_retirement_is_physical(),
        "the scripted leaf keeps the physical default"
    );
    assert!(
        crate::attach::Session::collected_retirement_is_physical_for(
            crate::attach::AttachBackend::Multi
        )
    );
    assert!(
        !crate::attach::Session::collected_retirement_is_physical_for(
            crate::attach::AttachBackend::Singles
        )
    );
}

#[test]
fn collected_finish_nonempty_retirement_waits_for_original_native_verdict() {
    for fail_return in [false, true] {
        let mut case = CollectedFinishGraphCase::new(fail_return);
        case.child.reap().unwrap();
        assert_eq!(case.engine.view_table.views[0].original_exited(), Ok(true));
        case.engine.update_counter_snapshot(&case.session).unwrap();
        case.engine.dispatch_lifecycle_record(
            &mut case.session,
            &collected_finish_leader_exit(case.child.pid()),
            &mut PendingViewRetirements::new(),
        );
        assert!(case.engine.leader_exit.pending_leader_exit_views.contains(&case.view));
        let plan = case.engine.publish.plan.clone();
        let pins = case.engine.publish.pinned.revision();
        let reads = case.session.counter_reads();
        let zero = case.service(0);
        assert!(zero.pending && !zero.progressed);
        assert_eq!(case.session.counter_reads(), reads);
        assert_eq!(case.engine.publish.plan, plan);
        assert_eq!(case.engine.publish.pinned.revision(), pins);
        assert_eq!(
            case.session
                .global_retirement
                .as_ref()
                .unwrap()
                .borrow()
                .begins,
            0
        );
        case.assert_original_pending();
        case.reach_native_handoff();
        assert!(case.engine.retire.pending_retirements.contains(&case.view));
        case.release();
        case.returned
            .recv_timeout(std::time::Duration::from_secs(2))
            .unwrap();
        let deadline = std::time::Instant::now() + std::time::Duration::from_secs(2);
        loop {
            let progress = case.service(1);
            let refused = case.engine.publish.counters.object_skips.iter().any(|skip| {
                skip.subject == "global native retirement"
                    && skip.reason == "original static ownership remains uncertain; replacement admission is blocked"
            });
            if fail_return && refused {
                assert!(progress.pending);
                assert!(case.engine.retire.pending_retirements.contains(&case.view));
                case.assert_original_pending();
                for _ in 0..4 {
                    assert!(case.service(1).pending);
                    case.assert_original_pending();
                }
                break;
            }
            if !fail_return && !progress.pending {
                assert!(
                    !case
                        .session
                        .global_retirement
                        .as_ref()
                        .unwrap()
                        .borrow()
                        .blocking()
                );
                assert!(!case.engine.retire.pending_retirements.contains(&case.view));
                assert!(
                    case.engine
                        .view_table.views
                        .iter()
                        .all(|owner| owner.id() != case.view)
                );
                assert!(
                    case.engine
                        .publish.modules
                        .iter()
                        .all(|module| module.scanned.view != case.view)
                );
                assert!(case.engine.publish.pinned.view_claims(case.view).is_none());
                assert!(!case.engine.publish.plan.is_active(case.original_slot.index));
                assert_eq!(
                    case.engine.publish.plan.module_of_slot(case.original_slot.index),
                    Some(case.original_owner)
                );
                assert_eq!(case.engine.publish.plan.slots.len(), 1);
                break;
            }
            assert!(
                std::time::Instant::now() < deadline,
                "actual native verdict did not resolve the retained graph"
            );
            std::thread::yield_now();
        }
        let begins = case
            .session
            .global_retirement
            .as_ref()
            .unwrap()
            .borrow()
            .begins;
        assert_eq!(begins, 1);
        assert_eq!(case.engine.turnover.deep_scans, 0);
        assert!(
            case.session.attached_slots.is_empty() && case.session.dynamic_attach_calls.is_empty()
        );
        if !fail_return {
            let quiet = case.service(1);
            assert!(!quiet.pending && !quiet.progressed);
            assert_eq!(
                case.session
                    .global_retirement
                    .as_ref()
                    .unwrap()
                    .borrow()
                    .begins,
                begins
            );
        }
    }
}

#[test]
fn collected_finish_nonempty_rejection_keeps_actual_collision_until_disposition() {
    use crate::discovery::identity::test_fixture::real_scan_pin;

    let mut case = CollectedFinishGraphCase::new(false);
    let object = case.original_slot.object;
    let summary = case.engine.publish.pinned.summary(object).unwrap();
    let key = summary.key;
    let sha256 = summary.sha256.to_string();
    let dir = tempfile::tempdir().unwrap();
    let peer = dir.path().join("different-kernel-file.so");
    std::fs::copy(case.engine.publish.pinned.attach_path_for(object).unwrap(), &peer).unwrap();
    // Existing identity fixture: a controlled raw mapping key names a second
    // real opened file. The full same-kernel-file test must reject this actual
    // collision even though the copied bytes/digest agree. Neither file changes.
    let conflicting = real_scan_pin(&peer, Some(key), 991, &sha256);
    let peer_id = conflicting.pinned().next().unwrap().id;
    assert!(!conflicting.exactly_matches(peer_id, &case.engine.publish.pinned, object));
    assert_eq!(case.engine.publish.pinned.check_unchanged(), Ok(true));
    let mut pins = case.engine.publish.pinned.clone();
    let skipped = pins.absorb(conflicting);
    assert!(pins.rejects(key) && !skipped.is_empty());
    let raw = case
        .engine
        .publish.modules
        .iter()
        .map(|module| module.scanned.clone())
        .collect();
    let candidate = case.engine.live_candidate(pins, raw, skipped).unwrap();
    assert_eq!(candidate.delta.retire.len(), 1);
    assert!(candidate.delta.new.is_empty() && candidate.delta.replace.is_empty());
    // A real native preflight refusal leaves the previously accepted graph in
    // place; the Engine itself retains the collision that the candidate proved.
    case.session.refuse_preflights([true]);
    let outcome = case
        .engine
        .apply_candidate(&mut case.session, candidate, &mut false, false, &[])
        .unwrap();
    assert!(!outcome.accepted() && outcome.retains_intent());
    assert!(outcome.newly_rejected_keys.contains(&key));
    assert!(!case.session.preflight_targets.borrow().is_empty());
    case.engine
        .queue_apply_outcome(&outcome, &mut PendingViewRetirements::new());
    assert!(case.engine.retire.pending_rejected_keys.contains(&key));
    assert!(case.engine.publish.plan.is_active(case.original_slot.index));
    case.assert_original_pending();
    assert_eq!(
        case.session
            .global_retirement
            .as_ref()
            .unwrap()
            .borrow()
            .begins,
        0
    );
    assert!(
        case.session
            .global_retirement
            .as_ref()
            .unwrap()
            .borrow()
            .has_slot_link(case.original_slot.index)
    );
    let reads = case.session.counter_reads();
    let facts = case.engine.publish.facts_revision;
    let revision = case.engine.publish.pinned.revision();
    let zero = case.service(0);
    assert!(zero.pending && !zero.progressed);
    assert_eq!(case.session.counter_reads(), reads);
    assert_eq!(case.engine.publish.facts_revision, facts);
    assert_eq!(case.engine.publish.pinned.revision(), revision);
    assert!(case.engine.retire.pending_rejected_keys.contains(&key));
    case.session.refuse_preflights([]);

    case.reach_native_handoff();
    assert!(case.engine.retire.pending_rejected_keys.contains(&key));
    assert!(
        !case.engine.publish.pinned.rejects(key),
        "the old canonical graph remains held before native settlement"
    );
    case.release();
    case.returned
        .recv_timeout(std::time::Duration::from_secs(2))
        .unwrap();
    let deadline = std::time::Instant::now() + std::time::Duration::from_secs(2);
    loop {
        let progress = case.service(1);
        if !progress.pending {
            break;
        }
        assert!(
            std::time::Instant::now() < deadline,
            "the original collision needs a real terminal disposition"
        );
        std::thread::yield_now();
    }
    assert!(case.engine.retire.pending_rejected_keys.is_empty());
    assert!(
        case.engine.publish.pinned.rejects(key),
        "the actual collision stays irreversibly rejected"
    );
    assert!(!case.engine.publish.plan.is_active(case.original_slot.index));
    assert_eq!(
        case.engine.publish.plan.module_of_slot(case.original_slot.index),
        Some(case.original_owner)
    );
    assert_eq!(case.engine.publish.plan.slots.len(), 1);
    assert!(case.engine.view_table.views.iter().any(|owner| {
        owner.id() == case.view && owner.view_admission().same_allocation(&case.admission)
    }));
    assert_eq!(case.engine.turnover.deep_scans, 0);
    assert!(case.session.attached_slots.is_empty() && case.session.dynamic_attach_calls.is_empty());
    assert!(case.session.replaced_slot_indices.is_empty());
    assert_eq!(
        case.session
            .global_retirement
            .as_ref()
            .unwrap()
            .borrow()
            .begins,
        1
    );
    assert_eq!(
        case.session
            .global_retirement
            .as_ref()
            .unwrap()
            .borrow()
            .released(),
        2
    );
    let quiet = case.service(1);
    assert!(!quiet.pending && !quiet.progressed);
    assert_eq!(
        case.session
            .global_retirement
            .as_ref()
            .unwrap()
            .borrow()
            .begins,
        1
    );
    assert_eq!(
        case.session
            .global_retirement
            .as_ref()
            .unwrap()
            .borrow()
            .released(),
        2
    );
}

/// Two live views, each with one accepted provider over a distinct object.
///
/// Builds on [`engine_with_one_accepted_provider`] (one view, slot 0) and adds
/// a second view by the same open → snapshot → pin → candidate → apply
/// pattern, accepting the peer object as slot 1. Both children stay alive for
/// the test; dropping the guard kills and reaps them.
struct TwoViewProviderEngine {
    _first: SystemScopeChildGuard,
    _second: SystemScopeChildGuard,
    engine: Engine,
}

impl TwoViewProviderEngine {
    fn new() -> Self {
        let (child, mut engine, first) = engine_with_one_accepted_provider();
        let first_guard = SystemScopeChildGuard::new(child.into_inner());
        let child = ParkedSleep::spawn_unparked(std::process::Command::new("sleep").arg("600"));

        wait_sleep_child_settled(child.pid());
        let view = ProcessView::open(ProcessViewId::for_test(4), child.pid()).unwrap();
        let second = child_provider_modules(&view);
        engine.view_table.views.push(view);
        engine.view_table.ids.set_next(5);
        // The peer object is distinct from the accepted one by construction of
        // `snapshot_two_provider_modules` (distinct `ObjectKey`s).
        assert_ne!(second[1].key, first[0].key);
        let mut pins = engine.publish.pinned.clone();
        let skipped = pins.absorb(pin_test_modules(&engine.view_table.views[1], &second[1..2]));
        let candidate = engine
            .live_candidate(pins, vec![first[0].clone(), second[1].clone()], skipped)
            .unwrap();
        assert_eq!(
            candidate.delta.new.len(),
            1,
            "only the second view's provider is newly allocated"
        );
        assert_eq!(candidate.plan.slots.len(), 2);
        let mut session = ScriptedSession::default();
        let mut additions = true;
        let outcome = engine
            .apply_candidate(&mut session, candidate, &mut additions, false, &[])
            .unwrap();
        assert!(outcome.accepted(), "the second candidate is accepted whole");
        assert_eq!(engine.view_table.views.len(), 2);
        assert_eq!(engine.publish.plan.slots.len(), 2);
        assert_eq!(engine.publish.modules.len(), 2);
        assert!(engine.publish.plan.modules_skipped.is_empty());
        Self {
            _first: first_guard,
            _second: SystemScopeChildGuard::new(child.into_inner()),
            engine,
        }
    }
}

/// Drives a plan cursor to its terminal state one `work`-sized credit at a
/// time. Returns `Ready` or the refusal; panics on `Yielded` (a positive
/// credit must advance or finish) and on non-termination.
fn drive_plan_cursor_to_terminal<'a>(
    old: &plan::AttachPlan,
    make_sources: &dyn Fn() -> crate::plan::ConservativePlanSources<'a>,
    stable: &mut dyn FnMut(PinnedObjectId) -> Option<plan::ModuleId>,
    cursor: &mut crate::plan::ConservativePlanCursor,
    reserve: &crate::semantics_edge::resources::SemanticResourceReserver,
    work: usize,
) -> Result<crate::discovery::identity::GraphStep, crate::discovery::identity::GraphRefusal> {
    use crate::discovery::identity::GraphStep;
    for _ in 0..100_000 {
        let sources = make_sources();
        match old.poll_conservative_rebuild(sources, stable, cursor, reserve, work)? {
            GraphStep::Ready => return Ok(GraphStep::Ready),
            GraphStep::Advanced => {}
            GraphStep::Yielded => panic!("a work-{work} credit must advance or finish"),
        }
    }
    panic!("the plan cursor did not converge within 100_000 credits");
}

#[test]
fn collected_plan_cursor_matches_removal_only_reference() {
    use crate::discovery::identity::{GraphRefusal, GraphStep};
    use crate::plan::{ConservativePlanCursor, ConservativePlanSources};
    use crate::semantics_edge::resources::{SEMANTIC_TRANSITION_SCRATCH, SemanticResourcePool};

    let mut two = TwoViewProviderEngine::new();
    let engine = &mut two.engine;
    let retired_view = engine.view_table.views[0].id();
    let surviving: Vec<ReconciledModule> = engine
        .publish.modules
        .iter()
        .filter(|module| module.scanned.view != retired_view)
        .cloned()
        .collect();
    assert_eq!(surviving.len(), 1);

    // The removal-only oracle: rebuild from the surviving sources, bind stable
    // IDs, extend the old plan.
    // What stopped being read stays known, in the reference and in the copy.
    let mut old = engine.publish.plan.clone();
    old.stop_reading_for_test();
    let mut rebuilt = old.rebuild_from_sources_broad(
        &surviving,
        &engine.inputs.manifests,
        &engine.publish.pinned,
        engine.selection.broad_admit,
    );
    engine
        .publish.capture_facts
        .bind_plan_module_ids(&mut rebuilt, &surviving, &engine.inputs.manifests, &engine.publish.pinned)
        .unwrap();
    let mut next = old.clone();
    let delta = next.extend_exact_with_stable_module_ids(rebuilt).unwrap();
    assert!(delta.new.is_empty(), "the reference must not grow");
    assert!(delta.replace.is_empty(), "the reference must not replace");
    for slot in &next.slots {
        assert_eq!(next.argument_reads(slot), crate::metrics::ArgumentReads::AtFirst);
    }
    assert_eq!(delta.retire.len(), 1, "the reference retires one slot");

    let pool = SemanticResourcePool::default();
    let reserve = pool.reserver();
    let pinned = &engine.publish.pinned;
    let facts = &engine.publish.capture_facts;
    let manifests = &engine.inputs.manifests;
    let broad_admit = engine.selection.broad_admit;
    let make_sources = || ConservativePlanSources::new(&surviving, manifests, pinned, broad_admit);
    let mut stable = |object: PinnedObjectId| facts.module_id_for_object(pinned, object).ok();

    // Work 0 changes nothing.
    let mut cursor = ConservativePlanCursor::new();
    let idle = old
        .poll_conservative_rebuild(make_sources(), &mut stable, &mut cursor, &reserve, 0)
        .unwrap();
    assert_eq!(idle, GraphStep::Yielded);
    assert!(cursor.plan().is_none());
    assert!(cursor.delta().is_none());
    assert!(cursor.removed().is_none());
    assert!(cursor.required_bytes().is_none());

    // One credit at a time to Ready; the output equals the oracle field for
    // field.
    drive_plan_cursor_to_terminal(&old, &make_sources, &mut stable, &mut cursor, &reserve, 1)
        .unwrap();
    let plan = cursor
        .plan()
        .expect("a Ready cursor holds the rebuilt plan");
    let cursor_delta = cursor.delta().expect("a Ready cursor holds the delta");
    let removed = cursor.removed().expect("a Ready cursor holds the removals");
    assert_eq!(plan.slots, next.slots);
    assert_eq!(plan.modules, next.modules);
    assert_eq!(plan.skipped, next.skipped);
    assert_eq!(plan.modules_skipped, next.modules_skipped);
    assert_eq!(plan.surfaces, next.surfaces);
    assert_eq!(
        plan, &next,
        "private plan state (slot index, retirements, aggregate owners) matches"
    );
    assert_eq!(cursor_delta.new, delta.new);
    assert_eq!(cursor_delta.replace, delta.replace);
    assert_eq!(cursor_delta.retire, delta.retire);
    let mut retired: Vec<u32> = delta.retire.iter().map(|slot| slot.index).collect();
    retired.sort();
    assert_eq!(removed, retired.as_slice());

    // Payment: exact fit reaches Ready; one byte short refuses with no output.
    let required = cursor
        .required_bytes()
        .expect("a Ready cursor measured its cost");
    assert!(required > 0);
    let fit = SemanticResourcePool::default();
    fit.reference_set_limit(SEMANTIC_TRANSITION_SCRATCH + required);
    let mut fit_cursor = ConservativePlanCursor::new();
    drive_plan_cursor_to_terminal(
        &old,
        &make_sources,
        &mut stable,
        &mut fit_cursor,
        &fit.reserver(),
        1,
    )
    .unwrap();
    assert!(fit_cursor.plan().is_some());
    let short = SemanticResourcePool::default();
    short.reference_set_limit(SEMANTIC_TRANSITION_SCRATCH + required - 1);
    let short_reserve = short.reserver();
    let mut short_cursor = ConservativePlanCursor::new();
    let mut steps = 0;
    let refusal = loop {
        steps += 1;
        assert!(steps < 100_000, "a one-short pool must refuse promptly");
        match old.poll_conservative_rebuild(
            make_sources(),
            &mut stable,
            &mut short_cursor,
            &short_reserve,
            1,
        ) {
            Ok(GraphStep::Ready) => panic!("a one-short pool must refuse"),
            Ok(_) => {}
            Err(refusal) => break refusal,
        }
    };
    assert!(matches!(refusal, GraphRefusal::Storage(_)));
    assert!(short_cursor.plan().is_none());
}

#[test]
fn collected_plan_cursor_never_grows_at_q() {
    use crate::plan::{ConservativePlanCursor, ConservativePlanSources};
    use crate::semantics_edge::resources::SemanticResourcePool;

    let mut two = TwoViewProviderEngine::new();
    let engine = &mut two.engine;
    // An extra module over a fresh key: the first module re-decoded at a new
    // offset, so the reference rebuild genuinely grows.
    let mut grown = engine.publish.modules.clone();
    let mut extra = grown[0].clone();
    extra.scanned.tables[0].entries[0].file_offset = 0x2000;
    assert!(
        !engine
            .publish.plan
            .slots
            .iter()
            .any(|slot| slot.object == extra.object && slot.file_offset == 0x2000)
    );
    grown.push(extra);

    let mut old = engine.publish.plan.clone();
    // Non-vacuity probe: an unattributed historical refusal the cursor must
    // keep while refusing growth.
    old.modules_skipped.push(crate::plan::Skipped {
        subject: "/refused-provider.so".into(),
        reason: "historical refusal kept without growth".into(),
    });
    let mut rebuilt = old.rebuild_from_sources_broad(
        &grown,
        &engine.inputs.manifests,
        &engine.publish.pinned,
        engine.selection.broad_admit,
    );
    engine
        .publish.capture_facts
        .bind_plan_module_ids(&mut rebuilt, &grown, &engine.inputs.manifests, &engine.publish.pinned)
        .unwrap();
    let mut next = old.clone();
    let delta = next.extend_exact_with_stable_module_ids(rebuilt).unwrap();
    assert_eq!(delta.new.len(), 1, "the grown reference must add one slot");
    assert!(delta.retire.is_empty());

    let pool = SemanticResourcePool::default();
    let reserve = pool.reserver();
    let pinned = &engine.publish.pinned;
    let facts = &engine.publish.capture_facts;
    let manifests = &engine.inputs.manifests;
    let broad_admit = engine.selection.broad_admit;
    let make_sources = || ConservativePlanSources::new(&grown, manifests, pinned, broad_admit);
    let mut stable = |object: PinnedObjectId| facts.module_id_for_object(pinned, object).ok();
    let mut cursor = ConservativePlanCursor::new();
    drive_plan_cursor_to_terminal(&old, &make_sources, &mut stable, &mut cursor, &reserve, 1)
        .unwrap();
    let plan = cursor
        .plan()
        .expect("a Ready cursor holds the rebuilt plan");
    let cursor_delta = cursor.delta().expect("a Ready cursor holds the delta");
    assert!(
        cursor_delta.new.is_empty(),
        "no growth at Q: the delta adds nothing"
    );
    assert!(
        cursor_delta.replace.is_empty(),
        "no growth at Q: the delta replaces nothing"
    );
    assert_eq!(plan.modules_skipped, old.modules_skipped);
    assert_eq!(plan.slots, old.slots);
    assert_eq!(plan.modules, old.modules);
    let refused: Vec<(PinnedObjectId, &crate::plan::Skipped)> = plan.refused_modules().collect();
    let old_refused: Vec<(PinnedObjectId, &crate::plan::Skipped)> = old.refused_modules().collect();
    assert_eq!(refused, old_refused);
    for slot in &old.slots {
        assert_eq!(
            plan.module_of_slot(slot.index),
            old.module_of_slot(slot.index)
        );
    }
    assert!(cursor.removed().unwrap().is_empty());
}

#[test]
fn collected_plan_cursor_refuses_in_place_mutation_and_missing_ids() {
    use crate::discovery::identity::{GraphRefusal, GraphStep};
    use crate::plan::{ConservativePlanCursor, ConservativePlanSources};
    use crate::semantics_edge::resources::SemanticResourcePool;

    let mut two = TwoViewProviderEngine::new();
    let engine = &mut two.engine;
    let retired_view = engine.view_table.views[0].id();
    let surviving: Vec<ReconciledModule> = engine
        .publish.modules
        .iter()
        .filter(|module| module.scanned.view != retired_view)
        .cloned()
        .collect();
    assert_eq!(surviving.len(), 1);

    let pool = SemanticResourcePool::default();
    let reserve = pool.reserver();
    let pinned = &engine.publish.pinned;
    let facts = &engine.publish.capture_facts;
    let manifests = &engine.inputs.manifests;
    let broad_admit = engine.selection.broad_admit;
    let make_sources = || ConservativePlanSources::new(&surviving, manifests, pinned, broad_admit);
    let mut stable = |object: PinnedObjectId| facts.module_id_for_object(pinned, object).ok();

    // In-place mutation between credits.
    let mut cursor = ConservativePlanCursor::new();
    let first = engine
        .publish.plan
        .poll_conservative_rebuild(make_sources(), &mut stable, &mut cursor, &reserve, 1)
        .unwrap();
    assert_eq!(first, GraphStep::Advanced);
    let slot0 = engine.publish.plan.slots[0].index;
    engine.publish.plan.deactivate(slot0);
    let err = engine
        .publish.plan
        .poll_conservative_rebuild(make_sources(), &mut stable, &mut cursor, &reserve, 1)
        .unwrap_err();
    assert!(matches!(err, GraphRefusal::SourceChanged));

    // Whole-plan replacement between credits.
    let mut cursor = ConservativePlanCursor::new();
    let first = engine
        .publish.plan
        .poll_conservative_rebuild(make_sources(), &mut stable, &mut cursor, &reserve, 1)
        .unwrap();
    assert_eq!(first, GraphStep::Advanced);
    engine.publish.plan = engine.publish.plan.clone();
    let err = engine
        .publish.plan
        .poll_conservative_rebuild(make_sources(), &mut stable, &mut cursor, &reserve, 1)
        .unwrap_err();
    assert!(matches!(err, GraphRefusal::SourceChanged));

    // An object with no module ID.
    let mut cursor = ConservativePlanCursor::new();
    let mut no_ids = |_: PinnedObjectId| None;
    let terminal = drive_plan_cursor_to_terminal(
        &engine.publish.plan,
        &make_sources,
        &mut no_ids,
        &mut cursor,
        &reserve,
        1,
    );
    assert!(matches!(terminal, Err(GraphRefusal::Identity)));

    // A poisoned token is refused at the first credit.
    engine.publish.plan.poison_token_for_test();
    let mut cursor = ConservativePlanCursor::new();
    let err = engine
        .publish.plan
        .poll_conservative_rebuild(make_sources(), &mut stable, &mut cursor, &reserve, 1)
        .unwrap_err();
    assert!(matches!(err, GraphRefusal::SourceChanged));
}
