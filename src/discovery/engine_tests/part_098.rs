
#[test]
fn automatic_exec_pid_continuity_direct_health_clock_stop_fail_closed() {
    use p11scope_ebpf_common::ThreadOwnerControl;
    for condition in 0..15 {
        let (_fixture, mut engine, mut session) = continuity_route();
        let old = session
            .pid_continuity
            .as_ref()
            .unwrap()
            .borrow()
            .identities();
        assert_eq!(engine.publish.counter_snapshot.ring_loss, 0);
        let record = observed_candidate_exec(&engine, &mut session);
        {
            let mut state = session.pid_continuity.as_mut().unwrap().borrow_mut();
            match condition {
                0 => {
                    state.owner = Ok(ThreadOwnerControl {
                        limit: 17,
                        poison: 1,
                        ..Default::default()
                    })
                }
                1 => state.owner = Err(crate::attach::PidContinuityRefusal::Unavailable),
                2 => {
                    state.owner = Ok(ThreadOwnerControl {
                        limit: 16,
                        ..Default::default()
                    })
                }
                3 => {
                    state.owner = Ok(ThreadOwnerControl {
                        limit: 17,
                        outstanding: 18,
                        ..Default::default()
                    })
                }
                4 => {
                    state.owner = Ok(ThreadOwnerControl {
                        limit: 17,
                        abandoned_start: u64::MAX,
                        ..Default::default()
                    })
                }
                5 => state.loss = Ok(vec![u64::MAX, 1]),
                6 => state.loss = Ok(vec![1]),
                7 => state.clock_offsets = None,
                8 => state.stop_word = p11scope_ebpf_common::STOP_GATE_STOP | 3,
                9 => state.terminal(),
                10 => state.clock_offsets = Some("monotonic -1 0".into()),
                11 => state.clock_offsets = Some("monotonic 0 0\nmonotonic 0 0".into()),
                12 => state.loss = Err(crate::attach::PidContinuityRefusal::Loss),
                13 => {
                    state.owner = Ok(ThreadOwnerControl {
                        limit: 17,
                        admission_failures: 1,
                        ..Default::default()
                    })
                }
                _ => (),
            }
        }
        if condition == 14 {
            engine.set_cancel_flag(crate::run::mint_test_stop_token(true));
            assert!(
                !engine.frame_work_exhausted(),
                "outside a frame cancellation still has to block apply explicitly"
            );
        }
        let outcome = apply_ordinary_batch(&mut engine, &mut session, vec![record]).unwrap();
        assert!(
            session
                .pid_continuity
                .as_ref()
                .unwrap()
                .borrow()
                .identities()
                != old
                || !outcome.required_complete
        );
    }
    let (_fixture, mut engine, mut session) = continuity_route();
    let old = session
        .pid_continuity
        .as_ref()
        .unwrap()
        .borrow()
        .identities();
    let record = observed_candidate_exec(&engine, &mut session);
    let before = session
        .pid_continuity
        .as_ref()
        .unwrap()
        .borrow()
        .health_reads;
    session
        .pid_continuity
        .as_mut()
        .unwrap()
        .borrow_mut()
        .health_script = std::collections::VecDeque::from([
        (
            Ok(ThreadOwnerControl {
                limit: 17,
                outstanding: 9,
                ..Default::default()
            }),
            Ok(vec![0]),
        ),
        (
            Ok(ThreadOwnerControl {
                limit: 17,
                outstanding: 3,
                ..Default::default()
            }),
            Ok(vec![0]),
        ),
    ]);
    assert!(
        apply_ordinary_batch(&mut engine, &mut session, vec![record])
            .unwrap()
            .required_complete
    );
    assert_eq!(
        session
            .pid_continuity
            .as_ref()
            .unwrap()
            .borrow()
            .identities(),
        old
    );
    let state = session.pid_continuity.as_ref().unwrap().borrow();
    let reads = state.health_reads - before;
    assert!(reads >= 2);
    assert_eq!(
        reads,
        state
            .health_phases
            .iter()
            .filter(|phase| matches!(**phase, "prepare" | "apply"))
            .count()
    );
    assert!(
        state
            .health_phases
            .windows(2)
            .any(|phases| phases == ["prepare", "apply"]),
        "prepare AND final apply read raw health; decreasing outstanding remains healthy"
    );
    drop(state);
    // Clock comparability is required when the old sample is taken. Restoring
    // zero offsets later cannot legitimize that generation or empty frontier.
    for generation in [false, true] {
        let (_fixture, mut engine, mut session) = continuity_route();
        if generation {
            let slots = engine.publish.plan.slots.clone();
            let pins = engine.publish.pinned.clone();
            let mut state = session.pid_continuity.as_mut().unwrap().borrow_mut();
            state.detach(&slots);
            state.clock_offsets = None;
            state.attach(&slots, &pins).unwrap();
            state.clock_offsets = Some("monotonic 0 0".into());
        } else {
            session
                .pid_continuity
                .as_mut()
                .unwrap()
                .borrow_mut()
                .clock_offsets = None;
        }
        let record = observed_candidate_exec(&engine, &mut session);
        session
            .pid_continuity
            .as_mut()
            .unwrap()
            .borrow_mut()
            .clock_offsets = Some("monotonic 0 0".into());
        let old = session
            .pid_continuity
            .as_ref()
            .unwrap()
            .borrow()
            .identities();
        assert!(
            apply_ordinary_batch(&mut engine, &mut session, vec![record])
                .unwrap()
                .required_complete
        );
        assert_ne!(
            session
                .pid_continuity
                .as_ref()
                .unwrap()
                .borrow()
                .identities(),
            old
        );
    }
}

#[test]
fn automatic_exec_pid_continuity_partial_single_multi_retry_keeps_gap() {
    let (_fixture, mut engine, mut session) = continuity_route();
    let record = continuity_exec_class(&engine, &mut session, 2);
    session.fail_slot_detaches_before_mutation([true]);
    assert!(
        !apply_ordinary_batch(&mut engine, &mut session, vec![record])
            .unwrap()
            .required_complete
    );
    assert_eq!(
        session
            .pid_continuity
            .as_ref()
            .unwrap()
            .borrow()
            .gap_summary()
            .episodes,
        0,
        "untouched preflight refusal starts no fabricated physical episode"
    );
    assert!(
        apply_ordinary_batch(&mut engine, &mut session, Vec::new())
            .unwrap()
            .required_complete
    );
    assert_eq!(
        session
            .pid_continuity
            .as_ref()
            .unwrap()
            .borrow()
            .gap_summary()
            .episodes,
        1,
        "retry records actual necessary detach"
    );
    assert!(
        !session
            .pid_continuity
            .as_ref()
            .unwrap()
            .borrow()
            .gap_summary()
            .open
    );
    for failed_program in ["p11_entry", "p11_return"] {
        let (_fixture, mut engine, mut session) = continuity_route();
        let history = engine.publish.capture_facts.history.clone();
        let failed = engine.publish.plan.slots[0].index;
        session
            .pid_continuity
            .as_mut()
            .unwrap()
            .borrow_mut()
            .native_failures
            .insert((u32::MAX, failed_program));
        let record = continuity_exec_class(&engine, &mut session, 2);
        assert!(
            !apply_ordinary_batch(&mut engine, &mut session, vec![record])
                .unwrap()
                .required_complete
        );
        assert!(!engine.publish.plan.is_active(failed));
        assert!(
            !session
                .pid_continuity
                .as_ref()
                .unwrap()
                .borrow()
                .has_slot_link(failed),
            "partial return/entry cleanup removes the actual handle"
        );
        assert!(
            session
                .pid_continuity
                .as_ref()
                .unwrap()
                .borrow()
                .gap_summary()
                .open
        );
        assert_eq!(
            session
                .pid_continuity
                .as_ref()
                .unwrap()
                .borrow()
                .identities()
                .len(),
            engine.publish.plan.active_slot_count()
        );
        session
            .pid_continuity
            .as_mut()
            .unwrap()
            .borrow_mut()
            .native_failures
            .clear();
        let retry = apply_ordinary_batch(&mut engine, &mut session, Vec::new()).unwrap();
        assert!(retry.changed);
        assert!(
            engine.refresh_queue.is_empty(),
            "the repaired pairs settle the owed refresh"
        );
        assert!(
            !session
                .pid_continuity
                .as_ref()
                .unwrap()
                .borrow()
                .gap_summary()
                .open,
            "all exact endpoint pairs complete on fresh-cookie retry"
        );
        let recovered = session
            .pid_continuity
            .as_ref()
            .unwrap()
            .borrow()
            .identities();
        assert_eq!(recovered.len(), 3);
        assert_eq!(recovered.len(), engine.publish.plan.active_slot_count());
        let record = observed_candidate_exec(&engine, &mut session);
        assert!(
            apply_ordinary_batch(&mut engine, &mut session, vec![record])
                .unwrap()
                .required_complete
        );
        assert_eq!(
            session
                .pid_continuity
                .as_ref()
                .unwrap()
                .borrow()
                .identities(),
            recovered,
            "a later leader preserves only the final retry pairs"
        );
        assert_eq!(engine.publish.capture_facts.history.modules, history.modules);
        assert_eq!(engine.publish.capture_facts.history.decoded, history.decoded);
    }
    let (_fixture, mut engine, mut session) = continuity_route();
    let pid = engine.view_table.views[0].pid();
    let slots = engine.publish.plan.slots.clone();
    let history = engine.publish.capture_facts.history.clone();
    session
        .pid_continuity
        .as_mut()
        .unwrap()
        .borrow_mut()
        .group_all();
    let record = observed_candidate_exec(&engine, &mut session);
    engine.dispatch_lifecycle_record(&mut session, &record, &mut PendingViewRetirements::new());
    let serial = engine.refresh_queue[&pid].serial;
    let mut candidate = engine
        .live_candidate(
            engine.publish.pinned.clone(),
            engine.publish.modules.iter().map(|m| m.scanned.clone()).collect(),
            Vec::new(),
        )
        .unwrap();
    candidate.delta.replace = vec![slots[0].clone()];
    let prepared = engine
        .prepare_exec_rearm(&mut session, engine.view_table.views[0].id(), serial, &candidate)
        .unwrap();
    assert!(
        prepared.preservation.is_none(),
        "ordinary rebuild owns every connected supposedly spared survivor"
    );
    session
        .pid_continuity
        .as_mut()
        .unwrap()
        .borrow_mut()
        .native_failures
        .insert((slots[1].index, "p11_entry"));
    let outcome = engine
        .apply_candidate(&mut session, candidate, &mut true, false, &[])
        .unwrap();
    assert!(outcome.accepted());
    assert!(!engine.publish.plan.is_active(slots[1].index));
    assert!(engine.publish.plan.is_active(slots[0].index) && engine.publish.plan.is_active(slots[2].index));
    assert_eq!(
        session
            .pid_continuity
            .as_ref()
            .unwrap()
            .borrow()
            .identities()
            .len(),
        2
    );
    assert!(
        session
            .pid_continuity
            .as_ref()
            .unwrap()
            .borrow()
            .gap_summary()
            .open,
        "missing final survivor keeps the transitive episode open"
    );
    session
        .pid_continuity
        .as_mut()
        .unwrap()
        .borrow_mut()
        .native_failures
        .clear();
    assert!(engine.request_refresh(pid, crate::attach::monotonic_ns()));
    assert!(
        apply_ordinary_batch(&mut engine, &mut session, Vec::new())
            .unwrap()
            .required_complete
    );
    assert!(
        !session
            .pid_continuity
            .as_ref()
            .unwrap()
            .borrow()
            .gap_summary()
            .open
    );
    assert_eq!(
        session
            .pid_continuity
            .as_ref()
            .unwrap()
            .borrow()
            .identities()
            .len(),
        engine.publish.plan.active_slot_count()
    );
    assert!(engine.losses.multi_rebuild_gaps > 0);
    assert_eq!(engine.publish.capture_facts.history.modules, history.modules);
    assert_eq!(engine.publish.capture_facts.history.decoded, history.decoded);
    let (_fixture, mut engine, mut session) = continuity_route();
    let record = continuity_exec_class(&engine, &mut session, 2);
    session.fail_slot_detaches([true]);
    assert!(
        !apply_ordinary_batch(&mut engine, &mut session, vec![record])
            .unwrap()
            .required_complete
    );
    let gap = session
        .pid_continuity
        .as_ref()
        .unwrap()
        .borrow()
        .gap_summary();
    assert_eq!(gap.episodes, 1);
    assert!(
        gap.open,
        "a native detach error cannot erase the already opened episode"
    );
    assert!(session.mutation_stopped());
}

#[test]
fn automatic_exec_pid_continuity_physical_gap_history_is_cumulative() {
    let (_fixture, mut engine, mut session) = continuity_route();
    for _ in 0..2 {
        let record = continuity_exec_class(&engine, &mut session, 2);
        assert!(
            apply_ordinary_batch(&mut engine, &mut session, vec![record])
                .unwrap()
                .required_complete
        );
    }
    let gaps = session
        .pid_continuity
        .as_ref()
        .unwrap()
        .borrow()
        .gap_summary();
    assert_eq!(gaps.episodes, 2);
    assert!(!gaps.open);
    assert!(gaps.max_gap_ns.is_some());
    let record = observed_candidate_exec(&engine, &mut session);
    assert!(
        apply_ordinary_batch(&mut engine, &mut session, vec![record])
            .unwrap()
            .required_complete
    );
    assert_eq!(
        session
            .pid_continuity
            .as_ref()
            .unwrap()
            .borrow()
            .gap_summary(),
        gaps,
        "preservation never clears previous physical history"
    );
    let (_fixture, mut engine, mut session) = continuity_route();
    {
        let mut state = session.pid_continuity.as_mut().unwrap().borrow_mut();
        state.detach_delay = std::time::Duration::from_millis(5);
        state.completion_delay = std::time::Duration::from_millis(5);
    }
    let record = continuity_exec_class(&engine, &mut session, 2);
    assert!(
        apply_ordinary_batch(&mut engine, &mut session, vec![record])
            .unwrap()
            .required_complete
    );
    assert!(
        session
            .pid_continuity
            .as_ref()
            .unwrap()
            .borrow()
            .gap_summary()
            .max_gap_ns
            .unwrap()
            >= 10_000_000,
        "the interval starts before actual detach work and includes the delay before final registration completion"
    );
    let (_fixture, mut engine, mut session) = continuity_route();
    let history = engine.publish.capture_facts.history.clone();
    session
        .pid_continuity
        .as_mut()
        .unwrap()
        .borrow_mut()
        .completion_clocks = std::collections::VecDeque::from([None; 3]);
    let record = continuity_exec_class(&engine, &mut session, 2);
    assert!(
        apply_ordinary_batch(&mut engine, &mut session, vec![record])
            .unwrap()
            .required_complete
    );
    let missing = session
        .pid_continuity
        .as_ref()
        .unwrap()
        .borrow()
        .gap_summary();
    assert!(
        missing.open && missing.unknown,
        "missing final completion cannot close the physical episode"
    );
    let record = observed_candidate_exec(&engine, &mut session);
    assert!(
        apply_ordinary_batch(&mut engine, &mut session, vec![record])
            .unwrap()
            .required_complete
    );
    let recovered = session
        .pid_continuity
        .as_ref()
        .unwrap()
        .borrow()
        .gap_summary();
    assert!(!recovered.open && recovered.unknown);
    let record = observed_candidate_exec(&engine, &mut session);
    assert!(
        apply_ordinary_batch(&mut engine, &mut session, vec![record])
            .unwrap()
            .required_complete
    );
    assert_eq!(
        session
            .pid_continuity
            .as_ref()
            .unwrap()
            .borrow()
            .gap_summary(),
        recovered
    );
    assert_eq!(engine.publish.capture_facts.history.modules, history.modules);
    assert_eq!(engine.publish.capture_facts.history.decoded, history.decoded);
}

#[test]
fn automatic_exec_pid_continuity_first_attachment_poison_stops_map_and_native_work() {
    let (_provider, engine, mut session) = exec_rearm_pid_route();
    let mut state = crate::attach::PidSessionFixture::new(&engine.view_table.views[0]);
    state.owner.as_mut().unwrap().poison = 1;
    state.owner.as_mut().unwrap().outstanding = 3;
    session.pid_continuity = Some(std::cell::RefCell::new(state));
    assert!(!session.mutation_stopped(), "poison has not yet been read");
    assert_eq!(
        session
            .pid_continuity
            .as_ref()
            .unwrap()
            .borrow()
            .health_reads,
        0
    );

    let attached = session.attach_targets(
        &engine.publish.plan.slots,
        &engine.publish.pinned,
        &std::collections::BTreeSet::new(),
    );
    let state = session.pid_continuity.as_ref().unwrap().borrow();
    assert_eq!(state.health_reads, 1, "no earlier receipt preparation read");
    assert_eq!(state.health_phases, ["attach"]);
    assert!(
        state.stopped(),
        "the direct OWNER_CTL read latched terminal poison"
    );
    assert_eq!(
        state.native_attach_calls, 0,
        "poison must stop the same native attempt"
    );
    assert_eq!(
        state.target_map_prepares, 0,
        "admission precedes target map writes"
    );
    assert!(state.identities().is_empty());
    assert!(attached.is_err());
}

#[test]
fn automatic_exec_pid_continuity_attachment_boundary_rechecks_stop_and_terminal_state() {
    use crate::attach::AttachmentBoundaryChange::{
        DetachFailure, ProducersDetached, Stop, Terminal,
    };
    for change in [Stop, Terminal, ProducersDetached, DetachFailure] {
        let (_provider, engine, mut session) = exec_rearm_pid_route();
        let mut state = crate::attach::PidSessionFixture::new(&engine.view_table.views[0]);
        state.attachment_boundary_change = Some(change);
        session.pid_continuity = Some(std::cell::RefCell::new(state));
        assert!(!session.mutation_stopped());
        let attached = session.attach_targets(
            &engine.publish.plan.slots,
            &engine.publish.pinned,
            &std::collections::BTreeSet::new(),
        );
        let state = session.pid_continuity.as_ref().unwrap().borrow();
        assert_eq!(state.health_reads, 1);
        assert!(state.stopped());
        if matches!(change, Stop) {
            assert_eq!(state.stop_word, p11scope_ebpf_common::STOP_GATE_STOP | 3);
        }
        assert_eq!(
            state.native_attach_calls, 0,
            "{change:?} after baseline acquisition"
        );
        assert_eq!(state.target_map_prepares, 0);
        assert!(state.identities().is_empty());
        assert!(attached.is_err());
    }
}

#[test]
fn automatic_exec_pid_continuity_already_stopped_attachment_does_no_work() {
    use crate::attach::AttachmentBoundaryChange::{
        DetachFailure, ProducersDetached, Stop, Terminal,
    };
    for change in [Stop, Terminal, ProducersDetached, DetachFailure] {
        let (_provider, engine, mut session) = exec_rearm_pid_route();
        let mut state = crate::attach::PidSessionFixture::new(&engine.view_table.views[0]);
        match change {
            Stop => state.stop_word = p11scope_ebpf_common::STOP_GATE_STOP | 3,
            Terminal => state.terminal(),
            ProducersDetached => state.producers_detached = true,
            DetachFailure => state
                .detach_failures
                .push("known detach uncertainty".into()),
        }
        session.pid_continuity = Some(std::cell::RefCell::new(state));
        assert!(session.mutation_stopped());
        assert!(
            session
                .attach_targets(
                    &engine.publish.plan.slots,
                    &engine.publish.pinned,
                    &std::collections::BTreeSet::new()
                )
                .is_err()
        );
        let state = session.pid_continuity.as_ref().unwrap().borrow();
        assert_eq!(state.health_reads, 0);
        assert_eq!(state.native_attach_calls, 0);
        assert_eq!(state.target_map_prepares, 0);
        assert!(state.identities().is_empty());
    }
}

#[test]
fn automatic_exec_pid_continuity_unavailable_attachment_baseline_stays_conservative() {
    for unavailable in 0..3 {
        let (_provider, engine, mut session) = exec_rearm_pid_route();
        let mut state = crate::attach::PidSessionFixture::new(&engine.view_table.views[0]);
        match unavailable {
            0 => state.owner = Err(crate::attach::PidContinuityRefusal::Unavailable),
            1 => state.prepared_limit = 0,
            2 => state.uprobe_scope = aya::programs::uprobe::UProbeScope::AllProcesses,
            _ => unreachable!(),
        }
        session.pid_continuity = Some(std::cell::RefCell::new(state));
        let (failed, completed) = session
            .attach_targets(
                &engine.publish.plan.slots,
                &engine.publish.pinned,
                &std::collections::BTreeSet::new(),
            )
            .unwrap();
        assert!(failed.is_empty());
        assert_eq!(completed.len(), engine.publish.plan.slots.len());
        let state = session.pid_continuity.as_ref().unwrap().borrow();
        assert!(!state.stopped());
        assert_eq!(state.health_reads, usize::from(unavailable != 2));
        assert_eq!(state.target_map_prepares, 1);
        assert_eq!(state.native_attach_calls, 2 * engine.publish.plan.slots.len());
        assert_eq!(state.identities().len(), engine.publish.plan.slots.len());
    }
}

#[test]
fn automatic_exec_pid_continuity_multi_boundary_refusal_reports_every_survivor() {
    use crate::attach::AttachmentBoundaryChange::{
        DetachFailure, ProducersDetached, Stop, Terminal,
    };
    for change in [
        None,
        Some(Stop),
        Some(Terminal),
        Some(ProducersDetached),
        Some(DetachFailure),
    ] {
        let (_provider, mut engine, mut session) = continuity_route();
        let slots = engine.publish.plan.slots.clone();
        let (maps_before, native_before, reads_before) = {
            let mut state = session.pid_continuity.as_mut().unwrap().borrow_mut();
            state.group_all();
            if let Some(change) = change {
                state.attachment_boundary_change = Some(change);
                if matches!(change, DetachFailure) {
                    // A missing retained sibling still requires failure reporting.
                    state.forget_retained_target(slots[2].index);
                }
            } else {
                let mut poisoned = *state.owner.as_ref().unwrap();
                poisoned.poison = 1;
                poisoned.outstanding = 3;
                state.health_script.push_back((Ok(poisoned), Ok(vec![0])));
            }
            (
                state.target_map_prepares,
                state.native_attach_calls,
                state.health_reads,
            )
        };
        assert!(
            !session.mutation_stopped(),
            "the transition happens after actual detach"
        );
        let mut candidate = engine
            .live_candidate(
                engine.publish.pinned.clone(),
                engine
                    .publish.modules
                    .iter()
                    .map(|module| module.scanned.clone())
                    .collect(),
                Vec::new(),
            )
            .unwrap();
        candidate.delta.replace = vec![slots[0].clone()];
        let outcome = engine
            .apply_candidate(&mut session, candidate, &mut true, false, &[])
            .unwrap();
        assert!(outcome.accepted());
        let state = session.pid_continuity.as_ref().unwrap().borrow();
        assert_eq!(
            state.health_reads,
            reads_before + 1,
            "no preservation preparation"
        );
        assert!(state.stopped());
        assert_eq!(
            state.native_attach_calls, native_before,
            "{change:?} must stop survivor reattach"
        );
        assert_eq!(state.target_map_prepares, maps_before);
        assert!(state.identities().is_empty());
        assert!(
            state.gap_summary().open,
            "the real detached episode stays open"
        );
        assert!(engine.intake.physical_gap.open);
        assert!(engine.losses.multi_rebuild_gaps > 0);
        for slot in &slots {
            assert!(
                !engine.publish.plan.is_active(slot.index),
                "slot {} must not be falsely active",
                slot.index
            );
        }
        assert!(!outcome.required_complete());
    }
}

#[test]
fn automatic_exec_pid_continuity_multi_unavailable_baseline_rebuilds_conservatively() {
    for global in [false, true] {
        let (_provider, mut engine, mut session) = continuity_route();
        let slots = engine.publish.plan.slots.clone();
        let native_before = {
            let mut state = session.pid_continuity.as_mut().unwrap().borrow_mut();
            state.group_all();
            if global {
                state.uprobe_scope = aya::programs::uprobe::UProbeScope::AllProcesses;
            } else {
                state.owner = Err(crate::attach::PidContinuityRefusal::Unavailable);
            }
            state.native_attach_calls
        };
        let mut candidate = engine
            .live_candidate(
                engine.publish.pinned.clone(),
                engine
                    .publish.modules
                    .iter()
                    .map(|module| module.scanned.clone())
                    .collect(),
                Vec::new(),
            )
            .unwrap();
        candidate.delta.replace = vec![slots[0].clone()];
        let outcome = engine
            .apply_candidate(&mut session, candidate, &mut true, false, &[])
            .unwrap();
        assert!(outcome.required_complete());
        let state = session.pid_continuity.as_ref().unwrap().borrow();
        assert!(!state.stopped());
        assert!(state.native_attach_calls > native_before);
        assert_eq!(state.identities().len(), slots.len());
        assert_eq!(engine.publish.plan.active_slot_count(), slots.len());
        assert!(
            state.gap_summary().open,
            "unavailable proof cannot seal the physical interval"
        );
    }
}

struct InitialTimingAfterPhysicalEpisode {
    _prior_provider: TabledSeedProvider,
    _new_provider: TabledSeedProvider,
    engine: Engine,
    session: ScriptedSession,
    slots: Vec<plan::Slot>,
    owners: BTreeMap<plan::ModuleId, PinnedTimingKey>,
    new_owner: PinnedTimingKey,
}
