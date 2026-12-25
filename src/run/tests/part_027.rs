
/// The live tick survives an unrelated unread cell: the capture tick
/// continues (the capture completes) with the typed gap, and the LOST
/// line still reports exact loss. A strict loss read failed this
/// snapshot closure and `capture_tick_with` propagated the abort.
#[test]
fn live_trace_tick_continues_past_an_unrelated_unread_cell() {
    use crate::metrics::{KernelEvidence, LEGACY_UNKNOWN_ABI_REFUSALS};
    use crate::plan::AttachPlan;
    type LossTickContext = (AttachPlan, u64, Vec<u8>, bool, Option<Vec<u8>>);
    let plan = AttachPlan::from_slots(vec![]);
    let mut state = crate::semantics::State::new(&plan);
    let mut tracker =
        crate::process::Tracker::for_producer(crate::events::EventsDomain::test_standin(1), 16);
    let mut malformed = 0u64;
    let mut scheduling = SchedulingAccumulator::default();
    let mut consumers = CaptureConsumers {
        state: &mut state,
        tracker: &mut tracker,
        tracer: None,
        malformed_records: &mut malformed,
        scheduling: &mut scheduling,
        stop_quiescence: Default::default(),
    };
    let mut context: LossTickContext = (AttachPlan::from_slots(vec![]), 5, Vec::new(), true, None);
    let tick = capture_tick_with(
        &mut context,
        &mut consumers,
        |context: &mut LossTickContext, _| Ok((false, false, &context.0)),
        |_| Ok(None),
        |_, _| Ok(None),
        |context, _| {
            report_trace_loss_with(
                || {
                    Ok(crate::metrics::LossRead::scripted(KernelEvidence {
                        ring_loss: 7,
                        unknown_cells: LEGACY_UNKNOWN_ABI_REFUSALS,
                        ..KernelEvidence::default()
                    }))
                },
                &mut context.1,
                &mut context.2,
                &mut context.3,
                &mut context.4,
            )
            .map_err(ObserverFatal::lift_test)
        },
        |_| Ok(()),
    )
    .expect("an unrelated unread cell must not abort the tick");
    assert!(
        matches!(tick, CaptureTick::Continue { snapshot, .. }
                if snapshot == LEGACY_UNKNOWN_ABI_REFUSALS),
        "the tick continues with the typed gap: {tick:?}"
    );
    assert_eq!(context.1, 7);
    assert_eq!(context.2, b"LOST 7 events\n");
}

/// An end of `run` that skipped every cleanup, by an early return or by a
/// panic, while a hook uses the pause key at the last moment: the key goes
/// first, so the resume that follows also ends that stop. The other order
/// leaves the command stopped for good.
#[test]
fn an_end_without_cleanup_never_leaves_the_command_stopped() {
    use crate::discovery::pause::{HeldCell, read_task_states};
    let dir = tempfile::tempdir().unwrap();
    let sleeper = build_sleeper(dir.path());
    for panics in [false, true] {
        let mut child = spawn(sleeper.to_str().unwrap(), &[]);
        let pid = child.pid();
        child.release().unwrap();
        let stopped = move || {
            read_task_states(pid)
                .is_ok_and(|tasks| !tasks.is_empty() && tasks.values().all(|state| *state == b'T'))
        };
        let won = std::sync::Arc::new(std::sync::atomic::AtomicBool::new(false));
        let mut coordinator =
            PauseCoordinator::degraded_auto(pid, child.generation().get());
        coordinator.hold_for_test(HeldCell::armed_for_test({
            let won = won.clone();
            move || {
                // SAFETY: the test's own child, not reaped before the end.
                assert_eq!(unsafe { libc::kill(pid as libc::pid_t, libc::SIGSTOP) }, 0);
                wait_until(stopped, "the hook's stop never landed");
                won.store(true, std::sync::atomic::Ordering::SeqCst);
            }
        }));
        let owned = Owned {
            coordinator,
            child: Some(child),
            pending_handoff: None,
            policy: cli::PausePolicy::Auto,
            kill_on_timeout: false,
            pid,
            exit_code: None,
            requested_kill: false,
            still_running: false,
            settlement_unknown: false,
            handoff_note: None,
            error_handoff: false,
            prearm_scope_start_ns: None,
            prearm_release_ns: None,
            run_cgroup: None,
            run_cgroup_retired: None,
            member_stops: None,
        };
        let ended = std::panic::catch_unwind(std::panic::AssertUnwindSafe(move || {
            let _owned = owned;
            assert!(!panics, "scripted panic in the capture");
        }));
        let left_stopped = stopped();
        // SAFETY: the same unreaped child; it is reaped here.
        unsafe {
            libc::kill(pid as libc::pid_t, libc::SIGKILL);
            libc::waitpid(pid as libc::pid_t, std::ptr::null_mut(), 0);
        }
        assert_eq!(ended.is_err(), panics);
        assert!(won.load(std::sync::atomic::Ordering::SeqCst), "the key was removed");
        assert!(!left_stopped, "the command stays stopped (panic: {panics})");
    }
}
