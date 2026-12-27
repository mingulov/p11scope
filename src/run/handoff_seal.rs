//! SPDX-License-Identifier: GPL-3.0-or-later
//! SPDX-FileCopyrightText: 2026 Denis Mingulov
//! split-from: src/run.rs

use super::*;
mod quiesce_combine;
pub(super) use quiesce_combine::combine_quiesce_failure;

mod seal_trace;
pub(in crate::run) use seal_trace::seal_owned_handoff_trace;

/// Seals the handoff partial report for the context's kind, from whatever
/// the failure left behind. Drain and read failures become named gaps,
/// never an aborted seal: the run's error already names the handoff
/// failure, and the report names what is missing or unknown.
pub(super) fn seal_owned_handoff_partial(context: &mut HandoffReportContext) -> Result<()> {
    report_attach_failures(context.session);
    match context.kind {
        Kind::Profile => seal_owned_handoff_profile(context),
        Kind::Trace => seal_owned_handoff_trace(context),
    }
}

/// No stop gate ran in a handoff: quiescence is unproven, never reached.
pub(super) fn seal_unproven(
    ev: &mut render::Evidence,
    snapshot: Option<&metrics::CaptureSnapshot>,
) {
    ev.apply_stop_quiescence(render::StopQuiescence {
        state: render::QuiescenceState::Unproven,
        post_q_events: false,
        post_q_discovery: false,
    });
    ev.settle_terminal();
    if let Some(snapshot) = snapshot {
        ev.note_snapshot(snapshot);
    }
}

/// The last read of the counters, for both kinds of report; a failed one is
/// a named gap.
fn read_counters(
    context: &HandoffReportContext,
    profile: bool,
    handoff_gaps: &mut Vec<render::SkippedOut>,
) -> Option<metrics::CaptureSnapshot> {
    metrics::CaptureCollection::new(counter_inputs_for_capture(context.policy, context.engine))
        .terminal(
            context.session,
            context.engine.plan(),
            context.engine.pinned(),
            profile,
        )
        .inspect_err(|error| {
            emit_capture_diagnostic(&format!(
                "p11scope: terminal counter read failed; sealing the report from partial \
                 state: {}",
                crate::render::escape_controls(&format!("{error:#}")),
            ));
            handoff_gaps.push(render::SkippedOut {
                name: HANDOFF_GAP_COUNTER_COLLECTION.to_string(),
                reason: HANDOFF_REASON_COUNTER.to_string(),
            });
        })
        .ok()
}

/// Seals a profile-kind handoff report: discovery and (for event
/// policies) the EVENTS ring drain best-effort into fresh consumers,
/// counters read best-effort, and the `-o` JSON (or the stdout frame
/// when no `-o` was given) seals PARTIAL with the failed step named
/// and quiescence unproven.
pub(super) fn seal_owned_handoff_profile(context: &mut HandoffReportContext) -> Result<()> {
    let mut terminal_gap_due = false;
    // A typed terminal fatal defers like the ordinary terminal pipeline:
    // the partial report below still seals (with the gap filed by the
    // seal site), and the fatal returns after publication.
    let mut deferred_fatal: Option<anyhow::Error> = None;
    let _plan_changed = match seal_terminal_discovery_or_gap(
        || terminal_gap_due = true,
        || {
            context
                .engine
                .drain_discovery_terminal(&mut *context.session)
        },
    ) {
        Ok(changed) => {
            if terminal_gap_due {
                context.engine.note_terminal_discovery_failure();
            }
            changed
        }
        Err(error) => {
            // The seal wrapper only errs fatals, so this downcast
            // cannot fail in practice; a non-fatal here stops instead
            // of being mislabeled deferred.
            let fatal = error.downcast::<ObserverFatal>()?;
            deferred_fatal = Some(anyhow::Error::from(terminal_discovery_fatal_after_gap(
                context.engine,
                terminal_gap_due,
                fatal,
            )));
            true
        }
    };
    let profile = context.policy.uses_events();
    let mode = if profile { "profile" } else { "metrics" };
    let domain = context.session.events_domain();
    let mut state =
        semantics::State::for_capture(context.engine.plan(), context.policy, domain.clone());
    state.set_cgroup_label_root(std::path::PathBuf::from("/sys/fs/cgroup"));
    let mut tracker = process::Tracker::for_producer(domain, process::PRODUCER_HISTORY_LIMIT);
    let mut scheduling = SchedulingAccumulator::default();
    scheduling.note_resource(crate::timing::ResourcePoint::Start, context.resource_start);
    scheduling.note_attach(context.session.attach_mono_ns());
    let mut malformed_records: u64 = 0;
    let mut handoff_gaps: Vec<render::SkippedOut> = Vec::new();
    // The pid-scope target, named once here as the loop would have named
    // it at its start; the seal below re-reads the same pin and
    // reconciles, so a mid-capture exec replaces this attach-time name
    // with the end-of-capture executable.
    let target_caller = match context.scope {
        Scope::Pid(pid) => {
            let owned_pin = context.owned.child.as_ref().map(|child| child.pin());
            let engine_pin = context.engine.pid_target_pin(*pid);
            let pin = owned_pin.or(engine_pin.as_deref());
            let caller = resolve_pid_caller(*pid, pin);
            emit_capture_diagnostic(&target_caller_line(*pid, &caller));
            Some(caller)
        }
        Scope::Cgroup { .. } | Scope::System => None,
    };
    // A held-fd fstat failure is a provider-changed gap (fail closed on
    // identity), never an aborted seal; a changed provider is already an
    // `Ok(false)` the evidence reports through its latch.
    let files_until = crate::clock::now() + crate::discovery::identity::LAST_READING_TIME;
    if let Err(error) = context.engine.check_files_at_end(files_until) {
        emit_capture_diagnostic(&format!(
            "p11scope: provider identity recheck failed; sealing the report from partial state: {}",
            crate::render::escape_controls(&error),
        ));
        handoff_gaps.push(render::SkippedOut {
            name: HANDOFF_GAP_PROVIDER_IDENTITY.to_string(),
            reason: HANDOFF_REASON_IDENTITY.to_string(),
        });
    }
    if profile {
        let root = drain_original_root_events(
            &mut *context.session,
            Some(&mut *context.owned),
            context.signals,
            |domain, event| {
                reduce_profile_event(domain, &mut tracker, &mut state, context.scope, event)
            },
        );
        handoff_gaps.extend(root_tail_gap(&root));
        match root {
            Ok(OriginalRootDrain::Absent) => {}
            Ok(OriginalRootDrain::Completed { malformed, tail }) => {
                malformed_records = malformed_records.saturating_add(malformed);
                if let Err(error) = apply_original_root_retirement(&mut tracker, &mut state, *tail)
                {
                    emit_capture_diagnostic(&format!(
                        "p11scope: original-root retirement failed; sealing the report from \
                         partial state: {}",
                        crate::render::escape_controls(&format!("{error:#}")),
                    ));
                    handoff_gaps.push(render::SkippedOut {
                        name: HANDOFF_GAP_ORIGINAL_ROOT_TAIL.to_string(),
                        reason: HANDOFF_REASON_TAIL_RETIRE.to_string(),
                    });
                }
            }
            Ok(OriginalRootDrain::Cancelled {
                malformed,
                remaining,
            }) => {
                malformed_records = malformed_records.saturating_add(malformed);
                let _ = crate::sink::try_stderr_line(&format!(
                    "p11scope: root_tail_incomplete: cancelled; remaining={remaining}"
                ));
            }
            // The root-tail deadline abandons the tail: the remaining records
            // go to the ordinary terminal drain, and the unretired tail files
            // its own deadline reason (never relabeled as a cancellation).
            Ok(OriginalRootDrain::DeadlineAbandoned {
                malformed,
                remaining,
            }) => {
                malformed_records = malformed_records.saturating_add(malformed);
                let _ = crate::sink::try_stderr_line(&format!(
                    "p11scope: root_tail_incomplete: deadline; remaining={remaining}"
                ));
            }
            Err(error) => {
                emit_capture_diagnostic(&format!(
                    "p11scope: original-root drain failed; sealing the report from partial \
                     state: {}",
                    crate::render::escape_controls(&format!("{error:#}")),
                ));
            }
        }
        match context.session.event_drain() {
            Ok(drain) => {
                match drain_profile_events(
                    drain,
                    &mut state,
                    &mut tracker,
                    context.scope,
                    Some(crate::events::TERMINAL_DRAIN_BOUND),
                ) {
                    Ok((malformed, may_remain)) => {
                        malformed_records = malformed_records.saturating_add(malformed);
                        scheduling.note_terminal_drain(may_remain);
                    }
                    Err(error) => {
                        emit_capture_diagnostic(&format!(
                            "p11scope: terminal event drain failed; sealing the report from \
                             partial state: {}",
                            crate::render::escape_controls(&format!("{error:#}")),
                        ));
                        handoff_gaps.push(render::SkippedOut {
                            name: HANDOFF_GAP_EVENTS_DRAIN.to_string(),
                            reason: HANDOFF_REASON_EVENTS_DRAIN.to_string(),
                        });
                    }
                }
            }
            Err(error) => {
                emit_capture_diagnostic(&format!(
                    "p11scope: terminal event drain failed; sealing the report from partial \
                     state: {}",
                    crate::render::escape_controls(&format!("{error:#}")),
                ));
                handoff_gaps.push(render::SkippedOut {
                    name: HANDOFF_GAP_EVENTS_DRAIN.to_string(),
                    reason: HANDOFF_REASON_EVENTS_OPEN.to_string(),
                });
            }
        }
    }
    let snapshot_opt = read_counters(context, profile, &mut handoff_gaps);
    let read = metrics::PrearmRead::from_snapshot(snapshot_opt.as_ref());
    let kernel_evidence = read.kernel();
    let reports = snapshot_opt
        .as_ref()
        .map_or(&[][..], metrics::CaptureSnapshot::reports);
    let (prearm_hold, prearm_owned_run, prearm_release_ns) =
        owned_prearm_hold(Some(&*context.owned));
    finish_prearm_terminal(
        &mut *context.engine,
        &*context.session,
        context.session.attach_failures(),
        CaptureEnd::Error,
        read,
        malformed_records,
        None,
        prearm_hold,
        prearm_owned_run,
        prearm_release_ns,
    );
    context.engine.settle_terminal_drain();
    scheduling.note_terminal(
        kernel_evidence.ring_loss,
        context.engine.capture_facts().discovery_losses()[0],
    );
    scheduling.sync_discovery_deferrals(context.engine);
    scheduling.sync_engine_stages(context.engine);
    scheduling.sync_newcomer_stats(context.engine, crate::attach::monotonic_ns());
    scheduling.sync_tail_stats(context.engine);
    let ring_outcome = note_terminal_ring_reading(&mut *context.engine, &*context.session);
    let mut ev = evidence_for(
        context.engine,
        context.engine.capture_facts(),
        context.session.attached_probes(),
        context.session.dynamic_per_offset_attached(),
        context.session.static_multi_attached() || context.session.dynamic_multi_attached(),
        context.session.attach_backend_evidence(),
        context.session.object_capture_evidence(),
        context.session.attach_failures(),
        context.session.kept_hooks(),
        reports,
        kernel_evidence,
        tracker.evidence(),
        malformed_records,
        &state,
        context.engine.pinned().provider_changed(),
        profile,
        context.owned.coordinator.counters(),
        context.owned.coordinator.engine_incomplete_retirements(),
        context.owned.coordinator.refusal(),
        Some(context.owned.still_running),
        scheduling.snapshot(crate::events::TERMINAL_DRAIN_BOUND as u64),
        context.uretprobe_override.clone(),
        context.owned.still_running.then_some(context.owned.pid),
        context.session.unpublished_mechanisms(),
        // No stop gate ran: the counts go up to their reading.
        snapshot_opt
            .as_ref()
            .and_then(metrics::CaptureSnapshot::read_started_ns),
    );
    ev.facts.stopped_before_attach = context.session.stopped_before_attach();
    // The failed step, named in the finite vocabulary; the stderr error
    // carries the step's details. Every drain and read failure above
    // rides beside it, so the verdict stays a concrete gap.
    ev.skipped.push(render::SkippedOut {
        name: context.step.to_string(),
        reason: HANDOFF_REASON_STEP_PROFILE.to_string(),
    });
    ev.skipped.extend(handoff_gaps);
    apply_terminal_ring_outcome(&mut ev, ring_outcome);
    seal_unproven(&mut ev, snapshot_opt.as_ref());
    // The end-of-capture exe re-read, mirroring the capture loop's
    // terminal: a mid-capture exec keeps the attach-time name (calls the
    // first program made are never relabeled) and discloses the
    // end-of-capture program, and the stderr note names both. The
    // transition is claimed only when the re-read binds the same
    // retained pin, so a recycled pid with no pin can never misattach
    // an unrelated program's exe.
    let terminal_caller: Option<render::CaptureCaller> = match (context.scope, &target_caller) {
        (Scope::Pid(pid), Some(attach)) => {
            let owned_pin = context.owned.child.as_ref().map(|child| child.pin());
            let engine_pin = context.engine.pid_target_pin(*pid);
            let pin = owned_pin.or(engine_pin.as_deref());
            let reconciled =
                reconcile_end_caller_exec(attach, resolve_pid_caller(*pid, pin), pin.is_some());
            if let (Some(from), Some(to)) =
                (reconciled.exe.as_deref(), reconciled.exec_to_exe.as_deref())
            {
                emit_capture_diagnostic(&target_exec_line(*pid, from, to));
            }
            Some(reconciled)
        }
        _ => target_caller.clone(),
    };
    let facts = context.engine.capture_facts();
    let frame = render::live_scoped_with_caller_and_internal(
        reports,
        &ev,
        crate::clock::system_elapsed(&context.wall_start).unwrap_or(Duration::ZERO),
        &facts.heading(),
        mode,
        context.policy,
        context.scope.kind(),
        state.mechanisms(),
        terminal_caller.as_ref(),
        crate::cli::text_verbosity(),
        &state.sessions(),
        state.logins(),
        context.count_internal_calls,
    );
    // The `-o` file is the report when one was given; the stdout frame is
    // display only then. Without `-o` the frame is the report, so its
    // write is the seal.
    let live_display = LiveDisplay::for_capture(true);
    let mut stdout_open = true;
    let stdout_result = (|| -> Result<()> {
        let mut stdout_sink = crate::sink::watched_stdout_sink(context.signals.stop_token())
            .map_err(|error| {
                anyhow::anyhow!("run: opening stdout for the handoff report: {error}")
            })?;
        stdout_sink.begin_tick(crate::sink::SINK_TICK_BUDGET);
        if let Some(bytes) = live_display.frame_bytes(&frame, true) {
            write_stdout(&mut stdout_sink, &mut stdout_open, bytes.as_bytes())?;
            flush_stdout(&mut stdout_sink, &mut stdout_open)?;
        }
        collect_sink_drops(
            &mut stdout_sink,
            &mut scheduling,
            &mut None,
            crate::clock::now(),
        );
        Ok(())
    })();
    let taken = std::mem::replace(context.out, OutputSink::None);
    if let OutputSink::Profile(boxed) = taken {
        let out_file: AtomicFile = *boxed;
        let kernel = std::fs::read_to_string("/proc/sys/kernel/osrelease")
            .unwrap_or_default()
            .trim()
            .to_string();
        let started = fmt_rfc3339(context.wall_start);
        let ended = fmt_rfc3339(crate::clock::system_now());
        let capture = render::CaptureMeta {
            started: &started,
            ended: &ended,
            kernel: &kernel,
            policy: context.policy,
            scope: context.scope.kind(),
            caller: terminal_caller,
            // The loader's own resolver: an owned run takes no journal, so the
            // disclosure is the ring that was loaded (4 MiB for metrics).
            ring_bytes: resolve_capture_ring_bytes(context.policy, false, context.ring_bytes),
            drain_interval_ms: context.drain.as_millis() as u64,
        };
        // B2: stream sections; only the evidence envelope is
        // materialized, moved (never cloned) into the single envelope
        // builder. The early site applies the two snapshot transforms
        // only when a snapshot exists, never with a ledger.
        let written = if profile {
            let envelope = render::evidence_envelope(
                render::VersionedEvidence::wrap(&ev).into_value(),
                snapshot_opt.as_ref(),
                None,
            );
            let streamed = render::StreamedProfileReport::new(
                reports,
                &ev,
                &envelope,
                &state,
                &capture,
                None,
                false,
                context.count_internal_calls,
            );
            write_streamed_report_with_recovery(out_file, &streamed)
        } else {
            let envelope = render::evidence_envelope(
                render::metrics_evidence_base_value(&ev),
                snapshot_opt.as_ref(),
                None,
            );
            let streamed = render::StreamedMetricsReport::new(
                reports,
                &ev,
                &envelope,
                &capture,
                None,
                false,
                context.count_internal_calls,
            );
            write_streamed_report_with_recovery(out_file, &streamed)
        };
        // A handoff has no stdout rescue to withhold, so the message is enough.
        #[allow(clippy::disallowed_methods)]
        let commit = written.and_then(|file| file.commit().map_err(anyhow::Error::msg));
        // The file is the report; a display-only stdout failure never
        // fails a sealed file.
        return match (commit, deferred_fatal) {
            (Ok(()), None) => Ok(()),
            (Ok(()), Some(fatal)) => Err(fatal),
            (Err(error), None) => Err(error),
            (Err(error), Some(fatal)) => Err(also_failed(fatal, error, "handoff report commit")),
        };
    }
    // Without `-o` the frame is the report.
    match (stdout_result, deferred_fatal) {
        (Ok(()), None) => Ok(()),
        (Ok(()), Some(fatal)) => Err(fatal),
        (Err(error), None) => Err(error),
        (Err(error), Some(fatal)) => Err(also_failed(fatal, error, "handoff stdout report")),
    }
}

pub(super) fn finish_capture_loop(
    result: Result<CaptureEnd, ObserverFatal>,
    engine: &mut Engine,
    session: &mut Session,
    mut owned: Option<&mut Owned>,
    signals: &SignalState,
) -> Result<CaptureEnd> {
    let end = match result {
        Ok(end) => end,
        Err(error) => return Err(finish_capture_error(error, engine, session, owned, signals)),
    };
    if let Some(owned) = owned.take() {
        if let Err(error) = owned.finish(engine, session, end, signals) {
            // A handoff the settlement committed before the failure must
            // still name its survivor. The report still seals (with child
            // status unknown when the settlement failed): detach runs after
            // the terminal in the caller, so it must not run here.
            emit_stored_handoff_note(owned);
            return Err(error);
        }
        // An error end may never reach the terminal block (a sealed
        // failed-loop report returns an error after publication), so
        // its survivor is named at settlement.
        if end == CaptureEnd::Error {
            emit_stored_handoff_note(owned);
        }
    }
    Ok(end)
}

pub(super) fn finish_quiesce_error<C>(
    error: anyhow::Error,
    loop_result: Result<CaptureEnd, ObserverFatal>,
    context: &mut C,
    loop_gap: impl FnOnce(&mut C),
    settle: impl FnOnce(&mut C, CaptureEnd) -> Result<()>,
    publish: impl FnOnce(&mut C) -> Result<()>,
    detach: impl FnOnce(&mut C) -> Result<()>,
) -> anyhow::Error {
    match loop_result {
        Ok(end) => {
            let finish = settle(context, end);
            // A quiesce failure after a clean loop end still publishes: the
            // report seals from partial state (drain unproven) so a second
            // signal during teardown keeps the "report already written"
            // contract. A failed settlement seals with child status unknown
            // instead of skipping publication; every error is kept.
            let published = Some(publish(context));
            let detach = detach(context);
            combine_quiesce_failure(error, finish, published, detach)
        }
        Err(loop_error) => {
            let combined = also_failed(loop_error.into_inner(), error, "terminal quiescence");
            // The failed loop is a named gap in the sealed report, exactly
            // as on the `finish_capture_with` path: an unproven quiescence
            // alone would let the verdict read clean-but-unproven.
            loop_gap(context);
            let finish = settle(context, CaptureEnd::Error);
            // Every stop seals from partial state even behind a failed
            // loop, signalled or not: calls happened, so the report shows
            // what was captured and the error names what failed. A failed
            // settlement seals with child status unknown, exactly as above;
            // both errors stay in the returned chain.
            let published = Some(publish(context));
            let detach = detach(context);
            combine_quiesce_failure(combined, finish, published, detach)
        }
    }
}

pub(super) enum OriginalRootDrain {
    Absent,
    Completed {
        malformed: u64,
        tail: Box<crate::events::ConsumedOriginalRootTail>,
    },
    Cancelled {
        malformed: u64,
        remaining: usize,
    },
    /// The root-tail deadline passed: retirement is abandoned exactly as on
    /// a signal and the report is still published; the remaining records
    /// go to the ordinary terminal drain.
    DeadlineAbandoned {
        malformed: u64,
        remaining: usize,
    },
}

/// The named gap of a handoff whose root-tail drain did not finish. `None`
/// for the two outcomes that lose nothing.
pub(super) fn root_tail_gap(outcome: &Result<OriginalRootDrain>) -> Option<render::SkippedOut> {
    let reason = match outcome {
        Ok(OriginalRootDrain::Absent | OriginalRootDrain::Completed { .. }) => return None,
        Ok(OriginalRootDrain::Cancelled { .. }) => HANDOFF_REASON_TAIL_CANCELLED,
        Ok(OriginalRootDrain::DeadlineAbandoned { .. }) => HANDOFF_REASON_TAIL_DEADLINE,
        Err(_) => HANDOFF_REASON_TAIL_DRAIN,
    };
    Some(render::SkippedOut {
        name: HANDOFF_GAP_ORIGINAL_ROOT_TAIL.to_string(),
        reason: reason.to_string(),
    })
}

impl OriginalRootDrain {
    pub(super) fn abandoned(
        reason: crate::events::RootTailAbandon,
        malformed: u64,
        remaining: usize,
    ) -> Self {
        match reason {
            crate::events::RootTailAbandon::Cancelled => Self::Cancelled {
                malformed,
                remaining,
            },
            crate::events::RootTailAbandon::Deadline => Self::DeadlineAbandoned {
                malformed,
                remaining,
            },
        }
    }
}

/// The only production root-tail orchestration. A live handoff or an unowned
/// session has no witness. No ordinary EVENTS read occurs while this tail is
/// active, and all failure returns explicitly abandon optional retirement.
pub(super) fn drain_original_root_events(
    session: &mut Session,
    owned: Option<&mut Owned>,
    signals: &SignalState,
    reduce: impl FnMut(u64, p11scope_ebpf_common::Event) -> Result<()>,
) -> Result<OriginalRootDrain> {
    let Some(owned) = owned else {
        return Ok(OriginalRootDrain::Absent);
    };
    let mut seed = session.take_root_seed();
    let Some(exit) = OriginalRootExit::take(&mut owned.child, &mut seed)
        .context("root_tail_incomplete: original ownership")?
    else {
        return Ok(OriginalRootDrain::Absent);
    };
    let tail = crate::events::OwnedRootTail::new(
        exit,
        crate::clock::now() + crate::events::ROOT_TAIL_FENCE_TIMEOUT,
    );
    let drain = session
        .event_drain()
        .context("root_tail_incomplete: EVENTS reader")?;
    drain_original_root_events_from(drain, tail, signals, reduce)
}

pub(super) fn drain_original_root_events_from<S: crate::events::BoundedRecordSource>(
    drain: &mut crate::events::EventDrain<S>,
    mut tail: crate::events::OwnedRootTail,
    signals: &SignalState,
    mut reduce: impl FnMut(u64, p11scope_ebpf_common::Event) -> Result<()>,
) -> Result<OriginalRootDrain> {
    drain.begin_root_tail(&mut tail)?;
    let domain = drain.domain_id();
    loop {
        if let Some((reason, remaining)) =
            tail.abandonment(signals.interrupted(), Some(crate::clock::now()))?
        {
            // The original child and domain stay retained until this explicit
            // abandonment; this outcome cannot carry a retirement token.
            return Ok(OriginalRootDrain::abandoned(
                reason,
                drain.take_malformed_delta(),
                remaining,
            ));
        }
        match drain.poll_root_tail(&mut tail, crate::events::LIVE_POLL_QUANTUM, |ev| {
            reduce(domain, ev)
        })? {
            crate::events::RootTailProgress::Reached => {
                // A reached prefix ignores the deadline: completing it is
                // never worse than abandoning it.
                if let Some((reason, remaining)) = tail.abandonment(signals.interrupted(), None)? {
                    return Ok(OriginalRootDrain::abandoned(
                        reason,
                        drain.take_malformed_delta(),
                        remaining,
                    ));
                }
                return Ok(OriginalRootDrain::Completed {
                    malformed: drain.take_malformed_delta(),
                    tail: Box::new(tail.complete()?),
                });
            }
            crate::events::RootTailProgress::Yielded => {}
            crate::events::RootTailProgress::Pending => {
                crate::clock::sleep(Duration::from_millis(1))
            }
        }
    }
}

/// The existing profile and trace finalization paths share this root-error gate.
pub(super) fn terminal_after_root<T>(
    root: Result<OriginalRootDrain>,
    diagnostics: &mut dyn Write,
    finalize: impl FnOnce((u64, Option<crate::events::ConsumedOriginalRootTail>)) -> Result<T>,
) -> Result<T> {
    let (malformed, completed, diagnostic) = match root? {
        OriginalRootDrain::Absent => (0, None, Ok(())),
        OriginalRootDrain::Completed { malformed, tail } => (malformed, Some(*tail), Ok(())),
        OriginalRootDrain::Cancelled {
            malformed,
            remaining,
        } => (
            malformed,
            None,
            writeln!(
                diagnostics,
                "p11scope: root_tail_incomplete: cancelled; remaining={remaining}"
            )
            .context("writing incomplete root-tail diagnostic"),
        ),
        OriginalRootDrain::DeadlineAbandoned {
            malformed,
            remaining,
        } => (
            malformed,
            None,
            writeln!(
                diagnostics,
                "p11scope: root_tail_incomplete: deadline; remaining={remaining}"
            )
            .context("writing incomplete root-tail diagnostic"),
        ),
    };
    // Even a diagnostic write failure must not hide a concurrent genuine
    // finalization/output error. The existing finalizer owns both output paths.
    match (finalize((malformed, completed)), diagnostic) {
        (result, Ok(())) => result,
        (Ok(_), Err(error)) => Err(error),
        (Err(error), Err(diagnostic)) => {
            Err(error.context(format!("root-tail diagnostic also failed: {diagnostic:#}")))
        }
    }
}
