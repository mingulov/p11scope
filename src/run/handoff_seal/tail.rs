//! SPDX-License-Identifier: GPL-3.0-or-later
//! SPDX-FileCopyrightText: 2026 Denis Mingulov
//! What the profile and the trace handoff report do alike: settle the
//! reaped child's own tail, check the provider files, read the counters and
//! judge the evidence. Both kinds name the same gaps.

use super::*;

/// Files what the root-tail drain did and lost. `sealing` names the report
/// in the diagnostics.
pub(super) fn settle_handoff_root_tail(
    root: Result<OriginalRootDrain>,
    tracker: &mut process::Tracker,
    state: &mut semantics::State,
    malformed_records: &mut u64,
    gaps: &mut Vec<render::SkippedOut>,
    sealing: &str,
) {
    gaps.extend(root_tail_gap(&root));
    let drained = match root {
        Ok(drained) => drained,
        Err(error) => {
            emit_capture_diagnostic(&format!(
                "p11scope: original-root drain failed; sealing the {sealing} from partial \
                 state: {}",
                crate::render::escape_controls(&format!("{error:#}")),
            ));
            return;
        }
    };
    if let Some(line) = drained.incomplete_line() {
        let _ = crate::sink::try_stderr_line(&line);
    }
    match drained {
        OriginalRootDrain::Absent => {}
        OriginalRootDrain::Completed { malformed, tail } => {
            *malformed_records = malformed_records.saturating_add(malformed);
            if let Err(error) = apply_original_root_retirement(tracker, state, *tail) {
                emit_capture_diagnostic(&format!(
                    "p11scope: original-root retirement failed; sealing the {sealing} from \
                     partial state: {}",
                    crate::render::escape_controls(&format!("{error:#}")),
                ));
                gaps.push(render::SkippedOut {
                    name: HANDOFF_GAP_ORIGINAL_ROOT_TAIL.to_string(),
                    reason: crate::report_reasons::HANDOFF_REASON_TAIL_RETIRE.to_string(),
                });
            }
        }
        // The root-tail deadline abandons the tail like a cancellation: the
        // remaining records go to the ordinary terminal drain, and the
        // unretired tail files its own reason.
        OriginalRootDrain::Cancelled { malformed, .. }
        | OriginalRootDrain::DeadlineAbandoned { malformed, .. } => {
            *malformed_records = malformed_records.saturating_add(malformed);
        }
    }
}

/// A held-fd fstat failure is a provider-changed gap (fail closed on
/// identity), never an aborted seal; a changed provider is already an
/// `Ok(false)` the evidence reports through its latch.
pub(super) fn check_provider_files(
    context: &mut HandoffReportContext,
    sealing: &str,
    gaps: &mut Vec<render::SkippedOut>,
) {
    let files_until = crate::clock::now() + crate::discovery::identity::LAST_READING_TIME;
    if let Err(error) = context.engine.check_files_at_end(files_until) {
        emit_capture_diagnostic(&format!(
            "p11scope: provider identity recheck failed; sealing the {sealing} from partial \
             state: {}",
            crate::render::escape_controls(&error),
        ));
        gaps.push(render::SkippedOut {
            name: HANDOFF_GAP_PROVIDER_IDENTITY.to_string(),
            reason: crate::report_reasons::HANDOFF_REASON_IDENTITY.to_string(),
        });
    }
}

/// The last read of the counters; a failed one is a named gap.
fn read_counters(
    context: &HandoffReportContext,
    gaps: &mut Vec<render::SkippedOut>,
) -> Option<metrics::CaptureSnapshot> {
    metrics::CaptureCollection::new(counter_inputs_for_capture(context.policy, context.engine))
        .terminal(
            context.session,
            context.engine.plan(),
            context.engine.pinned(),
            context.policy.uses_events(),
        )
        .inspect_err(|error| {
            emit_capture_diagnostic(&format!(
                "p11scope: terminal counter read failed; sealing the report from partial \
                 state: {}",
                crate::render::escape_controls(&format!("{error:#}")),
            ));
            gaps.push(render::SkippedOut {
                name: HANDOFF_GAP_COUNTER_COLLECTION.to_string(),
                reason: crate::report_reasons::HANDOFF_REASON_COUNTER.to_string(),
            });
        })
        .ok()
}

/// Kernel evidence that could not be read leaves the losses unknown.
fn note_unknown_kernel_evidence(
    kernel: &metrics::KernelEvidence,
    gaps: &mut Vec<render::SkippedOut>,
) {
    if *kernel == metrics::KernelEvidence::unknown() {
        gaps.push(render::SkippedOut {
            name: HANDOFF_GAP_KERNEL_EVIDENCE.to_string(),
            reason: crate::report_reasons::HANDOFF_REASON_KERNEL.to_string(),
        });
    }
}

/// What the report collected before the counters are read.
pub(super) struct HandoffRead<'a> {
    pub(super) state: &'a semantics::State,
    pub(super) tracker: &'a process::Tracker,
    pub(super) malformed_records: u64,
    pub(super) scheduling: &'a mut SchedulingAccumulator,
    pub(super) gaps: Vec<render::SkippedOut>,
}

/// Reads the counters and judges the evidence of a handoff report. `marks`
/// adds the facts only one kind of report has, before the verdict.
pub(super) fn handoff_evidence(
    context: &mut HandoffReportContext,
    read_so_far: HandoffRead,
    marks: impl FnOnce(&mut render::Evidence),
) -> (Option<metrics::CaptureSnapshot>, render::Evidence) {
    let HandoffRead {
        state,
        tracker,
        malformed_records,
        scheduling,
        mut gaps,
    } = read_so_far;
    let snapshot = read_counters(context, &mut gaps);
    let read = metrics::PrearmRead::from_snapshot(snapshot.as_ref());
    let kernel_evidence = read.kernel();
    note_unknown_kernel_evidence(&kernel_evidence, &mut gaps);
    let reports = snapshot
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
        state,
        context.engine.pinned().provider_changed(),
        context.policy.uses_events(),
        context.owned.coordinator.counters(),
        context.owned.coordinator.engine_incomplete_retirements(),
        context.owned.coordinator.refusal(),
        Some(context.owned.still_running),
        scheduling.snapshot(crate::events::TERMINAL_DRAIN_BOUND as u64),
        context.uretprobe_override.clone(),
        context.owned.still_running.then_some(context.owned.pid),
        context.session.unpublished_mechanisms(),
        // No stop gate ran: the counts go up to their reading.
        snapshot
            .as_ref()
            .and_then(metrics::CaptureSnapshot::read_started_ns),
    );
    ev.facts.stopped_before_attach = context.session.stopped_before_attach();
    marks(&mut ev);
    // The failed step, named in the finite vocabulary; the stderr error
    // carries the step's details. Every drain and read failure above
    // rides beside it, so the verdict stays a concrete gap.
    ev.skipped.push(render::SkippedOut {
        name: context.step.to_string(),
        reason: match context.kind {
            Kind::Profile => crate::report_reasons::HANDOFF_REASON_STEP_PROFILE,
            Kind::Trace => crate::report_reasons::HANDOFF_REASON_STEP_TRACE,
        }
        .to_string(),
    });
    ev.skipped.extend(gaps);
    apply_terminal_ring_outcome(&mut ev, ring_outcome);
    seal_unproven(&mut ev, snapshot.as_ref());
    (snapshot, ev)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn unread_kernel_evidence_is_named_and_read_evidence_is_not() {
        let mut gaps = Vec::new();
        note_unknown_kernel_evidence(&metrics::KernelEvidence::default(), &mut gaps);
        assert!(gaps.is_empty());
        note_unknown_kernel_evidence(&metrics::KernelEvidence::unknown(), &mut gaps);
        assert_eq!(gaps.len(), 1);
        assert_eq!(gaps[0].name, HANDOFF_GAP_KERNEL_EVIDENCE);
        assert_eq!(gaps[0].reason, crate::report_reasons::HANDOFF_REASON_KERNEL);
    }
}
