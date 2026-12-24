//! SPDX-License-Identifier: GPL-3.0-or-later
//! SPDX-FileCopyrightText: 2026 Denis Mingulov <denis@mingulov.com>
//! split-from: src/run/capture_profile.rs

use super::super::*;

/// Polls for quiescence (owner budget), servicing the drains between polls
/// without admitting producers. Discovery records stage here and apply
/// after the poll; EVENTS reduce in place.
#[allow(clippy::too_many_arguments)]
pub(super) fn quiesce_profile(
    engine: &mut Engine,
    session: &mut Session,
    scope: &Scope,
    profile: bool,
    state: &mut semantics::State,
    tracker: &mut process::Tracker,
    malformed_records: &mut u64,
    scheduling: &mut SchedulingAccumulator,
    k0_active: bool,
    k0_tail_records: &std::cell::RefCell<Vec<p11scope_ebpf_common::DiscoveryRecord>>,
    k0_tail_malformed: &std::cell::Cell<u64>,
    poll_terminal_cancellation: &impl Fn(),
) -> Result<QuiesceOutcome> {
    poll_terminal_cancellation();
    let mut service_error: Option<anyhow::Error> = None;
    // Items the ticks staged left the ring first: they lead the batch.
    let (mut staged_records, mut staged_malformed) =
        split_staged_discovery(session.take_staged_discovery());
    // K0 tail starts past the pre-snapshot staged prefix: those items
    // left the ring before the snapshot and already feed the witness.
    let k0_prefix_records = staged_records.len();
    let k0_prefix_malformed = staged_malformed;
    // Quiescence staging shares one allowance with what the Engine still
    // holds (H5); the first record past the cap stays unread and later
    // polls stop draining discovery.
    let quiesce_cap =
        crate::discovery::engine::DISCOVERY_HELD_CAP.saturating_sub(engine.discovery_held_len());
    let mut quiesce_overflow = false;
    let stop_state = session.quiesce_terminal(
        STOP_QUIESCE_BUDGET,
        if profile {
            Some(|events_drain: &mut crate::events::OwnedDrain| {
                poll_terminal_cancellation();
                if service_error.is_some() {
                    return;
                }
                let phase_start = crate::clock::now();
                match drain_profile_events(
                    events_drain,
                    state,
                    tracker,
                    scope,
                    Some(crate::events::LIVE_POLL_QUANTUM),
                ) {
                    Ok((malformed, _)) => {
                        *malformed_records += malformed;
                    }
                    Err(error) => service_error = Some(error),
                }
                scheduling.add_phase(SchedulingPhase::Drain, crate::clock::elapsed(&phase_start));
            })
        } else {
            None
        },
        |discovery_drain: &mut crate::events::OwnedDiscoveryDrain| {
            poll_terminal_cancellation();
            if quiesce_overflow {
                return;
            }
            stage_quiesced_from_ring(
                discovery_drain,
                &mut staged_records,
                &mut staged_malformed,
                quiesce_cap,
                &mut quiesce_overflow,
            );
        },
        crate::clock::now,
    )?;
    poll_terminal_cancellation();
    if let Some(error) = service_error {
        return Err(error);
    }
    let quiesced = match stop_state {
        StopState::Quiesced { .. } => Some(TerminalQuiescence {
            events_q: if profile {
                session.event_drain_positions()?.producer
            } else {
                0
            },
            discovery_q: session.discovery_positions()?.producer,
        }),
        StopState::QuiescenceUnproven { waited } => {
            report_quiescence_unproven(waited, session.stop_gate().in_flight());
            None
        }
        StopState::Running | StopState::StopRequested => None,
    };
    let stop_quiescence = stop_quiescence_for(stop_state);
    if quiesce_overflow {
        engine.note_quiesced_discovery_overflow();
    }
    poll_terminal_cancellation();
    if k0_active {
        k0_tail_records
            .borrow_mut()
            .extend_from_slice(&staged_records[k0_prefix_records..]);
        k0_tail_malformed.set(
            k0_tail_malformed
                .get()
                .saturating_add(staged_malformed.saturating_sub(k0_prefix_malformed)),
        );
    }
    let discovery_result = if k0_active {
        engine.apply_quiesced_discovery_observed(
            session,
            staged_records,
            staged_malformed,
            &mut |record: &p11scope_ebpf_common::DiscoveryRecord| {
                k0_tail_records.borrow_mut().push(*record);
            },
            &mut |count: u64| {
                k0_tail_malformed.set(k0_tail_malformed.get().saturating_add(count));
            },
        )
    } else {
        engine.apply_quiesced_discovery(session, staged_records, staged_malformed)
    };
    poll_terminal_cancellation();
    if discovery_result? {
        let plan = engine.plan();
        state.sync_plan(plan);
    }
    Ok((quiesced, stop_quiescence))
}
