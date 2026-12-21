//! SPDX-License-Identifier: GPL-3.0-or-later
//! SPDX-FileCopyrightText: 2026 Denis Mingulov <denis@mingulov.com>
//! split-from: src/discovery/confirm_shards.rs
//!
//! Attribution with an optional proof, immediate and sharded.

use super::*;

#[allow(clippy::too_many_arguments)]
pub(super) fn attribute_unselected_with_optional_proof<Io, F>(
    sweep: &[(u32, Vec<MapEntry>)],
    unavailable: &BTreeSet<u32>,
    selected: &BTreeSet<u32>,
    index: &KnownKeyIndex,
    budget: &mut CaptureWorkBudget,
    policy: SegmentPolicy,
    owner: &ReservationOwner,
    threads: usize,
    make_io: &F,
    mut hook: Option<&mut dyn SegmentProof>,
    mut witness: Option<(&PinnedObjects, &mut dyn SweepWitness)>,
    window_start: u64,
    window_denominator: usize,
) -> (SweepAttribution, usize)
where
    Io: ShardableIo,
    Io::Pin: Send,
    F: Fn() -> Io + Sync,
{
    // The witness budget covers one window across the whole pass over
    // refused candidates (not sweep positions, which starve sparse
    // refused sets, and not one prefix per segment, which starves
    // later segments): candidates count up in segment order, and only
    // window members take a query. The returned count is this pass's
    // refused total (0 without a witness), the next pass's window
    // denominator.
    let mut refused_counter = 0usize;
    let prove = index.map_files_keys();
    let mut out = SweepAttribution::default();
    let batch = owner.batch();
    let immediate = owner.immediate();
    let mut position = 0usize;
    let mut cancelled = false;
    while position < sweep.len() {
        if cancelled || policy.headroom < 3 {
            let reason = if cancelled {
                CANCELLED
            } else {
                FD_RESOURCE_REASON
            };
            let (pid, entries) = &sweep[position];
            replay_refused(
                &mut out,
                *pid,
                entries,
                unavailable,
                selected,
                index,
                &prove,
                &mut RefusedProbe { reason },
                budget,
            );
            position += 1;
            continue;
        }
        if policy.retained == 0 {
            // Split the witness pair for the immediate call; either half
            // missing means pure-userspace there.
            let w = witness
                .as_mut()
                .map(|(pins, runner)| (index, *pins, &mut **runner as &mut dyn SweepWitness));
            immediate_one(
                &mut out,
                position,
                sweep,
                unavailable,
                selected,
                index,
                &prove,
                budget,
                &immediate,
                make_io,
                hook.as_deref_mut(),
                w,
                window_start,
                window_denominator,
                &mut refused_counter,
            );
            position += 1;
            continue;
        }
        let end = position.saturating_add(policy.retained).min(sweep.len());
        let (mut prepared, failed) = prepare_segment(
            sweep,
            position..end,
            unavailable,
            selected,
            index,
            &prove,
            budget,
            policy,
            &batch,
            threads,
            make_io,
        );
        if failed {
            let next = position + prepared.len();
            drop(prepared);
            cancel_segment(
                &mut out,
                position..next,
                sweep,
                unavailable,
                selected,
                index,
                &prove,
                budget,
            );
            position = next;
            cancelled = true;
            continue;
        }
        if prepared.is_empty() {
            // An oversized single caller is a one-PID immediate segment.
            let w = witness
                .as_mut()
                .map(|(pins, runner)| (index, *pins, &mut **runner as &mut dyn SweepWitness));
            immediate_one(
                &mut out,
                position,
                sweep,
                unavailable,
                selected,
                index,
                &prove,
                budget,
                &immediate,
                make_io,
                hook.as_deref_mut(),
                w,
                window_start,
                window_denominator,
                &mut refused_counter,
            );
            position += 1;
            continue;
        }
        let next = position + prepared.len();
        // Keep the guard-bound result through every live finish, after the
        // borrowed request views end and before another batch replaces scope.
        let decision = if let Some(hook) = hook.as_deref_mut() {
            let (accepted, positions) = accepted_batch(&prepared, sweep);
            let decision = hook.prove(&accepted, budget, &batch);
            let answers: Vec<_> = positions
                .into_iter()
                .enumerate()
                .map(|(request, position)| (position, decision.answer(&accepted, request).cloned()))
                .collect();
            drop(accepted);
            let stopped = budget.check_deadline_now();
            for (position, answer) in answers {
                // Nothing in this segment has finished yet. An observed stop
                // invalidates even its complete kernel answers, closes every
                // retained pin, and prohibits both finish and fallback I/O.
                if let Some(reason) = stopped {
                    prepared[position].1.state = PreparedState::Failed(Confirmation::Lost(
                        AttributionLoss::Budget,
                        reason.into(),
                    ));
                } else if let Some(mapped) = answer {
                    // A partial Kernel answer (overlay ranges only) still
                    // needs userspace proofs for the missing ranges;
                    // `prove_part` reads exactly those.
                    let complete = match &prepared[position].1.state {
                        PreparedState::Idle { ranges, .. } => {
                            ranges.iter().all(|range| mapped.contains_key(range))
                        }
                        PreparedState::Confirm { plan, .. } => {
                            plan.ranges.iter().all(|range| mapped.contains_key(range))
                        }
                        _ => true,
                    };
                    prepared[position].1.mapped = mapped;
                    prepared[position].1.kernel_proved = complete
                        && matches!(
                            decision,
                            crate::discovery::kernel_identity::ProofDecision::Kernel(_)
                        );
                }
            }
            Some(decision)
        } else {
            None
        };
        // K1-R2: watched overlay keys with no sweep route prove via the
        // private witness session (no attach-set exclusions) under this
        // pass's witness budget. Attempt-cap and other run failures keep
        // the named loss with no query.
        if let Some(decision) = decision.as_ref()
            && witness_qualifies(decision)
            && let Some((pins, runner)) = witness.as_mut()
        {
            let pins = *pins;
            // Stable segment order: candidates count into the
            // pass-wide window in this order, so the budget covers
            // one refused window across segments.
            let order: Vec<usize> = prepared
                .iter()
                .enumerate()
                .filter(|(_, entry)| {
                    entry
                        .1
                        .mapped
                        .values()
                        .any(|proof| *proof == RangeProof::OverlayRefused)
                })
                .map(|(slot, _)| slot)
                .collect();
            for slot in order {
                let (at, prepared) = &mut prepared[slot];
                let (pid, sweep_entries) = &sweep[*at];
                let entries: &[MapEntry] = match &prepared.state {
                    PreparedState::Confirm { plan, .. } => &plan.entries,
                    _ => sweep_entries,
                };
                witness_overlay_refused(
                    *pid,
                    &mut prepared.mapped,
                    entries,
                    index,
                    pins,
                    &mut **runner,
                    budget,
                    window_start,
                    window_denominator,
                    &mut refused_counter,
                );
            }
        }
        let proven = match prove_segment(prepared, sweep, &batch, threads.min(policy.workers)) {
            Ok(proven) => proven,
            Err(()) => {
                drop(decision);
                cancel_segment(
                    &mut out,
                    position..next,
                    sweep,
                    unavailable,
                    selected,
                    index,
                    &prove,
                    budget,
                );
                position = next;
                cancelled = true;
                continue;
            }
        };
        let mut promotions = Vec::new();
        for (at, prepared) in proven {
            let (pid, entries) = &sweep[at];
            if matches!(&prepared.state, PreparedState::Idle { .. })
                && idle_needs_promotion(index, entries, &prepared.mapped)
            {
                promotions.push((at, prepared.mapped));
                continue;
            }
            let (confirmation, mapped) = match prepared.state {
                PreparedState::Confirm { io, plan } => (
                    Some(finish_confirmation(
                        &io,
                        *pid,
                        plan,
                        prepared.mapped,
                        Some(&batch),
                        budget,
                    )),
                    MappedIdentities::new(),
                ),
                PreparedState::Failed(confirmation) => (Some(confirmation), prepared.mapped),
                _ => (None, prepared.mapped),
            };
            let mut probe = FinishedProbe {
                confirmation,
                mapped,
            };
            replay_finished(
                &mut out,
                *pid,
                entries,
                unavailable,
                selected,
                index,
                &prove,
                &mut probe,
                budget,
            );
        }
        drop(decision);
        // Every retained batch pin is gone before the immediate envelope
        // is used for phase D, and before the next fixed prefix prepares.
        for (at, mapped) in promotions {
            let (pid, entries) = &sweep[at];
            let mut io = make_io();
            // With a kernel hook installed, the promotion is a charged
            // per-PID promotion, not a userspace reopen: prepare on a
            // retained pin, prove through the shared hook (counting the
            // attempt on the borrowed pidfd), and finish. A userspace
            // answer falls back inside the same pin and is disclosed by
            // the hook's own ledger. Pure-userspace promotions keep the
            // direct confirmation below.
            let confirmation = match hook.as_deref_mut() {
                Some(hook) => {
                    match prepare_confirmation(&mut io, *pid, &prove, budget, Some(&immediate)) {
                        Ok(prepared) => {
                            let w = witness.as_mut().map(|(pins, runner)| {
                                (index, *pins, &mut **runner as &mut dyn SweepWitness)
                            });
                            prove_and_finish_prepared_with_witness(
                                &mut io,
                                *pid,
                                prepared,
                                hook,
                                &immediate,
                                budget,
                                w,
                                window_start,
                                window_denominator,
                                &mut refused_counter,
                            )
                        }
                        Err(confirmation) => confirmation,
                    }
                }
                None => confirm_with_resources(&mut io, *pid, &prove, budget, Some(&immediate)),
            };
            let mut probe = FinishedProbe {
                confirmation: Some(confirmation),
                mapped,
            };
            replay_finished(
                &mut out,
                *pid,
                entries,
                unavailable,
                selected,
                index,
                &prove,
                &mut probe,
                budget,
            );
        }
        position = next;
    }
    (out, refused_counter)
}

#[allow(clippy::too_many_arguments)]
pub(super) fn immediate_one<Io: ShardableIo, F: Fn() -> Io>(
    out: &mut SweepAttribution,
    position: usize,
    sweep: &[(u32, Vec<MapEntry>)],
    unavailable: &BTreeSet<u32>,
    selected: &BTreeSet<u32>,
    index: &KnownKeyIndex,
    prove: &BTreeSet<ObjectKey>,
    budget: &mut CaptureWorkBudget,
    resources: &IoResources,
    make_io: &F,
    mut hook: Option<&mut (dyn SegmentProof + '_)>,
    witness: Option<(&KnownKeyIndex, &PinnedObjects, &mut dyn SweepWitness)>,
    window_start: u64,
    window_denominator: usize,
    refused_counter: &mut usize,
) {
    let (pid, entries) = &sweep[position];
    // Ordered collection admission, like the segment path: a stop files
    // this pid stopped-before-work without recording any reads.
    // Settled pids need no work, so they never consult the hook.
    if !matches!(
        preparation_kind(*pid, entries, unavailable, selected, index),
        PreparationKind::Settled
    ) && budget.has_collection_work()
        && !budget.poll_collection(entries.len() as u64 + 1)
    {
        replay_finished(
            out,
            *pid,
            entries,
            unavailable,
            selected,
            index,
            prove,
            &mut FinishedProbe {
                confirmation: Some(unreached_confirmation()),
                mapped: MappedIdentities::new(),
            },
            budget,
        );
        return;
    }
    let recorded = record(
        *pid,
        entries,
        unavailable,
        selected,
        index,
        prove,
        &mut budget.shard_shadow(),
        resources,
        make_io,
    );
    let (mut prepared, journal) = preview(recorded, *pid, prove, budget, resources);
    if journal.commit(budget).is_err() {
        drop(prepared);
        replay_refused(
            out,
            *pid,
            entries,
            unavailable,
            selected,
            index,
            prove,
            &mut RefusedProbe { reason: DIVERGED },
            budget,
        );
        return;
    }
    // Witness-capable immediate: with a hook and a witness available,
    // Confirm preparations prove through them exactly like the segment
    // path, so a census-failure fallback still proves overlay ranges
    // instead of refusing them all (run17). Pure-userspace keeps
    // today's direct reads, byte-identical.
    let witness_proving = hook.is_some() && witness.is_some();
    match &mut prepared.state {
        PreparedState::Idle { io, ranges } => {
            prepared.mapped = read_ranges_reserved(io, *pid, ranges, Some(resources))
        }
        PreparedState::Confirm { io, plan } if !witness_proving => {
            prepared.mapped = read_ranges_reserved(io, *pid, &plan.ranges, Some(resources))
        }
        _ => {}
    }
    let (confirmation, mapped) = match prepared.state {
        PreparedState::Confirm { mut io, plan } if witness_proving => {
            let hook = hook.as_deref_mut().expect("witness_proving implies hook");
            (
                Some(prove_and_finish_prepared_with_witness(
                    &mut io,
                    *pid,
                    plan,
                    hook,
                    resources,
                    budget,
                    witness,
                    window_start,
                    window_denominator,
                    refused_counter,
                )),
                MappedIdentities::new(),
            )
        }
        PreparedState::Confirm { io, plan } => (
            Some(finish_confirmation(
                &io,
                *pid,
                plan,
                prepared.mapped,
                Some(resources),
                budget,
            )),
            MappedIdentities::new(),
        ),
        PreparedState::Failed(confirmation) => (Some(confirmation), prepared.mapped),
        PreparedState::Idle { .. } if idle_needs_promotion(index, entries, &prepared.mapped) => {
            // With a kernel hook installed, the promotion is a charged
            // per-PID promotion, not a userspace reopen: prepare on a
            // retained pin, prove through the shared hook (counting the
            // attempt on the borrowed pidfd), and finish. Pure-userspace
            // (`None`) keeps the direct confirmation below, byte-identical.
            // A witness, when plumbed, proves refused overlay keys exactly
            // like the segment path; without one this is the plain call.
            let confirmation = match hook {
                Some(hook) => {
                    let mut io = make_io();
                    match prepare_confirmation(&mut io, *pid, prove, budget, Some(resources)) {
                        Ok(prepared) => prove_and_finish_prepared_with_witness(
                            &mut io,
                            *pid,
                            prepared,
                            hook,
                            resources,
                            budget,
                            witness,
                            window_start,
                            window_denominator,
                            refused_counter,
                        ),
                        Err(confirmation) => confirmation,
                    }
                }
                None => {
                    confirm_with_resources(&mut make_io(), *pid, prove, budget, Some(resources))
                }
            };
            (Some(confirmation), prepared.mapped)
        }
        _ => (None, prepared.mapped),
    };
    replay_finished(
        out,
        *pid,
        entries,
        unavailable,
        selected,
        index,
        prove,
        &mut FinishedProbe {
            confirmation,
            mapped,
        },
        budget,
    );
}

#[cfg(test)]
#[allow(clippy::too_many_arguments)]
pub(crate) fn attribute_unselected_sharded<Io, F>(
    sweep: &[(u32, Vec<MapEntry>)],
    unavailable: &BTreeSet<u32>,
    selected: &BTreeSet<u32>,
    index: &KnownKeyIndex,
    budget: &mut CaptureWorkBudget,
    shards: usize,
    make_io: &F,
) -> SweepAttribution
where
    Io: ShardableIo,
    Io::Pin: Send,
    F: Fn() -> Io + Sync,
{
    let policy = SegmentPolicy::snapshot(
        crate::discovery::sweep_shards::MAX_SHARD_THREADS,
        sweep.len(),
    );
    let owner = ReservationOwner::new(policy);
    attribute_unselected_with_policy(
        sweep,
        unavailable,
        selected,
        index,
        budget,
        policy,
        &owner,
        shards,
        make_io,
    )
}
