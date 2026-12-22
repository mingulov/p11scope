//! SPDX-License-Identifier: GPL-3.0-or-later
//! SPDX-FileCopyrightText: 2026 Denis Mingulov <denis@mingulov.com>
//! split-from: src/discovery/confirm_shards.rs
//!
//! Prepared records, preview and segment preparation.

use super::*;

pub(super) struct Record<Io: ShardableIo> {
    pub(super) start: ConfirmMark,
    pub(super) state: RecordedState<Io>,
}

pub(super) enum RecordedState<Io: ShardableIo> {
    Settled,
    Idle {
        io: Io,
        ranges: Vec<(u64, u64)>,
    },
    Confirm {
        io: Io,
        pin: ReservedPin<Io::Pin>,
        before: crate::discovery::caller_registry::ExeIdentity,
        maps: Result<Transcript, String>,
        /// The worker's proof ranges for a clean read, carried so the
        /// preview replays the transcript without recomputing them from
        /// the same entries. `None` when the read was not clean: the
        /// preview then recomputes from its replay exactly as before.
        ranges: Option<Vec<(u64, u64)>>,
    },
    Failed(Confirmation),
}

pub(super) struct Prepared<Io: ShardableIo> {
    pub(super) state: PreparedState<Io>,
    pub(super) mapped: MappedIdentities,
    pub(super) kernel_proved: bool,
}

pub(super) enum PreparedState<Io: ShardableIo> {
    Settled,
    Idle {
        io: Io,
        ranges: Vec<(u64, u64)>,
    },
    Confirm {
        io: Io,
        plan: PreparedConfirmation<Io::Pin>,
    },
    Failed(Confirmation),
}

impl<Io: ShardableIo> Prepared<Io> {
    pub(super) fn new(state: PreparedState<Io>) -> Self {
        Self {
            state,
            mapped: MappedIdentities::new(),
            kernel_proved: false,
        }
    }
    pub(super) fn requests(&self) -> usize {
        match &self.state {
            PreparedState::Idle { ranges, .. } => ranges.len(),
            PreparedState::Confirm { plan, .. } => plan.ranges.len(),
            _ => 0,
        }
    }
}

#[allow(clippy::too_many_arguments)]
pub(super) fn record<Io: ShardableIo, F: Fn() -> Io>(
    pid: u32,
    phase_one: &[MapEntry],
    unavailable: &BTreeSet<u32>,
    selected: &BTreeSet<u32>,
    index: &KnownKeyIndex,
    prove: &BTreeSet<ObjectKey>,
    shadow: &mut CaptureWorkBudget,
    resources: &IoResources,
    make_io: &F,
) -> Record<Io> {
    let start = shadow.confirm_mark();
    let state = match preparation_kind(pid, phase_one, unavailable, selected, index) {
        PreparationKind::Settled => RecordedState::Settled,
        PreparationKind::Idle(ranges) => {
            let mut seen = BTreeSet::new();
            for range in &ranges {
                if seen.insert(*range) && shadow.spend(1).is_err() {
                    break;
                }
            }
            RecordedState::Idle {
                io: make_io(),
                ranges,
            }
        }
        PreparationKind::Confirm => {
            let mut io = make_io();
            let prepared = (|| {
                let transient = resources.transient().map_err(|error| {
                    Confirmation::Lost(AttributionLoss::ConfirmUnreadable, lease_refusal(error))
                })?;
                let lease = resources.pin().map_err(|error| {
                    Confirmation::Lost(AttributionLoss::ConfirmUnreadable, lease_refusal(error))
                })?;
                let pin = io
                    .open(pid)
                    .map(|pin| ReservedPin {
                        pin,
                        _lease: Some(lease),
                    })
                    .map_err(|error| {
                        lost_with(&io, pid, AttributionLoss::ConfirmUnreadable, error)
                    })?;
                let before = io.exe(pid).ok_or_else(|| {
                    lost_with(
                        &io,
                        pid,
                        AttributionLoss::ConfirmUnreadable,
                        "the exe identity could not be read".into(),
                    )
                })?;
                // Only the last read is replayed against the budget, so each
                // one starts from the same shadow.
                let before_reads = shadow.shard_shadow();
                let recorded = read_settled(
                    || {
                        *shadow = before_reads.shard_shadow();
                        let maps = LeasedReader {
                            inner: io.open_maps(pid)?,
                            _lease: &transient,
                        };
                        let mut bufs = MapsReadBuffers::default();
                        Ok::<_, std::io::Error>(record_read(
                            maps,
                            shadow,
                            MapsReadLimits::LIVE,
                            &|| io.maps_now(),
                            &mut bufs,
                        ))
                    },
                    |(transcript, unclean)| {
                        let result = transcript.clean_result().or(unclean.as_ref())?;
                        result.as_deref().ok()
                    },
                );
                let maps = match recorded {
                    Err(error) => (Err(error.to_string()), None),
                    Ok((transcript, unclean)) => {
                        // Borrow, never clone: the transcript keeps the
                        // entries for the preview; only the small range
                        // list is carried, and only for a clean read.
                        // Unclean reads keep the exact previous behavior:
                        // charged here, recomputed from the replay there.
                        let (ranges, carry) = match (&unclean, transcript.clean_result()) {
                            (_, Some(Ok(entries))) => (proof_ranges(entries, prove), true),
                            (Some(Ok(entries)), _) => (proof_ranges(entries, prove), false),
                            _ => (Vec::new(), false),
                        };
                        for _ in &ranges {
                            if shadow.spend(1).is_err() {
                                break;
                            }
                        }
                        (Ok(transcript), carry.then_some(ranges))
                    }
                };
                Ok((pin, before, maps))
            })();
            match prepared {
                Ok((pin, before, (maps, ranges))) => RecordedState::Confirm {
                    io,
                    pin,
                    before,
                    maps,
                    ranges,
                },
                Err(confirmation) => RecordedState::Failed(confirmation),
            }
        }
    };
    Record { start, state }
}

pub(super) fn preview<Io: ShardableIo>(
    record: Record<Io>,
    pid: u32,
    prove: &BTreeSet<ObjectKey>,
    budget: &CaptureWorkBudget,
    resources: &IoResources,
) -> (Prepared<Io>, BudgetJournal) {
    let mut journal = BudgetJournal::new(budget);
    let state = match record.state {
        RecordedState::Settled => PreparedState::Settled,
        RecordedState::Failed(confirmation) => PreparedState::Failed(confirmation),
        RecordedState::Idle { io, ranges } => {
            let mut charged = Vec::new();
            let mut seen = BTreeSet::new();
            for range in ranges {
                if !seen.insert(range) {
                    continue;
                }
                if journal.spend().is_err() {
                    break;
                }
                charged.push(range);
            }
            PreparedState::Idle {
                io,
                ranges: charged,
            }
        }
        RecordedState::Confirm {
            io,
            pin,
            before,
            maps,
            ranges: carried,
        } => {
            let mut bufs = MapsReadBuffers::default();
            let entries = match maps {
                Ok(transcript) => replay_one(
                    transcript,
                    &mut journal,
                    MapsReadLimits::LIVE,
                    &crate::attach::monotonic_ns,
                    &mut bufs,
                )
                .and_then(settled_or_refused),
                Err(error) => Err(error),
            };
            match entries {
                Err(reason) => PreparedState::Failed(if budget_refusal(&reason) {
                    Confirmation::Lost(AttributionLoss::Budget, reason)
                } else {
                    match resources.transient() {
                        Ok(_lease) => {
                            lost_with(&io, pid, AttributionLoss::ConfirmUnreadable, reason)
                        }
                        Err(error) => Confirmation::Lost(
                            AttributionLoss::ConfirmUnreadable,
                            lease_refusal(error),
                        ),
                    }
                }),
                Ok(entries) => {
                    let ranges = match carried {
                        Some(ranges) => ranges,
                        None => {
                            #[cfg(test)]
                            record_preview_recompute_for_test();
                            proof_ranges(&entries, prove)
                        }
                    };
                    let mut failed = None;
                    for _ in &ranges {
                        if let Err(reason) = journal.spend() {
                            failed = Some(reason);
                            break;
                        }
                    }
                    match failed {
                        Some(reason) => PreparedState::Failed(Confirmation::Lost(
                            AttributionLoss::Budget,
                            reason.into(),
                        )),
                        None => PreparedState::Confirm {
                            io,
                            plan: PreparedConfirmation {
                                pin,
                                before,
                                entries,
                                ranges,
                                // Speculative transcript replay re-reads
                                // recorded bytes; live member custody
                                // belongs to the live prepare path.
                                member: None,
                            },
                        },
                    }
                }
            }
        }
    };
    (Prepared::new(state), journal)
}

/// At most W running plus completed-unreplayed records exist. Every job is
/// inside the fixed P-prefix; early released pins do not extend its boundary.
#[allow(clippy::too_many_arguments)]
pub(super) fn prepare_segment<Io, F>(
    sweep: &[(u32, Vec<MapEntry>)],
    range: std::ops::Range<usize>,
    unavailable: &BTreeSet<u32>,
    selected: &BTreeSet<u32>,
    index: &KnownKeyIndex,
    prove: &BTreeSet<ObjectKey>,
    budget: &mut CaptureWorkBudget,
    policy: SegmentPolicy,
    resources: &IoResources,
    threads: usize,
    make_io: &F,
) -> (Vec<(usize, Prepared<Io>)>, bool)
where
    Io: ShardableIo,
    Io::Pin: Send,
    F: Fn() -> Io + Sync,
{
    let template = budget.shard_shadow();
    let cancel = AtomicBool::new(false);
    crate::threads::scope(|scope| {
        let requested_workers = threads.max(1).min(policy.workers).min(range.len());
        let (reply, replies) = mpsc::channel();
        let mut jobs = Vec::new();
        // The caller is worker zero. A refused extra worker leaves the
        // successful partial pool intact and never changes the segment.
        for worker in 1..requested_workers {
            let (send, receive) = mpsc::channel::<usize>();
            let reply = reply.clone();
            let cancel = &cancel;
            let mut shadow = template.shard_shadow();
            let spawned = crate::threads::builder()
                .name(format!("p11scope-confirm-prepare-{worker}"))
                .stack_size(256 << 10)
                .spawn_scoped(scope, move || {
                    for position in receive {
                        if cancel.load(Ordering::Acquire) {
                            let _ = reply.send((position, None));
                            continue;
                        }
                        let (pid, entries) = &sweep[position];
                        let recorded =
                            std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
                                record(
                                    *pid,
                                    entries,
                                    unavailable,
                                    selected,
                                    index,
                                    prove,
                                    &mut shadow,
                                    resources,
                                    make_io,
                                )
                            }));
                        let recorded = match recorded {
                            Ok(recorded) => Some(recorded),
                            Err(_) => {
                                cancel.store(true, Ordering::Release);
                                None
                            }
                        };
                        let _ = reply.send((position, recorded));
                    }
                });
            match spawned {
                Ok(_) => jobs.push(send),
                Err(_) => break,
            }
        }
        drop(reply);
        let workers = jobs.len() + 1;
        let mut caller_jobs = VecDeque::new();
        let mut caller_shadow = template.shard_shadow();
        let mut sent = range.start;
        let initial_end = range.start.saturating_add(policy.workers).min(range.end);
        let mut pending = BTreeMap::new();
        let mut accepted = Vec::new();
        let mut ranges = 0usize;
        // Ordered collection admission: once the shared hook refuses, it
        // latches, so every later pid in this and later segments files
        // the same stopped-before-work loss. Sticky and caller-side, so
        // the stop boundary never depends on worker timing.
        let mut collection_stopped = false;
        let dispatch = |position: usize, caller_jobs: &mut VecDeque<usize>| {
            let worker = (position - range.start) % workers;
            if worker == 0 {
                caller_jobs.push_back(position);
                Ok(())
            } else {
                jobs[worker - 1].send(position).map_err(|_| ())
            }
        };
        while sent < initial_end && !cancel.load(Ordering::Acquire) {
            if dispatch(sent, &mut caller_jobs).is_err() {
                cancel.store(true, Ordering::Release);
                break;
            }
            sent += 1;
        }
        for position in range.clone() {
            if cancel.load(Ordering::Acquire) {
                break;
            }
            // Admit this pid's preview/commit before touching its worker
            // record: a collection stop files it stopped-before-work
            // without previewing, and dispatches no further records.
            // Settled pids need no work, so they never consult the hook
            // (like the serial gate's membership checks).
            let (gate_pid, gate_entries) = &sweep[position];
            let settled = matches!(
                preparation_kind(*gate_pid, gate_entries, unavailable, selected, index),
                PreparationKind::Settled
            );
            if !settled && !collection_stopped {
                collection_stopped = budget.has_collection_work()
                    && !budget.poll_collection(gate_entries.len() as u64 + 1);
            }
            if collection_stopped {
                // Stopped before work: a pid that owes work files exactly
                // one named Budget loss without previewing; a settled pid
                // needs no work and keeps its clean classification. Either
                // way no further records dispatch.
                let state = if settled {
                    PreparedState::Settled
                } else {
                    PreparedState::Failed(unreached_confirmation())
                };
                accepted.push((position, Prepared::new(state)));
                continue;
            }
            while !pending.contains_key(&position) {
                if cancel.load(Ordering::Acquire) {
                    break;
                }
                if let Some(at) = caller_jobs.pop_front() {
                    let (pid, entries) = &sweep[at];
                    let recorded = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
                        record(
                            *pid,
                            entries,
                            unavailable,
                            selected,
                            index,
                            prove,
                            &mut caller_shadow,
                            resources,
                            make_io,
                        )
                    }));
                    let recorded = match recorded {
                        Ok(recorded) => Some(recorded),
                        Err(_) => {
                            cancel.store(true, Ordering::Release);
                            None
                        }
                    };
                    pending.insert(at, recorded);
                    continue;
                }
                match replies.recv() {
                    Ok((at, recorded)) => {
                        pending.insert(at, recorded);
                    }
                    Err(_) => {
                        cancel.store(true, Ordering::Release);
                        break;
                    }
                }
            }
            let Some(Some(mut recorded)) = pending.remove(&position) else {
                cancel.store(true, Ordering::Release);
                break;
            };
            if !recorded.start.covers(&budget.confirm_mark()) {
                // Destruction closes the original pin and returns its slot
                // before this position is prepared again, live.
                drop(recorded);
                let (pid, entries) = &sweep[position];
                recorded = record(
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
            }
            let (prepared, journal) =
                preview(recorded, sweep[position].0, prove, budget, resources);
            let Some(next) = ranges
                .checked_add(prepared.requests())
                .filter(|next| *next <= policy.max_ranges)
            else {
                drop(prepared); // No journal action has touched capture state.
                break;
            };
            if journal.commit(budget).is_err() {
                drop(prepared);
                cancel.store(true, Ordering::Release);
                break;
            }
            ranges = next;
            accepted.push((position, prepared));
            if sent < range.end && !cancel.load(Ordering::Acquire) && !collection_stopped {
                if dispatch(sent, &mut caller_jobs).is_err() {
                    cancel.store(true, Ordering::Release);
                    break;
                }
                sent += 1;
            }
        }
        // No new work after closure. Queued/completed tail records are all
        // joined and destroyed before a fresh segment or immediate reread.
        drop(jobs);
        for (_, recorded) in pending {
            drop(recorded);
        }
        for (_, recorded) in replies {
            drop(recorded);
        }
        (accepted, cancel.load(Ordering::Acquire))
    })
}

/// A whole segment is proved before any member is finished. This is the
/// transaction seam for a later backend's complete-run validation/fallback.
pub(super) fn prove_segment<Io: ShardableIo>(
    prepared: Vec<(usize, Prepared<Io>)>,
    sweep: &[(u32, Vec<MapEntry>)],
    resources: &IoResources,
    threads: usize,
) -> Result<Vec<(usize, Prepared<Io>)>, ()>
where
    Io::Pin: Send,
{
    let cancel = AtomicBool::new(false);
    let workers = threads.max(1).min(prepared.len());
    crate::threads::scope(|scope| {
        let mut handles = Vec::new();
        let mut jobs = Vec::new();
        // Build the fallible pool before moving any prepared pin into a
        // worker. A creation refusal only reduces execution concurrency.
        for worker in 1..workers {
            let (send, receive) = mpsc::channel();
            let cancel = &cancel;
            let spawned = crate::threads::builder()
                .name(format!("p11scope-confirm-proof-{worker}"))
                .stack_size(256 << 10)
                .spawn_scoped(scope, move || match receive.recv() {
                    Ok(part) => prove_part(part, sweep, resources, cancel),
                    Err(_) => Vec::new(),
                });
            match spawned {
                Ok(handle) => {
                    jobs.push(send);
                    handles.push(handle);
                }
                Err(_) => break,
            }
        }
        let workers = jobs.len() + 1;
        let mut rest = prepared.into_iter();
        let caller_size = rest.len().div_ceil(workers);
        let mut caller_part: Vec<_> = rest.by_ref().take(caller_size).collect();
        for (at, send) in jobs.into_iter().enumerate() {
            let size = rest.len().div_ceil(workers - at - 1);
            let part: Vec<_> = rest.by_ref().take(size).collect();
            if let Err(mpsc::SendError(part)) = send.send(part) {
                caller_part.extend(part);
            }
        }
        let mut out = prove_part(caller_part, sweep, resources, &cancel);
        for handle in handles {
            match handle.join() {
                Ok(part) => out.extend(part),
                Err(_) => cancel.store(true, Ordering::Release),
            }
        }
        if cancel.load(Ordering::Acquire) {
            Err(())
        } else {
            out.sort_by_key(|(position, _)| *position);
            Ok(out)
        }
    })
}

/// Test-only batch minting for requests the shard driver cannot form
/// (member-carrying confirms): the caller owns the plans, the batch
/// borrows them, and no pidfd is attached (multi-request batches never
/// promote).
#[cfg(test)]
pub(crate) fn accepted_batch_for_test<'a, P>(
    plans: &'a [(u32, PreparedConfirmation<P>)],
) -> AcceptedBatch<'a> {
    AcceptedBatch {
        requests: plans
            .iter()
            .map(|(pid, plan)| AcceptedRequest {
                pid: *pid,
                ranges: &plan.ranges,
                entries: &plan.entries,
                pidfd: None,
                kind: AcceptedKind::Confirm,
                member: plan.member.as_ref(),
            })
            .collect(),
        token: std::sync::Arc::new(()),
    }
}

/// Only accepted charged preparations can mint these original-pin views.
pub(super) fn accepted_batch<'a, Io: ShardableIo>(
    prepared: &'a [(usize, Prepared<Io>)],
    sweep: &'a [(u32, Vec<MapEntry>)],
) -> (AcceptedBatch<'a>, Vec<usize>) {
    let mut requests = Vec::new();
    let mut positions = Vec::new();
    for (position, (at, prepared)) in prepared.iter().enumerate() {
        let request = match &prepared.state {
            PreparedState::Confirm { io, plan } => AcceptedRequest {
                pid: sweep[*at].0,
                ranges: &plan.ranges,
                entries: &plan.entries,
                pidfd: io.borrowed_pidfd(&plan.pin.pin),
                kind: AcceptedKind::Confirm,
                member: plan.member.as_ref(),
            },
            PreparedState::Idle { ranges, .. } => AcceptedRequest {
                pid: sweep[*at].0,
                ranges,
                entries: &sweep[*at].1,
                pidfd: None,
                kind: AcceptedKind::Idle,
                member: None,
            },
            _ => continue,
        };
        requests.push(request);
        positions.push(position);
    }
    (
        AcceptedBatch {
            requests,
            token: Arc::new(()),
        },
        positions,
    )
}
