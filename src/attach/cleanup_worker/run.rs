//! SPDX-License-Identifier: GPL-3.0-or-later
//! SPDX-FileCopyrightText: 2026 Denis Mingulov
//! split-from: src/attach/cleanup_worker.rs

use super::*;

pub(super) fn run_cleanup(
    rx: mpsc::Receiver<Command>,
    state: Arc<Mutex<WorkerState>>,
    closer: Arc<LinkCloser>,
    ready: mpsc::SyncSender<Result<(), String>>,
    pool_starter: PoolStarter,
    drop_fn: ShedDropFn,
) {
    let close_state = Arc::clone(&state);
    let operation: CloseOperation<DetailedClose> = Arc::new(move |item| {
        // Started, not settled. No shared counter lock spans native close.
        let mut counts = close_state.lock().unwrap();
        if let Some(attempted) = counts.attempted.checked_add(1) {
            counts.attempted = attempted;
        } else {
            counts.counts_invalid = true;
        }
        drop(counts);
        closer(&mut item.payload, item.producer)?;
        if item.payload.is_some() {
            return Err("closer returned success with native ownership still retained".into());
        }
        Ok(())
    });
    // The coordinator and its three helpers start eagerly, before the
    // post-setup shed: a spawn failure then refuses live batches with
    // the untouched fallback instead of quarantining transferred links.
    // The shed drops this thread and restarts the helpers eagerly, so
    // they inherit the shed set (per-thread `capset`).
    let mut pool = pool_starter(Arc::clone(&operation));
    let _ = ready.send(pool.as_ref().map(|_| ()).map_err(|error| error.clone()));
    if let Err(error) = &pool {
        let mut counts = state.lock().unwrap();
        counts.counts_invalid = true;
        counts.failures.push(error.clone());
        counts.pool_error = Some(error.clone());
    }
    for command in rx {
        match command {
            Command::Submit {
                links,
                batch,
                leases,
                retention,
            } => {
                let items: Vec<_> = links
                    .into_iter()
                    .map(|(payload, producer)| {
                        Arc::new(Mutex::new(DetailedClose {
                            payload: Some(payload),
                            producer,
                            batch: Arc::clone(&batch),
                            _leases: Arc::clone(&leases),
                            _retention: retention.clone(),
                        }))
                    })
                    .collect();
                let mut first = 0;
                while first < items.len() {
                    let rank = DetachOrder.rank(&items[first].lock().unwrap().producer);
                    let end = (first + 1..items.len())
                        .find(|index| {
                            DetachOrder.rank(&items[*index].lock().unwrap().producer) != rank
                        })
                        .unwrap_or(items.len());
                    for chunk in items[first..end].chunks(4) {
                        let results = match &mut pool {
                            Ok(pool) => pool.close_chunk(chunk),
                            Err(error) => chunk
                                .iter()
                                .map(|slot| CloseResult {
                                    slot: Arc::clone(slot),
                                    result: Err(error.clone()),
                                })
                                .collect(),
                        };
                        for result in results {
                            let item = result
                                .slot
                                .lock()
                                .unwrap_or_else(|error| error.into_inner());
                            let mut counts = state.lock().unwrap();
                            let mut batch = item.batch.lock().unwrap();
                            match result.result {
                                Ok(()) => {
                                    if let Some(released) = counts.released.checked_add(1) {
                                        counts.released = released;
                                    } else {
                                        counts.counts_invalid = true;
                                    }
                                    if let Some(released) = batch.released.checked_add(1) {
                                        batch.released = released;
                                    } else {
                                        batch.failed = true;
                                    }
                                }
                                Err(error) => {
                                    if let Some(uncertain) = counts.uncertain.checked_add(1) {
                                        counts.uncertain = uncertain;
                                    } else {
                                        counts.counts_invalid = true;
                                    }
                                    counts.failures.push(error);
                                    counts.quarantined.push(Arc::clone(&result.slot));
                                    batch.failed = true;
                                }
                            }
                        }
                    }
                    // Every close in this rank returned before the next rank.
                    first = end;
                }
            }
            Command::ReleaseRetained { retention, batch } => {
                let result = match Arc::try_unwrap(retention) {
                    Ok(mut owned) => {
                        #[cfg(test)]
                        if let Err(message) = owned.pause_release() {
                            state
                                .lock()
                                .unwrap()
                                .quarantined_retention
                                .push(Arc::new(owned));
                            finish_retained_release(&state, &batch, Err(message));
                            continue;
                        }
                        let _ = &mut owned;
                        // String/File/Arc destruction has no caller callbacks.
                        // Never acknowledge a panic as a successful release.
                        catch_unwind(AssertUnwindSafe(|| owned.release_on_worker()))
                            .map_err(|_| "retained owner destruction panicked".to_string())
                    }
                    Err(guard) => {
                        state.lock().unwrap().quarantined_retention.push(guard);
                        Err("retained owner release still has an unexpected guard alias".into())
                    }
                };
                finish_retained_release(&state, &batch, result);
            }
            Command::Shed { keep, done } => {
                // This thread only (`capset` pid 0). On success the old
                // helpers drop and restart eagerly, so they inherit the
                // shed set; a refused drop keeps the old pool. A failed
                // restart latches its error for live admission and
                // surfaces through `done`, quarantining nothing.
                match drop_fn(keep) {
                    Err(error) => {
                        let _ = done.send(Err(error));
                    }
                    Ok(()) => {
                        drop(std::mem::replace(
                            &mut pool,
                            Err("shed restart replaces this placeholder".to_string()),
                        ));
                        match pool_starter(Arc::clone(&operation)) {
                            Ok(restarted) => {
                                pool = Ok(restarted);
                                let _ = done.send(Ok(()));
                            }
                            Err(error) => {
                                {
                                    let mut counts = state.lock().unwrap();
                                    counts.pool_error = Some(error.clone());
                                    counts.failures.push(error.clone());
                                }
                                pool = Err(error.clone());
                                let _ = done.send(Err(std::io::Error::other(error)));
                            }
                        }
                    }
                }
            }
            Command::Shutdown => break,
        }
    }
    drop(pool);
    state.lock().unwrap().done = true;
}

pub(super) fn finish_retained_release(
    state: &Arc<Mutex<WorkerState>>,
    batch: &Arc<Mutex<BatchState>>,
    result: Result<(), String>,
) {
    let mut state = state.lock().unwrap();
    let mut batch = batch.lock().unwrap();
    match result {
        Ok(()) => batch.retention_pending = false,
        Err(message) => {
            batch.failed = true;
            state.failures.push(message);
        }
    }
    if let Some(pending) = state.retained_pending.checked_sub(1) {
        state.retained_pending = pending;
    } else {
        state.counts_invalid = true;
        batch.failed = true;
    }
}

/// The `Interrupted` payload carries the printed progress for tests;
/// production already printed it before returning.
pub(crate) enum CleanupExit {
    Completed(CleanupReceipt),
    #[cfg_attr(not(test), expect(dead_code, reason = "only the tests read it"))]
    Interrupted(CleanupProgress),
}

/// A link cleanup abandoned by a second stop signal (SG-I7): the report is
/// already published and the kernel finishes the remaining closes at
/// process exit. Returned up the stop path so destructors and
/// post-cleanup reporting still run; `main` maps it to exit 130.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct CleanupInterrupted;

impl std::fmt::Display for CleanupInterrupted {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        formatter.write_str(
            "link cleanup interrupted by a second stop signal; the kernel finishes the \
             remaining closes at exit",
        )
    }
}

impl std::error::Error for CleanupInterrupted {}

/// What a session does with a driven cleanup's exit: the completed
/// receipt's close failures, or the second-signal abandon as a typed
/// outcome for the caller to propagate.
pub(crate) fn settle_cleanup_exit(exit: CleanupExit) -> Result<Vec<String>, CleanupInterrupted> {
    match exit {
        CleanupExit::Completed(receipt) => Ok(receipt.failures),
        CleanupExit::Interrupted(_) => Err(CleanupInterrupted),
    }
}

/// The most one probe link costs to close where the kernel has no batched
/// uprobe detach: the slowest measured rate, rounded up. Nearly all of it
/// is the kernel waiting for its grace periods, and neither the processor
/// nor the clock tick alone tells how long that is: 14 ms on 6.9 and 55 ms
/// on 6.12, both x86-64 at 1000 Hz; 56 ms on 6.6 at 250 Hz; 83 ms on a
/// loaded 7.0; 108 ms and more on aarch64 6.12 at 250 Hz. So the lines that
/// use it promise "up to", and a fast host ends well before. Tests derive
/// worker-pending wall bounds from it; the value is a measurement, never a
/// budget to raise.
pub(crate) const SINGLE_LINK_CLOSE_MS: u64 = 120;

/// The terminal stop estimate prints only once it reaches this floor: a
/// shorter stop already reads as instant, and the line must not add
/// noise to it.
pub(super) const STOP_ESTIMATE_FLOOR_MS: u64 = 2000;

pub(super) fn write_progress_line(out: &mut dyn Write, progress: &CleanupProgress) {
    let _ = writeln!(
        out,
        "p11scope: cleanup {}/{} links released, {} s",
        progress.released,
        progress.total,
        progress.elapsed.as_secs(),
    );
}

/// The one-shot stop estimate line, shared by the blocking drive and
/// the poll path so the text cannot drift.
pub(super) fn write_stop_estimate_line(out: &mut dyn Write, singles: usize, estimate_secs: u64) {
    let _ = writeln!(
        out,
        "p11scope: closing {singles} probe links one at a time (no batched uprobe detach on this kernel); up to about {estimate_secs} s, progress follows",
    );
}

/// Poll-path detach progress printer: the one-shot estimate latch and
/// the last printed progress mark, keyed off the worker's own clock
/// so scripted clocks drive it in tests. Same text and cadence as
/// `drive_cleanup`; quiet without work.
#[derive(Default)]
pub(crate) struct DetachPollPrinter {
    pub(super) estimate_printed: bool,
    pub(super) last_progress_elapsed: Option<Duration>,
}

impl DetachPollPrinter {
    pub(crate) fn new() -> Self {
        Self::default()
    }

    /// Print the one-shot estimate (first pending poll, when above
    /// the floor) and the ~1/s progress line for a still-pending
    /// detach. Diagnostics: default stderr keeps the final
    /// completed/incomplete line only.
    pub(crate) fn poll_pending(
        &mut self,
        worker: &CleanupWorker,
        had_work: bool,
        out: &mut dyn Write,
        show_progress: bool,
    ) {
        if !had_work || !show_progress {
            return;
        }
        if !self.estimate_printed {
            self.estimate_printed = true;
            if let Some((singles, estimate_secs)) = worker.stop_estimate() {
                write_stop_estimate_line(out, singles, estimate_secs);
            }
        }
        let progress = worker.progress();
        let elapsed = progress.elapsed;
        if elapsed >= Duration::from_secs(1)
            && self
                .last_progress_elapsed
                .is_none_or(|last| elapsed >= last + Duration::from_secs(1))
        {
            self.last_progress_elapsed = Some(elapsed);
            write_progress_line(out, &progress);
        }
    }
}

/// First-pass poll: a fast session settles here instead of sleeping
/// the full printed cadence (10-50 ms keeps every capture's exit fast
/// without a busy spin).
pub(super) const FIRST_POLL_INTERVAL: Duration = Duration::from_millis(50);

/// Expiry re-check granularity inside one printed cadence: long
/// `poll_interval` sleeps are sliced so a stuck close still observes
/// cancellation within ~10 ms instead of after a full second. Printing
/// stays about once per `poll_interval`; only the sleep is sliced.
pub(super) const EXPIRY_POLL_SLICE: Duration = Duration::from_millis(10);

/// Sleep `total` in interruptible slices, returning early once the
/// worker settles or the expiry predicate fires. Completion still wins
/// at the top of the loop; this only shortens the sleep.
pub(super) fn sleep_interruptibly(
    total: Duration,
    worker: &CleanupWorker,
    second_signal: &impl Fn() -> bool,
) {
    let mut remaining = total;
    while remaining > Duration::ZERO {
        let nap = remaining.min(EXPIRY_POLL_SLICE);
        crate::clock::sleep(nap);
        remaining = remaining.saturating_sub(nap);
        if worker.is_done() || second_signal() {
            return;
        }
    }
}

/// Print a progress line about once per `poll_interval` until the worker
/// joins, then a final completed/incomplete line rendered from the join
/// receipt. When the submitted singles estimate at least 2 s of serial
/// closes, one estimate line prints up front, before any progress line.
/// The first pass polls without printing after a short sleep,
/// so a fast session exits in milliseconds instead of sleeping the full
/// cadence. Completion is checked before the second-signal predicate:
/// a signal that lands after the last close settles must not rewrite a
/// completed cleanup as incomplete. A second signal while closes are
/// still unsettled prints the progress and "cleanup incomplete" and
/// returns `Interrupted`; the caller exits and the kernel finishes the
/// remaining closes at exit. Sleeps are sliced so expiry is observed
/// within ~10 ms even under the 1 s production cadence.
/// Test handle: production drives through [`drive_cleanup_with_progress`].
#[cfg(test)]
pub(crate) fn drive_cleanup(
    worker: CleanupWorker,
    second_signal: impl Fn() -> bool,
    out: &mut dyn Write,
    poll_interval: Duration,
) -> CleanupExit {
    drive_cleanup_with_progress(worker, second_signal, out, poll_interval, true)
}

/// [`drive_cleanup`] with the progress and estimate lines gated:
/// default stderr keeps the final completed/incomplete line only,
/// and verbose text or the diagnostics switch restores the rest.
pub(crate) fn drive_cleanup_with_progress(
    mut worker: CleanupWorker,
    second_signal: impl Fn() -> bool,
    out: &mut dyn Write,
    poll_interval: Duration,
    show_progress: bool,
) -> CleanupExit {
    worker.begin_terminal();
    if show_progress && let Some((singles, estimate_secs)) = worker.stop_estimate() {
        write_stop_estimate_line(out, singles, estimate_secs);
    }
    let mut first_poll = true;
    loop {
        if worker.is_done() {
            let receipt = worker.join();
            if receipt.completed {
                let _ = writeln!(
                    out,
                    "p11scope: cleanup completed, {}/{} links released, {} s",
                    receipt.released,
                    receipt.total,
                    receipt.elapsed.as_secs(),
                );
            } else {
                let _ = writeln!(
                    out,
                    "p11scope: cleanup incomplete, {}/{} links released, {} uncertain, {} s",
                    receipt.released,
                    receipt.total,
                    receipt.uncertain,
                    receipt.elapsed.as_secs(),
                );
            }
            return CleanupExit::Completed(receipt);
        }
        if second_signal() {
            let progress = worker.progress();
            if show_progress {
                write_progress_line(out, &progress);
            }
            let _ = writeln!(out, "p11scope: cleanup incomplete");
            return CleanupExit::Interrupted(progress);
        }
        if first_poll {
            // A fast session is already settling: re-poll quickly without
            // printing rather than taxing every capture the full cadence.
            // Later passes print about once per `poll_interval`.
            first_poll = false;
            sleep_interruptibly(
                poll_interval.min(FIRST_POLL_INTERVAL),
                &worker,
                &second_signal,
            );
        } else {
            if show_progress {
                write_progress_line(out, &worker.progress());
            }
            sleep_interruptibly(poll_interval, &worker, &second_signal);
        }
    }
}
