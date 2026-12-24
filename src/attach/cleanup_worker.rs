//! SPDX-License-Identifier: GPL-3.0-or-later
//! SPDX-FileCopyrightText: 2026 Denis Mingulov <denis@mingulov.com>
//! Background link retirement and terminal cleanup (stop-gate Task 5).
//!
//! The session moves owned links out of Aya and submits tagged live batches
//! or terminal cleanup to its prestarted coordinator and three helpers. At
//! most four payloads close together within one [`DetachOrder`] rank; every
//! close returns before the next rank starts. Terminal cleanup drives/join waits and prints
//! progress; a second signal interrupts that wait (the kernel finishes the
//! remaining closes at process exit).

use std::fs::File;
use std::io::Write;
use std::os::fd::OwnedFd;
use std::panic::{AssertUnwindSafe, catch_unwind};
use std::sync::{Arc, Mutex, mpsc};
use std::time::Duration;

use aya::programs::links::FdLink;
use aya::programs::uprobe::UProbeLink;

use super::ProducerProgram;
use crate::semantics_edge::resources::ResourceLease;

pub(crate) use self::batches::*;
pub(crate) use self::close_pool::*;
pub(crate) use self::links::*;
pub use self::run::*;

mod batches;
mod close_pool;
mod links;
mod run;
mod submission;

const _: () = assert!(std::mem::size_of::<Command>() <= 96);

/// Pre-started background worker that closes submitted links in
/// [`DetachOrder`] while the foreground prints progress.
///
/// Dropping the worker never blocks: the thread is detached and keeps
/// closing in the background (at process exit the kernel finishes).
pub(crate) struct CleanupWorker {
    tx: mpsc::Sender<Command>,
    state: Arc<Mutex<WorkerState>>,
    clock: BoxClock,
    handle: Option<std::thread::JoinHandle<()>>,
    start_error: Option<String>,
    // Latched by the first try_join. Later submissions are refused with
    // their original owners; only the join receipt settles the worker.
    shutdown_sent: bool,
    // A failed submission remains owned. Never close its potentially blocking
    // native handles on the foreground thread, including on second SIGINT.
    unsubmitted: Mutex<Vec<SubmissionFailure>>,
}

impl CleanupWorker {
    /// Pre-start the worker with the production closer (drop detaches).
    pub(crate) fn pre_start() -> Self {
        let epoch = crate::clock::now();
        Self::pre_start_with(
            Box::new(|link, _| {
                drop(link.take());
                Ok(())
            }),
            Arc::new(move || crate::clock::elapsed(&epoch)),
        )
    }

    /// Test seam: injected closer and scripted clock. Production uses
    /// [`CleanupWorker::pre_start`].
    #[allow(dead_code)]
    pub(crate) fn pre_start_with(closer: BoxCloser, clock: BoxClock) -> Self {
        Self::pre_start_with_spawn(closer, clock, |task| {
            crate::threads::builder()
                .name("p11scope-cleanup".to_string())
                .spawn(task)
        })
    }

    pub(crate) fn pre_start_with_spawn(
        closer: BoxCloser,
        clock: BoxClock,
        spawn: impl FnOnce(Box<dyn FnOnce() + Send>) -> std::io::Result<std::thread::JoinHandle<()>>,
    ) -> Self {
        Self::pre_start_with_hooks(
            closer,
            clock,
            spawn,
            Arc::new(|operation| ClosePool::start(operation)),
            Arc::new(crate::caps::drop_to_keep),
        )
    }

    /// Test seam: injected closer-helper starter and shed drop alongside
    /// the worker-thread spawn. Production uses [`ClosePool::start`] and
    /// [`crate::caps::drop_to_keep`] through [`pre_start_with_spawn`].
    fn pre_start_with_hooks(
        closer: BoxCloser,
        clock: BoxClock,
        spawn: impl FnOnce(Box<dyn FnOnce() + Send>) -> std::io::Result<std::thread::JoinHandle<()>>,
        pool_starter: PoolStarter,
        drop_fn: ShedDropFn,
    ) -> Self {
        let state = Arc::new(Mutex::new(WorkerState::default()));
        let (tx, rx) = mpsc::channel::<Command>();
        let (ready_tx, ready_rx) = mpsc::sync_channel(1);
        let thread_state = Arc::clone(&state);
        let (handle, start_error) = match spawn(Box::new(move || {
            run_cleanup(
                rx,
                thread_state,
                Arc::from(closer),
                ready_tx,
                pool_starter,
                drop_fn,
            )
        })) {
            Ok(handle) => {
                let error = match ready_rx.recv() {
                    Ok(Ok(())) => None,
                    Ok(Err(error)) => Some(error),
                    Err(_) => Some("cleanup worker ended before closer readiness".into()),
                };
                (Some(handle), error)
            }
            Err(error) => (
                None,
                Some(format!("cleanup worker thread failed to start: {error}")),
            ),
        };
        Self {
            tx,
            state,
            clock,
            handle,
            start_error,
            shutdown_sent: false,
            unsubmitted: Mutex::new(Vec::new()),
        }
    }

    /// Test seam: a worker whose shed drop the caller injects (the
    /// post-setup shed test counts drops through it). Production pool
    /// starter, spawn and clock; only the drop is injected. Crate-visible
    /// so shed tests outside this module can use it without seeing the
    /// private closer-helper types.
    #[cfg(test)]
    pub(crate) fn pre_start_with_drop_fn(drop_fn: ShedDropFn) -> Self {
        Self::pre_start_with_hooks(
            Box::new(|_, _| Ok(())),
            Arc::new(|| Duration::ZERO),
            |task| {
                crate::threads::builder()
                    .name("p11scope-cleanup".to_string())
                    .spawn(task)
            },
            Arc::new(|operation| ClosePool::start(operation)),
            drop_fn,
        )
    }

    #[cfg(test)]
    pub(super) fn original_thread_id(&self) -> Option<std::thread::ThreadId> {
        self.handle.as_ref().map(|handle| handle.thread().id())
    }

    pub(super) fn identity(&self) -> CleanupWorkerIdentity {
        CleanupWorkerIdentity(Arc::clone(&self.state))
    }

    pub(crate) fn begin_terminal(&self) {
        self.state
            .lock()
            .unwrap()
            .terminal_started_at
            .get_or_insert_with(|| (self.clock)());
    }

    /// Drop the worker thread's capabilities to `keep` (the post-setup
    /// shed is per-thread, so the pre-spawned worker needs its own).
    /// Synchronous: returns the worker's `drop_to_keep` result. A dead
    /// worker has no capabilities to shed, so a broken channel reads Ok.
    pub(crate) fn shed_to(&self, keep: u64) -> std::io::Result<()> {
        let (done_tx, done_rx) = mpsc::sync_channel(1);
        if self
            .tx
            .send(Command::Shed {
                keep,
                done: done_tx,
            })
            .is_err()
        {
            return Ok(());
        }
        done_rx.recv().unwrap_or(Ok(()))
    }

    pub(crate) fn has_submissions(&self) -> bool {
        let state = self.state.lock().unwrap();
        state.total != 0 || state.transfer_failed != 0 || !state.failures.is_empty()
    }

    pub(crate) fn running(&self) -> bool {
        self.handle
            .as_ref()
            .is_some_and(|handle| !handle.is_finished())
    }

    pub(crate) fn note_failure(&self, message: String) {
        self.state.lock().unwrap().failures.push(message);
    }

    /// Record links that never reached the worker because the
    /// ownership transfer out of Aya failed. The join receipt folds
    /// the count into `uncertain` and reports incomplete. Kept
    /// separate from `uncertain` until join: completion counts settled
    /// worker closes only, and folding early would let a transfer
    /// failure mask an in-flight close.
    pub(crate) fn note_transfer_failed(&self, count: usize) {
        let mut state = self.state.lock().unwrap();
        if let Some(total) = state.transfer_failed.checked_add(count) {
            state.transfer_failed = total;
        } else {
            state.counts_invalid = true;
            state
                .failures
                .push("cleanup transfer-failure count overflow".into());
        }
    }

    /// One-shot terminal stop estimate over the submitted singles:
    /// the single count with its ceiling in seconds, or `None` while the
    /// estimate stays below the print floor.
    pub(crate) fn stop_estimate(&self) -> Option<(usize, u64)> {
        let singles = self.state.lock().unwrap().single_links;
        let ms = (singles as u64).saturating_mul(SINGLE_LINK_CLOSE_MS);
        if ms < STOP_ESTIMATE_FLOOR_MS {
            return None;
        }
        Some((singles, ms.div_ceil(1000)))
    }

    pub(crate) fn progress(&self) -> CleanupProgress {
        let state = self.state.lock().unwrap();
        let remaining = state.total.saturating_sub(state.attempted);
        let phase = if state.done {
            CleanupPhase::Done
        } else if state.total == 0 {
            CleanupPhase::Idle
        } else {
            CleanupPhase::Draining
        };
        let elapsed = state
            .terminal_started_at
            .map(|started| (self.clock)().saturating_sub(started))
            .unwrap_or(Duration::ZERO);
        CleanupProgress {
            total: state.total,
            attempted: state.attempted,
            released: state.released,
            uncertain: state.uncertain,
            remaining,
            phase,
            elapsed,
        }
    }

    /// True once every submitted link has settled (released or
    /// uncertain), or no worker thread is running. Started-but-unsettled
    /// closes do not count: the final close may still be running when the
    /// last attempt lands, and the drive must stay signal-responsive until
    /// it settles.
    fn is_done(&self) -> bool {
        if self
            .handle
            .as_ref()
            .is_none_or(std::thread::JoinHandle::is_finished)
        {
            return true;
        }
        let state = self.state.lock().unwrap();
        state.retained_pending == 0 && state.released.saturating_add(state.uncertain) >= state.total
    }

    /// Non-blocking reap: the first call starts terminal elapsed
    /// time and asks the worker to exit, then this reports pending
    /// until the worker thread has actually finished. Completion is
    /// decided only by the reaped thread, never by `is_done`.
    #[allow(dead_code)] // Awaiting its production caller: the non-consuming owned-detach poll.
    pub(crate) fn try_join(&mut self) -> Option<CleanupReceipt> {
        if !self.shutdown_sent {
            self.shutdown_sent = true;
            self.begin_terminal();
            let _ = self.tx.send(Command::Shutdown);
        }
        if self
            .handle
            .as_ref()
            .is_some_and(|handle| !handle.is_finished())
        {
            return None;
        }
        Some(self.join())
    }

    /// Reaps the worker thread and reports what settled. The receipt
    /// carries the final counts, so the drive renders the final line
    /// from it instead of a progress snapshot. The start-error path
    /// settles otherwise-unstarted links here.
    pub(crate) fn join(&mut self) -> CleanupReceipt {
        self.begin_terminal();
        let _ = self.tx.send(Command::Shutdown);
        let mut thread_failed = false;
        if let Some(handle) = self.handle.take() {
            thread_failed = handle.join().is_err();
        }
        let mut state = self.state.lock().unwrap();
        if let Some(error) = &self.start_error {
            state.failures.push(error.clone());
        }
        if thread_failed {
            state
                .failures
                .push("cleanup worker terminated before successful settlement".into());
        }
        let settled = state.released.checked_add(state.uncertain);
        let missing = settled.and_then(|settled| state.total.checked_sub(settled));
        if let Some(missing) = missing {
            state.uncertain += missing;
            if missing != 0 {
                state
                    .failures
                    .push("cleanup worker ended with unsettled native ownership".into());
            }
        } else {
            state.counts_invalid = true;
        }
        let uncertain = state.uncertain.checked_add(state.transfer_failed);
        state.counts_invalid |= uncertain.is_none();
        if state.counts_invalid {
            state
                .failures
                .push("cleanup link accounting is uncertain".into());
        }
        state.done = true;
        let elapsed = state
            .terminal_started_at
            .map(|started| (self.clock)().saturating_sub(started))
            .unwrap_or(Duration::ZERO);
        CleanupReceipt {
            completed: state.failures.is_empty()
                && state.transfer_failed == 0
                && !state.counts_invalid
                && state.released == state.total
                && state.retained_pending == 0,
            released: state.released,
            total: state.total,
            uncertain: uncertain.unwrap_or(usize::MAX),
            elapsed,
            failures: std::mem::take(&mut state.failures),
        }
    }
}

impl Drop for CleanupWorker {
    fn drop(&mut self) {
        // The channel has refused these already-transferred handles. Its
        // receipt reports them uncertain, and no replacement can pass their
        // Session quarantine. Abandon only at worker destruction: closing here
        // could block stop/second SIGINT. The kernel closes them at process exit.
        let links = std::mem::take(
            self.unsubmitted
                .get_mut()
                .unwrap_or_else(|error| error.into_inner()),
        );
        if !links.is_empty() {
            std::mem::forget(links);
        }
    }
}

#[cfg(test)]
mod tests;

#[cfg(test)]
#[path = "cleanup_worker_live_tests.rs"]
mod live_tests;

#[cfg(test)]
#[path = "cleanup_worker_concurrency_tests.rs"]
pub(crate) mod concurrency_tests;
