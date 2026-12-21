//! SPDX-License-Identifier: GPL-3.0-or-later
//! SPDX-FileCopyrightText: 2026 Denis Mingulov <denis@mingulov.com>
//! split-from: src/attach/cleanup_worker.rs

use super::*;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum BatchStatus {
    Pending,
    Released,
    Failed,
}

#[derive(Clone)]
pub(crate) struct BatchTicket {
    pub(super) owner: Arc<Mutex<WorkerState>>,
    pub(super) state: Arc<Mutex<BatchState>>,
}

pub(super) struct BatchState {
    pub(super) total: usize,
    pub(super) released: usize,
    pub(super) failed: bool,
    pub(super) retention_pending: bool,
    pub(super) _leases: FileLeases,
    pub(super) _retention: Option<Arc<CollectedCleanupRetention>>,
}

impl std::fmt::Debug for BatchTicket {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        formatter.write_str("BatchTicket(<owned cleanup>)")
    }
}

impl BatchTicket {
    pub(crate) fn status(&self) -> BatchStatus {
        let Ok(state) = self.state.lock() else {
            return BatchStatus::Failed;
        };
        if state.failed {
            BatchStatus::Failed
        } else if !state.retention_pending && state.released == state.total {
            BatchStatus::Released
        } else {
            BatchStatus::Pending
        }
    }

    pub(crate) fn belongs_to(&self, worker: &CleanupWorker) -> bool {
        Arc::ptr_eq(&self.owner, &worker.state)
    }

    /// Total links submitted in this batch (test seam for the
    /// freed-slot wall bound: link count times close cost). A poisoned
    /// batch reports zero, so the bound falls back to its floor.
    #[cfg(test)]
    pub(crate) fn link_total_for_test(&self) -> usize {
        self.state.lock().map(|state| state.total).unwrap_or(0)
    }
}

pub(crate) struct SubmissionFailure {
    pub(crate) message: String,
    pub(crate) links: FailedNativeLinks,
    // Legacy failure callers may move/drop links separately as before.
    pub(super) _leases: FileLeases,
}

pub(crate) struct FailedNativeLinks {
    pub(super) links: Vec<(OwnedLink, ProducerProgram)>,
    pub(super) retention: Option<Arc<CollectedCleanupRetention>>,
    pub(super) leases: Option<FileLeases>,
}

impl std::ops::Deref for FailedNativeLinks {
    type Target = [(OwnedLink, ProducerProgram)];
    fn deref(&self) -> &Self::Target {
        &self.links
    }
}

impl Drop for FailedNativeLinks {
    fn drop(&mut self) {
        if self.retention.is_some() {
            std::mem::forget((
                std::mem::take(&mut self.links),
                self.retention.take(),
                self.leases.take(),
            ));
        }
    }
}

impl SubmissionFailure {
    pub(super) fn new(
        message: String,
        links: Vec<(OwnedLink, ProducerProgram)>,
        leases: FileLeases,
        retention: Option<Arc<CollectedCleanupRetention>>,
    ) -> Self {
        Self {
            message,
            links: FailedNativeLinks {
                links,
                leases: retention.as_ref().map(|_| Arc::clone(&leases)),
                retention,
            },
            _leases: leases,
        }
    }
}

impl std::fmt::Debug for SubmissionFailure {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        formatter
            .debug_struct("SubmissionFailure")
            .field("message", &self.message)
            .field("owned_links", &self.links.len())
            .finish()
    }
}

pub(super) enum Command {
    Submit {
        links: Vec<(OwnedLink, ProducerProgram)>,
        batch: Arc<Mutex<BatchState>>,
        leases: FileLeases,
        retention: Option<Arc<CollectedCleanupRetention>>,
    },
    ReleaseRetained {
        retention: Arc<CollectedCleanupRetention>,
        batch: Arc<Mutex<BatchState>>,
    },
    Shed {
        keep: u64,
        done: mpsc::SyncSender<std::io::Result<()>>,
    },
    Shutdown,
}

#[derive(Default)]
pub(super) struct WorkerState {
    pub(super) total: usize,
    /// Submitted single (non-Multi) links, counted once per batch in
    /// `submit_batch`. Advisory only: the terminal stop estimate reads
    /// it once at drive start; completion accounting never uses it.
    pub(super) single_links: usize,
    pub(super) attempted: usize,
    pub(super) released: usize,
    pub(super) uncertain: usize,
    pub(super) transfer_failed: usize,
    pub(super) failures: Vec<String>,
    pub(super) terminal_started_at: Option<Duration>,
    pub(super) counts_invalid: bool,
    pub(super) done: bool,
    pub(super) quarantined: Vec<CloseSlot<DetailedClose>>,
    pub(super) retained_pending: usize,
    pub(super) quarantined_retention: Vec<Arc<CollectedCleanupRetention>>,
    /// Latched closer-pool start or shed-restart failure. Live admission
    /// refuses with it, so the session keeps its untouched fallback
    /// instead of transferring links into a broken pool.
    pub(super) pool_error: Option<String>,
}

pub(super) struct DetailedClose {
    pub(super) payload: Option<OwnedLink>,
    pub(super) producer: ProducerProgram,
    pub(super) batch: Arc<Mutex<BatchState>>,
    // Always after payload: inner Multi/Probe destructors retain actual files.
    pub(super) _leases: FileLeases,
    pub(super) _retention: Option<Arc<CollectedCleanupRetention>>,
}

impl Drop for DetailedClose {
    fn drop(&mut self) {
        if let Some(payload) = self.payload.take() {
            // An uncertain slot is not a foreground close opportunity. Keep
            // its entire remaining Multi/legacy payload and original files
            // for process exit, also if the coordinator unexpectedly unwinds.
            std::mem::forget((payload, Arc::clone(&self._leases), self._retention.clone()));
        }
    }
}

impl Drop for WorkerState {
    fn drop(&mut self) {
        // Failed residual native handles cannot close on a foreground ticket
        // drop. Their complete owning slots, including files, await exit.
        std::mem::forget(std::mem::take(&mut self.quarantined));
        std::mem::forget(std::mem::take(&mut self.quarantined_retention));
    }
}

/// How the worker thread starts its three closer helpers: production
/// spawns threads, tests inject failures. One starter serves both the
/// eager start and the shed restart, so both paths share the latch.
pub(super) type PoolStarter = Arc<
    dyn Fn(CloseOperation<DetailedClose>) -> Result<ClosePool<DetailedClose>, String> + Send + Sync,
>;

/// How the worker thread drops its own capabilities on `Shed`:
/// production calls `caps::drop_to_keep`, tests record the thread and
/// the mask.
pub(crate) type ShedDropFn = Arc<dyn Fn(u64) -> std::io::Result<()> + Send + Sync>;
