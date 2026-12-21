//! SPDX-License-Identifier: GPL-3.0-or-later
//! SPDX-FileCopyrightText: 2026 Denis Mingulov <denis@mingulov.com>
//! split-from: src/inventory/pass.rs

use super::*;

/// Release pass-transient heap pages back to the kernel after a classic
/// inventory pass or a profile frame publishes. A `--system` pass pins
/// hundreds of module files and buffers the match; glibc otherwise
/// retains the freed peak (about 200 MiB here) for the rest of the run,
/// leaving the soak's 256 MiB bound no margin under load. A hint only:
/// it never frees live state. It costs ~0.4 ms per pass or frame once
/// steady (first call ~45 ms on a 210 MiB fragmented heap;
/// v060-manifest-soak-bounds round 2) — far under the ~2-4 s pass period
/// and the 1 s default profile frame; on the profile path itself the trim
/// measures p50 ~0.2 ms steady (first frame ~5 ms; 27 frames, debug
/// observer, v070-soak-leak round 2), 0.02% of a 1 s frame. At
/// `--drain-interval-ms` below ~100 ms each trim finds proportionally
/// less (p50 ~0.15 ms over 1576 frames at a 5 ms drain) and stays a small
/// fraction of the frame's own pin/snapshot/render work.
///
/// glibc only: musl provides no `malloc_trim` at all (absent from musl
/// 1.2.5 and from rustc's self-contained musl libc, so an unconditional
/// call would not link the static release observer), and the call is
/// compiled out on non-glibc targets. The static musl release observer
/// therefore keeps its allocator's default retention; three Fedora
/// 1800 s release soaks hold RSS flat at ~80 MB peak (round 2),
/// bounded without the trim.
pub(crate) fn reclaim_pass_heap() {
    #[cfg(test)]
    RECLAIM_PASS_HEAP_CALLS.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
    trim_pass_heap();
}

/// The trim half of [`reclaim_pass_heap`], for sites that are not a
/// pass publication boundary (no test counter).
pub(crate) fn trim_pass_heap() {
    // SAFETY: malloc_trim takes a pad length and releases free top pages;
    // it is thread-safe, takes no pointers, and cannot free live state.
    #[cfg(target_env = "gnu")]
    unsafe {
        libc::malloc_trim(0);
    }
}

/// One owned pass transient awaiting its drop on the reclaim worker.
pub(in crate::inventory) type ReclaimItem = Box<dyn Send>;

/// Handoffs the reclaim worker may queue behind the one it is
/// dropping. A pass hands at most two transients (the catalog and the
/// lowering), and a healthy drop finishes in milliseconds, so a full
/// queue means the worker is stuck (a close blocked on a wedged FUSE
/// daemon): the next value stays in custody instead of waiting.
pub(in crate::inventory) const RECLAIM_QUEUE_DEPTH: usize = 2;

/// Typed counts of the pass-heap reclaim (D3). `worker_busy` counts
/// the services that found the worker busy (monotonic, saturating);
/// `held` is the custody waiting now for the next pass's handoff;
/// `handed` counts values the worker took; `unavailable` counts the
/// services that retained custody because no worker was running
/// (spawn failed); the next pass retries the spawn. No value is
/// ever dropped on the calling thread.
#[derive(Debug, Default, Clone, Copy, PartialEq, Eq)]
pub(crate) struct ReclaimCounts {
    pub(crate) worker_busy: u64,
    pub(crate) held: usize,
    pub(crate) handed: u64,
    pub(crate) unavailable: u64,
}

pub(in crate::inventory) enum ReclaimWorker {
    NotStarted,
    Running(std::sync::mpsc::SyncSender<ReclaimItem>),
}

/// Pass-heap reclaim off the main loop (D3): one long-lived worker
/// thread, fed through a bounded channel, drops pass transients that
/// were allocated on the collector thread, so freeing them never
/// leaves their pages on the main thread's heap. The caller never
/// waits for the worker: a full queue keeps the value in this
/// custody, counts `worker_busy`, and the next pass hands it again,
/// so the main loop keeps servicing the rings even when a close in
/// the drop blocks (a pinned module fd on a stopped FUSE daemon).
/// The worker is long-lived, so unlike the old per-pass worker it
/// keeps its tcache across passes, and the pass trim
/// ([`trim_pass_heap`]) stays at the publication seam where it can
/// run before the worker has finished dropping: freed pages then
/// come back one pass late. This only affects glibc builds; the
/// static musl release compiles the trim out.
pub(crate) struct PassReclaim {
    pub(in crate::inventory) worker: ReclaimWorker,
    // Behind a mutex only so the owner stays `Sync` (the values are
    // `Send` alone); every access is `get_mut`, never a lock wait.
    pub(in crate::inventory) custody: std::sync::Mutex<std::collections::VecDeque<ReclaimItem>>,
    pub(in crate::inventory) counts: ReclaimCounts,
    /// Handed values the worker finished dropping (FD-census tests
    /// wait for this to catch up with `handed`; production never
    /// waits).
    pub(in crate::inventory) completed: std::sync::Arc<std::sync::atomic::AtomicU64>,
    /// Fault injection (tests only): the next N worker-spawn
    /// attempts fail, so twins can prove the no-worker path
    /// retains custody instead of dropping inline.
    #[cfg(test)]
    pub(in crate::inventory) spawn_failures_remaining: u32,
}

impl Default for PassReclaim {
    fn default() -> Self {
        Self::new()
    }
}

impl PassReclaim {
    pub(crate) fn new() -> Self {
        Self {
            worker: ReclaimWorker::NotStarted,
            custody: std::sync::Mutex::new(std::collections::VecDeque::new()),
            counts: ReclaimCounts::default(),
            completed: std::sync::Arc::new(std::sync::atomic::AtomicU64::new(0)),
            #[cfg(test)]
            spawn_failures_remaining: 0,
        }
    }

    /// Tests only: fail the next `n` worker-spawn attempts.
    #[cfg(test)]
    pub(in crate::inventory) fn fail_next_spawns(&mut self, n: u32) {
        self.spawn_failures_remaining = self.spawn_failures_remaining.saturating_add(n);
    }

    /// Tests only: pose a stalled reclaim (one held value, no running
    /// worker) so twins can prove the terminal stall disclosure
    /// exactly. Deterministic: the injected spawn failure keeps the
    /// worker unstarted, so no thread starts and no custody drains.
    #[cfg(test)]
    pub(crate) fn pose_stall_for_test(&mut self) {
        self.fail_next_spawns(1);
        self.hand_off(0u8);
    }

    /// Tests only: consume one injected spawn failure.
    pub(in crate::inventory) fn injected_spawn_failure(&mut self) -> bool {
        #[cfg(test)]
        if self.spawn_failures_remaining > 0 {
            self.spawn_failures_remaining -= 1;
            return true;
        }
        false
    }

    /// Hand `value` to the reclaim worker without waiting. Earlier
    /// custody goes first; a busy worker, or no running worker at
    /// all, keeps the rest here for the next pass.
    pub(crate) fn hand_off<T: Send + 'static>(&mut self, value: T) {
        self.custody_mut().push_back(Box::new(value));
        self.service();
    }

    pub(in crate::inventory) fn custody_mut(
        &mut self,
    ) -> &mut std::collections::VecDeque<ReclaimItem> {
        self.custody
            .get_mut()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
    }

    /// Retry the custody: one non-blocking handoff attempt per held
    /// value, in order, stopping at the first refusal (counted
    /// once). When no worker is running, the values stay in
    /// custody: dropping them here could close file descriptors on
    /// the calling thread.
    pub(crate) fn service(&mut self) {
        let mut pending = std::mem::take(self.custody_mut());
        while let Some(item) = pending.pop_front() {
            let Some(sender) = self.sender() else {
                // No worker is running (spawn failed): retain the
                // value and the rest, count the stall once, and let
                // the next pass retry the spawn. Nothing drops here:
                // these values can close file descriptors, and a
                // blocked close must not stop the calling thread.
                pending.push_front(item);
                self.counts.unavailable = self.counts.unavailable.saturating_add(1);
                break;
            };
            match sender.try_send(item) {
                Ok(()) => self.counts.handed = self.counts.handed.saturating_add(1),
                Err(std::sync::mpsc::TrySendError::Full(item)) => {
                    pending.push_front(item);
                    self.counts.worker_busy = self.counts.worker_busy.saturating_add(1);
                    break;
                }
                Err(std::sync::mpsc::TrySendError::Disconnected(item)) => {
                    // Defensive; unreachable while the sender is owned
                    // here (the worker survives panicking drops). If
                    // it ever fires, retain the value and respawn on
                    // the next service instead of dropping inline.
                    self.worker = ReclaimWorker::NotStarted;
                    pending.push_front(item);
                    break;
                }
            }
        }
        self.counts.held = pending.len();
        *self.custody_mut() = pending;
    }

    /// Typed reclaim counts: the terminal stall disclosure reads
    /// them in production, and the twins assert the busy path through
    /// them.
    pub(crate) fn counts(&self) -> ReclaimCounts {
        self.counts
    }

    /// Test quiescence for FD-census tests: the worker drops
    /// handed values asynchronously, so a census right after a pass
    /// races it. Drive the custody and wait until every handed value
    /// has dropped. False on timeout (a stuck worker). Production
    /// never waits.
    #[cfg(test)]
    pub(crate) fn wait_reclaim_idle(&mut self, timeout: std::time::Duration) -> bool {
        let end = std::time::Instant::now() + timeout;
        loop {
            if self.counts.held > 0 {
                self.service();
            }
            if self.counts.held == 0
                && self.completed.load(std::sync::atomic::Ordering::SeqCst) == self.counts.handed
            {
                return true;
            }
            if std::time::Instant::now() >= end {
                return false;
            }
            std::thread::sleep(std::time::Duration::from_millis(1));
        }
    }

    pub(in crate::inventory) fn sender(
        &mut self,
    ) -> Option<&std::sync::mpsc::SyncSender<ReclaimItem>> {
        if matches!(self.worker, ReclaimWorker::NotStarted) && !self.injected_spawn_failure() {
            let (sender, receiver) =
                std::sync::mpsc::sync_channel::<ReclaimItem>(RECLAIM_QUEUE_DEPTH);
            let completed = std::sync::Arc::clone(&self.completed);
            self.worker = match std::thread::Builder::new()
                .name("p11scope-reclaim".into())
                .spawn(move || reclaim_worker(&receiver, &completed))
            {
                // Detached: the handle is never joined. The worker
                // exits once every sender is gone and its queue is
                // empty.
                Ok(_detached) => ReclaimWorker::Running(sender),
                // No latch: the worker stays NotStarted, so the next
                // service retries the spawn.
                Err(_) => ReclaimWorker::NotStarted,
            };
        }
        match &self.worker {
            ReclaimWorker::Running(sender) => Some(sender),
            ReclaimWorker::NotStarted => None,
        }
    }
}

impl Drop for PassReclaim {
    fn drop(&mut self) {
        self.service();
        if self.custody_mut().is_empty() {
            return;
        }
        // The worker is still busy at teardown: the remainder never
        // drops here (that is the close the worker is stuck behind).
        // A detached one-shot thread takes it; failing that, the
        // process keeps it until exit.
        let rest = std::mem::take(self.custody_mut());
        let slot = std::sync::Arc::new(std::sync::Mutex::new(Some(rest)));
        let worker_slot = std::sync::Arc::clone(&slot);
        let spawned = std::thread::Builder::new()
            .name("p11scope-reclaim-exit".into())
            .spawn(move || {
                if let Ok(mut guard) = worker_slot.lock() {
                    drop(guard.take());
                }
            });
        if spawned.is_err()
            && let Ok(mut guard) = slot.lock()
            && let Some(rest) = guard.take()
        {
            ExitRetention::hold(rest);
        }
    }
}

/// The reclaim worker's loop: one drop per received value. A panicking
/// drop is reported and the loop continues, so the worker outlives it.
/// Every attempt counts as completed once the value is gone.
pub(in crate::inventory) fn reclaim_worker(
    receiver: &std::sync::mpsc::Receiver<ReclaimItem>,
    completed: &std::sync::atomic::AtomicU64,
) {
    while let Ok(item) = receiver.recv() {
        let dropped = std::panic::catch_unwind(std::panic::AssertUnwindSafe(move || drop(item)));
        if dropped.is_err() {
            let _ = crate::sink::try_stderr_line(
                "p11scope: pass-heap reclaim drop panicked; the worker continues",
            );
        }
        completed.fetch_add(1, std::sync::atomic::Ordering::SeqCst);
    }
}
