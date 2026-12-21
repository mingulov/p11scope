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

/// A link value moved out of Aya by ownership transfer (`take_link` plus
/// `into_fd_links()` where supported, or the intact legacy owning probe;
/// the existing fds for multi group links).
/// Detach is drop: closing the last fd detaches the kernel link. The
/// payloads are never inspected, only closed.
#[allow(dead_code)]
pub(crate) enum OwnedLink {
    Fd(FdLink),
    Multi(Vec<OwnedFd>),
    /// Aya's owning legacy perf representation; moved intact, never reopened.
    Probe(UProbeLink),
    /// Payload closes before its counter ownership guard. The entire value
    /// travels through submission failure, quarantine and explicit abandon.
    Counter {
        link: Box<OwnedLink>,
        _keepalive: Arc<super::counter_banks::CounterKeepalive>,
    },
    /// Test-only single (non-Multi) link. Aya exposes no public `FdLink`
    /// or `UProbeLink` constructor, so tests needing serial-close singles
    /// use this stand-in; it counts as single and closes as a no-op.
    #[cfg(test)]
    TestSingle,
}

impl OwnedLink {
    pub(crate) fn retain_counter(
        self,
        keepalive: Arc<super::counter_banks::CounterKeepalive>,
    ) -> Self {
        Self::Counter {
            link: Box::new(self),
            _keepalive: keepalive,
        }
    }

    /// Whether this payload closes as one serial link on the stop path.
    /// `Fd`/`Probe` singles each serialize a perf-event close on kernels
    /// without batched uprobe detach; `Multi` groups close fast. Counter
    /// wrappers carry no close of their own, so they defer to the link.
    fn is_single(&self) -> bool {
        match self {
            OwnedLink::Fd(_) | OwnedLink::Probe(_) => true,
            OwnedLink::Multi(_) => false,
            OwnedLink::Counter { link, .. } => link.is_single(),
            #[cfg(test)]
            OwnedLink::TestSingle => true,
        }
    }
}

/// Singles among one submitted batch, counted once at submit; the close
/// path never re-inspects link variants.
fn count_single_links(links: &[(OwnedLink, ProducerProgram)]) -> usize {
    links.iter().filter(|(link, _)| link.is_single()).count()
}

/// The existing producer detach order from `detach_selected_with` as data:
/// entries, then `task_newtask`, then `p11_return`, then dynamic/export,
/// then raw exec/exit and the instance continuity hooks last.
#[derive(Debug, Clone, Copy, Default)]
pub(crate) struct DetachOrder;

impl DetachOrder {
    /// Lower ranks close first. Mirrors `detach_selected_with` exactly.
    pub(crate) fn rank(&self, producer: &ProducerProgram) -> u8 {
        const EARLY: &[(ProducerProgram, u8)] = &[
            (ProducerProgram::UProbe("p11_entry"), 0),
            (ProducerProgram::UProbe("p11_counter_bank_entry"), 0),
            (ProducerProgram::UProbe("p11_entry_ia32"), 1),
            (ProducerProgram::UProbe("p11_entry_template"), 2),
            (ProducerProgram::UProbe("p11_entry_template_types"), 3),
            (ProducerProgram::UProbe("p11_entry_template_pair"), 4),
            (ProducerProgram::BtfTracePoint("task_newtask"), 5),
            (ProducerProgram::UProbe("p11_return"), 6),
            (ProducerProgram::UProbe("p11_counter_bank_return"), 6),
        ];
        if let Some((_, rank)) = EARLY.iter().find(|(named, _)| named == producer) {
            return *rank;
        }
        match producer {
            ProducerProgram::RawTracePoint(_) => 8,
            ProducerProgram::InstanceHook(_) => 9,
            _ => 7,
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum CleanupPhase {
    Idle,
    Draining,
    Done,
}

/// The plan names every field; `drive_cleanup` renders a subset per
/// line while tests pin the rest.
#[derive(Debug, Clone)]
#[allow(dead_code)]
pub(crate) struct CleanupProgress {
    pub total: usize,
    pub attempted: usize,
    pub released: usize,
    pub uncertain: usize,
    pub remaining: usize,
    pub phase: CleanupPhase,
    pub elapsed: Duration,
}

/// What settled once the worker thread is reaped. The final line is
/// derived from these counts, never from a progress snapshot: a
/// snapshot taken while a close is still in flight would skew the
/// released count. `uncertain` folds in links whose ownership
/// transfer out of Aya failed (see
/// [`CleanupWorker::note_transfer_failed`]), so a known transfer
/// failure can never print an unqualified "completed".
#[derive(Debug)]
pub(crate) struct CleanupReceipt {
    pub completed: bool,
    pub released: usize,
    pub total: usize,
    pub uncertain: usize,
    pub elapsed: Duration,
    pub failures: Vec<String>,
}

type LinkCloser =
    dyn Fn(&mut Option<OwnedLink>, ProducerProgram) -> Result<(), String> + Send + Sync;
pub(crate) type BoxCloser = Box<LinkCloser>;
type BoxClock = Arc<dyn Fn() -> Duration + Send + Sync>;

/// Legacy functional fixtures intentionally serialize their mutable leaf.
/// Production and concurrency/lifetime controls use BoxCloser directly.
#[cfg(test)]
pub(crate) fn legacy_test_closer(
    closer: Box<dyn FnMut(OwnedLink, ProducerProgram) -> Result<(), String> + Send>,
) -> BoxCloser {
    let closer = Mutex::new(closer);
    Box::new(move |payload, producer| {
        let owned = payload.take().ok_or("legacy fixture payload missing")?;
        closer.lock().unwrap_or_else(|error| error.into_inner())(owned, producer)
    })
}

pub(crate) type FileLeases = Arc<Vec<Arc<File>>>;

/// Collected retirement keeps its cursor backing and provider shares paid
/// through queued closes, failed submissions and uncertain native ownership.
/// Only the original cursor releases one provider share after all its batches
/// actually return. An abandoned cursor deliberately retains this guard.
struct RetainedOwners {
    targets: Vec<super::RetainedStaticTarget>,
    stamps: Vec<super::pid_continuity::PairStamp>,
    files: Vec<Arc<File>>,
}

#[cfg(test)]
type RetainedReleaseObserver = (mpsc::Sender<std::thread::ThreadId>, mpsc::Receiver<()>);

pub(super) struct CollectedCleanupRetention {
    owners: Mutex<RetainedOwners>,
    storage: Option<ResourceLease>,
    #[cfg(test)]
    release_observer: Mutex<Option<RetainedReleaseObserver>>,
}

impl CollectedCleanupRetention {
    pub(super) fn new(storage: ResourceLease, providers: usize) -> Arc<Self> {
        Arc::new(Self {
            owners: Mutex::new(RetainedOwners {
                targets: Vec::with_capacity(providers),
                stamps: Vec::with_capacity(providers),
                files: Vec::with_capacity(providers),
            }),
            storage: Some(storage),
            #[cfg(test)]
            release_observer: Mutex::new(None),
        })
    }

    pub(super) fn retain_file(&self, file: Arc<File>) {
        let mut owners = self
            .owners
            .lock()
            .unwrap_or_else(|error| error.into_inner());
        assert!(owners.files.len() < owners.files.capacity());
        owners.files.push(file);
    }

    pub(super) fn retain_target(&self, target: super::RetainedStaticTarget) {
        let mut owners = self
            .owners
            .lock()
            .unwrap_or_else(|error| error.into_inner());
        assert!(owners.targets.len() < owners.targets.capacity());
        owners.targets.push(target);
    }

    pub(super) fn retain_stamp(&self, stamp: super::pid_continuity::PairStamp) {
        let mut owners = self
            .owners
            .lock()
            .unwrap_or_else(|error| error.into_inner());
        assert!(owners.stamps.len() < owners.stamps.capacity());
        owners.stamps.push(stamp);
    }

    #[cfg(test)]
    pub(super) fn observe_release(
        &self,
        entered: mpsc::Sender<std::thread::ThreadId>,
        resume: mpsc::Receiver<()>,
    ) {
        *self.release_observer.lock().unwrap() = Some((entered, resume));
    }

    #[cfg(test)]
    fn pause_release(&mut self) -> Result<(), String> {
        if let Some((entered, resume)) = self.release_observer.get_mut().unwrap().take() {
            entered
                .send(std::thread::current().id())
                .map_err(|_| "release observer ended")?;
            resume
                .recv_timeout(Duration::from_secs(2))
                .map_err(|_| "retained release observer deadline")?;
        }
        Ok(())
    }

    fn release_on_worker(mut self) {
        let storage = self.storage.take();
        // The actual nested strings/export slice/final File and their vector
        // backing drop here on the original coordinator. Refund comes last.
        drop(self);
        drop(storage);
    }
}

#[derive(Clone)]
pub(super) struct CleanupWorkerIdentity(Arc<Mutex<WorkerState>>);

impl CleanupWorkerIdentity {
    pub(super) fn belongs_to(&self, worker: &CleanupWorker) -> bool {
        Arc::ptr_eq(&self.0, &worker.state)
    }
}

/// Pinned host layouts, including old/new payload vectors, batch/close-slot
/// Arcs, helper result vectors and queued command blocks. Native payload deep
/// backing and provider/cursor arrays are added by the preparing carrier.
/// std's unbounded MPSC uses 31 command slots per block; 4096 dominates one
/// block for this fixed Command layout and its atomic/link headers.
pub(super) fn collected_allocation_charge(payloads: usize, batches: usize) -> Option<usize> {
    let slot = std::mem::size_of::<Mutex<DetailedClose>>() + 16 + 32;
    let result = std::mem::size_of::<CloseResult<DetailedClose>>();
    let payload = std::mem::size_of::<(OwnedLink, ProducerProgram)>();
    let batch = std::mem::size_of::<Mutex<BatchState>>() + 16 + 32;
    // A stopped channel can retain one failure per chunk. Include old/new
    // failure and diagnostic holder vectors plus fixed native admission text.
    let failure =
        2 * std::mem::size_of::<SubmissionFailure>() + 2 * std::mem::size_of::<String>() + 512;
    // One additional typed retained-owner release command follows the FD batches.
    let command_blocks = batches
        .checked_add(1)?
        .checked_add(30)?
        .checked_div(31)?
        .checked_add(1)?;
    let per_payload = slot
        .checked_add(result.checked_mul(6)?)?
        .checked_add(payload.checked_mul(2)?)?;
    payloads
        .checked_mul(per_payload)?
        .checked_add(batches.checked_mul(batch.checked_add(failure)?.checked_add(64)?)?)?
        .checked_add(command_blocks.checked_mul(4096)?)?
        .checked_add(std::mem::size_of::<CollectedCleanupRetention>() + 16 + 32 + 4096)
}
pub(super) fn collected_release_ticket_charge() -> usize {
    std::mem::size_of::<Mutex<BatchState>>() + 16 + 32
}
const _: () = assert!(std::mem::size_of::<Command>() <= 96);
pub(crate) type CloseSlot<T> = Arc<Mutex<T>>;
type CloseOperation<T> = Arc<dyn Fn(&mut T) -> Result<(), String> + Send + Sync>;
type CloseTask = Box<dyn FnOnce() + Send>;

pub(crate) struct CloseResult<T> {
    pub(crate) slot: CloseSlot<T>,
    pub(crate) result: Result<(), String>,
}

/// Three empty helpers plus their owning coordinator close at most four
/// payloads. The coordinator retains every slot until actual results return.
/// A slot owns its original file leases through panic and inner destruction.
pub(crate) struct ClosePool<T> {
    senders: Vec<mpsc::SyncSender<CloseSlot<T>>>,
    results: mpsc::Receiver<CloseResult<T>>,
    helpers: Vec<std::thread::JoinHandle<()>>,
    operation: CloseOperation<T>,
    broken: Option<String>,
}

impl<T: Send + 'static> ClosePool<T> {
    pub(crate) fn start(operation: CloseOperation<T>) -> Result<Self, String> {
        Self::start_with(operation, |task| {
            std::thread::Builder::new()
                .name("p11scope-close".into())
                .spawn(task)
        })
    }

    pub(crate) fn start_with(
        operation: CloseOperation<T>,
        mut spawn: impl FnMut(CloseTask) -> std::io::Result<std::thread::JoinHandle<()>>,
    ) -> Result<Self, String> {
        let (results_tx, results) = mpsc::channel();
        let mut pool = Self {
            senders: Vec::new(),
            results,
            helpers: Vec::new(),
            operation,
            broken: None,
        };
        for _ in 0..3 {
            let (sender, receiver) = mpsc::sync_channel(1);
            let operation = Arc::clone(&pool.operation);
            let results = results_tx.clone();
            let task = Box::new(move || {
                while let Ok(slot) = receiver.recv() {
                    let result = invoke_close(&slot, &operation);
                    if results.send(CloseResult { slot, result }).is_err() {
                        break;
                    }
                }
            });
            match spawn(task) {
                Ok(helper) => {
                    pool.senders.push(sender);
                    pool.helpers.push(helper);
                }
                Err(error) => {
                    // No payload has entered any helper. Drop joins only the
                    // already-started empty helpers, leaving owner custody.
                    return Err(format!("owned closer helper failed to start: {error}"));
                }
            }
        }
        Ok(pool)
    }

    pub(crate) fn close_chunk(&mut self, slots: &[CloseSlot<T>]) -> Vec<CloseResult<T>> {
        assert!(!slots.is_empty() && slots.len() <= 4);
        if let Some(error) = &self.broken {
            return slots
                .iter()
                .map(|slot| CloseResult {
                    slot: Arc::clone(slot),
                    result: Err(error.clone()),
                })
                .collect();
        }
        let mut waiting = Vec::new();
        let mut returned = Vec::new();
        for (sender, slot) in self.senders.iter().zip(&slots[..slots.len() - 1]) {
            if sender.send(Arc::clone(slot)).is_err() {
                self.broken = Some("owned closer dispatch failed; payload remains retained".into());
                break;
            }
            waiting.push(Arc::clone(slot));
        }
        if self.broken.is_none() {
            let slot = slots.last().unwrap();
            returned.push(CloseResult {
                slot: Arc::clone(slot),
                result: invoke_close(slot, &self.operation),
            });
        }
        while !waiting.is_empty() && self.broken.is_none() {
            match self.results.recv_timeout(Duration::from_millis(50)) {
                Ok(result) => {
                    if let Some(index) = waiting
                        .iter()
                        .position(|slot| Arc::ptr_eq(slot, &result.slot))
                    {
                        waiting.swap_remove(index);
                        returned.push(result);
                    } else {
                        self.broken = Some("owned closer returned a foreign result".into());
                    }
                }
                Err(mpsc::RecvTimeoutError::Timeout)
                    if self.helpers.iter().all(|helper| !helper.is_finished()) => {}
                Err(_) => self.broken = Some("owned closer ended without a returned result".into()),
            }
        }
        if self.broken.is_some() {
            self.finish_helpers();
            // Join first: a dispatch/worker failure cannot leave an in-flight
            // destructor behind while a later detach rank starts.
            while let Ok(result) = self.results.try_recv() {
                if slots.iter().any(|slot| Arc::ptr_eq(slot, &result.slot))
                    && !returned
                        .iter()
                        .any(|prior| Arc::ptr_eq(&prior.slot, &result.slot))
                {
                    returned.push(result);
                }
            }
            for slot in slots {
                if !returned
                    .iter()
                    .any(|result| Arc::ptr_eq(slot, &result.slot))
                {
                    returned.push(CloseResult {
                        slot: Arc::clone(slot),
                        result: Err(self.broken.as_ref().unwrap().clone()),
                    });
                }
            }
        }
        returned
    }
}

impl<T> ClosePool<T> {
    fn finish_helpers(&mut self) {
        self.senders.clear();
        for helper in self.helpers.drain(..) {
            if helper.join().is_err() {
                self.broken
                    .get_or_insert_with(|| "owned closer helper panicked".into());
            }
        }
    }
}

impl<T> Drop for ClosePool<T> {
    fn drop(&mut self) {
        self.finish_helpers();
    }
}

fn invoke_close<T>(slot: &CloseSlot<T>, operation: &CloseOperation<T>) -> Result<(), String> {
    let mut item = slot
        .lock()
        .map_err(|_| "owned close slot is poisoned".to_string())?;
    match catch_unwind(AssertUnwindSafe(|| operation(&mut item))) {
        Ok(result) => result,
        Err(payload) => {
            let message = payload
                .downcast_ref::<&str>()
                .copied()
                .or_else(|| payload.downcast_ref::<String>().map(String::as_str))
                .unwrap_or("non-string panic");
            Err(format!("owned detach panicked: {message}"))
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum BatchStatus {
    Pending,
    Released,
    Failed,
}

#[derive(Clone)]
pub(crate) struct BatchTicket {
    owner: Arc<Mutex<WorkerState>>,
    state: Arc<Mutex<BatchState>>,
}

struct BatchState {
    total: usize,
    released: usize,
    failed: bool,
    retention_pending: bool,
    _leases: FileLeases,
    _retention: Option<Arc<CollectedCleanupRetention>>,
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
    _leases: FileLeases,
}

pub(crate) struct FailedNativeLinks {
    links: Vec<(OwnedLink, ProducerProgram)>,
    retention: Option<Arc<CollectedCleanupRetention>>,
    leases: Option<FileLeases>,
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
    fn new(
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

enum Command {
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
struct WorkerState {
    total: usize,
    /// Submitted single (non-Multi) links, counted once per batch in
    /// `submit_batch`. Advisory only: the terminal stop estimate reads
    /// it once at drive start; completion accounting never uses it.
    single_links: usize,
    attempted: usize,
    released: usize,
    uncertain: usize,
    transfer_failed: usize,
    failures: Vec<String>,
    terminal_started_at: Option<Duration>,
    counts_invalid: bool,
    done: bool,
    quarantined: Vec<CloseSlot<DetailedClose>>,
    retained_pending: usize,
    quarantined_retention: Vec<Arc<CollectedCleanupRetention>>,
    /// Latched closer-pool start or shed-restart failure. Live admission
    /// refuses with it, so the session keeps its untouched fallback
    /// instead of transferring links into a broken pool.
    pool_error: Option<String>,
}

struct DetailedClose {
    payload: Option<OwnedLink>,
    producer: ProducerProgram,
    batch: Arc<Mutex<BatchState>>,
    // Always after payload: inner Multi/Probe destructors retain actual files.
    _leases: FileLeases,
    _retention: Option<Arc<CollectedCleanupRetention>>,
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
type PoolStarter = Arc<
    dyn Fn(CloseOperation<DetailedClose>) -> Result<ClosePool<DetailedClose>, String> + Send + Sync,
>;

/// How the worker thread drops its own capabilities on `Shed`:
/// production calls `caps::drop_to_keep`, tests record the thread and
/// the mask.
pub(crate) type ShedDropFn = Arc<dyn Fn(u64) -> std::io::Result<()> + Send + Sync>;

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
        let epoch = std::time::Instant::now();
        Self::pre_start_with(
            Box::new(|link, _| {
                drop(link.take());
                Ok(())
            }),
            Arc::new(move || epoch.elapsed()),
        )
    }

    /// Test seam: injected closer and scripted clock. Production uses
    /// [`CleanupWorker::pre_start`].
    #[allow(dead_code)]
    pub(crate) fn pre_start_with(closer: BoxCloser, clock: BoxClock) -> Self {
        Self::pre_start_with_spawn(closer, clock, |task| {
            std::thread::Builder::new()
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
                std::thread::Builder::new()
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

    pub(super) fn collected_admission(&self) -> Result<(), String> {
        self.live_admission()?;
        let state = self
            .state
            .lock()
            .map_err(|_| "cleanup worker state is poisoned")?;
        if state.uncertain != 0 || state.transfer_failed != 0 || !state.failures.is_empty() {
            return Err("collected cleanup refuses existing uncertain ownership".into());
        }
        Ok(())
    }

    pub(crate) fn live_admission(&self) -> Result<(), String> {
        if let Some(error) = &self.start_error {
            return Err(error.clone());
        }
        if self
            .handle
            .as_ref()
            .is_none_or(std::thread::JoinHandle::is_finished)
        {
            return Err("cleanup worker is unavailable for live retirement".into());
        }
        let state = self
            .state
            .lock()
            .map_err(|_| "cleanup worker state is poisoned")?;
        if let Some(error) = &state.pool_error {
            return Err(error.clone());
        }
        if state.counts_invalid {
            return Err("cleanup worker accounting is uncertain".into());
        }
        if state.terminal_started_at.is_some() {
            return Err("terminal cleanup has already begun".into());
        }
        Ok(())
    }

    /// Queue one tagged live batch without joining or stopping the worker.
    /// Only this batch's successful closes can settle its ticket.
    pub(crate) fn submit_live(
        &self,
        links: Vec<(OwnedLink, ProducerProgram)>,
        leases: FileLeases,
        order: DetachOrder,
    ) -> Result<BatchTicket, SubmissionFailure> {
        if let Err(message) = self.live_admission() {
            self.note_transfer_failed(links.len());
            self.note_failure(message.clone());
            return Err(SubmissionFailure::new(message, links, leases, None));
        }
        self.submit_batch(links, leases, order, None)
    }

    /// Fixed-size, same-rank collected submission; the original pool guard
    /// follows every owning branch. Legacy FileLeases behavior is unchanged.
    pub(super) fn submit_collected(
        &self,
        links: Vec<(OwnedLink, ProducerProgram)>,
        leases: FileLeases,
        retention: Arc<CollectedCleanupRetention>,
    ) -> Result<BatchTicket, SubmissionFailure> {
        let rank = links
            .first()
            .map(|(_, producer)| DetachOrder.rank(producer));
        if links.is_empty()
            || links.len() > 4
            || links
                .iter()
                .any(|(_, producer)| Some(DetachOrder.rank(producer)) != rank)
        {
            return Err(SubmissionFailure::new(
                "collected cleanup requires one nonempty fixed rank chunk".into(),
                links,
                leases,
                Some(retention),
            ));
        }
        if self.shutdown_sent {
            let message =
                "cleanup worker is shutting down; submission refused with ownership retained"
                    .to_string();
            self.note_transfer_failed(links.len());
            self.note_failure(message.clone());
            return Err(SubmissionFailure::new(
                message,
                links,
                leases,
                Some(retention),
            ));
        }
        if let Err(message) = self.collected_admission() {
            self.note_transfer_failed(links.len());
            self.note_failure(message.clone());
            return Err(SubmissionFailure::new(
                message,
                links,
                leases,
                Some(retention),
            ));
        }
        self.submit_batch(links, leases, DetachOrder, Some(retention))
    }

    pub(super) fn retain_collected_abandoned(
        &self,
        links: Vec<(OwnedLink, ProducerProgram)>,
        leases: FileLeases,
        retention: Arc<CollectedCleanupRetention>,
    ) {
        self.note_transfer_failed(links.len());
        self.retain_unsubmitted(SubmissionFailure::new(
            "collected destructor could not prove one ordered terminal handoff".into(),
            links,
            leases,
            Some(retention),
        ));
    }

    /// Moves the actual final guard; release tickets retain no guard alias.
    /// This command carries no native FD credit and cannot settle before all
    /// actual owner graphs, their files and backing lease drop on this worker.
    pub(super) fn submit_collected_release(
        &self,
        retention: Arc<CollectedCleanupRetention>,
    ) -> Result<BatchTicket, SubmissionFailure> {
        let leases = Arc::new(Vec::new());
        if self.shutdown_sent {
            let message =
                "cleanup worker is shutting down; retained release refused with ownership retained"
                    .to_string();
            self.note_failure(message.clone());
            return Err(SubmissionFailure::new(
                message,
                Vec::new(),
                leases,
                Some(retention),
            ));
        }
        if let Err(message) = self.collected_admission() {
            self.note_failure(message.clone());
            return Err(SubmissionFailure::new(
                message,
                Vec::new(),
                leases,
                Some(retention),
            ));
        }
        let mut state = self.state.lock().unwrap();
        let Some(pending) = state.retained_pending.checked_add(1) else {
            state.counts_invalid = true;
            return Err(SubmissionFailure::new(
                "retained release accounting overflow".into(),
                Vec::new(),
                leases,
                Some(retention),
            ));
        };
        state.retained_pending = pending;
        drop(state);
        let batch = Arc::new(Mutex::new(BatchState {
            total: 0,
            released: 0,
            failed: false,
            retention_pending: true,
            _leases: leases,
            _retention: None,
        }));
        match self.tx.send(Command::ReleaseRetained {
            retention,
            batch: Arc::clone(&batch),
        }) {
            Ok(()) => Ok(BatchTicket {
                owner: Arc::clone(&self.state),
                state: batch,
            }),
            Err(mpsc::SendError(Command::ReleaseRetained { retention, batch })) => {
                batch.lock().unwrap().failed = true;
                let message =
                    "retained owner release channel failed; actual guard remains owned".to_string();
                let mut state = self.state.lock().unwrap();
                state.retained_pending -= 1;
                state.failures.push(message.clone());
                drop(state);
                let leases = Arc::clone(&batch.lock().unwrap()._leases);
                Err(SubmissionFailure::new(
                    message,
                    Vec::new(),
                    leases,
                    Some(retention),
                ))
            }
            Err(_) => unreachable!("submitted one retained-owner release"),
        }
    }

    fn submit_batch(
        &self,
        mut links: Vec<(OwnedLink, ProducerProgram)>,
        leases: FileLeases,
        order: DetachOrder,
        retention: Option<Arc<CollectedCleanupRetention>>,
    ) -> Result<BatchTicket, SubmissionFailure> {
        if self.shutdown_sent {
            let message =
                "cleanup worker is shutting down; submission refused with ownership retained"
                    .to_string();
            self.note_transfer_failed(links.len());
            self.note_failure(message.clone());
            return Err(SubmissionFailure::new(message, links, leases, retention));
        }
        links.sort_by_key(|(_, producer)| order.rank(producer));
        let singles = count_single_links(&links);
        let mut state = self.state.lock().unwrap();
        if let Some(total) = state.total.checked_add(links.len()) {
            state.total = total;
            // Advisory estimate input only: saturate instead of
            // invalidating completion accounting on overflow.
            state.single_links = state.single_links.saturating_add(singles);
        } else {
            state.counts_invalid = true;
            let message = "cleanup submitted-link count overflow".to_string();
            state.failures.push(message.clone());
            return Err(SubmissionFailure::new(message, links, leases, retention));
        }
        drop(state);
        let batch = Arc::new(Mutex::new(BatchState {
            total: links.len(),
            released: 0,
            failed: false,
            retention_pending: false,
            _leases: Arc::clone(&leases),
            _retention: retention.clone(),
        }));
        match self.tx.send(Command::Submit {
            links,
            batch: Arc::clone(&batch),
            leases,
            retention,
        }) {
            Ok(()) => Ok(BatchTicket {
                owner: Arc::clone(&self.state),
                state: batch,
            }),
            Err(mpsc::SendError(Command::Submit {
                links,
                batch,
                leases,
                retention,
            })) => {
                batch.lock().unwrap().failed = true;
                let message =
                    "cleanup submission failed; owned native links remain quarantined".to_string();
                let mut state = self.state.lock().unwrap();
                if let Some(uncertain) = state.uncertain.checked_add(links.len()) {
                    state.uncertain = uncertain;
                } else {
                    state.counts_invalid = true;
                }
                state.failures.push(message.clone());
                Err(SubmissionFailure::new(message, links, leases, retention))
            }
            Err(mpsc::SendError(
                Command::Shutdown | Command::ReleaseRetained { .. } | Command::Shed { .. },
            )) => unreachable!("submitted a link batch"),
        }
    }

    /// Submit links for background closing, lowest [`DetachOrder`] rank
    /// first, with up to four closes in flight within one rank. All earlier live submissions remain in
    /// the cumulative receipt, while elapsed time starts at terminal cleanup.
    pub(crate) fn submit(
        &self,
        links: Vec<(OwnedLink, ProducerProgram)>,
        leases: FileLeases,
        order: DetachOrder,
    ) {
        self.begin_terminal();
        if let Err(failure) = self.submit_batch(links, leases, order, None) {
            self.retain_unsubmitted(failure);
        }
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

    /// Preserve ownership after a refused channel handoff. The failure was
    /// already accounted by submission; retaining it cannot credit a close.
    pub(crate) fn retain_unsubmitted(&self, failure: SubmissionFailure) {
        self.unsubmitted.lock().unwrap().push(failure);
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

fn run_cleanup(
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

fn finish_retained_release(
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
#[allow(dead_code)]
pub(crate) enum CleanupExit {
    Completed(CleanupReceipt),
    Interrupted(CleanupProgress),
}

/// A link cleanup abandoned by a second SIGINT (SG-I7): the report is
/// already published and the kernel finishes the remaining closes at
/// process exit. Returned up the stop path so destructors and
/// post-cleanup reporting still run; `main` maps it to exit 130.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct CleanupInterrupted;

impl std::fmt::Display for CleanupInterrupted {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        formatter.write_str(
            "link cleanup interrupted by a second SIGINT; the kernel finishes the \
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

/// Serial close cost per single probe link on kernels without batched
/// uprobe detach, rounded up from the ~49 ms measured per link. Tests
/// use it to derive worker-pending wall bounds; the value is a
/// measurement, never a budget to raise.
pub(crate) const SINGLE_LINK_CLOSE_MS: u64 = 50;

/// The terminal stop estimate prints only once it reaches this floor: a
/// shorter stop already reads as instant, and the line must not add
/// noise to it.
const STOP_ESTIMATE_FLOOR_MS: u64 = 2000;

fn write_progress_line(out: &mut dyn Write, progress: &CleanupProgress) {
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
fn write_stop_estimate_line(out: &mut dyn Write, singles: usize, estimate_secs: u64) {
    let _ = writeln!(
        out,
        "p11scope: closing {singles} probe links one at a time (no batched uprobe detach on this kernel); about {estimate_secs} s, progress follows",
    );
}

/// Poll-path detach progress printer: the one-shot estimate latch and
/// the last printed progress mark, keyed off the worker's own clock
/// so scripted clocks drive it in tests. Same text and cadence as
/// `drive_cleanup`; quiet without work.
#[derive(Default)]
pub(crate) struct DetachPollPrinter {
    estimate_printed: bool,
    last_progress_elapsed: Option<Duration>,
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
const FIRST_POLL_INTERVAL: Duration = Duration::from_millis(50);

/// Expiry re-check granularity inside one printed cadence: long
/// `poll_interval` sleeps are sliced so a stuck close still observes
/// cancellation within ~10 ms instead of after a full second. Printing
/// stays about once per `poll_interval`; only the sleep is sliced.
const EXPIRY_POLL_SLICE: Duration = Duration::from_millis(10);

/// Sleep `total` in interruptible slices, returning early once the
/// worker settles or the expiry predicate fires. Completion still wins
/// at the top of the loop; this only shortens the sleep.
fn sleep_interruptibly(total: Duration, worker: &CleanupWorker, second_signal: &impl Fn() -> bool) {
    let mut remaining = total;
    while remaining > Duration::ZERO {
        let nap = remaining.min(EXPIRY_POLL_SLICE);
        std::thread::sleep(nap);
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

#[cfg(test)]
mod tests;

#[cfg(test)]
#[path = "cleanup_worker_live_tests.rs"]
mod live_tests;

#[cfg(test)]
#[path = "cleanup_worker_concurrency_tests.rs"]
pub(crate) mod concurrency_tests;
