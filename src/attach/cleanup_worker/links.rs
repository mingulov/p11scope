//! SPDX-License-Identifier: GPL-3.0-or-later
//! SPDX-FileCopyrightText: 2026 Denis Mingulov
//! split-from: src/attach/cleanup_worker.rs

use super::*;

/// A link value moved out of Aya by ownership transfer (`take_link` plus
/// `into_fd_links()` where supported, or the intact legacy owning probe;
/// the existing fds for multi group links).
/// Detach is drop: closing the last fd detaches the kernel link. The
/// payloads are never inspected, only closed.
pub(crate) enum OwnedLink {
    #[expect(dead_code, reason = "held: dropping it detaches the link")]
    Fd(FdLink),
    #[cfg_attr(
        not(test),
        expect(dead_code, reason = "held: dropping it detaches the link")
    )]
    Multi(Vec<OwnedFd>),
    #[expect(dead_code, reason = "held: dropping it detaches the link")]
    /// Aya's owning legacy perf representation; moved intact, never reopened.
    Probe(UProbeLink),
    /// Payload closes before its counter ownership guard. The entire value
    /// travels through submission failure, quarantine and explicit abandon.
    Counter {
        link: Box<OwnedLink>,
        _keepalive: Arc<super::super::counter_banks::CounterKeepalive>,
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
        keepalive: Arc<super::super::counter_banks::CounterKeepalive>,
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
    pub(super) fn is_single(&self) -> bool {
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
pub(super) fn count_single_links(links: &[(OwnedLink, ProducerProgram)]) -> usize {
    links.iter().filter(|(link, _)| link.is_single()).count()
}

/// The order in which producers are detached, for every path that detaches:
/// entries, then `task_newtask`, then the returns, then dynamic and export
/// probes, then the raw exec and exit hooks, and the instance continuity
/// hooks last. A program can own many links, so each link is ranked, not
/// each program.
#[derive(Debug, Clone, Copy, Default)]
pub(crate) struct DetachOrder;

impl DetachOrder {
    /// Lower ranks close first.
    pub(crate) fn rank(&self, producer: &ProducerProgram) -> u8 {
        match producer {
            ProducerProgram::UProbe("p11_entry" | "p11_counter_bank_entry") => 0,
            ProducerProgram::UProbe("p11_entry_ia32") => 1,
            ProducerProgram::UProbe("p11_entry_template") => 2,
            ProducerProgram::UProbe("p11_entry_template_types") => 3,
            ProducerProgram::UProbe("p11_entry_template_pair") => 4,
            ProducerProgram::BtfTracePoint("task_newtask") => 5,
            ProducerProgram::UProbe("p11_return" | "p11_counter_bank_return") => 6,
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
#[cfg_attr(not(test), expect(dead_code, reason = "only the tests read it"))]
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

pub(super) type LinkCloser =
    dyn Fn(&mut Option<OwnedLink>, ProducerProgram) -> Result<(), String> + Send + Sync;

pub(crate) type BoxCloser = Box<LinkCloser>;

pub(super) type BoxClock = Arc<dyn Fn() -> Duration + Send + Sync>;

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
pub(super) struct RetainedOwners {
    pub(super) targets: Vec<super::super::RetainedStaticTarget>,
    pub(super) stamps: Vec<super::super::pid_continuity::PairStamp>,
    pub(super) files: Vec<Arc<File>>,
}

#[cfg(test)]
pub(super) type RetainedReleaseObserver = (mpsc::Sender<std::thread::ThreadId>, mpsc::Receiver<()>);

pub(in crate::attach) struct CollectedCleanupRetention {
    pub(super) owners: Mutex<RetainedOwners>,
    pub(super) storage: Option<ResourceLease>,
    #[cfg(test)]
    pub(super) release_observer: Mutex<Option<RetainedReleaseObserver>>,
}

impl CollectedCleanupRetention {
    pub(in crate::attach) fn new(storage: ResourceLease, providers: usize) -> Arc<Self> {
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

    pub(in crate::attach) fn retain_file(&self, file: Arc<File>) {
        let mut owners = self
            .owners
            .lock()
            .unwrap_or_else(|error| error.into_inner());
        assert!(owners.files.len() < owners.files.capacity());
        owners.files.push(file);
    }

    pub(in crate::attach) fn retain_target(&self, target: super::super::RetainedStaticTarget) {
        let mut owners = self
            .owners
            .lock()
            .unwrap_or_else(|error| error.into_inner());
        assert!(owners.targets.len() < owners.targets.capacity());
        owners.targets.push(target);
    }

    pub(in crate::attach) fn retain_stamp(&self, stamp: super::super::pid_continuity::PairStamp) {
        let mut owners = self
            .owners
            .lock()
            .unwrap_or_else(|error| error.into_inner());
        assert!(owners.stamps.len() < owners.stamps.capacity());
        owners.stamps.push(stamp);
    }

    #[cfg(test)]
    pub(in crate::attach) fn observe_release(
        &self,
        entered: mpsc::Sender<std::thread::ThreadId>,
        resume: mpsc::Receiver<()>,
    ) {
        *self.release_observer.lock().unwrap() = Some((entered, resume));
    }

    #[cfg(test)]
    pub(super) fn pause_release(&mut self) -> Result<(), String> {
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

    pub(super) fn release_on_worker(mut self) {
        let storage = self.storage.take();
        // The actual nested strings/export slice/final File and their vector
        // backing drop here on the original coordinator. Refund comes last.
        drop(self);
        drop(storage);
    }
}

#[derive(Clone)]
pub(in crate::attach) struct CleanupWorkerIdentity(pub(super) Arc<Mutex<WorkerState>>);

impl CleanupWorkerIdentity {
    pub(in crate::attach) fn belongs_to(&self, worker: &CleanupWorker) -> bool {
        Arc::ptr_eq(&self.0, &worker.state)
    }
}

/// Pinned host layouts, including old/new payload vectors, batch/close-slot
/// Arcs, helper result vectors and queued command blocks. Native payload deep
/// backing and provider/cursor arrays are added by the preparing carrier.
/// std's unbounded MPSC uses 31 command slots per block; 4096 dominates one
/// block for this fixed Command layout and its atomic/link headers.
pub(in crate::attach) fn collected_allocation_charge(
    payloads: usize,
    batches: usize,
) -> Option<usize> {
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

pub(in crate::attach) fn collected_release_ticket_charge() -> usize {
    std::mem::size_of::<Mutex<BatchState>>() + 16 + 32
}
