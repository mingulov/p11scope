//! SPDX-License-Identifier: GPL-3.0-or-later
//! SPDX-FileCopyrightText: 2026 Denis Mingulov <denis@mingulov.com>
//! split-from: src/fanotify.rs

use super::*;
use scopekit_procfs::mountinfo::MountIdDev;

/// This kernel's measured `FIONREAD` bytes per event (which the
/// drain's tail and shed divide their snapshots by), and whether that
/// unit was exactly measured (`true`) or fell back (`false`). Bundled
/// so the drain takes a context, not eight loose arguments.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(super) struct FionreadUnit {
    pub(super) bytes: usize,
    pub(super) exact: bool,
}

/// The drain's mark-coverage state: the retained covered set, where
/// the next periodic re-mark resumes, and whether a gap is already
/// owed. The single owner for the periodic cursor threading;
/// production drain and twins share its methods. Dropping the cursor,
/// forgetting the gap, or spending an unlimited budget fails
/// `learn_remark_state_*`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(super) struct RemarkState {
    pub(super) covered: BTreeSet<MountIdDev>,
    pub(super) cursor: Option<std::path::PathBuf>,
    pub(super) gap_owed: bool,
}

impl RemarkState {
    /// The initial periodic state from a pending arming: the startup
    /// covered set, the startup cursor, and the startup gap. Used by
    /// `drain_args_from_pending`; dropping any field fails
    /// `learn_drain_handoff_preserves_cursor`.
    pub(super) fn from_pending(pending: &PendingArming) -> Self {
        Self {
            covered: pending.covered.clone(),
            cursor: pending.remark_cursor.clone(),
            gap_owed: pending.initial_gap_owed,
        }
    }

    /// Adopts a landed re-mark result: the next covered set, the next
    /// resume cursor, and the gap OR-ed (once owed, always owed). Both
    /// drain adopt sites share this.
    pub(super) fn adopt(&mut self, outcome: MarkPassOutcome) {
        self.covered = outcome.covered;
        self.cursor = outcome.resume_after;
        self.gap_owed = self.gap_owed || outcome.uncovered > 0;
    }

    /// Records a re-mark that could not start (spawn failure) or was
    /// still pending from the previous period: coverage unproven,
    /// which files the unavailable-learning gap.
    pub(super) fn note_spawn_failure(&mut self) {
        self.gap_owed = true;
    }

    /// Where the next periodic pass resumes, if anywhere.
    pub(super) fn resume_for_next(&self) -> Option<&std::path::Path> {
        self.cursor.as_deref()
    }

    /// One periodic slice for an explicit previous set (the spawn's
    /// snapshot): the shared production allowance, resuming after the
    /// state's cursor. Production periodic and the wiring twin share
    /// this; an unlimited budget or a reset cursor fails
    /// `learn_remark_state_slice_uses_cursor_and_finite_budget`.
    pub(super) fn run_slice_for_prev(
        &self,
        mountinfo: &std::path::Path,
        prev: &BTreeSet<MountIdDev>,
        mark: impl FnMut(&std::path::Path, &[MountToMark]) -> MarkOutcome,
    ) -> MarkPassOutcome {
        production_mark_slice(mountinfo, prev, self.resume_for_next(), mark)
    }
}

/// Splits a pending arming into the drain's owned inputs: the group,
/// the channel, the initial remark state, and the FIONREAD unit.
/// Production `begin_drain` and the handoff twin share this; dropping
/// the cursor fails `learn_drain_handoff_preserves_cursor`.
pub(super) fn drain_args_from_pending(
    pending: PendingArming,
) -> (OwnedFd, SyncSender<LearnMsg>, RemarkState, FionreadUnit) {
    let remark = RemarkState::from_pending(&pending);
    let PendingArming {
        group,
        tx,
        fionread_unit,
        fionread_exact,
        ..
    } = pending;
    let fionread = FionreadUnit {
        bytes: fionread_unit,
        exact: fionread_exact,
    };
    (group, tx, remark, fionread)
}

/// One periodic re-mark job, boxed so the spawner behind it is
/// injectable: production runs it on a detached helper, the drain
/// twins run or script it synchronously.
pub(super) type BoxedRemarkJob =
    Box<dyn FnOnce(Arc<Mutex<Option<OwnedFd>>>, BTreeSet<MountIdDev>) -> MarkPassOutcome + Send>;

/// Starts one re-mark job unless a pass is already pending (then it
/// starts nothing and reports false, which files the gap). Production
/// passes [`production_remark_spawner`]; the drain twins pass scripted
/// spawners that run the real job and feed scripted outcomes.
pub(super) type RemarkSpawner = dyn Fn(
        &Arc<Mutex<Option<OwnedFd>>>,
        &BTreeSet<MountIdDev>,
        &mut Option<Receiver<MarkPassOutcome>>,
        BoxedRemarkJob,
    ) -> bool
    + Send;

/// The production spawner: the real detached helper behind the
/// injected-spawner seam.
pub(super) fn production_remark_spawner(
    shared: &Arc<Mutex<Option<OwnedFd>>>,
    previous: &BTreeSet<MountIdDev>,
    pending: &mut Option<Receiver<MarkPassOutcome>>,
    job: BoxedRemarkJob,
) -> bool {
    spawn_remark_pass(shared, previous, pending, job)
}

/// Knobs the drain loop takes from its caller: the re-mark spawner,
/// the mount-table path each periodic pass reads, the re-mark period,
/// and the event-poll timeout. Production injects
/// [`production_drain_deps`]; the unprivileged drain twins inject a
/// scripted spawner, a fixture table, and short cadences, and drive
/// the real [`drain_loop`].
pub(super) struct DrainDeps {
    pub(super) spawner: Box<RemarkSpawner>,
    pub(super) mountinfo: std::path::PathBuf,
    /// Whether a re-mark is due this long after the last one.
    pub(super) remark_due: Box<dyn Fn(std::time::Duration) -> bool + Send>,
    pub(super) poll_timeout_ms: i32,
}

/// The production drain knobs: the real detached spawner, the live
/// mount table, a re-mark period every 30 s, 200 ms event polls.
pub(super) fn production_drain_deps() -> DrainDeps {
    DrainDeps {
        spawner: Box::new(production_remark_spawner),
        mountinfo: std::path::PathBuf::from("/proc/self/mountinfo"),
        remark_due: Box::new(|since| since >= std::time::Duration::from_secs(30)),
        poll_timeout_ms: 200,
    }
}

/// Starts one periodic re-mark pass on a helper thread and returns
/// at once — the drain never waits for it, not even bounded: a wait
/// here would eat the stop-tail budget before the drain sees the stop.
/// The helper holds no group fd of its own, only the shared slot,
/// which it locks solely around each `fanotify_mark`, so a helper hung
/// in a mount open pins nothing. `pending` carries the in-flight
/// pass's receiver across ticks. Returns false when no pass could start
/// (spawn failure) or when a pass is still pending from the previous
/// period — both leave coverage unproven, which files the
/// unavailable-learning gap at once. A pending pass starts nothing
/// (never stacks another thread), but the tick is a gap, not a silent
/// skip.
pub(super) fn spawn_remark_pass(
    shared: &Arc<Mutex<Option<OwnedFd>>>,
    previous: &BTreeSet<MountIdDev>,
    pending: &mut Option<Receiver<MarkPassOutcome>>,
    mark: impl FnOnce(Arc<Mutex<Option<OwnedFd>>>, BTreeSet<MountIdDev>) -> MarkPassOutcome
    + Send
    + 'static,
) -> bool {
    if pending.is_some() {
        return false;
    }
    let helper_shared = Arc::clone(shared);
    let prev = previous.clone();
    let (tx, rx) = std::sync::mpsc::channel();
    let helper = crate::threads::builder()
        .name("p11scope-learn-remark".to_string())
        .spawn(move || {
            let _ = tx.send(mark(helper_shared, prev));
        });
    let helper = match helper {
        Ok(helper) => helper,
        Err(_) => return false,
    };
    // Dropping the handle detaches the helper; forgetting it would
    // leave the thread joinable (leaked) instead. Its receiver stays
    // pending so a later tick adopts its result.
    drop(helper);
    *pending = Some(rx);
    true
}

/// Adopts a landed re-mark result without blocking: `Some` when a pass
/// finished (adopt its coverage) or died (keep the previous set with
/// one uncovered — coverage unproven — and the rotation restarted),
/// `None` when a pass is still running or none is in flight. Called
/// every drain tick so a result lands promptly; only spawning waits
/// for the 30 s period.
pub(super) fn adopt_remark_result(
    previous: &BTreeSet<MountIdDev>,
    pending: &mut Option<Receiver<MarkPassOutcome>>,
) -> Option<MarkPassOutcome> {
    let rx = pending.as_ref()?;
    match rx.try_recv() {
        Ok(result) => {
            *pending = None;
            Some(result)
        }
        Err(std::sync::mpsc::TryRecvError::Empty) => None,
        Err(std::sync::mpsc::TryRecvError::Disconnected) => {
            *pending = None;
            Some(MarkPassOutcome {
                covered: previous.clone(),
                uncovered: 1,
                attempted: 0,
                spent: false,
                resume_after: None,
                table_gap: false,
            })
        }
    }
}
