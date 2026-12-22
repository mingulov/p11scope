//! SPDX-License-Identifier: GPL-3.0-or-later
//! SPDX-FileCopyrightText: 2026 Denis Mingulov <denis@mingulov.com>
//! split-from: src/fanotify.rs

use super::*;
use scopekit_procfs::mountinfo::MountIdDev;

/// The drain thread with its exit signal: the handle joins only after
/// the done channel fires (or breaks on panic), so the end join can
/// wait with the worker bound and detach a hung drain instead of
/// hanging the report. Bundled so a thread never exists without its
/// signal.
pub(super) struct LearnerThread {
    pub(super) handle: std::thread::JoinHandle<()>,
    pub(super) done: Receiver<()>,
}

/// The drain thread handle, owned by the engine. Drop signals shutdown and
/// joins bounded (a hung drain is detached at the worker bound, never
/// waited on past it).
pub(crate) struct FileLearner {
    pub(super) state: Arc<LearnShutdownState>,
    pub(super) thread: Option<LearnerThread>,
    /// The armed learner held between arming and `begin_drain`: the
    /// reader thread spawns post-shed so it never retains the transient
    /// startup `CAP_SYS_ADMIN` (capabilities are per-thread). `None`
    /// once the drain runs.
    pub(super) pending: Option<PendingArming>,
}

/// The armed learner between `start()` and `begin_drain`: the group,
/// the drain channel, the startup mark coverage, whether the startup
/// pass left a visible filesystem uncovered (filed as the finite
/// unavailable-learning gap once the drain runs), where the startup
/// pass stopped offering mounts (the first re-mark resumes after it),
/// this kernel's measured `FIONREAD` bytes per event (which the
/// drain's tail and shed divide their snapshots by), and whether that
/// unit was exactly measured (`true`) or fell back (`false`).
pub(super) struct PendingArming {
    pub(super) group: OwnedFd,
    pub(super) tx: SyncSender<LearnMsg>,
    pub(super) covered: BTreeSet<MountIdDev>,
    pub(super) initial_gap_owed: bool,
    pub(super) remark_cursor: Option<std::path::PathBuf>,
    pub(super) fionread_unit: usize,
    pub(super) fionread_exact: bool,
}

/// The live mount table the production startup arming reads, as an
/// owned path for the bounded helper thread. Extracted so the leaf is
/// pinned: pointing production startup anywhere else fails
/// `learn_production_startup_leaves_select_live_inputs`.
pub(super) fn production_mountinfo_path() -> std::path::PathBuf {
    std::path::PathBuf::from("/proc/self/mountinfo")
}

/// Starts file learning with injected leaves: the group opener, the
/// FIONREAD measurer, the mount-table path, and the per-mount mark
/// step (which receives the group and the cancel flag).
/// Production [`FileLearner::start`] injects the real fanotify leaves.
/// The unprivileged composition twin injects a dummy group, a fixture
/// table, and pure marks, and drives this real composition — open,
/// measure, bounded arming drive, empty-coverage refusal, adoption —
/// asserting multi-slice adoption with cursor and gap preserved.
/// Bypassing the drive, dropping the adoption, or mis-threading
/// cancel fails `learn_startup_arming_composition_drives_fixture`.
pub(super) fn startup_arming(
    opener: impl FnOnce() -> Result<OwnedFd, LearnAbsent>,
    measurer: impl FnOnce(&OwnedFd) -> (usize, bool),
    mountinfo: std::path::PathBuf,
    mut mark: impl FnMut(&OwnedFd, &AtomicBool, &std::path::Path, &[MountToMark]) -> MarkOutcome
    + Send
    + 'static,
) -> Result<(FileLearner, Receiver<LearnMsg>, StartupDriveOutcome), LearnAbsent> {
    // The bound moves to user space: the drain sheds a backlog
    // past `LEARN_BACKLOG_CAP_BYTES` as a named overflow, and no
    // drain step blocks on a mount.
    let group = opener()?;
    // The FIONREAD unit before any filesystem mark exists: the
    // probe inode is the only marked object, so one open queues
    // exactly one event and the snapshot is the unit.
    let (fionread_unit, fionread_exact) = measurer(&group);
    // The mark pass opens every visible mount: on a hung mount
    // (unreachable NFS/CIFS, dead FUSE) an open can block
    // indefinitely, which would wedge `--system` start before
    // `capturing:`. Run it on a helper under the worker bound; on
    // timeout the helper is detached (its marks are flushed
    // through a duplicate while the startup grant is still held,
    // it places no further marks once cancelled, and it closes
    // the group when the hang clears) and learning is unavailable
    // — a named gap, never a hung start. The helper drives
    // repeated charged slices pre-shed over one table snapshot
    // until the rotation wraps, so a large-but-under-cap table
    // keeps the coverage v0.7.1 kept; the post-shed periodic only
    // retains.
    let pass = arm_with_bound(group, move |group, cancel| {
        drive_startup_slices(
            &mountinfo,
            |point, mounts| mark(group, cancel, point, mounts),
            || cancel.load(Ordering::Acquire),
        )
    });
    let Some((group, drive)) = pass else {
        return Err(LearnAbsent {
            reason: "mark pass did not finish within the hung-mount bound".to_string(),
        });
    };
    let covered_len = drive.outcome.covered.len();
    let uncovered = drive.outcome.uncovered;
    // An identity-less fallback mount that marked successfully
    // leaves the retained set empty with nothing uncovered: that
    // is still a working learner, re-decided at the next pass.
    if drive.outcome.covered.is_empty() && uncovered > 0 {
        return Err(LearnAbsent {
            reason: format!("no filesystem could be marked ({uncovered} skipped)"),
        });
    }
    if crate::run::capture_diagnostics_on() {
        eprintln!(
            "p11scope: file learning active: {covered_len} filesystems marked ({uncovered} skipped), FIONREAD unit {fionread_unit} B/event",
        );
    }
    let (tx, rx) = std::sync::mpsc::sync_channel(LEARN_CHANNEL_DEPTH);
    let state = Arc::new(LearnShutdownState::default());
    let pending =
        pending_arming_from_drive(group, tx, drive.clone(), fionread_unit, fionread_exact);
    Ok((
        FileLearner {
            state,
            thread: None,
            pending: Some(pending),
        },
        rx,
        drive,
    ))
}

impl FileLearner {
    /// Opens the fanotify group and marks every real filesystem
    /// (both need the startup `CAP_SYS_ADMIN` grant), but does not
    /// spawn the reader: call `begin_drain` after the post-setup
    /// capability shed. Without the grant (or fanotify at all) this
    /// returns `LearnAbsent` and the capture keeps today's gaps,
    /// never a fatal. This is dependency injection only; the arming
    /// composition it runs is [`startup_arming`].
    pub(crate) fn start() -> Result<(Self, Receiver<LearnMsg>), LearnAbsent> {
        startup_arming(
            open_learn_group,
            measure_fionread_unit,
            production_mountinfo_path(),
            |group, cancel, point, mounts| cancel_aware_mark(cancel, group, point, mounts),
        )
        .map(|(learner, channel, _)| (learner, channel))
    }

    /// Spawns the reader thread with the caller's current capability
    /// sets (post-shed). Idempotent. Re-marking from the drain may
    /// fail without `CAP_SYS_ADMIN`; retained initial marks keep
    /// delivering, but a visible filesystem that was never covered
    /// files the finite unavailable-learning gap (data-always: the
    /// capture continues and says so), whatever traffic older
    /// filesystems produce.
    pub(crate) fn begin_drain(&mut self) -> Result<(), LearnAbsent> {
        self.begin_drain_with(drain_loop)
    }

    /// [`begin_drain`] with the drain body injected: production passes
    /// [`drain_loop`]; the unprivileged handoff twin passes a recorder
    /// and drives this real composition — take pending, split the
    /// arming, spawn — with a dummy group, asserting the drain receives
    /// the exact covered set, cursor, gap, and FIONREAD unit. Dropping
    /// or zeroing any handoff field fails
    /// `learn_begin_drain_handoff_reaches_drain`.
    pub(super) fn begin_drain_with(
        &mut self,
        drain: impl FnOnce(
            OwnedFd,
            SyncSender<LearnMsg>,
            Arc<LearnShutdownState>,
            RemarkState,
            FionreadUnit,
            DrainDeps,
        ) + Send
        + 'static,
    ) -> Result<(), LearnAbsent> {
        if self.thread.is_some() {
            return Ok(());
        }
        let Some(arming) = self.pending.take() else {
            return Ok(());
        };
        let worker_state = Arc::clone(&self.state);
        let (done_tx, done_rx) = std::sync::mpsc::channel();
        let (group, tx, remark, fionread) = drain_args_from_pending(arming);
        match crate::threads::builder()
            .name("p11scope-learn".to_string())
            .spawn(move || {
                drain(
                    group,
                    tx,
                    worker_state,
                    remark,
                    fionread,
                    production_drain_deps(),
                );
                let _ = done_tx.send(());
            }) {
            Ok(thread) => {
                self.thread = Some(LearnerThread {
                    handle: thread,
                    done: done_rx,
                });
                Ok(())
            }
            Err(error) => Err(LearnAbsent {
                reason: format!("learn thread spawn failed: {error}"),
            }),
        }
    }

    /// Stops the drain and joins it, reporting whether a tail was lost:
    /// an unsent message or unread queue contents at shutdown, a drain
    /// thread that panicked, or a join that hit the worker bound. A
    /// drain stuck in a hung mark open (hard NFS, dead FUSE) is
    /// detached at the bound — its handle is dropped, holding only its
    /// own fds and sender, exiting on its own once the hang clears —
    /// and counts as lost. The engine files that loss loudly (the
    /// overflow aggregate). Bounded: the report is never blocked.
    pub(crate) fn shutdown_and_join(&mut self) -> bool {
        self.shutdown_and_join_pumping(|| {})
    }

    /// `shutdown_and_join` with the engine's channel pump: the drain
    /// decides the events queued at the stop and may send their
    /// candidates and load tallies, so the caller keeps receiving
    /// (`pump`) while it waits for the drain to exit, instead of
    /// leaving those sends stuck behind a full channel.
    pub(crate) fn shutdown_and_join_pumping(&mut self, mut pump: impl FnMut()) -> bool {
        self.state.shutdown.store(true, Ordering::Release);
        // Record when the stop landed (first stop wins): the tail
        // deadline anchors to it, so the tail fits inside the join
        // bound however late the drain notices the stop.
        if let Ok(mut stop) = self.state.stop.lock()
            && stop.is_none()
        {
            *stop = Some(std::time::Instant::now());
        }
        // A never-begun learner holds the only sender: drop it so the
        // channel closes terminally instead of dangling.
        self.pending = None;
        let mut lost = self.state.lost_tail.load(Ordering::Acquire);
        let mut had_thread = false;
        if let Some(worker) = self.thread.take() {
            had_thread = true;
            // A panic breaks the channel (the sender drops unsent), so
            // a disconnect also means the thread is gone and the join
            // below reaps it without blocking.
            let deadline = std::time::Instant::now() + LEARN_WORKER_BOUND;
            let exited = loop {
                pump();
                let now = std::time::Instant::now();
                if now >= deadline {
                    break false;
                }
                let step = (deadline - now).min(std::time::Duration::from_millis(5));
                match worker.done.recv_timeout(step) {
                    Ok(()) | Err(std::sync::mpsc::RecvTimeoutError::Disconnected) => break true,
                    Err(std::sync::mpsc::RecvTimeoutError::Timeout) => {}
                }
            };
            if exited {
                if worker.handle.join().is_err() {
                    self.state.note_unexpected_exit_once();
                    lost = true;
                }
            } else {
                // Dropping the handle detaches the drain; forgetting
                // it would leave the thread joinable (leaked) instead.
                // The timeout itself is a loss source, counted here:
                // the detached drain may never exit to count it.
                drop(worker.handle);
                self.state.loss_join_timeout.fetch_add(1, Ordering::Relaxed);
                lost = true;
            }
        }
        // The final learner line, after the join so post-drain bumps
        // (panic, join timeout) appear on it. The drain stored its last
        // counters at every tick and at exit; a drain that never ran
        // prints nothing.
        if had_thread && crate::run::capture_diagnostics_on() {
            print_final_telemetry(&self.state);
        }
        lost || self.state.lost_tail.load(Ordering::Acquire)
    }

    /// Attributes the engine's unexpected-disconnect path to the `other`
    /// telemetry counter, once per learner together with the join panic:
    /// both observe the same drain death, but the next
    /// `learned_event_loss` traces to a single source.
    pub(crate) fn note_other_loss(&self) {
        self.state.note_unexpected_exit_once();
    }
}

impl Drop for FileLearner {
    fn drop(&mut self) {
        let _ = self.shutdown_and_join();
    }
}

/// The typed outcome of the pre-shed startup arming: the final
/// [`MarkPassOutcome`] plus how many charged slices it spent. Checked
/// by exact equality: the slice count proves each slice was finite
/// (an unlimited budget would finish in one), the final outcome proves
/// the rotation completed.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(super) struct StartupDriveOutcome {
    pub(super) outcome: MarkPassOutcome,
    pub(super) slices: usize,
}

/// Drives the pre-shed startup arming to completion over a single
/// mount-table snapshot: the table is read once (charged to the first
/// slice's budget — exactly one render of the table), then charged
/// mark slices with fresh production budgets rotate over that fixed
/// snapshot, threading the resume cursor, until the rotation wraps
/// (`spent == false`) or `should_stop` fires between slices. There is
/// no fixed slice cap: every slice that spends advances the cursor
/// past the mounts it offered, so on a fixed snapshot the rotation
/// always completes; the existing worker bound plus cancel bounds the
/// wall time. The total attempted is summed and the table gap is
/// decided once from the single read. Native work matches an
/// unbounded single pass (one table read, every parsed mount offered
/// once), so coverage matches it too — while every slice stays within
/// its own allowance. The startup grant is still held here, so every
/// slice can place marks; the post-shed periodic only retains.
/// Production `start()` and the shed twin share this; dropping the
/// cursor, stopping after a fixed count, or using an unlimited budget
/// fails `learn_startup_shed_resume_keeps_full_coverage_like_v071`,
/// `learn_dense_under_cap_table_completes_startup_rotation` and
/// `learn_startup_drive_threads_cursor_across_slices`.
pub(super) fn drive_startup_slices(
    mountinfo: &std::path::Path,
    mut mark: impl FnMut(&std::path::Path, &[MountToMark]) -> MarkOutcome,
    mut should_stop: impl FnMut() -> bool,
) -> StartupDriveOutcome {
    let mut budget = pass_budget();
    let table = read_mount_table(mountinfo, MOUNTINFO_CAP, &mut budget);
    let table_gap = table.outcome != MountTableOutcome::Complete;
    let gap_unit = usize::from(table_gap);
    let mut covered = BTreeSet::new();
    let mut cursor: Option<std::path::PathBuf> = None;
    let mut total_attempted = 0usize;
    let mut slices = 0usize;
    loop {
        let outcome = evaluate_mark_coverage(
            &covered,
            &table.mounts,
            |point| mark(point, &table.mounts),
            &mut budget,
            cursor.as_deref(),
        );
        slices += 1;
        total_attempted += outcome.attempted;
        covered = outcome.covered;
        if !outcome.spent {
            return StartupDriveOutcome {
                outcome: MarkPassOutcome {
                    covered,
                    uncovered: outcome.uncovered + gap_unit,
                    attempted: total_attempted,
                    spent: false,
                    resume_after: None,
                    table_gap,
                },
                slices,
            };
        }
        cursor = outcome.resume_after;
        let uncovered = outcome.uncovered;
        if should_stop() {
            return StartupDriveOutcome {
                outcome: MarkPassOutcome {
                    covered,
                    uncovered: uncovered + gap_unit,
                    attempted: total_attempted,
                    spent: true,
                    resume_after: cursor,
                    table_gap,
                },
                slices,
            };
        }
        budget = pass_budget();
    }
}

/// Builds the pending arming from a driven startup outcome: the
/// covered set, whether the final uncovered count owes the finite
/// unavailable-learning gap, and where the first periodic re-mark
/// resumes. Production `start()` and the wiring twin share this;
/// dropping the cursor or the gap fails
/// `learn_startup_adoption_preserves_cursor_and_gap`.
pub(super) fn pending_arming_from_drive(
    group: OwnedFd,
    tx: SyncSender<LearnMsg>,
    drive: StartupDriveOutcome,
    fionread_unit: usize,
    fionread_exact: bool,
) -> PendingArming {
    PendingArming {
        group,
        tx,
        covered: drive.outcome.covered,
        initial_gap_owed: drive.outcome.uncovered > 0,
        remark_cursor: drive.outcome.resume_after,
        fionread_unit,
        fionread_exact,
    }
}
