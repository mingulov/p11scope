//! SPDX-License-Identifier: GPL-3.0-or-later
//! SPDX-FileCopyrightText: 2026 Denis Mingulov
//! split-from: src/process.rs

use super::*;
use crate::discovery::scan_pass::Libraries;

pub use p11scope_model::ProcessViewId;

/// Identity of the mount namespace in which one process view was scanned.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
pub struct MountNamespaceId {
    pub device: u64,
    pub inode: u64,
}

pub(crate) fn mount_namespace_id(pid: u32) -> Result<MountNamespaceId, String> {
    mount_namespace_id_io(pid).map_err(|error| {
        if matches!(error.raw_os_error(), Some(libc::EACCES | libc::EPERM)) {
            crate::caps::note_lacking(&crate::caps::TARGET_READ_BITS);
        }
        format!("cannot identify process mount namespace: {error}")
    })
}

pub(super) fn mount_namespace_id_io(pid: u32) -> io::Result<MountNamespaceId> {
    use std::os::unix::fs::MetadataExt as _;

    let metadata = std::fs::metadata(format!("/proc/{pid}/ns/mnt"))?;
    Ok(MountNamespaceId {
        device: metadata.dev(),
        inode: metadata.ino(),
    })
}

pub(super) fn ensure_same_mount_namespace(
    retained: MountNamespaceId,
    current: MountNamespaceId,
) -> Result<(), String> {
    if current == retained {
        Ok(())
    } else {
        Err("process mount namespace changed during discovery".into())
    }
}

/// Allocation identity of one admitted view; carries no descriptor.
#[derive(Clone, Debug)]
pub(crate) struct ViewAdmission(pub(super) std::sync::Arc<()>);
impl ViewAdmission {
    pub(crate) fn same_allocation(&self, other: &Self) -> bool {
        std::sync::Arc::ptr_eq(&self.0, &other.0)
    }
    #[cfg(test)]
    pub(crate) fn test_new() -> Self {
        Self(std::sync::Arc::new(()))
    }
}

/// One accepted process generation and its filesystem view. Task 4 uses the pin
/// through scan/open/hash; the later lifecycle task can retain this value and recheck
/// it before subtracting this view's claims.
pub struct ProcessView {
    pub(super) admission: ViewAdmission,
    pub(super) id: ProcessViewId,
    pub(super) mount_namespace: MountNamespaceId,
    pub(super) pin: Arc<PidPin>,
    pub(super) admitted_ns: u64,
    pub(super) cold_filesystem_observed: std::sync::atomic::AtomicBool,
    /// A scan of this process ran to its end once and left nothing out.
    pub(super) scanned_whole: std::sync::atomic::AtomicBool,
    /// This view's mount-table read parked at a pass's per-object leg, if
    /// any: the next pass's cached read resumes it (one slot per view).
    pub(super) parked_mount_table: std::sync::Mutex<Option<ParkedMountTable>>,
    /// The owner's parking grant: set once by an owner that keeps this
    /// view across passes, with the pool every parked slot is charged to.
    /// Unset, the view's mount-table reads are one-shot.
    pub(super) mount_table_parking: std::sync::OnceLock<SemanticResourceReserver>,
    /// The executable path sampled from `/proc/<pid>/exe` (readlink plus
    /// stat) at each memory scan start of a live group (never at
    /// admission, never in metrics captures)
    /// (allowlist-v3, "Processes that exited during their memory
    /// re-scan"): `None` until sampled, `Some(None)` when no read ever
    /// succeeded. A failed later read keeps the earlier path.
    pub(super) sampled_exe: std::sync::Mutex<Option<Option<String>>>,
    /// The loader of this process got no hook, on purpose: it had no library
    /// that the capture watches.
    pub(super) left_unhooked: std::sync::atomic::AtomicBool,
    /// What it mapped before its last scan; `None` while that was never read.
    pub(super) mapped_libraries: std::sync::Mutex<Option<Libraries>>,
}

pub(super) fn validated_with_admission_time<T>(
    validate: impl FnOnce() -> Result<T, String>,
    now_ns: impl FnOnce() -> Option<u64>,
) -> Result<(T, u64), String> {
    let retained = validate()?;
    let admitted_ns =
        now_ns().ok_or_else(|| "cannot read monotonic process-view admission time".to_string())?;
    Ok((retained, admitted_ns))
}

impl ProcessView {
    pub fn open(id: ProcessViewId, pid: u32) -> Result<Self, String> {
        Self::open_with_budget(id, pid, &mut CaptureWorkBudget::default())
    }

    /// Whether this view's generation pin holds an original pidfd (cheap
    /// field read, no probe): callers use it to price a liveness probe
    /// before issuing it — one unit for a pidfd poll, worst-case five
    /// for a fallback `/proc` start-time proof (see
    /// `life_by_start_metered`).
    pub(crate) fn uses_pidfd_pin(&self) -> bool {
        self.pin.has_pidfd()
    }

    /// Tests only: re-pin this view to a claimed start time with no
    /// pidfd, staging a generation change (pid reuse) on a live pid.
    #[cfg(test)]
    pub(crate) fn restage_start_time_for_test(&mut self, start_time: u64) {
        self.pin = Arc::new(PidPin::test_pidfd_fallback(
            self.pin.pid(),
            Some(start_time),
        ));
    }

    /// Tests only: nothing proves any more what became of this process.
    #[cfg(test)]
    pub(crate) fn lose_proof_for_test(&mut self) {
        self.pin = Arc::new(PidPin::test_pidfd_fallback(self.pin.pid(), None));
    }

    /// Original leader metadata only, for native-owner custody before an
    /// Inventory scan window exists. This never starts a cold task census or
    /// allocates a default discovery allowance. Cold discovery requires the
    /// separate constructor with its caller's actual budget.
    pub(crate) fn open_warm_only(id: ProcessViewId, pid: u32) -> Result<Self, String> {
        Self::open_with_filesystem(id, pid, |pin| {
            mount_namespace_id(pin.pid())
                .map(|namespace| (namespace, false))
                .map_err(|error| {
                    format!(
                        "warm-only process view lacks original leader filesystem metadata: \
                         {error}; cold filesystem proof requires an active capture allowance"
                    )
                })
        })
    }

    pub(crate) fn open_with_budget(
        id: ProcessViewId,
        pid: u32,
        work: &mut CaptureWorkBudget,
    ) -> Result<Self, String> {
        if let Some(reason) = work.check_deadline_now() {
            return Err(reason.into());
        }
        work.spend(1).map_err(str::to_owned)?;
        Self::open_with_filesystem(id, pid, |pin| {
            let filesystem = ViewFilesystem::open(pin, work)?;
            filesystem.validate(work)?;
            Ok((filesystem.namespace(), filesystem.is_cold()))
        })
    }

    pub(super) fn open_with_filesystem(
        id: ProcessViewId,
        pid: u32,
        identify: impl FnOnce(&PidPin) -> Result<(MountNamespaceId, bool), String>,
    ) -> Result<Self, String> {
        let ((pin, mount_namespace, cold_filesystem), admitted_ns) = validated_with_admission_time(
            || {
                let pin = PidPin::open(pid)?;
                let (mount_namespace, cold_filesystem) = identify(&pin)?;
                if pin.original_exited()? {
                    return Err(format!(
                        "pid {pid} exited while its mount namespace was identified"
                    ));
                }
                Ok((pin, mount_namespace, cold_filesystem))
            },
            crate::attach::monotonic_ns,
        )?;
        Ok(Self {
            admission: ViewAdmission(std::sync::Arc::new(())),
            id,
            mount_namespace,
            // The already opened pin moves into its shared allocation
            // exactly once: no PID reopen, no duplicate pidfd.
            pin: Arc::new(pin),
            admitted_ns,
            cold_filesystem_observed: std::sync::atomic::AtomicBool::new(cold_filesystem),
            scanned_whole: std::sync::atomic::AtomicBool::new(false),
            parked_mount_table: std::sync::Mutex::new(None),
            mount_table_parking: std::sync::OnceLock::new(),
            sampled_exe: std::sync::Mutex::new(None),
            left_unhooked: std::sync::atomic::AtomicBool::new(false),
            mapped_libraries: std::sync::Mutex::new(None),
        })
    }

    /// A scan of this process ran to its end and left nothing out.
    pub(crate) fn note_scanned_whole(&self) {
        self.scanned_whole
            .store(true, std::sync::atomic::Ordering::Relaxed);
    }

    /// Whether [`Self::note_scanned_whole`] was ever called: what the scan
    /// listed is all this process held at that time.
    pub(crate) fn was_scanned_whole(&self) -> bool {
        self.scanned_whole
            .load(std::sync::atomic::Ordering::Relaxed)
    }

    /// Its loader got no hook, or got one later.
    pub(crate) fn set_left_unhooked(&self, unhooked: bool) {
        self.left_unhooked
            .store(unhooked, std::sync::atomic::Ordering::Relaxed);
    }

    pub(crate) fn left_unhooked(&self) -> bool {
        self.left_unhooked
            .load(std::sync::atomic::Ordering::Relaxed)
    }

    /// Reads what the process maps, before a scan of it: what it maps later is
    /// not known to be scanned. A failed read keeps the earlier one.
    pub(crate) fn note_mapped_libraries(&self) {
        if let Some(now) = Libraries::now(self.pid()) {
            *self.kept_libraries() = Some(now);
        }
    }

    pub(crate) fn mapped_libraries(&self) -> Option<Libraries> {
        self.kept_libraries().clone()
    }

    fn kept_libraries(&self) -> std::sync::MutexGuard<'_, Option<Libraries>> {
        self.mapped_libraries
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
    }

    /// Samples the executable path of this live view: one readlink plus
    /// stat of `/proc/<pid>/exe`, kept only when the view's generation
    /// still holds after the read. The engine calls it at a scan's start
    /// and never once the group is in its final exit.
    pub(crate) fn sample_exe(&self) {
        self.sample_exe_with(|pid| {
            crate::discovery::caller_registry::read_exe_identity(pid)
                .and_then(|exe| exe.shown()?.path.clone())
        });
    }

    /// [`Self::sample_exe`] over the given exe reader (the seam tests use
    /// to stand in for a pid reused between the pin and the read).
    pub(crate) fn sample_exe_with(&self, read: impl FnOnce(u32) -> Option<String>) {
        let path = read(self.pid()).filter(|_| self.still_the_same());
        let mut sampled = self
            .sampled_exe
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        match (path, sampled.as_ref()) {
            (Some(path), _) => *sampled = Some(Some(path)),
            (None, None) => *sampled = Some(None),
            (None, Some(_)) => {}
        }
    }

    /// The executable path retained by [`Self::sample_exe`]: `None` when
    /// never sampled, `Some(None)` when every read failed.
    pub(crate) fn sampled_exe(&self) -> Option<Option<String>> {
        self.sampled_exe
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .clone()
    }

    /// Grants this view's mount-table reads the right to park across
    /// passes, charged to `pool` (the owner keeps the view across passes).
    /// The first grant stands; a later one is ignored.
    pub(crate) fn grant_mount_table_parking(&self, pool: SemanticResourceReserver) {
        let _ = self.mount_table_parking.set(pool);
    }

    /// Whether an owner granted this view mount-table parking: only a
    /// view kept across passes holds the grant, and only a granted view
    /// may retain a parked fd. The pin loop projects one fd of headroom
    /// for the park a granted view may hold.
    pub(crate) fn mount_table_parking_granted(&self) -> bool {
        self.mount_table_parking.get().is_some()
    }

    /// Whether this view currently holds a parked mount-table read: its
    /// open table fd plus the progress beside it, bytes charged to the
    /// granting owner's pool. The engine debits a newly parked fd to the
    /// tick's fd reserve after the scan.
    pub(crate) fn has_parked_mount_table(&self) -> bool {
        self.parked_mount_table
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .is_some()
    }

    /// Bytes of this view's parked mount-table read, if one is parked.
    #[cfg(test)]
    pub(crate) fn parked_mount_table_bytes_for_test(&self) -> Option<u64> {
        self.parked_mount_table
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .as_ref()
            .map(|parked| parked.progress.bytes_read())
    }

    pub(crate) fn retained_pin(&self) -> &PidPin {
        &self.pin
    }

    /// The view's original pin allocation, shared without another open or
    /// FD: repeated identity queries borrow this same allocation. It rides
    /// the view's own bounded custody (one view per retained owner, paid
    /// by the view's opening budget); there is no fresh budget and no
    /// long-lived observation cache.
    pub(crate) fn retained_pin_arc(&self) -> &Arc<PidPin> {
        &self.pin
    }
    pub(crate) fn view_admission(&self) -> ViewAdmission {
        self.admission.clone()
    }

    pub fn id(&self) -> ProcessViewId {
        self.id
    }

    pub fn pid(&self) -> u32 {
        self.pin.pid()
    }

    pub fn mount_namespace(&self) -> MountNamespaceId {
        self.mount_namespace
    }

    pub(crate) fn admitted_ns(&self) -> u64 {
        self.admitted_ns
    }

    /// The `/proc` start time the view's pin retained (clock ticks since
    /// boot), `None` when it was unreadable: the generation a projection
    /// joins against the caller incarnation.
    pub(crate) fn start_time(&self) -> Option<u64> {
        self.pin.start_time()
    }

    /// Whether the view's process had begun by `at`; without a start time
    /// nothing is told.
    pub(crate) fn there_at(&self, at: At) -> There {
        self.start_time()
            .map_or(There::CannotTell(Unsure::Incomparable), |start| {
                there_at(start, at)
            })
    }

    pub(crate) fn matches_lifecycle_event(&self, pid: u32, hook_ts_ns: u64) -> bool {
        self.pid() == pid && hook_ts_ns >= self.admitted_ns
    }

    pub fn still_the_same(&self) -> bool {
        self.pin.still_the_same()
    }

    /// Whether this view's original process runs (see [`PidPin::life`]).
    pub(crate) fn life(&self) -> Life {
        self.pin.life()
    }

    pub(crate) fn original_exited(&self) -> Result<bool, String> {
        self.pin.original_exited()
    }

    /// Whether the process has ended or its main thread runs no more: then a
    /// scan of it that failed is its end, and no gap.
    pub(crate) fn runs_no_more(&self) -> bool {
        matches!(self.life(), Life::Ended(_)) || runs_no_more(self.pid())
    }

    /// See [`PidPin::sole_thread_is_leaving`]: the program runs no more.
    pub(crate) fn sole_thread_is_leaving(
        &self,
        work: &mut leader_exit::LeaderExitReadBudget,
    ) -> bool {
        self.pin.sole_thread_is_leaving(work)
    }

    /// [`Self::life`] within a budget (see [`PidPin::life_metered`]).
    pub(crate) fn life_metered(&self, admit: &mut dyn FnMut() -> bool) -> Option<Life> {
        self.pin.life_metered(admit)
    }

    /// Whether this view already crossed into the cold retained-member
    /// filesystem proof (its leader exited).
    pub(crate) fn cold_filesystem_observed(&self) -> bool {
        self.cold_filesystem_observed
            .load(std::sync::atomic::Ordering::Acquire)
    }

    /// The closing generation proof of a warm view through the metered
    /// primitives: one `stat` of the mount-namespace link (compared with
    /// the namespace retained at admission), then one generation probe
    /// ([`Self::life_metered`]), so the namespace read is proven to
    /// be the original process's. Each native call is one admitted unit
    /// and none retries. `None` is a refused admission.
    pub(crate) fn metered_closing_proof(
        &self,
        admit: &mut dyn FnMut() -> bool,
    ) -> Option<ClosingProof> {
        let namespace_path = format!("/proc/{}/ns/mnt", self.pid());
        let namespace = match scopekit_procfs::metered::stat_path(&namespace_path, admit)? {
            Ok(stat) => MountNamespaceId {
                device: stat.st_dev,
                inode: stat.st_ino,
            },
            Err(error) if error.entry_absent() => return Some(ClosingProof::ColdTransition),
            Err(error) => {
                if error.denied() {
                    crate::caps::note_lacking(&crate::caps::TARGET_READ_BITS);
                }
                return Some(ClosingProof::Failed(format!(
                    "cannot identify process mount namespace: {error}"
                )));
            }
        };
        if let Err(reason) = ensure_same_mount_namespace(self.mount_namespace, namespace) {
            return Some(ClosingProof::Failed(reason));
        }
        Some(match self.life_metered(admit)? {
            Life::Runs => ClosingProof::Current,
            Life::Ended(_) => {
                ClosingProof::Failed("original process exited during filesystem access".into())
            }
            Life::Unknown(_) => ClosingProof::Failed(
                "cannot prove the original process generation during filesystem access".into(),
            ),
        })
    }

    /// The closing proof of a view whose leader exited (now or earlier):
    /// cold retained-member custody only, which requires the original
    /// leader at Z and every member live, with the retained namespace and
    /// one shared root, through the metered primitives (one admitted unit
    /// per native call, see
    /// [`view_filesystem::metered_cold_closing_proof`]). It never takes the
    /// warm leader route, so a hidden namespace link on a live leader
    /// fails closed. `None` is a refused admission.
    pub(crate) fn cold_closing_proof(
        &self,
        admit: &mut dyn FnMut() -> bool,
    ) -> Option<Result<(), String>> {
        view_filesystem::metered_cold_closing_proof(&self.pin, self.mount_namespace, admit, || {
            self.cold_filesystem_observed
                .store(true, std::sync::atomic::Ordering::Release)
        })
    }

    /// [`Self::life_within`] charged to a caller-owned budget.
    pub(crate) fn life_within_budget(&self, work: &mut leader_exit::LeaderExitReadBudget) -> Life {
        self.pin.life_within(work)
    }

    pub(crate) fn run_while_same<T>(&self, action: impl FnOnce() -> T) -> Result<T, String> {
        run_while_same_with(|| self.still_the_same(), action)
    }

    pub(super) fn filesystem(
        &self,
        work: &mut CaptureWorkBudget,
    ) -> Result<ViewFilesystem<'_>, String> {
        let filesystem = ViewFilesystem::open_for_view(
            &self.pin,
            self.cold_filesystem_observed
                .load(std::sync::atomic::Ordering::Acquire),
            work,
            || {
                self.cold_filesystem_observed
                    .store(true, std::sync::atomic::Ordering::Release)
            },
        )?;
        if filesystem.is_cold() {
            self.cold_filesystem_observed
                .store(true, std::sync::atomic::Ordering::Release);
        }
        Ok(filesystem)
    }

    pub(super) fn ensure_filesystem(
        &self,
        filesystem: &ViewFilesystem<'_>,
        work: &mut CaptureWorkBudget,
    ) -> Result<(), String> {
        if self
            .cold_filesystem_observed
            .load(std::sync::atomic::Ordering::Acquire)
            && !filesystem.is_cold()
        {
            return Err(
                "a retained view crossed leader exit and requires fresh member custody".into(),
            );
        }
        ensure_same_mount_namespace(self.mount_namespace, filesystem.namespace())?;
        filesystem.validate(work)
    }

    pub(crate) fn with_filesystem<T>(
        &self,
        work: &mut CaptureWorkBudget,
        action: impl FnOnce(&ViewFilesystem<'_>, &mut CaptureWorkBudget) -> Result<T, String>,
    ) -> Result<T, String> {
        let filesystem = self.filesystem(work)?;
        self.ensure_filesystem(&filesystem, work)?;
        let outcome = action(&filesystem, work);
        self.ensure_filesystem(&filesystem, work)?;
        outcome
    }

    /// Opens one object through this retained process view before reading the
    /// matching mount table. The fd keeps its mount alive while its exact `mnt_id`
    /// is resolved, and both process generation and mount namespace are rechecked.
    pub(crate) fn open_then_mountinfo<T>(
        &self,
        open: impl FnOnce(&ViewFilesystem<'_>) -> Result<T, String>,
        budget: &mut CaptureWorkBudget,
    ) -> Result<(T, String), String> {
        let filesystem = self.filesystem(budget)?;
        let work = std::cell::RefCell::new(budget);
        open_then_mountinfo_checked(
            || self.ensure_filesystem(&filesystem, &mut work.borrow_mut()),
            || open(&filesystem),
            || {
                read_view_mountinfo(self.pid(), &mut work.borrow_mut(), || {
                    filesystem.open_mountinfo()
                })
                .map(|(_, text)| text)
            },
        )
    }

    /// [`Self::open_then_mountinfo`] against `mounts`, which reads this view's
    /// table once and proves it unchanged — after `open` — on every later use.
    pub(crate) fn open_then_cached_mountinfo<'c, T>(
        &self,
        open: impl FnOnce(&ViewFilesystem<'_>) -> Result<T, String>,
        mounts: &'c mut MountTableCache,
        budget: &mut CaptureWorkBudget,
    ) -> Result<(T, &'c str), String> {
        let owner = (self.id(), self.pid());
        let filesystem = self.filesystem(budget)?;
        let work = std::cell::RefCell::new(budget);
        let (opened, ()) = open_then_mountinfo_checked(
            || self.ensure_filesystem(&filesystem, &mut work.borrow_mut()),
            || open(&filesystem),
            || {
                mounts.refresh(
                    owner,
                    &self.parked_mount_table,
                    self.mount_table_parking.get(),
                    &mut work.borrow_mut(),
                    || filesystem.open_mountinfo(),
                )
            },
        )?;
        Ok((opened, mounts.text()))
    }
}

pub fn stale_view_ids(views: &[ProcessView]) -> Vec<ProcessViewId> {
    views
        .iter()
        .filter(|view| !view.still_the_same())
        .map(ProcessView::id)
        .collect()
}

/// Why a process did not pass as the same one, `when` saying at which step:
/// it has ended, or that could not be told. An unreadable `/proc` is no end.
pub(crate) fn not_same_words(life: &Life, when: &str) -> String {
    match life {
        Life::Ended(_) => format!("the process ended {when}"),
        Life::Unknown(why) => {
            format!("could not tell whether the process had ended {when}: {why}")
        }
        Life::Runs => format!("could not tell whether the process had ended {when}"),
    }
}
