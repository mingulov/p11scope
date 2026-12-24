//! SPDX-License-Identifier: GPL-3.0-or-later
//! SPDX-FileCopyrightText: 2026 Denis Mingulov <denis@mingulov.com>
//! split-from: src/discovery/sweep_attribution.rs
//!
//! The operating system implementation of the confirmation I/O.

use super::*;
use scopekit_procfs::maps_read::{read_maps_or_refuse, read_settled_maps, settled_or_refused};

/// Production confirmation: `PidPin` (pidfd plus start time), the exe
/// metadata the caller adapter reads, a budget-charged maps re-read, and
/// `map_files` stats relative to one `/proc/<pid>/map_files` directory
/// (DR-C1b-3), opened at the first range and dropped with this value, so
/// it is never held past the confirmation or stat batch that opened it.
/// Zombie leaders additionally stash one retained survivor (with its own
/// private owner) for the current confirm; live leaders never touch it.
pub(crate) struct OsConfirmIo<'p> {
    pub(super) map_files: Option<(u32, Result<Arc<HeldMapFiles>, String>)>,
    /// The collection's proof-stat pool (`None`: read on this thread).
    pub(super) pools: ProofPools<'p>,
    #[cfg(test)]
    pub(super) observer: Option<Arc<Mutex<ProofTrace>>>,
    /// The stashed survivor for the current zombie-leader confirm,
    /// keyed by pid: `mint_member` sets it, `take_member` moves it out.
    /// Reads route through it only for its own pid.
    pub(super) member: Option<(u32, RetainedGroupMember)>,
    /// The member's minter, kept alive exactly while the member lives:
    /// the member only borrows it, so dropping this first would refuse
    /// every member read. A `ReservedPin`: the dup'd pidfd closes before
    /// its member-owner lease returns, like every other held FD.
    pub(super) minter: Option<ReservedPin<Arc<crate::process::PidPin>>>,
    /// A cold-minted member handed in from outside (never minted here),
    /// waiting for its pid's next prepare, with its minter. Separate
    /// from the stash so a handoff never disturbs an in-flight confirm;
    /// the mint prologue moves a matching validated handoff into the
    /// stash and drops any other.
    pub(super) handed: Option<(u32, RetainedGroupMember)>,
    pub(super) handed_minter: Option<ReservedPin<Arc<crate::process::PidPin>>>,
    /// The member's private reservation owner: exactly two retained
    /// slots (the member directory plus the dup'd original pidfd) plus
    /// one transient unit, sized for a single confirm. The confirm path
    /// that needs no shared owner (and the shared census, which never
    /// sees member leases) both stay untouched.
    pub(super) member_owner: ReservationOwner,
}

impl Default for OsConfirmIo<'_> {
    fn default() -> Self {
        Self::with_pool(None)
    }
}

/// The local-syscall grace for a member mint: a handful of nonblocking
/// reads, capped by the confirm budget's own deadline when it has one.
/// Expiry fails closed (no member, ordinary path).
pub(super) const MINT_DEADLINE_GRACE: Duration = Duration::from_secs(1);

pub(super) fn member_owner() -> ReservationOwner {
    // Exactly the reserved envelope for one member (two retained slots —
    // the member directory plus the dup'd original pidfd — and one
    // transient unit, inside the immediate floor): the minimal policy
    // `ReservationOwner::new` accepts.
    ReservationOwner::new(SegmentPolicy {
        headroom: 7,
        workers: 1,
        retained: 2,
        max_ranges: 0,
    })
}

pub(super) fn mint_deadline(budget: &CaptureWorkBudget) -> Instant {
    let grace = crate::clock::now() + MINT_DEADLINE_GRACE;
    let capped = budget.effective_deadline_ns().and_then(|limit| {
        let clock = crate::attach::monotonic_ns()?;
        let left = limit.checked_sub(clock)?;
        crate::clock::now().checked_add(Duration::from_nanos(left))
    });
    capped.map(|deadline| deadline.min(grace)).unwrap_or(grace)
}

/// The lone survivor hint for a zombie leader: exactly one non-leader
/// task listed. Zero survivors (a dead group) and ambiguous groups
/// (several survivors) both yield `None` — the ordinary path, which
/// stays exited for a zombie.
pub(super) fn lone_survivor_tid(pid: u32, budget: &mut CaptureWorkBudget) -> Option<u32> {
    if budget.spend(1).is_err() {
        return None;
    }
    let mut lone = None;
    let mut extra = false;
    let entries = std::fs::read_dir(format!("/proc/{pid}/task")).ok()?;
    for entry in entries {
        let tid: u32 = entry.ok()?.file_name().to_string_lossy().parse().ok()?;
        if tid == pid {
            continue;
        }
        if lone.is_some() {
            extra = true;
            break;
        }
        lone = Some(tid);
    }
    if extra { None } else { lone }
}

#[cfg(test)]
#[derive(Default)]
pub(crate) struct ProofTrace {
    pub opened: usize,
    pub closed: usize,
    pub reads: Vec<(u32, u64, u64, std::thread::ThreadId, Option<String>)>,
}

/// A held `map_files` directory as a pool-shareable proof source, with
/// `ENOENT` read as [`RANGE_NOT_MAPPED`].
#[derive(Clone, Default)]
pub(super) struct DropFence(pub(super) Arc<(Mutex<bool>, Condvar)>);

impl DropFence {
    pub(super) fn wait(&self) {
        let (closed, changed) = &*self.0;
        let mut closed = closed.lock().unwrap_or_else(|error| error.into_inner());
        while !*closed {
            closed = changed
                .wait(closed)
                .unwrap_or_else(|error| error.into_inner());
        }
    }
    pub(super) fn complete(&self) {
        let (closed, changed) = &*self.0;
        *closed.lock().unwrap_or_else(|error| error.into_inner()) = true;
        changed.notify_all();
    }
}

pub(super) struct HeldMapFiles {
    pub(super) dir: Option<MapFilesDir>,
    pub(super) lease: Option<FdLease>,
    pub(super) closed: DropFence,
    #[cfg(test)]
    pub(super) observer: Option<(u32, Arc<Mutex<ProofTrace>>)>,
}

impl Drop for HeldMapFiles {
    fn drop(&mut self) {
        // Result delivery does not establish final Arc destruction. Close
        // the actual FD first, return its capacity, then signal observers.
        drop(self.dir.take());
        drop(self.lease.take());
        #[cfg(test)]
        if let Some((_, observer)) = &self.observer {
            observer.lock().unwrap().closed += 1;
        }
        self.closed.complete();
    }
}

impl RangeStat for HeldMapFiles {
    fn stat(&self, start: u64, end: u64) -> Result<StatFileId, String> {
        #[cfg(test)]
        if let Some((pid, observer)) = &self.observer {
            let thread = std::thread::current();
            observer.lock().unwrap().reads.push((
                *pid,
                start,
                end,
                thread.id(),
                thread.name().map(str::to_owned),
            ));
        }
        self.dir
            .as_ref()
            .expect("the proof directory is live")
            .identity(start, end)
            .map_err(map_files_error)
    }
}

impl OsConfirmIo<'_> {
    /// The directory of `pid`, opened at its first range.
    pub(super) fn held(
        &mut self,
        pid: u32,
        lease: Option<FdLease>,
    ) -> Result<Arc<HeldMapFiles>, String> {
        if self.map_files.as_ref().is_none_or(|(held, _)| *held != pid) {
            let dir = MapFilesDir::open(pid)
                .map(|dir| {
                    #[cfg(test)]
                    if let Some(observer) = &self.observer {
                        observer.lock().unwrap().opened += 1;
                    }
                    Arc::new(HeldMapFiles {
                        dir: Some(dir),
                        lease,
                        closed: DropFence::default(),
                        #[cfg(test)]
                        observer: self
                            .observer
                            .as_ref()
                            .map(|observer| (pid, observer.clone())),
                    })
                })
                .map_err(map_files_error);
            self.map_files = Some((pid, dir));
        }
        match self.map_files.as_ref().map(|(_, dir)| dir) {
            Some(dir) => dir.clone(),
            None => Err("the map_files directory was not opened".into()),
        }
    }
}

impl OsConfirmIo<'_> {
    pub(super) fn release_directory(&mut self) {
        let held = self.map_files.take();
        let closed = held
            .as_ref()
            .and_then(|(_, dir)| dir.as_ref().ok())
            .map(|dir| dir.closed.clone());
        drop(held);
        if let Some(closed) = closed {
            closed.wait();
        }
    }

    pub(crate) fn with_pool(pool: Option<&ProofStatPool>) -> OsConfirmIo<'_> {
        Self::with_pools(ProofPools {
            batch: pool,
            immediate: pool,
        })
    }

    pub(crate) fn with_pools(pools: ProofPools<'_>) -> OsConfirmIo<'_> {
        OsConfirmIo {
            map_files: None,
            pools,
            #[cfg(test)]
            observer: None,
            member: None,
            minter: None,
            handed: None,
            handed_minter: None,
            member_owner: member_owner(),
        }
    }

    /// Hand a cold-minted survivor into this confirm's routing: the next
    /// prepare for `pid` re-validates it and uses it instead of minting.
    /// The handoff MOVES custody — the hander drops its own handles —
    /// and the member's leases move with it (no new FD opens here; the
    /// minter clone names the hander's already-held description, so it
    /// carries no new lease).
    #[cfg_attr(not(test), allow(dead_code))] // Reached only by tests today.
    pub(crate) fn hand_cold_member(&mut self, pid: u32, minted: ColdMint) {
        self.handed = Some((pid, minted.member));
        self.handed_minter = Some(ReservedPin {
            pin: minted.minter,
            _lease: None,
        });
    }

    /// The stashed survivor, only for the confirm pid that minted it.
    pub(super) fn member_for(&self, pid: u32) -> Option<&RetainedGroupMember> {
        self.member
            .as_ref()
            .filter(|(minted, _)| *minted == pid)
            .map(|(_, member)| member)
    }

    #[cfg(test)]
    pub(crate) fn observing(mut self, observer: Arc<Mutex<ProofTrace>>) -> Self {
        self.observer = Some(observer);
        self
    }
}

impl ConfirmIo for OsConfirmIo<'_> {
    type Pin = crate::process::PidPin;

    fn mapped_file(&mut self, pid: u32, start: u64, end: u64) -> Result<StatFileId, String> {
        // One range through the stashed survivor when this pid minted it:
        // sequential, on this thread (zombie confirms are rare; no pool),
        // with the custody refusal dominating any lookup result.
        if let Some(member) = self.member_for(pid) {
            let result = member.stat_map_file(start, end);
            #[cfg(test)]
            if let Some(observer) = &self.observer {
                let thread = std::thread::current();
                observer.lock().unwrap().reads.push((
                    pid,
                    start,
                    end,
                    thread.id(),
                    thread.name().map(str::to_owned),
                ));
            }
            return result;
        }
        let result = self.held(pid, None).and_then(|dir| dir.stat(start, end));
        self.release_directory();
        result
    }

    fn mapped_files(&mut self, pid: u32, ranges: &[(u64, u64)]) -> Vec<Result<StatFileId, String>> {
        self.mapped_files_reserved(pid, ranges, None)
    }

    fn mapped_files_reserved(
        &mut self,
        pid: u32,
        ranges: &[(u64, u64)],
        lease: Option<FdLease>,
    ) -> Vec<Result<StatFileId, String>> {
        if ranges.is_empty() {
            return Vec::new();
        }
        // Member stats use the member's private owner internally; the
        // shared batch lease simply drops unused.
        if self.member_for(pid).is_some() {
            drop(lease);
            return ranges
                .iter()
                .map(|&(start, end)| self.mapped_file(pid, start, end))
                .collect();
        }
        let pool = self.pools.for_lease(lease.as_ref());
        let result = match self.held(pid, lease) {
            Ok(dir) => stat_batch(pool, dir, ranges),
            Err(error) => vec![Err(error); ranges.len()],
        };
        self.release_directory();
        result
    }

    fn open(&mut self, pid: u32) -> Result<Self::Pin, String> {
        crate::process::PidPin::open(pid)
    }

    fn borrowed_pidfd<'a>(&self, pin: &'a Self::Pin) -> Option<std::os::fd::BorrowedFd<'a>> {
        pin.pidfd().ok()
    }

    fn start_time(&self, pin: &Self::Pin) -> Option<u64> {
        pin.start_time()
    }

    fn still_the_same(&self, pin: &Self::Pin) -> bool {
        pin.still_the_same()
    }

    fn exe(&self, pid: u32) -> Option<ExeIdentity> {
        // The member exe reads relative to the retained survivor
        // directory, never the caller registry.
        if let Some(member) = self.member_for(pid) {
            return member.read_exe_identity();
        }
        crate::discovery::caller_registry::read_exe_identity(pid)
    }

    fn maps(&mut self, pid: u32, budget: &mut CaptureWorkBudget) -> Result<Vec<MapEntry>, String> {
        use crate::discovery::confirm_shards::ShardableIo as _;
        let maps = read_settled_maps(|| {
            let file = self.open_maps(pid).map_err(|e| e.to_string())?;
            read_maps_or_refuse(file, budget, || self.maps_now()).map_err(|error| error.to_string())
        })?;
        settled_or_refused(maps)
    }

    fn gone(&self, pid: u32) -> bool {
        // A provably live survivor means the group is not gone, zombie
        // leader or not; when no member validates this stays unchanged.
        if self
            .member_for(pid)
            .is_some_and(|member| member.selector().is_ok())
        {
            return false;
        }
        crate::process::generation_dead(pid)
    }

    fn mint_member(
        &mut self,
        pid: u32,
        pin: &Self::Pin,
        budget: &mut CaptureWorkBudget,
    ) -> Result<(), Confirmation> {
        // A fresh stash every prepare: an early `Err` return skips the
        // take, so anything left here belongs to an older confirm.
        self.member = None;
        self.minter = None;
        // A handed cold member takes precedence over a fresh mint: it is
        // re-validated (never trusted blind), then moved into the stash
        // it would have minted. A handoff for another pid, or one that
        // no longer validates, drops and the ordinary mint runs.
        let handed_matches = self
            .handed
            .as_ref()
            .is_some_and(|(handed_pid, member)| *handed_pid == pid && member.selector().is_ok());
        if handed_matches {
            let (_, member) = self.handed.take().expect("a handed member matched");
            self.member = Some((pid, member));
            self.minter = self.handed_minter.take();
            return Ok(());
        }
        self.handed = None;
        self.handed_minter = None;
        if !crate::process::process_is_zombie(pid) {
            return Ok(());
        }
        if let Some(reason) = budget.check_deadline_now() {
            return Err(Confirmation::Lost(AttributionLoss::Budget, reason.into()));
        }
        let tid = match lone_survivor_tid(pid, budget) {
            Some(tid) => tid,
            None => return Ok(()),
        };
        // The original is the confirm pin's own pidfd (duplicated),
        // never a fresh numeric reopen: a reopen could name a recycled
        // pid's new process. Its lease is reserved before the dup, like
        // every other held FD.
        let lease = match self.member_owner.batch().pin() {
            Ok(lease) => lease,
            Err(_) => return Ok(()),
        };
        let original = match pin.try_clone() {
            Ok(pin) => Arc::new(pin),
            Err(_) => return Ok(()),
        };
        let deadline = mint_deadline(budget);
        match RetainedGroupMember::acquire(&original, tid, &self.member_owner, budget, deadline) {
            Ok(member) => {
                self.member = Some((pid, member));
                self.minter = Some(ReservedPin {
                    pin: original,
                    _lease: Some(lease),
                });
                Ok(())
            }
            // Any custody refusal keeps the ordinary path (a zombie
            // then stays exited); a spent budget self-corrects, because
            // the ordinary maps read fails the same budget afterwards.
            Err(_) => Ok(()),
        }
    }

    fn take_member(&mut self) -> Option<RetainedGroupMember> {
        self.member.take().map(|(_, member)| member)
    }

    fn return_member(&mut self, pid: u32, member: Option<RetainedGroupMember>) {
        // The minter never moves (take leaves it): the returned member's
        // borrow stays valid for the proof reads.
        match member {
            Some(member) => self.member = Some((pid, member)),
            None => self.member = None,
        }
    }
}
