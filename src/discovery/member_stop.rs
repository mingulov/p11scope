//! SPDX-License-Identifier: GPL-3.0-or-later
//! SPDX-FileCopyrightText: 2026 Denis Mingulov
//! Run-tree first-map stop service (engine side): the kernel half
//! (`attach::member_stop`) stops a member at its first uncleared
//! executable mapping and leaves one pending row per stopped member.
//! Each tick clears the member's executables that are not PKCS#11
//! providers and stages providers via the learned-file path so their
//! probes attach before the member runs one instruction of them. The
//! member resumes once providers attach or after a bounded hold; a
//! hold ending first files the ordinary first-use row (never silent).
//!
//! Privacy: reads maps rows and `mountinfo` (FUSE/overlay devices only),
//! opens files read-only like the owned watch scan; no payload is read.

use super::{Engine, EngineSession};
use crate::process::{At, There, Unsure, there_at};
use p11scope_ebpf_common::{MemberFileKey, MemberStop};
use scopekit_identity::Stamp;
use scopekit_procfs::maps::ObjectKey;
use std::collections::{BTreeMap, BTreeSet};
use std::os::unix::fs::MetadataExt as _;

use self::row_opening::*;

#[path = "member_stop/copy_users.rs"]
mod copy_users;
#[path = "member_stop/resume.rs"]
mod resume;
#[path = "member_stop/row_opening.rs"]
mod row_opening;

type ProviderRows = Vec<(MemberFileKey, crate::fanotify::LearnedCandidate)>;

/// The kernel half the service drives: the pending rows, the clearance
/// table, the counters and the end-of-capture switch. A trait so the
/// engine tests drive the service with real stopped processes and a
/// scripted table, without loading BPF.
pub(crate) trait MemberStopIo {
    /// Every pending stop: the member's tgid and the file whose first
    /// mapping stopped it.
    fn pending(&mut self) -> Result<Vec<(u32, MemberStop)>, String>;
    /// Marks a file cleared: later mappers of it never stop.
    fn clear(&mut self, file: MemberFileKey) -> Result<(), String>;
    /// The key a stop on this file would carry: the hook reads it from a page of
    /// the file that this process maps for the question. None when the hook gave
    /// no answer.
    fn kernel_file(&mut self, file: &std::fs::File) -> Option<MemberFileKey>;
    /// Deletes one pending row (before the member resumes).
    fn withdraw(&mut self, tgid: u32) -> Result<(), String>;
    /// Requested, table-full, signal-refused, identity-unread totals.
    fn counters(&mut self) -> Result<[u64; 4], String>;
    /// Stops every new stop and detaches the hook; pending rows stay for
    /// the release. In-flight invocations are not waited out here
    /// (trampolines share one ftrace ops): [`Self::quiesce`] does.
    fn deactivate(&mut self) -> Result<(), String>;
    /// Waits, after [`Self::deactivate`], until every hook invocation that
    /// read `active` before it has finished (one RCU grace period: the
    /// hook runs inside an RCU read section), so a scan after it sees
    /// every row there will be. False when no such wait is proven (the
    /// map-in-map update is refused and `membarrier` gives none:
    /// `nohz_full`, one online CPU).
    fn quiesce(&mut self) -> bool;
    /// Whether the pinned process is in the run cgroup tree now. A row
    /// names only a tgid: its member may have exited and the number been
    /// reused by an unrelated process, which is never read or signalled.
    /// `Ok(false)` also when the pinned process exited meanwhile.
    fn is_run_member(&mut self, pin: &crate::process::PidPin) -> Result<bool, String>;
    /// Whether the watchdog that resumes members after an observer death
    /// is gone: then no member may stay stopped on this observer alone.
    fn guard_lost(&mut self) -> bool;
    /// [`Self::is_run_member`] for a process that cannot be pinned: the
    /// `/proc/<tgid>/cgroup` read alone.
    fn tgid_in_run_tree(&mut self, tgid: u32) -> Result<bool, String>;
}
/// How long a member stays stopped for one provider attach, counted from
/// the kernel's stop. Past it the member resumes unprotected and the
/// first-use row is filed: a stuck attach never wedges the run
/// (never-stop). It is checked once per pass, so a busy observer can hold
/// a member longer.
pub(crate) const MEMBER_STOP_HOLD_NS: u64 = 1_000_000_000;
/// How many known files with the numbers of the stopped one the hook is asked
/// about: the file before the copy, as the pin sets of the capture hold it.
const KNOWN_FILES_PER_STOP: usize = 8;
/// How long an unsettled release yields before its rescan, so a hook
/// call preempted on the observer's CPU can run.
pub(crate) const MEMBER_STOP_RESCAN_DELAY: std::time::Duration =
    std::time::Duration::from_millis(20);
/// Bounded memory of provider identities staged by a stop (the learned
/// settled set's own cap).
pub(crate) const MEMBER_STOP_STAGED_CAP: usize = 8192;
/// Stopped members taken per service pass, oldest stop first.
const MEMBER_STOP_INTAKE_PER_PASS: usize = scopekit_credit::STRIDE as usize;
/// Wall-time budget of one pass's intake (maps reads and ELF proofs).
const MEMBER_STOP_PASS_BUDGET: std::time::Duration = std::time::Duration::from_millis(100);
/// Wall-time budget of one member's maps read and proofs.
const MEMBER_STOP_MEMBER_BUDGET: std::time::Duration = std::time::Duration::from_millis(200);
/// Bounded maps read per stopped member.
const MEMBER_STOP_MAPS_BYTES: usize = 4 * 1024 * 1024;
/// Bounded files inspected per stopped member and service pass.
const MEMBER_STOP_FILES_PER_MEMBER: usize = 512;
/// Bounded refused-staging memory (the learned settled set's own cap).
const MEMBER_STOP_REFUSED_CAP: usize = 8192;
/// Bounded retry bookkeeping (the kernel table holds at most 1024 rows).
const MEMBER_STOP_RETRY_CAP: usize = 1024;
/// Bounded local clearance memory (kernel LRU is authority; saves repeat proofs).
const MEMBER_STOP_LOCAL_CLEARED_CAP: usize = 16_384;

/// Where a held member's hold stands (see `Engine::hold_state`).
struct HoldState {
    departed: bool,
    attached: bool,
    refused: bool,
}
/// One stopped member waiting for its providers' attach.
pub(crate) struct HeldMember {
    pin: crate::process::PidPin,
    /// Kernel identities to clear when the hold ends.
    files: Vec<MemberFileKey>,
    /// Stamps of the providers staged
    /// for this member: the hold ends when all of them are attached.
    providers: Vec<Stamp>,
    since_ns: u64,
}
owned_state! {
    /// Engine-side state of the first-map stop.
    #[derive(Default)]
    pub(crate) struct MemberStopState {
        held: BTreeMap<u32, HeldMember>,
        copy_users: copy_users::CopyUsers,
        /// Kernel identities already cleared this capture.
        cleared: BTreeSet<MemberFileKey>,
        /// Pinned identities staged by a stop: their staging owes no
        /// first-use row while the stopped mapper still waits.
        stop_staged: BTreeSet<(u64, u64)>,
        /// The maps key each staged identity pinned under, so a later key
        /// rejection refuses the holds on it: no slot ever builds under a
        /// rejected key, so the hold's attach is impossible (never at the
        /// bound). One entry per staged identity, held or not (only held
        /// identities are ever consulted); bounded like the staged set, past
        /// the cap an identity goes unrecorded and its hold keeps the bound
        /// backstop.
        staged_keys: BTreeMap<(u64, u64), ObjectKey>,
        /// Rows left in place for a retry (counted once as stopped), with
        /// the stop instant their bound runs from.
        retrying: BTreeMap<u32, u64>,
        /// The watchdog was lost: no further stops are made, and every pass
        /// only resumes whatever rows remain.
        disabled: bool,
        /// Pinned identities whose staging was refused (cap, replaced file,
        /// pin budget, nothing pinnable): settled, but never attached.
        refused: BTreeSet<Stamp>,
        /// The release's grace-period wait was not proven: each member's maps
        /// are read before its resume, and the capture-end table is scanned
        /// again.
        unsettled: bool,
        /// Test override of [`MEMBER_STOP_INTAKE_PER_PASS`].
        #[cfg(test)]
        intake_cap: Option<usize>,
        /// Test override of [`MEMBER_STOP_PASS_BUDGET`].
        #[cfg(test)]
        pass_budget: Option<std::time::Duration>,
        /// Test override of [`MEMBER_STOP_MEMBER_BUDGET`].
        #[cfg(test)]
        member_budget: Option<std::time::Duration>,
        /// Tgids whose pin open fails (descriptor or `/proc` pressure), for
        /// the tests.
        #[cfg(test)]
        pin_fail: BTreeSet<u32>,
        /// Tgids whose maps read fails, for the tests.
        #[cfg(test)]
        maps_fail: BTreeSet<u32>,
        /// Devices (kernel encoding) the tests declare FUSE-backed.
        #[cfg(test)]
        fuse_devs: Option<BTreeSet<u64>>,
        /// Devices (kernel encoding) the tests declare overlay mounts.
        #[cfg(test)]
        overlay_devs: Option<BTreeSet<u64>>,
        stats: MemberStopStats,
    }
}
impl MemberStopState {
    /// A member of this tgid is stopped and waits for its provider's hooks.
    pub(crate) fn is_held(&self, tgid: u32) -> bool {
        self.held.contains_key(&tgid)
    }

    /// A stop staged this pinned identity.
    pub(crate) fn staged_by_stop(&self, identity: &(u64, u64)) -> bool {
        self.stop_staged.contains(identity)
    }

    /// Records a provider identity staged by a stop, bounded: past the
    /// cap an identity is not retained and the overflow counts. Its
    /// staging then files the first-use row (one redundant row at worst,
    /// the safe direction).
    pub(crate) fn note_stop_staged(&mut self, identity: (u64, u64)) {
        if self.stop_staged.len() < MEMBER_STOP_STAGED_CAP || self.stop_staged.contains(&identity) {
            self.stop_staged.insert(identity);
        } else {
            self.stats.stop_staged_overflow = self.stats.stop_staged_overflow.saturating_add(1);
        }
    }
    /// Records a refused staging (bounded like the settled set: past the
    /// cap a refused identity is not retained and counted, and its hold
    /// ends at the bound instead). Re-recording a retained identity is
    /// free at any size.
    pub(crate) fn note_refused(&mut self, identity: Stamp) {
        if self.refused.contains(&identity) || self.refused.len() < MEMBER_STOP_REFUSED_CAP {
            self.refused.insert(identity);
        } else {
            self.stats.refused_overflow = self.stats.refused_overflow.saturating_add(1);
        }
    }
    /// Records the maps key a staged identity pinned under. Every staging
    /// records, held or not: the intake and the drain race to queue first,
    /// so conditioning on the stop mark would miss drain-first holds, and
    /// only held identities are ever consulted. Bounded like the staged
    /// set: past the cap the key goes unrecorded, counted with the staged
    /// overflow, and the hold keeps the bound backstop. Re-recording a
    /// retained identity overwrites in place at any size.
    pub(crate) fn note_staged_key(&mut self, identity: (u64, u64), key: ObjectKey) {
        if self.staged_keys.len() < MEMBER_STOP_STAGED_CAP
            || self.staged_keys.contains_key(&identity)
        {
            self.staged_keys.insert(identity, key);
        } else {
            self.stats.stop_staged_overflow = self.stats.stop_staged_overflow.saturating_add(1);
        }
    }
}
/// Service totals, for the diagnostic summary and the tests.
#[derive(Debug, Default, Clone, Copy, PartialEq, Eq)]
pub(crate) struct MemberStopStats {
    pub(crate) stopped: u64,
    pub(crate) cleared_files: u64,
    pub(crate) provider_holds: u64,
    pub(crate) attached_resumes: u64,
    pub(crate) timed_out: u64,
    /// Provider mappers resumed because their staging was refused.
    pub(crate) refused_resumes: u64,
    pub(crate) unreadable: u64,
    pub(crate) departed: u64,
    /// Stopped members kept for a retry: not pinnable, membership
    /// unverified, or no signal authority for the resume.
    pub(crate) resume_unavailable: u64,
    /// Rows whose tgid now names a process outside the run tree.
    pub(crate) not_members: u64,
    /// Members resumed at the bound without a pin or a verified
    /// membership (their files unproven): named first-use gap.
    pub(crate) forced_resumes: u64,
    /// Stopped members moved out of the run tree, resumed.
    pub(crate) moved_out_resumes: u64,
    /// Members resumed with their stopping file unproven (neither
    /// cleared nor staged): named first-use gap.
    pub(crate) unproven_resumes: u64,
    /// Held or pending members resumed unattached when the watchdog was
    /// lost: named first-use gap.
    pub(crate) lost_guard_resumes: u64,
    /// Stop-staged identities not retained past the cap (an unrecorded
    /// staging files its own first-use row, or its hold keeps the bound
    /// backstop).
    pub(crate) stop_staged_overflow: u64,
    /// Refused stagings not retained past the cap (their holds keep the
    /// bound backstop, counted as timed-out there).
    pub(crate) refused_overflow: u64,
    /// Members resumed unproven because a mapped file is FUSE-backed.
    pub(crate) fuse_resumes: u64,
    /// Release-time maps reads that waited out a member's in-flight hook
    /// invocation because no grace period was proven.
    pub(crate) unsettled_reads: u64,
}
/// Backstop coverage from the service totals: `(attached, unattached)`.
///
/// `attached` counts provider mappers held until their probes attached.
/// `unattached` counts provider mappers resumed before attach — every
/// one of which filed the named first-use row, so `unattached == 0`
/// with `attached > 0` proves every stopped mapper that reached a
/// counted end during the window attached; end-release resumes are
/// post-window by design and intentionally uncounted. All
/// other ends are neutral here: provider-free releases, members that
/// exited while held (they never ran unattached), proven non-members,
/// still-stopped retries, cap overflows (whose staging files the row
/// itself), and read waits. The destructure is exhaustive on purpose:
/// a new end state fails to compile until it is classified.
pub(crate) fn member_stop_coverage(stats: &MemberStopStats) -> (u64, u64) {
    let MemberStopStats {
        stopped: _,
        cleared_files: _,
        provider_holds: _,
        attached_resumes,
        timed_out,
        refused_resumes,
        unreadable,
        departed: _,
        resume_unavailable: _,
        not_members: _,
        forced_resumes,
        moved_out_resumes,
        unproven_resumes,
        lost_guard_resumes,
        stop_staged_overflow: _,
        refused_overflow: _,
        fuse_resumes,
        unsettled_reads: _,
    } = *stats;
    let unattached = refused_resumes
        .saturating_add(timed_out)
        .saturating_add(forced_resumes)
        .saturating_add(unproven_resumes)
        .saturating_add(fuse_resumes)
        .saturating_add(moved_out_resumes)
        .saturating_add(lost_guard_resumes)
        .saturating_add(unreadable);
    (attached_resumes, unattached)
}

/// Whether `tgid` is proven gone: its `/proc` directory does not exist.
/// Any other doubt keeps a stopped member's row.
pub(crate) fn process_gone(tgid: u32) -> bool {
    matches!(
        std::fs::symlink_metadata(format!("/proc/{tgid}")),
        Err(error) if error.kind() == std::io::ErrorKind::NotFound
    )
}

/// Whether a pinned process outside the run tree is still the member a
/// row stopped at `stop_ns`, moved out of the run cgroup while stopped:
/// its pinned start precedes the stop (or the stop instant proves
/// nothing: doubt resumes) and it is stopped now. Such a member is
/// resumed; any other process its number names is left as it is.
pub(crate) fn stopped_member_moved_out(pin: &crate::process::PidPin, stop_ns: u64) -> bool {
    pin.start_time()
        .is_some_and(|start| there_at(start, At::Record(stop_ns)) != There::BornLater)
        && crate::attach::member_stop::process_stopped(pin.pid())
        && pin.still_the_same()
}

/// Opens the file a maps row names. The `map_files` link follows the
/// VMA's own file and needs `CAP_CHECKPOINT_RESTORE` or `CAP_SYS_ADMIN`;
/// without either (or when that open fails) the row's path is opened
/// through the member's root. Either way the opened file must
/// still be the row's (see [`opened_row_file`]). A refusal only means the
/// row is not proven this pass.
fn open_exec_row(
    proc: &crate::process::ProcPin<'_>,
    pid: u32,
    row: &ExecRow,
    deadline: std::time::Instant,
    io: &mut dyn MemberStopIo,
) -> Result<(std::fs::File, std::fs::Metadata), String> {
    use std::os::unix::ffi::OsStrExt as _;
    #[cfg(test)]
    if let Some(injected) = super::tests::member_stop_charge::injected_open(row.key) {
        return injected;
    }
    let ask = &mut |file: &std::fs::File| kernel_file_within(io, file, deadline);
    if let Ok(file) = proc.open_mapped_file(row.start, row.end, deadline) {
        return opened_row_file(file, row, true, ask);
    }
    let path = scopekit_procfs::maps::deleted_name(&row.path).unwrap_or(&row.path);
    let mut rooted = std::ffi::OsString::from(format!("/proc/{pid}/root"));
    rooted.push(std::ffi::OsStr::from_bytes(path));
    let file =
        std::fs::File::open(&rooted).map_err(|error| format!("opening member file: {error}"))?;
    opened_row_file(file, row, false, ask)
}

impl Engine {
    /// Member-stop backstop coverage: provider mappers held until
    /// their probes attached, and provider mappers resumed before
    /// attach (each of which filed a first-use row). `(0, 0)` where
    /// the hook never ran. See [`member_stop::member_stop_coverage`].
    pub(crate) fn member_stop_coverage(&self) -> (u64, u64) {
        member_stop_coverage(&self.member_stops.stats)
    }

    /// Whether any member is stopped by this capture right now.
    #[cfg(test)]
    pub(crate) fn member_stops_held(&self) -> bool {
        !self.member_stops.held.is_empty()
    }

    /// [`MEMBER_STOP_MEMBER_BUDGET`], or its test override.
    fn member_budget(&self) -> std::time::Duration {
        #[cfg(test)]
        if let Some(budget) = self.member_stops.member_budget {
            return budget;
        }
        MEMBER_STOP_MEMBER_BUDGET
    }

    #[cfg(test)]
    pub(crate) fn member_stop_stats_for_test(&self) -> MemberStopStats {
        self.member_stops.stats
    }

    /// Adds a provider identity to `tgid`'s hold (test seam for a
    /// multi-provider hold). Returns whether the hold exists.
    #[cfg(test)]
    pub(crate) fn add_held_provider_for_test(&mut self, tgid: u32, identity: Stamp) -> bool {
        self.member_stops
            .held
            .get_mut(&tgid)
            .map(|held| held.providers.push(identity))
            .is_some()
    }

    /// Whether `identity`'s staging was refused (test probe for the
    /// refusal record each staging-refusal site owes its holds).
    #[cfg(test)]
    pub(crate) fn hold_refused_for_test(&self, identity: Stamp) -> bool {
        self.member_stops.refused.contains(&identity)
    }

    /// Whether `identity`'s provider file is attached (test probe for
    /// the attach side of the hold-state precedence: live slots with
    /// real stamps and links).
    #[cfg(test)]
    pub(crate) fn provider_attached_for_test(
        &self,
        identity: (u64, u64),
        session: &dyn EngineSession,
    ) -> bool {
        self.provider_object_attached(identity, session)
    }

    #[cfg(test)]
    pub(crate) fn resume_member_for_test(
        io: &mut dyn MemberStopIo,
        pin: &crate::process::PidPin,
    ) -> bool {
        Self::resume_member(io, pin)
    }

    /// [`Self::resume_member`] with the signal send replaced.
    #[cfg(test)]
    pub(crate) fn resume_member_with_for_test(
        io: &mut dyn MemberStopIo,
        pin: &crate::process::PidPin,
        send: &mut dyn FnMut(&crate::process::PidPin) -> Result<(), String>,
    ) -> bool {
        Self::resume_member_with(io, pin, send)
    }

    /// The FUSE-backed and the overlay devices of a stopped member's
    /// mount namespace.
    fn member_mount_devices(
        &self,
        proc: &crate::process::ProcPin<'_>,
        deadline: std::time::Instant,
    ) -> Result<(BTreeSet<u64>, BTreeSet<u64>), String> {
        #[cfg(test)]
        if self.member_stops.fuse_devs.is_some() || self.member_stops.overlay_devs.is_some() {
            return Ok((
                self.member_stops.fuse_devs.clone().unwrap_or_default(),
                self.member_stops.overlay_devs.clone().unwrap_or_default(),
            ));
        }
        let mountinfo = proc.read_mountinfo(deadline, MEMBER_STOP_MAPS_BYTES)?;
        Ok((fuse_devices(&mountinfo), overlay_devices(&mountinfo)))
    }

    /// Pins a stopped member (tests can script the failure).
    fn open_member_pin(&self, tgid: u32) -> Result<crate::process::PidPin, String> {
        #[cfg(test)]
        if self.member_stops.pin_fail.contains(&tgid) {
            return Err(format!("scripted pin failure for {tgid}"));
        }
        crate::process::PidPin::open(tgid)
    }

    /// Holds `pin` as if a provider staging were pending since `since_ns`.
    #[cfg(test)]
    pub(crate) fn hold_member_for_test(
        &mut self,
        tgid: u32,
        pin: crate::process::PidPin,
        since_ns: u64,
    ) {
        self.member_stops.held.insert(
            tgid,
            HeldMember {
                pin,
                files: Vec::new(),
                providers: vec![Stamp::joined(
                    u64::MAX,
                    scopekit_identity::file::change::Pin::from_parts(u64::MAX, 0, (0, 0)),
                )],
                since_ns,
            },
        );
    }

    /// One service pass: takes new pending rows, proves their files,
    /// stages providers (and attaches them at once when the engine can),
    /// and resumes every member whose hold is done. Never fails the
    /// capture: every refusal resumes the member and counts.
    pub(crate) fn service_member_stops(
        &mut self,
        io: &mut dyn MemberStopIo,
        session: &mut dyn EngineSession,
        now_ns: Option<u64>,
    ) {
        if self.module_only_active() {
            // Module-only never starts the stop hooks, so no member is
            // ever stopped or scanned here. Resume-only defense: a held
            // member (impossible when hooks never started) drains
            // without intake, maps reads or staging.
            self.member_stops.disabled = true;
            if !self.member_stops.held.is_empty() || !self.member_stops.retrying.is_empty() {
                self.drain_after_guard_loss(io, now_ns.or_else(crate::attach::monotonic_ns));
            }
            return;
        }
        if self.member_stops.disabled {
            self.drain_after_guard_loss(io, now_ns.or_else(crate::attach::monotonic_ns));
            return;
        }
        if io.guard_lost() {
            // Without the watchdog an observer death would leave members
            // stopped: stop stopping, and resume everyone now.
            self.member_stops.disabled = true;
            if crate::run::capture_diagnostics_on() {
                eprintln!("p11scope: member-stop watchdog gone; run member stops disabled");
            }
            self.release_after_guard_loss(
                io,
                &*session,
                now_ns.or_else(crate::attach::monotonic_ns),
            );
            return;
        }
        let Some(now_ns) = now_ns.or_else(crate::attach::monotonic_ns) else {
            return;
        };
        // Bounds first: a held member never waits on this pass's intake.
        self.resolve_member_holds(io, &*session, now_ns);
        // A failed table read skips only the intake: held members' bounds
        // are still enforced.
        let pending = match io.pending() {
            Ok(pending) => pending,
            Err(error) => {
                if crate::run::capture_diagnostics_on() {
                    eprintln!("p11scope: member stop table unreadable: {error}");
                }
                Vec::new()
            }
        };
        // Bounded intake, oldest stop first: the rest stay stopped with
        // their rows for the next pass (their bound runs from their own
        // stop), so a fork or loader burst never stalls the capture tick.
        let mut pending: Vec<_> = pending
            .into_iter()
            .filter(|(tgid, _)| !self.member_stops.held.contains_key(tgid))
            .collect();
        pending.sort_by_key(|(tgid, stop)| (stop.hook_ts_ns, *tgid));
        #[cfg(test)]
        let cap = self
            .member_stops
            .intake_cap
            .unwrap_or(MEMBER_STOP_INTAKE_PER_PASS);
        #[cfg(not(test))]
        let cap = MEMBER_STOP_INTAKE_PER_PASS;
        #[cfg(test)]
        let budget = self
            .member_stops
            .pass_budget
            .unwrap_or(MEMBER_STOP_PASS_BUDGET);
        #[cfg(not(test))]
        let budget = MEMBER_STOP_PASS_BUDGET;
        let pass_deadline = crate::clock::now() + budget;
        let mut staged = false;
        for (tgid, stop) in pending.into_iter().take(cap) {
            if crate::clock::now() >= pass_deadline {
                break;
            }
            staged |= self.intake_member_stop(io, tgid, stop, now_ns, pass_deadline);
        }
        if staged {
            self.service_learned_files();
        }
        // A held member waits on the attach: try it now rather than
        // after the rest of the tick (a no-op when nothing is staged).
        if !self.member_stops.held.is_empty() {
            self.apply_learned_staging(session);
        }
        self.resolve_member_holds(io, &*session, now_ns);
    }

    /// Takes one new stopped member. Returns whether it staged a
    /// provider (the hold then waits for the attach).
    fn intake_member_stop(
        &mut self,
        io: &mut dyn MemberStopIo,
        tgid: u32,
        stop: MemberStop,
        now_ns: u64,
        pass_deadline: std::time::Instant,
    ) -> bool {
        // A row kept for a retry counts once.
        let first_seen = self.member_stops.retrying.remove(&tgid);
        if first_seen.is_none() {
            self.member_stops.stats.stopped = self.member_stops.stats.stopped.saturating_add(1);
        }
        // The bound runs from the kernel's stop (the same monotonic clock).
        let since_ns = stop_since(&stop, first_seen, now_ns);
        let pin = match self.open_member_pin(tgid) {
            Ok(pin) => pin,
            Err(_) if process_gone(tgid) => {
                // Gone before its row was read: nothing is stopped.
                let _ = io.withdraw(tgid);
                self.member_stops.stats.departed =
                    self.member_stops.stats.departed.saturating_add(1);
                return false;
            }
            Err(error) => {
                // Alive but not pinnable now (descriptor or /proc
                // pressure): the row stays for a later pass, within the
                // bound.
                self.retry_or_force(io, tgid, since_ns, now_ns, &error);
                return false;
            }
        };
        match io.is_run_member(&pin) {
            Ok(true) => {}
            Ok(false) if stopped_member_moved_out(&pin, since_ns) => {
                // The stopped member itself, moved out of the run cgroup:
                // no longer this run's to hold, but never left stopped.
                // Its stopping file stays unproven and it may come back
                // into the tree, so the named first-use gap is filed (the
                // same row its forced twin files).
                if Self::resume_member(io, &pin) {
                    self.member_stops.stats.moved_out_resumes =
                        self.member_stops.stats.moved_out_resumes.saturating_add(1);
                    if crate::run::capture_diagnostics_on() {
                        eprintln!("p11scope: stopped member {tgid} left the run tree; resumed");
                    }
                    self.note_first_use_gap(tgid, "it left the run tree while stopped");
                } else {
                    self.retry_or_force(io, tgid, since_ns, now_ns, "no signal authority");
                }
                return false;
            }
            Ok(false) => {
                // Not a run member (any more): the stopped member is gone
                // and its number names another process, which is left
                // exactly as it is.
                let _ = io.withdraw(tgid);
                self.member_stops.stats.not_members =
                    self.member_stops.stats.not_members.saturating_add(1);
                return false;
            }
            Err(error) => {
                self.retry_or_force(
                    io,
                    tgid,
                    since_ns,
                    now_ns,
                    &format!("membership unverified: {error}"),
                );
                return false;
            }
        }
        let deadline = (crate::clock::now() + self.member_budget()).min(pass_deadline);
        #[cfg(test)]
        let scripted_maps_failure = self.member_stops.maps_fail.contains(&tgid);
        #[cfg(not(test))]
        let scripted_maps_failure = false;
        let rows = pin
            .open_proc_dir()
            .and_then(|proc| {
                if scripted_maps_failure {
                    return Err("scripted maps failure".to_string());
                }
                let maps = proc.read_maps(deadline, MEMBER_STOP_MAPS_BYTES)?;
                let (fuse, overlay) = self.member_mount_devices(&proc, deadline)?;
                Ok((
                    proc,
                    with_stopping_row(exec_rows(&maps), &stop, &overlay),
                    fuse,
                ))
            })
            .map(|(proc, rows, fuse)| {
                // A FUSE-backed file is never opened: its server may be
                // another stopped member, and the open would block this
                // thread (and every bound) until it ran again.
                let (fuse_rows, rows): (Vec<_>, Vec<_>) = rows
                    .into_iter()
                    .partition(|row| fuse.contains(&row.maps_dev) || fuse.contains(&row.key.dev));
                (
                    self.prove_member_rows(&pin, &proc, rows, deadline, io),
                    fuse_rows,
                )
            });
        let ((cleared, providers, walk_unproven), fuse_rows) = match rows {
            Ok(proven) => proven,
            Err(error) => {
                self.member_stops.stats.unreadable =
                    self.member_stops.stats.unreadable.saturating_add(1);
                if crate::run::capture_diagnostics_on() {
                    eprintln!("p11scope: stopped run member {tgid} unreadable: {error}; resumed");
                }
                self.resume_or_force(io, &pin, since_ns, now_ns);
                // Nothing about its stopping file is proven: it may be a
                // provider whose first calls now run unwatched.
                self.note_first_use_gap(tgid, "its maps were unreadable");
                return false;
            }
        };
        for key in &cleared {
            self.clear_member_file(io, *key);
        }
        if !fuse_rows.is_empty() {
            // Unproven, so the named gap; cleared, so later mappers are
            // not stopped on them again (the owned-tree watch still
            // learns a FUSE-backed provider).
            for row in fuse_rows.iter().take(MEMBER_STOP_FILES_PER_MEMBER) {
                self.clear_member_file(io, row.key);
            }
            self.member_stops.stats.fuse_resumes =
                self.member_stops.stats.fuse_resumes.saturating_add(1);
            self.note_first_use_gap(tgid, "a mapped file is FUSE-backed");
        }
        // A file not proven (the stopping file unmapped or unreadable, or
        // a row the walk left unproven) stays uncleared, so a later mapper
        // stops and tries again. This member runs with it unproven, now or
        // after a hold for another provider: it may be a provider, so the
        // named first-use gap is filed.
        let stopping_proven = cleared.contains(&stop.file)
            || self.member_stops.cleared.contains(&stop.file)
            || providers.iter().any(|(key, _)| *key == stop.file);
        if !stopping_proven || walk_unproven {
            self.member_stops.stats.unproven_resumes =
                self.member_stops.stats.unproven_resumes.saturating_add(1);
            self.note_first_use_gap(tgid, "a mapped file was not proven");
        }
        if providers.is_empty() {
            self.resume_or_force(io, &pin, since_ns, now_ns);
            return false;
        }
        // Read only after its bound: staged, but resumed at once, and
        // its first calls may run before the probes.
        let too_late = now_ns.saturating_sub(since_ns) >= MEMBER_STOP_HOLD_NS;
        let mut files = Vec::new();
        let mut identities = Vec::new();
        for (key, candidate) in providers {
            files.push(key);
            let identity = candidate.stamp;
            identities.push(identity);
            let is_copy = candidate.changed_copy;
            // The watch of the run tree can have queued it before: the program
            // is stopped all the same, so nothing of it is missed yet.
            let queued = self.learn.is_queued(identity.numbers());
            if !queued && !is_copy && self.learned_is_settled(identity) {
                continue;
            }
            if !too_late {
                self.member_stops.note_stop_staged(identity.numbers());
            }
            if queued && !is_copy {
                continue;
            }
            if let Some(refused) = self.learn.queue_candidate(candidate) {
                self.refuse_learned_candidate(refused);
            }
        }
        if too_late {
            for key in &files {
                self.clear_member_file(io, *key);
            }
            self.resume_or_force(io, &pin, since_ns, now_ns);
            self.note_unattached_resume(tgid);
            return true;
        }
        self.member_stops.stats.provider_holds =
            self.member_stops.stats.provider_holds.saturating_add(1);
        self.member_stops.held.insert(
            tgid,
            HeldMember {
                pin,
                files,
                providers: identities,
                since_ns,
            },
        );
        true
    }

    /// Whether the file of the stop is a copy that its container made since the
    /// file before became known. It shows the numbers of that one, whose hooks
    /// do not see it. Where the hook gives no answer it is not said to be one:
    /// then the program waits for hooks that do not come, and the report has
    /// that.
    fn is_a_changed_copy(
        &self,
        io: &mut dyn MemberStopIo,
        stopped: MemberFileKey,
        file: &std::fs::File,
        numbers: (u64, u64),
        deadline: std::time::Instant,
    ) -> bool {
        if !scopekit_identity::file::probe::fd_is_on_overlayfs(file) {
            return false;
        }
        let known = self.known_files(numbers);
        !known.is_empty()
            && known.len() <= KNOWN_FILES_PER_STOP
            && known.iter().all(|file| {
                kernel_file_within(io, file, deadline).is_some_and(|key| key != stopped)
            })
    }

    /// A provider mapper resumed before its probes attached: counted, and
    /// the named first-use row is filed (its first calls may be missed).
    fn note_unattached_resume(&mut self, tgid: u32) {
        self.member_stops.stats.timed_out = self.member_stops.stats.timed_out.saturating_add(1);
        self.note_first_use_gap(tgid, "hold bound");
    }

    /// Files the named first-use row for a member resumed before any
    /// probe of a file it may use was attached (one deduped row per
    /// capture; over-reporting is the safe direction).
    fn note_first_use_gap(&mut self, tgid: u32, why: &str) {
        self.member_stops.copy_users.ran_early();
        self.mark_partial(
            crate::render::LEARNED_SKIP_SUBJECT,
            crate::render::LEARNED_FIRST_RUN_REASON,
        );
        if crate::run::capture_diagnostics_on() {
            eprintln!("p11scope: run member {tgid} resumed before its provider attached ({why})");
        }
    }

    /// Proves uncleared executable rows (non-providers to clear, providers
    /// staged); each open's meter charges the engine budget, a refused
    /// charge stops the walk, and a row unreached or unproven sets the flag.
    fn prove_member_rows(
        &mut self,
        pin: &crate::process::PidPin,
        proc: &crate::process::ProcPin<'_>,
        rows: Vec<ExecRow>,
        deadline: std::time::Instant,
        io: &mut dyn MemberStopIo,
    ) -> (Vec<MemberFileKey>, ProviderRows, bool) {
        let mut seen = BTreeSet::new();
        let mut cleared = Vec::new();
        let mut providers = Vec::new();
        let (mut charged, mut unproven) = (Ok(()), false);
        for row in rows {
            if self.member_stops.cleared.contains(&row.key) || seen.contains(&row.key) {
                continue;
            }
            if charged.is_err() || seen.len() >= MEMBER_STOP_FILES_PER_MEMBER {
                unproven = true;
                break;
            }
            seen.insert(row.key);
            let Ok((file, meta)) = open_exec_row(proc, pin.pid(), &row, deadline, io) else {
                continue;
            };
            let stamp = Stamp::of(&meta);
            // Asked before the file is read, which can take the rest of the time.
            let is_copy = row.stopping
                && self.is_a_changed_copy(io, row.key, &file, stamp.numbers(), deadline);
            let naming = || match pin.pidfd() {
                Ok(fd) => crate::fanotify::loader_exe_for_pidfd(fd),
                Err(_) => (None, Some(crate::fanotify::LOADER_EXE_UNREADABLE_REASON)),
            };
            let proved;
            (proved, charged) = scopekit_elf::ProofMeter::run(&mut self.budget, |m| {
                crate::fanotify::prove_with_loader(&file, naming, m)
            });
            match proved {
                Ok(crate::fanotify::Proof::NotElf | crate::fanotify::Proof::NoProvider) => {
                    cleared.push(row.key)
                }
                // `--module` narrows discovery and `--exclude-module`
                // removes a provider: outside the selection a provider
                // is no provider for this capture, so it clears like a
                // non-provider (no staging, no hold, no first-use row).
                Ok(crate::fanotify::Proof::Provider(_))
                    if self.outside_module_selection(&file, &row.path, false) =>
                {
                    cleared.push(row.key);
                }
                Ok(crate::fanotify::Proof::Provider((loader_exe, loader_unknown_reason))) => {
                    let display_path = crate::fanotify::display_path_for(&file)
                        .unwrap_or_else(|| String::from_utf8_lossy(&row.path).into_owned());
                    providers.push((
                        row.key,
                        crate::fanotify::LearnedCandidate {
                            file,
                            stamp,
                            display_path,
                            changed_copy: is_copy,
                            brought_by: pin.start_time().map(|start| (pin.pid(), start)),
                            loader_exe,
                            loader_unknown_reason,
                            loader_pid: None,
                            run_learned: true,
                            proving_retained: false,
                        },
                    ));
                }
                // An I/O doubt is never cached: no clearance.
                Err(_) => {}
            }
        }
        // Every reached row left unanswered (unopened, doubted) is unproven too.
        let unanswered = seen.len() > cleared.len() + providers.len();
        (cleared, providers, unproven || unanswered)
    }

    /// Whether a proven provider falls outside the capture's selection:
    /// with `--module` it must be one of the named files (the mapped
    /// path verbatim, or the same file identity as a hint, followed like
    /// the scan's hints), and no `--exclude-module` input may match it
    /// (identity, basename or soname, as in the scan). A file that is
    /// `named_otherwise` need not be among the `--module` files.
    pub(in crate::discovery) fn outside_module_selection(
        &self,
        file: &std::fs::File,
        mapped_path: &[u8],
        named_otherwise: bool,
    ) -> bool {
        use crate::discovery::named_files::{Excludes, same_file};
        use std::os::unix::ffi::OsStrExt as _;
        let used = self.budget.module_sightings();
        let hints = self.inputs.module_hints();
        if !named_otherwise && !hints.is_empty() {
            let mut named = false;
            let meta = file.metadata().ok();
            for hint in hints {
                let same = |meta| same_file(hint, meta).is_some();
                if hint.as_os_str().as_bytes() == mapped_path || meta.as_ref().is_some_and(same) {
                    used.used(hint);
                    named = true;
                }
            }
            if !named {
                return true;
            }
        }
        let excludes = Excludes::look(self.budget.excludes());
        let path = std::path::Path::new(std::ffi::OsStr::from_bytes(mapped_path));
        let excluded = excludes.find(path, file);
        if let Some(input) = &excluded {
            used.used(input);
        }
        excluded.is_some()
    }
    fn clear_member_file(&mut self, io: &mut dyn MemberStopIo, key: MemberFileKey) {
        if io.clear(key).is_ok() {
            self.member_stops.stats.cleared_files =
                self.member_stops.stats.cleared_files.saturating_add(1);
            if self.member_stops.cleared.len() < MEMBER_STOP_LOCAL_CLEARED_CAP {
                self.member_stops.cleared.insert(key);
            }
        }
    }
}

#[cfg(test)]
#[path = "member_stop/tests.rs"]
mod tests;
