//! SPDX-License-Identifier: GPL-3.0-or-later
//! SPDX-FileCopyrightText: 2026 Denis Mingulov
//! split-from: src/discovery/caller_registry.rs

use super::*;

/// One caller incarnation: one (pid, start-time) generation running one
/// image. Retired incarnations are retained with frozen evidence.
#[derive(Debug, Clone)]
pub(crate) struct CallerRecord {
    pub id: CallerId,
    pub pid: u32,
    /// `/proc` start-time in clock ticks since boot (`None` when the pin
    /// is pidfd-only and `/proc` was unreadable at admission).
    pub start_time: Option<u64>,
    /// Zero-based incarnation index for this pid (admission order).
    pub incarnation: u32,
    pub exe: Option<ExeIdentity>,
    /// Display-only app hint (interpreter script/unit/snap label), sampled
    /// at admission. Never identity, admission, or join input.
    pub app_hint: Option<crate::app_hint::AppHint>,
    /// The launcher chain (nearest first), captured at admission; frozen
    /// evidence like the exe identity above.
    pub launched_by: Vec<LauncherAncestor>,
    /// Why the chain stops before a root, if it does.
    pub launcher_gap: Option<LauncherGap>,
    /// Where the chain came from (real ancestors, an init-type parent,
    /// or a read gap).
    pub launched_by_origin: LauncherOrigin,
    /// The caller's systemd unit/scope, set only for `InitParent`.
    pub launched_by_unit: Option<String>,
    /// False when the exe identity was unreadable at admission: exec
    /// changes are then undetectable and the record says so.
    pub exec_observed: bool,
    pub authority: ImageAuthority,
    pub lifecycle: CallerLifecycle,
    pub lifecycle_reason: Option<String>,
    pub first_seen_ns: u64,
    /// When the incarnation was admitted, on the observer's
    /// `CLOCK_MONOTONIC`: the boundary stale native records order
    /// against. The scan path admits after its collection, so this is
    /// the admission detection time, never the pass-start `now` that
    /// `first_seen_ns` keeps for scan-window comparisons.
    pub admitted_ns: u64,
    pub last_seen_ns: u64,
    pub retired: bool,
}

impl CallerRecord {
    /// The program as a report may show it, see [`ExeIdentity::shown`].
    pub(crate) fn shown_exe(&self) -> Option<&ExeIdentity> {
        self.exe.as_ref().and_then(ExeIdentity::shown)
    }
}

/// OS process access behind the adapter. Production reads pidfds and
/// `/proc`; scripted sources pin the exit/reuse/exec sequences in tests.
pub(crate) trait ProcessSource {
    type Pin;
    fn open(&mut self, pid: u32) -> Result<Self::Pin, String>;
    /// Whether `pin`'s process runs, has ended, or that cannot be told. What
    /// is held for a process is given up only on `Ended`; on `Unknown` it
    /// stays and a later pass asks again.
    fn life(&self, pin: &Self::Pin) -> Life;
    /// For setting something up for a process, where `Unknown` refuses like
    /// `Ended`. Its `false` is no proof of an end.
    fn proven_running(&self, pin: &Self::Pin) -> bool {
        matches!(self.life(pin), Life::Runs)
    }
    fn start_time(&self, pid: u32) -> Option<u64>;
    fn exe_identity(&self, pid: u32) -> Option<ExeIdentity>;
    /// The maps-domain exe identity of `pid`, for joining EXEC
    /// records (never a bare PID). The default reads the live
    /// process; scripted sources program their own split.
    fn exe_maps_identity(&self, pid: u32) -> Option<ExeIdentity> {
        read_exe_maps_identity(pid)
    }
    /// Display-only app hint beside the already-read `exe`, for the
    /// `admitted_start_time` generation only: sampled facts belong to
    /// that generation or the hint is dropped. `pin` is the held
    /// admission pin, borrowed across the sample. The default samples
    /// nothing: scripted sources gain no process authority here.
    fn app_hint(
        &self,
        _pid: u32,
        _exe: Option<&ExeIdentity>,
        _admitted_start_time: Option<u64>,
        _pin: &Self::Pin,
    ) -> Option<crate::app_hint::AppHint> {
        None
    }
    /// ppid (stat field 4) of `pid`, or `None` when unknown. The default
    /// knows no parentage; production and scripted sources override it.
    fn parent_pid(&self, _pid: u32) -> Option<u32> {
        None
    }
    /// `(start_time, ppid)` for `pid`. Production reads ONE stat line so
    /// reuse between two reads cannot mix generations; the default
    /// composes the two separate reads.
    fn stat_pair(&self, pid: u32) -> (Option<u64>, Option<u32>) {
        (self.start_time(pid), self.parent_pid(pid))
    }
    /// Basename of `pid`'s `/proc/<pid>/exe` link, or `None` when
    /// unreadable. The default derives it from [`exe_identity`].
    fn ancestor_exe(&self, pid: u32) -> Option<String> {
        self.exe_identity(pid)
            .and_then(|exe| exe.shown()?.path.clone())
            .map(|path| crate::render::path_basename(&path).to_string())
    }
    /// Raw `/proc/<pid>/cgroup` text, or `None` when unreadable. The
    /// default knows no cgroup; production reads the file and scripted
    /// sources replay fixture contents.
    fn cgroup_text(&self, _pid: u32) -> Option<String> {
        None
    }
    /// Parsed `NSpid` values (outermost first) of `pid`'s
    /// `/proc/<pid>/status`, or `None` when unreadable or unparsable.
    /// The walk derives container-init and pid-namespace-boundary
    /// classification from this single read. The default knows none.
    fn status_nspid(&self, _pid: u32) -> Option<Vec<u32>> {
        None
    }
    /// True when `pid` is a kernel thread (`PF_KTHREAD` in its stat
    /// flags): no exe link can exist, so it bounds the walk like init.
    /// The default never claims it.
    fn is_kthread(&self, _pid: u32) -> bool {
        false
    }
    /// True when `pid` names no live process: reaped, never existed, or
    /// a zombie awaiting its parent's `wait`. Zombies count as gone —
    /// the generation is dead even though `/proc` still parses — so a
    /// dead-but-unreaped target retires instead of re-admitting.
    fn gone(&self, pid: u32) -> bool;
    /// True when `pid` provably names no process: reaped or never
    /// lived, shown through a channel `/proc` `hidepid` cannot affect
    /// (`kill(pid, 0)` answering `ESRCH`). An unreadable-but-live pid
    /// (hidden, unpermitted, transiently unreadable) answers false:
    /// only `ESRCH` is proof, never `/proc` `ENOENT`. Zombies answer
    /// false — they still answer the signal — so this decides only
    /// stat-failure gaps, where a zombie's parseable stat never lands.
    fn proven_exited(&self, pid: u32) -> bool;
    /// Whether `pin`'s generation is affirmatively led-live right now:
    /// the pin is generation-strong (a held pidfd, never a tick-only
    /// fallback) and a fresh leader-state read shows the leader live.
    /// The leader-alive proof's only liveness input: an inconclusive
    /// read (denied, malformed, or tick-only) withholds the proof while
    /// ordinary observation continues. The default withholds: scripted
    /// sources override with their scenario truth.
    fn leader_proven_live(&self, _pid: u32, _pin: &Self::Pin) -> bool {
        false
    }
    /// A leader-exit hook plus a held process pin is not proof of a live
    /// worker. Sources without fresh original-custody task evidence defer.
    fn leader_exit_observation(
        &self,
        _pin: &Self::Pin,
        _work: &mut crate::process::leader_exit::LeaderExitReadBudget,
    ) -> crate::process::leader_exit::LeaderExitObservation {
        crate::process::leader_exit::LeaderExitObservation::Unresolved
    }
    /// Cold-admit an already-zombie leader: when `pin` names a zombie
    /// thread group with exactly one live survivor, mint the survivor
    /// from this same pin and return its exe identity for the record.
    /// `Ok(None)` means "not a cold-admittable zombie" (the ordinary
    /// gone refusal applies); `Err` is a NAMED refusal (ambiguity —
    /// never a pick — or a raced proof, which stays silent about
    /// whether the group is dead). The default never cold-admits:
    /// scripted sources gain no process authority from this hook.
    fn cold_zombie_exe(&self, _pin: &Arc<Self::Pin>) -> Result<Option<ExeIdentity>, String> {
        Ok(None)
    }
    /// Share original custody only when the source can prove its concrete type.
    /// Scripted sources do not gain process authority from an Arc wrapper.
    fn shared_semantic_custody(&self, _pin: &Arc<Self::Pin>) -> Option<Arc<PidPin>> {
        None
    }
    fn install_shared_custody_charge(&self, _pin: &mut Self::Pin, _charge: &Arc<CustodyCharge>) {}
    /// Inspect held process custody without duplicating its pidfd. A known
    /// Detailed Arc can be reused after this check without a pidfd duplicate.
    fn semantic_custody_ref<'pin>(&self, _pin: &'pin Self::Pin) -> Option<&'pin PidPin> {
        None
    }
}

/// The maps-domain exe identity of `pid`: the `/proc/<pid>/exe`
/// link text plus the link's own mapped `(dev, ino)` — the probe
/// opens `/proc/<pid>/exe` itself, never the readlink target, so a
/// path swapped in under a user-writable dir can neither redirect
/// the probe nor hang the root observer on a FIFO. `None` when
/// unreadable or unmappable. This is the device domain the kernel's
/// EXEC pair lives in; the stat-domain [`read_exe_identity`] feeds
/// the caller adapter and the C1b confirmation read instead, so the
/// two compare like for like there and this one compares like for
/// like with EXEC records here. Only the link and the executable's
/// metadata are read — no cwd, cmdline, or environ.
pub(crate) fn read_exe_maps_identity_with(
    pid: u32,
    maps: impl Fn(&str) -> Option<scopekit_identity::KernelExeId>,
) -> Option<ExeIdentity> {
    let proc_exe = format!("/proc/{pid}/exe");
    let link = std::fs::read_link(&proc_exe).ok()?;
    let link_text = ExeIdentity::display_path(link.to_string_lossy().into_owned());
    let metadata = std::fs::metadata(&proc_exe).ok()?;
    let (dev, ino) = maps(&proc_exe)?.words();
    Some(ExeIdentity {
        dev,
        ino,
        mtime_secs: metadata.mtime(),
        mtime_nanos: metadata.mtime_nsec(),
        path: Some(link_text),
    })
}

/// The maps-domain exe identity of `pid` through the real mapping
/// probe, opening `/proc/<pid>/exe` itself.
pub(crate) fn read_exe_maps_identity(pid: u32) -> Option<ExeIdentity> {
    read_exe_maps_identity_with(
        pid,
        crate::discovery::unbound_exe::real_maps_identity_proc_exe_link,
    )
}

/// The exe identity of `pid` (`/proc/<pid>/exe` metadata plus its link
/// text), or `None` when unreadable. One reader for the caller adapter and
/// the C1b confirmation read, so the two compare like for like.
///
/// A main thread that has ended has no program any more. When one other
/// thread goes on, it is read there: the threads of a process share it.
pub(crate) fn read_exe_identity(pid: u32) -> Option<ExeIdentity> {
    exe_identity_at(&format!("/proc/{pid}/exe")).or_else(|| {
        let tid = (crate::process::look(pid).gone())
            .then(|| crate::discovery::retained_member::lone_survivor(pid))??;
        exe_identity_at(&format!("/proc/{pid}/task/{tid}/exe"))
    })
}

fn exe_identity_at(path: &str) -> Option<ExeIdentity> {
    let metadata = match exe_metadata(path) {
        Ok(metadata) => metadata,
        Err(error) => return refused_exe(path, &error),
    };
    let link = std::fs::read_link(path)
        .ok()
        .map(|path| path.to_string_lossy().into_owned());
    exe_identity_from_followed_metadata(&metadata, link)
}

/// The file behind `/proc/<pid>/exe`.
fn exe_metadata(path: &str) -> std::io::Result<std::fs::Metadata> {
    #[cfg(test)]
    if let Some(folder) = REFUSED_FOLDER.with_borrow(Clone::clone)
        && std::fs::read_link(path)?.starts_with(folder)
    {
        return Err(std::io::ErrorKind::PermissionDenied.into());
    }
    std::fs::metadata(path)
}

#[cfg(test)]
thread_local! {
    /// Programs in this folder are refused to this thread, as those on a
    /// user's own FUSE mount are to root.
    pub(crate) static REFUSED_FOLDER: std::cell::RefCell<Option<std::path::PathBuf>> =
        const { std::cell::RefCell::new(None) };
}

/// Only a refusal of the file itself counts: it lasts as long as the program
/// runs, and the link of a process the observer may not look at does not read.
fn refused_exe(path: &str, error: &std::io::Error) -> Option<ExeIdentity> {
    if error.kind() != std::io::ErrorKind::PermissionDenied {
        return None;
    }
    let link = std::fs::read_link(path).ok()?;
    ExeIdentity::of_refused_file(link.to_string_lossy().into_owned())
}

/// [`read_exe_identity`] without the link text where that is no part of the
/// identity.
pub(crate) fn read_exe_image(pid: u32) -> Option<ExeIdentity> {
    let path = format!("/proc/{pid}/exe");
    match exe_metadata(&path) {
        Ok(metadata) => exe_identity_from_followed_metadata(&metadata, None),
        Err(error) => refused_exe(&path, &error),
    }
}

/// Build the exe identity from already-followed `/proc/<pid>/exe`
/// metadata: `None` unless the metadata is a regular file. A magic
/// link that refused the follow must never become an exe identity —
/// its link inode is stable per pid, so it would compare equal
/// across execs and falsely claim an observed image.
pub(super) fn exe_identity_from_followed_metadata(
    metadata: &std::fs::Metadata,
    link: Option<String>,
) -> Option<ExeIdentity> {
    // A magic link that refused the follow returns the link itself
    // (a symlink on the procfs device): never an exe identity.
    if !metadata.is_file() {
        return None;
    }
    Some(ExeIdentity {
        dev: metadata.dev(),
        ino: metadata.ino(),
        mtime_secs: metadata.mtime(),
        mtime_nanos: metadata.mtime_nsec(),
        path: link.map(ExeIdentity::display_path),
    })
}

/// The gap for an ancestor whose stat line would not parse. Only a
/// `hidepid`-independent exit proof (`kill(pid, 0)` answering `ESRCH`)
/// names the exit: `/proc` `ENOENT` is ambiguous under a hiding mount,
/// so an unreadable-but-answering pid is hidden-alive, never presumed
/// exited. Never a guess, and no mount table is read.
pub(super) fn launcher_read_gap<Source: ProcessSource>(source: &Source, pid: u32) -> LauncherGap {
    let reason = if source.proven_exited(pid) {
        LAUNCHER_GAP_EXITED
    } else {
        LAUNCHER_GAP_HIDEPID
    };
    LauncherGap {
        subject: LAUNCHER_GAP_SUBJECT,
        reason: reason.into(),
    }
}

/// Collapse runs of adjacent identical launcher wrappers (same exe and
/// label, with at least one name present) for `-v`/JSON: each run keeps
/// its nearest link with the count of additional folded ancestors (`0`
/// when nothing folded). Records keep the raw chain; both emitters share
/// this helper so they cannot drift.
pub(crate) fn collapse_launcher_chain(chain: &[LauncherAncestor]) -> Vec<(LauncherAncestor, u32)> {
    let mut collapsed: Vec<(LauncherAncestor, u32)> = Vec::with_capacity(chain.len());
    for ancestor in chain {
        let named = ancestor.exe.is_some() || ancestor.label.is_some();
        if named
            && let Some((last, folded)) = collapsed.last_mut()
            && last.exe == ancestor.exe
            && last.label == ancestor.label
        {
            *folded += 1;
            continue;
        }
        collapsed.push((ancestor.clone(), 0));
    }
    collapsed
}

/// Capture one caller incarnation's launcher chain: up to
/// [`LAUNCHER_CHAIN_DEPTH`] raw ancestors, nearest first, each as a
/// (pid, start-time) generation with its exe basename. Init (pid 1 of
/// the scope's pid namespace), the systemd user manager, container
/// inits, pid-namespace boundaries and kernel threads are never
/// recorded: an init-type immediate parent yields `InitParent` with the
/// caller's systemd unit (or nothing), while an init-type ancestor
/// above real links just ends the walk. A caller that is itself a
/// container init is an `InitParent` too: its observer-visible parent
/// did not launch it. A parent younger than its child cannot be the
/// original parent (pid reuse), so the walk stops there with the exited
/// gap. Stops cleanly (no gap) at ppid 0 (no parent in this pid
/// namespace); any other stop keeps the ancestors read so far plus a
/// named gap. Never fails, never guesses, and never touches argv,
/// environ or comm.
pub(crate) fn capture_launcher_chain<Source: ProcessSource>(
    source: &Source,
    caller_pid: u32,
    caller_start_time: Option<u64>,
    caller_ppid: Option<u32>,
) -> CapturedLauncherChain {
    let gap = |reason: &str| LauncherGap {
        subject: LAUNCHER_GAP_SUBJECT,
        reason: reason.into(),
    };
    // The caller's unit, read only when an init-type parent needs it.
    let caller_unit = || {
        source
            .cgroup_text(caller_pid)
            .and_then(|cgroup| crate::caller_metadata::systemd_unit_from_cgroup_text(&cgroup))
    };
    let init_parent = || CapturedLauncherChain {
        ancestors: Vec::new(),
        gap: None,
        origin: LauncherOrigin::InitParent,
        unit: caller_unit(),
    };
    let partial_origin = |ancestors: &[LauncherAncestor]| {
        if ancestors.is_empty() {
            LauncherOrigin::Gap
        } else {
            LauncherOrigin::Chain
        }
    };
    // A boundary above real ancestors ends the walk; the chain stands
    // on its own with no gap and no unit.
    let plain_stop = |ancestors| CapturedLauncherChain {
        ancestors,
        gap: None,
        origin: LauncherOrigin::Chain,
        unit: None,
    };
    let Some(mut ppid) = caller_ppid else {
        return CapturedLauncherChain {
            ancestors: Vec::new(),
            gap: Some(launcher_read_gap(source, caller_pid)),
            origin: LauncherOrigin::Gap,
            unit: None,
        };
    };
    if ppid == 0 {
        // No parent in this pid namespace: a boundary like init, never
        // an empty chain.
        return init_parent();
    }
    if ppid == 1 {
        return init_parent();
    }
    // A caller that is itself a container init sits behind a
    // pid-namespace boundary by definition: its observer-visible
    // parent (a shim or host process) did not launch it.
    let caller_nspid = source.status_nspid(caller_pid);
    if caller_nspid
        .as_deref()
        .is_some_and(scopekit_procfs::status::nspid_is_container_init)
    {
        return init_parent();
    }
    let mut ancestors = Vec::new();
    let mut child_start_time = caller_start_time;
    let mut child_nspid_len = caller_nspid.map(|nspid| nspid.len());
    loop {
        if ppid == 0 {
            return plain_stop(ancestors);
        }
        if ppid == 1 {
            return plain_stop(ancestors);
        }
        let (start_time, grand) = source.stat_pair(ppid);
        let (Some(start_time), Some(grand)) = (start_time, grand) else {
            return CapturedLauncherChain {
                gap: Some(launcher_read_gap(source, ppid)),
                origin: partial_origin(&ancestors),
                unit: None,
                ancestors,
            };
        };
        // A parent younger than its child cannot be the original parent:
        // the pid was recycled after the child started.
        if child_start_time.is_some_and(|child| start_time > child) {
            let origin = partial_origin(&ancestors);
            return CapturedLauncherChain {
                ancestors,
                gap: Some(gap(LAUNCHER_GAP_EXITED)),
                origin,
                unit: None,
            };
        }
        // User-manager, container-init and pid-namespace-boundary links
        // are never shown; an immediate one reports init_parent with
        // the caller's unit, while one above real links just ends the
        // walk. A parent with fewer NSpid levels than its child lives
        // outside the child's pid namespace (a shim or host parent
        // above a container process). One status read classifies both
        // NSpid shapes. An unreadable cgroup or status fails open to
        // an ordinary ancestor: stat already proved the generation,
        // and the boundary processes are long-lived, so a
        // classification race is negligible. Same-namespace child
        // subreapers expose no `/proc` flag and stay visible links: a
        // documented known limit, never a silent rename.
        let parent_nspid = source.status_nspid(ppid);
        let is_user_manager = source
            .cgroup_text(ppid)
            .is_some_and(|cgroup| crate::caller_metadata::is_user_manager_cgroup_text(&cgroup));
        let crosses_namespace = match (child_nspid_len, parent_nspid.as_ref().map(Vec::len)) {
            (Some(child), Some(parent)) => parent < child,
            _ => false,
        };
        if is_user_manager
            || parent_nspid
                .as_deref()
                .is_some_and(scopekit_procfs::status::nspid_is_container_init)
            || crosses_namespace
        {
            if ancestors.is_empty() {
                return init_parent();
            }
            return plain_stop(ancestors);
        }
        // The fifth link was statted, start-time checked and classified
        // above, but kernel threads classify only at the exe arm below:
        // check first, so a kthread above the fourth ancestor ends the
        // walk instead of truncating it. One stat-flags read, only at
        // depth four. Ancestors are never empty here. A real fifth link
        // is read evidence, not a guess, so keeping four truncates with
        // the named gap.
        if ancestors.len() >= LAUNCHER_CHAIN_DEPTH {
            if source.is_kthread(ppid) {
                return plain_stop(ancestors);
            }
            return CapturedLauncherChain {
                ancestors,
                gap: Some(gap(LAUNCHER_GAP_TRUNCATED)),
                origin: LauncherOrigin::Chain,
                unit: None,
            };
        }
        // Pin the exe to the statted generation: a recycle between the
        // stat and the readlink must not attach the new image's name.
        // A proved recycle names the exit; so does a dead generation.
        // A live generation with no exe link at all is a kernel thread
        // (no user address space, hence no link): a boundary, never a
        // recorded link. Anything else is unreadable (no ptrace read
        // access). The walk continues from the statted parent.
        let exe = source.ancestor_exe(ppid);
        let (recheck, _) = source.stat_pair(ppid);
        let (exe, exe_gap) = match (exe, recheck) {
            (Some(name), Some(again)) if again == start_time => (Some(name), None),
            (_, Some(again)) if again != start_time => (None, Some(LAUNCHER_GAP_EXITED)),
            _ if source.gone(ppid) => (None, Some(LAUNCHER_GAP_EXITED)),
            (None, _) if source.is_kthread(ppid) => {
                if ancestors.is_empty() {
                    return init_parent();
                }
                return plain_stop(ancestors);
            }
            _ => (None, Some(LAUNCHER_GAP_EXE_UNREADABLE)),
        };
        ancestors.push(LauncherAncestor {
            pid: ppid,
            start_time: Some(start_time),
            exe,
            label: None,
            exe_gap,
        });
        if grand == 0 {
            return plain_stop(ancestors);
        }
        child_start_time = Some(start_time);
        child_nspid_len = parent_nspid.map(|nspid| nspid.len());
        ppid = grand;
    }
}

/// Production source: `PidPin` identity, `/proc` start-time and exe.
pub(crate) struct OsProcessSource;

impl ProcessSource for OsProcessSource {
    type Pin = PidPin;

    fn open(&mut self, pid: u32) -> Result<PidPin, String> {
        PidPin::open(pid)
    }

    fn life(&self, pin: &PidPin) -> Life {
        pin.life()
    }

    fn start_time(&self, pid: u32) -> Option<u64> {
        process_start_time(pid).ok()
    }

    fn stat_pair(&self, pid: u32) -> (Option<u64>, Option<u32>) {
        process_stat_pair(pid)
    }

    fn exe_identity(&self, pid: u32) -> Option<ExeIdentity> {
        read_exe_identity(pid)
    }

    fn app_hint(
        &self,
        pid: u32,
        exe: Option<&ExeIdentity>,
        admitted_start_time: Option<u64>,
        pin: &PidPin,
    ) -> Option<crate::app_hint::AppHint> {
        crate::app_hint::sample_for_pid(pid, exe, admitted_start_time, pin)
    }

    fn cgroup_text(&self, pid: u32) -> Option<String> {
        scopekit_procfs::cgroup::read_cgroup_path(format!("/proc/{pid}/cgroup")).ok()
    }

    fn status_nspid(&self, pid: u32) -> Option<Vec<u32>> {
        scopekit_procfs::status::read_status_path(format!("/proc/{pid}/status"))
            .ok()
            .and_then(|status| scopekit_procfs::status::parse_nspid(&status))
    }

    fn is_kthread(&self, pid: u32) -> bool {
        process_is_kthread(pid)
    }

    fn gone(&self, pid: u32) -> bool {
        // One stat read classifies both a reaped and an unreaped exit.
        look(pid).gone()
    }

    fn proven_exited(&self, pid: u32) -> bool {
        number_is_free(pid)
    }

    fn leader_proven_live(&self, pid: u32, pin: &PidPin) -> bool {
        // Affirmative only, in the legacy order (a state read, then
        // the pin): a live stat for the numeric pid plus a held pidfd
        // for the pinned generation. The held pidfd rules out reuse
        // between the pin's open and this read (the tgid cannot name
        // another process while its group lives), so the live state is
        // the pinned leader's. A fallback pin never proves: equal
        // ticks cannot distinguish two generations. One stat and one
        // pidfd poll, never a native query.
        pin.has_pidfd()
            && matches!(look(pid), Look::Held(stat) if !stat.dead())
            && pin.still_the_same()
    }

    fn leader_exit_observation(
        &self,
        pin: &PidPin,
        work: &mut crate::process::leader_exit::LeaderExitReadBudget,
    ) -> crate::process::leader_exit::LeaderExitObservation {
        pin.leader_exit_observation(work)
    }

    fn cold_zombie_exe(&self, pin: &Arc<PidPin>) -> Result<Option<ExeIdentity>, String> {
        if !pin.main_thread_gone() {
            return Ok(None);
        }
        // A scratch budget bounds the mint's own charges; the mint is a
        // handful of local reads, never pass work.
        let mut work = CaptureWorkBudget::default();
        match cold_admit_member(pin, &mut work) {
            Ok(minted) => {
                let exe = minted.member.read_exe_identity();
                drop(minted);
                // A member whose exe is unreadable proves nothing: fail
                // closed to the ordinary gone refusal.
                Ok(exe)
            }
            Err(ColdRefusal::Ambiguous(reason)) => Err(reason),
            Err(ColdRefusal::Dead) => Ok(None),
            // A raced proof stays silent about whether the group is
            // dead, so it keeps its own reason instead of the generic
            // gone refusal (which would falsely claim an exit).
            Err(ColdRefusal::Raced) => {
                Err("admission raced a thread change; retries on the next observation".to_string())
            }
        }
    }

    fn shared_semantic_custody(&self, pin: &Arc<PidPin>) -> Option<Arc<PidPin>> {
        Some(Arc::clone(pin))
    }

    fn install_shared_custody_charge(&self, pin: &mut PidPin, charge: &Arc<CustodyCharge>) {
        pin.install_shared_custody_charge(charge.clone());
    }

    fn semantic_custody_ref<'pin>(&self, pin: &'pin PidPin) -> Option<&'pin PidPin> {
        Some(pin)
    }
}
