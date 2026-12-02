//! SPDX-License-Identifier: GPL-3.0-or-later
//! SPDX-FileCopyrightText: 2026 Denis Mingulov <denis@mingulov.com>
//! Caller incarnations and the module/caller usage registry (inventory).
//!
//! The adapter turns OS process identity into inventory-grade caller
//! records: a stable capture-local caller ID per incarnation, where an
//! incarnation is one (pid, start-time) generation running one executable
//! image. Identity is pidfd-pinned with a `/proc` start-time fallback
//! (the `PidPin` authority); PID reuse and exec retire the old incarnation
//! and mint a new ID, so two incarnations never merge. Usage evidence is
//! retained after caller exit or module unload: retirement freezes counts,
//! it never deletes them.
//!
//! The registry keys edges by (caller incarnation, module instance) with
//! bounded cumulative entry counts (saturating, with an explicit flag),
//! first/last-seen timestamps on the capture clock, and per-endpoint
//! lifecycle. Mapping evidence and observed entries are separate columns:
//! a mapped-but-quiet caller is never reported as active. Mutations stage
//! behind a publication revision and become visible only at `publish`, so
//! inventory facts cross the same batch boundary as discovery facts.

pub(crate) mod instance_input;
pub(crate) mod module_init;

use instance_input::{
    AdmittedInstance, AdmittedInstanceCall, InstanceRetirement, InstanceSemanticLoss,
    RegistryInstanceId,
};

use crate::attach::capture::{DomainCookie, NativeDomainId};
use crate::discovery::native_binding::{BindingCensus, BoundImage, UnboundReason};
use crate::discovery::retained_member::RetainedGroupMember;
use crate::discovery::scan::CaptureWorkBudget;
use crate::discovery::sweep_attribution::{ReservationOwner, SegmentPolicy};
use crate::process::CustodyCharge;
use crate::process::{
    PidPin, generation_dead, leader_stat_live, process_is_kthread, process_is_zombie,
    process_proven_exited, process_start_time, process_stat_pair,
};
pub(crate) mod metadata;

use crate::semantics_edge::resources::{SemanticResourceRefusal, SemanticResourceReserver};
use crate::semantics_edge::{
    EdgeSemantics, MAX_EDGE_MECHANISMS, MAX_EDGE_PROVENANCE_FUNCTIONS, MAX_EDGE_PROVENANCE_RETURNS,
    SEMANTIC_OBSERVED, SemanticCall,
};
use crate::semantics_objects::journal::ConsumptionOrdinal;
use crate::semantics_objects::journal::joint_audit::{DisposedJointQuantum, IngestedJointQuantum};
use crate::semantics_objects::journal::joint_driver::{
    JointCaptureOwner, RawJointQuantum, RawQuantumIdentity,
};
use anyhow::{Result, anyhow, bail};
use std::collections::{BTreeMap, BTreeSet, HashMap, HashSet, VecDeque};
use std::hash::BuildHasher as _;
use std::os::unix::fs::MetadataExt as _;
use std::sync::Arc;
use std::time::{Duration, Instant};

/// Capture-clock basis for every `*_ns` timestamp in the registry.
pub(crate) const CLOCK_BASIS: &str = "CLOCK_MONOTONIC";
/// Unit of every `*_ns` timestamp in the registry.
pub(crate) const CLOCK_UNIT: &str = "ns";

/// Current capture-clock reading. `None` from the clock (a failed
/// `clock_gettime`, effectively unreachable on Linux) reads as zero; the
/// coordinator records a gap when the clock is unavailable.
pub(crate) fn now_ns() -> u64 {
    crate::attach::monotonic_ns().unwrap_or(0)
}

/// Diagnostic-only settlement-latency toggle:
/// `P11SCOPE_DIAGNOSTIC_SETTLEMENT_LATENCY` set to exactly `1`
/// records the per-applied-call ENTRY-to-application delay in 1 ms
/// buckets and prints the cumulative p50/p99/max line beside the
/// stop line. Anything else, including unset, records nothing;
/// default paths are behavior-identical.
pub(crate) const DIAGNOSTIC_SETTLEMENT_LATENCY_ENV: &str = "P11SCOPE_DIAGNOSTIC_SETTLEMENT_LATENCY";

/// Pure predicate over the toggle value: only exactly `1` enables.
pub(crate) fn diagnostic_settlement_latency_by_env_value(value: Option<&std::ffi::OsStr>) -> bool {
    value.is_some_and(|value| value == "1")
}

pub(crate) fn diagnostic_settlement_latency_by_env() -> bool {
    diagnostic_settlement_latency_by_env_value(
        std::env::var_os(DIAGNOSTIC_SETTLEMENT_LATENCY_ENV).as_deref(),
    )
}

/// Stable capture-local caller ID. Minted monotonically per incarnation,
/// never reused — not after exit, exec, or PID reuse.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub(crate) struct CallerId(pub u32);

impl CallerId {
    /// Public label: `c0`, `c1`, … — stable for the capture.
    pub(crate) fn label(self) -> String {
        format!("c{}", self.0)
    }
}

/// Stable capture-local module ID. Minted monotonically per distinct
/// physical module instance, never reused.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub(crate) struct ModuleId(pub u32);

impl ModuleId {
    /// Public label: `m0`, `m1`, … — stable for the capture.
    pub(crate) fn label(self) -> String {
        format!("m{}", self.0)
    }
}

/// Executable image identity for exec detection within one pinned
/// generation: the device, inode, and mtime of `/proc/<pid>/exe`. This is
/// a change detector only — generation identity is the pin plus
/// start-time. A mismatch retires the incarnation (a conservative split),
/// never merges two images.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct ExeIdentity {
    pub dev: u64,
    pub ino: u64,
    pub mtime_secs: i64,
    pub mtime_nanos: i64,
    pub path: Option<String>,
}

/// One launcher-chain ancestor: one (pid, start-time) generation and its
/// executable basename. Chains run nearest first. The `label` hook stays
/// `None` in this lane; the app-identity lane fills interpreter labels
/// without touching capture. `exe_gap` carries the named reason when the
/// exe link could not be pinned to the statted generation (`None` exactly
/// when `exe` is `Some`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct LauncherAncestor {
    pub pid: u32,
    pub start_time: Option<u64>,
    pub exe: Option<String>,
    pub label: Option<String>,
    pub exe_gap: Option<&'static str>,
}

/// Why a launcher chain stops before a root: a named gap, never a guess.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct LauncherGap {
    pub subject: &'static str,
    pub reason: String,
}

/// Where a launcher chain came from: a real ancestor chain, an
/// init-type immediate parent (init, user manager, container init —
/// neither "launched by a service manager" nor "reparented" is claimed),
/// or a read gap.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum LauncherOrigin {
    Chain,
    InitParent,
    Gap,
}

impl LauncherOrigin {
    pub(crate) const fn label(self) -> &'static str {
        match self {
            Self::Chain => "chain",
            Self::InitParent => "init_parent",
            Self::Gap => "gap",
        }
    }
}

/// One captured launcher chain: the raw ancestors (never init, the user
/// manager, a container init or a proven-reused generation), the stop
/// gap, and the origin/unit pair.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct CapturedLauncherChain {
    pub ancestors: Vec<LauncherAncestor>,
    pub gap: Option<LauncherGap>,
    pub origin: LauncherOrigin,
    pub unit: Option<String>,
}

/// How many ancestors the walk keeps (nearest first).
pub(crate) const LAUNCHER_CHAIN_DEPTH: usize = 4;
/// Gap subject for every launcher-chain stop.
pub(crate) const LAUNCHER_GAP_SUBJECT: &str = "caller parent chain";
/// The parent exited before the ancestor read, or the live generation is
/// provably not the original parent (it started after its child).
pub(crate) const LAUNCHER_GAP_EXITED: &str = "launcher exited before read";
/// A stat-readable ancestor's exe link could not be read (no ptrace read
/// access, or the generation turned over under the read).
pub(crate) const LAUNCHER_GAP_EXE_UNREADABLE: &str = "launcher exe unreadable";
/// The parent's `/proc` entry was unreadable though it looks alive.
pub(crate) const LAUNCHER_GAP_HIDEPID: &str = "launcher hidden by /proc hidepid";
/// The walk kept [`LAUNCHER_CHAIN_DEPTH`] ancestors with more above.
pub(crate) const LAUNCHER_GAP_TRUNCATED: &str = "parent chain truncated after 4 ancestors";
/// Cgroup-transaction commits sample no parentage (zero post-sample reads).
pub(crate) const LAUNCHER_GAP_CGROUP_DEFERRED: &str =
    "parent chain not sampled in cgroup transaction";

/// Which authority backs a caller incarnation's image reference.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum ImageAuthority {
    /// Opaque expected native image (the native lifecycle adapter),
    /// installed only after a successful guarded owner opening.
    NativeExact { image: BoundImage },
    /// pidfd/start-time pin with exe-identity exec detection. Exact for
    /// lifetime (reuse-proof); exec detection is a best-effort change
    /// detector, and any uncertainty retires rather than merges.
    ScanPinned,
}

impl ImageAuthority {
    pub(crate) const fn label(self) -> &'static str {
        match self {
            Self::NativeExact { .. } => "native_exact",
            Self::ScanPinned => "scan_pinned",
        }
    }
}

/// Lifecycle of one caller incarnation.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum CallerLifecycle {
    Mapped,
    Exited,
    ExecRetired,
    Unknown,
}

impl CallerLifecycle {
    pub(crate) const fn label(self) -> &'static str {
        match self {
            Self::Mapped => "mapped",
            Self::Exited => "exited",
            Self::ExecRetired => "exec_retired",
            Self::Unknown => "unknown",
        }
    }
}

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

/// OS process access behind the adapter. Production reads pidfds and
/// `/proc`; scripted sources pin the exit/reuse/exec sequences in tests.
pub(crate) trait ProcessSource {
    type Pin;
    fn open(&mut self, pid: u32) -> Result<Self::Pin, String>;
    fn still_the_same(&self, pin: &Self::Pin) -> bool;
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
            .and_then(|exe| exe.path)
            .map(|path| exe_basename(&path))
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
    maps: impl Fn(&str) -> Option<(u64, u64)>,
) -> Option<ExeIdentity> {
    let proc_exe = format!("/proc/{pid}/exe");
    let link = std::fs::read_link(&proc_exe).ok()?;
    let link_text = link.to_string_lossy().into_owned();
    let metadata = std::fs::metadata(&proc_exe).ok()?;
    let (dev, ino) = maps(&proc_exe)?;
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
pub(crate) fn read_exe_identity(pid: u32) -> Option<ExeIdentity> {
    let path = format!("/proc/{pid}/exe");
    let metadata = std::fs::metadata(&path).ok()?;
    let link = std::fs::read_link(&path)
        .ok()
        .map(|path| path.to_string_lossy().into_owned());
    exe_identity_from_followed_metadata(&metadata, link)
}

/// Build the exe identity from already-followed `/proc/<pid>/exe`
/// metadata: `None` unless the metadata is a regular file. A magic
/// link that refused the follow must never become an exe identity —
/// its link inode is stable per pid, so it would compare equal
/// across execs and falsely claim an observed image.
fn exe_identity_from_followed_metadata(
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
        path: link,
    })
}

/// Last path segment of an exe link, verbatim (a ` (deleted)` marker
/// survives as part of the name, as in presentation labels).
pub(crate) fn exe_basename(path: &str) -> String {
    path.rsplit('/').next().unwrap_or(path).to_string()
}

/// The gap for an ancestor whose stat line would not parse. Only a
/// `hidepid`-independent exit proof (`kill(pid, 0)` answering `ESRCH`)
/// names the exit: `/proc` `ENOENT` is ambiguous under a hiding mount,
/// so an unreadable-but-answering pid is hidden-alive, never presumed
/// exited. Never a guess, and no mount table is read.
fn launcher_read_gap<Source: ProcessSource>(source: &Source, pid: u32) -> LauncherGap {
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

/// Raw `/proc/<pid>/cgroup` text, or `None` when unreadable.
pub(crate) fn read_cgroup_text(pid: u32) -> Option<String> {
    std::fs::read_to_string(format!("/proc/{pid}/cgroup")).ok()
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
        .is_some_and(crate::pidns::nspid_is_container_init)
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
                .is_some_and(crate::pidns::nspid_is_container_init)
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

    fn still_the_same(&self, pin: &PidPin) -> bool {
        pin.still_the_same()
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
        read_cgroup_text(pid)
    }

    fn status_nspid(&self, pid: u32) -> Option<Vec<u32>> {
        std::fs::read_to_string(format!("/proc/{pid}/status"))
            .ok()
            .and_then(|status| crate::pidns::parse_nspid(&status))
    }

    fn is_kthread(&self, pid: u32) -> bool {
        process_is_kthread(pid)
    }

    fn gone(&self, pid: u32) -> bool {
        // One stat read classifies both a reaped and an unreaped exit.
        generation_dead(pid)
    }

    fn proven_exited(&self, pid: u32) -> bool {
        process_proven_exited(pid)
    }

    fn leader_proven_live(&self, pid: u32, pin: &PidPin) -> bool {
        // Affirmative only, in the legacy order (a state read, then
        // the pin): a live stat for the numeric pid plus a held pidfd
        // for the pinned generation. The held pidfd rules out reuse
        // between the pin's open and this read (the tgid cannot name
        // another process while its group lives), so the live state is
        // the pinned leader's. A fallback pin never proves: equal
        // ticks cannot distinguish two generations. The same two reads
        // as the legacy composition (one stat, one pidfd poll), never
        // a native query.
        leader_stat_live(pid) && pin.has_pidfd() && pin.still_the_same()
    }

    fn leader_exit_observation(
        &self,
        pin: &PidPin,
        work: &mut crate::process::leader_exit::LeaderExitReadBudget,
    ) -> crate::process::leader_exit::LeaderExitObservation {
        pin.leader_exit_observation(work)
    }

    fn cold_zombie_exe(&self, pin: &Arc<PidPin>) -> Result<Option<ExeIdentity>, String> {
        if !process_is_zombie(pin.pid()) {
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
        pin.install_shared_custody_charge(Arc::clone(charge));
    }

    fn semantic_custody_ref<'pin>(&self, pin: &'pin PidPin) -> Option<&'pin PidPin> {
        Some(pin)
    }
}

/// A cold-minted survivor: the retained member plus the minter Arc that
/// keeps its borrow alive. The minter clones the admission pin's own
/// Arc — never a fresh numeric-PID reopen — so the original custody
/// stays authoritative across the handoff.
pub(crate) struct ColdMint {
    pub member: RetainedGroupMember,
    pub minter: Arc<PidPin>,
}

/// Why a cold mint refused: the group has no live survivor (the
/// ordinary gone path), the survivors are ambiguous (a NAMED refusal —
/// never a pick), or the proof raced and stayed unproven (fail closed
/// like a gone process, like the sweep mint's silent custody refusal).
#[derive(Debug)]
pub(crate) enum ColdRefusal {
    Dead,
    Ambiguous(String),
    Raced,
}

/// The private reservation owner for one cold mint: exactly the member
/// envelope (two retained slots — the member directory plus the dup'd
/// original pidfd — and one transient unit), mirroring the sweep
/// confirm's member owner. Private to the mint, invisible to any
/// shared census; its leases return when the mint drops.
pub(crate) fn cold_member_owner() -> ReservationOwner {
    ReservationOwner::new(SegmentPolicy {
        headroom: 7,
        workers: 1,
        retained: 2,
        max_ranges: 0,
    })
}

/// The local-syscall grace for a cold mint: a handful of nonblocking
/// reads, capped by the work budget's own deadline when it has one.
/// Mirrors the sweep confirm's mint deadline; expiry fails closed.
fn cold_mint_deadline(work: &CaptureWorkBudget) -> Instant {
    const GRACE: Duration = Duration::from_secs(1);
    let grace = Instant::now() + GRACE;
    let capped = work.effective_deadline_ns().and_then(|limit| {
        let clock = crate::attach::monotonic_ns()?;
        let left = limit.checked_sub(clock)?;
        Instant::now().checked_add(Duration::from_nanos(left))
    });
    capped.map(|deadline| deadline.min(grace)).unwrap_or(grace)
}

/// Live non-leader task IDs of `tgid`, sorted. `ColdRefusal::Dead`
/// when the listing itself fails (the group is gone or unreadable).
fn live_survivor_tids(tgid: u32) -> Result<Vec<u32>, ColdRefusal> {
    let mut tids: Vec<u32> = std::fs::read_dir(format!("/proc/{tgid}/task"))
        .map_err(|_| ColdRefusal::Dead)?
        .map(|entry| {
            entry
                .map_err(|_| ColdRefusal::Dead)?
                .file_name()
                .to_string_lossy()
                .parse::<u32>()
                .map_err(|_| ColdRefusal::Dead)
        })
        .collect::<Result<_, _>>()?;
    tids.retain(|tid| *tid != tgid);
    tids.sort();
    Ok(tids)
}

/// Mint the lone survivor of an already-zombie leader from the held
/// original: the TGID's own task listing selects exactly one non-leader
/// candidate, then the retained-member proof (tgkill liveness, group
/// anchor, birth brackets) admits it, then a post-mint task re-list
/// refuses by the ambiguity name when the live set grew or changed,
/// and the original pidfd re-proves the group alive before the mint
/// lands (a group dead under a passing re-list refuses raced).
/// No numeric-PID reopen anywhere: the listings and the mint all
/// derive from `original`, whose pidfd stays non-ready while threads
/// live. A bare TID never selects here — its own task listing holds no
/// non-leader entry — and no parentage is consulted.
pub(crate) fn cold_admit_member(
    original: &Arc<PidPin>,
    work: &mut CaptureWorkBudget,
) -> Result<ColdMint, ColdRefusal> {
    cold_admit_member_with_relist(original, work, &mut |tgid| live_survivor_tids(tgid))
}

/// `cold_admit_member` with the post-mint task re-list injected:
/// production passes the live listing; tests script the second
/// listing so a survivor appearing between the two lists is
/// deterministic, never timing.
pub(crate) fn cold_admit_member_with_relist(
    original: &Arc<PidPin>,
    work: &mut CaptureWorkBudget,
    relist: &mut impl FnMut(u32) -> Result<Vec<u32>, ColdRefusal>,
) -> Result<ColdMint, ColdRefusal> {
    let tgid = original.pid();
    work.spend(1).map_err(|_| ColdRefusal::Raced)?;
    let mut lone = None;
    let mut extra = false;
    let entries = std::fs::read_dir(format!("/proc/{tgid}/task")).map_err(|_| ColdRefusal::Dead)?;
    for entry in entries {
        let tid: u32 = entry
            .map_err(|_| ColdRefusal::Dead)?
            .file_name()
            .to_string_lossy()
            .parse()
            .map_err(|_| ColdRefusal::Dead)?;
        if tid == tgid {
            continue;
        }
        if lone.is_some() {
            extra = true;
            break;
        }
        lone = Some(tid);
    }
    if extra {
        return Err(ColdRefusal::Ambiguous(format!(
            "thread group {tgid} has more than one live survivor (ambiguous; refusing to pick one)"
        )));
    }
    let Some(tid) = lone else {
        return Err(ColdRefusal::Dead);
    };
    let owner = cold_member_owner();
    let deadline = cold_mint_deadline(work);
    let member = match RetainedGroupMember::acquire(original, tid, &owner, work, deadline) {
        Ok(member) => member,
        // A raced or refused proof carries no admission signal: fail
        // closed to the ordinary gone refusal.
        Err(_) => return Err(ColdRefusal::Raced),
    };
    // Post-mint re-list: the exactly-one decision above trusted one
    // `read_dir` pass, but getdents skips entries under concurrent
    // modification, so a survivor born (or missed) during the first
    // listing would admit a two-survivor group. Refuse by the existing
    // ambiguity name when the live set grew or changed; an empty
    // re-list is an ordinary dead group, and an unreadable one is a
    // raced proof (the mint just proved a survivor). The refused
    // member drops here, releasing its mint slot with the refusal.
    work.spend(1).map_err(|_| ColdRefusal::Raced)?;
    let mut fresh = relist(tgid).map_err(|_| ColdRefusal::Raced)?;
    fresh.sort();
    if fresh.is_empty() {
        return Err(ColdRefusal::Dead);
    }
    if fresh != [tid] {
        return Err(ColdRefusal::Ambiguous(format!(
            "thread group {tgid} has more than one live survivor (ambiguous; refusing to pick one)"
        )));
    }
    // The re-list passed, but the listing may be stale: an original
    // whose pidfd no longer reports the group alive means the group
    // died under the listing, so refuse raced instead of admitting a
    // dead group. pidfd readiness never flips back, so this closes the
    // gap; the refused member drops here with its mint slot.
    if !original.still_the_same() {
        return Err(ColdRefusal::Raced);
    }
    Ok(ColdMint {
        member,
        minter: Arc::clone(original),
    })
}

/// What one `reconcile` concluded about a caller.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) enum CallerEvent {
    Admitted {
        id: CallerId,
    },
    Exited {
        id: CallerId,
        reason: String,
    },
    /// The old incarnation ended; no successor was authorized.
    Retired {
        id: CallerId,
        reason: String,
    },
    ExecRetired {
        old: CallerId,
        new: CallerId,
    },
    Reused {
        old: CallerId,
        new: CallerId,
    },
    AdmitFailed {
        pid: u32,
        reason: String,
        /// `Some` exactly when admission refused on the caller budget.
        budget: Option<BudgetRefusal>,
    },
}

#[derive(Clone, Copy)]
enum SuccessorAdmission {
    Unrestricted,
    ScopedDenied,
}

/// Lifecycle reason for a natively proven exec retirement: the later image
/// of the same task was witnessed (its exec sequence advanced under its
/// task cookie, or its leader task changed under the held pidfd).
const NATIVE_EXEC_REASON: &str = "a later image of the same task was witnessed natively (its exec \
     sequence advanced under its task cookie, or its leader task changed under the held pidfd)";

/// Moves original custody and its accounting together through every handoff.
/// The OS pin embeds the same peer for bare H0/history Arc holders. Drop the
/// pin first, then its peer; neither source identity nor charge is retagged.
pub(crate) struct SharedCallerPin<Pin> {
    pin: Arc<Pin>,
    charge: Arc<CustodyCharge>,
}

impl<Pin> std::ops::Deref for SharedCallerPin<Pin> {
    type Target = Pin;
    fn deref(&self) -> &Pin {
        &self.pin
    }
}

impl<Pin> SharedCallerPin<Pin> {
    fn new<Source: ProcessSource<Pin = Pin>>(
        mut pin: Pin,
        source: &Source,
        reserve: &SemanticResourceReserver,
    ) -> Result<Self, SemanticResourceRefusal> {
        // Cover inline tracked/prepared overlap as well as both heap Arcs.
        let charge = CustodyCharge::reserve::<Pin>(reserve, 2 * std::mem::size_of::<Self>())?;
        source.install_shared_custody_charge(&mut pin, &charge);
        Ok(Self {
            pin: Arc::new(pin),
            charge,
        })
    }

    fn share(&self) -> Self {
        Self {
            pin: Arc::clone(&self.pin),
            charge: Arc::clone(&self.charge),
        }
    }
}

struct TrackedCaller<Pin> {
    record: CallerRecord,
    pin: Option<SharedCallerPin<Pin>>,
    leader_exit_pending: bool,
    /// An instant at which this incarnation's leader thread provably
    /// lived (see [`CallerAdapter::leader_alive_ns`]); `None` when never
    /// proven.
    leader_alive_ns: Option<u64>,
}

/// Tracks caller incarnations: admission, exit/exec/reuse retirement with
/// retained evidence. The live incarnation per pid is unique; history is
/// never rewritten and IDs are never reused.
pub(crate) struct CallerAdapter<Source: ProcessSource> {
    source: Source,
    custody_reserver: SemanticResourceReserver,
    next_id: u32,
    incarnations: BTreeMap<u32, u32>,
    callers: BTreeMap<CallerId, TrackedCaller<Source::Pin>>,
    live_by_pid: BTreeMap<u32, CallerId>,
    max_callers: usize,
    admit_refused: u64,
    scoped_retire_cursor: Option<u32>,
    /// A per-incarnation detection-clock read failed (F7a): the
    /// coordinator takes the gap fallback explicitly. Sticky until
    /// taken.
    detection_clock_failed: bool,
    /// (pid, at_ns) retired for PID reuse since the last take: the pin
    /// died while the pid named a live process. The coordinator
    /// forwards these to the binder, whose retained-identity fallback
    /// voids holders admitted at or before them.
    pid_reuses: Vec<(u32, u64)>,
    /// Retained incarnations with a leader-alive proof, by pid: the
    /// bounded lookup for kernel leader-exit stamps (never a walk of
    /// every caller). Entries leave with their record.
    proven_by_pid: BTreeMap<u32, Vec<CallerId>>,
}

/// Why one admission attempt failed: an honest pin failure, or a budget
/// refusal carrying the resource, limit, and requested occupancy.
pub(crate) struct AdmitFailure {
    pub(crate) reason: String,
    pub(crate) budget: Option<BudgetRefusal>,
}

impl AdmitFailure {
    fn custody_storage(refusal: SemanticResourceRefusal) -> Self {
        Self {
            reason: "original process custody storage refused before allocation".into(),
            budget: Some(BudgetRefusal {
                resource: "semantic_bytes",
                limit: refusal.limit_bytes,
                requested: refusal.requested_bytes,
            }),
        }
    }
}

/// A fresh source pin and identity reads, still without an admitted ID.
/// Only a borrowed cgroup transaction permit can commit it.
pub(crate) struct PreparedScopedCaller<Pin> {
    pid: u32,
    pin: SharedCallerPin<Pin>,
    generation: crate::inspect_system::MemberGeneration,
    existing: Option<CallerId>,
}

impl<Pin> PreparedScopedCaller<Pin> {
    pub(crate) fn existing(&self) -> Option<CallerId> {
        self.existing
    }
    pub(crate) fn generation(&self) -> &crate::inspect_system::MemberGeneration {
        &self.generation
    }
}

/// Permit-backed proof of current cgroup membership for one staged
/// owner candidate: the final-sampled member's pid and generation,
/// validated against the borrowed admission permit. Constructible
/// only through `validate`, lifetime-bound to the permit borrow so it
/// cannot span transactions, move-only (no `Clone`, `Default`, or
/// serialization). The permit check re-reads custody liveness —
/// refuses on mismatch, supplies no replacement identity. The job
/// fence rides the transaction outcome gate beside this proof, never
/// inside it: a permit proves its member, not the whole transaction.
pub(crate) struct ScopedOwnerProof<'a> {
    pid: u32,
    generation: crate::inspect_system::MemberGeneration,
    _permit: std::marker::PhantomData<&'a ()>,
}

impl<'a> ScopedOwnerProof<'a> {
    /// Validate staged (pid, generation) against the borrowed
    /// final-sample permit: pid and generation match, custody live,
    /// work finish polled. Anything else is `None`.
    pub(crate) fn validate(
        pid: u32,
        generation: &crate::inspect_system::MemberGeneration,
        permit: &'a crate::inspect_system::inventory_cgroup::CgroupAdmissionPermit<'_>,
    ) -> Option<Self> {
        if pid != permit.pid()
            || *generation != *permit.generation()
            || !permit.check()
            || !permit.finish_check()
        {
            return None;
        }
        Some(Self {
            pid,
            generation: generation.clone(),
            _permit: std::marker::PhantomData,
        })
    }

    pub(crate) fn pid(&self) -> u32 {
        self.pid
    }

    pub(crate) fn generation(&self) -> &crate::inspect_system::MemberGeneration {
        &self.generation
    }
}

/// Whether a scoped mint observes exec for this generation: true only
/// when the generation carries an exe identity. The `CallerRecord`
/// contract requires false when the exe was unreadable at admission;
/// production gates (the pin-insert `is_some` check, `original_matches`,
/// and the prepare/commit generation equality) currently admit only
/// `Some` here, so this reads true on every live path today. The seam
/// pins the counterfactual against future gate changes.
fn scoped_mint_exec_observed(generation: &crate::inspect_system::MemberGeneration) -> bool {
    generation.exe.is_some()
}

impl<Source: ProcessSource> CallerAdapter<Source> {
    /// Never reopen the PID: this is the source pin enclosed by the original
    /// scoped preparation, before the collection's final sample.
    pub(crate) fn scoped_shared_semantic_custody(
        &self,
        prepared: &PreparedScopedCaller<Source::Pin>,
    ) -> Option<Arc<PidPin>> {
        self.source.shared_semantic_custody(&prepared.pin.pin)
    }

    pub(crate) fn scoped_semantic_custody_ref<'pin>(
        &self,
        prepared: &'pin PreparedScopedCaller<Source::Pin>,
    ) -> Option<&'pin PidPin> {
        self.source.semantic_custody_ref(&prepared.pin)
    }

    pub(crate) fn shared_semantic_custody(&self, caller: CallerId) -> Option<Arc<PidPin>> {
        let tracked = self.callers.get(&caller)?;
        if tracked.record.retired || self.live_id(tracked.record.pid) != Some(caller) {
            return None;
        }
        self.source
            .shared_semantic_custody(&tracked.pin.as_ref()?.pin)
    }

    pub(crate) fn semantic_custody_ref(&self, caller: CallerId) -> Option<&PidPin> {
        let tracked = self.callers.get(&caller)?;
        if tracked.record.retired || self.live_id(tracked.record.pid) != Some(caller) {
            return None;
        }
        self.source.semantic_custody_ref(tracked.pin.as_ref()?)
    }
    pub(crate) fn new(source: Source, custody_reserver: SemanticResourceReserver) -> Self {
        Self {
            source,
            custody_reserver,
            next_id: 0,
            incarnations: BTreeMap::new(),
            callers: BTreeMap::new(),
            live_by_pid: BTreeMap::new(),
            max_callers: DEFAULT_MAX_CALLERS,
            admit_refused: 0,
            scoped_retire_cursor: None,
            detection_clock_failed: false,
            pid_reuses: Vec::new(),
            proven_by_pid: BTreeMap::new(),
        }
    }

    /// A0 lens (R1): the caller and incarnation tables. Read-only;
    /// O(structures).
    pub(crate) fn memory_lens(&self) -> crate::memory_counters::AdapterLens {
        use crate::memory_counters::{HEAP_CALLER_RECORD, counter_row};
        use std::mem::size_of;
        crate::memory_counters::AdapterLens {
            callers: counter_row(
                self.callers.len(),
                size_of::<(CallerId, TrackedCaller<Source::Pin>)>(),
                HEAP_CALLER_RECORD,
            ),
            incarnations: counter_row(self.incarnations.len(), size_of::<(u32, u32)>(), 0),
            live_by_pid: counter_row(self.live_by_pid.len(), size_of::<(u32, CallerId)>(), 0),
        }
    }

    /// Take and clear the detection-clock failure flag (F7a): true
    /// when a per-incarnation stamp saw a clock-read failure since the
    /// last take. The coordinator disables the stale-exit guard on
    /// true, never a silent pass-start stamp.
    pub(crate) fn take_detection_clock_failed(&mut self) -> bool {
        std::mem::take(&mut self.detection_clock_failed)
    }

    /// Take and clear the PID reuses reconcile retired since the last
    /// take, as (pid, at_ns). The coordinator forwards them to the
    /// binder whether or not a successor admitted.
    pub(crate) fn take_pid_reuses(&mut self) -> Vec<(u32, u64)> {
        std::mem::take(&mut self.pid_reuses)
    }

    /// The caller budget this adapter enforces at admission. The
    /// coordinator sets it from the registry limits so the two agree.
    pub(crate) fn set_max_callers(&mut self, max_callers: usize) {
        self.max_callers = max_callers.max(1);
    }

    /// Retained incarnations (live plus retired-with-evidence).
    pub(crate) fn len(&self) -> usize {
        self.callers.len()
    }

    /// Admissions refused on the caller budget. Exact even when gap
    /// retention overflows — the loss counter is not a gap.
    pub(crate) fn admit_refused(&self) -> u64 {
        self.admit_refused
    }

    pub(crate) fn record(&self, id: CallerId) -> Option<&CallerRecord> {
        self.callers.get(&id).map(|tracked| &tracked.record)
    }

    /// The process source (liveness and start-time reads).
    pub(crate) fn source(&self) -> &Source {
        &self.source
    }

    pub(crate) fn records(&self) -> impl Iterator<Item = &CallerRecord> {
        self.callers.values().map(|tracked| &tracked.record)
    }

    pub(crate) fn live_id(&self, pid: u32) -> Option<CallerId> {
        self.live_by_pid.get(&pid).copied()
    }

    /// The exec-coverage revalidation (Task 6 C4, C1 ruling): live
    /// incarnations admitted before `cutoff_ns` that still prove the same
    /// process image now — the pin holds the same generation, the start
    /// time and the exe identity are readable now and at admission and
    /// unchanged. Anything unreadable fails: the incarnation is then never
    /// eligible for native binding. A re-exec of the same binary keeps all
    /// three and passes (the named boundary in the schema doc).
    pub(crate) fn revalidate_admitted_before(&self, cutoff_ns: u64) -> HashSet<CallerId> {
        self.live_by_pid
            .iter()
            .filter_map(|(&pid, id)| {
                let tracked = self.callers.get(id)?;
                let record = &tracked.record;
                // `live_by_pid` holds live incarnations only.
                let same = record.first_seen_ns < cutoff_ns
                    && tracked
                        .pin
                        .as_ref()
                        .is_some_and(|pin| self.source.still_the_same(pin))
                    && record
                        .start_time
                        .is_some_and(|was| self.source.start_time(pid) == Some(was))
                    && record
                        .exe
                        .as_ref()
                        .is_some_and(|was| self.source.exe_identity(pid).as_ref() == Some(was));
                same.then_some(*id)
            })
            .collect()
    }

    /// The live incarnation for `pid` and its retained pin: what the native
    /// binder queries a task cookie through (Task 6 C4).
    pub(crate) fn live_pin(&self, pid: u32) -> Option<(&CallerRecord, &Source::Pin)> {
        let tracked = self.callers.get(self.live_by_pid.get(&pid)?)?;
        Some((&tracked.record, &**tracked.pin.as_ref()?))
    }

    pub(crate) fn share_caller_pin(
        &self,
        caller: CallerId,
    ) -> Option<SharedCallerPin<Source::Pin>> {
        Some(self.callers.get(&caller)?.pin.as_ref()?.share())
    }

    pub(crate) fn mark_leader_exit_pending(&mut self, caller: CallerId, pending: bool) {
        if let Some(tracked) = self.callers.get_mut(&caller) {
            tracked.leader_exit_pending = pending;
        }
    }

    pub(crate) fn leader_exit_pending(&self, caller: CallerId) -> bool {
        self.callers
            .get(&caller)
            .is_some_and(|tracked| tracked.leader_exit_pending)
    }

    fn mint(&mut self) -> Result<CallerId> {
        let id = CallerId(self.next_id);
        self.next_id = self
            .next_id
            .checked_add(1)
            .ok_or_else(|| anyhow!("caller ID space exhausted"))?;
        Ok(id)
    }

    /// Admit a pid as a new incarnation. Fails honestly when the process
    /// cannot be pinned, and refuses on the caller budget when the table
    /// is full — the refusal never erases a retained incarnation; the
    /// caller decides whether either is fatal.
    pub(crate) fn admit(
        &mut self,
        pid: u32,
        authority: ImageAuthority,
        now_ns: u64,
    ) -> Result<CallerId> {
        if let Some(live) = self.live_by_pid.get(&pid) {
            bail!("pid {pid} already has live caller {}", live.label());
        }
        if self.callers.len() >= self.max_callers {
            self.admit_refused = self.admit_refused.saturating_add(1);
            bail!(
                "caller budget exhausted: the registry retains at most {} callers (requested caller {}); the admission was refused",
                self.max_callers,
                self.callers.len() + 1,
            );
        }
        // The scan discovered this pid, so the operator typed nothing:
        // when the process is gone, say so plainly instead of relaying
        // the named-pid diagnosis (whose "typo" advice and "cannot pin"
        // prefix would double here). Any other pin failure keeps the
        // source error under a non-doubling admission wrap.
        let mut pin = self.source.open(pid).map_err(|error| {
            if self.source.gone(pid) {
                anyhow!("cannot pin caller pid {pid}: no live process with that pid (it exited)")
            } else {
                anyhow!("cannot admit caller pid {pid}: {error}")
            }
        })?;
        // A zombie pins successfully (its pidfd and `/proc` entries
        // survive until the parent reaps it), but admitting one mints a
        // caller for a dead generation that retires on the next pass —
        // one spurious incarnation per pass. Refuse up front instead,
        // unless it is an already-zombie leader with exactly one live
        // survivor, which cold-admits below with the survivor-served
        // image (the opened pin stays authoritative throughout).
        let mut cold_exe = None;
        if self.source.gone(pid) {
            let original = Arc::new(pin);
            match self.source.cold_zombie_exe(&original) {
                Ok(Some(exe)) => {
                    cold_exe = Some(exe);
                    pin = Arc::try_unwrap(original).map_err(|_| {
                        anyhow!("cannot pin caller pid {pid}: cold admission retained its original")
                    })?;
                }
                Ok(None) => {
                    bail!("cannot pin caller pid {pid}: no live process with that pid (it exited)")
                }
                Err(named) => bail!("cannot admit caller pid {pid}: {named}"),
            }
        }
        let (start_time, caller_ppid) = self.source.stat_pair(pid);
        let exe = cold_exe.or_else(|| self.source.exe_identity(pid));
        let app_hint = self.source.app_hint(pid, exe.as_ref(), start_time, &pin);
        let captured = capture_launcher_chain(&self.source, pid, start_time, caller_ppid);
        let pin = SharedCallerPin::new(pin, &self.source, &self.custody_reserver)
            .map_err(|_| anyhow!("original process custody storage refused before allocation"))?;
        let id = self.mint()?;
        let incarnation = self.incarnations.get(&pid).copied().unwrap_or(0);
        self.incarnations.insert(pid, incarnation.saturating_add(1));
        self.callers.insert(
            id,
            TrackedCaller {
                leader_exit_pending: false,
                leader_alive_ns: None,
                record: CallerRecord {
                    id,
                    pid,
                    start_time,
                    incarnation,
                    exec_observed: exe.is_some(),
                    exe,
                    app_hint,
                    launched_by: captured.ancestors,
                    launcher_gap: captured.gap,
                    launched_by_origin: captured.origin,
                    launched_by_unit: captured.unit,
                    authority,
                    lifecycle: CallerLifecycle::Mapped,
                    lifecycle_reason: None,
                    first_seen_ns: now_ns,
                    admitted_ns: now_ns,
                    last_seen_ns: now_ns,
                    retired: false,
                },
                pin: Some(pin),
            },
        );
        self.live_by_pid.insert(pid, id);
        Ok(id)
    }

    pub(crate) fn prepare_scoped_caller(
        &mut self,
        preparation: &crate::inspect_system::inventory_cgroup::CgroupPreparation<'_>,
    ) -> Result<PreparedScopedCaller<Source::Pin>, AdmitFailure> {
        let failed = |reason: &str| AdmitFailure {
            reason: reason.into(),
            budget: None,
        };
        if !preparation.check() {
            return Err(failed(
                "original cgroup transaction custody could not be revalidated",
            ));
        }
        let pid = preparation.pid();
        let existing = self.live_id(pid);
        let pin = if let Some(id) = existing {
            self.callers
                .get(&id)
                .and_then(|tracked| tracked.pin.as_ref())
                .ok_or_else(|| failed("retained cgroup caller custody unavailable"))?
                .share()
        } else {
            let pin = self
                .source
                .open(pid)
                .map_err(|_| failed("cgroup caller source pin unavailable"))?;
            SharedCallerPin::new(pin, &self.source, &self.custody_reserver)
                .map_err(AdmitFailure::custody_storage)?
        };
        let generation = crate::inspect_system::MemberGeneration {
            start_time: self.source.start_time(pid),
            exe: self.source.exe_identity(pid),
        };
        if self.source.gone(pid)
            || !self.source.still_the_same(&pin)
            || generation != *preparation.generation()
        {
            return Err(failed(
                "cgroup caller source generation or image changed before final sampling",
            ));
        }
        if let Some(id) = existing {
            let record = self.record(id).expect("live caller retains its record");
            if record.start_time != generation.start_time || record.exe != generation.exe {
                return Err(failed(
                    "retained caller is a different image from the scoped transaction",
                ));
            }
        }
        Ok(PreparedScopedCaller {
            pid,
            pin,
            generation,
            existing,
        })
    }

    /// Commit one prepared scoped caller under its exact member permit.
    /// `now_ns` is the pass clock for scan-window stamps; `detected`
    /// samples the actual admission detection time per incarnation,
    /// after the permit/custody validation below — the boundary stale
    /// native records order against. On clock-read failure the stamp
    /// is zero (the guard never filters) and the failure flag is set
    /// for the coordinator's explicit gap fallback, never a silent
    /// pass-start stamp.
    pub(crate) fn commit_scoped_caller(
        &mut self,
        prepared: PreparedScopedCaller<Source::Pin>,
        permit: crate::inspect_system::inventory_cgroup::CgroupAdmissionPermit<'_>,
        now_ns: u64,
        detected: &mut dyn FnMut() -> Option<u64>,
    ) -> Result<(CallerId, bool), AdmitFailure> {
        let failed = |reason: &str| AdmitFailure {
            reason: reason.into(),
            budget: None,
        };
        if prepared.pid != permit.pid()
            || prepared.generation != *permit.generation()
            || !permit.check()
            || !self.source.still_the_same(&prepared.pin)
            || !permit.finish_check()
            || self.live_id(prepared.pid) != prepared.existing
        {
            return Err(failed(
                "cgroup transaction was interrupted or changed at admission commit",
            ));
        }
        if let Some(id) = prepared.existing {
            let record = self
                .record(id)
                .ok_or_else(|| failed("retained cgroup caller disappeared"))?;
            if record.retired
                || record.start_time != prepared.generation.start_time
                || record.exe != prepared.generation.exe
            {
                return Err(failed(
                    "retained cgroup caller changed before admission commit",
                ));
            }
            self.callers.get_mut(&id).unwrap().record.last_seen_ns = now_ns;
            return Ok((id, false));
        }
        if self.callers.len() >= self.max_callers {
            self.admit_refused = self.admit_refused.saturating_add(1);
            let budget = BudgetRefusal {
                resource: "callers",
                limit: self.max_callers,
                requested: self.callers.len().saturating_add(1),
            };
            return Err(AdmitFailure {
                reason: "cgroup caller admission refused on the retained caller budget".into(),
                budget: Some(budget),
            });
        }
        // Per-incarnation detection (F7a): after the validation above.
        let admitted_ns = match detected() {
            Some(stamp) => stamp.max(now_ns),
            None => {
                self.detection_clock_failed = true;
                0
            }
        };
        let id = self
            .mint()
            .map_err(|_| failed("caller ID space exhausted"))?;
        let incarnation = self.incarnations.get(&prepared.pid).copied().unwrap_or(0);
        self.incarnations
            .insert(prepared.pid, incarnation.saturating_add(1));
        // Derived, not literal: the mint reads `exec_observed` from
        // the carried exe identity via `scoped_mint_exec_observed`,
        // pinned by `scoped_mint_leaves_unreadable_exe_unobserved`.
        // Reverting this call orphans the seam, which the `-D warnings`
        // gate refuses as dead code on the non-test target.
        let exec_observed = scoped_mint_exec_observed(&prepared.generation);
        debug_assert!(
            prepared.generation.exe.is_some(),
            "scoped admission gates carry an exe identity to the mint"
        );
        let app_hint = self.source.app_hint(
            prepared.pid,
            prepared.generation.exe.as_ref(),
            prepared.generation.start_time,
            &prepared.pin,
        );
        self.callers.insert(
            id,
            TrackedCaller {
                leader_exit_pending: false,
                leader_alive_ns: None,
                record: CallerRecord {
                    id,
                    pid: prepared.pid,
                    start_time: prepared.generation.start_time,
                    exe: prepared.generation.exe,
                    app_hint,
                    // No post-sample parentage read: the commit uses its
                    // verified generation only, and says so.
                    launched_by: Vec::new(),
                    launcher_gap: Some(LauncherGap {
                        subject: LAUNCHER_GAP_SUBJECT,
                        reason: LAUNCHER_GAP_CGROUP_DEFERRED.into(),
                    }),
                    launched_by_origin: LauncherOrigin::Gap,
                    launched_by_unit: None,
                    incarnation,
                    exec_observed,
                    authority: ImageAuthority::ScanPinned,
                    lifecycle: CallerLifecycle::Mapped,
                    lifecycle_reason: None,
                    first_seen_ns: now_ns,
                    admitted_ns,
                    last_seen_ns: now_ns,
                    retired: false,
                },
                pin: Some(prepared.pin),
            },
        );
        self.live_by_pid.insert(prepared.pid, id);
        Ok((id, true))
    }

    /// Commit one held exec handoff under its exact member permit (H6
    /// slice 2): the moved original pin proves the same process, and the
    /// borrowed permit proves current scope membership. The verified
    /// pre-sample generation arrives with the call, so commit performs
    /// no post-sample generation recapture; permit.check() custody
    /// liveness reread excepted (refuses on mismatch, supplies no
    /// replacement identity). Checks mirror
    /// `commit_scoped_caller` — pid/generation match, permit check,
    /// custody, finish — with no fallible tail after them. A live
    /// candidate for this pid joins only when it already holds the
    /// current incarnation; pid equality alone never adopts it.
    /// Returns the successor and whether it was freshly minted.
    /// `now_ns` is the pass clock for scan-window stamps; `detected`
    /// samples the actual admission detection time per incarnation,
    /// after the validation below. On clock-read failure the stamp is
    /// zero with the failure flag set, never a silent pass-start stamp.
    pub(crate) fn commit_handoff_caller(
        &mut self,
        pid: u32,
        pin: SharedCallerPin<Source::Pin>,
        permit: crate::inspect_system::inventory_cgroup::CgroupAdmissionPermit<'_>,
        generation: crate::inspect_system::MemberGeneration,
        now_ns: u64,
        detected: &mut dyn FnMut() -> Option<u64>,
    ) -> Result<(CallerId, bool), AdmitFailure> {
        let failed = |reason: &str| AdmitFailure {
            reason: reason.into(),
            budget: None,
        };
        if pid != permit.pid()
            || generation != *permit.generation()
            || !permit.check()
            || !self.source.still_the_same(&pin)
            || !permit.finish_check()
        {
            return Err(failed(
                "cgroup transaction was interrupted or changed at handoff commit",
            ));
        }
        if let Some(id) = self.live_by_pid.get(&pid).copied() {
            let record = self
                .record(id)
                .ok_or_else(|| failed("retained cgroup caller disappeared"))?;
            if record.retired
                || record.start_time != generation.start_time
                || record.exe != generation.exe
            {
                return Err(failed(
                    "the pid's live caller is not this handoff's current incarnation; \
                     pid equality alone never adopts it",
                ));
            }
            self.callers.get_mut(&id).unwrap().record.last_seen_ns = now_ns;
            return Ok((id, false));
        }
        if self.callers.len() >= self.max_callers {
            self.admit_refused = self.admit_refused.saturating_add(1);
            let budget = BudgetRefusal {
                resource: "callers",
                limit: self.max_callers,
                requested: self.callers.len().saturating_add(1),
            };
            return Err(AdmitFailure {
                reason: "cgroup successor admission refused on the retained caller budget".into(),
                budget: Some(budget),
            });
        }
        // Per-incarnation detection (F7a): after the validation above.
        let admitted_ns = match detected() {
            Some(stamp) => stamp.max(now_ns),
            None => {
                self.detection_clock_failed = true;
                0
            }
        };
        let id = self
            .mint()
            .map_err(|_| failed("caller ID space exhausted"))?;
        let incarnation = self.incarnations.get(&pid).copied().unwrap_or(0);
        self.incarnations.insert(pid, incarnation.saturating_add(1));
        let app_hint =
            self.source
                .app_hint(pid, generation.exe.as_ref(), generation.start_time, &pin);
        self.callers.insert(
            id,
            TrackedCaller {
                leader_exit_pending: false,
                leader_alive_ns: None,
                record: CallerRecord {
                    id,
                    pid,
                    start_time: generation.start_time,
                    incarnation,
                    exec_observed: generation.exe.is_some(),
                    exe: generation.exe,
                    app_hint,
                    // No post-sample parentage read: the handoff commits
                    // its verified generation only, and says so.
                    launched_by: Vec::new(),
                    launcher_gap: Some(LauncherGap {
                        subject: LAUNCHER_GAP_SUBJECT,
                        reason: LAUNCHER_GAP_CGROUP_DEFERRED.into(),
                    }),
                    launched_by_origin: LauncherOrigin::Gap,
                    launched_by_unit: None,
                    authority: ImageAuthority::ScanPinned,
                    lifecycle: CallerLifecycle::Mapped,
                    lifecycle_reason: None,
                    first_seen_ns: now_ns,
                    admitted_ns,
                    last_seen_ns: now_ns,
                    retired: false,
                },
                pin: Some(pin),
            },
        );
        self.live_by_pid.insert(pid, id);
        Ok((id, true))
    }

    /// Install native-exact authority on an admitted caller after its
    /// staged owner proved under the permit-backed proof. The caller
    /// must be live, unretired, still scan-pinned, and name the
    /// proof's pid and generation, with its held pin still the same;
    /// anything else refuses without touching the record.
    pub(crate) fn install_scoped_native_authority(
        &mut self,
        caller: CallerId,
        image: BoundImage,
        proof: &ScopedOwnerProof<'_>,
    ) -> Result<(), AdmitFailure> {
        let failed = |reason: &str| AdmitFailure {
            reason: reason.into(),
            budget: None,
        };
        let record = self
            .record(caller)
            .ok_or_else(|| failed("scoped native activation names no retained caller"))?;
        if record.retired
            || record.authority != ImageAuthority::ScanPinned
            || record.pid != proof.pid()
            || self.live_id(record.pid) != Some(caller)
        {
            return Err(failed(
                "retained cgroup caller changed before native authority installation",
            ));
        }
        if record.start_time != proof.generation().start_time
            || record.exe != proof.generation().exe
        {
            return Err(failed(
                "retained caller is a different generation from the scoped proof",
            ));
        }
        let live = self
            .callers
            .get(&caller)
            .and_then(|tracked| tracked.pin.as_ref())
            .is_some_and(|pin| self.source.still_the_same(pin));
        if !live {
            return Err(failed(
                "retained caller custody lapsed before native authority installation",
            ));
        }
        self.callers
            .get_mut(&caller)
            .expect("validated retained caller")
            .record
            .authority = ImageAuthority::NativeExact { image };
        Ok(())
    }

    /// Restore scan-pinned authority after a failed activation commit
    /// that had already installed `image`. Only the exact installed
    /// image flips back; anything else is left untouched and reported.
    /// Caller IDs are never reused, so the flip cannot land on a
    /// newer incarnation.
    pub(crate) fn cancel_scoped_native_authority(
        &mut self,
        caller: CallerId,
        image: BoundImage,
    ) -> Result<(), String> {
        let tracked = self.callers.get_mut(&caller).ok_or_else(|| {
            format!(
                "scoped native activation rollback names no retained caller {}",
                caller.label()
            )
        })?;
        if tracked.record.authority == (ImageAuthority::NativeExact { image }) {
            tracked.record.authority = ImageAuthority::ScanPinned;
            Ok(())
        } else {
            Err(format!(
                "scoped native activation rollback missed its installed image for {}",
                caller.label()
            ))
        }
    }

    /// Retire a live caller whose installed native-exact authority
    /// survived a failed activation rollback with no activated owner:
    /// the record keeps its evidence and authority, leaves the live
    /// map, and drops its pin, so no live `NativeExact` caller lacks
    /// its owner. Returns false — changing nothing — when the caller
    /// is unknown, already retired, not live, or no longer
    /// native-exact (an already rolled-back caller is healthy and
    /// stays). Caller IDs are never reused, so the retirement cannot
    /// land on a newer incarnation.
    pub(crate) fn retire_native_caller_without_owner(
        &mut self,
        caller: CallerId,
        reason: String,
        now_ns: u64,
    ) -> bool {
        let stranded = self.callers.get(&caller).is_some_and(|tracked| {
            !tracked.record.retired
                && matches!(tracked.record.authority, ImageAuthority::NativeExact { .. })
                && self.live_by_pid.get(&tracked.record.pid) == Some(&caller)
        });
        if !stranded {
            return false;
        }
        self.retire(caller, CallerLifecycle::Unknown, reason, now_ns);
        true
    }

    /// Reconcile's admission: the budget refusal carries its
    /// resource/limit/requested structurally; pin failures stay bare.
    /// `detected` samples the admission detection time per incarnation,
    /// after the pin/liveness/generation validation inside `admit` —
    /// never a sweep-start sample shared across admissions. On
    /// clock-read failure the stamp is zero with the failure flag set,
    /// never a silent pass-start stamp.
    fn try_admit(
        &mut self,
        pid: u32,
        authority: ImageAuthority,
        now_ns: u64,
        detected: &mut dyn FnMut() -> Option<u64>,
    ) -> Result<CallerId, AdmitFailure> {
        if self.live_by_pid.contains_key(&pid) {
            return Err(AdmitFailure {
                reason: format!(
                    "pid {pid} already has live caller {}",
                    self.live_by_pid[&pid].label()
                ),
                budget: None,
            });
        }
        if self.callers.len() >= self.max_callers {
            self.admit_refused = self.admit_refused.saturating_add(1);
            let refusal = BudgetRefusal {
                resource: "callers",
                limit: self.max_callers,
                requested: self.callers.len() + 1,
            };
            return Err(AdmitFailure {
                reason: format!(
                    "caller budget exhausted: the registry retains at most {} callers (requested caller {}); the admission was refused",
                    refusal.limit, refusal.requested,
                ),
                budget: Some(refusal),
            });
        }
        let id = self
            .admit(pid, authority, now_ns)
            .map_err(|error| AdmitFailure {
                reason: format!("{error:#}"),
                budget: None,
            })?;
        let admitted_ns = match detected() {
            Some(stamp) => stamp.max(now_ns),
            None => {
                self.detection_clock_failed = true;
                0
            }
        };
        // Leader-alive proof: the stamp was sampled after the pin
        // opened; the pinned generation is then affirmatively led-live
        // (a held pidfd plus a fresh live leader-state read, which also
        // refuses cold zombie-leader admissions). So the leader lived at
        // a later instant than the stamp and the pin existed before it:
        // it lived at the stamp, and its tgid could name no other
        // process then. An exit during admission, an inconclusive state
        // read, or a tick-only pin fails the proof instead of
        // discarding the genuine exit or minting a false interval.
        let mut proven = admitted_ns != 0
            && self
                .callers
                .get(&id)
                .and_then(|tracked| tracked.pin.as_ref())
                .is_some_and(|pin| self.source.leader_proven_live(pid, pin));
        // The proven interval's image label must postdate the proof:
        // the admission sampled it before the stamp, so an exec in
        // between would leave the interval labeled with the pre-exec
        // image. Re-sample now: a later observation supersedes, and an
        // unreadable image withholds the proof instead of minting a
        // possibly mislabeled interval. Any exec at or after the stamp
        // still vetoes through the recorded hook; an exec before it is
        // already reflected in this sample. (The display-only launcher
        // hint keeps its admission sample.)
        let mut fresh_exe = None;
        if proven {
            match self.source.exe_identity(pid) {
                Some(exe) => fresh_exe = Some(exe),
                None => proven = false,
            }
        }
        let tracked = self
            .callers
            .get_mut(&id)
            .expect("the admitted caller retains its record");
        tracked.record.admitted_ns = admitted_ns;
        if let Some(exe) = fresh_exe {
            tracked.record.exe = Some(exe);
            tracked.record.exec_observed = true;
        }
        tracked.leader_alive_ns = proven.then_some(admitted_ns);
        if proven {
            self.proven_by_pid.entry(pid).or_default().push(id);
        }
        Ok(id)
    }

    /// Retained incarnations of `pid` with a leader-alive proof, as
    /// `(caller, proven-alive instant)`, oldest first.
    pub(crate) fn leader_proven(&self, pid: u32) -> impl Iterator<Item = (CallerId, u64)> + '_ {
        self.proven_by_pid
            .get(&pid)
            .into_iter()
            .flatten()
            .filter_map(|id| Some((*id, self.callers.get(id)?.leader_alive_ns?)))
    }

    /// How many proven holders `pid` retains: the O(1) pre-count a
    /// holder scan charges before inspecting them (the scan itself
    /// may yield fewer when records left, so the charge is
    /// conservative, never short).
    pub(crate) fn proven_count(&self, pid: u32) -> usize {
        self.proven_by_pid.get(&pid).map_or(0, Vec::len)
    }

    /// The detection stamp of `id` when its leader thread was proven
    /// alive at that instant (bracketed by the held pin and a later
    /// live leader read), `None` otherwise: a raced, cold or unstamped
    /// admission proves nothing.
    #[cfg(test)]
    pub(crate) fn leader_alive_ns(&self, id: CallerId) -> Option<u64> {
        self.callers.get(&id)?.leader_alive_ns
    }

    fn retire(&mut self, id: CallerId, lifecycle: CallerLifecycle, reason: String, now_ns: u64) {
        let Some(tracked) = self.callers.get_mut(&id) else {
            return;
        };
        tracked.record.lifecycle = lifecycle;
        tracked.record.lifecycle_reason = Some(reason);
        tracked.record.last_seen_ns = now_ns;
        tracked.record.retired = true;
        // The pin (and its fd) is released; the record and its usage
        // evidence are retained.
        tracked.pin = None;
        self.live_by_pid.remove(&tracked.record.pid);
    }

    /// Forget one already-retired caller record whose row was rendered
    /// and whose facts are folded into the coordinator's counted
    /// aggregate. Only a retired record with no held pin can leave; a
    /// live or still-pinned incarnation refuses. Caller IDs are never
    /// reused, so this cannot land on a newer incarnation.
    pub(crate) fn forget_caller(&mut self, id: CallerId) -> bool {
        let Some(tracked) = self.callers.get(&id) else {
            return false;
        };
        if !tracked.record.retired || tracked.pin.is_some() {
            return false;
        }
        let pid = tracked.record.pid;
        self.callers.remove(&id);
        if self.live_by_pid.get(&pid) == Some(&id) {
            self.live_by_pid.remove(&pid);
        }
        if let Some(proven) = self.proven_by_pid.get_mut(&pid) {
            proven.retain(|held| *held != id);
            if proven.is_empty() {
                self.proven_by_pid.remove(&pid);
            }
        }
        true
    }

    /// Release per-pid incarnation counters that no retained caller row
    /// (live or retired-with-evidence) holds any more. The counter only
    /// orders incarnations of one numeric pid; once no row for the pid
    /// remains, a later reuse cannot collide with one and starts a fresh
    /// admission order. Bounded by the retained caller budget, so the
    /// once-per-ever pid map cannot grow on a busy host. The held-pid
    /// collection counts through `unit` and the prune is all-or-nothing:
    /// when `unit` asks to abort, nothing is pruned and the next call
    /// retries (a partial held set could drop a live pid's counter).
    pub(crate) fn prune_incarnations(&mut self, mut unit: impl FnMut() -> bool) {
        let mut held = BTreeSet::new();
        for tracked in self.callers.values() {
            held.insert(tracked.record.pid);
            if unit() {
                return;
            }
        }
        let mut stale = Vec::new();
        for pid in self.incarnations.keys() {
            if !held.contains(pid) {
                stale.push(*pid);
            }
            if unit() {
                return;
            }
        }
        // Memory-only bulk removal of plain counters, bounded by the
        // retained caller budget.
        for pid in stale {
            self.incarnations.remove(&pid);
        }
    }

    /// A natively proven exec transition (Task 6 C4): the live incarnation
    /// `id`'s image ended while its pin held. It retires exec-retired with
    /// its evidence and the pid is admitted again as its successor. A
    /// retired or unknown `id` changes nothing.
    #[cfg_attr(not(test), allow(dead_code))] // Reached only by tests today.
    pub(crate) fn exec_transition(
        &mut self,
        id: CallerId,
        authority_for: &mut dyn FnMut(u32) -> ImageAuthority,
        now_ns: u64,
    ) -> Vec<CallerEvent> {
        self.exec_transition_inner(id, authority_for, now_ns, SuccessorAdmission::Unrestricted)
    }

    /// A scope-independent EXEC proof retires the old image. Membership of
    /// its successor is a separate transaction, never inherited from its PID.
    pub(crate) fn exec_transition_scoped(&mut self, id: CallerId, now_ns: u64) -> Vec<CallerEvent> {
        self.exec_transition_inner(
            id,
            &mut |_| ImageAuthority::ScanPinned,
            now_ns,
            SuccessorAdmission::ScopedDenied,
        )
    }

    fn exec_transition_inner(
        &mut self,
        id: CallerId,
        authority_for: &mut dyn FnMut(u32) -> ImageAuthority,
        now_ns: u64,
        admission: SuccessorAdmission,
    ) -> Vec<CallerEvent> {
        let Some(pid) = self
            .callers
            .get(&id)
            .filter(|tracked| !tracked.record.retired)
            .map(|tracked| tracked.record.pid)
        else {
            return Vec::new();
        };
        if matches!(admission, SuccessorAdmission::ScopedDenied) {
            self.retire(
                id,
                CallerLifecycle::ExecRetired,
                NATIVE_EXEC_REASON.into(),
                now_ns,
            );
            return vec![self.retired_event(id)];
        }
        // H6 slice 2: the original held pin moves to the successor first,
        // then the old incarnation retires. The successor is never reopened
        // by scalar PID. This rides the same two primitives as the
        // coordinator's pending handoff.
        let authority = authority_for(pid);
        let handoff = self.retire_for_exec_handoff(id, now_ns);
        let commit = match handoff {
            Some((pid, pin)) => self.admit_retained_successor(
                pid,
                pin,
                authority,
                now_ns,
                &mut crate::attach::monotonic_ns,
            ),
            None => self.commit_retained_successor(
                pid,
                None,
                authority,
                now_ns,
                &mut crate::attach::monotonic_ns,
            ),
        };
        vec![match commit {
            Ok(new) => CallerEvent::ExecRetired { old: id, new },
            Err(failure) => CallerEvent::AdmitFailed {
                pid,
                reason: format!("post-exec re-admission failed: {}", failure.reason),
                budget: failure.budget,
            },
        }]
    }

    /// Retire `id` for a coordinator exec handoff (H6 slice 2): the
    /// original held pin moves to the caller first, then the old
    /// incarnation retires exec-retired. `None` unless `id` is live with
    /// its pin. The coordinator mints the pending successor from this
    /// custody; the pin is never dropped here and never reopened by PID.
    pub(crate) fn retire_for_exec_handoff(
        &mut self,
        id: CallerId,
        now_ns: u64,
    ) -> Option<(u32, SharedCallerPin<Source::Pin>)> {
        let pid = self
            .callers
            .get(&id)
            .filter(|tracked| !tracked.record.retired)
            .map(|tracked| tracked.record.pid)?;
        let pin = self.callers.get_mut(&id)?.pin.take()?;
        self.retire(
            id,
            CallerLifecycle::ExecRetired,
            NATIVE_EXEC_REASON.into(),
            now_ns,
        );
        Some((pid, pin))
    }

    /// Admit one exec successor on retained custody (H6 slice 2): the moved
    /// original pin proves the same process. A dead pin, a live pid
    /// collision, a full caller budget, or a zombie refuses; nothing here
    /// reopens the successor by scalar PID. `detected` samples the
    /// admission detection time per incarnation, after validation
    /// (F7a): the supplied `now_ns` may be a stale pass-start stamp and
    /// must never stand in for detection.
    pub(crate) fn admit_retained_successor(
        &mut self,
        pid: u32,
        pin: SharedCallerPin<Source::Pin>,
        authority: ImageAuthority,
        now_ns: u64,
        detected: &mut dyn FnMut() -> Option<u64>,
    ) -> Result<CallerId, AdmitFailure> {
        self.commit_retained_successor(pid, Some(pin), authority, now_ns, detected)
    }

    /// The one retained-custody commit behind every exec handoff: the native
    /// transition path, the scan-proven path, and the coordinator's pending
    /// successor commit share these checks, in this order. `detected`
    /// samples the admission detection time per incarnation, after the
    /// custody/liveness validation above; on clock-read failure the
    /// stamp is zero with the failure flag set.
    fn commit_retained_successor(
        &mut self,
        pid: u32,
        pin: Option<SharedCallerPin<Source::Pin>>,
        authority: ImageAuthority,
        now_ns: u64,
        detected: &mut dyn FnMut() -> Option<u64>,
    ) -> Result<CallerId, AdmitFailure> {
        let Some(pin) = pin else {
            return Err(AdmitFailure {
                reason: "no retained process custody for the exec successor \
                     (the successor is never reopened by scalar PID)"
                    .into(),
                budget: None,
            });
        };
        if !self.source.still_the_same(&pin) {
            return Err(AdmitFailure {
                reason: "original process custody lost: the process exited or the pid was reused"
                    .into(),
                budget: None,
            });
        }
        if self.live_by_pid.contains_key(&pid) {
            return Err(AdmitFailure {
                reason: format!(
                    "pid {pid} already has live caller {}",
                    self.live_by_pid[&pid].label()
                ),
                budget: None,
            });
        }
        if self.callers.len() >= self.max_callers {
            self.admit_refused = self.admit_refused.saturating_add(1);
            let refusal = BudgetRefusal {
                resource: "callers",
                limit: self.max_callers,
                requested: self.callers.len() + 1,
            };
            return Err(AdmitFailure {
                reason: format!(
                    "caller budget exhausted: the registry retains at most {} callers (requested caller {}); the admission was refused",
                    refusal.limit, refusal.requested,
                ),
                budget: Some(refusal),
            });
        }
        // A zombie pins successfully but admits nothing: same refusal as a
        // fresh open, so a dead-but-unreaped target never mints a spurious
        // successor incarnation.
        if self.source.gone(pid) {
            return Err(AdmitFailure {
                reason: format!(
                    "cannot pin caller pid {pid}: no live process with that pid (it exited)"
                ),
                budget: None,
            });
        }
        let (start_time, caller_ppid) = self.source.stat_pair(pid);
        let exe = self.source.exe_identity(pid);
        let app_hint = self.source.app_hint(pid, exe.as_ref(), start_time, &pin);
        let captured = capture_launcher_chain(&self.source, pid, start_time, caller_ppid);
        // Per-incarnation detection (F7a): after the validation above.
        let admitted_ns = match detected() {
            Some(stamp) => stamp.max(now_ns),
            None => {
                self.detection_clock_failed = true;
                0
            }
        };
        let id = self.mint().map_err(|error| AdmitFailure {
            reason: format!("{error:#}"),
            budget: None,
        })?;
        let incarnation = self.incarnations.get(&pid).copied().unwrap_or(0);
        self.incarnations.insert(pid, incarnation.saturating_add(1));
        self.callers.insert(
            id,
            TrackedCaller {
                leader_exit_pending: false,
                leader_alive_ns: None,
                record: CallerRecord {
                    id,
                    pid,
                    start_time,
                    incarnation,
                    exec_observed: exe.is_some(),
                    exe,
                    app_hint,
                    launched_by: captured.ancestors,
                    launcher_gap: captured.gap,
                    launched_by_origin: captured.origin,
                    launched_by_unit: captured.unit,
                    authority,
                    lifecycle: CallerLifecycle::Mapped,
                    lifecycle_reason: None,
                    first_seen_ns: now_ns,
                    admitted_ns,
                    last_seen_ns: now_ns,
                    retired: false,
                },
                pin: Some(pin),
            },
        );
        self.live_by_pid.insert(pid, id);
        Ok(id)
    }

    /// Reconcile tracked callers against one scan pass's observed pids:
    /// detect exit, exec (leader and nonleader — both change the exe
    /// identity while the pin holds), and PID reuse; admit newly observed
    /// pids. Every transition is an event; failures to admit are events,
    /// never silent. `authority_for` resolves the image authority per pid,
    /// so one pass can mix native-exact and scan-pinned incarnations.
    #[cfg_attr(not(test), allow(dead_code))] // Reached only by tests today.
    pub(crate) fn reconcile(
        &mut self,
        observed: &BTreeSet<u32>,
        authority_for: &mut dyn FnMut(u32) -> ImageAuthority,
        now_ns: u64,
    ) -> Vec<CallerEvent> {
        self.reconcile_detected(observed, authority_for, now_ns, &mut || Some(now_ns))
    }

    /// Reconcile with a per-incarnation admission detection clock:
    /// `now_ns` is the pass clock for scan-window stamps
    /// (`first_seen_ns` and retirement/last-seen), while `detected` is
    /// sampled once per admitted incarnation, after its
    /// generation/liveness/executable/reuse validation — the boundary
    /// stale native records order against (`admitted_ns`). The
    /// production scan path passes the monotonic clock; callers that
    /// admit at the pass clock use [`Self::reconcile`]. On clock-read
    /// failure the incarnation stamps zero with the failure flag set,
    /// never a silent pass-start stamp.
    pub(crate) fn reconcile_detected(
        &mut self,
        observed: &BTreeSet<u32>,
        authority_for: &mut dyn FnMut(u32) -> ImageAuthority,
        now_ns: u64,
        detected: &mut dyn FnMut() -> Option<u64>,
    ) -> Vec<CallerEvent> {
        self.reconcile_inner(
            observed,
            authority_for,
            now_ns,
            detected,
            SuccessorAdmission::Unrestricted,
            &mut || true,
        )
    }

    /// Retire independently proven old generations without authorizing any
    /// successor. The explicit work callback bounds these lifecycle checks.
    pub(crate) fn reconcile_scoped(
        &mut self,
        now_ns: u64,
        work: &mut dyn FnMut() -> bool,
    ) -> Vec<CallerEvent> {
        self.reconcile_inner(
            &BTreeSet::new(),
            &mut |_| ImageAuthority::ScanPinned,
            now_ns,
            &mut || Some(now_ns),
            SuccessorAdmission::ScopedDenied,
            work,
        )
    }

    /// The retirement event for an already-retired caller (H6 slice 2): the
    /// coordinator mints its pending handoff from the retired record and
    /// reports the retirement now while the successor commits later.
    pub(crate) fn retired_event(&self, id: CallerId) -> CallerEvent {
        CallerEvent::Retired {
            id,
            reason: self
                .record(id)
                .and_then(|record| record.lifecycle_reason.clone())
                .unwrap_or_else(|| "caller retired".into()),
        }
    }

    fn reconcile_inner(
        &mut self,
        observed: &BTreeSet<u32>,
        authority_for: &mut dyn FnMut(u32) -> ImageAuthority,
        now_ns: u64,
        detected: &mut dyn FnMut() -> Option<u64>,
        admission: SuccessorAdmission,
        work: &mut dyn FnMut() -> bool,
    ) -> Vec<CallerEvent> {
        let mut events = Vec::new();
        let live: Vec<(u32, CallerId)> = match admission {
            SuccessorAdmission::Unrestricted => self
                .live_by_pid
                .iter()
                .map(|(pid, id)| (*pid, *id))
                .collect(),
            SuccessorAdmission::ScopedDenied => {
                // Bounded lifecycle work leaves room for fresh final sampling.
                // Its cursor has no membership authority; it only schedules
                // later retained callers fairly across partial collections.
                use std::ops::Bound::{Excluded, Included, Unbounded};
                let start = self.scoped_retire_cursor.map_or(Unbounded, Excluded);
                let end = self.scoped_retire_cursor.map_or(Unbounded, Included);
                self.live_by_pid
                    .range((start, Unbounded))
                    .chain(
                        self.live_by_pid
                            .range((Unbounded, end))
                            .filter(|_| self.scoped_retire_cursor.is_some()),
                    )
                    .take(128)
                    .map(|(pid, id)| (*pid, *id))
                    .take_while(|_| work())
                    .collect()
            }
        };
        for (pid, id) in live {
            if !work() {
                break;
            }
            if matches!(admission, SuccessorAdmission::ScopedDenied) {
                self.scoped_retire_cursor = Some(pid);
            }
            let same = self
                .callers
                .get(&id)
                .and_then(|tracked| tracked.pin.as_ref())
                .is_some_and(|pin| self.source.still_the_same(pin));
            if same {
                let changed = self
                    .callers
                    .get(&id)
                    .and_then(|tracked| {
                        let current = self.source.exe_identity(pid)?;
                        let previous = tracked.record.exe.as_ref()?;
                        Some(current != *previous)
                    })
                    .unwrap_or(false);
                if changed {
                    // Same generation, new image: an exec (leader or
                    // nonleader). Retire the old incarnation with its
                    // evidence, admit the new one.
                    if matches!(admission, SuccessorAdmission::ScopedDenied) {
                        self.retire(
                            id,
                            CallerLifecycle::ExecRetired,
                            "executable image changed while the generation pin held (exec)".into(),
                            now_ns,
                        );
                        events.push(self.retired_event(id));
                        continue;
                    }
                    // H6 slice 2: the original held pin moves to the
                    // successor first, then the old incarnation retires.
                    // The successor is never reopened by scalar PID.
                    let authority = authority_for(pid);
                    let pin = self
                        .callers
                        .get_mut(&id)
                        .and_then(|tracked| tracked.pin.take());
                    self.retire(
                        id,
                        CallerLifecycle::ExecRetired,
                        "executable image changed while the generation pin held (exec)".into(),
                        now_ns,
                    );
                    let commit =
                        self.commit_retained_successor(pid, pin, authority, now_ns, detected);
                    match commit {
                        Ok(new) => events.push(CallerEvent::ExecRetired { old: id, new }),
                        Err(failure) => events.push(CallerEvent::AdmitFailed {
                            pid,
                            reason: format!("post-exec re-admission failed: {}", failure.reason),
                            budget: failure.budget,
                        }),
                    }
                } else if let Some(tracked) = self.callers.get_mut(&id) {
                    tracked.record.last_seen_ns = now_ns;
                }
                continue;
            }
            // The pin no longer holds this generation.
            if self.source.gone(pid) {
                self.retire(
                    id,
                    CallerLifecycle::Exited,
                    "process exited (pid names no live process)".into(),
                    now_ns,
                );
                events.push(CallerEvent::Exited {
                    id,
                    reason: "process exited (pid names no live process)".into(),
                });
            } else {
                // A live process answers, but it is not the tracked
                // generation: PID reuse. The old incarnation ended —
                // its generation is gone — and a new one begins. The
                // two never share an ID or evidence.
                let current = self.source.start_time(pid);
                let previous = self
                    .callers
                    .get(&id)
                    .and_then(|tracked| tracked.record.start_time);
                let (lifecycle, reason) = match (previous, current) {
                    (Some(was), Some(is)) if was != is => (
                        CallerLifecycle::Exited,
                        format!("pid reused: start-time changed from {was} to {is} clock ticks"),
                    ),
                    (_, Some(_)) => (
                        CallerLifecycle::Exited,
                        "pid reused: the tracked generation ended and the pid names a live process"
                            .into(),
                    ),
                    // The pin died but the pid's current state is
                    // unreadable (a race or a permission wall): the old
                    // incarnation ended, but the turnover is unproven,
                    // so it retires unknown rather than exited.
                    _ => (
                        CallerLifecycle::Unknown,
                        "the tracked generation ended but the pid's current state is unreadable"
                            .into(),
                    ),
                };
                self.retire(id, lifecycle, reason, now_ns);
                // A recorded turnover whatever the successor does (even
                // unproven, even denied): the binder voids retained
                // holders admitted at or before it.
                self.pid_reuses.push((pid, now_ns));
                if matches!(admission, SuccessorAdmission::ScopedDenied) {
                    events.push(self.retired_event(id));
                    continue;
                }
                match self.try_admit(pid, authority_for(pid), now_ns, detected) {
                    Ok(new) => events.push(CallerEvent::Reused { old: id, new }),
                    Err(failure) => events.push(CallerEvent::AdmitFailed {
                        pid,
                        reason: format!("post-reuse re-admission failed: {}", failure.reason),
                        budget: failure.budget,
                    }),
                }
            }
        }
        let mut observed: Vec<u32> = observed.iter().copied().collect();
        observed.sort_unstable();
        for pid in observed {
            if self.live_by_pid.contains_key(&pid) {
                continue;
            }
            match self.try_admit(pid, authority_for(pid), now_ns, detected) {
                Ok(id) => events.push(CallerEvent::Admitted { id }),
                Err(failure) => events.push(CallerEvent::AdmitFailed {
                    pid,
                    reason: failure.reason,
                    budget: failure.budget,
                }),
            }
        }
        events
    }
}

/// Physical module-instance identity, reusing the Phase 1 authority: the
/// (device, inode) file identity plus the whole-file SHA-256 that guards
/// against in-place replacement between passes. Two callers mapping
/// different objects at the same path are distinct instances; the path is
/// an attribute, never identity.
///
/// Boundary (F7b, S1): file identity is NOT load-instance authority.
/// A same-file double-load (two loader mappings of one file — notably
/// a `dlmopen` private-namespace double-load, whose objects own
/// distinct PKCS#11 session namespaces) carries one key and merges
/// into one module and one edge. The merge-by-construction stands:
/// same-key notes without scan evidence (a `dlopen` re-scan, a second
/// spelling) still merge, and for `dlopen` in one namespace the merge
/// is correct (same file → same loaded object → one session
/// namespace). What changed is the blind case: scan evidence now
/// carries the double-load verdict (`ScannedModule::double_loaded`,
/// from duplicate executable file-offset coverage), and a flagged
/// note fails the edge closed — live operations end unknown, later
/// calls void, and the `same-file double-load detected` gap names
/// the edge — instead of joining the instances' overlapping numeric
/// session handles. Per-call instance attribution (which instance a
/// call came from) still needs S2's entry-IP capture + mapping join.
/// Pinned by `d2_same_file_double_load_merges_boundary_for_s2`
/// (merge without evidence) and the owned-`dlmopen` detection
/// regression; S2's instance authority must replace both with
/// separation (see `docs/notes/s2-instance-authority.md`).
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub(crate) enum ModuleKey {
    Physical {
        dev_major: u64,
        dev_minor: u64,
        ino: u64,
        sha256: Option<String>,
    },
    /// No comparable file identity (zero device/inode): keyed by path
    /// with an explicit uncertainty gap. Distinct objects that share both
    /// a zero key and a path would merge here — the gap says so.
    Unidentified { path: String },
}

impl ModuleKey {
    pub(crate) fn physical(
        dev_major: u64,
        dev_minor: u64,
        ino: u64,
        sha256: Option<String>,
        path: &str,
    ) -> Self {
        if dev_major == 0 && dev_minor == 0 && ino == 0 {
            Self::Unidentified {
                path: path.to_string(),
            }
        } else {
            Self::Physical {
                dev_major,
                dev_minor,
                ino,
                sha256,
            }
        }
    }
}

impl ModuleKey {
    /// The key as a reason suffix for a gap that has no module id (the
    /// module is not in the registry): gaps for different keys must
    /// stay distinct, since gap identity is the published fields.
    fn gap_suffix(&self) -> String {
        match self {
            Self::Physical {
                dev_major,
                dev_minor,
                ino,
                ..
            } => format!(" [module key: dev {dev_major}:{dev_minor} inode {ino}]"),
            Self::Unidentified { path } => format!(" [module key: path {path}]"),
        }
    }
}

/// Scan-only admission verdict for one module instance (Phase 1 catalog
/// semantics, carried over verbatim).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum AdmissionState {
    Admitted,
    Refused,
    Unresolved,
}

impl AdmissionState {
    pub(crate) const fn label(self) -> &'static str {
        match self {
            Self::Admitted => "admitted",
            Self::Refused => "refused",
            Self::Unresolved => "unresolved",
        }
    }
}

/// Static facts about one module instance, from scan evidence.
#[derive(Debug, Clone)]
pub(crate) struct ModuleInfo {
    pub path: String,
    pub key: ModuleKey,
    /// Scan evidence (F7b): the mapping evidence behind this note
    /// shows this object loaded twice in the noting process
    /// (duplicate executable file-offset coverage — notably a
    /// `dlmopen` private-namespace double-load). Both projection
    /// paths (native and catalog) carry the scan's verdict, so the
    /// edge latch follows the latest note; synthetic notes without
    /// mapping evidence carry `false`.
    pub double_loaded: bool,
    pub build_id: Option<String>,
    pub identity_source: Option<String>,
    pub admission: AdmissionState,
    pub admission_class: Option<String>,
    pub admission_endpoints: Option<usize>,
    pub admission_reasons: Vec<String>,
}

/// How an edge's latest mapping observation was established.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum MappingEvidence {
    /// A deep scan of the caller (catalog member or native owner).
    DeepScan,
    /// C1b: the caller's confirmed maps show the pinned object by exact
    /// `(device, inode)`; the caller itself was not decoded.
    MapsMatch,
}

impl MappingEvidence {
    pub(crate) const fn label(self) -> &'static str {
        match self {
            Self::DeepScan => "deep_scan",
            Self::MapsMatch => "maps_match",
        }
    }
}

/// Lifecycle of one module instance across passes.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum ModuleLifecycle {
    Mapped,
    Unloaded,
    Unknown,
}

impl ModuleLifecycle {
    pub(crate) const fn label(self) -> &'static str {
        match self {
            Self::Mapped => "mapped",
            Self::Unloaded => "unloaded",
            Self::Unknown => "unknown",
        }
    }
}

/// Mapping state of one caller/module edge.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum MappingState {
    /// The mapping was observed and neither endpoint has ended.
    Mapped,
    /// Observation ended with proof: the caller exited or retired, or a
    /// complete rescan of the live caller no longer shows the module.
    Ended,
    /// Lifecycle evidence is missing (the member was not scanned this
    /// pass): the mapping is neither confirmed nor refuted.
    Uncertain,
}

impl MappingState {
    pub(crate) const fn label(self) -> &'static str {
        match self {
            Self::Mapped => "mapped",
            Self::Ended => "ended",
            Self::Uncertain => "uncertain",
        }
    }
}

/// What the edge's entry columns mean. Counts are cumulative observed
/// entries only; anything else reads as unknown, never zero-as-fact.
/// Derived from the edge's [`UseCoverage`]: a zero reads `observed`
/// only under `WatchedNoUse` or a loss-free `Counted` feed.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum EntryObservation {
    Observed,
    UnknownNotAdmitted,
    UnknownUnavailable,
    /// Use was witnessed, but no feed counts this edge's entries.
    UnknownCountUnavailable,
    /// A counting feed covers the edge, but it lost records: a zero is
    /// not a fact.
    UnknownLossy,
}

impl EntryObservation {
    pub(crate) const fn label(self) -> &'static str {
        match self {
            Self::Observed => "observed",
            Self::UnknownNotAdmitted => "unknown (not admitted)",
            Self::UnknownUnavailable => "unknown (usage observation unavailable)",
            Self::UnknownCountUnavailable => "unknown (count unavailable; use witnessed)",
            Self::UnknownLossy => "unknown (usage observation lossy)",
        }
    }
}

/// Why one edge's usage is unknown.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) enum UnknownReason {
    /// No native usage producer runs: the scan lane alone.
    ScanOnly,
    /// The module's admission verdict is not `admitted`.
    NotAdmitted,
    /// A producer runs, but this edge's module endpoints are not attached
    /// for this caller.
    #[cfg_attr(not(test), allow(dead_code))] // Task 6 C3/C5 producers stage it.
    NotAttached,
    /// Attaching one of the module's endpoints failed.
    #[cfg_attr(not(test), allow(dead_code))] // Task 6 C3 facade stages it.
    AttachFailed,
    /// The caller's identity cannot be bound to native evidence.
    #[allow(dead_code)] // Task 6 C4 binder stages it.
    IdentityUnavailable,
    /// A retained cgroup filter does not prove continuous caller residency.
    ScopeMembershipUnproven,
    /// A capture capacity (named resource) ran out.
    #[cfg_attr(not(test), allow(dead_code))] // Task 6 C3/C4 stage it.
    CapacityLimited(&'static str),
    /// Evidence was lost (a global health regression demoted the edge).
    /// Shared: one regression's text is not cloned per edge.
    Loss(Arc<str>),
    /// The caller retired before any coverage reached the edge.
    RetiredBeforeCoverage,
    /// A CALLER_USE row from this caller's pid was not bound to it (often
    /// a use before its admission): the pair's only row exists, so later
    /// use leaves no row and a watch could not see it (R-C51-1). Sticky.
    UseBeforeAdmission,
    /// A CALLER_USE row from this caller's pid, provably after its
    /// admission, stayed unbound because the caller exited before the
    /// row could be matched to a live incarnation and the retained
    /// identity was ambiguous: same sticky R-C51-1 downgrade as
    /// [`Self::UseBeforeAdmission`], with honest post-admission wording.
    CallerExitedBeforeMatch,
    /// A CALLER_USE row of this caller's pid on this module is read but
    /// undecided (its lifecycle and health horizons have not arrived):
    /// the edge may have been used. Transient, never staged: the
    /// presentation overlays it while the row is pending, and the staged
    /// watch resumes once the row binds elsewhere (DR-LIVE-LABEL-LAG).
    PendingFirstUse,
    /// A CALLER_USE pair insert failed (the map was full): some pair has
    /// use but no row, so absence proves nothing for every edge without
    /// positive history. Sticky for the capture; the detail names the
    /// `PairInsertFailure` evidence. Never a zero (C7 C4).
    Uncounted(Arc<str>),
}

impl UnknownReason {
    /// Stable machine code (`entries.coverage.reason`).
    pub(crate) const fn code(&self) -> &'static str {
        match self {
            Self::ScanOnly => "scan_only",
            Self::NotAdmitted => "not_admitted",
            Self::NotAttached => "not_attached",
            Self::AttachFailed => "attach_failed",
            Self::IdentityUnavailable => "identity_unavailable",
            Self::ScopeMembershipUnproven => "scope_membership_unproven",
            Self::CapacityLimited(_) => "capacity_limited",
            Self::Loss(_) => "loss",
            Self::RetiredBeforeCoverage => "retired_before_coverage",
            Self::UseBeforeAdmission => "use_before_admission",
            Self::CallerExitedBeforeMatch => "caller_exited_before_match",
            Self::PendingFirstUse => "pending_first_use",
            Self::Uncounted(_) => "uncounted",
        }
    }

    /// The reason's detail (`entries.coverage.detail`): the exhausted
    /// resource, or what was lost.
    pub(crate) fn detail(&self) -> Option<&str> {
        match self {
            Self::CapacityLimited(resource) => Some(resource),
            Self::Loss(reason) => Some(reason),
            Self::Uncounted(evidence) => Some(evidence),
            _ => None,
        }
    }

    /// Human wording for snapshots and the dashboard.
    pub(crate) fn text(&self) -> String {
        match self {
            Self::ScanOnly => "scan only".into(),
            Self::NotAdmitted => "not admitted".into(),
            Self::NotAttached => "not attached".into(),
            Self::AttachFailed => "attach failed".into(),
            Self::IdentityUnavailable => "caller identity unavailable".into(),
            Self::ScopeMembershipUnproven => "continuous cgroup membership unproven".into(),
            Self::CapacityLimited(resource) => format!("capacity limited: {resource}"),
            Self::Loss(reason) => format!("loss: {reason}"),
            Self::RetiredBeforeCoverage => "retired before coverage".into(),
            Self::UseBeforeAdmission => "use before admission".into(),
            Self::CallerExitedBeforeMatch => "the caller exited before it could be matched".into(),
            Self::PendingFirstUse => "first use undecided".into(),
            Self::Uncounted(evidence) => format!("uncounted: {evidence}"),
        }
    }
}

/// Per-edge usage coverage: what the edge's usage columns can claim.
/// Published at `publish` from staged producer notes; never inferred from
/// a global flag.
///
/// - `Counted`: a counting feed (actual call observations) covers the
///   edge since `since_ns`; the count and recency are meaningful, and
///   `lossy` says records were lost (a zero is then not a fact).
///   `pid_exit` refines a lossy feed whose sole loss cause is a clean
///   PID-target exit (no records dropped): the count ran until the
///   exit and is a lower bound. Any generic loss clears it.
/// - `Witnessed`: positive use was witnessed (first at `first_ns`); count
///   and recency are unavailable. Never rendered idle.
/// - `WatchedNoUse`: every endpoint of the module is attached for this
///   caller since `since_ns` with clean health, and no use was seen — the
///   zero is a fact; `until_ns` is the last proven-clean instant once the
///   producer stopped (`None` while it runs).
/// - `Unknown`: nothing can be claimed, with the reason.
///
/// Positives (`Counted` entries, `Witnessed`) are monotonic history:
/// they survive loss, retirement, and unload. A global health regression
/// demotes every ongoing `WatchedNoUse` interval to `Unknown`; a new
/// interval may start only from the detecting read on. When the producer
/// stops, each watch ends at the last proven-clean instant (`until_ns`)
/// and stays a frozen fact.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) enum UseCoverage {
    Counted {
        since_ns: u64,
        lossy: bool,
        /// The lossy feed's sole loss cause is a clean PID-target exit
        /// (implies `lossy`; cleared by any generic loss).
        pid_exit: bool,
    },
    Witnessed {
        first_ns: u64,
    },
    WatchedNoUse {
        since_ns: u64,
        until_ns: Option<u64>,
    },
    Unknown(UnknownReason),
}

impl UseCoverage {
    /// Stable state label (`entries.coverage.state`).
    pub(crate) const fn state(&self) -> &'static str {
        match self {
            Self::Counted { .. } => "counted",
            Self::Witnessed { .. } => "witnessed",
            Self::WatchedNoUse { .. } => "watched_no_use",
            Self::Unknown(_) => "unknown",
        }
    }

    pub(crate) const fn is_witnessed(&self) -> bool {
        matches!(self, Self::Witnessed { .. })
    }
}

/// One coverage note a producer stages for an edge.
#[derive(Debug, Clone, PartialEq, Eq)]
#[cfg_attr(not(test), allow(dead_code))] // Task 6 C3/C5/C6 producers construct it.
pub(crate) enum CoverageNote {
    /// A counting feed covers the edge from `since_ns`.
    Counted { since_ns: u64 },
    /// Every endpoint of the module is attached for this caller from
    /// `since_ns`, with clean health.
    Watched { since_ns: u64 },
    /// The edge's usage is unknown for this reason (an attach failure, a
    /// capacity refusal, …). Never overrides positive history.
    Unknown(UnknownReason),
}

/// The watch half of an edge's coverage (negative evidence).
#[derive(Debug, Clone, Default, PartialEq, Eq)]
enum Watch {
    #[default]
    Unset,
    Watching {
        since_ns: u64,
        /// The last proven-clean instant once the producer stopped; the
        /// interval is then a frozen fact.
        until_ns: Option<u64>,
    },
    Unknown(UnknownReason),
}

/// Staged coverage evidence for one edge: positive history plus the
/// current watch. The published [`UseCoverage`] derives from it.
#[derive(Debug, Clone, Default)]
pub(crate) struct EdgeCoverage {
    counted_since_ns: Option<u64>,
    lossy: bool,
    /// The edge's counted loss is (so far) a clean PID-target exit
    /// only: no generic loss touched it. Implies `lossy`; any generic
    /// loss clears it.
    clean_exit: bool,
    witnessed_first_ns: Option<u64>,
    watch: Watch,
    /// The current watch state is a demotion (a health regression or an
    /// unproven interval): later unknown notes keep its reason. A later
    /// watch note starts a new interval and clears it.
    demoted: bool,
    /// Sticky (R-C51-1): an unbound CALLER_USE row named this caller's
    /// pid, so no watch of this edge can be a fact; it reads
    /// `use_before_admission` and no watch starts again.
    use_before_admission: bool,
}

/// One admission-state change of a retained module (`from` → `to`).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) struct AdmissionChange {
    pub from: AdmissionState,
    pub to: AdmissionState,
    pub at_ns: u64,
}

/// One caller/module edge: mapping evidence plus cumulative usage.
#[derive(Debug)]
pub(crate) struct EdgeRecord {
    pub caller: CallerId,
    pub module: ModuleId,
    pub mapping: MappingState,
    pub mapping_reason: Option<String>,
    /// How the latest mapping note was established (`mapping.evidence`).
    pub mapping_evidence: MappingEvidence,
    pub mapping_first_seen_ns: u64,
    pub mapping_last_seen_ns: u64,
    /// Transitions from mapped to absent-while-live observed across
    /// passes (unload/reload evidence).
    pub mapping_interruptions: u64,
    pub entry_count: u64,
    pub entry_saturated: bool,
    pub entry_first_seen_ns: Option<u64>,
    pub entry_last_seen_ns: Option<u64>,
    pub entry_in_flight: bool,
    /// The entry count rose during the latest publication (Choice 3):
    /// the per-pass activity signal ("rose since previous pass").
    /// Cleared at each publication's start, set on every strict count
    /// advance; a saturated rest, an equal re-read, and a pass without
    /// counts all read quiet.
    pub entry_rose_since_previous_pass: bool,
    /// Per-edge semantic state (S1): `None` while semantic capture
    /// stays withheld (the scan lane never materializes it), `Some`
    /// once the semantic feed observes this edge. Materialization is
    /// budgeted by `max_semantic_states`; retirement never deletes
    /// the state (its claims are retained evidence).
    pub semantics: Option<EdgeSemantics>,
    /// Same-file double-load latch (F7b): the latest mapping note's
    /// scan evidence showed this object loaded twice in the caller's
    /// process. While set, observed calls establish no claim (they
    /// cannot attribute to one instance); the latch follows the
    /// latest note, so a resolved double-load unlatches.
    pub double_loaded: bool,
    /// Staged usage-coverage evidence (Task 6 C2); the published
    /// [`UseCoverage`] derives from it through
    /// [`CallerRegistry::coverage`].
    pub coverage: EdgeCoverage,
}

/// One module instance: static facts plus lifecycle.
#[derive(Debug, Clone)]
pub(crate) struct ModuleRecord {
    pub id: ModuleId,
    pub key: ModuleKey,
    pub paths: BTreeSet<String>,
    pub build_id: Option<String>,
    pub identity_source: Option<String>,
    pub admission: AdmissionState,
    pub admission_class: Option<String>,
    pub admission_endpoints: Option<usize>,
    pub admission_reasons: Vec<String>,
    /// Admission-state changes after the first verdict, in order. The
    /// state only rises (`unresolved` < `refused` < `admitted`), so this
    /// holds at most two entries.
    pub admission_history: Vec<AdmissionChange>,
    pub lifecycle: ModuleLifecycle,
    /// True once a complete rescan proved the module gone, even if it
    /// later reloaded: unload evidence is retained.
    pub unloaded_observed: bool,
    /// Natively witnessed use no caller edge carries (Task 6 C4): rows the
    /// binder could not bind to a caller incarnation, or bound to one with
    /// no mapping edge. Positive, monotonic, never attributed by pid.
    pub unbound_use: Option<UnboundUse>,
    /// Exact aggregate of folded departed callers' edges and instances
    /// at this module: every count summed, every function/rv breakdown
    /// unioned, every folded caller named up to the shared identity
    /// bounds. `None` until the first fold.
    pub departed_use: Option<DepartedUse>,
}

/// Module-level positive use from native witness rows that no caller edge
/// carries, with the count per reason code.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub(crate) struct UnboundUse {
    /// Earliest first-association instant among the rows.
    pub first_ns: u64,
    pub rows: u64,
    /// Rows per reason code ([`UnboundReason::code`] or
    /// [`NO_MAPPING_EDGE`]).
    ///
    /// [`UnboundReason::code`]: crate::discovery::native_binding::UnboundReason::code
    pub reasons: BTreeMap<&'static str, u64>,
    /// Folded entry-count lower bound over the single-module rows: each
    /// staged row's held count at drop, saturating. Lower bound — a
    /// refresh read after the drop never merges — and exactly-once per
    /// staged decision, like `rows`. Shared-endpoint and unresolved rows
    /// fold nothing: their counts name no single module.
    pub entries: u64,
    /// Distinct unidentified caller images (slice 1): one entry per
    /// (domain, task cookie) that reached this module's committed
    /// single-module path, each with its historical host pid (Part
    /// C). Cookies never publish: only the count ([`Self::images`]),
    /// the saturation flag, and the host-pid list reach output.
    /// `no_mapping_edge` rows never insert (their caller is known).
    pub(crate) images: HashMap<DomainCookie, UnboundPid>,
    /// The per-module image set hit its bound: [`Self::images`] is a
    /// lower bound. Sticky.
    pub images_saturated: bool,
    /// Distinct images (with their host pids) the per-module bound
    /// turned away, saturating. Sticky.
    pub pids_dropped: u64,
}

impl UnboundUse {
    /// Distinct unidentified caller images on this module (a lower
    /// bound while [`Self::images_saturated`]).
    pub(crate) fn images(&self) -> u64 {
        u64::try_from(self.images.len()).unwrap_or(u64::MAX)
    }

    /// Every collected host pid, oldest first call first (Part C):
    /// one entry per image, never deduplicated, complete while
    /// [`Self::pids_dropped`] is zero.
    pub(crate) fn pids_sorted(&self) -> Vec<UnboundPid> {
        let mut pids: Vec<UnboundPid> = self.images.values().cloned().collect();
        pids.sort_by_key(|pid| (pid.first_call_ns, pid.pid_host));
        pids
    }
}

/// One unidentified caller image's historical host pid (Part C):
/// the kernel tgid (host/init-namespace numbering) of the row that
/// named the image, with the earliest row's first-association
/// instant. Historical only: never the process now holding that
/// number. The pid is a label, never a join key and never re-read
/// through `/proc` for identity — except the executable resolution,
/// which names the image from its EXEC-joined `(dev, ino)` (see
/// [`ExeResolution`]).
#[derive(Debug, Clone, PartialEq, Eq, Hash)]
pub(crate) struct UnboundPid {
    pub pid_host: u32,
    pub first_call_ns: u64,
    /// Folded entry-count lower bound over this image's rows on the
    /// owning scope (per module, or run-wide): each staged row's
    /// held count at drop, saturating.
    pub calls_at_least: u64,
    pub exe: UnboundExe,
}

/// Run-wide retained unidentified images: the newest images by
/// (`first_call_ns`, `pid_host`) stay per-cookie every publish;
/// older images fold into exact per-exe aggregates. Small enough to
/// flatten a soak within minutes, large enough that EXEC backfills
/// and loss flips — which land within a pass or two of staging —
/// virtually always hit retained entries.
pub(crate) const UNBOUND_RETAINED_MAX: usize = 512;
/// Distinct folded run-wide exe groups: past it further groups fold
/// into the counted overflow instead of naming new rows.
pub(crate) const UNBOUND_FOLD_GROUPS_MAX: usize = 1024;
/// Recently-folded run-wide cookies remembered with their fold key:
/// a re-witnessed cookie inside the window refreshes its bucket
/// exactly (calls accumulate, images unchanged) instead of counting
/// as a brand-new image, and a late EXEC inside the window still
/// backfills the per-module verdict. Past the window a re-witnessed
/// cookie is still never a new image — its calls join the counted
/// overflow — and a late EXEC keeps the honest unknown. Large
/// enough that the usual second-object touch (passes apart) hits;
/// small enough to stay a fixed bounded cost.
pub(crate) const UNBOUND_FOLD_RING_MAX: usize = 4096;
/// Oldest pids kept per folded group: the concise lines show five.
const UNBOUND_FOLD_SAMPLE: usize = 5;

/// One folded run-wide exe group key: the concise render grouping,
/// owned. A resolved image with a path groups by path; anything
/// else groups by (resolution, dev, ino) — exactly the key
/// `render_unidentified_executables` groups by, so folded and
/// retained images merge exactly.
#[derive(Debug, Clone, PartialEq, Eq, Hash)]
pub(crate) enum UnboundExeGroupKey {
    Path(String),
    Unknown(ExeResolution, u64, u64),
}

impl UnboundExeGroupKey {
    /// The render grouping for one image's executable.
    fn of(exe: &UnboundExe) -> Self {
        match (&exe.path, exe.resolution) {
            (Some(path), resolution) if resolution.is_resolved() => Self::Path(path.clone()),
            _ => Self::Unknown(exe.resolution, exe.dev, exe.ino),
        }
    }
}

/// One folded run-wide image's aggregate slot: its domain (EXEC loss
/// flips are per-domain) plus its exe group.
#[derive(Debug, Clone, PartialEq, Eq, Hash)]
struct UnboundFoldKey {
    domain: NativeDomainId,
    group: UnboundExeGroupKey,
}

/// Exact aggregate of run-wide images for one exe group: image and
/// call totals plus the oldest-first pid sample and richest
/// ambiguity list the concise lines render. Stored per
/// (domain, group); merged across domains for the presentation (the
/// concise lines never name domains).
#[derive(Debug, Clone)]
pub(crate) struct UnboundExeGroup {
    /// The grouping key (never recomputed from `exe`, so a loss flip
    /// that merges groups keeps the target key exactly).
    pub key: UnboundExeGroupKey,
    /// Representative executable: the first image's, so the label
    /// reads exactly like that image's row did.
    pub exe: UnboundExe,
    /// Exact folded image count.
    pub images: u64,
    /// Exact folded `calls_at_least` sum.
    pub calls: u64,
    /// Earliest first call (rank tiebreak, like the render).
    pub first_ns: u64,
    /// Oldest images first, at most [`UNBOUND_FOLD_SAMPLE`].
    pub sample: Vec<UnboundPid>,
    /// Richest identity-candidate list in the group, if any image is
    /// ambiguous.
    pub ambiguous: Option<Vec<String>>,
}

impl UnboundExeGroup {
    /// An empty group keyed by `key` with `exe` as its label source.
    fn empty(key: UnboundExeGroupKey, exe: UnboundExe) -> Self {
        Self {
            key,
            exe,
            images: 0,
            calls: 0,
            first_ns: u64::MAX,
            sample: Vec::new(),
            ambiguous: None,
        }
    }

    /// Absorb one image: totals grow exactly, the sample keeps the
    /// oldest [`UNBOUND_FOLD_SAMPLE`] by (`first_call_ns`, `pid_host`),
    /// and the ambiguity keeps the richest candidate list — the
    /// lexicographically smallest on ties, so the marker is a
    /// content function, never hash order.
    fn absorb(&mut self, pid: &UnboundPid) {
        self.images = self.images.saturating_add(1);
        self.calls = self.calls.saturating_add(pid.calls_at_least);
        self.first_ns = self.first_ns.min(pid.first_call_ns);
        Self::consider_candidates(&mut self.ambiguous, &pid.exe.identity_candidates);
        let at = self.sample.partition_point(|known| {
            (known.first_call_ns, known.pid_host) < (pid.first_call_ns, pid.pid_host)
        });
        if at < UNBOUND_FOLD_SAMPLE {
            self.sample.insert(at, pid.clone());
            self.sample.truncate(UNBOUND_FOLD_SAMPLE);
        }
    }

    /// Fold one candidate list into the kept ambiguity marker: a
    /// strictly richer list wins; on equal length the
    /// lexicographically smallest wins. Order-free: the same set of
    /// lists always resolves to the same marker.
    fn consider_candidates(kept: &mut Option<Vec<String>>, candidates: &[String]) {
        if candidates.len() <= 1 {
            return;
        }
        let replace = match kept {
            None => true,
            Some(known) => {
                candidates.len() > known.len()
                    || (candidates.len() == known.len() && candidates < known.as_slice())
            }
        };
        if replace {
            *kept = Some(candidates.to_vec());
        }
    }

    /// Merge a same-group aggregate (cross-domain merge, loss flip):
    /// totals sum, samples merge oldest-first, ambiguity keeps the
    /// richest list (smallest on ties, like [`Self::absorb`]). The
    /// representative exe stays the target's.
    fn merge(&mut self, other: &Self) {
        self.images = self.images.saturating_add(other.images);
        self.calls = self.calls.saturating_add(other.calls);
        self.first_ns = self.first_ns.min(other.first_ns);
        if let Some(candidates) = other.ambiguous.as_deref() {
            Self::consider_candidates(&mut self.ambiguous, candidates);
        }
        let mut merged = Vec::with_capacity(self.sample.len() + other.sample.len());
        let (mut left, mut right) = (self.sample.iter(), other.sample.iter());
        let (mut next_left, mut next_right) = (left.next(), right.next());
        while next_left.is_some() || next_right.is_some() {
            let take_left = match (next_left, next_right) {
                (Some(left), Some(right)) => {
                    (left.first_call_ns, left.pid_host) <= (right.first_call_ns, right.pid_host)
                }
                (Some(_), None) => true,
                _ => false,
            };
            if take_left {
                merged.push(next_left.expect("checked above").clone());
                next_left = left.next();
            } else {
                merged.push(next_right.expect("checked above").clone());
                next_right = right.next();
            }
        }
        merged.truncate(UNBOUND_FOLD_SAMPLE);
        self.sample = merged;
    }
}

/// Bounded merged run-wide exe summary for the presentation: every
/// collected image in exactly one group (at most
/// [`UNBOUND_FOLD_GROUPS_MAX`]), ranked busiest first, plus the
/// counted overflow past the group bound — and the global oldest
/// pids across all groups (taken before the bound drains quiet
/// groups, so the concise callers line names the true oldest).
#[derive(Debug, Clone)]
pub(crate) struct UnboundExeSummary {
    pub groups: Vec<UnboundExeGroup>,
    pub overflow_images: u64,
    pub overflow_calls: u64,
    /// Global oldest [`UNBOUND_FOLD_SAMPLE`] images across every
    /// merged group (oldest first), computed before the group-bound
    /// drain: drained groups still contribute their oldest pids.
    pub oldest: Vec<UnboundPid>,
}

/// Run-wide bound on distinct folded mechanism rows: the per-module
/// maps (each like one live edge's
/// [`MAX_EDGE_MECHANISMS`](crate::semantics_edge::MAX_EDGE_MECHANISMS))
/// share this budget, so vendor mechanism spam cannot grow the
/// departed aggregate without bound.
/// Past it a mechanism's calls and errors still fold exactly into
/// the overflow totals; only its named row is lost, and the
/// published overflow count says so.
pub(crate) const MAX_FOLDED_MECHANISMS_GLOBAL: usize = 4096;

/// One folded departed caller identity: the named fields the
/// `callers[]` row showed, frozen at the fold. Display-only hints
/// (launcher chain, app hint) and the metadata snapshot do not
/// survive: the row names the metadata status its snapshot carried.
/// Historical only, like [`UnboundPid`]: the pid never addresses the
/// process now holding that number.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct DepartedIdentity {
    pub caller: CallerId,
    pub pid: u32,
    pub start_time: Option<u64>,
    pub incarnation: u32,
    pub exe: Option<ExeIdentity>,
    pub authority: ImageAuthority,
    pub lifecycle: CallerLifecycle,
    pub lifecycle_reason: Option<String>,
    pub first_seen_ns: u64,
    pub last_seen_ns: u64,
    pub exec_observed: bool,
    pub metadata_status: Option<crate::caller_metadata::presentation::MetadataStatus>,
}

/// One folded mechanism row: the same meaning as the edge row (calls
/// and errors summed, operation categories unioned, recency maxed,
/// function/return provenance unioned under the live per-edge bounds
/// with the truncated flag ORed).
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub(crate) struct FoldedMech {
    pub calls: u64,
    pub errors: u64,
    pub ops: BTreeSet<&'static str>,
    pub last_seen_ns: u64,
    pub functions: BTreeSet<String>,
    pub returns: BTreeSet<u64>,
    pub truncated: bool,
}

/// Folded operation aggregates: the edge keys summed (unknown includes
/// the machines the fold settled), the evidence counters summed, and
/// the settlement itself accounted: every live machine, pending call,
/// detached async id and open session ends here, counted, with the
/// settled machines' category/state distribution preserved.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub(crate) struct FoldedOperations {
    pub calls: u64,
    pub started: u64,
    pub completed: u64,
    pub cancelled: u64,
    pub failed: u64,
    pub unknown: u64,
    pub orphans: u64,
    pub dropped: u64,
    pub last_seen_ns: u64,
    pub evidence: crate::semantics_edge::EdgeEvidence,
    pub settled_machines: u64,
    pub settled_pending: u64,
    pub settled_detached: u64,
    pub settled_open: u64,
    pub settled_active: BTreeMap<(String, &'static str), u64>,
    pub settled_active_overflow: u64,
}

/// Per-module exact aggregate of folded departed callers (mirrors
/// [`UnboundUse`]): every count summed, every function/rv breakdown
/// unioned, every folded caller named up to the shared identity
/// bounds. One caller's edges at several modules fold into each
/// module's row, so per-module caller counts may name one caller
/// twice; the `budgets.callers` counters count each caller once.
/// All sums saturate; all maps are bounded (per-module caps plus the
/// run-wide mechanism/identity budgets) with sticky saturation and
/// counted overflow, so churn reuses the same memory.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub(crate) struct DepartedUse {
    /// Earliest fold instant among the rows.
    pub first_ns: u64,
    pub callers: u64,
    pub edges: u64,
    pub entries: u64,
    pub entries_saturated: u64,
    pub entries_observed: u64,
    pub entries_first_min_ns: Option<u64>,
    pub entries_last_max_ns: Option<u64>,
    pub entries_in_flight: u64,
    pub logical_entries: u64,
    pub forwarding_entries: u64,
    pub entry_observation: BTreeMap<&'static str, u64>,
    pub coverage_counted: u64,
    pub coverage_witnessed: u64,
    pub coverage_watched_no_use: u64,
    pub coverage_lossy: u64,
    pub coverage_pid_exit: u64,
    pub coverage_unknown: BTreeMap<&'static str, u64>,
    pub coverage_since_min_ns: Option<u64>,
    pub coverage_until_max_ns: Option<u64>,
    pub coverage_first_min_ns: Option<u64>,
    pub mapping_mapped: u64,
    pub mapping_ended: u64,
    pub mapping_uncertain: u64,
    pub mapping_deep_scan: u64,
    pub mapping_maps_match: u64,
    pub mapping_interruptions: u64,
    pub mapping_first_min_ns: Option<u64>,
    pub mapping_last_max_ns: Option<u64>,
    pub mapping_reasons: BTreeMap<String, u64>,
    pub mapping_reasons_overflow: u64,
    /// Per-label counts over every folded semantic row: each edge's
    /// live label plus each instance semantic row's live label, so
    /// labels and mechanisms fold from the same sources.
    pub semantic_labels: BTreeMap<&'static str, u64>,
    pub semantic_unknown_edges: u64,
    pub mechs: BTreeMap<u64, FoldedMech>,
    pub mechs_overflow: u64,
    pub mechs_overflow_calls: u64,
    pub mechs_overflow_errors: u64,
    pub operations: FoldedOperations,
    /// Some folded edge or instance held claims: exactly when the
    /// published operations render as an object rather than null.
    pub has_claims: bool,
    pub instances_folded: u64,
    pub instances_observed: u64,
    pub instances_uncertain: u64,
    pub instances_retired: u64,
    pub instances_settled_live: u64,
    pub instance_reasons: BTreeMap<&'static str, u64>,
    pub instance_null_reasons: u64,
    pub instance_first_min_ns: Option<u64>,
    pub instance_last_max_ns: Option<u64>,
    pub instance_api_returns: u64,
    pub instance_api_returns_saturated_rows: u64,
    pub instance_historical_only_returns: u64,
    pub instance_lossy_rows: u64,
    pub instance_loss_reasons: BTreeMap<&'static str, u64>,
    pub instance_semantic_unknown_edges: u64,
    pub identities: BTreeMap<CallerId, DepartedIdentity>,
    pub identities_saturated: bool,
    pub identities_dropped: u64,
    /// Folded instances' join keys (instance label to caller): key rows
    /// keep their provider and application after their instance row
    /// leaves `instances[]`. First rows named up to the folded-instance
    /// bounds; past them only the drop count survives.
    pub folded_instances: BTreeMap<RegistryInstanceId, CallerId>,
    pub folded_instances_saturated: bool,
    pub folded_instances_dropped: u64,
}

/// One folded edge's contribution, derived by the coordinator from
/// the live row exactly as the presentation derives it (presented
/// coverage, its observation, the semantic label): the registry
/// removes the row first, so the derivation cannot run after.
pub(crate) struct EdgeFoldFacts {
    pub coverage: UseCoverage,
    pub observation: EntryObservation,
    pub semantic_label: &'static str,
    pub forwarding: bool,
}

/// What one folded edge carried: its entries and whether it held
/// semantic claims. The coordinator counts a folded caller as
/// with-calls when its folded entries are positive or any folded
/// row held claims.
pub(crate) struct EdgeFoldStats {
    pub entries: u64,
    pub had_claims: bool,
}

/// Add one to a distribution count, saturating.
fn bump_count<K: Ord>(map: &mut BTreeMap<K, u64>, key: K) {
    let count = map.entry(key).or_insert(0);
    *count = count.saturating_add(1);
}

/// Fold an instant into a minimum bound.
fn min_opt(bound: &mut Option<u64>, value: Option<u64>) {
    if let Some(value) = value {
        *bound = Some(bound.map_or(value, |was| was.min(value)));
    }
}

/// Fold an instant into a maximum bound.
fn max_opt(bound: &mut Option<u64>, value: Option<u64>) {
    if let Some(value) = value {
        *bound = Some(bound.map_or(value, |was| was.max(value)));
    }
}

/// Run-wide departed-fold totals, summed over the per-module
/// aggregates for budgets and layer totals. Per-module caller
/// counts are NOT summed here (one caller's edges at several
/// modules fold into each): the coordinator counts each caller
/// once at the fold.
pub(crate) struct DepartedTotals {
    pub edges: u64,
    pub entries: u64,
    pub mech_overflow: u64,
    pub identities_dropped: u64,
    pub instances_folded: u64,
    pub has_claims: bool,
}

/// How one unidentified caller image's executable was named (or why
/// it stays unknown). The join key is always the row's
/// domain-tagged task cookie against the EXEC record's ticket —
/// never a bare PID. JSON vocabulary: [`ExeResolution::json_label`].
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub(crate) enum ExeResolution {
    /// A live process at the image's pid whose start time predates
    /// the EXEC and whose `/proc/<pid>/exe`, opened and mapped
    /// itself, probes to the joined `(dev, ino)`.
    ProcAlive,
    /// An exe identity the scan already learned from an admitted
    /// caller, with the same `(dev, ino)` (re-verified by the
    /// mapping probe).
    ScanLearned,
    /// The lazy system-binary index matched the joined `(dev, ino)`.
    SystemIndex,
    /// A `(dev, ino)` joined but no source named a path for it
    /// (deleted file, container overlay, or a binary outside the
    /// system index).
    PathUnknown,
    /// The EXEC record arrived but its exe pair is `(0, 0)`: the
    /// kernel read failed.
    ExeUnavailable,
    /// No EXEC record joined this image and no lifecycle loss was
    /// observed: the exec predates the capture, the image is a fork
    /// child that never exec'd, or the ticket was unavailable (PID
    /// scope stamps none).
    NoExecRecord,
    /// No EXEC record joined this image while lifecycle evidence
    /// was lost in its domain: the record may be among the loss.
    ExecRecordLost,
}

impl ExeResolution {
    /// Finite JSON vocabulary for `unbound_use.executables[]`.
    pub(crate) const fn json_label(self) -> &'static str {
        match self {
            Self::ProcAlive => "proc_alive",
            Self::ScanLearned => "scan_learned",
            Self::SystemIndex => "system_index",
            Self::PathUnknown => "path_unknown",
            Self::ExeUnavailable => "exe_unavailable",
            Self::NoExecRecord => "no_exec_record",
            Self::ExecRecordLost => "exec_record_lost",
        }
    }

    /// True once a path names the image.
    pub(crate) const fn is_resolved(self) -> bool {
        matches!(
            self,
            Self::ProcAlive | Self::ScanLearned | Self::SystemIndex
        )
    }
}

/// One unidentified caller image's executable: the EXEC-joined
/// `(dev, ino)` pair with its userspace resolution. Invariants: a
/// resolved image carries `Some` path, a nonzero pair, and every
/// distinct canonical spelling that verified to the pair (sorted,
/// primary included, so exactly one entry when unambiguous); an
/// unknown image carries no path and no candidates.
#[derive(Debug, Clone, PartialEq, Eq, Hash)]
pub(crate) struct UnboundExe {
    pub dev: u64,
    pub ino: u64,
    pub path: Option<String>,
    pub resolution: ExeResolution,
    pub identity_candidates: Vec<String>,
}

impl UnboundExe {
    /// True when two or more distinct canonical paths verified to
    /// the same pair: the shown path is kept (never dropped to
    /// unknown) and the ambiguity is disclosed beside it.
    pub(crate) fn identity_ambiguous(&self) -> bool {
        self.identity_candidates.len() > 1
    }
}

/// The unidentified caller image one unbound row names (slice 1):
/// the row's domain-tagged task cookie, with the row's host tgid,
/// first-association instant, folded entries, and resolved
/// executable. Cookies are equality-only and never publish; only
/// counts, host pids, and executables reach output.
#[derive(Debug, Clone, PartialEq, Eq, Hash)]
pub(crate) struct UnboundImage {
    pub cookie: DomainCookie,
    pub pid_host: u32,
    pub first_call_ns: u64,
    pub calls: u64,
    pub exe: UnboundExe,
}

/// Slice-1 bounds for unidentified caller-image sets (LIM-1: never
/// lowered). The per-module bound mirrors the pending-exec-newcomer
/// bound (one entry per retainable caller); the run-wide bound
/// mirrors the kernel ticket budget (cookies never reuse
/// in-capture, so distinct images cannot outnumber minted tickets
/// within one domain). Saturation is a disclosed lower bound, never
/// a refusal.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) struct UnboundImageLimits {
    pub per_module: usize,
    pub global: usize,
}

/// Default per-module unidentified-image bound (LIM-1).
pub(crate) const DEFAULT_MAX_UNBOUND_IMAGES_PER_MODULE: usize = 4096;
/// Default run-wide unidentified-image bound (LIM-1).
pub(crate) const DEFAULT_MAX_UNBOUND_IMAGES_GLOBAL: usize = 16_384;

/// Per-module folded-instance join-key bound: named instance rows in
/// one module's departed aggregate (mirroring the identity bounds).
pub(crate) const MAX_FOLDED_INSTANCES_PER_MODULE: usize = 4096;
/// Run-wide folded-instance join-key bound.
pub(crate) const MAX_FOLDED_INSTANCES_GLOBAL: usize = 16_384;

impl Default for UnboundImageLimits {
    fn default() -> Self {
        Self {
            per_module: DEFAULT_MAX_UNBOUND_IMAGES_PER_MODULE,
            global: DEFAULT_MAX_UNBOUND_IMAGES_GLOBAL,
        }
    }
}

/// Reason code for a witness bound to a caller incarnation whose edge to
/// the module is not known (no mapping note reached it).
pub(crate) const NO_MAPPING_EDGE: &str = "no_mapping_edge";

const UNBOUND_USE_SUBJECT: &str = "used by an unidentified caller image";
const WITNESS_WITHOUT_MAPPING: &str = "native witness without mapping evidence";
const WITNESS_UNKNOWN_MODULE: &str = "native witness for an unknown module";
pub(crate) const WITNESS_SHARED_ENDPOINT: &str = "ambiguous shared endpoint";
pub(crate) const DEMOTED_COUNT_REJECTED: &str = "rejected demoted count";
pub(crate) const REVIVED_FOLDED_COUNT: &str = "revived folded count";
pub(crate) const DEMOTED_COUNT_PLACED: &str = "demoted count placed";

/// Where every decided native witness row went, each row exactly once
/// (C4 review M3): `edge` witnessed one caller edge, `module` became one
/// module's `unbound_use` row, `ambiguous` named an endpoint several
/// admitted modules share (no edge, no module-level use), `unresolved`
/// named no registered module. The sum equals the binder census's
/// `bound + unbound`, and `module` equals the sum of every module's
/// `unbound_use.rows`.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub(crate) struct WitnessPlacement {
    pub edge: u64,
    pub module: u64,
    pub ambiguous: u64,
    pub unresolved: u64,
}

/// One publication-time pending-count placement (P3): where the count
/// landed — decided together with its witness, from the same committed
/// state, so the two can never diverge.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct PendingCountDecision {
    /// The coordinator's handle from [`Mutation::NotePendingCount`].
    pub pending_id: u64,
    pub outcome: PendingCountOutcome,
}

/// A copy of one direct count mutation and its resulting published edge total.
/// This carries no pair identity or implication about native ownership.
#[derive(Clone, Copy)]
pub(crate) struct CountPublication {
    pub caller: CallerId,
    pub module: Option<ModuleId>,
    pub staged: u64,
    pub base: u64,
    pub edge_total: Option<u64>,
}

/// A pending count's publication-time outcome (P3).
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) enum PendingCountOutcome {
    /// Exactly one edged, admitted module took the count (and the
    /// witness): the pair binds there.
    Placed { module: ModuleKey },
    /// The count dropped with its witness (module-level or ambiguous):
    /// the pair finalizes, never to promote later.
    Rejected { reason: PendingRejection },
    /// Exactly one edged module, but it is not admitted: the witness
    /// sits on the edge while the count waits — the pair stays pending
    /// and re-resolves on the next advance (self-healing after
    /// admission, like the placed-count path).
    Unadmitted { module: ModuleKey },
}

/// Why a publication rejected a pending count (P3).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum PendingRejection {
    /// Two or more edged modules (or none of several candidates): the
    /// witness reads ambiguous.
    Ambiguous,
    /// No edged module: the witness went module-level or unresolved.
    NoEdge,
}

/// One bound row's publication-time placement (P3): the shared witness
/// and count verdict from [`CallerRegistry::place_bound_row`].
#[derive(Debug, Clone)]
enum RowPlacement {
    /// Exactly one edged module takes the witness and the count.
    Edge { key: ModuleKey, id: ModuleId },
    /// No edged module, one candidate: module-level use.
    NoMapping { key: ModuleKey },
    /// No candidate at all.
    Unresolved,
    /// Several candidates with no single edge: ambiguous.
    Shared,
}

impl WitnessPlacement {
    #[cfg(test)]
    pub(crate) fn total(&self) -> u64 {
        self.edge + self.module + self.ambiguous + self.unresolved
    }
}

/// One edge's demoted growth this publication (round 4, re-place): the
/// edge's count before this publication's demoted installs plus the
/// growth segments staged for it. Each segment is `(base, absolute)`
/// with the observing read's stamps: the install adds the covered
/// measure (overlaps merge, restages add nothing), so the install is
/// exact no matter how many reads staged before the commit — including
/// a mid-publish rebase, whose disjoint segments all accumulate.
#[derive(Debug, Clone, Default)]
struct DemotedGrowth {
    base_edge: u64,
    segments: Vec<(u64, u64, u64, u64)>,
}

impl DemotedGrowth {
    /// The covered growth: the union measure of `(base, absolute)`.
    fn total(&self) -> u64 {
        let mut spans: Vec<(u64, u64)> = self
            .segments
            .iter()
            .map(|&(base, abs, _, _)| (base, abs))
            .collect();
        spans.sort();
        let mut total = 0u64;
        let mut covered = 0u64;
        for (base, abs) in spans {
            if abs > covered {
                total = total.saturating_add(abs - base.max(covered));
                covered = covered.max(abs);
            }
        }
        total
    }

    /// The stamps of the furthest-reaching segment (ties: latest).
    fn stamps(&self) -> (u64, u64) {
        let mut best = (0u64, 0u64, 0u64);
        for &(_, abs, first_ns, last_ns) in &self.segments {
            if abs >= best.0 {
                best = (abs, first_ns, last_ns);
            }
        }
        (best.1, best.2)
    }
}

/// One budget refusal, carried structurally so the rendered gap names
/// the resource, its limit, and the requested occupancy — never a bare
/// sentence a reader must parse.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub(crate) struct BudgetRefusal {
    pub resource: &'static str,
    pub limit: usize,
    pub requested: usize,
}

/// Why a retained row records no loss: the typed non-loss classes. A
/// row in one of these classes renders under `notes`, never under
/// `gaps`, and never counts toward a PARTIAL verdict.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, PartialOrd, Ord)]
pub(crate) enum NoteKind {
    /// A scoped native activation the one-commit-per-transaction gate
    /// deferred, after which the same caller incarnation committed its
    /// native owner: a delay, nothing missed.
    ActivationDeferred,
    /// A scoped native activation refused for want of a settled
    /// expected image, after which the same caller incarnation
    /// committed its native owner: a delay, nothing missed.
    ActivationUnsettled,
    /// A member demoted behind newcomers after repeated budget stops:
    /// scheduling only (the budget stops keep their own loss rows).
    MemberDemoted,
    /// A departed caller too costly to fold in one window stays in
    /// inventory, unfolded, with its evidence kept.
    FoldDeferredOversized,
    /// A coverage verdict a later pass superseded: an "attribution
    /// complete" row standing beside a later capped-loss row would
    /// falsely claim final completeness, so the earlier row renders
    /// as a note (history kept, verdict withdrawn).
    CoverageSuperseded,
    /// Take-requested refresh interests shed as stale, moved or
    /// custody-lost: the queue dropped them, nothing refused them,
    /// and no call was lost.
    RefreshInterestsShed,
}

impl NoteKind {
    /// The stable public label (`notes[].kind`).
    pub(crate) fn label(self) -> &'static str {
        match self {
            Self::ActivationDeferred => "activation_deferred",
            Self::ActivationUnsettled => "activation_unsettled",
            Self::MemberDemoted => "member_demoted",
            Self::FoldDeferredOversized => "fold_deferred_oversized",
            Self::CoverageSuperseded => "coverage_superseded",
            Self::RefreshInterestsShed => "refresh_interests_shed",
        }
    }
}

/// The verdict class of one retained row. `Loss` rows are gaps;
/// `Note` rows render as notes; `Cleared` rows were notes whose
/// condition ended (a demoted member completed a scan) and render
/// nowhere. A later recording of the same row as a loss returns it to
/// `Loss`: a resolved delay that recurs is pending again.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum GapClass {
    Loss,
    Note(NoteKind),
    Cleared,
}

/// One explicit coverage gap: what is unknown and why. Never silent
/// absence.
#[derive(Debug, Clone, PartialEq, Eq, Hash)]
pub(crate) struct RegistryGap {
    pub caller: Option<CallerId>,
    pub module: Option<ModuleId>,
    pub pid: Option<u32>,
    pub subject: String,
    pub reason: String,
    /// `Some` exactly when the gap records a budget refusal.
    pub budget: Option<BudgetRefusal>,
    /// Exact call count this gap names, when it names one. Only the
    /// stop-loss family sets it (one typed count per row, never
    /// text-only); every other gap leaves it `None`.
    pub units: Option<u64>,
}

/// Named cap for cumulative per-edge entry counts. Addition saturates
/// and sets the edge's saturation flag — counts never wrap silently.
pub(crate) const MAX_EDGE_ENTRY_COUNT: u64 = u64::MAX;

/// What every edge's semantic column reads while capture stays
/// withheld (S-track): unknown, never an invented state.
pub(crate) const SEMANTIC_UNKNOWN: &str = "unknown (semantic capture withheld)";

/// What an instance semantic row reads while its reducer never
/// materialized and no call was observed: unknown, never an invented
/// state. Shared by the live presentation and the departed fold so
/// folded labels read exactly like live rows.
pub(crate) const INSTANCE_SEMANTIC_NO_CALLS: &str = "unknown (no calls observed)";

/// One instance semantic row's label: the reducer's own label when
/// state is materialized, else the no-call / no-evidence rendering
/// (naming whether any API return was observed). Shared by the view
/// builder and the departed fold so folded labels read exactly like
/// live rows.
pub(crate) fn instance_semantic_label(
    state: Option<&EdgeSemantics>,
    api_returns: Option<u64>,
) -> &'static str {
    match state {
        Some(state) => state.label(),
        None => {
            if api_returns.is_none() {
                INSTANCE_SEMANTIC_NO_CALLS
            } else {
                crate::semantics_edge::SEMANTIC_UNKNOWN_NO_EVIDENCE
            }
        }
    }
}

fn with_key(mut reason: String, module: Option<ModuleId>, key: &ModuleKey) -> String {
    if module.is_none() {
        reason.push_str(&key.gap_suffix());
    }
    reason
}

/// Bound on remembered suppressed gaps (see `push_gap`).
pub(crate) const MAX_SUPPRESSED_GAP_MEMORY: usize = 4096;

const COVERAGE_WITHOUT_MAPPING: &str = "usage coverage without mapping evidence";
const PAIRS_UNCOUNTED_SUBJECT: &str = "usage coverage pair insert failure";
const COVERAGE_UNADMITTED: &str = "coverage for an unadmitted module";

/// Bound on one module's admission reasons: ignored lower verdicts append
/// here (deduplicated) until the bound, never growing per pass.
pub(crate) const MAX_ADMISSION_REASONS: usize = 8;

/// Default retained-table bounds. Exhaustion drops the association and
/// records a gap — never an eviction that rewrites published history.
pub(crate) const DEFAULT_MAX_CALLERS: usize = 4096;
pub(crate) const DEFAULT_MAX_MODULES: usize = 4096;
pub(crate) const DEFAULT_MAX_EDGES: usize = 32768;
pub(crate) const DEFAULT_MAX_GAPS: usize = 8192;
/// Stop-time gap headroom above the bound: in-run gaps keep the full
/// `max_gaps`, and terminal gaps (staged after
/// [`CallerRegistry::enter_terminal_phase`]) may use up to `max_gaps +
/// TERMINAL_GAP_RESERVE` rows, so terminal disclosures staged last are
/// never crowded out by an in-run flood. Settled aggregate rows (one
/// per unrouted key, the exhaustion condition, one per demoted module)
/// disclose through this same reserve: past a full reserve, named rows
/// become counted suppressions, never silent loss (the INFO row rides
/// its own headroom below). Measured terminal need is ~15 rows
/// (post-pass newcomers, short-lived count, pre-arm close, winding,
/// terminal commits, joint finish); 64 is 4x with headroom for future
/// terminal disclosures. A bounded raise of the stop-time retention
/// ceiling (LIM-1 allows raises, never lowerings).
pub(crate) const TERMINAL_GAP_RESERVE: usize = 64;
/// Terminal INFO aggregate headroom above the shared stop-time
/// reserve (spec §17.4): the cut row, one run-total row per nonzero
/// evidence cell, and the deferred-fold row ride these dedicated
/// slots, so other stop-time gaps sharing the 64-slot headroom can
/// never suppress them. At most six aggregates stage per run.
pub(crate) const TERMINAL_AGGREGATE_HEADROOM: usize = 6;
/// Hard ceiling for the `--max-gaps` CLI knob (CLI input guard only;
/// [`RegistryLimits::new`] still accepts any non-zero bound). This caps
/// the retained RECORD COUNT, not bytes: subjects keep full /proc paths
/// and reasons are short templates, so worst-case bytes scale with path
/// length (low tens of megabytes at typical short paths). 65_536 exceeds
/// any plausible ambient flood (measured ~1.5K) by 40x.
pub(crate) const MAX_MAX_GAPS: usize = 65_536;
/// Default bound on the retained attach-endpoint census: the sum of
/// admitted per-module endpoint counts. A retained-census bound, not an
/// attach bound — 4096 modules at up to 256 endpoints each.
pub(crate) const DEFAULT_MAX_ENDPOINTS: usize = 1_048_576;
/// Default bound on retained semantic states (one per edge, the S-track
/// shape). The budget exists now; capture stays withheld, so occupancy
/// is always zero and every semantic column renders unknown.
pub(crate) const DEFAULT_MAX_SEMANTIC_STATES: usize = 32768;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) struct RegistryLimits {
    pub max_callers: usize,
    pub max_modules: usize,
    pub max_edges: usize,
    pub max_gaps: usize,
    pub max_endpoints: usize,
    pub max_semantic_states: usize,
}

impl RegistryLimits {
    pub(crate) fn new(
        max_callers: usize,
        max_modules: usize,
        max_edges: usize,
        max_gaps: usize,
        max_endpoints: usize,
        max_semantic_states: usize,
    ) -> Result<Self> {
        if max_callers == 0
            || max_modules == 0
            || max_edges == 0
            || max_gaps == 0
            || max_endpoints == 0
            || max_semantic_states == 0
        {
            bail!("caller registry limits must be non-zero");
        }
        Ok(Self {
            max_callers,
            max_modules,
            max_edges,
            max_gaps,
            max_endpoints,
            max_semantic_states,
        })
    }

    pub(crate) fn default_limits() -> Self {
        Self::new(
            DEFAULT_MAX_CALLERS,
            DEFAULT_MAX_MODULES,
            DEFAULT_MAX_EDGES,
            DEFAULT_MAX_GAPS,
            DEFAULT_MAX_ENDPOINTS,
            DEFAULT_MAX_SEMANTIC_STATES,
        )
        .expect("default registry limits are non-zero")
    }
}

/// Outcome of feeding one observed entry batch.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum EntryOutcome {
    /// Recorded (count, recency, or saturation flag advanced).
    Recorded,
    /// The caller retired: counts are frozen, the batch was dropped.
    FrozenRetired,
    /// No mapping edge exists for the pair: entries never invent
    /// mappings, so the batch was dropped and a gap staged.
    UnknownEdge,
}

#[derive(Debug)]
#[allow(clippy::large_enum_variant)] // H7 slice D: the semantic observation carries the 240 B validated object tail inline to its drop point; mutations stay allocation-free.
enum Mutation {
    NoteInstance(AdmittedInstance),
    ObserveInstanceSemantic(AdmittedInstanceCall),
    InstanceSemanticLoss(InstanceSemanticLoss),
    RetireInstance(InstanceRetirement),
    NoteMapping {
        caller: CallerId,
        pid: u32,
        info: ModuleInfo,
        evidence: MappingEvidence,
        at_ns: u64,
    },
    #[allow(dead_code)] // Privileged BPF usage-feed seam.
    ObserveEntries {
        caller: CallerId,
        module: ModuleKey,
        delta: u64,
        at_ns: u64,
    },
    #[allow(dead_code)] // Privileged BPF usage-feed seam.
    SetInFlight {
        caller: CallerId,
        module: ModuleKey,
        in_flight: bool,
    },
    ObserveSemantic {
        caller: CallerId,
        module: ModuleKey,
        call: SemanticCall,
    },
    NoteSemanticLoss {
        reason: String,
    },
    NoteRefreshLoss {
        reason: String,
    },
    /// The capture scope went unproven (lifecycle evidence or scope
    /// custody lost): bound-pair growth stages nothing more (pending
    /// first-sight installs still land, now `lossy`), so every counted
    /// column is a lower bound. The lifecycle/custody gap discloses
    /// the cause; this carries no second gap.
    NoteCountedLoss,
    /// The PID target exited cleanly: same staging as `NoteCountedLoss`,
    /// but the sole cause is the exit (no records dropped), so counted
    /// columns name it until a generic loss clears the claim.
    NoteCountedPidExit,
    NoteWitness {
        caller: CallerId,
        module: ModuleKey,
        first_ns: u64,
    },
    NoteBoundWitness {
        caller: CallerId,
        modules: Vec<ModuleKey>,
        first_ns: u64,
    },
    NoteUnboundWitness {
        modules: Vec<ModuleKey>,
        first_ns: u64,
        reason: UnboundReason,
        entries: u64,
        /// The row's unidentified image, when the stager knows it.
        /// `None` never inserts (test-direct staging, and the
        /// `no_mapping_edge` path whose caller is known).
        image: Option<UnboundImage>,
    },
    NoteUnresolvedWitness,
    NoteUseBeforeAdmission {
        caller: CallerId,
        /// `None`: every edge of the caller.
        module: Option<ModuleKey>,
        /// `UseBeforeAdmission`, or `Loss` for a row lifecycle loss left
        /// unbound.
        reason: UnknownReason,
    },
    NoteWitnessCensus {
        census: BindingCensus,
    },
    NoteCoverage {
        caller: CallerId,
        module: ModuleKey,
        note: CoverageNote,
    },
    NoteCountedUse {
        caller: CallerId,
        module: ModuleKey,
        /// The pair's absolute saturating lower bound (never a delta:
        /// several reads stage before one commit, so only the maximum
        /// is sound) — or, when `base` is nonzero, growth past that
        /// accounted base. Growth stagings accumulate by covered
        /// segment, so restages never double-count and disjoint
        /// segments (a mid-publish rebase) never lose.
        count: u64,
        /// The pair's first record (`recorded_at_ns`) — or, for
        /// growth, the observing read (growth never inherits the
        /// pair's backdated first sight).
        first_ns: u64,
        /// The read that observed `count` (`rows_read_ns`): pass
        /// resolution, never a BPF timestamp.
        last_ns: u64,
        /// The accounted absolute the count rebases past (round 4,
        /// re-place): nonzero growth accumulates onto the edge instead
        /// of installing absolute. 0 installs absolute (first sight).
        base: u64,
    },
    NotePendingCount {
        /// The coordinator's opaque handle, echoed in the decision.
        pending_id: u64,
        caller: CallerId,
        /// The candidate modules (the witness's): placement resolves at
        /// publication, alongside the witness, against the mappings this
        /// same publication commits.
        modules: Vec<ModuleKey>,
        count: u64,
        first_ns: u64,
        last_ns: u64,
        /// The read that observed `base` (round 4, window anchor): a
        /// placement windows its coverage from there.
        since_ns: u64,
        /// The accounted absolute the count rebases past (0 for a
        /// first-sight pair): a nonzero base marks a re-resolved pair,
        /// whose rejection the publication discloses (F3-02) and whose
        /// placement accumulates by segment.
        base: u64,
    },
    NotePairsUncounted {
        reason: Arc<str>,
        at_ns: u64,
    },
    NoteHealthRegression {
        subject: &'static str,
        reason: Arc<str>,
        at_ns: u64,
        detected_ns: u64,
        /// The producer may watch again from `detected_ns` on (a health
        /// rise); false when it never does (a sticky demotion, C5.2 D4).
        restartable: bool,
    },
    EndWatches {
        reason: Arc<str>,
        at_ns: u64,
    },
    RetireCaller {
        caller: CallerId,
        reason: String,
        at_ns: u64,
    },
    NoteModuleAbsent {
        caller: CallerId,
        module: ModuleId,
        complete_scan: bool,
        at_ns: u64,
    },
    NoteMemberUnscanned {
        caller: CallerId,
    },
    RecordGap {
        gap: RegistryGap,
        /// `terminal_phase` captured at stage time: a gap staged before
        /// the stop keeps the plain bound even when its publication lands
        /// after the phase flips, so a staged per-drain flood can never
        /// consume the stop-time headroom.
        terminal: bool,
        /// A terminal INFO aggregate (cut, run total, deferred fold):
        /// retained from the dedicated aggregate headroom above the
        /// shared stop-time reserve, never crowded out by it.
        aggregate: bool,
    },
    /// One typed non-loss row, retained under the ordinary gap bound.
    RecordNote {
        gap: RegistryGap,
        kind: NoteKind,
        terminal: bool,
    },
    /// Reclassify one retained row (exact identity); a row that is not
    /// retained (never recorded, or suppressed) is left as it is.
    ClassifyGap {
        gap: RegistryGap,
        class: GapClass,
    },
    RecordKeyedGap {
        /// The module key, resolved to an ID at apply time — after the
        /// publication's mappings commit (F3-04).
        key: ModuleKey,
        caller: Option<CallerId>,
        pid: Option<u32>,
        subject: String,
        reason: String,
        budget: Option<BudgetRefusal>,
        /// `terminal_phase` captured at stage time (see `RecordGap`).
        terminal: bool,
    },
    RecordAggregatedUnrouted {
        /// One drain's shed calls for an aggregated per-drain
        /// unrouted subject: summed into the (subject, bindings)
        /// accumulator at apply time; the settle disclosure
        /// retains one row per key, never one row per drain.
        subject: String,
        total: u64,
        labels: Vec<(String, u64)>,
        bindings: usize,
    },
    RecordAggregatedExhaustion {
        /// One staging's holder-scan pool refusals: the deferred-scan
        /// count and that staging's largest attempted total,
        /// summed into the lane-wide accumulator at apply time; the
        /// settle disclosure retains one row, never one row per
        /// attempted total.
        deferrals: u64,
        max_attempted: u64,
        limit: u64,
    },
    /// Disclose every settled aggregate: drains the unrouted,
    /// exhaustion, demoted-placement and INFO-lane accumulators
    /// and retains one immutable row per entry. Staged once at
    /// settle (the coordinator Finish arm); a repeat finds empty
    /// accumulators and retains nothing.
    DiscloseSettledAggregates,
    RecordAggregatedShed {
        /// One stage's shed interests for an aggregated shed subject:
        /// summed into the (subject, class) row at apply time, never
        /// one row per stage. `None` files a loss (refusals);
        /// `Some(kind)` files a note (stale interests).
        subject: String,
        total: u64,
        note: Option<NoteKind>,
        /// `terminal_phase` captured at stage time (see `RecordGap`).
        terminal: bool,
    },
}

/// A publication is applied but its original frame has not finished. This
/// refusal carries no evidence and permits neither replay nor acknowledgement.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) struct JointPublicationPending;

/// Diagnostic settlement-latency histogram buckets: 1 ms linear
/// buckets over [0, 10 s), plus overflow. The 1 ms resolution is the
/// measurement's stated resolution against the 250 ms budget.
pub(crate) const SETTLEMENT_LATENCY_BUCKETS: usize = 10_000;
/// Bucket width in nanoseconds.
const SETTLEMENT_LATENCY_BUCKET_NS: u64 = 1_000_000;

/// Diagnostic per-call settlement delay: ENTRY timestamp (the
/// record's `ts_ns` on the ktime/CLOCK_MONOTONIC basis) to registry
/// application, histogrammed in 1 ms buckets. ENTRY precedes END by
/// the call's own duration (microseconds for the throughput
/// providers), so ENTRY-based delays overstate END-based settlement
/// by that negligible amount; plumbing END would cost a field on
/// every admitted call for no verdict change at 250 ms. Counts
/// only, never identities: the histogram cannot name a call.
/// Allocated only while the diagnostic toggle enables it.
pub(crate) struct SettlementLatencyHist {
    buckets: Box<[u64; SETTLEMENT_LATENCY_BUCKETS]>,
    overflow: u64,
    unknown_ts: u64,
    samples: u64,
    max_ms: u64,
}

/// Cumulative settlement-latency summary for the stop line.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub(crate) struct SettlementLatencySummary {
    pub samples: u64,
    /// Smallest ms `m` with at least `ceil(q * samples)` samples at
    /// or below `m`, treating overflow as +infinity; when the rank
    /// falls in overflow the percentile is `max_ms` (a finite upper
    /// bound) with `overflow > 0` disclosing it. `None` without samples.
    pub p50_ms: Option<u64>,
    pub p99_ms: Option<u64>,
    pub max_ms: u64,
    pub overflow: u64,
    pub unknown_ts: u64,
}

impl SettlementLatencyHist {
    pub(crate) fn new() -> Self {
        Self {
            buckets: Box::new([0; SETTLEMENT_LATENCY_BUCKETS]),
            overflow: 0,
            unknown_ts: 0,
            samples: 0,
            max_ms: 0,
        }
    }

    /// Record one applied call's ENTRY-to-application delay. A zero
    /// timestamp (scripted calls, or a failed clock read on either
    /// side) carries no delay and counts unknown instead.
    pub(crate) fn record(&mut self, ts_ns: u64, now_ns: u64) {
        if ts_ns == 0 || now_ns == 0 {
            self.unknown_ts = self.unknown_ts.saturating_add(1);
            return;
        }
        let ms = now_ns.saturating_sub(ts_ns) / SETTLEMENT_LATENCY_BUCKET_NS;
        if let Some(bucket) = self.buckets.get_mut(ms as usize) {
            *bucket = bucket.saturating_add(1);
        } else {
            self.overflow = self.overflow.saturating_add(1);
        }
        self.samples = self.samples.saturating_add(1);
        self.max_ms = self.max_ms.max(ms);
    }

    fn percentile(&self, numerator: u64, denominator: u64) -> Option<u64> {
        if self.samples == 0 {
            return None;
        }
        // 1-based rank: ceil(q * n), saturating (n > 0 here).
        let rank = self
            .samples
            .saturating_mul(numerator)
            .saturating_add(denominator - 1)
            / denominator;
        let rank = rank.max(1);
        let mut cumulative = 0u64;
        for (ms, count) in self.buckets.iter().enumerate() {
            cumulative = cumulative.saturating_add(*count);
            if cumulative >= rank {
                return Some(ms as u64);
            }
        }
        // The rank falls in overflow: max_ms bounds it above, and
        // the disclosed overflow count says the bound is loose.
        Some(self.max_ms)
    }

    pub(crate) fn summary(&self) -> SettlementLatencySummary {
        SettlementLatencySummary {
            samples: self.samples,
            p50_ms: self.percentile(1, 2),
            p99_ms: self.percentile(99, 100),
            max_ms: self.max_ms,
            overflow: self.overflow,
            unknown_ts: self.unknown_ts,
        }
    }
}

struct AppliedJointPublication {
    identity: RawQuantumIdentity,
    frontier: Option<ConsumptionOrdinal>,
    base_revision: u64,
    // Borrow labels only from the physical inputs actually prepared for this
    // original. Semantic staging and later arrivals cannot widen the prefix.
    physical_prefix_end: Option<usize>,
    applied: Option<usize>,
    targets_bound: bool,
    _storage: crate::semantics_edge::resources::ResourceLease,
}

/// One aggregated per-drain unrouted subject: summed shed calls
/// and per-label counts across drains. Keyed by (subject,
/// bindings) so pre-binding (`with 0 bindings`) sheds stay
/// separable from bound drains for the pre-binding forgiveness
/// accounting. Accumulates silently; the settle disclosure
/// retains one immutable row per key.
struct UnroutedAggregate {
    total: u64,
    labels: BTreeMap<String, u64>,
}

/// The one lane-wide holder-scan pool exhaustion aggregate: the
/// deferred-scan count with the largest attempted total.
/// Per-staging attempted totals vary, but the condition is one, so
/// stagings sum here and the settle disclosure retains one row
/// instead of one gap row per total. Bounded by construction (a
/// single condition).
struct ExhaustionAggregate {
    deferrals: u64,
    max_attempted: u64,
    limit: u64,
}

/// The degraded INFO lane's settled state: the first reported
/// startup cause, if any arrived yet, with the run-total
/// downgraded endpoints. Accumulated per receipt (counts alone
/// open the entry: a count-only receipt must never drop its
/// count for want of a cause yet), disclosed once at settle.
struct InfoLanePending {
    cause: Option<String>,
    downgraded: u64,
}

/// The exhaustion aggregate's subject: the only gap row this
/// condition ever retains.
const HOLDER_SCAN_POOL_EXHAUSTED_SUBJECT: &str = "holder scan pool exhausted";

/// One aggregated shed-disclosure subject: summed shed interests
/// across stages, with the retained row's index once it lands. Keyed
/// by (subject, note-kind) so the stale note and the refusal loss
/// never merge, even though both describe shed interests. Bounded by
/// construction (three subjects).
struct ShedAggregate {
    total: u64,
    gap_index: Option<usize>,
}

/// Format an aggregated shed reason with its fixed per-subject
/// template: the summed total plus the stable cause list. Unknown
/// subjects fall back to a cumulative total; only the three shed
/// subjects aggregate.
fn aggregated_shed_reason(subject: &str, total: u64) -> String {
    if subject == "refresh interests refused" {
        format!(
            "{total} refresh interests refused at the take boundary (requeue- or ingress-refused)"
        )
    } else if subject == "refresh interests shed" {
        format!(
            "{total} refresh interests shed at the take boundary (stale, moved or custody-lost)"
        )
    } else if subject == "reload disclosure identities shed" {
        format!(
            "{total} disclosed identities shed past accumulator caps; the count snapshots stay exact"
        )
    } else {
        format!("{total} {subject} (cumulative)")
    }
}

/// One aggregated per-module demoted-placement marker: the placement
/// count with the module resolved at the first placement. Keyed by
/// (module, subject) so a late-bind storm folds into one counted gap
/// per module instead of one gap per caller. Accumulates silently;
/// the settle disclosure retains one immutable row per key.
struct DemotedPlacedAggregate {
    placements: u64,
    module: Option<ModuleId>,
}

/// Format an aggregated demoted-placement reason: the placement count
/// plus the window-anchor disclosure every placed edge shares (each
/// placed count covers a workload segment from its base read, never
/// the whole workload).
fn demoted_placed_reason(placements: u64) -> String {
    format!(
        "a demoted count placed post-demotion growth on this module ({} placement{}): each placed edge's count covers a workload segment starting at its base read, never the whole workload, so per-segment exactness is unverifiable and only the ledger window's upper bound applies",
        placements,
        if placements == 1 { "" } else { "s" },
    )
}

/// Format an aggregated unrouted reason with the exact
/// single-drain template: `{total} calls shed without a route
/// ({label}={count} ...) with/from ...`. Labels sort by name
/// (BTreeMap order), matching the drain formatter. Unknown
/// subjects fall back to the `with {N} bindings` template; only
/// the two unrouted subjects aggregate.
/// The exhaustion aggregate's reason: the deferred-scan count with
/// the largest attempted total, so the one retained row still names
/// the true maximum the per-staging payloads carried.
fn aggregated_exhaustion_reason(deferrals: u64, max_attempted: u64) -> String {
    format!(
        "{deferrals} scans deferred past the staging's holder-scan pool (largest attempted total {max_attempted}); the owed rows, held decisions and unstamped exits retry on a later batch"
    )
}

fn aggregated_unrouted_reason(
    subject: &str,
    total: u64,
    labels: &BTreeMap<String, u64>,
    bindings: usize,
) -> String {
    let mut parts: Vec<String> = labels
        .iter()
        .map(|(label, count)| format!("{label}={count}"))
        .collect();
    parts.sort();
    let labels = parts.join(" ");
    if subject == "semantic calls unrouted from other callers" {
        format!(
            "{total} calls shed without a route ({labels}) from callers other than the {bindings} bound callers"
        )
    } else {
        format!("{total} calls shed without a route ({labels}) with {bindings} bindings")
    }
}

/// Bounded refusal tombstones for retired caller IDs. Caller IDs are
/// minted monotonically and never reused, so one inclusive range per
/// contiguous retired run refuses every late mapping evidence exactly
/// while a long capture keeps one entry per gap between retained
/// callers (bounded by the caller budget), never one per retired row.
#[derive(Debug, Default)]
struct RetiredCallers {
    /// Inclusive `start -> end` retired ID runs.
    ranges: BTreeMap<u32, u32>,
}

impl RetiredCallers {
    fn contains(&self, id: CallerId) -> bool {
        self.ranges
            .range(..=id.0)
            .next_back()
            .is_some_and(|(_, end)| *end >= id.0)
    }

    fn insert(&mut self, id: CallerId) {
        if self.contains(id) {
            return;
        }
        let id = id.0;
        let mut start = id;
        let mut end = id;
        if let Some((&before, &before_end)) = self.ranges.range(..id).next_back() {
            debug_assert!(before_end < id);
            if before_end.saturating_add(1) == id {
                start = before;
                self.ranges.remove(&before);
            }
        }
        if let Some(next) = id.checked_add(1)
            && let Some((&after, &after_end)) = self.ranges.range(next..).next()
            && after == next
        {
            end = after_end;
            self.ranges.remove(&after);
        }
        self.ranges.insert(start, end);
    }

    /// Structural rows (one per retired ID run), the memory lens value.
    fn range_count(&self) -> usize {
        self.ranges.len()
    }
}

/// Staged physical and semantic inputs share one publication revision.
pub(crate) struct CallerRegistry {
    semantic_resources: crate::semantics_edge::resources::SemanticResourcePool,
    instance_state: instance_input::InstanceState,
    limits: RegistryLimits,
    next_module: u32,
    callers: BTreeSet<CallerId>,
    retired: RetiredCallers,
    modules: BTreeMap<ModuleId, ModuleRecord>,
    modules_by_key: BTreeMap<ModuleKey, ModuleId>,
    edges: BTreeMap<(CallerId, ModuleId), EdgeRecord>,
    gaps: Vec<RegistryGap>,
    /// Parallel to `gaps`: how many times each retained gap was recorded
    /// this run (>= 1).
    gap_repeats: Vec<u64>,
    /// Parallel to `gaps`: each retained row's verdict class.
    gap_classes: Vec<GapClass>,
    /// Distinct typed notes past the gap bound: counted apart from
    /// `gaps_suppressed`, because a suppressed note records no loss.
    notes_suppressed: u64,
    /// Retained gap -> its index in `gaps`: the run-wide dedupe key.
    gap_index: HashMap<RegistryGap, usize>,
    /// Distinct gaps already counted as suppressed (bounded by
    /// `MAX_SUPPRESSED_GAP_MEMORY`), so a suppressed gap that recurs every
    /// pass is counted once. Each fingerprint remembers whether it was
    /// suppressed as a loss: the memory is keyed by identity alone, so a
    /// repeat with the other class would count in neither counter, and
    /// debug builds assert no identity is ever suppressed as both a
    /// note and a loss (no such identity exists today).
    suppressed_seen: HashMap<u64, bool>,
    /// Randomly keyed, so a target cannot steer fingerprint collisions.
    suppressed_hasher: std::hash::RandomState,
    gaps_suppressed: u64,
    /// Settled-aggregate accumulators (unrouted sheds by (subject,
    /// bindings), the lane-wide exhaustion condition, demoted
    /// placements by (module, subject), the degraded INFO lane):
    /// drains, stagings, placements and receipts sum here across
    /// the run and the settle disclosure retains one immutable
    /// row per entry. Nothing retains mid-run, so a published
    /// aggregate row is never rewritten. Bounded by distinct keys
    /// (two unrouted subjects, one exhaustion condition, few
    /// modules, one lane condition).
    unrouted_aggregates: BTreeMap<(String, usize), UnroutedAggregate>,
    /// Shed-disclosure aggregates by (subject, note-kind): repeated
    /// per-stage filings sum into one counted row with a stable
    /// identity instead of one row per stage against `--max-gaps`.
    shed_aggregates: HashMap<(String, Option<NoteKind>), ShedAggregate>,
    /// Shed aggregates already counted as suppressed: a suppressed
    /// aggregate counts once, not once per merged filing.
    suppressed_shed_aggregates: HashSet<(String, Option<NoteKind>)>,
    /// Terminal INFO aggregates retained: counted separately from
    /// ordinary gaps, so either stage order preserves both budgets —
    /// early aggregates never consume the shared stop-time reserve a
    /// late ordinary diagnostic needs, and ordinary rows never consume
    /// the dedicated aggregate headroom.
    terminal_aggregate_retained: usize,
    /// The one lane-wide exhaustion aggregate, if any staging filed
    /// it yet.
    exhaustion_aggregate: Option<ExhaustionAggregate>,
    /// Aggregated demoted-placement markers by (module, subject):
    /// repeated placements sum here instead of one row per caller.
    /// Bounded by distinct (module, subject) pairs (few modules,
    /// one subject).
    demoted_placed_aggregates: BTreeMap<(ModuleKey, &'static str), DemotedPlacedAggregate>,
    /// The degraded INFO lane's settled state, if any receipt
    /// filed it yet.
    info_lane_pending: Option<InfoLanePending>,
    /// Terminal/stop-time phase: set once the lane stops. Gaps staged
    /// from now on carry the terminal flag and may use the headroom
    /// above the bound; gaps staged before it keep the plain bound
    /// even when their publication lands after the flip.
    terminal_phase: bool,
    staged: Vec<Mutation>,
    /// One retained phase over the existing staging vector, never a second
    /// queue. New staged inputs belong to the next publication.
    joint_publication: Option<AppliedJointPublication>,
    /// Feeds that staged calls since the last publish (per-quantum
    /// touched set for scoped watchdog recovery): a running re-arm
    /// disposes exactly these feeds' staged queues and records them
    /// as the stuck session, keeping every other feed bit-identical.
    /// Bounded by the retained instance cap; cleared at each publish
    /// and consumed (taken) by the re-arm. A latch blocks the next
    /// demand until re-arm or hold, so no stale read is possible.
    quantum_touched_feeds: BTreeSet<instance_input::RegistryInstanceId>,
    /// Clean passes published since the last stuck-session abandon
    /// (the reseed health gate): every running re-arm discard trips
    /// it to zero, each publish-complete ticks it up, saturating at
    /// the health window. A reseed arms only at the cap; first-time
    /// arms never consult it. Starts healthy: a capture with no
    /// abandon yet has nothing to wait out.
    passes_since_session_abandon: u32,
    /// Why an edge no producer covered reads unknown: `ScanOnly` until a
    /// native usage producer runs (Task 6 C5 sets `NotAttached`).
    uncovered_reason: UnknownReason,
    /// Detection instant of the last global health regression: a new
    /// watch interval never starts before it.
    last_health_regression_ns: Option<u64>,
    /// The producer stopped: every watch ended here and none starts.
    watches_ended_ns: Option<u64>,
    /// The capture scope went unproven (lifecycle evidence or scope
    /// custody lost): bound-pair growth stages nothing more (pending
    /// first-sight installs still land, now `lossy`), so every counted
    /// column is a lower bound — set by `NoteCountedLoss`, sticky for
    /// the capture, and honored by every later counted install and
    /// `Counted` note, including edges born after the loss.
    counted_loss: bool,
    /// The sticky counted loss is (so far) a clean PID-target exit
    /// only: set by `NoteCountedPidExit` when no loss of any kind came
    /// before, cleared by any generic loss (counted, refresh, or
    /// semantic). Honored alongside `counted_loss` for later installs.
    counted_clean_exit: bool,
    /// A generic counted loss (counted, refresh, or semantic) was ever
    /// staged. Refresh and semantic losses leave `counted_loss` alone
    /// (their scope is existing edges, not later installs), but they
    /// still void any exit-only claim, past and future.
    counted_generic_loss: bool,
    /// Coverage-note gaps already recorded, once per (caller, module,
    /// subject); bounded by the gap retention bound (past it the gap
    /// list is full and further gaps only count as suppressed).
    coverage_gap_memo: BTreeSet<(CallerId, ModuleKey, &'static str)>,
    /// Module-level witness gaps already recorded, once per (module,
    /// subject); bounded like `coverage_gap_memo`.
    witness_gap_memo: BTreeSet<(ModuleKey, &'static str)>,
    /// The native binder's latest census (published with the batch).
    witness_census: BindingCensus,
    /// Where decided witness rows went (published with the batch).
    witness_placement: WitnessPlacement,
    /// Bounds for unidentified caller-image sets (slice 1, LIM-1).
    /// `pub(crate)` so tests shrink them; production keeps defaults.
    pub(crate) unbound_image_limits: UnboundImageLimits,
    /// Run-wide distinct unidentified caller images (slice 1): the
    /// union of committed single-module inserts, each with its
    /// historical host pid (Part C). Cookies never publish: only
    /// the count, the saturation flag, and the host-pid list reach
    /// output. Every publish folds images past
    /// [`UNBOUND_RETAINED_MAX`] (oldest first) into the exact
    /// per-exe aggregates below, so this stays bounded while totals
    /// stay exact.
    unidentified_images: HashMap<DomainCookie, UnboundPid>,
    /// The run-wide image set hit its bound: the published count is a
    /// lower bound. Sticky.
    unidentified_images_saturated: bool,
    /// Distinct images (with their host pids) the run-wide bound
    /// turned away, saturating. Sticky.
    unidentified_pids_dropped: u64,
    /// Folded run-wide images past the retention bound: exact
    /// per-(domain, exe) aggregates. Bounded by
    /// [`UNBOUND_FOLD_GROUPS_MAX`]; past it further groups fold into
    /// the counted overflow below.
    unidentified_folded: HashMap<UnboundFoldKey, UnboundExeGroup>,
    /// Folded images whose exe group found no bucket past the group
    /// bound: counted, never named.
    unidentified_fold_overflow_images: u64,
    /// Their folded `calls_at_least` sum: counted with the images.
    unidentified_fold_overflow_calls: u64,
    /// Exact folded image total (buckets plus overflow): with the
    /// retained map length this sums the published total in O(1).
    /// Monotonic: folds never leave the aggregate.
    unidentified_folded_total: u64,
    /// Recently-folded run-wide cookies with the fold key each image
    /// folded under (its bucket, or the overflowed group when no
    /// bucket fit): the bounded re-witness index. Disjoint from the
    /// retained map (folding removes from retained before recording
    /// here, and a ring cookie never re-inserts as new). Bounded by
    /// [`UNBOUND_FOLD_RING_MAX`], FIFO-evicted via the order queue.
    unidentified_fold_ring: HashMap<DomainCookie, UnboundFoldKey>,
    /// Fold order of the ring above, oldest first: eviction order.
    unidentified_fold_ring_order: VecDeque<DomainCookie>,
    /// Distinct folded mechanism rows across all per-module departed
    /// aggregates: the run-wide [`MAX_FOLDED_MECHANISMS_GLOBAL`]
    /// budget. Monotonic: folds never leave the aggregate.
    folded_mechs_global: usize,
    /// Folded caller identities across all per-module departed sets:
    /// the run-wide identity budget (mirroring
    /// [`DEFAULT_MAX_UNBOUND_IMAGES_GLOBAL`]). Monotonic.
    folded_identities_global: usize,
    /// Folded instance join keys across all per-module departed sets:
    /// the run-wide [`MAX_FOLDED_INSTANCES_GLOBAL`] budget. Monotonic.
    folded_instances_global: usize,
    /// Pending-count placements the last publication decided, in apply
    /// order (P3): drained by the coordinator after each publish.
    pending_count_decisions: Vec<PendingCountDecision>,
    /// Demoted growth staged per edge this publication (round 4,
    /// re-place): cleared at every `publish`.
    demoted_place_growth: HashMap<(CallerId, ModuleId), DemotedGrowth>,
    facts_revision: u64,
    published_revision: u64,
    endpoints_total: usize,
    callers_refused: u64,
    /// Late mapping evidence refused because its caller incarnation
    /// retired, even after its exact range tombstone took over from the
    /// per-caller entry (monotonic, saturating).
    retired_mapping_refusals: u64,
    modules_refused: u64,
    edges_refused: u64,
    endpoints_refused: u64,
    /// Live edges with materialized semantic state. The departed fold
    /// releases it (dropping the reducer refunds its resource charges),
    /// so freed budget admits new materializations; the folded claims
    /// survive in the departed aggregate.
    semantic_occupied: usize,
    /// Semantic keys refused: materializations past
    /// `max_semantic_states` plus per-edge keys past the S1 bounds.
    semantic_refused: u64,
    /// Installed Joint feed receipts by instance key (guarded H9
    /// path): consumed once at registration; empty in production
    /// (no live grants), so every feed stays S1Only. Bounded by the
    /// instance limit.
    joint_grants: HashMap<instance_input::InstanceKey, instance_input::PendingJointGrant>,
    joint_grant_allocation: instance_input::JointGrantTableAllocation,
    // The map and copied-key wrappers drop before retained bucket storage.
    joint_grant_storage: Option<crate::semantics_edge::resources::ResourceLease>,
    /// Capture-wide key-use reducer (guarded H9 path): once Joint
    /// accounting starts, S1Only siblings and later terminals keep
    /// contributing facts for the rest of the capture.
    joint_keyuse: crate::semantics_key_use::KeyUseReducer,
    /// Prospective-association fallback ledger (N1c): ledger-less
    /// publications charge their key-use opens here; ledger-bearing
    /// publications use the supplied shared owner. Each association
    /// returns its ticket to the owner which minted it.
    assoc_fallback: crate::semantics_objects::journal::StagingLedger,
    /// Resumable stranded staged disposal across retained feeds, held
    /// while the void machine defers collection and gap disclosure.
    staged_disposal: Option<instance_input::StagedDisposalCursor>,
    /// Test-only disposal feed-visit counter: every budgeted
    /// next-feed lookup in [`Self::poll_staged_disposal`]. Incremented
    /// at the actual lookup so per-poll `reads <= spent` assertions
    /// observe real reads.
    #[cfg(test)]
    test_disposal_reads: std::cell::Cell<usize>,
    /// Current Joint-mode feeds; feeds may permanently fall back.
    joint_feeds: usize,
    /// Capture-lifetime accounting latch, set by a true Joint
    /// registration. Independent of object publication authority:
    /// ordered fallback can create opens before any seal arrives.
    joint_accounting: bool,
    /// Last H8 projection retained at seal/failure delivery: capture
    /// commits from it; `None` names `bootstrap_unavailable`.
    key_projection: Option<crate::semantics_objects::ObjectProjection>,
    /// Joint calls reduced S1Only-direct for lack of H8 staging
    /// (no ledger supplied, or the shared ledger refused): S1
    /// preserved, Joint evidence absent for those calls.
    joint_direct_fallback: u64,
    /// Images whose Joint feeds a fenced void just ended, queued for
    /// one reseed birth each: the Joint machine drains this to re-arm
    /// their router retries, so the next continued observation offers
    /// a fresh birth at/above the fence. Take-failure fallbacks
    /// queue here too (see `joint_take_reseed_spent`). Bounded;
    /// beyond the cap the feed stays S1Only with its deferred gap
    /// (no silent recovery).
    joint_reseed_queue: Vec<p11scope_ebpf_common::ImageIdentity>,
    /// Take-failure reseeds spent per image (task cookie, exec id):
    /// an unfenced take-failure fallback queues one reseed birth so
    /// the session recovers, but a persistently failing truth must
    /// not reseed forever. Fenced voids do not spend this budget
    /// (each void already required Joint progress to void).
    joint_take_reseed_spent: BTreeMap<(u64, u64), u8>,
    /// Calls shed unrouted after S1 proved a caller other than
    /// every bound one: counted as foreign not-attributed beside
    /// the bound callers' key-operation rows.
    foreign_unrouted_calls: u64,
    /// Diagnostic settlement-latency histogram (`None` unless the
    /// diagnostic toggle enables it): per-applied-call
    /// ENTRY-to-application delay. Boxed and absent by default, so
    /// the default registry pays one branch per applied call.
    settlement_latency: Option<Box<SettlementLatencyHist>>,
    /// Per-module observed `C_Initialize` returns since the semantic
    /// lane sealed, sparse: only modules with a tapped return hold an
    /// entry, so the table never exceeds the admitted module count.
    module_init: BTreeMap<ModuleId, module_init::ModuleInitRollup>,
    /// Latched when the run's semantic lane seals: taps and the
    /// honest absence wording exist only past the seal.
    semantic_sealed: bool,
}

impl CallerRegistry {
    /// A0 lens (R2+R3): caller/module/edge tables, plus the R3 edge
    /// maps summed over materialized edges. Read-only; O(edges) on
    /// the emit path, never on the hot path.
    pub(crate) fn memory_lens(&self) -> crate::memory_counters::RegistryLens {
        use crate::memory_counters::{
            HEAP_EDGE_RECORD, HEAP_MAP_ENTRY, HEAP_MODULE_KEY, HEAP_MODULE_RECORD, counter_row,
        };
        use std::mem::size_of;
        let mut open = (0u64, 0u64);
        let mut active = (0u64, 0u64);
        let mut mechs = (0u64, 0u64);
        let mut pending = (0u64, 0u64);
        let mut detached = (0u64, 0u64);
        for edge in self.edges.values() {
            let Some(semantics) = edge.semantics.as_ref() else {
                continue;
            };
            let lens = semantics.memory_lens();
            open.0 += lens.open.len;
            open.1 += lens.open.bytes;
            active.0 += lens.active.len;
            active.1 += lens.active.bytes;
            mechs.0 += lens.mechs.len;
            mechs.1 += lens.mechs.bytes;
            pending.0 += lens.pending.len;
            pending.1 += lens.pending.bytes;
            detached.0 += lens.detached.len;
            detached.1 += lens.detached.bytes;
        }
        let row = |(len, bytes): (u64, u64)| crate::memory_counters::CounterRow { len, bytes };
        crate::memory_counters::RegistryLens {
            callers: counter_row(self.callers.len(), size_of::<CallerId>(), HEAP_MAP_ENTRY),
            // One range per contiguous retired-ID run, never one row
            // per retired caller: late evidence is still refused
            // exactly, and a long capture keeps this flat.
            retired: counter_row(
                self.retired.range_count(),
                size_of::<(u32, u32)>(),
                HEAP_MAP_ENTRY,
            ),
            modules: counter_row(
                self.modules.len(),
                size_of::<(ModuleId, ModuleRecord)>(),
                HEAP_MODULE_RECORD,
            ),
            edges: counter_row(
                self.edges.len(),
                size_of::<((CallerId, ModuleId), EdgeRecord)>(),
                HEAP_EDGE_RECORD,
            ),
            modules_by_key: counter_row(
                self.modules_by_key.len(),
                size_of::<(ModuleKey, ModuleId)>(),
                HEAP_MODULE_KEY,
            ),
            // Unidentified caller-image sets (capped, saturation
            // disclosed): the run-wide union and the per-module sums.
            unbound_images: counter_row(
                self.unidentified_images.len(),
                size_of::<(DomainCookie, UnboundPid)>(),
                HEAP_MODULE_KEY,
            ),
            unbound_module_images: counter_row(
                self.modules
                    .values()
                    .filter_map(|module| module.unbound_use.as_ref())
                    .map(|unbound| unbound.images.len())
                    .sum(),
                size_of::<(DomainCookie, UnboundPid)>(),
                HEAP_MODULE_KEY,
            ),
            // Folded run-wide exe groups (bounded buckets with their
            // pid samples); the retained map above plus these bound
            // the same data the live stream view clones.
            unbound_folded: counter_row(
                self.unidentified_folded.len(),
                size_of::<(UnboundFoldKey, UnboundExeGroup)>(),
                crate::memory_counters::HEAP_UNBOUND_FOLD,
            ),
            // Recently-folded cookies with their fold keys (the
            // bounded re-witness ring plus its FIFO order queue):
            // fixed cost under the ring bound.
            unbound_fold_ring: counter_row(
                self.unidentified_fold_ring.len(),
                size_of::<(DomainCookie, UnboundFoldKey)>()
                    .saturating_add(size_of::<DomainCookie>()),
                crate::memory_counters::HEAP_UNBOUND_FOLD_RING,
            ),
            // Folded departed identities and mechanism rows, summed
            // over the per-module aggregates (both bounded; saturation
            // disclosed on the rows themselves).
            departed_identities: counter_row(
                self.modules
                    .values()
                    .filter_map(|module| module.departed_use.as_ref())
                    .map(|departed| departed.identities.len())
                    .sum(),
                size_of::<(CallerId, DepartedIdentity)>(),
                HEAP_MODULE_KEY,
            ),
            departed_mechs: counter_row(
                self.modules
                    .values()
                    .filter_map(|module| module.departed_use.as_ref())
                    .map(|departed| departed.mechs.len())
                    .sum(),
                size_of::<(u64, FoldedMech)>(),
                HEAP_MODULE_KEY,
            ),
            gap_index: counter_row(
                self.gap_index.len(),
                size_of::<(RegistryGap, usize)>(),
                HEAP_MODULE_KEY,
            ),
            edge: crate::memory_counters::EdgeLens {
                open: row(open),
                active: row(active),
                mechs: row(mechs),
                pending: row(pending),
                detached: row(detached),
            },
            // Minor 2: the whole shared semantic pool (custody pins at
            // `SharedCallerPin::new`, joint grants, instance input, and
            // mechanism cells), not mechanism cells alone.
            mech_pool_used_bytes: self.semantic_resource_snapshot().charged_bytes as u64,
        }
    }

    pub(crate) fn semantic_storage_reserver(&self) -> SemanticResourceReserver {
        self.semantic_resources.reserver()
    }

    /// Provider copies and their retained containers share the reducers' one
    /// capture-wide pool. The move-only lease follows the actual allocation.
    pub(crate) fn reserve_semantic_storage(
        &self,
        bytes: usize,
    ) -> Result<
        crate::semantics_edge::resources::ResourceLease,
        crate::semantics_edge::resources::SemanticResourceRefusal,
    > {
        self.semantic_resources.reserve(bytes)
    }

    pub(crate) fn semantic_resource_snapshot(
        &self,
    ) -> crate::semantics_edge::resources::SemanticResourceSnapshot {
        self.semantic_resources.snapshot()
    }

    /// Shrink the pool to `room` bytes above its current charges, which
    /// stay owned by the capture itself (no outside lease).
    #[cfg(test)]
    pub(crate) fn clamp_semantic_resource_room_for_test(&self, room: usize) {
        let charged = self.semantic_resources.snapshot().charged_bytes;
        self.semantic_resources.reference_set_limit(charged + room);
    }

    #[cfg(test)]
    pub(crate) fn reference_semantic_resource_limit(&mut self, limit: usize) {
        assert_eq!(
            self.semantic_occupied + self.instance_semantic_occupied(),
            0
        );
        self.semantic_resources.reference_set_limit(limit);
    }

    pub(crate) fn new(limits: RegistryLimits) -> Self {
        let semantic_resources = crate::semantics_edge::resources::SemanticResourcePool::default();
        let assoc_fallback = crate::semantics_objects::journal::StagingLedger::with_resources(
            semantic_resources.reserver(),
        );
        Self {
            semantic_resources,
            instance_state: instance_input::InstanceState::default(),
            limits,
            next_module: 0,
            callers: BTreeSet::new(),
            retired: RetiredCallers::default(),
            modules: BTreeMap::new(),
            modules_by_key: BTreeMap::new(),
            edges: BTreeMap::new(),
            gaps: Vec::new(),
            gap_repeats: Vec::new(),
            gap_classes: Vec::new(),
            notes_suppressed: 0,
            gap_index: HashMap::new(),
            suppressed_seen: HashMap::new(),
            suppressed_hasher: std::hash::RandomState::new(),
            gaps_suppressed: 0,
            unrouted_aggregates: BTreeMap::new(),
            shed_aggregates: HashMap::new(),
            suppressed_shed_aggregates: HashSet::new(),
            terminal_aggregate_retained: 0,
            exhaustion_aggregate: None,
            demoted_placed_aggregates: BTreeMap::new(),
            info_lane_pending: None,
            terminal_phase: false,
            staged: Vec::new(),
            joint_publication: None,
            quantum_touched_feeds: BTreeSet::new(),
            passes_since_session_abandon: crate::semantics_key_use::RESEED_HEALTH_CLEAN_PASSES,
            uncovered_reason: UnknownReason::ScanOnly,
            last_health_regression_ns: None,
            watches_ended_ns: None,
            counted_loss: false,
            counted_clean_exit: false,
            counted_generic_loss: false,
            coverage_gap_memo: BTreeSet::new(),
            witness_gap_memo: BTreeSet::new(),
            witness_placement: WitnessPlacement::default(),
            unbound_image_limits: UnboundImageLimits::default(),
            unidentified_images: HashMap::new(),
            unidentified_images_saturated: false,
            unidentified_pids_dropped: 0,
            unidentified_folded: HashMap::new(),
            unidentified_fold_overflow_images: 0,
            unidentified_fold_overflow_calls: 0,
            unidentified_folded_total: 0,
            unidentified_fold_ring: HashMap::new(),
            unidentified_fold_ring_order: VecDeque::new(),
            folded_mechs_global: 0,
            folded_identities_global: 0,
            folded_instances_global: 0,
            pending_count_decisions: Vec::new(),
            demoted_place_growth: HashMap::new(),
            witness_census: BindingCensus::default(),
            facts_revision: 1,
            published_revision: 0,
            endpoints_total: 0,
            callers_refused: 0,
            retired_mapping_refusals: 0,
            modules_refused: 0,
            edges_refused: 0,
            endpoints_refused: 0,
            semantic_occupied: 0,
            semantic_refused: 0,
            joint_grants: HashMap::new(),
            joint_grant_allocation: instance_input::JointGrantTableAllocation::for_entries(0)
                .expect("empty grant table has no allocation"),
            joint_grant_storage: None,
            joint_keyuse: crate::semantics_key_use::KeyUseReducer::new(),
            assoc_fallback,
            staged_disposal: None,
            #[cfg(test)]
            test_disposal_reads: std::cell::Cell::new(0),
            joint_feeds: 0,
            joint_accounting: false,
            key_projection: None,
            joint_direct_fallback: 0,
            joint_reseed_queue: Vec::new(),
            joint_take_reseed_spent: BTreeMap::new(),
            foreign_unrouted_calls: 0,
            settlement_latency: None,
            module_init: BTreeMap::new(),
            semantic_sealed: false,
        }
    }

    /// Count calls shed unrouted from a provably other caller.
    pub(crate) fn note_foreign_unrouted_calls(&mut self, count: u64) {
        self.foreign_unrouted_calls = self.foreign_unrouted_calls.saturating_add(count);
    }

    /// Calls shed unrouted from provably other callers, lifetime.
    #[cfg_attr(not(test), allow(dead_code))]
    pub(crate) fn foreign_unrouted_calls(&self) -> u64 {
        self.foreign_unrouted_calls
    }

    /// Fold one observed `C_Initialize` return into a module's
    /// roll-up. The finalizer taps joined (converted) and shed
    /// Events; both flow only past the lane seal.
    pub(crate) fn note_module_init(&mut self, module: ModuleId, rv: u64) {
        self.module_init.entry(module).or_default().note(rv);
    }

    /// One module's init roll-up: zeros when nothing tapped it.
    pub(crate) fn module_init_rollup(&self, module: ModuleId) -> module_init::ModuleInitRollup {
        self.module_init.get(&module).copied().unwrap_or_default()
    }

    /// Latch the run's semantic seal: from now on init returns are
    /// recorded, and a quiet module honestly reads unseen.
    pub(crate) fn set_semantic_sealed(&mut self) {
        self.semantic_sealed = true;
    }

    /// Whether the run's semantic lane sealed.
    pub(crate) fn semantic_sealed(&self) -> bool {
        self.semantic_sealed
    }

    /// Whether run-wide EVENTS loss (or an unreadable loss counter)
    /// may have hidden init evidence: init verdicts without observed
    /// proof read unknown then.
    pub(crate) fn semantic_events_lossy(&self) -> bool {
        self.gaps.iter().any(|gap| {
            gap.subject == module_init::NATIVE_EVENTS_LOST
                || gap.subject == module_init::NATIVE_EVENTS_LOSS_UNKNOWN
        })
    }

    /// Enable or disable the diagnostic settlement-latency
    /// histogram. Enabling allocates the buckets; disabling drops
    /// them with their samples. Default off.
    pub(crate) fn set_diagnostic_settlement_latency(&mut self, on: bool) {
        if on {
            if self.settlement_latency.is_none() {
                self.settlement_latency = Some(Box::new(SettlementLatencyHist::new()));
            }
        } else {
            self.settlement_latency = None;
        }
    }

    /// The cumulative settlement-latency summary, when enabled.
    pub(crate) fn settlement_latency_summary(&self) -> Option<SettlementLatencySummary> {
        self.settlement_latency
            .as_deref()
            .map(SettlementLatencyHist::summary)
    }

    /// Why edges no producer covered read unknown. The scan lane leaves
    /// `ScanOnly`; the native lane (Task 6 C5) sets `NotAttached`. This
    /// only names the reason — it never makes a zero read observed.
    #[cfg_attr(not(test), allow(dead_code))] // Task 6 C5 native lane.
    pub(crate) fn set_uncovered_reason(&mut self, reason: UnknownReason) {
        self.uncovered_reason = reason;
    }

    /// Pose the run's `--key-sizes` request on the Joint key-use
    /// reducer, so off-mode lengths drop with `size_inference_off`.
    pub(crate) fn set_joint_key_sizes(&mut self, requested: bool) {
        self.joint_keyuse.set_key_sizes(requested);
    }

    /// Keymeta Task 7 (spec §17.5): read the admitted module for
    /// one module key, if the registry projected it. The INFO drain
    /// resolves endpoint → module keys through the attach set and
    /// looks each key up here; unprojected keys refuse (`None`).
    pub(crate) fn module_by_key(&self, key: &ModuleKey) -> Option<ModuleId> {
        self.modules_by_key.get(key).copied()
    }

    /// Latch the sizes-unavailable mode on the Joint key-use
    /// reducer: the flag was on but the sizes lane failed to start,
    /// so lengths drop with `key_sizes_unavailable`.
    pub(crate) fn set_joint_key_sizes_unavailable(&mut self) {
        self.joint_keyuse.set_key_sizes_unavailable();
    }

    /// Tests-only reference wiring (N1): bind one module key to one
    /// caller edge, retained exactly as a mapped admission would
    /// leave it. Skips admission verdicts: the guarded-path tests
    /// prove feed selection, not admission.
    #[cfg(test)]
    pub(crate) fn scripted_module_edge(&mut self, key: ModuleKey, caller: CallerId) -> ModuleId {
        let module = self.modules_by_key.get(&key).copied().unwrap_or_else(|| {
            let id = ModuleId(self.next_module);
            self.next_module = self.next_module.saturating_add(1);
            let mut paths = BTreeSet::new();
            paths.insert("/scripted/driver.so".to_string());
            self.modules.insert(
                id,
                ModuleRecord {
                    id,
                    key: key.clone(),
                    paths,
                    build_id: None,
                    identity_source: None,
                    admission: AdmissionState::Admitted,
                    admission_class: None,
                    admission_endpoints: None,
                    admission_reasons: Vec::new(),
                    admission_history: Vec::new(),
                    lifecycle: ModuleLifecycle::Mapped,
                    unloaded_observed: false,
                    unbound_use: None,
                    departed_use: None,
                },
            );
            self.modules_by_key.insert(key, id);
            id
        });
        self.edges.insert(
            (caller, module),
            EdgeRecord {
                caller,
                module,
                mapping: MappingState::Mapped,
                mapping_reason: None,
                mapping_evidence: MappingEvidence::DeepScan,
                mapping_first_seen_ns: 0,
                mapping_last_seen_ns: 0,
                mapping_interruptions: 0,
                entry_count: 0,
                entry_saturated: false,
                entry_first_seen_ns: None,
                entry_last_seen_ns: None,
                entry_in_flight: false,
                entry_rose_since_previous_pass: false,
                semantics: None,
                double_loaded: false,
                coverage: EdgeCoverage::default(),
            },
        );
        module
    }

    /// Derived summary only: true when at least one edge holds usage
    /// coverage (counted, witnessed, or watched). Never an input to any
    /// edge's coverage.
    pub(crate) fn usage_feed(&self) -> bool {
        self.edges
            .values()
            .any(|edge| !matches!(self.coverage(edge), UseCoverage::Unknown(_)))
    }

    pub(crate) fn facts_revision(&self) -> u64 {
        self.facts_revision
    }

    pub(crate) fn published_revision(&self) -> u64 {
        self.published_revision
    }

    pub(crate) fn modules(&self) -> impl Iterator<Item = &ModuleRecord> {
        self.modules.values()
    }

    pub(crate) fn module(&self, id: ModuleId) -> Option<&ModuleRecord> {
        self.modules.get(&id)
    }

    #[allow(dead_code)] // Key lookup for the privileged entry feed; unit tests pin it.
    pub(crate) fn module_id_for(&self, key: &ModuleKey) -> Option<ModuleId> {
        self.modules_by_key.get(key).copied()
    }

    pub(crate) fn edges(&self) -> impl Iterator<Item = &EdgeRecord> {
        self.edges.values()
    }

    pub(crate) fn edge(&self, caller: CallerId, module: ModuleId) -> Option<&EdgeRecord> {
        self.edges.get(&(caller, module))
    }

    /// Whether `caller` still backs a rendered registry fact: an edge,
    /// an instance or an instance-semantic row. Gaps name folded
    /// callers by label (their evidence never pins a row), so a
    /// gap alone never keeps a caller set entry. A retired caller
    /// with none of these holds no per-caller registry state beyond
    /// its retirement refusal entry.
    pub(crate) fn caller_has_rendered_state(&self, caller: CallerId) -> bool {
        self.edges
            .range((caller, ModuleId(0))..=(caller, ModuleId(u32::MAX)))
            .next()
            .is_some()
            || self.instances().any(|row| row.caller == caller)
            || self
                .instance_semantic_edges()
                .any(|row| row.caller == caller)
    }

    /// Drop a retired caller from the registry's caller set once it has
    /// no rendered rows left. Its `retired` refusal entry stays: late
    /// mapping evidence for the incarnation must still be refused, not
    /// admitted under a dead caller ID.
    #[cfg_attr(not(test), allow(dead_code))]
    pub(crate) fn compact_retired_caller(&mut self, caller: CallerId) {
        if self.retired.contains(caller) && !self.caller_has_rendered_state(caller) {
            self.callers.remove(&caller);
        }
    }

    /// Drop a departed-folded caller from the registry's caller set.
    /// The fold removes every edge, instance and instance-semantic row
    /// of the caller (instance records and semantics are created and
    /// removed only as pairs), so no per-candidate scan is needed: the
    /// retire loop calls this once per forgotten caller instead of
    /// scanning both instance tables per candidate (item 9). The
    /// `retired` refusal entry stays. Debug builds assert the
    /// no-rows-remain invariant on every folded caller.
    pub(crate) fn compact_folded_caller(&mut self, caller: CallerId) {
        debug_assert!(
            !self.caller_has_rendered_state(caller),
            "a folded caller keeps no rendered rows"
        );
        if self.retired.contains(caller) {
            self.callers.remove(&caller);
        }
    }

    /// Fold one departed caller's edge into its module's
    /// [`DepartedUse`] and remove the row, releasing its semantic
    /// occupancy and resource charges. Every count, distribution and
    /// breakdown folds exactly (saturating); the caller-side facts
    /// arrive derived. Missing rows fold nothing and count nothing.
    pub(crate) fn fold_caller_edge(
        &mut self,
        caller: CallerId,
        module: ModuleId,
        facts: EdgeFoldFacts,
        now_ns: u64,
    ) -> EdgeFoldStats {
        let Some(edge) = self.edges.remove(&(caller, module)) else {
            return EdgeFoldStats {
                entries: 0,
                had_claims: false,
            };
        };
        let had_claims = edge
            .semantics
            .as_ref()
            .is_some_and(EdgeSemantics::has_claims);
        if edge.semantics.is_some() {
            debug_assert!(self.semantic_occupied > 0);
            self.semantic_occupied = self.semantic_occupied.saturating_sub(1);
        }
        let stats = EdgeFoldStats {
            entries: edge.entry_count,
            had_claims,
        };
        let module_record = self
            .modules
            .get_mut(&module)
            .expect("folded edge module retained");
        let departed = module_record
            .departed_use
            .get_or_insert_with(DepartedUse::default);
        if departed.callers == 0 && departed.edges == 0 && departed.instances_folded == 0 {
            departed.first_ns = now_ns;
        }
        departed.edges = departed.edges.saturating_add(1);
        departed.entries = departed.entries.saturating_add(edge.entry_count);
        if edge.entry_saturated {
            departed.entries_saturated = departed.entries_saturated.saturating_add(1);
        }
        if edge.entry_count > 0 || edge.entry_in_flight {
            departed.entries_observed = departed.entries_observed.saturating_add(1);
        }
        min_opt(&mut departed.entries_first_min_ns, edge.entry_first_seen_ns);
        max_opt(&mut departed.entries_last_max_ns, edge.entry_last_seen_ns);
        if edge.entry_in_flight {
            departed.entries_in_flight = departed.entries_in_flight.saturating_add(1);
        }
        if facts.forwarding {
            departed.forwarding_entries =
                departed.forwarding_entries.saturating_add(edge.entry_count);
        } else {
            departed.logical_entries = departed.logical_entries.saturating_add(edge.entry_count);
        }
        bump_count(&mut departed.entry_observation, facts.observation.label());
        match &facts.coverage {
            UseCoverage::Counted {
                since_ns,
                lossy,
                pid_exit,
            } => {
                departed.coverage_counted = departed.coverage_counted.saturating_add(1);
                if *lossy {
                    departed.coverage_lossy = departed.coverage_lossy.saturating_add(1);
                }
                if *pid_exit {
                    departed.coverage_pid_exit = departed.coverage_pid_exit.saturating_add(1);
                }
                min_opt(&mut departed.coverage_since_min_ns, Some(*since_ns));
            }
            UseCoverage::Witnessed { first_ns } => {
                departed.coverage_witnessed = departed.coverage_witnessed.saturating_add(1);
                min_opt(&mut departed.coverage_first_min_ns, Some(*first_ns));
            }
            UseCoverage::WatchedNoUse { since_ns, until_ns } => {
                departed.coverage_watched_no_use =
                    departed.coverage_watched_no_use.saturating_add(1);
                min_opt(&mut departed.coverage_since_min_ns, Some(*since_ns));
                max_opt(&mut departed.coverage_until_max_ns, *until_ns);
            }
            UseCoverage::Unknown(reason) => {
                bump_count(&mut departed.coverage_unknown, reason.code());
            }
        }
        match edge.mapping {
            MappingState::Mapped => {
                departed.mapping_mapped = departed.mapping_mapped.saturating_add(1);
            }
            MappingState::Ended => {
                departed.mapping_ended = departed.mapping_ended.saturating_add(1);
            }
            MappingState::Uncertain => {
                departed.mapping_uncertain = departed.mapping_uncertain.saturating_add(1);
            }
        }
        match edge.mapping_evidence {
            MappingEvidence::DeepScan => {
                departed.mapping_deep_scan = departed.mapping_deep_scan.saturating_add(1);
            }
            MappingEvidence::MapsMatch => {
                departed.mapping_maps_match = departed.mapping_maps_match.saturating_add(1);
            }
        }
        departed.mapping_interruptions = departed
            .mapping_interruptions
            .saturating_add(edge.mapping_interruptions);
        min_opt(
            &mut departed.mapping_first_min_ns,
            Some(edge.mapping_first_seen_ns),
        );
        max_opt(
            &mut departed.mapping_last_max_ns,
            Some(edge.mapping_last_seen_ns),
        );
        if let Some(reason) = edge.mapping_reason {
            if let Some(count) = departed.mapping_reasons.get_mut(&reason) {
                *count = count.saturating_add(1);
            } else if departed.mapping_reasons.len() < MAX_EDGE_PROVENANCE_RETURNS {
                departed.mapping_reasons.insert(reason, 1);
            } else {
                departed.mapping_reasons_overflow =
                    departed.mapping_reasons_overflow.saturating_add(1);
            }
        }
        bump_count(&mut departed.semantic_labels, facts.semantic_label);
        if facts.semantic_label != SEMANTIC_OBSERVED {
            departed.semantic_unknown_edges = departed.semantic_unknown_edges.saturating_add(1);
        }
        if let Some(semantics) = edge.semantics {
            Self::fold_reducer(departed, &mut self.folded_mechs_global, semantics);
        }
        stats
    }

    /// Fold one owned semantic reducer into the aggregate: live
    /// machines, pending calls, detached async ids and open sessions
    /// end here through the retirement path (machines explicitly
    /// unknown, the rest counted), then every counter, mechanism row
    /// and evidence field folds. Dropping the reducer refunds its
    /// resource charges to the shared pool. Edges and instances share
    /// this path: both own an [`EdgeSemantics`].
    fn fold_reducer(
        departed: &mut DepartedUse,
        mechs_global: &mut usize,
        mut semantics: EdgeSemantics,
    ) {
        let summary = semantics.active_summary();
        let lens = semantics.memory_lens();
        semantics.invalidate();
        let ops = &mut departed.operations;
        let settled: u64 = summary.iter().map(|(_, _, count)| *count).sum();
        ops.settled_machines = ops.settled_machines.saturating_add(settled);
        ops.settled_pending = ops.settled_pending.saturating_add(lens.pending.len);
        ops.settled_detached = ops.settled_detached.saturating_add(lens.detached.len);
        ops.settled_open = ops.settled_open.saturating_add(lens.open.len);
        for (category, state, count) in summary {
            let key = (category, state.label());
            if let Some(held) = ops.settled_active.get_mut(&key) {
                *held = held.saturating_add(count);
            } else if ops.settled_active.len() < MAX_EDGE_PROVENANCE_FUNCTIONS {
                ops.settled_active.insert(key, count);
            } else {
                ops.settled_active_overflow = ops.settled_active_overflow.saturating_add(count);
            }
        }
        departed.has_claims = departed.has_claims || semantics.has_claims();
        ops.calls = ops.calls.saturating_add(semantics.calls());
        ops.started = ops.started.saturating_add(semantics.started());
        ops.completed = ops.completed.saturating_add(semantics.completed());
        ops.cancelled = ops.cancelled.saturating_add(semantics.cancelled());
        ops.failed = ops.failed.saturating_add(semantics.failed());
        ops.unknown = ops.unknown.saturating_add(semantics.unknown());
        ops.orphans = ops.orphans.saturating_add(semantics.orphans());
        ops.dropped = ops.dropped.saturating_add(semantics.dropped());
        ops.last_seen_ns = ops.last_seen_ns.max(semantics.last_seen_ns());
        let evidence = semantics.evidence();
        ops.evidence.state_reconciliations = ops
            .evidence
            .state_reconciliations
            .saturating_add(evidence.state_reconciliations);
        ops.evidence.session_cancel_ambiguities = ops
            .evidence
            .session_cancel_ambiguities
            .saturating_add(evidence.session_cancel_ambiguities);
        ops.evidence.session_cancel_unknown_flags = ops
            .evidence
            .session_cancel_unknown_flags
            .saturating_add(evidence.session_cancel_unknown_flags);
        ops.evidence.operation_state_imports = ops
            .evidence
            .operation_state_imports
            .saturating_add(evidence.operation_state_imports);
        ops.evidence.auth_state_ambiguities = ops
            .evidence
            .auth_state_ambiguities
            .saturating_add(evidence.auth_state_ambiguities);
        ops.evidence.semantic_capture_failures = ops
            .evidence
            .semantic_capture_failures
            .saturating_add(evidence.semantic_capture_failures);
        ops.evidence.async_duplicates = ops
            .evidence
            .async_duplicates
            .saturating_add(evidence.async_duplicates);
        ops.evidence.async_evictions = ops
            .evidence
            .async_evictions
            .saturating_add(evidence.async_evictions);
        ops.evidence.unmatched_closes = ops
            .evidence
            .unmatched_closes
            .saturating_add(evidence.unmatched_closes);
        for (id, stat) in semantics.mechanisms() {
            if let Some(row) = departed.mechs.get_mut(id) {
                row.calls = row.calls.saturating_add(stat.calls);
                row.errors = row.errors.saturating_add(stat.errors);
                row.ops.extend(stat.ops.iter().copied());
                row.last_seen_ns = row.last_seen_ns.max(stat.last_seen_ns);
                for function in &stat.functions {
                    if !row.functions.contains(function) {
                        if row.functions.len() >= MAX_EDGE_PROVENANCE_FUNCTIONS {
                            row.truncated = true;
                            break;
                        }
                        row.functions.insert(function.clone());
                    }
                }
                for rv in &stat.returns {
                    if !row.returns.contains(rv) {
                        if row.returns.len() >= MAX_EDGE_PROVENANCE_RETURNS {
                            row.truncated = true;
                            break;
                        }
                        row.returns.insert(*rv);
                    }
                }
                row.truncated = row.truncated || stat.truncated;
                continue;
            }
            if departed.mechs.len() >= MAX_EDGE_MECHANISMS
                || *mechs_global >= MAX_FOLDED_MECHANISMS_GLOBAL
            {
                departed.mechs_overflow = departed.mechs_overflow.saturating_add(1);
                departed.mechs_overflow_calls =
                    departed.mechs_overflow_calls.saturating_add(stat.calls);
                departed.mechs_overflow_errors =
                    departed.mechs_overflow_errors.saturating_add(stat.errors);
                continue;
            }
            let mut row = FoldedMech {
                calls: stat.calls,
                errors: stat.errors,
                ops: stat.ops.clone(),
                last_seen_ns: stat.last_seen_ns,
                functions: stat.functions.clone(),
                returns: stat.returns.clone(),
                truncated: stat.truncated,
            };
            while row.functions.len() > MAX_EDGE_PROVENANCE_FUNCTIONS {
                row.functions.pop_last();
                row.truncated = true;
            }
            while row.returns.len() > MAX_EDGE_PROVENANCE_RETURNS {
                row.returns.pop_last();
                row.truncated = true;
            }
            departed.mechs.insert(*id, row);
            *mechs_global = mechs_global.saturating_add(1);
        }
    }

    /// Fold one taken instance (see
    /// [`instance_input::TakenInstance`]) into its module's aggregate:
    /// the row's state and reason, its API returns, its live semantic
    /// label into the per-label distribution, and its S1 rows
    /// through the shared reducer fold.
    pub(crate) fn fold_taken_instance(
        &mut self,
        taken: instance_input::TakenInstance,
        now_ns: u64,
    ) {
        let module = taken.record.module;
        let module_record = self
            .modules
            .get_mut(&module)
            .expect("folded instance module retained");
        let departed = module_record
            .departed_use
            .get_or_insert_with(DepartedUse::default);
        if departed.callers == 0 && departed.edges == 0 && departed.instances_folded == 0 {
            departed.first_ns = now_ns;
        }
        departed.instances_folded = departed.instances_folded.saturating_add(1);
        match taken.record.state {
            instance_input::InstanceLifecycle::Observed => {
                departed.instances_observed = departed.instances_observed.saturating_add(1);
            }
            instance_input::InstanceLifecycle::Uncertain => {
                departed.instances_uncertain = departed.instances_uncertain.saturating_add(1);
            }
            instance_input::InstanceLifecycle::Retired => {
                departed.instances_retired = departed.instances_retired.saturating_add(1);
            }
        }
        if taken.settled_live {
            departed.instances_settled_live = departed.instances_settled_live.saturating_add(1);
        }
        match taken.record.reason {
            Some(reason) => bump_count(&mut departed.instance_reasons, reason.label()),
            None => {
                departed.instance_null_reasons = departed.instance_null_reasons.saturating_add(1);
            }
        }
        min_opt(
            &mut departed.instance_first_min_ns,
            Some(taken.record.first_seen_ns),
        );
        max_opt(
            &mut departed.instance_last_max_ns,
            Some(taken.record.last_seen_ns),
        );
        let Some(semantic) = taken.semantic else {
            return;
        };
        departed.instance_api_returns = departed
            .instance_api_returns
            .saturating_add(semantic.api_returns.unwrap_or(0));
        if semantic.saturated {
            departed.instance_api_returns_saturated_rows = departed
                .instance_api_returns_saturated_rows
                .saturating_add(1);
        }
        departed.instance_historical_only_returns = departed
            .instance_historical_only_returns
            .saturating_add(semantic.historical_only_returns);
        if semantic.lossy {
            departed.instance_lossy_rows = departed.instance_lossy_rows.saturating_add(1);
        }
        for reason in &semantic.reasons {
            bump_count(&mut departed.instance_loss_reasons, reason.label());
        }
        // Labels and mechanisms fold from the same source: the
        // instance's live label joins the per-label distribution
        // beside the edge's own label, so a withheld edge with
        // observed children folds observed. Without this the
        // aggregate records withheld labels with observed mechanisms
        // from different sources. The unknown census reads the same
        // folded label, so the two can never drift (the label already
        // covers the double-load and unattributable latches).
        let label = instance_semantic_label(semantic.semantics.as_ref(), semantic.api_returns);
        bump_count(&mut departed.semantic_labels, label);
        if label != SEMANTIC_OBSERVED {
            departed.instance_semantic_unknown_edges =
                departed.instance_semantic_unknown_edges.saturating_add(1);
        }
        if let Some(reducer) = semantic.semantics {
            Self::fold_reducer(departed, &mut self.folded_mechs_global, reducer);
        }
    }

    pub(crate) fn departed_totals(&self) -> DepartedTotals {
        let mut totals = DepartedTotals {
            edges: 0,
            entries: 0,
            mech_overflow: 0,
            identities_dropped: 0,
            instances_folded: 0,
            has_claims: false,
        };
        for departed in self
            .modules
            .values()
            .filter_map(|module| module.departed_use.as_ref())
        {
            totals.edges = totals.edges.saturating_add(departed.edges);
            totals.entries = totals.entries.saturating_add(departed.entries);
            totals.mech_overflow = totals.mech_overflow.saturating_add(departed.mechs_overflow);
            totals.identities_dropped = totals
                .identities_dropped
                .saturating_add(departed.identities_dropped);
            totals.instances_folded = totals
                .instances_folded
                .saturating_add(departed.instances_folded);
            totals.has_claims = totals.has_claims || departed.has_claims;
        }
        totals
    }

    /// Name one folded caller in its module's bounded identity set,
    /// mirroring [`Self::insert_unbound_image`]: a known caller keeps
    /// its first row, a new caller past the per-module or run-wide
    /// bound saturates and counts as dropped instead of growing.
    pub(crate) fn insert_departed_identity(
        &mut self,
        module: ModuleId,
        identity: DepartedIdentity,
    ) {
        let module_record = self
            .modules
            .get_mut(&module)
            .expect("folded identity module retained");
        let departed = module_record
            .departed_use
            .get_or_insert_with(DepartedUse::default);
        departed.callers = departed.callers.saturating_add(1);
        if departed.identities.contains_key(&identity.caller) {
            return;
        }
        if departed.identities.len() < DEFAULT_MAX_UNBOUND_IMAGES_PER_MODULE
            && self.folded_identities_global < DEFAULT_MAX_UNBOUND_IMAGES_GLOBAL
        {
            departed.identities.insert(identity.caller, identity);
            self.folded_identities_global = self.folded_identities_global.saturating_add(1);
            return;
        }
        departed.identities_saturated = true;
        departed.identities_dropped = departed.identities_dropped.saturating_add(1);
    }

    /// Name one folded instance's join keys in its module's bounded
    /// map, mirroring [`Self::insert_departed_identity`]: a known
    /// instance keeps its first row, a new instance past the
    /// per-module or run-wide bound saturates and counts as dropped
    /// instead of growing.
    pub(crate) fn insert_folded_instance(
        &mut self,
        module: ModuleId,
        instance: RegistryInstanceId,
        caller: CallerId,
    ) {
        let module_record = self
            .modules
            .get_mut(&module)
            .expect("folded instance module retained");
        let departed = module_record
            .departed_use
            .get_or_insert_with(DepartedUse::default);
        if departed.folded_instances.contains_key(&instance) {
            return;
        }
        if departed.folded_instances.len() < MAX_FOLDED_INSTANCES_PER_MODULE
            && self.folded_instances_global < MAX_FOLDED_INSTANCES_GLOBAL
        {
            departed.folded_instances.insert(instance, caller);
            self.folded_instances_global = self.folded_instances_global.saturating_add(1);
            return;
        }
        departed.folded_instances_saturated = true;
        departed.folded_instances_dropped = departed.folded_instances_dropped.saturating_add(1);
    }

    /// One caller's edges: a range query over the `(caller, module)` key,
    /// so per-caller projection is O(log E + edges of the caller), never a
    /// scan of every edge (C1b: callers grow to every provider user).
    pub(crate) fn edges_of(&self, caller: CallerId) -> impl Iterator<Item = &EdgeRecord> {
        self.edges
            .range((caller, ModuleId(0))..=(caller, ModuleId(u32::MAX)))
            .map(|(_, edge)| edge)
    }

    pub(crate) fn gaps(&self) -> &[RegistryGap] {
        &self.gaps
    }

    /// Per-gap record counts, parallel to [`Self::gaps`]; each is >= 1.
    pub(crate) fn gap_repeats(&self) -> &[u64] {
        &self.gap_repeats
    }

    pub(crate) fn gaps_suppressed(&self) -> u64 {
        self.gaps_suppressed
    }

    /// Per-row verdict classes, parallel to [`Self::gaps`].
    pub(crate) fn gap_classes(&self) -> &[GapClass] {
        &self.gap_classes
    }

    /// Distinct typed notes dropped past the gap bound (no loss).
    pub(crate) fn notes_suppressed(&self) -> u64 {
        self.notes_suppressed
    }

    /// The enforced budgets (limits, occupancy, and loss counters render
    /// from these plus the table sizes).
    pub(crate) fn limits(&self) -> RegistryLimits {
        self.limits
    }

    // Registry-side caller occupancy; workload tests pin adapter/registry agreement.
    #[cfg(test)]
    pub(crate) fn caller_count(&self) -> usize {
        self.callers.len()
    }

    pub(crate) fn module_count(&self) -> usize {
        self.modules.len()
    }

    pub(crate) fn edge_count(&self) -> usize {
        self.edges.len()
    }

    /// Retained attach-endpoint census: the sum of admitted per-module
    /// endpoint counts. Only admitted modules with a count cost budget.
    pub(crate) fn endpoints_total(&self) -> usize {
        self.endpoints_total
    }

    /// Per-resource refusal counts. Exact even when gap retention
    /// overflows — loss counters are not gaps.
    pub(crate) fn callers_refused(&self) -> u64 {
        self.callers_refused
    }

    /// Late mapping notes refused for a retired caller incarnation
    /// (counted, never merged into a fresh caller row).
    pub(crate) fn retired_mapping_refusals(&self) -> u64 {
        self.retired_mapping_refusals
    }

    pub(crate) fn modules_refused(&self) -> u64 {
        self.modules_refused
    }

    pub(crate) fn edges_refused(&self) -> u64 {
        self.edges_refused
    }

    pub(crate) fn endpoints_refused(&self) -> u64 {
        self.endpoints_refused
    }

    /// Edges with materialized semantic state (the `semantic_state`
    /// budget occupancy). Zero while capture stays withheld.
    pub(crate) fn semantic_occupied(&self) -> usize {
        self.semantic_occupied
    }

    /// Edges whose semantic label reads unknown: withheld edges, tracked
    /// edges whose feed established no mechanism/operation claim, and
    /// latched same-file double-load edges (retained claims, unknown
    /// label). One predicate with the label, so census and label agree
    /// (DR-09). Run evidence: folded edges stay counted.
    pub(crate) fn semantic_unknown_edges(&self) -> usize {
        let live = self
            .edges
            .values()
            .filter(|edge| {
                edge.semantics
                    .as_ref()
                    .is_none_or(|state| state.label() != crate::semantics_edge::SEMANTIC_OBSERVED)
            })
            .count();
        self.modules
            .values()
            .filter_map(|module| module.departed_use.as_ref())
            .map(|departed| departed.semantic_unknown_edges as usize)
            .fold(live, usize::saturating_add)
    }

    /// Semantic keys refused past budget (the `semantic_state` loss
    /// counter — exact even when gap retention overflows).
    pub(crate) fn semantic_refused(&self) -> u64 {
        self.semantic_refused
    }

    /// Counter budget census: edges with observed entries (count or
    /// in-flight), and edges whose counter saturated at the cap.
    pub(crate) fn counter_census(&self) -> (usize, usize) {
        let mut observed = 0usize;
        let mut saturated = 0usize;
        for edge in self.edges.values() {
            if edge.entry_count > 0 || edge.entry_in_flight {
                observed = observed.saturating_add(1);
            }
            if edge.entry_saturated {
                saturated = saturated.saturating_add(1);
            }
        }
        // Run evidence, not a live census: folded edges stay observed.
        for departed in self
            .modules
            .values()
            .filter_map(|module| module.departed_use.as_ref())
        {
            observed = observed.saturating_add(departed.entries_observed as usize);
            saturated = saturated.saturating_add(departed.entries_saturated as usize);
        }
        (observed, saturated)
    }

    /// The edge's published usage coverage. Precedence: counted entries,
    /// then witnessed use, then a counting feed with no entries yet, then
    /// the watch (admitted modules only), then the uncovered reason.
    /// Positives come first, so loss or retirement never erases them.
    pub(crate) fn coverage(&self, edge: &EdgeRecord) -> UseCoverage {
        let coverage = &edge.coverage;
        if edge.entry_count > 0 {
            return UseCoverage::Counted {
                since_ns: coverage
                    .counted_since_ns
                    .or(edge.entry_first_seen_ns)
                    .unwrap_or(0),
                lossy: coverage.lossy,
                pid_exit: coverage.clean_exit,
            };
        }
        if let Some(first_ns) = coverage.witnessed_first_ns {
            return UseCoverage::Witnessed { first_ns };
        }
        if let Some(since_ns) = coverage.counted_since_ns {
            return UseCoverage::Counted {
                since_ns,
                lossy: coverage.lossy,
                pid_exit: coverage.clean_exit,
            };
        }
        let admitted = self
            .modules
            .get(&edge.module)
            .is_some_and(|module| module.admission == AdmissionState::Admitted);
        if !admitted {
            return UseCoverage::Unknown(UnknownReason::NotAdmitted);
        }
        match &coverage.watch {
            Watch::Watching { since_ns, until_ns } => UseCoverage::WatchedNoUse {
                since_ns: *since_ns,
                until_ns: *until_ns,
            },
            Watch::Unknown(reason) => UseCoverage::Unknown(reason.clone()),
            Watch::Unset => UseCoverage::Unknown(self.uncovered_reason.clone()),
        }
    }

    /// What the edge's entry columns mean, from its coverage. A positive
    /// count always reads as observed; a zero reads observed only under
    /// `WatchedNoUse` or a loss-free `Counted` feed.
    #[cfg_attr(not(test), allow(dead_code))] // Production presents through `entry_observation_for`.
    pub(crate) fn entry_observation(&self, edge: &EdgeRecord) -> EntryObservation {
        self.entry_observation_for(edge, &self.coverage(edge))
    }

    /// [`Self::entry_observation`] under an overlaid `coverage` (the
    /// pending-first-use presentation): the same rule, read from the
    /// presented coverage instead of the staged one.
    pub(crate) fn entry_observation_for(
        &self,
        edge: &EdgeRecord,
        coverage: &UseCoverage,
    ) -> EntryObservation {
        if edge.entry_count > 0 {
            return EntryObservation::Observed;
        }
        match coverage {
            UseCoverage::Counted { lossy: false, .. } | UseCoverage::WatchedNoUse { .. } => {
                EntryObservation::Observed
            }
            UseCoverage::Counted { lossy: true, .. } => EntryObservation::UnknownLossy,
            UseCoverage::Witnessed { .. } => EntryObservation::UnknownCountUnavailable,
            UseCoverage::Unknown(UnknownReason::NotAdmitted) => {
                EntryObservation::UnknownNotAdmitted
            }
            UseCoverage::Unknown(_) => EntryObservation::UnknownUnavailable,
        }
    }

    /// Recency answers "observed recently" from entry last-seen, not
    /// from any sticky bit: true when an entry was observed within
    /// `window_ns` of `now_ns`, or an entry is in flight. The dashboard
    /// display's predicate (the recorded signal is per-pass instead).
    /// Test-gated: unit tests pin the combined predicate; production
    /// splits it through [`Self::entry_recent_within`] plus the
    /// in-flight flag.
    #[cfg(test)]
    pub(crate) fn entry_active_within(
        &self,
        edge: &EdgeRecord,
        now_ns: u64,
        window_ns: u64,
    ) -> bool {
        edge.entry_in_flight || self.entry_recent_within(edge, now_ns, window_ns)
    }

    /// The last-seen half of [`Self::entry_active_within`]: true when an
    /// entry was observed within `window_ns` of `now_ns`, regardless of
    /// in-flight state. The presentation layer splits in-flight from
    /// recent for the dashboard activity column; both share this
    /// predicate, never two window implementations.
    pub(crate) fn entry_recent_within(
        &self,
        edge: &EdgeRecord,
        now_ns: u64,
        window_ns: u64,
    ) -> bool {
        edge.entry_last_seen_ns
            .is_some_and(|last| now_ns.saturating_sub(last) <= window_ns && last <= now_ns)
    }

    /// Stage one observed mapping. Unknown callers (never admitted) are
    /// refused outright — mappings never invent callers.
    pub(crate) fn note_mapping(
        &mut self,
        caller: CallerId,
        pid: u32,
        info: ModuleInfo,
        at_ns: u64,
    ) {
        self.staged.push(Mutation::NoteMapping {
            caller,
            pid,
            info,
            evidence: MappingEvidence::DeepScan,
            at_ns,
        });
    }

    /// Stage one mapping observed by exact maps identity (C1b): the same
    /// edge semantics as [`Self::note_mapping`], with the edge's evidence
    /// marked `maps_match`.
    pub(crate) fn note_maps_match(
        &mut self,
        caller: CallerId,
        pid: u32,
        info: ModuleInfo,
        at_ns: u64,
    ) {
        self.staged.push(Mutation::NoteMapping {
            caller,
            pid,
            info,
            evidence: MappingEvidence::MapsMatch,
            at_ns,
        });
    }

    /// Stage one observed entry batch. Counts come from observed entries
    /// only: BPF usage events or owned-harness scripted events. Fed by
    /// the privileged BPF lane; the scan lane stages no entries.
    #[allow(dead_code)] // Privileged BPF usage-feed seam; unit tests pin the semantics.
    pub(crate) fn observe_entries(
        &mut self,
        caller: CallerId,
        module: &ModuleKey,
        delta: u64,
        at_ns: u64,
    ) {
        self.staged.push(Mutation::ObserveEntries {
            caller,
            module: module.clone(),
            delta,
            at_ns,
        });
    }

    #[allow(dead_code)] // Privileged BPF usage-feed seam; unit tests pin the semantics.
    pub(crate) fn set_in_flight(&mut self, caller: CallerId, module: &ModuleKey, in_flight: bool) {
        self.staged.push(Mutation::SetInFlight {
            caller,
            module: module.clone(),
            in_flight,
        });
    }

    /// Stage one observed semantic call for an edge. The call's facts
    /// come from the existing trusted-slot mechanism path; the feed
    /// boundary copies them, never invents. Fed by the privileged
    /// semantic lane; the scan lane stages no semantic calls.
    ///
    /// D4-positive (an owned multi-mechanism workload through the real
    /// `p11scope inventory` binary showing observed mechanism/operation
    /// context) is EXPLICITLY OPEN: p11scope observes calls only via
    /// eBPF uprobes, which need privilege, so routing trusted events
    /// here belongs to the controller's privileged BPF capture lane
    /// (inventory uprobe activation under `attach::inventory`, decoded
    /// via `events::decode`) — not to this unprivileged scan lane.
    #[allow(dead_code)] // Privileged semantic-feed seam; unit tests pin the semantics.
    pub(crate) fn observe_semantic(
        &mut self,
        caller: CallerId,
        module: &ModuleKey,
        call: SemanticCall,
    ) {
        self.staged.push(Mutation::ObserveSemantic {
            caller,
            module: module.clone(),
            call,
        });
    }

    /// Stage one witnessed use of an edge (a native `CALLER_USE` row bound
    /// to this caller): positive, monotonic history with no count or
    /// recency. Accepted for retired callers — a row read after exit is
    /// still use — but never invents an edge.
    #[cfg_attr(not(test), allow(dead_code))] // Task 6 C4 binder.
    pub(crate) fn note_witness(&mut self, caller: CallerId, module: &ModuleKey, first_ns: u64) {
        self.staged.push(Mutation::NoteWitness {
            caller,
            module: module.clone(),
            first_ns,
        });
    }

    /// Stage one witness row the native binder bound to `caller`.
    /// `modules` are the admitted modules whose endpoint set holds the
    /// row's witness endpoint. The row witnesses `caller`'s edge only when
    /// exactly one of them has an edge to `caller`. With none and a single
    /// module, the use is that module's (`no_mapping_edge`, with a gap
    /// naming the caller: a witness never invents a mapping). Anything else
    /// is an `ambiguous shared endpoint` gap and witnesses nothing.
    pub(crate) fn note_bound_witness(
        &mut self,
        caller: CallerId,
        modules: Vec<ModuleKey>,
        first_ns: u64,
    ) {
        self.staged.push(Mutation::NoteBoundWitness {
            caller,
            modules,
            first_ns,
        });
    }

    /// Stage one witness row the native binder could not bind: positive
    /// module-level use, with the reason and a named gap, when `modules` is
    /// a single module; an `ambiguous shared endpoint` gap and no use when
    /// several modules share the endpoint. No tgid is recorded: the row's
    /// process is exactly what could not be identified. `entries` is the
    /// row's held entry count at drop; it folds into the single module's
    /// lower bound and is ignored for shared or unresolved rows.
    /// Test-direct staging (production always knows the image).
    #[cfg_attr(not(test), allow(dead_code))]
    pub(crate) fn note_unbound_witness(
        &mut self,
        modules: Vec<ModuleKey>,
        first_ns: u64,
        reason: UnboundReason,
        entries: u64,
    ) {
        self.note_unbound_witness_with_image(modules, first_ns, reason, entries, None);
    }

    /// Stage one unbound row with its unidentified image (slice 1):
    /// the image feeds the per-module and run-wide image sets on the
    /// committed single-module path, beside `rows`/`entries`.
    pub(crate) fn note_unbound_witness_with_image(
        &mut self,
        modules: Vec<ModuleKey>,
        first_ns: u64,
        reason: UnboundReason,
        entries: u64,
        image: Option<UnboundImage>,
    ) {
        self.staged.push(Mutation::NoteUnboundWitness {
            modules,
            first_ns,
            reason,
            entries,
            image,
        });
    }

    /// Stage one decided witness row whose endpoint resolved to no admitted
    /// module (the caller records the gap): counted, never shown.
    pub(crate) fn note_unresolved_witness(&mut self) {
        self.staged.push(Mutation::NoteUnresolvedWitness);
    }

    /// Stage R-C51-1 for `caller`'s edge on `module` (`None`: every edge
    /// of the caller): an unbound CALLER_USE row named its pid. The edge's
    /// watch (ongoing or frozen) reads unknown `use_before_admission`, and
    /// none starts again; positive history stays.
    pub(crate) fn note_use_before_admission(
        &mut self,
        caller: CallerId,
        module: Option<ModuleKey>,
    ) {
        self.staged.push(Mutation::NoteUseBeforeAdmission {
            caller,
            module,
            reason: UnknownReason::UseBeforeAdmission,
        });
    }

    /// The same sticky downgrade for a row that stayed unbound after
    /// the caller's admission because the caller exited before the row
    /// could be matched: the edge reads unknown
    /// `caller_exited_before_match`, never "before admission".
    pub(crate) fn note_caller_exited_before_match(
        &mut self,
        caller: CallerId,
        module: Option<ModuleKey>,
    ) {
        self.staged.push(Mutation::NoteUseBeforeAdmission {
            caller,
            module,
            reason: UnknownReason::CallerExitedBeforeMatch,
        });
    }

    /// The same sticky downgrade for a row lifecycle loss left unbound
    /// (R-C51-3): the edge reads unknown `loss` with `reason`.
    pub(crate) fn note_unbound_row_loss(
        &mut self,
        caller: CallerId,
        module: Option<ModuleKey>,
        reason: &str,
    ) {
        self.staged.push(Mutation::NoteUseBeforeAdmission {
            caller,
            module,
            reason: UnknownReason::Loss(reason.into()),
        });
    }

    /// Stage the native binder's census (the unbound-witness measurement).
    pub(crate) fn note_witness_census(&mut self, census: BindingCensus) {
        self.staged.push(Mutation::NoteWitnessCensus { census });
    }

    /// The published native binder census.
    pub(crate) fn witness_census(&self) -> &BindingCensus {
        &self.witness_census
    }

    /// Where the published decided witness rows went.
    pub(crate) fn witness_placement(&self) -> WitnessPlacement {
        self.witness_placement
    }

    /// Run-wide distinct unidentified caller images (slice 1): the
    /// published count — retained plus folded, exact, and a lower
    /// bound while [`Self::unidentified_images_saturated`].
    pub(crate) fn unidentified_images(&self) -> u64 {
        u64::try_from(self.unidentified_images.len())
            .unwrap_or(u64::MAX)
            .saturating_add(self.unidentified_folded_total)
    }

    /// The run-wide image set hit its bound. Sticky.
    pub(crate) fn unidentified_images_saturated(&self) -> bool {
        self.unidentified_images_saturated
    }

    /// Retained run-wide images, oldest first call first (Part C):
    /// the bounded recent sample (at most [`UNBOUND_RETAINED_MAX`]),
    /// never deduplicated. Complete while nothing folded and
    /// [`Self::unidentified_pids_dropped`] is zero; past the
    /// retention bound the oldest images live in the exact
    /// aggregates ([`Self::unidentified_exe_summary`]).
    /// Test-facing (retention twins pin it); production renders the
    /// merged summary.
    #[cfg_attr(not(test), allow(dead_code))]
    pub(crate) fn unidentified_pids(&self) -> Vec<UnboundPid> {
        let mut pids: Vec<UnboundPid> = self.unidentified_images.values().cloned().collect();
        pids.sort_by_key(|pid| (pid.first_call_ns, pid.pid_host));
        pids
    }

    /// Bounded merged run-wide exe summary for the presentation:
    /// folded buckets plus retained images grouped alike, domains
    /// merged — every collected image in exactly one group, ranked
    /// busiest first, with the counted overflow past the group
    /// bound. At most [`UNBOUND_FOLD_GROUPS_MAX`] groups: further
    /// merged groups join the overflow with their images and calls,
    /// so groups plus overflow always reconcile to
    /// [`Self::unidentified_images`].
    pub(crate) fn unidentified_exe_summary(&self) -> UnboundExeSummary {
        let mut merged: HashMap<UnboundExeGroupKey, UnboundExeGroup> = HashMap::new();
        for (key, bucket) in &self.unidentified_folded {
            merged
                .entry(key.group.clone())
                .or_insert_with(|| UnboundExeGroup::empty(key.group.clone(), bucket.exe.clone()))
                .merge(bucket);
        }
        for pid in self.unidentified_images.values() {
            let key = UnboundExeGroupKey::of(&pid.exe);
            merged
                .entry(key.clone())
                .or_insert_with(|| UnboundExeGroup::empty(key, pid.exe.clone()))
                .absorb(pid);
        }
        let mut groups: Vec<UnboundExeGroup> = merged.into_values().collect();
        groups.sort_by(|a, b| b.calls.cmp(&a.calls).then(a.first_ns.cmp(&b.first_ns)));
        // The global oldest sample comes first: every group's sample
        // holds its oldest images, so the union of samples holds the
        // global oldest — but only before the drain below drops quiet
        // groups (with their older pids) past the group bound.
        let mut oldest: Vec<UnboundPid> = groups
            .iter()
            .flat_map(|group| group.sample.iter().cloned())
            .collect();
        oldest.sort_by_key(|pid| (pid.first_call_ns, pid.pid_host));
        oldest.truncate(UNBOUND_FOLD_SAMPLE);
        let mut overflow_images = self.unidentified_fold_overflow_images;
        let mut overflow_calls = self.unidentified_fold_overflow_calls;
        if groups.len() > UNBOUND_FOLD_GROUPS_MAX {
            for group in groups.drain(UNBOUND_FOLD_GROUPS_MAX..) {
                overflow_images = overflow_images.saturating_add(group.images);
                overflow_calls = overflow_calls.saturating_add(group.calls);
            }
        }
        debug_assert!(
            groups.len() <= UNBOUND_FOLD_GROUPS_MAX,
            "the merged summary keeps the group bound"
        );
        UnboundExeSummary {
            groups,
            overflow_images,
            overflow_calls,
            oldest,
        }
    }

    /// Distinct images (with their host pids) the run-wide bound
    /// turned away, saturating. Sticky.
    pub(crate) fn unidentified_pids_dropped(&self) -> u64 {
        self.unidentified_pids_dropped
    }

    /// Stage one coverage note for an edge from its producer (the capture
    /// facade's attach receipts, the Detailed subset's counting feed).
    #[cfg_attr(not(test), allow(dead_code))] // Task 6 C3/C5/C6 producers.
    pub(crate) fn note_coverage(
        &mut self,
        caller: CallerId,
        module: &ModuleKey,
        note: CoverageNote,
    ) {
        self.staged.push(Mutation::NoteCoverage {
            caller,
            module: module.clone(),
            note,
        });
    }

    /// Stage one bound pair's absolute entry count: a saturating lower
    /// bound of entries on the module's attached endpoints since the
    /// pair's first record (`first_ns`), observed by the read at
    /// `last_ns` (pass resolution). Only a strict advance past the
    /// staged count moves the edge, so several reads per commit stay
    /// sound and recency never fakes activity. Like a witness, the
    /// count stages for retired callers (pre-exit history); unlike a
    /// witness it never invents an edge (one memoized gap). When
    /// `base` is nonzero, `count` is growth past that accounted base
    /// and accumulates onto the edge instead of installing absolute.
    pub(crate) fn note_counted_use(
        &mut self,
        caller: CallerId,
        module: &ModuleKey,
        count: u64,
        first_ns: u64,
        last_ns: u64,
        base: u64,
    ) {
        self.staged.push(Mutation::NoteCountedUse {
            caller,
            module: module.clone(),
            count,
            first_ns,
            last_ns,
            base,
        });
    }

    /// Stage one bound pair's entry count for publication-time
    /// placement (P3): the witness and the count resolve together at
    /// publication, against the mappings the publication commits —
    /// exactly one edged module takes both. A first-sight rejection
    /// (no edge, ambiguity) drops the count silently: the witness
    /// records the placement gaps, and a count never invents an edge.
    /// A re-resolved (`base` nonzero) rejection has no witness in this
    /// window, so the publication discloses under its own subject
    /// instead of dropping silently (F3-02); its placement accumulates
    /// by segment and windows its coverage from `since_ns` (the read
    /// that observed `base`). `pending_id` is the coordinator's opaque
    /// handle: the publication reports every pending count's placement
    /// through [`Self::take_pending_count_decisions`].
    #[allow(clippy::too_many_arguments)]
    pub(crate) fn note_pending_count(
        &mut self,
        pending_id: u64,
        caller: CallerId,
        modules: Vec<ModuleKey>,
        count: u64,
        first_ns: u64,
        last_ns: u64,
        since_ns: u64,
        base: u64,
    ) {
        self.staged.push(Mutation::NotePendingCount {
            pending_id,
            caller,
            modules,
            count,
            first_ns,
            last_ns,
            since_ns,
            base,
        });
    }

    /// Drains the last publication's pending-count placements, in apply
    /// order: one decision per staged pending count. The coordinator
    /// finalizes its pair targets from these (P3).
    pub(crate) fn take_pending_count_decisions(&mut self) -> Vec<PendingCountDecision> {
        std::mem::take(&mut self.pending_count_decisions)
    }

    /// Stage one global health regression (a native identity, pair, or
    /// usage evidence counter rose between `at_ns`, the last clean read,
    /// and `detected_ns`, the read that saw it). The failure cannot be
    /// localized, so every watch interval that reaches past `at_ns`
    /// demotes to `Unknown`; positives stand. A new interval may start
    /// only from `detected_ns` on. The regression itself is a gap.
    #[cfg_attr(not(test), allow(dead_code))] // Task 6 C5 health reads.
    pub(crate) fn note_health_regression(
        &mut self,
        reason: impl Into<Arc<str>>,
        at_ns: u64,
        detected_ns: u64,
    ) {
        self.staged.push(Mutation::NoteHealthRegression {
            subject: "usage coverage health regression",
            reason: reason.into(),
            at_ns,
            detected_ns,
            restartable: true,
        });
    }

    /// Stage the end of every watch: the producer stops. Each ongoing
    /// watch freezes as `since..at_ns` (`at_ns` is the last proven-clean
    /// instant); a watch with no clean instant after its start reads
    /// unknown; no watch starts afterwards.
    #[cfg_attr(not(test), allow(dead_code))] // Task 6 C5 stops native capture.
    pub(crate) fn note_watch_end(&mut self, reason: impl Into<Arc<str>>, at_ns: u64) {
        self.staged.push(Mutation::EndWatches {
            reason: reason.into(),
            at_ns,
        });
    }

    /// Stage one watch demotion that is not a health counter: the native
    /// capture lost system-scope lifecycle evidence (C5.2 D4).
    /// Same mechanics as `note_health_regression` (every watched edge,
    /// including one staged earlier in this batch, demotes sticky; later
    /// watches clamp to `at_ns`), under its own gap subject, whose text
    /// says no watch starts again: the producer stops watching for good.
    #[cfg_attr(not(test), allow(dead_code))] // Task 6 C5 forwards lifecycle loss.
    pub(crate) fn note_watch_demotion(
        &mut self,
        subject: &'static str,
        reason: impl Into<Arc<str>>,
        at_ns: u64,
    ) {
        self.staged.push(Mutation::NoteHealthRegression {
            subject,
            reason: reason.into(),
            at_ns,
            detected_ns: at_ns,
            restartable: false,
        });
    }

    /// Stage the pair-insert-failure demotion (C7 C4): some pair has use
    /// but no row, so every ongoing watch reads `uncounted` and no watch
    /// starts again in this capture (the coordinator withholds them).
    /// Positives and intervals frozen before `at_ns` stand. The caller
    /// stages this before the batch's health regression: demotions only
    /// touch ongoing watches, so the uncounted reason wins over the
    /// coincident loss demotion while both gaps stay recorded.
    pub(crate) fn note_pairs_uncounted(&mut self, reason: impl Into<Arc<str>>, at_ns: u64) {
        self.staged.push(Mutation::NotePairsUncounted {
            reason: reason.into(),
            at_ns,
        });
    }

    /// Stage one pass-wide semantic capture-loss boundary: every live
    /// operation on every semantically-tracked edge ends unknown with
    /// explicit accounting, and the loss itself is a gap — never
    /// silent completion, never silent loss.
    #[allow(dead_code)] // Privileged semantic-feed seam; unit tests pin the semantics.
    pub(crate) fn note_capture_loss(&mut self, reason: String) {
        self.staged.push(Mutation::NoteSemanticLoss { reason });
    }

    /// Stage one pass-wide count-refresh loss boundary: a refresh
    /// transport failure, or a refresh sweep that skipped a tracked row.
    /// Every counted column becomes a lower bound (`lossy`, never a
    /// quiet claim over the stale count), the observed counts stand, and
    /// the loss itself is a gap — never silent loss.
    pub(crate) fn note_refresh_loss(&mut self, reason: String) {
        self.staged.push(Mutation::NoteRefreshLoss { reason });
    }

    /// Stage one capture-unproven boundary: lifecycle evidence or scope
    /// custody was lost, so bound-pair growth stages nothing more
    /// (pending first-sight installs still land, now `lossy`) and every
    /// counted column is a lower bound (`lossy`). Observed counts
    /// stand; the lifecycle/custody gap discloses the cause, so this
    /// stages no second gap — never silent loss.
    pub(crate) fn note_counted_loss(&mut self) {
        self.staged.push(Mutation::NoteCountedLoss);
    }

    /// Stage one clean PID-target exit boundary: same staging as
    /// `note_counted_loss`, but the sole cause is the exit (no records
    /// dropped), so counted columns name it until a generic loss
    /// clears the claim.
    pub(crate) fn note_counted_pid_exit(&mut self) {
        self.staged.push(Mutation::NoteCountedPidExit);
    }

    /// Stage one caller retirement: the caller's edges end with the
    /// reason and its counts freeze. Evidence is retained.
    pub(crate) fn retire_caller(&mut self, caller: CallerId, reason: String, at_ns: u64) {
        self.staged.push(Mutation::RetireCaller {
            caller,
            reason,
            at_ns,
        });
    }

    /// Stage one module-absence observation: a pass over the live caller
    /// did not show the module. Only a complete scan ends the edge; an
    /// incomplete one marks it uncertain.
    pub(crate) fn note_module_absent(
        &mut self,
        caller: CallerId,
        module: ModuleId,
        complete_scan: bool,
        at_ns: u64,
    ) {
        self.staged.push(Mutation::NoteModuleAbsent {
            caller,
            module,
            complete_scan,
            at_ns,
        });
    }

    /// Stage one unscanned-member observation: the member was not scanned
    /// this pass (cap, loss), so its mapped edges become uncertain —
    /// neither confirmed nor refuted.
    pub(crate) fn note_member_unscanned(&mut self, caller: CallerId) {
        self.staged.push(Mutation::NoteMemberUnscanned { caller });
    }

    pub(crate) fn record_gap(&mut self, gap: RegistryGap) {
        let terminal = self.terminal_phase;
        self.staged.push(Mutation::RecordGap {
            gap,
            terminal,
            aggregate: false,
        });
    }

    /// Stage one typed non-loss row: it shares the gap bound and the
    /// run-wide dedupe, but renders as a note and never counts toward
    /// PARTIAL.
    pub(crate) fn record_note(&mut self, gap: RegistryGap, kind: NoteKind) {
        let terminal = self.terminal_phase;
        self.staged.push(Mutation::RecordNote {
            gap,
            kind,
            terminal,
        });
    }

    /// Stage one reclassification of a retained row (exact identity),
    /// applied in staging order after the rows staged before it.
    pub(crate) fn classify_gap(&mut self, gap: RegistryGap, class: GapClass) {
        self.staged.push(Mutation::ClassifyGap { gap, class });
    }

    /// Stage one terminal INFO aggregate (spec §17.4): the cut, a run
    /// total, or the deferred-fold disclosure. Aggregates carry
    /// explicit terminal retention — they retain from the dedicated
    /// [`TERMINAL_AGGREGATE_HEADROOM`] above the shared stop-time
    /// reserve even when staged before the phase flips (the retained
    /// cooperative lane stages its cut and Finish before
    /// `on_lane_stopped`), so other stop-time gaps can never suppress
    /// them; at most six stage per run.
    pub(crate) fn record_terminal_aggregate(&mut self, gap: RegistryGap) {
        self.staged.push(Mutation::RecordGap {
            gap,
            terminal: true,
            aggregate: true,
        });
    }

    /// Stage one drain's shed calls for an aggregated per-drain
    /// unrouted subject (`semantic calls unrouted` or `semantic
    /// calls unrouted from other callers`). Drains sharing
    /// (subject, bindings) sum into the accumulator at apply time
    /// (nothing retains mid-run); the settle disclosure retains
    /// one counted row per key. The row is lane-wide (caller,
    /// module, pid and budget are always none for these subjects).
    /// Totals and per-label counts saturate; the formatted reason
    /// keeps the exact single-drain template so oracles parsing
    /// `{total} calls shed without a route ({labels}) ...` read
    /// the sum.
    pub(crate) fn record_aggregated_unrouted(
        &mut self,
        subject: String,
        total: u64,
        labels: Vec<(String, u64)>,
        bindings: usize,
    ) {
        self.staged.push(Mutation::RecordAggregatedUnrouted {
            subject,
            total,
            labels,
            bindings,
        });
    }

    /// Stage one staging's holder-scan pool refusals for the
    /// lane-wide exhaustion aggregate: stagings sharing the condition
    /// sum into the accumulator at apply time (nothing retains
    /// mid-run); the settle disclosure retains one counted row,
    /// never one row per attempted total. The row keeps repeats 1
    /// (consumers multiply count by repeats, so a summed row must
    /// not count stagings there); the deferred-scan count and the
    /// largest attempted total ride the reason and the budget
    /// payload.
    pub(crate) fn record_aggregated_exhaustion(
        &mut self,
        deferrals: u64,
        max_attempted: u64,
        limit: u64,
    ) {
        self.staged.push(Mutation::RecordAggregatedExhaustion {
            deferrals,
            max_attempted,
            limit,
        });
    }

    /// Note one degraded-INFO-lane receipt: the first reported
    /// startup cause wins and downgraded endpoints sum into the
    /// lane pending state; the settle disclosure retains one row.
    /// Counts alone open the entry, so a count-only receipt never
    /// drops its count for want of a cause yet. Plain accumulator
    /// fields (no rows touched), so receipts note directly instead
    /// of staging.
    pub(crate) fn note_info_lane_receipt(&mut self, cause: Option<String>, downgraded: u64) {
        if self.info_lane_pending.is_none() && (cause.is_some() || downgraded > 0) {
            self.info_lane_pending = Some(InfoLanePending {
                cause: None,
                downgraded: 0,
            });
        }
        if let Some(pending) = self.info_lane_pending.as_mut() {
            if pending.cause.is_none() {
                pending.cause = cause;
            }
            pending.downgraded = pending.downgraded.saturating_add(downgraded);
        }
    }

    /// Typed pending-aggregate loss count for live presentation:
    /// accumulator entries awaiting settle disclosure (unrouted
    /// keys, the exhaustion condition, demoted keys, the INFO
    /// lane). Coverage reads this instead of waiting for rows, so
    /// a mid-run view with known-but-undisclosed loss reports
    /// partial without publishing a mutable gap identity.
    pub(crate) fn pending_aggregate_loss(&self) -> u64 {
        self.unrouted_aggregates.len() as u64
            + u64::from(self.exhaustion_aggregate.is_some())
            + self.demoted_placed_aggregates.len() as u64
            + u64::from(self.info_lane_pending.is_some())
    }

    /// Stage the settle disclosure: the ONE emitter for every
    /// aggregated gap (unrouted, exhaustion, demoted-placement,
    /// INFO lane). Applying it drains the accumulators and retains
    /// one immutable row per entry with its final count. Returns
    /// whether anything staged (callers commit only then; the
    /// budgeted retain can still suppress under a filled reserve,
    /// counted like any terminal row); a repeat finds empty
    /// accumulators and stages nothing.
    pub(crate) fn stage_settled_aggregates(&mut self) -> bool {
        if self.pending_aggregate_loss() == 0 {
            return false;
        }
        self.staged.push(Mutation::DiscloseSettledAggregates);
        true
    }

    /// Test-only: unrouted accumulator keys awaiting settle
    /// disclosure. Reconciliation twins add these to retained rows
    /// so mid-run sheds prove disclosed-or-pending without
    /// disturbing the accumulators.
    #[cfg(test)]
    pub(crate) fn unrouted_pending_entries_for_test(&self) -> usize {
        self.unrouted_aggregates.len()
    }

    /// Test-only fail-closed gate: every retained-row reader of
    /// aggregate unrouted sheds calls this before scanning rows. It
    /// panics while accumulators hold undisclosed counts, so an
    /// early (pre-settle) row read — presence or absence — fails
    /// loudly instead of silently seeing zero. Mid-run readers use
    /// explicit pending counts instead and never call this.
    #[cfg(test)]
    #[track_caller]
    pub(crate) fn assert_no_pending_unrouted_for_test(&self) {
        assert!(
            self.unrouted_pending_entries_for_test() == 0,
            "unsettled unrouted aggregates: settle before reading rows in tests"
        );
    }

    /// Test-only settled row view: every retained gap, panicking
    /// while unrouted accumulators hold undisclosed counts. Test
    /// oracles (exact presence/absence/population/no-change over
    /// retained rows) read through this, never raw [`Self::gaps`],
    /// so post-settle accumulation is caught at scan time rather
    /// than trusted from an earlier settle. Intentional mid-run
    /// diagnostics keep raw `gaps()` with an explicit pending
    /// account and a sweep allowlist entry naming why.
    #[cfg(test)]
    #[track_caller]
    pub(crate) fn settled_gaps_for_test(&self) -> &[RegistryGap] {
        self.assert_no_pending_unrouted_for_test();
        self.gaps()
    }

    /// Stage one stage's shed interests for an aggregated shed
    /// subject: stages sharing a (subject, class) key sum into one
    /// counted row at apply time, never one row per stage. `None`
    /// files the loss row (refusals); `Some(kind)` files the note row
    /// (stale interests). The row keeps repeats 1 (consumers multiply
    /// count by repeats, so a summed row must not count stagings
    /// there); the summed total rides the reason.
    pub(crate) fn record_aggregated_shed(
        &mut self,
        subject: String,
        total: u64,
        note: Option<NoteKind>,
    ) {
        let terminal = self.terminal_phase;
        self.staged.push(Mutation::RecordAggregatedShed {
            subject,
            total,
            note,
            terminal,
        });
    }

    /// Enter the terminal/stop-time phase: gaps staged from now on
    /// carry the terminal flag and may use the [`TERMINAL_GAP_RESERVE`]
    /// headroom above the bound. Idempotent; the lane enters it when
    /// stopping, before staging any terminal disclosure (stop request
    /// first; the lane stop re-enters for bare stops).
    pub(crate) fn enter_terminal_phase(&mut self) {
        self.terminal_phase = true;
    }

    /// Staged (subject, reason) gap pairs awaiting the next commit, in
    /// stage order. For twins whose disclosure cannot commit yet (an
    /// unfinished publication stands in front of it).
    #[cfg(test)]
    pub(crate) fn staged_scope_gaps_for_test(&self) -> Vec<(String, String)> {
        self.staged
            .iter()
            .filter_map(|staged| match staged {
                Mutation::RecordGap { gap, .. } => Some((gap.subject.clone(), gap.reason.clone())),
                _ => None,
            })
            .collect()
    }

    /// Staged gaps awaiting the next commit, in stage order, with their
    /// caller attribution: for twins that pin whom a disclosure names.
    #[cfg(test)]
    pub(crate) fn staged_gaps_for_test(&self) -> Vec<RegistryGap> {
        self.staged
            .iter()
            .filter_map(|staged| match staged {
                Mutation::RecordGap { gap, .. } => Some(gap.clone()),
                _ => None,
            })
            .collect()
    }

    /// Staged aggregated-shed filings awaiting the next commit, in
    /// stage order, as (subject, total, note-kind): for twins that pin
    /// what a disclosure stages before it applies.
    #[cfg(test)]
    pub(crate) fn staged_aggregated_shed_for_test(&self) -> Vec<(String, u64, Option<NoteKind>)> {
        self.staged
            .iter()
            .filter_map(|staged| match staged {
                Mutation::RecordAggregatedShed {
                    subject,
                    total,
                    note,
                    ..
                } => Some((subject.clone(), *total, *note)),
                _ => None,
            })
            .collect()
    }

    /// Staged mutation count awaiting the next commit: for twins that
    /// pin what a commit would apply at a phase boundary.
    #[cfg(test)]
    pub(crate) fn staged_len_for_test(&self) -> usize {
        self.staged.len()
    }

    /// Staged mutations that can reach `invalidate_instance` on the
    /// next commit (registration, call, loss, retirement and
    /// caller/module absence paths): the void-entry proof twins pin
    /// this at zero while a staged disposal pends. Conservative: some
    /// counted arms invalidate only on refusal sub-paths.
    #[cfg(test)]
    pub(crate) fn staged_instance_invalidations_for_test(&self) -> usize {
        self.staged
            .iter()
            .filter(|staged| {
                // Exhaustive: every `Mutation` arm names its verdict, so
                // a new variant fails to compile here until the twin's
                // conservative set is re-examined.
                match staged {
                    Mutation::NoteInstance(_)
                    | Mutation::ObserveInstanceSemantic(_)
                    | Mutation::InstanceSemanticLoss(_)
                    | Mutation::RetireInstance(_)
                    | Mutation::RetireCaller { .. }
                    | Mutation::NoteModuleAbsent { .. }
                    | Mutation::NoteMemberUnscanned { .. } => true,
                    Mutation::NoteMapping { .. }
                    | Mutation::ObserveEntries { .. }
                    | Mutation::SetInFlight { .. }
                    | Mutation::ObserveSemantic { .. }
                    | Mutation::NoteSemanticLoss { .. }
                    | Mutation::NoteRefreshLoss { .. }
                    | Mutation::NoteCountedLoss
                    | Mutation::NoteCountedPidExit
                    | Mutation::NoteWitness { .. }
                    | Mutation::NoteBoundWitness { .. }
                    | Mutation::NoteUnboundWitness { .. }
                    | Mutation::NoteUnresolvedWitness
                    | Mutation::NoteUseBeforeAdmission { .. }
                    | Mutation::NoteWitnessCensus { .. }
                    | Mutation::NoteCoverage { .. }
                    | Mutation::NoteCountedUse { .. }
                    | Mutation::NotePendingCount { .. }
                    | Mutation::NotePairsUncounted { .. }
                    | Mutation::NoteHealthRegression { .. }
                    | Mutation::EndWatches { .. }
                    | Mutation::RecordGap { .. }
                    | Mutation::RecordKeyedGap { .. }
                    | Mutation::RecordNote { .. }
                    | Mutation::ClassifyGap { .. }
                    | Mutation::RecordAggregatedUnrouted { .. }
                    | Mutation::RecordAggregatedExhaustion { .. }
                    | Mutation::DiscloseSettledAggregates
                    | Mutation::RecordAggregatedShed { .. } => false,
                }
            })
            .count()
    }

    /// Staged pending counts awaiting the next commit, in stage order,
    /// as (pending id, rebased count, base): for twins that pin what a
    /// refresh stages past a revived base.
    #[cfg(test)]
    pub(crate) fn staged_pending_counts_for_test(&self) -> Vec<(u64, u64, u64)> {
        self.staged
            .iter()
            .filter_map(|staged| match staged {
                Mutation::NotePendingCount {
                    pending_id,
                    count,
                    base,
                    ..
                } => Some((*pending_id, *count, *base)),
                _ => None,
            })
            .collect()
    }

    /// Stage one gap for the module `key` names, resolving the ID at
    /// publication (F3-04): `record_gap` resolves eagerly against the
    /// committed snapshot, which misses a first-discovered module whose
    /// mapping stages in this same publication (receipts process
    /// pre-commit — scan → extend → commit) and would report its gap
    /// run-wide. This resolves at apply, after the publication's
    /// mappings commit; a module that never commits stays unattributed
    /// (genuinely unclaimable).
    pub(crate) fn record_gap_for_key(
        &mut self,
        caller: Option<CallerId>,
        key: ModuleKey,
        pid: Option<u32>,
        subject: String,
        reason: String,
        budget: Option<BudgetRefusal>,
    ) {
        let terminal = self.terminal_phase;
        self.staged.push(Mutation::RecordKeyedGap {
            key,
            caller,
            pid,
            subject,
            reason,
            budget,
            terminal,
        });
    }

    /// Apply every staged mutation in order and publish the snapshot.
    /// Returns the number of applied mutations. Ledger-less: Joint
    /// feeds reduce S1Only-direct and key-use opens charge the
    /// fallback; tests use this for the no-ledger twin. Production
    /// commits borrow the capture owner's ledger instead.
    #[cfg_attr(not(test), allow(dead_code))]
    pub(crate) fn publish(&mut self) -> usize {
        self.publish_inner(None, None)
    }

    /// Publish with the shared H8 staging ledger (guarded H9 path):
    /// Joint feeds stage against it; `None` (plain [`publish`]) keeps
    /// every feed S1Only-direct. Production commits borrow the
    /// capture owner's ledger here.
    pub(crate) fn publish_with_ledger(
        &mut self,
        ledger: &mut crate::semantics_objects::journal::StagingLedger,
    ) -> usize {
        self.publish_inner(None, Some(ledger))
    }

    /// Publish with a count observer plus the capture owner's ledger:
    /// the diagnostics commit path. Joint feeds stage against the
    /// owner's ledger exactly like [`publish_with_ledger`].
    pub(crate) fn publish_with_count_observer(
        &mut self,
        observer: Option<&mut dyn FnMut(CountPublication)>,
        ledger: &mut crate::semantics_objects::journal::StagingLedger,
    ) -> usize {
        self.publish_inner(observer, Some(ledger))
    }

    pub(crate) fn publication_pending(&self) -> bool {
        self.joint_publication.is_some()
    }

    /// Check the actual original before any preparation/apply. The stamp only
    /// protects phase custody; H3/H9 still validate the original frame itself.
    pub(crate) fn validate_joint_publication(
        &self,
        frame: &IngestedJointQuantum,
        owner: &JointCaptureOwner,
        producers: &crate::attach::SessionDrainProducers,
    ) -> Result<()> {
        frame
            .validate_owner(owner, producers)
            .map_err(|reason| anyhow!("Joint publication original refused: {reason:?}"))?;
        if let Some(phase) = &self.joint_publication
            && (phase.identity != frame.identity()
                || phase
                    .frontier
                    .is_some_and(|frontier| frontier != frame.frontier())
                || phase.base_revision != self.facts_revision)
        {
            bail!("Joint publication must resume its exact original frame and revision");
        }
        Ok(())
    }

    pub(crate) fn begin_joint_publication(
        &mut self,
        raw: &RawJointQuantum,
        owner: &JointCaptureOwner,
        producers: &crate::attach::SessionDrainProducers,
    ) -> Result<()> {
        raw.validate_preparation(owner.adapter(), producers)
            .map_err(|reason| anyhow!("Joint preparation original refused: {reason:?}"))?;
        if self.joint_publication.is_some() {
            bail!("Joint publication is already retained");
        }
        let storage = self
            .semantic_resources
            .reserve(std::mem::size_of::<AppliedJointPublication>())
            .map_err(|reason| anyhow!("Joint publication storage refused: {reason:?}"))?;
        self.joint_publication = Some(AppliedJointPublication {
            identity: raw.h0_identity(),
            frontier: None,
            base_revision: self.facts_revision,
            physical_prefix_end: None,
            applied: None,
            targets_bound: false,
            _storage: storage,
        });
        Ok(())
    }

    pub(crate) fn validate_joint_preparation(&self, raw: &RawJointQuantum) -> Result<()> {
        let phase = self
            .joint_publication
            .as_ref()
            .ok_or_else(|| anyhow!("no original Joint preparation"))?;
        if phase.identity != raw.h0_identity()
            || phase.frontier.is_some()
            || phase.applied.is_some()
            || phase.base_revision != self.facts_revision
        {
            bail!("Joint preparation must retain its original raw allocation and base revision");
        }
        Ok(())
    }

    /// Freeze only the actual successful physical preparation. Retrying the
    /// same original may validate this boundary, but never extends it.
    pub(crate) fn freeze_joint_physical_prefix(&mut self, raw: &RawJointQuantum) -> Result<()> {
        self.validate_joint_preparation(raw)?;
        let phase = self
            .joint_publication
            .as_mut()
            .ok_or_else(|| anyhow!("no original Joint preparation"))?;
        if phase.targets_bound
            || phase
                .physical_prefix_end
                .is_some_and(|end| end > self.staged.len())
        {
            bail!("Joint physical inputs no longer retain their original prefix");
        }
        phase.physical_prefix_end.get_or_insert(self.staged.len());
        Ok(())
    }

    pub(crate) fn bind_joint_publication_frame(
        &mut self,
        frame: &IngestedJointQuantum,
        owner: &JointCaptureOwner,
        producers: &crate::attach::SessionDrainProducers,
    ) -> Result<()> {
        self.validate_joint_publication(frame, owner, producers)?;
        let phase = self
            .joint_publication
            .as_mut()
            .ok_or_else(|| anyhow!("Joint physical preparation has not run"))?;
        if phase.frontier.is_none() {
            phase.frontier = Some(frame.frontier());
        }
        Ok(())
    }

    /// Only an engine-tail failure before preparation/application can unwind
    /// this new phase. An applied phase always retains its original frame.
    pub(crate) fn cancel_unapplied_joint_publication(&mut self) {
        assert!(
            self.joint_publication
                .as_ref()
                .is_some_and(|phase| phase.applied.is_none())
        );
        self.joint_publication = None;
    }

    pub(crate) fn apply_joint_publication(
        &mut self,
        owner: &mut JointCaptureOwner,
        frame: &IngestedJointQuantum,
        producers: &crate::attach::SessionDrainProducers,
        observer: Option<&mut dyn FnMut(CountPublication)>,
    ) -> Result<usize> {
        self.validate_joint_publication(frame, owner, producers)?;
        if !self
            .joint_publication
            .as_ref()
            .is_some_and(|phase| phase.frontier == Some(frame.frontier()))
        {
            bail!("Joint inputs require their original bound frame before apply");
        }
        assert!(
            self.joint_publication
                .as_ref()
                .is_some_and(|phase| phase.applied.is_none())
        );
        let applied = self.apply_staged(observer, Some(owner.ledger_mut()));
        self.joint_publication
            .as_mut()
            .expect("retained original phase")
            .applied = Some(applied);
        Ok(applied)
    }

    pub(crate) fn joint_publication_applied(&self) -> bool {
        self.joint_publication
            .as_ref()
            .is_some_and(|phase| phase.applied.is_some())
    }

    pub(crate) fn joint_publication_targets_bound(&self) -> bool {
        self.joint_publication
            .as_ref()
            .expect("retained phase")
            .targets_bound
    }

    pub(crate) fn mark_joint_publication_targets_bound(&mut self) {
        self.joint_publication
            .as_mut()
            .expect("retained phase")
            .targets_bound = true;
    }

    /// Completion is supplied only by the actual frame finish, never callback
    /// words, a progress enum, a cut scalar or a second H3 take.
    pub(crate) fn finish_joint_publication(
        &mut self,
        owner: &mut JointCaptureOwner,
        disposed: &DisposedJointQuantum,
    ) -> Result<usize> {
        let phase = self
            .joint_publication
            .as_ref()
            .ok_or_else(|| anyhow!("no retained Joint publication"))?;
        if phase.identity != disposed.identity()
            || phase.frontier != Some(disposed.frontier())
            || phase.base_revision != self.facts_revision
            || !phase.targets_bound
        {
            bail!("Joint completion does not name the retained original publication");
        }
        let applied = phase
            .applied
            .ok_or_else(|| anyhow!("Joint inputs have not applied"))?;
        self.complete_publication(Some(owner.ledger_mut()));
        self.joint_publication = None;
        Ok(applied)
    }

    fn publish_inner(
        &mut self,
        observer: Option<&mut dyn FnMut(CountPublication)>,
        mut ledger: Option<&mut crate::semantics_objects::journal::StagingLedger>,
    ) -> usize {
        assert!(
            !self.publication_pending(),
            "an unfinished Joint publication retains its original frame"
        );
        let applied = self.apply_staged(observer, ledger.as_deref_mut());
        self.complete_publication(ledger);
        applied
    }

    fn apply_staged(
        &mut self,
        mut observer: Option<&mut dyn FnMut(CountPublication)>,
        mut ledger: Option<&mut crate::semantics_objects::journal::StagingLedger>,
    ) -> usize {
        // Return eligible shared charges before staging new calls:
        // an association ended without its ledger must not cause a
        // false capacity refusal at the next ledger contact.
        if let Some(ledger) = ledger.as_deref_mut() {
            self.flush_joint_releases(ledger);
        }
        self.validate_joint_grants_staged();
        let staged = std::mem::take(&mut self.staged);
        let applied = staged.len();
        // Per-pass activity starts quiet: advances below set it.
        for edge in self.edges.values_mut() {
            edge.entry_rose_since_previous_pass = false;
        }
        self.demoted_place_growth.clear();
        for (position, mutation) in staged.into_iter().enumerate() {
            let count = if observer.is_some() {
                match &mutation {
                    Mutation::NoteCountedUse {
                        caller,
                        module,
                        count,
                        base,
                        ..
                    } => Some(CountPublication {
                        caller: *caller,
                        module: self.module_id_for(module),
                        staged: *count,
                        base: *base,
                        edge_total: None,
                    }),
                    _ => None,
                }
            } else {
                None
            };
            match mutation {
                Mutation::NoteInstance(input) => {
                    self.apply_instance(input, Some(position), ledger.as_deref_mut())
                }
                other => self.apply(other, ledger.as_deref_mut()),
            }
            if let Some(mut count) = count {
                count.edge_total = count
                    .module
                    .and_then(|module| self.edge(count.caller, module))
                    .map(|edge| edge.entry_count);
                observer.as_mut().expect("enabled count observer")(count);
            }
        }
        // Retention follows every apply, on the plain and joint paths
        // alike: staged rows just landed in the live maps, so fold the
        // run-wide images past the bound before any reader runs.
        self.fold_unbound_retention();
        applied
    }

    fn complete_publication(
        &mut self,
        ledger: Option<&mut crate::semantics_objects::journal::StagingLedger>,
    ) {
        // Settle original payload/association releases only after all frame
        // consumers finish, even when this publication had no new effects.
        if let Some(ledger) = ledger {
            self.flush_joint_releases(ledger);
        }
        self.reconcile_initial_semantic_coverage();
        self.facts_revision = self.facts_revision.saturating_add(1);
        self.published_revision = self.facts_revision;
    }

    /// Disclose the initial observation interval after physical and semantic
    /// mutations join this publication, including a later physical reveal.
    /// Instance batch stamps are non-authority metadata: use before a stamp
    /// proves neither missing calls nor the actual start of semantic proof.
    /// Current receipts, reducers and physical counters remain untouched.
    fn reconcile_initial_semantic_coverage(&mut self) {
        let mut first_observed = BTreeMap::<(CallerId, ModuleId), u64>::new();
        for instance in self.instances() {
            first_observed
                .entry((instance.caller, instance.module))
                .and_modify(|first| *first = (*first).min(instance.first_seen_ns))
                .or_insert(instance.first_seen_ns);
        }
        // Retained instances bound this transient index; direct edge lookups
        // avoid scanning every edge for each registration or replacement.
        for ((caller, module), first_observed_ns) in first_observed {
            let Some(edge) = self.edge(caller, module) else {
                continue;
            };
            // Counted presentation can hide an earlier retained witness;
            // either positive history can precede this registration stamp.
            let physical_first_ns = edge
                .entry_first_seen_ns
                .filter(|_| edge.entry_count > 0)
                .into_iter()
                .chain(edge.coverage.witnessed_first_ns)
                .min();
            if !physical_first_ns.is_some_and(|first| first < first_observed_ns) {
                continue;
            }
            let gap = RegistryGap {
                caller: Some(caller),
                module: Some(module),
                pid: None,
                subject: "physical provider use preceded first observed semantic registration"
                    .into(),
                reason: instance_input::InstanceReason::BeforeSemanticBoundary
                    .label()
                    .into(),
                budget: None,
                units: None,
            };
            // Reconciliation is not a new occurrence each pass. Suppressed
            // identities retain the existing bounded fingerprint policy.
            if !self.gap_index.contains_key(&gap) {
                self.push_gap(gap);
            }
        }
    }

    /// Publish one gap generated while applying: it carries the live
    /// phase (staged gaps carry their flag captured at stage time).
    fn push_gap(&mut self, gap: RegistryGap) {
        let terminal = self.terminal_phase;
        self.push_gap_as(gap, terminal, false);
    }

    /// Publish one gap once per run. Identity is every published field
    /// (caller, module, pid, subject, reason, budget); gaps carry no
    /// time or pass-specific field, so none is excluded. A repeat of a
    /// retained gap bumps its `repeats` and consumes no `--max-gaps`
    /// budget; only a distinct gap past the bound is suppressed, and each
    /// distinct suppressed gap counts once. Suppressed gaps are
    /// remembered up to `MAX_SUPPRESSED_GAP_MEMORY` as 64-bit keyed-hash
    /// fingerprints of the identity fields (a collision, odds about
    /// 2^-40 at the bound, would under-count one gap); past that, a
    /// recurrence of an unremembered suppressed gap counts again (the
    /// counter then over-counts, never under-counts). In-run gaps keep
    /// the full `max_gaps` bound; terminal gaps (staged after
    /// `enter_terminal_phase`) may use [`TERMINAL_GAP_RESERVE`] headroom
    /// rows above it, so a per-drain flood can never crowd out the
    /// stop-time disclosures. Terminal INFO aggregates use a separate
    /// [`TERMINAL_AGGREGATE_HEADROOM`] count above the shared reserve,
    /// so either stage order preserves both budgets.
    fn push_gap_as(&mut self, gap: RegistryGap, terminal: bool, aggregate: bool) {
        self.push_gap_classified(gap, terminal, aggregate, GapClass::Loss);
    }

    /// [`Self::push_gap_as`] with the row's verdict class. A repeat
    /// re-raises the class: a loss recording of a row that resolved to a
    /// note (or a note recording of a cleared row) returns it to the
    /// incoming class, so a recurring condition is never hidden by an
    /// earlier resolution. A note never lowers a loss row. A distinct
    /// note past the bound counts in `notes_suppressed`, never in
    /// `gaps_suppressed`.
    fn push_gap_classified(
        &mut self,
        gap: RegistryGap,
        terminal: bool,
        aggregate: bool,
        class: GapClass,
    ) {
        if let Some(&index) = self.gap_index.get(&gap) {
            self.gap_repeats[index] = self.gap_repeats[index].saturating_add(1);
            let held = self.gap_classes[index];
            self.gap_classes[index] = match (held, class) {
                (_, GapClass::Loss) => GapClass::Loss,
                (GapClass::Cleared, note) => note,
                (held, _) => held,
            };
            return;
        }
        // Separate budgets: aggregates use only the dedicated
        // headroom count, ordinary rows use only the ordinary count
        // (total rows minus aggregates). Either stage order preserves
        // both: early aggregates never shrink the shared reserve, and
        // a filled shared reserve never shrinks the aggregate slots.
        let ordinary_retained = self
            .gaps
            .len()
            .saturating_sub(self.terminal_aggregate_retained);
        let retain = if aggregate && terminal {
            self.terminal_aggregate_retained < TERMINAL_AGGREGATE_HEADROOM
        } else if terminal {
            ordinary_retained < self.limits.max_gaps.saturating_add(TERMINAL_GAP_RESERVE)
        } else {
            ordinary_retained < self.limits.max_gaps
        };
        if !retain {
            let fingerprint = self.suppressed_hasher.hash_one(&gap);
            let is_loss = class == GapClass::Loss;
            if let Some(&was_loss) = self.suppressed_seen.get(&fingerprint) {
                debug_assert_eq!(
                    was_loss, is_loss,
                    "a gap identity suppressed as both a note and a loss counts in neither \
                     counter: {gap:?}"
                );
                return;
            }
            if is_loss {
                self.gaps_suppressed = self.gaps_suppressed.saturating_add(1);
            } else {
                self.notes_suppressed = self.notes_suppressed.saturating_add(1);
            }
            if self.suppressed_seen.len() < MAX_SUPPRESSED_GAP_MEMORY {
                self.suppressed_seen.insert(fingerprint, is_loss);
            }
            return;
        }
        self.gap_index.insert(gap.clone(), self.gaps.len());
        self.gaps.push(gap);
        self.gap_repeats.push(1);
        self.gap_classes.push(class);
        if aggregate && terminal {
            self.terminal_aggregate_retained = self.terminal_aggregate_retained.saturating_add(1);
        }
    }

    /// Merge one drain's shed calls into the (subject, bindings)
    /// aggregated row: sums totals and per-label counts, then
    /// retains or rewrites the one lane-wide row in place. The row
    /// keeps `repeats` 1 (consumers multiply count by repeats, so
    /// a summed row must not count drains there). A suppressed
    /// aggregate counts once per (subject, bindings), never once
    /// per merged drain.
    /// Sum one drain's shed calls into the (subject, bindings)
    /// unrouted accumulator. Nothing retains mid-run; the settle
    /// disclosure retains one immutable row per key.
    fn push_aggregated_unrouted(
        &mut self,
        subject: String,
        total: u64,
        labels: Vec<(String, u64)>,
        bindings: usize,
    ) {
        let aggregate = self
            .unrouted_aggregates
            .entry((subject, bindings))
            .or_insert_with(|| UnroutedAggregate {
                total: 0,
                labels: BTreeMap::new(),
            });
        aggregate.total = aggregate.total.saturating_add(total);
        for (label, count) in labels {
            let entry = aggregate.labels.entry(label).or_insert(0);
            *entry = entry.saturating_add(count);
        }
    }

    /// Sum one staging's pool refusals into the lane-wide
    /// exhaustion accumulator: sums deferred scans and keeps the
    /// largest attempted total and limit. Nothing retains
    /// mid-run; the settle disclosure retains one immutable row.
    fn push_aggregated_exhaustion(&mut self, deferrals: u64, max_attempted: u64, limit: u64) {
        let aggregate = self
            .exhaustion_aggregate
            .get_or_insert(ExhaustionAggregate {
                deferrals: 0,
                max_attempted: 0,
                limit: 0,
            });
        aggregate.deferrals = aggregate.deferrals.saturating_add(deferrals);
        aggregate.max_attempted = aggregate.max_attempted.max(max_attempted);
        aggregate.limit = aggregate.limit.max(limit);
    }

    /// THE emitter for every aggregated gap: drains the unrouted,
    /// exhaustion, demoted-placement and INFO-lane accumulators
    /// and retains one immutable row per entry with its final
    /// count, in fixed key order. Rows are terminal (stop-time
    /// reserve); the INFO row keeps the dedicated aggregate
    /// headroom it has always used. Draining makes a repeat
    /// disclosure a silent no-op.
    fn disclose_settled_aggregates(&mut self) {
        for ((subject, bindings), aggregate) in std::mem::take(&mut self.unrouted_aggregates) {
            let gap = RegistryGap {
                caller: None,
                module: None,
                pid: None,
                subject: subject.clone(),
                reason: aggregated_unrouted_reason(
                    &subject,
                    aggregate.total,
                    &aggregate.labels,
                    bindings,
                ),
                budget: None,
                units: None,
            };
            self.push_gap_as(gap, true, false);
        }
        if let Some(aggregate) = self.exhaustion_aggregate.take() {
            let gap = RegistryGap {
                caller: None,
                module: None,
                pid: None,
                subject: String::from(HOLDER_SCAN_POOL_EXHAUSTED_SUBJECT),
                reason: aggregated_exhaustion_reason(aggregate.deferrals, aggregate.max_attempted),
                budget: Some(BudgetRefusal {
                    resource: "holder_scan_units",
                    limit: aggregate.limit as usize,
                    requested: aggregate.max_attempted as usize,
                }),
                units: None,
            };
            self.push_gap_as(gap, true, false);
        }
        for ((key, subject), aggregate) in std::mem::take(&mut self.demoted_placed_aggregates) {
            let gap = RegistryGap {
                caller: None,
                module: aggregate.module,
                pid: None,
                subject: subject.to_string(),
                reason: with_key(
                    demoted_placed_reason(aggregate.placements),
                    aggregate.module,
                    &key,
                ),
                budget: None,
                units: None,
            };
            self.push_gap_as(gap, true, false);
        }
        if let Some(pending) = self.info_lane_pending.take() {
            // Counts alone open the entry, so a cause may never have
            // arrived: mark that narrow case explicitly rather than
            // dropping the counts or inventing a cause.
            let cause = pending.cause.as_deref().unwrap_or("cause not reported");
            let gap = RegistryGap {
                caller: None,
                module: None,
                pid: None,
                subject: String::from("provider info"),
                reason: format!(
                    "provider info unavailable: {cause}; {} info endpoint(s) kept usage entries only",
                    pending.downgraded
                ),
                budget: None,
                units: None,
            };
            self.push_gap_as(gap, true, true);
        }
    }

    /// Merge one stage's shed interests into the (subject, class)
    /// aggregated row: sums totals, then retains or rewrites the one
    /// lane-wide row in place. The row keeps `repeats` 1 (consumers
    /// multiply count by repeats, so a summed row must not count
    /// stagings there). A suppressed aggregate counts once per
    /// (subject, class), never once per merged filing, in its own
    /// counter (losses in `gaps_suppressed`, notes in
    /// `notes_suppressed`).
    fn push_aggregated_shed(
        &mut self,
        subject: String,
        total: u64,
        note: Option<NoteKind>,
        terminal: bool,
    ) {
        let key = (subject.clone(), note);
        let (reason, retained_index) = {
            let aggregate =
                self.shed_aggregates
                    .entry(key.clone())
                    .or_insert_with(|| ShedAggregate {
                        total: 0,
                        gap_index: None,
                    });
            aggregate.total = aggregate.total.saturating_add(total);
            let reason = aggregated_shed_reason(&subject, aggregate.total);
            (reason, aggregate.gap_index)
        };
        // A retained row rewrites in place (the dedupe key follows
        // the new reason); repeats stays 1.
        if let Some(index) = retained_index
            && let Some(retained) = self.gaps.get_mut(index)
            && retained.subject == subject
        {
            let old = std::mem::replace(&mut retained.reason, reason.clone());
            self.gap_index.remove(&RegistryGap {
                caller: None,
                module: None,
                pid: None,
                subject: subject.clone(),
                reason: old,
                budget: None,
                units: None,
            });
            self.gap_index.insert(
                RegistryGap {
                    caller: None,
                    module: None,
                    pid: None,
                    subject,
                    reason,
                    budget: None,
                    units: None,
                },
                index,
            );
            return;
        }
        // First landing (or a lost index): retain one row through
        // the budgeted path. An aggregate suppressed once stays
        // suppressed without recounting per merged filing.
        if self.suppressed_shed_aggregates.contains(&key) {
            return;
        }
        let gap = RegistryGap {
            caller: None,
            module: None,
            pid: None,
            subject: subject.clone(),
            reason,
            budget: None,
            units: None,
        };
        let before = self.gaps.len();
        let class = match note {
            Some(kind) => GapClass::Note(kind),
            None => GapClass::Loss,
        };
        self.push_gap_classified(gap.clone(), terminal, false, class);
        if let Some(&index) = self.gap_index.get(&gap) {
            if let Some(aggregate) = self.shed_aggregates.get_mut(&key) {
                aggregate.gap_index = Some(index);
            }
            debug_assert!(self.gaps.len() == before + 1 || self.gap_repeats[index] > 1);
        } else {
            // `push_gap` counted this distinct suppression; later
            // merges of the same aggregate return early above.
            self.suppressed_shed_aggregates.insert(key);
        }
    }

    fn apply(
        &mut self,
        mutation: Mutation,
        mut ledger: Option<&mut crate::semantics_objects::journal::StagingLedger>,
    ) {
        match mutation {
            Mutation::NoteInstance(input) => {
                self.apply_instance(input, None, ledger.as_deref_mut())
            }
            Mutation::ObserveInstanceSemantic(input) => {
                self.apply_instance_call(input, ledger.as_deref_mut())
            }
            Mutation::InstanceSemanticLoss(input) => {
                self.apply_instance_loss(input, ledger.as_deref_mut())
            }
            Mutation::RetireInstance(input) => {
                self.apply_instance_retirement(input, ledger.as_deref_mut())
            }
            Mutation::NoteMapping {
                caller,
                pid,
                info,
                evidence,
                at_ns,
            } => self.apply_mapping(caller, pid, info, evidence, at_ns),
            Mutation::ObserveEntries {
                caller,
                module,
                delta,
                at_ns,
            } => {
                let _ = self.apply_entries(caller, &module, delta, at_ns);
            }
            Mutation::SetInFlight {
                caller,
                module,
                in_flight,
            } => {
                if let Some(id) = self.modules_by_key.get(&module).copied()
                    && let Some(edge) = self.edges.get_mut(&(caller, id))
                {
                    edge.entry_in_flight = in_flight;
                }
            }
            Mutation::ObserveSemantic {
                caller,
                module,
                call,
            } => self.apply_semantic(caller, &module, &call),
            Mutation::NoteSemanticLoss { reason } => {
                // Generic loss: no counted column may claim an
                // exit-only cause, now or later.
                self.counted_generic_loss = true;
                self.counted_clean_exit = false;
                for edge in self.edges.values_mut() {
                    if let Some(state) = edge.semantics.as_mut() {
                        state.invalidate();
                    }
                    // Lost call records make every counted column a
                    // lower bound: a counted zero is no longer a fact.
                    if edge.coverage.counted_since_ns.is_some() || edge.entry_count > 0 {
                        edge.coverage.lossy = true;
                        edge.coverage.clean_exit = false;
                    }
                }
                self.push_gap(RegistryGap {
                    caller: None,
                    module: None,
                    pid: None,
                    subject: "semantic capture loss".into(),
                    reason,
                    budget: None,
                    units: None,
                });
            }
            Mutation::NoteRefreshLoss { reason } => {
                // Generic loss: no counted column may claim an
                // exit-only cause, now or later.
                self.counted_generic_loss = true;
                self.counted_clean_exit = false;
                for edge in self.edges.values_mut() {
                    // A failed or skipped count re-read leaves every
                    // counted column a lower bound: observed counts
                    // stand, quiet claims do not.
                    if edge.coverage.counted_since_ns.is_some() || edge.entry_count > 0 {
                        edge.coverage.lossy = true;
                        edge.coverage.clean_exit = false;
                    }
                }
                self.push_gap(RegistryGap {
                    caller: None,
                    module: None,
                    pid: None,
                    subject: "native count refresh loss".into(),
                    reason,
                    budget: None,
                    units: None,
                });
            }
            Mutation::NoteCountedLoss => {
                // Sticky for the capture: every later counted install
                // and `Counted` note honors it, including edges born
                // after the loss. Generic: no exit-only claim survives.
                self.counted_loss = true;
                self.counted_generic_loss = true;
                self.counted_clean_exit = false;
                for edge in self.edges.values_mut() {
                    // The capture scope went unproven: bound-pair growth
                    // stages nothing more (pending first-sight installs
                    // still land, now lossy), so every counted column
                    // is a lower bound. Observed counts stand; the
                    // lifecycle/custody gap discloses the cause.
                    if edge.coverage.counted_since_ns.is_some() || edge.entry_count > 0 {
                        edge.coverage.lossy = true;
                        edge.coverage.clean_exit = false;
                    }
                }
            }
            Mutation::NoteCountedPidExit => {
                // Sticky for the capture like `NoteCountedLoss`, with
                // the exit-only cause: honored only when no generic
                // loss of any kind came before (a later one still
                // clears it).
                if !self.counted_generic_loss && !self.counted_loss {
                    self.counted_clean_exit = true;
                }
                self.counted_loss = true;
                for edge in self.edges.values_mut() {
                    // The PID target exited cleanly: the count ran
                    // until the exit and is a lower bound. An edge
                    // already lossy keeps its earlier cause; a fresh
                    // edge names the exit.
                    if edge.coverage.counted_since_ns.is_some() || edge.entry_count > 0 {
                        if !edge.coverage.lossy {
                            edge.coverage.clean_exit = true;
                        }
                        edge.coverage.lossy = true;
                    }
                }
            }
            Mutation::NoteWitness {
                caller,
                module,
                first_ns,
            } => {
                if let Some(edge) = self.coverage_edge(caller, &module) {
                    let first = edge
                        .coverage
                        .witnessed_first_ns
                        .map_or(first_ns, |was| was.min(first_ns));
                    edge.coverage.witnessed_first_ns = Some(first);
                }
            }
            Mutation::NoteBoundWitness {
                caller,
                modules,
                first_ns,
            } => self.apply_bound_witness(caller, &modules, first_ns),
            Mutation::NoteUnboundWitness {
                modules,
                first_ns,
                reason,
                entries,
                image,
            } => match modules.as_slice() {
                [key] => {
                    self.apply_unbound_use(
                        key,
                        first_ns,
                        reason.code(),
                        reason.text(),
                        true,
                        entries,
                        image,
                    );
                }
                [] => self.witness_placement.unresolved += 1,
                shared => self.apply_shared_endpoint(shared, reason.text()),
            },
            Mutation::NoteUnresolvedWitness => self.witness_placement.unresolved += 1,
            Mutation::NoteUseBeforeAdmission {
                caller,
                module,
                reason,
            } => {
                // A key no module holds names no edge (`Some(None)`).
                let module = module.map(|key| self.modules_by_key.get(&key).copied());
                for ((_, id), edge) in self.edges.range_mut((caller, ModuleId(0))..) {
                    if edge.caller != caller {
                        break;
                    }
                    if module.is_some_and(|wanted| wanted != Some(*id)) {
                        continue;
                    }
                    edge.coverage.use_before_admission = true;
                    // A demotion's loss reason (a regression or lifecycle
                    // loss already made the watch unknown) stays: the
                    // flag alone keeps any watch from starting again.
                    if !(edge.coverage.demoted && matches!(edge.coverage.watch, Watch::Unknown(_)))
                    {
                        edge.coverage.demoted = true;
                        edge.coverage.watch = Watch::Unknown(reason.clone());
                    }
                }
            }
            Mutation::NoteWitnessCensus { census } => self.witness_census = census,
            Mutation::NoteCoverage {
                caller,
                module,
                note,
            } => self.apply_coverage(caller, &module, note),
            Mutation::NotePendingCount {
                pending_id,
                caller,
                modules,
                count,
                first_ns,
                last_ns,
                since_ns,
                base,
            } => self.apply_pending_count(
                pending_id, caller, &modules, count, first_ns, last_ns, since_ns, base,
            ),
            Mutation::NoteCountedUse {
                caller,
                module,
                count,
                first_ns,
                last_ns,
                base,
            } => {
                if base > 0 {
                    self.apply_demoted_use(caller, &module, count, first_ns, last_ns, base);
                } else {
                    self.apply_counted_install(caller, &module, count, first_ns, last_ns);
                }
            }
            Mutation::NotePairsUncounted { reason, at_ns } => {
                let mut demoted = 0usize;
                for edge in self.edges.values_mut() {
                    // An interval frozen before the evidence stands.
                    if matches!(edge.coverage.watch, Watch::Watching { until_ns, .. }
                        if until_ns.is_none_or(|until| until > at_ns))
                    {
                        edge.coverage.watch =
                            Watch::Unknown(UnknownReason::Uncounted(reason.clone()));
                        edge.coverage.demoted = true;
                        demoted += 1;
                    }
                }
                self.push_gap(RegistryGap {
                    caller: None,
                    module: None,
                    pid: None,
                    subject: PAIRS_UNCOUNTED_SUBJECT.into(),
                    reason: format!(
                        "{reason}; the failure cannot be localized to one pair, so {demoted} watched no-use {} read uncounted (no watch starts again in this capture)",
                        if demoted == 1 { "edge" } else { "edges" },
                    ),
                    budget: None,
                    units: None,
                });
            }
            Mutation::EndWatches { reason, at_ns } => {
                if self.watches_ended_ns.is_none() {
                    self.watches_ended_ns = Some(at_ns);
                    for edge in self.edges.values_mut() {
                        if let Watch::Watching {
                            since_ns,
                            until_ns: None,
                        } = edge.coverage.watch
                        {
                            edge.coverage.watch = if at_ns > since_ns {
                                Watch::Watching {
                                    since_ns,
                                    until_ns: Some(at_ns),
                                }
                            } else {
                                // No clean instant proved any of it.
                                edge.coverage.demoted = true;
                                Watch::Unknown(UnknownReason::Loss(reason.clone()))
                            };
                        }
                    }
                }
            }
            Mutation::NoteHealthRegression {
                subject,
                reason,
                at_ns,
                detected_ns,
                restartable,
            } => {
                let restart = detected_ns.max(at_ns);
                self.last_health_regression_ns = Some(
                    self.last_health_regression_ns
                        .map_or(restart, |last| last.max(restart)),
                );
                let mut demoted = 0usize;
                for edge in self.edges.values_mut() {
                    // An interval frozen before the drop window stands.
                    if matches!(edge.coverage.watch, Watch::Watching { until_ns, .. }
                        if until_ns.is_none_or(|until| until > at_ns))
                    {
                        edge.coverage.watch = Watch::Unknown(UnknownReason::Loss(reason.clone()));
                        edge.coverage.demoted = true;
                        demoted += 1;
                    }
                }
                self.push_gap(RegistryGap {
                    caller: None,
                    module: None,
                    pid: None,
                    subject: subject.into(),
                    reason: format!(
                        "{reason}; the failure cannot be localized, so {demoted} watched no-use {} demoted to unknown ({})",
                        if demoted == 1 { "edge was" } else { "edges were" },
                        if restartable {
                            "a new watch may start only from the detecting read on"
                        } else {
                            "no watch starts again in this capture"
                        }
                    ),
                    budget: None,
                    units: None,
                });
            }
            Mutation::RetireCaller {
                caller,
                reason,
                at_ns,
            } => self.apply_retire(caller, reason, at_ns, ledger.as_deref_mut()),
            Mutation::NoteModuleAbsent {
                caller,
                module,
                complete_scan,
                at_ns,
            } => self.apply_absent(caller, module, complete_scan, at_ns, ledger.as_deref_mut()),
            Mutation::NoteMemberUnscanned { caller } => {
                let mut modules = BTreeSet::new();
                for edge in self
                    .edges
                    .range_mut((caller, ModuleId(0))..=(caller, ModuleId(u32::MAX)))
                    .map(|(_, edge)| edge)
                    .filter(|edge| edge.mapping == MappingState::Mapped)
                {
                    edge.mapping = MappingState::Uncertain;
                    edge.mapping_reason = Some(
                        "member was not scanned this pass; the mapping is neither confirmed nor refuted"
                            .into(),
                    );
                    // Lifecycle evidence is missing: "right now"
                    // operation claims no longer have a proven edge
                    // beneath them, so they end unknown (C2).
                    if let Some(state) = edge.semantics.as_mut() {
                        state.invalidate();
                    }
                    modules.insert(edge.module);
                }
                for module in modules {
                    self.invalidate_physical_instances(
                        caller,
                        Some(module),
                        false,
                        ledger.as_deref_mut(),
                    );
                    self.recompute_module(module);
                }
            }
            Mutation::RecordGap {
                gap,
                terminal,
                aggregate,
            } => self.push_gap_as(gap, terminal, aggregate),
            Mutation::RecordNote {
                gap,
                kind,
                terminal,
            } => self.push_gap_classified(gap, terminal, false, GapClass::Note(kind)),
            Mutation::ClassifyGap { gap, class } => {
                if let Some(&index) = self.gap_index.get(&gap) {
                    self.gap_classes[index] = class;
                }
            }
            Mutation::RecordAggregatedUnrouted {
                subject,
                total,
                labels,
                bindings,
            } => self.push_aggregated_unrouted(subject, total, labels, bindings),
            Mutation::RecordAggregatedExhaustion {
                deferrals,
                max_attempted,
                limit,
            } => self.push_aggregated_exhaustion(deferrals, max_attempted, limit),
            Mutation::DiscloseSettledAggregates => self.disclose_settled_aggregates(),
            Mutation::RecordAggregatedShed {
                subject,
                total,
                note,
                terminal,
            } => self.push_aggregated_shed(subject, total, note, terminal),
            Mutation::RecordKeyedGap {
                key,
                caller,
                pid,
                subject,
                reason,
                budget,
                terminal,
            } => {
                let module = self.modules_by_key.get(&key).copied();
                self.push_gap_as(
                    RegistryGap {
                        caller,
                        module,
                        pid,
                        subject,
                        reason,
                        budget,
                        units: None,
                    },
                    terminal,
                    false,
                );
            }
        }
    }

    fn apply_mapping(
        &mut self,
        caller: CallerId,
        pid: u32,
        info: ModuleInfo,
        evidence: MappingEvidence,
        at_ns: u64,
    ) {
        if self.retired.contains(caller) {
            self.retired_mapping_refusals = self.retired_mapping_refusals.saturating_add(1);
            self.push_gap(RegistryGap {
                caller: Some(caller),
                module: None,
                pid: Some(pid),
                subject: "mapping for a retired caller".into(),
                reason:
                    "the caller incarnation retired; late mapping evidence was dropped, not merged"
                        .into(),
                budget: None,
                units: None,
            });
            return;
        }
        if !self.callers.contains(&caller) {
            if self.callers.len() >= self.limits.max_callers {
                self.callers_refused = self.callers_refused.saturating_add(1);
                let refusal = BudgetRefusal {
                    resource: "callers",
                    limit: self.limits.max_callers,
                    requested: self.callers.len() + 1,
                };
                self.push_gap(RegistryGap {
                    caller: Some(caller),
                    module: None,
                    pid: Some(pid),
                    subject: "caller capacity exhausted".into(),
                    reason: format!(
                        "the registry retains at most {} callers (requested caller {}); the mapping was dropped",
                        refusal.limit, refusal.requested,
                    ),
                    budget: Some(refusal),
                    units: None,
                });
                return;
            }
            self.callers.insert(caller);
        }
        if matches!(info.key, ModuleKey::Unidentified { .. }) {
            self.push_gap(RegistryGap {
                caller: Some(caller),
                module: self.modules_by_key.get(&info.key).copied(),
                pid: Some(pid),
                subject: "module identity uncertain".into(),
                reason: format!(
                    "no comparable file identity for {}; the edge is keyed by path and distinct objects sharing it would merge",
                    info.path
                ),
                budget: None,
                units: None,
            });
        }
        let module = match self.modules_by_key.get(&info.key).copied() {
            Some(id) => {
                let record = self.modules.get_mut(&id).expect("indexed module");
                record.paths.insert(info.path.clone());
                // Admission follows the attach set's authoritative verdict
                // (I2): a module the run's attach set admits after a first
                // refusal reads admitted, with the change kept as history
                // and a gap — an instrumented module never reads refused.
                self.follow_admission(id, caller, pid, &info, at_ns);
                id
            }
            None => {
                if self.modules.len() >= self.limits.max_modules {
                    self.modules_refused = self.modules_refused.saturating_add(1);
                    let refusal = BudgetRefusal {
                        resource: "modules",
                        limit: self.limits.max_modules,
                        requested: self.modules.len() + 1,
                    };
                    self.push_gap(RegistryGap {
                        caller: Some(caller),
                        module: None,
                        pid: Some(pid),
                        subject: "module capacity exhausted".into(),
                        reason: format!(
                            "the registry retains at most {} modules (requested module {}); the mapping was dropped",
                            refusal.limit, refusal.requested,
                        ),
                        budget: Some(refusal),
                        units: None,
                    });
                    return;
                }
                // The endpoint census charges only admitted modules with a
                // count. Over budget, the new module is refused with a
                // named gap; retained modules and their edges are untouched.
                let cost = match info.admission {
                    AdmissionState::Admitted => info.admission_endpoints.unwrap_or(0),
                    AdmissionState::Refused | AdmissionState::Unresolved => 0,
                };
                if self.endpoints_total.saturating_add(cost) > self.limits.max_endpoints {
                    self.endpoints_refused = self.endpoints_refused.saturating_add(1);
                    let refusal = BudgetRefusal {
                        resource: "endpoints",
                        limit: self.limits.max_endpoints,
                        requested: self.endpoints_total.saturating_add(cost),
                    };
                    self.push_gap(RegistryGap {
                        caller: Some(caller),
                        module: None,
                        pid: Some(pid),
                        subject: "endpoint budget exhausted".into(),
                        reason: format!(
                            "the registry retains at most {} attach endpoints (requested {}); the mapping was dropped",
                            refusal.limit, refusal.requested,
                        ),
                        budget: Some(refusal),
                        units: None,
                    });
                    return;
                }
                let id = ModuleId(self.next_module);
                self.next_module = self.next_module.saturating_add(1);
                let mut paths = BTreeSet::new();
                paths.insert(info.path.clone());
                self.endpoints_total = self.endpoints_total.saturating_add(cost);
                self.modules.insert(
                    id,
                    ModuleRecord {
                        id,
                        key: info.key.clone(),
                        paths,
                        build_id: info.build_id.clone(),
                        identity_source: info.identity_source.clone(),
                        admission: info.admission,
                        admission_class: info.admission_class.clone(),
                        admission_endpoints: info.admission_endpoints,
                        admission_reasons: info.admission_reasons.clone(),
                        admission_history: Vec::new(),
                        lifecycle: ModuleLifecycle::Mapped,
                        unloaded_observed: false,
                        unbound_use: None,
                        departed_use: None,
                    },
                );
                self.modules_by_key.insert(info.key.clone(), id);
                id
            }
        };
        match self.edges.get_mut(&(caller, module)) {
            Some(edge) => {
                if edge.mapping != MappingState::Mapped {
                    edge.mapping = MappingState::Mapped;
                    edge.mapping_reason = None;
                }
                edge.mapping_evidence = evidence;
                edge.mapping_last_seen_ns = at_ns;
            }
            None => {
                if self.edges.len() >= self.limits.max_edges {
                    self.edges_refused = self.edges_refused.saturating_add(1);
                    let refusal = BudgetRefusal {
                        resource: "edges",
                        limit: self.limits.max_edges,
                        requested: self.edges.len() + 1,
                    };
                    self.push_gap(RegistryGap {
                        caller: Some(caller),
                        module: Some(module),
                        pid: Some(pid),
                        subject: "edge capacity exhausted".into(),
                        reason: format!(
                            "the registry retains at most {} edges (requested edge {}); the mapping was dropped",
                            refusal.limit, refusal.requested,
                        ),
                        budget: Some(refusal),
                        units: None,
                    });
                    return;
                }
                self.edges.insert(
                    (caller, module),
                    EdgeRecord {
                        caller,
                        module,
                        mapping: MappingState::Mapped,
                        mapping_reason: None,
                        mapping_evidence: evidence,
                        mapping_first_seen_ns: at_ns,
                        mapping_last_seen_ns: at_ns,
                        mapping_interruptions: 0,
                        entry_count: 0,
                        entry_saturated: false,
                        entry_first_seen_ns: None,
                        entry_last_seen_ns: None,
                        entry_in_flight: false,
                        entry_rose_since_previous_pass: false,
                        semantics: None,
                        double_loaded: false,
                        coverage: EdgeCoverage::default(),
                    },
                );
            }
        }
        // A reload returns the module to mapped; the unload history stays.
        if let Some(record) = self.modules.get_mut(&module) {
            record.lifecycle = ModuleLifecycle::Mapped;
        }
        self.apply_double_load(caller, module, pid, info.double_loaded);
    }

    /// Same-file double-load evidence (F7b/F7c): the mapping note's
    /// scan evidence shows this object loaded twice in the caller's
    /// process. The merged edge stands (one key, one module — the
    /// `dlopen` shape stays correct), but its semantics fail closed:
    /// live operations end unknown, the latch forces the label
    /// unknown from detection on (retained counters stand as
    /// history), and every later call voids at the gate — until a
    /// later note shows one load again. The named gap fires on the
    /// false→true transition only, so a steady double-load never
    /// spams the gap retention.
    fn apply_double_load(
        &mut self,
        caller: CallerId,
        module: ModuleId,
        pid: u32,
        double_loaded: bool,
    ) {
        let Some(edge) = self.edges.get_mut(&(caller, module)) else {
            return;
        };
        if !double_loaded {
            edge.double_loaded = false;
            if let Some(state) = edge.semantics.as_mut() {
                state.clear_double_load();
            }
            return;
        }
        if edge.double_loaded {
            return;
        }
        edge.double_loaded = true;
        if let Some(state) = edge.semantics.as_mut() {
            state.mark_double_load();
        }
        let gap = RegistryGap {
            caller: Some(caller),
            module: Some(module),
            pid: Some(pid),
            subject: "same-file double-load detected".into(),
            reason: "this object is mapped twice with duplicate executable file offsets; observed calls cannot attribute to one instance and establish no claim"
                .into(),
            budget: None,
            units: None,
        };
        self.push_gap(gap);
    }

    /// One bound row's publication-time placement (P3): the caller
    /// edge its witness and count take together, from the same committed
    /// state — exactly one edged module, or the rejection the witness
    /// records. Both [`Self::apply_bound_witness`] and
    /// [`Self::apply_pending_count`] decide through this one function, so
    /// a count lands exactly where its witness did, or drops exactly
    /// where its witness went module-level.
    fn place_bound_row(&self, caller: CallerId, modules: &[ModuleKey]) -> RowPlacement {
        let edged: Vec<(&ModuleKey, ModuleId)> = modules
            .iter()
            .filter_map(|key| {
                self.modules_by_key
                    .get(key)
                    .copied()
                    .filter(|id| self.edges.contains_key(&(caller, *id)))
                    .map(|id| (key, id))
            })
            .collect();
        match (edged.as_slice(), modules) {
            ([(key, id)], _) => RowPlacement::Edge {
                key: (*key).clone(),
                id: *id,
            },
            ([], [key]) => RowPlacement::NoMapping { key: key.clone() },
            ([], []) => RowPlacement::Unresolved,
            _ => RowPlacement::Shared,
        }
    }

    /// The edge a coverage note names, or `None` with a gap: coverage
    /// notes never invent edges. Retired callers stay addressable —
    /// positive history survives retirement.
    fn apply_bound_witness(&mut self, caller: CallerId, modules: &[ModuleKey], first_ns: u64) {
        match self.place_bound_row(caller, modules) {
            RowPlacement::Edge { id, .. } => {
                let edge = self.edges.get_mut(&(caller, id)).expect("edged");
                let first = edge
                    .coverage
                    .witnessed_first_ns
                    .map_or(first_ns, |was| was.min(first_ns));
                edge.coverage.witnessed_first_ns = Some(first);
                self.witness_placement.edge += 1;
            }
            RowPlacement::NoMapping { key } => {
                // The caller is identified; only its mapping is missing.
                let id = self.modules_by_key.get(&key).copied();
                self.push_coverage_gap(
                    caller,
                    &key,
                    id,
                    WITNESS_WITHOUT_MAPPING,
                    format!(
                        "{} has no mapping edge to this module: the witnessed use stays \
                         module-level; a witness never invents a mapping",
                        caller.label()
                    ),
                );
                self.apply_unbound_use(
                    &key,
                    first_ns,
                    NO_MAPPING_EDGE,
                    "the bound caller has no mapping edge to the module",
                    false,
                    // Bound rows keep their counts in the pending-count
                    // pipeline; only unbound rows fold here.
                    0,
                    // The caller is known: never an unidentified image.
                    None,
                );
            }
            RowPlacement::Unresolved => self.witness_placement.unresolved += 1,
            RowPlacement::Shared => {
                self.apply_shared_endpoint(modules, "bound to a caller incarnation");
            }
        }
    }

    /// One pending count's publication: placement comes from
    /// [`Self::place_bound_row`] — the same decision its witness took —
    /// and admission mirrors the coordinator's `stage_pair_count` (only
    /// admitted modules count). On placement the count and its `Counted`
    /// coverage apply exactly as if staged placed — a demoted count
    /// accumulates its growth onto the edge (round 4, re-place); a
    /// first-sight rejection drops silently (the witness records the
    /// placement gaps, and no gap is owed twice), while a demoted
    /// rejection discloses under its own subject instead (F3-02). Every
    /// outcome is reported through [`Self::take_pending_count_decisions`].
    #[allow(clippy::too_many_arguments)]
    fn apply_pending_count(
        &mut self,
        pending_id: u64,
        caller: CallerId,
        modules: &[ModuleKey],
        count: u64,
        first_ns: u64,
        last_ns: u64,
        since_ns: u64,
        base: u64,
    ) {
        let outcome = match self.place_bound_row(caller, modules) {
            RowPlacement::Edge { key, .. } => {
                let admitted = self
                    .modules_by_key
                    .get(&key)
                    .and_then(|id| self.modules.get(id))
                    .is_some_and(|record| record.admission == AdmissionState::Admitted);
                if !admitted {
                    PendingCountOutcome::Unadmitted { module: key }
                } else {
                    self.apply(
                        Mutation::NoteCountedUse {
                            caller,
                            module: key.clone(),
                            count,
                            first_ns,
                            last_ns,
                            base,
                        },
                        None,
                    );
                    self.apply(
                        Mutation::NoteCoverage {
                            caller,
                            module: key.clone(),
                            note: CoverageNote::Counted { since_ns },
                        },
                        None,
                    );
                    PendingCountOutcome::Placed { module: key }
                }
            }
            RowPlacement::NoMapping { .. } | RowPlacement::Unresolved => {
                PendingCountOutcome::Rejected {
                    reason: PendingRejection::NoEdge,
                }
            }
            RowPlacement::Shared => PendingCountOutcome::Rejected {
                reason: PendingRejection::Ambiguous,
            },
        };
        if base > 0
            && let PendingCountOutcome::Rejected { reason } = &outcome
        {
            self.disclose_demoted_rejection(caller, modules, count, *reason);
        }
        self.pending_count_decisions.push(PendingCountDecision {
            pending_id,
            outcome,
        });
    }

    /// One demoted count's rejection disclosure (F3-02): the pair's
    /// witness resolved cleanly when the pair was sole-owned, so no
    /// witness in this window records the placement — the count records
    /// its own disclosure gaps, naming the unattributed growth, so a
    /// rejected demoted count never finalizes silently. The disclosure
    /// is gap-only: the rejected count has no witness row, so it must
    /// never account a witness placement or invent a module-level use
    /// row (round 4, census). Every arm pushes direct under its own
    /// subject, memoized nowhere: count disclosures share no memo
    /// bucket with witness gaps in either direction, and repeat
    /// rejections each disclose (identical repeats fold into the gap's
    /// repeat count; distinct ones stand on their own, bounded by the
    /// gap retention bound like every other gap). Ambiguity takes one
    /// gap per sharer; a single unedged candidate records a
    /// caller-scoped gap naming the missing edge; no candidate at all
    /// reports caller-wide (the endpoint left the attach set entirely).
    fn disclose_demoted_rejection(
        &mut self,
        caller: CallerId,
        modules: &[ModuleKey],
        count: u64,
        reason: PendingRejection,
    ) {
        match (reason, modules) {
            (PendingRejection::Ambiguous, _) => {
                for key in modules {
                    let id = self.modules_by_key.get(key).copied();
                    self.push_gap(RegistryGap {
                        caller: None,
                        module: id,
                        pid: None,
                        subject: DEMOTED_COUNT_REJECTED.into(),
                        reason: with_key(
                            format!(
                                "a native witness endpoint is shared by {} admitted modules \
                                 (re-resolved with {count} unattributed calls after sharing appeared): \
                                 which module was used is ambiguous, so no edge and no module-level use \
                                 is recorded",
                                modules.len()
                            ),
                            id,
                            key,
                        ),
                        budget: None,
                        units: None,
                    });
                }
            }
            (PendingRejection::NoEdge, [key]) => {
                let id = self.modules_by_key.get(key).copied();
                self.push_gap(RegistryGap {
                    caller: Some(caller),
                    module: id,
                    pid: None,
                    subject: DEMOTED_COUNT_REJECTED.into(),
                    reason: with_key(
                        format!(
                            "{} has no mapping edge to this module: the re-resolved count ({count} calls) \
                             names no carrier, so no edge and no module-level use is recorded; a count never \
                             invents a mapping",
                            caller.label()
                        ),
                        id,
                        key,
                    ),
                    budget: None,
                    units: None,
                });
            }
            (PendingRejection::NoEdge, []) => {
                self.push_gap(RegistryGap {
                    caller: Some(caller),
                    module: None,
                    pid: None,
                    subject: DEMOTED_COUNT_REJECTED.into(),
                    reason: format!(
                        "the pair re-resolved after its endpoint left the attach set ({count} calls): no module \
                         can carry them, so no edge and no module-level use is recorded; history stands on the \
                         stale edge"
                    ),
                    budget: None,
                    units: None,
                });
            }
            // Multi-candidate placements reject ambiguous, never NoEdge.
            (PendingRejection::NoEdge, _) => {}
        }
    }

    /// A retirement boundary is uncertainty, never a witness or a count.
    /// The coordinator supplies disjoint absolute ranges through its watermark.
    pub(crate) fn note_retirement_count_gap(&mut self, caller: CallerId, base: u64, absolute: u64) {
        if absolute <= base {
            return;
        }
        self.record_gap(RegistryGap {
            caller: Some(caller), module: None, pid: None,
            subject: DEMOTED_COUNT_REJECTED.into(),
            reason: format!("the current physical owner is not proven for absolute count range ({base}, {absolute}] ({} unattributed calls); historical counts remain and no witness or module-level use is recorded", absolute - base),
            budget: None,
            units: None,
        });
    }

    /// A revival past a counted fold is uncertainty, never a witness
    /// or a count: the folded base lives only in the class
    /// aggregate, so the current absolute cannot rebase past it.
    pub(crate) fn note_fold_revival_count_gap(
        &mut self,
        caller: CallerId,
        base: u64,
        absolute: u64,
    ) {
        if absolute <= base {
            return;
        }
        self.record_gap(RegistryGap {
            caller: Some(caller), module: None, pid: None,
            subject: REVIVED_FOLDED_COUNT.into(),
            reason: format!("the pair revived past a counted fold for absolute count range ({base}, {absolute}] ({} unattributed calls); the folded base stays in the class aggregate and no pre-revival use is recorded", absolute - base),
            budget: None,
            units: None,
        });
    }

    /// One row whose endpoint several admitted modules share, with no
    /// single module (or single caller edge) to carry it: a gap per module,
    /// no edge, no module-level use.
    fn apply_shared_endpoint(&mut self, modules: &[ModuleKey], text: &str) {
        self.witness_placement.ambiguous += 1;
        for key in modules {
            let id = self.modules_by_key.get(key).copied();
            self.push_witness_gap(
                key,
                id,
                WITNESS_SHARED_ENDPOINT,
                format!(
                    "a native witness endpoint is shared by {} admitted modules ({text}): \
                     which module was used is ambiguous, so no edge and no module-level use \
                     is recorded",
                    modules.len()
                ),
            );
        }
    }

    /// One row of module-level use. `unidentified`: the row's caller image
    /// is unknown (a binder reason), so the module gets the
    /// unidentified-caller gap; a `no_mapping_edge` row's caller is known
    /// and its gap names the caller instead. `image` feeds the
    /// per-module and run-wide slice-1 sets on this committed path only
    /// (shared, unresolved and `no_mapping_edge` rows never insert).
    #[allow(clippy::too_many_arguments)] // The image joins the existing explicit apply seam; bundling would churn both call sites for no gain.
    fn apply_unbound_use(
        &mut self,
        key: &ModuleKey,
        first_ns: u64,
        code: &'static str,
        text: &str,
        unidentified: bool,
        entries: u64,
        image: Option<UnboundImage>,
    ) {
        let Some(id) = self.modules_by_key.get(key).copied() else {
            self.witness_placement.unresolved += 1;
            self.push_witness_gap(
                key,
                None,
                WITNESS_UNKNOWN_MODULE,
                format!(
                    "a native witness names a module no mapping note registered ({text}); \
                     the use cannot be shown"
                ),
            );
            return;
        };
        self.witness_placement.module += 1;
        let limits = self.unbound_image_limits;
        let module_refresh: bool;
        {
            let module = self.modules.get_mut(&id).expect("indexed module");
            let unbound = module.unbound_use.get_or_insert(UnboundUse {
                first_ns,
                rows: 0,
                reasons: BTreeMap::new(),
                entries: 0,
                images: HashMap::new(),
                images_saturated: false,
                pids_dropped: 0,
            });
            unbound.first_ns = unbound.first_ns.min(first_ns);
            unbound.rows = unbound.rows.saturating_add(1);
            unbound.entries = unbound.entries.saturating_add(entries);
            let count = unbound.reasons.entry(code).or_default();
            *count = count.saturating_add(1);
            // Pre-insert membership: the run-wide set below tells a
            // folded refresh apart from a genuinely new cookie by it
            // (the module never folds, so it remembers past the
            // run-wide ring window).
            module_refresh = image
                .as_ref()
                .is_some_and(|image| unbound.images.contains_key(&image.cookie));
            if let Some(image) = image.clone() {
                Self::insert_unbound_image(
                    &mut unbound.images,
                    &mut unbound.images_saturated,
                    &mut unbound.pids_dropped,
                    limits.per_module,
                    image,
                );
            }
        }
        if let Some(image) = image {
            self.insert_run_wide_unbound_image(limits.global, module_refresh, image);
        }
        if unidentified {
            let module = self.modules.get(&id).expect("indexed module");
            let path = module.paths.iter().next().cloned().unwrap_or_default();
            self.push_witness_gap(
                key,
                Some(id),
                UNBOUND_USE_SUBJECT,
                format!(
                    "{path}: native witness rows of this module were not bound to a caller \
                     incarnation (first: {text}); module-level positive use only, never \
                     attributed by pid"
                ),
            );
        }
    }

    /// Insert `image` into the run-wide slice-1 image set: a
    /// retained image refreshes in place (earliest call kept, calls
    /// accumulated, first executable kept); a folded image inside
    /// the re-witness ring refreshes its bucket exactly (images
    /// unchanged — never a new image); a folded image past the ring
    /// window but still held by this row's module (which never
    /// folds) refreshes into the counted overflow (images
    /// unchanged, calls exact); anything else inserts new or, past
    /// the bound, saturates and counts as dropped. `module_refresh`
    /// is the row module's pre-insert membership: only a refresh
    /// the module already holds may take the overflow path, so a
    /// genuinely new cookie always inserts. Residual: a refresh on
    /// a module the cookie never touched, past the ring window
    /// (4096+ folds between touches), re-inserts as new — bounded
    /// by the run-wide cap and disclosed, never silent saturation.
    fn insert_run_wide_unbound_image(
        &mut self,
        limit: usize,
        module_refresh: bool,
        image: UnboundImage,
    ) {
        if let Some(known) = self.unidentified_images.get_mut(&image.cookie) {
            known.first_call_ns = known.first_call_ns.min(image.first_call_ns);
            known.calls_at_least = known.calls_at_least.saturating_add(image.calls);
            return;
        }
        if self.unidentified_fold_ring.contains_key(&image.cookie) {
            self.refresh_folded_unbound_image(image);
            return;
        }
        if module_refresh {
            self.unidentified_fold_overflow_calls = self
                .unidentified_fold_overflow_calls
                .saturating_add(image.calls);
            return;
        }
        if self.unidentified_images_saturated || self.unidentified_images() >= limit as u64 {
            // The run-wide bound is lifetime, not retained: retention
            // folding drains the map after every apply while decisions
            // stagger across applies, so the map alone may never fill.
            // A genuinely new cookie past the total drops disclosed
            // instead of growing the count past the bound.
            self.unidentified_images_saturated = true;
            self.unidentified_pids_dropped = self.unidentified_pids_dropped.saturating_add(1);
            return;
        }
        Self::insert_unbound_image(
            &mut self.unidentified_images,
            &mut self.unidentified_images_saturated,
            &mut self.unidentified_pids_dropped,
            limit,
            image,
        );
    }

    /// Refresh one folded run-wide image inside the re-witness ring:
    /// the bucket's calls grow by the refresh and its first call
    /// stays minimal, while images, the pid sample and the
    /// representative executable stay untouched (the image is
    /// already counted once, already sampled, and resolve-once).
    /// When the ring remembers an overflowed group instead of a
    /// bucket — or the bucket is gone for any reason — the calls
    /// join the counted overflow instead. Images never move here.
    fn refresh_folded_unbound_image(&mut self, image: UnboundImage) {
        let key = self.unidentified_fold_ring.get(&image.cookie).cloned();
        if let Some(key) = key
            && let Some(bucket) = self.unidentified_folded.get_mut(&key)
        {
            bucket.calls = bucket.calls.saturating_add(image.calls);
            bucket.first_ns = bucket.first_ns.min(image.first_call_ns);
            return;
        }
        self.unidentified_fold_overflow_calls = self
            .unidentified_fold_overflow_calls
            .saturating_add(image.calls);
    }

    /// Insert `image` into a slice-1 image set: a known image keeps
    /// the earliest call, accumulates its folded calls, and keeps
    /// its first executable (resolve-once: only the EXEC backfill
    /// and the loss flip update it); a new image past the bound
    /// saturates and counts as dropped instead of growing.
    fn insert_unbound_image(
        images: &mut HashMap<DomainCookie, UnboundPid>,
        saturated: &mut bool,
        dropped: &mut u64,
        limit: usize,
        image: UnboundImage,
    ) {
        if let Some(known) = images.get_mut(&image.cookie) {
            known.first_call_ns = known.first_call_ns.min(image.first_call_ns);
            known.calls_at_least = known.calls_at_least.saturating_add(image.calls);
        } else if images.len() < limit {
            images.insert(
                image.cookie,
                UnboundPid {
                    pid_host: image.pid_host,
                    first_call_ns: image.first_call_ns,
                    calls_at_least: image.calls,
                    exe: image.exe,
                },
            );
        } else {
            *saturated = true;
            *dropped = dropped.saturating_add(1);
        }
    }

    /// Fold run-wide images past the retention bound into exact
    /// per-exe aggregates: the newest [`UNBOUND_RETAINED_MAX`] by
    /// (`first_call_ns`, `pid_host`) stay per-cookie; older images
    /// fold oldest-first. Totals stay exact; only per-image naming
    /// past the bound is lost, and the aggregates say so.
    fn fold_unbound_retention(&mut self) {
        if self.unidentified_images.len() <= UNBOUND_RETAINED_MAX {
            return;
        }
        let mut order: Vec<(DomainCookie, u64, u32)> = self
            .unidentified_images
            .iter()
            .map(|(cookie, pid)| (*cookie, pid.first_call_ns, pid.pid_host))
            .collect();
        order.sort_by_key(|a| (a.1, a.2));
        let victims = order.len() - UNBOUND_RETAINED_MAX;
        for (cookie, _, _) in order.into_iter().take(victims) {
            let Some(pid) = self.unidentified_images.remove(&cookie) else {
                continue;
            };
            self.fold_unbound_image(cookie, pid);
        }
    }

    /// Fold one run-wide image out of the retained set into its
    /// (domain, exe) bucket, or into the counted overflow past the
    /// group bound. The published total grows by exactly one either
    /// way, and the cookie joins the bounded re-witness ring either
    /// way (an overflowed cookie's refresh lands back in the
    /// counted overflow).
    fn fold_unbound_image(&mut self, cookie: DomainCookie, pid: UnboundPid) {
        let key = UnboundFoldKey {
            domain: cookie.domain(),
            group: UnboundExeGroupKey::of(&pid.exe),
        };
        self.unidentified_folded_total = self.unidentified_folded_total.saturating_add(1);
        if let Some(bucket) = self.unidentified_folded.get_mut(&key) {
            bucket.absorb(&pid);
        } else if self.unidentified_folded.len() >= UNBOUND_FOLD_GROUPS_MAX {
            self.unidentified_fold_overflow_images =
                self.unidentified_fold_overflow_images.saturating_add(1);
            self.unidentified_fold_overflow_calls = self
                .unidentified_fold_overflow_calls
                .saturating_add(pid.calls_at_least);
        } else {
            let mut bucket = UnboundExeGroup::empty(key.group.clone(), pid.exe.clone());
            bucket.absorb(&pid);
            self.unidentified_folded.insert(key.clone(), bucket);
        }
        self.remember_folded_cookie(cookie, key);
    }

    /// Remember one folded cookie with its fold key, FIFO-evicting
    /// past [`UNBOUND_FOLD_RING_MAX`]: the bounded re-witness index.
    /// Each cookie folds once (a ring cookie never re-inserts as
    /// new), so the order queue holds no duplicates.
    fn remember_folded_cookie(&mut self, cookie: DomainCookie, key: UnboundFoldKey) {
        self.unidentified_fold_ring.insert(cookie, key);
        self.unidentified_fold_ring_order.push_back(cookie);
        while self.unidentified_fold_ring.len() > UNBOUND_FOLD_RING_MAX {
            let Some(oldest) = self.unidentified_fold_ring_order.pop_front() else {
                break;
            };
            self.unidentified_fold_ring.remove(&oldest);
        }
        debug_assert!(
            self.unidentified_fold_ring.len() <= UNBOUND_FOLD_RING_MAX,
            "the folded-cookie ring keeps its bound"
        );
    }

    /// Whether the run-wide image set holds `cookie`: the O(1)
    /// retained index. A cookie the saturated run-wide set dropped
    /// but a module set kept misses the retained backfill and keeps
    /// its provisional verdict (an honest unknown, disclosed through
    /// the saturation accounting) — the price of never scanning
    /// every module per EXEC.
    #[cfg_attr(not(test), allow(dead_code))] // Retention twins pin the index; production gates on the ring window.
    pub(crate) fn has_unbound_image(&self, cookie: DomainCookie) -> bool {
        self.unidentified_images.contains_key(&cookie)
    }

    /// Whether a late EXEC for `cookie` is worth resolving: the
    /// cookie is retained, or folded inside the re-witness ring
    /// (whose per-module images still resolve even though the
    /// run-wide aggregate keeps the honest unknown). Stray EXECs
    /// for unknown cookies still skip with no `/proc` cost, and a
    /// folded cookie past the ring window keeps the provisional
    /// verdict everywhere. The run-wide ring (thousands of images)
    /// covers the usual EXEC delay of a pass or two.
    pub(crate) fn unbound_backfill_admits(&self, cookie: DomainCookie) -> bool {
        self.unidentified_images.contains_key(&cookie)
            || self.unidentified_fold_ring.contains_key(&cookie)
    }

    /// Test-only: folded cookies remembered in the re-witness ring.
    #[cfg(test)]
    pub(crate) fn fold_ring_len_for_test(&self) -> usize {
        self.unidentified_fold_ring.len()
    }

    /// Backfill one joined executable into every image set holding
    /// `cookie` (the EXEC arrived after the row staged). Unknown
    /// cookies attach nowhere and refuse nothing.
    pub(crate) fn attach_unbound_exe(&mut self, cookie: DomainCookie, exe: UnboundExe) {
        if let Some(known) = self.unidentified_images.get_mut(&cookie) {
            known.exe = exe.clone();
        }
        for module in self.modules.values_mut() {
            if let Some(unbound) = module.unbound_use.as_mut()
                && let Some(known) = unbound.images.get_mut(&cookie)
            {
                known.exe = exe.clone();
            }
        }
    }

    /// Lifecycle evidence was lost in `domain`: every image of that
    /// domain still without a joined EXEC reads `exec_record_lost`.
    /// Images with a joined pair (resolved or unavailable) are
    /// unaffected: their EXEC provably arrived. Folded images flip by
    /// bucket: the domain's still-unjoined buckets move to the lost
    /// group with exact totals.
    pub(crate) fn flip_unbound_exec_loss(&mut self, domain: NativeDomainId) {
        let lost = UnboundExe {
            dev: 0,
            ino: 0,
            path: None,
            resolution: ExeResolution::ExecRecordLost,
            identity_candidates: Vec::new(),
        };
        for (cookie, known) in self.unidentified_images.iter_mut() {
            if cookie.domain() == domain && known.exe.resolution == ExeResolution::NoExecRecord {
                known.exe = lost.clone();
            }
        }
        let moving: Vec<UnboundFoldKey> = self
            .unidentified_folded
            .keys()
            .filter(|key| {
                key.domain == domain
                    && matches!(
                        key.group,
                        UnboundExeGroupKey::Unknown(ExeResolution::NoExecRecord, _, _)
                    )
            })
            .cloned()
            .collect();
        for key in moving {
            let Some(bucket) = self.unidentified_folded.remove(&key) else {
                continue;
            };
            let target = UnboundFoldKey {
                domain,
                group: UnboundExeGroupKey::Unknown(ExeResolution::ExecRecordLost, 0, 0),
            };
            if let Some(lost_bucket) = self.unidentified_folded.get_mut(&target) {
                lost_bucket.merge(&bucket);
            } else {
                let mut merged = UnboundExeGroup::empty(target.group.clone(), lost.clone());
                merged.merge(&bucket);
                self.unidentified_folded.insert(target.clone(), merged);
            }
            // The re-witness ring follows the flip: a refresh of a
            // flipped cookie accumulates into the lost bucket, never
            // a resurrected provisional one.
            for ring_key in self.unidentified_fold_ring.values_mut() {
                if *ring_key == key {
                    *ring_key = target.clone();
                }
            }
        }
        for module in self.modules.values_mut() {
            let Some(unbound) = module.unbound_use.as_mut() else {
                continue;
            };
            for (cookie, known) in unbound.images.iter_mut() {
                if cookie.domain() == domain && known.exe.resolution == ExeResolution::NoExecRecord
                {
                    known.exe = lost.clone();
                }
            }
        }
    }

    /// One module-level witness gap, once per (module, subject).
    fn push_witness_gap(
        &mut self,
        key: &ModuleKey,
        module: Option<ModuleId>,
        subject: &'static str,
        reason: String,
    ) {
        let memo = (key.clone(), subject);
        if self.witness_gap_memo.contains(&memo) {
            return;
        }
        if self.witness_gap_memo.len() < self.limits.max_gaps {
            self.witness_gap_memo.insert(memo);
        }
        self.push_gap(RegistryGap {
            caller: None,
            module,
            pid: None,
            subject: subject.into(),
            reason: with_key(reason, module, key),
            budget: None,
            units: None,
        });
    }

    /// One absolute count install: only a strict advance moves the
    /// count or last-seen. Equal-or-less re-reads (a stale refresh, a
    /// repeated first sight) change nothing, so recency always names
    /// the read that observed the rise. Retired callers are not frozen
    /// out: like a witness, the count is pre-exit history arriving
    /// late. Coverage notes never invent edges (one memoized gap).
    fn apply_counted_install(
        &mut self,
        caller: CallerId,
        module: &ModuleKey,
        count: u64,
        first_ns: u64,
        last_ns: u64,
    ) {
        let counted_loss = self.counted_loss;
        let counted_clean_exit = self.counted_clean_exit;
        let Some(edge) = self.coverage_edge(caller, module) else {
            return;
        };
        if counted_loss {
            if !edge.coverage.lossy {
                edge.coverage.clean_exit = counted_clean_exit;
            }
            edge.coverage.lossy = true;
        }
        if count > edge.entry_count {
            edge.entry_rose_since_previous_pass = true;
            if count == MAX_EDGE_ENTRY_COUNT {
                edge.entry_count = MAX_EDGE_ENTRY_COUNT;
                edge.entry_saturated = true;
            } else {
                edge.entry_count = count;
            }
            edge.entry_first_seen_ns = Some(
                edge.entry_first_seen_ns
                    .map_or(first_ns, |was| was.min(first_ns)),
            );
            // Recency survives saturation: the count stops,
            // last-seen does not.
            edge.entry_last_seen_ns = Some(last_ns);
        }
    }

    /// Merge one demoted placement into the (module, subject) counted
    /// row: the first placement retains one module-level row, later
    /// placements rewrite it in place with the new placement count.
    /// The row keeps `repeats` 1 (consumers multiply count by
    /// repeats, so a summed row must not count placements there). A
    /// suppressed aggregate counts once per (module, subject), never
    /// once per merged placement.
    /// Count one demoted placement into the (module, subject)
    /// accumulator, keeping the module resolved at the first
    /// placement. Nothing retains mid-run; the settle disclosure
    /// retains one immutable row per key.
    fn push_demoted_placed(&mut self, key: &ModuleKey, module: Option<ModuleId>) {
        let aggregate = self
            .demoted_placed_aggregates
            .entry((key.clone(), DEMOTED_COUNT_PLACED))
            .or_insert(DemotedPlacedAggregate {
                placements: 0,
                module: None,
            });
        aggregate.placements = aggregate.placements.saturating_add(1);
        if aggregate.module.is_none() {
            aggregate.module = module;
        }
    }

    /// One demoted count install (round 4, re-place): growth past the
    /// pair's accounted `base` accumulates onto the edge. The install
    /// is the edge's publication-start count plus the covered growth
    /// staged this publication — exact across any number of reads per
    /// commit — and still honors strict advance (an edge another pair
    /// already carried past the install keeps its maximum). Growth
    /// starting past the edge's publication-start count merges into
    /// the module's counted marker: the placed count is
    /// segment-relative, so per-segment exactness is unverifiable
    /// (round 4, window anchor).
    fn apply_demoted_use(
        &mut self,
        caller: CallerId,
        module: &ModuleKey,
        growth: u64,
        first_ns: u64,
        last_ns: u64,
        base: u64,
    ) {
        let id = self.modules_by_key.get(module).copied();
        let base_edge =
            id.and_then(|id| self.edges.get(&(caller, id)).map(|edge| edge.entry_count));
        let Some((id, base_edge)) = id.zip(base_edge) else {
            let _ = self.coverage_edge(caller, module);
            return;
        };
        if base > base_edge {
            self.push_demoted_placed(module, Some(id));
        }
        let absolute = base.saturating_add(growth);
        let state = self
            .demoted_place_growth
            .entry((caller, id))
            .or_insert(DemotedGrowth {
                base_edge,
                segments: Vec::new(),
            });
        state.segments.push((base, absolute, first_ns, last_ns));
        let (first_ns, last_ns) = state.stamps();
        let install = state.base_edge.saturating_add(state.total());
        self.apply_counted_install(caller, module, install, first_ns, last_ns);
    }

    fn coverage_edge(&mut self, caller: CallerId, module: &ModuleKey) -> Option<&mut EdgeRecord> {
        let id = self.modules_by_key.get(module).copied();
        if let Some(id) = id
            && self.edges.contains_key(&(caller, id))
        {
            return self.edges.get_mut(&(caller, id));
        }
        self.push_coverage_gap(
            caller,
            module,
            id,
            COVERAGE_WITHOUT_MAPPING,
            "usage coverage never invents mappings; the note was dropped".into(),
        );
        None
    }

    /// One coverage-note gap, recorded once per (caller, module, subject)
    /// so a producer repeating a bad note every pass cannot flood the gap
    /// retention bound.
    fn push_coverage_gap(
        &mut self,
        caller: CallerId,
        key: &ModuleKey,
        module: Option<ModuleId>,
        subject: &'static str,
        reason: String,
    ) {
        let memo = (caller, key.clone(), subject);
        if self.coverage_gap_memo.contains(&memo) {
            return;
        }
        if self.coverage_gap_memo.len() < self.limits.max_gaps {
            self.coverage_gap_memo.insert(memo);
        }
        self.push_gap(RegistryGap {
            caller: Some(caller),
            module,
            pid: None,
            subject: subject.into(),
            reason: with_key(reason, module, key),
            budget: None,
            units: None,
        });
    }

    fn apply_coverage(&mut self, caller: CallerId, module: &ModuleKey, note: CoverageNote) {
        let retired = self.retired.contains(caller);
        let admitted = self
            .modules_by_key
            .get(module)
            .and_then(|id| self.modules.get(id))
            .is_some_and(|record| record.admission == AdmissionState::Admitted);
        let module_id = self.modules_by_key.get(module).copied();
        let regression = self.last_health_regression_ns;
        let ended = self.watches_ended_ns.is_some();
        let counted_loss = self.counted_loss;
        let counted_clean_exit = self.counted_clean_exit;
        let positive = matches!(
            note,
            CoverageNote::Counted { .. } | CoverageNote::Watched { .. }
        );
        if positive && !admitted && module_id.is_some() {
            // Counting and watching both mean "instrumented": a module
            // whose admission is not admitted has neither, so the note is
            // a producer error and its zero stays unknown.
            if self.coverage_edge(caller, module).is_some() {
                self.push_coverage_gap(
                    caller,
                    module,
                    module_id,
                    COVERAGE_UNADMITTED,
                    "a coverage note named a module whose admission is not admitted; its usage stays unknown"
                        .into(),
                );
            }
            return;
        }
        let Some(edge) = self.coverage_edge(caller, module) else {
            return;
        };
        let coverage = &mut edge.coverage;
        match note {
            CoverageNote::Counted { .. } | CoverageNote::Watched { .. } if retired => {
                // The caller retired before this note: it covers nothing
                // that is still observable. An edge with no coverage at
                // all says so; existing coverage stays as it was.
                if coverage.counted_since_ns.is_none() && coverage.watch == Watch::Unset {
                    coverage.watch = Watch::Unknown(UnknownReason::RetiredBeforeCoverage);
                }
            }
            CoverageNote::Counted { since_ns } => {
                // Positive history: the first counting start stands.
                coverage.counted_since_ns = Some(
                    coverage
                        .counted_since_ns
                        .map_or(since_ns, |was| was.min(since_ns)),
                );
                if counted_loss {
                    if !coverage.lossy {
                        coverage.clean_exit = counted_clean_exit;
                    }
                    coverage.lossy = true;
                }
            }
            CoverageNote::Watched { since_ns } => {
                if ended
                    || coverage.use_before_admission
                    || matches!(coverage.watch, Watch::Watching { .. })
                {
                    // An ongoing watch keeps its earliest start; a frozen
                    // one is a fact; after the end nothing starts.
                } else {
                    // A new interval (also after a demotion: the demoted
                    // interval stays demoted) never starts before the
                    // last regression's detecting read.
                    let since_ns = regression.map_or(since_ns, |at| since_ns.max(at));
                    coverage.watch = Watch::Watching {
                        since_ns,
                        until_ns: None,
                    };
                    coverage.demoted = false;
                }
            }
            CoverageNote::Unknown(reason) => {
                let frozen = matches!(
                    coverage.watch,
                    Watch::Watching {
                        until_ns: Some(_),
                        ..
                    }
                );
                if !coverage.demoted && !frozen {
                    coverage.watch = Watch::Unknown(reason);
                }
            }
        }
    }

    /// I2: a retained module's admission follows later verdicts, rising
    /// only (`unresolved` < `refused` < `admitted`). A rise replaces the
    /// verdict, charges the endpoint census, keeps the change in
    /// `admission_history`, and records a gap; the same state refreshes
    /// the class, endpoint count, and reasons (the attach set's latest
    /// disclosure); a lower state never demotes it, so records never
    /// flap and an instrumented module never reads refused.
    fn follow_admission(
        &mut self,
        id: ModuleId,
        caller: CallerId,
        pid: u32,
        info: &ModuleInfo,
        at_ns: u64,
    ) {
        const fn rank(state: AdmissionState) -> u8 {
            match state {
                AdmissionState::Unresolved => 0,
                AdmissionState::Refused => 1,
                AdmissionState::Admitted => 2,
            }
        }
        let record = self.modules.get_mut(&id).expect("indexed module");
        let from = record.admission;
        if rank(info.admission) < rank(from) {
            // Never demoted, but never silent: the ignored verdict is
            // disclosed in the reasons (deduplicated, bounded).
            let detail = if info.admission_reasons.is_empty() {
                String::new()
            } else {
                format!(" ({})", info.admission_reasons.join("; "))
            };
            let note = format!(
                "a later verdict read {}{detail} and was not applied: the {} verdict stands",
                info.admission.label(),
                from.label(),
            );
            if record.admission_reasons.len() < MAX_ADMISSION_REASONS
                && !record.admission_reasons.contains(&note)
            {
                record.admission_reasons.push(note);
            }
            return;
        }
        let cost = |state: AdmissionState, endpoints: Option<usize>| match state {
            AdmissionState::Admitted => endpoints.unwrap_or(0),
            AdmissionState::Refused | AdmissionState::Unresolved => 0,
        };
        let old_cost = cost(from, record.admission_endpoints);
        let new_cost = cost(info.admission, info.admission_endpoints);
        record.admission = info.admission;
        record.admission_class = info.admission_class.clone();
        record.admission_endpoints = info.admission_endpoints;
        record.admission_reasons = info.admission_reasons.clone();
        // The record is retained already: the census follows the verdict
        // and never refuses it (the attach set is the authority).
        self.endpoints_total = self
            .endpoints_total
            .saturating_sub(old_cost)
            .saturating_add(new_cost);
        if info.admission == from {
            return;
        }
        record.admission_history.push(AdmissionChange {
            from,
            to: info.admission,
            at_ns,
        });
        let reasons = if info.admission_reasons.is_empty() {
            String::new()
        } else {
            format!(" ({})", info.admission_reasons.join("; "))
        };
        let reason = format!(
            "{}: admission changed from {} to {}{reasons}",
            info.path,
            from.label(),
            info.admission.label(),
        );
        self.push_gap(RegistryGap {
            caller: Some(caller),
            module: Some(id),
            pid: Some(pid),
            subject: "module admission changed".into(),
            reason,
            budget: None,
            units: None,
        });
    }

    fn apply_entries(
        &mut self,
        caller: CallerId,
        module: &ModuleKey,
        delta: u64,
        at_ns: u64,
    ) -> EntryOutcome {
        if self.retired.contains(caller) {
            return EntryOutcome::FrozenRetired;
        }
        let Some(id) = self.modules_by_key.get(module).copied() else {
            self.push_gap(RegistryGap {
                caller: Some(caller),
                module: None,
                pid: None,
                subject: "entry without mapping evidence".into(),
                reason: "observed entries never invent mappings; the batch was dropped".into(),
                budget: None,
                units: None,
            });
            return EntryOutcome::UnknownEdge;
        };
        let counted_loss = self.counted_loss;
        let counted_clean_exit = self.counted_clean_exit;
        let Some(edge) = self.edges.get_mut(&(caller, id)) else {
            self.push_gap(RegistryGap {
                caller: Some(caller),
                module: Some(id),
                pid: None,
                subject: "entry without mapping evidence".into(),
                reason: "observed entries never invent mappings; the batch was dropped".into(),
                budget: None,
                units: None,
            });
            return EntryOutcome::UnknownEdge;
        };
        if counted_loss {
            if !edge.coverage.lossy {
                edge.coverage.clean_exit = counted_clean_exit;
            }
            edge.coverage.lossy = true;
        }
        let (count, overflowed) = edge.entry_count.overflowing_add(delta);
        if count > edge.entry_count {
            edge.entry_rose_since_previous_pass = true;
        }
        if count == MAX_EDGE_ENTRY_COUNT || overflowed {
            edge.entry_count = MAX_EDGE_ENTRY_COUNT;
            edge.entry_saturated = true;
        } else {
            edge.entry_count = count;
        }
        if edge.entry_first_seen_ns.is_none() {
            edge.entry_first_seen_ns = Some(at_ns);
        }
        // Recency survives saturation: the count stops, last-seen does not.
        edge.entry_last_seen_ns = Some(at_ns);
        EntryOutcome::Recorded
    }

    /// Feed one semantic call to its edge's reducer. Retired callers
    /// are frozen (the call is dropped, like late entries); calls
    /// without mapping evidence never invent edges (a named gap);
    /// first observation materializes the edge's state within the
    /// `max_semantic_states` budget (past it: a refusal gap plus the
    /// loss counter, never an eviction of retained state).
    fn apply_semantic(&mut self, caller: CallerId, module: &ModuleKey, call: &SemanticCall) {
        if self.retired.contains(caller) {
            return;
        }
        let Some(id) = self.modules_by_key.get(module).copied() else {
            self.push_gap(RegistryGap {
                caller: Some(caller),
                module: None,
                pid: None,
                subject: "semantic call without mapping evidence".into(),
                reason: "observed calls never invent mappings; the call was dropped".into(),
                budget: None,
                units: None,
            });
            return;
        };
        if !self.edges.contains_key(&(caller, id)) {
            self.push_gap(RegistryGap {
                caller: Some(caller),
                module: Some(id),
                pid: None,
                subject: "semantic call without mapping evidence".into(),
                reason: "observed calls never invent mappings; the call was dropped".into(),
                budget: None,
                units: None,
            });
            return;
        }
        let needs_materialize = self
            .edges
            .get(&(caller, id))
            .is_some_and(|edge| edge.semantics.is_none());
        if needs_materialize {
            if self.semantic_occupied + self.instance_semantic_occupied()
                >= self.limits.max_semantic_states
            {
                self.semantic_refused = self.semantic_refused.saturating_add(1);
                let refusal = BudgetRefusal {
                    resource: "semantic_state",
                    limit: self.limits.max_semantic_states,
                    requested: self.semantic_occupied + self.instance_semantic_occupied() + 1,
                };
                self.push_gap(RegistryGap {
                    caller: Some(caller),
                    module: Some(id),
                    pid: None,
                    subject: "semantic state capacity exhausted".into(),
                    reason: format!(
                        "the registry retains at most {} semantic states (requested state {}); the call was dropped",
                        refusal.limit, refusal.requested,
                    ),
                    budget: Some(refusal),
                    units: None,
                });
                return;
            }
            let reducer = match EdgeSemantics::with_resources(&self.semantic_resources) {
                Ok(reducer) => reducer,
                Err(refusal) => {
                    self.refuse_semantic_resource(caller, id, refusal);
                    return;
                }
            };
            self.edges
                .get_mut(&(caller, id))
                .expect("edge resolved above")
                .semantics = Some(reducer);
            self.semantic_occupied = self.semantic_occupied.saturating_add(1);
        }
        let edge = self
            .edges
            .get_mut(&(caller, id))
            .expect("edge resolved above");
        // Same-file double-load (F7b): the call happened, but no one
        // instance can own it — it establishes no claim.
        let unattributed;
        let call = if edge.double_loaded {
            unattributed = SemanticCall {
                attributable: false,
                ..call.clone()
            };
            &unattributed
        } else {
            call
        };
        let refused = edge
            .semantics
            .as_mut()
            .expect("semantic state materialized above")
            .observe_with_resources(call);
        match refused {
            Ok(refused) => self.semantic_refused = self.semantic_refused.saturating_add(refused),
            Err(refusal) => self.refuse_semantic_resource(caller, id, refusal),
        }
    }

    fn refuse_semantic_resource(
        &mut self,
        caller: CallerId,
        module: ModuleId,
        refusal: crate::semantics_edge::resources::SemanticResourceRefusal,
    ) {
        self.semantic_refused = self.semantic_refused.saturating_add(1);
        self.push_gap(RegistryGap {
            caller: Some(caller),
            module: Some(module),
            pid: None,
            subject: "semantic resource capacity exhausted".into(),
            reason: "semantic_resource_capacity".into(),
            budget: Some(BudgetRefusal {
                resource: "semantic_resource",
                limit: refusal.limit_bytes,
                requested: refusal.requested_bytes,
            }),
            units: None,
        });
    }

    fn apply_retire(
        &mut self,
        caller: CallerId,
        reason: String,
        at_ns: u64,
        shared: Option<&mut crate::semantics_objects::journal::StagingLedger>,
    ) {
        let _ = at_ns;
        self.retired.insert(caller);
        self.invalidate_physical_instances(caller, None, true, shared);
        let mut modules = BTreeSet::new();
        for edge in self
            .edges
            .range_mut((caller, ModuleId(0))..=(caller, ModuleId(u32::MAX)))
            .map(|(_, edge)| edge)
            .filter(|edge| matches!(edge.mapping, MappingState::Mapped | MappingState::Uncertain))
        {
            edge.mapping = MappingState::Ended;
            edge.mapping_reason = Some(reason.clone());
            // A retired edge keeps its claims (retained evidence) but
            // its live operations end unknown (C2) — retirement proves
            // an end, never a completion.
            if let Some(state) = edge.semantics.as_mut() {
                state.invalidate();
            }
            modules.insert(edge.module);
        }
        for module in modules {
            self.recompute_module(module);
        }
    }

    /// Module mapping currency from its edges: mapped while any edge
    /// maps it, unloaded once a complete rescan proved it gone (sticky
    /// until a mapping returns), unknown when no live mapping evidence
    /// remains — never a confident label on missing evidence.
    fn recompute_module(&mut self, module: ModuleId) {
        let (any_mapped, any_uncertain) = self
            .edges
            .values()
            .filter(|edge| edge.module == module)
            .fold((false, false), |(mapped, uncertain), edge| {
                (
                    mapped || edge.mapping == MappingState::Mapped,
                    uncertain || edge.mapping == MappingState::Uncertain,
                )
            });
        let Some(record) = self.modules.get_mut(&module) else {
            return;
        };
        record.lifecycle = if any_mapped {
            ModuleLifecycle::Mapped
        } else if record.unloaded_observed && !any_uncertain {
            ModuleLifecycle::Unloaded
        } else {
            ModuleLifecycle::Unknown
        };
    }

    fn apply_absent(
        &mut self,
        caller: CallerId,
        module: ModuleId,
        complete_scan: bool,
        at_ns: u64,
        shared: Option<&mut crate::semantics_objects::journal::StagingLedger>,
    ) {
        let _ = at_ns;
        {
            let Some(edge) = self.edges.get_mut(&(caller, module)) else {
                return;
            };
            if edge.mapping != MappingState::Mapped && edge.mapping != MappingState::Uncertain {
                return;
            }
            if !complete_scan {
                edge.mapping = MappingState::Uncertain;
                edge.mapping_reason = Some(
                    "the module was absent from an incomplete scan; the mapping is neither confirmed nor refuted"
                        .into(),
                );
            } else {
                if edge.mapping == MappingState::Mapped {
                    edge.mapping_interruptions = edge.mapping_interruptions.saturating_add(1);
                }
                edge.mapping = MappingState::Ended;
                edge.mapping_reason =
                    Some("the module was absent from a complete rescan of the live caller".into());
            }
            // Absence ends "right now": ended or uncertain, the live
            // operations lose their proven edge and end unknown (C2).
            if let Some(state) = edge.semantics.as_mut() {
                state.invalidate();
            }
        }
        self.invalidate_physical_instances(caller, Some(module), complete_scan, shared);
        // The module unloaded only when no edge still maps it or could:
        // mapped and uncertain edges both block the verdict (an
        // incomplete scan just marked this edge uncertain, so it
        // always blocks here).
        let still_possible = self.edges.values().any(|edge| {
            edge.module == module
                && matches!(edge.mapping, MappingState::Mapped | MappingState::Uncertain)
        });
        if !still_possible && let Some(record) = self.modules.get_mut(&module) {
            record.unloaded_observed = true;
        }
        self.recompute_module(module);
    }
}

#[cfg(test)]
pub(crate) mod tests {
    use super::*;

    /// The maps-domain reader takes its `(dev, ino)` from the mapping
    /// probe, not from stat: the scripted probe stands in for a
    /// split-device host, and the link text still names the target.
    /// The probe opens `/proc/<pid>/exe` itself, never the readlink
    /// target.
    #[test]
    fn maps_exe_reader_takes_identity_from_the_probe() {
        let pid = std::process::id();
        let proc_exe = format!("/proc/{pid}/exe");
        let link = std::fs::read_link(&proc_exe).unwrap();
        let link_text = link.to_string_lossy().into_owned();
        let seen = std::cell::RefCell::new(Vec::new());
        let exe = read_exe_maps_identity_with(pid, |path| {
            seen.borrow_mut().push(path.to_string());
            (path == proc_exe).then_some((0x0bad_1abe, 0xc0ffee))
        })
        .expect("our own exe reads");
        assert_eq!((exe.dev, exe.ino), (0x0bad_1abe, 0xc0ffee));
        assert_eq!(exe.path.as_deref(), Some(link_text.as_str()));
        assert_eq!(
            seen.borrow().as_slice(),
            &[proc_exe],
            "the probe opens the /proc exe link itself, exactly once"
        );
    }

    /// The real maps-domain reader agrees with the mapping probe on
    /// our own process, on every filesystem.
    #[test]
    fn maps_exe_reader_agrees_with_the_probe_on_self() {
        let pid = std::process::id();
        let exe = read_exe_maps_identity(pid).expect("our own exe reads");
        let link = std::fs::read_link(format!("/proc/{pid}/exe")).unwrap();
        let link_text = link.to_string_lossy().into_owned();
        assert_eq!(exe.path.as_deref(), Some(link_text.as_str()));
        let probed = crate::discovery::unbound_exe::real_maps_identity(&link_text)
            .expect("our own exe maps");
        assert_eq!((exe.dev, exe.ino), probed);
    }

    /// A symlink's own metadata is never an exe identity: the
    /// constructor refuses it, so a magic link that refused the
    /// follow can never claim an observed image. A regular file
    /// still builds.
    #[test]
    fn exe_identity_refuses_symlink_metadata() {
        let dir = tempfile::tempdir().unwrap();
        let target = dir.path().join("tool");
        std::fs::write(&target, b"tool").unwrap();
        let link = dir.path().join("link");
        std::os::unix::fs::symlink(&target, &link).unwrap();
        let link_meta = std::fs::symlink_metadata(&link).unwrap();
        assert!(link_meta.file_type().is_symlink());
        assert_eq!(
            exe_identity_from_followed_metadata(&link_meta, None),
            None,
            "link metadata is never an identity"
        );
        let file_meta = std::fs::metadata(&target).unwrap();
        assert!(file_meta.is_file());
        let exe = exe_identity_from_followed_metadata(&file_meta, Some("/bin/tool".to_string()))
            .expect("a regular file builds an identity");
        assert_eq!(exe.path.as_deref(), Some("/bin/tool"));
    }

    /// Live contract: an unprivileged observer reads no exe identity
    /// for pid 1 (its exe readlink is denied) but reads its own with
    /// a path. The probe always runs as a non-root user — when the
    /// suite runs as root the child drops to `nobody` first — so
    /// this is never a self-skip.
    #[test]
    fn exe_identity_denied_for_pid_1_as_a_nonroot_observer() {
        // libtest names omit the crate prefix that `module_path!` carries.
        let module = module_path!()
            .split_once("::")
            .map(|(_, rest)| rest)
            .unwrap_or(module_path!());
        let test = format!("{module}::exe_identity_denied_for_pid_1_as_a_nonroot_observer");
        if crate::test_support::isolation::in_child(&test, "nonroot") {
            // SAFETY: reading the effective uid has no preconditions.
            if unsafe { libc::geteuid() } == 0 {
                let name = std::ffi::CString::new("nobody").unwrap();
                // SAFETY: a valid NUL-terminated name; the return is checked.
                let entry = unsafe { libc::getpwnam(name.as_ptr()) };
                assert!(!entry.is_null(), "the nobody user must exist");
                // SAFETY: the entry is valid; only its id fields are read.
                let (uid, gid) = unsafe { ((*entry).pw_uid, (*entry).pw_gid) };
                assert_ne!(uid, 0, "nobody is unprivileged");
                // SAFETY: dropping to an unprivileged user in a probe
                // child that exits immediately afterwards.
                assert_eq!(unsafe { libc::setgid(gid) }, 0, "setgid(nobody)");
                assert_eq!(unsafe { libc::setuid(uid) }, 0, "setuid(nobody)");
            }
            // SAFETY: reading the effective uid has no preconditions.
            assert_ne!(
                unsafe { libc::geteuid() },
                0,
                "the probe runs as a non-root user"
            );
            assert!(
                std::fs::read_link("/proc/1/exe").is_err(),
                "pid 1 exe readlink is denied for the probe user"
            );
            assert_eq!(
                read_exe_identity(1),
                None,
                "a denied exe link reads no identity"
            );
            let own = std::process::id();
            let exe = read_exe_identity(own).expect("our own exe reads");
            assert!(exe.path.is_some(), "our own exe carries its path: {exe:?}");
            return;
        }
        crate::test_support::isolation::run_child(&test, "nonroot");
    }

    /// B1 consumer contract: a scoped mint with no exe identity must not
    /// claim to observe exec. Production gates currently forbid `None` at
    /// the mint site; this pins the decision seam so a literal `true` can
    /// never publish `exec_observed` with no observation.
    #[test]
    fn scoped_mint_leaves_unreadable_exe_unobserved() {
        let denied = crate::inspect_system::MemberGeneration {
            start_time: Some(7),
            exe: None,
        };
        assert!(
            !scoped_mint_exec_observed(&denied),
            "no exe identity means no exec observation"
        );
        let seen = crate::inspect_system::MemberGeneration {
            start_time: Some(7),
            exe: Some(ExeIdentity {
                dev: 1,
                ino: 2,
                mtime_secs: 3,
                mtime_nanos: 0,
                path: Some("/bin/tool".into()),
            }),
        };
        assert!(
            scoped_mint_exec_observed(&seen),
            "a carried exe identity still observes exec"
        );
    }

    /// Deliver only decisions produced by the real registry, in an adversarial
    /// order or more than once. This utility manufactures no outcome/handle.
    pub(crate) fn deliver_pending_decisions(
        registry: &mut CallerRegistry,
        decisions: &[PendingCountDecision],
    ) {
        registry
            .pending_count_decisions
            .extend_from_slice(decisions);
    }
    use std::cell::RefCell;
    use std::collections::{HashMap, HashSet};
    use std::rc::Rc;

    #[derive(Debug, Clone)]
    struct ScriptedProcess {
        alive: bool,
        zombie: bool,
        start_time: u64,
        exe: Option<ExeIdentity>,
        /// The scripted maps-domain reading of the same process (what
        /// `exe_maps_identity` returns). `spawn`/`exec` keep it equal
        /// to `exe`; `diverge_maps_exe` splits them for a btrfs-style
        /// host where stat and mapped devices differ.
        exe_maps: Option<ExeIdentity>,
        /// The scripted `/proc/<pid>/stat` ppid (field 4). Readability
        /// follows `readable`: one stat line carries both, as in production.
        ppid: u32,
        /// False simulates an unreadable `/proc` (a race or a permission
        /// wall): liveness answers but identity reads fail.
        readable: bool,
        /// Scripted `/proc/<pid>/cgroup` text for user-manager and unit
        /// classification.
        cgroup: Option<String>,
        /// Scripted `NSpid` values (outermost first) for container-init
        /// and pid-namespace-boundary classification.
        nspid: Vec<u32>,
        /// Scripted `PF_KTHREAD` flag: no exe link can exist.
        kthread: bool,
        leader_exit: crate::process::leader_exit::LeaderExitObservation,
    }

    #[derive(Debug, Clone, Default)]
    struct ScriptedState {
        processes: HashMap<u32, ScriptedProcess>,
        /// H6 slice 2: when set, `open` fails for every pid while pins
        /// already held keep proving their process — the fd-exhaustion /
        /// permission shape where numeric-PID reopen is unavailable but
        /// retained custody works.
        reopen_poisoned: bool,
        reopen_attempts: usize,
        leader_exit_queries: usize,
        gone_calls: u64,
        start_calls: u64,
        /// Pids whose pidfd open fails (FD pressure, seccomp): `open`
        /// still mints the tick-only fallback pin, recorded in
        /// `weak_pins`. Liveness keeps comparing start times; only the
        /// leader-alive proof withholds tick-only generations.
        pidfd_refused: HashSet<u32>,
        /// Pins minted while their pid's pidfd was refused: tick-only
        /// generation evidence, never proof-strong.
        weak_pins: HashSet<(u32, u64)>,
    }

    /// Scripted source: the pid/exit/reuse/exec sequence is programmed,
    /// never observed from the host. Pins capture the start-time they
    /// opened, exactly like the `ProcStat` fallback.
    #[derive(Debug, Clone, Default)]
    pub(crate) struct ScriptedSource {
        state: Rc<RefCell<ScriptedState>>,
    }

    impl ScriptedSource {
        fn set(&self, pid: u32, process: ScriptedProcess) {
            self.state.borrow_mut().processes.insert(pid, process);
        }

        pub(crate) fn spawn(&self, pid: u32, start_time: u64) {
            let exe = Some(ExeIdentity {
                dev: 1,
                ino: 100,
                mtime_secs: 10,
                mtime_nanos: 0,
                path: Some("/bin/driver".into()),
            });
            self.set(
                pid,
                ScriptedProcess {
                    alive: true,
                    zombie: false,
                    start_time,
                    exe: exe.clone(),
                    exe_maps: exe,
                    ppid: 0,
                    readable: true,
                    cgroup: None,
                    nspid: vec![pid],
                    kthread: false,
                    leader_exit: crate::process::leader_exit::LeaderExitObservation::Unresolved,
                },
            );
        }

        pub(crate) fn spawn_matching_process(&self, pid: u32) {
            let exe = read_exe_identity(pid);
            self.set(
                pid,
                ScriptedProcess {
                    alive: true,
                    zombie: false,
                    start_time: process_start_time(pid).unwrap(),
                    exe: exe.clone(),
                    exe_maps: exe,
                    ppid: 0,
                    readable: true,
                    cgroup: None,
                    nspid: vec![pid],
                    kthread: false,
                    leader_exit: crate::process::leader_exit::LeaderExitObservation::Unresolved,
                },
            );
        }

        pub(crate) fn set_ppid(&self, pid: u32, ppid: u32) {
            if let Some(process) = self.state.borrow_mut().processes.get_mut(&pid) {
                process.ppid = ppid;
            }
        }

        pub(crate) fn blind(&self, pid: u32) {
            if let Some(process) = self.state.borrow_mut().processes.get_mut(&pid) {
                process.readable = false;
            }
        }

        /// Readability restored after a transient `/proc` race: processes
        /// admitted while blind keep their unknown start time.
        pub(crate) fn unblind(&self, pid: u32) {
            if let Some(process) = self.state.borrow_mut().processes.get_mut(&pid) {
                process.readable = true;
            }
        }

        pub(crate) fn kill(&self, pid: u32) {
            if let Some(process) = self.state.borrow_mut().processes.get_mut(&pid) {
                process.alive = false;
            }
        }

        pub(crate) fn gone_calls(&self) -> u64 {
            self.state.borrow().gone_calls
        }

        pub(crate) fn start_calls(&self) -> u64 {
            self.state.borrow().start_calls
        }

        /// The leader zombifies but stays unreaped: its pidfd and start
        /// time still name the same generation (the fallback pin still
        /// matches), while the stat state proves it dead. Production
        /// `generation_dead` reads `Z` the same way.
        pub(crate) fn zombify(&self, pid: u32) {
            if let Some(process) = self.state.borrow_mut().processes.get_mut(&pid) {
                process.zombie = true;
            }
        }

        pub(crate) fn set_leader_exit_observation(
            &self,
            pid: u32,
            observation: crate::process::leader_exit::LeaderExitObservation,
        ) {
            if let Some(process) = self.state.borrow_mut().processes.get_mut(&pid) {
                process.leader_exit = observation;
            }
        }

        fn hide_exe(&self, pid: u32) {
            self.hide_ancestor_exe(pid);
        }

        pub(crate) fn hide_ancestor_exe(&self, pid: u32) {
            if let Some(process) = self.state.borrow_mut().processes.get_mut(&pid) {
                process.exe = None;
                process.exe_maps = None;
            }
        }

        pub(crate) fn set_cgroup(&self, pid: u32, cgroup: &str) {
            if let Some(process) = self.state.borrow_mut().processes.get_mut(&pid) {
                process.cgroup = Some(cgroup.to_string());
            }
        }

        pub(crate) fn set_container_init(&self, pid: u32, container_init: bool) {
            if let Some(process) = self.state.borrow_mut().processes.get_mut(&pid) {
                process.nspid = if container_init {
                    vec![pid, 1]
                } else {
                    vec![pid]
                };
            }
        }

        pub(crate) fn set_nspid(&self, pid: u32, nspid: Vec<u32>) {
            if let Some(process) = self.state.borrow_mut().processes.get_mut(&pid) {
                process.nspid = nspid;
            }
        }

        pub(crate) fn set_kthread(&self, pid: u32, kthread: bool) {
            if let Some(process) = self.state.borrow_mut().processes.get_mut(&pid) {
                process.kthread = kthread;
            }
        }

        pub(crate) fn exec(&self, pid: u32, ino: u64, path: &str) {
            if let Some(process) = self.state.borrow_mut().processes.get_mut(&pid) {
                let exe = Some(ExeIdentity {
                    dev: 1,
                    ino,
                    mtime_secs: 20,
                    mtime_nanos: 0,
                    path: Some(path.into()),
                });
                process.exe_maps = exe.clone();
                process.exe = exe;
            }
        }

        /// Split the scripted maps-domain reading from the stat-domain
        /// one: a btrfs-style host where the two devices differ.
        pub(crate) fn diverge_maps_exe(&self, pid: u32, dev: u64, ino: u64, path: &str) {
            if let Some(process) = self.state.borrow_mut().processes.get_mut(&pid) {
                process.exe_maps = Some(ExeIdentity {
                    dev,
                    ino,
                    mtime_secs: 20,
                    mtime_nanos: 0,
                    path: Some(path.into()),
                });
            }
        }

        /// Refuse every future pidfd open for `pid`: pins minted from
        /// now on are tick-only fallback pins (see `weak_pins`).
        pub(crate) fn refuse_pidfd(&self, pid: u32) {
            self.state.borrow_mut().pidfd_refused.insert(pid);
        }

        /// Whether `pin` is a tick-only fallback pin (its pidfd open
        /// was refused), whose start-time equality cannot prove a
        /// generation.
        pub(crate) fn pin_is_weak(&self, pin: &(u32, u64)) -> bool {
            self.state.borrow().weak_pins.contains(pin)
        }

        /// Poison every future numeric-PID reopen; held pins are unaffected.
        pub(crate) fn poison_reopen(&self) {
            self.state.borrow_mut().reopen_poisoned = true;
        }

        /// Numeric-PID reopen attempts so far, poisoned or not.
        pub(crate) fn reopen_attempts(&self) -> usize {
            self.state.borrow().reopen_attempts
        }

        pub(crate) fn leader_exit_queries(&self) -> usize {
            self.state.borrow().leader_exit_queries
        }
    }

    impl ProcessSource for ScriptedSource {
        type Pin = (u32, u64);

        fn open(&mut self, pid: u32) -> Result<Self::Pin, String> {
            let mut state = self.state.borrow_mut();
            state.reopen_attempts = state.reopen_attempts.saturating_add(1);
            if state.reopen_poisoned {
                return Err(format!("poisoned numeric-PID reopen of {pid}"));
            }
            let process = state
                .processes
                .get(&pid)
                .filter(|process| process.alive)
                .ok_or_else(|| format!("no live scripted process {pid}"))?;
            let pin = (pid, process.start_time);
            if state.pidfd_refused.contains(&pid) {
                state.weak_pins.insert(pin);
            }
            Ok(pin)
        }

        fn still_the_same(&self, pin: &Self::Pin) -> bool {
            self.state
                .borrow()
                .processes
                .get(&pin.0)
                .is_some_and(|process| process.alive && process.start_time == pin.1)
        }

        fn start_time(&self, pid: u32) -> Option<u64> {
            let mut state = self.state.borrow_mut();
            state.start_calls = state.start_calls.saturating_add(1);
            state
                .processes
                .get(&pid)
                .filter(|process| process.alive && process.readable)
                .map(|process| process.start_time)
        }

        fn parent_pid(&self, pid: u32) -> Option<u32> {
            self.state
                .borrow()
                .processes
                .get(&pid)
                .filter(|process| process.alive && process.readable)
                .map(|process| process.ppid)
        }

        fn exe_identity(&self, pid: u32) -> Option<ExeIdentity> {
            self.state
                .borrow()
                .processes
                .get(&pid)
                .filter(|process| process.alive && process.readable)
                .and_then(|process| process.exe.clone())
        }

        fn exe_maps_identity(&self, pid: u32) -> Option<ExeIdentity> {
            self.state
                .borrow()
                .processes
                .get(&pid)
                .filter(|process| process.alive && process.readable)
                .and_then(|process| process.exe_maps.clone())
        }

        fn cgroup_text(&self, pid: u32) -> Option<String> {
            self.state
                .borrow()
                .processes
                .get(&pid)
                .filter(|process| process.alive && process.readable)
                .and_then(|process| process.cgroup.clone())
        }

        fn status_nspid(&self, pid: u32) -> Option<Vec<u32>> {
            self.state
                .borrow()
                .processes
                .get(&pid)
                .filter(|process| process.alive && process.readable)
                .map(|process| process.nspid.clone())
        }

        fn is_kthread(&self, pid: u32) -> bool {
            self.state
                .borrow()
                .processes
                .get(&pid)
                .is_some_and(|process| process.alive && process.readable && process.kthread)
        }

        fn gone(&self, pid: u32) -> bool {
            let mut state = self.state.borrow_mut();
            state.gone_calls = state.gone_calls.saturating_add(1);
            !state
                .processes
                .get(&pid)
                .is_some_and(|process| process.alive && !process.zombie)
        }

        fn proven_exited(&self, pid: u32) -> bool {
            // The scripted `ESRCH` proof: liveness alone, never
            // readability — a blind-but-alive process is hidden, not
            // exited.
            !self
                .state
                .borrow()
                .processes
                .get(&pid)
                .is_some_and(|process| process.alive)
        }

        fn leader_proven_live(&self, pid: u32, pin: &Self::Pin) -> bool {
            // Scenario truth: the process is alive, its leader is not
            // a zombie, its stat is readable (an affirmative live read),
            // the pin names its start time, and the pin is
            // proof-strong (no refused pidfd behind it).
            !self.pin_is_weak(pin)
                && self
                    .state
                    .borrow()
                    .processes
                    .get(&pid)
                    .is_some_and(|process| {
                        process.alive
                            && !process.zombie
                            && process.readable
                            && process.start_time == pin.1
                    })
        }

        fn leader_exit_observation(
            &self,
            pin: &Self::Pin,
            _: &mut crate::process::leader_exit::LeaderExitReadBudget,
        ) -> crate::process::leader_exit::LeaderExitObservation {
            use crate::process::leader_exit::LeaderExitObservation;
            let mut state = self.state.borrow_mut();
            state.leader_exit_queries += 1;
            let Some(process) = state.processes.get(&pin.0) else {
                return LeaderExitObservation::GroupExited;
            };
            if !process.alive || process.start_time != pin.1 {
                LeaderExitObservation::GroupExited
            } else if !process.readable {
                LeaderExitObservation::Unresolved
            } else {
                process.leader_exit
            }
        }
    }

    const AUTHORITY: ImageAuthority = ImageAuthority::ScanPinned;

    #[test]
    fn shared_process_custody_factory_charges_actual_arc_allocations() {
        let registry = CallerRegistry::new(RegistryLimits::default_limits());
        let reserve = registry.semantic_storage_reserver();
        let before = registry.semantic_resource_snapshot().charged_bytes;
        let pin = PidPin::open(std::process::id()).unwrap();
        let inline = 2 * std::mem::size_of::<SharedCallerPin<PidPin>>();
        let requested = CustodyCharge::requested_bytes::<PidPin>(inline).unwrap();
        let (held, allocations, allocated_bytes) = crate::test_alloc::count_allocs_during(|| {
            SharedCallerPin::new(pin, &OsProcessSource, &reserve).unwrap()
        });
        assert_eq!(allocations, 2, "the original pin and its charge peer");
        assert_eq!(
            allocated_bytes
                + 2 * crate::semantics_edge::resources::OWNED_ALLOCATION_PADDING
                + inline,
            requested
        );
        assert_eq!(
            registry.semantic_resource_snapshot().charged_bytes,
            before + requested
        );
        let original = OsProcessSource.shared_semantic_custody(&held.pin).unwrap();
        let (shared, sharing_allocations, sharing_bytes) =
            crate::test_alloc::count_allocs_during(|| held.share());
        assert_eq!((sharing_allocations, sharing_bytes), (0, 0));
        assert!(Arc::ptr_eq(&original, &shared.pin));
        eprintln!(
            "actual shared custody: PidPin={} wrapper={} peer={} heap={} charge={}",
            std::mem::size_of::<PidPin>(),
            std::mem::size_of::<SharedCallerPin<PidPin>>(),
            std::mem::size_of::<CustodyCharge>(),
            allocated_bytes,
            requested
        );
        drop((original, shared, held));
        assert_eq!(registry.semantic_resource_snapshot().charged_bytes, before);
    }

    #[test]
    fn shared_process_custody_refuses_before_any_arc_allocation() {
        let mut registry = CallerRegistry::new(RegistryLimits::default_limits());
        let reserve = registry.semantic_storage_reserver();
        let before = registry.semantic_resource_snapshot().charged_bytes;
        registry.reference_semantic_resource_limit(before);
        let pin = PidPin::open(std::process::id()).unwrap();
        // The dup succeeding proves the pidfd is open; the witness proves
        // the failed preparation closed it without depending on the fd
        // number staying free (a parallel test may reuse it at once, and
        // every pidfd to one pid shares one identity).
        let witness = crate::discovery::identity::test_fixture::PidfdClosureWitness::record(
            pin.pidfd().unwrap(),
        );
        let (result, allocations, bytes) = crate::test_alloc::count_allocs_during(|| {
            SharedCallerPin::new(pin, &OsProcessSource, &reserve)
        });
        assert!(result.is_err());
        assert_eq!((allocations, bytes), (0, 0));
        // The just-failed owned preparation closed this pidfd: the number
        // is free (EBADF) or names a different open file description.
        witness.assert_closed();
        assert_eq!(registry.semantic_resource_snapshot().charged_bytes, before);
    }

    #[test]
    fn shared_process_custody_strong_and_paired_weak_lifetimes() {
        let registry = CallerRegistry::new(RegistryLimits::default_limits());
        let before = registry.semantic_resource_snapshot().charged_bytes;
        let held = SharedCallerPin::new(
            PidPin::open(std::process::id()).unwrap(),
            &OsProcessSource,
            &registry.semantic_storage_reserver(),
        )
        .unwrap();
        let original = OsProcessSource.shared_semantic_custody(&held.pin).unwrap();
        let second = Arc::clone(&original);
        let weak = PidPin::downgrade_shared(&original).unwrap();
        let weak_second = PidPin::downgrade_shared(&original).unwrap();
        // The dup succeeding proves the pidfd is open; the witness proves
        // the last Arc drop closed it without depending on the fd number
        // staying free (a parallel test may reuse it at once, and every
        // pidfd to one pid shares one identity).
        let witness = crate::discovery::identity::test_fixture::PidfdClosureWitness::record(
            original.pidfd().unwrap(),
        );
        assert!(weak.matches_original(&original));
        let charged = registry.semantic_resource_snapshot().charged_bytes;
        drop(held);
        drop(original);
        assert!(weak.matches_original(&second));
        assert_eq!(registry.semantic_resource_snapshot().charged_bytes, charged);
        drop(second);
        // The paired Weak retains the memory charge, never the pidfd: the
        // number is free (EBADF) or names a different open file description.
        witness.assert_closed();
        assert_eq!(
            registry.semantic_resource_snapshot().charged_bytes,
            charged,
            "paired Weak retains the memory charge, never the pidfd"
        );
        let replacement = Arc::new(PidPin::open(std::process::id()).unwrap());
        assert!(!weak.matches_original(&replacement));
        assert!(
            PidPin::downgrade_shared(&replacement).is_none(),
            "an uncharged Arc is not displayed original custody"
        );
        drop(weak);
        assert_eq!(registry.semantic_resource_snapshot().charged_bytes, charged);
        drop(weak_second);
        assert_eq!(registry.semantic_resource_snapshot().charged_bytes, before);
    }

    #[test]
    fn shared_process_custody_weak_drop_first_and_independent_duplicate() {
        use std::os::fd::AsRawFd as _;
        let registry = CallerRegistry::new(RegistryLimits::default_limits());
        let before = registry.semantic_resource_snapshot().charged_bytes;
        let held = SharedCallerPin::new(
            PidPin::open(std::process::id()).unwrap(),
            &OsProcessSource,
            &registry.semantic_storage_reserver(),
        )
        .unwrap();
        let original = OsProcessSource.shared_semantic_custody(&held.pin).unwrap();
        let duplicate = Arc::new(original.try_clone().unwrap());
        assert_ne!(
            original.pidfd().unwrap().as_raw_fd(),
            duplicate.pidfd().unwrap().as_raw_fd()
        );
        assert!(
            PidPin::downgrade_shared(&duplicate).is_none(),
            "a duplicated FD never inherits original allocation accounting"
        );
        let weak = PidPin::downgrade_shared(&original).unwrap();
        drop(weak);
        assert!(registry.semantic_resource_snapshot().charged_bytes > before);
        drop((held, original));
        assert_eq!(registry.semantic_resource_snapshot().charged_bytes, before);
        assert!(duplicate.still_the_same());
    }

    fn adapter() -> (ScriptedSource, CallerAdapter<ScriptedSource>) {
        let source = ScriptedSource::default();
        let adapter = CallerAdapter::new(
            source.clone(),
            CallerRegistry::new(RegistryLimits::default_limits()).semantic_storage_reserver(),
        );
        (source, adapter)
    }

    /// O2: admitting a scan-discovered pid that exited before the pin
    /// says so plainly — the operator typed nothing, so the named-pid
    /// "typo" advice and the doubled "cannot pin" prefix must not appear.
    #[test]
    fn admit_reports_an_exited_scan_pid_without_typo_advice() {
        let (source, mut adapter) = adapter();
        source.spawn(200, 22);
        source.kill(200);
        let error = adapter
            .admit(200, AUTHORITY, 10)
            .expect_err("admitting an exited pid fails");
        assert_eq!(
            format!("{error:#}"),
            "cannot pin caller pid 200: no live process with that pid (it exited)"
        );
    }

    /// O2: when the pin fails while the process is still alive, the
    /// registry names the admission failure once — the source error
    /// keeps its own shape without a doubled "cannot pin" prefix.
    #[test]
    fn admit_wraps_a_live_pin_failure_without_doubling() {
        let (source, mut adapter) = adapter();
        source.spawn(200, 22);
        source.poison_reopen();
        let error = adapter
            .admit(200, AUTHORITY, 10)
            .expect_err("a poisoned reopen fails admission");
        assert_eq!(
            format!("{error:#}"),
            "cannot admit caller pid 200: poisoned numeric-PID reopen of 200"
        );
    }

    #[test]
    fn adapter_and_registry_memory_lens_move_with_admission() {
        let (source, mut adapter) = adapter();
        let zero = adapter.memory_lens();
        assert_eq!(zero.callers.len, 0);
        assert_eq!(zero.incarnations.len, 0);
        assert_eq!(zero.live_by_pid.len, 0);
        source.spawn(200, 22);
        let id = adapter.admit(200, AUTHORITY, 10).unwrap();
        let lens = adapter.memory_lens();
        assert_eq!(lens.callers.len, 1);
        assert_eq!(lens.incarnations.len, 1);
        assert_eq!(lens.live_by_pid.len, 1);
        assert!(lens.callers.bytes > 0);

        let mut registry = CallerRegistry::new(RegistryLimits::default_limits());
        let zero = registry.memory_lens();
        assert_eq!(zero.callers.len, 0);
        assert_eq!(zero.modules.len, 0);
        assert_eq!(zero.edges.len, 0);
        assert_eq!(zero.modules_by_key.len, 0);
        assert_eq!(zero.gap_index.len, 0);
        registry.callers.insert(id);
        let key = ModuleKey::physical(8, 1, 11, Some("sha0011".into()), "/lib/a.so");
        registry.scripted_module_edge(key, id);
        registry.push_gap_as(
            RegistryGap {
                caller: None,
                module: None,
                pid: None,
                subject: "lens".to_string(),
                reason: "gap-index movement".to_string(),
                budget: None,
                units: None,
            },
            false,
            false,
        );
        let lens = registry.memory_lens();
        assert_eq!(lens.callers.len, 1);
        assert_eq!(lens.retired.len, 0);
        assert_eq!(lens.modules.len, 1);
        assert_eq!(lens.edges.len, 1);
        assert_eq!(lens.modules_by_key.len, 1);
        assert_eq!(lens.gap_index.len, 1);
        assert_eq!(
            lens.mech_pool_used_bytes,
            registry.semantic_resource_snapshot().charged_bytes as u64
        );
        assert!(lens.edges.bytes > 0);
    }

    /// A0 step 3: the per-entry heap ceilings behind the R1/R2 byte
    /// factors, measured with the committed allocation probe.
    #[test]
    fn per_entry_heap_costs_stay_pinned() {
        let (source, mut adapter) = adapter();
        source.spawn(300, 33);
        let (_, _, admit_bytes) =
            crate::test_alloc::count_allocs_during(|| adapter.admit(300, AUTHORITY, 10).unwrap());
        assert!(
            admit_bytes <= 4096,
            "one incarnation admit cost {admit_bytes} heap bytes, ceiling 4096"
        );

        // Production edge cost: N distinct edges through the real
        // mapping + semantic feed (note_mapping/publish +
        // observe_semantic/publish), each with a materialized reducer
        // and one observed session. The module is shared, so its cost
        // amortizes over N; the pin is the steady-state marginal edge.
        // Harness inputs (ModuleInfo/SemanticCall values) are built
        // outside the probe, so only registry work counts.
        const N_EDGES: usize = 256;
        let mut registry = CallerRegistry::new(RegistryLimits::default_limits());
        let template = module_info("/lib/b.so", 12, AdmissionState::Admitted);
        let key = template.key.clone();
        let infos: Vec<ModuleInfo> = (0..N_EDGES)
            .map(|_| module_info("/lib/b.so", 12, AdmissionState::Admitted))
            .collect();
        let calls: Vec<SemanticCall> = (0..N_EDGES)
            .map(|i| SemanticCall {
                function: "C_OpenSession".to_string(),
                session: 7 + i as u64,
                ts_ns: 100 + i as u64,
                ..SemanticCall::default()
            })
            .collect();
        let (_, _, total_bytes) = crate::test_alloc::count_allocs_during(|| {
            for (i, info) in infos.into_iter().enumerate() {
                registry.note_mapping(CallerId(i as u32), 50 + i as u32, info, 100);
            }
            registry.publish();
            for (i, call) in calls.into_iter().enumerate() {
                registry.observe_semantic(CallerId(i as u32), &key, call);
            }
            registry.publish();
        });
        let per_edge = total_bytes / N_EDGES;
        assert!(
            per_edge > 0,
            "production edge insert measured 0 heap bytes/edge (vacuous pin)"
        );
        // Round 4 correction (Opus blocker 1): the production path
        // costs 3561/edge, exceeding the round-1 3072 ceiling from a
        // test-only edge. Pinned at 4096 (measured + 535 headroom).
        assert!(
            per_edge <= 4096,
            "one production edge insert cost {per_edge} heap bytes/edge (total {total_bytes} for {N_EDGES}), ceiling 4096"
        );
    }

    #[test]
    fn launcher_chain_records_parent_start_time_against_pid_reuse() {
        let (source, mut adapter) = adapter();
        source.spawn(1, 1);
        source.exec(1, 1, "/sbin/init");
        source.spawn(50, 5);
        source.exec(50, 50, "/bin/grand");
        source.set_ppid(50, 1);
        source.spawn(100, 11);
        source.exec(100, 101, "/bin/parent-a");
        source.set_ppid(100, 50);
        source.spawn(200, 22);
        source.set_ppid(200, 100);
        let id = adapter.admit(200, AUTHORITY, 10).unwrap();
        let record = adapter.record(id).unwrap();
        let chain = &record.launched_by;
        assert_eq!(
            chain.len(),
            2,
            "caller -> parent -> grand; init is never shown"
        );
        assert_eq!((chain[0].pid, chain[0].start_time), (100, Some(11)));
        assert_eq!(chain[0].exe.as_deref(), Some("parent-a"));
        assert_eq!((chain[1].pid, chain[1].start_time), (50, Some(5)));
        assert!(record.launcher_gap.is_none());
        assert_eq!(record.launched_by_origin.label(), "chain");
        assert!(record.launched_by_unit.is_none());
        // The parent pid is reused by a new generation: a later admission
        // must record the live generation, never the stale one, while the
        // first caller's chain stays frozen evidence.
        source.kill(100);
        source.spawn(100, 77);
        source.exec(100, 102, "/bin/parent-b");
        source.set_ppid(100, 50);
        // The new caller starts after the live parent generation: a
        // parent younger than its child would prove pid reuse.
        source.spawn(201, 99);
        source.set_ppid(201, 100);
        let id2 = adapter.admit(201, AUTHORITY, 11).unwrap();
        let chain2 = &adapter.record(id2).unwrap().launched_by;
        assert_eq!((chain2[0].pid, chain2[0].start_time), (100, Some(77)));
        assert_eq!(chain2[0].exe.as_deref(), Some("parent-b"));
        let frozen = &adapter.record(id).unwrap().launched_by;
        assert_eq!((frozen[0].pid, frozen[0].start_time), (100, Some(11)));
        assert_eq!(frozen[0].exe.as_deref(), Some("parent-a"));
    }

    #[test]
    fn launcher_chain_reports_an_exited_parent_as_a_named_gap() {
        let (source, mut adapter) = adapter();
        source.spawn(100, 11);
        source.kill(100);
        source.spawn(200, 22);
        source.set_ppid(200, 100);
        let id = adapter.admit(200, AUTHORITY, 10).unwrap();
        let record = adapter.record(id).unwrap();
        assert!(record.launched_by.is_empty());
        assert_eq!(
            record.launcher_gap.as_ref().map(|gap| gap.reason.as_str()),
            Some("launcher exited before read")
        );
        assert_eq!(record.launched_by_origin.label(), "gap");
        // A live parent with an exited grandparent keeps the partial chain.
        source.spawn(101, 12);
        source.exec(101, 103, "/bin/parent");
        source.set_ppid(101, 102);
        source.spawn(102, 13);
        source.kill(102);
        source.spawn(201, 23);
        source.set_ppid(201, 101);
        let id2 = adapter.admit(201, AUTHORITY, 11).unwrap();
        let record2 = adapter.record(id2).unwrap();
        assert_eq!(record2.launched_by.len(), 1);
        assert_eq!(
            (
                record2.launched_by[0].pid,
                record2.launched_by[0].start_time
            ),
            (101, Some(12))
        );
        assert_eq!(
            record2.launcher_gap.as_ref().map(|gap| gap.reason.as_str()),
            Some("launcher exited before read")
        );
        assert_eq!(record2.launched_by_origin.label(), "chain");
    }

    #[test]
    fn launcher_chain_stops_at_init_and_truncates_after_four() {
        let (source, mut adapter) = adapter();
        source.spawn(1, 1);
        source.exec(1, 1, "/sbin/init");
        source.spawn(311, 31);
        source.exec(311, 311, "/bin/mid");
        source.set_ppid(311, 1);
        // The caller starts after its parent: a younger parent would
        // prove pid reuse instead of an init stop.
        source.spawn(310, 32);
        source.set_ppid(310, 311);
        let id = adapter.admit(310, AUTHORITY, 10).unwrap();
        let record = adapter.record(id).unwrap();
        assert_eq!(record.launched_by.len(), 1, "init is never recorded");
        assert_eq!(record.launched_by[0].pid, 311);
        assert!(record.launcher_gap.is_none());
        assert_eq!(record.launched_by_origin.label(), "chain");
        // Six ancestors: four are kept, the fifth is a named truncation.
        for pid in 301..=305 {
            source.spawn(pid, pid as u64);
            source.set_ppid(pid, pid - 1);
        }
        source.set_ppid(301, 1);
        // The deep caller starts after every ancestor generation.
        source.spawn(300, 390);
        source.set_ppid(300, 305);
        let deep = adapter.admit(300, AUTHORITY, 11).unwrap();
        let record = adapter.record(deep).unwrap();
        assert_eq!(
            record
                .launched_by
                .iter()
                .map(|ancestor| ancestor.pid)
                .collect::<Vec<_>>(),
            vec![305, 304, 303, 302]
        );
        assert_eq!(
            record.launcher_gap.as_ref().map(|gap| gap.reason.as_str()),
            Some("parent chain truncated after 4 ancestors")
        );
        assert_eq!(record.launched_by_origin.label(), "chain");
    }

    #[test]
    fn launcher_chain_four_real_plus_init_stops_cleanly() {
        let (source, mut adapter) = adapter();
        source.spawn(1, 1);
        source.exec(1, 1, "/sbin/init");
        // Four real ancestors with init directly above the fourth: the
        // fifth link is a boundary, not a truncated ancestor.
        for pid in 302..=305 {
            source.spawn(pid, pid as u64);
            source.set_ppid(pid, pid - 1);
        }
        source.set_ppid(302, 1);
        source.spawn(300, 390);
        source.set_ppid(300, 305);
        let id = adapter.admit(300, AUTHORITY, 10).unwrap();
        let record = adapter.record(id).unwrap();
        assert_eq!(
            record
                .launched_by
                .iter()
                .map(|ancestor| ancestor.pid)
                .collect::<Vec<_>>(),
            vec![305, 304, 303, 302]
        );
        assert!(
            record.launcher_gap.is_none(),
            "init above the fourth ancestor ends the walk, never truncates it: {:?}",
            record.launcher_gap
        );
        assert_eq!(record.launched_by_origin.label(), "chain");
    }

    #[test]
    fn launcher_chain_four_real_plus_user_manager_stops_cleanly() {
        let (source, mut adapter) = adapter();
        source.spawn(1500, 9);
        source.exec(1500, 150, "/usr/lib/systemd/systemd");
        source.set_cgroup(
            1500,
            "0::/user.slice/user-1000.slice/user@1000.service/init.scope\n",
        );
        for pid in 302..=305 {
            source.spawn(pid, pid as u64);
            source.set_ppid(pid, pid - 1);
        }
        source.set_ppid(302, 1500);
        source.spawn(300, 390);
        source.set_ppid(300, 305);
        let id = adapter.admit(300, AUTHORITY, 10).unwrap();
        let record = adapter.record(id).unwrap();
        assert_eq!(
            record
                .launched_by
                .iter()
                .map(|ancestor| ancestor.pid)
                .collect::<Vec<_>>(),
            vec![305, 304, 303, 302]
        );
        assert!(
            record.launcher_gap.is_none(),
            "the user manager above the fourth ancestor ends the walk: {:?}",
            record.launcher_gap
        );
        assert_eq!(record.launched_by_origin.label(), "chain");
    }

    #[test]
    fn launcher_chain_four_real_plus_container_init_stops_cleanly() {
        let (source, mut adapter) = adapter();
        source.spawn(5000, 40);
        source.exec(5000, 500, "/sbin/tini");
        source.set_container_init(5000, true);
        for pid in 302..=305 {
            source.spawn(pid, pid as u64);
            source.set_ppid(pid, pid - 1);
        }
        source.set_ppid(302, 5000);
        source.spawn(300, 390);
        source.set_ppid(300, 305);
        let id = adapter.admit(300, AUTHORITY, 10).unwrap();
        let record = adapter.record(id).unwrap();
        assert_eq!(
            record
                .launched_by
                .iter()
                .map(|ancestor| ancestor.pid)
                .collect::<Vec<_>>(),
            vec![305, 304, 303, 302]
        );
        assert!(
            record.launcher_gap.is_none(),
            "a container init above the fourth ancestor ends the walk: {:?}",
            record.launcher_gap
        );
        assert_eq!(record.launched_by_origin.label(), "chain");
    }

    #[test]
    fn launcher_chain_four_real_plus_kthread_stops_cleanly() {
        let (source, mut adapter) = adapter();
        // A kernel thread above four real ancestors (a user-mode helper
        // chain four shells deep under kthreadd): the fifth link is a
        // boundary, not a truncated ancestor.
        source.spawn(2, 2);
        source.hide_ancestor_exe(2);
        source.set_kthread(2, true);
        for pid in 302..=305 {
            source.spawn(pid, pid as u64);
            source.set_ppid(pid, pid - 1);
        }
        source.set_ppid(302, 2);
        source.spawn(300, 390);
        source.set_ppid(300, 305);
        let id = adapter.admit(300, AUTHORITY, 10).unwrap();
        let record = adapter.record(id).unwrap();
        assert_eq!(
            record
                .launched_by
                .iter()
                .map(|ancestor| ancestor.pid)
                .collect::<Vec<_>>(),
            vec![305, 304, 303, 302]
        );
        assert!(
            record.launcher_gap.is_none(),
            "a kernel thread above the fourth ancestor ends the walk: {:?}",
            record.launcher_gap
        );
        assert_eq!(record.launched_by_origin.label(), "chain");
    }

    #[test]
    fn launcher_chain_ppid_zero_is_an_init_parent() {
        let (source, mut adapter) = adapter();
        // No parent in this pid namespace: a boundary, never an empty chain.
        source.spawn(200, 22);
        source.set_cgroup(200, "0::/system.slice/backup.service\n");
        let id = adapter.admit(200, AUTHORITY, 10).unwrap();
        let record = adapter.record(id).unwrap();
        assert!(
            record.launched_by.is_empty(),
            "no parent in this namespace means no launcher links"
        );
        assert!(record.launcher_gap.is_none());
        assert_eq!(record.launched_by_origin.label(), "init_parent");
        assert_eq!(record.launched_by_unit.as_deref(), Some("backup.service"));
        // Without a unit, init_parent still claims neither launch nor reparent.
        source.spawn(201, 23);
        let id2 = adapter.admit(201, AUTHORITY, 11).unwrap();
        let record2 = adapter.record(id2).unwrap();
        assert!(record2.launched_by.is_empty());
        assert!(record2.launcher_gap.is_none());
        assert_eq!(record2.launched_by_origin.label(), "init_parent");
        assert!(record2.launched_by_unit.is_none());
    }

    #[test]
    fn launcher_chain_reports_an_init_only_parent_with_its_unit() {
        let (source, mut adapter) = adapter();
        source.spawn(1, 1);
        source.exec(1, 1, "/sbin/init");
        source.spawn(200, 22);
        source.set_ppid(200, 1);
        source.set_cgroup(200, "0::/system.slice/backup.service\n");
        let id = adapter.admit(200, AUTHORITY, 10).unwrap();
        let record = adapter.record(id).unwrap();
        assert!(
            record.launched_by.is_empty(),
            "init is never shown as the launcher"
        );
        assert!(
            record.launcher_gap.is_none(),
            "init_parent is not a read failure"
        );
        assert_eq!(record.launched_by_origin.label(), "init_parent");
        assert_eq!(record.launched_by_unit.as_deref(), Some("backup.service"));
        // Without a unit, init_parent shows nothing but still claims neither
        // "launched by a service manager" nor "reparented".
        source.spawn(201, 23);
        source.set_ppid(201, 1);
        let id2 = adapter.admit(201, AUTHORITY, 11).unwrap();
        let record2 = adapter.record(id2).unwrap();
        assert!(record2.launched_by.is_empty());
        assert!(record2.launcher_gap.is_none());
        assert_eq!(record2.launched_by_origin.label(), "init_parent");
        assert!(record2.launched_by_unit.is_none());
    }

    #[test]
    fn launcher_chain_suppresses_the_systemd_user_manager() {
        let (source, mut adapter) = adapter();
        source.spawn(1500, 9);
        source.exec(1500, 150, "/usr/lib/systemd/systemd");
        source.set_cgroup(
            1500,
            "0::/user.slice/user-1000.slice/user@1000.service/init.scope\n",
        );
        source.spawn(200, 22);
        source.set_ppid(200, 1500);
        source.set_cgroup(
            200,
            "0::/user.slice/user-1000.slice/user@1000.service/app.slice/app-gated.scope\n",
        );
        let id = adapter.admit(200, AUTHORITY, 10).unwrap();
        let record = adapter.record(id).unwrap();
        assert!(
            record.launched_by.is_empty(),
            "the user manager is never shown as the launcher"
        );
        assert!(record.launcher_gap.is_none());
        assert_eq!(record.launched_by_origin.label(), "init_parent");
        assert_eq!(record.launched_by_unit.as_deref(), Some("app-gated.scope"));
    }

    #[test]
    fn launcher_chain_suppresses_a_container_init() {
        let (source, mut adapter) = adapter();
        source.spawn(5000, 40);
        source.exec(5000, 500, "/sbin/tini");
        source.set_container_init(5000, true);
        source.spawn(200, 50);
        source.set_ppid(200, 5000);
        let id = adapter.admit(200, AUTHORITY, 10).unwrap();
        let record = adapter.record(id).unwrap();
        assert!(
            record.launched_by.is_empty(),
            "a container init is never shown as the launcher"
        );
        assert!(record.launcher_gap.is_none());
        assert_eq!(record.launched_by_origin.label(), "init_parent");
    }

    #[test]
    fn launcher_chain_pid_namespace_boundary_is_an_init_parent() {
        let (source, mut adapter) = adapter();
        // A host parent (one NSpid level) above a container child (two
        // levels): the parent is outside the child's pid namespace, so
        // it is a boundary like a container init, never the launcher.
        source.spawn(100, 11);
        source.exec(100, 101, "/usr/bin/shim");
        source.set_nspid(100, vec![100]);
        source.spawn(200, 22);
        source.set_ppid(200, 100);
        source.set_nspid(200, vec![200, 42]);
        source.set_cgroup(200, "0::/system.slice/docker-abc.scope\n");
        let id = adapter.admit(200, AUTHORITY, 10).unwrap();
        let record = adapter.record(id).unwrap();
        assert!(
            record.launched_by.is_empty(),
            "a pid-namespace boundary is never shown as the launcher"
        );
        assert!(record.launcher_gap.is_none());
        assert_eq!(record.launched_by_origin.label(), "init_parent");
        assert_eq!(record.launched_by_unit.as_deref(), Some("docker-abc.scope"));
    }

    #[test]
    fn launcher_chain_pid_namespace_boundary_above_real_links_stops_cleanly() {
        let (source, mut adapter) = adapter();
        source.spawn(100, 11);
        source.exec(100, 101, "/usr/bin/shim");
        source.set_nspid(100, vec![100]);
        source.spawn(150, 15);
        source.exec(150, 150, "/bin/mid");
        source.set_ppid(150, 100);
        source.set_nspid(150, vec![150, 7]);
        source.spawn(200, 22);
        source.set_ppid(200, 150);
        source.set_nspid(200, vec![200, 42]);
        let id = adapter.admit(200, AUTHORITY, 10).unwrap();
        let record = adapter.record(id).unwrap();
        assert_eq!(
            record
                .launched_by
                .iter()
                .map(|ancestor| ancestor.pid)
                .collect::<Vec<_>>(),
            vec![150]
        );
        assert!(record.launcher_gap.is_none());
        assert_eq!(record.launched_by_origin.label(), "chain");
    }

    #[test]
    fn launcher_chain_container_init_caller_is_an_init_parent() {
        let (source, mut adapter) = adapter();
        // The caller is itself a container init (innermost NSpid 1):
        // its observer-visible parent did not launch it. The parent
        // keeps the same depth so only the caller rule can fire.
        source.spawn(100, 11);
        source.exec(100, 101, "/usr/bin/shim");
        source.set_nspid(100, vec![100, 7]);
        source.spawn(200, 22);
        source.set_ppid(200, 100);
        source.set_nspid(200, vec![200, 1]);
        source.set_cgroup(200, "0::/system.slice/docker-abc.scope\n");
        let id = adapter.admit(200, AUTHORITY, 10).unwrap();
        let record = adapter.record(id).unwrap();
        assert!(
            record.launched_by.is_empty(),
            "a container init's observer-visible parent is not its launcher"
        );
        assert!(record.launcher_gap.is_none());
        assert_eq!(record.launched_by_origin.label(), "init_parent");
        assert_eq!(record.launched_by_unit.as_deref(), Some("docker-abc.scope"));
    }

    #[test]
    fn launcher_chain_kthread_parent_is_a_boundary() {
        let (source, mut adapter) = adapter();
        // kthreadd has no exe link at all: an immediate kthread parent
        // bounds the walk like init instead of scaring the operator
        // about a missing ptrace read access.
        source.spawn(2, 2);
        source.hide_ancestor_exe(2);
        source.set_kthread(2, true);
        source.spawn(200, 22);
        source.set_ppid(200, 2);
        source.set_cgroup(200, "0::/system.slice/request-key.service\n");
        let id = adapter.admit(200, AUTHORITY, 10).unwrap();
        let record = adapter.record(id).unwrap();
        assert!(
            record.launched_by.is_empty(),
            "a kernel thread is never shown as the launcher"
        );
        assert!(record.launcher_gap.is_none());
        assert_eq!(record.launched_by_origin.label(), "init_parent");
        assert_eq!(
            record.launched_by_unit.as_deref(),
            Some("request-key.service")
        );
        // Above real links the kthread just ends the walk.
        source.spawn(101, 12);
        source.exec(101, 103, "/bin/parent");
        source.set_ppid(101, 2);
        source.spawn(201, 23);
        source.set_ppid(201, 101);
        let id2 = adapter.admit(201, AUTHORITY, 11).unwrap();
        let record2 = adapter.record(id2).unwrap();
        assert_eq!(
            record2
                .launched_by
                .iter()
                .map(|ancestor| ancestor.pid)
                .collect::<Vec<_>>(),
            vec![101]
        );
        assert!(record2.launcher_gap.is_none());
        assert_eq!(record2.launched_by_origin.label(), "chain");
    }

    #[test]
    fn launcher_chain_dead_generation_exe_reports_exit_not_unreadable() {
        // The ancestor stat reads generation 11, then the generation
        // dies before the revalidation stat: the exe gap names the
        // exit instead of blaming ptrace read access.
        let stats = Rc::new(RefCell::new(HashMap::from([
            (200u32, vec![(Some(22), Some(100))]),
            (100u32, vec![(Some(11), Some(0)), (None, None)]),
        ])));
        let source = FlappingSource { stats, gone: true };
        let captured = capture_launcher_chain(&source, 200, Some(22), Some(100));
        assert_eq!(captured.ancestors.len(), 1);
        assert!(captured.ancestors[0].exe.is_none());
        assert_eq!(
            captured.ancestors[0].exe_gap,
            Some(LAUNCHER_GAP_EXITED),
            "a dead generation's exe gap is the exit, never unreadable"
        );
        assert!(captured.gap.is_none());
    }

    #[test]
    fn launcher_chain_proven_exit_reports_exited_despite_hidepid() {
        let (source, mut adapter) = adapter();
        // Pid 100 never lived: the exit proof decides alone, so no
        // mount state is consulted and none can override it.
        source.spawn(200, 22);
        source.set_ppid(200, 100);
        let id = adapter.admit(200, AUTHORITY, 10).unwrap();
        let record = adapter.record(id).unwrap();
        assert!(record.launched_by.is_empty());
        assert_eq!(
            record.launcher_gap.as_ref().map(|gap| gap.reason.as_str()),
            Some("launcher exited before read")
        );
        assert_eq!(record.launched_by_origin.label(), "gap");
    }

    #[test]
    fn launcher_chain_hidden_alive_parent_reports_hidden_not_exited() {
        let (source, mut adapter) = adapter();
        // Pid 100 lives but its stat is unreadable (hidden or
        // unpermitted): without an exit proof the gap names the hiding,
        // never an exit.
        source.spawn(100, 11);
        source.blind(100);
        source.spawn(200, 22);
        source.set_ppid(200, 100);
        let id = adapter.admit(200, AUTHORITY, 10).unwrap();
        let record = adapter.record(id).unwrap();
        assert!(record.launched_by.is_empty());
        assert_eq!(
            record.launcher_gap.as_ref().map(|gap| gap.reason.as_str()),
            Some("launcher hidden by /proc hidepid")
        );
        assert_eq!(record.launched_by_origin.label(), "gap");
    }

    #[test]
    fn launcher_chain_refuses_a_parent_younger_than_its_child() {
        let (source, mut adapter) = adapter();
        // The parent pid was recycled after the caller started: the live
        // generation cannot be the original parent.
        source.spawn(100, 77);
        source.exec(100, 102, "/bin/parent-b");
        source.spawn(200, 22);
        source.set_ppid(200, 100);
        let id = adapter.admit(200, AUTHORITY, 10).unwrap();
        let record = adapter.record(id).unwrap();
        assert!(record.launched_by.is_empty());
        assert_eq!(
            record.launcher_gap.as_ref().map(|gap| gap.reason.as_str()),
            Some("launcher exited before read")
        );
        assert_eq!(record.launched_by_origin.label(), "gap");
        // A recycled grandparent keeps the partial chain plus the gap.
        source.spawn(101, 12);
        source.exec(101, 103, "/bin/parent");
        source.set_ppid(101, 102);
        source.spawn(102, 90);
        source.exec(102, 104, "/bin/recycled-grand");
        source.spawn(201, 23);
        source.set_ppid(201, 101);
        let id2 = adapter.admit(201, AUTHORITY, 11).unwrap();
        let record2 = adapter.record(id2).unwrap();
        assert_eq!(record2.launched_by.len(), 1);
        assert_eq!(record2.launched_by[0].pid, 101);
        assert_eq!(
            record2.launcher_gap.as_ref().map(|gap| gap.reason.as_str()),
            Some("launcher exited before read")
        );
        assert_eq!(record2.launched_by_origin.label(), "chain");
    }

    #[test]
    fn launcher_chain_marks_an_unreadable_ancestor_exe_with_a_named_gap() {
        let (source, mut adapter) = adapter();
        source.spawn(100, 11);
        source.exec(100, 101, "/bin/parent");
        source.hide_ancestor_exe(100);
        source.set_ppid(100, 0);
        source.spawn(200, 22);
        source.set_ppid(200, 100);
        let id = adapter.admit(200, AUTHORITY, 10).unwrap();
        let record = adapter.record(id).unwrap();
        assert_eq!(record.launched_by.len(), 1);
        assert!(record.launched_by[0].exe.is_none());
        assert_eq!(
            record.launched_by[0].exe_gap,
            Some(LAUNCHER_GAP_EXE_UNREADABLE),
            "a stat-readable ancestor with no exe read carries the exe gap"
        );
        assert!(
            record.launcher_gap.is_none(),
            "the chain itself stopped cleanly"
        );
        assert_eq!(record.launched_by_origin.label(), "chain");
    }

    type StatQueues = Rc<RefCell<HashMap<u32, Vec<(Option<u64>, Option<u32>)>>>>;

    /// A source whose stat answers flap between reads: scripted
    /// generation races the static scripted source cannot express.
    #[derive(Clone)]
    struct FlappingSource {
        stats: StatQueues,
        gone: bool,
    }

    impl ProcessSource for FlappingSource {
        type Pin = (u32, u64);
        fn open(&mut self, pid: u32) -> Result<Self::Pin, String> {
            Ok((pid, 22))
        }
        fn still_the_same(&self, _: &Self::Pin) -> bool {
            true
        }
        fn start_time(&self, _: u32) -> Option<u64> {
            Some(22)
        }
        fn exe_identity(&self, pid: u32) -> Option<ExeIdentity> {
            if pid == 100 {
                return Some(ExeIdentity {
                    dev: 1,
                    ino: 999,
                    mtime_secs: 20,
                    mtime_nanos: 0,
                    path: Some("/bin/recycled".into()),
                });
            }
            None
        }
        fn stat_pair(&self, pid: u32) -> (Option<u64>, Option<u32>) {
            let mut stats = self.stats.borrow_mut();
            let queue = stats.get_mut(&pid).expect("scripted stat queue");
            assert!(!queue.is_empty(), "unexpected extra stat read of {pid}");
            queue.remove(0)
        }
        fn gone(&self, _: u32) -> bool {
            self.gone
        }
        fn proven_exited(&self, _: u32) -> bool {
            self.gone
        }
    }

    #[test]
    fn launcher_chain_drops_an_exe_pinned_to_a_recycled_generation() {
        // Caller 200 (start 22) parented to 100. The first ancestor stat
        // reads generation 11; the exe read then races a recycle, and the
        // revalidation stat reads generation 77: the exe must be dropped.
        let stats = Rc::new(RefCell::new(HashMap::from([
            (200u32, vec![(Some(22), Some(100))]),
            (100u32, vec![(Some(11), Some(0)), (Some(77), Some(0))]),
        ])));
        let source = FlappingSource { stats, gone: false };
        let captured = capture_launcher_chain(&source, 200, Some(22), Some(100));
        assert_eq!(captured.ancestors.len(), 1);
        assert_eq!(captured.ancestors[0].pid, 100);
        assert_eq!(captured.ancestors[0].start_time, Some(11));
        assert!(
            captured.ancestors[0].exe.is_none(),
            "the recycled exe is dropped"
        );
        assert_eq!(
            captured.ancestors[0].exe_gap,
            Some(LAUNCHER_GAP_EXITED),
            "a recycle between the stat and the readlink names the exit"
        );
        assert!(captured.gap.is_none());
    }

    #[test]
    fn launcher_collapse_folds_adjacent_identical_wrappers() {
        let chain = vec![
            LauncherAncestor {
                pid: 100,
                start_time: Some(11),
                exe: Some("sh".into()),
                label: None,
                exe_gap: None,
            },
            LauncherAncestor {
                pid: 90,
                start_time: Some(9),
                exe: Some("sh".into()),
                label: None,
                exe_gap: None,
            },
            LauncherAncestor {
                pid: 80,
                start_time: Some(8),
                exe: Some("cron".into()),
                label: None,
                exe_gap: None,
            },
        ];
        let collapsed = collapse_launcher_chain(&chain);
        assert_eq!(collapsed.len(), 2);
        assert_eq!(collapsed[0].0.pid, 100, "the nearest of the run is kept");
        assert_eq!(collapsed[0].1, 1, "one additional wrapper folded");
        assert_eq!(collapsed[1].0.pid, 80);
        assert_eq!(collapsed[1].1, 0);
        // Non-adjacent repeats do not fold; labels distinguish wrappers.
        let chain = vec![
            LauncherAncestor {
                pid: 100,
                start_time: Some(11),
                exe: Some("sh".into()),
                label: Some("a".into()),
                exe_gap: None,
            },
            LauncherAncestor {
                pid: 90,
                start_time: Some(9),
                exe: Some("cron".into()),
                label: None,
                exe_gap: None,
            },
            LauncherAncestor {
                pid: 80,
                start_time: Some(8),
                exe: Some("sh".into()),
                label: Some("a".into()),
                exe_gap: None,
            },
        ];
        let collapsed = collapse_launcher_chain(&chain);
        assert_eq!(collapsed.len(), 3);
        // Nameless links never fold: without ptrace read access every
        // ancestor is `pid N`, and folding them would hide generations.
        let chain = vec![
            LauncherAncestor {
                pid: 100,
                start_time: Some(11),
                exe: None,
                label: None,
                exe_gap: Some(LAUNCHER_GAP_EXE_UNREADABLE),
            },
            LauncherAncestor {
                pid: 90,
                start_time: Some(9),
                exe: None,
                label: None,
                exe_gap: Some(LAUNCHER_GAP_EXE_UNREADABLE),
            },
        ];
        let collapsed = collapse_launcher_chain(&chain);
        assert_eq!(collapsed.len(), 2);
        assert_eq!((collapsed[0].1, collapsed[1].1), (0, 0));
    }

    fn module_info(path: &str, ino: u64, admission: AdmissionState) -> ModuleInfo {
        ModuleInfo {
            path: path.into(),
            key: ModuleKey::physical(8, 1, ino, Some(format!("sha{ino:04}")), path),
            double_loaded: false,
            build_id: None,
            identity_source: Some("mountinfo".into()),
            admission,
            admission_class: Some("exact".into()),
            admission_endpoints: Some(3),
            admission_reasons: Vec::new(),
        }
    }

    #[test]
    fn edges_of_ranges_one_callers_edges_and_notes_carry_their_evidence() {
        let mut registry = CallerRegistry::new(RegistryLimits::default_limits());
        for caller in 0..3 {
            for module in 0..3 {
                let info = module_info(
                    &format!("/opt/m{module}.so"),
                    50 + module,
                    AdmissionState::Admitted,
                );
                if caller == 1 && module == 2 {
                    registry.note_maps_match(CallerId(caller), 10 + caller, info, 5);
                } else {
                    registry.note_mapping(CallerId(caller), 10 + caller, info, 5);
                }
            }
        }
        registry.publish();
        let edges: Vec<(u32, u32, &str)> = registry
            .edges_of(CallerId(1))
            .map(|edge| (edge.caller.0, edge.module.0, edge.mapping_evidence.label()))
            .collect();
        assert_eq!(
            edges,
            vec![
                (1, 0, "deep_scan"),
                (1, 1, "deep_scan"),
                (1, 2, "maps_match")
            ]
        );
        assert_eq!(registry.edges_of(CallerId(7)).count(), 0);
        // The latest note's evidence wins.
        let info = module_info("/opt/m2.so", 52, AdmissionState::Admitted);
        registry.note_mapping(CallerId(1), 11, info, 6);
        registry.publish();
        let module = registry
            .module_id_for(&ModuleKey::physical(
                8,
                1,
                52,
                Some("sha0052".into()),
                "/opt/m2.so",
            ))
            .unwrap();
        assert_eq!(
            registry.edge(CallerId(1), module).unwrap().mapping_evidence,
            MappingEvidence::DeepScan
        );
    }

    #[test]
    fn forgotten_retired_caller_still_refuses_late_mapping_evidence() {
        let mut registry = CallerRegistry::new(RegistryLimits::default_limits());
        let caller = CallerId(5);
        registry.retire_caller(caller, "caller retired".into(), 10);
        registry.publish();
        registry.compact_retired_caller(caller);
        assert_eq!(registry.memory_lens().callers.len, 0);
        let info = module_info("/opt/late.so", 60, AdmissionState::Admitted);
        registry.note_mapping(caller, 42, info, 20);
        registry.publish();
        assert_eq!(
            registry.memory_lens().callers.len,
            0,
            "late evidence never invents a caller row"
        );
        assert_eq!(
            registry.retired_mapping_refusals(),
            1,
            "the refusal is counted"
        );
        assert!(
            registry
                .gaps()
                .iter()
                .any(|gap| gap.subject == "mapping for a retired caller"),
            "the refusal is disclosed, never silent"
        );
    }

    #[test]
    fn folded_caller_compacts_without_a_rendered_state_scan() {
        // Item 9: the departed fold removes every edge, instance and
        // instance-semantic row of the caller, so compacting a folded
        // caller needs no per-candidate scan; the retired refusal
        // entry stays exactly like the scanning path.
        let mut registry = CallerRegistry::new(RegistryLimits::default_limits());
        let caller = CallerId(5);
        registry.retire_caller(caller, "caller retired".into(), 10);
        registry.publish();
        registry.compact_folded_caller(caller);
        assert_eq!(registry.memory_lens().callers.len, 0);
        let info = module_info("/opt/late.so", 60, AdmissionState::Admitted);
        registry.note_mapping(caller, 42, info, 20);
        registry.publish();
        assert_eq!(
            registry.memory_lens().callers.len,
            0,
            "late evidence never invents a caller row"
        );
        assert_eq!(
            registry.retired_mapping_refusals(),
            1,
            "the refusal is counted"
        );
    }

    #[test]
    fn retired_id_ranges_stay_flat_and_exact_across_late_evidence() {
        let mut registry = CallerRegistry::new(RegistryLimits::default_limits());
        // Retire a long contiguous run with one gap, as a busy host's
        // short-lived callers produce: two ranges, not one row per ID.
        for id in 0..10_000u32 {
            if id != 5_000 {
                registry.retire_caller(CallerId(id), "retired".into(), 1);
            }
        }
        registry.publish();
        let lens = registry.memory_lens();
        assert_eq!(lens.retired.len, 2, "one range per contiguous run");
        assert!(registry.retired.contains(CallerId(4_999)));
        assert!(registry.retired.contains(CallerId(5_001)));
        assert!(!registry.retired.contains(CallerId(5_000)));
        // The never-retired ID is a normal first mapping; every retired
        // ID is still refused exactly, however long the capture ran.
        let info = module_info("/opt/fresh.so", 61, AdmissionState::Admitted);
        registry.note_mapping(CallerId(5_000), 43, info.clone(), 2);
        registry.note_mapping(CallerId(9_999), 44, info, 2);
        registry.publish();
        assert_eq!(registry.memory_lens().callers.len, 1);
        assert_eq!(registry.retired_mapping_refusals(), 1);
    }

    #[test]
    fn exit_then_pid_reuse_mints_distinct_retained_incarnations() {
        let (source, mut adapter) = adapter();
        source.spawn(4242, 1000);
        let first = adapter.admit(4242, AUTHORITY, 10).unwrap();
        assert_eq!(adapter.record(first).unwrap().incarnation, 0);
        // Exit: the incarnation retires with its evidence retained.
        source.kill(4242);
        let events = adapter.reconcile(&BTreeSet::new(), &mut |_| AUTHORITY, 20);
        assert_eq!(events.len(), 1);
        assert!(matches!(events[0], CallerEvent::Exited { id, .. } if id == first));
        let retired = adapter.record(first).unwrap();
        assert!(retired.retired);
        assert_eq!(retired.lifecycle, CallerLifecycle::Exited);
        assert_eq!(retired.last_seen_ns, 20);
        assert!(adapter.live_id(4242).is_none());
        // Reuse: the same numeric pid with a distinct start epoch is a
        // new incarnation — never merged into the old one.
        source.spawn(4242, 2000);
        let mut observed = BTreeSet::new();
        observed.insert(4242);
        let events = adapter.reconcile(&observed, &mut |_| AUTHORITY, 30);
        assert_eq!(events.len(), 1);
        let second = match &events[0] {
            CallerEvent::Admitted { id } => *id,
            other => panic!("expected admission, got {other:?}"),
        };
        assert_ne!(first, second);
        let (old, new) = (
            adapter.record(first).unwrap(),
            adapter.record(second).unwrap(),
        );
        assert_eq!(old.start_time, Some(1000));
        assert_eq!(new.start_time, Some(2000));
        assert_eq!(new.incarnation, 1);
        assert!(!new.retired);
        // The old incarnation is retained with disjoint evidence.
        assert!(old.retired && old.last_seen_ns == 20 && new.first_seen_ns == 30);
    }

    #[test]
    fn forgotten_callers_release_their_incarnation_counters() {
        let (source, mut adapter) = adapter();
        source.spawn(4242, 1000);
        let first = adapter.admit(4242, AUTHORITY, 10).unwrap();
        source.kill(4242);
        let events = adapter.reconcile(&BTreeSet::new(), &mut |_| AUTHORITY, 20);
        assert!(matches!(events[0], CallerEvent::Exited { id, .. } if id == first));
        // A retained retired row still needs the pid's counter: a reused
        // pid must mint a distinct incarnation while any row is visible.
        adapter.prune_incarnations(|| false);
        assert_eq!(adapter.memory_lens().incarnations.len, 1);
        source.spawn(4242, 2000);
        let mut observed = BTreeSet::new();
        observed.insert(4242);
        let events = adapter.reconcile(&observed, &mut |_| AUTHORITY, 30);
        let _second = match &events[0] {
            CallerEvent::Admitted { id } => *id,
            other => panic!("expected admission, got {other:?}"),
        };
        assert_eq!(
            adapter.record(first).unwrap().incarnation,
            0,
            "the retained first row keeps its evidence"
        );
        // Forget both rendered/retired rows: the counter is released and
        // the per-ever pid map cannot grow with capture length.
        assert!(adapter.forget_caller(first));
        let second = adapter.live_id(4242).unwrap();
        source.kill(4242);
        adapter.reconcile(&BTreeSet::new(), &mut |_| AUTHORITY, 40);
        assert!(adapter.forget_caller(second));
        adapter.prune_incarnations(|| false);
        assert_eq!(
            adapter.memory_lens().incarnations.len,
            0,
            "no retained row holds the pid any more"
        );
        // The pid may be reused with a fresh admission order: nothing
        // that could collide (a retained row with the same identity)
        // remains.
        source.spawn(4242, 3000);
        let third = adapter.admit(4242, AUTHORITY, 50).unwrap();
        assert_eq!(adapter.record(third).unwrap().incarnation, 0);
        adapter.prune_incarnations(|| false);
        assert_eq!(adapter.memory_lens().incarnations.len, 1);
    }

    #[test]
    fn live_reuse_without_a_quiet_period_still_splits() {
        let (source, mut adapter) = adapter();
        source.spawn(99, 50);
        let first = adapter.admit(99, AUTHORITY, 10).unwrap();
        // The generation turns over between passes with no quiet period:
        // the pin dies and a new generation answers at once.
        source.kill(99);
        source.spawn(99, 60);
        let mut observed = BTreeSet::new();
        observed.insert(99);
        let events = adapter.reconcile(&observed, &mut |_| AUTHORITY, 20);
        assert_eq!(events.len(), 1);
        let second = match &events[0] {
            CallerEvent::Reused { old, new } => {
                assert_eq!(*old, first);
                *new
            }
            other => panic!("expected reuse, got {other:?}"),
        };
        assert_ne!(first, second);
        assert_eq!(
            adapter.record(first).unwrap().lifecycle,
            CallerLifecycle::Exited
        );
        assert_eq!(adapter.record(second).unwrap().start_time, Some(60));
    }

    #[test]
    fn unreadable_turnover_retires_unknown_never_exited() {
        let (source, mut adapter) = adapter();
        source.spawn(99, 50);
        let first = adapter.admit(99, AUTHORITY, 10).unwrap();
        // The generation turns over and the pid's current state goes
        // unreadable at once: the pin dies, liveness answers, but no
        // identity read can prove the turnover.
        source.kill(99);
        source.spawn(99, 60);
        source.blind(99);
        let mut observed = BTreeSet::new();
        observed.insert(99);
        let events = adapter.reconcile(&observed, &mut |_| AUTHORITY, 20);
        assert_eq!(events.len(), 1);
        assert!(matches!(events[0], CallerEvent::Reused { old, .. } if old == first));
        assert_eq!(
            adapter.record(first).unwrap().lifecycle,
            CallerLifecycle::Unknown
        );
    }

    #[test]
    fn scoped_retirement_pages_eventually_check_later_live_callers() {
        let (source, mut adapter) = adapter();
        for pid in 1..=257 {
            source.spawn(pid, 500);
            adapter.admit(pid, AUTHORITY, 50).unwrap();
        }
        let later = adapter.live_id(257).unwrap();
        source.exec(257, 200, "/bin/later-image");
        for _ in 0..3 {
            adapter.reconcile_scoped(100, &mut || true);
        }
        assert!(adapter.record(later).unwrap().retired);
        assert_eq!(adapter.live_id(257), None);
        assert_eq!(
            adapter.len(),
            257,
            "no successor inherited scope membership"
        );
    }

    #[test]
    fn exec_retires_the_old_image_and_admits_the_new() {
        let (source, mut adapter) = adapter();
        source.spawn(7, 500);
        let first = adapter.admit(7, AUTHORITY, 10).unwrap();
        // Same pid, same generation, new image: leader or nonleader exec.
        source.exec(7, 200, "/bin/other");
        let mut observed = BTreeSet::new();
        observed.insert(7);
        let events = adapter.reconcile(&observed, &mut |_| AUTHORITY, 20);
        assert_eq!(events.len(), 1);
        let second = match &events[0] {
            CallerEvent::ExecRetired { old, new } => {
                assert_eq!(*old, first);
                *new
            }
            other => panic!("expected exec retirement, got {other:?}"),
        };
        let (old, new) = (
            adapter.record(first).unwrap(),
            adapter.record(second).unwrap(),
        );
        assert_eq!(old.lifecycle, CallerLifecycle::ExecRetired);
        assert!(old.retired);
        assert_eq!(old.start_time, new.start_time);
        assert_eq!(new.exe.as_ref().unwrap().ino, 200);
        assert_eq!(new.incarnation, 1);
    }

    #[test]
    fn a_native_exec_transition_retires_a_live_caller_and_ignores_a_retired_one() {
        let (source, mut adapter) = adapter();
        source.spawn(7, 500);
        let first = adapter.admit(7, AUTHORITY, 10).unwrap();
        let events = adapter.exec_transition(first, &mut |_| AUTHORITY, 20);
        let [CallerEvent::ExecRetired { old, new }] = events.as_slice() else {
            panic!("{events:?}");
        };
        assert_eq!(*old, first);
        let retired = adapter.record(first).unwrap();
        assert_eq!(retired.lifecycle, CallerLifecycle::ExecRetired);
        assert!(retired.retired);
        let successor = adapter.record(*new).unwrap();
        assert_eq!(successor.first_seen_ns, 20);
        assert_eq!(adapter.live_id(7), Some(*new));
        // A second proof for the retired incarnation changes nothing.
        assert!(
            adapter
                .exec_transition(first, &mut |_| AUTHORITY, 30)
                .is_empty()
        );
        assert_eq!(adapter.live_id(7), Some(*new));
        assert_eq!(adapter.len(), 2);
    }

    #[test]
    fn zombies_are_gone_and_refuse_admission() {
        // A real zombie: spawned, exited, deliberately unreaped until
        // the end of the test. `std::process::Child` never reaps on its
        // own, so the pid stays a zombie while we probe it.
        let mut child = std::process::Command::new("true").spawn().unwrap();
        let pid = child.id();
        let deadline = std::time::Instant::now() + std::time::Duration::from_secs(10);
        while !process_is_zombie(pid) {
            assert!(
                std::time::Instant::now() < deadline,
                "spawned `true` never became observable as exited"
            );
            std::thread::sleep(std::time::Duration::from_millis(5));
        }
        // The generation is dead but `/proc` still parses — exactly the
        // case that used to re-admit every pass as "PID reuse".
        assert!(process_start_time(pid).is_ok());
        assert!(!crate::process::generation_gone(pid));
        let source = OsProcessSource;
        assert!(source.gone(pid));
        let mut adapter = CallerAdapter::new(
            OsProcessSource,
            CallerRegistry::new(RegistryLimits::default_limits()).semantic_storage_reserver(),
        );
        let error = adapter.admit(pid, AUTHORITY, 10).unwrap_err();
        assert!(
            format!("{error:#}").contains("no live process"),
            "zombie admission must fail honestly, got {error:#}"
        );
        assert!(adapter.live_id(pid).is_none());
        child.wait().unwrap();
    }

    #[test]
    fn affirmative_leader_proof_needs_a_pidfd_a_live_pin_and_a_live_stat() {
        // The production proof's three arms, each isolated: a held
        // pidfd for a live process proves; a tick-only fallback pin
        // never proves even with a live stat; a dead stat refuses even
        // with a held pin; and a lapsed pin refuses even with a live
        // stat. Cross-pid pairs keep each arm deterministic.
        let source = OsProcessSource;
        let live = std::process::id();
        let pin = OsProcessSource.open(live).unwrap();
        assert!(pin.has_pidfd(), "the test host grants pidfds");
        assert!(
            source.leader_proven_live(live, &pin),
            "a held pidfd plus a live stat proves"
        );
        let fallback = PidPin::test_pidfd_fallback(live, pin.start_time());
        assert!(
            !source.leader_proven_live(live, &fallback),
            "a tick-only pin never proves, even with a live stat"
        );
        let mut child = std::process::Command::new("true").spawn().unwrap();
        let dead = child.id();
        let deadline = std::time::Instant::now() + std::time::Duration::from_secs(10);
        while !process_is_zombie(dead) {
            assert!(
                std::time::Instant::now() < deadline,
                "spawned `true` never became observable as exited"
            );
            std::thread::sleep(std::time::Duration::from_millis(5));
        }
        let dead_pin = OsProcessSource.open(dead).unwrap();
        assert!(
            !source.leader_proven_live(dead, &pin),
            "a dead stat refuses, even with a held pin"
        );
        child.wait().unwrap();
        assert!(
            !source.leader_proven_live(live, &dead_pin),
            "a lapsed pin refuses, even with a live stat"
        );
    }

    #[test]
    fn unobservable_pids_are_admit_failed_events_not_silence() {
        let (_source, mut adapter) = adapter();
        let mut observed = BTreeSet::new();
        observed.insert(1234);
        let events = adapter.reconcile(&observed, &mut |_| AUTHORITY, 10);
        assert_eq!(events.len(), 1);
        assert!(matches!(
            events[0],
            CallerEvent::AdmitFailed { pid: 1234, .. }
        ));
    }

    #[test]
    fn registry_limits_reject_empty_envelopes() {
        for limits in [
            (0, 1, 1, 1, 1, 1),
            (1, 0, 1, 1, 1, 1),
            (1, 1, 0, 1, 1, 1),
            (1, 1, 1, 0, 1, 1),
            (1, 1, 1, 1, 0, 1),
            (1, 1, 1, 1, 1, 0),
        ] {
            assert!(
                RegistryLimits::new(limits.0, limits.1, limits.2, limits.3, limits.4, limits.5)
                    .is_err(),
                "envelope {limits:?} must be refused"
            );
        }
        assert!(RegistryLimits::new(1, 1, 1, 1, 1, 1).is_ok());
    }

    fn registry() -> CallerRegistry {
        CallerRegistry::new(RegistryLimits::default_limits())
    }

    #[test]
    fn folded_reducer_past_the_run_wide_mechanism_bound_counts_overflow() {
        // Run-wide half of the reducer overflow guard: with the global
        // mechanism count already at its bound, one more mechanism
        // folds into the typed overflow with its calls preserved,
        // never silently dropped. Killing twin for the
        // `mechs_global >= MAX_FOLDED_MECHANISMS_GLOBAL` clause:
        // dropping the clause retains the row and this fails. (The
        // per-module half has its own twin with nonzero errors.)
        fn sign_init() -> SemanticCall {
            SemanticCall {
                function: "C_SignInit".into(),
                rv: 0,
                session: 7,
                mechanism: 0x000d,
                capture: p11scope_ebpf_common::capture::MECHANISM_VALUE
                    | p11scope_ebpf_common::capture::OUTPUT_NON_NULL,
                ts_ns: 100,
                ..SemanticCall::default()
            }
        }
        let mut registry = registry();
        let info = module_info("/lib/a.so", 11, AdmissionState::Admitted);
        let key = info.key.clone();
        registry.note_mapping(CallerId(0), 50, info, 100);
        registry.publish();
        registry.observe_semantic(CallerId(0), &key, sign_init());
        registry.publish();
        let id = registry.module_id_for(&key).unwrap();
        let semantics = registry
            .edges
            .get_mut(&(CallerId(0), id))
            .expect("edge retained")
            .semantics
            .take()
            .expect("materialized feed");
        assert!(semantics.has_claims());
        let mut departed = DepartedUse::default();
        let mut global = MAX_FOLDED_MECHANISMS_GLOBAL;
        CallerRegistry::fold_reducer(&mut departed, &mut global, semantics);
        assert!(
            departed.mechs.is_empty(),
            "nothing is retained past the run-wide bound"
        );
        assert_eq!(departed.mechs_overflow, 1);
        assert_eq!(departed.mechs_overflow_calls, 1);
        assert_eq!(departed.mechs_overflow_errors, 0);
    }

    #[test]
    fn staged_instance_invalidations_counts_one_retire_caller() {
        // Positive control for the void-entry proof twins' zero pin:
        // one staged caller retirement counts exactly one, a staged
        // gap counts nothing, and an empty staging counts zero.
        let mut registry = registry();
        assert_eq!(
            registry.staged_instance_invalidations_for_test(),
            0,
            "premise: empty staging counts zero"
        );
        registry.retire_caller(CallerId(1), "test retirement".to_string(), 0);
        assert_eq!(
            registry.staged_instance_invalidations_for_test(),
            1,
            "one staged caller retirement counts one"
        );
        registry.record_gap(RegistryGap {
            caller: None,
            module: None,
            pid: None,
            subject: "test gap".to_string(),
            reason: "test reason".to_string(),
            budget: None,
            units: None,
        });
        assert_eq!(
            registry.staged_instance_invalidations_for_test(),
            1,
            "a staged gap is not an instance invalidation"
        );
    }

    #[test]
    fn facts_stage_behind_publish_and_revision_advances() {
        let mut registry = registry();
        assert_eq!(
            (registry.facts_revision(), registry.published_revision()),
            (1, 0)
        );
        let key = ModuleKey::physical(8, 1, 11, Some("sha0011".into()), "/lib/a.so");
        registry.note_mapping(
            CallerId(0),
            50,
            module_info("/lib/a.so", 11, AdmissionState::Admitted),
            100,
        );
        // Staged: invisible until the batch publishes.
        assert!(registry.module_id_for(&key).is_none());
        assert_eq!(registry.publish(), 1);
        let id = registry.module_id_for(&key).unwrap();
        assert_eq!(id, ModuleId(0));
        assert_eq!(
            (registry.facts_revision(), registry.published_revision()),
            (2, 2)
        );
        let edge = registry.edge(CallerId(0), id).unwrap();
        assert_eq!(edge.mapping, MappingState::Mapped);
        assert_eq!(
            (edge.mapping_first_seen_ns, edge.mapping_last_seen_ns),
            (100, 100)
        );
    }

    #[test]
    fn entry_counts_saturate_with_an_explicit_flag_and_keep_recency() {
        let mut registry = registry();
        let info = module_info("/lib/a.so", 11, AdmissionState::Admitted);
        let key = info.key.clone();
        registry.note_mapping(CallerId(0), 50, info, 100);
        registry.observe_entries(CallerId(0), &key, MAX_EDGE_ENTRY_COUNT - 1, 110);
        registry.observe_entries(CallerId(0), &key, 5, 120);
        registry.publish();
        let id = registry.module_id_for(&key).unwrap();
        let edge = registry.edge(CallerId(0), id).unwrap();
        assert_eq!(edge.entry_count, MAX_EDGE_ENTRY_COUNT);
        assert!(edge.entry_saturated);
        // The count stopped; recency did not.
        assert_eq!(edge.entry_first_seen_ns, Some(110));
        assert_eq!(edge.entry_last_seen_ns, Some(120));
        assert_eq!(registry.entry_observation(edge), EntryObservation::Observed);
        assert!(registry.entry_active_within(edge, 130, 20));
        assert!(!registry.entry_active_within(edge, 200, 20));
    }

    #[test]
    fn mapping_evidence_never_moves_entry_recency() {
        let mut registry = registry();
        let info = module_info("/lib/a.so", 11, AdmissionState::Admitted);
        let key = info.key.clone();
        registry.note_mapping(CallerId(0), 50, info.clone(), 100);
        registry.publish();
        registry.note_mapping(CallerId(0), 50, info, 500);
        registry.publish();
        let id = registry.module_id_for(&key).unwrap();
        let edge = registry.edge(CallerId(0), id).unwrap();
        assert_eq!(edge.mapping_last_seen_ns, 500);
        assert_eq!(edge.entry_count, 0);
        assert_eq!(edge.entry_last_seen_ns, None);
        // Mapped but quiet: no feed, no entries — unknown, never active.
        assert_eq!(
            registry.entry_observation(edge),
            EntryObservation::UnknownUnavailable
        );
        assert!(!registry.entry_active_within(edge, 500, 1_000_000));
    }

    #[test]
    fn double_load_notes_latch_fail_closed_gap_once_and_unlatch() {
        // F7b: a double-loaded mapping note latches the edge (later
        // calls void), pushes the named gap exactly once per
        // false→true transition, and a later single-load note
        // unlatches so calls attribute again.
        fn sign_init() -> SemanticCall {
            SemanticCall {
                function: "C_SignInit".into(),
                rv: 0,
                session: 7,
                mechanism: 0x000d,
                capture: p11scope_ebpf_common::capture::MECHANISM_VALUE
                    | p11scope_ebpf_common::capture::OUTPUT_NON_NULL,
                ts_ns: 100,
                ..SemanticCall::default()
            }
        }
        let mut registry = registry();
        let mut info = module_info("/lib/nss.so", 12, AdmissionState::Admitted);
        let key = info.key.clone();
        info.double_loaded = true;
        registry.note_mapping(CallerId(0), 50, info, 100);
        registry.publish();
        let id = registry.module_id_for(&key).unwrap();
        assert!(registry.edge(CallerId(0), id).unwrap().double_loaded);
        registry.observe_semantic(CallerId(0), &key, sign_init());
        registry.publish();
        let edge = registry.edge(CallerId(0), id).unwrap();
        let state = edge.semantics.as_ref().expect("materialized feed");
        assert!(!state.has_claims());
        assert_eq!(
            state.label(),
            crate::semantics_edge::SEMANTIC_UNKNOWN_DOUBLE_LOAD
        );
        let gaps = registry.gaps();
        assert_eq!(gaps.len(), 1);
        assert_eq!(gaps[0].subject, "same-file double-load detected");
        assert_eq!(gaps[0].caller, Some(CallerId(0)));
        assert_eq!(gaps[0].module, Some(id));
        // A steady double-load re-note: still latched, no second gap.
        let mut info = module_info("/lib/nss.so", 12, AdmissionState::Admitted);
        info.double_loaded = true;
        registry.note_mapping(CallerId(0), 50, info, 200);
        registry.publish();
        assert!(registry.edge(CallerId(0), id).unwrap().double_loaded);
        assert_eq!(registry.gaps().len(), 1);
        // A resolved double-load unlatches; later calls attribute.
        let info = module_info("/lib/nss.so", 12, AdmissionState::Admitted);
        registry.note_mapping(CallerId(0), 50, info, 300);
        registry.publish();
        assert!(!registry.edge(CallerId(0), id).unwrap().double_loaded);
        assert_eq!(registry.gaps().len(), 1);
        registry.observe_semantic(CallerId(0), &key, sign_init());
        registry.publish();
        let state = registry
            .edge(CallerId(0), id)
            .unwrap()
            .semantics
            .as_ref()
            .unwrap();
        assert!(state.has_claims());
        assert_eq!(state.started(), 1);
    }

    #[test]
    fn refused_modules_report_unknown_not_admitted_with_zero_invented_calls() {
        let mut registry = registry();
        let info = ModuleInfo {
            admission: AdmissionState::Refused,
            admission_class: Some("closure-array".into()),
            admission_endpoints: None,
            admission_reasons: vec!["closure arrays are not attached".into()],
            ..module_info("/lib/nss.so", 12, AdmissionState::Refused)
        };
        let key = info.key.clone();
        registry.note_mapping(CallerId(0), 50, info, 100);
        registry.publish();
        let id = registry.module_id_for(&key).unwrap();
        let edge = registry.edge(CallerId(0), id).unwrap();
        assert_eq!(edge.entry_count, 0);
        assert_eq!(
            registry.entry_observation(edge),
            EntryObservation::UnknownNotAdmitted
        );
        let module = registry.module(id).unwrap();
        assert_eq!(module.admission, AdmissionState::Refused);
        assert_eq!(module.admission_reasons.len(), 1);
    }

    #[test]
    fn retirement_freezes_counts_and_ends_edges_with_evidence_retained() {
        let mut registry = registry();
        let info = module_info("/lib/a.so", 11, AdmissionState::Admitted);
        let key = info.key.clone();
        registry.note_mapping(CallerId(0), 50, info, 100);
        registry.observe_entries(CallerId(0), &key, 7, 110);
        registry.publish();
        registry.retire_caller(
            CallerId(0),
            "process exited (pid names no process)".into(),
            120,
        );
        registry.observe_entries(CallerId(0), &key, 100, 130);
        registry.publish();
        let id = registry.module_id_for(&key).unwrap();
        let edge = registry.edge(CallerId(0), id).unwrap();
        assert_eq!(edge.mapping, MappingState::Ended);
        // Frozen: the post-retirement batch changed nothing.
        assert_eq!(edge.entry_count, 7);
        assert_eq!(edge.entry_last_seen_ns, Some(110));
    }

    #[test]
    fn entries_without_mappings_are_dropped_with_a_gap() {
        let mut registry = registry();
        let key = ModuleKey::physical(8, 1, 77, Some("sha0077".into()), "/lib/ghost.so");
        registry.observe_entries(CallerId(0), &key, 3, 100);
        registry.publish();
        assert!(registry.module_id_for(&key).is_none());
        assert_eq!(registry.gaps().len(), 1);
        assert_eq!(registry.gaps()[0].subject, "entry without mapping evidence");
    }

    #[test]
    fn capacity_exhaustion_drops_with_a_gap_never_an_eviction() {
        let mut registry = CallerRegistry::new(RegistryLimits::new(8, 1, 8, 8, 64, 8).unwrap());
        registry.note_mapping(
            CallerId(0),
            50,
            module_info("/lib/a.so", 11, AdmissionState::Admitted),
            100,
        );
        registry.note_mapping(
            CallerId(0),
            50,
            module_info("/lib/b.so", 12, AdmissionState::Admitted),
            100,
        );
        registry.publish();
        assert_eq!(registry.modules().count(), 1);
        assert!(
            registry
                .gaps()
                .iter()
                .any(|gap| gap.subject == "module capacity exhausted")
        );
        // The retained module is untouched: no eviction rewrote history.
        let key = ModuleKey::physical(8, 1, 11, Some("sha0011".into()), "/lib/a.so");
        assert!(registry.module_id_for(&key).is_some());
    }

    #[test]
    fn tiny_gap_bound_keeps_first_n_and_counts_the_rest_exactly() {
        // The `--max-gaps 3` shape: retention is first-N-wins and the
        // suppression counter accounts every gap past the bound, so
        // retained + suppressed always equals total evidence.
        let mut registry =
            CallerRegistry::new(RegistryLimits::new(64, 64, 64, 3, 1 << 20, 64).unwrap());
        for n in 0..10 {
            registry.record_gap(RegistryGap {
                caller: None,
                module: None,
                pid: Some(100 + n),
                subject: format!("subject-{n}"),
                reason: format!("reason-{n}"),
                budget: None,
                units: None,
            });
        }
        registry.publish();
        assert_eq!(registry.gaps().len(), 3);
        assert_eq!(registry.gaps_suppressed(), 7);
        assert_eq!(
            registry
                .gaps()
                .iter()
                .map(|gap| gap.pid)
                .collect::<Vec<_>>(),
            vec![Some(100), Some(101), Some(102)]
        );
    }

    #[test]
    fn default_gap_bound_retains_8192_distinct_gaps() {
        // The default `--max-gaps` bound: 8,192 distinct gaps retain
        // with nothing suppressed, and the 8,193rd counts suppressed
        // exactly. First-N-wins, like the tiny-bound twin above.
        let mut registry = registry();
        for n in 0..8192 {
            registry.record_gap(RegistryGap {
                caller: None,
                module: None,
                pid: Some(n),
                subject: format!("subject-{n}"),
                reason: format!("reason-{n}"),
                budget: None,
                units: None,
            });
        }
        registry.publish();
        assert_eq!(registry.gaps().len(), 8192);
        assert_eq!(registry.gaps_suppressed(), 0);
        registry.record_gap(RegistryGap {
            caller: None,
            module: None,
            pid: Some(8192),
            subject: "subject-8192".into(),
            reason: "reason-8192".into(),
            budget: None,
            units: None,
        });
        registry.publish();
        assert_eq!(registry.gaps().len(), 8192);
        assert_eq!(registry.gaps_suppressed(), 1);
    }

    /// Verdict classes of retained rows (v0.7.2 I1/I4/I5): a pending
    /// loss row resolves to a typed note by exact identity, a later loss
    /// recording returns it to `Loss`, a note never lowers a loss row,
    /// a cleared note re-raises on recurrence, and a classification of
    /// a non-retained row changes nothing. The record compared is the
    /// typed `(gap, repeats, class)` table, exactly.
    #[test]
    fn gap_classes_resolve_recur_and_never_lower_a_loss() {
        use super::{GapClass, NoteKind};
        let table = |registry: &CallerRegistry| -> Vec<(String, u64, GapClass)> {
            registry
                .gaps()
                .iter()
                .zip(registry.gap_repeats())
                .zip(registry.gap_classes())
                .map(|((gap, repeats), class)| (gap.subject.clone(), *repeats, *class))
                .collect()
        };
        let row = |subject: &str| RegistryGap {
            caller: Some(CallerId(3)),
            module: None,
            pid: Some(30),
            subject: subject.into(),
            reason: "r".into(),
            budget: None,
            units: None,
        };
        let mut registry = registry();
        registry.record_gap(row("delay"));
        registry.classify_gap(
            row("never-recorded"),
            GapClass::Note(NoteKind::ActivationDeferred),
        );
        registry.publish();
        assert_eq!(table(&registry), vec![("delay".into(), 1, GapClass::Loss)]);
        registry.classify_gap(row("delay"), GapClass::Note(NoteKind::ActivationDeferred));
        registry.publish();
        assert_eq!(
            table(&registry),
            vec![(
                "delay".into(),
                1,
                GapClass::Note(NoteKind::ActivationDeferred)
            )],
            "a resolved delay is a note"
        );
        registry.record_gap(row("delay"));
        registry.publish();
        assert_eq!(
            table(&registry),
            vec![("delay".into(), 2, GapClass::Loss)],
            "a recurring delay is pending again"
        );
        registry.record_note(row("delay"), NoteKind::ActivationDeferred);
        registry.publish();
        assert_eq!(
            table(&registry),
            vec![("delay".into(), 3, GapClass::Loss)],
            "a note recording never lowers a loss row"
        );
        registry.record_note(row("demoted"), NoteKind::MemberDemoted);
        registry.classify_gap(row("demoted"), GapClass::Cleared);
        registry.publish();
        assert_eq!(
            table(&registry)[1],
            ("demoted".into(), 1, GapClass::Cleared)
        );
        registry.record_note(row("demoted"), NoteKind::MemberDemoted);
        registry.publish();
        assert_eq!(
            table(&registry)[1],
            ("demoted".into(), 2, GapClass::Note(NoteKind::MemberDemoted)),
            "a cleared note re-raises when it recurs"
        );
        assert_eq!(
            (registry.gaps_suppressed(), registry.notes_suppressed()),
            (0, 0)
        );
    }

    /// A distinct note past the gap bound counts in `notes_suppressed`,
    /// never in `gaps_suppressed` (it records no loss); a distinct loss
    /// past the bound still counts in `gaps_suppressed`.
    #[test]
    fn suppressed_notes_count_apart_from_suppressed_gaps() {
        use super::NoteKind;
        let mut registry =
            CallerRegistry::new(RegistryLimits::new(64, 64, 64, 1, 1 << 20, 64).unwrap());
        let row = |n: u32| RegistryGap {
            caller: None,
            module: None,
            pid: Some(n),
            subject: format!("s{n}"),
            reason: "r".into(),
            budget: None,
            units: None,
        };
        registry.record_gap(row(0));
        registry.record_note(row(1), NoteKind::FoldDeferredOversized);
        registry.record_note(row(1), NoteKind::FoldDeferredOversized);
        registry.record_gap(row(2));
        registry.publish();
        assert_eq!(registry.gaps().len(), 1);
        assert_eq!(
            (registry.gaps_suppressed(), registry.notes_suppressed()),
            (1, 1)
        );
    }

    /// No identity is ever suppressed as both a note and a loss: the
    /// suppression memory is keyed by identity alone, so a repeat with
    /// the other class would count in neither counter. Debug builds
    /// assert against it (no production identity is recorded both
    /// ways).
    #[test]
    #[should_panic(expected = "suppressed as both")]
    fn same_identity_suppressed_as_note_and_loss_trips_the_debug_assert() {
        use super::NoteKind;
        let mut registry =
            CallerRegistry::new(RegistryLimits::new(64, 64, 64, 1, 1 << 20, 64).unwrap());
        registry.record_gap(RegistryGap {
            caller: None,
            module: None,
            pid: Some(0),
            subject: "filler".into(),
            reason: "r".into(),
            budget: None,
            units: None,
        });
        let row = RegistryGap {
            caller: None,
            module: None,
            pid: Some(7),
            subject: "s".into(),
            reason: "r".into(),
            budget: None,
            units: None,
        };
        registry.record_note(row.clone(), NoteKind::FoldDeferredOversized);
        registry.record_gap(row);
        registry.publish();
    }

    fn collapse_gap() -> RegistryGap {
        RegistryGap {
            caller: None,
            module: None,
            pid: None,
            subject: "overlay collapse".into(),
            reason: "two overlay instances map one inode".into(),
            budget: None,
            units: None,
        }
    }

    #[test]
    fn a_twenty_pass_run_publishes_one_collapse_gap_with_twenty_repeats() {
        let mut registry = registry();
        for _ in 0..20 {
            registry.record_gap(collapse_gap());
            registry.publish();
        }
        assert_eq!(registry.gaps().len(), 1, "{:?}", registry.gaps());
        assert_eq!(registry.gap_repeats(), &[20]);
        assert_eq!(registry.gaps_suppressed(), 0);
    }

    #[test]
    fn duplicates_within_one_pass_count_too() {
        let mut registry = registry();
        registry.record_gap(collapse_gap());
        registry.record_gap(collapse_gap());
        registry.publish();
        assert_eq!(registry.gaps().len(), 1);
        assert_eq!(registry.gap_repeats(), &[2]);
    }

    #[test]
    fn demoted_placements_fold_into_one_counted_gap_per_module() {
        // Round 4, window anchor, folded: three demoted placements (two
        // callers on a.so, one on b.so) retain one counted row per
        // module instead of one row per caller. Each row keeps
        // `repeats` 1: the count lives in the reason. Placements
        // accumulate silently; the settle disclosure retains the rows.
        let mut registry = registry();
        let info_a = module_info("/lib/a.so", 11, AdmissionState::Admitted);
        let key_a = info_a.key.clone();
        let info_b = module_info("/lib/b.so", 12, AdmissionState::Admitted);
        let key_b = info_b.key.clone();
        registry.note_mapping(CallerId(0), 50, info_a.clone(), 100);
        registry.note_mapping(CallerId(1), 51, info_a, 100);
        registry.note_mapping(CallerId(2), 52, info_b, 100);
        registry.publish();
        registry.note_counted_use(CallerId(0), &key_a, 5, 110, 120, 3);
        registry.note_counted_use(CallerId(1), &key_a, 7, 130, 140, 4);
        registry.note_counted_use(CallerId(2), &key_b, 9, 150, 160, 2);
        registry.publish();
        assert!(
            !registry
                .gaps()
                .iter()
                .any(|gap| gap.subject == DEMOTED_COUNT_PLACED),
            "placements stay silent until settle: {:?}",
            registry.gaps()
        );
        registry.stage_settled_aggregates();
        registry.publish();
        let markers: Vec<_> = registry
            .gaps()
            .iter()
            .filter(|gap| gap.subject == DEMOTED_COUNT_PLACED)
            .collect();
        assert_eq!(markers.len(), 2, "{:?}", registry.gaps());
        assert_eq!(registry.gaps().len(), 2, "{:?}", registry.gaps());
        let id_a = registry.module_id_for(&key_a).unwrap();
        let id_b = registry.module_id_for(&key_b).unwrap();
        for marker in &markers {
            assert_eq!(marker.caller, None, "{marker:?}");
        }
        assert_eq!(registry.gap_repeats(), &[1, 1]);
        let row_a = markers.iter().find(|gap| gap.module == Some(id_a)).unwrap();
        let row_b = markers.iter().find(|gap| gap.module == Some(id_b)).unwrap();
        assert!(
            row_a.reason.contains("(2 placements)"),
            "two placements on a.so: {}",
            row_a.reason
        );
        assert!(
            row_b.reason.contains("(1 placement)"),
            "one placement on b.so: {}",
            row_b.reason
        );
    }

    #[test]
    fn distinct_gaps_each_appear_and_count_their_own_repeats() {
        // Every published field is identity: a gap differing in any one
        // field is a different gap.
        let base = collapse_gap();
        let variants = [
            RegistryGap {
                caller: Some(CallerId(1)),
                ..base.clone()
            },
            RegistryGap {
                module: Some(ModuleId(1)),
                ..base.clone()
            },
            RegistryGap {
                pid: Some(7),
                ..base.clone()
            },
            RegistryGap {
                subject: "other".into(),
                ..base.clone()
            },
            RegistryGap {
                reason: "other".into(),
                ..base.clone()
            },
            RegistryGap {
                budget: Some(BudgetRefusal {
                    resource: "callers",
                    limit: 1,
                    requested: 2,
                }),
                ..base.clone()
            },
            RegistryGap {
                budget: Some(BudgetRefusal {
                    resource: "callers",
                    limit: 1,
                    requested: 3,
                }),
                ..base.clone()
            },
        ];
        let mut registry = registry();
        for pass in 0..3 {
            registry.record_gap(base.clone());
            for variant in &variants {
                registry.record_gap(variant.clone());
            }
            registry.publish();
            assert_eq!(registry.gaps().len(), 1 + variants.len(), "pass {pass}");
        }
        assert_eq!(registry.gap_repeats(), &[3; 8]);
        assert_eq!(registry.gaps()[0], base, "first occurrence keeps its place");
    }

    #[test]
    fn duplicates_never_consume_the_gap_budget() {
        let mut registry =
            CallerRegistry::new(RegistryLimits::new(64, 64, 64, 3, 1 << 20, 64).unwrap());
        for pass in 0..10 {
            for n in 0..3 {
                registry.record_gap(RegistryGap {
                    pid: Some(100 + n),
                    subject: format!("subject-{n}"),
                    ..collapse_gap()
                });
            }
            registry.publish();
            assert_eq!(registry.gaps().len(), 3, "pass {pass}");
            assert_eq!(registry.gaps_suppressed(), 0, "pass {pass}: duplicates");
        }
        assert_eq!(registry.gap_repeats(), &[10, 10, 10]);
        // A genuinely new gap past the full budget is the only thing
        // that suppresses.
        registry.record_gap(RegistryGap {
            subject: "late".into(),
            ..collapse_gap()
        });
        registry.publish();
        assert_eq!(registry.gaps().len(), 3);
        assert_eq!(registry.gaps_suppressed(), 1);
    }

    #[test]
    fn a_suppressed_gap_that_recurs_is_counted_once() {
        let mut registry =
            CallerRegistry::new(RegistryLimits::new(64, 64, 64, 2, 1 << 20, 64).unwrap());
        for n in 0..2 {
            registry.record_gap(RegistryGap {
                pid: Some(n),
                ..collapse_gap()
            });
        }
        registry.publish();
        for _ in 0..10 {
            registry.record_gap(collapse_gap());
            registry.publish();
        }
        assert_eq!(registry.gaps().len(), 2);
        assert_eq!(registry.gaps_suppressed(), 1, "one distinct suppressed gap");
        registry.record_gap(RegistryGap {
            subject: "second".into(),
            ..collapse_gap()
        });
        registry.record_gap(collapse_gap());
        registry.publish();
        assert_eq!(registry.gaps_suppressed(), 2);
    }

    #[test]
    fn suppressed_gap_memory_is_bounded_and_overflow_over_counts() {
        let mut registry =
            CallerRegistry::new(RegistryLimits::new(64, 64, 64, 1, 1 << 20, 64).unwrap());
        registry.record_gap(collapse_gap());
        let extra = 10;
        let distinct = MAX_SUPPRESSED_GAP_MEMORY + extra;
        for round in 0..2 {
            for n in 0..distinct {
                registry.record_gap(RegistryGap {
                    pid: Some(n as u32 + 1),
                    ..collapse_gap()
                });
            }
            registry.publish();
            let expect = distinct + if round == 1 { extra } else { 0 };
            assert_eq!(registry.gaps_suppressed(), expect as u64, "round {round}");
        }
        assert!(registry.suppressed_seen.len() <= MAX_SUPPRESSED_GAP_MEMORY);
    }

    #[test]
    fn a_late_distinct_gap_is_retained_after_many_duplicate_passes() {
        let mut registry =
            CallerRegistry::new(RegistryLimits::new(64, 64, 64, 4, 1 << 20, 64).unwrap());
        for _ in 0..100 {
            registry.record_gap(collapse_gap());
            registry.publish();
        }
        registry.record_gap(RegistryGap {
            subject: "late".into(),
            ..collapse_gap()
        });
        registry.publish();
        assert_eq!(registry.gaps().len(), 2);
        assert_eq!(registry.gaps()[1].subject, "late");
        assert_eq!(registry.gap_repeats(), &[100, 1]);
        assert_eq!(registry.gaps_suppressed(), 0);
    }

    /// Fail-closed gate twin: reading the settled view while
    /// accumulators hold undisclosed counts panics. Mutation: remove
    /// the assert inside `settled_gaps_for_test` (or its gate) and
    /// this twin fails (no panic).
    #[test]
    #[should_panic(expected = "unsettled unrouted aggregates")]
    fn unsettled_row_read_panics_before_settle() {
        let mut registry = registry();
        registry.record_aggregated_unrouted(
            "semantic calls unrouted".into(),
            2,
            vec![("unobserved".into(), 2)],
            0,
        );
        registry.publish();
        let _ = registry.settled_gaps_for_test();
    }

    /// MECHANICAL (fail-closed settle sweep): shared unrouted-row
    /// readers go through the settled view, and every other
    /// retained-row scan for aggregate unrouted sheds in test code
    /// sits in a function that settles, runs a terminal path, or
    /// checks typed pending state first. A bare row scan cannot see
    /// silent accumulators, so presence and absence oracles alike
    /// fail closed here instead of false-passing. Pure slice
    /// scanners over caller-owned rows are allowlisted by name with
    /// the caller-owned justification; producer reason formatting
    /// never scans rows.
    #[test]
    fn unrouted_row_reads_settle_or_check_pending_first() {
        fn code(line: &str) -> &str {
            line.split("//").next().unwrap_or("")
        }
        fn enclosing_fn(lines: &[&str], site: usize) -> (String, usize) {
            for index in (0..site).rev() {
                let trimmed = lines[index].trim_start();
                for prefix in ["pub(crate) fn ", "pub fn ", "fn "] {
                    if let Some(rest) = trimmed.strip_prefix(prefix) {
                        let name: String = rest.split(['(', '<']).next().unwrap_or_default().into();
                        return (name, index);
                    }
                }
            }
            (String::new(), 0)
        }
        fn walk(dir: &std::path::Path, out: &mut Vec<std::path::PathBuf>) {
            let mut entries: Vec<_> = std::fs::read_dir(dir)
                .unwrap()
                .map(|entry| entry.unwrap().path())
                .collect();
            entries.sort();
            for path in entries {
                if path.is_dir() {
                    walk(&path, out);
                } else if path.extension().is_some_and(|ext| ext == "rs") {
                    out.push(path);
                }
            }
        }
        // Pure row-slice scanners: they never touch the registry, so
        // the settle obligation sits with their callers (verified at
        // each call site, not here).
        const SLICE_SCANNERS: &[&str] = &["r16_q1_coverage_fault_gap"];
        // Producer reason routing: formats a reason for an incoming
        // record, never scans retained rows.
        const ROUTING: &[&str] = &["aggregated_unrouted_reason"];
        // Terminal-report diagnostics: scan caller-owned JSON rows
        // from a finished report, never the live registry.
        const JSON_PRINTERS: &[&str] = &["print_scale_shed_reasons"];
        // Transitively covered (file, fn): these filter rows
        // already returned through the settled view by
        // `semantic_gap_subjects` (rowed above), so their own bodies
        // hold no direct registry read.
        const TRANSITIVE: &[(&str, &str)] = &[
            (
                "src/semantic_capture/tests/custody_chain_tests/sem3_feed.rs",
                "has_loss_subject",
            ),
            (
                "src/semantic_capture/tests/custody_chain_tests/sem4_feed.rs",
                "unrouted_reasons",
            ),
        ];
        // Shared readers that must go through the settled view (one
        // entry per definition site; duplicates across modules list
        // each file).
        const SETTLED_READERS: &[(&str, &str)] = &[
            (
                "src/discovery/inventory_coordinator/semantics.rs",
                "unrouted_gap_reasons",
            ),
            (
                "src/discovery/inventory_coordinator/semantics.rs",
                "unrouted_gap_calls",
            ),
            (
                "src/discovery/inventory_coordinator/semantics.rs",
                "unrouted_subject_calls",
            ),
            (
                "src/inventory/joint_stop_races_privileged_tests.rs",
                "sum_unrouted_disclosed",
            ),
            (
                "src/inventory/joint_stop_races_privileged_tests.rs",
                "count_callerless_gap_entries",
            ),
            (
                "src/inventory/privileged_tests.rs",
                "count_callerless_gap_entries",
            ),
            (
                "src/inventory/privileged_tests.rs",
                "joint_gaps_fingerprint",
            ),
            (
                "src/inventory/privileged_tests.rs",
                "observed_callerless_gaps",
            ),
            (
                "src/semantic_capture/tests/custody_chain_tests/sem1_feed.rs",
                "semantic_gap_subjects",
            ),
            (
                "src/semantic_capture/tests/custody_chain_tests/sem5_feed.rs",
                "unrouted_reasons",
            ),
        ];
        let root = std::path::PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("src");
        let mut files = Vec::new();
        walk(&root, &mut files);
        let mut bad = Vec::new();
        for (want_file, want_fn) in SETTLED_READERS {
            let path = std::path::PathBuf::from(env!("CARGO_MANIFEST_DIR")).join(want_file);
            let text = std::fs::read_to_string(&path).unwrap();
            let lines: Vec<&str> = text.lines().collect();
            let mut found = 0usize;
            for (index, line) in lines.iter().enumerate() {
                let trimmed = line.trim_start();
                for prefix in ["pub(crate) fn ", "pub(super) fn ", "pub fn ", "fn "] {
                    if let Some(rest) = trimmed.strip_prefix(prefix) {
                        let name: &str = rest.split(['(', '<']).next().unwrap_or_default();
                        if name == *want_fn {
                            found += 1;
                            let end = lines
                                .iter()
                                .enumerate()
                                .skip(index + 1)
                                .find_map(|(next, candidate)| {
                                    let head = candidate.trim_start();
                                    ["pub(crate) fn ", "pub(super) fn ", "pub fn ", "fn "]
                                        .iter()
                                        .any(|rule| head.starts_with(rule))
                                        .then_some(next)
                                })
                                .unwrap_or(lines.len());
                            let body = lines[index..end].join("\n");
                            if !body.contains("settled_gaps_for_test") {
                                bad.push(format!(
                                    "{want_file}::{want_fn} does not read through settled_gaps_for_test"
                                ));
                            }
                        }
                    }
                }
            }
            if found == 0 {
                bad.push(format!("{want_file}::{want_fn} not found"));
            }
        }
        for path in &files {
            let text = std::fs::read_to_string(path).unwrap();
            let lines: Vec<&str> = text.lines().collect();
            for (index, line) in lines.iter().enumerate() {
                let body = code(line);
                let is_scan = body.contains("== \"semantic calls unrouted")
                    || body.contains("!= \"semantic calls unrouted")
                    || body.contains("starts_with(\"semantic calls unrouted\")");
                if !is_scan {
                    continue;
                }
                // The guard's own subject dispatch routes to the
                // fail-closed call below it; it scans no rows.
                if body.contains("if subject.starts_with(\"semantic calls unrouted\")") {
                    continue;
                }
                let (name, start) = enclosing_fn(&lines, index);
                if SLICE_SCANNERS.contains(&name.as_str())
                    || ROUTING.contains(&name.as_str())
                    || JSON_PRINTERS.contains(&name.as_str())
                {
                    continue;
                }
                let rel = path
                    .strip_prefix(env!("CARGO_MANIFEST_DIR"))
                    .unwrap_or(path)
                    .to_string_lossy()
                    .trim_start_matches('/')
                    .to_string();
                if TRANSITIVE.contains(&(rel.as_str(), name.as_str())) {
                    continue;
                }
                let window = lines[start..=index].join("\n");
                let settled = [
                    "assert_no_pending_unrouted_for_test",
                    "settled_gaps_for_test",
                    "stage_settled_aggregates",
                    "settle_aggregates",
                    "disclose_settled_aggregates",
                    "unrouted_pending_entries_for_test",
                    "pending_aggregate_loss",
                    "commit_terminal_disclosures_for_final",
                ]
                .iter()
                .any(|token| window.contains(token));
                if !settled {
                    bad.push(format!(
                        "{}:{} in {name}: {body}",
                        path.display(),
                        index + 1
                    ));
                }
            }
        }
        assert!(
            bad.is_empty(),
            "unsettled unrouted row scans:\n{}",
            bad.join("\n")
        );
    }

    #[test]
    fn per_drain_unrouted_gaps_aggregate_into_one_counted_row() {
        // Suite flood: 746 per-drain "semantic calls unrouted from
        // other callers" rows (one per distinct shed count) filled
        // the 1024 budget. Repeated-subject drains must aggregate
        // into one counted row with summed calls. Drains accumulate
        // silently; the settle disclosure retains the row.
        let mut registry = registry();
        registry.record_aggregated_unrouted(
            "semantic calls unrouted from other callers".into(),
            5,
            vec![("NoFile".into(), 5)],
            2,
        );
        registry.publish();
        registry.record_aggregated_unrouted(
            "semantic calls unrouted from other callers".into(),
            7,
            vec![("NoFile".into(), 4), ("foreign".into(), 3)],
            2,
        );
        registry.publish();
        registry.record_aggregated_unrouted(
            "semantic calls unrouted from other callers".into(),
            3,
            vec![("foreign".into(), 3)],
            2,
        );
        registry.publish();
        assert!(registry.gaps().is_empty(), "{:?}", registry.gaps());
        registry.stage_settled_aggregates();
        registry.publish();
        assert_eq!(registry.gaps().len(), 1, "{:?}", registry.gaps());
        let gap = &registry.gaps()[0];
        assert_eq!(gap.subject, "semantic calls unrouted from other callers");
        assert!(
            gap.reason.starts_with("15 calls shed without a route ("),
            "summed total: {}",
            gap.reason
        );
        assert!(
            gap.reason.contains("NoFile=9"),
            "summed label: {}",
            gap.reason
        );
        assert!(
            gap.reason.contains("foreign=6"),
            "summed label: {}",
            gap.reason
        );
        // The oracle multiplies count by repeats: a summed row keeps
        // repeats 1, never drains.
        assert_eq!(registry.gap_repeats(), &[1]);
        assert_eq!(registry.gaps_suppressed(), 0);
    }

    #[test]
    fn per_stage_shed_filings_aggregate_into_one_counted_row() {
        // Per-tick shed counts must not mint a row per tick against
        // --max-gaps: repeated filings of one shed subject sum into a
        // single counted row with a stable identity, rewritten in
        // place like the unrouted aggregate.
        let mut registry = registry();
        registry.record_aggregated_shed("refresh interests refused".into(), 2, None);
        assert_eq!(
            registry.staged_aggregated_shed_for_test(),
            vec![("refresh interests refused".to_string(), 2, None)],
            "the staged filing is visible before it applies"
        );
        registry.publish();
        registry.record_aggregated_shed("refresh interests refused".into(), 3, None);
        registry.record_aggregated_shed("refresh interests refused".into(), 1, None);
        assert_eq!(
            registry.staged_aggregated_shed_for_test(),
            vec![
                ("refresh interests refused".to_string(), 3, None),
                ("refresh interests refused".to_string(), 1, None),
            ],
            "stagings queue in order"
        );
        registry.publish();
        registry.publish();
        assert_eq!(registry.gaps().len(), 1, "{:?}", registry.gaps());
        let gap = &registry.gaps()[0];
        assert_eq!(gap.subject, "refresh interests refused");
        assert_eq!(
            gap.reason,
            "6 refresh interests refused at the take boundary (requeue- or ingress-refused)",
            "summed total: {}",
            gap.reason
        );
        assert_eq!(registry.gap_repeats(), &[1]);
        assert_eq!(
            registry.gap_classes(),
            &[GapClass::Loss],
            "refusals stay a loss"
        );
        assert_eq!(registry.gaps_suppressed(), 0);
    }

    #[test]
    fn stale_shed_aggregates_into_one_note_row() {
        // Stale, moved and custody-lost interests are non-events, not
        // loss: their aggregate row is a note, so churn with only
        // stale interests never drives a PARTIAL verdict.
        let mut registry = registry();
        registry.record_aggregated_shed(
            "refresh interests shed".into(),
            4,
            Some(NoteKind::RefreshInterestsShed),
        );
        registry.publish();
        registry.record_aggregated_shed(
            "refresh interests shed".into(),
            2,
            Some(NoteKind::RefreshInterestsShed),
        );
        registry.publish();
        assert_eq!(registry.gaps().len(), 1, "{:?}", registry.gaps());
        let gap = &registry.gaps()[0];
        assert_eq!(gap.subject, "refresh interests shed");
        assert_eq!(
            gap.reason,
            "6 refresh interests shed at the take boundary (stale, moved or custody-lost)",
            "summed total: {}",
            gap.reason
        );
        assert_eq!(registry.gap_repeats(), &[1]);
        assert_eq!(
            registry.gap_classes(),
            &[GapClass::Note(NoteKind::RefreshInterestsShed)],
            "stale shed is a note, never a loss"
        );
        assert_eq!(registry.gaps_suppressed(), 0);
        assert_eq!(registry.notes_suppressed(), 0);
    }

    #[test]
    fn shed_note_and_loss_keep_separate_rows() {
        // The stale note and the refusal loss aggregate independently:
        // one row each, each with its own class and total.
        let mut registry = registry();
        registry.record_aggregated_shed("refresh interests refused".into(), 2, None);
        registry.record_aggregated_shed(
            "refresh interests shed".into(),
            5,
            Some(NoteKind::RefreshInterestsShed),
        );
        registry.publish();
        assert_eq!(registry.gaps().len(), 2, "{:?}", registry.gaps());
        let subjects: Vec<&str> = registry
            .gaps()
            .iter()
            .map(|gap| gap.subject.as_str())
            .collect();
        assert_eq!(
            subjects,
            vec!["refresh interests refused", "refresh interests shed"],
            "one row per shed kind, in stage order"
        );
        assert_eq!(
            registry.gap_classes(),
            &[
                GapClass::Loss,
                GapClass::Note(NoteKind::RefreshInterestsShed),
            ],
            "each row keeps its own class"
        );
        assert_eq!(registry.gap_repeats(), &[1, 1]);
    }

    #[test]
    fn shed_aggregate_keys_note_and_loss_separately() {
        // Even one shared subject aggregates per class, never merged:
        // the class joins the aggregate key.
        let mut registry = registry();
        registry.record_aggregated_shed("shared shed".into(), 1, None);
        registry.record_aggregated_shed(
            "shared shed".into(),
            2,
            Some(NoteKind::RefreshInterestsShed),
        );
        registry.publish();
        assert_eq!(registry.gaps().len(), 2, "{:?}", registry.gaps());
        assert_eq!(
            registry.gap_classes(),
            &[
                GapClass::Loss,
                GapClass::Note(NoteKind::RefreshInterestsShed)
            ],
            "the class joins the aggregate key"
        );
    }

    #[test]
    fn suppressed_shed_aggregate_counts_once_per_class() {
        // Under a one-entry gap cap filled by an unrelated gap, every
        // shed filing suppresses — but each kind counts one
        // suppression, never one per merged filing: the loss in
        // gaps_suppressed, the note in notes_suppressed.
        let mut registry =
            CallerRegistry::new(RegistryLimits::new(64, 64, 64, 1, 1 << 20, 64).unwrap());
        registry.record_gap(RegistryGap {
            caller: None,
            module: None,
            pid: None,
            subject: "unrelated".into(),
            reason: "the gap that fills the cap".into(),
            budget: None,
            units: None,
        });
        registry.publish();
        registry.record_aggregated_shed("refresh interests refused".into(), 2, None);
        registry.publish();
        registry.record_aggregated_shed("refresh interests refused".into(), 3, None);
        registry.publish();
        registry.record_aggregated_shed(
            "refresh interests shed".into(),
            4,
            Some(NoteKind::RefreshInterestsShed),
        );
        registry.publish();
        registry.record_aggregated_shed(
            "refresh interests shed".into(),
            1,
            Some(NoteKind::RefreshInterestsShed),
        );
        registry.publish();
        assert_eq!(registry.gaps().len(), 1, "{:?}", registry.gaps());
        assert_eq!(registry.gaps()[0].subject, "unrelated");
        assert_eq!(registry.gaps_suppressed(), 1, "the loss counts once");
        assert_eq!(registry.notes_suppressed(), 1, "the note counts once");
    }

    #[test]
    fn pool_exhaustion_filings_aggregate_into_one_max_row() {
        // Distinct per-staging attempted totals merge into the one
        // lane-wide exhaustion row: the deferred scans sum, the
        // budget keeps the largest attempted total, and repeats stays
        // 1 (consumers multiply count by repeats). Filings
        // accumulate silently; the settle disclosure retains the row.
        let mut registry = registry();
        registry.record_aggregated_exhaustion(2, 66_000, 65_536);
        registry.publish();
        registry.record_aggregated_exhaustion(1, 66_560, 65_536);
        registry.publish();
        registry.record_aggregated_exhaustion(4, 66_000, 65_536);
        registry.publish();
        assert!(registry.gaps().is_empty(), "{:?}", registry.gaps());
        registry.stage_settled_aggregates();
        registry.publish();
        assert_eq!(registry.gaps().len(), 1, "{:?}", registry.gaps());
        let gap = &registry.gaps()[0];
        assert_eq!(gap.subject, "holder scan pool exhausted");
        assert_eq!(
            gap.budget,
            Some(BudgetRefusal {
                resource: "holder_scan_units",
                limit: 65_536,
                requested: 66_560,
            }),
            "the aggregate reports the largest attempted total: {gap:?}"
        );
        assert!(
            gap.reason.contains("7 scans deferred"),
            "summed deferred scans: {}",
            gap.reason
        );
        assert!(
            gap.reason.contains("largest attempted total 66560"),
            "the reason names the true maximum: {}",
            gap.reason
        );
        assert_eq!(registry.gap_repeats(), &[1]);
        assert_eq!(registry.gaps_suppressed(), 0);
    }

    #[test]
    fn pool_exhaustion_aggregate_holds_one_capped_slot() {
        // Under a one-entry gap cap, repeated exhaustion filings —
        // distinct totals and exact repeats — still retain exactly
        // one row without suppressing the condition itself; an
        // unrelated gap past the cap suppresses exactly once.
        let mut registry =
            CallerRegistry::new(RegistryLimits::new(64, 64, 64, 1, 1 << 20, 64).unwrap());
        registry.record_aggregated_exhaustion(1, 66_000, 65_536);
        registry.publish();
        registry.record_aggregated_exhaustion(1, 66_560, 65_536);
        registry.publish();
        registry.record_aggregated_exhaustion(1, 66_560, 65_536);
        registry.publish();
        assert!(registry.gaps().is_empty(), "{:?}", registry.gaps());
        registry.stage_settled_aggregates();
        registry.publish();
        assert_eq!(registry.gaps().len(), 1, "{:?}", registry.gaps());
        let gap = &registry.gaps()[0];
        assert_eq!(gap.subject, "holder scan pool exhausted");
        assert_eq!(
            gap.budget.map(|budget| budget.requested),
            Some(66_560),
            "the capped row reports the true maximum: {gap:?}"
        );
        assert!(
            gap.reason.contains("3 scans deferred"),
            "repeats increment the aggregate: {}",
            gap.reason
        );
        assert_eq!(registry.gaps_suppressed(), 0);
        registry.record_gap(RegistryGap {
            caller: None,
            module: None,
            pid: None,
            subject: "unrelated".into(),
            reason: "an unrelated gap past the cap".into(),
            budget: None,
            units: None,
        });
        registry.publish();
        assert_eq!(registry.gaps().len(), 1, "{:?}", registry.gaps());
        assert_eq!(registry.gaps_suppressed(), 1);
    }

    /// MECHANICAL: no code path mutates a published gap row, so
    /// a `gap_recorded` identity can never go stale. Two layers:
    /// the `gaps` field is private with a shared-only accessor
    /// (`gaps(&self)`), so no `&mut` escapes the module; inside
    /// the module this lint forbids every direct-receiver mutation
    /// spelling plus any direct `&mut` borrow of the field (which
    /// closes aliased receivers at the borrow site), and rows are
    /// retained at exactly one site. Allowed constructors (the
    /// documented funnel — every gap row is born here, never edited
    /// after): `push_gap` / `push_gap_as` / `push_gap_classified`,
    /// with the settle disclosure the one emitter for every
    /// aggregated gap. (`gap_repeats` bumps and `gap_classes`
    /// updates are parallel-vector state, not row identity: the
    /// stream's `gap_repeated` channel carries repeats by design.
    /// Residual: a source-text lint, not a type proof — interior
    /// `unsafe` or a new `&mut` accessor would need review.)
    /// The one exception is the aggregated-shed rewrite in
    /// `push_aggregated_shed`: an aggregate row's reason carries
    /// its summed total, so a repeat filing rewrites the reason
    /// in place (same slot, same subject, monotonically growing
    /// total, index and repeats untouched) and re-keys the index
    /// with the swap. The exemption below pins every mutation
    /// spelling to that function plus an exact site count, and
    /// the aggregated-shed twins pin the behavior; anything
    /// anywhere else still fails.
    #[test]
    fn no_code_path_mutates_a_published_gap_row() {
        let source = include_str!("caller_registry.rs");
        let lines: Vec<&str> = source.lines().collect();
        let enclosing = |site: usize| {
            (0..site)
                .rev()
                .find_map(|index| {
                    lines[index]
                        .strip_prefix("    fn ")
                        .and_then(|rest| rest.split('(').next())
                        .map(str::to_string)
                })
                .unwrap()
        };
        // Each forbidden primitive is spelled in two halves so this
        // test's own literals never match themselves.
        let mut exempted = 0usize;
        for (left, right) in [
            ("mem::replace(&mut retain", "ed"),
            ("mem::replace(&mut self.ga", "ps"),
            ("mem::take(&mut self.ga", "ps"),
            ("&mut self.ga", "ps"),
            (".gaps.get", "_mut("),
            (".gaps.iter", "_mut("),
            (".gaps.first", "_mut("),
            (".gaps.last", "_mut("),
            ("gap_index.rem", "ove("),
            (".gaps.rem", "ove("),
            (".gaps.ins", "ert("),
            (".gaps.app", "end("),
            (".gaps.ext", "end("),
            (".gaps.sw", "ap("),
            (".gaps.swap_rem", "ove("),
            (".gaps.ret", "ain("),
            (".gaps.cl", "ear("),
            (".gaps.trun", "cate("),
            (".gaps.so", "rt("),
            (".gaps.sort", "_by("),
            (".gaps.sort_uns", "table("),
            (".gaps.de", "dup("),
            (".gaps.de", "dup_by("),
            (".gaps.po", "p("),
            (".gaps.dra", "in("),
            (".gaps.res", "ize("),
            (".gaps.split", "_off("),
            (".gaps.as_mut", "_ptr("),
            (".gaps.spare_capacity", "_mut("),
            ("mem::sw", "ap("),
            ("self.ga", "ps["),
        ] {
            let forbidden = format!("{left}{right}");
            let sites: Vec<usize> = lines
                .iter()
                .enumerate()
                .filter(|(_, line)| line.contains(&forbidden))
                .map(|(index, _)| index)
                .collect();
            for site in &sites {
                assert_eq!(
                    enclosing(*site),
                    "push_aggregated_shed",
                    "retained-row mutation primitive outside the aggregated-shed rewrite: {forbidden} at line {}",
                    site + 1,
                );
            }
            exempted += sites.len();
        }
        // Exactly the rewrite block's three spellings (fetch, swap,
        // re-key): a fourth mutation line anywhere, in or out of
        // the exempted function, fails here.
        assert_eq!(exempted, 3, "unexpected mutation-spelling count");
        for (left, right) in [("self.gaps.p", "ush"), ("gap_index.ins", "ert")] {
            let retained = format!("{left}{right}");
            let sites: Vec<usize> = lines
                .iter()
                .enumerate()
                .filter(|(_, line)| line.contains(&retained))
                .map(|(index, _)| index)
                .collect();
            if (left, right) == ("gap_index.ins", "ert") {
                // The rewrite re-keys the swapped reason alongside
                // the one retention point.
                assert_eq!(sites.len(), 2, "two {retained} sites: {sites:?}");
                let owners: Vec<String> = sites.iter().map(|site| enclosing(*site)).collect();
                assert!(
                    owners.contains(&"push_gap_classified".to_string())
                        && owners.contains(&"push_aggregated_shed".to_string()),
                    "{retained} lives outside the retention point and the rewrite: {owners:?}"
                );
                continue;
            }
            assert_eq!(sites.len(), 1, "one {retained} site: {sites:?}");
            assert_eq!(
                enclosing(sites[0]),
                "push_gap_classified",
                "{retained} lives outside the one retention point"
            );
        }
    }

    #[test]
    fn pool_exhaustion_aggregate_discloses_once_at_settle() {
        // Under a one-entry gap cap filled by an unrelated gap, the
        // exhaustion filings accumulate silently and the settle
        // disclosure retains the condition exactly once through the
        // stop-time reserve — never one suppression per filing.
        let mut registry =
            CallerRegistry::new(RegistryLimits::new(64, 64, 64, 1, 1 << 20, 64).unwrap());
        registry.record_gap(RegistryGap {
            caller: None,
            module: None,
            pid: None,
            subject: "unrelated".into(),
            reason: "the gap that fills the cap".into(),
            budget: None,
            units: None,
        });
        registry.publish();
        registry.record_aggregated_exhaustion(1, 66_000, 65_536);
        registry.publish();
        registry.record_aggregated_exhaustion(2, 66_560, 65_536);
        registry.publish();
        registry.record_aggregated_exhaustion(1, 66_000, 65_536);
        registry.publish();
        assert_eq!(registry.gaps().len(), 1, "{:?}", registry.gaps());
        assert_eq!(registry.gaps()[0].subject, "unrelated");
        registry.stage_settled_aggregates();
        registry.publish();
        assert_eq!(registry.gaps().len(), 2, "{:?}", registry.gaps());
        assert_eq!(registry.gaps()[1].subject, "holder scan pool exhausted");
        assert!(
            registry.gaps()[1].reason.contains("4 scans deferred"),
            "summed filings: {}",
            registry.gaps()[1].reason
        );
        assert_eq!(registry.gaps_suppressed(), 0);
    }

    #[test]
    fn aggregated_unrouted_gaps_separate_pre_binding_from_bound_drains() {
        // Pre-binding sheds ("with 0 bindings") forgive against the
        // pre-binding note; post-binding sheds stay loss. Merging
        // across the 0/N boundary would erase that distinction, so
        // each bindings count aggregates separately. Drains
        // accumulate silently; the settle disclosure retains one
        // row per key.
        let mut registry = registry();
        registry.record_aggregated_unrouted(
            "semantic calls unrouted".into(),
            4,
            vec![("NoFile".into(), 4)],
            0,
        );
        registry.publish();
        registry.record_aggregated_unrouted(
            "semantic calls unrouted".into(),
            6,
            vec![("NoFile".into(), 6)],
            3,
        );
        registry.publish();
        registry.record_aggregated_unrouted(
            "semantic calls unrouted".into(),
            2,
            vec![("NoFile".into(), 2)],
            0,
        );
        registry.publish();
        assert!(registry.gaps().is_empty(), "{:?}", registry.gaps());
        registry.stage_settled_aggregates();
        registry.publish();
        assert_eq!(registry.gaps().len(), 2, "{:?}", registry.gaps());
        let zero = registry
            .gaps()
            .iter()
            .find(|gap| gap.reason.ends_with("with 0 bindings"))
            .expect("the 0-bindings row survives");
        assert!(
            zero.reason.starts_with("6 calls shed without a route ("),
            "0-bindings sum: {}",
            zero.reason
        );
        let bound = registry
            .gaps()
            .iter()
            .find(|gap| gap.reason.ends_with("with 3 bindings"))
            .expect("the bound row survives");
        assert!(
            bound.reason.starts_with("6 calls shed without a route ("),
            "bound sum: {}",
            bound.reason
        );
    }

    #[test]
    fn terminal_gaps_survive_a_per_drain_flood() {
        // Terminal/stop-time gaps stage last and must never be
        // crowded out by a per-drain flood: in-run gaps keep the full
        // bound, and terminal gaps use headroom above it.
        let mut registry = registry();
        for n in 0..DEFAULT_MAX_GAPS + 76 {
            registry.record_gap(RegistryGap {
                caller: None,
                module: None,
                pid: None,
                subject: format!("flood-{n}"),
                reason: "x".into(),
                budget: None,
                units: None,
            });
        }
        registry.publish();
        assert_eq!(
            registry.gaps().len(),
            DEFAULT_MAX_GAPS,
            "per-drain keeps the full bound"
        );
        assert_eq!(
            registry.gaps_suppressed(),
            76,
            "the 76 flood rows past the bound suppress exactly"
        );
        registry.enter_terminal_phase();
        for n in 0..TERMINAL_GAP_RESERVE {
            registry.record_gap(RegistryGap {
                caller: None,
                module: None,
                pid: None,
                subject: format!("terminal-{n}"),
                reason: "y".into(),
                budget: None,
                units: None,
            });
        }
        registry.publish();
        assert_eq!(
            registry.gaps().len(),
            DEFAULT_MAX_GAPS + TERMINAL_GAP_RESERVE
        );
        assert_eq!(
            registry.gaps_suppressed(),
            76,
            "terminal disclosures add headroom rows, never suppressions"
        );
        assert!(
            registry
                .gaps()
                .iter()
                .any(|gap| gap.subject == "terminal-0"),
            "first terminal gap retained"
        );
        assert!(
            registry
                .gaps()
                .iter()
                .any(|gap| gap.subject == format!("terminal-{}", TERMINAL_GAP_RESERVE - 1)),
            "last terminal gap retained"
        );
    }

    #[test]
    fn terminal_gaps_survive_a_staged_flood_in_a_single_publish() {
        // The staged interaction the split-publish twin hides: a flood
        // staged before the phase flip applies in the same publication
        // as terminal gaps staged after it. The per-staged-gap flag
        // holds the flood to the bound, so the headroom stays whole
        // for the terminal disclosures.
        let mut registry = registry();
        for n in 0..DEFAULT_MAX_GAPS + 76 {
            registry.record_gap(RegistryGap {
                caller: None,
                module: None,
                pid: None,
                subject: format!("flood-{n}"),
                reason: "x".into(),
                budget: None,
                units: None,
            });
        }
        registry.enter_terminal_phase();
        for n in 0..TERMINAL_GAP_RESERVE {
            registry.record_gap(RegistryGap {
                caller: None,
                module: None,
                pid: None,
                subject: format!("terminal-{n}"),
                reason: "y".into(),
                budget: None,
                units: None,
            });
        }
        registry.publish();
        assert_eq!(
            registry.gaps().len(),
            DEFAULT_MAX_GAPS + TERMINAL_GAP_RESERVE,
            "the flood keeps the bound, the terminal gaps the headroom"
        );
        assert_eq!(
            registry.gaps_suppressed(),
            76,
            "only the flood rows past the bound suppress"
        );
        for n in 0..TERMINAL_GAP_RESERVE {
            assert!(
                registry
                    .gaps()
                    .iter()
                    .any(|gap| gap.subject == format!("terminal-{n}")),
                "terminal gap {n} survives the staged flood"
            );
        }
    }

    #[test]
    fn settled_aggregates_past_a_full_shared_reserve_suppress_honestly() {
        // The saturated-reserve shape: bound plus shared reserve
        // filled with ordinary rows, then one aggregate of each
        // kind settles. The three shared-reserve rows (unrouted,
        // exhaustion, demoted) suppress into the counted total —
        // named loss becomes counted loss, never silent loss — while
        // the INFO row still retains through its own headroom.
        let mut registry = registry();
        for n in 0..DEFAULT_MAX_GAPS {
            registry.record_gap(RegistryGap {
                caller: None,
                module: None,
                pid: None,
                subject: format!("flood-{n}"),
                reason: "x".into(),
                budget: None,
                units: None,
            });
        }
        registry.publish();
        registry.enter_terminal_phase();
        for n in 0..TERMINAL_GAP_RESERVE {
            registry.record_gap(RegistryGap {
                caller: None,
                module: None,
                pid: None,
                subject: format!("terminal-{n}"),
                reason: "y".into(),
                budget: None,
                units: None,
            });
        }
        registry.publish();
        assert_eq!(
            registry.gaps().len(),
            DEFAULT_MAX_GAPS + TERMINAL_GAP_RESERVE
        );
        assert_eq!(registry.gaps_suppressed(), 0);
        let info = module_info("/lib/sat.so", 21, AdmissionState::Admitted);
        let key = info.key.clone();
        registry.note_mapping(CallerId(0), 60, info, 100);
        registry.publish();
        registry.record_aggregated_unrouted(
            "semantic calls unrouted".into(),
            5,
            vec![("NoFile".into(), 5)],
            0,
        );
        registry.record_aggregated_exhaustion(2, 66_000, 65_536);
        registry.note_counted_use(CallerId(0), &key, 5, 110, 120, 3);
        registry.note_info_lane_receipt(Some("injected".into()), 3);
        registry.publish();
        assert_eq!(
            registry.pending_aggregate_loss(),
            4,
            "one pending entry per kind"
        );
        let retained_before = registry.gaps().len();
        let suppressed_before = registry.gaps_suppressed();
        registry.stage_settled_aggregates();
        registry.publish();
        assert_eq!(
            registry.gaps_suppressed() - suppressed_before,
            3,
            "the three shared-reserve rows suppress counted"
        );
        assert_eq!(
            registry.gaps().len() - retained_before,
            1,
            "only the INFO row retains past the full reserve"
        );
        assert!(
            registry
                .gaps()
                .iter()
                .any(|gap| gap.subject == "provider info"),
            "the INFO row rides its own headroom"
        );
        assert_eq!(
            registry.pending_aggregate_loss(),
            0,
            "settle drains every accumulator even past the reserve"
        );
    }

    #[test]
    fn terminal_info_aggregates_keep_dedicated_headroom_above_the_shared_reserve() {
        // The six terminal INFO aggregates (cut, four run totals, the
        // deferred fold) retain above a filled shared reserve, while
        // a 65th ordinary terminal gap still suppresses.
        let mut registry = registry();
        for n in 0..DEFAULT_MAX_GAPS {
            registry.record_gap(RegistryGap {
                caller: None,
                module: None,
                pid: None,
                subject: format!("flood-{n}"),
                reason: "x".into(),
                budget: None,
                units: None,
            });
        }
        registry.publish();
        registry.enter_terminal_phase();
        for n in 0..TERMINAL_GAP_RESERVE {
            registry.record_gap(RegistryGap {
                caller: None,
                module: None,
                pid: None,
                subject: format!("terminal-{n}"),
                reason: "y".into(),
                budget: None,
                units: None,
            });
        }
        for n in 0..TERMINAL_AGGREGATE_HEADROOM {
            registry.record_terminal_aggregate(RegistryGap {
                caller: None,
                module: None,
                pid: None,
                subject: format!("aggregate-{n}"),
                reason: "z".into(),
                budget: None,
                units: None,
            });
        }
        registry.record_gap(RegistryGap {
            caller: None,
            module: None,
            pid: None,
            subject: "terminal-overflow".into(),
            reason: "y".into(),
            budget: None,
            units: None,
        });
        registry.publish();
        assert_eq!(
            registry.gaps().len(),
            DEFAULT_MAX_GAPS + TERMINAL_GAP_RESERVE + TERMINAL_AGGREGATE_HEADROOM
        );
        for n in 0..TERMINAL_AGGREGATE_HEADROOM {
            assert!(
                registry
                    .gaps()
                    .iter()
                    .any(|gap| gap.subject == format!("aggregate-{n}")),
                "aggregate {n} retains above the filled shared reserve"
            );
        }
        assert_eq!(
            registry.gaps_suppressed(),
            1,
            "only the ordinary overflow past the shared reserve suppresses"
        );
    }

    #[test]
    fn terminal_aggregates_staged_before_the_phase_flip_still_retain() {
        // The retained cooperative lane stages its final INFO cut and
        // Finish before `on_lane_stopped` flips the retention phase;
        // aggregates carry explicit terminal retention, so they retain
        // even when staged before the flip and applied after it.
        let mut registry = registry();
        for n in 0..DEFAULT_MAX_GAPS {
            registry.record_gap(RegistryGap {
                caller: None,
                module: None,
                pid: None,
                subject: format!("flood-{n}"),
                reason: "x".into(),
                budget: None,
                units: None,
            });
        }
        registry.publish();
        for n in 0..TERMINAL_AGGREGATE_HEADROOM {
            registry.record_terminal_aggregate(RegistryGap {
                caller: None,
                module: None,
                pid: None,
                subject: format!("aggregate-{n}"),
                reason: "z".into(),
                budget: None,
                units: None,
            });
        }
        registry.enter_terminal_phase();
        registry.publish();
        assert_eq!(
            registry.gaps().len(),
            DEFAULT_MAX_GAPS + TERMINAL_AGGREGATE_HEADROOM,
            "staged-before-phase aggregates retain through the flip"
        );
        for n in 0..TERMINAL_AGGREGATE_HEADROOM {
            assert!(
                registry
                    .gaps()
                    .iter()
                    .any(|gap| gap.subject == format!("aggregate-{n}")),
                "aggregate {n} retains despite staging before the phase"
            );
        }
        assert_eq!(
            registry.gaps_suppressed(),
            0,
            "no suppression when only aggregates ride the headroom"
        );
    }

    #[test]
    fn early_aggregates_leave_the_shared_reserve_for_late_diagnostics() {
        // Either stage order preserves both budgets: six aggregates
        // staged first must not consume the shared 64-slot reserve a
        // late ordinary stop diagnostic needs.
        let mut registry = registry();
        for n in 0..DEFAULT_MAX_GAPS {
            registry.record_gap(RegistryGap {
                caller: None,
                module: None,
                pid: None,
                subject: format!("flood-{n}"),
                reason: "x".into(),
                budget: None,
                units: None,
            });
        }
        registry.publish();
        registry.enter_terminal_phase();
        for n in 0..TERMINAL_AGGREGATE_HEADROOM {
            registry.record_terminal_aggregate(RegistryGap {
                caller: None,
                module: None,
                pid: None,
                subject: format!("aggregate-{n}"),
                reason: "z".into(),
                budget: None,
                units: None,
            });
        }
        for n in 0..TERMINAL_GAP_RESERVE {
            registry.record_gap(RegistryGap {
                caller: None,
                module: None,
                pid: None,
                subject: format!("terminal-{n}"),
                reason: "y".into(),
                budget: None,
                units: None,
            });
        }
        registry.publish();
        assert_eq!(
            registry.gaps().len(),
            DEFAULT_MAX_GAPS + TERMINAL_GAP_RESERVE + TERMINAL_AGGREGATE_HEADROOM,
            "early aggregates plus a full shared reserve all retain"
        );
        for n in 0..TERMINAL_GAP_RESERVE {
            assert!(
                registry
                    .gaps()
                    .iter()
                    .any(|gap| gap.subject == format!("terminal-{n}")),
                "ordinary terminal gap {n} retains beside early aggregates"
            );
        }
        assert_eq!(
            registry.gaps_suppressed(),
            0,
            "a full shared reserve beside aggregates suppresses nothing"
        );
    }

    #[test]
    fn tiny_gap_limits_keep_every_slot_for_per_drain_gaps() {
        // No reservation when the bound itself fits inside it:
        // small-limit twins keep their exact per-drain behavior.
        let mut registry =
            CallerRegistry::new(RegistryLimits::new(64, 64, 64, 3, 1 << 20, 64).unwrap());
        for n in 0..3 {
            registry.record_gap(RegistryGap {
                pid: Some(100 + n),
                subject: format!("subject-{n}"),
                ..collapse_gap()
            });
        }
        registry.publish();
        assert_eq!(registry.gaps().len(), 3);
        assert_eq!(registry.gaps_suppressed(), 0);
    }

    #[test]
    fn complete_absence_unloads_and_reload_recovers_with_history() {
        let mut registry = registry();
        let info = module_info("/lib/a.so", 11, AdmissionState::Admitted);
        let key = info.key.clone();
        registry.note_mapping(CallerId(0), 50, info.clone(), 100);
        registry.publish();
        let id = registry.module_id_for(&key).unwrap();
        registry.note_module_absent(CallerId(0), id, true, 200);
        registry.publish();
        let edge = registry.edge(CallerId(0), id).unwrap();
        assert_eq!(edge.mapping, MappingState::Ended);
        assert_eq!(edge.mapping_interruptions, 1);
        let module = registry.module(id).unwrap();
        assert_eq!(module.lifecycle, ModuleLifecycle::Unloaded);
        assert!(module.unloaded_observed);
        // Reload: mapped again, with the unload retained.
        registry.note_mapping(CallerId(0), 50, info, 300);
        registry.publish();
        let edge = registry.edge(CallerId(0), id).unwrap();
        assert_eq!(edge.mapping, MappingState::Mapped);
        assert_eq!(edge.mapping_interruptions, 1);
        let module = registry.module(id).unwrap();
        assert_eq!(module.lifecycle, ModuleLifecycle::Mapped);
        assert!(module.unloaded_observed);
    }

    #[test]
    fn incomplete_absence_marks_edge_and_module_uncertain_never_ended() {
        let mut registry = registry();
        let info = module_info("/lib/a.so", 11, AdmissionState::Admitted);
        let key = info.key.clone();
        registry.note_mapping(CallerId(0), 50, info, 100);
        registry.publish();
        let id = registry.module_id_for(&key).unwrap();
        registry.note_member_unscanned(CallerId(0));
        registry.publish();
        let edge = registry.edge(CallerId(0), id).unwrap();
        assert_eq!(edge.mapping, MappingState::Uncertain);
        assert_eq!(edge.mapping_interruptions, 0);
        // No live mapping evidence remains: the module reads unknown,
        // never a confident mapped on missing evidence.
        assert_eq!(
            registry.module(id).unwrap().lifecycle,
            ModuleLifecycle::Unknown
        );
    }

    #[test]
    fn same_path_distinct_objects_are_distinct_modules() {
        let mut registry = registry();
        let first = module_info("/opt/prov.so", 11, AdmissionState::Admitted);
        let mut second = module_info("/opt/prov.so", 12, AdmissionState::Admitted);
        second.key = ModuleKey::physical(8, 1, 12, Some("sha0012".into()), "/opt/prov.so");
        registry.note_mapping(CallerId(0), 50, first, 100);
        registry.note_mapping(CallerId(1), 51, second, 100);
        registry.publish();
        assert_eq!(registry.modules().count(), 2);
        assert_eq!(registry.edges().count(), 2);
    }

    #[test]
    fn in_flight_entries_read_as_active_now() {
        let mut registry = registry();
        let info = module_info("/lib/a.so", 11, AdmissionState::Admitted);
        let key = info.key.clone();
        registry.note_mapping(CallerId(0), 50, info, 100);
        registry.set_in_flight(CallerId(0), &key, true);
        registry.publish();
        let id = registry.module_id_for(&key).unwrap();
        let edge = registry.edge(CallerId(0), id).unwrap();
        assert!(edge.entry_in_flight);
        assert!(registry.entry_active_within(edge, 1_000_000, 10));
    }

    /// Map `caller` onto each `(path, ino, admission)` module and publish;
    /// returns the module keys in order.
    fn mapped(
        registry: &mut CallerRegistry,
        caller: CallerId,
        modules: &[(&str, u64, AdmissionState)],
    ) -> Vec<ModuleKey> {
        let mut keys = Vec::new();
        for (path, ino, admission) in modules {
            let info = module_info(path, *ino, *admission);
            keys.push(info.key.clone());
            registry.note_mapping(caller, 50 + caller.0, info, 100);
        }
        registry.publish();
        keys
    }

    fn edge_of<'a>(
        registry: &'a CallerRegistry,
        caller: CallerId,
        key: &ModuleKey,
    ) -> &'a EdgeRecord {
        let id = registry.module_id_for(key).expect("module retained");
        registry.edge(caller, id).expect("edge retained")
    }

    #[test]
    fn scan_only_edges_read_unknown_scan_only_never_observed() {
        let mut registry = registry();
        let keys = mapped(
            &mut registry,
            CallerId(0),
            &[
                ("/lib/a.so", 11, AdmissionState::Admitted),
                ("/lib/b.so", 12, AdmissionState::Refused),
            ],
        );
        let a = edge_of(&registry, CallerId(0), &keys[0]);
        assert_eq!(
            registry.coverage(a),
            UseCoverage::Unknown(UnknownReason::ScanOnly)
        );
        assert_eq!(
            registry.entry_observation(a),
            EntryObservation::UnknownUnavailable
        );
        let b = edge_of(&registry, CallerId(0), &keys[1]);
        assert_eq!(
            registry.coverage(b),
            UseCoverage::Unknown(UnknownReason::NotAdmitted)
        );
        assert!(!registry.usage_feed(), "the summary derives from edges");
    }

    #[test]
    fn partial_attach_reads_no_use_since_for_the_attached_module_only() {
        // The preflight's partial-coverage defect: one global flag made
        // every admitted zero read observed. Per edge, only the module
        // whose endpoints are all attached reads "no use since".
        let mut registry = registry();
        let keys = mapped(
            &mut registry,
            CallerId(0),
            &[
                ("/lib/a.so", 11, AdmissionState::Admitted),
                ("/lib/b.so", 12, AdmissionState::Refused),
                ("/lib/c.so", 13, AdmissionState::Admitted),
            ],
        );
        registry.set_uncovered_reason(UnknownReason::NotAttached);
        registry.note_coverage(
            CallerId(0),
            &keys[0],
            CoverageNote::Watched { since_ns: 150 },
        );
        // A watch note for a refused module is a producer error: it never
        // makes the refused module's zero a fact.
        registry.note_coverage(
            CallerId(0),
            &keys[1],
            CoverageNote::Watched { since_ns: 150 },
        );
        registry.publish();
        let a = edge_of(&registry, CallerId(0), &keys[0]);
        assert_eq!(a.entry_count, 0);
        assert_eq!(
            registry.coverage(a),
            UseCoverage::WatchedNoUse {
                since_ns: 150,
                until_ns: None
            }
        );
        assert_eq!(registry.entry_observation(a), EntryObservation::Observed);
        let b = edge_of(&registry, CallerId(0), &keys[1]);
        assert_eq!(b.entry_count, 0);
        assert_eq!(
            registry.coverage(b),
            UseCoverage::Unknown(UnknownReason::NotAdmitted)
        );
        assert_eq!(
            registry.entry_observation(b),
            EntryObservation::UnknownNotAdmitted
        );
        let c = edge_of(&registry, CallerId(0), &keys[2]);
        assert_eq!(
            registry.coverage(c),
            UseCoverage::Unknown(UnknownReason::NotAttached)
        );
        assert_eq!(
            registry.entry_observation(c),
            EntryObservation::UnknownUnavailable
        );
        assert!(registry.usage_feed());
        assert!(
            registry
                .gaps()
                .iter()
                .any(|gap| gap.subject == "coverage for an unadmitted module"),
            "{:?}",
            registry.gaps()
        );
    }

    #[test]
    fn a_health_regression_demotes_every_watched_interval_and_keeps_positives() {
        let mut registry = registry();
        let keys = mapped(
            &mut registry,
            CallerId(0),
            &[
                ("/lib/a.so", 11, AdmissionState::Admitted),
                ("/lib/b.so", 12, AdmissionState::Admitted),
                ("/lib/c.so", 13, AdmissionState::Admitted),
                ("/lib/d.so", 14, AdmissionState::Admitted),
            ],
        );
        registry.note_coverage(
            CallerId(0),
            &keys[0],
            CoverageNote::Watched { since_ns: 120 },
        );
        registry.note_coverage(
            CallerId(0),
            &keys[1],
            CoverageNote::Watched { since_ns: 130 },
        );
        registry.note_witness(CallerId(0), &keys[2], 140);
        registry.note_coverage(
            CallerId(0),
            &keys[3],
            CoverageNote::Counted { since_ns: 110 },
        );
        registry.observe_entries(CallerId(0), &keys[3], 3, 145);
        registry.publish();
        assert_eq!(
            registry.coverage(edge_of(&registry, CallerId(0), &keys[1])),
            UseCoverage::WatchedNoUse {
                since_ns: 130,
                until_ns: None
            }
        );
        registry.note_health_regression("COOKIE_CTL.create_failures rose from 0 to 2", 200, 200);
        registry.publish();
        for key in &keys[..2] {
            let edge = edge_of(&registry, CallerId(0), key);
            assert_eq!(
                registry.coverage(edge),
                UseCoverage::Unknown(UnknownReason::Loss(
                    "COOKIE_CTL.create_failures rose from 0 to 2".into()
                ))
            );
            assert_eq!(
                registry.entry_observation(edge),
                EntryObservation::UnknownUnavailable
            );
        }
        assert_eq!(
            registry.coverage(edge_of(&registry, CallerId(0), &keys[2])),
            UseCoverage::Witnessed { first_ns: 140 }
        );
        assert_eq!(
            registry.coverage(edge_of(&registry, CallerId(0), &keys[3])),
            UseCoverage::Counted {
                since_ns: 110,
                lossy: false,
                pid_exit: false
            }
        );
        let regressions = registry
            .gaps()
            .iter()
            .filter(|gap| gap.subject == "usage coverage health regression")
            .count();
        assert_eq!(regressions, 1, "{:?}", registry.gaps());
        // The demoted interval stays demoted; a later watch is a new
        // interval, starting no earlier than the detecting read (200).
        registry.note_coverage(
            CallerId(0),
            &keys[0],
            CoverageNote::Watched { since_ns: 150 },
        );
        registry.note_coverage(
            CallerId(0),
            &keys[1],
            CoverageNote::Watched { since_ns: 500 },
        );
        registry.publish();
        assert_eq!(
            registry.coverage(edge_of(&registry, CallerId(0), &keys[0])),
            UseCoverage::WatchedNoUse {
                since_ns: 200,
                until_ns: None
            }
        );
        assert_eq!(
            registry.coverage(edge_of(&registry, CallerId(0), &keys[1])),
            UseCoverage::WatchedNoUse {
                since_ns: 500,
                until_ns: None
            }
        );
    }

    #[test]
    fn a_witnessed_edge_reads_used_count_unavailable_never_quiet_or_recent() {
        let mut registry = registry();
        let keys = mapped(
            &mut registry,
            CallerId(0),
            &[("/lib/a.so", 11, AdmissionState::Admitted)],
        );
        registry.note_coverage(
            CallerId(0),
            &keys[0],
            CoverageNote::Watched { since_ns: 100 },
        );
        registry.note_witness(CallerId(0), &keys[0], 140);
        // A later, larger first-seen never moves the first witness.
        registry.note_witness(CallerId(0), &keys[0], 900);
        registry.publish();
        let edge = edge_of(&registry, CallerId(0), &keys[0]);
        let coverage = registry.coverage(edge);
        assert_eq!(coverage, UseCoverage::Witnessed { first_ns: 140 });
        assert!(coverage.is_witnessed());
        assert_eq!(edge.entry_count, 0);
        assert_eq!(
            registry.entry_observation(edge),
            EntryObservation::UnknownCountUnavailable
        );
        // Recency comes only from counted entries.
        assert_eq!(edge.entry_last_seen_ns, None);
        assert!(!registry.entry_recent_within(edge, 150, 1_000_000));
    }

    #[test]
    fn retirement_loss_and_unload_never_erase_witnessed_use() {
        let mut registry = registry();
        let keys = mapped(
            &mut registry,
            CallerId(0),
            &[
                ("/lib/a.so", 11, AdmissionState::Admitted),
                ("/lib/b.so", 12, AdmissionState::Admitted),
            ],
        );
        registry.note_witness(CallerId(0), &keys[0], 140);
        registry.publish();
        let b = registry.module_id_for(&keys[1]).unwrap();
        registry.note_module_absent(CallerId(0), b, true, 150);
        registry.note_capture_loss("EVENTS ring lost 4 records".into());
        registry.note_health_regression("USAGE_EVIDENCE rose", 158, 158);
        registry.retire_caller(CallerId(0), "process exited".into(), 160);
        // A row read after exit is still use: a late witness for the
        // retired caller lands, and moves first-seen earlier only.
        registry.note_witness(CallerId(0), &keys[1], 155);
        registry.publish();
        let a = edge_of(&registry, CallerId(0), &keys[0]);
        assert_eq!(a.mapping, MappingState::Ended);
        assert_eq!(
            registry.coverage(a),
            UseCoverage::Witnessed { first_ns: 140 }
        );
        let b = edge_of(&registry, CallerId(0), &keys[1]);
        assert_eq!(
            registry.coverage(b),
            UseCoverage::Witnessed { first_ns: 155 }
        );
        // ...while a watch note for the retired caller lands nowhere.
        let keys2 = mapped(
            &mut registry,
            CallerId(1),
            &[("/lib/a.so", 11, AdmissionState::Admitted)],
        );
        registry.retire_caller(CallerId(1), "process exited".into(), 170);
        registry.note_coverage(
            CallerId(1),
            &keys2[0],
            CoverageNote::Watched { since_ns: 165 },
        );
        registry.publish();
        assert_eq!(
            registry.coverage(edge_of(&registry, CallerId(1), &keys2[0])),
            UseCoverage::Unknown(UnknownReason::RetiredBeforeCoverage)
        );
    }

    #[test]
    fn a_lossy_counting_feed_never_reads_a_zero_as_observed() {
        let mut registry = registry();
        let keys = mapped(
            &mut registry,
            CallerId(0),
            &[
                ("/lib/a.so", 11, AdmissionState::Admitted),
                ("/lib/b.so", 12, AdmissionState::Admitted),
            ],
        );
        for key in &keys {
            registry.note_coverage(CallerId(0), key, CoverageNote::Counted { since_ns: 110 });
        }
        registry.observe_entries(CallerId(0), &keys[1], 2, 120);
        registry.publish();
        let a = edge_of(&registry, CallerId(0), &keys[0]);
        assert_eq!(registry.entry_observation(a), EntryObservation::Observed);
        registry.note_capture_loss("EVENTS ring lost 1 record".into());
        registry.publish();
        let a = edge_of(&registry, CallerId(0), &keys[0]);
        assert_eq!(
            registry.coverage(a),
            UseCoverage::Counted {
                since_ns: 110,
                lossy: true,
                pid_exit: false
            }
        );
        assert_eq!(
            registry.entry_observation(a),
            EntryObservation::UnknownLossy
        );
        // A positive count still reads observed (a lower bound), flagged.
        let b = edge_of(&registry, CallerId(0), &keys[1]);
        assert_eq!(
            registry.coverage(b),
            UseCoverage::Counted {
                since_ns: 110,
                lossy: true,
                pid_exit: false
            }
        );
        assert_eq!(registry.entry_observation(b), EntryObservation::Observed);
    }

    /// R-C51-1 after a loss demotion: the loss reason stands, and the
    /// flag still keeps a watch from starting again.
    #[test]
    fn use_before_admission_keeps_a_loss_reason_and_blocks_restarts() {
        let mut registry = registry();
        let keys = mapped(
            &mut registry,
            CallerId(0),
            &[("/lib/a.so", 11, AdmissionState::Admitted)],
        );
        registry.note_coverage(
            CallerId(0),
            &keys[0],
            CoverageNote::Watched { since_ns: 120 },
        );
        registry.note_watch_demotion("lifecycle lost", "ring loss", 150);
        registry.publish();
        registry.note_use_before_admission(CallerId(0), Some(keys[0].clone()));
        registry.note_coverage(
            CallerId(0),
            &keys[0],
            CoverageNote::Watched { since_ns: 900 },
        );
        registry.publish();
        assert!(matches!(
            registry.coverage(edge_of(&registry, CallerId(0), &keys[0])),
            UseCoverage::Unknown(UnknownReason::Loss(_))
        ));
    }

    /// F2 (use first, then loss): the reason names what first voided the
    /// watch. A loss demotion acts on watch intervals reaching into its
    /// window; a `use_before_admission` edge holds none, so a later loss
    /// neither renames it nor counts it as a demoted watch. Either order
    /// reads unknown with no restart (the loss-first order above keeps
    /// `loss`).
    #[test]
    fn a_later_loss_keeps_use_before_admission() {
        let mut registry = registry();
        let keys = mapped(
            &mut registry,
            CallerId(0),
            &[("/lib/a.so", 11, AdmissionState::Admitted)],
        );
        registry.note_coverage(
            CallerId(0),
            &keys[0],
            CoverageNote::Watched { since_ns: 120 },
        );
        registry.publish();
        registry.note_use_before_admission(CallerId(0), Some(keys[0].clone()));
        registry.publish();
        registry.note_watch_demotion("lifecycle lost", "ring loss", 150);
        registry.note_health_regression("counter rose", 150, 160);
        registry.note_coverage(
            CallerId(0),
            &keys[0],
            CoverageNote::Watched { since_ns: 900 },
        );
        registry.publish();
        assert_eq!(
            registry.coverage(edge_of(&registry, CallerId(0), &keys[0])),
            UseCoverage::Unknown(UnknownReason::UseBeforeAdmission)
        );
        let demoted: Vec<&str> = registry
            .gaps()
            .iter()
            .filter(|gap| gap.subject == "lifecycle lost")
            .map(|gap| gap.reason.as_str())
            .collect();
        assert!(
            matches!(demoted.as_slice(), [reason] if reason.contains("0 watched no-use edges were demoted")),
            "{demoted:?}"
        );
    }

    /// R-C51-1: the downgrade replaces an ongoing or frozen watch, blocks
    /// every later watch note, and leaves positive history alone; a watch
    /// a loss already demoted keeps its loss reason.
    #[test]
    fn use_before_admission_is_a_sticky_downgrade_of_the_watch_only() {
        let mut registry = registry();
        let keys = mapped(
            &mut registry,
            CallerId(0),
            &[
                ("/lib/a.so", 11, AdmissionState::Admitted),
                ("/lib/b.so", 12, AdmissionState::Admitted),
                ("/lib/c.so", 13, AdmissionState::Admitted),
            ],
        );
        for key in &keys {
            registry.note_coverage(CallerId(0), key, CoverageNote::Watched { since_ns: 120 });
        }
        registry.note_witness(CallerId(0), &keys[2], 140);
        registry.publish();
        // a: an ongoing watch is replaced, and no later note restarts one.
        registry.note_use_before_admission(CallerId(0), Some(keys[0].clone()));
        registry.note_coverage(
            CallerId(0),
            &keys[0],
            CoverageNote::Watched { since_ns: 500 },
        );
        registry.publish();
        // b's watch is a frozen fact; the downgrade still replaces it.
        registry.note_watch_end("stopped", 400);
        registry.publish();
        registry.note_use_before_admission(CallerId(0), Some(keys[1].clone()));
        registry.note_use_before_admission(CallerId(0), Some(keys[2].clone()));
        registry.publish();
        let unknown = UseCoverage::Unknown(UnknownReason::UseBeforeAdmission);
        assert_eq!(
            registry.coverage(edge_of(&registry, CallerId(0), &keys[0])),
            unknown
        );
        assert_eq!(
            registry.coverage(edge_of(&registry, CallerId(0), &keys[1])),
            unknown
        );
        assert_eq!(
            registry.coverage(edge_of(&registry, CallerId(0), &keys[2])),
            UseCoverage::Witnessed { first_ns: 140 }
        );
    }

    #[test]
    fn an_explicit_unknown_note_never_overrides_positive_history() {
        let mut registry = registry();
        let keys = mapped(
            &mut registry,
            CallerId(0),
            &[
                ("/lib/a.so", 11, AdmissionState::Admitted),
                ("/lib/b.so", 12, AdmissionState::Admitted),
            ],
        );
        registry.note_witness(CallerId(0), &keys[0], 140);
        registry.note_coverage(
            CallerId(0),
            &keys[0],
            CoverageNote::Unknown(UnknownReason::AttachFailed),
        );
        registry.note_coverage(
            CallerId(0),
            &keys[1],
            CoverageNote::Watched { since_ns: 120 },
        );
        registry.note_coverage(
            CallerId(0),
            &keys[1],
            CoverageNote::Unknown(UnknownReason::CapacityLimited("caller_pairs")),
        );
        registry.publish();
        assert_eq!(
            registry.coverage(edge_of(&registry, CallerId(0), &keys[0])),
            UseCoverage::Witnessed { first_ns: 140 }
        );
        let b = registry.coverage(edge_of(&registry, CallerId(0), &keys[1]));
        assert_eq!(
            b,
            UseCoverage::Unknown(UnknownReason::CapacityLimited("caller_pairs"))
        );
        // Re-attached later: watched again from the new instant.
        registry.note_coverage(
            CallerId(0),
            &keys[1],
            CoverageNote::Watched { since_ns: 300 },
        );
        registry.publish();
        assert_eq!(
            registry.coverage(edge_of(&registry, CallerId(0), &keys[1])),
            UseCoverage::WatchedNoUse {
                since_ns: 300,
                until_ns: None
            }
        );
    }

    #[test]
    fn coverage_notes_never_invent_edges() {
        let mut registry = registry();
        let key = ModuleKey::physical(8, 1, 77, Some("sha0077".into()), "/lib/ghost.so");
        registry.note_witness(CallerId(0), &key, 100);
        registry.note_coverage(CallerId(0), &key, CoverageNote::Watched { since_ns: 100 });
        registry.publish();
        assert!(registry.module_id_for(&key).is_none());
        assert_eq!(registry.edge_count(), 0);
        assert_eq!(
            registry
                .gaps()
                .iter()
                .filter(|gap| gap.subject == "usage coverage without mapping evidence")
                .count(),
            1,
            "one gap for the (caller, module) pair, however many notes",
        );
    }

    #[test]
    fn a_later_admission_replaces_a_first_pass_refusal_with_history() {
        // I2: the attach set may admit a module a first pass refused. The
        // registry follows its verdict (rising only), keeps the change as
        // history plus a gap, and never shows an instrumented module as
        // refused.
        let mut registry = registry();
        let mut refused = module_info("/lib/nss.so", 12, AdmissionState::Refused);
        refused.admission_endpoints = None;
        refused.admission_reasons = vec!["needs 544 more endpoints".into()];
        let key = refused.key.clone();
        registry.note_mapping(CallerId(0), 50, refused.clone(), 100);
        registry.publish();
        let id = registry.module_id_for(&key).unwrap();
        assert_eq!(registry.endpoints_total(), 0);
        let mut admitted = module_info("/lib/nss.so", 12, AdmissionState::Admitted);
        admitted.admission_endpoints = Some(544);
        registry.note_mapping(CallerId(0), 50, admitted, 200);
        registry.publish();
        let module = registry.module(id).unwrap();
        assert_eq!(module.admission, AdmissionState::Admitted);
        assert_eq!(module.admission_endpoints, Some(544));
        assert!(module.admission_reasons.is_empty());
        assert_eq!(
            module.admission_history,
            vec![AdmissionChange {
                from: AdmissionState::Refused,
                to: AdmissionState::Admitted,
                at_ns: 200,
            }]
        );
        assert_eq!(registry.endpoints_total(), 544);
        let changes: Vec<&RegistryGap> = registry
            .gaps()
            .iter()
            .filter(|gap| gap.subject == "module admission changed")
            .collect();
        assert_eq!(changes.len(), 1, "{:?}", registry.gaps());
        assert_eq!(changes[0].module, Some(id));
        assert!(
            changes[0].reason.contains("from refused to admitted"),
            "{}",
            changes[0].reason
        );
        // Never demoted: a later refusal leaves the admitted verdict.
        registry.note_mapping(CallerId(0), 50, refused, 300);
        registry.publish();
        let module = registry.module(id).unwrap();
        assert_eq!(module.admission, AdmissionState::Admitted);
        assert_eq!(module.admission_history.len(), 1);
        assert_eq!(registry.endpoints_total(), 544);
        // Unresolved rises to a verdict too.
        let mut unresolved = module_info("/lib/u.so", 13, AdmissionState::Unresolved);
        unresolved.admission_endpoints = None;
        let ukey = unresolved.key.clone();
        registry.note_mapping(CallerId(0), 50, unresolved, 100);
        registry.publish();
        let mut refused_u = module_info("/lib/u.so", 13, AdmissionState::Refused);
        refused_u.admission_endpoints = None;
        registry.note_mapping(CallerId(0), 50, refused_u, 400);
        registry.publish();
        let module = registry
            .module(registry.module_id_for(&ukey).unwrap())
            .unwrap();
        assert_eq!(module.admission, AdmissionState::Refused);
        assert_eq!(module.admission_history[0].from, AdmissionState::Unresolved);
    }

    #[test]
    fn the_semantic_census_counts_a_latched_edge_with_claims_as_unknown() {
        // DR-09: the census and the label share one predicate. An edge
        // that held claims and then latched on a same-file double-load
        // reads `unknown (same-file double-load)`, so it counts as an
        // unknown edge too.
        let mut registry = registry();
        let info = module_info("/lib/nss.so", 12, AdmissionState::Admitted);
        let key = info.key.clone();
        registry.note_mapping(CallerId(0), 50, info, 100);
        registry.observe_semantic(
            CallerId(0),
            &key,
            SemanticCall {
                function: "C_SignInit".into(),
                rv: 0,
                session: 7,
                mechanism: 0x000d,
                capture: p11scope_ebpf_common::capture::MECHANISM_VALUE
                    | p11scope_ebpf_common::capture::OUTPUT_NON_NULL,
                ts_ns: 110,
                ..SemanticCall::default()
            },
        );
        registry.publish();
        assert_eq!(registry.semantic_unknown_edges(), 0);
        let mut latched = module_info("/lib/nss.so", 12, AdmissionState::Admitted);
        latched.double_loaded = true;
        registry.note_mapping(CallerId(0), 50, latched, 200);
        registry.publish();
        let id = registry.module_id_for(&key).unwrap();
        let state = registry
            .edge(CallerId(0), id)
            .unwrap()
            .semantics
            .as_ref()
            .unwrap();
        assert!(state.has_claims(), "retained claims stand as history");
        assert_eq!(
            state.label(),
            crate::semantics_edge::SEMANTIC_UNKNOWN_DOUBLE_LOAD
        );
        assert_eq!(registry.semantic_unknown_edges(), 1);
    }

    #[test]
    fn a_watch_never_starts_before_the_last_health_regression() {
        // I2 (review): a regression is timestamped. A watch noted after
        // it — in a later batch or later in the same batch — covers only
        // the clean interval from the regression on; a watch staged
        // before it in the same batch is demoted with the others.
        let mut registry = registry();
        let keys = mapped(
            &mut registry,
            CallerId(0),
            &[
                ("/lib/a.so", 11, AdmissionState::Admitted),
                ("/lib/b.so", 12, AdmissionState::Admitted),
                ("/lib/c.so", 13, AdmissionState::Admitted),
            ],
        );
        registry.note_health_regression("CALLER_EVIDENCE rose", 200, 200);
        registry.publish();
        // A later batch, a watch whose start predates the regression.
        registry.note_coverage(
            CallerId(0),
            &keys[0],
            CoverageNote::Watched { since_ns: 150 },
        );
        registry.publish();
        assert_eq!(
            registry.coverage(edge_of(&registry, CallerId(0), &keys[0])),
            UseCoverage::WatchedNoUse {
                since_ns: 200,
                until_ns: None
            }
        );
        // One batch: a watch, the regression, then another watch.
        registry.note_coverage(
            CallerId(0),
            &keys[1],
            CoverageNote::Watched { since_ns: 250 },
        );
        registry.note_health_regression("COOKIE_CTL.unavailable rose", 300, 300);
        registry.note_coverage(
            CallerId(0),
            &keys[2],
            CoverageNote::Watched { since_ns: 260 },
        );
        registry.publish();
        assert!(matches!(
            registry.coverage(edge_of(&registry, CallerId(0), &keys[1])),
            UseCoverage::Unknown(UnknownReason::Loss(_))
        ));
        assert_eq!(
            registry.coverage(edge_of(&registry, CallerId(0), &keys[2])),
            UseCoverage::WatchedNoUse {
                since_ns: 300,
                until_ns: None
            }
        );
        // The earlier watch was demoted by the second regression too.
        assert!(matches!(
            registry.coverage(edge_of(&registry, CallerId(0), &keys[0])),
            UseCoverage::Unknown(UnknownReason::Loss(_))
        ));
    }

    #[test]
    fn an_ignored_lower_verdict_is_disclosed_in_bounded_reasons() {
        let mut registry = registry();
        let key = mapped(
            &mut registry,
            CallerId(0),
            &[("/lib/a.so", 11, AdmissionState::Admitted)],
        )
        .remove(0);
        let id = registry.module_id_for(&key).unwrap();
        for pass in 0..(MAX_ADMISSION_REASONS + 4) {
            let mut lower = module_info("/lib/a.so", 11, AdmissionState::Refused);
            lower.admission_reasons =
                vec![format!("refusal {}", pass % (MAX_ADMISSION_REASONS + 2))];
            registry.note_mapping(CallerId(0), 50, lower, 200);
            registry.publish();
        }
        let module = registry.module(id).unwrap();
        assert_eq!(module.admission, AdmissionState::Admitted);
        assert!(module.admission_history.is_empty());
        assert_eq!(module.admission_reasons.len(), MAX_ADMISSION_REASONS);
        assert!(
            module.admission_reasons[0].contains("refused (refusal 0)")
                && module.admission_reasons[0].contains("not applied"),
            "{:?}",
            module.admission_reasons
        );
        let distinct: BTreeSet<&String> = module.admission_reasons.iter().collect();
        assert_eq!(distinct.len(), module.admission_reasons.len(), "no repeats");
    }

    #[test]
    fn a_counting_note_for_an_unadmitted_module_is_refused_with_one_gap() {
        let mut registry = registry();
        let keys = mapped(
            &mut registry,
            CallerId(0),
            &[("/lib/r.so", 12, AdmissionState::Refused)],
        );
        for _ in 0..3 {
            registry.note_coverage(
                CallerId(0),
                &keys[0],
                CoverageNote::Counted { since_ns: 110 },
            );
            registry.note_coverage(
                CallerId(0),
                &keys[0],
                CoverageNote::Watched { since_ns: 110 },
            );
            registry.publish();
        }
        assert_eq!(
            registry.coverage(edge_of(&registry, CallerId(0), &keys[0])),
            UseCoverage::Unknown(UnknownReason::NotAdmitted)
        );
        let gaps = registry
            .gaps()
            .iter()
            .filter(|gap| gap.subject == "coverage for an unadmitted module")
            .count();
        assert_eq!(gaps, 1, "{:?}", registry.gaps());
        // The module is in the registry: its gap names it by id, and the
        // reason carries no key suffix.
        assert!(
            registry
                .gaps()
                .iter()
                .filter(|gap| gap.subject == "coverage for an unadmitted module")
                .all(|gap| gap.module.is_some() && !gap.reason.contains("[module key")),
            "{:?}",
            registry.gaps()
        );
    }

    #[test]
    fn coverage_gaps_are_remembered_once_per_caller_and_module() {
        let mut registry = registry();
        let ghost = ModuleKey::physical(8, 1, 77, Some("sha0077".into()), "/lib/ghost.so");
        let other = ModuleKey::physical(8, 1, 78, Some("sha0078".into()), "/lib/other.so");
        for _ in 0..5 {
            registry.note_witness(CallerId(0), &ghost, 100);
            registry.note_coverage(CallerId(0), &ghost, CoverageNote::Watched { since_ns: 100 });
            registry.note_witness(CallerId(1), &ghost, 100);
            registry.note_witness(CallerId(0), &other, 100);
            registry.publish();
        }
        let gaps = registry
            .gaps()
            .iter()
            .filter(|gap| gap.subject == "usage coverage without mapping evidence")
            .count();
        assert_eq!(gaps, 3, "one per (caller, module): {:?}", registry.gaps());
        assert_eq!(registry.gap_repeats(), &[1, 1, 1]);
    }

    #[test]
    fn a_witness_before_a_complete_absence_unload_survives_it() {
        let mut registry = registry();
        let keys = mapped(
            &mut registry,
            CallerId(0),
            &[("/lib/a.so", 11, AdmissionState::Admitted)],
        );
        registry.note_witness(CallerId(0), &keys[0], 140);
        registry.publish();
        let id = registry.module_id_for(&keys[0]).unwrap();
        registry.note_module_absent(CallerId(0), id, true, 150);
        registry.publish();
        assert_eq!(
            registry.module(id).unwrap().lifecycle,
            ModuleLifecycle::Unloaded
        );
        let edge = edge_of(&registry, CallerId(0), &keys[0]);
        assert_eq!(edge.mapping, MappingState::Ended);
        assert_eq!(
            registry.coverage(edge),
            UseCoverage::Witnessed { first_ns: 140 }
        );
    }

    #[test]
    fn ending_watches_freezes_intervals_and_starts_no_new_watch() {
        // C3 closure 1: stopping the producer ends every watch at the last
        // proven-clean instant; the interval stays a frozen fact.
        let mut registry = registry();
        let keys = mapped(
            &mut registry,
            CallerId(0),
            &[
                ("/lib/a.so", 11, AdmissionState::Admitted),
                ("/lib/b.so", 12, AdmissionState::Admitted),
                ("/lib/c.so", 13, AdmissionState::Admitted),
            ],
        );
        registry.note_coverage(
            CallerId(0),
            &keys[0],
            CoverageNote::Watched { since_ns: 100 },
        );
        // A watch no clean instant proved after its start.
        registry.note_coverage(
            CallerId(0),
            &keys[1],
            CoverageNote::Watched { since_ns: 400 },
        );
        registry.note_watch_end("stopped before a clean read", 300);
        registry.publish();
        assert_eq!(
            registry.coverage(edge_of(&registry, CallerId(0), &keys[0])),
            UseCoverage::WatchedNoUse {
                since_ns: 100,
                until_ns: Some(300)
            }
        );
        assert_eq!(
            registry.entry_observation(edge_of(&registry, CallerId(0), &keys[0])),
            EntryObservation::Observed
        );
        assert!(matches!(
            registry.coverage(edge_of(&registry, CallerId(0), &keys[1])),
            UseCoverage::Unknown(UnknownReason::Loss(reason)) if reason.contains("clean read")
        ));
        // Nothing starts or overwrites a frozen interval afterwards.
        for note in [
            CoverageNote::Watched { since_ns: 500 },
            CoverageNote::Unknown(UnknownReason::NotAttached),
        ] {
            registry.note_coverage(CallerId(0), &keys[0], note.clone());
            registry.note_coverage(CallerId(0), &keys[2], note.clone());
            registry.publish();
            assert_eq!(
                registry.coverage(edge_of(&registry, CallerId(0), &keys[0])),
                UseCoverage::WatchedNoUse {
                    since_ns: 100,
                    until_ns: Some(300)
                },
                "{note:?}"
            );
            assert!(
                !matches!(
                    registry.coverage(edge_of(&registry, CallerId(0), &keys[2])),
                    UseCoverage::WatchedNoUse { .. }
                ),
                "no watch starts after the end: {note:?}"
            );
        }
        // A regression whose window starts after the frozen end leaves it.
        registry.note_health_regression("EVIDENCE rose", 350, 360);
        registry.publish();
        assert_eq!(
            registry.coverage(edge_of(&registry, CallerId(0), &keys[0])),
            UseCoverage::WatchedNoUse {
                since_ns: 100,
                until_ns: Some(300)
            }
        );
    }

    #[test]
    fn a_regression_demotes_its_interval_and_restarts_only_from_the_detecting_read() {
        // C3 closure 2: the demoted interval stays demoted; a new interval
        // may start only from the detecting read, never inside the window
        // (baseline..detection) where the drop happened.
        let mut registry = registry();
        let keys = mapped(
            &mut registry,
            CallerId(0),
            &[("/lib/a.so", 11, AdmissionState::Admitted)],
        );
        let edge =
            |registry: &CallerRegistry| registry.coverage(edge_of(registry, CallerId(0), &keys[0]));
        registry.note_coverage(
            CallerId(0),
            &keys[0],
            CoverageNote::Watched { since_ns: 100 },
        );
        registry.note_health_regression("EVIDENCE[3] rose", 125, 160);
        registry.publish();
        assert!(matches!(
            edge(&registry),
            UseCoverage::Unknown(UnknownReason::Loss(_))
        ));
        // An Unknown note does not overwrite the demotion's reason.
        registry.note_coverage(
            CallerId(0),
            &keys[0],
            CoverageNote::Unknown(UnknownReason::NotAttached),
        );
        registry.publish();
        assert!(matches!(
            edge(&registry),
            UseCoverage::Unknown(UnknownReason::Loss(_))
        ));
        registry.note_coverage(
            CallerId(0),
            &keys[0],
            CoverageNote::Watched { since_ns: 100 },
        );
        registry.publish();
        assert_eq!(
            edge(&registry),
            UseCoverage::WatchedNoUse {
                since_ns: 160,
                until_ns: None
            },
            "a new interval starts at the detecting read, not the baseline"
        );
    }

    fn witnessed(registry: &CallerRegistry, caller: u32, key: &ModuleKey) -> bool {
        let id = registry.module_id_for(key).unwrap();
        registry
            .edge(CallerId(caller), id)
            .is_some_and(|edge| edge.coverage.witnessed_first_ns.is_some())
    }

    fn unbound_rows(registry: &CallerRegistry) -> u64 {
        registry
            .modules()
            .filter_map(|module| module.unbound_use.as_ref())
            .map(|unbound| unbound.rows)
            .sum()
    }

    fn unbound_exe(
        dev: u64,
        ino: u64,
        path: Option<&str>,
        resolution: ExeResolution,
    ) -> UnboundExe {
        UnboundExe {
            dev,
            ino,
            path: path.map(str::to_string),
            resolution,
            identity_candidates: path.map(|path| vec![path.to_string()]).unwrap_or_default(),
        }
    }

    fn unbound_image(
        cookie: DomainCookie,
        pid: u32,
        first_ns: u64,
        calls: u64,
        exe: UnboundExe,
    ) -> UnboundImage {
        UnboundImage {
            cookie,
            pid_host: pid,
            first_call_ns: first_ns,
            calls,
            exe,
        }
    }

    fn module_pids(registry: &CallerRegistry, key: &ModuleKey) -> Vec<UnboundPid> {
        registry
            .modules()
            .find(|module| &module.key == key)
            .and_then(|module| module.unbound_use.as_ref())
            .map(|unbound| unbound.pids_sorted())
            .unwrap_or_default()
    }

    /// Each staged row's folded entries accumulate per scope (the
    /// owning module, and run-wide): the image's call lower bound
    /// grows with every row, saturating, never reset.
    #[test]
    fn unbound_images_accumulate_folded_calls_per_scope() {
        let mut registry = registry();
        let keys = mapped(
            &mut registry,
            CallerId(0),
            &[
                ("/lib/a.so", 11, AdmissionState::Admitted),
                ("/lib/b.so", 12, AdmissionState::Admitted),
            ],
        );
        let domain = NativeDomainId::mint();
        let cookie = DomainCookie::scripted(domain, 41);
        let provisional = unbound_exe(0, 0, None, ExeResolution::NoExecRecord);
        for (modules, first_ns, entries) in [
            (vec![keys[0].clone()], 210, 2),
            (vec![keys[0].clone()], 220, 3),
            (vec![keys[1].clone()], 230, 7),
        ] {
            registry.note_unbound_witness_with_image(
                modules,
                first_ns,
                UnboundReason::NoLiveCaller,
                entries,
                Some(unbound_image(
                    cookie,
                    9,
                    first_ns,
                    entries,
                    provisional.clone(),
                )),
            );
            registry.publish();
        }
        let a = module_pids(&registry, &keys[0]);
        assert_eq!(a.len(), 1);
        assert_eq!((a[0].calls_at_least, a[0].first_call_ns), (5, 210));
        let b = module_pids(&registry, &keys[1]);
        assert_eq!(b.len(), 1);
        assert_eq!((b[0].calls_at_least, b[0].first_call_ns), (7, 230));
        let wide = registry.unidentified_pids();
        assert_eq!(wide.len(), 1);
        assert_eq!((wide[0].calls_at_least, wide[0].first_call_ns), (12, 210));
    }

    /// A staged image carries its resolved executable into every
    /// image set that holds it.
    #[test]
    fn unbound_images_carry_their_resolved_executable() {
        let mut registry = registry();
        let keys = mapped(
            &mut registry,
            CallerId(0),
            &[("/lib/a.so", 11, AdmissionState::Admitted)],
        );
        let cookie = DomainCookie::scripted(NativeDomainId::mint(), 41);
        let exe = unbound_exe(8, 99, Some("/bin/x"), ExeResolution::ProcAlive);
        registry.note_unbound_witness_with_image(
            vec![keys[0].clone()],
            210,
            UnboundReason::NoLiveCaller,
            2,
            Some(unbound_image(cookie, 9, 210, 2, exe.clone())),
        );
        registry.publish();
        assert_eq!(module_pids(&registry, &keys[0])[0].exe, exe);
        assert_eq!(registry.unidentified_pids()[0].exe, exe);
    }

    /// Churn bound (v080-rss-churn-bound twin G1): one image per churn
    /// fork must not grow the run-wide retained set without bound:
    /// past the retention bound the oldest images fold into exact
    /// aggregates, so the retained sample stays bounded while the
    /// published total stays exact.
    #[test]
    fn run_wide_unbound_retention_stays_bounded_under_churn() {
        let mut registry = registry();
        let keys = mapped(
            &mut registry,
            CallerId(0),
            &[("/lib/a.so", 11, AdmissionState::Admitted)],
        );
        let domain = NativeDomainId::mint();
        let provisional = unbound_exe(0, 0, None, ExeResolution::NoExecRecord);
        let resolved = unbound_exe(8, 99, Some("/bin/x"), ExeResolution::SystemIndex);
        const IMAGES: u64 = 1200;
        for index in 0..IMAGES {
            let cookie = DomainCookie::scripted(domain, 41 + index);
            let exe = if index % 2 == 0 {
                provisional.clone()
            } else {
                resolved.clone()
            };
            registry.note_unbound_witness_with_image(
                vec![keys[0].clone()],
                1000 + index,
                UnboundReason::NoLiveCaller,
                2,
                Some(unbound_image(
                    cookie,
                    1000 + index as u32,
                    1000 + index,
                    2,
                    exe,
                )),
            );
            if index % 100 == 99 {
                registry.publish();
            }
        }
        registry.publish();
        assert_eq!(
            registry.unidentified_images(),
            IMAGES,
            "every churn image counts exactly once"
        );
        assert!(
            registry.unidentified_pids().len() <= 512,
            "the retained run-wide sample stays bounded: {}",
            registry.unidentified_pids().len()
        );
        assert!(
            !registry.unidentified_images_saturated(),
            "folding is retention, never saturation"
        );
    }

    /// The fold runs at the apply choke point, not just on the plain
    /// publish path: staged rows applied directly (as the joint path
    /// does) fold past the retention bound with exact totals.
    #[test]
    fn unbound_fold_runs_on_every_apply_path() {
        let mut registry = registry();
        let keys = mapped(
            &mut registry,
            CallerId(0),
            &[("/lib/a.so", 11, AdmissionState::Admitted)],
        );
        let domain = NativeDomainId::mint();
        let provisional = unbound_exe(0, 0, None, ExeResolution::NoExecRecord);
        for index in 0..600u64 {
            let cookie = DomainCookie::scripted(domain, 41 + index);
            registry.note_unbound_witness_with_image(
                vec![keys[0].clone()],
                1000 + index,
                UnboundReason::NoLiveCaller,
                2,
                Some(unbound_image(
                    cookie,
                    1000 + index as u32,
                    1000 + index,
                    2,
                    provisional.clone(),
                )),
            );
        }
        let applied = registry.apply_staged(None, None);
        assert_eq!(applied, 600, "every staged row applies");
        assert_eq!(registry.unidentified_images(), 600);
        assert_eq!(
            registry.unidentified_pids().len(),
            512,
            "the direct apply folds past the retention bound"
        );
    }

    /// A registry with `images` staged unbound images across
    /// publishes (100 per publish), alternating provisional and
    /// resolved exes, plus their domain for cookie reconstruction.
    fn churned_registry(images: u64) -> (CallerRegistry, NativeDomainId) {
        let mut registry = registry();
        let keys = mapped(
            &mut registry,
            CallerId(0),
            &[("/lib/a.so", 11, AdmissionState::Admitted)],
        );
        let domain = NativeDomainId::mint();
        let provisional = unbound_exe(0, 0, None, ExeResolution::NoExecRecord);
        let resolved = unbound_exe(8, 99, Some("/bin/x"), ExeResolution::SystemIndex);
        for index in 0..images {
            let cookie = DomainCookie::scripted(domain, 41 + index);
            let exe = if index % 2 == 0 {
                provisional.clone()
            } else {
                resolved.clone()
            };
            registry.note_unbound_witness_with_image(
                vec![keys[0].clone()],
                1000 + index,
                UnboundReason::NoLiveCaller,
                2,
                Some(unbound_image(
                    cookie,
                    1000 + index as u32,
                    1000 + index,
                    2,
                    exe,
                )),
            );
            if index % 100 == 99 {
                registry.publish();
            }
        }
        registry.publish();
        (registry, domain)
    }

    /// Folded exe groups reconcile exactly: every churn image lands
    /// in exactly one group with its calls, the samples keep the
    /// oldest pids per group, and the retained set plus the groups
    /// sum to the published total.
    #[test]
    fn folded_exe_groups_reconcile_to_the_exact_total() {
        let (registry, _) = churned_registry(1200);
        assert_eq!(registry.unidentified_images(), 1200);
        assert_eq!(registry.unidentified_pids().len(), 512);
        let summary = registry.unidentified_exe_summary();
        assert_eq!(summary.groups.len(), 2, "one group per exe");
        assert_eq!((summary.overflow_images, summary.overflow_calls), (0, 0));
        let mut totals = (0u64, 0u64);
        for group in &summary.groups {
            totals.0 = totals.0.saturating_add(group.images);
            totals.1 = totals.1.saturating_add(group.calls);
            let pids: Vec<u32> = group.sample.iter().map(|pid| pid.pid_host).collect();
            match &group.key {
                UnboundExeGroupKey::Unknown(ExeResolution::NoExecRecord, 0, 0) => {
                    assert_eq!((group.images, group.calls), (600, 1200));
                    assert_eq!(pids, vec![1000, 1002, 1004, 1006, 1008]);
                }
                UnboundExeGroupKey::Path(path) => {
                    assert_eq!(path, "/bin/x");
                    assert_eq!((group.images, group.calls), (600, 1200));
                    assert_eq!(pids, vec![1001, 1003, 1005, 1007, 1009]);
                }
                key => panic!("unexpected group key: {key:?}"),
            }
        }
        assert_eq!(
            totals,
            (1200, 2400),
            "groups count every image and call once"
        );
        assert_eq!(
            registry.memory_lens().unbound_folded.len,
            2,
            "the lens counts the folded buckets"
        );
    }

    /// Past the group bound further groups fold into the counted
    /// overflow: groups stay bounded while groups plus overflow
    /// reconcile to the exact total.
    #[test]
    fn fold_group_overflow_counts_past_the_group_bound() {
        let mut registry = registry();
        let keys = mapped(
            &mut registry,
            CallerId(0),
            &[("/lib/a.so", 11, AdmissionState::Admitted)],
        );
        let domain = NativeDomainId::mint();
        for index in 0..1700u64 {
            let cookie = DomainCookie::scripted(domain, 41 + index);
            let path = format!("/bin/x{index}");
            let exe = unbound_exe(8, 99 + index, Some(&path), ExeResolution::SystemIndex);
            registry.note_unbound_witness_with_image(
                vec![keys[0].clone()],
                1000 + index,
                UnboundReason::NoLiveCaller,
                2,
                Some(unbound_image(
                    cookie,
                    1000 + index as u32,
                    1000 + index,
                    2,
                    exe,
                )),
            );
            if index % 100 == 99 {
                registry.publish();
            }
        }
        registry.publish();
        assert_eq!(registry.unidentified_images(), 1700);
        let summary = registry.unidentified_exe_summary();
        assert_eq!(summary.groups.len(), UNBOUND_FOLD_GROUPS_MAX);
        let grouped: u64 = summary
            .groups
            .iter()
            .map(|group| group.images)
            .sum::<u64>()
            .saturating_add(summary.overflow_images);
        assert_eq!(grouped, 1700, "groups plus overflow count every image once");
        assert!(
            summary.overflow_images > 0,
            "distinct exes past the bound overflow instead of naming rows"
        );
    }

    /// The summary carries the global oldest pids past the group
    /// bound (R2 twin F2b): the oldest pid sits in the quietest
    /// group, which the busiest-first drain drops — but the
    /// pre-drain carrier still names it.
    #[test]
    fn unidentified_summary_carries_global_oldest_pids_past_the_group_bound() {
        let mut registry = registry();
        let keys = mapped(
            &mut registry,
            CallerId(0),
            &[("/lib/a.so", 11, AdmissionState::Admitted)],
        );
        let domain = NativeDomainId::mint();
        for index in 0..1025u64 {
            let cookie = DomainCookie::scripted(domain, 41 + index);
            let path = format!("/bin/x{index}");
            let exe = unbound_exe(8, 99 + index, Some(&path), ExeResolution::SystemIndex);
            // The oldest image calls least, so its group drains.
            let calls = if index == 0 { 1 } else { 2 };
            registry.note_unbound_witness_with_image(
                vec![keys[0].clone()],
                1000 + index,
                UnboundReason::NoLiveCaller,
                calls,
                Some(unbound_image(
                    cookie,
                    1000 + index as u32,
                    1000 + index,
                    calls,
                    exe,
                )),
            );
            if index % 100 == 99 {
                registry.publish();
            }
        }
        registry.publish();
        assert_eq!(registry.unidentified_images(), 1025);
        let summary = registry.unidentified_exe_summary();
        assert_eq!(summary.groups.len(), UNBOUND_FOLD_GROUPS_MAX);
        assert!(
            summary.overflow_images > 0,
            "the quietest group drains past the bound"
        );
        let kept: Vec<u32> = summary
            .groups
            .iter()
            .flat_map(|group| group.sample.iter().map(|pid| pid.pid_host))
            .collect();
        assert!(
            !kept.contains(&1000),
            "the oldest pid drains with its quiet group"
        );
        let oldest: Vec<u32> = summary.oldest.iter().map(|pid| pid.pid_host).collect();
        assert_eq!(
            oldest,
            vec![1000, 1001, 1002, 1003, 1004],
            "the carrier names the global oldest pids"
        );
    }

    /// The loss flip moves folded buckets too: the domain's
    /// still-unjoined folded images read `exec_record_lost` with
    /// exact totals, joined buckets keep their verdicts, and a
    /// second flip changes nothing.
    #[test]
    fn exec_loss_flip_moves_folded_buckets_to_lost() {
        let (mut registry, domain) = churned_registry(600);
        registry.flip_unbound_exec_loss(domain);
        let summary = registry.unidentified_exe_summary();
        assert_eq!(summary.groups.len(), 2);
        for group in &summary.groups {
            match &group.key {
                UnboundExeGroupKey::Unknown(ExeResolution::ExecRecordLost, 0, 0) => {
                    assert_eq!((group.images, group.calls), (300, 600));
                }
                UnboundExeGroupKey::Path(path) => {
                    assert_eq!(path, "/bin/x");
                    assert_eq!((group.images, group.calls), (300, 600));
                }
                key => panic!("unexpected group key: {key:?}"),
            }
        }
        registry.flip_unbound_exec_loss(domain);
        let again = registry.unidentified_exe_summary();
        assert_eq!(again.groups.len(), 2, "a second flip changes nothing");
        assert_eq!(registry.unidentified_images(), 600);
    }

    /// A backfill past the retention window keeps the honest unknown:
    /// the folded image is out of the backfill index (like a
    /// saturation-dropped one), so the late EXEC attaches nowhere —
    /// totals stay exact and the group keeps its provisional key.
    #[test]
    fn late_backfill_past_the_retention_window_keeps_the_honest_unknown() {
        let (mut registry, domain) = churned_registry(600);
        let folded = DomainCookie::scripted(domain, 41);
        assert!(
            !registry.has_unbound_image(folded),
            "the oldest image left the retained backfill index"
        );
        let exe = unbound_exe(8, 99, Some("/bin/x"), ExeResolution::SystemIndex);
        registry.attach_unbound_exe(folded, exe);
        assert_eq!(registry.unidentified_images(), 600);
        let summary = registry.unidentified_exe_summary();
        let provisional = summary
            .groups
            .iter()
            .find(|group| {
                matches!(
                    group.key,
                    UnboundExeGroupKey::Unknown(ExeResolution::NoExecRecord, 0, 0)
                )
            })
            .expect("the provisional group keeps its key");
        assert_eq!(provisional.images, 300);
    }

    /// Resolve-once: a refresh row never replaces the stored
    /// executable (only the EXEC backfill and the loss flip update
    /// it); calls still accumulate and the first call stays minimal.
    #[test]
    fn unbound_image_refresh_keeps_the_first_executable() {
        let mut registry = registry();
        let keys = mapped(
            &mut registry,
            CallerId(0),
            &[("/lib/a.so", 11, AdmissionState::Admitted)],
        );
        let cookie = DomainCookie::scripted(NativeDomainId::mint(), 41);
        let first = unbound_exe(8, 99, Some("/bin/x"), ExeResolution::ProcAlive);
        let later = unbound_exe(8, 1000, Some("/bin/y"), ExeResolution::SystemIndex);
        registry.note_unbound_witness_with_image(
            vec![keys[0].clone()],
            210,
            UnboundReason::NoLiveCaller,
            2,
            Some(unbound_image(cookie, 9, 210, 2, first.clone())),
        );
        registry.note_unbound_witness_with_image(
            vec![keys[0].clone()],
            220,
            UnboundReason::NoLiveCaller,
            3,
            Some(unbound_image(cookie, 9, 220, 3, later)),
        );
        registry.publish();
        let pids = module_pids(&registry, &keys[0]);
        assert_eq!(pids.len(), 1);
        assert_eq!(pids[0].exe, first);
        assert_eq!((pids[0].calls_at_least, pids[0].first_call_ns), (5, 210));
    }

    /// Re-witnessed folded cookie (v080-rss-churn-bound R2 twin F1): a
    /// cookie that folded out of the retained set and is staged again
    /// (a never-bound image touching a second object in a later pass)
    /// is a refresh, not a new image: the published total counts it
    /// once with summed calls, and its pid appears once in the
    /// summary.
    #[test]
    fn rewitnessed_folded_cookie_counts_once_with_summed_calls() {
        let mut registry = registry();
        let keys = mapped(
            &mut registry,
            CallerId(0),
            &[("/lib/a.so", 11, AdmissionState::Admitted)],
        );
        let domain = NativeDomainId::mint();
        let cookie = DomainCookie::scripted(domain, 41);
        let provisional = unbound_exe(0, 0, None, ExeResolution::NoExecRecord);
        registry.note_unbound_witness_with_image(
            vec![keys[0].clone()],
            1000,
            UnboundReason::NoLiveCaller,
            2,
            Some(unbound_image(cookie, 9, 1000, 2, provisional.clone())),
        );
        registry.publish();
        for index in 0..600u64 {
            let newer = DomainCookie::scripted(domain, 42 + index);
            registry.note_unbound_witness_with_image(
                vec![keys[0].clone()],
                1001 + index,
                UnboundReason::NoLiveCaller,
                2,
                Some(unbound_image(
                    newer,
                    1000 + index as u32,
                    1001 + index,
                    2,
                    provisional.clone(),
                )),
            );
            if index % 100 == 99 {
                registry.publish();
            }
        }
        registry.publish();
        assert_eq!(registry.unidentified_images(), 601);
        assert!(
            !registry.has_unbound_image(cookie),
            "C folded out of the retained set before the re-witness"
        );
        // A later pass re-stages C (second object, later row): a
        // refresh of the folded image, not a brand-new image.
        registry.note_unbound_witness_with_image(
            vec![keys[0].clone()],
            2000,
            UnboundReason::NoLiveCaller,
            3,
            Some(unbound_image(cookie, 9, 2000, 3, provisional.clone())),
        );
        registry.publish();
        assert_eq!(
            registry.unidentified_images(),
            601,
            "the re-witnessed folded cookie counts once"
        );
        assert!(
            !registry.unidentified_images_saturated(),
            "a refresh is never saturation"
        );
        let summary = registry.unidentified_exe_summary();
        assert_eq!(summary.groups.len(), 1, "one provisional group");
        assert_eq!(
            (summary.groups[0].images, summary.groups[0].calls),
            (601, 1205),
            "601 images with C's calls summed (2 + 3)"
        );
        let dups = summary.groups[0]
            .sample
            .iter()
            .filter(|pid| pid.pid_host == 9)
            .count();
        assert_eq!(dups, 1, "the re-witnessed pid appears once in the sample");
    }

    /// Re-witness past the folded-cookie window (R2 twin F1b): a
    /// cookie folded so long ago that the bounded ring forgot it
    /// still never counts as a new image. Its refresh calls join the
    /// counted overflow (images unchanged), so every total stays
    /// exact without a false saturation flag.
    #[test]
    fn rewitnessed_long_folded_cookie_counts_calls_without_a_new_image() {
        let mut registry = registry();
        let keys = mapped(
            &mut registry,
            CallerId(0),
            &[("/lib/a.so", 11, AdmissionState::Admitted)],
        );
        let domain = NativeDomainId::mint();
        let cookie = DomainCookie::scripted(domain, 41);
        let provisional = unbound_exe(0, 0, None, ExeResolution::NoExecRecord);
        registry.note_unbound_witness_with_image(
            vec![keys[0].clone()],
            1000,
            UnboundReason::NoLiveCaller,
            2,
            Some(unbound_image(cookie, 9, 1000, 2, provisional.clone())),
        );
        registry.publish();
        const NEWER: u64 = 4700;
        for index in 0..NEWER {
            let newer = DomainCookie::scripted(domain, 42 + index);
            registry.note_unbound_witness_with_image(
                vec![keys[0].clone()],
                1001 + index,
                UnboundReason::NoLiveCaller,
                2,
                Some(unbound_image(
                    newer,
                    1000 + index as u32,
                    1001 + index,
                    2,
                    provisional.clone(),
                )),
            );
            if index % 100 == 99 {
                registry.publish();
            }
        }
        registry.publish();
        assert_eq!(registry.unidentified_images(), NEWER + 1);
        assert_eq!(
            registry.fold_ring_len_for_test(),
            4096,
            "the ring evicts past its bound, so C is long forgotten"
        );
        // A later pass re-stages the long-folded cookie.
        registry.note_unbound_witness_with_image(
            vec![keys[0].clone()],
            9000,
            UnboundReason::NoLiveCaller,
            3,
            Some(unbound_image(cookie, 9, 9000, 3, provisional.clone())),
        );
        registry.publish();
        assert_eq!(
            registry.unidentified_images(),
            NEWER + 1,
            "the long-folded re-witness counts no new image"
        );
        assert!(
            !registry.unidentified_images_saturated(),
            "a refresh is never saturation"
        );
        let summary = registry.unidentified_exe_summary();
        let grouped: u64 = summary.groups.iter().map(|group| group.images).sum();
        assert_eq!(
            grouped.saturating_add(summary.overflow_images),
            NEWER + 1,
            "groups plus overflow count every image once"
        );
        let calls: u64 = summary
            .groups
            .iter()
            .map(|group| group.calls)
            .sum::<u64>()
            .saturating_add(summary.overflow_calls);
        assert_eq!(
            calls,
            (NEWER + 1) * 2 + 3,
            "the refresh calls stay counted exactly"
        );
    }

    /// Folded ambiguity ties (R2 twin F3): equal-length richest lists
    /// resolve by content (the lexicographically smallest wins), not
    /// by hash iteration order — deterministically across runs.
    #[test]
    fn folded_ambiguity_tie_breaks_by_richest_then_smallest_candidates() {
        let key = UnboundExeGroupKey::Path("/bin/x".to_string());
        let exe = unbound_exe(8, 99, Some("/bin/x"), ExeResolution::SystemIndex);
        let pid_with = |pid: u32, first_ns: u64, candidates: &[&str]| UnboundPid {
            pid_host: pid,
            first_call_ns: first_ns,
            calls_at_least: 1,
            exe: UnboundExe {
                identity_candidates: candidates
                    .iter()
                    .map(|candidate| candidate.to_string())
                    .collect(),
                ..exe.clone()
            },
        };
        // Absorb keeps the smallest on ties, whichever arrives first.
        for first in [vec!["/c", "/d"], vec!["/a", "/b"]] {
            let mut bucket = UnboundExeGroup::empty(key.clone(), exe.clone());
            let second = if first[0] == "/c" {
                vec!["/a", "/b"]
            } else {
                vec!["/c", "/d"]
            };
            bucket.absorb(&pid_with(9, 210, &first));
            bucket.absorb(&pid_with(10, 220, &second));
            assert_eq!(
                bucket.ambiguous,
                Some(vec!["/a".to_string(), "/b".to_string()]),
                "absorb breaks ties by content, not arrival order"
            );
        }
        // Merge keeps the smallest on ties, on either side.
        for (left, right) in [
            (vec!["/c", "/d"], vec!["/a", "/b"]),
            (vec!["/a", "/b"], vec!["/c", "/d"]),
        ] {
            let mut target = UnboundExeGroup::empty(key.clone(), exe.clone());
            target.absorb(&pid_with(9, 210, &left));
            let mut other = UnboundExeGroup::empty(key.clone(), exe.clone());
            other.absorb(&pid_with(10, 220, &right));
            target.merge(&other);
            assert_eq!(
                target.ambiguous,
                Some(vec!["/a".to_string(), "/b".to_string()]),
                "merge breaks ties by content, not side"
            );
        }
        // A strictly richer list still wins over a smaller poorer one.
        let mut bucket = UnboundExeGroup::empty(key.clone(), exe.clone());
        bucket.absorb(&pid_with(9, 210, &["/a", "/b"]));
        bucket.absorb(&pid_with(10, 220, &["/c", "/d", "/e"]));
        assert_eq!(
            bucket.ambiguous,
            Some(vec!["/c".to_string(), "/d".to_string(), "/e".to_string()]),
            "richest still wins over smallest"
        );
    }

    /// Folded ambiguity across staging orders (R2 twin F3b): two
    /// images under one path with tied richest lists show the same
    /// marker whichever stages first.
    #[test]
    fn folded_ambiguity_winner_is_stable_across_staging_orders() {
        let summarize = |first: &[&str], second: &[&str]| {
            let mut registry = registry();
            let keys = mapped(
                &mut registry,
                CallerId(0),
                &[("/lib/a.so", 11, AdmissionState::Admitted)],
            );
            let domain = NativeDomainId::mint();
            let exe_for = |candidates: &[&str]| UnboundExe {
                dev: 8,
                ino: 99,
                path: Some("/bin/x".to_string()),
                resolution: ExeResolution::SystemIndex,
                identity_candidates: candidates
                    .iter()
                    .map(|candidate| candidate.to_string())
                    .collect(),
            };
            for (index, candidates) in [first, second].into_iter().enumerate() {
                let cookie = DomainCookie::scripted(domain, 41 + index as u64);
                registry.note_unbound_witness_with_image(
                    vec![keys[0].clone()],
                    210 + index as u64,
                    UnboundReason::NoLiveCaller,
                    1,
                    Some(unbound_image(
                        cookie,
                        9 + index as u32,
                        210 + index as u64,
                        1,
                        exe_for(candidates),
                    )),
                );
            }
            registry.publish();
            let summary = registry.unidentified_exe_summary();
            assert_eq!(summary.groups.len(), 1);
            summary.groups[0].ambiguous.clone()
        };
        let left = summarize(&["/a", "/b"], &["/c", "/d"]);
        let right = summarize(&["/c", "/d"], &["/a", "/b"]);
        assert_eq!(left, right, "the tie winner ignores staging order");
        assert_eq!(
            left,
            Some(vec!["/a".to_string(), "/b".to_string()]),
            "the tie winner is the smallest list"
        );
    }

    /// The EXEC backfill updates every image set holding the cookie
    /// (the EXEC arrived after the row staged); other cookies keep
    /// their verdict.
    #[test]
    fn attach_unbound_exe_backfills_every_image_set_holding_the_cookie() {
        let mut registry = registry();
        let keys = mapped(
            &mut registry,
            CallerId(0),
            &[("/lib/a.so", 11, AdmissionState::Admitted)],
        );
        let domain = NativeDomainId::mint();
        let joined = DomainCookie::scripted(domain, 41);
        let other = DomainCookie::scripted(domain, 42);
        let provisional = unbound_exe(0, 0, None, ExeResolution::NoExecRecord);
        for (cookie, pid) in [(joined, 9), (other, 10)] {
            registry.note_unbound_witness_with_image(
                vec![keys[0].clone()],
                210,
                UnboundReason::NoLiveCaller,
                2,
                Some(unbound_image(cookie, pid, 210, 2, provisional.clone())),
            );
        }
        registry.publish();
        let exe = unbound_exe(8, 99, Some("/bin/x"), ExeResolution::SystemIndex);
        registry.attach_unbound_exe(joined, exe.clone());
        let module = module_pids(&registry, &keys[0]);
        assert_eq!(module.len(), 2);
        assert_eq!(module[0].exe, exe, "pid order: oldest first call first");
        assert_eq!(module[1].exe, provisional);
        let wide = registry.unidentified_pids();
        assert_eq!(wide.len(), 2);
        assert_eq!(wide[0].exe, exe);
        assert_eq!(wide[1].exe, provisional);
        // Unknown cookies attach nowhere and refuse nothing.
        registry.attach_unbound_exe(DomainCookie::scripted(domain, 43), exe);
        assert_eq!(registry.unidentified_pids().len(), 2);
    }

    /// The loss flip marks only the domain's still-unjoined images
    /// `exec_record_lost`: joined pairs and other domains keep their
    /// verdicts.
    #[test]
    fn exec_loss_flip_marks_only_domain_unknowns_lost() {
        let mut registry = registry();
        let keys = mapped(
            &mut registry,
            CallerId(0),
            &[("/lib/a.so", 11, AdmissionState::Admitted)],
        );
        let lost = NativeDomainId::mint();
        let kept = NativeDomainId::mint();
        let provisional = unbound_exe(0, 0, None, ExeResolution::NoExecRecord);
        let joined = unbound_exe(8, 99, Some("/bin/x"), ExeResolution::ProcAlive);
        for (cookie, pid, first_ns, exe) in [
            (
                DomainCookie::scripted(lost, 41),
                9,
                210,
                provisional.clone(),
            ),
            (DomainCookie::scripted(lost, 42), 10, 220, joined.clone()),
            (
                DomainCookie::scripted(kept, 43),
                11,
                230,
                provisional.clone(),
            ),
        ] {
            registry.note_unbound_witness_with_image(
                vec![keys[0].clone()],
                first_ns,
                UnboundReason::NoLiveCaller,
                2,
                Some(unbound_image(cookie, pid, first_ns, 2, exe)),
            );
        }
        registry.publish();
        registry.flip_unbound_exec_loss(lost);
        let lost_exe = unbound_exe(0, 0, None, ExeResolution::ExecRecordLost);
        for pids in [
            module_pids(&registry, &keys[0]),
            registry.unidentified_pids(),
        ] {
            assert_eq!(pids.len(), 3);
            let by_pid: HashMap<u32, &UnboundPid> =
                pids.iter().map(|pid| (pid.pid_host, pid)).collect();
            assert_eq!(
                by_pid[&9].exe, lost_exe,
                "the lost domain's unjoined image flips"
            );
            assert_eq!(
                by_pid[&10].exe, joined,
                "the joined image keeps its executable"
            );
            assert_eq!(
                by_pid[&11].exe, provisional,
                "other domains keep their verdict"
            );
        }
        // Flipping twice, or an empty domain, changes nothing.
        registry.flip_unbound_exec_loss(lost);
        registry.flip_unbound_exec_loss(NativeDomainId::mint());
        assert_eq!(registry.unidentified_pids().len(), 3);
    }

    /// I1/M3 (C4 review): an endpoint two admitted modules share witnesses
    /// an edge only when exactly one of them has an edge to the bound
    /// caller, and is module-level use only when it names one module.
    /// Every decided row lands in exactly one placement.
    #[test]
    fn a_shared_endpoint_witnesses_only_an_unambiguous_edge_and_counts_reconcile() {
        let mut registry = registry();
        let a = module_info("/lib/a.so", 11, AdmissionState::Admitted);
        let b = module_info("/lib/b.so", 12, AdmissionState::Admitted);
        let (ka, kb) = (a.key.clone(), b.key.clone());
        registry.note_mapping(CallerId(0), 50, a.clone(), 100);
        registry.note_mapping(CallerId(1), 51, a, 100);
        registry.note_mapping(CallerId(1), 51, b, 100);
        registry.publish();
        let shared = vec![ka.clone(), kb.clone()];

        // Caller 0 maps only A: its edge to A is the one sharer edge.
        registry.note_bound_witness(CallerId(0), shared.clone(), 200);
        // Caller 1 maps both: which module it used is ambiguous.
        registry.note_bound_witness(CallerId(1), shared.clone(), 210);
        // Caller 2 maps neither: ambiguous, never module-level.
        registry.note_bound_witness(CallerId(2), shared.clone(), 220);
        registry.note_unbound_witness(shared, 230, UnboundReason::NoLiveCaller, 0);
        registry.note_unbound_witness(vec![ka.clone()], 240, UnboundReason::NoLiveCaller, 0);
        registry.note_unresolved_witness();
        registry.publish();

        assert!(witnessed(&registry, 0, &ka));
        assert!(!witnessed(&registry, 1, &ka) && !witnessed(&registry, 1, &kb));
        let placement = registry.witness_placement();
        assert_eq!(
            placement,
            WitnessPlacement {
                edge: 1,
                module: 1,
                ambiguous: 3,
                unresolved: 1,
            }
        );
        assert_eq!(placement.total(), 6, "every decided row exactly once");
        assert_eq!(unbound_rows(&registry), placement.module);
        let b_id = registry.module_id_for(&kb).unwrap();
        assert!(registry.module(b_id).unwrap().unbound_use.is_none());
        let shared_gaps = registry
            .gaps()
            .iter()
            .filter(|gap| gap.subject == WITNESS_SHARED_ENDPOINT)
            .count();
        assert_eq!(shared_gaps, 2, "once per sharing module");
    }

    /// A shared-endpoint unbound row folds no entries anywhere: its count
    /// names no single module, so the ambiguous placement keeps it out of
    /// every module's lower bound.
    #[test]
    fn a_shared_unbound_row_folds_no_entries_into_any_module() {
        let mut registry = registry();
        let a = module_info("/lib/a.so", 11, AdmissionState::Admitted);
        let b = module_info("/lib/b.so", 12, AdmissionState::Admitted);
        let (ka, kb) = (a.key.clone(), b.key.clone());
        registry.note_mapping(CallerId(0), 50, a, 100);
        registry.note_mapping(CallerId(0), 50, b, 100);
        registry.publish();
        registry.note_unbound_witness(
            vec![ka.clone(), kb.clone()],
            230,
            UnboundReason::NoLiveCaller,
            744,
        );
        registry.publish();
        assert_eq!(registry.witness_placement().ambiguous, 1);
        for key in [&ka, &kb] {
            let id = registry.module_id_for(key).unwrap();
            assert!(
                registry.module(id).unwrap().unbound_use.is_none(),
                "ambiguous rows fold nothing"
            );
        }
        assert_eq!(unbound_rows(&registry), 0);
    }

    #[test]
    fn pending_counts_resolve_with_their_witness_and_report_decisions() {
        // P3: a pending count resolves at publication from the same
        // committed state its witness does — same edge or same
        // rejection — and every pending count reports its placement.
        let mut registry = registry();
        let a = module_info("/lib/a.so", 11, AdmissionState::Admitted);
        let b = module_info("/lib/b.so", 12, AdmissionState::Admitted);
        let (ka, kb) = (a.key.clone(), b.key.clone());
        // A committed; B's mapping stages in the same window as the use.
        registry.note_mapping(CallerId(0), 50, a.clone(), 100);
        registry.publish();
        registry.note_mapping(CallerId(0), 51, b.clone(), 110);
        registry.note_pending_count(
            7,
            CallerId(0),
            vec![ka.clone(), kb.clone()],
            9,
            120,
            130,
            120,
            0,
        );
        registry.note_bound_witness(CallerId(0), vec![ka.clone(), kb.clone()], 120);
        registry.publish();
        // Together: the witness reads ambiguous and the count drops.
        assert_eq!(registry.witness_placement().ambiguous, 1);
        let decisions = registry.take_pending_count_decisions();
        assert_eq!(decisions.len(), 1, "{decisions:?}");
        assert_eq!(decisions[0].pending_id, 7);
        assert!(
            matches!(
                decisions[0].outcome,
                PendingCountOutcome::Rejected {
                    reason: PendingRejection::Ambiguous
                }
            ),
            "{decisions:?}"
        );
        let count_of = |registry: &CallerRegistry, key: &ModuleKey| {
            registry
                .module_id_for(key)
                .and_then(|id| registry.edge(CallerId(0), id))
                .map(|edge| edge.entry_count)
        };
        assert_eq!(count_of(&registry, &ka), Some(0));
        assert_eq!(count_of(&registry, &kb), Some(0));
        assert!(registry.take_pending_count_decisions().is_empty());
        // A single edged module places witness and count together.
        registry.note_pending_count(8, CallerId(0), vec![ka.clone()], 12, 140, 150, 140, 0);
        registry.note_bound_witness(CallerId(0), vec![ka.clone()], 140);
        registry.publish();
        let decisions = registry.take_pending_count_decisions();
        assert_eq!(decisions.len(), 1, "{decisions:?}");
        assert!(
            matches!(
                decisions[0].outcome,
                PendingCountOutcome::Placed { ref module } if module == &ka
            ),
            "{decisions:?}"
        );
        assert_eq!(count_of(&registry, &ka), Some(12));
        // No mapping edge: the witness goes module-level and the count
        // rejects with it.
        registry.note_pending_count(9, CallerId(3), vec![ka.clone()], 4, 160, 170, 160, 0);
        registry.note_bound_witness(CallerId(3), vec![ka.clone()], 160);
        registry.publish();
        let decisions = registry.take_pending_count_decisions();
        assert_eq!(decisions.len(), 1, "{decisions:?}");
        assert!(
            matches!(
                decisions[0].outcome,
                PendingCountOutcome::Rejected {
                    reason: PendingRejection::NoEdge
                }
            ),
            "{decisions:?}"
        );
        assert_eq!(registry.witness_placement().module, 1);
        assert_eq!(count_of(&registry, &ka), Some(12));
    }

    /// M4 (C4 review): a bound row without a mapping edge names its caller
    /// (the caller is identified) and never reads as an unidentified image;
    /// no witness gap publishes a tgid.
    #[test]
    fn a_no_mapping_edge_row_names_its_caller_and_no_gap_carries_a_tgid() {
        let mut registry = registry();
        let a = module_info("/lib/a.so", 11, AdmissionState::Admitted);
        let ka = a.key.clone();
        registry.note_mapping(CallerId(0), 50, a, 100);
        registry.publish();
        registry.note_bound_witness(CallerId(3), vec![ka.clone()], 200);
        registry.publish();
        let id = registry.module_id_for(&ka).unwrap();
        let unbound = registry.module(id).unwrap().unbound_use.clone().unwrap();
        assert_eq!(unbound.reasons.get(NO_MAPPING_EDGE), Some(&1));
        let gaps = registry.gaps();
        assert!(
            gaps.iter().any(
                |gap| gap.subject == WITNESS_WITHOUT_MAPPING && gap.caller == Some(CallerId(3))
            ),
            "{gaps:?}"
        );
        assert!(
            gaps.iter().all(|gap| gap.subject != UNBOUND_USE_SUBJECT),
            "the caller is identified: {gaps:?}"
        );

        registry.note_unbound_witness(vec![ka.clone()], 210, UnboundReason::NoLiveCaller, 0);
        let ghost = ModuleKey::physical(8, 1, 77, Some("sha0077".into()), "/lib/ghost.so");
        registry.note_unbound_witness(vec![ghost], 220, UnboundReason::NoLiveCaller, 0);
        registry.publish();
        assert!(
            registry
                .gaps()
                .iter()
                .any(|gap| gap.subject == UNBOUND_USE_SUBJECT)
        );
        assert!(
            registry.gaps().iter().all(|gap| gap.pid.is_none()),
            "{:?}",
            registry.gaps()
        );
        assert_eq!(registry.witness_placement().unresolved, 1);
    }

    /// C1 (C4 review): the exec-coverage revalidation keeps only live
    /// incarnations admitted before the cutoff whose pin, start time and
    /// exe identity still prove the admitted image; anything unreadable
    /// fails.
    #[test]
    fn revalidation_keeps_only_unchanged_incarnations_admitted_before_the_cutoff() {
        let (source, mut adapter) = adapter();
        for pid in [1, 2, 3, 4, 5, 6] {
            source.spawn(pid, 500 + u64::from(pid));
        }
        let same = adapter.admit(1, AUTHORITY, 100).unwrap();
        let exec_d = adapter.admit(2, AUTHORITY, 100).unwrap();
        let hidden = adapter.admit(3, AUTHORITY, 100).unwrap();
        let blind = adapter.admit(4, AUTHORITY, 100).unwrap();
        let dead = adapter.admit(5, AUTHORITY, 100).unwrap();
        let late = adapter.admit(6, AUTHORITY, 200).unwrap();
        source.exec(2, 200, "/bin/bar");
        source.hide_exe(3);
        source.blind(4);
        source.kill(5);
        let kept = adapter.revalidate_admitted_before(200);
        assert_eq!(kept, HashSet::from([same]));
        for absent in [exec_d, hidden, blind, dead, late] {
            assert!(!kept.contains(&absent));
        }
        // An incarnation retired by the scan lane is never revalidated.
        adapter.reconcile(&BTreeSet::from([1, 2, 3, 4, 6]), &mut |_| AUTHORITY, 250);
        assert!(adapter.record(exec_d).unwrap().retired);
        let kept = adapter.revalidate_admitted_before(300);
        assert!(kept.contains(&same) && kept.contains(&late));
        assert!(!kept.contains(&exec_d), "{kept:?}");
    }

    #[test]
    fn counted_use_stages_absolute_counts_with_pass_resolution_recency() {
        // C7 C4: a bound pair's count is an absolute saturating lower
        // bound; only a strict advance moves the count or last-seen, so
        // recency is never faked by a re-observed count.
        let mut registry = registry();
        let keys = mapped(
            &mut registry,
            CallerId(0),
            &[("/lib/a.so", 11, AdmissionState::Admitted)],
        );
        registry.note_counted_use(CallerId(0), &keys[0], 5, 100, 200, 0);
        registry.publish();
        let edge = edge_of(&registry, CallerId(0), &keys[0]);
        assert_eq!(edge.entry_count, 5);
        assert!(!edge.entry_saturated);
        assert_eq!(edge.entry_first_seen_ns, Some(100));
        assert_eq!(edge.entry_last_seen_ns, Some(200));
        assert_eq!(
            registry.coverage(edge),
            UseCoverage::Counted {
                since_ns: 100,
                lossy: false,
                pid_exit: false
            }
        );
        assert_eq!(registry.entry_observation(edge), EntryObservation::Observed);
        // A strict advance moves the count and last-seen; first-seen is
        // the earliest first record.
        registry.note_counted_use(CallerId(0), &keys[0], 9, 100, 300, 0);
        registry.publish();
        let edge = edge_of(&registry, CallerId(0), &keys[0]);
        assert_eq!(edge.entry_count, 9);
        assert_eq!(edge.entry_first_seen_ns, Some(100));
        assert_eq!(edge.entry_last_seen_ns, Some(300));
        // A stale re-read changes nothing: no regression, no recency.
        registry.note_counted_use(CallerId(0), &keys[0], 7, 100, 400, 0);
        registry.publish();
        let edge = edge_of(&registry, CallerId(0), &keys[0]);
        assert_eq!(edge.entry_count, 9);
        assert_eq!(edge.entry_last_seen_ns, Some(300));
        // An equal count re-observed later is not activity either.
        registry.note_counted_use(CallerId(0), &keys[0], 9, 100, 500, 0);
        registry.publish();
        let edge = edge_of(&registry, CallerId(0), &keys[0]);
        assert_eq!(edge.entry_count, 9);
        assert_eq!(edge.entry_last_seen_ns, Some(300));
    }

    #[test]
    fn thirty_two_first_installs_on_one_edge_yield_one() {
        // G21 (Sol oracle correction): base == 0 dispatches to the maximum
        // install, so 32 first sightings at one unit produce A=1, not 32.
        // Only the first sight sets recency.
        let mut registry = registry();
        let keys = mapped(
            &mut registry,
            CallerId(0),
            &[("/lib/a.so", 11, AdmissionState::Admitted)],
        );
        for pair in 0..32 {
            registry.note_counted_use(CallerId(0), &keys[0], 1, 100, 200 + pair, 0);
        }
        registry.publish();
        let edge = edge_of(&registry, CallerId(0), &keys[0]);
        assert_eq!(edge.entry_count, 1);
        assert_eq!(edge.entry_first_seen_ns, Some(100));
        assert_eq!(edge.entry_last_seen_ns, Some(200));
    }

    #[test]
    fn overlapping_demoted_growth_contributes_one_unit() {
        // G21: demoted growth merges overlapping numeric intervals per
        // (caller, module), so 32 identical (1,2] segments in one
        // publication add one unit, not 32.
        let mut registry = registry();
        let keys = mapped(
            &mut registry,
            CallerId(0),
            &[("/lib/a.so", 11, AdmissionState::Admitted)],
        );
        registry.note_counted_use(CallerId(0), &keys[0], 1, 100, 200, 0);
        registry.publish();
        assert_eq!(edge_of(&registry, CallerId(0), &keys[0]).entry_count, 1);
        for pair in 0..32 {
            registry.note_counted_use(CallerId(0), &keys[0], 1, 300 + pair, 400 + pair, 1);
        }
        registry.publish();
        let edge = edge_of(&registry, CallerId(0), &keys[0]);
        assert_eq!(edge.entry_count, 2);
    }

    #[test]
    fn disjoint_demoted_growth_accumulates() {
        // G21: disjoint segments in one publication (a mid-publish rebase)
        // all accumulate: (1,2] plus (2,3] on an edge at 1 yields 3.
        let mut registry = registry();
        let keys = mapped(
            &mut registry,
            CallerId(0),
            &[("/lib/a.so", 11, AdmissionState::Admitted)],
        );
        registry.note_counted_use(CallerId(0), &keys[0], 1, 100, 200, 0);
        registry.publish();
        registry.note_counted_use(CallerId(0), &keys[0], 1, 300, 400, 1);
        registry.note_counted_use(CallerId(0), &keys[0], 1, 310, 410, 2);
        registry.publish();
        let edge = edge_of(&registry, CallerId(0), &keys[0]);
        assert_eq!(edge.entry_count, 3);
    }

    #[test]
    fn repeated_first_sight_rereads_change_nothing() {
        // G21: equal-or-less re-reads change nothing, even across 32 pairs
        // and repeated publications: no count growth, no recency shift.
        let mut registry = registry();
        let keys = mapped(
            &mut registry,
            CallerId(0),
            &[("/lib/a.so", 11, AdmissionState::Admitted)],
        );
        for pair in 0..32 {
            registry.note_counted_use(CallerId(0), &keys[0], 1, 100, 200 + pair, 0);
        }
        registry.publish();
        for pair in 0..32 {
            registry.note_counted_use(CallerId(0), &keys[0], 1, 100, 500 + pair, 0);
        }
        registry.publish();
        let edge = edge_of(&registry, CallerId(0), &keys[0]);
        assert_eq!(edge.entry_count, 1);
        assert_eq!(edge.entry_last_seen_ns, Some(200));
    }

    #[test]
    fn split_proof_publications_increment_per_proof_bearing_publish() {
        // G21 publication recurrence: 32 terminal proofs (659,660] staged
        // together yield B=1 (overlap). Split across N proof-bearing
        // publications they yield B=N, one unit per publication — never a
        // loose range.
        for (batches, expected) in [(vec![32], 1), (vec![16, 16], 2), (vec![1; 32], 32)] {
            let mut registry = registry();
            let keys = mapped(
                &mut registry,
                CallerId(0),
                &[("/lib/b.so", 12, AdmissionState::Admitted)],
            );
            for batch in batches {
                for _ in 0..batch {
                    registry.note_counted_use(CallerId(0), &keys[0], 1, 900, 910, 659);
                }
                registry.publish();
            }
            let edge = edge_of(&registry, CallerId(0), &keys[0]);
            assert_eq!(edge.entry_count, expected);
        }
    }

    #[test]
    fn counted_use_saturates_at_the_edge_cap() {
        let mut registry = registry();
        let keys = mapped(
            &mut registry,
            CallerId(0),
            &[("/lib/a.so", 11, AdmissionState::Admitted)],
        );
        registry.note_counted_use(CallerId(0), &keys[0], MAX_EDGE_ENTRY_COUNT, 100, 200, 0);
        registry.publish();
        let edge = edge_of(&registry, CallerId(0), &keys[0]);
        assert_eq!(edge.entry_count, MAX_EDGE_ENTRY_COUNT);
        assert!(edge.entry_saturated);
        assert_eq!(edge.entry_last_seen_ns, Some(200));
    }

    #[test]
    fn zero_counted_use_stages_nothing() {
        // Counted needs a count ≥ 1: a bound row that reports zero (only
        // scripted rows do; BPF inserts at one) leaves the edge to its
        // witness.
        let mut registry = registry();
        let keys = mapped(
            &mut registry,
            CallerId(0),
            &[("/lib/a.so", 11, AdmissionState::Admitted)],
        );
        registry.note_witness(CallerId(0), &keys[0], 100);
        registry.note_counted_use(CallerId(0), &keys[0], 0, 100, 200, 0);
        registry.publish();
        let edge = edge_of(&registry, CallerId(0), &keys[0]);
        assert_eq!(edge.entry_count, 0);
        assert_eq!(edge.entry_first_seen_ns, None);
        assert_eq!(edge.entry_last_seen_ns, None);
        assert_eq!(
            registry.coverage(edge),
            UseCoverage::Witnessed { first_ns: 100 }
        );
    }

    #[test]
    fn counted_use_is_history_for_a_retired_caller_but_never_invents_an_edge() {
        // Like a witness (and unlike a live entry delta), a bound row's
        // count stages for a retired caller: the use predates the exit.
        let mut registry = registry();
        let keys = mapped(
            &mut registry,
            CallerId(0),
            &[("/lib/a.so", 11, AdmissionState::Admitted)],
        );
        registry.retire_caller(CallerId(0), "exited".into(), 150);
        registry.note_counted_use(CallerId(0), &keys[0], 4, 100, 140, 0);
        registry.publish();
        let edge = edge_of(&registry, CallerId(0), &keys[0]);
        assert_eq!(edge.entry_count, 4);
        assert_eq!(edge.entry_last_seen_ns, Some(140));
        // Without a mapping edge the count is dropped with one memoized
        // gap, however often the refresh repeats it.
        let missing = ModuleKey::physical(8, 1, 99, Some("sha0099".into()), "/lib/z.so");
        registry.note_counted_use(CallerId(0), &missing, 4, 100, 140, 0);
        registry.publish();
        registry.note_counted_use(CallerId(0), &missing, 6, 100, 150, 0);
        registry.publish();
        assert_eq!(registry.gaps().len(), 1);
        assert_eq!(
            registry.gaps()[0].subject,
            "usage coverage without mapping evidence"
        );
    }

    #[test]
    fn pairs_uncounted_demotes_watches_and_keeps_positives() {
        // C7 C4: once a pair insert fails, absence proves nothing: every
        // ongoing watch reads `uncounted`, positives stand, and a frozen
        // interval stands.
        let mut registry = registry();
        let keys = mapped(
            &mut registry,
            CallerId(0),
            &[
                ("/lib/a.so", 11, AdmissionState::Admitted),
                ("/lib/b.so", 12, AdmissionState::Admitted),
                ("/lib/c.so", 13, AdmissionState::Admitted),
                ("/lib/d.so", 14, AdmissionState::Admitted),
            ],
        );
        registry.note_coverage(
            CallerId(0),
            &keys[0],
            CoverageNote::Watched { since_ns: 100 },
        );
        registry.note_coverage(
            CallerId(0),
            &keys[1],
            CoverageNote::Watched { since_ns: 100 },
        );
        registry.note_witness(CallerId(0), &keys[2], 110);
        registry.note_counted_use(CallerId(0), &keys[3], 5, 100, 140, 0);
        registry.publish();
        let evidence: std::sync::Arc<str> = "CALLER_EVIDENCE[2] PairInsertFailure rose 0->1".into();
        registry.note_pairs_uncounted(evidence.clone(), 140);
        registry.publish();
        for key in &keys[0..2] {
            let watched = edge_of(&registry, CallerId(0), key);
            assert_eq!(
                registry.coverage(watched),
                UseCoverage::Unknown(UnknownReason::Uncounted(evidence.clone())),
                "{key:?}"
            );
        }
        let witnessed = edge_of(&registry, CallerId(0), &keys[2]);
        assert_eq!(
            registry.coverage(witnessed),
            UseCoverage::Witnessed { first_ns: 110 }
        );
        let counted = edge_of(&registry, CallerId(0), &keys[3]);
        assert!(matches!(
            registry.coverage(counted),
            UseCoverage::Counted { .. }
        ));
        assert!(
            registry
                .gaps()
                .iter()
                .any(|gap| gap.subject == "usage coverage pair insert failure"),
            "{:?}",
            registry.gaps()
        );
        assert_eq!(UnknownReason::Uncounted(evidence).code(), "uncounted");
    }

    #[test]
    fn pairs_uncounted_leaves_an_interval_frozen_before_the_evidence() {
        let mut registry = registry();
        let keys = mapped(
            &mut registry,
            CallerId(0),
            &[("/lib/a.so", 11, AdmissionState::Admitted)],
        );
        registry.note_coverage(
            CallerId(0),
            &keys[0],
            CoverageNote::Watched { since_ns: 100 },
        );
        registry.publish();
        registry.note_watch_end("stopping", 120);
        registry.publish();
        registry.note_pairs_uncounted(Arc::from("CALLER_EVIDENCE[2] PairInsertFailure rose"), 140);
        registry.publish();
        let edge = edge_of(&registry, CallerId(0), &keys[0]);
        assert!(
            matches!(
                registry.coverage(edge),
                UseCoverage::WatchedNoUse {
                    until_ns: Some(120),
                    ..
                }
            ),
            "an interval frozen before the evidence stands: {:?}",
            registry.coverage(edge)
        );
    }

    #[test]
    fn uncounted_reason_codes_detail_and_text() {
        let reason = UnknownReason::Uncounted("CALLER_EVIDENCE[2] PairInsertFailure rose".into());
        assert_eq!(reason.code(), "uncounted");
        assert_eq!(
            reason.detail(),
            Some("CALLER_EVIDENCE[2] PairInsertFailure rose")
        );
        assert!(reason.text().starts_with("uncounted"), "{}", reason.text());
    }

    #[test]
    fn settlement_latency_toggle_takes_exactly_one() {
        use super::{
            DIAGNOSTIC_SETTLEMENT_LATENCY_ENV, diagnostic_settlement_latency_by_env_value,
        };
        use std::ffi::OsStr;
        assert_eq!(
            DIAGNOSTIC_SETTLEMENT_LATENCY_ENV,
            "P11SCOPE_DIAGNOSTIC_SETTLEMENT_LATENCY"
        );
        assert!(diagnostic_settlement_latency_by_env_value(Some(
            OsStr::new("1")
        )));
        for other in [
            None,
            Some(OsStr::new("")),
            Some(OsStr::new("0")),
            Some(OsStr::new("true")),
        ] {
            assert!(
                !diagnostic_settlement_latency_by_env_value(other),
                "only exactly 1 enables: {other:?}"
            );
        }
    }

    #[test]
    fn settlement_latency_histogram_percentiles_are_exact_to_1ms() {
        use super::SettlementLatencyHist;
        let mut hist = SettlementLatencyHist::new();
        assert_eq!(hist.summary().samples, 0);
        assert_eq!(hist.summary().p99_ms, None);
        // 100 samples at 0..100 ms (entry 1_000_000_000, now staggered).
        for ms in 0..100u64 {
            hist.record(1_000_000_000, 1_000_000_000 + ms * 1_000_000);
        }
        let summary = hist.summary();
        assert_eq!(summary.samples, 100);
        // rank ceil(0.5*100)=50 -> bucket 49; rank ceil(0.99*100)=99 -> 98.
        assert_eq!(summary.p50_ms, Some(49));
        assert_eq!(summary.p99_ms, Some(98));
        assert_eq!(summary.max_ms, 99);
        assert_eq!(summary.overflow, 0);
        assert_eq!(summary.unknown_ts, 0);
    }

    #[test]
    fn settlement_latency_histogram_overflow_unknown_and_max() {
        use super::SettlementLatencyHist;
        let mut hist = SettlementLatencyHist::new();
        hist.record(1_000, 1_000 + 250_000_000); // 250 ms in-bucket.
        hist.record(1_000, 1_000 + 12_000_000_000); // 12 s overflows.
        hist.record(0, 2_000); // no timestamp: unknown, not a sample.
        hist.record(1_000, 0); // failed clock read: unknown, not a sample.
        let summary = hist.summary();
        assert_eq!(summary.samples, 2);
        assert_eq!(summary.overflow, 1);
        assert_eq!(summary.unknown_ts, 2);
        assert_eq!(summary.max_ms, 12_000);
        // Both ranks land on the only in-bucket sample.
        assert_eq!(summary.p50_ms, Some(250));
        // rank ceil(0.99*2)=2 falls past the buckets: max bounds it.
        assert_eq!(summary.p99_ms, Some(12_000));
    }

    #[test]
    fn settlement_latency_setter_allocates_and_drops() {
        use super::RegistryLimits;
        let mut registry = super::CallerRegistry::new(RegistryLimits::default_limits());
        assert_eq!(registry.settlement_latency_summary(), None);
        registry.set_diagnostic_settlement_latency(true);
        let summary = registry
            .settlement_latency_summary()
            .expect("enabled registry reports");
        assert_eq!(summary.samples, 0);
        registry.set_diagnostic_settlement_latency(false);
        assert_eq!(registry.settlement_latency_summary(), None);
    }
}
