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
/// per shed key, one per unrouted key, the exhaustion condition, one
/// per demoted module) disclose through this same reserve: past a
/// full reserve, named rows become counted suppressions, never
/// silent loss (the INFO row rides its own headroom below).
/// Measured terminal need is ~15 rows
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
        /// summed into the (subject, class) accumulator at apply
        /// time, never one row per stage; the settle disclosure
        /// retains one immutable row per key. `None` files a loss
        /// (refusals); `Some(kind)` files a note (stale interests).
        subject: String,
        total: u64,
        note: Option<NoteKind>,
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
/// across stages. Keyed by (subject, note-kind) so the stale note
/// and the refusal loss never merge, even though both describe shed
/// interests. Accumulates silently; the settle disclosure retains
/// one immutable row per key. Bounded by construction (three
/// subjects).
struct ShedAggregate {
    total: u64,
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
    /// Settled-aggregate accumulators (shed disclosures by
    /// (subject, note-kind), unrouted sheds by (subject, bindings),
    /// the lane-wide exhaustion condition, demoted placements by
    /// (module, subject), the degraded INFO lane): filings, drains,
    /// placements and receipts sum here across the run and the
    /// settle disclosure retains one immutable row per entry.
    /// Nothing retains mid-run, so a published aggregate row is never
    /// rewritten. Bounded by distinct keys (three shed subjects, two
    /// unrouted subjects, one exhaustion condition, few modules, one
    /// lane condition).
    unrouted_aggregates: BTreeMap<(String, usize), UnroutedAggregate>,
    /// Shed-disclosure aggregates by (subject, note-kind): repeated
    /// per-stage filings sum here across the run and the settle
    /// disclosure retains one immutable row per key instead of one
    /// row per stage against `--max-gaps`. Nothing retains mid-run,
    /// so a published aggregate row is never rewritten. Key order
    /// (BTreeMap) keeps the disclosure order deterministic.
    shed_aggregates: BTreeMap<(String, Option<NoteKind>), ShedAggregate>,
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
            shed_aggregates: BTreeMap::new(),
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
    /// accumulator entries awaiting settle disclosure (shed loss
    /// keys, unrouted keys, the exhaustion condition, demoted keys,
    /// the INFO lane). Coverage reads this instead of waiting for
    /// rows, so a mid-run view with known-but-undisclosed loss
    /// reports partial without publishing a mutable gap identity.
    /// Shed note keys never count here: notes are not loss.
    pub(crate) fn pending_aggregate_loss(&self) -> u64 {
        self.shed_aggregates
            .keys()
            .filter(|(_, note)| note.is_none())
            .count() as u64
            + self.unrouted_aggregates.len() as u64
            + u64::from(self.exhaustion_aggregate.is_some())
            + self.demoted_placed_aggregates.len() as u64
            + u64::from(self.info_lane_pending.is_some())
    }

    /// Whether shed note filings await settle disclosure: notes are
    /// not loss, so they never count toward
    /// [`pending_aggregate_loss`](Self::pending_aggregate_loss), but
    /// a note-only run must still stage the disclosure or the note
    /// row would never retain.
    fn shed_notes_pending(&self) -> bool {
        self.shed_aggregates.keys().any(|(_, note)| note.is_some())
    }

    /// Stage the settle disclosure: the ONE emitter for every
    /// aggregated gap (shed, unrouted, exhaustion,
    /// demoted-placement, INFO lane). Applying it drains the
    /// accumulators and retains one immutable row per entry with its
    /// final count. Returns whether anything staged (callers commit
    /// only then; the budgeted retain can still suppress under a
    /// filled reserve, counted like any terminal row); a repeat
    /// finds empty accumulators and stages nothing. A note-only shed
    /// still stages: the note row must retain too.
    pub(crate) fn stage_settled_aggregates(&mut self) -> bool {
        if self.pending_aggregate_loss() == 0 && !self.shed_notes_pending() {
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
    /// subject: stages sharing a (subject, class) key sum into the
    /// accumulator at apply time (nothing retains mid-run), never one
    /// row per stage; the settle disclosure retains one counted row
    /// per key. `None` files the loss row (refusals); `Some(kind)`
    /// files the note row (stale interests). The row keeps repeats 1
    /// (consumers multiply count by repeats, so a summed row must not
    /// count stagings there); the summed total rides the reason.
    pub(crate) fn record_aggregated_shed(
        &mut self,
        subject: String,
        total: u64,
        note: Option<NoteKind>,
    ) {
        self.staged.push(Mutation::RecordAggregatedShed {
            subject,
            total,
            note,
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

    /// THE emitter for every aggregated gap: drains the shed,
    /// unrouted, exhaustion, demoted-placement and INFO-lane
    /// accumulators and retains one immutable row per entry with its
    /// final count, in fixed key order. Rows are terminal (stop-time
    /// reserve); the INFO row keeps the dedicated aggregate
    /// headroom it has always used. Draining makes a repeat
    /// disclosure a silent no-op.
    fn disclose_settled_aggregates(&mut self) {
        for ((subject, note), aggregate) in std::mem::take(&mut self.shed_aggregates) {
            let gap = RegistryGap {
                caller: None,
                module: None,
                pid: None,
                subject: subject.clone(),
                reason: aggregated_shed_reason(&subject, aggregate.total),
                budget: None,
                units: None,
            };
            let class = match note {
                Some(kind) => GapClass::Note(kind),
                None => GapClass::Loss,
            };
            self.push_gap_classified(gap, true, false, class);
        }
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

    /// Sum one stage's shed interests into the (subject, class)
    /// accumulator. Nothing retains mid-run; the settle disclosure
    /// retains one immutable row per key. The row keeps `repeats` 1
    /// (consumers multiply count by repeats, so a summed row must
    /// not count stagings there); the summed total rides the reason.
    /// A suppressed aggregate counts once per (subject, class) at
    /// disclosure, never once per merged filing, in its own counter
    /// (losses in `gaps_suppressed`, notes in `notes_suppressed`).
    fn push_aggregated_shed(&mut self, subject: String, total: u64, note: Option<NoteKind>) {
        let aggregate = self
            .shed_aggregates
            .entry((subject, note))
            .or_insert_with(|| ShedAggregate { total: 0 });
        aggregate.total = aggregate.total.saturating_add(total);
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
            } => self.push_aggregated_shed(subject, total, note),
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
pub(crate) mod tests;
