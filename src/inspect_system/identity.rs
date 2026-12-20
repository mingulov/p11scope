//! SPDX-License-Identifier: GPL-3.0-or-later
//! SPDX-FileCopyrightText: 2026 Denis Mingulov <denis@mingulov.com>
//! split-from: src/inspect_system.rs

use super::*;

#[allow(clippy::too_many_arguments)]
pub(super) fn collect_identity(
    hints: &[PathBuf],
    hooks: &HookRegistry,
    max_scan_pids: Option<usize>,
    policy: AdmissionPolicy,
    identity: bool,
    budget: CaptureWorkBudget,
    tiers: &crate::discovery::scan_pass::MemberTiers,
    manifests: &[PathBuf],
    prior_objects: usize,
    prior_bytes: u64,
    priors: &ScanPriors,
    one_shot: bool,
) -> Result<(Catalog, Option<ExaminedCustody>)> {
    // The shield launch instant: read at the funnel mouth, before any
    // scan read, so a call observed later in the pass cannot prove an
    // absence against this catalog.
    let collection_start_ns = monotonic_ns();
    let mut timings = StageTimings::new();
    // One table for the run: member pins and manifest objects share
    // the same cap, since member pins stay held across members.
    let mut handles = HandleTable::new(crate::fd_budget::MAX_CONCURRENT_LIBRARY_HANDLES);
    // Hold the count manifests' rows before the member scans below
    // can take them: without the reservation a full table would
    // starve the Trusted manifest pins.
    reserve_count_manifest_rows(&mut handles, manifests, &budget);
    let (mut collection, mut custody) = if identity {
        collect_members_identity(
            hints,
            hooks,
            max_scan_pids,
            &mut timings,
            true,
            budget,
            true,
            tiers,
            priors,
            &mut handles,
            one_shot,
        )
    } else {
        (
            collect_members(
                hints,
                hooks,
                max_scan_pids,
                &mut timings,
                budget,
                tiers,
                priors,
                &mut handles,
                one_shot,
            ),
            None,
        )
    };
    let stats = OutcomeStats {
        enumerated: collection.enumerated.len(),
        proc_list_failed: collection.proc_list_failed,
    };
    if decide_system_outcome(stats) == SystemOutcome::HardError {
        return Err(proc_list_system_error(&collection));
    }
    progress!("p11scope: lowering scan-only admission and rendering...");
    let bind_start = monotonic_ns();
    let mut bound = bind_collection(&mut collection);
    timings.span(StageKind::Bind, "assemble", bind_start, monotonic_ns());
    // Stall-detection heartbeat at the phase boundary (no-op unless an
    // inventory collector installed the sink): the read/member bumps
    // cover the I/O phases; this bounds the pure-compute gap so only a
    // true stall waits out the window.
    collection.budget.progress_bump();
    // The confirmation reads run here: after the deep scans, while the
    // aggregate pins (and their fds) are held, before the pure assembly.
    let confirm_start = monotonic_ns();
    // C7 A5: past the shard threshold the confirmation reads are sharded
    // by contiguous pid ranges (and replayed in pid order). Otherwise the
    // serial path runs, with the proof stats on a bounded pool that lives
    // for this confirmation stage only (DR-C1b-3); the shards never nest
    // that pool.
    let shards = shard_count(collection.sweep.len(), shard_threads());
    let (segment_policy, reservations) = if let Some(held) = &mut custody {
        let ready = !held.failed()
            && collection.budget.check_deadline_now().is_none()
            && collection.budget.poll_collection(0);
        let census = if ready {
            let census = SegmentPolicy::try_snapshot(shard_threads(), collection.sweep.len());
            if collection.budget.check_deadline_now().is_some()
                || !collection.budget.poll_collection(0)
            {
                Err(crate::discovery::sweep_attribution::FD_CENSUS_REASON.into())
            } else {
                census
            }
        } else {
            Err(crate::discovery::sweep_attribution::FD_CENSUS_REASON.into())
        };
        let segment_policy =
            identity_confirmation_policy(held, census).map_err(anyhow::Error::msg)?;
        (segment_policy, held.owner.clone())
    } else {
        let policy = SegmentPolicy::snapshot(shard_threads(), collection.sweep.len());
        (policy, ReservationOwner::new(policy))
    };
    let attribute = |pools: ProofPools<'_>| {
        // Single-shot sweeps run no kernel run at all: refused overlay
        // keys prove through the private witness session under the
        // no-route budget (the first-pass window covers them all).
        // Without overlay keys the hook answers plain userspace and no
        // query runs, exactly like the policy path before.
        let mut witness = crate::discovery::overlay_witness::KernelSweepWitness::with_budget(
            crate::discovery::overlay_witness::OVERLAY_SWEEP_WITNESS_QUERIES_PER_PASS_NO_ROUTE,
        );
        attribute_sweep_with(
            &mut collection,
            &bound,
            &bound.aggregate,
            |sweep, unavailable, selected, index, budget| {
                crate::discovery::confirm_shards::attribute_unselected_capture_excluded_with_witness(
                    sweep,
                    unavailable,
                    selected,
                    index,
                    budget,
                    segment_policy,
                    &reservations,
                    shards,
                    &|| OsConfirmIo::with_pools(pools),
                    &bound.aggregate,
                    &mut witness,
                    0,
                    0,
                )
                .0
            },
        )
    };
    let attributed =
        with_confirmation_pools(shards, segment_policy, proof_stat_threads(), attribute);
    timings.span(StageKind::Scan, "confirm", confirm_start, monotonic_ns());
    // Stall-detection heartbeat at the phase boundary (see above).
    collection.budget.progress_bump();
    prepare_count_manifests(
        &mut collection,
        &mut bound,
        manifests,
        prior_objects,
        prior_bytes,
        &mut handles,
        one_shot,
    );
    let assemble_start = monotonic_ns();
    let mut catalog = assemble(
        collection,
        bound,
        attributed,
        policy,
        collector_admission_scope(hints, false),
    );
    timings.span(StageKind::Plan, "assemble", assemble_start, monotonic_ns());
    catalog.stage_timings = timings;
    // A failed clock read stays unmeasured (None): no shield, old
    // absence behavior. Never a silent zero stamp.
    catalog.collection_start_ns = collection_start_ns;
    progress!("p11scope: collector {}", handles.diagnostic_line());
    Ok((catalog, custody))
}

/// The exact post-bind integration branch. A strict refusal closes custody
/// and permits only the bounded immediate fallback on the same owner. It
/// cannot trigger another census or restore batch workers.
pub(super) fn identity_confirmation_policy(
    held: &mut ExaminedCustody,
    census: Result<SegmentPolicy, String>,
) -> Result<SegmentPolicy, String> {
    let strict_policy = census.as_ref().ok().copied();
    if held.reconcile_census(census).is_ok() {
        Ok(strict_policy.expect("successful reconciliation has a complete census"))
    } else {
        // Unknown headroom serializes confirmation to the bounded
        // immediate path, which still consults the overlay witness per
        // pid; a witness-less fallback would refuse every overlay range
        // (run17). Verbose-only and rare: only census failures land
        // here, and default text output stays concise.
        progress!(
            "p11scope: sweep confirmation fell back to serial immediate proving: {}",
            crate::discovery::sweep_attribution::FD_CENSUS_REASON
        );
        let policy = SegmentPolicy::fallback_proving();
        held.owner.reconcile(policy)?;
        Ok(policy)
    }
}

/// Immediate work keeps its FD-free proof pool even when the population
/// selected shards. Parallel batch workers avoid nested range workers.
pub(super) fn with_confirmation_pools<R>(
    shards: usize,
    policy: SegmentPolicy,
    threads: usize,
    body: impl FnOnce(ProofPools<'_>) -> R,
) -> R {
    ProofStatPool::scoped(threads, |pool| {
        body(ProofPools {
            batch: if shards > 1 && policy.workers > 1 {
                None
            } else {
                pool
            },
            immediate: pool,
        })
    })
}

// ---------------------------------------------------------------------------
// D3d: system sweep identity backend selection, sessions and disclosure.
// ---------------------------------------------------------------------------

/// Resolved system sweep identity backend (D3d): the approved
/// `observation.identity.backend` vocabulary.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum IdentityBackend {
    Userspace,
    Kernel,
}

impl IdentityBackend {
    pub(crate) fn label(self) -> &'static str {
        match self {
            Self::Userspace => "userspace",
            Self::Kernel => "kernel",
        }
    }
}

/// Capture-level identity disclosure: the approved `{backend, fallback}`
/// shape. No coverage counters, no PIDs, paths or raw errors: `fallback`
/// is a finite label (or `label: detail` for the fixed target-run-limit
/// detail) or null.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct IdentitySummary {
    pub backend: IdentityBackend,
    pub fallback: Option<String>,
}

impl IdentitySummary {
    pub(crate) fn json(&self) -> serde_json::Value {
        serde_json::json!({
            "backend": self.backend.label(),
            "fallback": self.fallback,
        })
    }
}

/// Finite kernel-selection failure cause (D3d): sanitized, no paths,
/// PIDs, verifier text or probe detail. Verifier rejection stays
/// `load_failed` even when its errno is EACCES; it is never a
/// capability skip.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum IdentityUnavailable {
    NoBtf,
    KernelFixMissing,
    NoTaskIterPidfd,
    NumberingMismatch,
    NumberingUnknown,
    PermissionDenied,
    LoadFailed,
    ProbeFailed,
    /// Lazy session setup refused before opening anything: the FD
    /// headroom cannot cover the setup/probe peak.
    FdHeadroom,
}

impl IdentityUnavailable {
    pub(crate) fn label(self) -> &'static str {
        match self {
            Self::NoBtf => "no_btf",
            Self::KernelFixMissing => "kernel_fix_missing",
            Self::NoTaskIterPidfd => "no_task_iter_pidfd",
            Self::NumberingMismatch => "numbering_mismatch",
            Self::NumberingUnknown => "numbering_unknown",
            Self::PermissionDenied => "permission_denied",
            Self::LoadFailed => "load_failed",
            Self::ProbeFailed => "probe_failed",
            Self::FdHeadroom => "fd_headroom",
        }
    }

    /// The sanitized deny: the label only, never the raw detail.
    pub(crate) fn from_kernel_deny(deny: crate::attach::identity_iter::KernelDeny) -> Self {
        match deny {
            crate::attach::identity_iter::KernelDeny::FixMissing => Self::KernelFixMissing,
            crate::attach::identity_iter::KernelDeny::NoTaskIterPidfd => Self::NoTaskIterPidfd,
            crate::attach::identity_iter::KernelDeny::NoBtf(_) => Self::NoBtf,
        }
    }
}

/// Typed PID-numbering outcome for identity eligibility.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum IdentityNumbering {
    Agree,
    Mismatch,
    Unknown,
}

/// Typed BTF eligibility outcome.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum IdentityBtf {
    Ok,
    FixMissing,
    NoTaskIterPidfd,
    NoBtf,
}

/// Typed injected capability/probe source (D3d): every selection input
/// is a finite enum, never a raw string. Production reads the live host
/// (numbering, BTF, strict load, functional probe); tests inject each
/// arm deterministically without BPF.
pub(crate) trait IdentityChecks: Send {
    fn numbering(&self) -> IdentityNumbering;
    fn btf(&self) -> IdentityBtf;
    /// File-descriptor headroom above the census reserve, for the lazy
    /// session-setup reservation. Production runs the strict census;
    /// the injected test source answers from its canned headroom.
    fn setup_headroom(&self) -> Result<usize, String>;
    /// Full strict-load plus functional-probe validation, returning a
    /// fresh loaded session on success. Production loads BPF; the
    /// injected test source answers from its canned outcome.
    fn create_session(
        &self,
    ) -> Result<crate::discovery::kernel_identity::IdentitySession, IdentityUnavailable>;
}

/// The production capability source: live numbering, live BTF, real
/// strict loads and the real functional probe.
pub(crate) struct LiveIdentityChecks;

impl IdentityChecks for LiveIdentityChecks {
    fn numbering(&self) -> IdentityNumbering {
        let numbering = crate::pidns::numbering();
        if numbering.agrees() {
            return IdentityNumbering::Agree;
        }
        match (&numbering.observer, &numbering.proc_view) {
            (crate::pidns::ObserverPidNs::Unknown(_), _)
            | (_, crate::pidns::ProcView::Unserved(_)) => IdentityNumbering::Unknown,
            _ => IdentityNumbering::Mismatch,
        }
    }

    fn btf(&self) -> IdentityBtf {
        match crate::attach::identity_iter::ensure_kernel_identity_btf() {
            Ok(_) => IdentityBtf::Ok,
            Err(crate::attach::identity_iter::KernelDeny::FixMissing) => IdentityBtf::FixMissing,
            Err(crate::attach::identity_iter::KernelDeny::NoTaskIterPidfd) => {
                IdentityBtf::NoTaskIterPidfd
            }
            Err(crate::attach::identity_iter::KernelDeny::NoBtf(_)) => IdentityBtf::NoBtf,
        }
    }

    fn setup_headroom(&self) -> Result<usize, String> {
        SegmentPolicy::try_snapshot(0, 0).map(|policy| policy.headroom)
    }

    fn create_session(
        &self,
    ) -> Result<crate::discovery::kernel_identity::IdentitySession, IdentityUnavailable> {
        live_create_session()
    }
}

/// Whether a strict-load failure without a verifier log is a permission
/// refusal (EPERM/EACCES on the BPF syscalls) rather than a verifier or
/// object failure. Any non-empty verifier log means verifier rejection
/// (`load_failed`), even when its errno is EACCES.
pub(crate) fn load_error_is_permission(error: &crate::attach::identity_iter::LoadError) -> bool {
    use std::error::Error as _;
    if crate::attach::identity_iter::verifier_log_of(error).is_some_and(|log| !log.is_empty()) {
        return false;
    }
    let mut source: Option<&(dyn std::error::Error + 'static)> = error.source();
    while let Some(error) = source {
        if let Some(io) = error.downcast_ref::<std::io::Error>()
            && matches!(io.raw_os_error(), Some(libc::EPERM) | Some(libc::EACCES))
        {
            return true;
        }
        source = error.source();
    }
    false
}

pub(super) fn map_live_load_error(
    error: crate::attach::identity_iter::LoadError,
) -> IdentityUnavailable {
    if load_error_is_permission(&error) {
        IdentityUnavailable::PermissionDenied
    } else {
        IdentityUnavailable::LoadFailed
    }
}

/// Production session creation: BTF parse, full probe-and-load, with a
/// follow-up strict load only to distinguish a permission refusal from
/// a verifier/object failure when the session load fails.
/// A minimal RAII probe directory (std only: `tempfile` is a
/// dev-dependency): unique per call, removed on drop. Exclusive by
/// construction: atomic 0700 creation (never adopt a pre-existing
/// path), an owned-uid check, and cleanup restricted to the created
/// directory's identity (device + inode).
pub(crate) struct ProbeDir {
    pub(super) path: std::path::PathBuf,
    pub(super) uid: u32,
    pub(super) dev: libc::dev_t,
    pub(super) ino: libc::ino_t,
    /// The verified directory fd, held for the value's whole life so
    /// `Drop` unlinks the known fixture names through it (never the
    /// path): a post-check replacement is unreachable by fd.
    pub(super) dirfd: std::os::fd::OwnedFd,
}

impl ProbeDir {
    /// A fresh unpredictable 0700 probe dir, named `{prefix}-…`, under
    /// the first exec-capable root: the temp dir, else `/var/tmp`. The
    /// probe child maps its fixtures `PROT_EXEC`, so a noexec root (a
    /// kind node mounts /tmp noexec) is unusable; a root that fails to
    /// create or to exec-map is dropped and the next is tried. The
    /// prefix is one plain segment: anything that could escape the
    /// root fails closed instead of joining.
    pub(crate) fn create(prefix: &str) -> Result<Self, IdentityUnavailable> {
        if prefix.is_empty() || prefix.contains('/') || prefix.contains('\0') {
            return Err(IdentityUnavailable::ProbeFailed);
        }
        static COUNTER: std::sync::atomic::AtomicU64 = std::sync::atomic::AtomicU64::new(0);
        let temp = std::env::temp_dir();
        let fallback = std::path::PathBuf::from("/var/tmp");
        let mut roots = vec![temp];
        if roots[0] != fallback {
            roots.push(fallback);
        }
        for root in roots.iter() {
            let id = COUNTER.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
            // Unpredictable as well as unique: a local squatter cannot
            // precreate the probe path of a privileged run.
            let seed = std::collections::hash_map::RandomState::new();
            let random = {
                use std::hash::{BuildHasher as _, Hash as _, Hasher as _};
                let mut hasher = seed.build_hasher();
                std::process::id().hash(&mut hasher);
                id.hash(&mut hasher);
                hasher.finish()
            };
            let path = root.join(format!(
                "{prefix}-{pid}-{id}-{random:016x}",
                pid = std::process::id()
            ));
            let dir = match Self::create_at(&path) {
                Ok(dir) => dir,
                Err(_) => continue,
            };
            if dir.supports_exec_map() {
                // CLI-1: informational notes stay silent by default; the
                // `-v` lane resurfaces this fallback ("probe dir fell back
                // to {root} ({temp} is not exec-capable)") in verbose
                // output. A failed fallback still errors below.
                return Ok(dir);
            }
            // Not exec-capable: dropping removes the empty just-created
            // dir (the check unlinked its test file first), then the
            // next root is tried.
        }
        Err(IdentityUnavailable::ProbeFailed)
    }

    /// Whether a fresh file in this dir maps `PROT_EXEC` (the probe
    /// child's fixture shape). False on any failure; the test file is
    /// unlinked on every path so the dir stays empty for `Drop`.
    pub(super) fn supports_exec_map(&self) -> bool {
        use std::os::fd::{AsRawFd as _, FromRawFd as _};
        let name = c"probe-exec-check";
        // SAFETY: `openat` under the held verified directory fd;
        // `O_EXCL` fails on any pre-existing name instead of opening it.
        let raw = unsafe {
            libc::openat(
                self.dirfd.as_raw_fd(),
                name.as_ptr(),
                libc::O_RDWR | libc::O_CREAT | libc::O_EXCL | libc::O_NOFOLLOW | libc::O_CLOEXEC,
                0o600,
            )
        };
        if raw < 0 {
            return false;
        }
        // SAFETY: the successful `openat` returned a new owned fd.
        let file = unsafe { std::os::fd::OwnedFd::from_raw_fd(raw) };
        // SAFETY: `ftruncate` on a live fd with a plain length.
        let mut ok = unsafe { libc::ftruncate(file.as_raw_fd(), 4096) } == 0;
        if ok {
            // SAFETY: private executable mapping of the 4096-byte file
            // just created; unmapped below.
            let addr = unsafe {
                libc::mmap(
                    std::ptr::null_mut(),
                    4096,
                    libc::PROT_READ | libc::PROT_EXEC,
                    libc::MAP_PRIVATE,
                    file.as_raw_fd(),
                    0,
                )
            };
            ok = addr != libc::MAP_FAILED;
            if ok {
                // SAFETY: the successful `mmap` above returned this range.
                ok = unsafe { libc::munmap(addr, 4096) } == 0;
            }
        }
        drop(file);
        // SAFETY: `unlinkat` of the static name on the live held dirfd;
        // flags 0 never unlinks directories.
        unsafe {
            libc::unlinkat(self.dirfd.as_raw_fd(), name.as_ptr(), 0);
        }
        ok
    }

    pub(crate) fn path(&self) -> &std::path::Path {
        &self.path
    }

    pub(super) fn create_at(path: &std::path::Path) -> Result<Self, IdentityUnavailable> {
        use std::os::fd::{AsRawFd as _, FromRawFd as _};
        use std::os::unix::ffi::OsStrExt as _;
        let cpath = std::ffi::CString::new(path.as_os_str().as_bytes())
            .map_err(|_| IdentityUnavailable::ProbeFailed)?;
        // SAFETY: `mkdir` of a NUL-terminated path. Atomic: any
        // pre-existing name (dir, file or symlink) fails instead of
        // being adopted.
        if unsafe { libc::mkdir(cpath.as_ptr(), 0o700) } != 0 {
            return Err(IdentityUnavailable::ProbeFailed);
        }
        // Pin the fresh directory before verifying it: every check and
        // the mode fix below run against the open fd, never the path.
        // SAFETY: `open` of a NUL-terminated path; `O_NOFOLLOW` refuses
        // a swapped-in symlink instead of following it.
        let raw = unsafe {
            libc::open(
                cpath.as_ptr(),
                libc::O_RDONLY | libc::O_DIRECTORY | libc::O_NOFOLLOW | libc::O_CLOEXEC,
            )
        };
        if raw < 0 {
            // Best-effort cleanup of the directory mkdir just made.
            // `rmdir` removes empty dirs only, so a swapped-in foreign
            // path loses at most an empty dir — never contents.
            unsafe {
                libc::rmdir(cpath.as_ptr());
            }
            return Err(IdentityUnavailable::ProbeFailed);
        }
        // SAFETY: the successful `open` returned a new owned fd.
        let dirfd = unsafe { std::os::fd::OwnedFd::from_raw_fd(raw) };
        // SAFETY: `fstat` on a live fd with a writable out-param.
        let mut stat = std::mem::MaybeUninit::<libc::stat>::uninit();
        if unsafe { libc::fstat(dirfd.as_raw_fd(), stat.as_mut_ptr()) } != 0 {
            drop(dirfd);
            // Best-effort cleanup of the directory mkdir just made.
            // `rmdir` removes empty dirs only, so a swapped-in foreign
            // path loses at most an empty dir — never contents.
            unsafe {
                libc::rmdir(cpath.as_ptr());
            }
            return Err(IdentityUnavailable::ProbeFailed);
        }
        // SAFETY: the successful `fstat` initialized `stat`.
        let stat = unsafe { stat.assume_init() };
        // SAFETY: `geteuid` takes no arguments and always succeeds.
        let uid = unsafe { libc::geteuid() };
        let owned = stat.st_mode & libc::S_IFMT == libc::S_IFDIR && stat.st_uid == uid;
        if !owned {
            drop(dirfd);
            // Best-effort cleanup of the directory mkdir just made.
            // `rmdir` removes empty dirs only, so a swapped-in foreign
            // path loses at most an empty dir — never contents.
            unsafe {
                libc::rmdir(cpath.as_ptr());
            }
            return Err(IdentityUnavailable::ProbeFailed);
        }
        // Only the verified-owned fd is modified: the mkdir mode honors
        // umask, so enforce 0700 exactly here.
        if unsafe { libc::fchmod(dirfd.as_raw_fd(), 0o700) } != 0 {
            drop(dirfd);
            // Best-effort cleanup of the directory mkdir just made.
            // `rmdir` removes empty dirs only, so a swapped-in foreign
            // path loses at most an empty dir — never contents.
            unsafe {
                libc::rmdir(cpath.as_ptr());
            }
            return Err(IdentityUnavailable::ProbeFailed);
        }
        let (dev, ino) = (stat.st_dev, stat.st_ino);
        Ok(Self {
            path: path.to_path_buf(),
            uid,
            dev,
            ino,
            dirfd,
        })
    }

    /// Whether `path` is still the directory this value created: the
    /// same device/inode directory owned by the creation uid (a
    /// swapped-in symlink, replacement dir, or foreign path is never
    /// ours).
    pub(super) fn owns(
        path: &std::path::Path,
        uid: u32,
        dev: libc::dev_t,
        ino: libc::ino_t,
    ) -> bool {
        use std::os::unix::ffi::OsStrExt as _;
        let Ok(cpath) = std::ffi::CString::new(path.as_os_str().as_bytes()) else {
            return false;
        };
        let mut stat = std::mem::MaybeUninit::<libc::stat>::uninit();
        // SAFETY: `lstat` as in `create_at`.
        if unsafe { libc::lstat(cpath.as_ptr(), stat.as_mut_ptr()) } != 0 {
            return false;
        }
        // SAFETY: the successful `lstat` initialized `stat`.
        let stat = unsafe { stat.assume_init() };
        stat.st_mode & libc::S_IFMT == libc::S_IFDIR
            && stat.st_uid == uid
            && stat.st_dev == dev
            && stat.st_ino == ino
    }
}

impl Drop for ProbeDir {
    fn drop(&mut self) {
        use std::os::fd::AsRawFd as _;
        if !Self::owns(&self.path, self.uid, self.dev, self.ino) {
            return;
        }
        // Bounded cleanup, not a recursive delete: only the four
        // fixture names the probe writes are unlinked, through the
        // held directory fd (never the path), so a replacement
        // swapped in after the check above loses nothing — its
        // unknown names are never touched, and the fd still points
        // at the created directory. Per-name errors are ignored: a
        // partial probe write leaves only a subset behind. The final
        // `rmdir` removes empty dirs only, so a swapped-in non-empty
        // dir survives with its contents intact; worst case a
        // swapped-in EMPTY dir is removed.
        for name in [c"probe-a", c"probe-b", c"probe-a-link", c"probe-a-copy"] {
            // SAFETY: `unlinkat` of a static NUL-terminated name on
            // the live held dirfd; flags 0 never unlinks directories.
            unsafe {
                libc::unlinkat(self.dirfd.as_raw_fd(), name.as_ptr(), 0);
            }
        }
        let _ = std::fs::remove_dir(&self.path);
    }
}

pub(super) fn live_create_session()
-> Result<crate::discovery::kernel_identity::IdentitySession, IdentityUnavailable> {
    crate::attach::identity_iter::ensure_kernel_identity_btf()
        .map_err(IdentityUnavailable::from_kernel_deny)?;
    let parsed = aya::Btf::from_sys_fs().map_err(|_| IdentityUnavailable::NoBtf)?;
    let dir = ProbeDir::create("p11scope-identity-probe")?;
    match crate::discovery::kernel_identity::IdentitySession::probe_and_load(&parsed, &dir.path) {
        Ok(session) => Ok(session),
        Err("identity functional probe failed") => Err(IdentityUnavailable::ProbeFailed),
        Err(_) => {
            // The session load failed: distinguish permission from
            // verifier/object with one follow-up strict load carrying
            // the full error. A now-successful load means the session
            // failure was transient, still `load_failed`.
            match crate::attach::identity_iter::load_identity_object_strict(&parsed) {
                Ok(_) => Err(IdentityUnavailable::LoadFailed),
                Err(error) => Err(map_live_load_error(error)),
            }
        }
    }
}

/// Forced-kernel preflight (D3d): numbering, BTF, strict load and
/// functional probe, before capture or any sink exists. `Ok` returns the
/// fresh production session; the capture owns it and installs every proof
/// pass on it, so the eligibility probe runs once per capture.
pub(crate) fn preflight_forced_kernel(
    checks: &dyn IdentityChecks,
) -> Result<crate::discovery::kernel_identity::IdentitySession, IdentityUnavailable> {
    match checks.numbering() {
        IdentityNumbering::Agree => {}
        IdentityNumbering::Mismatch => return Err(IdentityUnavailable::NumberingMismatch),
        IdentityNumbering::Unknown => return Err(IdentityUnavailable::NumberingUnknown),
    }
    match checks.btf() {
        IdentityBtf::Ok => {}
        IdentityBtf::FixMissing => return Err(IdentityUnavailable::KernelFixMissing),
        IdentityBtf::NoTaskIterPidfd => return Err(IdentityUnavailable::NoTaskIterPidfd),
        IdentityBtf::NoBtf => return Err(IdentityUnavailable::NoBtf),
    }
    checks.create_session()
}

/// The forced-kernel refusal line: `--identity-backend kernel: kernel
/// identity is unavailable: <reason>`.
pub(crate) fn forced_kernel_refusal(reason: IdentityUnavailable) -> String {
    format!(
        "--identity-backend kernel: kernel identity is unavailable: {}",
        reason.label()
    )
}

/// Capture-owned identity state (D3d): selection, resolved backend, first
/// finite fallback, cost threshold, the injected checks, and the one
/// capture-owned kernel session. All fields are `Send`: each collection job
/// takes the session for its pass and returns it afterwards, so session
/// lifetime (loaded capability, generation, sticky status and counters)
/// survives across passes while pass lifetime (held files, arenas, scope,
/// pins, records) stays per-pass. No cross-pass identity cache beyond the
/// session itself: every pass installs fresh anchors under a fresh
/// generation.
pub(crate) struct IdentityRunShared {
    pub(super) selection: crate::cli::IdentityBackendSelection,
    pub(super) backend: IdentityBackend,
    pub(super) fallback: Option<String>,
    pub(super) threshold: Option<usize>,
    pub(super) auto_ineligible: bool,
    pub(super) loaded: bool,
    pub(super) session_failed: bool,
    pub(super) next_generation: u64,
    pub(super) session: Option<crate::discovery::kernel_identity::IdentitySession>,
    pub(super) checks: Box<dyn IdentityChecks>,
    pub(super) sweep_witness_rotation: u64,
    pub(super) sweep_witness_denominator: usize,
}

pub(crate) type IdentityShared = std::sync::Arc<std::sync::Mutex<IdentityRunShared>>;

/// The subject of the scope gap a run stages when output cannot read the
/// identity summary: a collection worker that had not returned still held
/// the shared state, so the report omits the summary instead of waiting on
/// the lock.
pub(crate) const IDENTITY_SUMMARY_UNAVAILABLE_SUBJECT: &str = "identity summary unavailable";

/// The summary-unavailable gap reason. Deterministic (no wall times) so
/// twins pin it exactly.
pub(crate) fn identity_summary_unavailable_reason() -> String {
    "the identity state was still held by a collection worker that had not \
     returned, so the identity summary is omitted"
        .to_string()
}

// The capture-owned session crosses to the collection worker inside the
// shared handle: the whole state (including the loaded BPF object) is Send.
pub(super) fn _identity_shared_is_send() {
    fn assert_send<T: Send>() {}
    assert_send::<IdentityShared>();
}

impl IdentityRunShared {
    /// New capture state. Forced kernel must have passed
    /// [`preflight_forced_kernel`] before sinks exist; auto starts
    /// unresolved (userspace until its first proof selects kernel).
    pub(crate) fn new(
        selection: crate::cli::IdentityBackendSelection,
        checks: Box<dyn IdentityChecks>,
    ) -> Self {
        let (backend, threshold) = match selection {
            crate::cli::IdentityBackendSelection::Userspace => (IdentityBackend::Userspace, None),
            crate::cli::IdentityBackendSelection::Kernel => (IdentityBackend::Kernel, None),
            crate::cli::IdentityBackendSelection::Auto => (
                IdentityBackend::Userspace,
                Some(crate::discovery::kernel_identity::AUTO_KERNEL_PROOF_PID_THRESHOLD),
            ),
        };
        Self {
            selection,
            backend,
            fallback: None,
            threshold,
            auto_ineligible: false,
            loaded: false,
            session_failed: false,
            next_generation: 1,
            session: None,
            checks,
            sweep_witness_rotation: 0,
            sweep_witness_denominator: 0,
        }
    }

    /// New capture state preloaded with the forced-kernel preflight session:
    /// the one eligibility probe already ran before sinks existed, so proof
    /// passes install on it without a second load.
    pub(crate) fn new_with_session(
        selection: crate::cli::IdentityBackendSelection,
        checks: Box<dyn IdentityChecks>,
        session: crate::discovery::kernel_identity::IdentitySession,
    ) -> Self {
        let mut shared = Self::new(selection, checks);
        shared.session = Some(session);
        shared
    }

    /// This pass's witness window over refused candidates: the
    /// start offset plus the previous pass's refused count (the
    /// modulo; 0 bootstraps to an order window on the first pass).
    pub(super) fn witness_window(&self) -> (u64, usize) {
        (self.sweep_witness_rotation, self.sweep_witness_denominator)
    }

    /// The witness window for tests (privileged cells assert rotation).
    #[cfg(test)]
    pub(crate) fn witness_window_for_test(&self) -> (u64, usize) {
        self.witness_window()
    }

    /// Advance the witness window by this pass's spent queries, and
    /// record this pass's refused count as the next denominator
    /// (`None` when no witness scan ran, or a zero refused count, keeps
    /// the previous denominator: a pass that counts no candidates spends
    /// no queries, so the next pass continues past the spent queries
    /// instead of rebootstrapping; 0 spent leaves the start alone, so
    /// the next pass restarts from the same offset instead of skipping a
    /// candidate it never proved).
    pub(super) fn advance_witness_rotation(&mut self, spent: u32, refused: Option<usize>) {
        self.sweep_witness_rotation = self.sweep_witness_rotation.wrapping_add(u64::from(spent));
        if let Some(refused) = refused.filter(|refused| *refused > 0) {
            self.sweep_witness_denominator = refused;
        }
    }

    #[cfg(test)]
    pub(crate) fn with_threshold(
        selection: crate::cli::IdentityBackendSelection,
        threshold: Option<usize>,
        checks: Box<dyn IdentityChecks>,
    ) -> Self {
        let mut shared = Self::new(selection, checks);
        shared.threshold = threshold;
        shared
    }

    pub(crate) fn summary(&self) -> IdentitySummary {
        IdentitySummary {
            backend: self.backend,
            fallback: self.fallback.clone(),
        }
    }

    #[cfg(test)]
    pub(crate) fn loaded(&self) -> bool {
        self.loaded
    }

    pub(super) fn note_fallback(&mut self, reason: &str) {
        if self.fallback.is_none() {
            self.fallback = Some(reason.to_string());
        }
    }

    pub(super) fn note_selection_fallback(&mut self, reason: IdentityUnavailable) {
        self.note_fallback(reason.label());
    }
}

/// The finite runtime-fallback rendering: `label` alone, or
/// `label: detail` for the fixed target-run-limit detail.
pub(super) fn runtime_fallback_label(
    reason: crate::discovery::kernel_identity::KernelFallbackReason,
) -> String {
    match reason.detail() {
        Some(detail) => format!("{}: {detail}", reason.label()),
        None => reason.label().to_string(),
    }
}

/// Observes batch-level userspace fallback inside kernel attribution:
/// delegates every batch to the kernel proof and records the first
/// finite fallback reason. Per-request `None` answers inside an
/// otherwise-kernel batch (unvisited/demoted/ineligible) stay in the
/// session ledger; this wrapper sees batch decisions only.
pub(super) struct FallbackObservingProof<'a, P> {
    pub(super) inner: &'a mut P,
    pub(super) first_fallback:
        std::cell::Cell<Option<crate::discovery::kernel_identity::KernelFallbackReason>>,
}

impl<P> FallbackObservingProof<'_, P> {
    pub(super) fn observed(
        &self,
    ) -> Option<crate::discovery::kernel_identity::KernelFallbackReason> {
        self.first_fallback.get()
    }
}

impl<P: crate::discovery::confirm_shards::SegmentProof>
    crate::discovery::confirm_shards::SegmentProof for FallbackObservingProof<'_, P>
{
    fn prove<'r>(
        &'r mut self,
        batch: &crate::discovery::confirm_shards::AcceptedBatch<'_>,
        budget: &mut CaptureWorkBudget,
        resources: &IoResources,
    ) -> crate::discovery::kernel_identity::ProofDecision<'r> {
        let decision = self.inner.prove(batch, budget, resources);
        let fallback = match &decision {
            crate::discovery::kernel_identity::ProofDecision::Userspace(reason)
            | crate::discovery::kernel_identity::ProofDecision::UserspaceExceptOverlay {
                reason,
                ..
            } => Some(crate::discovery::kernel_identity::KernelFallbackReason::from(*reason)),
            crate::discovery::kernel_identity::ProofDecision::Kernel(_) => None,
        };
        if let Some(reason) = fallback
            && self.first_fallback.get().is_none()
        {
            self.first_fallback.set(Some(reason));
        }
        decision
    }
}

/// Collect `--system` for inventory with D3d identity selection: custody
/// plus userspace or kernel sweep proof per the capture-owned shared
/// state, assembled under the Inventory policy. `inspect --system`
/// keeps using [`collect`] (single-shot sweep overlays prove through
/// the private witness; frozen output otherwise).
/// `prior_objects` / `prior_bytes` are already-retained capture-level
/// pins, charged against the shared manifest+pre-arm budget (packet 6.13
/// round-3, finding 3).
#[allow(clippy::too_many_arguments)]
pub(crate) fn collect_system_with_identity(
    hints: &[PathBuf],
    hooks: &HookRegistry,
    max_scan_pids: Option<usize>,
    policy: AdmissionPolicy,
    shared: IdentityShared,
    mut budget: CaptureWorkBudget,
    tiers: &crate::discovery::scan_pass::MemberTiers,
    manifests: &[PathBuf],
    prior_objects: usize,
    prior_bytes: u64,
    priors: &ScanPriors,
) -> Result<Catalog> {
    // The shield launch instant (see collect_identity).
    let collection_start_ns = monotonic_ns();
    if !matches!(policy, AdmissionPolicy::Inventory(_)) {
        return Err(anyhow::anyhow!(
            "physical identity collection requires inventory policy"
        ));
    }
    // The selection is fixed for the capture, so one read serves both the
    // custody cap below and the proof-index skip after the bind.
    let selection = shared
        .lock()
        .unwrap_or_else(|poison| poison.into_inner())
        .selection;
    // Explicit userspace loads no BPF: the deep-scan witness stays off
    // for every member scan below.
    if matches!(selection, crate::cli::IdentityBackendSelection::Userspace) {
        budget.set_explicit_userspace();
    }
    let mut timings = StageTimings::new();
    // One table for the run: member pins and manifest objects share
    // the same cap, since member pins stay held across members.
    let mut handles = HandleTable::new(crate::fd_budget::MAX_CONCURRENT_LIBRARY_HANDLES);
    // Hold the count manifests' rows before the member scans below
    // can take them: without the reservation a full table would
    // starve the Trusted manifest pins.
    reserve_count_manifest_rows(&mut handles, manifests, &budget);
    let (mut collection, mut custody) = collect_members_identity(
        hints,
        hooks,
        max_scan_pids,
        &mut timings,
        true,
        budget,
        identity_takes_anchors(selection),
        tiers,
        priors,
        &mut handles,
        false,
    );
    let stats = OutcomeStats {
        enumerated: collection.enumerated.len(),
        proc_list_failed: collection.proc_list_failed,
    };
    if decide_system_outcome(stats) == SystemOutcome::HardError {
        return Err(proc_list_system_error(&collection));
    }
    progress!("p11scope: lowering scan-only admission and rendering...");
    let bind_start = monotonic_ns();
    let mut bound = bind_collection(&mut collection);
    timings.span(StageKind::Bind, "assemble", bind_start, monotonic_ns());
    // Stall-detection heartbeat at the phase boundary (see above).
    collection.budget.progress_bump();
    let confirm_start = monotonic_ns();
    // Per-pass kernel decision under the capture lock: userspace never
    // loads; auto without proof never loads; otherwise cheap checks
    // first, then at most one session attempt for this pass. Lazy
    // session init runs BEFORE the census: the setup peak is reserved
    // inside the takeout, and the census below counts the retained
    // session handles before the one-shot reconcile adopts the
    // allowance. Session FDs are unleased but counted, and no segment
    // worker or pin is live yet, so the reconcile boundary stays
    // quiescent.
    // Explicit userspace never attempts kernel, so its decision needs no
    // proof plan: skip the index build entirely (perf). The decide path
    // stays correct because userspace decides `Userspace` for either
    // `has_proof` value (see `d3d_userspace_selection_never_loads_or_probes`).
    let explicit_userspace = matches!(selection, crate::cli::IdentityBackendSelection::Userspace);
    let has_proof = if explicit_userspace {
        false
    } else {
        sweep_has_proof_plan(&collection, &bound)
    };
    let attempt = decide_pass_attempt(&shared, has_proof);
    let takeout = match &attempt {
        PassAttempt::Kernel { .. } => take_session_for_pass(&shared),
        PassAttempt::Userspace => None,
    };
    // The session takeout returned (it may have built the BPF session):
    // heartbeat so a slow-but-completing setup never looks stalled.
    collection.budget.progress_bump();
    let shards = shard_count(collection.sweep.len(), shard_threads());
    let held = custody.as_mut().expect("identity scan owns custody");
    let ready = !held.failed()
        && collection.budget.check_deadline_now().is_none()
        && collection.budget.poll_collection(0);
    let census = if ready {
        let census = SegmentPolicy::try_snapshot(shard_threads(), collection.sweep.len());
        if collection.budget.check_deadline_now().is_some() || !collection.budget.poll_collection(0)
        {
            Err(crate::discovery::sweep_attribution::FD_CENSUS_REASON.into())
        } else {
            census
        }
    } else {
        Err(crate::discovery::sweep_attribution::FD_CENSUS_REASON.into())
    };
    let segment_policy = identity_confirmation_policy(held, census).map_err(anyhow::Error::msg)?;
    let reservations = held.owner.clone();
    // No-route userspace passes prove their refused overlay keys through
    // the private witness session under the no-route budget — the only
    // prover where no kernel run exists — rotating past them exactly
    // like the kernel-pass window.
    let witness_userspace = no_route_userspace_witness(explicit_userspace, has_proof, &attempt);
    let (window_start, window_denominator) = if witness_userspace {
        let shared = shared.lock().unwrap_or_else(|poison| poison.into_inner());
        shared.witness_window()
    } else {
        (0, 0)
    };
    let mut witness_window: (u32, Option<usize>) = (0, None);
    let attributed = with_confirmation_pools(
        shards,
        segment_policy,
        proof_stat_threads(),
        |pools| match attempt {
            PassAttempt::Userspace if witness_userspace => attribute_sweep_with(
                &mut collection,
                &bound,
                &bound.aggregate,
                |sweep, unavailable, selected, index, budget| {
                    let mut witness =
                        crate::discovery::overlay_witness::KernelSweepWitness::with_budget(
                            crate::discovery::overlay_witness::OVERLAY_SWEEP_WITNESS_QUERIES_PER_PASS_NO_ROUTE,
                        );
                    let (out, refused) =
                        crate::discovery::confirm_shards::attribute_unselected_capture_excluded_with_witness(
                            sweep,
                            unavailable,
                            selected,
                            index,
                            budget,
                            segment_policy,
                            &reservations,
                            shards,
                            &|| OsConfirmIo::with_pools(pools),
                            &bound.aggregate,
                            &mut witness,
                            window_start,
                            window_denominator,
                        );
                    witness_window = (witness.used(), Some(refused));
                    out
                },
            ),
            PassAttempt::Userspace => attribute_sweep_with(
                &mut collection,
                &bound,
                &bound.aggregate,
                |sweep, unavailable, selected, index, budget| {
                    crate::discovery::confirm_shards::attribute_unselected_with_policy(
                        sweep,
                        unavailable,
                        selected,
                        index,
                        budget,
                        segment_policy,
                        &reservations,
                        shards,
                        &|| OsConfirmIo::with_pools(pools),
                    )
                },
            ),
            PassAttempt::Kernel { threshold } => attribute_pass_with_kernel(
                &shared,
                takeout,
                &mut collection,
                &bound,
                custody.take().expect("identity scan owns custody"),
                segment_policy,
                &reservations,
                shards,
                pools,
                threshold,
            ),
        },
    );
    if witness_userspace {
        let (spent, refused) = witness_window;
        let mut shared = shared.lock().unwrap_or_else(|poison| poison.into_inner());
        shared.advance_witness_rotation(spent, refused);
    }
    timings.span(StageKind::Scan, "confirm", confirm_start, monotonic_ns());
    // Stall-detection heartbeat at the phase boundary (see above).
    collection.budget.progress_bump();
    prepare_count_manifests(
        &mut collection,
        &mut bound,
        manifests,
        prior_objects,
        prior_bytes,
        &mut handles,
        false,
    );
    let assemble_start = monotonic_ns();
    let mut catalog = assemble(
        collection,
        bound,
        attributed,
        policy,
        collector_admission_scope(hints, false),
    );
    timings.span(StageKind::Plan, "assemble", assemble_start, monotonic_ns());
    catalog.stage_timings = timings;
    // A failed clock read stays unmeasured (None): no shield, old
    // absence behavior. Never a silent zero stamp.
    catalog.collection_start_ns = collection_start_ns;
    progress!("p11scope: collector {}", handles.diagnostic_line());
    Ok(catalog)
}

/// What this pass's attribution may attempt.
pub(super) enum PassAttempt {
    Userspace,
    Kernel { threshold: Option<usize> },
}

/// Decide under the capture lock whether this pass attempts kernel
/// proof. Cheap checks (numbering/BTF) run here for auto's first
/// proof; session loads happen after the lock is dropped. No-request
/// passes add zero: they neither load nor record fallback.
pub(super) fn decide_pass_attempt(shared: &IdentityShared, has_proof: bool) -> PassAttempt {
    let mut shared = shared.lock().unwrap_or_else(|poison| poison.into_inner());
    match shared.selection {
        crate::cli::IdentityBackendSelection::Userspace => PassAttempt::Userspace,
        crate::cli::IdentityBackendSelection::Kernel if !has_proof => PassAttempt::Userspace,
        crate::cli::IdentityBackendSelection::Kernel => PassAttempt::Kernel { threshold: None },
        crate::cli::IdentityBackendSelection::Auto if !has_proof => PassAttempt::Userspace,
        crate::cli::IdentityBackendSelection::Auto if shared.auto_ineligible => {
            PassAttempt::Userspace
        }
        crate::cli::IdentityBackendSelection::Auto => {
            match shared.checks.numbering() {
                IdentityNumbering::Agree => {}
                IdentityNumbering::Mismatch => {
                    shared.auto_ineligible = true;
                    shared.note_selection_fallback(IdentityUnavailable::NumberingMismatch);
                    return PassAttempt::Userspace;
                }
                IdentityNumbering::Unknown => {
                    shared.auto_ineligible = true;
                    shared.note_selection_fallback(IdentityUnavailable::NumberingUnknown);
                    return PassAttempt::Userspace;
                }
            }
            match shared.checks.btf() {
                IdentityBtf::Ok => {}
                IdentityBtf::FixMissing => {
                    shared.auto_ineligible = true;
                    shared.note_selection_fallback(IdentityUnavailable::KernelFixMissing);
                    return PassAttempt::Userspace;
                }
                IdentityBtf::NoTaskIterPidfd => {
                    shared.auto_ineligible = true;
                    shared.note_selection_fallback(IdentityUnavailable::NoTaskIterPidfd);
                    return PassAttempt::Userspace;
                }
                IdentityBtf::NoBtf => {
                    shared.auto_ineligible = true;
                    shared.note_selection_fallback(IdentityUnavailable::NoBtf);
                    return PassAttempt::Userspace;
                }
            }
            let threshold = shared.threshold;
            PassAttempt::Kernel { threshold }
        }
    }
}

/// Whether a userspace-mechanics pass proves its refused overlay keys
/// through the private witness session: the selection allows BPF, the
/// sweep planned proof, but this pass runs no kernel run (auto fell
/// back: a nested observer's numbering mismatch, missing BTF). A
/// userspace attempt under auto with proof demand is exactly that
/// shape — an eligible auto pass would attempt the kernel run.
/// Explicit userspace never loads BPF; kernel passes already prove
/// through their own run; without proof demand nothing loads.
pub(super) fn no_route_userspace_witness(
    explicit_userspace: bool,
    has_proof: bool,
    attempt: &PassAttempt,
) -> bool {
    has_proof && !explicit_userspace && matches!(attempt, PassAttempt::Userspace)
}

/// One pass's exclusive session takeout: the capture-owned session plus
/// the generation this pass installs under. The pass returns the session
/// to the shared state when it ends; the generation is spent whether the
/// install succeeds or not.
pub(super) struct SessionTakeout {
    pub(super) session: crate::discovery::kernel_identity::IdentitySession,
    pub(super) generation: u64,
}

/// Whether the measured setup headroom covers the session setup/probe
/// peak. A failed census refuses: lazy init never opens handles it did
/// not reserve.
pub(super) fn session_setup_admitted(headroom: Result<usize, String>) -> bool {
    headroom.is_ok_and(|headroom| headroom >= crate::attach::identity_iter::SESSION_SETUP_PEAK_FDS)
}

/// Record a sticky session-setup failure (refused reservation or failed
/// creation) with its first finite reason: auto's first failure is
/// failed selection (userspace, sticky); a later one keeps `kernel` as
/// a runtime fallback.
pub(super) fn note_session_failure(shared: &mut IdentityRunShared, reason: IdentityUnavailable) {
    let selection = shared.selection;
    match selection {
        crate::cli::IdentityBackendSelection::Auto
            if shared.backend == IdentityBackend::Userspace =>
        {
            shared.auto_ineligible = true;
            shared.note_selection_fallback(reason);
        }
        _ => shared.note_selection_fallback(reason),
    }
}

/// Take this pass's kernel session from the capture-owned state: reuse
/// the live session when one is held, otherwise attempt the single
/// capture-level session creation. A failed creation is sticky with its
/// first finite reason (no per-pass re-probe); the caller installs exactly
/// one anchor pass under the takeout generation and returns the session
/// afterwards, so sticky status and counters survive across passes. The
/// generation is spent whether the install succeeds or not; before
/// generation exhaustion the object is retired and reloaded once rather
/// than wrapping into a parser-accepted old generation.
pub(super) fn take_session_for_pass(shared: &IdentityShared) -> Option<SessionTakeout> {
    let mut shared = shared.lock().unwrap_or_else(|poison| poison.into_inner());
    if shared.next_generation >= u64::from(u32::MAX) {
        // Practically unreachable (one generation per pass): retire the
        // object before exhaustion; the creation below reloads it and the
        // counter restarts at 1.
        shared.session = None;
        shared.next_generation = 1;
    }
    let session = match shared.session.take() {
        Some(session) => session,
        None if shared.session_failed => return None,
        None => {
            // Reserve the setup/probe FD peak before opening anything.
            // A refused reservation is sticky with the finite reason,
            // like a failed creation — but nothing was loaded.
            if !session_setup_admitted(shared.checks.setup_headroom()) {
                shared.session_failed = true;
                note_session_failure(&mut shared, IdentityUnavailable::FdHeadroom);
                return None;
            }
            // The trait object cannot be cloned; create the session while
            // holding the lock (jobs run sequentially, the service tick
            // never takes it). Mark the load attempt first.
            shared.loaded = true;
            match shared.checks.create_session() {
                Ok(session) => session,
                Err(reason) => {
                    shared.session_failed = true;
                    note_session_failure(&mut shared, reason);
                    return None;
                }
            }
        }
    };
    let generation = shared.next_generation;
    shared.next_generation = shared.next_generation.saturating_add(1);
    Some(SessionTakeout {
        session,
        generation,
    })
}

/// Apply this pass's kernel fallback to the capture disclosure: the
/// session ledger's first reason (chronologically first across batch and
/// within-batch fallbacks) wins, then the batch wrapper's first
/// batch-level reason; an existing capture reason still wins over both.
pub(super) fn apply_kernel_fallback(
    shared: &mut IdentityRunShared,
    observed: Option<crate::discovery::kernel_identity::KernelFallbackReason>,
    ledger_first: Option<crate::discovery::kernel_identity::KernelFallbackReason>,
) {
    if let Some(reason) = ledger_first {
        shared.note_fallback(&runtime_fallback_label(reason));
    }
    if let Some(reason) = observed {
        shared.note_fallback(&runtime_fallback_label(reason));
    }
}

pub(super) fn note_anchor_setup_fallback(shared: &mut IdentityRunShared, capture_excluded: bool) {
    if !capture_excluded
        && shared.selection == crate::cli::IdentityBackendSelection::Auto
        && shared.backend == IdentityBackend::Userspace
    {
        shared.auto_ineligible = true;
    }
    shared.note_fallback("anchor_not_installed");
}

/// Run this pass's sweep attribution on the capture-owned kernel session,
/// falling back to userspace within the same pins on any setup failure.
/// The pass installs fresh anchors under its takeout generation and always
/// returns the session, so sticky status and counters survive across
/// passes. Forced kernel bypasses the cost threshold only (`threshold:
/// None`); resource and run caps still apply inside the proof. The
/// takeout is created before the census (see the caller), so a missing
/// one here is an already-recorded setup failure, never a fresh attempt.
#[allow(clippy::too_many_arguments)]
pub(super) fn attribute_pass_with_kernel(
    shared: &IdentityShared,
    takeout: Option<SessionTakeout>,
    collection: &mut Collection,
    bound: &Bound,
    custody: ExaminedCustody,
    segment_policy: SegmentPolicy,
    reservations: &ReservationOwner,
    shards: usize,
    pools: ProofPools<'_>,
    threshold: Option<usize>,
) -> Option<Attributed> {
    // The witness budget covers a different candidate window each
    // kernel pass, so callers past the per-pass budget still prove
    // within a few passes instead of starving every pass. The pass
    // advances the window by the queries it actually spends and
    // reports its refused count as the next denominator.
    let (window_start, window_denominator) = {
        let shared = shared.lock().unwrap_or_else(|poison| poison.into_inner());
        shared.witness_window()
    };
    let Some(takeout) = takeout else {
        let out = attribute_sweep_with(
            collection,
            bound,
            &bound.aggregate,
            |sweep, unavailable, selected, index, budget| {
                crate::discovery::confirm_shards::attribute_unselected_with_policy(
                    sweep,
                    unavailable,
                    selected,
                    index,
                    budget,
                    segment_policy,
                    reservations,
                    shards,
                    &|| OsConfirmIo::with_pools(pools),
                )
            },
        );
        // No witness runs on the plain path: the window stays.
        {
            let mut shared = shared.lock().unwrap_or_else(|poison| poison.into_inner());
            shared.advance_witness_rotation(0, None);
        }
        return out;
    };
    let mut session = takeout.session;
    let generation = takeout.generation;
    // Admitted anchors: the aggregate's proven sweep keys; examined
    // anchors ride in custody. Held files only, never a pathname.
    let admitted: Vec<(ObjectKey, PinnedObjectId)> =
        bound.aggregate.sweep_match_keys().into_iter().collect();
    let pass = crate::discovery::kernel_identity::AnchorPass::prepare_excluding(
        &bound.aggregate,
        admitted,
        custody,
        collection.budget.kernel_anchor_exclusions(),
    );
    let capture_excluded = pass.only_capture_excluded();
    let install_deadline = std::time::Instant::now() + std::time::Duration::from_millis(500);
    // The install borrows the session exclusively; its scope ends before
    // the common tail below touches the session again. `Some` carries the
    // proof outcome out (dropping the install rolls this pass's ledger —
    // batch and within-batch fallbacks — into the session totals);
    // `None` is a failed install, whose spent generation is never reused.
    let proved = {
        let installed = session
            .install_anchors(pass, generation, install_deadline)
            .ok();
        if let Some(mut installed) = installed {
            let probe_deadline = std::time::Instant::now() + std::time::Duration::from_secs(30);
            let mut probe = crate::discovery::kernel_identity::KernelMemberProbe::new(
                &mut installed,
                OsConfirmIo::with_pools(pools),
                probe_deadline,
            );
            if let Some(threshold) = threshold {
                probe = probe.with_auto_threshold(threshold);
            }
            let (attributed, observed, witness_spent, witness_refused) =
                attribute_sweep_with_kernel(
                    collection,
                    bound,
                    segment_policy,
                    reservations,
                    shards,
                    &|| OsConfirmIo::with_pools(pools),
                    &mut probe,
                    window_start,
                    window_denominator,
                );
            drop(probe);
            drop(installed);
            Some((attributed, observed, witness_spent, witness_refused))
        } else {
            None
        }
    };
    let (out, spent, refused) = match proved {
        Some((attributed, observed, witness_spent, witness_refused)) => {
            // A fully proved pass adds zero to the totals.
            let ledger_first = session.fallback_totals().first_reason;
            {
                let mut shared = shared.lock().unwrap_or_else(|poison| poison.into_inner());
                if shared.backend == IdentityBackend::Userspace
                    && shared.selection == crate::cli::IdentityBackendSelection::Auto
                {
                    shared.backend = IdentityBackend::Kernel;
                }
                apply_kernel_fallback(&mut shared, observed, ledger_first);
                // Always return the session: later passes install on it and
                // its sticky status and counters persist across the capture.
                shared.session = Some(session);
            }
            let out = match attributed {
                Some(attributed) => Some(attributed),
                None => {
                    // Kernel expectations failed to install: same-pin
                    // userspace fallback with a finite reason.
                    {
                        let mut shared = shared.lock().unwrap_or_else(|poison| poison.into_inner());
                        shared.note_fallback("anchor_not_installed");
                    }
                    attribute_sweep_with(
                        collection,
                        bound,
                        &bound.aggregate,
                        |sweep, unavailable, selected, index, budget| {
                            crate::discovery::confirm_shards::attribute_unselected_with_policy(
                                sweep,
                                unavailable,
                                selected,
                                index,
                                budget,
                                segment_policy,
                                reservations,
                                shards,
                                &|| OsConfirmIo::with_pools(pools),
                            )
                        },
                    )
                }
            };
            (out, witness_spent, witness_refused)
        }
        None => {
            // The install failed but the session stays valid: return it
            // for later passes with the finite reason recorded.
            {
                let mut shared = shared.lock().unwrap_or_else(|poison| poison.into_inner());
                note_anchor_setup_fallback(&mut shared, capture_excluded);
                shared.session = Some(session);
            }
            let mut capture_excluded_window = (0u32, None);
            let out = attribute_sweep_with(
                collection,
                bound,
                &bound.aggregate,
                |sweep, unavailable, selected, index, budget| {
                    let mut witness = crate::discovery::overlay_witness::KernelSweepWitness::new();
                    let (out, refused) =
                        crate::discovery::confirm_shards::attribute_failed_install_sweep(
                            capture_excluded,
                            sweep,
                            unavailable,
                            selected,
                            index,
                            budget,
                            segment_policy,
                            reservations,
                            shards,
                            &|| OsConfirmIo::with_pools(pools),
                            &bound.aggregate,
                            &mut witness,
                            window_start,
                            window_denominator,
                        );
                    capture_excluded_window = (witness.used(), refused);
                    out
                },
            );
            let (spent, refused) = capture_excluded_window;
            (out, spent, refused)
        }
    };
    {
        let mut shared = shared.lock().unwrap_or_else(|poison| poison.into_inner());
        shared.advance_witness_rotation(spent, refused);
    }
    out
}

/// Kernel sweep attribution: the [`attribute_sweep_with`] prefix
/// (index, selection, refused filtering) plus kernel slot
/// expectations and the segment-proof hook. Setup failures return
/// `None` so the caller runs the same-pin userspace fallback. The
/// last returns are the witness queries this sweep spent and its
/// refused total (`None` when no sweep ran), so the caller can
/// advance the pass-wide window past them.
#[allow(clippy::too_many_arguments)]
pub(super) fn attribute_sweep_with_kernel<Io, F>(
    collection: &mut Collection,
    bound: &Bound,
    policy: SegmentPolicy,
    owner: &ReservationOwner,
    threads: usize,
    make_io: &F,
    probe: &mut crate::discovery::kernel_identity::KernelMemberProbe<'_, '_, '_, Io>,
    window_start: u64,
    window_denominator: usize,
) -> (
    Option<Attributed>,
    Option<crate::discovery::kernel_identity::KernelFallbackReason>,
    u32,
    Option<usize>,
)
where
    Io: crate::discovery::confirm_shards::ShardableIo,
    Io::Pin: Send,
    F: Fn() -> Io + Sync,
{
    if !collection.cap_hit {
        return (None, None, 0, None);
    }
    let (mut index, selected, refused) = sweep_proof_prefix(collection, bound, &bound.aggregate);
    progress!(
        "p11scope: attributing {} unselected processes by maps identity...",
        collection.sweep.len().saturating_sub(selected.len())
    );
    if probe.install_expectations(&mut index).is_err() {
        return (None, None, 0, None);
    }
    let mut observing = FallbackObservingProof {
        inner: probe.segment_proof(),
        first_fallback: std::cell::Cell::new(None),
    };
    // K1-R2: watched overlay keys with no sweep route (live capture
    // attach-set exclusions) prove via the private witness session
    // under the D-P1 per-pass budget; exhaustion keeps the named loss.
    let mut witness = crate::discovery::overlay_witness::KernelSweepWitness::new();
    let (mut attribution, refused_total) =
        crate::discovery::confirm_shards::attribute_unselected_with_segment_proof_with_witness(
            &collection.sweep,
            &collection.sweep_unavailable,
            &selected,
            &index,
            &mut collection.budget,
            policy,
            owner,
            threads,
            make_io,
            &mut observing,
            &bound.aggregate,
            &mut witness,
            window_start,
            window_denominator,
        );
    let changed = retain_unchanged(&mut attribution, &bound.aggregate);
    let observed = observing.observed();
    let spent = witness.used();
    (
        Some(Attributed {
            attribution,
            refused,
            changed,
        }),
        observed,
        spent,
        Some(refused_total),
    )
}
