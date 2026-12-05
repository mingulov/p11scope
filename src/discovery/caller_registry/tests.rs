//! SPDX-License-Identifier: GPL-3.0-or-later
//! SPDX-FileCopyrightText: 2026 Denis Mingulov <denis@mingulov.com>
//! split-from: src/discovery/caller_registry.rs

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
    let probed =
        crate::discovery::unbound_exe::real_maps_identity(&link_text).expect("our own exe maps");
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
        allocated_bytes + 2 * crate::semantics_edge::resources::OWNED_ALLOCATION_PADDING + inline,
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
    let witness =
        crate::discovery::identity::test_fixture::PidfdClosureWitness::record(pin.pidfd().unwrap());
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
    // single counted row with a stable identity, disclosed once
    // at settle like the unrouted aggregate.
    let mut registry = registry();
    registry.record_aggregated_shed("refresh interests refused".into(), 2, None);
    assert_eq!(
        registry.staged_aggregated_shed_for_test(),
        vec![("refresh interests refused".to_string(), 2, None)],
        "the staged filing is visible before it applies"
    );
    registry.publish();
    assert!(
        registry.gaps().is_empty(),
        "nothing retains mid-run: {:?}",
        registry.gaps()
    );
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
    assert!(
        registry.gaps().is_empty(),
        "repeat filings still retain nothing mid-run: {:?}",
        registry.gaps()
    );
    registry.stage_settled_aggregates();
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
    assert!(
        registry.gaps().is_empty(),
        "nothing retains mid-run: {:?}",
        registry.gaps()
    );
    assert!(
        registry.stage_settled_aggregates(),
        "a note-only shed still stages its disclosure"
    );
    registry.publish();
    assert_eq!(registry.gaps().len(), 1, "{:?}", registry.gaps());
    let gap = &registry.gaps()[0];
    assert_eq!(gap.subject, "refresh interests shed");
    assert_eq!(
        gap.reason, "6 refresh interests shed at the take boundary (stale, moved or custody-lost)",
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
    assert!(
        registry.gaps().is_empty(),
        "nothing retains mid-run: {:?}",
        registry.gaps()
    );
    registry.stage_settled_aggregates();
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
        "one row per shed kind, in disclosure order"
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
    assert!(
        registry.gaps().is_empty(),
        "nothing retains mid-run: {:?}",
        registry.gaps()
    );
    registry.stage_settled_aggregates();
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
    // Under a one-entry gap cap with its stop-time reserve filled
    // by unrelated gaps, the settle disclosure suppresses each
    // shed kind once, never once per merged filing: the loss in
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
    registry.enter_terminal_phase();
    for n in 0..TERMINAL_GAP_RESERVE {
        registry.record_gap(RegistryGap {
            caller: None,
            module: None,
            pid: None,
            subject: format!("terminal-{n}"),
            reason: "the gaps that fill the stop-time reserve".into(),
            budget: None,
            units: None,
        });
    }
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
    assert_eq!(
        registry.gaps().len(),
        1 + TERMINAL_GAP_RESERVE,
        "only the unrelated gaps stand mid-run: {:?}",
        registry.gaps()
    );
    registry.stage_settled_aggregates();
    registry.publish();
    assert_eq!(
        registry.gaps().len(),
        1 + TERMINAL_GAP_RESERVE,
        "the filled reserve suppresses both shed rows: {:?}",
        registry.gaps()
    );
    assert_eq!(registry.gaps()[0].subject, "unrelated");
    assert_eq!(registry.gaps_suppressed(), 1, "the loss counts once");
    assert_eq!(registry.notes_suppressed(), 1, "the note counts once");
}

#[test]
fn shed_loss_filings_stage_pending_until_the_settle_disclosure() {
    // Shed filings accumulate silently like every other settled
    // aggregate: nothing retains mid-run, the loss key stages
    // pending (mid-run PARTIAL stays honest), and the settle
    // disclosure retains one immutable row per key. The note key
    // never counts toward pending loss.
    let mut registry = registry();
    registry.record_aggregated_shed("refresh interests refused".into(), 2, None);
    registry.record_aggregated_shed(
        "refresh interests shed".into(),
        4,
        Some(NoteKind::RefreshInterestsShed),
    );
    registry.publish();
    assert!(
        registry.gaps().is_empty(),
        "nothing retains mid-run: {:?}",
        registry.gaps()
    );
    assert_eq!(
        registry.pending_aggregate_loss(),
        1,
        "the loss key stages pending; the note never drives PARTIAL"
    );
    assert!(
        registry.stage_settled_aggregates(),
        "the shed filings stage their disclosure"
    );
    registry.publish();
    assert_eq!(
        registry.pending_aggregate_loss(),
        0,
        "settle drains the accumulator"
    );
    assert_eq!(registry.gaps().len(), 2, "{:?}", registry.gaps());
    assert!(
        !registry.stage_settled_aggregates(),
        "a repeat disclosure stages nothing"
    );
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
#[test]
fn no_code_path_mutates_a_published_gap_row() {
    let source = include_str!(concat!(
        env!("CARGO_MANIFEST_DIR"),
        "/src/discovery/caller_registry.rs"
    ));
    // Each forbidden primitive is spelled in two halves so this
    // test's own literals never match themselves.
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
        assert!(
            !source.contains(&forbidden),
            "retained-row mutation primitive present: {forbidden}"
        );
    }
    let lines: Vec<&str> = source.lines().collect();
    for (left, right) in [("self.gaps.p", "ush"), ("gap_index.ins", "ert")] {
        let retained = format!("{left}{right}");
        let sites: Vec<usize> = lines
            .iter()
            .enumerate()
            .filter(|(_, line)| line.contains(&retained))
            .map(|(index, _)| index)
            .collect();
        assert_eq!(sites.len(), 1, "one {retained} site: {sites:?}");
        let enclosing = (0..sites[0])
            .rev()
            .find_map(|index| {
                lines[index]
                    .strip_prefix("    fn ")
                    .and_then(|rest| rest.split('(').next())
                    .map(str::to_string)
            })
            .unwrap();
        assert_eq!(
            enclosing, "push_gap_classified",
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

fn edge_of<'a>(registry: &'a CallerRegistry, caller: CallerId, key: &ModuleKey) -> &'a EdgeRecord {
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
        lower.admission_reasons = vec![format!("refusal {}", pass % (MAX_ADMISSION_REASONS + 2))];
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

fn unbound_exe(dev: u64, ino: u64, path: Option<&str>, resolution: ExeResolution) -> UnboundExe {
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
        gaps.iter()
            .any(|gap| gap.subject == WITNESS_WITHOUT_MAPPING && gap.caller == Some(CallerId(3))),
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
    use super::{DIAGNOSTIC_SETTLEMENT_LATENCY_ENV, diagnostic_settlement_latency_by_env_value};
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
