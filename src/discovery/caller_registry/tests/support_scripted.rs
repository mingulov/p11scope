//! SPDX-License-Identifier: GPL-3.0-or-later
//! SPDX-FileCopyrightText: 2026 Denis Mingulov <denis@mingulov.com>
//! split-from: src/discovery/caller_registry/tests.rs

use super::*;

#[derive(Debug, Clone)]
pub(super) struct ScriptedProcess {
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
pub(super) struct ScriptedState {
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
    pub(super) fn set(&self, pid: u32, process: ScriptedProcess) {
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
    /// `Look::gone` reads `Z` the same way.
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

    pub(super) fn hide_exe(&self, pid: u32) {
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

    /// Nothing can be told about the process now pinned under `pid`: its pin
    /// is a tick-only one and its record cannot be read.
    pub(crate) fn untellable(&self, pid: u32) {
        let mut state = self.state.borrow_mut();
        let start = state.processes[&pid].start_time;
        state.weak_pins.insert((pid, start));
        state.processes.get_mut(&pid).unwrap().readable = false;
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

    fn life(&self, pin: &Self::Pin) -> crate::process::Life {
        let weak = self.pin_is_weak(pin);
        let state = self.state.borrow();
        let process = state.processes.get(&pin.0);
        // As the real pin: without a pidfd an unreadable record proves
        // nothing about a process that holds the number.
        if weak && process.is_some_and(|process| process.alive && !process.readable) {
            return crate::process::Life::Unknown("scripted unreadable record".into());
        }
        crate::process::Life::for_test(
            process.is_some_and(|process| process.alive && process.start_time == pin.1),
        )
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

pub(super) const AUTHORITY: ImageAuthority = ImageAuthority::ScanPinned;

pub(super) fn adapter() -> (ScriptedSource, CallerAdapter<ScriptedSource>) {
    let source = ScriptedSource::default();
    let adapter = CallerAdapter::new(
        source.clone(),
        CallerRegistry::new(RegistryLimits::default_limits()).semantic_storage_reserver(),
    );
    (source, adapter)
}

pub(super) type StatQueues = Rc<RefCell<HashMap<u32, Vec<(Option<u64>, Option<u32>)>>>>;

/// A source whose stat answers flap between reads: scripted
/// generation races the static scripted source cannot express.
#[derive(Clone)]
pub(super) struct FlappingSource {
    pub(super) stats: StatQueues,
    pub(super) gone: bool,
}

impl ProcessSource for FlappingSource {
    type Pin = (u32, u64);
    fn open(&mut self, pid: u32) -> Result<Self::Pin, String> {
        Ok((pid, 22))
    }
    fn life(&self, _: &Self::Pin) -> crate::process::Life {
        crate::process::Life::for_test(true)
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
