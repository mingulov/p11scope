//! SPDX-License-Identifier: GPL-3.0-or-later
//! SPDX-FileCopyrightText: 2026 Denis Mingulov
//! Run-tree first-map stop hooks: the standalone member-stop object
//! (`crates/ebpf/native/member_stop.c`) for an owned `run` on its cgroup
//! scope, unless `--pause never`. The first time a run member maps an executable
//! file this capture has not cleared, the kernel stops the member with a
//! pending row; the engine (`discovery::engine::member_stop`) inspects the
//! file, attaches a provider's probes, clears the file and resumes the
//! member. This module owns only the kernel object: load, publish, the
//! pending table, the clearance table and the counters.

use crate::attach::bpf_sys::{
    BPF_MAP_CREATE, BPF_MAP_TYPE_ARRAY, BPF_MAP_TYPE_ARRAY_OF_MAPS, BPF_MAP_UPDATE_ELEM,
};
use crate::bpf_maps::map_key;
use scopekit_procfs::cgroup::{cgroup_v2_relative, read_cgroup_path};
use std::collections::BTreeMap;
use std::fs::File;

use anyhow::{Context as _, Result, anyhow};
use aya::maps::{Array, CgroupArray, HashMap, MapData, MapError, PerCpuArray};
use p11scope_ebpf_common::{
    MEMBER_CLEARED_ENTRIES, MEMBER_STOP_COUNTERS, MEMBER_STOP_ENTRIES, MemberFileAnswer,
    MemberFileKey, MemberStop, MemberStopConfig,
};

use crate::discovery::engine::MemberStopIo;
use crate::discovery::identity::kernel_key::{AsksKernel, KernelFile, answers_come_from};
use std::sync::{Arc, Mutex, MutexGuard};

pub(crate) mod watchdog;
pub(crate) use watchdog::{WatchdogLauncher, process_stopped};

static MEMBER_STOP_OBJECT: &[u8] =
    aya::include_bytes_aligned!(concat!(env!("OUT_DIR"), "/p11scope-ebpf-member-stop"));

/// The one hook program and its kernel attach target: every file VMA the
/// kernel creates passes `uprobe_mmap` once the mapping exists.
pub(crate) const MEMBER_STOP_PROGRAM: &str = "p11_member_map_stop";
const MEMBER_STOP_TARGET: &str = "uprobe_mmap";

/// The loaded, attached member-stop object. Dropping it deactivates and
/// detaches the hook, then resumes every member still pending, so no
/// early return can leave a member stopped by this capture.
pub(crate) struct MemberStopHooks {
    ebpf: crate::bpf_maps::Ebpf,
    control: Arc<Mutex<Control>>,
    tree: RunTree,
    /// The attached hook; detached before the final release scan.
    link: Option<aya::programs::fentry::FEntryLinkId>,
    /// The process that resumes stopped members if this observer dies
    /// without its cleanup. No stop is activated without it.
    watchdog: Option<watchdog::Watchdog>,
    /// The outcome of the one grace-period wait after the deactivation.
    quiesced: Option<bool>,
    /// Stopped programs whose row could not be put back. They are pending like
    /// the others until somebody resumes them.
    unfiled: BTreeMap<u32, MemberStop>,
}

/// The run cgroup tree the stops belong to: the cgroup v2 mount root
/// (`/proc/<pid>/cgroup` paths are relative to it) and the run cgroup.
#[derive(Debug, Clone)]
pub(crate) struct RunTree {
    pub(crate) cgroup_root: std::path::PathBuf,
    pub(crate) run_cgroup: std::path::PathBuf,
}

impl RunTree {
    pub(crate) fn of(group: &crate::scope::RunCgroup) -> Self {
        Self {
            cgroup_root: group.cgroup_root().to_path_buf(),
            run_cgroup: group.path().to_path_buf(),
        }
    }

    /// Whether `/proc/<pid>/cgroup` places `pid` in the run cgroup or
    /// below it.
    pub(crate) fn contains(&self, pid: u32) -> Result<bool, String> {
        let text = read_cgroup_path(format!("/proc/{pid}/cgroup"))
            .map_err(|error| format!("reading the cgroup of {pid}: {error}"))?;
        let relative =
            cgroup_v2_relative(&text).ok_or_else(|| format!("no cgroup v2 line for {pid}"))?;
        Ok(self
            .cgroup_root
            .join(relative)
            .starts_with(&self.run_cgroup))
    }

    /// [`Self::contains`] for a pinned process: the read is accepted only
    /// while the pin still names the process it opened.
    pub(crate) fn contains_pinned(&self, pin: &crate::process::PidPin) -> Result<bool, String> {
        let inside = self.contains(pin.pid());
        if !pin.still_the_same() {
            return Ok(false);
        }
        inside
    }
}

impl MemberStopHooks {
    /// Loads the object against the host BTF, publishes the run cgroup and
    /// the owned child's exemption, validates the map shapes and attaches
    /// the hook while it is still inactive. Only then does the watchdog
    /// start, and the hook activates last. A failure before the watchdog
    /// stops nobody; a failure after it drops the hooks, whose release
    /// resumes anything already stopped and ends the watchdog in order,
    /// so a start failure never looks like an observer death.
    pub(crate) fn start(
        cgroup: &File,
        tree: RunTree,
        owned_tgid: u32,
        launcher: &WatchdogLauncher,
    ) -> Result<Self> {
        let btf = crate::attach::host_btf::shared()
            .context("reading the host BTF")?
            .btf();
        let mut loader = aya::EbpfLoader::new();
        loader.btf(Some(btf));
        let mut ebpf = crate::bpf_maps::Ebpf::load(&mut loader, MEMBER_STOP_OBJECT)
            .context("loading the member-stop object")?;
        validate_shapes(&ebpf)?;
        {
            let mut groups: CgroupArray<_> = CgroupArray::try_from(
                ebpf.map_mut(map_key!("MS_CGROUP"))
                    .context("MS_CGROUP map")?,
            )?;
            groups
                .set(0, cgroup.try_clone().context("cloning the run cgroup")?, 0)
                .context("publishing the run cgroup")?;
        }
        let mut control = Control::take(&mut ebpf, owned_tgid)?;
        control.publish(false, 0)?;
        let link = {
            let program: &mut aya::programs::FEntry = ebpf
                .program_mut(MEMBER_STOP_PROGRAM)
                .ok_or_else(|| anyhow!("program {MEMBER_STOP_PROGRAM} missing from object"))?
                .try_into()?;
            crate::run::load_held(|| program.load(MEMBER_STOP_TARGET, btf))
                .with_context(|| format!("loading {MEMBER_STOP_PROGRAM}"))?;
            program
                .attach()
                .with_context(|| format!("attaching {MEMBER_STOP_PROGRAM}"))?
        };
        let mut hooks = Self {
            ebpf,
            control: Arc::new(Mutex::new(control)),
            tree,
            link: Some(link),
            watchdog: None,
            quiesced: None,
            unfiled: BTreeMap::new(),
        };
        // The watchdog runs before the hook can stop anyone.
        hooks.watchdog = Some(
            watchdog::Watchdog::start(launcher, &hooks.tree, owned_tgid)
                .map_err(|error| anyhow!(error))?,
        );
        hooks.control().publish(true, 0)?;
        let asks: Arc<Mutex<dyn AsksKernel>> = hooks.control.clone();
        answers_come_from(&asks);
        Ok(hooks)
    }
}

/// `MEMBARRIER_CMD_GLOBAL` (`linux/membarrier.h`).
const MEMBARRIER_CMD_GLOBAL: libc::c_long = 1;

/// One raw `bpf(2)` call over a zeroed attribute block (the kernel
/// accepts a larger block whose tail is zero).
fn bpf_call(command: u32, attr: &mut [u64; 16]) -> libc::c_long {
    // SAFETY: `attr` is a caller-owned, zero-tailed block of the size
    // passed; the kernel reads (and for these commands never keeps) it.
    unsafe {
        crate::attach::bpf_sys::bpf_raw(command, attr.as_mut_ptr(), std::mem::size_of_val(attr))
    }
}

/// Creates a one-entry map (`inner` names the inner map of a map-in-map).
fn create_map(map_type: u32, inner: Option<i32>) -> Option<std::os::fd::OwnedFd> {
    use std::os::fd::FromRawFd as _;
    let mut attr = [0u64; 16];
    // map_type, key_size, value_size, max_entries | map_flags, inner_map_fd
    attr[0] = u64::from(map_type) | (4u64 << 32);
    attr[1] = 4 | (1u64 << 32);
    attr[2] = u64::from(inner.map_or(0, |fd| fd as u32)) << 32;
    let fd = bpf_call(BPF_MAP_CREATE, &mut attr);
    if fd < 0 {
        return None;
    }
    // SAFETY: a successful BPF_MAP_CREATE returns a new descriptor this
    // process owns.
    Some(unsafe { std::os::fd::OwnedFd::from_raw_fd(fd as i32) })
}

/// Waits one RCU grace period on every kernel: an update of a
/// map-in-map from userspace returns only after `maybe_wait_bpf_programs`
/// (`synchronize_rcu` or its expedited form), which exists to wait out
/// running non-sleepable BPF programs, with no CPU-count or `nohz_full`
/// exception. Two private one-entry maps, created and dropped here; no
/// BPF object or loaded program is involved. False when a map cannot be
/// created or updated (no `CAP_BPF`).
fn map_update_grace_period() -> bool {
    use std::os::fd::AsRawFd as _;
    let Some(inner) = create_map(BPF_MAP_TYPE_ARRAY, None) else {
        return false;
    };
    let Some(outer) = create_map(BPF_MAP_TYPE_ARRAY_OF_MAPS, Some(inner.as_raw_fd())) else {
        return false;
    };
    let key: u32 = 0;
    let value: u32 = inner.as_raw_fd() as u32;
    let mut attr = [0u64; 16];
    // map_fd, key pointer, value pointer, flags (BPF_ANY).
    attr[0] = u64::from(outer.as_raw_fd() as u32);
    attr[1] = std::ptr::from_ref(&key) as u64;
    attr[2] = std::ptr::from_ref(&value) as u64;
    bpf_call(BPF_MAP_UPDATE_ELEM, &mut attr) == 0
}

/// Waits one RCU grace period. The hook's program runs inside an RCU
/// read section, so when this returns every invocation that read
/// `active` before the deactivation has inserted its row and sent its
/// stop, and every later one reads it inactive. The map-in-map update
/// first; `membarrier(MEMBARRIER_CMD_GLOBAL)` (`synchronize_rcu()` while
/// more than one CPU is online, `EINVAL` under `nohz_full`) only when
/// that fails. False when neither wait is proven.
#[allow(
    clippy::disallowed_methods,
    reason = "membarrier calls, not pidfd ones"
)]
pub(crate) fn rcu_grace_period() -> bool {
    if map_update_grace_period() {
        return true;
    }
    // SAFETY: `sysconf` takes an integer name only.
    if unsafe { libc::sysconf(libc::_SC_NPROCESSORS_ONLN) } <= 1 {
        return false;
    }
    // SAFETY: `membarrier` takes integer arguments only.
    unsafe { libc::syscall(libc::SYS_membarrier, MEMBARRIER_CMD_GLOBAL, 0, 0) == 0 }
}

/// The config row and the answers of the hook. Whoever switches the hook off and
/// whoever asks it for a file write the same row, so they take turns.
struct Control {
    config: Array<MapData, MemberStopConfig>,
    answer: Array<MapData, MemberFileAnswer>,
    active: bool,
    exempt_tgid: u32,
}

impl Control {
    fn take(ebpf: &mut crate::bpf_maps::Ebpf, exempt_tgid: u32) -> Result<Self> {
        let config = ebpf.take_map(map_key!("MS_CFG")).context("MS_CFG map")?;
        let answer = ebpf
            .take_map(map_key!("MS_ANSWER"))
            .context("MS_ANSWER map")?;
        Ok(Self {
            config: Array::try_from(config)?,
            answer: Array::try_from(answer)?,
            active: false,
            exempt_tgid,
        })
    }

    fn publish(&mut self, active: bool, ask_tid: u32) -> Result<()> {
        // Off stays off, also when the write below fails.
        self.active = active;
        let row = MemberStopConfig {
            active: u32::from(active),
            exempt_tgid: self.exempt_tgid,
            ask_tid,
        };
        self.config.set(0, row, 0).context("publishing MS_CFG")?;
        if self.config.get(&0, 0).context("reading back MS_CFG")? != row {
            return Err(anyhow!("MS_CFG readback differs from the published row"));
        }
        Ok(())
    }
}

impl AsksKernel for Control {
    fn is_on(&self) -> bool {
        self.active
    }

    #[allow(clippy::disallowed_methods, reason = "gettid calls, not pidfd ones")]
    fn kernel_file(&mut self, file: &File) -> Option<KernelFile> {
        if !self.active {
            return None;
        }
        // SAFETY: gettid has no preconditions.
        let tid = unsafe { libc::syscall(libc::SYS_gettid) } as u32;
        self.answer.set(0, NO_ANSWER, 0).ok()?;
        self.publish(true, tid).ok()?;
        let page = scopekit_identity::file::map_files::OwnPage::of(file).ok();
        let start = page.as_ref().map(|page| page.start());
        self.publish(true, 0).ok()?;
        let answer = self.answer.get(&0, 0).ok()?;
        (answer.file.ino != 0 && Some(answer.vm_start) == start)
            .then(|| KernelFile::new(answer.file, answer.fs_magic))
    }
}

/// Exact capacities, mirrored from ebpf-common: a drifted object refuses
/// to start instead of silently disagreeing with the engine.
fn validate_shapes(ebpf: &crate::bpf_maps::Ebpf) -> Result<()> {
    use crate::bpf_maps::Variant;
    let checks: [(&str, u32); 5] = [
        ("MS_STOPS", MEMBER_STOP_ENTRIES),
        ("MS_CLEARED", MEMBER_CLEARED_ENTRIES),
        ("MS_COUNTS", MEMBER_STOP_COUNTERS),
        ("MS_CFG", 1),
        ("MS_ANSWER", 1),
    ];
    for (name, expected) in checks {
        let map = ebpf.shape(name).with_context(|| format!("{name} map"))?;
        if !matches!(
            map.variant(),
            Variant::HashMap | Variant::LruHashMap | Variant::Array | Variant::PerCpuArray
        ) {
            return Err(anyhow!("unexpected {name} map variant {map:?}"));
        }
        let entries = map.metadata(name)?.max_entries;
        if entries != expected {
            return Err(anyhow!(
                "{name} holds {entries} entries, expected {expected}"
            ));
        }
    }
    Ok(())
}

impl MemberStopIo for MemberStopHooks {
    fn pending(&mut self) -> Result<Vec<(u32, MemberStop)>, String> {
        let stops: HashMap<_, u32, MemberStop> = HashMap::try_from(
            self.ebpf
                .map(map_key!("MS_STOPS"))
                .ok_or_else(|| "MS_STOPS map missing".to_string())?,
        )
        .map_err(|error| format!("MS_STOPS map: {error}"))?;
        let mut pending = Vec::new();
        for entry in stops.iter() {
            match entry {
                Ok((tgid, stop)) => pending.push((tgid, stop)),
                // A row deleted between the key walk and its lookup.
                Err(MapError::KeyNotFound) => {}
                Err(error) => return Err(format!("reading MS_STOPS: {error}")),
            }
            if pending.len() >= MEMBER_STOP_ENTRIES as usize {
                break;
            }
        }
        // The row of a new stop is the one that counts.
        for (tgid, stop) in &self.unfiled {
            if pending.iter().all(|(filed, _)| filed != tgid) {
                pending.push((*tgid, *stop));
            }
        }
        Ok(pending)
    }

    fn clear(&mut self, file: MemberFileKey) -> Result<(), String> {
        let mut cleared: HashMap<_, MemberFileKey, u8> = HashMap::try_from(
            self.ebpf
                .map_mut(map_key!("MS_CLEARED"))
                .ok_or_else(|| "MS_CLEARED map missing".to_string())?,
        )
        .map_err(|error| format!("MS_CLEARED map: {error}"))?;
        cleared
            .insert(file, 1, 0)
            .map_err(|error| format!("clearing a member file: {error}"))
    }

    fn withdraw(&mut self, tgid: u32) -> Result<Option<MemberStop>, String> {
        let kept = self.unfiled.remove(&tgid);
        let mut stops: HashMap<_, u32, MemberStop> = HashMap::try_from(
            self.ebpf
                .map_mut(map_key!("MS_STOPS"))
                .ok_or_else(|| "MS_STOPS map missing".to_string())?,
        )
        .map_err(|error| format!("MS_STOPS map: {error}"))?;
        let stop = match stops.get(&tgid, 0) {
            Ok(stop) => stop,
            // The kernel has no row to delete.
            Err(_) if kept.is_some() => return Ok(kept),
            Err(MapError::KeyNotFound) => return Ok(None),
            Err(error) => return Err(format!("reading a member stop: {error}")),
        };
        stops
            .remove(&tgid)
            .map_err(|error| format!("withdrawing a member stop: {error}"))?;
        Ok(Some(stop))
    }

    fn put_back(&mut self, tgid: u32, stop: MemberStop) {
        self.unfiled.insert(tgid, stop);
        let map = self.ebpf.map_mut(map_key!("MS_STOPS"));
        let Some(Ok(mut stops)) = map.map(HashMap::<_, u32, MemberStop>::try_from) else {
            return;
        };
        // BPF_NOEXIST: the row of a new stop is the one that counts.
        if stops.insert(tgid, stop, 1).is_ok() || stops.get(&tgid, 0).is_ok() {
            self.unfiled.remove(&tgid);
        }
    }

    fn counters(&mut self) -> Result<[u64; 4], String> {
        let counts: PerCpuArray<_, u64> = PerCpuArray::try_from(
            self.ebpf
                .map(map_key!("MS_COUNTS"))
                .ok_or_else(|| "MS_COUNTS map missing".to_string())?,
        )
        .map_err(|error| format!("MS_COUNTS map: {error}"))?;
        let mut totals = [0u64; 4];
        for (index, total) in totals.iter_mut().enumerate() {
            let values = counts
                .get(&(index as u32), 0)
                .map_err(|error| format!("reading MS_COUNTS: {error}"))?;
            *total = values
                .iter()
                .fold(0u64, |sum, value| sum.saturating_add(*value));
        }
        Ok(totals)
    }

    fn deactivate(&mut self) -> Result<(), String> {
        let written = self.control().publish(false, 0);
        let written = written.map_err(|error| format!("{error:#}"));
        // Detached too (idempotent with `Drop`). An invocation that read
        // `active` before the write may still insert a row and stop a
        // member, and the detach does not wait for it: `quiesce` does.
        self.detach();
        written
    }

    fn quiesce(&mut self) -> bool {
        *self.quiesced.get_or_insert_with(rcu_grace_period)
    }

    fn is_run_member(&mut self, pin: &crate::process::PidPin) -> Result<bool, String> {
        self.tree.contains_pinned(pin)
    }

    fn guard_lost(&mut self) -> bool {
        self.watchdog.as_mut().is_none_or(watchdog::Watchdog::lost)
    }

    fn tgid_in_run_tree(&mut self, tgid: u32) -> Result<bool, String> {
        self.tree.contains(tgid)
    }
}

/// The answer map while nothing was answered.
const NO_ANSWER: MemberFileAnswer = MemberFileAnswer {
    file: MemberFileKey { dev: 0, ino: 0 },
    vm_start: 0,
    fs_magic: 0,
};

impl MemberStopHooks {
    fn control(&self) -> MutexGuard<'_, Control> {
        self.control
            .lock()
            .unwrap_or_else(|poison| poison.into_inner())
    }

    /// Detaches the hook (no new invocation starts). One already running
    /// may still insert a row and stop a member: the final scan runs
    /// only after [`MemberStopIo::quiesce`]. The maps stay readable while
    /// `ebpf` lives.
    fn detach(&mut self) {
        let Some(link) = self.link.take() else {
            return;
        };
        let program: Option<&mut aya::programs::FEntry> = self
            .ebpf
            .program_mut(MEMBER_STOP_PROGRAM)
            .and_then(|program| program.try_into().ok());
        if let Some(program) = program {
            let _ = program.detach(link);
        }
    }
}

impl Drop for MemberStopHooks {
    fn drop(&mut self) {
        // A failed deactivation leaves `active` unproven: a call still
        // before its RCU read section is covered only by that write.
        let deactivated = self.deactivate().is_ok();
        self.detach();
        let settled = self.quiesce() && deactivated;
        self.release_pending(settled);
        if !settled {
            // A row inserted after that scan by an invocation the
            // unproven wait did not cover: on one CPU it runs only once
            // this thread blocks.
            crate::clock::sleep(crate::discovery::engine::MEMBER_STOP_RESCAN_DELAY);
            self.release_pending(settled);
        }
        // An orderly end only when nothing is left and the wait was
        // proven: a row this release could not resume, or a stop that
        // may still land, makes the watchdog sweep instead (its sweeps
        // up to 1.6 s bound a late stop; they also resume a member
        // stopped on purpose).
        if let Some(watchdog) = self.watchdog.take() {
            if settled && self.pending().is_ok_and(|rows| rows.is_empty()) {
                watchdog.finish();
            } else {
                watchdog.abandon();
            }
        }
    }
}

impl MemberStopHooks {
    /// One release scan of the pending table. Without a proven grace
    /// period each member's maps are read before its resume: the read
    /// takes the `mmap_lock` a hook invocation inside that member's
    /// mapping holds, so the resume comes after that invocation's stop.
    fn release_pending(&mut self, settled: bool) {
        let pending = self.pending().unwrap_or_default();
        for (tgid, stop) in pending {
            let Ok(pin) = crate::process::PidPin::open(tgid) else {
                // Gone: withdrawn, so a normal end never sweeps for it.
                if crate::discovery::engine::member_process_gone(tgid) {
                    let _ = self.withdraw(tgid);
                }
                continue;
            };
            let member = match self.tree.contains_pinned(&pin) {
                Ok(true) => true,
                Ok(false) => {
                    crate::discovery::engine::stopped_member_moved_out(&pin, stop.hook_ts_ns)
                }
                Err(_) => continue,
            };
            if !member {
                let _ = self.withdraw(tgid);
                continue;
            }
            if !settled {
                // The engine's per-member read bounds.
                let deadline = crate::clock::now() + std::time::Duration::from_millis(200);
                let _ = pin
                    .open_proc_dir()
                    .and_then(|proc| proc.read_maps(deadline, 4 * 1024 * 1024));
            }
            // Signal first: a failed send of a live member keeps the row,
            // and the watchdog sweeps instead of ending in order.
            if pin.send_signal(libc::SIGCONT).is_ok() || matches!(pin.original_exited(), Ok(true)) {
                let _ = self.withdraw(tgid);
            }
        }
    }
}

#[cfg(test)]
impl MemberStopHooks {
    /// The observer's death, as far as a test can stage it: the hook is
    /// deactivated and detached (a dead observer's link closes with its
    /// descriptors) and the watchdog's pipe closes without an orderly
    /// end. Nothing is resumed here.
    pub(crate) fn simulate_observer_death(&mut self) {
        let _ = self.deactivate();
        self.detach();
        if let Some(watchdog) = self.watchdog.take() {
            watchdog.abandon_without_wait();
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::fixture_guard::DieWithParent as _;

    /// The built object carries exactly one fentry program and six maps
    /// of exact shapes: (name, type, key, value, entries, flags). Pins the
    /// C header against the ebpf-common mirror without a kernel.
    #[test]
    fn member_stop_object_carries_exact_program_and_maps() {
        let parsed = aya_obj::Object::parse(MEMBER_STOP_OBJECT).expect("member-stop object parses");
        let programs: Vec<&str> = parsed.programs.keys().map(String::as_str).collect();
        assert_eq!(programs, vec![MEMBER_STOP_PROGRAM]);
        assert!(
            matches!(
                parsed.programs[MEMBER_STOP_PROGRAM].section,
                aya_obj::ProgramSection::FEntry { .. }
            ),
            "the hook is an fentry program"
        );
        let stop_value = core::mem::size_of::<MemberStop>() as u32;
        let file_key = core::mem::size_of::<MemberFileKey>() as u32;
        let config = core::mem::size_of::<MemberStopConfig>() as u32;
        let answer = core::mem::size_of::<MemberFileAnswer>() as u32;
        let expected: &[(&str, u32, u32, u32, u32, u32)] = &[
            ("MS_CFG", 2, 4, config, 1, 1 << 7),
            ("MS_CGROUP", 8, 4, 4, 1, 0),
            ("MS_STOPS", 1, 4, stop_value, MEMBER_STOP_ENTRIES, 0),
            ("MS_CLEARED", 9, file_key, 1, MEMBER_CLEARED_ENTRIES, 0),
            ("MS_COUNTS", 6, 4, 8, MEMBER_STOP_COUNTERS, 0),
            ("MS_ANSWER", 2, 4, answer, 1, 0),
        ];
        let mut names: Vec<&str> = parsed.maps.keys().map(String::as_str).collect();
        names.sort_unstable();
        let mut wanted: Vec<&str> = expected.iter().map(|(name, ..)| *name).collect();
        wanted.sort_unstable();
        assert_eq!(names, wanted, "exactly six maps");
        for (name, map_type, key, value, entries, flags) in expected {
            let map = &parsed.maps[*name];
            assert_eq!(map.map_type(), *map_type, "{name} type");
            assert_eq!(map.key_size(), *key, "{name} key");
            assert_eq!(map.value_size(), *value, "{name} value");
            assert_eq!(map.max_entries(), *entries, "{name} entries");
            assert_eq!(map.map_flags(), *flags, "{name} flags");
        }
        assert_eq!(stop_value, 40);
    }

    /// Waits for `child` to exit within 10 s; on timeout fails with the
    /// pending rows and the child's executable maps rows, never hangs.
    fn wait_bounded(
        child: &mut std::process::Child,
        hooks: &mut MemberStopHooks,
        what: &str,
    ) -> std::process::ExitStatus {
        let deadline = std::time::Instant::now() + std::time::Duration::from_secs(10);
        loop {
            if let Some(status) = child.try_wait().unwrap() {
                return status;
            }
            if std::time::Instant::now() >= deadline {
                let pending = hooks.pending().unwrap_or_default();
                let maps = std::fs::read_to_string(format!("/proc/{}/maps", child.id()))
                    .unwrap_or_default();
                let exec: Vec<&str> = maps.lines().filter(|line| line.contains(" r-x")).collect();
                let _ = child.kill();
                let _ = child.wait();
                panic!("{what} never finished: pending {pending:?}; maps {exec:#?}");
            }
            std::thread::sleep(std::time::Duration::from_millis(2));
        }
    }

    fn task_states(pid: u32) -> Vec<u8> {
        crate::discovery::pause::read_task_states(pid)
            .map(|states| states.into_values().collect())
            .unwrap_or_default()
    }

    /// A container touches its library. A file that was opened before stays the
    /// old one for the kernel, whatever its path shows, and one that is opened
    /// after it is the copy. `stat` shows the same numbers for both. All files are
    /// told apart by this. The time of one question is printed.
    #[test]
    #[ignore = "privileged: an overlay mount and the member-stop object on the host kernel"]
    fn privileged_an_open_file_stays_the_same_for_the_kernel_after_a_touch() {
        use crate::discovery::identity::kernel_key::ask;
        use std::os::unix::fs::{MetadataExt as _, PermissionsExt as _};
        let group =
            crate::scope::RunCgroup::create_under_observer(std::path::Path::new("/sys/fs/cgroup"))
                .expect("run cgroup");
        let dir = std::fs::File::open(group.path()).expect("cgroup dir");
        let program = std::fs::read_link("/proc/self/exe").unwrap();
        let view = crate::fixture_guard::WritableView::of(&program, "lib.so");
        let hooks =
            MemberStopHooks::start(&dir, RunTree::of(&group), 1, &WatchdogLauncher::TestHarness)
                .expect("member-stop starts");

        let before = File::open(view.at("lib.so")).unwrap();
        let old = ask(&before).expect("the kernel names the file");
        let mode = std::fs::Permissions::from_mode(0o755);
        std::fs::set_permissions(view.at("lib.so"), mode).unwrap();
        let after = File::open(view.at("lib.so")).unwrap();
        let copy = ask(&after).expect("the kernel names the copy");
        assert_eq!(ask(&before).map(|file| file.key()), Some(old.key()));
        assert_ne!(copy.key(), old.key());
        let numbers = |file: &File| file.metadata().map(|it| (it.dev(), it.ino())).unwrap();
        assert_eq!(numbers(&before), numbers(&after));

        let started = std::time::Instant::now();
        for _ in 0..1000 {
            ask(&before).unwrap();
        }
        eprintln!("one question: {:?}", started.elapsed() / 1000);
        drop(hooks);
        assert_eq!(ask(&before), None, "nobody is left to ask");
    }

    /// Real kernel cell: a member of the run cgroup that execs stops at
    /// its first executable mapping with one pending row naming that
    /// file; the owned (exempt) tgid never stops; clearing, withdrawing
    /// and SIGCONT let the member finish; and a cleared file never stops
    /// the next mapper. Loads and attaches the object on the host BTF.
    #[test]
    #[ignore = "privileged: loads the member-stop object on the host kernel"]
    fn privileged_member_stop_stops_members_at_first_exec_map() {
        let group =
            crate::scope::RunCgroup::create_under_observer(std::path::Path::new("/sys/fs/cgroup"))
                .expect("run cgroup");
        let dir = std::fs::File::open(group.path()).expect("cgroup dir");
        // Exempt: the "owned child", placed too, never stops.
        let mut exempt = std::process::Command::new("sh")
            .args(["-c", "read line; exec /bin/true"])
            .stdin(std::process::Stdio::piped())
            .die_with_parent()
            .spawn()
            .unwrap();
        group.place(exempt.id()).unwrap();
        let mut hooks = MemberStopHooks::start(
            &dir,
            RunTree::of(&group),
            exempt.id(),
            &WatchdogLauncher::TestHarness,
        )
        .expect("member-stop starts");
        assert!(
            map_update_grace_period(),
            "the map-in-map update waits a grace period (CAP_BPF held)"
        );
        let mut member = std::process::Command::new("sh")
            .args(["-c", "read line; exec /bin/true"])
            .stdin(std::process::Stdio::piped())
            .die_with_parent()
            .spawn()
            .unwrap();
        group.place(member.id()).unwrap();
        use std::io::Write as _;
        member.stdin.take().unwrap().write_all(b"go\n").unwrap();
        exempt.stdin.take().unwrap().write_all(b"go\n").unwrap();
        let mut row = None;
        for _ in 0..1000 {
            row = hooks
                .pending()
                .unwrap()
                .into_iter()
                .find(|(tgid, _)| *tgid == member.id());
            if row.is_some() {
                break;
            }
            std::thread::sleep(std::time::Duration::from_millis(2));
        }
        let (_, stop) = row.expect("the member's first exec map left a pending row");
        assert!(stop.file.ino != 0 && stop.hook_ts_ns != 0, "{stop:?}");
        // The hook names a file we hold as the stop did, and another file not.
        // Older kernels map a program whole and cut the end off after the hook,
        // so only the start is where it was.
        let start = format!("{:x}-", stop.vm_start);
        let mapped = std::fs::read_dir(format!("/proc/{}/map_files", member.id()))
            .unwrap()
            .map(|entry| entry.unwrap())
            .find(|entry| entry.file_name().to_string_lossy().starts_with(&start))
            .expect("the stopped mapping");
        let mapped = File::open(mapped.path()).unwrap();
        use crate::discovery::identity::kernel_key::ask;
        let key = |file: &File| ask(file).map(|file| file.key());
        assert_eq!(key(&mapped), Some(stop.file));
        let own = key(&File::open("/proc/self/exe").unwrap());
        assert!(own.is_some_and(|own| own != stop.file), "{own:?}");
        assert!(
            hooks
                .pending()
                .unwrap()
                .iter()
                .all(|(tgid, _)| *tgid != exempt.id()),
            "the exempt tgid never stops"
        );
        assert!(
            wait_bounded(&mut exempt, &mut hooks, "the exempt child").success(),
            "the exempt child runs through"
        );
        let mut stopped = false;
        for _ in 0..500 {
            let states = task_states(member.id());
            if !states.is_empty() && states.iter().all(|state| *state == b'T') {
                stopped = true;
                break;
            }
            std::thread::sleep(std::time::Duration::from_millis(2));
        }
        assert!(stopped, "the member is stopped by the hook");
        // Its row has no place in a full table. It stays pending all the same.
        let taken = hooks.withdraw(member.id()).unwrap().unwrap();
        let others = (0..MEMBER_STOP_ENTRIES).map(|at| u32::MAX - at);
        others.clone().for_each(|tgid| hooks.put_back(tgid, stop));
        hooks.put_back(member.id(), taken);
        assert!(hooks.unfiled.keys().eq([&member.id()]));
        for tgid in others {
            assert!(hooks.withdraw(tgid).unwrap().is_some());
        }
        assert_eq!(hooks.pending().unwrap(), [(member.id(), stop)]);
        assert_eq!(hooks.withdraw(member.id()).unwrap(), Some(stop));
        assert_eq!(hooks.withdraw(member.id()).unwrap(), None);
        hooks.put_back(member.id(), stop);
        assert!(hooks.unfiled.is_empty());
        // Clear every file the member maps, then resume it.
        let maps = std::fs::read_to_string(format!("/proc/{}/maps", member.id())).unwrap();
        for line in maps.lines() {
            let fields: Vec<&str> = line.split_whitespace().collect();
            if fields.len() >= 6 && fields[1].contains('x') && fields[4] != "0" {
                let (major, minor) = fields[3].split_once(':').unwrap();
                let key = MemberFileKey {
                    dev: (u64::from_str_radix(major, 16).unwrap() << 20)
                        | u64::from_str_radix(minor, 16).unwrap(),
                    ino: fields[4].parse().unwrap(),
                };
                hooks.clear(key).unwrap();
            }
        }
        assert!(stop.vm_start < stop.vm_end, "{stop:?}");
        assert!(
            maps.lines().any(|line| {
                let Some((range, rest)) = line.split_once(' ') else {
                    return false;
                };
                let Some((start, end)) = range.split_once('-') else {
                    return false;
                };
                let start = u64::from_str_radix(start, 16).unwrap_or(u64::MAX);
                let end = u64::from_str_radix(end, 16).unwrap_or(0);
                rest.as_bytes().get(2) == Some(&b'x')
                    && start <= stop.vm_start
                    && stop.vm_start < end
            }),
            "the row's range names an executable mapping of the member: {stop:?}\n{maps}"
        );
        // The row's own kernel key: for an overlayfs mapping it differs
        // from the device `maps` prints, and clearing it is what the
        // engine does for the stopping file.
        hooks.clear(stop.file).unwrap();
        let mut cleared = std::collections::BTreeSet::from([stop.file]);
        hooks.withdraw(member.id()).unwrap();
        let pin = crate::process::PidPin::open(member.id()).unwrap();
        pin.send_signal(libc::SIGCONT).unwrap();
        // The loader still maps /bin/true's libraries after the first
        // stop: each new file stops the member once more; clear it and
        // resume until the member exits.
        let deadline = std::time::Instant::now() + std::time::Duration::from_secs(10);
        let status = loop {
            if let Some(status) = member.try_wait().unwrap() {
                break status;
            }
            for (tgid, later) in hooks.pending().unwrap() {
                if tgid == member.id() {
                    hooks.clear(later.file).unwrap();
                    cleared.insert(later.file);
                    hooks.withdraw(tgid).unwrap();
                    let _ = pin.send_signal(libc::SIGCONT);
                }
            }
            assert!(
                std::time::Instant::now() < deadline,
                "the member never finished"
            );
            std::thread::sleep(std::time::Duration::from_millis(2));
        };
        assert!(status.success());
        // A second mapper of the same, now cleared, files never stops.
        let mut again = std::process::Command::new("sh")
            .args(["-c", "read line; exec /bin/true"])
            .stdin(std::process::Stdio::piped())
            .die_with_parent()
            .spawn()
            .unwrap();
        group.place(again.id()).unwrap();
        again.stdin.take().unwrap().write_all(b"go\n").unwrap();
        let counted_before = hooks.counters().unwrap()[0];
        assert!(counted_before >= 1);
        // A file it stops on must be new: never a cleared kernel key. (A
        // file `maps` named under another device on an overlay may still
        // stop it once; it is cleared under its own key and resumed.)
        let again_pin = crate::process::PidPin::open(again.id()).unwrap();
        let deadline = std::time::Instant::now() + std::time::Duration::from_secs(10);
        let status = loop {
            if let Some(status) = again.try_wait().unwrap() {
                break status;
            }
            for (tgid, later) in hooks.pending().unwrap() {
                if tgid == again.id() {
                    assert!(
                        cleared.insert(later.file),
                        "a cleared file stopped the second mapper: {later:?}"
                    );
                    hooks.clear(later.file).unwrap();
                    hooks.withdraw(tgid).unwrap();
                    let _ = again_pin.send_signal(libc::SIGCONT);
                }
            }
            assert!(
                std::time::Instant::now() < deadline,
                "the second mapper never finished: pending {:?}",
                hooks.pending().unwrap()
            );
            std::thread::sleep(std::time::Duration::from_millis(2));
        };
        assert!(status.success(), "the second mapper runs through");

        // The watchdog. An orderly end resumes nothing: a member stopped
        // by someone else (job control) stays as it is.
        let mut paused = std::process::Command::new("sleep")
            .arg("30")
            .die_with_parent()
            .spawn()
            .unwrap();
        group.place(paused.id()).unwrap();
        // SAFETY: signals our own child.
        unsafe {
            libc::kill(paused.id() as i32, libc::SIGSTOP);
        }
        let stopped = |pid: u32| {
            let states = task_states(pid);
            !states.is_empty() && states.iter().all(|state| *state == b'T')
        };
        while !stopped(paused.id()) {
            std::thread::sleep(std::time::Duration::from_millis(2));
        }
        let orderly =
            watchdog::Watchdog::start(&WatchdogLauncher::TestHarness, &RunTree::of(&group), 0)
                .expect("a second watchdog starts");
        orderly.finish();
        std::thread::sleep(std::time::Duration::from_millis(600));
        assert!(stopped(paused.id()), "an orderly end resumes nothing");
        // The observer's death: a member stopped by the hook (and the
        // paused one) resume within the watchdog's last sweep, with no
        // help from this process.
        // A fresh copy: every file of /bin/true is cleared by now.
        let scratch = tempfile::tempdir().unwrap();
        let fresh = scratch.path().join("true-copy");
        std::fs::copy("/bin/true", &fresh).unwrap();
        let mut third = std::process::Command::new("sh")
            .args(["-c", "read line; exec \"$0\""])
            .arg(&fresh)
            .stdin(std::process::Stdio::piped())
            .die_with_parent()
            .spawn()
            .unwrap();
        group.place(third.id()).unwrap();
        third.stdin.take().unwrap().write_all(b"go\n").unwrap();
        let deadline = std::time::Instant::now() + std::time::Duration::from_secs(10);
        while !(hooks
            .pending()
            .unwrap()
            .iter()
            .any(|(tgid, _)| *tgid == third.id())
            && stopped(third.id()))
        {
            assert!(
                std::time::Instant::now() < deadline,
                "the third member never stopped"
            );
            std::thread::sleep(std::time::Duration::from_millis(2));
        }
        let died = std::time::Instant::now();
        hooks.simulate_observer_death();
        let bound = std::time::Duration::from_millis(
            watchdog::SWEEP_DELAYS_MS[watchdog::SWEEP_DELAYS_MS.len() - 1] + 1000,
        );
        while stopped(third.id()) || stopped(paused.id()) {
            assert!(
                died.elapsed() < bound,
                "members still stopped {:?} after the observer's death",
                died.elapsed()
            );
            std::thread::sleep(std::time::Duration::from_millis(2));
        }
        eprintln!(
            "member-stop watchdog: stopped members resumed {:?} after the observer's death",
            died.elapsed()
        );
        assert!(
            wait_bounded(&mut third, &mut hooks, "the third member").success(),
            "the resumed member runs through"
        );
        let _ = paused.kill();
        let _ = paused.wait();
        drop(hooks);
    }
}
