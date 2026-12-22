use crate::discovery::instances::{
    InstanceId, InstanceRouter, ObserveOutcome, RELOAD_NOT_EXCLUDED_LABEL, Route, RouterLimits,
    UnknownReason,
};
use crate::discovery::scan::{CaptureWorkBudget, ScannedModule};
use crate::fixture_guard::DieWithParent as _;
use crate::plan::{AttachPlan, Slot};
use crate::process::{PidPin, ProcessView, ProcessViewId};
use crate::semantic_capture::{
    InvalidationScope, SemanticCapture, TickLimits, TickOutcome, TickReport,
};
use anyhow::ensure;
use p11scope_ebpf_common::{
    EventRecord, ImageIdentity, InstanceRecord, JournalAdmissionControl, SlotSemantics, event_type,
    instance, journal_marker,
};
use p11scope_manifest::elf::{ElfAbi, ElfSnapshot};
use p11scope_manifest::identity::mapping_file_key;
use scopekit_heldfile::open_object;
use p11scope_manifest::maps::{Device, ObjectKey};
use std::collections::{BTreeMap, BTreeSet};
use std::io::{BufRead as _, BufReader, Write as _};
use std::ops::ControlFlow;
use std::process::{Child, ChildStdin, Command, Stdio};
use std::sync::Arc;
use std::sync::mpsc;
use std::time::{Duration, Instant};

const SOURCE: &str = include_str!("../../../tests/fixtures/instance-continuity.c");
/// SoftHSM2 provider layouts across hosts and guest images (Debian
/// multiarch, the /usr/lib layout of the vng guests, Fedora /usr/lib64).
/// The first present one wins; the Debian path is named when none is.
fn softhsm() -> &'static str {
    static FOUND: std::sync::OnceLock<&'static str> = std::sync::OnceLock::new();
    FOUND.get_or_init(|| {
        const CANDIDATES: &[&str] = &[
            "/usr/lib/x86_64-linux-gnu/softhsm/libsofthsm2.so",
            "/usr/lib/softhsm/libsofthsm2.so",
            "/usr/lib64/pkcs11/libsofthsm2.so",
        ];
        CANDIDATES
            .iter()
            .copied()
            .find(|path| Path::new(path).is_file())
            .unwrap_or(CANDIDATES[0])
    })
}
const TAG_MAIN: u64 = 0x7000_0000;
const TAG_SIBLING: u64 = 0x7100_0000;
const TAG_RACE: u64 = 0x7200_0000;

fn compile(directory: &Path, provider: bool) -> Result<PathBuf> {
    compile_for_abi(directory, provider, ElfAbi::Lp64)
}

fn compile_for_abi(directory: &Path, provider: bool, abi: ElfAbi) -> Result<PathBuf> {
    let source = directory.join("instance-continuity.c");
    std::fs::write(&source, SOURCE)?;
    let output = directory.join(if provider { "provider.so" } else { "driver" });
    let mut cc = Command::new("cc");
    cc.args(["-std=c11", "-O2", "-Wall", "-Wextra", "-Werror"]);
    if abi == ElfAbi::Ilp32 {
        cc.arg("-m32");
    }
    if provider {
        cc.args(["-fPIC", "-shared", "-DINSTANCE_PROVIDER"]);
    }
    cc.arg(&source).arg("-o").arg(&output);
    if !provider {
        cc.args(["-ldl", "-lpthread"]);
    }
    let result = cc.output()?;
    ensure!(
        result.status.success(),
        "fixture compilation failed: {}",
        String::from_utf8_lossy(&result.stderr)
    );
    Ok(output)
}

/// One owned workload process with a line-oriented ledger.
struct Target {
    child: Child,
    input: ChildStdin,
    lines: mpsc::Receiver<String>,
    pin: Arc<PidPin>,
    ledger: Vec<String>,
}

impl Target {
    fn spawn(program: &Path, args: &[&std::ffi::OsStr], env: &[(&str, &Path)]) -> Result<Self> {
        let mut command = Command::new(program);
        command
            .args(args)
            .stdin(Stdio::piped())
            .stdout(Stdio::piped());
        for (key, value) in env {
            command.env(key, value);
        }
        command.die_with_parent();
        let mut child = command.spawn()?;
        let input = child.stdin.take().context("fixture stdin")?;
        let output = child.stdout.take().context("fixture stdout")?;
        let (sender, lines) = mpsc::channel();
        std::thread::spawn(move || {
            for line in BufReader::new(output).lines() {
                let Ok(line) = line else { break };
                if sender.send(line).is_err() {
                    break;
                }
            }
        });
        let pin = match PidPin::open(child.id()) {
            Ok(pin) => Arc::new(pin),
            Err(error) => {
                let _ = child.kill();
                let _ = child.wait();
                bail!("pinning fixture: {error}");
            }
        };
        Ok(Self {
            child,
            input,
            lines,
            pin,
            ledger: Vec::new(),
        })
    }

    fn pid(&self) -> u32 {
        self.child.id()
    }

    fn line(&mut self, timeout: Duration) -> Result<String> {
        let line = self
            .lines
            .recv_timeout(timeout)
            .context("fixture ledger line")?;
        ensure!(!line.starts_with("FAIL"), "fixture failed: {line}");
        self.ledger.push(line.clone());
        Ok(line)
    }

    fn command(&mut self, command: u8) -> Result<String> {
        self.input.write_all(&[command])?;
        self.input.flush()?;
        self.line(Duration::from_secs(20))
    }

    fn send(&mut self, command: u8) -> Result<()> {
        self.input.write_all(&[command])?;
        self.input.flush()?;
        Ok(())
    }
}

impl Drop for Target {
    fn drop(&mut self) {
        let _ = self.input.write_all(b"x");
        let deadline = Instant::now() + Duration::from_secs(5);
        while Instant::now() < deadline {
            if let Ok(Some(_)) = self.child.try_wait() {
                return;
            }
            std::thread::sleep(Duration::from_millis(20));
        }
        let _ = self.pin.send_signal(libc::SIGKILL);
        let _ = self.child.wait();
    }
}

/// Pins the provider as the target maps it and plans one slot per function.
fn pin_and_plan(
    pid: u32,
    provider: &Path,
    functions: &[&str],
) -> Result<(ProcessView, PinnedObjects, AttachPlan, ObjectKey)> {
    pin_and_plan_for_abi(pid, provider, functions, ElfAbi::Lp64)
}

fn pin_and_plan_for_abi(
    pid: u32,
    provider: &Path,
    functions: &[&str],
    abi: ElfAbi,
) -> Result<(ProcessView, PinnedObjects, AttachPlan, ObjectKey)> {
    let view = ProcessView::open(ProcessViewId(0), pid).map_err(anyhow::Error::msg)?;
    let file = open_object(provider).map_err(anyhow::Error::msg)?;
    let mapping = mapping_file_key(&file).map_err(anyhow::Error::msg)?;
    let elf = ElfSnapshot::read(&file).map_err(anyhow::Error::msg)?;
    ensure!(elf.abi() == abi);
    let key = ObjectKey {
        device: Device {
            major: mapping.device_major,
            minor: mapping.device_minor,
        },
        inode: mapping.inode,
    };
    let module = ScannedModule {
        table_decode_attempted: false,
        key_is_identity: false,
        module_hint: None,
        mapped_identity: None,
        double_loaded: false,
        same_file_loads: 1,
        pre_copy_up: None,
        view: view.id(),
        mount_namespace: view.mount_namespace(),
        key,
        path: provider.display().to_string(),
        tables_scan_finished: false,
        tables_decode_stopped: false,
        decoder_abi: None,
        exports: vec![],
        tables: vec![],
        interfaces: vec![],
    };
    let (pins, skipped) =
        pin_scanned_view_objects(&view, &[module], &mut CaptureWorkBudget::default())
            .map_err(anyhow::Error::msg)?;
    ensure!(skipped.is_empty(), "owned pin refused: {skipped:?}");
    let pinned = pins.pinned().next().context("owned provider pin")?;
    let mut slots = Vec::new();
    for (index, name) in functions.iter().enumerate() {
        let offset = elf
            .defined_symbol(name)
            .map_err(anyhow::Error::msg)?
            .with_context(|| format!("provider defines {name}"))?
            .file_offset;
        ensure!(elf.is_executable_offset(offset));
        let names = vec![name.to_string()];
        let (descriptor_index, ambiguous) = crate::kinds::descriptor_index(&names);
        ensure!(!ambiguous);
        slots.push(Slot {
            index: index as u32,
            descriptor_index,
            object: pinned.id,
            object_path: provider.display().to_string(),
            file_offset: offset,
            names,
            aliased: false,
            semantics: crate::kinds::DESCRIPTORS[descriptor_index as usize],
            semantic_authorized: true,
            semantic_ambiguous: false,
            fork_safe: false,
            module_ids: vec![],
        });
    }
    let _ = SlotSemantics::COUNT_ONLY;
    Ok((view, pins, AttachPlan::from_slots(slots), key))
}

/// `BPF_ENABLE_STATS(BPF_STATS_RUN_TIME)`: per-program run counts and run
/// time while the returned fd is open, without touching the global sysctl.
fn enable_bpf_stats() -> Result<std::os::fd::OwnedFd> {
    use std::os::fd::FromRawFd as _;
    const BPF_ENABLE_STATS: libc::c_long = 32;
    let mut attr = [0u8; 128];
    // SAFETY: bpf(2) reads `enable_stats.type` (u32 0 = run time) from a
    // zeroed attr of the given size and returns a new fd or -1.
    let fd = unsafe {
        libc::syscall(
            libc::SYS_bpf,
            BPF_ENABLE_STATS,
            attr.as_mut_ptr(),
            attr.len() as libc::c_uint,
        )
    };
    ensure!(
        fd >= 0,
        "BPF_ENABLE_STATS: {}",
        std::io::Error::last_os_error()
    );
    // SAFETY: the kernel returned a fresh fd that this process owns.
    Ok(unsafe { std::os::fd::OwnedFd::from_raw_fd(fd as i32) })
}

/// Run count of the resolved `copy_vma` hook: exactly one of the two slots
/// is active (fixed-slot through the 5-argument shape, `bpf_get_func_ret`
/// on the 6/7-argument shapes), and the wrong slot must never fire.
fn copy_hook_runs(harness: &Harness) -> Result<u64> {
    let mut runs = None;
    for (name, stats) in harness.session.instance_hook_stats()? {
        if name == "p11_inst_vma_copy" || name == super::COPY_VMA_RET_PROGRAM {
            ensure!(runs.is_none(), "both copy_vma hooks are active");
            runs = Some(stats.run_cnt);
        }
    }
    runs.context("neither copy_vma hook is active")
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
struct Routed {
    slot: u32,
    tag: u64,
    route: Route,
}

#[derive(Default, Debug)]
struct ScanStats {
    scans: u64,
    pending_scans: u64,
    unstable: u64,
    total_ns: u128,
    max_ns: u128,
    outcomes: BTreeMap<String, u64>,
}

/// The observer half: one Session, one router, and the scan protocol.
struct Harness {
    session: Session,
    capture: SemanticCapture,
    file_slot: u32,
    offsets: BTreeMap<u32, u64>,

    routed: Vec<Routed>,
    images: Vec<ImageIdentity>,
    retired_images: Vec<p11scope_ebpf_common::ImageIdentity>,
    retired_instances: Vec<InstanceId>,
    retired_tasks: Vec<u64>,
    misses: u64,
    scan: ScanStats,
    events: u64,
}

impl Harness {
    fn start(plan: &AttachPlan, pid: u32, pins: &PinnedObjects) -> Result<Self> {
        Self::start_with_backend(plan, pid, pins, BackendSelection::Singles)
    }

    fn start_with_backend(
        plan: &AttachPlan,
        pid: u32,
        pins: &PinnedObjects,
        backend: BackendSelection,
    ) -> Result<Self> {
        Self::start_with_scope(plan, &Scope::Pid(pid), pins, backend)
    }

    /// Armed twin of [`Harness::start_with_backend`]: the session arms
    /// in-place count-only narrowing at load, so downgrade tests
    /// exercise the production gate.
    fn start_armed_with_backend(
        plan: &AttachPlan,
        pid: u32,
        pins: &PinnedObjects,
        backend: BackendSelection,
    ) -> Result<Self> {
        Self::start_armed_with_scope(plan, &Scope::Pid(pid), pins, backend)
    }

    /// Cgroup-scoped twin of [`Harness::start`]: the same Session start and
    /// the same checks, with the caller's cgroup scope instead of a PID.
    fn start_cgroup(plan: &AttachPlan, scope: &Scope, pins: &PinnedObjects) -> Result<Self> {
        ensure!(
            matches!(scope, Scope::Cgroup { .. }),
            "start_cgroup needs a cgroup scope"
        );
        Self::start_with_scope(plan, scope, pins, BackendSelection::Singles)
    }

    /// Journal-object twin of [`Harness::start`]: the same plan, PID scope
    /// and checks, but the Session loads the production journal object
    /// (the `--key-operations` lane) instead of Detailed. Refuses with the
    /// finite build reason when this build omits the journal. Row reads
    /// only; the journal roots emit linked records, not Detailed events,
    /// so call pumping stays with the ordinary harness.
    fn start_journal(plan: &AttachPlan, pid: u32, pins: &PinnedObjects) -> Result<Self> {
        Self::start_journal_with_scope(plan, &Scope::Pid(pid), pins)
    }

    /// Armed twin of [`Harness::start_journal`]: the session arms
    /// in-place count-only narrowing at load, so downgrade tests
    /// exercise the production gate.
    fn start_journal_armed(plan: &AttachPlan, pid: u32, pins: &PinnedObjects) -> Result<Self> {
        Self::start_journal_armed_with_scope(plan, &Scope::Pid(pid), pins)
    }

    /// Cgroup-scoped twin of [`Harness::start_journal`].
    fn start_journal_cgroup(
        plan: &AttachPlan,
        scope: &Scope,
        pins: &PinnedObjects,
    ) -> Result<Self> {
        ensure!(
            matches!(scope, Scope::Cgroup { .. }),
            "start_journal_cgroup needs a cgroup scope"
        );
        Self::start_journal_with_scope(plan, scope, pins)
    }

    fn start_journal_with_scope(
        plan: &AttachPlan,
        scope: &Scope,
        pins: &PinnedObjects,
    ) -> Result<Self> {
        let spec = super::journal::JournalSpec { key_sizes: false };
        spec.prepare().map_err(anyhow::Error::msg)?;
        let session = Session::start_with_selected(
            plan,
            scope,
            pins,
            CapturePolicy::Allowlisted,
            None,
            None,
            None,
            BackendSelection::Singles,
            None,
            None,
            Some(&spec),
            false,
            false,
            super::require_multi_capable_host(),
            || crate::uretprobe_hazard::admit(None, false),
        )?;
        ensure!(
            session.attach_failures().is_empty(),
            "attach failures: {:?}",
            session.attach_failures()
        );
        let tracking = session.instance_tracking();
        ensure!(
            tracking.refused().is_none(),
            "instance tracking refused: {:?}",
            tracking.refused()
        );
        let object = plan.slots[0].object;
        let watched = tracking
            .watched(object)
            .with_context(|| format!("not watched: {:?}", tracking.watch_refusal(object)))?
            .clone();
        let offsets = plan
            .slots
            .iter()
            .map(|slot| (slot.index, slot.file_offset))
            .collect();
        let capture = SemanticCapture::new(&session, TickLimits::default())?;
        Ok(Self {
            session,
            capture,
            file_slot: watched.file_slot,

            offsets,

            routed: Vec::new(),
            images: Vec::new(),
            retired_images: Vec::new(),
            retired_instances: Vec::new(),
            retired_tasks: Vec::new(),
            misses: 0,
            scan: ScanStats::default(),
            events: 0,
        })
    }

    fn start_journal_armed_with_scope(
        plan: &AttachPlan,
        scope: &Scope,
        pins: &PinnedObjects,
    ) -> Result<Self> {
        let spec = super::journal::JournalSpec { key_sizes: false };
        spec.prepare().map_err(anyhow::Error::msg)?;
        let session = Session::start_with_selected(
            plan,
            scope,
            pins,
            CapturePolicy::Allowlisted,
            None,
            None,
            None,
            BackendSelection::Singles,
            None,
            None,
            Some(&spec),
            false,
            true,
            super::require_multi_capable_host(),
            || crate::uretprobe_hazard::admit(None, false),
        )?;
        ensure!(
            session.attach_failures().is_empty(),
            "attach failures: {:?}",
            session.attach_failures()
        );
        let tracking = session.instance_tracking();
        ensure!(
            tracking.refused().is_none(),
            "instance tracking refused: {:?}",
            tracking.refused()
        );
        let object = plan.slots[0].object;
        let watched = tracking
            .watched(object)
            .with_context(|| format!("not watched: {:?}", tracking.watch_refusal(object)))?
            .clone();
        let offsets = plan
            .slots
            .iter()
            .map(|slot| (slot.index, slot.file_offset))
            .collect();
        let capture = SemanticCapture::new(&session, TickLimits::default())?;
        Ok(Self {
            session,
            capture,
            file_slot: watched.file_slot,

            offsets,

            routed: Vec::new(),
            images: Vec::new(),
            retired_images: Vec::new(),
            retired_instances: Vec::new(),
            retired_tasks: Vec::new(),
            misses: 0,
            scan: ScanStats::default(),
            events: 0,
        })
    }

    fn start_with_scope(
        plan: &AttachPlan,
        scope: &Scope,
        pins: &PinnedObjects,
        backend: BackendSelection,
    ) -> Result<Self> {
        let session = Session::start(
            plan,
            scope,
            pins,
            CapturePolicy::Allowlisted,
            None,
            None,
            None,
            backend,
        )?;
        ensure!(
            session.attach_failures().is_empty(),
            "attach failures: {:?}",
            session.attach_failures()
        );
        let tracking = session.instance_tracking();
        ensure!(
            tracking.refused().is_none(),
            "instance tracking refused: {:?}",
            tracking.refused()
        );
        let object = plan.slots[0].object;
        let watched = tracking
            .watched(object)
            .with_context(|| format!("not watched: {:?}", tracking.watch_refusal(object)))?
            .clone();
        let offsets = plan
            .slots
            .iter()
            .map(|slot| (slot.index, slot.file_offset))
            .collect();
        let capture = SemanticCapture::new(&session, TickLimits::default())?;
        Ok(Self {
            session,
            capture,
            file_slot: watched.file_slot,

            offsets,

            routed: Vec::new(),
            images: Vec::new(),
            retired_images: Vec::new(),
            retired_instances: Vec::new(),
            retired_tasks: Vec::new(),
            misses: 0,
            scan: ScanStats::default(),
            events: 0,
        })
    }

    fn start_armed_with_scope(
        plan: &AttachPlan,
        scope: &Scope,
        pins: &PinnedObjects,
        backend: BackendSelection,
    ) -> Result<Self> {
        let session = Session::start_armed(
            plan,
            scope,
            pins,
            CapturePolicy::Allowlisted,
            None,
            None,
            None,
            backend,
        )?;
        ensure!(
            session.attach_failures().is_empty(),
            "attach failures: {:?}",
            session.attach_failures()
        );
        let tracking = session.instance_tracking();
        ensure!(
            tracking.refused().is_none(),
            "instance tracking refused: {:?}",
            tracking.refused()
        );
        let object = plan.slots[0].object;
        let watched = tracking
            .watched(object)
            .with_context(|| format!("not watched: {:?}", tracking.watch_refusal(object)))?
            .clone();
        let offsets = plan
            .slots
            .iter()
            .map(|slot| (slot.index, slot.file_offset))
            .collect();
        let capture = SemanticCapture::new(&session, TickLimits::default())?;
        Ok(Self {
            session,
            capture,
            file_slot: watched.file_slot,

            offsets,

            routed: Vec::new(),
            images: Vec::new(),
            retired_images: Vec::new(),
            retired_instances: Vec::new(),
            retired_tasks: Vec::new(),
            misses: 0,
            scan: ScanStats::default(),
            events: 0,
        })
    }

    fn record_report(
        &mut self,
        report: TickReport,
        elapsed: u128,
        pending: bool,
    ) -> Option<ObserveOutcome> {
        self.events += report.collected_calls as u64;
        self.scan.scans += report.scans as u64;
        if pending {
            self.scan.pending_scans += report.scans as u64;
        }
        self.scan.total_ns += elapsed;
        self.scan.max_ns = self.scan.max_ns.max(elapsed);
        for refusal in &report.scan_refusals {
            self.scan.unstable += 1;
            *self
                .scan
                .outcomes
                .entry(format!("{refusal:?}"))
                .or_default() += 1;
        }
        for observation in &report.observations {
            *self
                .scan
                .outcomes
                .entry(format!("{observation:?}"))
                .or_default() += 1;
        }
        let last = report.observations.last().cloned();
        for outcome in report.into_outcomes() {
            match outcome {
                TickOutcome::Call(call) => {
                    self.images.push(call.image());
                    self.routed.push(Routed {
                        slot: call.record().event.slot,
                        tag: call.record().event.slot_id,
                        route: call.route(),
                    });
                }
                TickOutcome::Invalidation(change) => match change.scope() {
                    InvalidationScope::ImageRetired(image) => self.retired_images.push(*image),
                    InvalidationScope::InstancesRetired { ids, .. } => {
                        self.retired_instances.extend(ids)
                    }
                    InvalidationScope::TaskRetired(cookie) => self.retired_tasks.push(*cookie),
                    _ => {}
                },
                TickOutcome::Other(_) => {}
            }
        }
        last
    }

    /// Explicit bounded refresh through the production full-image seal path.
    fn scan(&mut self, target: &Target, pending: bool) -> Result<Option<ObserveOutcome>> {
        let started = Instant::now();
        let report = self
            .capture
            .refresh(&mut self.session, target.pin.clone(), 0)?;
        Ok(self.record_report(report, started.elapsed().as_nanos(), pending))
    }

    /// The sole production collect/audit/route/scheduler owns EVENTS and all
    /// pending records. This harness records its opaque outputs only.
    fn pump(&mut self, target: &Target) -> Result<usize> {
        let started = Instant::now();
        let report = self
            .capture
            .tick(&mut self.session, std::slice::from_ref(&target.pin))?;
        let count = report.collected_calls;
        self.record_report(report, started.elapsed().as_nanos(), true);
        while self.session.discovery_dequeue()?.is_some() {}
        // Diagnostic only; the production tick already audited exact IDs and
        // each hook miss counter before granting any cached join.
        self.misses = self
            .session
            .instance_hook_stats()?
            .iter()
            .map(|(_, stats)| stats.recursion_misses)
            .sum();
        Ok(count)
    }

    fn joined_ids(&self) -> BTreeSet<InstanceId> {
        self.routed
            .iter()
            .filter_map(|routed| match routed.route {
                Route::Joined(id) => Some(id),
                _ => None,
            })
            .collect()
    }

    /// Ground truth from the call's own tag: (handle family, generation).
    /// Returns the instance IDs that were joined with more than one truth.
    fn false_joins(&self) -> BTreeMap<InstanceId, BTreeSet<(u64, u64)>> {
        let mut truth: BTreeMap<InstanceId, BTreeSet<(u64, u64)>> = BTreeMap::new();
        for routed in &self.routed {
            if let Route::Joined(id) = routed.route {
                truth
                    .entry(id)
                    .or_default()
                    .insert((routed.tag & 0xff00_0000, routed.tag & 0x00ff_ffff));
            }
        }
        truth.retain(|_, truths| truths.len() > 1);
        truth
    }

    fn unknown_reasons(&self) -> BTreeMap<String, u64> {
        let mut reasons = BTreeMap::new();
        for routed in &self.routed {
            if let Route::Unknown(reason) = routed.route {
                *reasons.entry(format!("{reason:?}")).or_default() += 1;
            }
        }
        reasons
    }

    fn take_routed(&mut self) -> Vec<Routed> {
        std::mem::take(&mut self.routed)
    }

    /// The image identities of the drained calls, index-aligned with the
    /// [`Harness::take_routed`] vector taken at the same point: every Call
    /// outcome pushes exactly one of each, in order.
    fn take_images(&mut self) -> Vec<ImageIdentity> {
        std::mem::take(&mut self.images)
    }
}

fn single_join(routed: &[Routed]) -> Result<InstanceId> {
    let ids: BTreeSet<_> = routed
        .iter()
        .map(|routed| match routed.route {
            Route::Joined(id) => Ok(id),
            other => Err(anyhow!("call slot {} not joined: {other:?}", routed.slot)),
        })
        .collect::<Result<_>>()?;
    ensure!(ids.len() == 1, "expected one instance, got {ids:?}");
    Ok(*ids.iter().next().expect("one id"))
}

fn pump_until(harness: &mut Harness, target: &Target, calls: usize) -> Result<Vec<Routed>> {
    let deadline = Instant::now() + Duration::from_secs(10);
    while harness.routed.len() < calls {
        harness.pump(target)?;
        ensure!(
            Instant::now() < deadline,
            "timed out waiting for {calls} routed calls ({} so far)",
            harness.routed.len()
        );
        std::thread::sleep(Duration::from_millis(5));
    }
    Ok(harness.take_routed())
}

/// Bounded wait for routed outcomes without demanding joins: returns
/// whatever the router settled (joined or unknown) once `calls`
/// outcomes exist, or fails at the budget. For cells where the
/// expected outcome is an unjoined call that must arrive promptly.
fn pump_until_routed(
    harness: &mut Harness,
    target: &Target,
    calls: usize,
    budget: Duration,
) -> Result<Vec<Routed>> {
    let deadline = Instant::now() + budget;
    while harness.routed.len() < calls {
        harness.pump(target)?;
        ensure!(
            Instant::now() < deadline,
            "timed out waiting for {calls} routed calls ({} so far)",
            harness.routed.len()
        );
        std::thread::sleep(Duration::from_millis(5));
    }
    Ok(harness.take_routed())
}

/// A compiled provider+driver and a spawned `cmd` target answering READY.
/// The tempdir lives as long as the setup, so the target's files survive.
struct CmdSetup {
    _directory: tempfile::TempDir,
    provider: PathBuf,
    target: Target,
}

fn spawn_cmd_target() -> Result<CmdSetup> {
    let directory = tempfile::tempdir()?;
    let provider = compile(directory.path(), true)?;
    let driver = compile(directory.path(), false)?;
    let mut target = Target::spawn(&driver, &["cmd".as_ref(), provider.as_os_str()], &[])?;
    let ready = target.line(Duration::from_secs(10))?;
    ensure!(ready.starts_with("READY"), "{ready}");
    Ok(CmdSetup {
        _directory: directory,
        provider,
        target,
    })
}

fn held_object_tid(target: &mut Target) -> Result<u32> {
    let held = target.command(b'o')?;
    let mut fields = held.split_whitespace();
    ensure!(
        fields.next() == Some("OHELD"),
        "object entry ledger: {held}"
    );
    let tid: u32 = fields.next().context("object call worker tid")?.parse()?;
    ensure!(tid != 0 && tid != target.pid() && fields.next().is_none());
    Ok(tid)
}

#[test]
fn instance_object_call_gate_reports_owned_tid_and_returns() -> Result<()> {
    let CmdSetup {
        _directory,
        provider: _,
        mut target,
    } = spawn_cmd_target()?;
    held_object_tid(&mut target)?;
    ensure!(target.command(b'u')? == "UNHELD 0 0");
    // Existing ordinary held-call commands keep their original protocol.
    ensure!(target.command(b'b')? == "HELD");
    ensure!(target.command(b'u')? == "UNHELD 0 3");
    Ok(())
}

fn object_call_evidence(session: &Session) -> Result<(u64, u64, u64)> {
    use p11scope_ebpf_common::{
        EVIDENCE_RING_LOSS, EVIDENCE_SEMANTIC_CAPTURE_FAILURES, EVIDENCE_UNMATCHED_RETURNS,
    };
    let map: PerCpuArray<_, u64> =
        PerCpuArray::try_from(session.ebpf.map("EVIDENCE").context("EVIDENCE")?)?;
    let total = |index| -> Result<u64> { Ok(map.get(&index, 0)?.iter().copied().sum()) };
    Ok((
        total(EVIDENCE_RING_LOSS)?,
        total(EVIDENCE_UNMATCHED_RETURNS)?,
        total(EVIDENCE_SEMANTIC_CAPTURE_FAILURES)?,
    ))
}

/// In-place downgrade (A′) cell readers: exact per-slot call counts,
/// the narrowing switch cell, and the link inventory.
fn downgrade_slot_stats(session: &Session, slot: u32) -> Result<(u64, u64)> {
    let stats: PerCpuArray<_, p11scope_ebpf_common::SlotStats> =
        PerCpuArray::try_from(session.ebpf.map("STATS").context("STATS")?)?;
    let mut entered = 0u64;
    let mut returned = 0u64;
    for cpu in stats.get(&slot, 0)?.iter() {
        entered = entered.saturating_add(cpu.entered);
        returned = returned.saturating_add(cpu.returned);
    }
    Ok((entered, returned))
}

fn downgrade_switch_cell(session: &Session, slot: u32) -> Result<u32> {
    let gate: aya::maps::Array<_, u32> = aya::maps::Array::try_from(
        session
            .ebpf
            .map("SLOT_COUNT_ONLY")
            .context("SLOT_COUNT_ONLY")?,
    )?;
    Ok(gate.get(&slot, 0)?)
}
