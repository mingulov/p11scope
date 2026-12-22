use crate::attach::capture::{
    CaptureScopeCoverage, CaptureTargets, CleanupSummary, CookieQuery, DiscoveryBatch,
    ExtendReceipt, ExtendWindow, NativeDomainId, ReadWindow, WitnessBatch,
};
use crate::discovery::inventory_attach_set::TargetDelta;
use crate::inventory_capture::{CaptureLane, Stopped};
use anyhow::ensure;
use std::cell::Cell;
use std::collections::BTreeMap;
use std::process::{Child, Command, Stdio};
use std::rc::Rc;
use std::time::{Duration, Instant};

// ---------------------------------------------------------------------------
// Held-call fixture, duplicated from `privileged_tests.rs`
// (task/v060-wp7-stop-races base f939a5873; spans noted per item).
// ---------------------------------------------------------------------------

// --- spans 23-44: softhsm probe + ledger source ---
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

// --- spans 46-193: Workload build + LedgerProcess ---
/// A private directory with one initialized SoftHSM2 token. Trimmed from
/// the original `Workload`: this cell's processes are all live-joint, so
/// the inventory-ledger binaries and their spawn helper stay behind.
struct Workload {
    dir: tempfile::TempDir,
    conf: PathBuf,
}

impl Workload {
    fn build() -> Result<Self> {
        ensure!(
            Path::new(softhsm()).exists(),
            "SoftHSM2 provider {} is missing",
            softhsm()
        );
        let dir = tempfile::tempdir()?;
        let tokens = dir.path().join("tokens");
        std::fs::create_dir(&tokens)?;
        let conf = dir.path().join("softhsm2.conf");
        std::fs::write(
            &conf,
            format!(
                "directories.tokendir = {}\nobjectstore.backend = file\nlog.level = ERROR\n",
                tokens.display()
            ),
        )?;
        let status = Command::new("softhsm2-util")
            .args(["--init-token", "--free", "--label", "c51"])
            .args(["--so-pin", "5678", "--pin", "1234"])
            .env("SOFTHSM2_CONF", &conf)
            .stdout(Stdio::null())
            .status()
            .context("running softhsm2-util")?;
        ensure!(status.success(), "softhsm2-util --init-token failed");
        Ok(Self { dir, conf })
    }

    fn path(&self, name: &str) -> PathBuf {
        self.dir.path().join(name)
    }
}

struct LedgerProcess {
    child: Child,
    out: PathBuf,
}

impl LedgerProcess {
    fn pid(&self) -> u32 {
        self.child.id()
    }

    fn has(&self, prefix: &str) -> bool {
        std::fs::read_to_string(&self.out)
            .is_ok_and(|text| text.lines().any(|line| line.starts_with(prefix)))
    }

    fn wait_for(&self, prefix: &str, budget: Duration) -> Result<()> {
        let deadline = Instant::now() + budget;
        while !self.has(prefix) {
            ensure!(
                Instant::now() < deadline,
                "ledger {} never printed {prefix:?}",
                self.out.display()
            );
            std::thread::sleep(Duration::from_millis(20));
        }
        Ok(())
    }
}

impl Drop for LedgerProcess {
    fn drop(&mut self) {
        if let Ok(Some(_)) = self.child.try_wait() {
            return;
        }
        // SIGTERM lets a --hold ledger tear its session down; then reap.
        unsafe {
            libc::kill(self.child.id() as libc::pid_t, libc::SIGTERM);
        }
        let deadline = Instant::now() + Duration::from_secs(5);
        while Instant::now() < deadline {
            if let Ok(Some(_)) = self.child.try_wait() {
                return;
            }
            std::thread::sleep(Duration::from_millis(10));
        }
        let _ = self.child.kill();
        let _ = self.child.wait();
    }
}

// --- spans 1742-1752: monotonic clock ---
fn monotonic_ns() -> u64 {
    let mut stamp = libc::timespec {
        tv_sec: 0,
        tv_nsec: 0,
    };
    assert_eq!(
        unsafe { libc::clock_gettime(libc::CLOCK_MONOTONIC, &mut stamp) },
        0
    );
    stamp.tv_sec as u64 * 1_000_000_000 + stamp.tv_nsec as u64
}

// --- spans 3911-4010: live-joint source + JointWorkload + soft functions ---
fn live_joint_source() -> PathBuf {
    Path::new(env!("CARGO_MANIFEST_DIR")).join("tests/fixtures/object-journal/live-joint.c")
}

/// The R1.6 workload: the standard token setup plus the live-joint fixture
/// workload, its held provider and a private SoftHSM copy. Nothing else on
/// the host maps the copies, so System scope observes exactly these owners.
struct JointWorkload {
    workload: Workload,
    joint: PathBuf,
    held: PathBuf,
    soft_copy: PathBuf,
}

impl JointWorkload {
    fn build() -> Result<Self> {
        let workload = Workload::build()?;
        let joint = workload.path("live-joint");
        let held = workload.path("live-joint-held.so");
        let gcc = |args: &[&str], out: &Path| -> Result<()> {
            let status = Command::new("gcc")
                .args(args)
                .arg("-o")
                .arg(out)
                .arg(live_joint_source())
                .arg("-ldl")
                .status()
                .context("running gcc")?;
            ensure!(status.success(), "gcc {args:?} failed");
            Ok(())
        };
        gcc(&["-O1", "-Wall", "-Wextra", "-Werror"], &joint)?;
        gcc(
            &[
                "-O1",
                "-Wall",
                "-Wextra",
                "-Werror",
                "-shared",
                "-fPIC",
                "-DLIVE_JOINT_HELD_PROVIDER",
            ],
            &held,
        )?;
        let soft_copy = workload.path("soft-copy.so");
        std::fs::copy(softhsm(), &soft_copy).context("copying SoftHSM2")?;
        Ok(Self {
            workload,
            joint,
            held,
            soft_copy,
        })
    }

    fn path(&self, name: &str) -> PathBuf {
        self.workload.path(name)
    }

    /// One live-joint process; its stdout is the ledger file `<cell>.out`.
    /// Reuses the owned-child/deadline helper shape (`LedgerProcess`).
    fn spawn(
        &self,
        cell: &str,
        args: &[&str],
        extra_env: &[(&str, &Path)],
    ) -> Result<LedgerProcess> {
        let out = self.path(&format!("{cell}.out"));
        let mut command = Command::new(&self.joint);
        command
            .args(args)
            .env("SOFTHSM2_CONF", &self.workload.conf)
            .stdin(Stdio::null())
            .stdout(std::fs::File::create(&out)?)
            .stderr(std::fs::File::create(self.path(&format!("{cell}.err")))?);
        for (key, value) in extra_env {
            command.env(key, value);
        }
        let child = command.spawn().context("spawning live-joint")?;
        let process = LedgerProcess { child, out };
        process.wait_for("READY ", Duration::from_secs(30))?;
        Ok(process)
    }
}

/// The fixed SoftHSM call script's functions (every call the b/exec
/// modes make is observed; the CALLS ledger carries the adaptive counts).
const JOINT_SOFT_FUNCTIONS: &[&str] = &[
    "C_Initialize",
    "C_Finalize",
    "C_GetSlotList",
    "C_GetTokenInfo",
    "C_OpenSession",
    "C_CloseSession",
    "C_Login",
    "C_Logout",
    "C_DigestInit",
    "C_Digest",
    "C_SignInit",
    "C_Sign",
    "C_GenerateKey",
];

// --- spans 4012-4106: provider manifest ---

/// A Joint manifest for any owned provider: the live joint-finish cell's
/// recipe (file identity + mapping key + ELF offsets for the named
/// functions), parameterized by provider. That cell's helper is untouched.
fn provider_joint_manifest(
    dir: &Path,
    provider: &Path,
    functions: &[&str],
    file_name: &str,
) -> Result<PathBuf> {
    use p11scope_manifest::identity::{inspect_file, mapping_file_key};
    use scopekit_heldfile::open_object;
    use p11scope_manifest::manifest::*;
    ensure!(
        provider.exists(),
        "provider {} is missing",
        provider.display()
    );
    let file = open_object(provider).map_err(anyhow::Error::msg)?;
    let inspected = inspect_file(&file).map_err(anyhow::Error::msg)?;
    let mapping = mapping_file_key(&file).map_err(anyhow::Error::msg)?;
    let elf = std::fs::File::open(provider)?;
    let snapshot = p11scope_manifest::elf::ElfSnapshot::read(&elf).map_err(anyhow::Error::msg)?;
    let mut offsets = Vec::new();
    for name in functions {
        let fact = snapshot
            .defined_symbol(name)
            .map_err(anyhow::Error::msg)?
            .with_context(|| format!("{} exports no {name}", provider.display()))?;
        offsets.push(fact.file_offset);
    }
    let functions = match pkcs11_module::tables_for(pkcs11_module::Surface::LegacyFunctionList {
        version: cryptoki_sys::CK_VERSION {
            major: 2,
            minor: 40,
        },
    }) {
        pkcs11_module::TableSet::Walk(spans) => spans
            .iter()
            .flat_map(|span| span.fields())
            .map(|field| {
                let resolution = functions
                    .iter()
                    .position(|name| *name == field.name)
                    .map_or(Resolution::NullPointer, |at| Resolution::Resolved {
                        object: 0,
                        file_offset: offsets[at],
                    });
                FunctionRecord {
                    name: field.name.into(),
                    resolution,
                }
            })
            .collect(),
        _ => anyhow::bail!("2.40 is a full standard table"),
    };
    let path = provider.to_str().context("provider path")?.to_string();
    let manifest = Manifest {
        schema: SCHEMA.into(),
        module_path: path.clone(),
        objects: vec![ObjectRecord {
            id: 0,
            path: path.clone(),
            identity: inspected.identity.clone(),
        }],
        provenance_objects: vec![ProvenanceObject {
            path,
            device_major: mapping.device_major,
            device_minor: mapping.device_minor,
            inode: mapping.inode,
            identity: inspected.identity,
        }],
        interface_list: Acquisition::Absent,
        surfaces: vec![SurfaceRecord {
            source: SurfaceSource::LegacyFunctionList,
            acquisition: Acquisition::Ok,
            version: Some(Version {
                major: 2,
                minor: 40,
            }),
            walk: WalkOutcome::Full,
            functions,
        }],
        vendor_interfaces: Vec::new(),
        alias_groups: Vec::new(),
        selection_evidence: Default::default(),
        getters: Vec::new(),
    };
    ensure!(
        crate::manifest_input::validate_structure(&manifest).is_empty(),
        "the {} manifest is well-formed",
        provider.display()
    );
    let manifest_path = dir.join(file_name);
    std::fs::write(&manifest_path, serde_json::to_vec(&manifest)?)?;
    Ok(manifest_path)
}

// --- spans 4108-4588: coordinator, drive, lane, service, ledger, snapshot, reconcile ---
fn system_joint_coordinator(modules: &[PathBuf]) -> Result<InventoryCoordinator<OsProcessSource>> {
    InventoryCoordinator::new(
        Scope::System,
        HookRegistry::builtin(),
        modules.to_vec(),
        vec![],
        OsProcessSource,
        RegistryLimits::default_limits(),
    )
}

/// Native discovery passes until `done` says stop (adapter records and
/// mapped edges for the owned processes, the Joint machine's binding
/// input). The native lane stops afterwards; its records persist in the
/// coordinator.
fn drive_native_passes_until(
    coordinator: &mut InventoryCoordinator<OsProcessSource>,
    done: &mut dyn FnMut(u64) -> Result<bool>,
) -> Result<()> {
    let probe = Probe::new(FacadeLane::prepare(
        crate::attach::capture::CaptureScope::System,
        coordinator.attach_set().budget(),
        crate::attach::BackendSelection::Auto,
        coordinator.provider_info_requested(),
    )?);
    let lane = NativeLane::start(probe, coordinator, LaneWindows::PROVISIONAL, None)
        .map_err(|(_, reason)| anyhow::anyhow!("{reason}"))?;
    drive(coordinator, InspectScope::System, lane, done)?;
    Ok(())
}

/// Native discovery until every listed pid has a mapped edge (bounded:
/// at most ten short drives; each drive stops its own lane while the
/// coordinator's records accumulate).
fn drive_until_mapped(
    coordinator: &mut InventoryCoordinator<OsProcessSource>,
    pids: &[u32],
) -> Result<()> {
    for round in 0..10 {
        if pids.iter().all(|pid| has_mapped_edge(coordinator, *pid)) {
            return Ok(());
        }
        drive_native_passes_until(coordinator, &mut |passes| Ok(passes >= 4))?;
        let mapped = pids
            .iter()
            .filter(|pid| has_mapped_edge(coordinator, **pid))
            .count();
        eprintln!(
            "JOINT_R16 r16-map round={round} mapped={}/{}",
            mapped,
            pids.len()
        );
    }
    ensure!(
        pids.iter().all(|pid| has_mapped_edge(coordinator, *pid)),
        "every owner maps before attach"
    );
    Ok(())
}

fn caller_of(
    coordinator: &InventoryCoordinator<OsProcessSource>,
    pid: u32,
) -> Result<crate::discovery::caller_registry::CallerId> {
    coordinator
        .adapter()
        .live_id(pid)
        .with_context(|| format!("pid {pid} was never admitted"))
}

fn module_of(
    coordinator: &InventoryCoordinator<OsProcessSource>,
    substr: &str,
) -> Result<crate::discovery::caller_registry::ModuleId> {
    coordinator
        .registry()
        .modules()
        .find(|module| module.paths.iter().any(|path| path.contains(substr)))
        .map(|module| module.id)
        .with_context(|| format!("no module matching {substr:?}"))
}

fn has_mapped_edge(coordinator: &InventoryCoordinator<OsProcessSource>, pid: u32) -> bool {
    let Some(id) = coordinator.adapter().live_id(pid) else {
        return false;
    };
    coordinator
        .registry()
        .edges_of(id)
        .any(|edge| edge.mapping == crate::discovery::caller_registry::MappingState::Mapped)
}

/// Start the production semantic lane over the manifests and initialize
/// its Joint machine, before any lane tick (initialization refuses once
/// ticks or stashed refresh exist).
fn start_joint_lane(
    coordinator: &mut InventoryCoordinator<OsProcessSource>,
    manifests: Vec<PathBuf>,
) -> Result<crate::inventory_semantics::AttestedSemanticLane> {
    coordinator.set_semantic_manifests(manifests);
    let attach_subset = coordinator
        .prepare_semantic_subset()
        .subset
        .context("the attach subset prepares")?;
    let convert_subset = coordinator
        .prepare_semantic_subset()
        .subset
        .context("the conversion subset prepares")?;
    let scope = Scope::System;
    // The wedge needs Joint births, which need the linked journal
    // session; `None` would seal S1 and every case would preclude below.
    let journal = crate::attach::journal::JournalSpec { key_sizes: false };
    let mut lane = crate::inventory_semantics::AttestedSemanticLane::start_live(
        attach_subset,
        convert_subset,
        &scope,
        crate::attach::BackendSelection::Auto,
        Some(&journal),
    )
    .map_err(|refusal| anyhow::anyhow!("live lane attaches: {refusal}"))?;
    ensure!(lane.is_live(), "the lane owns its live session");
    lane.initialize_joint(coordinator)
        .map_err(|refusal| anyhow::anyhow!("the joint machine initializes: {refusal}"))?;
    ensure!(lane.has_joint_machine(), "the machine initializes live");
    joint_drive_line(&lane, coordinator, "r16-lane", "started");
    Ok(lane)
}

/// Flag-on variant of [`start_joint_lane`], duplicated from
/// `privileged_tests.rs` (`start_joint_lane_with_journal`): the lane
/// starts with a journal request, so on a journal build the session
/// seals linked. The seal-pending cell needs linked births; the
/// stop-after-last-waiter matrix above keeps its S1 starter.
fn start_joint_lane_with_journal(
    coordinator: &mut InventoryCoordinator<OsProcessSource>,
    manifests: Vec<PathBuf>,
) -> Result<crate::inventory_semantics::AttestedSemanticLane> {
    ensure!(
        env!("P11SCOPE_JOURNAL_ENABLED") == "1",
        "a linked lane requires P11SCOPE_JOURNAL=1"
    );
    coordinator.set_semantic_manifests(manifests);
    let attach_subset = coordinator
        .prepare_semantic_subset()
        .subset
        .context("the attach subset prepares")?;
    let convert_subset = coordinator
        .prepare_semantic_subset()
        .subset
        .context("the conversion subset prepares")?;
    let scope = Scope::System;
    let spec = crate::attach::journal::JournalSpec { key_sizes: false };
    let mut lane = crate::inventory_semantics::AttestedSemanticLane::start_live(
        attach_subset,
        convert_subset,
        &scope,
        crate::attach::BackendSelection::Auto,
        Some(&spec),
    )
    .map_err(|refusal| anyhow::anyhow!("linked live lane attaches: {refusal}"))?;
    ensure!(lane.is_live(), "the lane owns its live session");
    lane.initialize_joint(coordinator)
        .map_err(|refusal| anyhow::anyhow!("the joint machine initializes: {refusal}"))?;
    ensure!(lane.has_joint_machine(), "the machine initializes live");
    joint_drive_line(&lane, coordinator, "r16-lane", "started-linked");
    Ok(lane)
}

/// One JOINT_R16 drive-state line: the lane gates plus the machine's
/// retained phase/demand, before every driven step (and after a
/// refusal, where the retained phase names the exact failing step).
fn joint_drive_line(
    lane: &crate::inventory_semantics::AttestedSemanticLane,
    coordinator: &InventoryCoordinator<OsProcessSource>,
    tag: &str,
    step: &str,
) {
    eprintln!(
        "JOINT_R16 {tag} step={step} {}",
        joint_drive_text(lane, coordinator)
    );
}

/// The drive-state fields of one JOINT_R16 line (also the no-feed
/// probe's `drive`).
fn joint_drive_text(
    lane: &crate::inventory_semantics::AttestedSemanticLane,
    coordinator: &InventoryCoordinator<OsProcessSource>,
) -> String {
    let (live, gated, finished, ticks, phase, demand, work, base, staging) =
        lane.joint_drive_state_for_test();
    let work = work.map_or_else(
        || "-".to_string(),
        |(attempted, pending)| format!("{attempted}/{pending}"),
    );
    let staging = staging.map_or_else(|| "-".to_string(), |detail| detail.to_string());
    let stuck = lane.joint_stuck_diagnostic_for_test();
    let stuck = stuck.as_deref().unwrap_or("-");
    let trip = lane.joint_guard_trip_for_test().unwrap_or("-");
    format!(
        "live={} gated={} finished={} ticks={ticks} \
         phase={phase} demand={demand} work={work} base={base} staging={staging} \
         revision={} feeds={} stuck={stuck} trip={trip}",
        u8::from(live),
        u8::from(gated),
        u8::from(finished),
        coordinator.registry().published_revision(),
        coordinator.registry().joint_feeds(),
    )
}

/// What the cell sampled when a case produced no Joint feeds: the two
/// branch inputs, the unlinked-backstop count, the first birth
/// capacity refusal, the drive state and every registry gap by
/// (subject, reason) with its count (repeats included, like the typed
/// counters below). Carried in the verdict record so a no-feed refusal
/// names its evidence instead of "unexplained".
#[derive(Debug, Clone, PartialEq, Eq, serde::Serialize)]
struct NoFeedProbe {
    joint_feeds: u64,
    journal_linked: bool,
    backstop_routed: u64,
    birth_capacity: Option<String>,
    drive: String,
    gaps: Vec<NoFeedGap>,
    /// Typed no-feed causes, each counted with repeats: the held
    /// caller's `no_receipt` deferrals, the caller-less `partition`
    /// receipt refusals, the lane's disclosed shed split into calls not
    /// proven foreign (`shed`) and calls proven foreign
    /// (`foreign_shed`), and the Joint feeds that fell back to S1
    /// (`fallback`, the `joint_fallback_*` endings).
    no_receipt: u64,
    partition: u64,
    shed: u64,
    foreign_shed: u64,
    fallback: u64,
}

#[derive(Debug, Clone, PartialEq, Eq, serde::Serialize)]
struct NoFeedGap {
    subject: String,
    reason: String,
    count: u64,
}

fn no_feed_probe(
    lane: &crate::inventory_semantics::AttestedSemanticLane,
    coordinator: &InventoryCoordinator<OsProcessSource>,
    held: crate::discovery::caller_registry::CallerId,
) -> NoFeedProbe {
    let registry = coordinator.registry();
    let starved = receipt_starvation(coordinator, held);
    let shed = lane_shed_split(coordinator, lane.shed_calls_disclosed());
    NoFeedProbe {
        joint_feeds: registry.joint_feeds() as u64,
        journal_linked: registry.journal_linked(),
        backstop_routed: registry.joint_backstop_routed(),
        birth_capacity: registry
            .first_birth_capacity()
            .map(|latch| format!("{latch:?}")),
        drive: joint_drive_text(lane, coordinator),
        gaps: no_feed_gaps_from(
            registry
                .gaps()
                .iter()
                .zip(registry.gap_repeats().iter())
                .map(|(gap, repeats)| (gap.subject.as_str(), gap.reason.as_str(), *repeats)),
        ),
        no_receipt: starved.no_receipt,
        partition: starved.partition,
        shed: shed.unproven,
        foreign_shed: shed.foreign,
        fallback: joint_fallbacks(coordinator),
    }
}

/// Every gap by (subject, reason), summing repeats, so a row's count is
/// the same unit as the typed counters (never one per registry entry).
fn no_feed_gaps_from<'a>(gaps: impl Iterator<Item = (&'a str, &'a str, u64)>) -> Vec<NoFeedGap> {
    let mut counts: BTreeMap<(String, String), u64> = BTreeMap::new();
    for (subject, reason, repeats) in gaps {
        let count = counts
            .entry((subject.to_string(), reason.to_string()))
            .or_default();
        *count = count.saturating_add(repeats);
    }
    counts
        .into_iter()
        .map(|((subject, reason), count)| NoFeedGap {
            subject,
            reason,
            count,
        })
        .collect()
}

/// Drive one Running transaction to publication through the real lane
/// APIs (the future on-tick path, called directly): one begin, bounded
/// service/poll slices, exactly one published revision.
fn service_to_published(
    lane: &mut crate::inventory_semantics::AttestedSemanticLane,
    coordinator: &mut InventoryCoordinator<OsProcessSource>,
    engine_changed: bool,
    tag: &str,
) -> Result<u64> {
    use crate::inventory_semantics::{JointServiceMode, JointWorkBudget};
    joint_drive_line(lane, coordinator, tag, "begin");
    lane.begin_joint_commit(engine_changed).map_err(|refusal| {
        let reason = match refusal {
            crate::inventory_semantics::JointCommitRefusal::NotInitialized => "not initialized",
            crate::inventory_semantics::JointCommitRefusal::OutstandingRequest => {
                "outstanding request"
            }
            crate::inventory_semantics::JointCommitRefusal::DispositionRequired => {
                "disposition required"
            }
        };
        anyhow::anyhow!("{tag}: begin refused: {reason}")
    })?;
    let revision_before = coordinator.registry().published_revision();
    let started = Instant::now();
    let mut polls = 0u64;
    loop {
        // The drive line prints before the budget starts: the 10 ms
        // service slice covers the service work, never the logging
        // latency (a slow log, e.g. 9p in a guest, would otherwise
        // exhaust the slice and every service would no-op).
        joint_drive_line(lane, coordinator, tag, &format!("service{polls}"));
        let mut budget = JointWorkBudget {
            remaining_actions: 1024,
            deadline: Instant::now() + Duration::from_millis(10),
        };
        lane.service_joint(&mut *coordinator, JointServiceMode::Running, &mut budget)
            .map_err(|reason| {
                joint_drive_line(lane, coordinator, tag, "service-FAILED");
                anyhow::anyhow!(
                    "{tag}: service refused: {reason} waiters={:?}",
                    lane.joint_stuck_diagnostic_for_test(),
                )
            })?;
        joint_drive_line(lane, coordinator, tag, &format!("poll{polls}"));
        let mut budget = JointWorkBudget {
            remaining_actions: 1024,
            deadline: Instant::now() + Duration::from_millis(10),
        };
        let commit = lane
            .poll_joint_commit(&mut *coordinator, &mut budget)
            .map_err(|reason| {
                joint_drive_line(lane, coordinator, tag, "poll-FAILED");
                anyhow::anyhow!(
                    "{tag}: commit poll refused: {reason} waiters={:?}",
                    lane.joint_stuck_diagnostic_for_test(),
                )
            })?;
        polls += 1;
        if matches!(
            commit,
            crate::discovery::engine::inventory_coordinator::JointCommitProgress::Published(_)
        ) {
            let revision_after = coordinator.registry().published_revision();
            ensure!(
                revision_after == revision_before + 1,
                "{tag}: one published revision per transaction: \
                 {revision_before} -> {revision_after}"
            );
            return Ok(polls);
        }
        let scan_bound =
            crate::semantic_capture::TickLimits::default().pending_for + Duration::from_secs(3);
        ensure!(
            started.elapsed() < scan_bound,
            "{tag}: unpublished after {} polls ({} ms, bound {} ms); \
             stuck audit={:?} h3={:?} waiters={:?}",
            polls,
            started.elapsed().as_millis(),
            scan_bound.as_millis(),
            lane.joint_audit_diagnostic_for_test(),
            coordinator.reference_h3_audit_state(),
            lane.joint_stuck_diagnostic_for_test(),
        );
        ensure!(
            started.elapsed() < Duration::from_secs(120),
            "{tag}: unpublished after 120 s; stuck audit={:?} h3={:?} waiters={:?}",
            lane.joint_audit_diagnostic_for_test(),
            coordinator.reference_h3_audit_state(),
            lane.joint_stuck_diagnostic_for_test(),
        );
    }
}

/// The fixture's CALLS ledger: per-function entered counts, total entered,
/// total failed. The observer's exact populations are checked against
/// these, never against hardcoded counts.
fn ledger_calls(out: &Path) -> Result<(BTreeMap<String, u64>, u64, u64)> {
    let text = std::fs::read_to_string(out)?;
    let mut per_function = BTreeMap::new();
    let mut total = 0u64;
    let mut bad = 0u64;
    for line in text.lines().filter(|line| line.starts_with("CALLS ")) {
        let mut function = None;
        let mut entered = None;
        let mut failed = None;
        for token in line.split_whitespace() {
            if let Some(name) = token.strip_prefix("fn=") {
                function = Some(name.to_string());
            } else if let Some(count) = token.strip_prefix("n=") {
                entered = Some(count.parse::<u64>()?);
            } else if let Some(count) = token.strip_prefix("bad=") {
                failed = Some(count.parse::<u64>()?);
            }
        }
        let (Some(function), Some(entered), Some(failed)) = (function, entered, failed) else {
            anyhow::bail!("unparsable CALLS line: {line:?}")
        };
        *per_function.entry(function).or_insert(0) += entered;
        total += entered;
        bad += failed;
    }
    Ok((per_function, total, bad))
}

/// The first `t=` stamp on a ledger line with the given prefix.
fn ledger_stamp(out: &Path, prefix: &str) -> Result<u64> {
    let text = std::fs::read_to_string(out)?;
    for line in text.lines().filter(|line| line.starts_with(prefix)) {
        for token in line.split_whitespace() {
            if let Some(stamp) = token.strip_prefix("t=") {
                return Ok(stamp.parse::<u64>()?);
            }
        }
    }
    anyhow::bail!("no {prefix:?} stamp in {}", out.display())
}

/// One semantic edge's observable populations.
struct JointEdgeSnapshot {
    api_returns: Option<u64>,
    reduced: u64,
    joint: bool,
    started: Option<u64>,
    completed: Option<u64>,
    /// S1 mechanism rows as (mechanism, attributed calls, errors), by id.
    mechanisms: Vec<(u64, u64, u64)>,
}

fn joint_edge_snapshot(
    coordinator: &InventoryCoordinator<OsProcessSource>,
    pid: u32,
    module_substr: &str,
) -> Result<JointEdgeSnapshot> {
    let caller = caller_of(coordinator, pid)?;
    let module = module_of(coordinator, module_substr)?;
    let record = coordinator
        .registry()
        .instance_semantic_edges()
        .find(|record| record.caller == caller && record.module == module)
        .with_context(|| format!("no semantic edge for pid {pid} on {module_substr:?}"))?;
    let mut mechanisms: Vec<(u64, u64, u64)> = record
        .semantics
        .as_ref()
        .map(|edge| {
            edge.mechanisms()
                .iter()
                .map(|(id, row)| (*id, row.calls, row.errors))
                .collect()
        })
        .unwrap_or_default();
    mechanisms.sort();
    Ok(JointEdgeSnapshot {
        api_returns: record.api_returns,
        reduced: record.feed.reduced(),
        joint: record.feed.mode() == crate::semantics_key_use::FeedMode::Joint,
        started: record.semantics.as_ref().map(|edge| edge.started()),
        completed: record.semantics.as_ref().map(|edge| edge.completed()),
        mechanisms,
    })
}

/// Split a CALLS ledger's entered calls into the semantically admitted
/// population (`api_returns`/`reduced`) and the count-only population.
/// Conversion refuses COUNT_ONLY slots, so the observer's exact semantic
/// populations are the semantic side, never the raw ledger total. Unknown
/// names count as count-only: without a descriptor they have no slot and
/// are never observed.
fn ledger_semantic_split(per_function: &BTreeMap<String, u64>) -> (u64, u64) {
    let mut semantic = 0u64;
    let mut count_only = 0u64;
    for (function, entered) in per_function {
        let admitted = crate::kinds::descriptor(function).is_some_and(|descriptor| {
            descriptor != p11scope_ebpf_common::SlotSemantics::COUNT_ONLY
        });
        if admitted {
            semantic = semantic.saturating_add(*entered);
        } else {
            count_only = count_only.saturating_add(*entered);
        }
    }
    (semantic, count_only)
}

/// Count registry gaps with an exact subject/reason/caller triple,
/// summing repeat counts: the registry publishes one gap row per run
/// and bumps repeats, so identical refusals share a row. This is the
/// disclosed side of an expected refusal (count-only slot, no-receipt
/// admission).
fn count_disclosed_gaps(
    coordinator: &InventoryCoordinator<OsProcessSource>,
    subject: &str,
    reason: &str,
    caller: Option<crate::discovery::caller_registry::CallerId>,
) -> u64 {
    let registry = coordinator.registry();
    registry
        .gaps()
        .iter()
        .zip(registry.gap_repeats().iter())
        .filter(|(gap, _)| gap.subject == subject && gap.reason == reason && gap.caller == caller)
        .map(|(_, repeats)| *repeats)
        .fold(0u64, |total, repeats| total.saturating_add(repeats))
}

/// Entries (not repeats) of caller-less gaps with one subject: the
/// capacity shed that has no counter, and the foreign shed that must be
/// absent in a fixture-only run.
fn count_callerless_gap_entries(
    coordinator: &InventoryCoordinator<OsProcessSource>,
    subject: &str,
) -> usize {
    let gaps = if subject.starts_with("semantic calls unrouted") {
        coordinator.registry().settled_gaps_for_test()
    } else {
        coordinator.registry().gaps()
    };
    gaps.iter()
        .filter(|gap| gap.caller.is_none() && gap.subject == subject)
        .count()
}
