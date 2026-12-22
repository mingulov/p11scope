
/// R1.4 live-machine joint-finish cell: a real semantic lane over a
/// SoftHSM2 ledger target drives the T14 finish driver from begin
/// to Published to WoundDown. The begin returning Ok (M1) and the
/// poll reaching Published (M3) are the only arms unit tests cannot
/// build a live machine for; both are asserted here, then the lane
/// finishes H0, winds down and hands its session over. Prints
/// JOINT_LIVE lines. Root BPF lane, serial.
#[test]
#[ignore = "privileged: live joint machine begin to Published to WoundDown through the T14 driver"]
fn privileged_joint_driver_live_finish_begin_poll_wound_down_lp64() -> Result<()> {
    use anyhow::Context as _;
    use std::time::{Duration, Instant};

    let workload = Workload::build()?;
    let gate = workload.path("gate");
    let gate_arg = gate.to_str().context("gate path")?.to_string();
    let target = workload.spawn(
        "target",
        &[
            "mech",
            "--cell",
            "T",
            "--module",
            softhsm(),
            "--iters",
            "2",
            "--gate",
            &gate_arg,
            "--hold",
        ],
    )?;
    let manifest = softhsm_joint_manifest(&workload)?;
    let mut coordinator = pid_coordinator(target.pid(), Path::new(softhsm()))?;
    coordinator.set_semantic_manifests(vec![manifest]);
    let scope = Scope::Pid(target.pid());
    let attach_subset = coordinator
        .prepare_semantic_subset()
        .subset
        .context("the SoftHSM2 subset prepares")?;
    let convert_subset = coordinator
        .prepare_semantic_subset()
        .subset
        .context("the conversion subset prepares")?;
    let mut lane = crate::inventory_semantics::AttestedSemanticLane::start_live(
        attach_subset,
        convert_subset,
        &scope,
        crate::attach::BackendSelection::Auto,
        None,
    )
    .map_err(|refusal| anyhow::anyhow!("live lane attaches: {refusal}"))?;
    ensure!(lane.is_live(), "the lane owns its live session");
    ensure!(
        !lane.has_joint_machine(),
        "no machine before initialization"
    );
    lane.initialize_joint(&mut coordinator)
        .map_err(|refusal| anyhow::anyhow!("the joint machine initializes: {refusal}"))?;
    ensure!(lane.has_joint_machine(), "the machine initializes live");
    eprintln!("JOINT_LIVE attach=ok machine=ok");

    // Let the ledgered calls flow, then drive the T14 finish driver.
    if !gate.exists() {
        std::fs::write(&gate, b"")?;
    }
    let started = Instant::now();
    while !target.has("DONE ") {
        ensure!(
            started.elapsed() < Duration::from_secs(120),
            "the ledger never finished: {:?}",
            target.lines()
        );
        std::thread::sleep(Duration::from_millis(250));
    }
    let mut driver = ClassicDriver {
        coordinator: &mut coordinator,
        inventory_scope: Some(InventoryScope::Pid(target.pid())),
        scope: InventoryRunScope::Pid(target.pid()),
        seal_scope: Scope::Pid(target.pid()),
        cgroup: None,
        max_scan_pids: None,
        guard: UnavailableImageGuard,
        deadline: None,
        attach_backend: crate::attach::BackendSelection::Auto,
        display: None,
        semantic: Some(lane),
        scan_seal_pending: false,
        scan_seal_settle: super::ScanSealSettle::default(),
        semantic_staged: false,
        seated_summary: None,
        second_signal: None,
        lifecycle: crate::inventory_promotion::lifecycle::SelectedLifecycleService::new(),
        completion_source: None,
        pending_install: None,
        installed_promotion: None,
        retiring: None,
        identity: None,
        joint_finish: JointFinishDriver::NotBegun,
        stop_requested: false,
        prearm_stop_probe: None,
        prearm_probe_stop: None,
        joint_first_error: None,
        suspended: false,
        joint_commit_pending: false,
        joint_tick_refusal: None,
        joint_commit_retries: 0,
        #[cfg(test)]
        terminal_seq_calls: 0,
        #[cfg(test)]
        reclaim_calls: Vec::new(),
        #[cfg(test)]
        joint_begin_calls: 0,
        #[cfg(test)]
        joint_step_calls: 0,
        #[cfg(test)]
        joint_commit_polls: 0,
        #[cfg(test)]
        take_promotion_work_calls: 0,
        #[cfg(test)]
        drive_pending_install_calls: 0,
        #[cfg(test)]
        service_caller_metadata_calls: 0,
        #[cfg(test)]
        commit_calls: 0,
    };
    driver.begin_final_joint_finish();
    ensure!(
        driver.joint_finish == JointFinishDriver::Polling,
        "M1: the live begin returns Ok and polls, got {:?}",
        driver.joint_finish
    );
    ensure!(
        !driver
            .semantic
            .as_ref()
            .expect("lane")
            .joint_finish_disposition_required(),
        "M1: the Ok begin latches nothing"
    );
    eprintln!("JOINT_LIVE begin=ok polling");

    let mut polls = 0;
    loop {
        let outcome = {
            let (coordinator, semantic, finish, first_error) = (
                &mut *driver.coordinator,
                &mut driver.semantic,
                &mut driver.joint_finish,
                &mut driver.joint_first_error,
            );
            ClassicDriver::step_begun_joint_finish(semantic, finish, coordinator, first_error)
        };
        polls += 1;
        // The publish lands in the driver state; the step outcome
        // only reports staying, wound-down or abandoned.
        if driver.joint_finish == JointFinishDriver::Published {
            break;
        }
        ensure!(
            !matches!(outcome, JointStepOutcome::Abandoned),
            "M3: the live poll never abandons"
        );
        ensure!(
            polls < 200,
            "M3: the live poll reaches Published within 200 polls"
        );
    }
    ensure!(
        driver.joint_finish == JointFinishDriver::Published,
        "M3: the live poll publishes, got {:?} after {polls} polls",
        driver.joint_finish
    );
    eprintln!("JOINT_LIVE published_after={polls}");

    // H0 stops through the production finish path, then the detach
    // joins and the session hands over.
    {
        let (coordinator, semantic) = (&mut *driver.coordinator, &mut driver.semantic);
        let lane = semantic.as_mut().expect("lane");
        if let Some(finish) = lane.finish_semantic_stop() {
            coordinator.stage_semantic_batch(finish);
            lane.note_semantic_staged();
            commit_semantic_finish(coordinator, lane)?;
            lane.note_semantic_published();
        }
        ensure!(lane.is_finished(), "H0 stops");
    }
    let mut wound_polls = 0;
    loop {
        let (coordinator, semantic) = (&mut *driver.coordinator, &mut driver.semantic);
        let lane = semantic.as_mut().expect("lane");
        match lane.poll_wound_down(coordinator, &mut std::io::sink()) {
            Ok(true) => break,
            Ok(false) => {}
            Err(refusal) => anyhow::bail!("the live wound-down never refuses: {refusal}"),
        }
        wound_polls += 1;
        ensure!(wound_polls < 600, "the live detach joins within 600 polls");
        std::thread::sleep(Duration::from_millis(10));
    }
    let lane = driver.semantic.as_mut().expect("lane");
    let session = lane
        .take_joined_session()
        .map_err(|refusal| anyhow::anyhow!("the wound-down lane hands its session: {refusal}"))?;
    ensure!(session.is_some(), "the live take hands the session");
    eprintln!("JOINT_LIVE wound_down_after={wound_polls} take=some");
    Ok(())
}

/// Live lane-wrapper cell: the running re-arm wrapper takes the live
/// machine out of its lane, calls the re-arm, and re-seats it. Unit
/// tests cannot build a live lane (no Session without attach), so this
/// cell executes the production take/reinsert path on a real attached
/// lane: a fresh (Runnable, unlatched) machine round-trips with `None`,
/// stays seated, and stages no re-arm gap. The latched interior is
/// pinned by the unprivileged machine twins; seated-ness cannot change
/// it (the abandon's only lane touches are the shed counter and a
/// read). Prints JOINT_LIVE lines. Root BPF lane, serial.
#[test]
#[ignore = "privileged: live re-arm wrapper round-trips its machine"]
fn privileged_joint_rearm_wrapper_roundtrips_live_machine() -> Result<()> {
    use anyhow::Context as _;

    let workload = Workload::build()?;
    let gate = workload.path("gate");
    let gate_arg = gate.to_str().context("gate path")?.to_string();
    let target = workload.spawn(
        "target",
        &[
            "mech",
            "--cell",
            "T",
            "--module",
            softhsm(),
            "--iters",
            "2",
            "--gate",
            &gate_arg,
            "--hold",
        ],
    )?;
    let manifest = softhsm_joint_manifest(&workload)?;
    let mut coordinator = pid_coordinator(target.pid(), Path::new(softhsm()))?;
    coordinator.set_semantic_manifests(vec![manifest]);
    let scope = Scope::Pid(target.pid());
    let attach_subset = coordinator
        .prepare_semantic_subset()
        .subset
        .context("the SoftHSM2 subset prepares")?;
    let convert_subset = coordinator
        .prepare_semantic_subset()
        .subset
        .context("the conversion subset prepares")?;
    let mut lane = crate::inventory_semantics::AttestedSemanticLane::start_live(
        attach_subset,
        convert_subset,
        &scope,
        crate::attach::BackendSelection::Auto,
        None,
    )
    .map_err(|refusal| anyhow::anyhow!("live lane attaches: {refusal}"))?;
    ensure!(lane.is_live(), "the lane owns its live session");
    lane.initialize_joint(&mut coordinator)
        .map_err(|refusal| anyhow::anyhow!("the joint machine initializes: {refusal}"))?;
    ensure!(lane.has_joint_machine(), "the machine initializes live");
    let (live, _gated, _finished, _ticks, phase, demand, _work, _base, _staging) =
        lane.joint_drive_state_for_test();
    ensure!(live, "the drive state sees the live lane");
    ensure!(
        phase == "Idle" && demand == "None",
        "the fresh machine is Idle with no demand, got {phase}/{demand}"
    );
    // The wrapper's live take/reinsert path executes here: a fresh
    // machine admits no re-arm and comes back seated.
    let rearmed = lane.rearm_joint_after_running_refusal(&mut coordinator, "semantic_unavailable");
    ensure!(
        rearmed.is_none(),
        "a fresh machine admits no re-arm, got {rearmed:?}"
    );
    ensure!(
        lane.has_joint_machine(),
        "the wrapper re-seated its machine"
    );
    let (_live, _gated, _finished, _ticks, phase, demand, _work, _base, _staging) =
        lane.joint_drive_state_for_test();
    ensure!(
        phase == "Idle" && demand == "None",
        "the round-trip changes no machine state, got {phase}/{demand}"
    );
    ensure!(
        coordinator
            .registry()
            .staged_scope_gaps_for_test()
            .iter()
            .all(|(subject, _)| subject != "semantic quantum abandoned; lane continues"),
        "the round-trip stages no re-arm gap"
    );
    eprintln!("JOINT_LIVE wrapper=roundtrip machine=seated");
    Ok(())
}

// ---------------------------------------------------------------------------
// R1.6 live Joint root cells: the production classic Session with Joint on,
// over the owned live-joint provider workload. System scope with private
// provider copies (a SoftHSM copy plus the fixture's held provider), so
// exactly the owned processes are observed and every population is exact.
// Each cell drives native discovery passes first (adapter records and
// mapped edges, the machine's binding input), then starts the semantic
// lane, initializes the Joint machine, and drives service/commit/finish
// through the real lane APIs directly; the production on-tick wiring that
// will call the same APIs is a separate pending task. Diagnostics print
// as JOINT_R16 lines.
// ---------------------------------------------------------------------------

use std::collections::BTreeMap;
use std::time::{Duration, Instant};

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
        command.die_with_parent();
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
    let mut lane = crate::inventory_semantics::AttestedSemanticLane::start_live(
        attach_subset,
        convert_subset,
        &scope,
        crate::attach::BackendSelection::Auto,
        None,
    )
    .map_err(|refusal| anyhow::anyhow!("live lane attaches: {refusal}"))?;
    ensure!(lane.is_live(), "the lane owns its live session");
    lane.initialize_joint(coordinator)
        .map_err(|refusal| anyhow::anyhow!("the joint machine initializes: {refusal}"))?;
    ensure!(lane.has_joint_machine(), "the machine initializes live");
    joint_drive_line(&lane, coordinator, "r16-lane", "started");
    Ok(lane)
}

/// Flag-on variant of [`start_joint_lane`]: the lane starts with a
/// journal request, so on a journal build the session seals linked.
/// Requires `P11SCOPE_JOURNAL=1`; the twins ensure it loudly.
fn start_joint_lane_with_journal(
    coordinator: &mut InventoryCoordinator<OsProcessSource>,
    manifests: Vec<PathBuf>,
) -> Result<crate::inventory_semantics::AttestedSemanticLane> {
    start_joint_lane_with_journal_sizes(coordinator, manifests, false)
}

/// Sizes-parameterized journal lane start: `key_sizes` rides the
/// journal request, so on a FULL build the length pair loads and the
/// lane seals with sizes; on a P0 build the sizes request refuses
/// loudly at load.
fn start_joint_lane_with_journal_sizes(
    coordinator: &mut InventoryCoordinator<OsProcessSource>,
    manifests: Vec<PathBuf>,
    key_sizes: bool,
) -> Result<crate::inventory_semantics::AttestedSemanticLane> {
    use anyhow::Context as _;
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
    let spec = crate::attach::journal::JournalSpec { key_sizes };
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
    Ok(lane)
}

/// Default-build arm of the linked twins: without the journal pair a
/// build cannot seal linked, so the twin asserts the two refusals it
/// owns (journal preparation names the omitted build; a linked start
/// refuses attachment) and reports the cell inapplicable — the same
/// shape as the seal twin's flag-off arm.
fn refuse_linked_without_journal(
    coordinator: &mut InventoryCoordinator<OsProcessSource>,
    manifests: Vec<PathBuf>,
    report: &str,
) -> Result<()> {
    use anyhow::Context as _;
    let spec = crate::attach::journal::JournalSpec { key_sizes: false };
    let error = spec
        .prepare()
        .err()
        .context("the omitted build refuses journal preparation")?;
    ensure!(
        format!("{error:#}").contains("journal-pair-unavailable-in-build"),
        "the omitted build refuses with its finite reason: {error:#}"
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
    let refused = crate::inventory_semantics::AttestedSemanticLane::start_live(
        attach_subset,
        convert_subset,
        &scope,
        crate::attach::BackendSelection::Auto,
        Some(&spec),
    );
    ensure!(
        matches!(
            refused,
            Err(crate::inventory_semantics::SemanticRefusal::Attachment(
                crate::inventory_semantics::AttachmentSite::SessionJournalPrepare
            ))
        ),
        "a linked start refuses at journal preparation without the journal pair: {refused:?}"
    );
    eprintln!("{report} journal=inapplicable");
    Ok(())
}

/// Linked live-discovery positive: a real linked lane pumps discovery
/// through the live arm. Post-attach spawns guarantee traffic; the
/// pump must observe records (an unlinked lane skips with Ok(0), and
/// the neutered-live mutant returns Ok(0) forever — both fail the
/// poll loop). Root BPF lane, serial.
#[test]
#[ignore = "privileged: live linked lane pumps discovery through the live arm"]
fn privileged_key_operations_linked_lane_pumps_live_discovery() -> Result<()> {
    use anyhow::Context as _;
    use std::time::{Duration, Instant};
    let workload = JointWorkload::build()?;
    let mut coordinator =
        system_joint_coordinator(&[workload.soft_copy.clone(), workload.held.clone()])?;
    let manifest_soft = provider_joint_manifest(
        workload.workload.dir.path(),
        &workload.soft_copy,
        JOINT_SOFT_FUNCTIONS,
        "keyops-pump-soft.dr37.json",
    )?;
    let manifest_held = provider_joint_manifest(
        workload.workload.dir.path(),
        &workload.held,
        &["C_SignInit", "C_Sign"],
        "keyops-pump-held.dr37.json",
    )?;
    if env!("P11SCOPE_JOURNAL_ENABLED") != "1" {
        return refuse_linked_without_journal(
            &mut coordinator,
            vec![manifest_soft, manifest_held],
            "KEY_OPS_PUMP",
        );
    }
    let mut lane =
        start_joint_lane_with_journal(&mut coordinator, vec![manifest_soft, manifest_held])?;
    // Post-attach spawns are genuine discovery traffic (fork, exec,
    // exit) the pump must observe; fresh traffic per iteration keeps
    // the poll self-healing under ring pressure from parallel tests.
    let started = Instant::now();
    let pumped = loop {
        let mut child = std::process::Command::new("/bin/true")
            .spawn()
            .context("spawn discovery traffic")?;
        child.wait().context("reap discovery traffic")?;
        let deadline = Instant::now() + Duration::from_secs(5);
        let pumped = lane
            .service_linked_live_discovery(64, deadline)
            .map_err(|refusal| anyhow::anyhow!("the live pump serves: {refusal}"))?;
        if pumped > 0 {
            break pumped;
        }
        ensure!(
            started.elapsed() < Duration::from_secs(60),
            "the live pump never observed post-attach spawns"
        );
        std::thread::sleep(Duration::from_millis(250));
    };
    ensure!(lane.has_joint_machine(), "the machine stays installed");
    eprintln!("KEY_OPS_PUMP pumped={pumped}");
    Ok(())
}

/// Live discovery fault: a malformed staged record faults the live
/// arm on a running capture; the pump refuses with Unavailable, and
/// nothing latches — the machine stays installed and unlatched, the
/// lane stays live, and a second pump refuses the same way. Root
/// BPF lane, serial.
#[test]
#[ignore = "privileged: live discovery transport fault refuses without latching"]
fn privileged_key_operations_live_discovery_fault_refuses_without_latching() -> Result<()> {
    use std::time::{Duration, Instant};
    let workload = JointWorkload::build()?;
    let mut coordinator =
        system_joint_coordinator(&[workload.soft_copy.clone(), workload.held.clone()])?;
    let manifest_soft = provider_joint_manifest(
        workload.workload.dir.path(),
        &workload.soft_copy,
        JOINT_SOFT_FUNCTIONS,
        "keyops-fault-soft.dr37.json",
    )?;
    let manifest_held = provider_joint_manifest(
        workload.workload.dir.path(),
        &workload.held,
        &["C_SignInit", "C_Sign"],
        "keyops-fault-held.dr37.json",
    )?;
    if env!("P11SCOPE_JOURNAL_ENABLED") != "1" {
        return refuse_linked_without_journal(
            &mut coordinator,
            vec![manifest_soft, manifest_held],
            "KEY_OPS_FAULT",
        );
    }
    let mut lane =
        start_joint_lane_with_journal(&mut coordinator, vec![manifest_soft, manifest_held])?;
    lane.stage_malformed_discovery_for_test();
    for attempt in 0..2 {
        let deadline = Instant::now() + Duration::from_secs(5);
        let refused = lane.service_linked_live_discovery(64, deadline);
        ensure!(
            matches!(
                &refused,
                Err(crate::inventory_semantics::SemanticRefusal::Unavailable)
            ),
            "attempt {attempt}: a faulted live pump refuses: {refused:?}"
        );
        ensure!(lane.has_joint_machine(), "attempt {attempt}: no latch");
        ensure!(
            lane.joint_disposition_reason().is_none(),
            "attempt {attempt}: no disposition latched: {:?}",
            lane.joint_disposition_reason()
        );
        ensure!(lane.is_live(), "attempt {attempt}: the lane stays live");
    }
    eprintln!("KEY_OPS_FAULT refused=Unavailable latched=false");
    Ok(())
}
