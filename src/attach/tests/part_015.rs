
impl CollectedSessionCell {
    fn build() -> anyhow::Result<Self> {
        use anyhow::Context as _;
        let directory = tempfile::tempdir()?;
        let source = directory.path().join("retirement-cell.c");
        std::fs::write(
            &source,
            include_str!("../../../tests/fixtures/detailed-thread-exit.c"),
        )?;
        let provider = directory.path().join("provider.so");
        let driver = directory.path().join("driver");
        for is_provider in [true, false] {
            let mut compiler = std::process::Command::new("cc");
            compiler.args([
                "-std=c11",
                "-O2",
                "-Wall",
                "-Wextra",
                "-Werror",
                "-fno-builtin",
                "-fno-stack-protector",
                "-fno-omit-frame-pointer",
            ]);
            if is_provider {
                compiler.args(["-fPIC", "-shared", "-DDETAILED_THREAD_EXIT_PROVIDER"]);
            } else {
                compiler.arg("-ldl");
            }
            let output = compiler
                .arg(&source)
                .arg("-o")
                .arg(if is_provider { &provider } else { &driver })
                .output()?;
            anyhow::ensure!(
                output.status.success(),
                "owned fixture compilation failed: {}",
                String::from_utf8_lossy(&output.stderr)
            );
        }
        let mut child = std::process::Command::new(&driver)
            .arg(&provider)
            .arg(std::process::id().to_string())
            .stdin(std::process::Stdio::piped())
            .stdout(std::process::Stdio::piped())
            .die_with_parent()
            .spawn()?;
        let stdout = child.stdout.take().context("fixture output pipe")?;
        let mut cell = Self {
            _directory: directory,
            provider,
            child,
            output: std::io::BufReader::new(stdout),
        };
        cell.expect_ready()?;
        Ok(cell)
    }

    fn expect_ready(&mut self) -> anyhow::Result<()> {
        use std::io::BufRead as _;
        let mut line = String::new();
        self.output.read_line(&mut line)?;
        let fields: Vec<&str> = line.split_whitespace().collect();
        anyhow::ensure!(
            fields.len() == 6 && fields[0] == "READY",
            "owned driver READY line: {line:?}"
        );
        let numbers: Vec<u64> = fields[1..5]
            .iter()
            .map(|field| field.parse())
            .collect::<Result<_, _>>()?;
        let metadata = std::fs::metadata(&self.provider)?;
        use std::os::unix::fs::MetadataExt as _;
        anyhow::ensure!(
            numbers
                == [
                    u64::from(self.child.id()),
                    u64::from(self.child.id()),
                    metadata.dev(),
                    metadata.ino()
                ],
            "READY names this child and provider file: {numbers:?}"
        );
        Ok(())
    }

    /// Pin the owned provider in the child and plan COUNT_ONLY endpoints
    /// at the given file offsets into the provider.
    fn pin_and_plan(
        &self,
        offsets: &[u64],
    ) -> anyhow::Result<(super::PinnedObjects, super::AttachPlan)> {
        use anyhow::Context as _;
        use p11scope_manifest::identity::mapping_file_key;
        use scopekit_heldfile::open_object;
        let view =
            crate::process::ProcessView::open(crate::process::ProcessViewId::for_test(0), self.child.id())
                .map_err(anyhow::Error::msg)?;
        let file = open_object(&self.provider).map_err(anyhow::Error::msg)?;
        let mapping = mapping_file_key(&file).map_err(anyhow::Error::msg)?;
        let elf = scopekit_elf::ElfSnapshot::read(&file).map_err(anyhow::Error::msg)?;
        anyhow::ensure!(elf.abi() == super::ElfAbi::Lp64);
        let key = scopekit_procfs::maps::ObjectKey {
            device: scopekit_procfs::maps::Device {
                major: mapping.device_major,
                minor: mapping.device_minor,
            },
            inode: mapping.inode,
        };
        let module = crate::discovery::scan::ScannedModule {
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
            path: self.provider.display().to_string(),
            tables_scan_finished: false,
            tables_decode_stopped: false,
            decoder_abi: None,
            exports: vec![],
            tables: vec![],
            interfaces: vec![],
        };
        let (pins, skipped) = crate::discovery::identity::pin_scanned_view_objects(
            &view,
            &[module],
            &mut crate::discovery::scan::CaptureWorkBudget::default(),
        )
        .map_err(anyhow::Error::msg)?;
        anyhow::ensure!(
            skipped.is_empty(),
            "owned physical pin refused: {skipped:?}"
        );
        let pinned = pins.pinned().next().context("owned provider pin")?;
        anyhow::ensure!(pinned.key == key);
        let mut slots = Vec::new();
        for (index, offset) in offsets.iter().enumerate() {
            let index = u32::try_from(index)?;
            anyhow::ensure!(elf.is_executable_offset(*offset));
            slots.push(super::Slot {
                index,
                descriptor_index: index,
                object: pinned.id,
                object_path: self.provider.display().to_string(),
                file_offset: *offset,
                names: vec!["C_Initialize".into()],
                aliased: false,
                semantics: super::SlotSemantics::COUNT_ONLY,
                semantic_authorized: false,
                semantic_ambiguous: false,
                fork_safe: false,
                module_ids: vec![],
            });
        }
        let plan = super::AttachPlan::from_slots(slots);
        Ok((pins, plan))
    }

    fn provider_init_offset(&self) -> anyhow::Result<u64> {
        use anyhow::Context as _;
        use scopekit_heldfile::open_object;
        let file = open_object(&self.provider).map_err(anyhow::Error::msg)?;
        let elf = scopekit_elf::ElfSnapshot::read(&file).map_err(anyhow::Error::msg)?;
        let symbol = elf
            .defined_symbol("C_Initialize")
            .map_err(anyhow::Error::msg)?
            .context("owned provider function")?;
        Ok(symbol.file_offset)
    }
}

/// Drive STOP, quiescence and a real STOP/count0 Q on a real Session.
fn collected_cell_stop_to_q(
    session: &mut super::Session,
) -> anyhow::Result<super::CollectedFinishQ> {
    use anyhow::Context as _;
    session.stop_gate().request_stop();
    let deadline = std::time::Instant::now() + std::time::Duration::from_secs(10);
    while !session.stop_gate().quiescent() {
        anyhow::ensure!(
            std::time::Instant::now() < deadline,
            "real STOP never reached quiescence"
        );
        std::thread::sleep(std::time::Duration::from_millis(1));
    }
    let producers = session
        .drain_producers()
        .context("real Session retains its producers")?;
    let deadline = std::time::Instant::now() + std::time::Duration::from_secs(10);
    loop {
        if let Some(q) = session.observe_collected_finish_q(&producers, None)? {
            return Ok(q);
        }
        anyhow::ensure!(
            std::time::Instant::now() < deadline,
            "real STOP/count0 never minted Q"
        );
        std::thread::yield_now();
    }
}

fn collected_cell_pool() -> crate::semantics_edge::resources::SemanticResourcePool {
    crate::semantics_edge::resources::SemanticResourcePool::reference_limit(
        crate::semantics_edge::resources::SEMANTIC_TRANSITION_SCRATCH + 2 * 1024 * 1024,
    )
}

fn collected_cell_input(
    slots: Vec<super::Slot>,
    storage: crate::semantics_edge::resources::ResourceLease,
) -> super::RetainedRetirementInput {
    match super::RetainedRetirementInput::from_reserved_removed(slots, storage) {
        Ok(input) => input,
        Err(_) => panic!("a fresh process-local input identity must be available"),
    }
}

/// Prepare/begin/poll through the Session carrier to its exact verdict.
fn collected_cell_drive_to_closed(
    session: &mut super::Session,
    q: &super::CollectedFinishQ,
    removed: Vec<super::Slot>,
    reserve: &crate::semantics_edge::resources::SemanticResourceReserver,
) -> anyhow::Result<super::RetainedRetirementInput> {
    let mut input = Some(collected_cell_input(
        removed,
        reserve
            .reserve(64 * 1024)
            .expect("test pool pays the small removal input"),
    ));
    let ticket = loop {
        let progress = session.prepare_collected_static_retirement(q, &mut input, reserve, 1)?;
        anyhow::ensure!(progress.used == 1);
        match progress.state {
            super::CollectedRetirementState::Preparing => {}
            super::CollectedRetirementState::Prepared(ticket) => break ticket,
            _ => anyhow::bail!("real preparation did not seal its input"),
        }
    };
    loop {
        let progress = session.begin_collected_static_retirement(q, &ticket, 1)?;
        anyhow::ensure!(progress.used == 1);
        match progress.state {
            super::CollectedRetirementState::Transferring => {}
            super::CollectedRetirementState::Pending => break,
            _ => anyhow::bail!("real transfer did not reach its worker"),
        }
    }
    let deadline = std::time::Instant::now() + std::time::Duration::from_secs(30);
    loop {
        anyhow::ensure!(
            std::time::Instant::now() < deadline,
            "real batch close did not settle"
        );
        let progress = session.poll_collected_static_retirement(q, &ticket, 1)?;
        anyhow::ensure!(progress.used == 1);
        match progress.state {
            super::CollectedRetirementState::Pending => std::thread::yield_now(),
            super::CollectedRetirementState::Closed(input) => return Ok(input),
            _ => anyhow::bail!("real batch did not close exactly"),
        }
    }
}

fn collected_cell_endpoint_links(session: &super::Session, slot: u32) -> usize {
    session
        .book
        .links
        .iter()
        .filter(|link| link.slots().contains(&slot))
        .count()
}

fn collected_cell_released(session: &super::Session) -> usize {
    session
        .detach
        .worker()
        .expect("the prestarted worker stays until terminal detach")
        .progress()
        .released
}

#[ignore = "privileged: real Detailed Session native retirement"]
#[test]
fn collected_retirement_stopped_session_q_closes_original_lp64() -> anyhow::Result<()> {
    let cell = CollectedSessionCell::build()?;
    let init = cell.provider_init_offset()?;
    let (pins, plan) = cell.pin_and_plan(&[init])?;
    let mut session = super::Session::start(
        &plan,
        &super::Scope::Pid(cell.child.id()),
        &pins,
        super::CapturePolicy::Allowlisted,
        None,
        None,
        None,
        super::BackendSelection::Multi,
    )?;
    anyhow::ensure!(
        session.attach_failures().is_empty(),
        "attach failures: {:?}",
        session.attach_failures()
    );
    anyhow::ensure!(session.backend_fallback().is_none());
    anyhow::ensure!(session.has_slot_link(0));
    let q = collected_cell_stop_to_q(&mut session)?;
    anyhow::ensure!(session.mutation_stopped());
    anyhow::ensure!(session.collected_retirement_is_physical());
    let endpoint_links = collected_cell_endpoint_links(&session, 0);
    anyhow::ensure!(
        endpoint_links == 2,
        "entry and return links: {endpoint_links}"
    );
    anyhow::ensure!(collected_cell_released(&session) == 0);
    let closed = collected_cell_drive_to_closed(
        &mut session,
        &q,
        plan.slots.clone(),
        &collected_cell_pool().reserver(),
    )?;
    let (removed, _storage) = closed.into_removed();
    anyhow::ensure!(removed.len() == 1 && removed[0].index == 0);
    anyhow::ensure!(!session.has_slot_link(0), "the closed link is gone");
    anyhow::ensure!(
        collected_cell_released(&session) == endpoint_links,
        "released equals the removed link count"
    );
    eprintln!("retirement-cell multi: closed slot 0, released {endpoint_links}");
    session.detach_producers_driven(|| false, &mut Vec::new())?;
    anyhow::ensure!(session.detach.producers_detached);
    session.mint_native_completion()?;
    eprintln!("retirement-cell multi: terminal detach minted");
    Ok(())
}

/// Revival probe on a live Multi session: an attached slot never
/// clears; after a live detach it clears detached, and finalized
/// while no call is in flight. A planted START or OBJECT_START row
/// for the slot unfinalizes it (removed again right after), and the
/// detached slot re-attaches at the same index — the revival
/// mechanics, with counts continuing in place.
#[ignore = "privileged: real Detailed Session revival probe"]
#[test]
fn revival_probe_clears_a_live_detached_slot_lp64() -> anyhow::Result<()> {
    use anyhow::Context as _;
    use std::collections::BTreeSet as Set;
    let cell = CollectedSessionCell::build()?;
    let init = cell.provider_init_offset()?;
    let (pins, plan) = cell.pin_and_plan(&[init])?;
    let mut session = super::Session::start(
        &plan,
        &super::Scope::Pid(cell.child.id()),
        &pins,
        super::CapturePolicy::Allowlisted,
        None,
        None,
        None,
        super::BackendSelection::Multi,
    )?;
    anyhow::ensure!(
        session.attach_failures().is_empty(),
        "attach failures: {:?}",
        session.attach_failures()
    );
    anyhow::ensure!(session.has_slot_link(0));
    let retired: Set<usize> = Set::from([0]);
    anyhow::ensure!(
        session.revival_detached(&retired).is_empty(),
        "live links never clear"
    );
    anyhow::ensure!(
        session.revival_finalized(0),
        "no call yet: entered equals returned, no START row"
    );
    // A planted in-flight row unfinalizes the slot; removing it
    // finalizes again. Value bytes are opaque to the scan.
    let fake = p11scope_ebpf_common::StartKey {
        pid_tgid: u64::MAX,
        slot: 0,
        _pad: 0,
    };
    {
        let mut starts: aya::maps::HashMap<
            _,
            p11scope_ebpf_common::StartKey,
            p11scope_ebpf_common::CallStart,
        > = aya::maps::HashMap::try_from(session.ebpf.map_mut_for_test("START").context("START map")?)?;
        starts.insert(fake, p11scope_ebpf_common::CallStart::default(), 0)?;
    }
    anyhow::ensure!(
        !session.revival_finalized(0),
        "an in-flight START row blocks finality"
    );
    {
        let mut starts: aya::maps::HashMap<
            _,
            p11scope_ebpf_common::StartKey,
            p11scope_ebpf_common::CallStart,
        > = aya::maps::HashMap::try_from(session.ebpf.map_mut_for_test("START").context("START map")?)?;
        starts.remove(&fake)?;
    }
    {
        let mut object_starts: aya::maps::HashMap<
            _,
            p11scope_ebpf_common::StartKey,
            [u8; size_of::<p11scope_ebpf_common::object_wire::ObjectStart>()],
        > = aya::maps::HashMap::try_from(
            session
                .ebpf
                .map_mut_for_test("OBJECT_START")
                .context("OBJECT_START map")?,
        )?;
        object_starts.insert(
            fake,
            [0u8; size_of::<p11scope_ebpf_common::object_wire::ObjectStart>()],
            0,
        )?;
    }
    anyhow::ensure!(
        !session.revival_finalized(0),
        "an in-flight OBJECT_START row blocks finality"
    );
    {
        let mut object_starts: aya::maps::HashMap<
            _,
            p11scope_ebpf_common::StartKey,
            [u8; size_of::<p11scope_ebpf_common::object_wire::ObjectStart>()],
        > = aya::maps::HashMap::try_from(
            session
                .ebpf
                .map_mut_for_test("OBJECT_START")
                .context("OBJECT_START map")?,
        )?;
        object_starts.remove(&fake)?;
    }
    anyhow::ensure!(
        session.revival_finalized(0),
        "finalized again once no row names the slot"
    );
    // A live detach clears the slot; it re-attaches at the same index.
    session.detach_slots(&plan.slots)?;
    anyhow::ensure!(!session.has_slot_link(0), "the live detach closed it");
    anyhow::ensure!(
        session.revival_detached(&retired) == Set::from([0]),
        "a live-detached Multi slot clears"
    );
    anyhow::ensure!(session.revival_finalized(0));
    session.attach_targets(&plan.slots, &pins, &Set::new())?;
    anyhow::ensure!(session.has_slot_link(0), "revival re-attaches it");
    anyhow::ensure!(
        session.revival_detached(&retired).is_empty(),
        "re-attached links never clear"
    );
    eprintln!("retirement-cell multi: revival probe cleared and re-attached slot 0");
    Ok(())
}

/// Revival probe on a live Multi session with a forced detach
/// failure: the failed slot lands in the detach quarantine and never
/// re-clears for revival — across repeated refreshes — so no tick
/// loop re-admits it, and `attach_failures` grows only by explicit
/// re-admission attempts, never by revival. A clean detach first
/// proves this probe observes real clearing (healthy control); the
/// forced failure then proves the quarantine skip.
#[ignore = "privileged: real Detailed Session revival probe"]
#[test]
fn revival_probe_skips_a_quarantined_slot_after_a_failed_detach_lp64() -> anyhow::Result<()> {
    use anyhow::Context as _;
    use std::collections::BTreeSet as Set;
    let cell = CollectedSessionCell::build()?;
    let init = cell.provider_init_offset()?;
    let (pins, plan) = cell.pin_and_plan(&[init])?;
    let mut session = super::Session::start(
        &plan,
        &super::Scope::Pid(cell.child.id()),
        &pins,
        super::CapturePolicy::Allowlisted,
        None,
        None,
        None,
        super::BackendSelection::Multi,
    )?;
    anyhow::ensure!(
        session.attach_failures().is_empty(),
        "attach failures: {:?}",
        session.attach_failures()
    );
    anyhow::ensure!(session.has_slot_link(0));
    // The fault-injection id is unknown to the live program: its aya
    // link table holds no singles links on a Multi session, so
    // detaching it fails in userspace without touching the kernel.
    {
        let probe: &mut aya::programs::UProbe = session
            .ebpf
            .program_mut("p11_entry")
            .context("live p11_entry program")?
            .try_into()?;
        anyhow::ensure!(
            probe.detach(dummy_uprobe_link_id()).is_err(),
            "the injected id must be unknown to the live program"
        );
    }
    // Healthy control: a clean live detach clears for revival.
    let retired: Set<usize> = Set::from([0]);
    session.detach_slots(&plan.slots)?;
    anyhow::ensure!(!session.has_slot_link(0), "the live detach closed it");
    anyhow::ensure!(
        session.revival_detached(&retired) == Set::from([0]),
        "a clean live-detached Multi slot clears"
    );
    session.attach_targets(&plan.slots, &pins, &Set::new())?;
    anyhow::ensure!(session.has_slot_link(0), "re-attached before the fault");
    // Force the detach failure through the production detach path: a
    // registry link whose aya id is unknown passes the program
    // preflight, then fails the detach and quarantines its slot.
    session.book.links.change().push(super::RegisteredLink::UProbe {
        program: "p11_entry",
        slot: 0,
        id: dummy_uprobe_link_id(),
        registration: None,
    });
    let failures_before = session.attach_failures().len();
    let detached = session.detach_slots(&plan.slots);
    anyhow::ensure!(detached.is_err(), "the forced detach failure surfaces");
    anyhow::ensure!(
        !session.has_slot_link(0),
        "links are extracted despite the failure"
    );
    // The quarantined slot never re-clears, however often the engine
    // refreshes: no revival loop, and refreshes add no failures.
    for round in 0..3 {
        anyhow::ensure!(
            session.revival_detached(&retired).is_empty(),
            "quarantined slot 0 re-cleared on refresh {round}"
        );
    }
    anyhow::ensure!(
        session.attach_failures().len() == failures_before,
        "refreshes add no attach failures: {:?}",
        session.attach_failures()
    );
    // An explicit re-admission refuses once, naming the quarantine,
    // and the slot still never re-clears afterwards.
    let (failed, completed) = session.attach_targets(&plan.slots, &pins, &Set::new())?;
    anyhow::ensure!(completed.is_empty(), "quarantined slot attaches nothing");
    anyhow::ensure!(failed == vec![0], "quarantined slot 0 refused: {failed:?}");
    anyhow::ensure!(
        session.attach_failures().len() == failures_before + 1,
        "one explicit refusal, one failure: {:?}",
        session.attach_failures()
    );
    anyhow::ensure!(
        session
            .attach_failures()
            .last()
            .is_some_and(|(slot, reason)| {
                *slot == 0 && reason.contains("quarantined after detach failure")
            }),
        "the refusal names the quarantine: {:?}",
        session.attach_failures()
    );
    for round in 0..3 {
        anyhow::ensure!(
            session.revival_detached(&retired).is_empty(),
            "quarantined slot 0 re-cleared after refusal {round}"
        );
    }
    eprintln!("retirement-cell multi: quarantined slot 0 never re-cleared");
    Ok(())
}

/// Owned tight-loop rig for the in-place downgrade: a provider
/// exporting C_Initialize plus a driver running scripted GO/DONE
/// bursts with one provider-gated call per burst (see
/// `tests/fixtures/downgrade-tight-loop.c`).
struct DowngradeTightLoopCell {
    _directory: tempfile::TempDir,
    provider: std::path::PathBuf,
    child: std::process::Child,
    output: std::io::BufReader<std::process::ChildStdout>,
    input: std::process::ChildStdin,
}

impl Drop for DowngradeTightLoopCell {
    fn drop(&mut self) {
        let _ = self.child.kill();
        let _ = self.child.wait();
    }
}

impl DowngradeTightLoopCell {
    fn build() -> anyhow::Result<Self> {
        use anyhow::Context as _;
        let directory = tempfile::tempdir()?;
        let source = directory.path().join("tight-loop-cell.c");
        std::fs::write(
            &source,
            include_str!("../../../tests/fixtures/downgrade-tight-loop.c"),
        )?;
        let provider = directory.path().join("provider.so");
        let driver = directory.path().join("driver");
        for is_provider in [true, false] {
            let mut compiler = std::process::Command::new("cc");
            compiler.args([
                "-std=c11",
                "-O2",
                "-Wall",
                "-Wextra",
                "-Werror",
                "-fno-builtin",
                "-fno-stack-protector",
                "-fno-omit-frame-pointer",
            ]);
            if is_provider {
                compiler.args(["-fPIC", "-shared", "-DDOWNGRADE_TIGHT_LOOP_PROVIDER"]);
            } else {
                compiler.arg("-ldl");
            }
            let output = compiler
                .arg(&source)
                .arg("-o")
                .arg(if is_provider { &provider } else { &driver })
                .output()?;
            anyhow::ensure!(
                output.status.success(),
                "owned fixture compilation failed: {}",
                String::from_utf8_lossy(&output.stderr)
            );
        }
        let mut child = std::process::Command::new(&driver)
            .arg(&provider)
            .stdin(std::process::Stdio::piped())
            .stdout(std::process::Stdio::piped())
            .die_with_parent()
            .spawn()?;
        let stdout = child.stdout.take().context("fixture output pipe")?;
        let stdin = child.stdin.take().context("fixture input pipe")?;
        let mut cell = Self {
            _directory: directory,
            provider,
            child,
            output: std::io::BufReader::new(stdout),
            input: stdin,
        };
        cell.expect_ready()?;
        Ok(cell)
    }

    fn expect_ready(&mut self) -> anyhow::Result<()> {
        use std::io::BufRead as _;
        let mut line = String::new();
        self.output.read_line(&mut line)?;
        let fields: Vec<&str> = line.split_whitespace().collect();
        anyhow::ensure!(
            fields.len() == 4 && fields[0] == "READY",
            "owned driver READY line: {line:?}"
        );
        let numbers: Vec<u64> = fields[1..4]
            .iter()
            .map(|field| field.parse())
            .collect::<Result<_, _>>()?;
        let metadata = std::fs::metadata(&self.provider)?;
        use std::os::unix::fs::MetadataExt as _;
        anyhow::ensure!(
            numbers == [u64::from(self.child.id()), metadata.dev(), metadata.ino()],
            "READY names this child and provider file: {numbers:?}"
        );
        Ok(())
    }

    fn send_go(&mut self, count: u64) -> anyhow::Result<()> {
        use std::io::Write as _;
        writeln!(self.input, "GO {count}")?;
        self.input.flush()?;
        Ok(())
    }

    fn send_open_burst(&mut self, count: u64) -> anyhow::Result<()> {
        use std::io::Write as _;
        writeln!(self.input, "OS {count}")?;
        self.input.flush()?;
        Ok(())
    }

    fn await_held(&mut self) -> anyhow::Result<()> {
        use std::io::BufRead as _;
        let mut line = String::new();
        self.output.read_line(&mut line)?;
        anyhow::ensure!(line.trim_end() == "HELD", "gated call held: {line:?}");
        Ok(())
    }

    fn send_continue(&mut self) -> anyhow::Result<()> {
        use std::io::Write as _;
        writeln!(self.input, "C")?;
        self.input.flush()?;
        Ok(())
    }

    fn await_done(&mut self, count: u64) -> anyhow::Result<()> {
        use std::io::BufRead as _;
        let mut line = String::new();
        self.output.read_line(&mut line)?;
        let fields: Vec<&str> = line.split_whitespace().collect();
        anyhow::ensure!(
            fields.len() == 2 && fields[0] == "DONE",
            "burst done line: {line:?}"
        );
        let done: u64 = fields[1].parse()?;
        anyhow::ensure!(done == count, "ground truth {done} != requested {count}");
        Ok(())
    }

    fn finish(&mut self) -> anyhow::Result<()> {
        use std::io::Write as _;
        writeln!(self.input, "F")?;
        self.input.flush()?;
        let status = self.child.wait()?;
        anyhow::ensure!(status.success(), "fixture exit: {status:?}");
        Ok(())
    }

    /// Pin the owned provider in the child and plan semantic
    /// C_Initialize endpoints at the given file offsets.
    fn pin_and_plan_semantic(
        &self,
        offsets: &[u64],
    ) -> anyhow::Result<(super::PinnedObjects, super::AttachPlan)> {
        let endpoints: Vec<(&str, u64)> = offsets
            .iter()
            .map(|offset| ("C_Initialize", *offset))
            .collect();
        self.pin_and_plan(&endpoints)
    }

    /// Pin the owned provider in the child and plan one semantic
    /// endpoint per (name, file offset) pair.
    fn pin_and_plan(
        &self,
        endpoints: &[(&str, u64)],
    ) -> anyhow::Result<(super::PinnedObjects, super::AttachPlan)> {
        use anyhow::Context as _;
        use p11scope_manifest::identity::mapping_file_key;
        use scopekit_heldfile::open_object;
        let view =
            crate::process::ProcessView::open(crate::process::ProcessViewId::for_test(0), self.child.id())
                .map_err(anyhow::Error::msg)?;
        let file = open_object(&self.provider).map_err(anyhow::Error::msg)?;
        let mapping = mapping_file_key(&file).map_err(anyhow::Error::msg)?;
        let elf = scopekit_elf::ElfSnapshot::read(&file).map_err(anyhow::Error::msg)?;
        anyhow::ensure!(elf.abi() == super::ElfAbi::Lp64);
        let key = scopekit_procfs::maps::ObjectKey {
            device: scopekit_procfs::maps::Device {
                major: mapping.device_major,
                minor: mapping.device_minor,
            },
            inode: mapping.inode,
        };
        let module = crate::discovery::scan::ScannedModule {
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
            path: self.provider.display().to_string(),
            tables_scan_finished: false,
            tables_decode_stopped: false,
            decoder_abi: None,
            exports: vec![],
            tables: vec![],
            interfaces: vec![],
        };
        let (pins, skipped) = crate::discovery::identity::pin_scanned_view_objects(
            &view,
            &[module],
            &mut crate::discovery::scan::CaptureWorkBudget::default(),
        )
        .map_err(anyhow::Error::msg)?;
        anyhow::ensure!(
            skipped.is_empty(),
            "owned physical pin refused: {skipped:?}"
        );
        let pinned = pins.pinned().next().context("owned provider pin")?;
        anyhow::ensure!(pinned.key == key);
        let mut slots = Vec::new();
        for (index, (name, offset)) in endpoints.iter().enumerate() {
            let index = u32::try_from(index)?;
            let (descriptor, ambiguous) = crate::kinds::descriptor_index(&[(*name).to_string()]);
            anyhow::ensure!(
                !ambiguous && descriptor != 0,
                "{name} takes a semantic descriptor"
            );
            let semantics = crate::kinds::DESCRIPTORS[descriptor as usize];
            anyhow::ensure!(elf.is_executable_offset(*offset));
            slots.push(super::Slot {
                index,
                descriptor_index: descriptor,
                object: pinned.id,
                object_path: self.provider.display().to_string(),
                file_offset: *offset,
                names: vec![(*name).into()],
                aliased: false,
                semantics,
                semantic_authorized: true,
                semantic_ambiguous: false,
                fork_safe: false,
                module_ids: vec![],
            });
        }
        let plan = super::AttachPlan::from_slots(slots);
        Ok((pins, plan))
    }

    fn provider_init_offset(&self) -> anyhow::Result<u64> {
        self.provider_symbol_offset("C_Initialize")
    }

    fn provider_symbol_offset(&self, name: &str) -> anyhow::Result<u64> {
        use anyhow::Context as _;
        use scopekit_heldfile::open_object;
        let file = open_object(&self.provider).map_err(anyhow::Error::msg)?;
        let elf = scopekit_elf::ElfSnapshot::read(&file).map_err(anyhow::Error::msg)?;
        let symbol = elf
            .defined_symbol(name)
            .map_err(anyhow::Error::msg)?
            .context("owned provider function")?;
        Ok(symbol.file_offset)
    }
}

fn downgrade_tight_loop_stats(session: &super::Session, slot: u32) -> anyhow::Result<(u64, u64)> {
    use anyhow::Context as _;
    let stats: aya::maps::PerCpuArray<_, p11scope_ebpf_common::SlotStats> =
        aya::maps::PerCpuArray::try_from(session.ebpf.map_for_test("STATS").context("STATS map")?)?;
    let per_cpu = stats.get(&slot, 0)?;
    let mut entered = 0u64;
    let mut returned = 0u64;
    for cpu in per_cpu.iter() {
        entered = entered.saturating_add(cpu.entered);
        returned = returned.saturating_add(cpu.returned);
    }
    Ok((entered, returned))
}

fn downgrade_tight_loop_switch(session: &super::Session, slot: u32) -> anyhow::Result<u32> {
    use anyhow::Context as _;
    let gate: aya::maps::Array<_, u32> = aya::maps::Array::try_from(
        session
            .ebpf
            .map_for_test("SLOT_COUNT_ONLY")
            .context("SLOT_COUNT_ONLY map")?,
    )?;
    Ok(gate.get(&slot, 0)?)
}

fn downgrade_tight_loop_evidence(session: &super::Session) -> anyhow::Result<(u64, u64, u64)> {
    use anyhow::Context as _;
    use p11scope_ebpf_common::{
        EVIDENCE_RING_LOSS, EVIDENCE_SEMANTIC_CAPTURE_FAILURES, EVIDENCE_UNMATCHED_RETURNS,
    };
    let map: aya::maps::PerCpuArray<_, u64> =
        aya::maps::PerCpuArray::try_from(session.ebpf.map_for_test("EVIDENCE").context("EVIDENCE")?)?;
    let total = |index| -> anyhow::Result<u64> { Ok(map.get(&index, 0)?.iter().copied().sum()) };
    Ok((
        total(EVIDENCE_RING_LOSS)?,
        total(EVIDENCE_UNMATCHED_RETURNS)?,
        total(EVIDENCE_SEMANTIC_CAPTURE_FAILURES)?,
    ))
}

fn downgrade_tight_loop_links(session: &super::Session) -> Vec<(Vec<u32>, super::ProducerProgram)> {
    session
        .book
        .links
        .iter()
        .map(|link| (link.slots().to_vec(), link.producer()))
        .collect()
}

/// Drain every pending EVENTS record through the session's own
/// retained consumer, so the next burst starts from an empty ring.
fn downgrade_drain_events(session: &mut super::Session) -> anyhow::Result<()> {
    use core::ops::ControlFlow;
    session
        .event_drain()?
        .poll(None, |_| ControlFlow::Continue(()));
    Ok(())
}
