
/// G18 oracle: the live256 construction requires every owned
/// participant. The full native population accounts each owned pid
/// exactly once (READY/LEDGER/TARGET all name the true child pid and
/// join the owned provider files), and removing owned participants
/// before release removes exactly their contribution: no phantom keys,
/// no substitution, nothing lingers.
#[test]
fn test_live256_requires_every_owned_participant() {
    const WHAT: &str = "g18-requires-every-participant";
    let wall_start = Instant::now();
    let fds_start = fd_count();
    let mut population =
        Population::spawn("g18-every", RETAINED_CHILDREN, UNPRIVILEGED_REPEAT, true);
    assert_eq!(population.children.len(), RETAINED_CHILDREN + 2);

    // Mutation: one retained child and the late owner leave before
    // release. Both owe exit 1 (SIGTERM before the gate means the burst
    // never completed) and no LEDGER line.
    let removed_retain = population
        .children
        .iter()
        .find(|child| child.role == "retain")
        .map(LiveChild::pid)
        .unwrap();
    let removed_late = population.late_pid;
    for pid in [removed_retain, removed_late] {
        let index = population
            .children
            .iter()
            .position(|child| child.pid() == pid)
            .unwrap();
        let mut child = population.children.swap_remove(index);
        let code = child.terminate(WHAT);
        assert_eq!(
            code, 1,
            "{WHAT}: pre-release SIGTERM must exit 1, got {code}"
        );
        assert!(proc_reaped(pid), "{WHAT}: removed child {pid} must reap");
        assert!(
            !child.has_prefix("LEDGER "),
            "{WHAT}: removed child {pid} must leave no phantom LEDGER"
        );
    }
    assert_eq!(population.children.len(), RETAINED_CHILDREN);

    population.release_and_wait_ledgers();
    let mut ledger_pids = BTreeSet::new();
    for child in &population.children {
        let text = child.log_text();
        if child.role == "head" {
            assert_eq!(
                parse_targets(&text).len(),
                0,
                "{WHAT}: the head emits no TARGET"
            );
            assert!(
                text.lines().any(|line| line
                    .starts_with("LEDGER {\"schema\":\"p11scope/pressure-live-head/v1\"")),
                "{WHAT}: head LEDGER schema"
            );
            ledger_pids.insert(child.pid());
            continue;
        }
        let ledgers = parse_provider_ledgers(&text, WHAT);
        assert_eq!(
            ledgers.len(),
            1,
            "{WHAT}: single-burst children emit one LEDGER"
        );
        let ledger = &ledgers[0];
        assert_eq!(
            ledger.pid,
            child.pid(),
            "{WHAT}: LEDGER names the true child pid"
        );
        assert_eq!(
            ledger.mode, child.role,
            "{WHAT}: LEDGER mode matches the population role"
        );
        assert_eq!(ledger.burst, 1, "{WHAT}: the single burst numbers 1");
        assert!(
            ledger.complete,
            "{WHAT}: {} ledger must be complete",
            child.pid()
        );
        assert_eq!(
            ledger.functions.len(),
            3,
            "{WHAT}: three publication surfaces"
        );
        for (name, attempts, successful) in &ledger.functions {
            assert_eq!(
                (*attempts, *successful),
                (UNPRIVILEGED_REPEAT as u64, UNPRIVILEGED_REPEAT as u64),
                "{WHAT}: {name} attempts/successful are honest and nonempty"
            );
        }
        let targets = parse_targets(&text);
        assert_eq!(targets.len(), 3, "{WHAT}: one TARGET per surface");
        let want = maps_triple(child.pid(), "early.so", WHAT);
        for target in &targets {
            assert_eq!(
                (target.major, target.minor, target.ino),
                want,
                "{WHAT}: {} TARGET joins the owned early provider",
                target.name
            );
        }
        ledger_pids.insert(child.pid());
    }
    assert_eq!(
        ledger_pids,
        population.pids(),
        "{WHAT}: every surviving owned pid accounts exactly once"
    );
    assert!(
        !ledger_pids.contains(&removed_retain) && !ledger_pids.contains(&removed_late),
        "{WHAT}: removed participants leave no contribution behind"
    );

    // The head maps no provider: provider-freedom from /proc, never from
    // the LEDGER self-report alone.
    let head_maps = maps_text(population.head_pid);
    assert!(
        !head_maps.contains("early.so") && !head_maps.contains("late.so"),
        "{WHAT}: the head must map no provider"
    );
    let head_cmdline =
        std::fs::read(format!("/proc/{}/cmdline", population.head_pid)).unwrap_or_default();
    let head_cmdline = String::from_utf8_lossy(&head_cmdline);
    assert!(
        !head_cmdline.contains("early.so") && !head_cmdline.contains("late.so"),
        "{WHAT}: the head argv names no provider"
    );

    // Canonicalize before terminate_all removes the dir: fd targets show
    // resolved paths, and a still-open owned file would read back with a
    // " (deleted)" suffix under this same root.
    let fixture_root = std::fs::canonicalize(population.fixtures.dir.path())
        .unwrap_or_else(|_| population.fixtures.dir.path().to_path_buf());
    population.terminate_all(WHAT, &|_| 0);
    let fds_end = fd_count();
    let owned_leaked = owned_open_fds(&fixture_root);
    assert!(
        owned_leaked.is_empty(),
        "{WHAT}: no owned descriptor leak: still open: {owned_leaked:?} (process fds {fds_start}->{fds_end} are shared with parallel tests)"
    );
    println!(
        "g18: every-participant: 255 ledgers exact, 2 removed cleanly, wall={:?} VmHWM={}KiB fds {fds_start}->{fds_end}",
        wall_start.elapsed(),
        vm_hwm_kb()
    );
}

impl Population {
    /// Add the eligible late owner to a running population (the
    /// late-provider arrival), then wait for its READY.
    fn spawn_late(&mut self, what: &str) -> u32 {
        assert_eq!(
            self.late_pid, 0,
            "{what}: the late owner joins exactly once"
        );
        let log = self.fixtures.dir.path().join("late.log");
        let out = std::fs::File::create(&log).expect("late log must create");
        let err = out.try_clone().expect("late stderr shares the log");
        let mut command = Command::new(&self.fixtures.driver);
        command
            .arg(self.fixtures.late.to_str().unwrap())
            .arg("late")
            .arg(self.repeat.to_string())
            .arg(self.gate.to_str().unwrap());
        if let (Some(gate2), Some(repeat2)) = (self.gate2.as_ref(), self.repeat2) {
            command
                .arg(gate2.to_str().unwrap())
                .arg(repeat2.to_string());
        }
        let mut late = LiveChild {
            role: "late",
            child: command
                .env_clear()
                .stdin(Stdio::null())
                .stdout(out)
                .stderr(err)
                .die_with_parent()
                .spawn()
                .expect("spawn late owner"),
            log,
        };
        let pid = late.pid();
        let deadline = Instant::now() + Duration::from_secs(60);
        loop {
            if late.has_prefix(&format!("READY pid={pid}")) {
                break;
            }
            assert!(
                late.child.try_wait().expect("try_wait").is_none(),
                "{what}: late child exited before READY: {}",
                late.log_text()
            );
            assert!(
                Instant::now() < deadline,
                "{what}: late child never became READY"
            );
            std::thread::sleep(Duration::from_millis(10));
        }
        self.late_pid = pid;
        self.children.push(late);
        pid
    }

    /// Add the provider-free head to a running population after a
    /// hook-clock separation, then wait for its READY.
    fn spawn_head(&mut self, what: &str) -> u32 {
        assert_eq!(self.head_pid, 0, "{what}: the head joins exactly once");
        let log = self.fixtures.dir.path().join("head.log");
        let out = std::fs::File::create(&log).expect("head log must create");
        let err = out.try_clone().expect("head stderr shares the log");
        let mut head = LiveChild {
            role: "head",
            child: Command::new(&self.fixtures.head)
                .arg(self.gate.to_str().unwrap())
                .env_clear()
                .stdin(Stdio::null())
                .stdout(out)
                .stderr(err)
                .die_with_parent()
                .spawn()
                .expect("spawn static head"),
            log,
        };
        let pid = head.pid();
        let deadline = Instant::now() + Duration::from_secs(60);
        loop {
            if head.has_prefix(&format!("READY pid={pid}")) {
                break;
            }
            assert!(
                head.child.try_wait().expect("try_wait").is_none(),
                "{what}: head exited before READY: {}",
                head.log_text()
            );
            assert!(Instant::now() < deadline, "{what}: head never became READY");
            std::thread::sleep(Duration::from_millis(10));
        }
        self.head_pid = pid;
        self.children.push(head);
        pid
    }
}

/// G18 oracle: the late provider cannot be replaced by ambient counts.
/// A 255-strong provider background plus the head creates zero late
/// presence (no owned mapping, no discovery, no slot); the late owner
/// alone admits it, joined by physical identity even though its bytes
/// are identical to the early provider's.
#[test]
fn test_late_provider_cannot_be_replaced_by_ambient_counts() {
    const WHAT: &str = "g18-late-not-ambient";
    let wall_start = Instant::now();
    let mut population =
        Population::spawn("g18-late", RETAINED_CHILDREN, UNPRIVILEGED_REPEAT, false);
    assert_eq!(population.children.len(), RETAINED_CHILDREN + 1);
    assert_eq!(
        sha256_file(&population.fixtures.early),
        sha256_file(&population.fixtures.late),
        "{WHAT}: the trap is set: identical bytes, distinct files"
    );
    // Inode numbers are stable across stat and maps (only the btrfs
    // device rendering differs); digests prove same-bytes.
    assert_ne!(
        std::fs::metadata(&population.fixtures.early).unwrap().ino(),
        std::fs::metadata(&population.fixtures.late).unwrap().ino(),
        "{WHAT}: distinct physical files"
    );

    // No owned process maps late.so: the background cannot conjure it.
    for child in &population.children {
        assert!(
            !maps_text(child.pid()).contains("late.so"),
            "{WHAT}: {} child {} must not map late.so before the late owner arrives",
            child.role,
            child.pid()
        );
    }

    // Discovery over the 255-strong background, before any call: early
    // identifies physically (cold tables admit no slots yet), late stays
    // absent, and every admitted slot targets owned files only.
    let hints = vec![
        population.fixtures.early.clone(),
        population.fixtures.late.clone(),
    ];
    let engine1 = Engine::discover(&system_args(hints.clone()), &Scope::System, None)
        .expect("system discovery");
    assert_module_identified(
        &engine1,
        population.children[0].pid(),
        &population.fixtures.early,
        WHAT,
    );
    assert_module_absent(&engine1, &population.fixtures.late, WHAT);
    assert_slots_target(&engine1, &["early.so"], WHAT);

    // The late owner arrives: late identifies with its own physical
    // identity while early stays retained; still no calls, still no
    // coverage from counts alone.
    let late_pid = population.spawn_late(WHAT);
    assert!(
        maps_text(late_pid).contains("late.so"),
        "{WHAT}: the late owner really maps late.so"
    );
    let engine2 = Engine::discover(&system_args(hints.clone()), &Scope::System, None)
        .expect("system rediscovery");
    assert_module_identified(&engine2, late_pid, &population.fixtures.late, WHAT);
    assert_module_identified(
        &engine2,
        population.children[0].pid(),
        &population.fixtures.early,
        WHAT,
    );
    assert_slots_target(&engine2, &["early.so", "late.so"], WHAT);
    let late_module = engine2
        .discovery()
        .modules
        .iter()
        .find(|module| module.path.ends_with("late.so"))
        .unwrap();
    let late_maps = maps_triple(late_pid, "late.so", WHAT);
    assert_eq!(
        (late_module.dev, late_module.ino),
        ((late_maps.0 as u64, late_maps.1 as u64), late_maps.2),
        "{WHAT}: late joins its own (dev, ino), not early's"
    );
    assert_ne!(
        late_maps,
        maps_triple(population.children[0].pid(), "early.so", WHAT),
        "{WHAT}: late and early keep distinct maps identities"
    );

    // After release the warm tables publish: both providers join fully
    // with their own slots, all owned.
    population.release_and_wait_ledgers();
    let engine3 =
        Engine::discover(&system_args(hints), &Scope::System, None).expect("post-call discovery");
    assert_module_joined(&engine3, late_pid, &population.fixtures.late, WHAT);
    assert_module_joined(
        &engine3,
        population.children[0].pid(),
        &population.fixtures.early,
        WHAT,
    );
    assert_slots_target(&engine3, &["early.so", "late.so"], WHAT);

    // The late ledger and TARGETs join the late file after release.
    let late_child = population
        .children
        .iter()
        .find(|child| child.pid() == late_pid)
        .unwrap();
    let late_text = late_child.log_text();
    let late_ledgers = parse_provider_ledgers(&late_text, WHAT);
    assert_eq!(
        late_ledgers.len(),
        1,
        "{WHAT}: single-burst late emits one LEDGER"
    );
    let late_ledger = &late_ledgers[0];
    assert_eq!(late_ledger.mode, "late");
    assert_eq!(late_ledger.burst, 1);
    assert!(late_ledger.complete);
    assert!(
        late_ledger
            .functions
            .iter()
            .all(|(_, attempts, successful)| (*attempts, *successful)
                == (UNPRIVILEGED_REPEAT as u64, UNPRIVILEGED_REPEAT as u64))
    );
    let late_maps = maps_triple(late_pid, "late.so", WHAT);
    for target in parse_targets(&late_text) {
        assert_eq!(
            (target.major, target.minor, target.ino),
            late_maps,
            "{WHAT}: late TARGET joins late.so"
        );
    }

    drop(engine1);
    drop(engine2);
    drop(engine3);
    population.terminate_all(WHAT, &|_| 0);
    println!(
        "g18: late-not-ambient: absent under 255 background, admitted by its owner, wall={:?}",
        wall_start.elapsed()
    );
}

/// Module identification without slot coverage: the kernel's identity
/// rendering plus the fixture digest. For cold tables (no call yet),
/// where planning slots would be dishonest.
fn assert_module_identified(engine: &Engine, pid: u32, object: &Path, what: &str) {
    let name = object.file_name().unwrap().to_string_lossy().into_owned();
    let maps = std::fs::read_to_string(format!("/proc/{pid}/maps")).expect("owned maps must read");
    let mut found = None;
    for line in maps.lines() {
        let fields: Vec<&str> = line.splitn(6, ' ').collect();
        if fields.len() == 6 && fields[5].ends_with(&name) {
            let (major, minor) = fields[3].split_once(':').unwrap();
            found = Some((
                (
                    u64::from_str_radix(major, 16).unwrap(),
                    u64::from_str_radix(minor, 16).unwrap(),
                ),
                fields[4].parse::<u64>().unwrap(),
            ));
            break;
        }
    }
    let (dev, ino) = found
        .unwrap_or_else(|| panic!("{what}: owned pid {pid} maps no object ending with {name}"));
    let module = engine
        .discovery()
        .modules
        .iter()
        .find(|module| module.path.ends_with(&name))
        .unwrap_or_else(|| panic!("{what}: {name} must be a discovered module"));
    assert_eq!(
        (module.dev, module.ino),
        (dev, ino),
        "{what}: {name} joins (dev, ino)"
    );
    assert_eq!(
        module.sha256.as_deref(),
        Some(sha256_file(object).as_str()),
        "{what}: {name} joins the fixture digest"
    );
    println!("t8: {what}: {name} identified: ino={ino}");
}

/// A discovered module carries the kernel's identity rendering and the
/// fixture digest, and every planned slot into it resolves inside the
/// object's own bytes. Mirrors the C7 join (the same public shape).
fn assert_module_joined(engine: &Engine, pid: u32, object: &Path, what: &str) {
    let name = object.file_name().unwrap().to_string_lossy().into_owned();
    let (dev, ino) = {
        let maps =
            std::fs::read_to_string(format!("/proc/{pid}/maps")).expect("owned maps must read");
        let mut found = None;
        for line in maps.lines() {
            let fields: Vec<&str> = line.splitn(6, ' ').collect();
            if fields.len() == 6 && fields[5].ends_with(&name) {
                let (major, minor) = fields[3].split_once(':').unwrap();
                found = Some((
                    (
                        u64::from_str_radix(major, 16).unwrap(),
                        u64::from_str_radix(minor, 16).unwrap(),
                    ),
                    fields[4].parse::<u64>().unwrap(),
                ));
                break;
            }
        }
        found.unwrap_or_else(|| panic!("{what}: owned pid {pid} maps no object ending with {name}"))
    };
    let module = engine
        .discovery()
        .modules
        .iter()
        .find(|module| module.path.ends_with(&name))
        .unwrap_or_else(|| panic!("{what}: {name} must be a discovered module"));
    assert_eq!(
        (module.dev, module.ino),
        (dev, ino),
        "{what}: {name} joins (dev, ino)"
    );
    assert_eq!(
        module.sha256.as_deref(),
        Some(sha256_file(object).as_str()),
        "{what}: {name} joins the fixture digest"
    );
    let len = std::fs::metadata(object).unwrap().len();
    let slots: Vec<_> = engine
        .plan()
        .slots
        .iter()
        .filter(|slot| slot.object_path.ends_with(&name))
        .collect();
    assert!(
        !slots.is_empty(),
        "{what}: {name} admits at least one planned slot"
    );
    for slot in &slots {
        assert!(
            slot.file_offset < len,
            "{what}: {name} slot offset resolves inside {len} bytes"
        );
    }
    println!(
        "t8: {what}: {name} admitted: {} slot(s), ino={ino}",
        slots.len()
    );
}

fn assert_module_absent(engine: &Engine, object: &Path, what: &str) {
    let name = object.file_name().unwrap().to_string_lossy().into_owned();
    assert!(
        !engine
            .discovery()
            .modules
            .iter()
            .any(|module| module.path.ends_with(&name)),
        "{what}: nothing maps {name} yet"
    );
    assert!(
        !engine
            .plan()
            .slots
            .iter()
            .any(|slot| slot.object_path.ends_with(&name)),
        "{what}: no slot targets unmapped {name}"
    );
}

/// Every admitted slot targets one of the named owned objects: ambient
/// coverage can never substitute for owned admission.
fn assert_slots_target(engine: &Engine, allowed: &[&str], what: &str) {
    for slot in &engine.plan().slots {
        assert!(
            allowed.iter().any(|name| slot.object_path.ends_with(name)),
            "{what}: slot targets ambient object {}",
            slot.object_path
        );
    }
}

/// Every minted loader ticket (any state): with no removals this is the
/// exact allocated set, insensitive to the prepared/attached distinction.
fn minted_ids(engine: &Engine) -> BTreeSet<u16> {
    let mut ids = BTreeSet::new();
    for view in &engine.view_table.views {
        ids.extend(
            engine
                .loader_registry
                .ids_for_view(view.id())
                .iter()
                .map(|id| id.get()),
        );
    }
    ids
}

/// Which clock a freed-slot wait tick charges (binding ruling 17:58).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum FreedSlotWaitPhase {
    /// A worker batch is genuinely pending on a running worker: exempt
    /// from the engine budget, bounded by the derived wall bound instead.
    WorkerPending,
    /// The batch failed, lost its worker, or the ticket carries no
    /// batch: the leg fails at once (the engine quarantines).
    Refused,
    /// Every other tick, including queued retirements or rejected keys
    /// without a pending batch: counts against the one engine budget.
    Engine,
}

/// Typed freed-slot wait state for one tick, read side-effect-free
/// from the engine (ticket presence, queue presence) and the session
/// (batch status, worker liveness). Never by polling (which would
/// consume `Settled`) and never from log text.
#[derive(Debug, Clone, Copy)]
struct FreedSlotWaitState {
    ticket_present: bool,
    /// The ticket's batch status; meaningful only with a ticket
    /// (`None` there means a batchless ticket).
    batch: Option<BatchStatus>,
    worker_running: bool,
    retirements_queued: bool,
    rejected_keys_queued: bool,
}

/// Worker-pending wall-bound margin over the measured serial close
/// cost (test timeout, not a product budget): covers close slowdown
/// under load. Validated by the Fedora loaded control.
const FREED_SLOT_CLOSE_MARGIN: u64 = 4;
/// Worker-pending wall-bound floor in ms (test timeout): worker wakeup
/// plus loaded scheduling plus engine frames around the closes.
const FREED_SLOT_CLOSE_FLOOR_MS: u64 = 60_000;

/// Classify one freed-slot wait tick from typed retirement state.
/// Mirrors `NativeRetirement::poll` without its side effects (no
/// `refused` latching, no `pending` consumption): `WorkerPending` only
/// while a batch is actually pending on a running worker; queued
/// retirements or rejected keys without a pending batch are engine
/// work, never worker waiting.
fn freed_slot_wait_phase(state: FreedSlotWaitState) -> FreedSlotWaitPhase {
    let Some(batch) = state.batch.filter(|_| state.ticket_present) else {
        // No ticket, or a ticket without a batch: without a ticket the
        // engine is free to admit whatever queues (M2: queues alone
        // never exempt); a batchless ticket is already refused.
        let _ = (state.retirements_queued, state.rejected_keys_queued);
        if state.ticket_present {
            return FreedSlotWaitPhase::Refused;
        }
        return FreedSlotWaitPhase::Engine;
    };
    match batch {
        BatchStatus::Pending if state.worker_running => FreedSlotWaitPhase::WorkerPending,
        BatchStatus::Pending | BatchStatus::Failed => FreedSlotWaitPhase::Refused,
        BatchStatus::Released => FreedSlotWaitPhase::Engine,
    }
}

/// Phase-helper truth table on scripted states (binding ruling 17:58,
/// M2): queued retirements or rejected keys without a pending batch
/// are engine ticks; only a pending batch on a running worker is
/// exempt; failed, workerless and batchless tickets refuse; a
/// released batch is engine work (the engine's next poll settles it).
#[test]
fn freed_slot_wait_phase_classifies_typed_retirement_state() {
    use FreedSlotWaitPhase::{Engine, Refused, WorkerPending};
    // (ticket, batch, worker, retirements, rejected keys, phase)
    type PhaseRow = (
        bool,
        Option<BatchStatus>,
        bool,
        bool,
        bool,
        FreedSlotWaitPhase,
    );
    let rows: &[PhaseRow] = &[
        (false, None, false, false, false, Engine),
        (false, None, true, false, false, Engine),
        (false, None, true, true, false, Engine),
        (false, None, false, false, true, Engine),
        (false, None, true, true, true, Engine),
        (
            false,
            Some(BatchStatus::Pending),
            true,
            false,
            false,
            Engine,
        ),
        (
            true,
            Some(BatchStatus::Pending),
            true,
            false,
            false,
            WorkerPending,
        ),
        (
            true,
            Some(BatchStatus::Pending),
            true,
            true,
            true,
            WorkerPending,
        ),
        (
            true,
            Some(BatchStatus::Pending),
            false,
            false,
            false,
            Refused,
        ),
        (true, Some(BatchStatus::Pending), false, true, true, Refused),
        (true, Some(BatchStatus::Failed), true, false, false, Refused),
        (true, Some(BatchStatus::Failed), false, true, true, Refused),
        (true, None, true, false, false, Refused),
        (true, None, false, true, true, Refused),
        (true, Some(BatchStatus::Released), true, true, true, Engine),
        (
            true,
            Some(BatchStatus::Released),
            false,
            false,
            false,
            Engine,
        ),
    ];
    for (ticket_present, batch, worker_running, retirements_queued, rejected_keys_queued, phase) in
        rows.iter().copied()
    {
        assert_eq!(
            freed_slot_wait_phase(FreedSlotWaitState {
                ticket_present,
                batch,
                worker_running,
                retirements_queued,
                rejected_keys_queued,
            }),
            phase,
            "ticket={ticket_present} batch={batch:?} worker={worker_running} \
             retirements={retirements_queued} keys={rejected_keys_queued}"
        );
    }
}

/// Tick-start snapshot for the ledger-witnessed suffix census: the
/// resident `(view id, pid, allocation generation)` set, each view's
/// loader ids (live and tombstoned: tombstoning leaves no ledger
/// entry, so only removal or overwrite moves the count), each view's
/// tombstoned loader ids, and the three log lengths (loader attempts,
/// arm outcomes, view log). The
/// allocation generation is the view log ordinal of the id's latest
/// `Allocated` entry (0 if never logged): numeric view IDs recycle
/// (`allocate_view_id_inner` prefers retired IDs), so the bare id
/// never identifies a view. The per-tick reader diffs this against
/// the tick-end engine state plus the log slices since the boundary.
#[derive(Debug, Clone)]
struct SuffixTickStart {
    views: BTreeSet<(ProcessViewId, u32, usize)>,
    per_view: BTreeMap<ProcessViewId, BTreeSet<u16>>,
    tombstoned: BTreeMap<ProcessViewId, BTreeSet<u16>>,
    ledger_len: usize,
    trace_len: usize,
    viewlog_len: usize,
    map_start: usize,
    refresh_len: usize,
}

/// Snapshot the suffix census start state, read side-effect-free from
/// typed engine state; never from log text. Views owned by `head_pid`
/// are excluded (a tracking view for the deferred head is legitimate;
/// the head is pinned separately: unarmed and ticketless end-state
/// here, admission and service by the latch over the refresh
/// ledger); pass `None` when the engine has no head.
fn suffix_tick_snapshot(engine: &Engine, head_pid: Option<u32>) -> SuffixTickStart {
    let mut alloc_ord: BTreeMap<ProcessViewId, usize> = BTreeMap::new();
    for entry in engine.view_log() {
        if entry.kind == super::ViewLogKind::Allocated {
            alloc_ord.insert(entry.view, entry.ordinal);
        }
    }
    let mut views = BTreeSet::new();
    let mut per_view = BTreeMap::new();
    let mut tombstoned = BTreeMap::new();
    for view in &engine.view_table.views {
        if Some(view.pid()) == head_pid {
            continue;
        }
        views.insert((
            view.id(),
            view.pid(),
            alloc_ord.get(&view.id()).copied().unwrap_or(0),
        ));
        let mut all = BTreeSet::new();
        let mut dead = BTreeSet::new();
        for id in engine.loader_registry.ids_for_view(view.id()) {
            all.insert(id.get());
            if engine.loader_registry.is_tombstoned(id) {
                dead.insert(id.get());
            }
        }
        per_view.insert(view.id(), all);
        tombstoned.insert(view.id(), dead);
    }
    SuffixTickStart {
        views,
        per_view,
        tombstoned,
        ledger_len: engine.loader_registry.attempts().len(),
        trace_len: engine.arm_outcomes().len(),
        viewlog_len: engine.view_log().len(),
        map_start: engine.refresh_queue.len(),
        refresh_len: engine.refresh_queue.refresh_ledger().len(),
    }
}

/// Whether an arm-outcome kind is a failed rearm: ordinary and
/// generation-lost failures plus invariants fail; successful,
/// deferred and unarmable attempts pass.
fn arm_outcome_failed(kind: ArmOutcomeKind) -> bool {
    matches!(
        kind,
        ArmOutcomeKind::OrdinaryFailure
            | ArmOutcomeKind::GenerationLost
            | ArmOutcomeKind::Invariant
    )
}

/// Views owned by one pid, any liveness: tracking views count
/// (ruling: tracking is legitimate observer behaviour; service is
/// what deferral defers).
fn head_view_ids(engine: &Engine, head_pid: u32) -> Vec<ProcessViewId> {
    engine
        .view_table.views
        .iter()
        .filter(|view| view.pid() == head_pid)
        .map(|view| view.id())
        .collect()
}

/// Loader contexts (tickets) held on one pid's views, in view order.
fn head_loader_ids(engine: &Engine, head_pid: u32) -> Vec<u16> {
    head_view_ids(engine, head_pid)
        .iter()
        .flat_map(|id| engine.loader_registry.ids_for_view(*id))
        .map(|id| id.get())
        .collect()
}

/// Whether a pid holds no view at all. Only pinned at dispatch (no
/// service has run yet); later a tracking view is legitimate and the
/// head is governed by [`head_service_state`] instead.
fn head_viewless(engine: &Engine, head_pid: u32) -> bool {
    head_view_ids(engine, head_pid).is_empty()
}

/// Sticky unfinished rows for consumed refresh overflows: the
/// defer-not-drop accounting ("work remains unfinished") filed when
/// the all-blocked head deferred. Sticky by design: later service
/// never erases it, and retry overflows file a distinct reason, so
/// exactly one row names the head's deferral for the episode.
fn unfinished_rows(engine: &Engine) -> usize {
    engine
        .publish.counters
        .object_skips
        .iter()
        .filter(|skip| {
            skip.subject == "live discovery refresh"
                && skip.reason
                    == "refresh requests exceeded the bounded pending queue; work remains unfinished"
        })
        .count()
}

/// Whether the sticky deferral accounting holds: exactly one
/// unfinished row names the head's deferral for the episode (filed
/// once at dispatch, never erased, retries file a distinct reason).
/// Absence and duplication both fail closed.
fn head_rows_ok(unfinished_rows: usize) -> bool {
    unfinished_rows == 1
}

/// Sticky-row violation for one observed head state, if any: a queued
/// request must carry its row, and a drained-but-admitted request
/// must not lose it. Single source for the verdict and every
/// gap/kill quantum; admission and service are the latch's job.
fn head_row_violation(
    requested: bool,
    admitted: bool,
    unfinished_rows: usize,
) -> Option<&'static str> {
    if requested && !head_rows_ok(unfinished_rows) {
        Some("the head request lacks its unfinished row")
    } else if !requested && admitted && !head_rows_ok(unfinished_rows) {
        Some("the admitted head lost its unfinished row")
    } else {
        None
    }
}

/// Admission latch for the deferred head request: every head queue
/// event replays here in ledger order, every quantum, with no
/// uncensored window. Service is proven only by a `Completed` record
/// for an exact lineage serial — never by absence, and never by an
/// escalation shed.
#[derive(Debug, Clone, PartialEq, Eq)]
enum HeadLatch {
    /// No head admission observed yet.
    Unadmitted,
    /// Head request admitted; lineage holds every serial the
    /// request held (admission plus renewals).
    Admitted { lineage: BTreeSet<u64> },
    /// A `Completed` record matched the lineage: service proven.
    Serviced,
}

/// Exact latch violation (fail-closed reasons, tabled).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum HeadLatchViolation {
    /// Admission at/above map capacity without a kill freed slot.
    AtCapacity { occupancy: usize },
    /// The request left the queue with no matching completion
    /// record (immediate cause when the ledger names one).
    SilentRemoval { cause: Option<RefreshRemovalCause> },
    /// A completion names a serial outside the lineage.
    ForeignGeneration { serial: u64 },
    /// The request was shed by the repeated-drop escalation: its
    /// inventory transaction failed, so the removal proves nothing
    /// about service even when the serial matches the lineage.
    DroppedPassEscalation { serial: u64 },
    /// Queue and ledger disagree; the detail names the trigger.
    LedgerGap { detail: &'static str },
}
