
const TARGETS: u64 = 32;
const COUNTED: u64 = 400;
const SHARED: u64 = 258;
const RUN_SECONDS: u64 = 1200;
const INPUT_LIMIT: u64 = 16 * 1024 * 1024;

/// Parameterized wrap schedule: `counted` A rounds, `shared` shared rounds,
/// then the fence/proof pair. The G21 wrap gate runs `WRAP_SCHEDULE` at the
/// declared accelerated cadences (250ms pid / 50ms system, R-17); the short
/// full-transition pilot runs `PILOT_SCHEDULE` (32/4/540s) at default cadence
/// and default diagnostic capacities. The pilot makes no wrap claim: it
/// measures settling, gap shapes and footer production. Every validator that
/// depends on the schedule takes these values as arguments; the
/// `COUNTED`/`SHARED` consts only anchor the fixture maxima and legacy
/// full-schedule unit fixtures, while the live gate reads `WRAP_SCHEDULE`
/// so a schedule slip cannot silently reshape it.
struct WrapSchedule {
    counted: u64,
    shared: u64,
    run_seconds: u64,
    deadline_ms: u64,
}
const PILOT_SCHEDULE: WrapSchedule = WrapSchedule {
    counted: 32,
    shared: 4,
    run_seconds: 540,
    deadline_ms: 590_000,
};

/// Live wrap-gate schedule (R-17): counted/shared rounds derived from pilot
/// record rates with margin, at the declared accelerated cadence below.
/// Both default rings must still actually wrap (per-kind evicted counters),
/// and paired parity stays exact. Pilot footer (C=32/S=4, k=32): ordinary
/// 3232 (96/A-round, 32/S-round), exceptional 3897 (101/A-round,
/// 69/S-round); C=260/S=4 yields ordinary 24800 and exceptional ~15-23k,
/// both over the 24576/8192 capacities with a thin 224-record ordinary
/// margin. Longer counted runs (C=286: 1056 margin) exceeded the former
/// 900 s system bound live (enabled leg reached 249/286); 10% margin needs
/// C~=330 at 32/round, infeasible on available hosts. The per-leg bound is
/// 1200 s (hang guard only, proof unchanged).
const WRAP_COUNTED: u64 = 260;
const WRAP_SHARED: u64 = 4;
const WRAP_SCHEDULE: WrapSchedule = WrapSchedule {
    counted: WRAP_COUNTED,
    shared: WRAP_SHARED,
    run_seconds: RUN_SECONDS,
    deadline_ms: 1_200_000,
};

/// Declared accelerated inter-pass cadences for the live wrap legs (R-17),
/// applied through the existing test-only scoped override. Production builds
/// and all unselected tests retain the 1 s cadence. The system leg scans the
/// whole machine per pass, so it uses a faster cadence to fit the same 1200 s
/// per-leg bound; both cadences are declared up front per run.
const WRAP_PID_POLL_INTERVAL_MS: u64 = 250;
const WRAP_SYSTEM_POLL_INTERVAL_MS: u64 = 50;

/// Workload trailing CLI arguments `[NONCE, DEADLINE_MS, COUNTED, SHARED]`
/// for a schedule, with the fixture binary's own bounds enforced first
/// (deadline 1..=1_200_000, counted 1..=400, shared 1..=258) plus the
/// harness/fixture lifetime coordination: the workload's own deadline
/// must cover the harness run budget, or the fixture would self-cancel
/// mid-leg. Pure so unit tests pin the coordination without a fixture.
fn schedule_args(schedule: &WrapSchedule) -> Result<Vec<String>> {
    ensure!(
        schedule.deadline_ms >= schedule.run_seconds * 1000,
        "workload deadline {}ms does not cover the {}s run budget",
        schedule.deadline_ms,
        schedule.run_seconds
    );
    ensure!(
        (1..=1_200_000).contains(&schedule.deadline_ms),
        "workload deadline out of range 1..=1200000: {}",
        schedule.deadline_ms
    );
    ensure!(
        (1..=COUNTED).contains(&schedule.counted),
        "counted rounds out of range 1..={COUNTED}: {}",
        schedule.counted
    );
    ensure!(
        (1..=SHARED).contains(&schedule.shared),
        "shared rounds out of range 1..={SHARED}: {}",
        schedule.shared
    );
    Ok(vec![
        "0123456789abcdef0123456789abcdef".to_owned(),
        schedule.deadline_ms.to_string(),
        schedule.counted.to_string(),
        schedule.shared.to_string(),
    ])
}

struct WrapWorkload {
    process: LedgerProcess,
    control: std::fs::File,
    dir: tempfile::TempDir,
}
impl WrapWorkload {
    fn spawn_profile(probe: bool) -> Result<Self> {
        use std::os::unix::fs::OpenOptionsExt;
        assert!(probe, "only the 3-round probe uses the profile seam");
        let source = std::env::var_os("P11SCOPE_DIAGNOSTICS_WRAP_PREBUILT_DIR")
            .context("supply the controller-verified prebuilt32-object fixture directory")?;
        let dir = tempfile::tempdir()?;
        copy_wrap_prebuilt(Path::new(&source), dir.path())?;
        let fifo = dir.path().join("control");
        ensure!(
            Command::new("mkfifo")
                .args(["-m", "600"])
                .arg(&fifo)
                .status()?
                .success()
        );
        let out = dir.path().join("workload.out");
        let child = Command::new(dir.path().join("workload"))
            .args([
                dir.path().to_path_buf(),
                fifo.clone(),
                dir.path().join("calls.jsonl"),
            ])
            .args(vec![
                "0123456789abcdef0123456789abcdef",
                "90000",
                "3",
                "1",
                "probe",
            ])
            .stdin(Stdio::null())
            .stdout(std::fs::File::create(&out)?)
            .stderr(std::fs::File::create(dir.path().join("workload.err"))?)
            .die_with_parent()
            .spawn()?;
        let process = LedgerProcess { child, out };
        process.wait_for("{\"event\":\"prepared\",", Duration::from_secs(5))?;
        let control = std::fs::OpenOptions::new()
            .write(true)
            .custom_flags(libc::O_NONBLOCK | libc::O_CLOEXEC)
            .open(fifo)?;
        Ok(Self {
            process,
            control,
            dir,
        })
    }
    /// Spawn the full-transition workload (A, shared, fence, proof) under
    /// an explicit schedule. The bounds mirror the fixture binary's own
    /// `number()` limits (`diagnostics-wrap-ledger.c`), so a bad schedule
    /// is refused here with its values, never as a workload exit-2.
    fn spawn_schedule(schedule: &WrapSchedule) -> Result<Self> {
        use std::os::unix::fs::OpenOptionsExt;
        let args = schedule_args(schedule)?;
        let source = std::env::var_os("P11SCOPE_DIAGNOSTICS_WRAP_PREBUILT_DIR")
            .context("supply the controller-verified prebuilt32-object fixture directory")?;
        let dir = tempfile::tempdir()?;
        copy_wrap_prebuilt(Path::new(&source), dir.path())?;
        let fifo = dir.path().join("control");
        ensure!(
            Command::new("mkfifo")
                .args(["-m", "600"])
                .arg(&fifo)
                .status()?
                .success()
        );
        let out = dir.path().join("workload.out");
        let child = Command::new(dir.path().join("workload"))
            .args([
                dir.path().to_path_buf(),
                fifo.clone(),
                dir.path().join("calls.jsonl"),
            ])
            .args(args)
            .stdin(Stdio::null())
            .stdout(std::fs::File::create(&out)?)
            .stderr(std::fs::File::create(dir.path().join("workload.err"))?)
            .die_with_parent()
            .spawn()?;
        let process = LedgerProcess { child, out };
        process.wait_for("{\"event\":\"prepared\",", Duration::from_secs(5))?;
        let control = std::fs::OpenOptions::new()
            .write(true)
            .custom_flags(libc::O_NONBLOCK | libc::O_CLOEXEC)
            .open(fifo)?;
        Ok(Self {
            process,
            control,
            dir,
        })
    }
    fn check_mapping(&self, name: &str) -> Result<()> {
        use scopekit_identity::file::map_files::map_files_identity;
        use std::os::unix::ffi::OsStrExt;
        let path = self.dir.path().join(name);
        let file = std::fs::File::open(&path)?;
        let held = self_mapped_file(&file).map(|mapped| mapped.identity).map_err(anyhow::Error::msg)?;
        let maps = scopekit_procfs::maps::parse_maps(&std::fs::read(format!(
            "/proc/{}/maps",
            self.process.pid()
        ))?)
        .map_err(anyhow::Error::msg)?;
        let loaded = maps
            .iter()
            .find(|entry| {
                entry.permissions[2] == b'x'
                    && entry.raw_path.as_deref() == Some(path.as_os_str().as_bytes())
            })
            .context(format!("{name} has no owned executable mapping"))?;
        let target = map_files_identity(self.process.pid(), loaded.start, loaded.end)?;
        ensure!(
            held == target,
            "held and loaded fixture file differ: {name}"
        );
        Ok(())
    }
    fn command(&self, command: &str, event: &str, round: u64) -> Result<()> {
        writeln!(&self.control, "{command}")?;
        self.process.wait_for(
            &format!("{{\"event\":\"{event}\",\"round\":{round},"),
            Duration::from_secs(5),
        )
    }
    fn check_commons(&self) -> Result<()> {
        for index in 0..32 {
            self.check_mapping(&format!("libdemotion-common-{index:02}.so"))?;
        }
        Ok(())
    }
    fn check_providers(&self, side: char) -> Result<()> {
        for index in 0..32 {
            self.check_mapping(&format!("provider-{side}-{index:02}.so"))?;
        }
        Ok(())
    }
}

/// Read only newly complete JSONL lines. A partial last line remains at the old
/// file offset and cannot masquerade as a committed capture milestone.
fn new_lines(path: &Path, offset: &mut u64) -> Result<Vec<serde_json::Value>> {
    let mut file = match std::fs::File::open(path) {
        Ok(file) => file,
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => return Ok(Vec::new()),
        Err(error) => return Err(error.into()),
    };
    new_lines_from(&mut file, offset)
}

/// Read newly complete JSONL lines from an already-open file. Split from
/// [`new_lines`] so the live-file reader can fstat the same handle it reads
/// (no rotate-between-stat-and-open window).
fn new_lines_from(file: &mut std::fs::File, offset: &mut u64) -> Result<Vec<serde_json::Value>> {
    file.seek(SeekFrom::Start(*offset))?;
    let mut bytes = Vec::new();
    file.take(INPUT_LIMIT + 1).read_to_end(&mut bytes)?;
    ensure!(
        bytes.len() as u64 <= INPUT_LIMIT,
        "owned JSONL delta exceeds16MiB"
    );
    let Some(end) = bytes
        .iter()
        .rposition(|byte| *byte == b'\n')
        .map(|at| at + 1)
    else {
        return Ok(Vec::new());
    };
    let rows = bytes[..end]
        .split(|byte| *byte == b'\n')
        .filter(|line| !line.is_empty())
        .map(serde_json::from_slice)
        .collect::<std::result::Result<Vec<_>, _>>()?;
    *offset += end as u64;
    Ok(rows)
}

/// Parse the provider index from an owned module path. Only the exact
/// indexed suffixes (`provider-A-%02d.so`, `provider-B-%02d.so`) identify a
/// wrap edge; anything else is foreign to this gate.
fn provider_index(path: &str, side: char) -> Option<u32> {
    let file = path.rsplit('/').next().unwrap_or(path);
    let prefix = if side == 'A' {
        "provider-A-"
    } else {
        "provider-B-"
    };
    let index: u32 = file
        .strip_prefix(prefix)?
        .strip_suffix(".so")?
        .parse()
        .ok()?;
    (u64::from(index) < TARGETS).then_some(index)
}

/// Rotated event-segment sequence numbers (`events.jsonl.N`) present next
/// to the live file, ascending. The engine names rotations sequentially
/// and never rewrites a rotated segment, so each is read whole exactly once.
fn rotated_segment_seqs(live: &Path) -> Vec<u64> {
    let live_name = live
        .file_name()
        .and_then(|name| name.to_str())
        .unwrap_or_default();
    let mut seqs = Vec::new();
    let Some(parent) = live.parent() else {
        return seqs;
    };
    let Ok(entries) = std::fs::read_dir(parent) else {
        return seqs;
    };
    for entry in entries.flatten() {
        let name = entry.file_name().to_string_lossy().into_owned();
        let Some(suffix) = name
            .strip_prefix(live_name)
            .and_then(|rest| rest.strip_prefix('.'))
        else {
            continue;
        };
        if let Ok(seq) = suffix.parse::<u64>() {
            seqs.push(seq);
        }
    }
    seqs.sort_unstable();
    seqs
}

#[derive(Default)]
struct PassView {
    consumed_segments: BTreeSet<u64>,
    segment_offsets: BTreeMap<u64, u64>,
    live_offset: u64,
    live_id: Option<(u64, u64)>,
    last_seq: Option<u64>,
    a: BTreeMap<u32, serde_json::Value>,
    b: BTreeMap<u32, serde_json::Value>,
    evidence: Vec<GapEvidence>,
    evidence_index: HashMap<(Option<String>, Option<String>, String, String), usize>,
    caller_id: Option<String>,
    module_a: BTreeMap<u32, String>,
    module_b: BTreeMap<u32, String>,
    commits: u64,
}
impl PassView {
    /// All 32 A-edge counts in index order, or `None` while any edge is
    /// still unobserved. Milestones gate on the full set, never a prefix.
    fn a_counts(&self) -> Option<Vec<u64>> {
        (0..TARGETS as u32)
            .map(|index| self.a.get(&index)?.get("entries")?.get("count")?.as_u64())
            .collect()
    }
    /// All 32 B-edge counts in index order, or `None` while any edge is
    /// still unobserved.
    fn b_counts(&self) -> Option<Vec<u64>> {
        (0..TARGETS as u32)
            .map(|index| self.b.get(&index)?.get("entries")?.get("count")?.as_u64())
            .collect()
    }
    /// All 32 A module ids in index order, or `None` while any is unknown.
    fn modules_a(&self) -> Option<Vec<String>> {
        (0..TARGETS as u32)
            .map(|index| self.module_a.get(&index).cloned())
            .collect()
    }
    /// All 32 B module ids in index order, or `None` while any is unknown.
    fn modules_b(&self) -> Option<Vec<String>> {
        (0..TARGETS as u32)
            .map(|index| self.module_b.get(&index).cloned())
            .collect()
    }
    fn side_armed(side: &BTreeMap<u32, serde_json::Value>) -> bool {
        side.len() == TARGETS as usize
            && side
                .values()
                .all(|edge| edge["capture"] == "armed" && edge["presence"] == "mapped")
    }
    /// (observed edges, min count, max count) for timeout diagnostics.
    fn side_summary(side: &BTreeMap<u32, serde_json::Value>) -> (usize, Option<u64>, Option<u64>) {
        let mut counts: Vec<u64> = side
            .values()
            .filter_map(|edge| edge["entries"]["count"].as_u64())
            .collect();
        counts.sort_unstable();
        (side.len(), counts.first().copied(), counts.last().copied())
    }
    fn refresh(&mut self, path: &Path, pid: u32) -> Result<bool> {
        // Rotation-aware incremental delta: whole not-yet-consumed rotated
        // segments (each read once, from its tracked offset) plus only the
        // live file's new bytes since the last tick, merged by global
        // sequence. Already-seen rows (live content re-read from its rotated
        // segment) drop out by sequence, and a sequence gap (evidence evicted
        // before reading) fails loudly instead of validating on a partial
        // stream. The live byte offset resets when the file's identity
        // changes (rotation replaced it) or it shrank (truncation); the
        // identity is fstat'd on the read handle, so a rotate racing the
        // tick cannot silently skip rows.
        let live_name = path
            .file_name()
            .and_then(|name| name.to_str())
            .unwrap_or_default()
            .to_owned();
        let mut fresh = Vec::new();
        for seq in rotated_segment_seqs(path) {
            if self.consumed_segments.contains(&seq) {
                continue;
            }
            let segment = path.with_file_name(format!("{live_name}.{seq}"));
            let offset = self.segment_offsets.entry(seq).or_insert(0);
            fresh.extend(new_lines(&segment, offset)?);
            self.consumed_segments.insert(seq);
        }
        match std::fs::File::open(path) {
            Ok(mut live) => {
                let meta = live.metadata()?;
                let id = (meta.dev(), meta.ino());
                if self.live_id != Some(id) || meta.len() < self.live_offset {
                    self.live_offset = 0;
                }
                self.live_id = Some(id);
                fresh.extend(new_lines_from(&mut live, &mut self.live_offset)?);
            }
            Err(error) if error.kind() == std::io::ErrorKind::NotFound => {}
            Err(error) => return Err(error.into()),
        }
        fresh.sort_by_key(|row| row["seq"].as_u64().unwrap_or(u64::MAX));
        let mut rows = Vec::new();
        for row in fresh {
            let seq = row["seq"].as_u64().context("event sequence number")?;
            match self.last_seq {
                None => rows.push((seq, row)),
                Some(last) if seq <= last => continue,
                Some(_) => rows.push((seq, row)),
            }
        }
        if let (Some(last), Some((first, _))) = (self.last_seq, rows.first()) {
            ensure!(
                *first <= last + 1,
                "event evidence evicted before reading: last seq {last}, next seq {first}"
            );
        }
        let mut moved = false;
        for (seq, row) in &rows {
            self.last_seq = Some(self.last_seq.map_or(*seq, |last| last.max(*seq)));
            let event = &row["event"];
            if row["kind"] == "edge_observed" && event["identity_context"]["caller"]["pid"] == pid {
                if let Some(id) = event["identity_context"]["caller"]["id"].as_str() {
                    self.caller_id = Some(id.to_owned());
                    moved = true;
                }
                if let Some(path) = event["identity_context"]["module"]["path"].as_str() {
                    let module = event["identity_context"]["module"]["id"]
                        .as_str()
                        .map(str::to_owned);
                    if let Some(index) = provider_index(path, 'A') {
                        self.a.insert(index, event.clone());
                        moved = true;
                        if let Some(module) = module.clone() {
                            self.module_a.insert(index, module);
                        }
                    }
                    if let Some(index) = provider_index(path, 'B') {
                        self.b.insert(index, event.clone());
                        moved = true;
                        if let Some(module) = module {
                            self.module_b.insert(index, module);
                        }
                    }
                }
            }
            if row["kind"] == "gap_recorded" {
                let (Some(subject), Some(reason)) =
                    (event["subject"].as_str(), event["reason"].as_str())
                else {
                    continue;
                };
                let candidate = GapEvidence {
                    caller: event["caller"].as_str().map(str::to_owned),
                    module: event["module"].as_str().map(str::to_owned),
                    subject: subject.to_owned(),
                    reason: reason.to_owned(),
                    repeats: 1,
                };
                let key = (
                    candidate.caller.clone(),
                    candidate.module.clone(),
                    candidate.subject.clone(),
                    candidate.reason.clone(),
                );
                if !self.evidence_index.contains_key(&key) {
                    self.evidence_index.insert(key, self.evidence.len());
                    self.evidence.push(candidate);
                    moved = true;
                }
            }
            if row["kind"] == "gap_repeated"
                && let (Some(index), Some(repeats)) =
                    (event["index"].as_u64(), event["repeats"].as_u64())
                && let Some(known) = self.evidence.get_mut(index as usize)
            {
                known.repeats = repeats;
                moved = true;
            }
        }
        // Validation trigger: the trailing commit (a full pass landed) or
        // any view-changing row (edge/gap evidence moved mid-pass). A
        // commit-only gate skips validation when a read lands between a
        // pass's rows and its commit marker; every trigger re-checks the
        // current view through the stale/predicate gates, so extra triggers
        // re-affirm instead of double-issuing.
        self.commits += rows
            .iter()
            .filter(|(_, row)| row["kind"] == "pass_committed")
            .count() as u64;
        Ok(moved
            || rows
                .last()
                .is_some_and(|(_, row)| row["kind"] == "pass_committed"))
    }
}

/// One observed `gap_recorded` identity plus its stream-tracked repeats.
/// Mid-run `gap_repeated` values are lower bounds (emitted at power-of-two
/// crossings with the current cumulative count, so 19/21/26/29 all occur);
/// the pre-`ended` flush makes the last value per index exact. Round-2
/// validation goes through the startup gate, which treats mid-run values
/// as bounds, never as finals.
#[derive(Debug, Clone, PartialEq, Eq)]
struct GapEvidence {
    caller: Option<String>,
    module: Option<String>,
    subject: String,
    reason: String,
    repeats: u64,
}

/// Parse a retirement range `(base, absolute]` from a gap reason.
/// Requires `base < absolute` and a consistent `(N unattributed calls)` N.
fn retirement_range(reason: &str) -> Option<(u64, u64)> {
    let open = reason.find("absolute count range (")? + "absolute count range ".len();
    let comma = reason[open..].find(',')? + open;
    let close = reason[comma..].find(']')? + comma;
    let base: u64 = reason[open + 1..comma].trim().parse().ok()?;
    let absolute: u64 = reason[comma + 1..close].trim().parse().ok()?;
    if base >= absolute {
        return None;
    }
    let growth = absolute - base;
    if !reason.contains(&format!("({growth} unattributed calls)")) {
        return None;
    }
    Some((base, absolute))
}

/// Repeats of caller-bound retirement gaps for one exact range, or 0.
/// Only `rejected demoted count` gaps bound to exactly `caller` count.
fn range_gap_repeats(gaps: &[GapEvidence], caller: &str, base: u64, absolute: u64) -> u64 {
    gaps.iter()
        .filter(|gap| {
            gap.subject == "rejected demoted count"
                && gap.caller.as_deref() == Some(caller)
                && gap.module.is_none()
                && retirement_range(&gap.reason) == Some((base, absolute))
        })
        .map(|gap| gap.repeats)
        .sum()
}

/// Retirement withholding has no proven current module. Each issued shared
/// unit has one caller-bound public identity, folded across the 32 physical
/// pairs. Its repeats establish multiplicity only; the bounded pilot checks
/// the independent per-pair diagnostic lineage as well.
fn check_retirement_shared_checkpoint(
    gaps: &[GapEvidence],
    caller: &str,
    counted: u64,
    completed_shared: u64,
) -> Result<()> {
    ensure!(
        (3..=COUNTED).contains(&counted) && (1..=SHARED).contains(&completed_shared),
        "invalid retirement checkpoint C={counted} S={completed_shared}"
    );
    let end = counted + completed_shared;
    let mut units = BTreeMap::new();
    for gap in gaps
        .iter()
        .filter(|gap| gap.caller.as_deref() == Some(caller))
    {
        let Some((base, absolute)) = retirement_range(&gap.reason) else {
            continue;
        };
        if absolute <= counted || base >= end {
            continue;
        }
        ensure!(
            gap.module.is_none()
                && gap.subject == "rejected demoted count"
                && gap.reason.starts_with(
                    "the current physical owner is not proven for absolute count range ("
                )
                && base >= counted
                && absolute == base + 1
                && absolute <= end
                && gap.repeats == TARGETS,
            "invalid shared retirement disclosure for {caller} ({base},{absolute}]: {gap:?}"
        );
        ensure!(
            units.insert(absolute, gap.repeats).is_none(),
            "duplicate shared retirement identity ({base},{absolute}]"
        );
    }
    for absolute in counted + 1..=end {
        ensure!(
            units.get(&absolute) == Some(&TARGETS),
            "shared retirement ({},{}] needs one caller-bound identity repeated32 for {caller}",
            absolute - 1,
            absolute
        );
    }
    Ok(())
}

/// Repeats of the caller-bound startup-fence gap `(1, 2]`, or 0 when absent.
fn startup_fence_repeats(gaps: &[GapEvidence], caller: &str) -> u64 {
    range_gap_repeats(gaps, caller, 1, 2)
}

/// Repeats of the caller-bound post-retirement fence gap
/// `(counted + shared, counted + shared + 1]` (`(658, 659]` on the full
/// schedule, `(36, 37]` on the pilot schedule).
fn fence_gap_repeats_as(gaps: &[GapEvidence], caller: &str, counted: u64, shared: u64) -> u64 {
    range_gap_repeats(gaps, caller, counted + shared, counted + shared + 1)
}

/// Full-gate fence gap repeats (`(658, 659]`).
fn fence_gap_repeats(gaps: &[GapEvidence], caller: &str) -> u64 {
    fence_gap_repeats_as(gaps, caller, COUNTED, SHARED)
}

/// Expected published A-edge projection after `round` issued A rounds with
/// `k` startup-fenced pairs (Sol pinned trajectory), applied per edge: each
/// pair's growth installs on its own A edge only, so every A edge reads the
/// same ordinary/fenced value. Ordinary reads 1, 2, 3 after rounds 1-3 and
/// 400 after round 400; all-32-fenced reads 1, 1, 2 and 399. Only `k == 0`
/// and `k == 32` are valid dispositions; anything else is rejected by the
/// caller, never by a silently interpolated value here.
fn expected_a(round: u64, k: u64) -> u64 {
    if k == 0 {
        round
    } else if round <= 1 {
        1
    } else {
        round - 1
    }
}

/// Validate one observed A-phase round against caller-bound gap evidence,
/// across all 32 A edges, under an explicit counted-round budget. Every
/// edge must read the pinned per-edge value: mixed milestones wait out in
/// the driver, so anything non-unanimous here is a genuine divergence,
/// never a transient. Returns the validated fence count `k`. Round 1 never
/// fences; round 2 establishes `k` (0 ordinary, 32 fenced); later rounds
/// require exact 1-increments with stable `k`.
fn check_startup_round_as(
    round: u64,
    observed_a: &[u64],
    gaps: &[GapEvidence],
    caller: &str,
    prior_k: Option<u64>,
    counted: u64,
) -> Result<u64> {
    ensure!(
        (1..=counted).contains(&round),
        "A round out of range 1..={counted}: {round}"
    );
    ensure!(
        observed_a.len() == TARGETS as usize,
        "need all32 A edges, got {}",
        observed_a.len()
    );
    ensure!(
        observed_a.iter().all(|count| *count == observed_a[0]),
        "A edges disagree at round-{round}: {observed_a:?}"
    );
    let observed = observed_a[0];
    let k = startup_fence_repeats(gaps, caller);
    if round == 1 {
        ensure!(prior_k.is_none(), "round 1 takes no prior disposition");
        ensure!(
            k == 0 && observed == expected_a(1, 0),
            "round 1 never fences: A={observed} k={k}"
        );
        return Ok(0);
    }
    if round == 2 {
        ensure!(prior_k == Some(0), "round 2 follows an unfenced round 1");
        ensure!(
            k == 0 || k == TARGETS,
            "round 2 fences all pairs or none: k={k}"
        );
        ensure!(
            observed == expected_a(2, k),
            "round-2 A={observed} contradicts fence evidence k={k}"
        );
        return Ok(k);
    }
    ensure!(
        prior_k == Some(k),
        "startup disposition changed mid-run: prior={prior_k:?} now={k}"
    );
    ensure!(
        observed == expected_a(round, k),
        "round-{round} A={observed} breaks the pinned projection chain (k={k})"
    );
    Ok(k)
}

/// Full-gate startup-round check (400 counted rounds).
fn check_startup_round(
    round: u64,
    observed_a: &[u64],
    gaps: &[GapEvidence],
    caller: &str,
    prior_k: Option<u64>,
) -> Result<u64> {
    check_startup_round_as(round, observed_a, gaps, caller, prior_k, COUNTED)
}

/// Consecutive identical partial-k commits before the round-2 gate calls a
/// genuine partial fence instead of a still-climbing lower bound. Live climbs
/// finish in 2-4 passes with at most 1-pass pauses; 8 stalls fail loudly with
/// the trajectory, never silently and never as a timeout.
const FENCE_STALL_CAP: u32 = 8;

/// Round-2 fence verdict from one observation batch.
enum StartupGateAction {
    /// Not decided yet: stay in round 2, re-poll on the next trigger.
    Wait,
    /// Fence count is final: run `check_startup_round` now.
    Validate,
    /// Same partial k too long: genuine partial fence, fail loudly.
    Stalled { k: u64, trajectory: Vec<u64> },
    /// An A edge advanced past round 2 with no fence: impossible, fail loudly.
    Overadvanced { a: u64 },
}

/// Round-2 fence gate over all 32 A edges. Mid-run `gap_repeated` values
/// are lower bounds (the emitter reports the current cumulative count on
/// power-of-two crossings), so the first non-stale sight of k cannot latch:
/// 1/8/16/19/21/26 all precede 32 on healthy fenced runs. The gate is
/// asymmetric because the bounds are: k == 32 validates immediately (a
/// lower bound of 32 over 32 pairs is exact, and the terminal exact replay
/// backstops any over-count), while k == 0 needs the unanimous ordinary
/// (all A == 2) state on two consecutive triggers (fence recordings can lag
/// the edges, and mid-pass batches land edge-by-edge). Partial counts wait
/// out the climb; only a stalled partial fails, loudly with its trajectory.
/// Round 1 never fences and rounds 3+ keep the immediate prior chain: the
/// (1, 2] decision window is rounds 1-3, so later arrivals are prior-chain
/// violations.
struct StartupGate {
    last: Option<(Vec<u64>, u64)>,
    runs: u32,
    trajectory: Vec<u64>,
}

impl StartupGate {
    fn new() -> Self {
        Self {
            last: None,
            runs: 0,
            trajectory: Vec::new(),
        }
    }

    fn poll_round2(
        &mut self,
        observed_a: &[u64],
        gaps: &[GapEvidence],
        caller: &str,
    ) -> StartupGateAction {
        let k = startup_fence_repeats(gaps, caller);
        self.trajectory.push(k);
        if self.trajectory.len() > 24 {
            self.trajectory.remove(0);
        }
        if observed_a.iter().any(|count| *count > expected_a(2, 0)) {
            let max = observed_a.iter().max().copied().unwrap_or(0);
            return StartupGateAction::Overadvanced { a: max };
        }
        if k == TARGETS {
            self.last = Some((observed_a.to_vec(), k));
            self.runs = 1;
            return StartupGateAction::Validate;
        }
        if self.last == Some((observed_a.to_vec(), k)) {
            self.runs += 1;
        } else {
            self.last = Some((observed_a.to_vec(), k));
            self.runs = 1;
        }
        if k == 0 {
            if observed_a.iter().all(|count| *count == expected_a(2, 0)) && self.runs >= 2 {
                StartupGateAction::Validate
            } else {
                StartupGateAction::Wait
            }
        } else if self.runs >= FENCE_STALL_CAP {
            StartupGateAction::Stalled {
                k,
                trajectory: self.trajectory.clone(),
            }
        } else {
            StartupGateAction::Wait
        }
    }
}

/// Round-2 readiness through the startup gate; every other round validates
/// immediately. Returns false while the gate waits out a climbing lower
/// bound; bails loudly on a stalled partial or an impossible advance.
fn startup_round_ready(
    gate: &RefCell<StartupGate>,
    round: u64,
    observed_a: &[u64],
    evidence: &[GapEvidence],
    caller: &str,
) -> Result<bool> {
    if round != 2 {
        return Ok(true);
    }
    match gate.borrow_mut().poll_round2(observed_a, evidence, caller) {
        StartupGateAction::Wait => Ok(false),
        StartupGateAction::Validate => Ok(true),
        StartupGateAction::Stalled { k, trajectory } => bail!(
            "startup fence disposition stalled at partial k={k} (k trajectory: {trajectory:?})"
        ),
        StartupGateAction::Overadvanced { a } => {
            bail!("round-2 A={a} advanced past the issued rounds with no fence evidence")
        }
    }
}

/// Validate the terminal fence/proof pair set: 32 distinct pairs under one
/// caller, each with a fence `(658, 659]` withheld prefix (absolute 659,
/// retained observation) and a proof placement (base 659, absolute 660,
/// staged 1) on its own recovered B module. Every proof must project
/// `edge_total == 1` on its own pair edge (partition-independent: each B
/// edge carries exactly its pair's proof, with no batching premise) and
/// recover through a strictly later read (`baseline_post < pre`). No B
/// placement may overlap a withheld interval, and each B module must carry
/// exactly its pair's proof (no early/foreign attribution, no shared
/// recovery edge). Returns aggregate (fence-absolute sum, proof-absolute
/// sum, staged sum) after asserting the exact 21,088/21,120/32
/// reconciliation.
fn check_terminal_pairs(
    records: &[serde_json::Value],
    b_modules: &BTreeSet<String>,
) -> Result<(u64, u64, u64)> {
    check_terminal_pairs_as(records, b_modules, None)
}
