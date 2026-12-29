fn churn_outcome(
    workload: &Workload,
    churn: &Path,
    rate: u32,
    seconds: u32,
) -> Result<ChurnOutcome> {
    let load1 = load1();
    let began = Instant::now();
    let (document, summary, mapper_pid) = churn_phase(workload, churn, rate, seconds)?;
    let minutes = began.elapsed().as_secs_f64() / 60.0;
    let observation = &document["observation"];
    ensure!(observation["lane"] == "native", "{observation}");
    let lifecycle = &observation["lifecycle"];
    let count = |key: &str| lifecycle[key].as_u64().context(format!("lifecycle {key}"));
    let ring_loss = count("ring_loss")?;
    let loss = ring_loss + count("malformed")? + count("failed_quanta")?;
    let records = count("records")?;
    let execs = summary.get("execs").copied().context("churn execs")?;
    let achieved = summary.get("achieved_rate").copied().unwrap_or(0.0);
    // A counted loss may explain missing records, never all of them.
    ensure!(
        execs > 0.0 && records > 0,
        "no churn was seen: {records} lifecycle records for {execs} execs: {lifecycle}"
    );
    // Every churn exec is an exec record plus a leader-exit record.
    ensure!(
        loss > 0 || records as f64 >= 2.0 * execs * 0.95,
        "{records} lifecycle records for {execs} execs and no loss: {lifecycle}"
    );
    let lost_gap = document["gaps"].as_array().is_some_and(|gaps| {
        gaps.iter()
            .any(|gap| gap["subject"] == "native capture lifecycle evidence lost")
    });
    let mapper: Vec<(String, String)> = doc_edges(&document, mapper_pid)
        .iter()
        .map(|edge| {
            let coverage = &edge["entries"]["coverage"];
            (
                coverage["state"].as_str().unwrap_or("?").to_string(),
                coverage["reason"].as_str().unwrap_or("-").to_string(),
            )
        })
        .collect();
    // The positive control: the idle mapper was admitted and its provider
    // edge exists in every phase, or nothing below proves anything.
    ensure!(
        !mapper.is_empty(),
        "the idle mapper (pid {mapper_pid}) has no edge: the cell would pass vacuously"
    );
    let line = format!(
        "rate={rate} achieved={achieved} execs={execs} load1={load1:.2} passes={} \
         records={records} ring_loss={ring_loss} loss={loss} loss_per_min={:.0} \
         recovery_rescans={} lost_gap={lost_gap} mapper_edges={mapper:?}",
        observation["passes"],
        loss as f64 / minutes,
        lifecycle["recovery_rescans"],
    );
    Ok(ChurnOutcome {
        achieved,
        loss,
        records,
        lost_gap,
        mapper,
        load1,
        line,
    })
}

/// No loss: no loss gap, and the idle mapper's every edge is a real watch.
fn ensure_lossless(outcome: &ChurnOutcome) -> Result<()> {
    ensure!(
        !outcome.lost_gap,
        "a lifecycle-loss gap without a counted loss: {}",
        outcome.line
    );
    ensure!(
        outcome
            .mapper
            .iter()
            .all(|(state, _)| state == "watched_no_use"),
        "with no loss the idle mapper must read watched_no_use: {}",
        outcome.line
    );
    Ok(())
}

/// A loss: its gap is recorded and the idle mapper's every edge is demoted
/// to unknown/loss, never a watch over the loss.
fn ensure_honest_loss(outcome: &ChurnOutcome) -> Result<()> {
    ensure!(outcome.lost_gap, "a loss without its gap: {}", outcome.line);
    ensure!(
        outcome
            .mapper
            .iter()
            .all(|(state, reason)| state == "unknown" && reason == "loss"),
        "under a lifecycle loss the idle mapper must read unknown/loss: {}",
        outcome.line
    );
    Ok(())
}

/// C5.7 (DR-C3-1, M4): exec-only host churn against the native `--system`
/// lane, beside an idle SoftHSM2 mapper whose edge must exist in every
/// phase (review L-3).
///
/// - 100 execs/s: no loss, no loss gap, and the mapper reads
///   `watched_no_use`. Servicing the ring only between passes loses about
///   half the records here. An attempt whose churn reached under 90
///   execs/s proves nothing and counts as a failed attempt (re-check R-1).
///   Unrelated host churn can still overflow the ring in the windows the
///   lane does not service, so a lossy or starved attempt is retried once
///   (review L-4); if both lose, each started at load1 above 4 and the
///   loss stays within 1% of the records, the zero-loss check is skipped
///   with its reason (the honesty checks still apply). Anything else
///   fails, a starved attempt included.
/// - 1,000 execs/s: either a loss with its gap and the mapper demoted to
///   unknown/loss, or no loss with the 100/s checks. The branch taken is
///   printed (`C57_CHURN_BRANCH`).
#[test]
#[ignore = "root-owned live BPF lane; native --system under 100 and 1,000 execs/s exec churn"]
fn privileged_native_lane_system_exec_churn_lp64() -> Result<()> {
    let workload = Workload::build()?;
    let churn = workload.path("exec_churn");
    let status = Command::new("gcc")
        .args(["-O2", "-Wall", "-Wextra", "-Werror", "-o"])
        .arg(&churn)
        .arg(Path::new(env!("CARGO_MANIFEST_DIR")).join("scripts/fixtures/exec_churn.c"))
        .status()
        .context("running gcc")?;
    ensure!(status.success(), "gcc exec_churn failed");
    let seconds = 20;
    let mut lossy = Vec::new();
    let mut starved = Vec::new();
    let mut passed = false;
    for attempt in 1..=2 {
        let outcome = churn_outcome(&workload, &churn, 100, seconds)?;
        eprintln!("C57_CHURN attempt={attempt} {}", outcome.line);
        if outcome.loss > 0 {
            ensure_honest_loss(&outcome)?;
        }
        if outcome.achieved < 90.0 {
            // The churn never reached the rate: nothing is proven.
            eprintln!(
                "C57_CHURN_BRANCH rate=100 branch=starved attempt={attempt} achieved={}",
                outcome.achieved
            );
            starved.push(outcome.line);
            continue;
        }
        if outcome.loss == 0 {
            ensure_lossless(&outcome)?;
            eprintln!("C57_CHURN_BRANCH rate=100 branch=lossless attempt={attempt}");
            passed = true;
            break;
        }
        lossy.push(outcome);
    }
    if !passed {
        ensure!(
            starved.is_empty(),
            "the 100 execs/s churn was starved (under 90 execs/s) and no attempt passed: {}",
            starved.join(" | ")
        );
        let loaded = lossy.iter().all(|outcome| outcome.load1 > 4.0);
        let small = lossy
            .iter()
            .all(|outcome| outcome.loss * 100 <= outcome.records + outcome.loss);
        ensure!(
            loaded && small,
            "100 execs/s lost lifecycle records twice: {}",
            lossy
                .iter()
                .map(|outcome| outcome.line.as_str())
                .collect::<Vec<_>>()
                .join(" | ")
        );
        eprintln!(
            "C57_CHURN_BRANCH rate=100 branch=skipped reason=\"both attempts lost at most 1% \
             at load1 above 4; zero-loss not judged (indicative)\""
        );
    }
    let outcome = churn_outcome(&workload, &churn, 1000, seconds)?;
    eprintln!("C57_CHURN {}", outcome.line);
    if outcome.loss > 0 {
        ensure_honest_loss(&outcome)?;
        eprintln!("C57_CHURN_BRANCH rate=1000 branch=loss");
    } else {
        ensure_lossless(&outcome)?;
        eprintln!("C57_CHURN_BRANCH rate=1000 branch=lossless");
    }
    Ok(())
}

/// C5.11: a `--system` run over at least 400 endpoints retires inside its
/// budget and reads `retirement: closed` under uprobe-multi (per-offset
/// links may read unsettled: one close per endpoint). Copies of SoftHSM2 (each its own
/// inode, so its own object of 68 endpoints) are mapped by `map` ledgers;
/// the lane absorbs them over several passes.
/// Under `auto` on a kernel whose functional probe links uprobe-multi the
/// run must take it. Prints `C511_SCALE` with begin-stop to retired, for
/// the retirement-time-against-endpoints measurement.
///
/// Knobs (measurement only): `P11SCOPE_CELL_COPIES` (default 8 copies,
/// 544 endpoints), `P11SCOPE_CELL_BACKEND` (auto|multi|singles, default
/// auto) and `P11SCOPE_CELL_MAPPERS` (mapper processes per copy, default 1:
/// the registration walk grows with them, review M1).
#[test]
#[ignore = "root-owned live BPF lane; native --system over 400+ endpoints retires closed"]
fn privileged_native_lane_system_many_endpoints_lp64() -> Result<()> {
    let copies: usize = std::env::var("P11SCOPE_CELL_COPIES")
        .ok()
        .map(|value| value.parse())
        .transpose()?
        .unwrap_or(8);
    let selection = crate::attach::BackendSelection::from_cli(
        &std::env::var("P11SCOPE_CELL_BACKEND").unwrap_or_else(|_| "auto".into()),
    )?;
    let rounds: usize = std::env::var("P11SCOPE_CELL_MAPPERS")
        .ok()
        .map(|value| value.parse())
        .transpose()?
        .unwrap_or(1);
    let workload = Workload::build()?;
    let mut providers = Vec::with_capacity(copies);
    for copy in 0..copies {
        let out = workload.path(&format!("softhsm-{copy}.so"));
        std::fs::copy(softhsm(), &out)?;
        providers.push(out);
    }
    let gate = workload.path("gate");
    let gate_arg = gate.to_str().context("gate path")?.to_string();
    let mut mappers = Vec::new();
    for round in 0..rounds {
        for (index, chunk) in providers.chunks(4).enumerate() {
            let mut args = vec!["map".to_string(), "--cell".into(), format!("S{index}")];
            for provider in chunk {
                args.push("--module".into());
                args.push(provider.to_str().context("provider path")?.into());
            }
            args.extend(["--gate".into(), gate_arg.clone(), "--hold".into()]);
            let args: Vec<&str> = args.iter().map(String::as_str).collect();
            mappers.push(workload.spawn(&format!("map{index}-{round}"), &args)?);
        }
    }
    // Review R4: `P11SCOPE_CELL_SCOPE=pid` captures the first mapper only
    // (its providers, each still mapped by every round), as `--pid` would.
    let pid_scope = match std::env::var("P11SCOPE_CELL_SCOPE").as_deref() {
        Ok("pid") => Some(mappers[0].pid()),
        Ok("system") | Err(_) => None,
        Ok(other) => bail!("P11SCOPE_CELL_SCOPE={other}: expected system or pid"),
    };
    let (engine_scope, capture_scope, inspect_scope, expected) = match pid_scope {
        Some(pid) => (
            Scope::Pid(pid),
            crate::attach::capture::CaptureScope::Pid(
                PidPin::open(pid).map_err(anyhow::Error::msg)?,
            ),
            InspectScope::Pid(pid),
            copies.min(4) * 68,
        ),
        None => (
            Scope::System,
            crate::attach::capture::CaptureScope::System,
            InspectScope::System,
            copies * 68,
        ),
    };
    let mut coordinator = InventoryCoordinator::new(
        engine_scope,
        HookRegistry::builtin(),
        providers.clone(),
        vec![],
        OsProcessSource,
        RegistryLimits::default_limits(),
    )?;
    let probe = Probe::new(FacadeLane::prepare(
        capture_scope,
        coordinator.attach_set().budget(),
        selection,
        coordinator.provider_info_requested(),
    )?);
    let attached = Rc::clone(&probe.attached);
    let lane = NativeLane::start(probe, &mut coordinator, LaneWindows::PROVISIONAL, None)
        .map_err(|(_, reason)| anyhow::anyhow!("{reason}"))?;
    let attached_at = Cell::new(None::<u64>);
    let stopped = drive(&mut coordinator, inspect_scope, lane, &mut |passes| {
        if attached_at.get().is_none() && attached.get() >= expected {
            attached_at.set(Some(passes));
        }
        Ok(attached_at.get().is_some_and(|at| passes >= at + 2) || passes >= 40)
    })?;
    let _ = std::fs::write(&gate, b"");
    let summary = &stopped.summary;
    let backend = &summary.backend;
    let load = RetirementLoad {
        backend: backend.backend,
        links: stopped.capture.links_at_stop.unwrap_or(summary.attached),
        endpoints: summary.attached,
    };
    let budget = LaneWindows::PROVISIONAL.retirement_budget(load);
    let cleanup = stopped.capture.cleanup();
    eprintln!(
        "C511_SCALE scope={} selection={} mechanism={} fallback={:?} copies={copies} expected={expected} \
         mappers={} attached={} failed={} passes={} links={} attach_ms={} \
         attach_link_max_ms={:.1} extend_attach_max_ms={:.1} budget_ms={} retired_ms={:?} \
         retirement={} cleanup={cleanup:?}",
        if pid_scope.is_some() { "pid" } else { "system" },
        backend.selection_label(),
        backend.mechanism(),
        backend.fallback,
        mappers.len(),
        summary.attached,
        summary.failed,
        summary.passes,
        load.links,
        stopped.capture.attach_ns / 1_000_000,
        stopped.capture.attach_ns_max as f64 / 1e6,
        stopped.capture.extend_attach_ns_max as f64 / 1e6,
        budget.as_millis(),
        stopped.capture.retired_after.map(|after| after.as_millis()),
        summary.retirement.label(),
    );
    let summary = summary.clone();
    let backend = summary.backend.clone();
    // An unsettled retirement finishes in the drop (after the report in
    // production): its time completes the measurement.
    let dropping = Instant::now();
    drop(stopped);
    eprintln!(
        "C511_SCALE_DROP retirement={} drop_ms={}",
        summary.retirement.label(),
        dropping.elapsed().as_millis()
    );
    ensure!(
        (pid_scope.is_some() || summary.attached >= 400)
            && summary.attached >= expected
            && summary.failed == 0,
        "{summary:?}"
    );
    // uprobe-multi closes hundreds of endpoints in a few links well inside
    // the budget: it must read closed. Per-offset links on a kernel without
    // it (5.15) close one link per endpoint and may honestly outlast the
    // 10 s pre-report wait (R-C51-4): closed or unsettled, never a failure.
    let closed = matches!(summary.retirement, Retirement::Closed(ref cleanup) if cleanup.failures.is_empty());
    ensure!(
        closed
            || (backend.backend == crate::attach::AttachBackend::Singles
                && matches!(summary.retirement, Retirement::Unsettled(_))),
        "{summary:?}"
    );
    if selection == crate::attach::BackendSelection::Auto
        && crate::inventory_capture::multi_functional_probe().is_ok()
        && (pid_scope.is_none() || crate::attach::kernel_multi_pid_filter().is_ok())
    {
        ensure!(
            backend.mechanism() == "uprobe-multi" && backend.fallback.is_none(),
            "auto did not take uprobe-multi on a capable kernel: {backend:?}"
        );
    }
    drop(mappers);
    Ok(())
}

// ---------------------------------------------------------------------------
// D3d privileged gates: forced-kernel production proof cells.
// ---------------------------------------------------------------------------

use std::collections::BTreeSet;

/// D3d forced-kernel sweep fixtures: three holders dlopen the complete
/// provider ELF through the normal loader, a fourth maps a byte-identical
/// different file, a fifth maps the provider data-only. All are direct
/// children of the test process (the observer), on a proof-requiring
/// btrfs fixture root, with independent /proc ground truth. Killed and
/// reaped on drop.
struct IdentitySweep {
    provider: PathBuf,
    holders: Vec<u32>,
    holder_ranges: Vec<Vec<(u64, u64)>>,
    copy_pid: u32,
    dataonly_pid: u32,
    children: Vec<Child>,
    _dir: tempfile::TempDir,
}

impl Drop for IdentitySweep {
    fn drop(&mut self) {
        for child in &mut self.children {
            let _ = child.kill();
        }
        for child in &mut self.children {
            let _ = child.wait();
        }
    }
}

impl IdentitySweep {
    fn manifest(rel: &str) -> PathBuf {
        Path::new(env!("CARGO_MANIFEST_DIR")).join(rel)
    }

    fn gcc(dir: &Path, out: &str, source: &Path, args: &[&str], libs: &[&str]) -> Result<PathBuf> {
        let bin = dir.join(out);
        let status = Command::new("gcc")
            .args(args)
            .arg("-o")
            .arg(&bin)
            .arg(source)
            .args(libs)
            .status()
            .context("running gcc")?;
        ensure!(status.success(), "gcc failed for {out}");
        Ok(bin)
    }

    /// Whether `dir` lives on btrfs (statfs magic): the proof-requiring
    /// filesystem these cells demand for their fixtures.
    fn dir_is_btrfs(dir: &Path) -> Result<bool> {
        use std::os::unix::ffi::OsStrExt as _;
        const BTRFS_SUPER_MAGIC: u64 = 0x9123_683e;
        let path = std::ffi::CString::new(dir.as_os_str().as_bytes())?;
        let mut stat = std::mem::MaybeUninit::<libc::statfs>::zeroed();
        // SAFETY: statfs writes the whole struct on success.
        let rc = unsafe { libc::statfs(path.as_ptr(), stat.as_mut_ptr()) };
        ensure!(
            rc == 0,
            "statfs {}: {}",
            dir.display(),
            std::io::Error::last_os_error()
        );
        // SAFETY: success above initialized it.
        let stat = unsafe { stat.assume_init() };
        // `f_type` is signed on glibc and unsigned on musl; the magic fits both.
        #[allow(clippy::unnecessary_cast)]
        Ok(stat.f_type as u64 == BTRFS_SUPER_MAGIC)
    }

    /// Independent ground truth: executable mappings of `provider` in `pid`
    /// from /proc, read without the observer.
    fn exec_ranges_for(pid: u32, provider: &Path) -> Result<Vec<(u64, u64)>> {
        let maps = std::fs::read_to_string(format!("/proc/{pid}/maps"))?;
        let target = provider.to_str().context("provider path")?.to_string();
        let mut ranges = Vec::new();
        for line in maps.lines() {
            let mut parts = line.split_whitespace();
            let range = parts.next().unwrap_or("");
            let perms = parts.next().unwrap_or("");
            for _ in 0..3 {
                parts.next();
            }
            let path = parts.next().unwrap_or("");
            if perms.starts_with("r-x")
                && path == target
                && let Some((low, high)) = range.split_once('-')
                && let (Ok(low), Ok(high)) =
                    (u64::from_str_radix(low, 16), u64::from_str_radix(high, 16))
            {
                ranges.push((low, high));
            }
        }
        Ok(ranges)
    }

    fn sha256_file(path: &Path) -> Result<String> {
        use sha2::Digest as _;
        let mut digest = sha2::Sha256::new();
        digest.update(std::fs::read(path)?);
        Ok(digest
            .finalize()
            .iter()
            .map(|byte| format!("{byte:02x}"))
            .collect())
    }

    fn build(so_name: &str, minor: u32) -> Result<Self> {
        let dir = tempfile::tempdir()?;
        ensure!(
            Self::dir_is_btrfs(dir.path())?,
            "D3d kernel cell needs TMPDIR on btrfs (proof-requiring fixtures); run by hand \
             as root: TMPDIR=<btrfs dir> <libtest> --exact <path> --ignored --test-threads=1 \
             --nocapture"
        );
        let driver = Self::gcc(
            dir.path(),
            "driver",
            &Self::manifest("tests/fixtures/catalog-driver.c"),
            &["-O2", "-Wall", "-Wextra", "-Werror"],
            &["-ldl"],
        )?;
        let dataonly = Self::gcc(
            dir.path(),
            "dataonly",
            &Self::manifest("tests/fixtures/identity-dataonly.c"),
            &["-O2", "-Wall", "-Wextra", "-Werror"],
            &[],
        )?;
        let minor_flag = format!("-DLEGACY_MINOR={minor}");
        let provider = Self::gcc(
            dir.path(),
            so_name,
            &Self::manifest("crates/discover/tests/fixture/version_matrix.c"),
            &["-shared", "-fPIC", &minor_flag],
            &[],
        )?;
        let copy = dir.path().join("gate-copy.so");
        std::fs::copy(&provider, &copy)?;
        ensure!(
            std::fs::read(&provider)? == std::fs::read(&copy)?,
            "byte-identical copy"
        );
        let mut children = Vec::new();
        let mut spawn = |name: &str, binary: &Path, lib: &Path| -> Result<u32> {
            let ready = dir.path().join(format!("{name}.ready"));
            let log = std::fs::File::create(dir.path().join(format!("{name}.log")))?;
            children.push(
                Command::new(binary)
                    .arg("--ready")
                    .arg(&ready)
                    .arg("--sleep")
                    .arg("300")
                    .arg(lib)
                    .stdin(Stdio::null())
                    .stdout(Stdio::from(log.try_clone()?))
                    .stderr(Stdio::from(log))
                    .die_with_parent()
                    .spawn()?,
            );
            let deadline = Instant::now() + Duration::from_secs(30);
            loop {
                if let Ok(text) = std::fs::read_to_string(&ready)
                    && let Some(pid) = text.split_whitespace().nth(1)
                {
                    return pid.parse().context("ready pid");
                }
                ensure!(Instant::now() < deadline, "{name} never became ready");
                std::thread::sleep(Duration::from_millis(50));
            }
        };
        let mut holders = Vec::new();
        for name in ["H1", "H2", "H3"] {
            holders.push(spawn(name, &driver, &provider)?);
        }
        let copy_pid = spawn("C", &driver, &copy)?;
        let dataonly_pid = spawn("D", &dataonly, &provider)?;
        // Ground truth while holders live (mappings are static sleeps).
        let mut holder_ranges = Vec::new();
        for pid in &holders {
            let ranges = Self::exec_ranges_for(*pid, &provider)?;
            ensure!(!ranges.is_empty(), "holder {pid} maps the provider exec");
            holder_ranges.push(ranges);
        }
        Ok(Self {
            provider,
            holders,
            holder_ranges,
            copy_pid,
            dataonly_pid,
            children,
            _dir: dir,
        })
    }

    /// One production run with forced kernel over this sweep.
    fn run_forced_kernel(
        &self,
        cap: usize,
        duration: Option<Duration>,
        stop: &dyn Fn() -> bool,
    ) -> Result<serde_json::Value> {
        let mut stdout = Vec::new();
        let code = run_with_terminal_diagnostics(
            InspectScope::System,
            std::slice::from_ref(&self.provider),
            &HookRegistry::builtin(),
            true,
            Some(cap),
            None,
            duration,
            None,
            false,
            None,
            None,
            None,
            None,
            CaptureMode::Scan,
            crate::attach::BackendSelection::Auto,
            Some(crate::cli::IdentityBackendSelection::Kernel),
            stop,
            &|| false,
            false,
            &mut crate::inventory_output::WriterStdout(&mut stdout),
            &DashboardIo::stdio(),
            DiagnosticRequest::disabled(),
            None,
        )?;
        ensure!(code == 0, "exit code {code}");
        Ok(serde_json::from_slice(&stdout)?)
    }

    fn callers_for(doc: &serde_json::Value, pid: u64) -> Vec<&serde_json::Value> {
        doc["callers"]
            .as_array()
            .unwrap()
            .iter()
            .filter(|caller| caller["pid"] == pid)
            .collect()
    }

    fn original_module<'a>(doc: &'a serde_json::Value, so_name: &str) -> Result<&'a str> {
        let modules: Vec<&serde_json::Value> = doc["modules"]
            .as_array()
            .context("modules")?
            .iter()
            .filter(|module| {
                module["paths"].as_array().is_some_and(|paths| {
                    paths.iter().any(|path| {
                        path.as_str()
                            .is_some_and(|path| path.rsplit('/').next() == Some(so_name))
                    })
                })
            })
            .collect();
        ensure!(modules.len() == 1, "exactly one module for {so_name}");
        modules[0]["id"].as_str().context("module id")
    }

    /// The byte-identical copy is another file: its holder is listed and has
    /// no edge to the original provider, which all three holders do have.
    fn copy_negative(
        doc: &serde_json::Value,
        so_name: &str,
        holders: &[u32],
        copy_pid: u32,
    ) -> Result<()> {
        let original = Self::original_module(doc, so_name)?;
        let edges = doc["edges"].as_array().context("edges")?;
        let has_edge = |pid: u32| -> Result<bool> {
            let callers = Self::callers_for(doc, u64::from(pid));
            ensure!(
                callers.len() == 1,
                "pid {pid} is listed {} times",
                callers.len()
            );
            Ok(edges
                .iter()
                .any(|edge| edge["caller"] == callers[0]["id"] && edge["module"] == original))
        };
        for pid in holders {
            ensure!(has_edge(*pid)?, "holder {pid} has no edge to the original");
        }
        ensure!(
            !has_edge(copy_pid)?,
            "the copy's holder {copy_pid} edges to the original"
        );
        Ok(())
    }

    /// The copy's negative where it is never vacuous: a run without a cap,
    /// which reads the copy's program.
    fn assert_copy_negative_without_cap(&self, so_name: &str) -> Result<()> {
        // A cap no host reaches: every process is deep-scanned.
        let doc = self.run_forced_kernel(65_536, None, &|| false)?;
        let identity = &doc["observation"]["identity"];
        ensure!(
            identity["backend"] == "kernel" && identity["fallback"].is_null(),
            "identity without a cap: {identity}"
        );
        Self::copy_negative(&doc, so_name, &self.holders, self.copy_pid)
    }

    /// The full positive gate: kernel backend with no fallback, the exact
    /// three holder/provider edges, zero false edges over all enumerated
    /// module edges, both negatives un-edged, and per-range coverage of
    /// every owned requested exec range.
    fn assert_kernel_positive(&self, doc: &serde_json::Value, so_name: &str) -> Result<()> {
        ensure!(
            doc["observation"]["identity"]["backend"] == "kernel",
            "identity: {}",
            doc["observation"]["identity"]
        );
        ensure!(
            doc["observation"]["identity"]["fallback"].is_null(),
            "identity: {}",
            doc["observation"]["identity"]
        );
        let module_id = Self::original_module(doc, so_name)?;
        let mut edge_callers = BTreeSet::new();
        for edge in doc["edges"].as_array().unwrap() {
            if edge["module"] == module_id {
                edge_callers.insert(edge["caller"].as_str().unwrap().to_string());
            }
        }
        ensure!(edge_callers.len() == 3, "complete expected edge set");
        for pid in &self.holders {
            let callers = Self::callers_for(doc, u64::from(*pid));
            ensure!(callers.len() == 1, "holder {pid} is one caller");
            ensure!(
                edge_callers.contains(callers[0]["id"].as_str().unwrap()),
                "holder {pid} keeps its kernel edge"
            );
        }
        for caller_id in &edge_callers {
            let pid = doc["callers"]
                .as_array()
                .unwrap()
                .iter()
                .find(|caller| caller["id"] == *caller_id)
                .unwrap()["pid"]
                .as_u64()
                .unwrap() as u32;
            ensure!(
                self.holders.contains(&pid),
                "edge caller {caller_id} (pid {pid}) is a ledgered holder"
            );
        }
        // A capped pass reads the named library's programs first, so it may
        // not reach the copy's: it must then say so for that program.
        ensure!(
            !Self::callers_for(doc, u64::from(self.copy_pid)).is_empty()
                || doc["gaps"].as_array().is_some_and(|gaps| gaps
                    .iter()
                    .any(|gap| gap["pid"] == u64::from(self.copy_pid))),
            "copy holder (pid {}) is neither listed nor reported as unread",
            self.copy_pid
        );
        for (pid, why) in [
            (self.copy_pid, "byte-identical different file"),
            (self.dataonly_pid, "data-only mapping"),
        ] {
            for caller in Self::callers_for(doc, u64::from(pid)) {
                ensure!(
                    !edge_callers.contains(caller["id"].as_str().unwrap()),
                    "{why} (pid {pid}) must not edge to the original provider"
                );
            }
        }
        // Per-range coverage: every ground-truth set is nonempty and the
        // same provider maps uniformly, and all three holders edge — an
        // edge is all caller ranges or nothing.
        let counts: Vec<usize> = self.holder_ranges.iter().map(Vec::len).collect();
        ensure!(counts.iter().all(|count| *count >= 1), "{counts:?}");
        ensure!(
            counts.iter().all(|count| *count == counts[0]),
            "uniform provider layout: {counts:?}"
        );
        Ok(())
    }
}

#[test]
fn the_copy_holder_must_be_listed_and_without_an_edge_to_the_original() {
    let healthy = serde_json::json!({
        "modules": [{"id": "m", "paths": ["/x/gate.so"]}],
        "callers": [
            {"id": "a", "pid": 1}, {"id": "b", "pid": 2},
            {"id": "c", "pid": 3}, {"id": "copy", "pid": 4},
        ],
        "edges": [
            {"caller": "a", "module": "m"}, {"caller": "b", "module": "m"},
            {"caller": "c", "module": "m"},
        ],
    });
    let check =
        |doc: &serde_json::Value| IdentitySweep::copy_negative(doc, "gate.so", &[1, 2, 3], 4);
    check(&healthy).expect("healthy document");
    let mut unlisted = healthy.clone();
    unlisted["callers"].as_array_mut().unwrap().remove(3);
    assert!(check(&unlisted).is_err(), "a missing copy holder passed");
    let mut joined = healthy.clone();
    let edges = joined["edges"].as_array_mut().unwrap();
    edges.push(serde_json::json!({"caller": "copy", "module": "m"}));
    assert!(check(&joined).is_err(), "the copy joined the original");
    let mut vacuous = healthy;
    vacuous["edges"].as_array_mut().unwrap().remove(1);
    assert!(check(&vacuous).is_err(), "a holder without its edge passed");
}

/// Live processes on this host (numeric /proc entries): a sweep cap is
/// only attempted past it, so every attempt forces sweep proof.
fn live_process_count() -> u64 {
    std::fs::read_dir("/proc")
        .map(|entries| {
            entries
                .filter_map(Result::ok)
                .filter(|entry| {
                    entry
                        .file_name()
                        .to_str()
                        .is_some_and(|name| name.bytes().all(|b| b.is_ascii_digit()))
                })
                .count() as u64
        })
        .unwrap_or(0)
}

/// D3d privileged gate: forced kernel proves the full ledgered sweep set
/// through the production classic path on a proof-requiring btrfs
/// fixture — exact three holder/provider edges, zero false edges, both
/// negatives, per-range coverage, `backend == kernel`, `fallback ==
/// null`. A refused host fails here (no environment skip): the gate
/// names a kernel-identity-capable host.
#[test]
#[ignore = "root-owned live BPF lane; D3d forced-kernel sweep cell over a btrfs fixture"]
fn privileged_identity_kernel_sweep_cell_lp64() -> Result<()> {
    let sweep = IdentitySweep::build("gate-k1.so", 242)?;
    let procs = live_process_count();
    let mut last = String::new();
    for cap in [8usize, 32, 128] {
        if procs <= cap as u64 {
            last = format!("cap {cap}: skipped (only {procs} live processes)");
            continue;
        }
        let doc = sweep.run_forced_kernel(cap, None, &|| false)?;
        let identity = &doc["observation"]["identity"];
        if identity["backend"] == "kernel" && identity["fallback"].is_null() {
            sweep.assert_kernel_positive(&doc, "gate-k1.so")?;
            sweep.assert_copy_negative_without_cap("gate-k1.so")?;
            eprintln!(
                "D3D_KERNEL_CELL mode=single cap={cap} edges=3/3 ranges={:?} \
                 provider_sha256={} backend=kernel fallback=null",
                sweep.holder_ranges.iter().map(Vec::len).collect::<Vec<_>>(),
                IdentitySweep::sha256_file(&sweep.provider)?,
            );
            return Ok(());
        }
        last = format!(
            "cap {cap}: backend={} fallback={}",
            identity["backend"], identity["fallback"]
        );
    }
    bail!("no cap proved the forced-kernel cell (live procs {procs}): {last}");
}

/// D3d privileged gate: forced kernel sustains the full positive cell
/// across repeated passes on its one capture-owned session (per-pass
/// fresh installs under fresh generations, sticky status and counters
/// shared): at least two passes, then the exact edges, zero false
/// edges, both negatives, per-range coverage, `backend == kernel`,
/// `fallback == null` in the final document.
#[test]
#[ignore = "root-owned live BPF lane; D3d forced-kernel multi-pass session reuse over a btrfs fixture"]
fn privileged_identity_kernel_multipass_reuse_lp64() -> Result<()> {
    let sweep = IdentitySweep::build("gate-k2.so", 243)?;
    let procs = live_process_count();
    // Find a cap with a selected supplier first (single snapshots, as in
    // the single-pass gate); the multipass run then reuses that cap.
    let mut cap = None;
    for candidate in [8usize, 32, 128] {
        if procs <= candidate as u64 {
            continue;
        }
        let doc = sweep.run_forced_kernel(candidate, None, &|| false)?;
        if doc["observation"]["identity"]["backend"] == "kernel"
            && doc["observation"]["identity"]["fallback"].is_null()
        {
            sweep.assert_kernel_positive(&doc, "gate-k2.so")?;
            cap = Some(candidate);
            break;
        }
    }
    let cap = cap.context("no cap proved the forced-kernel cell")?;
    let started = Instant::now();
    let doc = sweep.run_forced_kernel(cap, Some(Duration::from_secs(30)), &|| {
        started.elapsed() > Duration::from_secs(12)
    })?;
    let passes = doc["observation"]["passes"].as_u64().unwrap_or(0);
    ensure!(
        passes >= 2,
        "expected repeated installs, got {passes} pass(es)"
    );
    sweep.assert_kernel_positive(&doc, "gate-k2.so")?;
    sweep.assert_copy_negative_without_cap("gate-k2.so")?;
    eprintln!(
        "D3D_KERNEL_CELL mode=multi cap={cap} passes={passes} edges=3/3 ranges={:?} \
         provider_sha256={} backend=kernel fallback=null",
        sweep.holder_ranges.iter().map(Vec::len).collect::<Vec<_>>(),
        IdentitySweep::sha256_file(&sweep.provider)?,
    );
    Ok(())
}

/// A SoftHSM2 manifest for the live joint-finish cell: the recipe is
/// the fixture manifest's (attach privileged tests), with the entry
/// offsets discovered from the installed provider's ELF.
fn softhsm_joint_manifest(workload: &Workload) -> Result<std::path::PathBuf> {
    use anyhow::Context as _;
    use p11scope_manifest::identity::{inspect_file, mapping_file_key};
    use p11scope_manifest::manifest::*;
    use scopekit_heldfile::open_object;
    let path = std::path::Path::new(softhsm());
    ensure!(path.exists(), "SoftHSM2 provider {} is missing", softhsm());
    let file = open_object(path).map_err(anyhow::Error::msg)?;
    let inspected = inspect_file(&file).map_err(anyhow::Error::msg)?;
    let mapping = mapping_file_key(&file).map_err(anyhow::Error::msg)?;
    let elf = std::fs::File::open(path)?;
    let snapshot = scopekit_elf::ElfSnapshot::read(&elf).map_err(anyhow::Error::msg)?;
    let mut offsets = Vec::new();
    for name in ["C_SignInit", "C_Sign"] {
        let fact = snapshot
            .defined_symbol(name)
            .map_err(anyhow::Error::msg)?
            .with_context(|| format!("SoftHSM2 exports no {name}"))?;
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
                let resolution = match field.name {
                    "C_SignInit" => Resolution::Resolved {
                        object: 0,
                        file_offset: offsets[0],
                    },
                    "C_Sign" => Resolution::Resolved {
                        object: 0,
                        file_offset: offsets[1],
                    },
                    _ => Resolution::NullPointer,
                };
                FunctionRecord {
                    name: field.name.into(),
                    resolution,
                }
            })
            .collect(),
        _ => anyhow::bail!("2.40 is a full standard table"),
    };
    let path = path.to_str().context("SoftHSM2 path")?.to_string();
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
        "the SoftHSM2 manifest is well-formed"
    );
    let manifest_path = workload.path("joint-live.dr37.json");
    std::fs::write(&manifest_path, serde_json::to_vec(&manifest)?)?;
    Ok(manifest_path)
}
