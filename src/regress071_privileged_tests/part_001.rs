
/// SoftHSM2 provider layouts across hosts (Debian multiarch first, then
/// the /usr/lib layout the vng guests carry, then Fedora /usr/lib64).
const SOFTHSM_CANDIDATES: &[&str] = &[
    "/usr/lib/x86_64-linux-gnu/softhsm/libsofthsm2.so",
    "/usr/lib/softhsm/libsofthsm2.so",
    "/usr/lib64/pkcs11/libsofthsm2.so",
];

/// Counters that count MISSED CALLS in a calls-denominated unit and may
/// therefore account for a driver-vs-observed miss. Empty today: queue and
/// pid counters (`newcomer dropped`, `pid_descendant_gaps`) count pids/marks,
/// not calls, and `cgroups[].unadmitted` is a subset of already-counted
/// calls. Extend only with a counter whose unit is proven calls.
const NAMED_CALL_LOSS_COUNTERS: &[&str] = &[];

fn softhsm_path() -> Result<String> {
    for candidate in SOFTHSM_CANDIDATES {
        if Path::new(candidate).exists() {
            return Ok(candidate.to_string());
        }
    }
    anyhow::bail!(
        "SoftHSM2 provider is missing (tried {})",
        SOFTHSM_CANDIDATES.join(", ")
    )
}

/// The observer under test: an explicit `P11SCOPE_E2E_OBSERVER` binary
/// (the positive/negative controls point it at the release under test),
/// else a `p11scope` staged beside this test binary (the CI artifact
/// layout, which is also what the vng guest sees), else the `p11scope`
/// sibling of this test binary's directory (a local `cargo build`
/// layout).
fn observer_binary() -> Result<PathBuf> {
    if let Ok(path) = std::env::var("P11SCOPE_E2E_OBSERVER") {
        let path = PathBuf::from(path);
        ensure!(
            path.exists(),
            "P11SCOPE_E2E_OBSERVER={} is missing",
            path.display()
        );
        return Ok(path);
    }
    let current = std::env::current_exe()?;
    if let Some(staged) = current
        .parent()
        .map(|dir| dir.join("p11scope"))
        .filter(|path| path.exists())
    {
        return Ok(staged);
    }
    let sibling = current
        .parent()
        .and_then(Path::parent)
        .map(|dir| dir.join("p11scope"));
    if let Some(sibling) = sibling.filter(|path| path.exists()) {
        return Ok(sibling);
    }
    anyhow::bail!(
        "no observer binary: set P11SCOPE_E2E_OBSERVER or build the p11scope binary beside this test binary"
    )
}

fn fixture_source(name: &str) -> PathBuf {
    Path::new(env!("CARGO_MANIFEST_DIR"))
        .join("tests/fixtures/regress071")
        .join(name)
}

fn cc_build(source: &Path, out: &Path) -> Result<()> {
    ensure!(source.exists(), "fixture {} is missing", source.display());
    let status = Command::new("cc")
        .args(["-std=c11", "-O2", "-Wall", "-Wextra", "-Werror"])
        // `-I tests/fixtures` serves the shared `pkcs11-types.h` the
        // regress071 children include.
        .args(["-I", concat!(env!("CARGO_MANIFEST_DIR"), "/tests/fixtures")])
        .arg(source)
        .arg("-o")
        .arg(out)
        .args(["-ldl", "-lpthread"])
        .status()
        .context("running cc")?;
    ensure!(
        status.success(),
        "fixture build failed for {}",
        source.display()
    );
    Ok(())
}

/// Owned workload directory: compiled fixture binaries, one private
/// provider copy (bytes-identical to the system provider, distinguished
/// by its inode), and a private token store.
struct R071Workload {
    dir: tempfile::TempDir,
    bins: BTreeMap<String, PathBuf>,
    conf: PathBuf,
    provider_copy: PathBuf,
    provider_sha256: String,
    provider_ino: u64,
}

impl R071Workload {
    fn build(bin_names: &[&str], token_label: &str) -> Result<Self> {
        let module = softhsm_path()?;
        let dir = tempfile::tempdir()?;
        let mut bins = BTreeMap::new();
        for name in bin_names {
            let out = dir.path().join(name);
            cc_build(&fixture_source(&format!("{name}.c")), &out)?;
            bins.insert(name.to_string(), out);
        }
        let provider_copy = dir.path().join("libsofthsm2-copy.so");
        std::fs::copy(&module, &provider_copy)?;
        ensure!(
            sha256_file(Path::new(&module))? == sha256_file(&provider_copy)?,
            "provider copy hash mismatch"
        );
        let provider_sha256 = sha256_file(&provider_copy)?;
        let provider_ino = {
            use std::os::unix::fs::MetadataExt as _;
            std::fs::metadata(&provider_copy)?.ino()
        };
        let tokens = dir.path().join("tokens");
        std::fs::create_dir(&tokens)?;
        let conf = dir.path().join("softhsm2.conf");
        std::fs::write(
            &conf,
            format!(
                "directories.tokendir = {}\nobjectstore.backend = file\nlog.level = ERROR\nslots.removable = false\nslots.mechanisms = ALL\nlibrary.reset_on_fork = false\n",
                tokens.display()
            ),
        )?;
        let status = Command::new("softhsm2-util")
            .args(["--init-token", "--free", "--label", token_label])
            .args(["--so-pin", "5678", "--pin", "1234"])
            .env("SOFTHSM2_CONF", &conf)
            .stdout(Stdio::null())
            .status()
            .context("running softhsm2-util")?;
        ensure!(status.success(), "softhsm2-util --init-token failed");
        Ok(Self {
            dir,
            bins,
            conf,
            provider_copy,
            provider_sha256,
            provider_ino,
        })
    }

    fn path(&self, name: &str) -> PathBuf {
        self.dir.path().join(name)
    }

    fn bin(&self, name: &str) -> Result<&Path> {
        self.bins
            .get(name)
            .map(PathBuf::as_path)
            .with_context(|| format!("workload has no bin {name}"))
    }
}

/// Keep the workload directory on failure so the printed report path
/// stays readable; on success the directory drops as before.
fn keep_on_failure(workload: R071Workload, outcome: Result<()>, tag: &str) -> Result<()> {
    if outcome.is_err() {
        eprintln!("{tag} evidence kept at {}", workload.dir.path().display());
        let _ = workload.dir.keep();
    }
    outcome
}

/// A fixture child with file logs, reaped on drop. Drivers poll the
/// stdout file for READY/COUNTS lines (no pipe buffering races) and
/// SIGKILL on schedule; an unexpected exit is fixture evidence, never
/// a product verdict.
struct LoggedChild {
    child: Child,
    out: PathBuf,
    stderr: PathBuf,
    tag: String,
}

impl LoggedChild {
    fn spawn(
        tag: &str,
        bin: &Path,
        args: &[&str],
        envs: &[(&str, &str)],
        out: &Path,
        conf: &Path,
    ) -> Result<Self> {
        use std::os::unix::fs::OpenOptionsExt as _;

        let private_log = |path: &Path| {
            std::fs::OpenOptions::new()
                .write(true)
                .create_new(true)
                .mode(0o600)
                .open(path)
        };
        let stderr = out.with_extension("stderr");
        let mut command = Command::new(bin);
        command.args(args);
        command.env("SOFTHSM2_CONF", conf);
        for (key, value) in envs {
            command.env(key, value);
        }
        let child = command
            .stdin(Stdio::null())
            .stdout(private_log(out)?)
            .stderr(private_log(&stderr)?)
            .die_with_parent()
            .spawn()
            .with_context(|| format!("{tag}: spawning {}", bin.display()))?;
        Ok(Self {
            child,
            out: out.to_path_buf(),
            stderr,
            tag: tag.to_string(),
        })
    }

    fn pid(&self) -> u32 {
        self.child.id()
    }

    fn has_prefix(&self, prefix: &str) -> bool {
        std::fs::read_to_string(&self.out)
            .is_ok_and(|text| text.lines().any(|line| line.starts_with(prefix)))
    }

    fn line_with_prefix(&self, prefix: &str) -> Option<String> {
        std::fs::read_to_string(&self.out)
            .ok()?
            .lines()
            .find(|line| line.starts_with(prefix))
            .map(str::to_string)
    }

    fn diagnostics(&self) -> String {
        fn tail(path: &Path) -> String {
            let text =
                std::fs::read_to_string(path).unwrap_or_else(|e| format!("<unreadable: {e}>"));
            let lines: Vec<&str> = text.lines().collect();
            let skip = lines.len().saturating_sub(8);
            lines[skip..].join("\\n")
        }
        format!(
            "{}: pid={} out tail=[{}] stderr tail=[{}]",
            self.tag,
            self.pid(),
            tail(&self.out),
            tail(&self.stderr)
        )
    }

    fn ensure_alive(&mut self, point: &str) -> Result<()> {
        if let Some(status) = self.child.try_wait()? {
            anyhow::bail!(
                "{} exited {point} with {status}: {}",
                self.tag,
                self.diagnostics()
            );
        }
        Ok(())
    }

    fn wait_for_prefix(&mut self, prefix: &str, budget: Duration) -> Result<()> {
        let deadline = Instant::now() + budget;
        while !self.has_prefix(prefix) {
            if let Err(error) = self.ensure_alive(&format!("before {prefix:?}")) {
                if self.has_prefix(prefix) {
                    break;
                }
                return Err(error);
            }
            ensure!(
                Instant::now() < deadline,
                "{} never printed {prefix:?}: {}",
                self.tag,
                self.diagnostics()
            );
            std::thread::sleep(Duration::from_millis(20));
        }
        Ok(())
    }

    /// SIGKILL and reap; returns the exit status.
    fn kill_and_wait(&mut self) -> Result<std::process::ExitStatus> {
        if self.child.try_wait()?.is_none() {
            let _ = self.child.kill();
        }
        self.child
            .wait()
            .with_context(|| format!("{}: reaping", self.tag))
    }
}

impl Drop for LoggedChild {
    fn drop(&mut self) {
        let _ = self.kill_and_wait();
    }
}

/// Parse a `COUNTS k=v ...` fixture line into its counters.
fn parse_counts_line(line: &str) -> BTreeMap<String, u64> {
    line.split_whitespace()
        .filter_map(|field| field.split_once('='))
        .filter_map(|(key, value)| value.parse::<u64>().ok().map(|n| (key.to_string(), n)))
        .collect()
}

/// The observer under test: spawned once per cell with `--duration`,
/// reaped on drop. Readiness is the product's own stderr signal
/// (`capturing:` for profile, `p11scope: pass 0:` for inventory), so
/// counted calls are strictly post-attach on every revision.
struct Observer {
    child: Child,
    log: PathBuf,
    report: PathBuf,
}

impl Observer {
    fn spawn(
        workload: &R071Workload,
        observer: &Path,
        command: &str,
        modules: &[&Path],
        duration_s: u64,
        report_name: &str,
        tag: &str,
    ) -> Result<Self> {
        Self::spawn_with(
            workload,
            observer,
            command,
            modules,
            duration_s,
            report_name,
            tag,
            &[],
        )
    }

    /// [`Observer::spawn`] with further arguments after the usual ones.
    #[allow(clippy::too_many_arguments)]
    fn spawn_with(
        workload: &R071Workload,
        observer: &Path,
        command: &str,
        modules: &[&Path],
        duration_s: u64,
        report_name: &str,
        tag: &str,
        more: &[&str],
    ) -> Result<Self> {
        let report = workload.path(report_name);
        let log = workload.path(&format!("{tag}-observer.log"));
        let file = std::fs::File::create(&log)?;
        let mut args: Vec<String> = vec![command.to_string(), "--system".to_string()];
        for module in modules {
            args.push("--module".to_string());
            args.push(module.display().to_string());
        }
        args.push("--duration".to_string());
        args.push(format!("{duration_s}s"));
        args.push("-o".to_string());
        args.push(report.display().to_string());
        args.extend(more.iter().map(|argument| argument.to_string()));
        let child = Command::new(observer)
            .args(&args)
            .env("SOFTHSM2_CONF", &workload.conf)
            .stdin(Stdio::null())
            .stdout(file.try_clone()?)
            .stderr(file)
            .die_with_parent()
            .spawn()
            .context("spawning observer")?;
        println!("{tag} observer spawned pid={} args={args:?}", child.id());
        Ok(Self { child, log, report })
    }

    fn wait_for(&mut self, needle: &str, budget: Duration, tag: &str) -> Result<()> {
        let deadline = Instant::now() + budget;
        loop {
            if std::fs::read_to_string(&self.log)
                .is_ok_and(|text| text.lines().any(|line| line.contains(needle)))
            {
                return Ok(());
            }
            if let Some(status) = self.child.try_wait()? {
                anyhow::bail!(
                    "{tag}: the observer exited before {needle:?}: {}",
                    self.evidence(&format!("exited {status}"))
                );
            }
            ensure!(
                Instant::now() < deadline,
                "{tag}: {needle:?} never appeared: {}",
                self.evidence("still running")
            );
            std::thread::sleep(Duration::from_millis(50));
        }
    }

    fn wait_exit(&mut self, budget: Duration, tag: &str) -> Result<i32> {
        let deadline = Instant::now() + budget;
        loop {
            if let Some(status) = self.child.try_wait()? {
                let rc = status.code().unwrap_or(-1);
                println!("{tag} observer rc={rc}");
                ensure!(
                    rc == 0,
                    "{tag}: the observer must exit 0, got {rc}: {}",
                    self.evidence(&format!("exited {status}"))
                );
                return Ok(rc);
            }
            ensure!(
                Instant::now() < deadline,
                "{tag}: the observer never stopped: {}",
                self.evidence("still running")
            );
            std::thread::sleep(Duration::from_millis(100));
        }
    }

    fn evidence(&self, status: &str) -> String {
        let text =
            std::fs::read_to_string(&self.log).unwrap_or_else(|e| format!("<unreadable: {e}>"));
        let lines: Vec<&str> = text.lines().collect();
        let skip = lines.len().saturating_sub(40);
        format!(
            "observer {status}; report={}; log tail=[{}]",
            self.report.display(),
            lines[skip..].join("\\n")
        )
    }

    fn report(&self) -> Result<serde_json::Value> {
        let bytes = std::fs::read(&self.report)?;
        serde_json::from_slice(&bytes).context("parsing the observer report")
    }
}

impl Drop for Observer {
    fn drop(&mut self) {
        if self.child.try_wait().is_ok_and(|status| status.is_none()) {
            let _ = self.child.kill();
        }
        let _ = self.child.wait();
    }
}

/// Per-endpoint observed totals for one module file: name -> (calls,
/// errors). Only rows whose `module.sha256` AND `module.ino` match count:
/// a concurrent lane's bytes-identical provider (same sha256, different
/// file) can share the capture, and its session must never join the owned
/// totals. Forwarding-layer rows are not headline calls and stay out, like
/// the flood compare. Inode numbers agree across device domains; only the
/// device rendering differs.
fn profile_fn_totals_scoped(
    doc: &serde_json::Value,
    sha256: &str,
    ino: u64,
) -> BTreeMap<String, (u64, u64)> {
    let mut totals = BTreeMap::new();
    let rows = doc
        .get("functions")
        .and_then(serde_json::Value::as_array)
        .cloned()
        .unwrap_or_default();
    for row in rows {
        let module = row
            .get("module")
            .cloned()
            .unwrap_or(serde_json::Value::Null);
        let sha_ok = module
            .get("sha256")
            .and_then(serde_json::Value::as_str)
            .unwrap_or("")
            == sha256;
        let ino_ok = module
            .get("ino")
            .and_then(serde_json::Value::as_u64)
            .unwrap_or(0)
            == ino;
        if !(sha_ok && ino_ok) {
            continue;
        }
        let calls = row
            .get("calls")
            .and_then(serde_json::Value::as_u64)
            .unwrap_or(0);
        let errors = row
            .get("errors")
            .and_then(serde_json::Value::as_u64)
            .unwrap_or(0);
        let names: Vec<String> = match row.get("names") {
            Some(serde_json::Value::Array(names)) => names
                .iter()
                .filter_map(serde_json::Value::as_str)
                .map(str::to_string)
                .collect(),
            Some(serde_json::Value::String(name)) => vec![name.clone()],
            _ => vec![],
        };
        for name in names {
            let entry = totals.entry(name).or_insert((0, 0));
            entry.0 += calls;
            entry.1 += errors;
        }
    }
    totals
}

fn evidence_u64(doc: &serde_json::Value, key: &str) -> Option<u64> {
    doc.get("evidence")?.get(key)?.as_u64()
}

/// One compact pressure line (printed on pass and fail): admission and
/// view health that contextualize the verdict.
fn profile_pressure_line(doc: &serde_json::Value) -> String {
    let ev = doc
        .get("evidence")
        .cloned()
        .unwrap_or(serde_json::Value::Null);
    let sched = ev
        .get("scheduling")
        .cloned()
        .unwrap_or(serde_json::Value::Null);
    let newcomer = sched
        .get("newcomer_queue")
        .cloned()
        .unwrap_or(serde_json::Value::Null);
    format!(
        "slots={} active={} admitted={} pending={} mean_age_ms={} deferrals={}",
        ev.get("slots").unwrap_or(&serde_json::Value::Null),
        ev.get("active_slots").unwrap_or(&serde_json::Value::Null),
        newcomer.get("admitted").unwrap_or(&serde_json::Value::Null),
        newcomer.get("pending").unwrap_or(&serde_json::Value::Null),
        newcomer
            .get("mean_admitted_age_ms")
            .unwrap_or(&serde_json::Value::Null),
        sched
            .get("discovery_deferrals")
            .unwrap_or(&serde_json::Value::Null),
    )
}

/// Every schema loss counter that could name a miss, for the failure
/// message. A miss with all of these at zero is unnamed loss.
fn profile_loss_inventory(doc: &serde_json::Value) -> String {
    let ev = doc
        .get("evidence")
        .cloned()
        .unwrap_or(serde_json::Value::Null);
    let mut parts = Vec::new();
    for key in [
        "event_loss",
        "learned_event_loss",
        "learned_cap_skipped",
        "learned_proof_gaps",
        "in_flight_at_end",
        "pending_at_end",
        "unmatched_returns",
        "unmatched_closes",
        "async_orphans",
        "async_duplicates",
        "async_evictions",
        "orphan_ops",
        "start_insert_failures",
        "rv_update_failures",
        "state_reconciliations",
        "semantic_capture_failures",
        "discovery_ring_loss",
        "discovery_truncated",
    ] {
        parts.push(format!(
            "{key}={}",
            ev.get(key).unwrap_or(&serde_json::Value::Null)
        ));
    }
    let sched = ev
        .get("scheduling")
        .cloned()
        .unwrap_or(serde_json::Value::Null);
    for key in [
        "capture_event_loss",
        "capture_discovery_loss",
        "detach_event_loss",
        "detach_discovery_loss",
        "drain_budget_exhaustions",
        "discovery_deferrals",
        "newcomer_queue",
    ] {
        parts.push(format!(
            "scheduling.{key}={}",
            sched.get(key).unwrap_or(&serde_json::Value::Null)
        ));
    }
    let rings = ev
        .get("ring_accounting")
        .cloned()
        .unwrap_or(serde_json::Value::Null);
    parts.push(format!("ring_accounting={rings}"));
    let unadmitted: u64 = doc
        .get("cgroups")
        .and_then(serde_json::Value::as_array)
        .map(|rows| {
            rows.iter()
                .map(|row| {
                    row.get("unadmitted")
                        .and_then(serde_json::Value::as_u64)
                        .unwrap_or(0)
                })
                .sum()
        })
        .unwrap_or(0);
    parts.push(format!(
        "cgroups_unadmitted_sum={unadmitted} (a subset of counted calls, never a miss)"
    ));
    let skipped: Vec<String> = ev
        .get("skipped")
        .and_then(serde_json::Value::as_array)
        .map(|rows| {
            rows.iter()
                .map(|gap| {
                    format!(
                        "{} | {}",
                        gap.get("name")
                            .and_then(serde_json::Value::as_str)
                            .unwrap_or("?"),
                        gap.get("reason")
                            .and_then(serde_json::Value::as_str)
                            .unwrap_or("?")
                    )
                })
                .collect()
        })
        .unwrap_or_default();
    parts.push(format!("skipped={skipped:?}"));
    parts.push(format!(
        "completeness={}",
        ev.get("completeness").unwrap_or(&serde_json::Value::Null)
    ));
    parts.push(format!(
        "gap_classes={}",
        ev.get("gap_classes").unwrap_or(&serde_json::Value::Null)
    ));
    parts.join("; ")
}

/// The profile verdict shared by cells (a), (b) and (d): every `driver`
/// endpoint observed exactly with zero errors, and no unnamed loss.
/// Totals scope to the owned file (`sha256` + `ino`); `slots` and
/// `active_slots` are capture-global (concurrent lanes' providers join
/// discovery), so the owned-exact counts are the verdict and a fully
/// stopped view (0 active) is only a guard: exact totals already prove
/// the view counted through the last child.
fn assert_profile_exact(
    tag: &str,
    doc: &serde_json::Value,
    driver: &BTreeMap<String, u64>,
    sha256: &str,
    ino: u64,
) -> Result<()> {
    let observed = profile_fn_totals_scoped(doc, sha256, ino);
    let mut mismatches = Vec::new();
    for (name, want) in driver {
        let (got, errors) = observed.get(name).copied().unwrap_or((0, 0));
        let flag = if got == *want && errors == 0 {
            "OK"
        } else {
            "MISMATCH"
        };
        println!("{tag} {name}: driver={want} observed={got} errors={errors} {flag}");
        if flag != "OK" {
            mismatches.push(format!(
                "{name}: driver={want} observed={got} errors={errors}"
            ));
        }
    }
    // Zero-count rows are schema noise (the observer lists every table
    // endpoint); a nonzero unexpected endpoint on the owned file is a
    // fixture or product anomaly and fails the verdict. Other files'
    // rows never reach this map (inode scope above).
    let extra: BTreeMap<_, _> = observed
        .iter()
        .filter(|(name, (calls, errors))| {
            !driver.contains_key(name.as_str()) && (*calls > 0 || *errors > 0)
        })
        .map(|(name, (calls, errors))| (name.clone(), (*calls, *errors)))
        .collect();
    println!("{tag} nonzero unexpected endpoints: {extra:?}");
    if !extra.is_empty() {
        mismatches.push(format!("unexpected owned endpoints: {extra:?}"));
    }
    let slots = evidence_u64(doc, "slots").unwrap_or(0);
    let active = evidence_u64(doc, "active_slots").unwrap_or(0);
    println!("{tag} slots={slots} active_slots={active}");
    println!("{tag} pressure: {}", profile_pressure_line(doc));
    ensure!(
        active > 0,
        "{tag}: the whole view stopped (0 active slots): {}",
        profile_loss_inventory(doc)
    );
    if mismatches.is_empty() {
        println!("{tag} RESULT verdict=PASS");
        return Ok(());
    }
    // A miss is unnamed loss unless a calls-denominated counter from
    // NAMED_CALL_LOSS_COUNTERS accounts for every missing call.
    let named: u64 = 0;
    let _ = NAMED_CALL_LOSS_COUNTERS.len();
    anyhow::bail!(
        "{tag}: UNNAMED LOSS: {} (named call-loss counters account for {named}); {}",
        mismatches.join(", "),
        profile_loss_inventory(doc)
    )
}

// ---------------------------------------------------------------------------
// Cell (a): sequential 1 GiB kill loop + exact poll control.
// ---------------------------------------------------------------------------

/// Cell (a) shape: 2-way bursts of short-lived 1 GiB children with K
/// counted call rounds each (K = 10 + elapsed minute, SIGKILLed after
/// COUNTS) under `profile --system --module <private copy>`, plus a
/// long-lived holder running an exact number of C_GetSlotList polls, an
/// anchor mapping the copy from capture start (attach settles before
/// counted kills), and loader churn. The verdict scopes to the private
/// copy's inode: a concurrent lane's bytes-identical provider can share
/// the capture. Tuned on fedora against 2234b514f (RED) and v0.7.0
/// (GREEN); see the lane report for the numbers.
const A_DURATION_S: u64 = 270;
const A_QUIET_S: u64 = 15;
const A_NWAY: usize = 2;
const A_K0: u64 = 10;
const A_MIB: u64 = 1024;
const A_HOLDER_POLLS: u32 = 22;
const A_HOLDER_POLL_MS: u64 = 10_000;
const A_CHURN_US: u64 = 100;

/// Cell (a): `profile --system` over N short-lived 1 GiB children in
/// 2-way bursts with K counted call rounds each, plus a long-lived holder
/// running an exact number of C_GetSlotList polls and loader churn. The
/// v0.7.1 regression undercounts the kills and drops polls of the admitted
/// holder with zero loss counters. Prints R071A lines. Root BPF lane,
/// serial.
#[test]
#[ignore = "privileged: profile --system counts every 1 GiB kill-loop C_Initialize and every holder poll exactly"]
fn privileged_profile_system_bigchild_kills_exact_lp64() -> Result<()> {
    let observer = observer_binary()?;
    let workload = R071Workload::build(
        &[
            "r071_flood_child",
            "r071_holder",
            "r071_anchor",
            "r071_churn",
        ],
        "r071a",
    )?;
    let outcome = cell_a_inner(&workload, &observer);
    keep_on_failure(workload, outcome, "R071A")
}
