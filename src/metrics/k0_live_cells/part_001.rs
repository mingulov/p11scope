
/// SoftHSM2 provider layouts across guest images (Debian multiarch
/// first, then the /usr/lib layout the vng guests carry, then the
/// Fedora /usr/lib64 layout the controller's live cells use).
const SOFTHSM_CANDIDATES: &[&str] = &[
    "/usr/lib/x86_64-linux-gnu/softhsm/libsofthsm2.so",
    "/usr/lib/softhsm/libsofthsm2.so",
    "/usr/lib64/pkcs11/libsofthsm2.so",
];

fn ledger_source() -> PathBuf {
    Path::new(env!("CARGO_MANIFEST_DIR")).join("tests/fixtures/public-cli/inventory-ledger.c")
}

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
/// (the guest driver stages one) or the `p11scope` sibling of this
/// test binary's directory (a local `cargo build` layout).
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
    let sibling = std::env::current_exe()?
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

/// CLOCK_MONOTONIC in nanoseconds: the absolute basis the ledger's
/// C8 deadline uses (same host, same time namespace).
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

struct K0Workload {
    dir: tempfile::TempDir,
    /// Owned-`run` cells under `sudo`: a test-owned 0711 base the
    /// dropped child can traverse (declared after `dir`, so it drops
    /// last). `None` keeps the workload under `$TMPDIR`.
    base: Option<tempfile::TempDir>,
    ledger: PathBuf,
    conf: PathBuf,
}

impl K0Workload {
    fn build(module: &str) -> Result<Self> {
        Self::build_with_base(module, None)
    }

    /// The owned-`run` workload. Under `sudo` the observer drops the
    /// owned child to the invoking user, who must traverse to its
    /// ledger, config, token and gate. The runner's `$TMPDIR` is a
    /// root-only 0700 directory, so the workload goes under a
    /// test-owned 0711 base in the sticky `/var/tmp` instead and the
    /// runner's directory is never re-moded. Without `sudo` (root CI)
    /// the child stays root and `$TMPDIR` serves as is.
    fn build_owned(module: &str) -> Result<Self> {
        if std::env::var_os("SUDO_UID").is_none() {
            return Self::build_with_base(module, None);
        }
        use std::os::unix::fs::PermissionsExt;
        let base = tempfile::Builder::new()
            .prefix("p11scope-k0run-")
            .tempdir_in("/var/tmp")
            .context("test-owned base under /var/tmp")?;
        std::fs::set_permissions(base.path(), std::fs::Permissions::from_mode(0o711))
            .context("open the test-owned base for traversal")?;
        Self::build_with_base(module, Some(base))
    }

    fn build_with_base(module: &str, base: Option<tempfile::TempDir>) -> Result<Self> {
        ensure!(
            Path::new(module).exists(),
            "SoftHSM2 provider {module} is missing"
        );
        ensure!(ledger_source().exists(), "ledger fixture is missing");
        let dir = match &base {
            Some(base) => tempfile::tempdir_in(base.path())?,
            None => tempfile::tempdir()?,
        };
        let ledger = dir.path().join("ledger");
        let status = Command::new("cc")
            .args(["-std=c11", "-O2", "-Wall", "-Wextra", "-Werror"])
            // `-I tests/fixtures` serves the shared `pkcs11-types.h` the
            // ledger fixture includes.
            .args(["-I", concat!(env!("CARGO_MANIFEST_DIR"), "/tests/fixtures")])
            .arg(ledger_source())
            .arg("-o")
            .arg(&ledger)
            .args(["-ldl", "-lpthread"])
            .status()
            .context("running cc")?;
        ensure!(status.success(), "ledger build failed");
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
            .args(["--init-token", "--free", "--label", "k0cell"])
            .args(["--so-pin", "5678", "--pin", "1234"])
            .env("SOFTHSM2_CONF", &conf)
            .stdout(Stdio::null())
            .status()
            .context("running softhsm2-util")?;
        ensure!(status.success(), "softhsm2-util --init-token failed");
        Ok(Self {
            dir,
            base,
            ledger,
            conf,
        })
    }

    fn path(&self, name: &str) -> PathBuf {
        self.dir.path().join(name)
    }

    fn private_log(path: &Path) -> Result<std::fs::File> {
        use std::os::unix::fs::OpenOptionsExt as _;

        Ok(std::fs::OpenOptions::new()
            .write(true)
            .create_new(true)
            .mode(0o600)
            .open(path)?)
    }

    /// A gated `mech` image: maps eagerly (discoverable at attach),
    /// prints READY after setup, then waits on `gate` before its
    /// main-phase iterations; after DONE it holds the pid (`hold`) or
    /// exits.
    fn spawn_mech(
        &self,
        out: &Path,
        module: &str,
        gate: &Path,
        iters: u32,
        hold: bool,
    ) -> Result<K0Process> {
        ensure!(!gate.exists(), "gate {} pre-exists", gate.display());
        let stderr = out.with_extension("stderr");
        let iters = iters.to_string();
        let mut args = vec![
            "mech",
            "--cell",
            "K0P",
            "--module",
            module,
            "--iters",
            &iters,
            "--gate",
            gate.to_str().context("gate path")?,
        ];
        if hold {
            args.push("--hold");
        }
        let child = Command::new(&self.ledger)
            .args(&args)
            .env("SOFTHSM2_CONF", &self.conf)
            .stdin(Stdio::null())
            .stdout(Self::private_log(out)?)
            .stderr(Self::private_log(&stderr)?)
            .spawn()
            .context("spawning ledger")?;
        Ok(K0Process {
            child,
            out: out.to_path_buf(),
            stderr,
        })
    }

    /// A two-image exec-chain: generation 0 runs `iters` iterations,
    /// execs the same ledger binary (leader exec, same provider), and
    /// generation 1 runs `2 * iters`. Every phase waits on a C8 gate
    /// the test drives; the last image holds the pid after DONE.
    fn spawn_chain(
        &self,
        out: &Path,
        module: &str,
        gate: &Path,
        gates: &Path,
        iters: u32,
    ) -> Result<K0Process> {
        ensure!(!gate.exists(), "gate {} pre-exists", gate.display());
        let stderr = out.with_extension("stderr");
        let deadline = monotonic_ns() + 300_000_000_000;
        let child = Command::new(&self.ledger)
            .args([
                "exec-chain",
                "--cell",
                "K0X",
                "--module",
                module,
                "--iters",
                &iters.to_string(),
                "--gate",
                gate.to_str().context("gate path")?,
                "--chain",
                &format!("leader:{}", self.ledger.display()),
                "--ledger-singletons",
                "--c8-gate-prefix",
                gates.to_str().context("gates path")?,
                "--c8-gated-images",
                "2",
                "--c8-deadline",
                &deadline.to_string(),
                "--delay-ms",
                "500",
                "--hold",
            ])
            .env("SOFTHSM2_CONF", &self.conf)
            .stdin(Stdio::null())
            .stdout(Self::private_log(out)?)
            .stderr(Self::private_log(&stderr)?)
            .spawn()
            .context("spawning ledger")?;
        Ok(K0Process {
            child,
            out: out.to_path_buf(),
            stderr,
        })
    }
}

struct K0Process {
    child: Child,
    out: PathBuf,
    stderr: PathBuf,
}

impl K0Process {
    fn has(&self, prefix: &str) -> bool {
        std::fs::read_to_string(&self.out)
            .is_ok_and(|text| text.lines().any(|line| line.starts_with(prefix)))
    }

    fn has_line(&self, parts: &[&str]) -> bool {
        std::fs::read_to_string(&self.out).is_ok_and(|text| {
            text.lines()
                .any(|line| parts.iter().all(|part| line.contains(part)))
        })
    }

    fn diagnostics(&self) -> String {
        use std::io::{Read as _, Seek as _, SeekFrom};

        fn tail(path: &Path) -> std::io::Result<Vec<String>> {
            let mut file = std::fs::File::open(path)?;
            let start = file.metadata()?.len().saturating_sub(4096);
            file.seek(SeekFrom::Start(start))?;
            let mut bytes = Vec::new();
            file.take(4096).read_to_end(&mut bytes)?;
            let text = String::from_utf8_lossy(&bytes);
            let mut lines: Vec<_> = text.lines().rev().take(12).map(String::from).collect();
            lines.reverse();
            Ok(lines)
        }
        format!(
            "ledger tail={:?}; stderr tail={:?}",
            tail(&self.out),
            tail(&self.stderr)
        )
    }

    fn ensure_alive(&mut self, point: &str) -> Result<()> {
        if let Some(status) = self.child.try_wait()? {
            anyhow::bail!(
                "ledger exited {point} with {status}: {}",
                self.diagnostics()
            );
        }
        Ok(())
    }

    fn wait_for(&mut self, prefix: &str, budget: Duration) -> Result<()> {
        let deadline = Instant::now() + budget;
        while !self.has(prefix) {
            if let Err(error) = self.ensure_alive(&format!("before {prefix:?}")) {
                // A finite control can publish its last line between the
                // first read and exit observation. Re-read after reaping.
                if self.has(prefix) {
                    break;
                }
                return Err(error);
            }
            ensure!(
                Instant::now() < deadline,
                "ledger {} never printed {prefix:?}: {}",
                self.out.display(),
                self.diagnostics()
            );
            std::thread::sleep(Duration::from_millis(20));
        }
        Ok(())
    }

    fn wait_for_line(&mut self, parts: &[&str], label: &str, budget: Duration) -> Result<()> {
        let deadline = Instant::now() + budget;
        while !self.has_line(parts) {
            if let Err(error) = self.ensure_alive(&format!("before {label:?}")) {
                if self.has_line(parts) {
                    break;
                }
                return Err(error);
            }
            ensure!(
                Instant::now() < deadline,
                "ledger {} never printed {label:?}: {}",
                self.out.display(),
                self.diagnostics()
            );
            std::thread::sleep(Duration::from_millis(20));
        }
        Ok(())
    }

    fn kill(&mut self) {
        if !matches!(self.child.try_wait(), Ok(Some(_))) {
            let _ = self.child.kill();
        }
        let _ = self.child.wait();
    }
}

impl Drop for K0Process {
    fn drop(&mut self) {
        self.kill();
    }
}

/// Sum one function's main-phase ledger counts: `(entered, bad)`.
/// The ledger is the workload's own exact record — what THIS process
/// did — so it is the independent oracle for the observed detail.
fn ledger_main_counts(out: &Path, func: &str) -> Result<(u64, u64)> {
    let text = std::fs::read_to_string(out)?;
    let mut entered = 0;
    let mut bad = 0;
    let mut lines = 0;
    for line in text.lines().filter(|line| line.starts_with("LEDGER ")) {
        let get = |key: &str| {
            line.split_whitespace()
                .find_map(|token| token.strip_prefix(key)?.parse::<String>().ok())
        };
        if get("fn=").as_deref() != Some(func) {
            continue;
        }
        if get("phase=").as_deref() != Some("main") {
            continue;
        }
        entered += get("n=")
            .context("ledger n")?
            .parse::<u64>()
            .context("ledger n parses")?;
        bad += get("bad=")
            .context("ledger bad")?
            .parse::<u64>()
            .context("ledger bad parses")?;
        lines += 1;
    }
    ensure!(lines > 0, "no main-phase ledger lines for {func}");
    Ok((entered, bad))
}

/// Bounded observer-log tail for failure evidence: the last 40 lines
/// within 8 KiB, so a failure carries the observer's own words.
fn observer_log_tail(log: &Path) -> Vec<String> {
    const MAX_LINES: usize = 40;
    const MAX_BYTES: usize = 8192;
    let text = match std::fs::read_to_string(log) {
        Ok(text) => text,
        Err(error) => return vec![format!("<log unreadable: {error}>")],
    };
    let mut lines: Vec<&str> = text.lines().collect();
    if lines.len() > MAX_LINES {
        lines.drain(..lines.len() - MAX_LINES);
    }
    let mut bytes = 0;
    let mut kept = Vec::new();
    for line in lines.into_iter().rev() {
        if bytes + line.len() + 1 > MAX_BYTES {
            break;
        }
        bytes += line.len() + 1;
        kept.push(line.to_string());
    }
    kept.reverse();
    kept
}

/// One failure line carrying the observer's exit status, the report
/// path and the bounded log tail.
fn observer_evidence(log: &Path, report: &Path, status: &str) -> String {
    format!(
        "observer {status}; report={}; log tail={:?}",
        report.display(),
        observer_log_tail(log)
    )
}

/// The observer readiness line the cells gate on: attach plus
/// discovery plus the pre-loop selection read all precede it, so
/// opening the workload gate here keeps every main-phase call
/// strictly inside the K0 window.
const CAPTURE_READY_NEEDLE: &str = "p11scope: capturing: ";

/// Wait for the observer line containing `needle`.
fn wait_for_observer_row(
    observer_out: &Path,
    needle: &str,
    child: &mut Child,
    report: &Path,
    budget: Duration,
) -> Result<()> {
    let deadline = Instant::now() + budget;
    loop {
        let seen = std::fs::read_to_string(observer_out)
            .is_ok_and(|text| text.lines().any(|line| line.contains(needle)));
        if seen {
            return Ok(());
        }
        if let Some(status) = child.try_wait()? {
            anyhow::bail!(
                "the observer exited before showing {needle:?}: {}",
                observer_evidence(observer_out, report, &format!("exited {status}"))
            );
        }
        ensure!(
            Instant::now() < deadline,
            "observer never showed {needle:?} (pid={}): {}",
            child.id(),
            observer_evidence(observer_out, report, "still running")
        );
        std::thread::sleep(Duration::from_millis(50));
    }
}

/// One C8 gate file the ledger waits on: `<prefix>.<generation>.<phase>`.
fn c8_gate(prefix: &Path, generation: u32, phase: &str) -> PathBuf {
    PathBuf::from(format!("{}.{generation}.{phase}", prefix.display()))
}

fn wait_for_observer_stop(
    child: &mut Child,
    log: &Path,
    report: &Path,
    budget: Duration,
) -> Result<std::process::ExitStatus> {
    let deadline = Instant::now() + budget;
    loop {
        if let Some(status) = child.try_wait()? {
            return Ok(status);
        }
        ensure!(
            Instant::now() < deadline,
            "the observer never stopped (pid={}): {}",
            child.id(),
            observer_evidence(log, report, "still running")
        );
        std::thread::sleep(Duration::from_millis(100));
    }
}

/// Require a nonzero probe count on the capture line: a zero-probe
/// capture observes nothing, so passing it on would fail downstream
/// instead of at the cause.
fn require_attached_probes(log: &Path, report: &Path) -> Result<()> {
    let text = std::fs::read_to_string(log).unwrap_or_default();
    for line in text.lines() {
        let Some(rest) = line.strip_prefix(CAPTURE_READY_NEEDLE) else {
            continue;
        };
        let count = rest
            .split_whitespace()
            .next()
            .and_then(|first| first.parse::<usize>().ok());
        match count {
            Some(probes) => {
                ensure!(
                    probes > 0,
                    "the observer attached no probes: {}",
                    observer_evidence(log, report, "capture line shows 0 probes")
                );
                return Ok(());
            }
            None => break,
        }
    }
    anyhow::bail!(
        "the observer showed no readable capture line: {}",
        observer_evidence(log, report, "capture line missing")
    )
}

/// Keep the workload directory on failure so the printed report path
/// stays readable; on success the directory drops as before.
fn keep_workload_on_failure(workload: K0Workload, outcome: Result<()>, tag: &str) -> Result<()> {
    if outcome.is_err() {
        eprintln!("{tag} evidence kept at {}", workload.dir.path().display());
        let _ = workload.dir.keep();
        if let Some(base) = workload.base {
            let _ = base.keep();
        }
    }
    outcome
}

fn spawn_observer(
    observer: &Path,
    pid: u32,
    duration_secs: u64,
    out: &Path,
    log: &Path,
) -> Result<Child> {
    let log_file = std::fs::File::create(log)?;
    Command::new(observer)
        .args([
            "profile",
            "--pid",
            &pid.to_string(),
            "--mode",
            "metrics",
            "--counter-mode",
            "counts",
            "--select-endpoint",
            "C_Sign",
            "--duration",
            &duration_secs.to_string(),
            "-o",
            out.to_str().context("out path")?,
        ])
        .stdin(Stdio::null())
        .stdout(log_file.try_clone()?)
        .stderr(log_file)
        .spawn()
        .context("spawning observer")
}

#[test]
#[ignore = "privileged K0 cell (root with gcc, softhsm2-util, SoftHSM2 and an observer binary): profile --select-endpoint counts on a real SoftHSM workload with an exact ledger-known C_Sign count"]
fn k0_live_detail_matches_ledger_counts_lp64() -> Result<()> {
    if env!("P11SCOPE_COUNTER_OBJECTS_ENABLED") != "1" {
        crate::attach::counter_banks::assert_counter_build_omitted_twin(
            "metrics::k0_live_cells::k0_live_detail_matches_ledger_counts_lp64",
        );
        return Ok(());
    }
    let module = softhsm_path()?;
    let observer = observer_binary()?;
    let workload = K0Workload::build(&module)?;
    let outcome = k0_detail_inner(&workload, &module, &observer);
    keep_workload_on_failure(workload, outcome, "K0P")
}

fn k0_detail_inner(workload: &K0Workload, module: &str, observer: &Path) -> Result<()> {
    let out = workload.path("k0p.json");
    let log = workload.path("k0p.observer.log");
    let gate = workload.path("k0p.gate");
    let ledger_out = workload.path("k0p.ledger.out");
    // Four main-phase iterations, one clean C_Sign each; setup and
    // teardown never call C_Sign, so the window count is exactly 4.
    let mut target = workload.spawn_mech(&ledger_out, module, &gate, 4, true)?;
    target.wait_for("READY ", Duration::from_secs(60))?;
    let pid = target.child.id();
    let mut child = spawn_observer(observer, pid, 60, &out, &log)?;
    wait_for_observer_row(
        &log,
        CAPTURE_READY_NEEDLE,
        &mut child,
        &out,
        Duration::from_secs(120),
    )?;
    require_attached_probes(&log, &out)?;
    std::fs::write(&gate, b"open\n")?;
    target.wait_for("DONE ", Duration::from_secs(60))?;
    // The held pid stays alive while the observer closes on its own
    // duration, so this positive pins a window without an exit (the
    // exit cells pin the exit).
    let status = wait_for_observer_stop(&mut child, &log, &out, Duration::from_secs(180))?;
    target.ensure_alive("at observer stop")?;
    target.kill();
    ensure!(
        status.success(),
        "observer exited {status}: {}",
        observer_evidence(&log, &out, &format!("exited {status}"))
    );
    let (entered, bad) = ledger_main_counts(&ledger_out, "C_Sign")?;
    ensure!(entered == 4 && bad == 0, "workload did 4 clean signs");
    let document: serde_json::Value =
        serde_json::from_str(&std::fs::read_to_string(&out).context("reading -o JSON")?)?;
    let selected = &document["evidence"]["selected_detail"];
    let record = &selected["selection"];
    ensure!(
        record["endpoint"] == serde_json::json!("C_Sign"),
        "selection names C_Sign: {record}"
    );
    let slot = record["slot"].as_u64().context("selection slot")?;
    ensure!(
        record.get("refusal").is_none(),
        "the clean window succeeds: {record}"
    );
    let detail = selected.get("detail").context("detail renders")?;
    let rows = detail["rows"].as_array().context("detail rows")?;
    ensure!(rows.len() == 1, "Detail carries only the selected slot");
    ensure!(rows[0]["slot"] == serde_json::json!(slot), "detail slot");
    ensure!(rows[0]["entered"] == serde_json::json!(4), "detail entered");
    ensure!(
        rows[0]["returned"] == serde_json::json!(4),
        "detail returned"
    );
    ensure!(rows[0]["errors"] == serde_json::json!(0), "detail errors");
    let aggregate = selected.get("aggregate").context("aggregate renders")?;
    let aggregate_rows = aggregate["rows"].as_array().context("aggregate rows")?;
    let sibling = aggregate_rows
        .iter()
        .find(|row| row["slot"] == serde_json::json!(slot))
        .context("aggregate carries the selected slot")?;
    ensure!(
        rows[0] == *sibling,
        "live detail equals the aggregate cells for the slot"
    );
    Ok(())
}

#[test]
#[ignore = "privileged K0 cell (root with gcc, softhsm2-util, SoftHSM2 and an observer binary): profile --select-endpoint counts voids as caller-changed when the SoftHSM workload execs mid-window"]
fn k0_live_exec_voids_detail_counts_lp64() -> Result<()> {
    if env!("P11SCOPE_COUNTER_OBJECTS_ENABLED") != "1" {
        crate::attach::counter_banks::assert_counter_build_omitted_twin(
            "metrics::k0_live_cells::k0_live_exec_voids_detail_counts_lp64",
        );
        return Ok(());
    }
    let module = softhsm_path()?;
    let observer = observer_binary()?;
    let workload = K0Workload::build(&module)?;
    let outcome = k0_exec_inner(&workload, &module, &observer);
    keep_workload_on_failure(workload, outcome, "K0X")
}

#[allow(clippy::too_many_arguments)] // One owned-run spawn over all retained inputs; the cell drives it directly.
fn spawn_run_observer(
    observer: &Path,
    module: &str,
    duration_secs: u64,
    out: &Path,
    log: &Path,
    ledger: &Path,
    conf: &Path,
    gate: &Path,
    pause: Option<&str>,
    child_tail: &[&str],
) -> Result<Child> {
    let log_file = std::fs::File::create(log)?;
    let mut command = Command::new(observer);
    command.args([
        "run",
        "--mode",
        "metrics",
        "--counter-mode",
        "counts",
        "--select-endpoint",
        "C_Sign",
        "--module",
        module,
        "--prearm-module",
        module,
        "--duration",
        &duration_secs.to_string(),
        "-o",
        out.to_str().context("out path")?,
    ]);
    // The caller picks the pause policy (`k0_owned_run`); `never` when
    // it names none.
    command.args(["--pause", pause.unwrap_or("never")]);
    command.args([
        "--",
        ledger.to_str().context("ledger path")?,
        "mech",
        "--cell",
        "K0R",
        "--module",
        module,
        "--iters",
        "4",
        "--gate",
        gate.to_str().context("gate path")?,
    ]);
    // A gated owned child waits for the same gate before binding or
    // calling: its provider is already mapped (dlopen), so attach and
    // discovery see the image and --prearm-module resolves the name,
    // while binding and every provider call wait for the gate. A call
    // that completes inside the selection-time broad read pairs one
    // component's stats with the other's return-value counts and voids
    // the whole window as torn.
    if gate != Path::new("-") {
        command.arg("--gate-before-setup");
    }
    command
        .args(child_tail)
        .env("SOFTHSM2_CONF", conf)
        // T-2: the K0 debug line carries comparable/exit-only counts.
        .env("P11SCOPE_K0_DEBUG", "1")
        .stdin(Stdio::null())
        .stdout(log_file.try_clone()?)
        .stderr(log_file)
        .spawn()
        .context("spawning observer")
}

#[test]
#[ignore = "privileged K0 cell (root with gcc, softhsm2-util, SoftHSM2 and an observer binary): run --select-endpoint counts on a real SoftHSM workload with an exact ledger-known C_Sign count"]
fn k0_live_run_detail_matches_ledger_counts_lp64() -> Result<()> {
    if env!("P11SCOPE_COUNTER_OBJECTS_ENABLED") != "1" {
        crate::attach::counter_banks::assert_counter_build_omitted_twin(
            "metrics::k0_live_cells::k0_live_run_detail_matches_ledger_counts_lp64",
        );
        return Ok(());
    }
    let module = softhsm_path()?;
    let observer = observer_binary()?;
    let workload = K0Workload::build_owned(&module)?;
    let outcome = k0_run_inner(&workload, &module, &observer);
    keep_workload_on_failure(workload, outcome, "K0R")
}

fn k0_run_inner(workload: &K0Workload, module: &str, observer: &Path) -> Result<()> {
    let document = k0_owned_run(workload, module, observer, "k0r", OwnedChild::Held, None)?;
    require_four_sign_detail(&document)
}

/// How the owned `mech` child ends.
#[derive(Clone, Copy, PartialEq, Eq)]
enum OwnedChild {
    /// `--hold`: alive past the observer's duration, reaped by its
    /// handoff PID; the window closes on the duration.
    Held,
    /// No `--hold`: the child exits after DONE, inside the window, and
    /// the capture ends on that exit. `--delay-ms` keeps it alive
    /// after the gate for that long before its calls, so the
    /// observer's discovery frames process the child's provider-load
    /// records while the child still runs. Without the delay the
    /// exit still voids intermittently: unbound late loader records
    /// reject as real truncation (only exit-explained counts
    /// render), so the immediate shape cannot pin a render.
    ExitsAfter { delay_ms: u32 },
    /// No gate at all (`--gate -`): the short-program shape. The child
    /// runs at release, signs four times and exits on its own,
    /// possibly before the K0 window opens; the capture ends on that
    /// exit. Whether the detail still sees every call the aggregate
    /// saw is what the gate-less cell pins.
    Gateless,
}
