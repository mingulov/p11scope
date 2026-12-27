
/// SoftHSM2 provider layouts across guest images (Debian multiarch
/// first, then the /usr/lib layout the vng guests carry, then the
/// Fedora /usr/lib64 layout the controller's live cells use).
const SOFTHSM_CANDIDATES: &[&str] = &[
    "/usr/lib/x86_64-linux-gnu/softhsm/libsofthsm2.so",
    "/usr/lib/softhsm/libsofthsm2.so",
    "/usr/lib64/pkcs11/libsofthsm2.so",
];

/// PKCS#11 functions the ledger `mech` cell calls (setup, the ten
/// main-phase table calls per iteration, teardown): the cell manifest
/// resolves exactly these.
const MECH_FUNCTIONS: &[&str] = &[
    "C_Initialize",
    "C_GetSlotList",
    "C_OpenSession",
    "C_Login",
    "C_DigestInit",
    "C_Digest",
    "C_GenerateKey",
    "C_EncryptInit",
    "C_Encrypt",
    "C_SignInit",
    "C_Sign",
    "C_DestroyObject",
    "C_Logout",
    "C_CloseSession",
    "C_Finalize",
];

/// PKCS#11 functions the `mt_sign` cell calls (setup keygen after
/// the gate, per-worker sessions with SignInit/Sign, teardown): the
/// cell manifest resolves exactly these.
const MT_SIGN_FUNCTIONS: &[&str] = &[
    "C_Initialize",
    "C_GetSlotList",
    "C_OpenSession",
    "C_Login",
    "C_GenerateKeyPair",
    "C_SignInit",
    "C_Sign",
    "C_CloseSession",
];

fn ledger_source() -> PathBuf {
    Path::new(env!("CARGO_MANIFEST_DIR")).join("tests/fixtures/public-cli/inventory-ledger.c")
}

fn mt_sign_source() -> PathBuf {
    Path::new(env!("CARGO_MANIFEST_DIR")).join("tests/fixtures/public-cli/mt_sign.c")
}

fn capacity_matrix_source() -> PathBuf {
    Path::new(env!("CARGO_MANIFEST_DIR")).join("crates/discover/tests/fixture/version_matrix.c")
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

struct E2eWorkload {
    dir: tempfile::TempDir,
    ledger: PathBuf,
    conf: PathBuf,
}

#[derive(Clone, Copy)]
enum E2eLifetime {
    ExitAfterWork,
    HoldAfterWork,
}

impl E2eWorkload {
    fn build(module: &str) -> Result<Self> {
        Self::build_with(module, &ledger_source(), "ledger", "man1e2e")
    }

    fn build_with(module: &str, source: &Path, bin: &str, label: &str) -> Result<Self> {
        ensure!(
            Path::new(module).exists(),
            "SoftHSM2 provider {module} is missing"
        );
        ensure!(source.exists(), "fixture {} is missing", source.display());
        let dir = tempfile::tempdir()?;
        let ledger = dir.path().join(bin);
        let status = Command::new("cc")
            .args(["-std=c11", "-O2", "-Wall", "-Wextra", "-Werror"])
            // `-I tests/fixtures` serves the shared `pkcs11-types.h` the
            // ledger, keysize and sign fixtures include.
            .args(["-I", concat!(env!("CARGO_MANIFEST_DIR"), "/tests/fixtures")])
            .arg(source)
            .arg("-o")
            .arg(&ledger)
            .args(["-ldl", "-lpthread"])
            .status()
            .context("running cc")?;
        ensure!(status.success(), "{bin} build failed");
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
            .args(["--init-token", "--free", "--label", label])
            .args(["--so-pin", "5678", "--pin", "1234"])
            .env("SOFTHSM2_CONF", &conf)
            .stdout(Stdio::null())
            .status()
            .context("running softhsm2-util")?;
        ensure!(status.success(), "softhsm2-util --init-token failed");
        Ok(Self { dir, ledger, conf })
    }

    fn path(&self, name: &str) -> PathBuf {
        self.dir.path().join(name)
    }

    // Test-only workload spawner; the per-cell wiring stays explicit.
    // Unconditionally --late (restored): every cell's provider loads
    // after its gate opens (the P7 late-provider shape); the scale and
    // man1 cells prove it with a MAPPED-after-gate check.
    // `ledger_singletons` passes the fixture's --ledger-singletons
    // flag (one LEDGER row flushed per returned call), so a verdict
    // can count typed workload calls before DONE; only the
    // non-prearmed scale twin needs mid-run rows.
    #[allow(clippy::too_many_arguments)]
    fn spawn(
        &self,
        out: &Path,
        module: &str,
        gate: &Path,
        iters: u32,
        delay_ms: u64,
        sleep_us: u64,
        lifetime: E2eLifetime,
        ledger_singletons: bool,
    ) -> Result<E2eProcess> {
        use std::os::unix::fs::OpenOptionsExt as _;

        ensure!(!gate.exists(), "gate {} pre-exists", gate.display());
        let private_log = |path: &Path| {
            std::fs::OpenOptions::new()
                .write(true)
                .create_new(true)
                .mode(0o600)
                .open(path)
        };
        let stderr = out.with_extension("stderr");
        let mut command = Command::new(&self.ledger);
        command.args([
            "mech",
            "--cell",
            "E",
            "--module",
            module,
            "--iters",
            &iters.to_string(),
            "--gate",
            gate.to_str().context("gate path")?,
            "--late",
            "--delay-ms",
            &delay_ms.to_string(),
            "--sleep-us",
            &sleep_us.to_string(),
        ]);
        if matches!(lifetime, E2eLifetime::HoldAfterWork) {
            command.arg("--hold");
        }
        if ledger_singletons {
            command.arg("--ledger-singletons");
        }
        let child = command
            .env("SOFTHSM2_CONF", &self.conf)
            .stdin(Stdio::null())
            .stdout(private_log(out)?)
            .stderr(private_log(&stderr)?)
            .die_with_parent()
            .spawn()
            .context("spawning ledger")?;
        Ok(E2eProcess {
            child,
            out: out.to_path_buf(),
            stderr,
        })
    }

    /// Spawn the man1 headline workload with its pinned paced shape
    /// (`MAN1_LEDGER_*`, held after work): the only spawn path the
    /// man1 cell uses. The cell asserts the live cmdline through the
    /// shared checker right after READY, so a bypassing call-site
    /// mutant fails in-cell; the pin test below covers the helper.
    fn spawn_man1(&self, out: &Path, module: &str, gate: &Path) -> Result<E2eProcess> {
        self.spawn(
            out,
            module,
            gate,
            MAN1_LEDGER_ITERS,
            MAN1_LEDGER_DELAY_MS,
            MAN1_LEDGER_SLEEP_US,
            E2eLifetime::HoldAfterWork,
            false,
        )
    }

    /// Spawn the `mt_sign` fixture (8 threads x 50 signs by
    /// default): `mt_sign MODULE THREADS SIGNS GATE PIN LABEL`. The
    /// fixture prints TARGET/READY, waits on the gate file, then
    /// keygens and signs after the cell opens the gate, and holds
    /// after LEDGER under MT_MIXED_HOLD=1 for the capture window.
    fn spawn_mt_sign(
        &self,
        out: &Path,
        module: &str,
        gate: &Path,
        threads: u32,
        signs: u32,
    ) -> Result<E2eProcess> {
        self.spawn_mt_sign_paused(out, module, gate, (threads, signs), 0)
    }

    /// One thread that signs `SIGNER_SIGNS` times, some 25 s long.
    fn spawn_paced_signer(&self, out: &Path, module: &str, gate: &Path) -> Result<E2eProcess> {
        self.spawn_mt_sign_paused(out, module, gate, (1, SIGNER_SIGNS), 50)
    }

    fn spawn_mt_sign_paused(
        &self,
        out: &Path,
        module: &str,
        gate: &Path,
        (threads, signs): (u32, u32),
        pause_ms: u32,
    ) -> Result<E2eProcess> {
        use std::os::unix::fs::OpenOptionsExt as _;

        ensure!(!gate.exists(), "gate {} pre-exists", gate.display());
        let private_log = |path: &Path| {
            std::fs::OpenOptions::new()
                .write(true)
                .create_new(true)
                .mode(0o600)
                .open(path)
        };
        let stderr = out.with_extension("stderr");
        let child = Command::new(&self.ledger)
            .args([
                module,
                &threads.to_string(),
                &signs.to_string(),
                gate.to_str().context("gate path")?,
                "1234",
                "mt-sign-key",
            ])
            .env("SOFTHSM2_CONF", &self.conf)
            .env("MT_MIXED_HOLD", "1")
            .env("MT_SIGN_PAUSE_MS", pause_ms.to_string())
            .stdin(Stdio::null())
            .stdout(private_log(out)?)
            .stderr(private_log(&stderr)?)
            .die_with_parent()
            .spawn()
            .context("spawning mt_sign")?;
        Ok(E2eProcess {
            child,
            out: out.to_path_buf(),
            stderr,
        })
    }
}

struct E2eProcess {
    child: Child,
    out: PathBuf,
    stderr: PathBuf,
}

impl E2eProcess {
    fn has(&self, prefix: &str) -> bool {
        std::fs::read_to_string(&self.out)
            .is_ok_and(|text| text.lines().any(|line| line.starts_with(prefix)))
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

    fn kill(&mut self) {
        if !matches!(self.child.try_wait(), Ok(Some(_))) {
            let _ = self.child.kill();
        }
        let _ = self.child.wait();
    }
}

impl Drop for E2eProcess {
    fn drop(&mut self) {
        self.kill();
    }
}

/// Bounded observer-log tail for failure evidence: the last 60 lines
/// within 16 KiB, so a failure carries the observer's own words.
fn observer_log_tail(log: &Path) -> Vec<String> {
    const MAX_LINES: usize = 60;
    const MAX_BYTES: usize = 16384;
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

/// The highest applied pass published in the observer log: lines
/// `p11scope: pass N:` appear only when pass N applies, so the max N
/// is the record the sequencing waits on (never a clock). `None`
/// before the first pass publishes.
fn max_applied_pass(log: &Path) -> Option<u64> {
    std::fs::read_to_string(log).ok().and_then(|text| {
        text.lines()
            .filter_map(|line| {
                line.strip_prefix("p11scope: pass ").and_then(|rest| {
                    rest.split_once(':')
                        .and_then(|(digits, _)| digits.trim().parse::<u64>().ok())
                })
            })
            .max()
    })
}

/// Applied passes past the mapping the scale cell waits for before
/// it stops the observer: the default, or the
/// `P11SCOPE_SCALE2_STOP_AFTER_PASSES` override for the early-stop
/// twin (1 reddens under the same stress: the stop fence drops the
/// binding pass, the old fixed-window failure mode).
fn stop_after_passes() -> Result<u64> {
    match std::env::var("P11SCOPE_SCALE2_STOP_AFTER_PASSES") {
        Ok(raw) => raw
            .parse::<u64>()
            .context("P11SCOPE_SCALE2_STOP_AFTER_PASSES"),
        Err(std::env::VarError::NotPresent) => Ok(SCALE_APPLIED_PASSES_AFTER_MAPPING),
        Err(error) => anyhow::bail!("P11SCOPE_SCALE2_STOP_AFTER_PASSES is unreadable: {error}"),
    }
}

/// Keep the workload directory on failure so the printed report path
/// stays readable; on success the directory drops as before.
fn keep_workload_on_failure(workload: E2eWorkload, outcome: Result<()>, tag: &str) -> Result<()> {
    if outcome.is_err() {
        eprintln!("{tag} evidence kept at {}", workload.dir.path().display());
        let _ = workload.dir.keep();
    }
    outcome
}

/// Copies of the scale cell's report and observer log exported to the
/// runner's per-test evidence dir when the cell fails, so a CI red
/// arrives root-caused. Armed at spawn time, disarmed on success; any
/// early `ensure!` bail drops the guard and copies whatever exists.
/// A missing file or an unset dir is silent: local runs without the
/// runner keep only the workload dir.
struct ScaleFailureEvidence {
    inv: PathBuf,
    observer: PathBuf,
    done: bool,
}

impl ScaleFailureEvidence {
    fn arm(inv: &Path, observer: &Path) -> Self {
        Self {
            inv: inv.to_path_buf(),
            observer: observer.to_path_buf(),
            done: false,
        }
    }

    fn disarm(&mut self) {
        self.done = true;
    }
}

impl Drop for ScaleFailureEvidence {
    fn drop(&mut self) {
        if self.done {
            return;
        }
        let Some(dir) = std::env::var_os("P11SCOPE_TASK4_EVIDENCE_DIR") else {
            return;
        };
        let dir = PathBuf::from(dir);
        for (src, name) in [
            (&self.inv, "scale4097-inv.json"),
            (&self.observer, "scale4097-observer.out"),
        ] {
            if std::fs::copy(src, dir.join(name)).is_ok() {
                println!("SCALE2_E2E evidence kept {name}");
            }
        }
    }
}

/// Print the shed and scan-refusal reasons behind a scale run: every
/// `semantic calls unrouted*` and `semantic scan refused` gap reason
/// from the report, bounded to whole ASCII lines. Both arms print, so
/// a pass and a fail can be compared row for row.
fn print_scale_shed_reasons(gaps: &[serde_json::Value]) {
    const MAX_CHARS: usize = 1500;
    for gap in gaps {
        let subject = gap
            .get("subject")
            .and_then(serde_json::Value::as_str)
            .unwrap_or("?");
        if subject != "semantic calls unrouted"
            && subject != "semantic calls unrouted from other callers"
            && subject != "semantic scan refused"
        {
            continue;
        }
        let reason = gap
            .get("reason")
            .and_then(serde_json::Value::as_str)
            .unwrap_or("?");
        let bounded: String = reason.chars().take(MAX_CHARS).collect();
        let cut = if bounded.len() < reason.len() {
            " [truncated]"
        } else {
            ""
        };
        println!("SCALE2_E2E shed subject={subject:?} reason={bounded:?}{cut}");
    }
}

#[test]
fn headline_workload_holds_after_done_without_adding_calls() -> Result<()> {
    let module = softhsm_path()?;
    let workload = E2eWorkload::build(&module)?;
    let held_out = workload.path("held.out");
    let held_gate = workload.path("held.gate");
    let mut held = workload.spawn(
        &held_out,
        &module,
        &held_gate,
        2,
        0,
        0,
        E2eLifetime::HoldAfterWork,
        false,
    )?;
    held.wait_for("READY ", Duration::from_secs(30))?;
    std::fs::write(&held_gate, b"open\n")?;
    held.wait_for("DONE ", Duration::from_secs(30))?;
    let held_ledger = std::fs::read_to_string(&held_out)?;

    // A second finite workload must finish while the headline workload
    // remains mapped, with no additional PKCS#11 calls after DONE.
    let control_out = workload.path("control.out");
    let control_gate = workload.path("control.gate");
    let mut control = workload.spawn(
        &control_out,
        &module,
        &control_gate,
        2,
        0,
        0,
        E2eLifetime::ExitAfterWork,
        false,
    )?;
    control.wait_for("READY ", Duration::from_secs(30))?;
    std::fs::write(&control_gate, b"open\n")?;
    control.wait_for("DONE ", Duration::from_secs(30))?;
    let deadline = Instant::now() + Duration::from_secs(30);
    let status = loop {
        if let Some(status) = control.child.try_wait()? {
            break status;
        }
        ensure!(Instant::now() < deadline, "finite ledger did not exit");
        std::thread::sleep(Duration::from_millis(20));
    };
    ensure!(status.success(), "finite ledger exited with {status}");
    held.ensure_alive("after DONE before the observer could stop")?;
    ensure!(
        std::fs::read_to_string(format!("/proc/{}/maps", held.child.id()))?.contains(&module),
        "held workload lost its provider mapping"
    );
    ensure!(
        std::fs::read_to_string(&held_out)? == held_ledger,
        "held ledger added calls after DONE"
    );

    let counts = |text: &str| {
        let mut counts = std::collections::BTreeMap::new();
        for line in text.lines().filter(|line| line.starts_with("LEDGER ")) {
            let fields: std::collections::BTreeMap<_, _> = line
                .split_whitespace()
                .filter_map(|field| field.split_once('='))
                .collect();
            assert_eq!(fields["bad"], "0", "ledger API call failed: {line}");
            let key = format!("{} {} {}", fields["fn"], fields["mech"], fields["phase"]);
            *counts.entry(key).or_insert(0u64) += fields["n"].parse::<u64>().unwrap();
        }
        counts
    };
    let held_counts = counts(&held_ledger);
    assert_eq!(
        held_counts
            .iter()
            .filter(|(key, _)| key.ends_with(" main"))
            .map(|(_, count)| count)
            .sum::<u64>(),
        20,
        "two iterations must retain ten calls each"
    );
    assert_eq!(held_counts, counts(&std::fs::read_to_string(&control_out)?));
    let held_pid = held.child.id();
    drop(held);
    // SAFETY: the workload was our child; Drop must have terminated and
    // reaped it, leaving no waitable child at its former PID.
    assert_eq!(
        unsafe { libc::waitpid(held_pid as i32, std::ptr::null_mut(), libc::WNOHANG) },
        -1
    );
    assert_eq!(
        std::io::Error::last_os_error().raw_os_error(),
        Some(libc::ECHILD)
    );
    Ok(())
}

#[test]
fn headline_workload_reports_early_exit_status_and_private_diagnostics() -> Result<()> {
    use std::os::unix::fs::PermissionsExt as _;

    let module = softhsm_path()?;
    let workload = E2eWorkload::build(&module)?;
    let missing = workload.path("missing-provider.so");
    let gate = workload.path("failure.gate");
    let mut target = workload.spawn(
        &workload.path("failure.out"),
        missing.to_str().context("missing provider path")?,
        &gate,
        2,
        0,
        0,
        E2eLifetime::HoldAfterWork,
        false,
    )?;
    target.wait_for("READY ", Duration::from_secs(30))?;
    std::fs::write(&gate, b"open\n")?;
    let error = target
        .wait_for("LEDGER ", Duration::from_secs(30))
        .expect_err("a missing provider must exit before any calls")
        .to_string();
    assert!(error.contains("exit status: 1"), "{error}");
    assert!(error.contains("status=fail"), "{error}");
    assert!(error.contains("stderr tail=Ok(["), "{error}");
    assert!(error.contains("realpath of a module failed"), "{error}");
    for path in [&target.out, &target.stderr] {
        assert_eq!(std::fs::metadata(path)?.permissions().mode() & 0o777, 0o600);
    }
    Ok(())
}

/// A manifest resolving exactly the ledger `mech` functions against
/// the live provider file (offsets read from the ELF, identity and
/// provenance from the held object), shaped like the discover output.
fn mech_manifest(workload: &E2eWorkload, module: &str) -> Result<PathBuf> {
    live_manifest(workload, module, MECH_FUNCTIONS, "mech-live.json")
}

/// A manifest resolving exactly `names` against the live provider
/// file (offsets read from the ELF, identity and provenance from
/// the held object), shaped like the discover output.
fn live_manifest(
    workload: &E2eWorkload,
    module: &str,
    names: &[&str],
    filename: &str,
) -> Result<PathBuf> {
    use p11scope_manifest::identity::{inspect_file, mapping_file_key};
    use scopekit_heldfile::open_object;
    use p11scope_manifest::manifest::*;
    let path = Path::new(module);
    let file = open_object(path).map_err(anyhow::Error::msg)?;
    let inspected = inspect_file(&file).map_err(anyhow::Error::msg)?;
    let mapping = mapping_file_key(&file).map_err(anyhow::Error::msg)?;
    let elf = std::fs::File::open(path)?;
    let snapshot = scopekit_elf::ElfSnapshot::read(&elf).map_err(anyhow::Error::msg)?;
    let mut offsets = std::collections::BTreeMap::new();
    for name in names {
        let fact = snapshot
            .defined_symbol(name)
            .map_err(anyhow::Error::msg)?
            .with_context(|| format!("SoftHSM2 exports no {name}"))?;
        offsets.insert(name.to_string(), fact.file_offset);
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
                let resolution = match offsets.get(field.name) {
                    Some(offset) => Resolution::Resolved {
                        object: 0,
                        file_offset: *offset,
                    },
                    None => Resolution::NullPointer,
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
        "the {filename} manifest is well-formed"
    );
    let manifest_path = workload.path(filename);
    std::fs::write(&manifest_path, serde_json::to_vec(&manifest)?)?;
    Ok(manifest_path)
}

/// Man1 ledger workload: paced calls spanning the capture. The
/// 100k-iteration full-speed burst (~40k calls/s) flooded the ring on
/// every run and left the debug joint-finish settle no margin under
/// the 13 s backstop (2/20 trips on the fedora host class; the v0.7.2
/// scale cells document the same burst flooding the ring with 350k+
/// lost). Paced work (~2k calls/s) stays drain-sustainable while
/// keeping the cell's coverage (S1 edges over a live workload); the
/// settle bound, the observer duration and every other timeout stay
/// exactly as they were. The const guards below pin the shape.
const MAN1_LEDGER_ITERS: u32 = 40_000;
const MAN1_LEDGER_SLEEP_US: u64 = 5_000;
const MAN1_LEDGER_DELAY_MS: u64 = 2_000;
/// Minimum paced window: the 25 s capture plus gate/attach skew with
/// margin. The workload is killed at observer stop, so a longer
/// window only means calls stay in flight whenever the binding forms.
const MAN1_MIN_SPAN_SECS: u64 = 60;

// The paced shape is load-bearing (the unpaced burst is the man1
// settle-bound flake), so it is pinned at compile time: paced (never
// a full-speed burst), spanning the capture window, and
// drain-sustainable (10 calls per iteration at >=2ms pacing stays at
// or below 5k calls/s, far under the ~40k/s burst that flooded the
// ring). An unpaced burst fails these guards.
const _: () = assert!(
    MAN1_LEDGER_SLEEP_US > 0,
    "the man1 ledger is paced, never a full-speed burst"
);
const _: () = assert!(
    MAN1_LEDGER_ITERS as u64 * MAN1_LEDGER_SLEEP_US >= MAN1_MIN_SPAN_SECS * 1_000_000,
    "paced work spans the capture window"
);
const _: () = assert!(
    MAN1_LEDGER_SLEEP_US >= 2_000,
    "paced rate stays drain-sustainable"
);

/// The v0.5.0 headline command end to end: `inventory --system
/// --manifest` over a live SoftHSM2 ledger workload exits 0 with
/// populated S1 edges (mechanisms and API results) or named
/// route-loss gaps (R-51); a run with neither fails as a silent
/// drop. The workload dlopens after the gate opens, strictly
/// post-attach: the cell opens the gate once the observer's pass 0
/// publishes (the native attach settled in its apply step). Needs an
/// observer binary via `P11SCOPE_E2E_OBSERVER` (the guest driver
/// stages one) or a `p11scope` sibling of this test binary. Prints
/// MAN1_E2E lines. Root BPF lane, serial, about a minute.
#[test]
#[ignore = "privileged: inventory --system --manifest end to end with a SoftHSM workload exits 0 with a populated S1 edge for that workload"]
fn privileged_inventory_system_manifest_e2e_softhsm_edges_lp64() -> Result<()> {
    let module = softhsm_path()?;
    let observer = observer_binary()?;
    let workload = E2eWorkload::build(&module)?;
    let outcome = man1_e2e_inner(&workload, &module, &observer);
    keep_workload_on_failure(workload, outcome, "MAN1_E2E")
}

/// Assert the live man1 workload child was spawned paced: its
/// /proc cmdline must carry `--iters <MAN1_LEDGER_ITERS>` and
/// `--sleep-us <MAN1_LEDGER_SLEEP_US>` exactly once each. Shared by
/// the cheap pin test and the privileged cell itself, so a call-site
/// mutant that bypasses `spawn_man1` fails the cell at runtime, not
/// just the pin.
fn assert_man1_pacing_cmdline(target: &mut E2eProcess) -> Result<()> {
    target.ensure_alive("while its cmdline is read")?;
    let cmdline = std::fs::read(format!("/proc/{}/cmdline", target.child.id()))?;
    let args: Vec<String> = cmdline
        .split(|byte| *byte == 0)
        .filter(|arg| !arg.is_empty())
        .map(|arg| String::from_utf8_lossy(arg).into_owned())
        .collect();
    for (flag, want) in [
        ("--iters", MAN1_LEDGER_ITERS.to_string()),
        ("--sleep-us", MAN1_LEDGER_SLEEP_US.to_string()),
    ] {
        let position = args
            .iter()
            .position(|arg| arg == flag)
            .with_context(|| format!("the spawned man1 ledger carries {flag}"))?;
        ensure!(
            args.get(position + 1).is_some_and(|value| *value == want),
            "the spawned {flag} is {want}, got {:?}",
            args.get(position + 1)
        );
        ensure!(
            args.iter().filter(|arg| *arg == flag).count() == 1,
            "the spawned ledger carries {flag} exactly once: {args:?}"
        );
    }
    ensure!(
        MAN1_LEDGER_SLEEP_US > 0,
        "the pinned man1 pacing is never a full-speed burst"
    );
    Ok(())
}

#[test]
fn man1_spawner_cmdline_carries_the_configured_pacing() -> Result<()> {
    // Killing test for the paced shape: the spawner once took
    // `sleep_us` but never passed it on (cf. the scale NB2 twin), so
    // the ledger ran unpaced while the constant guards above still
    // passed. It spawns through the same `spawn_man1` helper the cell
    // uses and runs the same shared checker the cell runs, so a
    // pacing mutant in the helper fails here.
    let module = softhsm_path()?;
    let workload = E2eWorkload::build(&module)?;
    let out = workload.path("man1-pace-pin.out");
    let gate = workload.path("man1-pace-pin.gate");
    let mut target = workload.spawn_man1(&out, &module, &gate)?;
    target.wait_for("READY ", Duration::from_secs(30))?;
    assert_man1_pacing_cmdline(&mut target)
}

#[test]
fn man1_pacing_checker_refuses_an_unpaced_child() -> Result<()> {
    // Negative control for the shared checker: an unpaced child
    // (the configured iters but `sleep_us 0`, the shape a call-site
    // mutant would produce) must fail the exact check the cell runs.
    // The gate never opens, so the child waits and its cmdline stays
    // put; the iters match so the refusal names `--sleep-us`.
    let module = softhsm_path()?;
    let workload = E2eWorkload::build(&module)?;
    let out = workload.path("man1-pace-neg.out");
    let gate = workload.path("man1-pace-neg.gate");
    let mut target = workload.spawn(
        &out,
        &module,
        &gate,
        MAN1_LEDGER_ITERS,
        MAN1_LEDGER_DELAY_MS,
        0,
        E2eLifetime::HoldAfterWork,
        false,
    )?;
    target.wait_for("READY ", Duration::from_secs(30))?;
    let error = assert_man1_pacing_cmdline(&mut target)
        .expect_err("an unpaced child must fail the pacing check");
    assert!(
        format!("{error:#}").contains("--sleep-us"),
        "the refusal names the unpaced flag: {error:#}"
    );
    Ok(())
}
