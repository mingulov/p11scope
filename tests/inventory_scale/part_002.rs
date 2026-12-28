
/// Breadth/churn always check their mapping ledgers. Eligible hosts retain
/// the live Auto path; other hosts first prove the exact early refusal, then
/// run the explicit offline path rather than treating refusal as a snapshot.
fn system_capture_args() -> Vec<&'static str> {
    if let Some(reason) = multi_host::refusal() {
        let output = Command::new(env!("CARGO_BIN_EXE_p11scope"))
            .args(["inventory", "--system", "--capture", "native", "--json"])
            .stdin(Stdio::null())
            .output()
            .unwrap();
        assert_eq!(output.status.code(), Some(1));
        assert!(output.stdout.is_empty());
        assert_eq!(
            String::from_utf8(output.stderr).unwrap(),
            format!("p11scope: inventory --system: {reason}\n")
        );
        vec!["--capture", "scan", "--identity-backend", "userspace"]
    } else {
        vec!["--capture", "auto"]
    }
}

/// Stated peak-RSS bound for every observer run below. Real runs peak
/// near ~40 MiB; the bound leaves headroom for machine variance while
/// still catching runaway growth.
const OBSERVER_RSS_BOUND_BYTES: u64 = 256 << 20;

fn serial_guard() -> MutexGuard<'static, ()> {
    static GUARD: OnceLock<Mutex<()>> = OnceLock::new();
    GUARD
        .get_or_init(|| Mutex::new(()))
        .lock()
        .unwrap_or_else(PoisonError::into_inner)
}

fn tmp(name: &str) -> PathBuf {
    let d = PathBuf::from(env!("CARGO_TARGET_TMPDIR")).join(name);
    let _ = std::fs::remove_dir_all(&d);
    std::fs::create_dir_all(&d).unwrap();
    d
}

fn gcc(dir: &Path, out: &str, source: &Path, args: &[&str], libs: &[&str]) -> PathBuf {
    let bin = dir.join(out);
    let mut cmd = Command::new("gcc");
    cmd.args(args).arg("-o").arg(&bin).arg(source).args(libs);
    assert!(
        cmd.status().unwrap().success(),
        "gcc failed for {out}: {cmd:?}"
    );
    bin
}

fn fixture_source(rel: &str) -> PathBuf {
    Path::new(env!("CARGO_MANIFEST_DIR"))
        .join("tests/fixtures")
        .join(rel)
}

fn matrix_source() -> PathBuf {
    Path::new(env!("CARGO_MANIFEST_DIR")).join("crates/discover/tests/fixture/version_matrix.c")
}

/// One real legacy68 table with exact own-export evidence for every retained
/// target. Sparse tails contain observedNULLs, not aliases or guessed fields.
fn capacity_provider(dir: &Path, name: &str, unique: usize) -> PathBuf {
    assert!((1..=68).contains(&unique));
    let mut source = String::from(
        "typedef unsigned long CK_RV;\n\
         typedef struct { unsigned char version[2]; void *functions[68]; } Table;\n\
         CK_RV C_GetFunctionList(void **out);\n",
    );
    let mut slots = vec!["0".to_string(); 68];
    slots[3] = "(void *)C_GetFunctionList".into();
    for ordinal in (0..68).filter(|ordinal| *ordinal != 3).take(unique - 1) {
        let function = pkcs11_module::function_name(ordinal).unwrap();
        source.push_str(&format!("CK_RV {function}(void) {{ return 0; }}\n"));
        slots[ordinal] = format!("(void *){function}");
    }
    source.push_str(&format!(
        "static Table table = {{{{2,40}}, {{{}}}}};\n\
         CK_RV C_GetFunctionList(void **out) {{ if (!out) return 7; *out = &table; return 0; }}\n",
        slots.join(","),
    ));
    let path = dir.join(format!("{name}.c"));
    std::fs::write(&path, source).unwrap();
    gcc(
        dir,
        &format!("{name}.so"),
        &path,
        &["-shared", "-fPIC"],
        &[],
    )
}

/// Kills owned fixture pids on drop, so a failed assert cannot leak
/// sleepers.
struct FixtureGuard {
    pids: Vec<u32>,
}

impl FixtureGuard {
    fn pid_is_gone(pid: u32) -> bool {
        std::fs::metadata(format!("/proc/{pid}")).is_err()
    }
}

impl Drop for FixtureGuard {
    fn drop(&mut self) {
        for &pid in &self.pids {
            unsafe {
                libc::kill(pid as i32, libc::SIGTERM);
            }
        }
        let deadline = Instant::now() + Duration::from_secs(10);
        for &pid in &self.pids {
            while !Self::pid_is_gone(pid) && Instant::now() < deadline {
                std::thread::sleep(Duration::from_millis(50));
            }
        }
    }
}

fn ready_pid(ready_file: &Path) -> u32 {
    std::fs::read_to_string(ready_file)
        .unwrap()
        .split_whitespace()
        .nth(1)
        .unwrap()
        .parse()
        .unwrap()
}

/// Spawn a helper (which execs the observer, preserving its pid) while
/// sampling the observer's peak RSS from `/proc/<pid>/status`. `VmHWM`
/// is kernel-tracked peak, so the max over 5ms samples is the run's
/// peak; the helper shell before the exec is smaller and never wins.
///
/// Observer stderr goes to a FILE, never a pipe: a multi-pass
/// `--system` run emits hundreds of kilobytes of progress, which
/// deadlocks a 64 KiB pipe nobody drains mid-run.
fn spawn_with_peak(cmd: &mut Command, stderr_log: &Path) -> (std::process::Output, u64) {
    spawn_with_peak_pumping(cmd, stderr_log, &mut || false)
}

/// Default for `P11SCOPE_TEST_TIME_SCALE`, matching the contract suite.
const DEFAULT_TEST_TIME_SCALE: f64 = 5.0;

/// A SLACK hang-guard bound in whole seconds: `base` scaled by
/// `P11SCOPE_TEST_TIME_SCALE`. Use only where expiry can mean nothing but
/// failure: the churn run stops on progress, so a healthy run never waits
/// this out and only a stalled host approaches it.
fn slack_secs(base: u64) -> u64 {
    let scale = match std::env::var("P11SCOPE_TEST_TIME_SCALE") {
        Ok(raw) if !raw.trim().is_empty() => raw.trim().parse::<f64>().unwrap_or(f64::NAN),
        _ => DEFAULT_TEST_TIME_SCALE,
    };
    assert!(
        scale.is_finite() && scale >= 1.0,
        "P11SCOPE_TEST_TIME_SCALE must be a finite number >= 1"
    );
    #[allow(clippy::cast_possible_truncation, clippy::cast_sign_loss)]
    let scaled = (base as f64 * scale).ceil() as u64;
    scaled
}

/// `spawn_with_peak` with a hook the churn test uses to tail the
/// observer's event log while it runs. The hook must be infallible and
/// cheap: it runs every 5 ms until the child exits. It returns true once
/// the run has reached the progress the test needs; the child then gets
/// exactly one SIGTERM (its graceful stop path still writes every sink)
/// and the loop keeps pumping and draining until it exits.
fn spawn_with_peak_pumping(
    cmd: &mut Command,
    stderr_log: &Path,
    pump: &mut dyn FnMut() -> bool,
) -> (std::process::Output, u64) {
    cmd.stderr(std::fs::File::create(stderr_log).unwrap());
    cmd.die_with_parent();
    let mut child = cmd.spawn().unwrap();
    let pid = child.id();
    // Drain stdout while the child runs: the final report can exceed the
    // 64 KiB pipe (an unaimed --system run names every unselected process),
    // and the observer's writer watchdog fails the run when nobody reads.
    let stdout = child
        .stdout
        .take()
        .expect("spawn_with_peak callers pipe stdout");
    let drain = std::thread::spawn(move || {
        use std::io::Read as _;
        let mut stdout = stdout;
        let mut bytes = Vec::new();
        stdout
            .read_to_end(&mut bytes)
            .expect("drain observer stdout");
        bytes
    });
    let mut peak = 0u64;
    // Latched: the observer ends its run on the first signal and exits at
    // once on a second one, so progress may request the stop any number of
    // times but the signal goes out exactly once. The pid cannot be reused
    // here: the child is our live unreaped descendant until the wait below.
    let mut stop_signalled = false;
    loop {
        if let Ok(status) = std::fs::read_to_string(format!("/proc/{pid}/status")) {
            for line in status.lines() {
                if let Some(rest) = line.strip_prefix("VmHWM:")
                    && let Some(kb) = rest
                        .split_whitespace()
                        .next()
                        .and_then(|n| n.parse::<u64>().ok())
                {
                    peak = peak.max(kb * 1024);
                }
            }
        }
        if pump() && !stop_signalled {
            stop_signalled = true;
            // SAFETY: signalling our live child, whose pid stays ours until
            // reaped; SIGTERM runs its graceful stop path, which still
            // writes the report and event sinks.
            unsafe {
                libc::kill(pid as i32, libc::SIGTERM);
            }
        }
        match child.try_wait().unwrap() {
            Some(_) => break,
            None => std::thread::sleep(Duration::from_millis(5)),
        }
    }
    let mut output = child.wait_with_output().unwrap();
    output.stdout = drain.join().expect("stdout drain thread");
    (output, peak)
}

/// Terminal settlement at command level: the full structural check
/// plus suppression consistency. The exact suppressed COUNT depends on
/// live machine state (unreadable pids per pass × passes), so the
/// in-crate retention test pins exactness (476) while command level
/// pins structure, budget-row agreement, and cap engagement. The in-run
/// cap is 8192 (`DEFAULT_MAX_GAPS`); stop-time disclosures may add up to
/// 64 headroom rows (`TERMINAL_GAP_RESERVE`), so an engaged cap reads
/// 8192..=8256.
fn assert_settled_consistent(doc: &Value) {
    let suppressed = doc["gaps_suppressed"].as_u64().unwrap();
    assert_settled(doc, suppressed);
    assert_eq!(
        doc["budgets"]["retained_history"]["suppressed"]
            .as_u64()
            .unwrap(),
        suppressed,
        "budget row agrees with the top-level counter"
    );
    if suppressed > 0 {
        let len = doc["gaps"].as_array().unwrap().len();
        assert!(
            (8192..=8256).contains(&len),
            "suppression means the 8192 in-run retention cap engaged; stop-time headroom allows up to 8256 rows, got {len}"
        );
    }
}

#[test]
fn invalid_inventory_endpoint_budget_precedes_every_sink() {
    let _guard = serial_guard();
    let dir = tmp("inventory-invalid-endpoint-budget");
    let report = dir.join("report.json");
    let events = dir.join("events.jsonl");
    let diagnostics = dir.join("diagnostics");
    let output = Command::new(env!("CARGO_BIN_EXE_p11scope"))
        .args(["inventory", "--system", "--max-endpoints", "131073"])
        .arg("-o")
        .arg(&report)
        .arg("--event-log")
        .arg(&events)
        .arg("--diagnostics")
        .arg(&diagnostics)
        .output()
        .unwrap();
    assert_eq!(output.status.code(), Some(2));
    let stderr = String::from_utf8(output.stderr).unwrap();
    assert!(
        stderr.contains("--max-endpoints") && stderr.contains("1-131072"),
        "a policy error names the selected endpoint range: {stderr}"
    );
    assert!(output.stdout.is_empty());
    assert!(
        !report.exists(),
        "invalid selection must not create a report"
    );
    assert!(
        !events.exists(),
        "invalid selection must not create an event log"
    );
    assert!(
        !diagnostics.exists(),
        "invalid selection must not create diagnostic output"
    );
}

/// Independently enumerate the owned fixture's published canonical table. The
/// observer never executes this code: this is the test application calling
/// its own provider, then translating its function addresses through its
/// own executable mappings. No attach plan or observer result supplies the
/// population count.
fn fixture_endpoint_offsets(provider: &Path) -> BTreeSet<u64> {
    #[repr(C)]
    struct Table {
        version: [u8; 2],
        functions: [*mut libc::c_void; 68],
    }
    struct Library(*mut libc::c_void);
    impl Drop for Library {
        fn drop(&mut self) {
            assert_eq!(unsafe { libc::dlclose(self.0) }, 0);
        }
    }

    let path = std::ffi::CString::new(provider.as_os_str().as_encoded_bytes()).unwrap();
    let handle = unsafe { libc::dlopen(path.as_ptr(), libc::RTLD_NOW | libc::RTLD_LOCAL) };
    assert!(
        !handle.is_null(),
        "load owned fixture {}",
        provider.display()
    );
    let library = Library(handle);
    let symbol = unsafe { libc::dlsym(library.0, c"C_GetFunctionList".as_ptr()) };
    assert!(!symbol.is_null());
    let get_list: unsafe extern "C" fn(*mut *mut Table) -> libc::c_ulong =
        unsafe { std::mem::transmute(symbol) };
    let mut table = std::ptr::null_mut();
    assert_eq!(unsafe { get_list(&mut table) }, 0);
    let table = unsafe { table.as_ref() }.unwrap();
    let maps = std::fs::read_to_string("/proc/self/maps").unwrap();
    table
        .functions
        .iter()
        .filter(|function| !function.is_null())
        .map(|function| {
            let address = *function as u64;
            maps.lines()
                .find_map(|line| {
                    let fields: Vec<_> = line.split_whitespace().collect();
                    let (start, end) = fields[0].split_once('-').unwrap();
                    let start = u64::from_str_radix(start, 16).unwrap();
                    let end = u64::from_str_radix(end, 16).unwrap();
                    (start <= address && address < end).then(|| {
                        assert!(fields[1].contains('x'), "fixture target must be executable");
                        assert_eq!(fields[5], provider.to_str().unwrap());
                        u64::from_str_radix(fields[2], 16).unwrap() + address - start
                    })
                })
                .expect("each published fixture endpoint has a file-backed executable mapping")
        })
        .collect()
}

/// Pin the fixture through the same held-FD mapping helper as the public
/// qualification runners. Btrfs's fstat device is a different identity domain.
fn fixture_mapped_key(provider: &Path) -> (u64, u64, u64) {
    let output = Command::new("python3")
        .arg("-I")
        .arg(Path::new(env!("CARGO_MANIFEST_DIR")).join("scripts/mapped-provider-pin.py"))
        .arg(provider)
        .output()
        .unwrap();
    assert!(output.status.success(), "held provider pin: {:?}", output);
    let pin: Value = serde_json::from_slice(&output.stdout).unwrap();
    (
        pin["dev"][0].as_u64().unwrap(),
        pin["dev"][1].as_u64().unwrap(),
        pin["ino"].as_u64().unwrap(),
    )
}

#[test]
fn inventory_capacity_public_exact_discoverable_boundaries() {
    let _guard = serial_guard();
    let dir = tmp("inventory-exact-capacity-boundaries");
    let driver = gcc(
        &dir,
        "driver",
        &fixture_source("catalog-driver.c"),
        &["-O2", "-Wall", "-Wextra", "-Werror"],
        &["-ldl"],
    );
    let full = capacity_provider(&dir, "full", 68);
    let full_offsets = fixture_endpoint_offsets(&full);
    assert_eq!(
        full_offsets.len(),
        68,
        "one canonical table; unused interface exports are absent"
    );
    for demand in [4097, 6531, 8192] {
        let population = dir.join(demand.to_string());
        std::fs::create_dir(&population).unwrap();
        let count = demand / full_offsets.len();
        let remainder = demand % full_offsets.len();
        let tail = capacity_provider(&population, "tail", remainder);
        let tail_offsets = fixture_endpoint_offsets(&tail);
        assert_eq!(tail_offsets.len(), remainder, "independent physical tail");
        let mut providers = Vec::new();
        let mut union = BTreeSet::new();
        let mut identities = BTreeSet::new();
        for index in 0..=count {
            let provider = population.join(format!("provider-{index:03}.so"));
            let (template, offsets) = if index == count {
                (&tail, &tail_offsets)
            } else {
                (&full, &full_offsets)
            };
            std::fs::copy(template, &provider).unwrap();
            let identity = fixture_mapped_key(&provider);
            assert!(
                identities.insert(identity),
                "each copy has a distinct mapped inode"
            );
            for offset in offsets {
                union.insert((identity, *offset));
            }
            providers.push(provider);
        }
        assert_eq!(
            union.len(),
            demand,
            "deduplicated mapped object/offset union before observer execution"
        );
        let alias = population.join("hardlink-alias.so");
        std::fs::hard_link(&providers[0], &alias).unwrap();
        assert_eq!(
            fixture_mapped_key(&alias),
            fixture_mapped_key(&providers[0])
        );
        let mut loaded = providers.clone();
        loaded.push(alias);
        let ready = population.join("ready");
        let output_path = population.join("inventory.json");
        let stderr = population.join("inventory.stderr");
        let mut command = Command::new("sh");
        command
            .arg(fixture_source("inventory-scale-observe.sh"))
            .args([
                "--system",
                "--json",
                "--capture",
                "scan",
                "--identity-backend",
                "userspace",
                "--max-scan-pids",
                "64",
                "--max-endpoints",
                "8192",
            ]);
        for provider in &loaded {
            command.arg("--module").arg(provider);
        }
        command
            .env("INV_DRIVER", &driver)
            .env("INV_COUNT", "1")
            .env(
                "INV_PROVIDERS",
                loaded
                    .iter()
                    .map(|path| path.to_str().unwrap())
                    .collect::<Vec<_>>()
                    .join(" "),
            )
            .env("INV_READY", &ready)
            .env("INV_OUT", &output_path)
            .env("P11SCOPE_BIN", env!("CARGO_BIN_EXE_p11scope"))
            .stdin(Stdio::null())
            .stdout(Stdio::piped());
        let (output, peak) = spawn_with_peak(&mut command, &stderr);
        let _fixture = FixtureGuard {
            pids: vec![ready_pid(&ready.join("S001.ready"))],
        };
        assert!(
            output.status.success(),
            "boundary{demand}: {}",
            std::fs::read_to_string(&stderr).unwrap()
        );
        assert!(
            peak < OBSERVER_RSS_BOUND_BYTES,
            "boundary{demand}: peak RSS{peak}"
        );
        let document: Value =
            serde_json::from_slice(&std::fs::read(&output_path).unwrap()).unwrap();
        assert_eq!(document["budgets"]["inventory_endpoints"]["limit"], 8192);
        assert_eq!(
            document["budgets"]["inventory_endpoints"]["occupied"],
            demand
        );
        assert_eq!(document["budgets"]["inventory_endpoints"]["refused"], 0);
        assert_eq!(
            document["modules"].as_array().unwrap().len(),
            providers.len(),
            "hardlink alias does not add a physical module"
        );
        for provider in &providers {
            let identity = fixture_mapped_key(provider);
            let module = document["modules"]
                .as_array()
                .unwrap()
                .iter()
                .find(|module| {
                    module["identity"]["device"]["major"].as_u64() == Some(identity.0)
                        && module["identity"]["device"]["minor"].as_u64() == Some(identity.1)
                        && module["identity"]["inode"].as_u64() == Some(identity.2)
                })
                .expect("each independently pinned provider is retained");
            assert!(
                module["paths"]
                    .as_array()
                    .unwrap()
                    .iter()
                    .any(|path| path.as_str() == provider.to_str())
            );
            assert_eq!(module["admission"]["state"], "admitted");
            assert_eq!(
                module["admission"]["endpoints"],
                if provider == providers.last().unwrap() {
                    remainder
                } else {
                    full_offsets.len()
                }
            );
        }
    }
}

#[test]
fn inventory_capacity_default_admits_and_override_admits() {
    let _guard = serial_guard();
    let dir = tmp("inventory-selected-endpoint-capacity");
    let driver = gcc(
        &dir,
        "driver",
        &fixture_source("catalog-driver.c"),
        &["-O2", "-Wall", "-Wextra", "-Werror"],
        &["-ldl"],
    );
    // Keep the exact4140 demand using getter-proven legacy storage, with
    // independently corroborated targets instead of a label-sized legacy read.
    let template = capacity_provider(&dir, "template", 68);
    let tail = capacity_provider(&dir, "tail", 60);
    let offsets = fixture_endpoint_offsets(&template);
    let tail_offsets = fixture_endpoint_offsets(&tail);
    assert_eq!(
        offsets.len(),
        68,
        "distinct published physical function offsets"
    );
    assert_eq!(tail_offsets.len(), 60);
    let mut providers = Vec::new();
    let mut physical_union = BTreeSet::new();
    for index in 0..=60 {
        let provider = dir.join(format!("capacity-{index:02}.so"));
        let (source, own_offsets) = if index == 60 {
            (&tail, &tail_offsets)
        } else {
            (&template, &offsets)
        };
        std::fs::copy(source, &provider).unwrap();
        let metadata = std::fs::metadata(&provider).unwrap();
        for offset in own_offsets {
            physical_union.insert((metadata.dev(), metadata.ino(), *offset));
        }
        providers.push(provider);
    }
    assert_eq!(
        physical_union.len(),
        4140,
        "same bytes at distinct inodes stay distinct"
    );
    assert!(physical_union.len() > 4096);
    let provider_list = providers
        .iter()
        .map(|path| path.to_str().unwrap())
        .collect::<Vec<_>>()
        .join(" ");
    for (label, selected, dashboard) in [
        ("default", None, false),
        ("selected", Some(8192), false),
        ("dashboard", Some(8192), true),
    ] {
        let ready = dir.join(format!("ready-{label}"));
        let out = dir.join(format!("{label}.json"));
        let stderr_log = dir.join(format!("{label}.stderr"));
        let mut command = Command::new("sh");
        command
            .arg(fixture_source("inventory-scale-observe.sh"))
            .args([
                "--system",
                "--json",
                "--capture",
                "scan",
                "--identity-backend",
                "userspace",
                "--max-scan-pids",
                "64",
            ]);
        for provider in &providers {
            command.arg("--module").arg(provider);
        }
        if let Some(selected) = selected {
            command.arg("--max-endpoints").arg(selected.to_string());
        }
        if dashboard {
            command.arg("--dashboard");
        }
        command
            .env("INV_DRIVER", &driver)
            .env("INV_COUNT", "1")
            .env("INV_PROVIDERS", &provider_list)
            .env("INV_READY", &ready)
            .env("INV_OUT", &out)
            .env("P11SCOPE_BIN", env!("CARGO_BIN_EXE_p11scope"))
            .stdin(Stdio::null())
            .stdout(Stdio::piped());
        let (output, peak) = spawn_with_peak(&mut command, &stderr_log);
        let fixture = FixtureGuard {
            pids: vec![ready_pid(&ready.join("S001.ready"))],
        };
        let stderr = std::fs::read_to_string(&stderr_log).unwrap();
        assert!(
            output.status.success(),
            "{label}: {:?}: {stderr}",
            output.status
        );
        assert!(
            peak < OBSERVER_RSS_BOUND_BYTES,
            "{label}: observer peak RSS {peak}"
        );
        let document: Value = serde_json::from_slice(&std::fs::read(&out).unwrap()).unwrap();
        let budget = &document["budgets"]["inventory_endpoints"];
        assert_eq!(budget["limit"], selected.unwrap_or(32768));
        assert_eq!(document["budgets"]["endpoints"]["limit"], 1_048_576);
        {
            assert_eq!(budget["occupied"], physical_union.len());
            assert_eq!(budget["refused"], 0);
            assert_eq!(
                document["modules"].as_array().unwrap().len(),
                providers.len()
            );
            for provider in &providers {
                let matching: Vec<_> = document["modules"]
                    .as_array()
                    .unwrap()
                    .iter()
                    .filter(|module| {
                        module["paths"]
                            .as_array()
                            .unwrap()
                            .iter()
                            .any(|path| path.as_str() == provider.to_str())
                    })
                    .collect();
                assert_eq!(
                    matching.len(),
                    1,
                    "one physical module for {}",
                    provider.display()
                );
                let module = matching[0];
                assert_eq!(
                    module["identity"]["inode"],
                    std::fs::metadata(provider).unwrap().ino()
                );
                assert_eq!(module["admission"]["state"], "admitted");
                assert_eq!(
                    module["admission"]["endpoints"],
                    if provider == providers.last().unwrap() {
                        60
                    } else {
                        68
                    }
                );
            }
        }
        drop(fixture);
    }
}

/// Stderr progress stays honest: pass lines are present, and no success
/// is ever claimed — refused and partial runs read as what they are.
fn assert_stderr_honest(stderr: &str) {
    assert!(
        stderr.contains("pass 0:"),
        "progress names its passes: {stderr:?}"
    );
    assert!(
        !stderr.to_lowercase().contains("success"),
        "no success claims on stderr: {stderr:?}"
    );
}

/// The terminal gap/refusal/suppressed line is the actual honesty
/// mechanism on refused and partial runs: computed from the same snapshot
/// as the JSON document, after the terminal disclosures commit, it must name
/// exactly the gap, budget-refusal, and suppressed counts the document
/// carries. Per-pass lines are progress — cumulative when their pass
/// published — so churn after the last pass can leave them below the final
/// counts. Parses `p11scope: final: G gap(s) (R budget refusal(s), S
/// suppressed)` and pins all three against the caller's exact values.
fn assert_final_gap_line(stderr: &str, gaps: usize, refusals: usize, suppressed: u64) {
    let prefix = "p11scope: final: ";
    let line = stderr
        .lines()
        .find(|line| line.starts_with(prefix) && line.contains("budget refusal"))
        .unwrap_or_else(|| panic!("final gap/refusal/suppressed line present: {stderr:?}"));
    let rest = line.strip_prefix(prefix).unwrap();
    let (seen_gaps, rest) = rest.split_once(' ').unwrap();
    let seen_gaps: usize = seen_gaps.parse().unwrap();
    let inner = rest.split('(').nth(1).unwrap().strip_suffix(')').unwrap();
    let mut parts = inner.split(", ");
    let seen_refusals: usize = parts
        .next()
        .unwrap()
        .split_whitespace()
        .next()
        .unwrap()
        .parse()
        .unwrap();
    let seen_suppressed: u64 = parts
        .next()
        .unwrap()
        .split_whitespace()
        .next()
        .unwrap()
        .parse()
        .unwrap();
    assert_eq!(
        (seen_gaps, seen_refusals, seen_suppressed),
        (gaps, refusals, suppressed),
        "stderr gap line agrees with the document: {line:?}"
    );
}

// ---------------------------------------------------------------------------
// E2: scale through the real binary.
// ---------------------------------------------------------------------------

#[test]
fn scale_48_drivers_4_providers_through_real_binary() {
    let _guard = serial_guard();
    let dir = tmp("inventory-scale-e2");
    let ready = dir.join("ready");
    let driver = gcc(
        &dir,
        "driver",
        &fixture_source("catalog-driver.c"),
        &["-O2", "-Wall", "-Wextra", "-Werror"],
        &["-ldl"],
    );
    let matrix = matrix_source();
    let mut provs = Vec::new();
    for (index, minor) in [40, 41, 42, 43].iter().enumerate() {
        provs.push(gcc(
            &dir,
            &format!("is-p{index}.so"),
            &matrix,
            &["-shared", "-fPIC", &format!("-DLEGACY_MINOR={minor}")],
            &[],
        ));
    }
    let prov_list = provs
        .iter()
        .map(|p| p.to_string_lossy().into_owned())
        .collect::<Vec<_>>()
        .join(" ");
    let out = dir.join("out.json");
    let stderr_log = dir.join("stderr.log");
    let mut cmd = Command::new("sh");
    cmd.arg(fixture_source("inventory-scale-observe.sh"))
        .arg("--system")
        .args(["--json", "--max-scan-pids", "4096"])
        .args(system_capture_args())
        .env("INV_DRIVER", &driver)
        .env("INV_COUNT", "48")
        .env("INV_PROVIDERS", &prov_list)
        .env("INV_READY", &ready)
        .env("INV_OUT", &out)
        .env("P11SCOPE_BIN", env!("CARGO_BIN_EXE_p11scope"))
        .stdin(Stdio::null())
        .stdout(Stdio::piped());
    let (output, peak) = spawn_with_peak(&mut cmd, &stderr_log);
    let mut pids = Vec::new();
    for entry in std::fs::read_dir(&ready).unwrap() {
        let path = entry.unwrap().path();
        if path.extension().and_then(|e| e.to_str()) == Some("ready") {
            pids.push(ready_pid(&path));
        }
    }
    assert_eq!(pids.len(), 48, "every driver reported ready");
    let guard = FixtureGuard { pids: pids.clone() };
    let stderr = std::fs::read_to_string(&stderr_log).unwrap();
    assert!(
        output.status.success(),
        "scale observe failed: {:?} {stderr}",
        output.status,
    );
    assert!(output.stdout.is_empty());
    assert_stderr_honest(&stderr);
    assert!(
        peak < OBSERVER_RSS_BOUND_BYTES,
        "observer peak RSS {peak} stays within {OBSERVER_RSS_BOUND_BYTES}"
    );
    let body = std::fs::read_to_string(&out).unwrap();
    let doc: Value = serde_json::from_str(&body).unwrap();
    assert_eq!(doc["schema"], "p11scope/inventory/v1");
    assert_eq!(doc["scope"], "system");
    // Ledger agreement at command level: 48 owned callers, 4 owned
    // modules, exactly the 192 owned edges — every one mapped.
    assert_subset_ledger(
        &doc,
        &pids,
        &["is-p0.so", "is-p1.so", "is-p2.so", "is-p3.so"],
        192,
    );
    assert_settled_consistent(&doc);
    drop(guard);
}

// ---------------------------------------------------------------------------
// E2: churn through the real binary.
// ---------------------------------------------------------------------------

/// A ready file still being written parses to nothing; the churn pump
/// retries on its next tick instead of panicking on a torn read.
fn try_ready_pid(ready_file: &Path) -> Option<u32> {
    std::fs::read_to_string(ready_file)
        .ok()?
        .split_whitespace()
        .nth(1)?
        .parse()
        .ok()
}

/// True while `pid` still names our fixture driver (never signal a
/// stranger on a reused pid).
fn pid_is_driver(pid: u32, driver_exe: &str) -> bool {
    std::fs::read_link(format!("/proc/{pid}/exe"))
        .is_ok_and(|exe| exe.to_string_lossy() == *driver_exe)
}

/// Scratch dir outside the worktree for product-opened outputs: the
/// product's output trust policy refuses group-writable ancestors (like
/// this repo's checkout parent), which the target-tmp dir inherits.
/// `TMPDIR` on lanes and CI runners, sticky `/tmp` elsewhere.
fn trusted_scratch(name: &str) -> PathBuf {
    let dir = std::env::temp_dir().join(format!("{name}-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&dir);
    std::fs::create_dir_all(&dir).unwrap();
    dir
}

/// True when a pending-coverage gap reason names `pid` in its bounded
/// `(pids N, M, ...)` list. Exact token match, never substring: pid 12
/// must not match 123, and a truncated `and N more` tail names nobody.
const UNREAD_PROGRAMS: &str = "programs not read, calls may be missing";

fn gap_reason_names_pid(reason: &str, pid: u32) -> bool {
    let want = pid.to_string();
    let Some(list) = reason.split("(pids ").nth(1) else {
        return false;
    };
    let list = list.split(')').next().unwrap_or("");
    list.split(", ").any(|token| {
        let token = token.strip_prefix("and ").unwrap_or(token);
        !token.contains(' ') && token == want
    })
}

/// Per-request signal outcomes for twins: the `fail_pid` request, when
/// set, returns the kernel's `-1/ESRCH` for an unallocatable pid via a
/// non-delivering `kill(pid, 0)` probe; every other request is a
/// non-delivering `kill(pid, 0)` probe returning 0 while the fixture
/// lives. Twins run the live branch (`signal_outcome: None`) over owned
/// fixtures passing the real executable checks, so both shimmed requests
/// execute and combine exactly like live `SIGTERM` requests. No signal
/// is delivered.
#[derive(Clone, Copy)]
struct SignalShim {
    fail_pid: Option<u32>,
}

/// A pid the kernel can never allocate: positive and above Linux's
/// supported pid range (`PID_MAX_LIMIT` is 2^22), so a signal-0 probe
/// always fails with `-1/ESRCH` and never delivers, even when other
/// tests recycle numeric pids around the request tick.
const UNALLOCATABLE_PROBE_PID: libc::pid_t = i32::MAX;
