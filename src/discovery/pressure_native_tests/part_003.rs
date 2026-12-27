
/// Retained provider-bearing children in the live256 population.
const RETAINED_CHILDREN: usize = 255;
/// Burst size per publication surface in unprivileged cells: small for
/// speed, still a nonempty honest ledger per child.
const UNPRIVILEGED_REPEAT: usize = 5;
/// Burst size in privileged cells: enough independent calls to prove
/// useful service without stretching the privileged lane.
const LIVE_REPEAT: usize = 25;
/// Post-admission burst size in privileged cells (old/new calls).
const LIVE_REPEAT2: usize = 5;
/// Hang guard for a full 257-child spawn wave plus gate protocol.
const POPULATION_DEADLINE: Duration = Duration::from_secs(180);
/// Hang guard for the live waits other than the settle loop.
const SETTLE_DEADLINE: Duration = Duration::from_secs(120);
/// When the live settle loop gives up. A slow host that still moves keeps
/// waiting: the bounded passes of a large burst take minutes there.
const LIVE_SETTLE_LIMITS: SettleLimits = SettleLimits {
    stall: Duration::from_secs(60),
    hard_end: Duration::from_secs(600),
};

fn manifest_dir() -> PathBuf {
    PathBuf::from(env!("CARGO_MANIFEST_DIR"))
}

/// Compiled pressure-live fixtures plus their work directory. The
/// providers mirror `check.sh`: the same version-matrix source with all
/// three publication surfaces, as two distinct files.
struct FixtureBuild {
    dir: tempfile::TempDir,
    early: PathBuf,
    late: PathBuf,
    driver: PathBuf,
    head: PathBuf,
}

fn compile(output: &Path, args: &[&str], source: &Path) {
    let status = Command::new("gcc")
        .args(args)
        .arg("-o")
        .arg(output)
        .arg(source)
        .status()
        .unwrap_or_else(|error| panic!("gcc {} failed to spawn: {error}", output.display()));
    assert!(status.success(), "gcc {} exited {status}", output.display());
}

impl FixtureBuild {
    fn compile_all(tag: &str) -> Self {
        assert!(gcc_available(), "gcc must be installed for {tag}");
        let dir = tempfile::Builder::new()
            .prefix(&format!("t8-live256-{tag}-"))
            .tempdir()
            .expect("disk-backed TMPDIR must accept the fixture dir");
        let matrix = manifest_dir().join("crates/discover/tests/fixture/version_matrix.c");
        let early = dir.path().join("early.so");
        compile(
            &early,
            &["-shared", "-fPIC", "-DMATRIX_INTERFACES=1"],
            &matrix,
        );
        let late = dir.path().join("late.so");
        std::fs::copy(&early, &late).expect("late provider is a byte copy, never a hardlink");
        assert_ne!(
            std::fs::metadata(&early).unwrap().ino(),
            std::fs::metadata(&late).unwrap().ino(),
            "early and late providers must be distinct physical files"
        );
        assert_eq!(
            sha256_file(&early),
            sha256_file(&late),
            "early and late providers share bytes so identity must carry the distinction"
        );
        let live = manifest_dir().join("tests/fixtures/pressure-live");
        let driver = dir.path().join("driver");
        // The driver links libdl, so it needs trailing -ldl past the source.
        // `-I tests/fixtures` serves the shared `pkcs11-types.h` it includes.
        let status = Command::new("gcc")
            .args(["-std=c11", "-O2", "-Wall", "-Wextra", "-Werror", "-o"])
            .arg(&driver)
            .arg("-I")
            .arg(manifest_dir().join("tests/fixtures"))
            .arg(live.join("driver.c"))
            .arg("-ldl")
            .status()
            .expect("gcc driver link must spawn");
        assert!(status.success(), "gcc driver link exited {status}");
        let head = dir.path().join("head");
        let head_static = Command::new("gcc")
            .args([
                "-std=c11", "-O2", "-Wall", "-Wextra", "-Werror", "-static", "-o",
            ])
            .arg(&head)
            .arg(live.join("static-head.c"))
            .stdout(Stdio::null())
            .stderr(Stdio::null())
            .status()
            .is_ok_and(|status| status.success());
        if !head_static {
            compile(
                &head,
                &["-std=c11", "-O2", "-Wall", "-Wextra", "-Werror"],
                &live.join("static-head.c"),
            );
        }
        println!(
            "t8: fixtures built (head linkage: {})",
            if head_static { "static" } else { "dynamic" }
        );
        Self {
            dir,
            early,
            late,
            driver,
            head,
        }
    }
}

fn sha256_file(path: &Path) -> String {
    Sha256::digest(std::fs::read(path).unwrap())
        .iter()
        .map(|byte| format!("{byte:02x}"))
        .collect()
}

/// One owned native child. Stdout and stderr go to a per-child log file
/// (never a pipe: 257 pipes would risk a blocked writer, and polling
/// files forks nothing during a live capture).
struct LiveChild {
    role: &'static str,
    child: Child,
    log: PathBuf,
}

impl LiveChild {
    fn pid(&self) -> u32 {
        self.child.id()
    }

    fn log_text(&self) -> String {
        std::fs::read_to_string(&self.log).unwrap_or_default()
    }

    fn has_prefix(&self, prefix: &str) -> bool {
        self.log_text().lines().any(|line| line.starts_with(prefix))
    }

    /// SIGTERM, then a bounded wait; SIGKILL only as a last resort, and a
    /// kill -9 exit is always a failure (the fixtures owe a clean SIGTERM
    /// shutdown). Returns the exit code.
    fn terminate(&mut self, what: &str) -> i32 {
        let pid = self.pid() as libc::pid_t;
        // SAFETY: kill only signals the owned child pid.
        assert_eq!(
            unsafe { libc::kill(pid, libc::SIGTERM) },
            0,
            "{what}: SIGTERM to owned pid {} failed: {}",
            self.pid(),
            std::io::Error::last_os_error()
        );
        let deadline = Instant::now() + Duration::from_secs(30);
        loop {
            match self.child.try_wait().expect("try_wait on owned child") {
                Some(status) => {
                    return status.code().unwrap_or_else(|| {
                        panic!(
                            "{what}: owned pid {} died by signal, want a clean exit",
                            self.pid()
                        )
                    });
                }
                None => {
                    assert!(
                        Instant::now() < deadline,
                        "{what}: owned pid {} ignored SIGTERM for 30s",
                        self.pid()
                    );
                    std::thread::sleep(Duration::from_millis(10));
                }
            }
        }
    }
}

fn proc_reaped(pid: u32) -> bool {
    std::fs::read_to_string(format!("/proc/{pid}/cmdline")).is_err()
}

/// The live256 population: retained provider children, the eligible late
/// owner and the provider-free head, all behind one gate file.
struct Population {
    fixtures: FixtureBuild,
    gate: PathBuf,
    gate2: Option<PathBuf>,
    children: Vec<LiveChild>,
    late_pid: u32,
    head_pid: u32,
    repeat: usize,
    repeat2: Option<usize>,
}

impl Population {
    /// Spawn `retained` provider children on `early`, one late owner on
    /// `late`, and the static head, all behind the gate; wait for every
    /// READY. Spawning is the only forking phase; everything after this
    /// point polls log files without forking.
    fn spawn(tag: &str, retained: usize, repeat: usize, with_late: bool) -> Self {
        Self::spawn_on(
            FixtureBuild::compile_all(tag),
            retained,
            repeat,
            with_late,
            true,
            None,
        )
    }

    /// Spawn onto prebuilt fixtures (live cells compile before capture so
    /// no fork lands inside the window). When `with_head` is false the
    /// head joins later via `spawn_head` (hook-clock separation). When
    /// `second_burst` is `Some`, provider children arm a second gate for
    /// the post-admission burst (old/new independent calls).
    fn spawn_on(
        fixtures: FixtureBuild,
        retained: usize,
        repeat: usize,
        with_late: bool,
        with_head: bool,
        second_burst: Option<usize>,
    ) -> Self {
        let gate = fixtures.dir.path().join("gate");
        assert!(
            !gate.exists(),
            "the gate must start absent so no child bursts early"
        );
        let gate2 = second_burst.map(|_| fixtures.dir.path().join("gate2"));
        if let Some(gate2) = &gate2 {
            assert!(!gate2.exists(), "the second gate must start absent too");
        }
        let mut children = Vec::with_capacity(retained + 2);
        let spawn_one =
            |role: &'static str, name: &str, args: &[&str], fixtures: &FixtureBuild| -> LiveChild {
                let log = fixtures.dir.path().join(format!("{name}.log"));
                let out = std::fs::File::create(&log).expect("per-child log must create");
                let err = out.try_clone().expect("stderr shares the child log");
                let child = Command::new(&fixtures.driver)
                    .args(args)
                    .env_clear()
                    .stdin(Stdio::null())
                    .stdout(out)
                    .stderr(err)
                    .die_with_parent()
                    .spawn()
                    .unwrap_or_else(|error| panic!("spawn {role} {name}: {error}"));
                LiveChild { role, child, log }
            };
        let repeat_arg = repeat.to_string();
        let gate_arg = gate.to_str().unwrap().to_string();
        let gate2_arg = gate2
            .as_ref()
            .map(|path| path.to_str().unwrap().to_string());
        let repeat2_arg = second_burst.map(|repeat| repeat.to_string());
        for index in 0..retained {
            let provider = fixtures.early.to_str().unwrap().to_string();
            let mut args: Vec<&str> = vec![&provider, "retain", &repeat_arg, &gate_arg];
            if let (Some(gate), Some(rep)) = (gate2_arg.as_deref(), repeat2_arg.as_deref()) {
                args.push(gate);
                args.push(rep);
            }
            children.push(spawn_one(
                "retain",
                &format!("retain{index:03}"),
                &args,
                &fixtures,
            ));
        }
        let mut late_pid = 0;
        if with_late {
            let provider = fixtures.late.to_str().unwrap().to_string();
            let mut args: Vec<&str> = vec![&provider, "late", &repeat_arg, &gate_arg];
            if let (Some(gate), Some(rep)) = (gate2_arg.as_deref(), repeat2_arg.as_deref()) {
                args.push(gate);
                args.push(rep);
            }
            let late = spawn_one("late", "late", &args, &fixtures);
            late_pid = late.pid();
            children.push(late);
        }
        // The head spawns last so its genuine EXEC is the fresh head after
        // the retained prefix; tests verify the order from hook clocks,
        // never from spawn order alone.
        let mut head_pid = 0;
        if with_head {
            let head_log = fixtures.dir.path().join("head.log");
            let head_out = std::fs::File::create(&head_log).expect("head log must create");
            let head_err = head_out.try_clone().expect("head stderr shares the log");
            let head = Command::new(&fixtures.head)
                .arg(&gate_arg)
                .env_clear()
                .stdin(Stdio::null())
                .stdout(head_out)
                .stderr(head_err)
                .die_with_parent()
                .spawn()
                .expect("spawn static head");
            head_pid = head.id();
            children.push(LiveChild {
                role: "head",
                child: head,
                log: head_log,
            });
        }
        let mut population = Self {
            fixtures,
            gate,
            gate2,
            children,
            late_pid,
            head_pid,
            repeat,
            repeat2: second_burst,
        };
        population.wait_for_ready();
        population
    }

    fn wait_for_ready(&mut self) {
        let deadline = Instant::now() + POPULATION_DEADLINE;
        let mut pending: BTreeSet<u32> = self.children.iter().map(LiveChild::pid).collect();
        assert_eq!(
            pending.len(),
            self.children.len(),
            "every owned child must have a distinct pid"
        );
        while !pending.is_empty() {
            assert!(
                Instant::now() < deadline,
                "READY wave timed out with {} of {} children silent",
                pending.len(),
                self.children.len()
            );
            let mut done = Vec::new();
            for child in &mut self.children {
                if !pending.contains(&child.pid()) {
                    continue;
                }
                if child.has_prefix("READY pid=") {
                    let want = format!("READY pid={}", child.pid());
                    assert!(
                        child.log_text().lines().any(|line| line == want),
                        "{} child at {} reported {}, want exactly {want}",
                        child.role,
                        child.log.display(),
                        child
                            .log_text()
                            .lines()
                            .find(|line| line.starts_with("READY"))
                            .unwrap_or("<no READY>")
                    );
                    done.push(child.pid());
                    continue;
                }
                assert!(
                    child.child.try_wait().expect("try_wait").is_none(),
                    "{} child {} exited before READY: {}",
                    child.role,
                    child.pid(),
                    child.log_text()
                );
            }
            for pid in done {
                pending.remove(&pid);
            }
            if !pending.is_empty() {
                std::thread::sleep(Duration::from_millis(10));
            }
        }
        println!(
            "t8: READY wave complete: {} children ({} retain, late={}, head={})",
            self.children.len(),
            self.children
                .iter()
                .filter(|child| child.role == "retain")
                .count(),
            self.late_pid,
            self.head_pid
        );
    }

    /// Release the gate (plain file creation: no fork), then wait for
    /// every LEDGER line while the children hold their mappings.
    fn release_and_wait_ledgers(&mut self) {
        std::fs::write(&self.gate, b"release\n").expect("gate release must write");
        let deadline = Instant::now() + POPULATION_DEADLINE;
        let mut pending: BTreeSet<u32> = self.children.iter().map(LiveChild::pid).collect();
        while !pending.is_empty() {
            assert!(
                Instant::now() < deadline,
                "LEDGER wave timed out with {} of {} children silent",
                pending.len(),
                self.children.len()
            );
            let mut done = Vec::new();
            for child in &mut self.children {
                if !pending.contains(&child.pid()) {
                    continue;
                }
                if child.has_prefix("LEDGER ") {
                    done.push(child.pid());
                    continue;
                }
                assert!(
                    child.child.try_wait().expect("try_wait").is_none(),
                    "{} child {} exited before LEDGER: {}",
                    child.role,
                    child.pid(),
                    child.log_text()
                );
            }
            for pid in done {
                pending.remove(&pid);
            }
            if !pending.is_empty() {
                std::thread::sleep(Duration::from_millis(10));
            }
        }
        println!("t8: LEDGER wave complete: {} children", self.children.len());
    }

    /// Release the second gate, then wait for every provider child's
    /// second LEDGER (the head holds on its single ledger).
    fn release2_and_wait_ledgers(&mut self, what: &str) {
        let gate2 = self
            .gate2
            .as_ref()
            .unwrap_or_else(|| panic!("{what}: no second gate armed"))
            .clone();
        std::fs::write(&gate2, b"release\n").expect("second gate release must write");
        let deadline = Instant::now() + POPULATION_DEADLINE;
        let mut pending: BTreeSet<u32> = self.provider_pids();
        while !pending.is_empty() {
            assert!(
                Instant::now() < deadline,
                "{what}: LEDGER-2 wave timed out with {} providers silent",
                pending.len()
            );
            let mut done = Vec::new();
            for child in &mut self.children {
                if !pending.contains(&child.pid()) {
                    continue;
                }
                if child
                    .log_text()
                    .lines()
                    .filter(|line| line.starts_with("LEDGER "))
                    .count()
                    >= 2
                {
                    done.push(child.pid());
                    continue;
                }
                assert!(
                    child.child.try_wait().expect("try_wait").is_none(),
                    "{what}: {} child {} exited before LEDGER 2: {}",
                    child.role,
                    child.pid(),
                    child.log_text()
                );
            }
            for pid in done {
                pending.remove(&pid);
            }
            if !pending.is_empty() {
                std::thread::sleep(Duration::from_millis(10));
            }
        }
        println!(
            "t8: LEDGER-2 wave complete: {} providers",
            self.provider_pids().len()
        );
    }

    fn pids(&self) -> BTreeSet<u32> {
        self.children.iter().map(LiveChild::pid).collect()
    }

    fn provider_pids(&self) -> BTreeSet<u32> {
        self.children
            .iter()
            .filter(|child| child.role != "head")
            .map(LiveChild::pid)
            .collect()
    }

    /// SIGTERM every owned child, verify each exit code, verify each PID
    /// is reaped, and remove the work directory. `expect_code` maps a
    /// child role to its required exit code.
    fn terminate_all(&mut self, what: &str, expect_code: &dyn Fn(&str) -> i32) {
        for child in &mut self.children {
            let code = child.terminate(what);
            assert_eq!(
                code,
                expect_code(child.role),
                "{what}: {} child {} exited {code}",
                child.role,
                child.pid()
            );
        }
        for pid in self.pids() {
            assert!(proc_reaped(pid), "{what}: owned child {pid} must reap");
        }
        let dir = self.fixtures.dir.path().to_path_buf();
        self.children.clear();
        std::fs::remove_dir_all(&dir).expect("the cell removes its fixtures");
        assert!(!dir.exists(), "{what}: the cell removes its fixtures");
    }
}

/// Backstop: a failed assertion must not strand 257 live children. Best
/// effort only (no asserts, no exit-code checks); the explicit
/// `terminate_all` in each test is the real cleanup proof.
impl Drop for Population {
    fn drop(&mut self) {
        for child in &mut self.children {
            // SAFETY: best-effort SIGTERM to the owned child pid.
            unsafe {
                libc::kill(child.pid() as libc::pid_t, libc::SIGTERM);
            }
        }
        for child in &mut self.children {
            let deadline = Instant::now() + Duration::from_secs(10);
            while child.child.try_wait().unwrap_or(None).is_none() && Instant::now() < deadline {
                std::thread::sleep(Duration::from_millis(10));
            }
            let _ = child.child.kill();
            let _ = child.child.wait();
        }
        // TempDir removes the work directory itself.
    }
}

struct ParsedLedger {
    pid: u32,
    mode: String,
    burst: u64,
    complete: bool,
    functions: Vec<(String, u64, u64)>,
}

fn parse_provider_ledger(text: &str, what: &str) -> ParsedLedger {
    parse_provider_ledgers(text, what)
        .into_iter()
        .next()
        .unwrap_or_else(|| panic!("{what}: no LEDGER line"))
}

fn parse_provider_ledgers(text: &str, what: &str) -> Vec<ParsedLedger> {
    let lines: Vec<&str> = text
        .lines()
        .filter(|line| line.starts_with("LEDGER "))
        .collect();
    assert!(!lines.is_empty(), "{what}: no LEDGER line");
    lines
        .iter()
        .map(|line| parse_one_ledger(line, what))
        .collect()
}

fn parse_one_ledger(line: &str, what: &str) -> ParsedLedger {
    let value: serde_json::Value =
        serde_json::from_str(line.strip_prefix("LEDGER ").unwrap()).expect("LEDGER must be JSON");
    assert_eq!(
        value.get("schema").and_then(serde_json::Value::as_str),
        Some("p11scope/pressure-live-ledger/v1"),
        "{what}: ledger schema"
    );
    let functions = value
        .get("functions")
        .and_then(serde_json::Value::as_array)
        .cloned()
        .unwrap_or_default()
        .iter()
        .map(|function| {
            (
                function
                    .get("name")
                    .and_then(serde_json::Value::as_str)
                    .unwrap_or("?")
                    .to_string(),
                function
                    .get("attempts")
                    .and_then(serde_json::Value::as_u64)
                    .unwrap_or(u64::MAX),
                function
                    .get("successful")
                    .and_then(serde_json::Value::as_u64)
                    .unwrap_or(u64::MAX),
            )
        })
        .collect();
    ParsedLedger {
        pid: value
            .get("pid")
            .and_then(serde_json::Value::as_u64)
            .unwrap_or(0) as u32,
        mode: value
            .get("mode")
            .and_then(serde_json::Value::as_str)
            .unwrap_or("?")
            .to_string(),
        burst: value
            .get("burst")
            .and_then(serde_json::Value::as_u64)
            .unwrap_or(0),
        complete: value
            .get("complete")
            .and_then(serde_json::Value::as_bool)
            .unwrap_or(false),
        functions,
    }
}

struct TargetLine {
    name: String,
    major: u32,
    minor: u32,
    ino: u64,
}

fn parse_targets(text: &str) -> Vec<TargetLine> {
    text.lines()
        .filter(|line| line.starts_with("TARGET "))
        .map(|line| {
            let value: serde_json::Value =
                serde_json::from_str(line.strip_prefix("TARGET ").unwrap())
                    .expect("TARGET must be JSON");
            let dev = value
                .get("dev")
                .and_then(serde_json::Value::as_array)
                .cloned()
                .unwrap_or_default();
            TargetLine {
                name: value
                    .get("name")
                    .and_then(serde_json::Value::as_str)
                    .unwrap_or("?")
                    .to_string(),
                major: dev.first().and_then(serde_json::Value::as_u64).unwrap_or(0) as u32,
                minor: dev.get(1).and_then(serde_json::Value::as_u64).unwrap_or(0) as u32,
                ino: value
                    .get("ino")
                    .and_then(serde_json::Value::as_u64)
                    .unwrap_or(0),
            }
        })
        .collect()
}

/// The kernel's `(major, minor, ino)` rendering of `pid`'s live mapping
/// of the file named `name`: the independent side of every TARGET join.
/// Maps-vs-maps, never stat: on btrfs stat() and maps report different
/// device numbers for the same file.
fn maps_triple(pid: u32, name: &str, what: &str) -> (u32, u32, u64) {
    let maps = maps_text(pid);
    assert!(!maps.is_empty(), "{what}: owned pid {pid} maps must read");
    for line in maps.lines() {
        let fields: Vec<&str> = line.splitn(6, ' ').collect();
        if fields.len() == 6 && fields[5].ends_with(name) {
            let (major, minor) = fields[3].split_once(':').unwrap();
            return (
                u32::from_str_radix(major, 16).unwrap(),
                u32::from_str_radix(minor, 16).unwrap(),
                fields[4].parse::<u64>().unwrap(),
            );
        }
    }
    panic!("{what}: owned pid {pid} maps no object ending with {name}");
}

fn maps_text(pid: u32) -> String {
    std::fs::read_to_string(format!("/proc/{pid}/maps")).unwrap_or_default()
}

fn fd_count() -> usize {
    std::fs::read_dir("/proc/self/fd")
        .map(|entries| entries.count())
        .unwrap_or(0)
}

/// Targets of this process's open descriptors rooted under `root` (the
/// calling test's own fixture directory). A process-wide `/proc/self/fd`
/// count is shared with parallel lib tests and cannot carry an absolute
/// leak assert; sibling tests use their own tempdirs, so scoping to the
/// owned dir excludes them by construction.
fn owned_open_fds(root: &Path) -> Vec<String> {
    let mut leaked = Vec::new();
    let entries = match std::fs::read_dir("/proc/self/fd") {
        Ok(entries) => entries,
        Err(_) => return leaked,
    };
    for entry in entries.flatten() {
        let target = std::fs::read_link(entry.path()).unwrap_or_default();
        if target.starts_with(root) {
            leaked.push(target.display().to_string());
        }
    }
    leaked.sort();
    leaked
}

fn vm_hwm_kb() -> u64 {
    std::fs::read_to_string("/proc/self/status")
        .unwrap_or_default()
        .lines()
        .find_map(|line| {
            line.strip_prefix("VmHWM:")
                .and_then(|rest| rest.split_whitespace().next()?.parse::<u64>().ok())
        })
        .unwrap_or(0)
}

fn self_cpu_jiffies() -> u64 {
    let stat = std::fs::read_to_string("/proc/self/stat").unwrap_or_default();
    let rest = stat.rsplit_once(") ").map(|(_, rest)| rest).unwrap_or("");
    let fields: Vec<&str> = rest.split_whitespace().collect();
    let utime: u64 = fields
        .get(11)
        .and_then(|value| value.parse().ok())
        .unwrap_or(0);
    let stime: u64 = fields
        .get(12)
        .and_then(|value| value.parse().ok())
        .unwrap_or(0);
    utime + stime
}

fn system_args(hints: Vec<PathBuf>) -> CaptureArgs {
    CaptureArgs {
        track_short_lived: false,
        verbose: false,
        quiet: false,
        kind: Kind::Profile,
        modules: hints,
        exclude_modules: vec![],
        manifests: vec![],
        prearm_modules: vec![],
        module_only: vec![],
        hooks: HookRegistry::builtin(),
        scope: ScopeArg::System,
        metrics: false,
        counter_mode: None,
        select_endpoint: None,
        duration: None,
        out: None,
        output_owner: None,
        out_is_stdout: false,
        max_events: None,
        max_scan_pids: None,
        ring_bytes: None,
        drain_interval: None,
        unsafe_requested: false,
        allow_confined_uretprobe: false,
        attach_backend: BackendSelection::default(),
        count_internal_calls: false,
    }
}

/// The ambient-refusal oracle: every attached loader context must belong
/// to an owned pid. Any other arming is uncontrolled ambient spend and
/// refuses the cell (loud failure, never a quiet pass).
fn assert_no_ambient_arms(engine: &Engine, owned: &BTreeSet<u32>, what: &str) {
    for (id, context) in engine.loader_registry.attached_contexts() {
        let view = engine
            .view_table.views
            .iter()
            .find(|view| view.id() == context.spec.view)
            .unwrap_or_else(|| panic!("{what}: context {} names a missing view", id.get()));
        assert!(
            owned.contains(&view.pid()),
            "{what}: REFUSED: ambient arming: context {} attached to foreign pid {} (owned set has {} pids)",
            id.get(),
            view.pid(),
            owned.len()
        );
    }
}
