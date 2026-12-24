
/// Shared-provider twin: `trace --system` against the SHARED system
/// SoftHSM while a holder workload maps it across the whole pre-attach
/// interval (the busy-home-PC case, deterministic on any host). The
/// held mapping voids the exactness proof, so the cell asserts honest
/// accounting instead of emptiness: every main-workload call is
/// counted and attributed to its pid, the holder's pre-attach calls
/// are counted zero times (they sit in the named gap), the counters
/// agree with the parsed events, and every window is well-formed and
/// named with a `pre_attach` window ending exactly at attach. Never a
/// skip: it runs unconditionally and fails loudly on any dishonest
/// accounting.
#[test]
#[ignore = "privileged: witness P2-8 trace --system shared-provider honest-accounting twin cell"]
fn privileged_trace_system_prearm_shared_provider_honest_accounting() {
    let dir = tempfile::tempdir().expect("cell dir");
    let module = softhsm_path();
    let conf = init_token(dir.path());
    let workload = build_workload(dir.path());
    // The holder maps and calls the shared module BEFORE the capture
    // exists and holds the mapping: its calls complete pre-scope (the
    // ledger wait proves it) and its mapping voids the proof.
    let holder_go = dir.path().join("holder-go");
    let holder_ledger = dir.path().join("holder-ledger.txt");
    let (_holder, holder_pid) = spawn_workload(
        &workload,
        &module,
        &holder_go,
        &holder_ledger,
        &conf,
        true,
        true,
    );
    // Hold workload: killed on drop by design, so no exit gate (its
    // ledger proves its pre-attach calls).
    let holder_counts = read_ledger_file(&holder_ledger);
    assert!(
        holder_counts.values().sum::<u64>() > 0,
        "holder made pre-attach calls"
    );
    // The main workload starts on the ready line: every one of its
    // calls is post-attach and must be counted under its pid.
    let go = dir.path().join("go");
    let ledger = dir.path().join("ledger.txt");
    let out = dir.path().join("out.jsonl");
    let (mut main, main_pid) =
        spawn_workload(&workload, &module, &go, &ledger, &conf, false, false);
    let args = vec![
        "trace".to_string(),
        "--system".to_string(),
        "--module".to_string(),
        module.to_str().expect("utf8 module").to_string(),
        "--prearm-module".to_string(),
        module.to_str().expect("utf8 module").to_string(),
        "--duration".to_string(),
        "8".to_string(),
        "--max-events".to_string(),
        "100000".to_string(),
        "-o".to_string(),
        out.to_str().expect("utf8 out").to_string(),
    ];
    let mut capture = spawn_capture(&args);
    wait_ready(&mut capture);
    std::fs::write(&go, b"go\n").expect("release the workload");
    let ledger_counts = read_ledger_file(&ledger);
    wait_workload_success(&mut main);
    let status = capture.wait_expect("capture");
    assert!(status.success(), "capture exits clean");
    let text = std::fs::read_to_string(&out).expect("read trace");
    let mut main_events: BTreeMap<String, u64> = BTreeMap::new();
    let mut holder_total: u64 = 0;
    let mut event_total: u64 = 0;
    let mut count_evidence: Option<serde_json::Value> = None;
    let mut evidence: Option<serde_json::Value> = None;
    for line in text.lines() {
        if let Some(body) = line.strip_prefix("COUNT_EVIDENCE ") {
            count_evidence = Some(serde_json::from_str(body).expect("count evidence JSON"));
            continue;
        }
        if let Some(body) = line.strip_prefix("EVIDENCE ") {
            evidence = Some(serde_json::from_str(body).expect("terminal evidence JSON"));
            continue;
        }
        let Some((pid, name)) = parse_trace_event(line) else {
            continue;
        };
        event_total += 1;
        if pid == main_pid {
            *main_events.entry(name).or_insert(0) += 1;
        } else if pid == holder_pid {
            holder_total += 1;
        }
    }
    // Every main call counted, attributed to the main pid, nothing
    // else under it.
    let main_exact = main_events == ledger_counts;
    // The counter evidence agrees with the parsed events.
    let count_evidence = count_evidence.expect("COUNT_EVIDENCE line");
    assert_eq!(
        count_evidence.get("stats_entered").and_then(|v| v.as_u64()),
        Some(event_total),
        "count evidence entered"
    );
    assert_eq!(
        count_evidence
            .get("stats_returned")
            .and_then(|v| v.as_u64()),
        Some(event_total),
        "count evidence returned"
    );
    // Every window well-formed and named; a pre_attach window ends
    // exactly at attach.
    let evidence = evidence.expect("EVIDENCE line");
    let modules = evidence
        .get("discovery")
        .and_then(|discovery| discovery.as_array())
        .expect("terminal discovery records");
    let want = module.to_str().expect("utf8 module path");
    let record = modules
        .iter()
        .find(|record| record.get("path").and_then(|p| p.as_str()) == Some(want))
        .expect("trace module record");
    let windows = record
        .get("unobserved_windows")
        .and_then(|windows| windows.as_array())
        .expect("windows list");
    let attached_at = record.get("attached_at_ns").expect("attached_at_ns");
    const KNOWN_REASONS: [&str; 5] = [
        "pre_attach",
        "late_discovery",
        "mapped_unattached",
        "health_loss",
        "scope_uncertain",
    ];
    let mut wellformed_named = true;
    let mut pre_attach_ends_at_attach = false;
    for window in windows {
        let start_ns = window.get("start_ns").and_then(|s| s.as_u64());
        let end_ns = window.get("end_ns").and_then(|e| e.as_u64());
        let reason = window.get("reason").and_then(|r| r.as_str());
        let wellformed = start_ns.is_some_and(|start| start > 0)
            && end_ns.is_some_and(|end| start_ns.is_some_and(|start| start < end))
            && reason.is_some_and(|reason| KNOWN_REASONS.contains(&reason));
        wellformed_named &= wellformed;
        if reason == Some("pre_attach") && window.get("end_ns") == Some(attached_at) {
            pre_attach_ends_at_attach = true;
        }
    }
    assert!(
        shared_twin_accepts(
            main_exact,
            holder_total,
            windows.len(),
            wellformed_named,
            pre_attach_ends_at_attach
        ),
        "honest accounting: main {main_pid} events {main_events:?} vs ledger {ledger_counts:?}; \
         holder {holder_pid} counted {holder_total} (its ledger {holder_counts:?} sits in the gap); \
         windows {windows:?} attached_at {attached_at}"
    );
}

/// The two-round cell's verdict, factored out so its negative
/// controls run unprivileged: the counted `C_Initialize` total for
/// the copy's sha, the record's opens-before-staging tally, and the
/// staged learned-file count.
fn learned_second_round_accepts(
    caught: u64,
    pre_attach_loads: Option<u64>,
    staged: Option<u64>,
) -> bool {
    caught == 20 && pre_attach_loads == Some(1) && staged.is_some_and(|staged| staged >= 1)
}

/// Negative controls for the verdict above: only a complete second
/// round may pass. In particular the combined total 19 — reachable
/// as one first-round call counted after a mid-run attach plus only
/// 18 of 20 second-round calls — must be rejected, as must every
/// schedule that misses even one second-round call.
#[test]
fn learned_second_round_oracle_requires_every_second_round_call() {
    assert!(learned_second_round_accepts(20, Some(1), Some(1)));
    assert!(
        !learned_second_round_accepts(19, Some(1), Some(1)),
        "first=1 plus second=18 must not pass"
    );
    assert!(!learned_second_round_accepts(18, Some(1), Some(1)));
    assert!(!learned_second_round_accepts(21, Some(1), Some(1)));
    assert!(!learned_second_round_accepts(20, Some(0), Some(1)));
    assert!(!learned_second_round_accepts(20, Some(2), Some(1)));
    assert!(!learned_second_round_accepts(20, None, Some(1)));
    assert!(!learned_second_round_accepts(20, Some(1), Some(0)));
    assert!(!learned_second_round_accepts(20, Some(1), None));
}

/// Two-round kernel learning (owner acceptance): a brand-new provider
/// file at a random path, held by no live process and named by no
/// `--module`/`--prearm-module`/`--manifest`, under one
/// `profile --system` capture. Round 1 is one one-shot tool run: its
/// calls may be missed, but the run must be shown as a named miss
/// (provider path + loading program). Round 2 is twenty identical
/// one-shot runs in the same capture: every one must be counted.
///
/// The rounds are isolated by construction, not by arithmetic on the
/// combined total: only the observer is stopped (SIGSTOP) after its
/// ready line — group and marks already exist, so opens queue in the
/// kernel — round 1 then runs to completion and exits while no probe
/// for this file can possibly exist yet, and the resumed observer
/// drains its real fanotify queue, stages the file, and attaches it
/// with the round-1 process already dead. Every counted call is
/// therefore a round-2 call, and the verdict requires all twenty
/// (see `learned_second_round_accepts` and its negative controls).
/// The opens-before-staging tally (`pre_attach_loads == 1`, exactly
/// the round-1 loader; nothing else opens this unique-sha copy) and
/// the staging event observed between the rounds pin that round 1
/// was learned from, not scan-covered: a scan-caught round 1 would
/// stage nothing. The tally alone would not prove round-1 calls were
/// missed — it counts opens before *staging*, not calls before
/// *attachment* — which is why the stopped-observer round, not the
/// tally, carries the isolation.
///
/// A second provider goes through the same rounds. It exports only its getters
/// and hands out static tables, and its program lives for a few milliseconds,
/// far too short for a scan of its memory. Every call of round 2 must be
/// counted, those through the tables too.
#[test]
#[ignore = "privileged: learned provider second round catches one-shot tools (root, BPF, SoftHSM, pkcs11-tool)"]
fn privileged_profile_system_learned_provider_second_round_catches_oneshots() {
    let tool = ["/usr/bin/pkcs11-tool", "/usr/local/bin/pkcs11-tool"]
        .iter()
        .map(PathBuf::from)
        .find(|path| path.is_file())
        .expect("a pkcs11-tool binary must be installed for the cell");
    let dir = tempfile::tempdir().expect("cell dir");
    let conf = init_token(dir.path());
    // Brand-new provider file: random path, new inode, and a sha256 no
    // ambient system user shares (trailing bytes), so counts for its
    // sha can only come from this cell's tool runs.
    let copy = dir.path().join(format!(
        "libbrandnew-{}-{}.so",
        std::process::id(),
        "x7learn"
    ));
    std::fs::copy(softhsm_path(), &copy).expect("copy provider");
    {
        use std::io::Write as _;
        let mut file = std::fs::OpenOptions::new()
            .append(true)
            .open(&copy)
            .expect("open copy for append");
        file.write_all(&[0u8; 256]).expect("append unseen bytes");
    }
    let run_tool = |what: &str| {
        let status = Command::new(&tool)
            .args(["--module", &copy.to_string_lossy(), "-L"])
            .env("SOFTHSM2_CONF", &conf)
            .stdout(Stdio::null())
            .stderr(Stdio::null())
            .status()
            .expect("spawn pkcs11-tool");
        assert!(status.success(), "{what}: pkcs11-tool run must succeed");
    };
    // The copy really loads (outside the capture: teaches nothing).
    run_tool("pre-capture dlopen check");
    let (tables, worker) = build_table_provider(dir.path());
    let run_worker = |what: &str| {
        let status = Command::new(&worker)
            .arg(&tables)
            .arg("1")
            .stdout(Stdio::null())
            .status()
            .expect("spawn the table worker");
        assert!(status.success(), "{what}: the table worker must succeed");
    };
    run_worker("pre-capture table check");

    // This cell's waits are load-tolerant by construction: a loaded
    // host's system scan alone can exceed the shared 60 s harness
    // deadlines, so the capture is spawned and read locally with
    // chunked reads and explicit long deadlines, diagnostics (not
    // verbose text) name the staging event, and an operator SIGINT
    // ends the capture once round 2 is done instead of a fixed
    // duration racing the arm latency. Every wait still fails loud.
    fn next_line_within(capture: &mut GuardedChild, what: &str, within: Duration) -> String {
        let deadline = Instant::now() + within;
        loop {
            if let Some(pos) = capture.buf.iter().position(|b| *b == b'\n') {
                let line = capture.buf.drain(..=pos).collect::<Vec<_>>();
                return String::from_utf8(line).expect("child speaks UTF-8");
            }
            let remaining = deadline.saturating_duration_since(Instant::now());
            assert!(!remaining.is_zero(), "{what} silent for {within:?}");
            let mut pfd = libc::pollfd {
                fd: capture.fd.as_raw_fd(),
                events: libc::POLLIN,
                revents: 0,
            };
            // SAFETY: poll on our own pipe end.
            let ready = unsafe { libc::poll(&mut pfd, 1, remaining.as_millis() as i32) };
            assert!(ready > 0, "{what} silent for {within:?}");
            if pfd.revents & libc::POLLIN == 0 {
                panic!("{what}: pipe hung up");
            }
            let mut chunk = [0u8; 8192];
            // SAFETY: chunked read into a stack buffer.
            let got =
                unsafe { libc::read(capture.fd.as_raw_fd(), chunk.as_mut_ptr().cast(), 8192) };
            if got == 0 {
                panic!("{what}: EOF (child status: {:?})", capture.try_wait());
            }
            if got < 0 {
                assert_eq!(
                    std::io::Error::last_os_error().kind(),
                    std::io::ErrorKind::WouldBlock,
                    "{what} read"
                );
                continue;
            }
            capture.buf.extend_from_slice(&chunk[..got as usize]);
        }
    }
    fn wait_line(capture: &mut GuardedChild, what: &str, needle: &str) {
        loop {
            let line = next_line_within(capture, what, Duration::from_secs(300));
            if line.contains(needle) {
                return;
            }
        }
    }
    fn wait_pred(capture: &mut GuardedChild, what: &str, mut pred: impl FnMut(&str) -> bool) {
        loop {
            let line = next_line_within(capture, what, Duration::from_secs(300));
            if pred(&line) {
                return;
            }
        }
    }

    let out = dir.path().join("out.json");
    let mut child = Command::new(bin())
        .args([
            "profile",
            "--system",
            "--duration",
            "600",
            "-o",
            out.to_str().expect("utf8 out"),
        ])
        .env("P11SCOPE_CAPTURE_DIAGNOSTICS", "1")
        .stdin(Stdio::null())
        .stdout(Stdio::null())
        .stderr(Stdio::piped())
        .spawn()
        .expect("spawn capture");
    let stderr = child.stderr.take().expect("capture stderr");
    let mut capture = GuardedChild::new(child, stderr);
    wait_line(&mut capture, "capture ready", READY_LINE);
    // Stop only the observer (its fanotify group and marks exist, so
    // opens queue in the kernel) and run round 1 to completion: no
    // probe for this file can exist while the observer is stopped,
    // so no round-1 call can be counted, whatever the expedited
    // attach would otherwise have raced. Resuming drains the real
    // queued open through staging and attach with the round-1
    // process already exited, isolating the round-2 count exactly.
    // SAFETY: signalling our own capture child.
    assert_eq!(
        unsafe { libc::kill(capture.child.id() as i32, libc::SIGSTOP) },
        0,
        "stop capture for round 1"
    );
    // Round 1: the first-ever run against this file in the capture.
    run_worker("round 1");
    run_tool("round 1");
    // SAFETY: signalling our own capture child.
    assert_eq!(
        unsafe { libc::kill(capture.child.id() as i32, libc::SIGCONT) },
        0,
        "resume capture after round 1"
    );
    // Wait for the learning event itself (the diagnostics staging line
    // names the copy with the round-1 loader and one missed load),
    // then a few ordinary frames for the expedited attach, so the
    // rate below measures steady-state catching, not arm latency on a
    // small or loaded host. The round-1 loader has exited before the
    // drain, so its exe link is usually already unreadable: either
    // the tool path or the finite unknown releases the rounds.
    let copy_display = copy.to_str().expect("utf8 copy path").to_owned();
    let tool_loader = std::fs::canonicalize(&tool)
        .expect("canonical tool path")
        .to_str()
        .expect("utf8 tool path")
        .to_owned();
    wait_pred(&mut capture, "learned staging", |line| {
        is_fresh_staging_line_for(line, &copy_display, &tool_loader, 1)
            || is_fresh_staging_line_for(line, &copy_display, "loader exe link unreadable", 1)
    });
    std::thread::sleep(Duration::from_secs(10));
    // Round 2: twenty one-shot runs, no retry masking the rate.
    for index in 0..20 {
        run_worker(&format!("round 2 table run {index}"));
        run_tool(&format!("round 2 run {index}"));
        std::thread::sleep(Duration::from_millis(50));
    }
    // Operator stop: the report must still be written (data-always).
    // SAFETY: signalling our own capture child.
    assert_eq!(
        unsafe { libc::kill(capture.child.id() as i32, libc::SIGINT) },
        0,
        "signal capture"
    );
    let deadline = Instant::now() + Duration::from_secs(300);
    let status = loop {
        if let Some(status) = capture.try_wait() {
            break status;
        }
        assert!(Instant::now() < deadline, "capture would not exit");
        std::thread::sleep(Duration::from_millis(50));
    };
    assert!(
        status.success() || status.code() == Some(130),
        "capture exits clean or as an operator interrupt: {status}"
    );
    let text = std::fs::read_to_string(&out).expect("read profile");
    let profile: serde_json::Value = serde_json::from_str(&text).expect("profile is JSON");

    let record = module_record(&profile, &copy);
    let calls = function_calls(&profile, record_sha256(record));
    let caught = calls.get("C_Initialize").copied().unwrap_or(0);
    // The provider is listed with the program that first loaded it.
    let first = record
        .get("first_loaded_by")
        .unwrap_or_else(|| panic!("learned module names its first loader: {record}"));
    assert!(
        second_round_loader_named(first, tool_loader.as_str()),
        "first loader named or finitely unknown: {first}"
    );
    let pre_attach_loads = first
        .get("pre_attach_loads")
        .and_then(|loads| loads.as_u64());
    let staged = profile["evidence"]["learned_staged_files"].as_u64();
    assert!(
        learned_second_round_accepts(caught, pre_attach_loads, staged),
        "every round-2 call must be counted and round 1 stays a named \
         miss; C_Initialize for the copy = {caught} (all calls: \
         {calls:?}), pre_attach_loads = {pre_attach_loads:?}, staged = \
         {staged:?} (evidence: {})",
        profile["evidence"]
    );
    // The first run is a named miss, not silent.
    assert!(
        has_first_use_gap_record(&profile),
        "first run must be a named gap"
    );

    // Each table worker calls three functions of the 3.0 table once.
    let table_record = module_record(&profile, &tables);
    let table_calls = function_calls(&profile, record_sha256(table_record));
    for name in ["C_Initialize", "C_GetSlotList", "C_LoginUser"] {
        assert_eq!(
            table_calls.get(name),
            Some(&20),
            "{name} through the table: {table_calls:?}"
        );
    }
}

/// The getter-only provider with static tables, and a program that calls
/// through them once and ends.
fn build_table_provider(dir: &Path) -> (PathBuf, PathBuf) {
    let fixtures = Path::new(env!("CARGO_MANIFEST_DIR")).join("tests/fixtures/run-learned-tables");
    let provider = dir.join("libtables-x7learn.so");
    let worker = dir.join("table-worker");
    let build = |output: &Path, source: &str, flags: &[&str]| {
        let status = Command::new("cc")
            .args(["-std=c11", "-O2", "-o"])
            .arg(output)
            .arg(fixtures.join(source))
            .args(flags)
            .status()
            .expect("run cc");
        assert!(status.success(), "{source} must build");
    };
    build(
        &provider,
        "provider.c",
        &["-shared", "-fPIC", "-fvisibility=hidden"],
    );
    build(&worker, "worker.c", &["-ldl"]);
    (provider, worker)
}

/// Private-mount-namespace file holder. Usage: `holder PATH`. Opens
/// the file (no mapping: scans cannot see an unmapped open) and
/// sleeps, so the private namespace and its mount table stay alive
/// for the whole capture. Prints `READY pid=N` and exits 3 on any
/// setup failure.
const MNT_HOLDER_C: &str = r#"
#define _POSIX_C_SOURCE 200809L
#include <fcntl.h>
#include <stdio.h>
#include <unistd.h>

int main(int argc, char **argv)
{
    if (argc != 2) {
        fprintf(stderr, "usage: %s PATH\n", argv[0]);
        return 2;
    }
    int fd = open(argv[1], O_RDONLY);
    if (fd < 0) {
        fprintf(stderr, "holder: cannot open %s\n", argv[1]);
        return 3;
    }
    printf("READY pid=%d\n", (int)getpid());
    fflush(stdout);
    sleep(300);
    return 0;
}
"#;

/// Compiles the holder with the system compiler.
fn build_mnt_holder(dir: &Path) -> PathBuf {
    let src = dir.join("p28-mnt-holder.c");
    std::fs::write(&src, MNT_HOLDER_C).expect("write holder source");
    let out = dir.join("p28-mnt-holder");
    let compile = Command::new("gcc")
        .args(["-O2", "-o"])
        .arg(&out)
        .arg(&src)
        .output()
        .expect("execute gcc for the holder");
    assert!(
        compile.status.success(),
        "holder compile failed: {}",
        String::from_utf8_lossy(&compile.stderr)
    );
    out
}

/// A tmpfs mount that unmounts on drop, before the cell tempdir goes
/// (declared after the tempdir, so it drops first).
struct TmpfsMount {
    path: PathBuf,
}

impl TmpfsMount {
    fn mount(path: &Path) -> Self {
        std::fs::create_dir_all(path).expect("private mnt dir");
        let status = Command::new("mount")
            .args(["-t", "tmpfs", "tmpfs"])
            .arg(path)
            .status()
            .expect("spawn mount");
        assert!(status.success(), "mount tmpfs at {}", path.display());
        Self {
            path: path.to_path_buf(),
        }
    }
}

impl Drop for TmpfsMount {
    fn drop(&mut self) {
        let status = Command::new("umount").arg(&self.path).status();
        if !status.as_ref().is_ok_and(|status| status.success()) {
            // A red-run holder may still hold the mount busy: detach
            // lazily so the tmpfs cannot leak over the deleted tempdir
            // path, and say so — the leak would otherwise be silent.
            let _ = Command::new("umount").args(["-l"]).arg(&self.path).status();
            eprintln!(
                "p11scope test: umount {} failed ({status:?}); retried with -l",
                self.path.display()
            );
        }
    }
}

/// The private-mount verdict, factored out so its negative controls
/// run unprivileged: the learned staging markers (the record names
/// its first loader, exactly one pre-attach load, at least one file
/// staged, the named first-use gap) plus ledger-exact counts with no
/// calls outside the ledger.
fn learned_private_mount_accepts(
    loader_named: bool,
    pre_attach_loads: Option<u64>,
    staged: Option<u64>,
    first_use_gap: bool,
    counts_exact: bool,
    spurious: u64,
) -> bool {
    loader_named
        && pre_attach_loads == Some(1)
        && staged.is_some_and(|staged| staged >= 1)
        && first_use_gap
        && counts_exact
        && spurious == 0
}

/// Negative controls for the verdict above: only the complete
/// private-mount round may pass.
#[test]
fn learned_private_mount_oracle_requires_the_full_round() {
    assert!(learned_private_mount_accepts(
        true,
        Some(1),
        Some(1),
        true,
        true,
        0
    ));
    assert!(!learned_private_mount_accepts(
        false,
        Some(1),
        Some(1),
        true,
        true,
        0
    ));
    assert!(!learned_private_mount_accepts(
        true,
        Some(0),
        Some(1),
        true,
        true,
        0
    ));
    assert!(!learned_private_mount_accepts(
        true,
        Some(2),
        Some(1),
        true,
        true,
        0
    ));
    assert!(!learned_private_mount_accepts(
        true,
        None,
        Some(1),
        true,
        true,
        0
    ));
    assert!(!learned_private_mount_accepts(
        true,
        Some(1),
        Some(0),
        true,
        true,
        0
    ));
    assert!(!learned_private_mount_accepts(
        true,
        Some(1),
        None,
        true,
        true,
        0
    ));
    assert!(!learned_private_mount_accepts(
        true,
        Some(1),
        Some(1),
        false,
        true,
        0
    ));
    assert!(!learned_private_mount_accepts(
        true,
        Some(1),
        Some(1),
        true,
        false,
        0
    ));
    assert!(!learned_private_mount_accepts(
        true,
        Some(1),
        Some(1),
        true,
        true,
        1
    ));
}

/// Whether a capture-diagnostics line is the fresh-staging record for
/// the exact held module (`expected_display`), the expected loader
/// (`expected_loader`), and the expected missed-load count
/// (`expected_loads`): the engine emits
/// `p11scope: learned provider {display} (first loaded by {loader}):
/// {loads} earlier loads missed; attached for later runs` exactly once
/// per newly staged file. A same-basename file in another directory,
/// an unexpected loader, and a malformed or unexpected count never
/// match: the display and loader compare exactly and the count parses
/// as a number. An `already staged` note, an `already scan-covered;
/// not staged` refusal, or gap prose never match either.
fn is_fresh_staging_line_for(
    line: &str,
    expected_display: &str,
    expected_loader: &str,
    expected_loads: u64,
) -> bool {
    // The engine emits `p11scope: learned provider {display} (first
    // loaded by {loader}): {loads} earlier loads missed; attached for
    // later runs` exactly once per newly staged file. The display
    // field must equal the held module's path (a basename match in
    // another directory is foreign evidence), the loader field must
    // equal the expected loader spelling, and the loads field must
    // parse as the expected count (free text or a wrong number never
    // matches, which also defeats loader text smuggling an extra
    // "<loader>): <loads>" separator: the smuggled loads side never
    // parses).
    const PREFIX: &str = "p11scope: learned provider ";
    const MID: &str = " (first loaded by ";
    const SUFFIX: &str = " earlier loads missed; attached for later runs";
    let line = line.trim_end();
    let Some(rest) = line.strip_prefix(PREFIX) else {
        return false;
    };
    let Some(rest) = rest.strip_suffix(SUFFIX) else {
        return false;
    };
    let Some(split) = rest.find(MID) else {
        return false;
    };
    let (display, after) = rest.split_at(split);
    let loader_and_loads = &after[MID.len()..];
    let Some((loader, loads_text)) = loader_and_loads.split_once("): ") else {
        return false;
    };
    if loader.contains(MID) || loader.contains("): ") {
        return false;
    }
    let Ok(loads) = loads_text.parse::<u64>() else {
        return false;
    };
    display == expected_display && loader == expected_loader && loads == expected_loads
}

/// Negative controls for the staging gate above: only the fresh
/// staging record for the exact file may release the workload.
#[test]
fn fresh_staging_line_names_the_exact_file_and_shape() {
    let display = "/tmp/cell/mnt/libprivatemnt-123-p28.so";
    let loader = "/tmp/cell/p28-mnt-holder";
    assert!(is_fresh_staging_line_for(
        "p11scope: learned provider /tmp/cell/mnt/libprivatemnt-123-p28.so (first loaded by /tmp/cell/p28-mnt-holder): 1 earlier loads missed; attached for later runs\n",
        display,
        loader,
        1,
    ));
    // Another copy's fresh staging is foreign evidence.
    assert!(!is_fresh_staging_line_for(
        "p11scope: learned provider /tmp/cell/mnt/libprivatemnt-456-p28.so (first loaded by /tmp/cell/p28-mnt-holder): 1 earlier loads missed; attached for later runs\n",
        display,
        loader,
        1,
    ));
    // A refusal in place of staging, for the same file.
    assert!(!is_fresh_staging_line_for(
        "p11scope: learned provider /tmp/cell/mnt/libprivatemnt-123-p28.so already staged; loader note added\n",
        display,
        loader,
        1,
    ));
    assert!(!is_fresh_staging_line_for(
        "p11scope: learned provider /tmp/cell/mnt/libprivatemnt-123-p28.so already scan-covered; not staged\n",
        display,
        loader,
        1,
    ));
    // Gap prose without the staging shape.
    assert!(!is_fresh_staging_line_for(
        "note: learned provider file libprivatemnt-123-p28.so learned after its first use\n",
        display,
        loader,
        1,
    ));
    // A substring trap: a longer name sharing the file name as a prefix.
    assert!(!is_fresh_staging_line_for(
        "p11scope: learned provider /tmp/cell/mnt/libprivatemnt-123-p28.so.evil (first loaded by /tmp/cell/p28-mnt-holder): 1 earlier loads missed; attached for later runs\n",
        display,
        loader,
        1,
    ));
}

/// The requested display inside the free-text loader field is foreign
/// evidence: only the display field names the staged file. A line
/// staging `/tmp/other.so` whose loader text carries a nested
/// separator must never release the workload.
#[test]
fn fresh_staging_line_rejects_loader_field_injection() {
    let display = "/tmp/cell/mnt/libprivatemnt-123-p28.so";
    let loader = "/tmp/cell/p28-mnt-holder";
    assert!(!is_fresh_staging_line_for(
        "p11scope: learned provider /tmp/other.so (first loaded by /tmp/cell/libprivatemnt-123-p28.so (first loaded by /tmp/x): 1 earlier loads missed; attached for later runs\n",
        display,
        loader,
        1,
    ));
}

/// Only the exact staging shape for the exact display gates the
/// workload: leading space, trailing junk, a loader segment without
/// its "<loader>): <loads>" shape, or a display with an extra path
/// prefix never match.
#[test]
fn fresh_staging_line_rejects_malformed_staging_lines() {
    let display = "/tmp/cell/mnt/libprivatemnt-123-p28.so";
    let loader = "/tmp/cell/p28-mnt-holder";
    // Leading space before the diagnostics tag.
    assert!(!is_fresh_staging_line_for(
        "  p11scope: learned provider /tmp/cell/mnt/libprivatemnt-123-p28.so (first loaded by /tmp/cell/p28-mnt-holder): 1 earlier loads missed; attached for later runs\n",
        display,
        loader,
        1,
    ));
    // Trailing junk past the exact shape.
    assert!(!is_fresh_staging_line_for(
        "p11scope: learned provider /tmp/cell/mnt/libprivatemnt-123-p28.so (first loaded by /tmp/cell/p28-mnt-holder): 1 earlier loads missed; attached for later runs; retried\n",
        display,
        loader,
        1,
    ));
    // Loader segment without the "<loader>): <loads>" shape.
    assert!(!is_fresh_staging_line_for(
        "p11scope: learned provider /tmp/cell/mnt/libprivatemnt-123-p28.so (first loaded by 1 earlier loads missed; attached for later runs\n",
        display,
        loader,
        1,
    ));
    // A display the expected path merely ends: exact equality rejects.
    assert!(!is_fresh_staging_line_for(
        "p11scope: learned provider /tmp/cell/mnt/prefixlibprivatemnt-123-p28.so (first loaded by /tmp/cell/p28-mnt-holder): 1 earlier loads missed; attached for later runs\n",
        display,
        loader,
        1,
    ));
    // A display path carrying its own loader separator: the split
    // would land inside the display, so the loader side must reject.
    assert!(!is_fresh_staging_line_for(
        "p11scope: learned provider /tmp/cell/mnt/libprivatemnt-123-p28.so (first loaded by impostor) (first loaded by /tmp/cell/p28-mnt-holder): 1 earlier loads missed; attached for later runs\n",
        display,
        loader,
        1,
    ));
}

/// A fresh-staging record for the same basename in a different
/// directory is foreign evidence: only the held copy's own staging
/// may release the workload.
#[test]
fn fresh_staging_line_rejects_the_same_basename_elsewhere() {
    let display = "/tmp/cell/mnt/libprivatemnt-123-p28.so";
    let loader = "/tmp/cell/p28-mnt-holder";
    assert!(!is_fresh_staging_line_for(
        "p11scope: learned provider /tmp/other/mnt/libprivatemnt-123-p28.so (first loaded by /tmp/cell/p28-mnt-holder): 1 earlier loads missed; attached for later runs\n",
        display,
        loader,
        1,
    ));
    assert!(!is_fresh_staging_line_for(
        "p11scope: learned provider /tmp/cell/other/libprivatemnt-123-p28.so (first loaded by /tmp/cell/p28-mnt-holder): 1 earlier loads missed; attached for later runs\n",
        display,
        loader,
        1,
    ));
}

/// A staging record with a non-numeric or zero load count is
/// malformed evidence: the count must be the expected positive
/// number, never free text or zero.
#[test]
fn fresh_staging_line_rejects_malformed_load_counts() {
    let display = "/tmp/cell/mnt/libprivatemnt-123-p28.so";
    let loader = "/tmp/cell/p28-mnt-holder";
    assert!(!is_fresh_staging_line_for(
        "p11scope: learned provider /tmp/cell/mnt/libprivatemnt-123-p28.so (first loaded by /tmp/cell/p28-mnt-holder): many earlier loads missed; attached for later runs\n",
        display,
        loader,
        1,
    ));
    assert!(!is_fresh_staging_line_for(
        "p11scope: learned provider /tmp/cell/mnt/libprivatemnt-123-p28.so (first loaded by /tmp/cell/p28-mnt-holder): 0 earlier loads missed; attached for later runs\n",
        display,
        loader,
        1,
    ));
    assert!(!is_fresh_staging_line_for(
        "p11scope: learned provider /tmp/cell/mnt/libprivatemnt-123-p28.so (first loaded by /tmp/cell/p28-mnt-holder): 1x earlier loads missed; attached for later runs\n",
        display,
        loader,
        1,
    ));
}

/// The healthy staging record for the exact held copy still matches:
/// full display path, expected loader, and one earlier load missed.
#[test]
fn fresh_staging_line_accepts_the_healthy_record() {
    let display = "/tmp/cell/mnt/libprivatemnt-123-p28.so";
    let loader = "/tmp/cell/p28-mnt-holder";
    assert!(is_fresh_staging_line_for(
        "p11scope: learned provider /tmp/cell/mnt/libprivatemnt-123-p28.so (first loaded by /tmp/cell/p28-mnt-holder): 1 earlier loads missed; attached for later runs\n",
        display,
        loader,
        1,
    ));
}

/// The gate binds the loader and the count exactly: a different
/// loader or a different count never matches, while the finite
/// unknown loader matches when it is the expected one (the
/// second-round cell's exited-loader arm).
#[test]
fn fresh_staging_line_binds_loader_and_loads_exactly() {
    let display = "/tmp/cell/mnt/libprivatemnt-123-p28.so";
    let loader = "/tmp/cell/p28-mnt-holder";
    // A different loader for the same display and count.
    assert!(!is_fresh_staging_line_for(
        "p11scope: learned provider /tmp/cell/mnt/libprivatemnt-123-p28.so (first loaded by /tmp/other/p28-mnt-holder): 1 earlier loads missed; attached for later runs\n",
        display,
        loader,
        1,
    ));
    // A different count for the same display and loader.
    assert!(!is_fresh_staging_line_for(
        "p11scope: learned provider /tmp/cell/mnt/libprivatemnt-123-p28.so (first loaded by /tmp/cell/p28-mnt-holder): 2 earlier loads missed; attached for later runs\n",
        display,
        loader,
        1,
    ));
    // The finite unknown loader matches when expected.
    assert!(is_fresh_staging_line_for(
        "p11scope: learned provider /tmp/cell/mnt/libprivatemnt-123-p28.so (first loaded by loader exe link unreadable): 1 earlier loads missed; attached for later runs\n",
        display,
        "loader exe link unreadable",
        1,
    ));
    // ... and never matches an expected named loader.
    assert!(!is_fresh_staging_line_for(
        "p11scope: learned provider /tmp/cell/mnt/libprivatemnt-123-p28.so (first loaded by loader exe link unreadable): 1 earlier loads missed; attached for later runs\n",
        display,
        loader,
        1,
    ));
}
