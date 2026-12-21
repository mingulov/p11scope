
#[test]
fn resolve_pid_caller_keeps_the_exe_identity_across_a_rename() {
    // The rename-proof scenario at the production seam: one live
    // child, no exec. Rename-only and unlink-only change the exe link
    // text but keep the executable file identity, so neither may
    // claim an exec.
    struct KillOnDrop(std::process::Child);
    impl Drop for KillOnDrop {
        fn drop(&mut self) {
            let _ = self.0.kill();
            let _ = self.0.wait();
        }
    }
    let dir = tempfile::tempdir().unwrap();
    let source = dir.path().join("linger.c");
    let original = dir.path().join("rename-A");
    std::fs::write(
        &source,
        "#include <unistd.h>\nint main(void) { for (;;) pause(); return 0; }\n",
    )
    .unwrap();
    assert!(
        std::process::Command::new("gcc")
            .args(["-O0", "-o"])
            .arg(&original)
            .arg(&source)
            .status()
            .unwrap()
            .success()
    );
    let mut child = KillOnDrop(
        std::process::Command::new(&original)
            .die_with_parent()
            .spawn()
            .expect("spawning the rename fixture"),
    );
    let pid = child.0.id();
    let deadline = Instant::now() + Duration::from_secs(5);
    loop {
        let exe = std::fs::read_link(format!("/proc/{pid}/exe"));
        if exe.is_ok_and(|link| link.to_string_lossy().ends_with("rename-A")) {
            break;
        }
        assert!(Instant::now() < deadline, "the rename fixture never exec'd");
        std::thread::sleep(Duration::from_millis(5));
    }
    let attach = resolve_pid_caller(pid, None);
    assert!(
        attach
            .exe
            .as_deref()
            .unwrap_or_default()
            .ends_with("rename-A"),
        "{attach:?}"
    );
    let attach_id = attach
        .exe_id
        .expect("a readable exe carries its file identity");
    // Rename-only: new link text, same identity, no exec.
    let renamed = dir.path().join("rename-B");
    std::fs::rename(&original, &renamed).unwrap();
    let end = resolve_pid_caller(pid, None);
    assert!(
        end.exe.as_deref().unwrap_or_default().ends_with("rename-B"),
        "{end:?}"
    );
    assert_eq!(end.exe_id, Some(attach_id), "{end:?}");
    let reconciled = render::reconcile_caller_exec(&attach, end);
    assert_eq!(
        reconciled.exe.as_deref(),
        Some(attach.exe.as_deref().unwrap())
    );
    assert_eq!(reconciled.exec_to_exe, None, "{reconciled:?}");
    // Unlink-only: " (deleted)" text, same identity, no exec.
    std::fs::remove_file(&renamed).unwrap();
    let unlinked = resolve_pid_caller(pid, None);
    assert!(
        unlinked
            .exe
            .as_deref()
            .unwrap_or_default()
            .ends_with("rename-B (deleted)"),
        "{unlinked:?}"
    );
    assert_eq!(unlinked.exe_id, Some(attach_id), "{unlinked:?}");
    let reconciled = render::reconcile_caller_exec(&attach, unlinked);
    assert_eq!(reconciled.exec_to_exe, None, "{reconciled:?}");
    assert!(
        child.0.try_wait().unwrap().is_none(),
        "the fixture is still the same live child"
    );
}

/// A gated-exec fixture child, killed and reaped on drop so it never
/// outlives its test even when an assertion fires before the gate
/// opens.
struct GatedFixtureChild(std::process::Child);
impl Drop for GatedFixtureChild {
    fn drop(&mut self) {
        let _ = self.0.kill();
        let _ = self.0.wait();
    }
}

/// Wait until `/proc/<pid>/exe` ends with `needle`, or fail with
/// `what`: the deterministic gate for exec-between-read twins.
fn wait_for_exe_suffix(pid: u32, needle: &str, what: &str) {
    let deadline = Instant::now() + Duration::from_secs(10);
    loop {
        let link = std::fs::read_link(format!("/proc/{pid}/exe"));
        if link.is_ok_and(|link| link.to_string_lossy().ends_with(needle)) {
            return;
        }
        assert!(Instant::now() < deadline, "{what}");
        std::thread::sleep(Duration::from_millis(5));
    }
}

/// Compile a C fixture with `gcc -O0`, like the rename twin.
fn compile_gated_fixture(dir: &std::path::Path, name: &str, source: &str) -> std::path::PathBuf {
    let origin = dir.join(format!("{name}.c"));
    let binary = dir.join(name);
    std::fs::write(&origin, source).unwrap();
    assert!(
        std::process::Command::new("gcc")
            .args(["-O0", "-o"])
            .arg(&binary)
            .arg(&origin)
            .status()
            .unwrap()
            .success(),
        "compiling the {name} fixture"
    );
    binary
}

/// The gated-exec fixture: wait for the gate file, then exec the
/// target image. `argv[1]` is the gate path, `argv[2]` the target.
const GATED_EXEC_SOURCE: &str = r#"#include <unistd.h>
#include <sys/stat.h>
int main(int argc, char **argv) {
    struct stat st;
    if (argc != 3) return 2;
    for (;;) {
        if (stat(argv[1], &st) == 0) break;
        usleep(5000);
    }
    char *const args[] = {argv[2], NULL};
    execv(argv[2], args);
    return 127;
}
"#;

/// The linger fixture, unchanged from the rename twin.
const GATED_LINGER_SOURCE: &str =
    "#include <unistd.h>\nint main(void) { for (;;) pause(); return 0; }\n";

/// Test mirror of the production exit proof in [`resolve_pid_caller`],
/// so gated twins exercise the real proof through the injected seam.
fn twin_proven_exited(pid: u32) -> bool {
    crate::process::process_proven_exited(pid) || crate::process::generation_dead(pid)
}

#[test]
fn resolve_pid_caller_withholds_a_renamed_path_when_an_exec_lands_between_its_reads() {
    // Terminal-acquisition twin: attach coherently reads program A;
    // the still-running A is renamed; the end-of-capture acquisition
    // opens the renamed executable, then the child execs program B
    // before the path and identity are derived through the held
    // descriptor. The coherent pre-exec pair (renamed old path + old
    // identity) must never publish the renamed path as an exec
    // destination: the rename was never an exec, and the observation
    // predates the exec to B.
    let dir = tempfile::tempdir().unwrap();
    let race_a = compile_gated_fixture(dir.path(), "race-A", GATED_EXEC_SOURCE);
    let race_b = compile_gated_fixture(dir.path(), "race-B", GATED_LINGER_SOURCE);
    let gate = dir.path().join("go");
    let mut child = GatedFixtureChild(
        std::process::Command::new(&race_a)
            .arg(&gate)
            .arg(&race_b)
            .die_with_parent()
            .spawn()
            .expect("spawning the gated-exec fixture"),
    );
    let pid = child.0.id();
    wait_for_exe_suffix(pid, "race-A", "the gated fixture never exec'd race-A");
    let pin = crate::process::PidPin::open(pid).expect("pinning the live child");
    let attach = resolve_pid_caller_with(pid, read_exe_observation, twin_proven_exited, || {
        pin.still_the_same()
    });
    assert!(
        attach
            .exe
            .as_deref()
            .unwrap_or_default()
            .ends_with("race-A"),
        "{attach:?}"
    );
    let attach_id = attach
        .exe_id
        .expect("a readable attach exe carries its file identity");
    let renamed = dir.path().join("race-A-renamed");
    std::fs::rename(&race_a, &renamed).unwrap();
    let end = resolve_pid_caller_with(
        pid,
        |path| {
            read_exe_observation_with(path, || {
                std::fs::write(&gate, b"go").unwrap();
                wait_for_exe_suffix(pid, "race-B", "the gated child never exec'd race-B");
            })
        },
        twin_proven_exited,
        || pin.still_the_same(),
    );
    assert!(
        end.exe
            .as_deref()
            .unwrap_or_default()
            .ends_with("race-A-renamed"),
        "{end:?}"
    );
    assert_eq!(
        end.exe_id,
        Some(attach_id),
        "the held descriptor pins the pre-exec object: {end:?}"
    );
    assert!(
        pin.still_the_same(),
        "the lifetime bracket held across the exec"
    );
    let reconciled = render::reconcile_caller_exec(&attach, end);
    assert!(
        reconciled
            .exe
            .as_deref()
            .is_some_and(|exe| exe.ends_with("race-A")),
        "the attach-time name stays: {reconciled:?}"
    );
    assert!(
        reconciled
            .exec_to_exe
            .as_deref()
            .is_none_or(|to| !to.ends_with("race-A-renamed")),
        "the renamed old image was published as an exec destination: {reconciled:?}"
    );
    assert!(
        child.0.try_wait().unwrap().is_none(),
        "the fixture is still the same live child"
    );
}

#[test]
fn resolve_pid_caller_withholds_a_mixed_attach_when_an_exec_lands_between_its_reads() {
    // Attach-acquisition twin: the attach acquisition opens program A,
    // then the child execs program B before the path and identity are
    // derived through the held descriptor. The coherent pre-exec
    // attach (old path + old identity) proves the real A->B exec and
    // names the true destination B.
    let dir = tempfile::tempdir().unwrap();
    let race_a = compile_gated_fixture(dir.path(), "race-A", GATED_EXEC_SOURCE);
    let race_b = compile_gated_fixture(dir.path(), "race-B", GATED_LINGER_SOURCE);
    let gate = dir.path().join("go");
    let mut child = GatedFixtureChild(
        std::process::Command::new(&race_a)
            .arg(&gate)
            .arg(&race_b)
            .die_with_parent()
            .spawn()
            .expect("spawning the gated-exec fixture"),
    );
    let pid = child.0.id();
    wait_for_exe_suffix(pid, "race-A", "the gated fixture never exec'd race-A");
    let pin = crate::process::PidPin::open(pid).expect("pinning the live child");
    let attach = resolve_pid_caller_with(
        pid,
        |path| {
            read_exe_observation_with(path, || {
                std::fs::write(&gate, b"go").unwrap();
                wait_for_exe_suffix(pid, "race-B", "the gated child never exec'd race-B");
            })
        },
        twin_proven_exited,
        || pin.still_the_same(),
    );
    let meta_a = std::fs::metadata(&race_a).expect("statting race-A");
    let meta_b = std::fs::metadata(&race_b).expect("statting race-B");
    assert!(
        attach
            .exe
            .as_deref()
            .unwrap_or_default()
            .ends_with("race-A"),
        "{attach:?}"
    );
    assert_eq!(
        attach.exe_id,
        Some((meta_a.dev(), meta_a.ino())),
        "the held descriptor pins the pre-exec object: {attach:?}"
    );
    let end = resolve_pid_caller_with(pid, read_exe_observation, twin_proven_exited, || {
        pin.still_the_same()
    });
    assert!(
        end.exe.as_deref().unwrap_or_default().ends_with("race-B"),
        "{end:?}"
    );
    assert_eq!(end.exe_id, Some((meta_b.dev(), meta_b.ino())), "{end:?}");
    assert!(
        pin.still_the_same(),
        "the lifetime bracket held across the exec"
    );
    let reconciled = render::reconcile_caller_exec(&attach, end);
    assert!(
        reconciled
            .exec_to_exe
            .as_deref()
            .is_some_and(|to| to.ends_with("race-B")),
        "the real exec to race-B was suppressed by a mixed attach observation: {reconciled:?}"
    );
    assert!(
        child.0.try_wait().unwrap().is_none(),
        "the fixture is still the same live child"
    );
}

#[test]
fn resolve_pid_caller_proves_a_real_exec_without_a_mid_read_exec() {
    // Stable real-exec control for the gated twins: the exec lands
    // strictly between the two acquisitions, so both observations are
    // coherent and the reconcile names the true destination. This
    // passes before and after the coherent-acquisition fix.
    let dir = tempfile::tempdir().unwrap();
    let race_a = compile_gated_fixture(dir.path(), "race-A", GATED_EXEC_SOURCE);
    let race_b = compile_gated_fixture(dir.path(), "race-B", GATED_LINGER_SOURCE);
    let gate = dir.path().join("go");
    let mut child = GatedFixtureChild(
        std::process::Command::new(&race_a)
            .arg(&gate)
            .arg(&race_b)
            .die_with_parent()
            .spawn()
            .expect("spawning the gated-exec fixture"),
    );
    let pid = child.0.id();
    wait_for_exe_suffix(pid, "race-A", "the gated fixture never exec'd race-A");
    let pin = crate::process::PidPin::open(pid).expect("pinning the live child");
    let attach = resolve_pid_caller(pid, Some(&pin));
    assert!(
        attach
            .exe
            .as_deref()
            .unwrap_or_default()
            .ends_with("race-A"),
        "{attach:?}"
    );
    std::fs::write(&gate, b"go").unwrap();
    wait_for_exe_suffix(pid, "race-B", "the gated child never exec'd race-B");
    let end = resolve_pid_caller(pid, Some(&pin));
    assert!(
        end.exe.as_deref().unwrap_or_default().ends_with("race-B"),
        "{end:?}"
    );
    let reconciled = render::reconcile_caller_exec(&attach, end);
    assert!(
        reconciled
            .exec_to_exe
            .as_deref()
            .is_some_and(|to| to.ends_with("race-B")),
        "a clean A->B exec names its destination: {reconciled:?}"
    );
    assert!(
        child.0.try_wait().unwrap().is_none(),
        "the fixture is still the same live child"
    );
}

#[test]
fn reconcile_end_caller_exec_withholds_the_transition_without_a_pin() {
    // N1: a recycled pid with no retained pin must not produce
    // `exec_to_exe` — the end read is unbracketed, so a different
    // device and inode proves no exec. The attach-time identity
    // stays: it still names the program that made the calls.
    let attach = render::CaptureCaller {
        exe: Some("/usr/bin/first".into()),
        exe_unknown_reason: None,
        exe_id: Some((7, 11)),
        exec_to_exe: None,
    };
    let end = render::CaptureCaller {
        exe: Some("/usr/bin/unrelated".into()),
        exe_unknown_reason: None,
        exe_id: Some((7, 12)),
        exec_to_exe: None,
    };
    let reconciled = reconcile_end_caller_exec(&attach, end, false);
    assert_eq!(reconciled.exe.as_deref(), Some("/usr/bin/first"));
    assert_eq!(reconciled.exe_unknown_reason, None);
    assert_eq!(reconciled.exec_to_exe, None, "{reconciled:?}");
}

#[test]
fn reconcile_end_caller_exec_keeps_the_transition_with_a_pin() {
    // Healthy twin: the same two reads bracketed by a retained pin
    // still disclose the exec.
    let attach = render::CaptureCaller {
        exe: Some("/usr/bin/first".into()),
        exe_unknown_reason: None,
        exe_id: Some((7, 11)),
        exec_to_exe: None,
    };
    let end = render::CaptureCaller {
        exe: Some("/usr/bin/second".into()),
        exe_unknown_reason: None,
        exe_id: Some((7, 12)),
        exec_to_exe: None,
    };
    let reconciled = reconcile_end_caller_exec(&attach, end, true);
    assert_eq!(reconciled.exe.as_deref(), Some("/usr/bin/first"));
    assert_eq!(reconciled.exe_unknown_reason, None);
    assert_eq!(
        reconciled.exec_to_exe.as_deref(),
        Some("/usr/bin/second"),
        "{reconciled:?}"
    );
}

/// O11: the never-stop fallback when the named pid's view will not
/// open must not promise a report — a later failure can still abort
/// before anything is reported. It names the cause and the degraded
/// mode instead.
#[test]
fn named_view_fallback_line_promises_no_report() {
    let line = named_view_open_fallback_line(1, "permission denied");
    assert!(line.contains("--pid 1"), "{line}");
    assert!(line.contains("permission denied"), "{line}");
    assert!(!line.contains("reporting"), "no promised report: {line}");
}

/// CLI text: with nothing attached yet, the readiness line says
/// what the capture waits for instead of reading as a failure.
#[test]
fn capture_ready_line_waits_for_the_provider_when_nothing_attached() {
    assert_eq!(
        capture_ready_line(0, true),
        "p11scope: capturing: waiting for the command to load a provider; stop with Ctrl-C"
    );
    assert_eq!(
        capture_ready_line(0, false),
        "p11scope: capturing: waiting for a provider to load; stop with Ctrl-C"
    );
}

/// CLI text: the Selected line lands before the `-v` hint in a
/// concise frame, and at the end of a frame without one.
#[test]
fn selected_line_inserts_before_hint_or_at_end() {
    let hint = crate::cli::VERBOSE_HINT;
    let concise = format!("totals\ncoverage: complete\n{hint}\n");
    assert_eq!(
        insert_before_hint(
            &concise,
            "Selected C_Sign: 2 calls, 0 errors (detail window closed cleanly)"
        ),
        format!(
            "totals\ncoverage: complete\nSelected C_Sign: 2 calls, 0 errors (detail window \
                 closed cleanly)\n{hint}\n"
        ),
        "concise frames keep the hint last"
    );
    let quiet = "totals\ncoverage: complete\n";
    assert_eq!(
        insert_before_hint(
            quiet,
            "Selected C_Sign: 2 calls, 0 errors (detail window closed cleanly)"
        ),
        "totals\ncoverage: complete\nSelected C_Sign: 2 calls, 0 errors (detail window closed \
             cleanly)\n",
        "frames without a hint append the line"
    );
}

#[test]
fn loader_readiness_line_exposes_only_the_active_hook_count() {
    for (count, expected) in [
        (0, "p11scope: loader readiness: 0 active hook(s)"),
        (1, "p11scope: loader readiness: 1 active hook(s)"),
        (2, "p11scope: loader readiness: 2 active hook(s)"),
        (256, "p11scope: loader readiness: 256 active hook(s)"),
    ] {
        assert_eq!(loader_readiness_line(count), expected);
    }
}

/// Startup T1: the recount marker names its milliseconds, or `n/a`
/// when the clock read failed.
#[test]
fn startup_hook_recount_line_names_ms_or_na() {
    assert_eq!(
        startup_hook_recount_line(Some(123)),
        "p11scope: timing: startup hook_recount=123ms"
    );
    assert_eq!(
        startup_hook_recount_line(None),
        "p11scope: timing: startup hook_recount=n/a"
    );
}

/// Startup T1: both capture loops bracket the loader-hook recount
/// with its marker. The loops need a live session, so the bracketing
/// is pinned statically.
#[test]
fn both_capture_loops_bracket_the_hook_recount_with_a_marker() {
    for item in ["fn capture_profile", "fn capture_trace"] {
        let body = crate::test_support::split_sources::item_body("src/run.rs", item);
        let call = "engine.active_loader_hook_count(session)";
        assert_eq!(
            body.matches(call).count(),
            1,
            "the profile and trace loops each recount once"
        );
        let at = body.find(call).expect("recount call");
        let marker = "startup_hook_recount_line(";
        body[at + call.len()..]
            .find(marker)
            .expect("recount marker after the call");
    }
    absent_elsewhere(
        "engine.active_loader_hook_count(session)",
        &["fn capture_profile", "fn capture_trace"],
        "the profile and trace loops each recount once",
    );
    let _ =
        crate::test_support::split_sources::item_body("src/run.rs", "fn startup_hook_recount_line");
    absent_elsewhere(
        "startup_hook_recount_line(",
        &["fn capture_profile", "fn capture_trace"],
        "each recount carries its marker",
    );
}

/// Startup T2: the recount gate returns the count only when
/// diagnostics are on; the off path never runs the recount.
#[test]
fn loader_readiness_hooks_gates_the_recount_on_diagnostics() {
    assert_eq!(
        loader_readiness_hooks(false, || panic!("the off path must not recount")),
        None
    );
    assert_eq!(loader_readiness_hooks(true, || 7), Some(7));
}

/// A0 (R5): the seal-tree measurement runs only when diagnostics
/// are on; the default path never walks the sealed tree.
#[test]
fn seal_value_bytes_gated_on_capture_diagnostics() {
    assert_eq!(
        seal_value_bytes_if_diagnostics(false, || panic!(
            "the default path must not walk the sealed tree"
        )),
        None
    );
    assert_eq!(seal_value_bytes_if_diagnostics(true, || 7), Some(7));
}

/// The sealed size is assigned before the publication error
/// propagates, in both lanes: a rescue always returns the `-o`
/// error, so assigning after the `?` would lose R5 exactly when
/// the rescue ran. Ledger-style per-lane slice.
#[test]
fn sealed_size_is_assigned_before_publication_errors() {
    let profile = crate::test_support::split_sources::item_body("src/run.rs", "fn capture_profile");
    let mut rest = profile;
    for lane in ["profile", "metrics"] {
        let after_publish = rest
            .split_once("publish_streamed_report_with_drop_accounting(")
            .unwrap_or_else(|| panic!("{lane} publish call"))
            .1;
        let (before_propagate, after_propagate) = after_publish
            .split_once(".map_err(|error| terminal_publication_error")
            .unwrap_or_else(|| panic!("{lane} publication error propagation"));
        assert!(
            before_propagate.contains("*seal_value_bytes ="),
            "capture_profile must assign the sealed size before propagating the {lane} publication error, so a rescue still reports R5"
        );
        rest = after_propagate;
    }
}

/// A write error on the last buffered chunk names the same step
/// as a write error elsewhere: the inner `BufWriter` flush
/// reports as a write, while the outer file flush keeps the
/// flushing wording.
#[test]
fn seal_writer_names_the_inner_flush_as_a_write() {
    let writer =
        crate::test_support::split_sources::item_body("src/run.rs", "fn write_json_report");
    assert!(
        writer.contains("writer.flush().context(\"writing profile output\")"),
        "the inner flush must report as a write"
    );
    assert!(
        writer.contains("file.flush().context(\"flushing profile output\")"),
        "the outer file flush keeps the flushing wording"
    );
}

/// Startup T2: both capture loops emit the ready line before the
/// gated loader-readiness line. The loops need a live session, so
/// the order is pinned statically.
#[test]
fn both_capture_loops_emit_readiness_after_the_ready_line() {
    let profile = crate::test_support::split_sources::item_body("src/run.rs", "fn capture_profile");
    let trace = crate::test_support::split_sources::item_body("src/run.rs", "fn capture_trace");
    for (name, body) in [("profile", profile), ("trace", trace)] {
        let mut pos = 0;
        for marker in [
            "capture_ready_line(",
            "loader_readiness_hooks(",
            "loader_readiness_line(",
            "startup_hook_recount_line(",
        ] {
            let at = body[pos..]
                .find(marker)
                .unwrap_or_else(|| panic!("{name} loop lacks {marker}"));
            pos += at + marker.len();
        }
    }
}

/// Per-scope initial-arming order: a `--pid` capture and an owned
/// `run` complete the deferred initial arming (and, in profile, the
/// endpoint selection) before the `capturing:` line, so they have
/// no post-ready window; wide `--system`/`--cgroup` captures keep
/// the completion after the ready line.
/// Both loops re-sync their plan consumers after the completion —
/// its cleanup pass can change the plan silently (no plan-changed
/// tick fires for it), so the semantic state, the tracer, the trace
/// header and the endpoint selection all resolve against the
/// post-completion plan, exactly as when the start armed inline.
/// The completion's stop check honours the `--duration` deadline
/// beside Ctrl-C, so a short duration is not spent inside arming
/// and then overrun. The loops need a live session, so the order
/// is pinned statically; the acceptance transcripts prove it runs.
#[test]
fn capture_loops_arm_before_ready_for_pid_and_owned_run_and_after_for_wide_scopes() {
    let profile = crate::test_support::split_sources::item_body("src/run.rs", "fn capture_profile");
    let trace = crate::test_support::split_sources::item_body("src/run.rs", "fn capture_trace");
    for body in [profile, trace] {
        assert_eq!(
            body.matches("complete_initial_arming(").count(),
            1,
            "the profile and trace loops each complete once"
        );
    }
    absent_elsewhere(
        "complete_initial_arming(",
        &["fn capture_profile", "fn capture_trace"],
        "the profile and trace loops each complete once",
    );
    // Each chain ends at the hook recount: the only other syncs
    // sit in the terminal paths past it, so a missing re-sync fails
    // the chain instead of matching a later one.
    for (name, body, syncs) in [
        ("profile", profile, &["state.sync_plan("][..]),
        (
            "trace",
            trace,
            &["state.sync_plan(", "tracer.sync_plan("][..],
        ),
    ] {
        let mut markers = vec![
            if name == "profile" {
                // The owned `run` child is a direct-child capture:
                // its K0 window opens before `capturing:` too, so
                // a child gated on the line cannot call into the
                // selection-time read.
                "let arm_before_ready = matches!(scope, Scope::Pid(_)) || owned.is_some();"
            } else {
                "let arm_before_ready = matches!(scope, Scope::Pid(_));"
            },
            "if !arm_before_ready {",
            "capture_ready_line(",
            "complete_initial_arming(",
        ];
        markers.extend_from_slice(syncs);
        if name == "profile" {
            // The selection sits between the completion and the
            // pre-ready emission: its detail window is open before
            // `capturing:` on the pid and owned-run paths. The
            // stage only resolves the endpoint; the production
            // open is the broad read that actually opens it.
            markers.push("run_metrics_selection_stage(");
            markers.push("open_k0_production(");
        }
        markers.extend_from_slice(&[
            "if arm_before_ready {",
            "capture_ready_line(",
            "loader_readiness_hooks(",
        ]);
        let mut pos = 0;
        for marker in markers {
            let at = body[pos..]
                .find(marker)
                .unwrap_or_else(|| panic!("{name} loop lacks {marker}"));
            pos += at + marker.len();
        }
        let complete = body.find("complete_initial_arming(").unwrap();
        let call_end = body[complete..]
            .find(")?;")
            .expect("the completion call ends");
        let call = &body[complete..complete + call_end];
        assert!(
            call.contains("interrupted.interrupted()"),
            "{name} completion honours Ctrl-C between views"
        );
        assert!(
            call.contains("duration.is_some_and(|limit| clock.elapsed() >= limit)"),
            "{name} completion honours the duration deadline between views"
        );
    }
    let pid_ready = trace
        .find("if arm_before_ready {")
        .expect("trace emits the pid-scope ready line");
    let header = trace
        .find("trace::header(")
        .expect("trace assembles its header");
    assert!(
        pid_ready < header,
        "the trace header reads the post-completion plan, after the ready line"
    );
}

/// Kernel-found work must not promote early frames: under desktop
/// churn every frame batch queues more unowned pids, so promotion
/// re-runs the full frame pass at the minimum interval instead of
/// the drain cadence and starves newcomer admission itself. The
/// ordinary frame cadence plus between-frame backlog passes service
/// newcomers; neither capture loop may move its frame clock for a
/// discovery hint.
#[test]
fn capture_loops_never_promote_frames_for_kernel_found_work() {
    crate::test_support::split_sources::assert_absent_in_run(
        "take_fast_discovery_frame(",
        "no capture loop consumes a fast-frame promotion hint",
    );
    crate::test_support::split_sources::assert_absent_in_run(
        "request_fast_discovery_frame(",
        "no capture loop moves its frame clock for kernel-found work",
    );
}

#[test]
fn target_exit_marker_says_the_target_exited() {
    assert_eq!(
        target_exit_marker(),
        "p11scope: capture ended: target exited"
    );
}

#[test]
fn target_exit_cleanup_pending_line_shows_only_on_trip() {
    assert_eq!(
        target_exit_cleanup_pending_line(true).as_deref(),
        Some(
            "p11scope: the target exited but its cleanup was still pending with no progress for 6 s; \
                 the capture ends with the calls collected so far"
        )
    );
    assert_eq!(target_exit_cleanup_pending_line(false), None);
}

/// CLI text: an owned run never clears the screen — the child's own
/// output shares the terminal — so no per-frame redraws happen and
/// the final frame prints once, as plain text without escapes.
#[test]
fn owned_run_display_never_clears_and_prints_final_once() {
    let frame = "p11scope - PID scope - up 00:00:01 - mode profile - /bin/false\n";
    let owned = LiveDisplay::for_capture(true);
    assert_eq!(owned.frame_bytes(frame, false), None);
    assert_eq!(owned.frame_bytes(frame, true).as_deref(), Some(frame));
    assert!(
        !owned
            .frame_bytes(frame, true)
            .expect("final frame")
            .contains('\x1b'),
        "owned final frame must carry no escape"
    );
}

/// CLI text: `run` names a nonzero child status on stderr, so a
/// nonzero observer exit is never silent about whose status it is.
/// A clean exit and a handed-back child stay silent.
#[test]
fn nonzero_child_status_renders_its_exit_line() {
    assert_eq!(
        child_exit_status_line(Some(1)).as_deref(),
        Some("command exited with status 1")
    );
    assert_eq!(
        child_exit_status_line(Some(127)).as_deref(),
        Some("command exited with status 127")
    );
    assert_eq!(child_exit_status_line(Some(0)), None);
    assert_eq!(child_exit_status_line(None), None);
}

/// The sink watches the same observation the loop polls: the first
/// observed stop signal raises the shared cancel flag (F4 wiring).
#[test]
fn observed_stop_signal_raises_the_shared_cancel_flag() {
    let interrupted = SignalState::new();
    let cancel = interrupted.cancel_flag();
    assert!(!cancel.load(Ordering::SeqCst));
    interrupted.observe(libc::SIGINT);
    assert!(cancel.load(Ordering::SeqCst));
    assert!(interrupted.interrupted());
}

/// End to end through the profile single-quantum step: two quanta of
/// scripted backlog drain in one readiness tick with re-polls counted.
#[test]
fn live_profile_ready_loop_drains_two_quanta_of_backlog() {
    use crate::events::{EventDrain, LIVE_POLL_QUANTUM, ScriptedRecords};
    let plan = crate::plan::AttachPlan::from_slots(vec![]);
    let mut state = semantics::State::new(&plan);
    let mut tracker = process::Tracker::new();
    let events = (0..2 * LIVE_POLL_QUANTUM).map(|_| call_event());
    let mut drain = EventDrain::over_test_domain(ScriptedRecords::events(events, usize::MAX), 1);
    let budget = ReadyBudget::for_test(usize::MAX, Duration::from_secs(60));

    let outcome = poll_ready(false, &budget, LIVE_POLL_QUANTUM, &mut || false, || {
        drain_profile_events(
            &mut drain,
            &mut state,
            &mut tracker,
            &Scope::Pid(std::process::id()),
            Some(LIVE_POLL_QUANTUM),
        )
    })
    .unwrap();

    assert_eq!(drain.source().remaining(), 0);
    assert_eq!(outcome.repolls, 2);
    assert!(!outcome.may_remain);
    assert!(!outcome.budget_exhausted);
}

/// The line limit still ends live draining: reaching it reports no
/// live backlog, so the readiness loop does not re-poll past it.
#[test]
fn live_trace_ready_loop_stops_at_the_line_limit() {
    use crate::events::{EventDrain, LIVE_POLL_QUANTUM, ScriptedRecords};
    let (mut state, mut tracker, mut tracer) = trace_fixture();
    let mut remaining = Some(2);
    let mut stdout = Vec::new();
    let mut stdout_open = true;
    let mut out_file: Option<Vec<u8>> = None;
    let events = (0..LIVE_POLL_QUANTUM + 3).map(|_| call_event());
    let mut drain = EventDrain::over_test_domain(ScriptedRecords::events(events, usize::MAX), 1);
    let budget = ReadyBudget::for_test(usize::MAX, Duration::from_secs(60));

    let outcome = poll_ready(false, &budget, LIVE_POLL_QUANTUM, &mut || false, || {
        drain_trace_events_from_with_identities(
            &mut drain,
            (
                &mut remaining,
                &mut state,
                &mut tracker,
                &Scope::Pid(std::process::id()),
                &mut tracer,
            ),
            None,
            #[cfg(feature = "h6-reexec-diagnostic")]
            None,
            (&mut stdout, &mut stdout_open, &mut out_file),
            Some(LIVE_POLL_QUANTUM),
        )
    })
    .unwrap();

    assert_eq!(remaining, Some(0));
    assert_eq!(outcome.repolls, 0);
    assert!(!outcome.may_remain);
}
