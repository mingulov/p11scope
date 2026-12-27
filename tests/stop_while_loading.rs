//! SPDX-License-Identifier: GPL-3.0-or-later
//! SPDX-FileCopyrightText: 2026 Denis Mingulov
//! A stop signal while `p11scope profile` and `run` load their probes: the
//! command ends cleanly with a report without calls and nothing attached.

use std::path::{Path, PathBuf};
use std::process::{Child, Command, Output, Stdio};
use std::time::{Duration, Instant};
use support::DieWithParent as _;

#[allow(dead_code)]
mod support;

const STOPPED: &str = "stopped before the probes were attached";

fn softhsm() -> &'static str {
    [
        "/usr/lib/x86_64-linux-gnu/softhsm/libsofthsm2.so",
        "/usr/lib64/pkcs11/libsofthsm2.so",
    ]
    .into_iter()
    .find(|path| Path::new(path).is_file())
    .expect("SoftHSM not installed (probed Debian and Fedora paths)")
}

fn spawn(command: &mut Command) -> Child {
    command
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .die_with_parent()
        .spawn()
        .expect("spawn")
}

/// SIGTERM while the capture object's programs load: its maps are there (the
/// kernel probes before it hold only a few) and more are still to come.
fn stop_while_loading(mut child: Child) -> Output {
    let fds = PathBuf::from(format!("/proc/{}/fd", child.id()));
    let count = |name: &str| {
        std::fs::read_dir(&fds).map_or(0, |entries| {
            entries
                .filter_map(|entry| std::fs::read_link(entry.ok()?.path()).ok())
                .filter(|target| target.to_string_lossy().ends_with(name))
                .count()
        })
    };
    let deadline = Instant::now() + Duration::from_secs(60);
    while count("bpf-map") < 40 || count("bpf-prog") < 3 {
        assert!(Instant::now() < deadline, "no loading was seen");
        assert!(child.try_wait().unwrap().is_none(), "ended before loading");
        std::thread::sleep(Duration::from_millis(1));
    }
    // SAFETY: our own child, not reaped yet.
    assert_eq!(unsafe { libc::kill(child.id() as i32, libc::SIGTERM) }, 0);
    child.wait_with_output().expect("wait")
}

/// The report's claims, the same for every command.
fn check(output: &Output, report: &Path, exit: i32) -> serde_json::Value {
    let stderr = String::from_utf8_lossy(&output.stderr);
    let stdout = String::from_utf8_lossy(&output.stdout);
    assert_eq!(output.status.code(), Some(exit), "{stderr}");
    assert!(stderr.contains(STOPPED), "{stderr}");
    for wrong in ["capturing:", "unavailable (", "failed to open"] {
        assert!(!stderr.contains(wrong), "{wrong}: {stderr}");
    }
    // `run` leaves stdout to the command and reports on stderr.
    let shown = format!("{stdout}{stderr}");
    assert!(
        shown.contains("Stopped before the probes were attached"),
        "{shown}"
    );
    assert!(!stdout.contains("unavailable ("), "{stdout}");
    let json: serde_json::Value =
        serde_json::from_slice(&std::fs::read(report).expect("report file")).unwrap();
    let evidence = &json["evidence"];
    assert_eq!(evidence["attached_probes"], 0, "{evidence}");
    assert_eq!(evidence["attach_failures"], serde_json::json!([]));
    let calls: u64 = json["functions"]
        .as_array()
        .expect("functions")
        .iter()
        .map(|row| row["calls"].as_u64().unwrap())
        .sum();
    assert_eq!(calls, 0);
    json
}

fn profile(mode: &[&str]) {
    let dir = tempfile::tempdir().unwrap();
    let report = dir.path().join("report.json");
    // The target has the provider loaded, so there are functions to watch.
    let mut target = Command::new("sleep");
    target.arg("600").env("LD_PRELOAD", softhsm());
    let mut target = support::ChildGuard::new(spawn(&mut target));
    let output = stop_while_loading(spawn(
        Command::new(env!("CARGO_BIN_EXE_p11scope"))
            .args(["profile", "--pid", &target.child.id().to_string()])
            .args(["--module", softhsm(), "-o"])
            .arg(&report)
            .args(mode),
    ));
    let _ = target.child.kill();
    let json = check(&output, &report, 0);
    assert_ne!(json["evidence"]["slots"], 0, "nothing was planned: {json}");
}

#[test]
#[ignore = "privileged: loads BPF; run as root with --ignored --test-threads=1"]
fn privileged_profile_stopped_while_loading_ends_cleanly() {
    profile(&[]);
}

#[test]
#[ignore = "privileged: loads BPF; run as root with --ignored --test-threads=1"]
fn privileged_profile_counters_stopped_while_loading_ends_cleanly() {
    profile(&["--mode", "metrics", "--counter-mode", "counts"]);
    profile(&[
        "--mode",
        "metrics",
        "--counter-mode",
        "latency",
        "--select-endpoint",
        "C_Initialize",
    ]);
}

#[test]
#[ignore = "privileged: loads BPF; run as root with --ignored --test-threads=1"]
fn privileged_run_stopped_while_loading_never_starts_the_command() {
    for mode in [&[][..], &["--mode", "metrics", "--counter-mode", "counts"]] {
        let dir = tempfile::tempdir().unwrap();
        let report = dir.path().join("report.json");
        let marker = dir.path().join("ran");
        let output = stop_while_loading(spawn(
            Command::new(env!("CARGO_BIN_EXE_p11scope"))
                .args(["run", "--module", softhsm(), "-o"])
                .arg(&report)
                .args(mode)
                .args(["--", "touch"])
                .arg(&marker),
        ));
        assert!(!marker.exists(), "the command ran");
        check(&output, &report, 1);
    }
}
