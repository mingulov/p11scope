//! SPDX-License-Identifier: GPL-3.0-or-later
//! SPDX-FileCopyrightText: 2026 Denis Mingulov
//! Scenes that many engine tests start from. A test shows what differs.

use super::*;
use crate::cli::ScopeArg;

/// A `profile` capture of `scope` with every other option at its default.
pub(super) fn capture_args(scope: ScopeArg) -> CaptureArgs {
    CaptureArgs {
        track_short_lived: false,
        verbose: false,
        quiet: false,
        kind: crate::cli::Kind::Profile,
        modules: vec![],
        exclude_modules: vec![],
        manifests: vec![],
        prearm_modules: vec![],
        module_only: vec![],
        hooks: HookRegistry::builtin(),
        scope,
        metrics: false,
        counter_mode: None,
        select_endpoint: None,
        duration: None,
        out: None,
        output_owner: None,
        out_is_stdout: false,
        max_events: None,
        ring_bytes: None,
        drain_interval: None,
        max_scan_pids: None,
        unsafe_requested: false,
        allow_confined_uretprobe: false,
        attach_backend: BackendSelection::default(),
        count_internal_calls: false,
    }
}

/// A directory that stands for a cgroup listing `members`.
pub(super) fn members_dir(members: &[u32]) -> tempfile::TempDir {
    let dir = tempfile::tempdir().expect("a scope directory");
    let listing: String = members.iter().map(|pid| format!("{pid}\n")).collect();
    std::fs::write(dir.path().join("cgroup.procs"), listing).expect("a cgroup.procs");
    dir
}

/// Discovery of the cgroup at `dir` under `max_scan_pids`.
pub(super) fn discover_cgroup(dir: &std::path::Path, max_scan_pids: Option<usize>) -> Engine {
    let scope = crate::scope::cgroup(dir).expect("open scope directory");
    let args = CaptureArgs {
        max_scan_pids,
        ..capture_args(ScopeArg::Cgroup(dir.to_path_buf()))
    };
    Engine::discover(&args, &scope, None).expect("the cgroup captures")
}

/// `count` sleeping children, each parked before this returns: a child that has
/// not reached `sleep` still maps the test binary and would scan as a provider
/// carrier. Each one is killed and reaped on drop.
pub(super) fn parked_sleeps(count: usize) -> Vec<ParkedSleep> {
    (0..count)
        .map(|_| ParkedSleep::spawn_parked(std::process::Command::new("sleep").arg("600")))
        .collect()
}

/// The held `file`, seen at `path`, as the learning drain reports it after
/// `pkcs11-tool` loaded it.
pub(super) fn learned_candidate(
    file: std::fs::File,
    stamp: scopekit_identity::Stamp,
    path: &std::path::Path,
) -> crate::fanotify::LearnedCandidate {
    crate::fanotify::LearnedCandidate {
        file,
        stamp,
        display_path: path.to_string_lossy().into_owned(),
        kernel: None,
        loader_exe: Some("/usr/bin/pkcs11-tool".to_string()),
        loader_unknown_reason: None,
        run_learned: false,
        proving_retained: false,
        loader_pid: None,
    }
}

/// A system capture with the library at `path` queued as a learned candidate
/// and not yet serviced. The sender stands for the live drain: dropping it
/// models drain death.
pub(super) fn queue_learned(
    path: &std::path::Path,
) -> (
    Engine,
    scopekit_identity::Stamp,
    std::sync::mpsc::SyncSender<crate::fanotify::LearnMsg>,
) {
    queue_learned_as(path, |_| {})
}

/// `queue_learned` with what `change` makes different about the candidate.
pub(super) fn queue_learned_as(
    path: &std::path::Path,
    change: impl FnOnce(&mut crate::fanotify::LearnedCandidate),
) -> (
    Engine,
    scopekit_identity::Stamp,
    std::sync::mpsc::SyncSender<crate::fanotify::LearnMsg>,
) {
    let file = std::fs::File::open(path).unwrap();
    let stamp = crate::fanotify::file_generation(&file).unwrap();
    let mut candidate = learned_candidate(file, stamp, path);
    change(&mut candidate);
    let mut engine = Engine::empty();
    engine.inputs.scope = Scope::System;
    let tx = hand_candidate(&mut engine, candidate);
    (engine, stamp, tx)
}

/// Gives `engine` a drain channel that already holds `candidate`.
pub(super) fn hand_candidate(
    engine: &mut Engine,
    candidate: crate::fanotify::LearnedCandidate,
) -> std::sync::mpsc::SyncSender<crate::fanotify::LearnMsg> {
    let (tx, rx) = std::sync::mpsc::sync_channel(8);
    tx.send(crate::fanotify::LearnMsg::Candidate(candidate))
        .unwrap();
    engine.set_learned_rx_for_test(rx);
    tx
}
