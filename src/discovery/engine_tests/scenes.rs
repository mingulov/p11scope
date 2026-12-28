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
