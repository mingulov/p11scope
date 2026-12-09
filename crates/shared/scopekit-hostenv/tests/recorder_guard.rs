//! SPDX-License-Identifier: GPL-3.0-or-later
//! SPDX-FileCopyrightText: 2026 Denis Mingulov <denis@mingulov.com>
//!
//! Negative controls for the recorder's exact-base guard
//! (`scripts/record-parity.sh`): a drifted record-from source must be
//! refused with the base-blob diagnostic, not recorded as if it were
//! base behaviour. Each test builds a sparse shared clone of the lane
//! worktree (no object copy, eleven files since M1.12), commits a tamper to one
//! guarded file — committed so the cleanliness gate passes and the
//! blob guard is the check under test — and runs the committed script.
//! Bounded to seconds (the script fails before any cargo runs);
//! hermetic (`git -c` identity, local clone only).

use std::path::{Path, PathBuf};
use std::process::Command;

fn lane_worktree_root() -> PathBuf {
    PathBuf::from(env!("CARGO_MANIFEST_DIR"))
        .ancestors()
        .nth(3)
        .expect("worktree root three up from the lane")
        .to_path_buf()
}

fn script_path() -> PathBuf {
    PathBuf::from(env!("CARGO_MANIFEST_DIR"))
        .join("scripts")
        .join("record-parity.sh")
}

const GUARDED: &[&str] = &[
    "src/userns.rs",
    "src/render.rs",
    "src/render/causes.rs",
    "src/render/discovery.rs",
    "src/render/json.rs",
    "src/render/live.rs",
    "src/render/verdict.rs",
    "src/fd_budget.rs",
    "src/caps.rs",
    "src/process_access.rs",
    "src/discovery/sweep_attribution.rs",
];

fn scratch_root(tag: &str) -> PathBuf {
    std::env::temp_dir().join(format!(
        "scopekit-hostenv-guard-{tag}-{}-{}",
        std::process::id(),
        std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .expect("clock runs forward")
            .as_nanos()
    ))
}

fn git(root: &Path, args: &[&str]) {
    let status = Command::new("git")
        .args(["-c", "user.email=controls@test", "-c", "user.name=controls"])
        .args(args)
        .current_dir(root)
        .status()
        .expect("git runs in tests");
    assert!(
        status.success(),
        "git {args:?} succeeds in {}",
        root.display()
    );
}

/// Sparse shared clone of the lane worktree with exactly the guarded
/// files checked out at the lane HEAD: pristine (status-clean). Eleven
/// files since the M1.12 render split (root plus five children).
fn pristine_fixture(tag: &str) -> PathBuf {
    let root = scratch_root(tag);
    let _ = std::fs::remove_dir_all(&root);
    let parent = root.parent().expect("temp dir has a parent");
    let name = root
        .file_name()
        .expect("scratch has a name")
        .to_string_lossy()
        .into_owned();
    let status = Command::new("git")
        .args(["clone", "-q", "--shared", "--no-checkout"])
        .arg(lane_worktree_root())
        .arg(&name)
        .current_dir(parent)
        .status()
        .expect("sparse clone runs");
    assert!(status.success(), "sparse clone succeeds");
    git(&root, &["sparse-checkout", "init", "--no-cone"]);
    let mut set = vec!["sparse-checkout", "set"];
    set.extend_from_slice(GUARDED);
    git(&root, &set);
    git(&root, &["checkout", "-q", "HEAD"]);
    root
}

/// Pristine fixture plus one committed extra line in `tamper_file`.
/// Committed (not worktree dirt) so the cleanliness gate passes and
/// the blob guard is the check under test.
fn tampered_fixture(tag: &str, tamper_file: &str) -> PathBuf {
    let root = pristine_fixture(tag);
    let target = root.join(tamper_file);
    let mut body = std::fs::read_to_string(&target).expect("guarded file reads");
    body.push_str("// recorder-guard probe tamper\n");
    std::fs::write(&target, body).expect("tamper writes");
    git(&root, &["add", "-A"]);
    git(&root, &["commit", "-q", "-m", "tamper guarded source"]);
    root
}

fn run_recorder(root: &Path, extra_arg: Option<&str>) -> (Option<i32>, String) {
    let mut cmd = Command::new("sh");
    cmd.arg(script_path()).current_dir(root).env("LC_ALL", "C");
    if let Some(flag) = extra_arg {
        cmd.arg(flag);
    }
    let output = cmd.output().expect("sh runs the recorder script");
    let text = format!(
        "{}\n{}",
        String::from_utf8_lossy(&output.stdout),
        String::from_utf8_lossy(&output.stderr)
    );
    (output.status.code(), text)
}

fn assert_refused(tamper_file: &str) {
    let tag: String = tamper_file
        .chars()
        .filter(|c| c.is_ascii_alphanumeric())
        .collect();
    let root = tampered_fixture(&tag, tamper_file);
    let _cleanup = Cleanup { root: root.clone() };
    let (code, text) = run_recorder(&root, None);
    assert!(
        code == Some(2) && text.contains("want base blob") && text.contains(tamper_file),
        "drifted {tamper_file} must be refused by the base-blob guard (exit 2 + filename), got exit {code:?}:\n{text}"
    );
}

#[test]
fn recorder_refuses_drifted_userns_source() {
    assert_refused("src/userns.rs");
}

#[test]
fn recorder_refuses_drifted_render_source() {
    assert_refused("src/render.rs");
}

#[test]
fn recorder_refuses_drifted_render_causes_source() {
    assert_refused("src/render/causes.rs");
}

#[test]
fn recorder_refuses_drifted_render_discovery_source() {
    assert_refused("src/render/discovery.rs");
}

#[test]
fn recorder_refuses_drifted_render_json_source() {
    assert_refused("src/render/json.rs");
}

#[test]
fn recorder_refuses_drifted_render_live_source() {
    assert_refused("src/render/live.rs");
}

#[test]
fn recorder_refuses_drifted_render_verdict_source() {
    assert_refused("src/render/verdict.rs");
}

#[test]
fn recorder_refuses_drifted_fd_budget_source() {
    assert_refused("src/fd_budget.rs");
}

#[test]
fn recorder_refuses_drifted_caps_source() {
    assert_refused("src/caps.rs");
}

#[test]
fn recorder_refuses_drifted_process_access_source() {
    assert_refused("src/process_access.rs");
}

#[test]
fn recorder_refuses_drifted_sweep_attribution_source() {
    assert_refused("src/discovery/sweep_attribution.rs");
}

#[test]
fn recorder_check_sources_accepts_pristine_tree() {
    // Positive twin: the pinned hashes themselves must be right. A
    // wrong pin fails here (exit 2 + blob diagnostic) while the
    // tamper-only controls above would still pass.
    let root = pristine_fixture("pristine");
    let _cleanup = Cleanup { root: root.clone() };
    let (code, text) = run_recorder(&root, Some("--check-sources"));
    assert!(
        code == Some(0) && text.contains("base blobs verified"),
        "pristine tree must pass --check-sources, got exit {code:?}:\n{text}"
    );
}

struct Cleanup {
    root: PathBuf,
}

impl Drop for Cleanup {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.root);
    }
}
