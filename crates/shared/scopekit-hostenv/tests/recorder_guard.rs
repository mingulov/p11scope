//! SPDX-License-Identifier: GPL-3.0-or-later
//! SPDX-FileCopyrightText: 2026 Denis Mingulov <denis@mingulov.com>
//!
//! Controls for the recorder's source guards
//! (`scripts/record-parity.sh`). Tamper tests run the script with
//! `--lane-base`: a drifted record-from source must be refused with
//! the base-blob diagnostic, not recorded as if it were base
//! behaviour. Default mode records from the current tree, so the
//! positive twin asserts `--check-sources` succeeds on the
//! integrated tree (whose sources legitimately differ from the lane
//! base). Each test builds a sparse shared clone of the lane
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

/// Restore every guarded file to its pinned blob. The pins span
/// two eras (lane base plus the later render split), so the bytes
/// come from the objects themselves; no single commit carries all
/// eleven.
fn restore_pinned_blobs(root: &Path) {
    for (blob, file) in PINS {
        let bytes = Command::new("git")
            .args(["cat-file", "-p", blob])
            .current_dir(root)
            .output()
            .expect("git cat-file runs");
        assert!(bytes.status.success(), "pinned blob {blob} exists");
        std::fs::write(root.join(file), &bytes.stdout).expect("pinned bytes write");
    }
}

/// Pinned-blob fixture plus one committed extra line in `tamper_file`.
/// Committed (not worktree dirt) so the cleanliness gate passes and
/// the blob guard is the check under test. Restoring the pins first
/// keeps the tamper the ONLY drift: on integrated trees render.rs
/// already differs from its pin, which would otherwise shadow a
/// later tamper in the script's loop order.
fn tampered_fixture(tag: &str, tamper_file: &str) -> PathBuf {
    let root = pristine_fixture(tag);
    restore_pinned_blobs(&root);
    let target = root.join(tamper_file);
    let mut body = std::fs::read_to_string(&target).expect("guarded file reads");
    body.push_str("// recorder-guard probe tamper\n");
    std::fs::write(&target, body).expect("tamper writes");
    git(&root, &["add", "-A"]);
    git(&root, &["commit", "-q", "-m", "tamper guarded source"]);
    root
}

fn run_recorder(root: &Path, extra_args: &[&str]) -> (Option<i32>, String) {
    let mut cmd = Command::new("sh");
    cmd.arg(script_path())
        .args(extra_args)
        .current_dir(root)
        .env("LC_ALL", "C");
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
    let (code, text) = run_recorder(&root, &["--lane-base"]);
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
    // Positive twin for the default mode: the current tree records
    // after the cleanliness gate even though its sources differ from
    // the lane base blobs.
    let root = pristine_fixture("pristine");
    let _cleanup = Cleanup { root: root.clone() };
    let (code, text) = run_recorder(&root, &["--check-sources"]);
    assert!(
        code == Some(0) && text.contains("sources: current tree clean"),
        "pristine tree must pass --check-sources, got exit {code:?}:\n{text}"
    );
}

/// The script's pinned (blob, file) table, mirrored for the lane-mode
/// green-path fixture below.
const PINS: &[(&str, &str)] = &[
    (
        "ea01958c4fef89acc432a6fa6cedb9f965af2e5b",
        "src/fd_budget.rs",
    ),
    ("ef96710ff6a17d14ec20dd6986e48adcba7fffa7", "src/caps.rs"),
    (
        "2ec0d4c08c18640c75a318bbbf5b59f61142bbe6",
        "src/process_access.rs",
    ),
    (
        "8532679cbc287617cdb77eea2d3e6aaebdd2d59d",
        "src/discovery/sweep_attribution.rs",
    ),
    ("4aee9d85c456266dd096f1d1b5bedbcd89fd0f8a", "src/userns.rs"),
    ("0ae2b8bb03a1de2e8fce49d705c292f32eae18e0", "src/render.rs"),
    (
        "efad5d89e07457764fe1b085375197afed781b01",
        "src/render/causes.rs",
    ),
    (
        "a6fc3bdccdce73a5fed63cf030ea15a84b656abc",
        "src/render/discovery.rs",
    ),
    (
        "bc36882c1ac624e6a06b9d3fc6c4beb68ffee0be",
        "src/render/json.rs",
    ),
    (
        "50f593ffb83f2f69f62ced3091308795f49915f0",
        "src/render/live.rs",
    ),
    (
        "3e118aad1ad3ed4c33ee5d8d1887cbe82c06f20c",
        "src/render/verdict.rs",
    ),
];

#[test]
fn recorder_lane_check_accepts_exact_pinned_sources() {
    // Lane-mode green path: materialize the exact pinned blobs into
    // the fixture (no single commit carries all eleven, so the bytes
    // come from the objects themselves) and the flag-mode probe must
    // verify them. A wrong pin fails here while the tamper-only
    // controls above would still pass.
    let root = pristine_fixture("pinned");
    let _cleanup = Cleanup { root: root.clone() };
    restore_pinned_blobs(&root);
    git(&root, &["add", "-A"]);
    git(&root, &["commit", "-q", "-m", "restore pinned sources"]);
    let (code, text) = run_recorder(&root, &["--lane-base", "--check-sources"]);
    assert!(
        code == Some(0) && text.contains("base blobs verified"),
        "pinned sources must pass lane --check-sources, got exit {code:?}:\n{text}"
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
