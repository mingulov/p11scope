//! SPDX-License-Identifier: GPL-3.0-or-later
//! SPDX-FileCopyrightText: 2026 Denis Mingulov <denis@mingulov.com>
//!
//! Negative controls for `scripts/check-callers.py`: the provenance
//! guards must fail closed. Each test builds a scratch tree under the
//! system temp dir (unique per process), runs the committed script
//! against it, and removes the tree. Bounded to seconds; hermetic
//! (`git -c` identity, no network, no user config).
//!
//! Lane-hygiene controls run the script with `--lane-base` (the only
//! mode that judges worktree dirt and committed deltas against the
//! Base: revision); content controls run the default mode, which
//! must ignore committed history and judge the current tree only.

use std::path::{Path, PathBuf};
use std::process::Command;

fn script_path() -> PathBuf {
    PathBuf::from(env!("CARGO_MANIFEST_DIR"))
        .join("scripts")
        .join("check-callers.py")
}

fn scratch_root(tag: &str) -> PathBuf {
    let path = std::env::temp_dir().join(format!(
        "scopekit-hostenv-controls-{tag}-{}-{}",
        std::process::id(),
        std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .expect("clock runs forward")
            .as_nanos()
    ));
    let _ = std::fs::remove_dir_all(&path);
    std::fs::create_dir_all(path.join("src")).expect("scratch src creates");
    std::fs::create_dir_all(path.join("crates/shared/scopekit-hostenv"))
        .expect("scratch lane creates");
    path
}

fn write_callers(root: &Path, base: &str) {
    // Minimal inventory: parses, carries no rows. Battery hits in the
    // scratch sources (if any) would fail as missing rows, which is
    // fine: these controls assert on the hygiene diagnostics.
    std::fs::write(
        root.join("crates/shared/scopekit-hostenv/CALLERS.md"),
        format!("# scratch inventory\n\nBase: `{base}`.\n"),
    )
    .expect("scratch CALLERS.md writes");
}

fn git(root: &Path, args: &[&str]) {
    let status = Command::new("git")
        .args(["-c", "user.email=controls@test", "-c", "user.name=controls"])
        .args(args)
        .current_dir(root)
        .status()
        .expect("git runs in tests");
    assert!(status.success(), "git {args:?} succeeds");
}

fn run_checker(root: &Path, lane_base: bool) -> (bool, String) {
    let mut cmd = Command::new("python3");
    cmd.arg(script_path());
    if lane_base {
        cmd.arg("--lane-base");
    }
    let output = cmd
        .arg(root)
        .env("LC_ALL", "C")
        .output()
        .expect("python3 runs the inventory script");
    let text = format!(
        "{}\n{}",
        String::from_utf8_lossy(&output.stdout),
        String::from_utf8_lossy(&output.stderr)
    );
    (output.status.success(), text)
}

#[test]
fn checker_rejects_committed_product_change() {
    let root = scratch_root("committed");
    let _cleanup = Cleanup { root: root.clone() };
    std::fs::write(root.join("src/output.rs"), "fn main() {}\n").expect("base file writes");
    write_callers(&root, "0000000");
    git(&root, &["init", "-q", "-b", "main"]);
    git(&root, &["add", "-A"]);
    git(&root, &["commit", "-q", "-m", "base"]);
    let base = Command::new("git")
        .args(["rev-parse", "HEAD"])
        .current_dir(&root)
        .output()
        .expect("rev-parse runs");
    assert!(base.status.success());
    let base = String::from_utf8_lossy(&base.stdout).trim().to_string();
    write_callers(&root, &base);
    git(&root, &["add", "-A"]);
    git(&root, &["commit", "-q", "-m", "inventory"]);
    // A committed product-source edit outside the lane (worktree clean).
    std::fs::write(
        root.join("src/output.rs"),
        "fn main() {}\nfn late() { unsafe { libc::getrlimit(0, std::ptr::null_mut()); } }\n",
    )
    .expect("planted edit writes");
    git(&root, &["add", "-A"]);
    git(&root, &["commit", "-q", "-m", "product change"]);
    let (ok, text) = run_checker(&root, true);
    assert!(
        !ok && text.contains("committed product sources differ from base"),
        "committed change must fail the provenance guard, got:\n{text}"
    );
}

fn commit_all(root: &Path, msg: &str) {
    git(root, &["add", "-A"]);
    git(root, &["commit", "-q", "-m", msg]);
}

fn head_sha(root: &Path) -> String {
    let out = Command::new("git")
        .args(["rev-parse", "HEAD"])
        .current_dir(root)
        .output()
        .expect("rev-parse runs");
    assert!(out.status.success());
    String::from_utf8_lossy(&out.stdout).trim().to_string()
}

/// Two-commit fixture: `base_files` land in the base commit, then
/// `head_files` plus an inventory pinned to the base SHA land in HEAD.
/// The committed-manifest/product guards then judge exactly `head_files`.
fn two_commit_fixture(root: &Path, base_files: &[(&str, &str)], head_files: &[(&str, &str)]) {
    for (rel, body) in base_files {
        let full = root.join(rel);
        std::fs::create_dir_all(full.parent().expect("parent exists"))
            .expect("scratch parent creates");
        std::fs::write(&full, body).expect("base file writes");
    }
    git(root, &["init", "-q", "-b", "main"]);
    commit_all(root, "base");
    let base = head_sha(root);
    for (rel, body) in head_files {
        let full = root.join(rel);
        std::fs::create_dir_all(full.parent().expect("parent exists"))
            .expect("scratch parent creates");
        std::fs::write(&full, body).expect("head file writes");
    }
    write_callers(root, &base);
    commit_all(root, "inventory");
}

#[test]
fn checker_rejects_manifest_escape_in_toml() {
    let root = scratch_root("toml");
    let _cleanup = Cleanup { root: root.clone() };
    let base_toml = "[workspace]\nmembers = [\"a\"]\n";
    // Approved member insert plus one smuggled dependency line.
    let head_toml =
        "[workspace]\nmembers = [\"a\", \"crates/shared/scopekit-hostenv\"]\nserde = \"1\"\n";
    two_commit_fixture(
        &root,
        &[("src/x.rs", "fn main() {}\n"), ("Cargo.toml", base_toml)],
        &[("Cargo.toml", head_toml)],
    );
    let (ok, text) = run_checker(&root, true);
    assert!(
        !ok && text.contains("Cargo.toml delta"),
        "smuggled manifest line must fail the provenance guard, got:\n{text}"
    );
}

#[test]
fn checker_rejects_manifest_escape_in_lock() {
    let root = scratch_root("lock");
    let _cleanup = Cleanup { root: root.clone() };
    let base_lock = "# base lock\n";
    let head_lock = "# base lock\n[[package]]\nname = \"scopekit-hostenv\"\nversion = \"0.0.0\"\ndependencies = [\n \"libc\",\n \"p11scope\",\n]\n\nforeign = true\n";
    two_commit_fixture(
        &root,
        &[("src/x.rs", "fn main() {}\n"), ("Cargo.lock", base_lock)],
        &[("Cargo.lock", head_lock)],
    );
    let (ok, text) = run_checker(&root, true);
    assert!(
        !ok && text.contains("non-lane lines"),
        "smuggled lockfile line must fail the provenance guard, got:\n{text}"
    );
}

#[test]
fn checker_sees_past_cfg_test_fn_span() {
    // A `#[cfg(test)]` helper's span must not swallow the following
    // top-level item: the struct's battery hit stays production-visible
    // (an empty inventory then reports it missing, naming the line).
    let root = scratch_root("span");
    let _cleanup = Cleanup { root: root.clone() };
    let src = "pub struct Holder {\n    pub x: usize,\n}\nimpl Holder {\n    #[cfg(test)]\n    pub fn state_for_test(&self) -> usize { self.x }\n}\npub struct FdLease { pub owner: usize }\n";
    two_commit_fixture(&root, &[("src/sw.rs", src)], &[]);
    let (ok, text) = run_checker(&root, false);
    assert!(
        !ok && text.contains("generated CALLERS table drift")
            && text.contains(
                "| `src/sw.rs:8` | pub struct FdLease { pub owner: usize } | fd-lease | prod |"
            ),
        "struct past a cfg(test) fn must stay a production hit the empty table misses, got:\n{text}"
    );
}

#[test]
fn checker_ignores_out_of_scope_test_hit() {
    // A raw `.pin(` in a test-path file outside the lease-file scope is
    // not a battery hit: no blanket row may be demanded for it.
    let root = scratch_root("scope");
    let _cleanup = Cleanup { root: root.clone() };
    let src = "fn t() {\n    let _ = child.pin();\n}\n";
    two_commit_fixture(&root, &[("src/foo_tests.rs", src)], &[]);
    let (ok, text) = run_checker(&root, false);
    assert!(
        ok && text.contains("OK: inventory closed"),
        "out-of-scope test hit must need no blanket row, got:\n{text}"
    );
}

#[test]
fn checker_fails_closed_without_git() {
    let root = scratch_root("nogit");
    let _cleanup = Cleanup { root: root.clone() };
    std::fs::write(root.join("src/output.rs"), "fn main() {}\n").expect("file writes");
    write_callers(&root, "85a4fb307");
    // Deliberately no `git init`: the reviewer's scratch-copy scenario.
    let (ok, text) = run_checker(&root, true);
    assert!(
        !ok && text.contains("git status failed"),
        "missing .git must fail closed, got:\n{text}"
    );
}

#[test]
fn checker_default_mode_ignores_committed_delta() {
    // Default mode judges the current tree only: a committed product
    // change with no battery hits must pass without the lane flag
    // (integrated trees legitimately differ from the lane base).
    let root = scratch_root("delta");
    let _cleanup = Cleanup { root: root.clone() };
    two_commit_fixture(
        &root,
        &[("src/x.rs", "fn main() {}\n")],
        &[("src/x.rs", "fn main() {}\n// integrated-tree edit\n")],
    );
    let (ok, text) = run_checker(&root, false);
    assert!(
        ok && text.contains("OK: inventory closed"),
        "default mode must ignore committed history, got:\n{text}"
    );
}

#[test]
fn checker_lane_flag_accepts_pristine_lane_tree() {
    // Lane-mode green path: a tree whose only delta is the in-lane
    // inventory itself passes with the flag (no product delta, no
    // dirt, no battery hits).
    let root = scratch_root("laneok");
    let _cleanup = Cleanup { root: root.clone() };
    two_commit_fixture(&root, &[("src/x.rs", "fn main() {}\n")], &[]);
    let (ok, text) = run_checker(&root, true);
    assert!(
        ok && text.contains("OK: inventory closed"),
        "pristine lane tree must pass with the flag, got:\n{text}"
    );
}

fn generator_path() -> PathBuf {
    PathBuf::from(env!("CARGO_MANIFEST_DIR"))
        .join("scripts")
        .join("generate-callers.py")
}

fn run_generator(root: &Path, check_only: bool) -> (bool, String) {
    let mut cmd = Command::new("python3");
    cmd.arg(generator_path());
    if check_only {
        cmd.arg("--check");
    }
    let output = cmd
        .arg(root)
        .env("LC_ALL", "C")
        .output()
        .expect("python3 runs the generator script");
    let text = format!(
        "{}\n{}",
        String::from_utf8_lossy(&output.stdout),
        String::from_utf8_lossy(&output.stderr)
    );
    (output.status.success(), text)
}

#[test]
fn checker_rejects_stale_generated_anchor() {
    // The generated table is exact-equality checked against a fresh
    // scanner regeneration: the generated anchor passes, and every
    // tamper of the mechanical cells fails with a diff - a stale
    // anchor shifted onto a neighbouring code line in the same
    // test span (the group-row shape the old gate false-greened),
    // an edited call text, a blank-line anchor and a plain-comment
    // anchor. The blank/comment cases assert the universal
    // line-content messages specifically, so deleting that layer
    // fails this control even though equality would also fail.
    // Editing only the Notes prose column stays green: the gate
    // does not parse it.
    let root = scratch_root("anchor");
    let _cleanup = Cleanup { root: root.clone() };
    std::fs::write(
        root.join("src/foo_tests.rs"),
        "fn t() { unsafe { libc::getrlimit(0, std::ptr::null_mut()); } }\n\
         \n\
         // getrlimit mention in a plain comment\n\
         fn other_fn() { let _ = 1; }\n",
    )
    .expect("scratch source writes");
    std::fs::write(
        root.join("crates/shared/scopekit-hostenv/CALLERS.md"),
        "# scratch inventory\n\nBase: `0000000`.\n",
    )
    .expect("scratch CALLERS.md writes");
    let (gen_ok, gen_text) = run_generator(&root, false);
    assert!(
        gen_ok,
        "generator must build the scratch table, got:\n{gen_text}"
    );
    let callers = root.join("crates/shared/scopekit-hostenv/CALLERS.md");
    let committed = std::fs::read_to_string(&callers).expect("generated CALLERS.md reads");
    assert!(
        committed.contains("`src/foo_tests.rs:1`"),
        "generated row must cite the getrlimit line, got:\n{committed}"
    );
    let (ok, text) = run_checker(&root, false);
    assert!(
        ok && text.contains("OK: inventory closed"),
        "the generated table must pass, got:\n{text}"
    );
    let tamper = |from: &str, to: &str, needle: &str, what: &str| {
        assert!(committed.contains(from), "tamper source {from:?} present");
        std::fs::write(&callers, committed.replace(from, to)).expect("tampered CALLERS.md writes");
        let (ok, text) = run_checker(&root, false);
        assert!(
            !ok && text.contains(needle),
            "{what} must fail with {needle:?}, got:\n{text}"
        );
        std::fs::write(&callers, &committed).expect("restored CALLERS.md writes");
    };
    // Stale anchor on the neighbouring code line, still in the test
    // span: only the equality diff catches this shape.
    tamper(
        "`src/foo_tests.rs:1`",
        "`src/foo_tests.rs:4`",
        "generated CALLERS table drift",
        "stale neighbouring-line anchor",
    );
    tamper(
        "libc::getrlimit(0, std::ptr::null_mut())",
        "libc::getrlimit(9, std::ptr::null_mut())",
        "generated CALLERS table drift",
        "edited call text",
    );
    // Universal blank/comment layer, on non-labelled generated rows.
    tamper(
        "`src/foo_tests.rs:1`",
        "`src/foo_tests.rs:2`",
        "cited line is blank",
        "blank-line anchor",
    );
    tamper(
        "`src/foo_tests.rs:1`",
        "`src/foo_tests.rs:3`",
        "cited line is a plain comment",
        "plain-comment anchor",
    );
    // Prose-only edit: the Notes column is not parsed by the gate.
    std::fs::write(
        &callers,
        committed.replace(
            "`src/foo_tests.rs:1` | fn t() { unsafe { libc::getrlimit(0, std::ptr::null_mut()); } } | rlimit-get | test |  |",
            "`src/foo_tests.rs:1` | fn t() { unsafe { libc::getrlimit(0, std::ptr::null_mut()); } } | rlimit-get | test | hand prose |",
        ),
    )
    .expect("notes-tampered CALLERS.md writes");
    let (ok, text) = run_checker(&root, false);
    assert!(
        ok && text.contains("OK: inventory closed"),
        "a Notes-only edit must stay green (gate does not parse prose), got:\n{text}"
    );
}

fn generated_scratch(tag: &str) -> (PathBuf, PathBuf, String) {
    let root = scratch_root(tag);
    std::fs::write(
        root.join("src/foo_tests.rs"),
        "fn t() { unsafe { libc::getrlimit(0, std::ptr::null_mut()); } }\n\
         \n\
         // getrlimit mention in a plain comment\n\
         fn other_fn() { let _ = 1; }\n",
    )
    .expect("scratch source writes");
    std::fs::write(
        root.join("crates/shared/scopekit-hostenv/CALLERS.md"),
        "# scratch inventory\n\nBase: `0000000`.\n",
    )
    .expect("scratch CALLERS.md writes");
    let (gen_ok, gen_text) = run_generator(&root, false);
    assert!(
        gen_ok,
        "generator must build the scratch table, got:\n{gen_text}"
    );
    let callers = root.join("crates/shared/scopekit-hostenv/CALLERS.md");
    let committed = std::fs::read_to_string(&callers).expect("generated CALLERS.md reads");
    assert!(
        committed.contains("`src/foo_tests.rs:1`"),
        "generated row must cite the getrlimit line, got:\n{committed}"
    );
    let (ok, text) = run_checker(&root, false);
    assert!(
        ok && text.contains("OK: inventory closed"),
        "the generated table must pass, got:\n{text}"
    );
    (root, callers, committed)
}

#[test]
fn checker_rejects_malformed_generated_region() {
    // Every strict-parse refusal in the generated region fails the
    // checker with its own message, not only via the equality diff:
    // malformed markers, a bad header, a missing or duplicated
    // separator, a non-canonical (leading-zero) site, a non-row
    // line, a wrong cell count, an unparseable site cell, an empty
    // region, a duplicate row, a missing cited path and an
    // out-of-range cited line.
    let (root, callers, committed) = generated_scratch("malformed");
    let _cleanup = Cleanup { root: root.clone() };
    let row = "| `src/foo_tests.rs:1` | fn t() { unsafe { libc::getrlimit(0, std::ptr::null_mut()); } } | rlimit-get | test |  |";
    let separator = "|------|------|---------------|-------|-------|";
    let cases: Vec<(&str, String, &str)> = vec![
        (
            "duplicate begin marker",
            committed.replace(
                "<!-- generated:begin -->\n",
                "<!-- generated:begin -->\n<!-- generated:begin -->\n",
            ),
            "generated region markers are malformed",
        ),
        (
            "end marker before begin marker",
            committed
                .replace("<!-- generated:begin -->", "@@SENTINEL@@")
                .replace("<!-- generated:end -->", "<!-- generated:begin -->")
                .replace("@@SENTINEL@@", "<!-- generated:end -->"),
            "generated region markers are malformed",
        ),
        (
            "header mismatch",
            committed.replace("| Site |", "| Siet |"),
            "generated table header mismatch",
        ),
        (
            "separator missing",
            committed.replace(&format!("{separator}\n"), ""),
            "generated table separator mismatch",
        ),
        (
            "separator duplicated",
            committed.replace(row, &format!("{separator}\n{row}")),
            "generated table separator mismatch",
        ),
        (
            "leading-zero site line",
            committed.replace("`src/foo_tests.rs:1`", "`src/foo_tests.rs:01`"),
            "leading zeros",
        ),
        (
            "non-row line in region",
            committed.replace(row, &format!("prose in generated region\n{row}")),
            "not a table row",
        ),
        (
            "wrong cell count",
            committed.replace("| test |  |", "| test |  | extra |"),
            "cells, expected 5",
        ),
        (
            "unparseable site cell",
            committed.replace("`src/foo_tests.rs:1`", "`foo_tests.rs:1`"),
            "unparseable generated site cell",
        ),
        (
            "duplicate generated row",
            committed.replace(row, &format!("{row}\n{row}")),
            "duplicate generated row for",
        ),
        (
            "cited path does not exist",
            committed.replace("`src/foo_tests.rs:1`", "`src/nope_tests.rs:1`"),
            "cited path does not exist: src/nope_tests.rs",
        ),
        (
            "cited line out of range",
            committed.replace("`src/foo_tests.rs:1`", "`src/foo_tests.rs:9999`"),
            "out of range for",
        ),
        (
            "empty generated region",
            "# scratch inventory\n\nBase: `0000000`.\n\n<!-- generated:begin -->\n<!-- generated:end -->\n"
                .to_string(),
            "generated region is empty (no table header)",
        ),
    ];
    for (what, tampered, needle) in &cases {
        assert_ne!(tampered, &committed, "{what}: tamper must change the table");
        std::fs::write(&callers, tampered).expect("tampered CALLERS.md writes");
        let (ok, text) = run_checker(&root, false);
        assert!(
            !ok && text.contains(needle),
            "{what} must fail with {needle:?}, got:\n{text}"
        );
        std::fs::write(&callers, &committed).expect("restored CALLERS.md writes");
    }
    let (ok, text) = run_checker(&root, false);
    assert!(
        ok && text.contains("OK: inventory closed"),
        "the restored table must pass again, got:\n{text}"
    );
}

#[test]
fn generator_check_mode_reports_drift_without_writing() {
    let (root, callers, committed) = generated_scratch("gencheck");
    let _cleanup = Cleanup { root: root.clone() };
    let tampered = committed.replace(
        "libc::getrlimit(0, std::ptr::null_mut())",
        "libc::getrlimit(9, std::ptr::null_mut())",
    );
    assert_ne!(tampered, committed, "tamper must change the table");
    std::fs::write(&callers, &tampered).expect("tampered CALLERS.md writes");
    let (ok, text) = run_generator(&root, true);
    assert!(
        !ok && text.contains("generated CALLERS table drift"),
        "--check on a drifted table must fail with the drift, got:\n{text}"
    );
    assert_eq!(
        std::fs::read_to_string(&callers).expect("CALLERS.md reads after --check"),
        tampered,
        "--check must not write the file"
    );
    std::fs::write(&callers, &committed).expect("restored CALLERS.md writes");
    let (ok, text) = run_generator(&root, true);
    assert!(
        ok && text.contains("generated CALLERS table matches"),
        "--check on the generated table must pass, got:\n{text}"
    );
}

#[test]
fn generator_refuses_malformed_region_without_writing() {
    // A malformed generated region refuses regeneration (file
    // byte-identical) instead of being overwritten: a lone end
    // marker, a duplicated begin marker, a bad header over a
    // present region and a missing separator. The benign empty
    // marker pair is the pre-first-generation wrapper and is
    // filled instead (pinned in the idempotence control).
    let (root, callers, committed) = generated_scratch("genrefuse");
    let _cleanup = Cleanup { root: root.clone() };
    let separator = "|------|------|---------------|-------|-------|";
    let cases: Vec<(&str, String, &str)> = vec![
        (
            "lone end marker",
            committed.replace("<!-- generated:begin -->\n", ""),
            "generated region markers are malformed",
        ),
        (
            "duplicate begin marker",
            committed.replace(
                "<!-- generated:begin -->\n",
                "<!-- generated:begin -->\n<!-- generated:begin -->\n",
            ),
            "generated region markers are malformed",
        ),
        (
            "header mismatch over a present region",
            committed.replace("| Site |", "| Siet |"),
            "generated table header mismatch",
        ),
        (
            "separator missing over a present region",
            committed.replace(&format!("{separator}\n"), ""),
            "generated table separator mismatch",
        ),
    ];
    for (what, tampered, needle) in &cases {
        assert_ne!(tampered, &committed, "{what}: tamper must change the table");
        std::fs::write(&callers, tampered).expect("tampered CALLERS.md writes");
        let (ok, text) = run_generator(&root, false);
        assert!(
            !ok && text.contains(needle) && text.contains("refusing to regenerate"),
            "{what} must refuse with {needle:?}, got:\n{text}"
        );
        assert_eq!(
            std::fs::read_to_string(&callers).expect("CALLERS.md reads after refusal"),
            *tampered,
            "{what}: a refused regeneration must not write the file"
        );
        std::fs::write(&callers, &committed).expect("restored CALLERS.md writes");
    }
}

#[test]
fn generator_regeneration_is_idempotent_and_preserves_notes() {
    // First generation fills the benign empty marker pair; a second
    // regeneration over a Notes-edited table is byte-identical
    // (Notes carried, mechanical cells unchanged) and stays green.
    let root = scratch_root("genidem");
    let _cleanup = Cleanup { root: root.clone() };
    std::fs::write(
        root.join("src/foo_tests.rs"),
        "fn t() { unsafe { libc::getrlimit(0, std::ptr::null_mut()); } }\n",
    )
    .expect("scratch source writes");
    let callers = root.join("crates/shared/scopekit-hostenv/CALLERS.md");
    std::fs::write(
        &callers,
        "# scratch inventory\n\nBase: `0000000`.\n\n<!-- generated:begin -->\n<!-- generated:end -->\n",
    )
    .expect("empty-region CALLERS.md writes");
    let (gen_ok, gen_text) = run_generator(&root, false);
    assert!(
        gen_ok,
        "generator must fill the empty marker pair, got:\n{gen_text}"
    );
    let generated = std::fs::read_to_string(&callers).expect("generated CALLERS.md reads");
    assert!(
        generated.contains("`src/foo_tests.rs:1`"),
        "generated row must cite the getrlimit line, got:\n{generated}"
    );
    let with_notes = generated.replace(
        "`src/foo_tests.rs:1` | fn t() { unsafe { libc::getrlimit(0, std::ptr::null_mut()); } } | rlimit-get | test |  |",
        "`src/foo_tests.rs:1` | fn t() { unsafe { libc::getrlimit(0, std::ptr::null_mut()); } } | rlimit-get | test | hand prose |",
    );
    assert_ne!(with_notes, generated, "notes edit must change the table");
    std::fs::write(&callers, &with_notes).expect("notes CALLERS.md writes");
    for round in 1..=2 {
        let (gen_ok, gen_text) = run_generator(&root, false);
        assert!(
            gen_ok,
            "regeneration round {round} must succeed, got:\n{gen_text}"
        );
        assert_eq!(
            std::fs::read_to_string(&callers).expect("CALLERS.md reads after regeneration"),
            with_notes,
            "regeneration round {round} must be byte-identical and preserve Notes"
        );
    }
    let (ok, text) = run_checker(&root, false);
    assert!(
        ok && text.contains("OK: inventory closed"),
        "the regenerated table must pass, got:\n{text}"
    );
}

#[test]
fn checker_and_generator_refuse_grep_failure() {
    // A degraded grep (exit > 1, here: the whole `src/` tree is
    // gone) is a hard refusal in both scripts, never a truncated
    // scan blessed as authoritative: the checker names the grep
    // failure and the generator refuses without writing.
    let (root, callers, committed) = generated_scratch("grepfs");
    let _cleanup = Cleanup { root: root.clone() };
    std::fs::remove_dir_all(root.join("src")).expect("scratch src removes");
    let (ok, text) = run_checker(&root, false);
    assert!(
        !ok && text.contains("grep failed"),
        "a grep failure must fail the checker naming the grep failure, got:\n{text}"
    );
    let (gen_ok, gen_text) = run_generator(&root, false);
    assert!(
        !gen_ok && gen_text.contains("grep failed"),
        "a grep failure must refuse the generator naming the grep failure, got:\n{gen_text}"
    );
    assert_eq!(
        std::fs::read_to_string(&callers).expect("CALLERS.md reads after grep refusal"),
        committed,
        "a grep-failed regeneration must not write the file"
    );
}

#[test]
fn checker_ignores_string_only_syntax_token() {
    // A syntax token that appears only inside a string literal is
    // message text, not a call site: `.expect("readdir")` rows
    // nothing, while the real `libc::readdir(...)` call rows prod.
    // Literal patterns (the `/proc/self/fd` path handed to
    // `read_dir`) still match string content by design.
    let root = scratch_root("strtoken");
    let _cleanup = Cleanup { root: root.clone() };
    std::fs::write(
        root.join("src/dev.rs"),
        "fn f(d: &str) { let _ = std::fs::read_dir(d).expect(\"readdir\"); }\n\
         fn g(p: *mut libc::DIR) { unsafe { libc::readdir(p) }; }\n\
         fn h() { let _ = std::fs::read_dir(\"/proc/self/fd\"); }\n",
    )
    .expect("scratch source writes");
    std::fs::write(
        root.join("crates/shared/scopekit-hostenv/CALLERS.md"),
        "# scratch inventory\n\nBase: `0000000`.\n",
    )
    .expect("scratch CALLERS.md writes");
    let (gen_ok, gen_text) = run_generator(&root, false);
    assert!(
        gen_ok,
        "generator must build the scratch table, got:\n{gen_text}"
    );
    let committed = std::fs::read_to_string(root.join("crates/shared/scopekit-hostenv/CALLERS.md"))
        .expect("generated CALLERS.md reads");
    assert!(
        committed.contains("`src/dev.rs:2`") && committed.contains("close-readdir | prod"),
        "the real readdir call must row as prod, got:\n{committed}"
    );
    assert!(
        committed.contains("`src/dev.rs:3`") && committed.contains("fd-self-fd | prod"),
        "the /proc/self/fd literal must row as prod, got:\n{committed}"
    );
    assert!(
        !committed.contains("`src/dev.rs:1`"),
        "the string-only readdir token must row nothing, got:\n{committed}"
    );
    let (ok, text) = run_checker(&root, false);
    assert!(
        ok && text.contains("OK: inventory closed"),
        "the generated table must pass, got:\n{text}"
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
