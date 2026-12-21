//! SPDX-License-Identifier: GPL-3.0-or-later
//! SPDX-FileCopyrightText: 2026 Denis Mingulov <denis@mingulov.com>
//! CLI end-to-end tests over scratch git repositories: the file set from
//! `git diff --name-status`, contents from revisions, `kind`'s reverse
//! lookup, and exit codes.

use std::path::PathBuf;
use std::process::Command;
use std::sync::atomic::{AtomicU64, Ordering};

static COUNTER: AtomicU64 = AtomicU64::new(0);

/// A scratch git repository under the process temp directory.
struct Scratch {
    dir: PathBuf,
}

impl Scratch {
    fn new(name: &str) -> Scratch {
        let id = COUNTER.fetch_add(1, Ordering::SeqCst);
        let dir =
            std::env::temp_dir().join(format!("movecheck-{}-{}-{}", name, std::process::id(), id));
        std::fs::create_dir_all(&dir).unwrap();
        git(&dir, &["init", "-q", "-b", "main", "."]);
        git(&dir, &["config", "user.name", "movecheck-test"]);
        git(&dir, &["config", "user.email", "movecheck@example.com"]);
        git(&dir, &["config", "commit.gpgsign", "false"]);
        Scratch { dir }
    }

    fn write(&self, rel: &str, text: &str) {
        let path = self.dir.join(rel);
        std::fs::create_dir_all(path.parent().unwrap()).unwrap();
        std::fs::write(&path, text).unwrap();
    }

    fn commit(&self, message: &str) {
        git(&self.dir, &["add", "-A"]);
        git(&self.dir, &["commit", "-qm", message]);
    }

    /// Run the movecheck binary in this repository.
    fn run(&self, args: &[&str]) -> Output {
        self.run_in(".", args)
    }

    /// Run the movecheck binary from `subdir` of this repository: git
    /// discovery anchors at the top level, so the verdict must equal
    /// the root run.
    fn run_in(&self, subdir: &str, args: &[&str]) -> Output {
        let bin = env!("CARGO_BIN_EXE_movecheck");
        let output = Command::new(bin)
            .args(args)
            .current_dir(self.dir.join(subdir))
            .output()
            .unwrap();
        Output {
            code: output.status.code().unwrap_or(-1),
            stdout: String::from_utf8_lossy(&output.stdout).into_owned(),
            stderr: String::from_utf8_lossy(&output.stderr).into_owned(),
        }
    }
}

struct Output {
    code: i32,
    stdout: String,
    stderr: String,
}

fn git(dir: &std::path::Path, args: &[&str]) {
    let status = Command::new("git")
        .args(args)
        .current_dir(dir)
        .status()
        .unwrap();
    assert!(status.success(), "git {args:?} failed in {}", dir.display());
}

const SPDX: &str = "// SPDX-License-Identifier: GPL-3.0-or-later\n// SPDX-FileCopyrightText: 2026 Denis Mingulov <denis@mingulov.com>\n";

/// Commit a recipe split: base with two functions, head with one moved to
/// a child. Returns the scratch repo at the split commit.
fn split_repo(name: &str) -> Scratch {
    let repo = Scratch::new(name);
    repo.write(
        "src/parent.rs",
        &format!("{SPDX}fn helper() -> u32 {{\n    1\n}}\n\npub fn top() -> u32 {{\n    2\n}}\n"),
    );
    repo.commit("base");
    repo.write(
        "src/parent.rs",
        &format!("{SPDX}mod child;\n\nuse self::child::*;\n\npub fn top() -> u32 {{\n    2\n}}\n"),
    );
    repo.write(
        "src/parent/child.rs",
        &format!("{SPDX}//! split-from: src/parent.rs\nuse super::*;\n\nfn helper() -> u32 {{\n    1\n}}\n"),
    );
    repo.commit("split");
    repo
}

#[test]
fn cli_verify_move_only_exits_zero() {
    let repo = split_repo("verify-ok");
    let out = repo.run(&["--base", "HEAD~1", "--head", "HEAD"]);
    assert_eq!(
        out.code, 0,
        "stdout:\n{}\nstderr:\n{}",
        out.stdout, out.stderr
    );
    assert!(out.stdout.contains("verdict: MOVE-ONLY"), "{}", out.stdout);
    assert!(out.stdout.contains("moved: 1"), "{}", out.stdout);
}

#[test]
fn cli_verify_violation_reports_json() {
    let repo = split_repo("verify-json");
    repo.write(
        "src/parent/child.rs",
        &format!("{SPDX}//! split-from: src/parent.rs\nuse super::*;\n\nfn helper() -> u32 {{\n    2\n}}\n"),
    );
    repo.commit("edit");
    let out = repo.run(&["--base", "HEAD~1", "--head", "HEAD", "--json"]);
    assert_eq!(
        out.code, 1,
        "stdout:\n{}\nstderr:\n{}",
        out.stdout, out.stderr
    );
    let json: serde_json::Value = serde_json::from_str(&out.stdout).unwrap();
    assert_eq!(json["schema"], "p11scope-movecheck/1");
    assert_eq!(json["move_only"], false);
    assert_eq!(json["violations"][0]["kind"], "ChangedTokens");
    assert_eq!(json["files"].as_array().unwrap().len(), 1);
}

#[test]
fn cli_verify_nested_private_to_super_is_violation() {
    // R7 chain rule end to end: a private item inside an inline module
    // widened to `pub(super)` in the child is a real widening (the
    // pre-move scope was `inner`, the post-move scope is the whole
    // child), never a silent MOVE-ONLY.
    let repo = Scratch::new("verify-nested-vis");
    repo.write(
        "src/parent.rs",
        &format!(
            "{SPDX}fn top() -> u32 {{\n    2\n}}\n\nmod inner {{\n    fn secret() -> u32 {{\n        7\n    }}\n}}\n"
        ),
    );
    repo.commit("base");
    repo.write(
        "src/parent.rs",
        &format!("{SPDX}mod child;\n\nfn top() -> u32 {{\n    2\n}}\n"),
    );
    repo.write(
        "src/parent/child.rs",
        &format!(
            "{SPDX}//! split-from: src/parent.rs\n\nmod inner {{\n    pub(super) fn secret() -> u32 {{\n        7\n    }}\n}}\n"
        ),
    );
    repo.commit("head");
    let out = repo.run(&["--base", "HEAD~1", "--head", "HEAD"]);
    assert_eq!(
        out.code, 1,
        "stdout:\n{}\nstderr:\n{}",
        out.stdout, out.stderr
    );
    assert!(out.stdout.contains("VisibilityWidened"), "{}", out.stdout);
    assert!(
        out.stdout.contains("verdict: 1 VIOLATIONS"),
        "{}",
        out.stdout
    );
}

/// The occupant a nested `#[path]` load walks through (probe P15):
/// without it the nested child does not load at all.
fn write_occupant(repo: &Scratch) {
    repo.write("src/parent/m/occupant.rs", SPDX);
}

fn write_edge_manifest(repo: &Scratch) {
    repo.write("src/lib.rs", &format!("{SPDX}pub mod parent;\n"));
    repo.write(
        "Cargo.toml",
        "[package]\nname = \"edge\"\nversion = \"0.1.0\"\nedition = \"2021\"\n",
    );
}

#[test]
fn cli_verify_nested_outside_module_refuses() {
    // A facade in the declaration module cannot recreate a path from
    // anywhere else: the root `pub fn helper` loses `edge::parent::helper`
    // and must refuse, never verify MOVE-ONLY.
    let repo = Scratch::new("verify-nested-outside");
    write_edge_manifest(&repo);
    write_occupant(&repo);
    repo.write(
        "src/parent.rs",
        &format!("{SPDX}pub fn helper() -> u32 {{\n    1\n}}\n\npub mod m {{}}\n"),
    );
    repo.commit("base");
    repo.write(
        "src/parent.rs",
        &format!(
            "{SPDX}pub mod m {{\n    #[path = \"../child.rs\"]\n    mod child;\n    pub use self::child::helper;\n}}\n"
        ),
    );
    repo.write(
        "src/parent/child.rs",
        &format!("{SPDX}//! split-from: src/parent.rs\npub fn helper() -> u32 {{\n    1\n}}\n"),
    );
    repo.commit("head");
    let out = repo.run(&["--base", "HEAD~1", "--head", "HEAD"]);
    assert_eq!(
        out.code, 2,
        "stdout:\n{}\nstderr:\n{}",
        out.stdout, out.stderr
    );
    assert!(
        out.stderr.contains(
            "not provable as pure move: fn `helper` moved from outside the declaration module"
        ),
        "{}",
        out.stderr
    );
}

#[test]
fn cli_verify_nested_needs_reimport_refuses() {
    // Removing `String` from `m` rebinds the unchanged caller through
    // the prelude; without a same-module re-import the move refuses.
    let repo = Scratch::new("verify-nested-reimport");
    write_edge_manifest(&repo);
    write_occupant(&repo);
    repo.write(
        "src/parent.rs",
        &format!(
            "{SPDX}mod m {{\n    struct String;\n    pub fn caller() -> usize {{\n        core::mem::size_of::<String>()\n    }}\n}}\n\npub fn entry() -> usize {{\n    m::caller()\n}}\n"
        ),
    );
    repo.commit("base");
    repo.write(
        "src/parent.rs",
        &format!(
            "{SPDX}mod m {{\n    #[path = \"../child.rs\"]\n    mod child;\n    pub fn caller() -> usize {{\n        core::mem::size_of::<String>()\n    }}\n}}\n\npub fn entry() -> usize {{\n    m::caller()\n}}\n"
        ),
    );
    repo.write(
        "src/parent/child.rs",
        &format!("{SPDX}//! split-from: src/parent.rs\npub(super) struct String;\n"),
    );
    repo.commit("head");
    let out = repo.run(&["--base", "HEAD~1", "--head", "HEAD"]);
    assert_eq!(
        out.code, 2,
        "stdout:\n{}\nstderr:\n{}",
        out.stdout, out.stderr
    );
    assert!(
        out.stderr
            .contains("not provable as pure move: struct `String` needs a same-module re-import"),
        "{}",
        out.stderr
    );
}

#[test]
fn cli_verify_nested_reimport_stays_move_only() {
    // The healthy control: the same move with the original-scope
    // re-import keeps the caller's binding and stays move-only.
    let repo = Scratch::new("verify-nested-healthy");
    write_edge_manifest(&repo);
    write_occupant(&repo);
    repo.write(
        "src/parent.rs",
        &format!(
            "{SPDX}mod m {{\n    struct String;\n    pub fn caller() -> usize {{\n        core::mem::size_of::<String>()\n    }}\n}}\n\npub fn entry() -> usize {{\n    m::caller()\n}}\n"
        ),
    );
    repo.commit("base");
    repo.write(
        "src/parent.rs",
        &format!(
            "{SPDX}mod m {{\n    #[path = \"../child.rs\"]\n    mod child;\n    use self::child::String;\n    pub fn caller() -> usize {{\n        core::mem::size_of::<String>()\n    }}\n}}\n\npub fn entry() -> usize {{\n    m::caller()\n}}\n"
        ),
    );
    repo.write(
        "src/parent/child.rs",
        &format!("{SPDX}//! split-from: src/parent.rs\npub(super) struct String;\n"),
    );
    repo.commit("head");
    let out = repo.run(&["--base", "HEAD~1", "--head", "HEAD"]);
    assert_eq!(
        out.code, 0,
        "stdout:\n{}\nstderr:\n{}",
        out.stdout, out.stderr
    );
    assert!(out.stdout.contains("verdict: MOVE-ONLY"), "{}", out.stdout);
}

#[test]
fn cli_verify_nested_pubin_import_refuses() {
    // A `pub(in …)`-visible import inside the nested declaring module
    // is not proven visible there, so the move refuses (false red).
    let repo = Scratch::new("verify-nested-pubin");
    write_edge_manifest(&repo);
    write_occupant(&repo);
    repo.write(
        "src/parent.rs",
        &format!(
            "{SPDX}mod m {{\n    pub(in crate::parent::m) fn helper() -> u32 {{\n        1\n    }}\n    pub fn caller() -> u32 {{\n        helper()\n    }}\n}}\n"
        ),
    );
    repo.commit("base");
    repo.write(
        "src/parent.rs",
        &format!(
            "{SPDX}mod m {{\n    #[path = \"../child.rs\"]\n    mod child;\n    pub(in crate::parent::m) use self::child::helper;\n    pub fn caller() -> u32 {{\n        helper()\n    }}\n}}\n"
        ),
    );
    repo.write(
        "src/parent/child.rs",
        &format!(
            "{SPDX}//! split-from: src/parent.rs\npub(in crate::parent::m) fn helper() -> u32 {{\n    1\n}}\n"
        ),
    );
    repo.commit("head");
    let out = repo.run(&["--base", "HEAD~1", "--head", "HEAD"]);
    assert_eq!(
        out.code, 2,
        "stdout:\n{}\nstderr:\n{}",
        out.stdout, out.stderr
    );
    assert!(
        out.stderr
            .contains("helper import of helper from child child is not visible in src/parent.rs"),
        "{}",
        out.stderr
    );
}

#[test]
fn cli_verify_empty_diff_is_usage_error() {
    let repo = split_repo("verify-empty");
    let out = repo.run(&["--base", "HEAD", "--head", "HEAD"]);
    assert_eq!(
        out.code, 2,
        "stdout:\n{}\nstderr:\n{}",
        out.stdout, out.stderr
    );
    assert!(out.stderr.contains("no .rs files"), "{}", out.stderr);
}

#[test]
fn cli_verify_non_rs_diff_is_usage_error() {
    let repo = split_repo("verify-nonrs");
    repo.write("notes.txt", "just words\n");
    repo.commit("notes");
    let out = repo.run(&["--base", "HEAD~1", "--head", "HEAD"]);
    assert_eq!(
        out.code, 2,
        "stdout:\n{}\nstderr:\n{}",
        out.stdout, out.stderr
    );
    assert!(out.stderr.contains("no .rs files"), "{}", out.stderr);
}

#[test]
fn cli_verify_unknown_revision_is_git_error() {
    let repo = split_repo("verify-badrev");
    let out = repo.run(&["--base", "no-such-rev", "--head", "HEAD"]);
    assert_eq!(
        out.code, 2,
        "stdout:\n{}\nstderr:\n{}",
        out.stdout, out.stderr
    );
    assert!(out.stderr.contains("git diff"), "{}", out.stderr);
}

#[test]
fn cli_items_lists_inventory() {
    let repo = split_repo("items");
    let out = repo.run(&["items", "src/parent.rs"]);
    assert_eq!(
        out.code, 0,
        "stdout:\n{}\nstderr:\n{}",
        out.stdout, out.stderr
    );
    assert!(
        out.stdout
            .starts_with("kind\tname\tstart\tend\tlines\tcfg\tvis\tenvelope\n"),
        "{}",
        out.stdout
    );
    assert!(out.stdout.contains("fn\ttop\t"), "{}", out.stdout);
    assert!(out.stdout.contains("mod\tchild\t"), "{}", out.stdout);
}

#[test]
fn cli_kind_prints_plain_row() {
    let repo = split_repo("kind-plain");
    let out = repo.run(&["kind", "src/parent.rs"]);
    assert_eq!(
        out.code, 0,
        "stdout:\n{}\nstderr:\n{}",
        out.stdout, out.stderr
    );
    assert!(out.stdout.contains("row: module-file"), "{}", out.stdout);
    assert!(out.stdout.contains("path-loaded: no"), "{}", out.stdout);
    assert!(out.stdout.contains("decl: mod <child>;"), "{}", out.stdout);
    assert!(
        out.stdout.contains("child-dir: src/parent/"),
        "{}",
        out.stdout
    );
}

#[test]
fn cli_kind_detects_path_loaded_roots() {
    let repo = Scratch::new("kind-path");
    repo.write(
        "Cargo.toml",
        "[package]\nname = \"t\"\nversion = \"0.0.0\"\n",
    );
    repo.write(
        "src/lib.rs",
        &format!("{SPDX}#[path = \"mapped.rs\"]\npub mod mapped;\n"),
    );
    repo.write(
        "src/mapped.rs",
        &format!("{SPDX}pub fn f() -> u32 {{\n    1\n}}\n"),
    );
    repo.commit("base");
    let out = repo.run(&["kind", "src/mapped.rs"]);
    assert_eq!(
        out.code, 0,
        "stdout:\n{}\nstderr:\n{}",
        out.stdout, out.stderr
    );
    assert!(out.stdout.contains("path-loaded: yes"), "{}", out.stdout);
    assert!(
        out.stdout
            .contains("decl: #[path = \"mapped/<child>.rs\"] mod <child>;"),
        "{}",
        out.stdout
    );
    let out = repo.run(&["kind", "src/lib.rs"]);
    assert_eq!(out.code, 0, "{}", out.stderr);
    assert!(out.stdout.contains("path-loaded: no"), "{}", out.stdout);
}

#[test]
fn cli_kind_marks_loader_through_inline_path() {
    let repo = Scratch::new("kind-inline-path");
    repo.write(
        "Cargo.toml",
        "[package]\nname = \"t\"\nversion = \"0.0.0\"\n",
    );
    repo.write(
        "src/lib.rs",
        &format!(
            "{SPDX}#[path = \"custom\"]\npub mod outer {{\n    #[path = \"engine/parent.rs\"]\n    pub mod parent;\n}}\n"
        ),
    );
    repo.write(
        "src/custom/engine/parent.rs",
        &format!("{SPDX}pub fn f() -> u32 {{\n    1\n}}\n"),
    );
    repo.commit("base");
    let out = repo.run(&["kind", "src/custom/engine/parent.rs"]);
    assert_eq!(
        out.code, 0,
        "stdout:\n{}\nstderr:\n{}",
        out.stdout, out.stderr
    );
    assert!(out.stdout.contains("path-loaded: yes"), "{}", out.stdout);
}

#[test]
fn cli_kind_prints_test_root_row() {
    let repo = Scratch::new("kind-tests");
    repo.write(
        "Cargo.toml",
        "[package]\nname = \"t\"\nversion = \"0.0.0\"\n",
    );
    repo.write(
        "tests/foo.rs",
        &format!("{SPDX}#[test]\nfn works() {{\n    assert!(true);\n}}\n"),
    );
    repo.commit("base");
    let out = repo.run(&["kind", "tests/foo.rs"]);
    assert_eq!(
        out.code, 0,
        "stdout:\n{}\nstderr:\n{}",
        out.stdout, out.stderr
    );
    assert!(out.stdout.contains("row: test-root"), "{}", out.stdout);
    assert!(
        out.stdout
            .contains("decl: #[path = \"foo/<child>.rs\"] mod <child>;"),
        "{}",
        out.stdout
    );
}

#[test]
fn cli_kind_missing_file_is_usage_error() {
    let repo = split_repo("kind-missing");
    let out = repo.run(&["kind", "src/nope.rs"]);
    assert_eq!(out.code, 2, "{}", out.stdout);
    assert!(out.stderr.contains("does not exist"), "{}", out.stderr);
}

#[test]
fn cli_where_maps_items_to_files() {
    let repo = split_repo("where");
    let out = repo.run(&[
        "where",
        "--base",
        "HEAD~1",
        "--head",
        "HEAD",
        "src/parent.rs",
    ]);
    assert_eq!(
        out.code, 0,
        "stdout:\n{}\nstderr:\n{}",
        out.stdout, out.stderr
    );
    assert!(
        out.stdout
            .contains("fn helper [(root)] -> src/parent/child.rs:"),
        "{}",
        out.stdout
    );
    assert!(
        out.stdout.contains("fn top [(root)] -> src/parent.rs:"),
        "{}",
        out.stdout
    );
}

#[test]
fn cli_rejects_unknown_flags() {
    let repo = split_repo("flags");
    let out = repo.run(&["--base", "HEAD~1", "--head", "HEAD", "--frobnicate"]);
    assert_eq!(out.code, 2, "{}", out.stdout);
    assert!(
        out.stderr.contains("unknown flag --frobnicate"),
        "{}",
        out.stderr
    );
}

#[test]
fn cli_version_reports() {
    let repo = split_repo("version");
    let out = repo.run(&["--version"]);
    assert_eq!(out.code, 0, "{}", out.stderr);
    assert!(out.stdout.starts_with("movecheck "), "{}", out.stdout);
}

#[test]
fn cli_help_prints() {
    let repo = split_repo("help");
    let out = repo.run(&["--help"]);
    assert_eq!(out.code, 0, "{}", out.stderr);
    assert!(out.stdout.contains("usage:"), "{}", out.stdout);
}

#[test]
fn cli_bare_is_usage_error() {
    let repo = split_repo("bare");
    let out = repo.run(&[]);
    assert_eq!(out.code, 2, "{}", out.stdout);
    assert!(out.stderr.contains("usage:"), "{}", out.stderr);
}

#[test]
fn cli_unknown_subcommand_names_it() {
    let repo = split_repo("subcommand");
    let out = repo.run(&["frobnicate"]);
    assert_eq!(out.code, 2, "{}", out.stdout);
    assert!(
        out.stderr.contains("unknown subcommand frobnicate"),
        "{}",
        out.stderr
    );
}

#[test]
fn cli_items_rejects_bad_args() {
    let repo = split_repo("items-args");
    let out = repo.run(&["items"]);
    assert_eq!(out.code, 2, "{}", out.stdout);
    assert!(out.stderr.contains("usage:"), "{}", out.stderr);
    let out = repo.run(&["items", "--base", "HEAD", "src/parent.rs"]);
    assert_eq!(out.code, 2, "{}", out.stdout);
    assert!(out.stderr.contains("usage:"), "{}", out.stderr);
    let out = repo.run(&["items", "--head", "HEAD", "src/parent.rs"]);
    assert_eq!(out.code, 2, "{}", out.stdout);
    assert!(out.stderr.contains("usage:"), "{}", out.stderr);
}

#[test]
fn cli_kind_rejects_bad_args() {
    let repo = split_repo("kind-args");
    let out = repo.run(&["kind"]);
    assert_eq!(out.code, 2, "{}", out.stdout);
    assert!(out.stderr.contains("usage:"), "{}", out.stderr);
    let out = repo.run(&["kind", "--base", "HEAD", "src/parent.rs"]);
    assert_eq!(out.code, 2, "{}", out.stdout);
    assert!(out.stderr.contains("usage:"), "{}", out.stderr);
}

#[test]
fn cli_kind_accepts_explicit_rev() {
    let repo = split_repo("kind-rev");
    let out = repo.run(&["kind", "--rev", "HEAD", "src/parent.rs"]);
    assert_eq!(
        out.code, 0,
        "stdout:\n{}\nstderr:\n{}",
        out.stdout, out.stderr
    );
    assert!(out.stdout.contains("row: module-file"), "{}", out.stdout);
}

#[test]
fn cli_kind_detects_multiline_path_loader() {
    let repo = Scratch::new("kind-multiline");
    repo.write(
        "Cargo.toml",
        "[package]\nname = \"t\"\nversion = \"0.0.0\"\n",
    );
    repo.write(
        "src/lib.rs",
        &format!("{SPDX}#[path =\n    \"mapped.rs\"]\npub mod mapped;\n"),
    );
    repo.write(
        "src/mapped.rs",
        &format!("{SPDX}pub fn f() -> u32 {{\n    1\n}}\n"),
    );
    repo.commit("base");
    let out = repo.run(&["kind", "src/mapped.rs"]);
    assert_eq!(
        out.code, 0,
        "stdout:\n{}\nstderr:\n{}",
        out.stdout, out.stderr
    );
    assert!(out.stdout.contains("path-loaded: yes"), "{}", out.stdout);
}

#[test]
fn cli_kind_refuses_absolute_loader() {
    // Devin's abs-kind probe: an absolute `#[path]` value cannot be mapped
    // to the repository reliably (different checkouts disagree), so the
    // lookup refuses instead of missing the root and accepting the plain
    // `mod` trap.
    let repo = Scratch::new("kind-absolute");
    repo.write(
        "src/lib.rs",
        &format!("{SPDX}#[path = \"/var/tmp/repo/src/loaded.rs\"]\nmod loaded;\n"),
    );
    repo.write(
        "src/loaded.rs",
        &format!("{SPDX}pub fn f() -> u32 {{\n    1\n}}\n"),
    );
    repo.commit("base");
    let out = repo.run(&["kind", "src/loaded.rs"]);
    assert_eq!(
        out.code, 2,
        "stdout:\n{}\nstderr:\n{}",
        out.stdout, out.stderr
    );
    assert!(out.stderr.contains("absolute"), "{}", out.stderr);
}

#[test]
fn cli_kind_detects_multiline_cfg_attr_loader() {
    let repo = Scratch::new("kind-cfgattr");
    repo.write(
        "Cargo.toml",
        "[package]\nname = \"t\"\nversion = \"0.0.0\"\n",
    );
    repo.write(
        "src/lib.rs",
        &format!("{SPDX}#[cfg_attr(\n    unix,\n    path = \"mapped.rs\"\n)]\npub mod mapped;\n"),
    );
    repo.write(
        "src/mapped.rs",
        &format!("{SPDX}pub fn f() -> u32 {{\n    1\n}}\n"),
    );
    repo.commit("base");
    let out = repo.run(&["kind", "src/mapped.rs"]);
    assert_eq!(
        out.code, 0,
        "stdout:\n{}\nstderr:\n{}",
        out.stdout, out.stderr
    );
    assert!(out.stdout.contains("path-loaded: yes"), "{}", out.stdout);
}

#[test]
fn cli_verify_multiline_loader_rejects_plain_decl() {
    // A genuinely path-loaded root (multiline loader) with a plain
    // `mod child;` is the R4 trap: the declaration resolves beside the
    // root instead of under its stem directory.
    let repo = Scratch::new("verify-multiline");
    repo.write(
        "Cargo.toml",
        "[package]\nname = \"t\"\nversion = \"0.0.0\"\n",
    );
    repo.write(
        "src/lib.rs",
        &format!("{SPDX}#[path =\n    \"engine/parent.rs\"]\nmod parent;\n"),
    );
    repo.write(
        "src/engine/parent.rs",
        &format!("{SPDX}fn helper() -> u32 {{\n    1\n}}\n\npub fn top() -> u32 {{\n    2\n}}\n"),
    );
    repo.commit("base");
    repo.write(
        "src/engine/parent.rs",
        &format!("{SPDX}mod child;\n\npub fn top() -> u32 {{\n    2\n}}\n"),
    );
    repo.write(
        "src/engine/parent/child.rs",
        &format!("{SPDX}//! split-from: src/engine/parent.rs\nfn helper() -> u32 {{\n    1\n}}\n"),
    );
    repo.commit("split");
    let out = repo.run(&["--base", "HEAD~1", "--head", "HEAD"]);
    assert_eq!(
        out.code, 1,
        "stdout:\n{}\nstderr:\n{}",
        out.stdout, out.stderr
    );
    assert!(out.stdout.contains("WrongDeclForm"), "{}", out.stdout);
    assert!(out.stdout.contains("resolves to"), "{}", out.stdout);
}

#[test]
fn cli_verify_path_form_split_in_loaded_root_is_move_only() {
    // A path-loaded root split with the `#[path]` declaration form
    // proves move-only end to end: the reverse lookup marks the root
    // loaded and the declaration resolves to the tied child.
    let repo = Scratch::new("verify-pathform");
    repo.write(
        "Cargo.toml",
        "[package]\nname = \"t\"\nversion = \"0.0.0\"\n",
    );
    repo.write(
        "src/lib.rs",
        &format!("{SPDX}#[path = \"engine/parent.rs\"]\nmod parent;\n"),
    );
    repo.write(
        "src/engine/parent.rs",
        &format!("{SPDX}fn helper() -> u32 {{\n    1\n}}\n\npub fn top() -> u32 {{\n    2\n}}\n"),
    );
    repo.commit("base");
    repo.write(
        "src/engine/parent.rs",
        &format!(
            "{SPDX}#[path = \"parent/child.rs\"]\nmod child;\n\npub fn top() -> u32 {{\n    2\n}}\n"
        ),
    );
    repo.write(
        "src/engine/parent/child.rs",
        &format!("{SPDX}//! split-from: src/engine/parent.rs\nfn helper() -> u32 {{\n    1\n}}\n"),
    );
    repo.commit("split");
    let out = repo.run(&["--base", "HEAD~1", "--head", "HEAD"]);
    assert_eq!(
        out.code, 0,
        "stdout:\n{}\nstderr:\n{}",
        out.stdout, out.stderr
    );
    assert!(out.stdout.contains("MOVE-ONLY"), "{}", out.stdout);
}

#[test]
fn cli_verify_absolute_loader_refuses_trap() {
    // Devin's abs-verify probe: the root is loaded through an absolute
    // `#[path]` in an unchanged file, an unrelated sibling child.rs
    // exists, and the split adds a plain `mod child;`. The reverse
    // lookup refuses on the absolute value instead of missing the root
    // and validating the wrong child.
    let repo = Scratch::new("verify-absolute");
    repo.write(
        "src/lib.rs",
        &format!("{SPDX}#[path = \"/var/tmp/repo/src/loaded.rs\"]\nmod loaded;\n"),
    );
    repo.write(
        "src/loaded.rs",
        &format!("{SPDX}fn helper() -> u32 {{\n    1\n}}\n\npub fn top() -> u32 {{\n    2\n}}\n"),
    );
    repo.write(
        "src/child.rs",
        &format!("{SPDX}pub fn staying() -> u32 {{\n    9\n}}\n"),
    );
    repo.commit("base");
    repo.write(
        "src/loaded.rs",
        &format!("{SPDX}mod child;\n\npub fn top() -> u32 {{\n    2\n}}\n"),
    );
    repo.write(
        "src/loaded/child.rs",
        &format!("{SPDX}//! split-from: src/loaded.rs\nfn helper() -> u32 {{\n    1\n}}\n"),
    );
    repo.commit("split");
    let out = repo.run(&["--base", "HEAD~1", "--head", "HEAD"]);
    assert_eq!(
        out.code, 2,
        "stdout:\n{}\nstderr:\n{}",
        out.stdout, out.stderr
    );
    assert!(out.stderr.contains("absolute"), "{}", out.stderr);
}

#[test]
fn cli_kind_refuses_loader_shape_in_macro_tokens() {
    // A loader shape inside macro tokens may expand at any module
    // position: the lookup refuses rather than resolving it against the
    // wrong directory.
    let repo = Scratch::new("kind-macro");
    repo.write(
        "src/lib.rs",
        &format!("{SPDX}macro_rules! loader {{\n    () => {{ #[path = \"mapped.rs\"] pub mod mapped; }};\n}}\nloader!();\n"),
    );
    repo.write(
        "src/mapped.rs",
        &format!("{SPDX}pub fn f() -> u32 {{\n    1\n}}\n"),
    );
    repo.commit("base");
    let out = repo.run(&["kind", "src/mapped.rs"]);
    assert_eq!(
        out.code, 2,
        "stdout:\n{}\nstderr:\n{}",
        out.stdout, out.stderr
    );
    assert!(
        out.stderr.contains("expansion position unprovable"),
        "{}",
        out.stderr
    );
}

#[test]
fn cli_kind_ignores_macro_without_loader_shape() {
    // The healthy twin: a macro with no loader shape changes nothing.
    let repo = Scratch::new("kind-macro-plain");
    repo.write(
        "src/lib.rs",
        &format!(
            "{SPDX}macro_rules! loader {{\n    () => {{ pub mod mapped; }};\n}}\nloader!();\n"
        ),
    );
    repo.write(
        "src/mapped.rs",
        &format!("{SPDX}pub fn f() -> u32 {{\n    1\n}}\n"),
    );
    repo.commit("base");
    let out = repo.run(&["kind", "src/mapped.rs"]);
    assert_eq!(
        out.code, 0,
        "stdout:\n{}\nstderr:\n{}",
        out.stdout, out.stderr
    );
    assert!(out.stdout.contains("path-loaded: no"), "{}", out.stdout);
}

#[test]
fn cli_kind_detects_inline_loader_in_module_file() {
    // Devin's probe shape: in `src/lib.rs`, `mod outer { #[path =
    // "engine/parent.rs"] mod parent; }` loads `src/outer/engine/parent.rs`
    // by directory ownership, not beside `lib.rs`. The lookup models
    // that rule and reports the root path-loaded.
    let repo = Scratch::new("kind-inline");
    repo.write(
        "Cargo.toml",
        "[package]\nname = \"t\"\nversion = \"0.0.0\"\n",
    );
    repo.write(
        "src/lib.rs",
        &format!("{SPDX}mod outer {{\n    #[path = \"engine/parent.rs\"]\n    mod parent;\n}}\n"),
    );
    repo.write(
        "src/outer/engine/parent.rs",
        &format!("{SPDX}pub fn f() -> u32 {{\n    1\n}}\n"),
    );
    repo.commit("base");
    let out = repo.run(&["kind", "src/outer/engine/parent.rs"]);
    assert_eq!(
        out.code, 0,
        "stdout:\n{}\nstderr:\n{}",
        out.stdout, out.stderr
    );
    assert!(out.stdout.contains("path-loaded: yes"), "{}", out.stdout);
}

#[test]
fn cli_kind_detects_inline_loader_in_mod_rs() {
    // Same rule inside a `mod.rs` file, where the base directory is the
    // file's own directory plus the inline chain.
    let repo = Scratch::new("kind-inline-modrs");
    repo.write(
        "Cargo.toml",
        "[package]\nname = \"t\"\nversion = \"0.0.0\"\n",
    );
    repo.write("src/lib.rs", &format!("{SPDX}mod outer;\n"));
    repo.write(
        "src/outer/mod.rs",
        &format!("{SPDX}mod inner {{\n    #[path = \"leaf.rs\"]\n    mod leaf;\n}}\n"),
    );
    repo.write(
        "src/outer/inner/leaf.rs",
        &format!("{SPDX}pub fn f() -> u32 {{\n    1\n}}\n"),
    );
    repo.commit("base");
    let out = repo.run(&["kind", "src/outer/inner/leaf.rs"]);
    assert_eq!(
        out.code, 0,
        "stdout:\n{}\nstderr:\n{}",
        out.stdout, out.stderr
    );
    assert!(out.stdout.contains("path-loaded: yes"), "{}", out.stdout);
}

#[test]
fn cli_kind_refuses_escaping_loader() {
    // A `..` that climbs above the repository top has no in-tree target:
    // the reverse lookup refuses instead of mapping it somewhere plausible.
    let repo = Scratch::new("kind-escape");
    repo.write(
        "src/lib.rs",
        &format!("{SPDX}#[path = \"../../escape.rs\"]\nmod escape;\n"),
    );
    repo.write(
        "src/a.rs",
        &format!("{SPDX}pub fn f() -> u32 {{\n    1\n}}\n"),
    );
    repo.commit("base");
    let out = repo.run(&["kind", "src/a.rs"]);
    assert_eq!(
        out.code, 2,
        "stdout:\n{}\nstderr:\n{}",
        out.stdout, out.stderr
    );
    assert!(out.stderr.contains("escapes"), "{}", out.stderr);
    assert!(out.stderr.contains("src/lib.rs:4"), "{}", out.stderr);
}

#[test]
fn cli_handles_colon_filenames() {
    // NUL-separated listing keeps colon names unambiguous.
    let repo = Scratch::new("kind-colon");
    repo.write(
        "src/ok.rs",
        &format!("{SPDX}pub fn f() -> u32 {{\n    1\n}}\n"),
    );
    repo.write("a:b.rs", "#[path = \"x.rs\"]\nmod x;\n");
    repo.commit("base");
    let out = repo.run(&["kind", "src/ok.rs"]);
    assert_eq!(
        out.code, 0,
        "stdout:\n{}\nstderr:\n{}",
        out.stdout, out.stderr
    );
    assert!(out.stdout.contains("path-loaded: no"), "{}", out.stdout);
}

#[test]
fn cli_refuses_unparseable_repo_file() {
    let repo = Scratch::new("kind-broken");
    repo.write(
        "src/ok.rs",
        &format!("{SPDX}pub fn f() -> u32 {{\n    1\n}}\n"),
    );
    repo.write("src/broken.rs", "fn {\n");
    repo.commit("base");
    let out = repo.run(&["kind", "src/ok.rs"]);
    assert_eq!(
        out.code, 2,
        "stdout:\n{}\nstderr:\n{}",
        out.stdout, out.stderr
    );
    assert!(out.stderr.contains("parse error"), "{}", out.stderr);
    assert!(out.stderr.contains("broken.rs"), "{}", out.stderr);
}

#[test]
fn cli_verify_from_subdir_reports_top_level_edit() {
    // Devin's cwd probe: a clean split under src/ plus a real token
    // edit in top-level other.rs. From src/ the unanchored `*.rs`
    // pathspec used to narrow to the subtree and exit MOVE-ONLY;
    // anchored discovery must report the same violation as the root.
    let repo = Scratch::new("verify-subdir");
    repo.write(
        "src/parent.rs",
        &format!("{SPDX}fn helper() -> u32 {{\n    1\n}}\n\npub fn top() -> u32 {{\n    2\n}}\n"),
    );
    repo.write(
        "other.rs",
        &format!("{SPDX}pub fn other() -> u32 {{\n    1\n}}\n"),
    );
    repo.commit("base");
    repo.write(
        "src/parent.rs",
        &format!("{SPDX}mod child;\n\npub fn top() -> u32 {{\n    2\n}}\n"),
    );
    repo.write(
        "src/parent/child.rs",
        &format!("{SPDX}//! split-from: src/parent.rs\nfn helper() -> u32 {{\n    1\n}}\n"),
    );
    repo.write(
        "other.rs",
        &format!("{SPDX}pub fn other() -> u32 {{\n    2\n}}\n"),
    );
    repo.commit("mixed");
    let root = repo.run(&["--base", "HEAD~1", "--head", "HEAD"]);
    assert_eq!(
        root.code, 1,
        "stdout:\n{}\nstderr:\n{}",
        root.stdout, root.stderr
    );
    assert!(root.stdout.contains("ChangedTokens"), "{}", root.stdout);
    assert!(root.stdout.contains("fn other"), "{}", root.stdout);
    let sub = repo.run_in("src", &["--base", "HEAD~1", "--head", "HEAD"]);
    assert_eq!(
        sub.code, 1,
        "stdout:\n{}\nstderr:\n{}",
        sub.stdout, sub.stderr
    );
    assert!(
        sub.stdout.contains("files: 3"),
        "subdir run narrowed the file set: {}",
        sub.stdout
    );
    assert!(sub.stdout.contains("ChangedTokens"), "{}", sub.stdout);
    assert!(sub.stdout.contains("fn other"), "{}", sub.stdout);
}

#[test]
fn cli_kind_from_subdir_sees_full_tree() {
    // The reverse #[path] scan must see files outside the caller's
    // subdirectory: the loader lives beside the file here, and the
    // query runs from src/ with a cwd-relative path.
    let repo = Scratch::new("kind-subdir");
    repo.write(
        "Cargo.toml",
        "[package]\nname = \"t\"\nversion = \"0.0.0\"\n",
    );
    repo.write(
        "src/lib.rs",
        &format!("{SPDX}#[path = \"mapped.rs\"]\nmod mapped;\n"),
    );
    repo.write(
        "src/mapped.rs",
        &format!("{SPDX}pub fn f() -> u32 {{\n    1\n}}\n"),
    );
    repo.commit("base");
    let root = repo.run(&["kind", "src/mapped.rs"]);
    assert_eq!(
        root.code, 0,
        "stdout:\n{}\nstderr:\n{}",
        root.stdout, root.stderr
    );
    assert!(root.stdout.contains("path-loaded: yes"), "{}", root.stdout);
    let sub = repo.run_in("src", &["kind", "mapped.rs"]);
    assert_eq!(
        sub.code, 0,
        "stdout:\n{}\nstderr:\n{}",
        sub.stdout, sub.stderr
    );
    assert!(sub.stdout.contains("path-loaded: yes"), "{}", sub.stdout);
}

#[test]
fn cli_verify_single_file_root_keeps_loadedness() {
    // The loaded-roots set is base files also present at head: with a
    // single-file diff the set must still hold the root, so the
    // whole-tree reverse scan runs. The absolute loader below lives
    // in an unchanged file; only the scanned lookup refuses on it.
    let repo = Scratch::new("verify-single-loaded");
    repo.write(
        "src/lib.rs",
        &format!("{SPDX}#[path = \"/var/tmp/repo/src/loaded.rs\"]\nmod loaded;\n"),
    );
    repo.write(
        "src/other.rs",
        &format!("{SPDX}pub fn other() -> u32 {{\n    1\n}}\n"),
    );
    repo.commit("base");
    repo.write(
        "src/other.rs",
        &format!("{SPDX}pub fn other() -> u32 {{\n    2\n}}\n"),
    );
    repo.commit("edit-only");
    let out = repo.run(&["--base", "HEAD~1", "--head", "HEAD"]);
    assert_eq!(
        out.code, 2,
        "stdout:\n{}\nstderr:\n{}",
        out.stdout, out.stderr
    );
    assert!(out.stderr.contains("absolute"), "{}", out.stderr);
}

#[test]
fn cli_verify_from_subdir_stays_green_on_clean_split() {
    // Healthy twin: a clean split verifies MOVE-ONLY identically from
    // the root and from a subdirectory.
    let repo = Scratch::new("verify-subdir-clean");
    repo.write(
        "src/parent.rs",
        &format!("{SPDX}fn helper() -> u32 {{\n    1\n}}\n\npub fn top() -> u32 {{\n    2\n}}\n"),
    );
    repo.commit("base");
    repo.write(
        "src/parent.rs",
        &format!("{SPDX}mod child;\n\npub fn top() -> u32 {{\n    2\n}}\n"),
    );
    repo.write(
        "src/parent/child.rs",
        &format!("{SPDX}//! split-from: src/parent.rs\nfn helper() -> u32 {{\n    1\n}}\n"),
    );
    repo.commit("split");
    let root = repo.run(&["--base", "HEAD~1", "--head", "HEAD"]);
    assert_eq!(
        root.code, 0,
        "stdout:\n{}\nstderr:\n{}",
        root.stdout, root.stderr
    );
    assert!(root.stdout.contains("MOVE-ONLY"), "{}", root.stdout);
    let sub = repo.run_in("src", &["--base", "HEAD~1", "--head", "HEAD"]);
    assert_eq!(
        sub.code, 0,
        "stdout:\n{}\nstderr:\n{}",
        sub.stdout, sub.stderr
    );
    assert!(sub.stdout.contains("MOVE-ONLY"), "{}", sub.stdout);
    assert_eq!(sub.stdout, root.stdout, "subdir output differs");
}

#[test]
fn cli_kind_symlinked_source_is_occupancy_only() {
    // A symlinked `.rs` file contributes occupancy but is never
    // parsed as its link text (which is not valid Rust).
    let repo = Scratch::new("kind-symlink");
    repo.write(
        "Cargo.toml",
        "[package]\nname = \"t\"\nversion = \"0.0.0\"\n",
    );
    repo.write(
        "src/lib.rs",
        &format!("{SPDX}#[path = \"mapped.rs\"]\npub mod mapped;\n"),
    );
    repo.write(
        "src/real.rs",
        &format!("{SPDX}pub fn f() -> u32 {{\n    1\n}}\n"),
    );
    std::os::unix::fs::symlink("real.rs", repo.dir.join("src/mapped.rs")).unwrap();
    repo.commit("base");
    let out = repo.run(&["kind", "src/mapped.rs"]);
    assert_eq!(
        out.code, 0,
        "stdout:\n{}\nstderr:\n{}",
        out.stdout, out.stderr
    );
    assert!(out.stdout.contains("row: module-file"), "{}", out.stdout);
    // The link target never loads (symlinks never load), so the
    // declaration names it without loading it.
    assert!(out.stdout.contains("path-loaded: no"), "{}", out.stdout);
}

#[test]
fn cli_kind_loads_through_data_occupied_dir() {
    // A directory occupied solely by a non-source file still exists:
    // a nested `..` load crossing it resolves and loads.
    let repo = Scratch::new("kind-data-occupant");
    repo.write(
        "Cargo.toml",
        "[package]\nname = \"t\"\nversion = \"0.0.0\"\n",
    );
    repo.write(
        "src/lib.rs",
        &format!("{SPDX}mod m {{\n    #[path = \"../x.rs\"]\n    pub mod x;\n}}\n"),
    );
    repo.write("src/m/notes.txt", "the directory exists\n");
    repo.write(
        "src/x.rs",
        &format!("{SPDX}pub fn f() -> u32 {{\n    1\n}}\n"),
    );
    repo.commit("base");
    let out = repo.run(&["kind", "src/x.rs"]);
    assert_eq!(
        out.code, 0,
        "stdout:\n{}\nstderr:\n{}",
        out.stdout, out.stderr
    );
    assert!(out.stdout.contains("path-loaded: yes"), "{}", out.stdout);
}

#[test]
fn cli_kind_reads_newline_paths() {
    // Paths holding a newline cannot frame the batch input, so those
    // fall back to one `git show` each.
    let repo = Scratch::new("kind-newline");
    repo.write(
        "Cargo.toml",
        "[package]\nname = \"t\"\nversion = \"0.0.0\"\n",
    );
    repo.write(
        "src/lib.rs",
        &format!("{SPDX}#[path = \"we\\nird.rs\"]\npub mod weird;\n"),
    );
    repo.write(
        "src/we\nird.rs",
        &format!("{SPDX}pub fn f() -> u32 {{\n    1\n}}\n"),
    );
    repo.commit("base");
    let out = repo.run(&["kind", "src/we\nird.rs"]);
    assert_eq!(
        out.code, 0,
        "stdout:\n{}\nstderr:\n{}",
        out.stdout, out.stderr
    );
    assert!(out.stdout.contains("path-loaded: yes"), "{}", out.stdout);
}

#[test]
fn cli_kind_plain_root_needs_path_decl() {
    // A plain crate root resolves its plain declarations beside
    // the file, not under its stem, so children need `#[path]`.
    let repo = Scratch::new("kind-plain-root");
    repo.write(
        "Cargo.toml",
        "[package]\nname = \"t\"\nversion = \"0.0.0\"\n",
    );
    repo.write(
        "src/lib.rs",
        &format!("{SPDX}pub fn f() -> u32 {{\n    1\n}}\n"),
    );
    repo.commit("base");
    let out = repo.run(&["kind", "src/lib.rs"]);
    assert_eq!(
        out.code, 0,
        "stdout:\n{}\nstderr:\n{}",
        out.stdout, out.stderr
    );
    assert!(out.stdout.contains("path-loaded: no"), "{}", out.stdout);
    assert!(
        out.stdout
            .contains("decl: #[path = \"lib/<child>.rs\"] mod <child>;"),
        "{}",
        out.stdout
    );
}

#[test]
fn cli_verify_unused_inline_substitution_refuses() {
    // An inline `#[path]` no nested declaration consumes is either a
    // bug or meaningless module structure: the head refuses it.
    let repo = Scratch::new("verify-unused-subst");
    repo.write(
        "Cargo.toml",
        "[package]\nname = \"t\"\nversion = \"0.0.0\"\n",
    );
    repo.write(
        "src/lib.rs",
        &format!("{SPDX}pub fn top() -> u32 {{\n    2\n}}\n"),
    );
    repo.commit("base");
    repo.write(
        "src/lib.rs",
        &format!("{SPDX}#[path = \"custom\"]\npub mod m {{\n    pub fn f() -> u32 {{\n        1\n    }}\n}}\n\npub fn top() -> u32 {{\n    2\n}}\n"),
    );
    repo.commit("head");
    let out = repo.run(&["--base", "HEAD~1", "--head", "HEAD"]);
    assert_ne!(
        out.code, 0,
        "stdout:\n{}\nstderr:\n{}",
        out.stdout, out.stderr
    );
    assert!(
        out.stderr.contains("substitution unused"),
        "stdout:\n{}\nstderr:\n{}",
        out.stdout,
        out.stderr
    );
}
