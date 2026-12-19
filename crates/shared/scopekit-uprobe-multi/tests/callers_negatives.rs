//! SPDX-License-Identifier: GPL-3.0-or-later
//! SPDX-FileCopyrightText: 2026 Denis Mingulov <denis@mingulov.com>
//! Committed negative controls for `scripts/check-callers.py`: every
//! machine failure code has a fixture tree that triggers it (and only
//! it), plus positive fixtures for the accepted shapes. Each test builds
//! a scratch root, runs the committed script against it, and removes the
//! tree. Fast and hermetic (no network, no git).

#[path = "support/machine.rs"]
mod machine;

use machine::{Verdict, checker_cmd, run, run_checker, script_path};
use std::process::Command;

/// Staged checker name inside a fixture lane directory (excluded from
/// the walked universe like the rest of the lane dir).
const STAGED_SCRIPT: &str = "check-callers-staged.py";

/// Copy the committed checker into the fixture lane and prove the copy
/// byte-identical: a `nobody` run cannot traverse a 0700 worktree to
/// the committed path, so it runs the staged bytes instead.
fn stage_checker(fx: &Fx) -> PathBuf {
    let committed = std::fs::read(script_path()).expect("read committed script");
    let staged = fx.lane().join(STAGED_SCRIPT);
    std::fs::write(&staged, &committed).expect("stage script copy");
    let back = std::fs::read(&staged).expect("read staged copy");
    assert_staged_bytes(&committed, &back);
    staged
}

fn assert_staged_bytes(expected: &[u8], actual: &[u8]) {
    assert_eq!(expected, actual, "staged copy is byte-identical");
}

/// `nobody` ids for the privilege drop, via NSS (portable across the
/// 99/65534 uid split). Missing `nobody` fails loudly, never silently.
fn nobody_ids() -> (u32, u32) {
    let name = std::ffi::CString::new("nobody").expect("CString");
    // SAFETY: a valid NUL-terminated name; the return is checked.
    let entry = unsafe { libc::getpwnam(name.as_ptr()) };
    assert!(!entry.is_null(), "SKIPPED: the nobody user must exist");
    // SAFETY: the entry is valid; only its id fields are read.
    let (uid, gid) = unsafe { ((*entry).pw_uid, (*entry).pw_gid) };
    assert_ne!(uid, 0, "SKIPPED: nobody must be unprivileged");
    (uid, gid)
}

/// Base checker command for a permission probe over the staged copy:
/// run directly when already non-root, else under setpriv as `nobody`
/// so permission bits are enforced. The caller adds mode args, then
/// executes. There is no skip path: every outcome either asserts or
/// fails loudly.
fn enforcing_cmd(fx: &Fx) -> Command {
    let staged = stage_checker(fx);
    // SAFETY: reading the effective uid has no preconditions.
    if unsafe { libc::geteuid() } != 0 {
        let mut command = Command::new("python3");
        command
            .arg("-I")
            .arg(&staged)
            .arg(&fx.scratch.root)
            .arg("--crate-dir")
            .arg(fx.lane())
            .env("LC_ALL", "C");
        return command;
    }
    let probe = Command::new("setpriv").arg("--version").output();
    assert!(
        probe.is_ok(),
        "SKIPPED: setpriv unavailable for the nobody run"
    );
    let (uid, gid) = nobody_ids();
    let mut command = Command::new("setpriv");
    command
        .args([
            "--reuid",
            &uid.to_string(),
            "--regid",
            &gid.to_string(),
            "--clear-groups",
        ])
        .arg("python3")
        .arg("-I")
        .arg(&staged)
        .arg(&fx.scratch.root)
        .arg("--crate-dir")
        .arg(fx.lane())
        .env("LC_ALL", "C");
    command
}
use std::path::PathBuf;
use std::sync::atomic::{AtomicU64, Ordering};

static SCRATCH_COUNTER: AtomicU64 = AtomicU64::new(0);

/// Base directory for the permission-probe fixtures: disk-backed and
/// world-traversable, so the `nobody` child can reach its fixture after
/// the privilege drop. Never `/tmp` (shared scratch): `/var/tmp` is a
/// disk-backed sticky directory and the unique fixture names are removed
/// on drop. Never the 0700 lane TMPDIR either: `nobody` cannot traverse
/// it, and chmodding our own subdirectory would not help because the
/// 0700 parent denies the traversal.
fn permission_probe_base() -> PathBuf {
    PathBuf::from("/var/tmp")
}

/// Self-cleaning scratch dir under the system temp dir.
struct Scratch {
    root: PathBuf,
}

impl Scratch {
    fn new(tag: &str) -> Self {
        Self::new_in(&std::env::temp_dir(), tag)
    }

    /// Scratch dir under an explicit base. Unique names, removed on
    /// drop.
    fn new_in(base: &std::path::Path, tag: &str) -> Self {
        let id = SCRATCH_COUNTER.fetch_add(1, Ordering::SeqCst);
        let root = base.join(format!(
            "scopekit-uprobe-multi-{tag}-{}-{id}",
            std::process::id()
        ));
        let _ = std::fs::remove_dir_all(&root);
        std::fs::create_dir_all(&root).expect("scratch dir creates");
        Self { root }
    }

    fn write(&self, rel: &str, content: &str) {
        let full = self.root.join(rel);
        if let Some(parent) = full.parent() {
            std::fs::create_dir_all(parent).expect("scratch parent creates");
        }
        std::fs::write(&full, content).expect("scratch file writes");
    }
}

impl Drop for Scratch {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.root);
    }
}

// Minimal old file: four items, zero pattern hits. Declarations:
// `C` line 3, `top` line 5, `S` line 9, `S::m` line 12.
const OLD_LIB: &str = "//! fixture old file\n\npub const C: u32 = 1;\n\npub fn top() -> u32 {\n    C\n}\n\npub struct S;\n\nimpl S {\n    pub fn m(&self) -> u32 {\n        C\n    }\n}\n";

const VICTIM: &str = "use p11scope_bpf_multi::Thing;\n\nfn user() {\n    let _ = p11scope_bpf_multi::other();\n    // p11scope_bpf_multi in a comment\n}\n";

const CARGO_TOML: &str = "[workspace]\nmembers = [\"crates/bpf-multi\"]\n";
const CARGO_LOCK: &str = "name = \"p11scope-bpf-multi\"\n";

fn ported_row(line: u32, name: &str) -> String {
    format!(
        "| `crates/bpf-multi/src/lib.rs:{line}` `{name}` | `scopekit_uprobe_multi::{name}` | PORTED |"
    )
}

fn mirror_row(name: &str) -> String {
    format!(
        "[[mirrors]]\nold_file = \"crates/bpf-multi/src/lib.rs\"\nitem = \"{name}\"\ncopy_file = \"src/lib.rs\"\ncopy_item = \"{name}\"\nstate = \"mirrored\"\n"
    )
}

fn mirrors_doc(rows: &[String]) -> String {
    format!(
        "schema = 1\ncrate = \"scopekit-uprobe-multi\"\n\n{}",
        rows.join("\n")
    )
}

/// A fixture tree with the valid base inventory, mutated per scenario.
struct Fx {
    scratch: Scratch,
    old: String,
    copy: String,
    ported: Vec<String>,
    mirrors: Vec<String>,
    caller: Vec<String>,
    victim: String,
    cargo_toml: Option<String>,
    cargo_lock: Option<String>,
    mirrors_raw: Option<String>,
    extra: Vec<(String, String)>,
    drop_old: bool,
    drop_callers: bool,
    drop_mirrors: bool,
}

impl Fx {
    fn base(tag: &str) -> Self {
        Self::with_scratch(Scratch::new(tag))
    }

    /// Fixture for the permission probes: the base is hard-wired to
    /// [`permission_probe_base`], so no call site can pass `/tmp` (or
    /// any other base) by hand.
    fn base_permission(tag: &str) -> Self {
        Self::with_scratch(Scratch::new_in(&permission_probe_base(), tag))
    }

    fn with_scratch(scratch: Scratch) -> Self {
        Self {
            scratch,
            old: OLD_LIB.to_string(),
            copy: OLD_LIB.to_string(),
            ported: ["C|3", "top|5", "S|9", "S::m|12"]
                .iter()
                .map(|entry| {
                    let (name, line) = entry.split_once('|').expect("name|line");
                    ported_row(line.parse().expect("line"), name)
                })
                .collect(),
            mirrors: ["C", "top", "S", "S::m"]
                .iter()
                .map(|name| mirror_row(name))
                .collect(),
            caller: vec![
                "| `src/victim.rs:1` | `<top>` | `use` | SERVED | imports |".to_string(),
                "| `src/victim.rs:4` | `user` | `path` | SERVED | calls |".to_string(),
                "| `src/victim.rs:5` | `user` | `comment` | PROSE | doc |".to_string(),
                "| `Cargo.toml:2` | `<top>` | `manifest` | LIST | member |".to_string(),
                "| `Cargo.lock:1` | `<top>` | `lock` | LIST | package |".to_string(),
            ],
            victim: VICTIM.to_string(),
            cargo_toml: Some(CARGO_TOML.to_string()),
            cargo_lock: Some(CARGO_LOCK.to_string()),
            mirrors_raw: None,
            extra: Vec::new(),
            drop_old: false,
            drop_callers: false,
            drop_mirrors: false,
        }
    }

    fn callers_doc(&self) -> String {
        let mut doc = "# fixture inventory\n\n".to_string();
        doc.push_str("| site | new item | disposition |\n|---|---|---|\n");
        for row in &self.ported {
            doc.push_str(row);
            doc.push('\n');
        }
        doc.push_str("\n| site | symbol | kind | disposition | notes |\n|---|---|---|---|---|\n");
        for row in &self.caller {
            doc.push_str(row);
            doc.push('\n');
        }
        doc
    }

    fn write_all(&self) {
        const LANE: &str = "crates/shared/scopekit-uprobe-multi";
        if !self.drop_old {
            self.scratch.write("crates/bpf-multi/src/lib.rs", &self.old);
        }
        self.scratch
            .write(&format!("{LANE}/src/lib.rs"), &self.copy);
        if !self.drop_callers {
            self.scratch
                .write(&format!("{LANE}/CALLERS.md"), &self.callers_doc());
        }
        if !self.drop_mirrors {
            let doc = self
                .mirrors_raw
                .clone()
                .unwrap_or_else(|| mirrors_doc(&self.mirrors));
            self.scratch.write(&format!("{LANE}/MIRRORS.toml"), &doc);
        }
        self.scratch.write("src/victim.rs", &self.victim);
        if let Some(text) = &self.cargo_toml {
            self.scratch.write("Cargo.toml", text);
        }
        if let Some(text) = &self.cargo_lock {
            self.scratch.write("Cargo.lock", text);
        }
        for (rel, content) in &self.extra {
            self.scratch.write(rel, content);
        }
    }

    fn lane(&self) -> PathBuf {
        self.scratch
            .root
            .join("crates/shared/scopekit-uprobe-multi")
    }

    fn run(&self) -> (bool, Verdict) {
        self.write_all();
        run_checker(&self.scratch.root, &self.lane())
    }

    fn codes(verdict: &Verdict) -> Vec<&str> {
        verdict
            .failures
            .iter()
            .map(|(code, _)| code.as_str())
            .collect()
    }
}

fn assert_single_code(verdict: &Verdict, code: &str) {
    assert!(!verdict.ok, "must fail: {verdict:?}");
    assert_eq!(Fx::codes(verdict), [code], "exactly one code: {verdict:?}");
}

/// Run `--emit-records` against a fixture root; return (exit_ok, stdout).
fn emit_records(root: &std::path::Path, lane: &std::path::Path) -> (bool, String) {
    let mut command = checker_cmd(root);
    command.arg("--emit-records").arg("--crate-dir").arg(lane);
    let output = command.output().expect("emit runs");
    (
        output.status.success(),
        String::from_utf8_lossy(&output.stdout).to_string(),
    )
}

#[test]
fn positive_base_inventory_is_ok() {
    let fx = Fx::base("positive");
    let (ok, verdict) = fx.run();
    assert!(ok, "base fixture passes: {verdict:?}");
    assert_eq!(verdict.universe, 5);
    assert_eq!(verdict.cited, 5);
    assert_eq!(verdict.ported, 4);
    assert_eq!(verdict.mirror_rows, 4);
    assert!(verdict.failures.is_empty());
}

#[test]
fn positive_pub_use_kind_is_accepted() {
    let mut fx = Fx::base("pub-use");
    fx.victim = "pub use p11scope_bpf_multi::Pub;\nuse p11scope_bpf_multi::Thing;\n\nfn user() {\n    let _ = p11scope_bpf_multi::other();\n    // p11scope_bpf_multi in a comment\n}\n"
        .to_string();
    fx.caller = vec![
        "| `src/victim.rs:1` | `<top>` | `use` | SERVED | imports |".to_string(),
        "| `src/victim.rs:2` | `<top>` | `use` | SERVED | imports |".to_string(),
        "| `src/victim.rs:5` | `user` | `path` | SERVED | calls |".to_string(),
        "| `src/victim.rs:6` | `user` | `comment` | PROSE | doc |".to_string(),
        "| `Cargo.toml:2` | `<top>` | `manifest` | LIST | member |".to_string(),
        "| `Cargo.lock:1` | `<top>` | `lock` | LIST | package |".to_string(),
    ];
    let (ok, verdict) = fx.run();
    assert!(ok, "pub use accepted: {verdict:?}");
    assert_eq!(verdict.universe, 6);
}

#[test]
fn positive_block_comment_kind_is_accepted() {
    // The comment sits inside `user`'s body: a row must name the item
    // enclosing its line, so a trailing line outside the fn cannot carry
    // the `user` symbol.
    let mut fx = Fx::base("block-comment");
    fx.victim = VICTIM.trim_end_matches("}\n").to_string() + "    /* p11scope_bpf_multi */\n}\n";
    fx.caller
        .push("| `src/victim.rs:6` | `user` | `comment` | PROSE | doc |".to_string());
    let (ok, verdict) = fx.run();
    assert!(ok, "block comment accepted: {verdict:?}");
    assert_eq!(verdict.universe, 6);
}

#[test]
fn positive_live_switched_row_is_accepted() {
    // The switch lifecycle: a live row is legal only when switched.
    let mut fx = Fx::base("live-switched");
    fx.mirrors[0] = "[[mirrors]]\nold_file = \"crates/bpf-multi/src/lib.rs\"\nitem = \"C\"\nlive = true\nstate = \"switched\"\n"
        .to_string();
    let (ok, verdict) = fx.run();
    assert!(ok, "live+switched accepted: {verdict:?}");
}

#[test]
fn missing_row_fails() {
    let mut fx = Fx::base("hit-unrowed");
    fx.caller.remove(1);
    let (_, verdict) = fx.run();
    assert_single_code(&verdict, "hit-unrowed");
}

#[test]
fn extra_row_fails() {
    let mut fx = Fx::base("row-unmatched");
    fx.caller
        .push("| `src/nope.rs:9` | `nope` | `path` | SERVED | bogus |".to_string());
    let (_, verdict) = fx.run();
    assert_single_code(&verdict, "row-unmatched");
}

#[test]
fn a_cited_line_that_no_longer_holds_the_call_fails() {
    // Row line numbers are the anchor: when an edit shifts the call (a
    // sibling script grew), the old row matches no hit AND the moved hit
    // has no row, so the drift can never pass quietly.
    let mut fx = Fx::base("shifted-line");
    fx.caller[1] = "| `src/victim.rs:3` | `user` | `path` | SERVED | calls |".to_string();
    let (ok, verdict) = fx.run();
    assert!(!ok, "must fail: {verdict:?}");
    let codes = Fx::codes(&verdict);
    assert!(codes.contains(&"hit-unrowed"), "{codes:?}");
    assert!(codes.contains(&"row-unmatched"), "{codes:?}");
}

#[test]
fn bytecode_cache_directories_are_not_scanned() {
    // A `__pycache__` holds compiled copies of scripts that mention the
    // old crate; a stray .pyc must never become a hit.
    let content = "use p11scope_bpf_multi::Hidden; bpf-multi\n".to_string();
    let mut fx = Fx::base("pycache-skipped");
    fx.extra.push((
        "crates/shared/scopekit-other/scripts/__pycache__/check.cpython-314.pyc".to_string(),
        content.clone(),
    ));
    let (ok, verdict) = fx.run();
    assert!(ok, "a planted .pyc must be skipped: {verdict:?}");
    // Control: the same bytes outside a __pycache__ directory are a hit.
    let mut control = Fx::base("pycache-control");
    control.extra.push((
        "crates/shared/scopekit-other/scripts/check.cpython-314.pyc".to_string(),
        content,
    ));
    let (_, verdict) = control.run();
    assert_single_code(&verdict, "hit-unrowed");
}

#[test]
fn wrong_kind_fails() {
    let mut fx = Fx::base("kind-mismatch");
    fx.caller[1] = "| `src/victim.rs:4` | `user` | `use` | SERVED | calls |".to_string();
    let (_, verdict) = fx.run();
    assert_single_code(&verdict, "kind-mismatch");
}

#[test]
fn caller_symbol_absent_fails() {
    // Right line and kind, but the file holds no such item.
    let mut fx = Fx::base("symbol-absent");
    fx.caller[1] = "| `src/victim.rs:4` | `ghost` | `path` | SERVED | calls |".to_string();
    let (_, verdict) = fx.run();
    assert_single_code(&verdict, "symbol-absent");
}

#[test]
fn caller_symbol_outside_span_fails() {
    // The swapped-symbols plant: the right line under the wrong item.
    // `helper` exists in the file, but line 4 sits inside `user`.
    let mut fx = Fx::base("symbol-outside-span");
    fx.victim = "use p11scope_bpf_multi::Thing;\n\nfn user() {\n    let _ = p11scope_bpf_multi::other();\n    // p11scope_bpf_multi in a comment\n}\n\nfn helper() {\n    let _ = p11scope_bpf_multi::help();\n}\n"
        .to_string();
    fx.caller = vec![
        "| `src/victim.rs:1` | `<top>` | `use` | SERVED | imports |".to_string(),
        "| `src/victim.rs:4` | `helper` | `path` | SERVED | swapped |".to_string(),
        "| `src/victim.rs:5` | `user` | `comment` | PROSE | doc |".to_string(),
        "| `src/victim.rs:9` | `helper` | `path` | SERVED | calls |".to_string(),
        "| `Cargo.toml:2` | `<top>` | `manifest` | LIST | member |".to_string(),
        "| `Cargo.lock:1` | `<top>` | `lock` | LIST | package |".to_string(),
    ];
    let (_, verdict) = fx.run();
    assert_single_code(&verdict, "symbol-outside-span");
}

#[test]
fn caller_symbol_deep_item_fails() {
    // A nested symbol path is refused typed instead of resolved.
    let mut fx = Fx::base("symbol-deep-item");
    fx.caller[1] = "| `src/victim.rs:4` | `a::b::c` | `path` | SERVED | calls |".to_string();
    let (_, verdict) = fx.run();
    assert_single_code(&verdict, "symbol-deep-item");
}

#[test]
fn off_declaration_marker_fails() {
    let mut fx = Fx::base("marker-decl");
    fx.ported[0] = ported_row(4, "C");
    let (_, verdict) = fx.run();
    assert_single_code(&verdict, "marker-decl");
}

#[test]
fn wrong_impl_scope_fails() {
    // The marker names `Other::m` but line 12 sits under `impl S`.
    // The mirror row is renamed too, isolating the scope check from
    // the row-equality check.
    let mut fx = Fx::base("marker-scope");
    fx.ported[3] =
        "| `crates/bpf-multi/src/lib.rs:12` `Other::m` | `scopekit_uprobe_multi::Other::m` | PORTED |"
            .to_string();
    fx.mirrors[3] = "[[mirrors]]\nold_file = \"crates/bpf-multi/src/lib.rs\"\nitem = \"Other::m\"\ncopy_file = \"src/lib.rs\"\ncopy_item = \"S::m\"\nstate = \"mirrored\"\n"
        .to_string();
    let (_, verdict) = fx.run();
    assert_single_code(&verdict, "marker-scope");
}

#[test]
fn deep_ported_item_fails() {
    // A nested item path is refused typed instead of crashing the split.
    // The mirror row is renamed too, isolating the shape check from the
    // row-equality check.
    let mut fx = Fx::base("marker-deep-item");
    fx.ported[3] =
        "| `crates/bpf-multi/src/lib.rs:12` `S::m::deep` | `scopekit_uprobe_multi::S::m::deep` | PORTED |"
            .to_string();
    fx.mirrors[3] = "[[mirrors]]\nold_file = \"crates/bpf-multi/src/lib.rs\"\nitem = \"S::m::deep\"\ncopy_file = \"src/lib.rs\"\ncopy_item = \"S::m\"\nstate = \"mirrored\"\n"
        .to_string();
    let (_, verdict) = fx.run();
    assert_single_code(&verdict, "marker-deep-item");
}

#[test]
fn ported_without_mirror_fails() {
    let mut fx = Fx::base("ported-unmirrored");
    fx.mirrors.remove(0);
    let (_, verdict) = fx.run();
    assert_single_code(&verdict, "ported-unmirrored");
}

#[test]
fn mirror_without_ported_fails() {
    let mut fx = Fx::base("mirror-unrowed");
    fx.ported.remove(0);
    let (_, verdict) = fx.run();
    assert_single_code(&verdict, "mirror-unrowed");
}

#[test]
fn mirrored_row_with_unresolved_copy_fails() {
    // Byte-identity holds (files untouched); only the row metadata lies.
    let mut fx = Fx::base("copy-unresolved");
    fx.mirrors[0] = "[[mirrors]]\nold_file = \"crates/bpf-multi/src/lib.rs\"\nitem = \"C\"\ncopy_file = \"src/lib.rs\"\ncopy_item = \"NO_SUCH_COPY\"\nstate = \"mirrored\"\n"
        .to_string();
    let (_, verdict) = fx.run();
    assert_single_code(&verdict, "copy-unresolved");
}

#[test]
fn drift_in_copy_fails() {
    let mut fx = Fx::base("verbatim-copy");
    fx.copy = fx
        .copy
        .replace("pub const C: u32 = 1;", "pub const C: u32 = 2;");
    let (_, verdict) = fx.run();
    assert_single_code(&verdict, "verbatim-drift");
}

#[test]
fn drift_in_old_fails() {
    // Even a comment-only drift fails until the copy follows.
    let mut fx = Fx::base("verbatim-old");
    fx.old.push_str("// drift\n");
    let (_, verdict) = fx.run();
    assert_single_code(&verdict, "verbatim-drift");
}

#[test]
fn empty_universe_fails() {
    let mut fx = Fx::base("universe-empty");
    fx.victim = "fn clean() {}\n".to_string();
    fx.cargo_toml = None;
    fx.cargo_lock = None;
    fx.caller.clear();
    let (_, verdict) = fx.run();
    assert_single_code(&verdict, "universe-empty");
}

#[test]
fn staged_bytes_mismatch_panics() {
    let result = std::panic::catch_unwind(|| assert_staged_bytes(b"a", b"b"));
    assert!(result.is_err(), "mismatched bytes must panic");
}

#[test]
fn permission_probe_base_avoids_tmp() {
    // Regression pin for the /tmp hard-coding: reverting the helper to
    // `/tmp` fails here (component-wise: `/var/tmp` never starts with
    // `/tmp`). Traversal itself is exercised by the three permission
    // probes below, which run the checker as `nobody` under this base.
    let base = permission_probe_base();
    assert!(
        !base.starts_with("/tmp"),
        "permission fixtures must not use /tmp: {base:?}"
    );
    assert!(
        base.starts_with("/var/tmp"),
        "permission fixtures stay on disk-backed /var/tmp: {base:?}"
    );
}

#[test]
fn unreadable_file_fails() {
    // Permission bits are unenforced for root, so root runs the
    // checker as `nobody` via setpriv: no skip path either way.
    use std::os::unix::fs::PermissionsExt as _;
    let mut fx = Fx::base_permission("unreadable");
    fx.extra
        .push(("src/dark.rs".to_string(), "fn dark() {}\n".to_string()));
    fx.write_all();
    let dark = fx.scratch.root.join("src/dark.rs");
    std::fs::set_permissions(&dark, std::fs::Permissions::from_mode(0o000)).expect("chmod 000");
    let (ok, verdict) = run(&mut enforcing_cmd(&fx));
    std::fs::set_permissions(&dark, std::fs::Permissions::from_mode(0o644)).expect("chmod back");
    assert!(!ok, "must fail: {verdict:?}");
    assert_single_code(&verdict, "unreadable-file");
}

#[test]
fn symlink_fails() {
    let mut fx = Fx::base("symlink");
    fx.extra
        .push(("src/plain.rs".to_string(), "fn plain() {}\n".to_string()));
    fx.write_all();
    std::os::unix::fs::symlink("plain.rs", fx.scratch.root.join("src/link.rs")).expect("symlink");
    let (ok, verdict) = run_checker(&fx.scratch.root, &fx.lane());
    assert!(!ok, "must fail: {verdict:?}");
    assert_single_code(&verdict, "symlink-found");
}

#[test]
fn switched_row_with_present_copy_fails() {
    let mut fx = Fx::base("switched-copy");
    fx.mirrors[0] = fx.mirrors[0].replace("state = \"mirrored\"", "state = \"switched\"");
    let (_, verdict) = fx.run();
    assert_single_code(&verdict, "switched-copy-present");
}

#[test]
fn malformed_mirror_row_fails() {
    // Bad keys; the PORTED row is removed too, isolating the shape
    // check from the row-equality check.
    let mut fx = Fx::base("row-shape");
    fx.mirrors[0] = "[[mirrors]]\nold_file = \"crates/bpf-multi/src/lib.rs\"\nitem = \"C\"\nlive = true\nstate = \"mirrored\"\n"
        .to_string();
    fx.ported.remove(0);
    let (_, verdict) = fx.run();
    assert_single_code(&verdict, "row-shape");
}

#[test]
fn non_table_mirror_row_fails() {
    // A heterogeneous `mirrors` list is valid TOML with a non-table
    // row; the PORTED rows are dropped, isolating the shape check.
    let mut fx = Fx::base("row-shape-nondict");
    fx.mirrors_raw =
        Some("schema = 1\ncrate = \"scopekit-uprobe-multi\"\nmirrors = [\"oops\"]\n".to_string());
    fx.ported.clear();
    let (_, verdict) = fx.run();
    assert_single_code(&verdict, "row-shape");
}

#[test]
fn duplicate_mirror_row_fails() {
    let mut fx = Fx::base("row-dup");
    let dup = fx.mirrors[0].clone();
    fx.mirrors.push(dup);
    let (_, verdict) = fx.run();
    assert_single_code(&verdict, "row-dup");
}

#[test]
fn bad_mirrors_top_fails() {
    let fx = Fx::base("mirrors-top");
    fx.write_all();
    let path = fx
        .scratch
        .root
        .join("crates/shared/scopekit-uprobe-multi/MIRRORS.toml");
    let text = std::fs::read_to_string(&path).expect("read mirrors");
    std::fs::write(&path, text.replace("schema = 1", "schema = 999")).expect("rewrite mirrors");
    let (ok, verdict) = run_checker(&fx.scratch.root, &fx.lane());
    assert!(!ok, "must fail: {verdict:?}");
    assert_single_code(&verdict, "mirrors-top");
}

#[test]
fn four_cell_ported_row_fails() {
    let mut fx = Fx::base("ported-cells");
    fx.ported[0] = fx.ported[0].replace(" | PORTED |", " | PORTED | notes |");
    fx.mirrors.remove(0);
    let (_, verdict) = fx.run();
    assert_single_code(&verdict, "ported-cells");
}

#[test]
fn ported_row_without_marker_fails() {
    let mut fx = Fx::base("ported-site");
    fx.ported[0] = "| `C` | `scopekit_uprobe_multi::C` | PORTED |".to_string();
    fx.mirrors.remove(0);
    let (_, verdict) = fx.run();
    assert_single_code(&verdict, "ported-site");
}

#[test]
fn ported_row_with_two_names_fails() {
    let mut fx = Fx::base("ported-name");
    fx.ported[0] =
        "| `crates/bpf-multi/src/lib.rs:3` `C` `top` | `scopekit_uprobe_multi::C` | PORTED |"
            .to_string();
    fx.mirrors.remove(0);
    let (_, verdict) = fx.run();
    assert_single_code(&verdict, "ported-name");
}

#[test]
fn ported_row_with_wrong_new_item_fails() {
    let mut fx = Fx::base("ported-new");
    fx.ported[0] =
        "| `crates/bpf-multi/src/lib.rs:3` `C` | `scopekit_uprobe_multi::X` | PORTED |".to_string();
    fx.mirrors.remove(0);
    let (_, verdict) = fx.run();
    assert_single_code(&verdict, "ported-new");
}

#[test]
fn duplicate_ported_row_fails() {
    let mut fx = Fx::base("ported-dup");
    let dup = fx.ported[0].clone();
    fx.ported.push(dup);
    let (_, verdict) = fx.run();
    assert_single_code(&verdict, "ported-dup");
}

/// A caller-malformation scenario: the malformed row cites a dedicated
/// hit line that is then removed from the fixture, isolating the row
/// grammar check from the hit-equality check.
fn malformed_caller_row(tag: &str, row: &str) -> Verdict {
    let mut fx = Fx::base(tag);
    fx.victim
        .push_str("    let _ = p11scope_bpf_multi::extra();\n");
    fx.caller.push(row.to_string());
    let full_victim = fx.victim.clone();
    fx.write_all();
    // Remove the dedicated hit line (last line) after writing the row.
    let trimmed = full_victim
        .trim_end_matches("    let _ = p11scope_bpf_multi::extra();\n")
        .to_string();
    std::fs::write(fx.scratch.root.join("src/victim.rs"), trimmed).expect("trim victim");
    let (ok, verdict) = run_checker(&fx.scratch.root, &fx.lane());
    assert!(!ok, "must fail: {verdict:?}");
    verdict
}

#[test]
fn six_cell_caller_row_fails() {
    let verdict = malformed_caller_row(
        "caller-cells",
        "| `src/victim.rs:7` | `user` | `path` | SERVED | x | junk |",
    );
    assert_single_code(&verdict, "caller-cells");
}

#[test]
fn caller_row_without_marker_fails() {
    let verdict = malformed_caller_row("caller-site", "| plain | `user` | `path` | SERVED | x |");
    assert_single_code(&verdict, "caller-site");
}

#[test]
fn duplicate_caller_row_fails() {
    let mut fx = Fx::base("caller-site-dup");
    let dup = fx.caller[1].clone();
    fx.caller.push(dup);
    let (_, verdict) = fx.run();
    assert_single_code(&verdict, "caller-site-dup");
}

#[test]
fn unclean_marker_path_fails() {
    let verdict = malformed_caller_row(
        "caller-path",
        "| `../evil.rs:1` | `user` | `path` | SERVED | x |",
    );
    assert_single_code(&verdict, "caller-path");
}

#[test]
fn bad_symbol_cell_fails() {
    let verdict = malformed_caller_row(
        "caller-symbol",
        "| `src/victim.rs:7` | user | `path` | SERVED | x |",
    );
    assert_single_code(&verdict, "caller-symbol");
}

#[test]
fn bad_kind_cell_fails() {
    let verdict = malformed_caller_row(
        "caller-kind",
        "| `src/victim.rs:7` | `user` | path | SERVED | x |",
    );
    assert_single_code(&verdict, "caller-kind");
}

#[test]
fn kind_disposition_mismatch_fails() {
    let verdict = malformed_caller_row(
        "caller-kind-disposition",
        "| `src/victim.rs:7` | `user` | `use` | LIST | x |",
    );
    assert_single_code(&verdict, "caller-kind-disposition");
}

#[test]
fn empty_notes_cell_fails() {
    let verdict = malformed_caller_row(
        "caller-notes",
        "| `src/victim.rs:7` | `user` | `path` | SERVED |  |",
    );
    assert_single_code(&verdict, "caller-notes");
}

#[test]
fn marker_row_without_disposition_fails() {
    let verdict = malformed_caller_row(
        "site-no-disposition",
        "| `src/victim.rs:7` | `user` | `path` | DONE | x |",
    );
    assert_single_code(&verdict, "site-no-disposition");
}

#[test]
fn out_of_range_marker_fails() {
    let mut fx = Fx::base("marker-range");
    fx.ported[0] = ported_row(999, "C");
    let (_, verdict) = fx.run();
    assert_single_code(&verdict, "marker-range");
}

#[test]
fn ported_marker_on_hit_line_fails() {
    // A declaration line that also names the old crate: PORTED plus a
    // fitting caller row, so only the double-citation fires.
    let mut fx = Fx::base("ported-is-hit");
    fx.old
        .push_str("pub fn zzz() -> u32 { p11scope_bpf_multi::q; 0 }\n");
    fx.copy
        .push_str("pub fn zzz() -> u32 { p11scope_bpf_multi::q; 0 }\n");
    fx.ported.push(ported_row(16, "zzz"));
    fx.mirrors.push(mirror_row("zzz"));
    fx.caller
        .push("| `crates/bpf-multi/src/lib.rs:16` | `zzz` | `path` | SERVED | decl |".to_string());
    let (_, verdict) = fx.run();
    assert_single_code(&verdict, "ported-is-hit");
}

#[test]
fn missing_callers_fails() {
    let mut fx = Fx::base("no-callers");
    fx.drop_callers = true;
    let (_, verdict) = fx.run();
    assert_single_code(&verdict, "no-callers");
}

#[test]
fn missing_mirrors_fails() {
    let mut fx = Fx::base("no-mirrors");
    fx.drop_mirrors = true;
    let (_, verdict) = fx.run();
    assert_single_code(&verdict, "no-mirrors");
}

#[test]
fn unexpected_copy_file_fails() {
    let mut fx = Fx::base("copy-unexpected");
    fx.mirrors[0] = fx.mirrors[0].replace("copy_file = \"src/lib.rs\"", "copy_file = \"other.rs\"");
    let (_, verdict) = fx.run();
    assert_single_code(&verdict, "copy-unexpected");
}

#[test]
fn missing_old_file_fails() {
    let mut fx = Fx::base("old-missing");
    fx.drop_old = true;
    let (_, verdict) = fx.run();
    assert_single_code(&verdict, "old-missing");
}

#[test]
fn unreadable_copy_fails() {
    use std::os::unix::fs::PermissionsExt as _;
    let fx = Fx::base("verbatim-unreadable");
    fx.write_all();
    let copy = fx
        .scratch
        .root
        .join("crates/shared/scopekit-uprobe-multi/src/lib.rs");
    std::fs::set_permissions(&copy, std::fs::Permissions::from_mode(0o000)).expect("chmod 000");
    let (ok, verdict) = run_checker(&fx.scratch.root, &fx.lane());
    std::fs::set_permissions(&copy, std::fs::Permissions::from_mode(0o644)).expect("chmod back");
    assert!(!ok, "must fail: {verdict:?}");
    assert_single_code(&verdict, "verbatim-unreadable");
}

#[test]
fn control_char_path_fails() {
    let mut fx = Fx::base("bad-path");
    fx.extra
        .push(("src/bad\nname.rs".to_string(), "fn x() {}\n".to_string()));
    let (_, verdict) = fx.run();
    assert_single_code(&verdict, "bad-path");
}

#[test]
fn unreadable_directory_fails() {
    use std::os::unix::fs::PermissionsExt as _;
    // Devin's repro: an unrowed hit below a mode-000 directory must
    // refuse typed, never vanish from a green inventory.
    let mut fx = Fx::base_permission("unreadable-dir");
    fx.extra.push((
        "src/darkdir/hidden.rs".to_string(),
        "use p11scope_bpf_multi::HiddenInDir;\n".to_string(),
    ));
    fx.write_all();
    let dark = fx.scratch.root.join("src/darkdir");
    std::fs::set_permissions(&dark, std::fs::Permissions::from_mode(0o000)).expect("chmod 000");
    let (ok, verdict) = run(&mut enforcing_cmd(&fx));
    std::fs::set_permissions(&dark, std::fs::Permissions::from_mode(0o755)).expect("chmod back");
    assert!(!ok, "must fail: {verdict:?}");
    assert_single_code(&verdict, "unreadable-dir");
}

#[test]
fn sibling_shared_crate_hit_is_not_excluded() {
    // Only this lane's own crate directory is allowlisted: an unrowed
    // hit in a sibling shared crate enters the universe and fails.
    let mut fx = Fx::base("sibling-hit");
    fx.extra.push((
        "crates/shared/scopekit-other/src/lib.rs".to_string(),
        "use p11scope_bpf_multi::Hidden;\n".to_string(),
    ));
    let (_, verdict) = fx.run();
    assert_single_code(&verdict, "hit-unrowed");
}

#[test]
fn missing_crate_dir_fails_closed() {
    // Neither --crate-dir nor $CARGO_MANIFEST_DIR: no silent default.
    let fx = Fx::base("no-crate-dir");
    fx.write_all();
    let mut command = checker_cmd(&fx.scratch.root);
    command.env_remove("CARGO_MANIFEST_DIR");
    let (ok, verdict) = run(&mut command);
    assert!(!ok, "must fail: {verdict:?}");
    assert_single_code(&verdict, "crate-dir-unresolved");
}

#[test]
fn manifest_env_crate_dir_is_honored() {
    // The cargo-provided fallback resolves the allowlist; narrowing
    // still applies (the sibling hit fails, the own dir stays out).
    let mut fx = Fx::base("env-crate-dir");
    fx.extra.push((
        "crates/shared/scopekit-other/src/lib.rs".to_string(),
        "use p11scope_bpf_multi::Hidden;\n".to_string(),
    ));
    fx.write_all();
    let mut command = checker_cmd(&fx.scratch.root);
    command.env("CARGO_MANIFEST_DIR", fx.lane());
    let (ok, verdict) = run(&mut command);
    assert!(!ok, "must fail: {verdict:?}");
    assert_single_code(&verdict, "hit-unrowed");
}

#[test]
fn escaping_crate_dir_fails() {
    let fx = Fx::base("crate-dir-outside");
    fx.write_all();
    let (ok, verdict) = run_checker(&fx.scratch.root, &PathBuf::from("/etc"));
    assert!(!ok, "must fail: {verdict:?}");
    assert_single_code(&verdict, "crate-dir-invalid");
}

#[test]
fn relative_crate_dir_fails() {
    let fx = Fx::base("crate-dir-relative");
    fx.write_all();
    let (ok, verdict) = run_checker(&fx.scratch.root, &PathBuf::from("crates/shared/x"));
    assert!(!ok, "must fail: {verdict:?}");
    assert_single_code(&verdict, "crate-dir-invalid");
}

#[test]
fn emit_records_prints_universe() {
    let fx = Fx::base("emit-ok");
    fx.write_all();
    let (ok, stdout) = emit_records(&fx.scratch.root, &fx.lane());
    assert!(ok, "emit succeeds:\n{stdout}");
    let mut lines: Vec<&str> = stdout.lines().collect();
    lines.sort_unstable();
    assert_eq!(
        lines,
        [
            "Cargo.lock\t1",
            "Cargo.toml\t2",
            "src/victim.rs\t1",
            "src/victim.rs\t4",
            "src/victim.rs\t5",
        ],
        "exact TSV universe, nothing else"
    );
}

#[test]
fn emit_records_refuses_unreadable_dir() {
    // Same fail-closed guarantee as the check mode: a scan failure
    // yields typed refusal records and a nonzero exit, never a
    // partial universe with exit 0.
    use std::os::unix::fs::PermissionsExt as _;
    let mut fx = Fx::base_permission("emit-refuse");
    fx.extra.push((
        "src/darkdir/hidden.rs".to_string(),
        "use p11scope_bpf_multi::HiddenInDir;\n".to_string(),
    ));
    fx.write_all();
    let dark = fx.scratch.root.join("src/darkdir");
    std::fs::set_permissions(&dark, std::fs::Permissions::from_mode(0o000)).expect("chmod 000");
    let mut command = enforcing_cmd(&fx);
    command.arg("--emit-records");
    let output = command.output().expect("emit runs");
    let stdout = String::from_utf8_lossy(&output.stdout).to_string();
    std::fs::set_permissions(&dark, std::fs::Permissions::from_mode(0o755)).expect("chmod back");
    assert!(!output.status.success(), "emit must refuse:\n{stdout}");
    assert!(
        stdout.lines().all(|line| line.starts_with("@@@refusal: ")),
        "refusals only, no partial records:\n{stdout}"
    );
    assert!(
        stdout.contains("@@@refusal: unreadable-dir "),
        "names the scan failure:\n{stdout}"
    );
}
