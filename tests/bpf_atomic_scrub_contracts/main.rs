//! SPDX-License-Identifier: GPL-3.0-or-later
//! SPDX-FileCopyrightText: 2026 Denis Mingulov <denis@mingulov.com>
//! Structural atomicity and start-map scrub contracts for the BPF programs.
//!
//! Design (fail closed): every MUTABLE access to a map value in
//! `crates/ebpf` must be either the shared atomic counter path or an
//! allowlisted non-counter write with a one-line reason; anything else
//! fails. Rust is parsed with `syn` (full AST, taint from
//! `get_ptr_mut`/`get_mut`, interprocedural edges into local callees and
//! closures). Tainted values propagate only through an allowlist of
//! accepted forms (source bindings, `Some`/`?`/`match` unwraps, call
//! results, pure reads, read-method results); any re-binding, cast or
//! method call outside the allowlist refuses, order-independently, so
//! shadowing and same-name rebinding cannot launder. Native C goes
//! through a small tokenizer plus a taint tracker over lookup results,
//! aliases, helpers and store-shaped macros. There is no line-regex
//! policy anywhere: split lines, parens, temps and decoy tokens cannot
//! change the classification of an access.
//!
//! Typed records (decided from, not described in prose):
//! - `tests/bpf_atomic_sites.toml`: every classified access as
//!   `(file, function, via)` plus the non-counter-write allowlist. The
//!   scanners assert exact set equality, so a new, moved or removed access
//!   forces a table review.
//! - `tests/bpf_start_maps.toml`: every per-call start/stash map with its
//!   scrub disposition, validated against mechanical extraction.
//!
//! The lane report renders its site tables from these files.
//!
//! Evasion controls live in [`red`]: one synthetic-snippet test per known
//! evasion form (alias, helper, pointer-method, paren-deref, split-line,
//! temp, compensating occurrence, macro store, member self-RMW). The
//! mutation sweep replays the same forms as real tree mutants.

use std::collections::BTreeSet;
use std::path::{Path, PathBuf};

mod allow;
mod c_calls;
mod c_entry;
mod c_expr;
mod c_flow;
mod c_tables;
mod c_tokens;
mod counted;
mod counted_bodies;
mod counted_red;
mod red;
mod rust_calls;
mod rust_scan;
mod rust_tables;
mod rust_walk;
mod start_checks;
mod start_records;
mod start_wiring;

fn repo_root() -> PathBuf {
    PathBuf::from(env!("CARGO_MANIFEST_DIR"))
}

fn read_source(root: &Path, rel: &str) -> String {
    let path = root.join(rel);
    std::fs::read_to_string(&path).unwrap_or_else(|err| panic!("read {rel}: {err}"))
}

/// Native sources plus headers as `(short name, text)` pairs.
type NativeInputs = (Vec<(String, String)>, Vec<(String, String)>);

/// A classified mutable map-value access: `(file, function, via)` where
/// `via` is `sink:<callee>` for the shared atomic path or `allow:<id>`
/// for an allowlisted non-counter write.
#[derive(Clone, Debug, PartialEq, Eq, PartialOrd, Ord)]
struct Site {
    file: String,
    function: String,
    via: String,
}

/// An unclassified mutable access: a policy violation.
#[derive(Clone, Debug, PartialEq, Eq)]
struct Violation {
    file: String,
    line: usize,
    function: String,
    shape: String,
    detail: String,
}

impl Violation {
    fn display(&self) -> String {
        format!(
            "{}:{}:{}: {}: {}",
            self.file, self.line, self.function, self.shape, self.detail
        )
    }
}

/// Rust BPF sources under the atomicity policy, exactly.
const RUST_BPF_FILES: &[&str] = &[
    "crates/ebpf/src/counter_bank_proof.rs",
    "crates/ebpf/src/image_bank_proof.rs",
    "crates/ebpf/src/inventory.rs",
    "crates/ebpf/src/inventory_callers.rs",
    "crates/ebpf/src/inventory_info.rs",
    "crates/ebpf/src/journal_roots.rs",
    "crates/ebpf/src/main.rs",
];

#[test]
fn rust_bpf_files_are_complete() {
    let root = repo_root();
    let dir = root.join("crates/ebpf/src");
    let mut actual: Vec<String> = std::fs::read_dir(&dir)
        .unwrap_or_else(|err| panic!("read crates/ebpf/src: {err}"))
        .map(|entry| {
            entry
                .unwrap_or_else(|err| panic!("dir entry: {err}"))
                .file_name()
                .to_string_lossy()
                .into_owned()
        })
        .filter(|name| name.ends_with(".rs"))
        .collect();
    actual.sort();
    let expected: Vec<String> = RUST_BPF_FILES
        .iter()
        .map(|path| path.rsplit('/').next().unwrap_or(path).to_string())
        .collect();
    assert_eq!(
        actual, expected,
        "scan scope drift: register new BPF sources or remove dead ones"
    );
}

/// Native units under the atomicity policy, exactly. Roles: LINKED units
/// join shipped objects; STANDALONE_PROD units ship alone; STANDALONE_TEST
/// and HOST units never ship but are scanned anyway so the policy covers
/// every compiled native file without a role-shaped hole.
const NATIVE_ROLES: &[(&str, &str)] = &[
    ("counter_bank_proof.c", "LINKED"),
    ("counter_bank_timing.c", "LINKED"),
    ("exec_task.c", "LINKED"),
    ("image_bank_proof.c", "LINKED"),
    ("image_identity.c", "LINKED"),
    ("image_identity_fork.c", "LINKED"),
    ("image_identity_query.c", "LINKED"),
    ("instance_epoch.c", "LINKED"),
    ("journal_marker.c", "LINKED"),
    ("loader_gate.c", "LINKED"),
    ("object_journal.c", "LINKED"),
    ("root_affiliation.c", "LINKED"),
    ("selected_detailed.c", "LINKED"),
    ("selected_detailed_baseline.c", "LINKED"),
    ("task_owner.c", "LINKED"),
    ("member_stop.c", "STANDALONE_PROD"),
    ("prearm_witness.c", "STANDALONE_PROD"),
    ("vma_identity.c", "STANDALONE_TEST"),
    ("uapi_check.c", "STANDALONE_TEST"),
    ("image_bank.c", "HOST"),
    ("image_bank_harness.c", "HOST"),
    ("loader_gate_harness.c", "HOST"),
    ("vma_identity_harness.c", "HOST"),
];

#[test]
fn native_file_roles_are_complete_and_mechanical() {
    let root = repo_root();
    let dir = root.join("crates/ebpf/native");
    let mut actual: Vec<String> = std::fs::read_dir(&dir)
        .unwrap_or_else(|err| panic!("read crates/ebpf/native: {err}"))
        .map(|entry| {
            entry
                .unwrap_or_else(|err| panic!("dir entry: {err}"))
                .file_name()
                .to_string_lossy()
                .into_owned()
        })
        .filter(|name| name.ends_with(".c"))
        .collect();
    actual.sort();
    let mut expected: Vec<String> = NATIVE_ROLES
        .iter()
        .map(|(name, _)| name.to_string())
        .collect();
    expected.sort();
    assert_eq!(
        actual, expected,
        "scan scope drift: register new native units or remove dead ones"
    );
    let build = read_source(&root, "build.rs");
    for (unit, role) in NATIVE_ROLES {
        let stem = unit.strip_suffix(".c").unwrap_or(unit);
        match *role {
            "LINKED" | "STANDALONE_PROD" | "STANDALONE_TEST" => assert!(
                build.contains(&format!("\"{stem}\"")) || build.contains(&format!("native/{unit}")),
                "role {role} unit {unit} is not wired into build.rs"
            ),
            "HOST" => assert!(
                !build.contains(&format!("\"crates/ebpf/native/{unit}\"")),
                "HOST unit {unit} must stay out of BPF linkage"
            ),
            other => panic!("unknown role {other} for {unit}"),
        }
    }
}

/// Assert the observed site set equals the committed table exactly, and
/// that every allowlist entry was consumed at least once.
fn assert_sites_and_allowlist(observed: BTreeSet<Site>, allow: &allow::Allowlist, what: &str) {
    let expected: BTreeSet<Site> = allow.expected_sites();
    if observed != expected {
        let mut missing: Vec<String> = expected
            .difference(&observed)
            .map(|site| format!("{}:{} via {}", site.file, site.function, site.via))
            .collect();
        let mut extra: Vec<String> = observed
            .difference(&expected)
            .map(|site| format!("{}:{} via {}", site.file, site.function, site.via))
            .collect();
        missing.sort();
        extra.sort();
        panic!(
            "{what} site drift:\nmissing (table lists, code lacks):\n  {}\nextra (code has, table lacks):\n  {}",
            missing.join("\n  "),
            extra.join("\n  ")
        );
    }
    let mut unused: Vec<String> = allow.unused().into_iter().collect();
    unused.sort();
    assert!(
        unused.is_empty(),
        "{what} stale allowlist entries (match no site):\n  {}",
        unused.join("\n  ")
    );
}

/// Assert zero violations, rendering each one.
fn assert_no_violations(violations: &[Violation], what: &str) {
    if !violations.is_empty() {
        let mut rendered: Vec<String> = violations.iter().map(Violation::display).collect();
        rendered.sort();
        panic!(
            "{what} unclassified map-value mutations ({}):\n  {}",
            rendered.len(),
            rendered.join("\n  ")
        );
    }
}
