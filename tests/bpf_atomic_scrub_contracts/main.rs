//! SPDX-License-Identifier: GPL-3.0-or-later
//! SPDX-FileCopyrightText: 2026 Denis Mingulov <denis@mingulov.com>
//! Structural atomicity and start-map scrub contracts for the BPF programs.
//!
//! What each part guarantees, exactly:
//!
//! - **Rust counter maps: pinned accesses.** [`counter_pins`] freezes
//!   every unit (statement, or the fn/item a row names) that mentions a
//!   counter or flag map in `tests/bpf_counter_pins.toml`, with an access
//!   kind from a closed set checked on the pinned text: no plain or
//!   compound store, no call outside the kind's closed set, an atomic op
//!   where the kind needs one. Every `#[map]` static is classified, and the
//!   local atomic ops are pinned whole. It is not a semantic walker: any
//!   edit to such a unit fails until its row is reviewed.
//! - **Native C: site table.** A small tokenizer plus a taint tracker over
//!   lookup results, aliases, helpers and store-shaped macros: every
//!   mutable map-value access in `crates/ebpf/native` is a named atomic
//!   sink or an allowlisted non-counter write with a one-line reason.
//! - **Info maps: confinement and counted helpers.** [`confine`] keeps the
//!   info/discovery map idents in their file allowlist and refuses
//!   `#[path]`, include-family macros, `macro_rules!` naming those maps and
//!   `#[cfg]` in their helpers; [`counted`] pins the counted helpers
//!   statement by statement and censuses their calls.
//!
//! Typed records (decided from, not described in prose):
//! - `tests/bpf_counter_pins.toml`: map classes, op pins and access pins
//!   for the Rust counter maps (exact text, exact unit counts).
//! - `tests/bpf_atomic_sites.toml`: every classified native-C access as
//!   `(file, function, via)` plus the non-counter-write allowlist. The C
//!   scanner asserts exact set equality, so a new, moved or removed access
//!   forces a table review.
//! - `tests/bpf_start_maps.toml`: every per-call start/stash map with its
//!   scrub disposition, validated against mechanical extraction.
//!
//! The lane report renders its site tables from these files.
//!
//! Evasion controls: [`counter_pins`] refuses mutants of the real tree
//! (the original lost-update spelling on every counter map, in Rust and
//! native C), [`red_c`] holds one synthetic-snippet test per known
//! native-C evasion form, [`counted_red`] pins the counted-construction
//! refusals and [`confine`] pins the confinement refusals. Each control
//! fails first if its rule goes blind.

use std::collections::BTreeSet;
use std::path::{Path, PathBuf};

mod allow;
mod c_calls;
mod c_entry;
mod c_expr;
mod c_flow;
mod c_tables;
mod c_tokens;
mod confine;
mod counted;
mod counted_bodies;
mod counted_red;
mod counted_tables;
mod counter_pins;
mod counter_pins_red;
mod counter_pins_scan;
mod mention;
mod red_c;
mod scope;
#[path = "../../src/test_support/split_sources.rs"]
mod split_sources;
mod start_checks;
mod start_records;
mod start_wiring;

fn repo_root() -> PathBuf {
    PathBuf::from(env!("CARGO_MANIFEST_DIR"))
}

fn read_source(root: &Path, rel: &str) -> String {
    split_sources::load_joined(root, rel).unwrap_or_else(|err| panic!("read {rel}: {err}"))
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

/// Rust BPF sources, exactly (the module-tree completeness pin).
const RUST_BPF_FILES: &[&str] = &[
    "crates/ebpf/src/counter_bank_proof.rs",
    "crates/ebpf/src/image_bank_proof.rs",
    "crates/ebpf/src/inventory.rs",
    "crates/ebpf/src/inventory_callers.rs",
    "crates/ebpf/src/inventory_info.rs",
    "crates/ebpf/src/journal_roots.rs",
    "crates/ebpf/src/main.rs",
];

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
    ("loader_gate_harness_held.c", "HOST"),
    ("loader_gate_harness_scenarios.c", "HOST"),
    ("loader_gate_harness_schedule.c", "HOST"),
    ("loader_gate_harness_stress.c", "HOST"),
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
    let member_stop = read_source(&root, MEMBER_STOP_BUILD);
    for (unit, role) in NATIVE_ROLES {
        let stem = unit.strip_suffix(".c").unwrap_or(unit);
        match *role {
            "STANDALONE_PROD" if *unit == "member_stop.c" => {
                member_stop_wiring(&build, &member_stop).unwrap_or_else(|why| {
                    panic!("role {role} unit {unit} is not wired into the build: {why}")
                });
            }
            "LINKED" | "STANDALONE_PROD" | "STANDALONE_TEST" => assert!(
                build.contains(&format!("\"{stem}\"")) || build.contains(&format!("native/{unit}")),
                "role {role} unit {unit} is not wired into build.rs"
            ),
            "HOST" => assert!(
                ![&build, &member_stop]
                    .iter()
                    .any(|source| source.contains(&format!("\"crates/ebpf/native/{unit}\""))),
                "HOST unit {unit} must stay out of BPF linkage"
            ),
            other => panic!("unknown role {other} for {unit}"),
        }
    }
}

const MEMBER_STOP_BUILD: &str = "build_support/member_stop.rs";

/// A mention in a comment, watch list, or unused helper cannot establish
/// the relocated standalone producer's build edge.
fn member_stop_wiring(build: &str, producer: &str) -> Result<(), &'static str> {
    let build = syn::parse_file(build).map_err(|_| "invalid build script")?;
    let declaration: syn::Item = syn::parse_quote!(
        #[path = "build_support/member_stop.rs"]
        mod member_stop;
    );
    if !build.items.contains(&declaration) {
        return Err("missing external member_stop module");
    }
    let dispatch: syn::Stmt = syn::parse_quote!(member_stop::build_member_stop_object(););
    if !build.items.iter().any(|item| {
        matches!(item, syn::Item::Fn(f)
        if f.sig.ident == "main" && f.attrs.is_empty() && f.block.stmts.contains(&dispatch))
    }) {
        return Err("missing direct member_stop call in main");
    }

    let producer = syn::parse_file(producer).map_err(|_| "invalid member_stop module")?;
    let input: syn::Expr = syn::parse_quote!(manifest_dir.join("crates/ebpf/native/member_stop.c"));
    let command: syn::Expr = syn::parse_quote!(Command::new(&compiler_path));
    for f in producer.items.iter().filter_map(|item| match item {
        syn::Item::Fn(f)
            if f.sig.ident == "build_member_stop_object"
                && f.attrs.iter().all(|attr| attr.path().is_ident("doc")) =>
        {
            Some(f)
        }
        _ => None,
    }) {
        for stmt in &f.block.stmts {
            let syn::Stmt::Local(local) = stmt else {
                continue;
            };
            let Some(init) = &local.init else { continue };
            let mut expr = init.expr.as_ref();
            let mut has_input = false;
            while let syn::Expr::MethodCall(call) = expr {
                has_input |= call.method == "arg" && call.args.len() == 1 && call.args[0] == input;
                expr = &call.receiver;
            }
            if has_input && expr == &command {
                return Ok(());
            }
        }
    }
    Err("missing member_stop.c compiler input")
}

#[test]
fn split_member_stop_requires_the_module_dispatch_and_compiler_input() {
    let root = repo_root();
    let build = read_source(&root, "build.rs");
    let producer = read_source(&root, MEMBER_STOP_BUILD);
    assert_eq!(member_stop_wiring(&build, &producer), Ok(()));
    assert_eq!(
        member_stop_wiring(
            &build.replace("mod member_stop;", "// mod member_stop;"),
            &producer
        ),
        Err("missing external member_stop module"),
    );
    assert_eq!(
        member_stop_wiring(
            &build.replace(
                "member_stop::build_member_stop_object();",
                "// member_stop::build_member_stop_object();",
            ),
            &producer,
        ),
        Err("missing direct member_stop call in main"),
    );
    // The source is still mentioned in docs and the Cargo watch, but is no
    // longer a compiler argument.
    assert_eq!(
        member_stop_wiring(
            &build,
            &producer.replace(
                r#".arg(manifest_dir.join("crates/ebpf/native/member_stop.c"))"#,
                r#".arg(manifest_dir.join("crates/ebpf/native/prearm_witness.c"))"#,
            ),
        ),
        Err("missing member_stop.c compiler input"),
    );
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
