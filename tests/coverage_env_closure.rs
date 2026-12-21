//! SPDX-License-Identifier: GPL-3.0-or-later
//! SPDX-FileCopyrightText: 2026 Denis Mingulov <denis@mingulov.com>
//!
//! Coverage-profile environment closure: every `Command` chain that scrubs
//! its environment must either restore the coverage profile destination
//! or prove its child can never be an instrumented binary.
//!
//! Under `cargo llvm-cov` an instrumented binary spawned with a scrubbed
//! environment (no `LLVM_PROFILE_FILE`) writes `default_*.profraw` into
//! its working directory. The root package's tests run with the workspace
//! root as cwd, so re-exec'd test helpers, the cold-start observer runs
//! and the journal build-script probe littered the checkout and tripped
//! the `scopekit-elf` closure hygiene (`callers_inventory_closed`) in the
//! coverage `rest` partition. The fix swaps each site's `.env_clear()`
//! for `.env_clear_keep_coverage()`, which clears identically and passes
//! the variable through the scrub (a no-op outside coverage runs); this
//! test pins every site. The swap keeps pinned files at their base size
//! (`architecture/size-ratchet.toml` forbids growth past the base).
//!
//! The scan covers every Rust source under the workspace root except the
//! build outputs (`target/`, `third-party/src/`), the version-control dir
//! and `spike/` (asserted below to stay outside the workspace members,
//! so its helpers never compile). Sites are token-aware: the identifier
//! `env_clear` or `env_clear_keep_coverage` followed by optional
//! whitespace and `(`, in any spelling (method chain, UFCS, split
//! across lines or comments); `fn` definitions never count. Each site
//! must have a pin row keyed by file, enclosing scope path
//! (`Type::method`, `module::function`, the bare name for a free
//! function) and occurrence index (the Nth site in that scope): `Retain`
//! (the site clears with the keep-coverage swap) or `Foreign` (the
//! spawned program is provably not instrumented: a system binary, a
//! gcc-built C fixture, an interpreter, or a script whose nested builds
//! cannot see coverage flags). A second site in a pinned scope needs
//! its own row; a same-named method on another type never rides a
//! sibling's pin. An unpinned site, a pin without a site, or an
//! explicit drop of the variable (`.env_remove`, `pre_exec` `unsetenv`
//! or `clearenv`) fails here with the exact file and scope, plus the
//! pin-row skeleton to review and paste. The ignored
//! `dump_site_inventory` test prints the whole inventory for migrations.

use std::collections::{BTreeMap, BTreeSet};
use std::path::{Path, PathBuf};

/// The disposition a scrubbed spawn pin claims for its chain.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
enum Disposition {
    /// The spawned program is instrumented under coverage: the site must
    /// clear with `env_clear_keep_coverage`.
    Retain,
    /// The spawned program is never instrumented: the chain must not add
    /// coverage flags back (`RUSTFLAGS`, `CARGO_ENCODED_RUSTFLAGS`).
    Foreign,
}

/// One classified scrubbed spawn: every scrub call in scope must match
/// exactly one row by file, enclosing scope path and occurrence index
/// (the Nth scrub call in that scope, 0-based, in source order). Two
/// calls in one scope need two rows; a bare function name never covers
/// a same-named method on another type.
struct Pin {
    file: &'static str,
    scope: &'static str,
    occurrence: usize,
    disposition: Disposition,
    reason: &'static str,
}

const PINS: &[Pin] = &[
    // One row per scrub call: (file, qualified scope, occurrence).
    // A bare function name never covers a same-named method elsewhere.
    Pin {
        file: "examples/abi-routing.rs",
        scope: "OwnedSubject::spawn",
        occurrence: 0,
        disposition: Disposition::Foreign,
        reason: "exec'd fd is a retained C fixture; the example tests never spawn",
    },
    Pin {
        file: "src/discovery/engine_tests.rs",
        scope: "DiscoveryLifecycleFixture::acquire_manifest",
        occurrence: 0,
        disposition: Disposition::Retain,
        reason: "re-exec of the instrumented lib test binary (lifecycle helper)",
    },
    Pin {
        file: "src/discovery/engine_tests.rs",
        scope: "DiscoveryLifecycleFixture::start",
        occurrence: 0,
        disposition: Disposition::Foreign,
        reason: "gcc fixture driver",
    },
    Pin {
        file: "src/discovery/engine_tests.rs",
        scope: "LazyLoader::spawn",
        occurrence: 0,
        disposition: Disposition::Foreign,
        reason: "gcc lazy_loader fixture",
    },
    Pin {
        file: "src/discovery/engine_tests.rs",
        scope: "system_scope_spawn_loaded_multi",
        occurrence: 0,
        disposition: Disposition::Foreign,
        reason: "gcc fixture driver",
    },
    Pin {
        file: "src/discovery/inventory_coordinator.rs",
        scope: "tests::CountManifestFixture::new",
        occurrence: 0,
        disposition: Disposition::Retain,
        reason: "re-exec (CountManifestFixture setup runs the lifecycle helper)",
    },
    Pin {
        file: "src/discovery/inventory_coordinator.rs",
        scope: "tests::count_manifest_full_and_tail_share_the_scan_inspection_cache",
        occurrence: 0,
        disposition: Disposition::Retain,
        reason: "first re-exec (manifest helper)",
    },
    Pin {
        file: "src/discovery/inventory_coordinator.rs",
        scope: "tests::count_manifest_full_and_tail_share_the_scan_inspection_cache",
        occurrence: 1,
        disposition: Disposition::Retain,
        reason: "second re-exec (the count proof)",
    },
    Pin {
        file: "src/discovery/pressure_native_tests.rs",
        scope: "Population::spawn_on",
        occurrence: 0,
        disposition: Disposition::Foreign,
        reason: "gcc fixture driver (per-role children)",
    },
    Pin {
        file: "src/discovery/pressure_native_tests.rs",
        scope: "Population::spawn_on",
        occurrence: 1,
        disposition: Disposition::Foreign,
        reason: "gcc fixture head (static head)",
    },
    Pin {
        file: "src/discovery/pressure_native_tests.rs",
        scope: "Population::spawn_late",
        occurrence: 0,
        disposition: Disposition::Foreign,
        reason: "gcc fixture driver",
    },
    Pin {
        file: "src/discovery/pressure_native_tests.rs",
        scope: "Population::spawn_head",
        occurrence: 0,
        disposition: Disposition::Foreign,
        reason: "gcc fixture head",
    },
    Pin {
        file: "src/discovery/pressure_native_tests.rs",
        scope: "SmallGroup::spawn",
        occurrence: 0,
        disposition: Disposition::Foreign,
        reason: "gcc fixture driver",
    },
    Pin {
        file: "src/discovery/pressure_native_tests.rs",
        scope: "SmallGroup::spawn",
        occurrence: 1,
        disposition: Disposition::Foreign,
        reason: "gcc fixture head",
    },
    Pin {
        file: "src/discovery/pressure_native_tests.rs",
        scope: "image_quota_262145_births_are_counted_identity_refusals",
        occurrence: 0,
        disposition: Disposition::Foreign,
        reason: "system true binary (wave births)",
    },
    Pin {
        file: "src/discovery/pressure_native_tests.rs",
        scope: "image_quota_262145_births_are_counted_identity_refusals",
        occurrence: 1,
        disposition: Disposition::Foreign,
        reason: "system true binary (ceiling-check births)",
    },
    Pin {
        file: "src/discovery/pressure_native_tests.rs",
        scope: "cgroup_scope_probe_flags_in_scope_ambient_only",
        occurrence: 0,
        disposition: Disposition::Foreign,
        reason: "system sleep binary",
    },
    Pin {
        file: "src/discovery/sweep_attribution_tests.rs",
        scope: "D4ThreadChild::spawn",
        occurrence: 0,
        disposition: Disposition::Retain,
        reason: "re-exec (d4 thread-mapping helper)",
    },
    Pin {
        file: "src/discovery/sweep_attribution_tests.rs",
        scope: "D4ThreadChild::spawn_clone_without_files",
        occurrence: 0,
        disposition: Disposition::Retain,
        reason: "re-exec (d4 thread-mapping helper)",
    },
    Pin {
        file: "src/discovery/sweep_attribution_tests.rs",
        scope: "D4ZombieChild::spawn",
        occurrence: 0,
        disposition: Disposition::Retain,
        reason: "re-exec (d4 zombie-mapping helper)",
    },
    Pin {
        file: "src/discovery/trace_system_seed_tests.rs",
        scope: "ProviderFixture::command",
        occurrence: 0,
        disposition: Disposition::Foreign,
        reason: "fixture driver",
    },
    Pin {
        file: "src/discovery/trace_system_seed_tests.rs",
        scope: "late_provider_fixture_waits_for_driver_exec_before_original_view",
        occurrence: 0,
        disposition: Disposition::Foreign,
        reason: "sh wrapper execing a C fixture driver",
    },
    Pin {
        file: "src/fixture_guard.rs",
        scope: "Command::env_clear_keep_coverage",
        occurrence: 0,
        disposition: Disposition::Foreign,
        reason: "helper body: clears then restores the profile var itself; never spawns",
    },
    Pin {
        file: "src/fixture_guard.rs",
        scope: "tests::coverage_profile_passthrough_sets_only_the_variable",
        occurrence: 0,
        disposition: Disposition::Foreign,
        reason: "constructed but never spawned; asserts the Some arm sets only the variable",
    },
    Pin {
        file: "src/fixture_guard.rs",
        scope: "tests::coverage_profile_passthrough_sets_only_the_variable",
        occurrence: 1,
        disposition: Disposition::Foreign,
        reason: "constructed but never spawned; asserts the None arm sets nothing",
    },
    Pin {
        file: "src/inventory/manifest_e2e_tests.rs",
        scope: "build_capacity_tail",
        occurrence: 0,
        disposition: Disposition::Retain,
        reason: "re-exec (lifecycle helper in a fresh process)",
    },
    Pin {
        file: "src/inventory/tests.rs",
        scope: "PrearmBarrier::start",
        occurrence: 0,
        disposition: Disposition::Foreign,
        reason: "gcc fixture driver",
    },
    Pin {
        file: "src/process.rs",
        scope: "tests::pidfd_denial::PidfdDenialHelper::spawn",
        occurrence: 0,
        disposition: Disposition::Retain,
        reason: "re-exec (pidfd-denial helper)",
    },
    Pin {
        file: "src/s1_tests.rs",
        scope: "d2_same_file_double_load_with_scan_evidence_forces_unknown_with_named_gap",
        occurrence: 0,
        disposition: Disposition::Foreign,
        reason: "gcc fixture driver",
    },
    Pin {
        file: "tests/artifact_contracts.rs",
        scope: "release_refuses_a_forged_seal_marker",
        occurrence: 0,
        disposition: Disposition::Foreign,
        reason: "/bin/sh runs build-release.sh; nested builds are de-instrumented (sealed env, script RUSTFLAGS without coverage)",
    },
    Pin {
        file: "tests/discovery_scan.rs",
        scope: "the_per_capture_byte_cap_accumulates_across_objects",
        occurrence: 0,
        disposition: Disposition::Foreign,
        reason: "gcc fixture driver",
    },
    Pin {
        file: "tests/e16_execution_surfaces.rs",
        scope: "HeldDriver::spawn",
        occurrence: 0,
        disposition: Disposition::Foreign,
        reason: "gcc fixture driver",
    },
    Pin {
        file: "tests/e16_execution_surfaces.rs",
        scope: "e16_drivers_fail_closed_on_hold_protocol_violations",
        occurrence: 0,
        disposition: Disposition::Foreign,
        reason: "gcc fixture driver",
    },
    Pin {
        file: "tests/e20_live_collision.rs",
        scope: "spawn_loaded",
        occurrence: 0,
        disposition: Disposition::Foreign,
        reason: "gcc fixture driver",
    },
    Pin {
        file: "tests/native_journal_link.rs",
        scope: "preflight",
        occurrence: 0,
        disposition: Disposition::Retain,
        reason: "re-exec of the instrumented build-script binary",
    },
    Pin {
        file: "tests/native_journal_link.rs",
        scope: "preflight_switch",
        occurrence: 0,
        disposition: Disposition::Retain,
        reason: "re-exec of the instrumented build-script binary",
    },
    Pin {
        file: "tests/prearm_watch_harness/mod.rs",
        scope: "Barrier::start",
        occurrence: 0,
        disposition: Disposition::Foreign,
        reason: "gcc fixture driver",
    },
    Pin {
        file: "tests/pressure_late_provider.rs",
        scope: "spawn_loaded",
        occurrence: 0,
        disposition: Disposition::Foreign,
        reason: "gcc fixture driver",
    },
    Pin {
        file: "tests/receipt_build_subjects.rs",
        scope: "bs2b_s9_fcntl_experiment_normalization_privacy_contracts",
        occurrence: 0,
        disposition: Disposition::Foreign,
        reason: "system python3 runs the held-case driver over rejection chunks (no subprocess)",
    },
    Pin {
        file: "tests/receipt_build_subjects.rs",
        scope: "bs2b_s9_fcntl_experiment_normalization_privacy_contracts",
        occurrence: 1,
        disposition: Disposition::Foreign,
        reason: "system python3 runs the held-case driver over held cases (no subprocess)",
    },
    Pin {
        file: "tests/receipt_build_subjects.rs",
        scope: "bs2b_s9_native_ptrace_lifecycle_contracts",
        occurrence: 0,
        disposition: Disposition::Foreign,
        reason: "cc compiles the RED2 C collector (sealed env, no coverage flags)",
    },
    Pin {
        file: "tests/receipt_build_subjects.rs",
        scope: "bs2b_s9_native_ptrace_lifecycle_contracts",
        occurrence: 1,
        disposition: Disposition::Foreign,
        reason: "system python3 runs the ptrace experiment driver (spawns only the uninstrumented C collector from occurrence 0)",
    },
    Pin {
        file: "tests/receipt_build_subjects.rs",
        scope: "bs2b_s9_native_ptrace_lifecycle_contracts",
        occurrence: 2,
        disposition: Disposition::Foreign,
        reason: "system sha256sum hashes RED2 BPF evidence",
    },
    Pin {
        file: "tests/receipt_build_subjects.rs",
        scope: "discover_input_v1_candidate_only_detects_two_pass_collection_mutation",
        occurrence: 0,
        disposition: Disposition::Foreign,
        reason: "system python3 runs pure contract suites (no subprocess)",
    },
    Pin {
        file: "tests/receipt_build_subjects.rs",
        scope: "discover_input_v1_candidate_only_discovers_complete_live_input",
        occurrence: 0,
        disposition: Disposition::Foreign,
        reason: "system python3 runs pure contract suites (no subprocess)",
    },
    Pin {
        file: "tests/receipt_build_subjects.rs",
        scope: "discover_input_v1_candidate_only_rejects_confirmed_green_gaps",
        occurrence: 0,
        disposition: Disposition::Foreign,
        reason: "system python3 runs pure contract suites (no subprocess)",
    },
    Pin {
        file: "tests/receipt_build_subjects.rs",
        scope: "discover_input_v1_candidate_only_rejects_final_review_gaps",
        occurrence: 0,
        disposition: Disposition::Foreign,
        reason: "system python3 runs pure contract suites (no subprocess)",
    },
    Pin {
        file: "tests/receipt_build_subjects.rs",
        scope: "discover_input_v1_candidate_only_rejects_relation_and_trace_mutation",
        occurrence: 0,
        disposition: Disposition::Foreign,
        reason: "system python3 runs pure contract suites (no subprocess)",
    },
    Pin {
        file: "tests/receipt_build_subjects.rs",
        scope: "discover_input_v1_candidate_only_rejects_reset_gaps",
        occurrence: 0,
        disposition: Disposition::Foreign,
        reason: "system python3 runs pure contract suites (no subprocess)",
    },
    Pin {
        file: "tests/receipt_build_subjects.rs",
        scope: "input_v1_discovery_api_is_candidate_only",
        occurrence: 0,
        disposition: Disposition::Foreign,
        reason: "system python3 runs the build-subject script over argv variants (spawns nothing)",
    },
    Pin {
        file: "tests/receipt_build_subjects.rs",
        scope: "input_v1_discovery_api_is_candidate_only",
        occurrence: 1,
        disposition: Disposition::Foreign,
        reason: "system python3 runs the discovery-API contract suite (spawns nothing)",
    },
    Pin {
        file: "tests/receipt_build_subjects.rs",
        scope: "input_v1_discovery_api_is_candidate_only",
        occurrence: 2,
        disposition: Disposition::Foreign,
        reason: "system python3 runs the borrowed-descriptor suites (spawns nothing)",
    },
    Pin {
        file: "tests/receipt_build_subjects.rs",
        scope: "input_v1_discovery_api_is_candidate_only",
        occurrence: 3,
        disposition: Disposition::Foreign,
        reason: "system python3 runs the input-v1 contract suite (spawns nothing)",
    },
    Pin {
        file: "tests/receipt_build_subjects.rs",
        scope: "input_v1_ledger_round_trip_and_encoder_rejects_invalid_vectors",
        occurrence: 0,
        disposition: Disposition::Foreign,
        reason: "system python3 runs the input-v1 ledger contract suite (spawns nothing)",
    },
    Pin {
        file: "tests/receipt_build_subjects.rs",
        scope: "semantic_trace_v1_private_close_outcome_contracts",
        occurrence: 0,
        disposition: Disposition::Foreign,
        reason: "system python3 runs pure contract suites (no subprocess)",
    },
    Pin {
        file: "tests/receipt_build_subjects.rs",
        scope: "semantic_trace_v1_private_dup2_outcome_contracts",
        occurrence: 0,
        disposition: Disposition::Foreign,
        reason: "system python3 runs pure contract suites (no subprocess)",
    },
    Pin {
        file: "tests/receipt_build_subjects.rs",
        scope: "semantic_trace_v1_private_dup_outcome_contracts",
        occurrence: 0,
        disposition: Disposition::Foreign,
        reason: "system python3 runs pure contract suites (no subprocess)",
    },
    Pin {
        file: "tests/receipt_build_subjects.rs",
        scope: "semantic_trace_v1_private_exec_event_contracts",
        occurrence: 0,
        disposition: Disposition::Foreign,
        reason: "system python3 runs pure contract suites (no subprocess)",
    },
    Pin {
        file: "tests/receipt_build_subjects.rs",
        scope: "semantic_trace_v1_private_fd_table_mutator_admission_contracts",
        occurrence: 0,
        disposition: Disposition::Foreign,
        reason: "system python3 runs pure contract suites (no subprocess)",
    },
    Pin {
        file: "tests/receipt_build_subjects.rs",
        scope: "semantic_trace_v1_private_open_description_contracts",
        occurrence: 0,
        disposition: Disposition::Foreign,
        reason: "system python3 runs pure contract suites (no subprocess)",
    },
    Pin {
        file: "tests/receipt_build_subjects.rs",
        scope: "semantic_trace_v1_private_state_topology_contracts",
        occurrence: 0,
        disposition: Disposition::Foreign,
        reason: "system python3 runs pure contract suites (no subprocess)",
    },
    Pin {
        file: "tests/receipt_build_subjects.rs",
        scope: "semantic_trace_v1_private_syscall_lifecycle_contracts",
        occurrence: 0,
        disposition: Disposition::Foreign,
        reason: "system python3 runs pure contract suites (no subprocess)",
    },
    Pin {
        file: "tests/support/coverage.rs",
        scope: "Command::env_clear_keep_coverage",
        occurrence: 0,
        disposition: Disposition::Foreign,
        reason: "helper body: clears then restores the profile var itself; never spawns",
    },
    Pin {
        file: "tests/support/coverage.rs",
        scope: "tests::coverage_profile_passthrough_sets_only_the_variable",
        occurrence: 0,
        disposition: Disposition::Foreign,
        reason: "constructed but never spawned; asserts the Some arm sets only the variable",
    },
    Pin {
        file: "tests/support/coverage.rs",
        scope: "tests::coverage_profile_passthrough_sets_only_the_variable",
        occurrence: 1,
        disposition: Disposition::Foreign,
        reason: "constructed but never spawned; asserts the None arm sets nothing",
    },
    Pin {
        file: "tests/system_scope.rs",
        scope: "spawn_loaded",
        occurrence: 0,
        disposition: Disposition::Foreign,
        reason: "gcc fixture driver",
    },
    Pin {
        file: "tests/system_scope.rs",
        scope: "spawn_loaded_multi",
        occurrence: 0,
        disposition: Disposition::Foreign,
        reason: "gcc fixture driver",
    },
    Pin {
        file: "tests/t2_cold_start.rs",
        scope: "cold_run",
        occurrence: 0,
        disposition: Disposition::Retain,
        reason: "instrumented observer binary with a scrubbed cold-start env",
    },
    Pin {
        file: "tests/t2_cold_start.rs",
        scope: "cold_start_doctor_ignores_spoofed_sudo_uid",
        occurrence: 0,
        disposition: Disposition::Retain,
        reason: "instrumented observer binary plus spoofed SUDO_* only",
    },
];

/// Lexer states for blanking Rust strings, chars and comments (braces and
/// call shapes inside them must not count as code).
#[derive(Clone, Copy, PartialEq, Eq)]
enum Lex {
    Code,
    LineComment,
    BlockComment(usize),
    Str,
    Char,
    RawStr(usize),
}

/// `text` with every string, char and comment replaced by blanks (newlines
/// kept, so line numbers still align with the original). Structure checks
/// (sites, blocks, chains) run on this; checks that read string contents
/// ([`blank_comments`]) need the strings kept.
fn blank_non_code(text: &str) -> String {
    blank_with(text, true)
}

/// `text` with only comments replaced by blanks: string and char contents
/// stay readable for checks that match string literals (flag names).
fn blank_comments(text: &str) -> String {
    blank_with(text, false)
}

fn blank_with(text: &str, blank_strings: bool) -> String {
    let chars: Vec<char> = text.chars().collect();
    let mut out: Vec<char> = chars.clone();
    let mut blank_from: Option<usize> = None;
    let mut state = Lex::Code;
    let mut index = 0;
    let blank_through = |out: &mut Vec<char>, from: usize, through: usize| {
        let end = through.min(out.len().saturating_sub(1));
        for slot in &mut out[from..=end] {
            if *slot != '\n' {
                *slot = ' ';
            }
        }
    };
    while index < chars.len() {
        let here = chars[index];
        let next = chars.get(index + 1).copied().unwrap_or('\0');
        match state {
            Lex::Code => {
                if here == '/' && next == '/' {
                    blank_from = Some(index);
                    state = Lex::LineComment;
                    index += 2;
                } else if here == '/' && next == '*' {
                    blank_from = Some(index);
                    state = Lex::BlockComment(1);
                    index += 2;
                } else if here == '"' {
                    if blank_strings {
                        blank_from = Some(index);
                    }
                    state = Lex::Str;
                    index += 1;
                } else if here == 'r' && (next == '"' || next == '#') {
                    let mut hashes = 0;
                    while chars.get(index + 1 + hashes) == Some(&'#') {
                        hashes += 1;
                    }
                    if chars.get(index + 1 + hashes) == Some(&'"') {
                        if blank_strings {
                            blank_from = Some(index);
                        }
                        state = Lex::RawStr(hashes);
                        index += 2 + hashes;
                    } else {
                        index += 1;
                    }
                } else if here == '\'' {
                    // A char literal (`'x'`, `'\n'`); a lone tick is a
                    // lifetime and stays code.
                    let is_char = next == '\\'
                        || chars.get(index + 2).is_some_and(|closing| *closing == '\'');
                    if is_char {
                        if blank_strings {
                            blank_from = Some(index);
                        }
                        state = Lex::Char;
                        index += 1;
                    } else {
                        index += 1;
                    }
                } else {
                    index += 1;
                }
            }
            Lex::LineComment => {
                if here == '\n' {
                    if let Some(from) = blank_from.take() {
                        blank_through(&mut out, from, index.saturating_sub(1));
                    }
                    state = Lex::Code;
                }
                index += 1;
            }
            Lex::BlockComment(depth) => {
                if here == '/' && next == '*' {
                    state = Lex::BlockComment(depth + 1);
                    index += 2;
                } else if here == '*' && next == '/' {
                    if depth == 1 {
                        if let Some(from) = blank_from.take() {
                            blank_through(&mut out, from, index + 1);
                        }
                        state = Lex::Code;
                    } else {
                        state = Lex::BlockComment(depth - 1);
                    }
                    index += 2;
                } else {
                    index += 1;
                }
            }
            Lex::Str => {
                if here == '\\' {
                    index += 2;
                } else if here == '"' {
                    if let Some(from) = blank_from.take() {
                        blank_through(&mut out, from, index);
                    }
                    state = Lex::Code;
                    index += 1;
                } else {
                    index += 1;
                }
            }
            Lex::Char => {
                if here == '\\' {
                    index += 2;
                } else if here == '\'' {
                    if let Some(from) = blank_from.take() {
                        blank_through(&mut out, from, index);
                    }
                    state = Lex::Code;
                    index += 1;
                } else {
                    index += 1;
                }
            }
            Lex::RawStr(hashes) => {
                if here == '"' && (0..hashes).all(|h| chars.get(index + 1 + h) == Some(&'#')) {
                    if let Some(from) = blank_from.take() {
                        blank_through(&mut out, from, index + hashes);
                    }
                    state = Lex::Code;
                    index += 1 + hashes;
                } else {
                    index += 1;
                }
            }
        }
    }
    if let Some(from) = blank_from {
        let end = out.len().saturating_sub(1);
        blank_through(&mut out, from, end);
    }
    out.into_iter().collect()
}

/// A `fn` name on one blanked line, if the line opens a function item.
fn fn_name_on(line: &str) -> Option<String> {
    let mut rest = line.trim_start();
    // Visibility, then qualifiers in any order (`pub(crate)`, `const`,
    // `async`, `unsafe`, `extern "..."`), then the `fn` keyword.
    if let Some(tail) = rest.strip_prefix("pub") {
        rest = tail;
        if let Some(paren) = rest.strip_prefix('(')
            && let Some(end) = paren.find(')')
        {
            rest = &paren[end + 1..];
        }
        rest = rest.trim_start();
    }
    loop {
        let before = rest;
        for qualifier in ["const", "async", "unsafe"] {
            if let Some(tail) = rest.strip_prefix(qualifier)
                && tail.starts_with([' ', '\t'])
            {
                rest = tail.trim_start();
            }
        }
        if let Some(tail) = rest.strip_prefix("extern")
            && tail.starts_with([' ', '\t', '"'])
        {
            rest = tail.trim_start_matches([' ', '\t']);
            if let Some(quoted) = rest.strip_prefix('"')
                && let Some(end) = quoted.find('"')
            {
                rest = quoted[end + 1..].trim_start();
            }
        }
        if rest.len() == before.len() {
            break;
        }
    }
    let tail = rest.strip_prefix("fn")?;
    if !tail.starts_with([' ', '\t']) {
        return None;
    }
    let name: String = tail
        .trim_start()
        .chars()
        .take_while(|c| c.is_alphanumeric() || *c == '_')
        .collect();
    if name.is_empty() { None } else { Some(name) }
}

/// (word, byte start, byte end) over ASCII identifier characters.
fn word_ranges(text: &str) -> Vec<(&str, usize, usize)> {
    let bytes = text.as_bytes();
    let mut words = Vec::new();
    let mut index = 0;
    while index < bytes.len() {
        let byte = bytes[index];
        if byte.is_ascii_alphabetic() || byte == b'_' {
            let start = index;
            while index < bytes.len()
                && (bytes[index].is_ascii_alphanumeric() || bytes[index] == b'_')
            {
                index += 1;
            }
            words.push((&text[start..index], start, index));
        } else {
            index += 1;
        }
    }
    words
}

/// The identifier starting at the first identifier character at or after
/// `from` (only whitespace and `&`/lifetime markers may intervene, for
/// `impl Trait for &Foo` shapes); `None` when none follows.
fn ident_after(text: &str, from: usize) -> Option<String> {
    let mut rest = text.get(from..)?.trim_start();
    if let Some(tail) = rest.strip_prefix('&') {
        rest = tail.trim_start();
        if let Some(lifetime) = rest.strip_prefix('\'') {
            let end = lifetime
                .find(|c: char| !(c.is_ascii_alphanumeric() || c == '_'))
                .unwrap_or(lifetime.len());
            rest = lifetime[end..].trim_start();
        }
    }
    match rest.chars().next() {
        Some(c) if c.is_ascii_alphabetic() || c == '_' => {}
        _ => return None,
    }
    Some(
        rest.chars()
            .take_while(|c| c.is_ascii_alphanumeric() || *c == '_')
            .collect(),
    )
}

/// Past the balanced `<...>` group `rest` starts with (`->` inside bounds
/// is not a bracket); `None` when it never balances.
fn skip_generic_group(rest: &str) -> Option<&str> {
    let bytes = rest.as_bytes();
    if bytes.first() != Some(&b'<') {
        return None;
    }
    let mut depth = 0usize;
    let mut index = 0;
    while index < bytes.len() {
        if rest[index..].starts_with("->") {
            index += 2;
            continue;
        }
        match bytes[index] {
            b'<' => depth += 1,
            b'>' => {
                depth -= 1;
                if depth == 0 {
                    return Some(&rest[index + 1..]);
                }
            }
            _ => {}
        }
        index += 1;
    }
    None
}

/// The implemented type of an `impl` block header (`impl Foo`,
/// `impl<T> Foo<T>`, `impl Trait for Foo`, `unsafe impl ...`), if the
/// joined header opens one. Tuple/array/reference targets and unbalanced
/// headers return `None`: the block passes through and the scope falls
/// back to the bare function, which fails loudly against its pin.
fn impl_name_on(header: &str) -> Option<String> {
    let words = word_ranges(header);
    let impl_at = words.iter().position(|(word, _, _)| *word == "impl")?;
    if let Some((_, _, end)) = words[impl_at..].iter().find(|(word, _, _)| *word == "for") {
        return ident_after(header, *end);
    }
    let (_, _, end) = words[impl_at];
    let mut rest = header[end..].trim_start();
    if rest.starts_with('<') {
        rest = skip_generic_group(rest)?.trim_start();
    }
    let name: String = rest
        .chars()
        .take_while(|c| c.is_ascii_alphanumeric() || *c == '_')
        .collect();
    if name.is_empty()
        || !(rest
            .chars()
            .next()
            .is_some_and(|c| c.is_ascii_alphabetic() || c == '_'))
    {
        return None;
    }
    Some(name)
}

/// A `mod` name on a joined header, if it opens a module block.
fn mod_name_on(header: &str) -> Option<String> {
    let words = word_ranges(header);
    let mod_at = words.iter().position(|(word, _, _)| *word == "mod")?;
    ident_after(header, words[mod_at].2)
}

/// The named item opening the block whose `{` sits on the 1-based
/// `brace_line`, with whether it is a `fn`: the `fn` name wins (a
/// signature holds at most one), then the `impl` type, then the `mod`
/// path segment.
fn block_item_on(joined: &[Vec<char>], brace_line: usize) -> Option<(bool, String)> {
    // The brace line always belongs to this block; lines above only
    // while they hold no block boundary of their own (a `{` above
    // opens another block, so the signature ends there: a closure's
    // scan must not claim its enclosing `fn`'s name).
    let mut signature = vec![joined[brace_line - 1].iter().collect::<String>()];
    for back in 1..40 {
        let probe = brace_line.saturating_sub(back);
        if probe == 0 {
            break;
        }
        let text: String = joined[probe - 1].iter().collect();
        if text.trim().is_empty() || text.contains(';') || text.contains('}') || text.contains('{')
        {
            break;
        }
        signature.push(text);
    }
    // Nearest line first: the brace line's own item wins over anything
    // further up the signature.
    for line in signature.iter() {
        if let Some(name) = fn_name_on(line) {
            return Some((true, name));
        }
    }
    let header = signature
        .iter()
        .rev()
        .cloned()
        .collect::<Vec<_>>()
        .join(" ");
    impl_name_on(&header)
        .map(|name| (false, name))
        .or_else(|| mod_name_on(&header).map(|name| (false, name)))
}

/// The enclosing scope path of the 1-based `site_line`: the chain of
/// named items holding the site, outermost first (`Type::method`,
/// `module::function`, `outer::inner` for nested functions, the bare
/// name for a free function). Non-item blocks (branches, loops,
/// closures) pass through. `None` when no enclosing `fn` exists.
fn enclosing_fn(blanked_lines: &[&str], site_line: usize) -> Option<String> {
    let joined: Vec<Vec<char>> = blanked_lines
        .iter()
        .map(|line| line.chars().collect())
        .collect();
    let mut chain: Vec<String> = Vec::new();
    let mut saw_fn = false;
    let mut depth = 0usize;
    let mut line = site_line;
    // Start past the end of the site line (the site itself is code).
    let mut col = joined.get(site_line.saturating_sub(1)).map_or(0, Vec::len);
    loop {
        if col == 0 {
            if line <= 1 {
                return saw_fn.then(|| chain.iter().rev().cloned().collect::<Vec<_>>().join("::"));
            }
            line -= 1;
            col = joined.get(line.saturating_sub(1)).map_or(0, Vec::len);
            continue;
        }
        col -= 1;
        let here = joined[line - 1][col];
        if here == '}' {
            depth += 1;
        } else if here == '{' {
            if depth > 0 {
                depth -= 1;
            } else if let Some((is_fn, name)) = block_item_on(&joined, line) {
                // A `fn` header anywhere in the chain proves the site
                // sits in function code (a bare `mod` chain does not).
                saw_fn |= is_fn;
                chain.push(name);
            }
        }
        if line == 1 && col == 0 {
            return saw_fn.then(|| chain.iter().rev().cloned().collect::<Vec<_>>().join("::"));
        }
    }
}

/// Collect workspace Rust sources, skipping build outputs, vendored
/// inputs, version control and the unbuilt `spike/` area.
fn rust_files(root: &Path) -> Vec<PathBuf> {
    let mut files = Vec::new();
    let mut stack = vec![root.to_path_buf()];
    while let Some(dir) = stack.pop() {
        let entries = std::fs::read_dir(&dir)
            .unwrap_or_else(|error| panic!("read {}: {error}", dir.display()));
        for entry in entries {
            let entry =
                entry.unwrap_or_else(|error| panic!("dir entry under {}: {error}", dir.display()));
            let path = entry.path();
            if entry
                .file_type()
                .unwrap_or_else(|error| panic!("file type of {}: {error}", path.display()))
                .is_symlink()
            {
                // Never descend through links (fixture roots symlink
                // subtrees); a linked Rust file still scans by its path.
                if path.extension().is_some_and(|ext| ext == "rs") {
                    files.push(path);
                }
                continue;
            }
            let name = entry.file_name().to_string_lossy().into_owned();
            if path.is_dir() {
                if ["target", ".git", "third-party", "spike"].contains(&name.as_str()) {
                    continue;
                }
                stack.push(path);
            } else if path.extension().is_some_and(|ext| ext == "rs") {
                files.push(path);
            }
        }
    }
    files.sort();
    files
}

/// Whether the identifier starting at `start` is a `fn` definition name
/// (the keep-coverage trait declaration and impl): definitions clear
/// nothing and are never sites.
fn preceded_by_fn(chars: &[char], mut index: usize) -> bool {
    while index > 0 && (chars[index - 1] == ' ' || chars[index - 1] == '\t') {
        index -= 1;
    }
    if index < 2 || chars[index - 2] != 'f' || chars[index - 1] != 'n' {
        return false;
    }
    index == 2 || !(chars[index - 3].is_ascii_alphanumeric() || chars[index - 3] == '_')
}

/// (1-based line, 0-based column) of every scrub call in blanked code:
/// the identifier `env_clear` or `env_clear_keep_coverage` followed by
/// optional whitespace and `(`. Whitespace spans newlines (comments
/// already blank to spaces), so `cmd.env_clear /* c */ ()` and a call
/// split across lines count. Matching is dot-independent, so UFCS
/// `Command::env_clear(&mut cmd)` counts too. The longest identifier
/// wins at each position, so the swap never double-counts as a bare
/// clear. Reported at the identifier's line.
fn scrub_spans(blanked: &str) -> Vec<(usize, usize)> {
    let chars: Vec<char> = blanked.chars().collect();
    let mut spans = Vec::new();
    let mut index = 0;
    let mut line = 1usize;
    let mut col = 0usize;
    while index < chars.len() {
        let here = chars[index];
        if here == '\n' {
            line += 1;
            col = 0;
            index += 1;
            continue;
        }
        if here.is_ascii_alphabetic() || here == '_' {
            let start = index;
            let start_line = line;
            let start_col = col;
            while index < chars.len()
                && (chars[index].is_ascii_alphanumeric() || chars[index] == '_')
            {
                index += 1;
                col += 1;
            }
            let ident: String = chars[start..index].iter().collect();
            if (ident == "env_clear" || ident == "env_clear_keep_coverage")
                && !preceded_by_fn(&chars, start)
            {
                let mut probe = index;
                while probe < chars.len() && chars[probe].is_whitespace() {
                    probe += 1;
                }
                if probe < chars.len() && chars[probe] == '(' {
                    spans.push((start_line, start_col));
                }
            }
            continue;
        }
        index += 1;
        col += 1;
    }
    spans
}

/// The 1-based line numbers holding a scrub call in code (one entry per
/// call; two calls on one line yield the line twice).
fn scrub_sites(blanked: &str) -> Vec<usize> {
    scrub_spans(blanked).iter().map(|(line, _)| *line).collect()
}

/// Chain facts for the window after a scrub site: it ends at the next
/// `Command::new` (a new chain) or the cap, whichever comes first.
/// Structure checks read the fully blanked lines; the flag check reads the
/// comment-only blanked lines (string contents stay visible). Needles are
/// spelled in fragments so this file never matches its own scan.
struct ChainFacts {
    adds_coverage_flags: bool,
    has_terminator: bool,
}

fn chain_facts(blanked_lines: &[&str], comment_lines: &[&str], site_line: usize) -> ChainFacts {
    let mut facts = ChainFacts {
        adds_coverage_flags: false,
        has_terminator: false,
    };
    let rustflags: String = [".env(", "\"RUST", "FLAGS\""].concat();
    let encoded: String = [".env(", "\"CARGO_ENCODED_RUST", "FLAGS\""].concat();
    for (line, comment) in blanked_lines
        .iter()
        .zip(comment_lines.iter())
        .skip(site_line)
        .take(80)
    {
        if line.contains("Command::new") {
            break;
        }
        let compact: String = comment.chars().filter(|c| !c.is_whitespace()).collect();
        if compact.contains(&rustflags) || compact.contains(&encoded) {
            facts.adds_coverage_flags = true;
        }
        if line.contains(".spawn(") || line.contains(".output(") || line.contains(".status(") {
            facts.has_terminator = true;
        }
    }
    facts
}

/// Whether comment-blanked `text` explicitly drops the profile variable:
/// `.env_remove("LLVM_PROFILE_FILE")` on a command, `unsetenv` of it in a
/// `pre_exec` hook, or a bare `clearenv()`. Each needle is spelled in
/// fragments so this file never matches its own scan.
fn removes_profile(comments: &str) -> bool {
    let forbid: String = [".env_", "remove", "(\"LLVM", "_PROFILE_FILE\")"].concat();
    let unset: String = ["unset", "env(\"LLVM", "_PROFILE_FILE\")"].concat();
    let clear: String = ["clear", "env("].concat();
    let compact: String = comments.chars().filter(|c| !c.is_whitespace()).collect();
    compact.contains(&forbid) || compact.contains(&unset) || compact.contains(&clear)
}

fn check_tree(root: &Path) -> Vec<String> {
    check_tree_with_pins(root, PINS)
}

/// The closure check over `root` with an explicit pin table, so fixture
/// tests can drive the real logic on synthetic trees.
fn check_tree_with_pins(root: &Path, pins: &[Pin]) -> Vec<String> {
    let mut failures = Vec::new();
    // `spike/` stays out of the scan only while it stays out of the
    // workspace: a member line naming it must re-pin its helpers here.
    let manifest = std::fs::read_to_string(root.join("Cargo.toml"))
        .unwrap_or_else(|error| panic!("read Cargo.toml: {error}"));
    let members = manifest
        .lines()
        .find(|line| line.trim_start().starts_with("members"))
        .unwrap_or_else(|| panic!("Cargo.toml names no workspace members"));
    assert!(
        members.contains(']'),
        "workspace members span lines now; scope the spike/ exclusion to the whole list"
    );
    assert!(
        !members.contains("spike"),
        "spike/ joined the workspace; pin its scrubbed spawns"
    );
    let mut pinned: BTreeSet<(&str, &str, usize)> = BTreeSet::new();
    for pin in pins {
        if !pinned.insert((pin.file, pin.scope, pin.occurrence)) {
            failures.push(format!(
                "duplicate pin {} :: {}#{}",
                pin.file, pin.scope, pin.occurrence
            ));
        }
    }
    let mut seen: BTreeSet<(String, String, usize)> = BTreeSet::new();
    let mut site_count = 0;
    for path in rust_files(root) {
        let rel = path
            .strip_prefix(root)
            .unwrap_or(&path)
            .to_string_lossy()
            .into_owned();
        let text = std::fs::read_to_string(&path)
            .unwrap_or_else(|error| panic!("read {}: {error}", path.display()));
        let blanked = blank_non_code(&text);
        let comments = blank_comments(&text);
        if removes_profile(&comments) {
            failures.push(format!(
                "{rel}: explicit env_remove of LLVM_PROFILE_FILE is forbidden; keep the passthrough"
            ));
        }
        let lines: Vec<&str> = blanked.lines().collect();
        let comment_lines: Vec<&str> = comments.lines().collect();
        let mut groups: BTreeMap<String, Vec<(usize, usize)>> = BTreeMap::new();
        for (site, col) in scrub_spans(&blanked) {
            site_count += 1;
            match enclosing_fn(&lines, site) {
                Some(scope) => groups.entry(scope).or_default().push((site, col)),
                None => failures.push(format!("{rel}:{site}: scrub outside any function")),
            }
        }
        for (scope, mut sites) in groups {
            sites.sort();
            for (occurrence, (site, _)) in sites.iter().enumerate() {
                seen.insert((rel.clone(), scope.clone(), occurrence));
                let Some(pin) = pins.iter().find(|pin| {
                    pin.file == rel && pin.scope == scope.as_str() && pin.occurrence == occurrence
                }) else {
                    let program = lines
                        .iter()
                        .take(*site)
                        .rfind(|line| line.contains("Command::new"))
                        .unwrap_or(&"");
                    failures.push(format!(
                        "{rel}:{site} ({scope}#{occurrence}): unpinned scrubbed spawn; review the chain, then add:\nPin {{ file: \"{rel}\", scope: \"{scope}\", occurrence: {occurrence}, disposition: Disposition::Retain, reason: \"...\" }} ({})",
                        program.trim()
                    ));
                    continue;
                };
                let facts = chain_facts(&lines, &comment_lines, *site);
                match pin.disposition {
                    Disposition::Retain => {
                        // The terminator proves the chain under check really
                        // executes the instrumented child here (a swap on a
                        // chain that never spawns would pass vacuously).
                        if !facts.has_terminator {
                            failures.push(format!(
                                "{rel}:{site} ({scope}#{occurrence}): retain pin without a spawn/output/status in the chain window"
                            ));
                        }
                        // The site line itself must carry the swap.
                        let swapped = lines[site - 1].contains("env_clear_keep_coverage");
                        if !swapped {
                            failures.push(format!(
                                "{rel}:{site} ({}#{}): {} loses LLVM_PROFILE_FILE; swap .env_clear() for .env_clear_keep_coverage() ({})",
                                scope, occurrence, pin.reason, rel
                            ));
                        }
                    }
                    Disposition::Foreign => {
                        if facts.adds_coverage_flags {
                            failures.push(format!(
                                "{rel}:{site} ({scope}#{occurrence}): foreign pin re-adds coverage flags; move it to Retain"
                            ));
                        }
                    }
                }
            }
        }
    }
    for pin in pins {
        if !seen.contains(&(pin.file.to_string(), pin.scope.to_string(), pin.occurrence)) {
            failures.push(format!(
                "stale pin {} :: {}#{} ({:?}); remove it",
                pin.file, pin.scope, pin.occurrence, pin.disposition
            ));
        }
    }
    failures.insert(0, format!("{site_count} scrub sites, {} pins", pins.len()));
    failures
}

#[test]
fn every_scrubbed_spawn_is_classified_and_covered() {
    let root = PathBuf::from(env!("CARGO_MANIFEST_DIR"));
    let mut failures = check_tree(&root);
    let summary = failures.remove(0);
    assert!(
        failures.is_empty(),
        "coverage env closure ({summary}):\n{}",
        failures.join("\n")
    );
}

#[test]
fn lexer_blanks_strings_comments_and_chars() {
    let text = "fn f() {\n    let s = \".env_clear(\"; // .env_clear(\n    /* .env_clear( { */\n    let c = '{';\n    let r = r#\".env_clear(\"#;\n    real.env_clear();\n    keep.env_clear_keep_coverage();\n}\n";
    let blanked = blank_non_code(text);
    // Both spellings are sites; the swap line counts once (the bare
    // needle needs the paren right after `clear`).
    assert_eq!(scrub_sites(&blanked), vec![6, 7]);
    assert_eq!(blanked.matches('{').count(), 1);
    assert_eq!(blanked.matches('}').count(), 1);
}

#[test]
fn enclosing_fn_skips_local_items_and_blocks() {
    let text = "\
fn outer() {\n\
    struct Cleanup;\n\
    impl Drop for Cleanup {\n\
        fn drop(&mut self) {}\n\
    }\n\
    if true {\n\
        thing.env_clear();\n\
    }\n\
}\n";
    let blanked = blank_non_code(text);
    let lines: Vec<&str> = blanked.lines().collect();
    assert_eq!(enclosing_fn(&lines, 7).as_deref(), Some("outer"));
}

#[test]
fn enclosing_fn_crosses_long_signatures_and_closures() {
    let text = "\
fn spawn_on(\n\
    a: usize,\n\
    b: usize,\n\
    c: usize,\n\
    d: usize,\n\
    e: usize,\n\
    f: usize,\n\
) -> Self {\n\
    let run = |x: usize| {\n\
        thing.env_clear();\n\
    };\n\
}\n";
    let blanked = blank_non_code(text);
    let lines: Vec<&str> = blanked.lines().collect();
    assert_eq!(enclosing_fn(&lines, 10).as_deref(), Some("spawn_on"));
}

/// Chain facts for a blanked fixture whose scrub site is line 1.
fn chain_facts_for(lines: &[&str]) -> ChainFacts {
    let blanked: Vec<String> = lines.iter().map(|line| blank_non_code(line)).collect();
    let comments: Vec<String> = lines.iter().map(|line| blank_comments(line)).collect();
    let blank_refs: Vec<&str> = blanked.iter().map(String::as_str).collect();
    let comment_refs: Vec<&str> = comments.iter().map(String::as_str).collect();
    chain_facts(&blank_refs, &comment_refs, 1)
}

#[test]
fn chain_facts_reads_flag_strings_through_comments() {
    // A flags re-add on a string-bearing line counts, comments don't hide
    // it, and the terminator still resolves on the blanked side.
    let facts = chain_facts_for(&[
        "        .env_clear()",
        "        .env(\"RUSTFLAGS\", \"--cfg x\") // keep",
        "        .output()",
    ]);
    assert!(facts.adds_coverage_flags);
    assert!(facts.has_terminator);
    // The encoded spelling counts too.
    let facts = chain_facts_for(&[
        "        .env_clear()",
        "        .env(\"CARGO_ENCODED_RUSTFLAGS\", \"-C x\")",
        "        .spawn()",
    ]);
    assert!(facts.adds_coverage_flags);
    // A clean chain stays clean even next to a comment that names flags.
    let facts = chain_facts_for(&[
        "        .env_clear()",
        "        // never .env(\"RUSTFLAGS\", _) here",
        "        .env(\"PATH\", \"x\")",
        "        .output()",
    ]);
    assert!(!facts.adds_coverage_flags);
    assert!(facts.has_terminator);
}

#[test]
fn forbid_needle_matches_calls_not_prose() {
    // Fixtures spelled in fragments: the forbid scan reads this file too.
    let call = ["    cmd.env_rem", "ove(\"LLVM_PROFILE_FILE\");\n"].concat();
    let spaced = ["    cmd.env_rem", "ove( \"LLVM_PROFILE_FILE\" );\n"].concat();
    assert!(removes_profile(&call));
    assert!(removes_profile(&spaced));
    assert!(!removes_profile(
        "// env_remove of LLVM_PROFILE_FILE is forbidden\n"
    ));
    assert!(!removes_profile(
        "check the env_remove(\"LLVM_PROFILE_FILE\") idiom\n"
    ));
}

#[test]
fn fn_headers_with_qualifiers_resolve() {
    for (header, want) in [
        ("fn plain() {", "plain"),
        ("pub(crate) async fn qux<T>(x: T) {", "qux"),
        ("    unsafe fn risky() {", "risky"),
        ("pub fn generic<A>(a: A) {", "generic"),
    ] {
        assert_eq!(fn_name_on(header), Some(want.to_string()), "{header}");
    }
    assert_eq!(fn_name_on("    let f = |x| x;"), None);
    assert_eq!(fn_name_on("    // fn comment() {"), None);
}

/// Build a synthetic workspace root: a minimal `Cargo.toml` plus one
/// Rust file, so fixture tests drive the real [`check_tree_with_pins`].
fn fixture_root(file: &str, contents: &str) -> tempfile::TempDir {
    let root = tempfile::tempdir().expect("fixture tempdir");
    std::fs::write(
        root.path().join("Cargo.toml"),
        "[workspace]\nmembers = [\".\"]\n",
    )
    .expect("fixture manifest");
    let path = root.path().join(file);
    if let Some(parent) = path.parent() {
        std::fs::create_dir_all(parent).expect("fixture parent");
    }
    std::fs::write(&path, contents).expect("fixture source");
    root
}

/// A pin row over leaked strings (fixtures cannot name `'static` storage).
fn fixture_pin(file: &str, scope: &str, occurrence: usize, disposition: Disposition) -> Pin {
    Pin {
        file: Box::leak(file.to_owned().into_boxed_str()),
        scope: Box::leak(scope.to_owned().into_boxed_str()),
        occurrence,
        disposition,
        reason: "fixture",
    }
}

#[test]
fn ufcs_spelling_is_a_site() {
    // `Command::env_clear(&mut cmd)` clears exactly like the method call
    // (review probe: rustfmt-clean, `get_envs` empty); the scanner must
    // see it as a scrub site.
    let text = "fn f() {\n    std::process::Command::env_clear(&mut cmd);\n}\n";
    assert_eq!(scrub_sites(&blank_non_code(text)), vec![2]);
}

#[test]
fn whitespace_separated_spelling_is_a_site() {
    // Comments blank to spaces and calls may split across lines; all of
    // these clear and must count as sites.
    let text = "fn f() {\n    cmd.env_clear /* c */ ();\n    cmd.env_clear\n        ();\n}\n";
    assert_eq!(scrub_sites(&blank_non_code(text)), vec![2, 3]);
}

#[test]
fn same_named_methods_have_distinct_scopes() {
    // `DiscoveryLifecycleFixture::start` vs `LearnedPinStderrCapture::start`:
    // a pin on one must never cover a scrub in the other.
    let text = "impl A {\n    fn start() {\n        cmd.env_clear();\n    }\n}\nimpl B {\n    fn start() {\n        cmd.env_clear();\n    }\n}\n";
    let blanked = blank_non_code(text);
    let lines: Vec<&str> = blanked.lines().collect();
    let first = enclosing_fn(&lines, 3).expect("scope of first start");
    let second = enclosing_fn(&lines, 8).expect("scope of second start");
    assert_ne!(first, second, "same simple name must not share a pin key");
}

#[test]
fn second_scrub_in_pinned_fn_fails() {
    // A pin covers its reviewed sites exactly: one more scrub in the
    // same function must fail, not ride the existing pin.
    let root = fixture_root(
        "src/one.rs",
        "fn pinned() {\n    let _ = std::process::Command::new(\"a\");\n    cmd.env_clear();\n    let _ = cmd.status();\n    let _ = std::process::Command::new(\"b\");\n    cmd.env_clear();\n    let _ = cmd.status();\n}\n",
    );
    let pins = [fixture_pin("src/one.rs", "pinned", 0, Disposition::Foreign)];
    let failures = check_tree_with_pins(root.path(), &pins);
    assert!(
        failures.iter().any(|failure| failure.contains("pinned")),
        "second scrub must fail, got: {failures:?}"
    );
}

#[test]
fn same_name_other_type_scrub_fails() {
    // Devin's injected case: an instrumented re-exec in
    // `LearnedPinStderrCapture::start` must not pass through the
    // unrelated `DiscoveryLifecycleFixture::start` pin.
    let root = fixture_root(
        "src/two.rs",
        "impl Reviewed {\n    fn start() {\n        let _ = std::process::Command::new(\"true\");\n        cmd.env_clear();\n        let _ = cmd.status();\n    }\n}\nimpl Other {\n    fn start() {\n        let mut hole = std::process::Command::new(std::env::current_exe().unwrap());\n        hole.env_clear();\n        let _ = hole.status();\n    }\n}\n",
    );
    let pins = [fixture_pin(
        "src/two.rs",
        "Reviewed::start",
        0,
        Disposition::Foreign,
    )];
    let failures = check_tree_with_pins(root.path(), &pins);
    assert!(
        failures.iter().any(|failure| failure.contains("Other")),
        "unreviewed-type scrub must fail, got: {failures:?}"
    );
}

#[test]
fn unpinned_ufcs_scrub_fails() {
    // Devin's UFCS case spelled in a fresh function: invisible today.
    let root = fixture_root(
        "src/three.rs",
        "fn fresh() {\n    let mut hole = std::process::Command::new(std::env::current_exe().unwrap());\n    std::process::Command::env_clear(&mut hole);\n    let _ = hole.status();\n}\n",
    );
    let failures = check_tree_with_pins(root.path(), &[]);
    assert!(
        failures.iter().any(|failure| failure.contains("three.rs")),
        "unpinned UFCS scrub must fail, got: {failures:?}"
    );
}

#[test]
fn fn_definitions_are_not_sites() {
    // The keep-coverage trait declares and defines the swap; neither
    // clears anything and neither may need a pin.
    let text = "trait Keep {\n    fn env_clear_keep_coverage(&mut self) -> &mut Self;\n}\nimpl Keep for C {\n    fn env_clear_keep_coverage(&mut self) -> &mut Self {\n        self\n    }\n}\n";
    assert!(scrub_sites(&blank_non_code(text)).is_empty());
    // A bare `fn env_clear` definition would not be a site either.
    let bare = "fn env_clear() {}\n";
    assert!(scrub_sites(&blank_non_code(bare)).is_empty());
}

#[test]
fn scope_paths_cover_impl_mod_and_nesting() {
    let text = "mod outer {\n    struct S;\n    impl S {\n        fn method() {\n            cmd.env_clear();\n        }\n    }\n    fn free() {\n        cmd.env_clear();\n    }\n}\nfn top() {\n    fn nested() {\n        cmd.env_clear();\n    }\n}\n";
    let blanked = blank_non_code(text);
    let lines: Vec<&str> = blanked.lines().collect();
    assert_eq!(enclosing_fn(&lines, 5).as_deref(), Some("outer::S::method"));
    assert_eq!(enclosing_fn(&lines, 9).as_deref(), Some("outer::free"));
    assert_eq!(enclosing_fn(&lines, 14).as_deref(), Some("top::nested"));
}

#[test]
fn impl_headers_resolve_plain_generic_and_for() {
    assert_eq!(impl_name_on("impl Foo {").as_deref(), Some("Foo"));
    assert_eq!(impl_name_on("unsafe impl Bar {").as_deref(), Some("Bar"));
    assert_eq!(impl_name_on("impl<T> Qux<T> {").as_deref(), Some("Qux"));
    assert_eq!(
        impl_name_on("impl<T: Bound> Qux<T> where T: Send {").as_deref(),
        Some("Qux")
    );
    assert_eq!(
        impl_name_on("impl Drop for Cleanup {").as_deref(),
        Some("Cleanup")
    );
    assert_eq!(
        impl_name_on("impl<F: Fn() -> u32> Holder<F> {").as_deref(),
        Some("Holder")
    );
    assert_eq!(
        mod_name_on("pub(crate) mod inner {").as_deref(),
        Some("inner")
    );
    assert_eq!(impl_name_on("fn not_impl() {"), None);
    assert_eq!(mod_name_on("fn modular() {"), None);
}

#[test]
fn pre_exec_needles_match_calls_not_prose() {
    // Fixtures spelled in fragments: the forbid scan reads this file too.
    let unset = [
        "    unsafe { libc::unset",
        "env(\"LLVM_PROFILE_FILE\"); }\n",
    ]
    .concat();
    let clear = ["    unsafe { libc::clear", "env(); }\n"].concat();
    assert!(removes_profile(&unset));
    assert!(removes_profile(&clear));
    assert!(!removes_profile(
        "// unsetenv of LLVM_PROFILE_FILE is forbidden\n"
    ));
}

/// Print every scrub site as a pin-row skeleton for table migrations.
/// Ignored: run explicitly with `-- --ignored --nocapture` and review
/// each row's disposition before pasting it into [`PINS`].
#[test]
#[ignore]
fn dump_site_inventory() {
    let root = PathBuf::from(env!("CARGO_MANIFEST_DIR"));
    let mut rows: Vec<(String, String, usize, usize, bool)> = Vec::new();
    for path in rust_files(&root) {
        let rel = path
            .strip_prefix(&root)
            .unwrap_or(&path)
            .to_string_lossy()
            .into_owned();
        let text = std::fs::read_to_string(&path).expect("read inventory file");
        let blanked = blank_non_code(&text);
        let lines: Vec<&str> = blanked.lines().collect();
        let mut groups: BTreeMap<String, Vec<(usize, usize)>> = BTreeMap::new();
        for (site, col) in scrub_spans(&blanked) {
            match enclosing_fn(&lines, site) {
                Some(scope) => groups.entry(scope).or_default().push((site, col)),
                None => println!("{rel}:{site}: OUTSIDE-ANY-FN"),
            }
        }
        for (scope, mut sites) in groups {
            sites.sort();
            for (occurrence, (site, _)) in sites.iter().enumerate() {
                let swapped = lines[site - 1].contains("env_clear_keep_coverage");
                rows.push((rel.clone(), scope.clone(), occurrence, *site, swapped));
            }
        }
    }
    rows.sort();
    for (rel, scope, occurrence, site, swapped) in &rows {
        println!("{rel}:{site} scope={scope} occurrence={occurrence} swapped={swapped}");
    }
    println!("{} sites total", rows.len());
}
