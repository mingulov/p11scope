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
//! so its helpers never compile). Each `.env_clear()` call site must have
//! a pin row: `Retain` (the site clears with the keep-coverage swap) or
//! `Foreign` (the spawned program is provably not instrumented: a system
//! binary, a gcc-built C fixture, an interpreter, or a script whose
//! nested builds cannot see coverage flags). An unpinned site, a pin
//! without a site, or an explicit `env_remove("LLVM_PROFILE_FILE")`
//! fails here with the exact file and function.

use std::collections::BTreeSet;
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

/// One classified scrubbed spawn: every `.env_clear()` in scope must match
/// exactly one row by file and enclosing function.
struct Pin {
    file: &'static str,
    func: &'static str,
    disposition: Disposition,
    reason: &'static str,
}

const PINS: &[Pin] = &[
    // Instrumented children: re-exec'd test helpers, the observer binary
    // and the build-script probe. Each chain restores the variable.
    Pin {
        file: "src/discovery/engine_tests.rs",
        func: "acquire_manifest",
        disposition: Disposition::Retain,
        reason: "re-exec of the instrumented lib test binary (lifecycle helper)",
    },
    Pin {
        file: "src/discovery/inventory_coordinator.rs",
        func: "new",
        disposition: Disposition::Retain,
        reason: "re-exec (CountManifestFixture setup runs the lifecycle helper)",
    },
    Pin {
        file: "src/discovery/inventory_coordinator.rs",
        func: "count_manifest_full_and_tail_share_the_scan_inspection_cache",
        disposition: Disposition::Retain,
        reason: "two re-execs (manifest helper plus the count proof)",
    },
    Pin {
        file: "src/discovery/sweep_attribution_tests.rs",
        func: "spawn",
        disposition: Disposition::Retain,
        reason: "re-exec (d4 thread-mapping helper)",
    },
    Pin {
        file: "src/discovery/sweep_attribution_tests.rs",
        func: "spawn_clone_without_files",
        disposition: Disposition::Retain,
        reason: "re-exec (d4 thread-mapping helper)",
    },
    Pin {
        file: "src/process.rs",
        func: "spawn",
        disposition: Disposition::Retain,
        reason: "re-exec (pidfd-denial helper)",
    },
    Pin {
        file: "src/inventory/manifest_e2e_tests.rs",
        func: "build_capacity_tail",
        disposition: Disposition::Retain,
        reason: "re-exec (lifecycle helper in a fresh process)",
    },
    Pin {
        file: "tests/t2_cold_start.rs",
        func: "cold_run",
        disposition: Disposition::Retain,
        reason: "instrumented observer binary with a scrubbed cold-start env",
    },
    Pin {
        file: "tests/t2_cold_start.rs",
        func: "cold_start_doctor_ignores_spoofed_sudo_uid",
        disposition: Disposition::Retain,
        reason: "instrumented observer binary plus spoofed SUDO_* only",
    },
    Pin {
        file: "tests/native_journal_link.rs",
        func: "preflight",
        disposition: Disposition::Retain,
        reason: "re-exec of the instrumented build-script binary",
    },
    Pin {
        file: "tests/native_journal_link.rs",
        func: "preflight_switch",
        disposition: Disposition::Retain,
        reason: "re-exec of the instrumented build-script binary",
    },
    // Foreign children: gcc fixtures, system binaries, interpreters and
    // scripts whose nested builds cannot observe coverage flags.
    Pin {
        file: "examples/abi-routing.rs",
        func: "spawn",
        disposition: Disposition::Foreign,
        reason: "exec'd fd is a retained C fixture; the example tests never spawn",
    },
    Pin {
        file: "src/discovery/engine_tests.rs",
        func: "start",
        disposition: Disposition::Foreign,
        reason: "gcc fixture driver",
    },
    Pin {
        file: "src/discovery/engine_tests.rs",
        func: "system_scope_spawn_loaded_multi",
        disposition: Disposition::Foreign,
        reason: "gcc fixture driver",
    },
    Pin {
        file: "src/discovery/engine_tests.rs",
        func: "spawn",
        disposition: Disposition::Foreign,
        reason: "gcc lazy_loader fixture",
    },
    Pin {
        file: "src/discovery/pressure_native_tests.rs",
        func: "spawn_on",
        disposition: Disposition::Foreign,
        reason: "gcc fixture driver/head",
    },
    Pin {
        file: "src/discovery/pressure_native_tests.rs",
        func: "spawn_late",
        disposition: Disposition::Foreign,
        reason: "gcc fixture driver",
    },
    Pin {
        file: "src/discovery/pressure_native_tests.rs",
        func: "spawn_head",
        disposition: Disposition::Foreign,
        reason: "gcc fixture head",
    },
    Pin {
        file: "src/discovery/pressure_native_tests.rs",
        func: "spawn",
        disposition: Disposition::Foreign,
        reason: "gcc fixture driver/head",
    },
    Pin {
        file: "src/discovery/pressure_native_tests.rs",
        func: "image_quota_262145_births_are_counted_identity_refusals",
        disposition: Disposition::Foreign,
        reason: "system true binary",
    },
    Pin {
        file: "src/discovery/pressure_native_tests.rs",
        func: "cgroup_scope_probe_flags_in_scope_ambient_only",
        disposition: Disposition::Foreign,
        reason: "system sleep binary",
    },
    Pin {
        file: "src/discovery/trace_system_seed_tests.rs",
        func: "command",
        disposition: Disposition::Foreign,
        reason: "fixture driver",
    },
    Pin {
        file: "src/discovery/trace_system_seed_tests.rs",
        func: "late_provider_fixture_waits_for_driver_exec_before_original_view",
        disposition: Disposition::Foreign,
        reason: "sh wrapper execing a C fixture driver",
    },
    Pin {
        file: "src/inventory/tests.rs",
        func: "start",
        disposition: Disposition::Foreign,
        reason: "gcc fixture driver",
    },
    Pin {
        file: "src/s1_tests.rs",
        func: "d2_same_file_double_load_with_scan_evidence_forces_unknown_with_named_gap",
        disposition: Disposition::Foreign,
        reason: "gcc fixture driver",
    },
    Pin {
        file: "tests/artifact_contracts.rs",
        func: "release_refuses_a_forged_seal_marker",
        disposition: Disposition::Foreign,
        reason: "/bin/sh runs build-release.sh; nested builds are de-instrumented (sealed env, script RUSTFLAGS without coverage)",
    },
    Pin {
        file: "tests/discovery_scan.rs",
        func: "the_per_capture_byte_cap_accumulates_across_objects",
        disposition: Disposition::Foreign,
        reason: "gcc fixture driver",
    },
    Pin {
        file: "tests/e16_execution_surfaces.rs",
        func: "spawn",
        disposition: Disposition::Foreign,
        reason: "gcc fixture driver",
    },
    Pin {
        file: "tests/e16_execution_surfaces.rs",
        func: "e16_drivers_fail_closed_on_hold_protocol_violations",
        disposition: Disposition::Foreign,
        reason: "gcc fixture driver",
    },
    Pin {
        file: "tests/e20_live_collision.rs",
        func: "spawn_loaded",
        disposition: Disposition::Foreign,
        reason: "gcc fixture driver",
    },
    Pin {
        file: "tests/prearm_watch_harness/mod.rs",
        func: "start",
        disposition: Disposition::Foreign,
        reason: "gcc fixture driver",
    },
    Pin {
        file: "tests/pressure_late_provider.rs",
        func: "spawn_loaded",
        disposition: Disposition::Foreign,
        reason: "gcc fixture driver",
    },
    Pin {
        file: "tests/receipt_build_subjects.rs",
        func: "input_v1_ledger_round_trip_and_encoder_rejects_invalid_vectors",
        disposition: Disposition::Foreign,
        reason: "system python3 runs pure contract suites (no subprocess)",
    },
    Pin {
        file: "tests/receipt_build_subjects.rs",
        func: "input_v1_discovery_api_is_candidate_only",
        disposition: Disposition::Foreign,
        reason: "system python3 runs pure contract suites (no subprocess)",
    },
    Pin {
        file: "tests/receipt_build_subjects.rs",
        func: "discover_input_v1_candidate_only_discovers_complete_live_input",
        disposition: Disposition::Foreign,
        reason: "system python3 runs pure contract suites (no subprocess)",
    },
    Pin {
        file: "tests/receipt_build_subjects.rs",
        func: "discover_input_v1_candidate_only_rejects_relation_and_trace_mutation",
        disposition: Disposition::Foreign,
        reason: "system python3 runs pure contract suites (no subprocess)",
    },
    Pin {
        file: "tests/receipt_build_subjects.rs",
        func: "discover_input_v1_candidate_only_detects_two_pass_collection_mutation",
        disposition: Disposition::Foreign,
        reason: "system python3 runs pure contract suites (no subprocess)",
    },
    Pin {
        file: "tests/receipt_build_subjects.rs",
        func: "discover_input_v1_candidate_only_rejects_confirmed_green_gaps",
        disposition: Disposition::Foreign,
        reason: "system python3 runs pure contract suites (no subprocess)",
    },
    Pin {
        file: "tests/receipt_build_subjects.rs",
        func: "discover_input_v1_candidate_only_rejects_reset_gaps",
        disposition: Disposition::Foreign,
        reason: "system python3 runs pure contract suites (no subprocess)",
    },
    Pin {
        file: "tests/receipt_build_subjects.rs",
        func: "discover_input_v1_candidate_only_rejects_final_review_gaps",
        disposition: Disposition::Foreign,
        reason: "system python3 runs pure contract suites (no subprocess)",
    },
    Pin {
        file: "tests/receipt_build_subjects.rs",
        func: "semantic_trace_v1_private_state_topology_contracts",
        disposition: Disposition::Foreign,
        reason: "system python3 runs pure contract suites (no subprocess)",
    },
    Pin {
        file: "tests/receipt_build_subjects.rs",
        func: "semantic_trace_v1_private_exec_event_contracts",
        disposition: Disposition::Foreign,
        reason: "system python3 runs pure contract suites (no subprocess)",
    },
    Pin {
        file: "tests/receipt_build_subjects.rs",
        func: "semantic_trace_v1_private_syscall_lifecycle_contracts",
        disposition: Disposition::Foreign,
        reason: "system python3 runs pure contract suites (no subprocess)",
    },
    Pin {
        file: "tests/receipt_build_subjects.rs",
        func: "semantic_trace_v1_private_open_description_contracts",
        disposition: Disposition::Foreign,
        reason: "system python3 runs pure contract suites (no subprocess)",
    },
    Pin {
        file: "tests/receipt_build_subjects.rs",
        func: "semantic_trace_v1_private_dup2_outcome_contracts",
        disposition: Disposition::Foreign,
        reason: "system python3 runs pure contract suites (no subprocess)",
    },
    Pin {
        file: "tests/receipt_build_subjects.rs",
        func: "semantic_trace_v1_private_dup_outcome_contracts",
        disposition: Disposition::Foreign,
        reason: "system python3 runs pure contract suites (no subprocess)",
    },
    Pin {
        file: "tests/receipt_build_subjects.rs",
        func: "semantic_trace_v1_private_fd_table_mutator_admission_contracts",
        disposition: Disposition::Foreign,
        reason: "system python3 runs pure contract suites (no subprocess)",
    },
    Pin {
        file: "tests/receipt_build_subjects.rs",
        func: "semantic_trace_v1_private_close_outcome_contracts",
        disposition: Disposition::Foreign,
        reason: "system python3 runs pure contract suites (no subprocess)",
    },
    Pin {
        file: "tests/receipt_build_subjects.rs",
        func: "bs2b_s9_fcntl_experiment_normalization_privacy_contracts",
        disposition: Disposition::Foreign,
        reason: "system python3 runs pure contract suites (no subprocess)",
    },
    Pin {
        file: "tests/receipt_build_subjects.rs",
        func: "bs2b_s9_native_ptrace_lifecycle_contracts",
        disposition: Disposition::Foreign,
        reason: "system python3/cc/sha256sum; the suites spawn nothing",
    },
    Pin {
        file: "tests/system_scope.rs",
        func: "spawn_loaded",
        disposition: Disposition::Foreign,
        reason: "gcc fixture driver",
    },
    Pin {
        file: "tests/system_scope.rs",
        func: "spawn_loaded_multi",
        disposition: Disposition::Foreign,
        reason: "gcc fixture driver",
    },
    Pin {
        file: "src/fixture_guard.rs",
        func: "coverage_profile_passthrough_sets_only_the_variable",
        disposition: Disposition::Foreign,
        reason: "constructed but never spawned; asserts env shape only",
    },
    Pin {
        file: "src/fixture_guard.rs",
        func: "env_clear_keep_coverage",
        disposition: Disposition::Foreign,
        reason: "helper body: clears then restores the profile var itself; never spawns",
    },
    Pin {
        file: "tests/support/coverage.rs",
        func: "env_clear_keep_coverage",
        disposition: Disposition::Foreign,
        reason: "helper body: clears then restores the profile var itself; never spawns",
    },
    Pin {
        file: "tests/support/coverage.rs",
        func: "coverage_profile_passthrough_sets_only_the_variable",
        disposition: Disposition::Foreign,
        reason: "constructed but never spawned; asserts env shape only",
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

/// The enclosing function of the 1-based `site_line`: the nearest `{`
/// going back that opens a `fn` block (non-`fn` blocks pass through).
fn enclosing_fn(blanked_lines: &[&str], site_line: usize) -> Option<String> {
    let joined: Vec<(usize, Vec<char>)> = blanked_lines
        .iter()
        .enumerate()
        .map(|(number, line)| (number + 1, line.chars().collect()))
        .collect();
    // Flatten to (line, char) with 0-based char positions per line.
    let mut depth = 0usize;
    let mut line = site_line;
    // Start past the end of the site line (the site itself is code).
    let mut col = joined
        .get(site_line.saturating_sub(1))
        .map_or(0, |(_, chars)| chars.len());
    loop {
        if col == 0 {
            if line <= 1 {
                return None;
            }
            line -= 1;
            col = joined
                .get(line.saturating_sub(1))
                .map_or(0, |(_, chars)| chars.len());
            continue;
        }
        col -= 1;
        let here = joined[line - 1].1[col];
        if here == '}' {
            depth += 1;
        } else if here == '{' {
            if depth > 0 {
                depth -= 1;
            } else {
                // A block containing the site: walk up the contiguous
                // signature lines (no blanks or statement ends inside a
                // signature) for the `fn` header that opens it.
                for back in 0..40 {
                    let probe = line.saturating_sub(back);
                    if probe == 0 {
                        break;
                    }
                    let text: String = joined[probe - 1].1.iter().collect();
                    if text.trim().is_empty() || text.contains(';') || text.contains('}') {
                        break;
                    }
                    if let Some(name) = fn_name_on(&text) {
                        return Some(name);
                    }
                }
                // A non-`fn` block (branch, loop, closure, module, impl):
                // the enclosing function, if any, sits further out.
            }
        }
        if line == 1 && col == 0 {
            return None;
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

/// The 1-based line numbers holding an `.env_clear(` call in code. The
/// keep-coverage swap (`.env_clear_keep_coverage(`) is a site of the same
/// class: it matches on its own spelling, never as a bare clear (the bare
/// needle needs the paren right after `clear`, so one line yields one site).
fn scrub_sites(blanked: &str) -> Vec<usize> {
    blanked
        .lines()
        .enumerate()
        .filter_map(|(number, line)| {
            (line.contains(".env_clear(") || line.contains(".env_clear_keep_coverage("))
                .then_some(number + 1)
        })
        .collect()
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

/// Whether comment-blanked `text` explicitly removes the profile variable
/// from a command. The needle is spelled in fragments so this file never
/// matches its own scan.
fn removes_profile(comments: &str) -> bool {
    let forbid: String = [".env_", "remove", "(\"LLVM", "_PROFILE_FILE\")"].concat();
    comments
        .chars()
        .filter(|c| !c.is_whitespace())
        .collect::<String>()
        .contains(&forbid)
}

fn check_tree(root: &Path) -> Vec<String> {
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
    let mut pinned: BTreeSet<(&str, &str)> = BTreeSet::new();
    for pin in PINS {
        if !pinned.insert((pin.file, pin.func)) {
            failures.push(format!("duplicate pin {} :: {}", pin.file, pin.func));
        }
    }
    let mut seen: BTreeSet<(String, String)> = BTreeSet::new();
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
        for site in scrub_sites(&blanked) {
            site_count += 1;
            let Some(func) = enclosing_fn(&lines, site) else {
                failures.push(format!("{rel}:{site}: scrub outside any function"));
                continue;
            };
            seen.insert((rel.clone(), func.clone()));
            let Some(pin) = PINS
                .iter()
                .find(|pin| pin.file == rel && pin.func == func.as_str())
            else {
                let program = lines
                    .iter()
                    .take(site)
                    .rfind(|line| line.contains("Command::new"))
                    .unwrap_or(&"");
                failures.push(format!(
                    "{rel}:{site} ({func}): unpinned scrubbed spawn; add a Retain/Foreign pin ({})",
                    program.trim()
                ));
                continue;
            };
            let facts = chain_facts(&lines, &comment_lines, site);
            match pin.disposition {
                Disposition::Retain => {
                    // The terminator proves the chain under check really
                    // executes the instrumented child here (a swap on a
                    // chain that never spawns would pass vacuously).
                    if !facts.has_terminator {
                        failures.push(format!(
                            "{rel}:{site} ({func}): retain pin without a spawn/output/status in the chain window"
                        ));
                    }
                    // The site line itself must carry the swap.
                    let swapped = lines[site - 1].contains("env_clear_keep_coverage");
                    if !swapped {
                        failures.push(format!(
                            "{rel}:{site} ({}): {} loses LLVM_PROFILE_FILE; swap .env_clear() for .env_clear_keep_coverage() ({})",
                            func, pin.reason, rel
                        ));
                    }
                }
                Disposition::Foreign => {
                    if facts.adds_coverage_flags {
                        failures.push(format!(
                            "{rel}:{site} ({func}): foreign pin re-adds coverage flags; move it to Retain"
                        ));
                    }
                }
            }
        }
    }
    for pin in PINS {
        if !seen.contains(&(pin.file.to_string(), pin.func.to_string())) {
            failures.push(format!(
                "stale pin {} :: {} ({:?}); remove it",
                pin.file, pin.func, pin.disposition
            ));
        }
    }
    failures.insert(0, format!("{site_count} scrub sites, {} pins", PINS.len()));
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
