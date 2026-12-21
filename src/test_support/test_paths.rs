//! SPDX-License-Identifier: GPL-3.0-or-later
//! SPDX-FileCopyrightText: 2026 Denis Mingulov <denis@mingulov.com>
//! Test-only path classification (v0.7.3 readers-r1).
//!
//! `is_test_path` reports whether a repo-relative path is test-only
//! per `LIST` below: glob patterns (`*` within a segment, `**` across
//! segments including zero segments) plus exact listed files. Guards
//! skip test-only files instead of scanning test code as production.
//!
//! Integration tests include this file via `#[path]`; unused
//! functions must not warn.
#![allow(dead_code)]

use std::collections::HashSet;
use std::sync::OnceLock;

/// Test-only paths: glob patterns (a `*` line) and exact files.
const LIST: &[&str] = &[
    "**/tests.rs",
    "**/tests/**",
    "**/*_tests.rs",
    "**/*_tests/**",
    "**/*_cells.rs",
    "**/*_cells/**",
    "src/attach/capture_policy.rs",
    "src/attach/image_bank_proof.rs",
    "src/attach/native_retirement_fixture.rs",
    "src/attach/policy_output.rs",
    "src/attach/post_setup_shed_tests.rs",
    "src/attach/reexec_diagnostic/off_evaluation.rs",
    "src/caller_metadata/acquisition.rs",
    "src/caller_metadata/runtime/job_test_support.rs",
    "src/discovery/caller_registry/instance_input/reference.rs",
    "src/discovery/engine/initial/test_seeds.rs",
    "src/discovery/engine/scan_orch_pin_probe.rs",
    "src/discovery/engine_counter_tests_routing.rs",
    "src/discovery/inventory_workload_tests_oracle.rs",
    "src/discovery/pause/cycle_deadline.rs",
    "src/discovery/pressure_native_tests_toolchain.rs",
    "src/discovery/test_subject.rs",
    "src/discovery/view_ids.rs",
    "src/discovery/view_ids/differential.rs",
    "src/first_use_probe.rs",
    "src/first_use_probe/native.rs",
    "src/fixture_guard.rs",
    "src/process/test_views.rs",
    "src/records/catalogue.rs",
    "src/records/coverage.rs",
    "src/records/deferral.rs",
    "src/records/gap.rs",
    "src/records/mod.rs",
    "src/records/refusal.rs",
    "src/records/skip.rs",
    "src/records/skip/matchers.rs",
    "src/history_tests_first_call.rs",
    "src/run/capture_loop_tests_terminal_seal.rs",
    "src/run/root_fence_runtime.rs",
    "src/test_alloc.rs",
    "src/test_support/fn_prefix.rs",
    "src/test_support/isolation.rs",
    "src/test_support/item_pins.rs",
    "src/test_support/split_sources.rs",
    "src/test_support/split_sources/modmap.rs",
    "src/test_support/split_sources/scan.rs",
    "src/test_support/split_sources/spans.rs",
    "src/test_support/split_sources_twin.rs",
    "src/test_support/test_paths.rs",
    "src/attach/global_retirement_fixture.rs",
    "src/attach/inventory/activation/owned_ids.rs",
    "src/attach/inventory/info_test_tables.rs",
    "src/discovery/engine/learn/test_support.rs",
    "src/discovery/scan/maps_read_test.rs",
    "src/inventory/capture_collection_deadline_test.rs",
    "src/inventory/capture_worker_spawn_test.rs",
    "src/manifest_getter_failure_records.rs",
];

/// Parsed list: glob patterns plus exact files.
struct TestPaths {
    patterns: Vec<&'static str>,
    files: HashSet<&'static str>,
}

fn load() -> &'static TestPaths {
    static PARSED: OnceLock<TestPaths> = OnceLock::new();
    PARSED.get_or_init(|| {
        let (patterns, files) = LIST.iter().partition(|line| line.contains('*'));
        TestPaths {
            patterns,
            files: files.into_iter().collect(),
        }
    })
}

/// True when `path` (repo-relative, `/`-separated) is test-only.
pub(crate) fn is_test_path(path: &str) -> bool {
    let list = load();
    if list.files.contains(path) {
        return true;
    }
    list.patterns
        .iter()
        .any(|pattern| glob_match(pattern, path))
}

/// Glob match over `/`-separated segments: `*` spans part of one
/// segment, `**` spans whole segments (zero or more).
fn glob_match(pattern: &str, path: &str) -> bool {
    fn rec(pattern: &[&str], parts: &[&str]) -> bool {
        if pattern.is_empty() {
            return parts.is_empty();
        }
        if pattern[0] == "**" {
            for skip in 0..=parts.len() {
                if rec(&pattern[1..], &parts[skip..]) {
                    return true;
                }
            }
            return false;
        }
        if parts.is_empty() {
            return false;
        }
        segment_match(pattern[0], parts[0]) && rec(&pattern[1..], &parts[1..])
    }
    let pattern: Vec<&str> = pattern.split('/').collect();
    let parts: Vec<&str> = path.split('/').collect();
    rec(&pattern, &parts)
}

/// One segment: `*` runs match any (possibly empty) text, other bytes
/// match exactly.
fn segment_match(pattern: &str, text: &str) -> bool {
    let (pattern, text) = (pattern.as_bytes(), text.as_bytes());
    let (mut pi, mut ti) = (0, 0);
    let (mut star, mut mark) = (None, 0);
    while ti < text.len() {
        if pi < pattern.len() && pattern[pi] == text[ti] {
            pi += 1;
            ti += 1;
        } else if pi < pattern.len() && pattern[pi] == b'*' {
            star = Some(pi);
            pi += 1;
            mark = ti;
        } else if let Some(position) = star {
            pi = position + 1;
            mark += 1;
            ti = mark;
        } else {
            return false;
        }
    }
    while pi < pattern.len() && pattern[pi] == b'*' {
        pi += 1;
    }
    pi == pattern.len()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn stars_span_segments() {
        assert!(glob_match("**/tests.rs", "src/foo/tests.rs"));
        assert!(glob_match("**/tests.rs", "tests.rs"));
        assert!(!glob_match("**/tests.rs", "src/foo/tests.rs/bar.rs"));
        assert!(glob_match("**/tests/**", "tests/a.rs"));
        assert!(glob_match("**/tests/**", "src/tests/a.rs"));
        assert!(glob_match("**/tests/**", "src/tests/a/b.rs"));
        assert!(!glob_match("**/tests/**", "src/a.rs"));
        assert!(glob_match("**/*_tests.rs", "src/a_tests.rs"));
        assert!(glob_match("**/*_tests.rs", "a_tests.rs"));
        assert!(!glob_match("**/*_tests.rs", "src/a_tests/b.rs"));
        assert!(!glob_match("**/*_tests.rs", "src/a_test.rs"));
        assert!(glob_match("**/*_tests/**", "src/a_tests/b.rs"));
        assert!(glob_match("**/*_cells.rs", "src/a_cells.rs"));
        assert!(glob_match("**/*_cells/**", "src/a_cells/b.rs"));
        assert!(glob_match("src/test_support/**", "src/test_support/mod.rs"));
        assert!(!glob_match("src/test_support/**", "src/test_support.rs"));
        assert!(!glob_match("src/test_support/**", "src/other.rs"));
    }

    #[test]
    fn real_list_classifies_known_paths() {
        for listed in [
            "src/attach/image_bank_proof.rs",
            "src/attach/native_retirement_fixture.rs",
            "src/caller_metadata/runtime/job_test_support.rs",
            "src/discovery/test_subject.rs",
            "src/first_use_probe.rs",
            "src/first_use_probe/native.rs",
            "src/fixture_guard.rs",
            "src/run/root_fence_runtime.rs",
            "src/test_alloc.rs",
        ] {
            assert!(is_test_path(listed), "{listed} must be test-only");
        }
        assert!(is_test_path("tests/artifact_contracts.rs"));
        assert!(is_test_path("tests/support/transport_boundaries.rs"));
        assert!(is_test_path("src/discovery/engine_tests.rs"));
        assert!(is_test_path("src/inventory/capture/tests.rs"));
        assert!(is_test_path("src/test_support/isolation.rs"));
        assert!(is_test_path("src/test_support/split_sources.rs"));
        assert!(is_test_path("src/test_support/split_sources/modmap.rs"));
        assert!(is_test_path("src/test_support/split_sources/scan.rs"));
        assert!(is_test_path("src/test_support/split_sources/spans.rs"));
        assert!(is_test_path("src/test_support/split_sources_twin.rs"));
        assert!(is_test_path("src/test_support/test_paths.rs"));
        assert!(!is_test_path("src/test_support/mod.rs"));
        assert!(!is_test_path("src/test_support/typed_failure.rs"));
        assert!(!is_test_path("src/semantics_objects/journal.rs"));
        assert!(!is_test_path("src/lib.rs"));
        assert!(!is_test_path("src/discovery/engine.rs"));
        assert!(!is_test_path("src/run.rs"));
        assert!(!is_test_path("build.rs"));
    }
}
