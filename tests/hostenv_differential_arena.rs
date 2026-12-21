//! SPDX-License-Identifier: GPL-3.0-or-later
//! SPDX-FileCopyrightText: 2026 Denis Mingulov <denis@mingulov.com>
//!
//! Differential tests: `scopekit_hostenv::allocator` against the CURRENT
//! in-tree application implementation (`pub mod allocator`). This
//! application integration target keeps both live implementations
//! independent without a hostenv-to-product dev-dependency.

use scopekit_hostenv::allocator as port;
use std::ffi::{OsStr, OsString};
use std::os::unix::ffi::OsStringExt;

fn assert_same_tuning(
    intree: p11scope::allocator::AllocatorTuning,
    port: port::AllocatorTuning,
    context: &str,
) {
    // Separate types with identical shapes: compare Debug renderings.
    assert_eq!(format!("{intree:?}"), format!("{port:?}"), "{context}");
}

#[test]
fn constants_match_in_tree() {
    assert_eq!(
        p11scope::allocator::MALLOC_ARENA_CAP,
        port::MALLOC_ARENA_CAP
    );
    assert_eq!(port::MALLOC_ARENA_CAP, 2);
    assert_eq!(
        p11scope::allocator::MALLOC_ARENA_ENV,
        port::MALLOC_ARENA_ENV
    );
    assert_eq!(port::MALLOC_ARENA_ENV, "MALLOC_ARENA_MAX");
}

#[test]
fn decide_matches_in_tree_on_corpus_and_generated() {
    // Transcribed vectors (allocator.rs tests): any value wins, unset applies.
    let corpus: &[Option<&str>] = &[
        None,
        Some("2"),
        Some("4"),
        Some("8"),
        Some("1"),
        Some("0"),
        Some(""),
        Some("auto"),
        Some(" 4 "),
        Some("0x10"),
        Some("\t"),
        Some("\n"),
        Some("99999999999999999999999"),
    ];
    for value in corpus {
        let env = value.map(OsStr::new);
        assert_eq!(
            p11scope::allocator::decide_arena_cap(env),
            port::decide_arena_cap(env),
            "{value:?}"
        );
    }
    assert_eq!(port::decide_arena_cap(None), Some(2));
    // Generated values, including non-UTF-8 bytes: presence alone decides.
    let mut bytes: Vec<u8> = Vec::new();
    for round in 0..500u32 {
        bytes.clear();
        bytes.extend_from_slice(&round.to_le_bytes());
        bytes.push(b'x');
        if round % 3 == 0 {
            bytes.push(0xff);
        }
        if round % 5 == 0 {
            bytes.push(0);
        }
        let value = OsString::from_vec(bytes.clone());
        let env = Some(value.as_os_str());
        assert_eq!(
            p11scope::allocator::decide_arena_cap(env),
            port::decide_arena_cap(env),
            "round={round}"
        );
        assert_eq!(port::decide_arena_cap(env), None, "any value wins");
    }
}

#[test]
fn apply_matches_in_tree() {
    // Env set: both skip without touching the allocator.
    for value in ["8", "", "0"] {
        assert_same_tuning(
            p11scope::allocator::apply_allocator_tuning_for_env(Some(OsStr::new(value))),
            port::apply_allocator_tuning_for_env(Some(OsStr::new(value))),
            "env set",
        );
    }
    // Env unset: both run the same live `mallopt` (glibc) or report
    // unsupported (elsewhere).
    assert_same_tuning(
        p11scope::allocator::apply_allocator_tuning_for_env(None),
        port::apply_allocator_tuning_for_env(None),
        "unset",
    );
}

/// Serializes the tests that call `mallopt` or mutate the process
/// environment: both are process-global, and integration tests run
/// threaded within one binary.
#[cfg(all(target_os = "linux", target_env = "gnu"))]
static ENV_MUTEX: std::sync::Mutex<()> = std::sync::Mutex::new(());

/// On glibc, the unset branch really calls `mallopt` and reports the
/// applied cap on both sides; the real-environment entry point honors
/// a set variable and applies when it is absent, on both sides. One
/// test, one mutex hold, so the process-global `mallopt`/environment
/// mutations never race.
#[cfg(all(target_os = "linux", target_env = "gnu"))]
#[test]
fn live_apply_matches_on_glibc() {
    let _guard = ENV_MUTEX.lock().unwrap();
    assert_same_tuning(
        p11scope::allocator::apply_allocator_tuning_for_env(None),
        port::apply_allocator_tuning_for_env(None),
        "unset applies through mallopt",
    );
    // SAFETY: the mutex above serializes every environment mutation in
    // this test binary; no other thread touches MALLOC_ARENA_MAX.
    unsafe {
        std::env::set_var(port::MALLOC_ARENA_ENV, "8");
    }
    assert_eq!(
        p11scope::allocator::apply_allocator_tuning(),
        p11scope::allocator::AllocatorTuning::SkippedEnvVar
    );
    assert_eq!(
        port::apply_allocator_tuning(),
        port::AllocatorTuning::SkippedEnvVar
    );
    unsafe {
        std::env::remove_var(port::MALLOC_ARENA_ENV);
    }
    assert_same_tuning(
        p11scope::allocator::apply_allocator_tuning(),
        port::apply_allocator_tuning(),
        "unset applies through the real env",
    );
}

#[cfg(not(all(target_os = "linux", target_env = "gnu")))]
#[test]
fn live_apply_reports_unsupported_off_glibc() {
    assert_same_tuning(
        p11scope::allocator::apply_allocator_tuning_for_env(None),
        port::apply_allocator_tuning_for_env(None),
        "unsupported off glibc",
    );
}
