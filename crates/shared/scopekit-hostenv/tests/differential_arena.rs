//! SPDX-License-Identifier: GPL-3.0-or-later
//! SPDX-FileCopyrightText: 2026 Denis Mingulov <denis@mingulov.com>
//!
//! Differential tests: `scopekit_hostenv::allocator` against frozen
//! copies of the in-tree logic at base `85a4fb307`.
//!
//! Each `oracle::` item is a verbatim copy of the in-tree source (only
//! the path is noted); the tests run the oracle and the crate on the
//! same inputs — transcribed in-tree unit-test vectors plus generated
//! environment values — and assert identical results. The `mallopt`
//! branch is compared live on glibc under one mutex hold, exactly like
//! the in-tree test.

use scopekit_hostenv::allocator as port;
use std::ffi::{OsStr, OsString};
use std::os::unix::ffi::OsStringExt;

// ---------------------------------------------------------------------------
// Frozen oracles (verbatim in-tree logic at 85a4fb307).
// ---------------------------------------------------------------------------

mod oracle {
    use std::ffi::OsStr;

    // src/allocator.rs:48,51
    pub const MALLOC_ARENA_CAP: i32 = 2;
    pub const MALLOC_ARENA_ENV: &str = "MALLOC_ARENA_MAX";

    // src/allocator.rs:55
    #[derive(Debug, Clone, Copy, PartialEq, Eq)]
    pub enum AllocatorTuning {
        Applied { arenas: i32 },
        SkippedEnvVar,
        Unsupported,
        Failed,
    }

    // src/allocator.rs:73
    pub fn decide_arena_cap(env: Option<&OsStr>) -> Option<i32> {
        if env.is_some() {
            None
        } else {
            Some(MALLOC_ARENA_CAP)
        }
    }

    // src/allocator.rs:109
    pub fn map_set_result(ok: bool, arenas: i32) -> AllocatorTuning {
        if ok {
            AllocatorTuning::Applied { arenas }
        } else {
            AllocatorTuning::Failed
        }
    }

    // src/allocator.rs:119 (the `mallopt` call itself is live-compared;
    // this oracle pins the decision + support + mapping composition with
    // an injected `set` outcome).
    pub fn apply_for_env_with_set(
        env: Option<&OsStr>,
        set_ok: bool,
        supported: bool,
    ) -> AllocatorTuning {
        let Some(arenas) = decide_arena_cap(env) else {
            return AllocatorTuning::SkippedEnvVar;
        };
        if !supported {
            return AllocatorTuning::Unsupported;
        }
        map_set_result(set_ok, arenas)
    }
}

fn assert_same_tuning(oracle: oracle::AllocatorTuning, port: port::AllocatorTuning, context: &str) {
    // Separate types with identical shapes: compare Debug renderings.
    assert_eq!(format!("{oracle:?}"), format!("{port:?}"), "{context}");
}

// ---------------------------------------------------------------------------
// Differential tests.
// ---------------------------------------------------------------------------

#[test]
fn constants_match_the_oracle() {
    assert_eq!(oracle::MALLOC_ARENA_CAP, port::MALLOC_ARENA_CAP);
    assert_eq!(port::MALLOC_ARENA_CAP, 2);
    assert_eq!(oracle::MALLOC_ARENA_ENV, port::MALLOC_ARENA_ENV);
    assert_eq!(port::MALLOC_ARENA_ENV, "MALLOC_ARENA_MAX");
}

#[test]
fn decide_matches_the_oracle_on_corpus_and_generated() {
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
            oracle::decide_arena_cap(env),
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
            oracle::decide_arena_cap(env),
            port::decide_arena_cap(env),
            "round={round}"
        );
        assert_eq!(port::decide_arena_cap(env), None, "any value wins");
    }
}

#[test]
fn composition_matches_the_oracle() {
    // `map_set_result` is private on both sides and pinned by each
    // side's own unit test; here the decision + support + mapping
    // composition is compared arm by arm.
    assert_same_tuning(
        oracle::apply_for_env_with_set(Some(OsStr::new("8")), true, true),
        port::apply_allocator_tuning_for_env(Some(OsStr::new("8"))),
        "env set skips",
    );
    assert_same_tuning(
        oracle::apply_for_env_with_set(Some(OsStr::new("")), true, true),
        port::apply_allocator_tuning_for_env(Some(OsStr::new(""))),
        "empty env still wins",
    );
    if cfg!(all(target_os = "linux", target_env = "gnu")) {
        // Live `mallopt` succeeds for the sane cap: both report Applied.
        assert_same_tuning(
            oracle::apply_for_env_with_set(None, true, true),
            port::apply_allocator_tuning_for_env(None),
            "unset applies on glibc",
        );
    } else {
        assert_same_tuning(
            oracle::apply_for_env_with_set(None, true, false),
            port::apply_allocator_tuning_for_env(None),
            "unsupported off glibc",
        );
    }
    // The refusal arm of the composition pins Failed on the oracle; the
    // port's arm is pinned by its unit test (a live `mallopt` refusal
    // cannot be forced).
    assert_eq!(
        oracle::apply_for_env_with_set(None, false, true),
        oracle::AllocatorTuning::Failed
    );
}

/// Serializes the tests that call `mallopt` or mutate the process
/// environment: both are process-global, and integration tests run
/// threaded within one binary.
#[cfg(all(target_os = "linux", target_env = "gnu"))]
static ENV_MUTEX: std::sync::Mutex<()> = std::sync::Mutex::new(());

/// On glibc, the unset branch really calls `mallopt` and reports the
/// applied cap; the real-environment entry point honors a set variable
/// and applies when it is absent. One test, one mutex hold, so the
/// process-global `mallopt`/environment mutations never race.
#[cfg(all(target_os = "linux", target_env = "gnu"))]
#[test]
fn live_apply_matches_on_glibc() {
    let _guard = ENV_MUTEX.lock().unwrap();
    assert_eq!(
        port::apply_allocator_tuning_for_env(None),
        port::AllocatorTuning::Applied { arenas: 2 }
    );
    assert_same_tuning(
        oracle::apply_for_env_with_set(None, true, true),
        port::apply_allocator_tuning_for_env(None),
        "unset applies through mallopt",
    );
    // SAFETY: the mutex above serializes every environment mutation in
    // this test binary; no other thread touches MALLOC_ARENA_MAX.
    unsafe {
        std::env::set_var(port::MALLOC_ARENA_ENV, "8");
    }
    assert_eq!(
        port::apply_allocator_tuning(),
        port::AllocatorTuning::SkippedEnvVar
    );
    unsafe {
        std::env::remove_var(port::MALLOC_ARENA_ENV);
    }
    assert_eq!(
        port::apply_allocator_tuning(),
        port::AllocatorTuning::Applied { arenas: 2 }
    );
}

#[cfg(not(all(target_os = "linux", target_env = "gnu")))]
#[test]
fn live_apply_reports_unsupported_off_glibc() {
    assert_eq!(
        port::apply_allocator_tuning_for_env(None),
        port::AllocatorTuning::Unsupported
    );
}
