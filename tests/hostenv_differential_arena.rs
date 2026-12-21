//! SPDX-License-Identifier: GPL-3.0-or-later
//! SPDX-FileCopyrightText: 2026 Denis Mingulov <denis@mingulov.com>
//!
//! Application pins for the allocator seam: the product constants, the
//! presence-wins decision table and the live apply outcome, all through
//! the public application path (which now serves the shared crate).

use std::ffi::{OsStr, OsString};
use std::os::unix::ffi::OsStringExt;

#[test]
fn constants_pin_product_decisions() {
    assert_eq!(p11scope::allocator::MALLOC_ARENA_CAP, 2);
    assert_eq!(p11scope::allocator::MALLOC_ARENA_ENV, "MALLOC_ARENA_MAX");
}

#[test]
fn decide_pins_presence_rule_on_corpus_and_generated() {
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
        let expected = if value.is_none() { Some(2) } else { None };
        assert_eq!(
            p11scope::allocator::decide_arena_cap(env),
            expected,
            "{value:?}"
        );
    }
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
            None,
            "round={round}"
        );
    }
}

#[test]
fn apply_for_env_pins_skip_and_live_outcome() {
    use p11scope::allocator::AllocatorTuning;
    // Env set: skip without touching the allocator.
    for value in ["8", "", "0"] {
        assert_eq!(
            p11scope::allocator::apply_allocator_tuning_for_env(Some(OsStr::new(value))),
            AllocatorTuning::SkippedEnvVar
        );
    }
    // Env unset: the live `mallopt` runs on glibc, unsupported elsewhere.
    #[cfg(all(target_os = "linux", target_env = "gnu"))]
    assert_eq!(
        p11scope::allocator::apply_allocator_tuning_for_env(None),
        AllocatorTuning::Applied { arenas: 2 }
    );
    #[cfg(not(all(target_os = "linux", target_env = "gnu")))]
    assert_eq!(
        p11scope::allocator::apply_allocator_tuning_for_env(None),
        AllocatorTuning::Unsupported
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
fn live_apply_pins_glibc_outcome() {
    use p11scope::allocator::AllocatorTuning;
    let _guard = ENV_MUTEX.lock().unwrap();
    assert_eq!(
        p11scope::allocator::apply_allocator_tuning_for_env(None),
        AllocatorTuning::Applied { arenas: 2 }
    );
    // SAFETY: the mutex above serializes every environment mutation in
    // this test binary; no other thread touches MALLOC_ARENA_MAX.
    unsafe {
        std::env::set_var(p11scope::allocator::MALLOC_ARENA_ENV, "8");
    }
    assert_eq!(
        p11scope::allocator::apply_allocator_tuning(),
        AllocatorTuning::SkippedEnvVar
    );
    unsafe {
        std::env::remove_var(p11scope::allocator::MALLOC_ARENA_ENV);
    }
    assert_eq!(
        p11scope::allocator::apply_allocator_tuning(),
        AllocatorTuning::Applied { arenas: 2 }
    );
}

#[cfg(not(all(target_os = "linux", target_env = "gnu")))]
#[test]
fn live_apply_reports_unsupported_off_glibc() {
    assert_eq!(
        p11scope::allocator::apply_allocator_tuning_for_env(None),
        p11scope::allocator::AllocatorTuning::Unsupported
    );
}
