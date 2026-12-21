//! SPDX-License-Identifier: GPL-3.0-or-later
//! SPDX-FileCopyrightText: 2026 Denis Mingulov <denis@mingulov.com>
//! Glibc malloc arena cap, applied once at observer startup.
//!
//! The v0.8.0 quiet-host legs showed process RSS growing through glibc
//! allocator arena proliferation plus heap extension (+2.6 MiB/h) while
//! every counted lane structure stayed flat: 3 to 7 thread arenas over
//! 6 h, all growth in `[heap]` and new arenas. A control leg with
//! `MALLOC_ARENA_MAX=2` held the reservation flat (1 arena all run,
//! heap size fixed after hour 1, bring-up halved, residual fill
//! decelerating to ~0). The product therefore caps arenas itself at
//! startup, so long `--system` captures do not depend on the operator
//! exporting the variable.
//!
//! Why 2: the observer runs about 5 threads steady (quiet-leg
//! `/proc/status`), and allocation is per-pass bursty work done mainly
//! on one thread, not highly concurrent malloc from many threads. Two
//! arenas bound proliferation while leaving headroom against
//! single-arena lock contention; the measured control leg used exactly
//! 1 arena all run under this cap. A larger cap would only re-admit
//! proliferation; 1 would serialize every thread on one arena.
//!
//! An explicit `MALLOC_ARENA_MAX` in the environment always wins: glibc
//! reads it before `main`, so calling `mallopt` afterwards would
//! override the operator. When the variable is present (any value),
//! this module applies nothing.
//!
//! `M_TRIM_THRESHOLD` / `malloc_trim` were considered and deliberately
//! not applied: capped legs plateau without them (the residual fill
//! curve decelerates to ~0 and the remaining +-2 MB sawtooth reverses
//! in 1-2 min), so a trim would add latency at the trim point for no
//! slope gain. Revisit only if a capped leg ever shows a steady
//! post-plateau slope.
//!
//! Off glibc (musl/static builds) there are no arenas to cap; applying
//! is a no-op reported as [`AllocatorTuning::Unsupported`]. A refused
//! `mallopt` reports [`AllocatorTuning::Failed`] and the capture
//! continues: allocator tuning must never refuse an observation.
//!
//! Call [`apply_allocator_tuning`] first in `main`, before any thread
//! spawns: `mallopt` still caps future arenas when called later, but
//! only a pre-thread call guarantees the measured flat shape.

pub use scopekit_hostenv::allocator::{
    AllocatorTuning, MALLOC_ARENA_CAP, MALLOC_ARENA_ENV, apply_allocator_tuning,
    apply_allocator_tuning_for_env, decide_arena_cap,
};

#[cfg(test)]
mod tests {
    use super::*;
    use std::ffi::OsStr;

    #[test]
    fn decide_applies_cap_when_env_unset() {
        assert_eq!(decide_arena_cap(None), Some(MALLOC_ARENA_CAP));
        assert_eq!(MALLOC_ARENA_CAP, 2);
    }

    #[test]
    fn decide_skips_when_env_set_to_any_value() {
        for value in ["2", "4", "8", "1", "0", "", "auto", " 4 ", "0x10"] {
            assert_eq!(
                decide_arena_cap(Some(OsStr::new(value))),
                None,
                "explicit MALLOC_ARENA_MAX={value:?} must win"
            );
        }
    }

    #[test]
    fn apply_for_env_skips_without_touching_allocator() {
        assert_eq!(
            apply_allocator_tuning_for_env(Some(OsStr::new("8"))),
            AllocatorTuning::SkippedEnvVar
        );
    }

    #[test]
    fn map_set_result_reports_failed_fail_open() {
        use scopekit_hostenv::allocator::test_hook::map_set_result;
        assert_eq!(
            map_set_result(true, 2),
            AllocatorTuning::Applied { arenas: 2 }
        );
        assert_eq!(map_set_result(false, 2), AllocatorTuning::Failed);
    }

    /// Serializes the tests that call `mallopt` or mutate the process
    /// environment: both are process-global, and lib tests run threaded.
    #[cfg(all(target_os = "linux", target_env = "gnu"))]
    static ENV_MUTEX: std::sync::Mutex<()> = std::sync::Mutex::new(());

    /// On glibc, the unset branch really calls `mallopt` and reports the
    /// applied cap; the real-environment entry point honors a set variable
    /// and applies when it is absent. One test, one mutex hold, so the
    /// process-global `mallopt`/environment mutations never race.
    #[cfg(all(target_os = "linux", target_env = "gnu"))]
    #[test]
    fn apply_applies_cap_and_honors_real_env_on_glibc() {
        let _guard = ENV_MUTEX.lock().unwrap();
        assert_eq!(
            apply_allocator_tuning_for_env(None),
            AllocatorTuning::Applied { arenas: 2 }
        );
        // SAFETY: the mutex above serializes every environment mutation
        // in this module's tests; no other thread in the test process
        // touches MALLOC_ARENA_MAX.
        unsafe {
            std::env::set_var(MALLOC_ARENA_ENV, "8");
        }
        assert_eq!(apply_allocator_tuning(), AllocatorTuning::SkippedEnvVar);
        unsafe {
            std::env::remove_var(MALLOC_ARENA_ENV);
        }
        assert_eq!(
            apply_allocator_tuning(),
            AllocatorTuning::Applied { arenas: 2 }
        );
    }

    #[cfg(not(all(target_os = "linux", target_env = "gnu")))]
    #[test]
    fn apply_reports_unsupported_off_glibc() {
        assert_eq!(
            apply_allocator_tuning_for_env(None),
            AllocatorTuning::Unsupported
        );
    }
}
