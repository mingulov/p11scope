//! SPDX-License-Identifier: GPL-3.0-or-later
//! SPDX-FileCopyrightText: 2026 Denis Mingulov <denis@mingulov.com>
//! split-from: crates/shared/scopekit-resultfile/src/lib.rs

// Test-only shared write budget (bytes) for the primary temp and the
// recovery staging on this thread. When `Some`, both sinks consume
// from the same budget and fail with ENOSPC once it cannot cover a
// write. Pins the same-filesystem/quota case where an eager second
// file consumes the space the primary needs. Thread-local, so
// concurrent twins do not race; production builds have no such hook.
#[cfg(any(test, feature = "test-hook"))]
thread_local! {
    pub(super) static TEST_WRITE_BUDGET: std::cell::RefCell<Option<u64>> =
        const { std::cell::RefCell::new(None) };
    pub(super) static TEST_STAGING_FAIL_WRITE: std::cell::Cell<Option<i32>> =
        const { std::cell::Cell::new(None) };
    pub(super) static TEST_STAGING_FAIL_NEXT_WRITE: std::cell::Cell<Option<i32>> =
        const { std::cell::Cell::new(None) };
    pub(super) static TEST_STAGING_FAIL_NEXT_SYNC: std::cell::Cell<Option<i32>> =
        const { std::cell::Cell::new(None) };
    pub(super) static TEST_STAGING_FAIL_NEXT_CREATE: std::cell::Cell<Option<i32>> =
        const { std::cell::Cell::new(None) };
    pub(super) static TEST_RECOVERY_FALLBACK: std::cell::Cell<bool> =
        const { std::cell::Cell::new(false) };
    pub(super) static TEST_STAGING_FAIL_CREATE: std::cell::Cell<Option<i32>> =
        const { std::cell::Cell::new(None) };
    pub(super) static TEST_STAGING_FIXED_NAME: std::cell::Cell<bool> =
        const { std::cell::Cell::new(false) };
    pub(super) static TEST_STAGING_FAIL_SYNC: std::cell::Cell<Option<StagingSyncFault>> =
        const { std::cell::Cell::new(None) };
}

/// Which `fsync` a staging sync fault fails: the staging file's or
/// the recovery dir's. Test-only.
#[cfg(any(test, feature = "test-hook"))]
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum StagingSyncFault {
    File,
    Dir,
}

#[cfg(any(test, feature = "test-hook"))]
pub(super) fn test_recovery_fallback_enabled() -> bool {
    TEST_RECOVERY_FALLBACK.with(|flag| flag.get())
}

#[cfg(any(test, feature = "test-hook"))]
pub(super) fn test_staging_fail_create() -> Option<i32> {
    TEST_STAGING_FAIL_CREATE.with(|flag| flag.get())
}

/// Whether a one-shot creation fault is armed (peeked, not consumed):
/// the candidate namer uses the fixed fault name so the failure text
/// is deterministic. The fault itself is consumed at sequence 0.
#[cfg(any(test, feature = "test-hook"))]
pub(super) fn test_staging_fail_next_create_armed() -> bool {
    TEST_STAGING_FAIL_NEXT_CREATE.with(|flag| flag.get().is_some())
}

#[cfg(any(test, feature = "test-hook"))]
pub(super) fn test_staging_fixed_name() -> bool {
    TEST_STAGING_FIXED_NAME.with(|flag| flag.get())
}

#[cfg(any(test, feature = "test-hook"))]
pub(super) fn test_staging_fail_sync() -> Option<StagingSyncFault> {
    TEST_STAGING_FAIL_SYNC.with(|flag| flag.get())
}

#[cfg(any(test, feature = "test-hook"))]
pub(super) fn test_write_budget_remaining() -> Option<u64> {
    TEST_WRITE_BUDGET.with(|budget| *budget.borrow())
}

#[cfg(any(test, feature = "test-hook"))]
pub(super) fn test_write_budget_consume(bytes: u64) {
    TEST_WRITE_BUDGET.with(|budget| {
        let mut guard = budget.borrow_mut();
        if let Some(remaining) = guard.as_mut() {
            *remaining = remaining.saturating_sub(bytes);
        }
    });
}

/// Holds a shared write budget for one twin. Clears it on drop.
#[cfg(any(test, feature = "test-hook"))]
pub struct WriteBudgetGuard;

#[cfg(any(test, feature = "test-hook"))]
pub fn hold_write_budget(bytes: u64) -> WriteBudgetGuard {
    TEST_WRITE_BUDGET.with(|budget| {
        *budget.borrow_mut() = Some(bytes);
    });
    WriteBudgetGuard
}

#[cfg(any(test, feature = "test-hook"))]
impl Drop for WriteBudgetGuard {
    fn drop(&mut self) {
        TEST_WRITE_BUDGET.with(|budget| {
            *budget.borrow_mut() = None;
        });
    }
}

/// Holds a staging write fault for one twin: every recovery staging
/// created on this thread while the guard lives fails its writes
/// with `errno`. Clears on drop.
#[cfg(any(test, feature = "test-hook"))]
pub struct StagingFailGuard;

#[cfg(any(test, feature = "test-hook"))]
pub fn hold_staging_fail_write(errno: i32) -> StagingFailGuard {
    TEST_STAGING_FAIL_WRITE.with(|flag| flag.set(Some(errno)));
    StagingFailGuard
}

#[cfg(any(test, feature = "test-hook"))]
impl Drop for StagingFailGuard {
    fn drop(&mut self) {
        TEST_STAGING_FAIL_WRITE.with(|flag| flag.set(None));
    }
}

/// Which one-shot staging fault a [`StagingFailNextGuard`] clears.
#[cfg(any(test, feature = "test-hook"))]
#[derive(Clone, Copy)]
pub(super) enum StagingFailNextKind {
    Write,
    Sync,
    Create,
}

/// Holds a one-shot staging write fault for one twin: the next
/// recovery staging created on this thread fails its writes with
/// `errno`, then the fault is consumed so a fall-through retry on
/// another root writes normally. Clears on drop.
#[cfg(any(test, feature = "test-hook"))]
pub struct StagingFailNextGuard {
    pub(super) kind: StagingFailNextKind,
}

#[cfg(any(test, feature = "test-hook"))]
pub fn hold_staging_fail_next_write(errno: i32) -> StagingFailNextGuard {
    TEST_STAGING_FAIL_NEXT_WRITE.with(|flag| flag.set(Some(errno)));
    StagingFailNextGuard {
        kind: StagingFailNextKind::Write,
    }
}

/// Holds a one-shot staging sync fault for one twin: the next
/// recovery staging finished on this thread fails its file sync
/// with `errno`, then the fault is consumed so a fall-through retry
/// on another root syncs normally. Clears on drop.
#[cfg(any(test, feature = "test-hook"))]
pub fn hold_staging_fail_next_sync(errno: i32) -> StagingFailNextGuard {
    TEST_STAGING_FAIL_NEXT_SYNC.with(|flag| flag.set(Some(errno)));
    StagingFailNextGuard {
        kind: StagingFailNextKind::Sync,
    }
}

/// Holds a one-shot staging create fault for one twin: the next
/// recovery staging file creation on this thread fails with `errno`
/// (as its `openat(O_CREAT)` would on a full volume), then the
/// fault is consumed so a fall-through retry on another root
/// creates normally. Clears on drop.
#[cfg(any(test, feature = "test-hook"))]
pub fn hold_staging_fail_next_create(errno: i32) -> StagingFailNextGuard {
    TEST_STAGING_FAIL_NEXT_CREATE.with(|flag| flag.set(Some(errno)));
    StagingFailNextGuard {
        kind: StagingFailNextKind::Create,
    }
}

#[cfg(any(test, feature = "test-hook"))]
impl Drop for StagingFailNextGuard {
    fn drop(&mut self) {
        match self.kind {
            StagingFailNextKind::Write => {
                TEST_STAGING_FAIL_NEXT_WRITE.with(|flag| flag.set(None));
            }
            StagingFailNextKind::Sync => {
                TEST_STAGING_FAIL_NEXT_SYNC.with(|flag| flag.set(None));
            }
            StagingFailNextKind::Create => {
                TEST_STAGING_FAIL_NEXT_CREATE.with(|flag| flag.set(None));
            }
        }
    }
}

/// Holds sibling fallback for one twin: a refused recovery base
/// falls back to a fresh sibling even when the base is the pinned
/// test override (which otherwise disables fallback so refusal twins
/// keep their precise base). Thread-local, so concurrent twins do
/// not race; production builds always fall back. Clears on drop.
#[cfg(any(test, feature = "test-hook"))]
pub struct RecoveryFallbackGuard;

#[cfg(any(test, feature = "test-hook"))]
pub fn hold_recovery_fallback() -> RecoveryFallbackGuard {
    TEST_RECOVERY_FALLBACK.with(|flag| flag.set(true));
    RecoveryFallbackGuard
}

#[cfg(any(test, feature = "test-hook"))]
impl Drop for RecoveryFallbackGuard {
    fn drop(&mut self) {
        TEST_RECOVERY_FALLBACK.with(|flag| flag.set(false));
    }
}

/// Holds a staging creation fault for one twin: every recovery
/// staging created on this thread while the guard lives fails file
/// creation with `errno` instead of opening (an `EEXIST` fault
/// collides on every attempt, pinning the name-exhaustion path).
/// The faulted candidate name is fixed, so the failure text is
/// deterministic. Clears on drop.
#[cfg(any(test, feature = "test-hook"))]
pub struct StagingFailCreateGuard;

#[cfg(any(test, feature = "test-hook"))]
pub fn hold_staging_fail_create(errno: i32) -> StagingFailCreateGuard {
    TEST_STAGING_FAIL_CREATE.with(|flag| flag.set(Some(errno)));
    StagingFailCreateGuard
}

#[cfg(any(test, feature = "test-hook"))]
impl Drop for StagingFailCreateGuard {
    fn drop(&mut self) {
        TEST_STAGING_FAIL_CREATE.with(|flag| flag.set(None));
    }
}

/// Holds a fixed staging file name for one twin: recovery files
/// created on this thread while the guard lives use
/// `<program>-test-staging.<ext>` instead of a timestamped name, so
/// copy-failure text is deterministic. Clears on drop.
#[cfg(any(test, feature = "test-hook"))]
pub struct StagingFixedNameGuard;

#[cfg(any(test, feature = "test-hook"))]
pub fn hold_staging_fixed_name() -> StagingFixedNameGuard {
    TEST_STAGING_FIXED_NAME.with(|flag| flag.set(true));
    StagingFixedNameGuard
}

#[cfg(any(test, feature = "test-hook"))]
impl Drop for StagingFixedNameGuard {
    fn drop(&mut self) {
        TEST_STAGING_FIXED_NAME.with(|flag| flag.set(false));
    }
}

/// Holds a staging sync fault for one twin: finishing a recovery
/// staging on this thread fails the file or dir `fsync` (EBADF via
/// an `O_PATH` swap, so the production error branch executes) while
/// cleanup still unlinks through a held dir. Clears on drop.
#[cfg(any(test, feature = "test-hook"))]
pub struct StagingFailSyncGuard;

#[cfg(any(test, feature = "test-hook"))]
pub fn hold_staging_fail_sync(target: StagingSyncFault) -> StagingFailSyncGuard {
    TEST_STAGING_FAIL_SYNC.with(|flag| flag.set(Some(target)));
    StagingFailSyncGuard
}

#[cfg(any(test, feature = "test-hook"))]
impl Drop for StagingFailSyncGuard {
    fn drop(&mut self) {
        TEST_STAGING_FAIL_SYNC.with(|flag| flag.set(None));
    }
}
