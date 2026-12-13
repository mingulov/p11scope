//! SPDX-License-Identifier: GPL-3.0-or-later
//! SPDX-FileCopyrightText: 2026 Denis Mingulov <denis@mingulov.com>
//! split-from: src/inventory/capture.rs
//! Scripted worker-spawn failure for the off-thread collector tests.
use std::cell::Cell;
thread_local! {
    static FAIL: Cell<bool> = const { Cell::new(false) };
}
pub(super) fn take_failure() -> bool {
    FAIL.with(|flag| flag.replace(false))
}
pub(crate) fn fail_next<R>(run: impl FnOnce() -> R) -> R {
    struct Restore(bool);
    impl Drop for Restore {
        fn drop(&mut self) {
            FAIL.with(|flag| flag.set(self.0));
        }
    }
    let _restore = Restore(FAIL.with(|flag| flag.replace(true)));
    run()
}
