//! SPDX-License-Identifier: GPL-3.0-or-later
//! SPDX-FileCopyrightText: 2026 Denis Mingulov <denis@mingulov.com>
//! Test-only metadata source events. The application owns the separate
//! pre/post membership-sample marker; stride visit callbacks never see these.

use std::cell::RefCell;

/// A native metadata operation which the caller has admitted.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ReadKind {
    /// Metadata of a held file descriptor.
    Fstat,
    /// Filesystem metadata of a held descriptor.
    Fstatfs,
    /// User-space metadata lookup by path, not a held provider read.
    Stat,
}

type Observer = Box<dyn FnMut(ReadKind)>;
std::thread_local! {
    static HOOK: RefCell<Option<Observer>> = const { RefCell::new(None) };
}

/// Observe metadata operations on this thread while running an action.
pub fn observe<T>(observer: impl FnMut(ReadKind) + 'static, action: impl FnOnce() -> T) -> T {
    let _restore = Restore(HOOK.with(|held| held.replace(Some(Box::new(observer)))));
    action()
}

/// Observe only metadata read through a held descriptor on this thread.
pub fn observe_held<T>(mut observer: impl FnMut() + 'static, action: impl FnOnce() -> T) -> T {
    observe(
        move |kind| {
            if matches!(kind, ReadKind::Fstat | ReadKind::Fstatfs) {
                observer();
            }
        },
        action,
    )
}

struct Restore(Option<Observer>);

impl Drop for Restore {
    fn drop(&mut self) {
        HOOK.with(|held| *held.borrow_mut() = self.0.take());
    }
}

/// Record the admission before the corresponding native operation.
pub fn fire(kind: ReadKind) {
    HOOK.with(|held| {
        if let Some(observer) = held.borrow_mut().as_mut() {
            observer(kind);
        }
    });
}
