//! SPDX-License-Identifier: GPL-3.0-or-later
//! SPDX-FileCopyrightText: 2026 Denis Mingulov <denis@mingulov.com>
//! split-from: src/discovery/inventory_attach_set.rs

use std::cell::RefCell;

type Observer = Box<dyn FnMut(bool)>;
thread_local! {
    static OBSERVER: RefCell<Option<Observer>> = RefCell::new(None);
}

struct Restore(Option<Observer>);
impl Drop for Restore {
    fn drop(&mut self) {
        OBSERVER.with(|observer| *observer.borrow_mut() = self.0.take());
    }
}
pub(crate) fn observe<T>(mut observer: impl FnMut() + 'static, action: impl FnOnce() -> T) -> T {
    observe_kind(
        move |retention| {
            if retention {
                observer();
            }
        },
        action,
    )
}
pub(crate) fn observe_comparisons<T>(
    mut observer: impl FnMut() + 'static,
    action: impl FnOnce() -> T,
) -> T {
    observe_kind(
        move |retention| {
            if !retention {
                observer();
            }
        },
        action,
    )
}
pub(crate) fn observe_all<T>(
    mut observer: impl FnMut() + 'static,
    action: impl FnOnce() -> T,
) -> T {
    observe_kind(move |_| observer(), action)
}
fn observe_kind<T>(observer: impl FnMut(bool) + 'static, action: impl FnOnce() -> T) -> T {
    let _restore = Restore(OBSERVER.with(|slot| slot.replace(Some(Box::new(observer)))));
    action()
}
pub(super) fn retention_returned() {
    returned(true);
}
pub(super) fn comparison_returned() {
    returned(false);
}
fn returned(retention: bool) {
    OBSERVER.with(|observer| {
        if let Some(observer) = observer.borrow_mut().as_mut() {
            observer(retention);
        }
    });
}
