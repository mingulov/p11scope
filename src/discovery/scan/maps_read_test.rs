//! SPDX-License-Identifier: GPL-3.0-or-later
//! SPDX-FileCopyrightText: 2026 Denis Mingulov <denis@mingulov.com>
//! Maps-read observer test seam.
use std::cell::RefCell;

type Observer = Box<dyn FnMut(usize)>;
thread_local! {
    static OBSERVER: RefCell<Option<Observer>> = RefCell::new(None);
}

struct Restore(Option<Observer>);
impl Drop for Restore {
    fn drop(&mut self) {
        OBSERVER.with(|observer| observer.replace(self.0.take()));
    }
}

pub(crate) fn observe<T>(observer: impl FnMut(usize) + 'static, run: impl FnOnce() -> T) -> T {
    let previous = OBSERVER.with(|current| current.replace(Some(Box::new(observer))));
    let _restore = Restore(previous);
    run()
}

pub(super) fn returned(bytes: usize) {
    OBSERVER.with(|observer| {
        if let Some(observer) = observer.borrow_mut().as_mut() {
            observer(bytes);
        }
    });
}
