//! SPDX-License-Identifier: GPL-3.0-or-later
//! SPDX-FileCopyrightText: 2026 Denis Mingulov <denis@mingulov.com>
//! split-from: src/discovery/identity.rs

//! Observer for actual provider metadata reads (held-fd `fstat`/`fstatfs`
//! through `pin_of`/`same_kernel_file`/`InspectedFileKey::for_open_file`/
//! `filesystem_without_unique_inodes`/`Entry::new`, the primitives behind
//! `check_unchanged`, target retention, identity comparison, inode
//! uniqueness classification and inspection cache keys).
//! The scoped inventory transaction marks its final membership
//! sample; the observer tags each read pre/post-sample so twins
//! prove the permit-backed commit performs no provider I/O.
use std::cell::{Cell, RefCell};

type Observer = Box<dyn FnMut(bool)>;
thread_local! {
    static OBSERVER: RefCell<Option<Observer>> = RefCell::new(None);
    static POST_SAMPLE: Cell<bool> = const { Cell::new(false) };
}

struct Restore(Option<Observer>);
impl Drop for Restore {
    fn drop(&mut self) {
        OBSERVER.with(|observer| *observer.borrow_mut() = self.0.take());
    }
}

/// Run `action` with `observer(post_sample)` notified on every
/// provider metadata read. The sample marker starts clear.
pub(crate) fn observe<T>(observer: impl FnMut(bool) + 'static, action: impl FnOnce() -> T) -> T {
    POST_SAMPLE.with(|flag| flag.set(false));
    let _restore = Restore(OBSERVER.with(|slot| slot.replace(Some(Box::new(observer)))));
    scopekit_credit::test_hook::admitted_fd::observe_held(metadata_read, action)
}

pub(crate) fn metadata_read() {
    let post_sample = POST_SAMPLE.with(|flag| flag.get());
    OBSERVER.with(|observer| {
        if let Some(observer) = observer.borrow_mut().as_mut() {
            observer(post_sample);
        }
    });
}

/// Mark the final membership sample: later reads in this
/// observation are post-sample. Called from `sample_end` only.
pub(crate) fn mark_sampled() {
    POST_SAMPLE.with(|flag| flag.set(true));
}
