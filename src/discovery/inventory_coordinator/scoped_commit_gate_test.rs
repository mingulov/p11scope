//! SPDX-License-Identifier: GPL-3.0-or-later
//! SPDX-FileCopyrightText: 2026 Denis Mingulov <denis@mingulov.com>
//! split-from: src/discovery/inventory_coordinator.rs

//! Observer for the scoped owner commit's decision points: the
//! transaction-outcome gate sample and the later per-member
//! permit/proof checks. Twins install a closure that lands an
//! external event (member death, operator stop) at one exact
//! phase, deterministically reproducing interleavings that
//! otherwise need a debugger. Notifications fire only where
//! `notify` is called under `cfg(test)`; production builds
//! contain neither the module nor the calls.

use std::cell::RefCell;

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub(crate) enum Phase {
    /// The pre-loop transaction outcome was just sampled.
    GateSampled,
    /// One staged refresh's final-sample permit was just polled.
    RefreshPermitPolled,
    /// One staged refresh's permit proof just validated.
    RefreshProofValidated,
}

type Observer = Box<dyn FnMut(Phase)>;

thread_local! {
    static OBSERVER: RefCell<Option<Observer>> = RefCell::new(None);
}

struct Restore(Option<Observer>);

impl Drop for Restore {
    fn drop(&mut self) {
        OBSERVER.with(|observer| *observer.borrow_mut() = self.0.take());
    }
}

/// Run `action` with `observer(phase)` notified at every
/// scoped-commit decision point.
pub(crate) fn observe<T>(observer: impl FnMut(Phase) + 'static, action: impl FnOnce() -> T) -> T {
    let _restore = Restore(OBSERVER.with(|slot| slot.replace(Some(Box::new(observer)))));
    action()
}

pub(super) fn notify(phase: Phase) {
    OBSERVER.with(|observer| {
        if let Some(observer) = observer.borrow_mut().as_mut() {
            observer(phase);
        }
    });
}
