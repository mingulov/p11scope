//! SPDX-License-Identifier: GPL-3.0-or-later
//! SPDX-FileCopyrightText: 2026 Denis Mingulov <denis@mingulov.com>
//! The one test-only visit hook, replacing the per-site
//! `test_visit_hook` modules.
//!
//! Twins trip the wired stop source from per-visit callbacks while the
//! production paths poll it through their own stop queries, so the
//! twins prove the production wiring instead of an injected predicate.
//! Thread-local with an RAII guard, so a panicking twin never leaks its
//! hook into the next test on the thread. Only compiled with the
//! `test-hook` feature, which nothing enables yet: the observer has no
//! dependency on this crate, so production builds keep the zero-cost stride.

/// One held per-visit callback, when a twin armed one.
type VisitHook = Option<Box<dyn Fn(u64)>>;

std::thread_local! {
    static HOOK: std::cell::RefCell<VisitHook> =
        const { std::cell::RefCell::new(None) };
}

/// Hold a visit hook for the guard's lifetime; dropping the guard
/// clears it.
pub fn hold(hook: impl Fn(u64) + 'static) -> VisitHookGuard {
    HOOK.with(|held| *held.borrow_mut() = Some(Box::new(hook)));
    VisitHookGuard
}

/// Clears the held visit hook on drop, including on panic.
pub struct VisitHookGuard;

impl Drop for VisitHookGuard {
    fn drop(&mut self) {
        HOOK.with(|held| held.borrow_mut().take());
    }
}

/// Fire the held hook, if any, with the current unit count.
pub fn fire(units: u64) {
    HOOK.with(|held| {
        if let Some(hook) = held.borrow().as_ref() {
            hook(units);
        }
    });
}

#[path = "admitted_fd_test_support.rs"]
pub mod admitted_fd;

#[cfg(test)]
mod tests {
    use super::*;
    use std::cell::RefCell;
    use std::rc::Rc;

    #[test]
    fn hook_fires_every_unit_while_held() {
        let seen = Rc::new(RefCell::new(Vec::new()));
        let probe = Rc::clone(&seen);
        let guard = hold(move |units| probe.borrow_mut().push(units));
        fire(1);
        fire(64);
        drop(guard);
        fire(65);
        assert_eq!(*seen.borrow(), vec![1, 64], "dropped guards stop firing");
    }

    #[test]
    fn firing_without_a_hook_is_silent() {
        fire(1);
    }
}
