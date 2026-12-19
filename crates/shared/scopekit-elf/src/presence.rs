//! SPDX-License-Identifier: GPL-3.0-or-later
//! SPDX-FileCopyrightText: 2026 Denis Mingulov <denis@mingulov.com>
//! Caller-chosen presence names for the owner's export walks. The owner
//! proves presence for a fixed name pair; the re-extracted copy asks
//! [`named`] instead (the one declared rewrite in `VENDORED.toml`), and
//! every crate entry that walks exports scopes its caller's names with
//! [`with`], so the presence bit follows the owner's walk on every path
//! (snapshot, contiguous read, retained prefix, ranged fetch) for any
//! names. Outside a scope no name is present.

use std::cell::RefCell;

thread_local! {
    static NAMES: RefCell<Vec<String>> = const { RefCell::new(Vec::new()) };
}

/// Whether `name` is one of the presence names in scope.
pub(crate) fn named(name: &str) -> bool {
    NAMES.with(|names| names.borrow().iter().any(|wanted| wanted == name))
}

/// Runs `walk` with `presence` as the names in scope, restoring the
/// previous scope afterwards (also on unwind).
pub(crate) fn with<R>(presence: &[&str], walk: impl FnOnce() -> R) -> R {
    struct Restore(Option<Vec<String>>);
    impl Drop for Restore {
        fn drop(&mut self) {
            if let Some(previous) = self.0.take() {
                NAMES.with(|names| *names.borrow_mut() = previous);
            }
        }
    }
    let scoped = presence.iter().map(|name| (*name).to_string()).collect();
    let _restore = Restore(Some(NAMES.with(|names| names.replace(scoped))));
    walk()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn scopes_nest_and_restore() {
        assert!(!named("alpha"), "no names outside a scope");
        with(&["alpha"], || {
            assert!(named("alpha"));
            assert!(!named("beta"));
            with(&["beta"], || {
                assert!(named("beta"));
                assert!(!named("alpha"), "an inner scope replaces the names");
            });
            assert!(named("alpha"), "the outer scope comes back");
            assert!(!named("beta"));
        });
        assert!(!named("alpha"));
        with(&[], || assert!(!named("")));
        let unwound = std::panic::catch_unwind(|| with(&["gamma"], || panic!("walk")));
        assert!(unwound.is_err());
        assert!(!named("gamma"), "an unwinding walk restores the scope");
    }
}
