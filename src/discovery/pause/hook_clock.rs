//! SPDX-License-Identifier: GPL-3.0-or-later
//! SPDX-FileCopyrightText: 2026 Denis Mingulov <denis@mingulov.com>
//! split-from: src/discovery/pause.rs
//!
//! The hook attach instant and its window.

use super::*;

pub(crate) use crate::clock::boot_ns;

/// When provider hook attaches completed, in the boot clock. Uprobes are per
/// file, so once a provider's hooks are live they fire for every thread of
/// every process mapping it: a thread born strictly after the last completed
/// attach is no more exposed than a thread that existed at preflight (a
/// provider mapped but not yet attached is unhooked for every thread alike).
/// One process-wide maximum is kept, which is conservative: an attach for any
/// provider anywhere in this observer moves the instant later, never earlier.
pub(crate) struct HookAttachClock {
    pub(super) in_flight: AtomicU64,
    /// Latest completion stamp; zero when none is recorded. An unreadable
    /// boot clock at completion stamps `u64::MAX`, so nothing dates after it.
    pub(super) last_boot_ns: AtomicU64,
}

pub(super) static HOOK_ATTACH_CLOCK: HookAttachClock = HookAttachClock::new();

impl HookAttachClock {
    pub(super) const fn new() -> Self {
        Self {
            in_flight: AtomicU64::new(0),
            last_boot_ns: AtomicU64::new(0),
        }
    }

    pub(super) fn open(&self) -> HookAttachWindow<'_> {
        self.in_flight.fetch_add(1, Ordering::SeqCst);
        HookAttachWindow { clock: self }
    }

    pub(super) fn close(&self, completed_boot_ns: Option<u64>) {
        let stamp = completed_boot_ns.unwrap_or(u64::MAX).max(1);
        self.last_boot_ns.fetch_max(stamp, Ordering::SeqCst);
        self.in_flight.fetch_sub(1, Ordering::SeqCst);
    }

    /// The latest completion, or `None` when none is recorded or an attach
    /// is open on either side of the read.
    pub(super) fn completed(&self) -> Option<u64> {
        if self.in_flight.load(Ordering::SeqCst) != 0 {
            return None;
        }
        let last = self.last_boot_ns.load(Ordering::SeqCst);
        if self.in_flight.load(Ordering::SeqCst) != 0 || last == 0 {
            return None;
        }
        Some(last)
    }
}

/// One provider hook attach in flight. Its completion is stamped when it
/// drops, on every return path (success, error or unwind): whatever the
/// attach made live was live by then, so the stamp is an upper bound on
/// every hook it installed. Bind it to a named variable for the whole attach:
/// `let _ =` drops it at once and stamps an instant before the attach.
#[must_use = "the window stamps the attach completion when it drops"]
pub(crate) struct HookAttachWindow<'a> {
    pub(super) clock: &'a HookAttachClock,
}

impl Drop for HookAttachWindow<'_> {
    fn drop(&mut self) {
        self.clock.close(boot_ns());
    }
}

/// Opens a window around one provider hook attach (see [`HookAttachClock`]).
pub(crate) fn hook_attach_window() -> HookAttachWindow<'static> {
    HOOK_ATTACH_CLOCK.open()
}

/// The last completed provider hook attach in this observer, in the boot
/// clock, or `None` when none completed yet or one is in flight.
pub(crate) fn last_hook_attach_boot_ns() -> Option<u64> {
    HOOK_ATTACH_CLOCK.completed()
}
