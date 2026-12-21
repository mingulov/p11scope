//! SPDX-License-Identifier: GPL-3.0-or-later
//! SPDX-FileCopyrightText: 2026 Denis Mingulov <denis@mingulov.com>
//! split-from: src/discovery/identity.rs

thread_local! {
    static SCANS: std::cell::Cell<u64> = const { std::cell::Cell::new(0) };
}

pub(crate) fn bump() {
    SCANS.with(|scans| scans.set(scans.get() + 1));
}

pub(crate) fn reset() {
    SCANS.with(|scans| scans.set(0));
}

pub(crate) fn get() -> u64 {
    SCANS.with(std::cell::Cell::get)
}
