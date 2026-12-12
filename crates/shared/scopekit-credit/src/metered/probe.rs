//! SPDX-License-Identifier: GPL-3.0-or-later
//! SPDX-FileCopyrightText: 2026 Denis Mingulov <denis@mingulov.com>
//! Privacy probes: each item below must FAIL to compile. The harness
//! (`tests/privacy_wall.rs`) compiles this crate from source once per
//! probe cfg and asserts the exact expected error code. Normal builds
//! enable no probe cfg, so this module is empty there. If a widened
//! visibility (or a raw method regrown on [`Table`]) lets a probe
//! compile, its harness case goes red.
//!
//! [`Table`]: super::Table

/// Touch the raw container through the wrapper field: dies at `.0`.
#[cfg(scopekit_probe_field)]
#[allow(dead_code)]
fn probe_field<T>(table: &super::Metered<std::vec::Vec<T>>) -> usize {
    table.inner.0.len()
}

/// Name the visit driver: the type itself is private to `inner`.
#[cfg(scopekit_probe_visits)]
#[allow(dead_code)]
fn probe_visits() -> usize {
    core::mem::size_of::<super::inner::Visits>()
}

/// Call the paid-loop driver: the function is private to `inner`.
#[cfg(scopekit_probe_drive)]
#[allow(dead_code)]
fn probe_drive() -> super::Walk {
    let mut credit = crate::Credit::units(8);
    super::inner::drive(core::iter::empty::<u8>(), &mut credit, |_| {
        super::Step::Continue
    })
}

/// Call a raw-iteration method through the sealed bound: no such
/// method exists, whatever it might return.
#[cfg(scopekit_probe_table)]
#[allow(dead_code)]
fn probe_table<C: super::Table>(table: &C) {
    let _ = table.scan_iter();
}
