//! SPDX-License-Identifier: GPL-3.0-or-later
//! SPDX-FileCopyrightText: 2026 Denis Mingulov <denis@mingulov.com>
//! split-from: src/attach/reexec_diagnostic.rs
//!
//! Disabled-diagnostic evaluation test. Lives outside the parent
//! ratchet row; included via `mod`.

#[cfg(not(feature = "h6-reexec-diagnostic"))]
#[test]
fn reexec_diagnostic_off_evaluates_neither_receiver_nor_metadata() {
    let touched = std::cell::Cell::new(0);
    super::observe!(
        {
            touched.set(1);
            panic!("receiver evaluated")
        },
        |diag| {
            touched.set(2);
            let _clock = crate::attach::monotonic_ns();
            panic!("metadata evaluated");
        }
    );
    assert_eq!(touched.get(), 0);
}
