//! SPDX-License-Identifier: GPL-3.0-or-later
//! SPDX-FileCopyrightText: 2026 Denis Mingulov <denis@mingulov.com>
//! split-from: src/attach/counter_banks/tests.rs
//!
//! Bank-shape cause census test. Lives outside the parent ratchet
//! row; included via `mod`.

use super::BankShapeCause;

#[test]
fn bank_shape_causes_are_distinct_and_complete() {
    let mut seen = Vec::with_capacity(BankShapeCause::ALL.len());
    for cause in BankShapeCause::ALL {
        assert!(
            !seen.contains(&cause),
            "duplicate bank shape cause: {cause:?}"
        );
        seen.push(cause);
    }
    assert_eq!(
        BankShapeCause::ALL.len(),
        58,
        "every new cause variant must join ALL"
    );
}
