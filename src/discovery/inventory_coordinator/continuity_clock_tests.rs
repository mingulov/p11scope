//! SPDX-License-Identifier: GPL-3.0-or-later
//! SPDX-FileCopyrightText: 2026 Denis Mingulov <denis@mingulov.com>
//! split-from: src/discovery/inventory_coordinator.rs

use super::*;
#[test]
fn pid_continuity_clock_origin_rejects_duplicate_and_malformed_offsets() {
    use crate::attach::TimeNsRead::Present;

    let ns = std::path::PathBuf::from("time:[7]");
    for text in [
        "monotonic 0 0\nmonotonic 0 0",
        "monotonic 1 0\nmonotonic 0 0",
        "monotonic bad 0\nmonotonic 0 0",
        "monotonic 0 0 extra",
    ] {
        assert!(
            !exit_clocks_comparable_with(Present(&ns), Present(&ns), Present(text)),
            "malformed/duplicate offset must not be rescued: {text}"
        );
    }
}
