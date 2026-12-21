//! SPDX-License-Identifier: GPL-3.0-or-later
//! SPDX-FileCopyrightText: 2026 Denis Mingulov <denis@mingulov.com>
//! split-from: src/metrics/k0_live_cells.rs

use super::*;

/// The `k0-debug` parser accepts the per-route exit-only
/// breakdown (`after_exit_routes=[scan_end,reject,zero_state]`)
/// and still fails closed on unknown keys.
#[test]
fn k0_debug_parser_accepts_the_per_route_breakdown() {
    let log = "noise\nk0-debug: before_comparable=[0,0,0,0] after_truncated=1 after_exit=1 after_exit_routes=[0,1,0] after_comparable=[0,0,0,0]\n";
    let counts = parse_k0_debug_counts(log).expect("the line parses");
    assert_eq!(counts.after_exit_routes, [0, 1, 0]);
    assert_eq!(counts.after_exit, 1);
    assert_eq!(counts.after_truncated, 1);
}
