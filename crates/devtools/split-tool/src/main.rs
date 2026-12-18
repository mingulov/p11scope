// SPDX-License-Identifier: GPL-3.0-or-later
// SPDX-FileCopyrightText: 2026 Denis Mingulov <denis@mingulov.com>
//! Syn query tool for the Python split-sources mirror, as a standalone
//! binary. `scripts/lib/splitsources.py` runs it with the request in
//! the environment; see `dispatch.rs` for the protocol.
//! `tests/split_sources_tool.rs` includes the same dispatch, so the
//! manual `print_split_tool` cell and this binary cannot drift.

#[path = "../../../../src/test_support/split_sources.rs"]
mod split_sources;

mod dispatch;

fn main() {
    dispatch::run();
}
