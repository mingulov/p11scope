//! SPDX-License-Identifier: GPL-3.0-or-later
//! SPDX-FileCopyrightText: 2026 Denis Mingulov <denis@mingulov.com>
//! Syn query tool for the Python split-sources mirror (v0.7.3 wave 1).
//!
//! `scripts/lib/splitsources.py` performs no Rust parsing itself: its
//! `production()`/`item_body()` shell out to the detached `split-tool`
//! binary (crates/devtools/split-tool, same dispatch as this test), which answers
//! from the existing `syn` implementation in `split_sources.rs` (one
//! parser authority; exact spans including visibility and attributes).
//!
//! Request via environment: `P11SCOPE_SPLIT_TOOL_OP` is `read`,
//! `read_ordered`, `production`, `production_ordered`, `item_body`,
//! `items`, `production_items`, `validate` or `test_ids`,
//! `P11SCOPE_SPLIT_TOOL_PATH` is the repo-relative file,
//! `P11SCOPE_SPLIT_TOOL_ITEM` is the item path (item_body only).
//! `P11SCOPE_SOURCE_ROOT` selects a fake root, exactly like the
//! library. Response on stdout is `SPLIT-TOOL <bytes>\n<payload>`
//! (length-delimited, so payloads need no escaping). The `validate`
//! payload is JSON: `{"ok":true,"files":[...]}` or
//! `{"ok":false,"error":{"kind":...,"detail":...}}`. The `items` and
//! `production_items` payloads are JSON arrays of
//! `{"name","kind","ty","file","line","body"}` (bodies are inner
//! item text). Any other failure panics, so the exit status is
//! nonzero with the reason on stderr.
//!
//! Run one query (the `--exact` keeps the helper unit tests below
//! from also running):
//! `cargo test -p p11scope --test split_sources_tool print_split_tool
//! -- --exact --ignored --nocapture`.

#[path = "../src/test_support/split_sources.rs"]
mod split_sources;

#[path = "../crates/devtools/split-tool/src/dispatch.rs"]
mod dispatch;

/// Manual twin of the `split-tool` binary (the Python mirror runs the
/// binary; this cell stays for `check_anchors.py` and by-hand queries).
#[test]
#[ignore]
fn print_split_tool() {
    dispatch::run();
}
