//! SPDX-License-Identifier: GPL-3.0-or-later
//! SPDX-FileCopyrightText: 2026 Denis Mingulov <denis@mingulov.com>
//! Syn query tool for the Python split-sources mirror (v0.7.3 wave 1).
//!
//! `scripts/lib/splitsources.py` performs no Rust parsing itself: its
//! `production()`/`item_body()` shell out to this tool, which answers
//! from the existing `syn` implementation in `split_sources.rs` (one
//! parser authority; exact spans including visibility and attributes).
//!
//! Request via environment: `P11SCOPE_SPLIT_TOOL_OP` is `read`,
//! `read_ordered`, `production`, `production_ordered`, `item_body`
//! or `validate`, `P11SCOPE_SPLIT_TOOL_PATH` is the
//! repo-relative file, `P11SCOPE_SPLIT_TOOL_ITEM` is the item path
//! (item_body only). `P11SCOPE_SOURCE_ROOT` selects a fake root,
//! exactly like the library. Response on stdout is
//! `SPLIT-TOOL <bytes>\n<payload>` (length-delimited, so payloads
//! need no escaping). The `validate` payload is JSON:
//! `{"ok":true,"files":[...]}` or
//! `{"ok":false,"error":{"kind":...,"detail":...}}`. Any other
//! failure panics, so the exit status is nonzero with the reason on
//! stderr.
//!
//! Run one query (the `--exact` keeps the helper unit tests below
//! from also running):
//! `cargo test -p p11scope --test split_sources_tool print_split_tool
//! -- --exact --ignored --nocapture`.

#[path = "../src/test_support/split_sources.rs"]
mod split_sources;

#[test]
#[ignore]
fn print_split_tool() {
    let op = std::env::var("P11SCOPE_SPLIT_TOOL_OP").unwrap_or_else(|_| {
        panic!("set P11SCOPE_SPLIT_TOOL_OP=read|production|item_body|validate")
    });
    let path = std::env::var("P11SCOPE_SPLIT_TOOL_PATH")
        .unwrap_or_else(|_| panic!("set P11SCOPE_SPLIT_TOOL_PATH=<rel-path>"));
    if op == "validate" {
        let response = match split_sources::validate_child_graph(&path) {
            Ok(files) => serde_json::json!({"ok": true, "files": files}),
            Err(error) => serde_json::json!({
                "ok": false,
                "error": {"kind": error.code(), "detail": error.detail()},
            }),
        };
        let payload = response.to_string();
        print!("SPLIT-TOOL {}\n{}", payload.len(), payload);
        return;
    }
    if op == "read_ordered" || op == "production_ordered" {
        let text = if op == "read_ordered" {
            split_sources::read_ordered(&path)
        } else {
            split_sources::production_ordered(&path)
        };
        print!("SPLIT-TOOL {}\n{}", text.len(), text);
        return;
    }
    let payload: &str = match op.as_str() {
        "read" => split_sources::read(&path),
        "production" => split_sources::production(&path),
        "item_body" => {
            let item = std::env::var("P11SCOPE_SPLIT_TOOL_ITEM")
                .unwrap_or_else(|_| panic!("set P11SCOPE_SPLIT_TOOL_ITEM=<item-path>"));
            split_sources::item_body(&path, &item)
        }
        other => {
            panic!(
                "P11SCOPE_SPLIT_TOOL_OP: want read|read_ordered|production|production_ordered|item_body|validate, got {other:?}"
            )
        }
    };
    print!("SPLIT-TOOL {}\n{}", payload.len(), payload);
}
