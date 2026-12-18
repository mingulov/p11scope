// SPDX-License-Identifier: GPL-3.0-or-later
// SPDX-FileCopyrightText: 2026 Denis Mingulov <denis@mingulov.com>
//! Request/response dispatch of the syn query tool (the single copy: the
//! `split-tool` binary and the `print_split_tool` test both call `run`).
//!
//! Request via environment: `P11SCOPE_SPLIT_TOOL_OP` is `read`,
//! `read_ordered`, `production`, `production_ordered`, `item_body`,
//! `items`, `production_items` or `validate`,
//! `P11SCOPE_SPLIT_TOOL_PATH` is the repo-relative file,
//! `P11SCOPE_SPLIT_TOOL_ITEM` is the item path (item_body only).
//! `P11SCOPE_SOURCE_ROOT` selects a fake root, exactly like the
//! library. Response on stdout is `SPLIT-TOOL <bytes>\n<payload>`
//! (length-delimited, so payloads need no escaping). Any other
//! failure panics, so the exit status is nonzero with the reason on
//! stderr.

pub fn run() {
    let op = std::env::var("P11SCOPE_SPLIT_TOOL_OP").unwrap_or_else(|_| {
        panic!(
            "set P11SCOPE_SPLIT_TOOL_OP=read|read_ordered|production|production_ordered|item_body|items|production_items|validate"
        )
    });
    let path = std::env::var("P11SCOPE_SPLIT_TOOL_PATH")
        .unwrap_or_else(|_| panic!("set P11SCOPE_SPLIT_TOOL_PATH=<rel-path>"));
    if op == "validate" {
        let response = match crate::split_sources::validate_child_graph(&path) {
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
            crate::split_sources::read_ordered(&path)
        } else {
            crate::split_sources::production_ordered(&path)
        };
        print!("SPLIT-TOOL {}\n{}", text.len(), text);
        return;
    }
    if op == "items" || op == "production_items" {
        let found = if op == "items" {
            crate::split_sources::items_in(&path)
        } else {
            crate::split_sources::production_items_in(&path)
        };
        let payload = serde_json::json!(
            found
                .iter()
                .map(|item| serde_json::json!({
                    "name": item.name,
                    "kind": item.kind,
                    "ty": item.ty,
                    "file": item.file,
                    "line": item.line,
                    "body": item.body,
                }))
                .collect::<Vec<_>>()
        )
        .to_string();
        print!("SPLIT-TOOL {}\n{}", payload.len(), payload);
        return;
    }
    let payload: &str = match op.as_str() {
        "read" => crate::split_sources::read(&path),
        "production" => crate::split_sources::production(&path),
        "item_body" => {
            let item = std::env::var("P11SCOPE_SPLIT_TOOL_ITEM")
                .unwrap_or_else(|_| panic!("set P11SCOPE_SPLIT_TOOL_ITEM=<item-path>"));
            crate::split_sources::item_body(&path, &item)
        }
        other => {
            panic!(
                "P11SCOPE_SPLIT_TOOL_OP: want read|read_ordered|production|production_ordered|item_body|items|production_items|validate, got {other:?}"
            )
        }
    };
    print!("SPLIT-TOOL {}\n{}", payload.len(), payload);
}
