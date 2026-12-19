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
    if op == "test_ids" {
        let root = std::env::var("P11SCOPE_SOURCE_ROOT")
            .unwrap_or_else(|_| panic!("set P11SCOPE_SOURCE_ROOT=<root>"));
        let text = std::fs::read_to_string(std::path::Path::new(&root).join(&path))
            .unwrap_or_else(|error| panic!("missing file {path}: {error}"));
        let payload = test_ids_response(&text).to_string();
        print!("SPLIT-TOOL {}\n{}", payload.len(), payload);
        return;
    }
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

/// Static libtest ids of one integration-test file, or a typed refusal.
///
/// Decides only shapes whose libtest listing is certain: free or
/// inline-`mod` functions carrying a bare `#[test]`. Anything that
/// could add, hide or generate tests (any `cfg`/`cfg_attr` other than
/// exactly `cfg(test)`, file-backed `mod`, an item macro other than
/// `macro_rules!`, a `::test`-style or case-generating attribute)
/// refuses with `{"ok":false,"unsupported":<reason>}`; the caller then
/// falls back to the real cargo listing. Never guesses.
fn test_ids_response(text: &str) -> serde_json::Value {
    let file = match syn::parse_file(text) {
        Ok(file) => file,
        Err(error) => {
            return serde_json::json!({"ok": false, "unsupported": format!("unparsable: {error}")});
        }
    };
    let mut ids = Vec::new();
    let result =
        check_attrs(&file.attrs).and_then(|()| collect_test_ids(&file.items, "", &mut ids));
    match result {
        Ok(()) => {
            ids.sort();
            serde_json::json!({"ok": true, "ids": ids})
        }
        Err(reason) => serde_json::json!({"ok": false, "unsupported": reason}),
    }
}

fn check_attrs(attrs: &[syn::Attribute]) -> Result<(), String> {
    for attr in attrs {
        let path = attr.path();
        let last = path
            .segments
            .last()
            .map(|s| s.ident.to_string())
            .unwrap_or_default();
        if path.is_ident("cfg") {
            let exactly_test = attr
                .parse_args::<syn::Ident>()
                .map(|ident| ident == "test")
                .unwrap_or(false);
            if !exactly_test {
                return Err("cfg other than cfg(test)".to_string());
            }
        } else if path.is_ident("cfg_attr") {
            return Err("cfg_attr".to_string());
        } else if (path.segments.len() > 1 && last == "test")
            || matches!(last.as_str(), "test_case" | "rstest" | "case" | "proptest")
        {
            return Err(format!("test-generating attribute {last}"));
        }
    }
    Ok(())
}

fn collect_test_ids(
    items: &[syn::Item],
    prefix: &str,
    out: &mut Vec<String>,
) -> Result<(), String> {
    for item in items {
        match item {
            syn::Item::Fn(function) => {
                check_attrs(&function.attrs)?;
                if function.attrs.iter().any(|a| a.path().is_ident("test")) {
                    out.push(format!("{prefix}{}", function.sig.ident));
                }
            }
            syn::Item::Mod(module) => {
                check_attrs(&module.attrs)?;
                let Some((_, inner)) = &module.content else {
                    return Err(format!("file-backed mod {}", module.ident));
                };
                collect_test_ids(inner, &format!("{prefix}{}::", module.ident), out)?;
            }
            syn::Item::Macro(mac) => {
                if !mac.mac.path.is_ident("macro_rules") {
                    return Err("item macro invocation".to_string());
                }
            }
            syn::Item::Verbatim(_) => return Err("unparsed item".to_string()),
            _ => {}
        }
    }
    Ok(())
}
