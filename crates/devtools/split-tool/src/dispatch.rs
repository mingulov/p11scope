//! SPDX-License-Identifier: GPL-3.0-or-later
// SPDX-FileCopyrightText: 2026 Denis Mingulov <denis@mingulov.com>
//! Request/response dispatch of the syn query tool (the single copy: the
//! `split-tool` binary and the `print_split_tool` test both call `run`).
//!
//! Request via environment: `P11SCOPE_SPLIT_TOOL_OP` is `read`,
//! `read_ordered`, `production`, `production_ordered`, `item_body`,
//! `items`, `production_items`, `validate` or `test_ids`,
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
            "set P11SCOPE_SPLIT_TOOL_OP=read|read_ordered|production|production_ordered|item_body|items|production_items|validate|test_ids"
        )
    });
    let path = std::env::var("P11SCOPE_SPLIT_TOOL_PATH")
        .unwrap_or_else(|_| panic!("set P11SCOPE_SPLIT_TOOL_PATH=<rel-path>"));
    if op == "test_ids" {
        let root = std::env::var("P11SCOPE_SOURCE_ROOT")
            .unwrap_or_else(|_| panic!("set P11SCOPE_SOURCE_ROOT=<root>"));
        let text = crate::split_sources::load_joined(std::path::Path::new(&root), &path)
            .unwrap_or_else(|error| panic!("missing file {path}: {error}"));
        let payload =
            test_ids_response(&text, Some((std::path::Path::new(&root), &path))).to_string();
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
                "P11SCOPE_SPLIT_TOOL_OP: want read|read_ordered|production|production_ordered|item_body|items|production_items|validate|test_ids, got {other:?}"
            )
        }
    };
    print!("SPLIT-TOOL {}\n{}", payload.len(), payload);
}

/// Attributes that are inert for test discovery: language builtins and
/// tool attributes only. Anything else (a procedural attribute macro,
/// a framework attribute, an alias) may add, hide or rewrite tests, so
/// it refuses. `cfg` is handled separately (exactly `cfg(test)`).
const BUILTIN_ATTRS: &[&str] = &[
    "test",
    "ignore",
    "should_panic",
    "doc",
    "allow",
    "warn",
    "deny",
    "forbid",
    "expect",
    "inline",
    "must_use",
    "cold",
    "track_caller",
    "deprecated",
    "non_exhaustive",
    "repr",
    "derive",
];

/// Derive macros of the standard library prelude.
const STD_DERIVES: &[&str] = &[
    "Clone",
    "Copy",
    "Debug",
    "Default",
    "Eq",
    "Hash",
    "Ord",
    "PartialEq",
    "PartialOrd",
];

/// Names a file may not rebind: a `use ... as test`, a glob import, a
/// `macro_rules!` or an `extern crate` could make a builtin-looking
/// attribute or derive resolve to a user macro.
fn protected_name(name: &str) -> bool {
    BUILTIN_ATTRS.contains(&name)
        || STD_DERIVES.contains(&name)
        || name == "cfg"
        || name == "cfg_attr"
}

fn attr_allowed(attr: &syn::Attribute) -> Result<(), String> {
    let path = attr.path();
    let segments: Vec<String> = path.segments.iter().map(|s| s.ident.to_string()).collect();
    if path.leading_colon.is_some() {
        return Err(format!("attribute {}", segments.join("::")));
    }
    match segments.as_slice() {
        [one] if one == "cfg" => {
            let exactly_test = attr
                .parse_args::<syn::Ident>()
                .map(|ident| ident == "test")
                .unwrap_or(false);
            if exactly_test {
                Ok(())
            } else {
                Err("cfg other than cfg(test)".to_string())
            }
        }
        [one] if one == "derive" => {
            let paths = attr
                .parse_args_with(
                    syn::punctuated::Punctuated::<syn::Path, syn::Token![,]>::parse_terminated,
                )
                .map_err(|_| "malformed derive".to_string())?;
            for derived in paths {
                let Some(name) = derived.get_ident().map(|i| i.to_string()) else {
                    return Err("derive path (only bare std names are accepted)".to_string());
                };
                if !STD_DERIVES.contains(&name.as_str()) {
                    return Err(format!("non-std derive {name}"));
                }
            }
            Ok(())
        }
        // Only meaningful on a file-backed mod, where `split_child_items`
        // validates it; elsewhere rustc rejects it.
        [one] if one == "path" => Ok(()),
        [one] if BUILTIN_ATTRS.contains(&one.as_str()) => Ok(()),
        [tool, name] if tool == "rustfmt" && name == "skip" => Ok(()),
        [tool, _] if tool == "clippy" => Ok(()),
        _ => Err(format!("attribute {}", segments.join("::"))),
    }
}

/// Rejects every shape that could make a visible `#[test]` differ from
/// what libtest lists: any attribute outside the builtin allowlist (on
/// any item, field, statement or the file itself), imports that rebind
/// protected names or glob-import, `extern crate`, and `macro_rules!`
/// definitions of protected names.
#[derive(Default)]
struct Refusals(Option<String>);

impl Refusals {
    fn refuse(&mut self, reason: String) {
        if self.0.is_none() {
            self.0 = Some(reason);
        }
    }
}

fn use_tree_refusal(tree: &syn::UseTree) -> Option<String> {
    match tree {
        syn::UseTree::Path(path) => use_tree_refusal(&path.tree),
        syn::UseTree::Name(name) => protected_name(&name.ident.to_string())
            .then(|| format!("use binds protected name {}", name.ident)),
        syn::UseTree::Rename(rename) => {
            let bound = rename.rename.to_string();
            if protected_name(&bound) || protected_name(&rename.ident.to_string()) {
                Some(format!("use binds protected name {bound}"))
            } else {
                None
            }
        }
        syn::UseTree::Glob(_) => Some("glob import".to_string()),
        syn::UseTree::Group(group) => group.items.iter().find_map(use_tree_refusal),
    }
}

impl<'ast> syn::visit::Visit<'ast> for Refusals {
    fn visit_attribute(&mut self, attr: &'ast syn::Attribute) {
        if let Err(reason) = attr_allowed(attr) {
            self.refuse(reason);
        }
    }

    fn visit_item_use(&mut self, item: &'ast syn::ItemUse) {
        if let Some(reason) = use_tree_refusal(&item.tree) {
            self.refuse(reason);
        }
        syn::visit::visit_item_use(self, item);
    }

    fn visit_item_extern_crate(&mut self, _: &'ast syn::ItemExternCrate) {
        self.refuse("extern crate".to_string());
    }

    fn visit_item_macro(&mut self, item: &'ast syn::ItemMacro) {
        if item.mac.path.is_ident("macro_rules") {
            if let Some(ident) = &item.ident
                && protected_name(&ident.to_string())
            {
                self.refuse(format!("macro_rules defines protected name {ident}"));
            }
        } else {
            self.refuse("item macro invocation".to_string());
        }
        syn::visit::visit_item_macro(self, item);
    }
}

/// Static libtest ids of one integration-test file, or a typed refusal.
///
/// Decides only shapes whose libtest listing is certain: free or
/// inline-`mod` functions carrying a bare builtin `#[test]`, in a file
/// whose every attribute is on the builtin allowlist (see
/// `BUILTIN_ATTRS`; `cfg` only as exactly `cfg(test)`; std derives
/// only), read with its generated `include!` parts in place. A file-backed `#[path = "..."] mod x;` is followed only when
/// its file is a declared split child (`split-from:` header naming the
/// root file) of a root-level declaration. Everything else (unknown
/// attributes, aliases and glob imports of macros, `extern crate`, any
/// other file-backed `mod`, item macros) refuses with `{"ok":false,"unsupported":<reason>}`; the
/// caller then falls back to the real cargo listing. Never guesses.
fn test_ids_response(text: &str, origin: Option<(&std::path::Path, &str)>) -> serde_json::Value {
    let file = match syn::parse_file(text) {
        Ok(file) => file,
        Err(error) => {
            return serde_json::json!({"ok": false, "unsupported": format!("unparsable: {error}")});
        }
    };
    let mut refusals = Refusals::default();
    if let Some(raw) = raw_identifier(text) {
        refusals.refuse(format!("raw identifier {raw}"));
    }
    syn::visit::Visit::visit_file(&mut refusals, &file);
    let mut ids = Vec::new();
    let result = match refusals.0 {
        Some(reason) => Err(reason),
        None => collect_test_ids(&file.items, "", origin, &mut ids),
    };
    match result {
        Ok(()) => {
            ids.sort();
            serde_json::json!({"ok": true, "ids": ids})
        }
        Err(reason) => serde_json::json!({"ok": false, "unsupported": reason}),
    }
}

fn collect_test_ids(
    items: &[syn::Item],
    prefix: &str,
    origin: Option<(&std::path::Path, &str)>,
    out: &mut Vec<String>,
) -> Result<(), String> {
    for item in items {
        match item {
            syn::Item::Fn(function) => {
                if function.attrs.iter().any(|a| a.path().is_ident("test")) {
                    out.push(format!("{prefix}{}", function.sig.ident));
                }
            }
            syn::Item::Mod(module) => match &module.content {
                Some((_, inner)) => {
                    // A `#[path]` on an inline mod, or a file-backed mod below
                    // one, changes how child files resolve: refuse both.
                    if module.attrs.iter().any(|a| a.path().is_ident("path")) {
                        return Err(format!("path attribute on inline mod {}", module.ident));
                    }
                    collect_test_ids(inner, &format!("{prefix}{}::", module.ident), None, out)?;
                }
                None => {
                    let child = split_child_items(module, origin)?;
                    collect_test_ids(&child, &format!("{prefix}{}::", module.ident), None, out)?;
                }
            },
            syn::Item::Verbatim(_) => return Err("unparsed item".to_string()),
            _ => {}
        }
    }
    Ok(())
}

/// Items of a file-backed `#[path = "..."] mod name;` that is a declared
/// split child of the root file (its `split-from:` header names the root).
/// Anything else (no path, an escaping path, a missing or foreign file,
/// a child of a child, an unparsable or refused child) is a refusal.
fn split_child_items(
    module: &syn::ItemMod,
    origin: Option<(&std::path::Path, &str)>,
) -> Result<Vec<syn::Item>, String> {
    let name = &module.ident;
    let Some((root, root_file)) = origin else {
        return Err(format!("file-backed mod {name} below a split child"));
    };
    let mut literal = None;
    for attr in &module.attrs {
        if attr.path().is_ident("path") {
            let syn::Meta::NameValue(pair) = &attr.meta else {
                return Err(format!("malformed path attribute on mod {name}"));
            };
            let syn::Expr::Lit(syn::ExprLit {
                lit: syn::Lit::Str(text),
                ..
            }) = &pair.value
            else {
                return Err(format!("malformed path attribute on mod {name}"));
            };
            if literal.replace(text.value()).is_some() {
                return Err(format!("two path attributes on mod {name}"));
            }
        }
    }
    let Some(literal) = literal else {
        return Err(format!("file-backed mod {name}"));
    };
    let relative = std::path::Path::new(&literal);
    if relative.is_absolute()
        || relative
            .components()
            .any(|part| !matches!(part, std::path::Component::Normal(_)))
    {
        return Err(format!("mod {name} path escapes the root file directory"));
    }
    let directory = std::path::Path::new(root_file)
        .parent()
        .unwrap_or_else(|| std::path::Path::new(""));
    let child = directory.join(relative);
    let text = crate::split_sources::load_joined(root, &child.to_string_lossy())
        .map_err(|_| format!("mod {name} child file unreadable"))?;
    let header = format!("split-from: {root_file}");
    if !text
        .lines()
        .take_while(|line| line.starts_with("//"))
        .any(|line| line.trim_start_matches('/').trim_start_matches('!').trim() == header)
    {
        return Err(format!(
            "mod {name} child is not a split child of {root_file}"
        ));
    }
    let file = syn::parse_file(&text).map_err(|error| format!("unparsable child: {error}"))?;
    if let Some(raw) = raw_identifier(&text) {
        return Err(format!("raw identifier {raw}"));
    }
    let mut refusals = Refusals::default();
    syn::visit::Visit::visit_file(&mut refusals, &file);
    match refusals.0 {
        Some(reason) => Err(reason),
        None => Ok(file.items),
    }
}

/// The first raw identifier (`r#name`) in the file's token stream, if any.
/// A raw identifier can name a protected builtin (`r#test`) without being
/// it, so the whole file refuses.
fn raw_identifier(text: &str) -> Option<String> {
    fn walk(stream: proc_macro2::TokenStream) -> Option<String> {
        for tree in stream {
            match tree {
                proc_macro2::TokenTree::Ident(ident) => {
                    let name = ident.to_string();
                    if name.starts_with("r#") {
                        return Some(name);
                    }
                }
                proc_macro2::TokenTree::Group(group) => {
                    if let Some(found) = walk(group.stream()) {
                        return Some(found);
                    }
                }
                _ => {}
            }
        }
        None
    }
    match text.parse::<proc_macro2::TokenStream>() {
        Ok(stream) => walk(stream),
        Err(_) => Some("unlexable".to_string()),
    }
}
