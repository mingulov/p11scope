//! SPDX-License-Identifier: GPL-3.0-or-later
//! SPDX-FileCopyrightText: 2026 Denis Mingulov <denis@mingulov.com>
//! split-from: tests/architecture_guards.rs
//! Reader inventory scan and its generator.

use super::include_allow::IncludeFind;
use std::path::PathBuf;

/// True when a string literal value names a Rust item start (free or
/// member): `fn`/`struct`/`enum`/`mod`/`impl`/`const`/`static`/`type`/
/// `trait`/`union` plus a name, or a bare generic end (`"\nfn "`,
/// `"\nimpl"`, ...). Mirrors the Python verifier's item pattern; the
/// equality check keeps both honest.
fn is_item_marker(value: &str) -> bool {
    const KINDS: &[&str] = &[
        "fn", "struct", "enum", "mod", "impl", "const", "static", "type", "trait", "union",
    ];
    if KINDS.contains(&value.trim()) {
        return true;
    }
    // Char-based scan (byte indices would panic inside multi-byte text).
    // Character classes are Unicode-aware to match the Python verifier.
    let chars: Vec<(usize, char)> = value.char_indices().collect();
    for (pos, (byte_idx, _)) in chars.iter().enumerate() {
        let boundary = pos == 0 || {
            let prev = chars[pos - 1].1;
            !(prev.is_alphanumeric() || prev == '_' || prev == '#')
        };
        if !boundary {
            continue;
        }
        let rest = &value[*byte_idx..];
        for kind in KINDS {
            if let Some(after) = rest.strip_prefix(kind) {
                let mut tail = after.chars();
                match tail.next() {
                    Some(next) if next == ' ' || next == '\t' || next == '\n' => {
                        let name: String = tail.collect();
                        let name = name.trim_start();
                        if name
                            .chars()
                            .next()
                            .is_some_and(|c| c == '_' || c.is_alphabetic())
                        {
                            return true;
                        }
                    }
                    _ => {}
                }
            }
        }
    }
    false
}

/// Escape a TSV target (newlines/tabs/backslashes) to keep rows single-line.
/// Must match the Python verifier's escaping exactly (equality enforces it).
fn escape_target(value: &str) -> String {
    value
        .replace('\\', "\\\\")
        .replace('\n', "\\n")
        .replace('\t', "\\t")
        .replace('\r', "\\r")
}

struct ReaderFind {
    out: Vec<(usize, &'static str, String)>,
    in_attr: bool,
}

/// Cut-call verbs whose string arguments are inventoried as item spans.
/// Must match the Python verifier's verb set (equality enforces it).
const ITEM_CUT_VERBS: &[&str] = &["split_once", "split", "find", "rfind"];

/// Read-call verbs whose `.rs` literal arguments are inventoried.
/// Must match the Python verifier's verb set (equality enforces it).
/// Path builders (`join`/`from`/`new`/`push`) are included so two-step
/// reads (`Path::new(..).join("src/x.rs")` then `read_to_string(&p)`)
/// are tracked at the literal that names the file.
const READ_VERBS: &[&str] = &[
    "read",
    "read_to_string",
    "open",
    "join",
    "from",
    "new",
    "push",
];

/// True for repository source paths (plus the root build script): the
/// only `.rs` literals inventoried as reads. Bare fixture names
/// (`"café.rs"`) never match, so fixture writes stay untracked.
fn is_source_path(target: &str) -> bool {
    target == "build.rs"
        || target.starts_with("src/")
        || target.starts_with("crates/")
        || target.starts_with("tests/")
        || target.starts_with("build_support/")
        || target.starts_with("examples/")
}

fn lit_line(lit: &syn::LitStr) -> usize {
    lit.span().start().line
}

fn call_string_args(
    args: &syn::punctuated::Punctuated<syn::Expr, syn::token::Comma>,
) -> Vec<&syn::LitStr> {
    let mut out = Vec::new();
    for arg in args {
        if let syn::Expr::Lit(literal) = arg
            && let syn::Lit::Str(text) = &literal.lit
        {
            out.push(text);
        }
    }
    out
}

impl<'ast> syn::visit::Visit<'ast> for ReaderFind {
    fn visit_expr_call(&mut self, node: &'ast syn::ExprCall) {
        if let syn::Expr::Path(path) = &*node.func
            && let Some(last) = path.path.segments.last()
        {
            let name = last.ident.to_string();
            if ITEM_CUT_VERBS.contains(&name.as_str()) {
                for lit in call_string_args(&node.args) {
                    // Literals containing `mod tests` are mod markers
                    // (emitted by `visit_lit_str`), never item spans.
                    if !lit.value().contains("mod tests") && is_item_marker(&lit.value()) {
                        self.out.push((lit_line(lit), "item_cut", lit.value()));
                    }
                }
            }
            if READ_VERBS.contains(&name.as_str()) {
                for lit in call_string_args(&node.args) {
                    if lit.value().ends_with(".rs") && is_source_path(&lit.value()) {
                        self.out.push((lit_line(lit), "rs_literal", lit.value()));
                    }
                }
            }
        }
        syn::visit::visit_expr_call(self, node);
    }

    fn visit_expr_method_call(&mut self, node: &'ast syn::ExprMethodCall) {
        let name = node.method.to_string();
        if ITEM_CUT_VERBS.contains(&name.as_str()) {
            for lit in call_string_args(&node.args) {
                if !lit.value().contains("mod tests") && is_item_marker(&lit.value()) {
                    self.out.push((lit_line(lit), "item_cut", lit.value()));
                }
            }
        }
        if READ_VERBS.contains(&name.as_str()) {
            for lit in call_string_args(&node.args) {
                if lit.value().ends_with(".rs") && is_source_path(&lit.value()) {
                    self.out.push((lit_line(lit), "rs_literal", lit.value()));
                }
            }
        }
        syn::visit::visit_expr_method_call(self, node);
    }

    fn visit_attribute(&mut self, node: &'ast syn::Attribute) {
        // Doc prose (`/// ... mod tests ...`) is documentation, not a
        // cut marker: literals inside attributes are never inventoried.
        let was_in_attr = self.in_attr;
        self.in_attr = true;
        syn::visit::visit_attribute(self, node);
        self.in_attr = was_in_attr;
    }

    fn visit_lit_str(&mut self, node: &'ast syn::LitStr) {
        // `mod tests` markers: any code string literal containing them
        // (cut markers, marker constants and test-data strings alike;
        // the review assigns swap/stay). Multi-line raw strings report
        // at literal start, exactly like the Python verifier.
        if !self.in_attr && node.value().contains("mod tests") {
            self.out
                .push((lit_line(node), "mod_tests_cut", String::new()));
        }
    }

    /// Macro interiors (`assert!(read(...))`, `vec![...]`, ...): the AST
    /// walk never sees inside token streams, so scan them at token level
    /// for the same three families (reads, mod markers, item cuts). All
    /// three macro positions (expression, item, statement) are covered.
    fn visit_expr_macro(&mut self, node: &'ast syn::ExprMacro) {
        scan_tokens_for_readers(&node.mac.tokens, &mut self.out);
        syn::visit::visit_expr_macro(self, node);
    }

    fn visit_item_macro(&mut self, node: &'ast syn::ItemMacro) {
        scan_tokens_for_readers(&node.mac.tokens, &mut self.out);
        syn::visit::visit_item_macro(self, node);
    }

    fn visit_stmt_macro(&mut self, node: &'ast syn::StmtMacro) {
        scan_tokens_for_readers(&node.mac.tokens, &mut self.out);
        syn::visit::visit_stmt_macro(self, node);
    }
}

/// Token-level reader scan for macro interiors (mirrors the AST visitors
/// above; see `visit_mac`). Emits `(line, form, target)` with unescaped
/// literal values.
fn scan_tokens_for_readers(
    tokens: &proc_macro2::TokenStream,
    out: &mut Vec<(usize, &'static str, String)>,
) {
    use proc_macro2::{Delimiter, TokenTree};
    let trees: Vec<TokenTree> = tokens.clone().into_iter().collect();
    let mut index = 0;
    while index < trees.len() {
        match &trees[index] {
            TokenTree::Ident(name) if READ_VERBS.contains(&name.to_string().as_str()) => {
                if let Some(TokenTree::Group(group)) = trees.get(index + 1)
                    && group.delimiter() == Delimiter::Parenthesis
                {
                    for token in group.stream().into_iter().take(1) {
                        if let TokenTree::Literal(literal) = token
                            && let Ok(text) = syn::parse_str::<syn::LitStr>(&literal.to_string())
                            && text.value().ends_with(".rs")
                            && is_source_path(&text.value())
                        {
                            out.push((literal.span().start().line, "rs_literal", text.value()));
                        }
                    }
                }
            }
            TokenTree::Ident(name) if ITEM_CUT_VERBS.contains(&name.to_string().as_str()) => {
                if let Some(TokenTree::Group(group)) = trees.get(index + 1)
                    && group.delimiter() == Delimiter::Parenthesis
                {
                    for token in group.stream().into_iter().take(1) {
                        if let TokenTree::Literal(literal) = token
                            && let Ok(text) = syn::parse_str::<syn::LitStr>(&literal.to_string())
                        {
                            let value = text.value();
                            if !value.contains("mod tests") && is_item_marker(&value) {
                                out.push((literal.span().start().line, "item_cut", value));
                            }
                        }
                    }
                }
            }
            TokenTree::Literal(literal) => {
                if let Ok(text) = syn::parse_str::<syn::LitStr>(&literal.to_string())
                    && text.value().contains("mod tests")
                {
                    out.push((literal.span().start().line, "mod_tests_cut", String::new()));
                }
                // Recurse into groups below handles nesting; literals have
                // no children, so nothing more to do here.
            }
            TokenTree::Group(group) => {
                scan_tokens_for_readers(&group.stream(), out);
            }
            _ => {}
        }
        index += 1;
    }
}

/// Print syn-generated inventory rows for Rust files at a base commit.
///
/// Run once per base to (re)generate the Rust rows of
/// `scripts/dev/reader-inventory.tsv`:
/// `SYN_INVENTORY_BASE=<sha> cargo test -p p11scope --test
/// architecture_guards print_syn_inventory -- --ignored --nocapture`.
/// Emits tab-separated `file<TAB>line<TAB>form<TAB>target` on stdout
/// (decisions/reasons are added by review). Non-Rust rows (Python/shell)
/// come from the pattern pass documented in `reader-swap-check.py`.
#[test]
#[ignore]
fn print_syn_inventory() {
    let base = std::env::var("SYN_INVENTORY_BASE")
        .unwrap_or_else(|_| panic!("set SYN_INVENTORY_BASE=<sha> to generate inventory"));
    let root = PathBuf::from(env!("CARGO_MANIFEST_DIR"));
    let list = std::process::Command::new("git")
        .args([
            "-C",
            root.to_str().expect("manifest dir"),
            "ls-tree",
            "-r",
            "--name-only",
            &base,
            "--",
            "src",
            "tests",
            "crates",
            "scripts",
        ])
        .output()
        .unwrap_or_else(|error| panic!("git ls-tree failed: {error}"));
    assert!(
        list.status.success(),
        "git ls-tree failed: {}",
        String::from_utf8_lossy(&list.stderr)
    );
    let mut rows: Vec<(String, usize, String, String)> = Vec::new();
    for path in String::from_utf8_lossy(&list.stdout).lines() {
        if !path.ends_with(".rs") {
            continue;
        }
        let show = std::process::Command::new("git")
            .args([
                "-C",
                root.to_str().expect("manifest dir"),
                "show",
                &format!("{base}:{path}"),
            ])
            .output()
            .unwrap_or_else(|error| panic!("git show {path} failed: {error}"));
        assert!(
            show.status.success(),
            "git show {path} failed: {}",
            String::from_utf8_lossy(&show.stderr)
        );
        let text = String::from_utf8(show.stdout).unwrap_or_else(|_| panic!("{path}: not UTF-8"));
        let ast = syn::parse_file(&text)
            .unwrap_or_else(|error| panic!("{path}: cannot parse Rust: {error}"));
        let mut includes = IncludeFind {
            path,
            out: Vec::new(),
        };
        syn::visit::visit_file(&mut includes, &ast);
        for (line, target) in includes.out {
            rows.push((path.to_string(), line, "include_str_rs".to_string(), target));
        }
        let mut find = ReaderFind {
            out: Vec::new(),
            in_attr: false,
        };
        syn::visit::visit_file(&mut find, &ast);
        for (line, form, target) in find.out {
            // The include walk above already emits include rows; the
            // reader walk never emits that form.
            rows.push((path.to_string(), line, form.to_string(), target));
        }
    }
    rows.sort();
    for (path, line, form, target) in rows {
        println!("{path}\t{line}\t{form}\t{}", escape_target(&target));
    }
}
