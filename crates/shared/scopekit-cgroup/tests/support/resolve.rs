//! SPDX-License-Identifier: GPL-3.0-or-later
//! SPDX-FileCopyrightText: 2026 Denis Mingulov <denis@mingulov.com>
//!
//! One resolver for every doc layer (CALLERS, MIRRORS, oracle spans, prose
//! mentions). Each doc row names `(file, full item path)`; the resolver
//! parses the file **at the pinned base** with syn, requires the path to
//! match **exactly one** item (zero or several is RED), and hashes the
//! item's exact token stream (literals included, comments/whitespace
//! excluded by construction). No line pins anywhere: lines rot, token
//! streams don't.
//!
//! Canonical token form: `ToTokens::to_token_stream().to_string()`
//! (proc-macro2 `Display`, deterministic for a token stream) hashed with
//! the platform `sha256sum` over stdin. `use` items are never recorded:
//! imports are compiler-found on swap day, so only semantic sites (bodies,
//! signatures, fields, statics) need rows.

#![allow(dead_code)]

use std::collections::{BTreeMap, BTreeSet};
use std::io::Write as _;
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};

/// Pinned base: every row resolves against this tree, never the worktree.
pub const BASE_COMMIT: &str = "656260c35d2369127db323794ef40ffc83156cb7";
/// Short form, for diagnostics only.
pub const BASE_SHORT: &str = "656260c35";

/// Crate manifest dir → workspace root (three levels up).
pub fn workspace_root() -> PathBuf {
    PathBuf::from(env!("CARGO_MANIFEST_DIR"))
        .ancestors()
        .nth(3)
        .expect("crate sits three levels under the repo root")
        .to_path_buf()
}

/// Fail loudly unless the pinned base commit exists locally.
pub fn assert_base_available(root: &Path) -> Result<(), String> {
    let out = Command::new("git")
        .arg("rev-parse")
        .arg(format!("{BASE_COMMIT}^{{commit}}"))
        .current_dir(root)
        .output()
        .map_err(|e| format!("git rev-parse failed: {e}"))?;
    let got = String::from_utf8_lossy(&out.stdout).trim().to_owned();
    if out.status.success() && got == BASE_COMMIT {
        Ok(())
    } else {
        Err(format!(
            "pinned base {BASE_COMMIT} not resolvable (got {got:?}); run inside the lane worktree"
        ))
    }
}

/// File text at the pinned base. A missing path is RED (phantom file).
pub fn base_file_text(root: &Path, file: &str) -> Result<String, String> {
    let out = Command::new("git")
        .arg("show")
        .arg(format!("{BASE_COMMIT}:{file}"))
        .current_dir(root)
        .output()
        .map_err(|e| format!("git show failed: {e}"))?;
    if !out.status.success() {
        return Err(format!(
            "{file}: no such path at base {BASE_SHORT} (phantom file)"
        ));
    }
    String::from_utf8(out.stdout).map_err(|_| format!("{file}: base blob is not UTF-8"))
}

/// True when `path` names a blob or tree at the pinned base.
pub fn base_path_exists(root: &Path, path: &str) -> bool {
    Command::new("git")
        .arg("ls-tree")
        .arg(BASE_COMMIT)
        .arg("--")
        .arg(path)
        .current_dir(root)
        .output()
        .map(|o| o.status.success() && !o.stdout.is_empty())
        .unwrap_or(false)
}

/// Every tracked `.rs` path at base except vendored and lane-crate trees.
/// The lane crate postdates the base, so the exclusion is belt-and-braces.
pub fn base_rs_files(root: &Path) -> Result<Vec<String>, String> {
    let out = Command::new("git")
        .arg("ls-tree")
        .arg("-r")
        .arg("--name-only")
        .arg(BASE_COMMIT)
        .current_dir(root)
        .output()
        .map_err(|e| format!("git ls-tree failed: {e}"))?;
    if !out.status.success() {
        return Err("git ls-tree of base failed".to_owned());
    }
    Ok(String::from_utf8_lossy(&out.stdout)
        .lines()
        .filter(|p| {
            p.ends_with(".rs")
                && !p.starts_with("third-party/")
                && !p.starts_with("crates/shared/scopekit-cgroup/")
        })
        .map(str::to_owned)
        .collect())
}

/// Materialize the whole base tree under `dir` (one archive
/// extraction, no per-file spawns for the reverse walk). Whole-tree so
/// the walk cannot silently miss files outside `src/`/`tests/`/`crates/`.
pub fn extract_base_tree(root: &Path, dir: &Path) -> Result<(), String> {
    let archive = Command::new("git")
        .arg("archive")
        .arg(BASE_COMMIT)
        .current_dir(root)
        .output()
        .map_err(|e| format!("git archive failed: {e}"))?;
    if !archive.status.success() {
        return Err("git archive of base failed".to_owned());
    }
    let mut tar = Command::new("tar")
        .arg("-x")
        .arg("-C")
        .arg(dir)
        .stdin(Stdio::piped())
        .spawn()
        .map_err(|e| format!("tar spawn failed: {e}"))?;
    tar.stdin
        .as_mut()
        .expect("piped stdin")
        .write_all(&archive.stdout)
        .map_err(|e| format!("tar write failed: {e}"))?;
    let status = tar.wait().map_err(|e| format!("tar wait failed: {e}"))?;
    if status.success() {
        Ok(())
    } else {
        Err("tar extraction of base archive failed".to_owned())
    }
}

/// Lowercase hex sha256 of `bytes` via the platform `sha256sum`.
pub fn sha256_hex(bytes: &[u8]) -> Result<String, String> {
    let mut child = Command::new("sha256sum")
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .spawn()
        .map_err(|e| format!("sha256sum spawn failed: {e}"))?;
    child
        .stdin
        .as_mut()
        .expect("piped stdin")
        .write_all(bytes)
        .map_err(|e| format!("sha256sum write failed: {e}"))?;
    let out = child
        .wait_with_output()
        .map_err(|e| format!("sha256sum wait failed: {e}"))?;
    if !out.status.success() {
        return Err("sha256sum failed".to_owned());
    }
    let hex = String::from_utf8_lossy(&out.stdout);
    hex.split_ascii_whitespace()
        .next()
        .map(str::to_owned)
        .ok_or_else(|| "sha256sum printed nothing".to_owned())
}

/// One resolved item: canonical tokens, their hash, the ident tokens in
/// the item's OWN code (nested items attributed separately, `use` lines
/// never), whether the item sits under `#[cfg(test)]` or a `tests`
/// module, and its kind.
#[derive(Clone, Debug)]
pub struct ResolvedItem {
    pub sha256: String,
    pub idents: BTreeSet<String>,
    pub test_context: bool,
    pub kind: String,
}

/// All named items of one parsed file, keyed by full path
/// (`mod::...::Name`, methods as `Type::method`, variants as
/// `Enum::Variant`). A path may legally hold several nodes (e.g. cfg
/// twins); resolution REDs unless exactly one matches.
pub struct ResolvedFile {
    pub items: BTreeMap<String, Vec<ResolvedItem>>,
    pub use_idents: BTreeSet<String>,
}

struct Collector {
    stack: Vec<String>,
    test_stack: Vec<bool>,
    ident_stack: Vec<BTreeSet<String>>,
    items: BTreeMap<String, Vec<ResolvedItem>>,
    use_idents: BTreeSet<String>,
    /// Hash every item's tokens (one `sha256sum` spawn each). The
    /// reverse walk over ~1500 files sets this false: it needs paths
    /// and idents only, and 30k spawns would take twenty minutes.
    hash: bool,
}

/// Rust keywords (strict + reserved, all editions) plus the `_`
/// placeholder: they lex as idents in token streams but never appear
/// as AST ident nodes, so both sides of the attribution tripwire must
/// agree to ignore them. No ported item is named like one.
const RUST_KEYWORDS: &[&str] = &[
    "_", "as", "async", "auto", "await", "become", "box", "break", "catch", "const", "continue",
    "crate", "default", "do", "dyn", "else", "enum", "extern", "false", "final", "fn", "for",
    "gen", "if", "impl", "in", "let", "loop", "macro", "match", "mod", "move", "mut", "override",
    "priv", "pub", "raw", "ref", "return", "safe", "self", "Self", "static", "struct", "super",
    "trait", "true", "try", "type", "typeof", "union", "unsafe", "unsized", "use", "virtual",
    "where", "while", "yield",
];

fn is_significant(name: &str) -> bool {
    !RUST_KEYWORDS.contains(&name)
}

/// Idents in a raw token stream: keywords dropped, lifetime names
/// dropped (an ident right after a `'` punct is `'a`, not a use).
/// Shared by the macro/use scanners and the tripwire full side so all
/// three agree exactly.
fn stream_idents(tokens: &proc_macro2::TokenStream) -> BTreeSet<String> {
    fn walk(tokens: &proc_macro2::TokenStream, out: &mut BTreeSet<String>) {
        let mut after_tick = false;
        for tree in tokens.clone() {
            match tree {
                proc_macro2::TokenTree::Group(group) => {
                    walk(&group.stream(), out);
                    after_tick = false;
                }
                proc_macro2::TokenTree::Ident(id) => {
                    let name = id.to_string();
                    if !after_tick && is_significant(&name) {
                        out.insert(name);
                    }
                    after_tick = false;
                }
                proc_macro2::TokenTree::Punct(punct) => {
                    after_tick = punct.as_char() == '\'';
                }
                proc_macro2::TokenTree::Literal(_) => {
                    after_tick = false;
                }
            }
        }
    }
    let mut out = BTreeSet::new();
    walk(tokens, &mut out);
    out
}

impl Collector {
    fn path(&self) -> String {
        self.stack.join("::")
    }

    fn push(&mut self, seg: String, test: bool) {
        let parent = self.test_stack.last().copied().unwrap_or(false);
        self.stack.push(seg);
        self.test_stack.push(test || parent);
        self.ident_stack.push(BTreeSet::new());
    }

    fn pop(&mut self, tokens: String, kind: &str) {
        let idents = self.ident_stack.pop().expect("balanced ident stack");
        // A parent item's token stream contains its children, so its
        // ident set is the union: merge into the enclosing scope. The
        // tripwire union is unchanged (these idents were already
        // attributed via the child); module rows can now claim what
        // their descendants name, verified against these tokens.
        if let Some(parent) = self.ident_stack.last_mut() {
            parent.extend(idents.iter().cloned());
        }
        let path = self.path();
        let test_context = self.test_stack.pop().expect("balanced test stack");
        self.stack.pop();
        let sha256 = if self.hash {
            sha256_hex(tokens.as_bytes()).expect("sha256sum works")
        } else {
            String::new()
        };
        self.items.entry(path).or_default().push(ResolvedItem {
            sha256,
            idents,
            test_context,
            kind: kind.to_owned(),
        });
    }

    /// True when the attributes carry a positive `test` cfg:
    /// `#[cfg(test)]`, possibly nested in `all(...)`, but never under
    /// `not(...)` and never a mere substring (`feature = "latest"`).
    /// `any(test, ...)` is NOT test context: the item also compiles in
    /// production. Unparseable predicates fail closed to production —
    /// an unmarked test item demands exact rows (loud), while a
    /// mis-marked production item would blanket cover (silent).
    fn has_cfg_test(attrs: &[syn::Attribute]) -> bool {
        attrs.iter().filter(|a| a.path().is_ident("cfg")).any(|a| {
            a.parse_args::<syn::Meta>()
                .is_ok_and(|meta| Self::cfg_positive_test(&meta, true))
        })
    }

    fn cfg_positive_test(meta: &syn::Meta, polarity: bool) -> bool {
        match meta {
            syn::Meta::Path(path) => polarity && path.is_ident("test"),
            syn::Meta::NameValue(_) => false,
            syn::Meta::List(list) => {
                if list.path.is_ident("not") {
                    list.parse_args::<syn::Meta>()
                        .is_ok_and(|inner| Self::cfg_positive_test(&inner, !polarity))
                } else if list.path.is_ident("all") {
                    list.parse_args_with(
                        syn::punctuated::Punctuated::<syn::Meta, syn::Token![,]>::parse_terminated,
                    )
                    .is_ok_and(|items| {
                        items
                            .iter()
                            .any(|item| Self::cfg_positive_test(item, polarity))
                    })
                } else if list.path.is_ident("any") {
                    list.parse_args_with(
                        syn::punctuated::Punctuated::<syn::Meta, syn::Token![,]>::parse_terminated,
                    )
                    .is_ok_and(|items| {
                        !items.is_empty()
                            && items
                                .iter()
                                .all(|item| Self::cfg_positive_test(item, polarity))
                    })
                } else {
                    false
                }
            }
        }
    }

    fn record_ident(&mut self, name: &str) {
        // AST idents are never keywords except `self`/`Self`/`crate`/
        // `super` in paths; drop those too so attributed sets match the
        // token-scan side exactly.
        if !is_significant(name) {
            return;
        }
        if let Some(top) = self.ident_stack.last_mut() {
            top.insert(name.to_owned());
        }
    }

    fn idents_in(tokens: &proc_macro2::TokenStream) -> BTreeSet<String> {
        stream_idents(tokens)
    }

    fn scan_tokens(&mut self, tokens: &proc_macro2::TokenStream) {
        for ident in Self::idents_in(tokens) {
            self.record_ident(&ident);
        }
    }

    /// Record idents into the innermost scope, or into the use set
    /// when no scope is open (top-level macro invocations: their
    /// names and arguments are meta-level, compiler-expanded like
    /// imports — never silent, never demanding rows).
    fn record_all_or_use(&mut self, idents: BTreeSet<String>) {
        if self.ident_stack.is_empty() {
            self.use_idents.extend(idents);
        } else if let Some(top) = self.ident_stack.last_mut() {
            top.extend(idents);
        }
    }
}

use quote::ToTokens as _;
use syn::visit::Visit as _;

impl<'ast> syn::visit::Visit<'ast> for Collector {
    fn visit_ident(&mut self, node: &'ast proc_macro2::Ident) {
        self.record_ident(&node.to_string());
    }

    fn visit_lifetime(&mut self, _node: &'ast syn::Lifetime) {
        // Lifetimes are never ported names; the token-scan side drops
        // them too, so both sides agree exactly.
    }

    fn visit_item_use(&mut self, node: &'ast syn::ItemUse) {
        // Imports are compiler-found on swap day: kept in a separate
        // set (for the attribution tripwire only), so a bare `use`
        // can neither satisfy nor demand a row. Attributes scanned
        // explicitly (their presence in the token stream is not
        // relied upon).
        let found = Self::idents_in(&node.to_token_stream());
        self.use_idents.extend(found);
        for attr in &node.attrs {
            let found = Self::idents_in(&attr.to_token_stream());
            self.use_idents.extend(found);
        }
    }

    fn visit_item_foreign_mod(&mut self, node: &'ast syn::ItemForeignMod) {
        // FFI signatures are compiler-resolved imports, same as `use`:
        // attributed to the use set (syn's default traversal covers
        // foreign signatures only partially, so take the whole blob).
        let found = Self::idents_in(&node.to_token_stream());
        self.use_idents.extend(found);
    }

    fn visit_attribute(&mut self, node: &'ast syn::Attribute) {
        // Attribute arguments (derive lists, cfg predicates, lint
        // paths) are invisible to the default traversal: scan the
        // whole attribute so nothing silently escapes attribution.
        // Attribute names can never collide with ported items.
        self.scan_tokens(&node.to_token_stream());
        syn::visit::visit_attribute(self, node);
    }

    fn visit_item(&mut self, node: &'ast syn::Item) {
        // Unparsed chunks attribute to the enclosing scope rather than
        // vanishing: no silent omission hole.
        if let syn::Item::Verbatim(tokens) = node {
            self.scan_tokens(tokens);
            return;
        }
        syn::visit::visit_item(self, node);
    }

    fn visit_macro(&mut self, node: &'ast syn::Macro) {
        // Opaque token blob: scan idents manually, attribute to the
        // innermost enclosing real item (or the use set at top level).
        let mut found = Self::idents_in(&node.tokens);
        found.extend(Self::idents_in(&node.path.to_token_stream()));
        self.record_all_or_use(found);
    }

    fn visit_item_fn(&mut self, node: &'ast syn::ItemFn) {
        let test = Self::has_cfg_test(&node.attrs);
        self.push(node.sig.ident.to_string(), test);
        syn::visit::visit_item_fn(self, node);
        let tokens = node.to_token_stream().to_string();
        self.pop(tokens, "fn");
    }

    fn visit_item_struct(&mut self, node: &'ast syn::ItemStruct) {
        let test = Self::has_cfg_test(&node.attrs);
        self.push(node.ident.to_string(), test);
        syn::visit::visit_item_struct(self, node);
        let tokens = node.to_token_stream().to_string();
        self.pop(tokens, "struct");
    }

    fn visit_item_enum(&mut self, node: &'ast syn::ItemEnum) {
        let test = Self::has_cfg_test(&node.attrs);
        self.push(node.ident.to_string(), test);
        syn::visit::visit_item_enum(self, node);
        let tokens = node.to_token_stream().to_string();
        self.pop(tokens, "enum");
    }

    fn visit_variant(&mut self, node: &'ast syn::Variant) {
        self.push(node.ident.to_string(), false);
        syn::visit::visit_variant(self, node);
        let tokens = node.to_token_stream().to_string();
        self.pop(tokens, "variant");
    }

    fn visit_item_union(&mut self, node: &'ast syn::ItemUnion) {
        let test = Self::has_cfg_test(&node.attrs);
        self.push(node.ident.to_string(), test);
        syn::visit::visit_item_union(self, node);
        let tokens = node.to_token_stream().to_string();
        self.pop(tokens, "union");
    }

    fn visit_item_trait(&mut self, node: &'ast syn::ItemTrait) {
        let test = Self::has_cfg_test(&node.attrs);
        self.push(node.ident.to_string(), test);
        syn::visit::visit_item_trait(self, node);
        let tokens = node.to_token_stream().to_string();
        self.pop(tokens, "trait");
    }

    fn visit_trait_item_fn(&mut self, node: &'ast syn::TraitItemFn) {
        self.push(node.sig.ident.to_string(), false);
        syn::visit::visit_trait_item_fn(self, node);
        let tokens = node.to_token_stream().to_string();
        self.pop(tokens, "trait-fn");
    }

    fn visit_trait_item_const(&mut self, node: &'ast syn::TraitItemConst) {
        self.push(node.ident.to_string(), false);
        syn::visit::visit_trait_item_const(self, node);
        let tokens = node.to_token_stream().to_string();
        self.pop(tokens, "trait-const");
    }

    fn visit_trait_item_type(&mut self, node: &'ast syn::TraitItemType) {
        self.push(node.ident.to_string(), false);
        syn::visit::visit_trait_item_type(self, node);
        let tokens = node.to_token_stream().to_string();
        self.pop(tokens, "trait-type");
    }

    fn visit_item_impl(&mut self, node: &'ast syn::ItemImpl) {
        // Methods record as `Type::method` (one pushed segment, so the
        // joined path stays flat). Header idents (trait path, bounds)
        // attribute to `Type::impl` when the self type is a plain local
        // path; anything else is recorded verbatim for loud review.
        let this = match node.self_ty.as_ref() {
            syn::Type::Path(path) if path.qself.is_none() => path
                .path
                .segments
                .last()
                .map(|s| s.ident.to_string())
                .unwrap_or_default(),
            _ => String::new(),
        };
        let header = if this.is_empty() {
            "<impl>".to_owned()
        } else {
            format!("{this}::impl")
        };
        self.push(header, false);
        // NOTE: `self.visit_attribute` (dynamic dispatch to the
        // override below), never the free function (static default
        // traversal, which cannot see attribute arguments).
        for attr in &node.attrs {
            self.visit_attribute(attr);
        }
        syn::visit::visit_type(self, &node.self_ty);
        if let Some((_, trait_path, _)) = &node.trait_ {
            syn::visit::visit_path(self, trait_path);
        }
        syn::visit::visit_generics(self, &node.generics);
        if let Some(clause) = &node.generics.where_clause {
            syn::visit::visit_where_clause(self, clause);
        }
        let tokens = node.to_token_stream().to_string();
        self.pop(tokens, "impl");
        for item in &node.items {
            match item {
                syn::ImplItem::Fn(method) => {
                    let seg = if this.is_empty() {
                        method.sig.ident.to_string()
                    } else {
                        format!("{this}::{}", method.sig.ident)
                    };
                    let test = Self::has_cfg_test(&method.attrs);
                    self.push(seg, test);
                    syn::visit::visit_impl_item_fn(self, method);
                    let tokens = method.to_token_stream().to_string();
                    self.pop(tokens, "method");
                }
                syn::ImplItem::Const(assoc) => {
                    let seg = if this.is_empty() {
                        assoc.ident.to_string()
                    } else {
                        format!("{this}::{}", assoc.ident)
                    };
                    self.push(seg, false);
                    syn::visit::visit_impl_item_const(self, assoc);
                    let tokens = assoc.to_token_stream().to_string();
                    self.pop(tokens, "assoc-const");
                }
                syn::ImplItem::Type(assoc) => {
                    let seg = if this.is_empty() {
                        assoc.ident.to_string()
                    } else {
                        format!("{this}::{}", assoc.ident)
                    };
                    self.push(seg, false);
                    syn::visit::visit_impl_item_type(self, assoc);
                    let tokens = assoc.to_token_stream().to_string();
                    self.pop(tokens, "assoc-type");
                }
                _ => {}
            }
        }
    }

    fn visit_item_mod(&mut self, node: &'ast syn::ItemMod) {
        let test = Self::has_cfg_test(&node.attrs) || node.ident == "tests";
        self.push(node.ident.to_string(), test);
        self.record_ident(&node.ident.to_string());
        // Dynamic dispatch: the free function would miss arguments.
        for attr in &node.attrs {
            self.visit_attribute(attr);
        }
        if let Some((_, content)) = &node.content {
            for item in content {
                syn::visit::visit_item(self, item);
            }
        }
        let tokens = node.to_token_stream().to_string();
        self.pop(tokens, "mod");
    }

    fn visit_item_const(&mut self, node: &'ast syn::ItemConst) {
        let test = Self::has_cfg_test(&node.attrs);
        self.push(node.ident.to_string(), test);
        syn::visit::visit_item_const(self, node);
        let tokens = node.to_token_stream().to_string();
        self.pop(tokens, "const");
    }

    fn visit_item_static(&mut self, node: &'ast syn::ItemStatic) {
        let test = Self::has_cfg_test(&node.attrs);
        self.push(node.ident.to_string(), test);
        syn::visit::visit_item_static(self, node);
        let tokens = node.to_token_stream().to_string();
        self.pop(tokens, "static");
    }

    fn visit_item_type(&mut self, node: &'ast syn::ItemType) {
        let test = Self::has_cfg_test(&node.attrs);
        self.push(node.ident.to_string(), test);
        syn::visit::visit_item_type(self, node);
        let tokens = node.to_token_stream().to_string();
        self.pop(tokens, "type");
    }

    fn visit_item_macro(&mut self, node: &'ast syn::ItemMacro) {
        // Unnamed invocations (`bitflags!`, `vec!`, `thread_local!` in
        // item position) expand in place: their token idents belong to
        // the enclosing scope, or to the use set at top level. Named
        // `macro_rules!` definitions record separately.
        let path_idents = Self::idents_in(&node.mac.path.to_token_stream());
        if let Some(ident) = &node.ident {
            self.record_all_or_use(path_idents);
            let test = Self::has_cfg_test(&node.attrs);
            self.push(ident.to_string(), test);
            for attr in &node.attrs {
                self.visit_attribute(attr);
            }
            self.record_ident(&ident.to_string());
            self.scan_tokens(&node.mac.tokens);
            let tokens = node.to_token_stream().to_string();
            self.pop(tokens, "macro_rules");
        } else {
            let mut found = Self::idents_in(&node.mac.tokens);
            found.extend(path_idents);
            for attr in &node.attrs {
                found.extend(Self::idents_in(&attr.to_token_stream()));
            }
            self.record_all_or_use(found);
        }
    }
}

/// Parse one file and index every named item by full path.
pub fn resolve_file(text: &str) -> Result<ResolvedFile, String> {
    resolve_file_inner(text, true)
}

/// Parse one file without hashing items (reverse walk: paths, idents,
/// kinds and test-context only; shas come back empty).
pub fn resolve_file_fast(text: &str) -> Result<ResolvedFile, String> {
    resolve_file_inner(text, false)
}

fn resolve_file_inner(text: &str, hash: bool) -> Result<ResolvedFile, String> {
    let file: syn::File = syn::parse_file(text).map_err(|e| format!("syn parse failed: {e}"))?;
    let mut collector = Collector {
        stack: Vec::new(),
        test_stack: Vec::new(),
        ident_stack: Vec::new(),
        items: BTreeMap::new(),
        use_idents: BTreeSet::new(),
        hash,
    };
    collector.visit_file(&file);
    Ok(ResolvedFile {
        items: collector.items,
        use_idents: collector.use_idents,
    })
}

/// Every ident token in a file's top-level items (the tripwire's full
/// side: file-level inner attributes excluded — they can only name
/// lints, never ported items).
pub fn item_token_idents(text: &str) -> Result<BTreeSet<String>, String> {
    let file: syn::File = syn::parse_file(text).map_err(|e| format!("syn parse failed: {e}"))?;
    let mut out = BTreeSet::new();
    for item in &file.items {
        out.extend(stream_idents(&item.to_token_stream()));
    }
    Ok(out)
}

/// Parse a trailing `impl[N]` selector: (`Type::impl`, N).
fn split_ordinal(path: &str) -> Option<(&str, usize)> {
    // Trailing `[N]` on any path: Nth same-path item in file order.
    // Twin methods (`From<X>` + `From<Y>` both define `Type::from`)
    // and twin cfg items resolve only this way; the sha pins which.
    let (head, bracket) = path.rsplit_once('[')?;
    let index = bracket.strip_suffix(']')?;
    if head.is_empty() || index.is_empty() || !index.bytes().all(|b| b.is_ascii_digit()) {
        return None;
    }
    index.parse::<usize>().ok().map(|n| (head, n))
}

/// Resolve `path` (`a::b::Name`, methods as `Type::method`, variants as
/// `Enum::Variant`, impl blocks as `Type::impl` when unique, trailing
/// `[N]` selects the Nth same-path item in file order for any twin
/// (multi-impl types, twin methods, twin cfgs), trailing `()`
/// restricts to fns/methods) against one parsed file. Exactly one
/// match or an explicit RED.
pub fn resolve_path<'f>(file: &'f ResolvedFile, path: &str) -> Result<&'f ResolvedItem, String> {
    fn is_fn(kind: &str) -> bool {
        kind == "fn" || kind == "method" || kind == "trait-fn"
    }
    let (bare, fn_only) = path
        .strip_suffix("()")
        .map_or((path, false), |rest| (rest, true));
    if fn_only {
        let kept: Vec<&ResolvedItem> = file
            .items
            .get(bare)
            .map(|found| found.iter().filter(|m| is_fn(&m.kind)).collect())
            .unwrap_or_default();
        return match kept.len() {
            0 => Err(format!("{path}: no fn/method match (zero matches)")),
            1 => Ok(kept[0]),
            n => Err(format!("{path}: {n} matches, ambiguous")),
        };
    }
    if let Some((head, nth)) = split_ordinal(bare) {
        let found = file.items.get(head);
        let count = found.map_or(0, Vec::len);
        return found
            .and_then(|items| items.get(nth))
            .ok_or_else(|| format!("{path}: item {nth} of {count} (out of range)"));
    }
    let kept: Vec<&ResolvedItem> = file
        .items
        .get(bare)
        .map(|found| found.iter().collect())
        .unwrap_or_default();
    match kept.len() {
        0 => Err(format!("{path}: no such item (zero matches)")),
        1 => Ok(kept[0]),
        n => Err(format!("{path}: {n} matches, ambiguous")),
    }
}

/// Names of top-level items visible outside the file (any
/// `pub` form; inherited/private excluded). The reverse walk searches
/// public ported names only: a private helper cannot be named from
/// another file, so any cross-file hit on a private name is a
/// coincidental same-named item by construction.
pub fn top_level_public(text: &str) -> Result<BTreeSet<String>, String> {
    let file: syn::File = syn::parse_file(text).map_err(|e| format!("syn parse failed: {e}"))?;
    let mut out = BTreeSet::new();
    for item in &file.items {
        let (vis, name) = match item {
            syn::Item::Fn(item) => (&item.vis, Some(item.sig.ident.to_string())),
            syn::Item::Struct(item) => (&item.vis, Some(item.ident.to_string())),
            syn::Item::Enum(item) => (&item.vis, Some(item.ident.to_string())),
            syn::Item::Union(item) => (&item.vis, Some(item.ident.to_string())),
            syn::Item::Trait(item) => (&item.vis, Some(item.ident.to_string())),
            syn::Item::Const(item) => (&item.vis, Some(item.ident.to_string())),
            syn::Item::Static(item) => (&item.vis, Some(item.ident.to_string())),
            syn::Item::Type(item) => (&item.vis, Some(item.ident.to_string())),
            syn::Item::Mod(item) => (&item.vis, Some(item.ident.to_string())),
            _ => continue,
        };
        if !matches!(vis, syn::Visibility::Inherited)
            && let Some(name) = name
        {
            out.insert(name);
        }
    }
    Ok(out)
}

/// True when `ancestor` is a strict `::`-segment prefix of `path`.
pub fn is_strict_ancestor(ancestor: &str, path: &str) -> bool {
    path.len() > ancestor.len()
        && path.starts_with(ancestor)
        && path.as_bytes()[ancestor.len()] == b':'
        && path.as_bytes().get(ancestor.len() + 1) == Some(&b':')
}
