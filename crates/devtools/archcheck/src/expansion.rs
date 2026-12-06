// SPDX-License-Identifier: GPL-3.0-or-later
// SPDX-FileCopyrightText: 2026 Denis Mingulov <denis@mingulov.com>
//! Macro-expansion bindings for the api scope sweep.
//!
//! [`ExpansionMap`] maps each item-position macro call of a home
//! module's files to what its rust-analyzer expansion contributes:
//! `use` items per scope (explicit leaf names with their full paths
//! and glob paths, each with whether the generated item is plain
//! `pub`) and `thread_local!` statics (whose fixed grammar
//! attributes without expansion). The scope sweep consults the map
//! so macro-generated imports resolve exactly as the compiler does.
//!
//! Expansion is recursive and scoped: nested macro calls expand
//! under a depth bound that fails closed past it (rustc hits its own
//! recursion limit there too), and generated inline modules collect
//! under their generated scope. `include!` calls inside expansions
//! refuse outright: their fragments have no textual home, so their
//! uses would attribute nowhere. Only function-like calls
//! (`ast::MacroCall`) expand here; attribute and derive macros
//! generate impls, never module-scope imports in practice. Calls
//! inside bodies, traits, impls and `extern` blocks cannot yield
//! module-scope uses and are never descended into. A call whose own
//! `cfg` is inactive contributes nothing; a call whose `cfg` cannot
//! be proved refuses the whole listing. Expansions rust-analyzer
//! cannot produce are skipped here: the diagnostic pass
//! ([`RaInventory::refuse_unresolved_macros`]) already refused the
//! provable shapes, and scope entries without any binding refuse as
//! unattributed imports downstream.

use std::collections::{HashMap, HashSet};
use std::path::{Path, PathBuf};

use ra_ap_hir::{Crate, Semantics, db::HirDatabase};
use ra_ap_ide_db::RootDatabase;
use ra_ap_span::Edition;
use ra_ap_syntax::{
    AstNode, SyntaxNode,
    ast::{self, HasAttrs, HasName, HasVisibility as SyntaxVisibility},
};
use syn::parse::Parser as _;

use crate::ra_cfg::{item_cfg_active, validate_file_cfg};
use crate::ra_tree::RaInventory;
use crate::{ArchError, RefusalKind, normalize_ws, unescape_raw};

/// Maximum nested-macro depth below a file-level call. Past it the
/// listing refuses: either a cyclic macro (rustc errors at its own
/// recursion limit) or input too deep to prove.
const MAX_EXPANSION_DEPTH: u32 = 64;

/// One macro-generated `use` item: its bindings, its own visibility,
/// and the generating call site (refusal anchor).
#[derive(Debug, Clone)]
pub(crate) struct ExpansionUse {
    /// Explicit leaf names: unescaped, `self` resolved to the bound
    /// name, `as _` dropped (it binds nothing).
    pub(crate) leaves: Vec<String>,
    /// Full path per leaf (parallel to `leaves`): unescaped
    /// segments, `$crate` mapped to `crate` exactly when the
    /// generating macro lives in the analyzed crate.
    pub(crate) leaf_paths: Vec<Vec<String>>,
    /// Glob paths (unescaped segments before the `*`).
    pub(crate) globs: Vec<Vec<String>>,
    /// True when the generated item is plain `pub` (`pub(crate)` and
    /// friends are not public API).
    pub(crate) public: bool,
    /// Normalized generating-call text (fallback signature when the
    /// resolved target has no item text of its own).
    pub(crate) call: String,
    /// Display file of the generating call.
    pub(crate) file: String,
    /// 1-based line of the generating call.
    pub(crate) line: usize,
}

/// One `thread_local!` static generated inside an expansion: its
/// scope, name, publicity and call site. File-level calls attribute
/// directly in the textual pass; expansion calls record here because
/// the sweep owns their scopes.
#[derive(Debug, Clone)]
pub(crate) struct ExpansionStatic {
    /// Unescaped scope path from the crate root.
    pub(crate) scope: Vec<String>,
    /// Unescaped static name.
    pub(crate) name: String,
    /// True for unrestricted `pub`.
    pub(crate) public: bool,
    /// Normalized entry text (the signature).
    pub(crate) signature: String,
    /// Display file of the generating call.
    pub(crate) file: String,
    /// 1-based line of the generating call.
    pub(crate) line: usize,
}

/// Everything macro expansions contribute to one home module.
#[derive(Debug, Default)]
pub(crate) struct ExpansionMap {
    /// Uses per scope (unescaped path segments from the crate root).
    pub(crate) uses: HashMap<Vec<String>, Vec<ExpansionUse>>,
    /// `thread_local!` statics (emission filters by scope).
    pub(crate) statics: Vec<ExpansionStatic>,
}

/// The analyzed crate plus the display mapping: `$crate` in an
/// expansion resolves to the defining crate's root only when that
/// crate is the analyzed one.
pub(crate) struct ExpansionInput<'a> {
    pub(crate) inventory: &'a RaInventory,
    pub(crate) krate: Crate,
    pub(crate) edition: Edition,
    pub(crate) display: &'a dyn Fn(&Path) -> PathBuf,
    /// Live module scopes (unescaped paths): generated scopes must
    /// exist here or the expansion is unprovable.
    pub(crate) modules: &'a HashSet<Vec<String>>,
}

/// Collect macro-generated bindings for one home module: expand
/// every item-position macro call of its files (main file and
/// `include!` fragments alike), recursively through nested calls and
/// generated modules, and record each expansion's `use` items,
/// `thread_local!` statics and `include!` literals per scope
/// (unescaped path segments from the crate root). A call whose own
/// `cfg` is inactive contributes nothing; a call whose `cfg` cannot
/// be proved refuses the whole listing.
pub(crate) fn collect_expansion_uses(
    input: &ExpansionInput<'_>,
    home: &[String],
    files: &[&PathBuf],
) -> Result<ExpansionMap, ArchError> {
    let root_db = input.inventory.root_db();
    let semantics = Semantics::new(root_db);
    let db: &dyn HirDatabase = root_db;
    let mut out = ExpansionMap::default();
    for file in files {
        let Some(id) = input.inventory.file_id(file) else {
            continue;
        };
        let editioned = ra_ap_base_db::EditionedFileId::new(root_db, id, input.edition);
        let parsed = semantics.parse(editioned);
        let mut walker = Walker {
            semantics: &semantics,
            db,
            root_db,
            krate: input.krate,
            cfg: input.inventory.cfg_options(),
            modules: input.modules,
            home: home
                .iter()
                .map(|segment| unescape_raw(segment).to_owned())
                .collect(),
            display_file: (input.display)(file).display().to_string(),
            file_text: parsed.syntax().text().to_string(),
            out: &mut out,
            stack: Vec::new(),
        };
        walker.walk_children(parsed.syntax())?;
    }
    Ok(out)
}

struct Walker<'a, 'db> {
    semantics: &'a Semantics<'db, RootDatabase>,
    db: &'db dyn HirDatabase,
    root_db: &'a RootDatabase,
    krate: Crate,
    cfg: &'a ra_ap_cfg::CfgOptions,
    modules: &'a HashSet<Vec<String>>,
    home: Vec<String>,
    display_file: String,
    file_text: String,
    out: &'a mut ExpansionMap,
    stack: Vec<String>,
}

impl Walker<'_, '_> {
    /// Descend item positions only: live inline modules extend the
    /// scope stack, macro calls expand. Bodies, traits, impls,
    /// statics and `extern` blocks are never entered: a call inside
    /// them cannot contribute a module-scope `use`. A cfg-dead
    /// module contributes nothing; an unprovable one refuses.
    fn walk_children(&mut self, node: &SyntaxNode) -> Result<(), ArchError> {
        for child in node.children() {
            // `mod foo;` has no body: nothing inside.
            if let Some(module) = ast::Module::cast(child.clone())
                && let Some(list) = module.item_list()
            {
                let name = module
                    .name()
                    .map(|name| unescape_raw(name.text()).to_owned())
                    .unwrap_or_default();
                let line = self.node_line(&child);
                let attrs = self.reparse_attrs(module.attrs(), line, false)?;
                match item_cfg_active(&attrs, self.cfg) {
                    Some(true) => {}
                    Some(false) => continue,
                    None => return Err(self.invalid_cfg(line)),
                }
                self.stack.push(name);
                self.walk_children(list.syntax())?;
                self.stack.pop();
            } else if let Some(call) = ast::MacroCall::cast(child.clone()) {
                self.process_call(&call)?;
            }
        }
        Ok(())
    }

    /// Expand one item-position call and record its fragment under
    /// the current scope, recursing into nested calls. Returns the
    /// call's 1-based line with the refusal when its `cfg` cannot be
    /// proved. `include!` calls (any spelling) are skipped: their
    /// fragments attribute textually through the homed files, and
    /// recording them here too would double every binding.
    fn process_call(&mut self, call: &ast::MacroCall) -> Result<(), ArchError> {
        let line = self.call_line(call);
        let attrs = self.call_attrs(call, line)?;
        match item_cfg_active(&attrs, self.cfg) {
            Some(true) => {}
            Some(false) => return Ok(()),
            None => return Err(self.invalid_cfg(line)),
        }
        if self
            .semantics
            .to_def(call)
            .is_some_and(|id| id.loc(self.root_db).def.is_include())
        {
            return Ok(());
        }
        let Some(expanded) = self.semantics.expand_macro_call(call) else {
            return Ok(());
        };
        // `$crate` resolves against the macro's defining crate; only
        // the analyzed crate's own macros map it to `crate`.
        let dollar_crate = self
            .semantics
            .resolve_macro_call(call)
            .map(|def| def.module(self.db))
            .is_some_and(|module| module.krate(self.db) == self.krate);
        let mut scope = self.home.clone();
        scope.extend(self.stack.iter().cloned());
        let call_text = normalize_ws(&crate::spaced_text(call.syntax()));
        self.process_fragment(&expanded.value, &mut scope, dollar_crate, line, 0, &call_text)?;
        Ok(())
    }

    /// Record one expansion fragment: its `use` items under `scope`,
    /// its `thread_local!` statics, nested calls (recursed) and
    /// generated inline modules (descended with their generated
    /// scope). `call_line` anchors refusals at the top-level call.
    /// The fragment's own `cfg`s must validate (rustc checks expanded
    /// cfgs); inner attributes at fragment top level refuse (rustc
    /// forbids them in expansions).
    fn process_fragment(
        &mut self,
        fragment: &SyntaxNode,
        scope: &mut Vec<String>,
        dollar_crate: bool,
        call_line: usize,
        depth: u32,
        call_text: &str,
    ) -> Result<(), ArchError> {
        self.validate_fragment(fragment, call_line)?;
        for child in fragment.children() {
            if let Some(item) = ast::Use::cast(child.clone()) {
                self.record_use(&item, scope, dollar_crate, call_line, call_text)?;
            } else if let Some(module) = ast::Module::cast(child.clone()) {
                self.process_generated_module(
                    &module,
                    scope,
                    dollar_crate,
                    call_line,
                    depth,
                    call_text,
                )?;
            } else if let Some(nested) = ast::MacroCall::cast(child.clone()) {
                self.process_nested(&nested, scope, call_line, depth)?;
            } else if ast::ExternCrate::cast(child.clone()).is_some() {
                // No attribution exists for macro-generated extern
                // crates (unobserved); refuse rather than omit.
                return Err(self.unresolved_macro(call_line));
            } else if let Some(trait_item) = ast::Trait::cast(child.clone())
                && trait_item.assoc_item_list().is_none()
            {
                // A trait alias in an expansion (nightly-only
                // syntax, unobserved); refuse rather than omit.
                return Err(self.unresolved_macro(call_line));
            } else if let Some(rules) = ast::MacroRules::cast(child.clone())
                && rules
                    .attrs()
                    .any(|attr| attr.syntax().text().to_string().contains("macro_export"))
            {
                // A `#[macro_export]` macro defined in an expansion
                // would land at the crate root with no textual site;
                // refuse rather than omit.
                return Err(self.unresolved_macro(call_line));
            }
        }
        Ok(())
    }

    /// Validate an expansion fragment's configuration: inner
    /// attributes at fragment top level are a rustc error wherever
    /// they appear, and every live expanded `cfg` must prove. The
    /// fragment renders space-separated (expansion text carries no
    /// inter-token whitespace) with macro variables sanitized (`$`
    /// forms are not `syn`); either step failing refuses, since the
    /// configuration would be guessed.
    fn validate_fragment(&self, fragment: &SyntaxNode, call_line: usize) -> Result<(), ArchError> {
        let text = crate::spaced_text(fragment);
        let Some(sanitized) = sanitize_dollars(&text) else {
            return Err(self.unresolved_macro(call_line));
        };
        let Ok(parsed) = syn::parse_file(&sanitized) else {
            return Err(self.unresolved_macro(call_line));
        };
        if !parsed.attrs.is_empty() {
            return Err(self.unresolved_macro(call_line));
        }
        validate_file_cfg(&parsed, self.cfg)
            .map_err(|_| self.invalid_cfg(call_line))
    }

    /// Record one generated `use` item under `scope`. A cfg-dead use
    /// contributes nothing; an unprovable one refuses.
    fn record_use(
        &mut self,
        item: &ast::Use,
        scope: &[String],
        dollar_crate: bool,
        call_line: usize,
        call_text: &str,
    ) -> Result<(), ArchError> {
        let attrs = self.reparse_attrs(item.attrs(), call_line, true)?;
        match item_cfg_active(&attrs, self.cfg) {
            Some(true) => {}
            Some(false) => return Ok(()),
            None => return Err(self.invalid_cfg(call_line)),
        }
        let public = item
            .visibility()
            .is_some_and(|visible| visible.visibility_inner().is_none());
        let (leaves, leaf_paths, globs) = use_bindings(item, dollar_crate);
        if leaves.is_empty() && globs.is_empty() {
            return Ok(());
        }
        self.out
            .uses
            .entry(scope.to_vec())
            .or_default()
            .push(ExpansionUse {
                leaves,
                leaf_paths,
                globs,
                public,
                call: call_text.to_owned(),
                file: self.display_file.clone(),
                line: call_line,
            });
        Ok(())
    }

    /// Descend a generated inline module under its generated scope. A
    /// cfg-dead module contributes nothing; an unprovable one
    /// refuses; a scope rust-analyzer never built is unprovable (its
    /// bindings would attribute nowhere). The `$crate` mapping is
    /// the outer call's (the module is its text).
    fn process_generated_module(
        &mut self,
        module: &ast::Module,
        scope: &mut Vec<String>,
        dollar_crate: bool,
        call_line: usize,
        depth: u32,
        call_text: &str,
    ) -> Result<(), ArchError> {
        let Some(list) = module.item_list() else {
            return Ok(());
        };
        let name = module
            .name()
            .map(|name| unescape_raw(name.text()).to_owned())
            .unwrap_or_default();
        let attrs = self.reparse_attrs(module.attrs(), call_line, true)?;
        match item_cfg_active(&attrs, self.cfg) {
            Some(true) => {}
            Some(false) => return Ok(()),
            None => return Err(self.invalid_cfg(call_line)),
        }
        scope.push(name);
        if !self.modules.contains(scope.as_slice()) {
            return Err(self.unresolved_macro(call_line));
        }
        for child in list.syntax().children() {
            if let Some(item) = ast::Use::cast(child.clone()) {
                self.record_use(&item, scope, dollar_crate, call_line, call_text)?;
            } else if let Some(module) = ast::Module::cast(child.clone()) {
                self.process_generated_module(
                    &module,
                    scope,
                    dollar_crate,
                    call_line,
                    depth,
                    call_text,
                )?;
            } else if let Some(nested) = ast::MacroCall::cast(child.clone()) {
                self.process_nested(&nested, scope, call_line, depth)?;
            }
        }
        scope.pop();
        Ok(())
    }

    /// Expand one nested call inside an expansion fragment, with its
    /// own `$crate` mapping and a deeper count. `include!` calls
    /// refuse outright: their fragments have no textual home (file
    /// fragments attribute through their includers, but expansions
    /// are not files), so their uses would attribute nowhere.
    /// `thread_local!` attributes directly (fixed grammar); anything
    /// else unresolvable is skipped here (the diagnostic pass
    /// refused the provable shapes, and scope entries without any
    /// binding refuse as unattributed imports downstream).
    fn process_nested(
        &mut self,
        nested: &ast::MacroCall,
        scope: &mut Vec<String>,
        call_line: usize,
        depth: u32,
    ) -> Result<(), ArchError> {
        let attrs = self.reparse_attrs(nested.attrs(), call_line, true)?;
        match item_cfg_active(&attrs, self.cfg) {
            Some(true) => {}
            Some(false) => return Ok(()),
            None => return Err(self.invalid_cfg(call_line)),
        }
        if self
            .semantics
            .to_def(nested)
            .is_some_and(|id| id.loc(self.root_db).def.is_include())
        {
            return Err(self.unresolved_macro(call_line));
        }
        let depth = depth + 1;
        if depth > MAX_EXPANSION_DEPTH {
            return Err(self.unresolved_macro(call_line));
        }
        let Some(expanded) = self.semantics.expand_macro_call(nested) else {
            if is_thread_local_call(nested) {
                return self.record_thread_local(nested, scope, call_line);
            }
            return Ok(());
        };
        let dollar_crate = self
            .semantics
            .resolve_macro_call(nested)
            .map(|def| def.module(self.db))
            .is_some_and(|module| module.krate(self.db) == self.krate);
        let call_text = normalize_ws(&crate::spaced_text(nested.syntax()));
        self.process_fragment(&expanded.value, scope, dollar_crate, call_line, depth, &call_text)
    }

    /// Record `thread_local!` statics at their generated scope. An
    /// entry whose own `cfg` is dead contributes nothing; an
    /// unprovable entry refuses, as does a call whose entries do
    /// not parse (the grammar is fixed: anything else is a custom
    /// macro sharing the name that rust-analyzer could not expand,
    /// hence unprovable).
    fn record_thread_local(
        &mut self,
        nested: &ast::MacroCall,
        scope: &[String],
        call_line: usize,
    ) -> Result<(), ArchError> {
        let tokens = crate::spaced_text(nested.syntax());
        let entries =
            parse_thread_local_entries(&tokens).ok_or_else(|| self.unresolved_macro(call_line))?;
        for entry in entries {
            match item_cfg_active(&entry.attrs, self.cfg) {
                Some(true) => {}
                Some(false) => continue,
                None => return Err(self.invalid_cfg(call_line)),
            }
            self.out.statics.push(ExpansionStatic {
                scope: scope.to_vec(),
                name: entry.name,
                public: entry.public,
                signature: entry.signature,
                file: self.display_file.clone(),
                line: call_line,
            });
        }
        Ok(())
    }

    /// The call's own attributes re-parsed as `syn`: rust-analyzer
    /// syntax carries no `syn` spans, so refusals anchor at the call
    /// line (`line`), never at a re-parsed span. Unparseable text
    /// refuses: cfg state that cannot be read cannot be proved.
    fn call_attrs(
        &self,
        call: &ast::MacroCall,
        line: usize,
    ) -> Result<Vec<syn::Attribute>, ArchError> {
        self.reparse_attrs(call.attrs(), line, false)
    }

    /// Re-parse rust-analyzer attributes as `syn`, anchoring
    /// failures at `line`. Attributes render space-separated:
    /// expansion text carries no inter-token whitespace, so raw
    /// text would not reparse (real-file attributes are unaffected:
    /// extra spaces never change `syn` parsing). Expansion
    /// attributes additionally sanitize macro variables.
    fn reparse_attrs(
        &self,
        attrs: impl Iterator<Item = ast::Attr>,
        line: usize,
        sanitize: bool,
    ) -> Result<Vec<syn::Attribute>, ArchError> {
        let mut out = Vec::new();
        for attr in attrs {
            let text = crate::spaced_text(attr.syntax());
            let text = match sanitize {
                false => Some(text),
                true => sanitize_dollars(&text),
            };
            let parsed: Option<Vec<syn::Attribute>> = text
                .and_then(|text| {
                    syn::Attribute::parse_outer.parse_str(&text).ok()
                })
                .filter(|parsed| parsed.len() == 1);
            match parsed {
                Some(mut parsed) => out.push(parsed.pop().expect("single attribute")),
                None => return Err(self.invalid_cfg(line)),
            }
        }
        Ok(out)
    }

    /// 1-based line of the call in the walked file.
    fn call_line(&self, call: &ast::MacroCall) -> usize {
        let offset = usize::from(call.syntax().text_range().start());
        self.file_text[..offset.min(self.file_text.len())]
            .matches('\n')
            .count()
            + 1
    }

    /// 1-based line of a syntax node in the walked file.
    fn node_line(&self, node: &SyntaxNode) -> usize {
        let offset = usize::from(node.text_range().start());
        self.file_text[..offset.min(self.file_text.len())]
            .matches('\n')
            .count()
            + 1
    }

    fn invalid_cfg(&self, line: usize) -> ArchError {
        ArchError::Unsupported {
            file: self.display_file.clone(),
            line,
            kind: RefusalKind::InvalidCfg,
        }
    }

    fn unresolved_macro(&self, line: usize) -> ArchError {
        ArchError::Unsupported {
            file: self.display_file.clone(),
            line,
            kind: RefusalKind::UnresolvedMacro,
        }
    }
}

/// One `thread_local!` entry: its name, publicity, attributes and
/// normalized signature.
pub(crate) struct ThreadLocalEntry {
    pub(crate) name: String,
    pub(crate) public: bool,
    pub(crate) attrs: Vec<syn::Attribute>,
    pub(crate) signature: String,
}

/// Parse `thread_local!` call text into its static entries: the
/// body must parse as a file of `static` items (attributes,
/// visibility, name, type, initializer), parsed by `syn` (comments,
/// strings and nesting handled exactly). Macro variables sanitize
/// first (expansion calls may name `$crate` paths). `None` when the
/// text is not a `thread_local!` call at all, an entry is not a
/// static, or inner attributes appear (rustc forbids them in this
/// position).
pub(crate) fn parse_thread_local_entries(call: &str) -> Option<Vec<ThreadLocalEntry>> {
    let bang = call.find('!')?;
    let (path, rest) = call.split_at(bang);
    if !is_thread_local_path(path.trim()) {
        return None;
    }
    let body = rest.strip_prefix('!')?.trim();
    let (open, close) = match body.chars().next()? {
        '{' => ('{', '}'),
        '(' => ('(', ')'),
        '[' => ('[', ']'),
        _ => return None,
    };
    if !body.starts_with(open) || !body.ends_with(close) || body.len() < 2 {
        return None;
    }
    let inner = &body[1..body.len() - 1];
    let inner = sanitize_dollars(inner)?;
    let file: syn::File = syn::parse_str(&inner).ok()?;
    if !file.attrs.is_empty() {
        return None;
    }
    let mut entries = Vec::new();
    for item in &file.items {
        let syn::Item::Static(item) = item else {
            return None;
        };
        entries.push(ThreadLocalEntry {
            name: unescape_raw(&item.ident.to_string()).to_owned(),
            public: matches!(item.vis, syn::Visibility::Public(_)),
            attrs: item.attrs.clone(),
            signature: normalize_ws(&quote::ToTokens::to_token_stream(&item).to_string()),
        });
    }
    Some(entries)
}

/// Sanitize macro variables out of expansion text so `syn` can
/// reparse it: every `$ident` outside strings, characters and
/// comments becomes a placeholder ident (its spelling never affects
/// configuration validation, which only reads `cfg` structure). A
/// `$` may sit apart from its ident (space-separated tokens) and an
/// optional second `$` is an escape; anything else after the `$`
/// refuses (`None`): transcription leaves no bare `$` behind, so it
/// marks unprovable text. String contents, character literals
/// (distinguished from lifetimes by their closing quote) and
/// comments pass through byte-identical.
fn sanitize_dollars(text: &str) -> Option<String> {
    const PLACEHOLDER: &str = "__archcheck_dollar";
    let chars: Vec<char> = text.chars().collect();
    let mut out = String::new();
    let mut index = 0;
    while index < chars.len() {
        let rest: String = chars[index..].iter().collect();
        // Line and block comments pass through (block nests).
        if rest.starts_with("//") {
            let end = rest.find('\n').map(|offset| index + offset).unwrap_or(chars.len());
            out.extend(chars[index..end].iter());
            index = end;
            continue;
        }
        if rest.starts_with("/*") {
            let mut depth = 0;
            let mut cursor = index;
            while cursor < chars.len() {
                let tail: String = chars[cursor..].iter().collect();
                if tail.starts_with("/*") {
                    depth += 1;
                    cursor += 2;
                } else if tail.starts_with("*/") {
                    depth -= 1;
                    cursor += 2;
                    if depth == 0 {
                        break;
                    }
                } else {
                    cursor += 1;
                }
            }
            out.extend(chars[index..cursor].iter());
            index = cursor;
            continue;
        }
        // Raw strings (`r"..."`, `r#"..."#`, `br"..."`, `cr"..."`):
        // the opener decides the closer.
        if let Some(consumed) = scan_raw_string(&chars[index..]) {
            out.extend(chars[index..index + consumed].iter());
            index += consumed;
            continue;
        }
        // Plain and byte strings.
        if chars[index] == '"'
            || (chars[index] == 'b' || chars[index] == 'c')
                && chars.get(index + 1) == Some(&'"')
        {
            let start = index;
            index += if chars[index] == '"' { 1 } else { 2 };
            let mut escaped = false;
            while index < chars.len() {
                let ch = chars[index];
                index += 1;
                if escaped {
                    escaped = false;
                } else if ch == '\\' {
                    escaped = true;
                } else if ch == '"' {
                    break;
                }
            }
            out.extend(chars[start..index].iter());
            continue;
        }
        // Character literals (`'x'`, `'\n'`, `b'x'`): a quote whose
        // contents close before the line ends. Lifetimes (`'a`) have
        // no closing quote and stay code.
        if let Some(consumed) = scan_char(&chars[index..]) {
            out.extend(chars[index..index + consumed].iter());
            index += consumed;
            continue;
        }
        if chars[index] == '$' {
            let mut end = index + 1;
            while chars.get(end).is_some_and(|ch| ch.is_whitespace()) {
                end += 1;
            }
            if chars.get(end) == Some(&'$') {
                end += 1;
                while chars.get(end).is_some_and(|ch| ch.is_whitespace()) {
                    end += 1;
                }
            }
            if chars
                .get(end)
                .is_some_and(|ch| ch.is_alphabetic() || *ch == '_')
            {
                end += 1;
                while chars
                    .get(end)
                    .is_some_and(|ch| ch.is_alphanumeric() || *ch == '_')
                {
                    end += 1;
                }
                out.push_str(PLACEHOLDER);
                index = end;
                continue;
            }
            return None;
        }
        out.push(chars[index]);
        index += 1;
    }
    Some(out)
}

/// Length of the raw string starting at `chars`, if any: `r`, `br`
/// or `cr`, any number of `#`, then a quote; the closer repeats the
/// hashes.
fn scan_raw_string(chars: &[char]) -> Option<usize> {
    let mut cursor = 0;
    if chars.first() == Some(&'b') || chars.first() == Some(&'c') {
        cursor += 1;
    }
    if chars.get(cursor) != Some(&'r') {
        return None;
    }
    cursor += 1;
    let mut hashes = 0;
    while chars.get(cursor) == Some(&'#') {
        hashes += 1;
        cursor += 1;
    }
    if chars.get(cursor) != Some(&'"') {
        return None;
    }
    cursor += 1;
    loop {
        if chars.get(cursor) != Some(&'"') {
            cursor += 1;
            if cursor > chars.len() {
                return None;
            }
            continue;
        }
        let mut end = cursor + 1;
        let mut seen = 0;
        while chars.get(end) == Some(&'#') && seen < hashes {
            seen += 1;
            end += 1;
        }
        if seen == hashes {
            return Some(end);
        }
        cursor += 1;
    }
}

/// Length of the character literal starting at `chars`, if any:
/// an optional `b` prefix, an opening quote, then either one escape
/// sequence (closed by the next quote) or exactly one character plus
/// its closing quote. Lifetimes (`'a`, `'static`) have no closing
/// quote in that position and return `None`, as do unterminated or
/// empty quotes (invalid Rust, refused downstream).
fn scan_char(chars: &[char]) -> Option<usize> {
    let mut cursor = 0;
    if chars.first() == Some(&'b') && chars.get(1) == Some(&'\'') {
        cursor += 1;
    }
    if chars.get(cursor) != Some(&'\'') {
        return None;
    }
    cursor += 1;
    if chars.get(cursor) == Some(&'\\') {
        cursor += 1;
        let mut escaped = true;
        while let Some(ch) = chars.get(cursor) {
            if *ch == '\n' {
                return None;
            }
            cursor += 1;
            if escaped {
                escaped = false;
            } else if *ch == '\\' {
                escaped = true;
            } else if *ch == '\'' {
                return Some(cursor);
            }
        }
        return None;
    }
    match chars.get(cursor) {
        Some(ch) if *ch != '\'' && *ch != '\n' => {
            if chars.get(cursor + 1) == Some(&'\'') {
                Some(cursor + 2)
            } else {
                None
            }
        }
        _ => None,
    }
}

/// True for `thread_local` paths: bare or `std::`-qualified (raw
/// spellings aside).
fn is_thread_local_path(path: &str) -> bool {
    match path.strip_prefix("::") {
        Some(rest) => is_thread_local_path(rest),
        None => {
            let mut segments: Vec<&str> = path.split("::").collect();
            if segments.len() == 2 {
                let head = unescape_raw(segments[0].trim());
                if head != "std" {
                    return false;
                }
                segments.remove(0);
            }
            segments.len() == 1 && unescape_raw(segments[0].trim()) == "thread_local"
        }
    }
}

/// True when a macro call names `thread_local!` (bare or
/// `std::`-qualified).
fn is_thread_local_call(call: &ast::MacroCall) -> bool {
    call.path().is_some_and(|path| {
        is_thread_local_path(&path.syntax().text().to_string().replace(' ', ""))
    })
}

/// Explicit leaves, leaf paths and glob paths of one generated
/// `use`. `dollar` tells whether a leading `$crate` names the
/// analyzed crate root (mapped to `crate`); a foreign `$crate`
/// marks the binding unresolvable, and the scope sweep ignores it.
fn use_bindings(item: &ast::Use, dollar: bool) -> (Vec<String>, Vec<Vec<String>>, Vec<Vec<String>>) {
    let mut leaves = Vec::new();
    let mut leaf_paths = Vec::new();
    let mut globs = Vec::new();
    if let Some(tree) = item.use_tree() {
        walk_use_tree(&tree, &[], dollar, &mut leaves, &mut leaf_paths, &mut globs);
    }
    (leaves, leaf_paths, globs)
}

fn walk_use_tree(
    tree: &ast::UseTree,
    prefix: &[String],
    dollar: bool,
    leaves: &mut Vec<String>,
    leaf_paths: &mut Vec<Vec<String>>,
    globs: &mut Vec<Vec<String>>,
) {
    let mut segments = prefix.to_vec();
    if let Some(path) = tree.path() {
        path_segments(&path, &mut segments);
    }
    if segments.first().is_some_and(|first| first == "$crate") {
        if dollar {
            segments[0] = "crate".to_owned();
        } else if tree.star_token().is_some() {
            // A foreign `$crate` glob cannot resolve here; drop it
            // (explicit leaves bind locally whatever the path).
            return;
        }
    }
    if tree.star_token().is_some() {
        globs.push(segments);
        return;
    }
    if let Some(list) = tree.use_tree_list() {
        for subtree in list.use_trees() {
            walk_use_tree(&subtree, &segments, dollar, leaves, leaf_paths, globs);
        }
        return;
    }
    if let Some(rename) = tree.rename() {
        // `as _` binds nothing.
        if rename.underscore_token().is_none()
            && let Some(name) = rename.name()
        {
            leaves.push(unescape_raw(name.text()).to_owned());
            leaf_paths.push(segments);
        }
        return;
    }
    match segments.last().map(String::as_str) {
        // `use a::{self}` binds the prefix name.
        Some("self") => {
            if let Some(bound) = segments.iter().rev().nth(1) {
                leaves.push(bound.clone());
                leaf_paths.push(segments[..segments.len() - 1].to_vec());
            }
        }
        Some("super" | "crate" | "$crate") | None => {}
        Some(bound) => {
            leaves.push(bound.to_owned());
            leaf_paths.push(segments);
        }
    }
}

/// Path segments in order, unescaped (`self`/`super`/`crate`/`$crate`
/// keep their spelling for the resolver).
fn path_segments(path: &ast::Path, out: &mut Vec<String>) {
    if let Some(qualifier) = path.qualifier() {
        path_segments(&qualifier, out);
    }
    if let Some(segment) = path.segment() {
        out.push(segment_text(&segment));
    }
}

fn segment_text(segment: &ast::PathSegment) -> String {
    if let Some(name) = segment.name_ref() {
        return unescape_raw(name.text()).to_owned();
    }
    segment.syntax().text().to_string()
}

#[cfg(test)]
mod tests {
    use super::*;
    use ra_ap_syntax::SourceFile;

    /// Bindings of the first `use` in `source` (pure syntax: needs
    /// no database).
    fn bindings_of(source: &str, dollar: bool) -> (Vec<String>, Vec<Vec<String>>) {
        let parsed = SourceFile::parse(source, Edition::CURRENT);
        let use_item = parsed
            .tree()
            .syntax()
            .descendants()
            .find_map(ast::Use::cast)
            .expect("a use item");
        let (leaves, _, globs) = use_bindings(&use_item, dollar);
        (leaves, globs)
    }

    #[test]
    fn use_bindings_cover_shapes() {
        // Explicit leaves: plain, renamed, grouped and nested; `as _`
        // binds nothing.
        assert_eq!(
            bindings_of("use a::b;", true),
            (vec!["b".to_owned()], vec![])
        );
        assert_eq!(
            bindings_of("use a::b as c;", true),
            (vec!["c".to_owned()], vec![])
        );
        assert_eq!(bindings_of("use a::b as _;", true), (vec![], vec![]));
        assert_eq!(
            bindings_of("use a::{b, c::d};", true),
            (vec!["b".to_owned(), "d".to_owned()], vec![])
        );
        // `self` binds the prefix name; raw markers strip.
        assert_eq!(
            bindings_of("use a::{self};", true),
            (vec!["a".to_owned()], vec![])
        );
        assert_eq!(
            bindings_of("use r#type::item;", true),
            (vec!["item".to_owned()], vec![])
        );
        // Globs record paths; nested groups extend the prefix.
        assert_eq!(
            bindings_of("use a::*;", true),
            (vec![], vec![vec!["a".to_owned()]])
        );
        assert_eq!(
            bindings_of("use a::{b::*, c};", true),
            (
                vec!["c".to_owned()],
                vec![vec!["a".to_owned(), "b".to_owned()]]
            )
        );
        // Raw leaves strip their marker for scope comparison.
        assert_eq!(
            bindings_of("use a::r#type;", true),
            (vec!["type".to_owned()], vec![])
        );
        // Bare scope keywords bind nothing.
        assert_eq!(bindings_of("use a::super;", true), (vec![], vec![]));
    }

    #[test]
    fn use_bindings_record_leaf_paths() {
        let parsed = SourceFile::parse("use a::{b, c::d};", Edition::CURRENT);
        let use_item = parsed
            .tree()
            .syntax()
            .descendants()
            .find_map(ast::Use::cast)
            .expect("a use item");
        let (leaves, paths, _) = use_bindings(&use_item, true);
        assert_eq!(leaves, vec!["b".to_owned(), "d".to_owned()]);
        assert_eq!(
            paths,
            vec![
                vec!["a".to_owned(), "b".to_owned()],
                vec!["a".to_owned(), "c".to_owned(), "d".to_owned()]
            ]
        );
    }

    #[test]
    fn sanitize_dollars_covers_shapes() {
        // `$ident` becomes a placeholder; everything else passes
        // through byte-identical.
        assert_eq!(
            sanitize_dollars("pub use $crate::x;"),
            Some("pub use __archcheck_dollar::x;".to_owned())
        );
        assert_eq!(
            sanitize_dollars("macro_rules! m { ($x:expr) => { $x }; }"),
            Some("macro_rules! m { (__archcheck_dollar:expr) => { __archcheck_dollar }; }".to_owned())
        );
        // Strings, characters and comments pass through untouched,
        // even holding dollars.
        assert_eq!(
            sanitize_dollars("let s = \"$100\"; // $x\n"),
            Some("let s = \"$100\"; // $x\n".to_owned())
        );
        assert_eq!(
            sanitize_dollars("let c = '$';"),
            Some("let c = '$';".to_owned())
        );
        assert_eq!(
            sanitize_dollars("let s = r\"$x\";"),
            Some("let s = r\"$x\";".to_owned())
        );
        // Lifetimes are not characters: no closing quote follows.
        assert_eq!(
            sanitize_dollars("fn f(x: &'a str) -> &'a str { x }"),
            Some("fn f(x: &'a str) -> &'a str { x }".to_owned())
        );
        // Space-separated tokens may split the `$` from its ident;
        // a second `$` is an escape. Both sanitize.
        assert_eq!(
            sanitize_dollars("pub use $ crate :: x;"),
            Some("pub use __archcheck_dollar :: x;".to_owned())
        );
        assert_eq!(
            sanitize_dollars("($$x:expr)"),
            Some("(__archcheck_dollar:expr)".to_owned())
        );
        // A bare `$` outside literals refuses.
        assert!(sanitize_dollars("let $ = 1;").is_none());
    }

    #[test]
    fn thread_local_entries_parse() {
        let entries = parse_thread_local_entries(
            "thread_local! { pub static SHARED: Cell<u32> = const { Cell::new(0) }; static P: u32 = 0; }",
        )
        .expect("entries");
        assert_eq!(entries.len(), 2);
        assert_eq!(entries[0].name, "SHARED");
        assert!(entries[0].public);
        assert_eq!(entries[1].name, "P");
        assert!(!entries[1].public);
        assert!(entries[0].signature.contains("SHARED"));
        // Other macros are not thread_local calls.
        assert!(parse_thread_local_entries("other! { static X: u32 = 0; }").is_none());
        // Malformed entries refuse (None): the caller fails closed.
        assert!(parse_thread_local_entries("thread_local! { not a static }").is_none());
    }
}
