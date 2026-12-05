// SPDX-License-Identifier: GPL-3.0-or-later
// SPDX-FileCopyrightText: 2026 Denis Mingulov <denis@mingulov.com>
//! Macro-expansion `use` visibility for the api supplement.
//!
//! [`ExpansionUse`] maps each item-position macro call of a home
//! module's files to the `use` items its rust-analyzer expansion
//! contributes: explicit leaf names and glob paths, each with whether
//! the generated item is plain `pub`. The supplement consults the map
//! so a macro-generated import lists only when the expansion itself
//! says `pub`; anything else stays private, and bindings that
//! contradict each other refuse.
//!
//! Only function-like calls (`ast::MacroCall`) expand here.
//! Attribute and derive macros generate impls, never module-scope
//! imports in practice; names with no expansion binding stay private
//! (documented in the fix-2 report). Calls inside bodies, traits,
//! impls and `extern` blocks cannot yield module-scope uses and are
//! never descended into.

use std::collections::HashMap;
use std::path::{Path, PathBuf};

use ra_ap_hir::{Crate, Semantics, db::HirDatabase};
use ra_ap_ide_db::RootDatabase;
use ra_ap_span::Edition;
use ra_ap_syntax::{
    AstNode, SyntaxNode,
    ast::{self, HasAttrs, HasName, HasVisibility as SyntaxVisibility},
};
use syn::parse::Parser as _;

use crate::ra_cfg::item_cfg_active;
use crate::ra_tree::RaInventory;
use crate::{ArchError, RefusalKind, unescape_raw};

/// One macro-generated `use` item: its bindings, its own visibility,
/// and the generating call site (refusal anchor).
#[derive(Debug, Clone)]
pub(crate) struct ExpansionUse {
    /// Explicit leaf names: unescaped, `self` resolved to the bound
    /// name, `as _` dropped (it binds nothing).
    pub(crate) leaves: Vec<String>,
    /// Glob paths (unescaped segments before the `*`).
    pub(crate) globs: Vec<Vec<String>>,
    /// True when the generated item is plain `pub` (`pub(crate)` and
    /// friends are not public API).
    pub(crate) public: bool,
    /// Display file of the generating call.
    pub(crate) file: String,
    /// 1-based line of the generating call.
    pub(crate) line: usize,
}

/// The analyzed crate plus the display mapping: `$crate` in an
/// expansion resolves to the defining crate's root only when that
/// crate is the analyzed one.
pub(crate) struct ExpansionInput<'a> {
    pub(crate) inventory: &'a RaInventory,
    pub(crate) krate: Crate,
    pub(crate) edition: Edition,
    pub(crate) display: &'a dyn Fn(&Path) -> PathBuf,
}

/// Collect macro-generated uses for one home module: expand every
/// item-position macro call of its files (main file and `include!`
/// fragments alike) and record each expansion's top-level `use`
/// items per scope (unescaped path segments from the crate root).
/// A call whose own `cfg` is inactive contributes nothing; a call
/// whose `cfg` cannot be proved refuses the whole listing.
pub(crate) fn collect_expansion_uses(
    input: &ExpansionInput<'_>,
    home: &[String],
    files: &[&PathBuf],
) -> Result<HashMap<Vec<String>, Vec<ExpansionUse>>, ArchError> {
    let root_db = input.inventory.root_db();
    let semantics = Semantics::new(root_db);
    let db: &dyn HirDatabase = root_db;
    let mut out: HashMap<Vec<String>, Vec<ExpansionUse>> = HashMap::new();
    for file in files {
        let Some(id) = input.inventory.file_id(file) else {
            continue;
        };
        let editioned = ra_ap_base_db::EditionedFileId::new(root_db, id, input.edition);
        let parsed = semantics.parse(editioned);
        let mut walker = Walker {
            semantics: &semantics,
            db,
            krate: input.krate,
            cfg: input.inventory.cfg_options(),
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
    krate: Crate,
    cfg: &'a ra_ap_cfg::CfgOptions,
    home: Vec<String>,
    display_file: String,
    file_text: String,
    out: &'a mut HashMap<Vec<String>, Vec<ExpansionUse>>,
    stack: Vec<String>,
}

impl Walker<'_, '_> {
    /// Descend item positions only: inline modules extend the scope
    /// stack, macro calls expand. Bodies, traits, impls, statics and
    /// `extern` blocks are never entered: a call inside them cannot
    /// contribute a module-scope `use`.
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
                self.stack.push(name);
                self.walk_children(list.syntax())?;
                self.stack.pop();
            } else if let Some(call) = ast::MacroCall::cast(child.clone()) {
                self.process_call(&call)?;
            }
        }
        Ok(())
    }

    /// Expand one item-position call and record its top-level uses
    /// under the current scope. Returns the call's 1-based line with
    /// the refusal when its `cfg` cannot be proved.
    fn process_call(&mut self, call: &ast::MacroCall) -> Result<(), ArchError> {
        let line = self.call_line(call);
        let attrs = self.call_attrs(call, line)?;
        match item_cfg_active(&attrs, self.cfg) {
            Some(true) => {}
            Some(false) => return Ok(()),
            None => {
                return Err(ArchError::Unsupported {
                    file: self.display_file.clone(),
                    line,
                    kind: RefusalKind::InvalidCfg,
                });
            }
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
        for item in top_level_uses(&expanded.value) {
            let public = item
                .visibility()
                .is_some_and(|visible| visible.visibility_inner().is_none());
            let (leaves, globs) = use_bindings(&item, dollar_crate);
            if leaves.is_empty() && globs.is_empty() {
                continue;
            }
            self.out
                .entry(scope.clone())
                .or_default()
                .push(ExpansionUse {
                    leaves,
                    globs,
                    public,
                    file: self.display_file.clone(),
                    line,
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
        let mut attrs = Vec::new();
        for attr in call.attrs() {
            let parsed: Option<Vec<syn::Attribute>> = syn::Attribute::parse_outer
                .parse_str(&attr.syntax().text().to_string())
                .ok()
                .filter(|parsed| parsed.len() == 1);
            match parsed {
                Some(mut parsed) => attrs.push(parsed.pop().expect("single attribute")),
                None => {
                    return Err(ArchError::Unsupported {
                        file: self.display_file.clone(),
                        line,
                        kind: RefusalKind::InvalidCfg,
                    });
                }
            }
        }
        Ok(attrs)
    }

    /// 1-based line of the call in the walked file.
    fn call_line(&self, call: &ast::MacroCall) -> usize {
        let offset = usize::from(call.syntax().text_range().start());
        self.file_text[..offset.min(self.file_text.len())]
            .matches('\n')
            .count()
            + 1
    }
}

/// Direct `use` children of an expansion fragment: uses nested in a
/// generated module or body belong to that scope, not the call's.
fn top_level_uses(root: &SyntaxNode) -> Vec<ast::Use> {
    root.children().filter_map(ast::Use::cast).collect()
}

/// Explicit leaves and glob paths of one generated `use`. `dollar`
/// tells whether a leading `$crate` names the analyzed crate root
/// (mapped to `crate`); a foreign `$crate` leaves the glob
/// unresolvable, and the supplement ignores it.
fn use_bindings(item: &ast::Use, dollar: bool) -> (Vec<String>, Vec<Vec<String>>) {
    let mut leaves = Vec::new();
    let mut globs = Vec::new();
    if let Some(tree) = item.use_tree() {
        walk_use_tree(&tree, &[], dollar, &mut leaves, &mut globs);
    }
    (leaves, globs)
}

fn walk_use_tree(
    tree: &ast::UseTree,
    prefix: &[String],
    dollar: bool,
    leaves: &mut Vec<String>,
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
            walk_use_tree(&subtree, &segments, dollar, leaves, globs);
        }
        return;
    }
    if let Some(rename) = tree.rename() {
        // `as _` binds nothing.
        if rename.underscore_token().is_none()
            && let Some(name) = rename.name()
        {
            leaves.push(unescape_raw(name.text()).to_owned());
        }
        return;
    }
    match segments.last().map(String::as_str) {
        // `use a::{self}` binds the prefix name.
        Some("self") => {
            if let Some(bound) = segments.iter().rev().nth(1) {
                leaves.push(bound.clone());
            }
        }
        Some("super" | "crate" | "$crate") | None => {}
        Some(bound) => leaves.push(bound.to_owned()),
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
        use_bindings(&use_item, dollar)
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
}
