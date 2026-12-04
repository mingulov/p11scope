// SPDX-License-Identifier: GPL-3.0-or-later
// SPDX-FileCopyrightText: 2026 Denis Mingulov <denis@mingulov.com>
//! Public API listing with signatures, for seam tables.
//!
//! [`public_items`] lists every unrestricted-`pub` item of a crate:
//! top-level functions, types, constants, statics, traits, re-exports
//! and modules, `pub` methods and associated items of `impl` blocks,
//! and the methods of `pub` traits.
//!
//! Module paths, publicity, `#[path]`, `include!`, `cfg` and glob
//! re-exports resolve through rust-analyzer (`crate::ra_tree`); item
//! signatures render from source text. Glob re-exports expand to the
//! actual exported names (never a `path::*` pseudo-item); a glob whose
//! target does not resolve is a typed refusal. Named re-exports,
//! `extern crate` declarations, trait aliases and `#[macro_export]`
//! macros are textual side passes over the attributed files, exactly as
//! before; macro-generated `use` items alias their target.

use std::collections::{BTreeMap, BTreeSet, HashMap, HashSet};
use std::path::{Path, PathBuf};

use quote::ToTokens;
use ra_ap_hir::{
    Adt, AssocItem, Crate, Enum, HasSource, HasVisibility, Module, ModuleDef, Visibility,
    db::HirDatabase,
};
use ra_ap_syntax::{
    AstNode, SyntaxNode,
    ast::{HasGenericParams, HasName},
};
use serde::{Deserialize, Serialize};
use syn::spanned::Spanned;
use syn::visit::Visit;

use crate::ra_cfg::memory_cfg;
use crate::ra_tree::{
    MemoryFile, RaInventory, absolutize, load_cargo, load_memory, load_source_dir, same_file,
};
use crate::{ArchError, normalize_ws, read_source};

/// Schema id written by the `api` CLI output.
pub const SCHEMA: &str = "p11scope-archcheck-api/1";

/// One public item with its signature.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ApiItem {
    /// Module-qualified path (`worker::Cache::insert`).
    pub path: String,
    /// `fn`, `struct`, `enum`, `union`, `const`, `static`, `type`,
    /// `trait`, `trait-alias`, `trait-method`, `method`, `assoc-const`,
    /// `assoc-type`, `mod`, `use`, `macro` or `extern-crate`.
    pub kind: String,
    /// The normalised signature (functions and methods) or declaration.
    pub signature: String,
    /// The file holding the item (display form).
    pub file: String,
    /// The 1-based line of the item.
    pub line: usize,
}

/// List the public items of the crate rooted at `crate_root`, sorted by
/// path.
///
/// `crate_root` is a crate directory (with or without a `src`
/// subdirectory, with or without a `Cargo.toml`) or a single file.
/// Directories with a `Cargo.toml` load through cargo metadata with
/// default features; the rest load as fixture crates with the
/// production-like configuration (real target, no `test`, union of
/// mentioned features). A directory without a crate root
/// (`src/lib.rs` or `src/main.rs`) is a usage error.
pub fn public_items(crate_root: &Path) -> Result<Vec<ApiItem>, ArchError> {
    let loaded = load_crate(crate_root)?;
    if let Err(error) = loaded
        .inventory
        .refuse_unresolved_includes(loaded.krate, Some(&loaded.base))
    {
        return Err(map_unsupported_display(&loaded, error));
    }
    let mut items = Vec::new();
    let lister = Lister::new(&loaded);
    lister.list_modules(&mut items);
    lister.list_side_passes(&mut items)?;
    items.sort_by(|left, right| {
        left.path
            .cmp(&right.path)
            .then_with(|| left.kind.cmp(&right.kind))
    });
    Ok(items)
}

/// A loaded crate plus its display base.
struct Loaded {
    inventory: RaInventory,
    krate: Crate,
    /// Directory display paths join onto (memory loads), or the manifest
    /// directory they relativize against (cargo loads).
    base: PathBuf,
    /// Absolute base for cargo relativization (`None` for memory loads).
    abs_base: Option<PathBuf>,
    /// Single-file loads display the passed path for every item.
    single: Option<PathBuf>,
}

impl Loaded {
    /// Display path of an inventory display path.
    fn display(&self, display: &Path) -> PathBuf {
        if let Some(single) = &self.single {
            return single.clone();
        }
        match &self.abs_base {
            // Outside the manifest tree (`#[path]` escape): joining an
            // absolute path keeps it absolute.
            Some(abs) => self.base.join(display.strip_prefix(abs).unwrap_or(display)),
            None => self.base.join(display),
        }
    }
}

/// Load `crate_root` as single-file, cargo or fixture crate.
fn load_crate(crate_root: &Path) -> Result<Loaded, ArchError> {
    if crate_root.is_file() {
        let text = read_source(crate_root)?;
        let name = crate_root
            .file_name()
            .map(|stem| stem.to_string_lossy().into_owned())
            .unwrap_or_else(|| "root.rs".to_owned());
        // A lone file names its own features, like every excerpt side.
        let mut features = BTreeSet::new();
        features.extend(crate::ra_cfg::features_in_source(&text));
        let inventory = load_memory(
            &[MemoryFile {
                path: name.clone(),
                text,
                display: None,
            }],
            &name,
            "single",
            memory_cfg(false, &features),
        )?;
        let krate = inventory.crates()[0].krate;
        return Ok(Loaded {
            inventory,
            krate,
            base: crate_root
                .parent()
                .map(Path::to_path_buf)
                .unwrap_or_else(|| PathBuf::from(".")),
            abs_base: None,
            single: Some(crate_root.to_path_buf()),
        });
    }
    if crate_root.join("Cargo.toml").is_file() {
        let manifest = crate_root.join("Cargo.toml");
        let inventory = load_cargo(&manifest)?;
        let abs_base = absolutize(crate_root);
        let mut selected = None;
        for candidate in ["src/lib.rs", "src/main.rs"] {
            let joined = abs_base.join(candidate);
            for found in inventory.crates() {
                if same_file(&found_root_display(&inventory, found), &joined) {
                    selected = Some(found.krate);
                    break;
                }
            }
            if selected.is_some() {
                break;
            }
        }
        let Some(krate) = selected else {
            return Err(ArchError::Usage(format!(
                "api: no crate root (src/lib.rs or src/main.rs) under {}",
                crate_root.display()
            )));
        };
        return Ok(Loaded {
            inventory,
            krate,
            base: crate_root.to_path_buf(),
            abs_base: Some(abs_base),
            single: None,
        });
    }
    let Some(loaded) = load_source_dir(
        crate_root,
        &["src/lib.rs", "src/main.rs", "lib.rs", "main.rs"],
    )?
    else {
        return Err(ArchError::Usage(format!(
            "api: no crate root (src/lib.rs or src/main.rs) under {}",
            crate_root.display()
        )));
    };
    Ok(Loaded {
        krate: loaded.krate,
        base: loaded.base,
        inventory: loaded.inventory,
        abs_base: None,
        single: None,
    })
}

/// Root display path of a loaded crate.
fn found_root_display(inventory: &RaInventory, found: &crate::ra_tree::CrateRoot) -> PathBuf {
    inventory
        .display_path(found.root_file)
        .cloned()
        .unwrap_or_default()
}

/// The hir listing pass over one loaded crate.
struct Lister<'a> {
    loaded: &'a Loaded,
    edition: ra_ap_span::Edition,
    /// Module paths with an unrestricted-`pub` chain (root `[]` first).
    public_paths: HashSet<Vec<String>>,
    /// Module info per path.
    modules: HashMap<Vec<String>, crate::ra_tree::ModuleInfo>,
    /// Crate root display file.
    root_file: PathBuf,
    /// Home module paths per display path.
    homes: BTreeMap<PathBuf, Vec<Vec<String>>>,
}

impl<'a> Lister<'a> {
    fn new(loaded: &'a Loaded) -> Self {
        let db = loaded.inventory.hir_db();
        let edition = loaded.krate.edition(db);
        let mut public_paths = HashSet::new();
        let mut modules = HashMap::new();
        let mut root_file = PathBuf::new();
        for info in loaded.inventory.modules_of(loaded.krate) {
            if info.path.is_empty()
                && let Some(file) = &info.file
            {
                root_file = file.clone();
            }
            modules.insert(info.path.clone(), info.clone());
            if info.public_chain {
                public_paths.insert(info.path.clone());
            }
        }
        public_paths.insert(Vec::new());
        let homes = loaded.inventory.file_item_homes(loaded.krate);
        Self {
            loaded,
            edition,
            public_paths,
            modules,
            root_file,
            homes,
        }
    }

    fn db(&self) -> &dyn HirDatabase {
        self.loaded.inventory.hir_db()
    }

    fn source_db(&self) -> &dyn ra_ap_base_db::SourceDatabase {
        self.loaded.inventory.source_db()
    }

    /// Escaped display of a name.
    fn name(&self, name: &ra_ap_hir::Name) -> String {
        name.display(self.source_db(), self.edition).to_string()
    }

    /// Module entries plus declared, impl and trait items.
    fn list_modules(&self, items: &mut Vec<ApiItem>) {
        let db = self.db();
        let mut infos = self.loaded.inventory.modules_of(self.loaded.krate);
        infos.sort_by(|a, b| a.path.cmp(&b.path));
        for info in infos {
            if !self.public_paths.contains(&info.path) {
                continue;
            }
            if !info.path.is_empty() {
                let Some(last) = info.path.last() else {
                    continue;
                };
                let (file, line) = self.module_position(&info);
                items.push(ApiItem {
                    path: info.path.join("::"),
                    kind: "mod".to_owned(),
                    signature: format!("pub mod {last}"),
                    file,
                    line,
                });
            }
            for def in info.module.declarations(db) {
                self.list_declaration(&info.path, def, items);
            }
            for imp in info.module.impl_defs(db) {
                self.list_impl(&info.path, imp, items);
            }
        }
    }

    /// One declared definition, if publicly visible. Child modules come
    /// from the module walk, variants are never API, and macros come
    /// from the `#[macro_export]` side pass.
    fn list_declaration(&self, module: &[String], def: ModuleDef, items: &mut Vec<ApiItem>) {
        let db = self.db();
        let Some((kind, name)) = self.def_kind_name(def) else {
            return;
        };
        if def.visibility(db) != Visibility::Public {
            return;
        }
        // Trait aliases (`trait X = ...;`) have no item list; the
        // side pass owns them as `trait-alias`.
        if let ModuleDef::Trait(trait_) = def
            && trait_
                .source(db)
                .is_some_and(|source| source.value.assoc_item_list().is_none())
        {
            return;
        }
        let Some((signature, file, line)) = self.item_text(module, def, kind, &name, None)
        else {
            return;
        };
        items.push(ApiItem {
            path: join_path(module, &name),
            kind: kind.to_owned(),
            signature,
            file,
            line,
        });
        if let ModuleDef::Trait(trait_) = def {
            for item in trait_.items(db) {
                // Only functions: associated consts and types of traits
                // are not listed, matching the previous inventory.
                let AssocItem::Function(function) = item else {
                    continue;
                };
                let method = self.name(&function.name(db));
                let Some((signature, file, line)) = self.function_text(
                    module,
                    ModuleDef::Function(function),
                    "trait-method",
                    &method,
                    Some(&name),
                ) else {
                    continue;
                };
                let mut path = module.to_vec();
                path.push(name.clone());
                items.push(ApiItem {
                    path: join_path(&path, &method),
                    kind: "trait-method".to_owned(),
                    signature,
                    file,
                    line,
                });
            }
        }
    }

    /// Kind and escaped name of a listed definition; `None` for module
    /// entries (from the walk), variants (never API), macros (side
    /// pass) and builtins (no source).
    fn def_kind_name(&self, def: ModuleDef) -> Option<(&'static str, String)> {
        let db = self.db();
        match def {
            ModuleDef::Module(_)
            | ModuleDef::EnumVariant(_)
            | ModuleDef::Macro(_)
            | ModuleDef::BuiltinType(_) => None,
            ModuleDef::Function(function) => Some(("fn", self.name(&function.name(db)))),
            ModuleDef::Adt(Adt::Struct(item)) => Some(("struct", self.name(&item.name(db)))),
            ModuleDef::Adt(Adt::Enum(item)) => Some(("enum", self.name(&item.name(db)))),
            ModuleDef::Adt(Adt::Union(item)) => Some(("union", self.name(&item.name(db)))),
            ModuleDef::Const(item) => Some((
                "const",
                item.name(db)
                    .map(|name| self.name(&name))
                    .unwrap_or_else(|| "_".to_owned()),
            )),
            ModuleDef::Static(item) => Some(("static", self.name(&item.name(db)))),
            ModuleDef::Trait(item) => Some(("trait", self.name(&item.name(db)))),
            ModuleDef::TypeAlias(item) => Some(("type", self.name(&item.name(db)))),
        }
    }

    /// Associated items of one `impl` block.
    fn list_impl(&self, module: &[String], imp: ra_ap_hir::Impl, items: &mut Vec<ApiItem>) {
        let db = self.db();
        let owner = impl_owner(db, imp);
        for item in imp.items(db) {
            match item {
                AssocItem::Function(function) => {
                    if function.visibility(db) != Visibility::Public {
                        continue;
                    }
                    let name = self.name(&function.name(db));
                    let Some((signature, file, line)) = self.function_text(
                        module,
                        ModuleDef::Function(function),
                        "method",
                        &name,
                        Some(&owner),
                    ) else {
                        continue;
                    };
                    items.push(ApiItem {
                        path: join_path(module, &format!("{owner}::{name}")),
                        kind: "method".to_owned(),
                        signature,
                        file,
                        line,
                    });
                }
                AssocItem::Const(item) => {
                    if item.visibility(db) != Visibility::Public {
                        continue;
                    }
                    let name = item
                        .name(db)
                        .map(|name| self.name(&name))
                        .unwrap_or_else(|| "_".to_owned());
                    let Some((signature, file, line)) = self.item_text(
                        module,
                        ModuleDef::Const(item),
                        "assoc-const",
                        &name,
                        Some(&owner),
                    ) else {
                        continue;
                    };
                    items.push(ApiItem {
                        path: join_path(module, &format!("{owner}::{name}")),
                        kind: "assoc-const".to_owned(),
                        signature,
                        file,
                        line,
                    });
                }
                AssocItem::TypeAlias(item) => {
                    // No visibility check: associated types carry none,
                    // matching the previous inventory.
                    let name = self.name(&item.name(db));
                    let Some((signature, file, line)) = self.item_text(
                        module,
                        ModuleDef::TypeAlias(item),
                        "assoc-type",
                        &name,
                        Some(&owner),
                    ) else {
                        continue;
                    };
                    items.push(ApiItem {
                        path: join_path(module, &format!("{owner}::{name}")),
                        kind: "assoc-type".to_owned(),
                        signature,
                        file,
                        line,
                    });
                }
            }
        }
    }

    /// File/line of a module definition: the `mod` declaration site
    /// for file modules (like the previous inventory), the definition
    /// site for inline modules and as a fallback.
    fn module_position(&self, info: &crate::ra_tree::ModuleInfo) -> (String, usize) {
        if info.is_file_module
            && !info.path.is_empty()
            && let Some((file, line)) = self.decl_site(&info.path)
        {
            return (file, line);
        }
        match &info.file {
            Some(file) => {
                let display = self.loaded.display(file).display().to_string();
                if info.line != 0 {
                    return (display, info.line);
                }
                // `include!` content reports line 0: resolve the module
                // line from the fragment text (staying at 0 when the
                // module has no textual site there).
                let line = self.fragment_mod_line(file, &info.path).unwrap_or(0);
                (display, line)
            }
            None => (String::new(), 0),
        }
    }

    /// 1-based line of the inline module at `path` inside the fragment
    /// display file. The including-module prefix is not in the
    /// fragment, so every suffix stack is tried, longest first;
    /// `None` when the module has no textual site there.
    fn fragment_mod_line(&self, display: &Path, path: &[String]) -> Option<usize> {
        let leaf = path.last()?;
        let disk = self.side_pass_disk(display);
        let text = read_source(&disk).ok()?;
        let parsed = syn::parse_file(&text).ok()?;
        (0..path.len())
            .find_map(|start| find_mod_line(&parsed.items, &path[start..path.len() - 1], leaf))
    }

    /// The `mod name;` declaration site of the file module at `path`:
    /// the parent file plus the declaration line, found textually.
    /// `None` when the declaration is not textual (macro-generated
    /// modules) or the parent cannot be parsed.
    fn decl_site(&self, path: &[String]) -> Option<(String, usize)> {
        let (parent, name) = path.split_at(path.len() - 1);
        let leaf = name.first()?;
        // The declaring file is the deepest file-module-or-root prefix
        // of the parent path; the remaining segments are the inline
        // stack to descend within it.
        let mut parent_file = self.root_file.clone();
        let mut stack_start = 0;
        for end in 1..=parent.len() {
            let prefix = &parent[..end];
            if let Some(info) = self.modules.get(prefix)
                && info.is_file_module
                && let Some(file) = &info.file
            {
                parent_file = file.clone();
                stack_start = end;
            }
        }
        let disk = self.side_pass_disk(&parent_file);
        let text = read_source(&disk).ok()?;
        let parsed = syn::parse_file(&text).ok()?;
        let line = find_mod_decl(&parsed.items, &parent[stack_start..], leaf)?;
        Some((
            self.loaded.display(&parent_file).display().to_string(),
            line,
        ))
    }

    /// Signature text plus position of a declared definition: function
    /// signatures for functions, whole-item text otherwise. `module`,
    /// `kind`, `name` and the optional owner (impl self type or trait)
    /// locate the item inside `include!` fragments, whose lines
    /// rust-analyzer does not map.
    fn item_text(
        &self,
        module: &[String],
        def: ModuleDef,
        kind: &str,
        name: &str,
        owner: Option<&str>,
    ) -> Option<(String, String, usize)> {
        if matches!(def, ModuleDef::Function(_)) {
            return self.function_text(module, def, kind, name, owner);
        }
        let db = self.db();
        let node = def_syntax(db, def)?;
        let file_id = module_def_file_id(db, def)?;
        let start = content_start(&node);
        let start: u32 = start.into();
        let (file, line) = self.position(module, file_id, start, kind, name, owner)?;
        Some((
            node_text(&node),
            self.loaded.display(&file).display().to_string(),
            line,
        ))
    }

    /// Signature plus position of a function: qualifiers, name,
    /// generics, parameters, return type and where clause, without the
    /// body and without attributes.
    fn function_text(
        &self,
        module: &[String],
        def: ModuleDef,
        kind: &str,
        name: &str,
        owner: Option<&str>,
    ) -> Option<(String, String, usize)> {
        let ModuleDef::Function(function) = def else {
            return None;
        };
        let db = self.db();
        let source = function.source(db)?;
        let signature = fn_signature(&source.value);
        let start: u32 = content_start(source.value.syntax()).into();
        let (file, line) = self.position(module, source.file_id, start, kind, name, owner)?;
        Some((
            signature,
            self.loaded.display(&file).display().to_string(),
            line,
        ))
    }

    /// Position of a definition source: the mapped origin, except that
    /// `include!` content (line `0` with the fragment file) resolves
    /// its real line from the fragment text, falling back to the
    /// call site when the fragment cannot be searched.
    fn position(
        &self,
        module: &[String],
        file_id: ra_ap_hir::HirFileId,
        start: u32,
        kind: &str,
        name: &str,
        owner: Option<&str>,
    ) -> Option<(PathBuf, usize)> {
        let (file, line) = self.loaded.inventory.origin_of(file_id, start)?;
        if line != 0 {
            return Some((file, line));
        }
        if let Some(found) = self.fragment_line(&file, module, kind, name, owner) {
            return Some((file, found));
        }
        self.loaded.inventory.origin_of_call_site(file_id, start)
    }

    /// 1-based line of the `(kind, name, owner)` item of `module`
    /// inside the fragment display file. The module path below each
    /// of the fragment's homes selects the inline stack to search,
    /// so same-named items in sibling modules resolve to their own
    /// lines; `impl` and trait bodies at that level match by owner.
    /// `None` when no home is a prefix of the module (then the
    /// caller falls back to the call site).
    fn fragment_line(
        &self,
        display: &Path,
        module: &[String],
        kind: &str,
        name: &str,
        owner: Option<&str>,
    ) -> Option<usize> {
        let disk = self.side_pass_disk(display);
        let text = read_source(&disk).ok()?;
        let parsed = syn::parse_file(&text).ok()?;
        let homes = self.homes.get(display)?;
        for home in homes {
            let Some(stack) = module.strip_prefix(home.as_slice()) else {
                continue;
            };
            if let Some(line) = find_item_line(&parsed.items, kind, name, owner, stack) {
                return Some(line);
            }
        }
        None
    }

    /// Module path of a definition's home module, for fragment
    /// searches of re-export targets.
    fn def_module_path(&self, def: ModuleDef) -> Option<Vec<String>> {
        let home = def.module(self.db())?;
        self.modules
            .iter()
            .find_map(|(path, info)| (info.module == home).then(|| path.clone()))
    }

    /// Signature plus position of a re-export target, for
    /// macro-generated `use` items (which have no textual site).
    fn target_text(&self, target: ModuleDef) -> Option<(String, String, usize)> {
        let (kind, name) = self.def_kind_name(target)?;
        let module = self.def_module_path(target).unwrap_or_default();
        match target {
            ModuleDef::Function(_) => self.function_text(&module, target, kind, &name, None),
            ModuleDef::Adt(_)
            | ModuleDef::Const(_)
            | ModuleDef::Static(_)
            | ModuleDef::Trait(_)
            | ModuleDef::TypeAlias(_) => self.item_text(&module, target, kind, &name, None),
            ModuleDef::Module(_)
            | ModuleDef::EnumVariant(_)
            | ModuleDef::Macro(_)
            | ModuleDef::BuiltinType(_) => None,
        }
    }
}

/// 1-based line of the `mod leaf;` declaration under `items`,
/// descending the inline `stack` first. First match wins; duplicates
/// would not compile.
fn find_mod_decl(items: &[syn::Item], stack: &[String], leaf: &str) -> Option<usize> {
    let mut items = items;
    for frame in stack {
        let mut descended = None;
        for item in items {
            if let syn::Item::Mod(candidate) = item
                && candidate.ident == frame.as_str()
                && let Some((_, content)) = &candidate.content
            {
                descended = Some(content.as_slice());
                break;
            }
        }
        items = descended?;
    }
    for item in items {
        if let syn::Item::Mod(candidate) = item
            && candidate.content.is_none()
            && candidate.ident == leaf
        {
            return Some(candidate.span().start().line);
        }
    }
    None
}

/// 1-based line of the inline `mod leaf { ... }` under `items`,
/// descending the inline `stack` first. First match wins; duplicates
/// would not compile.
fn find_mod_line(items: &[syn::Item], stack: &[String], leaf: &str) -> Option<usize> {
    let mut items = items;
    for frame in stack {
        let mut descended = None;
        for item in items {
            if let syn::Item::Mod(candidate) = item
                && candidate.ident == frame.as_str()
                && let Some((_, content)) = &candidate.content
            {
                descended = Some(content.as_slice());
                break;
            }
        }
        items = descended?;
    }
    for item in items {
        if let syn::Item::Mod(candidate) = item
            && candidate.content.is_some()
            && candidate.ident == leaf
        {
            return Some(candidate.span().start().line);
        }
    }
    None
}

/// 1-based line of the `(kind, name, owner)` item under `items`,
/// descending the inline `stack` first and then scanning that level
/// only (`impl` and trait bodies match by `owner`); `owner` is
/// ignored for the rest. Scoping by module path keeps same-named
/// items in sibling modules distinct.
fn find_item_line(
    items: &[syn::Item],
    kind: &str,
    name: &str,
    owner: Option<&str>,
    stack: &[String],
) -> Option<usize> {
    let mut items = items;
    for frame in stack {
        let mut descended = None;
        for item in items {
            if let syn::Item::Mod(candidate) = item
                && candidate.ident == frame.as_str()
                && let Some((_, content)) = &candidate.content
            {
                descended = Some(content.as_slice());
                break;
            }
        }
        items = descended?;
    }
    for item in items {
        match item {
            syn::Item::Fn(candidate) if kind == "fn" && candidate.sig.ident == name => {
                return Some(candidate.span().start().line);
            }
            syn::Item::Struct(candidate) if kind == "struct" && candidate.ident == name => {
                return Some(candidate.span().start().line);
            }
            syn::Item::Enum(candidate) if kind == "enum" && candidate.ident == name => {
                return Some(candidate.span().start().line);
            }
            syn::Item::Union(candidate) if kind == "union" && candidate.ident == name => {
                return Some(candidate.span().start().line);
            }
            syn::Item::Const(candidate) if kind == "const" && candidate.ident == name => {
                return Some(candidate.span().start().line);
            }
            syn::Item::Static(candidate) if kind == "static" && candidate.ident == name => {
                return Some(candidate.span().start().line);
            }
            syn::Item::Type(candidate) if kind == "type" && candidate.ident == name => {
                return Some(candidate.span().start().line);
            }
            syn::Item::Trait(candidate) if kind == "trait" && candidate.ident == name => {
                return Some(candidate.span().start().line);
            }
            syn::Item::Impl(candidate) => {
                if matches!(kind, "method" | "assoc-const" | "assoc-type")
                    && owner.is_some_and(|want| syn_simple_name(&candidate.self_ty) == want)
                    && let Some(line) = find_assoc_line(&candidate.items, kind, name)
                {
                    return Some(line);
                }
            }
            syn::Item::Trait(candidate) => {
                if kind == "trait-method"
                    && owner.is_some_and(|want| candidate.ident == want)
                    && let Some(line) = find_trait_method_line(&candidate.items, name)
                {
                    return Some(line);
                }
            }
            _ => {}
        }
    }
    None
}

/// 1-based line of the associated item `name` of `kind`.
fn find_assoc_line(items: &[syn::ImplItem], kind: &str, name: &str) -> Option<usize> {
    for item in items {
        match item {
            syn::ImplItem::Fn(candidate) if kind == "method" && candidate.sig.ident == name => {
                return Some(candidate.span().start().line);
            }
            syn::ImplItem::Const(candidate) if kind == "assoc-const" && candidate.ident == name => {
                return Some(candidate.span().start().line);
            }
            syn::ImplItem::Type(candidate) if kind == "assoc-type" && candidate.ident == name => {
                return Some(candidate.span().start().line);
            }
            _ => {}
        }
    }
    None
}

/// 1-based line of the trait method `name`.
fn find_trait_method_line(items: &[syn::TraitItem], name: &str) -> Option<usize> {
    for item in items {
        if let syn::TraitItem::Fn(candidate) = item
            && candidate.sig.ident == name
        {
            return Some(candidate.span().start().line);
        }
    }
    None
}

/// Shortest readable name of a self type: the last path segment, or
/// the normalized text when it is not a plain path.
fn syn_simple_name(ty: &syn::Type) -> String {
    match ty {
        syn::Type::Path(typed) if typed.qself.is_none() => typed
            .path
            .segments
            .last()
            .map(|segment| segment.ident.to_string())
            .unwrap_or_else(|| normalize_ws(&ty.to_token_stream().to_string())),
        syn::Type::Reference(reference) => syn_simple_name(&reference.elem),
        _ => normalize_ws(&ty.to_token_stream().to_string()),
    }
}

/// Join a module path and an item name.
fn join_path(module: &[String], name: &str) -> String {
    if module.is_empty() {
        name.to_owned()
    } else {
        format!("{}::{name}", module.join("::"))
    }
}

/// Owner name of an `impl` block from its source self type: the last
/// path segment, through references, else the whole type text.
fn impl_owner(db: &dyn HirDatabase, imp: ra_ap_hir::Impl) -> String {
    let Some(source) = imp.source(db) else {
        return String::from("{unknown}");
    };
    let Some(self_ty) = source.value.self_ty() else {
        return String::from("{unknown}");
    };
    simple_type_name(&self_ty)
}

/// Last-segment name of a self type.
fn simple_type_name(ty: &ra_ap_syntax::ast::Type) -> String {
    match ty {
        ra_ap_syntax::ast::Type::PathType(path) => path
            .path()
            .and_then(|path| path.segment())
            .and_then(|segment| segment.name_ref())
            .map(|name| node_text(name.syntax()))
            .unwrap_or_else(|| node_text(ty.syntax())),
        ra_ap_syntax::ast::Type::RefType(reference) => match reference.ty() {
            Some(inner) => simple_type_name(&inner),
            None => node_text(ty.syntax()),
        },
        _ => node_text(ty.syntax()),
    }
}

/// Signature of a function from its syntax: qualifiers, name,
/// generics, parameters, return type and where clause.
fn fn_signature(func: &ra_ap_syntax::ast::Fn) -> String {
    let mut parts = Vec::new();
    if func.const_token().is_some() {
        parts.push("const".to_owned());
    }
    if func.async_token().is_some() {
        parts.push("async".to_owned());
    }
    if func.unsafe_token().is_some() {
        parts.push("unsafe".to_owned());
    }
    if let Some(abi) = func.abi() {
        parts.push(node_text(abi.syntax()));
    }
    parts.push("fn".to_owned());
    if let Some(name) = func.name() {
        parts.push(node_text(name.syntax()));
    }
    if let Some(generics) = func.generic_param_list() {
        parts.push(node_text(generics.syntax()));
    }
    if let Some(params) = func.param_list() {
        parts.push(node_text(params.syntax()));
    }
    if let Some(ret) = func.ret_type() {
        parts.push(node_text(ret.syntax()));
    }
    if let Some(where_clause) = func.where_clause() {
        parts.push(node_text(where_clause.syntax()));
    }
    parts.join(" ")
}

/// Offset of the first rendered token of a syntax node: the first
/// token `node_text` would keep. A node's range can start before its
/// content (notably the first node in a file, whose range covers
/// leading trivia), so item lines anchor here instead.
fn content_start(node: &SyntaxNode) -> ra_ap_syntax::TextSize {
    node.descendants_with_tokens()
        .filter_map(|element| element.into_token())
        .find(is_kept)
        .map(|token| token.text_range().start())
        .unwrap_or_else(|| node.text_range().start())
}

/// True for tokens the signatures keep: everything except trivia,
/// plus outer doc comments (which `syn` keeps as attributes).
fn is_kept(token: &ra_ap_syntax::SyntaxToken) -> bool {
    let kind = token.kind();
    if !kind.is_trivia() {
        return true;
    }
    if kind == ra_ap_syntax::SyntaxKind::COMMENT {
        let text = token.text();
        return (text.starts_with("///") && !text.starts_with("////"))
            || (text.starts_with("/**") && !text.starts_with("/***"));
    }
    false
}

/// Normalized text of a syntax node: non-trivia tokens joined with
/// single spaces, keeping outer doc comments (which `syn` keeps as
/// attributes) and dropping the rest.
fn node_text(node: &SyntaxNode) -> String {
    node.descendants_with_tokens()
        .filter_map(|element| element.into_token())
        .filter(is_kept)
        .map(|token| token.text().to_string())
        .collect::<Vec<_>>()
        .join(" ")
}

/// Syntax node of a definition with item text.
fn def_syntax(db: &dyn HirDatabase, def: ModuleDef) -> Option<SyntaxNode> {
    match def {
        ModuleDef::Adt(Adt::Struct(item)) => item
            .source(db)
            .map(|in_file| in_file.value.syntax().clone()),
        ModuleDef::Adt(Adt::Enum(item)) => item
            .source(db)
            .map(|in_file| in_file.value.syntax().clone()),
        ModuleDef::Adt(Adt::Union(item)) => item
            .source(db)
            .map(|in_file| in_file.value.syntax().clone()),
        ModuleDef::Const(item) => item
            .source(db)
            .map(|in_file| in_file.value.syntax().clone()),
        ModuleDef::Static(item) => item
            .source(db)
            .map(|in_file| in_file.value.syntax().clone()),
        ModuleDef::Trait(item) => item
            .source(db)
            .map(|in_file| in_file.value.syntax().clone()),
        ModuleDef::TypeAlias(item) => item
            .source(db)
            .map(|in_file| in_file.value.syntax().clone()),
        _ => None,
    }
}

/// Hir file of a definition's source, if it has one.
fn module_def_file_id(db: &dyn HirDatabase, def: ModuleDef) -> Option<ra_ap_hir::HirFileId> {
    match def {
        ModuleDef::Adt(Adt::Struct(item)) => item.source(db).map(|in_file| in_file.file_id),
        ModuleDef::Adt(Adt::Enum(item)) => item.source(db).map(|in_file| in_file.file_id),
        ModuleDef::Adt(Adt::Union(item)) => item.source(db).map(|in_file| in_file.file_id),
        ModuleDef::Const(item) => item.source(db).map(|in_file| in_file.file_id),
        ModuleDef::Static(item) => item.source(db).map(|in_file| in_file.file_id),
        ModuleDef::Trait(item) => item.source(db).map(|in_file| in_file.file_id),
        ModuleDef::TypeAlias(item) => item.source(db).map(|in_file| in_file.file_id),
        _ => None,
    }
}

/// One glob leaf found by the side pass.
#[derive(Clone)]
struct GlobLeaf {
    /// Full path segments before the `*` (leading `crate`/`self`/
    /// `super` runs kept for the resolver).
    segments: Vec<String>,
    /// Normalized `use` text (the signature).
    signature: String,
    /// Display file of the `use` item (leaves expand after every
    /// file of the module is visited).
    file: String,
    /// 1-based line of the `use` item.
    line: usize,
    /// Inline-module stack of the `use` item.
    stack: Vec<String>,
    /// True for `pub` globs (emitted, or a typed refusal when the
    /// target does not resolve); private globs only extend the shadow
    /// set, never the inventory.
    public: bool,
}

/// A resolved glob target: a module or an enum (variants). Trait
/// globs are unstable (`use` of trait associated items, E0658) and
/// refuse as unresolvable, like anything else that is not globbable.
enum GlobTarget {
    Module(Module),
    Enum(Enum),
}

/// The textual side pass over one home module: re-export leaves,
/// `extern crate` declarations, trait aliases and `#[macro_export]`
/// macros. Import state is shared across the module's files, so
/// fragments of one module shadow each other exactly like the
/// compiler resolves them (no duplicates, no private leaks).
struct SidePass<'a, 'b> {
    lister: &'a Lister<'a>,
    /// Home module path for this pass.
    home: &'a [String],
    /// Display file of the file currently visited.
    file: String,
    items: &'b mut Vec<ApiItem>,
    /// Leaf paths already emitted (named leaves shadow glob names).
    /// Shared crate-wide: paths are fully qualified, so modules
    /// cannot shadow each other, while fragments of one module
    /// shadow exactly like the compiler resolves them.
    covered: &'b mut HashSet<String>,
    /// Privately imported paths (explicit imports shadow glob names
    /// regardless of visibility, and the supplement must not leak
    /// them as public API). Shared crate-wide, like `covered`.
    hidden: &'b mut HashSet<String>,
    /// Collected glob leaves (expanded after all files are visited).
    globs: Vec<GlobLeaf>,
    /// Inline-module stack during the visit.
    stack: Vec<String>,
}

impl Lister<'_> {
    /// Run the side passes grouped by home module, in three phases:
    /// first every file is visited (textual leaves cover glob and
    /// supplement names), then each home expands its globs, then
    /// each home supplements. Import state is shared crate-wide:
    /// paths are fully qualified, so modules cannot shadow each
    /// other, while fragments of one module shadow exactly like the
    /// compiler resolves them (no duplicates, no private leaks).
    /// Supplements run last so textual and glob rows always win.
    fn list_side_passes(&self, items: &mut Vec<ApiItem>) -> Result<(), ArchError> {
        let mut by_home: BTreeMap<&Vec<String>, Vec<&PathBuf>> = BTreeMap::new();
        for (file, paths) in &self.homes {
            for home in paths {
                by_home.entry(home).or_default().push(file);
            }
        }
        let mut covered = HashSet::new();
        let mut hidden = HashSet::new();
        let mut collected: BTreeMap<Vec<String>, Vec<GlobLeaf>> = BTreeMap::new();
        for (home, files) in by_home {
            let mut pass = SidePass {
                lister: self,
                home: home.as_slice(),
                file: String::new(),
                items: &mut *items,
                covered: &mut covered,
                hidden: &mut hidden,
                globs: Vec::new(),
                stack: Vec::new(),
            };
            for file in files {
                let disk = self.side_pass_disk(file);
                let text = read_source(&disk)?;
                let parsed = syn::parse_file(&text).map_err(|error| {
                    ArchError::parse(disk.display().to_string(), error)
                })?;
                pass.file = self.loaded.display(file).display().to_string();
                pass.stack.clear();
                pass.visit_file(&parsed);
            }
            collected.insert(home.to_vec(), std::mem::take(&mut pass.globs));
        }
        for (home, globs) in &collected {
            let mut pass = SidePass {
                lister: self,
                home: home.as_slice(),
                file: String::new(),
                items: &mut *items,
                covered: &mut covered,
                hidden: &mut hidden,
                globs: globs.clone(),
                stack: Vec::new(),
            };
            pass.expand_globs()?;
        }
        for home in collected.keys() {
            let mut pass = SidePass {
                lister: self,
                home: home.as_slice(),
                file: String::new(),
                items: &mut *items,
                covered: &mut covered,
                hidden: &mut hidden,
                globs: Vec::new(),
                stack: Vec::new(),
            };
            pass.emit_supplements();
        }
        Ok(())
    }

    /// The on-disk file behind a display path.
    fn side_pass_disk(&self, display: &Path) -> PathBuf {
        if let Some(single) = &self.loaded.single {
            return single.clone();
        }
        if display.is_absolute() {
            return display.to_path_buf();
        }
        self.loaded.base.join(display)
    }
}

impl SidePass<'_, '_> {
    /// Module path of the current inline stack under this home.
    fn stack_path(&self) -> Vec<String> {
        let mut path = self.home.to_vec();
        path.extend(self.stack.iter().cloned());
        path
    }

    /// Expand the collected glob leaves after the visit.
    fn expand_globs(&mut self) -> Result<(), ArchError> {
        let globs = std::mem::take(&mut self.globs);
        for leaf in globs {
            self.expand_glob(&leaf)?;
        }
        Ok(())
    }

    /// Expand one glob leaf into the names it imports. Explicit
    /// entries (named leaves, private imports, declarations) shadow
    /// glob names, matching name resolution. Public globs with an
    /// unresolvable target refuse; private ones only extend the
    /// shadow set.
    fn expand_glob(&mut self, leaf: &GlobLeaf) -> Result<(), ArchError> {
        let mut path = self.home.to_vec();
        path.extend(leaf.stack.iter().cloned());
        let Some(module) = self.lister.modules.get(&path).map(|info| info.module) else {
            return Ok(());
        };
        let Some(target) = self.resolve_target(module, &leaf.segments) else {
            if !leaf.public {
                return Ok(());
            }
            return Err(ArchError::Unsupported {
                file: leaf.file.clone(),
                line: leaf.line,
                kind: "unresolved glob re-export".to_owned(),
            });
        };
        let db = self.lister.db();
        let declared: HashSet<ModuleDef> = module.declarations(db).into_iter().collect();
        let importing: HashMap<String, Vec<ModuleDef>> = {
            let mut map: HashMap<String, Vec<ModuleDef>> = HashMap::new();
            for (name, def) in module.scope(db, None) {
                let ra_ap_hir::ScopeDef::ModuleDef(target) = def else {
                    continue;
                };
                map.entry(self.lister.name(&name)).or_default().push(target);
            }
            map
        };
        let mut names = self.target_names(target, module);
        names.sort();
        names.dedup();
        for name in names {
            let mut full = path.clone();
            full.push(name.clone());
            let joined = full.join("::");
            if self.covered.contains(&joined) || self.hidden.contains(&joined) {
                continue;
            }
            // A declaration of the same name in the importing module
            // shadows the glob.
            if importing
                .get(&name)
                .is_some_and(|defs| defs.iter().any(|def| declared.contains(def)))
            {
                continue;
            }
            if leaf.public {
                self.covered.insert(joined.clone());
                self.items.push(ApiItem {
                    path: joined,
                    kind: "use".to_owned(),
                    signature: leaf.signature.clone(),
                    file: leaf.file.clone(),
                    line: leaf.line,
                });
            } else {
                self.hidden.insert(joined);
            }
        }
        Ok(())
    }

    /// Names a glob target exports: scope names visible from the
    /// importing module that stay public through the re-export, or
    /// enum variants. A `pub use` glob over a parent-private name
    /// compiles but keeps the import private (E0603), so such names
    /// never list.
    fn target_names(&self, target: GlobTarget, from: Module) -> Vec<String> {
        let db = self.lister.db();
        let defs: Vec<(String, ModuleDef)> = match target {
            GlobTarget::Module(module) => module
                .scope(db, Some(from))
                .into_iter()
                .filter_map(|(name, def)| match def {
                    ra_ap_hir::ScopeDef::ModuleDef(target) => {
                        Some((self.lister.name(&name), target))
                    }
                    _ => None,
                })
                .collect(),
            GlobTarget::Enum(enumeration) => enumeration
                .variants(db)
                .into_iter()
                .map(|variant| {
                    (
                        self.lister.name(&variant.name(db)),
                        ModuleDef::EnumVariant(variant),
                    )
                })
                .collect(),
        };
        defs.into_iter()
            .filter(|(_, def)| self.glob_public(*def))
            .map(|(name, _)| name)
            .collect()
    }

    /// True when a glob-imported definition stays public through a
    /// `pub use` re-export: unrestricted `pub` on the definition
    /// itself (variants inherit the enum's). Importing modules are
    /// always public-chained (private ones never collect uses), so
    /// on valid code the chain follows; macros and builtins stay
    /// lenient, as before.
    fn glob_public(&self, def: ModuleDef) -> bool {
        let db = self.lister.db();
        match def {
            ModuleDef::Module(module) => module.visibility(db) == Visibility::Public,
            ModuleDef::Function(function) => function.visibility(db) == Visibility::Public,
            ModuleDef::Adt(Adt::Struct(item)) => item.visibility(db) == Visibility::Public,
            ModuleDef::Adt(Adt::Enum(item)) => item.visibility(db) == Visibility::Public,
            ModuleDef::Adt(Adt::Union(item)) => item.visibility(db) == Visibility::Public,
            ModuleDef::Const(item) => item.visibility(db) == Visibility::Public,
            ModuleDef::Static(item) => item.visibility(db) == Visibility::Public,
            ModuleDef::Trait(item) => item.visibility(db) == Visibility::Public,
            ModuleDef::TypeAlias(item) => item.visibility(db) == Visibility::Public,
            ModuleDef::EnumVariant(variant) => {
                variant.parent_enum(db).visibility(db) == Visibility::Public
            }
            ModuleDef::Macro(_) | ModuleDef::BuiltinType(_) => true,
        }
    }

    /// Resolve a glob target path: leading `crate`/`self`/`super` runs
    /// select the base, intermediate segments descend through child
    /// modules by unescaped name, and the final segment may name a
    /// module or an enum. Anything else (including an empty path)
    /// resolves nowhere.
    fn resolve_target(&self, module: Module, segments: &[String]) -> Option<GlobTarget> {
        if segments.is_empty() {
            return None;
        }
        let db = self.lister.db();
        let (base, rest) = match segments.first().map(String::as_str) {
            Some("crate") => (module.crate_root(db), &segments[1..]),
            Some("self") => (module, &segments[1..]),
            Some("super") => {
                let mut current = module;
                let mut rest = segments;
                while rest.first().is_some_and(|first| first == "super") {
                    current = current.parent(db)?;
                    rest = &rest[1..];
                }
                (current, rest)
            }
            _ => (module, segments),
        };
        if rest.is_empty() {
            // `use crate::*`, `use self::*`, `use super::*`: the base
            // module itself.
            return Some(GlobTarget::Module(base));
        }
        let mut current = base;
        for segment in &rest[..rest.len() - 1] {
            current = child_module(db, current, segment)?;
        }
        let last = &rest[rest.len() - 1];
        current.scope(db, None).into_iter().find_map(|(name, def)| {
            if name.as_str() != last {
                return None;
            }
            match def {
                ra_ap_hir::ScopeDef::ModuleDef(ModuleDef::Module(child)) => {
                    Some(GlobTarget::Module(child))
                }
                ra_ap_hir::ScopeDef::ModuleDef(ModuleDef::Adt(Adt::Enum(enumeration))) => {
                    Some(GlobTarget::Enum(enumeration))
                }
                _ => None,
            }
        })
    }

    /// Emit macro-generated re-exports for the home scope and its
    /// inline descendant scopes: scope imports with no textual leaf
    /// and no glob expansion, aliasing their target. File-module
    /// descendants supplement through their own passes; block scopes
    /// never do (body imports are not API).
    fn emit_supplements(&mut self) {
        let mut scopes = vec![self.home.to_vec()];
        for (path, info) in &self.lister.modules {
            if path.len() > self.home.len()
                && path.starts_with(self.home)
                && !info.is_file_module
                && !info.is_block
            {
                scopes.push(path.clone());
            }
        }
        scopes.sort();
        scopes.dedup();
        for scope in scopes {
            self.emit_supplement(&scope);
        }
    }

    /// Emit macro-generated re-exports of one scope: scope imports
    /// with no textual leaf and no glob expansion, aliasing their
    /// target. Only public scopes supplement, and only names
    /// visible from the crate root list (macro-generated private
    /// imports stay out everywhere except the root scope itself,
    /// where they are a documented leniency).
    fn emit_supplement(&mut self, scope: &[String]) {
        if !self.lister.public_paths.contains(scope) {
            return;
        }
        let db = self.lister.db();
        let Some(module) = self.lister.modules.get(scope).map(|info| info.module) else {
            return;
        };
        let root = self.lister.loaded.krate.root_module(db);
        for (name, def) in module.scope(db, Some(root)) {
            let ra_ap_hir::ScopeDef::ModuleDef(target) = def else {
                continue;
            };
            if matches!(target, ModuleDef::Module(_)) {
                continue;
            }
            let leaf = self.lister.name(&name);
            let path = join_path(scope, &leaf);
            if self.covered.contains(&path) || self.hidden.contains(&path) {
                continue;
            }
            // A name resolving to this scope's own declaration under
            // the same name is the declaration itself, not an import
            // (glob shadowing). Aliases and same-name re-exports of
            // other scopes' items still emit.
            let declared_here = target.module(db) == Some(module)
                && self
                    .lister
                    .def_kind_name(target)
                    .is_some_and(|(_, def_name)| def_name == leaf);
            if declared_here {
                continue;
            }
            self.covered.insert(path.clone());
            let Some((signature, file, line)) = self.lister.target_text(target) else {
                continue;
            };
            self.items.push(ApiItem {
                path,
                kind: "use".to_owned(),
                signature,
                file,
                line,
            });
        }
    }
}

/// One child module step of glob resolution, by unescaped name.
fn child_module(db: &dyn HirDatabase, module: Module, segment: &str) -> Option<Module> {
    module.scope(db, None).into_iter().find_map(|(name, def)| {
        if name.as_str() != segment {
            return None;
        }
        match def {
            ra_ap_hir::ScopeDef::ModuleDef(ModuleDef::Module(child)) => Some(child),
            _ => None,
        }
    })
}

impl<'ast> Visit<'ast> for SidePass<'_, '_> {
    fn visit_item_use(&mut self, node: &'ast syn::ItemUse) {
        // Uses in private modules are invisible under every path and
        // need no record: their supplement never runs.
        if !self.lister.public_paths.contains(&self.stack_path()) {
            return;
        }
        let public = is_public(&node.vis);
        let signature = normalize_ws(&node.to_token_stream().to_string());
        let line = node.span().start().line;
        let mut leaves = Vec::new();
        collect_use_leaves(&node.tree, &mut Vec::new(), &mut leaves);
        for (name, glob, segments) in leaves {
            if glob {
                self.globs.push(GlobLeaf {
                    segments,
                    signature: signature.clone(),
                    file: self.file.clone(),
                    line,
                    stack: self.stack.clone(),
                    public,
                });
                continue;
            }
            let mut path = self.stack_path();
            path.push(name);
            let joined = path.join("::");
            if public {
                self.covered.insert(joined.clone());
                self.items.push(ApiItem {
                    path: joined,
                    kind: "use".to_owned(),
                    signature: signature.clone(),
                    file: self.file.clone(),
                    line,
                });
            } else {
                self.hidden.insert(joined);
            }
        }
    }

    fn visit_item_mod(&mut self, node: &'ast syn::ItemMod) {
        if let Some((_, content)) = &node.content {
            self.stack.push(node.ident.to_string());
            for item in content {
                self.visit_item(item);
            }
            self.stack.pop();
        }
    }

    fn visit_block(&mut self, _node: &'ast syn::Block) {
        // Bodies are not module scope: a function-body import must
        // neither emit nor shadow module-level names (the previous
        // inventory never descended into bodies either).
    }

    fn visit_item_trait_alias(&mut self, node: &'ast syn::ItemTraitAlias) {
        if is_public(&node.vis) && self.lister.public_paths.contains(&self.stack_path()) {
            let signature = normalize_ws(&node.to_token_stream().to_string());
            let line = node.span().start().line;
            let mut path = self.stack_path();
            path.push(node.ident.to_string());
            self.items.push(ApiItem {
                path: path.join("::"),
                kind: "trait-alias".to_owned(),
                signature,
                file: self.file.clone(),
                line,
            });
        }
    }

    fn visit_item_macro(&mut self, node: &'ast syn::ItemMacro) {
        // Only `#[macro_export]` macros escape their module, and they
        // land at the crate root whatever module defines them.
        let exported = node
            .attrs
            .iter()
            .any(|attr| attr.path().is_ident("macro_export"));
        if exported {
            let name = node
                .ident
                .as_ref()
                .map(ToString::to_string)
                .unwrap_or_else(|| "macro".to_owned());
            let signature = normalize_ws(&node.to_token_stream().to_string());
            let line = node.span().start().line;
            self.items.push(ApiItem {
                path: name,
                kind: "macro".to_owned(),
                signature,
                file: self.file.clone(),
                line,
            });
        }
    }

    fn visit_item_extern_crate(&mut self, node: &'ast syn::ItemExternCrate) {
        if is_public(&node.vis) && self.lister.public_paths.contains(&self.stack_path()) {
            let name = node
                .rename
                .as_ref()
                .map(|(_, renamed)| renamed.to_string())
                .unwrap_or_else(|| node.ident.to_string());
            let signature = normalize_ws(&node.to_token_stream().to_string());
            let line = node.span().start().line;
            let mut path = self.stack_path();
            path.push(name);
            self.items.push(ApiItem {
                path: path.join("::"),
                kind: "extern-crate".to_owned(),
                signature,
                file: self.file.clone(),
                line,
            });
        }
    }
}

fn is_public(vis: &syn::Visibility) -> bool {
    matches!(vis, syn::Visibility::Public(_))
}

/// Strip the raw-identifier marker for resolver lookup.
fn unescaped(name: &str) -> String {
    name.strip_prefix("r#").unwrap_or(name).to_owned()
}

/// Map refusal display paths to the disk paths this inventory
/// reports everywhere else.
fn map_unsupported_display(loaded: &Loaded, error: ArchError) -> ArchError {
    match error {
        ArchError::Unsupported { file, line, kind } => ArchError::Unsupported {
            file: loaded.display(Path::new(&file)).display().to_string(),
            line,
            kind,
        },
        other => other,
    }
}

/// One collected leaf per `pub use` entry: the display name, whether it
/// is a glob, and the glob target segments (empty unless glob).
fn collect_use_leaves(
    tree: &syn::UseTree,
    prefix: &mut Vec<String>,
    out: &mut Vec<(String, bool, Vec<String>)>,
) {
    match tree {
        syn::UseTree::Name(name) => out.push((name.ident.to_string(), false, Vec::new())),
        syn::UseTree::Rename(rename) => out.push((rename.rename.to_string(), false, Vec::new())),
        syn::UseTree::Glob(_) => out.push((String::new(), true, prefix.clone())),
        syn::UseTree::Path(path) => {
            // Resolution spelling: raw identifiers match the
            // unescaped resolver names (emitted names keep the
            // marker; only glob segments flow through here).
            prefix.push(unescaped(&path.ident.to_string()));
            collect_use_leaves(&path.tree, prefix, out);
            prefix.pop();
        }
        syn::UseTree::Group(group) => {
            for tree in &group.items {
                collect_use_leaves(tree, prefix, out);
            }
        }
    }
}
