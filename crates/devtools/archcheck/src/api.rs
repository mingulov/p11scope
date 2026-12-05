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
use ra_ap_cfg::CfgOptions;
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

use crate::expansion::{ExpansionInput, ExpansionUse, collect_expansion_uses};
use crate::ra_cfg::memory_cfg;
use crate::ra_tree::{
    MemoryFile, RaInventory, absolutize, load_cargo, load_memory, load_source_dir, same_file,
};
use crate::{ArchError, normalize_ws, read_source, unescape_raw};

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
    lister.list_modules(&mut items)?;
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
    fn list_modules(&self, items: &mut Vec<ApiItem>) -> Result<(), ArchError> {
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
                let (file, line) = self.module_position(&info)?;
                items.push(ApiItem {
                    path: info.path.join("::"),
                    kind: "mod".to_owned(),
                    signature: format!("pub mod {last}"),
                    file,
                    line,
                });
            }
            for def in info.module.declarations(db) {
                self.list_declaration(&info.path, def, items)?;
            }
            for imp in info.module.impl_defs(db) {
                self.list_impl(&info.path, imp, items)?;
            }
        }
        Ok(())
    }

    /// One declared definition, if publicly visible. Child modules come
    /// from the module walk, variants are never API, and macros come
    /// from the `#[macro_export]` side pass.
    fn list_declaration(
        &self,
        module: &[String],
        def: ModuleDef,
        items: &mut Vec<ApiItem>,
    ) -> Result<(), ArchError> {
        let db = self.db();
        let Some((kind, name)) = self.def_kind_name(def) else {
            return Ok(());
        };
        if def.visibility(db) != Visibility::Public {
            return Ok(());
        }
        // Trait aliases (`trait X = ...;`) have no item list; the
        // side pass owns them as `trait-alias`.
        if let ModuleDef::Trait(trait_) = def
            && trait_
                .source(db)
                .is_some_and(|source| source.value.assoc_item_list().is_none())
        {
            return Ok(());
        }
        let Some((signature, file, line)) = self.item_text(module, def, kind, &name, None)? else {
            return Ok(());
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
                )?
                else {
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
        Ok(())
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
    fn list_impl(
        &self,
        module: &[String],
        imp: ra_ap_hir::Impl,
        items: &mut Vec<ApiItem>,
    ) -> Result<(), ArchError> {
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
                    )?
                    else {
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
                    )?
                    else {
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
                    )?
                    else {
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
        Ok(())
    }

    /// File/line of a module definition: the `mod` declaration site
    /// for file modules (like the previous inventory), the definition
    /// site for inline modules and as a fallback.
    fn module_position(
        &self,
        info: &crate::ra_tree::ModuleInfo,
    ) -> Result<(String, usize), ArchError> {
        if info.is_file_module
            && !info.path.is_empty()
            && let Some((file, line)) = self.decl_site(&info.path)?
        {
            return Ok((file, line));
        }
        match &info.file {
            Some(file) => {
                let display = self.loaded.display(file).display().to_string();
                if info.line != 0 {
                    return Ok((display, info.line));
                }
                // `include!` content reports line 0: resolve the module
                // line from the fragment text (staying at 0 when the
                // module has no textual site there).
                let line = self.fragment_mod_line(file, &info.path)?.unwrap_or(0);
                Ok((display, line))
            }
            None => Ok((String::new(), 0)),
        }
    }

    /// 1-based line of the inline module at `path` inside the fragment
    /// display file. The including-module prefix is not in the
    /// fragment, so every suffix stack is tried, longest first;
    /// `None` when the module has no textual site there.
    fn fragment_mod_line(
        &self,
        display: &Path,
        path: &[String],
    ) -> Result<Option<usize>, ArchError> {
        let Some(leaf) = path.last() else {
            return Ok(None);
        };
        let disk = self.side_pass_disk(display);
        let Ok(text) = read_source(&disk) else {
            return Ok(None);
        };
        let Ok(parsed) = syn::parse_file(&text) else {
            return Ok(None);
        };
        let cfg = self.loaded.inventory.cfg_options();
        let display = self.loaded.display(display).display().to_string();
        for start in 0..path.len() {
            match find_mod_line(&parsed.items, &path[start..path.len() - 1], leaf, cfg) {
                Ok(Some(line)) => return Ok(Some(line)),
                Ok(None) => continue,
                Err(predicate) => {
                    return Err(self.position_refusal(display.clone(), predicate));
                }
            }
        }
        Ok(None)
    }

    /// Typed refusal for a position search that cannot prove a
    /// predicate: `file` names the searched file in display form.
    fn position_refusal(&self, file: String, line: usize) -> ArchError {
        ArchError::Unsupported {
            file,
            line,
            kind: crate::RefusalKind::InvalidCfg,
        }
    }

    /// The `mod name;` declaration site of the file module at `path`:
    /// the parent file plus the declaration line, found textually.
    /// `None` when the declaration is not textual (macro-generated
    /// modules) or the parent cannot be parsed.
    fn decl_site(&self, path: &[String]) -> Result<Option<(String, usize)>, ArchError> {
        let (parent, name) = path.split_at(path.len() - 1);
        let Some(leaf) = name.first() else {
            return Ok(None);
        };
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
        let Ok(text) = read_source(&disk) else {
            return Ok(None);
        };
        let Ok(parsed) = syn::parse_file(&text) else {
            return Ok(None);
        };
        let display = self.loaded.display(&parent_file).display().to_string();
        let cfg = self.loaded.inventory.cfg_options();
        let line = find_mod_decl(&parsed.items, &parent[stack_start..], leaf, cfg)
            .map_err(|predicate| self.position_refusal(display.clone(), predicate))?;
        Ok(line.map(|line| (display, line)))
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
    ) -> Result<Option<(String, String, usize)>, ArchError> {
        if matches!(def, ModuleDef::Function(_)) {
            return self.function_text(module, def, kind, name, owner);
        }
        let db = self.db();
        let Some(node) = def_syntax(db, def) else {
            return Ok(None);
        };
        let Some(file_id) = module_def_file_id(db, def) else {
            return Ok(None);
        };
        let start = content_start(&node);
        let start: u32 = start.into();
        let Some((file, line)) = self.position(module, file_id, start, kind, name, owner)? else {
            return Ok(None);
        };
        Ok(Some((
            node_text(&node),
            self.loaded.display(&file).display().to_string(),
            line,
        )))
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
    ) -> Result<Option<(String, String, usize)>, ArchError> {
        let ModuleDef::Function(function) = def else {
            return Ok(None);
        };
        let db = self.db();
        let Some(source) = function.source(db) else {
            return Ok(None);
        };
        let signature = fn_signature(&source.value);
        let start: u32 = content_start(source.value.syntax()).into();
        let Some((file, line)) = self.position(module, source.file_id, start, kind, name, owner)?
        else {
            return Ok(None);
        };
        Ok(Some((
            signature,
            self.loaded.display(&file).display().to_string(),
            line,
        )))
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
    ) -> Result<Option<(PathBuf, usize)>, ArchError> {
        let Some((file, line)) = self.loaded.inventory.origin_of(file_id, start) else {
            return Ok(None);
        };
        if line != 0 {
            return Ok(Some((file, line)));
        }
        if let Some(found) = self.fragment_line(&file, module, kind, name, owner)? {
            return Ok(Some((file, found)));
        }
        Ok(self.loaded.inventory.origin_of_call_site(file_id, start))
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
    ) -> Result<Option<usize>, ArchError> {
        let disk = self.side_pass_disk(display);
        let Ok(text) = read_source(&disk) else {
            return Ok(None);
        };
        let Ok(parsed) = syn::parse_file(&text) else {
            return Ok(None);
        };
        let Some(homes) = self.homes.get(display) else {
            return Ok(None);
        };
        let cfg = self.loaded.inventory.cfg_options();
        let display_file = self.loaded.display(display).display().to_string();
        for home in homes {
            let Some(stack) = module.strip_prefix(home.as_slice()) else {
                continue;
            };
            match find_item_line(&parsed.items, kind, name, owner, stack, cfg) {
                Ok(Some(line)) => return Ok(Some(line)),
                Ok(None) => continue,
                Err(predicate) => {
                    return Err(self.position_refusal(display_file.clone(), predicate));
                }
            }
        }
        Ok(None)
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
    fn target_text(&self, target: ModuleDef) -> Result<Option<(String, String, usize)>, ArchError> {
        let Some((kind, name)) = self.def_kind_name(target) else {
            return Ok(None);
        };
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
            | ModuleDef::BuiltinType(_) => Ok(None),
        }
    }
}

/// Descend `stack` of inline modules, returning the items at the
/// bottom. Skips cfg-dead twins (same name, another branch);
/// `Err` is a predicate line that cannot be proved.
fn descend_stack<'a>(
    mut items: &'a [syn::Item],
    stack: &[String],
    cfg: &CfgOptions,
) -> Result<Option<&'a [syn::Item]>, usize> {
    for frame in stack {
        let mut descended = None;
        for item in items {
            if let syn::Item::Mod(candidate) = item
                && candidate.ident == frame.as_str()
                && let Some((_, content)) = &candidate.content
                && crate::ra_cfg::cfg_live(&candidate.attrs, candidate.span().start().line, cfg)?
            {
                descended = Some(content.as_slice());
                break;
            }
        }
        let Some(next) = descended else {
            return Ok(None);
        };
        items = next;
    }
    Ok(Some(items))
}

/// 1-based line of the `mod leaf;` declaration under `items`,
/// descending the inline `stack` first. First live match wins;
/// cfg-dead twins are skipped, unprovable predicates refuse.
fn find_mod_decl(
    items: &[syn::Item],
    stack: &[String],
    leaf: &str,
    cfg: &CfgOptions,
) -> Result<Option<usize>, usize> {
    let Some(items) = descend_stack(items, stack, cfg)? else {
        return Ok(None);
    };
    for item in items {
        if let syn::Item::Mod(candidate) = item
            && candidate.content.is_none()
            && candidate.ident == leaf
            && crate::ra_cfg::cfg_live(&candidate.attrs, candidate.span().start().line, cfg)?
        {
            return Ok(Some(candidate.span().start().line));
        }
    }
    Ok(None)
}

/// 1-based line of the inline `mod leaf { ... }` under `items`,
/// descending the inline `stack` first. First match wins; duplicates
/// would not compile.
fn find_mod_line(
    items: &[syn::Item],
    stack: &[String],
    leaf: &str,
    cfg: &CfgOptions,
) -> Result<Option<usize>, usize> {
    let Some(items) = descend_stack(items, stack, cfg)? else {
        return Ok(None);
    };
    for item in items {
        if let syn::Item::Mod(candidate) = item
            && candidate.content.is_some()
            && candidate.ident == leaf
            && crate::ra_cfg::cfg_live(&candidate.attrs, candidate.span().start().line, cfg)?
        {
            return Ok(Some(candidate.span().start().line));
        }
    }
    Ok(None)
}

/// 1-based line of the `(kind, name, owner)` item under `items`,
/// descending the inline `stack` first and then scanning that level
/// only (`impl` and trait bodies match by `owner`); `owner` is
/// ignored for the rest. Scoping by module path keeps same-named
/// items in sibling modules distinct.
/// Kind tag, name, attributes and line of a plain searchable item;
/// `None` for modules, uses, impls and the rest (descended or
/// searched separately).
fn item_kind_name(item: &syn::Item) -> Option<(&'static str, String, &[syn::Attribute], usize)> {
    let (kind, name, attrs, span) = match item {
        syn::Item::Fn(candidate) => (
            "fn",
            candidate.sig.ident.to_string(),
            &candidate.attrs[..],
            candidate.span(),
        ),
        syn::Item::Struct(candidate) => (
            "struct",
            candidate.ident.to_string(),
            &candidate.attrs[..],
            candidate.span(),
        ),
        syn::Item::Enum(candidate) => (
            "enum",
            candidate.ident.to_string(),
            &candidate.attrs[..],
            candidate.span(),
        ),
        syn::Item::Union(candidate) => (
            "union",
            candidate.ident.to_string(),
            &candidate.attrs[..],
            candidate.span(),
        ),
        syn::Item::Const(candidate) => (
            "const",
            candidate.ident.to_string(),
            &candidate.attrs[..],
            candidate.span(),
        ),
        syn::Item::Static(candidate) => (
            "static",
            candidate.ident.to_string(),
            &candidate.attrs[..],
            candidate.span(),
        ),
        syn::Item::Type(candidate) => (
            "type",
            candidate.ident.to_string(),
            &candidate.attrs[..],
            candidate.span(),
        ),
        syn::Item::Trait(candidate) => (
            "trait",
            candidate.ident.to_string(),
            &candidate.attrs[..],
            candidate.span(),
        ),
        _ => return None,
    };
    Some((kind, name, attrs, span.start().line))
}

/// Kind tag, name, attributes and line of a searchable associated
/// item; `None` for macros, verbatim entries and the rest.
fn assoc_kind_name(
    item: &syn::ImplItem,
) -> Option<(&'static str, String, &[syn::Attribute], usize)> {
    let (kind, name, attrs, span) = match item {
        syn::ImplItem::Fn(candidate) => (
            "method",
            candidate.sig.ident.to_string(),
            &candidate.attrs[..],
            candidate.span(),
        ),
        syn::ImplItem::Const(candidate) => (
            "assoc-const",
            candidate.ident.to_string(),
            &candidate.attrs[..],
            candidate.span(),
        ),
        syn::ImplItem::Type(candidate) => (
            "assoc-type",
            candidate.ident.to_string(),
            &candidate.attrs[..],
            candidate.span(),
        ),
        _ => return None,
    };
    Some((kind, name, attrs, span.start().line))
}

fn find_item_line(
    items: &[syn::Item],
    kind: &str,
    name: &str,
    owner: Option<&str>,
    stack: &[String],
    cfg: &CfgOptions,
) -> Result<Option<usize>, usize> {
    let Some(items) = descend_stack(items, stack, cfg)? else {
        return Ok(None);
    };
    for item in items {
        if let Some((item_kind, item_name, attrs, line)) = item_kind_name(item) {
            if item_kind == kind && item_name == name && crate::ra_cfg::cfg_live(attrs, line, cfg)?
            {
                return Ok(Some(line));
            }
            // Traits fall through: a trait item hosts trait-method
            // bodies below. Every other plain item matches only
            // itself.
            if !matches!(item, syn::Item::Trait(_)) {
                continue;
            }
        }
        match item {
            syn::Item::Impl(candidate) => {
                if matches!(kind, "method" | "assoc-const" | "assoc-type")
                    && owner.is_some_and(|want| syn_simple_name(&candidate.self_ty) == want)
                    && crate::ra_cfg::cfg_live(
                        &candidate.attrs,
                        candidate.span().start().line,
                        cfg,
                    )?
                    && let Some(line) = find_assoc_line(&candidate.items, kind, name, cfg)?
                {
                    return Ok(Some(line));
                }
            }
            syn::Item::Trait(candidate) => {
                if kind == "trait-method"
                    && owner.is_some_and(|want| candidate.ident == want)
                    && crate::ra_cfg::cfg_live(
                        &candidate.attrs,
                        candidate.span().start().line,
                        cfg,
                    )?
                    && let Some(line) = find_trait_method_line(&candidate.items, name, cfg)?
                {
                    return Ok(Some(line));
                }
            }
            _ => {}
        }
    }
    Ok(None)
}

/// 1-based line of the associated item `name` of `kind`; cfg-dead
/// twins are skipped, unprovable predicates refuse with their line.
fn find_assoc_line(
    items: &[syn::ImplItem],
    kind: &str,
    name: &str,
    cfg: &CfgOptions,
) -> Result<Option<usize>, usize> {
    for item in items {
        let Some((item_kind, item_name, attrs, line)) = assoc_kind_name(item) else {
            continue;
        };
        if item_kind != kind || item_name != name {
            continue;
        }
        if crate::ra_cfg::cfg_live(attrs, line, cfg)? {
            return Ok(Some(line));
        }
    }
    Ok(None)
}

/// 1-based line of the trait method `name`; cfg-dead twins are
/// skipped, unprovable predicates refuse with their line.
fn find_trait_method_line(
    items: &[syn::TraitItem],
    name: &str,
    cfg: &CfgOptions,
) -> Result<Option<usize>, usize> {
    for item in items {
        if let syn::TraitItem::Fn(candidate) = item
            && candidate.sig.ident == name
            && crate::ra_cfg::cfg_live(&candidate.attrs, candidate.span().start().line, cfg)?
        {
            return Ok(Some(candidate.span().start().line));
        }
    }
    Ok(None)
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
    /// First unevaluable-`cfg` refusal (visitors cannot fail, so the
    /// pass records it and the driver returns it after the visit).
    refused: Option<ArchError>,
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
                refused: None,
            };
            for file in files {
                let disk = self.side_pass_disk(file);
                let text = read_source(&disk)?;
                let parsed = syn::parse_file(&text)
                    .map_err(|error| ArchError::parse(disk.display().to_string(), error))?;
                pass.file = self.loaded.display(file).display().to_string();
                pass.stack.clear();
                pass.visit_file(&parsed);
                if let Some(error) = pass.refused.take() {
                    return Err(error);
                }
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
                refused: None,
            };
            pass.expand_globs()?;
        }
        for home in collected.keys() {
            let files: Vec<&PathBuf> = self
                .homes
                .iter()
                .filter(|(_, homes)| homes.contains(home))
                .map(|(file, _)| file)
                .collect();
            let display = |path: &Path| self.loaded.display(path);
            let input = ExpansionInput {
                inventory: &self.loaded.inventory,
                krate: self.loaded.krate,
                edition: self.edition,
                display: &display,
            };
            let expansions = collect_expansion_uses(&input, home, &files)?;
            let mut pass = SidePass {
                lister: self,
                home: home.as_slice(),
                file: String::new(),
                items: &mut *items,
                covered: &mut covered,
                hidden: &mut hidden,
                globs: Vec::new(),
                stack: Vec::new(),
                refused: None,
            };
            pass.emit_supplements(&expansions)?;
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

    /// Whether a textual item is compiled under the loaded
    /// configuration. Inactive items are skipped (never inventoried);
    /// a predicate that cannot be proved records a typed refusal
    /// for the driver (visitors cannot fail, `line` anchors it).
    fn item_live(&mut self, attrs: &[syn::Attribute], line: usize) -> bool {
        match crate::ra_cfg::cfg_live(attrs, line, self.lister.loaded.inventory.cfg_options()) {
            Ok(active) => active,
            Err(predicate) => {
                if self.refused.is_none() {
                    self.refused = Some(ArchError::Unsupported {
                        file: self.file.clone(),
                        line: predicate,
                        kind: crate::RefusalKind::InvalidCfg,
                    });
                }
                false
            }
        }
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
                kind: crate::RefusalKind::UnresolvedGlobReexport,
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
        self.target_defs(target, from)
            .into_iter()
            .filter(|(_, def)| self.glob_public(*def))
            .map(|(name, _)| name)
            .collect()
    }

    /// Scope names (with definitions) a glob target offers to the
    /// importing module: the unfiltered feed of [`target_names`](Self::target_names),
    /// shared with macro-generated glob attribution.
    fn target_defs(&self, target: GlobTarget, from: Module) -> Vec<(String, ModuleDef)> {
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
        defs
    }

    /// True when a glob-imported definition stays public through a
    /// `pub use` re-export: unrestricted `pub` on the definition
    /// itself, read once through [`ModuleDef::visibility`](ra_ap_hir::HasVisibility::visibility)
    /// (variants inherit the enum's, spelled out). Importing modules
    /// are always public-chained (private ones never collect uses),
    /// so on valid code the chain follows; macros and builtins stay
    /// lenient, as before.
    fn glob_public(&self, def: ModuleDef) -> bool {
        let db = self.lister.db();
        match def {
            ModuleDef::EnumVariant(variant) => {
                variant.parent_enum(db).visibility(db) == Visibility::Public
            }
            ModuleDef::Macro(_) | ModuleDef::BuiltinType(_) => true,
            def => def.visibility(db) == Visibility::Public,
        }
    }

    /// Resolve a glob target path: leading `crate`/`self`/`super` runs
    /// select the base (matched on source spelling, so a raw
    /// `r#crate` module never acts as the keyword), intermediate
    /// segments descend through child modules by unescaped name, and
    /// the final segment may name a module or an enum. Anything else
    /// (including an empty path) resolves nowhere.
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
            current = child_module(db, current, unescape_raw(segment))?;
        }
        let last = unescape_raw(&rest[rest.len() - 1]);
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

    /// Visibility of a supplement candidate from its generating
    /// expansion: explicit bindings shadow glob bindings, and
    /// contradictory bindings refuse (invalid code must not resolve
    /// silently either way).
    fn expansion_verdict(
        &self,
        scope: Module,
        leaf: &str,
        uses: &[ExpansionUse],
    ) -> Result<bool, ArchError> {
        let want = unescape_raw(leaf);
        let explicit: Vec<(bool, &ExpansionUse)> = uses
            .iter()
            .filter(|use_item| use_item.leaves.iter().any(|bound| bound.as_str() == want))
            .map(|use_item| (use_item.public, use_item))
            .collect();
        if !explicit.is_empty() {
            return Self::unanimous(&explicit);
        }
        let mut bindings = Vec::new();
        for use_item in uses {
            for segments in &use_item.globs {
                let Some(target) = self.resolve_target(scope, segments) else {
                    continue;
                };
                for (name, def) in self.target_defs(target, scope) {
                    if unescape_raw(&name) == want {
                        // A `pub` glob over a less-visible target
                        // keeps the import private (E0603), exactly
                        // like the textual glob filter.
                        bindings.push((use_item.public && self.glob_public(def), use_item));
                    }
                }
            }
        }
        if bindings.is_empty() {
            // No macro-generated binding: a textual or foreign
            // import the side passes did not model stays private
            // unless proven public.
            return Ok(false);
        }
        Self::unanimous(&bindings)
    }

    /// Shared visibility of bindings that must agree: unanimous
    /// `pub` lists, unanimous private hides, and any contradiction
    /// refuses at the disagreeing call site.
    fn unanimous(bindings: &[(bool, &ExpansionUse)]) -> Result<bool, ArchError> {
        let first = bindings[0].0;
        for (public, use_item) in &bindings[1..] {
            if *public != first {
                return Err(ArchError::Unsupported {
                    file: use_item.file.clone(),
                    line: use_item.line,
                    kind: crate::RefusalKind::ContradictedImportVisibility,
                });
            }
        }
        Ok(first)
    }

    /// Emit macro-generated re-exports for the home scope and its
    /// inline descendant scopes: scope imports with no textual leaf
    /// and no glob expansion, aliasing their target. File-module
    /// descendants supplement through their own passes; block scopes
    /// never do (body imports are not API). Each candidate lists only
    /// when its generating expansion says `pub`.
    fn emit_supplements(
        &mut self,
        expansions: &HashMap<Vec<String>, Vec<ExpansionUse>>,
    ) -> Result<(), ArchError> {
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
            self.emit_supplement(&scope, expansions)?;
        }
        Ok(())
    }

    /// Emit macro-generated re-exports of one scope: scope imports
    /// with no textual leaf and no glob expansion, aliasing their
    /// target. Only public scopes supplement, and only names whose
    /// generating expansion says `pub` list (macro-generated private
    /// imports stay out of every scope, the root included).
    fn emit_supplement(
        &mut self,
        scope: &[String],
        expansions: &HashMap<Vec<String>, Vec<ExpansionUse>>,
    ) -> Result<(), ArchError> {
        if !self.lister.public_paths.contains(scope) {
            return Ok(());
        }
        let db = self.lister.db();
        let Some(module) = self.lister.modules.get(scope).map(|info| info.module) else {
            return Ok(());
        };
        let root = self.lister.loaded.krate.root_module(db);
        // Expansion keys are unescaped; the scope path keeps source
        // spelling.
        let unescaped_scope: Vec<String> = scope
            .iter()
            .map(|segment| unescape_raw(segment).to_owned())
            .collect();
        let uses = expansions.get(&unescaped_scope);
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
            // Visibility comes from the generating expansion, never
            // from root reachability: a private import at the crate
            // root is root-visible but must not list.
            let uses = uses.map(Vec::as_slice).unwrap_or(&[]);
            if !self.expansion_verdict(module, &leaf, uses)? {
                continue;
            }
            self.covered.insert(path.clone());
            let Some((signature, file, line)) = self.lister.target_text(target)? else {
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
        Ok(())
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
        // cfg-dead imports are not compiled: never inventoried, and
        // an unprovable predicate refuses the whole listing.
        if !self.item_live(&node.attrs, node.span().start().line) {
            return;
        }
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
        if !self.item_live(&node.attrs, node.span().start().line) {
            return;
        }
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
        if !self.item_live(&node.attrs, node.span().start().line) {
            return;
        }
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
        if !self.item_live(&node.attrs, node.span().start().line) {
            return;
        }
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
        // `use a::{self}` binds the prefix name, not a phantom
        // `self` (a bare `use self;` binds nothing).
        syn::UseTree::Name(name) if name.ident == "self" => {
            if let Some(bound) = prefix.last() {
                out.push((bound.clone(), false, Vec::new()));
            }
        }
        syn::UseTree::Name(name) => out.push((name.ident.to_string(), false, Vec::new())),
        syn::UseTree::Rename(rename) => out.push((rename.rename.to_string(), false, Vec::new())),
        syn::UseTree::Glob(_) => out.push((String::new(), true, prefix.clone())),
        syn::UseTree::Path(path) => {
            // Source spelling: the resolver unescapes glob segments
            // itself, and `self` leaves bind the raw prefix name.
            prefix.push(path.ident.to_string());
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
