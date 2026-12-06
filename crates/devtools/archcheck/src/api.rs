// SPDX-License-Identifier: GPL-3.0-or-later
// SPDX-FileCopyrightText: 2026 Denis Mingulov <denis@mingulov.com>
//! Public API listing with signatures, for seam tables.
//!
//! [`public_items`] lists every unrestricted-`pub` item of a crate:
//! top-level functions, types, constants, statics, traits, re-exports
//! and modules, `pub` methods and associated items of `impl` blocks,
//! and the methods of `pub` traits.
//!
//! Resolved scopes are the source of truth: every emitted import row
//! is backed by a rust-analyzer DefMap scope entry (per-namespace
//! effective visibility plus import provenance), and everything the
//! sweep visits is either emitted or recorded under a proven skip
//! reason (the [`Ledger`] checks the balance mechanically).
//! Existence, visibility and namespace never come from text. Text
//! and syntax exist only to attach source positions and `use`
//! statements to already-resolved items, and for the loader-boundary
//! shapes rust-analyzer never resolves (`#[macro_export]` macros,
//! `extern crate` declarations, trait aliases, `thread_local!`
//! statics), which attribute by their fixed grammars.
//!
//! Anything unprovable refuses with a typed [`ArchError::Unsupported`]
//! instead of guessing: unresolvable imports and macros, visibility
//! contradictions, duplicate definitions, and unattributed scope
//! entries.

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

use crate::expansion::{ExpansionInput, collect_expansion_uses};
use crate::ra_cfg::memory_cfg;
use crate::ra_tree::{
    MemoryFile, RaInventory, absolutize, load_cargo, load_memory, load_source_dir, same_file,
};
use crate::scope_vis::{SlotNs, scope_entries};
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
    if let Err(error) = loaded.inventory.refuse_unresolved_macros(loaded.krate) {
        return Err(map_unsupported_display(&loaded, error));
    }
    let live_targets = validate_crate_cfg(&loaded)?;
    let mut items = Vec::new();
    let mut lister = Lister::new(&loaded, &live_targets)?;
    lister.list_modules(&mut items)?;
    lister.list_scopes(&mut items)?;
    lister.ledger.reconcile(&loaded)?;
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
    /// The on-disk file behind a display path.
    fn disk_path(&self, display: &Path) -> PathBuf {
        if let Some(single) = &self.single {
            return single.clone();
        }
        if display.is_absolute() {
            return display.to_path_buf();
        }
        self.base.join(display)
    }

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

/// Validate the analyzed crate's configuration before listing:
/// every attributed file's live `cfg`/`cfg_attr` must be provable
/// (else a typed `InvalidCfg`), and every live `include!` target
/// carrying inner attributes refuses (rustc forbids inner
/// attributes in expansions, even dead ones). Files outside the
/// attributed set are dead or unreachable: their text is not
/// compiled and validates nothing. Deterministic file order keeps
/// the first refusal stable. Returns the live include-target
/// display paths, so the textual passes walk exactly the files
/// whose text can bind names.
fn validate_crate_cfg(loaded: &Loaded) -> Result<BTreeSet<PathBuf>, ArchError> {
    let mut files: BTreeSet<PathBuf> = BTreeSet::new();
    for info in loaded.inventory.modules_of(loaded.krate) {
        if let Some(file) = info.file {
            files.insert(file);
        }
    }
    files.extend(loaded.inventory.file_item_homes(loaded.krate).keys().cloned());
    let cfg = loaded.inventory.cfg_options();
    let mut parsed: BTreeMap<PathBuf, syn::File> = BTreeMap::new();
    for file in &files {
        let disk = loaded.disk_path(file);
        let text = read_source(&disk)?;
        let tree = syn::parse_file(&text)
            .map_err(|error| ArchError::parse(disk.display().to_string(), error))?;
        parsed.insert(file.clone(), tree);
    }
    let mut targets: BTreeSet<PathBuf> = BTreeSet::new();
    for (file, tree) in &parsed {
        let parent = file.parent().unwrap_or(file);
        for literal in crate::ra_cfg::live_include_targets(tree, cfg) {
            targets.insert(crate::clean_path(&parent.join(&literal)));
        }
    }
    for (file, tree) in &parsed {
        let display = loaded.display(file).display().to_string();
        if targets.contains(file) && !tree.attrs.is_empty() {
            let line = tree.attrs.first().map(|attr| attr.span().start().line).unwrap_or(0);
            return Err(ArchError::Unsupported {
                file: display,
                line,
                kind: crate::RefusalKind::InvalidCfg,
            });
        }
        if let Err(line) = crate::ra_cfg::validate_file_cfg(tree, cfg) {
            return Err(ArchError::Unsupported {
                file: display,
                line,
                kind: crate::RefusalKind::InvalidCfg,
            });
        }
    }
    Ok(targets)
}

/// Root display path of a loaded crate.
fn found_root_display(inventory: &RaInventory, found: &crate::ra_tree::CrateRoot) -> PathBuf {
    inventory
        .display_path(found.root_file)
        .cloned()
        .unwrap_or_default()
}

/// A proven reason a visited candidate produced no row. Every
/// skipped candidate records exactly one; the [`Ledger`] proves
/// nothing else was dropped.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
enum SkipReason {
    /// Not unrestricted-`pub` (slot, declaration, associated item
    /// or textual candidate).
    Private,
    /// Glob-only import of a less-visible name (rustc keeps it
    /// private without error, E0603-at-use).
    GlobPrivate,
    /// Glob-only import with two distinct targets (rustc E0659
    /// fires only at use sites, so the re-export itself is valid
    /// but unusable and never lists).
    AmbiguousGlob,
    /// A declaration of a kind the inventory never lists (variants,
    /// builtins, macros, child modules, the crate root itself).
    NonApiKind,
    /// A public item whose file position the loader cannot map
    /// (macro-boundary spans with no call-site line). Counted, never
    /// silent; the oracle pins zero on every fixture.
    Unpositioned,
    /// An additional public slot of an emitted import row (same
    /// leaf, another namespace): rows cover leaves, not slots, so
    /// the first public slot emits and its siblings record here.
    CoveredByRow,
}

/// Inventory reconciliation: every candidate the listing examines
/// is visited exactly once and then gets exactly one outcome —
/// [`Ledger::emit`], [`Ledger::skip`] with a proven reason, or a
/// refusal that aborts the listing. Candidates are modules (one
/// visit covers the module-row decision; a skipped module justifies
/// never examining its contents), declarations, trait and impl
/// items, imported scope slots, macro-generated statics, and live
/// textual candidates (trait aliases, `macro_rules!` definitions,
/// `thread_local!` entries). Dead text is never a candidate (it is
/// not compiled; cfg evaluation itself is oracle-pinned and
/// mutant-covered). A successful listing has zero refused rows, so
/// the mechanical check is `visited == emitted + skipped`: a dropped
/// candidate (no outcome) or a double-counted one (two outcomes)
/// both unbalance the books and refuse.
#[derive(Debug, Default)]
struct Ledger {
    visited: u64,
    emitted: u64,
    skipped: BTreeMap<SkipReason, u64>,
}

impl Ledger {
    /// One candidate examined. Every visit site pairs with exactly
    /// one [`Ledger::emit`] or [`Ledger::skip`] on every path; any
    /// path that forgets (or doubles) an outcome unbalances the
    /// books and [`Ledger::reconcile`] refuses.
    fn visit(&mut self) {
        self.visited += 1;
    }

    fn emit(&mut self) {
        self.emitted += 1;
    }

    fn skip(&mut self, reason: SkipReason) {
        *self.skipped.entry(reason).or_insert(0) += 1;
    }

    /// True when every visited candidate got exactly one outcome.
    fn balanced(&self) -> bool {
        let skipped: u64 = self.skipped.values().sum();
        self.visited == self.emitted + skipped
    }

    /// Refuse when the books do not balance. Always a tool bug, never
    /// user input: every visit site pairs with exactly one emit or
    /// skip on every path.
    fn reconcile(&self, loaded: &Loaded) -> Result<(), ArchError> {
        if self.balanced() {
            return Ok(());
        }
        let root = loaded
            .inventory
            .display_path(loaded.inventory.crates().iter().find_map(|found| {
                (found.krate == loaded.krate).then_some(found.root_file)
            }).unwrap_or_else(|| ra_ap_base_db::FileId::from_raw(u32::MAX)))
            .map(|path| loaded.display(path).display().to_string())
            .unwrap_or_default();
        Err(ArchError::Unsupported {
            file: root,
            line: 0,
            kind: crate::RefusalKind::UnreconciledInventory,
        })
    }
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
    /// Module per unescaped scope path (binding sweep lookup).
    scope_modules: HashMap<Vec<String>, Module>,
    /// Escaped display path per unescaped scope path.
    scope_display_map: HashMap<Vec<String>, Vec<String>>,
    /// Unescaped public-chain scope paths.
    public_scopes: HashSet<Vec<String>>,
    /// Display paths safe to walk textually: module files plus live
    /// include targets.
    walkable: HashSet<PathBuf>,
    /// `extern crate` idents declared in the analyzed crate (known
    /// extern first segments for import classification).
    extern_idents: HashSet<String>,
    /// Canonical names of every loaded crate (workspace members
    /// resolve as extern; membership is proven by the workspace
    /// even though dependency edges stay unloaded).
    member_idents: HashSet<String>,
    /// DefMap module id per module (scope lookup for the sweep).
    module_ids: HashMap<Module, ra_ap_hir::ModuleId>,
    /// Base database crate of the analyzed crate, matched by root
    /// file (the sweep borrows its DefMap fresh each scope).
    base_crate: ra_ap_base_db::Crate,
    /// Declared namespaces per unescaped scope path (E0255 checks).
    declmap: HashMap<Vec<String>, HashMap<String, HashSet<SlotNs>>>,
    /// Inventory reconciliation.
    ledger: Ledger,
}

impl<'a> Lister<'a> {
    fn new(loaded: &'a Loaded, live_targets: &BTreeSet<PathBuf>) -> Result<Self, ArchError> {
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
        let unescaped = |path: &[String]| {
            path.iter()
                .map(|segment| unescape_raw(segment).to_owned())
                .collect::<Vec<_>>()
        };
        let mut scope_modules = HashMap::new();
        let mut scope_display_map = HashMap::new();
        let mut public_scopes = HashSet::new();
        let mut walkable: HashSet<PathBuf> = live_targets.iter().cloned().collect();
        for (path, info) in &modules {
            let scope = unescaped(path);
            scope_modules.insert(scope.clone(), info.module);
            scope_display_map.insert(scope.clone(), path.clone());
            if info.public_chain {
                public_scopes.insert(scope);
            }
            if let Some(file) = &info.file {
                walkable.insert(file.clone());
            }
        }
        public_scopes.insert(Vec::new());
        let root_id = loaded.inventory.file_id(&root_file);
        let base_crate = root_id
            .and_then(|root| crate::scope_vis::defmap_for(loaded.inventory.root_db(), root));
        let Some(base_crate) = base_crate else {
            return Err(ArchError::Unsupported {
                file: loaded.display(&root_file).display().to_string(),
                line: 0,
                kind: crate::RefusalKind::UnreconciledInventory,
            });
        };
        let defmap = ra_ap_hir::crate_def_map(loaded.inventory.root_db(), base_crate);
        let module_ids = module_id_map(db, defmap, loaded.krate.root_module(db));
        Ok(Self {
            loaded,
            edition,
            public_paths,
            modules,
            root_file,
            homes,
            scope_modules,
            scope_display_map,
            public_scopes,
            walkable,
            extern_idents: HashSet::new(),
            member_idents: loaded.inventory.member_idents(),
            module_ids,
            base_crate,
            declmap: HashMap::new(),
            ledger: Ledger::default(),
        })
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
    /// Declaration recording (duplicate guards, E0255 map) covers
    /// every module; rows emit for public chains only.
    fn list_modules(&mut self, items: &mut Vec<ApiItem>) -> Result<(), ArchError> {
        let loaded = self.loaded;
        let db: &dyn HirDatabase = loaded.inventory.hir_db();
        let mut infos = loaded.inventory.modules_of(loaded.krate);
        infos.sort_by(|a, b| a.path.cmp(&b.path));
        for info in infos {
            self.record_decls(&info)?;
            self.ledger.visit();
            if !self.public_paths.contains(&info.path) {
                // A non-public module justifies its whole subtree:
                // nothing inside can be public API.
                self.ledger.skip(SkipReason::Private);
                continue;
            }
            if !info.path.is_empty() {
                let Some(last) = info.path.last() else {
                    continue;
                };
                let (file, line) = self.module_position(&info)?;
                self.ledger.emit();
                items.push(ApiItem {
                    path: info.path.join("::"),
                    kind: "mod".to_owned(),
                    signature: format!("pub mod {last}"),
                    file,
                    line,
                });
            } else {
                // The crate root is never a row; its contents list
                // separately.
                self.ledger.skip(SkipReason::NonApiKind);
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

    /// Record one module's declarations for the sweep: namespaces per
    /// name (E0255 checks) plus duplicate-definition guards (rustc
    /// E0428) over declarations, trait items and per-block impl
    /// items. Runs for every module, public or not: invalid code
    /// refuses wherever it hides.
    fn record_decls(&mut self, info: &crate::ra_tree::ModuleInfo) -> Result<(), ArchError> {
        let loaded = self.loaded;
        let db: &dyn HirDatabase = loaded.inventory.hir_db();
        let scope: Vec<String> = info
            .path
            .iter()
            .map(|segment| unescape_raw(segment).to_owned())
            .collect();
        let mut seen: HashSet<(SlotNs, String)> = HashSet::new();
        for def in info.module.declarations(db) {
            let Some(name) = self.def_decl_name(def) else {
                continue;
            };
            let namespaces = def_namespaces(db, def);
            for ns in &namespaces {
                if !seen.insert((*ns, name.clone())) {
                    return Err(self.duplicate_refusal(info, &name));
                }
            }
            self.declmap
                .entry(scope.clone())
                .or_default()
                .entry(name)
                .or_default()
                .extend(namespaces);
            if let ModuleDef::Trait(trait_) = def {
                self.guard_trait_items(info, trait_)?;
            }
        }
        if !info.path.is_empty()
            && let Some(last) = info.path.last()
        {
            let parent: Vec<String> = info.path[..info.path.len() - 1]
                .iter()
                .map(|segment| unescape_raw(segment).to_owned())
                .collect();
            self.declmap
                .entry(parent)
                .or_default()
                .entry(unescape_raw(last).to_owned())
                .or_default()
                .insert(SlotNs::Types);
        }
        for imp in info.module.impl_defs(db) {
            self.guard_impl_items(info, imp)?;
        }
        Ok(())
    }

    /// Refuse on duplicate trait items (same trait, same kind and
    /// name): rustc E0428.
    fn guard_trait_items(
        &self,
        info: &crate::ra_tree::ModuleInfo,
        trait_: ra_ap_hir::Trait,
    ) -> Result<(), ArchError> {
        let db = self.db();
        let mut seen: HashSet<(&'static str, String)> = HashSet::new();
        for item in trait_.items(db) {
            let (kind, name) = match item {
                AssocItem::Function(function) => ("trait-method", self.name(&function.name(db))),
                AssocItem::Const(item) => {
                    // Unnamed associated constants are invalid Rust
                    // (`const` items in this context need a name);
                    // refuse rather than track a phantom `_`.
                    let Some(name) = item.name(db) else {
                        return Err(self.duplicate_refusal(info, "_"));
                    };
                    ("assoc-const", self.name(&name))
                }
                AssocItem::TypeAlias(item) => ("assoc-type", self.name(&item.name(db))),
            };
            if !seen.insert((kind, name.clone())) {
                return Err(self.duplicate_refusal(info, &name));
            }
        }
        Ok(())
    }

    /// Refuse on duplicate items within one impl block (same kind
    /// and name): rustc E0428 (E0592 for inherent methods).
    /// Duplicates across blocks of one type are unmodeled (see the
    /// module docs).
    fn guard_impl_items(
        &self,
        info: &crate::ra_tree::ModuleInfo,
        imp: ra_ap_hir::Impl,
    ) -> Result<(), ArchError> {
        let db = self.db();
        let mut seen: HashSet<(&'static str, String)> = HashSet::new();
        for item in imp.items(db) {
            let (kind, name) = match item {
                AssocItem::Function(function) => ("method", self.name(&function.name(db))),
                AssocItem::Const(item) => {
                    // Unnamed associated constants are invalid Rust
                    // (`const` items in this context need a name);
                    // refuse rather than track a phantom `_`.
                    let Some(name) = item.name(db) else {
                        return Err(self.duplicate_refusal(info, "_"));
                    };
                    ("assoc-const", self.name(&name))
                }
                AssocItem::TypeAlias(item) => ("assoc-type", self.name(&item.name(db))),
            };
            if !seen.insert((kind, name.clone())) {
                return Err(self.duplicate_refusal(info, &name));
            }
        }
        Ok(())
    }

    /// Typed refusal for a duplicate definition, anchored at the
    /// owning module's file (the definition sites themselves need no
    /// disambiguation: any second binding is the error).
    fn duplicate_refusal(
        &self,
        info: &crate::ra_tree::ModuleInfo,
        _name: &str,
    ) -> ArchError {
        let (file, line) = info
            .file
            .as_ref()
            .map(|file| (self.loaded.display(file).display().to_string(), info.line))
            .unwrap_or_default();
        ArchError::Unsupported {
            file,
            line,
            kind: crate::RefusalKind::DuplicateDefinition,
        }
    }

    /// One declared definition, if publicly visible. Child modules come
    /// from the module walk, variants are never API, and macros come
    /// from the `#[macro_export]` textual pass.
    fn list_declaration(
        &mut self,
        module: &[String],
        def: ModuleDef,
        items: &mut Vec<ApiItem>,
    ) -> Result<(), ArchError> {
        let loaded = self.loaded;
        let db: &dyn HirDatabase = loaded.inventory.hir_db();
        self.ledger.visit();
        let Some((kind, name)) = self.def_kind_name(def) else {
            self.ledger.skip(SkipReason::NonApiKind);
            return Ok(());
        };
        if def.visibility(db) != Visibility::Public {
            self.ledger.skip(SkipReason::Private);
            return Ok(());
        }
        // Trait aliases (`trait X = ...;`) have no item list; the
        // textual pass owns them as `trait-alias`.
        if let ModuleDef::Trait(trait_) = def
            && trait_
                .source(db)
                .is_some_and(|source| source.value.assoc_item_list().is_none())
        {
            self.ledger.skip(SkipReason::NonApiKind);
            return Ok(());
        }
        let Some((signature, file, line)) = self.item_text(module, def, kind, &name, None)? else {
            self.ledger.skip(SkipReason::Unpositioned);
            return Ok(());
        };
        self.ledger.emit();
        items.push(ApiItem {
            path: join_path(module, &name),
            kind: kind.to_owned(),
            signature,
            file,
            line,
        });
        if let ModuleDef::Trait(trait_) = def {
            for item in trait_.items(db) {
                self.ledger.visit();
                // Only functions: associated consts and types of traits
                // are not listed, matching the previous inventory.
                let AssocItem::Function(function) = item else {
                    self.ledger.skip(SkipReason::NonApiKind);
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
                    self.ledger.skip(SkipReason::Unpositioned);
                    continue;
                };
                self.ledger.emit();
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

    /// Unescaped name of a declared definition; `None` for variants
    /// (enum members, never module scope), builtins (no source) and
    /// child modules (recorded as types in their parent scope by the
    /// caller). Namespaces come from [`def_namespaces`] (constructors
    /// occupy both).
    fn def_decl_name(&self, def: ModuleDef) -> Option<String> {
        let db = self.db();
        let name = match def {
            ModuleDef::Function(function) => function.name(db),
            ModuleDef::Adt(Adt::Struct(item)) => item.name(db),
            ModuleDef::Adt(Adt::Enum(item)) => item.name(db),
            ModuleDef::Adt(Adt::Union(item)) => item.name(db),
            ModuleDef::Const(item) => item.name(db)?,
            ModuleDef::Static(item) => item.name(db),
            ModuleDef::Trait(item) => item.name(db),
            ModuleDef::TypeAlias(item) => item.name(db),
            ModuleDef::Macro(item) => item.name(db),
            ModuleDef::Module(_)
            | ModuleDef::EnumVariant(_)
            | ModuleDef::BuiltinType(_) => return None,
        };
        Some(name.as_str().to_owned())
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
        &mut self,
        module: &[String],
        imp: ra_ap_hir::Impl,
        items: &mut Vec<ApiItem>,
    ) -> Result<(), ArchError> {
        let loaded = self.loaded;
        let db: &dyn HirDatabase = loaded.inventory.hir_db();
        let owner = impl_owner(db, imp);
        for item in imp.items(db) {
            self.ledger.visit();
            match item {
                AssocItem::Function(function) => {
                    if function.visibility(db) != Visibility::Public {
                        self.ledger.skip(SkipReason::Private);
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
                        self.ledger.skip(SkipReason::Unpositioned);
                        continue;
                    };
                    self.ledger.emit();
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
                        self.ledger.skip(SkipReason::Private);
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
                        self.ledger.skip(SkipReason::Unpositioned);
                        continue;
                    };
                    self.ledger.emit();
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
                        self.ledger.skip(SkipReason::Unpositioned);
                        continue;
                    };
                    self.ledger.emit();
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
        let disk = self.loaded.disk_path(display);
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
        let disk = self.loaded.disk_path(&parent_file);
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
        let disk = self.loaded.disk_path(display);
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
                && crate::ra_cfg::cfg_live(&candidate.attrs, cfg)?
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
            && crate::ra_cfg::cfg_live(&candidate.attrs, cfg)?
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
            && crate::ra_cfg::cfg_live(&candidate.attrs, cfg)?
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
            if item_kind == kind && item_name == name && crate::ra_cfg::cfg_live(attrs, cfg)?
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
                    && crate::ra_cfg::cfg_live(&candidate.attrs, cfg)?
                    && let Some(line) = find_assoc_line(&candidate.items, kind, name, cfg)?
                {
                    return Ok(Some(line));
                }
            }
            syn::Item::Trait(candidate) => {
                if kind == "trait-method"
                    && owner.is_some_and(|want| candidate.ident == want)
                    && crate::ra_cfg::cfg_live(&candidate.attrs, cfg)?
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
        if crate::ra_cfg::cfg_live(attrs, cfg)? {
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
            && crate::ra_cfg::cfg_live(&candidate.attrs, cfg)?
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

/// DefMap module id per hir module, matched from the crate root
/// through same-named children. Children rust-analyzer resolves
/// but never maps (block scopes) stay absent; the sweep refuses
/// rather than sweeping a module it cannot look up.
fn module_id_map(
    db: &dyn HirDatabase,
    defmap: &ra_ap_hir::DefMap,
    root: Module,
) -> HashMap<Module, ra_ap_hir::ModuleId> {
    let modules: HashMap<ra_ap_hir::ModuleId, _> = defmap.modules().collect();
    let mut out = HashMap::new();
    let mut stack = vec![(defmap.root, root)];
    let mut seen = HashSet::new();
    while let Some((id, module)) = stack.pop() {
        if !seen.insert(module) {
            continue;
        }
        out.insert(module, id);
        let Some(data) = modules.get(&id) else {
            continue;
        };
        for child in module.children(db) {
            let Some(name) = child.name(db) else {
                continue;
            };
            if let Some(child_id) = data.children.get(&name) {
                stack.push((*child_id, child));
            }
        }
    }
    out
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

/// First segments that name external crates without proof: the
/// sysroot crates available to every crate. Anything else unknown
/// is either same-crate (resolves in scope) or unresolvable.
const SYSROOT_CRATES: &[&str] = &["alloc", "core", "std"];

/// One explicit import binding: a named leaf bound by a `use` item.
#[derive(Debug, Clone)]
struct Binding {
    /// Unescaped leaf name.
    leaf: String,
    /// Full path segments in source spelling (keyword/`$crate`
    /// spellings kept raw: the resolver tests keywords before
    /// unescaping).
    path: Vec<String>,
    /// True for unrestricted `pub`.
    public: bool,
    /// Normalized `use` text (textual bindings) or generating-call
    /// text (generated bindings, fallback when the resolved target
    /// has no item text of its own).
    signature: String,
    /// Display file of the `use` item (or generating call).
    file: String,
    /// 1-based line of the `use` item (or generating call).
    line: usize,
    /// True for macro-generated bindings (positions come from the
    /// resolved target instead).
    generated: bool,
}

/// One glob import binding.
#[derive(Debug, Clone)]
struct GlobBinding {
    /// Target segments in source spelling.
    segments: Vec<String>,
    /// True for unrestricted `pub`.
    public: bool,
    /// Normalized `use` text (the signature).
    signature: String,
    /// Display file of the `use` item (or generating call).
    file: String,
    /// 1-based line of the `use` item (or generating call).
    line: usize,
}

/// The import bindings of one scope (unescaped path).
#[derive(Debug, Default)]
struct ScopeBindings {
    /// Explicit bindings in record order (textual, then generated).
    explicit: Vec<Binding>,
    /// Glob bindings in record order (textual, then generated).
    globs: Vec<GlobBinding>,
    /// Live textual `mod` declarations per unescaped name, with
    /// positions (duplicate-module guard).
    mod_decls: HashMap<String, Vec<(String, usize)>>,
}

/// One textual `extern crate` record: the declared ident, its
/// binding name, publicity and position.
#[derive(Debug, Clone)]
struct ExternRecord {
    /// Declared crate name (unescaped).
    ident: String,
    /// Bound leaf name (unescaped).
    leaf: String,
    /// Bound leaf in source spelling (row display).
    display: String,
    /// True for unrestricted `pub`.
    public: bool,
    /// Normalized declaration text (the signature).
    signature: String,
    /// Display file and 1-based line.
    file: String,
    line: usize,
}

/// Classification of one explicit binding's path.
enum BindingClass {
    /// Resolves in the analyzed crate: target plus namespaces bound.
    SameCrate {
        def: ModuleDef,
        ns: HashSet<SlotNs>,
    },
    /// First segment names a known extern crate (or a foreign
    /// `$crate`): unresolvable here by design.
    Extern,
    /// First segment resolves nowhere and names no known extern.
    Unknown,
    /// Same-crate-anchored path whose remainder resolves nowhere.
    RemainderFails,
}

impl Lister<'_> {
    /// The scope sweep: collect textual and macro-generated import
    /// bindings for every scope, then attribute every resolved scope
    /// entry to its bindings. Checks run in every scope; rows emit
    /// for public scopes only.
    fn list_scopes(&mut self, items: &mut Vec<ApiItem>) -> Result<(), ArchError> {
        let mut bindings: BTreeMap<Vec<String>, ScopeBindings> = BTreeMap::new();
        let mut externs: HashMap<Vec<String>, Vec<ExternRecord>> = HashMap::new();
        let mut extern_idents = HashSet::new();
        let mut by_home: BTreeMap<Vec<String>, Vec<PathBuf>> = BTreeMap::new();
        for (file, paths) in &self.homes {
            if !self.walkable.contains(file) {
                continue;
            }
            for home in paths {
                by_home
                    .entry(
                        home.iter()
                            .map(|segment| unescape_raw(segment).to_owned())
                            .collect(),
                    )
                    .or_default()
                    .push(file.clone());
            }
        }
        for (home, files) in &by_home {
            let mut collector = BindCollector {
                loaded: self.loaded,
                home: home.clone(),
                file: String::new(),
                items,
                bindings: &mut bindings,
                externs: &mut externs,
                extern_idents: &mut extern_idents,
                ledger: &mut self.ledger,
                public_scopes: &self.public_scopes,
                scope_display: &self.scope_display_map,
                stack: Vec::new(),
                refused: None,
            };
            for file in files {
                let disk = self.loaded.disk_path(file);
                let text = read_source(&disk)?;
                let parsed = syn::parse_file(&text)
                    .map_err(|error| ArchError::parse(disk.display().to_string(), error))?;
                collector.file = self.loaded.display(file).display().to_string();
                collector.stack.clear();
                collector.visit_file(&parsed);
                if let Some(error) = collector.refused.take() {
                    return Err(error);
                }
            }
        }
        self.extern_idents = extern_idents;
        // Macro-generated bindings merge per home scope; expansion
        // includes validate against the fragment rule.
        let module_scopes: HashSet<Vec<String>> = self.scope_modules.keys().cloned().collect();
        for (home, files) in &by_home {
            let file_refs: Vec<&PathBuf> = files.iter().collect();
            let display = |path: &Path| self.loaded.display(path);
            let input = ExpansionInput {
                inventory: &self.loaded.inventory,
                krate: self.loaded.krate,
                edition: self.edition,
                display: &display,
                modules: &module_scopes,
            };
            let map = collect_expansion_uses(&input, home, &file_refs)?;
            for (scope, uses) in map.uses {
                let entry = bindings.entry(scope).or_default();
                for use_item in uses {
                    for (leaf, path) in
                        use_item.leaves.iter().zip(use_item.leaf_paths.iter())
                    {
                        entry.explicit.push(Binding {
                            leaf: leaf.clone(),
                            path: path.clone(),
                            public: use_item.public,
                            signature: use_item.call.clone(),
                            file: use_item.file.clone(),
                            line: use_item.line,
                            generated: true,
                        });
                    }
                    for segments in use_item.globs {
                        entry.globs.push(GlobBinding {
                            segments,
                            public: use_item.public,
                            signature: use_item.call.clone(),
                            file: use_item.file.clone(),
                            line: use_item.line,
                        });
                    }
                }
            }
            for statik in map.statics {
                self.emit_expansion_static(&statik, items)?;
            }
        }
        // Sweep every module scope plus every binding scope:
        // checks run everywhere (extern-only scopes carry records
        // but no bindings; binding-only scopes diverge from the
        // module tree and refuse). Deterministic scope order keeps
        // the first refusal stable.
        let mut scopes: BTreeSet<Vec<String>> = bindings.keys().cloned().collect();
        scopes.extend(self.scope_modules.keys().cloned());
        for scope in scopes {
            let entry = bindings.remove(&scope).unwrap_or_default();
            self.sweep_scope(&scope, entry, &externs, items)?;
        }
        Ok(())
    }

    /// Emit one macro-generated `thread_local!` static: public
    /// entries in public scopes list with the entry text; anything
    /// else stays private.
    fn emit_expansion_static(
        &mut self,
        statik: &crate::expansion::ExpansionStatic,
        items: &mut Vec<ApiItem>,
    ) -> Result<(), ArchError> {
        self.ledger.visit();
        if !statik.public || !self.public_scopes.contains(&statik.scope) {
            self.ledger.skip(SkipReason::Private);
            return Ok(());
        }
        let Some(display) = self.scope_display(&statik.scope) else {
            return Err(self.unreconciled(&statik.file));
        };
        self.ledger.emit();
        items.push(ApiItem {
            path: join_path(&display, &statik.name),
            kind: "static".to_owned(),
            signature: statik.signature.clone(),
            file: statik.file.clone(),
            line: statik.line,
        });
        Ok(())
    }

    /// Escaped display path of an unescaped scope (`None` for
    /// scopes with no module, which never happens: swept scopes
    /// always resolve through the module table first).
    fn scope_display(&self, scope: &[String]) -> Option<Vec<String>> {
        self.scope_display_map.get(scope).cloned()
    }

    /// Refusal for a tool-invariant break, anchored at `file`.
    fn unreconciled(&self, file: &str) -> ArchError {
        ArchError::Unsupported {
            file: file.to_owned(),
            line: 0,
            kind: crate::RefusalKind::UnreconciledInventory,
        }
    }

    /// Attribute one scope: classify every explicit binding (first
    /// refusal in record order wins), check import/declaration and
    /// import/import contradictions, then emit or skip every
    /// resolved import slot. Checks run in every scope; rows emit
    /// for public scopes only.
    fn sweep_scope(
        &mut self,
        scope: &[String],
        entry: ScopeBindings,
        externs: &HashMap<Vec<String>, Vec<ExternRecord>>,
        items: &mut Vec<ApiItem>,
    ) -> Result<(), ArchError> {
        let Some(module) = self.scope_modules.get(scope).copied() else {
            return Err(self.unreconciled(""));
        };
        let Some(id) = self.module_ids.get(&module).copied() else {
            return Err(self.unreconciled(""));
        };
        let mut mod_names: Vec<&str> = entry.mod_decls.keys().map(String::as_str).collect();
        mod_names.sort();
        for name in mod_names {
            let Some(sites) = entry.mod_decls.get(name) else {
                continue;
            };
            if sites.len() > 1 {
                return Err(ArchError::Unsupported {
                    file: sites[1].0.clone(),
                    line: sites[1].1,
                    kind: crate::RefusalKind::DuplicateDefinition,
                });
            }
        }
        // Classify explicit bindings; the first unprovable one
        // refuses before any contradiction check.
        let mut resolved: Vec<(usize, ModuleDef, HashSet<SlotNs>)> = Vec::new();
        let mut extern_only: Vec<bool> = Vec::new();
        for (index, binding) in entry.explicit.iter().enumerate() {
            match self.resolve_binding(module, &binding.path) {
                BindingClass::SameCrate { def, ns } => {
                    resolved.push((index, def, ns));
                    extern_only.push(false);
                }
                BindingClass::RemainderFails if binding.public => {
                    return Err(self.unresolved_import(binding));
                }
                BindingClass::RemainderFails => {
                    // Private imports of unresolvable targets
                    // (unloaded dependencies, genuinely broken
                    // paths): they cannot be public API, so they
                    // skip like unknown-segment ones. The slot
                    // sweep owns their entries if RA resolved
                    // them; contradiction checks only cover
                    // resolved bindings, matching rustc (E0432
                    // preempts E0252/E0255).
                    extern_only.push(false);
                }
                BindingClass::Unknown if binding.public => {
                    return Err(self.unresolved_import(binding));
                }
                BindingClass::Unknown => {
                    extern_only.push(false);
                }
                BindingClass::Extern => {
                    extern_only.push(true);
                }
            }
        }
        // E0255: explicit imports colliding with same-scope
        // declarations, per namespace.
        if let Some(decls) = self.declmap.get(scope) {
            for (index, _, ns) in &resolved {
                let binding = &entry.explicit[*index];
                if let Some(declared) = decls.get(&binding.leaf)
                    && !declared.is_disjoint(ns)
                {
                    return Err(ArchError::Unsupported {
                        file: binding.file.clone(),
                        line: binding.line,
                        kind: crate::RefusalKind::ContradictedImportVisibility,
                    });
                }
            }
        }
        // E0252: two explicit bindings covering one namespace of
        // one leaf.
        let mut by_leaf: HashMap<&str, Vec<usize>> = HashMap::new();
        for (index, _, _) in &resolved {
            by_leaf
                .entry(entry.explicit[*index].leaf.as_str())
                .or_default()
                .push(*index);
        }
        let mut leaves_ordered: Vec<&str> = by_leaf.keys().copied().collect();
        leaves_ordered.sort();
        for leaf in leaves_ordered {
            let Some(indices) = by_leaf.get(leaf) else {
                continue;
            };
            for ns in [SlotNs::Types, SlotNs::Values, SlotNs::Macros] {
                let covering: Vec<usize> = resolved
                    .iter()
                    .filter(|(index, _, covered)| {
                        indices.contains(index) && covered.contains(&ns)
                    })
                    .map(|(index, _, _)| *index)
                    .collect();
                if covering.len() > 1 {
                    let binding = &entry.explicit[covering[1]];
                    return Err(ArchError::Unsupported {
                        file: binding.file.clone(),
                        line: binding.line,
                        kind: crate::RefusalKind::ContradictedImportVisibility,
                    });
                }
            }
        }
        // E0254: an explicit import and an `extern crate` record
        // binding one leaf in the types namespace (records occupy
        // types only). Anchored at the later of the two sites in
        // file order.
        if let Some(records) = externs.get(scope) {
            for record in records {
                let covering = covering_bindings(&resolved, &entry, &record.leaf, SlotNs::Types);
                if covering.is_empty() {
                    continue;
                }
                let binding = &entry.explicit[covering[0]];
                let (file, line) = if (record.file.as_str(), record.line)
                    > (binding.file.as_str(), binding.line)
                {
                    (record.file.clone(), record.line)
                } else {
                    (binding.file.clone(), binding.line)
                };
                return Err(ArchError::Unsupported {
                    file,
                    line,
                    kind: crate::RefusalKind::ContradictedImportVisibility,
                });
            }
        }
        // E0259: duplicate `extern crate` leaves in one scope.
        if let Some(records) = externs.get(scope) {
            let mut seen: HashSet<&str> = HashSet::new();
            for record in records {
                if !seen.insert(record.leaf.as_str()) {
                    return Err(ArchError::Unsupported {
                        file: record.file.clone(),
                        line: record.line,
                        kind: crate::RefusalKind::ContradictedImportVisibility,
                    });
                }
            }
        }
        // Resolve public glob targets once (private ones only
        // shadow, which the scope already resolved).
        let mut glob_targets: Vec<Option<GlobTarget>> = Vec::new();
        for glob in &entry.globs {
            let target = self.resolve_glob_target(module, &glob.segments);
            if target.is_none() && glob.public {
                return Err(ArchError::Unsupported {
                    file: glob.file.clone(),
                    line: glob.line,
                    kind: crate::RefusalKind::UnresolvedGlobReexport,
                });
            }
            glob_targets.push(target);
        }
        let public_scope = self.public_scopes.contains(scope);
        let loaded = self.loaded;
        let db: &dyn HirDatabase = loaded.inventory.hir_db();
        let defmap = ra_ap_hir::crate_def_map(loaded.inventory.source_db(), self.base_crate);
        let slots = scope_entries(db, defmap, id, module);
        let mut leaves: Vec<String> = slots.keys().cloned().collect();
        leaves.sort();
        for leaf in &leaves {
            let Some(entries) = slots.get(leaf) else {
                continue;
            };
            let imported: Vec<&crate::scope_vis::ScopeEntry> =
                entries.iter().filter(|slot| slot.imported).collect();
            if imported.is_empty() {
                // Declarations belong to the declaration walk.
                continue;
            }
            self.sweep_leaf(
                scope, module, leaf, &imported, &entry, &resolved, &glob_targets, public_scope,
                externs, items,
            )?;
        }
        // Named leaves with no scope entry at all: same-crate
        // bindings always resolve to an entry (their absence is a
        // tool bug); extern bindings list in declared form when
        // public (the loader cannot verify extern visibility without
        // a sysroot or dependencies, by design).
        for (index, binding) in entry.explicit.iter().enumerate() {
            // Names with slots attribute in the slot sweep; names
            // enumerating with zero slots (unresolved imports) fall
            // through to the declared-form emission below.
            if slots.get(&binding.leaf).is_some_and(|slots| !slots.is_empty()) {
                continue;
            }
            self.ledger.visit();
            if resolved.iter().any(|(same, _, _)| *same == index) {
                return Err(self.unreconciled(&binding.file));
            }
            if !binding.public {
                self.ledger.skip(SkipReason::Private);
                continue;
            }
            if !extern_only.get(index).copied().unwrap_or(false) {
                // Unreachable: a public binding here is either
                // same-crate (in `resolved`, refused above),
                // same-crate-anchored-but-broken or unknown-first
                // (both refused during classification), or extern
                // (`extern_only`). Refuse rather than invent a row.
                return Err(self.unreconciled(&binding.file));
            }
            if !public_scope {
                self.ledger.skip(SkipReason::Private);
                continue;
            }
            self.ledger.emit();
            let display = self.scope_display(scope).unwrap_or_else(|| scope.to_vec());
            items.push(ApiItem {
                path: join_path(&display, &binding.leaf),
                kind: "use".to_owned(),
                signature: binding.signature.clone(),
                file: binding.file.clone(),
                line: binding.line,
            });
        }
        // `extern crate` records without imported scope entries:
        // records colliding with same-scope type-namespace
        // declarations refuse (rustc E0260, read off the declaration
        // map: slots may vanish on conflict); unknown crates refuse
        // (rustc E0463); known crates list in declared form when
        // public (their visibility is unverifiable without a
        // sysroot or dependencies, by design).
        if let Some(records) = externs.get(scope) {
            for record in records {
                if self
                    .declmap
                    .get(scope)
                    .is_some_and(|decls| decls.get(&record.leaf).is_some_and(|ns| ns.contains(&SlotNs::Types)))
                {
                    return Err(ArchError::Unsupported {
                        file: record.file.clone(),
                        line: record.line,
                        kind: crate::RefusalKind::ContradictedImportVisibility,
                    });
                }
                if let Some(entries) = slots.get(&record.leaf)
                    && !entries.is_empty()
                    && entries.iter().any(|slot| slot.imported)
                {
                    continue;
                }
                self.ledger.visit();
                if !self.known_extern(&record.ident) {
                    return Err(ArchError::Unsupported {
                        file: record.file.clone(),
                        line: record.line,
                        kind: crate::RefusalKind::UnresolvedImport,
                    });
                }
                if !record.public || !public_scope {
                    self.ledger.skip(SkipReason::Private);
                    continue;
                }
                self.ledger.emit();
                let display = self.scope_display(scope).unwrap_or_else(|| scope.to_vec());
                items.push(ApiItem {
                    path: join_path(&display, &record.display),
                    kind: "extern-crate".to_owned(),
                    signature: record.signature.clone(),
                    file: record.file.clone(),
                    line: record.line,
                });
            }
        }
        Ok(())
    }

    /// Attribute one imported scope leaf: emit its row, skip its
    /// slots with proven reasons, or refuse what cannot be proved.
    /// Rows cover leaves, not slots: at most one row emits per leaf
    /// (first public slot in namespace order wins; siblings record
    /// [`SkipReason::CoveredByRow`]).
    #[allow(clippy::too_many_arguments)]
    fn sweep_leaf(
        &mut self,
        scope: &[String],
        module: Module,
        leaf: &str,
        slots: &[&crate::scope_vis::ScopeEntry],
        entry: &ScopeBindings,
        resolved: &[(usize, ModuleDef, HashSet<SlotNs>)],
        glob_targets: &[Option<GlobTarget>],
        public_scope: bool,
        externs: &HashMap<Vec<String>, Vec<ExternRecord>>,
        items: &mut Vec<ApiItem>,
    ) -> Result<(), ArchError> {
        // Private slots first: an explicit `pub` binding capped
        // below public is invalid code (rustc E0364/E0603); an
        // `extern crate` record explains the slot either way
        // (explicit shadowing is visibility-independent); anything
        // else stays private without error.
        let mut public: Vec<SlotNs> = Vec::new();
        for slot in slots {
            self.ledger.visit();
            if slot.public {
                public.push(slot.namespace);
                continue;
            }
            let covering = covering_bindings(resolved, entry, leaf, slot.namespace);
            if let Some(first) = covering
                .iter()
                .find(|index| entry.explicit[**index].public)
                .copied()
            {
                let binding = &entry.explicit[first];
                return Err(ArchError::Unsupported {
                    file: binding.file.clone(),
                    line: binding.line,
                    kind: crate::RefusalKind::InvalidReexport,
                });
            }
            if externs
                .get(scope)
                .is_some_and(|records| records.iter().any(|record| record.leaf == leaf))
            {
                self.ledger.skip(SkipReason::Private);
                continue;
            }
            if self.glob_covers(glob_targets, module, leaf, slot.namespace) {
                self.ledger.skip(SkipReason::GlobPrivate);
            } else {
                self.ledger.skip(SkipReason::Private);
            }
        }
        if !public_scope {
            for _ in &public {
                self.ledger.skip(SkipReason::Private);
            }
            return Ok(());
        }
        // A private `extern crate` record shadows every glob for
        // this leaf (explicit beats glob regardless of visibility):
        // the leaf is private whatever the scope entries claim.
        if externs.get(scope).is_some_and(|records| {
            records.iter().any(|record| record.leaf == leaf && !record.public)
        }) {
            for _ in &public {
                self.ledger.skip(SkipReason::Private);
            }
            return Ok(());
        }
        // One provenance per public slot; ambiguity skips in place
        // and unattributed slots refuse before any row emits.
        let mut emittable: Vec<(SlotNs, LeafProvenance)> = Vec::new();
        for ns in public {
            let covering = covering_bindings(resolved, entry, leaf, ns);
            if covering.len() > 1 {
                // The E0252 check guarantees at most one covering
                // binding per namespace.
                return Err(self.unreconciled(""));
            }
            if let Some(only) = covering.first().copied() {
                emittable.push((ns, LeafProvenance::Explicit(only)));
                continue;
            }
            // A resolvable `extern crate` (the stub `core`, workspace
            // members) leaves a scope entry that only its record
            // explains; explicit records shadow globs (like explicit
            // imports do), so this precedes glob attribution.
            // Unresolvable ones never enter scope (the no-record loop
            // below owns them).
            if externs.get(scope).is_some_and(|records| {
                records
                    .iter()
                    .any(|record| record.leaf == leaf && record.public)
            }) {
                emittable.push((ns, LeafProvenance::Extern));
                continue;
            }
            let (targets, first) = self.glob_provenance(entry, glob_targets, module, leaf, ns);
            if targets.len() > 1 {
                self.ledger.skip(SkipReason::AmbiguousGlob);
                continue;
            }
            if let Some(glob) = first {
                emittable.push((ns, LeafProvenance::Glob(glob)));
                continue;
            }
            let (file, line) = self.module_position_for(module);
            return Err(ArchError::Unsupported {
                file,
                line,
                kind: crate::RefusalKind::UnattributedImport,
            });
        }
        let Some((_, first)) = emittable.first() else {
            return Ok(());
        };
        let (kind, signature, file, line) = match first {
            LeafProvenance::Explicit(index) => {
                let binding = &entry.explicit[*index];
                let (signature, file, line) = self.binding_text(
                    binding,
                    resolved_covering_target(resolved, *index),
                )?;
                ("use", signature, file, line)
            }
            LeafProvenance::Glob(index) => {
                let glob = &entry.globs[*index];
                (
                    "use",
                    glob.signature.clone(),
                    glob.file.clone(),
                    glob.line,
                )
            }
            LeafProvenance::Extern => {
                let record = externs
                    .get(scope)
                    .and_then(|records| {
                        records
                            .iter()
                            .find(|record| record.leaf == leaf && record.public)
                    })
                    .expect("extern provenance verified above");
                (
                    "extern-crate",
                    record.signature.clone(),
                    record.file.clone(),
                    record.line,
                )
            }
        };
        self.ledger.emit();
        let display = self.scope_display(scope).unwrap_or_else(|| scope.to_vec());
        items.push(ApiItem {
            path: join_path(&display, &self.scope_leaf(module, leaf)),
            kind: kind.to_owned(),
            signature,
            file,
            line,
        });
        for _ in emittable.iter().skip(1) {
            self.ledger.skip(SkipReason::CoveredByRow);
        }
        Ok(())
    }

    /// Canonical display spelling of a scope leaf: the resolved
    /// name, escaped for keywords (`r#type` keeps its marker).
    fn scope_leaf(&self, module: Module, leaf: &str) -> String {
        let db = self.db();
        module
            .scope(db, None)
            .into_iter()
            .find(|(name, _)| name.as_str() == leaf)
            .map(|(name, _)| self.name(&name))
            .unwrap_or_else(|| leaf.to_owned())
    }

    /// File and line of a module for scope-level refusals: the
    /// module file with its definition line (0 for the root, whose
    /// span is unavailable).
    fn module_position_for(&self, module: Module) -> (String, usize) {
        self.modules
            .values()
            .find(|info| info.module == module)
            .and_then(|info| {
                info.file
                    .as_ref()
                    .map(|file| (self.loaded.display(file).display().to_string(), info.line))
            })
            .unwrap_or_default()
    }

    /// Signature and position of one explicit binding's row: textual
    /// bindings carry their own `use` text; generated bindings alias
    /// their resolved target, falling back to the generating call
    /// when the target has no item text of its own (modules,
    /// variants, macros).
    fn binding_text(
        &self,
        binding: &Binding,
        target: ModuleDef,
    ) -> Result<(String, String, usize), ArchError> {
        if !binding.generated {
            return Ok((
                binding.signature.clone(),
                binding.file.clone(),
                binding.line,
            ));
        }
        if let Some(found) = self.generated_target_text(target)? {
            return Ok(found);
        }
        Ok((
            binding.signature.clone(),
            binding.file.clone(),
            binding.line,
        ))
    }

    /// Distinct glob target definitions plus the first covering
    /// glob index for one leaf in one namespace. Ambiguity spans
    /// every glob (rustc E0659 poisons the leaf even across
    /// visibilities, and the re-export is unusable); the row text
    /// prefers a public covering glob (the provenance that
    /// publishes the row).
    fn glob_provenance(
        &self,
        entry: &ScopeBindings,
        glob_targets: &[Option<GlobTarget>],
        module: Module,
        leaf: &str,
        ns: SlotNs,
    ) -> (HashSet<ModuleDef>, Option<usize>) {
        let mut targets: HashSet<ModuleDef> = HashSet::new();
        let mut first: Option<usize> = None;
        let mut first_public: Option<usize> = None;
        for (index, target) in glob_targets.iter().enumerate() {
            let Some(target) = target else {
                continue;
            };
            let covering = self.glob_cover_defs(*target, module, leaf, ns);
            for (_, def) in &covering {
                targets.insert(*def);
            }
            if covering.is_empty() {
                continue;
            }
            if first.is_none() {
                first = Some(index);
            }
            if first_public.is_none()
                && entry.globs.get(index).is_some_and(|glob| glob.public)
            {
                first_public = Some(index);
            }
        }
        (targets, first_public.or(first))
    }

    /// Signature and position of a macro-generated import's target:
    /// item text where it exists, module rows for re-exported
    /// modules, `None` for variants, macros and builtins (the caller
    /// falls back to the generating call).
    fn generated_target_text(
        &self,
        target: ModuleDef,
    ) -> Result<Option<(String, String, usize)>, ArchError> {
        if let ModuleDef::Module(target_module) = target {
            let Some(info) = self.modules.values().find(|info| info.module == target_module)
            else {
                return Ok(None);
            };
            let Some(last) = info.path.last() else {
                return Ok(None);
            };
            let (file, line) = self.module_position(info)?;
            return Ok(Some((format!("pub mod {last}"), file, line)));
        }
        self.target_text(target)
    }

    /// True when a resolved glob covers one leaf in one namespace.
    fn glob_covers(
        &self,
        glob_targets: &[Option<GlobTarget>],
        module: Module,
        leaf: &str,
        ns: SlotNs,
    ) -> bool {
        glob_targets.iter().flatten().any(|target| {
            !self.glob_cover_defs(*target, module, leaf, ns).is_empty()
        })
    }

    /// `(name, def)` pairs one glob target offers for one leaf in
    /// one namespace.
    fn glob_cover_defs(
        &self,
        target: GlobTarget,
        module: Module,
        leaf: &str,
        ns: SlotNs,
    ) -> Vec<(String, ModuleDef)> {
        let db = self.db();
        self.target_defs(target, module)
            .into_iter()
            .filter(|(name, def)| {
                unescape_raw(name) == leaf && def_namespaces(db, *def).contains(&ns)
            })
            .collect()
    }

    /// Typed refusal for an unresolvable named import.
    fn unresolved_import(&self, binding: &Binding) -> ArchError {
        ArchError::Unsupported {
            file: binding.file.clone(),
            line: binding.line,
            kind: crate::RefusalKind::UnresolvedImport,
        }
    }
}

/// Provenance of one emitted leaf row: the covering explicit
/// binding, the first covering glob, or a matching `extern crate`
/// record (resolvable crates leave scope entries nothing else
/// explains).
#[derive(Debug, Clone, Copy)]
enum LeafProvenance {
    Explicit(usize),
    Glob(usize),
    Extern,
}

/// Indices of the resolved explicit bindings covering one leaf in
/// one namespace, in record order.
fn covering_bindings(
    resolved: &[(usize, ModuleDef, HashSet<SlotNs>)],
    entry: &ScopeBindings,
    leaf: &str,
    ns: SlotNs,
) -> Vec<usize> {
    resolved
        .iter()
        .filter(|(index, _, covered)| {
            covered.contains(&ns) && entry.explicit[*index].leaf == leaf
        })
        .map(|(index, _, _)| *index)
        .collect()
}

/// Target definition of one resolved covering binding.
fn resolved_covering_target(
    resolved: &[(usize, ModuleDef, HashSet<SlotNs>)],
    index: usize,
) -> ModuleDef {
    resolved
        .iter()
        .find(|(same, _, _)| *same == index)
        .map(|(_, def, _)| *def)
        .expect("covering binding resolved")
}

/// Namespaces one definition occupies: tuple and unit structs and
/// variants live in both types and values (their constructors);
/// record shapes live in types only; everything else in exactly
/// one. Consulted wherever a binding or declaration must prove
/// which namespaces it covers (rust-analyzer's own scope
/// enumeration deduplicates same-definition slots, so kind alone
/// cannot answer).
fn def_namespaces(db: &dyn HirDatabase, def: ModuleDef) -> HashSet<SlotNs> {
    match def {
        ModuleDef::Adt(Adt::Struct(item)) => match item.kind(db) {
            ra_ap_hir::StructKind::Record => HashSet::from([SlotNs::Types]),
            ra_ap_hir::StructKind::Tuple | ra_ap_hir::StructKind::Unit => {
                HashSet::from([SlotNs::Types, SlotNs::Values])
            }
        },
        ModuleDef::EnumVariant(item) => match item.kind(db) {
            ra_ap_hir::StructKind::Record => HashSet::from([SlotNs::Types]),
            ra_ap_hir::StructKind::Tuple | ra_ap_hir::StructKind::Unit => {
                HashSet::from([SlotNs::Types, SlotNs::Values])
            }
        },
        ModuleDef::Module(_)
        | ModuleDef::Adt(_)
        | ModuleDef::Trait(_)
        | ModuleDef::TypeAlias(_)
        | ModuleDef::BuiltinType(_) => HashSet::from([SlotNs::Types]),
        ModuleDef::Function(_) | ModuleDef::Const(_) | ModuleDef::Static(_) => {
            HashSet::from([SlotNs::Values])
        }
        ModuleDef::Macro(_) => HashSet::from([SlotNs::Macros]),
    }
}

impl Lister<'_> {
    /// Classify one explicit binding's path from the importing
    /// module: same-crate resolution (through re-exports, like
    /// rustc), known-extern first segments, unknown first segments,
    /// and same-crate-anchored paths whose remainder fails.
    fn resolve_binding(&self, module: Module, segments: &[String]) -> BindingClass {
        if segments.is_empty() {
            return BindingClass::RemainderFails;
        }
        let db = self.db();
        let head = segments[0].as_str();
        // Scope keywords match on source spelling, so a raw `r#crate`
        // module never acts as the keyword.
        let anchored = matches!(head, "crate" | "self" | "super");
        let (current, rest) = match head {
            "crate" => (self.loaded.krate.root_module(db), &segments[1..]),
            "self" => (module, &segments[1..]),
            "super" => {
                let mut current = module;
                let mut rest = segments;
                while rest.first().is_some_and(|first| first == "super") {
                    let Some(parent) = current.parent(db) else {
                        return BindingClass::RemainderFails;
                    };
                    current = parent;
                    rest = &rest[1..];
                }
                (current, rest)
            }
            "$crate" => return BindingClass::Extern,
            _ => (module, segments),
        };
        if rest.is_empty() {
            // Bare `crate`/`self`/`super` leaves bind nothing; the
            // collector never records them.
            return BindingClass::RemainderFails;
        }
        if !anchored {
            // Plain first segment: same-crate scope wins (it
            // shadows the extern prelude, like rustc); a known
            // extern is unresolvable here by design; anything else
            // is unknown.
            let first_unescaped = unescape_raw(&rest[0]).to_owned();
            if self.scope_defs(current, &first_unescaped).is_empty() {
                if self.known_extern(&first_unescaped) {
                    return BindingClass::Extern;
                }
                return BindingClass::Unknown;
            }
        }
        // Descend intermediates through child modules; the last
        // intermediate may name an enum (variant imports). Nothing
        // lives below an enum: deeper paths are invalid.
        let mut current_module = current;
        let mut current_enum: Option<Enum> = None;
        for segment in &rest[..rest.len() - 1] {
            if current_enum.is_some() {
                return BindingClass::RemainderFails;
            }
            let want = unescape_raw(segment);
            if let Some(child) = child_module(db, current_module, want) {
                current_module = child;
                continue;
            }
            current_enum = self.scope_enum(current_module, want);
            if current_enum.is_none() {
                return BindingClass::RemainderFails;
            }
        }
        let last = unescape_raw(&rest[rest.len() - 1]).to_owned();
        if let Some(enumeration) = current_enum {
            let found = enumeration
                .variants(db)
                .into_iter()
                .find(|variant| variant.name(db).as_str() == last);
            return match found {
                Some(variant) => {
                    let def = ModuleDef::EnumVariant(variant);
                    BindingClass::SameCrate {
                        def,
                        ns: def_namespaces(db, def),
                    }
                }
                None => BindingClass::RemainderFails,
            };
        }
        let defs = self.scope_defs(current_module, &last);
        if defs.is_empty() {
            return BindingClass::RemainderFails;
        }
        let mut ns = HashSet::new();
        let mut def = defs[0].1;
        for (slot, candidate) in defs {
            ns.insert(slot);
            def = candidate;
        }
        BindingClass::SameCrate { def, ns }
    }

    /// True for first segments that name external crates without
    /// proof: sysroot crates, textual `extern crate` idents, and the
    /// analyzed crate's own display name (Edition 2024 self-imports).
    fn known_extern(&self, first: &str) -> bool {
        if SYSROOT_CRATES.contains(&first)
            || self.extern_idents.contains(first)
            || self.member_idents.contains(first)
        {
            return true;
        }
        self.loaded
            .krate
            .display_name(self.db())
            .is_some_and(|name| name.canonical_name().to_string() == first)
    }

    /// Every `(namespace, def)` bound under `name` in `module`'s
    /// scope (all namespaces; unknown and non-item entries dropped).
    fn scope_defs(&self, module: Module, name: &str) -> Vec<(SlotNs, ModuleDef)> {
        let db = self.db();
        let mut out = Vec::new();
        for (bound, def) in module.scope(db, None) {
            if bound.as_str() != name {
                continue;
            }
            let ra_ap_hir::ScopeDef::ModuleDef(target) = def else {
                continue;
            };
            for ns in def_namespaces(db, target) {
                out.push((ns, target));
            }
        }
        out.sort_by_key(|(ns, _)| *ns);
        out.dedup();
        out
    }

    /// The enum named `name` in `module`'s scope, if any.
    fn scope_enum(&self, module: Module, name: &str) -> Option<Enum> {
        let db = self.db();
        module.scope(db, None).into_iter().find_map(|(bound, def)| {
            if bound.as_str() != name {
                return None;
            }
            match def {
                ra_ap_hir::ScopeDef::ModuleDef(ModuleDef::Adt(Adt::Enum(enumeration))) => {
                    Some(enumeration)
                }
                _ => None,
            }
        })
    }

    /// Resolve a glob target path: leading `crate`/`self`/`super`
    /// runs select the base (matched on source spelling, so a raw
    /// `r#crate` module never acts as the keyword), intermediate
    /// segments descend through child modules by unescaped name, and
    /// the final segment may name a module or an enum. Anything else
    /// (including an empty path) resolves nowhere.
    fn resolve_glob_target(&self, module: Module, segments: &[String]) -> Option<GlobTarget> {
        if segments.is_empty() {
            return None;
        }
        let db = self.db();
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

    /// Scope names (with definitions) a glob target offers to the
    /// importing module, or enum variants.
    fn target_defs(&self, target: GlobTarget, from: Module) -> Vec<(String, ModuleDef)> {
        let db = self.db();
        match target {
            GlobTarget::Module(module) => module
                .scope(db, Some(from))
                .into_iter()
                .filter_map(|(name, def)| match def {
                    ra_ap_hir::ScopeDef::ModuleDef(target) => {
                        Some((self.name(&name), target))
                    }
                    _ => None,
                })
                .collect(),
            GlobTarget::Enum(enumeration) => enumeration
                .variants(db)
                .into_iter()
                .map(|variant| {
                    (
                        self.name(&variant.name(db)),
                        ModuleDef::EnumVariant(variant),
                    )
                })
                .collect(),
        }
    }
}

/// A resolved glob target: a module or an enum (variants). Trait
/// globs are unstable (`use` of trait associated items, E0658) and
/// refuse as unresolvable, like anything else that is not globbable.
#[derive(Debug, Clone, Copy)]
enum GlobTarget {
    Module(Module),
    Enum(Enum),
}

/// One child module step of path resolution, by unescaped name
/// (through re-exported modules as well as declared ones, like
/// rustc).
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

/// The textual binding collector over one home module: records
/// import bindings, `mod` declarations and `extern crate` idents,
/// and emits the loader-boundary shapes (`#[macro_export]` macros,
/// `extern crate` rows live with the sweep, trait aliases,
/// `thread_local!` statics) directly. Enclosing inline modules gate
/// the descent (their dead twins contribute nothing); bodies never
/// bind module names.
struct BindCollector<'a, 'b> {
    loaded: &'a Loaded,
    /// Home scope path (unescaped) for this pass.
    home: Vec<String>,
    /// Display file of the file currently visited.
    file: String,
    items: &'b mut Vec<ApiItem>,
    bindings: &'b mut BTreeMap<Vec<String>, ScopeBindings>,
    externs: &'b mut HashMap<Vec<String>, Vec<ExternRecord>>,
    extern_idents: &'b mut HashSet<String>,
    ledger: &'b mut Ledger,
    public_scopes: &'a HashSet<Vec<String>>,
    /// Escaped display path per unescaped scope.
    scope_display: &'a HashMap<Vec<String>, Vec<String>>,
    /// Inline-module stack during the visit (unescaped).
    stack: Vec<String>,
    /// First unevaluable-`cfg` refusal (visitors cannot fail, so the
    /// pass records it and the driver returns it after the visit).
    refused: Option<ArchError>,
}

impl BindCollector<'_, '_> {
    /// Scope path of the current inline stack under this home.
    fn stack_path(&self) -> Vec<String> {
        let mut path = self.home.clone();
        path.extend(self.stack.iter().cloned());
        path
    }

    /// Whether a textual item is compiled under the loaded
    /// configuration. Inactive items are skipped (never inventoried);
    /// a predicate that cannot be proved records a typed refusal
    /// for the driver (visitors cannot fail; the traced predicate
    /// line anchors it).
    fn item_live(&mut self, attrs: &[syn::Attribute]) -> bool {
        match crate::ra_cfg::cfg_live(attrs, self.loaded.inventory.cfg_options()) {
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
}

/// True when `attrs` export a macro: a direct `#[macro_export]`, or
/// an enabled `#[cfg_attr(.., macro_export)]` (rustc expands the
/// payload, so the macro escapes on that configuration). `Err` on
/// unparseable structure (the gating pass already proved the
/// predicates; anything failing here is malformed).
fn has_macro_export(attrs: &[syn::Attribute], cfg: &CfgOptions) -> Result<bool, ()> {
    for attr in attrs {
        if crate::attr_path_is(attr.path(), "macro_export") {
            return Ok(true);
        }
        if !crate::attr_path_is(attr.path(), "cfg_attr") {
            continue;
        }
        let nested = attr
            .parse_args_with(
                syn::punctuated::Punctuated::<syn::Meta, syn::token::Comma>::parse_terminated,
            )
            .map_err(|_| ())?;
        let mut nested = nested.into_iter();
        nested.next().ok_or(())?;
        // Enabled conditions expand their payloads; disabled ones
        // drop them unexpanded. The gating pass already proved
        // these attributes, so `None` here is unreachable (mapped
        // to refusal, never to a guess).
        match crate::ra_cfg::item_cfg_active(std::slice::from_ref(attr), cfg) {
            Some(true) => {}
            Some(false) => continue,
            None => return Err(()),
        }
        for payload in nested {
            if crate::attr_path_is(payload.path(), "macro_export") {
                return Ok(true);
            }
        }
    }
    Ok(false)
}

impl<'ast> Visit<'ast> for BindCollector<'_, '_> {
    fn visit_item_use(&mut self, node: &'ast syn::ItemUse) {
        // cfg-dead imports are not compiled: never recorded, and an
        // unprovable predicate refuses the whole listing. Private
        // scopes record too: contradictions refuse wherever they
        // hide; only emission filters by publicity.
        if !self.item_live(&node.attrs) {
            return;
        }
        let public = is_public(&node.vis);
        let signature = normalize_ws(&node.to_token_stream().to_string());
        let line = node.span().start().line;
        let mut leaves = Vec::new();
        let mut globs = Vec::new();
        collect_use_leaves(&node.tree, &mut Vec::new(), &mut leaves, &mut globs);
        let entry = self.bindings.entry(self.stack_path()).or_default();
        for (leaf, path) in leaves {
            entry.explicit.push(Binding {
                leaf,
                path,
                public,
                signature: signature.clone(),
                file: self.file.clone(),
                line,
                generated: false,
            });
        }
        for segments in globs {
            entry.globs.push(GlobBinding {
                segments,
                public,
                signature: signature.clone(),
                file: self.file.clone(),
                line,
            });
        }
    }

    fn visit_item_mod(&mut self, node: &'ast syn::ItemMod) {
        // Dead declarations bind nothing (their cfg twin may live).
        if !self.item_live(&node.attrs) {
            return;
        }
        let name = unescape_raw(&node.ident.to_string()).to_owned();
        self.bindings
            .entry(self.stack_path())
            .or_default()
            .mod_decls
            .entry(name.clone())
            .or_default()
            .push((self.file.clone(), node.span().start().line));
        if let Some((_, content)) = &node.content {
            self.stack.push(name);
            for item in content {
                self.visit_item(item);
            }
            self.stack.pop();
        }
    }

    fn visit_block(&mut self, _node: &'ast syn::Block) {
        // Bodies are not module scope: a function-body import must
        // neither record nor emit (the previous inventory never
        // descended into bodies either).
    }

    fn visit_item_impl(&mut self, node: &'ast syn::ItemImpl) {
        // Dead impls contribute nothing (their items never compile).
        if !self.item_live(&node.attrs) {
            return;
        }
        syn::visit::visit_item_impl(self, node);
    }

    fn visit_item_trait(&mut self, node: &'ast syn::ItemTrait) {
        // Dead traits contribute nothing (their items never compile).
        if !self.item_live(&node.attrs) {
            return;
        }
        syn::visit::visit_item_trait(self, node);
    }

    fn visit_impl_item(&mut self, node: &'ast syn::ImplItem) {
        // Unnamed associated constants are invalid Rust (`const`
        // items in this context need a name); refuse rather than
        // track a phantom `_`. Module-level `const _` is legal and
        // never reaches this visitor.
        if let syn::ImplItem::Const(item) = node
            && item.ident == "_"
            && self.item_live(&item.attrs)
            && self.refused.is_none()
        {
            self.refused = Some(ArchError::Unsupported {
                file: self.file.clone(),
                line: item.span().start().line,
                kind: crate::RefusalKind::DuplicateDefinition,
            });
        }
        syn::visit::visit_impl_item(self, node);
    }

    fn visit_trait_item(&mut self, node: &'ast syn::TraitItem) {
        // Same rule as impl items (see `visit_impl_item`).
        if let syn::TraitItem::Const(item) = node
            && item.ident == "_"
            && self.item_live(&item.attrs)
            && self.refused.is_none()
        {
            self.refused = Some(ArchError::Unsupported {
                file: self.file.clone(),
                line: item.span().start().line,
                kind: crate::RefusalKind::DuplicateDefinition,
            });
        }
        syn::visit::visit_trait_item(self, node);
    }

    fn visit_item_trait_alias(&mut self, node: &'ast syn::ItemTraitAlias) {
        if !self.item_live(&node.attrs) {
            return;
        }
        self.ledger.visit();
        let public = is_public(&node.vis) && self.public_scopes.contains(&self.stack_path());
        if !public {
            self.ledger.skip(SkipReason::Private);
            return;
        }
        let signature = normalize_ws(&node.to_token_stream().to_string());
        let line = node.span().start().line;
        self.ledger.emit();
        self.items.push(ApiItem {
            path: join_path(&self.display_path(), &node.ident.to_string()),
            kind: "trait-alias".to_owned(),
            signature,
            file: self.file.clone(),
            line,
        });
    }

    fn visit_item_macro(&mut self, node: &'ast syn::ItemMacro) {
        if !self.item_live(&node.attrs) {
            return;
        }
        if is_macro_rules_def(&node.mac.path) {
            self.ledger.visit();
            // Only `#[macro_export]` macros escape their module, and
            // they land at the crate root whatever module defines
            // them.
            match has_macro_export(&node.attrs, self.loaded.inventory.cfg_options()) {
                Ok(true) => {}
                Ok(false) => {
                    self.ledger.skip(SkipReason::NonApiKind);
                    return;
                }
                Err(()) => {
                    if self.refused.is_none() {
                        self.refused = Some(ArchError::Unsupported {
                            file: self.file.clone(),
                            line: node.span().start().line,
                            kind: crate::RefusalKind::InvalidCfg,
                        });
                    }
                    return;
                }
            }
            let name = node
                .ident
                .as_ref()
                .map(ToString::to_string)
                .unwrap_or_else(|| "macro".to_owned());
            let signature = normalize_ws(&node.to_token_stream().to_string());
            let line = node.span().start().line;
            self.ledger.emit();
            self.items.push(ApiItem {
                path: name,
                kind: "macro".to_owned(),
                signature,
                file: self.file.clone(),
                line,
            });
            return;
        }
        if !is_thread_local_path_syn(&node.mac.path) {
            return;
        }
        // `thread_local!` entries are statics at the call scope,
        // exactly as rustc expands them (fixed grammar, no
        // resolution needed).
        let call = macro_call_text(&node.mac);
        let Some(entries) = crate::expansion::parse_thread_local_entries(&call) else {
            if self.refused.is_none() {
                self.refused = Some(ArchError::Unsupported {
                    file: self.file.clone(),
                    line: node.span().start().line,
                    kind: crate::RefusalKind::UnresolvedMacro,
                });
            }
            return;
        };
        for entry in entries {
            match crate::ra_cfg::item_cfg_active(&entry.attrs, self.loaded.inventory.cfg_options())
            {
                Some(true) => {}
                Some(false) => continue,
                None => {
                    if self.refused.is_none() {
                        self.refused = Some(ArchError::Unsupported {
                            file: self.file.clone(),
                            line: node.span().start().line,
                            kind: crate::RefusalKind::InvalidCfg,
                        });
                    }
                    return;
                }
            }
            self.ledger.visit();
            if !entry.public || !self.public_scopes.contains(&self.stack_path()) {
                self.ledger.skip(SkipReason::Private);
                continue;
            }
            self.ledger.emit();
            self.items.push(ApiItem {
                path: join_path(&self.display_path(), &entry.name),
                kind: "static".to_owned(),
                signature: entry.signature,
                file: self.file.clone(),
                line: node.span().start().line,
            });
        }
    }

    fn visit_item_extern_crate(&mut self, node: &'ast syn::ItemExternCrate) {
        if !self.item_live(&node.attrs) {
            return;
        }
        // Records always (the sweep attributes them against resolved
        // scopes); the declared ident is a known extern name.
        let ident = unescape_raw(&node.ident.to_string()).to_owned();
        let display = node
            .rename
            .as_ref()
            .map(|(_, renamed)| renamed.to_string())
            .unwrap_or_else(|| node.ident.to_string());
        let leaf = unescape_raw(&display).to_owned();
        self.extern_idents.insert(ident.clone());
        self.externs.entry(self.stack_path()).or_default().push(ExternRecord {
            ident,
            leaf,
            display,
            public: is_public(&node.vis),
            signature: normalize_ws(&node.to_token_stream().to_string()),
            file: self.file.clone(),
            line: node.span().start().line,
        });
    }
}

impl BindCollector<'_, '_> {
    /// Escaped display path of the current stack (module prefixes
    /// spell keywords with their marker, matching scope display).
    fn display_path(&self) -> Vec<String> {
        let stack = self.stack_path();
        self.scope_display
            .get(&stack)
            .cloned()
            .unwrap_or(stack)
    }
}

/// Normalized `path!tokens` text of a macro call: the path plus the
/// delimited body, without outer attributes (which belong to the
/// item, not the call).
fn macro_call_text(mac: &syn::Macro) -> String {
    use quote::ToTokens;
    let (open, close) = match mac.delimiter {
        syn::MacroDelimiter::Brace(_) => ("{", "}"),
        syn::MacroDelimiter::Paren(_) => ("(", ")"),
        syn::MacroDelimiter::Bracket(_) => ("[", "]"),
    };
    normalize_ws(&format!(
        "{}!{}{}{}",
        mac.path.to_token_stream(),
        open,
        mac.tokens,
        close
    ))
}

/// True for `macro_rules` definition paths (single `macro_rules`
/// segment, raw spelling aside).
fn is_macro_rules_def(path: &syn::Path) -> bool {
    crate::attr_path_is(path, "macro_rules")
}

/// True for `thread_local` call paths: bare or `std::`-qualified
/// (raw spellings aside).
fn is_thread_local_path_syn(path: &syn::Path) -> bool {
    if path.segments.len() == 1 {
        let text = path.segments[0].ident.to_string();
        return crate::unescape_raw(&text) == "thread_local";
    }
    if path.segments.len() == 2 {
        let head = path.segments[0].ident.to_string();
        let tail = path.segments[1].ident.to_string();
        return crate::unescape_raw(&head) == "std"
            && crate::unescape_raw(&tail) == "thread_local";
    }
    false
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

/// Explicit leaves (unescaped leaf plus full raw path) and glob
/// target segments (raw) of a `use` tree. `use a::{self}` binds the
/// prefix name with the prefix path (a bare `use self;` binds
/// nothing); `as _` binds nothing; source spelling is kept for
/// paths (the resolver tests keywords before unescaping) while
/// leaves unescape for scope comparison.
fn collect_use_leaves(
    tree: &syn::UseTree,
    prefix: &mut Vec<String>,
    leaves: &mut Vec<(String, Vec<String>)>,
    globs: &mut Vec<Vec<String>>,
) {
    match tree {
        syn::UseTree::Name(name) if name.ident == "self" => {
            // `use a::{self}` binds the prefix name with the prefix
            // path (a bare `use self;` binds nothing).
            if let Some(bound) = prefix.last() {
                leaves.push((unescape_raw(bound).to_owned(), prefix.clone()));
            }
        }
        syn::UseTree::Name(name) => {
            let text = name.ident.to_string();
            let mut path = prefix.clone();
            path.push(text.clone());
            leaves.push((unescape_raw(&text).to_owned(), path));
        }
        syn::UseTree::Rename(rename) => {
            let text = rename.rename.to_string();
            if text != "_" {
                let mut path = prefix.clone();
                path.push(rename.ident.to_string());
                leaves.push((unescape_raw(&text).to_owned(), path));
            }
        }
        syn::UseTree::Glob(_) => globs.push(prefix.clone()),
        syn::UseTree::Path(path) => {
            prefix.push(path.ident.to_string());
            collect_use_leaves(&path.tree, prefix, leaves, globs);
            prefix.pop();
        }
        syn::UseTree::Group(group) => {
            for tree in &group.items {
                collect_use_leaves(tree, prefix, leaves, globs);
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn ledger_balances_matched_outcomes() {
        let mut ledger = Ledger::default();
        assert!(ledger.balanced());
        ledger.visit();
        assert!(!ledger.balanced());
        ledger.emit();
        assert!(ledger.balanced());
        ledger.visit();
        ledger.skip(SkipReason::Private);
        assert!(ledger.balanced());
    }

    #[test]
    fn ledger_catches_missing_and_double_outcomes() {
        let mut missing = Ledger::default();
        missing.visit();
        assert!(!missing.balanced());
        let mut doubled = Ledger::default();
        doubled.visit();
        doubled.emit();
        doubled.skip(SkipReason::Private);
        assert!(!doubled.balanced());
    }
}
