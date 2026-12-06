// SPDX-License-Identifier: GPL-3.0-or-later
// SPDX-FileCopyrightText: 2026 Denis Mingulov <denis@mingulov.com>
//! rust-analyzer-backed module inventory.
//!
//! [`RaInventory`] is the compiler-exact replacement for the retired
//! hand-written module tree (kept as the differential oracle in
//! `tests/oracle/`): modules, `#[path]`, `include!`, `cfg`/`cfg_attr`,
//! raw identifiers, glob and nested re-exports and macro-generated
//! items resolve through rust-analyzer's name resolution, the same
//! rules `rustc` applies.
//!
//! Two loaders feed one inventory:
//!
//! * [`load_memory`] builds a single in-memory crate from explicit
//!   `(path, text)` pairs: fixture crates for tests and staged move
//!   excerpts (see `crate::excerpt`). No cargo run, no filesystem reads,
//!   hermetic.
//! * [`load_cargo`] loads a real workspace through `cargo metadata`
//!   ([`ra_ap_project_model`]) with default features, no dependencies,
//!   an empty sysroot and the default-build build-script cfgs (see
//!   [`crate::ra_cfg`]). Build scripts and proc-macro expansion never
//!   run; external names stay unresolved by design (named re-exports of
//!   them are listed in declared form, external globs are a typed
//!   refusal).
//!
//! [`RaInventory`] owns the salsa database and answers module walks,
//! module paths, file attribution (including `include!` fragments and
//! duplicate file inclusion) and original file/line mapping through
//! macro expansions.

use std::collections::{BTreeMap, BTreeSet, HashMap, HashSet};
use std::path::{Path, PathBuf};

use ra_ap_base_db::{
    CrateBuilderId, CrateDisplayName, CrateGraphBuilder, CrateName, CrateOrigin,
    CrateWorkspaceData, DependencyBuilder, Env, FileChange, FileId, FileSet, SourceRoot,
    TargetKind, VfsPath,
};
use ra_ap_cfg::CfgOptions;
use ra_ap_hir::{
    Crate, HasSource, HasVisibility, Module, ModuleDef, Name,
    db::HirDatabase,
    diagnostics::{AnyDiagnostic, UnresolvedMacroCall},
};
use ra_ap_ide_db::RootDatabase;
use ra_ap_paths::{AbsPath, AbsPathBuf, Utf8PathBuf};
use ra_ap_project_model::{
    CargoConfig, CfgOverrides, ManifestPath, ProjectManifest, ProjectWorkspace,
};
use ra_ap_span::Edition;
use ra_ap_syntax::{
    AstNode, SyntaxKind, SyntaxNode,
    ast::{AstToken, HasName, MacroCall, Module as AstModule},
};
use syn::visit::Visit;

use crate::ArchError;
use crate::ra_cfg::build_script_diff;
use crate::unescape_raw;

/// One in-memory source file for [`load_memory`].
#[derive(Debug, Clone)]
pub struct MemoryFile {
    /// Virtual relative path (`src/lib.rs`, `outside.rs`, `parent.rs`).
    /// Module/`include!` joining is lexical over these, mirroring the
    /// real layout.
    pub path: String,
    /// The file text.
    pub text: String,
    /// Display path override. Staged aliases (same content under a
    /// probe path) display as the file they stand in for; `None`
    /// displays `path`.
    pub display: Option<PathBuf>,
}

/// One analyzed crate: its root file plus the crate handle.
#[derive(Debug, Clone, Copy)]
pub struct CrateRoot {
    /// The loaded root file.
    pub root_file: FileId,
    /// The crate handle.
    pub krate: Crate,
}

/// Virtual path of the stub core root (outside the `/ra-mem/` tree, so
/// no listed file can collide with it).
const STUB_CORE_VPATH: &str = "/archcheck-synth/core.rs";

/// Display path of the stub core root. Excerpt entries with this
/// relative path are refused (see `crate::excerpt`): sharing it would
/// collide the reverse file map.
pub(crate) const STUB_CORE_DISPLAY: &str = "__archcheck_core.rs";

/// Stub `core` crate: declares the eager builtin macros rust-analyzer
/// resolves through the prelude (`include!` and friends) and
/// re-exports them through every edition prelude. Without a sysroot
/// there is no `core` to inject a prelude from, so `include!` would
/// stay unresolved and its content invisible; the stub restores
/// exactly the names name resolution needs, and nothing else (no
/// types, no derives, no configuration). Mirrors the corresponding
/// rust-analyzer minicore regions.
const STUB_CORE_SOURCE: &str = r#"//! Minimal stub core: eager builtin macros plus preludes.

#[rustc_builtin_macro]
#[macro_export]
macro_rules! include {
    ($file:expr $(,)?) => {{ /* compiler built-in */ }};
}

#[rustc_builtin_macro]
#[macro_export]
macro_rules! include_str {
    ($file:expr $(,)?) => {{ /* compiler built-in */ }};
}

#[rustc_builtin_macro]
#[macro_export]
macro_rules! include_bytes {
    ($file:expr $(,)?) => {{ /* compiler built-in */ }};
}

#[rustc_builtin_macro]
#[macro_export]
macro_rules! concat {
    ($($e:expr),* $(,)?) => {{ /* compiler built-in */ }};
}

#[rustc_builtin_macro]
#[macro_export]
macro_rules! env {
    ($($t:tt)*) => {{ /* compiler built-in */ }};
}

#[rustc_builtin_macro]
#[macro_export]
macro_rules! option_env {
    ($($t:tt)*) => {{ /* compiler built-in */ }};
}

#[rustc_builtin_macro]
#[macro_export]
macro_rules! cfg {
    ($($t:tt)*) => {{ /* compiler built-in */ }};
}

pub mod prelude {
    pub mod v1 {
        pub use crate::{
            cfg, concat, env, include, include_bytes, include_str, option_env,
        };
    }

    pub mod rust_2015 {
        pub use super::v1::*;
    }

    pub mod rust_2018 {
        pub use super::v1::*;
    }

    pub mod rust_2021 {
        pub use super::v1::*;
    }

    pub mod rust_2024 {
        pub use super::v1::*;
    }
}
"#;

/// One module in the resolved tree.
#[derive(Debug, Clone)]
pub struct ModuleInfo {
    /// The module handle.
    pub module: Module,
    /// Escaped path segments from the crate root (`type` renders as
    /// `r#type`, matching the source spelling; the crate root is `[]`).
    pub path: Vec<String>,
    /// Display path of the file holding the module definition (the
    /// including file for `include!` content, the macro call-site file
    /// for macro-generated modules).
    pub file: Option<PathBuf>,
    /// 1-based line of the module definition (`0` when unavailable).
    pub line: usize,
    /// True when the module is a whole file (out-of-line module or
    /// crate root), as opposed to an inline or block module.
    pub is_file_module: bool,
    /// True when the module and every ancestor carry unrestricted `pub`.
    pub public_chain: bool,
}

/// The resolved inventory: the database plus the file map.
///
/// Cheap to query (salsa memoizes); build once per analyzed crate or
/// excerpt side.
pub struct RaInventory {
    db: RootDatabase,
    /// Display path per loaded file.
    display: HashMap<FileId, PathBuf>,
    /// Loaded file per display path (for `include!` literal resolution).
    reverse: HashMap<PathBuf, FileId>,
    crates: Vec<CrateRoot>,
    /// Configuration the crates were resolved under. Cargo loads use
    /// one uniform configuration for every member (default features,
    /// one test flag, one target); memory loads carry the passed one.
    cfg: CfgOptions,
}

impl RaInventory {
    /// The analyzed crates (one for [`load_memory`], the workspace
    /// members for [`load_cargo`]).
    pub fn crates(&self) -> &[CrateRoot] {
        &self.crates
    }

    /// Canonical names of every loaded crate: first segments naming
    /// a member resolve as extern (dependency edges are unloaded,
    /// so contents stay unprovable, but membership itself is
    /// proven by the workspace).
    pub fn member_idents(&self) -> HashSet<String> {
        let db = self.hir_db();
        self.crates
            .iter()
            .filter_map(|found| {
                found
                    .krate
                    .display_name(db)
                    .map(|name| name.canonical_name().to_string())
            })
            .collect()
    }

    /// The configuration items were resolved under: textual side
    /// passes evaluate item `cfg` against exactly this.
    pub fn cfg_options(&self) -> &CfgOptions {
        &self.cfg
    }

    /// Display path of a loaded file.
    pub fn display_path(&self, file: FileId) -> Option<&PathBuf> {
        self.display.get(&file)
    }

    /// Loaded file id of a display path.
    pub fn file_id(&self, display: &Path) -> Option<FileId> {
        self.reverse.get(display).copied()
    }

    /// The concrete database: [`ra_ap_hir::Semantics`] needs a sized
    /// `DB`, which `hir_db` cannot supply.
    pub fn root_db(&self) -> &RootDatabase {
        &self.db
    }

    /// Every module of `krate`, parents before children, siblings sorted
    /// by escaped name (deterministic across runs and hash seeds).
    pub fn modules_of(&self, krate: Crate) -> Vec<ModuleInfo> {
        let db: &dyn HirDatabase = &self.db;
        let root = krate.root_module(db);
        let edition = krate.edition(db);
        let mut out = Vec::new();
        let mut stack = vec![root];
        let mut seen = HashSet::new();
        while let Some(module) = stack.pop() {
            if !seen.insert(module) {
                continue;
            }
            out.push(self.module_info(module, edition));
            let mut children: Vec<Module> = module.children(db).collect();
            children.sort_by_key(|child| self.module_sort_key(*child, edition));
            for child in children.into_iter().rev() {
                stack.push(child);
            }
        }
        out
    }

    /// Map each display path to its file-level module paths (sorted,
    /// deduplicated): the module a file is, not the modules it contains.
    /// Inline and block modules never home their containing file (their
    /// paths extend the file's home through the `syn` inline stack in
    /// consumers).
    ///
    /// Ordinary files map to their own module. An `include!` fragment
    /// maps to the including module(s); a file included as two modules
    /// maps to both. Macro-expansion files never appear (expansions have
    /// no loaded file identity); their items attribute to the call site
    /// through [`RaInventory::origin_of`].
    pub fn file_item_homes(&self, krate: Crate) -> BTreeMap<PathBuf, Vec<Vec<String>>> {
        let db: &dyn HirDatabase = &self.db;
        let mut homes: BTreeMap<PathBuf, Vec<Vec<String>>> = BTreeMap::new();
        for info in self.modules_of(krate) {
            // File modules home their own file even when empty.
            if info.is_file_module
                && let Some(file) = &info.file
            {
                push_unique(homes.entry(file.clone()).or_default(), &info.path);
            }
            for def in info.module.declarations(db) {
                // Child modules home through their own file-module arm,
                // never here: their file always differs from this
                // module's by construction.
                if matches!(def, ModuleDef::Module(_)) {
                    continue;
                }
                // Only items declared in this module home here: imports
                // and `#[macro_export]` macros visible here resolve to
                // definitions owned elsewhere.
                if def.module(db) != Some(info.module) {
                    continue;
                }
                let Some(home) = self.item_home_file(def) else {
                    continue;
                };
                if Some(&home) != info.file.as_ref() {
                    push_unique(homes.entry(home).or_default(), &info.path);
                }
            }
        }
        // Fragments with no declarations of their own (import-only
        // fragments) home through their includers instead.
        self.home_include_fragments(&mut homes);
        for paths in homes.values_mut() {
            paths.sort();
        }
        homes
    }

    /// Home `include!` fragments that declare nothing (import-only
    /// fragments are invisible to the declaration pass): for every
    /// expanded item-position `include!` with a literal path, the
    /// target file homes to the includer's homes extended by the
    /// inline stack at the call site. Runs to a fixpoint so nested
    /// includes resolve. Block, expression and type positions
    /// contain no module items and stay unhomed, as do uncollected
    /// calls (dead code, macro arguments) and user macros that
    /// merely share the spelling. Callers analyzing untrusted trees
    /// must run [`RaInventory::refuse_unresolved_includes`] first so
    /// failed expansions refuse instead of silently staying unhomed.
    fn home_include_fragments(&self, homes: &mut BTreeMap<PathBuf, Vec<Vec<String>>>) {
        let semantics = ra_ap_hir::Semantics::new(&self.db);
        for _ in 0..=self.display.len() {
            let mut changed = false;
            for (id, display) in &self.display {
                let Some(bases) = homes.get(display).cloned() else {
                    continue;
                };
                let editioned = ra_ap_base_db::EditionedFileId::current_edition(&self.db, *id);
                let root = semantics.parse(editioned).syntax().clone();
                for node in root.descendants() {
                    let Some(call) = MacroCall::cast(node) else {
                        continue;
                    };
                    let Some(stack) = include_home_stack(&call) else {
                        continue;
                    };
                    let Some(call_id) = semantics.to_def(&call) else {
                        continue;
                    };
                    if !call_id.loc(&self.db).def.is_include() {
                        continue;
                    }
                    let Some(literal) = include_literal(call.syntax()) else {
                        continue;
                    };
                    let joined =
                        crate::clean_path(&display.parent().unwrap_or(display).join(&literal));
                    let Some(target) = self.reverse.get(&joined) else {
                        continue;
                    };
                    let Some(target_display) = self.display.get(target) else {
                        continue;
                    };
                    for base in &bases {
                        let mut home = base.clone();
                        home.extend(stack.iter().cloned());
                        if !homes
                            .get(target_display)
                            .is_some_and(|paths| paths.contains(&home))
                        {
                            push_unique(homes.entry(target_display.clone()).or_default(), &home);
                            changed = true;
                        }
                    }
                }
            }
            if !changed {
                break;
            }
        }
    }

    /// Original `(display path, 1-based line)` of a hir file plus a byte
    /// offset inside it, mapping out through macro expansions to the
    /// outermost call site. `include!` expansions map to the fragment
    /// file with line `0` (consumers resolve the fragment line from the
    /// item identity). Returns `None` when the file is not loaded.
    pub fn origin_of(
        &self,
        hir_file: ra_ap_hir::HirFileId,
        offset: u32,
    ) -> Option<(PathBuf, usize)> {
        self.origin_mapped(hir_file, offset, true)
    }

    /// [`RaInventory::origin_of`] without `include!` awareness: every
    /// expansion maps to its call site. Fallback when a fragment line
    /// cannot be resolved.
    pub fn origin_of_call_site(
        &self,
        hir_file: ra_ap_hir::HirFileId,
        offset: u32,
    ) -> Option<(PathBuf, usize)> {
        self.origin_mapped(hir_file, offset, false)
    }

    fn origin_mapped(
        &self,
        hir_file: ra_ap_hir::HirFileId,
        offset: u32,
        include_aware: bool,
    ) -> Option<(PathBuf, usize)> {
        let mut file = hir_file;
        let mut offset = offset;
        loop {
            if let Some(call) = file.macro_file() {
                if include_aware && let Some(fragment) = self.include_fragment(call) {
                    let display = self.display.get(&fragment)?.clone();
                    return Some((display, 0));
                }
                let (call_file, call_offset) = self.macro_call_site(call)?;
                file = call_file;
                offset = call_offset;
                continue;
            }
            let editioned = file.file_id()?;
            let (real, _) = editioned.unpack(&self.db);
            let path = self.display.get(&real)?.clone();
            return Some((path, self.line_of(real, offset)));
        }
    }

    /// The loaded fragment file of an `include!` expansion, resolved
    /// from the call's string literal against the call file's
    /// directory. `None` for other macros, computed paths (`concat!`),
    /// unloaded targets, and calls nested inside other expansions
    /// (all fall back to call-site attribution).
    fn include_fragment(&self, call: ra_ap_hir::MacroCallId) -> Option<FileId> {
        let source_db = self.source_db();
        let loc = call.loc(&self.db);
        if !loc.def.is_include() {
            return None;
        }
        let site = loc.to_node(source_db);
        let call_file = self.real_file_id(site.file_id)?;
        let literal = include_literal(&site.value)?;
        let dir = self.display.get(&call_file)?;
        let joined = crate::clean_path(&dir.parent().unwrap_or(dir).join(&literal));
        self.reverse.get(&joined).copied()
    }

    /// The loaded file behind a hir file id, if it is real (not an
    /// expansion).
    fn real_file_id(&self, file: ra_ap_hir::HirFileId) -> Option<FileId> {
        if file.macro_file().is_some() {
            return None;
        }
        let editioned = file.file_id()?;
        let (real, _) = editioned.unpack(&self.db);
        self.display.contains_key(&real).then_some(real)
    }

    /// Refuse when rust-analyzer could not resolve or expand an
    /// `include!` macro call in `krate`: unresolved paths (qualified
    /// `std::include!`, aliases of missing imports, broken paths) and
    /// failed expansions (missing files) are typed refusals, never
    /// silent omissions. `include_str!` and `include_bytes!` cannot
    /// affect module/item inventories and are out of scope;
    /// cfg-inactive code produces no diagnostics and stays silent.
    /// `disk_base` joins relative display paths for the narrow-list
    /// leniency check: an include naming an existing but unloaded
    /// file is out of the compared scope (moves `--files` subsets,
    /// single-file analysis), not an omission.
    pub fn refuse_unresolved_includes(
        &self,
        krate: Crate,
        disk_base: Option<&Path>,
    ) -> Result<(), ArchError> {
        let db: &dyn HirDatabase = &self.db;
        // Alias maps per file, built lazily: `use std::include as inc`
        // makes `inc!` an include-family call.
        let mut aliases: HashMap<ra_ap_hir::HirFileId, HashSet<String>> = HashMap::new();
        for info in self.modules_of(krate) {
            let mut diags = Vec::new();
            // Inference inside diagnostics collection interns through
            // a thread-local database handle; attach it exactly as
            // rust-analyzer's own callers do, or struct-literal bodies
            // panic with "no db is attached".
            ra_ap_hir_ty::attach_db(db, || info.module.diagnostics(db, &mut diags, false));
            for diag in &diags {
                match diag {
                    AnyDiagnostic::UnresolvedMacroCall(call)
                        if call.is_bang
                            && is_include_call(
                                call,
                                self.include_aliases(call.range.file_id, &mut aliases),
                            ) =>
                    {
                        if self.include_lenient(
                            call.range.file_id,
                            call.range.value.start(),
                            disk_base,
                        ) {
                            continue;
                        }
                        let (file, line) =
                            self.diagnostic_position(call.range.file_id, call.range.value.start());
                        return Err(ArchError::Unsupported {
                            file,
                            line,
                            kind: crate::RefusalKind::UnresolvedIncludePath,
                        });
                    }
                    AnyDiagnostic::MacroError(error)
                        if self.is_include_error(
                            error.range.file_id,
                            error.range.value.start(),
                            self.include_aliases(error.range.file_id, &mut aliases),
                        ) =>
                    {
                        if self.include_lenient(
                            error.range.file_id,
                            error.range.value.start(),
                            disk_base,
                        ) {
                            continue;
                        }
                        let (file, line) = self
                            .diagnostic_position(error.range.file_id, error.range.value.start());
                        return Err(ArchError::Unsupported {
                            file,
                            line,
                            kind: crate::RefusalKind::UnexpandedInclude,
                        });
                    }
                    _ => {}
                }
            }
        }
        Ok(())
    }

    /// Refuse when rust-analyzer could not resolve or expand a
    /// non-`include!` macro call in `krate` that could generate
    /// module-scope items: unresolved item-position calls and
    /// failed expansions are typed `UnresolvedMacro` refusals,
    /// never silent omissions. Attribute and derive macros are
    /// outside the loader's expansion boundary (no proc-macro
    /// server) and never raise this; body/type/pattern calls
    /// cannot generate items and stay silent. `include!` calls
    /// belong to [`RaInventory::refuse_unresolved_includes`],
    /// which callers run first. Exemptions (each load-bearing,
    /// each pinned): path-called macros with an extern/unknown
    /// first segment (unresolvable without a sysroot or
    /// dependencies, by design), single-segment calls imported in
    /// their file, and prelude macro names (see
    /// `STDLIB_PRELUDE_MACROS`; `thread_local!` entries attribute
    /// textually in the api pass, so they never refuse here).
    /// `compile_error!` always refuses. Failed expansions stay
    /// silent only when confined (see `macro_error_confined`):
    /// a prelude builtin failing outside item position with no
    /// same-file shadowing definition.
    pub fn refuse_unresolved_macros(&self, krate: Crate) -> Result<(), ArchError> {
        let db: &dyn HirDatabase = &self.db;
        let mut leaves: HashMap<ra_ap_hir::HirFileId, HashSet<String>> = HashMap::new();
        let mut aliases: HashMap<ra_ap_hir::HirFileId, HashSet<String>> = HashMap::new();
        let mut defs: HashMap<ra_ap_hir::HirFileId, HashSet<String>> = HashMap::new();
        for info in self.modules_of(krate) {
            let mut diags = Vec::new();
            ra_ap_hir_ty::attach_db(db, || info.module.diagnostics(db, &mut diags, false));
            for diag in &diags {
                match diag {
                    AnyDiagnostic::MacroError(error)
                        if !self.is_include_error(
                            error.range.file_id,
                            error.range.value.start(),
                            self.include_aliases(error.range.file_id, &mut aliases),
                        ) =>
                    {
                        // Sysroot-caused builtin failures outside item
                        // position cannot generate items (see
                        // `macro_error_confined`); anything else is a
                        // genuine failure and refuses.
                        if self.macro_error_confined(
                            error.range.file_id,
                            error.range.value.start(),
                            &mut defs,
                        ) {
                            continue;
                        }
                        let (file, line) = self
                            .diagnostic_position(error.range.file_id, error.range.value.start());
                        return Err(ArchError::Unsupported {
                            file,
                            line,
                            kind: crate::RefusalKind::UnresolvedMacro,
                        });
                    }
                    AnyDiagnostic::UnresolvedMacroCall(call)
                        if call.is_bang
                            && !is_include_call(
                                call,
                                self.include_aliases(call.range.file_id, &mut aliases),
                            )
                            && self.refuse_macro_call(info.module, call, &mut leaves) =>
                    {
                        let (file, line) =
                            self.diagnostic_position(call.range.file_id, call.range.value.start());
                        return Err(ArchError::Unsupported {
                            file,
                            line,
                            kind: crate::RefusalKind::UnresolvedMacro,
                        });
                    }
                    _ => {}
                }
            }
        }
        Ok(())
    }

    /// True when an unresolved non-include `!`-call refuses: it sits
    /// at item position and is neither extern-pathed, file-imported
    /// nor prelude-named. `compile_error!` always refuses (see the
    /// method docs).
    fn refuse_macro_call(
        &self,
        module: Module,
        call: &UnresolvedMacroCall,
        leaves: &mut HashMap<ra_ap_hir::HirFileId, HashSet<String>>,
    ) -> bool {
        let Some(node) = self.macro_call_at(call.range.file_id, call.range.value.start()) else {
            return false;
        };
        if !is_item_position(&node) {
            return false;
        }
        let Some(path) = node.path() else {
            return false;
        };
        let segments: Vec<String> =
            path.segments().map(|segment| segment.syntax().text().to_string()).collect();
        if segments.len() > 1 {
            // Same-crate-anchored paths must resolve; extern/unknown
            // first segments are unresolvable by design.
            let head = segments[0].as_str();
            if matches!(head, "crate" | "self" | "super" | "$crate") {
                return true;
            }
            let text = head.to_owned();
            return self.scope_resolves(module, crate::unescape_raw(&text));
        }
        let Some(name) = segments.first() else {
            return false;
        };
        let text = name.to_owned();
        let name = crate::unescape_raw(&text);
        if name == "compile_error" {
            return true;
        }
        if STDLIB_PRELUDE_MACROS.contains(&name) {
            return false;
        }
        !self
            .file_use_leaves(call.range.file_id, leaves)
            .contains(name)
    }

    /// True when a macro-expansion failure is confined away from
    /// module-scope items: the failing call sits outside item
    /// position, names a single-segment prelude builtin, and no
    /// same-file `macro_rules!` definition shadows that name. Such
    /// a failure is sysroot-caused (rust-analyzer's eager input
    /// expansion cannot resolve prelude macros without one, so
    /// e.g. `concat!(stringify!(..))` inside a macro's output
    /// errors here and compiles under rustc) in a place that
    /// cannot generate items. Pathed calls refuse, and anything
    /// unlocatable refuses. (`compile_error!` needs no check
    /// here: it surfaces as unresolved, never as an expansion
    /// failure, so the unresolved arm owns it. Residual: a
    /// shadowing definition in another file, or in an enclosing
    /// scope of an expansion-internal call, is not modeled; that
    /// shape is body-confined and needs prelude shadowing plus a
    /// genuine expansion failure.)
    fn macro_error_confined(
        &self,
        file: ra_ap_hir::HirFileId,
        offset: ra_ap_syntax::TextSize,
        defs: &mut HashMap<ra_ap_hir::HirFileId, HashSet<String>>,
    ) -> bool {
        let Some(call) = self.macro_call_at(file, offset) else {
            return false;
        };
        let Some(path) = call.path() else {
            return false;
        };
        let segments: Vec<String> = path
            .segments()
            .map(|segment| segment.syntax().text().to_string())
            .collect();
        let [name] = segments.as_slice() else {
            return false;
        };
        let name = crate::unescape_raw(name);
        if is_item_position(&call) {
            return false;
        }
        if !STDLIB_PRELUDE_MACROS.contains(&name) {
            return false;
        }
        !self.file_macro_defs(file, defs).contains(name)
    }

    /// `macro_rules!` names defined in one hir file (syn-parsed,
    /// cached): a failing prelude-named call is only confined when
    /// no same-file definition shadows the builtin.
    fn file_macro_defs<'a>(
        &self,
        file: ra_ap_hir::HirFileId,
        cache: &'a mut HashMap<ra_ap_hir::HirFileId, HashSet<String>>,
    ) -> &'a HashSet<String> {
        cache.entry(file).or_insert_with(|| {
            struct Visitor {
                names: HashSet<String>,
            }
            impl<'ast> syn::visit::Visit<'ast> for Visitor {
                fn visit_item_macro(&mut self, node: &'ast syn::ItemMacro) {
                    let Some(ident) = node.ident.as_ref() else {
                        return;
                    };
                    if crate::attr_path_is(&node.mac.path, "macro_rules") {
                        let text = ident.to_string();
                        self.names.insert(crate::unescape_raw(&text).to_owned());
                    }
                }
            }
            let mut visitor = Visitor {
                names: HashSet::new(),
            };
            // Space-separated: expansion files carry no inter-token
            // whitespace, so raw text would not reparse.
            let text = crate::spaced_text(&file.parse_or_expand(self.source_db()));
            if let Ok(parsed) = syn::parse_file(&text) {
                visitor.visit_file(&parsed);
            }
            visitor.names
        })
    }

    /// True when `name` resolves in `module`'s scope.
    fn scope_resolves(&self, module: Module, name: &str) -> bool {
        let db: &dyn HirDatabase = &self.db;
        module
            .scope(db, None)
            .into_iter()
            .any(|(bound, _)| bound.as_str() == name)
    }

    /// Bound `use` leaf names in one hir file (syn-parsed, cached):
    /// the imports that could route an unresolved macro call.
    fn file_use_leaves<'a>(
        &self,
        file: ra_ap_hir::HirFileId,
        cache: &'a mut HashMap<ra_ap_hir::HirFileId, HashSet<String>>,
    ) -> &'a HashSet<String> {
        cache.entry(file).or_insert_with(|| {
            struct Visitor {
                leaves: HashSet<String>,
            }
            impl<'ast> syn::visit::Visit<'ast> for Visitor {
                fn visit_item_use(&mut self, node: &'ast syn::ItemUse) {
                    collect_leaf_names(&node.tree, &mut Vec::new(), &mut self.leaves);
                }
            }
            let mut visitor = Visitor {
                leaves: HashSet::new(),
            };
            // Space-separated: expansion files carry no inter-token
            // whitespace, so raw text would not reparse.
            let text = crate::spaced_text(&file.parse_or_expand(self.source_db()));
            if let Ok(parsed) = syn::parse_file(&text) {
                visitor.visit_file(&parsed);
            }
            visitor.leaves
        })
    }

    /// Position of a diagnostic: call-site file and line, mapped out
    /// of expansions; unknown spans stay empty/zero per the variant.
    fn diagnostic_position(
        &self,
        file: ra_ap_hir::HirFileId,
        offset: ra_ap_syntax::TextSize,
    ) -> (String, usize) {
        let start: u32 = offset.into();
        self.origin_of_call_site(file, start)
            .map(|(file, line)| (file.display().to_string(), line))
            .unwrap_or_default()
    }

    /// True when a macro-error diagnostic sits on an `include!`
    /// call (directly or through a file-local alias).
    fn is_include_error(
        &self,
        file: ra_ap_hir::HirFileId,
        offset: ra_ap_syntax::TextSize,
        aliases: &HashSet<String>,
    ) -> bool {
        self.macro_call_at(file, offset).is_some_and(|call| {
            call.path().is_some_and(|path| {
                path.segments().last().is_some_and(|segment| {
                    segment.name_ref().is_some_and(|name| {
                        let text = name.syntax().text().to_string();
                        let text = unescape_raw(&text);
                        text == "include" || aliases.contains(text)
                    })
                })
            })
        })
    }

    /// Alias names imported from an `include!` path in one file
    /// (`use std::include as inc;` records `inc`), built lazily and
    /// cached. Only consulted for calls rust-analyzer already
    /// flagged, so configuration-dead imports never cause refusals.
    fn include_aliases<'a>(
        &self,
        file: ra_ap_hir::HirFileId,
        cache: &'a mut HashMap<ra_ap_hir::HirFileId, HashSet<String>>,
    ) -> &'a HashSet<String> {
        cache.entry(file).or_insert_with(|| {
            // Space-separated: expansion files carry no inter-token
            // whitespace, so raw text would not reparse.
            collect_include_aliases(&crate::spaced_text(
                &file.parse_or_expand(self.source_db()),
            ))
        })
    }

    /// The macro call enclosing an offset, if any.
    fn macro_call_at(
        &self,
        file: ra_ap_hir::HirFileId,
        offset: ra_ap_syntax::TextSize,
    ) -> Option<MacroCall> {
        let node = file.parse_or_expand(self.source_db());
        let token = node.token_at_offset(offset).right_biased()?;
        token.parent_ancestors().find_map(MacroCall::cast)
    }

    /// Narrow-list leniency: an include literal naming an existing
    /// but unloaded file is out of the compared scope, not an
    /// omission. Anything else (listed files, missing files,
    /// computed paths) stays a refusal.
    fn include_lenient(
        &self,
        file: ra_ap_hir::HirFileId,
        offset: ra_ap_syntax::TextSize,
        disk_base: Option<&Path>,
    ) -> bool {
        let Some(call) = self.macro_call_at(file, offset) else {
            return false;
        };
        let Some(literal) = include_literal(call.syntax()) else {
            return false;
        };
        let start: u32 = offset.into();
        let Some((display, _)) = self.origin_of_call_site(file, start) else {
            return false;
        };
        let joined = crate::clean_path(&display.parent().unwrap_or(&display).join(&literal));
        if self.reverse.contains_key(&joined) {
            return false;
        }
        if joined.is_absolute() {
            return joined.is_file();
        }
        disk_base.is_some_and(|base| base.join(&joined).is_file())
    }

    /// 1-based line of byte `offset` in a loaded `file`.
    pub fn line_of(&self, file: FileId, offset: u32) -> usize {
        let source_db: &dyn ra_ap_base_db::SourceDatabase = &self.db;
        let index = ra_ap_ide_db::line_index(source_db, file);
        index.line_col(offset.into()).line as usize + 1
    }

    /// Borrow the database as the hir query interface.
    pub fn hir_db(&self) -> &dyn HirDatabase {
        &self.db
    }

    /// Borrow the database as the source query interface.
    pub fn source_db(&self) -> &dyn ra_ap_base_db::SourceDatabase {
        &self.db
    }

    fn module_info(&self, module: Module, edition: Edition) -> ModuleInfo {
        let db = self.hir_db();
        let path: Vec<String> = module
            .path_segments(db)
            .map(|name| escaped_name(&name, self.source_db(), edition))
            .collect();
        // The definition offset is the first rendered token, not the
        // range start: a node's range can cover leading trivia
        // (notably the first node in a file). Whole files have no
        // definition line of their own and stay at the top.
        let source = module.definition_source(db);
        let start = match &source.value {
            ra_ap_hir::ModuleSource::SourceFile(_) => 0,
            _ => first_content_offset(&source.value.node()).unwrap_or(0),
        };
        let (file, line) = self
            .origin_of(source.file_id, start)
            .map(|(file, line)| (Some(file), line))
            .unwrap_or((None, 0));
        let is_file_module = matches!(
            module.definition_source(db).value,
            ra_ap_hir::ModuleSource::SourceFile(_)
        );
        ModuleInfo {
            module,
            path,
            file,
            line,
            is_file_module,
            public_chain: self.public_chain(module),
        }
    }

    /// True when `module` and every ancestor up to (excluding) the crate
    /// root carry unrestricted `pub`.
    pub fn public_chain(&self, module: Module) -> bool {
        let db = self.hir_db();
        let mut current = module;
        loop {
            if current.is_crate_root(db) {
                return true;
            }
            if current.visibility(db) != ra_ap_hir::Visibility::Public {
                return false;
            }
            let Some(parent) = current.parent(db) else {
                return true;
            };
            current = parent;
        }
    }

    fn module_sort_key(&self, module: Module, edition: Edition) -> String {
        let db = self.hir_db();
        module
            .name(db)
            .map(|name| escaped_name(&name, self.source_db(), edition))
            .unwrap_or_default()
    }

    /// The loaded file holding (the source of) `def`: the real file for
    /// ordinary items, the fragment for `include!` content, the
    /// outermost macro call-site file for macro-generated items.
    fn item_home_file(&self, def: ModuleDef) -> Option<PathBuf> {
        let db = self.hir_db();
        let mut file = module_def_file(db, def)?;
        loop {
            if let Some(call) = file.macro_file() {
                if let Some(fragment) = self.include_fragment(call) {
                    return self.display.get(&fragment).cloned();
                }
                let (call_file, _) = self.macro_call_site(call)?;
                file = call_file;
                continue;
            }
            let editioned = file.file_id()?;
            let (real, _) = editioned.unpack(&self.db);
            return self.display.get(&real).cloned();
        }
    }

    /// `(call HirFileId, call-site byte offset)` of a macro expansion:
    /// the outermost position a user can open in an editor.
    fn macro_call_site(&self, call: ra_ap_hir::MacroCallId) -> Option<(ra_ap_hir::HirFileId, u32)> {
        let source_db = self.source_db();
        let loc = call.loc(&self.db);
        let site = loc.to_node(source_db);
        let start: u32 = site.value.text_range().start().into();
        Some((site.file_id, start))
    }

    /// Every loaded crate, ordered by root display path.
    fn all_crates(&self) -> Vec<CrateRoot> {
        let db = self.hir_db();
        let mut crates: Vec<CrateRoot> = Crate::all(db)
            .into_iter()
            .filter_map(|krate| {
                let source = krate.root_module(db).definition_source_file_id(db);
                let editioned = source.file_id()?;
                let (root_file, _) = editioned.unpack(&self.db);
                self.display
                    .contains_key(&root_file)
                    .then_some(CrateRoot { root_file, krate })
            })
            .collect();
        crates.sort_by_key(|c| self.display.get(&c.root_file).cloned());
        crates
    }
}

/// Build a single in-memory crate from `files` with `root` as its crate
/// root, under `cfg` and edition 2024.
///
/// `display_name` names the crate in diagnostics and duplicate-module
/// descriptions. A missing root is an [`ArchError::Usage`] error (the
/// api "no crate root" case).
pub fn load_memory(
    files: &[MemoryFile],
    root: &str,
    display_name: &str,
    cfg: CfgOptions,
) -> Result<RaInventory, ArchError> {
    let root_index = files
        .iter()
        .position(|file| file.path == root)
        .ok_or_else(|| ArchError::Usage(format!("ra: no crate root {root:?} in memory crate")))?;
    let mut file_set = FileSet::default();
    let mut display = HashMap::new();
    let mut ids = Vec::with_capacity(files.len());
    for (index, file) in files.iter().enumerate() {
        let id = FileId::from_raw(index as u32);
        let virtual_path = format!("/ra-mem/{}", file.path.trim_start_matches('/'));
        file_set.insert(id, VfsPath::new_virtual_path(virtual_path));
        match &file.display {
            Some(display_path) => display.insert(id, display_path.clone()),
            None => display.insert(id, PathBuf::from(&file.path)),
        };
        ids.push(id);
    }
    let root_id = ids[root_index];
    let core_id = FileId::from_raw(ids.len() as u32);
    file_set.insert(
        core_id,
        VfsPath::new_virtual_path(STUB_CORE_VPATH.to_owned()),
    );
    display.insert(core_id, PathBuf::from(STUB_CORE_DISPLAY));
    let mut graph = CrateGraphBuilder::default();
    let ws_data = triomphe::Arc::new(CrateWorkspaceData {
        target: Err("archcheck memory crate: no layout data".into()),
        toolchain: None,
    });
    let cwd = triomphe::Arc::new(AbsPathBuf::assert(Utf8PathBuf::from("/")));
    let main = graph.add_crate_root(
        root_id,
        Edition::Edition2024,
        Some(CrateDisplayName::from_canonical_name(display_name)),
        None,
        cfg.clone(),
        None,
        Env::default(),
        CrateOrigin::Local {
            repo: None,
            name: None,
        },
        Vec::new(),
        TargetKind::Lib {
            is_proc_macro: false,
        },
        cwd.clone(),
        ws_data.clone(),
    );
    let stub = add_stub_core(&mut graph, core_id, cwd, ws_data);
    graph
        .add_dep(
            main,
            DependencyBuilder::new(CrateName::normalize_dashes("core"), stub),
        )
        .map_err(|error| ArchError::Usage(format!("ra: stub core edge failed: {error:?}")))?;
    let mut change = FileChange::default();
    change.set_roots(vec![SourceRoot::new_local(file_set)]);
    change.set_crate_graph(graph);
    for (id, file) in ids.iter().zip(files.iter()) {
        change.change_file(*id, Some(file.text.clone()));
    }
    change.change_file(core_id, Some(STUB_CORE_SOURCE.to_owned()));
    let mut db = RootDatabase::new(None);
    change.apply(&mut db);
    let reverse: HashMap<PathBuf, FileId> = display
        .iter()
        .map(|(id, path)| (path.clone(), *id))
        .collect();
    let mut inventory = RaInventory {
        db,
        display,
        reverse,
        crates: Vec::new(),
        cfg,
    };
    let found = inventory
        .all_crates()
        .into_iter()
        .find(|c| c.root_file == root_id)
        .ok_or_else(|| {
            ArchError::Usage(format!(
                "ra: crate root {root:?} did not resolve to a crate"
            ))
        })?;
    inventory.crates = vec![found];
    Ok(inventory)
}

/// Lexically absolutize `path` against the current directory.
pub fn absolutize(path: &Path) -> PathBuf {
    if path.is_absolute() {
        return path.to_path_buf();
    }
    std::env::current_dir()
        .unwrap_or_else(|_| PathBuf::from("/"))
        .join(path)
}

/// True when two paths name the same file: fast lexical equality
/// first, then canonicalization (cargo metadata may spell paths
/// differently than the caller).
pub fn same_file(left: &Path, right: &Path) -> bool {
    if left == right {
        return true;
    }
    match (std::fs::canonicalize(left), std::fs::canonicalize(right)) {
        (Ok(left), Ok(right)) => left == right,
        _ => false,
    }
}

/// Load a cargo workspace: default features, no dependencies, an empty
/// sysroot, production (non-test) configuration, and the default-build
/// build-script cfgs on the `p11scope` package.
///
/// `manifest` is the workspace `Cargo.toml`. Every workspace member
/// becomes a loaded crate; consumers select theirs by root file.
pub fn load_cargo(manifest: &Path) -> Result<RaInventory, ArchError> {
    load_cargo_inner(manifest, false)
}

/// Test-configuration twin of [`load_cargo`]: `cfg(test)` on, features
/// and build-script cfgs unchanged. Layers attribution unions both
/// worlds (see `layers::load_attribution`); every other consumer loads
/// production only.
pub fn load_cargo_test(manifest: &Path) -> Result<RaInventory, ArchError> {
    load_cargo_inner(manifest, true)
}

fn load_cargo_inner(manifest: &Path, set_test: bool) -> Result<RaInventory, ArchError> {
    let manifest = absolutize(manifest);
    let Some(manifest_str) = manifest.to_str() else {
        return Err(ArchError::Usage(format!(
            "ra: manifest path is not UTF-8: {}",
            manifest.display()
        )));
    };
    let abs = AbsPathBuf::assert(Utf8PathBuf::from(manifest_str));
    let manifest_path =
        ManifestPath::try_from(abs).map_err(|error| ArchError::Usage(format!("ra: {error}")))?;
    let mut selective = CfgOverrides {
        global: ra_ap_cfg::CfgDiff::new(Vec::new(), Vec::new()),
        selective: Default::default(),
    }
    .selective;
    selective.insert("p11scope".to_owned(), build_script_diff());
    let config = CargoConfig {
        features: Default::default(),
        sysroot: None,
        set_test,
        no_deps: true,
        cfg_overrides: CfgOverrides {
            global: ra_ap_cfg::CfgDiff::new(Vec::new(), Vec::new()),
            selective,
        },
        ..Default::default()
    };
    let workspace =
        ProjectWorkspace::load(ProjectManifest::CargoToml(manifest_path), &config, &|_| {})
            .map_err(|error| ArchError::Usage(format!("ra: project load failed: {error:#}")))?;
    // Walk every package root into one local file set. Reached files
    // join their crate's module tree; the rest stay inert.
    let mut walked: BTreeMap<AbsPathBuf, (FileId, String)> = BTreeMap::new();
    for package_root in workspace.to_roots() {
        walk_package_root(&package_root, &mut walked)?;
    }
    let mut file_set = FileSet::default();
    for (path, (id, _)) in &walked {
        file_set.insert(*id, VfsPath::new_real_path(path.to_string()));
    }
    let core_id = FileId::from_raw(walked.len() as u32);
    file_set.insert(
        core_id,
        VfsPath::new_virtual_path(STUB_CORE_VPATH.to_owned()),
    );
    let mut loader = |path: &AbsPath| walked.get(path).map(|(id, _)| *id);
    let (mut graph, _proc_macros) = workspace.to_crate_graph(&mut loader, &Default::default());
    let members: Vec<CrateBuilderId> = graph.iter().collect();
    let ws_data = triomphe::Arc::new(CrateWorkspaceData {
        target: Err("archcheck cargo crate: no layout data".into()),
        toolchain: None,
    });
    let cwd = triomphe::Arc::new(AbsPathBuf::assert(Utf8PathBuf::from("/")));
    let stub = add_stub_core(&mut graph, core_id, cwd, ws_data);
    // One uniform configuration across members (see `RaInventory::cfg`).
    let member_cfg = members
        .first()
        .map(|member| graph[*member].cfg_options.clone())
        .unwrap_or_default();
    for member in members {
        graph
            .add_dep(
                member,
                DependencyBuilder::new(CrateName::normalize_dashes("core"), stub),
            )
            .map_err(|error| ArchError::Usage(format!("ra: stub core edge failed: {error:?}")))?;
    }
    let mut change = FileChange::default();
    change.set_roots(vec![SourceRoot::new_local(file_set)]);
    change.set_crate_graph(graph);
    for (id, text) in walked.values() {
        change.change_file(*id, Some(text.clone()));
    }
    change.change_file(core_id, Some(STUB_CORE_SOURCE.to_owned()));
    let mut db = RootDatabase::new(None);
    change.apply(&mut db);
    let mut display: HashMap<FileId, PathBuf> = walked
        .iter()
        .map(|(path, (id, _))| (*id, PathBuf::from(path.to_string())))
        .collect();
    display.insert(core_id, PathBuf::from(STUB_CORE_DISPLAY));
    let reverse: HashMap<PathBuf, FileId> = display
        .iter()
        .map(|(id, path)| (path.clone(), *id))
        .collect();
    let mut inventory = RaInventory {
        db,
        display,
        reverse,
        crates: Vec::new(),
        cfg: member_cfg,
    };
    inventory.crates = inventory.all_crates();
    Ok(inventory)
}

// --- small helpers (one decision each, named for the mutation sweep) ---

/// Escaped display of a module/item name in `edition` (`type` renders as
/// `r#type`, matching the source spelling).
fn escaped_name(name: &Name, db: &dyn ra_ap_base_db::SourceDatabase, edition: Edition) -> String {
    name.display(db, edition).to_string()
}

/// Add the stub `core` crate rooted at `core_id`, returning its
/// builder id. Callers add dependency edges from their own crates.
fn add_stub_core(
    graph: &mut CrateGraphBuilder,
    core_id: FileId,
    cwd: triomphe::Arc<AbsPathBuf>,
    ws_data: triomphe::Arc<CrateWorkspaceData>,
) -> CrateBuilderId {
    graph.add_crate_root(
        core_id,
        Edition::Edition2024,
        Some(CrateDisplayName::from_canonical_name("core")),
        None,
        CfgOptions::default(),
        None,
        Env::default(),
        CrateOrigin::Local {
            repo: None,
            name: None,
        },
        Vec::new(),
        TargetKind::Lib {
            is_proc_macro: false,
        },
        cwd,
        ws_data,
    )
}

/// Byte offset of the first rendered token under `node` (any
/// non-trivia token or outer doc comment): `None` for empty nodes.
fn first_content_offset(node: &SyntaxNode) -> Option<u32> {
    node.descendants_with_tokens()
        .filter_map(|element| element.into_token())
        .find(|token| {
            let kind = token.kind();
            if !kind.is_trivia() {
                return true;
            }
            if kind == SyntaxKind::COMMENT {
                let text = token.text();
                return (text.starts_with("///") && !text.starts_with("////"))
                    || (text.starts_with("/**") && !text.starts_with("/***"));
            }
            false
        })
        .map(|token| {
            let start: u32 = token.text_range().start().into();
            start
        })
}

/// Push `path` unless already present (duplicate file inclusion yields
/// one entry per distinct module path).
fn push_unique(paths: &mut Vec<Vec<String>>, path: &[String]) {
    if !paths.iter().any(|known| known == path) {
        paths.push(path.to_owned());
    }
}

/// The string literal of an `include!` call site, if the argument is
/// exactly one string (computed paths fall back to call-site
/// attribution). Quotes are stripped without escape processing: file
/// paths with escapes are pathological, and a miss only costs the
/// fragment home.
fn include_literal(call: &SyntaxNode) -> Option<String> {
    let call = MacroCall::cast(call.clone())?;
    let tree = call.token_tree()?;
    let mut strings = tree.syntax().children_with_tokens().filter_map(|element| {
        let token = element.into_token()?;
        if token.kind() == SyntaxKind::STRING {
            Some(token)
        } else {
            None
        }
    });
    let literal = strings.next()?;
    if strings.next().is_some() {
        return None;
    }
    // Unescaped exactly as rust-analyzer reads it (escapes and raw
    // strings alike); anything else is not a plain literal path.
    let text = ra_ap_syntax::ast::String::cast(literal)?;
    text.value().ok().map(|value| value.into_owned())
}

/// True when an unresolved macro call names the `include!` family,
/// directly or through a file-local alias.
fn is_include_call(call: &UnresolvedMacroCall, aliases: &HashSet<String>) -> bool {
    call.path.segments().last().is_some_and(|name| {
        let text = name.as_str();
        text == "include" || aliases.contains(text)
    })
}

/// Single-segment macro names the standard prelude provides:
/// unresolved in these loads only for lack of a sysroot (by
/// design), so item-position calls stay silent. `compile_error!` is
/// deliberately absent (it always refuses). `thread_local!` entries
/// attribute textually in the api pass; every other name here is
/// expression-only and cannot generate items.
const STDLIB_PRELUDE_MACROS: &[&str] = &[
    "addr_of",
    "addr_of_mut",
    "assert",
    "assert_eq",
    "assert_ne",
    "cfg",
    "column",
    "concat",
    "concat_idents",
    "dbg",
    "debug_assert",
    "debug_assert_eq",
    "debug_assert_ne",
    "env",
    "eprint",
    "eprintln",
    "file",
    "format",
    "format_args",
    "include",
    "include_bytes",
    "include_str",
    "line",
    "matches",
    "module_path",
    "offset_of",
    "option_env",
    "panic",
    "print",
    "println",
    "stringify",
    "thread_local",
    "todo",
    "unimplemented",
    "unreachable",
    "vec",
    "write",
    "writeln",
];

/// True when a macro call sits directly in an item list (file top
/// level, inline module, impl/trait body, extern block): positions
/// whose expansions can contribute module-scope items. Every other
/// position (blocks, expressions, types, macro arguments) contains
/// no module items.
fn is_item_position(call: &MacroCall) -> bool {
    matches!(
        call.syntax().parent().map(|node| node.kind()),
        Some(
            SyntaxKind::SOURCE_FILE
                | SyntaxKind::ITEM_LIST
                | SyntaxKind::ASSOC_ITEM_LIST
                | SyntaxKind::EXTERN_ITEM_LIST
        )
    )
}

/// Bound leaf names of a `use` tree (unescaped, `self` resolved to
/// the bound name, `as _` and bare scope keywords dropped): the
/// imports that could route an unresolved macro call.
fn collect_leaf_names(tree: &syn::UseTree, prefix: &mut Vec<String>, out: &mut HashSet<String>) {
    match tree {
        syn::UseTree::Name(name) => {
            let text = name.ident.to_string();
            let leaf = crate::unescape_raw(&text);
            if leaf == "self" {
                if let Some(bound) = prefix.last() {
                    out.insert(bound.clone());
                }
            } else if !matches!(leaf, "super" | "crate") {
                out.insert(leaf.to_owned());
            }
        }
        syn::UseTree::Rename(rename) => {
            let text = rename.rename.to_string();
            if text != "_" {
                out.insert(crate::unescape_raw(&text).to_owned());
            }
        }
        syn::UseTree::Glob(_) => {}
        syn::UseTree::Path(path) => {
            let text = path.ident.to_string();
            prefix.push(crate::unescape_raw(&text).to_owned());
            collect_leaf_names(&path.tree, prefix, out);
            prefix.pop();
        }
        syn::UseTree::Group(group) => {
            for tree in &group.items {
                collect_leaf_names(tree, prefix, out);
            }
        }
    }
}

/// Inline stack of an `include!` call for fragment homing: `Some`
/// when the call sits directly in an item list (file top level,
/// inline module, impl/trait body, extern block), with the enclosing
/// inline module names outermost-first. Every other position (blocks,
/// expressions, types, macro arguments) contains no module items.
fn include_home_stack(call: &MacroCall) -> Option<Vec<String>> {
    if !is_item_position(call) {
        return None;
    }
    let mut stack: Vec<String> = call
        .syntax()
        .ancestors()
        .filter_map(AstModule::cast)
        .filter_map(|module| module.name())
        .map(|name| name.syntax().text().to_string())
        .collect();
    stack.reverse();
    Some(stack)
}

/// Alias names imported from an `include!` path in `text`
/// (`use std::include as inc;` records `inc`, unescaped to match
/// resolver names). Unparseable text yields no aliases.
fn collect_include_aliases(text: &str) -> HashSet<String> {
    struct Visitor {
        aliases: HashSet<String>,
    }
    impl<'ast> syn::visit::Visit<'ast> for Visitor {
        fn visit_item_use(&mut self, node: &'ast syn::ItemUse) {
            collect_aliases(&node.tree, &mut self.aliases);
        }
    }
    fn collect_aliases(tree: &syn::UseTree, out: &mut HashSet<String>) {
        match tree {
            syn::UseTree::Name(_) | syn::UseTree::Glob(_) => {}
            syn::UseTree::Rename(rename) => {
                if unescape_raw(&rename.ident.to_string()) == "include" {
                    out.insert(unescape_raw(&rename.rename.to_string()).to_owned());
                }
            }
            syn::UseTree::Path(path) => collect_aliases(&path.tree, out),
            syn::UseTree::Group(group) => {
                for tree in &group.items {
                    collect_aliases(tree, out);
                }
            }
        }
    }
    let mut visitor = Visitor {
        aliases: HashSet::new(),
    };
    if let Ok(parsed) = syn::parse_file(text) {
        visitor.visit_file(&parsed);
    }
    visitor.aliases
}

/// The hir file holding (the source of) a module-level definition.
/// `None` for builtin types, which have no source.
fn module_def_file(db: &dyn HirDatabase, def: ModuleDef) -> Option<ra_ap_hir::HirFileId> {
    match def {
        ModuleDef::Module(module) => Some(module.definition_source_file_id(db)),
        ModuleDef::Function(function) => function.source(db).map(|in_file| in_file.file_id),
        ModuleDef::Adt(adt) => adt.source(db).map(|in_file| in_file.file_id),
        ModuleDef::EnumVariant(variant) => variant.source(db).map(|in_file| in_file.file_id),
        ModuleDef::Const(constant) => constant.source(db).map(|in_file| in_file.file_id),
        ModuleDef::Static(statik) => statik.source(db).map(|in_file| in_file.file_id),
        ModuleDef::Trait(trait_) => trait_.source(db).map(|in_file| in_file.file_id),
        ModuleDef::TypeAlias(alias) => alias.source(db).map(|in_file| in_file.file_id),
        ModuleDef::Macro(macros) => macros.source(db).map(|in_file| in_file.file_id),
        ModuleDef::BuiltinType(_) => None,
    }
}

/// A manifest-less directory loaded as one fixture crate.
pub struct DirLoad {
    /// The inventory.
    pub inventory: RaInventory,
    /// The selected crate.
    pub krate: Crate,
    /// The loaded directory (display paths join onto it).
    pub base: PathBuf,
}

/// Load a manifest-less directory as one fixture crate: every `*.rs`
/// under it plus `#[path]`/`include!` targets reached outside the walk,
/// under the production-like configuration (real target, no `test`,
/// union of mentioned features).
///
/// `roots` are the crate-root candidates in probe order
/// (`src/lib.rs`, `src/main.rs`, ...). A directory without a root is
/// `Ok(None)` (callers decide: usage error for `api`, layout fallback
/// for `layers`).
pub fn load_source_dir(dir: &Path, roots: &[&str]) -> Result<Option<DirLoad>, ArchError> {
    load_source_dir_inner(dir, roots, false)
}

/// Test-configuration twin of [`load_source_dir`]: `cfg(test)` on, the
/// feature union unchanged. Layers attribution unions both worlds.
pub fn load_source_dir_test(dir: &Path, roots: &[&str]) -> Result<Option<DirLoad>, ArchError> {
    load_source_dir_inner(dir, roots, true)
}

fn load_source_dir_inner(
    dir: &Path,
    roots: &[&str],
    with_test: bool,
) -> Result<Option<DirLoad>, ArchError> {
    let mut rels: BTreeSet<PathBuf> = crate::walk_rs_files(dir)?
        .into_iter()
        .map(|file| file.strip_prefix(dir).unwrap_or(&file).to_path_buf())
        .collect();
    // Escape fixpoint: `#[path]` may name files anywhere, and the walk
    // alone would miss them.
    for _ in 0..16 {
        let mut extra = Vec::new();
        for rel in &rels {
            let text = crate::read_source(&dir.join(rel))?;
            for target in escape_targets(&text, &dir.join(rel)) {
                let Ok(rel) = target.strip_prefix(dir).map(Path::to_path_buf) else {
                    continue;
                };
                if !rels.contains(&rel) && target.is_file() {
                    extra.push(rel);
                }
            }
        }
        if extra.is_empty() {
            break;
        }
        for rel in extra {
            rels.insert(rel);
        }
    }
    let root = roots
        .iter()
        .map(PathBuf::from)
        .find(|candidate| rels.contains(candidate));
    let Some(root) = root else {
        return Ok(None);
    };
    let mut files = Vec::new();
    let mut features = BTreeSet::new();
    let mut rels: Vec<PathBuf> = rels.into_iter().collect();
    rels.sort();
    for rel in &rels {
        let text = crate::read_source(&dir.join(rel))?;
        features.extend(crate::ra_cfg::features_in_source(&text));
        files.push(MemoryFile {
            path: display_key(rel),
            text,
            display: None,
        });
    }
    let inventory = load_memory(
        &files,
        &display_key(&root),
        "fixture",
        crate::ra_cfg::memory_cfg(with_test, &features),
    )?;
    let krate = inventory.crates()[0].krate;
    Ok(Some(DirLoad {
        inventory,
        krate,
        base: dir.to_path_buf(),
    }))
}

/// Display key of a path: `/`-joined normal components. Anchors
/// (root directory, Windows prefix) and `.` segments drop out, so an
/// absolute excerpt entry keys the same staged file its fixup names;
/// `..` segments stay, keeping the key injective over listed paths.
pub fn display_key(rel: &Path) -> String {
    rel.components()
        .filter_map(|component| match component {
            std::path::Component::Normal(part) => Some(part.to_string_lossy().into_owned()),
            std::path::Component::ParentDir => Some("..".to_owned()),
            std::path::Component::CurDir
            | std::path::Component::RootDir
            | std::path::Component::Prefix(_) => None,
        })
        .collect::<Vec<_>>()
        .join("/")
}

/// Absolute `#[path]` and `include!` targets named in `text`
/// (`origin` is the containing file), for the escape fixpoint.
fn escape_targets(text: &str, origin: &Path) -> Vec<PathBuf> {
    struct Visitor<'a> {
        origin: &'a Path,
        out: Vec<PathBuf>,
    }
    impl<'ast> syn::visit::Visit<'ast> for Visitor<'_> {
        fn visit_item_mod(&mut self, node: &'ast syn::ItemMod) {
            for attr in &node.attrs {
                if crate::attr_path_is(attr.path(), "path")
                    && let syn::Meta::NameValue(named) = &attr.meta
                    && let syn::Expr::Lit(literal) = &named.value
                    && let syn::Lit::Str(value) = &literal.lit
                {
                    self.out.push(crate::clean_path(
                        &self
                            .origin
                            .parent()
                            .unwrap_or(self.origin)
                            .join(value.value()),
                    ));
                }
                if crate::attr_path_is(attr.path(), "cfg_attr") {
                    for literal in attr_strings(&attr.meta) {
                        self.out.push(crate::clean_path(
                            &self.origin.parent().unwrap_or(self.origin).join(literal),
                        ));
                    }
                }
            }
            syn::visit::visit_item_mod(self, node);
        }

        fn visit_macro(&mut self, node: &'ast syn::Macro) {
            if crate::attr_path_is(&node.path, "include")
                && let Ok(literal) = node.parse_body::<syn::LitStr>()
            {
                self.out.push(crate::clean_path(
                    &self
                        .origin
                        .parent()
                        .unwrap_or(self.origin)
                        .join(literal.value()),
                ));
            }
            syn::visit::visit_macro(self, node);
        }
    }
    let Ok(parsed) = syn::parse_file(text) else {
        return Vec::new();
    };
    let mut visitor = Visitor {
        origin,
        out: Vec::new(),
    };
    visitor.visit_file(&parsed);
    visitor.out
}

/// Every string literal under a `cfg_attr` meta item (conservative:
/// any of them may be a conditional `path` value).
fn attr_strings(meta: &syn::Meta) -> Vec<String> {
    let mut out = Vec::new();
    match meta {
        syn::Meta::Path(_) => {}
        syn::Meta::List(list) => {
            if let Ok(items) = list.parse_args_with(
                syn::punctuated::Punctuated::<syn::Meta, syn::token::Comma>::parse_terminated,
            ) {
                for item in &items {
                    out.extend(attr_strings(item));
                }
            }
        }
        syn::Meta::NameValue(named) => {
            if let syn::Expr::Lit(literal) = &named.value
                && let syn::Lit::Str(text) = &literal.lit
            {
                out.push(text.value());
            }
        }
    }
    out
}

/// Recursively collect every `*.rs` file under a package root's include
/// dirs, skipping excluded prefixes, assigning file ids in sorted-path
/// order. Symlinks are not followed. An unreadable file is an
/// [`ArchError::Io`]: the old walker failed closed the same way, and a
/// missing target root would otherwise vanish from the crate graph.
fn walk_package_root(
    root: &ra_ap_project_model::PackageRoot,
    walked: &mut BTreeMap<AbsPathBuf, (FileId, String)>,
) -> Result<(), ArchError> {
    let mut stack: Vec<AbsPathBuf> = root.include.clone();
    while let Some(dir) = stack.pop() {
        if root.exclude.iter().any(|prefix| dir.starts_with(prefix)) {
            continue;
        }
        let fs_dir = PathBuf::from(dir.to_string());
        let entries = std::fs::read_dir(&fs_dir).map_err(|error| ArchError::Io {
            file: dir.to_string(),
            error,
        })?;
        let mut entries: Vec<_> =
            entries
                .collect::<Result<_, _>>()
                .map_err(|error| ArchError::Io {
                    file: dir.to_string(),
                    error,
                })?;
        entries.sort_by_key(|entry| entry.path());
        for entry in entries {
            let path = entry.path();
            let kind = entry.file_type().map_err(|error| ArchError::Io {
                file: path.display().to_string(),
                error,
            })?;
            if kind.is_dir() {
                let Some(text) = path.to_str() else {
                    return Err(ArchError::Usage(format!(
                        "ra: path is not UTF-8: {}",
                        path.display()
                    )));
                };
                stack.push(AbsPathBuf::assert(Utf8PathBuf::from(text)));
            } else if kind.is_file() && path.extension().is_some_and(|ext| ext == "rs") {
                let Some(text) = path.to_str() else {
                    return Err(ArchError::Usage(format!(
                        "ra: path is not UTF-8: {}",
                        path.display()
                    )));
                };
                let abs = AbsPathBuf::assert(Utf8PathBuf::from(text));
                if root.exclude.iter().any(|prefix| abs.starts_with(prefix)) {
                    continue;
                }
                if walked.contains_key(&abs) {
                    continue;
                }
                let content = std::fs::read_to_string(&path).map_err(|error| ArchError::Io {
                    file: path.display().to_string(),
                    error,
                })?;
                let id = FileId::from_raw(walked.len() as u32);
                walked.insert(abs, (id, content));
            }
        }
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn display_key_keeps_parent_segments() {
        // `..` segments stay, keeping the key injective over listed
        // paths; anchors and `.` drop out.
        assert_eq!(display_key(Path::new("sub/../x.rs")), "sub/../x.rs");
        assert_eq!(display_key(Path::new("/abs/x.rs")), "abs/x.rs");
        assert_eq!(display_key(Path::new("./x.rs")), "x.rs");
    }
}
