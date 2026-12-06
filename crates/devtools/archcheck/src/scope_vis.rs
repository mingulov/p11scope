// SPDX-License-Identifier: GPL-3.0-or-later
// SPDX-FileCopyrightText: 2026 Denis Mingulov <denis@mingulov.com>
//! Resolved import visibility from rust-analyzer's name resolution.
//!
//! The public-API listing takes import existence, effective
//! visibility and namespace from RA's resolved scopes (per-name
//! [`DefMap`] item data), never from re-implemented import, macro
//! or cfg rules. Text and syntax exist only to attach source
//! positions to already-resolved items.

use std::collections::HashMap;

use ra_ap_base_db::{Crate as BaseCrate, FileId, all_crates};
use ra_ap_hir::{DefMap, Module, ModuleId, Visibility, db::HirDatabase};
use ra_ap_ide_db::RootDatabase;

/// One namespace slot of one scope name, as resolved.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, PartialOrd, Ord)]
pub(crate) enum SlotNs {
    Types,
    Values,
    Macros,
}

/// Effective visibility of one scope entry in one namespace.
#[derive(Debug, Clone)]
pub(crate) struct ScopeEntry {
    pub namespace: SlotNs,
    /// Effective visibility RA computed for this name in this scope.
    pub public: bool,
    /// True when the name arrived via an import (false: declared).
    pub imported: bool,
}

/// The [`DefMap`] of the analyzed crate, matched by root file.
/// Refuses (`None`) on zero or several matches: never a guessed crate.
pub(crate) fn defmap_for(db: &RootDatabase, root: FileId) -> Option<BaseCrate> {
    let mut found = None;
    for krate in all_crates(db).iter() {
        if krate.data(db).root_file_id != root {
            continue;
        }
        if found.is_some() {
            return None;
        }
        found = Some(*krate);
    }
    found
}

/// Scope entries of one def-map module: every name hir enumerates,
/// annotated with RA's per-namespace resolution.
pub(crate) fn scope_entries(
    db: &dyn HirDatabase,
    defmap: &DefMap,
    module: ModuleId,
    hir_module: Module,
) -> HashMap<String, Vec<ScopeEntry>> {
    let modules: HashMap<ModuleId, _> = defmap.modules().collect();
    let Some(data) = modules.get(&module) else {
        return HashMap::new();
    };
    let mut out: HashMap<String, Vec<ScopeEntry>> = HashMap::new();
    for (name, _def) in hir_module.scope(db, None) {
        let resolved = data.scope.get(&name);
        let mut entries = Vec::new();
        if let Some(item) = resolved.types {
            entries.push(ScopeEntry {
                namespace: SlotNs::Types,
                public: item.vis == Visibility::Public,
                imported: item.import.is_some(),
            });
        }
        if let Some(item) = resolved.values {
            entries.push(ScopeEntry {
                namespace: SlotNs::Values,
                public: item.vis == Visibility::Public,
                imported: item.import.is_some(),
            });
        }
        if let Some(item) = resolved.macros {
            entries.push(ScopeEntry {
                namespace: SlotNs::Macros,
                public: item.vis == Visibility::Public,
                imported: item.import.is_some(),
            });
        }
        out.insert(name.as_str().to_owned(), entries);
    }
    out
}
