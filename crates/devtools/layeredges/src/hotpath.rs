//! SPDX-License-Identifier: GPL-3.0-or-later
//! SPDX-FileCopyrightText: 2026 Denis Mingulov <denis@mingulov.com>
//! The hot-path guard (plan row E4).
//!
//! `architecture/hot-path.toml` pins the per-event file set, derived from
//! the drain/reduce/output call path starting at the `account_drain`
//! per-event loops. Each listed file carries a `dyn` / generic-parameter
//! counter and the per-event functions that justify its listing.
//! [`check`] returns one typed [`HotRecord`] per violation; an empty list
//! is the pass. The ratchet is EXACT: every recorded count must equal the
//! observed count.
//!
//! * [`HotRecord::DynGrew`] / [`HotRecord::GenericsGrew`] — an observed
//!   count above the recorded one.
//! * [`HotRecord::DynShrank`] / [`HotRecord::GenericsShrank`] — an
//!   observed count below the recorded one, with a suggestion to lower the
//!   record. The record can never sit above reality as an upper bound.
//! * [`HotRecord::StaleHotFile`] — a listed file missing from the tree:
//!   remove it.
//! * [`HotRecord::UnlistedHotFile`] — a file reached from the per-event
//!   loops (through the call closure) that is not listed: list it with
//!   its justifying functions.
//! * [`HotRecord::StaleHotCall`] — a listed justification that is no
//!   longer reached from the per-event loops: remove it.
//!
//! Test code is excluded everywhere: `#[cfg(test)]`/`#[test]` items and
//! test-only modules contribute neither counts nor call-graph nodes, so a
//! production generic cannot hide behind a deleted test generic.
//! `#[cfg(feature = ...)]` code is included like any other code.
//!
//! # Call resolution limitations
//!
//! Calls resolve through the module tree for qualified paths
//! (`crate::events::poll_events_to_position`), through a unique-name index
//! for single-segment calls (`reduce_profile_event`) and method calls with
//! an uninferable receiver (`tracker.check_root_event`), and through the
//! enclosing `impl` type for `self` receivers. Qualified paths whose head
//! is a type rather than a module (`View::unknown`) fall back to the
//! unique-name guess; multi-segment paths with any other unknown head
//! resolve to nothing, and ambiguous names (several crate files define the
//! callee) resolve to nothing. Method dispatch is therefore covered only
//! where the name is unambiguous; the `dyn` counter is the backstop for
//! dynamic dispatch.

use std::collections::{BTreeMap, BTreeSet};
use std::path::{Path, PathBuf};

use serde::{Deserialize, Serialize};
use syn::visit::Visit as _;

use crate::LayeredgesError;
use crate::scan::{self, ParsedTree};

/// One hot-path verdict. Structurally compared (exact equality), never
/// matched as text.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
#[serde(tag = "kind", rename_all = "snake_case")]
pub enum HotRecord {
    /// An observed `dyn` count above the recorded one.
    DynGrew {
        /// Hot file, relative to the tree root (`src/...`).
        file: String,
        /// Observed `dyn` sites.
        observed: u64,
        /// Recorded count.
        recorded: u64,
    },
    /// An observed generic-parameter count above the recorded one.
    GenericsGrew {
        /// Hot file, relative to the tree root (`src/...`).
        file: String,
        /// Observed generic parameters.
        observed: u64,
        /// Recorded count.
        recorded: u64,
    },
    /// An observed `dyn` count below the recorded one.
    DynShrank {
        /// Hot file, relative to the tree root (`src/...`).
        file: String,
        /// Observed `dyn` sites.
        observed: u64,
        /// Recorded count.
        recorded: u64,
        /// Human instruction, naming the value to record.
        suggestion: String,
    },
    /// An observed generic-parameter count below the recorded one.
    GenericsShrank {
        /// Hot file, relative to the tree root (`src/...`).
        file: String,
        /// Observed generic parameters.
        observed: u64,
        /// Recorded count.
        recorded: u64,
        /// Human instruction, naming the value to record.
        suggestion: String,
    },
    /// A listed file missing from the tree: remove it.
    StaleHotFile {
        /// Listed file that does not exist.
        file: String,
    },
    /// A file reached from the per-event loops that is not listed.
    UnlistedHotFile {
        /// Reached but unlisted file, relative to the tree root.
        file: String,
        /// The reached function that pulled it in.
        via: String,
    },
    /// A listed justification no longer reached from the loops.
    StaleHotCall {
        /// Hot file carrying the stale justification.
        file: String,
        /// Justification that is no longer reached.
        call: String,
    },
}

#[derive(Debug, Deserialize)]
struct RatchetFile {
    mode: String,
    seeds: Vec<String>,
    files: BTreeMap<String, HotEntry>,
}

#[derive(Debug, Deserialize, Clone)]
#[serde(deny_unknown_fields)]
struct HotEntry {
    #[serde(default, rename = "dyn")]
    dyn_count: u64,
    #[serde(default)]
    generics: u64,
    #[serde(default)]
    calls: Vec<String>,
}

/// Scan the hot files of `tree_root` against the ratchet at
/// `ratchet_path`. Returns the verdict records (empty is the pass), in
/// deterministic order.
pub fn check(tree_root: &Path, ratchet_path: &Path) -> Result<Vec<HotRecord>, LayeredgesError> {
    let parsed = scan::parse_tree(tree_root)?;
    let ratchet = load_ratchet(ratchet_path)?;
    check_parsed(&parsed, &ratchet)
}

/// [`check`] on an already-parsed tree and loaded ratchet.
pub fn check_parsed(
    parsed: &ParsedTree,
    ratchet: &HotRatchet,
) -> Result<Vec<HotRecord>, LayeredgesError> {
    let index = FnIndex::build(parsed);
    let reached = expand_seeds(parsed, &index, &ratchet.seeds)?;
    let mut records = Vec::new();

    // Every reached file must be listed.
    let mut reached_files: BTreeMap<PathBuf, &String> = BTreeMap::new();
    for (pos, via) in &reached {
        let def = &index.fns[*pos];
        // First caller wins: deterministic (BTreeMap iteration order).
        reached_files.entry(def.file.clone()).or_insert(via);
    }
    for (file, via) in &reached_files {
        let name = file.to_string_lossy().into_owned();
        if !ratchet.files.contains_key(&name) {
            records.push(HotRecord::UnlistedHotFile {
                file: name,
                via: (*via).clone(),
            });
        }
    }

    // Reached function names per file, for justification checks.
    let mut reached_names: BTreeMap<PathBuf, BTreeSet<&str>> = BTreeMap::new();
    for pos in reached.keys() {
        let def = &index.fns[*pos];
        reached_names
            .entry(def.file.clone())
            .or_default()
            .insert(def.name.as_str());
    }

    for (name, entry) in &ratchet.files {
        let rel = Path::new(name);
        if !parsed.files.contains_key(rel) {
            records.push(HotRecord::StaleHotFile { file: name.clone() });
            continue;
        }
        let node = owner_of(parsed, rel)?;
        if parsed.nodes[node].cfg_test {
            return Err(LayeredgesError::Spec {
                message: format!("hot file {name} is test-only"),
            });
        }
        let file = parsed.files.get(rel).expect("listed file is parsed");
        let (dyn_count, generics) = scan::count_hot_metrics(file);
        if dyn_count > entry.dyn_count {
            records.push(HotRecord::DynGrew {
                file: name.clone(),
                observed: dyn_count,
                recorded: entry.dyn_count,
            });
        } else if dyn_count < entry.dyn_count {
            records.push(HotRecord::DynShrank {
                file: name.clone(),
                observed: dyn_count,
                recorded: entry.dyn_count,
                suggestion: format!("lower the record to {dyn_count}"),
            });
        }
        if generics > entry.generics {
            records.push(HotRecord::GenericsGrew {
                file: name.clone(),
                observed: generics,
                recorded: entry.generics,
            });
        } else if generics < entry.generics {
            records.push(HotRecord::GenericsShrank {
                file: name.clone(),
                observed: generics,
                recorded: entry.generics,
                suggestion: format!("lower the record to {generics}"),
            });
        }
        for call in &entry.calls {
            let defined = index
                .fns
                .iter()
                .any(|def| def.file == *rel && def.name == *call);
            if !defined {
                return Err(LayeredgesError::Spec {
                    message: format!("hot file {name} justification `{call}` names no function"),
                });
            }
            let is_reached = reached_names
                .get(rel)
                .is_some_and(|names| names.contains(call.as_str()));
            if !is_reached {
                records.push(HotRecord::StaleHotCall {
                    file: name.clone(),
                    call: call.clone(),
                });
            }
        }
    }
    Ok(records)
}

/// A loaded hot-path ratchet: seed function paths plus the file table.
#[derive(Debug)]
pub struct HotRatchet {
    /// Module-path-qualified seed functions (`a::b::seed_fn`).
    pub seeds: Vec<String>,
    /// File (tree-relative) -> recorded counters and justifications.
    pub files: BTreeMap<String, HotEntryData>,
}

/// One file row of the ratchet.
#[derive(Debug, Clone)]
pub struct HotEntryData {
    /// Recorded `dyn` count.
    pub dyn_count: u64,
    /// Recorded generic-parameter count.
    pub generics: u64,
    /// Per-event functions in this file justifying its listing.
    pub calls: Vec<String>,
}

/// Load and validate `architecture/hot-path.toml`.
pub fn load_ratchet(path: &Path) -> Result<HotRatchet, LayeredgesError> {
    let text = std::fs::read_to_string(path).map_err(|e| LayeredgesError::Io {
        path: path.to_path_buf(),
        message: e.to_string(),
    })?;
    let file: RatchetFile = toml::from_str(&text).map_err(|e| LayeredgesError::Spec {
        message: format!("{}: invalid TOML: {e}", path.display()),
    })?;
    if file.mode != "ratchet" {
        return Err(LayeredgesError::Spec {
            message: format!(
                "{}: mode is {:?}, only \"ratchet\" exists in 0.8.1",
                path.display(),
                file.mode
            ),
        });
    }
    if file.seeds.is_empty() {
        return Err(LayeredgesError::Spec {
            message: format!("{}: no per-event seed functions", path.display()),
        });
    }
    let mut files = BTreeMap::new();
    for (name, entry) in &file.files {
        if entry.calls.is_empty() {
            return Err(LayeredgesError::Spec {
                message: format!(
                    "{path}: hot file {name} names no justifying call",
                    path = path.display()
                ),
            });
        }
        files.insert(
            name.clone(),
            HotEntryData {
                dyn_count: entry.dyn_count,
                generics: entry.generics,
                calls: entry.calls.clone(),
            },
        );
    }
    Ok(HotRatchet {
        seeds: file.seeds.clone(),
        files,
    })
}

/// The file-owning node for a tree-relative file: the node whose `.file`
/// it is, or the root for its extra files.
fn owner_of(parsed: &ParsedTree, rel: &Path) -> Result<usize, LayeredgesError> {
    if parsed.root_extra_files.iter().any(|f| f == rel) {
        return Ok(parsed.root);
    }
    parsed
        .nodes
        .iter()
        .position(|n| !n.inline && n.file == rel)
        .ok_or_else(|| LayeredgesError::Spec {
            message: format!("hot file {} is in no module", rel.display()),
        })
}

/// Expand the seed functions through the call graph: every reachable
/// non-test function, with the caller that pulled it in.
fn expand_seeds(
    parsed: &ParsedTree,
    index: &FnIndex,
    seeds: &[String],
) -> Result<BTreeMap<usize, String>, LayeredgesError> {
    // Resolve each seed to exactly one non-test function.
    let mut starts = Vec::new();
    for seed in seeds {
        let mut parts: Vec<&str> = seed.split("::").collect();
        let Some(name) = parts.pop() else {
            return Err(LayeredgesError::Spec {
                message: format!("seed `{seed}` names no function"),
            });
        };
        let mut node = parsed.root;
        for part in &parts {
            node = parsed
                .child(node, part)
                .map_err(|_| LayeredgesError::Spec {
                    message: format!("seed `{seed}` walks through unknown module `{part}`"),
                })?;
        }
        let mut hits = Vec::new();
        for (pos, def) in index.fns.iter().enumerate() {
            if def.name == name && is_in_subtree(parsed, def.node, node) {
                hits.push(pos);
            }
        }
        match hits.len() {
            0 => {
                return Err(LayeredgesError::Spec {
                    message: format!("seed `{seed}` matches no function"),
                });
            }
            1 => starts.push(hits[0]),
            _ => {
                return Err(LayeredgesError::Spec {
                    message: format!("seed `{seed}` is ambiguous ({} matches)", hits.len()),
                });
            }
        }
    }

    // Breadth-first expansion over resolved calls.
    let mut reached: BTreeMap<usize, String> = BTreeMap::new();
    let mut queue: Vec<usize> = Vec::new();
    for pos in starts {
        if reached.insert(pos, "seed".to_string()).is_none() {
            queue.push(pos);
        }
    }
    while let Some(pos) = queue.pop() {
        let caller = index.fns[pos].name.clone();
        let caller_file = index.fns[pos].file.to_string_lossy().into_owned();
        for (target, callee) in index.resolve_calls(parsed, pos) {
            let via = format!("{caller} -> {callee} ({caller_file})");
            if reached.insert(target, via.clone()).is_none() {
                queue.push(target);
            }
        }
    }
    // Human audit dump (never a decision input): the full reached set for
    // reviewing the closure against the real call path.
    if std::env::var_os("P11SCOPE_HOT_DUMP").is_some() {
        let mut rows: Vec<(String, String, String)> = reached
            .iter()
            .map(|(pos, via)| {
                let def = &index.fns[*pos];
                (
                    def.file.to_string_lossy().into_owned(),
                    def.name.clone(),
                    via.clone(),
                )
            })
            .collect();
        rows.sort();
        for (file, name, via) in rows {
            eprintln!("hot-reached {file} :: {name} <= {via}");
        }
    }
    Ok(reached)
}

/// True when `inner` is `outer` itself or descends from it.
fn is_in_subtree(parsed: &ParsedTree, inner: usize, outer: usize) -> bool {
    let mut id = inner;
    loop {
        if id == outer {
            return true;
        }
        if id == parsed.root {
            return false;
        }
        id = parsed.nodes[id].parent;
    }
}

/// One collected call: a path call (`a::b()`) or a method call
/// (`recv.name()`, possibly on `self`).
#[derive(Debug)]
enum Call {
    Path(Vec<String>),
    Method {
        receiver_is_self: bool,
        name: String,
    },
}

/// Method names never resolved by bare-name guess. Each is a standard
/// library method that outnumbers its same-named crate function at call
/// sites (`map.keys()`, `opt.map()`, `cell.set()`, `mutex.lock()`); some
/// are already ambiguous in the tree (`contains`, `set`), the rest are
/// verified single-definition collisions in the round-1 closure dump.
/// `Default::default()` used as `X::default()` is handled by the type
/// index; only bare `default()` guesses are refused here. A per-event
/// crate method with exactly one of these names, called on a non-`self`
/// receiver, would be missed: no such method exists in the tree today.
/// The stoplist is reviewed with every closure change.
const METHOD_STOPLIST: &[&str] = &[
    "as_bytes",
    "as_deref",
    "as_mut_ptr",
    "as_ptr",
    "as_raw_fd",
    "contains",
    "default",
    "entry",
    "join",
    "keys",
    "lock",
    "map",
    "pop_first",
    "replace",
    "set",
];

/// The crate-local, non-test function index: free functions and methods by
/// name, with bodies for expansion and `impl` types for `self` receivers.
struct FnIndex {
    fns: Vec<FnDef>,
    /// Method/self-type name -> files defining an `impl` for it.
    impl_files: BTreeMap<String, Vec<PathBuf>>,
    /// Struct/enum/union/trait name -> files defining it (for
    /// `Type::assoc` calls whose head is not a module).
    type_files: BTreeMap<String, Vec<PathBuf>>,
}

struct FnDef {
    name: String,
    file: PathBuf,
    node: usize,
    /// Steps from the file root to the item (through `mod` bodies and
    /// `impl` blocks).
    path: Vec<Step>,
    /// Enclosing `impl` self type, for methods.
    self_ty: Option<String>,
}

#[derive(Debug, Clone, Copy)]
enum Step {
    Item(usize),
    Assoc(usize),
}

impl FnIndex {
    /// Index every non-test function in the tree (test-only modules and
    /// `#[cfg(test)]`/`#[test]` items are skipped).
    fn build(parsed: &ParsedTree) -> Self {
        let mut index = FnIndex {
            fns: Vec::new(),
            impl_files: BTreeMap::new(),
            type_files: BTreeMap::new(),
        };
        for (rel, start) in parsed.scan_units() {
            let file = &parsed.files[&rel];
            if parsed.nodes[start].cfg_test {
                continue;
            }
            let mut collector = FnCollector {
                parsed,
                rel: rel.clone(),
                node: start,
                index: &mut index,
            };
            collector.collect(file, start);
        }
        index
    }

    /// Look up a function body by its item path.
    fn body<'f>(&self, parsed: &'f ParsedTree, def: &FnDef) -> &'f syn::Block {
        let file = &parsed.files[&def.file];
        let mut items: &[syn::Item] = &file.items;
        let mut current_impl: Option<&syn::ItemImpl> = None;
        for step in &def.path {
            match step {
                Step::Item(i) => match &items[*i] {
                    syn::Item::Fn(f) => return &f.block,
                    syn::Item::Mod(m) => {
                        items = m
                            .content
                            .as_ref()
                            .map(|(_, body)| body.as_slice())
                            .unwrap_or(&[]);
                    }
                    syn::Item::Impl(imp) => {
                        current_impl = Some(imp);
                    }
                    _ => panic!("fn index path drifted"),
                },
                Step::Assoc(j) => {
                    let imp = current_impl.expect("assoc step inside impl");
                    match &imp.items[*j] {
                        syn::ImplItem::Fn(m) => return &m.block,
                        _ => panic!("fn index path drifted"),
                    }
                }
            }
        }
        panic!("fn index path ended without a body");
    }

    /// Resolve every call in the function body to reached index positions.
    /// Returns each target with the callee name for `via` attribution.
    fn resolve_calls(&self, parsed: &ParsedTree, pos: usize) -> Vec<(usize, String)> {
        let def = &self.fns[pos];
        let body = self.body(parsed, def);
        let mut collector = CallCollector { calls: Vec::new() };
        collector.visit_block(body);
        let mut out = Vec::new();
        for call in &collector.calls {
            let callee = match call {
                Call::Path(segs) => segs.last().cloned().unwrap_or_default(),
                Call::Method { name, .. } => name.clone(),
            };
            for target in self.resolve_call(parsed, def, call) {
                if !out.iter().any(|(pos, _)| *pos == target) {
                    out.push((target, callee.clone()));
                }
            }
        }
        out
    }

    /// Resolve one call to index positions in a single file (or none when
    /// ambiguous or external).
    fn resolve_call(&self, parsed: &ParsedTree, caller: &FnDef, call: &Call) -> Vec<usize> {
        match call {
            Call::Path(segs) => {
                if segs.len() > 1 {
                    // Qualified path: resolve through the module tree
                    // (`crate::m::f`); a `Type::assoc` call whose head is
                    // not a module resolves through the type index. Any
                    // other multi-segment head (e.g. `mem::replace`) is
                    // external and resolves to nothing: no bare-name
                    // guess, so an external call can never pull a file
                    // into the hot set.
                    if let Some(file) = self.resolve_qualified(parsed, caller.node, segs) {
                        return self.positions_in_file(&file, &segs[segs.len() - 1]);
                    }
                    if segs.len() >= 2
                        && let Some(files) = self.type_files.get(&segs[segs.len() - 2])
                        && files.len() == 1
                    {
                        return self.positions_in_file(&files[0], &segs[segs.len() - 1]);
                    }
                    return Vec::new();
                }
                self.positions_by_name(&segs[0])
            }
            Call::Method {
                receiver_is_self,
                name,
            } => {
                if *receiver_is_self
                    && let Some(ty) = &caller.self_ty
                    && let Some(files) = self.impl_files.get(ty)
                    && files.len() == 1
                {
                    let hits = self.positions_in_file(&files[0], name);
                    if !hits.is_empty() {
                        return hits;
                    }
                }
                if METHOD_STOPLIST.contains(&name.as_str()) {
                    return Vec::new();
                }
                self.positions_by_name(name)
            }
        }
    }

    /// Positions of same-named functions in exactly one file, else none.
    fn positions_by_name(&self, name: &str) -> Vec<usize> {
        let mut files = BTreeSet::new();
        for def in &self.fns {
            if def.name == name {
                files.insert(def.file.clone());
            }
        }
        if files.len() != 1 {
            return Vec::new();
        }
        let only = files.iter().next().expect("one file");
        self.positions_in_file(only, name)
    }

    /// All index positions with this name in this file.
    fn positions_in_file(&self, file: &Path, name: &str) -> Vec<usize> {
        self.fns
            .iter()
            .enumerate()
            .filter(|(_, def)| def.file == file && def.name == name)
            .map(|(pos, _)| pos)
            .collect()
    }

    /// Resolve a multi-segment path call through the module tree to the
    /// defining file: `self::`/`super::` against the caller node, then
    /// module descent, with the last segment the function name.
    fn resolve_qualified(
        &self,
        parsed: &ParsedTree,
        caller: usize,
        segs: &[String],
    ) -> Option<PathBuf> {
        let mut parts: &[String] = segs;
        // Strip a value head (`Type::assoc`): the head is a type name, not
        // a module, so only the last segment matters for the file lookup.
        // Tree descent below handles the module-shaped cases; anything
        // else falls back to nothing (no bare-name guess for qualified
        // external-looking paths).
        let mut node = if parts.first().is_some_and(|s| s == "self") {
            parts = &parts[1..];
            if parsed.nodes[caller].depth == 0 {
                parsed.root
            } else {
                return self.self_or_super_file(parsed, caller, 0, parts);
            }
        } else {
            let supers = parts.iter().take_while(|s| *s == "super").count();
            parts = &parts[supers..];
            if supers > 0 {
                let depth = parsed.nodes[caller].depth;
                if supers > depth {
                    return None;
                }
                if depth - supers > 0 {
                    return self.self_or_super_file(parsed, caller, supers, parts);
                }
                parsed.root
            } else if parts
                .first()
                .is_some_and(|s| s == "crate" || s == crate::scan::CRATE_NAME)
            {
                parts = &parts[1..];
                parsed.root
            } else {
                parsed.root
            }
        };
        let (last, mods) = parts.split_last()?;
        for part in mods {
            node = parsed.nodes[node].children.get(part).copied()?;
        }
        // The function must be defined in this module's subtree.
        let hit = self
            .fns
            .iter()
            .find(|def| def.name == *last && is_in_subtree(parsed, def.node, node))?;
        Some(hit.file.clone())
    }

    /// A `self::`/`super::`-relative remainder names a function in an
    /// ancestor-or-descendant module: find its defining file when it
    /// resolves inside the tree.
    fn self_or_super_file(
        &self,
        parsed: &ParsedTree,
        caller: usize,
        supers: usize,
        parts: &[String],
    ) -> Option<PathBuf> {
        let mut node = caller;
        if supers == 0 {
            // `self::rest`: rest resolves inside the caller module.
        } else {
            for _ in 0..supers {
                if node == parsed.root {
                    return None;
                }
                node = parsed.nodes[node].parent;
            }
        }
        let (last, mods) = parts.split_last()?;
        for part in mods {
            node = parsed.nodes[node].children.get(part).copied()?;
        }
        let hit = self
            .fns
            .iter()
            .find(|def| def.name == *last && is_in_subtree(parsed, def.node, node))?;
        Some(hit.file.clone())
    }
}

/// Collect function definitions with their item paths. Indexing is manual
/// (not through `Visit` dispatch) so every body lookup path is exact:
/// file items, inline module bodies, and `impl` items with their indices.
struct FnCollector<'a> {
    parsed: &'a ParsedTree,
    rel: PathBuf,
    node: usize,
    index: &'a mut FnIndex,
}

impl<'a> FnCollector<'a> {
    fn collect(&mut self, file: &'a syn::File, start: usize) {
        self.node = start;
        for (i, item) in file.items.iter().enumerate() {
            self.item(item, vec![Step::Item(i)]);
        }
    }

    fn item(&mut self, item: &'a syn::Item, path: Vec<Step>) {
        if scan::item_is_test(item) {
            return;
        }
        match item {
            syn::Item::Fn(f) => {
                self.index.fns.push(FnDef {
                    name: f.sig.ident.to_string(),
                    file: self.rel.clone(),
                    node: self.node,
                    path,
                    self_ty: None,
                });
            }
            syn::Item::Mod(m) => {
                if m.content.is_none() {
                    return;
                }
                let name = m.ident.to_string();
                let Some(child) = self.parsed.nodes[self.node].children.get(&name).copied() else {
                    return;
                };
                if !self.parsed.nodes[child].inline {
                    return;
                }
                let saved = self.node;
                self.node = child;
                let (_, body) = m.content.as_ref().expect("inline body");
                for (j, inner) in body.iter().enumerate() {
                    let mut inner_path = path.clone();
                    inner_path.push(Step::Item(j));
                    self.item(inner, inner_path);
                }
                self.node = saved;
            }
            syn::Item::Struct(item) => {
                self.record_type(item.ident.to_string());
            }
            syn::Item::Enum(item) => {
                self.record_type(item.ident.to_string());
            }
            syn::Item::Union(item) => {
                self.record_type(item.ident.to_string());
            }
            syn::Item::Trait(item) => {
                self.record_type(item.ident.to_string());
            }
            syn::Item::Impl(imp) => {
                let self_ty = ty_ident(&imp.self_ty);
                if let Some(ty) = &self_ty {
                    let files = self.index.impl_files.entry(ty.clone()).or_default();
                    if !files.contains(&self.rel) {
                        files.push(self.rel.clone());
                    }
                }
                for (j, inner) in imp.items.iter().enumerate() {
                    let syn::ImplItem::Fn(m) = inner else {
                        continue;
                    };
                    if scan::attrs_are_test(&m.attrs) {
                        continue;
                    }
                    let mut method_path = path.clone();
                    method_path.push(Step::Assoc(j));
                    self.index.fns.push(FnDef {
                        name: m.sig.ident.to_string(),
                        file: self.rel.clone(),
                        node: self.node,
                        path: method_path,
                        self_ty: self_ty.clone(),
                    });
                }
            }
            _ => {}
        }
    }

    /// Record a nominal type definition for `Type::assoc` resolution.
    fn record_type(&mut self, name: String) {
        let files = self.index.type_files.entry(name).or_default();
        if !files.contains(&self.rel) {
            files.push(self.rel.clone());
        }
    }
}

/// The identifier of an `impl` self type (`Foo` for `impl Foo`,
/// `impl Foo<T>`, and `impl Trait for Foo`); anything else is not a
/// plainly named type.
fn ty_ident(ty: &syn::Type) -> Option<String> {
    if let syn::Type::Path(p) = ty
        && let Some(last) = p.path.segments.last()
    {
        return Some(last.ident.to_string());
    }
    None
}

/// Collect every call in a function body: path calls (`a::b()`) and method
/// calls (`recv.name()`, flagging `self` receivers).
struct CallCollector {
    calls: Vec<Call>,
}

impl<'ast> syn::visit::Visit<'ast> for CallCollector {
    fn visit_expr_call(&mut self, node: &'ast syn::ExprCall) {
        if let syn::Expr::Path(p) = node.func.as_ref()
            && !p.path.segments.is_empty()
        {
            self.calls.push(Call::Path(
                p.path
                    .segments
                    .iter()
                    .map(|s| s.ident.to_string())
                    .collect(),
            ));
        }
        syn::visit::visit_expr_call(self, node);
    }

    fn visit_expr_method_call(&mut self, node: &'ast syn::ExprMethodCall) {
        let receiver_is_self = matches!(node.receiver.as_ref(),
            syn::Expr::Path(p) if p.path.segments.len() == 1 && p.path.segments[0].ident == "self");
        self.calls.push(Call::Method {
            receiver_is_self,
            name: node.method.to_string(),
        });
        syn::visit::visit_expr_method_call(self, node);
    }
}
