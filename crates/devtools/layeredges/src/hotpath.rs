//! SPDX-License-Identifier: GPL-3.0-or-later
//! SPDX-FileCopyrightText: 2026 Denis Mingulov <denis@mingulov.com>
//! The hot-path guard (plan row E4), round 2: a declared hot set plus a
//! fail-closed reachability check.
//!
//! `architecture/hot-path.toml` DECLARES the per-event file set (the
//! files of the per-event modules, explicitly, including `src/sink.rs` and
//! `src/output.rs`) with a `dyn` / generic-parameter counter per file.
//! [`check`] returns one typed [`HotRecord`] per violation; an empty list
//! is the pass. The ratchet is EXACT: every recorded count must equal the
//! observed count.
//!
//! * [`HotRecord::DynGrew`] / [`HotRecord::GenericsGrew`] — an observed
//!   count above the recorded one.
//! * [`HotRecord::DynShrank`] / [`HotRecord::GenericsShrank`] — an
//!   observed count below the recorded one, with a suggestion to lower the
//!   record.
//! * [`HotRecord::StaleHotFile`] — a listed file missing from the tree.
//! * [`HotRecord::UnlistedHotFile`] — a file defining a function reachable
//!   from the drain seeds, by NAME, that is not in the declared hot set.
//!
//! # Reachability: over-approximation by name, no type resolution
//!
//! Starting from the seed functions, every identifier mentioned in a
//! reached function body (any path segment, method name, function value,
//! and every identifier inside macro token streams) marks EVERY non-test
//! function in the crate with that name as reached, with no module,
//! receiver or import resolution: ambiguous names, calls through function
//! values, calls on `State` methods and same-named functions in different
//! files all count. A reached function inside the declared hot set is
//! walked in turn. A reached function in a file OUTSIDE the declared hot
//! set is a collision.
//!
//! Over a 400-file crate, name collisions with `new`, `label`, `run`, ...
//! are unavoidable, so the pre-existing collisions are RECORDED, exactly,
//! in `[collisions]` as `name = <number of non-hot files defining it>`:
//!
//! * a mentioned name with no recorded entry is red and names every
//!   defining file ([`HotRecord::UnlistedHotFile`]) — a new per-event call
//!   into an unlisted file is therefore always red;
//! * a recorded name whose file count rises ([`HotRecord::CollisionGrew`])
//!   or falls ([`HotRecord::CollisionShrank`]) is red; a recorded name no
//!   hot function mentions any more is red ([`HotRecord::StaleCollision`]).
//!
//! The recorded collisions are accepted-by-review baseline, not proof that
//! no per-event function hides behind them: that is the documented limit
//! of resolving by name only. `hot --emit` prints the observed table.
//!
//! # Counting: over-approximate, tests excluded only
//!
//! `dyn`/generic counts cover whole listed files, excluding only items,
//! impl/trait members, fields, variants and `let`s that are test-only
//! (`#[test]`, `#[cfg(test)]`, `#[cfg(all(test, ..))]`, `any` of test-only
//! predicates); `any(test, x)` and `not(test)` count. `impl Trait` types
//! count as generics.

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
    /// A file outside the declared hot set that defines a function whose
    /// name a reached hot function mentions, with no recorded collision
    /// for that name.
    UnlistedHotFile {
        /// Reached but unlisted file, relative to the tree root.
        file: String,
        /// The mentioned name and the hot function that mentions it.
        via: String,
    },
    /// More non-hot files define a mentioned name than the ratchet records.
    CollisionGrew {
        /// The mentioned function name.
        name: String,
        /// Observed non-hot defining files.
        observed: u64,
        /// Recorded count.
        recorded: u64,
        /// Every observed non-hot defining file, sorted.
        files: Vec<String>,
    },
    /// Fewer non-hot files define a mentioned name than recorded.
    CollisionShrank {
        /// The mentioned function name.
        name: String,
        /// Observed non-hot defining files.
        observed: u64,
        /// Recorded count.
        recorded: u64,
        /// Human instruction, naming the value to record.
        suggestion: String,
    },
    /// A recorded collision no hot function mentions any more: remove it.
    StaleCollision {
        /// The recorded name.
        name: String,
        /// Recorded count.
        recorded: u64,
    },
}

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
struct RatchetFile {
    mode: String,
    seeds: Vec<String>,
    #[serde(default)]
    collisions: BTreeMap<String, u64>,
    files: BTreeMap<String, HotEntry>,
}

#[derive(Debug, Deserialize, Clone)]
#[serde(deny_unknown_fields)]
struct HotEntry {
    #[serde(default, rename = "dyn")]
    dyn_count: u64,
    #[serde(default)]
    generics: u64,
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
    let (reached, collisions) = expand_seeds(parsed, &index, &ratchet.seeds, &ratchet.files)?;
    let _ = reached;
    let mut records = Vec::new();

    // Every non-hot definition of a mentioned name is a reachable file
    // outside the declared hot set. A name with a recorded collision is
    // compared exactly by its defining-file count; any other name names
    // each file.
    for (name, defs) in &collisions {
        let observed = defs.len() as u64;
        match ratchet.collisions.get(name) {
            None => {
                for (file, via) in defs {
                    records.push(HotRecord::UnlistedHotFile {
                        file: file.clone(),
                        via: via.clone(),
                    });
                }
            }
            Some(&recorded) if observed > recorded => {
                records.push(HotRecord::CollisionGrew {
                    name: name.clone(),
                    observed,
                    recorded,
                    files: defs.keys().cloned().collect(),
                });
            }
            Some(&recorded) if observed < recorded => {
                records.push(HotRecord::CollisionShrank {
                    name: name.clone(),
                    observed,
                    recorded,
                    suggestion: format!("lower the record to {observed}"),
                });
            }
            Some(_) => {}
        }
    }
    for (name, &recorded) in &ratchet.collisions {
        if !collisions.contains_key(name) {
            records.push(HotRecord::StaleCollision {
                name: name.clone(),
                recorded,
            });
        }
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
    }
    Ok(records)
}

/// The observed `[files]` counts and `[collisions]` table, formatted for
/// pasting into the ratchet file.
pub fn emit(tree_root: &Path, ratchet_path: &Path) -> Result<String, LayeredgesError> {
    let parsed = scan::parse_tree(tree_root)?;
    let ratchet = load_ratchet(ratchet_path)?;
    let index = FnIndex::build(&parsed);
    let (_, collisions) = expand_seeds(&parsed, &index, &ratchet.seeds, &ratchet.files)?;
    let mut out = String::from("[files]\n");
    for name in ratchet.files.keys() {
        let file = parsed
            .files
            .get(Path::new(name))
            .ok_or_else(|| LayeredgesError::Spec {
                message: format!("hot file {name} is not in the tree"),
            })?;
        let (d, g) = scan::count_hot_metrics(file);
        out.push_str(&format!("\"{name}\" = {{ dyn = {d}, generics = {g} }}\n"));
    }
    out.push_str("\n[collisions]\n");
    for (name, defs) in &collisions {
        out.push_str(&format!("{name} = {}\n", defs.len()));
    }
    Ok(out)
}

/// A loaded hot-path ratchet: seed function paths, ignored names and the
/// declared file table.
#[derive(Debug)]
pub struct HotRatchet {
    /// Module-path-qualified seed functions (`a::b::seed_fn`).
    pub seeds: Vec<String>,
    /// Mentioned function name -> recorded count of non-hot files that
    /// define it (accepted name collisions).
    pub collisions: BTreeMap<String, u64>,
    /// File (tree-relative) -> recorded counters.
    pub files: BTreeMap<String, HotEntryData>,
}

/// One file row of the ratchet.
#[derive(Debug, Clone)]
pub struct HotEntryData {
    /// Recorded `dyn` count.
    pub dyn_count: u64,
    /// Recorded generic-parameter count.
    pub generics: u64,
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
    let files = file
        .files
        .iter()
        .map(|(name, entry)| {
            (
                name.clone(),
                HotEntryData {
                    dyn_count: entry.dyn_count,
                    generics: entry.generics,
                },
            )
        })
        .collect();
    Ok(HotRatchet {
        seeds: file.seeds.clone(),
        collisions: file.collisions.clone(),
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

/// Non-hot definitions of mentioned names: name -> (defining file -> via).
type Collisions = BTreeMap<String, BTreeMap<String, String>>;

/// Expand the seed functions by name through the declared hot files: every
/// reachable non-test function inside the hot set, plus the collisions
/// (same-named non-test functions outside it). The walk does not continue
/// through an unlisted file: it is red already.
fn expand_seeds(
    parsed: &ParsedTree,
    index: &FnIndex,
    seeds: &[String],
    declared: &BTreeMap<String, HotEntryData>,
) -> Result<(BTreeMap<usize, String>, Collisions), LayeredgesError> {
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

    let mut by_name: BTreeMap<&str, Vec<usize>> = BTreeMap::new();
    for (pos, def) in index.fns.iter().enumerate() {
        by_name.entry(def.name.as_str()).or_default().push(pos);
    }
    let is_hot = |pos: usize| declared.contains_key(&*index.fns[pos].file.to_string_lossy());

    let mut reached: BTreeMap<usize, String> = BTreeMap::new();
    let mut collisions: Collisions = BTreeMap::new();
    let mut queue: Vec<usize> = Vec::new();
    for pos in starts {
        if reached.insert(pos, "seed".to_string()).is_none() {
            queue.push(pos);
        }
    }
    // A name's targets do not depend on the caller: each name is expanded
    // once, attributed to the first hot function that mentions it.
    let mut expanded: BTreeSet<&str> = BTreeSet::new();
    while let Some(pos) = queue.pop() {
        let caller = &index.fns[pos];
        for ident in &caller.idents {
            let Some(targets) = by_name.get(ident.as_str()) else {
                continue;
            };
            if !expanded.insert(ident.as_str()) {
                continue;
            }
            let via = format!("{ident} ({}::{})", caller.file.display(), caller.name);
            for target in targets {
                if !is_hot(*target) {
                    collisions
                        .entry(ident.clone())
                        .or_default()
                        .entry(index.fns[*target].file.to_string_lossy().into_owned())
                        .or_insert_with(|| via.clone());
                } else if reached.insert(*target, via.clone()).is_none() {
                    queue.push(*target);
                }
            }
        }
    }
    // Human audit dump (never a decision input).
    if std::env::var_os("P11SCOPE_HOT_DUMP").is_some() {
        for (name, defs) in &collisions {
            eprintln!("hot-collision {name} = {} ({:?})", defs.len(), defs.keys());
        }
    }
    Ok((reached, collisions))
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

/// The crate-local, non-test function index: free functions, methods and
/// default trait methods by name, each with the identifiers its body
/// mentions.
struct FnIndex {
    fns: Vec<FnDef>,
}

struct FnDef {
    name: String,
    file: PathBuf,
    node: usize,
    /// Every identifier mentioned in the body: path segments, method
    /// names and identifiers inside macro token streams.
    idents: BTreeSet<String>,
}

impl FnIndex {
    /// Index every non-test function in the tree (test-only modules and
    /// test-only items are skipped).
    fn build(parsed: &ParsedTree) -> Self {
        let mut index = FnIndex { fns: Vec::new() };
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
            collector.items(&file.items);
        }
        index
    }
}

/// Collect function definitions, descending through inline modules, impl
/// blocks and trait bodies.
struct FnCollector<'a> {
    parsed: &'a ParsedTree,
    rel: PathBuf,
    node: usize,
    index: &'a mut FnIndex,
}

impl<'a> FnCollector<'a> {
    fn items(&mut self, items: &'a [syn::Item]) {
        for item in items {
            self.item(item);
        }
    }

    fn push(&mut self, name: &syn::Ident, block: &syn::Block) {
        let mut idents = IdentCollector::default();
        idents.visit_block(block);
        self.index.fns.push(FnDef {
            name: name.to_string(),
            file: self.rel.clone(),
            node: self.node,
            idents: idents.idents,
        });
    }

    fn item(&mut self, item: &'a syn::Item) {
        if scan::item_is_test(item) {
            return;
        }
        match item {
            syn::Item::Fn(f) => self.push(&f.sig.ident, &f.block),
            syn::Item::Mod(m) => {
                let Some((_, body)) = &m.content else { return };
                let name = m.ident.to_string();
                let Some(child) = self.parsed.nodes[self.node].children.get(&name).copied() else {
                    return;
                };
                if !self.parsed.nodes[child].inline {
                    return;
                }
                let saved = self.node;
                self.node = child;
                self.items(body);
                self.node = saved;
            }
            syn::Item::Impl(imp) => {
                for inner in &imp.items {
                    if let syn::ImplItem::Fn(m) = inner
                        && !scan::attrs_are_test(&m.attrs)
                    {
                        self.push(&m.sig.ident, &m.block);
                    }
                }
            }
            syn::Item::Trait(tr) => {
                for inner in &tr.items {
                    if let syn::TraitItem::Fn(m) = inner
                        && !scan::attrs_are_test(&m.attrs)
                        && let Some(block) = &m.default
                    {
                        self.push(&m.sig.ident, block);
                    }
                }
            }
            _ => {}
        }
    }
}

/// Every identifier a body mentions: all path segments (calls, function
/// values, `Type::assoc`), method names, and every identifier inside macro
/// token streams. No resolution of any kind.
#[derive(Default)]
struct IdentCollector {
    idents: BTreeSet<String>,
}

impl IdentCollector {
    fn tokens(&mut self, stream: proc_macro2::TokenStream) {
        for tree in stream {
            match tree {
                proc_macro2::TokenTree::Ident(i) => {
                    self.idents.insert(i.to_string());
                }
                proc_macro2::TokenTree::Group(g) => self.tokens(g.stream()),
                _ => {}
            }
        }
    }
}

impl<'ast> syn::visit::Visit<'ast> for IdentCollector {
    fn visit_path_segment(&mut self, node: &'ast syn::PathSegment) {
        self.idents.insert(node.ident.to_string());
        syn::visit::visit_path_segment(self, node);
    }

    fn visit_expr_method_call(&mut self, node: &'ast syn::ExprMethodCall) {
        self.idents.insert(node.method.to_string());
        syn::visit::visit_expr_method_call(self, node);
    }

    fn visit_macro(&mut self, node: &'ast syn::Macro) {
        syn::visit::visit_macro(self, node);
        self.tokens(node.tokens.clone());
    }
}
