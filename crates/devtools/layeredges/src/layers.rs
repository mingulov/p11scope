//! SPDX-License-Identifier: GPL-3.0-or-later
//! SPDX-FileCopyrightText: 2026 Denis Mingulov <denis@mingulov.com>
//! The layer-edge ratchet (plan row E3).
//!
//! `architecture/layers.toml` assigns every top-level module of the app
//! crate to a named layer with a numeric level (0 is the bottom) and
//! records the observed inter-layer edge counts. [`check`] scans the tree
//! and returns one typed [`LayerRecord`] per violation; an empty list is
//! the pass:
//!
//! * [`LayerRecord::NewEdge`] — an observed inter-layer edge the ratchet
//!   does not record (a new upward edge is always this record).
//! * [`LayerRecord::EdgeGrew`] — an observed count above the recorded one.
//! * [`LayerRecord::EdgeShrank`] — an observed count below the recorded
//!   one, with a suggestion to lower the record: the record can never sit
//!   above reality as an upper bound.
//! * [`LayerRecord::StaleEdge`] — a recorded edge with no observation left:
//!   remove the entry.
//! * [`LayerRecord::UnassignedModule`] — a top-level module with no layer.
//!
//! The ratchet is exact: every recorded count must equal the observed
//! count. Only `mode = "ratchet"` exists in 0.8.1; `deny` arrives with
//! 85-D1.

use std::collections::{BTreeMap, BTreeSet};
use std::path::Path;

use serde::{Deserialize, Serialize};

use crate::LayeredgesError;
use crate::scan::{self, ROOT_MODULE};

/// Upward: an edge from a lower level to a higher one (low-level code
/// depending on high-level code). Downward edges are the legal direction;
/// same-layer edges are not recorded at all.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
#[serde(rename_all = "lowercase")]
pub enum Direction {
    /// From a lower level to a higher level.
    Up,
    /// From a higher level to a lower level.
    Down,
}

/// One layer-edge verdict. Structurally compared (exact equality), never
/// matched as text.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
#[serde(tag = "kind", rename_all = "snake_case")]
pub enum LayerRecord {
    /// An observed inter-layer edge the ratchet does not record.
    NewEdge {
        /// Layer of the referencing module.
        from: String,
        /// Layer of the referenced module.
        to: String,
        /// Observed reference sites.
        count: u64,
        /// Whether the edge runs upward.
        direction: Direction,
    },
    /// An observed count above the recorded one.
    EdgeGrew {
        /// Layer of the referencing module.
        from: String,
        /// Layer of the referenced module.
        to: String,
        /// Observed reference sites.
        observed: u64,
        /// Recorded count.
        recorded: u64,
    },
    /// An observed count below the recorded one. The record must be
    /// lowered; it can never sit above reality as an upper bound.
    EdgeShrank {
        /// Layer of the referencing module.
        from: String,
        /// Layer of the referenced module.
        to: String,
        /// Observed reference sites.
        observed: u64,
        /// Recorded count.
        recorded: u64,
        /// Human instruction, naming the value to record.
        suggestion: String,
    },
    /// A recorded edge with no observation left: lower the ratchet.
    StaleEdge {
        /// Layer of the referencing module.
        from: String,
        /// Layer of the referenced module.
        to: String,
        /// Recorded upper bound.
        allowed: u64,
    },
    /// A top-level module the ratchet assigns to no layer.
    UnassignedModule {
        /// Module with no layer.
        module: String,
    },
}

#[derive(Debug, Deserialize)]
struct RatchetFile {
    mode: String,
    layers: Vec<LayerEntry>,
    edges: BTreeMap<String, u64>,
}

#[derive(Debug, Deserialize)]
struct LayerEntry {
    name: String,
    level: i64,
    modules: Vec<String>,
}

/// A loaded ratchet: module -> layer, layer -> level, recorded edges.
#[derive(Debug)]
pub struct Ratchet {
    /// Module name -> layer name.
    pub module_layer: BTreeMap<String, String>,
    /// Layer name -> level (0 is the bottom).
    pub layer_level: BTreeMap<String, i64>,
    /// `(from_layer, to_layer) -> recorded upper bound`.
    pub edges: BTreeMap<(String, String), u64>,
}

/// Load and validate `architecture/layers.toml`.
pub fn load_ratchet(path: &Path) -> Result<Ratchet, LayeredgesError> {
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
    let mut module_layer = BTreeMap::new();
    let mut layer_level = BTreeMap::new();
    for layer in &file.layers {
        if layer_level
            .insert(layer.name.clone(), layer.level)
            .is_some()
        {
            return Err(LayeredgesError::Spec {
                message: format!("{}: duplicate layer {:?}", path.display(), layer.name),
            });
        }
        for module in &layer.modules {
            if module_layer
                .insert(module.clone(), layer.name.clone())
                .is_some()
            {
                return Err(LayeredgesError::Spec {
                    message: format!("{}: module `{module}` is in two layers", path.display()),
                });
            }
        }
    }
    if !module_layer.contains_key(ROOT_MODULE) {
        return Err(LayeredgesError::Spec {
            message: format!(
                "{}: no layer owns the `{ROOT_MODULE}` module (src/lib.rs, src/main.rs)",
                path.display()
            ),
        });
    }
    let mut edges = BTreeMap::new();
    for (key, count) in &file.edges {
        let (from, to) = key
            .split_once(" -> ")
            .ok_or_else(|| LayeredgesError::Spec {
                message: format!(
                    "{}: edge key {key:?} must be \"from_layer -> to_layer\"",
                    path.display()
                ),
            })?;
        if !layer_level.contains_key(from) {
            return Err(LayeredgesError::Spec {
                message: format!(
                    "{}: edge {key:?} names unknown layer {from:?}",
                    path.display()
                ),
            });
        }
        if !layer_level.contains_key(to) {
            return Err(LayeredgesError::Spec {
                message: format!(
                    "{}: edge {key:?} names unknown layer {to:?}",
                    path.display()
                ),
            });
        }
        if edges
            .insert((from.to_string(), to.to_string()), *count)
            .is_some()
        {
            return Err(LayeredgesError::Spec {
                message: format!("{}: duplicate edge {key:?}", path.display()),
            });
        }
    }
    Ok(Ratchet {
        module_layer,
        layer_level,
        edges,
    })
}

/// Scan `tree_root` and check it against the ratchet at `ratchet_path`.
/// Returns the verdict records (empty is the pass), in deterministic order.
pub fn check(tree_root: &Path, ratchet_path: &Path) -> Result<Vec<LayerRecord>, LayeredgesError> {
    let ratchet = load_ratchet(ratchet_path)?;
    check_against(tree_root, &ratchet)
}

/// [`check`] against an already-loaded ratchet (tests, tooling).
pub fn check_against(
    tree_root: &Path,
    ratchet: &Ratchet,
) -> Result<Vec<LayerRecord>, LayeredgesError> {
    let parsed = scan::parse_tree(tree_root)?;
    Ok(check_parsed(&parsed, ratchet))
}

/// [`check_against`] on an already-parsed tree (shares one parse between
/// the layer and hot-path checks).
pub fn check_parsed(parsed: &scan::ParsedTree, ratchet: &Ratchet) -> Vec<LayerRecord> {
    let scan = scan::layer_edges(parsed);
    let mut records = Vec::new();

    let mut unassigned: BTreeSet<&String> = BTreeSet::new();
    for module in &scan.modules {
        if !ratchet.module_layer.contains_key(module) {
            unassigned.insert(module);
        }
    }
    for module in unassigned {
        records.push(LayerRecord::UnassignedModule {
            module: module.clone(),
        });
    }

    let observed = aggregate(&scan.edges, ratchet);

    for ((from, to), count) in &observed {
        match ratchet.edges.get(&(from.clone(), to.clone())) {
            None => {
                let direction = if ratchet.layer_level[from] < ratchet.layer_level[to] {
                    Direction::Up
                } else {
                    Direction::Down
                };
                records.push(LayerRecord::NewEdge {
                    from: from.clone(),
                    to: to.clone(),
                    count: *count,
                    direction,
                });
            }
            Some(recorded) if count > recorded => {
                records.push(LayerRecord::EdgeGrew {
                    from: from.clone(),
                    to: to.clone(),
                    observed: *count,
                    recorded: *recorded,
                });
            }
            Some(recorded) if count < recorded => {
                records.push(LayerRecord::EdgeShrank {
                    from: from.clone(),
                    to: to.clone(),
                    observed: *count,
                    recorded: *recorded,
                    suggestion: format!("lower the record to {count}"),
                });
            }
            Some(_) => {}
        }
    }
    for ((from, to), recorded) in &ratchet.edges {
        if !observed.contains_key(&(from.clone(), to.clone())) {
            records.push(LayerRecord::StaleEdge {
                from: from.clone(),
                to: to.clone(),
                allowed: *recorded,
            });
        }
    }
    records
}

/// Aggregate module edges to layer edges. Endpoints with no layer are
/// already reported as [`LayerRecord::UnassignedModule`] and contribute
/// no layer edge.
fn aggregate(
    edges: &BTreeMap<(String, String), u64>,
    ratchet: &Ratchet,
) -> BTreeMap<(String, String), u64> {
    let mut observed: BTreeMap<(String, String), u64> = BTreeMap::new();
    for ((from_mod, to_mod), count) in edges {
        let (Some(from), Some(to)) = (
            ratchet.module_layer.get(from_mod),
            ratchet.module_layer.get(to_mod),
        ) else {
            continue;
        };
        if from == to {
            continue;
        }
        *observed.entry((from.clone(), to.clone())).or_insert(0) += count;
    }
    observed
}

/// Render the observed layer edges as the `[edges]` TOML fragment (sorted),
/// for updating the ratchet after an intentional change.
pub fn emit_edges(tree_root: &Path, ratchet_path: &Path) -> Result<String, LayeredgesError> {
    let ratchet = load_ratchet(ratchet_path)?;
    let scan = scan::scan_tree(tree_root)?;
    let mut observed: BTreeMap<(String, String), u64> = BTreeMap::new();
    for ((from_mod, to_mod), count) in &scan.edges {
        let (Some(from), Some(to)) = (
            ratchet.module_layer.get(from_mod),
            ratchet.module_layer.get(to_mod),
        ) else {
            continue;
        };
        if from == to {
            continue;
        }
        *observed.entry((from.clone(), to.clone())).or_insert(0) += count;
    }
    let mut out = String::from("[edges]\n");
    for ((from, to), count) in &observed {
        out.push_str(&format!("\"{from} -> {to}\" = {count}\n"));
    }
    Ok(out)
}
