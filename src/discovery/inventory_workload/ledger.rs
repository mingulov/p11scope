//! SPDX-License-Identifier: GPL-3.0-or-later
//! SPDX-FileCopyrightText: 2026 Denis Mingulov
//! split-from: src/discovery/inventory_workload.rs
//!
//! The scale specification and its ledger assertions.

use super::*;

// ---------------------------------------------------------------------------
// Public spec/ledger/assertion API (stable for U/S-track replay).
// ---------------------------------------------------------------------------

/// One scale workload: `callers` caller incarnations each mapping
/// `edges_per_caller` of `modules` modules (striped layout, exact and
/// deterministic — see [`ScaleSpec::layout`]). Every module is admitted
/// with `endpoints_per_module` attach endpoints. Requires
/// `edges_per_caller <= modules` (each caller maps distinct modules).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ScaleSpec {
    pub name: &'static str,
    pub callers: usize,
    pub modules: usize,
    pub edges_per_caller: usize,
    pub endpoints_per_module: usize,
    pub first_pid: u32,
}

impl ScaleSpec {
    /// The exact (caller index, module index) pairs the workload stages:
    /// caller `i` maps modules `(i * edges_per_caller + k) % modules`
    /// for `k` in `0..edges_per_caller`. Every pair is distinct, so the
    /// edge count is exactly `callers * edges_per_caller`.
    pub fn layout(&self) -> Vec<(usize, usize)> {
        assert!(
            self.edges_per_caller <= self.modules,
            "edges_per_caller must not exceed modules ({} > {})",
            self.edges_per_caller,
            self.modules,
        );
        let mut pairs = Vec::with_capacity(self.callers * self.edges_per_caller);
        for caller in 0..self.callers {
            for k in 0..self.edges_per_caller {
                pairs.push((caller, (caller * self.edges_per_caller + k) % self.modules));
            }
        }
        pairs
    }

    /// The exact ledger of a refusal-free run: admitted callers,
    /// modules touched by the layout, edges, and the endpoint census.
    /// Over-budget runs derive their ledgers by hand (see the B-track
    /// tests), never by editing this function.
    pub fn expected_ledger(&self) -> Ledger {
        let layout = self.layout();
        let modules: BTreeSet<usize> = layout.iter().map(|(_, module)| *module).collect();
        Ledger {
            callers: self.callers as u64,
            modules: modules.len() as u64,
            edges: layout.len() as u64,
            endpoints: (modules.len() * self.endpoints_per_module) as u64,
            callers_refused: 0,
            modules_refused: 0,
            edges_refused: 0,
            endpoints_refused: 0,
            gaps: Some(0),
            gaps_suppressed: 0,
        }
    }
}

/// The exact expected outcome of one workload: admitted/retained counts
/// plus per-resource refusals. `gaps` is `Some` only where the gap count
/// is deterministic (scripted runs); command-level runs over a live
/// machine leave it `None` and pin `gaps_suppressed` plus settlement.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Ledger {
    pub callers: u64,
    pub modules: u64,
    pub edges: u64,
    pub endpoints: u64,
    pub callers_refused: u64,
    pub modules_refused: u64,
    pub edges_refused: u64,
    pub endpoints_refused: u64,
    pub gaps: Option<usize>,
    pub gaps_suppressed: u64,
}

/// Assert the rendered document carries exactly the ledger: array
/// lengths, per-resource budgets (limit/occupied/refused), the endpoint
/// census recomputed independently from the modules, unknown semantic
/// columns on every edge, and gap accounting.
pub fn assert_ledger(document: &serde_json::Value, ledger: &Ledger) {
    assert_eq!(document["schema"], "p11scope/inventory/v1");
    let callers = document["callers"].as_array().expect("callers array");
    let modules = document["modules"].as_array().expect("modules array");
    let edges = document["edges"].as_array().expect("edges array");
    assert_eq!(callers.len() as u64, ledger.callers, "caller ledger");
    assert_eq!(modules.len() as u64, ledger.modules, "module ledger");
    assert_eq!(edges.len() as u64, ledger.edges, "edge ledger");
    // The endpoint census, recomputed from the document — not trusted
    // from the budgets row.
    let mut census: u64 = 0;
    for module in modules {
        if module["admission"]["state"] == "admitted"
            && let Some(endpoints) = module["admission"]["endpoints"].as_u64()
        {
            census += endpoints;
        }
    }
    assert_eq!(census, ledger.endpoints, "endpoint census");
    assert_eq!(document["budgets"]["endpoints"]["occupied"], census);
    assert_eq!(
        document["budgets"]["callers"]["occupied"], ledger.callers,
        "caller occupancy",
    );
    assert_eq!(
        document["budgets"]["modules"]["occupied"], ledger.modules,
        "module occupancy",
    );
    assert_eq!(
        document["budgets"]["edges"]["occupied"], ledger.edges,
        "edge occupancy",
    );
    assert_eq!(
        document["budgets"]["callers"]["refused"].as_u64().unwrap(),
        ledger.callers_refused,
        "caller refusals",
    );
    assert_eq!(
        document["budgets"]["modules"]["refused"].as_u64().unwrap(),
        ledger.modules_refused,
        "module refusals",
    );
    assert_eq!(
        document["budgets"]["edges"]["refused"].as_u64().unwrap(),
        ledger.edges_refused,
        "edge refusals",
    );
    assert_eq!(
        document["budgets"]["endpoints"]["refused"]
            .as_u64()
            .unwrap(),
        ledger.endpoints_refused,
        "endpoint refusals",
    );
    // Semantic capture stays withheld: unknown on every edge, zero
    // occupancy in the budget row.
    for edge in edges {
        assert_eq!(
            edge["semantics"], "unknown (semantic capture withheld)",
            "semantic column for {} -> {}",
            edge["caller"], edge["module"],
        );
    }
    assert_eq!(document["budgets"]["semantic_state"]["occupied"], 0);
    assert_eq!(document["budgets"]["semantic_state"]["status"], "withheld",);
    assert_eq!(
        document["budgets"]["semantic_state"]["unknown_edges"]
            .as_u64()
            .unwrap(),
        ledger.edges,
        "edges lacking semantic state",
    );
    if let Some(gaps) = ledger.gaps {
        assert_eq!(
            document["gaps"].as_array().unwrap().len(),
            gaps,
            "retained gaps"
        );
    }
    assert_eq!(
        document["gaps_suppressed"].as_u64().unwrap(),
        ledger.gaps_suppressed,
        "suppressed gaps",
    );
    assert_eq!(
        document["budgets"]["retained_history"]["suppressed"]
            .as_u64()
            .unwrap(),
        ledger.gaps_suppressed,
        "retained-history loss counter",
    );
}

/// Assert terminal settlement structurally: every admitted caller,
/// module, and edge is either live-with-evidence or retired-with-reason,
/// every edge endpoint resolves, and `gaps_suppressed` is exact.
/// Structural, never by example-count.
pub fn assert_settled(document: &serde_json::Value, expected_suppressed: u64) {
    let callers = document["callers"].as_array().expect("callers array");
    let modules = document["modules"].as_array().expect("modules array");
    let edges = document["edges"].as_array().expect("edges array");
    let caller_ids: HashSet<&str> = callers
        .iter()
        .map(|caller| caller["id"].as_str().unwrap())
        .collect();
    let module_ids: HashSet<&str> = modules
        .iter()
        .map(|module| module["id"].as_str().unwrap())
        .collect();
    assert_eq!(caller_ids.len(), callers.len(), "caller ids are unique");
    assert_eq!(module_ids.len(), modules.len(), "module ids are unique");
    for caller in callers {
        let lifecycle = caller["lifecycle"].as_str().unwrap();
        assert!(
            ["mapped", "exited", "exec_retired", "unknown"].contains(&lifecycle),
            "known caller lifecycle for {}",
            caller["id"],
        );
        if lifecycle == "mapped" {
            assert_eq!(
                caller["retired"], false,
                "live caller {} is not retired",
                caller["id"],
            );
        } else {
            assert_eq!(
                caller["retired"], true,
                "retired caller {} is marked",
                caller["id"],
            );
            assert!(
                caller["lifecycle_reason"].is_string(),
                "retired caller {} names its reason",
                caller["id"],
            );
        }
        assert!(
            caller["first_seen_ns"].as_u64().unwrap() <= caller["last_seen_ns"].as_u64().unwrap(),
            "caller {} last-seen never precedes first-seen",
            caller["id"],
        );
    }
    for module in modules {
        let lifecycle = module["lifecycle"].as_str().unwrap();
        assert!(
            ["mapped", "unloaded", "unknown"].contains(&lifecycle),
            "known module lifecycle for {}",
            module["id"],
        );
        if lifecycle == "unloaded" {
            assert_eq!(
                module["unloaded_observed"], true,
                "unloaded module {} retains its unload proof",
                module["id"],
            );
        }
    }
    for edge in edges {
        assert!(
            caller_ids.contains(edge["caller"].as_str().unwrap()),
            "edge caller {} resolves",
            edge["caller"],
        );
        assert!(
            module_ids.contains(edge["module"].as_str().unwrap()),
            "edge module {} resolves",
            edge["module"],
        );
        let mapping = edge["mapping"]["state"].as_str().unwrap();
        assert!(
            ["mapped", "ended", "uncertain"].contains(&mapping),
            "known mapping state for {} -> {}",
            edge["caller"],
            edge["module"],
        );
        if mapping == "ended" {
            assert!(
                edge["mapping"]["reason"].is_string(),
                "ended edge {} -> {} names its reason",
                edge["caller"],
                edge["module"],
            );
        }
        assert!(
            edge["entries"]["count"].is_number(),
            "edge {} -> {} carries a count",
            edge["caller"],
            edge["module"],
        );
        assert_eq!(
            edge["semantics"], "unknown (semantic capture withheld)",
            "semantic column for {} -> {}",
            edge["caller"], edge["module"],
        );
    }
    for gap in document["gaps"].as_array().expect("gaps array") {
        assert!(
            gap["subject"].is_string() && gap["reason"].is_string(),
            "every gap names its subject and reason",
        );
        if gap["budget"].is_null() {
            continue;
        }
        assert!(
            gap["budget"]["resource"].is_string()
                && gap["budget"]["limit"].is_number()
                && gap["budget"]["requested"].is_number(),
            "refusal gaps name resource, limit, and requested",
        );
    }
    assert_eq!(
        document["gaps_suppressed"].as_u64().unwrap(),
        expected_suppressed,
        "suppressed gaps are exact",
    );
}

/// Assert the exact edge ledger for an owned subset of a command-level
/// document: callers filtered by pid, modules by `.so` basename, edges
/// among them — every one mapped. The rest of the machine may appear in
/// the document; only the owned subset is pinned.
pub fn assert_subset_ledger(
    document: &serde_json::Value,
    pids: &[u32],
    sonames: &[&str],
    expected_edges: usize,
) {
    let pid_set: HashSet<u64> = pids.iter().map(|pid| u64::from(*pid)).collect();
    let caller_ids: HashSet<&str> = document["callers"]
        .as_array()
        .expect("callers array")
        .iter()
        .filter(|caller| pid_set.contains(&caller["pid"].as_u64().unwrap()))
        .map(|caller| caller["id"].as_str().unwrap())
        .collect();
    assert_eq!(
        caller_ids.len(),
        pids.len(),
        "one incarnation per owned pid",
    );
    let module_ids: HashSet<&str> =
        document["modules"]
            .as_array()
            .expect("modules array")
            .iter()
            .filter(|module| {
                module["paths"].as_array().unwrap().iter().any(|path| {
                    sonames.contains(&crate::render::path_basename(path.as_str().unwrap()))
                })
            })
            .map(|module| module["id"].as_str().unwrap())
            .collect();
    assert_eq!(module_ids.len(), sonames.len(), "one module per owned .so");
    let owned: Vec<&serde_json::Value> = document["edges"]
        .as_array()
        .expect("edges array")
        .iter()
        .filter(|edge| {
            caller_ids.contains(edge["caller"].as_str().unwrap())
                && module_ids.contains(edge["module"].as_str().unwrap())
        })
        .collect();
    assert_eq!(owned.len(), expected_edges, "owned edge ledger");
    for edge in owned {
        assert_eq!(
            edge["mapping"]["state"], "mapped",
            "owned edge {} -> {} is mapped",
            edge["caller"], edge["module"],
        );
    }
}
