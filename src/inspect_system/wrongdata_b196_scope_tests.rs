//! SPDX-License-Identifier: GPL-3.0-or-later
//! SPDX-FileCopyrightText: 2026 Denis Mingulov
//! split-from: src/inspect_system.rs

use super::*;

pub(crate) fn empty_catalog() -> Catalog {
    Catalog {
        collection_start_ns: None,
        collection_end_ns: None,
        scan_status: "complete",
        lowering: None,
        enumerated: 0,
        selected: 0,
        scanned: 0,
        maps_matched: 0,
        unexamined: 0,
        unexamined_objects: 0,
        snapshots_unavailable: 0,
        attribution_losses: BTreeMap::new(),
        cap: MAX_SCAN_PIDS,
        scan_ms: 0,
        wall_ms: None,
        processes: Vec::new(),
        objects: Vec::new(),
        relationships: Vec::new(),
        admission: AdmissionSummary {
            uncorroborated_candidates: 0,
            module_ambiguous: 0,
            admitted: 0,
            partial: 0,
            refused: 0,
            unresolved: 0,
        },
        admission_scope: AdmissionScope::Named,
        skipped: Vec::new(),
        notes: Vec::new(),
        explanation: None,
        excluded: Vec::new(),
        exclude_inputs: Vec::new(),
        stage_timings: StageTimings::new(),
        read_ns: Default::default(),
        sweep_digests: BTreeMap::new(),
        seen: Default::default(),
        unchanged: std::collections::BTreeSet::new(),
        stopped: false,
    }
}

#[test]
fn inspect_system_json_reports_named_scope_for_aimed_captures() {
    let hints = vec![PathBuf::from("/opt/provider.so")];
    assert_eq!(
        collector_admission_scope(&hints, false),
        AdmissionScope::Named,
        "a --module hint aims the capture at first-come admission"
    );
    assert_eq!(
        collector_admission_scope(&[], true),
        AdmissionScope::Named,
        "the pid-collect path is always aimed"
    );
    // The catalog carries the scope its collection ran under, so
    // an aimed catalog renders "named".
    let document = render_json(&empty_catalog());
    assert_eq!(
        document["admission"]["scope"], "named",
        "aimed admission must be reported, not the shared default: {document}"
    );
}
