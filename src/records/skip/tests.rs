//! SPDX-License-Identifier: GPL-3.0-or-later
//! SPDX-FileCopyrightText: 2026 Denis Mingulov <denis@mingulov.com>
use super::*;
use crate::discovery::scan as old_scan;
/// Every projection arm's exact internal pair, from the old unit-test
/// vectors. No function-name literal appears: every subject here has
/// no `kinds::function_id`, asserted below.
fn arm_corpus() -> Vec<(String, String)> {
    let interval = super::super::deferral::WORK_INTERVAL_GAP_REASON.to_string();
    let mut out = vec![
        (
            "process view".to_string(),
            "capture process-view capacity 512 was exhausted; remaining generations were not scanned".to_string(),
        ),
        (
            "process view".to_string(),
            "capture process-view capacity 0 was exhausted; remaining generations were not scanned".to_string(),
        ),
        (
            "live loader arming".to_string(),
            LOADER_CONTEXT_CAPACITY_EXHAUSTED.to_string(),
        ),
        (
            "owned initial-set discovery".to_string(),
            LOADER_CONTEXT_CAPACITY_EXHAUSTED.to_string(),
        ),
        (
            "live loader arming".to_string(),
            LOADER_CONTEXT_CHILD_RESERVE.to_string(),
        ),
        (
            "live loader memory discovery".to_string(),
            LOADER_SCAN_LEDGER_EXCEEDED.to_string(),
        ),
        (
            "post-arm provider discovery".to_string(),
            LOADER_ARM_LEDGER_FULL.to_string(),
        ),
        ("live discovery work budget".to_string(), interval),
        (
            "system".to_string(),
            "8 processes in scope; discovery selected 3 for deep scanning by provider rarity (limit 2); unselected processes may contain undiscovered providers".to_string(),
        ),
        (
            "pid 9".to_string(),
            "8 processes in scope; live discovery selected 1 new candidate for deep scanning by provider rarity (limit 2)".to_string(),
        ),
        (
            "pid 9".to_string(),
            "8 processes in scope; live discovery selected 2 new candidates for deep scanning by provider rarity (limit 2)".to_string(),
        ),
        (
            "system".to_string(),
            "8 processes in scope; live discovery deferred 5 unscanned processes to the periodic reconciliation sweep (limit 2)".to_string(),
        ),
        (
            "live discovery tick".to_string(),
            "tick deep-scan quantum exhausted; refreshed views deferred to the next tick".to_string(),
        ),
        (
            "live discovery tick".to_string(),
            "tick deep-scan quantum exhausted; remaining new processes deferred to the next tick".to_string(),
        ),
        (
            "live discovery tick".to_string(),
            "new processes pending beyond the tick admission limit; deferred to the next tick".to_string(),
        ),
        (
            "live discovery tick".to_string(),
            "3 new processes pending; tick admitted 2 for deep scanning (tick limit 64)".to_string(),
        ),
        (
            "live discovery tick".to_string(),
            "1 new process pending; tick admitted 0 for deep scanning (tick limit 64)".to_string(),
        ),
        (COVERAGE_RETIRED_SUBJECT.to_string(), COVERAGE_RETIRED_REASON.to_string()),
        (
            "live inventory pass".to_string(),
            "pass 2 dropped: test-forced apply failure".to_string(),
        ),
        (
            "live inventory pass".to_string(),
            "pass 7 dropped: provider object 3 has no exact opened identity".to_string(),
        ),
        (
            "live inventory pass".to_string(),
            "pass 4 dropped: physical identity is ambiguous for object 9".to_string(),
        ),
        (
            "live inventory pass".to_string(),
            "pass 5 dropped: no function table was found in its file-backed data".to_string(),
        ),
        (
            "live process admission".to_string(),
            "a process whose data broke the inventory pass is held back from admission and retried later".to_string(),
        ),
        (
            crate::plan::UNKNOWN_FUNCTION_NAME.to_string(),
            "null pointer".to_string(),
        ),
        (
            "live discovery generation".to_string(),
            "candidate generation changed before mutation; canonical identity, plan, and links were unchanged".to_string(),
        ),
        (
            "/proc/4242/mem".to_string(),
            "memory re-scan failed while it exited; 3 calls, 1 unscanned".to_string(),
        ),
        (
            "/proc/4242/mem".to_string(),
            "memory re-scan failed and the process was not proven exited".to_string(),
        ),
        (
            "live inventory generation".to_string(),
            "an exact retained or newly opened process generation changed during inventory preflight".to_string(),
        ),
        (
            "live inventory generation".to_string(),
            "an exact retained or newly opened process generation changed during post-retirement preflight".to_string(),
        ),
        (
            "live discovery generation".to_string(),
            "a stale generation report was contradicted or unprovable on pin recheck; retirement deferred".to_string(),
        ),
        (
            "live discovery record".to_string(),
            "a structurally valid private terminal record failed exact live resolution".to_string(),
        ),
        (
            "process view".to_string(),
            "a process in scope could not be retained or scanned before it changed; a provider only that generation mapped was never discovered".to_string(),
        ),
        ("scope".to_string(), WORK_CEILING_REASON.to_string()),
        (
            "scope".to_string(),
            format!("refused for pid 9: {WORK_CEILING_REASON}"),
        ),
        (
            "live export hook".to_string(),
            "a refreshed provider had no unique attached loader context".to_string(),
        ),
        (
            "live manifest getter hook".to_string(),
            "a manifest getter's process had no unique attached loader context".to_string(),
        ),
        (
            "physical static probe gap".to_string(),
            "an actual static detach opened a physical coverage interval whose final exact pairs or clock remain incomplete".to_string(),
        ),
        (
            "physical static probe gap".to_string(),
            "static probes detached and final exact pairs reattached; the physical coverage interval remains in history".to_string(),
        ),
        (
            "/opt/vendor/libx.so".to_string(),
            "cannot prove physical identity across overlay instances for key 7".to_string(),
        ),
        (
            "/opt/vendor/libx.so".to_string(),
            "physical identity is ambiguous for object 9".to_string(),
        ),
        (
            "/opt/vendor/libx.so".to_string(),
            "unsupported function-table version 9; the scanner does not walk this layout".to_string(),
        ),
        (
            "/opt/vendor/libx.so".to_string(),
            "table header extends past the object's file-backed data".to_string(),
        ),
        (
            "/opt/vendor/libx.so".to_string(),
            NO_TABLE_FOUND_MARKER.to_string(),
        ),
        (
            "/opt/secret/provider.so".to_string(),
            "manifest object unavailable: cannot open the file now (os error 13)".to_string(),
        ),
        (
            "/opt/secret/prearm.so".to_string(),
            "prearm object unavailable: the pre-arm file locator no longer resolves".to_string(),
        ),
        (
            "live discovery transport".to_string(),
            "discovery transport unavailable: dequeue failed after 2 records".to_string(),
        ),
        (
            "live discovery transport".to_string(),
            "a transport failure lost 3 records".to_string(),
        ),
        (
            "/opt/secret/provider.so".to_string(),
            "some unclassified failure (os error 5)".to_string(),
        ),
        (String::new(), String::new()),
        ("subject".to_string(), String::new()),
        (String::new(), "reason".to_string()),
    ];
    for which in RunTreeReason::all() {
        out.push((RUN_TREE_SUBJECT.to_string(), which.reason().to_string()));
    }
    out.push((
        RUN_TREE_SUBJECT.to_string(),
        "1 process-tree member was still present".to_string(),
    ));
    out.push((
        RUN_TREE_SUBJECT.to_string(),
        "the run cgroup could not be created (permission denied)".to_string(),
    ));
    out.push((
        COVERAGE_RETIRED_SUBJECT.to_string(),
        "counting probes were retired: /opt/secret/provider.so (os error 13)".to_string(),
    ));
    for which in PauseReason::all() {
        out.push((PAUSE_SKIP_SUBJECT.to_string(), which.reason().to_string()));
    }
    out.push((
        PAUSE_SKIP_SUBJECT.to_string(),
        "anything else under this subject".to_string(),
    ));
    out.push((
        MEMBER_STOP_SKIP_SUBJECT.to_string(),
        MEMBER_STOP_UNAVAILABLE_REASON.to_string(),
    ));
    out.push((
        MEMBER_STOP_SKIP_SUBJECT.to_string(),
        "anything else under this subject".to_string(),
    ));
    for which in LearnedReason::all() {
        out.push((LEARNED_SKIP_SUBJECT.to_string(), which.reason().to_string()));
    }
    out.push((
        LEARNED_SKIP_SUBJECT.to_string(),
        "provider /opt/vendor/libx.so was first seen loaded by /usr/bin/reader; its earlier calls were not observed".to_string(),
    ));
    out.push((
        LEARNED_SKIP_SUBJECT.to_string(),
        "file learning is unavailable: fanotify_init failed (os error 1)".to_string(),
    ));
    out.push((
        METRICS_SHORT_LIVED_SUBJECT.to_string(),
        METRICS_SHORT_LIVED_REASON.to_string(),
    ));
    out.push((
        METRICS_SHORT_LIVED_SUBJECT.to_string(),
        "anything else under this subject".to_string(),
    ));
    // Limit near-misses from the old redaction tests.
    for reason in [
        "capture process-view capacity was exhausted; remaining generations were not scanned",
        "capture process-view capacity 512x was exhausted; remaining generations were not scanned",
        "capture process-view capacity 512 was exhausted; remaining generations were not scanned!",
        "x8 processes in scope; discovery selected 3 for deep scanning by provider rarity (limit 2); unselected processes may contain undiscovered providers",
        "8 processes in scope; discovery selected x for deep scanning by provider rarity (limit 2); unselected processes may contain undiscovered providers",
    ] {
        out.push(("process view".to_string(), reason.to_string()));
    }
    for (subject, reason) in [
        (
            "discovery subject",
            "an actual static detach opened a physical coverage interval whose final exact pairs or clock remain incomplete",
        ),
        (
            "physical static probe gap PRIVATE_SUBJECT_SENTINEL",
            "static probes detached and final exact pairs reattached; the physical coverage interval remains in history",
        ),
        (
            "physical static probe gap",
            "static probes detached and exact pairs reattached",
        ),
    ] {
        out.push((subject.to_string(), reason.to_string()));
    }
    for subject in ["/opt/secret/a.so", "live loader arming", "process view"] {
        for reason in [
            "manifest object unavailable",
            "prearm object unavailable",
            "discovery transport unavailable",
        ] {
            out.push((subject.to_string(), reason.to_string()));
        }
    }
    out
}

/// Generated edges: reason mutations and subject swaps for every arm
/// pair.
fn pair_edges(subject: &str, reason: &str) -> Vec<(String, String)> {
    let mut out = Vec::new();
    for mutated in [
        reason.to_uppercase(),
        format!(" {reason}"),
        format!("{reason} "),
        format!("x{reason}"),
        format!("{reason}x"),
        format!("/opt/secret/lib.so: {reason}"),
        reason.replace('0', "O"),
    ] {
        out.push((subject.to_string(), mutated));
    }
    for swapped in ["other subject", "", "live inventory pass", "process view"] {
        if swapped != subject {
            out.push((swapped.to_string(), reason.to_string()));
        }
    }
    out
}

/// Every `reason` enum the published v3 schema allows for a capture's
/// `evidence.skipped` entries. Same walk as the old owner's test.
fn schema_skip_reason_enums() -> Vec<Vec<String>> {
    fn walk(value: &serde_json::Value, out: &mut Vec<Vec<String>>) {
        match value {
            serde_json::Value::Object(map) => {
                if let Some(reasons) = map
                    .get("skipped")
                    .and_then(|skipped| skipped.pointer("/items/properties/reason/enum"))
                    .and_then(serde_json::Value::as_array)
                {
                    out.push(
                        reasons
                            .iter()
                            .filter_map(|reason| reason.as_str().map(str::to_owned))
                            .collect(),
                    );
                }
                map.values().for_each(|child| walk(child, out));
            }
            serde_json::Value::Array(items) => items.iter().for_each(|child| walk(child, out)),
            _ => {}
        }
    }
    let path = concat!(
        env!("CARGO_MANIFEST_DIR"),
        "/docs/schema/observed-profile-v3.schema.json"
    );
    let schema: serde_json::Value =
        serde_json::from_str(&std::fs::read_to_string(path).unwrap()).unwrap();
    let mut out = Vec::new();
    walk(&schema, &mut out);
    out
}
mod handoff;
mod projections;
mod tick_deferrals;
