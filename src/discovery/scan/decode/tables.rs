//! SPDX-License-Identifier: GPL-3.0-or-later
//! SPDX-FileCopyrightText: 2026 Denis Mingulov
//! split-from: src/discovery/scan/decode.rs
//!
//! Table detection over a mapping.

use super::*;
use p11scope_file_functions::{Stopped, sweep_tables};

/// The function tables in `snapshot`, and why the search ended early.
#[allow(clippy::too_many_arguments)]
pub(in crate::discovery::scan) fn detect_tables_with_clock<F: FnMut() -> Option<u64>>(
    layout: LinuxLayout,
    snapshot: &[u8],
    base_address: u64,
    maps: &MapIndex<'_>,
    budget: &mut CaptureWorkBudget,
    export_evidence: Option<&ObjectExports<'_>>,
    excluded_anchor_ranges: &[(u64, u64)],
    mut now: F,
) -> (Vec<ScannedTable>, Vec<String>) {
    // Resumed sweep: start where the earlier pass stopped (call entry
    // consumes the resume, so a sweep that never runs cannot leak it
    // into the next object).
    let (resume_word, resume_anchors) = budget.take_table_resume();
    let mut anchors: BTreeMap<u64, Vec<usize>> = BTreeMap::new();
    if let Some(exports) = export_evidence {
        if let Some(cached) = resume_anchors {
            // The prologue already ran on an earlier pass (mappings
            // fingerprinted unchanged since): reuse its anchors with no
            // charges, so every pass spends its budget on new words.
            anchors = cached;
        } else {
            if let Err(reason) = budget.spend(maps.entries().len() as u64) {
                return (Vec::new(), vec![reason.to_string()]);
            }
            let executable: Vec<_> = maps
                .entries()
                .iter()
                .filter(|mapping| {
                    mapping.device == exports.object.device
                        && mapping.inode == exports.object.inode
                        && mapping.permissions[2] == b'x'
                })
                .collect();
            for (name, file_offset) in exports.symbols {
                if let Some(reason) = budget.check_deadline(now()) {
                    return (Vec::new(), vec![reason.to_string()]);
                }
                if let Err(reason) = budget.spend(1) {
                    return (Vec::new(), vec![reason.to_string()]);
                }
                let Some(ordinal) = standard_ordinal(name).map(usize::from) else {
                    continue;
                };
                for mapping in &executable {
                    if let Some(reason) = budget.check_deadline(now()) {
                        return (Vec::new(), vec![reason.to_string()]);
                    }
                    if let Err(reason) = budget.spend(1) {
                        return (Vec::new(), vec![reason.to_string()]);
                    }
                    if let Some(address) = file_offset
                        .checked_sub(mapping.file_offset)
                        .and_then(|delta| mapping.start.checked_add(delta))
                        .filter(|address| *address < mapping.end)
                    {
                        let ordinals = anchors.entry(address).or_default();
                        if !ordinals.contains(&ordinal) {
                            ordinals.push(ordinal);
                        }
                    }
                }
            }
            // A completed prologue publishes its anchors for the frontier
            // cursor; a prologue that stops early publishes nothing, so the
            // next pass re-runs it whole.
            budget.note_table_anchors(anchors.clone());
        }
    }
    // The frontier never exceeds the snapshot: it is recorded from sweeps of
    // these same fingerprinted bytes.
    let from = usize::try_from(resume_word)
        .unwrap_or(usize::MAX)
        .saturating_mul(layout.word_bytes());
    debug_assert!(from <= snapshot.len());
    let mut source = MappedTables::new(layout, maps, budget, &mut now);
    source.own = OwnFunctions {
        object: export_evidence.map(|exports| exports.object),
        at: anchors,
        headers: excluded_anchor_ranges,
    };
    let (tables, swept) = sweep_tables(
        layout,
        snapshot,
        base_address,
        from.min(snapshot.len()),
        &mut source,
    );
    let reason = match swept.stopped {
        None => None,
        Some(Stopped::Walking) => budget.take_scan_stop_reason().map(String::from),
        Some(Stopped::InTable) => (budget.take_scan_stop_reason().map(String::from))
            .or_else(|| budget.table_exhaustion_reason()),
    };
    budget.note_table_swept(swept.words, swept.finished);
    (tables, reason.into_iter().collect())
}

#[allow(clippy::too_many_arguments)]
pub(in crate::discovery::scan) fn scan_interfaces_for_layout(
    layout: LinuxLayout,
    snapshot: &[u8],
    base_address: u64,
    mem: &impl ScanMemory,
    tables: &[ScannedTable],
    maps: &MapIndex<'_>,
    key: ObjectKey,
    budget: &mut CaptureWorkBudget,
    operation_bytes: &mut u64,
    runtime_view: Option<ProcessViewId>,
) -> (Vec<ScannedInterface>, Vec<String>) {
    scan_interfaces_with_clock(
        layout,
        snapshot,
        base_address,
        mem,
        tables,
        maps,
        key,
        budget,
        operation_bytes,
        runtime_view,
        crate::attach::monotonic_ns,
    )
}
