//! SPDX-License-Identifier: GPL-3.0-or-later
//! SPDX-FileCopyrightText: 2026 Denis Mingulov <denis@mingulov.com>
//! split-from: src/discovery/scan/decode.rs
//!
//! Table detection over a mapping.

use super::*;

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
    let mut skipped = Vec::new();
    let mut found: Vec<(usize, usize, bool, ScannedTable)> = Vec::new();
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
    // Anchor addresses span the provider's executable mappings: a
    // word outside that span cannot be an anchor, so the per-word
    // tree lookup below only runs inside it.
    let anchor_span = match (anchors.keys().next(), anchors.keys().next_back()) {
        (Some(low), Some(high)) => Some((*low, *high)),
        _ => None,
    };
    // At most one current width for each accepted offset; decoded-table
    // budgets bound both this map and the existing result collection.
    let mut seen = BTreeMap::<usize, usize>::new();
    let width = layout.word_bytes();
    // Resumed sweeps start where the earlier pass stopped; words before
    // the resume point were examined then and cost nothing now. The
    // frontier never exceeds the snapshot: frontiers are recorded from
    // sweeps of these same fingerprinted bytes.
    let resume_start = usize::try_from(resume_word)
        .unwrap_or(usize::MAX)
        .saturating_mul(width);
    debug_assert!(resume_start <= snapshot.len());
    // Bounded header lookback for newly visited anchors: an earlier
    // pass can visit a header (direct decode rejects it) and stop
    // before the export anchor that would recover it. One max-table
    // span back covers every in-lookback header; older candidates were
    // examined and anchor-tried on earlier passes.
    let anchor_lookback = table_bytes(layout, 104).unwrap_or(width.saturating_mul(105));
    let mut offset = resume_start.min(snapshot.len());
    // Fully examined words this call (every early break excludes its
    // current word, so a resume re-examines exactly what no pass
    // finished). Completion is loop exit: every break clears it first
    // (a break falls through to the single report below, so reporting
    // at the break site would be overwritten).
    let mut swept = 0u64;
    let mut completed = true;
    'scan: while offset + width <= snapshot.len() {
        if (offset / width).is_multiple_of(4096)
            && budget.has_deadline()
            && budget.check_deadline(now()).is_some()
        {
            if let Some(reason) = budget.take_scan_stop_reason() {
                skipped.push(reason.into());
            }
            completed = false;
            break;
        }
        // No cardinality pre-check: only the repeat-aware decode below can
        // tell a free repeat from a new candidate, so a saturated cap must
        // still attempt every offset. New candidates past the cap fail in
        // `admit_table` and break with evidence; repeats decode free.
        if !budget.charge(1) {
            if let Some(reason) = budget.take_scan_stop_reason() {
                skipped.push(reason.into());
            }
            completed = false;
            break;
        }
        let value = read_word_le(snapshot, layout, offset).expect("one complete word");
        // Zero words are never a version header (major >= 2) or an
        // anchor address, and provider data pages are mostly zero
        // (BSS): bulk-charge the run and skip it in one step. The
        // charge total is unchanged; deadline polls stay at visited
        // 4096-word boundaries, and a skip can pass one boundary, so
        // worst-case poll spacing is 8192 words (bounded overshoot).
        // No candidate can start inside the run.
        if value == 0 {
            let mut run = 0usize;
            while run < 4095 {
                let next = offset + width * (run + 1);
                if next + width > snapshot.len()
                    || read_word_le(snapshot, layout, next).expect("one complete word") != 0
                {
                    break;
                }
                run += 1;
            }
            if run > 0 {
                if !budget.charge(run as u64) {
                    if let Some(reason) = budget.take_scan_stop_reason() {
                        skipped.push(reason.into());
                    }
                    completed = false;
                    break;
                }
                offset += width * (run + 1);
                swept += (run as u64) + 1;
                continue;
            }
        }
        // A plausible header inside this object's proven ELF metadata is
        // not an independent table witness. In particular, a GNU property
        // word followed by padding and init/fini pointers must not acquire
        // decoded-table capacity or become a legacy-prefix surface. Keep
        // the independently exported anchor recovery below separate: its
        // existing credibility rule concerns the actual anchor word.
        let metadata_header = !excluded_anchor_ranges.is_empty()
            && spans_for(value).is_some()
            && export_evidence.is_some_and(|exports| {
                base_address.checked_add(offset as u64).is_some_and(|address| {
                    matches!(maps.resolve(address), Resolved::File { device, inode, file_offset, .. }
                        if (ObjectKey { device, inode }) == exports.object
                            && raw_anchor_overlaps_metadata(excluded_anchor_ranges, file_offset, width))
                })
            });
        let decoded = if metadata_header {
            Ok(None)
        } else {
            // Sweep decodes keep the strict mislabelled-tail bar: an
            // unprovenanced version-like word needs two validated prefix
            // entries before its tail can be accepted as a mislabelled
            // prefix.
            decode_candidate(
                layout,
                snapshot,
                offset,
                base_address,
                maps,
                budget,
                DecodeContext {
                    runtime_view: None,
                    strict_tail: true,
                },
            )
        };
        match decoded {
            Ok(Some((table, len))) => {
                seen.insert(offset, table.decoded_slot_count());
                found.push((offset, len, true, table));
            }
            // Owner-approved 2026-09-27: F-14's version skip is retired —
            // future minors walk as known prefixes, and anything else the
            // gate rejects (unknown major, upper bits set) is data.
            Ok(None) => {}
            Err(()) => {
                if let Some(reason) = budget.take_scan_stop_reason() {
                    skipped.push(reason.into());
                } else if let Some(reason) = budget.table_exhaustion_reason() {
                    skipped.push(reason);
                }
                // The current word is re-examined on resume: a stop may
                // have refused its admission (fresh budget next pass), and
                // a cardinality refusal clears with the fresh pass budget.
                completed = false;
                break;
            }
        }
        // An own exported function at its actual catalog position anchors
        // partial recovery. Merely being in a provider mapping (or being
        // all-zero data) is not such a witness. This is a single pass over
        // pointer words, rather than rewalking 104 words at every offset.
        if let Some(ordinals) = anchor_span
            .filter(|(low, high)| value >= *low && value <= *high)
            .and_then(|_| anchors.get(&value))
            .filter(|_| {
                if excluded_anchor_ranges.is_empty() {
                    return true;
                }
                let Some(exports) = export_evidence else {
                    return true;
                };
                let Some(address) = base_address.checked_add(offset as u64) else {
                    return false;
                };
                !matches!(maps.resolve(address), Resolved::File { device, inode, file_offset, .. }
                if (ObjectKey { device, inode }) == exports.object
                    && raw_anchor_overlaps_metadata(excluded_anchor_ranges, file_offset, width))
            })
        {
            for &ordinal in ordinals {
                if !budget.charge(1) {
                    if let Some(reason) = budget.take_scan_stop_reason() {
                        skipped.push(reason.into());
                    }
                    // The current word is re-examined on resume: its
                    // remaining anchor ordinals were never attempted.
                    completed = false;
                    break 'scan;
                }
                let Some(candidate) = offset.checked_sub(width * (ordinal + 1)) else {
                    continue;
                };
                // A resumed sweep re-examines words at or after its
                // resume point, plus headers within the anchor lookback
                // behind it (visited-but-rejected earlier, anchor never
                // tried). Older candidates were examined and
                // anchor-tried on earlier passes.
                if candidate < resume_start && resume_start - candidate > anchor_lookback {
                    continue;
                }
                if seen.get(&candidate).is_some_and(|count| *count > ordinal) {
                    continue;
                }
                let header =
                    read_word_le(snapshot, layout, candidate).expect("the earlier complete header");
                let version = (header as u8, (header >> 8) as u8);
                // Extended positions need their own export witness. A legacy
                // label/common extent never turns following data into 3.x APIs.
                let limit = if ordinal < 68 {
                    68
                } else if ordinal < 92 {
                    92
                } else {
                    104
                };
                let count = ((snapshot.len() - candidate - width) / width).min(limit);
                // Skip anchor decodes the overlap pass below would discard:
                // a candidate covered by a validated table, or by an
                // overlapping longer (or equal-length earlier-start) decode,
                // adds no coverage but burns a table candidate each. An
                // aliased export tail
                // otherwise spends ~36 candidates per provider and exhausts
                // the per-pass budget at system scale. Same-start
                // extensions, longer recoveries, and candidates touching a
                // kept decode still decode; the version sweep is unaffected,
                // so version-readable tables always decode.
                let candidate_len = table_bytes(layout, count).expect("bounded catalog");
                let dominated = found.iter().any(|(start, kept_len, validated, _)| {
                    anchor_kept_dominates(*start, *kept_len, *validated, candidate, candidate_len)
                });
                if dominated {
                    continue;
                }
                let words: Vec<_> = (0..count)
                    .map(|slot| {
                        read_function_pointer(&snapshot[candidate..], layout, slot)
                            .expect("complete observed word")
                    })
                    .collect();
                let Some(address) = base_address.checked_add(candidate as u64) else {
                    continue;
                };
                match decode_observed_words(version, &words, limit, address, maps, budget, None) {
                    Ok(Some(mut table)) => {
                        // Independent exports authorize names, not unobserved
                        // extension completeness or interface-selection claims.
                        table.walk = "known_prefix";
                        seen.insert(candidate, count);
                        found.push((
                            candidate,
                            table_bytes(layout, count).expect("bounded catalog"),
                            false,
                            table,
                        ));
                    }
                    Ok(None) => {}
                    Err(()) => {
                        if let Some(reason) = budget.take_scan_stop_reason() {
                            skipped.push(reason.into());
                        } else if let Some(reason) = budget.table_exhaustion_reason() {
                            skipped.push(reason);
                        }
                        completed = false;
                        break 'scan;
                    }
                }
            }
        }
        offset += width;
        swept += 1;
    }
    budget.note_table_swept(swept, completed);
    // Fully validated shapes outrank weaker export-anchored recovery. Within
    // one evidence class keep the longest nonoverlapping match.
    found.sort_by(|a, b| b.2.cmp(&a.2).then(b.1.cmp(&a.1)).then(a.0.cmp(&b.0)));
    let mut kept: Vec<(usize, usize, bool, ScannedTable)> = Vec::new();
    for candidate in found {
        let overlaps = kept.iter().any(|(start, len, _, _)| {
            // An independently anchored extension at this exact base can
            // retain additional targets alongside the stronger prefix proof.
            candidate.0 != *start
                && candidate.0 < start.saturating_add(*len)
                && *start < candidate.0.saturating_add(candidate.1)
        });
        if !overlaps {
            kept.push(candidate);
        }
    }
    kept.sort_by_key(|(start, _, _, _)| *start);
    (
        kept.into_iter().map(|(_, _, _, table)| table).collect(),
        skipped,
    )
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
