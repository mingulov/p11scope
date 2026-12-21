//! SPDX-License-Identifier: GPL-3.0-or-later
//! SPDX-FileCopyrightText: 2026 Denis Mingulov <denis@mingulov.com>
//! split-from: src/discovery/scan/cache.rs
//!
//! Replaying cached tables against current memory.

use super::*;

/// The outcome of re-reading one cached table's extent for a replay.
pub(in crate::discovery::scan) enum ReplayRead {
    /// The whole declared extent, read from current memory.
    Bytes(Vec<u8>),
    /// The cached row names no layout: it can never re-prove.
    Divergent,
    /// A failed read, or a short one that stops before the table's
    /// complete legacy prefix: no complete span was checked.
    Unavailable,
    /// The pass stop or the charge refused the read: nothing was read.
    Refused,
}

/// Re-read one cached table's full declared extent from current
/// memory: one metered positioned read, admitted by a stop poll and one
/// charged unit. A 3.x table whose declared extension is unmapped (a
/// short read that still covers the complete 68-slot legacy prefix)
/// yields that prefix alone when the cached row is itself no wider than
/// the prefix: the re-decode re-proves the prefix with no extension
/// claim. A wider cached row, a full row or a tail refutation needs the
/// declared extent; without it the read is unavailable and the cursor
/// waits with its rows unchanged.
pub(in crate::discovery::scan) fn reread_table_extent(
    layout: LinuxLayout,
    table: &ScannedTable,
    mem: &impl ScanMemory,
    budget: &mut CaptureWorkBudget,
) -> ReplayRead {
    let version_word = u64::from(table.version.0) | (u64::from(table.version.1) << 8);
    let Some((_, spans, _)) = spans_for(version_word) else {
        return ReplayRead::Divergent;
    };
    let Some(len) = span_bytes(layout, spans) else {
        return ReplayRead::Divergent;
    };
    let mut extent = vec![0u8; len];
    let read = match mem.replay_read_at(&mut extent, table.address, &mut || {
        budget.stopped_now().is_none() && budget.spend(1).is_ok()
    }) {
        None => return ReplayRead::Refused,
        Some(Ok(read)) => read.min(len),
        Some(Err(_)) => return ReplayRead::Unavailable,
    };
    // Every byte the kernel returned is charged once, before the extent
    // is classified.
    budget.record_io(read);
    let kept = if read == len {
        len
    } else {
        match exact_legacy_prefix_bytes(&extent[..read], layout) {
            // Only a cached row no wider than the legacy prefix can be
            // re-proved from it: an unread tail proves nothing about a
            // wider cached row's tail entries, so that row waits.
            Some(prefix) if prefix <= read && table.decoded_slot_count() <= LEGACY_PREFIX_SLOTS => {
                prefix
            }
            _ => return ReplayRead::Unavailable,
        }
    };
    extent.truncate(kept);
    ReplayRead::Bytes(extent)
}

/// Re-decode one re-read table extent under the sweep's rules: the
/// fresh row the replay comparisons confirm against the cached row.
pub(in crate::discovery::scan) fn decode_reread_table_extent(
    layout: LinuxLayout,
    address: u64,
    extent: &[u8],
    maps: &MapIndex<'_>,
    budget: &mut CaptureWorkBudget,
) -> Result<Option<ScannedTable>, ()> {
    decode_candidate(
        layout,
        extent,
        0,
        address,
        maps,
        budget,
        DecodeContext {
            runtime_view: None,
            strict_tail: true,
        },
    )
    .map(|decoded| decoded.map(|(fresh, _)| fresh))
}

/// The row one cached table carries after re-proof against a fresh
/// re-decode, or `None` when the row must rescan. A stale refutation
/// proof — a cached proof the fresh decode no longer reproduces —
/// never publishes: same-entries rows carry with the proof cleared,
/// while a stale proof beside changed entries rescans to the fresh
/// truth (a one-time step-up, never an oscillation). Every other
/// shape carries cached exactly on equality or genuine prefix
/// extension (matching what the sweep re-decodes, so resume stays
/// coherent); a divergent or shorter fresh row (a same-path exec, a
/// writable-byte mutation, an anchor-recovered row the direct decoder
/// rejects) rescans.
pub(in crate::discovery::scan) fn carried_replay_row(
    cached: &ScannedTable,
    fresh: &ScannedTable,
) -> Option<ScannedTable> {
    if cached.extension_impossible && !fresh.extension_impossible {
        if fresh == cached {
            let mut carried = cached.clone();
            carried.extension_impossible = false;
            return Some(carried);
        } else {
            return None;
        }
    }
    if fresh == cached || table_prefix_compatible(cached, fresh) {
        return Some(cached.clone());
    }
    None
}

/// Re-prove one cached table against a re-read extent: re-decode under
/// the sweep's rules and confirm against the cached row (see
/// [`carried_replay_row`]). `None` on any short decode, refusal, stop
/// or divergence fails the replay into a fresh rescan.
pub(in crate::discovery::scan) fn reprove_cached_table(
    layout: LinuxLayout,
    table: &ScannedTable,
    extent: &[u8],
    maps: &MapIndex<'_>,
    budget: &mut CaptureWorkBudget,
) -> ReplayProof {
    match decode_reread_table_extent(layout, table.address, extent, maps, budget) {
        Err(()) => ReplayProof::Refused,
        Ok(fresh) => fresh
            .and_then(|fresh| carried_replay_row(table, &fresh))
            .map_or(ReplayProof::Divergent, ReplayProof::Carried),
    }
}

/// The outcome of re-proving one re-read table against its cached row.
pub(in crate::discovery::scan) enum ReplayProof {
    /// The row to carry.
    Carried(ScannedTable),
    /// The fresh decode differs: the row must rescan.
    Divergent,
    /// An admission (a stop, the work charge, a retained table key)
    /// refused the re-decode: nothing was compared.
    Refused,
}

/// Whether the cached row is a strict `known_prefix` of the fresh
/// decode: same version, address and file offset, and every cached
/// entry, null hole and unpinned record re-decoded identically at
/// the head of the fresh row. Publication flags stay ignored like
/// in `PartialEq` (monotonic observation, not identity).
pub(in crate::discovery::scan) fn table_prefix_compatible(
    cached: &ScannedTable,
    fresh: &ScannedTable,
) -> bool {
    cached.walk == "known_prefix"
        && cached.version == fresh.version
        && cached.address == fresh.address
        && cached.file_offset == fresh.file_offset
        && fresh.entries.starts_with(&cached.entries)
        && fresh.null_entries.starts_with(&cached.null_entries)
        && fresh.unpinned.starts_with(&cached.unpinned)
}

/// Reconcile split-pass table decodes exactly like one roomy pass's
/// overlap elimination: exact duplicates collapse to their first
/// occurrence; validated shapes outrank export-anchored recovery;
/// within one evidence class the longest nonoverlapping match wins;
/// same-start pairs coexist (an anchored extension retains additional
/// targets alongside the stronger prefix proof). Returns the kept
/// tables in address order plus, per input position, the kept index
/// or `None` when dropped, so interfaces re-link onto the final list.
pub(in crate::discovery::scan) fn reconcile_resumed_tables(
    cached: Vec<ScannedTable>,
    new: Vec<ScannedTable>,
    layout: LinuxLayout,
) -> (Vec<ScannedTable>, Vec<Option<usize>>) {
    let width = layout.word_bytes();
    let extent = |table: &ScannedTable| {
        table_bytes(layout, table.decoded_slot_count()).unwrap_or(
            table
                .decoded_slot_count()
                .saturating_add(1)
                .saturating_mul(width),
        )
    };
    let total = cached.len().saturating_add(new.len());
    let mut unique: Vec<(usize, ScannedTable)> = Vec::new();
    for (position, table) in cached.into_iter().chain(new).enumerate() {
        if !unique.iter().any(|(_, kept)| kept == &table) {
            unique.push((position, table));
        }
    }
    // Roomy order: validated desc, length desc, address asc (input
    // position breaks the rest deterministically).
    unique.sort_by(|a, b| {
        let rank = |table: &ScannedTable| (table.walk != "known_prefix", extent(table));
        rank(&b.1)
            .cmp(&rank(&a.1))
            .then(a.1.address.cmp(&b.1.address))
            .then(a.0.cmp(&b.0))
    });
    let mut kept: Vec<(usize, usize, ScannedTable)> = Vec::new();
    for (position, table) in unique {
        let len = extent(&table);
        let overlaps = kept.iter().any(|(_, kept_len, kept)| {
            table.address != kept.address
                && table.address < kept.address.saturating_add(*kept_len as u64)
                && kept.address < table.address.saturating_add(len as u64)
        });
        if !overlaps {
            kept.push((position, len, table));
        }
    }
    kept.sort_by_key(|(_, _, table)| table.address);
    let mut index_map: Vec<Option<usize>> = vec![None; total];
    let mut tables = Vec::with_capacity(kept.len());
    for (kept_index, (position, _, table)) in kept.into_iter().enumerate() {
        index_map[position] = Some(kept_index);
        tables.push(table);
    }
    (tables, index_map)
}

/// Merge split-pass table decodes and re-link interfaces onto the
/// reconciled list: a dropped table's interfaces keep their triple
/// evidence with no table link.
pub(in crate::discovery::scan) fn merge_resumed_module_tables(
    cached_tables: Vec<ScannedTable>,
    new_tables: Vec<ScannedTable>,
    interfaces: &mut [ScannedInterface],
    layout: LinuxLayout,
) -> Vec<ScannedTable> {
    let (tables, index_map) = reconcile_resumed_tables(cached_tables, new_tables, layout);
    for interface in interfaces.iter_mut() {
        interface.table = interface
            .table
            .and_then(|index| index_map.get(index).copied().flatten());
    }
    tables
}

/// Link carried interface-triple hints against this pass's final
/// tables: each address is re-read from current memory (charged) and
/// admitted through the one shared rule, so links are proven from
/// current bytes, never replayed. Triples whose target is still
/// unknown, whose read fails transiently, or whose admission refuses
/// stay carried for a later pass; triples the fresh sweep already
/// decoded are skipped as repeats. Returns the still-unlinked
/// addresses plus whether name reads hit I/O exhaustion.
#[allow(clippy::too_many_arguments)]
pub(in crate::discovery::scan) fn link_carried_triples(
    layout: LinuxLayout,
    mem: &impl ScanMemory,
    tables: &[ScannedTable],
    interfaces: &mut Vec<ScannedInterface>,
    maps: &MapIndex<'_>,
    key: ObjectKey,
    budget: &mut CaptureWorkBudget,
    operation_bytes: &mut u64,
    runtime_view: Option<ProcessViewId>,
    candidates: Vec<u64>,
    skipped: &mut Vec<Skipped>,
    module_path: &str,
) -> (Vec<u64>, bool) {
    if candidates.is_empty() {
        return (Vec::new(), false);
    }
    let width = layout.word_bytes();
    let interface = layout.interface();
    let by_address: HashMap<u64, usize> =
        tables
            .iter()
            .enumerate()
            .fold(HashMap::new(), |mut by_address, (index, table)| {
                by_address.entry(table.address).or_insert(index);
                by_address
            });
    let mut remaining = Vec::new();
    let mut rest = candidates.as_slice();
    let mut io_exhausted = false;
    while let Some((address, tail)) = rest.split_first() {
        let address = *address;
        rest = tail;
        if budget.stopped_now().is_some() {
            remaining.push(address);
            remaining.extend_from_slice(rest);
            break;
        }
        if budget.spend(1).is_err() {
            remaining.push(address);
            remaining.extend_from_slice(rest);
            break;
        }
        let mut raw = vec![0u8; width * 3];
        match mem.read_memory_at(&mut raw, address) {
            Ok(read) if read == raw.len() => {}
            _ => {
                // Unproven bytes are not a failed triple: retry next pass.
                remaining.push(address);
                continue;
            }
        }
        let word_at = |byte_offset: usize| read_word_le(&raw, layout, byte_offset).ok();
        let (Some(name_ptr), Some(table_ptr), Some(flags)) = (
            word_at(interface.name_offset),
            word_at(interface.function_list_offset),
            word_at(interface.flags_offset),
        ) else {
            remaining.push(address);
            continue;
        };
        let Some(table) = by_address.get(&table_ptr).copied() else {
            remaining.push(address);
            continue;
        };
        let (admitted, reasons, triple_refused, triple_io) = admit_interface_triple(
            name_ptr,
            table,
            flags,
            tables,
            maps,
            key,
            mem,
            budget,
            operation_bytes,
            runtime_view,
        );
        for reason in reasons {
            skipped.push(scan_skip(module_path, reason));
        }
        if triple_io {
            skipped.push(scan_skip(
                module_path,
                budget
                    .take_scan_stop_reason()
                    .unwrap_or(IO_CEILING_REASON)
                    .into(),
            ));
            io_exhausted = true;
            remaining.push(address);
            remaining.extend_from_slice(rest);
            break;
        }
        match admitted {
            Some(row) if !interfaces.iter().any(|known| same_interface(known, &row)) => {
                interfaces.push(row);
            }
            Some(_) => {}
            None => {
                debug_assert!(triple_refused, "unadmitted triples always refuse");
                remaining.push(address);
            }
        }
    }
    (remaining, io_exhausted)
}
