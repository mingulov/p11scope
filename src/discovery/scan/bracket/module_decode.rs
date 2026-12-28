//! SPDX-License-Identifier: GPL-3.0-or-later
//! SPDX-FileCopyrightText: 2026 Denis Mingulov
//! split-from: src/discovery/scan/bracket.rs
//! Decoding one module's tables and interfaces from the target's memory, and
//! staging the cursor the next pass resumes from.
use super::*;
use p11scope_file_functions::MOST_FIELDS;

/// Returns true when a budget stop ended the module: the caller leaves its
/// loop after publishing it.
#[allow(clippy::too_many_arguments)]
pub(super) fn decode_module_tables<'maps>(
    view: &ProcessView,
    view_held: bool,
    budget: &mut CaptureWorkBudget,
    key: ObjectKey,
    file: &File,
    facts: &ElfExportFacts,
    layout: LinuxLayout,
    mem: &impl ScanMemory,
    group: &[&'maps MapEntry],
    data: &[&MapEntry],
    map_index: &MapIndex<'maps>,
    dependency: &mut ScanDependencies<'maps>,
    module: &mut ScannedModule,
    cursor_key: Option<DecodeCursorKey>,
    fingerprint: Vec<MappingFingerprintEntry>,
    resumed: Option<DecodeCursor>,
    hinted: bool,
    getter_object: bool,
    witness_unproven: bool,
    refusals_before_module: (u64, u64),
    stop_before_module: Option<&'static str>,
    skipped_before_module: usize,
    skipped: &mut Vec<Skipped>,
    pending_cursors: &mut Vec<PendingCursor>,
    undecoded_ceiling_files: &mut usize,
) -> bool {
    let ElfExportFacts {
        definition_exports,
        getter_present,
        witness_fault,
        excluded_anchor_ranges,
        ..
    } = facts;
    let (getter_present, witness_fault) = (*getter_present, *witness_fault);
    // ATTEMPT-PRODUCER: past the mem gate and the replay branch,
    // this module enters the memory-backed table sweep with live
    // mem — the single site that originates a decode attempt
    // (even a zero-byte completion entered the sweep; the
    // large-empty twin pins that shape). Stops and refusals past
    // here still count as attempted; mem-absent pushes never
    // arrive.
    module.table_decode_attempted = true;
    // Decode frontiers: resume partial progress, else start fresh.
    let mut frontier_tables = SweepFrontier {
        snapshot: 0,
        word: 0,
    };
    let mut frontier_ifaces = SweepFrontier {
        snapshot: 0,
        word: 0,
    };
    let mut resume_anchors = None;
    let mut cached_tables = Vec::new();
    let mut cached_ifaces = Vec::new();
    // A resumed pass that owes its tables prefix a re-proof and
    // has finished advancing re-sweeps the TABLES sweep from word
    // zero: bytes its earlier passes read pre-proof are re-read now
    // that the layout has proven stable. Mid-advance passes keep
    // advancing (never stall for re-proof), so tight shapes converge
    // with one extra pass; the interface sweep is untouched by the
    // debt and keeps its resumed progress. The staged frontier below
    // keeps progress, so the re-sweep never moves a cursor backward.
    // Held passes don't reset: frozen bytes re-prove nothing.
    let mut tables_reproving: Option<SweepFrontier> = None;
    let mut progress_tables = frontier_tables;
    if let Some(cursor) = &resumed {
        frontier_tables = cursor.tables;
        frontier_ifaces = cursor.interfaces;
        resume_anchors = cursor.anchors.clone();
        cached_tables = cursor.cached_tables.clone();
        cached_ifaces = cursor.cached_interfaces.clone();
        progress_tables = frontier_tables;
        if let (Some(target), false) = (cursor.tables_reprove_below, view_held)
            && frontier_tables.snapshot >= data.len()
        {
            frontier_tables = SweepFrontier {
                snapshot: 0,
                word: 0,
            };
            tables_reproving = Some(target);
        }
    }
    // Cross-pass repeat recognition: the resumed sweeps re-examine
    // the read overlap, so cached rows re-decode there. Admit their
    // identities up front (bypassing the retained ceilings exactly
    // like in-pass repeats), so re-decoded cached rows stay free
    // and cannot starve genuinely new rows behind them. Rows
    // without a file identity skip this and re-admit normally.
    for table in &cached_tables {
        if let Some(file_offset) = table.file_offset {
            budget.note_resumed_table_admitted(TableIdentity {
                device: key.device,
                inode: key.inode,
                file_offset,
                version_word: u64::from(table.version.0) | (u64::from(table.version.1) << 8),
                usable: table.decoded_slot_count(),
            });
        }
    }
    for interface in &cached_ifaces {
        let table = interface.table.and_then(|index| cached_tables.get(index));
        if let Some(table) = table
            && let Some(id) = observed_interface_identity(
                table,
                interface.name_class,
                &interface.name_private,
                interface.flags,
                map_index,
                Some(view.id()),
                budget,
            )
        {
            budget.note_resumed_interface_admitted(id);
        }
    }
    // v0.8.0: no whole-size gate on the data range. The chunked
    // mapping reads below enforce the allowances incrementally, so a
    // large data range degrades through the I/O ceiling's named gap
    // (one object still never aborts the scan).
    let sub_tables = crate::clock::now();
    // Snapshots fully swept by both sweeps are not re-read: their
    // tables are cached and their bytes were examined. The resumed
    // snapshot itself re-reads from the byte frontier minus one
    // max-table overlap, so candidates spanning the previous read's
    // end still decode; later snapshots read whole.
    let width = layout.word_bytes();
    // Word-aligned (rounded up): the continuation read and the sweep
    // below both step whole words from it.
    let resume_overlap = table_bytes(layout, MOST_FIELDS)
        .unwrap_or(width.saturating_mul(MOST_FIELDS + 1))
        .div_ceil(width)
        .saturating_mul(width);
    let read_from = frontier_tables.snapshot.min(frontier_ifaces.snapshot);
    let frontier_byte = |frontier: SweepFrontier, data_idx: usize| {
        (frontier.snapshot == data_idx).then(|| (frontier.word as usize).saturating_mul(width))
    };
    let mut snapshots: Vec<DataSnapshot> = Vec::with_capacity(data.len());
    let mut operation_bytes = 0u64;
    let mut io_exhausted = false;
    let mut data_stopped_short = false;
    for (data_idx, entry) in data.iter().enumerate() {
        if data_idx < read_from {
            continue;
        }
        let read_start = if data_idx == read_from {
            frontier_byte(frontier_tables, data_idx)
                .into_iter()
                .chain(frontier_byte(frontier_ifaces, data_idx))
                .min()
                .unwrap_or(0)
                .saturating_sub(resume_overlap)
        } else {
            0
        };
        let (bytes, short, exhausted) =
            read_mapping_from(mem, entry, read_start, budget, &mut operation_bytes);
        let short = name_zero_read_exit(short, exhausted, view, budget);
        // Bytes past a failed read were never examined; saying nothing here would
        // present a partial decode as a complete one.
        let short_here = short.is_some();
        if short_here {
            data_stopped_short = true;
        }
        if let Some(reason) = short {
            skipped.push(scan_skip(&module.path, reason));
        }
        // A stop reported elsewhere truncates too: unread is unexamined.
        let truncated = short_here || exhausted;
        let base = entry.start.saturating_add(read_start as u64);
        snapshots.push(DataSnapshot {
            index: data_idx,
            base,
            bytes,
            truncated,
            read_start,
        });
        if exhausted {
            io_exhausted = true;
            break;
        }
    }
    substage::add(4, sub_tables);
    let sub_tables = crate::clock::now();
    let mut new_tables = Vec::new();
    let mut swept_tables = 0u64;
    let mut unfinished = false;
    let loader_work = LoaderWork::complete(file, group, layout, &mut snapshots, budget);
    let refused = loader_work.refused_for_good();
    for shot in &snapshots {
        // Fully table-swept on earlier passes (read for the
        // interface sweep): skip without charges.
        if shot.index < frontier_tables.snapshot {
            continue;
        }
        // Anchors are table witnesses: only FUNC definitions may
        // anchor (an IFUNC offset names its resolver, ruling D
        // notwithstanding); presence rides `hook_exports` above.
        let evidence = ObjectExports {
            object: key,
            symbols: definition_exports,
            getter_present,
            witness_fault,
        };
        let start_word = if shot.index == frontier_tables.snapshot {
            let (resume, start) = super::scan_pass::sweep_resume_words(
                frontier_tables.word,
                shot.read_start,
                width,
                (resume_overlap / width) as u64,
            );
            budget.set_table_resume(resume, resume_anchors.clone());
            start
        } else {
            0
        };
        let (mut tables, exhausted) = detect_tables_with_clock(
            layout,
            &shot.bytes,
            shot.base,
            map_index,
            budget,
            Some(&evidence),
            excluded_anchor_ranges,
            crate::attach::monotonic_ns,
        );
        let (swept, finished) = budget.take_table_swept();
        swept_tables += swept;
        if let Some(anchors) = budget.take_table_anchors_out() {
            resume_anchors = Some(anchors);
        }
        // Advance the frontier over fully examined words; a snapshot
        // left incomplete (a stop, a cardinality break, or a read
        // that stopped short of the mapping end) holds the frontier
        // at the first unread word. A resumed pass defers later
        // snapshots to the next pass, when the budget (and the
        // per-pass admission caps) are fresh; a single-shot pass
        // keeps the historical traversal and sweeps on without
        // moving the held frontier (its frontiers are unrecorded).
        let finished = finished && !shot.truncated;
        if shot.index == frontier_tables.snapshot {
            if finished {
                frontier_tables.snapshot += 1;
                frontier_tables.word = 0;
            } else {
                frontier_tables.word = start_word.saturating_add(swept);
            }
        }
        unfinished |= loader_work.drop_open(&mut tables, shot, layout);
        dependency.retain_tables(&tables, &shot.bytes, shot.base, layout, map_index, budget);
        // A resumed frontier word is re-examined (breaks exclude
        // it), so a repeat of a cached table decodes again: dedup
        // keeps each table once.
        for table in tables {
            if !cached_tables.contains(&table) && !new_tables.contains(&table) {
                new_tables.push(table);
            }
        }
        skipped.extend(
            exhausted
                .into_iter()
                .map(|reason| scan_skip(&module.path, reason)),
        );
        if snapshot_defers_to_next_pass(finished, budget) {
            break;
        }
        if budget.scan_stopped() {
            break;
        }
    }
    unfinished |= new_tables.is_empty() && loader_work.proves_no_absence(&snapshots, layout);
    module.interfaces = std::mem::take(&mut cached_ifaces);
    module.tables = merge_resumed_module_tables(
        std::mem::take(&mut cached_tables),
        new_tables,
        &mut module.interfaces,
        layout,
    );
    // A re-prove pass that recovered tables re-examines the interface
    // sweep from word zero: earlier passes walked those bytes with no
    // tables to link against, so only a re-walk with the recovered
    // tables links them. The sweep below stages its natural reach, so
    // a stopped re-examination resumes as an ordinary sweep (tables
    // run first, so their coverage never starves for this).
    if tables_reproving.is_some() && !module.tables.is_empty() {
        frontier_ifaces = SweepFrontier {
            snapshot: 0,
            word: 0,
        };
    }
    // Proof carried forward for an empty decode: a first sighting
    // owes re-proof of everything it read; a re-prove pass clears the
    // debt once it covers the owed prefix (a short re-sweep keeps it
    // — the same budget covers more without the first pass's prologue
    // work, so coverage is deterministic); a frozen pass re-owes
    // everything swept so far, since its bytes prove nothing.
    // Decoded tables prove their bytes outright, but a running
    // re-prove still owes its whole target: the tables may sit below
    // a stopped-short reach. An empty decode completes only once the
    // debt clears: never from a first sighting, never while held, and
    // never over a prefix some earlier pass read pre-proof. A
    // re-prove pass stages its resumed progress (not its re-swept
    // reach): the union of the just re-proven prefix with the
    // stably-read suffix is proven, so no re-advance is owed.
    // Unarmed finished-ness is the sole-gate input and still completes
    // (the engine's prompt rescan, not a cursor, revisits it there);
    // only the verified-absence row withholds there.
    let mut staged_tables = frontier_tables;
    if tables_reproving.is_some() {
        staged_tables = progress_tables;
    }
    let tables_reprove_below = if unfinished {
        Some(staged_tables)
    } else if !module.tables.is_empty()
        && tables_reproving.is_none_or(|target| frontier_tables >= target)
    {
        None
    } else if resumed.is_none() {
        Some(frontier_tables)
    } else if view_held {
        match resumed
            .as_ref()
            .and_then(|cursor| cursor.tables_reprove_below)
        {
            Some(owed) => Some(owed.max(frontier_tables)),
            None => Some(frontier_tables),
        }
    } else if let Some(target) = tables_reproving {
        if frontier_tables >= target {
            None
        } else {
            Some(target)
        }
    } else {
        resumed
            .as_ref()
            .and_then(|cursor| cursor.tables_reprove_below)
    };
    let withhold_complete = budget.resume_armed() && (view_held || tables_reprove_below.is_some());
    let row_suppressed = (view_held || withhold_complete) && !unfinished && !refused;
    if budget.scan_stopped() {
        // Stage before leaving: the stop is exactly what the next
        // pass resumes from (no new interfaces: their sweep never
        // ran, but earlier passes' cached ones still re-emit above).
        // A stopped module is never complete. The bracket below
        // decides whether this staging records.
        // The interface sweep never ran here: carried hints ride
        // through unstaged-linking, plus anything recorded so far.
        let mut stopped_unlinked = resumed
            .as_ref()
            .map(|cursor| cursor.unlinked.clone())
            .unwrap_or_default();
        for address in budget.take_unlinked_triples() {
            if !stopped_unlinked.contains(&address) {
                stopped_unlinked.push(address);
            }
        }
        // The interface sweep never ran on this path: its frontier
        // keeps whatever the resumed cursor carried. Tables stage
        // the re-prove progress (not the re-swept reach).
        pending_cursors.push(PendingCursor {
            key: cursor_key,
            module_key: key,
            fingerprint,
            tables: staged_tables,
            ifaces: frontier_ifaces,
            tables_reprove_below,
            relocations_refused: refused,
            anchors: resume_anchors.clone(),
            decoded_tables: module.tables.clone(),
            decoded_ifaces: module.interfaces.clone(),
            targets: dependency.targets.values().copied().cloned().collect(),
            swept_tables,
            swept_ifaces: 0,
            data_len: data.len(),
            complete: false,
            unlinked: stopped_unlinked,
        });
        if refused {
            skipped.push(no_table_row(&module.path, hinted, refused, unfinished));
        } else if module_refused_undecoded(module, refusals_before_module, budget.refusal_counts())
        {
            *undecoded_ceiling_files += 1;
            skipped.push(Skipped {
                subject: module.path.clone(),
                reason: undecoded_file_reason(budget),
            });
        }
        if crate::run::capture_diagnostics_env_on() {
            let _ = crate::sink::try_stderr_line(&format!(
                "p11scope: decode-staged module={:?} tables={} finished={} complete=false withheld={} row_suppressed={} stopped=true",
                module.path,
                module.tables.len(),
                module.tables_scan_finished,
                withhold_complete,
                row_suppressed,
            ));
        }
        // A stopped module sets the decode stop verdict: the stop proves
        // no absence, so the backstop owes it no row.
        module.tables_decode_stopped = true;
        return true;
    }
    let mut new_ifaces = Vec::new();
    let mut swept_ifaces = 0u64;
    for shot in &snapshots {
        // Fully interface-swept on earlier passes: skip without
        // charges (the snapshot was read for the table sweep).
        if shot.index < frontier_ifaces.snapshot {
            continue;
        }
        let start_word = if shot.index == frontier_ifaces.snapshot {
            let (resume, start) = super::scan_pass::sweep_resume_words(
                frontier_ifaces.word,
                shot.read_start,
                width,
                (resume_overlap / width) as u64,
            );
            budget.set_iface_resume(resume);
            start
        } else {
            0
        };
        let (interfaces, exhausted) = scan_interfaces_for_layout(
            layout,
            &shot.bytes,
            shot.base,
            mem,
            &module.tables,
            map_index,
            key,
            budget,
            &mut operation_bytes,
            Some(view.id()),
        );
        let (swept, finished) = budget.take_iface_swept();
        swept_ifaces += swept;
        // Like the table sweep: a truncated snapshot holds the
        // frontier at its first unread word; resumed passes defer
        // the rest, single-shot passes sweep on detached.
        let finished = finished && !shot.truncated;
        if shot.index == frontier_ifaces.snapshot {
            if finished {
                frontier_ifaces.snapshot += 1;
                frontier_ifaces.word = 0;
            } else {
                frontier_ifaces.word = start_word.saturating_add(swept);
            }
        }
        // A resumed frontier word is re-examined, so a repeat of a
        // cached interface decodes again: dedup (index-blind; the
        // shared loop below re-indexes) keeps each interface once.
        // The cached rows already moved into `module.interfaces`
        // above, so that is the dedup baseline (the taken
        // `cached_ifaces` binding is empty from here on).
        for interface in interfaces {
            if !module
                .interfaces
                .iter()
                .any(|known| same_interface(known, &interface))
                && !new_ifaces
                    .iter()
                    .any(|known| same_interface(known, &interface))
            {
                new_ifaces.push(interface);
            }
        }
        let interface_io_exhausted = exhausted.iter().any(|reason| reason == IO_CEILING_REASON);
        skipped.extend(
            exhausted
                .into_iter()
                .map(|reason| scan_skip(&module.path, reason)),
        );
        if snapshot_defers_to_next_pass(finished, budget) {
            break;
        }
        if interface_io_exhausted {
            io_exhausted = true;
            break;
        }
        if budget.scan_stopped() {
            break;
        }
    }
    module.interfaces.extend(new_ifaces);
    // Link carried triple hints against this pass's final tables:
    // triples an earlier pass examined before their table decoded
    // re-read from current memory and link now (or stay carried).
    // The sweep above and this step share the one admission rule.
    let mut triple_candidates = resumed
        .as_ref()
        .map(|cursor| cursor.unlinked.clone())
        .unwrap_or_default();
    for address in budget.take_unlinked_triples() {
        if !triple_candidates.contains(&address) {
            triple_candidates.push(address);
        }
    }
    let (unlinked_remaining, link_io_exhausted) = link_carried_triples(
        layout,
        mem,
        &module.tables,
        &mut module.interfaces,
        map_index,
        key,
        budget,
        &mut operation_bytes,
        Some(view.id()),
        triple_candidates,
        skipped,
        &module.path,
    );
    if link_io_exhausted {
        io_exhausted = true;
    }
    substage::add(5, sub_tables);
    for (index, interface) in module.interfaces.iter_mut().enumerate() {
        interface.index = index;
    }
    // A module that yielded nothing is owed an answer, whoever took it for
    // a provider: without this row the gap has nothing to show.
    // A ceiling-refused file gets the plain ceiling row instead: no
    // disappearance is proven, and the no-table manifest remedy cannot
    // help a ceiling. The row stays even when mapping reads exhausted
    // or the scan stopped mid-module — the counted gap below names the
    // file (data-always) — matching the stop-break site above. Only
    // the genuine no-table row needs an unstopped scan: a stop proves
    // no absence. It also needs a complete snapshot: when any data
    // mapping stopped short — zero bytes or a partial read followed
    // by a zero stop — the per-mapping partial rows above already name
    // each failure, and the no-table marker would claim a verified
    // absence from a truncated snapshot. A module with no data
    // mappings at all keeps its row — all zero bytes of its
    // file-backed data were examined. A multi-pass proof can
    // complete on a pass that reads nothing fresh (both frontiers
    // already at end, the debt cleared on an earlier stopped pass):
    // the cleared debt is the whole-region proof, so the row files
    // from the accumulated proof, not from fresh bytes. A first
    // sighting or frozen pass always owes its debt, so this arm
    // never fires unproven. A held or otherwise unconfirmed empty
    // decode files nothing yet: the absence is unverified, and the
    // later rescan (or the render backstop) names it instead.
    let snapshot_bytes: usize = snapshots.iter().map(|shot| shot.bytes.len()).sum();
    if module.tables.is_empty() {
        if unfinished || refused {
            module.interfaces.clear();
        }
        if module_refused_undecoded(module, refusals_before_module, budget.refusal_counts()) {
            skipped.push(Skipped {
                subject: module.path.clone(),
                reason: undecoded_file_reason(budget),
            });
        } else if !io_exhausted
            && !budget.scan_stopped()
            && !(getter_object && !hinted)
            && !data_stopped_short
            && !row_suppressed
            && (data.is_empty() || snapshot_bytes > 0 || tables_reprove_below.is_none())
        {
            // A getter manifest's program object with no file-backed
            // table is no loss: its getter hooks publish a runtime
            // table, and an unreturned getter names its own cause.
            skipped.push(no_table_row(&module.path, hinted, refused, unfinished));
        }
    } else if unfinished {
        skipped.push(scan_skip(&module.path, unfinished_tables_reason()));
    }
    // The sole-table gate's "exactly one" needs a finished scan: no
    // truncating skip, I/O exhaustion, stop or refusal on this module.
    // The benign no-table skip above never truncates, so an empty module
    // from a complete scan still finishes (it refuses sole by count).
    let truncated = (skipped[skipped_before_module..].iter()).any(|skip| {
        !(unfinished && skip.reason == unfinished_tables_reason())
            && scan_skip_truncates(&skip.reason)
    });
    let decode_finished = !io_exhausted
        && !truncated
        && budget.refusal_counts() == refusals_before_module
        && stop_before_module.is_none()
        && budget.stopped_reason().is_none();
    module.tables_scan_finished =
        decode_finished && !witness_unproven && !withhold_complete && !unfinished;
    // The table-gap backstop's exclusion verdict: the pre-withhold
    // stop above. An unproven (held, re-prove-debt) decode leaves it
    // clear — only a stop, exhaustion, short read or refusal sets
    // it, matching the no-table row's own exclusions.
    module.tables_decode_stopped = !decode_finished;
    // Stage this object's decode cursor: the next pass resumes from
    // these frontiers instead of restarting. Completeness is the
    // unstopped verdict just proved — full acquisition, decoding and
    // validation — never bare frontier arithmetic. An unavailable
    // witness is not unfinished decoding: no later pass decodes
    // more, the replay re-derives the witness gap on every pass and
    // withholds finished-ness there, so the cursor completes and the
    // view holds no scan in progress. The bracket below decides
    // whether this staging records.
    if crate::run::capture_diagnostics_env_on() {
        let _ = crate::sink::try_stderr_line(&format!(
            "p11scope: decode-staged module={:?} tables={} finished={} complete={} withheld={} row_suppressed={}",
            module.path,
            module.tables.len(),
            module.tables_scan_finished,
            decode_finished && !withhold_complete,
            withhold_complete,
            row_suppressed,
        ));
    }
    pending_cursors.push(PendingCursor {
        key: cursor_key,
        module_key: key,
        fingerprint,
        tables: staged_tables,
        ifaces: frontier_ifaces,
        tables_reprove_below,
        relocations_refused: refused,
        anchors: resume_anchors.clone(),
        decoded_tables: module.tables.clone(),
        decoded_ifaces: module.interfaces.clone(),
        targets: dependency.targets.values().copied().cloned().collect(),
        swept_tables,
        swept_ifaces,
        data_len: data.len(),
        complete: decode_finished && !withhold_complete && !unfinished,
        unlinked: unlinked_remaining,
    });
    if module_refused_undecoded(module, refusals_before_module, budget.refusal_counts()) {
        *undecoded_ceiling_files += 1;
    }
    false
}
