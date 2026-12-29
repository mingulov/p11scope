//! SPDX-License-Identifier: GPL-3.0-or-later
//! SPDX-FileCopyrightText: 2026 Denis Mingulov
//! split-from: src/discovery/engine/selection.rs

use super::*;
use p11scope_ebpf_common::le_bytes::u16_at;
use p11scope_file_functions::{
    MOST_FIELDS, OLD_FIELDS, old_part_bytes, table_addresses, whole_table_bytes,
};

pub(in crate::discovery::engine) fn stable_selection_mapping(
    before: Option<&MapEntry>,
    after: Option<&MapEntry>,
) -> bool {
    before == after
}

/// Bracket one returned table address with two complete map snapshots. The
/// callbacks are deliberately tiny so tests can prove the ordering without a
/// racy live remap: the output is read from snapshot A, then snapshot B closes
/// the attempt, and only then are generation and pin stability consulted.
pub(in crate::discovery::engine) fn selection_mapping_bracket(
    table_ptr: u64,
    mut read_maps: impl FnMut() -> Result<Vec<MapEntry>, ()>,
    mut view_same: impl FnMut() -> bool,
    mut pin_same: impl FnMut() -> bool,
) -> Result<(Option<MapEntry>, Resolved), ()> {
    let maps_a = read_maps()?;
    let index_a = MapIndex::new(&maps_a).map_err(|_| ())?;
    let mapping_a = index_a.containing(table_ptr).cloned();
    let resolved_a = index_a.resolve(table_ptr);
    let maps_b = read_maps()?;
    let index_b = MapIndex::new(&maps_b).map_err(|_| ())?;
    let mapping_same = stable_selection_mapping(mapping_a.as_ref(), index_b.containing(table_ptr));
    let view_same = view_same();
    let pin_same = pin_same();
    if !mapping_same || !view_same || !pin_same {
        return Err(());
    }
    Ok((mapping_a, resolved_a))
}

/// Why one bounded exact-address validation failed. The selection path
/// collapses these to its historical unit loss; heap-wrapper lowering
/// publishes each as a distinct live loss.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(in crate::discovery::engine) enum ExactReadRefusal {
    /// No readable mapping contains the table address.
    Unreadable,
    /// The bytes at the address are not a function table.
    Undecodable,
    /// The mappings moved, or the generation changed, under the read.
    Unstable,
    /// A decode budget ceiling stopped the validation.
    Budget,
}

impl Engine {
    pub(in crate::discovery::engine) fn read_selection_table(
        view: &ProcessView,
        address: u64,
        layout: LinuxLayout,
        budget: &mut CaptureWorkBudget,
    ) -> std::result::Result<(MapEntry, ScannedTable), ()> {
        let maps_a = Self::read_maps(view, budget).map_err(|_| ())?;
        let index_a = index_maps_or_refuse(&maps_a, budget).map_err(|_| ())?;
        Self::read_exact_table_bracketed(view, address, layout, &index_a, budget, false)
            .map(|(mapping, table, _)| (mapping, table))
            .map_err(|_| ())
    }

    /// Read the process ELF class under file and generation brackets before
    /// interpreting acquired words. Sparse or empty tables cannot prove ABI.
    pub(in crate::discovery::engine) fn read_process_table_layout(
        view: &ProcessView,
        budget: &mut CaptureWorkBudget,
    ) -> std::result::Result<LinuxLayout, ExactReadRefusal> {
        if budget.stopped_now().is_some() || !budget.charge(1) {
            return Err(ExactReadRefusal::Budget);
        }
        let open = |budget: &mut CaptureWorkBudget| {
            view.with_filesystem(budget, |filesystem, _| Ok(filesystem.open_executable()))
        };
        let file = open(budget)
            .map_err(|_| ExactReadRefusal::Unstable)?
            .map_err(|_| ExactReadRefusal::Unreadable)?;
        let before = FileSnapshot::read(&file).map_err(|_| ExactReadRefusal::Unreadable)?;
        let mut header = [0u8; 20];
        if budget.allowed_io(0, header.len()) < header.len() {
            return Err(ExactReadRefusal::Budget);
        }
        let read = file
            .read_at(&mut header, 0)
            .map_err(|_| ExactReadRefusal::Unreadable)?;
        budget.record_io(read);
        let current = open(budget)
            .map_err(|_| ExactReadRefusal::Unstable)?
            .map_err(|_| ExactReadRefusal::Unstable)?;
        if FileSnapshot::read(&file).ok() != Some(before)
            || FileSnapshot::read(&current).ok() != Some(before)
            || !view.still_the_same()
        {
            return Err(ExactReadRefusal::Unstable);
        }
        if read != header.len() || &header[..4] != b"\x7fELF" || header[5] != 1 || header[6] != 1 {
            return Err(ExactReadRefusal::Unreadable);
        }
        match (header[4], u16_at(&header, 18)) {
            (1, 3) => Ok(LinuxLayout::Ilp32),
            (2, 62) => Ok(LinuxLayout::Lp64),
            _ => Err(ExactReadRefusal::Unreadable),
        }
    }

    /// Bounded acquired-word validation. Only readable words enter the
    /// decoded prefix, and every read mapping and valid target is bracketed.
    pub(in crate::discovery::engine) fn read_acquired_table_bracketed(
        view: &ProcessView,
        layout: LinuxLayout,
        index_a: &MapIndex,
        budget: &mut CaptureWorkBudget,
        record: &DiscoveryRecord,
    ) -> std::result::Result<(ScannedTable, Vec<u8>, bool), ExactReadRefusal> {
        let address = record.table_ptr;
        let mem = view
            .with_filesystem(budget, |filesystem, _| Ok(filesystem.open_memory()))
            .map_err(|_| ExactReadRefusal::Unstable)?
            .map_err(|_| ExactReadRefusal::Unreadable)?;
        let width = layout.word_bytes();
        let mut span = BTreeMap::<u64, MapEntry>::new();
        if let Some(mapping) = index_a.containing(address) {
            span.insert(mapping.start, mapping.clone());
        }
        let mut operation_bytes = 0u64;
        let mut read_word =
            |at: u64, len: usize| -> std::result::Result<Option<[u8; 8]>, ExactReadRefusal> {
                if budget.check_deadline_now().is_some() {
                    return Err(ExactReadRefusal::Budget);
                }
                let Some(end) = at.checked_add(len as u64) else {
                    return Ok(None);
                };
                let mut cursor = at;
                while cursor < end {
                    let Some(mapping) = index_a.containing(cursor) else {
                        return Ok(None);
                    };
                    if mapping.permissions[0] != b'r' {
                        return Ok(None);
                    }
                    span.insert(mapping.start, mapping.clone());
                    cursor = end.min(mapping.end);
                }
                if budget.allowed_io(operation_bytes, len) < len {
                    return Err(ExactReadRefusal::Budget);
                }
                let mut bytes = [0u8; 8];
                match mem.read_at(&mut bytes[..len], at) {
                    Ok(read) => {
                        budget.record_io(read);
                        operation_bytes = operation_bytes.saturating_add(read as u64);
                        Ok((read == len).then_some(bytes))
                    }
                    Err(_) => Ok(None),
                }
            };
        // Only CK_VERSION's two bytes are metadata. Padding is never an
        // acceptance condition or an excuse to read more function positions.
        let header = read_word(address, 2)?;
        let version = header
            .map(|bytes| (bytes[0], bytes[1]))
            .or_else(|| record_prefix_version(record))
            .unwrap_or((0, 0));
        let hinted =
            p11scope_ebpf_common::discovery_table_slots(record.kind, version.0, version.1) as usize;
        let limit = if record.kind == DISCOVERY_KIND_FUNCTION_LIST_RETURN {
            OLD_FIELDS
        } else {
            hinted
                .max(usize::from(record.completed_prefix))
                .min(MOST_FIELDS)
        };
        let mut words = Vec::with_capacity(limit);
        for ordinal in 0..limit {
            let at = address
                .checked_add(((ordinal + 1) * width) as u64)
                .ok_or(ExactReadRefusal::Undecodable)?;
            let Some(bytes) = read_word(at, width)? else {
                break;
            };
            words.push(u64::from_le_bytes(bytes));
        }
        // The normalized header is metadata storage, not fabricated pointer
        // input: every appended function word was actually read above.
        let mut bytes = vec![0u8; width];
        bytes[0] = version.0;
        bytes[1] = version.1;
        for word in &words {
            bytes.extend_from_slice(&word.to_le_bytes()[..width]);
        }
        let table = decode_observed_words(
            version,
            &words,
            limit,
            address,
            index_a,
            budget,
            Some(view.id()),
        )
        .map_err(|_| ExactReadRefusal::Budget)?
        .ok_or(ExactReadRefusal::Undecodable)?;
        for target in
            decoded_table_addresses(&bytes, layout, &table).ok_or(ExactReadRefusal::Undecodable)?
        {
            let mapping = index_a
                .containing(target)
                .ok_or(ExactReadRefusal::Unstable)?;
            span.insert(mapping.start, mapping.clone());
        }
        let maps_b = Self::read_maps(view, budget).map_err(|_| ExactReadRefusal::Unstable)?;
        let index_b =
            index_maps_or_refuse(&maps_b, budget).map_err(|_| ExactReadRefusal::Unstable)?;
        if !view.still_the_same()
            || !span
                .values()
                .all(|mapping| index_b.containing(mapping.start) == Some(mapping))
        {
            return Err(ExactReadRefusal::Unstable);
        }
        Ok((table, bytes, header.is_some()))
    }

    /// Raw exact-address validation brackets the complete decoded extent and
    /// targets with maps A/B and the process generation. `allow_span` permits
    /// a contiguous readable run across a file-tail/anonymous-BSS split.
    pub(in crate::discovery::engine) fn read_exact_table_bracketed(
        view: &ProcessView,
        address: u64,
        layout: LinuxLayout,
        index_a: &MapIndex,
        budget: &mut CaptureWorkBudget,
        allow_span: bool,
    ) -> std::result::Result<(MapEntry, ScannedTable, Vec<u8>), ExactReadRefusal> {
        let mapping_a = index_a
            .containing(address)
            .cloned()
            .ok_or(ExactReadRefusal::Unreadable)?;
        if mapping_a.permissions[0] != b'r' {
            return Err(ExactReadRefusal::Unreadable);
        }
        let mem = view
            .with_filesystem(budget, |filesystem, _| Ok(filesystem.open_memory()))
            .map_err(|_| ExactReadRefusal::Unreadable)?
            .map_err(|_| ExactReadRefusal::Unreadable)?;
        let width = layout.word_bytes();
        let mut bytes = vec![0; width];
        let mut operation_bytes = 0u64;
        let mut read_exact =
            |bytes: &mut [u8], base: u64| -> std::result::Result<(), ExactReadRefusal> {
                let mut done = 0usize;
                while done < bytes.len() {
                    if budget.check_deadline_now().is_some() {
                        return Err(ExactReadRefusal::Budget);
                    }
                    let allowed = budget.allowed_io(operation_bytes, bytes.len() - done);
                    if allowed == 0 {
                        return Err(ExactReadRefusal::Budget);
                    }
                    let at = base
                        .checked_add(done as u64)
                        .ok_or(ExactReadRefusal::Unstable)?;
                    let read = mem
                        .read_at(&mut bytes[done..done + allowed], at)
                        .map_err(|_| ExactReadRefusal::Unstable)?;
                    if read == 0 {
                        return Err(ExactReadRefusal::Unstable);
                    }
                    budget.record_io(read);
                    operation_bytes = operation_bytes.saturating_add(read as u64);
                    done += read;
                }
                Ok(())
            };
        read_exact(&mut bytes, address)?;
        let table_bytes = whole_table_bytes(&bytes, layout).ok_or(ExactReadRefusal::Undecodable)?;
        // Prefer the complete declared extent when maps A proves it
        // readable under this reader's span policy. Otherwise a plausible
        // 3.x table may expose its complete legacy prefix alone. This is
        // an acquisition choice, never recovery from a failed read or a
        // budget/stability refusal. Every mapping actually read remains
        // in the maps-B bracket, including a fully read unusable tail.
        let readable_span = |len: usize| -> Option<Vec<MapEntry>> {
            let table_end = address.checked_add(len as u64)?;
            let mut span = vec![mapping_a.clone()];
            if table_end > mapping_a.end {
                if !allow_span {
                    return None;
                }
                let mut cursor = mapping_a.end;
                while cursor < table_end {
                    let next = index_a.containing(cursor)?.clone();
                    if next.start != cursor || next.permissions[0] != b'r' {
                        return None;
                    }
                    cursor = next.end;
                    span.push(next);
                    if span.len() > index_a.entries().len() {
                        return None;
                    }
                }
            }
            Some(span)
        };
        let (table_bytes, span) = if let Some(span) = readable_span(table_bytes) {
            (table_bytes, span)
        } else {
            let prefix_bytes =
                old_part_bytes(&bytes, layout).ok_or(ExactReadRefusal::Undecodable)?;
            let span = readable_span(prefix_bytes).ok_or(ExactReadRefusal::Undecodable)?;
            (prefix_bytes, span)
        };
        bytes.resize(table_bytes, 0);
        if table_bytes > width {
            read_exact(
                &mut bytes[width..],
                address
                    .checked_add(width as u64)
                    .ok_or(ExactReadRefusal::Unstable)?,
            )?;
        }
        // Decode before bracketing: the decoded slot count — not the
        // declared version — bounds the stability bracket, so a
        // mislabelled table's tail words never join it.
        let table =
            match decode_exact_table(&bytes, address, layout, index_a, budget, Some(view.id())) {
                Err(()) => return Err(ExactReadRefusal::Budget),
                Ok(None) => return Err(ExactReadRefusal::Undecodable),
                Ok(Some(table)) => table,
            };
        let raw_addresses = table_addresses(&bytes, layout, table.decoded_slot_count())
            .ok_or(ExactReadRefusal::Undecodable)?;
        let mut addresses = Vec::with_capacity(raw_addresses.len() + 1);
        addresses.push(address);
        addresses.extend(raw_addresses);
        let mappings_a: Vec<_> = addresses
            .iter()
            .map(|address| {
                index_a
                    .containing(*address)
                    .cloned()
                    .ok_or(ExactReadRefusal::Undecodable)
            })
            .collect::<std::result::Result<Vec<_>, _>>()?;
        let maps_b = Self::read_maps(view, budget).map_err(|_| ExactReadRefusal::Unstable)?;
        let index_b =
            index_maps_or_refuse(&maps_b, budget).map_err(|_| ExactReadRefusal::Unstable)?;
        if !mappings_a
            .iter()
            .zip(&addresses)
            .all(|(mapping, address)| index_b.containing(*address) == Some(mapping))
            || !span
                .iter()
                .all(|mapping| index_b.containing(mapping.start) == Some(mapping))
            || !view.still_the_same()
        {
            return Err(ExactReadRefusal::Unstable);
        }
        Ok((mapping_a, table, bytes))
    }

    pub(in crate::discovery::engine) fn attach_export_work(
        &mut self,
        view: ProcessViewId,
        work: &[DynamicExportWork],
        pass: ExportPass,
        session: &mut dyn EngineSession,
        additions_allowed: &mut bool,
    ) -> (bool, bool, bool, bool) {
        let Some(pid) = self.view_table.view(view).map(ProcessView::pid) else {
            lose_unperformed_dynamic_work(&mut self.timings, work);
            return (true, false, false, false);
        };
        let mut retire = false;
        let mut complete = true;
        let mut skipped = false;
        let mut skipped_hooks = BTreeSet::new();
        let mut attached = false;
        for work in work {
            if work.already_attached {
                continue;
            }
            // Before the hook: whatever it sees was counted then.
            let place = plan::AttachKey {
                object: work.object,
                file_offset: work.file_offset,
            };
            self.selection.note_counter(place, session);
            if !*additions_allowed {
                complete = false;
                skipped = true;
                skipped_hooks.insert(BlockedHookIdentity::of(
                    self.publish.pinned(),
                    work.object,
                    work.file_offset,
                ));
                if let Some(module) = &work.module {
                    self.timings.lose(module);
                }
                continue;
            }
            let detach_failures = session.detach_failures().len();
            let attach_dynamic_export_start = crate::attach::monotonic_ns();
            let attach = generation_checked_mutation(
                || {
                    self.view_table
                        .view(view)
                        .is_some_and(ProcessView::still_the_same)
                },
                || {
                    session.attach_dynamic_export(
                        work.context,
                        pid,
                        (work.object, work.file_offset),
                        work.cookie,
                        work.abi,
                        self.publish.pinned(),
                    )
                },
            );
            self.stage_timings.span(
                crate::timing::StageKind::Attach,
                "attach_dynamic_export",
                attach_dynamic_export_start,
                crate::attach::monotonic_ns(),
            );
            match attach {
                GenerationMutation::Committed(Ok((added, completed))) => {
                    attached |= added;
                    Self::note_dynamic_export_attached(work);
                    if let Some(mut binding) = work.selection_binding {
                        binding.attached = true;
                        self.selection
                            .selection_bindings
                            .insert(binding.id, binding);
                    }
                    if added && let Some(module) = &work.module {
                        self.complete_causal_timing(
                            &[module.clone()].into_iter().collect(),
                            completed,
                        );
                    }
                }
                GenerationMutation::Committed(Err(_)) => {
                    complete = false;
                    if let Some(module) = &work.module {
                        self.timings.lose(module);
                    }
                    if session.detach_failures().len() > detach_failures {
                        *additions_allowed = false;
                    }
                    self.mark_partial(
                        "live export hook",
                        "a fixed-purpose dynamic export attachment failed",
                    );
                }
                GenerationMutation::PostcheckFailed(Ok((added, _))) => {
                    attached |= added;
                    Self::note_dynamic_export_attached(work);
                    if let Some(mut binding) = work.selection_binding {
                        binding.attached = true;
                        self.selection
                            .selection_bindings
                            .insert(binding.id, binding);
                    }
                    complete = false;
                    if let Some(module) = &work.module {
                        self.timings.lose(module);
                    }
                    *additions_allowed = false;
                    retire = true;
                    self.mark_export_generation_change(view);
                }
                GenerationMutation::PrecheckFailed
                | GenerationMutation::PostcheckFailed(Err(_)) => {
                    complete = false;
                    if let Some(module) = &work.module {
                        self.timings.lose(module);
                    }
                    *additions_allowed = false;
                    retire = true;
                    self.mark_export_generation_change(view);
                }
            }
        }
        self.attach_debt.note_export_pass(view, pass, skipped_hooks);
        self.settle_attach_debt(session, Some((view, work)));
        (retire, complete, skipped, attached)
    }
}
