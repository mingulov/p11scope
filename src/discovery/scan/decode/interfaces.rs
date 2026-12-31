//! SPDX-License-Identifier: GPL-3.0-or-later
//! SPDX-FileCopyrightText: 2026 Denis Mingulov
//! split-from: src/discovery/scan/decode.rs
//!
//! Interface triple admission and scanning.

use super::*;
use p11scope_file_functions::{
    INTERFACE_NAME_BYTES, Looked, STANDARD_INTERFACE_NAME, sweep_interfaces,
};

/// The class of an interface's name, the name for reports, and its bytes. `None`
/// for an interface without a name, `Some(None)` for one that cannot be read.
pub(in crate::discovery::scan) fn interface_name(
    name: Option<Option<Vec<u8>>>,
) -> (&'static str, Option<String>, Option<Vec<u8>>) {
    let raw = match name {
        None => return ("null", None, None),
        Some(None) => return ("unreadable", None, None),
        Some(Some(raw)) => raw,
    };
    let class = if raw == STANDARD_INTERFACE_NAME {
        "exact_standard"
    } else {
        "other"
    };
    let lossy = String::from_utf8_lossy(&raw).into_owned();
    (class, Some(lossy), Some(raw))
}

/// One interface triple's admission: name read plus identity and
/// cardinality checks plus the row build. Shared by the sweep (triples
/// found in its snapshot) and the carried-triple link step (hints a
/// previous pass recorded against a partial table set): both admit
/// through this one rule. Returns the row (if admitted), exhaustion
/// reasons to surface, and the refused / I/O-exhausted signals.
#[allow(clippy::too_many_arguments)]
pub(in crate::discovery::scan) fn admit_interface_triple(
    name_ptr: u64,
    table: usize,
    flags: u64,
    tables: &[ScannedTable],
    maps: &MapIndex<'_>,
    key: ObjectKey,
    mem: &impl ScanMemory,
    budget: &mut CaptureWorkBudget,
    operation_bytes: &mut u64,
    runtime_view: Option<ProcessViewId>,
) -> (Option<ScannedInterface>, Vec<String>, bool, bool) {
    let mut skipped = Vec::new();
    // Privacy boundary: a triple is accepted on `table_ptr` alone, so the name
    // pointer of a look-alike structure could aim anywhere. Only this object's
    // own readable pages — where a provider keeps its interface names — are
    // ever dereferenced; anything else is recorded without being read.
    let mapping_end = maps
        .containing(name_ptr)
        .filter(|entry| {
            entry.permissions[0] == b'r'
                && ObjectKey {
                    device: entry.device,
                    inode: entry.inode,
                } == key
                && entry
                    .raw_path
                    .as_deref()
                    .is_some_and(|path| path.starts_with(b"/"))
        })
        .map(|entry| entry.end);
    let mut io_exhausted = false;
    let name = match (name_ptr, mapping_end) {
        (0, _) => None,
        (_, None) => Some(None),
        (_, Some(end)) => Some(
            read_name(mem, name_ptr, end, budget, operation_bytes).unwrap_or_else(|()| {
                io_exhausted = true;
                None
            }),
        ),
    };
    let (name_class, name_lossy, name_private) = interface_name(name);
    // Repeat recognition under the cap: the name read above already
    // charged attempted I/O whether or not this triple is new, and
    // only a new distinct interface consumes a lifetime record. A
    // refused triple is skipped — not fatal — so later repeats still
    // decode; the refusal counter keeps the scan incomplete.
    let identity = observed_interface_identity(
        &tables[table],
        name_class,
        &name_private,
        flags,
        maps,
        runtime_view,
        budget,
    );
    let repeat = identity
        .as_ref()
        .is_some_and(|id| budget.interface_already_admitted(id));
    if !budget.admit_decoded_interface() {
        if let Some(reason) = budget.interface_exhaustion_reason() {
            skipped.push(reason);
        }
        return (None, skipped, true, io_exhausted);
    }
    if !repeat {
        if !budget.admit_interface() {
            if let Some(reason) = budget.interface_exhaustion_reason() {
                skipped.push(reason);
            }
            return (None, skipped, true, io_exhausted);
        }
        if let Some(id) = identity
            && !budget.note_interface_admitted(id)
        {
            if let Some(reason) = budget.interface_exhaustion_reason() {
                skipped.push(reason);
            }
            return (None, skipped, true, io_exhausted);
        }
    }
    (
        Some(ScannedInterface {
            index: 0,
            name_class,
            name_lossy,
            name_private,
            flags,
            table: Some(table),
        }),
        skipped,
        false,
        io_exhausted,
    )
}

#[allow(clippy::too_many_arguments)]
pub(in crate::discovery::scan) fn scan_interfaces_with_clock<F: FnMut() -> Option<u64>>(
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
    mut now: F,
) -> (Vec<ScannedInterface>, Vec<String>) {
    let mut found = Vec::new();
    let mut skipped = Vec::new();
    let by_address: HashMap<u64, usize> =
        tables
            .iter()
            .enumerate()
            .fold(HashMap::new(), |mut by_address, (index, table)| {
                by_address.entry(table.address).or_insert(index);
                by_address
            });
    // Resumed sweep: start where the earlier pass stopped (call entry
    // consumes the resume).
    let from = usize::try_from(budget.take_iface_resume())
        .unwrap_or(usize::MAX)
        .saturating_mul(layout.word_bytes());
    debug_assert!(from <= snapshot.len());
    let mut source = MappedTables::new(layout, maps, budget, &mut now);
    let swept = sweep_interfaces(
        layout,
        snapshot,
        base_address,
        from.min(snapshot.len()),
        &mut source,
        |source, interface| {
            let budget = &mut *source.budget;
            // The address of a table is the anchor: without it three words are
            // just data. Requiring a decoded table also keeps the byte budget
            // — only the provider's own mappings are ever read. An interface
            // whose table is still unknown is recorded as an unlinked hint: a
            // later pass reads it again once the table set is final.
            let Some(table) = by_address.get(&interface.table).copied() else {
                let target_mapped = maps.containing(interface.table).is_some();
                budget.note_unlinked_triple(interface.at, target_mapped);
                return Looked::Done;
            };
            let (admitted, reasons, refused, io_exhausted) = admit_interface_triple(
                interface.name,
                table,
                interface.flags,
                tables,
                maps,
                key,
                mem,
                budget,
                operation_bytes,
                runtime_view,
            );
            skipped.extend(reasons);
            found.extend(admitted);
            // A refused interface holds the frontier for a retry with fresh
            // admission: a resumed pass stops at it, a single one goes on to
            // later ones, whose repeats decode free.
            if refused && budget.resume_armed() {
                return Looked::Stop;
            }
            if io_exhausted {
                let reason = budget.take_scan_stop_reason().unwrap_or(IO_CEILING_REASON);
                skipped.push(reason.into());
                return Looked::Stop;
            }
            if refused {
                Looked::Refused
            } else {
                Looked::Done
            }
        },
    );
    if swept.stopped.is_some()
        && let Some(reason) = budget.take_scan_stop_reason()
    {
        skipped.push(reason.into());
    }
    budget.note_iface_swept(swept.words, swept.finished);
    (found, skipped)
}

/// A NUL-terminated name of at most `INTERFACE_NAME_BYTES` bytes, or `None` when the
/// target memory could not be read or the name reaches the mapping end or cap.
pub(in crate::discovery::scan) fn read_name(
    mem: &impl ScanMemory,
    address: u64,
    mapping_end: u64,
    budget: &mut CaptureWorkBudget,
    operation_bytes: &mut u64,
) -> Result<Option<Vec<u8>>, ()> {
    let Some(mapping_bytes) = mapping_end.checked_sub(address) else {
        return Ok(None);
    };
    let limit = mapping_bytes.min(INTERFACE_NAME_BYTES as u64) as usize;
    let mut raw: Vec<u8> = Vec::with_capacity(limit);
    while raw.len() < limit {
        if budget.check_deadline_now().is_some() {
            return Err(());
        }
        let mut chunk = [0u8; 32];
        let want = chunk.len().min(limit - raw.len());
        let Some(at) = address.checked_add(raw.len() as u64) else {
            return Ok(None);
        };
        let allowed = budget.allowed_io(*operation_bytes, want);
        if allowed == 0 {
            return Err(());
        }
        let read = match mem.read_memory_at(&mut chunk[..allowed], at) {
            Ok(0) | Err(_) => return Ok(None),
            Ok(read) => read,
        };
        budget.record_io(read);
        *operation_bytes = (*operation_bytes).saturating_add(read as u64);
        if let Some(nul) = chunk[..read].iter().position(|byte| *byte == 0) {
            raw.extend_from_slice(&chunk[..nul]);
            return Ok(Some(raw));
        }
        raw.extend_from_slice(&chunk[..read]);
    }
    Ok(None)
}

/// Whether two decoded interfaces are the same triple, ignoring the
/// per-pass row index (the shared re-index loop assigns final indices
/// after cached and new interfaces merge): a resumed frontier word is
/// re-examined, so resume dedup keeps each interface once.
pub(in crate::discovery::scan) fn same_interface(
    a: &ScannedInterface,
    b: &ScannedInterface,
) -> bool {
    a.name_class == b.name_class
        && a.name_lossy == b.name_lossy
        && a.name_private == b.name_private
        && a.flags == b.flags
        && a.table == b.table
}

/// All provider mappings establish inventory authority. They also cover every
/// searched data snapshot (even empty ones), complete interface descriptors, and
/// same-object name reads, including their bounded read-ahead. Function targets
/// can belong to other objects and must be retained separately, from decoded bytes.
#[derive(Default)]
pub(in crate::discovery::scan) struct ScanDependencies<'a> {
    pub(in crate::discovery::scan) inventory: Vec<&'a MapEntry>,
    pub(in crate::discovery::scan) targets: BTreeMap<u64, &'a MapEntry>,
    pub(in crate::discovery::scan) invalid_span: bool,
    /// A target charge was refused: the span was not checked, so it is
    /// neither valid nor proven invalid. Holds the refusal's stop reason.
    pub(in crate::discovery::scan) refused: Option<&'static str>,
}

impl<'a> ScanDependencies<'a> {
    pub(in crate::discovery::scan) fn retain_tables(
        &mut self,
        tables: &[ScannedTable],
        snapshot: &[u8],
        base: u64,
        layout: LinuxLayout,
        maps: &MapIndex<'a>,
        budget: &mut CaptureWorkBudget,
    ) {
        for table in tables {
            let dependency = (|| {
                let offset = usize::try_from(table.address.checked_sub(base)?).ok()?;
                let bytes = snapshot.get(offset..)?;
                // The decoded slot count, never the declared version: a
                // mislabelled table's tail words are not slots.
                let slots = table.decoded_slot_count();
                let len = table_bytes(layout, slots).ok()?;
                let bytes = bytes.get(..len)?;
                let end = table.address.checked_add(len as u64)?;
                let mapping = maps.containing(table.address)?;
                if mapping.permissions[0] != b'r' || end > mapping.end {
                    return None;
                }
                let addresses = decoded_table_addresses(bytes, layout, table)?;
                for address in addresses {
                    if let Err(reason) = budget.spend(1) {
                        self.refused.get_or_insert(reason);
                        return Some(());
                    }
                    let target = maps.containing(address)?;
                    self.targets.insert(target.start, target);
                }
                Some(())
            })();
            if dependency.is_none() {
                self.invalid_span = true;
            }
        }
    }

    pub(in crate::discovery::scan) fn validate(
        &self,
        module: &ScannedModule,
        maps_b: &MapIndex<'_>,
        groups_b: &BTreeMap<ObjectKey, Vec<&MapEntry>>,
        budget: &mut CaptureWorkBudget,
    ) -> Result<bool, &'static str> {
        if let Some(reason) = self.refused {
            return Err(reason);
        }
        if self.invalid_span {
            return Ok(false);
        }
        for entry in self
            .inventory
            .iter()
            .copied()
            .chain(self.targets.values().copied())
        {
            // Account for both the lookup and full mapping/path comparison.
            budget.spend(1 + entry.raw_path.as_ref().map_or(0, |path| path.len() as u64))?;
            if maps_b.containing(entry.start) != Some(entry) {
                return Ok(false);
            }
        }
        // Absence of a decoded table is evidence only for the entire searched
        // provider data set; additions in B must not escape a vacuous table loop.
        if module.tables.is_empty() {
            let data = |entry: &&MapEntry| entry.permissions[0] == b'r';
            let before = self.inventory.iter().copied().filter(data);
            #[expect(
                clippy::disallowed_fields,
                reason = "one program: its own mappings are compared"
            )]
            let after = groups_b
                .get(&module.key)
                .into_iter()
                .flatten()
                .copied()
                .filter(data);
            let mut before = before;
            let mut after = after;
            loop {
                budget.spend(1)?;
                match (before.next(), after.next()) {
                    (None, None) => break,
                    (Some(a), Some(b)) if a == b => {}
                    _ => return Ok(false),
                }
            }
        }
        Ok(true)
    }
}
