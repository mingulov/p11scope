//! SPDX-License-Identifier: GPL-3.0-or-later
//! SPDX-FileCopyrightText: 2026 Denis Mingulov <denis@mingulov.com>
//! split-from: src/discovery/identity/conservative_copy/scanned_rebind.rs

use super::*;

pub(in crate::discovery::identity::conservative_copy) static NEXT_SCANNED_INPUT: AtomicU64 =
    AtomicU64::new(0);
pub(in crate::discovery::identity::conservative_copy) const MODULE_MISSING: &str =
    "module has no comparable pinned identity; it was not attached";
pub(in crate::discovery::identity::conservative_copy) const MODULE_ABI: &str =
    "module decoder ABI disagrees with its retained pinned identity; its tables were not attached";
pub(in crate::discovery::identity::conservative_copy) const ENTRY_MISSING: &str =
    " could not be reconciled to a comparable pinned object; entry was not attached";
pub(in crate::discovery::identity::conservative_copy) const ENTRY_ABI: &str =
    " has a different target ABI from its provider; entry was not attached";

/// Original owned rows plus actual payment, not proof of valid backing,
/// admission or pin identity. Only positive-work preflight may take it.
pub(crate) struct RetainedScannedInputs {
    pub(in crate::discovery::identity::conservative_copy) rows: Vec<ScannedModule>,
    pub(in crate::discovery::identity::conservative_copy) identity: PinCopyCacheId,
    pub(in crate::discovery::identity::conservative_copy) storage: ResourceLease,
}

pub(crate) struct ScannedInputRefusal {
    pub(in crate::discovery::identity::conservative_copy) rows: Vec<ScannedModule>,
    pub(in crate::discovery::identity::conservative_copy) storage: ResourceLease,
}

impl std::fmt::Debug for ScannedInputRefusal {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("ScannedInputRefusal")
            .field("rows", &self.rows.len())
            .finish_non_exhaustive()
    }
}

impl ScannedInputRefusal {
    pub(crate) fn into_originals(self) -> (Vec<ScannedModule>, ResourceLease) {
        (self.rows, self.storage)
    }
}

impl RetainedScannedInputs {
    pub(crate) fn from_reserved_originals(
        rows: Vec<ScannedModule>,
        storage: ResourceLease,
    ) -> Result<Self, ScannedInputRefusal> {
        match mint_pin_copy_cache_id(&NEXT_SCANNED_INPUT) {
            Some(identity) => Ok(Self {
                rows,
                identity,
                storage,
            }),
            None => Err(ScannedInputRefusal { rows, storage }),
        }
    }

    pub(crate) fn into_originals(self) -> (Vec<ScannedModule>, ResourceLease) {
        (self.rows, self.storage)
    }

    #[cfg(test)]
    pub(crate) fn originals_for_test(&self) -> &[ScannedModule] {
        &self.rows
    }
    #[cfg(test)]
    pub(crate) fn original_capacity_for_test(&self) -> usize {
        self.rows.capacity()
    }
}

#[derive(Clone, Copy, Default)]
pub(in crate::discovery::identity::conservative_copy) struct Growth {
    pub(in crate::discovery::identity::conservative_copy) tables: usize,
    pub(in crate::discovery::identity::conservative_copy) targets: usize,
    pub(in crate::discovery::identity::conservative_copy) pins: usize,
}

pub(in crate::discovery::identity::conservative_copy) fn charge_text(
    text: &String,
) -> Result<usize, GraphRefusal> {
    text.capacity()
        .checked_add(OWNED_ALLOCATION_PADDING)
        .ok_or(GraphRefusal::Overflow)
}

pub(in crate::discovery::identity::conservative_copy) fn charge_hint(
    hint: &std::path::Path,
) -> Result<usize, GraphRefusal> {
    use std::os::unix::ffi::OsStrExt as _;
    hint.as_os_str()
        .as_bytes()
        .len()
        .checked_add(OWNED_ALLOCATION_PADDING)
        .ok_or(GraphRefusal::Overflow)
}

pub(in crate::discovery::identity::conservative_copy) fn normalization_bound(
    path: &str,
) -> Result<usize, GraphRefusal> {
    text_bytes(path)?
        .checked_add(bytes_for::<usize>(path.len() / 2 + 1)?)
        .ok_or(GraphRefusal::Overflow)
}

/// A Linux path-component cursor. Neither lookup nor measurement calls
/// the allocating, whole-path ordinary normalization helper.
pub(in crate::discovery::identity::conservative_copy) struct Normalize {
    pub(in crate::discovery::identity::conservative_copy) path: String,
    pub(in crate::discovery::identity::conservative_copy) parents: Vec<usize>,
    pub(in crate::discovery::identity::conservative_copy) start: usize,
    pub(in crate::discovery::identity::conservative_copy) scan: usize,
    pub(in crate::discovery::identity::conservative_copy) copying: Option<(usize, usize)>,
}

impl Normalize {
    pub(in crate::discovery::identity::conservative_copy) fn new(original: &str) -> Option<Self> {
        if !original.starts_with('/') {
            return None;
        }
        let mut path = String::with_capacity(original.len());
        path.push('/');
        Some(Self {
            path,
            parents: Vec::with_capacity(original.len() / 2 + 1),
            start: 1,
            scan: 1,
            copying: None,
        })
    }

    pub(in crate::discovery::identity::conservative_copy) fn advance(
        &mut self,
        original: &str,
    ) -> bool {
        if let Some((start, end)) = self.copying {
            let mut next = start.saturating_add(TEXT_QUANTUM).min(end);
            while !original.is_char_boundary(next) {
                next -= 1;
            }
            self.path.push_str(&original[start..next]);
            if next == end {
                self.copying = None;
                self.start = end + 1;
                self.scan = end + 1;
            } else {
                self.copying = Some((next, end));
            }
            return false;
        }
        if self.start > original.len() {
            return true;
        }
        let stop = self.scan.saturating_add(TEXT_QUANTUM).min(original.len());
        let slash = original.as_bytes()[self.scan..stop]
            .iter()
            .position(|byte| *byte == b'/');
        let end = match slash {
            Some(offset) => self.scan + offset,
            None if stop < original.len() => {
                self.scan = stop;
                return false;
            }
            None => original.len(),
        };
        let component = &original[self.start..end];
        match component {
            "" | "." => {
                self.start = end + 1;
                self.scan = end + 1;
            }
            ".." => {
                if let Some(parent) = self.parents.pop() {
                    self.path.truncate(parent);
                }
                self.start = end + 1;
                self.scan = end + 1;
            }
            _ => {
                self.parents.push(self.path.len());
                if self.path.len() > 1 {
                    self.path.push('/');
                }
                self.copying = Some((self.start, end));
            }
        }
        false
    }

    pub(in crate::discovery::identity::conservative_copy) fn reclaim_one(&mut self) -> bool {
        if self.path.capacity() != 0 {
            drop(std::mem::take(&mut self.path));
            return false;
        }
        if self.parents.capacity() != 0 {
            drop(std::mem::take(&mut self.parents));
            return false;
        }
        true
    }
}

pub(in crate::discovery::identity::conservative_copy) struct SkipCopy {
    pub(in crate::discovery::identity::conservative_copy) skip: Skipped,
    pub(in crate::discovery::identity::conservative_copy) stage: u8,
    pub(in crate::discovery::identity::conservative_copy) prefix_done: usize,
    pub(in crate::discovery::identity::conservative_copy) suffix_done: usize,
}
impl SkipCopy {
    pub(in crate::discovery::identity::conservative_copy) fn new() -> Self {
        Self {
            skip: Skipped {
                subject: String::new(),
                reason: String::new(),
            },
            stage: 0,
            prefix_done: 0,
            suffix_done: 0,
        }
    }
    pub(in crate::discovery::identity::conservative_copy) fn advance(
        &mut self,
        subject: &str,
        prefix: &str,
        suffix: &str,
    ) -> bool {
        match self.stage {
            0 => {
                self.skip.subject = String::with_capacity(subject.len());
                self.stage = 1;
            }
            1 => {
                if copy_text(&mut self.skip.subject, subject) {
                    self.stage = 2;
                }
            }
            2 => {
                self.skip.reason = String::with_capacity(prefix.len() + suffix.len());
                self.stage = 3;
            }
            3 => {
                let mut end = self
                    .prefix_done
                    .saturating_add(TEXT_QUANTUM)
                    .min(prefix.len());
                while !prefix.is_char_boundary(end) {
                    end -= 1;
                }
                self.skip.reason.push_str(&prefix[self.prefix_done..end]);
                self.prefix_done = end;
                if end == prefix.len() {
                    self.stage = 4;
                }
            }
            4 => {
                let mut end = self
                    .suffix_done
                    .saturating_add(TEXT_QUANTUM)
                    .min(suffix.len());
                while !suffix.is_char_boundary(end) {
                    end -= 1;
                }
                self.skip.reason.push_str(&suffix[self.suffix_done..end]);
                self.suffix_done = end;
                if end == suffix.len() {
                    self.stage = 5;
                }
            }
            _ => return true,
        }
        false
    }
}

pub(in crate::discovery::identity::conservative_copy) fn reclaim_skip(skip: &mut Skipped) -> bool {
    if skip.subject.capacity() != 0 {
        drop(std::mem::take(&mut skip.subject));
        false
    } else if skip.reason.capacity() != 0 {
        drop(std::mem::take(&mut skip.reason));
        false
    } else {
        true
    }
}

pub(in crate::discovery::identity::conservative_copy) struct TableDrain {
    pub(in crate::discovery::identity::conservative_copy) table: ScannedTable,
    pub(in crate::discovery::identity::conservative_copy) stage: u8,
    pub(in crate::discovery::identity::conservative_copy) skip: Option<Skipped>,
}
impl TableDrain {
    pub(in crate::discovery::identity::conservative_copy) fn new(table: ScannedTable) -> Self {
        Self {
            table,
            stage: 0,
            skip: None,
        }
    }
    pub(in crate::discovery::identity::conservative_copy) fn advance(&mut self) -> bool {
        match self.stage {
            0 => {
                if let Some(entry) = self.table.entries.pop() {
                    drop(entry.object_path);
                } else {
                    drop(std::mem::take(&mut self.table.entries));
                    self.stage = 1;
                }
            }
            1 => {
                drop(std::mem::take(&mut self.table.null_entries));
                self.stage = 2;
            }
            2 => {
                if let Some(skip) = &mut self.skip {
                    if reclaim_skip(skip) {
                        self.skip = None;
                    }
                } else if let Some(skip) = self.table.unpinned.pop() {
                    self.skip = Some(skip);
                } else {
                    drop(std::mem::take(&mut self.table.unpinned));
                    self.stage = 3;
                }
            }
            _ => return true,
        }
        false
    }
}

pub(in crate::discovery::identity::conservative_copy) struct ModuleDrain {
    pub(in crate::discovery::identity::conservative_copy) module: ScannedModule,
    pub(in crate::discovery::identity::conservative_copy) stage: u8,
    pub(in crate::discovery::identity::conservative_copy) table: Option<TableDrain>,
    pub(in crate::discovery::identity::conservative_copy) interface: Option<ScannedInterface>,
}
impl ModuleDrain {
    pub(in crate::discovery::identity::conservative_copy) fn new(module: ScannedModule) -> Self {
        Self {
            module,
            stage: 0,
            table: None,
            interface: None,
        }
    }
    pub(in crate::discovery::identity::conservative_copy) fn advance(&mut self) -> bool {
        match self.stage {
            0 => {
                drop(std::mem::take(&mut self.module.path));
                self.stage = 1;
            }
            1 => {
                if self.module.exports.pop().is_none() {
                    drop(std::mem::take(&mut self.module.exports));
                    self.stage = 2;
                }
            }
            2 => {
                if let Some(table) = &mut self.table {
                    if table.advance() {
                        self.table = None;
                    }
                } else if let Some(table) = self.module.tables.pop() {
                    self.table = Some(TableDrain::new(table));
                } else {
                    drop(std::mem::take(&mut self.module.tables));
                    self.stage = 3;
                }
            }
            3 => {
                if let Some(interface) = &mut self.interface {
                    if interface.name_lossy.take().is_some() {
                        return false;
                    }
                    if interface.name_private.take().is_some() {
                        return false;
                    }
                    self.interface = None;
                } else if let Some(interface) = self.module.interfaces.pop() {
                    self.interface = Some(interface);
                } else {
                    drop(std::mem::take(&mut self.module.interfaces));
                    self.stage = 4;
                }
            }
            _ => return true,
        }
        false
    }
}

#[derive(Clone, Copy, PartialEq, Eq)]
pub(in crate::discovery::identity::conservative_copy) enum BindPhase {
    New,
    MeasureInput,
    MeasureViews,
    MeasurePin,
    MeasurePinExports,
    Admit,
    Reset,
    Grow,
    NextModule,
    ProviderStart,
    ProviderNormalize,
    ProviderResolve,
    ModuleSkip,
    DiscardModule,
    TableStart,
    MoveSkips,
    NextEntry,
    EntryNormalize,
    EntryResolve,
    EntrySkip,
    EntrySkipCopy,
    DropEntry,
    FinishTable,
    ClaimTables,
    ClaimModule,
    ClaimEntries,
    FinishModule,
    Ready,
    Installed,
    Reclaim,
    Reclaimed,
}

#[derive(Clone, Copy)]
pub(in crate::discovery::identity::conservative_copy) struct BindFence {
    pub(in crate::discovery::identity::conservative_copy) candidate: PinCopyCacheId,
    pub(in crate::discovery::identity::conservative_copy) input: PinCopyCacheId,
    pub(in crate::discovery::identity::conservative_copy) revision: u64,
    pub(in crate::discovery::identity::conservative_copy) version: u64,
    pub(in crate::discovery::identity::conservative_copy) changed: bool,
}

/// Stateful input measurer over scanned rows: one field group or
/// element per `step` credit. The rebind cursor drives it during
/// measurement; the Engine's RawCopy phase drives it directly. Call
/// `step` repeatedly for one module until it returns true, then move
/// to the next module.
pub(crate) struct ScannedInputMeasure {
    pub(in crate::discovery::identity::conservative_copy) bytes: usize,
    pub(in crate::discovery::identity::conservative_copy) extra: usize,
    pub(in crate::discovery::identity::conservative_copy) max_skips: usize,
    pub(in crate::discovery::identity::conservative_copy) growth: BTreeMap<ProcessViewId, Growth>,
    pub(in crate::discovery::identity::conservative_copy) table: usize,
    pub(in crate::discovery::identity::conservative_copy) item: usize,
    pub(in crate::discovery::identity::conservative_copy) stage: u8,
}

impl ScannedInputMeasure {
    /// Seeds the retained-input envelope for a row Vec of `rows`
    /// capacity: the wrapper plus the exact backing array charge.
    pub(crate) fn new(rows: usize) -> Result<Self, GraphRefusal> {
        Ok(Self {
            bytes: std::mem::size_of::<RetainedScannedInputs>()
                .checked_add(bytes_for::<ScannedModule>(rows)?)
                .ok_or(GraphRefusal::Overflow)?,
            extra: 0,
            max_skips: 0,
            growth: BTreeMap::new(),
            table: 0,
            item: 0,
            stage: 0,
        })
    }

    pub(in crate::discovery::identity::conservative_copy) fn empty() -> Self {
        Self {
            bytes: 0,
            extra: 0,
            max_skips: 0,
            growth: BTreeMap::new(),
            table: 0,
            item: 0,
            stage: 0,
        }
    }

    /// Measures one field group or element of `source`; true when
    /// this module is fully measured.
    pub(crate) fn step(&mut self, source: &ScannedModule) -> Result<bool, GraphRefusal> {
        match self.stage {
            0 => {
                add(&mut self.bytes, charge_text(&source.path)?)?;
                if let Some(hint) = source.module_hint.as_ref() {
                    add(&mut self.bytes, charge_hint(hint)?)?;
                }
                add(
                    &mut self.bytes,
                    bytes_for::<String>(source.exports.capacity())?,
                )?;
                add(
                    &mut self.bytes,
                    bytes_for::<ScannedTable>(source.tables.capacity())?,
                )?;
                add(
                    &mut self.bytes,
                    bytes_for::<ScannedInterface>(source.interfaces.capacity())?,
                )?;
                add(&mut self.extra, normalization_bound(&source.path)?)?;
                add(
                    &mut self.extra,
                    bytes_for::<Vec<PinnedObjectId>>(source.tables.len())?,
                )?;
                // A learned module's skip names the finite
                // learned-tables row instead of its path; cover
                // the longer subject either way.
                add(
                    &mut self.extra,
                    text_bytes(&source.path)?.max(text_bytes(crate::render::LEARNED_SKIP_SUBJECT)?),
                )?;
                add(
                    &mut self.extra,
                    text_bytes(MODULE_ABI)?
                        .max(text_bytes(crate::render::LEARNED_TABLE_UNBOUND_REASON)?),
                )?;
                self.max_skips = self
                    .max_skips
                    .checked_add(1)
                    .ok_or(GraphRefusal::Overflow)?;
                let growth = self.growth.entry(source.view).or_default();
                growth.tables = growth
                    .tables
                    .checked_add(source.tables.len())
                    .ok_or(GraphRefusal::Overflow)?;
                growth.pins = growth.pins.checked_add(1).ok_or(GraphRefusal::Overflow)?;
                self.item = 0;
                self.stage = 1;
                Ok(false)
            }
            1 => {
                if let Some(text) = source.exports.get(self.item) {
                    add(&mut self.bytes, charge_text(text)?)?;
                    self.item += 1;
                    Ok(false)
                } else {
                    self.item = 0;
                    self.stage = 2;
                    Ok(false)
                }
            }
            2 => {
                if let Some(interface) = source.interfaces.get(self.item) {
                    if let Some(text) = &interface.name_lossy {
                        add(&mut self.bytes, charge_text(text)?)?;
                    }
                    if let Some(bytes) = &interface.name_private {
                        add(&mut self.bytes, bytes_for::<u8>(bytes.capacity())?)?;
                    }
                    self.item += 1;
                    Ok(false)
                } else {
                    self.table = 0;
                    self.stage = 3;
                    Ok(false)
                }
            }
            3 => {
                if let Some(table) = source.tables.get(self.table) {
                    add(
                        &mut self.bytes,
                        bytes_for::<ScannedEntry>(table.entries.capacity())?,
                    )?;
                    add(
                        &mut self.bytes,
                        bytes_for::<&'static str>(table.null_entries.capacity())?,
                    )?;
                    add(
                        &mut self.bytes,
                        bytes_for::<Skipped>(table.unpinned.capacity())?,
                    )?;
                    add(
                        &mut self.extra,
                        bytes_for::<ScannedEntry>(table.entries.len())?,
                    )?;
                    add(
                        &mut self.extra,
                        bytes_for::<PinnedObjectId>(table.entries.len())?,
                    )?;
                    let skips = table
                        .unpinned
                        .len()
                        .checked_add(table.entries.len())
                        .ok_or(GraphRefusal::Overflow)?;
                    add(&mut self.extra, bytes_for::<Skipped>(skips)?)?;
                    self.max_skips = self
                        .max_skips
                        .checked_add(table.entries.len())
                        .ok_or(GraphRefusal::Overflow)?;
                    let growth = self
                        .growth
                        .get_mut(&source.view)
                        .ok_or(GraphRefusal::Identity)?;
                    growth.targets = growth
                        .targets
                        .checked_add(table.entries.len())
                        .ok_or(GraphRefusal::Overflow)?;
                    growth.pins = growth
                        .pins
                        .checked_add(table.entries.len())
                        .ok_or(GraphRefusal::Overflow)?;
                    self.item = 0;
                    self.stage = 4;
                    Ok(false)
                } else {
                    self.table = 0;
                    self.item = 0;
                    self.stage = 0;
                    Ok(true)
                }
            }
            4 => {
                let table = source
                    .tables
                    .get(self.table)
                    .ok_or(GraphRefusal::Identity)?;
                if let Some(entry) = table.entries.get(self.item) {
                    add(&mut self.bytes, charge_text(&entry.object_path)?)?;
                    add(&mut self.extra, normalization_bound(&entry.object_path)?)?;
                    // A learned entry's lost copy names the finite
                    // learned-tables row instead of the per-entry
                    // detail; cover the longer text either way.
                    let subject = text_bytes(entry.name)?
                        .max(text_bytes(crate::render::LEARNED_SKIP_SUBJECT)?);
                    let reason = text_bytes(&entry.object_path)?
                        .checked_add(
                            ENTRY_MISSING
                                .len()
                                .max(ENTRY_ABI.len())
                                .max(UNVERIFIED_FORWARD_REFUSAL.len())
                                .max(UNVERIFIED_INTERFACE_FORWARD_REFUSAL.len())
                                .max(UNVERIFIED_INTERFACE_LIST_FORWARD_REFUSAL.len()),
                        )
                        .ok_or(GraphRefusal::Overflow)?
                        .max(text_bytes(crate::render::LEARNED_TABLE_UNBOUND_REASON)?);
                    let strings = subject.checked_add(reason).ok_or(GraphRefusal::Overflow)?;
                    add(
                        &mut self.extra,
                        strings.checked_mul(2).ok_or(GraphRefusal::Overflow)?,
                    )?;
                    self.item += 1;
                    Ok(false)
                } else {
                    self.item = 0;
                    self.stage = 5;
                    Ok(false)
                }
            }
            _ => {
                let table = source
                    .tables
                    .get(self.table)
                    .ok_or(GraphRefusal::Identity)?;
                if let Some(skip) = table.unpinned.get(self.item) {
                    add(&mut self.bytes, charge_text(&skip.subject)?)?;
                    add(&mut self.bytes, charge_text(&skip.reason)?)?;
                    self.item += 1;
                    Ok(false)
                } else {
                    self.table += 1;
                    self.stage = 3;
                    Ok(false)
                }
            }
        }
    }

    pub(crate) fn bytes(&self) -> usize {
        self.bytes
    }

    pub(in crate::discovery::identity::conservative_copy) fn extra(&self) -> usize {
        self.extra
    }

    pub(in crate::discovery::identity::conservative_copy) fn max_skips(&self) -> usize {
        self.max_skips
    }

    pub(in crate::discovery::identity::conservative_copy) fn take_growth(
        &mut self,
    ) -> BTreeMap<ProcessViewId, Growth> {
        std::mem::take(&mut self.growth)
    }
}
