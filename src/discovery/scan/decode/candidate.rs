//! SPDX-License-Identifier: GPL-3.0-or-later
//! SPDX-FileCopyrightText: 2026 Denis Mingulov
//! split-from: src/discovery/scan/decode.rs
//!
//! Function tables in the memory of a process: what an address leads to there,
//! what the reading may cost, and the record of a table. What counts as a
//! table is decided in `p11scope-file-functions`.

use super::*;
use p11scope_file_functions::{Field, FoundBy, Stopped, Table, TableSource, Work, table_at};

/// Why a table that was read from a file lacks a function.
pub(crate) const IN_ANOTHER_LIBRARY_REASON: &str = "a function of another library; the file does not tell \
                                         where it is";

/// The start of every such reason, with or without the library names.
const IN_ANOTHER_LIBRARY_PREFIX: &str = "a function of another library";

/// Whether the gap says the function is in another library.
pub(crate) fn is_another_library_reason(reason: &str) -> bool {
    reason.starts_with(IN_ANOTHER_LIBRARY_PREFIX)
}

/// Why a table entry that leads into another library is not hooked: the
/// names the file gives for where it may be, or that nothing tells.
fn another_library_reason(needed: &[String]) -> String {
    if needed.is_empty() {
        return IN_ANOTHER_LIBRARY_REASON.to_string();
    }
    format!(
        "a function of another library; the file needs {}",
        needed.join(", ")
    )
}
/// Why an observed table lacks a function.
const NOT_USABLE_REASON: &str =
    "observed function target is not a usable file-backed executable address";

/// `ctx` carries the caller's runtime view and mislabelled-tail bar.
#[derive(Debug, Clone, Copy)]
pub(in crate::discovery::scan) struct DecodeContext {
    /// Scopes the cardinality identity for tables without a stable file
    /// owner (heap/anonymous exact reads): `None` keeps the memory
    /// sweep's file-identity-only charging bit for bit.
    pub(in crate::discovery::scan) runtime_view: Option<ProcessViewId>,
    /// Applies the sweep's mislabelled-tail bar (at least two validated
    /// prefix entries); exact-address callers pass `false` for the
    /// provider-provenanced accept.
    pub(in crate::discovery::scan) strict_tail: bool,
}

/// The file and the place in it that an address leads to.
pub(in crate::discovery::scan) struct FilePlace {
    path: String,
    device: Device,
    inode: u64,
    file_offset: u64,
    /// The mapping names a file that can be opened by its path.
    by_path: bool,
}

impl FilePlace {
    /// A place in the scanned file itself. Whoever has read it knows its path.
    pub(in crate::discovery::scan) fn in_file(key: ObjectKey, file_offset: u64) -> Self {
        Self {
            path: String::new(),
            device: key.device,
            inode: key.inode,
            file_offset,
            by_path: true,
        }
    }
}

/// The function names that the scanned library gives itself, and which part of
/// it is no data of a program.
#[derive(Default)]
pub(in crate::discovery::scan) struct OwnFunctions<'a> {
    pub(in crate::discovery::scan) object: Option<ObjectKey>,
    /// Address to the numbers of the functions there.
    pub(in crate::discovery::scan) at: BTreeMap<u64, Vec<usize>>,
    /// Ranges of the file with its own headers.
    pub(in crate::discovery::scan) headers: &'a [(u64, u64)],
}

/// A file by its number and by the name that the mapping has.
type NamedFile = (Device, u64, Vec<u8>);

/// Tables read through the mappings of one process.
pub(in crate::discovery::scan) struct MappedTables<'a, 'm> {
    pub(in crate::discovery::scan) layout: LinuxLayout,
    pub(in crate::discovery::scan) maps: &'a MapIndex<'m>,
    pub(in crate::discovery::scan) budget: &'a mut CaptureWorkBudget,
    pub(in crate::discovery::scan) runtime_view: Option<ProcessViewId>,
    pub(in crate::discovery::scan) own: OwnFunctions<'a>,
    pub(in crate::discovery::scan) now: &'a mut dyn FnMut() -> Option<u64>,
    /// The table asked about last, and the replaced file it stands in.
    replaced_owner: Option<(u64, Option<NamedFile>)>,
}

impl<'a, 'm> MappedTables<'a, 'm> {
    pub(in crate::discovery::scan) fn new(
        layout: LinuxLayout,
        maps: &'a MapIndex<'m>,
        budget: &'a mut CaptureWorkBudget,
        now: &'a mut dyn FnMut() -> Option<u64>,
    ) -> Self {
        Self {
            layout,
            maps,
            budget,
            runtime_view: None,
            own: OwnFunctions::default(),
            now,
            replaced_owner: None,
        }
    }

    /// Whether `raw_path` is the replaced file that the table at `table` stands
    /// in. Such a library is scanned through its own mapping. Its functions are
    /// named as the library is, and the pin decides whether it is held.
    fn is_own_replaced_file(
        &mut self,
        table: u64,
        device: Device,
        inode: u64,
        raw_path: &[u8],
    ) -> bool {
        if self
            .replaced_owner
            .as_ref()
            .is_none_or(|(at, _)| *at != table)
        {
            let owner = match self.maps.resolve(table) {
                Resolved::File {
                    device,
                    inode,
                    raw_path,
                    ..
                } if inode != 0 && scopekit_procfs::maps::deleted_name(&raw_path).is_some() => {
                    Some((device, inode, raw_path))
                }
                _ => None,
            };
            self.replaced_owner = Some((table, owner));
        }
        let owner = self
            .replaced_owner
            .as_ref()
            .and_then(|(_, owner)| owner.as_ref());
        owner.is_some_and(|(owner, number, name)| {
            (*owner, *number) == (device, inode) && name.as_slice() == raw_path
        })
    }

    /// Pays for a table once. One without a stable file is told apart by the
    /// process, its address and its content, so an address that is used again
    /// for other functions counts again.
    fn admit(
        &mut self,
        file: Option<TableIdentity>,
        runtime: Option<RuntimeTableIdentity>,
        fields: usize,
    ) -> Result<(), Stopped> {
        let budget = &mut *self.budget;
        let repeat = file.is_some_and(|id| budget.table_already_admitted(&id))
            || runtime.is_some_and(|id| budget.runtime_table_already_admitted(&id));
        let admitted = budget.admit_decoded_table(fields)
            && (repeat
                || (budget.admit_table(fields)
                    && file.is_none_or(|id| budget.note_table_admitted(id))
                    && runtime.is_none_or(|id| budget.note_runtime_table_admitted(id))));
        if admitted {
            Ok(())
        } else {
            Err(Stopped::InTable)
        }
    }

    /// The file and the place in it where the table at `address` stands.
    fn owner_of(&self, address: u64) -> Option<(Device, u64, u64)> {
        match self.maps.resolve(address) {
            Resolved::File {
                device,
                inode,
                file_offset,
                ..
            } => Some((device, inode, file_offset)),
            _ => None,
        }
    }
}

impl Work for MappedTables<'_, '_> {
    fn spend(&mut self, words: u64) -> bool {
        self.budget.charge(words)
    }

    fn go_on(&mut self) -> bool {
        !self.budget.has_deadline() || self.budget.check_deadline((self.now)()).is_none()
    }
}

impl TableSource for MappedTables<'_, '_> {
    type Place = FilePlace;
    type Kept = ScannedTable;

    fn field(&mut self, table: u64, _: usize, value: u64) -> Field<FilePlace> {
        if value == 0 {
            return Field::Empty;
        }
        let Resolved::File {
            permissions,
            path,
            raw_path,
            device,
            inode,
            file_offset,
        } = self.maps.resolve(value)
        else {
            // Memory without a file that can be run may hold functions that
            // no hook reaches (JIT code, trampolines).
            let mapping = self.maps.containing(value);
            return match mapping {
                Some(mapping) if mapping.permissions[2] == b'x' => Field::NotKnown,
                _ => Field::NotCode,
            };
        };
        if permissions[2] != b'x' {
            return Field::NotCode;
        }
        let (path, by_path) = match path {
            MappedPath::Usable(path) => (path.display().to_string(), inode != 0),
            MappedPath::Unusable { .. }
                if self.is_own_replaced_file(table, device, inode, &raw_path) =>
            {
                (String::from_utf8_lossy(&raw_path).into_owned(), false)
            }
            MappedPath::Unusable { .. } => return Field::NotKnown,
        };
        Field::Here(FilePlace {
            path,
            device,
            inode,
            file_offset,
            by_path,
        })
    }

    fn own_names(&self, _: u64, value: u64) -> Vec<usize> {
        self.own.at.get(&value).cloned().unwrap_or_default()
    }

    fn can_be_table(&self, at: u64) -> bool {
        // A plausible version inside the library's own ELF headers is none. A
        // GNU property word followed by padding and init/fini pointers looks
        // like a table.
        if self.own.headers.is_empty() {
            return true;
        }
        let width = self.layout.word_bytes();
        !self.owner_of(at).is_some_and(|(device, inode, offset)| {
            Some(ObjectKey { device, inode }) == self.own.object
                && raw_anchor_overlaps_metadata(self.own.headers, offset, width)
        })
    }

    /// The addresses of a process are far above every version.
    fn is_address(&self, _: u64) -> bool {
        false
    }

    fn keep(&mut self, at: u64, table: Table<FilePlace>) -> Result<ScannedTable, Stopped> {
        let owner = self.owner_of(at);
        let version_word = version_word(table.version);
        let usable = table.fields.len();
        let identity =
            owner
                .filter(|(_, inode, _)| *inode != 0)
                .map(|(device, inode, file_offset)| TableIdentity {
                    device,
                    inode,
                    file_offset,
                    version_word,
                    usable,
                });
        let view = self.runtime_view.filter(|_| identity.is_none());
        let runtime = view.map(|view| {
            let slots: Vec<_> = (table.fields.iter())
                .map(|field| match field {
                    Field::Here(it) => Some((it.device, it.inode, it.file_offset)),
                    _ => None,
                })
                .collect();
            RuntimeTableIdentity {
                view,
                address: at,
                version_word,
                usable,
                content: runtime_content_hash(version_word, usable, &slots),
            }
        });
        self.admit(identity, runtime, usable)?;
        let file_offset = if table.by_names_only {
            identity.map(|identity| identity.file_offset)
        } else {
            owner.map(|(_, _, file_offset)| file_offset)
        };
        Ok(scanned_table(at, file_offset, table))
    }
}

fn version_word(version: (u8, u8)) -> u64 {
    u64::from(u16::from_le_bytes([version.0, version.1]))
}

/// The record of a table. The names are those of the places in the table. To
/// show them as the library's own needs a proof, which is asked for where the
/// plan is made.
pub(in crate::discovery::scan) fn scanned_table(
    address: u64,
    file_offset: Option<u64>,
    table: Table<FilePlace>,
) -> ScannedTable {
    let mut entries = Vec::with_capacity(table.fields.len());
    let mut null_entries = Vec::new();
    let mut unpinned = Vec::new();
    let names = p11scope_file_functions::function_names();
    for (field, &name) in table.fields.into_iter().zip(names) {
        let reason = match field {
            Field::Empty => {
                null_entries.push(name);
                continue;
            }
            // Only names or the caller vouch for such a table, so each place
            // must be one that a hook surely reaches.
            Field::Here(place) if place.by_path || !table.by_names_only => {
                entries.push(ScannedEntry {
                    name,
                    object: ObjectKey {
                        device: place.device,
                        inode: place.inode,
                    },
                    object_path: place.path,
                    file_offset: place.file_offset,
                });
                continue;
            }
            Field::InAnotherLibrary(needed) => another_library_reason(&needed),
            Field::Here(_) | Field::NotCode | Field::NotKnown => NOT_USABLE_REASON.to_string(),
        };
        unpinned.push(Skipped {
            subject: name.to_string(),
            reason,
        });
    }
    ScannedTable {
        version: table.version,
        walk: if table.complete {
            "full"
        } else {
            "known_prefix"
        },
        entries,
        null_entries,
        unpinned,
        address,
        file_offset,
        // Publication evidence (interface linkage, a live return, manifest
        // agreement) is attached by the caller that owns it.
        live_return: false,
        manifest_supported: false,
        extension_impossible: table.longer_ruled_out,
    }
}

/// Decodes one candidate at `offset` inside `snapshot`, whose first byte is at
/// `base_address` in the target, and says how many bytes it takes.
pub(in crate::discovery::scan) fn decode_candidate(
    layout: LinuxLayout,
    snapshot: &[u8],
    offset: usize,
    base_address: u64,
    maps: &MapIndex<'_>,
    budget: &mut CaptureWorkBudget,
    ctx: DecodeContext,
) -> Result<Option<(ScannedTable, usize)>, ()> {
    let Some(address) = base_address.checked_add(offset as u64) else {
        return Ok(None);
    };
    let Some(bytes) = snapshot.get(offset..) else {
        return Ok(None);
    };
    let found_by = if ctx.strict_tail {
        FoundBy::Search
    } else {
        FoundBy::Address
    };
    let mut now = crate::attach::monotonic_ns;
    let mut source = MappedTables::new(layout, maps, budget, &mut now);
    source.runtime_view = ctx.runtime_view;
    let table = table_at(layout, bytes, address, found_by, &mut source).map_err(drop)?;
    let Some(table) = table else {
        return Ok(None);
    };
    let Ok(len) = table_bytes(layout, table.fields.len()) else {
        return Ok(None);
    };
    let kept = source.keep(address, table).map_err(drop)?;
    Ok(Some((kept, len)))
}

/// Decode one table whose first byte is at `address`, using the same bounded
/// layout decoder as heuristic memory discovery.  Callers own the bounded
/// `/proc/<pid>/mem` read; this helper only accepts a complete table snapshot.
/// `runtime_view` scopes the cardinality identity for tables without a stable
/// file owner; pass the reading view for exact-address validation, `None`
/// only where no view exists (unit fixtures). The mislabelled-tail bar
/// stays at the previous single-entry accept: the caller's address (the
/// provider's own getter result or an exact pool address) rules out the
/// BSS lookalike the sweep bar exists for.
pub(crate) fn decode_exact_table(
    snapshot: &[u8],
    address: u64,
    layout: LinuxLayout,
    maps: &MapIndex<'_>,
    budget: &mut CaptureWorkBudget,
    runtime_view: Option<ProcessViewId>,
) -> Result<Option<ScannedTable>, ()> {
    decode_candidate(
        layout,
        snapshot,
        0,
        address,
        maps,
        budget,
        DecodeContext {
            runtime_view,
            strict_tail: false,
        },
    )
    .map(|decoded| decoded.map(|(table, _)| table))
}

/// Decode words acquired through a typed getter or independently corroborated
/// ordinal source. Header metadata does not determine which words exist. NULL,
/// unusable and unavailable positions remain distinct; only complete words
/// supplied by the acquisition are represented here.
#[allow(clippy::too_many_arguments)]
pub(crate) fn decode_observed_words(
    version: (u8, u8),
    words: &[u64],
    limit: usize,
    address: u64,
    maps: &MapIndex<'_>,
    budget: &mut CaptureWorkBudget,
    runtime_view: Option<ProcessViewId>,
) -> Result<Option<ScannedTable>, ()> {
    if limit > p11scope_file_functions::function_names().len() || words.len() > limit {
        return Ok(None);
    }
    let mut now = crate::attach::monotonic_ns;
    // The words are at hand, so nothing is asked about their places.
    let mut source = MappedTables::new(LinuxLayout::Lp64, maps, budget, &mut now);
    let fields = p11scope_file_functions::fields_of(words, address, &mut source).map_err(drop)?;
    let owner = source.owner_of(address).filter(|(_, inode, _)| *inode != 0);
    let table = Table {
        version,
        fields,
        complete: false,
        longer_ruled_out: false,
        by_names_only: true,
    };
    let mut table = scanned_table(address, owner.map(|(_, _, offset)| offset), table);
    if words.len() == limit && table.unpinned.is_empty() {
        table.walk = "full";
    }
    let version_word = version_word(version);
    let usable = words.len();
    let mut content = 0xcbf2_9ce4_8422_2325u64;
    for word in [version_word, usable as u64]
        .into_iter()
        .chain(words.iter().copied())
    {
        for byte in word.to_le_bytes() {
            content = (content ^ u64::from(byte)).wrapping_mul(0x100_0000_01b3);
        }
    }
    let identity = owner.map(|(device, inode, file_offset)| TableIdentity {
        device,
        inode,
        file_offset,
        version_word,
        usable,
    });
    let view = runtime_view.filter(|_| identity.is_none());
    let runtime = view.map(|view| RuntimeTableIdentity {
        view,
        address,
        version_word,
        usable,
        content,
    });
    source.admit(identity, runtime, usable).map_err(drop)?;
    if let Some(id) = runtime {
        budget.runtime_table_contents.insert(
            (id.view, id.address, id.version_word, id.usable),
            (
                stored_table_content_hash(&table, version_word, usable),
                id.content,
            ),
        );
    }
    Ok(Some(table))
}

/// Only validated targets become dependencies. Invalid observed words remain
/// in the table's partial diagnostics and private content fingerprint.
pub(crate) fn decoded_table_addresses(
    snapshot: &[u8],
    layout: LinuxLayout,
    table: &ScannedTable,
) -> Option<Vec<u64>> {
    table
        .entries
        .iter()
        .map(|entry| {
            let ordinal = usize::from(standard_ordinal(entry.name)?);
            read_function_pointer(snapshot, layout, ordinal).ok()
        })
        .collect()
}
