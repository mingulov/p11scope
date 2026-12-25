//! SPDX-License-Identifier: GPL-3.0-or-later
//! SPDX-FileCopyrightText: 2026 Denis Mingulov <denis@mingulov.com>
//! split-from: src/discovery/scan/witness.rs
//!
//! Export tables, agreement and evidence ordering.

use super::*;
use std::collections::HashMap;

/// Every name in the pinned 104-field PKCS#11 function catalog, in ordinal
/// order: the `.dynsym` names export linkage reads. Every walkable layout
/// (2.x = 68, 3.0/3.1 = 92, 3.2 = 104) is a prefix of this catalog, so a
/// decoded entry's name is already its version-specific standard name.
pub(crate) fn standard_function_names() -> Vec<&'static str> {
    (0..).map_while(function_name).collect()
}

/// The catalog ordinal of a standard function name, `None` for anything
/// else (vendor labels, `unknown`).
pub(crate) fn standard_ordinal(name: &str) -> Option<u16> {
    crate::kinds::function_id(name).and_then(|ordinal| u16::try_from(ordinal).ok())
}

/// The export-linkage witness for one module's tables: the module object's
/// own `.dynsym` `STT_FUNC` definitions of standard names, `(name, offset)`.
/// Definitions only: an `STT_GNU_IFUNC` value is a resolver, not the
/// function, so IFUNC names count as exports but are absent from
/// `symbols` (their presence rides `getter_present` and the facts list).
#[derive(Debug, Clone, Copy)]
pub(crate) struct ObjectExports<'a> {
    /// The object whose `.dynsym` was read. Only an entry that lands in this
    /// same object can agree — except a verified interposed getter
    /// forward (see [`export_agreement`]), which the linker resolved by
    /// name; a forwarded entry is never compared against a dependency's
    /// symbols it was not read from. The forward exception is checked
    /// before scoring: bind refuses a forward the target object does not
    /// define at the forwarded offset, so this witness never scores an
    /// unverified forward.
    pub(crate) object: ObjectKey,
    pub(crate) symbols: &'a [(String, u64)],
    /// A 3.x interface getter name appears among the object's dynamic
    /// symbols in any symbol type, including non-definitions absent from
    /// `symbols`. Refuses the legacy-prefix proof.
    pub(crate) getter_present: bool,
    /// Sticky: the exports walk skipped a symbol, so `symbols` may be
    /// incomplete. Refuses the legacy-prefix proof.
    pub(crate) witness_fault: bool,
}

impl<'a> ObjectExports<'a> {
    /// No witness: every table scores exactly as before export linkage.
    #[cfg(test)]
    pub(crate) const NONE: ObjectExports<'static> = ObjectExports {
        object: ObjectKey {
            device: Device { major: 0, minor: 0 },
            inode: 0,
        },
        symbols: &[],
        getter_present: false,
        witness_fault: false,
    };

    /// Every definition of `name`, in dynsym order (a versioned name may
    /// have several).
    pub(in crate::discovery::scan) fn offsets_of<'b>(
        &'b self,
        name: &'b str,
    ) -> impl Iterator<Item = u64> + 'b {
        self.symbols
            .iter()
            .filter(move |(symbol, _)| symbol == name)
            .map(|(_, offset)| *offset)
    }

    /// Standard names defined at `offset` in this object, other than `name`.
    pub(crate) fn aliases_at(&self, name: &str, offset: u64) -> Vec<&'a str> {
        let symbols: &'a [(String, u64)] = self.symbols;
        symbols
            .iter()
            .filter(|(symbol, at)| *at == offset && symbol != name)
            .map(|(symbol, _)| symbol.as_str())
            .collect()
    }
}

/// How one table's ordinals line up with its object's exports. An ordinal
/// whose standard name has no definition (stripped, IFUNC, or a NULL
/// entry) is neutral: it neither corroborates nor contradicts.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub(crate) struct ExportAgreement {
    /// Ordinals whose target is exactly every definition of their name, in
    /// the exporting object — plus a verified interposed getter forward
    /// (see [`export_agreement`]).
    pub(crate) agreeing: usize,
    /// Ordinals whose name is defined somewhere other than their target —
    /// including a target in another object, except a verified
    /// interposed getter forward in an otherwise agreeing table.
    pub(crate) disagreeing: usize,
}

impl ExportAgreement {
    /// At least one exported standard name agrees and none disagrees.
    /// Name authorization additionally requires an exact witness for every
    /// retained target; a failed name claim never discards valid targets.
    pub(crate) fn corroborates(self) -> bool {
        self.agreeing > 0 && self.disagreeing == 0
    }
}

/// Compares each retained entry against the module's own export witness.
/// A cross-object getter forward is not a contradiction: the typed
/// getters legitimately interpose in multi-provider processes (every
/// provider exports `C_GetFunctionList`, and 3.x providers export the
/// interface getters, so the first one loaded wins the relocation by
/// name — seen live under p11-kit-proxy). When at least one other entry
/// agrees in-object — proving the layout is a real function list — the
/// forwarded getter keeps its ABI-definitional name. A lone forward, or
/// any other forwarded name, still contradicts: only the getters
/// interpose by construction. The arm trusts reconciled input: both bind
/// paths refuse a forwarded getter the pinned target's own `.dynsym`
/// does not define at the forwarded offset (see
/// `forwarded_bootstrap_verified`), so a forward reaching this score was
/// resolved by name. A wrong-offset, stale, or hostile forward never
/// agrees — it arrives as an unpinned contradiction. Amendment 22:45
/// 2026-11-11: generalized past the `C_GetFunctionList` bootstrap to the
/// two 3.x interface getters, coordinated with the standard-layout core
/// exemption, which admits only forwards verified at bind time.
pub(crate) fn export_agreement(
    table: &ScannedTable,
    exports: &ObjectExports<'_>,
) -> ExportAgreement {
    // One index per table: looking every entry up in the symbol list again
    // costs entries times symbols for each mapped provider of each rebuild.
    let mut defined: HashMap<&str, Vec<u64>> = HashMap::with_capacity(exports.symbols.len());
    for (symbol, offset) in exports.symbols {
        defined.entry(symbol).or_default().push(*offset);
    }
    // `None` when the object does not define the name at all.
    let same_target = |entry: &ScannedEntry| {
        defined.get(entry.name).map(|offsets| {
            entry.object == exports.object
                && offsets.iter().all(|offset| *offset == entry.file_offset)
        })
    };
    let layout_proven = table
        .entries
        .iter()
        .any(|entry| same_target(entry) == Some(true));
    let mut agreement = ExportAgreement::default();
    for entry in &table.entries {
        let Some(same_target) = same_target(entry) else {
            continue;
        };
        let interposed_getter =
            forwardable_getter(entry.name) && entry.object != exports.object && layout_proven;
        if same_target || interposed_getter {
            agreement.agreeing += 1;
        } else {
            agreement.disagreeing += 1;
        }
    }
    // Reconciliation moves an entry it could not pin (its target lies in an
    // object it could not open) to `unpinned` under the same ordinal label.
    // Its target is not this object's export, so an exported name there is a
    // contradiction. NULL entries stay neutral: they point at nothing.
    agreement.disagreeing += table
        .unpinned
        .iter()
        .filter(|skip| defined.contains_key(skip.subject.as_str()))
        .count();
    agreement
}

/// Whether a 3.x-labelled 68-slot prefix is the module's complete reachable
/// surface, proven without calling the provider: the scan showed the full
/// declared extent readable with the first structural failure in `68..92`
/// (`extension_impossible`, refuting 92/104-wide), the module exports
/// neither 3.x interface getter in any symbol type (no conforming route
/// to a 3.x table), and every retained entry agrees with its export.
/// `exports` is the module object's completely read `.dynsym` witness (a
/// failed read never yields a `ReconciledModule`), so absence there is
/// proven absence — unless the walk skipped a symbol (`witness_fault`) or
/// saw a getter it could not list as a definition (`getter_present`).
/// Truncation, a getter export, a disagreeing entry, an unpinned record,
/// a missing file owner, a getter in any symbol type, or a faulted walk
/// all stay unproven. Callers publish through [`published_walk`], which
/// adds the linked-table gate.
pub(in crate::discovery::scan) fn proven_complete_legacy_prefix(
    table: &ScannedTable,
    exports: &ObjectExports<'_>,
) -> bool {
    if !table.extension_impossible {
        return false;
    }
    if table.version.0 != 3 || table.walk != "known_prefix" {
        return false;
    }
    if table.decoded_slot_count() != LEGACY_PREFIX_SLOTS || !table.unpinned.is_empty() {
        return false;
    }
    if table.file_offset.is_none() {
        return false;
    }
    if exports.getter_present || exports.witness_fault {
        return false;
    }
    if exports.offsets_of("C_GetInterface").next().is_some()
        || exports.offsets_of("C_GetInterfaceList").next().is_some()
    {
        return false;
    }
    let agreement = export_agreement(table, exports);
    agreement.corroborates() && agreement.agreeing == table.entries.len()
}

/// Publication evidence for one candidate table, strongest first: a table
/// named by an interface triple outranks a live-return address match, which
/// outranks a manifest offset match, which outranks agreement with the
/// object's own `.dynsym` exports, which outranks bare size/version
/// plausibility. Field order is the priority — the derived `Ord` sorts the
/// strongest score last, so admission ordering reverses it.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
pub(crate) struct TableEvidenceScore {
    pub(crate) linked: bool,
    pub(crate) live_return: bool,
    pub(crate) manifest: bool,
    /// Every retained target agrees with the object's own exported standard
    /// name. Names only: scan targets stay count-only whatever their linkage.
    pub(crate) exports: bool,
    pub(crate) full_walk: bool,
}

/// Pure evidence score for the candidate at `index`: standard interface
/// linkage (via `ScannedInterface.table`, only for the `"exact_standard"`
/// name class — U-15) first, then live-return identity, then manifest
/// offset, then export agreement, then walk plausibility. No I/O — every
/// input is already-decoded scan data or caller-held evidence.
pub(crate) fn table_evidence_score(
    index: usize,
    tables: &[ScannedTable],
    interfaces: &[ScannedInterface],
    live_return_addresses: &[u64],
    manifest_offsets: &[u64],
    exports: &ObjectExports<'_>,
) -> TableEvidenceScore {
    let table = &tables[index];
    let opaque_only = table_has_only_opaque_interfaces(index, interfaces);
    let agreement = export_agreement(table, exports);
    TableEvidenceScore {
        // Only the standard `"PKCS 11"` interface implies the standard
        // function-list layout: a vendor ("other"), "null" or "unreadable"
        // interface's table may have a vendor or unknown layout, so its
        // presence must not authorize this candidate's ordinal slots as
        // standard PKCS#11 names (U-15). Such a table can still be
        // authorized by live-return or manifest evidence below.
        linked: interfaces.iter().any(|interface| {
            interface.table == Some(index) && interface.name_class == "exact_standard"
        }),
        // An opaque interface return proves an observation, not the standard
        // layout. Typed legacy and exact-standard returns keep their proof, but
        // not for a table of several files.
        live_return: !opaque_only
            && !table.is_split()
            && (table.live_return || live_return_addresses.contains(&table.address)),
        // Either a bound fallback proof recorded manifest agreement, or a
        // caller-held manifest table offset matches this table instance.
        manifest: table.manifest_supported
            || table
                .file_offset
                .is_some_and(|offset| manifest_offsets.contains(&offset)),
        // Corroboration concerns the positions actually observed. A label
        // suggesting an unavailable extension cannot erase their evidence.
        exports: table.file_offset.is_some()
            && agreement.corroborates()
            && agreement.agreeing == table.entries.len(),
        full_walk: table.walk == "full",
    }
}

/// Opaque associations cannot supply the standard ordinal layout. A matching
/// typed return retains its stronger proof with opaque metadata unlinked.
pub(crate) fn table_has_only_opaque_interfaces(
    index: usize,
    interfaces: &[ScannedInterface],
) -> bool {
    interfaces
        .iter()
        .any(|interface| interface.table == Some(index))
        && !interfaces.iter().any(|interface| {
            interface.table == Some(index) && interface.name_class == "exact_standard"
        })
}

/// Whether a score authorizes presenting the table's ordinal names as PKCS#11
/// names: some publication evidence (linkage, live return, manifest, export
/// agreement) said this table is the provider's — bare size/version
/// plausibility never does. Observation admission also accepts an actual
/// opaque publication without promoting its API names.
pub(crate) fn table_name_authorized(score: &TableEvidenceScore) -> bool {
    score.linked || score.live_return || score.manifest || score.exports
}

/// A real publication can authorize observing targets without proving their
/// API names. Raw opaque triples alone carry no live-return publication fact.
pub(crate) fn table_observation_authorized(
    table: &ScannedTable,
    score: &TableEvidenceScore,
) -> bool {
    table.live_return || table_name_authorized(score)
}

/// Linkage kind for evidence: the strongest publication evidence behind the
/// score, or `"heuristic"` when the table is bare decode with no linkage.
/// Priority mirrors `TableEvidenceScore` field order.
pub(crate) fn table_linkage(score: &TableEvidenceScore) -> &'static str {
    if score.linked {
        "interface"
    } else if score.live_return {
        "live_return"
    } else if score.manifest {
        "manifest"
    } else if score.exports {
        "exports"
    } else {
        "heuristic"
    }
}

/// Indices of `tables` strongest-evidence first. Stable: equal evidence keeps
/// discovery order, so scoring never reorders what it cannot distinguish.
pub(crate) fn order_tables_by_evidence(
    tables: &[ScannedTable],
    interfaces: &[ScannedInterface],
    live_return_addresses: &[u64],
    manifest_offsets: &[u64],
    exports: &ObjectExports<'_>,
) -> Vec<usize> {
    let mut order: Vec<usize> = (0..tables.len()).collect();
    order.sort_by_cached_key(|&index| {
        std::cmp::Reverse(table_evidence_score(
            index,
            tables,
            interfaces,
            live_return_addresses,
            manifest_offsets,
            exports,
        ))
    });
    order
}
