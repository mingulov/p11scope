//! SPDX-License-Identifier: GPL-3.0-or-later
//! SPDX-FileCopyrightText: 2026 Denis Mingulov
//! split-from: src/plan.rs

use super::*;
use p11scope_file_functions::{GetterKind, OLD_FIELDS, getter_kind, standard_name_of, table_shape};

/// Mislabel guard: an unlinked heuristic table's ordinal label is a positional
/// guess — its slots are named `unknown`, never e.g. `C_Sign`. Only
/// linkage-or-manifest authorization presents PKCS#11 names. Admission is
/// untouched: linkage is preferred, never gated.
pub(super) fn presented_name(authorized: bool, name: &str) -> &str {
    if authorized {
        name
    } else {
        UNKNOWN_FUNCTION_NAME
    }
}

/// The lowered target rows of one scanned table: each decoded entry with the
/// object it attaches into. Shared by [`lower_scanned`] and the conservative
/// plan cursor, so the cursor's live-key set is enumerated by the same row
/// function merge uses and cannot drift from it.
pub(super) fn scanned_table_rows(
    module: &ReconciledModule,
    table: usize,
) -> impl Iterator<Item = (&ScannedEntry, PinnedObjectId)> + '_ {
    module.scanned.tables[table]
        .entries
        .iter()
        .zip(module.entry_objects[table].iter().copied())
}

pub(super) fn lower_scanned(module: &ReconciledModule) -> Discovered<'_> {
    lower_scanned_with(module, false)
}

/// The 2.x key-operation entries that `getter_export_authorized` requires
/// non-NULL and in own code: every 2.x function with an object-capture
/// descriptor (the decoder's read set). Pinned by test against
/// `kinds::object_descriptor` over `FUNCTION_LIST_FIELDS`.
pub(super) const SOLE_COMPLETE_REQUIRED_2X: [&str; 20] = [
    "C_CreateObject",
    "C_CopyObject",
    "C_DestroyObject",
    "C_GetObjectSize",
    "C_GetAttributeValue",
    "C_SetAttributeValue",
    "C_FindObjects",
    "C_EncryptInit",
    "C_DecryptInit",
    "C_DigestKey",
    "C_SignInit",
    "C_SignRecoverInit",
    "C_VerifyInit",
    "C_VerifyRecoverInit",
    "C_GenerateKey",
    "C_GenerateKeyPair",
    "C_WrapKey",
    "C_UnwrapKey",
    "C_DeriveKey",
    "C_SetOperationState",
];

/// Whether the table has all functions of its version, or is the old part of
/// a 3.x table that was proven to have no longer one.
pub(super) fn standard_layout_shape(table: &ScannedTable) -> bool {
    let (major, minor) = table.version;
    let Some(shape) = table_shape(u16::from_le_bytes([major, minor]).into()) else {
        return false;
    };
    let functions = table.decoded_slot_count();
    functions == shape.fields
        || (major == 3 && table.extension_impossible && functions == OLD_FIELDS)
}

/// The ruling's common prerequisites (controller ruling 2026-11-11
/// clause 1) that every standard-layout admission leg must satisfy:
/// the version/count shape holds, every retained entry points
/// into the provider's own object, and no non-NULL slot was moved
/// aside unpinned — clause 1 constrains every non-NULL slot, so an
/// unusable or unreconciled target the retained-entry proof never
/// covered refuses the whole table. `getter_export_authorized`
/// checks this core again inside its stricter predicate; the interface-linkage and live-return legs prove it
/// here, so no leg can grant argument-read authority on linkage
/// or return evidence alone. A refusal keeps the usable
/// observations count-only; NULL holes stay admissible.
///
/// Amendment 22:45 2026-11-11: one exemption — a
/// `C_GetFunctionList`/`C_GetInterface`/`C_GetInterfaceList` entry
/// resolving outside the provider's own object keeps the proof.
/// Both bind paths refuse a cross-object forward the pinned
/// target's own `.dynsym` does not define at that exact offset
/// (see `forwarded_bootstrap_verified`), so a binder-kept forward
/// was resolved by name: ordinary linker interposition when a
/// provider loads first and globally visible (p11-kit-proxy loads
/// `libp11-kit.so` first). The exempted slots are getter
/// descriptors, so they stay count-only and never read arguments;
/// only proven own-object slots gain authority. Any other foreign
/// entry, or a wrong-offset forward (bind moves it to `unpinned`,
/// which refuses above), still refuses the whole table.
///
/// B5 2026-11-12: the exemption checks the binder's per-entry
/// `forward_verified` proof, not just the getter name. A retained
/// cross-object getter the binder never verified — a module
/// produced on a path that bypassed bind verification — refuses,
/// exactly as before the exemption.
pub(super) fn standard_layout_core(module: &ReconciledModule, index: usize) -> bool {
    let scanned = &module.scanned;
    let table = &scanned.tables[index];
    if !standard_layout_shape(table) || !table.unpinned.is_empty() {
        return false;
    }
    let Some(objects) = module.entry_objects.get(index) else {
        return false;
    };
    let Some(verified) = module.forward_verified.get(index) else {
        return false;
    };
    objects.len() == table.entries.len()
        && verified.len() == table.entries.len()
        && table
            .entries
            .iter()
            .zip(objects.iter())
            .zip(verified.iter())
            .all(|((entry, object), verified)| {
                (scanned.has_in_own_file(entry) && *object == module.object)
                    || (!scanned.has_in_own_file(entry)
                        && forwardable_getter(entry.name)
                        && *verified)
            })
}

/// Whether `index` is a table of the file and the file has no other one. Two
/// rows at one address are two reads of one table: a provider may fill it in
/// between them. A table that a getter returned confirms and is no rival.
fn is_the_only_static_table(tables: &[ScannedTable], index: usize) -> bool {
    !tables[index].live_return
        && tables
            .iter()
            .all(|table| table.live_return || table.address == tables[index].address)
}

/// Whether the file itself proves this table: it is the only static table of
/// the file, a full walk with the standard slot count of its version (for a
/// 3.x label also the proven 68 functions of the old layout), and every
/// entry is the function that the file exports under that name. The file
/// also exports a getter that hands out one table (`C_GetFunctionList`,
/// `C_GetInterface` or NSS's forms of them), no vendor interface
/// claims the table, no symbol of the file was unreadable, the file is not
/// loaded twice, and the key-operation entries are there. A file with
/// several static tables is proven by its interfaces instead. A table that a
/// getter returned is no rival, and is proven by that return, not here.
pub(super) fn getter_export_authorized(
    module: &ReconciledModule,
    index: usize,
    exports: &ObjectExports<'_>,
    score: &TableEvidenceScore,
) -> bool {
    let scanned = &module.scanned;
    if !is_the_only_static_table(&scanned.tables, index) {
        return false;
    }
    if scanned
        .interfaces
        .iter()
        .any(|interface| interface.table == Some(index) && interface.name_class != "exact_standard")
    {
        return false;
    }
    let table = &scanned.tables[index];
    if published_walk(index, &scanned.tables, &scanned.interfaces, exports) != "full" {
        return false;
    }
    // The clause-1 core, re-proven inside this stricter predicate so
    // the verified-forward exemption lives in exactly one place.
    if module.witness_fault || !standard_layout_core(module, index) {
        return false;
    }
    // A 3.x getter beside a 2.x table refutes the legacy-prefix reading
    // (a wider table may be reachable through it); beside a full 3.x
    // table the table's own extent answers that concern.
    if module.getter_present && table.version.0 == 2 {
        return false;
    }
    let present: BTreeSet<&str> = table.entries.iter().map(|entry| entry.name).collect();
    if !SOLE_COMPLETE_REQUIRED_2X
        .iter()
        .all(|name| present.contains(name))
    {
        return false;
    }
    let hands_out_a_table = |name: &str| {
        matches!(
            getter_kind(name),
            Some(GetterKind::FunctionList | GetterKind::Interface)
        )
    };
    if !module
        .exports
        .iter()
        .any(|(name, _)| hands_out_a_table(name))
    {
        return false;
    }
    if scanned.double_loaded || scanned.same_file_loads != 1 {
        return false;
    }
    score.exports
}

/// Decision 154: the ordinal names of a table read from the staged file
/// itself are known when the file exports the matching getter, even when
/// every function hides. The sweep proved the standard layout from the
/// pinned held bytes, and the getter claims the file's role; no process
/// memory is involved. Names only, never semantics: no argument is read
/// through a staged slot. Memory tables keep the legs above.
fn staged_table_names(module: &ReconciledModule, index: usize) -> bool {
    let scanned = &module.scanned;
    // A list that the file itself calls a vendor's has its own order.
    if !scanned.is_read_from_file() || table_has_only_opaque_interfaces(index, &scanned.interfaces)
    {
        return false;
    }
    let table = &scanned.tables[index];
    let family = |kind: GetterKind| match table.version.0 {
        // A function list hands out 2.x tables; 3.x tables come from a
        // function list, an interface, or an interface list.
        2 => kind == GetterKind::FunctionList,
        3 => true,
        _ => false,
    };
    module
        .exports
        .iter()
        .any(|(name, _)| getter_kind(name).is_some_and(family))
}

/// Scan lowering with standard-layout semantic authority (owner
/// 2026-11-11: no manifest needed for standard providers): targets of
/// name-authorized tables whose standard layout is proven by scan-time
/// evidence the observer already has — exact interface linkage (the
/// provider's own "PKCS 11" static data names this table), a typed-getter export with full
/// per-ordinal export agreement, or an observed typed-getter return —
/// carry semantic authority in every lowering, so profile/trace
/// attribute mechanism ids without --manifest. A stale manifest's
/// fallback proof lends names only, never semantics (controller
/// 2026-11-12 05:25). The
/// live-return leg runs in every lowering: the subset takes any
/// core-passing return (heap-first tables), while the main plan only
/// takes a return that confirms the provider's own exports per-ordinal.
/// A late return cannot upgrade a frozen attached slot, but denying a
/// confirming return after the scan legs granted downgrades attached
/// semantic slots to count-only, churning every capture with an observed
/// return through a detach+reattach static episode. In `profile` and
/// `trace` the exports of the file are enough for its only table, also from
/// an unfinished scan; the inventory asks for a finished one. Unknown or
/// vendor-shifted tables stay count-only.
#[expect(
    clippy::disallowed_fields,
    reason = "the numbers of a scan, for the rows of that scan"
)]
pub(super) fn lower_scanned_with(
    module: &ReconciledModule,
    scan_authorized: bool,
) -> Discovered<'_> {
    let scanned = &module.scanned;
    // The module object's own `.dynsym`: the export-linkage witness for
    // every table this module published.
    #[expect(
        clippy::disallowed_fields,
        reason = "the numbers of a scan, for the rows of that scan"
    )]
    let exports = ObjectExports {
        object: scanned.key,
        symbols: &module.exports,
        getter_present: module.getter_present,
        witness_fault: module.witness_fault,
    };
    let mut tables = Vec::new();
    let mut surfaces = Vec::new();
    let mut targets = Vec::new();
    let mut skipped = Vec::new();
    let mut entries_seen = 0usize;
    let mut any_authorized = false;
    let mut table_authorized = Vec::new();
    for (index, table) in scanned.tables.iter().enumerate() {
        // CKF_INTERFACE_FORK_SAFE is bit 0. A table no standard interface exposes
        // is never assumed fork-safe.
        let fork_safe = scanned.interfaces.iter().any(|interface| {
            interface.table == Some(index)
                && interface.name_class == "exact_standard"
                && interface.flags & 1 != 0
        });
        // Every record the scan decoded, including the ones no probe can reach:
        // "seen" must not shrink because a target turned out to be unusable,
        // or `slots` vs `table_entries` stops reading as attached vs seen.
        let published = table.entries.len() + table.null_entries.len() + table.unpinned.len();
        entries_seen += published;
        // Same score inputs `merge` admits by, so provenance, the heuristic
        // cap, and name authorization can never disagree about one table.
        let score = table_evidence_score(
            index,
            &scanned.tables,
            &scanned.interfaces,
            &[],
            &[],
            &exports,
        );
        let authorized = table_name_authorized(&score) || staged_table_names(module, index);
        any_authorized |= authorized;
        table_authorized.push(authorized);
        // Semantic eligibility is name authorization with the manifest
        // contribution removed (controller ruling 2026-11-12 05:25): a
        // stale fallback proof lends names only, so a granting arm
        // additionally needs independent publication evidence —
        // linkage, a live return, or full export agreement.
        let semantic_eligible = table_name_authorized(&TableEvidenceScore {
            manifest: false,
            ..score
        });
        // Argument-read (semantic) authority from a scan needs the
        // table's standard layout proven by scan-time evidence
        // (controller ruling 2026-11-11 clause 1): the version field
        // matches the decoded slot count and every retained entry
        // points into the provider's own object, plus at least one of
        // exact "PKCS 11" interface linkage, a typed-getter export with
        // full per-ordinal export agreement (the one table reached
        // through the provider's own exports), or an observed typed-getter return (the main plan
        // additionally requires per-ordinal export confirmation; the
        // subset takes heap-first returns). A stale manifest's
        // fallback proof (`manifest_supported`, the only source of
        // `score.manifest` here — every caller passes empty manifest
        // offsets) lends NAME authority so the proof completes in the
        // plan, but never semantic authority: the stale manifest's
        // entries are outdated by definition, so no slot may be
        // authorized because of them (controller ruling 2026-11-12
        // 05:25). A replacement that proves the standard layout from
        // its OWN scan evidence keeps exactly the authority it would
        // have with no manifest at all.
        // Unknown or vendor-shifted tables stay count-only: no
        // argument is ever read through an unproven slot.
        // Every leg is gated once by the clause-1 core
        // (`standard_layout_core`: version-consistent slot count,
        // every retained entry in the provider's own object, and no
        // unpinned non-NULL slot), hoisted into the first condition
        // below so no present or future leg can grant authority on
        // its evidence alone.
        //
        // The proof from the file does not wait for a finished scan here:
        // probes attached for counting never start to read arguments, so a
        // refusal would be final, and the exports confirm every entry. The
        // inventory does wait. It lowers one row for all processes that map
        // the file, an unfinished row there can also mean that their views
        // of the tables differ, and it asks again on the next scan.
        let file_proof = !scan_authorized || scanned.tables_scan_finished;
        let standard_layout_evidence = if !semantic_eligible || !standard_layout_core(module, index)
        {
            None
        } else if score.linked {
            Some("interface linkage")
        } else if file_proof && getter_export_authorized(module, index, &exports, &score) {
            Some("typed getter export")
        } else if score.live_return && (scan_authorized || score.exports) {
            // The subset takes any core-passing return (heap-first
            // tables); the main plan only takes a return that
            // confirms the provider's own exports per-ordinal — the
            // observed table a caller reaches. Denying a confirming
            // return after the scan legs granted churns the capture
            // through a detach+reattach static episode, while a
            // non-confirming (heap-novel, forged-name) return keeps
            // no layout proof and stays count-only.
            Some("typed getter return")
        } else {
            None
        };
        let scan_semantic = semantic_eligible && standard_layout_evidence.is_some();
        tables.push(TableSummary {
            version: table.version,
            entries: table.entries.len(),
            source: "scan",
            file_offset: table.file_offset,
            linkage: table_linkage(&score),
            exports_agreeing: Some(export_agreement(table, &exports).agreeing),
        });
        // A 68-slot prefix proven to be the complete reachable surface
        // reports a full walk: every function a conforming caller can
        // reach was walked. The source still names the declared 3.x
        // version, so the mislabelling quirk stays visible. A table an
        // interface record links keeps the raw decoder walk: one table
        // never publishes both `full` and `known_prefix`.
        let walk = published_walk(index, &scanned.tables, &scanned.interfaces, &exports);
        surfaces.push(SurfaceSummary {
            source: format!(
                "{} table {}.{}",
                scanned.path, table.version.0, table.version.1
            ),
            walk: walk.to_string(),
            // The bytes were read straight out of the target's mapping.
            acquisition: "ok".into(),
            functions: published,
        });
        surfaces.extend(
            scanned
                .interfaces
                .iter()
                .filter(|interface| interface.table == Some(index))
                .map(|interface| SurfaceSummary {
                    source: format!("interface[{}] {}", interface.index, interface.name_class),
                    walk: table.walk.to_string(),
                    acquisition: "ok".into(),
                    functions: published,
                }),
        );
        targets.extend(
            scanned_table_rows(module, index).map(|(entry, object)| Target {
                name: entry.name,
                object,
                object_path: &entry.object_path,
                file_offset: entry.file_offset,
                fork_safe,
                semantic_authorized: scan_semantic,
                standard_layout_evidence,
                name_authorized: authorized,
                unproven: (!authorized).then_some(UnprovenNames::HeuristicTable),
                table: Some(index),
                ordinal: standard_ordinal(entry.name).map(|ordinal| SlotOrdinal {
                    table_file_offset: table.file_offset,
                    ordinal,
                }),
                aliases: if score.exports && entry.object == exports.object {
                    exports.aliases_at(entry.name, entry.file_offset)
                } else {
                    Vec::new()
                },
            }),
        );
        skipped.extend(table.null_entries.iter().map(|name| Skipped {
            subject: presented_name(authorized, name).to_string(),
            reason: "null pointer".into(),
        }));
        // Unpinned subjects are the same ordinal labels (reconciliation records
        // them verbatim), so the same gate applies; the reasons keep the facts.
        skipped.extend(table.unpinned.iter().map(|skip| Skipped {
            subject: presented_name(authorized, &skip.subject).to_string(),
            reason: skip.reason.clone(),
        }));
    }
    // Decision 154: a function is its name with every place. An export of
    // a standard non-getter name at an offset no table entry targets is
    // another place of the same function (OpenSC `C_GetInfo`): hook it too,
    // count-only, under the export's own spelling. The export is an
    // executable definition from the pin's proof lists, like a pre-arm
    // target. Getters keep their own coverage (pre-arm pieces when the
    // file is staged, count-only seeds when it is scanned). The export
    // joins its function only across a proved edge: an entry in this
    // object under an authorized table, a binder-verified cross-object
    // forward, no entry at all under an authorized table, or a table
    // acknowledging the name as an entry it cannot place (the pinned
    // export is then its only known place). An uncertain API (mislabel
    // guard) or an unproved forward (a forgery plants exactly that
    // mismatch) leaves the export unhooked.
    {
        let mut targeted: BTreeSet<(PinnedObjectId, u64)> = targets
            .iter()
            .map(|target| (target.object, target.file_offset))
            .collect();
        let mut own_entries: BTreeMap<&str, Vec<u64>> = BTreeMap::new();
        let mut verified_foreign: BTreeSet<&str> = BTreeSet::new();
        let mut named_entries: BTreeSet<&str> = BTreeSet::new();
        let mut acknowledged: BTreeSet<&str> = BTreeSet::new();
        for (index, table) in scanned.tables.iter().enumerate() {
            let authorized = table_authorized.get(index).copied().unwrap_or(false);
            let objects = module.entry_objects.get(index);
            let verified = module.forward_verified.get(index);
            for unpinned in &table.unpinned {
                // Only a pinning failure acknowledges: the table placed
                // the function but its target is not comparable, so the
                // pinned export is its only known place. A refused
                // cross-object edge (unverified forward, another
                // library) names an uncertain provider and stays silent.
                if unpinned.reason.contains(
                    crate::discovery::identity::conservative_copy::scanned_rebind::ENTRY_MISSING
                        .trim_start(),
                ) {
                    acknowledged.insert(unpinned.subject.as_str());
                }
            }
            for (entry_i, entry) in table.entries.iter().enumerate() {
                named_entries.insert(entry.name);
                let object = objects.and_then(|objects| objects.get(entry_i).copied());
                if object == Some(module.object) {
                    if authorized {
                        own_entries
                            .entry(entry.name)
                            .or_default()
                            .push(entry.file_offset);
                    }
                } else if verified
                    .and_then(|verified| verified.get(entry_i).copied())
                    .unwrap_or(false)
                {
                    verified_foreign.insert(entry.name);
                }
            }
        }
        for (name, file_offset) in module.exports.iter() {
            if getter_kind(name).is_some() || standard_name_of(name).is_none() {
                continue;
            }
            if !targeted.insert((module.object, *file_offset)) {
                continue;
            }
            let same_function = own_entries
                .get(name.as_str())
                .is_some_and(|offsets| offsets.iter().any(|offset| *offset != *file_offset))
                || verified_foreign.contains(name.as_str())
                || (!named_entries.contains(name.as_str())
                    && (any_authorized || acknowledged.contains(name.as_str())));
            if !same_function {
                continue;
            }
            entries_seen += 1;
            targets.push(Target {
                name: name.as_str(),
                object: module.object,
                object_path: scanned.path.as_str(),
                file_offset: *file_offset,
                fork_safe: false,
                semantic_authorized: false,
                standard_layout_evidence: None,
                name_authorized: true,
                unproven: None,
                table: None,
                ordinal: standard_ordinal(name).map(|ordinal| SlotOrdinal {
                    table_file_offset: None,
                    ordinal,
                }),
                aliases: exports.aliases_at(name, *file_offset),
            });
        }
    }
    Discovered {
        object: module.object,
        key: scanned.key,
        path: &scanned.path,
        module_named: module.scanned.module_hint.is_some(),
        // Read from the staged file: that no process shows it must stay
        // visible, so it is no scan.
        source: if scanned.is_read_from_file() {
            "prearm"
        } else {
            "scan"
        },
        tables,
        interfaces: scanned.interfaces.len(),
        surfaces,
        entries_seen,
        targets,
        skipped,
        scan_evidence: Some(ScanEvidence {
            tables: &scanned.tables,
            interfaces: &scanned.interfaces,
            exports,
        }),
    }
}
