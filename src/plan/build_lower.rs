//! SPDX-License-Identifier: GPL-3.0-or-later
//! SPDX-FileCopyrightText: 2026 Denis Mingulov <denis@mingulov.com>
//! split-from: src/plan.rs

use super::*;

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

/// The 2.x key-operation entries a sole-complete-table grant requires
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

/// Standard-layout shape (controller ruling 2026-11-11 clause 1): the
/// table's version field is 2.x/3.x and its decoded slot count matches
/// that version's standard layout (2.x = 68, 3.0/3.1 = 92, 3.2+ = 104),
/// or it is the proven 68-slot legacy prefix of a 3.x table whose wider
/// layouts were refuted (`extension_impossible`).
pub(super) fn standard_layout_shape(table: &ScannedTable) -> bool {
    let expected = match table.version {
        (2, _) => 68,
        (3, 0 | 1) => 92,
        (3, _) => 104,
        _ => return false,
    };
    table.decoded_slot_count() == expected
        || (table.version.0 == 3 && table.extension_impossible && table.decoded_slot_count() == 68)
}

/// The ruling's common prerequisites (controller ruling 2026-11-11
/// clause 1) that every standard-layout admission leg must satisfy:
/// the version/count shape holds, every retained entry points
/// into the provider's own object, and no non-NULL slot was moved
/// aside unpinned — clause 1 constrains every non-NULL slot, so an
/// unusable or unreconciled target the retained-entry proof never
/// covered refuses the whole table. The sole-complete and
/// getter-export legs re-prove this core inside their stricter
/// predicates; the interface-linkage and live-return legs prove it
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
                (entry.object == scanned.key && *object == module.object)
                    || (entry.object != scanned.key && forwardable_getter(entry.name) && *verified)
            })
}

/// Why the arguments of a table's functions are not read when two reads of it
/// disagree.
pub(super) const CONTRADICTED_TABLE_REASON: &str = "two reads of the function table at one address name different functions; its calls are counted, but mechanisms and sessions are not read";

/// Whether two rows are reads of one table, by address, that name different
/// functions at one position. Nothing says which of the two is right. An empty
/// position is no contradiction: a provider may fill its table in late.
fn contradicts(one: &ScannedTable, other: &ScannedTable) -> bool {
    one.address == other.address
        && one.entries.iter().any(|entry| {
            other.entries.iter().any(|rival| {
                rival.name == entry.name
                    && (rival.object, rival.file_offset) != (entry.object, entry.file_offset)
            })
        })
}

/// Typed-getter-export leg (controller ruling 2026-11-11 clause 1): the
/// sole-complete leg generalized past 68 slots and past the 2.x getter
/// exclusion. The provider exports `C_GetFunctionList` or
/// `C_GetInterface`, the one scanned table's version matches its
/// standard slot count on a full walk, every retained entry is in the
/// provider's own object and agrees per-ordinal with its exports, and
/// the same ambient guards as the sole leg hold (finished scan, no
/// vendor interface claim, no witness fault, not double-loaded,
/// required key-operation entries present). Multi-static-table
/// providers reach authority through interface linkage, not this leg;
/// live siblings are observations, not rivals.
pub(super) fn getter_export_authorized(
    module: &ReconciledModule,
    index: usize,
    exports: &ObjectExports<'_>,
    score: &TableEvidenceScore,
    scan_finished: bool,
) -> bool {
    let scanned = &module.scanned;
    // Live tables are runtime observations, never scan rivals: the leg
    // needs exactly one static table, and the candidate must be that
    // table. A live sibling confirms rather than disputes; the live
    // table itself grants only through the live-return leg, never here.
    let mut static_tables = scanned
        .tables
        .iter()
        .enumerate()
        .filter(|(_, table)| !table.live_return);
    let Some((position, _)) = static_tables.next() else {
        return false;
    };
    if static_tables.next().is_some() || index != position || !scan_finished {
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
    if !module
        .exports
        .iter()
        .any(|(name, _)| name == "C_GetFunctionList" || name == "C_GetInterface")
    {
        return false;
    }
    if scanned.double_loaded || scanned.same_file_loads != 1 {
        return false;
    }
    score.exports
}

/// Sole-complete-table scan authority (no-manifest key operations):
/// a single static 2.x table with no static rival proves the table a
/// caller reaches without interface linkage. All five legs hold or
/// nothing grants; anything else stays refused. Leg (a) needs a
/// finished tables scan: a truncated scan that found one table proves
/// nothing about a second it never reached. Live siblings are not
/// rivals (the observed return confirms); the live table itself grants
/// only through the live-return leg.
pub(super) fn sole_complete_table_authorized(
    module: &ReconciledModule,
    index: usize,
    exports: &ObjectExports<'_>,
    scan_finished: bool,
) -> bool {
    let scanned = &module.scanned;
    // Live tables are runtime observations, never scan rivals: the leg
    // needs exactly one static table, and the candidate must be that
    // table. A live sibling confirms rather than disputes; the live
    // table itself grants only through the live-return leg, never here.
    let mut static_tables = scanned
        .tables
        .iter()
        .enumerate()
        .filter(|(_, table)| !table.live_return);
    let Some((position, _)) = static_tables.next() else {
        return false;
    };
    if static_tables.next().is_some() || index != position {
        return false;
    }
    if !scan_finished {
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
    if table.decoded_slot_count() != 68 {
        return false;
    }
    // The 3.x leg is sound: `extension_impossible` proves the full declared
    // extent was readable with the first structural failure in 68..92,
    // refuting the 92/104-wide layouts, so the 68-slot legacy prefix is the
    // complete reachable surface (see `proven_complete_legacy_prefix`).
    if !(table.version.0 == 2 || (table.version.0 == 3 && table.extension_impossible)) {
        return false;
    }
    if module.getter_present || module.witness_fault {
        return false;
    }
    // The clause-1 core, re-proven inside this stricter predicate so
    // the verified-forward exemption lives in exactly one place. The
    // 68-slot shape above implies the core's shape check.
    if !standard_layout_core(module, index) {
        return false;
    }
    let present: BTreeSet<&str> = table.entries.iter().map(|entry| entry.name).collect();
    if !SOLE_COMPLETE_REQUIRED_2X
        .iter()
        .all(|name| present.contains(name))
    {
        return false;
    }
    if !module
        .exports
        .iter()
        .any(|(name, _)| name == "C_GetFunctionList")
    {
        return false;
    }
    if scanned.double_loaded || scanned.same_file_loads != 1 {
        return false;
    }
    // No unresolved-lookalike count is needed here: (a) above already
    // requires exactly one static table, and a closure array needs more
    // than `MAX_TABLES_PER_OBJECT` unresolved tables, so any second
    // static candidate — exports-only or otherwise — refuses at the (a)
    // gate. Live siblings are observations, not candidates.
    true
}

/// Scan lowering with standard-layout semantic authority (owner
/// 2026-11-11: no manifest needed for standard providers): targets of
/// name-authorized tables whose standard layout is proven by scan-time
/// evidence the observer already has — exact interface linkage (the
/// provider's own "PKCS 11" static data names this table), the
/// sole-complete-table leg (KO-SOLE), a typed-getter export with full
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
/// return through a detach+reattach static episode. Exact exports
/// agreement stays names-only here; the per-ordinal exports leg is a
/// follow-up. Unknown or vendor-shifted tables stay count-only.
pub(super) fn lower_scanned_with(
    module: &ReconciledModule,
    scan_authorized: bool,
) -> Discovered<'_> {
    let scanned = &module.scanned;
    // The module object's own `.dynsym`: the export-linkage witness for
    // every table this module published.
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
    let mut table_notes = Vec::new();
    let mut entries_seen = 0usize;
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
        let authorized = table_name_authorized(&score);
        // Semantic eligibility is name authorization with the manifest
        // contribution removed (controller ruling 2026-11-12 05:25): a
        // stale fallback proof lends names only, so a granting arm
        // additionally needs independent publication evidence —
        // linkage, a live return, or full export agreement. The sole
        // leg proves layout from scan structure alone, so without this
        // gate a stale-backed exports-disagreeing replacement would
        // authorize 68/68 semantic slots while the same replacement
        // without stale support stays count-only.
        let rival = scanned
            .tables
            .iter()
            .enumerate()
            .position(|(other, rival)| other != index && contradicts(table, rival));
        if rival.is_some_and(|other| other > index) {
            table_notes.push(Skipped {
                subject: scanned.path.clone(),
                reason: CONTRADICTED_TABLE_REASON.into(),
            });
        }
        let semantic_eligible = rival.is_none()
            && table_name_authorized(&TableEvidenceScore {
                manifest: false,
                ..score
            });
        // Argument-read (semantic) authority from a scan needs the
        // table's standard layout proven by scan-time evidence
        // (controller ruling 2026-11-11 clause 1): the version field
        // matches the decoded slot count and every retained entry
        // points into the provider's own object, plus at least one of
        // exact "PKCS 11" interface linkage, the sole-complete-table
        // leg, a typed-getter export with full per-ordinal export
        // agreement (the table reached through the provider's own
        // exports), or an observed typed-getter return (the main plan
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
        // its evidence alone; the sole-complete and getter-export
        // predicates additionally re-prove it inside their stricter
        // checks. The getter-export leg generalizes the sole leg
        // past 68 slots under the same ambient guards (see
        // `getter_export_authorized`).
        // The static legs read finished-ness from the parameter so the
        // re-proof below can reuse what they would grant on a finished
        // scan; the grant itself additionally requires the real flag, so
        // an unfinished scan grants nothing here.
        let scan_finished = scanned.tables_scan_finished;
        let sole_proven = sole_complete_table_authorized(module, index, &exports, true);
        let getter_proven = getter_export_authorized(module, index, &exports, &score, true);
        let standard_layout_evidence = if !semantic_eligible || !standard_layout_core(module, index)
        {
            None
        } else if score.linked {
            Some("interface linkage")
        } else if scan_finished && sole_proven {
            Some("sole complete table")
        } else if scan_finished && getter_proven {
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
        // Re-proof, not a grant: no leg granted, the scan is unfinished,
        // and a static leg would grant this same table on a finished
        // scan. `extend_exact_prepared` may carry a verified basis across
        // exactly this transient; forged, rivaled or otherwise unproven
        // tables fail the assumed-finished legs and stay refused.
        // Carry permission passes the same manifest-free eligibility
        // test as every grant (ruling 05:25): a stale fallback lends
        // names only, so a stale-backed disagreeing replacement re-proves
        // nothing and the merge still replaces into count-only.
        let reproven_unfinished = semantic_eligible
            && standard_layout_evidence.is_none()
            && !scan_finished
            && (sole_proven || getter_proven);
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
                reproven_unfinished,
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
        table_notes,
        scan_evidence: Some(ScanEvidence {
            tables: &scanned.tables,
            interfaces: &scanned.interfaces,
            exports,
        }),
    }
}
