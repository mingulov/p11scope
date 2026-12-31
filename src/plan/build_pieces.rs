//! SPDX-License-Identifier: GPL-3.0-or-later
//! SPDX-FileCopyrightText: 2026 Denis Mingulov
//! split-from: src/plan.rs

use super::*;

/// One attachable target as discovery reported it.
pub(super) struct Target<'a> {
    /// The ordinal/operator label as decoded. Occurrence counting keys on this
    /// verbatim label, so the mislabel guard must NOT rewrite it here — the
    /// presented name is decided at slot building from `name_authorized`.
    pub(super) name: &'a str,
    pub(super) object: PinnedObjectId,
    pub(super) object_path: &'a str,
    pub(super) file_offset: u64,
    pub(super) fork_safe: bool,
    pub(super) semantic_authorized: bool,
    /// Layout-evidence label when this target's semantic authority is
    /// standard-layout scan evidence only (no manifest behind it);
    /// `None` for manifest/confirmed or unauthorized targets.
    pub(super) standard_layout_evidence: Option<&'static str>,
    /// Whether `name` may be presented as a PKCS#11 name: manifest targets are
    /// operator-authoritative, scan targets need linkage-or-manifest
    /// authorization for their table.
    pub(super) name_authorized: bool,
    /// Why `name` cannot be presented, when it cannot: `Some` exactly
    /// when `name_authorized` is false. Slots whose final names stay
    /// unknown carry the union of their contributors' reasons.
    pub(super) unproven: Option<UnprovenNames>,
    /// Index into the scan piece's `tables` this target was decoded from.
    /// `None` for manifest targets, which are authoritative and never capped.
    pub(super) table: Option<usize>,
    /// The standard-list position this target was published at, with its
    /// table's location (`SlotOrdinal`); `None` for a non-standard label.
    pub(super) ordinal: Option<SlotOrdinal>,
    /// Other standard names the target's object exports at this exact
    /// target, presented beside `name` when an export-corroborated table
    /// published it: an application reaches the target through any of them
    /// with `dlsym`, so the counts belong to the group.
    pub(super) aliases: Vec<&'a str>,
}

/// Borrowed scan decode behind one scan piece, for evidence-ordered table
/// admission in `merge`. Manifest pieces carry `None`: their tables are
/// operator-authoritative, admitted whole or refused whole as before — except
/// that a module whose sources still list targets the capture attached for it
/// keeps those targets when what it needs next does not fit (G-03). An
/// attached module whose sources list none of them is refused whole, like a
/// new one.
pub(super) struct ScanEvidence<'a> {
    pub(super) tables: &'a [ScannedTable],
    pub(super) interfaces: &'a [ScannedInterface],
    pub(super) exports: ObjectExports<'a>,
}

/// Identity of one heuristic table for cross-view dedup: one object seen
/// from several processes decodes the same tables repeatedly, and the
/// per-object cap counts distinct tables, not decode instances.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
pub(super) enum TableKey {
    /// Version-word file offset plus decoded version: the same table however
    /// many views decoded it.
    Located { file_offset: u64, version: (u8, u8) },
    /// No file offset, so sameness is unprovable (runtime addresses are
    /// generation-local): each instance admits alone.
    Unlocated { piece: usize, table: usize },
}

pub(super) fn table_key(piece: usize, index: usize, table: &ScannedTable) -> TableKey {
    match table.file_offset {
        Some(file_offset) => TableKey::Located {
            file_offset,
            version: table.version,
        },
        None => TableKey::Unlocated {
            piece,
            table: index,
        },
    }
}

/// One `--prearm-module` input lowered for `merge` (packet 6.13, R2-D1-1/2).
/// A pre-arm input selects a physical file; it carries no function claims.
/// Only offsets proved by an accompanying manifest (lowered separately) or
/// by defined ELF exports proved executable in held bytes (`proved`) lower
/// pre-mapping. Resolved fresh against the current pin set before each
/// build, like manifest resolution — never a stale id.
#[derive(Debug, Clone)]
pub struct PrearmPlanPiece {
    pub(crate) object: PinnedObjectId,
    pub(crate) key: ObjectKey,
    /// Operator spelling: messages and the module path only, never identity.
    pub(crate) path: String,
    /// Standard-name `.dynsym` definitions proved executable in held bytes.
    pub(crate) proved: Vec<(String, u64)>,
    /// Standard-name exports not proved executable: disclosed as skipped,
    /// never attached pre-mapping.
    pub(crate) non_executable: Vec<(String, u64)>,
}

/// One module lowered for `merge`.
pub(super) struct Discovered<'a> {
    pub(super) object: PinnedObjectId,
    pub(super) key: ObjectKey,
    pub(super) path: &'a str,
    /// The scanned piece's opened file matched an operator-named `--module`
    /// input (scan-time match, carried from
    /// [`crate::discovery::scan::ScannedModule::module_hint`]). The
    /// operator-named closure exception reads it; manifest and prearm
    /// pieces carry `false`.
    pub(super) module_named: bool,
    pub(super) source: &'static str,
    pub(super) tables: Vec<TableSummary>,
    pub(super) interfaces: usize,
    pub(super) surfaces: Vec<SurfaceSummary>,
    /// Published table slots seen, including the NULL ones that became `skipped`.
    pub(super) entries_seen: usize,
    pub(super) targets: Vec<Target<'a>>,
    pub(super) skipped: Vec<Skipped>,
    pub(super) scan_evidence: Option<ScanEvidence<'a>>,
}

/// A slot under construction: the names and modules claiming one target.
pub(super) struct Building {
    pub(super) object: PinnedObjectId,
    pub(super) object_path: String,
    pub(super) file_offset: u64,
    pub(super) name_authority: BTreeMap<String, bool>,
    /// Why contributors' labels are unpresentable, when they are: kept
    /// only while the final names stay unknown (an authorized name
    /// displaces both `unknown` and its reasons).
    pub(super) unproven: BTreeSet<UnprovenNames>,
    pub(super) fork_safe: bool,
    pub(super) module_ids: Vec<ModuleId>,
    pub(super) standard_layout_evidence: Option<&'static str>,
    pub(super) confirmed_authority: bool,
}

/// Occurrence-deduped decoded counts for one merge group: a manifest
/// corroborating a scanned entry names the same occurrence and is counted
/// once. Generic over borrowed (`&str`, for [`decoded_occurrence_count`]) and
/// owned (`String`, for the conservative cursor's strided recount) names.
#[derive(Debug, Default)]
pub(super) struct OccurrenceCounter<N, S> {
    pub(super) targets: BTreeSet<(N, PinnedObjectId, u64, usize)>,
    pub(super) skips: BTreeSet<(&'static str, S, S, usize)>,
}

impl<N: Ord + Clone, S: Ord + Clone> OccurrenceCounter<N, S> {
    pub(super) fn feed_target(
        &mut self,
        within: &mut BTreeMap<(N, PinnedObjectId, u64), usize>,
        name: N,
        object: PinnedObjectId,
        file_offset: u64,
    ) {
        let occurrence = within
            .entry((name.clone(), object, file_offset))
            .or_insert(0usize);
        self.targets
            .insert((name, object, file_offset, *occurrence));
        *occurrence += 1;
    }

    pub(super) fn feed_skip(
        &mut self,
        within: &mut BTreeMap<(S, S), usize>,
        source: &'static str,
        subject: S,
        reason: S,
    ) {
        let occurrence = within
            .entry((subject.clone(), reason.clone()))
            .or_insert(0usize);
        self.skips.insert((source, subject, reason, *occurrence));
        *occurrence += 1;
    }

    pub(super) fn count(&self) -> usize {
        self.targets.len() + self.skips.len()
    }

    // consumed by T4: the cursor clears the counter per group; merge never does.
    pub(super) fn clear(&mut self) {
        self.targets.clear();
        self.skips.clear();
    }
}

pub(super) fn decoded_occurrence_count(group: &[Discovered<'_>]) -> usize {
    // One piece cannot repeat an occurrence: its k-th equal target (or
    // skip) is numbered k, so every fed tuple is distinct and the set
    // would hold exactly one per feed. Only corroborating pieces of one
    // group can meet on an occurrence.
    if let [module] = group {
        return module.targets.len() + module.skipped.len();
    }
    decoded_occurrence_count_by_set(group)
}

pub(super) fn decoded_occurrence_count_by_set(group: &[Discovered<'_>]) -> usize {
    let mut counter: OccurrenceCounter<&str, &str> = OccurrenceCounter::default();
    for module in group {
        debug_assert_eq!(
            module.entries_seen,
            module.targets.len() + module.skipped.len()
        );
        let mut target_occurrences = BTreeMap::new();
        for target in &module.targets {
            counter.feed_target(
                &mut target_occurrences,
                target.name,
                target.object,
                target.file_offset,
            );
        }
        let mut skip_occurrences = BTreeMap::new();
        for skip in &module.skipped {
            counter.feed_skip(
                &mut skip_occurrences,
                seen_as(module.source),
                skip.subject.as_str(),
                skip.reason.as_str(),
            );
        }
    }
    counter.count()
}

/// What two pieces are compared by, so that one thing is listed once. The
/// tables of a staged file and of a process that uses it are the same tables.
pub(super) fn seen_as(source: &'static str) -> &'static str {
    if source == "prearm" { "scan" } else { source }
}

/// The dedup across one object's pieces: the k-th equal item of a piece
/// is new unless an earlier piece of the same source already had a k-th one.
pub(super) fn first_sighting<T: Clone + PartialEq>(
    in_piece: &mut Vec<T>,
    seen: &mut Vec<(&'static str, T, usize)>,
    source: &'static str,
    item: &T,
) -> bool {
    let occurrence = in_piece.iter().filter(|known| *known == item).count();
    in_piece.push(item.clone());
    let new = !seen.iter().any(|(known_source, known, known_occurrence)| {
        *known_source == source && known == item && *known_occurrence == occurrence
    });
    if new {
        seen.push((source, item.clone(), occurrence));
    }
    new
}

/// Lists one more table of a library. A table that lies at one place of the
/// file is one table, whether its file or a program told about it: only what
/// is known about its publication can differ, and the strongest stays.
pub(super) fn list_table(tables: &mut Vec<TableSummary>, table: TableSummary) {
    let same = |known: &&mut TableSummary| {
        table.file_offset.is_some()
            && known.linkage != table.linkage
            && **known
                == TableSummary {
                    linkage: known.linkage,
                    ..table.clone()
                }
    };
    match tables.iter_mut().find(same) {
        Some(known) => {
            if linkage_rank(table.linkage) < linkage_rank(known.linkage) {
                known.linkage = table.linkage;
            }
        }
        None => tables.push(table),
    }
}

/// Canonical `+`-join over scan/manifest/prearm piece sources. Order is
/// fixed (scan, manifest, prearm) so every combination renders exactly one
/// way on the module record. Piece sources are closed — `lower_scanned`
/// says `"scan"` (`"prearm"` for what the staged file itself told), `lower_manifest` says `"manifest"`, `lower_prearm` says
/// `"prearm"` — so an unrecognized side falls back to the other side rather
/// than inventing a label.
pub(super) fn join_source(left: &'static str, right: &'static str) -> &'static str {
    if left == right {
        return left;
    }
    let has = |source: &'static str, part: &str| source.split('+').any(|piece| piece == part);
    let scan = has(left, "scan") || has(right, "scan");
    let manifest = has(left, "manifest") || has(right, "manifest");
    let prearm = has(left, "prearm") || has(right, "prearm");
    match (scan, manifest, prearm) {
        (true, true, true) => "scan+manifest+prearm",
        (true, true, false) => "scan+manifest",
        (true, false, true) => "scan+prearm",
        (false, true, true) => "manifest+prearm",
        (true, false, false) => "scan",
        (false, true, false) => "manifest",
        (false, false, true) => "prearm",
        (false, false, false) => left,
    }
}
