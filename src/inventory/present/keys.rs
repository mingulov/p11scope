//! SPDX-License-Identifier: GPL-3.0-or-later
//! SPDX-FileCopyrightText: 2026 Denis Mingulov <denis@mingulov.com>
//! split-from: src/inventory/present.rs

use super::*;

/// One operation category's terminal counts across the proved and
/// unknown buckets: completed, failed and active with the category's
/// unit. Counts only — never object identity.
pub(crate) struct KeyOpTally {
    pub category: &'static str,
    pub completed: u64,
    pub failed: u64,
    pub active: u64,
    pub unit: &'static str,
}

/// F16 (7.05 PQC): the concise display name for a PQC
/// `metadata_at_use` label, or `None` for every non-PQC label. The
/// single display authority behind the snapshot's PQC spotlight; the
/// contract test pins coverage against all eighteen labels.
pub(crate) fn pqc_display_label(metadata_at_use: &str) -> Option<&'static str> {
    match metadata_at_use {
        "ml_dsa_44" => Some("ML-DSA-44"),
        "ml_dsa_65" => Some("ML-DSA-65"),
        "ml_dsa_87" => Some("ML-DSA-87"),
        "ml_kem_512" => Some("ML-KEM-512"),
        "ml_kem_768" => Some("ML-KEM-768"),
        "ml_kem_1024" => Some("ML-KEM-1024"),
        "slh_dsa_sha2_128s" => Some("SLH-DSA-SHA2-128S"),
        "slh_dsa_shake_128s" => Some("SLH-DSA-SHAKE-128S"),
        "slh_dsa_sha2_128f" => Some("SLH-DSA-SHA2-128F"),
        "slh_dsa_shake_128f" => Some("SLH-DSA-SHAKE-128F"),
        "slh_dsa_sha2_192s" => Some("SLH-DSA-SHA2-192S"),
        "slh_dsa_shake_192s" => Some("SLH-DSA-SHAKE-192S"),
        "slh_dsa_sha2_192f" => Some("SLH-DSA-SHA2-192F"),
        "slh_dsa_shake_192f" => Some("SLH-DSA-SHAKE-192F"),
        "slh_dsa_sha2_256s" => Some("SLH-DSA-SHA2-256S"),
        "slh_dsa_shake_256s" => Some("SLH-DSA-SHAKE-256S"),
        "slh_dsa_sha2_256f" => Some("SLH-DSA-SHA2-256F"),
        "slh_dsa_shake_256f" => Some("SLH-DSA-SHAKE-256F"),
        _ => None,
    }
}

/// F16 (7.05 PQC): the v5 vocabulary rank of a PQC
/// `metadata_at_use` label (0..18 in contract §5 table order), or
/// `None` for every non-PQC label. The spotlight's sort authority;
/// the rank test pins this order against `METADATA_LABELS_V5`.
pub(super) fn pqc_label_rank(metadata_at_use: &str) -> Option<u8> {
    match metadata_at_use {
        "ml_dsa_44" => Some(0),
        "ml_dsa_65" => Some(1),
        "ml_dsa_87" => Some(2),
        "ml_kem_512" => Some(3),
        "ml_kem_768" => Some(4),
        "ml_kem_1024" => Some(5),
        "slh_dsa_sha2_128s" => Some(6),
        "slh_dsa_shake_128s" => Some(7),
        "slh_dsa_sha2_128f" => Some(8),
        "slh_dsa_shake_128f" => Some(9),
        "slh_dsa_sha2_192s" => Some(10),
        "slh_dsa_shake_192s" => Some(11),
        "slh_dsa_sha2_192f" => Some(12),
        "slh_dsa_shake_192f" => Some(13),
        "slh_dsa_sha2_256s" => Some(14),
        "slh_dsa_shake_256s" => Some(15),
        "slh_dsa_sha2_256f" => Some(16),
        "slh_dsa_shake_256f" => Some(17),
        _ => None,
    }
}

/// F16 (7.05 PQC): one proved (label, category) aggregate for the
/// snapshot's PQC spotlight. Counts only — never object identity.
pub(crate) struct PqcKeySegment {
    pub display: &'static str,
    pub category: &'static str,
    pub completed: u64,
    pub failed: u64,
    pub active: u64,
}

/// F16 (7.05 PQC): proved completions per (PQC label, category)
/// across primary-role rows only (secondary rows stand beside,
/// never double-counted — the H9 §82 rule the tallies follow).
/// Unknown summaries carry no key, so they contribute nothing.
/// Segments sort by (v5 vocabulary rank of the label, category)
/// — label bytes and display bytes both sort `ML-KEM-1024` before
/// `ML-KEM-512`, so the rank carries the table order — and name
/// proved completions only; empty when no PQC-labelled proved
/// completion exists, in which case the snapshot shows no suffix.
pub(crate) fn pqc_key_breakdown(
    observations: &crate::key_operation_projection::ObjectObservations,
) -> Vec<PqcKeySegment> {
    use std::collections::BTreeMap;
    let secondary = crate::key_operation_projection::SECONDARY_ROLE;
    let mut by_label: BTreeMap<(u8, &str), (&str, u64, u64, u64)> = BTreeMap::new();
    for row in &observations.key_operations {
        if row.role == secondary {
            continue;
        }
        let Some(display) = pqc_display_label(row.metadata_at_use) else {
            continue;
        };
        let Some(rank) = pqc_label_rank(row.metadata_at_use) else {
            continue;
        };
        let entry = by_label
            .entry((rank, row.category))
            .or_insert((display, 0, 0, 0));
        entry.1 = entry.1.saturating_add(row.completed);
        entry.2 = entry.2.saturating_add(row.failed);
        entry.3 = entry.3.saturating_add(row.active);
    }
    by_label
        .into_iter()
        .filter(|(_, (_, completed, _, _))| *completed > 0)
        .map(
            |((_, category), (display, completed, failed, active))| PqcKeySegment {
                display,
                category,
                completed,
                failed,
                active,
            },
        )
        .collect()
}

/// Per-category terminals across proved and unknown buckets; the
/// unit comes from the rows (one unit per category, by contract).
/// Each operation counts ONCE (H9 §82): the primary association's
/// row carries the tally while secondary association rows stand
/// beside it, never double-counted. Unknown summaries already
/// partition once per primary. Tallies sort by category. Shared by
/// the text snapshot and the dashboard projection line.
pub(crate) fn key_operation_tallies(
    observations: &crate::key_operation_projection::ObjectObservations,
) -> Vec<KeyOpTally> {
    use std::collections::BTreeMap;
    let secondary = crate::key_operation_projection::SECONDARY_ROLE;
    let mut categories: BTreeMap<&str, (u64, u64, u64, &str)> = BTreeMap::new();
    for row in &observations.key_operations {
        if row.role == secondary {
            continue;
        }
        let slot = categories
            .entry(row.category)
            .or_insert((0, 0, 0, row.unit));
        slot.0 = slot.0.saturating_add(row.completed);
        slot.1 = slot.1.saturating_add(row.failed);
        slot.2 = slot.2.saturating_add(row.active);
    }
    for row in &observations.unknown_key_operations {
        let slot = categories
            .entry(row.category)
            .or_insert((0, 0, 0, row.unit));
        slot.0 = slot.0.saturating_add(row.completed);
        slot.1 = slot.1.saturating_add(row.failed);
        slot.2 = slot.2.saturating_add(row.active);
    }
    categories
        .into_iter()
        .map(|(category, (completed, failed, active, unit))| KeyOpTally {
            category,
            completed,
            failed,
            active,
            unit,
        })
        .collect()
}

/// One provider's proved-key tallies for the readable key-operations
/// block: per-category terminals over the group's non-secondary rows
/// (H9 §82, like [`key_operation_tallies`]), with the provider's
/// display name and the group's sorted instance labels (verbose
/// only). Rows whose instance resolves to no snapshot module share
/// the one unidentified group, never the raw label in concise text.
pub(super) struct KeyProviderGroup {
    pub(super) name: String,
    pub(super) unidentified: bool,
    pub(super) instances: Vec<String>,
    pub(super) tallies: Vec<KeyOpTally>,
    /// Per-category inferred-key parentheticals (§10.3): present only
    /// where inference adds information (unknown-metadata rows with
    /// valued or conflicting inference).
    pub(super) notes: std::collections::BTreeMap<&'static str, String>,
}

/// One (group, category) inference partition: valued completions by
/// combined label, conflicting completions, and the unknown residual.
#[derive(Default)]
pub(super) struct InferredPartition {
    pub(super) valued: std::collections::BTreeMap<String, u64>,
    pub(super) conflicting: u64,
    pub(super) unknown: u64,
}

/// Proved rows grouped by resolved provider module: instances on one
/// module merge into its group; unresolvable labels share the
/// unidentified group. Groups form from non-secondary rows only, so
/// the header's provider count matches the lines below it. Sorted by
/// display name with the unidentified group last.
pub(super) fn key_provider_groups(
    presentation: &Presentation,
    observations: &crate::key_operation_projection::ObjectObservations,
) -> Vec<KeyProviderGroup> {
    use std::collections::{BTreeMap, BTreeSet};
    let secondary = crate::key_operation_projection::SECONDARY_ROLE;
    let mut modules: BTreeMap<String, ModuleId> = BTreeMap::new();
    for instance in &presentation.instances {
        modules
            .entry(instance.id.label())
            .or_insert(instance.module);
    }
    // Folded instances keep their provider through the departed
    // aggregate: live rows win (labels are never reused, so the two
    // maps never truly collide).
    for module in &presentation.modules {
        let Some(departed) = module.departed_use.as_ref() else {
            continue;
        };
        for instance in departed.folded_instances.keys() {
            modules.entry(instance.label()).or_insert(module.id);
        }
    }
    // (tallies by category, instance labels, inference partitions)
    // per resolved module, plus the unidentified residual under `None`.
    type TalliesByCategory<'a> = BTreeMap<&'a str, (u64, u64, u64, &'a str)>;
    type NotesByCategory<'a> = BTreeMap<&'a str, InferredPartition>;
    let mut groups: BTreeMap<
        Option<ModuleId>,
        (TalliesByCategory<'_>, BTreeSet<String>, NotesByCategory<'_>),
    > = BTreeMap::new();
    for row in &observations.key_operations {
        if row.role == secondary {
            continue;
        }
        let module = modules.get(&row.instance).copied();
        let (tallies, instances, notes) = groups.entry(module).or_default();
        instances.insert(row.instance.clone());
        let slot = tallies.entry(row.category).or_insert((0, 0, 0, row.unit));
        slot.0 = slot.0.saturating_add(row.completed);
        slot.1 = slot.1.saturating_add(row.failed);
        slot.2 = slot.2.saturating_add(row.active);
        // Inferred facts surface only where they add information:
        // unknown-metadata rows (established rows already name
        // their key).
        if !has_established_combined(row) {
            partition_inferred(notes.entry(row.category).or_default(), row);
        }
    }
    let mut out: Vec<KeyProviderGroup> = groups
        .into_iter()
        .map(|(module, (tallies, instances, notes))| {
            let (name, unidentified) = match module {
                Some(module) => (module_display_name(presentation, module), false),
                None => ("unidentified provider".to_string(), true),
            };
            let tallies = tallies
                .into_iter()
                .map(|(category, (completed, failed, active, unit))| KeyOpTally {
                    category,
                    completed,
                    failed,
                    active,
                    unit,
                })
                .collect();
            let notes = notes
                .into_iter()
                .filter_map(|(category, partition)| {
                    render_parenthetical(&partition).map(|note| (category, note))
                })
                .collect();
            KeyProviderGroup {
                name,
                unidentified,
                instances: instances.into_iter().collect(),
                tallies,
                notes,
            }
        })
        .collect();
    out.sort_by(|left, right| {
        left.unidentified
            .cmp(&right.unidentified)
            .then_with(|| left.name.cmp(&right.name))
    });
    out
}

/// Capture-wide unknown-key rows grouped by category with their sorted
/// machine reasons (verbose only), never merged into a provider's
/// tallies. Sorted by category.
pub(super) fn unknown_keys_tallies(
    observations: &crate::key_operation_projection::ObjectObservations,
) -> Vec<(KeyOpTally, Vec<&'static str>)> {
    use std::collections::{BTreeMap, BTreeSet};
    let mut categories: BTreeMap<&str, (u64, u64, u64, &str, BTreeSet<&str>)> = BTreeMap::new();
    for row in &observations.unknown_key_operations {
        let slot = categories
            .entry(row.category)
            .or_insert((0, 0, 0, row.unit, BTreeSet::new()));
        slot.0 = slot.0.saturating_add(row.completed);
        slot.1 = slot.1.saturating_add(row.failed);
        slot.2 = slot.2.saturating_add(row.active);
        slot.4.insert(row.reason);
    }
    categories
        .into_iter()
        .map(|(category, (completed, failed, active, unit, reasons))| {
            (
                KeyOpTally {
                    category,
                    completed,
                    failed,
                    active,
                    unit,
                },
                reasons.into_iter().collect(),
            )
        })
        .collect()
}

/// The operation-key noun a wrap/derive-family tally segment names,
/// or `None` outside those families. The inferred family on a
/// wrap/unwrap row types the wrapping or unwrapping key — from the
/// wrapping mechanism — and on a derive row the base key, never the
/// wrapped or derived key, so the segment says the operation was
/// done WITH that key (`probably with DES3 wrapping key: 23`, never
/// a bare `probably DES3`, which reads as if DES3 keys were wrapped).
/// Every other category's family types the key the operation acted
/// on, so those segments keep the bare label.
pub(super) fn operation_key_noun(category: &str) -> Option<&'static str> {
    match category {
        "wrap" | "wrap_authenticated" => Some("wrapping key"),
        "unwrap" | "unwrap_authenticated" => Some("unwrapping key"),
        "derive" => Some("base key"),
        _ => None,
    }
}

/// Whether one inferred size is about the wrapped key material
/// rather than the operation key: parked AES-KW evidence the row's
/// object carried from its unwrap birth.
pub(super) fn is_wrapped_material(detail: &crate::keymeta::SizeDetail) -> bool {
    matches!(detail, crate::keymeta::SizeDetail::WrappedMaterial { .. })
}

/// One per-category tally segment: what happened to the call, not an
/// observer failure (JSON keeps `failed`).
/// Partition one unknown-metadata row's completions by combined
/// inference state: valued rows by their combined label, conflicting
/// rows together, everything else into the unknown residual.
pub(super) fn partition_inferred(
    partition: &mut InferredPartition,
    row: &crate::key_operation_projection::KeyAggRow,
) {
    use crate::keymeta::{concise_label, family_display, size_concise};
    use crate::semantics_key_use::InferredStatus;
    // Zero-completion rows (in flight at capture end) contribute
    // nothing to any segment — not even a valued zero count.
    if row.completed == 0 {
        return;
    }
    let Some(inferred) = row.inferred.as_ref() else {
        partition.unknown = partition.unknown.saturating_add(row.completed);
        return;
    };
    if inferred.family.status == InferredStatus::Conflicting
        || inferred.size.status == InferredStatus::Conflicting
    {
        partition.conflicting = partition.conflicting.saturating_add(row.completed);
        return;
    }
    let family = (inferred.family.status == InferredStatus::Inferred)
        .then_some(inferred.family.value)
        .flatten();
    let size = (inferred.size.status == InferredStatus::Inferred)
        .then_some(inferred.size.detail.as_ref().map(|(detail, _)| detail))
        .flatten();
    let noun = operation_key_noun(row.category);
    // A wrapped-material size already says what it is about, so it
    // keeps its label: beside a wrap-family it joins after a comma
    // (`with AES wrapping key, wrapped material 24 bytes`), alone it
    // stands (`wrapped material 24 bytes`).
    match (family, size) {
        (Some(family), Some(detail)) => {
            let label = match noun {
                Some(noun) if is_wrapped_material(detail) => format!(
                    "with {} {noun}, {}",
                    family_display(family),
                    size_concise(detail)
                ),
                Some(noun) => format!("with {} {noun}", concise_label(family, detail)),
                None => concise_label(family, detail),
            };
            *partition.valued.entry(label).or_default() += row.completed;
        }
        (Some(family), None) => {
            let label = match noun {
                Some(noun) => format!("with {} {noun}", family_display(family)),
                None => family_display(family).to_string(),
            };
            *partition.valued.entry(label).or_default() += row.completed;
        }
        (None, Some(detail)) => {
            let label = match noun {
                Some(noun) if !is_wrapped_material(detail) => {
                    format!("with {} {noun}", size_concise(detail))
                }
                _ => size_concise(detail),
            };
            *partition.valued.entry(label).or_default() += row.completed;
        }
        (None, None) => {
            partition.unknown = partition.unknown.saturating_add(row.completed);
        }
    }
}

/// Render one partition as a tally parenthetical, or nothing when no
/// valued or conflicting segment exists (all-unknown adds no
/// information). Valued segments sort by count then label, with the
/// conflicting segment next and the unknown residual last.
pub(super) fn render_parenthetical(partition: &InferredPartition) -> Option<String> {
    if partition.valued.is_empty() && partition.conflicting == 0 {
        return None;
    }
    let mut valued: Vec<(&str, u64)> = partition
        .valued
        .iter()
        .map(|(label, count)| (label.as_str(), *count))
        .collect();
    valued.sort_by(|left, right| right.1.cmp(&left.1).then_with(|| left.0.cmp(right.0)));
    let mut segments: Vec<String> = valued
        .into_iter()
        .map(|(label, count)| format!("probably {label}: {count}"))
        .collect();
    if partition.conflicting > 0 {
        segments.push(format!("conflicting: {}", partition.conflicting));
    }
    if partition.unknown > 0 {
        segments.push(format!("unknown: {}", partition.unknown));
    }
    Some(format!(" ({})", segments.join("; ")))
}

/// Whether a proved row's combined label was established at use (H9
/// §72): any label other than `unknown`. The one source of truth for
/// the established split, shared by the inference partition, the
/// per-row detail and the footer counts.
pub(super) fn has_established_combined(row: &crate::key_operation_projection::KeyAggRow) -> bool {
    row.metadata_at_use != crate::key_operation_projection::METADATA_UNKNOWN
}

/// Whether a proved row's key type was established at use: an
/// established combined label implies its type, else the bucket's
/// frozen type-at-use evidence (never later object metadata).
pub(super) fn has_established_type(row: &crate::key_operation_projection::KeyAggRow) -> bool {
    has_established_combined(row) || row.type_established
}

/// One `-v` per-row inference line, or nothing for fully blank rows.
/// Fragments follow §10.3 exactly; a blank half omits its fragment.
pub(super) fn inferred_row_detail(
    row: &crate::key_operation_projection::KeyAggRow,
) -> Option<String> {
    use crate::keymeta::{family_display, reason_display, size_verbose};
    use crate::semantics_key_use::InferredStatus;
    let inferred = row.inferred.as_ref()?;
    let mut fragments = Vec::new();
    match inferred.family.status {
        InferredStatus::Inferred => {
            if let Some(family) = inferred.family.value {
                fragments.push(format!(
                    "probably {} (from mechanism)",
                    family_display(family)
                ));
            }
        }
        InferredStatus::Conflicting => {
            fragments.push(family_conflict_fragment(&inferred.family));
        }
        InferredStatus::Unknown => {
            if let Some(reason) = inferred.family.reason {
                fragments.push(format!("family unknown ({})", reason_display(reason)));
            }
        }
        InferredStatus::Unsupported => {}
    }
    match inferred.size.status {
        InferredStatus::Inferred => {
            if let Some((detail, tag)) = inferred.size.detail.as_ref() {
                fragments.push(size_verbose(detail, *tag));
            }
        }
        InferredStatus::Conflicting => {
            if let Some((detail, tag)) = inferred.size.detail.as_ref() {
                // An established mismatch pins no second side: the
                // conflict still says so, naming the inferred value
                // against the established label on the row. A
                // type-only row carries no combined label, so its
                // established conflict went through the key-type
                // gate: the fragment names the type conflict instead
                // of an `unknown` label. A genuinely typeless row
                // names no established side at all.
                let rest =
                    u64::from(inferred.size.conflict_detail.is_some()) + inferred.size.further;
                if rest == 0 {
                    if has_established_combined(row) {
                        fragments.push(format!(
                            "size conflicting ({} vs established {})",
                            size_verbose(detail, *tag),
                            row.metadata_at_use
                        ));
                    } else if has_established_type(row) {
                        fragments.push(format!(
                            "size conflicting ({} vs established key type)",
                            size_verbose(detail, *tag)
                        ));
                    } else {
                        // Genuinely typeless with no second inferred
                        // side: unreachable through the reducer (with
                        // no established side the size would infer,
                        // not conflict), so the conflict names no
                        // established side rather than a false one.
                        fragments
                            .push(format!("size conflicting ({})", size_verbose(detail, *tag)));
                    }
                } else {
                    fragments.push(format!(
                        "{}, +{rest} more conflicting size",
                        size_verbose(detail, *tag)
                    ));
                }
            }
        }
        InferredStatus::Unknown => {
            if let Some(reason) = inferred.size.reason {
                fragments.push(format!("size unknown ({})", reason_display(reason)));
            }
        }
        InferredStatus::Unsupported => {
            if let Some(reason) = inferred.size.reason {
                fragments.push(format!("size unsupported ({})", reason_display(reason)));
            }
        }
    }
    if fragments.is_empty() {
        return None;
    }
    Some(format!(
        "  key row {} object {} {} {} ({}): {}",
        row.instance,
        row.object,
        row.category,
        row.role,
        row.metadata_at_use,
        fragments.join("; ")
    ))
}

/// One `-v` per-row unknown-mechanism line, or nothing for rows
/// without mechanism detail. Entries render by number with their
/// display name when the id is a known standard or listed vendor
/// mechanism, never guessed.
pub(super) fn unknown_row_detail(
    row: &crate::key_operation_projection::UnknownAggRow,
) -> Option<String> {
    if row.mechanisms.is_empty() {
        return None;
    }
    let entries: Vec<String> = row
        .mechanisms
        .iter()
        .map(|entry| {
            format!(
                "{} terminals={}",
                crate::mechanism_names::mechanism_label(entry.mechanism),
                entry.terminals
            )
        })
        .collect();
    Some(format!(
        "  unknown key row {}/{}: {}",
        row.category,
        row.reason,
        entries.join(", ")
    ))
}

/// The `-v` family-conflict fragment: both pinned values with counts
/// plus further values, or the single inferred value for an
/// established mismatch (the established label stands on the row).
pub(super) fn family_conflict_fragment(family: &crate::semantics_key_use::FamilyState) -> String {
    use crate::keymeta::family_display;
    let Some(value) = family.value else {
        return "family conflicting".to_string();
    };
    let mut inner = format!("{}: {}", family_display(value), family.value_completions);
    if let Some(conflict) = family.conflict_value {
        inner.push_str(&format!(
            ", {}: {}",
            family_display(conflict),
            family.conflict_completions
        ));
    }
    if family.further > 0 {
        inner.push_str(&format!(", +{} more", family.further));
    }
    format!("family conflicting ({inner})")
}

pub(super) fn key_tally_segment(tally: &KeyOpTally) -> String {
    let failed_noun = if tally.failed == 1 {
        "returned an error"
    } else {
        "returned errors"
    };
    format!(
        "{} {} completed, {} {}, {} active {}",
        tally.category, tally.completed, tally.failed, failed_noun, tally.active, tally.unit
    )
}

/// One indented key-operations detail line: `  {name}: {segment}{suffix}`.
/// A provider file name shrinks first so the tally stays exact; when
/// the line still overflows, the verbose parenthesized suffix
/// (instance labels) shrinks next, marked with `...`. When a long name
/// meets a long suffix, neither stage fits alone, so the suffix stage
/// retries with the name shrunk against the minimal suffix (`" (...)"`).
/// Fixed labels never shrink (they are short — only a pathological
/// tally beside one may exceed the cap, since counts are never
/// truncated).
pub(super) fn key_detail_line(
    name: &str,
    segment: &str,
    suffix: &str,
    shrink_name: bool,
) -> String {
    let rest = format!(": {segment}{suffix}");
    let fixed = 2 + rest.chars().count();
    if name.chars().count() + fixed <= SUMMARY_LINE_MAX_CHARS {
        return format!("  {name}{rest}");
    }
    let budget = SUMMARY_LINE_MAX_CHARS.saturating_sub(fixed);
    let shown_name = if shrink_name && budget >= 4 {
        let kept: String = name.chars().take(budget - 3).collect();
        format!("{kept}...")
    } else {
        name.to_string()
    };
    let line = format!("  {shown_name}{rest}");
    if line.chars().count() <= SUMMARY_LINE_MAX_CHARS {
        return line;
    }
    // The tally stays exact, so only the verbose suffix can still
    // shrink: a parenthesized list truncates its inner content with
    // `...`, keeping the closing paren.
    let Some(inner) = suffix
        .strip_prefix(" (")
        .and_then(|tail| tail.strip_suffix(')'))
    else {
        return line;
    };
    let head = format!("  {shown_name}: {segment}");
    let suffix_budget = SUMMARY_LINE_MAX_CHARS.saturating_sub(head.chars().count());
    if suffix_budget >= 6 {
        let shrunk = ellipsize_to(inner, suffix_budget - 3);
        return format!("{head} ({shrunk})");
    }
    // Both stages gave up: the name stage kept a long provider name
    // because the full suffix already blew the budget, so the head
    // alone overflows. Shrink the name against the minimal suffix
    // (`" (...)"`) and retry the suffix stage; fixed labels keep the
    // over-long line instead (their tally stays exact).
    if !shrink_name {
        return line;
    }
    // 2 indent + ": " + segment + " (...)".
    let name_budget = SUMMARY_LINE_MAX_CHARS.saturating_sub(2 + 2 + segment.chars().count() + 6);
    if name_budget < 4 {
        return line;
    }
    let shown_name = ellipsize_to(name, name_budget);
    let head = format!("  {shown_name}: {segment}");
    let suffix_budget = SUMMARY_LINE_MAX_CHARS.saturating_sub(head.chars().count());
    if suffix_budget < 6 {
        return line;
    }
    let shrunk = ellipsize_to(inner, suffix_budget - 3);
    format!("{head} ({shrunk})")
}

/// The key-operations summary when `--key-operations` was requested
/// but the semantic subset refused. The scan path (unverifiable
/// scan-derived tables; export-name agreement alone never grants
/// argument-read authority) reruns with `--manifest`; the manifest
/// path (supplied inputs still refused) checks them. Visible only
/// beside the `key operations unavailable` subset gap the seal path
/// notes; without that gap the tracking-off line stands. One module
/// names its provider by file name; zero or several modules stay
/// generic, since no single provider is nameable.
pub(super) fn key_operations_manifest_line(presentation: &Presentation) -> Option<String> {
    let refused_reason = presentation.gaps.iter().find_map(|gap| {
        (gap.subject == "key operations unavailable" && gap.reason.starts_with("subset refused ("))
            .then_some(gap.reason.as_str())
    })?;
    // The seal path's remedy decides the summary: a check-the-manifest
    // gap (manifests supplied) checks, every other subset refusal
    // reruns. Both arms stay generic over providers.
    let manifest_path = refused_reason.contains("check the manifest");
    if let [single] = presentation.modules.as_slice()
        && let Some(path) = single.paths.first().filter(|path| !path.is_empty())
    {
        let path = escape_controls(path);
        if manifest_path {
            return Some(format!(
                "key operations: the function table of {path} cannot be verified \
                 from the supplied --manifest inputs; check the manifest"
            ));
        }
        return Some(format!(
            "key operations: the function table of {path} cannot be verified \
             without --manifest; rerun with --manifest"
        ));
    }
    if manifest_path {
        return Some(
            "key operations: provider function tables cannot be verified \
             from the supplied --manifest inputs; check the manifest"
                .to_string(),
        );
    }
    Some(
        "key operations: provider function tables cannot be verified \
         without --manifest; rerun with --manifest"
            .to_string(),
    )
}

/// Verbose per-row key-inference lines listed before the block
/// folds: rows could otherwise print tens of thousands of lines.
/// The overflow line counts the hidden rows; the per-row reasons
/// ride text only, so the line never claims `--json` has them.
pub(super) const KEY_DETAIL_ROWS_SHOWN: usize = 32;

/// The refused journal-start cause behind a `journal_unavailable`
/// observation, when `--key-operations` was requested: the first clause
/// of the "key operations unavailable" scope gap's reason (the rest is
/// the shared "broad inventory continues" tail). `None` when no such
/// gap exists, so an unrequested run still reads "tracking is off".
pub(super) fn key_operations_refusal_cause(presentation: &Presentation) -> Option<String> {
    presentation
        .gaps
        .iter()
        .find(|gap| gap.subject == "key operations unavailable")
        .map(|gap| {
            gap.reason
                .split_once(';')
                .map_or(gap.reason.as_str(), |(first, _)| first)
                .trim()
                .to_string()
        })
        .map(|cause| escape_controls(&cause).into_owned())
}

/// One key-observation machine reason in plain words (text only; JSON
/// keeps the frozen reason). Unknown reasons pass through verbatim so
/// a new reason always surfaces.
pub(super) fn key_observation_plain_reason(reason: &str) -> &str {
    match reason {
        "bootstrap_unavailable" => "per-key tracking never started, so no key can be named yet",
        "live_joint_feed_absent" => "live per-key tracking unavailable; retained rows continue",
        "proof_refused_fallback" => "key proof refused; plain counts only",
        "authority_lost" => "per-key tracking stopped; plain counts are unaffected",
        "row_budget_exhausted" => "per-key rows hit their budget; plain counts are unaffected",
        "publication_budget_exhausted" => {
            "key publication hit its budget; plain counts are unaffected"
        }
        "serialization_refused" => "key rows could not be encoded; plain counts are unaffected",
        "sink_failed" => "key rows could not be written; plain counts are unaffected",
        other => other,
    }
}
