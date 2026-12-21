//! SPDX-License-Identifier: GPL-3.0-or-later
//! SPDX-FileCopyrightText: 2026 Denis Mingulov <denis@mingulov.com>
//! split-from: crates/manifest/src/validate.rs

use super::*;

pub(super) fn selection_request(selector: u8, flags: u64) -> Option<SelectionRequest> {
    let (name, version) = match selector {
        0 => (SelectionNameClass::Null, SelectionVersionClass::Null),
        1 => (
            SelectionNameClass::ExactStandard,
            SelectionVersionClass::Null,
        ),
        2 => (
            SelectionNameClass::ExactStandard,
            SelectionVersionClass::V3_0,
        ),
        3 => (
            SelectionNameClass::ExactStandard,
            SelectionVersionClass::V3_1,
        ),
        4 => (
            SelectionNameClass::ExactStandard,
            SelectionVersionClass::V3_2,
        ),
        _ => return None,
    };
    Some(SelectionRequest {
        name,
        version,
        flags,
    })
}

pub(super) fn selection_result_readable(result: &SelectionRequest) -> bool {
    !matches!(
        (result.name, result.version),
        (SelectionNameClass::Null | SelectionNameClass::Unreadable, _)
            | (
                _,
                SelectionVersionClass::Null | SelectionVersionClass::Unreadable
            )
    )
}

pub(super) fn selection_table_names(version: Version) -> Vec<&'static str> {
    let cryptoki_version = cryptoki_sys::CK_VERSION {
        major: version.major,
        minor: version.minor,
    };
    let spans = match tables_for(Surface::StandardInterface {
        version: cryptoki_version,
    }) {
        TableSet::Walk(spans) | TableSet::WalkKnownPrefix(spans) => spans,
        TableSet::Refuse => {
            let TableSet::Walk(spans) = tables_for(Surface::LegacyFunctionList {
                version: cryptoki_sys::CK_VERSION {
                    major: 2,
                    minor: 40,
                },
            }) else {
                unreachable!("fixed common ABI catalogue");
            };
            spans
        }
    };
    spans
        .iter()
        .flat_map(|span| span.fields().iter().map(|field| field.name))
        .collect()
}

#[derive(Clone, Copy, PartialEq, Eq)]
pub(super) enum SelectionMetadata {
    Observed,
    Unavailable,
    Changed,
}

pub(super) fn selection_table_metadata(
    evidence: &SelectionEvidence,
    table: &SelectionTable,
) -> SelectionMetadata {
    let WalkOutcome::Unreadable { detail } = &table.walk else {
        return SelectionMetadata::Observed;
    };
    let references: Vec<_> = evidence
        .queries
        .iter()
        .filter(|query| query.selection_table == Some(table.id))
        .collect();
    if references.is_empty()
        || !references.iter().all(|query| {
            query.rv == 0
                && query.authority == SelectionAuthority::SelectionCountOnly
                && query.helper_failure == Some(SelectionFailure::UnreadableVersion)
                && query.inventory_matches.is_empty()
        })
    {
        return SelectionMetadata::Observed;
    }
    if table.version == (Version { major: 0, minor: 0 })
        && detail.starts_with("version header unreadable:")
        && references.iter().all(|query| {
            query
                .result
                .is_some_and(|result| result.version == SelectionVersionClass::Unreadable)
        })
    {
        return SelectionMetadata::Unavailable;
    }
    if detail.starts_with("version metadata changed:")
        && references.iter().all(|query| {
            query
                .result
                .is_some_and(|result| selection_version_matches(table.version, result.version))
        })
    {
        return SelectionMetadata::Changed;
    }
    SelectionMetadata::Observed
}

pub fn selection_table_inventory_incomplete(
    evidence: &SelectionEvidence,
    table: &SelectionTable,
) -> bool {
    table.functions.len() != selection_table_names(table.version).len()
        || (!matches!(table.walk, WalkOutcome::Full | WalkOutcome::KnownPrefix)
            && selection_table_metadata(evidence, table) == SelectionMetadata::Observed)
        || table.functions.iter().any(|function| {
            !matches!(
                function.resolution,
                Resolution::Resolved { .. } | Resolution::NullPointer
            )
        })
}

/// Naming stays at the existing fixed-query witness strength; count-only
/// observation admission is deliberately independent of this predicate.
pub fn selection_table_name_authorized(manifest: &Manifest, table_id: u8) -> bool {
    if manifest
        .selection_evidence
        .tables
        .iter()
        .find(|table| table.id == table_id)
        .is_none_or(|table| {
            selection_table_metadata(&manifest.selection_evidence, table)
                != SelectionMetadata::Observed
        })
    {
        return false;
    }
    manifest.selection_evidence.queries.iter().any(|query| {
        query.selection_table == Some(table_id)
            && query.authority == SelectionAuthority::SelectionCountOnly
            && query.request.name == SelectionNameClass::ExactStandard
            && query.result.is_some_and(|result| {
                result.name == SelectionNameClass::ExactStandard
                    && matches!(
                        result.version,
                        SelectionVersionClass::V3_0
                            | SelectionVersionClass::V3_1
                            | SelectionVersionClass::V3_2
                    )
                    && matches!(result.flags, 0 | 1)
            })
    })
}

pub(super) fn selection_version_matches(version: Version, class: SelectionVersionClass) -> bool {
    let expected = match (version.major, version.minor) {
        (2, 40) => SelectionVersionClass::V2_40,
        (3, 0) => SelectionVersionClass::V3_0,
        (3, 1) => SelectionVersionClass::V3_1,
        (3, 2) => SelectionVersionClass::V3_2,
        _ => SelectionVersionClass::Other,
    };
    class == expected
}

pub(super) fn selection_name_agrees(result: &SelectionResult, surface: &SurfaceRecord) -> bool {
    let SurfaceSource::Interface {
        raw_name_hex,
        name_error,
        ..
    } = &surface.source
    else {
        return false;
    };
    let surface_name = if name_error.is_some() {
        SelectionNameClass::Unreadable
    } else if raw_name_hex.as_deref() == Some("504b4353203131") {
        SelectionNameClass::ExactStandard
    } else if raw_name_hex.is_some() {
        SelectionNameClass::Other
    } else {
        SelectionNameClass::Null
    };
    !matches!(
        result.name,
        SelectionNameClass::Null | SelectionNameClass::Unreadable
    ) && result.name == surface_name
}

pub(super) fn selection_version_agrees(result: &SelectionResult, surface: &SurfaceRecord) -> bool {
    let surface_version = match surface.version {
        Some(version) => match (version.major, version.minor) {
            (2, 40) => SelectionVersionClass::V2_40,
            (3, 0) => SelectionVersionClass::V3_0,
            (3, 1) => SelectionVersionClass::V3_1,
            (3, 2) => SelectionVersionClass::V3_2,
            _ => SelectionVersionClass::Other,
        },
        None if matches!(surface.walk, WalkOutcome::Unreadable { .. }) => {
            SelectionVersionClass::Unreadable
        }
        None => SelectionVersionClass::Null,
    };
    !matches!(
        result.version,
        SelectionVersionClass::Null | SelectionVersionClass::Unreadable
    ) && result.version == surface_version
}

pub fn selection_surface_usable(surface: &SurfaceRecord) -> bool {
    if !surface_function_inventory_complete(surface) {
        return false;
    }
    let Some(version) = surface.version else {
        return false;
    };
    let version = cryptoki_sys::CK_VERSION {
        major: version.major,
        minor: version.minor,
    };
    let source = match surface.source {
        SurfaceSource::LegacyFunctionList => Surface::LegacyFunctionList { version },
        SurfaceSource::Interface { .. } => Surface::StandardInterface { version },
    };
    if matches!(tables_for(source), TableSet::Refuse) {
        return false;
    }
    matches!(surface.walk, WalkOutcome::Full | WalkOutcome::KnownPrefix)
}

pub(super) fn validate_selection_table(
    table: &SelectionTable,
    evidence: &SelectionEvidence,
    object_ids: &BTreeSet<u32>,
    problems: &mut Vec<String>,
) {
    if table.id as usize >= MAX_SELECTION_TABLES {
        problems.push(format!("selection table id {} is out of range", table.id));
    }
    if matches!(table.walk, WalkOutcome::Refused | WalkOutcome::NotWalked) {
        problems.push(format!(
            "selection table {} has no acquired function inventory",
            table.id
        ));
    }
    if table.semantic_authorized {
        problems.push(format!(
            "selection table {} cannot authorize semantic decoding",
            table.id
        ));
    }
    let expected = selection_table_names(table.version);
    let metadata = selection_table_metadata(evidence, table);
    let actual: Vec<&str> = table
        .functions
        .iter()
        .map(|function| function.name.as_str())
        .collect();
    if expected.get(..actual.len()) != Some(actual.as_slice()) {
        problems.push(format!(
            "selection table {} does not match its canonical function layout",
            table.id
        ));
    }
    if let WalkOutcome::Unreadable { detail } = &table.walk {
        bounded("selection walk error", detail, MAX_DETAIL_BYTES, problems);
        if detail.trim().is_empty()
            || (actual.len() >= expected.len() && metadata == SelectionMetadata::Observed)
        {
            problems.push(format!(
                "selection table {} has an invalid unreadable prefix",
                table.id
            ));
        }
        if metadata == SelectionMetadata::Observed
            && (detail.starts_with("version header unreadable:")
                || detail.starts_with("version metadata changed:"))
        {
            problems.push(format!(
                "selection table {} has inconsistent version-metadata evidence",
                table.id
            ));
        }
    }
    if matches!(table.walk, WalkOutcome::Full) && actual.len() != expected.len() {
        problems.push(format!(
            "selection table {} full walk is shorter than its bounded layout",
            table.id
        ));
    }
    if table.functions.len() > 104 {
        problems.push(format!(
            "selection table {} has too many functions",
            table.id
        ));
    }
    for function in &table.functions {
        bounded("selection function name", &function.name, 128, problems);
        match &function.resolution {
            Resolution::NullPointer | Resolution::NonFileBacked | Resolution::Unmapped => {}
            Resolution::Resolved { object, .. } if object_ids.contains(object) => {}
            Resolution::Resolved { object, .. } => problems.push(format!(
                "selection function {} refers to missing object {}",
                function.name, object
            )),
            Resolution::UnusableFile { reason, path_hex } => {
                bounded(
                    "selection unusable-file reason",
                    reason,
                    MAX_DETAIL_BYTES,
                    problems,
                );
                if path_hex.len() > MAX_PATH_BYTES * 2 || !valid_hex(path_hex) {
                    problems.push("selection unusable file has invalid path_hex".into());
                }
            }
        }
    }
}

pub(super) fn validate_selection_evidence(
    evidence: &SelectionEvidence,
    surfaces: &[SurfaceRecord],
    object_ids: &BTreeSet<u32>,
    problems: &mut Vec<String>,
) {
    if evidence.tables.len() > MAX_SELECTION_TABLES {
        problems.push(format!(
            "manifest has {} selection tables; limit is {MAX_SELECTION_TABLES}",
            evidence.tables.len()
        ));
    }
    let mut table_ids = BTreeSet::new();
    for table in &evidence.tables {
        if !table_ids.insert(table.id) {
            problems.push(format!("duplicate selection table id {}", table.id));
        }
        validate_selection_table(table, evidence, object_ids, problems);
    }

    match evidence.acquisition {
        SelectionAcquisition::ExportAbsent | SelectionAcquisition::ExportOutsideModule => {
            if !evidence.queries.is_empty() {
                problems.push("zero-call selection acquisition has queries".into());
            }
            if !evidence.tables.is_empty() {
                problems.push("zero-call selection acquisition has tables".into());
            }
            if evidence.selection_truncated {
                problems.push("zero-call selection acquisition is truncated".into());
            }
            return;
        }
        SelectionAcquisition::Queried if evidence.queries.len() != SELECTION_QUERIES => {
            problems.push(format!(
                "queried selection acquisition requires exactly {SELECTION_QUERIES} queries"
            ));
        }
        SelectionAcquisition::Queried => {}
    }

    let mut referenced_tables = BTreeSet::new();
    let mut pair_authority = BTreeMap::<(SelectionVersionClass, u64), u8>::new();
    let mut conflict_pair = false;
    for (position, query) in evidence.queries.iter().enumerate() {
        let expected_selector = (position / 2) as u8;
        let expected_flags = (position % 2) as u64;
        if query.selector != expected_selector {
            problems.push(format!(
                "selection query {position} has selector {}; expected {expected_selector}",
                query.selector
            ));
        }
        if query.request
            != selection_request(query.selector, query.request.flags).unwrap_or(SelectionRequest {
                name: SelectionNameClass::Unreadable,
                version: SelectionVersionClass::Unreadable,
                flags: query.request.flags,
            })
        {
            problems.push(format!(
                "selection query {position} has an invalid selector"
            ));
        }
        if query.request.flags != expected_flags {
            problems.push(format!(
                "selection query {position} has flags {}; expected {expected_flags}",
                query.request.flags
            ));
        }
        let mut previous_surface = None;
        for found in &query.inventory_matches {
            let Some(surface) = surfaces.get(found.surface) else {
                problems.push(format!(
                    "selection query {position} refers to missing surface {}",
                    found.surface
                ));
                previous_surface = Some(found.surface);
                continue;
            };
            if !selection_surface_usable(surface) {
                problems.push(format!(
                    "selection query {position} refers to unavailable inventory surface {}",
                    found.surface
                ));
            }
            if previous_surface.is_some_and(|previous| found.surface <= previous) {
                problems.push(format!(
                    "selection query {position} contains duplicate or unsorted surfaces"
                ));
            }
            previous_surface = Some(found.surface);
            if let Some(result) = query.result.as_ref() {
                if found.name_agrees != selection_name_agrees(result, surface) {
                    problems.push(format!(
                        "selection query {position} has incorrect name agreement"
                    ));
                }
                if found.version_agrees != selection_version_agrees(result, surface) {
                    problems.push(format!(
                        "selection query {position} has incorrect version agreement"
                    ));
                }
            }
        }
        if query.inventory_matches.len() > MAX_SELECTION_MATCHES {
            problems.push(format!(
                "selection query {position} has more than {MAX_SELECTION_MATCHES} inventory matches"
            ));
        }
        match query.rv {
            0 => {
                let Some(result) = query.result else {
                    if !matches!(
                        query.helper_failure,
                        Some(
                            SelectionFailure::NullOutput
                                | SelectionFailure::UnreadableInterface
                                | SelectionFailure::ProviderChanged,
                        )
                    ) {
                        problems.push(format!(
                            "successful selection query {position} has no result"
                        ));
                    }
                    if !query.inventory_matches.is_empty()
                        || query.selection_table.is_some()
                        || !matches!(query.authority, SelectionAuthority::None)
                    {
                        problems.push(format!(
                            "successful selection query {position} has null result cross-fields"
                        ));
                    }
                    continue;
                };
                if query.helper_failure.is_some()
                    && !matches!(
                        query.authority,
                        SelectionAuthority::None | SelectionAuthority::SelectionCountOnly
                    )
                {
                    problems.push(format!(
                        "selection query {position} with helper failure has authority"
                    ));
                }
                match query.helper_failure {
                    Some(SelectionFailure::NullOutput | SelectionFailure::UnreadableInterface) => {
                        problems.push(format!(
                            "selection query {position} has an invalid helper failure for a result"
                        ));
                    }
                    Some(SelectionFailure::UnreadableName)
                        if !matches!(
                            result.name,
                            SelectionNameClass::Null | SelectionNameClass::Unreadable
                        ) =>
                    {
                        problems.push(format!(
                            "selection query {position} unreadable-name failure disagrees with result"
                        ));
                    }
                    Some(SelectionFailure::UnreadableVersion)
                        if result.version != SelectionVersionClass::Unreadable
                            && !query
                                .selection_table
                                .and_then(|id| evidence.tables.iter().find(|table| table.id == id))
                                .is_some_and(|table| {
                                    selection_table_metadata(evidence, table)
                                        == SelectionMetadata::Changed
                                }) =>
                    {
                        problems.push(format!(
                            "selection query {position} unreadable-version failure disagrees with result"
                        ));
                    }
                    Some(SelectionFailure::UnreadableTable)
                        if !matches!(
                            result.version,
                            SelectionVersionClass::Null
                                | SelectionVersionClass::V2_40
                                | SelectionVersionClass::Other
                                | SelectionVersionClass::V3_0
                                | SelectionVersionClass::V3_1
                                | SelectionVersionClass::V3_2
                        ) =>
                    {
                        problems.push(format!(
                            "selection query {position} unreadable-table failure disagrees with result"
                        ));
                    }
                    Some(SelectionFailure::OutsideProvider | SelectionFailure::ProviderChanged)
                        if query.selection_table.is_some() =>
                    {
                        problems.push(format!(
                            "selection query {position} helper failure has a selection table"
                        ));
                    }
                    _ => {}
                }
                if let Some(table_id) = query.selection_table {
                    let Some(table) = evidence.tables.iter().find(|table| table.id == table_id)
                    else {
                        problems.push(format!(
                            "selection query {position} refers to missing table {table_id}"
                        ));
                        continue;
                    };
                    if !query.inventory_matches.is_empty()
                        || !matches!(query.authority, SelectionAuthority::SelectionCountOnly)
                        || matches!(
                            query.helper_failure,
                            Some(
                                SelectionFailure::NullOutput
                                    | SelectionFailure::UnreadableInterface
                                    | SelectionFailure::ProviderChanged
                                    | SelectionFailure::OutsideProvider
                            )
                        )
                    {
                        problems.push(format!(
                            "selection query {position} has invalid selection-table authority"
                        ));
                    }
                    if !(selection_version_matches(table.version, result.version)
                        || (selection_table_metadata(evidence, table)
                            == SelectionMetadata::Unavailable
                            && result.version == SelectionVersionClass::Unreadable))
                    {
                        problems.push(format!(
                            "selection query {position} table version disagrees with result"
                        ));
                    }
                    referenced_tables.insert(table_id);
                    let pair = (result.version, result.flags);
                    if let Some(previous) = pair_authority.insert(pair, table_id)
                        && previous != table_id
                    {
                        conflict_pair = true;
                    }
                } else if matches!(query.authority, SelectionAuthority::Inventory)
                    && (query.inventory_matches.is_empty()
                        || query.helper_failure.is_some()
                        || !selection_result_readable(&result))
                {
                    problems.push(format!(
                        "selection query {position} has invalid inventory authority"
                    ));
                } else if !query.inventory_matches.is_empty()
                    && query.helper_failure.is_none()
                    && selection_result_readable(&result)
                    && !matches!(query.authority, SelectionAuthority::Inventory)
                {
                    problems.push(format!(
                        "selection query {position} has matches without inventory authority"
                    ));
                } else if matches!(query.authority, SelectionAuthority::SelectionCountOnly) {
                    problems.push(format!(
                        "selection query {position} has count-only authority without a table"
                    ));
                } else if query.helper_failure.is_none()
                    && query.inventory_matches.is_empty()
                    && query.request.name == SelectionNameClass::ExactStandard
                    && result.name == SelectionNameClass::ExactStandard
                    && matches!(
                        result.version,
                        SelectionVersionClass::V3_0
                            | SelectionVersionClass::V3_1
                            | SelectionVersionClass::V3_2
                    )
                    && matches!(result.flags, 0 | 1)
                {
                    let pair = (result.version, result.flags);
                    if pair_authority.contains_key(&pair) {
                        conflict_pair = true;
                    } else {
                        problems.push(format!(
                            "selection query {position} has unexplained selection truncation or conflict"
                        ));
                    }
                }
            }
            _ => {
                if query.result.is_some()
                    || !query.inventory_matches.is_empty()
                    || query.selection_table.is_some()
                    || query.helper_failure.is_some()
                    || !matches!(query.authority, SelectionAuthority::None)
                {
                    problems.push(format!(
                        "nonzero selection query {position} has success-only fields"
                    ));
                }
            }
        }
    }
    for table in &evidence.tables {
        if !referenced_tables.contains(&table.id) {
            problems.push(format!("selection table {} is orphaned", table.id));
        }
    }
    if conflict_pair && !evidence.selection_truncated {
        problems.push("selection semantic-pair conflict is not truncated".into());
    }
    if evidence
        .tables
        .iter()
        .any(|table| selection_table_inventory_incomplete(evidence, table))
        && !evidence.selection_truncated
    {
        problems.push("incomplete selection table is not marked truncated".into());
    }
    if evidence.selection_truncated
        && !conflict_pair
        && !evidence
            .queries
            .iter()
            .any(|query| query.inventory_matches.len() == MAX_SELECTION_MATCHES)
        && !evidence
            .tables
            .iter()
            .any(|table| selection_table_inventory_incomplete(evidence, table))
    {
        problems
            .push("selection truncation has no bounded alias or semantic conflict evidence".into());
    }
}
