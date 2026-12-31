//! SPDX-License-Identifier: GPL-3.0-or-later
//! SPDX-FileCopyrightText: 2026 Denis Mingulov
//! Structural validation of `p11scope-manifest/6` documents, shared by
//! `p11scope` (reader) and `p11scope-manifest` (writer): the script
//! refuses to write a manifest the observer would reject. Moved from
//! `src/manifest_input.rs` unchanged; the observer re-exports it there.

use crate::identity::{IdentityKind, ObjectIdentity};
use crate::manifest::*;
use p11scope_file_functions::{GETTERS, function_id, getter_kind};
use pkcs11_module::{Surface, TableSet, tables_for};
use std::collections::{BTreeMap, BTreeSet};
use std::path::Path;

pub use self::selection::*;

mod selection;

pub const MAX_MANIFEST_BYTES: u64 = 16 * 1024 * 1024;
pub const MAX_OBJECTS: usize = 512;
const MAX_SURFACES: usize = 257; // legacy + the shared acquisition cap
const MAX_FUNCTIONS: usize = 32_768;
const MAX_PATH_BYTES: usize = 4096;
const MAX_DETAIL_BYTES: usize = 4096;
/// A getter can stand at several places (the three names of NSS, two files of
/// one program with a static function of the same name).
const MAX_GETTERS: usize = 64;
const MAX_SELECTION_TABLES: usize = 10;
const MAX_SELECTION_MATCHES: usize = 16;
const SELECTION_QUERIES: usize = 10;

fn bounded(label: &str, value: &str, limit: usize, problems: &mut Vec<String>) {
    if value.len() > limit {
        problems.push(format!(
            "{label} is {} bytes; limit is {limit}",
            value.len()
        ));
    }
}

fn valid_hex(value: &str) -> bool {
    value.len().is_multiple_of(2) && value.bytes().all(|byte| byte.is_ascii_hexdigit())
}

fn validate_identity(label: &str, identity: &ObjectIdentity, problems: &mut Vec<String>) {
    match (
        &identity.kind,
        &identity.value,
        &identity.sha256,
        identity.reusable,
    ) {
        (IdentityKind::GnuBuildId, Some(value), Some(sha256), true) => {
            if value.is_empty() || value.len() > 128 || !valid_hex(value) {
                problems.push(format!("{label} has an invalid GNU build-id"));
            }
            if sha256.len() != 64 || !valid_hex(sha256) {
                problems.push(format!("{label} has an invalid content SHA-256"));
            }
        }
        (IdentityKind::Sha256, Some(value), Some(sha256), true) => {
            if value.len() != 64 || !valid_hex(value) || value != sha256 {
                problems.push(format!("{label} has an invalid SHA-256 identity"));
            }
        }
        _ => problems.push(format!(
            "{label} identity is not reusable and has no mandatory whole-file SHA-256"
        )),
    }
    if let Some(note) = &identity.note {
        bounded("identity note", note, MAX_DETAIL_BYTES, problems);
    }
}

/// Which function fields a table of `source` is read and checked with, the
/// same for the helper that writes a manifest and the reader of one. The
/// typed getter supplies all 68 bounded legacy positions independently of its
/// label, so a table of an unknown version keeps that common ABI as a known
/// prefix. Never `Refuse`.
pub fn inventory_tables(source: Surface) -> TableSet {
    // This selects the fixed common catalogue, never replacement metadata.
    let TableSet::Walk(spans) = tables_for(Surface::LegacyFunctionList {
        version: cryptoki_sys::CK_VERSION {
            major: 2,
            minor: 40,
        },
    }) else {
        unreachable!("the legacy ABI has a bounded field catalogue");
    };
    match (source, tables_for(source)) {
        (Surface::LegacyFunctionList { .. }, TableSet::Walk(_)) => TableSet::Walk(spans),
        (Surface::LegacyFunctionList { .. }, _) | (_, TableSet::Refuse) => {
            TableSet::WalkKnownPrefix(spans)
        }
        (_, selected) => selected,
    }
}

/// The names of the fields of [`inventory_tables`]. A surface without an
/// interface version has the legacy layout.
fn table_names(interface: Option<Version>) -> Vec<&'static str> {
    let source = match interface {
        Some(version) => Surface::StandardInterface {
            version: cryptoki_sys::CK_VERSION {
                major: version.major,
                minor: version.minor,
            },
        },
        None => Surface::LegacyFunctionList {
            version: cryptoki_sys::CK_VERSION {
                major: 2,
                minor: 40,
            },
        },
    };
    let (TableSet::Walk(spans) | TableSet::WalkKnownPrefix(spans)) = inventory_tables(source)
    else {
        unreachable!("an inventory table is never refused");
    };
    spans
        .iter()
        .flat_map(|span| span.fields().iter().map(|field| field.name))
        .collect()
}

fn expected_surface(surface: &SurfaceRecord) -> Vec<&'static str> {
    table_names(
        surface
            .version
            .filter(|_| matches!(surface.source, SurfaceSource::Interface { .. })),
    )
}

/// Function-word completeness for a structurally validated surface. An
/// unreadable metadata header is independent of the observed ordinal extent.
pub fn surface_function_inventory_complete(surface: &SurfaceRecord) -> bool {
    if matches!(surface.source, SurfaceSource::Symbols) {
        // It is no table, so no field of one can be missing.
        return matches!(surface.acquisition, Acquisition::Ok);
    }
    matches!(surface.acquisition, Acquisition::Ok)
        && surface.functions.len() == expected_surface(surface).len()
        && match surface.walk {
            WalkOutcome::Full | WalkOutcome::KnownPrefix => true,
            WalkOutcome::Unreadable { .. } => surface.version.is_none(),
            WalkOutcome::Refused | WalkOutcome::NotWalked => false,
        }
}

/// Whether a table with the walk label of [`effective_surface_walk`] was read
/// whole. That a version could not be read is a fact of its own: it takes no
/// function away.
pub fn walk_read_the_table(walk: &str) -> bool {
    walk.strip_suffix(NO_VERSION).unwrap_or(walk) == "full"
}

const NO_VERSION: &str = "; version metadata unavailable";

/// Normalize obsolete `Full` claims without dropping their observed prefix.
pub fn effective_surface_walk(surface: &SurfaceRecord) -> String {
    if matches!(surface.source, SurfaceSource::Symbols) {
        return walk_name(&surface.walk).into();
    }
    let normalized_prefix = matches!(surface.walk, WalkOutcome::Full)
        && surface.functions.len() < expected_surface(surface).len();
    let mut label = match &surface.walk {
        WalkOutcome::Full if normalized_prefix => "known_prefix".into(),
        WalkOutcome::Unreadable { detail } => format!("unreadable: {detail}"),
        walk => walk_name(walk).into(),
    };
    if surface.version.is_none()
        && matches!(surface.walk, WalkOutcome::Full | WalkOutcome::KnownPrefix)
    {
        label.push_str(NO_VERSION);
    }
    label
}

fn walk_name(walk: &WalkOutcome) -> &'static str {
    match walk {
        WalkOutcome::Full => "full",
        WalkOutcome::KnownPrefix => "known_prefix",
        WalkOutcome::Refused => "refused",
        WalkOutcome::NotWalked => "not_walked",
        WalkOutcome::Unreadable { .. } => "unreadable",
    }
}

/// Getter records: each a getter that is known by its name, resolved inside the
/// `module_path` object, at a location no other getter shares. A getter
/// named beside a walked surface or selection table must agree with that
/// walk's own record of the same function, so two claims about one name
/// can never disagree inside one manifest.
fn validate_getters(m: &Manifest, object_ids: &BTreeSet<u32>, problems: &mut Vec<String>) {
    if m.getters.len() > MAX_GETTERS {
        problems.push(format!(
            "manifest has {} getters; limit is {MAX_GETTERS}",
            m.getters.len()
        ));
        return;
    }
    let module_object = m
        .objects
        .iter()
        .find(|object| object.path == m.module_path)
        .map(|object| object.id);
    let mut locations = BTreeSet::new();
    for getter in &m.getters {
        bounded("getter name", &getter.name, 128, problems);
        if getter_kind(&getter.name).is_none() || getter.name.contains('@') {
            problems.push(format!(
                "getter {:?} is not one of {}",
                getter.name,
                GETTERS.map(|(name, _)| name).join(", ")
            ));
        }
        let Resolution::Resolved {
            object,
            file_offset,
        } = getter.resolution
        else {
            // A place that cannot be hooked stays with its reason.
            if !matches!(getter.resolution, Resolution::UnusableFile { .. }) {
                problems.push(format!("getter {} must be resolved", getter.name));
            }
            continue;
        };
        if !object_ids.contains(&object) {
            problems.push(format!(
                "getter {} refers to missing object id {object}",
                getter.name
            ));
        } else if module_object != Some(object) {
            // The module is the provider the getter's table belongs to:
            // its owner, its module ID and its interface fact.
            problems.push(format!(
                "getter {} resolves outside the module (object {object}); \
                 a getter must locate code in the module's own object",
                getter.name
            ));
        }
        // One code location hooks one return: two names there would be two
        // hooks publishing one table under an aliased slot.
        if !locations.insert((object, file_offset)) {
            problems.push(format!(
                "getter {} shares its location (object {object}, offset {file_offset:#x}) with another getter",
                getter.name
            ));
        }
        // Every walked record of the same function counts: a surface's
        // and a selection table's alike.
        let disagreeing = m
            .surfaces
            .iter()
            .filter(|surface| !matches!(surface.source, SurfaceSource::Symbols))
            .flat_map(|surface| &surface.functions)
            .chain(
                m.selection_evidence
                    .tables
                    .iter()
                    .flat_map(|table| &table.functions),
            )
            .filter(|function| function.name == getter.name)
            .any(|function| {
                !matches!(
                    function.resolution,
                    Resolution::Resolved { object: other_object, file_offset: other_offset }
                        if other_object == object && other_offset == file_offset
                )
            });
        if disagreeing {
            problems.push(format!(
                "getter {} disagrees with the surface or selection-table record of the same function",
                getter.name
            ));
        }
    }
}

/// The records of a surface from symbols: each name is a standard function, each
/// place is named once, and a name is not both found and not found.
fn validate_places(records: &[FunctionRecord], problems: &mut Vec<String>) {
    let (mut places, mut found, mut unusable) = (BTreeSet::new(), BTreeSet::new(), BTreeSet::new());
    let mut nameless = BTreeSet::new();
    for record in records {
        let name = record.name.as_str();
        if function_id(name).is_none() {
            problems.push(format!("{name:?} is not a standard function"));
        }
        let new = match record.resolution {
            Resolution::Resolved {
                object,
                file_offset,
            } => {
                found.insert(name);
                places.insert((name, object, file_offset))
            }
            Resolution::NoSymbol => nameless.insert(name),
            _ => unusable.insert(name),
        };
        if !new {
            problems.push(format!("{name} names one place twice"));
        }
    }
    for name in nameless
        .iter()
        .filter(|n| found.contains(*n) || unusable.contains(*n))
    {
        problems.push(format!("{name} is both found and not found"));
    }
}

pub fn validate_structure(m: &Manifest) -> Vec<String> {
    let mut problems = Vec::new();
    if m.schema != SCHEMA {
        problems.push(format!("manifest schema {:?} is not {SCHEMA:?}", m.schema));
    }
    bounded("module path", &m.module_path, MAX_PATH_BYTES, &mut problems);
    if !Path::new(&m.module_path).is_absolute() {
        problems.push("module path must be absolute".into());
    }
    if m.objects.is_empty() || m.objects.len() > MAX_OBJECTS {
        problems.push(format!(
            "manifest has {} objects; expected 1..={MAX_OBJECTS}",
            m.objects.len()
        ));
    }
    if m.surfaces.len() > MAX_SURFACES {
        problems.push(format!(
            "manifest has {} surfaces; limit is {MAX_SURFACES}",
            m.surfaces.len()
        ));
    }
    if m.vendor_interfaces.len() > 256 {
        problems.push(format!(
            "manifest has {} vendor interfaces; limit is 256",
            m.vendor_interfaces.len()
        ));
    }
    if m.alias_groups.len() > MAX_OBJECTS {
        problems.push(format!(
            "manifest has too many alias groups: {}",
            m.alias_groups.len()
        ));
    }

    let mut object_ids = BTreeSet::new();
    let mut object_paths = BTreeSet::new();
    for (position, object) in m.objects.iter().enumerate() {
        bounded("object path", &object.path, MAX_PATH_BYTES, &mut problems);
        if !Path::new(&object.path).is_absolute() {
            problems.push(format!("object {} path must be absolute", object.id));
        }
        if object.id as usize != position {
            problems.push(format!(
                "object ids must be dense: position {position} has id {}",
                object.id
            ));
        }
        if !object_ids.insert(object.id) {
            problems.push(format!("duplicate object id {}", object.id));
        }
        if !object_paths.insert(object.path.as_str()) {
            problems.push(format!("duplicate object path {:?}", object.path));
        }
        validate_identity(
            &format!("object {}", object.id),
            &object.identity,
            &mut problems,
        );
    }
    if m.objects
        .first()
        .is_some_and(|object| object.path != m.module_path)
    {
        problems.push("object id 0 path must equal module_path".into());
    }

    if m.provenance_objects.is_empty() || m.provenance_objects.len() > MAX_OBJECTS {
        problems.push(format!(
            "manifest has {} provenance objects; expected 1..={MAX_OBJECTS}",
            m.provenance_objects.len()
        ));
    }
    let mut provenance_keys = BTreeSet::new();
    let mut provenance_paths = BTreeSet::new();
    for object in &m.provenance_objects {
        bounded(
            "provenance object path",
            &object.path,
            MAX_PATH_BYTES,
            &mut problems,
        );
        if !Path::new(&object.path).is_absolute() {
            problems.push(format!(
                "provenance object path must be absolute: {:?}",
                object.path
            ));
        }
        if object.inode == 0 {
            problems.push(format!(
                "provenance object {:?} has a zero inode",
                object.path
            ));
        }
        if !provenance_keys.insert((object.device_major, object.device_minor, object.inode)) {
            problems.push("duplicate provenance device/inode".into());
        }
        if !provenance_paths.insert(object.path.as_str()) {
            problems.push(format!(
                "duplicate provenance object path {:?}",
                object.path
            ));
        }
        validate_identity(
            &format!("provenance object {:?}", object.path),
            &object.identity,
            &mut problems,
        );
    }
    for object in &m.objects {
        let Some(sha256) = object.identity.sha256.as_deref() else {
            // `validate_identity` already gives the precise unusable-identity
            // diagnostic. Provenance relation is meaningful only for a digest.
            continue;
        };
        if let Some(provenance) = m
            .provenance_objects
            .iter()
            .find(|provenance| provenance.path == object.path)
        {
            if provenance.identity.sha256.as_deref() != Some(sha256) {
                problems.push(format!(
                    "object {} and its path-matched provenance object have different identities",
                    object.id
                ));
            }
            continue;
        }
        let matches = m
            .provenance_objects
            .iter()
            .filter(|provenance| provenance.identity.sha256.as_deref() == Some(sha256))
            .count();
        match matches {
            0 => problems.push(format!(
                "object {} identity is absent from the executable provenance closure",
                object.id
            )),
            1 => {}
            _ => problems.push(format!(
                "object {} identity matches multiple provenance objects without an exact path",
                object.id
            )),
        }
    }

    let mut legacy_seen = false;
    let mut symbols_seen = false;
    let mut interface_indices = BTreeSet::new();
    let mut total_functions = 0usize;
    for (surface_index, surface) in m.surfaces.iter().enumerate() {
        if let Acquisition::Error { detail } = &surface.acquisition {
            bounded(
                "surface acquisition error",
                detail,
                MAX_DETAIL_BYTES,
                &mut problems,
            );
        }
        if let WalkOutcome::Unreadable { detail } = &surface.walk {
            if detail.trim().is_empty() {
                problems.push(format!(
                    "surface {surface_index} unreadable walk has no detail"
                ));
            }
            bounded(
                "surface walk error",
                detail,
                MAX_DETAIL_BYTES,
                &mut problems,
            );
        }
        match &surface.source {
            SurfaceSource::Symbols => {
                if symbols_seen {
                    problems.push("manifest contains more than one surface from symbols".into());
                }
                symbols_seen = true;
                if !matches!(surface.acquisition, Acquisition::Ok)
                    || !matches!(surface.walk, WalkOutcome::Full)
                    || surface.version.is_some()
                {
                    problems.push("a surface from symbols is ok, full and without version".into());
                }
            }
            SurfaceSource::LegacyFunctionList => {
                if legacy_seen {
                    problems.push(
                        "manifest contains more than one legacy function-list surface".into(),
                    );
                }
                legacy_seen = true;
                if matches!(surface.acquisition, Acquisition::Empty) {
                    problems.push("legacy acquisition cannot be empty".into());
                }
            }
            SurfaceSource::Interface {
                index,
                raw_name_hex,
                name_lossy,
                name_error,
                classification,
                ..
            } => {
                if *index >= 256 || !interface_indices.insert(*index) {
                    problems.push(format!("invalid or duplicate interface index {index}"));
                }
                if !matches!(surface.acquisition, Acquisition::Ok) {
                    problems.push(format!("interface {index} acquisition must be ok"));
                }
                if let Some(raw) = raw_name_hex
                    && (raw.len() > 512 || !valid_hex(raw))
                {
                    problems.push(format!("interface {index} has invalid raw_name_hex"));
                }
                if let Some(name) = name_lossy {
                    bounded("interface name", name, 768, &mut problems);
                }
                if let Some(error) = name_error {
                    bounded(
                        "interface name error",
                        error,
                        MAX_DETAIL_BYTES,
                        &mut problems,
                    );
                }
                let exact_raw = raw_name_hex
                    .as_deref()
                    .is_some_and(|raw| raw.eq_ignore_ascii_case("504b4353203131"));
                match classification {
                    InterfaceClassification::ExactStandard
                        if !exact_raw
                            || name_lossy.as_deref() != Some("PKCS 11")
                            || name_error.is_some() =>
                    {
                        problems.push(format!(
                            "interface {index} exact_standard classification disagrees with its recorded name"
                        ));
                    }
                    InterfaceClassification::CorroboratedStandardPrefix if exact_raw => {
                        problems.push(format!(
                            "interface {index} corroborated classification is invalid for an exact standard name"
                        ));
                    }
                    InterfaceClassification::CorroboratedStandardPrefix
                        if !matches!(surface.walk, WalkOutcome::KnownPrefix) =>
                    {
                        problems.push(format!(
                            "corroborated interface {index} must record a known-prefix walk"
                        ));
                    }
                    _ => {}
                }
            }
        }
        total_functions = total_functions.saturating_add(surface.functions.len());
        if total_functions > MAX_FUNCTIONS {
            problems.push(format!(
                "manifest has more than {MAX_FUNCTIONS} function records"
            ));
            break;
        }
        for function in &surface.functions {
            bounded("function name", &function.name, 128, &mut problems);
            if let Resolution::Resolved { object, .. } = function.resolution
                && !object_ids.contains(&object)
            {
                problems.push(format!(
                    "{} refers to missing object id {object}",
                    function.name
                ));
            }
            if matches!(function.resolution, Resolution::NoSymbol)
                && !matches!(surface.source, SurfaceSource::Symbols)
            {
                problems.push(format!(
                    "{} has no symbol, which only a surface from symbols says",
                    function.name
                ));
            }
            if let Resolution::UnusableFile { reason, path_hex } = &function.resolution {
                bounded(
                    "unusable-file reason",
                    reason,
                    MAX_DETAIL_BYTES,
                    &mut problems,
                );
                if path_hex.len() > MAX_PATH_BYTES * 2 || !valid_hex(path_hex) {
                    problems.push(format!("{} has invalid unusable path hex", function.name));
                }
            }
        }

        if !matches!(surface.acquisition, Acquisition::Ok) {
            if !surface.functions.is_empty() || !matches!(surface.walk, WalkOutcome::NotWalked) {
                problems.push(format!(
                    "surface {surface_index} acquired as non-ok must be not_walked and empty"
                ));
            }
            continue;
        }
        if matches!(surface.walk, WalkOutcome::Unreadable { .. }) {
            if !surface.functions.is_empty() {
                let expected = expected_surface(surface);
                let actual: Vec<_> = surface
                    .functions
                    .iter()
                    .map(|function| function.name.as_str())
                    .collect();
                if actual.len() > expected.len()
                    || (actual.len() == expected.len() && surface.version.is_some())
                    || expected.get(..actual.len()) != Some(actual.as_slice())
                {
                    problems.push(format!("unreadable surface {surface_index} does not match canonical partial function order"));
                }
            }
            continue;
        }
        if matches!(surface.walk, WalkOutcome::NotWalked) {
            if surface.version.is_some() || !surface.functions.is_empty() {
                problems.push(format!(
                    "not-walked surface {surface_index} must have no version or functions"
                ));
            }
            continue;
        }
        if matches!(surface.walk, WalkOutcome::Refused) {
            if !surface.functions.is_empty() {
                problems.push(format!("refused surface {surface_index} must be empty"));
            }
            continue;
        }
        if matches!(surface.source, SurfaceSource::Symbols) {
            validate_places(&surface.functions, &mut problems);
            continue;
        }
        let expected = expected_surface(surface);
        let actual: Vec<_> = surface
            .functions
            .iter()
            .map(|function| function.name.as_str())
            .collect();
        if expected.get(..actual.len()) != Some(actual.as_slice()) {
            problems.push(format!(
                "surface {surface_index} does not match canonical function order (got {}, maximum {})",
                actual.len(), expected.len()
            ));
        }
    }

    // A getter-only manifest walks no table, so it may carry no surface at
    // all; any manifest that records surfaces records the legacy one.
    if !legacy_seen && !symbols_seen && !(m.surfaces.is_empty() && !m.getters.is_empty()) {
        problems.push("manifest must contain exactly one legacy acquisition surface".into());
    }
    validate_getters(m, &object_ids, &mut problems);

    for vendor in &m.vendor_interfaces {
        if vendor.index >= 256 || !interface_indices.insert(vendor.index) {
            problems.push(format!(
                "invalid or duplicate interface index {}",
                vendor.index
            ));
        }
        if let Some(raw) = &vendor.raw_name_hex
            && (raw.len() > 512 || !valid_hex(raw))
        {
            problems.push(format!(
                "vendor interface {} has invalid raw_name_hex",
                vendor.index
            ));
        }
        for (label, value) in [
            ("vendor interface name", vendor.name_lossy.as_deref()),
            ("vendor interface name error", vendor.name_error.as_deref()),
            (
                "vendor interface version error",
                vendor.version_error.as_deref(),
            ),
        ] {
            if let Some(value) = value {
                bounded(label, value, MAX_DETAIL_BYTES, &mut problems);
            }
        }
    }
    if let Acquisition::Error { detail } = &m.interface_list {
        bounded(
            "interface-list acquisition error",
            detail,
            MAX_DETAIL_BYTES,
            &mut problems,
        );
    }
    let dense_interface_indices = interface_indices
        .iter()
        .copied()
        .eq(0..interface_indices.len());
    match m.interface_list {
        Acquisition::Ok if interface_indices.is_empty() || !dense_interface_indices => problems
            .push("successful interface-list acquisition requires dense interface indices".into()),
        Acquisition::Ok => {}
        _ if !interface_indices.is_empty() => problems.push(
            "non-successful interface-list acquisition cannot contain interface indices".into(),
        ),
        _ => {}
    }
    let alias_entries: usize = m.alias_groups.iter().map(|group| group.entries.len()).sum();
    if alias_entries > MAX_FUNCTIONS {
        problems.push(format!(
            "manifest has too many alias entries: {alias_entries}"
        ));
    }
    for group in &m.alias_groups {
        if !object_ids.contains(&group.object) {
            problems.push(format!(
                "alias group refers to missing object id {}",
                group.object
            ));
        }
        for entry in &group.entries {
            bounded("alias function name", &entry.name, 128, &mut problems);
            if entry.surface >= m.surfaces.len() {
                problems.push(format!(
                    "alias entry refers to missing surface {}",
                    entry.surface
                ));
            }
        }
    }
    validate_selection_evidence(
        &m.selection_evidence,
        &m.surfaces,
        &object_ids,
        &mut problems,
    );
    problems
}
