//! SPDX-License-Identifier: GPL-3.0-or-later
//! SPDX-FileCopyrightText: 2026 Denis Mingulov <denis@mingulov.com>
//! split-from: src/discovery/engine.rs

use super::*;

#[derive(Debug, Clone)]
pub(super) enum DecodedOccurrence {
    /// One exact decoded target occurrence, in the one keyspace every source
    /// shares: a manifest corroborating a scanned entry names the same
    /// occurrence and is counted once, as the schema requires.
    ///
    /// `name` borrows the scanner's static function name (a manifest name
    /// is owned) and `object` is shared per opened object, so re-inserting
    /// an already-known occurrence allocates nothing. Both compare by
    /// content, exactly as the owned `String`/`PinnedTimingKey` did.
    Target {
        module: plan::ModuleId,
        name: std::borrow::Cow<'static, str>,
        object: Arc<PinnedTimingKey>,
        file_offset: u64,
        occurrence: usize,
    },
    ScanSkip {
        module: plan::ModuleId,
        subject: String,
        reason: String,
        occurrence: usize,
    },
    ManifestFunction {
        module: plan::ModuleId,
        manifest: u32,
        surface: usize,
        function: usize,
    },
    Selection {
        module: plan::ModuleId,
        provider: PinnedTimingKey,
        table_file_offset: u64,
        version: (u8, u8),
        ordinal: u16,
        name: &'static str,
        object: Option<(PinnedTimingKey, u64)>,
    },
}

impl PartialEq for DecodedOccurrence {
    fn eq(&self, other: &Self) -> bool {
        match (self, other) {
            (
                Self::Target {
                    module: left_module,
                    name: left_name,
                    object: left_object,
                    file_offset: left_offset,
                    occurrence: left_occurrence,
                },
                Self::Target {
                    module: right_module,
                    name: right_name,
                    object: right_object,
                    file_offset: right_offset,
                    occurrence: right_occurrence,
                },
            ) => {
                left_module == right_module
                    && decoded_name_eq(left_name, right_name)
                    && (Arc::ptr_eq(left_object, right_object) || left_object == right_object)
                    && left_offset == right_offset
                    && left_occurrence == right_occurrence
            }
            (
                Self::ScanSkip {
                    module: left_module,
                    subject: left_subject,
                    reason: left_reason,
                    occurrence: left_occurrence,
                },
                Self::ScanSkip {
                    module: right_module,
                    subject: right_subject,
                    reason: right_reason,
                    occurrence: right_occurrence,
                },
            ) => {
                left_module == right_module
                    && left_subject == right_subject
                    && left_reason == right_reason
                    && left_occurrence == right_occurrence
            }
            (
                Self::ManifestFunction {
                    module: left_module,
                    manifest: left_manifest,
                    surface: left_surface,
                    function: left_function,
                },
                Self::ManifestFunction {
                    module: right_module,
                    manifest: right_manifest,
                    surface: right_surface,
                    function: right_function,
                },
            ) => {
                left_module == right_module
                    && left_manifest == right_manifest
                    && left_surface == right_surface
                    && left_function == right_function
            }
            (
                Self::Selection {
                    module: left_module,
                    provider: left_provider,
                    table_file_offset: left_offset,
                    version: left_version,
                    ordinal: left_ordinal,
                    name: left_name,
                    object: left_object,
                },
                Self::Selection {
                    module: right_module,
                    provider: right_provider,
                    table_file_offset: right_offset,
                    version: right_version,
                    ordinal: right_ordinal,
                    name: right_name,
                    object: right_object,
                },
            ) => {
                left_module == right_module
                    && left_provider == right_provider
                    && left_offset == right_offset
                    && left_version == right_version
                    && left_ordinal == right_ordinal
                    && left_name.len() == right_name.len()
                    && (left_name.as_ptr() == right_name.as_ptr() || left_name == right_name)
                    && left_object == right_object
            }
            _ => false,
        }
    }
}

impl Eq for DecodedOccurrence {}

impl PartialOrd for DecodedOccurrence {
    fn partial_cmp(&self, other: &Self) -> Option<std::cmp::Ordering> {
        Some(self.cmp(other))
    }
}

impl Ord for DecodedOccurrence {
    fn cmp(&self, other: &Self) -> std::cmp::Ordering {
        match (self, other) {
            (
                Self::Target {
                    module: left_module,
                    name: left_name,
                    object: left_object,
                    file_offset: left_offset,
                    occurrence: left_occurrence,
                },
                Self::Target {
                    module: right_module,
                    name: right_name,
                    object: right_object,
                    file_offset: right_offset,
                    occurrence: right_occurrence,
                },
            ) => left_module
                .cmp(right_module)
                .then_with(|| decoded_name_cmp(left_name, right_name))
                .then_with(|| shared_key_cmp(left_object, right_object))
                .then_with(|| left_offset.cmp(right_offset))
                .then_with(|| left_occurrence.cmp(right_occurrence)),
            (
                Self::ScanSkip {
                    module: left_module,
                    subject: left_subject,
                    reason: left_reason,
                    occurrence: left_occurrence,
                },
                Self::ScanSkip {
                    module: right_module,
                    subject: right_subject,
                    reason: right_reason,
                    occurrence: right_occurrence,
                },
            ) => (left_module, left_subject, left_reason, left_occurrence).cmp(&(
                right_module,
                right_subject,
                right_reason,
                right_occurrence,
            )),
            (
                Self::ManifestFunction {
                    module: left_module,
                    manifest: left_manifest,
                    surface: left_surface,
                    function: left_function,
                },
                Self::ManifestFunction {
                    module: right_module,
                    manifest: right_manifest,
                    surface: right_surface,
                    function: right_function,
                },
            ) => (left_module, left_manifest, left_surface, left_function).cmp(&(
                right_module,
                right_manifest,
                right_surface,
                right_function,
            )),
            (
                Self::Selection {
                    module: left_module,
                    provider: left_provider,
                    table_file_offset: left_offset,
                    version: left_version,
                    ordinal: left_ordinal,
                    name: left_name,
                    object: left_object,
                },
                Self::Selection {
                    module: right_module,
                    provider: right_provider,
                    table_file_offset: right_offset,
                    version: right_version,
                    ordinal: right_ordinal,
                    name: right_name,
                    object: right_object,
                },
            ) => left_module
                .cmp(right_module)
                .then_with(|| left_provider.cmp(right_provider))
                .then_with(|| left_offset.cmp(right_offset))
                .then_with(|| left_version.cmp(right_version))
                .then_with(|| left_ordinal.cmp(right_ordinal))
                .then_with(|| decoded_name_cmp(left_name, right_name))
                .then_with(|| left_object.cmp(right_object)),
            (left, right) => Self::variant_rank(left).cmp(&Self::variant_rank(right)),
        }
    }
}

impl DecodedOccurrence {
    /// Variant order is declaration order, exactly as derived.
    pub(super) fn variant_rank(occurrence: &DecodedOccurrence) -> u8 {
        match occurrence {
            DecodedOccurrence::Target { .. } => 0,
            DecodedOccurrence::ScanSkip { .. } => 1,
            DecodedOccurrence::ManifestFunction { .. } => 2,
            DecodedOccurrence::Selection { .. } => 3,
        }
    }
}

impl DecodedOccurrence {
    pub(super) fn module(&self) -> plan::ModuleId {
        match self {
            Self::Target { module, .. }
            | Self::ScanSkip { module, .. }
            | Self::ManifestFunction { module, .. }
            | Self::Selection { module, .. } => *module,
        }
    }
}
