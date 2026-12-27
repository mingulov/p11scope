//! SPDX-License-Identifier: GPL-3.0-or-later
//! SPDX-FileCopyrightText: 2026 Denis Mingulov
//! split-from: src/discovery/engine/loader/loader_arm.rs

use super::*;

#[derive(Debug)]
pub(in crate::discovery::engine) enum LoaderArmOutcome {
    Changed(bool),
    OrdinaryFailure(anyhow::Error),
    GenerationLost {
        changed: bool,
        failure: Option<LoaderArmFailure>,
    },
    Invariant(anyhow::Error),
    NotArmable,
    Deferred {
        changed: bool,
        // Read only by the test-only arm trace mapping; the handler
        // needs just the change bit (the funnel already counted it).
        #[cfg_attr(not(test), expect(dead_code, reason = "only the tests read it"))]
        site: ArmDeferralSite,
    },
}

/// Whether two mappings are the same file-backed object at a different load
/// base — what an `exec` does to the loader. Everything an identity is made of
/// is unchanged; only the address moved, so this is never a substitute for the
/// exact match, only a reason not to call the mismatch a discovery loss.
pub(in crate::discovery::engine) fn same_object_remapped(
    expected: &MapEntry,
    observed: &MapEntry,
) -> bool {
    expected != observed
        && ObjectKey::of(expected) == ObjectKey::of(observed)
        && expected.file_offset == observed.file_offset
        && expected.permissions == observed.permissions
        && expected.raw_path == observed.raw_path
}

pub(in crate::discovery::engine) fn validate_loader_record_context<'a>(
    registry: &'a mut LoaderRegistry,
    terminal_owner: Option<LoaderContextId>,
    record: &DiscoveryRecord,
    view: ProcessViewId,
    loader: PinnedObjectId,
    mapping: &MapEntry,
) -> std::result::Result<&'a crate::discovery::loader::LoaderContext, String> {
    let record_context = LoaderContextId::from_case_id(record.case_id);
    if terminal_owner == Some(record_context) {
        registry.validate_terminal_hit(
            record_context,
            view,
            loader,
            mapping,
            record.table_ptr,
            record.hook_ts_ns,
        )
    } else {
        registry.validate_hit(
            record.case_id,
            view,
            loader,
            mapping,
            record.table_ptr,
            record.hook_ts_ns,
        )
    }
}

pub(in crate::discovery::engine) fn mapped_object(
    view: &ProcessView,
    mapping: &MapEntry,
    path: &Path,
) -> ScannedModule {
    ScannedModule {
        table_decode_attempted: false,
        key_is_identity: false,
        module_hint: None,
        mapped_identity: None,
        double_loaded: false,
        same_file_loads: 1,
        pre_copy_up: None,
        view: view.id(),
        mount_namespace: view.mount_namespace(),
        key: ObjectKey::of(mapping),
        path: path.display().to_string(),
        tables_scan_finished: false,
        tables_decode_stopped: false,
        decoder_abi: None,
        exports: Vec::new(),
        tables: Vec::new(),
        interfaces: Vec::new(),
    }
}
