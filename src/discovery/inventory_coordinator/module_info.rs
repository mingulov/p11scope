//! SPDX-License-Identifier: GPL-3.0-or-later
//! SPDX-FileCopyrightText: 2026 Denis Mingulov <denis@mingulov.com>
//! split-from: src/discovery/inventory_coordinator.rs

use super::*;

const UNJUDGED_REASON: &str = "the inventory attach set did not judge this object (no comparable \
     pin or digest in this pass's lowering); it is not instrumented";

/// One natively committed module's registry record. Admission comes only
/// from the attach set's verdict for the same physical module; the
/// engine's own plan is never an admission source (it is lowered for the
/// native owner lane, not for what this run instruments). Unjudged reads
/// unresolved.
pub(super) fn native_module_info(
    engine: &Engine,
    module: &ReconciledModule,
    key: ModuleKey,
    verdict: Option<&AttachVerdict>,
) -> ModuleInfo {
    let (admission, endpoints, reasons) = attach_admission(verdict).unwrap_or_else(|| {
        (
            AdmissionState::Unresolved,
            None,
            vec![UNJUDGED_REASON.to_string()],
        )
    });
    let summary = engine.pinned.summary(module.object);
    ModuleInfo {
        path: module.scanned.path.clone(),
        key,
        double_loaded: module.scanned.double_loaded,
        build_id: summary.and_then(|summary| summary.build_id.map(str::to_string)),
        identity_source: summary.map(|summary| summary.identity_source.to_string()),
        admission,
        admission_class: None,
        admission_endpoints: endpoints,
        admission_reasons: reasons,
    }
}

pub(super) fn catalog_module_key(object: &crate::inspect_system::CatalogObject) -> ModuleKey {
    ModuleKey::physical(
        object.key.device.major,
        object.key.device.minor,
        object.key.inode,
        object.sha256.clone(),
        &object.path,
    )
}

/// One catalog object's registry record. `verdict` is the attach set's
/// Inventory verdict and is the admission source. An object the attach set
/// did not judge keeps the catalog's refusal or unresolved verdict (true:
/// nothing attaches), but never its `admitted` — that object is not
/// instrumented, so it reads unresolved.
pub(super) fn catalog_module_info(
    object: &crate::inspect_system::CatalogObject,
    verdict: Option<&AttachVerdict>,
) -> ModuleInfo {
    let (admission, endpoints, reasons) =
        attach_admission(verdict).unwrap_or_else(|| match object.admission.state() {
            "refused" => (AdmissionState::Refused, None, object.admission.reasons()),
            "admitted" => (
                AdmissionState::Unresolved,
                None,
                vec![UNJUDGED_REASON.to_string()],
            ),
            _ => {
                let mut reasons = object.admission.reasons();
                reasons.push(UNJUDGED_REASON.to_string());
                (AdmissionState::Unresolved, None, reasons)
            }
        });
    ModuleInfo {
        path: object.path.clone(),
        key: catalog_module_key(object),
        // Per-observation evidence: the projection loop below
        // overwrites this with the observing member's verdict.
        double_loaded: false,
        build_id: object.build_id.clone(),
        identity_source: object.identity_source.map(str::to_string),
        admission,
        // The catalog class describes its own lowering; without an attach-set
        // verdict it would contradict the `unresolved` admission above.
        admission_class: verdict.and(object.admission.class()).map(str::to_string),
        admission_endpoints: endpoints,
        admission_reasons: reasons,
    }
}
