//! SPDX-License-Identifier: GPL-3.0-or-later
//! SPDX-FileCopyrightText: 2026 Denis Mingulov <denis@mingulov.com>
//! split-from: src/discovery/caller_registry/tests.rs

use super::*;

pub(super) fn module_info(path: &str, ino: u64, admission: AdmissionState) -> ModuleInfo {
    ModuleInfo {
        path: path.into(),
        key: ModuleKey::physical(8, 1, ino, Some(format!("sha{ino:04}")), path),
        double_loaded: false,
        build_id: None,
        identity_source: Some("mountinfo".into()),
        admission,
        admission_class: Some("exact".into()),
        admission_endpoints: Some(3),
        admission_reasons: Vec::new(),
    }
}

pub(super) fn registry() -> CallerRegistry {
    CallerRegistry::new(RegistryLimits::default_limits())
}

pub(super) fn collapse_gap() -> RegistryGap {
    RegistryGap {
        caller: None,
        module: None,
        pid: None,
        subject: "overlay collapse".into(),
        reason: "two overlay instances map one inode".into(),
        budget: None,
        units: None,
    }
}

/// Map `caller` onto each `(path, ino, admission)` module and publish;
/// returns the module keys in order.
pub(super) fn mapped(
    registry: &mut CallerRegistry,
    caller: CallerId,
    modules: &[(&str, u64, AdmissionState)],
) -> Vec<ModuleKey> {
    let mut keys = Vec::new();
    for (path, ino, admission) in modules {
        let info = module_info(path, *ino, *admission);
        keys.push(info.key.clone());
        registry.note_mapping(caller, 50 + caller.0, info, 100);
    }
    registry.publish();
    keys
}

pub(super) fn edge_of<'a>(
    registry: &'a CallerRegistry,
    caller: CallerId,
    key: &ModuleKey,
) -> &'a EdgeRecord {
    let id = registry.module_id_for(key).expect("module retained");
    registry.edge(caller, id).expect("edge retained")
}
