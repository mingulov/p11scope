//! SPDX-License-Identifier: GPL-3.0-or-later
//! SPDX-FileCopyrightText: 2026 Denis Mingulov
//! What the CBOM says about a saved profile.

use std::collections::{BTreeMap, BTreeSet};

use super::{Mechanism, Projection, Provider};
use crate::inventory::saved_report::SavedProfile;
use crate::render::SCHEMA_PROFILE_V3;

pub(super) fn project_profile(saved: &SavedProfile) -> Projection {
    let mut out = Projection {
        source_schema: SCHEMA_PROFILE_V3.to_string(),
        ..Projection::default()
    };
    out.profile_note = Some(
        "profile input: mechanisms are capture-global, without caller, usage-edge or key linkage"
            .to_string(),
    );
    out.object_observations = "absent".to_string();
    out.scope_note = saved.scope.clone();
    if let (Some(start), Some(end)) = (&saved.start, &saved.end) {
        out.window_note = Some(format!("{start}..{end} (capture wall clock)"));
    }
    for (index, module) in saved.modules.iter().enumerate() {
        out.providers.push(Provider {
            name: module
                .path
                .clone()
                .unwrap_or_else(|| format!("module {index}")),
            sha256: module.sha256.clone(),
            build_id: module.build_id.clone(),
            admission: None,
            lifecycle: None,
            device: module.dev.map(|(major, minor)| format!("{major}:{minor}")),
            inode: module.ino,
            endpoints: None,
            supplier: None,
            library_version: None,
            bom_ref: format!("p11scope:module:{index}"),
        });
    }
    out.completeness = saved.completeness.clone();
    // Profile mechanism rows carry their display name beside the
    // numeric id; the fold keeps the row's name exactly like the
    // edge fold, first name wins.
    #[derive(Default)]
    struct ProfileMechAccum {
        name: Option<String>,
        calls: u64,
        errors: u64,
        operations: BTreeSet<String>,
        rows: u64,
    }
    let mut mechs: BTreeMap<u64, ProfileMechAccum> = BTreeMap::new();
    // Which providers the mechanism calls came from.
    let mut calling = crate::provider_sum::ProviderSum::<String>::default();
    for row in &saved.mechanisms {
        let entry = mechs.entry(row.mechanism).or_default();
        if entry.name.is_none() {
            entry.name = row.name.clone();
        }
        entry.calls = entry.calls.saturating_add(row.calls);
        entry.errors = entry.errors.saturating_add(row.errors);
        entry.operations.extend(row.ops.iter().cloned());
        entry.rows += 1;
        for (provider, calls) in &row.by_module {
            calling.add(provider.clone(), *calls, 0, 0);
        }
    }
    out.calls_note = calling.calls_sentence();
    for (id, accum) in &mechs {
        if accum.name.is_none() {
            out.unknowns.mechanisms_unnamed += 1;
        }
        let operations: Vec<String> = accum.operations.iter().cloned().collect();
        let classified =
            super::super::classify::classify(accum.name.as_deref().unwrap_or(""), &operations);
        if classified
            .primitive
            .is_none_or(|primitive| primitive == "unknown")
        {
            out.unknowns.mechanisms_unknown_primitive += 1;
        }
        out.mechanisms.push(Mechanism {
            id: *id,
            name: accum.name.clone(),
            calls: accum.calls,
            errors: accum.errors,
            operations,
            functions: Vec::new(),
            returns: Vec::new(),
            rows: accum.rows,
            limits: Vec::new(),
            limit_only: false,
            bom_ref: format!("p11scope:mechanism:0x{id:x}"),
        });
    }
    out
}
