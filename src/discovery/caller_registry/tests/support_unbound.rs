//! SPDX-License-Identifier: GPL-3.0-or-later
//! SPDX-FileCopyrightText: 2026 Denis Mingulov <denis@mingulov.com>
//! split-from: src/discovery/caller_registry/tests.rs

use super::*;

pub(super) fn witnessed(registry: &CallerRegistry, caller: u32, key: &ModuleKey) -> bool {
    let id = registry.module_id_for(key).unwrap();
    registry
        .edge(CallerId(caller), id)
        .is_some_and(|edge| edge.coverage.witnessed_first_ns.is_some())
}

pub(super) fn unbound_rows(registry: &CallerRegistry) -> u64 {
    registry
        .modules()
        .filter_map(|module| module.unbound_use.as_ref())
        .map(|unbound| unbound.rows)
        .sum()
}

pub(super) fn unbound_exe(
    dev: u64,
    ino: u64,
    path: Option<&str>,
    resolution: ExeResolution,
) -> UnboundExe {
    UnboundExe {
        id: scopekit_identity::KernelExeId::from_record(dev, ino),
        path: path.map(str::to_string),
        resolution,
        identity_candidates: path.map(|path| vec![path.to_string()]).unwrap_or_default(),
    }
}

pub(super) fn unbound_image(
    cookie: DomainCookie,
    pid: u32,
    first_ns: u64,
    calls: u64,
    exe: UnboundExe,
) -> UnboundImage {
    UnboundImage {
        cookie,
        pid_host: pid,
        first_call_ns: first_ns,
        calls,
        exe,
    }
}

pub(super) fn module_pids(registry: &CallerRegistry, key: &ModuleKey) -> Vec<UnboundPid> {
    registry
        .modules()
        .find(|module| &module.key == key)
        .and_then(|module| module.unbound_use.as_ref())
        .map(|unbound| unbound.pids_sorted())
        .unwrap_or_default()
}
