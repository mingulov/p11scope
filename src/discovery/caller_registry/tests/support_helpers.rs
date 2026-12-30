//! SPDX-License-Identifier: GPL-3.0-or-later
//! SPDX-FileCopyrightText: 2026 Denis Mingulov
//! split-from: src/discovery/caller_registry/tests.rs

use super::*;

pub(super) fn module_info(path: &str, ino: u64, admission: AdmissionState) -> ModuleInfo {
    ModuleInfo {
        path: path.into(),
        key: ModuleKey::known(
            crate::discovery::identity::KernelFileIdentity::scripted(8, 1, ino),
            Some(format!("sha{ino:04}")),
        ),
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

impl<Source: ProcessSource> CallerAdapter<Source> {
    /// [`CallerAdapter::reconcile_detected`] for tests that admit at the pass
    /// clock.
    pub(crate) fn reconcile(
        &mut self,
        observed: &BTreeSet<u32>,
        authority_for: &mut dyn FnMut(u32) -> ImageAuthority,
        now_ns: u64,
    ) -> Vec<CallerEvent> {
        self.reconcile_detected(observed, authority_for, now_ns, &mut || Some(now_ns))
    }
}

/// Views and states that only tests ask for.
impl CallerRegistry {
    /// Whether the run-wide image set still holds `cookie`, apart from the
    /// fold ring that [`Self::unbound_backfill_admits`] also asks.
    pub(crate) fn has_unbound_image(&self, cookie: DomainCookie) -> bool {
        self.unidentified.unidentified_images.contains_key(&cookie)
    }

    /// The images that the run-wide set retains, oldest first call first.
    pub(crate) fn unidentified_pids(&self) -> Vec<UnboundPid> {
        let mut pids: Vec<UnboundPid> = self
            .unidentified
            .unidentified_images
            .values()
            .cloned()
            .collect();
        pids.sort_by_key(|pid| (pid.first_call_ns, pid.pid_host));
        pids
    }
}

impl<Source: ProcessSource> CallerAdapter<Source> {
    /// The coordinator's exec handoff in one step: the held pin moves to the
    /// successor and the old image retires. `None` for a retired caller.
    pub(crate) fn hand_off_exec(
        &mut self,
        id: CallerId,
        now_ns: u64,
    ) -> Option<Result<CallerId, (String, Option<BudgetRefusal>)>> {
        let (pid, pin) = self.retire_for_exec_handoff(id, now_ns)?;
        let successor = self.admit_retained_successor(
            pid,
            pin,
            ImageAuthority::ScanPinned,
            now_ns,
            &mut crate::attach::monotonic_ns,
        );
        Some(successor.map_err(|failure| (failure.reason, failure.budget)))
    }
}
