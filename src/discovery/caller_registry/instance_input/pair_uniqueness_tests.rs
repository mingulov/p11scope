//! SPDX-License-Identifier: GPL-3.0-or-later
//! SPDX-FileCopyrightText: 2026 Denis Mingulov <denis@mingulov.com>
//! split-from: src/discovery/caller_registry/instance_input.rs

use super::super::{CallerId, CallerRegistry, ModuleKey, RegistryLimits};
use super::{AdmittedInstance, InstanceKey, RegistryInstanceId};
use crate::attach::capture::NativeDomainId;
use crate::discovery::instances::InstanceId;
use p11scope_ebpf_common::ImageIdentity;

struct PairScene {
    registry: CallerRegistry,
    domain: NativeDomainId,
    caller: CallerId,
    module: super::ModuleId,
    module_key: ModuleKey,
    next_router: u64,
    next_id: u32,
}

impl PairScene {
    fn new() -> Self {
        let mut registry = CallerRegistry::new(RegistryLimits::default_limits());
        let domain = NativeDomainId::try_mint().expect("fresh domain");
        let caller = CallerId(7);
        let module_key = ModuleKey::Physical {
            dev_major: 1,
            dev_minor: 2,
            ino: 3,
            sha256: None,
        };
        let module = registry.scripted_module_edge(module_key.clone(), caller);
        Self {
            registry,
            domain,
            caller,
            module,
            module_key,
            next_router: 0,
            next_id: 0,
        }
    }

    fn register(&mut self, caller: CallerId) -> RegistryInstanceId {
        let router = self.next_router;
        self.next_router += 1;
        let key = InstanceKey::scripted(
            self.domain,
            ImageIdentity {
                task_cookie: 100 + router,
                exec_id: 1,
            },
            InstanceId::from_raw(router),
            self.module_key.clone(),
        );
        let id = RegistryInstanceId::from_raw(self.next_id);
        self.next_id += 1;
        self.registry
            .note_instance(AdmittedInstance::scripted(key, caller));
        self.registry.publish();
        assert!(
            self.registry.feed_mode_for_test(id).is_some(),
            "registration retains instance {id:?}"
        );
        id
    }
}

/// Keymeta Task 7 pair uniqueness (spec §17.5): the
/// mutation-maintained pair map attaches exactly the proved
/// instance — one member, never zero, never duplicates — and
/// tracks registrations and departed folds exactly.
#[test]
fn instance_pair_unique_tracks_registrations_and_folds() {
    let mut scene = PairScene::new();
    assert_eq!(
        scene
            .registry
            .instance_pair_unique(scene.caller, scene.module),
        None,
        "no instances attach nothing"
    );
    let first = scene.register(scene.caller);
    assert_eq!(
        scene
            .registry
            .instance_pair_unique(scene.caller, scene.module),
        Some(first),
        "one instance attaches"
    );
    assert_eq!(
        scene
            .registry
            .instance_pair_unique(CallerId(12), scene.module),
        None,
        "other callers do not match"
    );
    let second = scene.register(scene.caller);
    assert_eq!(
        scene
            .registry
            .instance_pair_unique(scene.caller, scene.module),
        None,
        "two instances synthesize nothing"
    );
    scene.registry.take_instance_for_fold(first).unwrap();
    assert_eq!(
        scene
            .registry
            .instance_pair_unique(scene.caller, scene.module),
        Some(second),
        "the surviving member reattaches after a fold"
    );
    scene.registry.take_instance_for_fold(second).unwrap();
    assert_eq!(
        scene
            .registry
            .instance_pair_unique(scene.caller, scene.module),
        None,
        "a folded pair attaches nothing"
    );
}

/// Keymeta Task 7 pair uniqueness at scale (spec §17.5): a full
/// 4096-instance table keeps every pair exact — the crowded
/// pair attaches nothing, the lone unique pair attaches its own
/// instance, and absent pairs attach nothing. Each query probes
/// the pair map once; no query scans the table.
#[test]
fn instance_pair_unique_stays_exact_at_full_table() {
    let mut scene = PairScene::new();
    let other_caller = CallerId(9);
    scene
        .registry
        .scripted_module_edge(scene.module_key.clone(), other_caller);
    let lone = scene.register(other_caller);
    for _ in 0..4095 {
        scene.register(scene.caller);
    }
    assert_eq!(
        scene
            .registry
            .instance_pair_unique(scene.caller, scene.module),
        None,
        "a 4095-member pair attaches nothing"
    );
    assert_eq!(
        scene
            .registry
            .instance_pair_unique(other_caller, scene.module),
        Some(lone),
        "the lone unique pair attaches its instance"
    );
    assert_eq!(
        scene
            .registry
            .instance_pair_unique(CallerId(100_000), scene.module),
        None,
        "absent pairs attach nothing"
    );
}
