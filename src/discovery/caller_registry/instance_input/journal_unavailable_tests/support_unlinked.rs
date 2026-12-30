//! SPDX-License-Identifier: GPL-3.0-or-later
//! SPDX-FileCopyrightText: 2026 Denis Mingulov
//! split-from: src/discovery/caller_registry/instance_input/journal_unavailable_tests.rs

use super::*;

pub(super) const MECHANISM: u64 = 0x40;
pub(super) const RV_OK: u64 = 0;

pub(super) struct UnlinkedScene {
    pub(super) registry: CallerRegistry,
    pub(super) domain: NativeDomainId,
    pub(super) caller: CallerId,
    pub(super) module: ModuleKey,
    next_id: u32,
    next_ordinal: u64,
}

impl UnlinkedScene {
    pub(super) fn new() -> Self {
        Self::with_limits(8)
    }

    /// Same scene with a uniform registry limit (drain twins
    /// register more feeds than the default cap of 8 retains).
    pub(super) fn with_limits(limit: usize) -> Self {
        let mut scene = Self::unsealed(limit);
        scene.registry.pose_caller_predates_capture(scene.caller);
        scene
    }

    /// A scene whose capture is not ready yet and whose caller has no
    /// known start.
    pub(super) fn unsealed(limit: usize) -> Self {
        let mut registry = CallerRegistry::new(
            RegistryLimits::new(limit, limit, limit, limit, limit, limit).expect("limits"),
        );
        let domain = NativeDomainId::try_mint().expect("fresh domain");
        let caller = CallerId(7);
        let module = ModuleKey::Known {
            identity: crate::discovery::identity::KernelFileIdentity::scripted(1, 2, 3),
            sha256: None,
        };
        registry.scripted_module_edge(module.clone(), caller);
        Self {
            registry,
            domain,
            caller,
            module,
            next_id: 0,
            next_ordinal: 1,
        }
    }

    pub(super) fn key(&self, router: u64) -> InstanceKey {
        InstanceKey::scripted(
            self.domain,
            ImageIdentity {
                task_cookie: 100 + router,
                exec_id: 1,
            },
            InstanceId::from_raw(router),
            self.module.clone(),
        )
    }

    pub(super) fn register(&mut self, router: u64) -> (InstanceKey, RegistryInstanceId) {
        self.register_key(self.key(router))
    }

    /// Register one custom key (dup-image twins share an image
    /// across routers, which [`key`] never builds).
    ///
    /// [`key`]: UnlinkedScene::key
    pub(super) fn register_key(&mut self, key: InstanceKey) -> (InstanceKey, RegistryInstanceId) {
        let id = RegistryInstanceId::from_raw(self.next_id);
        self.next_id += 1;
        self.registry
            .note_instance(AdmittedInstance::scripted(key.clone(), self.caller));
        self.registry.publish();
        assert!(
            self.registry.feed_mode_for_test(id).is_some(),
            "registration retains the instance"
        );
        (key, id)
    }

    /// Register one router observed at `observed_ns`, for
    /// ordering pins (folds move the pair's observed floor).
    pub(super) fn register_at(
        &mut self,
        router: u64,
        observed_ns: u64,
    ) -> (InstanceKey, RegistryInstanceId) {
        let key = self.key(router);
        let id = RegistryInstanceId::from_raw(self.next_id);
        self.next_id += 1;
        self.registry.note_instance(AdmittedInstance::scripted_at(
            key.clone(),
            self.caller,
            observed_ns,
        ));
        self.registry.publish();
        assert!(
            self.registry.feed_mode_for_test(id).is_some(),
            "registration retains the instance"
        );
        (key, id)
    }

    pub(super) fn observe(&mut self, key: &InstanceKey, facts: SemanticCall) {
        let ordinal = self.next_ordinal;
        self.next_ordinal += 1;
        self.registry
            .observe_instance_semantic(AdmittedInstanceCall::scripted(
                key.clone(),
                self.caller,
                ordinal,
                facts,
            ));
    }
}

pub(super) fn s1_call(function: &str, rv: u64, mechanism: u64) -> SemanticCall {
    use p11scope_ebpf_common::capture;
    SemanticCall {
        function: function.into(),
        rv,
        session: 7,
        mechanism,
        capture: capture::MECHANISM_VALUE | capture::OUTPUT_NON_NULL,
        ..SemanticCall::default()
    }
}

/// One attested birth receipt, minted like the Joint scenes: real
/// fixture admission, real key attestation, scripted receipt.
pub(super) fn birth_receipt() -> BootstrapReceipt {
    birth_receipt_with_cut(0)
}

/// Same, with a scripted birth cut (a journal consumption
/// ordinal, never an H0 position).
pub(super) fn birth_receipt_with_cut(cut: u64) -> BootstrapReceipt {
    let mut fixture = AttestationFixture::new(ImageIdentity {
        task_cookie: 71,
        exec_id: 0,
    });
    let mut adapter = JournalAdapter::new(JournalLimits::policy());
    let grant = SessionClosureGrant::observe(fixture.attachment());
    let _ = adapter.install_closure_grant(&grant);
    let admitted = fixture.admit_function("C_SignInit");
    let proof = adapter.attest_key(&admitted).expect("key attests");
    BootstrapReceipt::scripted(
        proof,
        BirthKind::ExecMarker,
        cut,
        fixture.attachment().generation(),
    )
}
