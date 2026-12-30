impl GuardedScene {
    /// A scene with one instance on the Joint feed: the receipt is
    /// installed before the instance registers.
    fn joint() -> (Self, BootstrapReceipt, InstanceKey, RegistryInstanceId) {
        let mut guarded = Self::new();
        let bootstrap = guarded.scene.bootstrap();
        let key = guarded.key(1);
        assert!(
            guarded
                .registry
                .install_joint_receipt(key.clone(), bootstrap),
            "the scene's own receipt installs"
        );
        let (_, id) = guarded.register(1);
        (guarded, bootstrap, key, id)
    }

    /// Admit, observe and publish one call of `key` without sealing it.
    fn stage_call(&mut self, key: &InstanceKey, shape: &ShapedS1) {
        let (facts, position) = self.admit_shape(shape);
        self.observe(key, position, facts);
        self.registry
            .publish_with_ledger(self.scene.adapter.ledger_mut());
    }

    /// Deliver the failure the adapter scripts for this receipt, fenced
    /// at one, with a clean H3 answer to ask for.
    fn fail_feed(
        &mut self,
        id: RegistryInstanceId,
        bootstrap: &BootstrapReceipt,
        gap: JournalGap,
    ) -> crate::semantics_key_use::FailureApplyOutcome {
        let mut failure = self.scene.adapter.scripted_failure(
            gap,
            bootstrap,
            crate::semantics_objects::ObjectEffects::default(),
        );
        failure.fence = Some(1);
        let mut h3 = ScriptedH3Source::once(H3DispositionEvidence::scripted_clean(u64::MAX));
        self.registry.deliver_joint_algorithm_failure_for_test(
            id,
            &failure,
            &mut h3,
            &self.scene.model,
            self.scene.adapter.ledger_mut(),
        )
    }

    /// The registry sees `key` again, as a later pass would.
    fn readmit(&mut self, key: &InstanceKey) {
        self.registry
            .note_instance(AdmittedInstance::scripted(key.clone(), self.caller));
        self.registry.publish();
    }
    fn new() -> Self {
        let scene = JointScene::new();
        let mut registry =
            CallerRegistry::new(RegistryLimits::new(8, 8, 8, 8, 8, 8).expect("generous limits"));
        let domain = NativeDomainId::try_mint().expect("fresh domain");
        let caller = CallerId(7);
        let module = ModuleKey::Known {
            identity: crate::discovery::identity::KernelFileIdentity::scripted(1, 2, 3),
            sha256: None,
        };
        registry.scripted_module_edge(module.clone(), caller);
        registry.pose_caller_predates_capture(caller);
        Self {
            scene,
            registry,
            domain,
            caller,
            module,
            next_id: 0,
        }
    }

    fn key(&self, router: u64) -> InstanceKey {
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

    fn register(&mut self, router: u64) -> (InstanceKey, RegistryInstanceId) {
        let key = self.key(router);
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

    fn observe(&mut self, key: &InstanceKey, ordinal: u64, facts: SemanticCall) {
        self.registry
            .observe_instance_semantic(AdmittedInstanceCall::scripted(
                key.clone(),
                self.caller,
                ordinal,
                facts,
            ));
    }

    /// Attest one shaped call and return registry-ready facts
    /// (admission flags set — they never participate in the C2
    /// fingerprint) and its H0 position.
    fn admit_shape(&mut self, call: &ShapedS1) -> (SemanticCall, u64) {
        let admitted = admit_call_input(&mut self.scene, call);
        self.scene
            .adapter
            .attest_key(&admitted)
            .expect("call attests");
        (admitted.s1_facts().clone(), admitted.h0_ordinal())
    }

    fn edge_calls(&self, id: RegistryInstanceId) -> u64 {
        self.registry
            .instance_semantic_edges()
            .find(|record| record.id == id)
            .expect("edge retained")
            .semantics
            .as_ref()
            .expect("materialized")
            .calls()
    }

    fn edge_started(&self, id: RegistryInstanceId) -> u64 {
        self.registry
            .instance_semantic_edges()
            .find(|record| record.id == id)
            .expect("edge retained")
            .semantics
            .as_ref()
            .expect("materialized")
            .started()
    }

    fn edge_completed(&self, id: RegistryInstanceId) -> u64 {
        self.registry
            .instance_semantic_edges()
            .find(|record| record.id == id)
            .expect("edge retained")
            .semantics
            .as_ref()
            .expect("materialized")
            .completed()
    }

    /// Drive one Joint quantum for `key`/`id`: admit, stage, seal,
    /// deliver. Returns the seal outcome.
    fn drive_joint(
        &mut self,
        key: &InstanceKey,
        id: RegistryInstanceId,
        shape: &ShapedS1,
    ) -> SealApplyOutcome {
        let (facts, position) = self.admit_shape(shape);
        self.observe(key, position, facts);
        self.registry
            .publish_with_ledger(self.scene.adapter.ledger_mut());
        ingest_call(&mut self.scene, shape, position);
        let seal = self.scene.seal().expect("quantum seals");
        assert_eq!(seal.prefix.settled().len(), 1, "{}", shape.name);
        self.registry.deliver_joint_algorithm_seal_for_test(
            id,
            &seal,
            &self.scene.model,
            self.scene.adapter.ledger_mut(),
        )
    }

    /// Drive one proved-irrelevant info call direct for `key`:
    /// manual facts on a fixture-minted ordinal (info calls are
    /// not attested shapes), then publish without a ledger.
    fn drive_info_direct(&mut self, key: &InstanceKey, name: &str) {
        let position = self.scene.fixture.admit_function("C_SignInit").h0_ordinal();
        let facts = SemanticCall {
            function: name.into(),
            session: SESSION,
            capture: op_capture(),
            ts_ns: 999,
            rv: CkRv::OK.0,
            authorized: true,
            unambiguous: true,
            attributable: true,
            ..SemanticCall::default()
        };
        self.observe(key, position, facts);
        self.registry.publish();
    }

    /// Drive one S1Only-direct call for `key`: admit, observe,
    /// publish (no ledger). Effects tee while Joint evidence exists.
    fn drive_s1only(&mut self, key: &InstanceKey, shape: &ShapedS1) {
        let admitted = self.scene.fixture.admit_shaped(
            shape.session.unwrap_or(SESSION),
            shape.name,
            shape.rv,
            shape.mechanism,
            shape.capture,
            shape.flags,
        );
        self.observe(key, admitted.h0_ordinal(), admitted.s1_facts().clone());
        self.registry.publish();
    }
}

/// N1: an installed receipt selects Joint exactly once; without one
/// the feed stays S1Only (the production default).
#[test]
fn key_operation_joint_install_selects_joint_default_s1only() {
    let mut guarded = GuardedScene::new();
    let bootstrap = guarded.scene.bootstrap();
    let joint_key = guarded.key(1);
    assert!(
        guarded
            .registry
            .install_joint_receipt(joint_key.clone(), bootstrap),
        "install fits the instance bound"
    );
    let (_, joint_id) = guarded.register(1);
    assert_eq!(
        guarded.registry.feed_mode_for_test(joint_id),
        Some(FeedMode::Joint),
        "the installed receipt selects Joint"
    );
    assert_eq!(guarded.registry.joint_feeds(), 1);
    let (_, s1_id) = guarded.register(2);
    assert_eq!(
        guarded.registry.feed_mode_for_test(s1_id),
        Some(FeedMode::S1Only),
        "no receipt, no Joint: the default stays S1Only"
    );
    assert_eq!(guarded.registry.joint_feeds(), 1);
}

/// N1: Joint staging charges the shared H8 ledger (tickets and
/// bytes); S1Only siblings never stage; Joint calls without a
/// ledger (or past a frozen byte pool) reduce S1-direct and count
/// the fallback — S1 is always preserved.
#[test]
fn key_operation_joint_staging_charges_shared_ledger() {
    let mut guarded = GuardedScene::new();
    let bootstrap = guarded.scene.bootstrap();
    let joint_key = guarded.key(1);
    guarded
        .registry
        .install_joint_receipt(joint_key.clone(), bootstrap);
    let (_, joint_id) = guarded.register(1);

    let shape = ShapedS1::shaped("C_SignInit", CkRv::OK.0, RSA_PKCS, init_capture());
    let (facts, init_position) = guarded.admit_shape(&shape);
    guarded.observe(&joint_key, init_position, facts);
    guarded
        .registry
        .publish_with_ledger(guarded.scene.adapter.ledger_mut());
    assert_eq!(
        guarded.scene.adapter.ledger().staged(),
        1,
        "one ticket charged"
    );
    assert!(
        guarded.scene.adapter.ledger().charged_bytes() > 0,
        "duplicate bytes charged"
    );
    assert_eq!(guarded.registry.joint_direct_fallback(), 0);
    assert_eq!(
        guarded.edge_calls(joint_id),
        0,
        "staged calls reduce only at the seal"
    );

    // An S1Only sibling reduces direct through the shared pass and
    // never touches the ledger.
    let (sibling_key, sibling_id) = guarded.register(2);
    let shape = ShapedS1::shaped("C_SignInit", CkRv::OK.0, RSA_PKCS, init_capture());
    let (facts, position) = guarded.admit_shape(&shape);
    guarded.observe(&sibling_key, position, facts);
    guarded
        .registry
        .publish_with_ledger(guarded.scene.adapter.ledger_mut());
    assert_eq!(
        guarded.scene.adapter.ledger().staged(),
        1,
        "siblings never stage"
    );
    assert_eq!(guarded.edge_calls(sibling_id), 1, "S1 preserved direct");
    assert_eq!(guarded.registry.joint_direct_fallback(), 0);

    // No ledger with a queued call: ordered fallback replays the
    // queued Init first (C4) — the Sign must not overtake it — then
    // the Sign reduces direct. Releases pend without a ledger.
    let shape = ShapedS1::shaped("C_Sign", CkRv::OK.0, 0, op_capture());
    let (facts, position) = guarded.admit_shape(&shape);
    guarded.observe(&joint_key, position, facts);
    guarded.registry.publish();
    assert_eq!(guarded.registry.joint_direct_fallback(), 1);
    assert_eq!(
        guarded.registry.feed_mode_for_test(joint_id),
        Some(FeedMode::S1Only),
        "capacity fallback degrades the feed"
    );
    assert_eq!(
        (
            guarded.edge_calls(joint_id),
            guarded.edge_started(joint_id),
            guarded.edge_completed(joint_id)
        ),
        (2, 1, 1),
        "one completed Sign in original order"
    );
    assert_eq!(
        guarded.scene.adapter.ledger().staged(),
        1,
        "ledger-less releases pend, never leak silently"
    );
    // The next ledger contact flushes the pended release.
    let init = ShapedS1::shaped("C_SignInit", CkRv::OK.0, RSA_PKCS, init_capture());
    ingest_call(&mut guarded.scene, &init, init_position);
    let seal = guarded.scene.seal().expect("init quantum seals");
    assert_eq!(
        guarded.registry.deliver_joint_algorithm_seal_for_test(
            joint_id,
            &seal,
            &guarded.scene.model,
            guarded.scene.adapter.ledger_mut(),
        ),
        SealApplyOutcome::Held,
        "late seals never re-replay a fallback"
    );
    assert_eq!(
        guarded.scene.adapter.ledger().staged(),
        0,
        "ledger contact flushes"
    );

    // A frozen byte pool refuses staging the same ordered way, on a
    // fresh Joint feed (the first already fell back above).
    let bootstrap = guarded.scene.bootstrap();
    let full_key = guarded.key(3);
    guarded
        .registry
        .install_joint_receipt(full_key.clone(), bootstrap);
    let (_, full_id) = guarded.register(3);
    guarded.stage_call(&full_key, &init);
    assert_eq!(
        guarded.scene.adapter.ledger().staged(),
        1,
        "one ticket charged"
    );
    guarded.scene.adapter.ledger_mut().set_byte_limit(0);
    let shape = ShapedS1::shaped("C_Sign", CkRv::OK.0, 0, op_capture());
    guarded.stage_call(&full_key, &shape);
    assert_eq!(guarded.registry.joint_direct_fallback(), 2);
    assert_eq!(
        guarded.registry.feed_mode_for_test(full_id),
        Some(FeedMode::S1Only),
        "capacity fallback degrades the feed"
    );
    assert_eq!(
        (
            guarded.edge_calls(full_id),
            guarded.edge_started(full_id),
            guarded.edge_completed(full_id)
        ),
        (2, 1, 1),
        "one completed Sign in original order"
    );
    assert_eq!(
        guarded.scene.adapter.ledger().staged(),
        0,
        "fallback with a ledger releases tickets"
    );
    guarded.scene.adapter.ledger_mut().set_byte_limit(u64::MAX);
}

/// A retained-S1 claim on a Joint feed reduces as plain S1: the
/// observed call keeps its return, never stages against the wiped H8
/// (which would wedge the next delivery), and the feed stays Joint
/// for its other calls. S1 direct is the one disposition that keeps
/// the data without inventing a Joint evidence claim.
#[test]
fn key_operation_voided_claim_reduces_s1_on_a_joint_feed() {
    use crate::discovery::caller_registry::instance_input::{AdmittedInstanceCall, PlainS1Cause};
    let mut guarded = GuardedScene::new();
    let bootstrap = guarded.scene.bootstrap();
    let joint_key = guarded.key(1);
    guarded
        .registry
        .install_joint_receipt(joint_key.clone(), bootstrap);
    let (_, joint_id) = guarded.register(1);
    let shape = ShapedS1::shaped("C_SignInit", CkRv::OK.0, RSA_PKCS, init_capture());
    let (facts, position) = guarded.admit_shape(&shape);
    let mut admitted =
        AdmittedInstanceCall::scripted(joint_key.clone(), guarded.caller, position, facts);
    admitted.retain_as_plain_s1(PlainS1Cause::Unclaimable);
    guarded.registry.observe_instance_semantic(admitted);
    guarded
        .registry
        .publish_with_ledger(guarded.scene.adapter.ledger_mut());
    assert_eq!(
        guarded.edge_calls(joint_id),
        1,
        "the retained-S1 claim reduces S1 direct, keeping its observed call"
    );
    assert_eq!(
        guarded.registry.joint_direct_fallback(),
        1,
        "it is counted as a call reduced without Joint evidence"
    );
    assert_eq!(
        guarded.scene.adapter.ledger().staged(),
        0,
        "it never stages against the wiped H8"
    );
    assert_eq!(
        guarded.registry.feed_mode_for_test(joint_id),
        Some(FeedMode::Joint),
        "the feed stays Joint for every other call"
    );
}

/// N1/C4: a retained-S1 claim whose own Joint feed still holds a
/// queued call falls that feed back in order before reducing the claim
/// direct. The queued call replays first, the ending is named
/// `joint_fallback_stashed_admission` once for its caller, and the
/// orphan keeps its observed call as a plain S1 row. Reducing direct
/// without the ordered fallback would overtake the queued call and
/// leave its staging behind.
#[test]
fn key_operation_voided_claim_behind_a_queued_call_falls_back_in_order() {
    use crate::discovery::caller_registry::instance_input::{AdmittedInstanceCall, PlainS1Cause};
    let mut guarded = GuardedScene::new();
    let bootstrap = guarded.scene.bootstrap();
    let joint_key = guarded.key(1);
    guarded
        .registry
        .install_joint_receipt(joint_key.clone(), bootstrap);
    let (_, joint_id) = guarded.register(1);
    // A completed Init stays queued on the Joint feed awaiting its seal.
    let init = ShapedS1::shaped("C_SignInit", CkRv::OK.0, RSA_PKCS, init_capture());
    let (init_facts, init_position) = guarded.admit_shape(&init);
    guarded.observe(&joint_key, init_position, init_facts);
    guarded
        .registry
        .publish_with_ledger(guarded.scene.adapter.ledger_mut());
    assert_eq!(
        guarded.registry.feed_mode_for_test(joint_id),
        Some(FeedMode::Joint),
        "the Init selects the Joint feed"
    );
    assert_eq!(
        guarded.scene.adapter.ledger().staged(),
        1,
        "the Init is queued awaiting its seal"
    );
    // A retained-S1 admission from the same instance arrives after
    // the queued Init; reducing it direct must not overtake it.
    let sign = ShapedS1::shaped("C_Sign", CkRv::OK.0, 0, op_capture());
    let (facts, position) = guarded.admit_shape(&sign);
    let mut orphan =
        AdmittedInstanceCall::scripted(joint_key.clone(), guarded.caller, position, facts);
    orphan.retain_as_plain_s1(PlainS1Cause::Unclaimable);
    guarded.registry.observe_instance_semantic(orphan);
    guarded
        .registry
        .publish_with_ledger(guarded.scene.adapter.ledger_mut());
    let ended: Vec<_> = guarded
        .registry
        .gaps()
        .iter()
        .cloned()
        .chain(guarded.registry.staged_gaps_for_test())
        .filter(|gap| gap.reason == "joint_fallback_stashed_admission")
        .map(|gap| (gap.caller, gap.reason))
        .collect();
    assert_eq!(
        ended,
        [(
            Some(guarded.caller),
            "joint_fallback_stashed_admission".to_string()
        )],
        "the voided-claim fallback is named once, for its caller"
    );
    assert_eq!(
        guarded.registry.feed_mode_for_test(joint_id),
        Some(FeedMode::S1Only),
        "the feed falls back for the queued call"
    );
    assert_eq!(
        guarded.registry.joint_direct_fallback(),
        1,
        "the orphan is counted once as a call reduced without Joint evidence"
    );
    assert_eq!(
        (
            guarded.edge_calls(joint_id),
            guarded.edge_started(joint_id),
            guarded.edge_completed(joint_id)
        ),
        (2, 1, 1),
        "the queued Init replays before the orphan's Sign reduces"
    );
    assert_eq!(
        guarded.scene.adapter.ledger().staged(),
        0,
        "the fallback releases every queued ticket"
    );
}

/// N1: seal delivery replays the staged head through the shared
/// reducer, releases the ledger, and capture commits Populated from
/// the retained projection.
#[test]
fn key_operation_joint_seal_delivery_replays_and_populates_capture() {
    let mut guarded = GuardedScene::new();
    let bootstrap = guarded.scene.bootstrap();
    let joint_key = guarded.key(1);
    guarded
        .registry
        .install_joint_receipt(joint_key.clone(), bootstrap);
    let (_, joint_id) = guarded.register(1);

    // The create grounds the key and the getattr establishes its
    // label (as every proved-key flow does); the sign then
    // aggregates against it.
    let get = ShapedS1 {
        getattr_cells: vec![(1u8, 1u8, 3u16), (2u8, 1u8, 0u16), (5u8, 1u8, 2048u16)],
        ..ShapedS1::shaped("C_GetAttributeValue", CkRv::OK.0, 0, 0)
    };
    let flow = [
        ShapedS1::shaped("C_CreateObject", CkRv::OK.0, 0, 0),
        get,
        ShapedS1::shaped("C_SignInit", CkRv::OK.0, RSA_PKCS, init_capture()),
        ShapedS1::shaped("C_Sign", CkRv::OK.0, 0, op_capture()),
    ];
    let mut last_seal = None;
    for shape in &flow {
        let (facts, position) = guarded.admit_shape(shape);
        guarded.observe(&joint_key, position, facts);
        guarded
            .registry
            .publish_with_ledger(guarded.scene.adapter.ledger_mut());
        ingest_call(&mut guarded.scene, shape, position);
        let seal = guarded.scene.seal().expect("single-call quantum seals");
        let outcome = guarded.registry.deliver_joint_algorithm_seal_for_test(
            joint_id,
            &seal,
            &guarded.scene.model,
            guarded.scene.adapter.ledger_mut(),
        );
        assert_eq!(
            outcome,
            SealApplyOutcome::ReplayedOne,
            "{} replays once",
            shape.name
        );
        last_seal = Some(seal);
    }
    assert_eq!(
        guarded.scene.adapter.ledger().staged(),
        0,
        "replay releases tickets"
    );
    assert_eq!(guarded.registry.joint_direct_fallback(), 0);
    assert_eq!(
        guarded.edge_calls(joint_id),
        4,
        "each quantum reduced exactly once"
    );
    assert_eq!(guarded.edge_started(joint_id), 1);

    let observations = guarded.registry.joint_observations(41);
    assert_eq!(observations.revision, 41);
    assert_eq!(observations.status, ObsStatus::Populated);
    assert_eq!(observations.reason, "none");
    assert_eq!(observations.key_operations.len(), 1);
    let row = &observations.key_operations[0];
    assert_eq!(
        (row.category, row.role, row.metadata_at_use),
        ("sign", "key", "rsa_2048"),
        "the proved key joins its label"
    );
    assert_eq!(
        (row.started, row.completed),
        (1, 1),
        "the sign operation aggregates once"
    );

    // Unknown instances hold without effect.
    let last_seal = last_seal.expect("four quanta sealed");
    assert_eq!(
        guarded.registry.deliver_joint_algorithm_seal_for_test(
            RegistryInstanceId::from_raw(99),
            &last_seal,
            &guarded.scene.model,
            guarded.scene.adapter.ledger_mut(),
        ),
        SealApplyOutcome::Held,
    );
}

/// N1: failure delivery disposes retained staging, degrades the feed
/// to S1Only, releases the guard — and still retains the H8
/// projection for capture.
/// No-projection loss arm, the loss-before-first-delivery twin of
/// `key_operation_joint_failure_delivery_retains_projection`: semantic
/// loss lands on a Joint feed holding one staged call before any
/// delivery, so no projection exists. The section names the loss as
/// partial with the disposed call counted once, never bootstrap
/// silence and never a guessed row.
#[test]
fn key_operation_loss_before_first_delivery_names_authority_lost() {
    use crate::discovery::caller_registry::instance_input::{
        InstanceReason, Scope, loss, position,
    };
    let mut g = GuardedScene::new();
    let bootstrap = g.scene.bootstrap();
    let key = g.key(1);
    g.registry.install_joint_receipt(key.clone(), bootstrap);
    let (_, id) = g.register(1);
    let init = ShapedS1::shaped("C_SignInit", CkRv::OK.0, RSA_PKCS, init_capture());
    let (facts, pos) = g.admit_shape(&init);
    g.observe(&key, pos, facts);
    g.registry.publish_with_ledger(g.scene.adapter.ledger_mut());
    assert_eq!(g.scene.adapter.ledger().staged(), 1);
    assert_eq!(g.registry.feed_mode_for_test(id), Some(FeedMode::Joint));
    assert_eq!(
        g.registry.joint_observations(1).status,
        ObsStatus::Unavailable,
        "nothing delivered or lost yet"
    );
    let barrier = g.scene.fixture.admit_function("C_Sign").h0_ordinal();
    g.registry.note_instance_semantic_loss(loss(
        Scope::Exact(key.clone()),
        position(g.domain, barrier),
        InstanceReason::SemanticLoss,
    ));
    g.registry.publish_with_ledger(g.scene.adapter.ledger_mut());
    let after = g.registry.joint_observations(2);
    assert_eq!(
        (after.status, after.reason),
        (ObsStatus::Partial, "authority_lost"),
        "{:?}",
        after.unattributed
    );
    assert_eq!(
        after
            .unattributed
            .iter()
            .map(|row| (row.reason, row.count))
            .collect::<Vec<_>>(),
        vec![("record_lost", 1)],
        "the staged call counts once"
    );
    assert!(after.key_operations.is_empty(), "no row is guessed");
}

/// Projection-path twin of the pre-delivery loss pin: after one
/// delivered seal, semantic loss disposes the next staged call while
/// the feed stays Joint. The delivered row stays, the disposed call
/// counts as `record_lost`, and the section is partial under lost
/// authority, never `populated` beside a counted loss.
#[test]
fn key_operation_loss_after_delivery_keeps_rows_partial() {
    use crate::discovery::caller_registry::instance_input::{
        InstanceReason, Scope, loss, position,
    };
    let mut g = GuardedScene::new();
    let bootstrap = g.scene.bootstrap();
    let key = g.key(1);
    g.registry.install_joint_receipt(key.clone(), bootstrap);
    let (_, id) = g.register(1);
    let init = ShapedS1::shaped("C_SignInit", CkRv::OK.0, RSA_PKCS, init_capture());
    let sign = ShapedS1::shaped("C_Sign", CkRv::OK.0, 0, op_capture());
    let (facts, pos) = g.admit_shape(&init);
    g.observe(&key, pos, facts);
    g.registry.publish_with_ledger(g.scene.adapter.ledger_mut());
    ingest_call(&mut g.scene, &init, pos);
    let seal = g.scene.seal().expect("healthy call seals");
    assert_eq!(
        g.registry.deliver_joint_algorithm_seal_for_test(
            id,
            &seal,
            &g.scene.model,
            g.scene.adapter.ledger_mut()
        ),
        SealApplyOutcome::ReplayedOne
    );
    let delivered = g.registry.joint_observations(1);
    assert_eq!(
        (delivered.status, delivered.reason),
        (ObsStatus::Populated, "none")
    );
    let (facts, pos) = g.admit_shape(&sign);
    g.observe(&key, pos, facts);
    g.registry.publish_with_ledger(g.scene.adapter.ledger_mut());
    assert_eq!(g.scene.adapter.ledger().staged(), 1);
    let barrier = g.scene.fixture.admit_function("C_Sign").h0_ordinal();
    g.registry.note_instance_semantic_loss(loss(
        Scope::Exact(key.clone()),
        position(g.domain, barrier),
        InstanceReason::SemanticLoss,
    ));
    g.registry.publish_with_ledger(g.scene.adapter.ledger_mut());
    assert_eq!(g.registry.feed_mode_for_test(id), Some(FeedMode::Joint));
    let after = g.registry.joint_observations(2);
    assert_eq!(
        after
            .unattributed
            .iter()
            .map(|row| (row.reason, row.count))
            .collect::<Vec<_>>(),
        vec![("record_lost", 1)],
        "the disposed call counts once"
    );
    assert_eq!(
        (after.status, after.reason),
        (ObsStatus::Partial, "authority_lost"),
        "a counted loss is never populated"
    );
}

// ==================== v0.7.2 F1: fold keeps proved key rows ====================

use crate::cli::TextVerbosity;
use crate::discovery::caller_registry::ImageAuthority;
use crate::inventory_present::render_snapshot_with_verbosity;

/// One fold twin scene: a real Harness coordinator (production
/// admission and retirement) with Joint delivery on its own
/// registry, so `retire_rendered_callers` runs the true fold.
struct FoldScene {
    harness: Harness,
    scene: JointScene,
    domain: NativeDomainId,
    module: ModuleKey,
    pids: Vec<u32>,
    next_id: u32,
}
