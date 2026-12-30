
impl FoldScene {
    fn new() -> Self {
        let harness = Harness::new(RegistryLimits::default_limits()).unwrap();
        let scene = JointScene::new();
        let domain = NativeDomainId::try_mint().expect("fresh domain");
        let module = ModuleKey::Known {
            identity: crate::discovery::identity::KernelFileIdentity::scripted(1, 2, 3),
            sha256: None,
        };
        Self {
            harness,
            scene,
            domain,
            module,
            pids: Vec::new(),
            next_id: 0,
        }
    }

    fn admit(&mut self, pid: u32) -> CallerId {
        self.harness.source().spawn(pid, 1000 + u64::from(pid));
        self.pids.push(pid);
        let observed: std::collections::BTreeSet<u32> = self.pids.iter().copied().collect();
        let now = self.harness.now_ns();
        let events = self.harness.coordinator_mut().adapter_mut().reconcile(
            &observed,
            &mut |_| ImageAuthority::ScanPinned,
            now,
        );
        self.harness
            .coordinator_mut()
            .apply_reconcile_events(&events, now);
        self.harness.advance(10);
        self.harness
            .coordinator()
            .adapter()
            .live_id(pid)
            .expect("production admission retains the caller")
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

    fn admit_shape(&mut self, call: &ShapedS1) -> (SemanticCall, u64) {
        let admitted = admit_call_input(&mut self.scene, call);
        self.scene
            .adapter
            .attest_key(&admitted)
            .expect("call attests");
        (admitted.s1_facts().clone(), admitted.h0_ordinal())
    }

    /// One sealed key use on `caller`'s Joint feed: install, register,
    /// observe an init, seal and deliver it. The association stays
    /// open (active) until its sign seals.
    fn deliver_proved_use(
        &mut self,
        caller: CallerId,
        router: u64,
    ) -> (InstanceKey, RegistryInstanceId) {
        self.harness
            .coordinator_mut()
            .registry_mut()
            .note_journal_linked(true);
        let bootstrap = self.scene.bootstrap();
        let key = self.key(router);
        assert!(
            self.harness
                .coordinator_mut()
                .registry_mut()
                .install_joint_receipt(key.clone(), bootstrap),
            "the grant installs"
        );
        let id = RegistryInstanceId::from_raw(self.next_id);
        self.next_id += 1;
        self.harness
            .coordinator_mut()
            .registry_mut()
            .scripted_module_edge(self.module.clone(), caller);
        self.harness
            .coordinator_mut()
            .registry_mut()
            .note_instance(AdmittedInstance::scripted(key.clone(), caller));
        self.harness.coordinator_mut().registry_mut().publish();
        assert!(
            self.harness
                .coordinator()
                .registry()
                .feed_mode_for_test(id)
                .is_some(),
            "registration retains the instance"
        );
        let init = ShapedS1::shaped("C_SignInit", CkRv::OK.0, RSA_PKCS, init_capture());
        let (facts, pos) = self.admit_shape(&init);
        self.harness
            .coordinator_mut()
            .registry_mut()
            .observe_instance_semantic(AdmittedInstanceCall::scripted(
                key.clone(),
                caller,
                pos,
                facts,
            ));
        self.harness
            .coordinator_mut()
            .registry_mut()
            .publish_with_ledger(self.scene.adapter.ledger_mut());
        ingest_call(&mut self.scene, &init, pos);
        let seal = self.scene.seal().expect("healthy call seals");
        assert_eq!(
            self.harness
                .coordinator_mut()
                .registry_mut()
                .deliver_joint_algorithm_seal_for_test(
                    id,
                    &seal,
                    &self.scene.model,
                    self.scene.adapter.ledger_mut()
                ),
            SealApplyOutcome::ReplayedOne,
            "the sealed use delivers"
        );
        (key, id)
    }

    /// Seal the open use's sign: the proved association completes
    /// (no open active left for a retirement to settle).
    fn seal_sign_use(&mut self, key: &InstanceKey, caller: CallerId, id: RegistryInstanceId) {
        let sign = ShapedS1::shaped("C_Sign", CkRv::OK.0, 0, op_capture());
        let (facts, pos) = self.admit_shape(&sign);
        self.harness
            .coordinator_mut()
            .registry_mut()
            .observe_instance_semantic(AdmittedInstanceCall::scripted(
                key.clone(),
                caller,
                pos,
                facts,
            ));
        self.harness
            .coordinator_mut()
            .registry_mut()
            .publish_with_ledger(self.scene.adapter.ledger_mut());
        ingest_call(&mut self.scene, &sign, pos);
        let seal = self.scene.seal().expect("healthy terminal seals");
        assert_eq!(
            self.harness
                .coordinator_mut()
                .registry_mut()
                .deliver_joint_algorithm_seal_for_test(
                    id,
                    &seal,
                    &self.scene.model,
                    self.scene.adapter.ledger_mut()
                ),
            SealApplyOutcome::ReplayedOne,
            "the sealed terminal delivers"
        );
    }

    fn retire_pid(&mut self, pid: u32) {
        self.harness.source().kill(pid);
        self.pids.retain(|live| *live != pid);
        let observed: std::collections::BTreeSet<u32> = self.pids.iter().copied().collect();
        let now = self.harness.now_ns();
        let events = self.harness.coordinator_mut().adapter_mut().reconcile(
            &observed,
            &mut |_| ImageAuthority::ScanPinned,
            now,
        );
        self.harness
            .coordinator_mut()
            .apply_reconcile_events(&events, now);
        self.harness.advance(10);
    }

    fn fold(&mut self, caller: CallerId) -> u64 {
        self.harness
            .coordinator_mut()
            .note_rendered_callers(&[caller]);
        let now = self.harness.now_ns();
        self.harness
            .coordinator_mut()
            .retire_rendered_callers(now, None)
            .retired
    }

    fn presentation(&self) -> Presentation {
        Presentation::capture(self.harness.coordinator(), "fold-twin", 1, 2, 7)
    }
}

/// The provider segment of a concise tally line normalized away:
/// `  {name}: {segment}` becomes `  <provider>: {segment}`. Header
/// and reason lines pass through untouched for exact comparison.
fn normalize_key_provider(line: &str) -> String {
    let Some(rest) = line.strip_prefix("  ") else {
        return line.to_string();
    };
    let Some((_, segment)) = rest.split_once(": ") else {
        return line.to_string();
    };
    format!("  <provider>: {segment}")
}

/// Per-category completed/failed/active totals across a concise
/// block's tally lines: `  {name}: {category} {c} completed, {f}
/// returned ..., {a} active {unit}`.
fn key_tally_totals(block: &[String]) -> std::collections::BTreeMap<String, (u64, u64, u64)> {
    let mut totals = std::collections::BTreeMap::new();
    for line in block {
        let Some(rest) = line.strip_prefix("  ") else {
            continue;
        };
        let Some((_, segment)) = rest.split_once(": ") else {
            continue;
        };
        let words: Vec<&str> = segment.split_whitespace().collect();
        let (Some(completed_at), Some(active_at)) = (
            words.iter().position(|word| *word == "completed,"),
            words.iter().position(|word| *word == "active"),
        ) else {
            continue;
        };
        let category = words[0].to_string();
        let completed = words[completed_at - 1].parse::<u64>().expect("tally count");
        let failed = words[completed_at + 1].parse::<u64>().expect("tally count");
        let active = words[active_at - 1].parse::<u64>().expect("tally count");
        let slot = totals.entry(category).or_insert((0u64, 0u64, 0u64));
        slot.0 = slot.0.saturating_add(completed);
        slot.1 = slot.1.saturating_add(failed);
        slot.2 = slot.2.saturating_add(active);
    }
    totals
}

/// The concise `key operations:` block: the header plus its indented
/// tallies, the exact lines a folded row must not hide.
fn key_ops_text_block(text: &str) -> Vec<String> {
    let mut block = Vec::new();
    let mut inside = false;
    for line in text.lines() {
        if line.starts_with("key operations:") {
            inside = true;
            block.push(line.to_string());
            continue;
        }
        if inside && line.starts_with("  ") {
            block.push(line.to_string());
            continue;
        }
        if inside {
            break;
        }
    }
    block
}

/// One JSONL reconstruction of a committed section: emit every row,
/// read the stream back, replay it like the consumer.
fn jsonl_reconstruction(observations: &ObjectObservations) -> (usize, Reconstructed) {
    let dir = private_tempdir();
    let path = dir.path().join("events.jsonl");
    let mut writer = EventWriter::create(&path, 1 << 20, 5).unwrap();
    let mut emitter = KeyOperationEmitter::new();
    let emission = emitter.emit(&mut writer, observations, 1_000).unwrap();
    assert_eq!(emission.deferred, 0, "one section drains in one emission");
    drop(writer);
    let lines = read_stream(dir.path(), "events.jsonl");
    (emission.emitted, reconstruct(&lines))
}

/// Sole clean feed: retiring the last Joint feed must not hide its
/// proved rows. JSON, JSONL and concise text agree before and after
/// the real coordinator fold.
#[test]
fn fold_sole_clean_feed_keeps_proved_rows_across_renders() {
    let mut scene = FoldScene::new();
    let pid = 5001;
    let caller = scene.admit(pid);
    let (key, id) = scene.deliver_proved_use(caller, 1);
    scene.seal_sign_use(&key, caller, id);
    assert_eq!(scene.harness.coordinator().registry().joint_feeds(), 1);

    let before = scene.presentation();
    assert_eq!(
        (
            before.object_observations.status,
            before.object_observations.reason
        ),
        (ObsStatus::Populated, "none")
    );
    assert!(
        !before.object_observations.key_operations.is_empty(),
        "the sealed use proves rows"
    );
    assert!(
        before
            .object_observations
            .key_operations
            .iter()
            .all(|row| row.active == 0),
        "the completed use leaves no open active: {:?}",
        before.object_observations.key_operations
    );
    let json_before = render_json_from_presentation(&before);
    let section_before = json_before["object_observations"].clone();
    let (emitted_before, jsonl_before) = jsonl_reconstruction(&before.object_observations);
    assert!(!jsonl_before.known.is_empty(), "JSONL carries proved rows");
    let text_before = render_snapshot_with_verbosity(&before, TextVerbosity::Concise);
    let block_before = key_ops_text_block(&text_before);
    assert!(
        block_before
            .first()
            .is_some_and(|line| line.contains("populated")),
        "concise text names the populated section: {block_before:?}"
    );

    scene.retire_pid(pid);
    let record = scene
        .harness
        .coordinator()
        .adapter()
        .record(caller)
        .expect("retired record retained");
    assert!(record.retired, "production reconcile retires the dead pid");
    assert_eq!(scene.fold(caller), 1, "the rendered exited row folds");
    assert_eq!(
        scene.harness.coordinator().registry().joint_feeds(),
        0,
        "the fold decrements the live-feed census"
    );

    let after = scene.presentation();
    assert_eq!(
        (
            after.object_observations.status,
            after.object_observations.reason
        ),
        (ObsStatus::Populated, "none"),
        "proved rows survive the fold with their status"
    );
    assert_eq!(
        after.object_observations.key_operations, before.object_observations.key_operations,
        "the exact proved rows survive"
    );
    let json_after = render_json_from_presentation(&after);
    assert_eq!(
        json_after["object_observations"], section_before,
        "the JSON section is stable across the fold"
    );
    let (emitted_after, jsonl_after) = jsonl_reconstruction(&after.object_observations);
    assert_eq!(emitted_after, emitted_before, "JSONL emits the same rows");
    assert_eq!(
        jsonl_after.known, jsonl_before.known,
        "JSONL keeps proved rows"
    );
    // Concise text keeps the block exactly: the folded instance
    // keeps its provider display name through the departed
    // aggregate's join keys (the escalated CBOM-join question is
    // answered — the proved instance outliving its instances[] row
    // rejoins). The raw blocks compare exactly, and so do the
    // normalized ones.
    let text_after = render_snapshot_with_verbosity(&after, TextVerbosity::Concise);
    let block_after = key_ops_text_block(&text_after);
    assert_eq!(
        block_after, block_before,
        "folded renders exactly like live: {block_after:?}"
    );
    let normalized_before: Vec<String> = block_before
        .iter()
        .map(|line| normalize_key_provider(line))
        .collect();
    let normalized_after: Vec<String> = block_after
        .iter()
        .map(|line| normalize_key_provider(line))
        .collect();
    assert_eq!(
        normalized_after, normalized_before,
        "concise text keeps the proved rows exactly: {block_after:?} vs {block_before:?}"
    );
    assert!(
        !block_after
            .iter()
            .any(|line| line.contains("unidentified provider")),
        "the folded instance keeps its provider name: {block_after:?}"
    );
    assert!(
        !block_before
            .iter()
            .any(|line| line.contains("unidentified provider")),
        "the live instance names its provider: {block_before:?}"
    );
    assert!(
        !block_after
            .iter()
            .any(|line| line.contains("not available")),
        "concise text never hides proved rows: {block_after:?}"
    );
}

/// Loss plus a healthy sibling: folding the departed feed must keep
/// its named loss count beside the sibling's rows, on all three
/// surfaces.
#[test]
fn fold_lossy_feed_keeps_named_loss_beside_healthy_sibling() {
    use crate::discovery::caller_registry::instance_input::{
        InstanceReason, Scope, loss, position,
    };
    let mut scene = FoldScene::new();
    let pid_a = 5011;
    let pid_b = 5012;
    let caller_a = scene.admit(pid_a);
    let caller_b = scene.admit(pid_b);
    let (key_a, _id_a) = scene.deliver_proved_use(caller_a, 1);
    let (key_b, id_b) = scene.deliver_proved_use(caller_b, 2);
    scene.seal_sign_use(&key_b, caller_b, id_b);
    assert_eq!(scene.harness.coordinator().registry().joint_feeds(), 2);

    // A counted loss on the departing feed: one more call stages,
    // then its history disposes.
    let sign = ShapedS1::shaped("C_Sign", CkRv::OK.0, 0, op_capture());
    let (facts, pos) = scene.admit_shape(&sign);
    scene
        .harness
        .coordinator_mut()
        .registry_mut()
        .observe_instance_semantic(AdmittedInstanceCall::scripted(
            key_a.clone(),
            caller_a,
            pos,
            facts,
        ));
    scene
        .harness
        .coordinator_mut()
        .registry_mut()
        .publish_with_ledger(scene.scene.adapter.ledger_mut());
    let barrier = scene.scene.fixture.admit_function("C_Sign").h0_ordinal();
    scene
        .harness
        .coordinator_mut()
        .registry_mut()
        .note_instance_semantic_loss(loss(
            Scope::Exact(key_a.clone()),
            position(scene.domain, barrier),
            InstanceReason::SemanticLoss,
        ));
    scene
        .harness
        .coordinator_mut()
        .registry_mut()
        .publish_with_ledger(scene.scene.adapter.ledger_mut());

    let before = scene.presentation();
    assert_eq!(
        (
            before.object_observations.status,
            before.object_observations.reason
        ),
        (ObsStatus::Partial, "authority_lost")
    );
    let lost_before: Vec<(&str, u64)> = before
        .object_observations
        .unattributed
        .iter()
        .map(|row| (row.reason, row.count))
        .collect();
    assert_eq!(lost_before, vec![("record_lost", 1)]);
    let json_before = render_json_from_presentation(&before);
    let section_before = json_before["object_observations"].clone();
    let (_, jsonl_before) = jsonl_reconstruction(&before.object_observations);
    let text_before = render_snapshot_with_verbosity(&before, TextVerbosity::Concise);
    let block_before = key_ops_text_block(&text_before);
    assert!(
        block_before
            .first()
            .is_some_and(|line| line.contains("partial")),
        "concise text names the partial section: {block_before:?}"
    );

    scene.retire_pid(pid_a);
    assert_eq!(scene.fold(caller_a), 1, "the lossy row folds");
    assert_eq!(
        scene.harness.coordinator().registry().joint_feeds(),
        1,
        "the fold decrements the live-feed census past the sibling"
    );
    assert!(
        scene
            .harness
            .coordinator()
            .adapter()
            .record(caller_b)
            .is_some(),
        "the healthy sibling stays"
    );

    let after = scene.presentation();
    assert_eq!(
        (
            after.object_observations.status,
            after.object_observations.reason
        ),
        (ObsStatus::Partial, "authority_lost"),
        "the folded loss still names itself beside the healthy sibling"
    );
    let lost_after: Vec<(&str, u64)> = after
        .object_observations
        .unattributed
        .iter()
        .map(|row| (row.reason, row.count))
        .collect();
    assert_eq!(
        lost_after,
        vec![("record_lost", 1)],
        "the named loss survives"
    );
    // The loss already settled the departed feed's open active to
    // unknown (the proof left with the caller; the S1 stands), by
    // design — so the settled rows are exactly stable across the
    // fold, beside the sibling's completed row.
    assert_eq!(
        after.object_observations.key_operations, before.object_observations.key_operations,
        "the settled proved rows survive exactly"
    );
    let json_after = render_json_from_presentation(&after);
    assert_eq!(
        json_after["object_observations"], section_before,
        "the JSON section is stable across the lossy fold"
    );
    let (_, jsonl_after) = jsonl_reconstruction(&after.object_observations);
    assert_eq!(
        jsonl_after.known, jsonl_before.known,
        "JSONL keeps proved rows exactly"
    );
    // Concise text keeps the partial header counts, the exact loss
    // line and the per-category tally totals; the folded feed keeps
    // its provider name through the departed join keys beside the
    // sibling, so the grouping stays whole (the escalated CBOM-join
    // question is answered).
    let text_after = render_snapshot_with_verbosity(&after, TextVerbosity::Concise);
    let block_after = key_ops_text_block(&text_after);
    assert_eq!(
        block_after, block_before,
        "folded renders exactly like live: {block_after:?}"
    );
    let totals_before = key_tally_totals(&block_before);
    assert!(
        !totals_before.is_empty(),
        "the twin parses tallies before the fold: {block_before:?}"
    );
    assert_eq!(
        key_tally_totals(&block_after),
        totals_before,
        "concise keeps exact tally totals across the fold: {block_after:?}"
    );
    let header_before = block_before.first().expect("partial header");
    let header_after = block_after.first().expect("partial header");
    assert!(
        header_after.contains("partial"),
        "concise text stays partial, never hidden: {block_after:?}"
    );
    assert_eq!(
        header_without_provider_count(header_after),
        header_without_provider_count(header_before),
        "concise header keeps every count: {block_after:?}"
    );
    assert_eq!(
        header_provider_count(header_after),
        header_provider_count(header_before),
        "the fold keeps one provider group: {block_after:?}"
    );
    assert_eq!(
        block_after
            .iter()
            .find(|line| line.contains("per-key tracking lost")),
        block_before
            .iter()
            .find(|line| line.contains("per-key tracking lost")),
        "concise still names the loss beside exact rows: {block_after:?}"
    );
    assert!(
        !block_after
            .iter()
            .any(|line| line.contains("unidentified provider")),
        "the folded feed keeps its provider name: {block_after:?}"
    );
    assert!(
        block_after.iter().any(|line| {
            line.starts_with("  ")
                && line.contains(": ")
                && line.contains("sign")
                && !line.contains("unidentified provider")
        }),
        "the healthy sibling keeps its provider name: {block_after:?}"
    );
    assert!(
        !block_after
            .iter()
            .any(|line| line.contains("not available")),
        "concise text never hides proved rows: {block_after:?}"
    );
}

/// Capped sole feed: a Joint feed that exhausted the key-row budget
/// reports `partial/row_budget_exhausted`, and folding the last feed
/// must not clear that status while the capture-wide refusal stands.
/// The refusal count, the retained proved row and the partial marker
/// stay pinned across the real coordinator fold.
#[test]
fn fold_capped_feed_keeps_row_budget_partial_across_last_fold() {
    let mut scene = FoldScene::new();
    scene
        .harness
        .coordinator_mut()
        .registry_mut()
        .set_joint_keyuse_capacity_for_test(1);
    let pid = 5021;
    let caller = scene.admit(pid);
    let (key, id) = scene.deliver_proved_use(caller, 1);
    scene.seal_sign_use(&key, caller, id);
    // A second use on its own instance: the reducer is full, so its
    // start refuses and latches the capture-wide budget evidence.
    let (_key2, _id2) = scene.deliver_proved_use(caller, 2);
    assert_eq!(
        scene.harness.coordinator().registry().joint_feeds(),
        2,
        "both instances feed Joint"
    );
    let keyuse = scene.harness.coordinator().registry().keyuse_for_test();
    assert!(
        keyuse.evidence().partial,
        "the full reducer latches the budget evidence"
    );
    assert_eq!(
        keyuse.evidence().rows_refused,
        1,
        "exactly the second start refuses"
    );

    let before = scene.presentation();
    assert_eq!(
        (
            before.object_observations.status,
            before.object_observations.reason
        ),
        (ObsStatus::Partial, "row_budget_exhausted")
    );
    assert_eq!(before.object_observations.budgets.key_occupied, 1);
    assert_eq!(before.object_observations.budgets.key_refused, 1);
    assert_eq!(
        before.object_observations.key_operations.len(),
        1,
        "the sealed use proves one row"
    );
    assert!(
        before
            .object_observations
            .key_operations
            .iter()
            .all(|row| row.active == 0),
        "the completed use leaves no open active"
    );
    let text_before = render_snapshot_with_verbosity(&before, TextVerbosity::Concise);
    let block_before = key_ops_text_block(&text_before);
    assert!(
        block_before
            .first()
            .is_some_and(|line| line.contains("partial")),
        "concise text names the partial section: {block_before:?}"
    );
    let totals_before = key_tally_totals(&block_before);
    assert_eq!(
        totals_before.get("sign"),
        Some(&(1, 0, 1)),
        "one completed use plus the refused start's open active: {block_before:?}"
    );
    assert!(
        block_before
            .iter()
            .any(|line| line.contains("hit their budget")),
        "concise names the exhausted row budget: {block_before:?}"
    );
    let (_, jsonl_before) = jsonl_reconstruction(&before.object_observations);
    assert!(!jsonl_before.known.is_empty(), "JSONL carries proved rows");

    scene.retire_pid(pid);
    assert_eq!(scene.fold(caller), 1, "the rendered exited row folds");
    assert_eq!(
        scene.harness.coordinator().registry().joint_feeds(),
        0,
        "the fold leaves no live Joint feed"
    );

    let after = scene.presentation();
    assert_eq!(
        (
            after.object_observations.status,
            after.object_observations.reason
        ),
        (ObsStatus::Partial, "row_budget_exhausted"),
        "the folded budget refusal still names itself with no live feed"
    );
    assert_eq!(after.object_observations.budgets.key_occupied, 1);
    assert_eq!(after.object_observations.budgets.key_refused, 1);
    assert_eq!(
        after.object_observations.key_operations, before.object_observations.key_operations,
        "the exact proved row survives"
    );
    let text_after = render_snapshot_with_verbosity(&after, TextVerbosity::Concise);
    let block_after = key_ops_text_block(&text_after);
    assert!(
        block_after
            .first()
            .is_some_and(|line| line.contains("partial")),
        "concise text stays partial, never hidden: {block_after:?}"
    );
    assert_eq!(
        key_tally_totals(&block_after).get("sign"),
        Some(&(1, 0, 0)),
        "completed stays while the fold settles the departed open active: {block_after:?}"
    );
    assert!(
        block_after
            .iter()
            .any(|line| line.contains("hit their budget")),
        "concise still names the exhausted row budget: {block_after:?}"
    );
    assert!(
        !block_after
            .iter()
            .any(|line| line.contains("not available")),
        "concise text never hides proved rows: {block_after:?}"
    );
    let (_, jsonl_after) = jsonl_reconstruction(&after.object_observations);
    assert_eq!(
        jsonl_after.known, jsonl_before.known,
        "JSONL keeps proved rows exactly"
    );
}

/// The concise header's provider-group total:
/// `key operations: ... on {n} provider(s); ...`.
fn header_provider_count(header: &str) -> u64 {
    header
        .split_once(" on ")
        .expect("header provider segment")
        .1
        .split_whitespace()
        .next()
        .expect("header provider count")
        .parse()
        .expect("header provider count")
}

/// The concise header minus its provider-group total, for exact
/// comparison across a grouping split.
fn header_without_provider_count(header: &str) -> String {
    let (head, tail) = header.split_once(" on ").expect("header provider segment");
    let (_, rest) = tail.split_once("; ").expect("header revision segment");
    format!("{head}; {rest}")
}

#[test]
fn key_operation_joint_failure_delivery_retains_projection() {
    let mut guarded = GuardedScene::new();
    let bootstrap = guarded.scene.bootstrap();
    let joint_key = guarded.key(1);
    guarded
        .registry
        .install_joint_receipt(joint_key.clone(), bootstrap);
    let (_, joint_id) = guarded.register(1);

    let shape = ShapedS1::shaped("C_SignInit", CkRv::OK.0, RSA_PKCS, init_capture());
    let (facts, position) = guarded.admit_shape(&shape);
    guarded.observe(&joint_key, position, facts);
    guarded
        .registry
        .publish_with_ledger(guarded.scene.adapter.ledger_mut());
    ingest_call(&mut guarded.scene, &shape, position);
    let failure = guarded
        .scene
        .seal_with_fault(7, 6)
        .expect_err("regressed fault cell voids the seal");
    assert_eq!(failure.gap, JournalGap::FaultChanged);
    let mut h3 = ScriptedH3Source::once(H3DispositionEvidence::scripted_clean(u64::MAX));
    let outcome = guarded.registry.deliver_joint_algorithm_failure_for_test(
        joint_id,
        &failure,
        &mut h3,
        &guarded.scene.model,
        guarded.scene.adapter.ledger_mut(),
    );
    assert_eq!(outcome, FailureApplyOutcome::Degraded { disposed: 1 });
    assert_eq!(
        guarded.registry.feed_mode_for_test(joint_id),
        Some(FeedMode::S1Only),
        "loss degrades the feed"
    );
    assert_eq!(guarded.registry.joint_feeds(), 0, "the guard releases");
    assert_eq!(
        guarded.scene.adapter.ledger().staged(),
        0,
        "disposal releases tickets"
    );

    // Capture still commits from the retained projection: the
    // section names the loss as partial with the disposed call
    // counted, never bootstrap silence or a whole-section ending.
    let observations = guarded.registry.joint_observations(42);
    assert_eq!(observations.revision, 42);
    assert_eq!(observations.status, ObsStatus::Partial);
    assert_eq!(observations.reason, "authority_lost");

    // Unknown instances ignore without effect.
    let mut h3 = ScriptedH3Source::once(H3DispositionEvidence::scripted_clean(u64::MAX));
    assert_eq!(
        guarded.registry.deliver_joint_algorithm_failure_for_test(
            RegistryInstanceId::from_raw(99),
            &failure,
            &mut h3,
            &guarded.scene.model,
            guarded.scene.adapter.ledger_mut(),
        ),
        FailureApplyOutcome::Ignored,
    );
}

/// N1 guard: with no install anywhere the registry reduces S1Only
/// — the N1 path cuts no production scope. On a linked lane the
/// observed key call is not silently dropped: it counts once as
/// `started_before_attach` in a partial section, with no row.
#[test]
fn key_operation_s1only_capture_counts_calls_without_rows() {
    let mut guarded = GuardedScene::new();
    let (key, id) = guarded.register(1);
    assert_eq!(
        guarded.registry.feed_mode_for_test(id),
        Some(FeedMode::S1Only)
    );
    let shape = ShapedS1::shaped("C_SignInit", CkRv::OK.0, RSA_PKCS, init_capture());
    let (facts, position) = guarded.admit_shape(&shape);
    guarded.observe(&key, position, facts);
    guarded.registry.publish();
    assert_eq!(guarded.edge_calls(id), 1, "plain S1Only reduction");
    assert_eq!(guarded.registry.joint_feeds(), 0);
    let observations = guarded.registry.joint_observations(7);
    assert_eq!(observations.revision, 7);
    assert_eq!(observations.status, ObsStatus::Partial);
    assert_eq!(observations.reason, "bootstrap_unavailable");
    assert_eq!(
        observations.unattributed,
        vec![crate::key_operation_projection::UnattributedRow {
            reason: "started_before_attach",
            count: 1,
        }]
    );
    assert!(observations.key_operations.is_empty());
    assert!(guarded.registry.keyuse_for_test().open().is_empty());
    assert!(
        guarded
            .registry
            .keyuse_for_test()
            .unknown_counters()
            .iter()
            .all(|r| r.active == 0 && r.completed == 0)
    );
}
