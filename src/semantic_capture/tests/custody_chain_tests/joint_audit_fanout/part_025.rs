
#[test]
fn joint_machine_request_ack_tracks_actual_preparation_and_attempted_error() {
    use crate::discovery::engine::inventory_coordinator::JointCommitProgress;
    for frozen in [false, true] {
        let mut fixture = MachineScene::new(1);
        fixture
            .scene
            .push(std::process::id(), 0, "C_CreateObject", 1);
        let old = fixture
            .scene
            .real
            .scene
            .coordinator
            .registry()
            .published_revision();
        let tails = fixture
            .scene
            .real
            .scene
            .coordinator
            .reference_engine_tail_stats();
        let unprepared = if frozen {
            for _ in 0..128 {
                fixture.service(1).unwrap();
                if fixture.scene.real.scene.coordinator.publication_pending() {
                    break;
                }
            }
            assert!(fixture.scene.real.scene.coordinator.publication_pending());
            None
        } else {
            fixture.service(1).unwrap();
            assert!(!fixture.scene.real.scene.coordinator.publication_pending());
            Some(
                fixture
                    .machine
                    .retained_raw_for_test()
                    .unwrap()
                    .h0_identity(),
            )
        };
        fixture.machine.begin_commit(true).unwrap();
        assert!(
            fixture.machine.begin_commit(false).is_err(),
            "a second request cannot replace the original demand"
        );
        if frozen {
            fixture.published_labeled("older frozen publication", Some(frozen));
            assert_eq!(
                fixture
                    .scene
                    .real
                    .scene
                    .coordinator
                    .registry()
                    .published_revision(),
                old + 1
            );
            assert!(
                matches!(
                    fixture.poll_commit(1).unwrap(),
                    JointCommitProgress::Pending
                ),
                "the older actual publication cannot acknowledge the later request"
            );
        }
        let before_requested = frozen.then(|| {
            (
                fixture
                    .scene
                    .real
                    .scene
                    .coordinator
                    .joint_capture()
                    .model()
                    .project(),
                fixture.reduced(),
                fixture.scene.drain.consumption_cut().unwrap(),
            )
        });
        // Autonomous service may finish the demand, but cannot consume the
        // requester's acknowledgement or allow a new request to replace it.
        fixture.published_labeled("requested publication", Some(frozen));
        if let Some((model, reduced, boundary)) = before_requested {
            assert_eq!(
                fixture
                    .scene
                    .real
                    .scene
                    .coordinator
                    .joint_capture()
                    .model()
                    .project(),
                model,
                "a quiet metadata publication cannot manufacture another object transition"
            );
            assert_eq!(fixture.reduced(), reduced);
            assert!(boundary.same_boundary(&fixture.scene.drain.consumption_cut().unwrap()));
        }
        assert_eq!(fixture.reduced(), [1]);
        assert_eq!(
            fixture
                .scene
                .real
                .scene
                .coordinator
                .reference_h3_audit_state(),
            (if frozen { 2 } else { 1 }, false),
            "each original publication takes exactly its own actual H3"
        );
        assert!(fixture.machine.begin_commit(false).is_err());
        let mut foreign = InventoryCoordinator::new(
            Scope::System,
            HookRegistry::builtin(),
            Vec::new(),
            vec![],
            OsProcessSource,
            RegistryLimits::default_limits(),
        )
        .unwrap();
        let foreign_revision = foreign.registry().published_revision();
        let native_reads = fixture.native.reads.get();
        {
            let MachineScene {
                scene,
                machine,
                native,
                finish,
                live_discovery,
            } = &mut fixture;
            let mut io = HeldMachineIo {
                drain: &mut scene.drain,
                h0: &scene.real.h0,
                producers: &scene.producers,
                attached: scene.attached.as_ref().unwrap(),
                native,
                finish: finish.as_mut(),
                live_discovery: live_discovery.as_mut(),
                stage_probe: None,
            };
            let mut budget = crate::inventory_semantics::JointWorkBudget {
                remaining_actions: 0,
                deadline: Instant::now() + Duration::from_secs(1),
            };
            assert!(
                machine
                    .poll_commit_with_io(&mut scene.real.lane, &mut foreign, &mut io, &mut budget)
                    .is_err(),
                "same producer words do not bind another canonical ledger to the pending acknowledgement"
            );
        }
        assert_eq!(foreign.registry().published_revision(), foreign_revision);
        assert_eq!(fixture.native.reads.get(), native_reads);
        let JointCommitProgress::Published(completion) = fixture.poll_commit(0).unwrap() else {
            panic!("service must retain the actual receipt until the requester consumes it");
        };
        if let Some(original) = unprepared {
            assert!(
                fixture.native.preparations[0].0 == original,
                "a request may bind to an old Raw only at its actual preparation"
            );
        }
        assert_eq!(
            completion.registry_published,
            old + if frozen { 2 } else { 1 }
        );
        let after = fixture
            .scene
            .real
            .scene
            .coordinator
            .reference_engine_tail_stats();
        assert_eq!(
            after.0 + after.1 - tails.0 - tails.1,
            if frozen { 2 } else { 1 }
        );
        assert_eq!(
            fixture
                .native
                .preparations
                .iter()
                .map(|(_, changed)| *changed)
                .collect::<Vec<_>>(),
            if frozen {
                vec![false, true]
            } else {
                vec![true]
            }
        );
        assert!(
            matches!(
                fixture.poll_commit(1).unwrap(),
                JointCommitProgress::Pending
            ),
            "a Published acknowledgement is consumed exactly once"
        );
    }

    let mut fixture = MachineScene::new(1);
    fixture
        .scene
        .push(std::process::id(), 0, "C_CreateObject", 1);
    fixture.native.fail_after_preparation = true;
    fixture.machine.begin_commit(true).unwrap();
    let tails = fixture
        .scene
        .real
        .scene
        .coordinator
        .reference_engine_tail_stats();
    let mut failed = false;
    for _ in 0..128 {
        if fixture.service(1).is_err() {
            failed = true;
            break;
        }
    }
    assert!(
        failed,
        "the real preparation is followed by the failed owned handoff"
    );
    assert!(fixture.scene.real.scene.coordinator.publication_pending());
    let attempted = fixture
        .scene
        .real
        .scene
        .coordinator
        .reference_engine_tail_stats();
    assert_eq!(attempted.0 + attempted.1 - tails.0 - tails.1, 1);
    assert_eq!(fixture.native.preparations.len(), 1);
    let identity = fixture.native.preparations[0].0;
    for _ in 0..3 {
        assert!(fixture.service(8).is_err());
        assert!(fixture.machine.begin_commit(false).is_err());
        assert!(
            fixture
                .machine
                .retained_raw_for_test()
                .unwrap()
                .h0_identity()
                == identity
        );
        assert_eq!(
            fixture
                .scene
                .real
                .scene
                .coordinator
                .reference_engine_tail_stats(),
            attempted
        );
        assert_eq!(fixture.native.preparations.len(), 1);
    }
}

const QUANTUM_ABANDONED: &str = "semantic quantum abandoned; lane continues";

/// Posed boot-clock base (nanoseconds) for the re-arm window twins:
/// an arbitrary instant; spacings are added in nanoseconds.
const POSED_REARM_START: u64 = 1_000_000_000_000;

impl MachineScene {
    /// Re-arm the latched machine through the real lane and coordinator.
    fn rearm(&mut self, reason: &str) -> Option<bool> {
        let Self { scene, machine, .. } = self;
        machine.rearm_after_running_refusal(
            &mut scene.real.lane,
            &mut scene.real.scene.coordinator,
            reason,
        )
    }

    /// Drive one quantum to Audited and refuse its whole-quantum native
    /// re-validation once: the busy-host transient.
    fn refuse_at_audited(&mut self, counter: u64) {
        self.refuse_at_audited_with(SemanticRefusal::Unavailable, counter);
    }

    /// Drive one quantum to Audited and refuse its whole-quantum native
    /// re-validation once with the posed reason (twins).
    fn refuse_at_audited_with(&mut self, reason: SemanticRefusal, counter: u64) {
        self.scene
            .push(std::process::id(), 0, "C_CreateObject", counter);
        self.reach_phase("Audited");
        self.native.fail_native_once = Some(reason);
        assert_eq!(
            self.service(1024),
            Err(reason),
            "the posed native refusal latches the running machine"
        );
        assert_eq!(self.machine.disposition_reason(), Some(reason));
    }

    fn all_gap_subjects(&self) -> Vec<String> {
        let registry = self.scene.real.scene.coordinator.registry();
        registry
            .gaps()
            .iter()
            .map(|gap| gap.subject.clone())
            .chain(
                registry
                    .staged_scope_gaps_for_test()
                    .into_iter()
                    .map(|(subject, _)| subject),
            )
            .collect()
    }

    /// Summed staged-call depth across every retained feed: the
    /// re-arm drain must count exactly these as disposed history.
    fn staged_total(&self) -> usize {
        self.scene
            .real
            .scene
            .coordinator
            .registry()
            .instance_semantic_edges()
            .map(|record| record.feed.staged_len())
            .sum()
    }

    /// Summed disposed-history counts across every retained feed.
    fn disposed_total(&self) -> u64 {
        self.scene
            .real
            .scene
            .coordinator
            .registry()
            .instance_semantic_edges()
            .map(|record| record.feed.history_disposed())
            .sum()
    }

    /// Summed unknown-key terminal outcomes preserved into joint
    /// key-use, as completed/failed/cancelled/unknown: the drain's
    /// preservation (not pure counts) lands here.
    fn unknown_terminals(&self) -> [u64; 4] {
        let mut sums = [0u64; 4];
        for row in self
            .scene
            .real
            .scene
            .coordinator
            .registry()
            .keyuse_for_test()
            .unknown_counters()
            .iter()
        {
            sums[0] += row.completed;
            sums[1] += row.failed;
            sums[2] += row.cancelled;
            sums[3] += row.unknown;
        }
        sums
    }

    /// The re-arm drain's load-bearing premise: a published quantum
    /// leaves no staged calls on any retained feed, so everything
    /// the drain drops is the abandoned quantum's.
    fn assert_no_staged_calls(&self, when: &str) {
        let staged: Vec<usize> = self
            .scene
            .real
            .scene
            .coordinator
            .registry()
            .instance_semantic_edges()
            .map(|record| record.feed.staged_len())
            .collect();
        assert!(
            !staged.is_empty(),
            "no retained feed exists after {when}: the premise check would be vacuous"
        );
        assert!(
            staged.iter().all(|len| *len == 0),
            "a published quantum leaves no staged calls ({when}): {staged:?}"
        );
    }
}

/// Owner rule "partial, never stop": a transient whole-quantum native
/// refusal mid-run abandons only that quantum, with named gaps, and the
/// lane re-arms; the next quantum publishes and records rows again
/// (the fenced void replays the recovery as fallback).
#[test]
fn joint_machine_running_audited_refusal_rearms_and_next_quantum_publishes() {
    use crate::inventory_semantics::JointServiceProgress;
    let mut fixture = MachineScene::new(1);
    fixture.prime(1);
    let reduced = fixture.reduced_for(0);
    // Applied quantum (the fenced void replays staged history): drive
    // to applied, then refuse.
    fixture
        .scene
        .push(std::process::id(), 0, "C_CreateObject", 2);
    fixture.reach_phase("Audited");
    let mut applied = false;
    for _ in 0..64 {
        match fixture.service(1) {
            Ok(JointServiceProgress::Published) => break,
            Ok(JointServiceProgress::Pending) => {}
            Err(reason) => panic!("the healthy commit must not refuse: {reason:?}"),
        }
        if fixture
            .scene
            .real
            .scene
            .coordinator
            .registry()
            .joint_publication_applied()
        {
            applied = true;
            break;
        }
    }
    assert!(applied, "the replayed quantum applies before the refusal");
    fixture.native.fail_native_once = Some(SemanticRefusal::Unavailable);
    assert_eq!(
        fixture.service(1024),
        Err(SemanticRefusal::Unavailable),
        "the posed native refusal latches the running machine"
    );
    assert!(
        fixture.scene.real.scene.coordinator.publication_pending(),
        "the refused quantum's publication stands before the re-arm"
    );
    assert_eq!(
        fixture.rearm("semantic_unavailable"),
        Some(false),
        "a running Audited refusal with its frame re-arms (no demand was bound)"
    );
    assert_eq!(
        fixture.machine.rearm_refusal_for_test(),
        None,
        "a successful re-arm clears the recorded refusal"
    );
    assert_eq!(
        fixture.machine.disposition_reason(),
        None,
        "the latch clears"
    );
    assert_eq!(fixture.machine.diagnostic_snapshot_for_test().0, "Idle");
    assert!(
        !fixture.scene.real.scene.coordinator.publication_pending(),
        "the abandon disposed the refused quantum's publication"
    );
    let subjects = fixture.all_gap_subjects();
    for subject in ["unfinished joint publication abandoned", QUANTUM_ABANDONED] {
        assert!(
            subjects.iter().any(|seen| seen == subject),
            "{subject} is named: {subjects:?}"
        );
    }
    assert!(
        fixture.machine.begin_commit(false).is_ok(),
        "the re-armed lane accepts the next commit"
    );
    let revision = fixture
        .scene
        .real
        .scene
        .coordinator
        .registry()
        .published_revision();
    let disposed_before_recovery = fixture.disposed_total();
    fixture
        .scene
        .push(std::process::id(), 0, "C_CreateObject", 3);
    fixture.published_labeled("after running re-arm", None);
    assert!(
        fixture
            .scene
            .real
            .scene
            .coordinator
            .registry()
            .published_revision()
            > revision,
        "the next quantum publishes"
    );
    // The fenced void replays post-re-arm staging as fallback
    // (Fallback, not HistoryLoss): `reduced` rises by the recovery
    // call while disposed history stays put.
    assert_eq!(
        fixture.reduced_for(0),
        reduced + 1,
        "the fenced void replays the recovery call across the re-arm"
    );
    assert_eq!(
        fixture.disposed_total() - disposed_before_recovery,
        0,
        "replay disposes nothing"
    );
    // Journal history ingested in the abandoned quantum never certifies
    // later rows: the next collect fenced the abandoned history as
    // an explicitly lost interval, named.
    let subjects = fixture.all_gap_subjects();
    assert!(
        subjects
            .iter()
            .any(|seen| seen == "Joint key operations unavailable; retained S1"),
        "the void of the keys open across the abandoned quantum is named: {subjects:?}"
    );
    assert_eq!(
        subjects
            .iter()
            .filter(|seen| *seen == QUANTUM_ABANDONED)
            .count(),
        1,
        "one abandoned quantum, one gap"
    );
}

impl MachineScene {
    /// Drive one quantum to Auditing: the quantum is ingested and its
    /// admissions staged, but its audit has not run, so the machine
    /// still holds the raw ingested quantum and the coordinator still
    /// holds its untaken H3 disposition.
    fn reach_auditing(&mut self) {
        self.reach_phase("Auditing");
        assert!(
            self.scene
                .real
                .scene
                .coordinator
                .reference_h3_audit_state()
                .1,
            "Auditing holds the quantum's untaken H3 disposition"
        );
    }

    /// Drive one quantum to Auditing and refuse the audit's native
    /// construction once: the busy-host transient at the audit step.
    fn refuse_at_auditing_with(&mut self, reason: SemanticRefusal, counter: u64) {
        self.scene
            .push(std::process::id(), 0, "C_CreateObject", counter);
        self.reach_auditing();
        self.native.fail_native_once = Some(reason);
        assert_eq!(
            self.service(1024),
            Err(reason),
            "the posed native refusal latches the running machine"
        );
        assert_eq!(self.machine.disposition_reason(), Some(reason));
        assert_eq!(
            self.machine.diagnostic_snapshot_for_test().0,
            "Auditing",
            "the refusal latches at the audit step, with the raw quantum held"
        );
    }

    /// Summed S1 API returns across every retained feed.
    fn api_returns_total(&self) -> u64 {
        self.scene
            .real
            .scene
            .coordinator
            .registry()
            .instance_semantic_edges()
            .filter_map(|record| record.api_returns)
            .sum()
    }

    /// Calls the registry reduced S1-direct without Joint evidence,
    /// counted as not attributed (`joint_direct_fallback`).
    fn direct_fallback_total(&self) -> u64 {
        self.scene
            .real
            .scene
            .coordinator
            .registry()
            .joint_direct_fallback()
    }

    /// Every per-call counter a re-arm's accounting moves, summed over
    /// the retained feeds: S1 returns, reduced, disposed, fallback
    /// replays, staged depth, the registry's not-attributed direct
    /// fallbacks, and the unknown-key terminals.
    fn call_accounting(&self) -> (u64, u64, u64, u64, usize, u64, [u64; 4]) {
        let registry = self.scene.real.scene.coordinator.registry();
        let edges = || registry.instance_semantic_edges();
        (
            self.api_returns_total(),
            edges().map(|record| record.feed.reduced()).sum(),
            self.disposed_total(),
            edges().map(|record| record.feed.fallback_replayed()).sum(),
            self.staged_total(),
            self.direct_fallback_total(),
            self.unknown_terminals(),
        )
    }

    /// Whether the coordinator still holds an untaken H3 disposition.
    fn h3_pending(&self) -> bool {
        self.scene
            .real
            .scene
            .coordinator
            .reference_h3_audit_state()
            .1
    }

    /// Recover after a re-arm: the next quantum commits and publishes,
    /// staging nothing left over, and the lane never latches again.
    fn assert_recovers(&mut self, label: &str, counter: u64) {
        assert!(
            self.machine.begin_commit(false).is_ok(),
            "the re-armed lane accepts the next commit ({label})"
        );
        let revision = self
            .scene
            .real
            .scene
            .coordinator
            .registry()
            .published_revision();
        let preparations = self.native.preparations.len();
        self.scene
            .push(std::process::id(), 0, "C_CreateObject", counter);
        self.published_labeled(label, None);
        self.assert_no_staged_calls(label);
        assert_eq!(
            self.machine.disposition_reason(),
            None,
            "the recovered lane never latches ({label})"
        );
        assert!(
            self.native.preparations.len() > preparations,
            "the recovered quantum prepares anew, not a replay ({label})"
        );
        assert!(
            self.scene
                .real
                .scene
                .coordinator
                .registry()
                .published_revision()
                > revision,
            "the next quantum publishes ({label})"
        );
    }
}

/// Owner rule "partial, never stop", at the audit step: a busy-host
/// transient can refuse a quantum's audit before it runs (the raw
/// ingested quantum held, its H3 disposition untaken). The re-arm
/// disposes that quantum through the same counted paths as an
/// Audited refusal: the unapplied publication cancels (keeping its
/// staged registry facts for the next pass), the untaken H3 slot is
/// taken exactly as the audit takes it, and the raw quantum drops.
/// Nothing staged, so the scoped void fences nothing and the kept
/// facts seal exact with the recovery. The next quantum publishes,
/// and every call stays accounted: reduced plus disposed plus
/// not-attributed direct equals the S1 returns.
#[test]
fn joint_machine_running_auditing_refusal_rearms_and_next_quantum_publishes() {
    let mut fixture = MachineScene::new(1);
    fixture.prime(1);
    fixture.assert_no_staged_calls("the prime publish");
    let baseline_returns = fixture.api_returns_total();
    let reduced = fixture.reduced_for(0);
    let disposed_prime = fixture.disposed_total();
    let direct_prime = fixture.direct_fallback_total();
    let unknown_before = fixture.unknown_terminals();
    let pid = std::process::id();
    fixture.scene.push(pid, 0, "C_SignInit", 2);
    fixture.scene.push(pid, 0, "C_SignUpdate", 3);
    fixture.scene.push(pid, 0, "C_SignFinal", 4);
    fixture.reach_auditing();
    fixture.native.fail_native_once = Some(SemanticRefusal::Unavailable);
    assert_eq!(
        fixture.service(1024),
        Err(SemanticRefusal::Unavailable),
        "the audit-step refusal latches"
    );
    assert_eq!(fixture.machine.diagnostic_snapshot_for_test().0, "Auditing");
    assert!(
        fixture.scene.real.scene.coordinator.publication_pending(),
        "the refused quantum's publication stands before the re-arm"
    );
    assert_eq!(
        fixture.staged_total(),
        0,
        "an unaudited quantum applied nothing to the feeds"
    );
    assert_eq!(
        fixture.rearm("semantic_unavailable"),
        Some(false),
        "a running Auditing refusal re-arms (no demand was bound)"
    );
    assert_eq!(
        fixture.machine.rearm_refusal_for_test(),
        None,
        "a successful re-arm clears the recorded refusal"
    );
    assert_eq!(fixture.machine.running_rearms_for_test(), 1);
    assert_eq!(
        fixture.machine.disposition_reason(),
        None,
        "the latch clears"
    );
    assert_eq!(fixture.machine.diagnostic_snapshot_for_test().0, "Idle");
    assert!(
        !fixture.scene.real.scene.coordinator.publication_pending(),
        "the abandon cancelled the refused quantum's unapplied publication"
    );
    assert!(
        !fixture.h3_pending(),
        "the re-arm took the H3 disposition the refused audit left untaken"
    );
    let subjects = fixture.all_gap_subjects();
    for subject in ["unfinished joint publication abandoned", QUANTUM_ABANDONED] {
        assert!(
            subjects.iter().any(|seen| seen == subject),
            "{subject} is named: {subjects:?}"
        );
    }
    fixture.assert_recovers("after auditing re-arm", 5);
    assert!(
        fixture.reduced_for(0) > reduced,
        "calls after the re-arm are recorded"
    );
    assert_eq!(
        fixture.api_returns_total(),
        baseline_returns + 4,
        "S1 joins every call including the abandoned three"
    );
    // The cancelled publication kept its staged registry facts; the
    // scoped void fenced nothing (nothing staged), so they apply with
    // the recovery and seal exact as key rows (never S1-direct).
    assert_eq!(
        fixture.reduced_for(0) - reduced
            + (fixture.disposed_total() - disposed_prime)
            + (fixture.direct_fallback_total() - direct_prime),
        fixture.api_returns_total() - baseline_returns,
        "reduced, disposed and not-attributed calls cover every call across the re-arm"
    );
    assert_eq!(
        fixture.reduced_for(0) - reduced,
        4,
        "the abandoned three and the recovery call all seal exact"
    );
    assert_eq!(
        fixture.direct_fallback_total(),
        direct_prime,
        "nothing counts S1-direct across the re-arm"
    );
    let unknown_after = fixture.unknown_terminals();
    assert_eq!(
        (
            unknown_after[1] - unknown_before[1],
            unknown_after[2] - unknown_before[2],
            unknown_after[3] - unknown_before[3],
        ),
        (0, 0, 0),
        "the re-arm invents no failed, cancelled or unknown outcomes"
    );
    let subjects = fixture.all_gap_subjects();
    assert!(
        subjects
            .iter()
            .any(|seen| seen == "Joint key operations unavailable; retained S1"),
        "the void of the keys open across the abandoned quantum is named: {subjects:?}"
    );
    assert_eq!(
        subjects
            .iter()
            .filter(|seen| *seen == QUANTUM_ABANDONED)
            .count(),
        1,
        "one abandoned quantum, one gap"
    );
}

/// The audit's own preflight refusal at the audit step, the pool
/// shape of a busy host: the capture-wide semantic pool is full when
/// the audit reserves its loss storage, so the audit refuses and
/// returns the raw quantum unchanged. With a bound commit demand the
/// re-arm reports the abandon as the demand's publication, and once
/// the pool frees the next quantum publishes.
#[test]
fn joint_machine_auditing_pool_refusal_rearms_bound_demand_as_published() {
    let mut fixture = MachineScene::new(1);
    fixture.prime(1);
    let baseline_returns = fixture.api_returns_total();
    let reduced = fixture.reduced_for(0);
    let disposed_prime = fixture.disposed_total();
    let direct_prime = fixture.direct_fallback_total();
    fixture
        .scene
        .push(std::process::id(), 0, "C_CreateObject", 2);
    fixture.machine.begin_commit(true).unwrap();
    fixture.reach_auditing();
    assert_eq!(
        fixture.machine.diagnostic_snapshot_for_test().1,
        "Bound",
        "the commit demand is bound before the refusal"
    );
    let registry = fixture.scene.real.scene.coordinator.registry();
    let snapshot = registry.semantic_resource_snapshot();
    let hog = registry
        .reserve_semantic_storage(snapshot.limit_bytes - snapshot.charged_bytes)
        .expect("the test fills the remaining pool");
    let refused_before = fixture
        .scene
        .real
        .scene
        .coordinator
        .registry()
        .semantic_resource_snapshot()
        .refused;
    assert_eq!(
        fixture.service(1024),
        Err(SemanticRefusal::Unavailable),
        "the audit's refused reservation latches the running machine"
    );
    assert_eq!(fixture.machine.diagnostic_snapshot_for_test().0, "Auditing");
    assert!(
        fixture
            .scene
            .real
            .scene
            .coordinator
            .registry()
            .semantic_resource_snapshot()
            .refused
            > refused_before,
        "the pool refused the audit's reservation"
    );
    drop(hog);
    assert_eq!(
        fixture.rearm("semantic_unavailable"),
        Some(true),
        "a bound demand re-arms as published"
    );
    assert_eq!(fixture.machine.disposition_reason(), None);
    assert_eq!(fixture.machine.diagnostic_snapshot_for_test().0, "Idle");
    assert_eq!(
        fixture.machine.diagnostic_snapshot_for_test().1,
        "None",
        "the bound demand is cleared"
    );
    assert!(!fixture.h3_pending());
    assert!(!fixture.scene.real.scene.coordinator.publication_pending());
    fixture.assert_recovers("after auditing pool re-arm", 3);
    assert_eq!(
        fixture.reduced_for(0) - reduced
            + (fixture.disposed_total() - disposed_prime)
            + (fixture.direct_fallback_total() - direct_prime),
        fixture.api_returns_total() - baseline_returns,
        "reduced, disposed and not-attributed calls cover every call across the re-arm"
    );
    assert_eq!(fixture.api_returns_total(), baseline_returns + 2);
}
