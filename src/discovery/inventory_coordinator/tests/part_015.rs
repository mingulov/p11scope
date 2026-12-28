
impl NativeScene {
    /// One provider with two endpoints in the attach set, pid 7
    /// spawned (start 500) and admitted at 50 and mapped.
    pub(super) fn new() -> (Self, CallerId) {
        let mut scene = CaptureScene::new(2);
        scene.source.spawn(7, 500);
        // Ordinary synthetic leader-loss scenes explicitly supply the
        // fresh worker proof. A held pin alone now supplies none.
        scene.source.set_leader_exit_observation(
            7,
            crate::process::leader_exit::LeaderExitObservation::LiveNonleader,
        );
        let caller = scene
            .coordinator
            .adapter
            .admit(7, ImageAuthority::ScanPinned, 50)
            .unwrap();
        scene.project(7, 60);
        scene.coordinator.commit_batch(false).unwrap();
        (Self::over(scene, 0), caller)
    }

    /// Collection begins at50; the actual per-incarnation admission
    /// validation finishes at200, through the production reconcile path.
    fn with_collection_admission_window() -> (Self, CallerId) {
        let mut scene = CaptureScene::new(2);
        scene.coordinator.engine.inputs.scope = Scope::System;
        scene.source.spawn(7, 500);
        scene.coordinator.adapter.reconcile_detected(
            &[7].into_iter().collect(),
            &mut |_| ImageAuthority::ScanPinned,
            50,
            &mut || Some(200),
        );
        let caller = scene.coordinator.adapter.live_id(7).unwrap();
        let record = scene.coordinator.adapter.record(caller).unwrap();
        assert_eq!((record.first_seen_ns, record.admitted_ns), (50, 200));
        scene.project(7, 300);
        scene.coordinator.commit_batch(false).unwrap();
        (Self::over(scene, 0), caller)
    }

    /// A native lane over `scene` whose exec coverage began at
    /// `coverage_ns`, forwarded the way C5 forwards it: through the
    /// activating extend receipt.
    pub(super) fn over(mut scene: CaptureScene, coverage_ns: u64) -> Self {
        let domain = NativeDomainId::mint();
        scene.coordinator.note_extend_receipt(
            &ExtendReceipt {
                activated_roots: true,
                exec_coverage: Some(ExecCoverage::scripted(domain, coverage_ns)),
                ..ExtendReceipt::default()
            },
            ReceiptKind::Pass,
        );
        Self {
            scene,
            domain,
            cookies: ScriptedCookies::default(),
            stamps: Stamps::from(1_000),
        }
    }

    pub(super) fn answer(&mut self, pid: u32, start: u64, ticket: u64) {
        self.cookies.answers.insert(
            ((pid, start), self.domain),
            CookieQuery::Cookie(DomainCookie::scripted(self.domain, ticket)),
        );
    }

    pub(super) fn forget_answer(&mut self, pid: u32, start: u64) {
        self.cookies.answers.remove(&((pid, start), self.domain));
    }

    pub(super) fn query_answer(&mut self, pid: u32, start: u64, answer: CookieQuery) {
        self.cookies
            .answers
            .insert(((pid, start), self.domain), answer);
    }

    pub(super) fn unavailable_answer(&mut self, pid: u32, start: u64) {
        self.query_answer(
            pid,
            start,
            CookieQuery::Unavailable("scripted temporary cookie-query failure".into()),
        );
    }

    pub(super) fn row(
        &self,
        ticket: u64,
        exec: u64,
        tgid: u32,
        t0: u64,
        member: usize,
    ) -> WitnessRow {
        let endpoint = self.scene.delta.endpoints[member];
        WitnessRow::scripted(
            self.domain,
            ticket,
            exec,
            endpoint.object,
            endpoint.id,
            tgid,
            t0,
        )
    }

    pub(super) fn stage(&mut self, batch: NativeBatch) -> NativeReceipt {
        let now = self.stamps.tick();
        self.scene
            .coordinator
            .stage_native(batch, &mut self.cookies, now)
    }

    pub(super) fn read(&mut self, rows: Vec<WitnessRow>) -> NativeReceipt {
        let batch = self.stamps.read(self.domain, rows);
        self.stage(batch)
    }

    /// One witness read carrying `counts` (C4): each `(ticket, exec,
    /// member, count)` names the image, the member's object, and the
    /// re-read count. `rows` ride along: a read may carry both.
    pub(super) fn counts_read(
        &mut self,
        rows: Vec<WitnessRow>,
        counts: Vec<(u64, u64, usize, u64)>,
    ) -> NativeReceipt {
        let at = self.stamps.tick();
        let mut batch = witness_batch();
        batch.domain = self.domain;
        batch.rows = rows;
        batch.counts = counts
            .into_iter()
            .map(
                |(ticket, exec, member, count)| crate::attach::capture::CallerCountUpdate {
                    image: p11scope_ebpf_common::ImageIdentity {
                        task_cookie: ticket,
                        exec_id: exec,
                    },
                    object: self.scene.delta.endpoints[member].object,
                    count,
                },
            )
            .collect();
        batch.health.discovery_counters = Some([0; 5]);
        batch.health_read_ns = at;
        batch.rows_anchor_ns = at + 1;
        batch.rows_read_ns = at + 1;
        batch.counts_read_ns = at + 1;
        self.stage(NativeBatch::Witness(Box::new(batch)))
    }

    pub(super) fn drain(&mut self) -> NativeReceipt {
        let batch = self.stamps.drain(self.domain);
        self.stage(batch)
    }

    /// Read `rows`, then both horizons, then publish.
    pub(super) fn witness(&mut self, rows: Vec<WitnessRow>) -> Vec<CallerEvent> {
        let mut events = self.read(rows).events;
        events.extend(self.drain().events);
        events.extend(self.read(Vec::new()).events);
        self.scene.coordinator.commit_batch(false).unwrap();
        events
    }

    /// Heap-built scene (H6 slice 2 oracles): the ~54 KiB scene
    /// value is constructed and boxed inside this call, so only the
    /// box lives in the oracle's frame and multi-scene oracles fit
    /// the default test stack (debug builds retain every local's
    /// slot, so inline scenes would overflow it).
    pub(super) fn boxed() -> (Box<NativeScene>, CallerId) {
        let (scene, caller) = NativeScene::new();
        (Box::new(scene), caller)
    }

    /// Drive `rows` through the binder only (H6 slice 2): no
    /// coordinator staging runs, so the caller captures proven
    /// transitions for manual application. Returns what the binder
    /// proved, in emission order.
    pub(super) fn binder_only(&mut self, rows: Vec<WitnessRow>) -> Vec<ExecTransition> {
        // No coordinator staging runs here, so sync the current
        // clock decision the way stage_native does before driving
        // the binder.
        let comparable = self.scene.coordinator.leader_exit.exit_clocks_comparable;
        self.scene
            .coordinator
            .binder
            .set_exit_clocks_comparable(comparable);
        for batch in [
            self.stamps.read(self.domain, rows),
            self.stamps.drain(self.domain),
            self.stamps.read(self.domain, Vec::new()),
        ] {
            match batch {
                NativeBatch::Witness(read) => {
                    let coordinator = &mut self.scene.coordinator;
                    coordinator.binder.absorb_witnesses(
                        &read,
                        &coordinator.adapter,
                        &mut self.cookies,
                    );
                }
                NativeBatch::Lifecycle(drain) => {
                    self.scene.coordinator.binder.absorb_lifecycle(&drain);
                }
                _ => unreachable!("scripted read/drain only"),
            }
        }
        self.scene.coordinator.binder.take_transitions()
    }

    /// Commit until no leader exit is pending. A commit reads the pending
    /// exits within 2 ms of wall time and leaves the rest to the next one, so
    /// a busy machine can need more than one. The bound only ends a test
    /// whose exit can never be decided.
    pub(super) fn commit_exits(&mut self) {
        for _ in 0..1_000 {
            self.scene.coordinator.commit_batch(false).unwrap();
            if self
                .scene
                .coordinator
                .leader_exit
                .pending_leader_exits
                .is_empty()
            {
                return;
            }
        }
        panic!("a leader exit stayed pending");
    }

    pub(super) fn module_unbound(&self) -> Option<UnboundUse> {
        self.scene
            .coordinator
            .registry
            .modules()
            .next()
            .and_then(|module| module.unbound_use.clone())
    }

    pub(super) fn preadmission(&self) -> PreadmissionCounters {
        self.scene.coordinator.preadmission_counters().unwrap()
    }

    pub(super) fn gap_subjects(&self) -> Vec<String> {
        self.scene
            .coordinator
            .registry
            .gaps()
            .iter()
            .map(|gap| gap.subject.clone())
            .collect()
    }
}

#[test]
fn a_bound_row_marks_its_edge_counted() {
    // C7 C4: the scripted row carries a first-sight count of one, so
    // the bound edge reads `counted`.
    let (mut native, caller) = NativeScene::new();
    native.answer(7, 500, 41);
    let row = native.row(41, 1, 7, 100, 0);
    native.witness(vec![row]);
    assert_eq!(
        native.scene.coverage(caller),
        UseCoverage::Counted {
            since_ns: 100,
            lossy: false,
            pid_exit: false
        }
    );
    assert_eq!(native.module_unbound(), None);
    let census = native.scene.coordinator.registry.witness_census();
    assert_eq!((census.rows, census.bound, census.pending), (1, 1, 0));
    let registry = &native.scene.coordinator.registry;
    let edge = registry
        .edges()
        .find(|edge| edge.caller == caller)
        .expect("the caller has an edge");
    assert_eq!(edge.entry_count, 1);
    // Counted needs a count ≥ 1: a bound row reporting zero (only
    // scripted rows do) stays witnessed.
    let (mut native, caller) = NativeScene::new();
    native.answer(7, 500, 41);
    let mut row = native.row(41, 1, 7, 100, 0);
    row.entry_count = 0;
    native.witness(vec![row]);
    assert_eq!(
        native.scene.coverage(caller),
        UseCoverage::Witnessed { first_ns: 100 }
    );
}

#[test]
fn exit_before_the_poll_is_module_level_use_with_a_named_gap() {
    let (mut native, caller) = NativeScene::new();
    // The row's process (tgid 9) exited before the poll; nothing holds
    // its tgid.
    let row = native.row(41, 1, 9, 100, 1);
    native.witness(vec![row]);
    let unbound = native.module_unbound().expect("module-level positive");
    assert_eq!(unbound.first_ns, 100);
    assert_eq!(unbound.rows, 1);
    assert_eq!(unbound.reasons.get("no_live_caller"), Some(&1));
    assert!(
        native
            .gap_subjects()
            .contains(&"used by an unidentified caller image".to_string()),
        "{:?}",
        native.gap_subjects()
    );
    assert!(
        !native.scene.coverage(caller).is_witnessed(),
        "another caller never inherits it"
    );
}

#[test]
fn an_unbound_row_folds_its_held_count_into_module_level_use() {
    let (mut native, _) = NativeScene::new();
    // Same exited tgid as the named-gap twin: the row stays unbound
    // (no_live_caller) and its pair count drops.
    let mut row = native.row(41, 1, 9, 100, 1);
    row.entry_count = 744;
    native.witness(vec![row]);
    let unbound = native.module_unbound().expect("module-level positive");
    assert_eq!(unbound.rows, 1);
    assert_eq!(unbound.reasons.get("no_live_caller"), Some(&1));
    assert_eq!(
        unbound.entries, 744,
        "the dropped absolute folds to the module"
    );
}

#[test]
fn a_refresh_read_after_the_drop_never_folds() {
    let (mut native, _) = NativeScene::new();
    let mut row = native.row(41, 1, 9, 100, 1);
    row.entry_count = 10;
    native.witness(vec![row]);
    // A refresh read after the decision: the pair is dropped, so the
    // advance never merges and the folded bound stands.
    native.counts_read(Vec::new(), vec![(41, 1, 1, 999)]);
    native.scene.coordinator.commit_batch(false).unwrap();
    assert_eq!(native.module_unbound().unwrap().entries, 10);
}

#[test]
fn a_refresh_read_before_the_decision_folds_the_max() {
    let (mut native, _) = NativeScene::new();
    // The refresh lands first: the held count advances to 999 before
    // any row stages, so the drop folds the max, not first sight.
    native.counts_read(Vec::new(), vec![(41, 1, 1, 999)]);
    let mut row = native.row(41, 1, 9, 100, 1);
    row.entry_count = 10;
    native.witness(vec![row]);
    assert_eq!(native.module_unbound().unwrap().entries, 999);
}

#[test]
fn a_reused_pid_never_inherits_a_witness_by_pid() {
    let (mut native, caller) = NativeScene::new();
    // pid 7 now holds ticket 99; the row's ticket 41 was its previous
    // owner's.
    native.answer(7, 500, 99);
    let row = native.row(41, 1, 7, 100, 0);
    native.witness(vec![row]);
    assert!(!native.scene.coverage(caller).is_witnessed());
    let unbound = native.module_unbound().unwrap();
    assert_eq!(unbound.reasons.get("cookie_mismatch"), Some(&1));
    let census = native.scene.coordinator.registry.witness_census();
    assert_eq!(census.unbound.get(&UnboundReason::CookieMismatch), Some(&1));
}

#[test]
fn a_proven_exec_transition_retires_the_caller_and_admits_its_successor() {
    let (mut native, caller) = NativeScene::new();
    native.answer(7, 500, 41);
    let first = native.row(41, 1, 7, 100, 0);
    native.witness(vec![first]);
    let later = native.row(41, 2, 7, 1_100, 1);
    let events = native.witness(vec![later]);
    let [CallerEvent::ExecRetired { old, new }] = events.as_slice() else {
        panic!("{events:?}");
    };
    assert_eq!(*old, caller);
    let adapter = &native.scene.coordinator.adapter;
    assert!(adapter.record(caller).unwrap().retired);
    assert_eq!(adapter.live_id(7), Some(*new));
    assert_eq!(
        native.scene.coverage(caller),
        UseCoverage::Counted {
            since_ns: 100,
            lossy: false,
            pid_exit: false
        },
        "the old image keeps its count"
    );
    assert_eq!(
        native
            .module_unbound()
            .unwrap()
            .reasons
            .get("exec_transition"),
        Some(&1)
    );
}

#[test]
fn an_exec_without_a_held_image_still_mints_its_successor() {
    // The lost race (Fedora mint): the exec is discovered before any
    // row of the old image binds, so the binder can never emit a
    // transition (Rules 4+5 refuse both generations under the pre-exec
    // admission, and the live cookie has moved on). The exec hook plus
    // the live guard still prove the turnover: retire the unheld
    // predecessor and mint the successor, disclosed.
    let (mut native, caller) = NativeScene::new();
    native.answer(7, 500, 41);
    native.scene.coordinator.leader_exit.exit_clocks_comparable = true;
    // NO rows: gen-0 never binds.
    let at = native.stamps.tick();
    let mut drain = DiscoveryBatch::scripted(native.domain, Vec::new(), at);
    // SAFETY: DiscoveryRecord contains only integer fields; this is the
    // same fixed, zero-reserved lifecycle wire shape the real producer emits.
    let mut record: p11scope_ebpf_common::DiscoveryRecord = unsafe { std::mem::zeroed() };
    record.hook_ts_ns = at;
    record.pid_tgid = (7u64 << 32) | 7u64;
    record.kind = p11scope_ebpf_common::DISCOVERY_KIND_EXEC;
    drain.records.push(record);
    let receipt = native.stage(NativeBatch::Lifecycle(drain));
    let [CallerEvent::ExecRetired { old, new }] = receipt.events.as_slice() else {
        panic!("the hook must mint the successor: {:?}", receipt.events);
    };
    assert_eq!(*old, caller);
    let adapter = &native.scene.coordinator.adapter;
    assert!(adapter.record(caller).unwrap().retired);
    assert_eq!(adapter.live_id(7), Some(*new));
    native.scene.coordinator.commit_batch(false).unwrap();
    assert!(
        native
            .scene
            .coordinator
            .registry
            .gaps()
            .iter()
            .any(|gap| gap.subject == "exec successor minted without a held predecessor"),
        "the unheld predecessor is disclosed: {:?}",
        native.scene.coordinator.registry.gaps()
    );
}

#[test]
fn an_exec_during_collection_mints_a_bindable_successor_before_admission() {
    fn no_private_ticket_fields(value: &serde_json::Value) {
        match value {
            serde_json::Value::Object(fields) => {
                for (name, value) in fields {
                    // The established inventory schema retains these
                    // null placeholders. An EXEC ticket must never turn
                    // them into an exact-image authority or public value.
                    if matches!(name.as_str(), "task_cookie" | "exec_id") {
                        assert!(
                            value.is_null(),
                            "private EXEC data reached public JSON: {name}"
                        );
                    }
                    assert!(
                        !matches!(
                            name.as_str(),
                            "binding_id" | "exec_task_ticket" | "original_ticket"
                        ),
                        "private EXEC data reached public JSON: {name}"
                    );
                    no_private_ticket_fields(value);
                }
            }
            serde_json::Value::Array(values) => {
                for value in values {
                    no_private_ticket_fields(value);
                }
            }
            _ => {}
        }
    }
    for hook_ts_ns in [50, 125] {
        for class in [
            p11scope_ebpf_common::DISCOVERY_EXEC_UNKNOWN,
            p11scope_ebpf_common::DISCOVERY_EXEC_SAME_TASK_CANDIDATE,
            p11scope_ebpf_common::DISCOVERY_EXEC_TASK_REPLACED,
        ] {
            let (mut native, caller) = NativeScene::with_collection_admission_window();
            native.answer(7, 500, 41);
            native.scene.coordinator.leader_exit.exit_clocks_comparable = true;
            assert!(
                !native
                    .scene
                    .coordinator
                    .binder
                    .holds_image(native.domain, caller)
            );
            let at = native.stamps.tick();
            let mut drain = exec_hook_drain(native.domain, at, hook_ts_ns);
            drain.records[0].binding_id = 41;
            drain.records[0].case_id = class;
            let receipt = native.stage(NativeBatch::Lifecycle(drain));
            let [CallerEvent::ExecRetired { old, new }] = receipt.events.as_slice() else {
                panic!(
                    "matching collection-window EXEC must mint: hook={hook_ts_ns} class={class}, events={:?}",
                    receipt.events
                );
            };
            assert_eq!(*old, caller);
            let successor = *new;
            let adapter = &native.scene.coordinator.adapter;
            assert!(adapter.record(caller).unwrap().retired);
            assert_eq!(adapter.live_id(7), Some(successor));
            assert!(adapter.record(successor).unwrap().first_seen_ns > hook_ts_ns);
            let queries = native.cookies.queries;
            let at = native.stamps.tick();
            let mut replay = exec_hook_drain(native.domain, at, hook_ts_ns);
            replay.records[0].binding_id = 41;
            replay.records[0].case_id = class;
            let replay = native.stage(NativeBatch::Lifecycle(replay));
            assert!(
                replay.events.is_empty(),
                "one EXEC mints once: {:?}",
                replay.events
            );
            assert_eq!(native.scene.coordinator.adapter.live_id(7), Some(successor));
            assert_eq!(
                native.cookies.queries, queries,
                "replay queries no current ticket"
            );
            let at = native.stamps.tick();
            native.scene.project(7, at);
            let entered = native.stamps.tick();
            let row = native.row(41, 2, 7, entered, 0);
            let events = native.witness(vec![row]);
            assert!(events.is_empty(), "{events:?}");
            assert!(
                native
                    .scene
                    .coordinator
                    .binder
                    .holds_image(native.domain, successor)
            );
            assert!(matches!(
                native.scene.coverage(successor),
                UseCoverage::Counted { lossy: false, .. }
            ));
            native.scene.coordinator.commit_batch(false).unwrap();
            let public = crate::inventory::render_json(
                &native.scene.coordinator,
                "system",
                0,
                native.stamps.tick(),
                1,
            );
            assert!(!public["edges"].as_array().unwrap().is_empty());
            no_private_ticket_fields(&public);
        }
    }
}

#[test]
fn an_exec_before_collection_cannot_retire_a_later_admission() {
    let (mut native, caller) = NativeScene::with_collection_admission_window();
    native.answer(7, 500, 41);
    native.scene.coordinator.leader_exit.exit_clocks_comparable = true;
    let at = native.stamps.tick();
    let mut drain = exec_hook_drain(native.domain, at, 49);
    drain.records[0].binding_id = 41;
    let receipt = native.stage(NativeBatch::Lifecycle(drain));
    assert!(receipt.events.is_empty(), "{:?}", receipt.events);
    let adapter = &native.scene.coordinator.adapter;
    assert!(!adapter.record(caller).unwrap().retired);
    assert_eq!(adapter.live_id(7), Some(caller));
    assert_eq!(native.cookies.queries, 0, "older hooks query no image");
}

#[test]
fn an_unstamped_exec_during_collection_cannot_retire_the_caller() {
    for hook_ts_ns in [50, 125] {
        let (mut native, caller) = NativeScene::with_collection_admission_window();
        native.answer(7, 500, 41);
        native.scene.coordinator.leader_exit.exit_clocks_comparable = true;
        let at = native.stamps.tick();
        let drain = exec_hook_drain(native.domain, at, hook_ts_ns);
        let receipt = native.stage(NativeBatch::Lifecycle(drain));
        assert!(receipt.events.is_empty(), "{:?}", receipt.events);
        assert_eq!(native.scene.coordinator.adapter.live_id(7), Some(caller));
        assert!(
            !native
                .scene
                .coordinator
                .adapter
                .record(caller)
                .unwrap()
                .retired
        );
        assert_eq!(
            native.cookies.queries, 0,
            "zero original ticket queries nothing"
        );
    }
}

#[test]
fn a_collection_exec_requires_the_original_same_domain_live_ticket() {
    let foreign = NativeDomainId::mint();
    for answer in [
        CookieQuery::Cookie(DomainCookie::scripted(foreign, 41)),
        CookieQuery::NoCookie,
        CookieQuery::Exited,
        CookieQuery::Unavailable("scripted lookup refusal".into()),
    ] {
        let (mut native, caller) = NativeScene::with_collection_admission_window();
        native.query_answer(7, 500, answer.clone());
        native.scene.coordinator.leader_exit.exit_clocks_comparable = true;
        let modules: Vec<_> = native
            .scene
            .coordinator
            .registry
            .modules()
            .map(|module| (module.id, module.key.clone()))
            .collect();
        assert!(
            !modules.is_empty(),
            "the physical provider observation exists"
        );
        let at = native.stamps.tick();
        let mut drain = exec_hook_drain(native.domain, at, 125);
        drain.records[0].binding_id = 41;
        let receipt = native.stage(NativeBatch::Lifecycle(drain));
        assert!(
            receipt.events.is_empty(),
            "{answer:?}: {:?}",
            receipt.events
        );
        assert_eq!(native.scene.coordinator.adapter.live_id(7), Some(caller));
        native.scene.coordinator.commit_batch(false).unwrap();
        let retained: Vec<_> = native
            .scene
            .coordinator
            .registry
            .modules()
            .map(|module| (module.id, module.key.clone()))
            .collect();
        assert_eq!(retained, modules, "the provider observation stays useful");
        assert!(
            !native
                .scene
                .coordinator
                .adapter
                .record(caller)
                .unwrap()
                .retired
        );
        assert_eq!(
            native.cookies.queries, 1,
            "the original pin was queried: {answer:?}"
        );
    }
    for scripted in [Some(42), None] {
        let (mut native, caller) = NativeScene::with_collection_admission_window();
        // A zero cell answers Unavailable in production; Cookie(0)
        // never occurs.
        match scripted {
            Some(ticket) => native.answer(7, 500, ticket),
            None => native.unavailable_answer(7, 500),
        }
        native.scene.coordinator.leader_exit.exit_clocks_comparable = true;
        let at = native.stamps.tick();
        let mut drain = exec_hook_drain(native.domain, at, 125);
        drain.records[0].binding_id = 41;
        let receipt = native.stage(NativeBatch::Lifecycle(drain));
        assert!(receipt.events.is_empty());
        assert_eq!(native.scene.coordinator.adapter.live_id(7), Some(caller));
        assert!(
            !native
                .scene
                .coordinator
                .adapter
                .record(caller)
                .unwrap()
                .retired
        );
        assert_eq!(native.cookies.queries, 1);
    }
}

#[test]
fn cgroup_collection_exec_refuses_mismatch_and_leaves_out_only_the_program() {
    let child = crate::inspect_system::demotion_retirement_producer_tests::OwnedStoppedChild::new();
    let pid = child.id();
    let mut scene = CaptureScene::new(2);
    scene.source.spawn_matching_process(pid);
    let birth = scene.source.start_time(pid).unwrap();
    // Collection begins at 50; admission validation finishes at 200.
    scene.coordinator.adapter.reconcile_detected(
        &[pid].into_iter().collect(),
        &mut |_| ImageAuthority::ScanPinned,
        50,
        &mut || Some(200),
    );
    let caller = scene.coordinator.adapter.live_id(pid).unwrap();
    let record = scene.coordinator.adapter.record(caller).unwrap();
    assert_eq!((record.first_seen_ns, record.admitted_ns), (50, 200));
    scene.project(pid, 300);
    scene.coordinator.commit_batch(false).unwrap();
    std::fs::write(scene._dir.path().join("cgroup.procs"), format!("{pid}\n")).unwrap();
    scene.coordinator.engine.inputs.scope = crate::scope::cgroup(scene._dir.path()).unwrap();
    let mut native = NativeScene::over(scene, 0);
    native.scene.coordinator.leader_exit.exit_clocks_comparable = true;
    let collection = native
        .scene
        .coordinator
        .cgroup_collector(
            CgroupWalkState::default(),
            CgroupWalkLimits::default(),
            CollectionControl::new(None),
            None,
            scopekit_cgroup::walk::CollectionProgress::new(),
        )
        .unwrap()();
    assert!(
        collection
            .preparation(pid)
            .is_some_and(|preparation| preparation.check()),
        "the pending scan transaction is usable before the EXEC"
    );
    native.scene.coordinator.cgroup_pass.pending_cgroup = Some((collection, 2_000));
    // A mismatching in-window ticket refuses: invalidations only.
    native.answer(pid, birth, 99);
    let at = native.stamps.tick();
    let mut drain = DiscoveryBatch::scripted(native.domain, Vec::new(), at);
    // SAFETY: DiscoveryRecord contains only integer fields; this is the
    // same fixed, zero-reserved lifecycle wire shape the real producer emits.
    let mut record: p11scope_ebpf_common::DiscoveryRecord = unsafe { std::mem::zeroed() };
    record.hook_ts_ns = 125;
    record.pid_tgid = (u64::from(pid) << 32) | u64::from(pid);
    record.kind = p11scope_ebpf_common::DISCOVERY_KIND_EXEC;
    drain.records.push(record);
    drain.records[0].binding_id = 41;
    let receipt = native.stage(NativeBatch::Lifecycle(drain));
    assert!(receipt.events.is_empty(), "{:?}", receipt.events);
    let adapter = &native.scene.coordinator.adapter;
    assert!(!adapter.record(caller).unwrap().retired);
    assert_eq!(adapter.live_id(pid), Some(caller));
    assert_eq!(
        native.cookies.queries, 1,
        "the in-window branch queried once"
    );
    // These twins never commit (the refused twin holds a directly
    // staged pending collection), so disclosure is read staged.
    let staged: Vec<String> = native
        .scene
        .coordinator
        .registry
        .staged_scope_gaps_for_test()
        .into_iter()
        .map(|(subject, _)| subject)
        .collect();
    assert!(
        staged.contains(&"collection-window exec task unproven".to_string()),
        "the refusal is disclosed: {staged:?}"
    );
    // It was before the pass met the program, so the pass read the new one.
    // One that comes later takes out this program and nobody else.
    let coordinator = &mut native.scene.coordinator;
    let (mut pending, _) = coordinator.cgroup_pass.pending_cgroup.take().unwrap();
    pending.leave_out_replaced();
    assert!(pending.preparation(pid).is_some());
    let hooked = crate::attach::monotonic_ns().unwrap();
    let mut later = exec_hook_drain_for_pid(native.domain, pid, at + 1, hooked);
    later.records[0].binding_id = 41;
    native.stage(NativeBatch::Lifecycle(later));
    pending.leave_out_replaced();
    assert!(pending.preparation(pid).is_none());
    assert!(pending.proves_its_share());
}

#[test]
fn cgroup_collection_exec_matching_ticket_holds_handoff_with_retired_event() {
    let (mut native, caller) = NativeScene::with_collection_admission_window();
    std::fs::write(native.scene._dir.path().join("cgroup.procs"), b"").unwrap();
    native.scene.coordinator.engine.inputs.scope = crate::scope::cgroup(native.scene._dir.path()).unwrap();
    native.answer(7, 500, 41);
    native.scene.coordinator.leader_exit.exit_clocks_comparable = true;
    let at = native.stamps.tick();
    let mut drain = exec_hook_drain(native.domain, at, 125);
    drain.records[0].binding_id = 41;
    let receipt = native.stage(NativeBatch::Lifecycle(drain));
    let [CallerEvent::Retired { id, .. }] = receipt.events.as_slice() else {
        panic!(
            "a matching cgroup EXEC retires with its handoff held: {:?}",
            receipt.events
        );
    };
    assert_eq!(*id, caller);
    let coordinator = &native.scene.coordinator;
    assert!(
        coordinator.successor.pending_successors.contains_key(&caller),
        "the successor handoff is held for re-entry"
    );
    let adapter = &coordinator.adapter;
    assert!(adapter.record(caller).unwrap().retired);
    assert_eq!(adapter.live_id(7), None);
    assert_eq!(adapter.len(), 1, "no successor is admitted inline");
    assert_eq!(
        adapter.record(caller).unwrap().lifecycle,
        crate::discovery::caller_registry::CallerLifecycle::ExecRetired
    );
    assert_eq!(native.cookies.queries, 1);
    let staged: Vec<String> = native
        .scene
        .coordinator
        .registry
        .staged_scope_gaps_for_test()
        .into_iter()
        .map(|(subject, _)| subject)
        .collect();
    assert!(
        staged.contains(&"exec successor minted without a held predecessor".to_string()),
        "the witnessed mint is disclosed: {staged:?}"
    );
}

#[test]
fn a_refused_collection_exec_leaves_no_birth_path_and_keeps_stage1_useful() {
    // 6.05 step 1(c), exec half: a collection-window EXEC the ticket
    // path refused (zero/mismatch/cross-domain) records its gap, mints
    // nothing, retires nothing, and keeps the provider observation
    // useful (S1 intact). The marker half of this twin lives in
    // the semantic-capture tests module: the marker row stays
    // un-READY-able.
    let foreign = NativeDomainId::mint();
    for (binding, setup) in [
        (0u64, "zero ticket performs no lookup"),
        (41u64, "cross-domain ticket"),
        (41u64, "same-domain mismatch"),
        (41u64, "no ticket held yet"),
    ] {
        let (mut native, caller) = NativeScene::with_collection_admission_window();
        match setup {
            "zero ticket performs no lookup" => native.answer(7, 500, 41),
            "cross-domain ticket" => native.query_answer(
                7,
                500,
                CookieQuery::Cookie(DomainCookie::scripted(foreign, 41)),
            ),
            "same-domain mismatch" => native.answer(7, 500, 42),
            _ => native.query_answer(7, 500, CookieQuery::NoCookie),
        }
        native.scene.coordinator.leader_exit.exit_clocks_comparable = true;
        let modules: Vec<_> = native
            .scene
            .coordinator
            .registry
            .modules()
            .map(|module| (module.id, module.key.clone()))
            .collect();
        assert!(!modules.is_empty(), "{setup}: provider observation exists");
        let gaps_before = native.scene.coordinator.registry.gaps().len();
        let at = native.stamps.tick();
        let mut drain = exec_hook_drain(native.domain, at, 125);
        drain.records[0].binding_id = binding;
        let receipt = native.stage(NativeBatch::Lifecycle(drain));
        assert!(receipt.events.is_empty(), "{setup}: {:?}", receipt.events);
        assert_eq!(
            native.scene.coordinator.adapter.live_id(7),
            Some(caller),
            "{setup}: the incarnation is not retired"
        );
        assert!(
            !native
                .scene
                .coordinator
                .adapter
                .record(caller)
                .unwrap()
                .retired,
            "{setup}: the incarnation is not replaced"
        );
        // Gaps stage at apply_exec_hook and materialize at commit.
        native.scene.coordinator.commit_batch(false).unwrap();
        let retained: Vec<_> = native
            .scene
            .coordinator
            .registry
            .modules()
            .map(|module| (module.id, module.key.clone()))
            .collect();
        assert_eq!(retained, modules, "{setup}: S1 stays useful");
        assert_eq!(
            native.cookies.queries,
            usize::from(binding != 0),
            "{setup}: only a nonzero ticket queries the pin"
        );
        let gaps = native.scene.coordinator.registry.gaps();
        assert_eq!(gaps.len(), gaps_before + 1, "{setup}: one refusal gap");
        let gap = gaps.last().unwrap();
        assert_eq!(gap.subject, "collection-window exec task unproven");
        assert_eq!(gap.caller, Some(caller));
        assert_eq!(gap.pid, Some(7));
        assert!(
            gap.reason.contains("ticket"),
            "{setup}: the gap names the ticket: {}",
            gap.reason
        );
        assert_eq!(
            native.scene.coordinator.adapter.live_id(7),
            Some(caller),
            "{setup}: still live after commit"
        );
    }
}
