
fn round3_debug(scene: &Scene) {
    for recovery in scene.native.scene.coordinator.recovery.recoveries.values().take(4) {
        println!(
            "state epoch={:?} scan={:?} fence={:?} wm={} H={} D={} blocked={} defer={} refused={} epoch_pending={} recovered={} sighting={}",
            recovery.epoch().map(|epoch| epoch.0),
            recovery.scan().map(|scan| scan.started_ns()),
            recovery.fence().map(|read| read.count),
            recovery.watermark(),
            recovery.withheld_through(),
            recovery.discarded_through(),
            recovery.blocked(),
            recovery.deferred_count(),
            recovery.receipt_refused(),
            recovery.epoch_pending(),
            recovery.recovered(),
            recovery.sighting().is_some()
        );
        println!(
            "tags {:?}",
            recovery
                .pending_reads()
                .iter()
                .flatten()
                .map(|tag| (tag.read.count, tag.scan.started_ns()))
                .collect::<Vec<_>>()
        );
    }
    for gap in scene.native.scene.coordinator.registry.gaps() {
        if gap.subject.starts_with("count retirement") || gap.subject.starts_with("demoted") {
            println!("gap {} {}", gap.subject, gap.reason);
        }
    }
}

#[test]
fn demotion_retirement_round3_staged_growth_keeps_original_fence_until_publication() {
    let receipts = WorkReceipts::begin();
    let mut scene = Scene::shared();
    scene.observe(false, true, 300);
    scene.native.counts_read(Vec::new(), vec![(41, 1, 0, 8)]);
    let key = *scene
        .native
        .scene
        .coordinator
        .recovery.recoveries
        .keys()
        .next()
        .unwrap();
    let eight = scene.native.scene.coordinator.pairs.pair_counts[&key];
    scene.native.counts_read(Vec::new(), vec![(41, 1, 0, 10)]);
    for _ in 0..20 {
        QUERY_CLOCK.with(|clock| clock.set(scene.native.stamps.tick()));
        scene.native.drain();
        scene.native.read(Vec::new());
        receipts.assert_bounded();
    }
    let pending = scene
        .native
        .scene
        .coordinator
        .placement.pending_ids
        .iter()
        .filter(|(_, pending)| {
            pending.key == key && matches!(pending.origin, PendingCountOrigin::Recovered(_))
        })
        .map(|(&id, pending)| (id, pending.observation.count, pending.generation))
        .collect::<Vec<_>>();
    assert_eq!(
        pending.len(),
        1,
        "only the immutable actual10 recovery request is staged"
    );
    assert_eq!(pending[0].1, 10);
    let recovery = &scene.native.scene.coordinator.recovery.recoveries[&key];
    assert_eq!(
        recovery.watermark(), 10,
        "watermark includes the immutable publication reservation"
    );
    assert_eq!(
        (
            recovery.fence().unwrap().count,
            recovery.fence().unwrap().anchor_ns,
            recovery.fence().unwrap().last_ns
        ),
        (8, eight.anchor_ns, eight.last_ns)
    );
    assert!(!recovery.recovered(), "staging is not successful placement");
    let epoch = recovery.epoch();
    for _ in 0..20 {
        QUERY_CLOCK.with(|clock| clock.set(scene.native.stamps.tick()));
        scene.native.drain();
        scene.native.read(Vec::new());
        receipts.assert_bounded();
    }
    assert!(scene.native.scene.coordinator.recovery.recoveries[&key].epoch() == epoch);
    let original = scene
        .native
        .scene
        .coordinator
        .placement.pending_ids
        .get(&pending[0].0)
        .unwrap();
    assert_eq!(
        (original.observation.count, original.generation),
        (10, pending[0].2)
    );
    assert_eq!(
        scene.native.scene.coordinator.recovery.recoveries[&key]
            .fence()
            .unwrap()
            .count,
        8
    );
    scene.native.scene.coordinator.commit_batch(false).unwrap();
    assert_eq!(scene.counts(), (5, 2));
    assert!(scene.native.scene.coordinator.recovery.recoveries[&key].recovered());
    assert_eq!(
        scene.native.scene.coordinator.recovery.recoveries[&key]
            .fence()
            .unwrap()
            .count,
        8
    );
}

/// cnt-1 steady sole pair: one caller, one 68-endpoint module, production
/// pass order (apply the catalog, stage a lifecycle drain, stage one
/// witness read, then a single commit). Catalog scans run before the
/// native stamps, the way a live observer scans before first use.
struct Cnt1Steady {
    native: NativeScene,
    caller: CallerId,
    a: std::path::PathBuf,
    pins: crate::discovery::identity::PinnedObjects,
    offsets: Vec<u64>,
    generation: crate::inspect_system::MemberGeneration,
    row_at: u64,
}

impl Cnt1Steady {
    fn new() -> Self {
        let mut scene = CaptureScene::new(68);
        scene.source.spawn(7, 500);
        let caller = scene
            .coordinator
            .adapter
            .admit(7, ImageAuthority::ScanPinned, 50)
            .unwrap();
        scene.project(7, 60);
        scene.coordinator.commit_batch(false).unwrap();
        let mut native = NativeScene::over(scene, 0);
        native
            .scene
            .coordinator
            .binder
            .set_current_binding_clock(query_clock);
        native.answer(7, 500, 41);
        let a = native.scene.path.clone();
        let pins = fx::pass_pins(&[(&a, "sha-a")]);
        let offsets = fx::offsets(68);
        let generation = crate::inspect_system::MemberGeneration {
            start_time: Some(500),
            exe: native
                .scene
                .coordinator
                .adapter
                .record(caller)
                .unwrap()
                .exe
                .clone(),
        };
        Self {
            native,
            caller,
            a,
            pins,
            offsets,
            generation,
            row_at: 0,
        }
    }

    fn catalog(&self, at: u64) -> crate::inspect_system::Catalog {
        let mut catalog = capture_catalog(&self.pins, &[&self.a], 7, Some(self.generation.clone()));
        catalog.processes[0].complete_scan =
            Some(crate::inspect_system::CompleteMemberScan::scripted(
                self.generation.clone(),
                at,
                at + 1,
            ));
        let targets: Vec<(&std::path::Path, u64)> = self
            .offsets
            .iter()
            .map(|offset| (self.a.as_path(), *offset))
            .collect();
        let modules = vec![fx::module_with_targets(&self.pins, &self.a, &targets)];
        catalog.lowering = Some(crate::inspect_system::CatalogLowering {
            plan: fx::lower_named(
                &modules,
                &self.pins,
                crate::plan::AdmissionPolicy::Inventory(
                    self.native.scene.coordinator.attach_set.budget(),
                ),
            ),
            pins: fx::pass_pins(&[(&self.a, "sha-a")]),
            modules: Vec::new(),
        });
        catalog
    }

    fn apply(&mut self, at: u64) {
        QUERY_CLOCK.with(|clock| clock.set(self.native.stamps.tick()));
        self.native.scene.coordinator.apply_catalog(
            self.catalog(at),
            &mut crate::discovery::engine::inventory::UnavailableImageGuard,
            &mut self.native.cookies,
            at + 100,
            at,
        );
    }

    fn drain(&mut self) {
        QUERY_CLOCK.with(|clock| clock.set(self.native.stamps.tick()));
        self.native.drain();
    }

    fn commit(&mut self) {
        self.native.scene.coordinator.commit_batch(false).unwrap();
    }

    /// A quiet pass: catalog, drain, empty witness read, commit.
    fn pass(&mut self, at: u64) {
        self.apply(at);
        self.drain();
        self.native.read(Vec::new());
        self.commit();
    }

    /// The first-use pass: the row arrives with no advanced count yet.
    fn pass_row(&mut self, at: u64) {
        QUERY_CLOCK.with(|clock| clock.set(self.native.stamps.tick()));
        self.row_at = self.native.stamps.tick();
        self.apply(at);
        self.drain();
        let row = self.native.row(41, 1, 7, self.row_at, 0);
        self.native.read(vec![row]);
        self.commit();
    }

    /// A counted pass: the refresh carries only the advanced absolute.
    /// Live reports each witness row exactly once (the witness sweep
    /// reports the unseen and skips the seen); steady passes re-read
    /// counts, never rows.
    fn pass_count(&mut self, at: u64, absolute: u64) {
        self.apply(at);
        self.drain();
        QUERY_CLOCK.with(|clock| clock.set(self.native.stamps.tick()));
        self.native
            .counts_read(Vec::new(), vec![(41, 1, 0, absolute)]);
        self.commit();
    }

    fn edge_count(&self) -> u64 {
        self.native
            .scene
            .coordinator
            .registry()
            .edges_of(self.caller)
            .next()
            .map(|edge| edge.entry_count)
            .unwrap()
    }

    fn owner_unproven_gaps(&self) -> Vec<String> {
        self.native
            .scene
            .coordinator
            .registry()
            .gaps()
            .iter()
            .filter(|gap| gap.reason.contains("physical owner is not proven"))
            .map(|gap| format!("{}: {}", gap.subject, gap.reason))
            .collect()
    }
}

#[test]
fn cnt1_steady_sole_pair_attributes_every_refresh() {
    let mut scene = Cnt1Steady::new();
    scene.pass(100);
    scene.pass(200);
    scene.pass_row(220);
    assert_eq!(scene.edge_count(), 0);
    assert!(scene.owner_unproven_gaps().is_empty());
    // The live absolute sequence, extended: every refresh must land on the
    // sole edge with no "owner not proven" gap once the index finishes.
    for (step, absolute) in [
        270106, 413539, 531131, 629874, 700000, 750000, 800000, 850000, 900000, 950000,
    ]
    .into_iter()
    .enumerate()
    {
        scene.pass_count(230 + step as u64 * 10, absolute);
        assert_eq!(
            scene.edge_count(),
            absolute,
            "steady refresh {absolute} attributes exactly"
        );
        assert!(
            scene.owner_unproven_gaps().is_empty(),
            "steady refresh {absolute} leaves no owner-unproven gap: {:?}",
            scene.owner_unproven_gaps()
        );
    }
}

/// cnt-1 disclosure guard: an exit that is not clean (the pair was
/// refused or a transition is armed) keeps today's cancel-and-disclose
/// path. Only a clean exit attributes terminal growth.
#[test]
fn cnt1_blocked_exit_still_discloses_owner_unproven_gap() {
    let mut scene = Scene::shared();
    let before = scene.counts();
    scene.native.scene.source.kill(7);
    QUERY_CLOCK.with(|clock| clock.set(scene.native.stamps.tick()));
    scene.native.scene.coordinator.observe_empty_pass(
        &mut crate::discovery::engine::inventory::UnavailableImageGuard,
        &mut scene.native.cookies,
        "cannot inventory pid 7: the process could not be read",
        2000,
    );
    scene.native.scene.coordinator.commit_batch(false).unwrap();
    QUERY_CLOCK.with(|clock| clock.set(scene.native.stamps.tick()));
    scene.native.counts_read(Vec::new(), vec![(41, 1, 0, 12)]);
    scene.native.scene.coordinator.commit_batch(false).unwrap();
    assert_eq!(
        scene.counts(),
        before,
        "a blocked exit attributes no terminal growth"
    );
    assert!(
        scene
            .native
            .scene
            .coordinator
            .registry()
            .gaps()
            .iter()
            .any(|gap| gap.reason.contains("physical owner is not proven")),
        "a blocked exit discloses the owner-unproven range"
    );
}

#[test]
fn cnt1_terminal_growth_of_exited_sole_owner_attributes() {
    let mut scene = Cnt1Steady::new();
    scene.pass(100);
    scene.pass(200);
    scene.pass_row(220);
    for (step, absolute) in [270106, 413539, 531131].into_iter().enumerate() {
        scene.pass_count(230 + step as u64 * 10, absolute);
    }
    assert_eq!(scene.edge_count(), 531131);
    // The process exits; an empty pass retires the caller with proven exit,
    // then the terminal count arrives late.
    scene.native.scene.source.kill(7);
    QUERY_CLOCK.with(|clock| clock.set(scene.native.stamps.tick()));
    scene.native.scene.coordinator.observe_empty_pass(
        &mut crate::discovery::engine::inventory::UnavailableImageGuard,
        &mut scene.native.cookies,
        "cannot inventory pid 7: the process could not be read",
        2000,
    );
    scene.commit();
    QUERY_CLOCK.with(|clock| clock.set(scene.native.stamps.tick()));
    scene
        .native
        .counts_read(Vec::new(), vec![(41, 1, 0, 629874)]);
    scene.commit();
    assert_eq!(
        scene.edge_count(),
        629874,
        "terminal growth of the proven-exited sole owner attributes"
    );
    assert!(
        scene.owner_unproven_gaps().is_empty(),
        "terminal growth leaves no owner-unproven gap: {:?}",
        scene.owner_unproven_gaps()
    );
}

fn dead_pin_tick_then_terminal_count(abandon_pending: bool) {
    let mut scene = Cnt1Steady::new();
    scene.pass(100);
    scene.pass(200);
    scene.pass_row(220);
    scene.pass_count(230, 161950);
    assert_eq!(scene.edge_count(), 161950);

    // Between catalog passes the native lane services lifecycle quanta. The
    // original pin may already prove death, while reconcile has not yet
    // changed the retained caller's lifecycle to Exited.
    scene.native.scene.source.kill(7);
    scene.drain();
    assert!(
        !scene
            .native
            .scene
            .coordinator
            .adapter
            .record(scene.caller)
            .unwrap()
            .retired,
        "the service tick precedes catalog exit classification"
    );
    QUERY_CLOCK.with(|clock| clock.set(scene.native.stamps.tick()));
    scene.native.scene.coordinator.observe_empty_pass(
        &mut crate::discovery::engine::inventory::UnavailableImageGuard,
        &mut scene.native.cookies,
        "cannot inventory pid 7: the process could not be read",
        2000,
    );
    QUERY_CLOCK.with(|clock| clock.set(scene.native.stamps.tick()));
    scene
        .native
        .counts_read(Vec::new(), vec![(41, 1, 0, 162003)]);

    if abandon_pending {
        // Exercise the real abandonment entrypoint over the coordinator's
        // retained-publication seam. This pose supplies no semantic frame or
        // new authority; the ordinary physical count must survive it.
        let lowering = scene.catalog(2100).lowering.unwrap();
        let subset =
            semantics::AttestedSubset::scripted(lowering.plan, lowering.pins, BTreeMap::new());
        let mut lane = AttestedSemanticLane::start(
            subset,
            &crate::attach::Scope::System,
            crate::attach::BackendSelection::Auto,
        )
        .unwrap();
        let coordinator = &mut scene.native.scene.coordinator;
        coordinator.pose_pending_joint_publication_for_test();
        assert!(coordinator.publication_pending());
        coordinator.abandon_unfinished_joint_publication(
            &mut lane,
            None,
            "test publication stopped after caller exit".into(),
        );
        assert!(!coordinator.publication_pending());
    }
    scene.commit();
    assert_eq!(
        scene.edge_count(),
        162003,
        "the final absolute read retains the complete proven-exited sole owner history; gaps={:?}",
        scene.owner_unproven_gaps(),
    );
    assert!(scene.owner_unproven_gaps().is_empty());
}

#[test]
fn cnt1_dead_pin_tick_before_exit_classification_retains_terminal_count() {
    dead_pin_tick_then_terminal_count(false);
}

#[test]
fn cnt1_dead_pin_tick_and_publication_abandon_retain_terminal_count() {
    dead_pin_tick_then_terminal_count(true);
}

fn pid_tail_read(scene: &mut Cnt1Steady, count: u64, custody: ScopeCustody) {
    tail_read(scene, Vec::new(), count, custody);
}

/// One reading: new rows, and the absolute count of the steady caller.
fn tail_read(scene: &mut Cnt1Steady, rows: Vec<WitnessRow>, count: u64, custody: ScopeCustody) {
    let NativeBatch::Witness(mut batch) = scene.native.stamps.read(scene.native.domain, rows)
    else {
        unreachable!()
    };
    batch.custody = custody;
    batch.counts = vec![CallerCountUpdate {
        image: p11scope_ebpf_common::ImageIdentity {
            task_cookie: 41,
            exec_id: 1,
        },
        object: scene.native.scene.delta.endpoints[0].object,
        count,
    }];
    scene.native.stage(NativeBatch::Witness(batch));
}

fn capture_tail_scene(scope: CaptureScopeCoverage) -> Cnt1Steady {
    let mut scene = Cnt1Steady::new();
    scene.native.scene.coordinator.begin_capture_coverage(scope);
    let custody = match scope {
        CaptureScopeCoverage::System => ScopeCustody::System,
        CaptureScopeCoverage::Pid(_) => ScopeCustody::PidHeld,
        CaptureScopeCoverage::Cgroup => unreachable!(),
    };
    scene.native.scene.attach_all(70, custody);
    scene.pass(100);
    scene.pass(200);
    scene.pass_row(220);
    scene.pass_count(230, 1894);
    assert_eq!(scene.edge_count(), 1894);
    scene
}

fn original_exit_custody(scene: &Cnt1Steady) -> ScopeCustody {
    ScopeCustody::PidExited {
        at_ns: 230,
        proof: crate::attach::capture::OriginalPidExit::scripted(
            scene.native.domain,
            crate::attach::capture::ScopeIncarnation {
                pid: 7,
                start_time: Some(500),
            },
        ),
    }
}

fn classify_exit_and_read_tail(scene: &mut Cnt1Steady, custody: ScopeCustody) {
    QUERY_CLOCK.with(|clock| clock.set(scene.native.stamps.tick()));
    scene.native.scene.coordinator.observe_empty_pass(
        &mut crate::discovery::engine::inventory::UnavailableImageGuard,
        &mut scene.native.cookies,
        "cannot inventory pid 7: the process could not be read",
        2000,
    );
    assert_eq!(
        scene
            .native
            .scene
            .coordinator
            .adapter
            .record(scene.caller)
            .unwrap()
            .lifecycle,
        crate::discovery::caller_registry::CallerLifecycle::Exited
    );
    pid_tail_read(scene, 2002, custody);
    scene.commit();
}

fn pid_tail_scene() -> Cnt1Steady {
    capture_tail_scene(CaptureScopeCoverage::Pid(
        crate::attach::capture::ScopeIncarnation {
            pid: 7,
            start_time: Some(500),
        },
    ))
}

#[test]
fn cnt1_pid_exit_custody_before_classification_preserves_terminal_count() {
    let mut scene = pid_tail_scene();
    scene.native.scene.source.kill(7);
    let custody = original_exit_custody(&scene);
    // Actual PID capture ordering: custody is lost before the adapter has
    // classified the dead original, and before its last absolute read.
    pid_tail_read(&mut scene, 1894, custody.clone());
    assert_eq!(scene.edge_count(), 1894, "no early count credit");
    assert!(
        !scene
            .native
            .scene
            .coordinator
            .adapter
            .record(scene.caller)
            .unwrap()
            .retired
    );
    classify_exit_and_read_tail(&mut scene, custody);
    assert_eq!(
        scene.edge_count(),
        2002,
        "original PID history retains the final 108-call tail"
    );
    assert!(scene.owner_unproven_gaps().is_empty());
    let (module, verdict) = scene.native.scene.verdicts.iter().next().unwrap();
    assert!(
        matches!(
            scene.native.scene.coordinator.capture_coverage_note(
                ScopeVerdict::Inside,
                module,
                Some(verdict),
            ),
            Some(CoverageNote::Unknown(UnknownReason::Loss(_)))
        ),
        "historical count credit must not restore a watched interval"
    );
}

#[test]
fn cnt1_pid_exit_custody_waits_for_classification_before_publishing_advance() {
    let mut scene = pid_tail_scene();
    scene.native.scene.source.kill(7);
    let custody = original_exit_custody(&scene);
    pid_tail_read(&mut scene, 2002, custody.clone());
    scene.commit();
    assert!(
        !scene
            .native
            .scene
            .coordinator
            .adapter
            .record(scene.caller)
            .unwrap()
            .retired
    );
    assert_eq!(
        scene.edge_count(),
        1894,
        "an unclassified original exit stays pending even at publication"
    );
    classify_exit_and_read_tail(&mut scene, custody);
    assert_eq!(scene.edge_count(), 2002);
    assert!(scene.owner_unproven_gaps().is_empty());
}

#[test]
fn cnt1_pid_uncertainty_with_an_advancing_read_never_publishes_the_tail() {
    for custody in [
        ScopeCustody::PidLost {
            at_ns: 230,
            reason: "owned pidfd poll failed".into(),
        },
        ScopeCustody::PidUnproven {
            at_ns: 230,
            reason: "an earlier exec was unproven".into(),
        },
    ] {
        let mut scene = pid_tail_scene();
        scene.native.scene.source.kill(7);
        pid_tail_read(&mut scene, 2002, custody.clone());
        scene.commit();
        assert_eq!(scene.edge_count(), 1894);
        classify_exit_and_read_tail(&mut scene, custody);
        assert_eq!(scene.edge_count(), 1894);
        assert_eq!(scene.owner_unproven_gaps().len(), 1);
    }
}

#[test]
fn cnt1_system_capture_coverage_preserves_terminal_count() {
    let mut scene = capture_tail_scene(CaptureScopeCoverage::System);
    scene.native.scene.source.kill(7);
    scene.drain();
    classify_exit_and_read_tail(&mut scene, ScopeCustody::System);
    assert_eq!(scene.edge_count(), 2002);
    assert!(scene.owner_unproven_gaps().is_empty());
}

#[test]
fn cnt1_pid_exit_custody_never_upgrades_prior_uncertainty() {
    for prior in [
        ScopeCustody::PidLost {
            at_ns: 230,
            reason: "owned pidfd poll failed".into(),
        },
        ScopeCustody::PidUnproven {
            at_ns: 230,
            reason: "an earlier exec was unproven".into(),
        },
    ] {
        let mut scene = pid_tail_scene();
        scene.native.scene.source.kill(7);
        pid_tail_read(&mut scene, 1894, prior);
        let custody = original_exit_custody(&scene);
        classify_exit_and_read_tail(&mut scene, custody);
        assert_eq!(scene.edge_count(), 1894);
        assert_eq!(scene.owner_unproven_gaps().len(), 1);
    }
}

#[test]
fn cnt1_pid_exit_custody_is_revoked_by_later_uncertainty() {
    for later in [
        ScopeCustody::PidLost {
            at_ns: 240,
            reason: "owned pidfd poll failed".into(),
        },
        ScopeCustody::PidUnproven {
            at_ns: 220,
            reason: "an earlier exec arrived late".into(),
        },
    ] {
        let mut scene = pid_tail_scene();
        scene.native.scene.source.kill(7);
        let custody = original_exit_custody(&scene);
        pid_tail_read(&mut scene, 1894, custody.clone());
        pid_tail_read(&mut scene, 1894, later);
        classify_exit_and_read_tail(&mut scene, custody);
        assert_eq!(scene.edge_count(), 1894);
        assert_eq!(scene.owner_unproven_gaps().len(), 1);
    }
}

#[test]
fn cnt1_pid_exit_custody_does_not_survive_lifecycle_loss_object_drift_or_stop() {
    for cause in 0..3 {
        let mut scene = pid_tail_scene();
        scene.native.scene.source.kill(7);
        let custody = original_exit_custody(&scene);
        pid_tail_read(&mut scene, 1894, custody.clone());
        match cause {
            0 => scene.native.scene.coordinator.note_lifecycle_loss(
                &crate::attach::capture::LifecycleLoss {
                    at_ns: 220,
                    reason: "lifecycle loss arrived after the exit poll".into(),
                },
            ),
            1 => scene.native.scene.coordinator.end_capture_coverage(240),
            _ => {
                let NativeBatch::Witness(mut batch) =
                    scene.native.stamps.read(scene.native.domain, Vec::new())
                else {
                    unreachable!()
                };
                batch.custody = custody.clone();
                batch
                    .changed_objects
                    .push(scene.native.scene.delta.endpoints[0].object);
                scene.native.stage(NativeBatch::Witness(batch));
            }
        }
        classify_exit_and_read_tail(&mut scene, custody);
        assert_eq!(scene.edge_count(), 1894);
        if cause == 1 {
            // Read after the end of the counting: named for that, at the end.
            assert!(scene.owner_unproven_gaps().is_empty());
            let coordinator = &mut scene.native.scene.coordinator;
            coordinator.disclose_settled_aggregates_for_final();
            scene.commit();
            assert_eq!(scene.edge_count(), 1894);
            let gaps = scene.native.scene.coordinator.registry().gaps();
            let calls: Vec<_> = gaps
                .iter()
                .filter(|gap| gap.reason.contains("the counting had already ended"))
                .map(|gap| gap.units)
                .collect();
            assert_eq!(calls, [Some(2002 - 1894)]);
            continue;
        }
        assert_eq!(scene.owner_unproven_gaps().len(), 1);
    }
}

/// A count that was read while the file was proven stays with the program when
/// the file changes afterwards. The calls after the change go to one gap that
/// names the program and says why.
#[test]
fn calls_before_a_file_change_stay_and_those_after_it_are_named_in_a_gap() {
    let mut scene = pid_tail_scene();
    let endpoint = scene.native.scene.delta.endpoints[0];
    for count in [1950, 2002] {
        let NativeBatch::Witness(mut batch) =
            scene.native.stamps.read(scene.native.domain, Vec::new())
        else {
            unreachable!()
        };
        batch.changed_objects.push(endpoint.object);
        batch
            .files
            .after_change
            .push(crate::attach::capture::CallsAfterChange {
                image: p11scope_ebpf_common::ImageIdentity {
                    task_cookie: 41,
                    exec_id: 1,
                },
                object: endpoint.object,
                endpoint: endpoint.id,
                host_tgid: 7,
                proven: 1894,
                count,
                unread: None,
            });
        scene.native.stage(NativeBatch::Witness(batch));
    }
    let before = scene.edge_count();
    scene.native.scene.coordinator.end_capture_coverage(240);
    let coordinator = &mut scene.native.scene.coordinator;
    coordinator.disclose_settled_aggregates_for_final();
    scene.commit();
    assert_eq!(scene.edge_count(), before);
    let gaps = scene.native.scene.coordinator.registry().gaps();
    let named: Vec<_> = gaps
        .iter()
        .filter(|gap| gap.reason.contains("library file was changed"))
        .map(|gap| (gap.caller.is_some(), gap.pid, gap.units))
        .collect();
    assert_eq!(named, [(true, Some(7), Some(2002 - 1894))]);
}

#[test]
fn cnt1_pid_exit_custody_requires_the_original_scope_and_domain() {
    for wrong_domain in [false, true] {
        let mut scene = pid_tail_scene();
        scene.native.scene.source.kill(7);
        let custody = ScopeCustody::PidExited {
            at_ns: 230,
            proof: crate::attach::capture::OriginalPidExit::scripted(
                if wrong_domain {
                    NativeDomainId::mint()
                } else {
                    scene.native.domain
                },
                crate::attach::capture::ScopeIncarnation {
                    pid: 7,
                    start_time: Some(if wrong_domain { 500 } else { 501 }),
                },
            ),
        };
        pid_tail_read(&mut scene, 1894, custody.clone());
        classify_exit_and_read_tail(&mut scene, custody);
        assert_eq!(scene.edge_count(), 1894);
        assert_eq!(scene.owner_unproven_gaps().len(), 1);
    }
}

#[test]
fn cnt1_late_count_of_the_old_program_is_its_own_after_an_exec() {
    let mut scene = Cnt1Steady::new();
    scene.pass(100);
    scene.pass(200);
    scene.pass_row(220);
    scene.pass_count(230, 161950);
    // The exec retires the old caller. The kernel counts per exec number, so
    // a count under the old number is the old program's, read late or not.
    scene.native.scene.source.exec(7, 600, "/bin/new-image");
    scene.drain();
    QUERY_CLOCK.with(|clock| clock.set(scene.native.stamps.tick()));
    scene.native.scene.coordinator.observe_empty_pass(
        &mut crate::discovery::engine::inventory::UnavailableImageGuard,
        &mut scene.native.cookies,
        "the original executable image is no longer current",
        2000,
    );
    assert_eq!(
        scene
            .native
            .scene
            .coordinator
            .adapter
            .record(scene.caller)
            .unwrap()
            .lifecycle,
        crate::discovery::caller_registry::CallerLifecycle::ExecRetired,
    );
    QUERY_CLOCK.with(|clock| clock.set(scene.native.stamps.tick()));
    scene
        .native
        .counts_read(Vec::new(), vec![(41, 1, 0, 162003)]);
    scene.commit();
    assert_eq!(scene.edge_count(), 162003);
    assert!(scene.owner_unproven_gaps().is_empty());
}

#[test]
fn cnt1_dead_pin_tick_keeps_capture_loss_cancellation() {
    let mut scene = Cnt1Steady::new();
    scene.pass(100);
    scene.pass(200);
    scene.pass_row(220);
    scene.pass_count(230, 161950);
    let coordinator = &mut scene.native.scene.coordinator;
    coordinator.begin_capture_coverage(CaptureScopeCoverage::System);
    coordinator.note_lifecycle_loss(&crate::attach::capture::LifecycleLoss {
        at_ns: 1800,
        reason: "fixture: lifecycle evidence was lost before exit".into(),
    });
    scene.native.scene.source.kill(7);
    scene.drain();
    QUERY_CLOCK.with(|clock| clock.set(scene.native.stamps.tick()));
    scene.native.scene.coordinator.observe_empty_pass(
        &mut crate::discovery::engine::inventory::UnavailableImageGuard,
        &mut scene.native.cookies,
        "cannot inventory pid 7: the process could not be read",
        2000,
    );
    QUERY_CLOCK.with(|clock| clock.set(scene.native.stamps.tick()));
    scene
        .native
        .counts_read(Vec::new(), vec![(41, 1, 0, 162003)]);
    scene.commit();
    assert_eq!(scene.edge_count(), 161950);
    assert_eq!(scene.owner_unproven_gaps().len(), 1);
    assert!(scene.owner_unproven_gaps()[0].contains("(161950, 162003]"));
}

/// The production pass order for one steady `--pid` caller
/// (`inventory/capture.rs`, `run_classic_finalizing`): read the pass
/// clock, collect (the deep scan, while collection ticks drain and hold
/// lifecycle quanta), apply the catalog, stage the held quanta, one
/// service quantum and the witness read, commit, then service ticks
/// between passes. Unlike the scenes above, nothing is admitted,
/// projected or committed before the first pass: the first pass itself
/// detects the caller and first projects its provider, and its
/// reconcile runs before that pass commits. Every stamp comes from one
/// clock, so a later pass's scan follows the earlier pass's reads.
struct LiveOrder {
    native: NativeScene,
    a: std::path::PathBuf,
    pins: crate::discovery::identity::PinnedObjects,
    offsets: Vec<u64>,
    generation: crate::inspect_system::MemberGeneration,
    caller: Option<CallerId>,
    /// The process has loaded the provider.
    loaded: bool,
    /// When the first look at it started, and whether it made its first call
    /// then. Its first count has no proven origin when that look showed no
    /// provider.
    first_look: Option<u64>,
    called_in_first_look: bool,
    /// Providers seen instead of `a`, all with their functions in its file.
    providers: Option<Vec<std::path::PathBuf>>,
    /// The list of hooks changes all the time, as on a busy machine, so no
    /// look at the process is worked off to the end. Holds the revision the
    /// list had before the first hook.
    hooks_change: Option<crate::discovery::inventory_attach_set::AttachRevision>,
    /// After each pass: the edge count and the owner-unproven and
    /// demoted-placement gaps recorded so far.
    observed: Vec<(u64, Vec<String>)>,
}
