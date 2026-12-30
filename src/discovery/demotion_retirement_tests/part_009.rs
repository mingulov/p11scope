
impl LiveOrder {
    /// Service ticks between passes (live runs about ten per second).
    const TICKS: usize = 3;

    fn new() -> Self {
        Self::with_functions(68)
    }

    fn with_functions(functions: u64) -> Self {
        use crate::discovery::caller_registry::ProcessSource;
        let scene = CaptureScene::new(functions);
        scene.source.spawn(7, 500);
        let generation = crate::inspect_system::MemberGeneration {
            start_time: scene.source.start_time(7),
            exe: scene.source.exe_identity(7),
        };
        let mut native = NativeScene::over(scene, 0);
        native
            .scene
            .coordinator
            .binder
            .set_current_binding_clock(query_clock);
        native.answer(7, 500, 41);
        let a = native.scene.path.clone();
        let pins = fx::pass_pins(&[(&a, "sha-a")]);
        Self {
            native,
            a,
            pins,
            offsets: fx::offsets(functions),
            generation,
            caller: None,
            loaded: true,
            first_look: None,
            called_in_first_look: false,
            providers: None,
            hooks_change: None,
            observed: Vec::new(),
        }
    }

    fn catalog(&self, started: u64, finished: u64) -> crate::inspect_system::Catalog {
        let paths: Vec<&std::path::Path> = match &self.providers {
            Some(providers) => providers.iter().map(|path| path.as_path()).collect(),
            None => vec![&self.a],
        };
        let loaded = if self.loaded { &paths[..] } else { &[] };
        let mut catalog = capture_catalog(&self.pins, loaded, 7, Some(self.generation.clone()));
        catalog.processes[0].complete_scan =
            Some(crate::inspect_system::CompleteMemberScan::scripted(
                self.generation.clone(),
                started,
                finished,
            ));
        let targets: Vec<(&std::path::Path, u64)> = self
            .offsets
            .iter()
            .map(|offset| (self.a.as_path(), *offset))
            .collect();
        let modules: Vec<_> = paths
            .iter()
            .map(|path| fx::module_with_targets(&self.pins, path, &targets))
            .collect();
        let mut pinned = vec![(self.a.as_path(), "sha-a")];
        pinned.extend(
            paths
                .iter()
                .filter(|path| **path != self.a)
                .map(|path| (*path, "sha-b")),
        );
        catalog.lowering = Some(crate::inspect_system::CatalogLowering {
            plan: fx::lower_named(
                &modules,
                &self.pins,
                crate::plan::AdmissionPolicy::Inventory(
                    self.native.scene.coordinator.attach_set.budget(),
                ),
            ),
            pins: fx::pass_pins(&pinned),
            modules: Vec::new(),
        });
        catalog
    }

    fn change_hooks(&mut self) {
        if let Some(earlier) = self.hooks_change {
            let pairs = &mut self.native.scene.coordinator.pairs;
            pairs.count_ownership.invalidate_memberships(earlier);
        }
    }

    fn drain(&mut self) {
        self.change_hooks();
        QUERY_CLOCK.with(|clock| clock.set(self.native.stamps.tick()));
        self.native.drain();
    }

    fn read(&mut self, rows: Vec<WitnessRow>, counts: Vec<(u64, u64, usize, u64)>) {
        self.change_hooks();
        QUERY_CLOCK.with(|clock| clock.set(self.native.stamps.tick()));
        self.native.counts_read(rows, counts);
    }

    fn commit(&mut self) {
        self.change_hooks();
        self.native.scene.coordinator.commit_batch(false).unwrap();
    }

    /// One pass. `row` delivers the first-use witness row (read once,
    /// like live); `count` is the refreshed absolute count, if any.
    fn pass(&mut self, row: bool, count: Option<u64>) {
        let now = self.native.stamps.tick();
        let started = self.native.stamps.tick();
        self.first_look.get_or_insert(started);
        let finished = self.native.stamps.tick();
        let held = self.native.stamps.drain(self.native.domain);
        QUERY_CLOCK.with(|clock| clock.set(self.native.stamps.tick()));
        let catalog = self.catalog(started, finished);
        self.native.scene.coordinator.apply_catalog(
            catalog,
            &mut crate::discovery::engine::inventory::UnavailableImageGuard,
            &mut self.native.cookies,
            now + 1_000_000,
            now,
        );
        self.caller = self.native.scene.coordinator.adapter.live_id(7);
        self.change_hooks();
        self.native.stage(held);
        self.drain();
        let rows = if row {
            let mut t0 = self.native.stamps.tick();
            if self.called_in_first_look {
                t0 = self.first_look.expect("a pass was made");
            }
            let mut row = self.native.row(41, 1, 7, t0, 0);
            row.entry_count = 2_000;
            vec![row]
        } else {
            Vec::new()
        };
        let counts = count.map_or_else(Vec::new, |count| vec![(41, 1, 0, count)]);
        self.read(rows, counts);
        self.commit();
        self.note();
        for _ in 0..Self::TICKS {
            self.drain();
        }
    }

    /// The finite stop after the target exited (the live runner's order:
    /// the workload ends, then the observer is interrupted, with no pass
    /// between): the stop drain, the terminal read (before coverage
    /// ends), the post-stop refresh read and the domain's finish, then
    /// the final commit.
    fn stop_after_exit(&mut self, terminal: u64, ran_another_program: bool) {
        self.native.scene.source.kill(7);
        let records = ran_another_program.then(|| exec_of(7, self.native.stamps.tick()));
        self.stop_with(terminal, records.into_iter().collect());
    }

    /// The same finite stop while the target still runs.
    fn stop(&mut self, terminal: u64) {
        self.stop_with(terminal, Vec::new());
    }

    fn stop_with(
        &mut self,
        terminal: u64,
        records: Vec<p11scope_ebpf_common::DiscoveryRecord>,
    ) {
        self.native.scene.coordinator.stop();
        self.drain();
        let at = self.native.stamps.tick();
        let batch = DiscoveryBatch::scripted(self.native.domain, records, at);
        self.native.stage(NativeBatch::Lifecycle(batch));
        self.read(Vec::new(), vec![(41, 1, 0, terminal)]);
        let at = self.native.stamps.tick();
        self.native.scene.coordinator.end_capture_coverage(at);
        self.drain();
        self.read(Vec::new(), vec![(41, 1, 0, terminal)]);
        let domain = self.native.domain;
        self.native.stage(NativeBatch::Finish { domain });
        self.commit();
        self.note();
    }

    fn note(&mut self) {
        let edge = self.caller.map_or(0, |caller| {
            self.native
                .scene
                .coordinator
                .registry()
                .edges_of(caller)
                .next()
                .map_or(0, |edge| edge.entry_count)
        });
        let gaps = self
            .native
            .scene
            .coordinator
            .registry()
            .gaps()
            .iter()
            .filter(|gap| {
                gap.reason.contains("physical owner is not proven")
                    || gap.subject == crate::discovery::caller_registry::DEMOTED_COUNT_PLACED
            })
            .map(|gap| format!("{}: {}", gap.subject, gap.reason))
            .collect();
        self.observed.push((edge, gaps));
    }
}

/// The live quiet, first-use and counted passes before the stop.
fn live_steady_passes() -> LiveOrder {
    let mut scene = LiveOrder::new();
    scene.pass(false, None);
    scene.pass(false, None);
    scene.pass(true, None);
    for count in [427_579, 608_121, 815_289] {
        scene.pass(false, Some(count));
    }
    scene
}

/// A steady single caller whose provider is first projected by the same
/// pass that detects the caller: after first use every refresh lands
/// exactly on its sole edge, and so does the terminal read at a stop
/// while the target runs. Live passes, in order: two quiet passes (the
/// gate is closed), the first-use row, then counted refreshes. No
/// owner-unproven range and no demoted placement may appear anywhere.
#[test]
fn steady_caller_first_projected_with_its_provider_attributes_every_count() {
    let mut scene = live_steady_passes();
    scene.stop(1_027_812);
    let expected: Vec<(u64, Vec<String>)> = [0, 0, 0, 427_579, 608_121, 815_289, 1_027_812]
        .into_iter()
        .map(|edge| (edge, Vec::new()))
        .collect();
    assert_eq!(
        scene.observed, expected,
        "per pass (edge count, owner-unproven and demoted-placement gaps)"
    );
}

/// The same caller exits after its last counted pass and the capture stops
/// before any pass records that exit. The key of the count holds the process
/// and its exec number, so the tail is the caller's own, also when it ran
/// another program before it ended.
#[test]
fn steady_caller_exit_before_any_pass_classifies_it_counts_the_tail() {
    for ran_another_program in [false, true] {
        let mut scene = live_steady_passes();
        scene.stop_after_exit(1_027_812, ran_another_program);
        let expected: Vec<(u64, Vec<String>)> =
            [0, 0, 0, 427_579, 608_121, 815_289, 1_027_812]
                .into_iter()
                .map(|edge| (edge, Vec::new()))
                .collect();
        assert_eq!(scene.observed, expected, "exec: {ran_another_program}");
    }
}

/// The wait that keeps commit lag from failing count authority waits
/// only for the queuing projection's own publication. A module the
/// committed registry knows is judged at once; one it still does not
/// know after a later publication fails authority, and so does one
/// queued outside a projection.
#[test]
fn demotion_retirement_projected_observation_waits_only_for_its_own_publication() {
    use super::count_eligibility::CountOwnership;
    let mut scene = Scene::shared();
    let caller = scene.caller;
    let object = scene.native.scene.delta.endpoints[0].object.index();
    let known = scene
        .native
        .scene
        .coordinator
        .registry
        .modules()
        .find(|module| module.paths.iter().any(|path| path.ends_with("b.so")))
        .unwrap()
        .key
        .clone();
    let unknown = ModuleKey::known(crate::discovery::identity::KernelFileIdentity::scripted(253, 7, 999_999), Some("sha-unstaged".into()));
    assert!(
        scene
            .native
            .scene
            .coordinator
            .registry
            .module_id_for(&unknown)
            .is_none()
    );
    let fresh = |scene: &Scene| {
        let coordinator = &scene.native.scene.coordinator;
        let mut ownership = CountOwnership::new(coordinator.registry.limits());
        assert!(ownership.register_pair(caller, object, 0));
        ownership.invalidate_memberships(coordinator.attach_set.count_revision());
        ownership.begin_catalog_pass();
        ownership
    };
    let complete = |scene: &Scene| {
        Some(crate::inspect_system::CompleteMemberScan::scripted(
            scene.generation.clone(),
            300,
            301,
        ))
    };

    let mut ownership = fresh(&scene);
    let published = scene.native.scene.coordinator.registry.published_revision();
    assert!(ownership.queue_projected_observation(
        caller,
        vec![known],
        complete(&scene),
        published
    ));
    round4_settle_ownership(&mut ownership, &scene);
    assert_eq!(
        ownership.newest_accepted_post(caller),
        301,
        "known: judged at once"
    );
    assert_eq!(ownership.caller_authority_failure(caller), 0);

    let mut ownership = fresh(&scene);
    assert!(ownership.queue_projected_observation(
        caller,
        vec![unknown.clone()],
        complete(&scene),
        published
    ));
    round4_settle_ownership(&mut ownership, &scene);
    assert_eq!(
        ownership.newest_accepted_post(caller),
        0,
        "nothing accepted while waiting"
    );
    assert_eq!(
        ownership.caller_authority_failure(caller),
        0,
        "the projection's own commit lag is not failed authority"
    );
    scene.native.scene.coordinator.registry.publish();
    assert!(scene.native.scene.coordinator.registry.published_revision() > published);
    round4_settle_ownership(&mut ownership, &scene);
    assert_eq!(ownership.newest_accepted_post(caller), 0);
    assert_ne!(
        ownership.caller_authority_failure(caller),
        0,
        "still unknown after a later publication: authority fails"
    );

    let mut ownership = fresh(&scene);
    assert!(ownership.queue_observation(caller, vec![unknown], complete(&scene)));
    round4_settle_ownership(&mut ownership, &scene);
    assert_eq!(ownership.newest_accepted_post(caller), 0);
    assert_ne!(
        ownership.caller_authority_failure(caller),
        0,
        "unknown outside a projection: authority fails at once"
    );
}

/// The same wait covers an admission upgrade: a module the committed
/// registry knows but has not admitted is judged only after the
/// publication that carries the upgrade, not against the stale
/// pre-upgrade verdict. Staging Admitted over a published Refused,
/// then judging before the publish, must wait (nothing accepted, no
/// failure); after the publish the caller is judged with Admitted.
#[test]
fn demotion_retirement_projected_observation_waits_for_admission_upgrade() {
    use super::count_eligibility::CountOwnership;
    use crate::discovery::caller_registry::{AdmissionState, ModuleInfo};
    let mut scene = Scene::shared();
    let caller = scene.caller;
    let object = scene.native.scene.delta.endpoints[0].object.index();
    let key = ModuleKey::known(crate::discovery::identity::KernelFileIdentity::scripted(253, 7, 999_998), Some("sha-flip".into()));
    let info = |admission: AdmissionState| ModuleInfo {
        path: "/lib/flip.so".into(),
        key: key.clone(),
        double_loaded: false,
        build_id: None,
        identity_source: Some("mountinfo".into()),
        admission,
        admission_class: Some("exact".into()),
        admission_endpoints: match admission {
            AdmissionState::Admitted => Some(1),
            AdmissionState::Refused | AdmissionState::Unresolved => None,
        },
        admission_reasons: match admission {
            AdmissionState::Admitted => Vec::new(),
            AdmissionState::Refused | AdmissionState::Unresolved => {
                vec!["attach-budget churn".into()]
            }
        },
    };
    scene.native.scene.coordinator.registry.note_mapping(
        caller,
        7,
        info(AdmissionState::Refused),
        400,
    );
    scene.native.scene.coordinator.registry.publish();
    let id = scene
        .native
        .scene
        .coordinator
        .registry
        .module_id_for(&key)
        .expect("published module is known");
    assert_eq!(
        scene
            .native
            .scene
            .coordinator
            .registry
            .module(id)
            .expect("published module record")
            .admission,
        AdmissionState::Refused
    );
    let fresh = |scene: &Scene| {
        let coordinator = &scene.native.scene.coordinator;
        let mut ownership = CountOwnership::new(coordinator.registry.limits());
        assert!(ownership.register_pair(caller, object, 0));
        ownership.invalidate_memberships(coordinator.attach_set.count_revision());
        ownership.begin_catalog_pass();
        ownership
    };
    let complete = |scene: &Scene| {
        Some(crate::inspect_system::CompleteMemberScan::scripted(
            scene.generation.clone(),
            300,
            301,
        ))
    };
    let mut ownership = fresh(&scene);
    let published = scene.native.scene.coordinator.registry.published_revision();
    scene.native.scene.coordinator.registry.note_mapping(
        caller,
        7,
        info(AdmissionState::Admitted),
        500,
    );
    assert!(ownership.queue_projected_observation(
        caller,
        vec![key.clone()],
        complete(&scene),
        published
    ));
    round4_settle_ownership(&mut ownership, &scene);
    assert_eq!(
        ownership.newest_accepted_post(caller),
        0,
        "nothing accepted while the upgrade is unpublished"
    );
    assert_eq!(
        ownership.caller_authority_failure(caller),
        0,
        "an unpublished admission upgrade is not failed authority"
    );
    scene.native.scene.coordinator.registry.publish();
    assert!(scene.native.scene.coordinator.registry.published_revision() > published);
    assert_eq!(
        scene
            .native
            .scene
            .coordinator
            .registry
            .module(id)
            .expect("upgraded module record")
            .admission,
        AdmissionState::Admitted
    );
    round4_settle_ownership(&mut ownership, &scene);
    assert_eq!(
        ownership.newest_accepted_post(caller),
        301,
        "after its publication the caller is judged with the Admitted admission"
    );
    assert_eq!(ownership.caller_authority_failure(caller), 0);
}

/// A forgotten caller releases its count-ownership header and summaries;
/// lifetime caller IDs may exceed the caller budget without a storage
/// refusal, and a later caller takes the freed slot.
#[test]
fn demotion_retirement_round4_forgotten_caller_releases_count_ownership() {
    let mut limits = RegistryLimits::default_limits();
    limits.max_callers = 2;
    let mut ownership = CountOwnership::new(limits);
    ownership.begin_catalog_pass();
    assert!(ownership.queue_projected_observation(CallerId(1), Vec::new(), None, 0));
    assert!(ownership.queue_projected_observation(CallerId(2), Vec::new(), None, 0));
    assert!(ownership.register_pair(CallerId(2), 7, 0));
    assert_eq!(
        (ownership.caller_headers(), ownership.summary_rows()),
        (2, 1)
    );
    assert!(
        !ownership.queue_projected_observation(CallerId(3), Vec::new(), None, 0),
        "the live-retained budget still refuses a third caller"
    );
    ownership.forget_caller(CallerId(1));
    assert_eq!(ownership.caller_headers(), 1);
    assert!(
        ownership.queue_projected_observation(CallerId(3), Vec::new(), None, 0),
        "a forgotten caller's header is reusable"
    );
    ownership.forget_caller(CallerId(2));
    assert_eq!(ownership.summary_rows(), 0, "its pair summaries are gone");
    ownership.forget_caller(CallerId(3));
    assert_eq!(ownership.caller_headers(), 0);
}

fn round4_empty_catalog(
    native: &NativeScene,
    caller: CallerId,
    pid: u32,
    at: u64,
) -> crate::inspect_system::Catalog {
    let record = native.scene.coordinator.adapter.record(caller).unwrap();
    let generation = crate::inspect_system::MemberGeneration {
        start_time: record.start_time,
        exe: record.exe.clone(),
    };
    let mut catalog = capture_catalog(&native.scene.pins, &[], pid, Some(generation.clone()));
    catalog.processes[0].complete_scan = Some(crate::inspect_system::CompleteMemberScan::scripted(
        generation,
        at,
        at + 1,
    ));
    catalog
}

/// Lifecycle caller IDs can exceed `max_callers` once retired rows are
/// forgotten: the third lifetime caller is projected, does not read the
/// current-count-ownership refusal, and gets its metadata row.
#[test]
fn demotion_retirement_round4_lifetime_callers_exceed_the_retained_budget() {
    // The metadata worker slot is process-global: serialize with the
    // stop twins so neither side observes an unavailable lane.
    let _serial = crate::caller_metadata::runtime::job::test_support::worker_lock();
    let mut limits = RegistryLimits::default_limits();
    limits.max_callers = 2;
    let base = CaptureScene::with_limits(2, limits);
    let mut native = NativeScene::over(base, 0);
    native
        .scene
        .coordinator
        .binder
        .set_current_binding_clock(query_clock);
    native.scene.coordinator.enable_caller_metadata(1).unwrap();
    let mut ids = Vec::new();
    for (index, pid) in [7u32, 8, 9, 10].into_iter().enumerate() {
        let at = 100 + index as u64 * 100;
        native.scene.source.spawn(pid, 500 + u64::from(pid));
        let id = native
            .scene
            .coordinator
            .adapter
            .admit(pid, ImageAuthority::ScanPinned, at)
            .unwrap();
        ids.push(id);
        QUERY_CLOCK.with(|clock| clock.set(native.stamps.tick()));
        let catalog = round4_empty_catalog(&native, id, pid, at);
        native.scene.coordinator.apply_catalog(
            catalog,
            &mut UnavailableImageGuard,
            &mut native.cookies,
            at + 100,
            at,
        );
        native.scene.coordinator.commit_batch(false).unwrap();
        native.scene.coordinator.synchronize_caller_metadata(at + 1);
        let frame = native.scene.coordinator.metadata_frame();
        assert!(
            frame.contains(id),
            "caller {id:?} (lifetime {index}) has a metadata row"
        );
        assert_eq!(
            frame.summary.budget_refusals, 0,
            "no lifetime caller is refused metadata storage"
        );
        assert!(
            !native
                .scene
                .coordinator
                .registry
                .gaps()
                .iter()
                .any(|gap| gap.subject == "current count ownership storage refused"),
            "no current count ownership storage refusal for a lifetime caller"
        );
        let events = native
            .scene
            .coordinator
            .adapter
            .exec_transition_scoped(id, at + 2);
        native
            .scene
            .coordinator
            .apply_reconcile_events(&events, at + 2);
        native.scene.coordinator.commit_batch(false).unwrap();
        native.scene.coordinator.note_rendered_callers(&[id]);
        assert_eq!(
            native
                .scene
                .coordinator
                .retire_rendered_callers(at + 3, None)
                .retired,
            1,
            "the proven-exited rendered caller retires"
        );
        assert!(
            native.scene.coordinator.adapter.record(id).is_none(),
            "the retired caller row is forgotten"
        );
        // M2: retirement releases the metadata slot too; without the
        // coordinator's `metadata.forget(id)` the lifetime table fills
        // and later callers read a storage refusal.
        let frame = native.scene.coordinator.metadata_frame();
        assert!(
            !frame.contains(id),
            "caller {id:?} (lifetime {index}) released its metadata row"
        );
        assert_eq!(
            frame.summary.budget_refusals, 0,
            "no lifetime caller is refused metadata storage after a retirement"
        );
    }
    assert_eq!(
        ids.len(),
        4,
        "more lifetime callers than the retained budget"
    );
    assert_eq!(
        native.scene.coordinator.pairs.count_ownership.caller_headers(),
        0,
        "each forgotten caller released its ownership header"
    );
}
