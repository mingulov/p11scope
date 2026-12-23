
impl MachineScene {
    fn absence_scene(providers: usize) -> Self {
        let mut fixture = Self::with_initial_files(providers, &[0], true);
        fixture.native.predating_births = true;
        fixture.push_quiet();
        fixture.published_labeled("absence-quiet-prefix", None);
        assert_eq!(
            fixture
                .scene
                .real
                .scene
                .coordinator
                .registry()
                .joint_feeds(),
            1
        );
        assert!(
            fixture
                .native
                .birth_outcomes
                .iter()
                .any(|(file, result)| *file == 0
                    && *result == Ok(crate::semantics_objects::journal::BirthKind::AttachObserved)),
            "precondition: the quiet prefix is born attach-observed: {:?}",
            fixture.native.birth_outcomes
        );
        fixture
    }

    fn push_quiet(&mut self) {
        let mut held = self.scene.real.h0.0.borrow_mut();
        held.io
            .enqueue(std::process::id(), 0, "C_GetSessionInfo", 0, 0);
        let mut record = held.io.script.records.pop_back().unwrap();
        // HeldIo's algorithm fixture has no physical invocation by default.
        // The actual ordinary producer returns on a real thread with a
        // nonzero, unsaturated interval, as collected_tick models too.
        record.base.event.pid_tgid |= record.base.event.pid_tgid >> 32;
        record.base.event.duration_ns = 1;
        record.base.event.target_function = p11scope_ebpf_common::FUNCTION_NONE;
        assert_ne!(record.base.event.pid_tgid as u32, 0);
        assert!(
            record.base.event.duration_ns != 0
                && record
                    .base
                    .event
                    .ts_ns
                    .checked_sub(record.base.event.duration_ns)
                    .is_some()
        );
        assert_eq!(
            record.base.event.target_function,
            p11scope_ebpf_common::FUNCTION_NONE
        );
        let bytes = crate::events::record_bytes(&record.base);
        drop(held);
        self.scene.drain.source_mut().push_record(bytes);
    }

    fn pending_absence(&self, file: u32) -> Option<&CommittedAbsenceBirth> {
        self.machine
            .retained_births_for_test()
            .pending_for_test()
            .find(|negative| negative.proof.file_slot() == file)
    }

    fn ready_birth(&self, file: u32) -> Option<&RetainedBirthWitness> {
        self.machine
            .retained_births_for_test()
            .ready_for_test()
            .find(|witness| witness.candidate.receipt.endpoint().file_slot == file)
    }

    fn wait_absence(&mut self, file: u32) {
        for _ in 0..128 {
            if self.pending_absence(file).is_some() {
                return;
            }
            self.service(1).unwrap();
        }
        panic!("actual absent target {file} must be selected before a later appearance");
    }

    fn appear(&mut self, file: u32, epoch: u32) {
        self.stage_appearance_mapping(file);
        self.make_provider_present(file, epoch);
    }

    fn stage_appearance_mapping(&mut self, file: u32) {
        let pid = std::process::id();
        let caller = self
            .scene
            .real
            .scene
            .coordinator
            .adapter()
            .live_id(pid)
            .unwrap();
        let (module, path) = &self.scene.real.modules[file as usize];
        self.scene
            .real
            .scene
            .coordinator
            .registry_mut()
            .note_mapping(
                caller,
                pid,
                ModuleInfo {
                    path: path.clone(),
                    key: module.clone(),
                    double_loaded: false,
                    build_id: None,
                    identity_source: Some("held-provider-appearance".into()),
                    admission: AdmissionState::Admitted,
                    admission_class: Some("exact".into()),
                    admission_endpoints: Some(5),
                    admission_reasons: Vec::new(),
                },
                70,
            );
    }

    fn make_provider_present(&mut self, file: u32, epoch: u32) {
        let mut held = self.scene.real.h0.0.borrow_mut();
        assert!(held.io.absent_files.remove(&file));
        let (base, _, global) = held.io.scan_input(file);
        held.io.scan_inputs.insert(file, (base, epoch, global));
    }

    fn reach_phase(&mut self, phase: &str) {
        for _ in 0..512 {
            if self.machine.diagnostic_snapshot_for_test().0 == phase {
                return;
            }
            self.service(1).unwrap_or_else(|reason| {
                self.publication_failed(phase, None, Some(reason));
            });
        }
        self.publication_failed(phase, None, None);
    }

    fn new(providers: usize) -> Self {
        Self::with_initial_files(providers, &(0..providers as u32).collect::<Vec<_>>(), false)
    }

    fn unlinked(providers: usize) -> Self {
        let mut fixture = Self::new(providers);
        let events = fixture
            .scene
            .drain
            .consumption_cut()
            .unwrap()
            .events()
            .clone();
        fixture.scene.producers =
            SessionDrainProducers::test_pair_unlinked(fixture.scene.real.lane.domain(), events);
        let reserve = fixture
            .scene
            .real
            .scene
            .coordinator
            .registry()
            .semantic_storage_reserver();
        fixture.machine =
            crate::inventory_semantics::LiveJointMachine::new(&fixture.scene.producers, &reserve)
                .unwrap();
        fixture
    }

    fn with_initial_files(providers: usize, mapped: &[u32], quiet: bool) -> Self {
        Self::with_initial_files_and_functions(
            providers,
            mapped,
            if quiet {
                &[
                    "C_CreateObject",
                    "C_SignInit",
                    "C_SignUpdate",
                    "C_SignFinal",
                    "C_GetSessionInfo",
                ]
            } else {
                &[
                    "C_CreateObject",
                    "C_SignInit",
                    "C_SignUpdate",
                    "C_SignFinal",
                ]
            },
            false,
        )
    }

    fn with_initial_files_and_functions(
        providers: usize,
        mapped: &[u32],
        functions: &[&str],
        standard_interface: bool,
    ) -> Self {
        let (held, attached) = if standard_interface {
            HeldProviders::with_interface_attachment(providers, functions)
        } else {
            HeldProviders::with_attachment(providers, functions)
        };
        let mut scene = JointScene::from_held(held, Some(attached));
        let pid = std::process::id();
        SIGHT_NS.with(|clock| clock.set(1_005));
        scene.real.h0.0.borrow_mut().io.script.local = 1;
        let caller = scene.real.scene.admit(pid, 50);
        for (_, (module, path)) in scene
            .real
            .modules
            .iter()
            .enumerate()
            .filter(|(file, _)| mapped.contains(&(*file as u32)))
        {
            scene.real.scene.coordinator.registry_mut().note_mapping(
                caller,
                pid,
                ModuleInfo {
                    path: path.clone(),
                    key: module.clone(),
                    double_loaded: false,
                    build_id: None,
                    identity_source: Some("held-provider".into()),
                    admission: AdmissionState::Admitted,
                    admission_class: Some("exact".into()),
                    admission_endpoints: Some(functions.len()),
                    admission_reasons: Vec::new(),
                },
                60,
            );
        }
        scene.real.scene.coordinator.commit_batch(false).unwrap();
        let candidate = scene
            .real
            .scene
            .coordinator
            .prepare_legacy_semantic_candidate(caller, scene.real.lane.domain())
            .unwrap();
        scene.real.h0.0.borrow_mut().io.targets.insert(
            pid,
            (
                candidate.pin(),
                ImageIdentity {
                    task_cookie: 71,
                    exec_id: 0,
                },
            ),
        );
        drop(candidate);
        scene.real.h0.0.borrow_mut().io.absent_files = (0..providers as u32)
            .filter(|file| !mapped.contains(file))
            .collect();
        assert_eq!(scene.real.scene.coordinator.semantic_bindings().len(), 0);
        let reserve = scene
            .real
            .scene
            .coordinator
            .registry()
            .semantic_storage_reserver();
        let machine =
            crate::inventory_semantics::LiveJointMachine::new(&scene.producers, &reserve).unwrap();
        Self {
            scene,
            machine,
            finish: None,
            live_discovery: None,
            native: MachineNativeRows {
                publisher: NativePublisher::build(),
                rows: std::collections::BTreeMap::new(),
                reads: Cell::new((0, 0)),
                preparations: Vec::new(),
                fail_after_preparation: false,
                fail_births: false,
                fail_native_once: None,
                predating_births: false,
                absence_reads: Vec::new(),
                birth_outcomes: Vec::new(),
                pending_q_resolutions: 0,
                pending_q_calls: 0,
                collect_calls: 0,
                continue_calls: 0,
            },
        }
    }

    fn service(
        &mut self,
        work: usize,
    ) -> Result<crate::inventory_semantics::JointServiceProgress, SemanticRefusal> {
        self.service_until(work, Instant::now() + Duration::from_secs(10))
    }

    fn service_until(
        &mut self,
        work: usize,
        deadline: Instant,
    ) -> Result<crate::inventory_semantics::JointServiceProgress, SemanticRefusal> {
        let mut budget = crate::inventory_semantics::JointWorkBudget {
            remaining_actions: work,
            deadline,
        };
        let Self {
            scene,
            machine,
            native,
            finish,
            live_discovery,
        } = self;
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
        machine.service_with_io(
            &mut scene.real.lane,
            &mut scene.real.scene.coordinator,
            &mut io,
            crate::inventory_semantics::JointServiceMode::Running,
            &mut budget,
        )
    }

    fn service_with_budget(
        &mut self,
        budget: &mut crate::inventory_semantics::JointWorkBudget,
    ) -> Result<crate::inventory_semantics::JointServiceProgress, SemanticRefusal> {
        let Self {
            scene,
            machine,
            native,
            finish,
            live_discovery,
        } = self;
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
        machine.service_with_io(
            &mut scene.real.lane,
            &mut scene.real.scene.coordinator,
            &mut io,
            crate::inventory_semantics::JointServiceMode::Running,
            budget,
        )
    }

    fn poll_commit(
        &mut self,
        work: usize,
    ) -> Result<crate::discovery::engine::inventory_coordinator::JointCommitProgress, SemanticRefusal>
    {
        let mut budget = crate::inventory_semantics::JointWorkBudget {
            remaining_actions: work,
            deadline: Instant::now() + Duration::from_secs(10),
        };
        let Self {
            scene,
            machine,
            native,
            finish,
            live_discovery,
        } = self;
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
        machine.poll_commit_with_io(
            &mut scene.real.lane,
            &mut scene.real.scene.coordinator,
            &mut io,
            &mut budget,
        )
    }

    fn resolve_pending_q(
        &mut self,
        q: &crate::attach::CollectedFinishQ,
        discovery: &crate::events::DiscoveryDomain,
        work: usize,
    ) -> Result<crate::inventory_semantics::JointServiceProgress, SemanticRefusal> {
        let mut budget = crate::inventory_semantics::JointWorkBudget {
            remaining_actions: work,
            deadline: Instant::now() + Duration::from_secs(10),
        };
        let Self {
            scene,
            machine,
            native,
            finish,
            live_discovery,
        } = self;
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
        machine.resolve_pending_h0_at_q_with_io(
            &mut scene.real.lane,
            &mut scene.real.scene.coordinator,
            &mut io,
            q,
            discovery,
            &mut budget,
        )
    }

    fn enable_finish_fixture(&mut self, discovery: Vec<Vec<u8>>) {
        assert!(self.finish.is_none());
        self.finish = Some(FinishMachineFixture {
            observer: crate::attach::CollectedFinishQObserverForTest::with_discovery_bytes(
                &self.scene.producers,
                discovery,
            ),
            staged: crate::attach::DiscoveryStage::default(),
            stop_requests: 0,
            q_observations: 0,
            at_q_coverage_failures: 0,
            stops: 0,
            at_stop: None,
            stop_disclosures: Vec::new(),
            stop_snapshots: (0, 0),
            stop_take_shed: 0,
            stop_real_shed: 0,
            pose_pending_refusal_at_stop: false,
        });
    }

    fn begin_finish(&mut self) -> Result<(), SemanticRefusal> {
        let Self {
            scene,
            machine,
            native,
            finish,
            live_discovery,
        } = self;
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
        machine.begin_finish_with_io(
            &mut scene.real.lane,
            &mut scene.real.scene.coordinator,
            &mut io,
        )
    }

    fn poll_finish(
        &mut self,
        work: usize,
    ) -> Result<crate::discovery::engine::inventory_coordinator::JointCommitProgress, SemanticRefusal>
    {
        let Self {
            scene,
            machine,
            native,
            finish,
            live_discovery,
        } = self;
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
            remaining_actions: work,
            deadline: Instant::now() + Duration::from_secs(10),
        };
        machine.poll_finish_with_io(
            &mut scene.real.lane,
            &mut scene.real.scene.coordinator,
            &mut io,
            &mut budget,
        )
    }

    /// Poll Finish with a scripted discovery IO (progress tests): the
    /// first `progressed_for` discovery credits report Engine progress
    /// with zero records, later ones report none. Returns the poll
    /// outcome and the discovery service call count.
    fn poll_finish_discovery_scripted(
        &mut self,
        work: usize,
        progressed_for: usize,
    ) -> (
        Result<
            crate::discovery::engine::inventory_coordinator::JointCommitProgress,
            SemanticRefusal,
        >,
        usize,
    ) {
        let mut budget = crate::inventory_semantics::JointWorkBudget {
            remaining_actions: work,
            deadline: Instant::now() + Duration::from_secs(10),
        };
        let mut script = DiscoveryScriptIo {
            producers: &self.scene.producers,
            discovery: self
                .finish
                .as_ref()
                .expect("finish fixture enabled")
                .observer
                .discovery_domain(),
            calls: Cell::new(0),
            progressed_for,
        };
        let result = self.machine.poll_finish_with_io(
            &mut self.scene.real.lane,
            &mut self.scene.real.scene.coordinator,
            &mut script,
            &mut budget,
        );
        (result, script.calls.get())
    }

    fn reach_finish_stop_ready(&mut self) {
        for _ in 0..512 {
            if self.machine.finish_stop_ready_for_test() {
                assert!(!self.scene.real.h0.0.borrow().capture.stop.stopped);
                assert_eq!(self.finish.as_ref().unwrap().stops, 0);
                return;
            }
            assert!(matches!(
                self.poll_finish(1).unwrap(),
                crate::discovery::engine::inventory_coordinator::JointCommitProgress::Pending
            ));
        }
        self.publication_failed("Finish final original before Stop", None, None);
    }

    fn finish_published(
        &mut self,
    ) -> crate::discovery::engine::inventory_coordinator::BatchReceipt {
        for _ in 0..512 {
            match self.poll_finish(1).unwrap_or_else(|reason| {
                self.publication_failed("matching collected Finish", None, Some(reason));
            }) {
                crate::discovery::engine::inventory_coordinator::JointCommitProgress::Pending => {
                    assert!(!self.scene.real.lane.is_finished());
                    assert!(self.scene.real.lane.begin_owned_terminal_cleanup().is_err());
                }
                crate::discovery::engine::inventory_coordinator::JointCommitProgress::Published(
                    receipt,
                ) => {
                    assert!(self.scene.real.lane.is_finished());
                    return receipt;
                }
            }
        }
        self.publication_failed("matching collected Finish", None, None);
    }

    fn finish_storage_bytes(&self) -> usize {
        let finish = self.finish.as_ref().unwrap();
        self.scene
            .real
            .h0
            .0
            .borrow()
            .capture
            .collected_stop_at_q_storage_bytes(
                self.machine.retained_raw_for_test().unwrap(),
                self.scene.real.scene.coordinator.joint_capture().adapter(),
                &self.scene.producers,
                finish.observer.discovery_domain(),
                self.machine.retained_finish_q_for_test().unwrap(),
            )
            .unwrap()
    }

    fn published(&mut self) {
        self.published_labeled("unlabeled", None);
    }

    fn published_labeled(&mut self, label: &str, frozen: Option<bool>) {
        // The machine's non-seal work allowance (births, audit, replay,
        // publication: 512 one-unit services, unchanged) plus one paid
        // seal advance from the seal charge model over the largest
        // tables seen so far: the seal meters every row, identity and
        // prepaid application unit at one per service.
        let mut services = 0usize;
        let mut peak = 0usize;
        loop {
            let (rows, keys) = {
                let adapter = self.scene.real.scene.coordinator.joint_capture().adapter();
                let diagnosis = adapter.seal_stage_diagnosis();
                (
                    diagnosis.open_staged as usize + diagnosis.refused_staged as usize,
                    adapter.key_count_for_test(),
                )
            };
            peak = peak.max(crate::semantics_objects::journal::seal_advance_units_bound(
                rows, keys,
            ));
            if services >= 512 + peak {
                break;
            }
            services += 1;
            let progress = self.service(1).unwrap_or_else(|reason| {
                self.publication_failed(label, frozen, Some(reason));
            });
            if label.starts_with("absence")
                && self.machine.diagnostic_snapshot_for_test().0 == "Births"
                && let Some(prepared) = self.scene.real.scene.coordinator.prepared_semantic_batch()
            {
                eprintln!(
                    "machine_prepared label={label} entries={} current={} new={} admissions={} claims_ok={} claims_err={}",
                    prepared.entry_count(),
                    prepared.current_receipts().len(),
                    prepared
                        .current_receipts()
                        .iter()
                        .filter(|receipt| receipt.birth_quantum().is_some())
                        .count(),
                    prepared.admissions().count(),
                    prepared
                        .claims()
                        .filter(|(_, result)| result.is_ok())
                        .count(),
                    prepared
                        .claims()
                        .filter(|(_, result)| result.is_err())
                        .count(),
                );
            }
            if matches!(
                progress,
                crate::inventory_semantics::JointServiceProgress::Published
            ) {
                return;
            }
        }
        self.publication_failed(label, frozen, None);
    }

    fn publication_failed(
        &self,
        label: &str,
        frozen: Option<bool>,
        refusal: Option<SemanticRefusal>,
    ) -> ! {
        let coordinator = &self.scene.real.scene.coordinator;
        panic!(
            "the same machine must publish the retained original within its finite work bound; \
             label={label} frozen={frozen:?} refusal={refusal:?} snapshot={:?} preparations={} revision={} \
             publication_pending={} h3={:?} claims={} roles={:?} audit={:?} \
             absence_queries={} birth_outcomes={:?}",
            self.machine.diagnostic_snapshot_for_test(),
            self.native.preparations.len(),
            coordinator.registry().published_revision(),
            coordinator.publication_pending(),
            coordinator.reference_h3_audit_state(),
            coordinator
                .joint_capture()
                .adapter()
                .invocation_claims_for_test()
                .0,
            coordinator.joint_capture().ledger().roles_for_test(),
            self.machine.diagnostic_audit_for_test(),
            self.native.absence_reads.len(),
            self.native.birth_outcomes,
        );
    }

    fn prime(&mut self, providers: usize) {
        for file in 0..providers {
            self.scene.push(
                std::process::id(),
                file as u32,
                "C_CreateObject",
                file as u64 + 1,
            );
        }
        self.published();
        assert_eq!(
            self.scene.real.scene.coordinator.registry().joint_feeds(),
            providers
        );
    }

    /// Unlinked one-call prefix: only a linked lane installs Joint
    /// feeds, so this pins the revision advance instead of `prime`'s
    /// joint_feeds count. The S1Only-routed call still reduces.
    fn prime_unlinked(&mut self) {
        let revision = self
            .scene
            .real
            .scene
            .coordinator
            .registry()
            .published_revision();
        self.scene.push(std::process::id(), 0, "C_CreateObject", 1);
        self.published_labeled("unlinked-prefix", None);
        assert_eq!(
            self.scene
                .real
                .scene
                .coordinator
                .registry()
                .published_revision(),
            revision + 1
        );
        assert_eq!(
            self.scene.real.scene.coordinator.registry().joint_feeds(),
            0,
            "an unlinked lane routes its calls through S1Only, installing no Joint feed"
        );
    }

    fn reduced_for(&self, file: usize) -> u64 {
        let registry = self.scene.real.scene.coordinator.registry();
        let module = registry
            .modules()
            .find(|module| module.key == self.scene.real.modules[file].0)
            .unwrap()
            .id;
        let mut records = registry
            .instance_semantic_edges()
            .filter(|record| record.module == module);
        let result = records.next().unwrap().feed.reduced();
        assert!(
            records.next().is_none(),
            "this fixture has one original incarnation per provider"
        );
        result
    }

    fn reduced(&self) -> Vec<u64> {
        self.scene
            .real
            .scene
            .coordinator
            .registry()
            .instance_semantic_edges()
            .map(|record| record.feed.reduced())
            .collect()
    }

    /// Summed S1 observations across every retained instance reducer: a
    /// call staged Joint counts only when it replays, while a plain S1
    /// call counts when it applies. A dropped call would pass an
    /// `api_returns` check but fail this one.
    fn edge_calls_total(&self) -> u64 {
        self.scene
            .real
            .scene
            .coordinator
            .registry()
            .instance_semantic_edges()
            .filter_map(|record| record.semantics.as_ref())
            .map(|semantics| semantics.calls())
            .sum()
    }
}

/// Same decoded DISCOVERY transport as the production reader, scoped to an
/// owned child. This controlled LEADER_EXIT stimulus is never physical-exit,
/// Q, Current, cessation or completion authority.
fn finish_discovery_bytes(pid: u32, at: u64) -> Vec<u8> {
    let mut record: p11scope_ebpf_common::DiscoveryRecord = unsafe { std::mem::zeroed() };
    record.kind = p11scope_ebpf_common::DISCOVERY_KIND_LEADER_EXIT;
    record.pid_tgid = (u64::from(pid) << 32) | u64::from(pid);
    record.hook_ts_ns = at;
    // SAFETY: the shared repr(C) transport is completely initialized above,
    // including padding from zeroed, just as existing discovery fixtures.
    let bytes = unsafe {
        std::slice::from_raw_parts(
            (&record as *const p11scope_ebpf_common::DiscoveryRecord).cast::<u8>(),
            size_of::<p11scope_ebpf_common::DiscoveryRecord>(),
        )
        .to_vec()
    };
    assert!(crate::events::decode_discovery(&bytes).is_some());
    bytes
}

/// An EXEC discovery record (a process birth): same transport shape
/// as the exit records, leader pid/tgid, unknown classification.
fn finish_exec_bytes(pid: u32, at: u64) -> Vec<u8> {
    let mut record: p11scope_ebpf_common::DiscoveryRecord = unsafe { std::mem::zeroed() };
    record.kind = p11scope_ebpf_common::DISCOVERY_KIND_EXEC;
    record.case_id = p11scope_ebpf_common::DISCOVERY_EXEC_UNKNOWN;
    record.pid_tgid = (u64::from(pid) << 32) | u64::from(pid);
    record.hook_ts_ns = at;
    // SAFETY: the shared repr(C) transport is completely initialized above,
    // including padding from zeroed, just as existing discovery fixtures.
    let bytes = unsafe {
        std::slice::from_raw_parts(
            (&record as *const p11scope_ebpf_common::DiscoveryRecord).cast::<u8>(),
            size_of::<p11scope_ebpf_common::DiscoveryRecord>(),
        )
        .to_vec()
    };
    assert!(crate::events::decode_discovery(&bytes).is_some());
    bytes
}

struct FinishCustody {
    raw: Option<crate::semantics_objects::journal::joint_driver::RawQuantumIdentity>,
    boundary: crate::events::EventsConsumptionCut,
    revision: u64,
    h3: (usize, bool),
    frontier: crate::semantics_objects::journal::ConsumptionOrdinal,
    publication_pending: bool,
    roles: [usize; 5],
    claims: (usize, Vec<(u64, JournalDomainProof)>),
    model: crate::semantics_objects::ObjectProjection,
    charged: usize,
    stops: usize,
    preparations: usize,
    validations: usize,
    finished: bool,
    stopped: bool,
}
