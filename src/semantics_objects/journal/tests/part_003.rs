
/// One genuine bind through the coordinator's real proof: admit the
/// pid, map the module completely, answer the identity query, prove
/// the image to the domain, duplicate the live pin and run the bind
/// proof. Returns the bound caller; the binding reads back from the
/// coordinator. Mirrors the custody-chain scene's proven shape.
#[allow(clippy::too_many_arguments)]
fn genuine_bind(
    coordinator: &mut crate::discovery::engine::inventory_coordinator::InventoryCoordinator<
        crate::discovery::caller_registry::OsProcessSource,
    >,
    identity: &mut BindIdentity,
    pid: u32,
    module: &crate::discovery::caller_registry::ModuleKey,
    domain: NativeDomainId,
    image: ImageIdentity,
) -> crate::discovery::caller_registry::CallerId {
    use crate::attach::capture::{
        CaptureHealth, CapturePhase, CookieQuery, DiscoveryBatch, DomainCookie, ScopeCustody,
        WitnessBatch, WitnessRow,
    };
    use crate::discovery::caller_registry::{AdmissionState, ImageAuthority, ModuleInfo};
    use crate::discovery::engine::inventory_coordinator::NativeBatch;
    use crate::discovery::inventory_attach_set::{AttachObjectId, EndpointId};
    let caller = coordinator
        .adapter_mut()
        .admit(pid, ImageAuthority::ScanPinned, 50)
        .unwrap();
    let info = ModuleInfo {
        path: "/task3/provider.so".into(),
        key: module.clone(),
        double_loaded: false,
        build_id: None,
        identity_source: Some("task3".into()),
        admission: AdmissionState::Admitted,
        admission_class: Some("exact".into()),
        admission_endpoints: Some(1),
        admission_reasons: Vec::new(),
    };
    coordinator
        .registry_mut()
        .note_mapping(caller, pid, info, 60);
    coordinator.commit_batch(false).unwrap();
    identity.answers.insert(
        (pid, domain),
        CookieQuery::Cookie(DomainCookie::scripted(domain, image.task_cookie)),
    );
    let witness = |domain: NativeDomainId, rows: Vec<WitnessRow>, at_ns: u64| WitnessBatch {
        domain,
        phase: CapturePhase::Active,
        rows,
        integrity: Vec::new(),
        integrity_total: 0,
        visited: 0,
        sweep_completed: true,
        sweeps_completed: 1,
        row_bound_reached: false,
        deadline_reached: false,
        read_failures: Vec::new(),
        unrecorded_rows: 0,
        sweep_gaps: false,
        counts: Vec::new(),
        refresh_sweep_completed: true,
        refresh_sweep_gaps: false,
        refresh_deadline_reached: false,
        refresh_sweeps_completed: 1,
        seen_rows: 0,
        pair_limit: 65_536,
        health: CaptureHealth {
            discovery_counters: Some([0; 5]),
            ..CaptureHealth::default()
        },
        health_regression: None,
        health_unproven: None,
        health_baseline_ns: 0,
        health_read_ns: at_ns,
        rows_anchor_ns: at_ns + 1,
        rows_read_ns: at_ns + 1,
        counts_read_ns: at_ns + 1,
        changed_objects: Vec::new(),
        files: Default::default(),
        custody: ScopeCustody::System,
        custody_proven_ns: None,
        lifecycle_proven_ns: u64::MAX,
        lifecycle_loss: None,
        unsettled: false,
    };
    let rows = vec![WitnessRow::scripted(
        domain,
        image.task_cookie,
        image.exec_id,
        AttachObjectId::scripted(0),
        EndpointId(0),
        pid,
        100,
    )];
    coordinator.stage_native(
        NativeBatch::Witness(Box::new(witness(domain, rows, 1_000))),
        identity,
        1_002,
    );
    coordinator.stage_native(
        NativeBatch::Lifecycle(DiscoveryBatch::scripted(domain, Vec::new(), 1_010)),
        identity,
        1_011,
    );
    coordinator.stage_native(
        NativeBatch::Witness(Box::new(witness(domain, Vec::new(), 1_020))),
        identity,
        1_022,
    );
    coordinator.commit_batch(false).unwrap();
    let pin = std::sync::Arc::new(
        coordinator
            .adapter()
            .live_pin(pid)
            .and_then(|(_, pin)| pin.try_clone().ok())
            .unwrap(),
    );
    coordinator
        .bind_semantic_caller_with_pin(caller, module.clone(), domain, image, identity, pin)
        .unwrap_or_else(|refusal| {
            panic!("genuine_bind pid={pid} domain={domain:?} image={image:?}: {refusal:?}")
        });
    caller
}

pub(crate) struct AttestationFixture {
    _dir: tempfile::TempDir,
    subset: Option<AttestedSubset>,
    coordinator: crate::discovery::engine::inventory_coordinator::InventoryCoordinator<
        crate::discovery::caller_registry::OsProcessSource,
    >,
    identity: BindIdentity,
    primary: crate::discovery::caller_registry::CallerId,
    domain: NativeDomainId,
    image: ImageIdentity,
    router: InstanceId,
    functions: BTreeMap<String, (u32, Endpoint)>,
    next_token: u64,
    attachment: crate::attach::AttachedSemanticSet,
    /// The fixture's bound incarnation: a live sleeper the
    /// primary binding pins. Owned so custody tests can reap
    /// the exact pin the binding holds (drop reaps).
    child: std::process::Child,
}

impl Drop for AttestationFixture {
    fn drop(&mut self) {
        let _ = self.child.kill();
        let _ = self.child.wait();
    }
}

impl AttestationFixture {
    pub(crate) fn new(image: ImageIdentity) -> Self {
        Self::with_quiet_function(image, false)
    }

    pub(crate) fn new_with_quiet_function(image: ImageIdentity) -> Self {
        Self::with_quiet_function(image, true)
    }

    fn with_quiet_function(image: ImageIdentity, quiet: bool) -> Self {
        use p11scope_manifest::identity::{inspect_file, mapping_file_key};
        use scopekit_heldfile::open_object;
        use p11scope_manifest::manifest::*;
        let admitted_functions: Vec<_> = ADMITTABLE_FUNCTIONS
            .into_iter()
            .chain(quiet.then_some("C_GetSessionInfo"))
            .collect();
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("provider.so");
        std::fs::copy("/bin/true", &path).unwrap();
        let file = open_object(&path).unwrap();
        let inspected = inspect_file(&file).unwrap();
        let mapping = mapping_file_key(&file).unwrap();
        let start = inspected
            .executable_ranges
            .iter()
            .find(|(a, b)| b - a > 64 + admitted_functions.len() as u64)
            .unwrap()
            .0;
        let functions: Vec<FunctionRecord> =
            match pkcs11_module::tables_for(pkcs11_module::Surface::LegacyFunctionList {
                version: cryptoki_sys::CK_VERSION {
                    major: 2,
                    minor: 40,
                },
            }) {
                pkcs11_module::TableSet::Walk(spans) => spans
                    .iter()
                    .flat_map(|span| span.fields())
                    .map(|field| {
                        let resolution = admitted_functions
                            .iter()
                            .position(|name| *name == field.name)
                            .map(|index| Resolution::Resolved {
                                object: 0,
                                file_offset: start + index as u64,
                            })
                            .unwrap_or(Resolution::NullPointer);
                        FunctionRecord {
                            name: field.name.into(),
                            resolution,
                        }
                    })
                    .collect(),
                _ => panic!("2.40 is a full standard table"),
            };
        // The v3-only functions ride no legacy table: resolve
        // each on a v3 interface surface (canonical V3_2 walk
        // order, a strict superset of V3_0) at `start + 64 +
        // stride`, clear of the legacy `start + index` band.
        let message_functions: Vec<FunctionRecord> =
            match pkcs11_module::tables_for(pkcs11_module::Surface::StandardInterface {
                version: cryptoki_sys::CK_VERSION { major: 3, minor: 2 },
            }) {
                pkcs11_module::TableSet::Walk(spans) => spans
                    .iter()
                    .flat_map(|span| span.fields())
                    .map(|field| {
                        let resolution = V3_ONLY_FUNCTIONS
                            .iter()
                            .position(|name| *name == field.name)
                            .map(|stride| Resolution::Resolved {
                                object: 0,
                                file_offset: start + 64 + stride as u64,
                            })
                            .unwrap_or(Resolution::NullPointer);
                        FunctionRecord {
                            name: field.name.into(),
                            resolution,
                        }
                    })
                    .collect(),
                _ => panic!("3.2 is a full standard table"),
            };
        let path = path.to_str().unwrap().to_string();
        let manifest = Manifest {
            schema: p11scope_manifest::manifest::SCHEMA.into(),
            module_path: path.clone(),
            objects: vec![ObjectRecord {
                id: 0,
                path: path.clone(),
                identity: inspected.identity.clone(),
            }],
            provenance_objects: vec![ProvenanceObject {
                path,
                device_major: mapping.device_major,
                device_minor: mapping.device_minor,
                inode: mapping.inode,
                identity: inspected.identity,
            }],
            interface_list: Acquisition::Ok,
            surfaces: vec![
                SurfaceRecord {
                    source: SurfaceSource::LegacyFunctionList,
                    acquisition: Acquisition::Ok,
                    version: Some(Version {
                        major: 2,
                        minor: 40,
                    }),
                    walk: WalkOutcome::Full,
                    functions,
                },
                SurfaceRecord {
                    source: SurfaceSource::Interface {
                        index: 0,
                        raw_name_hex: Some("504b4353203131".into()),
                        name_lossy: Some("PKCS 11".into()),
                        name_error: None,
                        flags: 0,
                        classification: InterfaceClassification::ExactStandard,
                    },
                    acquisition: Acquisition::Ok,
                    version: Some(Version { major: 3, minor: 2 }),
                    walk: WalkOutcome::Full,
                    functions: message_functions,
                },
            ],
            vendor_interfaces: Vec::new(),
            alias_groups: Vec::new(),
            selection_evidence: Default::default(),
            getters: Vec::new(),
        };
        let problems = crate::manifest_input::validate_structure(&manifest);
        assert!(problems.is_empty(), "fixture manifest: {problems:?}");
        let pinning = crate::discovery::identity::pin_manifest_objects_deferred(&manifest).unwrap();
        assert!(pinning.stale.is_empty());
        let pins = pinning.pins;
        let operator = dir.path().join("operator-input.json");
        std::fs::write(&operator, serde_json::to_vec(&manifest).unwrap()).unwrap();
        let mut engine =
            crate::discovery::engine::inventory_coordinator::semantics::engine_for_test(
                Vec::new(),
                Vec::new(),
                pins.clone(),
            );
        let prepared =
            crate::discovery::engine::inventory_coordinator::semantics::prepare_attested_subset(
                &mut engine,
                std::slice::from_ref(&operator),
            );
        let subset = prepared.subset.expect("nonempty validated operator subset");
        let mut functions = BTreeMap::new();
        for name in admitted_functions {
            let slot = subset
                .plan()
                .slots
                .iter()
                .find(|slot| slot.names.len() == 1 && slot.names[0] == name)
                .unwrap_or_else(|| {
                    let names: Vec<_> = subset
                        .plan()
                        .slots
                        .iter()
                        .map(|slot| slot.names.clone())
                        .collect();
                    panic!("{name} slot; have {names:?}")
                });
            functions.insert(
                name.to_string(),
                (
                    slot.index,
                    Endpoint {
                        object: slot.object,
                        file_slot: 0,
                        offset: slot.file_offset,
                    },
                ),
            );
        }
        let pin = pins.pinned().next().unwrap();
        let module = ModuleKey::physical(
            pin.key.device.major,
            pin.key.device.minor,
            pin.key.inode,
            Some(pin.sha256.to_owned()),
            pin.path,
        );
        let domain = NativeDomainId::mint();
        // The bound incarnation is an owned sleeper, not the test
        // process: custody tests reap the exact pin the primary
        // binding holds, and the drop above reaps every spawn.
        let child = std::process::Command::new("/bin/sleep")
            .arg("120")
            .die_with_parent()
            .spawn()
            .unwrap();
        let pid = child.id();
        // The happy-path binding traverses the coordinator's real
        // bind proof (live incarnation, original pin, established
        // mapping, bracketed sightings) — never scripted. The
        // extend receipt activates roots exactly as in production
        // scenes; the bind below proves this domain's image.
        let mut coordinator =
            crate::discovery::engine::inventory_coordinator::InventoryCoordinator::new(
                crate::attach::Scope::Pid(pid),
                crate::discovery::hooks::HookRegistry::builtin(),
                Vec::new(),
                vec![],
                crate::discovery::caller_registry::OsProcessSource,
                crate::discovery::caller_registry::RegistryLimits::default_limits(),
            )
            .unwrap();
        coordinator.note_extend_receipt(
            &crate::attach::capture::ExtendReceipt {
                activated_roots: true,
                exec_coverage: Some(crate::attach::capture::ExecCoverage::scripted(domain, 0)),
                ..crate::attach::capture::ExtendReceipt::default()
            },
            crate::discovery::engine::inventory_coordinator::ReceiptKind::Pass,
        );
        coordinator.set_semantic_binding_clock(bind_sight_clock);
        let mut identity = BindIdentity::default();
        let primary = genuine_bind(&mut coordinator, &mut identity, pid, &module, domain, image);
        let router = Self::route(domain, image);
        // Seal this fixture's attachment from its attested subset,
        // then re-attest a working subset for admissions from the
        // same authority: both envelopes are genuinely attested, so
        // admits and the sealed attachment share one domain without
        // ordering constraints.
        let attachment = crate::attach::seal_test_attachment(subset, domain, &pins);
        let prepared =
            crate::discovery::engine::inventory_coordinator::semantics::prepare_attested_subset(
                &mut engine,
                &[operator],
            );
        let subset = prepared.subset.expect("re-attested working subset");
        Self {
            _dir: dir,
            subset: Some(subset),
            coordinator,
            identity,
            primary,
            domain,
            image,
            router,
            functions,
            next_token: 0,
            attachment,
            child,
        }
    }

    /// The fixture's minted native domain: the Session-side
    /// native identity its admissions name.
    pub(crate) fn domain(&self) -> NativeDomainId {
        self.domain
    }

    pub(crate) fn provider_path(&self) -> std::path::PathBuf {
        self._dir.path().join("provider.so")
    }

    pub(crate) fn endpoint_for(&self, name: &str) -> (u32, Endpoint) {
        self.functions[name]
    }

    pub(crate) fn admit_collected(&mut self, call: RoutedCall) -> AdmittedInstanceCall {
        self.admit_collected_for(call, None)
    }

    /// Admit against an existing genuinely bound caller, never a caller
    /// number supplied as proof. Used by the two-image raw-loss fixture.
    pub(crate) fn admit_collected_for(
        &mut self,
        call: RoutedCall,
        caller: Option<crate::discovery::caller_registry::CallerId>,
    ) -> AdmittedInstanceCall {
        self.next_token = self
            .next_token
            .max(call.position().expect("actual H0 position"));
        let evidence = CallEvidence::from_routed(call).expect("actual H0 joined call");
        admit_call_from_evidence(
            evidence,
            self.binding_for_collected(caller),
            self.subset.as_ref().expect("subset held"),
            CallStanding::Historical(InstanceReason::SemanticLoss),
            None,
        )
        .expect("actual collected call admits")
    }

    pub(crate) fn binding_for_collected(
        &self,
        caller: Option<crate::discovery::caller_registry::CallerId>,
    ) -> &crate::discovery::engine::inventory_coordinator::semantics::SemanticCallerBinding {
        self.binding_for(caller.unwrap_or(self.primary))
    }

    pub(crate) fn bind_collected_image(
        &mut self,
        pid: u32,
        image: ImageIdentity,
    ) -> crate::discovery::caller_registry::CallerId {
        self.bind_extra(pid, self.domain, image)
    }

    /// The happy-path binding, genuinely bound: read back from the
    /// coordinator's stored proof.
    pub(crate) fn binding(
        &self,
    ) -> &crate::discovery::engine::inventory_coordinator::semantics::SemanticCallerBinding {
        self.binding_for(self.primary)
    }

    /// Read back one genuinely bound caller.
    fn binding_for(
        &self,
        caller: crate::discovery::caller_registry::CallerId,
    ) -> &crate::discovery::engine::inventory_coordinator::semantics::SemanticCallerBinding {
        self.coordinator
            .semantic_bindings()
            .get(caller)
            .expect("caller genuinely bound")
    }

    /// Genuinely bind one more caller through the same proof (for
    /// refusal crosses): any pid/domain/image, same module. The
    /// cross's domain/exec gets the same extend receipt the
    /// fixture's own domain got at construction, so the bind
    /// proof evaluates the cross's real naming.
    fn bind_extra(
        &mut self,
        pid: u32,
        domain: NativeDomainId,
        image: ImageIdentity,
    ) -> crate::discovery::caller_registry::CallerId {
        self.coordinator.note_extend_receipt(
            &crate::attach::capture::ExtendReceipt {
                activated_roots: true,
                exec_coverage: Some(crate::attach::capture::ExecCoverage::scripted(
                    domain,
                    image.exec_id,
                )),
                ..crate::attach::capture::ExtendReceipt::default()
            },
            crate::discovery::engine::inventory_coordinator::ReceiptKind::Pass,
        );
        let module = self.binding().reference_single_provider_module().clone();
        genuine_bind(
            &mut self.coordinator,
            &mut self.identity,
            pid,
            &module,
            domain,
            image,
        )
    }

    fn route(domain: NativeDomainId, image: ImageIdentity) -> InstanceId {
        let mut router = InstanceRouter::new(domain, RouterLimits::default());
        router.observe_legacy(StableObservation {
            file_slot: 0,
            reading: EpochReading {
                cookie: image.task_cookie,
                local: 1,
                global: 0,
                fault: 0,
                record_flags: 0,
                sticky: 0,
            },
            ranges: vec![MapRange::new(0x7000_0000, 0x7000_3000, 0, true)],
            fence: 0,
        });
        let stamp = InstanceStamp {
            epoch: 1,
            file_slot_plus1: 1,
            flags: STAMP_VALID,
            ..InstanceStamp::default()
        };
        match router.route(CallFacts {
            token: 1,
            domain,
            image,
            entry: stamp,
            ret: stamp,
            ip: EntryIp::new(0x7000_1000),
            attached_offset: Some(0x1000),
        }) {
            Route::Joined(id) => id,
            other => panic!("fixture must route a real instance: {other:?}"),
        }
    }

    /// One real admission: routed evidence through the real
    /// descriptor/binding proofs, historical standing (no coverage
    /// needed for key binding).
    fn admit(&mut self) -> AdmittedInstanceCall {
        self.admit_session(SESSION)
    }

    /// One real admission for a chosen session word.
    fn admit_session(&mut self, session: u64) -> AdmittedInstanceCall {
        self.admit_session_function(session, "C_CreateObject")
    }

    /// One real admission for a chosen function: routed evidence
    /// against that function's plan slot, through the real
    /// descriptor/binding proofs.
    pub(crate) fn admit_function(&mut self, name: &str) -> AdmittedInstanceCall {
        self.admit_session_function(SESSION, name)
    }

    /// One real admission for a chosen session word and function.
    pub(crate) fn admit_session_function(
        &mut self,
        session: u64,
        name: &str,
    ) -> AdmittedInstanceCall {
        self.admit_shaped(session, name, 0, 0, Event::default().capture, FLAGS)
    }

    /// One real admission with explicit S1 evidence shape: return
    /// code, entry mechanism, capture vocabulary and call flags
    /// ride the routed event into the proved facts. Shared with H9
    /// tests, whose S1-varied streams need failed/query/Init-shaped
    /// admissions.
    pub(crate) fn admit_shaped(
        &mut self,
        session: u64,
        name: &str,
        rv: u64,
        mechanism: u64,
        capture: u32,
        call_flags: u64,
    ) -> AdmittedInstanceCall {
        let slot = self.functions[name].0;
        self.admit_original_event(
            name,
            Event {
                slot,
                session,
                slot_id: SLOT_ID,
                flags: call_flags,
                user_type: 1,
                rv,
                mechanism,
                capture,
                ts_ns: 100 + self.next_token + 1,
                image: self.image,
                ..Default::default()
            },
        )
    }

    /// The original Event is complete before routed admission. No
    /// admitted authority or private identity is rewritten afterward.
    pub(crate) fn admit_original_event(
        &mut self,
        name: &str,
        event: Event,
    ) -> AdmittedInstanceCall {
        let (slot, endpoint) = self.functions[name];
        assert_eq!(
            event.slot, slot,
            "native slot belongs to the attested function"
        );
        assert!(
            event.image == self.image,
            "original Event belongs to this image"
        );
        self.next_token += 1;
        let token = self.next_token;
        let stamp = InstanceStamp {
            epoch: 1,
            file_slot_plus1: 1,
            flags: STAMP_VALID,
            ..InstanceStamp::default()
        };
        let routed = RoutedCall::scripted(
            self.domain,
            crate::events::DecodedEventRecord {
                joint_resource: None,
                base: crate::semantic_capture::event_record_with_routing(event, stamp, 0x2200),
                object: None,
            },
            Route::Joined(self.router),
            Some(endpoint),
            Some(token),
        );
        let evidence = CallEvidence::from_routed(routed).expect("joined call converts to evidence");
        admit_call_from_evidence(
            evidence,
            self.binding(),
            self.subset.as_ref().expect("subset held"),
            CallStanding::Historical(InstanceReason::SemanticLoss),
            None,
        )
        .expect("scripted evidence admits")
    }

    pub(crate) fn h0_allocated_below(&self) -> u64 {
        self.next_token + 1
    }

    /// Move the attested subset out (for a semantic lane): the
    /// fixture keeps its binding/router for further admissions.
    fn take_subset(&mut self) -> AttestedSubset {
        self.subset.take().expect("subset held")
    }

    /// This fixture's sealed attachment: sealed from its attested
    /// subset at construction (a working subset was re-attested
    /// for admissions), so admits and sealing share one domain
    /// without ordering constraints.
    pub(crate) fn attachment(&self) -> &crate::attach::AttachedSemanticSet {
        &self.attachment
    }
}

fn original_for_validated_begin(begin: &ValidatedJournalBegin) -> Event {
    Event {
        ts_ns: begin.entry_ns() + 100,
        duration_ns: 100,
        pid_tgid: begin.pid_tgid(),
        session: begin.session_word(),
        slot_id: begin.slot_id(),
        mechanism: begin.entry_mechanism(),
        flags: begin.call_flags(),
        slot: begin.slot(),
        user_type: begin.user_type(),
        capture: begin.capture(),
        image: ImageIdentity {
            task_cookie: begin.image_cookie(),
            exec_id: begin.image_exec(),
        },
        ..Event::default()
    }
}

/// One full journal scene: adapter, model, frozen table and H3
/// attestation for one image.
struct Scene {
    adapter: JournalAdapter,
    model: ObjectSemantics,
    descriptors:
        [p11scope_ebpf_common::object_wire::ObjectDescriptorWire; MAX_DESCRIPTORS as usize],
    fixture: AttestationFixture,
    /// The Session's retained EVENTS domain (fd-backed in
    /// production): the drain-side producer behind every drain
    /// grant this scene mints. One Session retains one domain.
    retained_events: crate::events::EventsDomain,
    pending_claims: VecDeque<(String, u64)>,
    paired_admissions: BTreeMap<u64, u64>,
}
