
struct HeldProviders {
    _dir: tempfile::TempDir,
    subset: AttestedSubset,
}

impl HeldProviders {
    fn new(count: usize) -> Self {
        Self::with_functions(count, &["C_SignInit", "C_Sign"])
    }

    fn with_functions(count: usize, resolved: &[&str]) -> Self {
        Self::with_optional_attachment(count, resolved, false).0
    }

    fn with_attachment(count: usize, resolved: &[&str]) -> (Self, AttestedSubset) {
        let (held, attachment) = Self::with_optional_attachment(count, resolved, true);
        (held, attachment.unwrap())
    }

    fn with_interface_attachment(count: usize, resolved: &[&str]) -> (Self, AttestedSubset) {
        let (held, attachment) =
            Self::with_optional_attachment_on_surface(count, resolved, true, true);
        (held, attachment.unwrap())
    }

    fn with_optional_attachment(
        count: usize,
        resolved: &[&str],
        attach: bool,
    ) -> (Self, Option<AttestedSubset>) {
        Self::with_optional_attachment_on_surface(count, resolved, attach, false)
    }

    fn with_optional_attachment_on_surface(
        count: usize,
        resolved: &[&str],
        attach: bool,
        standard_interface: bool,
    ) -> (Self, Option<AttestedSubset>) {
        let dir = tempfile::tempdir().unwrap();
        let mut providers = Vec::new();
        for index in 0..count {
            let path = dir.path().join(format!("provider-{index}.so"));
            std::fs::copy("/usr/bin/true", &path).unwrap();
            providers.push(path);
        }
        Self::from_paths_on_surface(dir, &providers, resolved, attach, standard_interface)
    }

    fn from_paths(dir: tempfile::TempDir, providers: &[std::path::PathBuf]) -> Self {
        Self::from_paths_with_functions(dir, providers, &["C_SignInit", "C_Sign"])
    }

    fn from_paths_with_functions(
        dir: tempfile::TempDir,
        providers: &[std::path::PathBuf],
        resolved: &[&str],
    ) -> Self {
        Self::from_paths_with_optional_attachment(dir, providers, resolved, false).0
    }

    fn from_paths_with_optional_attachment(
        dir: tempfile::TempDir,
        providers: &[std::path::PathBuf],
        resolved: &[&str],
        attach: bool,
    ) -> (Self, Option<AttestedSubset>) {
        Self::from_paths_on_surface(dir, providers, resolved, attach, false)
    }

    fn from_paths_on_surface(
        dir: tempfile::TempDir,
        providers: &[std::path::PathBuf],
        resolved: &[&str],
        attach: bool,
        standard_interface: bool,
    ) -> (Self, Option<AttestedSubset>) {
        let count = providers.len();
        let version = if standard_interface {
            Version { major: 3, minor: 2 }
        } else {
            Version {
                major: 2,
                minor: 40,
            }
        };
        let native_version = cryptoki_sys::CK_VERSION {
            major: version.major,
            minor: version.minor,
        };
        let surface = if standard_interface {
            pkcs11_module::Surface::StandardInterface {
                version: native_version,
            }
        } else {
            pkcs11_module::Surface::LegacyFunctionList {
                version: native_version,
            }
        };
        let mut paths = Vec::new();
        for (index, path) in providers.iter().enumerate() {
            let file = open_object(path).unwrap();
            let inspected = inspect_file(&file).unwrap();
            let mapping = mapping_file_key(&file).unwrap();
            let executable = inspected
                .executable_ranges
                .iter()
                .find(|(start, end)| {
                    end.saturating_sub((*start).max(0x1000)) > (resolved.len() as u64 + 1) * 0x100
                })
                .unwrap();
            // Past the ELF headers: a host's `true` can begin its code segment
            // at file offset 0, and no function lies among the headers.
            let code = executable.0.max(0x1000);
            let functions = match pkcs11_module::tables_for(surface) {
                pkcs11_module::TableSet::Walk(spans) => spans
                    .iter()
                    .flat_map(|span| span.fields())
                    .map(|field| FunctionRecord {
                        name: field.name.into(),
                        resolution: match resolved.iter().position(|name| *name == field.name) {
                            Some(at) => Resolution::Resolved {
                                object: 0,
                                file_offset: code + (at as u64 + 1) * 0x100,
                            },
                            _ => Resolution::NullPointer,
                        },
                    })
                    .collect(),
                _ => panic!("the complete supported standard surface is required"),
            };
            let path = path.to_str().unwrap().to_owned();
            let mut manifest = Manifest {
                schema: SCHEMA.into(),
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
                interface_list: if standard_interface {
                    Acquisition::Ok
                } else {
                    Acquisition::Absent
                },
                surfaces: vec![SurfaceRecord {
                    source: if standard_interface {
                        SurfaceSource::Interface {
                            index: 0,
                            raw_name_hex: Some("504b4353203131".into()),
                            name_lossy: Some("PKCS 11".into()),
                            name_error: None,
                            flags: 0,
                            classification: InterfaceClassification::ExactStandard,
                        }
                    } else {
                        SurfaceSource::LegacyFunctionList
                    },
                    acquisition: Acquisition::Ok,
                    version: Some(version),
                    walk: WalkOutcome::Full,
                    functions,
                }],
                vendor_interfaces: Vec::new(),
                alias_groups: Vec::new(),
                selection_evidence: Default::default(),
                getters: Vec::new(),
            };
            if standard_interface {
                // The manifest records every legacy acquisition even when
                // only the standard interface supplied a function table.
                manifest.surfaces.insert(
                    0,
                    SurfaceRecord {
                        source: SurfaceSource::LegacyFunctionList,
                        acquisition: Acquisition::Absent,
                        version: None,
                        walk: WalkOutcome::NotWalked,
                        functions: Vec::new(),
                    },
                );
            }
            let problems = crate::manifest_input::validate_structure(&manifest);
            assert!(problems.is_empty(), "held provider surface: {problems:?}");
            let input = dir.path().join(format!("attestation-{index}.json"));
            std::fs::write(&input, serde_json::to_vec(&manifest).unwrap()).unwrap();
            paths.push(input);
        }
        let mut engine = engine_for_test(Vec::new(), Vec::new(), PinnedObjects::empty());
        let mut inputs = SemanticInputs::new(paths);
        let prepared = inputs.prepare(&mut engine);
        assert!(prepared.refusals.is_empty(), "{:?}", prepared.refusals);
        let subset = prepared
            .subset
            .expect("complete explicit provider attestations");
        assert_eq!(subset.required().len(), count);
        assert_eq!(subset.plan().slots.len(), count * resolved.len());
        let attachment = attach.then(|| {
            let prepared = inputs.prepare(&mut engine);
            assert!(prepared.refusals.is_empty());
            let attachment = prepared.subset.unwrap();
            assert!(
                subset.same_retained_envelope(&attachment),
                "both actual mints retain the same opened provider allocations"
            );
            attachment
        });
        (Self { _dir: dir, subset }, attachment)
    }
}

/// Second load base offset for a double-mapped scripted file, relative
/// to its scan-input base. Well inside the per-file base spacing, so the
/// second mapping never overlaps a sibling file's ranges.
const DOUBLE_MAP_STRIDE: u64 = 0x10_0000;

/// The same substituted map I/O as the existing H0 tests, with endpoint
/// offsets and held attachment files taken from the real attested subset.
struct HeldIo {
    script: ScriptIo,
    endpoints: Vec<(u32, String, Endpoint)>,
    watched: Vec<RetainedInventoryTarget>,
    targets: HashMap<u32, (Arc<PidPin>, ImageIdentity)>,
    /// Scripted native input only, installed before H0 observes a scan.
    /// Each file can move independently while sibling proofs stay current.
    /// (load base, local epoch, global epoch): the global component feeds
    /// both the scan epochs and the call stamps, so the harness can model
    /// global-only churn (the live shape) apart from local moves.
    scan_inputs: HashMap<u32, (u64, u32, u32)>,
    absent_files: BTreeSet<u32>,
    /// Files scripted as double-mapped: their scan proof carries the
    /// same file bytes at a second load base, so the observation
    /// mints one partition per mapping. Empty by default, so existing
    /// tests keep single-partition observations.
    double_mapped: BTreeSet<u32>,
    /// Scripted `INSTANCE_COUNT.storage_null` for the Q1(b) gate test.
    storage_null: u64,
    /// The outcome of every fake scan-leaf call, in issue order (`Ok`
    /// for a sealed proof, `Err` for the refusal): the seam's scan
    /// ledger for the changed-file tests. Only appended, never consulted.
    scan_results: Vec<Result<(), ImageQueryRefusal>>,
    /// Scripted wall time consumed by each queued or joined-refresh scan
    /// (`scan` only): production scans take real time, so a scan-job
    /// deadline can pass mid-scan. Zero by default, so existing tests
    /// see a constant clock within a tick.
    scan_cost: Duration,
    /// Scripted wall time consumed by each bind-refresh scan
    /// (`scan_selected`): a refresh scan can overrun its slice exactly
    /// as a queued scan can. Zero by default, so existing tests see a
    /// constant clock across the refresh rotation.
    /// Models a wider window than production, which re-checks the budget after reading ranges.
    refresh_cost: Duration,
    /// What a scan reads as the program of the process, where a test does
    /// not want the real one.
    program_read: Option<Option<crate::discovery::caller_registry::ExeIdentity>>,
}

impl HeldIo {
    fn new(domain: NativeDomainId, subset: &AttestedSubset) -> Self {
        let providers: Vec<_> = subset.required().keys().copied().collect();
        let watched = providers
            .iter()
            .map(|object| subset.pins().retain_inventory_target(*object).unwrap())
            .collect();
        let endpoints = subset
            .plan()
            .slots
            .iter()
            .map(|slot| {
                let file_slot = providers.iter().position(|id| *id == slot.object).unwrap() as u32;
                (
                    slot.index,
                    slot.names[0].clone(),
                    Endpoint {
                        object: slot.object,
                        file_slot,
                        offset: slot.file_offset,
                    },
                )
            })
            .collect();
        Self {
            script: ScriptIo::new(domain),
            endpoints,
            watched,
            targets: HashMap::new(),
            scan_inputs: HashMap::new(),
            absent_files: BTreeSet::new(),
            double_mapped: BTreeSet::new(),
            storage_null: 0,
            scan_results: Vec::new(),
            scan_cost: Duration::ZERO,
            refresh_cost: Duration::ZERO,
            program_read: None,
        }
    }

    fn scan_input(&self, file: u32) -> (u64, u32, u32) {
        self.scan_inputs.get(&file).copied().unwrap_or((
            0x1000_0000 + u64::from(file) * 0x100_0000,
            self.script.local,
            0,
        ))
    }

    fn slot(&self, file: u32, name: &str) -> u32 {
        self.endpoints
            .iter()
            .find(|(_, candidate, endpoint)| candidate == name && endpoint.file_slot == file)
            .unwrap()
            .0
    }

    fn enqueue(&mut self, pid: u32, file: u32, name: &str, mechanism: u64, rv: u64) {
        let image = self.targets[&pid].1;
        let slot = self.slot(file, name);
        let endpoint = self.endpoint(slot).unwrap();
        let fault = u32::try_from(self.script.last_health.fault).unwrap();
        let (base, local, global) = self.scan_input(file);
        self.script.call(image.task_cookie, fault);
        let ts_ns = 10 + self.script.records.len() as u64;
        let record = self.script.records.back_mut().unwrap();
        record.base.event.image = image;
        record.base.event.pid_tgid = u64::from(pid) << 32;
        record.base.event.slot = slot;
        record.base.event.session = 7;
        record.base.event.mechanism = mechanism;
        record.base.event.rv = rv;
        record.base.event.capture = capture::OUTPUT_NON_NULL
            | if name == "C_SignInit" {
                capture::MECHANISM_VALUE
            } else {
                capture::MECHANISM_NONE
            };
        record.base.event.ts_ns = ts_ns;
        record.base.continuity.entry_stamp.file_slot_plus1 = (file + 1) as u16;
        record.base.continuity.return_stamp.file_slot_plus1 = (file + 1) as u16;
        record.base.continuity.entry_stamp.epoch = local;
        record.base.continuity.return_stamp.epoch = local;
        record.base.continuity.entry_stamp.global = global;
        record.base.continuity.return_stamp.global = global;
        record.base.continuity.entry_ip = base + endpoint.offset;
    }

    /// Stale-era stain for the sem1 disclosure pin: every queued record
    /// moves to a fault era the router has not observed, so each routes
    /// Unknown and sheds at finalization. The private-field spelling
    /// lives here in the allowlisted fixture; the sem1 child calls this
    /// helper and consumes no private record fields itself.
    fn stain_queued_stale_era(&mut self) {
        for record in self.script.records.iter_mut() {
            record.base.continuity.entry_stamp.fault = 1;
            record.base.continuity.return_stamp.fault = 1;
        }
    }

    /// Straddling return-epoch stain for tests outside this allowlisted
    /// fixture: advances the queued tail record's return epoch so it sheds
    /// at route time while consuming no private record fields outside.
    fn advance_queued_tail_return_epoch(&mut self) {
        let record = self.script.records.back_mut().unwrap();
        record.base.continuity.return_stamp.epoch += 1;
    }

    fn scan_proof(
        &mut self,
        image: ImageIdentity,
        endpoint: Endpoint,
        fence: u64,
    ) -> Result<ImageScanProof, ImageQueryRefusal> {
        let result = self.scan_proof_inner(image, endpoint, fence);
        self.scan_results
            .push(result.as_ref().map(|_| ()).map_err(|refusal| *refusal));
        result
    }

    fn scan_proof_inner(
        &mut self,
        image: ImageIdentity,
        endpoint: Endpoint,
        fence: u64,
    ) -> Result<ImageScanProof, ImageQueryRefusal> {
        if self.absent_files.contains(&endpoint.file_slot) {
            return Err(ImageQueryRefusal::Empty);
        }
        // The health read that closes a scan finds the skip: the scan read
        // its epochs before the raise and is refused.
        self.script.hooks.unseen += std::mem::take(&mut self.script.hooks.in_next_scan);
        if self.script.read_hook_misses() {
            return Err(ImageQueryRefusal::Unstable);
        }
        // The production `LiveImageScan::audit` guard, mirrored at the
        // fake leaf: a watched file that reports changed refuses every
        // scan with Custody, on both the tick and the refresh paths.
        // An unreadable pin refuses too, exactly as there.
        if self.watched[endpoint.file_slot as usize].check_unchanged() != Ok(true) {
            return Err(ImageQueryRefusal::Custody);
        }
        let page = endpoint.offset & !0xfff;
        let (base, local, global) = self.scan_input(endpoint.file_slot);
        let mut ranges = vec![
            MapRange::new(base, base + page, 0, false),
            MapRange::new(base + page, base + page + 0x1000, page, true),
        ];
        if self.double_mapped.contains(&endpoint.file_slot) {
            let second = base + DOUBLE_MAP_STRIDE;
            ranges.push(MapRange::new(second, second + page, 0, false));
            ranges.push(MapRange::new(
                second + page,
                second + page + 0x1000,
                page,
                true,
            ));
        }
        let process = self
            .targets
            .iter()
            .find(|(_, (_, current))| current.task_cookie == image.task_cookie);
        let program = self.program_read.clone().unwrap_or_else(|| {
            let (pid, _) = process?;
            crate::discovery::caller_registry::read_exe_image(*pid)
        });
        acquire_test_scan(
            self.script.domain,
            image,
            endpoint.file_slot,
            CompleteEpochs {
                local: u64::from(local),
                global: u64::from(global),
                fault: self.script.last_health.fault,
                sticky: self.script.last_health.sticky,
                record_flags: 0,
            },
            ranges,
            fence,
        )
        .map(|proof| proof.with_program(program))
    }
}

impl CaptureIo for HeldIo {
    fn domain(&self) -> Option<NativeDomainId> {
        self.script.domain()
    }
    fn now(&self) -> Instant {
        self.script.now()
    }
    fn collect(&mut self, limit: usize) -> Collection {
        self.script.collect(limit)
    }
    fn health(&mut self) -> Result<Health, HealthReadError> {
        self.script.health()
    }
    fn hook_miss_totals(&mut self) -> (u64, u64) {
        self.script.hook_miss_totals()
    }
    fn events_skipped_from(&self) -> Option<usize> {
        self.script.events_skipped_from()
    }
    fn events_skip_passed(&mut self) {
        self.script.events_skip_passed();
    }
    fn raise_fault(&mut self) -> Result<u64, ()> {
        self.script.raise_fault()
    }
    fn retained_attachment(
        &self,
        slot: u32,
    ) -> Result<RetainedInventoryTarget, CurrentReceiptRefusal> {
        let endpoint = self
            .endpoint(slot)
            .ok_or(CurrentReceiptRefusal::Attachment)?;
        Ok(self.watched[endpoint.file_slot as usize].share())
    }
    fn receipt_state(
        &mut self,
        pin: &Arc<PidPin>,
        _: ImageIdentity,
        endpoint: Endpoint,
        _: u32,
        deadline: Instant,
    ) -> Result<ReceiptState, CurrentReceiptRefusal> {
        if self.script.late_receipt_reads > 0 {
            self.script.late_receipt_reads -= 1;
            self.script.now = self.script.now.max(deadline);
            return Err(CurrentReceiptRefusal::Deadline);
        }
        if let Some(refusal) = self.script.receipt_refusal {
            return Err(refusal);
        }
        // A process that ended has nothing to read.
        let Some((_, image)) = self.targets.get(&pin.pid()) else {
            return Err(CurrentReceiptRefusal::Custody);
        };
        let (_, local, global) = self.scan_input(endpoint.file_slot);
        Ok(ReceiptState {
            image: *image,
            epochs: CompleteEpochs {
                local: u64::from(local),
                global: u64::from(global),
                fault: self.script.last_health.fault,
                sticky: self.script.last_health.sticky,
                record_flags: 0,
            },
            watched: self.watched[endpoint.file_slot as usize].share(),
        })
    }
    fn endpoint(&self, slot: u32) -> Option<Endpoint> {
        self.endpoints
            .iter()
            .find(|(index, _, _)| *index == slot)
            .map(|(_, _, endpoint)| *endpoint)
    }
    fn target(&self, pid: u32) -> Option<Arc<PidPin>> {
        self.targets.get(&pid).map(|(pin, _)| pin.clone())
    }
    fn scan(
        &mut self,
        job: &ScanJob,
        _: Instant,
        fence: u64,
        _: &dyn Fn() -> u64,
    ) -> Result<ImageScanProof, ImageQueryRefusal> {
        // Substitute only the native scan leaf, as ScriptIo does. The
        // router, original pending job and collected H0 origin remain real.
        // The scripted scan cost elapses first: a scripted deadline can
        // pass mid-scan exactly as a real scan overruns it.
        self.script.now += self.scan_cost;
        if self.script.fail_cookie == Some(job.image.task_cookie)
            || self.script.fail_file == Some(job.endpoint.file_slot)
        {
            return Err(ImageQueryRefusal::Unstable);
        }
        // The kernel names the program that runs now.
        let changed = self.script.hooks.program_changed;
        let running = self.targets.values().map(|(_, image)| *image);
        let running = running
            .filter(|image| changed && image.task_cookie == job.image.task_cookie);
        let image = running.last().unwrap_or(job.image);
        self.scan_proof(image, job.endpoint, fence)
    }
    fn scan_selected(
        &mut self,
        pin: &Arc<PidPin>,
        endpoint: Endpoint,
        _: Instant,
        fence: u64,
        _: &dyn Fn() -> u64,
    ) -> Result<ImageScanProof, ImageQueryRefusal> {
        // The scripted refresh cost elapses first, mirroring `scan`: a
        // scripted slice can pass mid-scan exactly as a real refresh
        // scan overruns it.
        self.script.now += self.refresh_cost;
        // A selected refresh and a queued scan read the same failing native
        // file. Neither may publish a proof while that leaf is unavailable.
        if self.script.fail_file == Some(endpoint.file_slot) {
            return Err(ImageQueryRefusal::Unstable);
        }
        let Some((_, image)) = self.targets.get(&pin.pid()) else {
            return Err(ImageQueryRefusal::Custody);
        };
        self.scan_proof(*image, endpoint, fence)
    }
    fn storage_null(&mut self) -> Option<u64> {
        NativeSpy::bump(&self.script.spy.storage, 1);
        Some(self.storage_null)
    }
}

#[derive(Clone, Copy, Debug)]
enum ValidationFailure {
    Fault,
    Sticky,
    NativeRead,
}

struct HeldH0 {
    capture: SemanticCapture,
    io: HeldIo,
    collected: Option<crate::semantics_objects::journal::joint_driver::RawJointQuantum>,
    stash: RefreshReceiptStash,
    collected_producers: Option<crate::attach::SessionDrainProducers>,
    validations: usize,
    inject: Option<(usize, ValidationFailure)>,
    validation_negatives: Vec<(&'static str, Option<u64>)>,
    last_terminal_tasks: Vec<(u64, u64)>,
    last_calls: Vec<(ImageIdentity, u64)>,
    last_refresh_observation: Option<ObserveOutcome>,
    last_refresh_birth: Option<crate::semantics_objects::journal::joint_driver::RawQuantumIdentity>,
}

#[derive(Clone)]
struct SharedH0(Rc<RefCell<HeldH0>>);
