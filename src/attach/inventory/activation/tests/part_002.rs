
fn budget(n: u32) -> InventoryBudget {
    InventoryBudget::new(u64::from(n), u64::from(n) * 8).unwrap()
}

struct Fixture {
    _directory: tempfile::TempDir,
    path: PathBuf,
    pins: PinnedObjects,
    object: PinnedObjectId,
    offset: u64,
}

impl Fixture {
    fn new() -> Self {
        let directory = tempfile::tempdir().unwrap();
        let path = directory.path().join("owned-provider.so");
        std::fs::copy("/bin/sh", &path).unwrap();
        let file = open_object(&path).unwrap();
        let mapping = mapping_file_key(&file).unwrap();
        let inspected = inspect_file(&file).unwrap();
        let &(offset, end) = inspected
            .executable_ranges
            .iter()
            .find(|&&(start, end)| end - start >= 1024)
            .expect("owned ELF has a bounded executable fixture range");
        assert!(end > offset + 576);
        let view = ProcessView::open(ProcessViewId::for_test(0), std::process::id()).unwrap();
        let module = ScannedModule {
            table_decode_attempted: false,
            key_is_identity: false,
            module_hint: None,
            mapped_identity: None,
            double_loaded: false,
            same_file_loads: 1,
            pre_copy_up: None,
            view: view.id(),
            mount_namespace: view.mount_namespace(),
            key: ObjectKey {
                device: Device {
                    major: mapping.device_major,
                    minor: mapping.device_minor,
                },
                inode: mapping.inode,
            },
            path: path.display().to_string(),
            tables_scan_finished: false,
            tables_decode_stopped: false,
            decoder_abi: None,
            exports: vec![],
            tables: vec![],
            interfaces: vec![],
        };
        let (pins, skipped) =
            pin_scanned_view_objects(&view, &[module], &mut CaptureWorkBudget::default()).unwrap();
        assert!(skipped.is_empty(), "{skipped:?}");
        let object = pins.pinned().next().unwrap().id;
        Self {
            _directory: directory,
            path,
            pins,
            object,
            offset,
        }
    }

    fn plan(&self, count: u32, capacity: u32) -> AttachPlan {
        let slots = (0..count)
            .map(|id| Slot {
                index: id,
                descriptor_index: 0,
                object: self.object,
                object_path: self.path.display().to_string(),
                file_offset: self.offset + u64::from(id),
                names: vec![format!("owned_{id}")],
                aliased: false,
                semantics: SlotSemantics::COUNT_ONLY,
                semantic_authorized: false,
                semantic_ambiguous: false,
                fork_safe: false,
                module_ids: vec![],
            })
            .collect();
        AttachPlan::from_slots_with_policy(slots, AdmissionPolicy::Inventory(budget(capacity)))
            .unwrap()
    }

    fn targets(&self, count: u32, capacity: u32) -> InventoryTargets {
        InventoryTargets::from_plan(&self.plan(count, capacity), &self.pins).unwrap()
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
enum Request {
    Lifecycle {
        program: String,
        tracepoint: String,
    },
    Entry {
        program: String,
        path: PathBuf,
        offset: u64,
        cookie: u64,
    },
    Return {
        program: String,
        path: PathBuf,
        offset: u64,
        cookie: u64,
    },
}

#[derive(Default)]
struct Observed {
    requests: Vec<Request>,
    detach_attempts: Vec<usize>,
    live: BTreeSet<usize>,
    dropped: Vec<usize>,
}

struct TestLink {
    ordinal: usize,
    state: Arc<Mutex<Observed>>,
}

impl Drop for TestLink {
    fn drop(&mut self) {
        let mut state = self.state.lock().unwrap();
        state.live.remove(&self.ordinal);
        state.dropped.push(self.ordinal);
    }
}

#[derive(Default, Clone)]
struct LinkIo {
    state: Arc<Mutex<Observed>>,
    fail_attach: Option<usize>,
    fail_detach: BTreeSet<usize>,
    fail_custody: Option<usize>,
    mutate_after_attach: Option<(usize, PathBuf)>,
}

impl InventoryLinkIo for LinkIo {
    type Link = TestLink;

    fn publish_endpoint(&mut self, _endpoint: u32, _object: PinnedObjectId) -> Result<()> {
        Ok(())
    }

    fn attach(&mut self, request: InventoryAttachRequest<'_>) -> anyhow::Result<Self::Link> {
        let request = match request {
            InventoryAttachRequest::Lifecycle {
                program,
                tracepoint,
            } => Request::Lifecycle {
                program: program.into(),
                tracepoint: tracepoint.into(),
            },
            InventoryAttachRequest::Entry {
                program,
                path,
                file_offset,
                cookie,
            } => Request::Entry {
                program: program.into(),
                path: path.into(),
                offset: file_offset,
                cookie,
            },
            InventoryAttachRequest::Return {
                program,
                path,
                file_offset,
                cookie,
            } => Request::Return {
                program: program.into(),
                path: path.into(),
                offset: file_offset,
                cookie,
            },
        };
        let ordinal = self.state.lock().unwrap().requests.len();
        self.state.lock().unwrap().requests.push(request);
        if self.fail_attach == Some(ordinal) {
            anyhow::bail!("original attach failure {ordinal}");
        }
        self.state.lock().unwrap().live.insert(ordinal);
        if let Some((when, path)) = &self.mutate_after_attach
            && *when == ordinal
        {
            std::fs::OpenOptions::new()
                .append(true)
                .open(path)?
                .write_all(&[0])?;
        }
        Ok(TestLink {
            ordinal,
            state: self.state.clone(),
        })
    }

    fn detach(&mut self, link: &mut Self::Link) -> anyhow::Result<()> {
        self.state
            .lock()
            .unwrap()
            .detach_attempts
            .push(link.ordinal);
        if self.fail_detach.contains(&link.ordinal) {
            anyhow::bail!("uncertain detach {}", link.ordinal);
        }
        self.state.lock().unwrap().live.remove(&link.ordinal);
        Ok(())
    }

    fn attachment_error(&self, link: &Self::Link) -> Option<String> {
        (self.fail_custody == Some(link.ordinal)).then(|| "post-acquisition custody failure".into())
    }
}

/// Replaces only the map-publication/link IO boundary. The real attach
/// transaction must order all bindings before even its lifecycle producers.
#[derive(Default)]
struct CallerLinkIo {
    inner: LinkIo,
    committed: Vec<(u32, PinnedObjectId)>,
    publication_failure: Option<u32>,
    published_at_first_attach: Option<usize>,
}

impl InventoryLinkIo for CallerLinkIo {
    type Link = TestLink;

    fn publish_endpoint(&mut self, endpoint: u32, object: PinnedObjectId) -> Result<()> {
        if self.publication_failure == Some(endpoint) {
            bail!("owned endpoint {endpoint} publication/readback failure");
        }
        self.committed.push((endpoint, object));
        Ok(())
    }

    fn attach(&mut self, request: InventoryAttachRequest<'_>) -> Result<Self::Link> {
        self.published_at_first_attach
            .get_or_insert(self.committed.len());
        self.inner.attach(request)
    }

    fn detach(&mut self, link: &mut Self::Link) -> Result<()> {
        self.inner.detach(link)
    }

    fn attachment_error(&self, link: &Self::Link) -> Option<String> {
        self.inner.attachment_error(link)
    }
}

#[test]
fn caller_activation_publishes_all_physical_bindings_before_first_lifecycle_producer() {
    let fixture = Fixture::new();
    assert_eq!(
        fixture.object,
        PinnedObjectId(0),
        "object zero is a valid physical owner"
    );
    let targets = fixture.targets(2, 3);
    let mut io = CallerLinkIo::default();
    let links = attach_inventory_with(&mut io, &targets).unwrap_or_else(|error| panic!("{error}"));
    assert_eq!(
        io.committed,
        [(0, PinnedObjectId(0)), (1, PinnedObjectId(0))],
        "caller endpoint bindings were not published"
    );
    assert_eq!(
        io.published_at_first_attach,
        Some(2),
        "a producer preceded endpoint publication"
    );
    assert_eq!(links.len(), 4);
    drop(links);
    assert!(io.inner.state.lock().unwrap().live.is_empty());
}

#[test]
fn caller_activation_publication_failure_keeps_prior_binding_and_attaches_nothing() {
    let fixture = Fixture::new();
    let targets = fixture.targets(2, 3);
    let mut io = CallerLinkIo {
        publication_failure: Some(1),
        ..Default::default()
    };
    let failure = attach_inventory_with(&mut io, &targets)
        .err()
        .expect("caller publication failure must prevent every producer");
    assert!(
        format!("{:#}", failure.error).contains("owned endpoint 1 publication/readback failure")
    );
    assert_eq!(io.committed, [(0, fixture.object)]);
    assert!(failure.links.is_empty());
    assert_eq!(io.published_at_first_attach, None);
    assert!(io.inner.state.lock().unwrap().requests.is_empty());
    assert_eq!(targets.allocated, [0, 1], "failed IDs stay allocated");
}

#[test]
fn caller_activation_later_attach_failure_keeps_bindings_and_existing_retirement_custody() {
    let fixture = Fixture::new();
    let targets = fixture.targets(2, 3);
    let mut io = CallerLinkIo {
        inner: LinkIo {
            fail_attach: Some(3),
            ..Default::default()
        },
        ..Default::default()
    };
    let failure = attach_inventory_with(&mut io, &targets)
        .err()
        .expect("injected entry attach failure");
    assert_eq!(io.committed, [(0, fixture.object), (1, fixture.object)]);
    assert_eq!(io.published_at_first_attach, Some(2));
    assert_eq!(targets.allocated, [0, 1]);
    assert_eq!(
        failure.links.len(),
        3,
        "all acquired handles stay owned by the failure"
    );
    let failure = finish_failed_transaction(&io.inner, failure);
    assert!(format!("{:#}", failure.error).contains("original attach failure 3"));
    assert_eq!(failure.cleanup.closed, 3);
    assert!(failure.links.is_empty());
    assert_eq!(
        io.committed,
        [(0, fixture.object), (1, fixture.object)],
        "retirement must not clear metadata"
    );
    assert!(io.inner.state.lock().unwrap().live.is_empty());
}

#[test]
fn caller_activation_leaves_inactive_id_allocated_without_publishing_or_reusing_it() {
    let fixture = Fixture::new();
    let mut plan = fixture.plan(3, 3);
    plan.deactivate(1);
    let targets = InventoryTargets::from_plan(&plan, &fixture.pins).unwrap();
    let mut io = CallerLinkIo::default();
    let links = attach_inventory_with(&mut io, &targets).unwrap_or_else(|error| panic!("{error}"));
    assert_eq!(targets.allocated, [0, 1, 2]);
    assert_eq!(io.committed, [(0, fixture.object), (2, fixture.object)]);
    assert_eq!(io.published_at_first_attach, Some(2));
    assert_eq!(links.len(), 4);
    drop(links);
    assert!(io.inner.state.lock().unwrap().live.is_empty());
}

#[test]
fn caller_activation_changed_pin_prevents_publication_and_attachment() {
    let fixture = Fixture::new();
    let targets = fixture.targets(2, 3);
    std::fs::OpenOptions::new()
        .append(true)
        .open(&fixture.path)
        .unwrap()
        .write_all(&[0])
        .unwrap();
    let mut io = CallerLinkIo::default();
    let failure = attach_inventory_with(&mut io, &targets)
        .err()
        .expect("changed pin was accepted");
    assert!(format!("{:#}", failure.error).contains("changed"));
    assert!(io.committed.is_empty());
    assert!(failure.links.is_empty());
    assert!(io.inner.state.lock().unwrap().requests.is_empty());
}

fn finish_failed_transaction(
    io: &LinkIo,
    mut failure: InventoryAttachFailure<TestLink>,
) -> InventoryAttachFailure<TestLink> {
    let links = std::mem::take(&mut failure.links)
        .into_iter()
        .map(|link| RetirementLink {
            target: link.target,
            handle: Some(link.handle),
            quarantine: None,
            _leases: Arc::default(),
        })
        .collect();
    let mut io = io.clone();
    let mut job = RetirementJob::start(
        RetirementWork::new(links, vec![]),
        serial_fixture_close(move |link| io.detach(link)),
    )
    .unwrap_or_else(|error| panic!("failed rollback worker: {}", error.error));
    let deadline = Instant::now() + Duration::from_secs(5);
    loop {
        if let Some(mut work) = job.poll(deadline).unwrap() {
            let (receipt, links) = work.take_result();
            failure.cleanup = receipt;
            failure.links = links
                .into_iter()
                .filter_map(|link| {
                    link.handle.map(|handle| InventoryLinked {
                        target: link.target,
                        handle,
                    })
                })
                .collect();
            return failure;
        }
        assert!(Instant::now() < deadline, "rollback worker deadline");
        std::thread::sleep(Duration::from_millis(1));
    }
}

#[test]
fn inventory_activation_preserves_exact_high_id_entry_cookies_and_two_lifecycle_roots() {
    let fixture = Fixture::new();
    let targets = fixture.targets(576, 576);
    validate_activation(
        &Scope::System,
        AttachBackend::Singles,
        budget(576),
        &targets,
    )
    .unwrap();
    let mut io = LinkIo::default();
    let links = attach_inventory_with(&mut io, &targets).unwrap_or_else(|error| panic!("{error}"));
    let state = io.state.lock().unwrap();
    assert_eq!(state.requests.len(), 578);
    assert_eq!(
        state.requests[0],
        Request::Lifecycle {
            program: "sched_process_exec".into(),
            tracepoint: "sched_process_exec".into(),
        }
    );
    assert_eq!(
        state.requests[1],
        Request::Lifecycle {
            program: "sched_process_exit".into(),
            tracepoint: "sched_process_exit".into(),
        }
    );
    let path = fixture.pins.attach_path_for(fixture.object).unwrap();
    for (id, request) in state.requests[2..].iter().enumerate() {
        assert_eq!(
            *request,
            Request::Entry {
                program: "p11_usage_entry_lp64".into(),
                path: path.clone(),
                offset: fixture.offset + id as u64,
                cookie: 0x5055_5347_0000_0000 | id as u64,
            }
        );
    }
    assert_eq!(state.live.len(), 578);
    drop(state);
    drop(links);
    assert!(io.state.lock().unwrap().live.is_empty());
}

#[test]
fn inventory_activation_refuses_pid_multi_and_different_budget_before_link_io() {
    let fixture = Fixture::new();
    let targets = fixture.targets(2, 576);
    for (scope, backend, configured, expected) in [
        (
            Scope::Pid(std::process::id()),
            AttachBackend::Singles,
            budget(576),
            "generation",
        ),
        (Scope::System, AttachBackend::Multi, budget(576), "Singles"),
        (Scope::System, AttachBackend::Singles, budget(577), "budget"),
    ] {
        let error = validate_activation(&scope, backend, configured, &targets).unwrap_err();
        assert!(format!("{error:#}").contains(expected), "{error:#}");
    }
}

#[test]
fn inventory_targets_reject_detailed_missing_pins_and_mutated_ids_or_descriptors() {
    let fixture = Fixture::new();
    let original = fixture.plan(2, 576);
    let detailed = AttachPlan::from_slots(original.slots.clone());
    assert!(InventoryTargets::from_plan(&detailed, &fixture.pins).is_err());
    assert!(InventoryTargets::from_plan(&original, &PinnedObjects::empty()).is_err());
    for field in 0..5 {
        let mut plan = original.clone();
        match field {
            0 => plan.slots[1].index = 576,
            1 => plan.slots[1].descriptor_index = 1,
            2 => plan.slots[1].file_offset = plan.slots[0].file_offset,
            3 => plan.slots[1].semantic_authorized = true,
            // Keep the public slots unique and in range while invalidating
            // the private exact-target index retained by AttachPlan.
            4 => plan.slots[1].file_offset += 17,
            _ => unreachable!(),
        }
        assert!(
            InventoryTargets::from_plan(&plan, &fixture.pins).is_err(),
            "field {field}"
        );
    }
}

#[test]
fn inventory_activation_rolls_back_each_failed_stage_and_preserves_original_error() {
    let fixture = Fixture::new();
    for failed in 0..5 {
        let targets = fixture.targets(3, 576);
        let mut io = LinkIo {
            fail_attach: Some(failed),
            ..Default::default()
        };
        let failure = match attach_inventory_with(&mut io, &targets) {
            Ok(_) => panic!("stage {failed} unexpectedly succeeded"),
            Err(failure) => finish_failed_transaction(&io, failure),
        };
        assert!(
            format!("{:#}", failure.error).contains(&format!("original attach failure {failed}"))
        );
        assert_eq!(io.state.lock().unwrap().requests.len(), failed + 1);
        assert!(io.state.lock().unwrap().live.is_empty());
        assert_eq!(failure.cleanup.closed, failed);
        assert!(failure.cleanup.failures.is_empty());
        assert!(failure.links.is_empty());
    }
}

#[test]
fn inventory_failed_rollback_retains_uncertain_handle_and_attempts_remaining_cleanup() {
    let fixture = Fixture::new();
    let targets = fixture.targets(3, 576);
    let mut io = LinkIo {
        fail_attach: Some(4),
        fail_detach: BTreeSet::from([2]),
        ..Default::default()
    };
    let failure = match attach_inventory_with(&mut io, &targets) {
        Ok(_) => panic!("failed activation unexpectedly succeeded"),
        Err(failure) => finish_failed_transaction(&io, failure),
    };
    assert!(format!("{:#}", failure.error).contains("original attach failure 4"));
    let attempts = io.state.lock().unwrap().detach_attempts.clone();
    assert_eq!(attempts.len(), 4);
    assert_eq!(
        attempts[..2].iter().copied().collect::<BTreeSet<_>>(),
        BTreeSet::from([2, 3])
    );
    assert_eq!(
        attempts[2..].iter().copied().collect::<BTreeSet<_>>(),
        BTreeSet::from([0, 1])
    );
    assert_eq!(io.state.lock().unwrap().live, BTreeSet::from([2]));
    assert_eq!(failure.cleanup.closed, 3);
    assert_eq!(failure.cleanup.failures.len(), 1);
    assert_eq!(failure.links.len(), 1);
    assert!(!io.state.lock().unwrap().dropped.contains(&2));
    drop(failure);
    assert!(io.state.lock().unwrap().live.is_empty());
}

#[test]
fn inventory_post_acquisition_failure_keeps_its_handle_and_original_error() {
    let fixture = Fixture::new();
    for ordinal in [0, 2] {
        let targets = fixture.targets(2, 576);
        let mut io = LinkIo {
            fail_custody: Some(ordinal),
            fail_detach: BTreeSet::from([ordinal]),
            ..Default::default()
        };
        let failure = match attach_inventory_with(&mut io, &targets) {
            Ok(_) => panic!("custody failure was reported as successful activation"),
            Err(failure) => finish_failed_transaction(&io, failure),
        };
        assert!(format!("{:#}", failure.error).contains("post-acquisition custody failure"));
        assert_eq!(failure.cleanup.attempted, ordinal + 1);
        assert_eq!(failure.cleanup.closed, ordinal);
        assert_eq!(failure.cleanup.failures.len(), 1);
        assert_eq!(failure.links.len(), 1);
        assert_eq!(io.state.lock().unwrap().live, BTreeSet::from([ordinal]));
        assert!(!io.state.lock().unwrap().dropped.contains(&ordinal));
    }
}

#[test]
fn inventory_private_target_abi_or_id_drift_is_refused_before_any_root_link() {
    let fixture = Fixture::new();
    for abi_drift in [false, true] {
        let mut targets = fixture.targets(1, 576);
        if abi_drift {
            targets.entries[0].abi = ElfAbi::Ilp32;
        } else {
            targets.entries[0].id = 576;
        }
        let mut io = LinkIo::default();
        let failure = match attach_inventory_with(&mut io, &targets) {
            Ok(_) => panic!("altered immutable target activated"),
            Err(failure) => finish_failed_transaction(&io, failure),
        };
        let expected = if abi_drift { "ABI" } else { "exceeds N" };
        assert!(format!("{:#}", failure.error).contains(expected));
        assert!(io.state.lock().unwrap().requests.is_empty());
        assert_eq!(failure.cleanup.attempted, 0);
    }
}

/// Keymeta Task 7 stop scrub (spec §17.4): the retirement poll
/// drives the INFO_START scrub as explicit bounded steps with
/// progress carried across polls — never an unbounded sweep in one
/// poll — and refuses to scrub while links are retained (probes
/// still mutating), transferring with teardown explicitly unproven
/// instead.
#[test]
fn stop_scrub_is_bounded_resumable_and_refuses_retained_links() {
    let source = crate::test_support::split_sources::read("src/attach/inventory/activation.rs");
    assert!(
        source.contains("scrub: InfoScrubPhase"),
        "RetiringInventory carries scrub progress across polls"
    );
    assert!(
        source.contains("scrub_info_start_step"),
        "the scrub runs as bounded steps"
    );
    let lines: Vec<&str> = source.lines().collect();
    let start = lines
        .iter()
        .position(|line| line.contains("pub(super) fn try_finish"))
        .expect("try_finish exists");
    let body = lines[start..(start + 80).min(lines.len())].join("\n");
    assert!(
        body.contains("failures.is_empty()"),
        "try_finish refuses to scrub while links are retained"
    );
}

#[test]
fn inventory_full_stop_closes_entries_before_lifecycle_and_retains_uncertainty() {
    let fixture = Fixture::new();
    let targets = fixture.targets(3, 576);
    let mut io = LinkIo::default();
    let mut links =
        attach_inventory_with(&mut io, &targets).unwrap_or_else(|error| panic!("{error}"));
    io.fail_detach.insert(3);
    let receipt = stop_inventory_links_with(&mut io, &mut links);
    assert_eq!(io.state.lock().unwrap().detach_attempts, [4, 3, 2, 1, 0]);
    assert_eq!(receipt.closed, 4);
    assert_eq!(receipt.failures.len(), 1);
    assert_eq!(links.len(), 1);
    assert!(!receipt.callback_quiescence_proven);
    assert_eq!(io.state.lock().unwrap().live, BTreeSet::from([3]));
}

#[test]
fn inventory_pin_drift_before_or_during_attach_refuses_success_and_cleans_links() {
    for during in [false, true] {
        let fixture = Fixture::new();
        let targets = fixture.targets(2, 576);
        let mut io = LinkIo::default();
        if during {
            io.mutate_after_attach = Some((2, fixture.path.clone()));
        } else {
            std::fs::OpenOptions::new()
                .append(true)
                .open(&fixture.path)
                .unwrap()
                .write_all(&[0])
                .unwrap();
        }
        let failure = match attach_inventory_with(&mut io, &targets) {
            Ok(_) => panic!("changed provider unexpectedly attached"),
            Err(failure) => finish_failed_transaction(&io, failure),
        };
        assert!(format!("{:#}", failure.error).contains("changed"));
        assert!(targets.provider_changed());
        assert!(io.state.lock().unwrap().live.is_empty());
        if during {
            assert!(format!("{:#}", failure.error).contains("while attaching"));
        }
        if !during {
            assert!(io.state.lock().unwrap().requests.is_empty());
        }
    }
}

/// A container can change its copy between the look at the file and the hook.
/// On an overlay the hook is on the changed file then.
#[test]
fn a_hook_set_while_its_file_changed_is_taken_back() {
    let change = |fixture: &Fixture| {
        let mut file = std::fs::OpenOptions::new()
            .append(true)
            .open(&fixture.path)
            .unwrap();
        file.write_all(&[0]).unwrap();
    };
    for changed in [false, true] {
        // A profile session.
        let fixture = Fixture::new();
        let hook = fixture.pins.hook_file(fixture.object).unwrap();
        let mut files = crate::attach::probes_multi::HookFiles::default();
        let path = files.add(hook.clone());
        let link = files.hook(&path, || {
            if changed {
                change(&fixture);
            }
            Ok(std::fs::File::open("/dev/null")?.into())
        });
        match link {
            Ok(_) => assert!(!changed),
            Err(error) => {
                assert!(changed);
                assert_eq!(error.to_string(), "the file changed while attaching");
            }
        }

        // An inventory group; the link that cannot be taken back is kept.
        let mut io = LinkIo {
            fail_detach: BTreeSet::from([1]),
            ..LinkIo::default()
        };
        let links = (0..2)
            .map(|_| {
                let request = InventoryAttachRequest::Lifecycle {
                    program: "p",
                    tracepoint: "t",
                };
                io.attach(request).unwrap()
            })
            .collect();
        let refused = Vec::new();
        let group = InventoryGroupAttach { links, refused }.unless_changed(&mut io, &hook, 3);
        let expected = if changed { (1, 3) } else { (2, 0) };
        assert_eq!((group.links.len(), group.refused.len()), expected);
    }
}

#[test]
fn inventory_targets_keep_exact_inode_after_original_pins_drop_and_path_replacement() {
    let mut fixture = Fixture::new();
    let targets = fixture.targets(1, 576);
    let retained_path = fixture.pins.attach_path_for(fixture.object).unwrap();
    let original = std::fs::metadata(&retained_path).unwrap();
    fixture.pins = PinnedObjects::empty();
    let moved = fixture.path.with_extension("retired");
    std::fs::rename(&fixture.path, &moved).unwrap();
    std::fs::copy("/bin/sh", &fixture.path).unwrap();
    let retained = std::fs::metadata(&retained_path).unwrap();
    assert_eq!(
        (retained.dev(), retained.ino()),
        (original.dev(), original.ino())
    );
    assert_ne!(
        std::fs::metadata(&fixture.path).unwrap().ino(),
        retained.ino()
    );
    // Rename may change ctime. Retention is independent of a later mutation refusal.
    assert_eq!(targets.pins.len(), 1);
    drop(targets);
    // Other parallel tests may immediately reuse the closed descriptor number.
    if let Ok(reused) = std::fs::metadata(retained_path) {
        assert_ne!(
            (reused.dev(), reused.ino()),
            (original.dev(), original.ino())
        );
    }
}

fn read_window(cells: usize) -> InventoryReadWindow {
    InventoryReadWindow::new(cells, Instant::now() + Duration::from_secs(5)).unwrap()
}

#[test]
fn inventory_usage_reads_only_allocated_cells_with_fair_cursor_and_monotonic_positives() {
    let mut history = InventoryUsageHistory::new(vec![0, 512, 575]);
    let values = BTreeMap::from([(0, 0), (512, 1), (575, 1)]);
    let mut reads = vec![];
    let first = history.read_with(read_window(2), |id| {
        reads.push(id);
        Ok(values[&id])
    });
    assert_eq!(reads, [0, 512]);
    assert_eq!(first.newly_positive, [512]);
    assert_eq!(first.cells_read, 2);
    assert_eq!(first.positive_count, 1);
    let second = history.read_with(read_window(2), |id| {
        reads.push(id);
        Ok(values[&id])
    });
    assert_eq!(reads, [0, 512, 575, 0]);
    assert_eq!(second.newly_positive, [575]);
    assert_eq!(second.positive_count, 2);
    let third = history.read_with(read_window(20), |_| Ok(0));
    assert_eq!(
        third.cells_read, 3,
        "one window cannot spin over the same allocated cell"
    );
    assert!(third.newly_positive.is_empty());
    assert_eq!(third.positive_count, 2);
    assert!(history.is_positive(512));
    assert!(history.is_positive(575));
    assert!(!history.is_positive(0));
}

#[test]
fn inventory_usage_deadline_and_integrity_failures_preserve_prior_positive_evidence() {
    let mut history = InventoryUsageHistory::new(vec![0, 575]);
    let first = history.read_with(read_window(2), |id| Ok(if id == 0 { 1 } else { 7 }));
    assert_eq!(first.newly_positive, [0]);
    assert_eq!(first.integrity_failures, [575]);
    assert!(!history.is_positive(575));
    let second = history.read_with(read_window(2), |id| {
        if id == 575 {
            anyhow::bail!("owned map read failure");
        }
        Ok(0)
    });
    assert_eq!(second.read_failures.len(), 1);
    assert_eq!(second.positive_count, 1);
    let expired = InventoryReadWindow::new(2, Instant::now() - Duration::from_secs(1)).unwrap();
    let third = history.read_with(expired, |_| panic!("expired window performed map IO"));
    assert_eq!(third.cells_read, 0);
    assert!(third.deadline_reached);
    assert_eq!(third.positive_count, 1);
    assert!(InventoryReadWindow::new(0, Instant::now()).is_err());
}

// This gate replaces only a blocking kernel close. Its release is caused by
// consuming a valid record through the real DiscoveryDrain decoder. In the RED
// baseline the production synchronous stop cannot service that reader, so the
// close reports its bounded rescue as an error instead of hanging the test.
struct HeldCloseIo {
    release: std::sync::mpsc::Receiver<()>,
    entered: std::sync::Arc<std::sync::atomic::AtomicBool>,
    serviced: std::sync::Arc<std::sync::atomic::AtomicBool>,
    attempts: std::sync::Arc<std::sync::Mutex<Vec<u32>>>,
}

impl InventoryLinkIo for HeldCloseIo {
    type Link = u32;

    fn publish_endpoint(&mut self, _endpoint: u32, _object: PinnedObjectId) -> Result<()> {
        bail!("retirement regression must not publish endpoints")
    }

    fn attach(&mut self, _request: InventoryAttachRequest<'_>) -> Result<Self::Link> {
        bail!("retirement regression must not attach")
    }

    fn detach(&mut self, link: &mut Self::Link) -> Result<()> {
        self.attempts.lock().unwrap().push(*link);
        if *link == 575 {
            self.entered
                .store(true, std::sync::atomic::Ordering::SeqCst);
            self.release
                .recv_timeout(Duration::from_secs(2))
                .context("close rescue: discovery was not serviced while cleanup blocked")?;
            ensure!(self.serviced.load(std::sync::atomic::Ordering::SeqCst));
        }
        Ok(())
    }
}

fn drive_candidate_retirement(
    mut io: HeldCloseIo,
    links: Vec<InventoryLinked<u32>>,
    mut service: impl FnMut(),
) -> InventoryCleanupReceipt {
    let work = RetirementWork::new(
        links
            .into_iter()
            .map(|link| RetirementLink {
                target: link.target,
                handle: Some(link.handle),
                quarantine: None,
                _leases: Arc::default(),
            })
            .collect(),
        vec![],
    );
    let mut job = RetirementJob::start(work, serial_fixture_close(move |link| io.detach(link)))
        .unwrap_or_else(|failure| panic!("worker start: {}", failure.error));
    let deadline = Instant::now() + Duration::from_secs(5);
    loop {
        service();
        if let Some(mut work) = job.poll(deadline).unwrap() {
            return work.take_result().0;
        }
        assert!(Instant::now() < deadline, "retirement controller deadline");
        std::thread::sleep(Duration::from_millis(1));
    }
}
