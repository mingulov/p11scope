
impl ScopedNativeScene {
    /// One membership pass like `commit_membership_pass_for`, returning
    /// the batch receipt and the observed pre/post-sample provider
    /// metadata reads. The metadata observer wraps the whole commit;
    /// the provider-read hook still drives `action` and proves the
    /// real retained-provider metadata read ran.
    fn commit_observed_pass(
        &mut self,
        caller: Option<CallerId>,
        pid: u32,
        action: PassAction,
    ) -> (CgroupCompletion, BatchReceipt, MetadataReads) {
        use crate::discovery::identity::provider_metadata_read_test;
        use crate::discovery::inventory_attach_set::provider_read_test;

        let collection = self
            .coordinator
            .cgroup_collector(
                std::mem::take(&mut self.state),
                CgroupWalkLimits::default(),
                CollectionControl::new(None),
                None,
                scopekit_cgroup::walk::CollectionProgress::new(),
            )
            .unwrap()();
        let preparation = collection.preparation(pid).unwrap();
        assert!(preparation.check());
        if let Some(caller) = caller {
            assert_eq!(
                preparation.generation().start_time,
                self.coordinator
                    .adapter()
                    .record(caller)
                    .unwrap()
                    .start_time
            );
        }
        self.coordinator
            .apply_cgroup_collection(collection, crate::discovery::caller_registry::now_ns())
            .unwrap();
        if let Some(caller) = caller {
            assert_eq!(
                self.coordinator.owner_of(caller),
                None,
                "preparation alone cannot activate a native owner"
            );
        }
        let reads = Rc::new(Cell::new(0));
        let returned_reads = Rc::clone(&reads);
        let pre_sample = Rc::new(Cell::new(0u64));
        let pre_counted = Rc::clone(&pre_sample);
        let post_sample = Rc::new(Cell::new(0u64));
        let post_counted = Rc::clone(&post_sample);
        let membership = self.dir.path().join("cgroup.procs");
        let hook_pid = self.child.as_ref().map(|child| child.id());
        let receipt = provider_metadata_read_test::observe(
            move |post| {
                if post {
                    post_counted.set(post_counted.get() + 1);
                } else {
                    pre_counted.set(pre_counted.get() + 1);
                }
            },
            || {
                provider_read_test::observe(
                    move || {
                        returned_reads.set(returned_reads.get() + 1);
                        match action {
                            PassAction::Stable => {}
                            PassAction::MigrateOut => {
                                std::fs::write(&membership, b"").unwrap();
                            }
                            PassAction::RetainOnly(pid) => {
                                std::fs::write(&membership, format!("{pid}\n")).unwrap();
                            }
                            PassAction::Damaged(pid) => {
                                damage_list(&membership, pid);
                            }
                            PassAction::KillChild => {
                                if let Some(pid) = hook_pid {
                                    // SAFETY: pid named the scene's owned child;
                                    // ESRCH/ECHILD mean it is already gone.
                                    unsafe {
                                        libc::kill(pid as libc::pid_t, libc::SIGKILL);
                                        let deadline = std::time::Instant::now()
                                            + std::time::Duration::from_secs(5);
                                        loop {
                                            let mut status = 0;
                                            let waited = libc::waitpid(
                                                pid as libc::pid_t,
                                                &mut status,
                                                libc::WNOHANG,
                                            );
                                            if waited == pid as libc::pid_t || waited < 0 {
                                                break;
                                            }
                                            assert!(
                                                std::time::Instant::now() < deadline,
                                                "killed fixture child did not reap"
                                            );
                                            std::thread::sleep(std::time::Duration::from_millis(1));
                                        }
                                    }
                                }
                            }
                        }
                    },
                    || self.commit_scene_batch(),
                )
            },
        );
        assert!(
            reads.get() > 0,
            "the real retained-provider metadata read ran"
        );
        let completion = self.coordinator.take_cgroup_completion().unwrap();
        let CgroupCompletion {
            state,
            outcome,
            events,
            admitted,
            scan_callers,
            progress,
            resume,
        } = completion;
        self.state = state;
        let completion = CgroupCompletion {
            state: CgroupWalkState::default(),
            outcome,
            events,
            admitted,
            scan_callers,
            progress,
            resume,
        };
        (
            completion,
            receipt,
            MetadataReads {
                pre_sample: pre_sample.get(),
                post_sample: post_sample.get(),
            },
        )
    }

    /// Commit the staged batch through the scene's one commit entry:
    /// the membership helpers and the refresh/suspend twins all commit
    /// here, so the acquisition handle delivery has a single seam.
    fn commit_scene_batch(&mut self) -> BatchReceipt {
        let mut acquisition = self.acquisition.clone();
        let handle = acquisition
            .as_mut()
            .map(|shared| shared as &mut dyn ImageAcquisition);
        self.coordinator
            .commit_batch_with_acquisition(false, None, handle)
            .unwrap()
    }

    /// One membership pass whose scoped commit runs `at_gate` at
    /// each commit decision point (see `scoped_commit_gate_test`):
    /// an external event — member death, operator stop — lands at
    /// one exact phase between the coordinator's own checks. The
    /// caller supplies the collection control so a gate closure
    /// can latch cancellation through a retained clone. Mirrors
    /// `commit_membership_pass_for` without its caller cross-checks.
    fn commit_gated_pass(
        &mut self,
        pid: u32,
        control: CollectionControl,
        at_gate: impl FnMut(super::scoped_commit_gate_test::Phase) + 'static,
    ) -> CgroupCompletion {
        let collection = self
            .coordinator
            .cgroup_collector(
                std::mem::take(&mut self.state),
                CgroupWalkLimits::default(),
                control,
                None,
                scopekit_cgroup::walk::CollectionProgress::new(),
            )
            .unwrap()();
        let preparation = collection.preparation(pid).unwrap();
        assert!(preparation.check());
        self.coordinator
            .apply_cgroup_collection(collection, crate::discovery::caller_registry::now_ns())
            .unwrap();
        super::scoped_commit_gate_test::observe(at_gate, || self.commit_scene_batch());
        let completion = self.coordinator.take_cgroup_completion().unwrap();
        let CgroupCompletion {
            state,
            outcome,
            events,
            admitted,
            scan_callers,
            progress,
            resume,
        } = completion;
        self.state = state;
        CgroupCompletion {
            state: CgroupWalkState::default(),
            outcome,
            events,
            admitted,
            scan_callers,
            progress,
            resume,
        }
    }

    /// One pass over the membership file exactly as the twin last
    /// rewrote it, with no member preparation to assert: collect,
    /// apply, commit, and carry the walk state forward. Suspend twins
    /// use this after rewriting a member out (or emptying the file);
    /// the completion proves whether the rewritten membership still
    /// forms a complete transaction.
    fn commit_rewritten_membership_pass(&mut self) -> CgroupCompletion {
        let collection = self
            .coordinator
            .cgroup_collector(
                std::mem::take(&mut self.state),
                CgroupWalkLimits::default(),
                CollectionControl::new(None),
                None,
                scopekit_cgroup::walk::CollectionProgress::new(),
            )
            .unwrap()();
        self.coordinator
            .apply_cgroup_collection(collection, crate::discovery::caller_registry::now_ns())
            .unwrap();
        self.commit_scene_batch();
        let completion = self.coordinator.take_cgroup_completion().unwrap();
        let CgroupCompletion {
            state,
            outcome,
            events,
            admitted,
            scan_callers,
            progress,
            resume,
        } = completion;
        self.state = state;
        CgroupCompletion {
            state: CgroupWalkState::default(),
            outcome,
            events,
            admitted,
            scan_callers,
            progress,
            resume,
        }
    }

    /// Admit an already spawned second member mapping the scene's
    /// shared provider, and settle its native witness under `ticket`
    /// with `count` physical uses. Returns the member's caller, pid,
    /// and the shared witness target its rows name.
    fn admit_and_settle_second_member(
        &mut self,
        child: OwnedStoppedChild,
        ticket: u64,
        count: u64,
    ) -> (CallerId, u32, (AttachObjectId, EndpointId)) {
        let second_pid = child.id();
        self.extra_children.push(child);
        let first_pid = self.child_id();
        assert_ne!(first_pid, second_pid);
        self.rewrite_membership(&[first_pid, second_pid]);
        let (completion, _, _) = self.commit_observed_pass(None, second_pid, PassAction::Stable);
        assert_eq!(completion.outcome, ScopedCollectionOutcome::Complete);
        assert_eq!(completion.admitted, 1, "the second member is admitted");
        assert_eq!(completion.scan_callers, 2);
        let second_caller = self
            .coordinator
            .adapter()
            .live_id(second_pid)
            .expect("the second member is admitted");
        assert_ne!(second_caller, self.caller);
        assert_eq!(
            self.coordinator
                .adapter()
                .record(second_caller)
                .unwrap()
                .authority,
            ImageAuthority::ScanPinned,
            "the second member starts scan-pinned"
        );
        assert_eq!(self.coordinator.owner_of(second_caller), None);
        self.settle_second_member(second_caller, second_pid, ticket, count)
    }

    /// Admit an already spawned second member sharing the scene's
    /// provider, without settling its native witness: it stays
    /// scan-pinned with no settled expected image.
    fn admit_second_member_unsettled(&mut self, child: OwnedStoppedChild) -> (CallerId, u32) {
        let second_pid = child.id();
        self.extra_children.push(child);
        let first_pid = self.child_id();
        assert_ne!(first_pid, second_pid);
        self.rewrite_membership(&[first_pid, second_pid]);
        let (completion, _, _) = self.commit_observed_pass(None, second_pid, PassAction::Stable);
        assert_eq!(completion.outcome, ScopedCollectionOutcome::Complete);
        assert_eq!(completion.admitted, 1, "the second member is admitted");
        let second_caller = self
            .coordinator
            .adapter()
            .live_id(second_pid)
            .expect("the second member is admitted");
        assert_ne!(second_caller, self.caller);
        (second_caller, second_pid)
    }

    /// Settle an admitted second member's native witness under `ticket`
    /// with `count` physical uses on the shared provider.
    fn settle_second_member(
        &mut self,
        second_caller: CallerId,
        second_pid: u32,
        ticket: u64,
        count: u64,
    ) -> (CallerId, u32, (AttachObjectId, EndpointId)) {
        let second_pin = self
            .coordinator
            .adapter()
            .shared_semantic_custody(second_caller)
            .expect("retain the second member's original allocation without reopening its PID");
        self.identity.extra_pins.push((second_pin, ticket));
        let delta = self.coordinator.take_target_delta();
        assert!(
            delta.is_empty(),
            "the shared provider adds no new attach targets: {} endpoints",
            delta.endpoints.len()
        );
        let (object, endpoint) = self.witness_target;
        let first_ns = crate::discovery::caller_registry::now_ns();
        let mut row = WitnessRow::scripted(
            self.domain,
            ticket,
            1,
            object,
            endpoint,
            second_pid,
            first_ns,
        );
        row.entry_count = count;
        let queries_before = self.identity.queries;
        let mut decided = 0;
        for batch in [
            native_read(self.domain, vec![row], Vec::new()),
            NativeBatch::Lifecycle(DiscoveryBatch::scripted(
                self.domain,
                Vec::new(),
                crate::discovery::caller_registry::now_ns(),
            )),
            native_read(
                self.domain,
                Vec::new(),
                vec![CallerCountUpdate {
                    image: p11scope_ebpf_common::ImageIdentity {
                        task_cookie: ticket,
                        exec_id: 1,
                    },
                    object,
                    count,
                }],
            ),
        ] {
            let receipt = self.coordinator.stage_native(
                batch,
                &mut self.identity,
                crate::discovery::caller_registry::now_ns(),
            );
            assert!(receipt.events.is_empty(), "{:?}", receipt.events);
            decided += receipt.decided;
        }
        assert_eq!(decided, 1, "the real binder decided the second witness");
        assert!(self.identity.queries > queries_before);
        self.coordinator.commit_batch(false).unwrap();
        assert!(
            self.coordinator
                .binder
                .holds_image(self.domain, second_caller),
            "the second member's image settles for activation"
        );
        let edges: Vec<_> = self
            .coordinator
            .registry()
            .edges_of(second_caller)
            .collect();
        assert_eq!(edges.len(), 1, "one shared mapped provider feeds the twin");
        assert_eq!(
            edges[0].module, self.module,
            "both members share one module"
        );
        assert_eq!(edges[0].entry_count, count);
        assert_eq!(edges[0].mapping, MappingState::Mapped);
        (second_caller, second_pid, self.witness_target)
    }

    /// Admit an already spawned second member mapping a DIFFERENT
    /// provider file (`provider`, already registered as a module hint),
    /// and settle its native witness under `ticket` with `count`
    /// physical uses naming the new attach target. Returns the
    /// member's caller, pid, and its own witness target. The distinct
    /// provider adds new attach targets and resolves to a distinct
    /// module; the shared-provider twin keeps the helper above.
    fn admit_and_settle_distinct_member(
        &mut self,
        child: OwnedStoppedChild,
        provider: &std::path::Path,
        ticket: u64,
        count: u64,
    ) -> (CallerId, u32, (AttachObjectId, EndpointId)) {
        let second_pid = child.id();
        self.extra_children.push(child);
        let first_pid = self.child_id();
        assert_ne!(first_pid, second_pid);
        self.rewrite_membership(&[first_pid, second_pid]);
        let (completion, _, _) = self.commit_observed_pass(None, second_pid, PassAction::Stable);
        assert_eq!(completion.outcome, ScopedCollectionOutcome::Complete);
        assert_eq!(completion.admitted, 1, "the second member is admitted");
        assert_eq!(completion.scan_callers, 2);
        let second_caller = self
            .coordinator
            .adapter()
            .live_id(second_pid)
            .expect("the second member is admitted");
        assert_ne!(second_caller, self.caller);
        assert_eq!(
            self.coordinator
                .adapter()
                .record(second_caller)
                .unwrap()
                .authority,
            ImageAuthority::ScanPinned,
            "the second member starts scan-pinned"
        );
        assert_eq!(self.coordinator.owner_of(second_caller), None);
        let second_pin = self
            .coordinator
            .adapter()
            .shared_semantic_custody(second_caller)
            .expect("retain the second member's original allocation without reopening its PID");
        self.identity.extra_pins.push((second_pin, ticket));
        let delta = self.coordinator.take_target_delta();
        assert!(
            !delta.is_empty(),
            "the distinct provider adds new attach targets"
        );
        assert_eq!(
            delta.objects.len(),
            1,
            "exactly one new attach object for the distinct provider: {:?}",
            delta.objects
        );
        let (first_object, _) = self.witness_target;
        assert_ne!(
            delta.objects[0], first_object,
            "the distinct provider resolves to a distinct attach object"
        );
        assert!(
            !delta.endpoints.is_empty(),
            "the distinct provider adds new endpoints"
        );
        for endpoint in &delta.endpoints {
            assert_ne!(
                endpoint.object, first_object,
                "no new endpoint reuses the first provider's object"
            );
            let target = self
                .coordinator
                .attach_set
                .target(endpoint.object)
                .expect("a new endpoint names a retained target");
            assert_eq!(
                Path::new(target.path()),
                provider,
                "the new endpoints attach the distinct provider"
            );
        }
        let target = (delta.endpoints[0].object, delta.endpoints[0].id);
        let first_ns = crate::discovery::caller_registry::now_ns();
        let mut row = WitnessRow::scripted(
            self.domain,
            ticket,
            1,
            target.0,
            target.1,
            second_pid,
            first_ns,
        );
        row.entry_count = count;
        let queries_before = self.identity.queries;
        let mut decided = 0;
        for batch in [
            native_read(self.domain, vec![row], Vec::new()),
            NativeBatch::Lifecycle(DiscoveryBatch::scripted(
                self.domain,
                Vec::new(),
                crate::discovery::caller_registry::now_ns(),
            )),
            native_read(
                self.domain,
                Vec::new(),
                vec![CallerCountUpdate {
                    image: p11scope_ebpf_common::ImageIdentity {
                        task_cookie: ticket,
                        exec_id: 1,
                    },
                    object: target.0,
                    count,
                }],
            ),
        ] {
            let receipt = self.coordinator.stage_native(
                batch,
                &mut self.identity,
                crate::discovery::caller_registry::now_ns(),
            );
            assert!(receipt.events.is_empty(), "{:?}", receipt.events);
            decided += receipt.decided;
        }
        assert_eq!(decided, 1, "the real binder decided the second witness");
        assert!(self.identity.queries > queries_before);
        self.coordinator.commit_batch(false).unwrap();
        assert!(
            self.coordinator
                .binder
                .holds_image(self.domain, second_caller),
            "the second member's image settles for activation"
        );
        let edges: Vec<_> = self
            .coordinator
            .registry()
            .edges_of(second_caller)
            .collect();
        assert_eq!(
            edges.len(),
            1,
            "one distinct mapped provider feeds the twin"
        );
        assert_ne!(
            edges[0].module, self.module,
            "distinct providers resolve to distinct modules"
        );
        assert_eq!(edges[0].entry_count, count);
        assert_eq!(edges[0].mapping, MappingState::Mapped);
        (second_caller, second_pid, target)
    }

    /// Committed engine module facts as (view, path) pairs.
    fn engine_module_facts(&self) -> BTreeSet<(u32, String)> {
        self.coordinator
            .engine
            .publish.modules
            .iter()
            .map(|module| (module.scanned.view.get(), module.scanned.path.clone()))
            .collect()
    }

    /// Committed views naming `provider`: which owners' facts survived.
    fn engine_module_views_for(&self, provider: &Path) -> BTreeSet<u32> {
        self.coordinator
            .engine
            .publish.modules
            .iter()
            .filter(|module| Path::new(&module.scanned.path) == provider)
            .map(|module| module.scanned.view.get())
            .collect()
    }

    /// Attach-set endpoints currently retained for `provider`.
    fn provider_endpoint_count(&self, provider: &Path) -> usize {
        self.coordinator
            .attach_set
            .endpoints()
            .filter(|endpoint| {
                self.coordinator
                    .attach_set
                    .target(endpoint.object)
                    .is_some_and(|target| Path::new(target.path()) == provider)
            })
            .count()
    }

    /// Pin-claim object ids for `owner` mapped to their pinned paths:
    /// which physical providers the owner's committed facts retain.
    fn owner_claim_paths(&self, owner: ProcessViewId) -> BTreeSet<String> {
        let claims = self
            .coordinator
            .engine
            .publish.pinned
            .view_claims(owner)
            .unwrap_or_else(|| panic!("owner {} retains pin claims", owner.get()));
        let by_id: std::collections::BTreeMap<_, _> = self
            .coordinator
            .engine
            .publish.pinned
            .pinned()
            .map(|summary| (summary.id, summary.path.to_string()))
            .collect();
        claims
            .tables
            .iter()
            .chain(claims.targets.iter().map(|(id, _)| id))
            .chain(&claims.pins)
            .filter_map(|id| by_id.get(id).cloned())
            .collect()
    }
}

#[test]
fn cgroup_native_owner_activation_reads_no_provider_metadata_after_final_sample() {
    // R1 positive: a stable activation commits, and the permit-backed
    // commit performs no provider metadata reads after the final
    // sample. RED while activation revalidates pins post-sample.
    let mut scene = ScopedNativeScene::new();
    let acquired = scene.set_scripted_acquisition(&[
        (1, 41, 1),
        (2, 41, 1),
        (3, 41, 1),
        (4, 41, 1),
        (5, 41, 1),
    ]);
    let (completion, receipt, reads) =
        scene.commit_observed_pass(Some(scene.caller), scene.child_id(), PassAction::Stable);
    assert_eq!(completion.outcome, ScopedCollectionOutcome::Complete);
    scene.assert_conserved_physical_use();
    let owner = scene
        .coordinator
        .owner_of(scene.caller)
        .expect("a stable retained-root member activates");
    let epochs = scene
        .coordinator
        .engine
        .inventory_owner_epochs(owner)
        .unwrap();
    assert_eq!(
        epochs.image_state,
        super::super::inventory::ImageCheck::Exact
    );
    assert!(epochs.complete.is_some());
    assert_eq!(
        acquired.borrow().calls(),
        5,
        "all image acquisitions precede the final sample"
    );
    assert!(
        reads.pre_sample > 0,
        "pre-sample provider validation really ran: {reads:?}"
    );
    assert_eq!(
        reads.post_sample, 0,
        "the permit-backed commit performs no provider metadata reads: {reads:?}"
    );
    assert_eq!(
        receipt.engine_facts, receipt.engine_published,
        "activation revisions publish"
    );
}

#[test]
fn cgroup_native_owner_refused_pass_reads_no_provider_metadata_after_final_sample() {
    // R1 failure controls: migration and death refuse activation, and
    // neither refusal path reads provider metadata after the final
    // sample. Both legs pass pre-fix (no commit is reached); they pin
    // the refusal paths while the positive above proves the observer.
    let mut scene = ScopedNativeScene::new();
    let acquired = scene.set_scripted_acquisition(&[
        (1, 41, 1),
        (2, 41, 1),
        (3, 41, 1),
        (4, 41, 1),
        (5, 41, 1),
    ]);
    let (completion, _, reads) =
        scene.commit_observed_pass(Some(scene.caller), scene.child_id(), PassAction::MigrateOut);
    assert!(matches!(
        completion.outcome,
        ScopedCollectionOutcome::Incomplete(_)
    ));
    assert_eq!(scene.coordinator.owner_of(scene.caller), None);
    scene.assert_conserved_physical_use();
    assert!(
        scene.coordinator.registry().gaps().iter().any(|gap| {
            gap.subject == "program not confirmed by the kernel"
                && gap.reason.contains("final-sample permit")
        }),
        "a permitless member refuses by name"
    );
    let (owners, reservations, leases) = scene
        .coordinator
        .engine
        .inventory_staged_counts_for_test()
        .unwrap();
    assert_eq!((owners, reservations, leases), (0, 0, 0));
    assert_eq!(acquired.borrow().calls(), 5);
    assert!(
        reads.pre_sample > 0,
        "preparation ran its provider validation: {reads:?}"
    );
    assert_eq!(
        reads.post_sample, 0,
        "the migration refusal reads no provider metadata post-sample: {reads:?}"
    );

    let mut dying = ScopedNativeScene::new();
    let acquired = dying.set_scripted_acquisition(&[
        (1, 41, 1),
        (2, 41, 1),
        (3, 41, 1),
        (4, 41, 1),
        (5, 41, 1),
    ]);
    let caller = dying.caller;
    let pid = dying.child_id();
    let (_, _, reads) = dying.commit_observed_pass(Some(caller), pid, PassAction::KillChild);
    assert_eq!(dying.coordinator.owner_of(caller), None);
    assert!(
        dying.coordinator.registry().gaps().iter().any(|gap| {
            gap.subject == "program not confirmed by the kernel"
                && gap.reason.contains("final-sample permit")
        }),
        "a dead member refuses by name"
    );
    let (owners, reservations, leases) = dying
        .coordinator
        .engine
        .inventory_staged_counts_for_test()
        .unwrap();
    assert_eq!((owners, reservations, leases), (0, 0, 0));
    assert_eq!(acquired.borrow().calls(), 5);
    assert!(
        reads.pre_sample > 0,
        "preparation ran its provider validation: {reads:?}"
    );
    assert_eq!(
        reads.post_sample, 0,
        "the death refusal reads no provider metadata post-sample: {reads:?}"
    );
    drop(dying);
}
