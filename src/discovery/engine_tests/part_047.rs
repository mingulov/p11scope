
#[test]
fn terminal_predispatch_counter_failure_uses_one_retry_before_cleanup() {
    let (registry, context) = prepared_loader_registry();
    let mut engine = Engine::empty();
    engine.loader_registry = registry;
    engine.loader_registry.mark_attached(context).unwrap();
    engine
        .begin_terminal_drain(context, Vec::new(), || Err::<(), _>(anyhow!("deferred")))
        .unwrap()
        .unwrap_err();
    let mut additions_allowed = true;
    let mut closure = PauseClosure::new(true);

    engine.retry_terminal_predispatch_failure(&mut additions_allowed, &mut closure);

    assert!(engine.terminal.terminal_journal.as_ref().unwrap().retry_used);
    assert!(engine.loader_registry.is_tombstoned(context));
    assert!(engine.terminal.terminal_batch.is_some());

    engine.retry_terminal_predispatch_failure(&mut additions_allowed, &mut closure);

    assert!(engine.terminal.terminal_journal.is_none());
    assert!(engine.terminal.terminal_batch.is_none());
    assert!(engine.loader_registry.context(context).is_none());
    assert!(!additions_allowed);
    assert!(!closure.required_complete());
}

/// One record put through the real production authority-tagging path.
fn tagged_by_authority(
    owner: LoaderContextId,
    exports: &[DynamicExportIdentity],
    record: DiscoveryRecord,
) -> QueuedDiscoveryRecord {
    let mut batch = TerminalBatch::empty(TerminalAuthority {
        owner,
        exports: exports.to_vec(),
    });
    batch.extend([record]);
    batch
        .records
        .into_iter()
        .next()
        .expect("the authority batch holds the extended record")
}

fn terminal_export() -> DynamicExportIdentity {
    DynamicExportIdentity {
        object: PinnedObjectId(7),
        file_offset: 0x10,
        cookie: 1,
        abi: HookAbi::FunctionList,
    }
}

fn closed_terminal_selection(
    engine: &mut Engine,
    owner: LoaderContextId,
    pid: u32,
) -> (DynamicExportIdentity, DiscoveryRecord) {
    let identity = DynamicExportIdentity {
        object: PinnedObjectId(7),
        file_offset: 0x20,
        cookie: 2,
        abi: HookAbi::Interface,
    };
    engine.selection.selection_bindings.insert(
        identity.cookie,
        SelectionBindingFact {
            id: identity.cookie,
            context: owner,
            view: ProcessViewId::for_test(0),
            object: identity.object,
            file_offset: identity.file_offset,
            hook_id: HookRegistry::builtin().id("C_GetInterface").unwrap(),
            abi: identity.abi,
            attached: true,
            retired: false,
            provider: plan::ModuleId(0),
            observed: false,
            answers: 0,
            coverage: SelectionCoverageState::OwnedClosed(NonZeroU64::new(1).unwrap()),
        },
    );
    let mut record: DiscoveryRecord = unsafe { std::mem::zeroed() };
    record.kind = DISCOVERY_KIND_INTERFACE_RETURN;
    record.pid_tgid = u64::from(pid) << 32;
    record.binding_id = identity.cookie;
    (identity, record)
}

fn loader_record_for(context: LoaderContextId, pid: u32) -> DiscoveryRecord {
    let mut record: DiscoveryRecord = unsafe { std::mem::zeroed() };
    record.kind = DISCOVERY_KIND_LOADER;
    record.case_id = (context.get() - 1) as u8;
    record.pid_tgid = u64::from(pid) << 32;
    record
}

fn successful_selection_record(pid: u32, binding_id: u64, request_flags: u64) -> DiscoveryRecord {
    let mut record: DiscoveryRecord = unsafe { std::mem::zeroed() };
    record.kind = DISCOVERY_KIND_INTERFACE_RETURN;
    record.pid_tgid = u64::from(pid) << 32;
    record.case_id = DISCOVERY_NAME_EXACT_STANDARD;
    record.interface_index = DISCOVERY_VERSION_V3_0;
    record.request_flags = request_flags;
    record.name_class = DISCOVERY_NAME_EXACT_STANDARD;
    record.selection_version_class = DISCOVERY_VERSION_V3_0;
    record.table_ptr = 0x1000;
    record.binding_id = binding_id;
    assert!(valid_discovery_record(&record));
    record
}

/// One ordinary non-terminal Engine batch through the real application
/// route, with the real generic collector.
fn apply_ordinary_batch(
    engine: &mut Engine,
    session: &mut ScriptedSession,
    records: Vec<DiscoveryRecord>,
) -> Result<DiscoveryBatchOutcome> {
    let mut collect = Engine::collect_discovery_records;
    engine.apply_discovery_batch_with(session, records, 0, true, false, &mut collect, None)
}

/// Mutation caught: rejecting an already-dequeued return solely because
/// its original process exited drops a factual interface-selection tuple.
#[test]
fn ordinary_selection_records_survive_honest_exit_through_exact_terminal_handoff() {
    const WORK_CEILING: u64 = 16 * 1024 * 1024;
    let (mut fixture, mut engine, mut session, binding) = attached_selection_route();
    let identity = DynamicExportIdentity {
        object: binding.object,
        file_offset: binding.file_offset,
        cookie: binding.id,
        abi: binding.abi,
    };
    session.detach_exports = vec![identity];
    let records = (0..3)
        .map(|flags| successful_selection_record(fixture.child.id(), binding.id, flags))
        .collect();
    engine.budget = CaptureWorkBudget::default();
    assert!(engine.budget.charge(WORK_CEILING - 3));

    fixture.child.kill().unwrap();
    fixture.child.wait().unwrap();
    let outcome = apply_ordinary_batch(&mut engine, &mut session, records).unwrap();

    assert_eq!(engine.publish.capture_facts.history.selections.len(), 3);
    assert!(engine.publish.capture_facts.history.selections.iter().all(|tuple| {
        tuple.result.is_some()
            && tuple.inventory_matches.is_empty()
            && tuple.authority == SelectionAuthority::None
            && tuple.count == 1
    }));
    assert!(engine.publish.capture_facts.history.losses.values().any(|loss| {
        loss.reason == "a terminal selection result had no stable live table assessment"
    }));
    assert!(engine.selection.selection_claims.is_empty());
    assert!(engine.selection.selection_tables.is_empty());
    assert_eq!(session.detached, [binding.context]);
    assert!(engine.view_table.views.is_empty());
    assert!(engine.terminal.terminal_batch.is_none());
    assert!(engine.terminal.terminal_journal.is_none());
    assert!(
        engine.budget.charge(0),
        "the terminal handoff must not charge the three records again"
    );
    assert!(
        !engine.budget.charge(1),
        "the ordinary dequeue consumed exactly the last three work units"
    );
    assert!(!outcome.required_complete);
}

/// Mutation caught: treating a changed retained `/proc` start time as an
/// exit would transfer a different process's record into terminal authority.
#[test]
fn ordinary_selection_record_refuses_pid_reuse_without_terminal_handoff() {
    let (_fixture, mut engine, mut session, binding) = attached_selection_route();
    let pid = std::process::id();
    engine.inputs.scope = Scope::Pid(pid);
    engine.view_table.views = vec![
        crate::process::reused_process_view_for_test(binding.view, pid)
            .expect("a deterministic reused-pid view"),
    ];
    assert!(
        !engine.view_table.views[0].still_the_same(),
        "the fixture independently retains a different /proc start time"
    );
    engine
        .selection.selection_bindings
        .get_mut(&binding.id)
        .unwrap()
        .coverage = SelectionCoverageState::OwnedOpen(NonZeroU64::new(41).unwrap());
    let identity = DynamicExportIdentity {
        object: binding.object,
        file_offset: binding.file_offset,
        cookie: binding.id,
        abi: binding.abi,
    };
    session.detach_exports = vec![identity];

    let outcome = apply_ordinary_batch(
        &mut engine,
        &mut session,
        vec![successful_selection_record(pid, binding.id, 0)],
    )
    .unwrap();

    assert!(engine.publish.capture_facts.history.selections.is_empty());
    assert!(engine.terminal.terminal_batch.is_none());
    assert!(engine.terminal.terminal_journal.is_none());
    assert_eq!(
        engine.selection.selection_bindings[&binding.id].coverage,
        SelectionCoverageState::Uncovered
    );
    assert!(engine.publish.counters.object_skips.iter().any(|skip| {
        skip.reason
            == "a selection record failed binding, context, or process-generation attribution"
    }));
    assert!(!outcome.required_complete);
}

/// Mutation caught: terminal tagging nominates by cookie and ABI, but the
/// reducer must still require the detached snapshot's full exact identity.
#[test]
fn exited_selection_handoff_refuses_mismatched_detached_identity() {
    for case in ["object", "file offset", "cookie", "abi"] {
        let (mut fixture, mut engine, mut session, binding) = attached_selection_route();
        let mut detached = DynamicExportIdentity {
            object: binding.object,
            file_offset: binding.file_offset,
            cookie: binding.id,
            abi: binding.abi,
        };
        match case {
            "object" => detached.object = PinnedObjectId(binding.object.0 + 1),
            "file offset" => detached.file_offset += 1,
            "cookie" => detached.cookie += 1,
            "abi" => detached.abi = HookAbi::FunctionList,
            _ => unreachable!(),
        }
        session.detach_exports = vec![detached];
        let record = successful_selection_record(fixture.child.id(), binding.id, 0);

        fixture.child.kill().unwrap();
        fixture.child.wait().unwrap();
        let outcome = apply_ordinary_batch(&mut engine, &mut session, vec![record]).unwrap();

        assert!(engine.publish.capture_facts.history.selections.is_empty(), "{case}");
        assert_eq!(session.detached, [binding.context], "{case}");
        assert!(engine.terminal.terminal_batch.is_none(), "{case}");
        assert!(engine.terminal.terminal_journal.is_none(), "{case}");
        assert!(
            engine.publish.counters.object_skips.iter().any(|skip| {
                skip.reason
                    == "a selection record failed binding, context, or process-generation attribution"
            }),
            "{case}"
        );
        assert!(!outcome.required_complete, "{case}");
    }
}

#[test]
fn exited_selection_handoff_requires_every_ordinary_attribution_guard() {
    for case in [
        "unknown binding",
        "unattached binding",
        "retired binding",
        "tombstoned context",
        "context view disagreement",
        "missing retained view",
        "wrong record pid",
        "hook abi mismatch",
    ] {
        let (mut fixture, mut engine, _session, binding) = attached_selection_route();
        let pid = fixture.child.id();
        let mut record = successful_selection_record(pid, binding.id, 0);
        match case {
            "unknown binding" => record.binding_id = binding.id + 1000,
            "unattached binding" => {
                engine
                    .selection.selection_bindings
                    .get_mut(&binding.id)
                    .unwrap()
                    .attached = false;
            }
            "retired binding" => {
                engine
                    .selection.selection_bindings
                    .get_mut(&binding.id)
                    .unwrap()
                    .retired = true;
            }
            "tombstoned context" => {
                engine.loader_registry.tombstone(binding.context).unwrap();
            }
            "context view disagreement" => {
                let other = ProcessView::open(ProcessViewId::for_test(77), pid).unwrap();
                engine.view_table.views.push(other);
                engine.selection.selection_bindings.get_mut(&binding.id).unwrap().view = ProcessViewId::for_test(77);
            }
            "missing retained view" => engine.view_table.views.clear(),
            "wrong record pid" => record.pid_tgid = u64::from(std::process::id()) << 32,
            "hook abi mismatch" => {
                engine.selection.selection_bindings.get_mut(&binding.id).unwrap().abi = HookAbi::FunctionList;
            }
            _ => unreachable!(),
        }

        fixture.child.kill().unwrap();
        fixture.child.wait().unwrap();
        assert_eq!(
            engine.process_selection_record(&QueuedDiscoveryRecord {
                record,
                terminal_owner: None,
                terminal_exports: Vec::new(),
            }),
            DiscoveryRecordOutcome::Rejected(RecordRejection::SelectionUnattributed),
            "{case}"
        );
        assert!(engine.publish.capture_facts.history.selections.is_empty(), "{case}");
    }
}

#[test]
fn terminal_selection_authority_refuses_the_wrong_owner() {
    let (_fixture, mut engine, _session, binding) = attached_selection_route();
    let identity = DynamicExportIdentity {
        object: binding.object,
        file_offset: binding.file_offset,
        cookie: binding.id,
        abi: binding.abi,
    };
    let wrong_owner = LoaderContextId::from_case_id(200);
    assert_ne!(wrong_owner, binding.context);
    let record = successful_selection_record(engine.view_table.views[0].pid(), binding.id, 0);

    assert_eq!(
        engine.process_selection_record(&tagged_by_authority(wrong_owner, &[identity], record,)),
        DiscoveryRecordOutcome::Rejected(RecordRejection::SelectionUnattributed)
    );
    assert!(engine.publish.capture_facts.history.selections.is_empty());
}

#[test]
fn ordinary_selection_record_refuses_an_unprovable_generation() {
    let (_fixture, mut engine, _session, binding) = attached_selection_route();
    let pid = std::process::id();
    engine.view_table.views = vec![
        crate::process::unprovable_process_view_for_test(binding.view, pid)
            .expect("a view with no retained start time or pidfd"),
    ];
    let record = successful_selection_record(pid, binding.id, 0);

    assert_eq!(
        engine.process_selection_record(&QueuedDiscoveryRecord {
            record,
            terminal_owner: None,
            terminal_exports: Vec::new(),
        }),
        DiscoveryRecordOutcome::Rejected(RecordRejection::SelectionUnattributed)
    );
    assert!(engine.publish.capture_facts.history.selections.is_empty());
    assert!(engine.publish.counters.object_skips.iter().any(|skip| {
        skip.reason
            == "a selection record failed binding, context, or process-generation attribution"
    }));
}

#[test]
fn exited_selection_handoff_survives_predispatch_retry_without_recharge() {
    const WORK_CEILING: u64 = 16 * 1024 * 1024;
    let (mut fixture, mut engine, mut session, binding) = attached_selection_route();
    let generation = NonZeroU64::new(43).unwrap();
    engine
        .selection.selection_bindings
        .get_mut(&binding.id)
        .unwrap()
        .coverage = SelectionCoverageState::OwnedOpen(generation);
    let identity = DynamicExportIdentity {
        object: binding.object,
        file_offset: binding.file_offset,
        cookie: binding.id,
        abi: binding.abi,
    };
    session.detach_exports = vec![identity];
    session.fail_counter_reads([false, true]);
    engine.budget = CaptureWorkBudget::default();
    assert!(engine.budget.charge(WORK_CEILING - 1));
    let record = successful_selection_record(fixture.child.id(), binding.id, 0);

    fixture.child.kill().unwrap();
    fixture.child.wait().unwrap();
    apply_ordinary_batch(&mut engine, &mut session, vec![record]).unwrap();

    assert_eq!(session.counter_reads(), 3);
    assert_eq!(engine.publish.capture_facts.history.selections.len(), 1);
    assert_eq!(engine.publish.capture_facts.history.selections[0].count, 1);
    assert!(engine.publish.capture_facts.history.losses.values().any(|loss| {
        loss.reason == "a terminal selection result had no stable live table assessment"
    }));
    assert!(engine.publish.counters.object_skips.iter().any(|skip| {
        skip.reason
            == "the post-detach producer snapshot could not be read; the exact terminal batch remains queued"
    }));
    assert!(engine.terminal.terminal_batch.is_none());
    assert!(engine.terminal.terminal_journal.is_none());
    assert!(engine.loader_registry.context(binding.context).is_none());
    assert_eq!(
        engine.selection.selection_bindings[&binding.id].coverage,
        SelectionCoverageState::Uncovered
    );
    assert!(
        engine.budget.charge(0),
        "handoff and retry must not recharge the precharged record"
    );
    assert!(!engine.budget.charge(1));
}

#[test]
fn discovery_batch_deadline_is_cleared_after_success_and_error() {
    let (_fixture, mut engine, _context, _record, mut session) = armed_seed_route(0);
    let mut collect = Engine::collect_discovery_records;
    engine
        .apply_discovery_batch_with(
            &mut session,
            Vec::new(),
            0,
            true,
            false,
            &mut collect,
            Some(1),
        )
        .unwrap();
    assert_eq!(engine.budget.deadline_for_test(), None);

    session.fail_counter_reads([true]);
    let mut collect = Engine::collect_discovery_records;
    assert!(
        engine
            .apply_discovery_batch_with(
                &mut session,
                Vec::new(),
                0,
                true,
                false,
                &mut collect,
                Some(1),
            )
            .is_err()
    );
    assert_eq!(engine.budget.deadline_for_test(), None);
}

/// A real failed post-detach drain: the retirement route detaches,
/// tombstones, and keeps an undispatched authority-bearing batch.
fn start_failed_terminal_drain(
    engine: &mut Engine,
    session: &mut ScriptedSession,
    owner: LoaderContextId,
) {
    session
        .dequeues
        .push_back(Err(anyhow!("scripted ring read failed")));
    apply_ordinary_batch(engine, session, Vec::new())
        .expect("a failed terminal drain is loss, never a batch error");
    assert_eq!(
        engine.terminal.terminal_journal.map(|journal| journal.owner),
        Some(owner)
    );
    assert!(engine.loader_registry.is_tombstoned(owner));
}

#[test]
fn terminal_drain_promotes_pending_leader_loss_with_retained_journal() {
    let view = ProcessView::open(ProcessViewId::for_test(29), std::process::id()).unwrap();
    let mut engine = Engine::empty();
    engine.view_table.views.push(view);
    let generation = NonZeroU64::new(1).unwrap();
    engine.selection.selection_bindings.insert(
        1,
        SelectionBindingFact {
            id: 1,
            context: LoaderContextId::from_case_id(1),
            view: ProcessViewId::for_test(29),
            object: PinnedObjectId(1),
            file_offset: 0,
            hook_id: 0,
            abi: HookAbi::Interface,
            attached: true,
            retired: false,
            provider: plan::ModuleId(0),
            observed: false,
            answers: 0,
            coverage: SelectionCoverageState::OwnedOpen(generation),
        },
    );
    engine.leader_exit.pending_leader_exit_views.insert(ProcessViewId::for_test(29));
    let owner = LoaderContextId::from_case_id(1);
    engine.terminal.terminal_journal = Some(TerminalJournal {
        owner,
        dispatch_started: false,
        retry_used: false,
    });

    engine.settle_terminal_drain();

    assert_eq!(engine.leader_exit.task_uprobe_link_losses, 1);
    assert!(engine.leader_exit.pending_leader_exit_views.is_empty());
    assert!(
        engine
            .view_table.views
            .iter()
            .any(|candidate| candidate.id() == ProcessViewId::for_test(29))
    );
    assert_eq!(
        engine.selection.selection_bindings[&1].coverage,
        SelectionCoverageState::OwnedClosed(generation)
    );
    assert_eq!(engine.terminal_owner(), Some(owner));
}

#[test]
fn rejected_terminal_cleanup_leaves_both_batch_owners_unchanged() {
    let pid = std::process::id();
    for case in [
        "missing journal",
        "mismatched journal owner",
        "dispatch started",
        "competing engine batch",
    ] {
        let (mut engine, owner) = Engine::retiring_loader_context(pid);
        let other = LoaderContextId::from_case_id(9);
        let export = terminal_export();
        let mut first = loader_record_for(owner, pid);
        first.hook_ts_ns = 11;
        let mut second = loader_record_for(other, pid);
        second.hook_ts_ns = 22;
        let mut returned = TerminalBatch::empty(TerminalAuthority {
            owner,
            exports: vec![export],
        });
        returned.extend([first, second]);
        returned.complete = true;
        let mut returned = Some(returned);

        match case {
            "missing journal" => {}
            "mismatched journal owner" => {
                engine.terminal.terminal_journal = Some(TerminalJournal {
                    owner: other,
                    dispatch_started: false,
                    retry_used: true,
                });
            }
            "dispatch started" => {
                engine.terminal.terminal_journal = Some(TerminalJournal {
                    owner,
                    dispatch_started: true,
                    retry_used: true,
                });
            }
            "competing engine batch" => {
                engine.terminal.terminal_journal = Some(TerminalJournal {
                    owner,
                    dispatch_started: false,
                    retry_used: true,
                });
                engine.terminal.terminal_batch = Some(TerminalBatch::empty(TerminalAuthority {
                    owner: other,
                    exports: Vec::new(),
                }));
            }
            _ => unreachable!(),
        }

        let batch_state = |batch: Option<&TerminalBatch>| {
            batch.map(|batch| {
                (
                    batch.authority.owner,
                    batch.authority.exports.clone(),
                    batch.record_count(),
                    batch.complete(),
                    batch.tagged_owners(),
                )
            })
        };
        let journal = engine.terminal_journal_for_test();
        let engine_batch = batch_state(engine.terminal.terminal_batch.as_ref());
        let registry = engine.loader_context_state_for_test(owner);
        let skips = engine.publish.counters.object_skips.clone();
        let plan = engine.publish.plan.clone();
        let truncated = engine.capture_facts().discovery_truncated;
        let dispatched = engine.dispatched_loader_records();

        let error = engine
            .cleanup_terminal_batch_without_replay(&mut returned)
            .unwrap_err();

        assert!(!error.to_string().is_empty(), "{case}");
        let returned = returned.as_ref().expect("coordinator keeps its batch");
        assert_eq!(returned.authority.owner, owner, "{case}");
        assert_eq!(returned.authority.exports, [export], "{case}");
        assert_eq!(returned.record_count(), 2, "{case}");
        assert!(returned.complete(), "{case}");
        assert_eq!(returned.tagged_owners(), [Some(owner), None], "{case}");
        assert_eq!(returned.records[0].record.hook_ts_ns, 11, "{case}");
        assert_eq!(
            returned.records[0].record.pid_tgid,
            u64::from(pid) << 32,
            "{case}"
        );
        assert_eq!(returned.records[1].record.hook_ts_ns, 22, "{case}");
        assert_eq!(
            returned.records[1].record.pid_tgid,
            u64::from(pid) << 32,
            "{case}"
        );
        assert_eq!(engine.terminal_journal_for_test(), journal, "{case}");
        assert_eq!(
            batch_state(engine.terminal.terminal_batch.as_ref()),
            engine_batch,
            "{case}"
        );
        assert_eq!(
            engine.loader_context_state_for_test(owner),
            registry,
            "{case}"
        );
        assert_eq!(engine.publish.counters.object_skips, skips, "{case}");
        assert_eq!(engine.publish.plan, plan, "{case}");
        assert_eq!(
            engine.capture_facts().discovery_truncated,
            truncated,
            "{case}"
        );
        assert_eq!(engine.dispatched_loader_records(), dispatched, "{case}");
    }
}

#[test]
fn terminal_cleanup_consumes_once_then_retries_only_registry_removal() {
    let pid = std::process::id();
    let (mut engine, owner) = Engine::retiring_loader_context(pid);
    let other = LoaderContextId::from_case_id(9);
    let export = terminal_export();
    let (selection_export, selection_record) = closed_terminal_selection(&mut engine, owner, pid);
    let mut returned = TerminalBatch::empty(TerminalAuthority {
        owner,
        exports: vec![export, selection_export],
    });
    returned.extend([
        loader_record_for(owner, pid),
        loader_record_for(other, pid),
        selection_record,
    ]);
    returned.complete = true;
    let mut returned = Some(returned);
    engine.terminal.terminal_journal = Some(TerminalJournal {
        owner,
        dispatch_started: false,
        retry_used: true,
    });
    let plan = engine.publish.plan.clone();
    let truncated = engine.capture_facts().discovery_truncated;
    let malformed = engine.malformed_discovery_for_test();
    let pending = engine.pending_discovery_records_for_test();

    let error = engine
        .cleanup_terminal_batch_without_replay(&mut returned)
        .unwrap_err();

    assert!(error.to_string().contains("not tombstoned"), "{error:#}");
    assert!(returned.is_none(), "the coordinator batch was consumed");
    assert_eq!(
        engine.selection.selection_bindings[&selection_export.cookie].coverage,
        SelectionCoverageState::Uncovered
    );
    assert!(engine.terminal_batch_for_test().is_none());
    assert_eq!(
        engine.terminal_journal_for_test(),
        Some((owner, true, true))
    );
    assert_eq!(engine.loader_context_state_for_test(owner), Some("live"));
    assert_eq!(engine.dispatched_loader_records(), 0);
    assert_eq!(engine.publish.counters.object_skips.len(), 1);
    assert_eq!(
        engine.publish.counters.object_skips[0].subject,
        TERMINAL_DRAIN_SUBJECT
    );
    assert_eq!(
        engine.publish.counters.object_skips[0].reason,
        "the bounded terminal cleanup retry failed; its undispatched batch was discarded without replay"
    );
    assert_eq!(engine.publish.plan, plan);
    assert_eq!(engine.capture_facts().discovery_truncated, truncated);
    assert_eq!(engine.malformed_discovery_for_test(), malformed);
    assert_eq!(engine.pending_discovery_records_for_test(), pending);

    engine.tombstone_loader_context_for_test(owner);
    let skips = engine.publish.counters.object_skips.clone();
    engine.cleanup_started_terminal_journal().unwrap();

    assert_eq!(engine.terminal_journal_for_test(), None);
    assert!(engine.terminal_batch_for_test().is_none());
    assert_eq!(engine.loader_context_state_for_test(owner), None);
    assert_eq!(engine.dispatched_loader_records(), 0);
    assert_eq!(engine.publish.counters.object_skips, skips);
    assert_eq!(engine.publish.plan, plan);
    assert_eq!(engine.capture_facts().discovery_truncated, truncated);
    assert_eq!(engine.malformed_discovery_for_test(), malformed);
    assert_eq!(engine.pending_discovery_records_for_test(), pending);
}

#[test]
fn generic_apply_and_replay_never_consume_the_retained_terminal_authority() {
    let pid = std::process::id();
    let (mut engine, owner) = Engine::retiring_loader_context(pid);
    let view = engine.view_table.views[0].id();
    let unrelated = LoaderContextId::from_case_id(9);
    let mut session = ScriptedSession::with_records([], 16);
    session.detach_exports = vec![terminal_export()];
    start_failed_terminal_drain(&mut engine, &mut session, owner);

    // No retirement is due, so an ordinary batch cannot reach the authority.
    engine.retire.retirement_intents.remove(&view);
    apply_ordinary_batch(
        &mut engine,
        &mut session,
        vec![loader_record_for(unrelated, pid)],
    )
    .unwrap();

    assert_eq!(engine.loader.loader_records_accepted, 1);
    let batch = engine.terminal.terminal_batch.as_ref().unwrap();
    assert_eq!(
        batch.record_count(),
        0,
        "a generic batch cannot enter the authority batch"
    );
    assert!(!batch.complete());
    assert_eq!(batch.authority.exports, [terminal_export()]);
    assert!(!engine.terminal.terminal_journal.unwrap().dispatch_started);

    // The coordinator now owns the exact batch; a retirement replay may
    // neither reconstruct nor dispatch it behind the coordinator's back.
    let carried = engine.take_terminal_batch_for_deferred().unwrap();
    engine
        .retire.retirement_intents
        .insert(view, RetirementCause::ExecRefresh);
    apply_ordinary_batch(
        &mut engine,
        &mut session,
        vec![loader_record_for(unrelated, pid)],
    )
    .unwrap();

    assert_eq!(
        engine.loader.loader_records_accepted, 2,
        "only the two generic records were dispatched"
    );
    assert!(engine.terminal.terminal_batch.is_none());
    assert_eq!(
        engine
            .terminal.terminal_journal
            .map(|journal| (journal.owner, journal.dispatch_started)),
        Some((owner, false))
    );
    assert!(engine.loader_registry.is_tombstoned(owner));
    assert_eq!(carried.authority.owner, owner);
}

/// The failed-drain record announces a *retry*: "the exact terminal batch
/// remains tombstoned for retry". While the journal is pending that is
/// true. Once the retry lands and the journal clears, nothing remains
/// tombstoned and the announcement is contradicted by the same document
/// that carries it — so capture end judges it, like the empty-scan rule.
#[test]
fn a_terminal_drain_the_capture_retried_is_not_a_published_loss() {
    let pid = std::process::id();
    let (mut engine, owner) = Engine::retiring_loader_context(pid);
    let unrelated = LoaderContextId::from_case_id(9);
    let mut session = ScriptedSession::with_records([], 16);
    session.detach_exports = vec![terminal_export()];
    start_failed_terminal_drain(&mut engine, &mut session, owner);

    let announced = Skipped {
        subject: TERMINAL_DRAIN_SUBJECT.into(),
        reason: TERMINAL_DRAIN_RETRY_REASON.into(),
    };
    assert_eq!(
        announced.reason,
        "the post-detach private discovery drain failed; the exact terminal batch remains \
             tombstoned for retry",
        "the published reason is unchanged"
    );
    assert!(
        engine.publish.plan.skipped.contains(&announced),
        "a failed drain announces its retry: {:?}",
        engine.publish.plan.skipped
    );

    // Still owed at capture end: the announcement is true and stands.
    engine.settle_terminal_drain();
    assert!(engine.publish.plan.skipped.contains(&announced));

    session.dequeues.extend(
        [
            loader_record_for(owner, pid),
            loader_record_for(unrelated, pid),
        ]
        .map(|record| Ok(Some(crate::events::DiscoveryItem::Record(record)))),
    );
    apply_ordinary_batch(&mut engine, &mut session, Vec::new()).unwrap();
    assert!(engine.terminal.terminal_journal.is_none(), "the retry landed");

    engine.settle_terminal_drain();
    assert!(
        !engine.publish.plan.skipped.contains(&announced),
        "a retry the capture proved leaves nothing tombstoned: {:?}",
        engine.publish.plan.skipped
    );
    assert!(
        !engine.publish.counters.object_skips.contains(&announced),
        "and nothing to rebuild the record from"
    );
}

#[test]
fn an_incomplete_terminal_drain_is_continued_and_dispatched_exactly_once() {
    let pid = std::process::id();
    let (mut engine, owner) = Engine::retiring_loader_context(pid);
    let unrelated = LoaderContextId::from_case_id(9);
    let mut session = ScriptedSession::with_records([], 16);
    session.detach_exports = vec![terminal_export()];
    start_failed_terminal_drain(&mut engine, &mut session, owner);

    session.dequeues.extend(
        [
            loader_record_for(owner, pid),
            loader_record_for(owner, pid),
            loader_record_for(unrelated, pid),
        ]
        .map(|record| Ok(Some(crate::events::DiscoveryItem::Record(record)))),
    );
    apply_ordinary_batch(&mut engine, &mut session, Vec::new()).unwrap();

    assert_eq!(
        engine.loader.loader_records_accepted, 3,
        "the continued batch dispatched every collected record once"
    );
    assert!(engine.terminal.terminal_batch.is_none());
    assert!(engine.terminal.terminal_journal.is_none());
    assert!(engine.loader_registry.context(owner).is_none());

    engine
        .retire.retirement_intents
        .insert(engine.view_table.views[0].id(), RetirementCause::ExecRefresh);
    apply_ordinary_batch(&mut engine, &mut session, Vec::new()).unwrap();

    assert_eq!(
        engine.loader.loader_records_accepted, 3,
        "a consumed terminal batch is never collected or dispatched again"
    );
}

/// The hooks of a program that ended are taken away during the run, often
/// before the capture end that would close their coverage. They saw all that
/// it did, so its library stays covered; in every other case it does not.
#[test]
fn retiring_hooks_keeps_coverage_only_for_a_program_that_ended_as_it_was() {
    use SelectionCoverageState::{OwnedClosed, OwnedOpen, OwnedPending, Uncovered};
    let generation = NonZeroU64::new(1).unwrap();
    let covered = Some(SelectionCoverageVerdict::AbsentCovered);
    let uncovered = Some(SelectionCoverageVerdict::AbsentUncovered);
    // (case, ended, became another, before, a call nobody saw, after, verdict)
    for (case, ended, replaced, before, unseen_call, after, verdict) in [
        ("ended", true, false, OwnedOpen(generation), false, OwnedClosed(generation), covered),
        ("the program lives", false, false, OwnedOpen(generation), false, Uncovered, uncovered),
        ("exec, then ended", true, true, OwnedOpen(generation), false, Uncovered, uncovered),
        ("hook never opened", true, false, OwnedPending(generation), false, Uncovered, uncovered),
        // A forked child or a process that shares the memory goes on: what it
        // asks is counted, and no hook saw the answer.
        ("a call nobody saw", true, false, OwnedOpen(generation), true, OwnedClosed(generation), uncovered),
    ] {
        let view = ProcessView::open(ProcessViewId::for_test(29), std::process::id()).unwrap();
        let mut engine = Engine::empty();
        engine.view_table.views.push(view);
        engine.selection.selection_bindings.insert(
            1,
            SelectionBindingFact {
                id: 1,
                context: LoaderContextId::from_case_id(1),
                view: ProcessViewId::for_test(29),
                object: PinnedObjectId(1),
                file_offset: 0,
                hook_id: 0,
                abi: HookAbi::Interface,
                attached: true,
                retired: false,
                provider: plan::ModuleId(0),
                observed: false,
                answers: 0,
                coverage: before,
            },
        );
        if ended {
            engine.set_final_exit_for_test(ProcessViewId::for_test(29));
        }
        if replaced {
            engine.view_table.owe_exec_rearm(ProcessViewId::for_test(29), None);
        }
        let mut unseen = UnseenAnswers::default();
        if unseen_call {
            unseen.note_for_test(plan::ModuleId(0));
        }
        engine.retire_context_bindings(LoaderContextId::from_case_id(1));
        let binding = &engine.selection.selection_bindings[&1];
        assert!(binding.retired, "{case}");
        assert_eq!(binding.coverage, after, "{case}");
        assert_eq!(engine.selection_coverage(plan::ModuleId(0), &unseen), verdict, "{case}");
    }
}

/// A program that ends while its hooks are being taken away may have asked
/// once more with no hook left to see it: its library is not covered.
#[test]
fn a_program_that_ends_during_the_detach_is_not_covered() {
    let program = std::process::Command::new("sleep")
        .arg("60")
        .spawn()
        .unwrap();
    let id = ProcessViewId::for_test(29);
    let context = LoaderContextId::from_case_id(1);
    let view = ProcessView::open(id, program.id()).unwrap();
    let mut engine = Engine::empty();
    engine.view_table.views.push(view);
    engine.getter.view_getter_contexts.insert(id, context);
    engine.selection.selection_bindings.insert(
        1,
        SelectionBindingFact {
            id: 1,
            context,
            view: id,
            object: PinnedObjectId(1),
            file_offset: 0,
            hook_id: 0,
            abi: HookAbi::Interface,
            attached: true,
            retired: false,
            provider: plan::ModuleId(0),
            observed: false,
            answers: 0,
            coverage: SelectionCoverageState::OwnedOpen(NonZeroU64::new(1).unwrap()),
        },
    );
    let mut session = ScriptedSession::default();
    session.ends_during_detach = Some(program);
    engine.retire_view_getter_context(id, &mut session, &mut true, &mut PauseClosure::new(true));
    assert_eq!(session.detached, [context]);
    assert_eq!(engine.group_is_over(id), Ok(true));
    assert_eq!(
        engine.selection.selection_bindings[&1].coverage,
        SelectionCoverageState::Uncovered
    );
}
