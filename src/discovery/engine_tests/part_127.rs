
/// Settlement guard twin: a filed view that leaves before its context
/// attaches can never settle, so its row stands at capture end (the
/// exit itself is accounted by the retirement machinery, not here).
#[test]
fn no_context_row_stays_at_capture_end_when_the_filed_view_leaves() {
    let (child, mut engine, _modules) = engine_with_one_accepted_provider();
    let view = engine.view_table.views[0].id();
    engine.publish.modules[0].scanned.exports = vec!["C_GetFunctionList".into()];
    let outcome = engine.attach_refreshed_exports(view, &mut ScriptedSession::default(), &mut true);
    assert_eq!(outcome, (false, false, false, false));
    // The filed view leaves through the production release path before
    // any context attaches for it.
    engine.release_view_id(view);
    assert!(
        engine.getter.loader_context_gap_views.is_empty(),
        "release folds the owed filing out of the list ({} left)",
        engine.getter.loader_context_gap_views.len()
    );
    engine.view_table.views.retain(|candidate| candidate.id() != view);
    engine.settle_terminal_drain();
    child.close();
    assert!(
        engine.publish.counters.object_skips.iter().any(|skip| {
            skip.subject == "live export hook"
                && skip.reason == "a refreshed provider had no unique attached loader context"
        }),
        "a filed view that left keeps its row: {:?}",
        engine.publish.counters.object_skips
    );
}

/// Settlement cause twin: an ambiguity files a permanent row. A later
/// collapse to one attached context (the loser detaches) lets the
/// attach proceed, but the row stays: ambiguity can never retry, so
/// its settlement differs from the transient arm-not-landed race.
#[test]
fn ambiguous_row_stays_at_capture_end_when_the_ambiguity_collapses_to_unique() {
    use scopekit_elf::SymbolFact;

    let (child, mut engine, _modules) = engine_with_one_accepted_provider();
    let view = engine.view_table.views[0].id();
    engine.publish.modules[0].scanned.exports = vec!["C_GetFunctionList".into()];
    let mut contexts = Vec::new();
    for hook in [0x2100u64, 0x2200u64] {
        let spec = LoaderContextSpec {
            view,
            loader: PinnedObjectId(9),
            mapping: Some(MapEntry {
                start: 0x4000,
                end: 0x5000,
                file_offset: 0x2000,
                permissions: *b"r-xp",
                device: scopekit_procfs::maps::Device { major: 8, minor: 1 },
                inode: 7,
                raw_path: Some(b"/lib/ld.so".to_vec()),
            }),
            hook: SymbolFact {
                virtual_address: hook,
                file_offset: hook,
            },
            state_address: None,
        };
        let prepared = engine.loader_registry.preflight(spec).unwrap();
        let context = engine.loader_registry.prepare(prepared).unwrap();
        engine.loader_registry.mark_attached(context).unwrap();
        contexts.push(context);
    }
    let outcome = engine.attach_refreshed_exports(view, &mut ScriptedSession::default(), &mut true);
    assert_eq!(outcome, (false, false, false, false));
    assert!(
        engine.publish.counters.object_skips.iter().any(|skip| {
            skip.subject == "live export hook"
                && skip.reason == "a refreshed provider had no unique attached loader context"
        }),
        "precondition: the ambiguity filed its row: {:?}",
        engine.publish.counters.object_skips
    );
    // The ambiguity collapses: one context detaches, the attach proceeds
    // under the unique survivor.
    engine.loader_registry.tombstone(contexts[0]).unwrap();
    let _ = engine.attach_refreshed_exports(view, &mut ScriptedSession::default(), &mut true);
    engine.settle_terminal_drain();
    child.close();
    assert!(
        engine.publish.counters.object_skips.iter().any(|skip| {
            skip.subject == "live export hook"
                && skip.reason == "a refreshed provider had no unique attached loader context"
        }),
        "a collapsed ambiguity keeps its row: {:?}",
        engine.publish.counters.object_skips
    );
    assert!(
        engine.publish.plan.skipped.iter().any(|skip| {
            skip.subject == "live export hook"
                && skip.reason == "a refreshed provider had no unique attached loader context"
        }),
        "the plan row stands with the counter row: {:?}",
        engine.publish.plan.skipped
    );
}

/// Subjects settle independently: a landed export transient withdraws
/// only the export row while an unsettled getter ambiguity keeps its
/// own row (and vice versa would hold by symmetry).
#[test]
fn loader_context_subjects_settle_independently() {
    let (child, mut engine, _modules) = engine_with_one_accepted_provider();
    let view = engine.view_table.views[0].id();
    engine.note_loader_context_gap(
        view,
        LoaderContextGapCause::MissingContext,
        LoaderContextGapSubject::Export,
    );
    engine.mark_partial(
        "live export hook",
        "a refreshed provider had no unique attached loader context",
    );
    engine.note_loader_context_gap(
        view,
        LoaderContextGapCause::Ambiguous,
        LoaderContextGapSubject::ManifestGetter,
    );
    engine.mark_partial(
        "live manifest getter hook",
        "a manifest getter's process had no unique attached loader context",
    );
    engine.note_loader_context_attached(view, LoaderContextGapSubject::Export);
    engine.settle_terminal_drain();
    child.close();
    assert!(
        !engine.publish.counters.object_skips.iter().any(|skip| {
            skip.subject == "live export hook"
                && skip.reason == "a refreshed provider had no unique attached loader context"
        }),
        "the settled export row withdraws: {:?}",
        engine.publish.counters.object_skips
    );
    assert!(
        engine.publish.counters.object_skips.iter().any(|skip| {
            skip.subject == "live manifest getter hook"
                && skip.reason
                    == "a manifest getter's process had no unique attached loader context"
        }),
        "the unsettled getter row stands: {:?}",
        engine.publish.counters.object_skips
    );
}

/// Missing-context rows settle per subject in export-first order: the
/// export attach withdraws only the export row while the getter's own
/// missing-context row stands for its later attach. A subject-blind
/// hook withdraws both and turns the second assertion RED.
#[test]
fn loader_context_missing_rows_settle_export_first() {
    let (child, mut engine, _modules) = engine_with_one_accepted_provider();
    let view = engine.view_table.views[0].id();
    engine.note_loader_context_gap(
        view,
        LoaderContextGapCause::MissingContext,
        LoaderContextGapSubject::Export,
    );
    engine.mark_partial(
        "live export hook",
        "a refreshed provider had no unique attached loader context",
    );
    engine.note_loader_context_gap(
        view,
        LoaderContextGapCause::MissingContext,
        LoaderContextGapSubject::ManifestGetter,
    );
    engine.mark_partial(
        "live manifest getter hook",
        "a manifest getter's process had no unique attached loader context",
    );
    engine.note_loader_context_attached(view, LoaderContextGapSubject::Export);
    engine.settle_terminal_drain();
    child.close();
    assert!(
        !engine.publish.counters.object_skips.iter().any(|skip| {
            skip.subject == "live export hook"
                && skip.reason == "a refreshed provider had no unique attached loader context"
        }),
        "the attached export row withdraws: {:?}",
        engine.publish.counters.object_skips
    );
    assert!(
        engine.publish.counters.object_skips.iter().any(|skip| {
            skip.subject == "live manifest getter hook"
                && skip.reason
                    == "a manifest getter's process had no unique attached loader context"
        }),
        "the getter missing-context row stands for its own attach: {:?}",
        engine.publish.counters.object_skips
    );
}

/// Missing-context rows settle per subject in getter-first order: the
/// mirror image. A subject-blind hook withdraws both and turns the
/// second assertion RED.
#[test]
fn loader_context_missing_rows_settle_getter_first() {
    let (child, mut engine, _modules) = engine_with_one_accepted_provider();
    let view = engine.view_table.views[0].id();
    engine.note_loader_context_gap(
        view,
        LoaderContextGapCause::MissingContext,
        LoaderContextGapSubject::Export,
    );
    engine.mark_partial(
        "live export hook",
        "a refreshed provider had no unique attached loader context",
    );
    engine.note_loader_context_gap(
        view,
        LoaderContextGapCause::MissingContext,
        LoaderContextGapSubject::ManifestGetter,
    );
    engine.mark_partial(
        "live manifest getter hook",
        "a manifest getter's process had no unique attached loader context",
    );
    engine.note_loader_context_attached(view, LoaderContextGapSubject::ManifestGetter);
    engine.settle_terminal_drain();
    child.close();
    assert!(
        engine.publish.counters.object_skips.iter().any(|skip| {
            skip.subject == "live export hook"
                && skip.reason == "a refreshed provider had no unique attached loader context"
        }),
        "the export missing-context row stands for its own attach: {:?}",
        engine.publish.counters.object_skips
    );
    assert!(
        !engine.publish.counters.object_skips.iter().any(|skip| {
            skip.subject == "live manifest getter hook"
                && skip.reason
                    == "a manifest getter's process had no unique attached loader context"
        }),
        "the attached getter row withdraws: {:?}",
        engine.publish.counters.object_skips
    );
}

/// Mark lifecycle through real arms: a handles-wait deferral stamps the
/// typed re-arm mark on the queued entry, and the next arm attempt
/// consumes it (re-arming only on a fresh deferral). Without the stamp
/// the retry never fires; without consumption a stale mark would retry
/// forever after the re-arm resolved another way.
#[test]
fn deferred_rearm_mark_is_stamped_on_deferral_and_consumed_on_rearm() {
    let (child, mut engine, _modules) = engine_with_one_accepted_provider();
    let view = engine.view_table.views[0].id();
    let pid = engine.view_table.views[0].pid();
    assert!(engine.loader_registry.ids_for_view(view).is_empty());
    engine.loader.inject_loader_pin_skip_for_test = Some(Skipped {
        subject: crate::discovery::identity::PIN_WAIT_SUBJECT.into(),
        reason: format!(
            "opening object within retained target root: {}",
            crate::discovery::identity::PIN_BUDGET_STOP_DETAIL
        ),
    });
    engine
        .arm_loader_or_partial(
            0,
            &mut ScriptedSession::default(),
            &mut true,
            &mut PendingViewRetirements::new(),
        )
        .unwrap();
    assert!(
        engine
            .refresh_queue
            .get(&pid)
            .is_some_and(|request| request.deferred_rearm == Some(view)),
        "a deferred arm stamps the typed mark: {:?}",
        engine.refresh_queue.get(&pid)
    );
    assert!(
        engine.loader_registry.ids_for_view(view).is_empty(),
        "a deferred arm binds no context"
    );
    // The re-arm attempt consumes the mark; on this live view it lands.
    engine
        .arm_loader_or_partial(
            0,
            &mut ScriptedSession::default(),
            &mut true,
            &mut PendingViewRetirements::new(),
        )
        .unwrap();
    child.close();
    assert!(
        !engine.loader_registry.ids_for_view(view).is_empty(),
        "the re-arm landed a context"
    );
    assert!(
        engine
            .refresh_queue
            .get(&pid)
            .is_none_or(|request| request.deferred_rearm != Some(view)),
        "a landed re-arm consumes the mark"
    );
}

/// A consumed-and-requeued entry resets the deferred mark: the old
/// deferral is spent, so a re-arm that never lands files on the next
/// pass instead of retrying forever on a stale mark.
#[test]
fn deferred_rearm_mark_resets_on_consumed_requeue() {
    let mut engine = Engine::empty();
    let pid = 424242u32;
    let view = ProcessViewId::for_test(7);
    assert!(engine.request_refresh(pid, None));
    engine.refresh_queue.get_mut(&pid).unwrap().deferred_rearm = Some(view);
    assert!(engine.request_refresh_consumed(pid, None));
    assert!(
        engine
            .refresh_queue
            .get(&pid)
            .is_some_and(|request| request.deferred_rearm.is_none()),
        "a fresh insert never preserves the mark"
    );
}

/// Releasing a view drops its deferred marks: IDs recycle, so a stale
/// mark must never satisfy a later view reusing the ID. The entries
/// themselves stay queued.
#[test]
fn deferred_rearm_mark_cleared_on_view_release() {
    let mut engine = Engine::empty();
    let pid = 424243u32;
    let view = ProcessViewId::for_test(8);
    assert!(engine.request_refresh(pid, None));
    engine.refresh_queue.get_mut(&pid).unwrap().deferred_rearm = Some(view);
    engine.release_view_id(view);
    let request = engine.refresh_queue.get(&pid).unwrap();
    assert!(request.deferred_rearm.is_none(), "release clears the mark");
}

/// Whether the permanent no-context export gap is filed.
fn export_no_context_gap_filed(engine: &Engine) -> bool {
    engine.publish.counters.object_skips.iter().any(|skip| {
        skip.subject == "live export hook"
            && skip.reason == "a refreshed provider had no unique attached loader context"
    })
}

/// Proxy-lane twin: a deferred loader arm stamps the typed re-arm mark
/// and export attach retries with no gap; a claimless retag between
/// the deferral and the re-arm moves the pin revision but leaves the
/// mark, so the retry still fires; the landed re-arm then attaches
/// with no mark and no gap.
#[test]
fn proxy_deferred_rearm_survives_a_claimless_retag_without_a_gap() {
    let (child, mut engine, _modules) = engine_with_one_accepted_provider();
    let view = engine.view_table.views[0].id();
    let pid = engine.view_table.views[0].pid();
    engine.publish.modules[0].scanned.exports = vec!["C_GetFunctionList".into()];
    assert!(engine.loader_registry.ids_for_view(view).is_empty());
    // The loader arm defers: the typed mark stamps, nothing binds.
    engine.loader.inject_loader_pin_skip_for_test = Some(Skipped {
        subject: crate::discovery::identity::PIN_WAIT_SUBJECT.into(),
        reason: format!(
            "opening object within retained target root: {}",
            crate::discovery::identity::PIN_BUDGET_STOP_DETAIL
        ),
    });
    engine
        .arm_loader_or_partial(
            0,
            &mut ScriptedSession::default(),
            &mut true,
            &mut PendingViewRetirements::new(),
        )
        .unwrap();
    assert!(
        engine
            .refresh_queue
            .get(&pid)
            .is_some_and(|request| request.deferred_rearm == Some(view)),
        "a deferred arm stamps the typed mark"
    );
    assert!(
        engine.loader_registry.ids_for_view(view).is_empty(),
        "a deferred arm binds no context"
    );
    // Export attach retries with no gap.
    let outcome = engine.attach_refreshed_exports(view, &mut ScriptedSession::default(), &mut true);
    assert_eq!(outcome, (false, false, true, false));
    assert!(
        !export_no_context_gap_filed(&engine),
        "the retry files no gap"
    );
    // A claimless retag moves the revision but leaves the mark alone.
    let revision_before = engine.publish.pinned.revision();
    engine.publish.pinned.drop_view_claims(view);
    assert_eq!(
        engine.publish.pinned.revision(),
        revision_before + 1,
        "the claimless retag bumps the revision exactly once"
    );
    assert!(
        engine
            .refresh_queue
            .get(&pid)
            .is_some_and(|request| request.deferred_rearm == Some(view)),
        "the retag leaves the typed mark alone"
    );
    // Export attach still retries with no gap.
    let outcome = engine.attach_refreshed_exports(view, &mut ScriptedSession::default(), &mut true);
    assert_eq!(outcome, (false, false, true, false));
    assert!(
        !export_no_context_gap_filed(&engine),
        "the retry still files no gap"
    );
    // The re-arm lands: the attempt consumes the mark and binds.
    engine
        .arm_loader_or_partial(
            0,
            &mut ScriptedSession::default(),
            &mut true,
            &mut PendingViewRetirements::new(),
        )
        .unwrap();
    assert!(
        engine
            .refresh_queue
            .get(&pid)
            .is_none_or(|request| request.deferred_rearm != Some(view)),
        "a landed re-arm consumes the mark"
    );
    assert!(
        !engine.loader_registry.ids_for_view(view).is_empty(),
        "the re-arm landed a context"
    );
    // Export attach with no re-arm mark attaches with no gap.
    let outcome = engine.attach_refreshed_exports(view, &mut ScriptedSession::default(), &mut true);
    child.close();
    assert_ne!(
        outcome,
        (false, false, true, false),
        "the landed re-arm attaches instead of retrying"
    );
    assert!(
        !export_no_context_gap_filed(&engine),
        "no no-context gap across defer, retag, re-arm and attach: {:?}",
        engine.publish.counters.object_skips
    );
}

/// A deferred arm that also loses the generation owes the same re-arm:
/// the mark re-stamps on `GenerationLost{Deferred}`, so export attach
/// retries with no permanent gap instead of filing one.
#[test]
fn generation_lost_deferred_rearm_retries_without_filing_the_gap() {
    let (child, mut engine, _modules) = engine_with_one_accepted_provider();
    engine.inputs.scope = Scope::System;
    let view = engine.view_table.views[0].id();
    let pid = engine.view_table.views[0].pid();
    engine.publish.modules[0].scanned.exports = vec!["C_GetFunctionList".into()];
    assert!(engine.loader_registry.ids_for_view(view).is_empty());
    let pin_wait_skip = || Skipped {
        subject: crate::discovery::identity::PIN_WAIT_SUBJECT.into(),
        reason: format!(
            "opening object within retained target root: {}",
            crate::discovery::identity::PIN_BUDGET_STOP_DETAIL
        ),
    };
    // The loader arm defers: the typed mark stamps, nothing binds.
    engine.loader.inject_loader_pin_skip_for_test = Some(pin_wait_skip());
    engine
        .arm_loader_or_partial(
            0,
            &mut ScriptedSession::default(),
            &mut true,
            &mut PendingViewRetirements::new(),
        )
        .unwrap();
    assert!(
        engine
            .refresh_queue
            .get(&pid)
            .is_some_and(|request| request.deferred_rearm == Some(view)),
        "a deferred arm stamps the typed mark"
    );
    // A claimless retag moves the revision but leaves the mark alone.
    let revision_before = engine.publish.pinned.revision();
    engine.publish.pinned.drop_view_claims(view);
    assert_eq!(
        engine.publish.pinned.revision(),
        revision_before + 1,
        "the claimless retag bumps the revision exactly once"
    );
    // The re-arm attempt defers again and loses the generation: the
    // mark re-stamps for the owed re-arm.
    engine.loader.inject_loader_pin_skip_for_test = Some(pin_wait_skip());
    engine.loader.lose_generation_after_arm_for_test = true;
    engine
        .arm_loader_or_partial(
            0,
            &mut ScriptedSession::default(),
            &mut true,
            &mut PendingViewRetirements::new(),
        )
        .unwrap();
    assert!(
        engine
            .publish.counters
            .object_skips
            .iter()
            .any(|skip| skip.subject == "live discovery generation"
                && skip.reason
                    == "a stale generation report was contradicted or unprovable on pin recheck; retirement deferred"),
        "the pin recheck contradicts the lost generation on this live view: {:?}",
        engine.publish.counters.object_skips
    );
    assert!(
        engine
            .publish.counters
            .object_skips
            .iter()
            .any(|skip| skip.subject == "live loader arming"
                && skip.reason == "the process generation changed before the loader-arm postcheck"),
        "the lost generation files its change row: {:?}",
        engine.publish.counters.object_skips
    );
    // Export attach retries with no permanent gap.
    let outcome = engine.attach_refreshed_exports(view, &mut ScriptedSession::default(), &mut true);
    assert_eq!(
        outcome,
        (false, false, true, false),
        "a GenerationLost{{Deferred}} arm re-stamps the typed mark, so attach retries"
    );
    assert!(
        !export_no_context_gap_filed(&engine),
        "the retry files no gap"
    );
    assert!(
        engine
            .refresh_queue
            .get(&pid)
            .is_some_and(|request| request.deferred_rearm == Some(view)),
        "the retry rides the re-stamped typed mark"
    );
    // The owed re-arm lands next: the mark consumes and the attach
    // proceeds with no gap.
    engine
        .arm_loader_or_partial(
            0,
            &mut ScriptedSession::default(),
            &mut true,
            &mut PendingViewRetirements::new(),
        )
        .unwrap();
    assert!(
        !engine.loader_registry.ids_for_view(view).is_empty(),
        "the owed re-arm landed a context"
    );
    let outcome = engine.attach_refreshed_exports(view, &mut ScriptedSession::default(), &mut true);
    child.close();
    assert_ne!(
        outcome,
        (false, false, true, false),
        "the landed re-arm attaches instead of retrying"
    );
    assert!(
        !export_no_context_gap_filed(&engine),
        "no no-context gap across the lost re-arm: {:?}",
        engine.publish.counters.object_skips
    );
}

/// A generation lost around an ordinary arm failure owes no re-arm:
/// the failure was attempted and disclosed, so the mark stays unstamped
/// and export attach files its honest gap instead of retrying.
#[test]
fn generation_lost_ordinary_failure_stamps_no_mark() {
    let (child, mut engine, _modules) = engine_with_one_accepted_provider();
    engine.inputs.scope = Scope::System;
    let view = engine.view_table.views[0].id();
    let pid = engine.view_table.views[0].pid();
    engine.publish.modules[0].scanned.exports = vec!["C_GetFunctionList".into()];
    engine.loader.fail_next_loader_locate_for_test = true;
    engine.loader.lose_generation_after_arm_for_test = true;
    engine
        .arm_loader_or_partial(
            0,
            &mut ScriptedSession::default(),
            &mut true,
            &mut PendingViewRetirements::new(),
        )
        .unwrap();
    assert!(
        engine
            .publish.counters
            .object_skips
            .iter()
            .any(|skip| skip.subject == "live loader arming"
                && skip.reason == "the process generation changed before the loader-arm postcheck"),
        "the lost generation files its change row: {:?}",
        engine.publish.counters.object_skips
    );
    assert!(
        engine
            .refresh_queue
            .get(&pid)
            .is_none_or(|request| request.deferred_rearm != Some(view)),
        "a GenerationLost{{Ordinary}} arm stamps no mark"
    );
    let outcome = engine.attach_refreshed_exports(view, &mut ScriptedSession::default(), &mut true);
    child.close();
    assert_eq!(
        outcome,
        (false, false, false, false),
        "an attempted-but-failed arm files honestly instead of retrying"
    );
    assert!(
        export_no_context_gap_filed(&engine),
        "the honest no-context gap files: {:?}",
        engine.publish.counters.object_skips
    );
}

/// The expected-exit gate's other half: a generation lost to a proven
/// exit stays out of the loader aggregate (it can never produce a
/// future loader hit). The stamp gate reads the same flag, so this
/// pins the exited disjunct for both uses.
#[test]
fn generation_lost_to_a_proven_exit_stays_out_of_the_loader_aggregate() {
    let (child, mut engine, _modules) = engine_with_one_accepted_provider();
    engine.inputs.scope = Scope::System;
    let view = engine.view_table.views[0].id();
    child.close();
    assert_eq!(
        engine.view_table.views[0].original_exited(),
        Ok(true),
        "fixture precondition: the pin proves the exit"
    );
    engine.loader.fail_next_loader_locate_for_test = true;
    engine
        .arm_loader_or_partial(
            0,
            &mut ScriptedSession::default(),
            &mut true,
            &mut PendingViewRetirements::new(),
        )
        .unwrap();
    assert_eq!(view, engine.view_table.views[0].id());
    let aggregate = engine.loader_discovery();
    assert_eq!(
        aggregate.strategies.unavailable, 0,
        "a loss the exit accounts records nothing: {:?}",
        engine.publish.counters.object_skips
    );
    assert_eq!(aggregate.dlopen_timing.none, 0);
}

/// A tick stopped by queued retirements postpones nothing observable
/// only when every queued retirement is an ending group and no newcomer,
/// refreshed live view or rejected retry waits behind it.
#[test]
fn queued_retirement_postpones_only_ending_cleanup_exactly() {
    let (child, mut engine, _modules) = engine_with_one_accepted_provider();
    let view = engine.view_table.views[0].id();
    engine.retire.pending_retirements.insert(view);
    assert!(
        !engine.postpones_only_ending_cleanup(true, true),
        "a live group's queued retirement is a disclosed postponement"
    );
    engine.set_final_exit_for_test(view);
    assert!(engine.postpones_only_ending_cleanup(true, true));
    assert!(
        !engine.postpones_only_ending_cleanup(false, true),
        "a waiting newcomer is postponed work"
    );
    assert!(
        !engine.postpones_only_ending_cleanup(true, false),
        "a waiting refreshed view is postponed work"
    );
    engine.retire.pending_retirements.insert(ProcessViewId::for_test(99));
    assert!(
        engine.postpones_only_ending_cleanup(true, true),
        "a released view was queued only by a leaving retirement"
    );
    engine.retire.pending_rejected_keys.insert(ObjectKey {
        device: scopekit_procfs::maps::Device { major: 0, minor: 1 },
        inode: 1,
    });
    assert!(
        !engine.postpones_only_ending_cleanup(true, true),
        "a rejected retry is postponed work"
    );
    child.close();
}

/// A tick-quantum deferral postpones rescans with their requests kept:
/// withdrawn at capture end once every deferred pid was rescanned, kept
/// while any deferred pid is still owed its rescan.
#[test]
fn quantum_deferral_records_stand_only_while_a_rescan_is_owed() {
    let record = Skipped {
        subject: "live discovery tick".into(),
        reason: "tick deep-scan quantum exhausted; refreshed views deferred to the next tick"
            .into(),
    };
    let seed = |engine: &mut Engine, owed: &[ProcessViewId]| {
        engine.tick.quantum_deferred_views.extend(
            owed.iter()
                .map(|id| (*id, crate::process::ViewAdmission::test_new())),
        );
        engine.tick.quantum_deferral_records.push(record.clone());
        engine.publish.counters.object_skips.push(record.clone());
        engine.publish.plan.skipped.push(record.clone());
    };
    let mut owed = Engine::empty();
    seed(&mut owed, &[ProcessViewId::for_test(41)]);
    owed.withdraw_completed_quantum_deferrals();
    assert!(owed.publish.counters.object_skips.contains(&record));
    assert!(owed.publish.plan.skipped.contains(&record));

    let mut settled = Engine::empty();
    seed(&mut settled, &[]);
    settled.withdraw_completed_quantum_deferrals();
    assert!(!settled.publish.counters.object_skips.contains(&record));
    assert!(!settled.publish.plan.skipped.contains(&record));
}

/// A generation change on a group already in its final exit is its
/// ordinary end, even before the pin reports the exit; on a live group
/// it stays a named loss.
#[test]
fn generation_change_on_a_group_in_final_exit_files_no_loss() {
    let (child, mut engine, _modules) = engine_with_one_accepted_provider();
    let view = engine.view_table.views[0].id();
    let subject = "live loader arming";
    let reason = "the process generation changed before the loader-arm postcheck";
    engine.mark_generation_change(view, subject, reason);
    let filed = |engine: &Engine| {
        engine
            .publish.counters
            .object_skips
            .iter()
            .any(|skip| skip.subject == subject && skip.reason == reason)
    };
    assert!(filed(&engine), "a live group's generation change is a loss");

    let (ending_child, mut ending, _modules) = engine_with_one_accepted_provider();
    let ending_view = ending.view_table.views[0].id();
    ending.set_final_exit_for_test(ending_view);
    ending.mark_generation_change(ending_view, subject, reason);
    assert!(
        !filed(&ending),
        "an ending group's generation change is its end"
    );
    for child in [child, ending_child] {
        child.close();
    }
}

/// A deferred rescan is owed by the exact deferred view allocation: a
/// later view that reuses its id never settles it, while a rescan of the
/// same view does.
#[test]
fn quantum_deferral_owed_by_a_reused_view_id_is_never_settled_by_its_successor() {
    for same_view in [true, false] {
        let mut fixture = RefreshFairnessFixture::new();
        let view = fixture.engine.view_table.views[0].id();
        fixture.engine.scheduler.set_tick_quantum_ns_for_test(0);
        fixture.engine.scheduler.begin_deep_scan_tick(Some(0));
        let (scans, _, _, skipped) = fixture.engine.scan_inventory_views(
            &BTreeSet::from([view]),
            "zero quantum",
            &mut || Some(0),
        );
        assert!(scans.is_empty());
        let record = skipped
            .iter()
            .find(|skip| skip.reason.contains("tick deep-scan quantum exhausted"))
            .expect("a deferral record")
            .clone();
        fixture.engine.publish.counters.object_skips.push(record.clone());
        if !same_view {
            // The deferred view is retired and its id goes to a new view.
            let successor = ProcessView::open(view, fixture.children[1].pid()).unwrap();
            fixture.engine.view_table.views[0] = successor;
        }
        fixture
            .engine
            .scheduler
            .set_tick_quantum_ns_for_test(u64::MAX);
        fixture.engine.scheduler.begin_deep_scan_tick(Some(0));
        let (scans, failed, _, _) =
            fixture
                .engine
                .scan_inventory_views(&BTreeSet::from([view]), "rescan", &mut || Some(0));
        assert_eq!(scans.len(), 1, "the rescan ran: {failed:?}");
        fixture.engine.withdraw_completed_quantum_deferrals();
        assert_eq!(
            fixture.engine.publish.counters.object_skips.contains(&record),
            !same_view,
            "same view {same_view}: only a rescan of the deferred view settles it"
        );
    }
}

fn arming_skips(engine: &Engine) -> Vec<&Skipped> {
    engine
        .publish.counters
        .object_skips
        .iter()
        .filter(|skip| {
            matches!(
                skip.subject.as_str(),
                "live loader arming" | "live discovery generation" | "live export hook"
            ) || skip.reason == "injected loader pin skip"
        })
        .collect()
}

/// The real generation-change order (retirement queue first, then the
/// loss mark) files nothing for a group in its final exit, and both marks
/// for a live one whose pin still reads current.
#[test]
fn generation_change_retirement_on_an_ending_group_files_no_generation_loss() {
    for ending in [true, false] {
        let (child, mut engine, _modules) = engine_with_one_accepted_provider();
        let view = engine.view_table.views[0].id();
        if ending {
            engine.set_final_exit_for_test(view);
        }
        let mut pending = PendingViewRetirements::new();
        engine.queue_stale_views(&BTreeSet::from([view]), &mut pending);
        engine.mark_generation_change(
            view,
            "live loader arming",
            "the process generation changed before the loader-arm postcheck",
        );
        child.close();

        let subjects: Vec<_> = arming_skips(&engine)
            .iter()
            .map(|skip| skip.subject.clone())
            .collect();
        if ending {
            assert!(subjects.is_empty(), "{subjects:?}");
            assert_eq!(
                pending.get(&view).copied(),
                Some(RetirementCause::ExpectedRemoval),
                "an ending group retires as an expected end"
            );
        } else {
            assert!(
                subjects.iter().any(|s| s == "live discovery generation"),
                "{subjects:?}"
            );
            assert!(
                subjects.iter().any(|s| s == "live loader arming"),
                "{subjects:?}"
            );
        }
    }
}

/// `loader_arm_gap`, the helper behind every per-step loader-arm failure:
/// silent NotArmable for an ending group, a named gap for a live one.
#[test]
fn loader_arm_gap_is_silent_only_for_an_ending_group() {
    for ending in [true, false] {
        let (child, mut engine, _modules) = engine_with_one_accepted_provider();
        let view = engine.view_table.views[0].id();
        if ending {
            engine.set_final_exit_for_test(view);
        }
        let result = engine.loader_arm_gap(view, "the exact loader mapping could not be pinned");
        child.close();

        if ending {
            assert!(matches!(result, Err(LoaderArmFailure::NotArmable)));
            assert!(arming_skips(&engine).is_empty());
        } else {
            assert!(matches!(result, Ok(false)));
            assert!(engine.publish.counters.object_skips.iter().any(|skip| {
                skip.subject == "live loader arming"
                    && skip.reason == "the exact loader mapping could not be pinned"
            }));
        }
    }
}
