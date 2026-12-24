/// A stale report that the pin does not confirm keeps the view and its hooks.
/// Its row stands until a later pass answers it: the process is the same one,
/// or it ended as expected.
#[test]
fn an_unconfirmed_stale_report_is_a_gap_only_while_it_is_open() {
    let has_row = |engine: &Engine| {
        engine.publish.counters.object_skips.iter().any(|skip| {
            skip.subject == UNCONFIRMED_STALE[0] && skip.reason == UNCONFIRMED_STALE[1]
        })
    };
    let report = |engine: &mut Engine, view| {
        engine.queue_retirement(
            view,
            RetirementCause::GenerationLost,
            &mut PendingViewRetirements::new(),
        );
    };
    let child = SettledChild::spawn();
    let view = ProcessViewId::for_test(0);
    let mut engine = Engine::empty();
    engine
        .view_table
        .views
        .push(ProcessView::open(view, child.id()).unwrap());

    report(&mut engine, view);
    assert!(has_row(&engine), "the live process contradicts the report");
    engine.withdraw_completed_quantum_deferrals();
    assert!(!has_row(&engine), "it is the same process still");

    // Another process under the same number answers nothing.
    let mut reused = Engine::empty();
    reused
        .view_table
        .views
        .push(ProcessView::open(view, child.id()).unwrap());
    report(&mut reused, view);
    reused.view_table.views[0] = ProcessView::open(view, child.id()).unwrap();
    reused.withdraw_completed_quantum_deferrals();
    assert!(has_row(&reused));

    // A view nobody retains can never answer.
    report(&mut engine, ProcessViewId::for_test(77));
    engine.withdraw_completed_quantum_deferrals();
    assert!(has_row(&engine));

    // A doubted view that left without an accepted retirement neither.
    let mut engine = Engine::empty();
    engine
        .view_table
        .views
        .push(ProcessView::open(view, child.id()).unwrap());
    report(&mut engine, view);
    engine.view_table.views.clear();
    engine.withdraw_completed_quantum_deferrals();
    assert!(has_row(&engine));
}

/// A new process that ended between its admission and the apply was never
/// published. Its stale report asks for no retirement and leaves no gap; the
/// report of a view nobody knows still does.
#[test]
fn a_stale_report_of_an_unpublished_new_process_leaves_no_row() {
    let child = SettledChild::spawn();
    let view = ProcessViewId::for_test(5);
    let new_views = [(
        ProcessView::open(view, child.id()).unwrap(),
        Vec::new(),
        PinnedObjects::empty(),
    )];
    let outcome = ApplyOutcome {
        stale_views: BTreeSet::from([view]),
        ..ApplyOutcome::default()
    };
    for (new_views, rows) in [(&new_views[..], 0), (&[][..], 1)] {
        let mut engine = Engine::empty();
        let mut pending = PendingViewRetirements::new();
        engine.queue_tick_outcome(&outcome, new_views, &mut pending);
        engine.withdraw_completed_quantum_deferrals();
        assert!(pending.is_empty());
        assert_eq!(engine.publish.counters.object_skips.len(), rows);
    }
}

/// The scan behind a loader record may have been cut short, so hooks nobody
/// listed yet stay owed after it. A pass over the whole view lists them.
#[test]
fn only_a_whole_view_pass_settles_unlisted_hooks() {
    let view = ProcessViewId::for_test(3);
    let kind = ExportKind::ModuleExport;
    let mut debts = AttachDebtState::empty();
    debts.owe_unlisted(view, kind);
    for closed_on_entry in [false, true] {
        let pass = ExportPass::LoaderRecord { closed_on_entry };
        debts.note_export_pass(view, pass, BTreeSet::new());
        assert!(debts.closed_skip_debt[&view].exports.unlisted, "{pass:?}");
    }
    let mut debts = AttachDebtState::empty();
    debts.owe_unlisted(view, kind);
    debts.note_export_pass(view, ExportPass::View(kind), BTreeSet::new());
    assert!(!debts.closed_skip_debt.contains_key(&view));
}
