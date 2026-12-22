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
    let view = ProcessViewId(0);
    let mut engine = Engine::empty();
    engine
        .view_table
        .views
        .push(ProcessView::open(view, child.id()).unwrap());

    report(&mut engine, view);
    assert!(has_row(&engine), "the live process contradicts the report");
    engine.withdraw_completed_quantum_deferrals();
    assert!(!has_row(&engine), "it is the same process still");

    // A view nobody retains can never answer.
    report(&mut engine, ProcessViewId(77));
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
