
#[test]
fn a_recorded_reuse_without_an_admitted_successor_leaves_the_retained_row_unbound() {
    // A PID reuse recorded at or after the retained admission voids the
    // retained identity even when no successor was admitted (its
    // admission failed, or the scope never admits one): the turnover
    // window is ambiguous, so the row keeps its live-miss gap. A reuse
    // recorded before the admission is another generation's turnover
    // and binds.
    let mut run = Run::new();
    let d = run.domain;
    run.world.retain(
        T,
        0,
        1_000,
        2_000,
        true,
        Some(100),
        true,
        true,
        CallerLifecycle::Exited,
    );
    run.binder.note_pid_reuse(T, 1_600);
    run.read(vec![row(d, 7, 1, T, 1_500)]);
    run.settle();
    assert_eq!(run.verdicts(), vec![unbound(UnboundReason::NoLiveCaller)]);
    // Same for a live incarnation whose pin dies during the query.
    run.world.admit(T + 1, 1, 1, 1_000);
    run.world.retain(
        T + 1,
        1,
        1_000,
        1_000,
        false,
        Some(101),
        true,
        true,
        CallerLifecycle::Mapped,
    );
    run.world.answer(T + 1, 1, d, CookieQuery::Exited);
    run.binder.note_pid_reuse(T + 1, 1_600);
    run.read(vec![row(d, 9, 1, T + 1, 1_500)]);
    run.settle();
    assert_eq!(run.verdicts(), vec![unbound(UnboundReason::CallerExited)]);
    // A reuse before the admission binds: the holder postdates it.
    let mut run = Run::new();
    let d = run.domain;
    let x = run.world.retain(
        T,
        0,
        1_000,
        2_000,
        true,
        Some(100),
        true,
        true,
        CallerLifecycle::Exited,
    );
    run.binder.note_pid_reuse(T, 999);
    run.read(vec![row(d, 7, 1, T, 1_500)]);
    run.settle();
    assert_eq!(run.verdicts(), vec![bound(x)]);
}

#[test]
fn a_reuse_noted_between_read_and_settle_voids_the_retained_binding() {
    // The holder count is fixed at the read, but a reuse recorded before
    // the decision still voids: one holder at the read, the turnover
    // noticed while the row waits, and the row keeps its live-miss gap.
    let mut run = Run::new();
    let d = run.domain;
    run.world.retain(
        T,
        0,
        1_000,
        2_000,
        true,
        Some(100),
        true,
        true,
        CallerLifecycle::Exited,
    );
    run.read(vec![row(d, 7, 1, T, 1_500)]);
    run.world.retain(
        T,
        2,
        2_000,
        2_000,
        true,
        Some(200),
        true,
        true,
        CallerLifecycle::Exited,
    );
    run.binder.note_pid_reuse(T, 2_000);
    run.settle();
    assert_eq!(run.verdicts(), vec![unbound(UnboundReason::NoLiveCaller)]);
    // Same for a live incarnation whose pin dies during the query.
    let mut run = Run::new();
    let d = run.domain;
    run.world.admit(T + 1, 1, 1, 1_000);
    run.world.retain(
        T + 1,
        1,
        1_000,
        1_000,
        false,
        Some(101),
        true,
        true,
        CallerLifecycle::Mapped,
    );
    run.world.answer(T + 1, 1, d, CookieQuery::Exited);
    run.read(vec![row(d, 9, 1, T + 1, 1_500)]);
    run.world.retain(
        T + 1,
        3,
        2_000,
        2_000,
        true,
        Some(201),
        true,
        true,
        CallerLifecycle::Exited,
    );
    run.binder.note_pid_reuse(T + 1, 2_000);
    run.settle();
    assert_eq!(run.verdicts(), vec![unbound(UnboundReason::CallerExited)]);
}

#[test]
fn loss_at_or_after_admission_leaves_the_retained_row_unbound() {
    // Ring loss detected after the admission voids the retained identity.
    let mut run = Run::new();
    let d = run.domain;
    run.world.retain(
        T,
        0,
        1_000,
        2_000,
        true,
        Some(100),
        true,
        true,
        CallerLifecycle::Exited,
    );
    run.read(vec![row(d, 7, 1, T, 1_500)]);
    run.drain(&[]);
    run.read_with_loss(Vec::new(), 3);
    assert_eq!(run.verdicts(), vec![unbound(UnboundReason::LifecycleLoss)]);
    // Same for a live incarnation whose pin dies during the query.
    run.world.admit(T + 1, 1, 1, 1_000);
    run.world.retain(
        T + 1,
        1,
        1_000,
        1_000,
        false,
        Some(101),
        true,
        true,
        CallerLifecycle::Mapped,
    );
    run.world.answer(T + 1, 1, d, CookieQuery::Exited);
    run.read(vec![row(d, 9, 1, T + 1, 1_500)]);
    run.drain(&[]);
    run.read_with_loss(Vec::new(), 4);
    assert_eq!(run.verdicts(), vec![unbound(UnboundReason::LifecycleLoss)]);
}

#[test]
fn admission_predating_coverage_leaves_the_retained_row_unbound() {
    // The incarnation was admitted before exec coverage began and no
    // qualifying pass revalidated it: an unrecorded exec may hide in
    // between.
    let mut run = Run::covered_from(2_000);
    let d = run.domain;
    run.world.retain(
        T,
        0,
        1_000,
        2_000,
        true,
        Some(100),
        true,
        true,
        CallerLifecycle::Exited,
    );
    run.read(vec![row(d, 7, 1, T, 1_500)]);
    run.settle();
    assert_eq!(
        run.verdicts(),
        vec![unbound(UnboundReason::ExecCoverageGap)]
    );
    // A qualifying pass that revalidates the live incarnation rescues it.
    // Only a live incarnation can be revalidated: the pass compares its
    // pin, start time and exe identity, so a retired one never qualifies.
    let mut run = Run::covered_from(2_000);
    let d = run.domain;
    let x = run.world.admit(T, 1, 1, 1_000);
    run.world.retain(
        T,
        1,
        1_000,
        1_000,
        false,
        Some(101),
        true,
        true,
        CallerLifecycle::Mapped,
    );
    run.world.answer(T, 1, d, CookieQuery::Exited);
    run.read(vec![row(d, 9, 1, T, 1_500)]);
    run.revalidate(2_500, &[x]);
    run.settle();
    assert_eq!(run.verdicts(), vec![bound(x)]);
    // A row whose live pin dies during the query waits for the pass like
    // a live row, then takes the gap when the pass misses it.
    let mut run = Run::covered_from(2_000);
    let d = run.domain;
    run.world.admit(T, 1, 1, 1_000);
    run.world.retain(
        T,
        1,
        1_000,
        1_000,
        false,
        Some(101),
        true,
        true,
        CallerLifecycle::Mapped,
    );
    run.world.answer(T, 1, d, CookieQuery::Exited);
    run.read(vec![row(d, 9, 1, T, 1_500)]);
    run.settle();
    assert!(run.verdicts().is_empty(), "the row waits for the pass");
    run.revalidate(2_500, &[]);
    assert_eq!(
        run.verdicts(),
        vec![unbound(UnboundReason::ExecCoverageGap)]
    );
}

#[test]
fn a_competing_image_of_the_ticket_leaves_retained_rows_unbound() {
    // Two images after the admission and no exec record: neither binds.
    let mut run = Run::new();
    let d = run.domain;
    run.world.retain(
        T,
        0,
        1_000,
        2_000,
        true,
        Some(100),
        true,
        true,
        CallerLifecycle::Exited,
    );
    run.read(vec![
        row_on(d, 7, 1, T, 1_500, 0),
        row_on(d, 7, 2, T, 1_600, 1),
    ]);
    run.settle();
    assert_eq!(
        run.verdicts(),
        vec![
            unbound(UnboundReason::ExecAmbiguous),
            unbound(UnboundReason::ExecAmbiguous)
        ]
    );
    // Same for a live incarnation whose pin dies during the query.
    run.world.admit(T + 1, 1, 1, 1_000);
    run.world.retain(
        T + 1,
        1,
        1_000,
        1_000,
        false,
        Some(101),
        true,
        true,
        CallerLifecycle::Mapped,
    );
    run.world.answer(T + 1, 1, d, CookieQuery::Exited);
    run.read(vec![
        row_on(d, 9, 1, T + 1, 1_500, 0),
        row_on(d, 9, 2, T + 1, 1_600, 1),
    ]);
    run.settle();
    assert_eq!(
        run.verdicts(),
        vec![
            unbound(UnboundReason::ExecAmbiguous),
            unbound(UnboundReason::ExecAmbiguous)
        ]
    );
}

#[test]
fn a_retained_row_of_a_held_image_is_ambiguous_without_a_transition() {
    // The incarnation already holds another image of the ticket: this row
    // is not it. No cookie answer exists to prove a transition, so none
    // is emitted.
    let mut run = Run::new();
    let d = run.domain;
    let x = run.world.retain(
        T,
        0,
        1_000,
        2_000,
        true,
        Some(100),
        true,
        true,
        CallerLifecycle::Exited,
    );
    run.read(vec![row(d, 7, 1, T, 1_500)]);
    run.settle();
    assert_eq!(run.verdicts(), vec![bound(x)]);
    run.read(vec![row_on(d, 7, 2, T, 1_600, 1)]);
    run.settle();
    assert_eq!(run.verdicts(), vec![unbound(UnboundReason::ExecAmbiguous)]);
    assert!(run.binder.take_transitions().is_empty());
    // Same for a live incarnation whose pin dies during the query.
    let y = run.world.admit(T + 1, 1, 1, 1_000);
    run.world.retain(
        T + 1,
        1,
        1_000,
        1_000,
        false,
        Some(101),
        true,
        true,
        CallerLifecycle::Mapped,
    );
    run.world.answer(T + 1, 1, d, CookieQuery::Exited);
    run.read(vec![row(d, 9, 1, T + 1, 1_500)]);
    run.settle();
    assert_eq!(run.verdicts(), vec![bound(y)]);
    run.read(vec![row_on(d, 9, 2, T + 1, 1_600, 1)]);
    run.settle();
    assert_eq!(run.verdicts(), vec![unbound(UnboundReason::ExecAmbiguous)]);
    assert!(run.binder.take_transitions().is_empty());
}

#[test]
fn retained_lifetime_and_void_boundaries_are_exact() {
    // The strictness claims, both sides of every edge: admission `<=`
    // event binds, a retired `event < last_seen` binds, and exec/loss
    // `>=` admission voids.
    for (event_ns, binds) in [
        (999u64, false),
        (1_000, true),
        (1_399, true),
        (1_400, false),
    ] {
        let mut run = Run::new();
        let d = run.domain;
        let x = run.world.retain(
            T,
            0,
            1_000,
            1_400,
            true,
            Some(100),
            true,
            true,
            CallerLifecycle::Exited,
        );
        run.read(vec![row(d, 7, 1, T, event_ns)]);
        run.settle();
        let expected = if binds {
            bound(x)
        } else {
            unbound(UnboundReason::NoLiveCaller)
        };
        assert_eq!(run.verdicts(), vec![expected], "event {event_ns}");
    }
    // An exec at the admission voids; just before it binds.
    for (exec_ns, voids) in [(1_000u64, true), (999, false)] {
        let mut run = Run::new();
        let d = run.domain;
        let x = run.world.retain(
            T,
            0,
            1_000,
            2_000,
            true,
            Some(100),
            true,
            true,
            CallerLifecycle::Exited,
        );
        run.read(vec![row(d, 7, 1, T, 1_500)]);
        run.drain(&[(T, exec_ns)]);
        run.read(Vec::new());
        let expected = if voids {
            unbound(UnboundReason::ExecAfterAdmission)
        } else {
            bound(x)
        };
        assert_eq!(run.verdicts(), vec![expected], "exec {exec_ns}");
    }
    // A loss dated at the admission voids; a loss before it binds. The
    // loss is staged first (dated at the first health read): the check is
    // on the stamp, not on the staging order.
    for (first_seen_ns, voids) in [(1_010u64, true), (2_000, false)] {
        let mut run = Run::new();
        let d = run.domain;
        run.read_with_loss(Vec::new(), 3);
        let x = run.world.retain(
            T,
            0,
            first_seen_ns,
            3_000,
            true,
            Some(100),
            true,
            true,
            CallerLifecycle::Exited,
        );
        run.read(vec![row(d, 7, 1, T, 2_500)]);
        run.settle();
        let expected = if voids {
            unbound(UnboundReason::LifecycleLoss)
        } else {
            bound(x)
        };
        assert_eq!(run.verdicts(), vec![expected], "admission {first_seen_ns}");
    }
}

#[test]
fn a_cached_image_binds_rows_read_after_its_caller_exited() {
    let mut run = Run::new();
    let d = run.domain;
    let x = run.world.admit(T, 1, 0, 1_000);
    run.world.answer(T, 1, d, cookie(d, 7));
    run.read(vec![row_on(d, 7, 1, T, 1_500, 0)]);
    run.settle();
    assert_eq!(run.verdicts(), vec![bound(x)]);
    run.world.retire(T);
    let queries = run.world.queries;
    run.read(vec![row_on(d, 7, 1, T, 1_900, 1)]);
    assert_eq!(run.verdicts(), vec![bound(x)], "decided at once, exactly");
    assert_eq!(run.world.queries, queries, "a cached image costs no query");
}

#[test]
fn rows_sharing_a_batch_bind_through_the_decide_time_cache() {
    // Two rows of one image absorbed before either decides: the first
    // proves the image, the second binds through the decide-time
    // cache. Dropping that check refuses the second row, since the
    // incarnation already holds its exact image.
    let mut run = Run::new();
    let d = run.domain;
    let x = run.world.admit(T, 1, 0, 1_000);
    run.world.answer(T, 1, d, cookie(d, 7));
    run.read(vec![
        row_on(d, 7, 1, T, 1_500, 0),
        row_on(d, 7, 1, T, 1_600, 1),
    ]);
    assert!(run.verdicts().is_empty(), "no horizon yet");
    assert_eq!(
        run.world.queries, 2,
        "each row carries its own read-time query"
    );
    run.settle();
    assert_eq!(run.verdicts(), vec![bound(x), bound(x)]);
}

#[test]
fn discovery_loss_makes_binding_ambiguous() {
    // Ring loss detected after the admission.
    let mut run = Run::new();
    let d = run.domain;
    run.world.admit(T, 1, 0, 1_000);
    run.world.answer(T, 1, d, cookie(d, 7));
    run.read(vec![row(d, 7, 1, T, 1_500)]);
    run.drain(&[]);
    run.read_with_loss(Vec::new(), 3);
    assert_eq!(run.verdicts(), vec![unbound(UnboundReason::LifecycleLoss)]);

    // A malformed lifecycle record in the drain.
    let mut run = Run::new();
    let d = run.domain;
    run.world.admit(T, 1, 0, 1_000);
    run.world.answer(T, 1, d, cookie(d, 7));
    run.read(vec![row(d, 7, 1, T, 1_500)]);
    let mut failed = drained(d, &[], run.tick());
    failed.failure = Some("malformed record".into());
    run.binder.absorb_lifecycle(&failed);
    run.settle();
    assert_eq!(run.verdicts(), vec![unbound(UnboundReason::LifecycleLoss)]);

    // A loss detected before the admission cannot hide this image's exec.
    let mut run = Run::new();
    let d = run.domain;
    run.read_with_loss(Vec::new(), 3);
    let x = run.world.admit(T, 1, 0, 5_000);
    run.world.answer(T, 1, d, cookie(d, 7));
    run.read_with_loss(vec![row(d, 7, 1, T, 5_500)], 3);
    run.drain(&[]);
    run.read_with_loss(Vec::new(), 3);
    assert_eq!(run.verdicts(), vec![bound(x)]);
}

#[test]
fn unreadable_health_holds_rows_until_finish_then_they_stay_unbound() {
    let mut run = Run::new();
    let d = run.domain;
    run.world.admit(T, 1, 0, 1_000);
    run.world.answer(T, 1, d, cookie(d, 7));
    run.read(vec![row(d, 7, 1, T, 1_500)]);
    run.drain(&[]);
    run.read_domain(d, Vec::new(), None);
    assert!(run.verdicts().is_empty());
    assert_eq!(run.binder.census().pending, 1);
    run.binder.finish(d);
    assert_eq!(
        run.verdicts(),
        vec![unbound(UnboundReason::EvidenceIncomplete)]
    );
    assert_eq!(run.binder.census().pending, 0);
}

#[test]
fn equal_cookie_values_from_two_domains_never_join() {
    let mut run = Run::new();
    let inventory = run.domain;
    let detailed = NativeDomainId::mint();
    let x = run.world.admit(T, 1, 0, 1_000);
    run.world.answer(T, 1, inventory, cookie(inventory, 7));
    run.read(vec![row(inventory, 7, 1, T, 1_500)]);
    run.settle();
    assert_eq!(run.verdicts(), vec![bound(x)]);

    // The same ticket value in another domain: its query answers in that
    // domain only. Without a Detailed answer for this pin, no join.
    run.read_domain(detailed, vec![row(detailed, 7, 1, T, 1_600)], Some(0));
    run.binder.absorb_lifecycle(&drained(detailed, &[], 2_000));
    run.read_domain(detailed, Vec::new(), Some(0));
    assert_eq!(run.verdicts(), vec![unbound(UnboundReason::CookieMismatch)]);

    // A (defective) source that answers the Inventory ticket for a Detailed
    // query still never joins: the ticket carries its domain.
    run.world.answer(T, 1, detailed, cookie(inventory, 7));
    run.read_domain(detailed, vec![row_on(detailed, 7, 1, T, 1_700, 1)], Some(0));
    run.binder.absorb_lifecycle(&drained(detailed, &[], 2_100));
    run.read_domain(detailed, Vec::new(), Some(0));
    assert_eq!(run.verdicts(), vec![unbound(UnboundReason::CookieMismatch)]);
    assert_ne!(
        DomainCookie::scripted(inventory, 7),
        DomainCookie::scripted(detailed, 7)
    );
}

#[test]
fn a_row_recorded_before_the_admission_with_loss_in_its_window_never_binds() {
    // Fail-closed twin of the clean-window late bind: lifecycle evidence
    // lost strictly between the row (t0 1_015) and the admission (2_000)
    // voids the late window (an exec may hide in the loss), so the row
    // keeps BeforeAdmission. The second read's health (taken at 1_020)
    // dates the loss inside the window.
    let mut run = Run::new();
    let d = run.domain;
    run.world.admit(T, 1, 0, 2_000);
    run.world.answer(T, 1, d, cookie(d, 7));
    run.read(vec![row(d, 7, 1, T, 1_015)]);
    run.read_with_loss(Vec::new(), 3);
    run.settle();
    assert_eq!(
        run.verdicts(),
        vec![unbound(UnboundReason::BeforeAdmission)]
    );
}

#[test]
fn a_later_exec_sequence_of_the_ticket_makes_its_rows_ambiguous() {
    let mut run = Run::new();
    let d = run.domain;
    run.world.admit(T, 1, 0, 1_000);
    run.world.answer(T, 1, d, cookie(d, 7));
    // Contradictory evidence (two images after the admission and no exec
    // record): neither binds.
    run.read(vec![
        row_on(d, 7, 1, T, 1_500, 0),
        row_on(d, 7, 2, T, 1_600, 1),
    ]);
    run.settle();
    assert_eq!(
        run.verdicts(),
        vec![
            unbound(UnboundReason::ExecAmbiguous),
            unbound(UnboundReason::ExecAmbiguous)
        ]
    );
}

#[test]
fn an_earlier_image_seen_only_before_the_admission_does_not_compete() {
    let mut run = Run::new();
    let d = run.domain;
    let x = run.world.admit(T, 1, 0, 2_000);
    run.world.answer(T, 1, d, cookie(d, 7));
    run.drain(&[(T, 1_800)]);
    run.read(vec![
        row_on(d, 7, 1, T, 1_500, 0),
        row_on(d, 7, 2, T, 2_100, 1),
    ]);
    run.settle();
    assert_eq!(
        run.verdicts(),
        vec![unbound(UnboundReason::BeforeAdmission), bound(x)]
    );
}

#[test]
fn an_incarnation_binds_to_one_image_only() {
    let mut run = Run::new();
    let d = run.domain;
    let x = run.world.admit(T, 1, 0, 1_000);
    run.world.answer(T, 1, d, cookie(d, 7));
    run.read(vec![row(d, 7, 2, T, 1_500)]);
    run.settle();
    assert_eq!(run.verdicts(), vec![bound(x)]);
    // An older sequence of the same ticket read later is never X's image.
    run.read(vec![row_on(d, 7, 1, T, 1_600, 1)]);
    run.settle();
    assert_eq!(run.verdicts(), vec![unbound(UnboundReason::ExecAmbiguous)]);
    assert!(run.binder.take_transitions().is_empty());
}

#[test]
fn bounds_are_counted_never_silent() {
    let mut run = Run::with_limits(BinderLimits {
        pending: 1,
        cookies: 1,
        exec_tgids: 1,
    });
    let d = run.domain;
    run.world.admit(T, 1, 0, 1_000);
    run.world.answer(T, 1, d, cookie(d, 7));
    run.read(vec![
        row_on(d, 7, 1, T, 1_500, 0),
        row_on(d, 8, 1, T, 1_500, 1),
    ]);
    assert_eq!(
        run.verdicts(),
        vec![unbound(UnboundReason::Capacity)],
        "a second waiting row past the pending bound"
    );
    run.settle();
    assert_eq!(run.verdicts().len(), 1);
    run.read(vec![row_on(d, 9, 1, T, 1_500, 2)]);
    assert_eq!(
        run.verdicts(),
        vec![unbound(UnboundReason::Capacity)],
        "a second ticket past the cookie bound"
    );
    // The pending bound on its own.
    let mut waiting = Run::with_limits(BinderLimits {
        pending: 1,
        cookies: 10,
        exec_tgids: 10,
    });
    let w = waiting.domain;
    waiting.read(vec![
        row_on(w, 7, 1, T, 1_500, 0),
        row_on(w, 8, 1, T, 1_500, 1),
    ]);
    assert_eq!(waiting.verdicts(), vec![unbound(UnboundReason::Capacity)]);
    assert_eq!(waiting.binder.census().pending, 1);
    // An exec the full table cannot remember counts as a loss.
    let x = run.world.admit(T + 1, 1, 1, 3_000);
    run.world.answer(T + 1, 1, d, cookie(d, 7));
    run.drain(&[(T + 2, 1_000), (T + 3, 3_100)]);
    run.read(vec![row(d, 7, 3, T + 1, 3_500)]);
    run.settle();
    assert_eq!(run.verdicts(), vec![unbound(UnboundReason::LifecycleLoss)]);
    let _ = x;
}

#[test]
fn the_census_counts_every_row_once() {
    let mut run = Run::new();
    let d = run.domain;
    let x = run.world.admit(T, 1, 0, 1_000);
    run.world.answer(T, 1, d, cookie(d, 7));
    let mut batch = read_at(
        d,
        vec![
            row_on(d, 7, 1, T, 1_500, 0),
            row_on(d, 5, 1, T + 9, 1_500, 1),
        ],
        900,
        Some(0),
    );
    batch
        .integrity
        .push(crate::attach::capture::WitnessIntegrity {
            key: p11scope_ebpf_common::inventory_callers::CallerObjectKey {
                image: ImageIdentity {
                    task_cookie: 1,
                    exec_id: 1,
                },
                object_id: 0,
                reserved: 0,
            },
            value: None,
            reason: "scripted".into(),
        });
    let World {
        live,
        retained,
        answers,
        queries,
        lookups,
    } = &mut run.world;
    run.binder.absorb_witnesses(
        &batch,
        &Lookup(live, retained, lookups),
        &mut AnswerTable { answers, queries },
    );
    assert_eq!(run.binder.census().pending, 2);
    run.settle();
    assert_eq!(
        run.verdicts(),
        vec![bound(x), unbound(UnboundReason::NoLiveCaller)]
    );
    let census = run.binder.census();
    assert_eq!(census.rows, 2);
    assert_eq!(census.bound, 1);
    assert_eq!(census.unbound_total(), 1);
    assert_eq!(census.unbound[&UnboundReason::NoLiveCaller], 1);
    assert_eq!(census.integrity, 1);
    assert_eq!(census.pending, 0);
}

impl Run {
    /// One scan pass that started at `start_ns` and found `callers`
    /// unchanged since their admission.
    fn revalidate(&mut self, start_ns: u64, callers: &[CallerId]) {
        let domain = self.domain;
        self.binder
            .note_revalidation(domain, start_ns, callers.iter().copied().collect());
    }
}

/// C1 (C4 review): the exact interleaving. X is admitted at 100 (foo maps
/// M); T execs bar at 150, before the exec tracepoint is attached, so no
/// record exists; activation at 200; bar calls M at 210 under the same
/// ticket. The cookie query answers C: without the coverage gate the row
/// joined X and cached `(C, E+1) -> X`.
#[test]
fn a_pre_activation_exec_to_another_binary_never_joins() {
    let mut run = Run::covered_from(200);
    let d = run.domain;
    let x = run.world.admit(T, 1, 0, 100);
    run.world.answer(T, 1, d, cookie(d, 7));
    run.read(vec![row_on(d, 7, 2, T, 210, 0)]);
    run.settle();
    assert!(
        run.verdicts().is_empty(),
        "X predates exec coverage: its rows wait for the revalidation pass"
    );
    assert_eq!(run.binder.census().pending, 1);
    assert!(run.binder.revalidation_due(150).is_empty());
    assert_eq!(run.binder.revalidation_due(250), vec![(d, 200)]);
    // Coverage never restarts within a domain: the first report holds.
    run.binder
        .note_exec_coverage(ExecCoverage::scripted(d, 900));
    assert_eq!(run.binder.revalidation_due(250), vec![(d, 200)]);

    // A pass that started before the coverage start proves nothing.
    run.revalidate(150, &[x]);
    run.settle();
    assert!(run.verdicts().is_empty());

    // The qualifying pass saw bar's exe: X failed revalidation (the scan
    // lane retired it as exec'd and admitted bar's incarnation Y).
    run.revalidate(250, &[]);
    assert_eq!(
        run.verdicts(),
        vec![unbound(UnboundReason::ExecCoverageGap)]
    );
    assert!(
        run.binder.revalidation_due(300).is_empty(),
        "first pass only"
    );
    // A later pass never overrides the first one's verdict.
    run.revalidate(260, &[x]);
    run.read(vec![row_on(d, 7, 2, T, 255, 2)]);
    run.settle();
    assert_eq!(
        run.verdicts(),
        vec![unbound(UnboundReason::ExecCoverageGap)]
    );
    run.world.retire(T);
    let y = run.world.admit(T, 1, 1, 250);

    // Nothing was cached for X: every row of the image binds to Y, the
    // incarnation admitted after coverage began, the two earlier ones too.
    run.read(vec![row_on(d, 7, 2, T, 260, 1)]);
    run.settle();
    assert_eq!(run.verdicts(), vec![bound(y); 3]);
}

/// C1 named boundary: a re-exec of the same binary before activation keeps
/// the pin, start time and exe identity the pass compares, so the image is
/// treated as the same incarnation (as the scan lane already treats it).
/// An exec after the coverage start still splits by exec ID.
#[test]
fn a_same_binary_re_exec_before_activation_is_the_named_boundary() {
    let mut run = Run::covered_from(200);
    let d = run.domain;
    let x = run.world.admit(T, 1, 0, 100);
    run.world.answer(T, 1, d, cookie(d, 7));
    // Exec sequence 2: the unrecorded same-binary re-exec at 150.
    run.read(vec![row_on(d, 7, 2, T, 210, 0)]);
    run.settle();
    run.revalidate(250, &[x]);
    assert_eq!(run.verdicts(), vec![bound(x)]);

    // A recorded re-exec after the coverage start splits.
    run.drain(&[(T, 300)]);
    run.read(vec![row_on(d, 7, 3, T, 310, 1)]);
    run.settle();
    assert_eq!(run.verdicts(), vec![unbound(UnboundReason::ExecTransition)]);
    assert_eq!(run.binder.take_transitions().len(), 1);
}

#[test]
fn an_incarnation_admitted_at_or_after_the_coverage_start_never_waits() {
    let mut run = Run::covered_from(200);
    let d = run.domain;
    let x = run.world.admit(T, 1, 0, 200);
    run.world.answer(T, 1, d, cookie(d, 7));
    run.read(vec![row(d, 7, 1, T, 210)]);
    run.settle();
    assert_eq!(run.verdicts(), vec![bound(x)], "no pass needed");
}

#[test]
fn rows_awaiting_revalidation_or_without_known_coverage_are_coverage_gaps() {
    // The capture ended before any qualifying pass.
    let mut run = Run::covered_from(200);
    let d = run.domain;
    run.world.admit(T, 1, 0, 100);
    run.world.answer(T, 1, d, cookie(d, 7));
    run.read(vec![row(d, 7, 1, T, 210)]);
    run.settle();
    run.binder.finish(d);
    assert_eq!(
        run.verdicts(),
        vec![unbound(UnboundReason::ExecCoverageGap)]
    );

    // A domain whose coverage start was never reported: nothing predating
    // a revalidation is eligible, and no pass can qualify.
    let mut run = Run::new();
    let unknown = NativeDomainId::mint();
    run.world.admit(T, 1, 0, 100);
    run.world.answer(T, 1, unknown, cookie(unknown, 7));
    run.read_domain(unknown, vec![row(unknown, 7, 1, T, 210)], Some(0));
    let at = run.tick();
    run.binder.absorb_lifecycle(&drained(unknown, &[], at));
    run.read_domain(unknown, Vec::new(), Some(0));
    assert_eq!(
        run.verdicts(),
        vec![unbound(UnboundReason::ExecCoverageGap)]
    );
    assert!(
        run.binder
            .revalidation_due(u64::MAX - 1)
            .iter()
            .all(|(domain, _)| *domain != unknown),
        "no pass can qualify without a coverage start"
    );
}
