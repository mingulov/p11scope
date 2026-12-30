
impl ExitFirstLive {
    fn new(containing: bool) -> Self {
        Self {
            pin: (T, 1),
            caller: CallerId(0),
            live: std::cell::Cell::new(true),
            scan_calls: std::cell::Cell::new(0),
            containing,
        }
    }
}

impl CallerLookup<Pin> for ExitFirstLive {
    fn live_caller(&self, pid: u32) -> Option<LiveCaller<'_, Pin>> {
        (pid == T && self.live.get()).then_some(LiveCaller {
            id: self.caller,
            first_seen_ns: 2_000,
            unchanged_ns: Some(2_000),
            pin: &self.pin,
        })
    }

    fn exit_witnessed_caller(&self, pid: u32, event_ns: u64) -> Option<RetainedCaller> {
        self.scan_calls.set(self.scan_calls.get() + 1);
        (pid == T && event_ns == 1_500).then_some(RetainedCaller {
            id: CallerId(7),
            first_seen_ns: if self.containing { 1_000 } else { 1_600 },
            last_seen_ns: 1_800,
            retired: true,
            start_time: Some(100),
            exe_present: true,
            exec_observed: true,
            lifecycle: CallerLifecycle::Exited,
        })
    }
}

fn absorb_exit_first_scene(
    binder: &mut NativeBinder,
    domain: NativeDomainId,
    lookup: &ExitFirstLive,
    rows: Vec<WitnessRow>,
    at_ns: u64,
    answers: &HashMap<(Pin, NativeDomainId), CookieQuery>,
    queries: &mut usize,
) {
    binder.absorb_witnesses(
        &read_at(domain, rows, at_ns, Some(0)),
        lookup,
        &mut AnswerTable { answers, queries },
    );
}

fn exit_first_binder(domain: NativeDomainId) -> NativeBinder {
    let mut binder = NativeBinder::new(BinderLimits::default());
    binder.set_exit_clocks_comparable(false);
    binder.note_exec_coverage(ExecCoverage::scripted(domain, 0));
    binder
}

#[test]
fn incomparable_clocks_do_not_order_the_read_exit_first_gate() {
    // Killing test for the read-path comparison itself: the live
    // incarnation numerically postdates the row, but that ordering is
    // meaningless here, so the exit scan never runs. An out-of-interval
    // scan answer isolates this gate from retained-candidate acceptance.
    let domain = NativeDomainId::mint();
    let mut binder = exit_first_binder(domain);
    let lookup = ExitFirstLive::new(false);
    let mut answers = HashMap::new();
    answers.insert(((T, 1), domain), cookie(domain, 7));
    let mut queries = 0;
    absorb_exit_first_scene(
        &mut binder,
        domain,
        &lookup,
        vec![row(domain, 7, 1, T, 1_500)],
        1_000,
        &answers,
        &mut queries,
    );
    assert_eq!(lookup.scan_calls.get(), 0);
    assert_eq!(queries, 1);
    binder.absorb_lifecycle(&drained(domain, &[], 3_000));
    absorb_exit_first_scene(
        &mut binder,
        domain,
        &lookup,
        Vec::new(),
        4_000,
        &answers,
        &mut queries,
    );
    assert_eq!(
        binder
            .take_decisions()
            .into_iter()
            .map(|d| d.binding)
            .collect::<Vec<_>>(),
        vec![unbound(UnboundReason::ClocksIncomparable)]
    );
}

#[test]
fn incomparable_clocks_do_not_accept_a_read_retained_interval() {
    // Killing test for retained-interval acceptance on the read path: a
    // numerically containing interval is still meaningless, so the live
    // query proceeds and the row reaches the typed clock refusal.
    let domain = NativeDomainId::mint();
    let mut binder = exit_first_binder(domain);
    let lookup = ExitFirstLive::new(true);
    let mut answers = HashMap::new();
    answers.insert(((T, 1), domain), cookie(domain, 7));
    let mut queries = 0;
    absorb_exit_first_scene(
        &mut binder,
        domain,
        &lookup,
        vec![row(domain, 7, 1, T, 1_500)],
        1_000,
        &answers,
        &mut queries,
    );
    assert_eq!(lookup.scan_calls.get(), 0);
    assert_eq!(queries, 1);
    binder.absorb_lifecycle(&drained(domain, &[], 3_000));
    absorb_exit_first_scene(
        &mut binder,
        domain,
        &lookup,
        Vec::new(),
        4_000,
        &answers,
        &mut queries,
    );
    assert_eq!(
        binder
            .take_decisions()
            .into_iter()
            .map(|d| d.binding)
            .collect::<Vec<_>>(),
        vec![unbound(UnboundReason::ClocksIncomparable)]
    );
}

#[test]
fn incomparable_clocks_do_not_order_the_resight_exit_first_gate() {
    // The re-sight half of the same routing seam: the first read has no
    // live caller and owes an attempt. When the live successor appears,
    // incomparable clocks must not order it after the row to select the
    // exit scan ahead of the live query.
    let domain = NativeDomainId::mint();
    let mut binder = exit_first_binder(domain);
    let lookup = ExitFirstLive::new(true);
    lookup.live.set(false);
    let mut answers = HashMap::new();
    answers.insert(((T, 1), domain), cookie(domain, 7));
    let mut queries = 0;
    absorb_exit_first_scene(
        &mut binder,
        domain,
        &lookup,
        vec![row(domain, 7, 1, T, 1_500)],
        1_000,
        &answers,
        &mut queries,
    );
    assert_eq!(queries, 0);
    // The first no-live read also consults the retained fallback; this
    // test isolates the later re-sight comparison by zeroing that count.
    lookup.scan_calls.set(0);
    lookup.live.set(true);
    absorb_exit_first_scene(
        &mut binder,
        domain,
        &lookup,
        Vec::new(),
        2_000,
        &answers,
        &mut queries,
    );
    assert_eq!(lookup.scan_calls.get(), 0);
    assert_eq!(queries, 1);
    binder.absorb_lifecycle(&drained(domain, &[], 3_000));
    assert_eq!(
        binder
            .take_decisions()
            .into_iter()
            .map(|d| d.binding)
            .collect::<Vec<_>>(),
        vec![unbound(UnboundReason::ClocksIncomparable)]
    );
}

#[test]
fn retained_candidate_requires_comparable_clocks_for_interval_containment() {
    // Direct killing test for the shared interval predicate: identical
    // scan-time identity and lifetime are eligible only when the event
    // and interval clocks are comparable.
    let candidate = RetainedCaller {
        id: CallerId(7),
        first_seen_ns: 1_000,
        last_seen_ns: 2_000,
        retired: true,
        start_time: Some(100),
        exe_present: true,
        exec_observed: true,
        lifecycle: CallerLifecycle::Exited,
    };
    assert!(retained_candidate(&candidate, 1_500, true));
    assert!(!retained_candidate(&candidate, 1_500, false));
}

#[test]
fn current_and_expected_binding_proofs_require_comparable_clocks() {
    // Current-image proof is separate from the historical row decision:
    // it too compares hook evidence with admission stamps. A proof made
    // while comparable is revoked for new use once the clocks become
    // incomparable, and a fresh sighting refuses with the new reason.
    let mut run = Run::new();
    let d = run.domain;
    let caller = run.world.admit(T, 1, 0, 1_000);
    run.world.answer(T, 1, d, cookie(d, 7));
    run.read(vec![row(d, 7, 1, T, 1_500)]);
    run.settle();
    assert_eq!(run.verdicts(), vec![bound(caller)]);
    let request = CurrentBindingRequest {
        caller,
        pid: T,
        image: DomainCookie::scripted(d, 7),
        exec_id: 1,
    };
    {
        let lookup = Lookup(&run.world.live, &run.world.retained, &run.world.lookups);
        assert!(
            run.binder
                .expected_owner_image(d, caller, T, &lookup)
                .is_some()
        );
    }
    let sighting = {
        let lookup = Lookup(&run.world.live, &run.world.retained, &run.world.lookups);
        let mut identity = AnswerTable {
            answers: &run.world.answers,
            queries: &mut run.world.queries,
        };
        run.binder
            .sight_current_binding_at(request, &lookup, &mut identity, || Some(2_000))
            .expect("comparable current sighting")
    };
    assert!(matches!(
        run.binder.check_current_binding(&sighting),
        CurrentBindingCheck::Pending
    ));
    run.binder.set_exit_clocks_comparable(false);
    {
        let lookup = Lookup(&run.world.live, &run.world.retained, &run.world.lookups);
        assert!(
            run.binder
                .expected_owner_image(d, caller, T, &lookup)
                .is_none()
        );
    }
    assert!(matches!(
        run.binder.check_current_binding(&sighting),
        CurrentBindingCheck::Rejected(UnboundReason::ClocksIncomparable)
    ));
    let lookup = Lookup(&run.world.live, &run.world.retained, &run.world.lookups);
    let mut identity = AnswerTable {
        answers: &run.world.answers,
        queries: &mut run.world.queries,
    };
    assert!(matches!(
        run.binder
            .sight_current_binding_at(request, &lookup, &mut identity, || Some(2_100)),
        Err(UnboundReason::ClocksIncomparable)
    ));
}

#[test]
fn metadata_binding_requires_exit_clock_comparability() {
    // Display-only metadata uses the same hook-vs-admission vetoes. Its
    // separate opt-in qualification is not a bypass of the binder's
    // comparability gate.
    let mut run = Run::new();
    run.binder.metadata_clock_qualified = true;
    let d = run.domain;
    let caller = run.world.admit(T, 1, 0, 1_000);
    let record = metadata_record(caller, T, 1_000);
    run.world.answer(T, 1, d, cookie(d, 7));
    run.read(vec![row(d, 7, 1, T, 1_500)]);
    run.settle();
    assert!(run.binder.metadata_key(&record).is_some());
    run.binder.set_exit_clocks_comparable(false);
    assert!(run.binder.metadata_key(&record).is_none());
}

#[test]
fn an_incomplete_drain_never_covers_a_read() {
    let mut run = Run::new();
    let d = run.domain;
    run.world.admit(T, 1, 0, 1_000);
    run.world.answer(T, 1, d, cookie(d, 7));
    run.read(vec![row(d, 7, 1, T, 1_500)]);
    let mut partial = drained(d, &[], run.tick());
    partial.record_bound_reached = true;
    run.binder.absorb_lifecycle(&partial);
    run.read(Vec::new());
    assert!(
        run.verdicts().is_empty(),
        "a drain that stopped at its record bound proves nothing about later records"
    );
    let mut late = drained(d, &[], run.tick());
    late.deadline_reached = true;
    run.binder.absorb_lifecycle(&late);
    assert!(run.verdicts().is_empty(), "nor one that hit its deadline");
}

/// The race the horizon closes: an exec before the row's insertion whose
/// record is still in the ring when the row is read.
#[test]
fn an_exec_record_drained_after_the_read_still_blocks_the_row() {
    let mut run = Run::new();
    let d = run.domain;
    run.world.admit(T, 1, 0, 1_000);
    run.world.answer(T, 1, d, cookie(d, 7));
    run.read(vec![row(d, 7, 2, T, 1_600)]);
    run.drain(&[(T, 1_550)]);
    run.read(Vec::new());
    assert_eq!(
        run.verdicts(),
        vec![unbound(UnboundReason::ExecAfterAdmission)]
    );
}

#[test]
fn same_binary_re_exec_splits_by_exec_id() {
    let mut run = Run::new();
    let d = run.domain;
    let x = run.world.admit(T, 1, 0, 1_000);
    run.world.answer(T, 1, d, cookie(d, 7));
    run.read(vec![row_on(d, 7, 1, T, 1_500, 0)]);
    run.settle();
    assert_eq!(run.verdicts(), vec![bound(x)]);

    // A leader exec of the same binary: same ticket, exec sequence 2. The
    // scan lane cannot see it (same exe identity), so X stays live.
    run.drain(&[(T, 2_000)]);
    run.read(vec![row_on(d, 7, 2, T, 2_100, 1)]);
    run.settle();
    assert_eq!(run.verdicts(), vec![unbound(UnboundReason::ExecTransition)]);
    let transitions = run.binder.take_transitions();
    assert_eq!(transitions.len(), 1);
    assert_eq!(transitions[0].caller(), x);
    assert_eq!(transitions[0].pid(), T);
    assert_eq!(
        transitions[0].old(),
        Some((DomainCookie::scripted(d, 7), 1))
    );
    assert_eq!(
        transitions[0].new_image(),
        Some((DomainCookie::scripted(d, 7), 2))
    );

    // The old image's rows still bind to X, at once (cached exact image).
    run.read(vec![row_on(d, 7, 1, T, 2_200, 2)]);
    assert_eq!(run.verdicts(), vec![bound(x)]);

    // The coordinator retired X and minted its successor.
    let successor = run.world.admit(T, 1, 1, 2_500);
    run.read(vec![row_on(d, 7, 2, T, 2_600, 3)]);
    run.settle();
    // The row that proved the exec is its own too.
    assert_eq!(run.verdicts(), vec![bound(successor), bound(successor)]);
    assert!(run.binder.take_transitions().is_empty());
    // Both images keep their incarnations.
    run.read(vec![
        row_on(d, 7, 1, T, 2_700, 4),
        row_on(d, 7, 2, T, 2_700, 5),
    ]);
    assert_eq!(run.verdicts(), vec![bound(x), bound(successor)]);
}

#[test]
fn different_binary_exec_binds_each_image_to_its_own_incarnation() {
    let mut run = Run::new();
    let d = run.domain;
    let x = run.world.admit(T, 1, 0, 1_000);
    run.world.answer(T, 1, d, cookie(d, 7));
    run.read(vec![row_on(d, 7, 1, T, 1_500, 0)]);
    run.settle();
    assert_eq!(run.verdicts(), vec![bound(x)]);
    // The exe changed: the scan lane retired X and admitted X' at 2_400
    // (same pin: same process, same ticket after a leader exec).
    run.world.retire(T);
    let successor = run.world.admit(T, 1, 1, 2_400);
    run.drain(&[(T, 2_000)]);
    run.read(vec![
        row_on(d, 7, 2, T, 2_100, 1), // the new image, before X' was admitted
        row_on(d, 7, 2, T, 2_500, 2), // after
    ]);
    run.settle();
    // The pre-admission row's window is clean (the only exec sits at
    // 2_000, before the row), so it late-binds its own incarnation too.
    assert_eq!(run.verdicts(), vec![bound(successor), bound(successor)]);
    assert!(
        run.binder.take_transitions().is_empty(),
        "the scan lane already split; the binder proves nothing new"
    );
}

#[test]
fn nonleader_exec_makes_the_cookie_mismatch_and_the_row_unbound() {
    let mut run = Run::new();
    let d = run.domain;
    run.world.admit(T, 1, 0, 1_000);
    // A nonleader exec replaced the leader task: the pidfd now answers no
    // ticket (the new leader never entered an endpoint) ...
    run.world.answer(T, 1, d, CookieQuery::NoCookie);
    run.read(vec![row(d, 7, 1, T, 1_500)]);
    run.settle();
    assert_eq!(run.verdicts(), vec![unbound(UnboundReason::CookieMismatch)]);
    // ... or a new one, which the old leader's rows never equal.
    run.world.answer(T, 1, d, cookie(d, 8));
    run.read(vec![row_on(d, 7, 1, T, 1_600, 1)]);
    run.settle();
    assert_eq!(run.verdicts(), vec![unbound(UnboundReason::CookieMismatch)]);
}

#[test]
fn a_changed_leader_under_a_bound_incarnation_is_a_transition() {
    let mut run = Run::new();
    let d = run.domain;
    let x = run.world.admit(T, 1, 0, 1_000);
    run.world.answer(T, 1, d, cookie(d, 7));
    run.read(vec![row(d, 7, 1, T, 1_500)]);
    run.settle();
    assert_eq!(run.verdicts(), vec![bound(x)]);
    // Nonleader exec: the held pidfd now answers ticket 8, and the new
    // leader's row carries it. The record of that exec was lost, so only
    // the ticket change proves it.
    run.world.answer(T, 1, d, cookie(d, 8));
    run.read(vec![row_on(d, 8, 1, T, 2_100, 1)]);
    run.settle();
    assert_eq!(run.verdicts(), vec![unbound(UnboundReason::ExecTransition)]);
    let transitions = run.binder.take_transitions();
    assert_eq!(transitions.len(), 1);
    assert_eq!(transitions[0].caller(), x);
}

#[test]
fn pid_reuse_produces_a_different_cookie_and_an_unbound_row() {
    let mut run = Run::new();
    let d = run.domain;
    // The original process (ticket 7) exited; its pid now names another
    // process, admitted at 1_000, holding ticket 9.
    run.world.admit(T, 2, 3, 1_000);
    run.world.answer(T, 2, d, cookie(d, 9));
    run.read(vec![row(d, 7, 1, T, 1_500)]);
    run.settle();
    assert_eq!(run.verdicts(), vec![unbound(UnboundReason::CookieMismatch)]);
}

#[test]
fn exit_before_the_poll_leaves_the_row_unbound() {
    // Ambiguous only: the retained incarnation's lifetime does not hold
    // the row, so no unambiguous binding exists. The unambiguous twin
    // below binds.
    let mut run = Run::new();
    let d = run.domain;
    // Retired at 1_400; the row at 1_500 is after the observed exit.
    run.world.retain(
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
    run.read(vec![row(d, 7, 1, T, 1_500)]);
    run.settle();
    assert_eq!(run.verdicts(), vec![unbound(UnboundReason::NoLiveCaller)]);
    // Exit during the query, with the row before the admission.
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
    run.read(vec![row(d, 9, 1, T + 1, 900)]);
    run.settle();
    assert_eq!(run.verdicts(), vec![unbound(UnboundReason::CallerExited)]);
}

#[test]
fn exit_before_the_poll_binds_the_unambiguous_retained_row() {
    // Bound twin: exactly one retained incarnation holds the tgid, the
    // row falls inside its lifetime, and no exec or reuse is recorded.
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
    // Exit during the query: the live incarnation still binds through
    // its retained identity.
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
}

#[test]
fn incomparable_exit_clocks_after_the_read_leave_the_retained_row_unbound() {
    // The clocks-comparable gate is read at decision time: a row read
    // while comparable but decided after the clocks went incomparable
    // stays unbound (its exec/loss orderings are meaningless). Kills the
    // mutant that drops the `!clocks_comparable` early return.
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
    run.binder.set_exit_clocks_comparable(false);
    run.settle();
    assert_eq!(run.verdicts(), vec![unbound(UnboundReason::NoLiveCaller)]);
}

#[test]
fn pid_reuse_leaves_the_retained_row_unbound() {
    // Two retained incarnations hold the tgid (a PID reuse): even though
    // the row falls inside the first lifetime, the match is ambiguous.
    let mut run = Run::new();
    let d = run.domain;
    run.world.retain(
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
    run.world.retain(
        T,
        2,
        1_600,
        1_600,
        true,
        Some(200),
        true,
        true,
        CallerLifecycle::Exited,
    );
    run.read(vec![row(d, 7, 1, T, 1_200)]);
    run.settle();
    assert_eq!(run.verdicts(), vec![unbound(UnboundReason::NoLiveCaller)]);
    // A live successor plus a retired predecessor is likewise ambiguous
    // when the live pin dies during the query.
    run.world.admit(T + 1, 2, 3, 1_600);
    run.world.retain(
        T + 1,
        1,
        1_000,
        1_400,
        true,
        Some(101),
        true,
        true,
        CallerLifecycle::Exited,
    );
    run.world.retain(
        T + 1,
        3,
        1_600,
        1_600,
        false,
        Some(201),
        true,
        true,
        CallerLifecycle::Mapped,
    );
    run.world.answer(T + 1, 2, d, CookieQuery::Exited);
    run.read(vec![row(d, 9, 1, T + 1, 1_200)]);
    run.settle();
    assert_eq!(run.verdicts(), vec![unbound(UnboundReason::CallerExited)]);
}

#[test]
fn unproven_retained_identity_leaves_the_row_unbound_in_both_modes() {
    // Every identity check rejects on its own, in NoLiveCaller mode (no
    // live incarnation) and in CallerExited mode (the live pin dies
    // during the query): no start time, no exe, no exe with an observed
    // detector, exe without an observed exec detector, unknown
    // lifecycle, exec-retired lifecycle. The no-exe-with-detector row
    // isolates `exe_present` (a commit path records the detector
    // without an exe baseline); the lifecycle rows pin the filter
    // exhaustively (a live mirror carries Mapped in production); the
    // row keeps its live-miss gap.
    let cases: [(&str, Option<u64>, bool, bool, CallerLifecycle); 6] = [
        ("no start time", None, true, true, CallerLifecycle::Exited),
        ("no exe", Some(100), false, false, CallerLifecycle::Exited),
        (
            "no exe with an observed detector",
            Some(100),
            false,
            true,
            CallerLifecycle::Exited,
        ),
        (
            "exe without an observed exec detector",
            Some(100),
            true,
            false,
            CallerLifecycle::Exited,
        ),
        (
            "unknown lifecycle",
            Some(100),
            true,
            true,
            CallerLifecycle::Unknown,
        ),
        (
            "exec-retired lifecycle",
            Some(100),
            true,
            true,
            CallerLifecycle::ExecRetired,
        ),
    ];
    for (name, start_time, exe_present, exec_observed, lifecycle) in cases {
        // NoLiveCaller mode: one retired holder with the lifetime.
        let mut run = Run::new();
        let d = run.domain;
        run.world.retain(
            T,
            0,
            1_000,
            2_000,
            true,
            start_time,
            exe_present,
            exec_observed,
            lifecycle,
        );
        run.read(vec![row(d, 7, 1, T, 1_500)]);
        run.settle();
        assert_eq!(
            run.verdicts(),
            vec![unbound(UnboundReason::NoLiveCaller)],
            "{name} (no live caller)"
        );
        // CallerExited mode: the live incarnation's pin dies mid-query.
        let mut run = Run::new();
        let d = run.domain;
        run.world.admit(T + 1, 1, 1, 1_000);
        run.world.retain(
            T + 1,
            1,
            1_000,
            1_000,
            false,
            start_time,
            exe_present,
            exec_observed,
            lifecycle,
        );
        run.world.answer(T + 1, 1, d, CookieQuery::Exited);
        run.read(vec![row(d, 9, 1, T + 1, 1_500)]);
        run.settle();
        assert_eq!(
            run.verdicts(),
            vec![unbound(UnboundReason::CallerExited)],
            "{name} (caller exited)"
        );
    }
}

#[test]
fn exec_between_admission_and_read_leaves_the_retained_row_unbound() {
    // One retained incarnation holds the tgid and the lifetime, but an
    // exec record at/after the admission voids the retained identity.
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
    run.drain(&[(T, 1_600)]);
    run.read(Vec::new());
    assert_eq!(
        run.verdicts(),
        vec![unbound(UnboundReason::ExecAfterAdmission)]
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
    run.read(vec![row(d, 9, 1, T + 1, 1_500)]);
    run.drain(&[(T + 1, 1_600)]);
    run.read(Vec::new());
    assert_eq!(
        run.verdicts(),
        vec![unbound(UnboundReason::ExecAfterAdmission)]
    );
}

#[test]
fn a_later_holder_without_a_recorded_reuse_does_not_void_the_retained_binding() {
    // The holder count is evaluated once, when the row is read: a second
    // holder admitted fresh after the noticed exit — no reuse recorded,
    // the old exit was proven clean and the successor came later — leaves
    // the unambiguous binding in place. Under PID scope the kernel binds
    // the probes to the original task, so the row is still its use. The
    // reuse twins below script a recorded turnover instead.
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
    // The old exit is noticed at 2_000; the pid is admitted fresh after.
    run.world.retain(
        T,
        2,
        2_100,
        2_100,
        true,
        Some(200),
        true,
        true,
        CallerLifecycle::Exited,
    );
    run.settle();
    assert_eq!(run.verdicts(), vec![bound(x)]);
}

#[test]
fn an_exit_snapshot_decides_only_against_a_validator() {
    // Binder-level contract for the kernel-witnessed exit path: the
    // read-time snapshot binds only when a validator still resolves
    // the row to the same holder at decide time. Without a validator
    // the row keeps its live-miss gap; with a matching one it binds.
    struct ExitOnly;
    impl CallerLookup<Pin> for ExitOnly {
        fn live_caller(&self, _pid: u32) -> Option<LiveCaller<'_, Pin>> {
            None
        }

        fn exit_witnessed_caller(&self, pid: u32, event_ns: u64) -> Option<RetainedCaller> {
            (pid == T && event_ns == 1_500).then_some(RetainedCaller {
                id: CallerId(7),
                first_seen_ns: 1_000,
                last_seen_ns: 2_000,
                retired: true,
                start_time: Some(100),
                exe_present: true,
                exec_observed: true,
                lifecycle: CallerLifecycle::Exited,
            })
        }
    }

    struct Holder7;
    impl ExitWitnessValidator for Holder7 {
        fn current_holder(&self, pid: u32, event_ns: u64) -> Option<CallerId> {
            (pid == T && event_ns == 1_500).then_some(CallerId(7))
        }
    }

    fn absorb(run: &mut Run, batch: &WitnessBatch, validator: Option<&dyn ExitWitnessValidator>) {
        let lookup = ExitOnly;
        let answers = HashMap::new();
        let mut queries = 0usize;
        let mut identity = AnswerTable {
            answers: &answers,
            queries: &mut queries,
        };
        run.binder
            .absorb_witnesses_with_validator(batch, &lookup, &mut identity, validator);
    }

    // Without a validator the snapshot never binds.
    let mut run = Run::new();
    let d = run.domain;
    let at = run.tick();
    absorb(
        &mut run,
        &read_at(d, vec![row(d, 7, 1, T, 1_500)], at, Some(0)),
        None,
    );
    run.settle();
    assert_eq!(run.verdicts(), vec![unbound(UnboundReason::NoLiveCaller)]);

    // With a validator resolving to the same holder it binds.
    let mut run = Run::new();
    let d = run.domain;
    let at = run.tick();
    absorb(
        &mut run,
        &read_at(d, vec![row(d, 7, 1, T, 1_500)], at, Some(0)),
        Some(&Holder7),
    );
    let at = run.tick();
    run.binder
        .absorb_lifecycle_with_validator(&drained(d, &[], at), Some(&Holder7));
    let at = run.tick();
    absorb(
        &mut run,
        &read_at(d, Vec::new(), at, Some(0)),
        Some(&Holder7),
    );
    assert_eq!(run.verdicts(), vec![bound(CallerId(7))]);
}

/// A program starts another one after its call: the call stays its own. One
/// that is recorded before the call leaves open which of the two called.
#[test]
fn an_exec_after_the_first_call_does_not_unbind_the_row() {
    for (execs, whose) in [
        (&[1_600][..], None),
        (&[1_600, 1_700], Some(UnboundReason::ExecAfterAdmission)),
        (&[900, 1_600], None),
        (&[1_400, 1_600], Some(UnboundReason::ExecAfterAdmission)),
        (&[1_600, 1_400], Some(UnboundReason::ExecAfterAdmission)),
        (&[1_400], Some(UnboundReason::ExecAfterAdmission)),
    ] {
        let mut run = Run::new();
        let d = run.domain;
        let x = run.world.admit(T, 1, 0, 1_000);
        run.world.answer(T, 1, d, cookie(d, 7));
        run.read(vec![row(d, 7, 1, T, 1_500)]);
        let records: Vec<_> = execs.iter().map(|at| (T, *at)).collect();
        run.drain(&records);
        run.read(Vec::new());
        // Only the last two starts are kept: with two after the call, an
        // earlier one is not ruled out.
        let want = whose.map_or(bound(x), unbound);
        assert_eq!(run.verdicts(), vec![want], "{execs:?}");
    }
}
