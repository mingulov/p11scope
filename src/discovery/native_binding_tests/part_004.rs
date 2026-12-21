
/// M2 (C4 review): `finish` names its domain; another domain's rows keep
/// waiting for their own evidence.
#[test]
fn finish_settles_only_its_own_domain() {
    let mut run = Run::new();
    let d = run.domain;
    let other = NativeDomainId::mint();
    run.binder
        .note_exec_coverage(ExecCoverage::scripted(other, 0));
    let x = run.world.admit(T, 1, 0, 100);
    run.world.answer(T, 1, d, cookie(d, 7));
    run.world.answer(T, 1, other, cookie(other, 7));
    run.read(vec![row(d, 7, 1, T, 210)]);
    run.read_domain(other, vec![row(other, 7, 1, T, 210)], Some(0));
    run.binder.finish(other);
    assert_eq!(
        run.verdicts(),
        vec![unbound(UnboundReason::EvidenceIncomplete)]
    );
    assert_eq!(run.binder.census().pending, 1);
    run.settle();
    assert_eq!(run.verdicts(), vec![bound(x)]);
}

/// M2 (C4 review): evidence is ordered by the facade's stamps, never by
/// call order. A drain or health read that started before the row's read
/// finished covers nothing, whenever it is staged; a quantum tagged with
/// another domain covers nothing here; an unstamped one proves nothing.
#[test]
fn horizons_follow_the_facade_stamps_and_domain_tags() {
    let mut run = Run::new();
    let d = run.domain;
    let x = run.world.admit(T, 1, 0, 100);
    run.world.answer(T, 1, d, cookie(d, 7));
    let before = run.tick();
    run.read(vec![row(d, 7, 1, T, 210)]);
    // Staged after the read, but drained before the read finished.
    run.binder.absorb_lifecycle(&drained(d, &[], before));
    let at = run.tick();
    run.binder
        .absorb_lifecycle(&drained(NativeDomainId::mint(), &[], at));
    run.binder.absorb_lifecycle(&drained(d, &[], u64::MAX));
    run.read(Vec::new());
    assert!(
        run.verdicts().is_empty(),
        "no drain of this domain followed"
    );
    run.drain(&[]);
    assert_eq!(run.verdicts(), vec![bound(x)]);

    // A health read staged late but taken before the row's read finished.
    let mut run = Run::new();
    let d = run.domain;
    let x = run.world.admit(T, 1, 0, 100);
    run.world.answer(T, 1, d, cookie(d, 7));
    let before = run.tick();
    run.read(vec![row(d, 7, 1, T, 210)]);
    run.drain(&[]);
    let stale = read_at(d, Vec::new(), before, Some(0));
    let World {
        live,
        retained,
        answers,
        queries,
        lookups,
    } = &mut run.world;
    run.binder.absorb_witnesses(
        &stale,
        &Lookup(live, retained, lookups),
        &mut AnswerTable { answers, queries },
    );
    assert!(
        run.verdicts().is_empty(),
        "the stale health read covers nothing"
    );
    run.read(Vec::new());
    assert_eq!(run.verdicts(), vec![bound(x)]);
}

/// M1 (C4 review): a drain that ended at a busy ring head covers nothing.
#[test]
fn a_drain_that_ended_at_a_busy_head_never_covers_a_read() {
    let mut run = Run::new();
    let d = run.domain;
    let x = run.world.admit(T, 1, 0, 100);
    run.world.answer(T, 1, d, cookie(d, 7));
    run.read(vec![row(d, 7, 1, T, 210)]);
    let mut busy = drained(d, &[], run.tick());
    busy.head_pending = true;
    run.binder.absorb_lifecycle(&busy);
    run.read(Vec::new());
    assert!(run.verdicts().is_empty());
    run.settle();
    assert_eq!(run.verdicts(), vec![bound(x)]);
}

// A cached historical binding must still take a fresh current-image query.
#[test]
fn demotion_retirement_current_binding_waits_for_fresh_horizons() {
    let mut run = Run::new();
    let caller = run.world.admit(7, 500, 1, 50);
    run.world.answer(7, 500, run.domain, cookie(run.domain, 41));
    run.read(vec![row(run.domain, 41, 1, 7, 100)]);
    run.settle();
    assert_eq!(run.verdicts(), vec![Binding::Bound(caller)]);
    let request = CurrentBindingRequest {
        caller,
        pid: 7,
        image: DomainCookie::scripted(run.domain, 41),
        exec_id: 1,
    };
    let World {
        live,
        retained,
        answers,
        queries,
        lookups,
    } = &mut run.world;
    let lookup = Lookup(live, retained, lookups);
    let mut identity = AnswerTable { answers, queries };
    let sighting = run
        .binder
        .sight_current_binding_at(request, &lookup, &mut identity, || Some(2_000))
        .expect("fresh exact sighting");
    assert_eq!(*queries, 2, "history cannot bypass the fresh query");
    assert!(matches!(
        run.binder.check_current_binding(&sighting),
        CurrentBindingCheck::Pending
    ));
    run.binder
        .absorb_lifecycle(&drained(run.domain, &[], 2_001));
    run.read_domain(run.domain, Vec::new(), Some(0));
    assert!(
        matches!(
            run.binder.check_current_binding(&sighting),
            CurrentBindingCheck::Pending
        ),
        "older readable health cannot settle it"
    );
    let World {
        live,
        retained,
        answers,
        queries,
        lookups,
    } = &mut run.world;
    run.binder.absorb_witnesses(
        &read_at(run.domain, Vec::new(), 2_002, Some(0)),
        &Lookup(live, retained, lookups),
        &mut AnswerTable { answers, queries },
    );
    assert!(matches!(
        run.binder.check_current_binding(&sighting),
        CurrentBindingCheck::Proven
    ));
    assert_eq!(
        run.binder.census().rows,
        1,
        "current proof is not another witness"
    );
    run.binder.finish(run.domain);
    assert!(matches!(
        run.binder.check_current_binding(&sighting),
        CurrentBindingCheck::Rejected(_)
    ));
    let World {
        live,
        retained,
        answers,
        queries,
        lookups,
    } = &mut run.world;
    assert!(
        run.binder
            .sight_current_binding_at(
                request,
                &Lookup(live, retained, lookups),
                &mut AnswerTable { answers, queries },
                || Some(3_000)
            )
            .is_err()
    );
    let World {
        live,
        retained,
        answers,
        queries,
        lookups,
    } = &mut run.world;
    run.binder.absorb_witnesses(
        &read_at(
            run.domain,
            vec![row(run.domain, 41, 1, 7, 110)],
            3_001,
            Some(0),
        ),
        &Lookup(live, retained, lookups),
        &mut AnswerTable { answers, queries },
    );
    assert_eq!(
        run.verdicts(),
        vec![Binding::Bound(caller)],
        "Finish cancels current proof but preserves exact cached historical binding"
    );
}

#[test]
fn incomparable_clocks_refuse_the_sighting_before_any_query() {
    // Twin: with comparable clocks the same sighting spends its fresh
    // query and succeeds; once the clocks go incomparable the refusal
    // precedes the query, so a sighting that could only refuse spends
    // no charged unit.
    let mut run = Run::new();
    let caller = run.world.admit(7, 500, 1, 50);
    run.world.answer(7, 500, run.domain, cookie(run.domain, 41));
    run.read(vec![row(run.domain, 41, 1, 7, 100)]);
    run.settle();
    assert_eq!(run.verdicts(), vec![Binding::Bound(caller)]);
    let request = CurrentBindingRequest {
        caller,
        pid: 7,
        image: DomainCookie::scripted(run.domain, 41),
        exec_id: 1,
    };
    let spent = run.world.queries;
    let sighted = {
        let World {
            live,
            retained,
            answers,
            queries,
            lookups,
        } = &mut run.world;
        run.binder.sight_current_binding_at(
            request,
            &Lookup(live, retained, lookups),
            &mut AnswerTable { answers, queries },
            || Some(2_000),
        )
    };
    assert!(sighted.is_ok(), "the comparable twin sights");
    assert_eq!(
        run.world.queries,
        spent + 1,
        "a provable sighting spends its fresh query"
    );
    run.binder.set_exit_clocks_comparable(false);
    let spent = run.world.queries;
    let refused = {
        let World {
            live,
            retained,
            answers,
            queries,
            lookups,
        } = &mut run.world;
        run.binder.sight_current_binding_at(
            request,
            &Lookup(live, retained, lookups),
            &mut AnswerTable { answers, queries },
            || Some(2_100),
        )
    };
    assert!(
        matches!(refused, Err(UnboundReason::ClocksIncomparable)),
        "the same sighting refuses once the clocks go incomparable"
    );
    assert_eq!(
        run.world.queries, spent,
        "a doomed sighting spends no query"
    );
}

#[test]
fn demotion_retirement_current_binding_rejects_exec_loss_and_identity_uncertainty() {
    for control in 0..7 {
        let mut run = Run::new();
        let caller = run.world.admit(7, 500, 1, 50);
        run.world.answer(7, 500, run.domain, cookie(run.domain, 41));
        run.read(vec![row(run.domain, 41, 1, 7, 100)]);
        run.settle();
        assert_eq!(run.verdicts(), vec![Binding::Bound(caller)]);
        let request = CurrentBindingRequest {
            caller,
            pid: 7,
            image: DomainCookie::scripted(run.domain, 41),
            exec_id: 1,
        };
        match control {
            0 => run.world.answer(7, 500, run.domain, CookieQuery::Exited),
            1 => run.world.answer(7, 500, run.domain, CookieQuery::NoCookie),
            2 => run.world.answer(
                7,
                500,
                run.domain,
                CookieQuery::Unavailable("unavailable".into()),
            ),
            3 => run
                .world
                .answer(7, 500, run.domain, cookie(NativeDomainId::mint(), 41)),
            _ => {}
        }
        let World {
            live,
            retained,
            answers,
            queries,
            lookups,
        } = &mut run.world;
        let result = run.binder.sight_current_binding_at(
            request,
            &Lookup(live, retained, lookups),
            &mut AnswerTable { answers, queries },
            || if control == 4 { None } else { Some(2_000) },
        );
        if control <= 4 {
            assert!(
                result.is_err(),
                "unavailable/mismatched identity or clock cannot yield a sighting"
            );
        } else {
            let sighting = result.expect("exact fresh sighting before lifecycle uncertainty");
            run.binder.absorb_lifecycle(&drained(
                run.domain,
                if control == 5 { &[(7, 1_500)] } else { &[] },
                2_001,
            ));
            let World {
                live,
                retained,
                answers,
                queries,
                lookups,
            } = &mut run.world;
            run.binder.absorb_witnesses(
                &read_at(
                    run.domain,
                    Vec::new(),
                    2_002,
                    Some(if control == 6 { 1 } else { 0 }),
                ),
                &Lookup(live, retained, lookups),
                &mut AnswerTable { answers, queries },
            );
            assert!(
                matches!(
                    run.binder.check_current_binding(&sighting),
                    CurrentBindingCheck::Rejected(_)
                ),
                "same-binary exec and loss reject saved proof"
            );
        }
    }
}

#[test]
fn bound_image_equality_keeps_domain_and_full_exec() {
    let domain = NativeDomainId::mint();
    let other = NativeDomainId::mint();
    let image = BoundImage::scripted(domain, 41, 7).unwrap();
    assert_eq!(image, BoundImage::scripted(domain, 41, 7).unwrap());
    // Identical numbers in another domain are another image.
    assert_ne!(image, BoundImage::scripted(other, 41, 7).unwrap());
    // Exec zero is a valid image; all 64 exec bits matter.
    let zero = BoundImage::scripted(domain, 41, 0).unwrap();
    assert_ne!(image, zero);
    assert_eq!(zero, BoundImage::scripted(domain, 41, 0).unwrap());
    assert_ne!(
        image,
        BoundImage::scripted(domain, 41, 7 ^ (1 << 63)).unwrap()
    );
    assert_ne!(image, BoundImage::scripted(domain, 42, 7).unwrap());
    // Zero is unavailable, never an expected image.
    assert!(BoundImage::scripted(domain, 0, 7).is_none());
    assert!(BoundImage::scripted(domain, 0, 0).is_none());
    // Domain membership is an equality coordinate, not a number.
    assert!(image.belongs_to(domain));
    assert!(!image.belongs_to(other));
}

#[test]
fn a_row_recorded_before_admission_with_a_clean_window_binds_late() {
    // The inventory soak shape: a newcomer's first use beats the scan
    // (row t0 1_500, admission 2_000), absorbed after admission. Exec
    // coverage is active from 0 and no exec or loss is recorded, so no
    // exec hides between the row and the admission: the live cookie
    // match proves the row is this incarnation's image.
    let mut run = Run::new();
    let d = run.domain;
    let x = run.world.admit(T, 1, 0, 2_000);
    run.world.answer(T, 1, d, cookie(d, 7));
    run.read(vec![row(d, 7, 1, T, 1_500)]);
    run.settle();
    assert_eq!(run.verdicts(), vec![bound(x)]);
}

#[test]
fn a_row_absorbed_before_admission_binds_once_the_caller_is_admitted() {
    // The row is absorbed while no live incarnation holds the tgid
    // (sightingless wait); the scan admits the caller before the
    // horizons arrive. The next witness batch re-sights the live
    // incarnation and the clean window binds late.
    let mut run = Run::new();
    let d = run.domain;
    run.read(vec![row(d, 7, 1, T, 1_500)]);
    let x = run.world.admit(T, 1, 0, 2_000);
    run.world.answer(T, 1, d, cookie(d, 7));
    run.settle();
    assert_eq!(run.verdicts(), vec![bound(x)]);
}

#[test]
fn a_late_row_with_an_exec_between_row_and_admission_stays_unbound() {
    // Guard: an exec recorded between the row and the admission voids
    // the late window (the row may be the pre-exec image's).
    let mut run = Run::new();
    let d = run.domain;
    run.world.admit(T, 1, 0, 2_000);
    run.world.answer(T, 1, d, cookie(d, 7));
    run.drain(&[(T, 1_800)]);
    run.read(vec![row(d, 7, 1, T, 1_500)]);
    run.settle();
    assert_eq!(
        run.verdicts(),
        vec![unbound(UnboundReason::BeforeAdmission)]
    );
}

#[test]
fn a_late_row_with_lifecycle_loss_between_row_and_admission_stays_unbound() {
    // Guard: lifecycle evidence lost between the row and the admission
    // voids the late window (an exec may hide in the loss).
    let mut run = Run::new();
    let d = run.domain;
    run.world.admit(T, 1, 0, 2_000);
    run.world.answer(T, 1, d, cookie(d, 7));
    run.read(vec![row(d, 7, 1, T, 1_020)]);
    run.read_with_loss(Vec::new(), 3);
    run.settle();
    assert_eq!(
        run.verdicts(),
        vec![unbound(UnboundReason::BeforeAdmission)]
    );
}

#[test]
fn a_late_row_predating_exec_coverage_stays_unbound() {
    // Guard: the row predates exec coverage, so execs between the row
    // and the coverage start are unknowable: no late window opens.
    let mut run = Run::covered_from(1_600);
    let d = run.domain;
    run.world.admit(T, 1, 0, 2_000);
    run.world.answer(T, 1, d, cookie(d, 7));
    run.read(vec![row(d, 7, 1, T, 1_500)]);
    run.settle();
    assert_eq!(
        run.verdicts(),
        vec![unbound(UnboundReason::BeforeAdmission)]
    );
}

#[test]
fn bound_image_debug_redacts_private_numbers() {
    use super::super::caller_registry::ImageAuthority;
    let domain = NativeDomainId::mint();
    let image = BoundImage::scripted(domain, 41, 7).unwrap();
    assert_eq!(format!("{image:?}"), "BoundImage(<expected>)");
    // Authority snapshots redact through the same form: the label stays,
    // the numbers never appear.
    let authority = ImageAuthority::NativeExact { image };
    assert_eq!(authority.label(), "native_exact");
    let rendered = format!("{authority:?}");
    assert!(rendered.contains("NativeExact"));
    assert!(rendered.contains("<expected>"));
    assert!(!rendered.contains("41"));
}

/// Keymeta Task 7 (spec §17.5): the INFO join keys rows by caller
/// incarnation, so the drain reads the binder's settled
/// image→caller bindings (proven through the witness path, never
/// synthesized here). Bound images resolve; unknown tickets, exec
/// sequences and domains refuse.
#[test]
fn bound_caller_for_image_reads_the_settled_binding() {
    let mut run = Run::new();
    let d = run.domain;
    let caller = run.world.admit(T, 1, 0, 100);
    run.world.answer(T, 1, d, cookie(d, 7));
    run.read(vec![row(d, 7, 1, T, 210)]);
    run.settle();
    assert_eq!(run.verdicts(), vec![Binding::Bound(caller)]);
    assert_eq!(
        run.binder
            .bound_caller_for_image(d, DomainCookie::new(d, 7), 1),
        Some(caller)
    );
    assert_eq!(
        run.binder
            .bound_caller_for_image(d, DomainCookie::new(d, 8), 1),
        None,
        "unknown ticket"
    );
    assert_eq!(
        run.binder
            .bound_caller_for_image(d, DomainCookie::new(d, 7), 2),
        None,
        "unknown exec sequence"
    );
    assert_eq!(
        run.binder
            .bound_caller_for_image(NativeDomainId::mint(), DomainCookie::new(d, 7), 1),
        None,
        "unknown domain"
    );
}

/// The re-sight query below completes at clock 1_035: after the row
/// read (1_011), the first complete drain (1_020) and the next health
/// read (1_030), but before the post-query drain (1_040). Ticks start
/// at 1_000 and advance 10 per read/drain; the first read stamps its
/// rows at tick + 1.
fn resight_completed_at_1035() -> Option<u64> {
    Some(1_035)
}

/// The re-sight completion clock is unavailable: every pass runs its
/// queries but stamps none of them.
fn resight_clock_fails() -> Option<u64> {
    None
}

/// The re-sight query below completes at clock 1_055: after the third
/// read (1_040) but before the post-query drain (1_060). Used by the
/// missing-clock leg after two unstamped attempts.
fn resight_completed_at_1055() -> Option<u64> {
    Some(1_055)
}

#[test]
fn a_resight_waits_for_post_query_horizons_before_an_intervening_exec_refuses() {
    // The row (event 10) is read while no live caller holds the tgid;
    // a complete drain and the next health read both cover the row
    // read but predate the re-sight query, so the row waits. The exec
    // at event 40 arrives with the post-query drain and voids the
    // late window: the pre-exec row never binds the post-exec image
    // even though the task cookie never changed across the exec.
    let mut run = Run::new();
    let d = run.domain;
    run.read(vec![row(d, 7, 1, T, 10)]);
    run.drain(&[]);
    run.world.admit(T, 1, 0, 50);
    run.world.answer(T, 1, d, cookie(d, 7));
    run.binder.set_resight_clock(resight_completed_at_1035);
    run.read(Vec::new());
    assert_eq!(
        run.verdicts(),
        Vec::new(),
        "old horizons cover the row read but predate the re-sight query"
    );
    run.drain(&[(T, 40)]);
    run.read(Vec::new());
    assert_eq!(
        run.verdicts(),
        vec![unbound(UnboundReason::BeforeAdmission)]
    );
}

#[test]
fn a_resight_with_an_unavailable_clock_never_binds_against_pre_query_horizons() {
    // Same scene as the intervening-exec twin, but the re-sight query's
    // completion clock is unavailable: the unstamped late answer carries
    // no authority, so the row must not bind (or cache a binding)
    // against the pre-query horizons even though they cover the old
    // read. The attempt stays owed and retries within the pass
    // allowance; once the clock recovers and the post-query drain
    // delivers the exec, the pre-exec row refuses the successor.
    let mut run = Run::new();
    let d = run.domain;
    run.read(vec![row(d, 7, 1, T, 10)]);
    run.drain(&[]);
    run.world.admit(T, 1, 0, 50);
    run.world.answer(T, 1, d, cookie(d, 7));
    run.binder.set_resight_clock(resight_clock_fails);
    let first = run.read_domain(d, Vec::new(), Some(0));
    assert_eq!(
        first,
        ResightOutcome::Incomplete,
        "the unstamped attempt stays owed for a retry"
    );
    assert_eq!(
        run.world.queries, 1,
        "the query ran; only its stamp is missing"
    );
    assert_eq!(
        run.verdicts(),
        Vec::new(),
        "no bind against pre-query horizons without a completion stamp"
    );
    let second = run.read_domain(d, Vec::new(), Some(0));
    assert_eq!(
        second,
        ResightOutcome::Incomplete,
        "the retry is still unstamped while the clock stays down"
    );
    assert_eq!(run.world.queries, 2);
    assert_eq!(run.verdicts(), Vec::new());
    // The clock recovers: the late sighting stamps at 1_055, still
    // uncovered (the last drain started at 1_020), so the row waits.
    run.binder.set_resight_clock(resight_completed_at_1055);
    let third = run.read_domain(d, Vec::new(), Some(0));
    assert_eq!(third, ResightOutcome::Complete);
    assert_eq!(run.world.queries, 3);
    assert_eq!(run.verdicts(), Vec::new());
    // The post-query drain delivers the intervening exec; the next
    // health read completes the post-query horizons and the pre-exec
    // row refuses the post-exec image it never bound.
    run.drain(&[(T, 40)]);
    assert_eq!(run.verdicts(), Vec::new());
    run.read(Vec::new());
    assert_eq!(
        run.verdicts(),
        vec![unbound(UnboundReason::BeforeAdmission)]
    );
}

#[test]
fn a_resight_with_no_intervening_exec_binds_once_post_query_horizons_arrive() {
    // Identical scene, no intervening exec: the re-sighted row still
    // waits for post-query horizons, then binds its clean window.
    let mut run = Run::new();
    let d = run.domain;
    run.read(vec![row(d, 7, 1, T, 10)]);
    run.drain(&[]);
    let x = run.world.admit(T, 1, 0, 50);
    run.world.answer(T, 1, d, cookie(d, 7));
    run.binder.set_resight_clock(resight_completed_at_1035);
    run.read(Vec::new());
    assert_eq!(
        run.verdicts(),
        Vec::new(),
        "old horizons cover the row read but predate the re-sight query"
    );
    run.drain(&[]);
    run.read(Vec::new());
    assert_eq!(run.verdicts(), vec![bound(x)]);
}

#[test]
fn a_resight_backlog_beyond_the_pass_allowance_resumes_exactly_once() {
    // 65 unsighted rows, 64 attempts per pass. The first pass reports
    // incomplete after 64 queries; the row it never reached holds its
    // decision (a complete drain cannot decide a row still owed its
    // attempt); the next pass sights it and reports complete — exactly
    // one resume — and it binds with the rest.
    let mut run = Run::new();
    let d = run.domain;
    run.read((0..65).map(|i| row(d, 7, 1, T, 1_500 + i)).collect());
    let x = run.world.admit(T, 1, 0, 2_000);
    run.world.answer(T, 1, d, cookie(d, 7));
    let first = run.read_domain(d, Vec::new(), Some(0));
    assert_eq!(first, ResightOutcome::Incomplete);
    assert_eq!(run.world.queries, 64);
    run.drain(&[]);
    assert_eq!(run.verdicts(), vec![bound(x); 64]);
    assert_eq!(run.binder.census().pending, 1);
    let second = run.read_domain(d, Vec::new(), Some(0));
    assert_eq!(second, ResightOutcome::Complete);
    assert_eq!(run.world.queries, 65);
    assert_eq!(run.verdicts(), vec![bound(x)]);
    assert_eq!(run.binder.census().pending, 0);
}

#[test]
fn a_row_arriving_during_an_incomplete_pass_is_sighted_before_it_decides() {
    // 64 live-hit rows plus one overflow row fill the pass query
    // allowance; a row for another tgid arrives in the same batch
    // with a read-time miss. The continuation pass looks the old
    // overflow row up (absent by then: it misses), but the new row
    // must still get its promised attempt before deciding: its
    // caller was admitted after the arrival, so the attempt hits and
    // the row binds instead of deciding sightingless against the
    // covered horizons.
    const A: u32 = 100;
    const B: u32 = 200;
    const C: u32 = 300;
    let mut run = Run::new();
    let d = run.domain;
    let mut rows: Vec<WitnessRow> = (0..64).map(|i| row(d, 7, 1, A, 1_500 + i)).collect();
    rows.push(row(d, 9, 1, B, 1_600));
    run.read(rows);
    let x = run.world.admit(A, 1, 0, 2_000);
    run.world.answer(A, 1, d, cookie(d, 7));
    run.world.admit(B, 1, 1, 2_000);
    // Batch B: the pass sights the 64 A rows and leaves the B row
    // owed past the query allowance; the C row arrives with a
    // read-time miss in the same batch.
    let batch_b = run.read_domain(d, vec![row(d, 8, 1, C, 1_610)], Some(0));
    assert_eq!(batch_b, ResightOutcome::Incomplete);
    assert_eq!(run.world.queries, 64);
    assert_eq!(run.verdicts(), Vec::new());
    // The B caller departs before the continuation; the C caller is
    // admitted after its row's read-time miss.
    run.world.retire(B);
    let z = run.world.admit(C, 1, 2, 2_010);
    run.world.answer(C, 1, d, cookie(d, 8));
    run.drain(&[]);
    assert_eq!(run.verdicts(), vec![bound(x); 64]);
    // Batch C: fresh horizons cover both waiting rows; the B row
    // misses its lookup and refuses, while the C row is attempted
    // first and binds its live caller.
    run.read(Vec::new());
    assert_eq!(
        run.verdicts(),
        vec![unbound(UnboundReason::NoLiveCaller), bound(z)]
    );
    assert_eq!(run.world.queries, 65);
    assert_eq!(run.binder.census().pending, 0);
}

#[test]
fn a_resight_visit_backlog_beyond_the_pass_allowance_resumes_to_complete() {
    // 1_100 unsighted rows for never-live tgids, past the per-pass
    // visit allowance: the first pass reports incomplete after
    // visiting exactly its allowance (all misses, no queries spent);
    // the next pass visits the remainder and reports complete. Every
    // row is attempted before it decides.
    let mut run = Run::new();
    let d = run.domain;
    run.read(
        (0..1_100)
            .map(|i| row(d, 7 + i, 1, 10_000 + (i % 8) as u32, 1_500 + i))
            .collect(),
    );
    run.world.lookups.set(0);
    let first = run.read_domain(d, Vec::new(), Some(0));
    assert_eq!(first, ResightOutcome::Incomplete);
    assert_eq!(run.world.lookups.get(), RESIGHT_VISITS_PER_PASS);
    assert_eq!(run.world.queries, 0);
    run.world.lookups.set(0);
    let second = run.read_domain(d, Vec::new(), Some(0));
    assert_eq!(second, ResightOutcome::Complete);
    assert_eq!(run.world.lookups.get(), 1_100 - RESIGHT_VISITS_PER_PASS);
    assert_eq!(run.world.queries, 0);
    // The covering drain holds the front row instead of deciding on
    // its earlier miss and re-queues the stale rows in bulk; the
    // next witness batches attempt them fresh and every row refuses
    // on its own miss.
    run.drain(&[]);
    assert_eq!(run.verdicts(), Vec::new());
    let mut verdicts = Vec::new();
    for _ in 0..8 {
        if run.binder.census().pending == 0 {
            break;
        }
        run.read(Vec::new());
        verdicts.extend(run.verdicts());
    }
    assert_eq!(run.binder.census().pending, 0);
    assert_eq!(verdicts.len(), 1_100);
    assert!(
        verdicts
            .iter()
            .all(|verdict| *verdict == unbound(UnboundReason::NoLiveCaller)),
        "every row misses its attempt before it refuses"
    );
}
