
/// A remembered barrier is judged again once any process gains a key: an
/// answer kept from before would hold the seal forever. The record of a
/// process nobody can name still bars.
#[test]
fn seal_scan_barrier_is_judged_again_when_a_process_gains_a_key() {
    use p11scope_ebpf_common::object_wire::OBJECT_ACTION_CREATE;
    let mut scene = Scene::new(image_default());
    let proof = scene.attest();
    let create = function_id("C_CreateObject");
    let begin = begin_bytes(1, 1, create, 0);
    scene.ingest(&begin);
    let strange = begin_bytes_image(2, 1, create, 0, (NAMELESS, EXEC));
    scene.ingest(&strange);
    scene.ingest(&end_bytes(&begin, OBJECT_ACTION_CREATE, 0, ENTRY_NS + 50));
    let bootstrap = scene.bootstrap(proof, 0);
    scene.prepare_claims();
    let audit = scene.audit();
    let mut state = SealBarrierState::default();
    let (check, _) = metered_scan(&scene, &audit, &bootstrap, &mut state, usize::MAX);
    assert_eq!(check, BarrierCheck::Barrier);
    let (check, visits) = metered_scan(&scene, &audit, &bootstrap, &mut state, usize::MAX);
    assert_eq!(
        (check, visits),
        (BarrierCheck::Barrier, 0),
        "the latch answers retries"
    );
    let mut other = AttestationFixture::new(ImageIdentity {
        task_cookie: COOKIE + 9,
        exec_id: EXEC,
    });
    scene
        .adapter
        .attest_key(&other.admit())
        .expect("another process attests");
    let (check, visits) = metered_scan(&scene, &audit, &bootstrap, &mut state, usize::MAX);
    assert_eq!(check, BarrierCheck::Barrier, "nobody named the process");
    assert!(visits > 0, "the old answer was judged again");
}

/// Finding 2, semantic twin: a completed Clear rescans after a new
/// claim of the same cardinality class arrives (the attribution it
/// decided on changed).
#[test]
fn seal_scan_clear_rescans_after_a_claim_arrives() {
    let (mut scene, bootstrap, audit) = metered_seal_scene(1);
    let rows = scene.adapter.staged.open.len() + scene.adapter.staged.refused.len();
    let mut state = SealBarrierState::default();
    let (check, _) = metered_scan(&scene, &audit, &bootstrap, &mut state, usize::MAX);
    assert_eq!(check, BarrierCheck::Clear);
    let (_, visits) = metered_scan(&scene, &audit, &bootstrap, &mut state, usize::MAX);
    assert_eq!(visits, 0, "an unchanged completed scan is reused");
    scene.attest();
    scene.prepare_claims();
    let (_, visits) = metered_scan(&scene, &audit, &bootstrap, &mut state, usize::MAX);
    assert_eq!(visits, rows, "a claim arrival rescans every row");
}

/// Finding 2, semantic twin: a completed scan rescans when its key's
/// liveness changes (a refused key attributes nothing).
#[test]
fn seal_scan_rescans_when_key_liveness_changes() {
    let (mut scene, bootstrap, audit) = metered_seal_scene(1);
    let rows = scene.adapter.staged.open.len() + scene.adapter.staged.refused.len();
    let mut state = SealBarrierState::default();
    metered_scan(&scene, &audit, &bootstrap, &mut state, usize::MAX);
    let key = bootstrap.proof().key;
    scene.adapter.domains.keys.edit().get_mut(&key).unwrap().refused = true;
    let (_, visits) = metered_scan(&scene, &audit, &bootstrap, &mut state, usize::MAX);
    assert_eq!(visits, rows, "a liveness change rescans");
}

/// The indexed liveness lookup equals membership in the image's
/// live key list, for every key and image, before and after keys
/// stop.
#[test]
fn seal_live_for_image_matches_live_key_list() {
    let mut scene = Scene::new(image_default());
    let proof = scene.attest();
    let other_image = ImageIdentity {
        task_cookie: COOKIE + 1,
        exec_id: EXEC,
    };
    let mut other = AttestationFixture::new(other_image);
    scene.adapter.attest_key(&other.admit()).expect("attests");
    let check = |adapter: &JournalAdapter| {
        let images: Vec<(u64, u64)> = adapter.domains.image_keys.keys().copied().collect();
        for image in images.iter().copied().chain([(COOKIE + 7, EXEC)]) {
            let live = adapter.live_keys_for_image(image);
            for key in adapter.domains.keys.keys() {
                assert_eq!(
                    adapter.live_for_image(image, key),
                    live.contains(key),
                    "{image:?} {key:?}"
                );
            }
        }
    };
    check(&scene.adapter);
    scene
        .adapter
        .domains.keys
        .edit()
        .get_mut(&proof.key)
        .unwrap()
        .refused = true;
    check(&scene.adapter);
}

/// The maintained open-table counts equal a recount after every
/// mutation class: begin, end, abandon, synthetic rows, conversion,
/// removal and clear.
#[test]
fn seal_open_counts_match_recount_at_every_mutation() {
    use p11scope_ebpf_common::object_journal::JOURNAL_REASON_ENTRY_COLLISION;
    use p11scope_ebpf_common::object_wire::OBJECT_ACTION_CREATE;
    let same = |scene: &Scene, at: &str| {
        assert_eq!(
            scene.adapter.staged.open.counts(),
            scene.adapter.staged.open.recount_for_test(),
            "{at}"
        );
    };
    let mut scene = Scene::new(image_default());
    let proof = scene.attest();
    let create = function_id("C_CreateObject");
    let begin = begin_bytes(1, 1, create, 0);
    scene.ingest(&begin);
    same(&scene, "begin");
    scene.ingest(&end_bytes(&begin, OBJECT_ACTION_CREATE, 0, ENTRY_NS + 50));
    same(&scene, "end");
    let doomed = begin_bytes(2, 1, create, 0);
    scene.ingest(&doomed);
    scene.ingest(&abandon_bytes(
        2,
        1,
        JOURNAL_REASON_ENTRY_COLLISION,
        (COOKIE, EXEC),
    ));
    same(&scene, "abandon");
    scene.adapter.populate_foreign_open_rows_for_test(5);
    same(&scene, "synthetic");
    let bootstrap = scene.bootstrap(proof, 0);
    let _ = scene.seal(&bootstrap);
    same(&scene, "seal");
    let k = *scene.adapter.staged.open.keys().next().unwrap();
    scene.adapter.staged.open.remove(&k);
    same(&scene, "remove");
    scene.adapter.staged.open.clear();
    same(&scene, "clear");
    assert_eq!(
        scene.adapter.staged.open.counts(),
        seal_inputs::OpenCounts::default()
    );
}

/// The disposed-frame terminal check is metered: one unit per poll
/// on a table past one slice, resuming, then answering with zero
/// visits once finished.
#[test]
fn seal_awaits_only_scan_is_metered() {
    let (scene, bootstrap, audit) = metered_seal_scene(101);
    let rows = scene.adapter.staged.open.len() + scene.adapter.staged.refused.len();
    let frontier = scene.adapter.consumed_frontier();
    let mut state = SealBarrierState::default();
    let units0 = scene.adapter.seal_scan_units_for_test();
    let mut polls = 0usize;
    let bound = scene.adapter.seal_charge_bound_for_test((COOKIE, EXEC));
    loop {
        assert!(polls < bound, "finishes within the charge-model bound");
        let units = scene.adapter.seal_scan_units_for_test();
        let mut budget = 1;
        let answer = scene.adapter.awaits_future_terminal_bounded(
            &mut state,
            &bootstrap,
            frontier,
            &audit,
            &mut budget,
        );
        polls += 1;
        let spent = scene.adapter.seal_scan_units_for_test() - units;
        match answer {
            None => assert_eq!((spent, budget), (1, 0), "poll {polls}"),
            Some(_) => {
                assert!(spent <= 1, "the finishing poll pays at most its unit");
                break;
            }
        }
    }
    let progress = state.progress_for_test().expect("held scan");
    assert!(progress.done);
    assert_eq!(
        scene.adapter.seal_scan_units_for_test() - units0,
        rows + progress.identities
    );
    let before = scene.adapter.seal_scan_units_for_test();
    let mut budget = 1;
    assert!(
        scene
            .adapter
            .awaits_future_terminal_bounded(&mut state, &bootstrap, frontier, &audit, &mut budget)
            .is_some()
    );
    assert_eq!(
        scene.adapter.seal_scan_units_for_test(),
        before,
        "cached answer"
    );
    assert_eq!(budget, 1);
}

/// Drive one-credit production seal polls to a decision on a held
/// scan, proving each yielded poll pays exactly one unit and the
/// deciding poll visits no row and pays no scan unit. Returns the
/// outcome, the application's row visits and the prepaid units.
fn drive_metered_seal(
    scene: &mut Scene,
    audit: &JournalAuditReceipt,
    bootstrap: &BootstrapReceipt,
) -> (Result<SealSuccess, SealFailure>, usize, usize) {
    let bound = scene.adapter.seal_charge_bound_for_test((COOKIE, EXEC));
    let mut barrier = SealBarrierState::default();
    let mut polls = 0usize;
    loop {
        assert!(
            polls < bound,
            "decides within the charge-model bound {bound}"
        );
        let visits = scene.adapter.barrier_row_visits_for_test();
        let units = scene.adapter.seal_scan_units_for_test();
        let applied = scene.adapter.seal_apply_visits_for_test();
        let mut budget = 1;
        let attempt = metered_seal_poll(scene, audit, bootstrap, &mut barrier, &mut budget);
        polls += 1;
        let visits = scene.adapter.barrier_row_visits_for_test() - visits;
        let units = scene.adapter.seal_scan_units_for_test() - units;
        let applied = scene.adapter.seal_apply_visits_for_test() - applied;
        match attempt {
            SealAttempt::Yielded => {
                assert_eq!((units, budget), (1, 0), "poll {polls}: one paid unit");
                assert!(visits <= 1, "poll {polls}: at most one row");
                assert_eq!(
                    applied, 0,
                    "poll {polls}: nothing applies before the decision"
                );
            }
            SealAttempt::Decided(outcome) => {
                assert_eq!(
                    (visits, units),
                    (0, 0),
                    "the deciding poll pays no scan unit"
                );
                let prepaid = barrier.progress_for_test().expect("held scan").prepaid;
                return (outcome, applied, prepaid);
            }
        }
    }
}

/// Stage claims and audit the collection for a metered seal over
/// whatever `scene` holds.
fn metered_prepare(scene: &mut Scene) -> JournalAuditReceipt {
    scene.install_observed_closure();
    scene.prepare_claims();
    let audit = scene.audit();
    let cell = ScriptedFaultCell::steady(audit.fault_after);
    scene
        .adapter
        .audit_collected(&mut scene.model, &audit, &cell)
        .expect("clean collection audits");
    audit
}

/// A taint decision prepays its synchronous drain: two staged calls
/// sharing one entry-time identity are an ambiguity, so the seal
/// taints the image and drains every staged table. Driven at one
/// credit per poll over a table past one slice, the drain's row
/// visits are positive and never exceed the prepaid units; zeroing
/// or under-pricing the taint charge fails here.
#[test]
fn seal_metered_taint_prepays_its_drain() {
    let mut scene = Scene::new(image_default());
    let proof = scene.attest();
    let create = function_id("C_CreateObject");
    let begin = begin_bytes(1, 1, create, 0);
    assert_eq!(scene.ingest(&begin), JournalDisposition::BeginAdmitted);
    // Foreign rows cloned from the staged begin share its identity:
    // the claim check finds more than one staged call per claim.
    scene.adapter.populate_foreign_open_rows_for_test(100);
    let bootstrap = scene.bootstrap(proof, 0);
    let audit = metered_prepare(&mut scene);
    let rows = scene.adapter.staged.open.len() + scene.adapter.staged.refused.len();
    assert!(rows > SCOPED_RECOVERY_SLICE, "past one slice: {rows}");
    let (outcome, apply, prepaid) = drive_metered_seal(&mut scene, &audit, &bootstrap);
    let failure = outcome.expect_err("an ambiguous claim taints");
    assert_eq!(failure.gap, JournalGap::ImageTainted);
    assert!(apply > 0, "the drain visits its tables");
    assert_eq!(
        prepaid,
        rows * SEAL_TAINT_PASSES,
        "the taint prepays its drain over every staged row"
    );
    assert!(
        apply <= prepaid,
        "drain visits {apply} within the prepay {prepaid}"
    );
}

/// A doom decision prepays its live-set build: an unbounded
/// abandonment refuses the key, and the doom freezes the image's
/// live keys. Driven at one credit per poll over a table past one
/// slice, the live-set visits are positive and never exceed the
/// prepaid units; zeroing the doom charge fails here.
#[test]
fn seal_metered_doom_prepays_its_live_set() {
    use p11scope_ebpf_common::object_journal::JOURNAL_REASON_ENTRY_COLLISION;
    let mut scene = Scene::new(image_default());
    let proof = scene.attest_calls(2);
    let create = function_id("C_CreateObject");
    let outer = begin_bytes(1, 1, create, 0);
    let inner = begin_bytes(1, 2, create, 0);
    assert_eq!(scene.ingest(&outer), JournalDisposition::BeginAdmitted);
    assert_eq!(scene.ingest(&inner), JournalDisposition::BeginAdmitted);
    let abandon = abandon_bytes(1, 1, JOURNAL_REASON_ENTRY_COLLISION, (COOKIE, EXEC));
    assert_eq!(scene.ingest(&abandon), JournalDisposition::AbandonStaged);
    scene.adapter.populate_foreign_open_rows_for_test(100);
    let bootstrap = scene.bootstrap(proof, 0);
    let audit = metered_prepare(&mut scene);
    let keys = scene
        .adapter
        .domains.image_keys
        .get(&(COOKIE, EXEC))
        .map_or(0, Vec::len);
    assert!(keys > 0);
    let (outcome, apply, prepaid) = drive_metered_seal(&mut scene, &audit, &bootstrap);
    let failure = outcome.expect_err("an unbounded abandonment dooms the key");
    assert_eq!(failure.gap, JournalGap::DomainTainted);
    assert!(apply > 0, "the doom builds its live set");
    assert_eq!(
        prepaid,
        keys * SEAL_DOOM_KEY_PASSES,
        "the doom prepays its key passes"
    );
    assert!(
        apply <= prepaid,
        "live-set visits {apply} within the prepay {prepaid}"
    );
}

/// Round 8: the paid scan tells an unbound barrier still in flight
/// at the cut (no terminal at or below the frontier) from settled
/// unbound history, and only the in-flight one offers its single
/// grace frame. RED before the fix: no in-flight fact existed, so
/// every unbound barrier retried the immutable frame into the
/// no-progress void.
#[test]
fn seal_unbound_barrier_in_flight_offers_one_grace_frame() {
    // (shape, settled): an in-flight open row alone qualifies; a
    // settled open row, a refused row, or a refused row beside an
    // in-flight one (mixed) keeps the retry.
    for (shape, settled) in [
        ("in_flight", false),
        ("settled", true),
        ("refused", true),
        ("mixed", true),
    ] {
        let (mut scene, bootstrap, audit) = metered_seal_scene(3);
        let frontier = scene.adapter.consumed_frontier().0;
        match shape {
            "in_flight" => scene
                .adapter
                .populate_unbound_barrier_row_for_test(frontier),
            "settled" => scene
                .adapter
                .populate_unbound_settled_barrier_row_for_test(frontier),
            "refused" => scene
                .adapter
                .populate_unbound_refused_barrier_row_for_test(frontier),
            _ => {
                scene
                    .adapter
                    .populate_unbound_barrier_row_for_test(frontier);
                scene
                    .adapter
                    .populate_unbound_refused_barrier_row_for_test(frontier);
            }
        }
        let mut barrier = SealBarrierState::default();
        let mut budget = usize::MAX;
        let SealAttempt::Decided(Err(failure)) =
            metered_seal_poll(&mut scene, &audit, &bootstrap, &mut barrier, &mut budget)
        else {
            panic!("the unbound row barriers the seal");
        };
        assert_eq!(failure.gap, JournalGap::BoundNotReady);
        assert_eq!(scene.adapter.last_seal_wait(), SealWait::UnboundStaging);
        if settled {
            assert_eq!(scene.adapter.sealing.seal_unbound_in_flight.get(), None);
            assert!(
                !scene.adapter.take_unbound_in_flight_grace(frontier),
                "{shape}: settled unbound history retries toward the void shed"
            );
        } else {
            assert_eq!(scene.adapter.sealing.seal_unbound_in_flight.get(), Some(frontier));
            assert!(
                scene.adapter.take_unbound_in_flight_grace(frontier),
                "a BEGIN in flight at the cut is future input"
            );
            assert!(
                scene.adapter.take_unbound_in_flight_grace(frontier),
                "the same frame asking again keeps its grace"
            );
            assert!(
                !scene.adapter.take_unbound_in_flight_grace(frontier + 1),
                "a row that already had its grace frame retries later"
            );
        }
    }
}

/// The grace rule alone: every barrier row newer than the last
/// grant, or the granted frame asking again.
#[test]
fn seal_unbound_in_flight_grace_rule() {
    for (min, granted, frontier, grants) in [
        (None, 0, 10, false),
        (Some(10), 0, 10, true),
        (Some(10), 10, 10, true),
        (Some(10), 10, 11, false),
        (Some(11), 10, 12, true),
        (Some(9), 10, 12, false),
    ] {
        assert_eq!(
            unbound_in_flight_grace_applies(min, granted, frontier),
            grants,
            "min={min:?} granted={granted} frontier={frontier}"
        );
    }
}

/// Ruling O6-2b at the seal layer: a pre-key release quarantines
/// the image only up to the disposal's fence, excuses the released
/// call's late terminal while quarantined, and the next attest
/// above the fence lifts it. RED before: the pre-key disposal
/// promoted a permanent taint, so the attest refused forever.
#[test]
fn object_journal_pregrant_release_recovers_at_the_next_attest() {
    let mut scene = Scene::new(image_default());
    let sign = function_id("C_SignInit");
    let mut begin = begin_bytes(1, 1, sign, 0);
    put_u64(&mut begin, 88, 0x9090_9090_9090_9090);
    begin[126] = 1;
    *scene.adapter.stream.voided_through.edit() = 5;
    let failure = scene.adapter.refuse_pregrant_disposed_raw(
        &mut scene.model,
        &[((COOKIE, EXEC), (1, 1), sign)],
        5,
        JournalGap::PregrantNonAdmission,
    );
    assert_eq!(failure.gap, JournalGap::PregrantNonAdmission);
    assert_eq!(failure.gap.label(), "pregrant_nonadmission");
    assert!(scene.adapter.is_tainted((COOKIE, EXEC)), "quarantined");
    assert!(
        scene.adapter.taint_lifts_at_fence_for_test((COOKIE, EXEC)),
        "the quarantine evidences only the fenced disposal"
    );
    let end = end_bytes(
        &begin,
        p11scope_ebpf_common::object_wire::OBJECT_ACTION_ACCESS,
        0,
        ENTRY_NS + 50,
    );
    assert_eq!(
        scene.ingest(&end),
        JournalDisposition::Contradiction(JournalContradiction::TerminalBeforeBegin),
        "the released call's late terminal keeps its disposition"
    );
    assert!(
        scene.adapter.taint_lifts_at_fence_for_test((COOKIE, EXEC)),
        "the excused terminal never makes the quarantine permanent"
    );
    let admitted = scene.fixture.admit();
    scene
        .adapter
        .attest_key(&admitted)
        .expect("the image re-enters Joint above the fence");
    assert!(!scene.adapter.is_tainted((COOKIE, EXEC)), "lifted");
}

/// Site table, S1-only subject without a minted key: an S1-only
/// original whose subject key was never minted is an affecting call
/// no Joint feed owns, so the image's object state is unprovable for
/// the rest of that image's life (a new exec is a new image). The
/// taint is permanent by design and disclosed at every later birth
/// claim on the image (`joint_birth_claim_ImageTainted`); no void or
/// later quiet cut may lift it. The live-shaped twin is
/// `key_operation_s1only_sibling_mixed_loss_overrides_proof_refusal`.
#[test]
fn object_journal_unminted_s1only_subject_taints_its_image_permanently() {
    let mut scene = Scene::new(image_default());
    let sign = function_id("C_SignInit");
    let mut begin = begin_bytes(1, 1, sign, 0);
    put_u64(&mut begin, 88, 0x9090_9090_9090_9090);
    begin[126] = 1;
    let _ = scene.ingest(&begin);
    let end = end_bytes(
        &begin,
        p11scope_ebpf_common::object_wire::OBJECT_ACTION_ACCESS,
        0,
        ENTRY_NS + 50,
    );
    let _ = scene.ingest(&end);
    let image = scene.adapter.pose_unminted_s1only_subject_for_test((1, 1));
    let frontier = scene.adapter.stream.consumed_through;
    let (failure, pending) = scene
        .adapter
        .refuse_s1only_subjects(&mut scene.model)
        .expect("one S1-only subject");
    assert!(pending.is_none(), "settles inline");
    assert_eq!(failure.gap, JournalGap::ImageTainted);
    assert!(scene.adapter.is_tainted(image), "the image is tainted");
    assert_eq!(
        scene.adapter.taint_evidence_for_test(image),
        Some(None),
        "the taint carries no fence: no void can lift it"
    );
    // Even a void past every consumed ordinal leaves it in place.
    *scene.adapter.stream.voided_through.edit() = frontier.saturating_add(1_000);
    assert!(!scene.adapter.taint_lifts_at_fence_for_test(image));
    assert!(!scene.adapter.lift_fenced_image_taint(image));
    assert!(scene.adapter.is_tainted(image), "still tainted");
}

/// Site twin over a fenced taint: the same unminted S1-only subject
/// on an image that already carries fenced (liftable) evidence
/// leaves permanent evidence, so a void past the old fence lifts
/// nothing.
#[test]
fn object_journal_unminted_s1only_subject_permanentizes_a_fenced_taint() {
    let mut scene = Scene::new(image_default());
    let sign = function_id("C_SignInit");
    let mut begin = begin_bytes(1, 1, sign, 0);
    put_u64(&mut begin, 88, 0x9090_9090_9090_9090);
    begin[126] = 1;
    let _ = scene.ingest(&begin);
    let end = end_bytes(
        &begin,
        p11scope_ebpf_common::object_wire::OBJECT_ACTION_ACCESS,
        0,
        ENTRY_NS + 50,
    );
    let _ = scene.ingest(&end);
    let image = scene.adapter.pose_unminted_s1only_subject_for_test((1, 1));
    let frontier = scene.adapter.stream.consumed_through;
    // A fenced quarantine (the pre-grant shape) already covers the
    // image: the unowned subject must still make it permanent.
    scene
        .adapter
        .note_image_taint_at(image, Some(frontier), None);
    assert_eq!(
        scene.adapter.taint_evidence_for_test(image),
        Some(Some(frontier))
    );
    let (failure, pending) = scene
        .adapter
        .refuse_s1only_subjects(&mut scene.model)
        .expect("one S1-only subject");
    assert!(pending.is_none(), "settles inline");
    assert_eq!(failure.gap, JournalGap::ImageTainted);
    assert!(scene.adapter.is_tainted(image), "the image is tainted");
    assert_eq!(
        scene.adapter.taint_evidence_for_test(image),
        Some(None),
        "the taint carries no fence: no void can lift it"
    );
    // Even a void past every consumed ordinal leaves it in place.
    *scene.adapter.stream.voided_through.edit() = frontier.saturating_add(1_000);
    assert!(!scene.adapter.taint_lifts_at_fence_for_test(image));
    assert!(!scene.adapter.lift_fenced_image_taint(image));
    assert!(scene.adapter.is_tainted(image), "still tainted");
}

/// Twin: a state-changing pre-grant-released call that returns only
/// after the lift is unattributed state change and still taints;
/// a neutral one with a clean return is excused.
#[test]
fn object_journal_pregrant_release_state_changing_terminal_after_lift_taints() {
    for (name, taints) in [("C_CreateObject", true), ("C_SignInit", false)] {
        let mut scene = Scene::new(image_default());
        let function = function_id(name);
        let mut begin = begin_bytes(1, 1, function, 0);
        if !taints {
            put_u64(&mut begin, 88, 0x9090_9090_9090_9090);
            begin[126] = 1;
        }
        *scene.adapter.stream.voided_through.edit() = 5;
        scene.adapter.refuse_pregrant_disposed_raw(
            &mut scene.model,
            &[((COOKIE, EXEC), (1, 1), function)],
            5,
            JournalGap::PregrantNonAdmission,
        );
        assert!(scene.adapter.lift_fenced_image_taint((COOKIE, EXEC)));
        let action = if taints {
            OBJECT_ACTION_CREATE
        } else {
            p11scope_ebpf_common::object_wire::OBJECT_ACTION_ACCESS
        };
        let end = end_bytes(&begin, action, 0, ENTRY_NS + 50);
        let _ = scene.ingest(&end);
        assert_eq!(
            scene.adapter.image_refused((COOKIE, EXEC)),
            taints,
            "{name}"
        );
    }
}

/// Class site: every lift to a clean image purges state-changing
/// absences. RED before: a fenced lift kept the dropped create's
/// absence, so its late ABANDON was excused blindly on the clean
/// image instead of promoting.
#[test]
fn object_journal_fenced_lift_purges_state_changing_absences() {
    use p11scope_ebpf_common::object_journal::JOURNAL_REASON_SYNC_RETURN_RESULT_LOST;
    for (name, taints) in [("C_CreateObject", true), ("C_SignInit", false)] {
        let mut scene = Scene::new(image_default());
        let function = function_id(name);
        let mut begin = begin_bytes(1, 1, function, 0);
        if !taints {
            put_u64(&mut begin, 88, 0x9090_9090_9090_9090);
            begin[126] = 1;
        }
        assert_eq!(
            scene.ingest(&begin),
            JournalDisposition::BeginAdmitted,
            "{name}"
        );
        *scene.adapter.stream.voided_through.edit() = 5;
        scene.adapter.taint_image_at(
            (COOKIE, EXEC),
            TaintCause::Contradiction(JournalContradiction::TerminalBeforeBegin),
            Some(5),
        );
        assert!(
            scene.adapter.lift_fenced_image_taint((COOKIE, EXEC)),
            "{name}"
        );
        let abandon = abandon_bytes(1, 1, JOURNAL_REASON_SYNC_RETURN_RESULT_LOST, (COOKIE, EXEC));
        let _ = scene.ingest(&abandon);
        assert_eq!(
            scene.adapter.image_refused((COOKIE, EXEC)),
            taints,
            "{name}"
        );
    }
}

/// The typed O6-2b disclosure reason: exact count, frozen label,
/// and no reason for any other gap.
#[test]
fn pregrant_loss_gap_reason_is_typed_and_exact() {
    use super::joint_driver::pregrant_loss_gap_reason;
    assert_eq!(
        pregrant_loss_gap_reason(JournalGap::PregrantNonAdmission, 3).as_deref(),
        Some("joint_pregrant_nonadmission_history_loss calls=3")
    );
    assert_eq!(
        pregrant_loss_gap_reason(JournalGap::PregrantRawLoss, 1).as_deref(),
        Some("joint_pregrant_raw_loss_history_loss calls=1")
    );
    assert_eq!(pregrant_loss_gap_reason(JournalGap::ImageTainted, 1), None);
}

/// The grace keys on the lowest in-flight row: an older in-flight
/// row that already had its grace frame keeps the retry even beside
/// a newer one (a max would re-grant the orphan forever).
#[test]
fn seal_unbound_in_flight_grace_keys_on_the_oldest_row() {
    let (mut scene, bootstrap, audit) = metered_seal_scene(3);
    let frontier = scene.adapter.consumed_frontier().0;
    assert!(frontier >= 2, "room for an older in-flight row");
    scene
        .adapter
        .populate_unbound_in_flight_row_at_for_test((u64::MAX, 1), frontier - 1);
    scene
        .adapter
        .populate_unbound_barrier_row_for_test(frontier);
    let mut barrier = SealBarrierState::default();
    let mut budget = usize::MAX;
    let SealAttempt::Decided(Err(_)) =
        metered_seal_poll(&mut scene, &audit, &bootstrap, &mut barrier, &mut budget)
    else {
        panic!("the unbound rows barrier the seal");
    };
    assert_eq!(
        scene.adapter.sealing.seal_unbound_in_flight.get(),
        Some(frontier - 1)
    );
    // The older row already had its grace at its own frame.
    scene.adapter.sealing.unbound_grace_through.set(frontier - 1);
    assert!(
        !scene.adapter.take_unbound_in_flight_grace(frontier),
        "the orphaned older row retries toward the void shed"
    );
}

/// The reseed clear works in slices over the image's key list:
/// each slice clears at most its limit from its position, counts
/// one visit per key, and stops at the extent taken when the
/// reseed began, so a key appended later keeps its cuts.
#[test]
fn reseed_clear_slices_stop_at_the_opened_extent() {
    let mut adapter = JournalAdapter::new(JournalLimits::policy());
    adapter.pose_image_bucket_for_test(0x77, 1, 5);
    for key in adapter.domains.image_keys[&(0x77, 1)].clone() {
        adapter
            .domains.keys
            .edit()
            .get_mut(&key)
            .expect("posed key")
            .bootstraps
            .insert(1, 1);
    }
    let end = adapter.image_key_extent(0x77, 1);
    assert_eq!(end, 5);
    assert_eq!(
        adapter.image_key_extent(0x78, 1),
        0,
        "an unknown image is empty"
    );
    adapter.reset_births_visits_for_test();
    assert_eq!(adapter.clear_bootstraps_slice(0x77, 1, 0, end, 2), 2);
    assert_eq!(
        adapter.births_visits_for_test(),
        2,
        "one visit per cleared key"
    );
    let pinned = |adapter: &JournalAdapter| -> Vec<bool> {
        adapter.domains.image_keys[&(0x77, 1)]
            .iter()
            .map(|key| !adapter.domains.keys[key].bootstraps.is_empty())
            .collect()
    };
    assert_eq!(
        pinned(&adapter),
        [false, false, true, true, true],
        "the first slice cleared [0, 2) only"
    );
    // A later birth appends a sixth key with its own cut.
    let later = JournalDomainKey {
        domain_tag: 1,
        caller: 7,
        cookie: 0x77,
        exec: 1,
        router: 0,
        incarnation: 99,
    };
    adapter
        .domains.image_keys
        .edit()
        .entry((0x77, 1))
        .or_default()
        .push(later);
    adapter
        .domains.keys
        .edit()
        .insert(later, JournalDomainState::default());
    adapter
        .domains.keys
        .edit()
        .get_mut(&later)
        .expect("appended key")
        .bootstraps
        .insert(1, 1);
    let listed = adapter.domains.image_keys[&(0x77, 1)].clone();
    assert_eq!(
        listed.len(),
        6,
        "append-only: the later key follows the first five"
    );
    // Only [2, 5) may clear from here.
    adapter.reset_births_visits_for_test();
    assert_eq!(adapter.clear_bootstraps_slice(0x77, 1, 2, end, 64), end);
    assert_eq!(
        adapter.births_visits_for_test(),
        3,
        "the rest of the opened extent"
    );
    assert_eq!(
        pinned(&adapter),
        [false, false, false, false, false, true],
        "the slices cleared exactly the opened extent; the later key keeps its cut"
    );
}

/// A taint episode resumes in bounded passes even while another
/// expired image keeps restamping: the restamped image waits out
/// its own fresh quarantine (blocked, owed one record) without
/// holding the drain, so every other expired image records on
/// the next pass, and the restamped one records exactly one TTL
/// after its last stamp.
#[test]
fn object_journal_sweep_restamped_head_never_blocks_later_expiries() {
    let mut adapter = JournalAdapter::new(JournalLimits::policy());
    let head = (0x10, 1);
    let later = [(0x20, 1), (0x30, 1)];
    adapter.taint_image(head, TaintCause::SightingFailure);
    for image in later {
        adapter.taint_image(image, TaintCause::SightingFailure);
    }
    for _ in 0..TAINT_TTL_PASSES {
        adapter.tick_fallback_backoff();
    }
    // One slice short of finalizing: all three expired images
    // are owed records and pend in the drain.
    let mut budget = 3;
    assert!(adapter.sweep_expired_taints(&mut budget).is_empty());
    assert_eq!(budget, 0, "three expiries found, nothing finalized");
    // The head image keeps drawing fresh contradictions, one
    // restamp every pass.
    let mut recorded: Vec<((u64, u64), usize)> = Vec::new();
    for pass in 1..=40usize {
        adapter.taint_image(head, TaintCause::ClaimAmbiguity);
        adapter.tick_fallback_backoff();
        let mut budget = SCOPED_RECOVERY_SLICE;
        for expired in adapter.sweep_expired_taints(&mut budget) {
            recorded.push((expired.image, pass));
        }
        assert!(
            adapter.image_taint_blocks(head, 0),
            "pass {pass}: the restamped head stays blocked"
        );
        adapter.check_taint_expiry_index();
    }
    assert_eq!(
        recorded,
        vec![(later[0], 1), (later[1], 1)],
        "both later expiries record on the first pass; the restamped head never does"
    );
    for image in later {
        assert!(
            !adapter.image_taint_blocks(image, 0),
            "a recorded expiry unblocks"
        );
    }
    // Contradictions stop: the head records once its own
    // quarantine ends, exactly TTL passes after its last stamp.
    let mut head_records = Vec::new();
    for pass in 1..=TAINT_TTL_PASSES + 4 {
        adapter.tick_fallback_backoff();
        let mut budget = SCOPED_RECOVERY_SLICE;
        for expired in adapter.sweep_expired_taints(&mut budget) {
            head_records.push((expired.image, expired.cause, pass));
        }
        adapter.check_taint_expiry_index();
    }
    assert_eq!(
        head_records,
        vec![(head, Some(TaintCause::ClaimAmbiguity), TAINT_TTL_PASSES - 1)],
        "one record for the head, carrying its last cause, one TTL after its last stamp"
    );
    assert!(!adapter.image_taint_blocks(head, 0));
}

/// A restamp carries its image out of the drain but the sweep
/// still owns it: the read stays blocked even where its void
/// evidence is fenced, so no lift can take the owed record.
#[test]
fn object_journal_sweep_carried_restamp_stays_owned() {
    let mut adapter = JournalAdapter::new(JournalLimits::policy());
    let image = (0x10, 1);
    adapter.taint_image_at(image, TaintCause::SightingFailure, Some(1));
    for _ in 0..TAINT_TTL_PASSES {
        adapter.tick_fallback_backoff();
    }
    let mut budget = 1;
    assert!(adapter.sweep_expired_taints(&mut budget).is_empty());
    assert!(
        adapter.taint.sweep_pending.contains_key(&image),
        "the expiry pends"
    );
    adapter.taint_image_at(image, TaintCause::ClaimAmbiguity, Some(1));
    assert!(
        !adapter.taint.sweep_pending.contains_key(&image) && adapter.taint.sweep_carried.contains_key(&image),
        "the restamp carries it out of the drain"
    );
    assert!(
        adapter.image_taint_blocks(image, 5),
        "a carried image stays blocked above its fenced evidence"
    );
    adapter.check_taint_expiry_index();
}
