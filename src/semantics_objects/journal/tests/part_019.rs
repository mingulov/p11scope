
#[test]
fn stream_takeover_credits_the_aborted_scoped_lease_it_replaces() {
    // The pool fits the stream void once the aborted scoped void's
    // own lease is credited, but not both leases at once: the
    // takeover must progress at this limit (no repeated refusal),
    // carry every applied effect exactly once and leave the pool
    // charged with the stream void's lease alone.
    use super::joint_driver::RecoveryProgress;
    let mut harness = OwnerHarness::new(image_default());
    let (proofs, _fixtures) = attest_image_keys(&mut harness, 1);
    let proof = proofs[0];
    harness
        .owner
        .model_mut()
        .populate_domain_rows_for_test(proof.domain(), 97);
    harness
        .owner
        .adapter_mut()
        .domains.keys
        .edit()
        .get_mut(&proof.key)
        .expect("attested key")
        .model_registered = true;
    let key = proof.key;
    harness.owner.adapter_mut().break_scoped_for_watchdog(&[(
        key.caller,
        key.domain_tag,
        (key.cookie, key.exec),
        key.router,
    )]);
    let before = harness.owner.model().test_retire_units();
    let mut polls = 0usize;
    while harness.owner.model().test_retire_units() == before {
        let mut budget = 8usize;
        assert_eq!(
            harness.owner.void_ingest_break_bounded(&mut budget),
            Ok(RecoveryProgress::Yielded),
            "97 rows never finish under small credits"
        );
        polls += 1;
        assert!(polls < 1_000);
    }
    harness.owner.adapter_mut().break_stream_for_test();
    let (held, carried) = {
        let aborted = harness
            .owner
            .adapter()
            .voids.scoped_recovery
            .as_ref()
            .expect("the scoped void is mid-rows");
        assert!(aborted.lease.is_some(), "the scoped void holds its lease");
        (aborted.bytes, aborted.effects.effects.len())
    };
    let needed = super::joint_audit::raw_disposition_storage_bound(
        harness.owner.adapter(),
        harness.owner.model(),
    )
    .expect("bounded")
        + carried * 2 * size_of::<ObjectEffect>();
    let snapshot = harness.pool.snapshot();
    let others = snapshot.charged_bytes - held;
    harness.pool.reference_set_limit(others + held.max(needed));
    let mut budget = 64usize;
    assert!(
        harness.owner.void_ingest_break_bounded(&mut budget).is_ok(),
        "the replacement fits once the held lease is credited"
    );
    let (_, _) = drive_void_counting_model_rows(&mut harness, 64);
    let failure = harness
        .owner
        .pending_void_for_test()
        .expect("the stream void carries its failure");
    let count = |want: fn(&ObjectEffect) -> bool| {
        failure.effects.effects.iter().filter(|e| want(e)).count()
    };
    assert_eq!(count(|e| matches!(e, ObjectEffect::Retired { .. })), 97);
    assert_eq!(
        count(|e| matches!(e, ObjectEffect::SessionEnded { .. })),
        97
    );
    assert_eq!(harness.owner.pending_void_bytes_for_test(), Some(needed));
    assert!(
        harness.owner.pending_void_lease_is_exactly_for_test(needed),
        "the stream void holds exactly its own bound, no leftover of the old lease"
    );
}

/// A preservation basis that completes on the slice's last unit
/// leaves nothing for the decision: the slice yields and the doom
/// lands on later credit, never debiting below zero. One staged
/// mutating abandonment on one registered key, one-unit polls.
#[test]
fn stream_doom_preserve_yields_when_basis_spends_the_last_unit() {
    use p11scope_ebpf_common::object_journal::JOURNAL_REASON_ENTRY_COLLISION;
    let mut harness = OwnerHarness::new(image_default());
    let create = function_id("C_CreateObject");
    let (proofs, _fixtures) = attest_image_keys(&mut harness, 1);
    let proof = proofs[0];
    harness
        .owner
        .adapter_mut()
        .domains.keys
        .edit()
        .get_mut(&proof.key)
        .expect("attested key")
        .model_registered = true;
    let begin = begin_bytes(1, 1, create, 0);
    assert_eq!(harness.ingest(&begin), JournalDisposition::BeginAdmitted);
    let abandon = abandon_bytes(1, 1, JOURNAL_REASON_ENTRY_COLLISION, (COOKIE, EXEC));
    assert_eq!(harness.ingest(&abandon), JournalDisposition::AbandonStaged);
    harness.owner.adapter_mut().break_stream_for_test();
    let (polls, _) = drive_void_counting_model_rows(&mut harness, 1);
    assert!(polls > 3, "one-unit polls span the recovery");
    assert!(
        harness.owner.adapter().proof_refused_for_test(proof),
        "the gated doom completes on later credit"
    );
}

/// Debit before read on a claim-dependent preservation decision: an
/// effect-free unbounded abandonment with one neutral queued claim.
/// No poll reads more journal leaves (entries, claims) than the units
/// it debited; the neutral return still disposes per call.
#[test]
fn scoped_preserve_never_reads_a_queued_claim_before_paying() {
    use p11scope_ebpf_common::object_journal::JOURNAL_REASON_ENTRY_COLLISION;

    use super::joint_driver::RecoveryProgress;
    let mut harness = OwnerHarness::new(image_default());
    let getattr = function_id("C_GetAttributeValue");
    let (proofs, _fixtures) = attest_image_keys(&mut harness, 1);
    let key = proofs[0].key;
    let begin = begin_bytes(1, 1, getattr, 0);
    assert_eq!(harness.ingest(&begin), JournalDisposition::BeginAdmitted);
    let abandon = abandon_bytes(1, 1, JOURNAL_REASON_ENTRY_COLLISION, (COOKIE, EXEC));
    assert_eq!(harness.ingest(&abandon), JournalDisposition::AbandonStaged);
    {
        let adapter = harness.owner.adapter_mut();
        let staged = adapter.staged.open.values().next().expect("one open").begin;
        let claim = keepup_claim_for_begin(&staged, staged.session_word());
        adapter
            .claim_store.claims
            .edit()
            .entry(identity_of_begin(&staged))
            .or_default()
            .entry(key)
            .or_default()
            .push_back(claim);
        adapter.claim_store.claim_counts += 1;
        adapter.claim_store.index_claim(key);
    }
    harness.owner.adapter_mut().break_scoped_for_watchdog(&[(
        key.caller,
        key.domain_tag,
        (key.cookie, key.exec),
        key.router,
    )]);
    let mut polls = 0usize;
    loop {
        // One-unit polls first (a claim decision cannot start inside
        // them), then full credits to finish.
        let per_poll = if polls < 64 { 1 } else { SCOPED_RECOVERY_SLICE };
        let before = harness.owner.adapter().leaf_visits_for_test();
        let mut budget = per_poll;
        let progress = harness
            .owner
            .void_ingest_break_bounded(&mut budget)
            .expect("the bounded void never refuses its own budget");
        let visits = harness.owner.adapter().leaf_visits_for_test() - before;
        assert!(
            visits <= per_poll - budget,
            "poll {polls}: {visits} journal leaves read under {} units",
            per_poll - budget
        );
        polls += 1;
        assert!(polls < 10_000, "the bounded void always terminates");
        if let RecoveryProgress::Done(_) = progress {
            break;
        }
    }
    assert!(
        !harness.owner.adapter().domains.keys[&key].refused,
        "a neutral queued return disposes the abandoned read per call"
    );
}

/// I3, localized raw refusal: one tainted image's 98 staged rows and
/// one registered key holding 97 model rows. The deciding call visits
/// at most one credit of journal rows; the rest of the refusal (keys,
/// rows, refused begins, claims, model rows) runs per credit under
/// the Idle driver, and the filled failure keeps every effect and the
/// exact affected scope.
#[test]
fn localized_raw_refusal_visits_journal_rows_per_credit() {
    use super::joint_driver::RecoveryProgress;
    let mut harness = OwnerHarness::new(image_default());
    let (proofs, _fixtures) = attest_image_keys(&mut harness, 1);
    let proof = proofs[0];
    let create = function_id("C_CreateObject");
    assert_eq!(
        harness.ingest(&begin_bytes(1, 1, create, 0)),
        JournalDisposition::BeginAdmitted
    );
    harness
        .owner
        .adapter_mut()
        .populate_foreign_open_rows_for_test(97);
    let foreign = (COOKIE ^ 0x5eed_0000, EXEC);
    harness
        .owner
        .model_mut()
        .populate_domain_rows_for_test(proof.domain(), 97);
    harness
        .owner
        .adapter_mut()
        .domains.keys
        .edit()
        .get_mut(&proof.key)
        .expect("attested key")
        .model_registered = true;
    let before = harness.owner.adapter().leaf_visits_for_test();
    let mut failure = {
        let (adapter, model) = harness.owner.parts();
        adapter.refuse_disposed_raw_deferred(
            model,
            [foreign, (COOKIE, EXEC)].into_iter(),
            false,
            JournalGap::Malformed,
        )
    };
    let inline = harness.owner.adapter().leaf_visits_for_test() - before;
    assert!(
        inline <= SCOPED_RECOVERY_SLICE,
        "the refusal decision visits at most one credit of journal rows ({inline})"
    );
    let mut polls = 0usize;
    loop {
        let before = harness.owner.adapter().leaf_visits_for_test();
        let mut budget = SCOPED_RECOVERY_SLICE;
        let progress = harness
            .owner
            .void_ingest_break_bounded(&mut budget)
            .expect("the bounded driver never refuses its own budget");
        let visits = harness.owner.adapter().leaf_visits_for_test() - before;
        assert!(
            visits <= SCOPED_RECOVERY_SLICE - budget,
            "poll {polls}: {visits} journal leaves under {} units",
            SCOPED_RECOVERY_SLICE - budget
        );
        polls += 1;
        assert!(polls < 1_000, "the bounded refusal terminates");
        if progress != RecoveryProgress::Yielded {
            break;
        }
    }
    if let Some(ticket) = harness.owner.adapter_mut().take_raw_rejection()
        && let Some(done) = harness.owner.adapter_mut().take_rejection(ticket)
    {
        failure.fill_rejection(done);
    }
    let adapter = harness.owner.adapter();
    assert!(adapter.domains.keys[&proof.key].refused, "the tainted key refuses");
    assert!(
        adapter
            .staged.open
            .values()
            .all(|entry| !adapter.is_tainted(entry.image)),
        "every tainted image's staged row drops"
    );
    assert!(
        failure.affects_domain(proof.domain()),
        "the scope keeps the key"
    );
    let ended = failure
        .effects
        .effects
        .iter()
        .filter(|effect| matches!(effect, ObjectEffect::SessionEnded { .. }))
        .count();
    assert_eq!(ended, 97, "every model session's end reaches the failure");
}

#[test]
fn stream_void_preserves_one_key_per_credit() {
    // Fix7 machine twin (Codex fix4 finding 1, batch path): a
    // stream void over 65 live keys with one unclaimed mutating
    // abandonment must slice across credits -- one key per poll
    // through preservation -- instead of deciding synchronously,
    // and still fence every key, drain every open, invalidate
    // the stream and scope the failure to every domain.
    use p11scope_ebpf_common::object_journal::JOURNAL_REASON_ENTRY_COLLISION;

    use super::joint_driver::{JointVoidScope, RecoveryProgress};

    let mut harness = OwnerHarness::new(image_default());
    let create = function_id("C_CreateObject");
    let image = (COOKIE, EXEC);
    let (proofs, _fixtures) = attest_image_keys(&mut harness, 65);
    let begin = begin_bytes(1, 1, create, 0);
    assert_eq!(harness.ingest(&begin), JournalDisposition::BeginAdmitted);
    let abandon = abandon_bytes(1, 1, JOURNAL_REASON_ENTRY_COLLISION, image);
    assert_eq!(
        harness.ingest(&abandon),
        JournalDisposition::AbandonStaged,
        "the collision abandonment stages"
    );
    let upper = harness.owner.adapter().consumed_through_for_test();
    harness.owner.adapter_mut().break_stream_for_test();
    let mut calls = 0u64;
    let mut prev_built = 0usize;
    let voided = loop {
        let mut budget = 1usize;
        let progress = harness
            .owner
            .void_ingest_break_bounded(&mut budget)
            .expect("the bounded void never refuses its own budget");
        calls += 1;
        if calls == 1 {
            assert_eq!(
                progress,
                RecoveryProgress::Yielded,
                "one credit never decides a 65-key stream void at once"
            );
        }
        // The terminal poll retires the recovery, so per-poll
        // growth pins only while it stands.
        if progress == RecoveryProgress::Yielded {
            let (built, _) = harness
                .owner
                .adapter()
                .preserve_basis_progress_for_test(image);
            assert!(
                built >= prev_built && built - prev_built <= 1,
                "one credit builds at most one basis key ({prev_built} -> {built})"
            );
            prev_built = built;
        }
        assert!(calls < 10_000, "the bounded void always terminates");
        match progress {
            RecoveryProgress::Done(voided) => break voided,
            RecoveryProgress::Yielded => {}
        }
    };
    assert!(voided, "the stream void applies");
    assert_eq!(prev_built, 65, "the basis completes before the void lands");
    assert_eq!(
        harness.owner.take_last_void_scope(),
        Some(JointVoidScope::Stream),
        "the probe takes the stream branch"
    );
    assert!(
        harness.owner.adapter().image_tainted_for_test(image),
        "the unclaimed abandonment taints its image"
    );
    for proof in &proofs {
        assert!(
            !harness.owner.adapter().proof_refused_for_test(*proof),
            "taint precedence refuses no key"
        );
        assert_eq!(
            harness
                .owner
                .adapter()
                .domains.keys
                .get(&proof.key)
                .expect("fenced key")
                .void_fence,
            upper,
            "the stream void fences every key"
        );
    }
    assert!(
        harness.owner.adapter().staged.open.is_empty(),
        "the stream void drains every open"
    );
    assert!(
        harness.owner.adapter().invalidated_for_test(),
        "the stream void invalidates the stream"
    );
    assert_eq!(
        harness.owner.adapter().voided_through_for_test(),
        upper,
        "the stream void records its fence"
    );
    match &harness
        .owner
        .pending_void_for_test()
        .expect("the void carries its failure")
        .scope
    {
        SealFailureScope::AffectedDomains(domains) => assert_eq!(
            domains.len(),
            proofs.len(),
            "the stream failure scopes every domain"
        ),
        scope => panic!("the stream failure scopes every domain, got {scope:?}"),
    }
}

#[test]
fn seal_barrier_clear_can_consume_its_whole_reserve() {
    // 63 attested opens plus one capacity-refused BEGIN clear
    // with zero units left: the refused phase completes exactly
    // at its last member instead of yielding. One fewer open
    // leaves one unit. The watchdog must give the park phase
    // its own turn past such a scan instead of rescanning.
    for (opens, remainder) in [(63usize, 0usize), (62usize, 1usize)] {
        let mut scene = Scene::new_with_limits(
            image_default(),
            JournalLimits {
                open_calls: opens,
                thread_floors: 512,
                refused_begins: 8,
                domain_keys: 8,
                image_sightings: 8,
            },
        );
        let create = function_id("C_CreateObject");
        scene.attest();
        for thread in 1..=opens as u64 {
            let begin = begin_bytes(thread, 1, create, 0);
            assert_eq!(
                scene.ingest(&begin),
                JournalDisposition::BeginAdmitted,
                "{opens} opens: begin {thread} admits"
            );
        }
        let capped = begin_bytes(opens as u64 + 1, 1, create, 0);
        assert_eq!(
            scene.ingest(&capped),
            JournalDisposition::BeginRefusedCapacity,
            "{opens} opens: one more begin refuses on capacity"
        );
        assert!(
            !scene.adapter.has_seal_barrier(),
            "{opens} opens: attested staging bars nothing (control)"
        );
        let mut budget = SCOPED_RECOVERY_SLICE;
        assert_eq!(budget, 64, "the watchdog reserve is one slice");
        let check = scene.adapter.has_seal_barrier_bounded(&mut budget);
        assert_eq!(check, BarrierCheck::Clear, "{opens} opens: the scan clears");
        assert_eq!(
            budget, remainder,
            "{opens} opens: the clear leaves exactly its remainder"
        );
    }
}

#[test]
fn scoped_taint_removal_charges_each_entry_once() {
    // 75 charged opens on one unbound image, one with a staged
    // collision abandonment. Every one-unit recovery slice drops
    // at most one open: no single unit may shed the whole
    // census. At completion every dropped open that had not ended recorded its
    // absence, every H8 charge refunded, and the image tainted.
    use p11scope_ebpf_common::object_journal::JOURNAL_REASON_ENTRY_COLLISION;

    use super::joint_driver::RecoveryProgress;

    let mut harness = OwnerHarness::new(image_default());
    let create = function_id("C_CreateObject");
    let image = (NAMELESS, EXEC);
    for thread in 1..=75u64 {
        let begin = begin_bytes_image(thread, 1, create, 0, image);
        assert_eq!(
            harness.ingest(&begin),
            JournalDisposition::BeginAdmitted,
            "open {thread} admits"
        );
    }
    let abandon = abandon_bytes(1, 1, JOURNAL_REASON_ENTRY_COLLISION, image);
    assert_eq!(
        harness.ingest(&abandon),
        JournalDisposition::AbandonStaged,
        "the collision abandonment stages"
    );
    assert_eq!(harness.owner.adapter().staged.open.len(), 75);
    harness.owner.adapter_mut().stream.stream_broken = false;
    harness.owner.break_scoped_after_running_abandon(&[]);
    let mut calls = 0u64;
    let voided = loop {
        let before = harness.owner.adapter().staged.open.len();
        let mut budget = 1usize;
        let progress = harness
            .owner
            .void_ingest_break_bounded(&mut budget)
            .expect("the bounded void never refuses its own budget");
        calls += 1;
        let after = harness.owner.adapter().staged.open.len();
        assert!(
            before - after <= 1,
            "one recovery unit drops at most one open ({before} -> {after})"
        );
        assert!(calls < 10_000, "the bounded void always terminates");
        match progress {
            RecoveryProgress::Done(voided) => break voided,
            RecoveryProgress::Yielded => {}
        }
    };
    assert!(voided, "the scoped void applies");
    assert!(
        harness.owner.adapter().staged.open.is_empty(),
        "every affected open is removed"
    );
    assert_eq!(
        harness.owner.adapter().taint.derived_absent.len(),
        74,
        "every dropped open whose end is still to come records its absence"
    );
    assert_eq!(
        harness.owner.adapter().ledger().charged_bytes(),
        0,
        "every H8 charge refunds"
    );
    assert!(
        harness.owner.adapter().image_tainted_for_test(image),
        "the unaccounted abandonment taints its image"
    );
}

#[test]
fn scoped_void_runs_bounded_and_resumes_across_yields() {
    // A scoped void over 75 unbound opens advances in bounded
    // slices through the budget: tiny budgets yield with partial
    // progress (recovery persists), resuming completes with every
    // entry wiped exactly once (ledger census exact, no barrier,
    // scoped scope recorded once). One unbounded call must never
    // drain the whole census.
    use super::joint_driver::{JointVoidScope, RecoveryProgress};

    let mut harness = OwnerHarness::new(image_default());
    let create = function_id("C_CreateObject");
    for i in 0..75u64 {
        let image = (NAMELESS, EXEC + 100 + i);
        let begin = begin_bytes_image(1 + i, 1, create, 0, image);
        harness.ingest(&begin);
    }
    assert_eq!(
        harness.owner.adapter().staged.open.len(),
        75,
        "all barrier opens stage"
    );
    let h8_before = harness.owner.ledger().census();
    assert_eq!(h8_before, 75, "each open charges one H8 role");
    assert!(
        harness.owner.adapter().has_seal_barrier(),
        "the unbound opens bar seals before the void"
    );
    harness.owner.adapter_mut().stream.stream_broken = false;
    harness.owner.break_scoped_after_running_abandon(&[]);
    // Tiny budgets yield with partial, persisting progress: the
    // first slice classifies (nothing wiped yet), later slices
    // wipe. Recovery persists across the yield boundary (the
    // stop-interleave resume point).
    let mut budget = 10usize;
    assert_eq!(
        harness.owner.void_ingest_break_bounded(&mut budget),
        Ok(RecoveryProgress::Yielded),
        "a 10-unit budget cannot drain 75 opens at once"
    );
    assert_eq!(budget, 0, "the slice charges its whole budget");
    let progress = harness
        .owner
        .adapter()
        .scoped_recovery_progress_for_test()
        .expect("recovery persists across the yield");
    assert_eq!(
        progress.0, "classify-open",
        "the first slice is still classifying"
    );
    assert_eq!(
        harness.owner.adapter().staged.open.len(),
        75,
        "classification wipes nothing"
    );
    // Resume to completion through small budgets: every call
    // either yields or finishes, custody stays exact throughout,
    // and the void lands exactly once.
    let mut calls = 1u64;
    let done = loop {
        let mut budget = 10usize;
        calls += 1;
        match harness.owner.void_ingest_break_bounded(&mut budget) {
            Ok(RecoveryProgress::Yielded) => {
                assert!(
                    harness
                        .owner
                        .adapter()
                        .scoped_recovery_progress_for_test()
                        .is_some(),
                    "recovery persists across every yield"
                );
            }
            Ok(RecoveryProgress::Done(voided)) => break voided,
            Err(refusal) => panic!("the bounded void never refuses: {refusal:?}"),
        }
        assert!(calls < 1000, "the sliced recovery always terminates");
    };
    assert!(done, "the resumed recovery voids");
    assert!(
        calls > 2,
        "75 opens take several 10-unit slices, got {calls}"
    );
    assert_eq!(
        harness.owner.take_last_void_scope(),
        Some(JointVoidScope::Scoped),
        "the resumed void takes the scoped branch"
    );
    assert!(
        harness.owner.adapter().staged.open.is_empty(),
        "every wiped open leaves the map"
    );
    assert!(
        !harness.owner.adapter().has_seal_barrier(),
        "the resumed void sheds every barrier"
    );
    assert_eq!(
        harness.owner.ledger().census(),
        0,
        "every H8 role releases exactly once"
    );
    assert!(
        harness
            .owner
            .adapter()
            .scoped_recovery_progress_for_test()
            .is_none(),
        "no recovery stands after completion"
    );
    let mut budget = 1024usize;
    assert_eq!(
        harness.owner.void_ingest_break_bounded(&mut budget),
        Ok(RecoveryProgress::Done(false)),
        "the void applies exactly once"
    );
}

#[test]
fn seal_barrier_check_runs_bounded_and_resumes() {
    // Clearing 75 attested opens takes several 10-unit barrier
    // slices (no early exit without a barrier): tiny budgets
    // yield with the scan persisting, resuming clears. A barrier
    // still reports as soon as its first member is examined.
    let mut harness = OwnerHarness::new(image_default());
    let create = function_id("C_CreateObject");
    harness.attest();
    for i in 0..75u64 {
        let begin = begin_bytes(1 + i, 1, create, 0);
        harness.ingest(&begin);
    }
    assert!(
        !harness.owner.adapter().has_seal_barrier(),
        "attested opens bar nothing (control)"
    );
    let mut budget = 10usize;
    assert_eq!(
        harness
            .owner
            .adapter_mut()
            .has_seal_barrier_bounded(&mut budget),
        BarrierCheck::Yielded,
        "10 units cannot clear 75 opens at once"
    );
    let mut calls = 1u64;
    let cleared = loop {
        let mut budget = 10usize;
        calls += 1;
        match harness
            .owner
            .adapter_mut()
            .has_seal_barrier_bounded(&mut budget)
        {
            BarrierCheck::Yielded => {}
            BarrierCheck::Clear => break true,
            BarrierCheck::Barrier => break false,
            BarrierCheck::BirthMismatch => {
                unreachable!("watchdog barrier scan never reports birth mismatch")
            }
        }
        assert!(calls < 1000, "the sliced scan always terminates");
    };
    assert!(cleared, "the resumed scan clears");
    assert!(calls > 2, "75 opens take several slices, got {calls}");
    // One unbound open barriers at once (early exit, still bounded).
    let barrier = begin_bytes_image(999, 1, create, 0, (NAMELESS, EXEC));
    harness.ingest(&barrier);
    let mut budget = 1024usize;
    assert_eq!(
        harness
            .owner
            .adapter_mut()
            .has_seal_barrier_bounded(&mut budget),
        BarrierCheck::Barrier,
        "the scan reports the barrier"
    );
}

#[test]
fn object_journal_ingest_break_void_drops_pre_break_begin() {
    // Keyrows C1 twin 3: an END ingested after the re-sync whose
    // BEGIN came before the void never converts: the void dropped
    // staged custody, so the terminal meets no open entry.
    use p11scope_ebpf_common::object_wire::OBJECT_ACTION_CREATE;

    let mut scene = Scene::new(image_default());
    let create = function_id("C_CreateObject");
    let begin = begin_bytes(1, 1, create, 0);
    scene.ingest(&begin);
    assert!(!scene.adapter.staged.open.is_empty(), "the BEGIN stages");
    let failure = scene
        .adapter
        .void_ingest_break_inner(&mut scene.model, JournalGap::IngestBreakLoss);
    assert_eq!(failure.gap, JournalGap::IngestBreakLoss);
    assert!(
        scene.adapter.staged.open.is_empty(),
        "the void drops staged custody"
    );
    let producers = scene.producers();
    assert!(scene.adapter.bind_resource_producers(&producers));
    let cut = crate::events::EventDrain::over_domain(
        crate::events::ScriptedRecords::records(Vec::<Vec<u8>>::new(), 1),
        scene.retained_events.clone(),
    )
    .consumption_cut()
    .expect("an idle drain names its cut");
    scene
        .adapter
        .resolve_birth_cut(&cut, &producers)
        .expect("the linked lane re-syncs");
    let end = end_bytes(&begin, OBJECT_ACTION_CREATE, 0, ENTRY_NS + 50);
    assert_eq!(
        scene.ingest(&end),
        JournalDisposition::Contradiction(JournalContradiction::TerminalBeforeBegin),
        "the pre-void BEGIN is gone: the END never converts"
    );
    assert!(scene.adapter.staged.open.is_empty(), "no entry is recreated");
}

#[test]
fn object_journal_ingest_break_prepaid_storage_covers_fenced_void() {
    // Keyrows C1 twin 4: the void's prepaid bound covers the fenced
    // void's actual failure buffers (scope plus preserve/fence
    // effects) with a full second failure share to spare, and the
    // preserve step refuses the doomed live key before the fence
    // lands.
    use crate::semantics_edge::resources::OWNED_ALLOCATION_PADDING;
    use p11scope_ebpf_common::object_journal::JOURNAL_REASON_ENTRY_COLLISION;
    use p11scope_ebpf_common::object_wire::OBJECT_ACTION_CREATE;

    let mut scene = Scene::new(image_default());
    let proof = scene.attest();
    let create = function_id("C_CreateObject");
    let begin = begin_bytes(1, 1, create, 0);
    scene.ingest(&begin);
    scene.ingest(&end_bytes(&begin, OBJECT_ACTION_CREATE, 0, ENTRY_NS + 50));
    let bootstrap = scene.bootstrap(proof, 0);
    scene.seal(&bootstrap).expect("first seal registers");
    // A second call abandoned unboundedly on the live image: the
    // preserve step dooms the live key (a key accounts the image,
    // so the taint path does not apply).
    let outer = begin_bytes(1, 2, create, 0);
    scene.ingest(&outer);
    let abandon = abandon_bytes(1, 2, JOURNAL_REASON_ENTRY_COLLISION, (COOKIE, EXEC));
    assert_eq!(scene.ingest(&abandon), JournalDisposition::AbandonStaged);
    let bound = crate::semantics_objects::journal::joint_audit::raw_disposition_storage_bound(
        &scene.adapter,
        &scene.model,
    )
    .expect("finite void bound");
    let failure = scene
        .adapter
        .void_ingest_break_inner(&mut scene.model, JournalGap::IngestBreakLoss);
    assert_eq!(failure.gap, JournalGap::IngestBreakLoss);
    assert_eq!(
        failure.fence,
        Some(scene.adapter.stream.consumed_through),
        "the void records its fence"
    );
    let state = scene.adapter.domains.keys.get(&proof.key).expect("live key");
    assert!(
        state.refused,
        "the preserved abandonment refuses its live key"
    );
    let keys_total = scene.adapter.joint_void_diagnosis().keys_total as usize;
    assert_eq!(keys_total, 1);
    // Same accounting as the frame's `failure_storage`: capacity
    // bytes plus one allocation pad per non-empty buffer.
    let padded = |count: usize, unit: usize| {
        count.checked_mul(unit).expect("bounded test sizes")
            + if count == 0 {
                0
            } else {
                OWNED_ALLOCATION_PADDING
            }
    };
    let actual = padded(keys_total, std::mem::size_of::<ObjectDomain>())
        + padded(
            failure.effects.effects.capacity(),
            std::mem::size_of::<ObjectEffect>(),
        );
    assert!(
        bound
            >= std::mem::size_of::<crate::semantics_objects::journal::joint_driver::RawDisposition>(
            ) + std::mem::size_of::<
                crate::semantics_objects::journal::joint_audit::IngestedJointQuantum,
            >() + 2 * actual,
        "prepaid {bound} covers the fenced void's actual {actual} twice over"
    );
}

#[test]
fn object_journal_audit_void_records_fence_on_failure() {
    // Keyrows B1 twin: a seal voided through a failed audit records
    // the void's fence on its failure; a proof-only refusal below
    // the fence records none.
    use p11scope_ebpf_common::object_wire::OBJECT_ACTION_CREATE;

    let mut scene = Scene::new(image_default());
    let proof = scene.attest();
    let create = function_id("C_CreateObject");
    let begin = begin_bytes(1, 1, create, 0);
    scene.ingest(&begin);
    scene.ingest(&end_bytes(&begin, OBJECT_ACTION_CREATE, 0, ENTRY_NS + 50));
    let bootstrap = scene.bootstrap(proof, 0);
    let frontier = scene.adapter.consumed_frontier();
    let malformed = JournalAuditReceipt::scripted(
        7,
        7,
        None,
        1,
        H3DispositionEvidence::scripted_clean(scene.adapter.stream.consumed_through),
        scene.closure_generation(),
    );
    let failure = scene
        .seal_explicit(
            &malformed,
            &bootstrap,
            frontier,
            SessionBirthEvidence::scripted_for_receipt(&bootstrap),
        )
        .expect_err("malformed tick refuses");
    assert_eq!(failure.gap, JournalGap::Malformed);
    assert_eq!(
        failure.fence,
        Some(scene.adapter.stream.consumed_through),
        "an audit void records its fence"
    );
    let fence = scene.adapter.stream.consumed_through;
    let below = BootstrapReceipt::scripted(
        proof,
        BirthKind::AbsenceAppearance,
        fence - 1,
        scene.closure_generation(),
    );
    let audit = scene.audit();
    let refused = scene
        .seal_explicit(
            &audit,
            &below,
            frontier,
            SessionBirthEvidence::scripted_for_receipt(&below),
        )
        .expect_err("birth below the fence refuses");
    assert_eq!(refused.gap, JournalGap::BootstrapMismatch);
    assert_eq!(refused.fence, None, "a proof-only refusal records no fence");
}
