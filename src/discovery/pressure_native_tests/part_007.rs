
/// Arm-outcome mapping truth table: ordinary and generation-lost
/// failures plus invariants fail; successful, deferred and unarmable
/// attempts pass.
#[test]
fn arm_outcome_failed_classifies_arm_kinds() {
    use ArmOutcomeKind::{
        Changed, Deferred, GenerationLost, Invariant, NotArmable, OrdinaryFailure,
    };
    for (kind, failed) in [
        (Changed, false),
        (
            Deferred {
                site: ArmDeferralSite::PinsWait,
            },
            false,
        ),
        (
            Deferred {
                site: ArmDeferralSite::ApplyDenied,
            },
            false,
        ),
        (NotArmable, false),
        (OrdinaryFailure, true),
        (GenerationLost, true),
        (Invariant, true),
    ] {
        assert_eq!(arm_outcome_failed(kind), failed, "{kind:?}");
    }
}

/// Sticky-row and kill-decision truth tables: exactly one row
/// holds (absence and duplication fail closed); the row violation
/// splits queued from drained-but-admitted; the kill exits at first
/// admission sighting normally and at proven service (or budget end
/// carrying the row) when pre-admitted; only a completing twin
/// ticket frees a slot.
#[test]
fn head_row_and_exit_predicates_classify() {
    for (rows, ok) in [(0, false), (1, true), (2, false)] {
        assert_eq!(head_rows_ok(rows), ok, "rows={rows}");
    }
    for (requested, admitted, rows, violated) in [
        (true, false, 1, false),
        (true, false, 0, true),
        (true, false, 2, true),
        (true, true, 1, false),
        (true, true, 0, true),
        (false, true, 1, false),
        (false, true, 0, true),
        (false, true, 2, true),
        (false, false, 0, false),
        (false, false, 1, false),
        (false, false, 2, false),
    ] {
        assert_eq!(
            head_row_violation(requested, admitted, rows).is_some(),
            violated,
            "req={requested} adm={admitted} rows={rows}"
        );
    }
    assert_eq!(
        head_row_violation(true, false, 0),
        Some("the head request lacks its unfinished row")
    );
    assert_eq!(
        head_row_violation(false, true, 0),
        Some("the admitted head lost its unfinished row")
    );
    let admitted = HeadLatch::Admitted {
        lineage: BTreeSet::from([7]),
    };
    for (latch, pre, exit) in [
        (&HeadLatch::Unadmitted, false, false),
        (&HeadLatch::Unadmitted, true, false),
        (&admitted, false, true),
        (&admitted, true, false),
        (&HeadLatch::Serviced, false, true),
        (&HeadLatch::Serviced, true, true),
    ] {
        assert_eq!(
            kill_should_exit(latch, pre),
            exit,
            "latch={latch:?} pre={pre}"
        );
    }
    for (pre, ticks, exit) in [
        (false, 0, false),
        (false, 30, false),
        (true, 0, false),
        (true, 29, false),
        (true, 30, true),
        (true, 31, true),
    ] {
        assert_eq!(kill_budget_exit(pre, ticks), exit, "pre={pre} t={ticks}");
    }
    for (prev, now, freed) in [
        (false, false, false),
        (false, true, false),
        (true, false, true),
        (true, true, false),
    ] {
        assert_eq!(
            slot_freed_this_tick(prev, now),
            freed,
            "prev={prev} now={now}"
        );
    }
}

/// Builds a synthetic ledger entry for latch transition tests (the
/// latch reads order and fields, never ordinals).
fn refresh_test_entry(
    pid: u32,
    serial: u64,
    prev_serial: Option<u64>,
    occupancy: usize,
    kind: RefreshEventKind,
    cause: Option<RefreshRemovalCause>,
) -> RefreshLedgerEntry {
    RefreshLedgerEntry {
        ordinal: 0,
        pid,
        serial,
        prev_serial,
        occupancy,
        kind,
        cause,
    }
}

/// Latch transition table: every state/input edge of
/// `head_latch_tick` over synthetic ledger slices. Admission needs
/// below-capacity intake (or a kill freed slot); service needs an
/// exact-lineage `Completed` record; every removal, escalation shed,
/// foreign generation and queue/ledger divergence fails closed with
/// its exact violation.
#[test]
fn head_latch_transitions_classify() {
    use HeadLatch::{Admitted, Serviced, Unadmitted};
    use HeadLatchViolation::{
        AtCapacity, DroppedPassEscalation, ForeignGeneration, LedgerGap, SilentRemoval,
    };
    use RefreshEventKind::{
        Admitted as EvAdmitted, Completed, CompletedEscalated, Removed, Renewed,
    };
    use RefreshRemovalCause::{ExitReclaim, OwnerClear};
    const HEAD: u32 = 4242;
    const OTHER: u32 = 777;
    let lin = |serials: &[u64]| Admitted {
        lineage: serials.iter().copied().collect(),
    };
    let adm = |pid: u32, serial: u64, occ: usize| {
        refresh_test_entry(pid, serial, None, occ, EvAdmitted, None)
    };
    let comp = |pid: u32, serial: u64| refresh_test_entry(pid, serial, None, 0, Completed, None);
    let esc =
        |pid: u32, serial: u64| refresh_test_entry(pid, serial, None, 0, CompletedEscalated, None);
    // (state, requested, freed, entries, next, violation)
    type LatchRow = (
        HeadLatch,
        bool,
        bool,
        Vec<RefreshLedgerEntry>,
        HeadLatch,
        Option<HeadLatchViolation>,
    );
    let rows: Vec<LatchRow> = vec![
        (Unadmitted, false, false, vec![], Unadmitted, None),
        (
            Unadmitted,
            true,
            false,
            vec![adm(HEAD, 10, 100)],
            lin(&[10]),
            None,
        ),
        (
            Unadmitted,
            true,
            false,
            vec![adm(HEAD, 10, 256)],
            Unadmitted,
            Some(AtCapacity { occupancy: 256 }),
        ),
        (
            Unadmitted,
            true,
            true,
            vec![adm(HEAD, 10, 256)],
            lin(&[10]),
            None,
        ),
        (
            Unadmitted,
            true,
            false,
            vec![adm(HEAD, 10, 257)],
            Unadmitted,
            Some(AtCapacity { occupancy: 257 }),
        ),
        (
            Unadmitted,
            true,
            false,
            vec![],
            Unadmitted,
            Some(LedgerGap {
                detail: "queue without admission record",
            }),
        ),
        (
            Unadmitted,
            true,
            false,
            vec![refresh_test_entry(HEAD, 11, Some(10), 0, Renewed, None)],
            Unadmitted,
            Some(LedgerGap {
                detail: "renewal without admission",
            }),
        ),
        (
            Unadmitted,
            false,
            false,
            vec![comp(HEAD, 10)],
            Unadmitted,
            Some(LedgerGap {
                detail: "completion without admission",
            }),
        ),
        (
            Unadmitted,
            false,
            false,
            vec![refresh_test_entry(
                HEAD,
                10,
                None,
                0,
                Removed,
                Some(ExitReclaim),
            )],
            Unadmitted,
            Some(SilentRemoval {
                cause: Some(ExitReclaim),
            }),
        ),
        (
            Unadmitted,
            false,
            false,
            vec![adm(OTHER, 1, 5), comp(OTHER, 1)],
            Unadmitted,
            None,
        ),
        (lin(&[10]), true, false, vec![], lin(&[10]), None),
        (
            lin(&[10]),
            true,
            false,
            vec![refresh_test_entry(HEAD, 11, Some(10), 0, Renewed, None)],
            lin(&[10, 11]),
            None,
        ),
        (
            lin(&[10]),
            true,
            false,
            vec![refresh_test_entry(HEAD, 11, Some(9), 0, Renewed, None)],
            lin(&[10]),
            Some(LedgerGap {
                detail: "renewal of unknown generation",
            }),
        ),
        (
            lin(&[10]),
            true,
            false,
            vec![refresh_test_entry(HEAD, 11, None, 0, Renewed, None)],
            lin(&[10]),
            Some(LedgerGap {
                detail: "renewal without previous serial",
            }),
        ),
        (
            lin(&[10]),
            false,
            false,
            vec![comp(HEAD, 10)],
            Serviced,
            None,
        ),
        (
            lin(&[10]),
            false,
            false,
            vec![comp(HEAD, 99)],
            lin(&[10]),
            Some(ForeignGeneration { serial: 99 }),
        ),
        (
            lin(&[10]),
            false,
            false,
            vec![],
            lin(&[10]),
            Some(SilentRemoval { cause: None }),
        ),
        (
            lin(&[10]),
            false,
            false,
            vec![refresh_test_entry(
                HEAD,
                10,
                None,
                0,
                Removed,
                Some(OwnerClear),
            )],
            lin(&[10]),
            Some(SilentRemoval {
                cause: Some(OwnerClear),
            }),
        ),
        (
            lin(&[10]),
            true,
            false,
            vec![refresh_test_entry(
                HEAD,
                10,
                None,
                0,
                Removed,
                Some(OwnerClear),
            )],
            lin(&[10]),
            Some(SilentRemoval {
                cause: Some(OwnerClear),
            }),
        ),
        (
            lin(&[10]),
            true,
            false,
            vec![adm(HEAD, 11, 5)],
            lin(&[10]),
            Some(LedgerGap {
                detail: "admission while already admitted",
            }),
        ),
        (
            Unadmitted,
            false,
            false,
            vec![adm(HEAD, 10, 100), comp(HEAD, 10)],
            Serviced,
            None,
        ),
        (Serviced, false, false, vec![], Serviced, None),
        (
            Serviced,
            true,
            false,
            vec![],
            Serviced,
            Some(LedgerGap {
                detail: "reappearance without re-admission",
            }),
        ),
        (
            Serviced,
            false,
            false,
            vec![comp(HEAD, 10)],
            Serviced,
            Some(LedgerGap {
                detail: "completion after service",
            }),
        ),
        (
            Serviced,
            false,
            false,
            vec![refresh_test_entry(HEAD, 11, Some(10), 0, Renewed, None)],
            Serviced,
            Some(LedgerGap {
                detail: "renewal after service",
            }),
        ),
        (
            Serviced,
            true,
            false,
            vec![adm(HEAD, 11, 100)],
            lin(&[11]),
            None,
        ),
        (
            Serviced,
            true,
            false,
            vec![adm(HEAD, 11, 256)],
            Serviced,
            Some(AtCapacity { occupancy: 256 }),
        ),
        (
            Serviced,
            true,
            true,
            vec![adm(HEAD, 11, 256)],
            lin(&[11]),
            None,
        ),
        // An escalation shed is removal in every latch state, even
        // when the serial matches the lineage: the inventory
        // transaction failed, so it proves no service.
        (
            Unadmitted,
            false,
            false,
            vec![esc(HEAD, 10)],
            Unadmitted,
            Some(DroppedPassEscalation { serial: 10 }),
        ),
        (
            lin(&[10]),
            false,
            false,
            vec![esc(HEAD, 10)],
            lin(&[10]),
            Some(DroppedPassEscalation { serial: 10 }),
        ),
        (
            Serviced,
            false,
            false,
            vec![esc(HEAD, 10)],
            Serviced,
            Some(DroppedPassEscalation { serial: 10 }),
        ),
    ];
    for (i, (state, requested, freed, entries, next, violation)) in rows.into_iter().enumerate() {
        assert_eq!(
            head_latch_tick(&state, HEAD, requested, freed, &entries),
            (next, violation),
            "row {i}"
        );
    }
}

/// Census-reader integration on a scripted engine: drives the real
/// registry seam (preflight/prepare/tombstone/remove with real ledger
/// entries) through retire, recycled-slot rearm, dangling preflight,
/// refusal, foreign prepare, occupied prepare and view-drop phases,
/// asserting the exact census facts plus the classifier verdict at
/// each phase. The rearm phase proves the `Rearmed` branch end to end
/// (census to verdict) with a genuinely recycled slot id and a
/// stamped incarnation.
#[test]
fn suffix_tick_census_accounts_ledger_events_on_a_scripted_engine() {
    const WHAT: &str = "suffix-census-scripted";
    struct Sleeper {
        child: Child,
    }
    impl Drop for Sleeper {
        fn drop(&mut self) {
            let _ = self.child.kill();
            let _ = self.child.wait();
        }
    }
    fn sleeper() -> Sleeper {
        Sleeper {
            child: Command::new("sleep")
                .arg("120")
                .stdin(Stdio::null())
                .stdout(Stdio::null())
                .stderr(Stdio::null())
                .spawn()
                .expect("a sleeper peer"),
        }
    }
    fn spec(view: ProcessViewId) -> LoaderContextSpec {
        LoaderContextSpec {
            view,
            loader: PinnedObjectId(9),
            mapping: None,
            hook: scopekit_elf::SymbolFact {
                virtual_address: 0x2100,
                file_offset: 0x2100,
            },
            state_address: None,
        }
    }
    let owned_peer = sleeper();
    let foreign_peer = sleeper();
    let owned_pid = owned_peer.child.id();
    let foreign_pid = foreign_peer.child.id();
    let owned: BTreeSet<u32> = BTreeSet::from([owned_pid]);
    let mut engine = Engine::empty();
    let view_a = ProcessViewId::for_test(0);
    let view_b = ProcessViewId::for_test(1);
    engine
        .view_table.views
        .push(ProcessView::open(view_a, owned_pid).expect("owned view"));
    engine
        .view_table.views
        .push(ProcessView::open(view_b, foreign_pid).expect("foreign view"));
    engine.view_table.ids.set_next(2);
    // Fill to capacity on filler views over the owned pid (254 more
    // views, one context each): later rearms must recycle, never take
    // fresh ids.
    for _ in 0..(MAX_LOADER_CONTEXTS - 2) {
        let view = ProcessViewId::for_test(engine.view_table.ids.next());
        engine.view_table.ids.set_next(engine.view_table.ids.next() + 1);
        engine
            .view_table.views
            .push(ProcessView::open(view, owned_pid).expect("filler view"));
    }
    let prepare_on = |engine: &mut Engine, view: ProcessViewId| {
        let prepared = engine
            .loader_registry
            .preflight(spec(view))
            .expect("scripted preflight");
        engine
            .loader_registry
            .prepare(prepared)
            .expect("scripted prepare")
    };
    let id_a = prepare_on(&mut engine, view_a);
    assert_eq!(id_a.get(), 1, "{WHAT}: first id");
    let id_b = prepare_on(&mut engine, view_b);
    assert_eq!(id_b.get(), 2, "{WHAT}: second id");
    for view in engine
        .view_table.views
        .iter()
        .skip(2)
        .map(ProcessView::id)
        .collect::<Vec<_>>()
    {
        prepare_on(&mut engine, view);
    }
    assert_eq!(engine.loader_registry.successful_prepare_count(), 256);
    engine.loader_registry.mark_attached(id_a).unwrap();

    // Retire: the owned context leaves through tombstone+remove.
    let start = suffix_tick_snapshot(&engine, None);
    assert_eq!(minted_ids(&engine).len(), 256);
    engine.loader_registry.tombstone(id_a).unwrap();
    engine.loader_registry.remove(id_a).unwrap();
    let census = suffix_tick_census(&engine, &owned, None, &start, false);
    assert_eq!((census.minted_before, census.minted_after), (256, 255));
    assert_eq!((census.prepares_ok, census.removes_ok), (0, 1));
    assert_eq!(census.failed_attempts, 0);
    assert!(census.views_stable);
    assert!(census.views_balanced);
    assert_eq!(suffix_tick_verdict(census), Ok(SuffixTickVerdict::Retired));

    // Rearm: the owned view takes back its own freed slot (lowest
    // free), with a stamped incarnation on the reused slot.
    let start = suffix_tick_snapshot(&engine, None);
    let rearmed = prepare_on(&mut engine, view_a);
    assert_eq!(rearmed.get(), 1, "{WHAT}: the freed slot recycles");
    assert!(
        engine
            .loader_registry
            .context(rearmed)
            .unwrap()
            .incarnation_start_ns
            .is_some(),
        "{WHAT}: the reused slot stamps its incarnation"
    );
    let census = suffix_tick_census(&engine, &owned, None, &start, false);
    assert_eq!((census.minted_before, census.minted_after), (255, 256));
    assert_eq!((census.prepares_ok, census.removes_ok), (1, 0));
    assert_eq!(census.failed_attempts, 0);
    assert_eq!(census.foreign_prepares, 0);
    assert_eq!(census.occupied_prepares, 0);
    assert!(census.views_balanced);
    assert_eq!(census.max_contexts_per_view, 1);
    assert_eq!(suffix_tick_verdict(census), Ok(SuffixTickVerdict::Rearmed));

    // Refusal at capacity: no free slot, so the preflight fails with
    // the named capacity reason and the tick fails on it.
    let start = suffix_tick_snapshot(&engine, None);
    let refusal = engine.loader_registry.preflight(spec(view_a)).unwrap_err();
    assert_eq!(
        refusal,
        crate::discovery::loader::LOADER_CAPACITY_EXHAUSTED_REASON
    );
    let census = suffix_tick_census(&engine, &owned, None, &start, false);
    assert_eq!(census.failed_attempts, 1);
    assert_eq!(
        suffix_tick_verdict(census),
        Err("a loader rearm attempt failed")
    );

    // Dangling preflight: free one filler slot, then preflight
    // without preparing (the Deferred shape). No allocation, no
    // failure: an ordinary retire tick.
    let filler_three = crate::discovery::loader::LoaderContextId::from_case_id(2);
    engine
        .loader_registry
        .cancel_prepared(filler_three)
        .unwrap();
    let start = suffix_tick_snapshot(&engine, None);
    engine.loader_registry.remove(filler_three).unwrap();
    let _dangling = engine
        .loader_registry
        .preflight(spec(view_a))
        .expect("a freed slot preflights");
    let census = suffix_tick_census(&engine, &owned, None, &start, false);
    assert_eq!((census.prepares_ok, census.removes_ok), (0, 1));
    assert_eq!(census.failed_attempts, 0);
    assert_eq!(suffix_tick_verdict(census), Ok(SuffixTickVerdict::Retired));

    // Foreign prepare: the freed slot goes to the foreign view.
    let start = suffix_tick_snapshot(&engine, None);
    let foreign_id = prepare_on(&mut engine, view_b);
    assert_eq!(foreign_id.get(), 3, "{WHAT}: the freed slot recycles");
    let census = suffix_tick_census(&engine, &owned, None, &start, false);
    assert_eq!(census.foreign_prepares, 1);
    assert_eq!(census.max_contexts_per_view, 2);
    assert_eq!(
        suffix_tick_verdict(census),
        Err("a rearm prepared a non-owned view")
    );

    // Occupied prepare: the owned view already holds a context.
    let filler_four = crate::discovery::loader::LoaderContextId::from_case_id(3);
    engine.loader_registry.cancel_prepared(filler_four).unwrap();
    let start = suffix_tick_snapshot(&engine, None);
    engine.loader_registry.remove(filler_four).unwrap();
    let _second_on_a = prepare_on(&mut engine, view_a);
    let census = suffix_tick_census(&engine, &owned, None, &start, false);
    assert_eq!(census.occupied_prepares, 1);
    assert_eq!(census.max_contexts_per_view, 2);
    assert_eq!(
        suffix_tick_verdict(census),
        Err("a rearm targeted an occupied view")
    );

    // View drop: the owned view leaves with its contexts still
    // registered. Conservation breaks too, but the view set reports
    // first: a lost view is not a retirement.
    let start = suffix_tick_snapshot(&engine, None);
    engine.view_table.views.retain(|view| view.id() != view_a);
    let census = suffix_tick_census(&engine, &owned, None, &start, false);
    assert!(!census.views_stable);
    assert_eq!(
        suffix_tick_verdict(census),
        Err("the resident view set changed during the suffix")
    );
}

/// Census-reader integration, second engine: tombstoned-in-place
/// overwrite (accepted with an implicit retirement), rolled-back arm
/// (fails as an arm failure, not an imbalance), same-id view reuse
/// through the real allocate/release funnel (fails on generation,
/// not just membership), and a doubled identical gap failure (one
/// deduped skip row, two traced failures).
#[test]
fn suffix_tick_census_accepts_contract_recycling_shapes() {
    const WHAT: &str = "suffix-census-recycling";
    struct Sleeper {
        child: Child,
    }
    impl Drop for Sleeper {
        fn drop(&mut self) {
            let _ = self.child.kill();
            let _ = self.child.wait();
        }
    }
    fn spec(view: ProcessViewId) -> LoaderContextSpec {
        LoaderContextSpec {
            view,
            loader: PinnedObjectId(9),
            mapping: None,
            hook: scopekit_elf::SymbolFact {
                virtual_address: 0x2100,
                file_offset: 0x2100,
            },
            state_address: None,
        }
    }
    let peer = Sleeper {
        child: Command::new("sleep")
            .arg("120")
            .stdin(Stdio::null())
            .stdout(Stdio::null())
            .stderr(Stdio::null())
            .spawn()
            .expect("a sleeper peer"),
    };
    let owned_pid = peer.child.id();
    let owned: BTreeSet<u32> = BTreeSet::from([owned_pid]);
    let mut engine = Engine::empty();
    let view_a = ProcessViewId::for_test(0);
    let view_c = ProcessViewId::for_test(1);
    let view_d = ProcessViewId::for_test(2);
    for view in [view_a, view_c, view_d] {
        engine
            .view_table.views
            .push(ProcessView::open(view, owned_pid).expect("owned view"));
    }
    engine.view_table.ids.set_next(100);
    // Fill to capacity without views (registry mechanics only): later
    // prepares must recycle, never take fresh ids.
    for ordinal in 0..(MAX_LOADER_CONTEXTS - 2) {
        let prepared = engine
            .loader_registry
            .preflight(spec(ProcessViewId::for_test(1000 + ordinal as u32)))
            .expect("envelope fill must preflight");
        engine
            .loader_registry
            .prepare(prepared)
            .expect("envelope fill must prepare");
    }
    let prepare_on = |engine: &mut Engine, view: ProcessViewId| {
        let prepared = engine
            .loader_registry
            .preflight(spec(view))
            .expect("scripted preflight");
        engine
            .loader_registry
            .prepare(prepared)
            .expect("scripted prepare")
    };
    let id_a = prepare_on(&mut engine, view_a);
    assert_eq!(id_a.get(), 255, "{WHAT}: owned id");
    let id_c = prepare_on(&mut engine, view_c);
    assert_eq!(id_c.get(), 256, "{WHAT}: owned id");
    assert_eq!(engine.loader_registry.successful_prepare_count(), 256);
    engine.loader_registry.mark_attached(id_c).unwrap();

    // Tombstoned-in-place overwrite: the slot retires without any
    // `Remove` entry (the `free_slot` contract), then a cross-view
    // prepare takes it. Accepted: one implicit retirement, balanced.
    engine.loader_registry.tombstone(id_c).unwrap();
    let start = suffix_tick_snapshot(&engine, None);
    let overwrite = prepare_on(&mut engine, view_d);
    assert_eq!(overwrite.get(), 256, "{WHAT}: the tombstoned slot recycles");
    assert!(
        engine
            .loader_registry
            .context(overwrite)
            .unwrap()
            .incarnation_start_ns
            .is_some(),
        "{WHAT}: the reused slot stamps its incarnation"
    );
    let census = suffix_tick_census(&engine, &owned, None, &start, false);
    assert_eq!((census.minted_before, census.minted_after), (2, 2));
    assert_eq!((census.prepares_ok, census.removes_ok), (1, 0));
    assert_eq!(census.implicit_retires, 1);
    assert_eq!(census.failed_attempts, 0);
    assert_eq!(census.foreign_prepares, 0);
    assert_eq!(census.occupied_prepares, 0);
    assert!(census.views_balanced);
    assert_eq!(census.max_contexts_per_view, 1);
    assert_eq!(suffix_tick_verdict(census), Ok(SuffixTickVerdict::Steady));

    // Rolled-back arm: prepare then cancel+remove of a fresh id in one
    // slice (the `PrecheckFailed` shape). Netted out of the maps and
    // reported as an arm failure, not an imbalance.
    let filler = crate::discovery::loader::LoaderContextId::from_case_id(6);
    engine.loader_registry.cancel_prepared(filler).unwrap();
    engine.loader_registry.remove(filler).unwrap();
    let view_e = ProcessViewId::for_test(3);
    engine
        .view_table.views
        .push(ProcessView::open(view_e, owned_pid).expect("owned view"));
    let start = suffix_tick_snapshot(&engine, None);
    let rolled = prepare_on(&mut engine, view_e);
    assert_eq!(rolled.get(), 7, "{WHAT}: the freed slot recycles");
    engine.loader_registry.cancel_prepared(rolled).unwrap();
    engine.loader_registry.remove(rolled).unwrap();
    let census = suffix_tick_census(&engine, &owned, None, &start, false);
    assert_eq!((census.prepares_ok, census.removes_ok), (1, 1));
    assert_eq!(census.failed_attempts, 1);
    assert!(census.views_balanced);
    assert_eq!(
        suffix_tick_verdict(census),
        Err("a loader rearm attempt failed")
    );

    // Same-id reuse through the real funnel: drop a view, release its
    // id, and readmit the same pid under the recycled numeric id. The
    // `(id, pid)` pair is identical and the pin still matches, but the
    // allocation generation differs, so the census fails on the
    // resident departure first (the release names a start-resident
    // id; the re-allocation is uncounted).
    let recycled = engine.allocate_view_id().unwrap();
    let view_f = recycled;
    engine
        .view_table.views
        .push(ProcessView::open(view_f, owned_pid).expect("owned view"));
    let start = suffix_tick_snapshot(&engine, None);
    engine.view_table.views.retain(|view| view.id() != view_f);
    engine.release_view_id(view_f);
    let reused = engine.allocate_view_id().unwrap();
    assert_eq!(reused, view_f, "{WHAT}: the retired id is reused");
    let replacement = ProcessView::open(reused, owned_pid).expect("replacement view");
    assert!(
        replacement.still_the_same(),
        "{WHAT}: the pin cannot tell the generations apart"
    );
    engine.view_table.views.push(replacement);
    let census = suffix_tick_census(&engine, &owned, None, &start, false);
    assert_eq!(census.resident_view_events, 1);
    assert!(!census.views_stable);
    assert_eq!(
        suffix_tick_verdict(census),
        Err("a resident view was released or evicted during the suffix")
    );

    // Transient pair on a never-resident id: allocate and release
    // without ever pushing a view (the scheduling-noise shape
    // ordinary service produces). Both entries are visible in the
    // slice, but neither names a resident, so the tick proceeds.
    let start = suffix_tick_snapshot(&engine, None);
    let transient = engine.allocate_view_id().unwrap();
    engine.release_view_id(transient);
    assert_eq!(
        engine.view_log()[start.viewlog_len..].len(),
        2,
        "{WHAT}: both transient entries are visible in the slice"
    );
    let census = suffix_tick_census(&engine, &owned, None, &start, false);
    assert_eq!(census.resident_view_events, 0);
    assert!(census.views_stable);
    assert_eq!(suffix_tick_verdict(census), Ok(SuffixTickVerdict::Steady));

    // Doubled identical gap failure: two `loader_arm_gap` losses with
    // the same constant reason file one deduped skip row but two
    // traced failures, so the tick still fails.
    let start = suffix_tick_snapshot(&engine, None);
    let skips_before = engine
        .publish.counters
        .object_skips
        .iter()
        .filter(|skip| skip.subject == "live loader arming")
        .count();
    engine.loader_arm_gap(view_a, "test gap reason").unwrap();
    engine.loader_arm_gap(view_a, "test gap reason").unwrap();
    let skips_after = engine
        .publish.counters
        .object_skips
        .iter()
        .filter(|skip| skip.subject == "live loader arming")
        .count();
    assert_eq!(
        skips_after,
        skips_before + 1,
        "{WHAT}: the identical reason dedupes to one skip row"
    );
    let census = suffix_tick_census(&engine, &owned, None, &start, false);
    assert_eq!(census.failed_attempts, 2);
    assert_eq!(
        suffix_tick_verdict(census),
        Err("a loader rearm attempt failed")
    );

    // Arm-outcome trace: arming an already-armed view through the real
    // `arm_loader_or_partial` funnel records exactly one `Changed`
    // entry (not a failure) and is no attempt: the arm counter stays.
    engine.inputs.scope = Scope::Pid(owned_pid);
    let position = engine
        .view_table.views
        .iter()
        .position(|view| view.id() == view_a)
        .expect("owned view still resident");
    let mut session = ScriptedSession::default();
    let mut additions_allowed = true;
    let mut pending_views = PendingViewRetirements::new();
    let arms_before = engine.loader.loader_arms;
    let trace_before = engine.arm_outcomes().len();
    let armed = engine
        .arm_loader_or_partial(
            position,
            &mut session,
            &mut additions_allowed,
            &mut pending_views,
        )
        .expect("an already-armed view arms without invariant failure");
    assert!(!armed, "{WHAT}: the armed view needs no new arm");
    assert_eq!(
        engine.loader.loader_arms, arms_before,
        "{WHAT}: nothing to do is no attempt"
    );
    let trace = &engine.arm_outcomes()[trace_before..];
    assert_eq!(trace.len(), 1, "{WHAT}: the call leaves one trace entry");
    assert_eq!(trace[0].view, view_a);
    assert_eq!(trace[0].pid, Some(owned_pid));
    assert_eq!(trace[0].kind, ArmOutcomeKind::Changed);
}
