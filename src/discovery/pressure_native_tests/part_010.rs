
/// Ticket mechanics under the first live control: the real
/// ownership-gated arming path arms each owned provider view exactly
/// once, the provider-free head arms nothing, the envelope fills to
/// exactly 256, and the 257th prepare refuses. Any ambient
/// provider-bearing view refuses the cell. The full live256 spend
/// (255 same-file views via live EXEC upgrades) is proved privileged.
#[test]
fn pressure_ticket_spend_fits_256_without_ambient() {
    const WHAT: &str = "t8-ticket-spend";
    let wall_start = Instant::now();
    let fixtures = FixtureBuild::compile_all("tickets");
    // Two distinct provider files (same bytes): static discovery gives
    // each mapper its own module, so both views arm for real.
    let second = fixtures.dir.path().join("second.so");
    std::fs::copy(&fixtures.early, &second).expect("second provider must copy");
    assert_ne!(
        std::fs::metadata(&fixtures.early).unwrap().ino(),
        std::fs::metadata(&second).unwrap().ino()
    );
    let mut group = SmallGroup::spawn(&fixtures, &second, WHAT);
    let owned = group.pids();
    assert_eq!(owned.len(), 3);

    let hints = vec![fixtures.early.clone(), second.clone()];
    let mut engine =
        Engine::discover(&system_args(hints), &Scope::System, None).expect("system discovery");
    assert_eq!(
        engine.loader.loader_arms, 0,
        "{WHAT}: discovery alone arms nothing"
    );
    assert!(
        minted_ids(&engine).is_empty(),
        "{WHAT}: discovery alone mints nothing"
    );

    // Every provider-owned view must be an owned pid, and both owned
    // provider children must own one: no missing child, no ambient
    // provider-bearing process.
    let provider_pids: BTreeSet<u32> = group
        .children
        .iter()
        .filter(|child| child.role != "head")
        .map(LiveChild::pid)
        .collect();
    let mut provider_views = BTreeSet::new();
    for view in &engine.view_table.views {
        let owned_provider = engine
            .publish.modules
            .iter()
            .any(|module| module.scanned.view == view.id());
        if owned_provider {
            assert!(
                owned.contains(&view.pid()),
                "{WHAT}: REFUSED: ambient provider-bearing view for foreign pid {}",
                view.pid()
            );
            provider_views.insert(view.pid());
        }
    }
    assert_eq!(
        provider_views, provider_pids,
        "{WHAT}: exactly the 2 owned provider views, no more, no fewer"
    );

    // Arm both owned provider views through the real ownership-gated
    // path: one ticket each, nothing ambient.
    let mut session = ScriptedSession::default();
    // The scripted session must report the attach like a real one, or
    // every arm mints but reports false (engine_tests precedent).
    session.dynamic_loader_reports_added = true;
    let mut additions_allowed = true;
    let mut pending_views = PendingViewRetirements::new();
    let mut owned_pids: Vec<u32> = provider_pids.iter().copied().collect();
    owned_pids.sort_unstable();
    for pid in &owned_pids {
        let position = live_position(&engine, *pid, WHAT);
        let view_id = engine.view_table.views[position].id();
        assert!(
            !engine.loader_arming_gated(view_id),
            "{WHAT}: owned pid {pid} is provider-owned, not gated"
        );
        // The bool is candidate-changed bookkeeping (ORed into batch
        // state by production callers), not the armed signal: a fully
        // successful arm still reports false when its candidate applies
        // no change. The armed signal is the minted context, like the
        // pressure oracle's "really rearmed" check.
        let _candidate_changed: bool = engine
            .arm_loader_or_partial(
                position,
                &mut session,
                &mut additions_allowed,
                &mut pending_views,
            )
            .unwrap_or_else(|error| panic!("{WHAT}: arming owned pid {pid} failed: {error:#}"));
        assert_eq!(
            engine.loader_registry.ids_for_view(view_id).len(),
            1,
            "{WHAT}: owned pid {pid} must arm exactly one context; skips={:?} attach_calls={} minted={:?}",
            engine.publish.counters.object_skips,
            session.dynamic_loader_attach_calls,
            minted_ids(&engine)
        );
    }
    assert_eq!(engine.loader.loader_arms, 2, "{WHAT}: 2 real arm attempts");
    assert_eq!(
        minted_ids(&engine),
        [1, 2].into_iter().collect::<BTreeSet<_>>(),
        "{WHAT}: tickets 1..=2 minted exactly once"
    );
    assert_no_ambient_arms(&engine, &owned, WHAT);

    // Fill the envelope to exactly 256 through direct registry commits
    // (registry mechanics, like the loader's own tests): tickets stay
    // capture-lifetime monotonic and each mints once.
    let first_view = engine.view_table.views[live_position(&engine, owned_pids[0], WHAT)].id();
    for _ in 3..=MAX_LOADER_CONTEXTS as u16 {
        let prepared = engine
            .loader_registry
            .preflight(LoaderContextSpec {
                view: first_view,
                loader: PinnedObjectId(9),
                mapping: None,
                hook: scopekit_elf::SymbolFact {
                    virtual_address: 0x2100,
                    file_offset: 0x2100,
                },
                state_address: None,
            })
            .expect("envelope fill must preflight below capacity");
        engine
            .loader_registry
            .prepare(prepared)
            .expect("envelope fill must prepare");
    }
    assert_eq!(
        minted_ids(&engine),
        (1..=256).collect::<BTreeSet<_>>(),
        "{WHAT}: tickets 1..=256"
    );
    assert_no_ambient_arms(&engine, &owned, WHAT);

    // The provider-free head spends nothing: gated when visible, absent
    // otherwise, and the counters never move either way.
    let head_pid = group
        .children
        .iter()
        .find(|child| child.role == "head")
        .map(LiveChild::pid)
        .unwrap();
    match engine
        .view_table.views
        .iter()
        .position(|view| view.pid() == head_pid && view.still_the_same())
    {
        Some(position) => {
            let head_view = engine.view_table.views[position].id();
            assert!(
                engine.loader_arming_gated(head_view),
                "{WHAT}: the head view stays gated"
            );
            let head_armed = engine
                .arm_loader_or_partial(
                    position,
                    &mut session,
                    &mut additions_allowed,
                    &mut pending_views,
                )
                .expect("head arming probes nothing invariantly");
            assert!(!head_armed, "{WHAT}: the gated head must not arm");
        }
        None => {
            println!("t8: {WHAT}: the head has no provider view (provider-free processes stay out)")
        }
    }
    assert_eq!(
        engine.loader.loader_arms, 2,
        "{WHAT}: the head adds no arm attempt"
    );
    assert_eq!(
        minted_ids(&engine).len(),
        256,
        "{WHAT}: the head mints no ticket"
    );

    // The envelope edge: a 257th prepare refuses before any validation,
    // so the positive sequence fits exactly and ticket 257 needs G16.
    let probe = engine.loader_registry.preflight(LoaderContextSpec {
        view: first_view,
        loader: PinnedObjectId(9),
        mapping: None,
        hook: scopekit_elf::SymbolFact {
            virtual_address: 0x2100,
            file_offset: 0x2100,
        },
        state_address: None,
    });
    assert_eq!(
        probe.unwrap_err(),
        "loader context capacity 256 is exhausted",
        "{WHAT}: the 257th ticket refuses"
    );

    group.release_and_wait_ledgers(WHAT);
    for child in &group.children {
        if child.role == "head" {
            continue;
        }
        let ledger = parse_provider_ledger(&child.log_text(), WHAT);
        assert_eq!(ledger.burst, 1);
        assert!(ledger.complete, "{WHAT}: {} ledger complete", child.pid());
    }
    drop(engine);
    group.terminate_all(WHAT);
    println!(
        "t8: ticket-spend: gate 2+0 exact, envelope 256 exact, 257th refused, wall={:?} VmHWM={}KiB",
        wall_start.elapsed(),
        vm_hwm_kb()
    );
}

/// T-P2 ledger prototype (unprivileged): every loader prepare lands in the
/// attempt ledger with its ordinal, pid, owned/ambient tag, view, outcome
/// and caller deltas, and prepare reasons derive per pid (first = initial,
/// same view = rearm, new view = readmit). Live arms come through the real
/// ownership-gated path (SmallGroup, like the ticket-spend control); the
/// envelope fill uses recorded direct commits; the 257th refuses with the
/// exact capacity reason. Successful prepares equal the minted ticket count
/// (the private allocation count's observable proxy with no removals);
/// ordinals are gapless 1..=n.
#[test]
fn pressure_ticket_ledger_records_every_prepare() {
    const WHAT: &str = "t8-ticket-ledger";
    let wall_start = Instant::now();
    let fixtures = FixtureBuild::compile_all("ledger");
    let second = fixtures.dir.path().join("second.so");
    std::fs::copy(&fixtures.early, &second).expect("second provider must copy");
    assert_ne!(
        std::fs::metadata(&fixtures.early).unwrap().ino(),
        std::fs::metadata(&second).unwrap().ino()
    );
    let mut group = SmallGroup::spawn(&fixtures, &second, WHAT);
    let owned = group.pids();
    assert_eq!(owned.len(), 3);

    let hints = vec![fixtures.early.clone(), second.clone()];
    let mut engine =
        Engine::discover(&system_args(hints), &Scope::System, None).expect("system discovery");
    assert_eq!(
        engine.loader.loader_arms, 0,
        "{WHAT}: discovery alone arms nothing"
    );
    assert!(
        minted_ids(&engine).is_empty(),
        "{WHAT}: discovery alone mints nothing"
    );
    assert!(
        engine.loader_registry.attempts().is_empty(),
        "{WHAT}: discovery alone records nothing"
    );

    let provider_pids: BTreeSet<u32> = group
        .children
        .iter()
        .filter(|child| child.role != "head")
        .map(LiveChild::pid)
        .collect();
    let mut provider_views = BTreeSet::new();
    for view in &engine.view_table.views {
        let owned_provider = engine
            .publish.modules
            .iter()
            .any(|module| module.scanned.view == view.id());
        if owned_provider {
            assert!(
                owned.contains(&view.pid()),
                "{WHAT}: REFUSED: ambient provider-bearing view for foreign pid {}",
                view.pid()
            );
            provider_views.insert(view.pid());
        }
    }
    assert_eq!(
        provider_views, provider_pids,
        "{WHAT}: exactly the 2 owned provider views, no more, no fewer"
    );

    let mut session = ScriptedSession::default();
    session.dynamic_loader_reports_added = true;
    let mut additions_allowed = true;
    let mut pending_views = PendingViewRetirements::new();
    let mut owned_pids: Vec<u32> = provider_pids.iter().copied().collect();
    owned_pids.sort_unstable();
    for pid in &owned_pids {
        let position = live_position(&engine, *pid, WHAT);
        let view_id = engine.view_table.views[position].id();
        assert!(
            !engine.loader_arming_gated(view_id),
            "{WHAT}: owned pid {pid} is provider-owned, not gated"
        );
        let _candidate_changed: bool = engine
            .arm_loader_or_partial(
                position,
                &mut session,
                &mut additions_allowed,
                &mut pending_views,
            )
            .unwrap_or_else(|error| panic!("{WHAT}: arming owned pid {pid} failed: {error:#}"));
        assert_eq!(
            engine.loader_registry.ids_for_view(view_id).len(),
            1,
            "{WHAT}: owned pid {pid} must arm exactly one context"
        );
    }
    assert_eq!(engine.loader.loader_arms, 2, "{WHAT}: 2 real arm attempts");
    assert_eq!(
        minted_ids(&engine),
        [1, 2].into_iter().collect::<BTreeSet<_>>(),
        "{WHAT}: tickets 1..=2 minted exactly once"
    );
    assert_no_ambient_arms(&engine, &owned, WHAT);

    // Ledger after the live arms: every prepare recorded, counts match the
    // minted set, ordinals gapless. Live arms carry views (joinable to owned
    // pids below); pid annotation for Engine-driven arms is future work
    // (a v0.5.0 follow-up lane), not part of this port.
    let attempts = engine.loader_registry.attempts();
    assert_eq!(attempts.len(), 4, "{WHAT}: 2 preflights + 2 prepares");
    let ordinals: Vec<usize> = attempts.iter().map(|entry| entry.ordinal).collect();
    assert_eq!(ordinals, vec![1, 2, 3, 4], "{WHAT}: gapless ordinals");
    let live_prepares: Vec<_> = attempts
        .iter()
        .filter(|entry| entry.kind == LoaderAttemptKind::Prepare && entry.refusal.is_none())
        .collect();
    assert_eq!(live_prepares.len(), 2, "{WHAT}: 2 live prepares recorded");
    assert_eq!(
        engine.loader_registry.successful_prepare_count(),
        minted_ids(&engine).len(),
        "{WHAT}: ledger prepares equal minted tickets"
    );
    for entry in &live_prepares {
        let view = entry.view.expect("{WHAT}: live prepare names its view");
        let pid = engine
            .view_table.views
            .iter()
            .find(|candidate| candidate.id() == view)
            .map(|candidate| candidate.pid())
            .expect("{WHAT}: live view still live");
        assert!(
            owned.contains(&pid),
            "{WHAT}: REFUSED: ledger prepare for foreign pid {pid}"
        );
    }

    // Envelope fill to 256 through recorded direct commits. Two synthetic
    // pids alternate views in blocks so the reason oracle sees all three
    // shapes: first per pid = initial, same view = rearm, new view = readmit.
    let first_view = engine.view_table.views[live_position(&engine, owned_pids[0], WHAT)].id();
    let second_view = engine.view_table.views[live_position(&engine, owned_pids[1], WHAT)].id();
    let hook = scopekit_elf::SymbolFact {
        virtual_address: 0x2100,
        file_offset: 0x2100,
    };
    for ticket in 3..=MAX_LOADER_CONTEXTS as u16 {
        let index = ticket - 3;
        let pid = 6000 + u32::from(index % 2);
        let view = if index < 100 { first_view } else { second_view };
        let prepared = engine
            .loader_registry
            .preflight_recorded(
                LoaderContextSpec {
                    view,
                    loader: PinnedObjectId(9),
                    mapping: None,
                    hook,
                    state_address: None,
                },
                pid,
                true,
                u64::from(ticket),
                u64::from(ticket) + 1000,
            )
            .expect("envelope fill must preflight below capacity");
        engine
            .loader_registry
            .prepare_recorded(
                prepared,
                pid,
                true,
                u64::from(ticket) + 1,
                u64::from(ticket) + 1001,
            )
            .expect("envelope fill must prepare");
    }
    assert_eq!(
        minted_ids(&engine),
        (1..=256).collect::<BTreeSet<_>>(),
        "{WHAT}: tickets 1..=256"
    );
    assert_eq!(
        engine.loader_registry.successful_prepare_count(),
        256,
        "{WHAT}: 256 ledger prepares equal 256 minted"
    );
    let attempts = engine.loader_registry.attempts();
    assert_eq!(attempts.len(), 512, "{WHAT}: 256 preflights + 256 prepares");
    let ordinals: Vec<usize> = attempts.iter().map(|entry| entry.ordinal).collect();
    assert_eq!(
        ordinals,
        (1..=512usize).collect::<Vec<_>>(),
        "{WHAT}: ordinals 1..=512 without gaps"
    );
    let mut last_view: BTreeMap<u32, crate::process::ProcessViewId> = BTreeMap::new();
    let mut expected: Vec<(usize, u32, LoaderPrepareReason)> = Vec::new();
    for entry in attempts.iter().filter(|entry| {
        entry.kind == LoaderAttemptKind::Prepare && entry.refusal.is_none() && entry.pid.is_some()
    }) {
        let pid = entry.pid.unwrap();
        let view = entry.view.unwrap();
        let reason = match last_view.get(&pid) {
            None => LoaderPrepareReason::Initial,
            Some(previous) if *previous == view => LoaderPrepareReason::Rearm,
            Some(_) => LoaderPrepareReason::Readmit,
        };
        last_view.insert(pid, view);
        expected.push((entry.ordinal, pid, reason));
    }
    assert_eq!(
        engine.loader_registry.prepare_reasons(),
        expected,
        "{WHAT}: derived reasons match the per-pid oracle"
    );
    let initials = expected
        .iter()
        .filter(|(_, _, reason)| *reason == LoaderPrepareReason::Initial)
        .count();
    let rearms = expected
        .iter()
        .filter(|(_, _, reason)| *reason == LoaderPrepareReason::Rearm)
        .count();
    let readmits = expected
        .iter()
        .filter(|(_, _, reason)| *reason == LoaderPrepareReason::Readmit)
        .count();
    assert_eq!(
        (initials, rearms, readmits),
        (2, 250, 2),
        "{WHAT}: all three shapes"
    );
    let fill_prepare = attempts.iter().find(|entry| entry.ordinal == 6).unwrap();
    assert_eq!(fill_prepare.pid, Some(6000));
    assert_eq!(fill_prepare.owner, Some(LoaderAttemptOwner::Owned));
    assert_eq!(fill_prepare.truncated_delta, 4);
    assert_eq!(fill_prepare.failures_delta, 1004);

    // The 257th refuses with the exact capacity reason and is recorded.
    let refusal = engine
        .loader_registry
        .preflight_recorded(
            LoaderContextSpec {
                view: first_view,
                loader: PinnedObjectId(9),
                mapping: None,
                hook,
                state_address: None,
            },
            7000,
            true,
            99,
            199,
        )
        .unwrap_err();
    assert_eq!(refusal, "loader context capacity 256 is exhausted");
    assert_eq!(
        engine.loader_registry.successful_prepare_count(),
        256,
        "{WHAT}: refusal adds no prepare"
    );
    let attempts = engine.loader_registry.attempts();
    assert_eq!(attempts.len(), 513, "{WHAT}: refusal recorded");
    let refused = attempts.last().unwrap();
    assert_eq!(refused.ordinal, 513);
    assert_eq!(refused.kind, LoaderAttemptKind::Preflight);
    assert_eq!(refused.refusal.as_deref(), Some(refusal.as_str()));

    // The head still spends nothing and records nothing.
    let ledger_len = engine.loader_registry.attempts().len();
    let head_pid = group
        .children
        .iter()
        .find(|child| child.role == "head")
        .map(LiveChild::pid)
        .unwrap();
    if let Some(position) = engine
        .view_table.views
        .iter()
        .position(|view| view.pid() == head_pid && view.still_the_same())
    {
        let head_view = engine.view_table.views[position].id();
        assert!(
            engine.loader_arming_gated(head_view),
            "{WHAT}: the head view stays gated"
        );
        let head_armed = engine
            .arm_loader_or_partial(
                position,
                &mut session,
                &mut additions_allowed,
                &mut pending_views,
            )
            .expect("head arming probes nothing invariantly");
        assert!(!head_armed, "{WHAT}: the gated head must not arm");
    }
    assert_eq!(
        engine.loader.loader_arms, 2,
        "{WHAT}: the head adds no arm attempt"
    );
    assert_eq!(
        minted_ids(&engine).len(),
        256,
        "{WHAT}: the head mints no ticket"
    );
    assert_eq!(
        engine.loader_registry.attempts().len(),
        ledger_len,
        "{WHAT}: the gated head records no attempt"
    );

    group.release_and_wait_ledgers(WHAT);
    for child in &group.children {
        if child.role == "head" {
            continue;
        }
        let ledger = parse_provider_ledger(&child.log_text(), WHAT);
        assert_eq!(ledger.burst, 1);
        assert!(ledger.complete, "{WHAT}: {} ledger complete", child.pid());
    }
    drop(engine);
    group.terminate_all(WHAT);
    println!(
        "t8: ticket-ledger: 2 live + 254 recorded fills = 256 prepares, 513 attempts, reasons 2/250/2, 257th refused, wall={:?} VmHWM={}KiB",
        wall_start.elapsed(),
        vm_hwm_kb()
    );
}

/// OD34: the 257th loader context through the real ownership-gated arm path
/// is a named, counted gap, not silence: `arm_loader_or_partial` refuses
/// with the 256-capacity skip and `discovery_truncated` counts it. Twin:
/// the first arm (ticket 1, room below) succeeds with no skip and no count.
#[test]
fn pressure_257th_loader_arm_through_real_path_is_a_named_gap() {
    const WHAT: &str = "life-257-arm";
    let fixtures = FixtureBuild::compile_all("life257");
    // Two distinct provider files (same bytes): static discovery gives
    // each mapper its own module, so both views arm for real.
    let second = fixtures.dir.path().join("second.so");
    std::fs::copy(&fixtures.early, &second).expect("second provider must copy");
    let mut group = SmallGroup::spawn(&fixtures, &second, WHAT);
    let owned = group.pids();
    assert_eq!(owned.len(), 3);

    let hints = vec![fixtures.early.clone(), second.clone()];
    let mut engine =
        Engine::discover(&system_args(hints), &Scope::System, None).expect("system discovery");
    let provider_pids: BTreeSet<u32> = group
        .children
        .iter()
        .filter(|child| child.role != "head")
        .map(LiveChild::pid)
        .collect();
    let mut provider_views = BTreeSet::new();
    for view in &engine.view_table.views {
        let owned_provider = engine
            .publish.modules
            .iter()
            .any(|module| module.scanned.view == view.id());
        if owned_provider {
            assert!(
                owned.contains(&view.pid()),
                "{WHAT}: REFUSED: ambient provider-bearing view for foreign pid {}",
                view.pid()
            );
            provider_views.insert(view.pid());
        }
    }
    assert_eq!(
        provider_views, provider_pids,
        "{WHAT}: exactly the 2 owned provider views, no more, no fewer"
    );

    let mut session = ScriptedSession::default();
    session.dynamic_loader_reports_added = true;
    let mut additions_allowed = true;
    let mut pending_views = PendingViewRetirements::new();
    let mut owned_pids: Vec<u32> = provider_pids.iter().copied().collect();
    owned_pids.sort_unstable();
    let arm = |engine: &mut Engine,
               session: &mut ScriptedSession,
               additions_allowed: &mut bool,
               pending_views: &mut PendingViewRetirements,
               pid: u32| {
        let position = live_position(engine, pid, WHAT);
        let view_id = engine.view_table.views[position].id();
        assert!(
            !engine.loader_arming_gated(view_id),
            "{WHAT}: owned pid {pid} is provider-owned, not gated"
        );
        engine
            .arm_loader_or_partial(position, session, additions_allowed, pending_views)
            .unwrap_or_else(|error| panic!("{WHAT}: arming owned pid {pid} failed: {error:#}"))
    };

    // Twin: the first arm mints ticket 1 with no skip and no count.
    let _candidate_changed: bool = arm(
        &mut engine,
        &mut session,
        &mut additions_allowed,
        &mut pending_views,
        owned_pids[0],
    );
    assert_eq!(engine.capture_facts().discovery_truncated, 0);
    assert!(
        !engine
            .publish.counters
            .object_skips
            .iter()
            .any(|skip| skip.subject == "live loader arming"),
        "{WHAT}: a successful arm marks no arming skip"
    );

    // Fill the envelope to exactly 256 through direct registry commits.
    let first_view = engine.view_table.views[live_position(&engine, owned_pids[0], WHAT)].id();
    for _ in 2..=MAX_LOADER_CONTEXTS as u16 {
        let prepared = engine
            .loader_registry
            .preflight(LoaderContextSpec {
                view: first_view,
                loader: PinnedObjectId(9),
                mapping: None,
                hook: scopekit_elf::SymbolFact {
                    virtual_address: 0x2100,
                    file_offset: 0x2100,
                },
                state_address: None,
            })
            .expect("envelope fill must preflight below capacity");
        engine
            .loader_registry
            .prepare(prepared)
            .expect("envelope fill must prepare");
    }
    assert_eq!(minted_ids(&engine).len(), 256);
    // The 257th arm through the real path refuses as a named gap.
    let _candidate_changed: bool = arm(
        &mut engine,
        &mut session,
        &mut additions_allowed,
        &mut pending_views,
        owned_pids[1],
    );
    assert_eq!(
        engine.capture_facts().discovery_truncated,
        1,
        "{WHAT}: the 257th arm counts exactly one truncation"
    );
    assert!(
        engine.publish.counters.object_skips.iter().any(|skip| {
            skip.subject == "live loader arming"
                && skip
                    .reason
                    .contains("loader context capacity 256 is exhausted")
        }),
        "{WHAT}: the 257th arm names the capacity: {:?}",
        engine.publish.counters.object_skips
    );
    // Engine->render seam pin: the skip the engine actually produced must
    // match the render allowlist byte-exactly and project to the named
    // public reason and text line. Wording drift at the producing literal
    // or a formatting change on the arm path fails here, not silently.
    let found = engine
        .publish.counters
        .object_skips
        .iter()
        .find(|skip| {
            skip.subject == "live loader arming"
                && skip
                    .reason
                    .contains("loader context capacity 256 is exhausted")
        })
        .expect("the 257th arm names the capacity");
    assert_eq!(
        found.reason, "loader context capacity 256 is exhausted",
        "{WHAT}: the produced reason matches the render allowlist exactly"
    );
    let projected = crate::render::capture_skipped_out(found);
    assert_eq!(
        projected.name, "discovery subject",
        "{WHAT}: the produced skip projects to the discovery name"
    );
    assert_eq!(
        projected.reason, "loader context capacity 256 is exhausted",
        "{WHAT}: the produced skip projects to the named reason"
    );
    let mut ev = crate::render::tests::evidence();
    ev.skipped = vec![projected];
    ev.verdict();
    let text = crate::render::scope_summary("pid", &[], &ev);
    assert!(
        text.contains("loader context capacity 256 is exhausted: 1"),
        "{WHAT}: the text line names the limit: {text}"
    );
    assert_eq!(
        engine.loader_discovery().strategies.unavailable,
        1,
        "{WHAT}: the refused view aggregates as unbound"
    );
    assert_eq!(engine.loader.loader_arms, 2, "{WHAT}: 2 real arm attempts");
    assert_no_ambient_arms(&engine, &owned, WHAT);
    group.release_and_wait_ledgers(WHAT);
    for child in &group.children {
        if child.role == "head" {
            continue;
        }
        let ledger = parse_provider_ledger(&child.log_text(), WHAT);
        assert_eq!(ledger.burst, 1);
        assert!(ledger.complete, "{WHAT}: {} ledger complete", child.pid());
    }
    drop(engine);
    group.terminate_all(WHAT);
}

// ---------------------------------------------------------------------------
// Privileged live cells (root + BPF + the exclusive privileged lane).
// ---------------------------------------------------------------------------

/// Root owns the live lane; anything else is a loud failure, never a skip.
fn assert_privileged_lane(what: &str) {
    // SAFETY: geteuid only reads this process's effective user identity.
    assert_eq!(
        unsafe { libc::geteuid() },
        0,
        "{what}: run as root under the privileged lane"
    );
    assert!(
        Path::new("/sys/kernel/btf/vmlinux").exists(),
        "{what}: the live lane needs host vmlinux BTF"
    );
}

fn record_pid(record: &DiscoveryRecord) -> u32 {
    (record.pid_tgid >> 32) as u32
}

/// EXEC pids in a collected batch that no owned child produced: any of
/// these in the burst batch refuses the cell (uncontrolled ambient).
fn ambient_exec_pids(records: &[DiscoveryRecord], owned: &BTreeSet<u32>) -> Vec<u32> {
    records
        .iter()
        .filter(|record| record.kind == DISCOVERY_KIND_EXEC && !owned.contains(&record_pid(record)))
        .map(record_pid)
        .collect::<BTreeSet<_>>()
        .into_iter()
        .collect()
}

/// The ambient gate flags any non-owned EXEC, however the capture is
/// scoped: cgroup scoping keeps unrelated host EXECs out of the batch
/// at event time, but an EXEC from inside the workload that no owned
/// child produced — an in-scope ambient — must still refuse the cell.
/// This pins that the gate classifies by owned membership alone: owned
/// EXECs pass, a non-owned EXEC is flagged, and non-EXEC records never
/// trip the EXEC gate.
#[test]
fn ambient_exec_gate_flags_any_non_owned_exec() {
    const WHAT: &str = "ambient-gate-pin";
    let owned: BTreeSet<u32> = [1001, 1002].into_iter().collect();
    let record = |pid: u32, kind: u8| DiscoveryRecord {
        hook_ts_ns: 1,
        pid_tgid: (u64::from(pid) << 32) | u64::from(pid),
        table_ptr: 0,
        interface_flags: 0,
        pointers: [0; DISCOVERY_POINTERS],
        kind,
        case_id: 0,
        interface_index: 0,
        name_class: 0,
        status_flags: 0,
        usable_n: 0,
        pointers_attempted: 0,
        completed_prefix: 0,
        version_major: 0,
        version_minor: 0,
        selection_version_class: 0,
        reserved_zero: [0; 1],
        symbol_id: 0,
        announced_count: 0,
        reserved_tail_zero: [0; 4],
        send_signal_rc: 0,
        return_rv: 0,
        request_flags: 0,
        binding_id: 0,
    };
    let records = vec![
        record(1001, DISCOVERY_KIND_EXEC),
        record(1002, DISCOVERY_KIND_EXEC),
        record(2001, DISCOVERY_KIND_EXEC),
        record(2002, DISCOVERY_KIND_LOADER),
    ];
    assert_eq!(
        ambient_exec_pids(&records, &owned),
        vec![2001],
        "{WHAT}: exactly the non-owned EXEC is flagged"
    );
    let clean = vec![
        record(1001, DISCOVERY_KIND_EXEC),
        record(1002, DISCOVERY_KIND_EXEC),
    ];
    assert!(
        ambient_exec_pids(&clean, &owned).is_empty(),
        "{WHAT}: an owned-only batch passes"
    );
}

fn cgroup_args(hints: Vec<PathBuf>, path: PathBuf) -> CaptureArgs {
    CaptureArgs {
        track_short_lived: false,
        verbose: false,
        quiet: false,
        kind: Kind::Profile,
        modules: hints,
        exclude_modules: vec![],
        manifests: vec![],
        prearm_modules: vec![],
        module_only: vec![],
        forwarding_modules: Vec::new(),
        hooks: HookRegistry::builtin(),
        scope: ScopeArg::Cgroup(path),
        metrics: false,
        counter_mode: None,
        select_endpoint: None,
        duration: None,
        out: None,
        output_owner: None,
        out_is_stdout: false,
        max_events: None,
        max_scan_pids: None,
        ring_bytes: None,
        drain_interval: None,
        unsafe_requested: false,
        allow_confined_uretprobe: false,
        attach_backend: BackendSelection::default(),
        count_internal_calls: false,
    }
}

fn start_live_system_capture(hints: Vec<PathBuf>, what: &str) -> (Engine, crate::attach::Session) {
    let started = Instant::now();
    let mut engine =
        Engine::discover(&system_args(hints), &Scope::System, None).expect("live system discovery");
    let session = engine
        .start_session(
            CapturePolicy::Allowlisted,
            None,
            BackendSelection::default(),
        )
        .unwrap_or_else(|error| panic!("{what}: start_session failed: {error:#}"));
    println!("t8: {what}: capture live after {:?}", started.elapsed());
    assert_eq!(
        engine.loader.loader_arms, 0,
        "{what}: capture startup arms nothing"
    );
    (engine, session)
}

/// The settle loop fails when nothing moved for `stall`, or at `hard_end`
/// however much still moves.
#[derive(Debug, Clone, Copy)]
struct SettleLimits {
    stall: Duration,
    hard_end: Duration,
}

/// What must change for a settle wait to count as moving: the owned
/// records and requests, the loader arms and the pressure passes. Deep
/// scans are left out, because they go on while the records stand still.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
struct SettleProgress {
    records: usize,
    requests: usize,
    arms: u64,
    queued_arms: usize,
    passes: u64,
}

impl SettleProgress {
    fn of(engine: &Engine, owned: &BTreeSet<u32>) -> Self {
        Self {
            records: engine
                .intake
                .pending_discovery_records
                .iter()
                .filter(|queued| owned.contains(&record_pid(&queued.record)))
                .count(),
            requests: engine
                .refresh_queue
                .keys()
                .filter(|pid| owned.contains(pid))
                .count(),
            arms: engine.loader.loader_arms,
            queued_arms: engine
                .view_table
                .views
                .iter()
                .filter(|view| owned.contains(&view.pid()) && engine.resume_arm.is_queued(view.id()))
                .count(),
            passes: engine.pressure.pressure_service_passes,
        }
    }
}

struct SettleReport {
    ticks: u64,
    pending_high_water: usize,
    requested_high_water: usize,
    inter_drain_max: Duration,
    wall: Duration,
}

/// The waits [`wait_for_global_retirement`] spent behind in-flight
/// global native retirements: every poll, and the summed wall time.
#[derive(Debug, Default, Clone, Copy, PartialEq, Eq)]
pub(crate) struct RetirementWaits {
    pub(crate) polls: u64,
    pub(crate) total: Duration,
}
