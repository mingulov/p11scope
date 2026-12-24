
/// Collect exactly `want` call events through the session's own
/// retained consumer, failing loudly on timeout.
fn downgrade_collect_events(
    session: &mut super::Session,
    want: usize,
) -> anyhow::Result<Vec<p11scope_ebpf_common::Event>> {
    use core::ops::ControlFlow;
    let mut out = Vec::new();
    let deadline = std::time::Instant::now() + std::time::Duration::from_secs(10);
    while out.len() < want {
        session.event_drain()?.poll(None, |event| {
            out.push(event);
            ControlFlow::Continue(())
        });
        if out.len() >= want {
            break;
        }
        anyhow::ensure!(
            std::time::Instant::now() < deadline,
            "timed out waiting for {want} events, got {}",
            out.len()
        );
        std::thread::sleep(std::time::Duration::from_millis(5));
    }
    Ok(out)
}

/// In-place downgrade (A′) tight loop: fifty semantic→count-only
/// downgrades on one live slot, each landing while a call is
/// provably in flight (the burst's gated call holds inside the
/// provider). Every round keeps exact accounting (entered ==
/// returned == ground truth), the link set never changes (no
/// detach, no attach), the switch reads back set and the retained
/// slot follows the count-only descriptor. Across all rounds no
/// EVIDENCE fault fires and no physical gap opens. Between rounds
/// a white-box reset (switch cell 0, retained slot restored) opens
/// the next identical downgrade; the downgrade itself always runs
/// the production path.
#[ignore = "privileged: in-place count-only downgrade tight loop"]
#[test]
fn downgrade_in_place_tight_loop_keeps_exact_counts_lp64() -> anyhow::Result<()> {
    use anyhow::Context as _;
    const ROUNDS: u64 = 50;
    const CALLS_PER_ROUND: u64 = 500;
    let mut rig = DowngradeTightLoopCell::build()?;
    let init = rig.provider_init_offset()?;
    let (pins, plan) = rig.pin_and_plan_semantic(&[init])?;
    let mut session = super::Session::start_armed(
        &plan,
        &super::Scope::Pid(rig.child.id()),
        &pins,
        super::CapturePolicy::Allowlisted,
        None,
        None,
        None,
        super::BackendSelection::Multi,
    )?;
    anyhow::ensure!(
        session.attach_failures().is_empty(),
        "attach failures: {:?}",
        session.attach_failures()
    );
    anyhow::ensure!(session.has_slot_link(0));
    let original = session
        .book
        .retained_static
        .get(&0)
        .context("retained slot 0")?
        .slot
        .clone();
    anyhow::ensure!(original.descriptor_index != 0, "the cell starts semantic");
    let links_before = downgrade_tight_loop_links(&session);
    anyhow::ensure!(
        links_before
            .iter()
            .any(|(_, program)| *program == super::ProducerProgram::UProbe("p11_entry")),
        "the live entry link is the plain endpoint: {links_before:?}"
    );
    let (entered_base, returned_base) = downgrade_tight_loop_stats(&session, 0)?;
    anyhow::ensure!(
        entered_base == 0 && returned_base == 0,
        "the idle child made no calls before the first burst: {entered_base}/{returned_base}"
    );
    let evidence_base = downgrade_tight_loop_evidence(&session)?;
    anyhow::ensure!(
        session.physical_gap_summary().episodes == 0,
        "a fresh session opens with no physical gap"
    );
    // Descriptor 0 with semantic semantics is not a count-only
    // slot: the downgrade refuses it by name before any write, so
    // userspace metadata and the BPF slot cannot disagree.
    {
        let mut semantic_zero = original.clone();
        semantic_zero.descriptor_index = 0;
        let refused = session.downgrade_in_place(std::slice::from_ref(&semantic_zero));
        anyhow::ensure!(
            refused.downgraded.is_empty()
                && refused.refused
                    == vec![(0, super::InPlaceDowngradeRefusal::NewSemanticsNotCountOnly)],
            "semantic descriptor 0 refuses by name: {refused:?}"
        );
        anyhow::ensure!(
            downgrade_tight_loop_switch(&session, 0)? == 0,
            "the refused downgrade wrote nothing"
        );
    }
    for round in 0..ROUNDS {
        rig.send_go(CALLS_PER_ROUND)?;
        rig.await_held()?;
        let (entered, returned) = downgrade_tight_loop_stats(&session, 0)?;
        anyhow::ensure!(
            entered > returned,
            "round {round}: no call in flight at downgrade time"
        );
        let mut narrowed = original.clone();
        narrowed.descriptor_index = 0;
        narrowed.semantics = super::SlotSemantics::COUNT_ONLY;
        let outcome = session.downgrade_in_place(std::slice::from_ref(&narrowed));
        anyhow::ensure!(
            outcome.downgraded == vec![0] && outcome.refused.is_empty(),
            "round {round}: downgrade outcome: {outcome:?}"
        );
        anyhow::ensure!(
            downgrade_tight_loop_links(&session) == links_before,
            "round {round}: the link set changed across the downgrade"
        );
        anyhow::ensure!(
            downgrade_tight_loop_switch(&session, 0)? == 1,
            "round {round}: the switch did not read back set"
        );
        anyhow::ensure!(
            session
                .book
                .retained_static
                .get(&0)
                .is_some_and(|retained| retained.slot.descriptor_index == 0),
            "round {round}: retained slot did not follow the downgrade"
        );
        rig.send_continue()?;
        rig.await_done(CALLS_PER_ROUND)?;
        let (entered, returned) = downgrade_tight_loop_stats(&session, 0)?;
        let expected = entered_base + (round + 1) * CALLS_PER_ROUND;
        anyhow::ensure!(
            entered == expected && returned == expected,
            "round {round}: entered {entered} returned {returned}, ground truth {expected}"
        );
        anyhow::ensure!(
            session.attach_failures().is_empty(),
            "round {round}: attach failures: {:?}",
            session.attach_failures()
        );
        // White-box inter-round reset: reopen the identical
        // semantic pre-state for the next production downgrade.
        {
            let switch = session
                .ebpf
                .map_mut_for_test("SLOT_COUNT_ONLY")
                .context("switch map")?;
            let mut gate = aya::maps::Array::<_, u32>::try_from(switch)?;
            gate.set(0, 0, 0)?;
            anyhow::ensure!(gate.get(&0, 0)? == 0, "round {round}: reset did not clear");
        }
        session
            .book
            .retained_static
            .get_mut(&0)
            .context("retained slot 0")?
            .slot = original.clone();
    }
    anyhow::ensure!(
        downgrade_tight_loop_evidence(&session)? == evidence_base,
        "fifty downgrades fault no ring loss, unmatched return or capture failure"
    );
    anyhow::ensure!(
        session.physical_gap_summary().episodes == 0,
        "fifty downgrades open no physical gap"
    );
    eprintln!("downgrade tight loop: {ROUNDS} downgrades, exact counts, links unchanged");
    rig.finish()?;
    Ok(())
}

/// In-place downgrade (A′) attach guard, behavioral: with the
/// switch unset a detached slot reattaches semantically; once a
/// downgrade sets the switch, a semantic attach at that index
/// refuses through `attach_targets` (failed + named
/// attach-failure, no link), while a count-only attach stays
/// admitted. The absent/wrong-shape map arms keep today's skip
/// and are pinned by the source twin beside this cell.
#[ignore = "privileged: attach over a set switch refuses semantic, admits count-only"]
#[test]
fn attach_over_a_set_switch_refuses_semantic_admits_count_only_lp64() -> anyhow::Result<()> {
    use anyhow::Context as _;
    let mut rig = DowngradeTightLoopCell::build()?;
    let init = rig.provider_init_offset()?;
    let (pins, plan) = rig.pin_and_plan_semantic(&[init])?;
    let mut session = super::Session::start_armed(
        &plan,
        &super::Scope::Pid(rig.child.id()),
        &pins,
        super::CapturePolicy::Allowlisted,
        None,
        None,
        None,
        super::BackendSelection::Singles,
    )?;
    anyhow::ensure!(
        session.attach_failures().is_empty(),
        "attach failures: {:?}",
        session.attach_failures()
    );
    anyhow::ensure!(session.has_slot_link(0));
    let original = session
        .book
        .retained_static
        .get(&0)
        .context("retained slot 0")?
        .slot
        .clone();
    anyhow::ensure!(original.descriptor_index != 0, "the cell starts semantic");
    // Unset control: a detached slot reattaches semantically.
    session.detach_slots(&plan.slots)?;
    anyhow::ensure!(!session.has_slot_link(0), "the detach closed the link");
    let (failed, _) =
        session.attach_targets(&plan.slots, &pins, &std::collections::BTreeSet::new())?;
    anyhow::ensure!(
        failed.is_empty() && session.has_slot_link(0),
        "unset switch admits the semantic reattach: failed={failed:?}"
    );
    // Downgrade sets the switch; the semantic reattach refuses.
    let mut narrowed = original.clone();
    narrowed.descriptor_index = 0;
    narrowed.semantics = super::SlotSemantics::COUNT_ONLY;
    let outcome = session.downgrade_in_place(std::slice::from_ref(&narrowed));
    anyhow::ensure!(
        outcome.downgraded == vec![0] && outcome.refused.is_empty(),
        "downgrade outcome: {outcome:?}"
    );
    anyhow::ensure!(
        downgrade_tight_loop_switch(&session, 0)? == 1,
        "the switch did not read back set"
    );
    session.detach_slots(&plan.slots)?;
    anyhow::ensure!(!session.has_slot_link(0), "the detach closed the link");
    let failures_before = session.attach_failures().len();
    let (failed, _) = session.attach_targets(
        std::slice::from_ref(&original),
        &pins,
        &std::collections::BTreeSet::new(),
    )?;
    anyhow::ensure!(
        failed == vec![0],
        "a set switch refuses the semantic attach: failed={failed:?}"
    );
    anyhow::ensure!(
        !session.has_slot_link(0),
        "the refused attach opened no link"
    );
    anyhow::ensure!(
        session.attach_failures()[failures_before..]
            .iter()
            .any(|(slot, reason)| *slot == 0 && reason.contains("count-only switch is set")),
        "the refusal names the set switch: {:?}",
        session.attach_failures()
    );
    // Count-only stays admitted over the set switch.
    let (failed, _) = session.attach_targets(
        std::slice::from_ref(&narrowed),
        &pins,
        &std::collections::BTreeSet::new(),
    )?;
    anyhow::ensure!(
        failed.is_empty() && session.has_slot_link(0),
        "a set switch admits the count-only attach: failed={failed:?}"
    );
    eprintln!("attach guard: unset admits, set refuses semantic and admits count-only");
    rig.finish()?;
    Ok(())
}

/// Stale-switch recovery, behavioral: downgrade a semantic slot,
/// detach it, then replace it with the semantic descriptor
/// through the sanctioned detach+replace path. The replacement
/// clears the count-only cell before the new link goes live, so
/// the reattached slot captures arguments again. A narrowed
/// control burst between downgrade and detach proves the rig
/// distinguishes narrowed from captured calls on the same slot.
#[ignore = "privileged: detach+replace over a set switch recovers semantic capture"]
#[test]
fn downgrade_detach_replace_to_semantic_captures_arguments_lp64() -> anyhow::Result<()> {
    use anyhow::Context as _;
    use p11scope_ebpf_common::SESSION_NONE;
    const BURST: u64 = 5;
    let mut rig = DowngradeTightLoopCell::build()?;
    let open = rig.provider_symbol_offset("C_OpenSession")?;
    let (pins, mut plan) = rig.pin_and_plan(&[("C_OpenSession", open)])?;
    let mut session = super::Session::start_armed(
        &plan,
        &super::Scope::Pid(rig.child.id()),
        &pins,
        super::CapturePolicy::Allowlisted,
        None,
        None,
        None,
        super::BackendSelection::Singles,
    )?;
    anyhow::ensure!(
        session.attach_failures().is_empty(),
        "attach failures: {:?}",
        session.attach_failures()
    );
    anyhow::ensure!(session.has_slot_link(0));
    let original = session
        .book
        .retained_static
        .get(&0)
        .context("retained slot 0")?
        .slot
        .clone();
    anyhow::ensure!(original.descriptor_index != 0, "the cell starts semantic");
    // Narrowed control: downgrade, then prove the same slot's
    // calls carry no captured arguments.
    let mut narrowed = original.clone();
    narrowed.descriptor_index = 0;
    narrowed.semantics = super::SlotSemantics::COUNT_ONLY;
    let outcome = session.downgrade_in_place(std::slice::from_ref(&narrowed));
    anyhow::ensure!(
        outcome.downgraded == vec![0] && outcome.refused.is_empty(),
        "downgrade outcome: {outcome:?}"
    );
    downgrade_drain_events(&mut session)?;
    rig.send_open_burst(BURST)?;
    rig.await_done(BURST)?;
    let events = downgrade_collect_events(&mut session, BURST as usize)?;
    anyhow::ensure!(events.len() == BURST as usize);
    for event in &events {
        anyhow::ensure!(
            event.slot == 0
                && event.rv == 0
                && event.slot_id == 0
                && event.flags == 0
                && event.session == SESSION_NONE,
            "narrowed call must carry no arguments: slot={} rv={} slot_id={} flags={} session={}",
            event.slot,
            event.rv,
            event.slot_id,
            event.flags,
            event.session
        );
    }
    // Detach, then replace with the semantic descriptor: the
    // replacement clears the cell before the new link goes live.
    session.detach_slots(&plan.slots)?;
    anyhow::ensure!(!session.has_slot_link(0), "the detach closed the link");
    let failures_before = session.attach_failures().len();
    let outcome = session.replace_targets(&mut plan, std::slice::from_ref(&original), &pins)?;
    anyhow::ensure!(
        outcome.completed.iter().any(|(index, _)| *index == 0) && !outcome.failed_detach,
        "the semantic replacement must complete without a failed detach"
    );
    anyhow::ensure!(
        session.attach_failures().len() == failures_before,
        "the replacement must record no attach failure: {:?}",
        session.attach_failures()
    );
    anyhow::ensure!(session.has_slot_link(0), "the replacement opened no link");
    anyhow::ensure!(
        downgrade_tight_loop_switch(&session, 0)? == 0,
        "the replacement left the switch set"
    );
    anyhow::ensure!(
        session
            .book
            .retained_static
            .get(&0)
            .is_some_and(|retained| retained.slot.descriptor_index == original.descriptor_index),
        "retained slot did not follow the semantic replacement"
    );
    // The reattached slot captures arguments again.
    downgrade_drain_events(&mut session)?;
    rig.send_open_burst(BURST)?;
    rig.await_done(BURST)?;
    let events = downgrade_collect_events(&mut session, BURST as usize)?;
    anyhow::ensure!(events.len() == BURST as usize);
    for event in &events {
        anyhow::ensure!(
            event.slot == 0
                && event.rv == 0
                && event.slot_id == 7
                && event.flags == 6
                && event.session == 0x1234,
            "replaced call must capture arguments: slot={} rv={} slot_id={} flags={} session={}",
            event.slot,
            event.rv,
            event.slot_id,
            event.flags,
            event.session
        );
    }
    eprintln!("replace: downgraded slot reattached semantic captures arguments");
    rig.finish()?;
    Ok(())
}

/// Unarmed downgrade refusal, behavioral: a session started
/// without count-only arming refuses in-place downgrade before
/// any map write — the BPF entry of such a session never reads
/// the switch — so the slot keeps its links, its retained
/// descriptor and a cleared cell.
#[ignore = "privileged: unarmed sessions refuse in-place downgrade"]
#[test]
fn unarmed_session_refuses_in_place_downgrade_lp64() -> anyhow::Result<()> {
    use anyhow::Context as _;
    let mut rig = DowngradeTightLoopCell::build()?;
    let init = rig.provider_init_offset()?;
    let (pins, plan) = rig.pin_and_plan_semantic(&[init])?;
    let mut session = super::Session::start(
        &plan,
        &super::Scope::Pid(rig.child.id()),
        &pins,
        super::CapturePolicy::Allowlisted,
        None,
        None,
        None,
        super::BackendSelection::Singles,
    )?;
    anyhow::ensure!(
        session.attach_failures().is_empty(),
        "attach failures: {:?}",
        session.attach_failures()
    );
    anyhow::ensure!(session.has_slot_link(0));
    let original = session
        .book
        .retained_static
        .get(&0)
        .context("retained slot 0")?
        .slot
        .clone();
    anyhow::ensure!(original.descriptor_index != 0, "the cell starts semantic");
    let mut narrowed = original.clone();
    narrowed.descriptor_index = 0;
    narrowed.semantics = super::SlotSemantics::COUNT_ONLY;
    let outcome = session.downgrade_in_place(std::slice::from_ref(&narrowed));
    anyhow::ensure!(
        outcome.downgraded.is_empty() && outcome.refused.len() == 1 && outcome.refused[0].0 == 0,
        "unarmed downgrade must refuse without narrowing: {outcome:?}"
    );
    anyhow::ensure!(
        downgrade_tight_loop_switch(&session, 0)? == 0,
        "the refused downgrade wrote the switch"
    );
    anyhow::ensure!(session.has_slot_link(0), "the refusal closed the link");
    anyhow::ensure!(
        session
            .book
            .retained_static
            .get(&0)
            .is_some_and(|retained| retained.slot.descriptor_index == original.descriptor_index),
        "the refusal moved the retained descriptor"
    );
    eprintln!("unarmed: in-place downgrade refuses without narrowing");
    rig.finish()?;
    Ok(())
}

/// Stale-switch rebuild guard, behavioral: a white-box set cell
/// under a retained semantic survivor — exactly what a refused
/// downgrade commit leaves behind — must refuse the survivor's
/// reattach during a partial multi-group rebuild instead of
/// silently running it count-only. The refusal names the set
/// switch; the requested detach still completes.
#[ignore = "privileged: rebuild refuses a semantic survivor over a set switch"]
#[test]
fn rebuild_refuses_semantic_survivor_over_a_set_switch_lp64() -> anyhow::Result<()> {
    use anyhow::Context as _;
    let mut rig = DowngradeTightLoopCell::build()?;
    let init = rig.provider_symbol_offset("C_Initialize")?;
    let open = rig.provider_symbol_offset("C_OpenSession")?;
    let (pins, plan) = rig.pin_and_plan(&[("C_Initialize", init), ("C_OpenSession", open)])?;
    let mut session = super::Session::start(
        &plan,
        &super::Scope::Pid(rig.child.id()),
        &pins,
        super::CapturePolicy::Allowlisted,
        None,
        None,
        None,
        super::BackendSelection::Multi,
    )?;
    anyhow::ensure!(
        session.attach_failures().is_empty(),
        "attach failures: {:?}",
        session.attach_failures()
    );
    anyhow::ensure!(session.has_slot_link(0) && session.has_slot_link(1));
    // Precondition: both slots share one multi group, so detaching
    // one member rebuilds the survivor.
    let grouped = session.book.links.iter().any(|link| {
        matches!(link, super::RegisteredLink::MultiUProbe { slots, .. }
                if slots.contains(&0) && slots.contains(&1))
    });
    anyhow::ensure!(grouped, "both slots must share one multi group");
    // White-box disputed state: a set cell under the retained
    // semantic survivor.
    {
        let switch = session
            .ebpf
            .map_mut_for_test("SLOT_COUNT_ONLY")
            .context("switch map")?;
        let mut gate = aya::maps::Array::<_, u32>::try_from(switch)?;
        gate.set(1, 1, 0)?;
        anyhow::ensure!(gate.get(&1, 0)? == 1, "the white-box write did not stick");
    }
    anyhow::ensure!(
        session
            .book
            .retained_static
            .get(&1)
            .is_some_and(|retained| retained.slot.descriptor_index != 0),
        "the survivor stays retained semantic"
    );
    // Detach one member: the survivor reattaches (pre-fix) or
    // refuses by name (fixed).
    let outcome = session.detach_slots(&plan.slots[0..1])?;
    anyhow::ensure!(
        outcome.rebuilt_groups == 1,
        "the partial detach must rebuild the group: {} groups, failures {:?}",
        outcome.rebuilt_groups,
        outcome.rebuild_failures
    );
    anyhow::ensure!(
        !session.has_slot_link(0),
        "the requested detach closed slot 0"
    );
    anyhow::ensure!(
        outcome
            .rebuild_failures
            .iter()
            .any(|(slot, reason)| *slot == 1 && reason.contains("count-only switch is set")),
        "the survivor must refuse over the set switch: {:?}",
        outcome.rebuild_failures
    );
    anyhow::ensure!(
        !session.has_slot_link(1),
        "the refused survivor opened no link"
    );
    eprintln!("rebuild: semantic survivor over a set switch refuses by name");
    rig.finish()?;
    Ok(())
}

/// Refused-commit composition, behavioral: a set switch under an
/// unchanged semantic retained entry — exactly what a refused
/// downgrade commit leaves behind (the cell write landed, the
/// read-back failed, `retained_static` untouched, identical to the
/// plan slot) — must dispute attested revalidation instead of
/// validating through the identical-entry fast path. The
/// white-box cell write stands in for the in-tree write whose
/// read-back failed; the retry then refuses `SwitchAlreadySet`
/// (the stuck slot can never re-downgrade), and the switched set
/// plus the switched-semantic refusal must reject the receipt.
#[ignore = "privileged: refused downgrade commit disputes identical-slot revalidation"]
#[test]
fn refused_downgrade_commit_disputes_identical_slot_revalidation_lp64() -> anyhow::Result<()> {
    use anyhow::Context as _;
    let mut rig = DowngradeTightLoopCell::build()?;
    let init = rig.provider_init_offset()?;
    let (pins, plan) = rig.pin_and_plan_semantic(&[init])?;
    let mut session = super::Session::start_armed(
        &plan,
        &super::Scope::Pid(rig.child.id()),
        &pins,
        super::CapturePolicy::Allowlisted,
        None,
        None,
        None,
        super::BackendSelection::Singles,
    )?;
    anyhow::ensure!(
        session.attach_failures().is_empty(),
        "attach failures: {:?}",
        session.attach_failures()
    );
    anyhow::ensure!(session.has_slot_link(0));
    // White-box normalization: the rig plans ownerless slots, but
    // an attested seal needs one unambiguous authorized owner per
    // semantic slot. Both the subset plan and the live retained
    // entry take the same owner, so the identical-entry premise
    // still holds exactly as the attach produced it.
    let owner = vec![crate::plan::ModuleId(0)];
    session
        .book
        .retained_static
        .get_mut(&0)
        .context("retained slot 0")?
        .slot
        .module_ids = owner.clone();
    let mut subset_plan = plan.clone();
    subset_plan.slots[0].module_ids = owner;
    let original = session
        .book
        .retained_static
        .get(&0)
        .context("retained slot 0")?
        .slot
        .clone();
    anyhow::ensure!(original.descriptor_index != 0, "the cell starts semantic");
    // Seal the live plan over the live pins: the seal-time strict
    // check proves the live state is coherent before the refusal.
    let slot = subset_plan.slots[0].clone();
    let subset = crate::inventory_semantics::AttestedSubset::scripted(
        subset_plan,
        pins.clone(),
        std::collections::BTreeMap::from([(
            slot.object,
            std::collections::BTreeSet::from([slot.index]),
        )]),
    );
    let domain = crate::attach::capture::NativeDomainId::mint();
    let attached = super::seal_attached_subset_with(
        subset,
        domain,
        super::CapturePolicy::Allowlisted,
        Ok(crate::kinds::DESCRIPTORS.to_vec()),
        &session.book.retained_static,
        &session.current_static_sides(),
        |id| pins.retain_inventory_target(id).ok(),
    )
    .map_err(|reason| anyhow::anyhow!("live seal refused: {reason:?}"))?;
    let revalidate = |session: &super::Session| {
        attached.validate_with(
            domain,
            super::CapturePolicy::Allowlisted,
            Ok(crate::kinds::DESCRIPTORS.to_vec()),
            &session.book.retained_static,
            &session.current_static_sides(),
            |id| pins.retain_inventory_target(id).ok(),
            &session.count_only_switched(&attached),
        )
    };
    anyhow::ensure!(
        session.count_only_switched(&attached).is_empty(),
        "no switch is set before the refusal"
    );
    anyhow::ensure!(
        revalidate(&session).is_ok(),
        "the coherent live state validates before the refusal"
    );
    // The refused-commit end state: cell=1, retained entry
    // identical to the plan slot. The direct map write stands in
    // for `downgrade_in_place`'s own write whose read-back failed.
    {
        let switch = session
            .ebpf
            .map_mut_for_test("SLOT_COUNT_ONLY")
            .context("switch map")?;
        let mut gate = aya::maps::Array::<_, u32>::try_from(switch)?;
        gate.set(0, 1, 0)?;
        anyhow::ensure!(gate.get(&0, 0)? == 1, "the white-box set did not stick");
    }
    let mut narrowed = original.clone();
    narrowed.descriptor_index = 0;
    narrowed.semantics = super::SlotSemantics::COUNT_ONLY;
    let outcome = session.downgrade_in_place(std::slice::from_ref(&narrowed));
    anyhow::ensure!(
        outcome.downgraded.is_empty()
            && outcome.refused == vec![(0, super::InPlaceDowngradeRefusal::SwitchAlreadySet)],
        "the retry refuses the set switch: {outcome:?}"
    );
    anyhow::ensure!(
        session
            .book
            .retained_static
            .get(&0)
            .is_some_and(|retained| retained.slot == original),
        "the refused downgrade left retained untouched"
    );
    anyhow::ensure!(
        session.count_only_switched(&attached) == std::collections::BTreeSet::from([0]),
        "the refused slot reads switched despite its identical entry"
    );
    anyhow::ensure!(
        revalidate(&session).is_err(),
        "a refused commit disputes attested revalidation"
    );
    eprintln!("refused commit: SwitchAlreadySet retry, switched names 0, revalidation refuses");
    rig.finish()?;
    Ok(())
}

/// Revival probe on Singles: slots never clear — Singles retires
/// logically and closes links only at the terminal detach, so reuse
/// would re-cookie a live link.
#[ignore = "privileged: real Detailed Session revival probe"]
#[test]
fn revival_probe_never_clears_a_singles_slot_lp64() -> anyhow::Result<()> {
    use std::collections::BTreeSet as Set;
    let cell = CollectedSessionCell::build()?;
    let init = cell.provider_init_offset()?;
    let (pins, plan) = cell.pin_and_plan(&[init])?;
    let mut session = super::Session::start(
        &plan,
        &super::Scope::Pid(cell.child.id()),
        &pins,
        super::CapturePolicy::Allowlisted,
        None,
        None,
        None,
        super::BackendSelection::Singles,
    )?;
    anyhow::ensure!(
        session.attach_failures().is_empty(),
        "attach failures: {:?}",
        session.attach_failures()
    );
    anyhow::ensure!(session.has_slot_link(0));
    let retired: Set<usize> = Set::from([0]);
    anyhow::ensure!(
        session.revival_detached(&retired).is_empty(),
        "live Singles links never clear"
    );
    session.detach_slots(&plan.slots)?;
    anyhow::ensure!(
        session.revival_detached(&retired).is_empty(),
        "Singles never clears, even past a logical detach"
    );
    eprintln!("retirement-cell singles: revival probe stayed empty");
    Ok(())
}

#[ignore = "privileged: real Detailed Session native retirement"]
#[test]
fn collected_retirement_singles_session_defers_close_to_terminal_detach_lp64() -> anyhow::Result<()>
{
    let cell = CollectedSessionCell::build()?;
    let init = cell.provider_init_offset()?;
    let (pins, plan) = cell.pin_and_plan(&[init])?;
    let mut session = super::Session::start(
        &plan,
        &super::Scope::Pid(cell.child.id()),
        &pins,
        super::CapturePolicy::Allowlisted,
        None,
        None,
        None,
        super::BackendSelection::Singles,
    )?;
    anyhow::ensure!(
        session.attach_failures().is_empty(),
        "attach failures: {:?}",
        session.attach_failures()
    );
    anyhow::ensure!(session.has_slot_link(0));
    let _q = collected_cell_stop_to_q(&mut session)?;
    anyhow::ensure!(session.mutation_stopped());
    anyhow::ensure!(!session.collected_retirement_is_physical());
    // No native retirement runs at Q on Singles: the removed link stays
    // in Session.links until the joined terminal detach closes it.
    anyhow::ensure!(session.has_slot_link(0));
    anyhow::ensure!(collected_cell_released(&session) == 0);
    eprintln!("retirement-cell singles: link stays past Q");
    session.detach_producers_driven(|| false, &mut Vec::new())?;
    anyhow::ensure!(session.detach.producers_detached);
    anyhow::ensure!(!session.has_slot_link(0));
    session.mint_native_completion()?;
    eprintln!("retirement-cell singles: terminal detach closed it and minted");
    Ok(())
}

#[ignore = "privileged: real Detailed Session native retirement"]
#[test]
fn collected_partial_group_real_session_guards_refuse_until_terminal_lp64() -> anyhow::Result<()> {
    let cell = CollectedSessionCell::build()?;
    let init = cell.provider_init_offset()?;
    // Two endpoints, one provider file: one shared Multi group.
    let (pins, plan) = cell.pin_and_plan(&[init, init + 1])?;
    let mut session = super::Session::start(
        &plan,
        &super::Scope::Pid(cell.child.id()),
        &pins,
        super::CapturePolicy::Allowlisted,
        None,
        None,
        None,
        super::BackendSelection::Multi,
    )?;
    anyhow::ensure!(
        session.attach_failures().is_empty(),
        "attach failures: {:?}",
        session.attach_failures()
    );
    anyhow::ensure!(session.backend_fallback().is_none());
    // The group is really shared: every link covering slot 0 also covers
    // slot 1, on both the entry and the return side.
    let covering: Vec<&super::RegisteredLink> = session
        .book
        .links
        .iter()
        .filter(|link| link.slots().contains(&0))
        .collect();
    anyhow::ensure!(covering.len() == 2, "entry and return links");
    for link in &covering {
        anyhow::ensure!(
            link.slots() == [0, 1],
            "the group is shared: {:?}",
            link.slots()
        );
    }
    let programs: std::collections::BTreeSet<&str> = covering
        .iter()
        .filter_map(|link| match link {
            super::RegisteredLink::MultiUProbe { program, .. } => Some(*program),
            _ => None,
        })
        .collect();
    anyhow::ensure!(programs.len() == 2, "two Multi sides: {programs:?}");
    let q = collected_cell_stop_to_q(&mut session)?;
    anyhow::ensure!(session.collected_retirement_is_physical());
    // Remove slot 0 only: a strict partial-group subset at Q.
    let pool = collected_cell_pool();
    let reserve = pool.reserver();
    let mut input = Some(collected_cell_input(
        vec![plan.slots[0].clone()],
        reserve
            .reserve(64 * 1024)
            .expect("test pool pays the small removal input"),
    ));
    let split = loop {
        match session.defer_collected_partial_groups(&q, &mut input, &reserve, 1)? {
            super::DeferralProgress::Yielded | super::DeferralProgress::Scanning => {}
            super::DeferralProgress::Split { whole, deferred } => break (whole, deferred),
            super::DeferralProgress::NoPartial(_) => {
                anyhow::bail!("a strict subset must defer, not pass through")
            }
        }
    };
    anyhow::ensure!(!split.1.registrations().is_empty());
    anyhow::ensure!(
        session.book.deferred.deferred_group_slots == std::collections::BTreeSet::from([0]),
        "slot 0 is deferred: {:?}",
        session.book.deferred.deferred_group_slots
    );
    anyhow::ensure!(session.has_slot_link(0) && session.has_slot_link(1));
    // Selective mutation refuses while the slot is deferred.
    let detach_error = session
        .detach_slots_with_ended(&[plan.slots[1].clone()], None, false)
        .unwrap_err();
    anyhow::ensure!(
        detach_error
            .to_string()
            .contains("collected group deferral"),
        "detach names the deferral: {detach_error:?}"
    );
    let attach_error = session
        .attach_targets(&[plan.slots[1].clone()], &pins, &BTreeSet::new())
        .unwrap_err();
    eprintln!("retirement-cell partial: attach refuses while deferred: {attach_error:?}");
    drop(split);
    // The terminal owned detach closes both members and mints: the mint
    // proves the deferred slot was terminally submitted.
    session.detach_producers_driven(|| false, &mut Vec::new())?;
    anyhow::ensure!(session.detach.producers_detached);
    anyhow::ensure!(
        session.book.deferred.submitted_terminal_slots.contains(&0),
        "the deferred slot was terminally submitted: {:?}",
        session.book.deferred.submitted_terminal_slots
    );
    anyhow::ensure!(!session.has_slot_link(0) && !session.has_slot_link(1));
    session.mint_native_completion()?;
    eprintln!("retirement-cell partial: terminal detach closed both and minted");
    Ok(())
}

#[test]
fn bpf_loop_probe_classification_proves_absence_or_defers() {
    use std::io;
    let os = io::Error::from_raw_os_error;
    // A loaded probe proves availability, even if the control failed.
    for control in [Ok(()), Err(os(libc::EPERM))] {
        assert_eq!(
            classify_bpf_loop_probe(&control, &Ok(())),
            BpfLoopVerdict::Available
        );
    }
    // Control loads but the probe is rejected: absence proven.
    match classify_bpf_loop_probe(&Ok(()), &Err(os(libc::EINVAL))) {
        BpfLoopVerdict::Unavailable(detail) => {
            assert!(detail.contains("helper 181"), "{detail}");
            assert!(detail.contains("5.17"), "{detail}");
        }
        verdict => panic!("expected Unavailable, got {verdict:?}"),
    }
    // Control loads but the probe fails unexpectedly: defer, never claim.
    match classify_bpf_loop_probe(&Ok(()), &Err(os(libc::EPERM))) {
        BpfLoopVerdict::Unknown(detail) => assert!(detail.contains("unexpectedly"), "{detail}"),
        verdict => panic!("expected Unknown, got {verdict:?}"),
    }
    // A failed control proves nothing about the kernel either way.
    for errno in [libc::EPERM, libc::EACCES, libc::ENOSYS] {
        match classify_bpf_loop_probe(&Err(os(errno)), &Err(os(libc::EINVAL))) {
            BpfLoopVerdict::Unknown(detail) => assert!(detail.contains("unproven"), "{detail}"),
            verdict => panic!("expected Unknown for errno {errno}, got {verdict:?}"),
        }
    }
}
