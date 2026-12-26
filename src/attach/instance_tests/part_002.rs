
fn downgrade_session_links(session: &Session) -> Vec<(Vec<u32>, ProducerProgram)> {
    session
        .book
        .links
        .iter()
        .map(|link| (link.slots().to_vec(), link.producer()))
        .collect()
}

/// Default FULL, real Multi/native hooks, with one exact owned continuity
/// entry removed while its object-arm call is held inside the provider.
/// Separate sessions keep the refused call's fault out of the healthy twin.
#[test]
#[ignore = "privileged: default FULL LP64, Multi and native instance hooks; exact held-call map injection"]
fn privileged_object_continuity_refusal_preserves_s1_base() -> Result<()> {
    use p11scope_ebpf_common::object_flow::continuity_joins;
    use p11scope_ebpf_common::{CallStart, InstanceEntry, InstanceStamp, StartKey};

    for missing_entry in [false, true] {
        let CmdSetup {
            _directory,
            provider,
            mut target,
        } = spawn_cmd_target()?;
        let pid = target.pid();
        let (_view, pins, plan, _) = pin_and_plan(pid, &provider, &["C_SignInit"])?;
        let mut harness = Harness::start_with_backend(&plan, pid, &pins, BackendSelection::Multi)?;
        ensure!(harness.session.static_multi_attached());
        ensure!(harness.session.backend_fallback().is_none());
        ensure!(!embedded_object_is_stubbed());
        let Some(Map::LruHashMap(starts)) = harness.session.ebpf.map_for_test("INSTANCE_START") else {
            bail!("expected native INSTANCE_START LRU map");
        };
        let info = starts.info()?;
        ensure!(info.key_size() == 16 && info.value_size() == 24 && info.max_entries() == 16_384);
        harness.pump(&target)?;
        ensure!(harness.events == 0 && harness.routed.is_empty());
        {
            let (drain, rows) = harness.session.event_drain_with_object_table()?;
            // Ordinary transport verifies the frozen rows independently;
            // it does not admit a semantic object tail without attestation.
            ensure!(rows.is_none(), "ordinary S1 has no attested semantic rows");
            ensure!(drain.malformed() == 0);
        }
        // The staged EVENTS drain reports a widened positions capacity
        // (ring plus staging margin), so the ring size comes from the map.
        let Some(Map::RingBuf(events_ring)) = harness.session.ebpf.map_for_test("EVENTS") else {
            bail!("expected native EVENTS ring buffer");
        };
        ensure!(
            events_ring.info()?.max_entries() == p11scope_ebpf_common::RING_BYTES,
            "requires the default FULL ring"
        );
        let before = crate::events::event_drain_positions(harness.session.event_drain()?);
        ensure!(
            before.consumer == before.producer,
            "startup ring must be empty"
        );
        let evidence_before = object_call_evidence(&harness.session)?;
        let fault_before = harness.session.instance_maps().fault()?;

        let tid = held_object_tid(&mut target)?;
        let key = StartKey {
            pid_tgid: (u64::from(pid) << 32) | u64::from(tid),
            slot: 0,
            _pad: 0,
        };
        {
            let starts: HashMap<_, StartKey, CallStart> =
                HashMap::try_from(harness.session.ebpf.map_for_test("START").context("START")?)?;
            ensure!(
                starts.get(&key, 0)?.object_required
                    == u64::from(plan.slots[0].descriptor_index) + 1
            );
        }
        let entry = {
            let mut starts: HashMap<_, StartKey, InstanceEntry> = HashMap::try_from(
                harness
                    .session
                    .ebpf
                    .map_mut_for_test("INSTANCE_START")
                    .context("INSTANCE_START")?,
            )?;
            let entry = starts.get(&key, 0)?;
            ensure!(entry.entry_ip != 0);
            ensure!(entry.entry_stamp.flags == instance::STAMP_VALID);
            ensure!(u32::from(entry.entry_stamp.file_slot_plus1) == harness.file_slot + 1);
            if missing_entry {
                starts.remove(&key)?;
                ensure!(matches!(starts.get(&key, 0), Err(aya::maps::MapError::KeyNotFound)));
            }
            entry
        }; // Release the map borrow before the call/session runs again.
        ensure!(target.command(b'u')? == "UNHELD 0 0");
        let after = crate::events::event_drain_positions(harness.session.event_drain()?);
        ensure!(
            after.consumer == before.consumer,
            "only H0 may advance this cursor"
        );
        // Actual producer positions include each eight-byte ring header.
        // Healthy:608. Refused: discarded608 plus one ordinary368. Combined
        // with the atomic decoder/outcome checks below this pins wire sizes
        // without adding a second ring consumer or a test emission flag.
        let expected_bytes = if missing_entry {
            608 + 8 + 368 + 8
        } else {
            608 + 8
        };
        ensure!(after.producer.checked_sub(before.producer) == Some(expected_bytes));
        let evidence_after = object_call_evidence(&harness.session)?;
        ensure!(
            evidence_after.0 == evidence_before.0,
            "no ring loss in either twin"
        );
        // Trace-cgroup outcome split (70556a680): the missing entry
        // retires its START (the ordinary base above is emitted) with
        // a refused join, so the refusal counts semantic capture, not
        // unmatched. Only a failed START retirement bumps unmatched.
        ensure!(evidence_after.1 == evidence_before.1);
        ensure!(evidence_after.2 - evidence_before.2 == u64::from(missing_entry));
        ensure!(
            harness.session.instance_maps().fault()? - fault_before == u64::from(missing_entry)
        );

        let deadline = Instant::now() + Duration::from_secs(10);
        let before = harness.session.calls_taken().get();
        let mut collected;
        let mut shed = 0u64;
        let mut calls = Vec::new();
        loop {
            let report = harness
                .capture
                .tick(&mut harness.session, std::slice::from_ref(&target.pin))?;
            collected = harness.session.calls_taken().get() - before;
            let outcomes = report.into_outcomes();
            shed += crate::semantic_capture::unjoined_shed_counts(&outcomes)
                .values()
                .sum::<u64>();
            for outcome in outcomes {
                if let TickOutcome::Call(call) = outcome {
                    ensure!(call.joint_resource().is_none());
                    calls.push((*call.record(), call.route(), call.into_object_tail()));
                }
            }
            let positions = crate::events::event_drain_positions(harness.session.event_drain()?);
            if !calls.is_empty()
                && positions.consumer == positions.producer
                && harness.capture.router().pending_len() == 0
            {
                break;
            }
            ensure!(
                Instant::now() < deadline,
                "missing_entry={missing_entry}: collected={collected}, routed={}",
                calls.len()
            );
            std::thread::sleep(Duration::from_millis(5));
        }
        ensure!(
            collected == 1 && calls.len() == 1,
            "one actual call must conserve one collected/routed outcome"
        );
        ensure!(harness.session.event_drain()?.malformed() == 0);
        let (record, route, object) = calls.pop().unwrap();
        ensure!(record.event.event_type == event_type::CALL && record.event.slot == 0);
        ensure!(record.event.pid_tgid == key.pid_tgid && record.event.rv == 0);
        ensure!(record.continuity.return_stamp == entry.entry_stamp);
        ensure!(
            object.is_none(),
            "ordinary S1 grants no semantic object tail"
        );
        if missing_entry {
            ensure!(record.continuity.entry_ip == 0);
            ensure!(record.continuity.entry_stamp == InstanceStamp::default());
            ensure!(!continuity_joins(&record.continuity));
            ensure!(
                matches!(route, Route::Unknown(_)),
                "actual negative route: {route:?}"
            );
            ensure!(
                shed == 1,
                "count the routed call once, never a receipt repeat"
            );
        } else {
            ensure!(record.continuity.entry_ip == entry.entry_ip);
            ensure!(record.continuity.entry_stamp == entry.entry_stamp);
            ensure!(continuity_joins(&record.continuity));
            ensure!(
                matches!(route, Route::Joined(_)),
                "healthy route: {route:?}"
            );
            ensure!(shed == 0);
        }
        eprintln!(
            "S1 object twin missing_entry={missing_entry}: collected=1 route={route:?} shed={shed} wire_bytes={expected_bytes}"
        );
    }
    Ok(())
}

/// In-place downgrade (A′) object straddle: one object-required call
/// enters semantic, the slot downgrades while the call is held, then
/// the call returns. The return keys off the START-bound object
/// descriptor, so the straddler keeps its exact object rows with no
/// fault and no physical gap — the live discriminator against
/// detach+reattach, which the companion control below shows faulting
/// instead.
#[test]
#[ignore = "privileged: in-place downgrade object straddle keeps exact rows"]
fn privileged_downgrade_in_place_object_straddle_keeps_exact_rows_lp64() -> Result<()> {
    use p11scope_ebpf_common::object_flow::continuity_joins;
    use p11scope_ebpf_common::{CallStart, StartKey};
    let CmdSetup {
        _directory,
        provider,
        mut target,
    } = spawn_cmd_target()?;
    let pid = target.pid();
    let (_view, pins, plan, _) = pin_and_plan(pid, &provider, &["C_SignInit"])?;
    let mut harness =
        Harness::start_armed_with_backend(&plan, pid, &pins, BackendSelection::Multi)?;
    ensure!(harness.session.static_multi_attached());
    ensure!(harness.session.backend_fallback().is_none());
    ensure!(
        harness.session.attach_failures().is_empty(),
        "attach failures: {:?}",
        harness.session.attach_failures()
    );
    ensure!(harness.session.has_slot_link(0));
    let links_before = downgrade_session_links(&harness.session);
    ensure!(
        links_before
            .iter()
            .any(|(_, program)| *program == ProducerProgram::UProbe("p11_entry")),
        "the live entry link is the plain endpoint: {links_before:?}"
    );
    harness.pump(&target)?;
    ensure!(harness.events == 0 && harness.routed.is_empty());
    let evidence_before = object_call_evidence(&harness.session)?;
    let fault_before = harness.session.instance_maps().fault()?;
    ensure!(harness.session.physical_gap_summary().episodes == 0);
    let (entered_before, returned_before) = downgrade_slot_stats(&harness.session, 0)?;
    ensure!(
        entered_before == 0 && returned_before == 0,
        "the idle child made no calls before the held call: {entered_before}/{returned_before}"
    );
    // The call enters semantic while the slot is still semantic.
    let tid = held_object_tid(&mut target)?;
    let key = StartKey {
        pid_tgid: (u64::from(pid) << 32) | u64::from(tid),
        slot: 0,
        _pad: 0,
    };
    {
        let starts: HashMap<_, StartKey, CallStart> =
            HashMap::try_from(harness.session.ebpf.map_for_test("START").context("START")?)?;
        ensure!(
            starts.get(&key, 0)?.object_required == u64::from(plan.slots[0].descriptor_index) + 1,
            "the held call entered with its semantic object marker"
        );
    }
    // Flip while held: semantic entry, count-only return.
    let mut narrowed = plan.slots[0].clone();
    narrowed.descriptor_index = 0;
    narrowed.semantics = SlotSemantics::COUNT_ONLY;
    let outcome = harness
        .session
        .downgrade_in_place(std::slice::from_ref(&narrowed));
    ensure!(
        outcome.downgraded == vec![0] && outcome.refused.is_empty(),
        "downgrade outcome: {outcome:?}"
    );
    ensure!(
        downgrade_session_links(&harness.session) == links_before,
        "the link set changed across the downgrade"
    );
    ensure!(
        downgrade_switch_cell(&harness.session, 0)? == 1,
        "the switch did not read back set"
    );
    ensure!(
        harness
            .session
            .book
            .retained_static
            .get(&0)
            .is_some_and(|retained| retained.slot.descriptor_index == 0),
        "retained slot did not follow the downgrade"
    );
    ensure!(target.command(b'u')? == "UNHELD 0 0");
    let deadline = Instant::now() + Duration::from_secs(10);
    let before = harness.session.calls_taken().get();
    let mut collected;
    let mut shed = 0u64;
    let mut calls = Vec::new();
    loop {
        let report = harness
            .capture
            .tick(&mut harness.session, std::slice::from_ref(&target.pin))?;
        collected = harness.session.calls_taken().get() - before;
        let outcomes = report.into_outcomes();
        shed += crate::semantic_capture::unjoined_shed_counts(&outcomes)
            .values()
            .sum::<u64>();
        for outcome in outcomes {
            if let TickOutcome::Call(call) = outcome {
                ensure!(call.joint_resource().is_none());
                calls.push((*call.record(), call.route(), call.into_object_tail()));
            }
        }
        let positions = crate::events::event_drain_positions(harness.session.event_drain()?);
        if !calls.is_empty()
            && positions.consumer == positions.producer
            && harness.capture.router().pending_len() == 0
        {
            break;
        }
        ensure!(
            Instant::now() < deadline,
            "collected={collected}, routed={}",
            calls.len()
        );
        std::thread::sleep(Duration::from_millis(5));
    }
    ensure!(
        collected == 1 && calls.len() == 1,
        "one straddling call must conserve one collected/routed outcome"
    );
    ensure!(harness.session.event_drain()?.malformed() == 0);
    let (record, route, object) = calls.pop().unwrap();
    ensure!(record.event.event_type == event_type::CALL && record.event.slot == 0);
    ensure!(record.event.pid_tgid == key.pid_tgid && record.event.rv == 0);
    ensure!(continuity_joins(&record.continuity));
    ensure!(
        matches!(route, Route::Joined(_)),
        "healthy route: {route:?}"
    );
    ensure!(shed == 0);
    ensure!(
        object.is_none(),
        "ordinary S1 grants no semantic object tail"
    );
    let (entered, returned) = downgrade_slot_stats(&harness.session, 0)?;
    ensure!(
        entered == 1 && returned == 1,
        "entered {entered} returned {returned}, ground truth 1"
    );
    let evidence_after = object_call_evidence(&harness.session)?;
    ensure!(
        evidence_after == evidence_before,
        "no ring loss, unmatched return or capture failure across the straddle: \
         {evidence_before:?} -> {evidence_after:?}"
    );
    ensure!(
        harness.session.instance_maps().fault()? == fault_before,
        "no instance fault across the straddle"
    );
    ensure!(
        harness.session.physical_gap_summary().episodes == 0,
        "no physical gap across the straddle"
    );
    eprintln!(
        "in-place object straddle: entered=1 returned=1 route={route:?} evidence={evidence_after:?}"
    );
    Ok(())
}

/// Negative control for the straddle cell: today's detach+reattach
/// fallback across a held object-required call is observably lossy —
/// the completion never emits and returned never bumps, on every
/// kernel. Where the post-reattach return fires (6.12+, 7.x), the
/// return-side object lookup keys off the live (reattached
/// count-only) cookie, misses the semantic side row, and faults an
/// unmatched return. On 6.6 the post-reattach return never fires at
/// all (silent miss, no fault; observed deterministically on
/// 6.6.157, twice). In-place downgrade must show none of this: it
/// completes 1/1 with a joined route and no fault.
#[test]
#[ignore = "privileged: reattach across a held object call faults"]
fn privileged_reattach_mid_object_call_faults_instead_of_straddling_lp64() -> Result<()> {
    use p11scope_ebpf_common::{CallStart, StartKey};
    let CmdSetup {
        _directory,
        provider,
        mut target,
    } = spawn_cmd_target()?;
    let pid = target.pid();
    let (_view, pins, plan, _) = pin_and_plan(pid, &provider, &["C_SignInit"])?;
    let mut harness = Harness::start_with_backend(&plan, pid, &pins, BackendSelection::Multi)?;
    ensure!(harness.session.static_multi_attached());
    ensure!(harness.session.backend_fallback().is_none());
    ensure!(harness.session.attach_failures().is_empty());
    ensure!(harness.session.has_slot_link(0));
    harness.pump(&target)?;
    ensure!(harness.events == 0 && harness.routed.is_empty());
    let evidence_before = object_call_evidence(&harness.session)?;
    let tid = held_object_tid(&mut target)?;
    let key = StartKey {
        pid_tgid: (u64::from(pid) << 32) | u64::from(tid),
        slot: 0,
        _pad: 0,
    };
    {
        let starts: HashMap<_, StartKey, CallStart> =
            HashMap::try_from(harness.session.ebpf.map_for_test("START").context("START")?)?;
        ensure!(
            starts.get(&key, 0)?.object_required == u64::from(plan.slots[0].descriptor_index) + 1,
            "the held call entered with its semantic object marker"
        );
    }
    // Today's fallback: detach the semantic link and reattach
    // count-only while the call is held.
    let detached = harness.session.detach_slots(&plan.slots)?;
    eprintln!("reattach control: detach outcome: {detached:?}");
    let mut narrowed = plan.slots[0].clone();
    narrowed.descriptor_index = 0;
    narrowed.semantics = SlotSemantics::COUNT_ONLY;
    let (failed, completed) =
        harness
            .session
            .attach_targets(std::slice::from_ref(&narrowed), &pins, &BTreeSet::new())?;
    ensure!(
        failed.is_empty() && completed.iter().any(|(slot, _)| *slot == 0),
        "the count-only reattach completed slot 0: failed={failed:?} \
         completed={completed:?} failures: {:?}",
        harness.session.attach_failures()
    );
    ensure!(target.command(b'u')? == "UNHELD 0 0");
    // The faulted completion never emits: pump a bounded window and
    // require silence, not a routed call.
    let before = harness.session.calls_taken().get();
    let mut collected = 0;
    let mut calls = 0;
    for _ in 0..40 {
        let report = harness
            .capture
            .tick(&mut harness.session, std::slice::from_ref(&target.pin))?;
        collected = harness.session.calls_taken().get() - before;
        for outcome in report.into_outcomes() {
            calls += usize::from(matches!(outcome, TickOutcome::Call(_)));
        }
        std::thread::sleep(Duration::from_millis(5));
    }
    let (entered, returned) = downgrade_slot_stats(&harness.session, 0)?;
    let evidence_after = object_call_evidence(&harness.session)?;
    let release = std::fs::read_to_string("/proc/sys/kernel/osrelease")
        .map(|raw| raw.trim().to_string())
        .unwrap_or_else(|_| "unknown".to_string());
    // Only 6.6 silently misses the post-reattach return (observed);
    // every other kernel — and any unparsable release, fail-closed —
    // must fire it and fault. The lost completion itself (1/0/silent)
    // is asserted unconditionally below.
    let silent_miss = matches!(crate::doctor::parse_major_minor(&release), Some((6, 6)));
    eprintln!(
        "reattach control: kernel={release} entered={entered} returned={returned} \
         collected={collected} routed={calls} evidence={evidence_before:?} -> {evidence_after:?}"
    );
    ensure!(
        entered == 1 && returned == 0,
        "the lost completion counts its entry but never its return: {entered}/{returned}"
    );
    if silent_miss {
        ensure!(
            evidence_after == evidence_before,
            "6.6 never fires the post-reattach return: {evidence_before:?} -> {evidence_after:?}"
        );
    } else {
        ensure!(
            evidence_after.1 > evidence_before.1,
            "the cookie mismatch faults an unmatched return: {evidence_before:?} -> {evidence_after:?}"
        );
    }
    ensure!(
        collected == 0 && calls == 0,
        "the lost completion emits no call: collected={collected} routed={calls}"
    );
    Ok(())
}

/// In-place downgrade (A′) on a journal session: the narrowed slot
/// resolves `p11_entry_journal`, and a post-flip call on an
/// affecting endpoint (here `C_SignInit`) never begins: it takes a
/// scope gap WITHOUT semantic-capture-failure evidence — an intended
/// count-only slot is not a capture failure, but the history is
/// honestly marked incomplete. Phase A (pre-flip) proves the
/// instruments: the held call begins (BEGIN+END on the ring) with
/// the marker still unpublished. Phase B (post-flip): the held call
/// journals one END and no BEGIN while counts stay exact, evidence
/// stays flat, and the marker reads DIRTY. The generation is minted
/// up front so the gap arm is live: without it the DIRTY assertion
/// could never fire. On builds that omit the journal the cell
/// asserts the finite refusal instead.
#[test]
#[ignore = "privileged: journal downgrade gaps an affecting call without evidence"]
fn privileged_downgrade_in_place_journal_skips_begin_lp64() -> Result<()> {
    if env!("P11SCOPE_JOURNAL_ENABLED") != "1" {
        ensure!(
            crate::EBPF_JOURNAL_OBJECT.is_empty(),
            "an omitted build must embed no journal bytes"
        );
        let spec = super::journal::JournalSpec { key_sizes: false };
        let error = spec
            .prepare()
            .err()
            .context("the omitted build refuses journal preparation")?;
        ensure!(
            format!("{error:#}").contains("journal-pair-unavailable-in-build"),
            "the omitted build refuses with its finite reason: {error:#}"
        );
        eprintln!("JOURNAL_DOWNGRADE journal=inapplicable");
        return Ok(());
    }
    use p11scope_ebpf_common::object_journal::{
        JOURNAL_BEGIN_RING_BYTES, JOURNAL_END_FULL_RING_BYTES,
    };
    use p11scope_ebpf_common::{CallStart, StartKey};
    let CmdSetup {
        _directory,
        provider,
        mut target,
    } = spawn_cmd_target()?;
    let pid = target.pid();
    let (_view, pins, plan, _) = pin_and_plan(pid, &provider, &["C_SignInit"])?;
    let mut harness = Harness::start_journal_armed(&plan, pid, &pins)?;
    ensure!(
        harness.session.attach_failures().is_empty(),
        "attach failures: {:?}",
        harness.session.attach_failures()
    );
    ensure!(harness.session.has_slot_link(0));
    // The attach generation makes the scope-gap arm live: at
    // generation 0 `p11_instance_scope_gap` no-ops and no marker
    // assertion below could fire.
    let minted = harness.session.instance_maps().mint_attach_generation()?;
    ensure!(minted != 0, "the minted attach generation is live");
    let links_before = downgrade_session_links(&harness.session);
    ensure!(
        links_before
            .iter()
            .any(|(_, program)| *program == ProducerProgram::UProbe("p11_entry_journal")),
        "the live entry link is the journal endpoint: {links_before:?}"
    );
    let evidence_before = object_call_evidence(&harness.session)?;
    let (entered_before, returned_before) = downgrade_slot_stats(&harness.session, 0)?;
    ensure!(
        entered_before == 0 && returned_before == 0,
        "the idle child made no calls before phase A: {entered_before}/{returned_before}"
    );
    // Phase A: a semantic held call begins (BEGIN+END on the ring).
    // The ring window opens before the entry: BEGIN publishes at entry.
    let ring_before = crate::events::event_drain_positions(harness.session.event_drain()?);
    let tid = held_object_tid(&mut target)?;
    let key = StartKey {
        pid_tgid: (u64::from(pid) << 32) | u64::from(tid),
        slot: 0,
        _pad: 0,
    };
    {
        let starts: HashMap<_, StartKey, CallStart> =
            HashMap::try_from(harness.session.ebpf.map_for_test("START").context("START")?)?;
        ensure!(
            starts.get(&key, 0)?.object_required == u64::from(plan.slots[0].descriptor_index) + 1,
            "phase A entered with its semantic object marker"
        );
    }
    ensure!(target.command(b'u')? == "UNHELD 0 0");
    let ring_after = crate::events::event_drain_positions(harness.session.event_drain()?);
    let evidence_phase_a = object_call_evidence(&harness.session)?;
    eprintln!(
        "journal downgrade phase A: ring_bytes={} evidence={evidence_before:?} -> {evidence_phase_a:?} marker={}",
        ring_after.producer.saturating_sub(ring_before.producer),
        marker_summary(&proc_record_of(&harness, &target)?),
    );
    ensure!(
        ring_after.producer.checked_sub(ring_before.producer)
            == Some(JOURNAL_BEGIN_RING_BYTES + JOURNAL_END_FULL_RING_BYTES),
        "phase A journals BEGIN+END: {} ring bytes",
        ring_after.producer.saturating_sub(ring_before.producer)
    );
    ensure!(
        marker_word_of(&proc_record_of(&harness, &target)?) == journal_marker::MARKER_UNPUBLISHED,
        "phase A marks no scope gap: {}",
        marker_summary(&proc_record_of(&harness, &target)?)
    );
    // Phase B: downgrade, then a held affecting call gaps without
    // evidence (one END, no BEGIN).
    let mut narrowed = plan.slots[0].clone();
    narrowed.descriptor_index = 0;
    narrowed.semantics = SlotSemantics::COUNT_ONLY;
    let outcome = harness
        .session
        .downgrade_in_place(std::slice::from_ref(&narrowed));
    ensure!(
        outcome.downgraded == vec![0] && outcome.refused.is_empty(),
        "journal downgrade outcome: {outcome:?}"
    );
    ensure!(
        downgrade_session_links(&harness.session) == links_before,
        "the link set changed across the journal downgrade"
    );
    ensure!(
        downgrade_switch_cell(&harness.session, 0)? == 1,
        "the journal switch did not read back set"
    );
    ensure!(
        harness
            .session
            .book
            .retained_static
            .get(&0)
            .is_some_and(|retained| retained.slot.descriptor_index == 0),
        "retained slot did not follow the journal downgrade"
    );
    let ring_before = crate::events::event_drain_positions(harness.session.event_drain()?);
    let tid = held_object_tid(&mut target)?;
    let key = StartKey {
        pid_tgid: (u64::from(pid) << 32) | u64::from(tid),
        slot: 0,
        _pad: 0,
    };
    {
        let starts: HashMap<_, StartKey, CallStart> =
            HashMap::try_from(harness.session.ebpf.map_for_test("START").context("START")?)?;
        ensure!(
            starts.get(&key, 0)?.object_required == 0,
            "phase B entered count-only with no object marker"
        );
    }
    ensure!(target.command(b'u')? == "UNHELD 0 0");
    let ring_after = crate::events::event_drain_positions(harness.session.event_drain()?);
    ensure!(
        ring_after.producer.checked_sub(ring_before.producer) == Some(JOURNAL_END_FULL_RING_BYTES),
        "phase B journals one END and no BEGIN: {} ring bytes",
        ring_after.producer.saturating_sub(ring_before.producer)
    );
    let (entered, returned) = downgrade_slot_stats(&harness.session, 0)?;
    ensure!(
        entered == 2 && returned == 2,
        "entered {entered} returned {returned}, ground truth 2"
    );
    let evidence_after = object_call_evidence(&harness.session)?;
    ensure!(
        evidence_after == evidence_before,
        "no ring loss, unmatched return or capture failure across the journal downgrade: \
         {evidence_before:?} -> {evidence_after:?}"
    );
    ensure!(
        marker_word_of(&proc_record_of(&harness, &target)?) == journal_marker::MARKER_DIRTY,
        "the downgraded affecting call marks its scope gap: {}",
        marker_summary(&proc_record_of(&harness, &target)?)
    );
    ensure!(
        harness.session.physical_gap_summary().episodes == 0,
        "no physical gap across the journal downgrade"
    );
    eprintln!("journal downgrade: entered=2 returned=2 evidence={evidence_after:?}");
    Ok(())
}

/// In-place downgrade (A′) on a journal session: a post-flip call on
/// a proved-irrelevant endpoint (here `C_GetSlotInfo`) skips BEGIN
/// silently — no scope gap, no evidence. Phase A (pre-flip) proves
/// the instruments: the native BEGIN is already a no-op for class
/// zero, so the call journals one UNJOURNALED END with the marker
/// still unpublished. Phase B (post-flip): the same shape — one END,
/// no BEGIN — with counts exact, evidence flat and the marker still
/// unpublished. The generation is minted up front so a gap would
/// mark: the unpublished word proves the skip, not a dead gap arm.
/// On builds that omit the journal the cell asserts the finite
/// refusal instead.
#[test]
#[ignore = "privileged: journal downgrade skips an irrelevant call silently"]
fn privileged_downgrade_in_place_journal_irrelevant_skips_silently_lp64() -> Result<()> {
    if env!("P11SCOPE_JOURNAL_ENABLED") != "1" {
        ensure!(
            crate::EBPF_JOURNAL_OBJECT.is_empty(),
            "an omitted build must embed no journal bytes"
        );
        let spec = super::journal::JournalSpec { key_sizes: false };
        let error = spec
            .prepare()
            .err()
            .context("the omitted build refuses journal preparation")?;
        ensure!(
            format!("{error:#}").contains("journal-pair-unavailable-in-build"),
            "the omitted build refuses with its finite reason: {error:#}"
        );
        eprintln!("JOURNAL_DOWNGRADE journal=inapplicable");
        return Ok(());
    }
    use p11scope_ebpf_common::object_journal::JOURNAL_END_FULL_RING_BYTES;
    let CmdSetup {
        _directory,
        provider,
        mut target,
    } = spawn_cmd_target()?;
    let pid = target.pid();
    let (_view, pins, plan, _) = pin_and_plan(pid, &provider, &["C_GetSlotInfo"])?;
    let mut harness = Harness::start_journal_armed(&plan, pid, &pins)?;
    ensure!(
        harness.session.attach_failures().is_empty(),
        "attach failures: {:?}",
        harness.session.attach_failures()
    );
    ensure!(harness.session.has_slot_link(0));
    // The attach generation makes the scope-gap arm live: at
    // generation 0 `p11_instance_scope_gap` no-ops and the
    // unpublished word below would prove nothing.
    let minted = harness.session.instance_maps().mint_attach_generation()?;
    ensure!(minted != 0, "the minted attach generation is live");
    ensure!(
        downgrade_session_links(&harness.session)
            .iter()
            .any(|(_, program)| *program == ProducerProgram::UProbe("p11_entry_journal")),
        "the live entry link is the journal endpoint"
    );
    let evidence_before = object_call_evidence(&harness.session)?;
    let (entered_before, returned_before) = downgrade_slot_stats(&harness.session, 0)?;
    ensure!(
        entered_before == 0 && returned_before == 0,
        "the idle child made no calls before phase A: {entered_before}/{returned_before}"
    );
    // Phase A: a semantic irrelevant call journals one UNJOURNALED
    // END (the native BEGIN is a no-op for class zero).
    let ring_before = crate::events::event_drain_positions(harness.session.event_drain()?);
    let reply = target.command(b'c')?;
    ensure!(reply.starts_with("CALL "), "owned call ledger: {reply}");
    let ring_after = crate::events::event_drain_positions(harness.session.event_drain()?);
    ensure!(
        ring_after.producer.checked_sub(ring_before.producer) == Some(JOURNAL_END_FULL_RING_BYTES),
        "phase A journals one END and no BEGIN: {} ring bytes",
        ring_after.producer.saturating_sub(ring_before.producer)
    );
    ensure!(
        marker_word_of(&proc_record_of(&harness, &target)?) == journal_marker::MARKER_UNPUBLISHED,
        "phase A marks no scope gap: {}",
        marker_summary(&proc_record_of(&harness, &target)?)
    );
    // Phase B: downgrade, then the irrelevant call skips silently.
    let mut narrowed = plan.slots[0].clone();
    narrowed.descriptor_index = 0;
    narrowed.semantics = SlotSemantics::COUNT_ONLY;
    let outcome = harness
        .session
        .downgrade_in_place(std::slice::from_ref(&narrowed));
    ensure!(
        outcome.downgraded == vec![0] && outcome.refused.is_empty(),
        "journal downgrade outcome: {outcome:?}"
    );
    ensure!(
        downgrade_switch_cell(&harness.session, 0)? == 1,
        "the journal switch did not read back set"
    );
    let ring_before = crate::events::event_drain_positions(harness.session.event_drain()?);
    let reply = target.command(b'c')?;
    ensure!(reply.starts_with("CALL "), "owned call ledger: {reply}");
    let ring_after = crate::events::event_drain_positions(harness.session.event_drain()?);
    ensure!(
        ring_after.producer.checked_sub(ring_before.producer) == Some(JOURNAL_END_FULL_RING_BYTES),
        "phase B journals one END and no BEGIN: {} ring bytes",
        ring_after.producer.saturating_sub(ring_before.producer)
    );
    let (entered, returned) = downgrade_slot_stats(&harness.session, 0)?;
    ensure!(
        entered == 2 && returned == 2,
        "entered {entered} returned {returned}, ground truth 2"
    );
    let evidence_after = object_call_evidence(&harness.session)?;
    ensure!(
        evidence_after == evidence_before,
        "no ring loss, unmatched return or capture failure across the journal downgrade: \
         {evidence_before:?} -> {evidence_after:?}"
    );
    ensure!(
        marker_word_of(&proc_record_of(&harness, &target)?) == journal_marker::MARKER_UNPUBLISHED,
        "the downgraded irrelevant call skips silently: {}",
        marker_summary(&proc_record_of(&harness, &target)?)
    );
    ensure!(
        harness.session.physical_gap_summary().episodes == 0,
        "no physical gap across the journal downgrade"
    );
    eprintln!("journal downgrade irrelevant: entered=2 returned=2 evidence={evidence_after:?}");
    Ok(())
}

/// In-place downgrade (A′): a PLANNED count-only journal slot (the
/// switch never set) keeps today's Gap path — its call never begins,
/// marks a scope gap AND bumps semantic-capture-failure evidence. A
/// planned descriptor 0 is an unproven slot, not an intended
/// narrowing, so it must not take the silent skip. The generation is
/// minted up front so the gap arm is live. On builds that omit the
/// journal the cell asserts the finite refusal instead.
#[test]
#[ignore = "privileged: planned count-only journal call keeps its gap"]
fn privileged_planned_count_only_journal_call_gaps_with_evidence_lp64() -> Result<()> {
    if env!("P11SCOPE_JOURNAL_ENABLED") != "1" {
        ensure!(
            crate::EBPF_JOURNAL_OBJECT.is_empty(),
            "an omitted build must embed no journal bytes"
        );
        let spec = super::journal::JournalSpec { key_sizes: false };
        let error = spec
            .prepare()
            .err()
            .context("the omitted build refuses journal preparation")?;
        ensure!(
            format!("{error:#}").contains("journal-pair-unavailable-in-build"),
            "the omitted build refuses with its finite reason: {error:#}"
        );
        eprintln!("JOURNAL_PLANNED_ZERO journal=inapplicable");
        return Ok(());
    }
    use p11scope_ebpf_common::object_journal::JOURNAL_END_FULL_RING_BYTES;
    let CmdSetup {
        _directory,
        provider,
        mut target,
    } = spawn_cmd_target()?;
    let pid = target.pid();
    let (_view, pins, mut plan, _) = pin_and_plan(pid, &provider, &["C_GetSlotInfo"])?;
    plan.slots[0].descriptor_index = 0;
    plan.slots[0].semantics = SlotSemantics::COUNT_ONLY;
    let mut harness = Harness::start_journal(&plan, pid, &pins)?;
    ensure!(
        harness.session.attach_failures().is_empty(),
        "attach failures: {:?}",
        harness.session.attach_failures()
    );
    ensure!(harness.session.has_slot_link(0));
    ensure!(
        downgrade_session_links(&harness.session)
            .iter()
            .any(|(_, program)| *program == ProducerProgram::UProbe("p11_entry_journal")),
        "the live entry link is the journal endpoint"
    );
    ensure!(
        downgrade_switch_cell(&harness.session, 0)? == 0,
        "a planned slot never sets its switch"
    );
    let minted = harness.session.instance_maps().mint_attach_generation()?;
    ensure!(minted != 0, "the minted attach generation is live");
    let evidence_before = object_call_evidence(&harness.session)?;
    let ring_before = crate::events::event_drain_positions(harness.session.event_drain()?);
    let reply = target.command(b'c')?;
    ensure!(reply.starts_with("CALL "), "owned call ledger: {reply}");
    let ring_after = crate::events::event_drain_positions(harness.session.event_drain()?);
    ensure!(
        ring_after.producer.checked_sub(ring_before.producer) == Some(JOURNAL_END_FULL_RING_BYTES),
        "the planned call journals one END and no BEGIN: {} ring bytes",
        ring_after.producer.saturating_sub(ring_before.producer)
    );
    let (entered, returned) = downgrade_slot_stats(&harness.session, 0)?;
    ensure!(
        entered == 1 && returned == 1,
        "entered {entered} returned {returned}, ground truth 1"
    );
    let evidence_after = object_call_evidence(&harness.session)?;
    ensure!(
        evidence_after.0 == evidence_before.0
            && evidence_after.1 == evidence_before.1
            && evidence_after.2 == evidence_before.2 + 1,
        "the planned call bumps exactly the capture-failure evidence: \
         {evidence_before:?} -> {evidence_after:?}"
    );
    ensure!(
        marker_word_of(&proc_record_of(&harness, &target)?) == journal_marker::MARKER_DIRTY,
        "the planned call marks its scope gap: {}",
        marker_summary(&proc_record_of(&harness, &target)?)
    );
    eprintln!("journal planned zero: entered=1 returned=1 evidence={evidence_after:?}");
    Ok(())
}

/// Two cmd targets sharing one provider file: the in-scope target and an
/// out-of-scope sibling whose calls hit the same probed offsets.
struct PairSetup {
    _directory: tempfile::TempDir,
    provider: PathBuf,
    inner: Target,
    outer: Target,
}

fn spawn_pair_targets() -> Result<PairSetup> {
    let directory = tempfile::tempdir()?;
    let provider = compile(directory.path(), true)?;
    let driver = compile(directory.path(), false)?;
    let args = ["cmd".as_ref(), provider.as_os_str()];
    let mut inner = Target::spawn(&driver, &args, &[])?;
    let ready = inner.line(Duration::from_secs(10))?;
    ensure!(ready.starts_with("READY"), "{ready}");
    let mut outer = Target::spawn(&driver, &args, &[])?;
    let ready = outer.line(Duration::from_secs(10))?;
    ensure!(ready.starts_with("READY"), "{ready}");
    ensure!(inner.pid() != outer.pid(), "sibling targets share a pid");
    Ok(PairSetup {
        _directory: directory,
        provider,
        inner,
        outer,
    })
}
