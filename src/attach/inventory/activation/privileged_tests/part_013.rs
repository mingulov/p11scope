
#[cfg(feature = "wide-detailed-2112")]
#[test]
#[ignore = "root-owned BPF lane; real aliased symbol and same-byte distinct-inode Detailed targets"]
fn privileged_task4_detailed_physical_identity_controls() -> Result<()> {
    let mut identity = Task4IdentityFixture::build(AdmissionPolicy::detailed())?;
    task4_identity_fixture_receipt(&identity)?;
    let (mut original, mut copy) = identity.take_callers()?;
    let fixture = &identity.fixture;
    fixture.assert_caller_identity(&original)?;
    identity.assert_copy_caller(&copy)?;
    let mut evidence = Task4Evidence::new_control(
        "detailed-identity",
        "default",
        fixture,
        crate::EBPF_OBJECT,
        Some((
            "detailed-physical-identity",
            "complete-identity",
            "alias_equal_bytes_distinct_inode",
            "detailed.elf",
        )),
    )?;
    evidence.fd_sample("baseline")?;
    eprintln!(
        "TASK4_PROFILE name=default detailed_slots={} rv_keys={} inventory_budget=2112",
        p11scope_ebpf_common::MAX_SLOTS,
        p11scope_ebpf_common::RV_ENTRIES
    );
    let mut first = crate::attach::Session::start(
        &fixture.plan,
        &Scope::Pid(original.child.id()),
        &fixture.pins,
        crate::attach::CapturePolicy::Allowlisted,
        None,
        None,
        None,
        crate::attach::BackendSelection::Singles,
    )?;
    ensure!(first.attach_failures().is_empty() && first.attached_probes() == 4);
    let first_ids = OwnedIds::detailed(&first)?;
    // Exact healthy Allowlisted Singles inventory: 49 maps (the 32 maps
    // before 13d8b62d3, its four image maps, the three object-custody maps
    // OBJECT_START/OBJECT_ZERO/OBJECT_DESCRIPTORS from 9d9a9a443, the
    // three selected-detail maps linked by 4b5c780bb, named
    // SELECTED_DETAIL/SELECTED_BCTL/SELECTED_DSTATE since feb152a9c,
    // the PRODUCED per-ring submitted map from 7f873bbdd, the
    // SLOT_COUNT_ONLY in-place downgrade switch from the v0.8.0
    // replace-inplace lane, and the three v0.8.2 nesting maps from the
    // same-provider nesting lane: SLOT_OBJECT (per-slot provider id,
    // 512x4 B base, loader-resized with STATS) and NEST (per-thread
    // state, fixed 4096x136 B values, ~544 KiB plus hash buckets) from
    // 10314c849, plus INTERNAL (per-CPU suppressed-firing counts,
    // 512x8 B per CPU base, loader-resized with STATS) from a19590867;
    // wide builds carry 2112-slot SLOT_OBJECT/INTERNAL), and the two maps
    // for a child in its parent's memory that got no mark (UNMARKED_SHARER
    // and its number, SHARER_NOTES), plus the two
    // birth-marker maps when this build carries the birth marker
    // (shipped by default since the WU-2b journal+marker activation):
    // JOURNAL_MARKER_CTL and the PID-scope birth witness PID_START_TICK;
    // 13 base programs, four continuity hooks and one loaded task
    // iterator (the selected programs stay unloaded outside a selected
    // session); seven base links plus four hook links. Query links are
    // temporary and absent from this retained census.
    let detailed_census = (49 + 2 * usize::from(cfg!(p11scope_birth_marker)), 18, 11);
    let first_census = (
        first_ids.maps.len(),
        first_ids.programs.len(),
        first_ids.links.len(),
    );
    ensure!(
        first_census == detailed_census,
        "first Detailed census (maps, programs, links) = {first_census:?}, expected {detailed_census:?}"
    );
    let first_witness = task4_session_witness(&first, &first_ids, 1, original.child.id())?;
    task4_record_registration(
        &first,
        &first_ids,
        &fixture.plan.slots,
        &fixture.pins,
        first_witness,
        &mut evidence,
        "first_attached",
    )?;
    task4_ids_phase("first_attached", &first_ids);
    task4_session_ids("first_attached", first_witness, &first_ids);
    evidence.fd_sample("post_first_attach")?;

    let mut second = crate::attach::Session::start(
        &fixture.plan,
        &Scope::Pid(copy.child.id()),
        &fixture.pins,
        crate::attach::CapturePolicy::Allowlisted,
        None,
        None,
        None,
        crate::attach::BackendSelection::Singles,
    )?;
    ensure!(second.attach_failures().is_empty() && second.attached_probes() == 4);
    let second_ids = OwnedIds::detailed(&second)?;
    // Same canonical inventory as the first session (see above).
    let second_census = (
        second_ids.maps.len(),
        second_ids.programs.len(),
        second_ids.links.len(),
    );
    ensure!(
        second_census == detailed_census,
        "second Detailed census (maps, programs, links) = {second_census:?}, expected {detailed_census:?}"
    );
    let second_witness = task4_session_witness(&second, &second_ids, 2, copy.child.id())?;
    ensure!(
        first_witness.stats_map_id != second_witness.stats_map_id
            && first_ids.maps.is_disjoint(&second_ids.maps)
            && first_ids.programs.is_disjoint(&second_ids.programs)
            && first_ids.links.is_disjoint(&second_ids.links)
    );
    task4_record_registration(
        &second,
        &second_ids,
        &fixture.plan.slots,
        &fixture.pins,
        second_witness,
        &mut evidence,
        "second_attached",
    )?;
    let ids = first_ids.union(&second_ids);
    // Twice the canonical per-session inventory: the two sessions are
    // proven disjoint above, so the union is the exact sum 2*detailed_census.
    ensure!(
        (ids.maps.len(), ids.programs.len(), ids.links.len())
            == (
                2 * detailed_census.0,
                2 * detailed_census.1,
                2 * detailed_census.2
            )
    );
    task4_ids_phase("second_attached", &ids);
    task4_session_ids("second_attached", second_witness, &second_ids);
    task4_ids_receipt(&ids);
    evidence.fd_sample("post_second_attach")?;

    for session in [&first, &second] {
        let map_max = |name| -> Result<u32> {
            let map = session
                .ebpf
                .map_for_test(name)
                .with_context(|| format!("{name} map"))?;
            Ok(crate::attach::read_map_metadata(name, detailed_map_data(map)?)?.max_entries)
        };
        ensure!(
            map_max("STATS")? == p11scope_ebpf_common::MAX_SLOTS
                && map_max("RV_COUNTS")? == p11scope_ebpf_common::RV_ENTRIES
                && map_max("START")? == 16_384
                && map_max("EVENTS")? >= 4_096
        );
    }
    let events_capacity = crate::attach::read_map_metadata(
        "EVENTS",
        detailed_map_data(first.ebpf.map_for_test("EVENTS").context("EVENTS")?)?,
    )?
    .max_entries;
    eprintln!(
        "TASK4_LOADED_OBJECT kind=detailed.elf sha256={}",
        task4_hash(crate::EBPF_OBJECT)
    );
    eprintln!("TASK4_LOADED_MAPS STATS=512 RV_COUNTS=4096 START=16384 EVENTS={events_capacity}");
    let mut first_events = Vec::new();
    let mut second_events = Vec::new();
    drain_task4_detailed(&mut first, &mut first_events)?;
    drain_task4_detailed(&mut second, &mut second_events)?;
    ensure!(first_events.is_empty() && second_events.is_empty());
    let before_first = task4_identity_session_snapshot(&mut first, first_witness, "original", 0)?;
    let before_second = task4_identity_session_snapshot(&mut second, second_witness, "copy", 0)?;
    task4_identity_assert_snapshot(&before_first, None)?;
    task4_identity_assert_snapshot(&before_second, None)?;

    evidence.identity_caller(&mut original, "pre_go", 0, fixture.plan.slots[0].object.0)?;
    evidence.identity_caller(&mut copy, "pre_go", 1, fixture.plan.slots[1].object.0)?;
    identity.check_views(1, &[&original, &copy])?;
    original.go()?;
    evidence.identity_caller(&mut original, "after_go", 0, fixture.plan.slots[0].object.0)?;
    copy.go()?;
    evidence.identity_caller(&mut copy, "after_go", 1, fixture.plan.slots[1].object.0)?;

    original.hold_exact_return_in_body(0, 0)?;
    evidence.identity_caller(&mut original, "after_go", 0, fixture.plan.slots[0].object.0)?;
    let (first_image, first_ts) = task4_identity_held_start(&first, 0, original.child.id())?;
    drain_task4_detailed(&mut first, &mut first_events)?;
    drain_task4_detailed(&mut second, &mut second_events)?;
    ensure!(first_events.is_empty() && second_events.is_empty());
    let foreign_at_first_hold =
        task4_identity_session_snapshot(&mut second, second_witness, "copy", 0)?;
    task4_identity_assert_snapshot(&foreign_at_first_hold, None)?;
    evidence.raw_row(serde_json::json!({
        "kind":"image_witness","phase":"held_first_call","position":0,
        "slot":0,"pid_tgid":u64::from(original.child.id()) << 32 | u64::from(original.child.id()),
        "ts_ns":first_ts,
        "image":{"task_cookie":first_image.task_cookie,"exec_id":first_image.exec_id},
        "session_generation":first_witness.session_generation,
        "stats_map_id":first_witness.stats_map_id,"scope_pid":first_witness.scope_pid,
        "view_role":"original",
        "foreign_at_hold":task4_identity_foreign_at_hold(&foreign_at_first_hold)
    }))?;
    original.resume_exact_return(0, 0)?;
    evidence.identity_caller(&mut original, "after_go", 0, fixture.plan.slots[0].object.0)?;
    original.call_alias_exact(5)?;
    evidence.identity_caller(&mut original, "after_go", 0, fixture.plan.slots[0].object.0)?;
    drain_task4_detailed(&mut first, &mut first_events)?;
    drain_task4_detailed(&mut second, &mut second_events)?;
    ensure!(first_events.len() == 2 && second_events.is_empty());
    let after_original_first =
        task4_identity_session_snapshot(&mut first, first_witness, "original", first_events.len())?;
    let after_original_second =
        task4_identity_session_snapshot(&mut second, second_witness, "copy", second_events.len())?;
    task4_identity_assert_snapshot(&after_original_first, Some(0))?;
    task4_identity_assert_snapshot(&after_original_second, None)?;
    evidence.raw_row(serde_json::json!({
        "kind":"cross_session_snapshot","phase":"after_original",
        "sessions":[after_original_first,after_original_second]
    }))?;

    copy.hold_exact_return_in_body(0, 0)?;
    evidence.identity_caller(&mut copy, "after_go", 1, fixture.plan.slots[1].object.0)?;
    let (second_image, second_ts) = task4_identity_held_start(&second, 1, copy.child.id())?;
    drain_task4_detailed(&mut first, &mut first_events)?;
    drain_task4_detailed(&mut second, &mut second_events)?;
    ensure!(first_events.len() == 2 && second_events.is_empty());
    let foreign_at_second_hold =
        task4_identity_session_snapshot(&mut first, first_witness, "original", first_events.len())?;
    ensure!(foreign_at_second_hold == after_original_first);
    evidence.raw_row(serde_json::json!({
        "kind":"image_witness","phase":"held_first_call","position":1,
        "slot":1,"pid_tgid":u64::from(copy.child.id()) << 32 | u64::from(copy.child.id()),
        "ts_ns":second_ts,
        "image":{"task_cookie":second_image.task_cookie,"exec_id":second_image.exec_id},
        "session_generation":second_witness.session_generation,
        "stats_map_id":second_witness.stats_map_id,"scope_pid":second_witness.scope_pid,
        "view_role":"copy",
        "foreign_at_hold":task4_identity_foreign_at_hold(&foreign_at_second_hold)
    }))?;
    copy.resume_exact_return(0, 0)?;
    evidence.identity_caller(&mut copy, "after_go", 1, fixture.plan.slots[1].object.0)?;
    copy.call_exact(0, 5)?;
    evidence.identity_caller(&mut copy, "after_go", 1, fixture.plan.slots[1].object.0)?;
    drain_task4_detailed(&mut first, &mut first_events)?;
    drain_task4_detailed(&mut second, &mut second_events)?;
    ensure!(first_events.len() == 2 && second_events.len() == 2);
    let after_copy_first =
        task4_identity_session_snapshot(&mut first, first_witness, "original", first_events.len())?;
    let after_copy_second =
        task4_identity_session_snapshot(&mut second, second_witness, "copy", second_events.len())?;
    ensure!(after_copy_first == after_original_first);
    task4_identity_assert_snapshot(&after_copy_second, Some(1))?;
    evidence.raw_row(serde_json::json!({
        "kind":"cross_session_snapshot","phase":"after_copy",
        "sessions":[after_copy_first,after_copy_second]
    }))?;
    eprintln!(
        "TASK4_LEDGER phase=after_go physical_ids=2 completed_calls=4 rv0=2 rv5=2 first=0 tail=1"
    );

    for (witness, role, snapshot) in [
        (first_witness, "original", &after_copy_first),
        (second_witness, "copy", &after_copy_second),
    ] {
        for stats in snapshot["stats"]
            .as_array()
            .context("identity slot stats")?
        {
            evidence.raw_row(serde_json::json!({
                "kind":"stats","phase":"after_go","slot":stats["slot"],
                "entered":stats["entered"],"returned":stats["returned"],
                "errors":stats["errors"],"in_flight":stats["in_flight"],
                "session_generation":witness.session_generation,
                "stats_map_id":witness.stats_map_id,"scope_pid":witness.scope_pid,
                "view_role":role
            }))?;
        }
    }
    for (witness, role, snapshot) in [
        (first_witness, "original", &after_copy_first),
        (second_witness, "copy", &after_copy_second),
    ] {
        for rv in snapshot["rv"].as_array().context("identity RV rows")? {
            evidence.raw_row(serde_json::json!({
                "kind":"rv","phase":"after_go","slot":rv["slot"],
                "rv":rv["rv"],"count":rv["count"],
                "session_generation":witness.session_generation,
                "stats_map_id":witness.stats_map_id,"scope_pid":witness.scope_pid,
                "view_role":role
            }))?;
        }
    }
    let mut tracer = crate::trace::Tracer::new(&fixture.plan);
    let mut state = crate::semantics::State::with_policy(
        &fixture.plan,
        crate::attach::CapturePolicy::Allowlisted,
    );
    for (slot, events, image, ts, pid, witness, role) in [
        (
            0,
            &first_events,
            first_image,
            first_ts,
            original.child.id(),
            first_witness,
            "original",
        ),
        (
            1,
            &second_events,
            second_image,
            second_ts,
            copy.child.id(),
            second_witness,
            "copy",
        ),
    ] {
        for (position, event) in events.iter().enumerate() {
            ensure!(event.slot == slot && event.rv == if position == 0 { 0 } else { 5 });
            verify_task4_event_identity(event, pid, Some(image))?;
            if position == 0 {
                ensure!(event.ts_ns.checked_sub(event.duration_ns) == Some(ts));
            }
            evidence.identity_event(event, fixture, witness, role)?;
            tracer.count_raw_call(event);
            let rendered = tracer.on_event(event, &mut state);
            ensure!(rendered.contains("C_Finalize") && rendered.contains("C_Initialize"));
            evidence.render(&rendered)?;
        }
    }
    ensure!(
        tracer.raw_calls() == 4
            && state.pending_at_end() == 0
            && state.semantic_evidence() == crate::semantics::SemanticEvidence::default()
    );
    eprintln!(
        "TASK4_TRACE phase=after_go calls=4 rendered=4 distinct_slot_rv=4 ordered_ledger=true ring_malformed=0 rendered_sha256={}",
        task4_hash(&evidence.rendered.contents()?)
    );
    identity.check_views(2, &[&original, &copy])?;
    task4_identity_seal_receipt(&identity)?;
    original.finish()?;
    evidence.identity_caller(&mut original, "terminal", 0, fixture.plan.slots[0].object.0)?;
    copy.finish()?;
    evidence.identity_caller(&mut copy, "terminal", 1, fixture.plan.slots[1].object.0)?;
    evidence.fd_sample("pre_detach")?;
    let detached_first = first.detach_producers();
    let detached_second = second.detach_producers();
    drain_task4_detailed(&mut first, &mut first_events)?;
    drain_task4_detailed(&mut second, &mut second_events)?;
    ensure!(first_events.len() == 2 && second_events.len() == 2);
    let terminal_first = task4_identity_terminal_session(&mut first, first_witness, "original", 2)?;
    let terminal_second = task4_identity_terminal_session(&mut second, second_witness, "copy", 2)?;
    ensure!(
        terminal_first["kernel"] == terminal_second["kernel"]
            && terminal_first["discovery"] == terminal_second["discovery"]
    );
    evidence.raw_row(serde_json::json!({
        "kind":"terminal","phase":"terminal","ring_loss":0,
        "raw_calls":4,"rendered":4,"pending":state.pending_at_end(),
        "orphan_ops":state.orphan_ops(),"unmatched_closes":state.unmatched_closes(),
        "kernel":terminal_first["kernel"],"discovery":terminal_first["discovery"],
        "sessions":[terminal_first,terminal_second]
    }))?;
    eprintln!(
        "TASK4_RAW_SUMMARY phase=terminal stats_entered=4 stats_returned=4 rv_keys=4 raw_calls=4 rendered=4 ordered_ledger=true"
    );
    drop(first);
    drop(second);
    ids.released_with_budget(Duration::from_secs(60))?;
    detached_first?;
    detached_second?;
    eprintln!("TASK4_LOSS ring=0 discovery=0 owner=0 output_rendered=4");
    evidence.finish()?;
    eprintln!("TASK4_CLEANUP owned_ids_released=true terminal_unsettled=true");
    Ok(())
}

/// Waits until `/proc/<pid>/task/<tid>` is gone. `pthread_join` returns at the
/// kernel's clear-child-TID futex wake, which precedes `release_task()` unhashing
/// the TID from /proc, so a single sample right after a join can still see it.
fn await_task_released(pid: u32, tid: u32, limit: Duration) -> Result<()> {
    let task = PathBuf::from(format!("/proc/{pid}/task/{tid}"));
    let deadline = Instant::now() + limit;
    while task.try_exists()? {
        ensure!(
            Instant::now() < deadline,
            "abandoned worker TID still exists"
        );
        std::thread::sleep(Duration::from_millis(10));
    }
    Ok(())
}

#[test]
fn awaited_task_release_follows_join_and_refuses_a_live_thread() -> Result<()> {
    // Regression for the post-join /proc window: a single immediate absence
    // check fails a few percent of joins, so 200 joins catch a revert.
    let pid = std::process::id();
    for _ in 0..200 {
        let (sender, receiver) = std::sync::mpsc::channel();
        let worker = std::thread::spawn(move || {
            // SAFETY: gettid has no arguments and cannot fail.
            let _ = sender.send(unsafe { libc::syscall(libc::SYS_gettid) } as u32);
        });
        let tid = receiver.recv()?;
        worker.join().expect("worker thread");
        await_task_released(pid, tid, Duration::from_secs(5))?;
        ensure!(!PathBuf::from(format!("/proc/{pid}/task/{tid}")).try_exists()?);
    }
    // A live thread is never reported as released, only as timing out.
    let (sender, receiver) = std::sync::mpsc::channel();
    let (release, hold) = std::sync::mpsc::channel::<()>();
    let worker = std::thread::spawn(move || {
        // SAFETY: gettid has no arguments and cannot fail.
        let _ = sender.send(unsafe { libc::syscall(libc::SYS_gettid) } as u32);
        let _ = hold.recv();
    });
    let tid = receiver.recv()?;
    let refused = await_task_released(pid, tid, Duration::from_millis(50));
    release.send(())?;
    worker.join().expect("held worker thread");
    let error = refused.expect_err("a live thread must not be reported as released");
    ensure!(error.to_string().contains("still exists"), "{error:#}");
    Ok(())
}

#[test]
fn task4_high_slot_fixture_worker_exit_and_nonleader_exec_have_separate_barriers() -> Result<()> {
    let fixture = OwnedFixture::build_n(false, 2_049)?;
    verify_task4_physical_slots(&fixture.plan.slots, 2_049)?;
    let mut caller = fixture.spawn_gated()?;
    caller.go()?;
    let tid = caller.start_held_worker("ABANDON", 2_048)?;
    caller.release_held_worker_exit(2_048, tid)?;
    caller.call_exact(2_048, 0)?;
    let tid = caller.start_held_worker("NONLEADER_EXEC", 2_048)?;
    caller.release_held_worker_exec()?;
    ensure!(tid != caller.child.id());
    caller.go()?;
    caller.call_exact(2_048, 5)?;
    caller.finish()
}

#[cfg(feature = "wide-detailed-2112")]
struct Task4HighslotExpected {
    phase: &'static str,
    entered: u64,
    returned: u64,
    starts: usize,
    outstanding: u64,
    abandoned: u64,
    rv: Option<u64>,
}

#[cfg(feature = "wide-detailed-2112")]
fn assert_task4_highslot_maps(
    session: &crate::attach::Session,
    expected: Task4HighslotExpected,
    evidence: &mut Task4Evidence,
) -> Result<Option<CallStart>> {
    let Task4HighslotExpected {
        phase,
        entered,
        returned,
        starts,
        outstanding,
        abandoned,
        rv,
    } = expected;
    let start_map: HashMap<_, StartKey, CallStart> =
        HashMap::try_from(session.ebpf.map_for_test("START").context("START")?)?;
    let rows = start_map
        .iter()
        .collect::<std::result::Result<Vec<_>, _>>()?;
    ensure!(rows.len() == starts, "{phase}: wrong START cardinality");
    let observed_starts = rows.len();
    let held_start = rows.first().map(|(key, value)| {
        serde_json::json!({
            "slot":key.slot,"pid_tgid":key.pid_tgid,"ts_ns":value.ts_ns,
            "image":{"task_cookie":value.image.task_cookie,"exec_id":value.image.exec_id}
        })
    });
    let old_start = rows
        .first()
        .map(|(key, value)| {
            ensure!(
                key.slot == 2_048 && key._pad == 0 && value.image.task_cookie != 0,
                "{phase}: START is not the physical high slot"
            );
            Ok(*value)
        })
        .transpose()?;
    let stats: PerCpuArray<_, SlotStats> =
        PerCpuArray::try_from(session.ebpf.map_for_test("STATS").context("STATS")?)?;
    for id in 0..2_049 {
        let mut actual = SlotStats::ZERO;
        for cpu in stats.get(&id, 0)?.iter() {
            actual.entered += cpu.entered;
            actual.returned += cpu.returned;
            actual.errors += cpu.errors;
        }
        let expected = if id == 2_048 {
            (entered, returned, u64::from(rv == Some(5)))
        } else {
            (0, 0, 0)
        };
        ensure!(
            (actual.entered, actual.returned, actual.errors) == expected,
            "{phase}: high-slot STATS[{id}] entered={} returned={} errors={} expected={expected:?}",
            actual.entered,
            actual.returned,
            actual.errors
        );
        evidence.raw_row(serde_json::json!({
            "kind":"stats","phase":phase,"slot":id,
            "entered":actual.entered,"returned":actual.returned,"errors":actual.errors,
            "unreturned":actual.entered.saturating_sub(actual.returned),
            "in_flight":if id == 2_048 {observed_starts} else {0}
        }))?;
    }
    let owner: Array<_, ThreadOwnerControl> =
        Array::try_from(session.ebpf.map_for_test("OWNER_CTL").context("OWNER_CTL")?)?;
    let actual_owner = crate::attach::owner_control_fields(owner.get(&0, 0)?);
    ensure!(
        actual_owner == [THREAD_OWNER_LIMIT, outstanding, 0, 0, 0, abandoned, 0],
        "{phase}: high-slot owner debt or poison {actual_owner:?}"
    );
    let rv_map: PerCpuHashMap<_, RvKey, u64> =
        PerCpuHashMap::try_from(session.ebpf.map_for_test("RV_COUNTS").context("RV_COUNTS")?)?;
    let rows = rv_map.iter().collect::<std::result::Result<Vec<_>, _>>()?;
    ensure!(
        rows.len() == usize::from(rv.is_some()),
        "{phase}: wrong high-slot RV cardinality"
    );
    if let Some(expected) = rv {
        let (key, values) = &rows[0];
        ensure!(
            key.slot == 2_048
                && key.rv == expected
                && key._pad == 0
                && values.iter().sum::<u64>() == 1,
            "{phase}: wrong high-slot RV row"
        );
        evidence.raw_row(serde_json::json!({
            "kind":"rv","phase":phase,"slot":key.slot,"rv":key.rv,
            "count":values.iter().sum::<u64>()
        }))?;
    }
    evidence.raw_row(serde_json::json!({
        "kind":"state","phase":phase,"starts":observed_starts,
        "owner_outstanding":actual_owner[1],"abandoned":actual_owner[5],
        "rv_rows":usize::from(rv.is_some()),"held_start":held_start
    }))?;
    let evidence = crate::metrics::kernel_evidence(session)?;
    ensure!(
        evidence == crate::metrics::KernelEvidence::default(),
        "{phase}: high-slot kernel evidence {evidence:?}"
    );
    eprintln!(
        "TASK4_RAW_MAPS phase={phase} slot=2048 entered={entered} returned={returned} starts={starts} owner_outstanding={outstanding} abandoned={abandoned} rv={rv:?}"
    );
    Ok(old_start)
}

#[cfg(feature = "wide-detailed-2112")]
fn assert_task4_highslot_lifecycle(
    session: &mut crate::attach::Session,
    exec: bool,
    pid: u32,
) -> Result<()> {
    let mut kinds = Vec::new();
    while let Some(item) = session.discovery_dequeue()? {
        let crate::events::DiscoveryItem::Record(record) = item else {
            bail!("malformed high-slot lifecycle discovery record");
        };
        ensure!(kinds.len() < 2, "extra high-slot lifecycle discovery");
        ensure!(
            record.pid_tgid == (u64::from(pid) << 32 | u64::from(pid)),
            "foreign high-slot lifecycle record"
        );
        kinds.push(record.kind);
    }
    let expected = if exec {
        vec![DISCOVERY_KIND_LEADER_EXIT, DISCOVERY_KIND_EXEC]
    } else {
        Vec::new()
    };
    ensure!(
        kinds == expected,
        "high-slot lifecycle order differs: {kinds:?}"
    );
    eprintln!("TASK4_LIFECYCLE exec={exec} kinds={kinds:?} pid={pid}");
    Ok(())
}
