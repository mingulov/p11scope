
#[cfg(feature = "wide-detailed-2112")]
fn wide_highslot_gate(exec: bool) -> Result<()> {
    let origin = Instant::now();
    eprintln!(
        "TASK4_PROFILE name=wide-detailed-2112 detailed_slots=2112 rv_keys=8192 inventory_budget=2049"
    );
    let fixture = OwnedFixture::build_n(false, 2_049)?;
    verify_task4_physical_slots(&fixture.plan.slots, 2_049)?;
    task4_fixture_receipt(&fixture)?;
    let case = if exec {
        "highslot-exec"
    } else {
        "highslot-exit"
    };
    let mut evidence =
        Task4Evidence::new(case, "wide-detailed-2112", &fixture, crate::EBPF_OBJECT)?;
    evidence.fd_sample("baseline")?;
    let plan =
        AttachPlan::from_slots_with_policy(fixture.plan.slots.clone(), AdmissionPolicy::detailed())
            .map_err(anyhow::Error::msg)?;
    let mut caller = fixture.spawn_gated()?;
    let attach_start = Instant::now();
    let mut session = crate::attach::Session::start(
        &plan,
        &Scope::Pid(caller.child.id()),
        &fixture.pins,
        crate::attach::CapturePolicy::Allowlisted,
        None,
        None,
        None,
        crate::attach::BackendSelection::Singles,
    )?;
    let attach_ms = attach_start.elapsed().as_millis();
    ensure!(
        session.attach_failures().is_empty() && session.attached_probes() == 4_098,
        "high-slot test did not retain all 2049 physical probe pairs"
    );
    ensure!(
        session.lifecycle_tracking_unavailable().is_none()
            && session.process_creation_tracking_unavailable().is_none()
    );
    let stats_meta = crate::attach::read_map_metadata(
        "STATS",
        detailed_map_data(session.ebpf.map("STATS").context("STATS")?)?,
    )?;
    let rv_meta = crate::attach::read_map_metadata(
        "RV_COUNTS",
        detailed_map_data(session.ebpf.map("RV_COUNTS").context("RV_COUNTS")?)?,
    )?;
    let start_meta = crate::attach::read_map_metadata(
        "START",
        detailed_map_data(session.ebpf.map("START").context("START")?)?,
    )?;
    let events_meta = crate::attach::read_map_metadata(
        "EVENTS",
        detailed_map_data(session.ebpf.map("EVENTS").context("EVENTS")?)?,
    )?;
    ensure!(
        (
            stats_meta.max_entries,
            rv_meta.max_entries,
            start_meta.max_entries
        ) == (2_112, 8_192, 16_384),
        "high-slot loaded wrong Detailed map bounds"
    );
    eprintln!(
        "TASK4_LOADED_OBJECT kind=detailed.elf sha256={}",
        task4_hash(crate::EBPF_OBJECT)
    );
    eprintln!(
        "TASK4_LOADED_MAPS STATS=2112 RV_COUNTS=8192 START=16384 EVENTS={}",
        events_meta.max_entries
    );
    let registry_start = Instant::now();
    let mut ids = OwnedIds::detailed(&session)?;
    let initial_links = ids.links.len();
    let registry_ms = registry_start.elapsed().as_millis();
    ensure!(
        ids.links.len() >= 4_098,
        "high-slot retained fewer links than paired probes"
    );
    task4_ids_phase("initial", &ids);
    evidence.fd_sample("post_attach")?;
    eprintln!("TASK4_PHASE attach_ms={attach_ms} registry_ms={registry_ms} probes=4098");
    assert_task4_highslot_maps(
        &session,
        Task4HighslotExpected {
            phase: "before_go",
            entered: 0,
            returned: 0,
            starts: 0,
            outstanding: 0,
            abandoned: 0,
            rv: None,
        },
        &mut evidence,
    )?;
    evidence.caller(&mut caller, "pre_go")?;
    caller.go()?;
    evidence.caller(&mut caller, "after_go")?;
    let command = if exec { "NONLEADER_EXEC" } else { "ABANDON" };
    let worker = caller.start_held_worker(command, 2_048)?;
    evidence.caller(&mut caller, "old_held")?;
    let old_start = assert_task4_highslot_maps(
        &session,
        Task4HighslotExpected {
            phase: "old_held",
            entered: 1,
            returned: 0,
            starts: 1,
            outstanding: 1,
            abandoned: 0,
            rv: None,
        },
        &mut evidence,
    )?
    .context("high-slot old START missing")?;
    let start_map: HashMap<_, StartKey, CallStart> =
        HashMap::try_from(session.ebpf.map("START").context("held START")?)?;
    let (old_key, _) = start_map.iter().next().context("held worker START key")??;
    ensure!(
        old_key.pid_tgid == (u64::from(caller.child.id()) << 32 | u64::from(worker)),
        "high-slot START was not owned by the actual worker TID"
    );
    let mut events = Vec::new();
    drain_task4_detailed(&mut session, &mut events)?;
    ensure!(
        events.is_empty(),
        "held high-slot entry emitted a completed CALL"
    );
    if exec {
        caller.release_held_worker_exec()?;
        fixture.assert_caller_identity(&caller)?;
    } else {
        caller.release_held_worker_exit(2_048, worker)?;
    }
    evidence.caller(&mut caller, "old_cleaned_before_rebind")?;
    // This checkpoint precedes any explicit target detach, rebind, or
    // successor call. A lingering START or owner reservation is a failure.
    assert_task4_highslot_maps(
        &session,
        Task4HighslotExpected {
            phase: "old_cleaned_before_rebind",
            entered: 1,
            returned: 0,
            starts: 0,
            outstanding: 0,
            abandoned: 1,
            rv: None,
        },
        &mut evidence,
    )?;
    assert_task4_highslot_lifecycle(&mut session, exec, caller.child.id())?;
    if exec {
        let detached = session.detach_slots(&[plan.slots[2_048].clone()])?;
        ensure!(detached == crate::attach::DetachOutcome::default());
        let removed = OwnedIds::detailed(&session)?;
        ensure!(
            removed.links.len() + 2 == ids.links.len(),
            "old high-slot pair was not removed"
        );
        ensure!(
            removed.links.is_subset(&ids.links),
            "unowned links appeared during high-slot detach"
        );
        let old_pair: BTreeSet<_> = ids.links.difference(&removed.links).copied().collect();
        ensure!(
            old_pair.len() == 2,
            "old high-slot pair lacks two unique IDs"
        );
        let attachment = session.attach_targets(
            &[plan.slots[2_048].clone()],
            &fixture.pins,
            &std::collections::BTreeSet::new(),
        );
        let rebound = OwnedIds::detailed(&session)?;
        task4_ids_phase("post_rebind_attempt", &rebound);
        ids.links.extend(rebound.links.iter().copied());
        let (failures, completed) = attachment?;
        ensure!(
            failures.is_empty() && completed.len() == 1 && completed[0].0 == 2_048,
            "high-slot explicit same-Session rebind failed"
        );
        ensure!(
            rebound.links.len() == initial_links
                && removed.links.is_subset(&rebound.links)
                && rebound.links.is_disjoint(&old_pair)
                && rebound.maps == ids.maps
                && rebound.programs == ids.programs,
            "rebound object/link cardinality or old-ID retirement changed"
        );
        ensure!(
            ids.links.len() == initial_links + 2,
            "final owned-ID union omitted or reused a high-slot link ID"
        );
        evidence.fd_sample("post_rebind")?;
        caller.go()?;
        caller.call_exact(2_048, 5)?;
    } else {
        caller.call_exact(2_048, 0)?;
    }
    let rv = if exec { 5 } else { 0 };
    evidence.caller(&mut caller, "successor_completed")?;
    assert_task4_highslot_maps(
        &session,
        Task4HighslotExpected {
            phase: "successor_completed",
            entered: 2,
            returned: 1,
            starts: 0,
            outstanding: 0,
            abandoned: 1,
            rv: Some(rv),
        },
        &mut evidence,
    )?;
    drain_task4_detailed(&mut session, &mut events)?;
    ensure!(
        events.len() == 1
            && events[0].event_type == event_type::CALL
            && events[0].slot == 2_048
            && events[0].rv == rv
            && events[0].pid_tgid
                == (u64::from(caller.child.id()) << 32 | u64::from(caller.child.id())),
        "high-slot successor CALL differs from owned ledger"
    );
    ensure!(events[0].image.task_cookie != 0);
    if exec {
        ensure!(
            events[0].image != old_start.image
                && events[0].image.exec_id == old_start.image.exec_id + 1,
            "nonleader exec successor did not advance image generation"
        );
    } else {
        ensure!(
            events[0].image == old_start.image,
            "worker-exit successor changed image generation"
        );
    }
    let mut tracer = crate::trace::Tracer::new(&plan);
    let mut state =
        crate::semantics::State::with_policy(&plan, crate::attach::CapturePolicy::Allowlisted);
    tracer.count_raw_call(&events[0]);
    let rendered = tracer.on_event(&events[0], &mut state);
    evidence.event(&events[0], &fixture, "successor_completed")?;
    evidence.render(&rendered)?;
    ensure!(
        tracer.raw_calls() == 1 && rendered.contains("owned_2048 ->"),
        "high-slot successor was not rendered by real Tracer"
    );
    ensure!(
        state.semantic_evidence() == crate::semantics::SemanticEvidence::default()
            && state.pending_at_end() == 0
            && state.orphan_ops() == 0
            && state.unmatched_closes() == 0,
        "high-slot count-only reducer retained debt or semantic loss"
    );
    eprintln!(
        "TASK4_REDUCER raw_calls=1 rendered=1 pending=0 semantic_evidence=zero orphan_ops=0 unmatched_closes=0"
    );
    eprintln!("TASK4_WORKER selected_id=2048 tid={worker} nonleader=true");
    eprintln!(
        "TASK4_LEDGER phase=after_go physical_ids=2049 selected_id=2048 entered=2 completed_calls=1 abandoned=1 rv={rv}"
    );
    let rendered_digest = task4_hash(&evidence.rendered.contents()?);
    eprintln!(
        "TASK4_TRACE phase=after_go calls=1 rendered=1 selected_id=2048 rv={rv} old_image={:?} new_image={:?} rendered_sha256={rendered_digest}",
        old_start.image, events[0].image
    );
    task4_ids_receipt(&ids);
    evidence.fd_sample("pre_detach")?;
    let stop_start = Instant::now();
    let detach = session.detach_producers();
    let stop_ms = stop_start.elapsed().as_millis();
    let clean_detach = session.detach_failures().is_empty();
    drain_task4_detailed(&mut session, &mut events)?;
    ensure!(
        events.len() == 1,
        "terminal high-slot ring has an unowned CALL"
    );
    assert_task4_highslot_maps(
        &session,
        Task4HighslotExpected {
            phase: "terminal",
            entered: 2,
            returned: 1,
            starts: 0,
            outstanding: 0,
            abandoned: 1,
            rv: Some(rv),
        },
        &mut evidence,
    )?;
    let terminal_counters = session.counter_snapshot()?;
    ensure!(
        terminal_counters == crate::attach::CounterSnapshot::default(),
        "terminal high-slot discovery loss"
    );
    let terminal_kernel = crate::metrics::kernel_evidence(&session)?;
    ensure!(
        terminal_kernel == crate::metrics::KernelEvidence::default(),
        "terminal high-slot kernel loss changed"
    );
    evidence.raw_row(serde_json::json!({
        "kind":"terminal","phase":"terminal","ring_loss":terminal_kernel.ring_loss,
        "raw_calls":tracer.raw_calls(),"rendered":1,
        "pending":state.pending_at_end(),"orphan_ops":state.orphan_ops(),
        "unmatched_closes":state.unmatched_closes(),
        "kernel":{
            "ring_loss":terminal_kernel.ring_loss,
            "start_insert_failures":terminal_kernel.start_insert_failures,
            "unmatched_returns":terminal_kernel.unmatched_returns,
            "rv_update_failures":terminal_kernel.rv_update_failures,
            "cgroup_scope_failures":terminal_kernel.cgroup_scope_failures,
            "semantic_capture_failures":terminal_kernel.semantic_capture_failures,
            "template_tail_failures":terminal_kernel.template_tail_failures,
            "unregistered_mechanisms":terminal_kernel.unregistered_mechanisms,
            "abi_refusals":terminal_kernel.abi_refusals
        },
        "discovery":{
            "ring_loss":terminal_counters.ring_loss,
            "export_state_failures":terminal_counters.export_state_failures,
            "export_bounded_read_failures":terminal_counters.export_bounded_read_failures,
            "loader_hits":terminal_counters.loader_hits,
            "loader_state_read_failures":terminal_counters.loader_state_read_failures,
            "abi_refusals":terminal_counters.abi_refusals
        }
    }))?;
    eprintln!(
        "TASK4_RAW_SUMMARY phase=terminal selected_id=2048 entered=2 returned=1 abandoned=1 raw_calls=1 rendered=1 old_start_absent=true owner_debt=0 rv={rv}"
    );
    drop(session);
    let release_start = Instant::now();
    ids.released_with_budget(Duration::from_secs(60))?;
    let release_ms = release_start.elapsed().as_millis();
    caller.finish()?;
    evidence.caller(&mut caller, "terminal")?;
    detach?;
    ensure!(clean_detach, "high-slot detach retained errors");
    eprintln!("TASK4_LOSS ring=0 discovery=0 owner=0");
    evidence.finish()?;
    eprintln!(
        "TASK4_TIMING links={} attach_ms={attach_ms} stop_ms={stop_ms} registry_ms={registry_ms} release_ms={release_ms} elapsed_ms={}",
        ids.links.len(),
        origin.elapsed().as_millis()
    );
    eprintln!("TASK4_CLEANUP owned_ids_released=true terminal_unsettled=true");
    Ok(())
}

#[cfg(feature = "wide-detailed-2112")]
#[test]
#[ignore = "root-owned BPF lane; 2049 physical endpoints and slot 2048 worker-exit START cleanup"]
fn privileged_task4_highslot_2048_worker_exit() -> Result<()> {
    wide_highslot_gate(false)
}

#[cfg(feature = "wide-detailed-2112")]
#[test]
#[ignore = "root-owned BPF lane; 2049 physical endpoints and slot 2048 nonleader-exec START cleanup"]
fn privileged_task4_highslot_2048_nonleader_exec() -> Result<()> {
    wide_highslot_gate(true)
}

#[derive(Clone)]
struct OwnedLinkDescriptor {
    fd: u32,
    program: u32,
    id: u32,
}

#[derive(Clone, Copy)]
pub(super) struct Task4LinkInfo {
    pub(super) raw: bpf_link_info,
    pub(super) returned_len: u32,
}

#[derive(Clone, Copy, Debug)]
pub(super) enum Task4PerfDetail {
    BaseOnly515,
    Partial {
        type_: u32,
        offset: u32,
    },
    Full {
        type_: u32,
        offset: u32,
        cookie: u64,
    },
}

pub(super) fn task4_classify_perf_info(
    raw: &bpf_link_info,
    returned_len: u32,
    expected_offset: u64,
    expected_cookie: u64,
) -> Result<Task4PerfDetail> {
    ensure!(raw.type_ == bpf_link_type::BPF_LINK_TYPE_PERF_EVENT as u32);
    ensure!(
        expected_offset <= u64::from(u32::MAX),
        "Inventory uprobe offset exceeds metadata width"
    );
    // SAFETY: type_ identifies the perf-event union member.
    let perf = unsafe { raw.__bindgen_anon_1.perf_event };
    let point = unsafe { perf.__bindgen_anon_1.uprobe };
    match returned_len {
        // Compiled directly against the upstream Linux v5.15 UAPI:
        // sizeof(bpf_link_info)=32, common fields at 0/4/8, union at 16.
        32 => {
            let other = unsafe { perf.__bindgen_anon_1.kprobe };
            ensure!(
                perf.type_ == 0
                    && perf._bitfield_1.get(0, 32) == 0
                    && other.func_name == 0
                    && other.name_len == 0
                    && other.offset == 0
                    && other.addr == 0
                    && other.missed == 0
                    && other.cookie == 0,
                "legacy Inventory perf detail is not entirely zero"
            );
            Ok(Task4PerfDetail::BaseOnly515)
        }
        48 | 64 => {
            ensure!(
                perf.type_ == bpf_perf_event_type::BPF_PERF_EVENT_UPROBE as u32,
                "ordinary return link installed"
            );
            ensure!(
                u64::from(point.offset) == expected_offset,
                "Inventory kernel uprobe offset differs from requested offset"
            );
            if returned_len == 48 {
                ensure!(
                    point.cookie == 0,
                    "partial Inventory perf detail carries unexpected cookie"
                );
                Ok(Task4PerfDetail::Partial {
                    type_: perf.type_,
                    offset: point.offset,
                })
            } else {
                ensure!(
                    point.cookie == expected_cookie,
                    "Inventory kernel uprobe cookie differs from requested cookie"
                );
                Ok(Task4PerfDetail::Full {
                    type_: perf.type_,
                    offset: point.offset,
                    cookie: point.cookie,
                })
            }
        }
        other => bail!("ambiguous Inventory perf link info length {other}"),
    }
}

fn read_link_descriptors() -> Result<Vec<OwnedLinkDescriptor>> {
    let mut descriptors = vec![];
    for file in std::fs::read_dir("/proc/self/fdinfo")? {
        let file = file?;
        let Ok(text) = std::fs::read_to_string(file.path()) else {
            continue;
        };
        let field = |key: &str| {
            text.lines().find_map(|line| {
                let (found, value) = line.split_once(':')?;
                (found == key)
                    .then(|| value.trim().parse::<u32>().ok())
                    .flatten()
            })
        };
        if let (Some(program), Some(id)) = (field("prog_id"), field("link_id")) {
            descriptors.push(OwnedLinkDescriptor {
                fd: file.file_name().to_string_lossy().parse()?,
                program,
                id,
            });
        }
    }
    Ok(descriptors)
}

fn raw_link_info_by_borrowed_fd(fd: u32) -> Result<Task4LinkInfo> {
    // Borrow only; never duplicate or reopen a link by kernel ID.
    // SAFETY: initialized output POD, read only after successful kernel call.
    let mut info: bpf_link_info = unsafe { std::mem::zeroed() };
    #[repr(C)]
    struct Attr {
        fd: u32,
        len: u32,
        info: u64,
    }
    let mut attr = Attr {
        fd,
        len: std::mem::size_of_val(&info) as u32,
        info: (&mut info as *mut bpf_link_info) as u64,
    };
    let result = unsafe {
        libc::syscall(
            libc::SYS_bpf,
            bpf_cmd::BPF_OBJ_GET_INFO_BY_FD as u32,
            &mut attr,
            std::mem::size_of::<Attr>(),
        )
    };
    if result != 0 {
        return Err(std::io::Error::last_os_error().into());
    }
    ensure!(
        (12..=std::mem::size_of::<bpf_link_info>() as u32).contains(&attr.len),
        "retained link info lacks common identity or exceeds requested buffer"
    );
    Ok(Task4LinkInfo {
        raw: info,
        returned_len: attr.len,
    })
}

fn owned_link_info_snapshot_with(
    programs: &BTreeSet<u32>,
    mut scan: impl FnMut() -> Result<Vec<OwnedLinkDescriptor>>,
    mut query: impl FnMut(u32) -> Result<Task4LinkInfo>,
) -> Result<BTreeMap<u32, Task4LinkInfo>> {
    let mut infos = BTreeMap::new();
    for descriptor in scan()? {
        if programs.contains(&descriptor.program) {
            let info = query(descriptor.fd).with_context(|| {
                format!(
                    "querying retained fd {} for link {}",
                    descriptor.fd, descriptor.id
                )
            })?;
            ensure!(
                info.raw.prog_id == descriptor.program && info.raw.id == descriptor.id,
                "retained descriptor changed ID/program pairing"
            );
            ensure!(
                infos.insert(info.raw.id, info).is_none(),
                "duplicate owned link descriptor"
            );
        }
    }
    Ok(infos)
}

pub(super) fn owned_link_info_snapshot(
    programs: &BTreeSet<u32>,
) -> Result<BTreeMap<u32, Task4LinkInfo>> {
    owned_link_info_snapshot_with(
        programs,
        read_link_descriptors,
        raw_link_info_by_borrowed_fd,
    )
}

#[test]
fn owned_link_inspection_enumerates_descriptors_once_above_512() -> Result<()> {
    let rows: Vec<_> = (1..=578)
        .map(|id| OwnedLinkDescriptor {
            fd: id + 1000,
            program: 42,
            id,
        })
        .collect();
    let mut enumerations = 0;
    let mut queried = BTreeSet::new();
    let infos = owned_link_info_snapshot_with(
        &BTreeSet::from([42]),
        || {
            enumerations += 1;
            Ok(rows.clone())
        },
        |fd| {
            ensure!(queried.insert(fd), "descriptor queried more than once");
            // SAFETY: fixture POD has no pointer-bearing active union member.
            let mut info: bpf_link_info = unsafe { std::mem::zeroed() };
            info.id = fd - 1000;
            info.prog_id = 42;
            Ok(Task4LinkInfo {
                raw: info,
                returned_len: 32,
            })
        },
    )?;
    ensure!(infos.len() == 578 && queried.len() == 578);
    assert_eq!(
        enumerations, 1,
        "inspection rescanned the descriptor directory per owned link"
    );
    Ok(())
}

#[test]
fn task4_link_metadata_accepts_only_explicit_legacy_or_exact_detail() -> Result<()> {
    assert_eq!(std::mem::size_of::<bpf_link_info>(), 64);
    // SAFETY: a zeroed UAPI POD is the kernel's v5.15 base-only representation.
    let mut info: bpf_link_info = unsafe { std::mem::zeroed() };
    info.type_ = bpf_link_type::BPF_LINK_TYPE_PERF_EVENT as u32;
    info.id = 12;
    info.prog_id = 34;
    let cookie = 0x5055_5347_0000_0000_u64;
    ensure!(matches!(
        task4_classify_perf_info(&info, 32, 64, cookie)?,
        Task4PerfDetail::BaseOnly515
    ));
    let mut malformed = info;
    // SAFETY: the synthetic perf union member is writable as test input.
    let mut perf = unsafe { malformed.__bindgen_anon_1.perf_event };
    perf.type_ = bpf_perf_event_type::BPF_PERF_EVENT_UPROBE as u32;
    malformed.__bindgen_anon_1.perf_event = perf;
    assert!(task4_classify_perf_info(&malformed, 32, 64, cookie).is_err());

    let mut full = info;
    let mut perf = unsafe { full.__bindgen_anon_1.perf_event };
    perf.type_ = bpf_perf_event_type::BPF_PERF_EVENT_UPROBE as u32;
    let mut point = unsafe { perf.__bindgen_anon_1.uprobe };
    point.offset = 64;
    point.cookie = cookie;
    perf.__bindgen_anon_1.uprobe = point;
    full.__bindgen_anon_1.perf_event = perf;
    let full_len = u32::try_from(std::mem::size_of::<bpf_link_info>())?;
    ensure!(matches!(
        task4_classify_perf_info(&full, full_len, 64, cookie)?,
        Task4PerfDetail::Full { .. }
    ));
    let mut wrong = full;
    let mut perf = unsafe { wrong.__bindgen_anon_1.perf_event };
    let mut point = unsafe { perf.__bindgen_anon_1.uprobe };
    point.offset = 80;
    perf.__bindgen_anon_1.uprobe = point;
    wrong.__bindgen_anon_1.perf_event = perf;
    assert!(task4_classify_perf_info(&wrong, full_len, 64, cookie).is_err());
    let mut wrong = full;
    let mut perf = unsafe { wrong.__bindgen_anon_1.perf_event };
    let mut point = unsafe { perf.__bindgen_anon_1.uprobe };
    point.cookie ^= 1;
    perf.__bindgen_anon_1.uprobe = point;
    wrong.__bindgen_anon_1.perf_event = perf;
    assert!(task4_classify_perf_info(&wrong, full_len, 64, cookie).is_err());
    let mut wrong = full;
    let mut perf = unsafe { wrong.__bindgen_anon_1.perf_event };
    perf.type_ = bpf_perf_event_type::BPF_PERF_EVENT_URETPROBE as u32;
    wrong.__bindgen_anon_1.perf_event = perf;
    assert!(task4_classify_perf_info(&wrong, full_len, 64, cookie).is_err());
    wrong = info;
    wrong.type_ = bpf_link_type::BPF_LINK_TYPE_RAW_TRACEPOINT as u32;
    assert!(task4_classify_perf_info(&wrong, 32, 64, cookie).is_err());
    Ok(())
}

#[test]
fn task4_link_receipt_replay_rejects_swapped_request_and_mixed_capability() -> Result<()> {
    let offsets = serde_json::to_vec(&serde_json::json!([
        {"dev":1,"ino":2,"offset":64}, {"dev":1,"ino":2,"offset":80}
    ]))?;
    let mut rows = Vec::new();
    for (position, name) in ["sched_process_exec", "sched_process_exit"]
        .into_iter()
        .enumerate()
    {
        rows.push(serde_json::json!({
            "position":position,"role":"lifecycle",
            "kernel_common":{"link_id":100+position,"program_id":10+position,
                "type":bpf_link_type::BPF_LINK_TYPE_RAW_TRACEPOINT as u32,"info_len":32},
            "userspace_requested":{"source":"retained_inventory_attach_request",
                "program":name,"tracepoint":name}
        }));
    }
    for slot in 0..2 {
        rows.push(serde_json::json!({
            "position":slot+2,"role":"entry","slot":slot,
            "kernel_common":{"link_id":slot+102,"program_id":12,
                "type":bpf_link_type::BPF_LINK_TYPE_PERF_EVENT as u32,"info_len":32},
            "kernel_perf_detail":{"capability":"base_only_5_15"},
            "userspace_requested":{"source":"retained_inventory_attach_request",
                "program":"p11_usage_entry_lp64","object_id":0,"dev":1,"ino":2,
                "offset":64+slot*16,"cookie":0x5055_5347_0000_0000_u64 | slot as u64,
                "abi":"Lp64","pin_unchanged":true}
        }));
    }
    let encode = |rows: &[serde_json::Value]| -> Result<Vec<u8>> {
        let mut bytes = Vec::new();
        for row in rows {
            serde_json::to_writer(&mut bytes, row)?;
            bytes.push(b'\n');
        }
        Ok(bytes)
    };
    task4_replay_links(&encode(&rows)?, &offsets)?;
    let mut wrong = rows.clone();
    wrong[2]["userspace_requested"]["offset"] = serde_json::json!(80);
    assert!(task4_replay_links(&encode(&wrong)?, &offsets).is_err());
    wrong = rows.clone();
    wrong[3]["kernel_common"]["link_id"] = serde_json::json!(102);
    assert!(task4_replay_links(&encode(&wrong)?, &offsets).is_err());
    wrong = rows.clone();
    wrong[2]["kernel_perf_detail"]["type"] = serde_json::json!(1);
    assert!(task4_replay_links(&encode(&wrong)?, &offsets).is_err());
    let mut full = rows.clone();
    for (slot, row) in full[2..].iter_mut().enumerate() {
        row["kernel_common"]["info_len"] = serde_json::json!(64);
        row["kernel_perf_detail"] = serde_json::json!({
            "capability":"full_type_offset_cookie","type":1,
            "offset":64+slot*16,"cookie":0x5055_5347_0000_0000_u64 | slot as u64
        });
    }
    task4_replay_links(&encode(&full)?, &offsets)?;
    wrong = full.clone();
    wrong[2]["kernel_perf_detail"]["cookie"] = serde_json::json!(0);
    assert!(task4_replay_links(&encode(&wrong)?, &offsets).is_err());
    wrong = full.clone();
    wrong[3] = rows[3].clone();
    assert!(task4_replay_links(&encode(&wrong)?, &offsets).is_err());
    let mut partial = rows;
    for (slot, row) in partial[2..].iter_mut().enumerate() {
        row["kernel_common"]["info_len"] = serde_json::json!(48);
        row["kernel_perf_detail"] = serde_json::json!({
            "capability":"partial_type_offset","type":1,"offset":64+slot*16
        });
    }
    task4_replay_links(&encode(&partial)?, &offsets)?;
    wrong = partial;
    wrong[2]["kernel_perf_detail"]["type"] = serde_json::json!(2);
    assert!(task4_replay_links(&encode(&wrong)?, &offsets).is_err());
    Ok(())
}

#[test]
fn owned_link_inspection_borrows_descriptors_and_refuses_changed_identity() -> Result<()> {
    use std::io::{Seek as _, SeekFrom};
    for mutation in ["none", "id", "program", "query", "duplicate"] {
        let mut file = tempfile::tempfile()?;
        file.write_all(b"owned descriptor remains retained")?;
        file.seek(SeekFrom::Start(7))?;
        let fd = u32::try_from(file.as_raw_fd())?;
        let mut queries = 0;
        let mut scans = 0;
        let result = owned_link_info_snapshot_with(
            &BTreeSet::from([42]),
            || {
                scans += 1;
                let owned = OwnedLinkDescriptor {
                    fd,
                    program: 42,
                    id: 575,
                };
                let mut rows = vec![
                    owned.clone(),
                    OwnedLinkDescriptor {
                        fd: u32::MAX,
                        program: 99,
                        id: 900,
                    },
                ];
                if mutation == "duplicate" {
                    rows.push(owned);
                }
                Ok(rows)
            },
            |queried_fd| {
                queries += 1;
                ensure!(queried_fd == fd, "foreign descriptor queried");
                // Actual owned OS descriptor remains open. Replace only the
                // privileged metadata syscall with independently supplied POD.
                ensure!(unsafe { libc::fcntl(queried_fd as i32, libc::F_GETFD) } >= 0);
                if mutation == "query" {
                    bail!("owned metadata syscall failure");
                }
                let mut info: bpf_link_info = unsafe { std::mem::zeroed() };
                info.id = if mutation == "id" { 574 } else { 575 };
                info.prog_id = if mutation == "program" { 41 } else { 42 };
                Ok(Task4LinkInfo {
                    raw: info,
                    returned_len: 32,
                })
            },
        );
        ensure!(scans == 1);
        ensure!(queries == if mutation == "duplicate" { 2 } else { 1 });
        if mutation == "none" {
            let infos = result?;
            ensure!(infos.len() == 1 && infos[&575].raw.id == 575 && infos[&575].raw.prog_id == 42);
        } else {
            let error = match result {
                Ok(_) => bail!("invalid retained metadata accepted: {mutation}"),
                Err(error) => error,
            };
            let expected = match mutation {
                "query" => "owned metadata syscall failure",
                "duplicate" => "duplicate owned link descriptor",
                _ => "changed ID/program pairing",
            };
            ensure!(format!("{error:#}").contains(expected));
        }
        // No ownership transfer, close, seek, or read of the inspected FD.
        ensure!(file.metadata()?.len() == 33 && file.stream_position()? == 7);
        let mut tail = String::new();
        file.read_to_string(&mut tail)?;
        ensure!(tail == "escriptor remains retained");
    }
    Ok(())
}

/// The environment variable that selects the loaded-host variant of the
/// DISCOVERY loss check (documented in scripts/run-privileged-lib-tests.sh).
const LIFECYCLE_LOSS_ENV: &str = "P11SCOPE_PRIV_LIFECYCLE_LOSS";

/// Health with no loss of any kind. Zero DISCOVERY ring loss is a
/// quiet-host property: under `Scope::System` the ring sees every exec on
/// the machine, so unrelated host churn can overflow it. Strict by
/// default (vng guests, quiet hosts). With `P11SCOPE_PRIV_LIFECYCLE_LOSS=
/// report` (a loaded host) ring loss is tolerated only when all of:
/// - this health read reports it in `discovery_counters[0]`, every other
///   counter zero;
/// - the production consumer, fed this very read, demotes: a fresh
///   system-scope capture book given it through `CaptureHealth::from_parts`
///   and `observe_lifecycle` carries a lifecycle-loss mark naming that
///   count ([`super::super::capture::system_book_lifecycle_loss`]).
///
/// It does not prove that the run's own records were among those lost.
/// Each tolerated read prints `LIFECYCLE_LOSS_REPORTED`, never silently.
fn assert_health(snapshot: &InventoryUsageSnapshot) -> Result<()> {
    assert_non_loss_health(snapshot)?;
    let counters = snapshot
        .health
        .discovery_counters
        .with_context(|| format!("DISCOVERY counters unread: {snapshot:?}"))?;
    ensure!(counters[1..] == [0; 4], "{snapshot:?}");
    if counters[0] == 0 {
        return Ok(());
    }
    let mode = std::env::var(LIFECYCLE_LOSS_ENV).ok();
    ensure!(
        mode.as_deref() == Some("report"),
        "DISCOVERY ring loss {} on a strict run (set {LIFECYCLE_LOSS_ENV}=report only on a \
         loaded host): {snapshot:?}",
        counters[0]
    );
    let demoted = super::super::capture::system_book_lifecycle_loss(
        snapshot.health.clone(),
        snapshot.malformed_discovery,
        snapshot.pin_check_failures,
    )
    .with_context(|| {
        format!(
            "ring loss {} reported, but the capture consumer did not demote on it",
            counters[0]
        )
    })?;
    ensure!(
        demoted.contains(&format!("0 -> {}", counters[0])),
        "the consumer demoted for another count: {demoted}"
    );
    eprintln!(
        "LIFECYCLE_LOSS_REPORTED ring_loss={} consumer_demotion={demoted:?} mode=report",
        counters[0]
    );
    Ok(())
}

fn assert_non_loss_health(snapshot: &InventoryUsageSnapshot) -> Result<()> {
    ensure!(snapshot.health.failures.is_empty(), "{snapshot:?}");
    ensure!(
        snapshot.health.usage_evidence == Some([0; 3]),
        "{snapshot:?}"
    );
    ensure!(snapshot.health.evidence == Some([0; 9]), "{snapshot:?}");
    let owner = snapshot.health.owner.context("owned health absent")?;
    ensure!(
        owner.limit == 64
            && owner.outstanding == 0
            && owner.poison == 0
            && owner.admission_failures == 0
            && owner.reclamation_failures == 0,
        "{owner:?}"
    );
    ensure!(
        snapshot.usage_integrity_failures == 0
            && snapshot.usage_read_failures == 0
            && snapshot.pin_check_failures == 0
            && snapshot.malformed_discovery == 0
            && snapshot.health_read_failures == 0
    );
    ensure!(
        !snapshot.retirement_fallback.abandoned
            && snapshot.retirement_fallback.records == 0
            && snapshot.retirement_fallback.malformed == 0
            && snapshot.retirement_fallback.worker_failures == 0,
        "{snapshot:?}"
    );
    ensure!(!snapshot.provider_changed && snapshot.pin_error.is_none());
    Ok(())
}
