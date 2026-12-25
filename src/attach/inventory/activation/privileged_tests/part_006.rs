
#[test]
fn task4_detailed_identity_source_serialization_synthetic_bundle() -> Result<()> {
    let mut identity = Task4IdentityFixture::build(AdmissionPolicy::detailed())?;
    let scratch = tempfile::tempdir()?;
    let directory = std::env::var_os("P11SCOPE_TASK4_SYNTHETIC_DETAILED_EVIDENCE_DIR")
        .map(PathBuf::from)
        .unwrap_or_else(|| scratch.path().to_path_buf());
    std::fs::create_dir_all(&directory)?;
    std::fs::OpenOptions::new().write(true).create_new(true)
        .open(directory.join("SYNTHETIC.txt"))?
        .write_all(b"Task4a schema fixture only: owned child replies and live pin/scan facts are real; BPF registration/IDs, START/STATS/RV/CALL, maps, loss and terminal counters are fabricated. Equal numeric images are intentional across separately anchored Sessions. Not live qualification.\n")?;
    eprintln!(
        "TASK4_SYNTHETIC_BUNDLE path={} qualification=false",
        directory.display()
    );
    task4_identity_fixture_receipt_at(&identity, &directory, 0)?;
    let (mut original, mut copy) = identity.take_callers()?;
    let fixture = &identity.fixture;
    fixture.assert_caller_identity(&original)?;
    identity.assert_copy_caller(&copy)?;
    let mut evidence = Task4Evidence::new_control_at(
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
        directory.clone(),
        0,
    )?;
    evidence.fd_sample("baseline")?;
    eprintln!("TASK4_PROFILE name=default detailed_slots=512 rv_keys=4096 inventory_budget=2112");
    let first_ids = OwnedIds {
        maps: (1..=22).collect(),
        programs: (100..=112).collect(),
        links: (1000..=1006).collect(),
    };
    let second_ids = OwnedIds {
        maps: (23..=44).collect(),
        programs: (200..=212).collect(),
        links: (2000..=2006).collect(),
    };
    let witnesses = [
        Task4SessionWitness {
            session_generation: 1,
            stats_map_id: 1,
            scope_pid: original.child.id(),
            pid_filter_token: 1,
        },
        Task4SessionWitness {
            session_generation: 2,
            stats_map_id: 23,
            scope_pid: copy.child.id(),
            pid_filter_token: 1,
        },
    ];
    for (generation, ids) in [(0, &first_ids), (1, &second_ids)] {
        let witness = witnesses[generation];
        let phase = if generation == 0 {
            "first_attached"
        } else {
            "second_attached"
        };
        let return_program = if generation == 0 { 100 } else { 200 };
        let entry_program = return_program + 1;
        for slot in &fixture.plan.slots {
            let file = fixture
                .pins
                .file_for(slot.object)
                .context("synthetic borrowed pin")?;
            let meta = file.metadata()?;
            let summary = fixture.pins.summary(slot.object).context("synthetic pin")?;
            let fresh = task4_fresh_pinned_hash(&file)?;
            ensure!(summary.sha256.to_string() == fresh);
            for (side, role, program, program_id) in [
                (0, "return", "p11_return", return_program),
                (1, "entry", "p11_entry", entry_program),
            ] {
                evidence.registration_row(serde_json::json!({
                    "kind":"static","phase":phase,"position":2*slot.index+side,
                    "slot":slot.index,"role":role,"program":program,
                    "program_id":program_id,"object":slot.object.0,
                    "dev":meta.dev(),"ino":meta.ino(),"offset":slot.file_offset,
                    "pin_unchanged":true,
                    "session_generation":witness.session_generation,
                    "stats_map_id":witness.stats_map_id,
                    "scope_pid":witness.scope_pid,
                    "pid_filter_token":witness.pid_filter_token,
                    "descriptor_index":slot.descriptor_index,
                    "requested_attach_cookie":p11scope_ebpf_common::attach_cookie(
                        slot.index, slot.descriptor_index),
                    "cookie_provenance":"userspace_requested",
                    "pin_id":slot.object.0,
                    "pin_key":{"device_major":summary.key.device.major,
                        "device_minor":summary.key.device.minor,
                        "inode":summary.key.inode},
                    "pin_sha256":summary.sha256.to_string(),
                    "fresh_pin_sha256":fresh,"abi":"Lp64"
                }))?;
            }
        }
        for (position, (program_id, role, program, kind)) in [
            (
                return_program,
                "return",
                "p11_return",
                bpf_link_type::BPF_LINK_TYPE_PERF_EVENT as u32,
            ),
            (
                return_program,
                "return",
                "p11_return",
                bpf_link_type::BPF_LINK_TYPE_PERF_EVENT as u32,
            ),
            (
                entry_program,
                "entry",
                "p11_entry",
                bpf_link_type::BPF_LINK_TYPE_PERF_EVENT as u32,
            ),
            (
                entry_program,
                "entry",
                "p11_entry",
                bpf_link_type::BPF_LINK_TYPE_PERF_EVENT as u32,
            ),
            (
                return_program + 2,
                "other",
                "sched_process_exec",
                bpf_link_type::BPF_LINK_TYPE_RAW_TRACEPOINT as u32,
            ),
            (
                return_program + 3,
                "other",
                "sched_process_exit",
                bpf_link_type::BPF_LINK_TYPE_RAW_TRACEPOINT as u32,
            ),
            (
                return_program + 4,
                "other",
                "task_newtask",
                bpf_link_type::BPF_LINK_TYPE_RAW_TRACEPOINT as u32,
            ),
        ]
        .into_iter()
        .enumerate()
        {
            evidence.registration_row(serde_json::json!({
                "kind":"kernel_link","phase":phase,"position":position,
                "link_id":if generation == 0 { 1000+position } else { 2000+position },
                "program_id":program_id,"type":kind,"info_len":32,
                "role":role,"program":program,
                "session_generation":witness.session_generation,
                "stats_map_id":witness.stats_map_id,
                "scope_pid":witness.scope_pid,
                "pid_filter_token":witness.pid_filter_token
            }))?;
        }
        task4_ids_phase(
            phase,
            &if generation == 0 {
                first_ids.union(&OwnedIds::default())
            } else {
                first_ids.union(&second_ids)
            },
        );
        task4_session_ids(phase, witness, ids);
        evidence.fd_sample(if generation == 0 {
            "post_first_attach"
        } else {
            "post_second_attach"
        })?;
    }
    let all_ids = first_ids.union(&second_ids);
    task4_ids_receipt(&all_ids);
    eprintln!(
        "TASK4_LOADED_OBJECT kind=detailed.elf sha256={}",
        task4_hash(crate::EBPF_OBJECT)
    );
    eprintln!("TASK4_LOADED_MAPS STATS=512 RV_COUNTS=4096 START=16384 EVENTS=4096");
    evidence.identity_caller(&mut original, "pre_go", 0, fixture.plan.slots[0].object.0)?;
    evidence.identity_caller(&mut copy, "pre_go", 1, fixture.plan.slots[1].object.0)?;
    identity.check_views(1, &[&original, &copy])?;
    original.go()?;
    evidence.identity_caller(&mut original, "after_go", 0, fixture.plan.slots[0].object.0)?;
    copy.go()?;
    evidence.identity_caller(&mut copy, "after_go", 1, fixture.plan.slots[1].object.0)?;

    let image = ImageIdentity {
        task_cookie: 1,
        exec_id: 1,
    };
    let zero_stats = |slot: u32| {
        serde_json::json!({
            "slot":slot,"entered":0,"returned":0,"errors":0,"in_flight":0
        })
    };
    let full_stats = |slot: u32| {
        serde_json::json!({
            "slot":slot,"entered":2,"returned":2,"errors":1,"in_flight":0
        })
    };
    let snapshot = |generation: usize, own: bool| {
        let witness = witnesses[generation];
        let role = if generation == 0 { "original" } else { "copy" };
        serde_json::json!({
            "session_generation":witness.session_generation,
            "stats_map_id":witness.stats_map_id,"scope_pid":witness.scope_pid,
            "view_role":role,"start_rows":0,"owner_outstanding":0,
            "ring_malformed":0,"ring_loss":0,"calls_seen":if own {2} else {0},
            "stats":[
                if own && generation == 0 { full_stats(0) } else { zero_stats(0) },
                if own && generation == 1 { full_stats(1) } else { zero_stats(1) }
            ],
            "rv":if own { serde_json::json!([
                {"slot":generation,"rv":0,"count":1},
                {"slot":generation,"rv":5,"count":1}
            ]) } else { serde_json::json!([]) }
        })
    };
    let first_done = snapshot(0, true);
    let second_zero = snapshot(1, false);
    let second_done = snapshot(1, true);

    original.hold_exact_return_in_body(0, 0)?;
    evidence.identity_caller(&mut original, "after_go", 0, fixture.plan.slots[0].object.0)?;
    evidence.raw_row(serde_json::json!({
        "kind":"image_witness","phase":"held_first_call","position":0,
        "slot":0,"pid_tgid":u64::from(original.child.id()) << 32 | u64::from(original.child.id()),
        "ts_ns":1000,"image":{"task_cookie":image.task_cookie,"exec_id":image.exec_id},
        "session_generation":1,"stats_map_id":1,"scope_pid":original.child.id(),
        "view_role":"original","foreign_at_hold":task4_identity_foreign_at_hold(&second_zero)
    }))?;
    original.resume_exact_return(0, 0)?;
    evidence.identity_caller(&mut original, "after_go", 0, fixture.plan.slots[0].object.0)?;
    original.call_alias_exact(5)?;
    evidence.identity_caller(&mut original, "after_go", 0, fixture.plan.slots[0].object.0)?;
    evidence.raw_row(serde_json::json!({
        "kind":"cross_session_snapshot","phase":"after_original",
        "sessions":[first_done,second_zero]
    }))?;

    copy.hold_exact_return_in_body(0, 0)?;
    evidence.identity_caller(&mut copy, "after_go", 1, fixture.plan.slots[1].object.0)?;
    evidence.raw_row(serde_json::json!({
        "kind":"image_witness","phase":"held_first_call","position":1,
        "slot":1,"pid_tgid":u64::from(copy.child.id()) << 32 | u64::from(copy.child.id()),
        "ts_ns":2000,"image":{"task_cookie":image.task_cookie,"exec_id":image.exec_id},
        "session_generation":2,"stats_map_id":23,"scope_pid":copy.child.id(),
        "view_role":"copy","foreign_at_hold":task4_identity_foreign_at_hold(&first_done)
    }))?;
    copy.resume_exact_return(0, 0)?;
    evidence.identity_caller(&mut copy, "after_go", 1, fixture.plan.slots[1].object.0)?;
    copy.call_exact(0, 5)?;
    evidence.identity_caller(&mut copy, "after_go", 1, fixture.plan.slots[1].object.0)?;
    evidence.raw_row(serde_json::json!({
        "kind":"cross_session_snapshot","phase":"after_copy",
        "sessions":[first_done,second_done]
    }))?;
    eprintln!(
        "TASK4_LEDGER phase=after_go physical_ids=2 completed_calls=4 rv0=2 rv5=2 first=0 tail=1"
    );

    for (generation, source) in [(0, &first_done), (1, &second_done)] {
        let witness = witnesses[generation];
        let role = if generation == 0 { "original" } else { "copy" };
        for stats in source["stats"].as_array().context("synthetic STATS")? {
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
    for (generation, source) in [(0, &first_done), (1, &second_done)] {
        let witness = witnesses[generation];
        let role = if generation == 0 { "original" } else { "copy" };
        for rv in source["rv"].as_array().context("synthetic RV")? {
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
    for (slot, pid, witness, role, start_ts) in [
        (0, original.child.id(), witnesses[0], "original", 1000),
        (1, copy.child.id(), witnesses[1], "copy", 2000),
    ] {
        for rv in [0, 5] {
            let event = Event {
                event_type: event_type::CALL,
                slot,
                rv,
                pid_tgid: u64::from(pid) << 32 | u64::from(pid),
                image,
                ts_ns: start_ts + 50 + rv,
                duration_ns: if rv == 0 { 50 } else { 40 },
                ..Event::default()
            };
            evidence.identity_event(&event, fixture, witness, role)?;
            tracer.count_raw_call(&event);
            evidence.render(&tracer.on_event(&event, &mut state))?;
        }
    }
    ensure!(tracer.raw_calls() == 4 && state.pending_at_end() == 0);
    identity.check_views(2, &[&original, &copy])?;
    task4_identity_seal_receipt_at(&identity, &directory, 0)?;
    original.finish()?;
    evidence.identity_caller(&mut original, "terminal", 0, fixture.plan.slots[0].object.0)?;
    copy.finish()?;
    evidence.identity_caller(&mut copy, "terminal", 1, fixture.plan.slots[1].object.0)?;
    evidence.fd_sample("pre_detach")?;
    let kernel = serde_json::json!({
        "ring_loss":0,"start_insert_failures":0,"unmatched_returns":0,
        "rv_update_failures":0,"cgroup_scope_failures":0,
        "semantic_capture_failures":0,"template_tail_failures":0,
        "unregistered_mechanisms":0,"abi_refusals":0
    });
    let discovery = serde_json::json!({
        "ring_loss":0,"export_state_failures":0,
        "export_bounded_read_failures":0,"loader_hits":0,
        "loader_state_read_failures":0,"abi_refusals":0
    });
    let terminal_session = |generation: usize| {
        let witness = witnesses[generation];
        serde_json::json!({
            "session_generation":witness.session_generation,
            "stats_map_id":witness.stats_map_id,"scope_pid":witness.scope_pid,
            "view_role":if generation == 0 { "original" } else { "copy" },
            "start_rows":0,"raw_calls":2,"ring_malformed":0,
            "owner":{"limit":THREAD_OWNER_LIMIT,"outstanding":0,"poison":0,
                "admission_failures":0,"reclamation_failures":0,
                "abandoned_start":0,"abandoned_discovery":0},
            "kernel":kernel,"discovery":discovery
        })
    };
    evidence.raw_row(serde_json::json!({
        "kind":"terminal","phase":"terminal","ring_loss":0,
        "raw_calls":4,"rendered":4,"pending":0,"orphan_ops":0,
        "unmatched_closes":0,"kernel":kernel,"discovery":discovery,
        "sessions":[terminal_session(0),terminal_session(1)]
    }))?;
    eprintln!(
        "TASK4_RAW_SUMMARY phase=terminal stats_entered=4 stats_returned=4 rv_keys=4 raw_calls=4 rendered=4 ordered_ledger=true"
    );
    eprintln!("TASK4_LOSS ring=0 discovery=0 owner=0 output_rendered=4");
    evidence.finish()?;
    let ledger = std::fs::read(directory.join("case-00-ledger.jsonl"))?;
    let offsets = std::fs::read(directory.join("offsets-00.json"))?;
    let rendered = std::fs::read(directory.join("case-00-rendered.txt"))?;
    let raw = task4_jsonl(&std::fs::read(directory.join("case-00-raw.jsonl"))?)?;
    let registration = task4_jsonl(&std::fs::read(
        directory.join("case-00-registration.jsonl"),
    )?)?;
    let lines = |rows: &[serde_json::Value]| -> Result<Vec<u8>> {
        let mut bytes = Vec::new();
        for row in rows {
            serde_json::to_writer(&mut bytes, row)?;
            bytes.push(b'\n');
        }
        Ok(bytes)
    };
    assert_eq!(
        task4_replay_identity_files(
            "detailed-identity",
            &ledger,
            &lines(&raw)?,
            &rendered,
            &offsets
        )?,
        (4, 4)
    );
    for count in [0, 1, 3] {
        let mut changed = raw.clone();
        let mut sessions = raw[16]["sessions"]
            .as_array()
            .context("valid Detailed terminal Sessions")?
            .clone();
        if count == 3 {
            sessions.push(sessions[0].clone());
        } else {
            sessions.truncate(count);
        }
        changed[16]["sessions"] = serde_json::Value::Array(sessions);
        assert!(
            task4_replay_identity_files(
                "detailed-identity",
                &ledger,
                &lines(&changed)?,
                &rendered,
                &offsets
            )
            .is_err(),
            "Detailed terminal with {count} Sessions was accepted"
        );
    }
    let mut changed = raw.clone();
    changed[1]["sessions"][1]["stats"][0]["entered"] = serde_json::json!(1);
    assert!(
        task4_replay_identity_files(
            "detailed-identity",
            &ledger,
            &lines(&changed)?,
            &rendered,
            &offsets
        )
        .is_err()
    );
    let mut changed = raw.clone();
    changed[0]["stats_map_id"] = serde_json::json!(23);
    assert!(
        task4_replay_identity_files(
            "detailed-identity",
            &ledger,
            &lines(&changed)?,
            &rendered,
            &offsets
        )
        .is_err()
    );
    let mut changed = raw.clone();
    changed[2]["image"]["task_cookie"] = serde_json::json!(2);
    assert!(
        task4_replay_identity_files(
            "detailed-identity",
            &ledger,
            &lines(&changed)?,
            &rendered,
            &offsets
        )
        .is_err()
    );
    let mut changed = raw.clone();
    changed[12]["pid_tgid"] = raw[14]["pid_tgid"].clone();
    assert!(
        task4_replay_identity_files(
            "detailed-identity",
            &ledger,
            &lines(&changed)?,
            &rendered,
            &offsets
        )
        .is_err()
    );
    assert!(
        task4_replay_registration(&lines(&registration[..11])?, &offsets, "second_attached")
            .is_err()
    );
    let mut changed = registration.clone();
    for row in &mut changed[11..] {
        row["stats_map_id"] = serde_json::json!(1);
    }
    assert!(task4_replay_registration(&lines(&changed)?, &offsets, "second_attached").is_err());
    eprintln!("TASK4_CLEANUP owned_ids_released=true terminal_unsettled=true");
    eprintln!("TASK4_SYNTHETIC_BUNDLE path={}", directory.display());
    Ok(())
}

fn task4_replay_identity_files(
    case: &str,
    ledger_bytes: &[u8],
    raw_bytes: &[u8],
    rendered_bytes: &[u8],
    offsets_bytes: &[u8],
) -> Result<(usize, usize)> {
    ensure!(matches!(case, "inventory-identity" | "detailed-identity"));
    let detailed = case == "detailed-identity";
    let offsets: Vec<serde_json::Value> = serde_json::from_slice(offsets_bytes)?;
    ensure!(offsets.len() == 2);
    for (slot, row) in offsets.iter().enumerate() {
        ensure!(
            row["slot"].as_u64() == Some(slot as u64)
                && row["names"] == serde_json::json!(["C_Finalize", "C_Initialize"])
        );
    }
    ensure!(
        offsets[0]["object"] != offsets[1]["object"]
            && (offsets[0]["dev"] != offsets[1]["dev"] || offsets[0]["ino"] != offsets[1]["ino"])
            && offsets[0]["offset"] == offsets[1]["offset"]
    );
    let ledger = task4_jsonl(ledger_bytes)?;
    let raw = task4_jsonl(raw_bytes)?;
    ensure!(ledger.len() == if detailed { 14 } else { 7 });
    let mut pids = [0_u64; 2];
    for slot in 0..2 {
        let row = &ledger[slot];
        let pid = row["pid"].as_u64().context("identity READY PID")?;
        ensure!(
            pid > 0
                && row["kind"] == "barrier"
                && row["phase"] == "pre_go"
                && row["slot"] == slot
                && row["object"] == offsets[slot]["object"]
                && row["reply"] == format!("READY {pid}")
        );
        pids[slot] = pid;
    }
    ensure!(pids[0] != pids[1]);
    for slot in 0..2 {
        let row = &ledger[slot + 2];
        ensure!(
            row["kind"] == "barrier"
                && row["phase"] == "after_go"
                && row["slot"] == slot
                && row["pid"] == pids[slot]
                && row["object"] == offsets[slot]["object"]
                && row["reply"] == format!("GO {}", pids[slot])
        );
    }
    let call_rows: Vec<_> = ledger.iter().filter(|row| row["kind"] == "call").collect();
    let slots: &[usize] = if detailed { &[0, 0, 1, 1] } else { &[0, 0, 1] };
    ensure!(call_rows.len() == slots.len());
    for (position, (&slot, call)) in slots.iter().zip(&call_rows).enumerate() {
        let rv = if detailed && position % 2 == 1 { 5 } else { 0 };
        let alias = position == 1;
        let command = if alias { "RETURNED_ALIAS" } else { "RETURNED" };
        let input = call["input"].as_u64().context("identity input")?;
        ensure!(
            call["kind"] == "call"
                && call["phase"] == "after_go"
                && call["position"] == position
                && call["slot"] == slot
                && call["object"] == offsets[slot]["object"]
                && call["local_id"] == 0
                && call["pid"] == pids[slot]
                && call["rv"] == rv
                && input == rv
                && call["reply"] == format!("{command} 0 {input} {rv}")
                && call["invoked_table_name"] == if alias { "C_Finalize" } else { "C_Initialize" },
            "identity child reply or table-field provenance changed"
        );
    }
    if detailed {
        for (at, slot, reply) in [
            (4, 0, "ARMED 0"),
            (5, 0, "BODY 0"),
            (6, 0, "RESUMED 0"),
            (9, 1, "ARMED 0"),
            (10, 1, "BODY 0"),
            (11, 1, "RESUMED 0"),
        ] {
            let row = &ledger[at];
            ensure!(
                row["kind"] == "barrier"
                    && row["phase"] == "after_go"
                    && row["slot"] == slot
                    && row["pid"] == pids[slot]
                    && row["object"] == offsets[slot]["object"]
                    && row["reply"] == reply
            );
        }
        for (at, position) in [(7, 0), (8, 1), (12, 2), (13, 3)] {
            ensure!(
                ledger[at] == *call_rows[position],
                "identity held-call order changed"
            );
        }
        ensure!(raw.len() == 17 && rendered_bytes.ends_with(b"\n"));
        let rendered: Vec<_> = rendered_bytes
            .split(|byte| *byte == b'\n')
            .filter(|line| !line.is_empty())
            .collect();
        ensure!(rendered.len() == 4);
        let witness_a = &raw[0];
        let snapshot_a = &raw[1];
        let witness_b = &raw[2];
        let snapshot_b = &raw[3];
        ensure!(
            snapshot_a["kind"] == "cross_session_snapshot"
                && snapshot_a["phase"] == "after_original"
                && snapshot_b["kind"] == "cross_session_snapshot"
                && snapshot_b["phase"] == "after_copy"
        );
        let first = &snapshot_a["sessions"][0];
        let second_before = &snapshot_a["sessions"][1];
        let first_after = &snapshot_b["sessions"][0];
        let second = &snapshot_b["sessions"][1];
        task4_identity_assert_snapshot(first, Some(0))?;
        task4_identity_assert_snapshot(second_before, None)?;
        task4_identity_assert_snapshot(second, Some(1))?;
        ensure!(first_after == first);
        for (slot, witness, snapshot) in [(0, witness_a, first), (1, witness_b, second)] {
            let generation = slot + 1;
            ensure!(
                witness["kind"] == "image_witness"
                    && witness["phase"] == "held_first_call"
                    && witness["position"] == slot
                    && witness["slot"] == slot
                    && witness["pid_tgid"] == (pids[slot] << 32 | pids[slot])
                    && witness["ts_ns"].as_u64().is_some_and(|ts| ts > 0)
                    && witness["image"]["task_cookie"]
                        .as_u64()
                        .is_some_and(|cookie| cookie > 0)
                    && witness["session_generation"] == generation
                    && witness["stats_map_id"] == snapshot["stats_map_id"]
                    && witness["scope_pid"] == pids[slot]
                    && snapshot["session_generation"] == generation
                    && snapshot["scope_pid"] == pids[slot]
                    && snapshot["view_role"] == if slot == 0 { "original" } else { "copy" }
            );
        }
        ensure!(first["stats_map_id"] != second["stats_map_id"]);
        ensure!(witness_a["foreign_at_hold"] == task4_identity_foreign_at_hold(second_before));
        ensure!(witness_b["foreign_at_hold"] == task4_identity_foreign_at_hold(first));
        for (index, row) in raw[4..8].iter().enumerate() {
            let generation = index / 2;
            let slot = index % 2;
            let source = if generation == 0 { first } else { second };
            ensure!(
                row["kind"] == "stats"
                    && row["phase"] == "after_go"
                    && row["slot"] == slot
                    && row["session_generation"] == generation + 1
                    && row["stats_map_id"] == source["stats_map_id"]
                    && row["scope_pid"] == pids[generation]
                    && row["view_role"] == if generation == 0 { "original" } else { "copy" }
            );
            for key in ["entered", "returned", "errors", "in_flight"] {
                ensure!(row[key] == source["stats"][slot][key]);
            }
        }
        for (index, row) in raw[8..12].iter().enumerate() {
            let generation = index / 2;
            let source = if generation == 0 { first } else { second };
            ensure!(
                row["kind"] == "rv"
                    && row["phase"] == "after_go"
                    && row["session_generation"] == generation + 1
                    && row["stats_map_id"] == source["stats_map_id"]
                    && row["scope_pid"] == pids[generation]
                    && row["slot"] == generation
                    && row["rv"] == if index % 2 == 0 { 0 } else { 5 }
                    && row["count"] == 1
            );
        }
        for (position, row) in raw[12..16].iter().enumerate() {
            let slot = position / 2;
            let witness = if slot == 0 { witness_a } else { witness_b };
            let source = if slot == 0 { first } else { second };
            let rv = if position % 2 == 0 { 0 } else { 5 };
            let ts = row["ts_ns"].as_u64().context("identity CALL time")?;
            let duration = row["duration_ns"]
                .as_u64()
                .context("identity CALL duration")?;
            ensure!(
                row["kind"] == "call"
                    && row["phase"] == "after_go"
                    && row["position"] == position
                    && row["slot"] == slot
                    && row["rv"] == rv
                    && row["event_type"] == u64::from(event_type::CALL)
                    && row["pid_tgid"] == (pids[slot] << 32 | pids[slot])
                    && row["image"] == witness["image"]
                    && row["dev"] == offsets[slot]["dev"]
                    && row["ino"] == offsets[slot]["ino"]
                    && row["offset"] == offsets[slot]["offset"]
                    && row["session_generation"] == slot + 1
                    && row["stats_map_id"] == source["stats_map_id"]
                    && row["scope_pid"] == pids[slot]
                    && row["view_role"] == if slot == 0 { "original" } else { "copy" }
                    && (position % 2 != 0 || ts.checked_sub(duration) == witness["ts_ns"].as_u64())
            );
            let line = std::str::from_utf8(rendered[position])?;
            ensure!(line.contains("C_Finalize") && line.contains("C_Initialize"));
        }
        let terminal = &raw[16];
        ensure!(
            terminal["kind"] == "terminal"
                && terminal["phase"] == "terminal"
                && terminal["ring_loss"] == 0
                && terminal["raw_calls"] == 4
                && terminal["rendered"] == 4
                && terminal["pending"] == 0
                && terminal["orphan_ops"] == 0
                && terminal["unmatched_closes"] == 0
        );
        let sessions = terminal["sessions"]
            .as_array()
            .context("terminal Sessions")?;
        ensure!(
            sessions.len() == 2,
            "Detailed terminal requires two Sessions"
        );
        for (slot, row) in sessions.iter().enumerate() {
            let source = if slot == 0 { first } else { second };
            ensure!(
                row["session_generation"] == slot + 1
                    && row["stats_map_id"] == source["stats_map_id"]
                    && row["scope_pid"] == pids[slot]
                    && row["view_role"] == if slot == 0 { "original" } else { "copy" }
                    && row["start_rows"] == 0
                    && row["raw_calls"] == 2
                    && row["ring_malformed"] == 0
                    && row["owner"]["limit"] == THREAD_OWNER_LIMIT
            );
            for key in [
                "outstanding",
                "poison",
                "admission_failures",
                "reclamation_failures",
                "abandoned_start",
                "abandoned_discovery",
            ] {
                ensure!(row["owner"][key] == 0);
            }
            for map in ["kernel", "discovery"] {
                for (_, value) in row[map].as_object().context("terminal counters")? {
                    ensure!(*value == 0);
                }
                ensure!(row[map] == terminal[map]);
            }
        }
        Ok((4, 4))
    } else {
        for (at, position) in [(4, 0), (5, 1), (6, 2)] {
            ensure!(ledger[at] == *call_rows[position]);
        }
        ensure!(raw.len() == 13 && rendered_bytes.is_empty());
        for (index, (slot, before, after)) in
            [(0, 0, 1), (0, 1, 1), (1, 0, 1)].into_iter().enumerate()
        {
            let row = &raw[index + 3];
            ensure!(
                row["kind"] == "usage_step"
                    && row["phase"] == "after_go"
                    && row["position"] == index
                    && row["slot"] == slot
                    && row["before"] == before
                    && row["after"] == after
            );
        }
        for (at, phase, positive) in [(0, "pre_go", 0), (6, "after_go", 2), (9, "terminal", 2)] {
            let row = &raw[at];
            ensure!(
                row["kind"] == "usage_phase"
                    && row["phase"] == phase
                    && row["cells_read"] == 2
                    && row["positive_count"] == positive
                    && row["newly_positive"]
                        == if positive == 0 || phase == "terminal" {
                            serde_json::json!([])
                        } else {
                            serde_json::json!([0, 1])
                        }
            );
            for slot in 0..2 {
                let usage = &raw[at + 1 + slot];
                ensure!(
                    usage["kind"] == "usage"
                        && usage["phase"] == phase
                        && usage["slot"] == slot
                        && usage["value"] == if positive == 0 { 0 } else { 1 }
                );
            }
        }
        ensure!(
            raw[12]["kind"] == "terminal"
                && raw[12]["phase"] == "terminal"
                && raw[12]["usage_positive"] == 2
                && raw[12]["terminal_unsettled"] == true
                && raw[12]["usage_integrity_failures"] == 0
                && raw[12]["usage_read_failures"] == 0
                && raw[12]["health"] == raw[9]["health"]
        );
        Ok((3, 0))
    }
}

#[derive(Clone, Copy)]
struct Task4SessionWitness {
    session_generation: u64,
    stats_map_id: u32,
    scope_pid: u32,
    pid_filter_token: u64,
}

fn task4_session_witness(
    session: &crate::attach::Session,
    ids: &OwnedIds,
    session_generation: u64,
    scope_pid: u32,
) -> Result<Task4SessionWitness> {
    ensure!(session_generation > 0 && scope_pid > 0);
    let stats_map_id = detailed_map_data(session.ebpf.map_for_test("STATS").context("STATS map")?)?
        .info()?
        .id();
    ensure!(stats_map_id > 0 && ids.maps.contains(&stats_map_id));
    let pid_filter: HashMap<_, u32, u64> =
        HashMap::try_from(session.ebpf.map_for_test("PID_FILTER").context("PID_FILTER map")?)?;
    let entries = pid_filter
        .iter()
        .collect::<std::result::Result<Vec<_>, _>>()?;
    ensure!(
        entries.len() == 1 && entries[0].0 == scope_pid && entries[0].1 == 1,
        "Detailed PID_FILTER is not the exact owned PID entry"
    );
    Ok(Task4SessionWitness {
        session_generation,
        stats_map_id,
        scope_pid,
        pid_filter_token: entries[0].1,
    })
}

fn task4_session_ids(phase: &str, witness: Task4SessionWitness, ids: &OwnedIds) {
    eprintln!(
        "TASK4_SESSION_IDS phase={phase} session_generation={} stats_map_id={} scope_pid={} pid_filter_token={} maps={} programs={} links={}",
        witness.session_generation,
        witness.stats_map_id,
        witness.scope_pid,
        witness.pid_filter_token,
        task4_ids_csv(&ids.maps),
        task4_ids_csv(&ids.programs),
        task4_ids_csv(&ids.links)
    );
}

fn task4_fresh_pinned_hash(file: &std::fs::File) -> Result<String> {
    use std::os::unix::fs::FileExt as _;
    let len = file.metadata()?.len();
    ensure!(
        len <= TASK4_FILE_LIMIT as u64,
        "owned pinned ELF exceeds evidence limit"
    );
    let mut digest = Sha256::new();
    let mut offset = 0_u64;
    let mut chunk = [0_u8; 64 * 1024];
    while offset < len {
        let count = usize::try_from((len - offset).min(chunk.len() as u64))?;
        let read = file.read_at(&mut chunk[..count], offset)?;
        ensure!(read > 0, "borrowed pinned ELF ended before metadata size");
        digest.update(&chunk[..read]);
        offset += read as u64;
    }
    Ok(task4_digest_hex(digest.finalize()))
}
