
fn task4_record_registration(
    session: &crate::attach::Session,
    ids: &OwnedIds,
    slots: &[Slot],
    pins: &PinnedObjects,
    witness: Task4SessionWitness,
    evidence: &mut Task4Evidence,
    phase: &str,
) -> Result<()> {
    use crate::attach::{ProbeSide, RegisteredLink};
    let n = slots.len();
    let expected: BTreeSet<_> = slots
        .iter()
        .flat_map(|slot| {
            [
                (slot.index, ProbeSide::Return),
                (slot.index, ProbeSide::Entry),
            ]
        })
        .collect();
    ensure!(
        session.book.successful_static == expected,
        "Detailed static registration tuple missing"
    );
    let retained: BTreeSet<_> = session
        .book
        .links
        .iter()
        .filter_map(|link| match link {
            RegisteredLink::UProbe { program, slot, .. } if *program == "p11_return" => {
                Some((*slot, ProbeSide::Return))
            }
            RegisteredLink::UProbe { program, slot, .. } if *program == "p11_entry" => {
                Some((*slot, ProbeSide::Entry))
            }
            _ => None,
        })
        .collect();
    ensure!(retained == expected && session.book.retained_static.len() == n);
    ensure!(
        pins.check_unchanged().map_err(anyhow::Error::msg)?,
        "Detailed registration pin changed"
    );
    let return_program = session
        .ebpf
        .program("p11_return")
        .context("return program")?
        .info()?
        .id();
    let entry_program = session
        .ebpf
        .program("p11_entry")
        .context("entry program")?
        .info()?
        .id();
    ensure!(return_program != entry_program);
    let lifecycle: BTreeMap<_, _> = ["sched_process_exec", "sched_process_exit", "task_newtask"]
        .into_iter()
        .map(|name| -> Result<_> {
            Ok((session.ebpf.program(name).context(name)?.info()?.id(), name))
        })
        .collect::<Result<_>>()?;
    ensure!(
        lifecycle.len() == 3
            && !lifecycle.contains_key(&return_program)
            && !lifecycle.contains_key(&entry_program)
    );
    // Stage A continuity hooks live in every Detailed object. They attach
    // optionally (`InstanceTracking::start`); the census classifies their
    // links as an `instance` role and cross-checks the kernel-observed
    // count against the userspace-retained hook count, so a leaked or
    // missing hook trips the census in either direction. The session's
    // active set selects the exec-release variant for this kernel.
    let instance: BTreeMap<_, _> = session
        .proofs
        .instance()
        .active_program_names()
        .into_iter()
        .map(|name| -> Result<_> {
            Ok((session.ebpf.program(name).context(name)?.info()?.id(), name))
        })
        .collect::<Result<_>>()?;
    ensure!(
        instance.len() == 4
            && !instance.contains_key(&return_program)
            && !instance.contains_key(&entry_program)
            && instance.keys().all(|id| !lifecycle.contains_key(id))
    );
    let instance_expected = session.proofs.instance().hook_link_count();
    let mut pin_facts = BTreeMap::new();
    for target in slots {
        if pin_facts.contains_key(&target.object) {
            continue;
        }
        let file = pins
            .file_for(target.object)
            .context("borrowed Detailed pin")?;
        let summary = pins
            .summary(target.object)
            .context("Detailed pin summary")?;
        let mapping = mapping_file_key(&file).map_err(anyhow::Error::msg)?;
        let metadata = file.metadata()?;
        let fresh = task4_fresh_pinned_hash(&file)?;
        ensure!(
            mapping.device_major == summary.key.device.major
                && mapping.device_minor == summary.key.device.minor
                && mapping.inode == summary.key.inode
                && metadata.ino() == summary.key.inode
                && summary.sha256 == fresh
                && pins.abi_for(target.object) == Some(ElfAbi::Lp64)
        );
        pin_facts.insert(
            target.object,
            (metadata.dev(), metadata.ino(), summary.key, fresh),
        );
    }
    for (position, (slot, side)) in expected.iter().enumerate() {
        let target = &slots[*slot as usize];
        let retained = session
            .book
            .retained_static
            .get(slot)
            .context("retained static target")?;
        ensure!(
            retained.slot.file_offset == target.file_offset
                && retained.slot.object == target.object
                && retained.slot.descriptor_index == target.descriptor_index
                && retained.path
                    == pins
                        .attach_path_for(target.object)
                        .map_err(anyhow::Error::msg)?
                && retained.abi == ElfAbi::Lp64
        );
        let (dev, ino, pin_key, fresh_sha256) = pin_facts
            .get(&target.object)
            .context("Detailed pin facts")?;
        let summary = pins.summary(target.object).context("Detailed pin digest")?;
        ensure!(retained.abi == pins.abi_for(target.object).context("Detailed pin ABI")?);
        let (role, program, program_id) = match side {
            ProbeSide::Return => ("return", "p11_return", return_program),
            ProbeSide::Entry => ("entry", "p11_entry", entry_program),
        };
        evidence.registration_row(serde_json::json!({
            "kind":"static","phase":phase,"position":position,"slot":slot,
            "role":role,"program":program,"program_id":program_id,
            "object":target.object.0,"dev":dev,"ino":ino,
            "offset":target.file_offset,"pin_unchanged":true,
            "session_generation":witness.session_generation,
            "stats_map_id":witness.stats_map_id,"scope_pid":witness.scope_pid,
            "pid_filter_token":witness.pid_filter_token,
            "descriptor_index":target.descriptor_index,
            "requested_attach_cookie":p11scope_ebpf_common::attach_cookie(
                target.index, target.descriptor_index),
            "cookie_provenance":"userspace_requested","pin_id":target.object.0,
            "pin_key":{"device_major":pin_key.device.major,
                "device_minor":pin_key.device.minor,"inode":pin_key.inode},
            "pin_sha256":summary.sha256.to_string(),
            "fresh_pin_sha256":fresh_sha256,"abi":"Lp64"
        }))?;
    }
    let infos = owned_link_info_snapshot(&ids.programs)?;
    ensure!(infos.len() == ids.links.len());
    let mut role_counts = [0usize; 3];
    let mut instance_names = BTreeSet::new();
    for (position, (id, info)) in infos.iter().enumerate() {
        ensure!(ids.links.contains(id) && info.raw.id == *id);
        let (role, program) = if info.raw.prog_id == return_program {
            role_counts[0] += 1;
            ("return", "p11_return")
        } else if info.raw.prog_id == entry_program {
            role_counts[1] += 1;
            ("entry", "p11_entry")
        } else if let Some(name) = instance.get(&info.raw.prog_id) {
            role_counts[2] += 1;
            instance_names.insert(*name);
            ("instance", *name)
        } else {
            (
                "other",
                *lifecycle
                    .get(&info.raw.prog_id)
                    .context("unexpected non-static program in Detailed link census")?,
            )
        };
        if role == "instance" {
            // fentry/fexit hooks attach through bpf_tracing_prog_attach and
            // report a TRACING link (see the lifecycle comment below).
            ensure!(
                info.raw.type_ == bpf_link_type::BPF_LINK_TYPE_TRACING as u32,
                "Detailed instance hook link type differs from TRACING"
            );
        } else if role != "other" {
            ensure!(info.raw.type_ == bpf_link_type::BPF_LINK_TYPE_PERF_EVENT as u32);
        } else {
            // All three lifecycle hooks report a raw-tracepoint link. The
            // typed `task_newtask` is a tp_btf program (TRACING +
            // BPF_TRACE_RAW_TP), which the kernel attaches through
            // bpf_raw_tp_link_attach, not bpf_tracing_prog_attach: only
            // fentry/fexit/fmod_ret get a TRACING link. Measured on host 7.0
            // and every vng kernel 5.15.0-187..7.2.6.
            let expected = bpf_link_type::BPF_LINK_TYPE_RAW_TRACEPOINT as u32;
            ensure!(
                info.raw.type_ == expected,
                "Detailed lifecycle link type differs from retained attach role"
            );
        }
        evidence.registration_row(serde_json::json!({
            "kind":"kernel_link","phase":phase,"position":position,
            "link_id":id,"program_id":info.raw.prog_id,
            "type":info.raw.type_,"info_len":info.returned_len,"role":role,
            "program":program,
            "session_generation":witness.session_generation,
            "stats_map_id":witness.stats_map_id,"scope_pid":witness.scope_pid,
            "pid_filter_token":witness.pid_filter_token
        }))?;
    }
    // Hook attach is all-or-nothing (`InstanceTracking::start` detaches
    // every hook when any attach fails), so an attached session shows all
    // four instance programs exactly once; a refused session shows none.
    let expected_instance: BTreeSet<_> = session
        .proofs
        .instance()
        .active_program_names()
        .into_iter()
        .collect();
    ensure!(
        role_counts == [n, n, instance_expected]
            && infos.len() == 2 * n + 3 + instance_expected
            && (instance_expected == 0 || instance_names == expected_instance),
        "Detailed kernel per-program link census omitted a side, lifecycle or instance role"
    );
    Ok(())
}

fn task4_replay_registration(bytes: &[u8], offsets_bytes: &[u8], phase: &str) -> Result<()> {
    let rows = task4_jsonl(bytes)?;
    let offsets: Vec<serde_json::Value> = serde_json::from_slice(offsets_bytes)?;
    let n = offsets.len();
    ensure!(n > 0);
    let identity = phase == "second_attached";
    // Stage A continuity hooks add zero or four `instance` kernel rows per
    // group (all-or-nothing attach), so group sizes are data-dependent:
    // identity groups split on the recorded session generation, and every
    // group below proves its exact static + kernel + instance shape.
    let groups: Vec<_> = if identity {
        ensure!(n == 2);
        let split = rows
            .iter()
            .position(|row| row["session_generation"] == 2)
            .context("identity registration has no second generation")?;
        ensure!(split > 0 && split < rows.len());
        vec![
            (&rows[..split], "first_attached", 1_u64),
            (&rows[split..], "second_attached", 2_u64),
        ]
    } else {
        vec![(&rows[..], phase, 1_u64)]
    };
    let mut anchors = BTreeSet::new();
    let mut scopes = BTreeSet::new();
    let mut all_programs = BTreeSet::new();
    let mut all_links = BTreeSet::new();
    for (group, expected_phase, generation) in groups {
        // Kernel-row exactness is proven after classification below (the
        // instance tail is data-dependent); here only guard the split.
        ensure!(
            group.len() > 2 * n,
            "registration group shorter than its static rows"
        );
        let static_rows = &group[..2 * n];
        let kernel_rows = &group[2 * n..];
        let anchor = group[0]["stats_map_id"].as_u64().context("STATS map ID")?;
        let scope = group[0]["scope_pid"].as_u64().context("PID scope")?;
        ensure!(
            anchor > 0
                && anchor <= u32::MAX as u64
                && scope > 0
                && scope <= u32::MAX as u64
                && anchors.insert(anchor)
                && scopes.insert(scope)
        );
        let mut program_ids = BTreeMap::new();
        for (position, row) in static_rows.iter().enumerate() {
            let slot = position / 2;
            let (role, program) = if position % 2 == 0 {
                ("return", "p11_return")
            } else {
                ("entry", "p11_entry")
            };
            let program_id = row["program_id"]
                .as_u64()
                .context("registered program ID")?;
            let digest = row["pin_sha256"].as_str().context("pinned SHA-256")?;
            let fresh = row["fresh_pin_sha256"]
                .as_str()
                .context("fresh borrowed SHA-256")?;
            ensure!(
                digest.len() == 64
                    && digest
                        .bytes()
                        .all(|c| c.is_ascii_hexdigit() && !c.is_ascii_uppercase())
                    && digest == fresh
            );
            ensure!(
                row["kind"] == "static"
                    && row["phase"] == expected_phase
                    && row["position"] == position
                    && row["slot"] == slot
                    && row["role"] == role
                    && row["program"] == program
                    && row["dev"] == offsets[slot]["dev"]
                    && row["ino"] == offsets[slot]["ino"]
                    && row["offset"] == offsets[slot]["offset"]
                    && row["object"] == offsets[slot]["object"]
                    && row["pin_unchanged"] == true
                    && row["session_generation"] == generation
                    && row["stats_map_id"] == anchor
                    && row["scope_pid"] == scope
                    && row["pid_filter_token"] == 1
                    && row["descriptor_index"] == 0
                    && row["requested_attach_cookie"]
                        == p11scope_ebpf_common::attach_cookie(slot as u32, 0)
                    && row["cookie_provenance"] == "userspace_requested"
                    && row["pin_id"] == row["object"]
                    && row["pin_key"]["device_major"].as_u64().is_some()
                    && row["pin_key"]["device_minor"].as_u64().is_some()
                    && row["pin_key"]["inode"] == row["ino"]
                    && row["abi"] == "Lp64"
                    && program_id > 0,
                "Detailed retained static tuple or pin provenance differs from endpoint"
            );
            if let Some(prior) = program_ids.insert(role, program_id) {
                ensure!(prior == program_id);
            }
        }
        ensure!(program_ids.len() == 2 && program_ids["return"] != program_ids["entry"]);
        let mut link_ids = BTreeSet::new();
        let mut role_counts = [0usize; 3];
        let mut lifecycle = BTreeMap::new();
        let mut instance = BTreeMap::new();
        // The replay carries no kernel release, so it accepts exactly one of
        // the four complete hook sets (one program per variant slot).
        let hook_set = |copy, exec| {
            crate::attach::active_instance_programs(crate::attach::HookTargets { copy, exec })
                .iter()
                .map(|(name, _)| *name)
                .collect::<BTreeSet<_>>()
        };
        let legacy_names: BTreeSet<_> = crate::attach::INSTANCE_PROGRAMS
            .iter()
            .map(|(name, _)| *name)
            .collect();
        let mmap_names = hook_set(
            crate::attach::CopyVmaTarget::Legacy,
            crate::attach::ExecReleaseTarget::ExecMmap,
        );
        let ret_names = hook_set(
            crate::attach::CopyVmaTarget::FuncRet,
            crate::attach::ExecReleaseTarget::ExecMmRelease,
        );
        let ret_mmap_names = hook_set(
            crate::attach::CopyVmaTarget::FuncRet,
            crate::attach::ExecReleaseTarget::ExecMmap,
        );
        for (position, row) in kernel_rows.iter().enumerate() {
            let id = row["link_id"].as_u64().context("kernel link ID")?;
            let program_id = row["program_id"].as_u64().context("kernel program ID")?;
            let (role, program) = if program_id == program_ids["return"] {
                role_counts[0] += 1;
                ("return", "p11_return")
            } else if program_id == program_ids["entry"] {
                role_counts[1] += 1;
                ("entry", "p11_entry")
            } else {
                let name = row["program"].as_str().context("non-static program")?;
                if legacy_names.contains(name)
                    || mmap_names.contains(name)
                    || ret_names.contains(name)
                    || ret_mmap_names.contains(name)
                {
                    ensure!(instance.insert(name, program_id).is_none());
                    role_counts[2] += 1;
                    ("instance", name)
                } else {
                    ensure!(lifecycle.insert(name, program_id).is_none());
                    ("other", name)
                }
            };
            let kind = match role {
                "return" | "entry" => bpf_link_type::BPF_LINK_TYPE_PERF_EVENT as u64,
                "other" => bpf_link_type::BPF_LINK_TYPE_RAW_TRACEPOINT as u64,
                "instance" => bpf_link_type::BPF_LINK_TYPE_TRACING as u64,
                _ => unreachable!(),
            };
            ensure!(
                row["kind"] == "kernel_link"
                    && row["phase"] == expected_phase
                    && row["position"] == position
                    && id > 0
                    && link_ids.insert(id)
                    && row["role"] == role
                    && row["program"] == program
                    && row["type"] == kind
                    && row["info_len"]
                        .as_u64()
                        .is_some_and(|len| (12..=64).contains(&len))
                    && row["session_generation"] == generation
                    && row["stats_map_id"] == anchor
                    && row["scope_pid"] == scope
                    && row["pid_filter_token"] == 1,
                "Detailed borrowed-FD kernel link census changed"
            );
        }
        // Hook attach is all-or-nothing, so a group carries zero or four
        // instance rows naming one full hook set exactly once; the kernel
        // tail length is exact, never a lower bound.
        let instance_count = role_counts[2];
        let observed_instance: BTreeSet<_> = instance.keys().copied().collect();
        ensure!(
            role_counts[0] == n
                && role_counts[1] == n
                && kernel_rows.len() == 2 * n + 3 + instance_count
                && lifecycle.keys().copied().collect::<BTreeSet<_>>()
                    == BTreeSet::from(["sched_process_exec", "sched_process_exit", "task_newtask"])
                && (instance_count == 0 || instance_count == 4)
                && (instance_count == 0
                    || observed_instance == legacy_names
                    || observed_instance == mmap_names
                    || observed_instance == ret_names
                    || observed_instance == ret_mmap_names)
        );
        let group_programs: BTreeSet<_> = program_ids
            .values()
            .copied()
            .chain(lifecycle.values().copied())
            .chain(instance.values().copied())
            .collect();
        ensure!(
            group_programs.len() == 5 + instance_count
                && all_programs.is_disjoint(&group_programs)
                && all_links.is_disjoint(&link_ids)
        );
        all_programs.extend(group_programs);
        all_links.extend(link_ids);
    }
    Ok(())
}

#[test]
fn task4_detailed_registration_rejects_missing_tail_entry_and_kernel_link() -> Result<()> {
    let offsets = serde_json::to_vec(&vec![
        serde_json::json!({"object":0,"dev":1,"ino":2,"offset":100}),
        serde_json::json!({"object":0,"dev":1,"ino":2,"offset":200}),
    ])?;
    let mut rows = Vec::new();
    for slot in 0..2_u64 {
        for (role, program, program_id) in
            [("return", "p11_return", 10), ("entry", "p11_entry", 11)]
        {
            rows.push(serde_json::json!({
                "kind":"static","phase":"attached","position":rows.len(),
                "slot":slot,"role":role,"program":program,"program_id":program_id,
                "object":0,"dev":1,"ino":2,"offset":100+100*slot,"pin_unchanged":true,
                "session_generation":1,"stats_map_id":21,"scope_pid":77,
                "pid_filter_token":1,"descriptor_index":0,
                "requested_attach_cookie":slot,"cookie_provenance":"userspace_requested",
                "pin_id":0,"pin_key":{"device_major":0,"device_minor":1,"inode":2},
                "pin_sha256":"aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa",
                "fresh_pin_sha256":"aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa",
                "abi":"Lp64"
            }));
        }
    }
    for (position, program_id) in [10, 10, 11, 11].into_iter().enumerate() {
        rows.push(serde_json::json!({
            "kind":"kernel_link","phase":"attached","position":position,
            "link_id":position+100,"program_id":program_id,
            "type":bpf_link_type::BPF_LINK_TYPE_PERF_EVENT as u32,"info_len":32,
            "role":if program_id == 10 {"return"} else {"entry"},
            "program":if program_id == 10 {"p11_return"} else {"p11_entry"},
            "session_generation":1,"stats_map_id":21,"scope_pid":77,
            "pid_filter_token":1
        }));
    }
    for (index, program) in ["sched_process_exec", "sched_process_exit", "task_newtask"]
        .into_iter()
        .enumerate()
    {
        rows.push(serde_json::json!({
            "kind":"kernel_link","phase":"attached","position":index+4,
            "link_id":index+104,"program_id":index+20,
            "type":bpf_link_type::BPF_LINK_TYPE_RAW_TRACEPOINT as u32,
            "info_len":32,
            "role":"other","program":program,
            "session_generation":1,"stats_map_id":21,"scope_pid":77,
            "pid_filter_token":1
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
    task4_replay_registration(&encode(&rows)?, &offsets, "attached")?;
    let mut missing = rows.clone();
    missing.remove(3);
    assert!(task4_replay_registration(&encode(&missing)?, &offsets, "attached").is_err());
    let mut missing = rows.clone();
    missing.remove(7);
    assert!(task4_replay_registration(&encode(&missing)?, &offsets, "attached").is_err());
    for (key, replacement) in [
        ("requested_attach_cookie", serde_json::json!(2)),
        (
            "pin_sha256",
            serde_json::json!("bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb"),
        ),
        ("abi", serde_json::json!("Ilp32")),
        ("session_generation", serde_json::json!(2)),
        ("stats_map_id", serde_json::json!(22)),
    ] {
        let mut changed = rows.clone();
        changed[0][key] = replacement;
        assert!(
            task4_replay_registration(&encode(&changed)?, &offsets, "attached").is_err(),
            "registration accepted a changed {key}"
        );
    }
    Ok(())
}

/// Synthetic n=2 `attached`-shaped registration rows: 4 static + 4
/// return/entry + 3 lifecycle kernel rows, plus the 4 continuity `instance`
/// kernel rows when `instance` is set. Row shapes mirror
/// `task4_record_registration`; `id_shift` keeps program/link IDs disjoint
/// across identity groups.
fn task4_synthetic_attached_rows(
    phase: &str,
    generation: u64,
    anchor: u64,
    scope: u64,
    id_shift: u64,
    instance: bool,
) -> Vec<serde_json::Value> {
    let mut rows = Vec::new();
    for slot in 0..2_u64 {
        for (role, program, program_id) in
            [("return", "p11_return", 10), ("entry", "p11_entry", 11)]
        {
            rows.push(serde_json::json!({
                "kind":"static","phase":phase,"position":rows.len(),
                "slot":slot,"role":role,"program":program,"program_id":program_id + id_shift,
                "object":0,"dev":1,"ino":2,"offset":100+100*slot,"pin_unchanged":true,
                "session_generation":generation,"stats_map_id":anchor,"scope_pid":scope,
                "pid_filter_token":1,"descriptor_index":0,
                "requested_attach_cookie":slot,"cookie_provenance":"userspace_requested",
                "pin_id":0,"pin_key":{"device_major":0,"device_minor":1,"inode":2},
                "pin_sha256":"aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa",
                "fresh_pin_sha256":"aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa",
                "abi":"Lp64"
            }));
        }
    }
    let mut kernel = vec![
        (
            10,
            "return",
            "p11_return",
            bpf_link_type::BPF_LINK_TYPE_PERF_EVENT as u32,
        ),
        (
            10,
            "return",
            "p11_return",
            bpf_link_type::BPF_LINK_TYPE_PERF_EVENT as u32,
        ),
        (
            11,
            "entry",
            "p11_entry",
            bpf_link_type::BPF_LINK_TYPE_PERF_EVENT as u32,
        ),
        (
            11,
            "entry",
            "p11_entry",
            bpf_link_type::BPF_LINK_TYPE_PERF_EVENT as u32,
        ),
        (
            20,
            "other",
            "sched_process_exec",
            bpf_link_type::BPF_LINK_TYPE_RAW_TRACEPOINT as u32,
        ),
        (
            21,
            "other",
            "sched_process_exit",
            bpf_link_type::BPF_LINK_TYPE_RAW_TRACEPOINT as u32,
        ),
        (
            22,
            "other",
            "task_newtask",
            bpf_link_type::BPF_LINK_TYPE_RAW_TRACEPOINT as u32,
        ),
    ];
    if instance {
        kernel.extend([
            (
                30,
                "instance",
                "p11_inst_vma_map",
                bpf_link_type::BPF_LINK_TYPE_TRACING as u32,
            ),
            (
                31,
                "instance",
                "p11_inst_vma_unmap",
                bpf_link_type::BPF_LINK_TYPE_TRACING as u32,
            ),
            (
                32,
                "instance",
                "p11_inst_vma_copy",
                bpf_link_type::BPF_LINK_TYPE_TRACING as u32,
            ),
            (
                33,
                "instance",
                "p11_image_exec_release",
                bpf_link_type::BPF_LINK_TYPE_TRACING as u32,
            ),
        ]);
    }
    for (position, (program_id, role, program, kind)) in kernel.into_iter().enumerate() {
        rows.push(serde_json::json!({
            "kind":"kernel_link","phase":phase,"position":position,
            "link_id":position as u64 + 100 + id_shift,
            "program_id":program_id + id_shift,
            "type":kind,"info_len":32,
            "role":role,"program":program,
            "session_generation":generation,"stats_map_id":anchor,"scope_pid":scope,
            "pid_filter_token":1
        }));
    }
    rows
}

#[test]
fn task4_detailed_registration_accepts_instance_tail_and_rejects_mistakes() -> Result<()> {
    let offsets = serde_json::to_vec(&vec![
        serde_json::json!({"object":0,"dev":1,"ino":2,"offset":100}),
        serde_json::json!({"object":0,"dev":1,"ino":2,"offset":200}),
    ])?;
    let encode = |rows: &[serde_json::Value]| -> Result<Vec<u8>> {
        let mut bytes = Vec::new();
        for row in rows {
            serde_json::to_writer(&mut bytes, row)?;
            bytes.push(b'\n');
        }
        Ok(bytes)
    };
    // Hook-free shape (k=0) still accepted.
    let plain = task4_synthetic_attached_rows("attached", 1, 21, 77, 0, false);
    task4_replay_registration(&encode(&plain)?, &offsets, "attached")?;
    // Instance tail (k=4) accepted. Instance rows sit at global 11..15
    // (4 static + 7 return/entry/lifecycle kernel rows first).
    let hooked = task4_synthetic_attached_rows("attached", 1, 21, 77, 0, true);
    task4_replay_registration(&encode(&hooked)?, &offsets, "attached")?;
    // Partial tail (k=3): rejected.
    let mut partial = hooked.clone();
    partial.remove(hooked.len() - 1);
    assert!(task4_replay_registration(&encode(&partial)?, &offsets, "attached").is_err());
    // Wrong link type on an instance row: rejected.
    let mut changed = hooked.clone();
    changed[11]["type"] = serde_json::json!(bpf_link_type::BPF_LINK_TYPE_PERF_EVENT as u32);
    assert!(task4_replay_registration(&encode(&changed)?, &offsets, "attached").is_err());
    // Unknown instance program: rejected.
    let mut changed = hooked.clone();
    changed[11]["program"] = serde_json::json!("p11_inst_evil");
    assert!(task4_replay_registration(&encode(&changed)?, &offsets, "attached").is_err());
    // Duplicated instance program name: rejected.
    let mut changed = hooked.clone();
    changed[12]["program"] = changed[11]["program"].clone();
    assert!(task4_replay_registration(&encode(&changed)?, &offsets, "attached").is_err());
    // Identity split with instance tails in both groups (30 rows): accepted.
    let mut identity = task4_synthetic_attached_rows("first_attached", 1, 21, 77, 0, true);
    identity.extend(task4_synthetic_attached_rows(
        "second_attached",
        2,
        22,
        78,
        1000,
        true,
    ));
    task4_replay_registration(&encode(&identity)?, &offsets, "second_attached")?;
    // Tampered generation boundary: rejected.
    let mut changed = identity.clone();
    changed[hooked.len()]["session_generation"] = serde_json::json!(1);
    assert!(task4_replay_registration(&encode(&changed)?, &offsets, "second_attached").is_err());
    // The 7.3+ hook set swaps only the exec-release program: accepted.
    let mut mmap = hooked.clone();
    mmap[14]["program"] = serde_json::json!("p11_image_mmap_release");
    task4_replay_registration(&encode(&mmap)?, &offsets, "attached")?;
    // Both variants at once (five rows): rejected.
    let mut both = mmap.clone();
    let mut extra = mmap[14].clone();
    extra["program"] = serde_json::json!("p11_image_exec_release");
    extra["position"] = serde_json::json!(both.len());
    extra["link_id"] = serde_json::json!(both.len() as u64 + 100);
    extra["program_id"] = serde_json::json!(both.len() as u64 + 21);
    both.push(extra);
    assert!(task4_replay_registration(&encode(&both)?, &offsets, "attached").is_err());
    // Four rows mixing both variants for a stable hook: rejected.
    let mut mixed = hooked.clone();
    mixed[11]["program"] = serde_json::json!("p11_image_mmap_release");
    assert!(task4_replay_registration(&encode(&mixed)?, &offsets, "attached").is_err());
    // The ret copy set swaps only the copy program: accepted, alone and
    // with the 7.3+ exec-release program.
    for exec in ["p11_image_exec_release", "p11_image_mmap_release"] {
        let mut ret = hooked.clone();
        ret[13]["program"] = serde_json::json!("p11_inst_vma_retcopy");
        ret[14]["program"] = serde_json::json!(exec);
        task4_replay_registration(&encode(&ret)?, &offsets, "attached")?;
    }
    // Both copy variants at once (five rows): rejected.
    let mut both_copy = hooked.clone();
    both_copy[13]["program"] = serde_json::json!("p11_inst_vma_retcopy");
    let mut extra_copy = hooked[13].clone();
    extra_copy["program"] = serde_json::json!("p11_inst_vma_copy");
    extra_copy["position"] = serde_json::json!(both_copy.len());
    extra_copy["link_id"] = serde_json::json!(both_copy.len() as u64 + 100);
    extra_copy["program_id"] = serde_json::json!(both_copy.len() as u64 + 21);
    both_copy.push(extra_copy);
    assert!(task4_replay_registration(&encode(&both_copy)?, &offsets, "attached").is_err());
    // Four rows with an exec variant in the copy slot: rejected.
    let mut mixed_copy = hooked.clone();
    mixed_copy[13]["program"] = serde_json::json!("p11_image_mmap_release");
    assert!(task4_replay_registration(&encode(&mixed_copy)?, &offsets, "attached").is_err());
    Ok(())
}

#[test]
fn task4_optional_perf_availability_rejects_unobserved_cookie() -> Result<()> {
    let mut rows = vec![
        serde_json::json!({"role":"lifecycle"}),
        serde_json::json!({"role":"lifecycle"}),
        serde_json::json!({
            "role":"entry",
            "kernel_perf_detail":{"capability":"base_only_5_15"},
            "kernel_perf_availability":{
                "type":null,"offset":null,"cookie":null,"reason":"base_only_info_len_32"
            }
        }),
    ];
    let encode = |rows: &[serde_json::Value]| -> Result<Vec<u8>> {
        let mut bytes = Vec::new();
        for row in rows {
            serde_json::to_writer(&mut bytes, row)?;
            bytes.push(b'\n');
        }
        Ok(bytes)
    };
    task4_replay_link_availability(&encode(&rows)?)?;
    rows[2]["kernel_perf_availability"]["cookie"] = serde_json::json!(17);
    assert!(task4_replay_link_availability(&encode(&rows)?).is_err());
    rows[2]["kernel_perf_availability"]["cookie"] = serde_json::Value::Null;
    rows[2]["kernel_perf_availability"]["reason"] = serde_json::json!("kernel_layout_5_15");
    assert!(task4_replay_link_availability(&encode(&rows)?).is_err());
    Ok(())
}
