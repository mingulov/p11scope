
#[test]
fn task4_resource_samples_allow_only_documented_attach_raise() -> Result<()> {
    let sample = |phase: &str, count: u64, soft: u64, hard: u64, time: u64| {
        serde_json::json!({
            "phase":phase,"fd_count":count,"soft":soft,"hard":hard,
            "timestamp_ns":time.to_string()
        })
    };
    let raised = vec![
        sample("baseline", 10, 8192, 524_288, 1),
        sample("post_attach", 4230, 524_288, 524_288, 2),
        sample("pre_detach", 4230, 524_288, 524_288, 3),
    ];
    task4_validate_resource_samples("detailed", &raised)?;
    task4_validate_resource_samples("highslot-exit", &raised)?;
    let mut exec = raised.clone();
    exec.insert(2, sample("post_rebind", 4230, 524_288, 524_288, 3));
    exec[3]["timestamp_ns"] = serde_json::json!("4");
    task4_validate_resource_samples("highslot-exec", &exec)?;

    let mut unchanged = raised.clone();
    unchanged[1]["soft"] = serde_json::json!(8192);
    unchanged[2]["soft"] = serde_json::json!(8192);
    task4_validate_resource_samples("detailed", &unchanged)?;
    task4_validate_resource_samples("inventory", &unchanged)?;
    assert!(task4_validate_resource_samples("inventory", &raised).is_err());

    let mut changed = raised.clone();
    changed[1]["soft"] = serde_json::json!(16_384);
    assert!(task4_validate_resource_samples("detailed", &changed).is_err());
    changed = raised.clone();
    changed[1]["hard"] = serde_json::json!(600_000);
    assert!(task4_validate_resource_samples("detailed", &changed).is_err());
    changed = raised.clone();
    changed[2]["soft"] = serde_json::json!(8192);
    assert!(task4_validate_resource_samples("detailed", &changed).is_err());
    changed = exec.clone();
    changed[2]["soft"] = serde_json::json!(8192);
    assert!(task4_validate_resource_samples("highslot-exec", &changed).is_err());
    changed = raised.clone();
    changed[1]["fd_count"] = serde_json::json!(524_289);
    assert!(task4_validate_resource_samples("detailed", &changed).is_err());
    changed = raised.clone();
    changed[2]["timestamp_ns"] = serde_json::json!("1");
    assert!(task4_validate_resource_samples("detailed", &changed).is_err());
    assert!(task4_validate_resource_samples("detailed", &raised[..2]).is_err());
    changed = raised;
    changed.swap(1, 2);
    assert!(task4_validate_resource_samples("detailed", &changed).is_err());
    Ok(())
}

#[test]
fn task4_highslot_replay_requires_old_worker_start_and_new_image() -> Result<()> {
    let offsets = serde_json::to_vec(
        &(0..2_049)
            .map(|slot| {
                serde_json::json!({
                    "dev":1,"ino":2,"offset":slot*8
                })
            })
            .collect::<Vec<_>>(),
    )?;
    let lines = |rows: &[serde_json::Value]| -> Result<Vec<u8>> {
        let mut bytes = Vec::new();
        for row in rows {
            serde_json::to_writer(&mut bytes, row)?;
            bytes.push(b'\n');
        }
        Ok(bytes)
    };
    for (case, rv) in [("highslot-exit", 0_u64), ("highslot-exec", 5)] {
        let input = rv.wrapping_sub(2048);
        let ledger = lines(&[
            serde_json::json!({"kind":"barrier","phase":"pre_go","reply":"READY 77"}),
            serde_json::json!({"kind":"barrier","phase":"after_go","reply":"GO 77"}),
            serde_json::json!({"kind":"barrier","phase":"old_held","reply":"WORKER 2048 78"}),
            serde_json::json!({"kind":"call","phase":"successor_completed","position":0,
                "slot":2048,"input":input,"rv":rv,"reply":format!("RETURNED 2048 {input} {rv}")}),
        ])?;
        let image = serde_json::json!({"task_cookie":1,"exec_id":if rv==5 {1} else {0}});
        let mut raw = vec![serde_json::json!({
            "kind":"call","phase":"successor_completed","position":0,"slot":2048,"rv":rv,
            "event_type":event_type::CALL,"pid_tgid":(77_u64<<32)|77,"image":image,
            "dev":1,"ino":2,"offset":2048*8,"ts_ns":10,"duration_ns":1
        })];
        for (phase, entered, returned, starts, outstanding, abandoned, has_rv) in [
            ("before_go", 0_u64, 0_u64, 0_u64, 0_u64, 0_u64, false),
            ("old_held", 1, 0, 1, 1, 0, false),
            ("old_cleaned_before_rebind", 1, 0, 0, 0, 1, false),
            ("successor_completed", 2, 1, 0, 0, 1, true),
            ("terminal", 2, 1, 0, 0, 1, true),
        ] {
            let held = if phase == "old_held" {
                serde_json::json!({
                    "slot":2048,"pid_tgid":(77_u64<<32)|78,"ts_ns":5,
                    "image":{"task_cookie":1,"exec_id":0}
                })
            } else {
                serde_json::Value::Null
            };
            raw.push(
                serde_json::json!({"kind":"state","phase":phase,"starts":starts,
                "owner_outstanding":outstanding,"abandoned":abandoned,
                "rv_rows":u64::from(has_rv),"held_start":held}),
            );
            for slot in 0..2_049 {
                let selected = slot == 2_048;
                raw.push(serde_json::json!({"kind":"stats","phase":phase,"slot":slot,
                    "entered":if selected {entered} else {0},
                    "returned":if selected {returned} else {0},
                    "errors":if selected && has_rv && rv==5 {1} else {0},
                    "unreturned":if selected {entered-returned} else {0},
                    "in_flight":if selected {starts} else {0}}));
            }
            if has_rv {
                raw.push(
                    serde_json::json!({"kind":"rv","phase":phase,"slot":2048,"rv":rv,"count":1}),
                );
            }
        }
        raw.push(task4_synthetic_terminal(1));
        let rv_label = pkcs11_types::CkRv(rv).to_string();
        let rv_label = rv_label.split(" (").next().unwrap_or(&rv_label);
        let rendered = format!("owned_2048 -> {rv_label} \n");
        ensure!(
            task4_replay_files(case, &ledger, &lines(&raw)?, rendered.as_bytes(), &offsets)?
                == (1, 1)
        );
        raw.iter_mut()
            .find(|row| row["kind"] == "state" && row["phase"] == "old_cleaned_before_rebind")
            .context("cleaned state")?["held_start"] = serde_json::json!({"slot":2048});
        assert!(
            task4_replay_files(case, &ledger, &lines(&raw)?, rendered.as_bytes(), &offsets)
                .is_err()
        );
    }
    Ok(())
}

fn task4_jsonl(bytes: &[u8]) -> Result<Vec<serde_json::Value>> {
    ensure!(bytes.len() <= TASK4_FILE_LIMIT && bytes.last() == Some(&b'\n'));
    bytes
        .split(|byte| *byte == b'\n')
        .filter(|line| !line.is_empty())
        .map(|line| serde_json::from_slice(line).map_err(anyhow::Error::from))
        .collect()
}

fn task4_inventory_repeats(endpoints: usize) -> Vec<u32> {
    if endpoints == 2_112 {
        return vec![511, 512, 999, 2_047, 2_048, 2_111];
    }
    let mut ids = Vec::new();
    for id in [
        0,
        endpoints.saturating_sub(1),
        511,
        512,
        999,
        2_047,
        2_048,
        2_111,
    ] {
        if id < endpoints && !ids.contains(&(id as u32)) {
            ids.push(id as u32);
        }
    }
    ids
}

fn task4_replay_links(bytes: &[u8], offsets_bytes: &[u8]) -> Result<()> {
    let links = task4_jsonl(bytes)?;
    let offsets: Vec<serde_json::Value> = serde_json::from_slice(offsets_bytes)?;
    ensure!(
        links.len() == offsets.len() + 2,
        "Inventory link receipt cardinality changed"
    );
    let mut link_ids = BTreeSet::new();
    let mut role_programs = BTreeMap::new();
    let mut entry_capability = None;
    for (position, row) in links.iter().enumerate() {
        ensure!(row["position"].as_u64() == Some(position as u64));
        let common = &row["kernel_common"];
        let link_id = u32::try_from(common["link_id"].as_u64().context("link ID")?)?;
        let program_id = u32::try_from(common["program_id"].as_u64().context("program ID")?)?;
        let info_len = u32::try_from(common["info_len"].as_u64().context("link info length")?)?;
        ensure!(link_id != 0 && program_id != 0 && link_ids.insert(link_id));
        ensure!((12..=64).contains(&info_len));
        let request = &row["userspace_requested"];
        ensure!(request["source"] == "retained_inventory_attach_request");
        if position < 2 {
            let name = if position == 0 {
                "sched_process_exec"
            } else {
                "sched_process_exit"
            };
            ensure!(
                row["role"] == "lifecycle"
                    && row.get("kernel_perf_detail").is_none()
                    && common["type"].as_u64()
                        == Some(bpf_link_type::BPF_LINK_TYPE_RAW_TRACEPOINT as u64)
                    && request["program"] == name
                    && request["tracepoint"] == name
            );
            role_programs.insert(name, program_id);
        } else {
            let slot = position - 2;
            let physical = &offsets[slot];
            let cookie = 0x5055_5347_0000_0000_u64 | slot as u64;
            ensure!(
                row["role"] == "entry"
                    && row["slot"].as_u64() == Some(slot as u64)
                    && common["type"].as_u64()
                        == Some(bpf_link_type::BPF_LINK_TYPE_PERF_EVENT as u64)
                    && request["program"] == "p11_usage_entry_lp64"
                    && request["object_id"].as_u64() == Some(0)
                    && request["dev"] == physical["dev"]
                    && request["ino"] == physical["ino"]
                    && request["offset"] == physical["offset"]
                    && request["cookie"].as_u64() == Some(cookie)
                    && request["abi"] == "Lp64"
                    && request["pin_unchanged"] == true,
                "Inventory userspace request differs from physical fixture slot {slot}"
            );
            if let Some(previous) = role_programs.insert("entry", program_id) {
                ensure!(previous == program_id, "Inventory entry program ID changed");
            }
            let detail = &row["kernel_perf_detail"];
            let capability = detail["capability"]
                .as_str()
                .context("perf detail capability")?;
            if let Some(previous) = entry_capability {
                ensure!(
                    previous == capability,
                    "Inventory link capability changed within case"
                );
            } else {
                entry_capability = Some(capability);
            }
            let expected_len = match capability {
                "base_only_5_15" => {
                    ensure!(detail.as_object().is_some_and(|object| object.len() == 1));
                    32
                }
                "partial_type_offset" => {
                    ensure!(
                        detail.as_object().is_some_and(|object| object.len() == 3)
                            && detail["type"].as_u64()
                                == Some(bpf_perf_event_type::BPF_PERF_EVENT_UPROBE as u64)
                            && detail["offset"] == physical["offset"]
                    );
                    48
                }
                "full_type_offset_cookie" => {
                    ensure!(
                        detail.as_object().is_some_and(|object| object.len() == 4)
                            && detail["type"].as_u64()
                                == Some(bpf_perf_event_type::BPF_PERF_EVENT_UPROBE as u64)
                            && detail["offset"] == physical["offset"]
                            && detail["cookie"].as_u64() == Some(cookie)
                    );
                    64
                }
                other => bail!("unknown Inventory perf detail capability {other}"),
            };
            ensure!(info_len == expected_len);
        }
    }
    ensure!(role_programs.len() == 3 && entry_capability.is_some());
    let unique_programs: BTreeSet<_> = role_programs.values().copied().collect();
    ensure!(
        unique_programs.len() == 3,
        "Inventory role program IDs overlap"
    );
    Ok(())
}

fn task4_perf_availability(detail: &serde_json::Value) -> Result<serde_json::Value> {
    Ok(
        match detail["capability"].as_str().context("perf capability")? {
            "base_only_5_15" => serde_json::json!({
                "type":null,"offset":null,"cookie":null,"reason":"base_only_info_len_32"
            }),
            "partial_type_offset" => serde_json::json!({
                "type":detail["type"],"offset":detail["offset"],
                "cookie":null,"reason":"cookie_not_returned_len_48"
            }),
            "full_type_offset_cookie" => serde_json::json!({
                "type":detail["type"],"offset":detail["offset"],
                "cookie":detail["cookie"],"reason":null
            }),
            other => bail!("unknown perf capability {other}"),
        },
    )
}

fn task4_replay_link_availability(bytes: &[u8]) -> Result<()> {
    for (position, row) in task4_jsonl(bytes)?.iter().enumerate() {
        if position < 2 {
            ensure!(row.get("kernel_perf_availability").is_none());
        } else {
            ensure!(
                row["kernel_perf_availability"]
                    == task4_perf_availability(&row["kernel_perf_detail"])?,
                "Inventory optional perf availability differs from observed capability"
            );
        }
    }
    Ok(())
}

fn task4_replay_identity_links(bytes: &[u8], offsets_bytes: &[u8]) -> Result<()> {
    let rows = task4_jsonl(bytes)?;
    let offsets: Vec<serde_json::Value> = serde_json::from_slice(offsets_bytes)?;
    ensure!(rows.len() == 4 && offsets.len() == 2);
    let mut ids = BTreeSet::new();
    let mut roles = BTreeMap::new();
    for (position, row) in rows.iter().enumerate() {
        let common = &row["kernel_common"];
        let link_id = common["link_id"].as_u64().context("identity link ID")?;
        let program_id = common["program_id"]
            .as_u64()
            .context("identity program ID")?;
        ensure!(
            row["position"].as_u64() == Some(position as u64)
                && link_id > 0
                && program_id > 0
                && ids.insert(link_id),
            "identity link ordering or uniqueness changed"
        );
        let requested = &row["userspace_requested"];
        ensure!(requested["source"] == "retained_inventory_attach_request");
        if position < 2 {
            let name = if position == 0 {
                "sched_process_exec"
            } else {
                "sched_process_exit"
            };
            ensure!(
                row["role"] == "lifecycle"
                    && common["type"].as_u64()
                        == Some(bpf_link_type::BPF_LINK_TYPE_RAW_TRACEPOINT as u64)
                    && requested["program"] == name
                    && requested["tracepoint"] == name
                    && row.get("kernel_perf_detail").is_none()
                    && row.get("kernel_perf_availability").is_none()
            );
            roles.insert(name, program_id);
        } else {
            let slot = position - 2;
            let physical = &offsets[slot];
            let cookie = 0x5055_5347_0000_0000_u64 | slot as u64;
            ensure!(
                row["role"] == "entry"
                    && row["slot"].as_u64() == Some(slot as u64)
                    && common["type"].as_u64()
                        == Some(bpf_link_type::BPF_LINK_TYPE_PERF_EVENT as u64)
                    && requested["program"] == "p11_usage_entry_lp64"
                    && requested["object_id"] == physical["object"]
                    && requested["dev"] == physical["dev"]
                    && requested["ino"] == physical["ino"]
                    && requested["offset"] == physical["offset"]
                    && requested["cookie"].as_u64() == Some(cookie)
                    && requested["pin_unchanged"] == true
                    && row["kernel_perf_availability"]
                        == task4_perf_availability(&row["kernel_perf_detail"])?,
                "identity Inventory link differs from physical pin"
            );
            if let Some(prior) = roles.insert("entry", program_id) {
                ensure!(prior == program_id);
            }
        }
    }
    ensure!(roles.len() == 3 && roles.values().copied().collect::<BTreeSet<_>>().len() == 3);
    Ok(())
}

fn task4_replay_identity_receipt(
    receipt_bytes: &[u8],
    offsets_bytes: &[u8],
    original: &[u8],
    copy: &[u8],
) -> Result<()> {
    ensure!(
        original == copy && !original.is_empty(),
        "identity fixture bytes differ"
    );
    let receipt: serde_json::Value = serde_json::from_slice(receipt_bytes)?;
    let offsets: Vec<serde_json::Value> = serde_json::from_slice(offsets_bytes)?;
    ensure!(
        offsets.len() == 2
            && receipt["schema"].as_u64() == Some(2)
            && receipt["mode"] == "alias_equal_bytes_distinct_inode"
            && receipt["alias_pair"] == serde_json::json!(["owned_0", "owned_alias_0"])
            && receipt["alias_pair_source"] == "elf_defined_symbols"
            && receipt["equal_bytes"] == true
            && receipt["distinct_inode"] == true
    );
    let a = &receipt["original"];
    let b = &receipt["copy"];
    let digest = task4_hash(original);
    for (role, object) in [("original", a), ("copy", b)] {
        let slot = object["slot"].as_u64().context("identity slot")? as usize;
        let physical = offsets.get(slot).context("identity slot outside offsets")?;
        ensure!(
            object["object"] == physical["object"]
                && object["dev"] == physical["dev"]
                && object["ino"] == physical["ino"]
                && object["offset"] == physical["offset"]
                && object["names"] == physical["names"]
                && object["sha256"] == digest
                && object["abi"] == "Lp64"
                && object["pin_key"]["inode"] == object["ino"]
                && object["pin_key"]["device_major"].as_u64().is_some()
                && object["pin_key"]["device_minor"].as_u64().is_some(),
            "identity archive receipt does not join live pin/offset facts"
        );
        ensure!(
            object["names"] == serde_json::json!(["C_Finalize", "C_Initialize"])
                && object["table"]["version"] == serde_json::json!([2, 40])
                && object["table"]["linkage"] == "interface"
                && object["table"]["ordinal_names"]
                    == serde_json::json!(["C_Initialize", "C_Finalize"])
                && object["table"]["ordinal_offsets"]
                    == serde_json::json!([object["offset"], object["offset"]])
                && object["process_view"]["role"] == role
                && object["process_view"]["pid"]
                    .as_u64()
                    .is_some_and(|pid| pid > 0)
                && object["process_view"]["admitted_ns"]
                    .as_u64()
                    .is_some_and(|ns| ns > 0)
                && object["process_view"]["mount_namespace"]["device"]
                    .as_u64()
                    .is_some()
                && object["process_view"]["mount_namespace"]["inode"]
                    .as_u64()
                    .is_some()
                && object["process_view"]["retained_checks"]
                    == serde_json::json!({"post_scan":true,"pre_go":true,"after_calls":true}),
            "identity table or retained process view receipt missing"
        );
    }
    ensure!(
        a["slot"] != b["slot"]
            && a["object"] != b["object"]
            && a["process_view"]["pid"] != b["process_view"]["pid"]
            && (a["dev"] != b["dev"] || a["ino"] != b["ino"])
            && a["offset"] == b["offset"]
            && a["names"] == b["names"],
        "identity alias or distinct-inode claim is false"
    );
    Ok(())
}

#[test]
fn task4_identity_receipt_rejects_false_alias_and_inode_collapse() -> Result<()> {
    let bytes = b"identical ELF bytes";
    let offsets = serde_json::to_vec(&vec![
        serde_json::json!({"slot":0,"object":0,"dev":1,"ino":10,"offset":99,
            "names":["C_Finalize","C_Initialize"]}),
        serde_json::json!({"slot":1,"object":1,"dev":1,"ino":11,"offset":99,
            "names":["C_Finalize","C_Initialize"]}),
    ])?;
    let digest = task4_hash(bytes);
    let object = |slot: u32, ino: u64, role: &str, pid: u32| {
        serde_json::json!({
            "slot":slot,"object":slot,"dev":1,"ino":ino,"offset":99,
            "names":["C_Finalize","C_Initialize"],"sha256":digest,"abi":"Lp64",
            "pin_key":{"device_major":0,"device_minor":1,"inode":ino},
            "table":{"version":[2,40],"linkage":"interface",
                "ordinal_names":["C_Initialize","C_Finalize"],"ordinal_offsets":[99,99]},
            "process_view":{"role":role,"pid":pid,"mount_namespace":{"device":4,"inode":5},
                "admitted_ns":100,"retained_checks":{
                    "post_scan":true,"pre_go":true,"after_calls":true}}
        })
    };
    let mut receipt = serde_json::json!({
        "schema":2,"mode":"alias_equal_bytes_distinct_inode",
        "alias_pair":["owned_0","owned_alias_0"],
        "alias_pair_source":"elf_defined_symbols",
        "equal_bytes":true,"distinct_inode":true,
        "original":object(0,10,"original",101),
        "copy":object(1,11,"copy",102)
    });
    task4_replay_identity_receipt(&serde_json::to_vec(&receipt)?, &offsets, bytes, bytes)?;
    receipt["original"]["names"] = serde_json::json!(["C_Initialize"]);
    assert!(
        task4_replay_identity_receipt(&serde_json::to_vec(&receipt)?, &offsets, bytes, bytes)
            .is_err()
    );
    receipt["original"]["names"] = serde_json::json!(["C_Finalize", "C_Initialize"]);
    receipt["copy"]["ino"] = serde_json::json!(10);
    assert!(
        task4_replay_identity_receipt(&serde_json::to_vec(&receipt)?, &offsets, bytes, bytes)
            .is_err()
    );
    Ok(())
}

#[test]
fn task4_identity_inventory_replay_rejects_wrong_physical_join() -> Result<()> {
    let offsets = serde_json::to_vec(&vec![
        serde_json::json!({"slot":0,"object":0,"dev":1,"ino":10,"offset":99,
            "names":["C_Finalize","C_Initialize"]}),
        serde_json::json!({"slot":1,"object":1,"dev":1,"ino":11,"offset":99,
            "names":["C_Finalize","C_Initialize"]}),
    ])?;
    let mut ledger = Vec::new();
    for (slot, pid) in [(0, 100), (1, 101)] {
        ledger.push(serde_json::json!({"kind":"barrier","phase":"pre_go",
            "slot":slot,"object":slot,"pid":pid,"reply":format!("READY {pid}")}));
    }
    for (slot, pid) in [(0, 100), (1, 101)] {
        ledger.push(serde_json::json!({"kind":"barrier","phase":"after_go",
            "slot":slot,"object":slot,"pid":pid,"reply":format!("GO {pid}")}));
    }
    for (position, slot, pid, name, command) in [
        (0, 0, 100, "C_Initialize", "RETURNED"),
        (1, 0, 100, "C_Finalize", "RETURNED_ALIAS"),
        (2, 1, 101, "C_Initialize", "RETURNED"),
    ] {
        ledger.push(serde_json::json!({
            "kind":"call","phase":"after_go","position":position,"slot":slot,
            "object":slot,"local_id":0,"pid":pid,"input":0,"rv":0,
            "reply":format!("{command} 0 0 0"),"invoked_table_name":name
        }));
    }
    let mut raw = Vec::new();
    for (phase, positive, newly) in [
        ("pre_go", 0, vec![]),
        ("after_go", 2, vec![0, 1]),
        ("terminal", 2, vec![]),
    ] {
        if phase == "after_go" {
            for (position, slot, before, after) in [(0, 0, 0, 1), (1, 0, 1, 1), (2, 1, 0, 1)] {
                raw.push(serde_json::json!({"kind":"usage_step","phase":"after_go",
                    "position":position,"slot":slot,"before":before,"after":after}));
            }
        }
        raw.push(serde_json::json!({"kind":"usage_phase","phase":phase,
            "cells_read":2,"positive_count":positive,"newly_positive":newly,
            "health":"synthetic"}));
        for slot in 0..2 {
            raw.push(serde_json::json!({"kind":"usage","phase":phase,
                "slot":slot,"value":u64::from(positive != 0)}));
        }
    }
    raw.push(serde_json::json!({"kind":"terminal","phase":"terminal",
        "usage_positive":2,"terminal_unsettled":true,
        "usage_integrity_failures":0,"usage_read_failures":0,"health":"synthetic"}));
    let encode = |rows: &[serde_json::Value]| -> Result<Vec<u8>> {
        let mut bytes = Vec::new();
        for row in rows {
            serde_json::to_writer(&mut bytes, row)?;
            bytes.push(b'\n');
        }
        Ok(bytes)
    };
    task4_replay_identity_files(
        "inventory-identity",
        &encode(&ledger)?,
        &encode(&raw)?,
        b"",
        &offsets,
    )?;
    let mut wrong = ledger.clone();
    wrong[6]["object"] = serde_json::json!(0);
    assert!(
        task4_replay_identity_files(
            "inventory-identity",
            &encode(&wrong)?,
            &encode(&raw)?,
            b"",
            &offsets
        )
        .is_err()
    );
    let mut wrong: Vec<serde_json::Value> = serde_json::from_slice(&offsets)?;
    wrong[1]["ino"] = serde_json::json!(10);
    assert!(
        task4_replay_identity_files(
            "inventory-identity",
            &encode(&ledger)?,
            &encode(&raw)?,
            b"",
            &serde_json::to_vec(&wrong)?
        )
        .is_err()
    );
    Ok(())
}

fn task4_synthetic_inventory_snapshot(
    phase: &str,
    positive: usize,
    newly: Vec<u32>,
) -> InventoryUsageSnapshot {
    InventoryUsageSnapshot {
        usage: InventoryUsageRead {
            newly_positive: newly,
            cells_read: 2,
            positive_count: positive,
            ..InventoryUsageRead::default()
        },
        health: InventoryHealthSnapshot {
            discovery_counters: Some([0; 5]),
            evidence: Some([0; 9]),
            usage_evidence: Some([0; 3]),
            owner: Some(ThreadOwnerControl {
                limit: p11scope_ebpf_common::INVENTORY_OWNER_LIMIT,
                ..ThreadOwnerControl::default()
            }),
            ..InventoryHealthSnapshot::default()
        },
        pin_error: None,
        provider_changed: false,
        malformed_discovery: 0,
        usage_integrity_failures: 0,
        usage_read_failures: 0,
        health_read_failures: 0,
        pin_check_failures: 0,
        retirement_fallback: retirement::RetirementFallbackSnapshot {
            abandoned: false,
            records: 0,
            malformed: 0,
            worker_failures: 0,
        },
        terminal_unsettled: phase == "terminal",
    }
}

#[test]
fn task4_identity_source_serialization_synthetic_bundle() -> Result<()> {
    let inventory = InventoryBudget::new(2, 16).map_err(anyhow::Error::msg)?;
    let mut identity = Task4IdentityFixture::build(AdmissionPolicy::Inventory(inventory))?;
    let scratch = tempfile::tempdir()?;
    let directory = std::env::var_os("P11SCOPE_TASK4_SYNTHETIC_EVIDENCE_DIR")
        .map(PathBuf::from)
        .unwrap_or_else(|| scratch.path().to_path_buf());
    std::fs::create_dir_all(&directory)?;
    std::fs::OpenOptions::new().write(true).create_new(true)
        .open(directory.join("SYNTHETIC.txt"))?
        .write_all(b"Task4a schema fixture only: owned caller replies and live pin facts are real; BPF link IDs, USAGE and terminal counters are fabricated. Not a live qualification.\n")?;
    eprintln!(
        "TASK4_SYNTHETIC_BUNDLE path={} qualification=false",
        directory.display()
    );
    task4_identity_fixture_receipt_at(&identity, &directory, 0)?;
    let (original, copy) = identity.take_callers()?;
    let fixture = &identity.fixture;
    let mut evidence = Task4Evidence::new_control_at(
        "inventory-identity",
        "default",
        fixture,
        crate::EBPF_INVENTORY_OBJECT,
        Some((
            "inventory-physical-identity",
            "complete-identity",
            "alias_equal_bytes_distinct_inode",
            "inventory-global.elf",
        )),
        directory.clone(),
        0,
    )?;
    evidence.fd_sample("baseline")?;
    eprintln!("TASK4_PROFILE name=default detailed_slots=512 rv_keys=4096 inventory_budget=2");
    eprintln!(
        "TASK4_LOADED_OBJECT kind=inventory-global.elf sha256={}",
        task4_hash(crate::EBPF_INVENTORY_OBJECT)
    );
    eprintln!("TASK4_LOADED_MAPS USAGE=2 START=absent RV_COUNTS=absent EVENTS=absent");
    for (position, name) in ["sched_process_exec", "sched_process_exit"]
        .into_iter()
        .enumerate()
    {
        evidence.link_row(serde_json::json!({
            "position":position,"role":"lifecycle",
            "kernel_common":{"link_id":100+position,"program_id":10+position,
                "type":bpf_link_type::BPF_LINK_TYPE_RAW_TRACEPOINT as u32,"info_len":32},
            "userspace_requested":{"source":"retained_inventory_attach_request",
                "program":name,"tracepoint":name}
        }))?;
    }
    for slot in &fixture.plan.slots {
        let meta = std::fs::metadata(&slot.object_path)?;
        evidence.link_row(serde_json::json!({
            "position":slot.index+2,"role":"entry","slot":slot.index,
            "kernel_common":{"link_id":102+slot.index,"program_id":12,
                "type":bpf_link_type::BPF_LINK_TYPE_PERF_EVENT as u32,"info_len":32},
            "kernel_perf_detail":{"capability":"base_only_5_15"},
            "kernel_perf_availability":{"type":null,"offset":null,"cookie":null,
                "reason":"base_only_info_len_32"},
            "userspace_requested":{"source":"retained_inventory_attach_request",
                "program":"p11_usage_entry_lp64","object_id":slot.object.0,
                "dev":meta.dev(),"ino":meta.ino(),"offset":slot.file_offset,
                "cookie":0x5055_5347_0000_0000_u64|u64::from(slot.index),
                "abi":"Lp64","pin_unchanged":true}
        }))?;
    }
    task4_emit_link_capability(2, "base_only_5_15")?;
    let synthetic_ids = OwnedIds {
        maps: (1..=13).collect(),
        programs: (10..=21).collect(),
        links: (100..=103).collect(),
    };
    task4_ids_phase("attached", &synthetic_ids);
    task4_ids_receipt(&synthetic_ids);
    evidence.fd_sample("post_attach")?;
    evidence.inventory_snapshot(
        "pre_go",
        &task4_synthetic_inventory_snapshot("pre_go", 0, vec![]),
    )?;
    for slot in 0..2 {
        evidence.raw_row(serde_json::json!({
            "kind":"usage","phase":"pre_go","slot":slot,"value":0
        }))?;
    }
    fixture.assert_caller_identity(&original)?;
    identity.assert_copy_caller(&copy)?;
    let mut callers = vec![
        (identity.original_slot, original),
        (identity.copy_slot, copy),
    ];
    callers.sort_by_key(|(slot, _)| *slot);
    for (slot, caller) in &mut callers {
        let object = fixture.plan.slots[*slot as usize].object.0;
        evidence.identity_caller(caller, "pre_go", *slot, object)?;
    }
    identity.check_views(1, &[&callers[0].1, &callers[1].1])?;
    for (slot, caller) in &mut callers {
        let object = fixture.plan.slots[*slot as usize].object.0;
        caller.go()?;
        evidence.identity_caller(caller, "after_go", *slot, object)?;
    }
    let mut step_position = 0;
    for (slot, caller) in &mut callers {
        let object = fixture.plan.slots[*slot as usize].object.0;
        caller.call_exact(0, 0)?;
        evidence.identity_caller(caller, "after_go", *slot, object)?;
        evidence.raw_row(serde_json::json!({
            "kind":"usage_step","phase":"after_go","position":step_position,
            "slot":slot,"before":0,"after":1
        }))?;
        step_position += 1;
        if *slot == identity.original_slot {
            caller.call_alias_exact(0)?;
            evidence.identity_caller(caller, "after_go", *slot, object)?;
            evidence.raw_row(serde_json::json!({
                "kind":"usage_step","phase":"after_go","position":step_position,
                "slot":slot,"before":1,"after":1
            }))?;
            step_position += 1;
        }
    }
    eprintln!("TASK4_LEDGER phase=after_go physical_ids=2 completed_calls=3 first=0 tail=1");
    for (phase, positive, newly) in [
        ("after_go", 2, vec![0, 1]),
        ("terminal", 2, Vec::<u32>::new()),
    ] {
        evidence.inventory_snapshot(
            phase,
            &task4_synthetic_inventory_snapshot(phase, positive, newly),
        )?;
        for slot in 0..2 {
            evidence.raw_row(serde_json::json!({
                "kind":"usage","phase":phase,"slot":slot,
                "value":u64::from(positive != 0)
            }))?;
        }
    }
    identity.check_views(2, &[&callers[0].1, &callers[1].1])?;
    task4_identity_seal_receipt_at(&identity, &directory, 0)?;
    for (slot, caller) in &mut callers {
        caller.finish()?;
        let object = fixture.plan.slots[*slot as usize].object.0;
        evidence.identity_caller(caller, "terminal", *slot, object)?;
    }
    evidence.fd_sample("pre_detach")?;
    evidence.raw_row(serde_json::json!({
        "kind":"terminal","phase":"terminal","usage_positive":2,
        "terminal_unsettled":true,"usage_integrity_failures":0,
        "usage_read_failures":0,
        "health":format!("{:?}",task4_synthetic_inventory_snapshot("terminal", 2, vec![]).health)
    }))?;
    eprintln!(
        "TASK4_RAW_SUMMARY phase=terminal inventory_positive=2 exact_physical_ids=true ordinary_return_maps=absent"
    );
    eprintln!("TASK4_LOSS ring=0 usage=0 owner=0");
    evidence.finish()?;
    eprintln!("TASK4_CLEANUP owned_ids_released=true terminal_unsettled=true");
    eprintln!("TASK4_SYNTHETIC_BUNDLE path={}", directory.display());
    Ok(())
}
