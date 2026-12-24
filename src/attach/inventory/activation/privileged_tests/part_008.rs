
fn task4_replay_files(
    case: &str,
    ledger_bytes: &[u8],
    raw_bytes: &[u8],
    rendered_bytes: &[u8],
    offsets_bytes: &[u8],
) -> Result<(usize, usize)> {
    let ledger = task4_jsonl(ledger_bytes)?;
    let raw = task4_jsonl(raw_bytes)?;
    let offsets: Vec<serde_json::Value> = serde_json::from_slice(offsets_bytes)?;
    ensure!(!offsets.is_empty());
    let calls: Vec<_> = ledger.iter().filter(|row| row["kind"] == "call").collect();
    let events: Vec<_> = raw.iter().filter(|row| row["kind"] == "call").collect();
    let repeats = task4_inventory_repeats(offsets.len());
    let expected_calls = match case {
        "inventory" => offsets.len() + repeats.len(),
        "detailed" => offsets.len() * 2,
        "highslot-exit" | "highslot-exec" => 1,
        _ => bail!("unknown Task 4 evidence case {case}"),
    };
    let expected_raw_rows = match case {
        "inventory" => 4 * (offsets.len() + 1) + 1 + offsets.len(),
        "detailed" => 5 * offsets.len() + 2,
        "highslot-exit" | "highslot-exec" => 5 * (offsets.len() + 1) + 4,
        _ => unreachable!(),
    };
    ensure!(
        raw.len() == expected_raw_rows,
        "replay raw row count changed"
    );
    let terminal: Vec<_> = raw
        .iter()
        .filter(|row| row["kind"] == "terminal" && row["phase"] == "terminal")
        .collect();
    ensure!(terminal.len() == 1, "replay lacks one terminal observation");
    let terminal = terminal[0];
    if case == "inventory" {
        ensure!(
            terminal["usage_positive"].as_u64() == Some(offsets.len() as u64)
                && terminal["terminal_unsettled"].as_bool() == Some(true)
                && terminal["usage_integrity_failures"].as_u64() == Some(0)
                && terminal["usage_read_failures"].as_u64() == Some(0),
            "replay Inventory terminal state changed"
        );
    } else {
        ensure!(
            terminal["ring_loss"].as_u64() == Some(0)
                && terminal["raw_calls"].as_u64() == Some(expected_calls as u64)
                && terminal["rendered"].as_u64() == Some(expected_calls as u64)
                && terminal["pending"].as_u64() == Some(0)
                && terminal["orphan_ops"].as_u64() == Some(0)
                && terminal["unmatched_closes"].as_u64() == Some(0),
            "replay Detailed terminal loss/reducer state changed"
        );
        for key in [
            "ring_loss",
            "start_insert_failures",
            "unmatched_returns",
            "rv_update_failures",
            "cgroup_scope_failures",
            "semantic_capture_failures",
            "template_tail_failures",
            "unregistered_mechanisms",
            "abi_refusals",
        ] {
            ensure!(
                terminal["kernel"][key].as_u64() == Some(0),
                "replay terminal kernel evidence {key} changed"
            );
        }
        for key in [
            "ring_loss",
            "export_state_failures",
            "export_bounded_read_failures",
            "loader_hits",
            "loader_state_read_failures",
            "abi_refusals",
        ] {
            ensure!(
                terminal["discovery"][key].as_u64() == Some(0),
                "replay terminal discovery counter {key} changed"
            );
        }
    }
    ensure!(
        calls.len() == expected_calls,
        "replay missing owned child reply"
    );
    for (position, row) in calls.iter().enumerate() {
        let slot = row["slot"].as_u64().context("ledger slot")?;
        let input = row["input"].as_u64().context("ledger input")?;
        let rv = row["rv"].as_u64().context("ledger RV")?;
        ensure!(row["position"].as_u64() == Some(position as u64));
        ensure!(
            row["reply"].as_str() == Some(&format!("RETURNED {slot} {input} {rv}"))
                && input.wrapping_add(slot) == rv,
            "replay owned reply differs from call command"
        );
        let expected = match case {
            "inventory" if position < offsets.len() => (position as u64, 0),
            "inventory" => (u64::from(repeats[position - offsets.len()]), 0),
            "detailed" => ((position / 2) as u64, if position % 2 == 0 { 0 } else { 5 }),
            "highslot-exit" => (2048, 0),
            "highslot-exec" => (2048, 5),
            _ => unreachable!(),
        };
        ensure!(
            (slot, rv) == expected,
            "replay child call order changed at {position}"
        );
    }
    ensure!(
        ledger
            .iter()
            .any(|row| row["reply"].as_str().is_some_and(|s| s.starts_with("GO "))),
        "replay lacks observed post-attach GO barrier"
    );
    if case == "inventory" {
        ensure!(events.is_empty() && rendered_bytes.is_empty());
        let steps: Vec<_> = raw
            .iter()
            .filter(|row| row["kind"] == "usage_step")
            .collect();
        ensure!(
            steps.len() == offsets.len(),
            "replay lacks serial Inventory usage steps"
        );
        for (position, row) in steps.iter().enumerate() {
            ensure!(
                row["phase"] == "after_go"
                    && row["position"].as_u64() == Some(position as u64)
                    && row["slot"].as_u64() == Some(position as u64)
                    && row["before"].as_u64() == Some(0)
                    && row["after"].as_u64() == Some(1)
                    && row["slot"] == calls[position]["slot"],
                "replay Inventory first-call usage transition changed at {position}"
            );
        }
        let pre_go = raw
            .iter()
            .position(|row| row["kind"] == "usage_phase" && row["phase"] == "pre_go")
            .context("Inventory pre-GO phase row")?;
        let after_go = raw
            .iter()
            .position(|row| row["kind"] == "usage_phase" && row["phase"] == "after_go")
            .context("Inventory after-GO phase row")?;
        let first_step = raw
            .iter()
            .position(|row| row["kind"] == "usage_step")
            .context("Inventory first usage step")?;
        let last_step = raw
            .iter()
            .rposition(|row| row["kind"] == "usage_step")
            .context("Inventory last usage step")?;
        let first_after_go_usage = raw
            .iter()
            .position(|row| row["kind"] == "usage" && row["phase"] == "after_go")
            .context("Inventory first after-GO usage row")?;
        ensure!(pre_go < first_step && last_step < after_go && after_go < first_after_go_usage);
        for (phase, value) in [
            ("pre_go", 0),
            ("after_go", 1),
            ("after_repeat", 1),
            ("terminal", 1),
        ] {
            let rows: Vec<_> = raw
                .iter()
                .filter(|row| row["kind"] == "usage" && row["phase"] == phase)
                .collect();
            ensure!(
                rows.len() == offsets.len(),
                "replay Inventory {phase} missing per-ID rows"
            );
            for (slot, row) in rows.iter().enumerate() {
                ensure!(
                    row["slot"].as_u64() == Some(slot as u64)
                        && row["value"].as_u64() == Some(value),
                    "replay Inventory {phase} slot {slot} changed"
                );
            }
            let phases: Vec<_> = raw
                .iter()
                .filter(|row| row["kind"] == "usage_phase" && row["phase"] == phase)
                .collect();
            ensure!(
                phases.len() == 1,
                "replay Inventory {phase} lacks one observed snapshot"
            );
            let snapshot = phases[0];
            let expected_new: Vec<usize> = if phase == "after_go" {
                (0..offsets.len()).collect()
            } else {
                Vec::new()
            };
            ensure!(
                snapshot["cells_read"].as_u64() == Some(offsets.len() as u64)
                    && snapshot["positive_count"].as_u64()
                        == Some(if phase == "pre_go" {
                            0
                        } else {
                            offsets.len() as u64
                        })
                    && snapshot["newly_positive"] == serde_json::json!(expected_new),
                "replay Inventory {phase} observed snapshot changed"
            );
        }
    } else {
        ensure!(
            events.len() == calls.len(),
            "replay CALL count differs from child replies"
        );
        let rendered = std::str::from_utf8(rendered_bytes)?;
        ensure!(rendered.ends_with('\n'));
        let rendered_lines: Vec<_> = rendered.lines().collect();
        ensure!(
            rendered_lines.len() == events.len(),
            "replay rendered line count differs"
        );
        let witness = if case == "detailed" {
            let rows: Vec<_> = raw
                .iter()
                .filter(|row| row["kind"] == "image_witness")
                .collect();
            ensure!(
                rows.len() == 1,
                "replay Detailed held START witness missing"
            );
            let row = rows[0];
            ensure!(
                row["phase"] == "held_first_call"
                    && row["position"].as_u64() == Some(0)
                    && row["slot"].as_u64() == Some(0)
                    && row["pid_tgid"].as_u64().is_some_and(|pid| pid != 0)
                    && row["ts_ns"].as_u64().is_some_and(|ts| ts != 0)
                    && row["image"]["task_cookie"]
                        .as_u64()
                        .is_some_and(|cookie| cookie != 0)
                    && row["image"]["exec_id"].as_u64().is_some(),
                "replay Detailed held START witness malformed"
            );
            ensure!(
                raw.iter()
                    .position(|candidate| candidate["kind"] == "image_witness")
                    < raw.iter().position(|candidate| candidate["kind"] == "call"),
                "replay Detailed witness followed completed CALL"
            );
            Some(row)
        } else {
            None
        };
        let mut pid_tgid = None;
        for (position, row) in events.iter().enumerate() {
            let slot = usize::try_from(row["slot"].as_u64().context("raw CALL slot")?)?;
            let physical = offsets
                .get(slot)
                .context("raw CALL outside physical offsets")?;
            let rv = row["rv"].as_u64().context("raw CALL RV")?;
            ensure!(
                row["position"].as_u64() == Some(position as u64)
                    && calls[position]["slot"] == row["slot"]
                    && calls[position]["rv"] == row["rv"]
                    && row["event_type"].as_u64() == Some(u64::from(event_type::CALL))
                    && row["dev"] == physical["dev"]
                    && row["ino"] == physical["ino"]
                    && row["offset"] == physical["offset"],
                "replay physical CALL/ledger join changed at {position}"
            );
            let pid = row["pid_tgid"].as_u64().context("raw CALL pid_tgid")?;
            ensure!((pid >> 32) == (pid as u32 as u64) && pid != 0);
            if case == "detailed" {
                ensure!(
                    pid_tgid.get_or_insert(pid) == &pid,
                    "replay Detailed foreign process"
                );
                let held = witness.context("Detailed witness missing")?;
                ensure!(
                    row["pid_tgid"] == held["pid_tgid"] && row["image"] == held["image"],
                    "replay Detailed CALL differs from held START image or owner"
                );
                if position == 0 {
                    let ts = row["ts_ns"].as_u64().context("first CALL timestamp")?;
                    let duration = row["duration_ns"].as_u64().context("first CALL duration")?;
                    ensure!(
                        ts.checked_sub(duration) == held["ts_ns"].as_u64(),
                        "replay first Detailed CALL is not the held START frame"
                    );
                }
            }
            ensure!(
                row["image"]["task_cookie"]
                    .as_u64()
                    .is_some_and(|cookie| cookie != 0)
            );
            let rv_label = pkcs11_types::CkRv(rv).to_string();
            let rv_label = rv_label.split(" (").next().unwrap_or(&rv_label);
            ensure!(
                rendered_lines[position].contains(&format!("owned_{slot} -> {rv_label} ")),
                "replay rendered slot/RV differs at {position}"
            );
        }
        if case == "detailed" {
            let stats: Vec<_> = raw
                .iter()
                .filter(|row| row["kind"] == "stats" && row["phase"] == "after_go")
                .collect();
            let rvs: Vec<_> = raw
                .iter()
                .filter(|row| row["kind"] == "rv" && row["phase"] == "after_go")
                .collect();
            ensure!(stats.len() == offsets.len() && rvs.len() == offsets.len() * 2);
            for (slot, row) in stats.iter().enumerate() {
                ensure!(
                    row["slot"].as_u64() == Some(slot as u64)
                        && row["entered"].as_u64() == Some(2)
                        && row["returned"].as_u64() == Some(2)
                        && row["errors"].as_u64() == Some(1)
                        && row["in_flight"].as_u64() == Some(0),
                    "replay Detailed STATS[{slot}] changed"
                );
            }
            for (position, row) in rvs.iter().enumerate() {
                ensure!(
                    row["slot"].as_u64() == Some((position / 2) as u64)
                        && row["rv"].as_u64() == Some(if position % 2 == 0 { 0 } else { 5 })
                        && row["count"].as_u64() == Some(1),
                    "replay Detailed RV row {position} changed"
                );
            }
        } else {
            let phases = [
                ("before_go", 0, 0, 0, 0, 0, false),
                ("old_held", 1, 0, 1, 1, 0, false),
                ("old_cleaned_before_rebind", 1, 0, 0, 0, 1, false),
                ("successor_completed", 2, 1, 0, 0, 1, true),
                ("terminal", 2, 1, 0, 0, 1, true),
            ];
            let worker = ledger
                .iter()
                .filter_map(|row| row["reply"].as_str())
                .find_map(|reply| reply.strip_prefix("WORKER 2048 "))
                .context("replay high-slot worker receipt")?
                .parse::<u32>()?;
            let mut old_image = None;
            for (phase, entered, returned, starts, outstanding, abandoned, has_rv) in phases {
                let states: Vec<_> = raw
                    .iter()
                    .filter(|row| row["kind"] == "state" && row["phase"] == phase)
                    .collect();
                ensure!(
                    states.len() == 1,
                    "replay high-slot {phase} state cardinality"
                );
                let state = states[0];
                ensure!(
                    state["starts"].as_u64() == Some(starts)
                        && state["owner_outstanding"].as_u64() == Some(outstanding)
                        && state["abandoned"].as_u64() == Some(abandoned)
                        && state["rv_rows"].as_u64() == Some(u64::from(has_rv)),
                    "replay high-slot {phase} owner/START/RV state changed"
                );
                if phase == "old_held" {
                    let held = &state["held_start"];
                    ensure!(
                        held["slot"].as_u64() == Some(2048)
                            && held["pid_tgid"].as_u64()
                                == Some(
                                    (events[0]["pid_tgid"].as_u64().context("successor PID")?
                                        & !0xffff_ffff)
                                        | u64::from(worker)
                                )
                            && held["image"]["task_cookie"]
                                .as_u64()
                                .is_some_and(|n| n != 0),
                        "replay old held START is not owned worker frame"
                    );
                    old_image = Some(held["image"].clone());
                } else {
                    ensure!(
                        state["held_start"].is_null(),
                        "replay high-slot stale START at {phase}"
                    );
                }
                let stats: Vec<_> = raw
                    .iter()
                    .filter(|row| row["kind"] == "stats" && row["phase"] == phase)
                    .collect();
                ensure!(
                    stats.len() == offsets.len(),
                    "replay high-slot {phase} missing per-ID STATS"
                );
                for (slot, row) in stats.iter().enumerate() {
                    let expected = if slot == 2048 {
                        (
                            entered,
                            returned,
                            if has_rv && case == "highslot-exec" {
                                1
                            } else {
                                0
                            },
                        )
                    } else {
                        (0, 0, 0)
                    };
                    ensure!(
                        row["slot"].as_u64() == Some(slot as u64)
                            && row["entered"].as_u64() == Some(expected.0)
                            && row["returned"].as_u64() == Some(expected.1)
                            && row["errors"].as_u64() == Some(expected.2)
                            && row["unreturned"].as_u64() == Some(expected.0 - expected.1)
                            && row["in_flight"].as_u64()
                                == Some(if slot == 2048 { starts } else { 0 }),
                        "replay high-slot {phase} STATS[{slot}] changed"
                    );
                }
                let rvs: Vec<_> = raw
                    .iter()
                    .filter(|row| row["kind"] == "rv" && row["phase"] == phase)
                    .collect();
                ensure!(
                    rvs.len() == usize::from(has_rv),
                    "replay high-slot {phase} RV rows changed"
                );
                if has_rv {
                    ensure!(
                        rvs[0]["slot"].as_u64() == Some(2048)
                            && rvs[0]["rv"].as_u64()
                                == Some(if case == "highslot-exec" { 5 } else { 0 })
                            && rvs[0]["count"].as_u64() == Some(1)
                    );
                }
            }
            let old = old_image.context("missing held START image")?;
            let new = &events[0]["image"];
            if case == "highslot-exec" {
                ensure!(
                    new != &old
                        && new["exec_id"].as_u64()
                            == old["exec_id"].as_u64().and_then(|n| n.checked_add(1)),
                    "replay nonleader exec image did not advance"
                );
            } else {
                ensure!(new == &old, "replay worker-exit image changed");
            }
        }
    }
    Ok((calls.len(), events.len()))
}

#[test]
fn task4_rendered_digest_is_sha256_of_exact_lines() {
    let mut digest = Sha256::new();
    digest.update(b"alpha\n");
    assert_eq!(
        task4_digest_hex(digest.finalize()),
        "b6a98d9ce9a2d9149288fa3df42d377c3e42737afdcdaf714e33c0a100b51060"
    );
}

fn task4_fixture_receipt(fixture: &OwnedFixture) -> Result<()> {
    let directory = PathBuf::from(
        std::env::var_os("P11SCOPE_TASK4_EVIDENCE_DIR")
            .context("P11SCOPE_TASK4_EVIDENCE_DIR is required for a live Task 4 gate")?,
    );
    let index: usize = std::env::var("P11SCOPE_TASK4_CASE_INDEX")
        .context("P11SCOPE_TASK4_CASE_INDEX is required")?
        .parse()?;
    ensure!(
        index < 100,
        "Task 4 case index exceeds evidence naming bound"
    );
    let metadata = std::fs::metadata(&fixture.path)?;
    let elf = std::fs::read(&fixture.path)?;
    ensure!(
        task4_hash(&elf) == fixture.expected_sha256,
        "fixture ELF changed after pinning"
    );
    verify_task4_physical_slots(&fixture.plan.slots, fixture.plan.slots.len())?;
    let offsets: Vec<_> = fixture
        .plan
        .slots
        .iter()
        .map(|slot| {
            serde_json::json!({
                "object": slot.object.0, "dev": metadata.dev(), "ino": metadata.ino(),
                "offset": slot.file_offset,
            })
        })
        .collect();
    let keys: BTreeSet<_> = fixture
        .plan
        .slots
        .iter()
        .map(|slot| slot.file_offset)
        .collect();
    ensure!(
        keys.len() == offsets.len(),
        "fixture offset alias before evidence copy"
    );
    let offsets_bytes = serde_json::to_vec(&offsets)?;
    std::fs::write(directory.join(format!("fixture-{index:02}.elf")), &elf)?;
    std::fs::write(
        directory.join(format!("offsets-{index:02}.json")),
        &offsets_bytes,
    )?;
    eprintln!(
        "TASK4_FIXTURE elf_sha256={} offsets_sha256={}",
        task4_hash(&elf),
        task4_hash(&offsets_bytes)
    );
    eprintln!(
        "TASK4_PHYSICAL endpoints={} unique_offsets=true",
        offsets.len()
    );
    Ok(())
}

#[cfg(feature = "wide-detailed-2112")]
fn task4_identity_fixture_receipt(identity: &Task4IdentityFixture) -> Result<()> {
    let directory = PathBuf::from(
        std::env::var_os("P11SCOPE_TASK4_EVIDENCE_DIR")
            .context("P11SCOPE_TASK4_EVIDENCE_DIR required")?,
    );
    let index: usize = std::env::var("P11SCOPE_TASK4_CASE_INDEX")?.parse()?;
    task4_identity_fixture_receipt_at(identity, &directory, index)
}

fn task4_identity_fixture_receipt_at(
    identity: &Task4IdentityFixture,
    directory: &Path,
    index: usize,
) -> Result<()> {
    ensure!(index < 100);
    let fixture = &identity.fixture;
    let original = std::fs::read(&fixture.path)?;
    let copy = std::fs::read(&identity.copy_path)?;
    ensure!(
        original == copy && task4_hash(&original) == fixture.expected_sha256,
        "identity fixture bytes changed after pinning"
    );
    let offsets: Vec<_> = fixture
        .plan
        .slots
        .iter()
        .map(|slot| -> Result<_> {
            let meta = std::fs::metadata(&slot.object_path)?;
            Ok(serde_json::json!({
                "slot":slot.index,"object":slot.object.0,"dev":meta.dev(),"ino":meta.ino(),
                "offset":slot.file_offset,"names":slot.names
            }))
        })
        .collect::<Result<_>>()?;
    ensure!(offsets.len() == 2);
    let offsets_bytes = serde_json::to_vec(&offsets)?;
    std::fs::write(directory.join(format!("fixture-{index:02}.elf")), &original)?;
    std::fs::write(
        directory.join(format!("fixture-{index:02}-copy.elf")),
        &copy,
    )?;
    std::fs::write(
        directory.join(format!("offsets-{index:02}.json")),
        &offsets_bytes,
    )?;
    eprintln!(
        "TASK4_FIXTURE elf_sha256={} offsets_sha256={}",
        task4_hash(&original),
        task4_hash(&offsets_bytes)
    );
    eprintln!(
        "TASK4_PHYSICAL endpoints=2 unique_keys=true alias_names=2 equal_bytes=true distinct_inode=true"
    );
    Ok(())
}

fn task4_identity_seal_receipt_at(
    identity: &Task4IdentityFixture,
    directory: &Path,
    index: usize,
) -> Result<()> {
    let checks = *identity.retained_checks.borrow();
    ensure!(index < 100 && checks == [[true; 3]; 2]);
    let fixture = &identity.fixture;
    ensure!(fixture.pins.check_unchanged().map_err(anyhow::Error::msg)?);
    let make = |role: &str, slot_index: u32, view: &ProcessView, checks: [bool; 3]| -> Result<_> {
        let slot = &fixture.plan.slots[slot_index as usize];
        let summary = fixture
            .pins
            .summary(slot.object)
            .context("identity live pin")?;
        let file = fixture
            .pins
            .file_for(slot.object)
            .context("identity borrowed pin")?;
        let meta = file.metadata()?;
        let namespace = view.mount_namespace();
        ensure!(view.still_the_same() && meta.ino() == summary.key.inode);
        Ok(serde_json::json!({
            "slot":slot_index,"object":slot.object.0,"dev":meta.dev(),"ino":meta.ino(),
            "pin_key":{"device_major":summary.key.device.major,
                "device_minor":summary.key.device.minor,"inode":summary.key.inode},
            "sha256":summary.sha256.to_string(),"abi":"Lp64",
            "names":slot.names,"offset":slot.file_offset,
            "table":{"version":[2,40],"linkage":"interface",
                "ordinal_names":["C_Initialize","C_Finalize"],
                "ordinal_offsets":[slot.file_offset,slot.file_offset]},
            "process_view":{"role":role,"pid":view.pid(),
                "mount_namespace":{"device":namespace.device,"inode":namespace.inode},
                "admitted_ns":view.admitted_ns(),
                "retained_checks":{"post_scan":checks[0],"pre_go":checks[1],
                    "after_calls":checks[2]}}
        }))
    };
    let original = make(
        "original",
        identity.original_slot,
        &identity.views[0],
        checks[0],
    )?;
    let copy = make("copy", identity.copy_slot, &identity.views[1], checks[1])?;
    ensure!(original["pin_key"] != copy["pin_key"] && original["sha256"] == copy["sha256"]);
    let row = serde_json::json!({
        "schema":2,"mode":"alias_equal_bytes_distinct_inode",
        "original":original,"copy":copy,
        "alias_pair":["owned_0","owned_alias_0"],
        "alias_pair_source":"elf_defined_symbols",
        "equal_bytes":true,"distinct_inode":true
    });
    let bytes = serde_json::to_vec(&row)?;
    ensure!(bytes.len() <= TASK4_FILE_LIMIT);
    std::fs::OpenOptions::new()
        .write(true)
        .create_new(true)
        .open(directory.join(format!("case-{index:02}-identity.json")))?
        .write_all(&bytes)?;
    Ok(())
}

fn task4_identity_seal_receipt(identity: &Task4IdentityFixture) -> Result<()> {
    let directory = PathBuf::from(
        std::env::var_os("P11SCOPE_TASK4_EVIDENCE_DIR")
            .context("P11SCOPE_TASK4_EVIDENCE_DIR required")?,
    );
    let index: usize = std::env::var("P11SCOPE_TASK4_CASE_INDEX")?.parse()?;
    task4_identity_seal_receipt_at(identity, &directory, index)
}

fn task4_inventory_usage(
    evidence: &mut Task4Evidence,
    ebpf: &crate::bpf_maps::Ebpf,
    phase: &str,
    n: u32,
) -> Result<()> {
    let usage: Array<_, u64> = Array::try_from(ebpf.map_for_test("USAGE").context("USAGE evidence map")?)?;
    for slot in 0..n {
        let value = usage.get(&slot, 0)?;
        evidence.raw_row(serde_json::json!({
            "kind":"usage","phase":phase,"slot":slot,"value":value
        }))?;
    }
    Ok(())
}

fn verify_task4_physical_slots(slots: &[Slot], expected: usize) -> Result<()> {
    ensure!(
        slots.len() == expected,
        "owned fixture is missing a physical tail endpoint"
    );
    let mut physical = BTreeSet::new();
    for (id, slot) in slots.iter().enumerate() {
        ensure!(
            slot.index as usize == id,
            "owned fixture has a missing or duplicated slot index"
        );
        ensure!(
            physical.insert((slot.object, slot.file_offset)),
            "owned fixture aliases two physical offsets"
        );
    }
    ensure!(physical.len() == expected);
    Ok(())
}

#[test]
fn task4_physical_slot_oracle_rejects_alias_and_missing_tail() -> Result<()> {
    let fixture = OwnedFixture::build_n(false, 2_049)?;
    let mut slots = fixture.plan.slots.clone();
    verify_task4_physical_slots(&slots, 2_049)?;
    slots[2_048].file_offset = slots[2_047].file_offset;
    assert!(verify_task4_physical_slots(&slots, 2_049).is_err());
    slots[2_048].file_offset = fixture.plan.slots[2_048].file_offset;
    slots.pop();
    assert!(verify_task4_physical_slots(&slots, 2_049).is_err());
    Ok(())
}

fn task4_ids_receipt(ids: &OwnedIds) {
    let csv = task4_ids_csv;
    eprintln!(
        "TASK4_OWNED_IDS maps={} programs={} links={}",
        csv(&ids.maps),
        csv(&ids.programs),
        csv(&ids.links)
    );
}

fn task4_ids_csv(values: &BTreeSet<u32>) -> String {
    values
        .iter()
        .map(u32::to_string)
        .collect::<Vec<_>>()
        .join(",")
}

fn task4_ids_phase(phase: &str, ids: &OwnedIds) {
    eprintln!(
        "TASK4_IDS_PHASE phase={phase} maps={} programs={} links={}",
        task4_ids_csv(&ids.maps),
        task4_ids_csv(&ids.programs),
        task4_ids_csv(&ids.links)
    );
}

fn wide_inventory_gate() -> Result<()> {
    inventory_sweep_gate(2_112, None)
}
