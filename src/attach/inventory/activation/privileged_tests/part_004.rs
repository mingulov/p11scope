
impl Task4Evidence {
    fn new(
        case: &'static str,
        profile: &'static str,
        fixture: &OwnedFixture,
        object: &[u8],
    ) -> Result<Self> {
        Self::new_control(case, profile, fixture, object, None)
    }

    fn new_control(
        case: &'static str,
        profile: &'static str,
        fixture: &OwnedFixture,
        object: &[u8],
        control: Option<(&'static str, &'static str, &'static str, &'static str)>,
    ) -> Result<Self> {
        let directory = PathBuf::from(
            std::env::var_os("P11SCOPE_TASK4_EVIDENCE_DIR").context("Task 4 evidence dir")?,
        );
        let index: usize = std::env::var("P11SCOPE_TASK4_CASE_INDEX")?.parse()?;
        Self::new_control_at(case, profile, fixture, object, control, directory, index)
    }

    fn new_control_at(
        case: &'static str,
        profile: &'static str,
        fixture: &OwnedFixture,
        object: &[u8],
        control: Option<(&'static str, &'static str, &'static str, &'static str)>,
        directory: PathBuf,
        index: usize,
    ) -> Result<Self> {
        ensure!(index < 100);
        let offsets = std::fs::read(directory.join(format!("offsets-{index:02}.json")))?;
        let rows = |name, suffix| {
            Task4Rows::create(
                &directory,
                index,
                name,
                suffix,
                case,
                fixture.plan.slots.len(),
            )
        };
        Ok(Self {
            ledger: rows("ledger", "jsonl")?,
            raw: rows("raw", "jsonl")?,
            links: matches!(case, "inventory" | "inventory-identity")
                .then(|| rows("links", "jsonl"))
                .transpose()?,
            registration: (control.is_some() && matches!(case, "detailed" | "detailed-identity"))
                .then(|| rows("registration", "jsonl"))
                .transpose()?,
            rendered: rows("rendered", "txt")?,
            directory,
            index,
            case,
            control,
            profile,
            fixture_sha256: fixture.expected_sha256.clone(),
            offsets_sha256: task4_hash(&offsets),
            object_sha256: task4_hash(object),
            resources: Vec::new(),
            ledger_calls: 0,
            raw_calls: 0,
        })
    }

    fn caller(&mut self, caller: &mut OwnedCaller, phase: &str) -> Result<()> {
        for reply in caller.observed.drain(..) {
            let words: Vec<_> = reply.split_whitespace().collect();
            if words.first() == Some(&"RETURNED") {
                ensure!(words.len() == 4, "malformed observed RETURNED row");
                let slot: u32 = words[1].parse()?;
                let input: u64 = words[2].parse()?;
                let rv: u64 = words[3].parse()?;
                ensure!(input.wrapping_add(u64::from(slot)) == rv);
                self.ledger.json(serde_json::json!({
                    "kind":"call", "phase":phase, "position":self.ledger_calls,
                    "slot":slot, "input":input, "rv":rv, "reply":reply
                }))?;
                self.ledger_calls += 1;
            } else {
                self.ledger.json(serde_json::json!({
                    "kind":"barrier", "phase":phase, "reply":reply
                }))?;
            }
        }
        Ok(())
    }

    fn identity_caller(
        &mut self,
        caller: &mut OwnedCaller,
        phase: &str,
        slot: u32,
        object: u32,
    ) -> Result<()> {
        for reply in caller.observed.drain(..) {
            let words: Vec<_> = reply.split_whitespace().collect();
            if matches!(words.first(), Some(&"RETURNED" | &"RETURNED_ALIAS")) {
                ensure!(words.len() == 4 && words[1] == "0");
                let alias = words[0] == "RETURNED_ALIAS";
                ensure!(
                    !alias || slot == 0,
                    "copy child cannot claim original alias command"
                );
                let input: u64 = words[2].parse()?;
                let rv: u64 = words[3].parse()?;
                ensure!(input == rv);
                self.ledger.json(serde_json::json!({
                    "kind":"call","phase":phase,"position":self.ledger_calls,
                    "slot":slot,"object":object,"local_id":0,"pid":caller.child.id(),
                    "input":input,"rv":rv,"reply":reply,
                    "invoked_table_name":if alias {"C_Finalize"} else {"C_Initialize"}
                }))?;
                self.ledger_calls += 1;
            } else {
                self.ledger.json(serde_json::json!({
                    "kind":"barrier","phase":phase,"slot":slot,"object":object,
                    "pid":caller.child.id(),"reply":reply
                }))?;
            }
        }
        Ok(())
    }

    fn raw_row(&mut self, row: serde_json::Value) -> Result<()> {
        self.raw.json(row)
    }

    fn link_row(&mut self, row: serde_json::Value) -> Result<()> {
        self.links
            .as_mut()
            .context("Task 4 Inventory links file missing")?
            .json(row)
    }

    fn registration_row(&mut self, row: serde_json::Value) -> Result<()> {
        self.registration
            .as_mut()
            .context("Task 4 Detailed registration file missing")?
            .json(row)
    }

    fn inventory_snapshot(&mut self, phase: &str, snapshot: &InventoryUsageSnapshot) -> Result<()> {
        self.raw.json(serde_json::json!({
            "kind":"usage_phase","phase":phase,
            "cells_read":snapshot.usage.cells_read,
            "positive_count":snapshot.usage.positive_count,
            "newly_positive":snapshot.usage.newly_positive,
            "usage_integrity_failures":snapshot.usage_integrity_failures,
            "usage_read_failures":snapshot.usage_read_failures,
            "provider_changed":snapshot.provider_changed,
            "malformed_discovery":snapshot.malformed_discovery,
            "terminal_unsettled":snapshot.terminal_unsettled,
            "health":format!("{:?}",snapshot.health)
        }))
    }

    fn event(&mut self, event: &Event, fixture: &OwnedFixture, phase: &str) -> Result<()> {
        let slot = usize::try_from(event.slot)?;
        let physical = fixture
            .plan
            .slots
            .get(slot)
            .context("raw CALL slot lacks physical target")?;
        let metadata = std::fs::metadata(&physical.object_path)?;
        self.raw.json(serde_json::json!({
            "kind":"call", "phase":phase, "position":self.raw_calls,
            "slot":event.slot, "rv":event.rv, "event_type":event.event_type,
            "pid_tgid":event.pid_tgid,
            "image":{"task_cookie":event.image.task_cookie,"exec_id":event.image.exec_id},
            "dev":metadata.dev(), "ino":metadata.ino(), "offset":physical.file_offset,
            "ts_ns":event.ts_ns, "duration_ns":event.duration_ns
        }))?;
        self.raw_calls += 1;
        Ok(())
    }

    fn identity_event(
        &mut self,
        event: &Event,
        fixture: &OwnedFixture,
        witness: Task4SessionWitness,
        view_role: &str,
    ) -> Result<()> {
        let slot = fixture
            .plan
            .slots
            .get(event.slot as usize)
            .context("identity CALL slot outside full plan")?;
        let file = fixture
            .pins
            .file_for(slot.object)
            .context("identity CALL pin")?;
        let metadata = file.metadata()?;
        self.raw.json(serde_json::json!({
            "kind":"call","phase":"after_go","position":self.raw_calls,
            "slot":event.slot,"rv":event.rv,"event_type":event.event_type,
            "pid_tgid":event.pid_tgid,
            "image":{"task_cookie":event.image.task_cookie,"exec_id":event.image.exec_id},
            "dev":metadata.dev(),"ino":metadata.ino(),"offset":slot.file_offset,
            "ts_ns":event.ts_ns,"duration_ns":event.duration_ns,
            "session_generation":witness.session_generation,
            "stats_map_id":witness.stats_map_id,"scope_pid":witness.scope_pid,
            "view_role":view_role
        }))?;
        self.raw_calls += 1;
        Ok(())
    }

    fn render(&mut self, line: &str) -> Result<()> {
        self.rendered.write(format!("{line}\n").as_bytes())
    }

    fn fd_sample(&mut self, phase: &str) -> Result<()> {
        // The enumerator's own descriptor is included. This is a sampled
        // process occupancy, never the unobserved attach-time peak.
        let count = std::fs::read_dir("/proc/self/fd")?
            .collect::<std::io::Result<Vec<_>>>()?
            .len();
        let mut limit: libc::rlimit = unsafe { std::mem::zeroed() };
        // SAFETY: getrlimit writes a complete rlimit value to valid storage.
        ensure!(unsafe { libc::getrlimit(libc::RLIMIT_NOFILE, &mut limit) } == 0);
        let timestamp_ns = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)?
            .as_nanos();
        let row = serde_json::json!({
            "phase":phase,"fd_count":count,"timestamp_ns":timestamp_ns.to_string(),
            "soft":limit.rlim_cur,"hard":limit.rlim_max
        });
        eprintln!(
            "TASK4_FD_SAMPLE phase={phase} fd_count={count} soft={} hard={} enumerator_included=true",
            limit.rlim_cur, limit.rlim_max
        );
        self.resources.push(row);
        Ok(())
    }

    fn finish(&mut self) -> Result<()> {
        let ledger = self.ledger.contents()?;
        let raw = self.raw.contents()?;
        let links = self.links.as_mut().map(Task4Rows::contents).transpose()?;
        let registration = self
            .registration
            .as_mut()
            .map(Task4Rows::contents)
            .transpose()?;
        let rendered = self.rendered.contents()?;
        let offsets = std::fs::read(
            self.directory
                .join(format!("offsets-{:02}.json", self.index)),
        )?;
        ensure!(task4_hash(&offsets) == self.offsets_sha256);
        let replay = if matches!(self.case, "inventory-identity" | "detailed-identity") {
            task4_replay_identity_files(self.case, &ledger, &raw, &rendered, &offsets)?
        } else {
            task4_replay_files(self.case, &ledger, &raw, &rendered, &offsets)?
        };
        ensure!(replay.0 == self.ledger_calls && replay.1 == self.raw_calls);
        if self.case == "inventory" {
            task4_replay_links(
                links.as_deref().context("Inventory links bytes missing")?,
                &offsets,
            )?;
            if self.control.is_some() {
                task4_replay_link_availability(
                    links.as_deref().context("Inventory links bytes missing")?,
                )?;
            }
        } else if self.case == "inventory-identity" {
            task4_replay_identity_links(
                links
                    .as_deref()
                    .context("Inventory identity links bytes missing")?,
                &offsets,
            )?;
        } else {
            ensure!(links.is_none(), "non-Inventory links file appeared");
        }
        task4_validate_resource_samples(self.case, &self.resources)?;
        let resources = serde_json::json!({
            "schema":1,"case_index":self.index,"profile":self.profile,
            "count_semantics":"/proc/self/fd enumeration includes its own fd; sampled occupancy, not attach peak",
            "max_sampled_fd":self.resources.iter().filter_map(|row| row["fd_count"].as_u64()).max(),
            "samples":self.resources
        });
        let resources_bytes = serde_json::to_vec(&resources)?;
        ensure!(resources_bytes.len() <= TASK4_FILE_LIMIT);
        let resources_name = format!("case-{:02}-resources.json", self.index);
        std::fs::OpenOptions::new()
            .write(true)
            .create_new(true)
            .open(self.directory.join(&resources_name))?
            .write_all(&resources_bytes)?;
        let file = |name: &str, bytes: &[u8], rows: usize| {
            serde_json::json!({
                "name":format!("case-{:02}-{name}",self.index),"sha256":task4_hash(bytes),
                "bytes":bytes.len(),"rows":rows
            })
        };
        let mut files = serde_json::Map::new();
        files.insert(
            "ledger".into(),
            file("ledger.jsonl", &ledger, self.ledger.rows),
        );
        files.insert("raw".into(), file("raw.jsonl", &raw, self.raw.rows));
        files.insert(
            "rendered".into(),
            file("rendered.txt", &rendered, self.rendered.rows),
        );
        files.insert(
            "resources".into(),
            file("resources.json", &resources_bytes, self.resources.len()),
        );
        if let Some(bytes) = &links {
            let rows = self
                .links
                .as_ref()
                .context("Inventory links row count missing")?
                .rows;
            files.insert("links".into(), file("links.jsonl", bytes, rows));
            eprintln!("TASK4_LINKS sha256={} rows={}", task4_hash(bytes), rows);
        }
        if let Some(bytes) = &registration {
            task4_replay_registration(
                bytes,
                &offsets,
                if self.case == "detailed-identity" {
                    "second_attached"
                } else {
                    "attached"
                },
            )?;
            let rows = self
                .registration
                .as_ref()
                .context("registration row count")?
                .rows;
            files.insert(
                "registration".into(),
                file("registration.jsonl", bytes, rows),
            );
            eprintln!(
                "TASK4_REGISTRATION sha256={} rows={rows}",
                task4_hash(bytes)
            );
        }
        if matches!(self.case, "inventory-identity" | "detailed-identity") {
            let copy = std::fs::read(
                self.directory
                    .join(format!("fixture-{:02}-copy.elf", self.index)),
            )?;
            let identity = std::fs::read(
                self.directory
                    .join(format!("case-{:02}-identity.json", self.index)),
            )?;
            let original = std::fs::read(
                self.directory
                    .join(format!("fixture-{:02}.elf", self.index)),
            )?;
            task4_replay_identity_receipt(&identity, &offsets, &original, &copy)?;
            ensure!(task4_hash(&copy) == self.fixture_sha256);
            files.insert(
                "fixture_copy".into(),
                serde_json::json!({
                    "name":format!("fixture-{:02}-copy.elf", self.index),
                    "sha256":task4_hash(&copy),"bytes":copy.len(),"rows":1
                }),
            );
            files.insert("identity".into(), file("identity.json", &identity, 1));
        }
        let mut manifest = serde_json::json!({
            "schema":2,"case_index":self.index,"case":self.case,"profile":self.profile,
            "fixture_sha256":self.fixture_sha256,"offsets_sha256":self.offsets_sha256,
            "object_sha256":self.object_sha256,
            "files":files,
            "replay":{"ok":true,"completed_calls":replay.0,"raw_calls":replay.1}
        });
        if let Some((cell, outcome, fixture_mode, loaded_object_kind)) = self.control {
            manifest["cell"] = cell.into();
            manifest["outcome"] = outcome.into();
            manifest["fixture_mode"] = fixture_mode.into();
            manifest["loaded_object_kind"] = loaded_object_kind.into();
        }
        let manifest_bytes = serde_json::to_vec(&manifest)?;
        let manifest_name = format!("case-{:02}-evidence.json", self.index);
        std::fs::OpenOptions::new()
            .write(true)
            .create_new(true)
            .open(self.directory.join(&manifest_name))?
            .write_all(&manifest_bytes)?;
        eprintln!(
            "TASK4_ARTIFACTS case={:02} evidence_sha256={} ledger_sha256={} raw_sha256={} rendered_sha256={} resources_sha256={}",
            self.index,
            task4_hash(&manifest_bytes),
            task4_hash(&ledger),
            task4_hash(&raw),
            task4_hash(&rendered),
            task4_hash(&resources_bytes)
        );
        Ok(())
    }
}

fn task4_validate_resource_samples(case: &str, samples: &[serde_json::Value]) -> Result<()> {
    let phases: &[&str] = if case == "detailed-identity" {
        &[
            "baseline",
            "post_first_attach",
            "post_second_attach",
            "pre_detach",
        ]
    } else if case == "highslot-exec" {
        &["baseline", "post_attach", "post_rebind", "pre_detach"]
    } else {
        &["baseline", "post_attach", "pre_detach"]
    };
    ensure!(
        samples.len() == phases.len(),
        "Task 4 FD phases missing or duplicated"
    );
    let mut baseline = None;
    let mut attached_soft = None;
    let mut previous_time = 0_u128;
    for (index, (sample, &phase)) in samples.iter().zip(phases).enumerate() {
        ensure!(
            sample["phase"].as_str() == Some(phase),
            "Task 4 FD phase order changed"
        );
        let count = sample["fd_count"].as_u64().context("FD count")?;
        let soft = sample["soft"].as_u64().context("RLIMIT_NOFILE soft")?;
        let hard = sample["hard"].as_u64().context("RLIMIT_NOFILE hard")?;
        let time: u128 = sample["timestamp_ns"]
            .as_str()
            .context("FD sample timestamp")?
            .parse()?;
        ensure!(
            count > 0 && count <= soft && soft <= hard && time >= previous_time,
            "invalid Task 4 FD occupancy/limit sample"
        );
        if let Some((baseline_soft, baseline_hard)) = baseline {
            ensure!(
                hard == baseline_hard,
                "Task 4 FD hard limit changed during case"
            );
            if index == 1 {
                // Session::start may raise soft to hard before the first link.
                // Its best-effort setrlimit also permits the original soft.
                let session = matches!(
                    case,
                    "detailed" | "detailed-identity" | "highslot-exit" | "highslot-exec"
                );
                ensure!(
                    soft == baseline_soft || (session && soft == baseline_hard),
                    "Task 4 FD attach limit transition changed"
                );
                attached_soft = Some(soft);
            } else {
                ensure!(
                    attached_soft == Some(soft),
                    "Task 4 FD limit changed after attach"
                );
            }
        } else {
            baseline = Some((soft, hard));
        }
        previous_time = time;
    }
    Ok(())
}

fn task4_synthetic_terminal(calls: u64) -> serde_json::Value {
    serde_json::json!({
        "kind":"terminal","phase":"terminal","ring_loss":0,
        "raw_calls":calls,"rendered":calls,"pending":0,"orphan_ops":0,"unmatched_closes":0,
        "kernel":{
            "ring_loss":0,"start_insert_failures":0,"unmatched_returns":0,
            "rv_update_failures":0,"cgroup_scope_failures":0,"semantic_capture_failures":0,
            "template_tail_failures":0,"unregistered_mechanisms":0,"abi_refusals":0
        },
        "discovery":{
            "ring_loss":0,"export_state_failures":0,"export_bounded_read_failures":0,
            "loader_hits":0,"loader_state_read_failures":0,"abi_refusals":0
        }
    })
}

#[test]
fn task4_file_replay_rejects_swapped_physical_calls_and_changed_rendering() -> Result<()> {
    let offsets = serde_json::to_vec(&serde_json::json!([
        {"dev":1,"ino":2,"offset":64}, {"dev":1,"ino":2,"offset":80}
    ]))?;
    let mut ledger = Vec::new();
    ledger.push(serde_json::json!({"kind":"barrier","phase":"pre_go","reply":"GO 77"}));
    let mut raw = Vec::new();
    let mut rendered = Vec::new();
    for position in 0..4 {
        let slot = position / 2;
        let rv = if position % 2 == 0 { 0_u64 } else { 5 };
        let input = rv.wrapping_sub(slot as u64);
        ledger.push(
            serde_json::json!({"kind":"call","phase":"after_go", "position":position,
            "slot":slot,"input":input,"rv":rv,
            "reply":format!("RETURNED {slot} {input} {rv}")}),
        );
        raw.push(
            serde_json::json!({"kind":"call","phase":"after_go", "position":position,
            "slot":slot,"rv":rv,"pid_tgid":(77_u64<<32)|77,
            "event_type":event_type::CALL,"image":{"task_cookie":1,"exec_id":0},
            "dev":1,"ino":2,"offset":if slot == 0 {64} else {80},
            "ts_ns":position+11,"duration_ns":1}),
        );
        let rv_label = pkcs11_types::CkRv(rv).to_string();
        let rv_label = rv_label.split(" (").next().unwrap_or(&rv_label);
        rendered.extend_from_slice(format!("owned_{slot} -> {rv_label} \n").as_bytes());
    }
    for slot in 0..2 {
        raw.push(
            serde_json::json!({"kind":"stats","phase":"after_go","slot":slot,
            "entered":2,"returned":2,"errors":1,"in_flight":0}),
        );
        for rv in [0, 5] {
            raw.push(
                serde_json::json!({"kind":"rv","phase":"after_go","slot":slot,
                "rv":rv,"count":1}),
            );
        }
    }
    let lines = |rows: &[serde_json::Value]| -> Result<Vec<u8>> {
        let mut bytes = Vec::new();
        for row in rows {
            serde_json::to_writer(&mut bytes, row)?;
            bytes.push(b'\n');
        }
        Ok(bytes)
    };
    let ledger_bytes = lines(&ledger)?;
    assert!(
        task4_replay_files(
            "detailed",
            &ledger_bytes,
            &lines(&raw)?,
            &rendered,
            &offsets
        )
        .is_err(),
        "replay accepted per-ID rows without terminal reducer/loss observation"
    );
    raw.push(task4_synthetic_terminal(4));
    let raw_bytes = lines(&raw)?;
    assert!(
        task4_replay_files("detailed", &ledger_bytes, &raw_bytes, &rendered, &offsets).is_err(),
        "replay accepted coherent CALL images without an independent held START witness"
    );
    raw.insert(
        0,
        serde_json::json!({
            "kind":"image_witness","phase":"held_first_call","position":0,"slot":0,
            "pid_tgid":(77_u64<<32)|77,"ts_ns":10,
            "image":{"task_cookie":1,"exec_id":0}
        }),
    );
    let raw_bytes = lines(&raw)?;
    ensure!(
        task4_replay_files("detailed", &ledger_bytes, &raw_bytes, &rendered, &offsets)? == (4, 4)
    );
    raw.swap(1, 3);
    assert!(
        task4_replay_files(
            "detailed",
            &ledger_bytes,
            &lines(&raw)?,
            &rendered,
            &offsets
        )
        .is_err()
    );
    raw.swap(1, 3);
    let mut missing = raw.clone();
    missing.pop();
    assert!(
        task4_replay_files(
            "detailed",
            &ledger_bytes,
            &lines(&missing)?,
            &rendered,
            &offsets
        )
        .is_err()
    );
    let mut bad_stats = raw.clone();
    bad_stats
        .iter_mut()
        .find(|row| row["kind"] == "stats")
        .context("STATS row")?["entered"] = serde_json::json!(3);
    assert!(
        task4_replay_files(
            "detailed",
            &ledger_bytes,
            &lines(&bad_stats)?,
            &rendered,
            &offsets
        )
        .is_err()
    );
    let mut bad_rv = raw.clone();
    bad_rv
        .iter_mut()
        .find(|row| row["kind"] == "rv")
        .context("RV row")?["count"] = serde_json::json!(2);
    assert!(
        task4_replay_files(
            "detailed",
            &ledger_bytes,
            &lines(&bad_rv)?,
            &rendered,
            &offsets
        )
        .is_err()
    );
    let mut bad_physical = raw.clone();
    bad_physical[1]["offset"] = serde_json::json!(80);
    assert!(
        task4_replay_files(
            "detailed",
            &ledger_bytes,
            &lines(&bad_physical)?,
            &rendered,
            &offsets
        )
        .is_err()
    );
    let mut changed = rendered.clone();
    changed[6] = b'9';
    assert!(task4_replay_files("detailed", &ledger_bytes, &raw_bytes, &changed, &offsets).is_err());
    let mut changed_image = raw.clone();
    for row in &mut changed_image {
        if row["kind"] == "call" {
            row["image"]["task_cookie"] = serde_json::json!(2);
        }
    }
    assert!(
        task4_replay_files(
            "detailed",
            &ledger_bytes,
            &lines(&changed_image)?,
            &rendered,
            &offsets
        )
        .is_err()
    );
    let mut changed_timestamp = raw;
    changed_timestamp[1]["ts_ns"] = serde_json::json!(12);
    assert!(
        task4_replay_files(
            "detailed",
            &ledger_bytes,
            &lines(&changed_timestamp)?,
            &rendered,
            &offsets
        )
        .is_err()
    );
    Ok(())
}

#[test]
fn task4_inventory_replay_requires_observed_repeat_snapshot() -> Result<()> {
    let offsets = serde_json::to_vec(&serde_json::json!([
        {"dev":1,"ino":2,"offset":64},{"dev":1,"ino":2,"offset":80}
    ]))?;
    let mut ledger = vec![serde_json::json!({"kind":"barrier","phase":"after_go","reply":"GO 77"})];
    for (position, slot) in [0_u64, 1, 0, 1].into_iter().enumerate() {
        let input = 0_u64.wrapping_sub(slot);
        ledger.push(serde_json::json!({"kind":"call","phase":if position < 2 {"after_go"} else {"after_repeat"},
            "position":position,"slot":slot,"input":input,"rv":0,
            "reply":format!("RETURNED {slot} {input} 0")}));
    }
    let mut raw = Vec::new();
    for (phase, value) in [
        ("pre_go", 0),
        ("after_go", 1),
        ("after_repeat", 1),
        ("terminal", 1),
    ] {
        for slot in 0..2 {
            raw.push(serde_json::json!({"kind":"usage","phase":phase,"slot":slot,"value":value}));
        }
    }
    let lines = |rows: &[serde_json::Value]| -> Result<Vec<u8>> {
        let mut bytes = Vec::new();
        for row in rows {
            serde_json::to_writer(&mut bytes, row)?;
            bytes.push(b'\n');
        }
        Ok(bytes)
    };
    let ledger_bytes = lines(&ledger)?;
    assert!(
        task4_replay_files("inventory", &ledger_bytes, &lines(&raw)?, b"", &offsets).is_err(),
        "replay accepted map cells without independent repeat snapshot metadata"
    );
    for (phase, positive, newly) in [
        ("pre_go", 0, vec![]),
        ("after_go", 2, vec![0, 1]),
        ("after_repeat", 2, vec![]),
        ("terminal", 2, vec![]),
    ] {
        raw.push(
            serde_json::json!({"kind":"usage_phase","phase":phase,"cells_read":2,
            "positive_count":positive,"newly_positive":newly}),
        );
    }
    raw.push(serde_json::json!({"kind":"terminal","phase":"terminal",
        "usage_positive":2,"terminal_unsettled":true,
        "usage_integrity_failures":0,"usage_read_failures":0}));
    assert!(
        task4_replay_files("inventory", &ledger_bytes, &lines(&raw)?, b"", &offsets).is_err(),
        "replay accepted final all-positive cells without serial first-call usage observations"
    );
    let mut ordered = Vec::new();
    let mut first_step = None;
    for phase in ["pre_go", "after_go", "after_repeat", "terminal"] {
        ordered.push(
            raw.iter()
                .find(|row| row["kind"] == "usage_phase" && row["phase"] == phase)
                .context("fixture phase")?
                .clone(),
        );
        ordered.extend(
            raw.iter()
                .filter(|row| row["kind"] == "usage" && row["phase"] == phase)
                .cloned(),
        );
        if phase == "pre_go" {
            first_step = Some(ordered.len());
            for slot in 0..2 {
                ordered.push(serde_json::json!({
                    "kind":"usage_step","phase":"after_go","position":slot,
                    "slot":slot,"before":0,"after":1
                }));
            }
        }
    }
    ordered.push(
        raw.iter()
            .find(|row| row["kind"] == "terminal")
            .context("fixture terminal")?
            .clone(),
    );
    raw = ordered;
    let first_step = first_step.context("fixture first step")?;
    ensure!(
        task4_replay_files("inventory", &ledger_bytes, &lines(&raw)?, b"", &offsets)? == (4, 0)
    );
    let mut swapped_steps = raw.clone();
    swapped_steps.swap(first_step, first_step + 1);
    assert!(
        task4_replay_files(
            "inventory",
            &ledger_bytes,
            &lines(&swapped_steps)?,
            b"",
            &offsets
        )
        .is_err()
    );
    let mut steps_after_snapshot = raw.clone();
    let after_go = steps_after_snapshot
        .iter()
        .position(|row| row["kind"] == "usage_phase" && row["phase"] == "after_go")
        .context("after-GO fixture phase")?;
    steps_after_snapshot.swap(first_step, after_go);
    assert!(
        task4_replay_files(
            "inventory",
            &ledger_bytes,
            &lines(&steps_after_snapshot)?,
            b"",
            &offsets
        )
        .is_err()
    );
    let mut wrong_step = raw.clone();
    wrong_step[first_step]["after"] = serde_json::json!(0);
    assert!(
        task4_replay_files(
            "inventory",
            &ledger_bytes,
            &lines(&wrong_step)?,
            b"",
            &offsets
        )
        .is_err()
    );
    raw.iter_mut()
        .find(|row| row["kind"] == "usage_phase" && row["phase"] == "after_repeat")
        .context("repeat phase")?["newly_positive"] = serde_json::json!([511]);
    assert!(task4_replay_files("inventory", &ledger_bytes, &lines(&raw)?, b"", &offsets).is_err());
    Ok(())
}

#[test]
fn task4_inventory_replay_accepts_exact_n511_boundary_repeats() -> Result<()> {
    const N: usize = 511;
    let offsets = serde_json::to_vec(
        &(0..N)
            .map(|slot| {
                serde_json::json!({
                    "dev":1,"ino":2,"offset":64+16*slot
                })
            })
            .collect::<Vec<_>>(),
    )?;
    let mut ledger = vec![serde_json::json!({
        "kind":"barrier","phase":"after_go","reply":"GO 77"
    })];
    for (position, slot) in (0..N).chain([0, N - 1]).enumerate() {
        let input = 0_u64.wrapping_sub(slot as u64);
        ledger.push(serde_json::json!({
            "kind":"call","phase":if position < N {"after_go"} else {"after_repeat"},
            "position":position,"slot":slot,"input":input,"rv":0,
            "reply":format!("RETURNED {slot} {input} 0")
        }));
    }
    let mut raw = Vec::new();
    for (phase, value, positive, newly) in [
        ("pre_go", 0, 0, Vec::new()),
        ("after_go", 1, N, (0..N).collect()),
        ("after_repeat", 1, N, Vec::new()),
        ("terminal", 1, N, Vec::new()),
    ] {
        if phase == "after_go" {
            for slot in 0..N {
                raw.push(serde_json::json!({
                    "kind":"usage_step","phase":"after_go","position":slot,
                    "slot":slot,"before":0,"after":1
                }));
            }
        }
        raw.push(serde_json::json!({
            "kind":"usage_phase","phase":phase,"cells_read":N,
            "positive_count":positive,"newly_positive":newly
        }));
        for slot in 0..N {
            raw.push(serde_json::json!({
                "kind":"usage","phase":phase,"slot":slot,"value":value
            }));
        }
    }
    raw.push(serde_json::json!({
        "kind":"terminal","phase":"terminal","usage_positive":N,
        "terminal_unsettled":true,"usage_integrity_failures":0,"usage_read_failures":0
    }));
    let jsonl = |rows: &[serde_json::Value]| -> Result<Vec<u8>> {
        let mut bytes = Vec::new();
        for row in rows {
            serde_json::to_writer(&mut bytes, row)?;
            bytes.push(b'\n');
        }
        Ok(bytes)
    };
    ensure!(
        task4_replay_files("inventory", &jsonl(&ledger)?, &jsonl(&raw)?, b"", &offsets)?
            == (N + 2, 0)
    );
    Ok(())
}

#[test]
fn task4_resource_samples_require_all_phases_and_stable_limit() -> Result<()> {
    let sample = |phase: &str, count: u64, soft: u64| {
        serde_json::json!({
            "phase":phase,"fd_count":count,"soft":soft,"hard":8192,"timestamp_ns":"100"
        })
    };
    let complete = vec![
        sample("baseline", 10, 8192),
        sample("post_attach", 4230, 8192),
        sample("pre_detach", 4230, 8192),
    ];
    task4_validate_resource_samples("detailed", &complete)?;
    assert!(task4_validate_resource_samples("detailed", &complete[..2]).is_err());
    let mut changed = complete;
    changed[2]["soft"] = serde_json::json!(4096);
    assert!(task4_validate_resource_samples("detailed", &changed).is_err());
    Ok(())
}
