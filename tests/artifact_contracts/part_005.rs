
#[allow(clippy::too_many_arguments)]
fn assert_live_discovery_host_contract(
    bodies: &LiveDiscoveryBodies,
    attach: &str,
    scope: &str,
    events: &str,
    hooks: &str,
    engine: &str,
    main: &str,
) -> Result<(), String> {
    check_policy_maps(
        &bodies.base,
        &bodies.feature,
        &bodies.freeze,
        &bodies.defers,
        &bodies.read_meta,
        &bodies.compare_meta,
        &bodies.policy_maps,
        &bodies.prepare_inner,
    )?;
    require_contract_marker(
        attach,
        "const FEATURE_POLICY_MAPS: [(&str, ExactMapMetadata); 2]",
        "two feature policy maps",
    )?;
    require_contract_marker(
        attach,
        "const TAIL_POLICY_MAP: &str = \"TAIL_CALLS\";",
        "TAIL_CALLS policy-map alias",
    )?;
    require_contract_marker(
        attach,
        "const PAIR_POLICY_MAP: &str = \"PAIR_CALLS\";",
        "PAIR_CALLS policy-map alias",
    )?;
    for (marker, contract) in [
        (
            "pub(crate) struct OwnedPauseGeneration {\n    pub(super) tgid: u32,\n    pub(super) generation: NonZeroU64,\n}",
            "opaque owned pause capability",
        ),
        ("pub(crate) ebpf: Ebpf,", "crate-only mutable Ebpf"),
        (
            "pause_generation: Option<OwnedPauseGeneration>,",
            "five-argument Session start",
        ),
        (
            "pub fn event_drain(&mut self) -> Result<&mut events::OwnedDrain>",
            "fixed-purpose public EVENTS drain",
        ),
        (
            "pub(crate) fn discovery_dequeue(",
            "crate-only one-item DISCOVERY dequeue",
        ),
        (
            "discovery_consumer: Option<events::OwnedDiscoveryDrain>,",
            "session-owned retained DISCOVERY cursor",
        ),
        (
            "events::OwnedDiscoveryDrain::for_session(&self.ebpf, &self.discovery_domain)",
            "one exact-map DISCOVERY consumer construction",
        ),
        (
            "pub(crate) fn pause_cell(&mut self) -> &mut PauseCell",
            "pause cell lent to its owner",
        ),
    ] {
        require_contract_marker(attach, marker, contract)?;
    }
    for (marker, contract) in [
        (
            "pub(crate) type OwnedDiscoveryDrain = DiscoveryDrain<aya::maps::RingBuf<MapData>>;",
            "separate retained discovery drain owner",
        ),
        (
            "DISCOVERY map does not match retained domain",
            "exact DISCOVERY map identity check",
        ),
        (
            "pub(crate) enum DiscoveryItem {\n    Record(DiscoveryRecord),\n    Malformed,\n}",
            "explicit one-item discovery outcome",
        ),
    ] {
        require_contract_marker(events, marker, contract)?;
    }
    for (marker, contract) in [
        ("pub fn id(&self, name: &str)", "stable hook ID lookup"),
        ("pub fn by_id(&self, id: u32)", "stable hook reverse lookup"),
    ] {
        require_contract_marker(hooks, marker, contract)?;
    }

    for banned in ["pub tgid:", "pub generation:", "from_parts", "into_parts"] {
        if attach.contains(banned) {
            return Err(format!("opaque pause capability exposes {banned:?}"));
        }
    }
    check_pause_route(
        &bodies.selected,
        &bodies.backend,
        split_sources::item_index("src/attach.rs", "Session::start_with_selected"),
        split_sources::item_index("src/attach.rs", "Session::start_on_backend"),
    )?;
    check_preparation_order(&bodies.prep)?;

    for (marker, contract) in [
        (
            "pub(crate) fn publish(",
            "crate-only raw generation-token publication",
        ),
        ("HashMap<_, u32, u64>", "u64 PID_FILTER value"),
        ("generation_token.unwrap_or(1)", "fixed ordinary PID token"),
        ("FLAG_PAUSE_ENABLED", "pause config bit"),
        (
            "open_cgroup_dir(path)",
            "opened cgroup descriptor via the no-symlink seam",
        ),
        ("RESOLVE_NO_SYMLINKS", "openat2 fast path refuses symlinks"),
        (
            "let id = dir\n        .metadata()",
            "retained cgroup inode identity",
        ),
        (
            "publish_cgroup_fd_with(dir, |directory|",
            "retained cgroup descriptor publication seam",
        ),
        ("groups.set(0, directory, 0)?", "cgroup insertion proof"),
    ] {
        require_contract_marker(scope, marker, contract)?;
    }

    // Both Detailed and counters use one Engine-owned start route. It passes
    // the same owned-child capability, exact optional counter spec, the
    // capture's retained return-probe admission, and the extensive-mode
    // flag into the shared Session factory.
    split_sources::assert_absent_in_run("Session::start(", "engine-owned start route");
    split_sources::assert_absent_in_run("Session::start_counter(", "engine-owned start route");
    split_sources::assert_absent_in_run("Session::start_for_capture(", "engine-owned start route");
    if main.contains("Session::start(")
        || main.contains("Session::start_counter(")
        || main.contains("Session::start_for_capture(")
        || engine.contains("Session::start(")
        || engine.contains("Session::start_counter(")
        || engine.matches("Session::start_for_capture(").count() != 1
        || engine
            .matches("Session::start_for_capture(\n                    plan,\n                    scope,\n                    pinned,\n                    policy,\n                    pause_generation.take(),\n                    ring_bytes,\n                    owned_child,\n                    backend,\n                    counter.as_ref(),\n                    admission.clone(),\n                    track_short_lived,\n                )")
            .count()
            != 1
        || engine
            .matches("self.start_session_with(policy, None, None, ring_bytes, backend)")
            .count()
            != 1
        || engine
            .matches("let generation = OwnedPauseGeneration::from_owned_child(child);")
            .count()
            != 1
        || attach
            .matches("fn from_owned_child(child: &OwnedChild)")
            .count()
            != 1
    {
        return Err(
            "Engine must own one shared Session::start route and one owned-child capability caller"
                .into(),
        );
    }
    // Task 8 Step 2 moved the one profile loop and the one trace loop out of
    // the binary into `src/run.rs`, so `profile`, `trace` and `run` share
    // exactly one of each. The seam contract follows the loops: neither the
    // binary nor the loop module may reach past `Session::event_drain`, and
    // the two drains are still exactly the periodic one and the terminal one.
    split_sources::assert_absent_in_run(
        "OwnedDrain::for_session",
        "fixed-purpose event drain seam",
    );
    split_sources::assert_count_in_run(
        "session.event_drain()?",
        2,
        "fixed-purpose event drain seam",
    );
    if main.contains("OwnedDrain::for_session") || main.contains("session.event_drain()?") {
        return Err("the binary must use only the fixed-purpose event drain seam".into());
    }
    // The session takes the map out of the object once and hands it to the
    // pause owner's cell; no other handle to it exists.
    if attach.matches("PauseCell::take(&mut ebpf, pause_key)").count() != 1
        || attach.contains("map(\"PAUSE_PIDS\")")
        || attach.contains("map_mut(\"PAUSE_PIDS\")")
        || scope.contains("PAUSE_PIDS")
    {
        return Err("only the pause cell may hold the pause authorization map".into());
    }
    for (marker, contract) in [
        (
            "let object_has_unsafe = flavor.unsafe_present;",
            "object-feature inventory selection",
        ),
        (
            "for name in expected_programs(object_has_unsafe)",
            "complete object program load",
        ),
        (
            "publish_and_freeze_tail_calls(&mut ebpf, unsafe_enabled)",
            "safe-policy handling in the unsafe object",
        ),
        (
            "\"interface_list_worker\"",
            "interface-list worker program inventory",
        ),
    ] {
        require_contract_marker(attach, marker, contract)?;
    }
    check_scheduling_absence(&bodies.production)?;
    check_preparation_arms(&bodies.prepare_inner)?;
    check_dynamic_attachment(&[
        &bodies.start_inner,
        &bodies.dynamic_loader,
        &bodies.dynamic_export,
        &bodies.static_targets,
    ])?;
    check_tail_helpers(&bodies.tail, &bodies.pair, &bodies.tail_pub)
}

#[allow(clippy::too_many_arguments)]
fn assert_owned_run_pause_internal_contract(
    timed_body: &str,
    attach: &str,
    events: &str,
    engine: &str,
    library: &str,
    main: &str,
    pause: &str,
) -> Result<(), String> {
    for (source, marker, contract) in [
        (library, "pub(crate) mod run;", "crate-private run module"),
        (
            pause,
            "pub(crate) struct PauseCoordinator",
            "crate-private pause coordinator",
        ),
        (
            pause,
            "ebpf.take_map(\"PAUSE_PIDS\")",
            "pause cell as the only pause map holder",
        ),
        (
            pause,
            "pub(crate) struct SessionPauseIo",
            "fixed Session/Engine pause adapter",
        ),
        (
            split_sources::item_body("src/run.rs", "struct OwnedChild"),
            "pub(crate) struct OwnedChild",
            "crate-private owned child",
        ),
        (
            attach,
            "fn from_owned_child(child: &OwnedChild)",
            "owned-child-only capability",
        ),
        (
            events,
            "pub(crate) enum DiscoveryItem",
            "one-item discovery result",
        ),
        (
            engine,
            "let generation = OwnedPauseGeneration::from_owned_child(child);",
            "sole present-capability construction",
        ),
        (
            pause,
            ".apply_discovery_batch_with(",
            "sole Engine discovery application authority",
        ),
        (
            pause,
            "self.child.pin().send_signal(libc::SIGCONT)",
            "original-pidfd resume authority",
        ),
    ] {
        require_contract_marker(source, marker, contract)?;
    }
    if main.contains("OwnedChild")
        || main.contains("PauseCoordinator")
        || library.contains("pub mod run;")
        || attach.contains("pub struct OwnedPauseGeneration")
        || engine
            .matches("let generation = OwnedPauseGeneration::from_owned_child(child);")
            .count()
            != 1
    {
        return Err("Task 7 machinery must remain internal and owned-child-only".into());
    }
    check_timed_dequeue(timed_body)
}

fn assert_static_attach_scheduling_contract(ordinary: &str, journal: &str) -> Result<(), String> {
    check_scheduling_contract(ordinary, journal)
}

fn assert_static_descriptor_cookie_contract(
    ordinary: &str,
    journal: &str,
    constructor: &str,
    attach_targets: &str,
    ebpf: &str,
    owner: &str,
    flow: &str,
) -> Result<(), String> {
    assert_static_attach_scheduling_contract(ordinary, journal)?;
    check_cookie_sections(constructor, attach_targets)?;

    assert_start_owner_seam(ebpf, owner)?;

    let cookie = contract_section(ebpf, "fn slot_of<C>", "/// Decode allowlisted")?;
    require_contract_marker(
        cookie,
        "cookie_slot(cookie_of(ctx))",
        "low cookie word slot decode",
    )?;
    require_contract_marker(
        cookie,
        "DESCRIPTORS\n        .get(cookie_descriptor(cookie_of(ctx)))",
        "high cookie word descriptor lookup",
    )?;
    require_contract_marker(
        cookie,
        ".unwrap_or(SlotSemantics::COUNT_ONLY)",
        "missing descriptor count-only fallback",
    )?;

    let primary_and_templates = contract_section(
        ebpf,
        "pub fn p11_entry(ctx: ProbeContext) -> u32 {",
        "pub fn p11_entry_template_second",
    )?;
    for (marker, contract) in [
        (
            "p11_entry_impl::<0, ENTRY_ABI_MIXED, false>(ctx, core::ptr::null_mut())",
            "default mixed-ABI p11_entry descriptor consumer",
        ),
        (
            "p11_entry_impl::<0, ENTRY_ABI_LP64, false>(ctx, core::ptr::null_mut())",
            "diagnostic p11_entry LP64 descriptor consumer",
        ),
        (
            "p11_entry_impl::<0, ENTRY_ABI_ILP32, false>(ctx, core::ptr::null_mut())",
            "diagnostic p11_entry_ia32 descriptor consumer",
        ),
        (
            "p11_entry_impl::<1, ENTRY_ABI_MIXED, false>(ctx, core::ptr::null_mut())",
            "p11_entry_template descriptor consumer",
        ),
        (
            "p11_entry_impl::<2, ENTRY_ABI_MIXED, false>(ctx, core::ptr::null_mut())",
            "p11_entry_template_types descriptor consumer",
        ),
        (
            "p11_entry_impl::<3, ENTRY_ABI_MIXED, false>(ctx, core::ptr::null_mut())",
            "p11_entry_template_pair descriptor consumer",
        ),
    ] {
        require_contract_marker(primary_and_templates, marker, contract)?;
    }

    let template_second = contract_section(
        ebpf,
        "pub fn p11_entry_template_second(ctx: ProbeContext) -> u32 {",
        "fn record_aggregate_start(",
    )?;
    for (marker, contract) in [
        ("let slot = slot_of(&ctx);", "template-second low-word slot"),
        (
            "let key = StartKey {\n        pid_tgid: helpers::bpf_get_current_pid_tgid(),\n        slot,\n        _pad: 0,\n    };",
            "template-second START slot",
        ),
        ("owned_start_mut(&key)", "template-second START lookup"),
        (
            "capture::switched_at_entry(start.capture)",
            "template-second stored count-only bit",
        ),
        ("semantics_of(&ctx)", "template-second descriptor consumer"),
    ] {
        require_contract_marker(template_second, marker, contract)?;
    }

    let entry = contract_section(
        ebpf,
        "fn p11_entry_impl<const TEMPLATE_MODE: u8, const ENTRY_ABI: u8, const JOURNAL: bool>(",
        "#[uretprobe]",
    )?;
    // Fix6 kind rule: the entry reads the attach cookie once and derives
    // both words (slot for STATS/START, descriptor for the nesting kind),
    // instead of one helper call per word. The low-word-slot and canonical
    // descriptor properties hold; only the call spelling changed.
    for (marker, contract) in [
        ("let cookie = cookie_of(&ctx);", "entry single cookie read"),
        ("let slot = cookie_slot(cookie);", "entry low-word slot"),
        ("cookie_descriptor(cookie),", "entry descriptor word"),
        ("STATS.get_ptr_mut(slot)", "entry STATS slot"),
        (
            "let key = StartKey {\n        pid_tgid: helpers::bpf_get_current_pid_tgid(),\n        slot,\n        _pad: 0,\n    };",
            "entry START slot",
        ),
        ("let semantics = if count_only {", "entry count-only switch"),
        ("semantics_of(&ctx)", "entry descriptor consumer"),
    ] {
        require_contract_marker(entry, marker, contract)?;
    }

    let returned = contract_section(
        ebpf,
        "pub fn p11_return(ctx: RetProbeContext) -> u32 {",
        "#[unsafe(no_mangle)]\n#[inline(never)]\npub extern \"C\" fn p11_link_fork_allowed",
    )?;
    for (marker, contract) in [
        ("let slot = slot_of(&ctx);", "return low-word slot"),
        (
            "let key = StartKey {\n        pid_tgid: helpers::bpf_get_current_pid_tgid(),\n        slot,\n        _pad: 0,\n    };",
            "return START slot",
        ),
        ("p11_owner_start_get(&key, 0)", "return START lookup"),
        ("owned_start_remove(&key, true)", "return START removal"),
        ("STATS.get_ptr_mut(slot)", "return STATS slot"),
        (
            "let rk = RvKey { slot, _pad: 0, rv };",
            "return RV_COUNTS slot",
        ),
        ("rv_count_add(&rk)", "return RV_COUNTS update"),
        (
            "(*raw).event),\n                    &start,\n                    key.slot,\n                    &facts,",
            "ordinary Event.slot",
        ),
        (
            "(*raw).base.event),\n                &*start,\n                key.slot,\n                &facts,",
            "object Event.slot",
        ),
        (
            "capture::switched_at_entry(start.capture)",
            "return stored count-only bit",
        ),
        ("semantics_of(ctx)", "return descriptor consumer"),
    ] {
        require_contract_marker(returned, marker, contract)?;
    }
    // Each of the three return implementations builds its facts
    // through the shared outlined consumer above: dropping any call
    // would bypass descriptor semantics for that implementation's
    // emission. The ordinary half and the monomorphic ordinary object
    // copy capture with the false specialization; the generic
    // (journal) object copy threads its JOURNAL parameter.
    let ordinary_facts =
        contract_section(ebpf, "fn ordinary_return(", "fn object_return_ordinary(")?;
    let object_ordinary_facts = contract_section(
        ebpf,
        "fn object_return_ordinary(",
        "fn object_return<const JOURNAL: bool, Record: ReturnPayload>(",
    )?;
    let object_facts = contract_section(
        ebpf,
        "fn object_return<const JOURNAL: bool, Record: ReturnPayload>(",
        "#[unsafe(no_mangle)]\n#[inline(never)]\npub extern \"C\" fn p11_link_fork_allowed",
    )?;
    for (section, specialization, contract) in [
        (
            ordinary_facts,
            "capture_return_facts::<false>",
            "ordinary return",
        ),
        (
            object_ordinary_facts,
            "capture_return_facts::<false>",
            "ordinary object return",
        ),
        (
            object_facts,
            "capture_return_facts::<JOURNAL>",
            "generic object return",
        ),
    ] {
        if section.matches("capture_return_facts::<").count() != 1
            || !section.contains(specialization)
        {
            return Err(format!(
                "{contract} must consume descriptor facts exactly once with its own specialization"
            ));
        }
    }
    // No-new-site guard: exactly the three justified calls above.
    if returned.matches("capture_return_facts::<").count() != 3 {
        return Err("each return implementation must consume descriptor facts exactly once".into());
    }
    // fill_call_event stores its slot parameter into Event.slot: the sink
    // half of the call-site slot markers above.
    require_contract_marker(
        flow,
        "core::ptr::write(core::ptr::addr_of_mut!((*out).slot), slot);",
        "Event.slot sink",
    )?;

    // The RV_COUNTS row for that cookie slot is counted exactly: an existing
    // row takes an in-place atomic add, a missing one is created only with
    // BPF_NOEXIST, and a lost create race retries the in-place add. A
    // get-then-overwrite update would drop concurrent increments.
    let rv_update = contract_section(
        ebpf,
        "fn rv_count_add(key: &RvKey) -> bool {",
        "#[uretprobe]",
    )?;
    for (marker, contract) in [
        (
            "if let Some(cell) = RV_COUNTS.get_ptr_mut(key) {\n        counter_add(cell, 1);",
            "RV_COUNTS in-place atomic add",
        ),
        (
            ".insert(key, &one, aya_ebpf::bindings::BPF_NOEXIST as u64)",
            "RV_COUNTS create only with BPF_NOEXIST",
        ),
        (
            "match RV_COUNTS.get_ptr_mut(key) {\n        Some(cell) => {\n            counter_add(cell, 1);",
            "RV_COUNTS create-race retry",
        ),
    ] {
        require_contract_marker(rv_update, marker, contract)?;
    }
    if rv_update.contains(".insert(key, &one, 0)") || rv_update.contains("RV_COUNTS.get(") {
        return Err("RV_COUNTS must not be read and overwritten".into());
    }
    Ok(())
}

#[test]
fn ordinary_entry_width_specialization_refuses_before_observation() {
    let ebpf = read("crates/ebpf/src/main.rs");
    let entry = between(
        &ebpf,
        "fn p11_entry_impl<const TEMPLATE_MODE: u8, const ENTRY_ABI: u8, const JOURNAL: bool>",
        "#[uretprobe]\npub fn p11_return",
    );
    let classify = entry
        .find("let Some(actual_layout) = probe_layout(&ctx)")
        .unwrap();
    let lp64 = entry.find("ENTRY_ABI == ENTRY_ABI_LP64").unwrap();
    let ilp32 = entry.find("ENTRY_ABI == ENTRY_ABI_ILP32").unwrap();
    let entered = entry.find("STATS.get_ptr_mut(slot)").unwrap();
    let aggregate = entry.find("FLAG_POLICY_AGGREGATE").unwrap();
    assert!(classify < lp64 && lp64 < ilp32 && ilp32 < entered && entered < aggregate);
    assert_eq!(
        entry[..entered]
            .matches("start_remove_for::<JOURNAL>(&key, false, JOURNAL_REASON_ABI_REFUSED)")
            .count(),
        3
    );
    assert_eq!(
        entry[..entered]
            .matches("bump_evidence(EVIDENCE_ABI_REFUSALS)")
            .count(),
        3
    );
    assert!(entry.contains("let layout = if ENTRY_ABI == ENTRY_ABI_LP64"));
    assert!(entry.contains("LinuxLayout::Lp64"));
    assert!(entry.contains("LinuxLayout::Ilp32"));

    let ordinary = split_sources::item_inner("src/attach.rs", "fn attach_targets_observed_with");
    let journal = split_sources::item_inner(
        "src/attach.rs",
        "fn attach_targets_observed_with_roots_journal",
    );
    let attach_targets_body = split_sources::item_inner("src/attach.rs", "Session::attach_targets");
    assert_static_attach_scheduling_contract(ordinary, journal).unwrap();
    let return_attach = "attach(slot_return, slot, slot_attach_point(slot))";
    require_before(
        journal,
        "collect::<Result<Vec<_>>>()?",
        return_attach,
        "ABI resolution before helper-mediated return attachment",
    )
    .unwrap();
    let direct_return_attach =
        journal.replacen(return_attach, "attach(return_program, slot, point)", 1);
    assert!(
        require_before(
            &direct_return_attach,
            "collect::<Result<Vec<_>>>()?",
            return_attach,
            "ABI resolution before helper-mediated return attachment",
        )
        .is_err(),
        "the return attachment must retain the shared slot attach point"
    );
    let late_resolution = journal
        .replacen("collect::<Result<Vec<_>>>()?", "unresolved_targets()", 1)
        .replacen(
            return_attach,
            &format!("{return_attach}; collect::<Result<Vec<_>>>()?"),
            1,
        );
    assert_ne!(late_resolution, journal);
    assert!(
        require_before(
            &late_resolution,
            "collect::<Result<Vec<_>>>()?",
            return_attach,
            "ABI resolution before helper-mediated return attachment",
        )
        .unwrap_err()
        .contains("out of order"),
        "the common scheduler must resolve every ABI before its first return attachment"
    );
    assert!(journal.contains("entry_program(&slot.semantics, policy, object_has_unsafe, *abi)"));
    check_production_attach_order(attach_targets_body).unwrap();
    let abi_resolution = "collect::<Result<_>>()?";
    let observed_attachment = "attach_targets_observed_with_roots(";
    let late_abi = attach_targets_body
        .replacen(abi_resolution, "", 1)
        .replacen(
            observed_attachment,
            &format!("{observed_attachment}{abi_resolution}"),
            1,
        );
    assert!(
        require_before(
            &late_abi,
            abi_resolution,
            observed_attachment,
            "retained ABI resolution before observed attachment",
        )
        .is_err(),
        "ABI resolution after the observed helper must be refused"
    );
}

fn canary_literals(source: &str) -> std::collections::BTreeSet<String> {
    source
        .split('"')
        .filter(|value| value.starts_with("CANARY_"))
        .map(str::to_owned)
        .collect()
}

/// Whether the self-test output proves one sentinel family was
/// exercised: the `scanner sentinel OK: {family}` line must match
/// whole, since `INTERFACE` prefixes `INTERFACEALIAS` and a
/// substring check would credit the former for the latter's line.
fn scanner_sentinel_line_present(output: &str, family: &str) -> bool {
    let want = format!("scanner sentinel OK: {family}");
    output.lines().any(|line| line == want)
}

/// Pids of live processes whose argv contains `marker`.
fn live_with_marker(marker: &str) -> Vec<u32> {
    let mut found = Vec::new();
    for entry in fs::read_dir("/proc").expect("/proc is readable").flatten() {
        let Some(pid) = entry
            .file_name()
            .to_str()
            .and_then(|name| name.parse::<u32>().ok())
        else {
            continue;
        };
        let Ok(cmdline) = fs::read(format!("/proc/{pid}/cmdline")) else {
            continue;
        };
        let state = fs::read_to_string(format!("/proc/{pid}/stat")).unwrap_or_default();
        let zombie = state
            .rsplit_once(") ")
            .is_some_and(|(_, tail)| tail.starts_with('Z') || tail.starts_with('X'));
        if !zombie && String::from_utf8_lossy(&cmdline).contains(marker) {
            found.push(pid);
        }
    }
    found
}

#[test]
fn group_runner_ends_and_reports_leaked_members_and_expired_runs() {
    // A runner that exits 0 but leaves a live child in its group fails, and
    // the child is ended. The child stops itself and ignores SIGHUP (as a
    // nohup'd tree does), so the kernel's orphaned-group SIGHUP+SIGCONT
    // only resumes it and it survives the leader.
    let marker = format!("p11scope-group-runner-{}", std::process::id());
    let leak = format!(
        "sh -c 'trap \"\" HUP; kill -STOP \"$$\"; sleep 30; : {marker}' \
         </dev/null >/dev/null 2>&1 & c=$!; i=0; \
         until grep -q '^State:[[:space:]]*T' /proc/$c/status 2>/dev/null; do \
         i=$((i + 1)); [ \"$i\" -lt 1000 ] || exit 9; sleep 0.01; done"
    );
    let panic = std::panic::catch_unwind(|| run_group("sh", &["-c", &leak]))
        .expect_err("a leaked member must fail the run");
    let message = panic
        .downcast_ref::<String>()
        .map(String::as_str)
        .unwrap_or_default();
    assert!(
        message.contains("left live process-group members"),
        "{message}"
    );
    let settled = std::time::Instant::now() + slack_duration(2);
    while !live_with_marker(&marker).is_empty() && std::time::Instant::now() < settled {
        std::thread::sleep(std::time::Duration::from_millis(10));
    }
    assert_eq!(live_with_marker(&marker), Vec::<u32>::new());

    // An expired deadline fails the run and ends the whole group.
    let hang = format!("sh -c 'sleep 30; : {marker}' & sleep 31; : {marker}");
    let panic = std::panic::catch_unwind(|| {
        run_group_within("sh", &["-c", &hang], std::time::Duration::from_secs(1))
    })
    .expect_err("an expired runner must fail");
    let message = panic
        .downcast_ref::<String>()
        .map(String::as_str)
        .unwrap_or_default();
    assert!(message.contains("exceeded its 1s deadline"), "{message}");
    let settled = std::time::Instant::now() + slack_duration(2);
    while !live_with_marker(&marker).is_empty() && std::time::Instant::now() < settled {
        std::thread::sleep(std::time::Duration::from_millis(10));
    }
    assert_eq!(live_with_marker(&marker), Vec::<u32>::new());
}

fn run_ok(program: &str, args: &[&str]) -> String {
    let output = run_group(program, args);
    assert!(
        output.status.success(),
        "{program} {args:?} exited {}\nstdout:\n{}\nstderr:\n{}",
        output.status,
        String::from_utf8_lossy(&output.stdout),
        String::from_utf8_lossy(&output.stderr)
    );
    String::from_utf8(output.stdout).expect("command stdout is UTF-8")
}

fn embedded_map_definitions() -> BTreeMap<String, [u32; 7]> {
    let directory = tempfile::tempdir().expect("temporary map-inspection directory");
    let object = directory.path().join("p11scope-ebpf");
    fs::write(&object, p11scope::EBPF_OBJECT).expect("write embedded eBPF object");
    let output = run_ok(
        "python3",
        &[
            "-I",
            "scripts/check-bpf-map-defs.py",
            "--json",
            object.to_str().unwrap(),
        ],
    );
    let inventory: serde_json::Value =
        serde_json::from_str(&output).expect("actual map inventory JSON");
    inventory["maps"]
        .as_object()
        .expect("map definitions object")
        .iter()
        .map(|(name, fields)| {
            let definition = [
                "type",
                "key_size",
                "value_size",
                "max_entries",
                "flags",
                "id",
                "pinning",
            ]
            .map(|field| {
                fields[field]
                    .as_u64()
                    .and_then(|value| u32::try_from(value).ok())
                    .unwrap_or_else(|| panic!("invalid map field {name}.{field}"))
            });
            (name.clone(), definition)
        })
        .collect()
}

fn embedded_symbols() -> String {
    let directory = tempfile::tempdir().expect("temporary symbol-inspection directory");
    let object = directory.path().join("p11scope-ebpf");
    fs::write(&object, p11scope::EBPF_OBJECT).expect("write embedded eBPF object");
    let output = Command::new("llvm-readelf")
        .args(["-sW", object.to_str().unwrap()])
        .output()
        .expect("run llvm-readelf");
    assert!(
        output.status.success(),
        "{}",
        String::from_utf8_lossy(&output.stderr)
    );
    String::from_utf8(output.stdout).expect("UTF-8 symbol table")
}

#[test]
fn official_build_is_safe_only() {
    let release = read("scripts/build-release.sh");
    assert!(release.contains("OFFICIAL_TARGET=\"$WORK/release-official\""));
    let official = between(
        &release,
        "=== p11scope: isolated safe-only official static build ===",
        "=== p11scope-discover: dynamic glibc + dynamic musl builds ===",
    );
    // The rustup shim dispatches on argv[0], so its resolved non-symlink path
    // is not invocable as cargo and a `+toolchain` selector cannot survive
    // path pinning. The official build runs the recorded toolchain binaries
    // directly, offline.
    let command = [
        "CARGO_TARGET_DIR=\"$OFFICIAL_TARGET\" \\",
        "CARGO_ENCODED_RUSTFLAGS=\"-C${RELEASE_FLAG_SEPARATOR}target-feature=+crt-static${RELEASE_FLAG_SEPARATOR}--remap-path-prefix=$RELEASE_SOURCE_ROOT=/p11scope${RELEASE_FLAG_SEPARATOR}--remap-path-prefix=$HOME/.cargo=/cargo${RELEASE_FLAG_SEPARATOR}--remap-path-prefix=$HOME/.rustup=/rustup\" \\",
        "RUSTC=\"$T4_TOOLCHAIN_RUSTC\" \\",
        "P11SCOPE_PREPARED_BPF_CARGO=\"$t4_nightly_cargo\" \\",
        "P11SCOPE_PREPARED_BPF_RUSTC=\"$t4_nightly_rustc\" \\",
        "    \"$T4_TOOLCHAIN_CARGO\" build --locked --offline --release \"$@\" \\",
        "        --target x86_64-unknown-linux-musl --bin p11scope",
    ]
    .join("\n");
    assert!(official.contains(&command));
    // FULL (default features) is the official capture mode; P0 is an explicit
    // selection, and an unknown mode refuses before the build.
    let modes = [
        "case ${RELEASE_CAPTURE_MODE-full} in",
        "    full) set -- ;;",
        "    p0) set -- --no-default-features --features stub-object-attributes ;;",
        "    *) echo \"invalid release capture mode: ${RELEASE_CAPTURE_MODE-}\" >&2; exit 1 ;;",
        "esac",
    ]
    .join("\n");
    assert!(
        official.contains(&modes),
        "official build capture-mode selection"
    );
    // The official bytes carry no build-host paths: the remap roots are the
    // resolved checkout and the refused-then-default Cargo and rustup homes.
    for definition in [
        "RELEASE_FLAG_SEPARATOR=$(printf '\\037')",
        "RELEASE_SOURCE_ROOT=$(pwd -P)",
    ] {
        assert!(
            official.contains(definition),
            "official build misses {definition}"
        );
    }
    assert!(
        !official
            .lines()
            .any(|line| line.trim_start().starts_with("RUSTFLAGS=")),
        "official build must pass its flags encoded, never as space-separated RUSTFLAGS"
    );
    assert!(
        !official.contains("cargo +"),
        "official build resolves cargo through the argv[0]-dispatching shim"
    );
    // The checker legs select the frozen inventory from the build's own
    // capture mode: full (default features) is wide, p0 (no default
    // features) is 512. The diagnostic object comes from the canary
    // feature build, which keeps default features, so it is always wide.
    for marker in [
        "    full) OFFICIAL_VARIANT=wide; JOURNAL_VARIANT=journal-wide ;;",
        "    p0) OFFICIAL_VARIANT=default; JOURNAL_VARIANT=journal ;;",
        "--policy-inventory --safe-variant \"$OFFICIAL_VARIANT\" --unsafe-variant wide-diagnostic \"$OFFICIAL_BPF\" \"$DIAGNOSTIC_BPF\"",
        "--inventory \"$JOURNAL_VARIANT\" \"$1\"",
        "--unsafe-unvalidated-metadata requires a build with",
    ] {
        assert!(official.contains(marker), "official build misses {marker}");
    }
}

/// The induced-gaps map pins track the wide default: all four isolated
/// builds keep default features, so the DEFAULT and RING legs pin the
/// wide RV width while the SMALL-state leg keeps its 1/1 pins.
#[test]
fn induced_gaps_map_pins_match_wide_default() {
    let induced = read("scripts/verify-induced-gaps.sh");
    for marker in [
        "\"$DEFAULT_BPF\" EVENTS=33554432 START=16384 RV_COUNTS=8192",
        "\"$RING_BPF\" EVENTS=4096 START=16384 RV_COUNTS=8192",
        "\"$STATE_BPF\" EVENTS=33554432 START=1 RV_COUNTS=1",
    ] {
        assert!(induced.contains(marker), "induced-gaps misses {marker}");
    }
    assert!(
        !induced.contains("RV_COUNTS=4096"),
        "induced-gaps must not pin the FULL-512 RV width on a wide build"
    );
}

/// The official release bytes keep the explicit P0 option (attribute gate
/// shut) for the verifier-budget lane; FULL is the default.
#[test]
fn official_build_is_p0_only() {
    let release = read("scripts/build-release.sh");
    let official = between(
        &release,
        "=== p11scope: isolated safe-only official static build ===",
        "=== p11scope-discover: dynamic glibc + dynamic musl builds ===",
    );
    assert!(
        official.contains("--features stub-object-attributes"),
        "official build must shut the attribute gate"
    );
}
