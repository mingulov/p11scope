
#[test]
fn safe_capture_entry_program_selection_never_uses_unsafe_templates() {
    let diagnostic = |semantics, policy, abi| entry_program(semantics, policy, true, abi);
    assert_eq!(
        diagnostic(
            &SlotSemantics::COUNT_ONLY,
            CapturePolicy::Allowlisted,
            ElfAbi::Lp64,
        ),
        "p11_entry"
    );
    for policy in [
        CapturePolicy::Allowlisted,
        CapturePolicy::AggregateOnly,
        CapturePolicy::UnsafeUnvalidatedMetadata,
    ] {
        assert_eq!(
            diagnostic(&SlotSemantics::COUNT_ONLY, policy, ElfAbi::Ilp32),
            "p11_entry_ia32"
        );
        assert_eq!(
            entry_program(&SlotSemantics::COUNT_ONLY, policy, false, ElfAbi::Ilp32),
            "p11_entry",
            "the default object keeps its mixed-ABI ordinary entry"
        );
    }

    let mut template = SlotSemantics::COUNT_ONLY;
    template.template0_arg = 1;
    assert_eq!(
        diagnostic(
            &template,
            CapturePolicy::UnsafeUnvalidatedMetadata,
            ElfAbi::Lp64,
        ),
        "p11_entry_template"
    );
    assert_eq!(
        diagnostic(&template, CapturePolicy::Allowlisted, ElfAbi::Lp64),
        "p11_entry"
    );
    assert_eq!(
        diagnostic(&template, CapturePolicy::AggregateOnly, ElfAbi::Lp64),
        "p11_entry"
    );

    let mut second_template = SlotSemantics::COUNT_ONLY;
    second_template.template0_arg = 2;
    second_template.template1_arg = 4;
    assert_eq!(
        diagnostic(
            &second_template,
            CapturePolicy::UnsafeUnvalidatedMetadata,
            ElfAbi::Ilp32,
        ),
        "p11_entry_template_pair"
    );

    let mut types_only = SlotSemantics::COUNT_ONLY;
    types_only.template0_arg = 2;
    types_only.semantic_flags = p11scope_ebpf_common::semantic_flags::TEMPLATE0_TYPES_ONLY;
    assert_eq!(
        diagnostic(
            &types_only,
            CapturePolicy::UnsafeUnvalidatedMetadata,
            ElfAbi::Ilp32,
        ),
        "p11_entry_template_types"
    );

    let mut async_call = SlotSemantics::COUNT_ONLY;
    async_call.async_name_arg = 1;
    assert_ne!(async_call.async_name_arg, ARG_NONE);
    assert_eq!(
        diagnostic(
            &async_call,
            CapturePolicy::UnsafeUnvalidatedMetadata,
            ElfAbi::Ilp32,
        ),
        "p11_entry_ia32"
    );
}

#[test]
fn safe_capture_exact_async_catalog_preserves_ids_and_rejects_unknown_names() {
    let catalog = standard_async_catalog().unwrap();
    let exact = p11scope_ebpf_common::FunctionNameKey::from_bytes(b"C_Encrypt\0").unwrap();
    let unknown = p11scope_ebpf_common::FunctionNameKey::from_bytes(b"C_EncryptX\0").unwrap();

    assert_eq!(catalog.len(), 104);
    assert_eq!(catalog.get(&exact), Some(&30));
    assert_eq!(catalog.get(&unknown), None);
}

#[test]
fn safe_capture_internal_output_correlation_values_do_not_enter_trace_output() {
    let raw_session = 0xdead_beef_cafe_babe;
    let raw_async_id = 0xfeed_face_1234_5678;
    let event = p11scope_ebpf_common::Event {
        session: raw_session,
        async_value: raw_async_id,
        mechanism: p11scope_ebpf_common::MECH_NONE,
        ..p11scope_ebpf_common::Event::default()
    };
    let line = crate::trace::format_line(&event, 0, "C_AsyncGetID", None);

    assert!(!line.contains(&format!("{raw_session:x}")));
    assert!(!line.contains(&format!("{raw_async_id:x}")));
    assert!(!line.contains(&raw_session.to_string()));
    assert!(!line.contains(&raw_async_id.to_string()));
}

/// Mutation caught: a caller can bind an owned generation capability to a
/// cgroup or a different PID before the load/mutation barrier.
#[test]
fn pause_capability_is_validated_into_one_private_full_key() {
    let capability = OwnedPauseGeneration {
        tgid: 42,
        generation: std::num::NonZeroU64::new(99).unwrap(),
    };
    assert!(pause_key_for(&Scope::Pid(41), Some(&capability)).is_err());
    let cgroup_dir = tempfile::tempdir().unwrap();
    let cgroup = crate::scope::cgroup(cgroup_dir.path()).unwrap();
    assert!(pause_key_for(&cgroup, Some(&capability)).is_err());
    assert!(pause_key_for(&Scope::System, Some(&capability)).is_err());

    let key = pause_key_for(&Scope::Pid(42), Some(&capability))
        .unwrap()
        .unwrap();
    assert_eq!(key.tgid, 42);
    assert_eq!(key.pad, 0);
    assert_eq!(key.generation_token, 99);
    assert!(pause_key_for(&Scope::Pid(42), None).unwrap().is_none());
}

/// A run-tree session binds its owned generation to the run
/// cgroup: the key names the owned child, proven by live
/// membership through the retained descriptor, never the path.
#[test]
fn pause_key_accepts_run_cgroup_naming_the_owned_child() {
    let dir = tempfile::tempdir().unwrap();
    std::fs::write(dir.path().join("cgroup.procs"), "4242\n").unwrap();
    let scope = crate::scope::cgroup(dir.path()).unwrap();
    let capability = OwnedPauseGeneration {
        tgid: 4242,
        generation: std::num::NonZeroU64::new(99).unwrap(),
    };
    let key = pause_key_for(&scope, Some(&capability)).unwrap().unwrap();
    assert_eq!(key.tgid, 4242);
    assert_eq!(key.pad, 0);
    assert_eq!(key.generation_token, 99);
}

/// A cgroup that does not hold the owned child binds no key, and
/// system scope still binds none: the refusal names the missing
/// membership instead of demanding PID scope.
#[test]
fn pause_key_refuses_cgroup_or_system_missing_the_owned_child() {
    let capability = OwnedPauseGeneration {
        tgid: 4242,
        generation: std::num::NonZeroU64::new(99).unwrap(),
    };
    let dir = tempfile::tempdir().unwrap();
    std::fs::write(dir.path().join("cgroup.procs"), "7\n").unwrap();
    let foreign = crate::scope::cgroup(dir.path()).unwrap();
    let error = format!(
        "{:#}",
        pause_key_for(&foreign, Some(&capability)).unwrap_err()
    );
    assert!(error.contains("not a member"), "{error}");
    let error = format!(
        "{:#}",
        pause_key_for(&Scope::System, Some(&capability)).unwrap_err()
    );
    assert!(error.contains("run-cgroup"), "{error}");
}

#[test]
fn scope_kind_reports_the_stable_json_label() {
    assert_eq!(Scope::Pid(7).kind(), "pid");
    let cgroup_dir = tempfile::tempdir().unwrap();
    let cgroup = crate::scope::cgroup(cgroup_dir.path()).unwrap();
    assert_eq!(cgroup.kind(), "cgroup");
    assert_eq!(Scope::System.kind(), "system");
}

/// RB-2 capacity contract: every exec and leader exit in a cgroup or
/// system scope costs one 920-byte record plus the 8-byte ring header,
/// and the compiled 2 MiB DISCOVERY ring holds about 2,260. A shared
/// scope loads a ring for at least 2,048; a named process keeps the
/// compiled ring. Ring sizes stay page-sized powers of two, which the
/// kernel requires.
#[test]
fn a_shared_scope_discovery_ring_holds_two_thousand_records() {
    let record = std::mem::size_of::<p11scope_ebpf_common::DiscoveryRecord>() + 8;
    let cgroup_dir = tempfile::tempdir().unwrap();
    let cgroup = crate::scope::cgroup(cgroup_dir.path()).unwrap();
    for scope in [cgroup, Scope::System] {
        let bytes = discovery_ring_bytes(&scope);
        assert!(
            bytes as usize / record >= 2048,
            "{}: {bytes} bytes hold {} records",
            scope.kind(),
            bytes as usize / record
        );
        assert!(bytes.is_power_of_two() && bytes >= 4096);
    }
    assert_eq!(
        discovery_ring_bytes(&Scope::Pid(7)),
        p11scope_ebpf_common::DISCOVERY_BYTES
    );
}

/// A named process loads the same 2 MiB DISCOVERY ring as a shared
/// scope: one 920-byte record plus the 8-byte ring header per exec or
/// leader exit, about 2,260 records, so pid scope gets the RB-2 margin
/// too. The small-ring feature build keeps its 4 KiB compiled ring.
#[cfg(not(p11scope_small_discovery_ring))]
#[test]
fn pid_scope_discovery_ring_is_two_mebibytes() {
    assert_eq!(discovery_ring_bytes(&Scope::Pid(7)), 2 * 1024 * 1024);
}

fn discovery_items(first: u64, count: u64) -> Vec<events::DiscoveryItem> {
    (first..first + count)
        .map(|ts| {
            let mut record: p11scope_ebpf_common::DiscoveryRecord = unsafe { std::mem::zeroed() };
            record.hook_ts_ns = ts;
            events::DiscoveryItem::Record(record)
        })
        .collect()
}

fn stamps(items: &[events::DiscoveryItem]) -> Vec<Option<u64>> {
    items
        .iter()
        .map(|item| match item {
            events::DiscoveryItem::Record(record) => Some(record.hook_ts_ns),
            events::DiscoveryItem::Malformed => None,
        })
        .collect()
}

/// RB-2 staging keeps ring order and drops nothing: it stages at most a
/// quantum per call, stops at the shared allowance leaving the rest in
/// the ring, and serves every staged item before anything newer.
#[test]
fn discovery_staging_keeps_ring_order_and_leaves_overflow_in_the_ring() {
    let mut ring: std::collections::VecDeque<_> = discovery_items(0, 10).into();
    ring.insert(3, events::DiscoveryItem::Malformed);
    let mut stage = DiscoveryStage::default();

    let outcome = stage.stage(4, DiscoveryStage::CAPACITY, || ring.pop_front());
    assert_eq!(outcome.staged, 4);
    assert!(!outcome.capacity_blocked);
    let outcome = stage.stage(100, DiscoveryStage::CAPACITY, || ring.pop_front());
    assert_eq!(outcome.staged, 7, "the ring ran dry");
    assert!(!outcome.capacity_blocked);
    let outcome = stage.stage(100, DiscoveryStage::CAPACITY, || ring.pop_front());
    assert_eq!(outcome.staged, 0);
    assert!(!outcome.capacity_blocked);
    let first = stage.pop().unwrap();
    let rest = stage.take();
    let mut all = vec![first];
    all.extend(rest);
    assert_eq!(
        stamps(&all),
        [
            Some(0),
            Some(1),
            Some(2),
            None,
            Some(3),
            Some(4),
            Some(5),
            Some(6),
            Some(7),
            Some(8),
            Some(9)
        ]
    );
    assert_eq!(stage.len(), 0);

    let mut ring: std::collections::VecDeque<_> =
        discovery_items(0, DiscoveryStage::CAPACITY as u64 + 5).into();
    let outcome = stage.stage(usize::MAX, DiscoveryStage::CAPACITY, || ring.pop_front());
    assert_eq!(outcome.staged, DiscoveryStage::CAPACITY);
    assert!(
        outcome.capacity_blocked,
        "the shared allowance stops the move, not the quantum"
    );
    assert_eq!(ring.len(), 5, "overflow waits in the ring, never dropped");
    let outcome = stage.stage(1, DiscoveryStage::CAPACITY, || ring.pop_front());
    assert_eq!(outcome.staged, 0, "a full FIFO stages nothing");
    assert!(outcome.capacity_blocked);
}

/// I2: the shared cap is enforced structurally by the FIFO, not by
/// caller quanta. No quantum stages past `shared_cap`, however large,
/// and the outcome says whether the allowance stopped the move.
#[test]
fn discovery_staging_enforces_the_shared_cap_structurally() {
    let mut ring: std::collections::VecDeque<_> = discovery_items(0, 100).into();
    let mut stage = DiscoveryStage::default();
    let outcome = stage.stage(usize::MAX, 10, || ring.pop_front());
    assert_eq!(outcome.staged, 10);
    assert!(outcome.capacity_blocked);
    assert_eq!(stage.len(), 10);
    assert_eq!(ring.len(), 90);
    // A zero share stages nothing and reports blocked, never empty.
    let outcome = stage.stage(usize::MAX, 0, || ring.pop_front());
    assert_eq!(outcome.staged, 0);
    assert!(outcome.capacity_blocked);
    assert_eq!(ring.len(), 90, "nothing was consumed from the ring");
    // Draining the FIFO frees the same share again.
    stage.pop();
    let outcome = stage.stage(usize::MAX, 10, || ring.pop_front());
    assert_eq!(outcome.staged, 1);
    assert!(outcome.capacity_blocked);
    assert_eq!(stage.len(), 10);
}

/// H5 storage: staging and readiness stop exactly at the shared
/// allowance. One mode stages the full share in a single quantum;
/// the twin repeats small quanta to the same boundary with malformed
/// items interleaved. The readiness predicate polls DISCOVERY only
/// while staged plus engine-held leaves room — a snapshot per call,
/// so a stale decision never changes under the waiter — with exact
/// boundary, overflow-safe arithmetic and honest null cases. The ring
/// cursor advances exactly per staged item, never past the stop.
#[test]
fn discovery_shared_capacity_gates_staging_and_readiness() {
    // Mode one: a single quantum fills the whole share exactly.
    let mut ring: std::collections::VecDeque<_> =
        discovery_items(0, DiscoveryStage::CAPACITY as u64 + 904).into();
    let mut stage = DiscoveryStage::default();
    let outcome = stage.stage(usize::MAX, DiscoveryStage::CAPACITY, || ring.pop_front());
    assert_eq!(outcome.staged, DiscoveryStage::CAPACITY);
    assert!(outcome.capacity_blocked);
    assert_eq!(ring.len(), 904, "overflow waits in the ring, never dropped");
    assert_eq!(stage.len(), DiscoveryStage::CAPACITY);
    // The boundary is exact, not off by one in either direction.
    let mut stage = DiscoveryStage::default();
    let mut ring: std::collections::VecDeque<_> = discovery_items(0, 100).into();
    let outcome = stage.stage(usize::MAX, 4_095, || ring.pop_front());
    assert_eq!((outcome.staged, outcome.capacity_blocked), (100, false));
    let mut stage = DiscoveryStage::default();
    let mut ring: std::collections::VecDeque<_> = discovery_items(0, 5_000).into();
    let outcome = stage.stage(usize::MAX, 4_095, || ring.pop_front());
    assert_eq!((outcome.staged, outcome.capacity_blocked), (4_095, true));
    assert_eq!(ring.len(), 905);

    // Twin: repeated small quanta reach the same boundary, malformed
    // items holding credits like records, order preserved.
    let mut items = discovery_items(0, 4_000);
    for at in [10, 1_000, 2_000, 3_000, 3_999] {
        items.insert(at, events::DiscoveryItem::Malformed);
    }
    let mut ring: std::collections::VecDeque<_> = items.into();
    ring.extend(discovery_items(4_000, 1_000));
    let mut stage = DiscoveryStage::default();
    let mut calls = 0u32;
    let mut total = 0usize;
    for _ in 0..17 {
        let outcome = stage.stage(256, DiscoveryStage::CAPACITY, || ring.pop_front());
        calls += 1;
        total += outcome.staged;
        if outcome.staged < 256 {
            assert!(
                outcome.capacity_blocked,
                "only the allowance shortens a quantum"
            );
        } else {
            assert!(!outcome.capacity_blocked);
        }
    }
    assert_eq!((calls, total), (17, DiscoveryStage::CAPACITY));
    assert_eq!(ring.len(), 909, "5,005 scripted minus 4,096 staged");
    let rest = stage.take();
    assert_eq!(rest.len(), DiscoveryStage::CAPACITY);
    let mut scripted = discovery_items(0, 4_000);
    for at in [10, 1_000, 2_000, 3_000, 3_999] {
        scripted.insert(at, events::DiscoveryItem::Malformed);
    }
    scripted.extend(discovery_items(4_000, 1_000));
    assert_eq!(
        stamps(&rest),
        stamps(&scripted[..DiscoveryStage::CAPACITY]),
        "repeated quanta preserve ring order with malformed inline"
    );

    // The ring cursor advances exactly per staged item: no lookahead
    // past the stop, even against an endless ring.
    let mut reads = 0usize;
    let mut stage = DiscoveryStage::default();
    let outcome = stage.stage(usize::MAX, 10, || {
        reads += 1;
        Some(events::DiscoveryItem::Malformed)
    });
    assert_eq!((outcome.staged, outcome.capacity_blocked), (10, true));
    assert_eq!(reads, 10, "the stop reads nothing past the share");

    // Readiness polls DISCOVERY only while staged plus engine-held
    // leaves room: exact boundary, overflow-safe.
    for (staged, held, poll) in [
        (0usize, 0usize, true),
        (4_095, 0, true),
        (4_096, 0, false),
        (4_000, 95, true),
        (4_000, 96, false),
        (0, 4_095, true),
        (0, 4_096, false),
        (100, usize::MAX, false),
        (usize::MAX, 0, false),
        (usize::MAX, usize::MAX, false),
    ] {
        assert_eq!(
            DiscoveryStage::poll_discovery(staged, held),
            poll,
            "staged={staged} held={held}"
        );
    }

    // Stale readiness is a snapshot: decisions flip only on fresh
    // calls as staging fills and draining frees the share.
    let mut ring: std::collections::VecDeque<_> = discovery_items(0, 4_200).into();
    let mut stage = DiscoveryStage::default();
    assert!(DiscoveryStage::poll_discovery(stage.len(), 0));
    let outcome = stage.stage(usize::MAX, DiscoveryStage::CAPACITY, || ring.pop_front());
    assert_eq!(outcome.staged, DiscoveryStage::CAPACITY);
    let stale = DiscoveryStage::poll_discovery(stage.len(), 0);
    assert!(!stale, "a full share stops the poll");
    stage.pop();
    assert!(
        DiscoveryStage::poll_discovery(stage.len(), 0),
        "one freed credit reopens the poll"
    );
    assert!(!stale, "the earlier decision is unchanged");

    // Null cases: an empty ring stages nothing without blocking, and a
    // null quantum is the caller's choice, never a capacity stop.
    let mut ring: std::collections::VecDeque<events::DiscoveryItem> =
        std::collections::VecDeque::new();
    let mut stage = DiscoveryStage::default();
    let outcome = stage.stage(100, DiscoveryStage::CAPACITY, || ring.pop_front());
    assert_eq!((outcome.staged, outcome.capacity_blocked), (0, false));
    let mut ring: std::collections::VecDeque<_> = discovery_items(0, 10).into();
    let outcome = stage.stage(0, DiscoveryStage::CAPACITY, || ring.pop_front());
    assert_eq!((outcome.staged, outcome.capacity_blocked), (0, false));
    assert_eq!(ring.len(), 10, "a null quantum reads nothing");
    let mut stage = DiscoveryStage::default();
    let mut ring: std::collections::VecDeque<_> = discovery_items(0, 4_100).into();
    stage.stage(usize::MAX, DiscoveryStage::CAPACITY, || ring.pop_front());
    let outcome = stage.stage(0, DiscoveryStage::CAPACITY, || ring.pop_front());
    assert_eq!(
        (outcome.staged, outcome.capacity_blocked),
        (0, false),
        "a null quantum reports the caller's choice even when full"
    );

    // Both production seams use the shared helpers: staging subtracts
    // the engine hold for its share, readiness polls through the
    // predicate. (Real-sessions seams; the behavior above pins them.)
    let source = crate::test_support::split_sources::read("src/attach.rs");
    assert!(
        source.contains("DiscoveryStage::CAPACITY.saturating_sub(engine_held)"),
        "staging sizes its share from the engine hold"
    );
    assert!(
        source.contains("DiscoveryStage::poll_discovery("),
        "readiness polls through the shared predicate"
    );
}

#[test]
fn counter_start_path_raises_nofile_before_first_link() {
    // Every Session start raises the soft FD limit before any link
    // exists. The counter path routes through this same chain (no
    // direct-preparation bypass), so the 1,026-FD first 512-endpoint
    // stage is covered. The soft-1024 privileged twin proves the raise
    // behaviorally; this pins the order in source.
    let source = crate::test_support::split_sources::read("src/attach.rs");
    let chain = source
        .split_once("    pub(super) fn start_with_selected(")
        .expect("start chain entry")
        .1
        .split_once("\n    }\n")
        .expect("start chain end")
        .0;
    let raise = chain.find("raise_nofile_soft_to_hard()").expect("raise site");
    let backend = chain.find("start_on_backend(").expect("backend start");
    assert!(
        raise < backend,
        "the soft-limit raise must precede backend start (first links)"
    );
}

/// Startup T1: the split marker names BPF load and the static attach
/// separately; counter sessions skip the static attach (`n/a`).
#[test]
fn startup_session_split_line_names_load_and_static_attach() {
    assert_eq!(
        Session::startup_session_split_line(Some(8000), Some(620)),
        "p11scope: timing: startup session_load=8000ms static_attach=620ms"
    );
    assert_eq!(
        Session::startup_session_split_line(Some(8000), None),
        "p11scope: timing: startup session_load=8000ms static_attach=n/a"
    );
    assert_eq!(
        Session::startup_session_split_line(None, None),
        "p11scope: timing: startup session_load=n/a static_attach=n/a"
    );
}

/// Startup T1: the backend start brackets BPF load and the static
/// attach with the split marker. Needs a live backend, so the
/// bracketing is pinned statically.
#[test]
fn start_on_backend_brackets_load_and_static_attach_with_a_marker() {
    let production = crate::test_support::split_sources::production("src/attach.rs");
    let body = production
        .split_once("    pub(super) fn start_on_backend(")
        .expect("start_on_backend exists")
        .1
        .split_once("pub(super) fn start_inner(")
        .expect("start_inner bounds the start path")
        .0;
    let markers = [
        "start_inner(",
        "attach_plan(",
        "startup_session_split_line(",
    ];
    let mut pos = 0;
    for marker in markers {
        let at = body[pos..]
            .find(marker)
            .unwrap_or_else(|| panic!("start_on_backend lacks {marker}"));
        pos += at + marker.len();
    }
}

#[test]
fn embedded_capture_adapter_symbol_match_is_exact() {
    let helper = "object_emit_get_attributes";
    for symbol in [
        "_RNvCscPIs3K62KxS_13p11scope_ebpf26object_emit_get_attributes",
        "_RNvCsburksC6UTXr_13p11scope_ebpf26object_emit_get_attributes",
        "_RNvC13p11scope_ebpf26object_emit_get_attributes",
    ] {
        assert!(super::embedded_adapter_symbol_matches(symbol, helper));
    }
    for symbol in [
        "_RNvXs1_NtNtNtCsoa9cz3JwRE_4core3ops8function5implsQNCNvCscPIs3K62KxS_13p11scope_ebpf26object_emit_get_attributes0INtB7_5FnMutTyEE8call_mutBR_",
        "_RNvCscPIs3K62KxS_13p11scope_ebpf26object_emit_get_attributes_suffix",
        "_RNvCscPIs3K62KxS_13p11scope_ebpf32prefixobject_emit_get_attributes",
        "_RNvCs_13p11scope_ebpf26object_emit_get_attributes",
        "_RNvCs!_13p11scope_ebpf26object_emit_get_attributes",
    ] {
        assert!(!super::embedded_adapter_symbol_matches(symbol, helper));
    }
    let misleading = "prefix13p11scope_ebpf26object_emit_get_attributes";
    assert!(!super::embedded_adapter_symbol_matches(
        &format!("_RNvCsa_13p11scope_ebpf{}{misleading}", misleading.len()),
        helper
    ));
}

#[test]
fn embedded_object_capture_probe_refuses_missing_ambiguous_and_half_wired() {
    fn refused(parsed: aya_obj::Object, reason: &str) {
        let error = std::panic::catch_unwind(|| super::embedded_object_capture_is_stubbed(parsed))
            .expect_err("mutated embedded object must be refused");
        let message = error
            .downcast_ref::<String>()
            .map(String::as_str)
            .or_else(|| error.downcast_ref::<&str>().copied())
            .unwrap_or("");
        assert!(message.contains(reason), "wrong refusal: {message}");
    }
    let parsed = aya_obj::Object::parse(crate::EBPF_OBJECT).unwrap();
    let emit = *parsed
        .functions
        .iter()
        .find(|(_, function)| {
            super::embedded_adapter_symbol_matches(&function.name, "object_emit_get_attributes")
        })
        .unwrap()
        .0;
    let reader = *parsed
        .functions
        .iter()
        .find(|(_, function)| function.name == "p11_request_cell")
        .unwrap()
        .0;
    let mut missing = parsed.clone();
    missing.functions.remove(&emit);
    refused(missing, "no exact return adapter");
    let mut misleading = parsed.clone();
    misleading
        .functions
        .get_mut(&emit)
        .unwrap()
        .name
        .push_str("_suffix");
    refused(misleading, "no exact return adapter");
    let mut duplicate = parsed.clone();
    let address = duplicate
        .functions
        .keys()
        .map(|(_, address)| *address)
        .max()
        .unwrap()
        + 8;
    let mut clone = duplicate.functions[&emit].clone();
    clone.name = "_RNvCsa_13p11scope_ebpf26object_emit_get_attributes".into();
    duplicate.functions.insert((emit.0, address), clone);
    refused(duplicate, "several exact return adapters");
    let mut missing = parsed.clone();
    missing.functions.remove(&reader);
    refused(missing, "lacks request reader");
    let mut wrong_btf = parsed.clone();
    wrong_btf
        .functions
        .get_mut(&reader)
        .unwrap()
        .func_info
        .func_info[0]
        .type_id = 0;
    refused(wrong_btf, "original BTF FUNC");
    let mut half_wired = parsed;
    let adapter = half_wired.functions.get_mut(&emit).unwrap();
    if cfg!(feature = "stub-object-attributes") {
        // Big-but-blind still disagrees with a stubbed entry.
        let instruction = *adapter.instructions.last().unwrap();
        adapter.instructions.resize(300, instruction);
    } else {
        // Blind the wired adapter: a lone exit reaches no reader, so
        // the small return side probes stubbed against a wired entry.
        let exit = *adapter.instructions.last().unwrap();
        adapter.instructions.clear();
        adapter.instructions.push(exit);
        adapter.func_info.func_info.truncate(1);
    }
    refused(half_wired, "half-wired embedded object");
}

#[test]
fn embedded_object_capture_entry_requires_real_calls() {
    let parsed = aya_obj::Object::parse(crate::EBPF_OBJECT).unwrap();
    let (entry, reader_id) = super::embedded_object_capture_entry(parsed);
    let captures = !cfg!(feature = "stub-object-attributes");
    assert_eq!(
        super::embedded_entry_reaches_reader(&entry, reader_id),
        captures
    );
    let mut unknown = entry.clone();
    let (at, instruction) = unknown
        .instructions
        .iter_mut()
        .enumerate()
        .find(|(_, instruction)| instruction.code == 0x85 && instruction.src_reg() == 1)
        .unwrap();
    instruction.imm = i32::try_from(entry.instructions.len() - at).unwrap();
    assert!(
        std::panic::catch_unwind(|| super::embedded_entry_reaches_reader(&unknown, reader_id))
            .is_err()
    );
    if captures {
        let target = entry
            .func_info
            .func_info
            .iter()
            .find(|info| info.type_id == reader_id)
            .expect("FULL entry must link the actual request reader")
            .insn_off as usize;
        let mut removed = entry;
        let mut changed = 0;
        for (at, instruction) in removed.instructions.iter_mut().enumerate() {
            if instruction.code == 0x85
                && instruction.src_reg() == 1
                && (at + 1).checked_add_signed(instruction.imm as isize) == Some(target)
            {
                instruction.code = 0xb7;
                instruction.set_src_reg(0);
                instruction.imm = 0;
                changed += 1;
            }
        }
        assert!(changed > 0, "actual reader call mutation must be nonzero");
        assert!(
            !super::embedded_entry_reaches_reader(&removed, reader_id),
            "retained reader body/BTF alone cannot prove capture"
        );
    }
}

/// Forced-refusal / no-spurious-degrade control: the status a session
/// reports over its setup-checked flavor agrees with the embedded
/// bytes' probed flavor, in every build. (The wiring pin beside this
/// proves the method reads the stored flavor.) A stubbed build that
/// claimed available — or a FULL build that claimed unavailable —
/// fails here.
#[test]
fn session_object_capture_status_matches_bytes() {
    let checked = super::checked_embedded_flavor().expect("bytes agree with the build");
    let status = crate::render::ObjectCaptureEvidence::for_build(checked.stubbed);
    assert_eq!(status.available, !super::embedded_object_is_stubbed());
    if status.available {
        assert_eq!(status.reason, None);
    } else {
        assert_eq!(status.reason, Some("not_enabled"));
    }
}

/// P0-only ship vehicle: the embedded Detailed object carries
/// stubbed attribute capture exactly when the `stub-object-attributes`
/// feature built it. Both directions: a silent unwire fails featured
/// builds, a silent stub fails default builds. The live load test
/// proves the stubbed bytes load where FULL is refused.
#[test]
fn embedded_object_stub_matches_feature() {
    assert_eq!(
        super::embedded_object_is_stubbed(),
        cfg!(feature = "stub-object-attributes"),
        "embedded Detailed bytes must follow the stub feature"
    );
}

/// Production probe, positive control: the real embedded bytes report
/// this build's flavor in every flavor (FULL default, P0, unsafe).
#[test]
fn production_probe_matches_embedded_bytes_in_this_build() {
    let flavor = super::embedded_flavor_from_bytes(crate::EBPF_OBJECT)
        .expect("embedded Detailed bytes must probe");
    assert_eq!(
        flavor.stubbed,
        cfg!(feature = "stub-object-attributes"),
        "probed stub flavor must match the build feature"
    );
    assert_eq!(
        flavor.unsafe_present,
        cfg!(feature = "unsafe-unvalidated-metadata"),
        "probed unsafe presence must match the build feature"
    );
}

/// Production stub rule agrees with the exact-symbol test probe on the
/// real bytes, in every flavor.
#[test]
fn production_stub_probe_matches_test_probe_on_embedded_bytes() {
    let parsed = aya_obj::Object::parse(crate::EBPF_OBJECT).unwrap();
    assert_eq!(
        super::probed_capture_is_stubbed(parsed),
        Ok(super::embedded_object_is_stubbed())
    );
}

/// Production probe, negative byte control: garbage bytes are a probe
/// error, never a flavor. Fails while the probe returns the feature.
#[test]
fn production_probe_rejects_garbage_bytes() {
    let error = super::embedded_flavor_from_bytes(b"not an ELF object")
        .expect_err("garbage bytes must not probe as any flavor");
    assert!(
        error.reason().contains("does not parse"),
        "{}",
        error.reason()
    );
}

/// Production stub core, negative controls: missing, ambiguous and
/// half-wired evidence are errors, never a flavor and never a panic.
/// Mirrors the test-probe refusal matrix; fails while the core
/// returns the build feature.
#[test]
fn production_stub_core_refuses_missing_ambiguous_and_half_wired() {
    fn refused(parsed: aya_obj::Object, reason: &str) {
        let error = super::probed_capture_is_stubbed(parsed)
            .expect_err("mutated embedded object must be refused");
        assert!(
            error.reason().contains(reason),
            "wrong refusal: {}",
            error.reason()
        );
    }
    let parsed = aya_obj::Object::parse(crate::EBPF_OBJECT).unwrap();
    let emit = *parsed
        .functions
        .iter()
        .find(|(_, function)| {
            super::embedded_adapter_symbol_matches(&function.name, "object_emit_get_attributes")
        })
        .unwrap()
        .0;
    let reader = *parsed
        .functions
        .iter()
        .find(|(_, function)| function.name == "p11_request_cell")
        .unwrap()
        .0;
    let mut missing = parsed.clone();
    missing.functions.remove(&emit);
    refused(missing, "no exact return adapter");
    let mut misleading = parsed.clone();
    misleading
        .functions
        .get_mut(&emit)
        .unwrap()
        .name
        .push_str("_suffix");
    refused(misleading, "no exact return adapter");
    let mut duplicate = parsed.clone();
    let address = duplicate
        .functions
        .keys()
        .map(|(_, address)| *address)
        .max()
        .unwrap()
        + 8;
    let mut clone = duplicate.functions[&emit].clone();
    clone.name = "_RNvCsa_13p11scope_ebpf26object_emit_get_attributes".into();
    duplicate.functions.insert((emit.0, address), clone);
    refused(duplicate, "several exact return adapters");
    let mut missing = parsed.clone();
    missing.functions.remove(&reader);
    refused(missing, "lacks request reader");
    let mut wrong_btf = parsed.clone();
    wrong_btf
        .functions
        .get_mut(&reader)
        .unwrap()
        .func_info
        .func_info[0]
        .type_id = 0;
    refused(wrong_btf, "original BTF FUNC");
    let mut half_wired = parsed;
    let adapter = half_wired.functions.get_mut(&emit).unwrap();
    if cfg!(feature = "stub-object-attributes") {
        // Big-but-blind still disagrees with a stubbed entry.
        let instruction = *adapter.instructions.last().unwrap();
        adapter.instructions.resize(300, instruction);
    } else {
        // Blind the wired adapter: a lone exit reaches no reader, so
        // the small return side probes stubbed against a wired entry.
        let exit = *adapter.instructions.last().unwrap();
        adapter.instructions.clear();
        adapter.instructions.push(exit);
        adapter.func_info.func_info.truncate(1);
    }
    refused(half_wired, "half-wired embedded object");
}

/// Production unsafe probe, positive control: the real bytes report
/// unsafe-decoder presence matching the build feature, in every flavor.
#[test]
fn production_unsafe_probe_matches_feature_in_this_build() {
    let parsed = aya_obj::Object::parse(crate::EBPF_OBJECT).unwrap();
    assert_eq!(
        super::probed_unsafe_is_present(&parsed),
        Ok(cfg!(feature = "unsafe-unvalidated-metadata"))
    );
}
