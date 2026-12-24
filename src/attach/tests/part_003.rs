
#[test]
fn backport_multi_sections_parse_for_uprobe_twins() {
    use std::str::FromStr as _;
    for section in [
        "uprobe/p11_entry",
        "uprobe.s/p11_entry",
        "uprobe.multi/p11_entry",
        "uprobe.multi.s/p11_entry",
        "uretprobe/p11_return",
        "uretprobe.s/p11_return",
        "uretprobe.multi/p11_return",
        "uretprobe.multi.s/p11_return",
    ] {
        assert!(
            aya_obj::ProgramSection::from_str(section).is_ok(),
            "{section} must parse"
        );
    }
}

#[test]
fn backport_multi_flag_set_only_for_multi_sections() {
    use aya_obj::ProgramSection;
    use std::str::FromStr as _;
    for (section, sleepable, multi, ret) in [
        ("uprobe/p11_entry", false, false, false),
        ("uprobe.s/p11_entry", true, false, false),
        ("uprobe.multi/p11_entry", false, true, false),
        ("uprobe.multi.s/p11_entry", true, true, false),
        ("uretprobe/p11_return", false, false, true),
        ("uretprobe.s/p11_return", true, false, true),
        ("uretprobe.multi/p11_return", false, true, true),
        ("uretprobe.multi.s/p11_return", true, true, true),
    ] {
        let parsed = ProgramSection::from_str(section).unwrap();
        let (actual_sleepable, actual_multi, actual_ret) = match parsed {
            ProgramSection::UProbe {
                sleepable, multi, ..
            } => (sleepable, multi, false),
            ProgramSection::URetProbe {
                sleepable, multi, ..
            } => (sleepable, multi, true),
            _ => panic!("{section} parsed as {parsed:?}"),
        };
        assert_eq!(
            (actual_sleepable, actual_multi, actual_ret),
            (sleepable, multi, ret),
            "{section}"
        );
    }
}

#[test]
fn backend_selection_parses_the_three_documented_values() {
    use super::BackendSelection;
    assert_eq!(
        BackendSelection::from_cli("auto").unwrap(),
        BackendSelection::Auto
    );
    assert_eq!(
        BackendSelection::from_cli("multi").unwrap(),
        BackendSelection::Multi
    );
    assert_eq!(
        BackendSelection::from_cli("singles").unwrap(),
        BackendSelection::Singles
    );
    assert_eq!(BackendSelection::default(), BackendSelection::Auto);
    for bad in ["", "MULTI", "uprobe-multi", "per-offset", "multi "] {
        assert!(
            BackendSelection::from_cli(bad).is_err(),
            "{bad:?} must be rejected"
        );
    }
}

#[test]
fn multi_links_name_the_pid_target_and_pid_zero_only_scope_wide() {
    // DR-CLASSIC-PID0: a PID-scoped uprobe-multi link names the target
    // (never pid 0); cgroup and system scope stay pid-wide behind the
    // in-BPF scope gate.
    use aya::programs::uprobe::UProbeScope;
    let target = std::num::NonZeroU32::new(4242).unwrap();
    assert_eq!(super::multi_link_pid(UProbeScope::OneProcess(target)), 4242);
    assert_eq!(super::multi_link_pid(UProbeScope::AllProcesses), 0);
}

#[test]
fn only_static_endpoint_twins_and_pair_continuation_take_the_multi_load_flag() {
    use super::AttachBackend;
    use super::loads_with_multi_flag;
    for program in [
        "p11_return",
        "p11_entry",
        "p11_entry_ia32",
        "p11_entry_template",
        "p11_entry_template_types",
        "p11_entry_template_pair",
        "p11_entry_template_second",
    ] {
        for dynamic_multi in [false, true] {
            assert!(
                loads_with_multi_flag(AttachBackend::Multi, program, dynamic_multi),
                "{program} must load with the multi flag (dynamic_multi={dynamic_multi})"
            );
            assert!(
                !loads_with_multi_flag(AttachBackend::Singles, program, dynamic_multi),
                "{program} must load plain under singles"
            );
        }
    }
    for program in ["sched_process_exec", "task_newtask", "no_such_program"] {
        for dynamic_multi in [false, true] {
            assert!(
                !loads_with_multi_flag(AttachBackend::Multi, program, dynamic_multi),
                "{program} must stay plain (lifecycle/worker/unknown)"
            );
            assert!(
                !loads_with_multi_flag(AttachBackend::Singles, program, dynamic_multi),
                "{program} must stay plain under singles"
            );
        }
    }
}

/// Dynamic (loader/export) probes load multi exactly when their attach
/// goes through links: multi backend plus a proven kernel pid filter.
/// The load flag and the attach path read the one `dynamic_multi`
/// decision, so a 48-loaded program can never meet a perf attach. The
/// interface worker rides along: it shares TAIL_CALLS with the hooks,
/// and one array keeps one attach type (CVE-2025-40123).
#[test]
fn proven_dynamic_probes_take_the_multi_load_flag() {
    use super::AttachBackend;
    use super::{dynamic_multi_links, loads_with_multi_flag};
    assert!(dynamic_multi_links(AttachBackend::Multi, true));
    assert!(!dynamic_multi_links(AttachBackend::Multi, false));
    assert!(!dynamic_multi_links(AttachBackend::Singles, true));
    assert!(!dynamic_multi_links(AttachBackend::Singles, false));
    for program in [
        "dl_debug_state",
        "function_list_entry",
        "function_list_return",
        "interface_list_entry",
        "interface_list_return",
        "interface_entry",
        "interface_return",
        "interface_list_worker",
    ] {
        assert!(
            loads_with_multi_flag(AttachBackend::Multi, program, true),
            "{program} must load multi with a proven pid filter"
        );
        assert!(
            !loads_with_multi_flag(AttachBackend::Multi, program, false),
            "{program} must load plain without a proven pid filter"
        );
        assert!(
            !loads_with_multi_flag(AttachBackend::Singles, program, true),
            "{program} must load plain under singles"
        );
    }
}

#[test]
fn static_probe_side_routes_entry_variants_and_return() {
    use super::ProbeSide;
    use super::static_probe_side;
    assert_eq!(static_probe_side("p11_return"), Some(ProbeSide::Return));
    for program in [
        "p11_entry",
        "p11_entry_ia32",
        "p11_entry_template",
        "p11_entry_template_types",
        "p11_entry_template_pair",
    ] {
        assert_eq!(static_probe_side(program), Some(ProbeSide::Entry));
    }
    assert_eq!(static_probe_side("task_newtask"), None);
    // The continuation loads with its caller's attach type but is never
    // attached: it is only installed into PAIR_CALLS.
    assert_eq!(static_probe_side("p11_entry_template_second"), None);
}

#[test]
fn journal_pair_resolves_journal_probe_sides() {
    use super::ProbeSide;
    use super::static_probe_side;
    // The journal pair routes like the ordinary pair it replaces: the
    // return root owns return links, the entry root owns entry links.
    // Until these arms exist journal attach resolves ordinary names.
    assert_eq!(
        static_probe_side("p11_return_journal"),
        Some(ProbeSide::Return)
    );
    assert_eq!(
        static_probe_side("p11_entry_journal"),
        Some(ProbeSide::Entry)
    );
    // The length pair routes identically (v0.8.0 keymeta Task 2):
    // singles substitution and multi grouping resolve both roots.
    assert_eq!(
        static_probe_side("p11_return_journal_length"),
        Some(ProbeSide::Return)
    );
    assert_eq!(
        static_probe_side("p11_entry_journal_length"),
        Some(ProbeSide::Entry)
    );
    assert_eq!(
        super::static_endpoint("p11_return_journal", 7),
        Some((7, ProbeSide::Return))
    );
    assert_eq!(
        super::static_endpoint("p11_entry_journal", 7),
        Some((7, ProbeSide::Entry))
    );
}

#[test]
fn journal_pair_takes_the_multi_load_flag() {
    use super::AttachBackend;
    use super::loads_with_multi_flag;
    // The journal twins load with expected_attach_type=48 under multi so
    // one program can own the group's return/entry links, exactly like
    // the ordinary static endpoint twins they replace. The length twins
    // (keymeta Task 2) load multi beside the base pair under the same
    // STACK_GUARD rule.
    for program in [
        "p11_entry_journal",
        "p11_return_journal",
        "p11_entry_journal_length",
        "p11_return_journal_length",
    ] {
        for dynamic_multi in [false, true] {
            assert!(
                loads_with_multi_flag(AttachBackend::Multi, program, dynamic_multi),
                "{program} must load with the multi flag"
            );
            assert!(
                !loads_with_multi_flag(AttachBackend::Singles, program, dynamic_multi),
                "{program} must load plain under singles"
            );
        }
    }
}

#[test]
fn journal_naming_covers_rebuild_and_diagnostic_sites() {
    // The group rebuild regroups survivors through the roots-aware
    // grouping with the session's journal selection and resolves the
    // journal return fd on journal sessions; the two reexec-diagnostic
    // phase maps classify the journal return as a return. All three
    // sites need live Sessions, so this pins them in source.
    let production = crate::test_support::split_sources::production("src/attach.rs");
    fn body<'a>(production: &'a str, open: &str, close: &str) -> &'a str {
        let start = production
            .find(open)
            .unwrap_or_else(|| panic!("{open} present"));
        let end = production[start..]
            .find(close)
            .unwrap_or_else(|| panic!("{close} follows {open}"));
        &production[start..start + end]
    }
    let rebuild = body(
        production,
        "fn rebuild_affected_groups(",
        "pub fn detach_producers(",
    );
    assert!(
        rebuild.contains("self.setup.journal()"),
        "the rebuild regroups with the session's journal selection"
    );
    assert!(
        rebuild.contains("self.setup.key_sizes()"),
        "the rebuild regroups with the session's length selection"
    );
    assert!(
        rebuild.contains("group.return_program"),
        "the rebuild resolves per-group return fds (length groups take the length return)"
    );
    let attach = body(
        production,
        "pub(crate) fn attach_targets(",
        "pub fn downgrade_in_place(",
    );
    assert!(
        attach.contains("p11_return_journal"),
        "the attach diagnostic phase classifies the journal return"
    );
    let detach = body(
        production,
        "fn detach_link(",
        "pub(crate) fn attachment_revision(",
    );
    assert!(
        detach.contains("p11_return_journal"),
        "the detach diagnostic phase classifies the journal return"
    );
    // Non-vacuity: moving a window's marker lines into the
    // following item must empty the window. The paste site is a
    // fixed source location (inside the follower's body, found
    // by the follower's own signature over the whole source),
    // deliberately never derived from the end sentinel under
    // test: if the sentinel is widened past the follower, the
    // site falls inside the window and the move stops killing.
    // One planted move per window, plus a boundary proof that
    // the window ends before the follower.
    for (open, close, marker, follower) in [
        (
            "fn rebuild_affected_groups(",
            "pub fn detach_producers(",
            "self.setup.journal()",
            "pub fn detach_producers(",
        ),
        (
            "pub(crate) fn attach_targets(",
            "pub fn downgrade_in_place(",
            "p11_return_journal",
            "pub fn downgrade_in_place(",
        ),
        (
            "fn detach_link(",
            "pub(crate) fn attachment_revision(",
            "p11_return_journal",
            "pub(crate) fn attachment_revision(",
        ),
    ] {
        let start = production.find(open).unwrap();
        let end = start + production[start..].find(close).unwrap();
        let window = &production[start..end];
        assert!(
            !window.contains(follower),
            "the {open:?} window must end before {follower:?}"
        );
        let follower_at = production.find(follower).unwrap();
        assert!(
            follower_at >= end,
            "the {open:?} paste site must sit at or past the window end"
        );
        let paste = production[follower_at..].find('{').unwrap() + follower_at + 1;
        let moved: Vec<&str> = window.lines().filter(|l| l.contains(marker)).collect();
        assert!(!moved.is_empty(), "marker present in the {open:?} window");
        let kept: Vec<&str> = window.lines().filter(|l| !l.contains(marker)).collect();
        let mut mutant = String::new();
        mutant.push_str(&production[..start]);
        mutant.push_str(&kept.join("\n"));
        mutant.push_str(&production[end..paste]);
        mutant.push_str(&moved.join("\n"));
        mutant.push('\n');
        mutant.push_str(&production[paste..]);
        assert!(
            !body(&mutant, open, close).contains(marker),
            "a marker moved into the follower must leave the window"
        );
    }
}

/// DR-CLASSIC-PID0: the classic backend follows functional probes:
/// PID scope takes uprobe-multi only where the pid-filter probe proves
/// the kernel filter, else per-offset links with its reason (auto) or a
/// refusal (forced multi); other scopes follow the multi probe; forced
/// singles probes nothing.
#[test]
fn backend_selection_follows_the_probes_never_the_kernel_version() {
    use super::{AttachBackend, BackendSelection, SessionBackend, select_session_backend};
    let ok = || Ok(());
    let refused = |reason: &'static str| move || Err(reason.to_string());
    let never = || -> std::result::Result<(), String> { panic!("probed") };
    let pick = |backend, fallback: Option<&str>| SessionBackend {
        backend,
        fallback: fallback.map(str::to_string),
    };
    // Singles: no probe at all.
    for pid_scope in [false, true] {
        assert_eq!(
            select_session_backend(BackendSelection::Singles, pid_scope, never, never).unwrap(),
            pick(AttachBackend::Singles, None)
        );
    }
    // PID scope: the pid-filter probe alone decides.
    assert_eq!(
        select_session_backend(BackendSelection::Auto, true, never, ok).unwrap(),
        pick(AttachBackend::Multi, None)
    );
    let fallback =
        select_session_backend(BackendSelection::Auto, true, never, refused("own=1")).unwrap();
    assert_eq!(fallback.backend, AttachBackend::Singles);
    assert!(
        fallback
            .fallback
            .as_deref()
            .is_some_and(|reason| reason.contains("pid filter") && reason.contains("own=1")),
        "{fallback:?}"
    );
    assert_eq!(
        select_session_backend(BackendSelection::Multi, true, never, ok).unwrap(),
        pick(AttachBackend::Multi, None)
    );
    let forced = select_session_backend(BackendSelection::Multi, true, never, refused("EINVAL"))
        .unwrap_err()
        .to_string();
    assert!(
        forced.contains("pid filter") && forced.contains("EINVAL"),
        "{forced}"
    );
    // Other scopes: the multi probe decides auto; forced multi attempts.
    assert_eq!(
        select_session_backend(BackendSelection::Auto, false, ok, never).unwrap(),
        pick(AttachBackend::Multi, None)
    );
    let fallback =
        select_session_backend(BackendSelection::Auto, false, refused("EINVAL"), never).unwrap();
    assert_eq!(fallback.backend, AttachBackend::Singles);
    assert!(
        fallback
            .fallback
            .as_deref()
            .is_some_and(|reason| reason.contains("functional probe") && reason.contains("EINVAL")),
        "{fallback:?}"
    );
    assert_eq!(
        select_session_backend(BackendSelection::Multi, false, never, never).unwrap(),
        pick(AttachBackend::Multi, None)
    );
}

#[test]
fn detach_wall_time_is_measured_in_whole_milliseconds() {
    let now = std::time::Instant::now();
    assert_eq!(super::detach_wall_ms_since(now), 0);
    let past = now - std::time::Duration::from_millis(61_234);
    assert_eq!(super::detach_wall_ms_since(past), 61_234);
}

#[test]
fn empty_detach_keeps_the_real_teardown_time() {
    // The `60e7500` retention: the post-publication detach closes the
    // real links, then any later detach finds no links and must not
    // overwrite the real teardown's time with ~0 ms.
    assert_eq!(super::record_detach_wall_ms(0, true, 120), 120);
    assert_eq!(super::record_detach_wall_ms(120, false, 0), 120);
}

#[test]
fn owner_limit_uses_exact_loaded_start_shape() {
    for (capacity, limit) in [(16_384, 16_448), (1, 65)] {
        let actual = map_metadata(MapType::Hash, 16, 288, capacity, 0);
        assert_eq!(owner_limit_for_start(actual).unwrap(), limit);
        for bad in [
            ExactMapMetadata {
                map_type: MapType::Array,
                ..actual
            },
            ExactMapMetadata {
                key_size: 17,
                ..actual
            },
            ExactMapMetadata {
                value_size: 289,
                ..actual
            },
            ExactMapMetadata {
                max_entries: 2,
                ..actual
            },
            ExactMapMetadata { flags: 1, ..actual },
        ] {
            assert!(owner_limit_for_start(bad).is_err());
        }
    }
}
#[test]
fn identity_metadata_matches_embedded_native_objects() {
    let detailed = aya_obj::Object::parse(crate::EBPF_OBJECT).unwrap();
    for (name, expected) in IDENTITY_MAPS {
        let actual = detailed.maps.get(name).unwrap();
        assert_eq!(actual.map_type(), expected.map_type as u32, "{name} type");
        assert_eq!(actual.key_size(), expected.key_size, "{name} key");
        assert_eq!(actual.value_size(), expected.value_size, "{name} value");
        assert_eq!(actual.max_entries(), expected.max_entries, "{name} entries");
        assert_eq!(actual.map_flags(), expected.flags, "{name} flags");
    }
    let (_, detailed_owner) = IDENTITY_MAPS
        .iter()
        .find(|(name, _)| *name == "THREAD_OWNER")
        .unwrap();
    for bytes in [
        crate::EBPF_INVENTORY_OBJECT,
        crate::EBPF_INVENTORY_CALLERS_OBJECT,
    ] {
        let inventory = aya_obj::Object::parse(bytes).unwrap();
        let owner = inventory.maps.get("THREAD_OWNER").unwrap();
        assert_eq!(owner.value_size(), 544);
        let actual = map_metadata(
            MapType::TaskStorage,
            owner.key_size(),
            owner.value_size(),
            owner.max_entries(),
            owner.map_flags(),
        );
        assert!(compare_map_metadata("THREAD_OWNER", actual, *detailed_owner).is_err());
    }
}

#[test]
fn identity_metadata_checks_every_tuple_field() {
    for (name, expected) in IDENTITY_MAPS {
        compare_map_metadata(name, expected, expected).unwrap();
        for actual in [
            ExactMapMetadata {
                map_type: MapType::Hash,
                ..expected
            },
            ExactMapMetadata {
                key_size: expected.key_size + 1,
                ..expected
            },
            ExactMapMetadata {
                value_size: expected.value_size + 1,
                ..expected
            },
            ExactMapMetadata {
                max_entries: expected.max_entries + 1,
                ..expected
            },
            ExactMapMetadata {
                flags: expected.flags ^ 1,
                ..expected
            },
        ] {
            assert!(
                compare_map_metadata(name, actual, expected).is_err(),
                "{name}: {actual:?}"
            );
        }
    }
}

#[test]
fn stop_gate_validation_rejects_wrong_type_flags_or_width() {
    let expected = map_metadata(MapType::Array, 4, 8, 1, BPF_F_MMAPABLE);
    compare_map_metadata("STOP_GATE", expected, expected).unwrap();
    for actual in [
        map_metadata(MapType::Hash, 4, 8, 1, BPF_F_MMAPABLE),
        map_metadata(MapType::Array, 4, 8, 1, 0),
        map_metadata(MapType::Array, 4, 4, 1, BPF_F_MMAPABLE),
        map_metadata(MapType::Array, 4, 8, 2, BPF_F_MMAPABLE),
    ] {
        assert!(
            compare_map_metadata("STOP_GATE", actual, expected).is_err(),
            "{actual:?}"
        );
    }
}

#[test]
fn identity_inventory_rejects_missing_extra_and_wrong_variants() {
    let bank_a = [
        ("TASK_COOKIE", true),
        ("THREAD_OWNER", true),
        ("ROOT_AFFILIATION", true),
        ("COOKIE_CTL", false),
        ("OWNER_CTL", false),
        ("ROOT_CTL", false),
    ];
    // Both arms hold in every build: a gate-1 object requires the
    // second ticket bank on top of the bank-A set, while a gate-0
    // object (counter, inventory, journal, or any default object)
    // refuses it as an unexpected gate-1 map.
    for gate in [false, true] {
        let valid: Vec<(&str, bool)> = if gate {
            bank_a
                .into_iter()
                .chain([("TASK_COOKIE_B", true)])
                .collect()
        } else {
            bank_a.into_iter().collect()
        };
        validate_identity_inventory(valid.iter().copied(), gate).unwrap();
        let mut covered = 0;
        for index in 0..valid.len() {
            if !valid[index].1 {
                continue;
            }
            covered += 1;
            assert!(
                validate_identity_inventory(
                    valid
                        .iter()
                        .copied()
                        .enumerate()
                        .filter_map(|(i, v)| (i != index).then_some(v)),
                    gate,
                )
                .is_err()
            );
            let mut wrong = valid.clone();
            wrong[index].1 = false;
            assert!(validate_identity_inventory(wrong.into_iter(), gate).is_err());
        }
        assert_eq!(covered, if gate { 4 } else { 3 });
        for extra in ["OTHER", "COOKIE_CTL", "OWNER_CTL", "ROOT_CTL"] {
            assert!(
                validate_identity_inventory(valid.iter().copied().chain([(extra, true)]), gate)
                    .is_err()
            );
        }
        if gate {
            // The bank-A set alone is incomplete for a gate-1 object.
            assert!(validate_identity_inventory(bank_a.into_iter(), gate).is_err());
        } else {
            // Gate-0 objects refuse the bank-B map as unexpected.
            assert!(
                validate_identity_inventory(
                    valid.iter().copied().chain([("TASK_COOKIE_B", true)]),
                    gate
                )
                .is_err()
            );
        }
    }
}

#[test]
fn gate1_task_storage_inventory_is_accepted() {
    // A gate-1 Detailed object carries TASK_COOKIE_B beside the three
    // base task-storage maps; the preflight must accept that inventory.
    // Today it refuses with `unexpected Unsupported map TASK_COOKIE_B`,
    // which blocks every gate-1 load at doctor preflight.
    let gate1 = [
        ("TASK_COOKIE", true),
        ("THREAD_OWNER", true),
        ("ROOT_AFFILIATION", true),
        ("TASK_COOKIE_B", true),
        ("COOKIE_CTL", false),
        ("COOKIE_CTL_B", false),
        ("IMAGE_BANK_SELECT", false),
        ("LOADER_GATE", false),
        ("LOADER_GATE_CTL", false),
        ("LOADER_GATE_ACK", false),
        ("OWNER_CTL", false),
        ("ROOT_CTL", false),
    ];
    validate_identity_inventory(gate1.into_iter(), true).unwrap();
}

#[test]
fn gate0_inventory_refuses_gate1_task_storage() {
    // The same bank-B map is refused in a gate-0 inventory: a gate-0
    // build must never silently accept gate-1 bytes.
    let gate1 = [
        ("TASK_COOKIE", true),
        ("THREAD_OWNER", true),
        ("ROOT_AFFILIATION", true),
        ("TASK_COOKIE_B", true),
        ("COOKIE_CTL", false),
        ("OWNER_CTL", false),
        ("ROOT_CTL", false),
    ];
    let error = validate_identity_inventory(gate1.into_iter(), false).unwrap_err();
    assert!(
        error.to_string().contains("TASK_COOKIE_B"),
        "the refusal must name the map: {error:?}"
    );
}

#[test]
fn gate0_inventory_refuses_every_gate1_array_map() {
    // Every gate-1 Array map is refused in a gate-0 inventory, in
    // either variant: a gate-0 build must never silently accept
    // gate-1 bytes, even without the bank task storage beside them.
    let base = [
        ("TASK_COOKIE", true),
        ("THREAD_OWNER", true),
        ("ROOT_AFFILIATION", true),
        ("COOKIE_CTL", false),
        ("OWNER_CTL", false),
        ("ROOT_CTL", false),
    ];
    for name in [
        "COOKIE_CTL_B",
        "IMAGE_BANK_SELECT",
        "LOADER_GATE",
        "LOADER_GATE_CTL",
        "LOADER_GATE_ACK",
    ] {
        for unsupported in [false, true] {
            let error =
                validate_identity_inventory(base.into_iter().chain([(name, unsupported)]), false)
                    .unwrap_err();
            assert!(
                error.to_string().contains(name),
                "the refusal must name {name}: {error:?}"
            );
        }
    }
}

#[test]
fn gate1_inventory_accepts_every_gate1_array_map() {
    // Each gate-1 Array map is individually accepted in a gate-1
    // inventory: the gate-0 refusal above must not overreach.
    let base = [
        ("TASK_COOKIE", true),
        ("THREAD_OWNER", true),
        ("ROOT_AFFILIATION", true),
        ("TASK_COOKIE_B", true),
        ("COOKIE_CTL", false),
        ("OWNER_CTL", false),
        ("ROOT_CTL", false),
    ];
    for name in [
        "COOKIE_CTL_B",
        "IMAGE_BANK_SELECT",
        "LOADER_GATE",
        "LOADER_GATE_CTL",
        "LOADER_GATE_ACK",
    ] {
        validate_identity_inventory(base.into_iter().chain([(name, false)]), true).unwrap();
    }
}

#[test]
fn gate_inventory_refuses_missing_gate1_task_storage() {
    // A gate-1 Detailed object without its required bank map is
    // refused: the gate Array maps are present but TASK_COOKIE_B is
    // missing. (Counter-shaped inventories take gate=false via
    // identity_gate_required and are accepted; see below.)
    let no_bank = [
        ("TASK_COOKIE", true),
        ("THREAD_OWNER", true),
        ("ROOT_AFFILIATION", true),
        ("COOKIE_CTL", false),
        ("COOKIE_CTL_B", false),
        ("IMAGE_BANK_SELECT", false),
        ("LOADER_GATE", false),
        ("LOADER_GATE_CTL", false),
        ("LOADER_GATE_ACK", false),
        ("OWNER_CTL", false),
        ("ROOT_CTL", false),
    ];
    let error = validate_identity_inventory(no_bank.into_iter(), true).unwrap_err();
    assert!(
        error
            .to_string()
            .contains("missing required task-storage maps"),
        "a gate-1 Detailed object without TASK_COOKIE_B is refused: {error:?}"
    );
}

#[test]
fn gate1_counter_inventory_is_accepted() {
    // C1: counter objects never carry the gate maps, so a gate-1
    // build requires no gate for them. Before the per-object fix,
    // counter sessions validated with gate=true and refused here.
    let counter = [
        ("TASK_COOKIE", true),
        ("THREAD_OWNER", true),
        ("ROOT_AFFILIATION", true),
        ("COOKIE_CTL", false),
        ("OWNER_CTL", false),
        ("ROOT_CTL", false),
    ];
    validate_identity_inventory(counter.into_iter(), identity_gate_required(true)).unwrap();
}

#[test]
fn identity_gate_is_required_per_object() {
    // Only Detailed/journal objects take the build's gate flag;
    // counter objects never require it, in either build flavour.
    assert!(!identity_gate_required(true));
    assert_eq!(identity_gate_required(false), LOADER_GATE_BUILD);
}

#[test]
fn gate_preparation_refuses_each_missing_array_map() {
    // `prepare_identity` names the missing gate map: each of the
    // five Array gate maps is refused when absent from a gate-1
    // object, while the complete set passes presence.
    let full = [
        "TASK_COOKIE_B",
        "COOKIE_CTL_B",
        "IMAGE_BANK_SELECT",
        "LOADER_GATE",
        "LOADER_GATE_CTL",
        "LOADER_GATE_ACK",
    ];
    validate_gate_map_presence(full.into_iter()).unwrap();
    for missing in [
        "COOKIE_CTL_B",
        "IMAGE_BANK_SELECT",
        "LOADER_GATE",
        "LOADER_GATE_CTL",
        "LOADER_GATE_ACK",
    ] {
        let error = validate_gate_map_presence(full.into_iter().filter(|name| *name != missing))
            .unwrap_err();
        assert!(
            error.to_string().contains(missing),
            "the refusal must name {missing}: {error:?}"
        );
    }
}

#[test]
fn gate_inventory_refuses_wrong_variant_gate1_task_storage() {
    // Bank task storage must be an Unsupported map, like its twin.
    let wrong_variant = [
        ("TASK_COOKIE", true),
        ("THREAD_OWNER", true),
        ("ROOT_AFFILIATION", true),
        ("TASK_COOKIE_B", false),
        ("COOKIE_CTL", false),
        ("OWNER_CTL", false),
        ("ROOT_CTL", false),
    ];
    let error = validate_identity_inventory(wrong_variant.into_iter(), true).unwrap_err();
    assert!(
        error.to_string().contains("TASK_COOKIE_B"),
        "the refusal must name the map: {error:?}"
    );
}

#[test]
fn identity_map_routing_covers_both_tables() {
    // freeze_map routes identity names to the identity validator and
    // every other name to the policy validator. A gate name routed to
    // the policy side refuses live bank task storage (Fedora root
    // cell); a policy name routed to the identity side would skip its
    // own contract.
    for name in [
        "TASK_COOKIE",
        "THREAD_OWNER",
        "ROOT_AFFILIATION",
        "COOKIE_CTL",
        "OWNER_CTL",
        "ROOT_CTL",
        "TASK_COOKIE_B",
        "COOKIE_CTL_B",
        "IMAGE_BANK_SELECT",
        "LOADER_GATE",
        "LOADER_GATE_CTL",
        "LOADER_GATE_ACK",
    ] {
        assert!(
            super::is_identity_map(name),
            "{name} must route to identity"
        );
    }
    for name in ["CONFIG", "PROC_EPOCH", "OTHER"] {
        assert!(!super::is_identity_map(name), "{name} must route to policy");
    }
}

#[test]
fn gate_identity_table_names_exactly_the_gate1_maps() {
    // The preflight pins every map a gate-1 Detailed object adds: no
    // more, no fewer. Membership only; prepare order is unconstrained.
    let mut names: Vec<&str> = super::GATE_IDENTITY_MAPS
        .iter()
        .map(|(name, _)| *name)
        .collect();
    names.sort_unstable();
    assert_eq!(
        names,
        [
            "COOKIE_CTL_B",
            "IMAGE_BANK_SELECT",
            "LOADER_GATE",
            "LOADER_GATE_ACK",
            "LOADER_GATE_CTL",
            "TASK_COOKIE_B",
        ]
    );
}
