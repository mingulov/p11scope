
fn source_between<'a>(source: &'a str, start: &str, end: &str) -> &'a str {
    let from = source
        .find(start)
        .unwrap_or_else(|| panic!("missing source marker {start:?}"));
    let rest = &source[from + start.len()..];
    let until = rest
        .find(end)
        .unwrap_or_else(|| panic!("missing source marker {end:?}"));
    &rest[..until]
}

fn bpf_source() -> String {
    std::fs::read_to_string("crates/ebpf/src/main.rs").expect("read BPF return root")
}

fn embedded_object(directory: &Path) -> PathBuf {
    let object = directory.join("p11scope-ebpf");
    std::fs::write(&object, p11scope::EBPF_OBJECT).expect("write actual embedded BPF object");
    object
}

const COUNTER_ARTIFACT_MODES: [(&str, &str, u64, u64); 3] = [
    ("counts", "p11scope-ebpf-counter-counts", 24, 12_288),
    ("timestamps", "p11scope-ebpf-counter-timestamps", 40, 20_480),
    ("latency", "p11scope-ebpf-counter-latency", 296, 151_552),
];

fn counter_artifacts_enabled() -> bool {
    match env!("P11SCOPE_COUNTER_ARTIFACTS_ENABLED") {
        "0" => false,
        "1" => true,
        other => panic!("invalid private counter artifact selection {other:?}"),
    }
}

fn counter_artifact_path(name: &str) -> PathBuf {
    Path::new(env!("OUT_DIR"))
        .join("counter-artifacts")
        .join(name)
}

fn counter_bank_mode_check(mode: &str, profile: &str, path: &Path) -> std::process::Output {
    Command::new("python3")
        .args([
            "-I",
            "scripts/check-counter-object.py",
            "--mode",
            mode,
            "--profile",
            profile,
        ])
        .arg(path)
        .output()
        .expect("run bank timing checker")
}

fn counter_objects_enabled() -> bool {
    match env!("P11SCOPE_COUNTER_OBJECTS_ENABLED") {
        "0" => false,
        "1" => true,
        other => panic!("invalid counter objects selection {other:?}"),
    }
}

fn counter_object_bytes(token: &str) -> &'static [u8] {
    match token {
        "counts-bank-growth-v2" => p11scope::EBPF_COUNTER_COUNTS_OBJECT,
        "timestamps-bank-growth-v2" => p11scope::EBPF_COUNTER_TIMESTAMPS_OBJECT,
        "latency-bank-growth-v2" => p11scope::EBPF_COUNTER_LATENCY_OBJECT,
        other => panic!("unknown counter bank token {other:?}"),
    }
}

fn write_counter_object(token: &str, directory: &Path) -> PathBuf {
    let path = directory.join(format!("p11scope-ebpf-{token}"));
    std::fs::write(&path, counter_object_bytes(token)).expect("write embedded counter object");
    path
}

fn counter_bank_mode_check_mutants(mode: &str, profile: &str, path: &Path) -> std::process::Output {
    Command::new("python3")
        .args([
            "-I",
            "scripts/check-counter-object.py",
            "--mode",
            mode,
            "--profile",
            profile,
            "--self-test-mutants",
        ])
        .arg(path)
        .output()
        .expect("run bank mutants checker")
}

const COUNTER_BANK_TOKENS: [&str; 3] = [
    "counts-bank-growth-v2",
    "timestamps-bank-growth-v2",
    "latency-bank-growth-v2",
];

const COUNTER_BANK_MODES: [(&str, &str, u64, u64); 3] = [
    ("counts", "counts-bank-growth-v2", 24, 0x0200_0018_0010_0200),
    (
        "timestamps",
        "timestamps-bank-growth-v2",
        40,
        0x0200_0028_0010_0200,
    ),
    (
        "latency",
        "latency-bank-growth-v2",
        296,
        0x0200_0128_0010_0200,
    ),
];

/// The ordinary FULL build and the wide release build embed all three
/// bank objects (fixed bank geometry, independent of the Detailed slot
/// profile). `=0` and SMALL omit them (empty outputs); anything else
/// fails the build before work.
#[test]
fn counter_objects_switch_matches_emitted_contract() {
    let requested = match option_env!("P11SCOPE_COUNTER_OBJECTS") {
        None | Some("1") => true,
        Some("0") => false,
        other => panic!("malformed counter objects request {other:?}"),
    };
    let small = matches!(option_env!("P11SCOPE_SMALL_RING"), Some("1" | "true"))
        || matches!(option_env!("P11SCOPE_SMALL_STATE_MAPS"), Some("1" | "true"))
        || matches!(
            option_env!("P11SCOPE_SMALL_DISCOVERY_RING"),
            Some("1" | "true")
        );
    // An explicit `=1` with SMALL never builds (build.rs panics); only
    // unset omits silently, and `=0` omits explicitly.
    if small {
        assert_ne!(
            option_env!("P11SCOPE_COUNTER_OBJECTS"),
            Some("1"),
            "explicit counter objects with SMALL must fail the build"
        );
    }
    let enabled = requested && !small;
    assert_eq!(counter_objects_enabled(), enabled);
    assert_eq!(
        env!("P11SCOPE_COUNTER_OBJECTS_OUTPUTS"),
        if enabled {
            "counts-bank-growth-v2,timestamps-bank-growth-v2,latency-bank-growth-v2"
        } else {
            ""
        },
        "the emitted set must follow this compilation, not stale files"
    );
    if enabled {
        let mut bodies = Vec::new();
        for token in COUNTER_BANK_TOKENS {
            let body = counter_object_bytes(token);
            assert!(!body.is_empty(), "{token} embedded object is empty");
            assert_ne!(
                body,
                p11scope::EBPF_OBJECT,
                "{token} selected Detailed bytes"
            );
            assert!(
                !bodies.contains(&body),
                "two counter modes share their object"
            );
            bodies.push(body);
        }
    } else {
        for token in COUNTER_BANK_TOKENS {
            assert!(
                counter_object_bytes(token).is_empty(),
                "{token} must be omitted when disabled"
            );
        }
        // Disabled builds refuse each mode at the checker too: Detailed is
        // not a bank object under any profile.
        let directory = tempfile::tempdir().unwrap();
        let ordinary = embedded_object(directory.path());
        for (mode, profile, _, _) in COUNTER_BANK_MODES {
            let result = counter_bank_mode_check(mode, profile, &ordinary);
            assert_eq!(result.status.code(), Some(2), "Detailed passed as {mode}");
            assert!(String::from_utf8_lossy(&result.stderr).contains("counter object refused:"));
        }
    }
}

/// Every embedded bank object carries the exact format2 maps, the exact
/// config word, and the mode's clock/histogram reachability. The checker's
/// acceptance is the proof for access bounds (counts: no STATS or inner
/// access at offset >= 24; timestamps: CAS writes at 24/32, none >= 40;
/// latency: buckets only from the return root), both health dispositions,
/// and the absence of semantic/event helpers or maps; the report fields
/// below pin the shape that acceptance was computed on.
#[test]
fn counter_bank_modes_have_exact_maps_clock_and_histogram_reachability() {
    if !counter_objects_enabled() {
        assert_eq!(env!("P11SCOPE_COUNTER_OBJECTS_OUTPUTS"), "");
        for token in COUNTER_BANK_TOKENS {
            assert!(
                counter_object_bytes(token).is_empty(),
                "{token} must be omitted when disabled"
            );
        }
        return;
    }
    assert_eq!(
        env!("P11SCOPE_COUNTER_OBJECTS_OUTPUTS"),
        "counts-bank-growth-v2,timestamps-bank-growth-v2,latency-bank-growth-v2"
    );
    let directory = tempfile::tempdir().unwrap();
    for (mode, profile, value_bytes, configuration) in COUNTER_BANK_MODES {
        let path = write_counter_object(profile, directory.path());
        let output = counter_bank_mode_check(mode, profile, &path);
        assert!(
            output.status.success(),
            "{mode}: {}",
            String::from_utf8_lossy(&output.stderr)
        );
        let report: serde_json::Value = serde_json::from_slice(&output.stdout).unwrap();
        assert_eq!(
            report["schema"], "p11scope-counter-bank-object/v2",
            "{mode}"
        );
        assert_eq!(report["configuration"], configuration, "{mode}");
        assert_eq!(report["native_owner_slot_bound"], 8_192, "{mode}");
        for (name, kind, key, value, entries, flags) in [
            ("STATS", 6, 4, 24, 512, 0),
            ("COUNTER_BANKS", 13, 4, 4, 16, 128),
            ("COUNTER_BANK_META", 1, 4, 32, 8_192, 128),
            ("COUNTER_BANK_COMMIT", 1, 8, 16, 8_192, 128),
            ("COUNTER_BANK_FAULT", 6, 4, 8, 1, 0),
            ("COUNTER_HEALTH", 6, 4, 8, 2, 0),
            ("START", 1, 16, 288, 16_384, 0),
            ("RV_COUNTS", 5, 16, 8, 65_536, 0),
            ("SLOT_FILE", 2, 4, 4, 8_192, 128),
            ("EVIDENCE", 6, 4, 8, 13, 0),
            ("SLOT_OBJECT", 2, 4, 4, 8_192, 0),
            ("NEST", 1, 8, 136, 4_096, 0),
            ("INTERNAL", 6, 4, 8, 8_192, 0),
        ] {
            for (field, expected) in [
                ("type", kind),
                ("key_size", key),
                ("value_size", value),
                ("max_entries", entries),
                ("flags", flags),
            ] {
                assert_eq!(
                    report["maps"][name][field], expected,
                    "{mode} {name}.{field}"
                );
            }
        }
        assert_eq!(report["inner_template"]["type"], 6, "{mode}");
        assert_eq!(report["inner_template"]["key_size"], 4, "{mode}");
        assert_eq!(
            report["inner_template"]["value_size"], value_bytes,
            "{mode}"
        );
        assert_eq!(report["inner_template"]["max_entries"], 512, "{mode}");
        assert_eq!(report["inner_template"]["flags"], 0, "{mode}");
        assert_eq!(report["ordinary_counter_profile"], "refused", "{mode}");
        for root in ["p11_counter_bank_entry", "p11_counter_bank_return"] {
            assert!(
                report["roots"][root]["stack_chain"].as_u64().unwrap() <= 512,
                "{mode} {root}"
            );
            if mode == "counts" {
                assert_eq!(
                    report["roots"][root]["clocks"], 0,
                    "{mode} {root} must not read the clock"
                );
            } else {
                assert!(
                    report["roots"][root]["clocks"].as_u64().unwrap() >= 1,
                    "{mode} {root} must read the clock"
                );
            }
            assert_eq!(
                report["roots"][root]["semantic_or_event_work"], false,
                "{mode} {root}"
            );
        }
        let controls = report["controls"].as_object().unwrap();
        assert!(!controls.is_empty(), "{mode}");
        for (name, verdict) in controls {
            assert_eq!(verdict, "accepted", "{mode} {name}");
        }
    }
    // The three configuration words are pairwise distinct, so every
    // cross-profile check below is also a wrong-config control.
    assert_ne!(
        COUNTER_BANK_MODES[0].3, COUNTER_BANK_MODES[1].3,
        "counts and timestamps configurations must differ"
    );
    assert_ne!(
        COUNTER_BANK_MODES[0].3, COUNTER_BANK_MODES[2].3,
        "counts and latency configurations must differ"
    );
    assert_ne!(
        COUNTER_BANK_MODES[1].3, COUNTER_BANK_MODES[2].3,
        "timestamps and latency configurations must differ"
    );
}

/// Causal mutants for the embedded bank objects: the counts self-test
/// mutants (including an injected clock and a missing START removal) plus
/// every swapped mode token (including a 40-byte template under the counts
/// token, histogram bytes as timestamps, and wrong configs) refuse with a
/// named cause.
#[test]
fn counter_bank_mode_mutations_are_causally_rejected() {
    if !counter_objects_enabled() {
        assert_eq!(env!("P11SCOPE_COUNTER_OBJECTS_OUTPUTS"), "");
        for token in COUNTER_BANK_TOKENS {
            assert!(
                counter_object_bytes(token).is_empty(),
                "{token} must be omitted when disabled"
            );
        }
        return;
    }
    let directory = tempfile::tempdir().unwrap();
    let path = write_counter_object("counts-bank-growth-v2", directory.path());
    let output = counter_bank_mode_check_mutants("counts", "counts-bank-growth-v2", &path);
    assert!(
        output.status.success(),
        "counts mutants: {}",
        String::from_utf8_lossy(&output.stderr)
    );
    let report: serde_json::Value = serde_json::from_slice(&output.stdout).unwrap();
    let mutants = report["mutants"].as_object().unwrap();
    for name in [
        "inner_value_width",
        "inner_cell_count",
        "outer_bank_count",
        "outer_type",
        "route_value_width",
        "route_max_entries",
        "commit_max_entries",
        "rv_max_entries",
        "evidence_max_entries",
        "slot_file_max_entries",
        "slot_file_flags",
        "native_owner_slot_bound",
        "missing_native_owner_slot_bound",
        "legacy_native_owner_slot_bound",
        "logical_index",
        "inner_index",
        "bank_global_linkage",
        "bank_global_abi",
        "commit_gate",
        "commit_first",
        "commit_end",
        "route_first",
        "route_end",
        "route_bank",
        "route_cell",
        "route_inner_id_zero",
        "route_reserved",
        "configuration",
        "configuration_version",
        "transaction_width",
        "optional_start_get",
        "required_start_remove",
        "missing_start_get",
        "missing_start_remove",
        "route_fault",
        "legacy_stats_write",
        "endpoint_clock",
        "semantic_helper",
        "unknown_call",
    ] {
        assert_eq!(
            mutants.get(name),
            Some(&serde_json::json!("refused")),
            "{name}"
        );
    }
    // Every swapped mode token refuses with a named cause: a 40-byte
    // template under the counts token, histogram bytes as timestamps, a
    // missing clock as timing, and wrong configs in every direction.
    for (mode, profile, _, _) in COUNTER_BANK_MODES {
        let path = write_counter_object(profile, directory.path());
        for (wrong_mode, wrong_profile, _, _) in COUNTER_BANK_MODES {
            if wrong_profile == profile {
                continue;
            }
            let wrong = counter_bank_mode_check(wrong_mode, wrong_profile, &path);
            assert_eq!(
                wrong.status.code(),
                Some(2),
                "{mode} accepted as {wrong_mode}"
            );
            let stderr = String::from_utf8_lossy(&wrong.stderr);
            assert!(
                stderr.contains("counter object refused:"),
                "{mode} refused without a cause as {wrong_mode}"
            );
            let cause = stderr.split("counter object refused:").nth(1).unwrap_or("");
            assert!(
                !cause.trim().is_empty(),
                "{mode} refusal has an empty cause as {wrong_mode}"
            );
        }
    }
}

/// Creates owned anonymous maps and loads both bank and exec/exit roots from the
/// embedded counts object. Aya may run feature probes; no attachment, commit
/// publication or workload runs here.
#[test]
#[ignore = "requires the default build with embedded counter objects and an authorized BTF/map/program-load lane"]
fn counter_bank_btf_maps_and_programs_load() {
    assert!(
        counter_objects_enabled(),
        "default build with embedded counter objects is required"
    );
    let directory = tempfile::tempdir().unwrap();
    let path = write_counter_object("counts-bank-growth-v2", directory.path());
    let output = counter_bank_mode_check("counts", "counts-bank-growth-v2", &path);
    assert!(
        output.status.success(),
        "{}",
        String::from_utf8_lossy(&output.stderr)
    );
    let mut object = aya::EbpfLoader::new()
        .allow_unsupported_maps()
        .load_file(&path)
        .expect("load bank BTF and maps");
    // Match the production loader's raw task-storage handles, while
    // refusing any other unsupported map or mismatched native layout.
    let storage: std::collections::BTreeMap<_, _> = object
        .maps()
        .filter_map(|(name, map)| match map {
            aya::maps::Map::Unsupported(data) => Some((name, data)),
            _ => None,
        })
        .collect();
    let expected = std::collections::BTreeMap::from([
        ("PROC_EPOCH", 152u32),
        ("ROOT_AFFILIATION", 8),
        ("TASK_COOKIE", 8),
        ("THREAD_OWNER", 560),
    ]);
    assert_eq!(
        storage.keys().collect::<Vec<_>>(),
        expected.keys().collect::<Vec<_>>()
    );
    for (name, value_size) in expected {
        let info = storage[name].info().expect("read native task-storage info");
        assert_eq!(
            (
                info.map_type().unwrap(),
                info.key_size(),
                info.value_size(),
                info.max_entries(),
                info.map_flags(),
            ),
            (aya::maps::MapType::TaskStorage, 4, value_size, 0, 1),
            "{name}"
        );
    }
    drop(storage);
    let native_banks: Vec<_> = (0..16)
        .map(|bank| {
            aya::maps::MapData::create(
                aya_obj::Map::new_from_params(6, 4, 24, 512, 0),
                &format!("counts_bank{bank}"),
                None,
            )
            .expect("allocate actual 512-cell Counts bank")
        })
        .collect();
    let ids: std::collections::BTreeSet<_> = native_banks
        .iter()
        .map(|bank| {
            let info = bank.info().expect("actual inner-map metadata");
            assert_eq!(
                (
                    info.map_type().unwrap(),
                    info.key_size(),
                    info.value_size(),
                    info.max_entries(),
                    info.map_flags()
                ),
                (aya::maps::MapType::PerCpuArray, 4, 24, 512, 0),
            );
            assert_ne!(info.id(), 0);
            info.id()
        })
        .collect();
    assert_eq!(
        ids.len(),
        16,
        "all sixteen banks retain distinct native IDs"
    );
    {
        let mut banks: aya::maps::HashOfMaps<_, u32> = object
            .map_mut("COUNTER_BANKS")
            .expect("real outer map")
            .try_into()
            .expect("real HashOfMaps ABI");
        for (index, bank) in native_banks.iter().enumerate() {
            banks
                .insert(index as u32, bank, 1)
                .expect("stage bank with BPF_NOEXIST");
            assert_eq!(
                banks.get(&(index as u32), 0).unwrap().info().unwrap().id(),
                bank.info().unwrap().id(),
            );
        }
    }
    for name in ["p11_counter_bank_entry", "p11_counter_bank_return"] {
        let program: &mut aya::programs::UProbe = object
            .program_mut(name)
            .expect("proof root")
            .try_into()
            .expect("uprobe program kind");
        program
            .load()
            .expect("actual outer-to-inner verifier bridge");
    }
    // The bounded owner callbacks are reached only by these mandatory
    // lifecycle roots. Loading endpoint roots alone cannot validate them.
    for name in ["sched_process_exec", "sched_process_exit"] {
        let program: &mut aya::programs::RawTracePoint = object
            .program_mut(name)
            .expect("actual lifecycle root")
            .try_into()
            .expect("raw tracepoint program kind");
        program
            .load()
            .expect("actual full-bound owner cleanup verifier");
    }
}

fn counter_artifact_check(mode: &str, object: &Path, mutants: bool) -> std::process::Output {
    let mut command = Command::new("python3");
    command
        .arg("-I")
        .arg("scripts/check-counter-object.py")
        .arg("--mode")
        .arg(mode);
    if mutants {
        command.arg("--self-test-mutants");
    }
    command
        .arg(object)
        .output()
        .expect("run actual counter object checker")
}

/// The ordinary build remains the existing three selectable objects. A
/// disabled build publishes an empty counter set even if an earlier opt-in
/// left disposable output files in that build directory.
#[test]
fn counter_artifact_build_selection_matches_emitted_contract() {
    let requested = match option_env!("P11SCOPE_COUNTER_ARTIFACTS") {
        None | Some("0") => false,
        Some("1") => true,
        other => panic!("malformed private counter artifact request {other:?}"),
    };
    assert_eq!(counter_artifacts_enabled(), requested);
    assert_eq!(
        env!("P11SCOPE_COUNTER_ARTIFACTS_OUTPUTS"),
        if requested {
            "counts,timestamps,latency"
        } else {
            ""
        },
        "the emitted set must follow this compilation, not stale files"
    );
    for (name, embedded) in [
        ("p11scope-ebpf", p11scope::EBPF_OBJECT),
        ("p11scope-ebpf-inventory", p11scope::EBPF_INVENTORY_OBJECT),
        (
            "p11scope-ebpf-inventory-callers",
            p11scope::EBPF_INVENTORY_CALLERS_OBJECT,
        ),
    ] {
        let body = std::fs::read(Path::new(env!("OUT_DIR")).join(name)).unwrap();
        assert_eq!(
            body.as_slice(),
            embedded,
            "ordinary object changed selection: {name}"
        );
    }
    assert!(
        Path::new(env!("OUT_DIR"))
            .join("p11scope-ebpf-identity")
            .is_file()
    );

    if requested {
        let mut bodies = Vec::new();
        for (_, name, _, _) in COUNTER_ARTIFACT_MODES {
            let body = std::fs::read(counter_artifact_path(name)).unwrap();
            assert_ne!(
                body,
                p11scope::EBPF_OBJECT,
                "counter mode selected Detailed bytes"
            );
            assert!(
                !bodies.contains(&body),
                "two counter modes share their object"
            );
            bodies.push(body);
        }
    } else {
        let directory = tempfile::tempdir().unwrap();
        let ordinary = embedded_object(directory.path());
        for mode in ["counts", "timestamps", "latency"] {
            let result = counter_artifact_check(mode, &ordinary, false);
            assert_eq!(
                result.status.code(),
                Some(2),
                "ordinary object passed as {mode}"
            );
            assert!(String::from_utf8_lossy(&result.stderr).contains("counter object refused"));
        }
    }
}

#[test]
#[ignore = "requires P11SCOPE_COUNTER_ARTIFACTS=1 in its own build configuration"]
fn counter_artifact_modes_have_exact_maps_and_root_work() {
    assert!(
        counter_artifacts_enabled(),
        "explicit counter artifact build required"
    );
    for (mode, name, value_bytes, stats_bytes) in COUNTER_ARTIFACT_MODES {
        let path = counter_artifact_path(name);
        let output = counter_artifact_check(mode, &path, false);
        assert!(
            output.status.success(),
            "{mode}: {}",
            String::from_utf8_lossy(&output.stderr)
        );
        let report: serde_json::Value = serde_json::from_slice(&output.stdout).unwrap();
        assert_eq!(report["schema"], "p11scope-counter-object/v3");
        assert_eq!(report["mode"], mode);
        assert_eq!(report["native_owner_slot_bound"], 512);
        for (map, kind, key, value, maximum) in [
            ("STATS", 6, 4, value_bytes, 512),
            ("RV_COUNTS", 5, 16, 8, 4_096),
            ("COUNTER_HEALTH", 6, 4, 8, 2),
            (
                "START",
                1,
                16,
                std::mem::size_of::<p11scope_ebpf_common::CallStart>() as u64,
                16_384,
            ),
        ] {
            assert_eq!(report["maps"][map]["type"], kind, "{mode} {map}");
            assert_eq!(report["maps"][map]["key_size"], key, "{mode} {map}");
            assert_eq!(report["maps"][map]["value_size"], value, "{mode} {map}");
            assert_eq!(report["maps"][map]["max_entries"], maximum, "{mode} {map}");
        }
        assert_eq!(
            report["payload_per_possible_cpu_bytes"]["STATS"],
            stats_bytes
        );
        assert_eq!(
            report["payload_per_possible_cpu_bytes"]["RV_COUNTS"],
            32_768
        );
        assert_eq!(
            report["payload_per_possible_cpu_bytes"]["COUNTER_HEALTH"],
            16
        );
        for root in ["p11_entry", "p11_return"] {
            let work = &report["endpoint_timing"][root];
            assert_eq!(
                work["clocks"].as_array().unwrap().is_empty(),
                mode == "counts"
            );
            assert_eq!(
                work["histogram_work"],
                mode == "latency" && root == "p11_return"
            );
        }
        for (wrong_mode, _, _, _) in COUNTER_ARTIFACT_MODES {
            if wrong_mode == mode {
                continue;
            }
            let wrong = counter_artifact_check(wrong_mode, &path, false);
            assert_eq!(
                wrong.status.code(),
                Some(2),
                "{mode} accepted as {wrong_mode}"
            );
        }
    }
}

#[test]
#[ignore = "requires P11SCOPE_COUNTER_ARTIFACTS=1 in its own build configuration"]
fn counter_artifact_mutations_are_causally_rejected() {
    assert!(
        counter_artifacts_enabled(),
        "explicit counter artifact build required"
    );
    for (mode, name, _, _) in COUNTER_ARTIFACT_MODES {
        let output = counter_artifact_check(mode, &counter_artifact_path(name), true);
        assert!(
            output.status.success(),
            "{mode}: {}",
            String::from_utf8_lossy(&output.stderr)
        );
        let report: serde_json::Value = serde_json::from_slice(&output.stdout).unwrap();
        assert_eq!(report["mode"], mode);
        let controls = report["transfer_controls"].as_object().unwrap();
        assert_eq!(controls.len(), 37);
        for name in [
            "ordinary_copy",
            "full_spill",
            "saved_call_copy",
            "health_one_0",
            "health_one_1",
            "le_healthy_index31",
            "lt_healthy_index31",
            "constant_left_clamp64",
            "constant_left_clamp32_bounded",
            "unsigned_gt_taken",
            "unsigned_gt_untaken",
            "unsigned_ge_taken",
            "unsigned_ge_untaken",
            "unsigned_lt_taken",
            "unsigned_lt_untaken",
            "unsigned_le_taken",
            "unsigned_le_untaken",
            "unsigned_zero_max_empty_intersections",
        ] {
            assert_eq!(controls[name], "accepted", "{mode} {name}");
        }
        for name in [
            "movsx8_copy",
            "movsx16_copy",
            "movsx32_copy",
            "mov32_copy",
            "unknown_destination",
            "partial_spill",
            "caller_saved_clobber",
            "unknown_call",
            "mixed_pointer_join",
            "health_zero_0",
            "health_zero_1",
            "health_unknown_key",
            "cumulative_delete",
            "le_equality32_oob",
            "lt_fallthrough_equality32_oob",
            "constant_left_clamp32_high_alias",
            "histogram_guard_direction",
            "histogram_index32",
            "histogram_stride16",
        ] {
            assert_eq!(controls[name], "refused", "{mode} {name}");
        }
        for mutant in [
            "stats_value_size",
            "stats_endpoint_limit",
            "rv_key_size",
            "rv_capacity",
            "health_value_size",
            "health_capacity",
            "start_capacity",
            "native_owner_slot_bound",
            "owner_aggregate_linkage",
            "missing_start_entry",
            "missing_start_return_get",
            "missing_start_return_remove",
            "semantic_helper",
            "event_helper",
            "unknown_call",
            "stats_out_of_bounds",
            "health_saturated_writer",
            "health_contended_writer",
        ] {
            assert_eq!(report["mutants"][mutant], "refused", "{mode} {mutant}");
        }
        let timing_mutant = if mode == "counts" {
            "endpoint_clock"
        } else {
            "missing_clock"
        };
        assert_eq!(report["mutants"][timing_mutant], "refused", "{mode}");
        let histogram_mutant = if mode == "latency" {
            "missing_histogram_write"
        } else {
            "histogram_access"
        };
        assert_eq!(report["mutants"][histogram_mutant], "refused", "{mode}");
        if mode == "latency" {
            for mutant in [
                "histogram_guard_direction",
                "histogram_index32",
                "histogram_stride16",
            ] {
                assert_eq!(report["mutants"][mutant], "refused", "{mode} {mutant}");
            }
        }
    }
}

/// Precondition (a): pair slot-1 keeps a raw retained pointer with ABSENT
/// status while slot-0 VALUE is pre-cross-check. Emission recomputes
/// alias/duplicate/partial from the retained pointers; it never trusts
/// slot-0 as final.
#[test]
fn object_producer_emission_recomputes_pair_from_retained_pointers() {
    // The executed shared return fill reads the second retained result
    // pointer (pair second slot) instead of trusting slot-0 alone.
    let flow = std::fs::read_to_string("crates/ebpf-common/src/object_flow.rs")
        .expect("read shared adapter flow");
    let fill = source_between(
        &flow,
        "pub fn adapter_fill_return(",
        "pub unsafe fn adapter_tail_fill(",
    );
    assert!(
        fill.contains("result_ptrs[1]"),
        "return emission must read the retained second result pointer"
    );
    // The pair cross-checks run on the return path: overlap refuses the
    // pair, equal nonzero handles invalidate both, one readable member
    // is explicitly partial.
    for marker in ["ALIAS", "DUPLICATE", "PARTIAL"] {
        assert!(
            fill.contains(marker),
            "return emission must compute the pair {marker} cross-check"
        );
    }
}

/// Precondition (b): Find `result_ptrs[0]` holds the array base, never a
/// handle. The emitted Find single-handle result cell is pinned to the
/// constant unavailable cell; Find facts live in the Find section only.
#[test]
fn object_producer_find_emits_result_cell_not_array_base() {
    let source = bpf_source();
    let returned = source_between(
        &source,
        "fn p11_return_impl<const JOURNAL: bool, const LENGTH: bool>(ctx: RetProbeContext) -> u32 {",
        "pub extern \"C\" fn p11_link_fork_allowed",
    );
    // The Find section is populated on the return path (bounded element
    // reads into the reserved tail), and the single-handle result cell
    // carries the constant unavailable status, never the array word.
    assert!(
        returned.contains("find_handles") || source.contains("fn object_emit_find"),
        "return emission must populate the Find section"
    );
    let flow = std::fs::read_to_string("crates/ebpf-common/src/object_flow.rs")
        .expect("read shared adapter flow");
    assert!(
        flow.contains("PROTOCOL_UNAVAILABLE"),
        "Find result cell must use the constant unavailable status"
    );
    // The array base word must never be stored as an observed handle.
    let fill = source_between(
        &flow,
        "pub fn adapter_fill_return(",
        "pub unsafe fn adapter_tail_fill(",
    );
    assert!(
        !fill.contains("result_ptrs[0]).write(word"),
        "Find must not overwrite its array base with a handle word"
    );
}

/// Precondition (c): uninspected attribute lists are all-zero, which
/// validates as inspected-empty. Emission marks lists whose inspection
/// never ran with the uninspected marker instead of emitting a fake
/// inspected-empty list.
#[test]
fn object_producer_uninspected_lists_carry_marker() {
    // The wire validator accepts the honest uninspected marker.
    let wire = std::fs::read_to_string("crates/ebpf-common/src/object_wire.rs")
        .expect("read object wire validator");
    assert!(
        wire.contains("UNINSPECTED"),
        "the tail validator must name the uninspected list marker"
    );
    // BPF emission marks request lists it never inspected.
    let flow = std::fs::read_to_string("crates/ebpf-common/src/object_flow.rs")
        .expect("read shared adapter flow");
    assert!(
        flow.contains("UNINSPECTED"),
        "BPF emission must mark uninspected attribute lists"
    );
}
