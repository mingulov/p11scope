//! SPDX-License-Identifier: GPL-3.0-or-later
//! SPDX-FileCopyrightText: 2026 Denis Mingulov <denis@mingulov.com>
use std::collections::BTreeMap;
use std::process::Command;

/// Whether BPF rustflags carry an opt-level override. Flags arrive
/// `\u{1f}`-separated (CARGO_ENCODED_RUSTFLAGS); the host environment can
/// contribute a single-token `-Copt-level=` (no space), so the match is a
/// substring, not a prefix.
fn flags_carry_opt_level_override(flags: &str) -> bool {
    flags
        .split('\u{1f}')
        .any(|token| token.contains("opt-level"))
}

/// Effective-flags twin of the ordering pin: build.rs records the exact
/// CARGO_ENCODED_RUSTFLAGS it hands each BPF flavor build. Both inventory
/// flavors must end with `-C opt-level=3` (rustc takes the last
/// `-C opt-level`); the Detailed and counter flavors must carry no
/// opt-level override, so their pinned verifier budgets stay valid.
#[test]
fn effective_bpf_rustflags_keep_inventory_last_and_detailed_plain() {
    for (name, flags) in [
        ("inventory", env!("P11SCOPE_BPF_RUSTFLAGS_INVENTORY")),
        (
            "inventory-callers",
            env!("P11SCOPE_BPF_RUSTFLAGS_INVENTORY_CALLERS"),
        ),
    ] {
        let tail: Vec<&str> = flags.rsplit('\u{1f}').take(2).collect();
        assert_eq!(
            tail.as_slice(),
            ["opt-level=3", "-C"],
            "{name} BPF rustflags must end with `-C opt-level=3`: {flags:?}"
        );
    }
    let mut plain = vec![("detailed", env!("P11SCOPE_BPF_RUSTFLAGS_DETAILED"))];
    for (name, flags) in [
        (
            "counter-counts",
            option_env!("P11SCOPE_BPF_RUSTFLAGS_COUNTER_COUNTS"),
        ),
        (
            "counter-timestamps",
            option_env!("P11SCOPE_BPF_RUSTFLAGS_COUNTER_TIMESTAMPS"),
        ),
        (
            "counter-latency",
            option_env!("P11SCOPE_BPF_RUSTFLAGS_COUNTER_LATENCY"),
        ),
        (
            "counter-counts-proof",
            option_env!("P11SCOPE_BPF_RUSTFLAGS_COUNTER_COUNTS_PROOF"),
        ),
        (
            "counter-timestamps-proof",
            option_env!("P11SCOPE_BPF_RUSTFLAGS_COUNTER_TIMESTAMPS_PROOF"),
        ),
        (
            "counter-latency-proof",
            option_env!("P11SCOPE_BPF_RUSTFLAGS_COUNTER_LATENCY_PROOF"),
        ),
    ] {
        if let Some(flags) = flags {
            plain.push((name, flags));
        }
    }
    for (name, flags) in plain {
        assert!(
            !flags_carry_opt_level_override(flags),
            "{name} BPF rustflags must carry no opt-level override: {flags:?}"
        );
    }
}

#[test]
fn opt_level_override_detector_catches_single_token_from_host_environment() {
    // A single-token `-Copt-level=` from CARGO_ENCODED_RUSTFLAGS (host
    // environment, no space) must be caught; a prefix match misses it.
    // Twin: the two-token `-C`, `opt-level=` shape is caught by both.
    assert!(
        flags_carry_opt_level_override("-Copt-level=3"),
        "single-token -Copt-level= must be caught"
    );
    assert!(
        flags_carry_opt_level_override("-C\u{1f}opt-level=3"),
        "two-token -C opt-level= must be caught"
    );
    assert!(
        !flags_carry_opt_level_override("-C\u{1f}debuginfo=2"),
        "clean flags must not match"
    );
}

#[test]
fn compact_inventory_object_matches_manifest_and_relocates_without_kernel_syscalls() {
    let directory = tempfile::tempdir().expect("inventory object test directory");
    let path = directory.path().join("inventory.o");
    std::fs::write(&path, p11scope::EBPF_INVENTORY_OBJECT)
        .expect("write embedded inventory object");
    let output = Command::new("python3")
        .args([
            "-I",
            "scripts/check-bpf-map-defs.py",
            "--inventory",
            env!("P11SCOPE_INVENTORY_VARIANT"),
        ])
        .arg(&path)
        .output()
        .expect("inventory object check");
    assert!(
        output.status.success(),
        "{}{}",
        String::from_utf8_lossy(&output.stdout),
        String::from_utf8_lossy(&output.stderr)
    );
    let output = Command::new("python3")
        .args(["-I", "tests/python/test_inventory_object.py"])
        .env("P11SCOPE_INVENTORY_OBJECT", &path)
        .env(
            "P11SCOPE_INVENTORY_VARIANT",
            env!("P11SCOPE_INVENTORY_VARIANT"),
        )
        .output()
        .expect("actual inventory object mutation checks");
    assert!(
        output.status.success(),
        "{}{}",
        String::from_utf8_lossy(&output.stdout),
        String::from_utf8_lossy(&output.stderr)
    );
    let mut object =
        aya_obj::Object::parse(p11scope::EBPF_INVENTORY_OBJECT).expect("parse inventory object");
    let maps = object.maps.clone();
    let mut names: Vec<_> = maps.keys().collect();
    names.sort();
    let descriptors: std::collections::BTreeMap<_, _> = names
        .into_iter()
        .enumerate()
        .map(|(index, name)| (name.as_str(), 1000 + index as i32))
        .collect();
    let code_sections = object
        .functions
        .keys()
        .map(|(section, _)| *section)
        .collect();
    object
        .relocate_maps(
            maps.iter()
                .map(|(name, map)| (name.as_str(), descriptors[name.as_str()], map)),
            &code_sections,
        )
        .expect("relocate every inventory map reference");
    let referenced: std::collections::BTreeSet<_> = object
        .functions
        .values()
        .flat_map(|function| &function.instructions)
        .filter(|instruction| instruction.code == 0x18 && instruction.src_reg() == 1)
        .map(|instruction| instruction.imm)
        .collect();
    for name in [
        "THREAD_OWNER",
        "OWNER_CTL",
        "DISCOVERY_STATE",
        "USAGE",
        "USAGE_CONFIG",
        "USAGE_EVIDENCE",
        // Keymeta Task 7 (spec §17.4): the info pair references
        // its stash, live sets, ring, kind publication and
        // evidence cells.
        "INFO_START",
        "INFO_LIVE",
        "INFO",
        "INFO_KIND",
        "INFO_EVIDENCE",
    ] {
        assert!(
            referenced.contains(&descriptors[name]),
            "unreferenced inventory map {name}"
        );
    }
}

/// Every function of a built object with the maps its instructions load.
fn map_references(bytes: &[u8]) -> BTreeMap<String, BTreeMap<String, usize>> {
    let mut object = aya_obj::Object::parse(bytes).expect("parse the built object");
    let maps = object.maps.clone();
    let names: Vec<&String> = maps.keys().collect();
    let sections = object
        .functions
        .keys()
        .map(|(section, _)| *section)
        .collect();
    object
        .relocate_maps(
            names
                .iter()
                .enumerate()
                .map(|(fd, name)| (name.as_str(), fd as i32, &maps[name.as_str()])),
            &sections,
        )
        .expect("relocate every map reference");
    object
        .functions
        .values()
        .map(|function| {
            let mut loaded = BTreeMap::new();
            for instruction in &function.instructions {
                if instruction.code == 0x18 && instruction.src_reg() == 1 {
                    let name = names[instruction.imm as usize].clone();
                    *loaded.entry(name).or_insert(0) += 1;
                }
            }
            (function.name.clone(), loaded)
        })
        .collect()
}

/// One bad call counts once (spec §17.4): an info entry runs the usage entry
/// body and counts nothing itself, so it loads the maps the usage entry of its
/// ABI loads, plus the kind lookup. A lost INFO record is never booked as
/// discovery loss, which would demote the whole capture.
#[test]
fn info_programs_count_only_in_their_own_cells() {
    for object in [
        p11scope::EBPF_INVENTORY_OBJECT,
        p11scope::EBPF_INVENTORY_CALLERS_OBJECT,
    ] {
        let functions = map_references(object);
        for abi in ["lp64", "ia32"] {
            let mut expected = functions[&format!("p11_usage_entry_{abi}")].clone();
            expected.insert("INFO_KIND".into(), 1);
            assert_eq!(
                functions[&format!("p11_info_entry_{abi}")],
                expected,
                "{abi}"
            );
        }
        let info: Vec<_> = functions
            .iter()
            .filter(|(name, _)| name.contains("inventory_info") || name.starts_with("p11_info_"))
            .collect();
        assert!(
            info.len() > 3,
            "the info programs and subprograms: {info:?}"
        );
        for (name, loaded) in info {
            assert!(!loaded.contains_key("COUNTERS"), "{name}: {loaded:?}");
        }
    }
}

/// The info return (spec §17.4): out of scope it counts nothing, under a
/// revoked kind it neither counts nor reads the saved pointer, each refusal
/// drops the row and releases the live slot, and losses have their own cells.
///
/// This reads the source: the probe is all map calls, so no host harness runs
/// it, and the built object does not show which branch guards which count.
#[test]
fn info_return_gates_scope_and_live_kind_before_it_counts_or_reads() {
    let source =
        std::fs::read_to_string("crates/ebpf/src/inventory_info.rs").expect("read info BPF source");
    let code = source
        .lines()
        .map(str::trim)
        .filter(|line| !line.is_empty() && !line.starts_with("//"))
        .collect::<Vec<_>>()
        .join(" ");
    let probe = &code[code.find("pub fn p11_info_return").expect("the probe")..];
    let refuse = "let _ = INFO_START.remove(&key); live_pop(pid_tgid, endpoint); return 0; }";
    let counted = "if in_scope { super::inventory::bump_usage_evidence( p11scope_ebpf_common::";
    let steps = [
        "let in_scope = scope_auth().is_some();".to_string(),
        format!("{counted}USAGE_EVIDENCE_INVALID_CONFIG"),
        format!("{counted}USAGE_EVIDENCE_INVALID_COOKIE"),
        format!("if !in_scope {{ {refuse}"),
        format!("if !info_kind_valid(live_kind) {{ {refuse}"),
        "INFO_START.get_ptr(&key)".to_string(),
        "bump_info_evidence(INFO_EVIDENCE_UNMATCHED_RETURNS)".to_string(),
        "if stash.kind != live_kind { bump_info_evidence(INFO_EVIDENCE_STASH_MISMATCHES); return 0; }"
            .to_string(),
        "adapter_info_return(".to_string(),
    ];
    let mut at = 0;
    for step in &steps {
        let found = probe[at..].find(step.as_str());
        at += found.unwrap_or_else(|| panic!("missing or out of order: {step}")) + step.len();
    }
    assert!(code.contains(
        "INFO.reserve::<[u8; INFO_RECORD_LEN]>(0) else { \
         bump_info_evidence(INFO_EVIDENCE_RING_LOSS); return None; };"
    ));
}
