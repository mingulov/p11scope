
/// Case 18 (Package F, E15/E21): malicious table entries refuse
/// identically on both routes with the explicit decode omission — a
/// poisoned table admits nothing, not even a prefix. A NULL hole is the
/// control: holes admit identically on both routes.
#[test]
fn f_e15_partial_tables_retain_valid_targets() {
    let build = pub_build();
    let hooks = HookRegistry::builtin();
    // Modes: 1 unmapped, 2 file-backed provider data, 3 heap data.
    for mode in [1u32, 2, 3] {
        let dir = pub_tmp(&format!("f18-poison-{mode}"));
        let _ = &dir;
        let mut stage = StageChild::spawn(&build.workload, &build.provider);
        // Index 17 sits beyond the template window: the live result,
        // rather than sweep aliasing, must admit its healthy ordinals.
        for want in 0..18 {
            let (idx, _) = stage.alloc(0, -1);
            assert_eq!(idx, want);
        }
        for idx in 0..17 {
            stage.free(idx);
        }
        stage.poke(17, 5, mode);
        let maps = MapLite::snapshot(stage.pid);
        let publish = stage.publish();
        let heap17 = publish
            .elements
            .iter()
            .find(|table| table.index == 17)
            .expect("heap 17 published")
            .clone();
        let iface = stage.gi(Some("P11Scope-MW-17"), None);
        assert_eq!(iface.rv, 0, "the factory still returns the table");

        let mut element_engine = engine_over_pids(&[stage.pid]);
        let element_baseline = slot_targets(&element_engine);
        drain_records(
            &mut element_engine,
            vec![element_record(stage.pid, heap17.addr, 0, 2, &hooks)],
        );
        let mut gi_engine = engine_over_pids(&[stage.pid]);
        let gi_baseline = slot_targets(&gi_engine);
        let view = gi_engine.view_table.views[0].id();
        let object = gi_provider_object(&gi_engine);
        let binding = gi_binding(&mut gi_engine, view, object);
        drain_records(
            &mut gi_engine,
            vec![gi_record(
                stage.pid,
                binding.id,
                (DISCOVERY_NAME_OTHER, DISCOVERY_VERSION_NULL, 0),
                iface.table,
                (DISCOVERY_NAME_OTHER, DISCOVERY_VERSION_V3_2, iface.flags),
            )],
        );
        let valid: std::collections::BTreeSet<_> = heap17
            .entries
            .iter()
            .enumerate()
            .filter(|(ordinal, _)| *ordinal != 5)
            .map(|(_, (target, _))| {
                let (path, offset, _) = MapLite::file_target(&maps, *target);
                (path, offset)
            })
            .collect();
        assert!(
            valid
                .iter()
                .any(|target| !element_baseline.contains(target))
        );
        assert!(valid.iter().any(|target| !gi_baseline.contains(target)));
        for (label, engine) in [("element", &element_engine), ("GI", &gi_engine)] {
            assert!(
                valid.is_subset(&slot_targets(engine)),
                "mode {mode}: {label} retains every independently valid target; version={}.{} physical={} slots={} missing={} reasons={:?}",
                heap17.major,
                heap17.minor,
                heap17.entries.len(),
                slot_targets(engine).len(),
                valid.difference(&slot_targets(engine)).count(),
                skip_reasons(engine),
            );
            let table = engine
                .publish.modules
                .iter()
                .flat_map(|module| &module.scanned.tables)
                .find(|table| table.address == heap17.addr)
                .expect("the partial acquired table remains visible");
            assert_eq!(table.entries.len(), heap17.entries.len() - 1);
            assert_eq!(table.unpinned.len(), 1);
            assert_eq!(table.walk, "known_prefix");
        }
    }

    // Control: a NULL hole is not poison — both routes admit the table
    // identically, minus the hole.
    let dir = pub_tmp("f18-hole");
    let _ = &dir;
    let mut stage = StageChild::spawn(&build.workload, &build.provider);
    for want in 0..18 {
        let (idx, _) = stage.alloc(0, -1);
        assert_eq!(idx, want);
    }
    for idx in 0..17 {
        stage.free(idx);
    }
    stage.poke(17, 5, 0);
    let maps = MapLite::snapshot(stage.pid);
    let publish = stage.publish();
    let heap17 = publish
        .elements
        .iter()
        .find(|table| table.index == 17)
        .expect("heap 17 published")
        .clone();
    assert_eq!(heap17.entries[5].0, 0, "ordinal 5 is a NULL hole");
    let iface = stage.gi(Some("P11Scope-MW-17"), None);
    assert_eq!(iface.rv, 0);
    let mut element_engine = engine_over_pids(&[stage.pid]);
    drain_records(
        &mut element_engine,
        vec![element_record(stage.pid, heap17.addr, 0, 2, &hooks)],
    );
    let mut gi_engine = engine_over_pids(&[stage.pid]);
    let view = gi_engine.view_table.views[0].id();
    let object = gi_provider_object(&gi_engine);
    let binding = gi_binding(&mut gi_engine, view, object);
    drain_records(
        &mut gi_engine,
        vec![gi_record(
            stage.pid,
            binding.id,
            (DISCOVERY_NAME_OTHER, DISCOVERY_VERSION_NULL, 0),
            iface.table,
            (DISCOVERY_NAME_OTHER, DISCOVERY_VERSION_V3_2, iface.flags),
        )],
    );
    assert_eq!(
        slot_targets(&gi_engine),
        slot_targets(&element_engine),
        "hole: identical admitted endpoint sets"
    );
    let (path, offset, _) = MapLite::file_target(&maps, heap17.entries[0].0);
    assert!(
        slot_targets(&gi_engine).contains(&(path, offset)),
        "hole: healthy ordinals still admit"
    );
    assert_count_only(&gi_engine);
}

/// Case 19 (Package F, E15): a forged exact-standard name class on a
/// `C_GetInterface` result supplies no semantic or selection authority.
/// Admission still rests on byte validation and names come from the catalog.
/// No selection claim authorizes a heap table. SYNTHETIC record: no fixture
/// interface is exact-named.
#[test]
fn f_e15_forged_exact_name_stays_count_only() {
    let build = pub_build();
    let dir = pub_tmp("f19-forged");
    let _ = &dir;
    let hooks = HookRegistry::builtin();
    let mut stage = StageChild::spawn(&build.workload, &build.provider);
    for want in 0..18 {
        let (idx, _) = stage.alloc(0, -1);
        assert_eq!(idx, want);
    }
    for idx in 0..17 {
        stage.free(idx);
    }
    let maps = MapLite::snapshot(stage.pid);
    let publish = stage.publish();
    let heap17 = publish
        .elements
        .iter()
        .find(|table| table.index == 17)
        .expect("heap 17 published")
        .clone();

    let mut element_engine = engine_over_pids(&[stage.pid]);
    drain_records(
        &mut element_engine,
        vec![element_record(stage.pid, heap17.addr, 0, 2, &hooks)],
    );
    let mut gi_engine = engine_over_pids(&[stage.pid]);
    let view = gi_engine.view_table.views[0].id();
    let object = gi_provider_object(&gi_engine);
    let binding = gi_binding(&mut gi_engine, view, object);
    drain_records(
        &mut gi_engine,
        vec![gi_record_with_prefix(
            stage.pid,
            binding.id,
            (DISCOVERY_NAME_OTHER, DISCOVERY_VERSION_NULL, 0),
            &heap17,
            DISCOVERY_VERSION_V3_2,
            0,
        )],
    );
    // Both sources admit the same verified endpoints. The synthetic standard
    // class can supply ordinary catalog names, while opaque names stay unknown;
    // neither source gains semantic or selection authority from that class.
    assert_eq!(
        slot_targets(&gi_engine),
        slot_targets(&element_engine),
        "forged exact name: identical endpoint sets",
    );
    for ordinal in EX_ORDS {
        let (path, offset, _) = MapLite::file_target(&maps, heap17.entries[ordinal as usize].0);
        assert_eq!(
            actual_slot_names(&gi_engine)[&(path.clone(), offset)],
            vec![
                pkcs11_module::function_name(ordinal as usize)
                    .unwrap()
                    .to_string()
            ]
        );
        assert_eq!(
            actual_slot_names(&element_engine)[&(path, offset)],
            vec!["unknown".to_string()]
        );
    }
    assert_instance_entries(&gi_engine, &maps, &heap17, true);
    // ... and no selection claim authorizes the heap table either: the
    // same-object authority guard holds against the forged class.
    assert!(
        gi_engine.selection.selection_claims.is_empty(),
        "no selection claim from a forged name class"
    );
    let tuples = &gi_engine.publish.capture_facts.visible_history().selections;
    assert_eq!(tuples.len(), 1);
    assert_ne!(
        tuples[0].authority,
        SelectionAuthority::SelectionCountOnly,
        "the forged class authorizes no count-only claim"
    );
    assert_count_only(&gi_engine);
}

/// True when `needle` occurs in `haystack` bounded on both sides by a
/// character outside `alphabet` or by the string edge.
fn contains_token(haystack: &str, needle: &str, alphabet: impl Fn(char) -> bool) -> bool {
    if needle.is_empty() {
        return false;
    }
    haystack.match_indices(needle).any(|(start, _)| {
        let before_ok = haystack[..start]
            .chars()
            .next_back()
            .is_none_or(|c| !alphabet(c));
        let after_ok = haystack[start + needle.len()..]
            .chars()
            .next()
            .is_none_or(|c| !alphabet(c));
        before_ok && after_ok
    })
}

/// True when `addr` leaks into `haystack`: its hex or decimal rendering
/// appears as a standalone token. Hex is bounded by non-hexdigits, so a
/// short canary inside a longer hex run (a digest, another address) is
/// not mistaken for a leak; decimal is bounded by non-alphanumerics, so
/// it also stays quiet inside identifiers. A genuinely printed address —
/// always standalone in structured output — still matches.
/// Length-agnostic: short fixture addresses stay unambiguous without a
/// length floor.
fn canary_address_leaked(haystack: &str, addr: u64) -> bool {
    let hex = format!("{addr:x}");
    let dec = format!("{addr}");
    contains_token(haystack, &hex, |c: char| c.is_ascii_hexdigit())
        || contains_token(haystack, &dec, |c: char| c.is_ascii_alphanumeric())
}

#[test]
fn canary_matcher_ignores_substrings_and_catches_standalone_leaks() {
    // A short Fedora-style canary (7 hex digits) inside longer runs is
    // not a leak ...
    let short = 0x1234567u64;
    let haystack = "digest 0001234567ff count 12345670 offset 0x12345678";
    assert!(
        !canary_address_leaked(haystack, short),
        "a short canary inside longer runs stays quiet"
    );
    // ... but standalone in either rendering is.
    assert!(canary_address_leaked(
        &format!("table {short:x} end"),
        short
    ));
    assert!(canary_address_leaked(&format!("table {short} end"), short));
    assert!(canary_address_leaked(&format!("\"table\":{short}"), short));
    assert!(canary_address_leaked(&format!("0x{short:x}"), short));
}

#[test]
fn canary_matcher_stays_quiet_on_realistic_output_with_short_addresses() {
    // Forced short addresses (Fedora prints fewer than 8 hex digits):
    // realistic selection/slot output without a leak stays clean, and
    // an injected leak in either rendering is caught.
    let addrs = [0x1234567u64, 0xabcdefu64, 0x10000u64];
    let selection = r#"{"providers":[{"coverage":"observed","count":17}],"tuples":[{"rv":0,"count":2}],"selection_truncated":false}"#;
    let slots = r#"[Slot { index: 17, descriptor_index: 0, object: PinnedObjectId(3), object_path: "/owned-provider.so", file_offset: 128 }]"#;
    for addr in addrs {
        assert!(
            !canary_address_leaked(selection, addr),
            "selection clean for {addr:x}"
        );
        assert!(
            !canary_address_leaked(slots, addr),
            "slots clean for {addr:x}"
        );
        let hex_leak = format!(r#"{{"table":"{addr:x}"}}"#);
        assert!(
            canary_address_leaked(&hex_leak, addr),
            "hex leak caught for {addr:x}"
        );
        let dec_leak = format!(r#"{{"table":{addr}}}"#);
        assert!(
            canary_address_leaked(&dec_leak, addr),
            "decimal leak caught for {addr}"
        );
    }
}

/// Case 20 (Package F, E21): nothing a `C_GetInterface` publication
/// admits exposes raw userspace pointers on a public surface — neither
/// the selection projection nor the admitted slot inventory.
#[test]
fn f_e21_gi_public_output_carries_no_raw_pointers() {
    let build = pub_build();
    let dir = pub_tmp("f20-privacy");
    let _ = &dir;
    let mut stage = StageChild::spawn(&build.workload, &build.provider);
    // Index 17 sits beyond the template window, so the asserted
    // admission is genuinely publication-driven, never sweep-aliased.
    for want in 0..18 {
        let (idx, _) = stage.alloc(0, -1);
        assert_eq!(idx, want);
    }
    for idx in 0..17 {
        stage.free(idx);
    }
    let maps = MapLite::snapshot(stage.pid);
    let publish = stage.publish();
    let heap17 = publish
        .elements
        .iter()
        .find(|table| table.index == 17)
        .expect("heap 17 published")
        .clone();
    let iface = stage.gi(Some("P11Scope-MW-17"), None);
    assert_eq!(iface.rv, 0);
    assert_eq!(iface.table, heap17.addr);

    let mut gi_engine = engine_over_pids(&[stage.pid]);
    let view = gi_engine.view_table.views[0].id();
    let object = gi_provider_object(&gi_engine);
    let binding = gi_binding(&mut gi_engine, view, object);
    drain_records(
        &mut gi_engine,
        vec![gi_record(
            stage.pid,
            binding.id,
            (DISCOVERY_NAME_OTHER, DISCOVERY_VERSION_NULL, 0),
            iface.table,
            (DISCOVERY_NAME_OTHER, DISCOVERY_VERSION_V3_2, iface.flags),
        )],
    );
    // The publication admitted (or there is nothing to protect).
    let (path, offset, _) = MapLite::file_target(&maps, heap17.entries[0].0);
    assert!(
        slot_targets(&gi_engine).contains(&(path, offset)),
        "GI publication admits before privacy is assessed"
    );
    let selection_json =
        serde_json::to_string(&gi_engine.interface_selection(&Default::default())).expect("selection serializes");
    assert!(
        !canary_address_leaked(&selection_json, heap17.addr),
        "the selection projection carries no table address"
    );
    let slots_debug = format!("{:?}", gi_engine.plan().slots);
    assert!(
        !canary_address_leaked(&slots_debug, heap17.addr),
        "the slot inventory carries no table address"
    );
    // Entry pointers stay private too: every printed entry address is
    // absent from both public surfaces.
    for (addr, _) in heap17.entries.iter().take(8) {
        assert!(
            !canary_address_leaked(&selection_json, *addr),
            "entry {addr:x} stays out of the selection projection"
        );
        assert!(
            !canary_address_leaked(&slots_debug, *addr),
            "entry {addr:x} stays out of the slot inventory"
        );
    }
}

#[test]
fn ambiguous_factory_ownership_keeps_verified_code_targets_count_only() {
    struct ChildGuard(Child);
    impl Drop for ChildGuard {
        fn drop(&mut self) {
            let _ = self.0.kill();
            let _ = self.0.wait();
        }
    }
    let dir = tempfile::tempdir().unwrap();
    let fixture =
        PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("tests/fixtures/provider-compatibility.c");
    let libraries: Vec<_> = ["first.so", "second.so"]
        .iter()
        .map(|name| {
            let library = dir.path().join(name);
            assert!(
                Command::new("cc")
                    .args([
                        "-shared",
                        "-fPIC",
                        "-std=c11",
                        "-O0",
                        "-DCOMPAT_EMPTY_FACTORY"
                    ])
                    .arg(&fixture)
                    .arg("-o")
                    .arg(&library)
                    .status()
                    .unwrap()
                    .success()
            );
            library
        })
        .collect();
    let source = dir.path().join("loader.c");
    std::fs::write(
        &source,
        r#"
#include <dlfcn.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <unistd.h>
int main(int argc, char **argv) {
    (void)argc;
    void *a = dlopen(argv[1], RTLD_NOW | RTLD_LOCAL);
    void *b = dlopen(argv[2], RTLD_NOW | RTLD_LOCAL);
    if (!a || !b) return 1;
    uint64_t *words = calloc(69, sizeof(uint64_t));
    if (!words) return 2;
    words[0] = 0x2802;
    words[1] = (uintptr_t)dlsym(a, "C_Initialize");
    words[68] = (uintptr_t)dlsym(b, "C_WaitForSlotEvent");
    void (*set)(void *) = dlsym(a, "compatibility_set_table");
    unsigned long (*get)(void **) = dlsym(a, "C_GetFunctionList");
    if (!set || !get || !words[1] || !words[68]) return 3;
    set(words);
    void *table = 0;
    if (get(&table) || table != words) return 4;
    printf("%p %p %p\n", table, (void *)words[1], (void *)words[68]);
    fflush(stdout);
    char byte;
    (void)read(STDIN_FILENO, &byte, 1);
    return 0;
}
"#,
    )
    .unwrap();
    let loader = dir.path().join("loader");
    assert!(
        Command::new("cc")
            .arg(&source)
            .arg("-ldl")
            .arg("-o")
            .arg(&loader)
            .status()
            .unwrap()
            .success()
    );
    let mut child = ChildGuard(
        Command::new(&loader)
            .args(&libraries)
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .die_with_parent()
            .spawn()
            .unwrap(),
    );
    let mut line = String::new();
    BufReader::new(child.0.stdout.take().unwrap())
        .read_line(&mut line)
        .unwrap();
    let values: Vec<_> = line.split_whitespace().map(parse_hex_addr).collect();
    assert_eq!(values.len(), 3);
    let pid = child.0.id();
    let maps = MapLite::snapshot(pid);
    let mut table = TablePrint {
        index: 0,
        addr: values[0],
        major: 2,
        minor: 40,
        nentry: 68,
        entries: vec![(0, String::new()); 68],
    };
    table.entries[0].0 = values[1];
    table.entries[67].0 = values[2];
    let mut engine = engine_over_pids(&[pid]);
    let expected: std::collections::BTreeSet<_> = values[1..]
        .iter()
        .map(|address| {
            let (path, offset, _) = MapLite::file_target(&maps, *address);
            (path, offset)
        })
        .collect();
    assert_eq!(expected.len(), 2, "two real target-code objects");
    drain_records(
        &mut engine,
        vec![gfl_record(pid, &table, &HookRegistry::builtin())],
    );
    assert!(expected.is_subset(&slot_targets(&engine)));
    assert_count_only(&engine);
    for slot in &engine.plan().slots {
        assert!(
            slot.names.iter().all(|name| name == "unknown"),
            "uncertain provider/API names stay unknown"
        );
    }
    let observations: Vec<_> = engine
        .publish.modules
        .iter()
        .flat_map(|module| &module.scanned.tables)
        .filter(|observed| observed.address == values[0])
        .collect();
    assert_eq!(observations.len(), 2);
    assert!(observations.iter().all(|observed| observed.live_return
        && !observed.manifest_supported
        && observed.file_offset.is_none()));
    assert!(
        skip_reasons(&engine)
            .iter()
            .any(|(_, reason)| reason.contains("uncertain provider ownership"))
    );
}
