
#[test]
fn catalog_reader_keeps_partial_export_tables_useful_but_heuristic() {
    let _guard = serial_guard();
    let dir = tmp("catalog-reader-partial-exports");
    let fixtures = build_fixtures(&dir, false);
    let run = dance(&fixtures, true);
    let b = object_for(run.json.as_ref().unwrap(), &run.pids, "prov.so");
    assert_eq!(
        tables_of(b),
        vec![
            ("2.41".to_owned(), 68, "known_prefix".to_owned(), 0),
            ("2.40".to_owned(), 68, "full".to_owned(), 0),
            ("3.0".to_owned(), 92, "full".to_owned(), 0),
        ]
    );
    assert_eq!(b["observations"][0]["pid"], pid_of(&run.pids, "B"));
    assert_eq!(b["inode"], std::fs::metadata(&fixtures.prov).unwrap().ino());
    assert_eq!(b["identity"]["sha256"], sha256_file(&fixtures.prov));
    assert_eq!(sha256_file(&fixtures.prov), sha256_file(&fixtures.v2));
    assert_ne!(sha256_file(&fixtures.prov), sha256_file(&fixtures.v1));
    assert_eq!(b["admission"]["class"], "heuristic");
    assert_eq!(b["admission"]["scan_only"], true);
    match b["admission"]["state"].as_str() {
        Some("admitted") => assert_eq!(b["admission"]["endpoints"], 92),
        Some("partial") => {
            // A corroborated provider partial may crowd B out even in
            // strict mode; the gap stays named with counts either way.
            assert!(b["admission"]["endpoints"].as_u64().unwrap() > 0);
            let reason = b["admission"]["reason"].as_str().unwrap();
            assert!(
                reason.contains("endpoints attached")
                    && (reason.contains("(provider_prefix)")
                        || reason.contains("(provider_partial)")),
                "B partial must be a named prefix/partial gap with counts: {reason}"
            );
        }
        Some("refused") => {
            assert!(b["admission"]["endpoints"].is_null());
            let reason = b["admission"]["reason"].as_str().unwrap();
            assert!(
                reason.contains("attach slots")
                    || (reason.contains("endpoints attached")
                        && (reason.contains("(provider_prefix)")
                            || reason.contains("(provider_partial)"))),
                "B refusal must be capacity-shaped or a named prefix/partial gap: {reason}"
            );
        }
        state => panic!("unexpected partial-export admission: {state:?}"),
    }
}

#[test]
fn catalog_reader_finds_every_fixture_object() {
    let _guard = serial_guard();
    let dir = tmp("catalog-reader");
    let fixtures = build_fixtures(&dir, true);
    let strict = strict_admission();
    let wide = cfg!(feature = "wide-detailed-2112");

    // ---- JSON dance: the full strict read. ----
    let mut run = dance(&fixtures, true);
    let doc = run.json.as_ref().unwrap();
    assert_eq!(doc["schema"], "p11scope/inspect-system/v1");
    assert_eq!(doc["scope"], "system");
    assert_eq!(doc["admission"]["policy"], "detailed");
    assert_eq!(doc["admission"]["scope"], "shared");
    assert!(
        run.script_stdout_empty,
        "progress must never pollute stdout"
    );
    for phase in ["enumerating", "deep-scanning", "rendering"] {
        assert!(
            run.stderr.contains(phase),
            "stderr must show startup progress ({phase}): {}",
            run.stderr.lines().take(3).collect::<Vec<_>>().join("\n")
        );
    }

    // B: same-path dance, V2 bytes pinned. Three file-backed tables; the
    // 3.0 table's 92 matching standard exports corroborate the object.
    let b = object_for(doc, &run.pids, "prov.so");
    assert_eq!(
        tables_of(b),
        vec![
            ("2.41".to_owned(), 68, "known_prefix".to_owned(), 0),
            ("2.40".to_owned(), 68, "full".to_owned(), 0),
            ("3.0".to_owned(), 92, "full".to_owned(), 0),
        ]
    );
    assert_eq!(b["observations"][0]["pid"], pid_of(&run.pids, "B"));
    assert_eq!(b["inode"], std::fs::metadata(&fixtures.prov).unwrap().ino());
    assert_eq!(b["identity"]["sha256"], sha256_file(&fixtures.prov));
    assert_eq!(sha256_file(&fixtures.prov), sha256_file(&fixtures.v2));
    assert_ne!(sha256_file(&fixtures.prov), sha256_file(&fixtures.v1));
    assert_eq!(b["admission"]["class"], "corroborated");
    // Live competition decides B's fate: admitted whole with room, a
    // named partial gap when crowded, or a capacity-shaped refusal when
    // even tier-0 does not fit. Each state keeps its shape pins.
    match b["admission"]["state"].as_str() {
        Some("admitted") => assert_eq!(b["admission"]["endpoints"], 92),
        Some("partial") => {
            let endpoints = b["admission"]["endpoints"].as_u64().unwrap();
            assert!(endpoints > 0 && endpoints < 92);
            let reason = b["admission"]["reason"].as_str().unwrap();
            assert!(
                reason.contains(&format!("{endpoints} of 92 endpoints attached"))
                    && (reason.contains("(provider_prefix)")
                        || reason.contains("(provider_partial)")),
                "B partial must be a named gap with counts: {reason}"
            );
        }
        Some("refused") => {
            assert!(
                b["admission"]["reason"]
                    .as_str()
                    .unwrap()
                    .contains("attach slots"),
                "B refusal must still be capacity-shaped"
            );
        }
        state => panic!("unexpected B admission: {state:?}"),
    }

    // A: same-path dance, V1 bytes. The kernel marks the replaced
    // mapping deleted: A's running copy is uncounted loss (a skipped
    // gap), never a module and never conflated into B's edge.
    for object in doc["objects"].as_array().unwrap() {
        for observation in object["observations"].as_array().unwrap() {
            assert_ne!(
                observation["pid"],
                pid_of(&run.pids, "A"),
                "the deleted V1 mapping must contribute no observation"
            );
        }
    }
    let a_gap = doc["skipped"]
        .as_array()
        .unwrap()
        .iter()
        .find(|gap| gap["pid"] == pid_of(&run.pids, "A"))
        .expect("A must leave a replaced-file gap");
    assert!(
        a_gap["subject"].as_str().unwrap().contains("(deleted)"),
        "A gap must name the deleted path: {a_gap}"
    );
    assert_eq!(
        a_gap["reason"],
        "replaced on disk while running; not examined, calls not counted"
    );

    // N: eight interface-linked tables (publication evidence), with 544
    // distinct physical endpoints. Default attaches the most important
    // endpoints as a named function-level partial gap (or refuses the
    // whole object when even tier-0 does not fit); strict wide must
    // admit the complete union, never a strongest-table prefix; relaxed
    // wide may instead report a whole capacity refusal.
    let n = object_for(doc, &run.pids, "nss.so");
    let n_tables = tables_of(n);
    assert_eq!(n_tables.len(), 8);
    assert!(
        n_tables.iter().all(|(version, entries, walk, nulls)| {
            version == "2.40" && *entries == 68 && walk == "full" && *nulls == 0
        }),
        "all 8 NSS tables must be full 68-entry 2.40 decodes: {n_tables:?}"
    );
    let n_ifaces = n["observations"][0]["interfaces"].as_array().unwrap();
    assert_eq!(n_ifaces.len(), 8);
    for (index, iface) in n_ifaces.iter().enumerate() {
        assert_eq!(iface["name_class"], "exact_standard");
        assert_eq!(iface["name"], "PKCS 11");
        assert_eq!(iface["flags"], 0);
        assert_eq!(iface["table"], index as u64);
    }
    assert_eq!(n["admission"]["class"], "corroborated");
    validate_whole_admission(
        json_whole_admission(&n["admission"]).unwrap(),
        NSS,
        wide,
        strict,
    )
    .unwrap();

    // C: 65 bare heuristic tables, no triples, 532 distinct endpoints.
    // The 532-target union exceeds the 104-target whole bound, so the
    // layer stays published-only with none of its 65 tables published.
    let c = object_for(doc, &run.pids, "closure.so");
    let c_tables = tables_of(c);
    assert_eq!(c_tables.len(), 65);
    assert!(
        c_tables.iter().all(|(version, entries, walk, nulls)| {
            version == "3.2" && *entries == 104 && walk == "full" && *nulls == 0
        }),
        "all 65 closure tables must be full 104-entry 3.2 decodes"
    );
    assert_eq!(
        c["observations"][0]["interfaces"].as_array().unwrap().len(),
        0
    );
    assert_eq!(c["admission"]["class"], "closure_array");
    validate_closure_admission(
        json_whole_admission(&c["admission"]).unwrap(),
        CLOSURE,
        wide,
        strict,
    )
    .unwrap();

    // M: admitted multi-table shape. Four file-backed templates; any
    // interface triple here is spurious data, never standard linkage.
    let m = object_for(doc, &run.pids, "mw.so");
    assert_eq!(
        tables_of(m),
        vec![("3.2".to_owned(), 104, "full".to_owned(), 0); 4]
    );
    for iface in m["observations"][0]["interfaces"].as_array().unwrap() {
        assert_eq!(
            iface["name_class"], "other",
            "MW triples are spurious, never standard: {iface}"
        );
    }
    assert_eq!(m["admission"]["class"], "heuristic");
    // Live competition decides MW's fate: a corroborated provider
    // partial may crowd it out entirely. Each state keeps its shape.
    match m["admission"]["state"].as_str() {
        Some("admitted") => assert_eq!(m["admission"]["endpoints"], 27),
        Some("partial") => {
            let endpoints = m["admission"]["endpoints"].as_u64().unwrap();
            assert!(endpoints > 0 && endpoints < 27);
            let reason = m["admission"]["reason"].as_str().unwrap();
            assert!(
                reason.contains(&format!("{endpoints} of 27 endpoints attached"))
                    && (reason.contains("(provider_prefix)")
                        || reason.contains("(provider_partial)")),
                "MW partial must be a named gap with counts: {reason}"
            );
        }
        Some("refused") => {
            assert!(
                m["admission"]["reason"]
                    .as_str()
                    .unwrap()
                    .contains("attach slots"),
                "MW refusal must still be capacity-shaped"
            );
        }
        state => panic!("unexpected MW admission: {state:?}"),
    }

    // T: mapped but never called. Zero tables, verified-absence note.
    let t = object_for(doc, &run.pids, "tless.so");
    assert_eq!(t["observations"][0]["tables"].as_array().unwrap().len(), 0);
    assert_eq!(t["admission"]["state"], "admitted");
    assert_eq!(t["admission"]["class"], "heuristic");
    let t_note = doc["notes"]
        .as_array()
        .unwrap()
        .iter()
        .find(|note| note["pid"] == pid_of(&run.pids, "T"))
        .expect("T must leave a no-table note");
    assert!(
        t_note["reason"]
            .as_str()
            .unwrap()
            .contains("no function table"),
        "T note must explain the absence: {t_note}"
    );

    // H1/H2: one hardlinked file under two paths. One object, two
    // observations, an alias relationship — never two objects.
    let h1_path = fixtures.h1.to_str().unwrap().to_owned();
    let h2_path = fixtures.h2.to_str().unwrap().to_owned();
    let h = object_for(doc, &run.pids, "h1.so");
    assert_eq!(object_for(doc, &run.pids, "h2.so"), h);
    let h_observations = h["observations"].as_array().unwrap();
    assert_eq!(h_observations.len(), 2);
    let mut h_paths: Vec<&str> = h_observations
        .iter()
        .map(|ob| ob["path"].as_str().unwrap())
        .collect();
    h_paths.sort_unstable();
    assert_eq!(h_paths, vec![h1_path.as_str(), h2_path.as_str()]);
    assert_eq!(h["observations"][0]["tables"].as_array().unwrap().len(), 0);
    assert_eq!(h["inode"], std::fs::metadata(&fixtures.h1).unwrap().ino());
    assert_eq!(
        std::fs::metadata(&fixtures.h1).unwrap().ino(),
        std::fs::metadata(&fixtures.h2).unwrap().ino()
    );
    let h_index = doc["objects"]
        .as_array()
        .unwrap()
        .iter()
        .position(|o| *o == *h)
        .unwrap() as u64;
    let alias = doc["relationships"]
        .as_array()
        .unwrap()
        .iter()
        .find(|rel| rel["kind"] == "alias" && rel["object"] == h_index)
        .expect("the hardlink pair must publish an alias relationship");
    let mut alias_paths: Vec<&str> = alias["paths"]
        .as_array()
        .unwrap()
        .iter()
        .map(|p| p.as_str().unwrap())
        .collect();
    alias_paths.sort_unstable();
    assert_eq!(alias_paths, h_paths);

    // Processes: all eight fixtures attributed, all scanned (children of
    // the observer are always memory-readable).
    for name in ["A", "B", "T", "M", "N", "C", "H1", "H2"] {
        let process = doc["processes"]
            .as_array()
            .unwrap()
            .iter()
            .find(|p| p["pid"] == pid_of(&run.pids, name))
            .unwrap_or_else(|| panic!("fixture {name} must be attributed"));
        assert_eq!(process["status"], "scanned", "fixture {name} must scan");
    }

    // Catalog/admission separation: every admission is scan-only, every
    // object carries a state and a class, default refusals are counted.
    assert_eq!(doc["admission"]["scan_only"], true);
    assert!(
        doc["admission"]["note"]
            .as_str()
            .unwrap()
            .contains("manifest"),
        "scan-only note must disclaim the manifest"
    );
    // The summary totals count every catalog object, ambient ones
    // included, so they are pinned to the per-object records rather than
    // to a machine-dependent number.
    let objects = doc["objects"].as_array().unwrap();
    let in_state = |state: &str| {
        objects
            .iter()
            .filter(|object| object["admission"]["state"] == state)
            .count() as u64
    };
    assert_eq!(doc["admission"]["admitted"], in_state("admitted"));
    assert_eq!(doc["admission"]["partial"], in_state("partial"));
    assert_eq!(doc["admission"]["refused"], in_state("refused"));
    if !wide {
        assert!(doc["admission"]["refused"].as_u64().unwrap() >= 2);
    }
    // Fixture-owned admissions only: an ambient same-uid process keeps its
    // maps readable under ptrace_scope=1, so a desktop's libp11-kit is
    // cataloged and admitted at 0 endpoints, while a hosted runner maps
    // none. N is a default partial-or-refusal and a strict wide
    // whole-admission; C is refused; T/H have zero endpoints and always
    // fit. B/M/N/C, like wide N/C, may lose room to live competition or
    // to an earlier corroborated partial, so only T/H are counted here —
    // every other fixture keeps its per-object shape pins above.
    assert_eq!(h["admission"]["state"], "admitted");
    assert_eq!(t["admission"]["state"], "admitted");
    let fixture_admitted = [b, m, t, h, n, c]
        .iter()
        .filter(|object| object["admission"]["state"] == "admitted")
        .count();
    let fixture_covered = [b, m, t, h, n, c]
        .iter()
        .filter(|object| {
            object["admission"]["state"] == "admitted" || object["admission"]["state"] == "partial"
        })
        .count();
    // T/H (zero endpoints) always admitted; B/M/N each admitted, partial,
    // or capacity-shaped refused (pinned per object above) depending on
    // live competition and earlier corroborated partials; C refused. The
    // strict-wide whole-admission pin is unchanged: partial never fires
    // when everything fits.
    if strict && wide {
        assert_eq!(
            fixture_admitted, 5,
            "B, M, T, H and N must be admitted in the wide profile; C stays refused (awaiting publication)"
        );
    } else {
        assert!(fixture_covered >= 2, "at least T/H must be admitted");
    }
    for object in objects {
        assert_eq!(object["admission"]["scan_only"], true);
        assert!(object["admission"]["state"].is_string());
        assert!(object["admission"]["class"].is_string());
    }

    // E3: exactly the three constructor-bearing fixtures ran provider
    // code (at dlopen, in their own processes); the observer never did.
    let mut expected_marker = BTreeSet::new();
    for name in ["M", "N", "C"] {
        expected_marker.insert(*run.pids.get(name).unwrap());
    }
    assert_eq!(run.marker, expected_marker);
    assert!(
        !run.marker.contains(&run.observer),
        "the observer must never execute provider code"
    );

    // Mappings are never reported as observed calls.
    assert_no_call_fields(doc);

    // ---- Text dance: same facts, human-readable. ----
    run.retire();
    let text_run = dance(&fixtures, false);
    let text = text_run.text.as_ref().unwrap();
    for fragment in [
        "closure.so",
        "nss.so",
        "prov.so",
        "mw.so",
        "tless.so",
        "h1.so",
        "h2.so",
        "  admission  ",
        "alias object",
        "(deleted)",
        "names below come from the files themselves",
    ] {
        assert!(
            text.contains(fragment),
            "text rendering must carry {fragment:?}"
        );
    }
    // Read each fixture's own object block: ambient objects must never
    // satisfy the NSS/closure text admission checks.
    for (name, fixture) in [("nss.so", NSS), ("closure.so", CLOSURE)] {
        let path = fixtures.dir.join(name);
        let block = text
            .split("object[")
            .find(|block| {
                block
                    .lines()
                    .next()
                    .is_some_and(|header| header.ends_with(path.to_str().unwrap()))
            })
            .unwrap_or_else(|| panic!("text must contain the {name} object block: {text}"));
        let admission = text_whole_admission(block).unwrap();
        if name == "closure.so" {
            validate_closure_admission(admission, fixture, wide, strict)
                .unwrap_or_else(|error| panic!("{name} text admission: {error}: {block}"));
        } else {
            validate_whole_admission(admission, fixture, wide, strict)
                .unwrap_or_else(|error| panic!("{name} text admission: {error}: {block}"));
        }
    }
    for phase in ["enumerating", "deep-scanning", "rendering"] {
        assert!(
            text_run.stderr.contains(phase),
            "text stderr must show startup progress ({phase})"
        );
    }
}
