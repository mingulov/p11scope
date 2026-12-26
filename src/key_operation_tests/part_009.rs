
/// The test consumer: replays `object_observed` /
/// `key_operations_observed` lines into row maps by (bucket, row
/// key), replacing by revision. Same-revision repeats must be
/// identical (rotation re-emission); older revisions never replace.
fn reconstruct(lines: &[serde_json::Value]) -> Reconstructed {
    use crate::key_operation_projection::contract::{
        CREATION_LABELS, CREATION_LABELS_V2, ROLE_LABELS, ROLE_LABELS_V2,
    };
    let mut objects = BTreeMap::new();
    let mut known = BTreeMap::new();
    let mut unknown = BTreeMap::new();
    for line in lines {
        let kind = line["kind"].as_str().unwrap_or("");
        let event = &line["event"];
        let revision = event["revision"].as_u64().unwrap_or(u64::MAX);
        // Per-event H9 version authority: absent means v1 (pre-6.07c
        // producers emit v1 rows only); unknown versions refuse,
        // never guessed from labels or the final section. v5-v7/v9
        // add no roles or creations, so the v2 tables still
        // validate. (Version 8 is the separate Task 7 provider
        // section, never a row version here.)
        let version = event
            .get("version")
            .map_or(1, |v| v.as_u64().unwrap_or(u64::MAX));
        assert!(
            (1..=7).contains(&version) || version == 9,
            "H9 row version {version} refused"
        );
        let (roles, creations): (&[&str], &[&str]) = if version >= 2 {
            (&ROLE_LABELS_V2[..], &CREATION_LABELS_V2[..])
        } else {
            (&ROLE_LABELS[..], &CREATION_LABELS[..])
        };
        let (map, key) = match kind {
            "object_observed" => {
                if let Some(creation) = event["row"]["creation"].as_str() {
                    assert!(
                        creations.contains(&creation),
                        "object creation {creation} invalid for H9 v{version}"
                    );
                }
                (&mut objects, format!("o:{}", event["row"]["object"]))
            }
            "key_operations_observed" if event["bucket"] == "known" => {
                let row = &event["row"];
                let role = row["role"].as_str().unwrap_or("?");
                assert!(
                    roles.contains(&role),
                    "key role {role} invalid for H9 v{version}"
                );
                (
                    &mut known,
                    format!(
                        "k:{}:{}:{}:{}:{}",
                        row["instance"].as_str().unwrap_or("?"),
                        row["object"],
                        row["category"].as_str().unwrap_or("?"),
                        row["role"].as_str().unwrap_or("?"),
                        row["metadata_at_use"].as_str().unwrap_or("?"),
                    ),
                )
            }
            "key_operations_observed" => {
                let row = &event["row"];
                (
                    &mut unknown,
                    format!(
                        "u:{}:{}",
                        row["category"].as_str().unwrap_or("?"),
                        row["reason"].as_str().unwrap_or("?"),
                    ),
                )
            }
            _ => continue,
        };
        match map.get(&key) {
            Some((stored_revision, stored_row)) => {
                assert!(
                    revision >= *stored_revision,
                    "revisions never move backwards for {key}"
                );
                if revision == *stored_revision {
                    assert_eq!(
                        &event["row"], stored_row,
                        "same-revision repeats are identical for {key}"
                    );
                } else {
                    map.insert(key, (revision, event["row"].clone()));
                }
            }
            None => {
                map.insert(key, (revision, event["row"].clone()));
            }
        }
    }
    Reconstructed {
        objects,
        known,
        unknown,
    }
}

#[derive(Debug, Default)]
struct Reconstructed {
    objects: BTreeMap<String, (u64, serde_json::Value)>,
    known: BTreeMap<String, (u64, serde_json::Value)>,
    unknown: BTreeMap<String, (u64, serde_json::Value)>,
}

/// The same rows keyed the same way, from the JSON section.
fn section_rows(section: &serde_json::Value) -> Reconstructed {
    let revision = section["revision"].as_u64().unwrap();
    let mut out = Reconstructed::default();
    for row in section["objects"].as_array().unwrap() {
        out.objects
            .insert(format!("o:{}", row["object"]), (revision, row.clone()));
    }
    for row in section["key_operations"].as_array().unwrap() {
        out.known.insert(
            format!(
                "k:{}:{}:{}:{}:{}",
                row["instance"].as_str().unwrap(),
                row["object"],
                row["category"].as_str().unwrap(),
                row["role"].as_str().unwrap(),
                row["metadata_at_use"].as_str().unwrap(),
            ),
            (revision, row.clone()),
        );
    }
    for row in section["unknown_key_operations"].as_array().unwrap() {
        out.unknown.insert(
            format!(
                "u:{}:{}",
                row["category"].as_str().unwrap(),
                row["reason"].as_str().unwrap(),
            ),
            (revision, row.clone()),
        );
    }
    out
}

/// Rows agree exactly; revisions agree exactly on fresh emission,
/// or persist below the section revision after delta emission (a
/// row event's revision is its last change).
fn assert_reconstructed_eq_json(
    reconstructed: &Reconstructed,
    section: &serde_json::Value,
    exact_revision: bool,
) {
    let expected = section_rows(section);
    let section_revision = section["revision"].as_u64().unwrap();
    for (name, got, want) in [
        ("object", &reconstructed.objects, &expected.objects),
        ("key", &reconstructed.known, &expected.known),
        ("unknown", &reconstructed.unknown, &expected.unknown),
    ] {
        assert_eq!(got.len(), want.len(), "{name} row count agrees");
        for (key, (want_revision, want_row)) in want {
            let (got_revision, got_row) = got
                .get(key)
                .unwrap_or_else(|| panic!("{name} row {key} reconstructed"));
            assert_eq!(got_row, want_row, "{name} row {key} agrees");
            if exact_revision {
                assert_eq!(
                    got_revision, want_revision,
                    "{name} row {key} revision agrees"
                );
            } else {
                assert!(
                    *got_revision <= section_revision,
                    "{name} row {key} persists below the section revision"
                );
            }
        }
    }
}

/// A captured harness presentation to embed committed projections
/// into (the future live loop publishes atomically; tests embed the
/// committed revision the same way).
fn harness_presentation() -> Presentation {
    let mut harness = Harness::new(RegistryLimits::default_limits()).unwrap();
    harness.stage_scale(&ScaleSpec {
        name: "projection-consumers",
        callers: 1,
        modules: 1,
        edges_per_caller: 1,
        endpoints_per_module: 4,
        first_pid: 91_000,
    });
    harness.commit();
    Presentation::capture(harness.coordinator(), "workload", 1, 2, 1)
}

fn dashboard_text(presentation: &Presentation, width: usize, height: usize) -> Vec<String> {
    let mut tail = LogTail::bounded();
    tail.push("p11scope: pass 1: projection consumers");
    let frame = DisplayFrame {
        presentation: std::sync::Arc::new(presentation.clone()),
        log: tail.snapshot(),
    };
    let bytes = render_frame(&frame, Viewport { width, height }, &DashboardState::new());
    let text = String::from_utf8(bytes).expect("frames are valid UTF-8");
    assert!(text.starts_with("\x1b[H"), "frames home first");
    text.replace("\x1b[H", "")
        .replace("\x1b[K", "")
        .split('\n')
        .map(str::to_string)
        .collect()
}

/// H9-§3: one immutable projection, three consumers. A populated
/// Joint scene (RSA-2048 label established before use, sign, verify,
/// failed verify, two-role wrap, an open proved association and an
/// open unbound S1Only association, KEM and generation activity)
/// commits revision 1; JSON, JSONL reconstruction and the dashboard
/// agree on revision, status, IDs, units and counters. Revision 2
/// retires the key (destroy before the open sign's terminal):
/// changed rows re-emit, unchanged rows persist client-side, and
/// reconstruction still equals JSON with no double counting.
/// Rotation preserves the same final facts across files.
#[test]
fn key_operation_one_projection_three_consumers() {
    let mut assoc_ledger = StagingLedger::new();
    const WRAP_KEY: u64 = 0xA1A1_A1A1_A1A1_A1A1;
    const DATA_KEY: u64 = 0xA2A2_A2A2_A2A2_A2A2;
    let s1_instance =
        crate::discovery::caller_registry::instance_input::RegistryInstanceId::from_raw(4);

    let mut scene = JointScene::new();
    let bootstrap = scene.bootstrap();
    let mut staging = JointStaging::select_joint(Some(&bootstrap));
    let s1_marker = JointStaging::select_s1_only();
    let mut joint = EdgeSemantics::default();
    let mut s1_edge = EdgeSemantics::default();
    let mut keyuse = KeyUseReducer::new();
    let mut sink = Vec::new();

    // The sign key exists, then its RSA-2048 label is established
    // before use.
    drive_quantum(
        &mut scene,
        &mut staging,
        &mut joint,
        &mut keyuse,
        &mut sink,
        &ShapedS1::shaped("C_CreateObject", CkRv::OK.0, 0, 0),
    );
    let get = ShapedS1 {
        getattr_cells: vec![(1u8, 1u8, 3u16), (2u8, 1u8, 0u16), (5u8, 1u8, 2048u16)],
        ..ShapedS1::shaped("C_GetAttributeValue", CkRv::OK.0, 0, 0)
    };
    drive_quantum(
        &mut scene,
        &mut staging,
        &mut joint,
        &mut keyuse,
        &mut sink,
        &get,
    );
    // Sign, verify, one failed verify.
    for call in [
        ShapedS1::shaped("C_SignInit", CkRv::OK.0, RSA_PKCS, init_capture()),
        ShapedS1::shaped("C_Sign", CkRv::OK.0, 0, op_capture()),
        ShapedS1::shaped("C_VerifyInit", CkRv::OK.0, RSA_PKCS, init_capture()),
        ShapedS1::shaped("C_Verify", CkRv::OK.0, 0, op_capture()),
        ShapedS1::shaped("C_VerifyInit", CkRv::OK.0, RSA_PKCS, init_capture()),
        ShapedS1::shaped("C_Verify", CkRv::SIGNATURE_INVALID.0, 0, op_capture()),
    ] {
        drive_quantum(
            &mut scene,
            &mut staging,
            &mut joint,
            &mut keyuse,
            &mut sink,
            &call,
        );
    }
    // Two-role wrap over two created keys, both RSA-labeled like
    // the sign key (the GET queries its input0 override).
    for result in [WRAP_KEY, DATA_KEY] {
        let create = ShapedS1 {
            result: Some(result),
            ..ShapedS1::shaped("C_CreateObject", CkRv::OK.0, 0, 0)
        };
        drive_quantum(
            &mut scene,
            &mut staging,
            &mut joint,
            &mut keyuse,
            &mut sink,
            &create,
        );
        let label = ShapedS1 {
            input0: Some((result, 1)),
            getattr_cells: vec![(1u8, 1u8, 3u16), (2u8, 1u8, 0u16), (5u8, 1u8, 2048u16)],
            ..ShapedS1::shaped("C_GetAttributeValue", CkRv::OK.0, 0, 0)
        };
        drive_quantum(
            &mut scene,
            &mut staging,
            &mut joint,
            &mut keyuse,
            &mut sink,
            &label,
        );
    }
    let wrap = ShapedS1 {
        input0: Some((WRAP_KEY, 1)),
        input1: Some((DATA_KEY, 1)),
        ..ShapedS1::shaped("C_WrapKey", CkRv::OK.0, RSA_PKCS, init_capture())
    };
    drive_quantum(
        &mut scene,
        &mut staging,
        &mut joint,
        &mut keyuse,
        &mut sink,
        &wrap,
    );
    // One proved association stays open at revision 1.
    let open_sign = ShapedS1::shaped("C_SignInit", CkRv::OK.0, RSA_PKCS, init_capture());
    drive_quantum(
        &mut scene,
        &mut staging,
        &mut joint,
        &mut keyuse,
        &mut sink,
        &open_sign,
    );
    assert_eq!(keyuse.open().len(), 1);

    // The S1Only sibling instance (separate reducer, shared
    // capture-wide key-use): KEM + generation activity plus one open
    // unbound association. No staging: S1Only reduces directly.
    for (name, ts) in [("C_EncapsulateKey", 900_000u64), ("C_GenerateKey", 900_001)] {
        let mut direct_sink = Vec::new();
        let c = op(name, 9, ts);
        let origin = EffectOrigin::from(&c);
        s1_edge.observe_with_effects(&c, &origin, &mut direct_sink);
        assert!(!direct_sink.is_empty(), "{name} emits its S1 effect");
        for effect in &direct_sink {
            keyuse.observe_effect_from_stage(s1_instance, effect, Some(&mut assoc_ledger), None, None);
        }
    }
    let mut direct_sink = Vec::new();
    let c = init("C_SignInit", 9, RSA_PKCS, 900_002);
    let origin = EffectOrigin::from(&c);
    s1_edge.observe_with_effects(&c, &origin, &mut direct_sink);
    assert!(!direct_sink.is_empty(), "the unbound start emits");
    for effect in &direct_sink {
        keyuse.observe_effect_from_stage(s1_instance, effect, Some(&mut assoc_ledger), None, None);
    }
    assert_eq!(keyuse.open().len(), 2);

    // Revision 1 commits populated: the Joint feed carries object
    // authority; the S1Only sibling contributes unknown-key S1 facts.
    let r1 = commit(1, &[&staging, &s1_marker], &scene.model.project(), &keyuse);
    assert_eq!(r1.status, ObsStatus::Populated);
    assert_eq!(r1.reason, "none");
    assert_eq!(r1.sessions.len(), 1);
    assert_eq!(r1.objects.len(), 3, "sign key + wrap key + data key");
    assert!(
        r1.key_operations
            .iter()
            .all(|row| row.metadata_at_use == "rsa_2048"),
        "established labels bind at use"
    );
    assert!(
        r1.key_operations.iter().all(|row| row.instance == "i3"),
        "proved rows carry the Joint instance; the S1Only sibling stays unknown-key"
    );
    let sign_rows: Vec<_> = r1
        .key_operations
        .iter()
        .filter(|row| row.category == "sign")
        .collect();
    assert_eq!(sign_rows.len(), 1);
    assert_eq!((sign_rows[0].completed, sign_rows[0].active), (1, 1));
    let verify_row = r1
        .key_operations
        .iter()
        .find(|row| row.category == "verify")
        .expect("proved verify row");
    assert_eq!((verify_row.completed, verify_row.failed), (1, 1));
    let mut wrap_roles: Vec<_> = r1
        .key_operations
        .iter()
        .filter(|row| row.category == "wrap")
        .map(|row| row.role)
        .collect();
    wrap_roles.sort_unstable();
    assert_eq!(
        wrap_roles,
        vec!["wrapped_object", "wrapping_key"],
        "both wrap roles"
    );
    let wrap_keys: Vec<_> = r1
        .key_operations
        .iter()
        .filter(|row| row.category == "wrap")
        .map(|row| (row.instance.clone(), row.object, row.role))
        .collect();
    assert_eq!(wrap_keys.len(), 2);
    assert!(wrap_keys[0] < wrap_keys[1], "rows sort by full key tuple");
    let unknown_sign = r1
        .unknown_key_operations
        .iter()
        .find(|row| row.category == "sign" && row.reason == "unbound")
        .expect("open unbound sign");
    assert_eq!(unknown_sign.active, 1);
    assert!(
        r1.unknown_key_operations
            .iter()
            .any(|row| row.category == "encapsulate" && row.reason == "role_unavailable"),
        "KEM reports role unavailable, S1 intact"
    );
    assert!(
        r1.unknown_key_operations
            .iter()
            .any(|row| row.category == "generate_key" && row.reason == "not_applicable"),
        "generation stays not-applicable"
    );
    assert_eq!(s1_edge.completed(), 2, "KEM + generation S1 totals");

    // Consumer 1 (JSON) and consumer 3 (dashboard) read the shared
    // presentation; consumer 2 (JSONL) reconstructs from the stream.
    let mut presentation = harness_presentation();
    presentation.object_observations = r1.clone();
    let document = render_json_from_presentation(&presentation);
    let section = &document["object_observations"];
    assert_eq!(section["version"], 7);
    assert_eq!(section["revision"], 1);
    assert_eq!(section["status"], "populated");

    let dir = private_tempdir();
    let path = dir.path().join("events.jsonl");
    let mut writer = EventWriter::create(&path, 1 << 20, 5).unwrap();
    let mut emitter = KeyOperationEmitter::new();
    let first = emitter.emit(&mut writer, &r1, 1_000).unwrap();
    assert_eq!(first.deferred, 0);
    assert_eq!(
        first.emitted,
        r1.objects.len() + r1.key_operations.len() + r1.unknown_key_operations.len(),
        "first emission carries every row"
    );
    drop(writer);
    let lines = read_stream(dir.path(), "events.jsonl");
    assert_reconstructed_eq_json(&reconstruct(&lines), section, true);

    let wide = dashboard_text(&presentation, 300, 24);
    assert_eq!(wide.len(), 24, "frames fill the viewport");
    let line = wide
        .iter()
        .find(|line| line.starts_with("keys revision"))
        .expect("projection line");
    assert_eq!(
        line,
        &format!(
            "keys revision 1 populated | 1 sessions 3 keys {} per-key rows {} unattributed rows 0 refused | {}",
            r1.key_operations.len(),
            r1.unknown_key_operations.len(),
            "encapsulate 1/0/0 operations, generate_key 1/0/0 operations, sign 1/0/2 operations, verify 1/1/0 operations, wrap 1/0/0 operations",
        ),
        "dashboard agrees on revision, status, counts, units and tallies"
    );
    assert!(
        wide.last().unwrap().contains("scroll 0/"),
        "footer pinned: {}",
        wide.last().unwrap()
    );
    let narrow = dashboard_text(&presentation, 80, 24);
    let short = narrow
        .iter()
        .find(|line| line.starts_with("keys revision"))
        .expect("narrow line");
    assert!(
        short.starts_with("keys revision 1 populated | 1 sessions 3 keys "),
        "{short}"
    );

    // Revision 2: destroy retires the open sign association before
    // its terminal; the terminal closes key_join_lost and lands
    // unknown-key, with no second start anywhere.
    let destroy = ShapedS1::shaped("C_DestroyObject", CkRv::OK.0, 0, 0);
    drive_quantum(
        &mut scene,
        &mut staging,
        &mut joint,
        &mut keyuse,
        &mut sink,
        &destroy,
    );
    assert_eq!(
        keyuse.evidence().join_lost,
        1,
        "the open sign lost its join"
    );
    let close = ShapedS1::shaped("C_Sign", CkRv::OK.0, 0, op_capture());
    drive_quantum(
        &mut scene,
        &mut staging,
        &mut joint,
        &mut keyuse,
        &mut sink,
        &close,
    );
    let r2 = commit(2, &[&staging, &s1_marker], &scene.model.project(), &keyuse);
    assert_eq!(r2.status, ObsStatus::Populated);
    let sign_row = r2
        .key_operations
        .iter()
        .find(|row| row.category == "sign")
        .expect("proved sign row");
    assert_eq!(
        (
            sign_row.started,
            sign_row.completed,
            sign_row.active,
            sign_row.key_join_lost
        ),
        (2, 1, 0, 1),
        "started = completed + key_join_lost across the retirement"
    );
    let lost_terminal = r2
        .unknown_key_operations
        .iter()
        .find(|row| row.category == "sign" && row.reason == "key_join_lost")
        .expect("retired terminal lands unknown-key");
    assert_eq!(lost_terminal.completed, 1);
    assert!(
        !r2.unknown_key_operations
            .iter()
            .any(|row| row.category == "sign" && row.reason == "key_join_lost" && row.active > 0),
        "no fabricated unknown starts"
    );
    presentation.object_observations = r2.clone();
    let document = render_json_from_presentation(&presentation);
    let section = &document["object_observations"];

    // Changed rows re-emit; unchanged rows persist client-side.
    let path = dir.path().join("events.jsonl");
    let mut writer = EventWriter::create(&path, 1 << 20, 5).unwrap();
    let mut emitter = KeyOperationEmitter::new();
    emitter.emit(&mut writer, &r1, 1_000).unwrap();
    let before = emitter.tracked();
    let delta = emitter.emit(&mut writer, &r2, 2_000).unwrap();
    assert_eq!(delta.deferred, 0);
    assert_eq!(
        delta.emitted, 6,
        "the sign row, the new lost summary and the destroyed object row re-emit, \
         plus the three r1 unknown summaries re-rendered with the v9 key \
         (their terminals carry no mechanism, so the breakdowns are empty)"
    );
    assert_eq!(
        emitter.tracked(),
        before + 1,
        "one row is new, two changed in place"
    );
    drop(writer);
    let lines = read_stream(dir.path(), "events.jsonl");
    assert_reconstructed_eq_json(&reconstruct(&lines), section, false);

    // Rotation preserves the same final facts across files.
    let spin = dir.path().join("spin.jsonl");
    let mut writer = EventWriter::create(&spin, 1024, 16).unwrap();
    let mut emitter = KeyOperationEmitter::new();
    emitter.emit(&mut writer, &r1, 1_000).unwrap();
    emitter.emit(&mut writer, &r2, 2_000).unwrap();
    assert!(writer.rotations() > 0, "rotation exercised");
    drop(writer);
    let lines = read_stream(dir.path(), "spin.jsonl");
    assert!(
        lines.iter().any(|line| line["kind"] == "rotated"),
        "rotation marker present"
    );
    assert_reconstructed_eq_json(&reconstruct(&lines), section, false);
}

/// N9: key-row terminals replace, never silently drop: a refused
/// active unknown row's terminal re-emits under the same row key
/// (the digest changes), so JSONL reconstruction matches the JSON
/// section — no stale active row, no silent vanishing.
#[test]
fn key_operation_refused_row_terminal_replaces_in_stream() {
    let mut assoc_ledger = StagingLedger::new();
    use crate::discovery::caller_registry::instance_input::RegistryInstanceId;

    let mut scene = JointScene::new();
    let bootstrap = scene.bootstrap();
    let mut staging = JointStaging::select_joint(Some(&bootstrap));
    let mut joint = EdgeSemantics::default();
    let mut probe = KeyUseReducer::new();
    let mut sink = Vec::new();
    drive_quantum(
        &mut scene,
        &mut staging,
        &mut joint,
        &mut probe,
        &mut sink,
        &ShapedS1::shaped("C_CreateObject", CkRv::OK.0, 0, 0),
    );
    let get = ShapedS1 {
        getattr_cells: vec![(1u8, 1u8, 3u16), (2u8, 1u8, 0u16), (5u8, 1u8, 2048u16)],
        ..ShapedS1::shaped("C_GetAttributeValue", CkRv::OK.0, 0, 0)
    };
    drive_quantum(
        &mut scene,
        &mut staging,
        &mut joint,
        &mut probe,
        &mut sink,
        &get,
    );
    drive_quantum(
        &mut scene,
        &mut staging,
        &mut joint,
        &mut probe,
        &mut sink,
        &ShapedS1::shaped("C_SignInit", CkRv::OK.0, RSA_PKCS, init_capture()),
    );
    let start = sink
        .iter()
        .find(|effect| matches!(effect, OperationEffect::Started { .. }))
        .cloned()
        .expect("proved start");
    let mut end_sink = Vec::new();
    drive_quantum(
        &mut scene,
        &mut staging,
        &mut joint,
        &mut KeyUseReducer::new(),
        &mut end_sink,
        &ShapedS1::shaped("C_Sign", CkRv::OK.0, 0, op_capture()),
    );
    let end = end_sink
        .iter()
        .find(|effect| matches!(effect, OperationEffect::Ended { .. }))
        .cloned()
        .expect("sign terminal");
    // One bucket: instance 0 admits, instance 1 refuses (active).
    let mut keyuse = KeyUseReducer::with_capacity(1);
    keyuse.observe_effect_from_stage(
        RegistryInstanceId::from_raw(0),
        &start,
        Some(&mut assoc_ledger),
        None,
        None,
    );
    keyuse.observe_effect_from_stage(
        RegistryInstanceId::from_raw(1),
        &start,
        Some(&mut assoc_ledger),
        None,
        None,
    );
    let dir = private_tempdir();
    let path = dir.path().join("events.jsonl");
    let mut writer = EventWriter::create(&path, 1 << 20, 5).unwrap();
    let mut emitter = KeyOperationEmitter::new();
    let r1 = commit(1, &[&staging], &scene.model.project(), &keyuse);
    emitter.emit(&mut writer, &r1, 1_000).unwrap();
    // The refused terminal lands under the same row key: the
    // zero-active terminal row replaces the active row.
    keyuse.observe_effect_from_stage(
        RegistryInstanceId::from_raw(1),
        &end,
        Some(&mut assoc_ledger),
        None,
        None,
    );
    let r2 = commit(2, &[&staging], &scene.model.project(), &keyuse);
    emitter.emit(&mut writer, &r2, 2_000).unwrap();
    drop(writer);
    let lines = read_stream(dir.path(), "events.jsonl");
    let rebuilt = reconstruct(&lines);
    let row = rebuilt
        .unknown
        .get("u:sign:unbound")
        .expect("the refused row reaches the stream");
    assert_eq!(row.0, 2, "the terminal replacement carries revision 2");
    assert_eq!(row.1["completed"], 1);
    assert_eq!(row.1["active"], 0, "never the stale active row");
    let live = r2
        .unknown_key_operations
        .iter()
        .find(|row| row.category == "sign" && row.reason == "unbound")
        .expect("live section row");
    assert_eq!(row.1["completed"], live.completed);
    assert_eq!(row.1["active"], live.active, "JSONL matches JSON");
}

/// N9 remainder (fix round 2): a lost join before the terminal keeps
/// the old unknown row's zero-active replacement. The
/// metadata_conflicting summary drains to all zeros (its outcome routes
/// to key_join_lost) but must still emit — else the cumulative
/// consumer keeps stale activity the JSON section no longer shows.
#[test]
fn key_operation_n9_lost_unknown_metadata_keeps_zero_replacement() {
    let mut scene = JointScene::new();
    let bootstrap = scene.bootstrap();
    let mut staging = JointStaging::select_joint(Some(&bootstrap));
    let mut joint = EdgeSemantics::default();
    let mut keyuse = KeyUseReducer::new();
    let mut sink = Vec::new();
    // Known object with conflicting metadata (two GETs disagree on
    // Class): the use has no row and aggregates metadata_conflicting.
    // (A valid unconflicted label-less key rows under `unknown`.)
    drive_quantum(
        &mut scene,
        &mut staging,
        &mut joint,
        &mut keyuse,
        &mut sink,
        &ShapedS1::shaped("C_CreateObject", CkRv::OK.0, 0, 0),
    );
    for value in [3u16, 4u16] {
        let get = ShapedS1 {
            getattr_cells: vec![(1u8, 1u8, value)],
            ..ShapedS1::shaped("C_GetAttributeValue", CkRv::OK.0, 0, 0)
        };
        drive_quantum(
            &mut scene,
            &mut staging,
            &mut joint,
            &mut keyuse,
            &mut sink,
            &get,
        );
    }
    drive_quantum(
        &mut scene,
        &mut staging,
        &mut joint,
        &mut keyuse,
        &mut sink,
        &ShapedS1::shaped("C_SignInit", CkRv::OK.0, RSA_PKCS, init_capture()),
    );
    let key = sink
        .iter()
        .find_map(|effect| match effect {
            OperationEffect::Started { key_receipt, .. } => *key_receipt,
            _ => None,
        })
        .expect("init start carries its receipt")
        .key;
    let before = commit(1, &[&staging], &scene.model.project(), &keyuse);
    let live = before
        .unknown_key_operations
        .iter()
        .find(|row| row.category == "sign" && row.reason == "metadata_conflicting")
        .expect("live unknown row");
    assert_eq!(live.active, 1, "precondition: the use is live");
    // Lost join before the terminal, then the S1 terminal routes to
    // key_join_lost while the old summary drains to zeros.
    keyuse.retire_object(key);
    drive_quantum(
        &mut scene,
        &mut staging,
        &mut joint,
        &mut keyuse,
        &mut sink,
        &ShapedS1::shaped("C_Sign", CkRv::OK.0, 0, op_capture()),
    );
    let after = commit(2, &[&staging], &scene.model.project(), &keyuse);
    let zero = after
        .unknown_key_operations
        .iter()
        .find(|row| row.category == "sign" && row.reason == "metadata_conflicting")
        .expect("zero-active replacement");
    assert_eq!(
        (
            zero.active,
            zero.completed,
            zero.failed,
            zero.cancelled,
            zero.unknown
        ),
        (0, 0, 0, 0, 0),
        "drained but still emitted"
    );
    let lost = after
        .unknown_key_operations
        .iter()
        .find(|row| row.category == "sign" && row.reason == "key_join_lost")
        .expect("the routed outcome");
    assert_eq!(lost.completed, 1);
    // The stream replaces the stale row: reconstruction matches JSON.
    let dir = private_tempdir();
    let path = dir.path().join("events.jsonl");
    let mut writer = EventWriter::create(&path, 1 << 20, 5).unwrap();
    let mut emitter = KeyOperationEmitter::new();
    emitter.emit(&mut writer, &before, 1_000).unwrap();
    emitter.emit(&mut writer, &after, 2_000).unwrap();
    drop(writer);
    let lines = read_stream(dir.path(), "events.jsonl");
    let rebuilt = reconstruct(&lines);
    assert_eq!(
        rebuilt.unknown.len(),
        after.unknown_key_operations.len(),
        "no stale rows, none missing"
    );
    let replaced = rebuilt
        .unknown
        .get("u:sign:metadata_conflicting")
        .expect("the replacement reaches the stream");
    assert_eq!(replaced.0, 2, "the terminal replacement carries revision 2");
    assert_eq!(replaced.1["active"], 0, "never the stale active row");
}

/// C2 remainder (fix round 2): a seal binds its ACTUAL ADMITTED
/// INVOCATION (identity), not a value-equal shape. Two same-shaped
/// Inits stage; delivering the second seal first holds (its key
/// names the second invocation, not the head) with staging and S1
/// untouched — then in-order delivery replays each exactly once.
#[test]
fn key_operation_c2_foreign_namespace_seal_never_replays() {
    let mut own = JointScene::new();
    let receipt = own.bootstrap();
    let mut staging = JointStaging::select_joint(Some(&receipt));
    let init = ShapedS1::shaped("C_SignInit", CkRv::OK.0, RSA_PKCS, init_capture());
    let (_, own_position) = prepare_call(&mut own, &mut staging, &init);
    let mut foreign = JointScene::new();
    let foreign_receipt = foreign.bootstrap();
    let mut foreign_staging = JointStaging::select_joint(Some(&foreign_receipt));
    let (_, foreign_position) = prepare_call(&mut foreign, &mut foreign_staging, &init);
    assert_eq!(
        own_position, foreign_position,
        "independent H0 namespaces restart their ordinals"
    );
    let foreign_seal = foreign
        .seal()
        .expect("the foreign Session legitimately seals its own call");
    let mut reducer = EdgeSemantics::default();
    let mut keyuse = KeyUseReducer::new();
    let mut sink = Vec::new();
    let (outcome, _) = staging.apply_seal(
        &foreign_seal,
        &foreign.model,
        own.adapter.ledger_mut(),
        &mut reducer,
        &mut keyuse,
        RegistryInstanceId::from_raw(3),
        &mut sink,
        None,
    );
    assert_eq!(
        outcome,
        SealApplyOutcome::Held,
        "numeric H0 equality cannot substitute for the selected namespace"
    );
    assert_eq!(staging.staged_len(), 1);
    assert_eq!(reducer.calls(), 0);
    assert!(keyuse.open().is_empty());
}
