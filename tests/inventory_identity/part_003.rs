
#[test]
fn d4_parity_normalizes_fresh_pids_ids_and_virtual_addresses() {
    let (_dir, fixtures) = d4_control_fixtures();
    let userspace = d4_control_observation(&fixtures, "userspace", 1);
    let kernel = d4_control_observation(&fixtures, "kernel", 2);
    assert_ne!(userspace.holder_pids, kernel.holder_pids);
    assert_ne!(
        userspace.doc["modules"][0]["id"],
        kernel.doc["modules"][0]["id"]
    );
    assert_ne!(userspace.holder_ranges, kernel.holder_ranges);
    let userspace = d4_projection(&fixtures, Some(&userspace), "userspace").unwrap();
    let kernel = d4_projection(&fixtures, Some(&kernel), "kernel").unwrap();
    assert_eq!(userspace.provider, fixtures.provider_id);
    assert_eq!(
        userspace.edges,
        BTreeSet::from([FixtureRole::H1, FixtureRole::H2, FixtureRole::H3])
    );
    assert_eq!(
        userspace.executable_ranges,
        vec![
            (
                FixtureRole::H1,
                fixtures.provider_id,
                0x1000,
                0x2000,
                *b"r-xp"
            ),
            (
                FixtureRole::H1,
                fixtures.provider_id,
                0x5000,
                0x1000,
                *b"r-xp"
            ),
            (
                FixtureRole::H2,
                fixtures.provider_id,
                0x1000,
                0x2000,
                *b"r-xp"
            ),
            (
                FixtureRole::H2,
                fixtures.provider_id,
                0x5000,
                0x1000,
                *b"r-xp"
            ),
            (
                FixtureRole::H3,
                fixtures.provider_id,
                0x1000,
                0x2000,
                *b"r-xp"
            ),
            (
                FixtureRole::H3,
                fixtures.provider_id,
                0x5000,
                0x1000,
                *b"r-xp"
            ),
            (
                FixtureRole::Copy,
                fixtures.copy_id,
                0x1000,
                0x2000,
                *b"r-xp"
            ),
        ]
    );
    d4_pair(&userspace, &kernel).unwrap();
}

#[test]
fn d4_parity_rejects_wrong_duplicate_missing_and_foreign_edges() {
    let (_dir, fixtures) = d4_control_fixtures();
    for backend in ["userspace", "kernel"] {
        let mut observation = d4_control_observation(&fixtures, backend, 1);
        let healthy = observation.doc.clone();
        let mut missing = healthy.clone();
        missing["edges"].as_array_mut().unwrap().remove(1);
        let mut compensated = healthy.clone();
        compensated["edges"][1]["caller"] = compensated["callers"][3]["id"].clone();
        let mut duplicate = healthy.clone();
        let repeated = duplicate["edges"][0].clone();
        duplicate["edges"].as_array_mut().unwrap().push(repeated);
        let mut foreign = healthy.clone();
        let mut row = foreign["callers"][0].clone();
        row["id"] = serde_json::json!("foreign-caller");
        row["pid"] = serde_json::json!(77_777);
        foreign["callers"].as_array_mut().unwrap().push(row);
        foreign["edges"][1]["caller"] = serde_json::json!("foreign-caller");
        let mut dataonly = healthy.clone();
        dataonly["edges"][1]["caller"] = dataonly["callers"][4]["id"].clone();
        let mut empty = healthy.clone();
        empty["edges"] = serde_json::json!([]);
        for (name, bad) in [
            ("missing H2 even if both legs omit it", missing),
            ("same total with copy replacing H2", compensated),
            ("duplicate H1", duplicate),
            ("same total with foreign caller replacing H2", foreign),
            ("data-only mapper replacing H2", dataonly),
            ("empty edges", empty),
        ] {
            observation.doc = bad;
            assert!(
                d4_projection(&fixtures, Some(&observation), backend).is_err(),
                "{backend} accepted {name}"
            );
            observation.doc = healthy.clone();
            assert!(d4_projection(&fixtures, Some(&observation), backend).is_ok());
        }
    }
}

#[test]
fn copy_holder_must_be_listed_unless_a_capped_pass_names_it() {
    let (_dir, fixtures) = d4_control_fixtures();
    let mut observed = d4_control_observation(&fixtures, "kernel", 1);
    let healthy = observed.doc.clone();
    let holders = observed.holder_pids.clone();
    let copy = observed.copy_pid.unwrap();
    let so_name = fixtures
        .provider
        .file_name()
        .and_then(|name| name.to_str())
        .unwrap();
    let check = |doc: &Value| copy_holder_negative(doc, so_name, &holders, copy);
    check(&healthy).unwrap();
    let mut unlisted = healthy.clone();
    unlisted["callers"].as_array_mut().unwrap().remove(3);
    assert!(check(&unlisted).is_err(), "a missing copy holder passed");
    let mut joined = healthy.clone();
    let mut edge = joined["edges"][0].clone();
    edge["caller"] = joined["callers"][3]["id"].clone();
    joined["edges"].as_array_mut().unwrap().push(edge);
    assert!(check(&joined).is_err(), "the copy joined the original");
    let mut vacuous = healthy.clone();
    vacuous["edges"].as_array_mut().unwrap().remove(1);
    assert!(check(&vacuous).is_err(), "a holder without its edge passed");

    // The capped leg: the unread copy passes only when the report names it.
    observed.doc = unlisted.clone();
    assert!(d4_projection(&fixtures, Some(&observed), "kernel").is_err());
    unlisted["gaps"] = serde_json::json!([{
        "subject": "maps attribution", "reason": "not examined",
        "caller": null, "module": null, "pid": copy, "budget": null, "repeats": 1,
    }]);
    observed.doc = unlisted;
    d4_projection(&fixtures, Some(&observed), "kernel").unwrap();
}

#[test]
fn d4_parity_rejects_refusal_fallback_and_partial_legs() {
    let (_dir, fixtures) = d4_control_fixtures();
    assert!(d4_projection(&fixtures, None, "kernel").is_err());
    assert!(d4_projection(&fixtures, None, "userspace").is_err());
    let mut kernel = d4_control_observation(&fixtures, "kernel", 1);
    kernel.doc["observation"]["identity"]["fallback"] = serde_json::json!("stream_invalid");
    assert!(d4_projection(&fixtures, Some(&kernel), "kernel").is_err());
    kernel.doc["observation"]["identity"]["fallback"] = Value::Null;
    assert!(d4_projection(&fixtures, Some(&kernel), "kernel").is_ok());
    kernel.doc["observation"]["identity"]["backend"] = serde_json::json!("userspace");
    assert!(d4_projection(&fixtures, Some(&kernel), "kernel").is_err());
    let mut userspace = d4_control_observation(&fixtures, "userspace", 2);
    let healthy = userspace.doc.clone();
    userspace.doc["edges"].as_array_mut().unwrap().remove(1);
    userspace.doc["gaps"] = serde_json::json!([{
        "subject": "maps attribution", "reason": "map_files_unavailable",
        "caller": null, "module": null, "pid": userspace.holder_pids[1],
        "budget": null, "repeats": 1,
    }]);
    assert!(d4_projection(&fixtures, Some(&userspace), "userspace").is_err());
    userspace.doc = healthy.clone();
    userspace.doc["observation"]["usage_feed"] = serde_json::json!(true);
    assert!(d4_projection(&fixtures, Some(&userspace), "userspace").is_err());
    userspace.doc = healthy.clone();
    userspace.doc["edges"][0]["entries"]["observation"] = serde_json::json!("observed");
    assert!(d4_projection(&fixtures, Some(&userspace), "userspace").is_err());
    userspace.doc = healthy;
    assert!(d4_projection(&fixtures, Some(&userspace), "userspace").is_ok());
}

#[test]
fn d4_parity_rejects_changed_physical_file_and_input_ranges() {
    let (_dir, fixtures) = d4_control_fixtures();
    let (_other_dir, other_files) = d4_control_fixtures();
    assert_eq!(
        std::fs::read(&fixtures.provider).unwrap(),
        std::fs::read(&other_files.provider).unwrap()
    );
    assert_ne!(fixtures.provider_id, other_files.provider_id);
    let userspace = d4_control_observation(&fixtures, "userspace", 1);
    let first = d4_projection(&fixtures, Some(&userspace), "userspace").unwrap();
    let other = d4_control_observation(&other_files, "kernel", 2);
    let other = d4_projection(&other_files, Some(&other), "kernel").unwrap();
    assert!(
        d4_pair(&first, &other).is_err(),
        "equal bytes joined different physical files"
    );
    for mutation in [
        "offset",
        "missing",
        "duplicate",
        "empty",
        "missing-negative",
        "executable-negative",
    ] {
        let mut kernel = d4_control_observation(&fixtures, "kernel", 2);
        match mutation {
            "offset" => {
                kernel.role_ranges.get_mut(&FixtureRole::H2).unwrap()[0].file_offset += 0x1000
            }
            "missing" => {
                kernel.role_ranges.get_mut(&FixtureRole::H2).unwrap().pop();
            }
            "duplicate" => {
                let rows = kernel.role_ranges.get_mut(&FixtureRole::H2).unwrap();
                rows.push(rows[0].clone());
            }
            "empty" => kernel
                .role_ranges
                .get_mut(&FixtureRole::H2)
                .unwrap()
                .clear(),
            "missing-negative" => {
                kernel.role_pids.remove(&FixtureRole::DataOnly);
            }
            "executable-negative" => {
                kernel.role_ranges.get_mut(&FixtureRole::DataOnly).unwrap()[0].permissions =
                    *b"r-xp"
            }
            _ => unreachable!(),
        }
        assert!(
            d4_projection(&fixtures, Some(&kernel), "kernel")
                .and_then(|second| d4_pair(&first, &second))
                .is_err(),
            "accepted {mutation} input ranges"
        );
        let restored = d4_control_observation(&fixtures, "kernel", 2);
        let restored = d4_projection(&fixtures, Some(&restored), "kernel").unwrap();
        d4_pair(&first, &restored).unwrap();
    }
}

#[test]
fn d4_fixture_range_parser_keeps_offsets_permissions_and_multiplicity() {
    let provider = Path::new("/owned/id-d4.so");
    let maps = "1000-3000 r-xp 00001000 00:23 42 /owned/id-d4.so\n\
                5000-7000 r-xp 00001000 00:23 42 /owned/id-d4.so\n\
                9000-a000 r--p 00000000 00:23 42 /owned/id-d4.so\n\
                b000-c000 r-xp 00009000 00:23 43 /owned/id-copy.so\n";
    let rows = parse_fixture_ranges(maps, provider).unwrap();
    assert_eq!(rows.len(), 3);
    assert_eq!(
        (
            rows[0].start,
            rows[0].end,
            rows[0].file_offset,
            rows[0].permissions
        ),
        (0x1000, 0x3000, 0x1000, *b"r-xp")
    );
    assert_eq!(
        (
            rows[1].start,
            rows[1].end,
            rows[1].file_offset,
            rows[1].permissions
        ),
        (0x5000, 0x7000, 0x1000, *b"r-xp")
    );
    assert_eq!(
        (
            rows[2].start,
            rows[2].end,
            rows[2].file_offset,
            rows[2].permissions
        ),
        (0x9000, 0xa000, 0, *b"r--p")
    );
    for bad in [
        "1000-1000 r-xp 00001000 00:23 42 /owned/id-d4.so\n",
        "3000-1000 r-xp 00001000 00:23 42 /owned/id-d4.so\n",
        "1000-3000 r-xp bad-offset 00:23 42 /owned/id-d4.so\n",
    ] {
        assert!(
            parse_fixture_ranges(bad, provider).is_err(),
            "accepted {bad:?}"
        );
        assert_eq!(parse_fixture_ranges(maps, provider).unwrap().len(), 3);
    }
}

#[test]
fn d4_attempt_checks_eligibility_before_strict_projection() {
    let (_dir, fixtures) = d4_control_fixtures();
    for backend in ["userspace", "kernel"] {
        let mut ineligible = d4_control_observation(&fixtures, backend, 1);
        ineligible.selected = BTreeSet::from([1467, 1520]);
        let mut ambient = ineligible.doc["callers"][0].clone();
        ambient["pid"] = serde_json::json!(1467);
        ineligible.doc["callers"] = serde_json::json!([ambient]);
        ineligible.doc["modules"] = serde_json::json!([]);
        ineligible.doc["edges"] = serde_json::json!([]);
        assert!(
            d4_attempt_projection(&fixtures, Some(&ineligible), backend)
                .unwrap()
                .is_none(),
            "an ineligible zero-module capture reached the positive oracle"
        );
        let mut eligible = d4_control_observation(&fixtures, backend, 2);
        let healthy = eligible.doc.clone();
        let projected = d4_attempt_projection(&fixtures, Some(&eligible), backend)
            .unwrap()
            .expect("eligible complete population must reach the positive oracle");
        assert_eq!(
            projected.edges,
            BTreeSet::from([FixtureRole::H1, FixtureRole::H2, FixtureRole::H3])
        );
        eligible.doc["edges"].as_array_mut().unwrap().remove(1);
        assert!(
            d4_attempt_projection(&fixtures, Some(&eligible), backend).is_err(),
            "a qualifying missing-holder capture became a selection retry"
        );
        eligible.doc = healthy.clone();
        eligible.doc["edges"][1]["caller"] = eligible.doc["callers"][3]["id"].clone();
        assert!(
            d4_attempt_projection(&fixtures, Some(&eligible), backend).is_err(),
            "a qualifying wrong-edge capture became a selection retry"
        );
        eligible.doc = healthy;
        assert!(
            d4_attempt_projection(&fixtures, Some(&eligible), backend)
                .unwrap()
                .is_some()
        );
    }
}

#[test]
fn d4_attempt_rejects_refusal_fallback_and_malformed_even_when_ineligible() {
    let (_dir, fixtures) = d4_control_fixtures();
    for backend in ["userspace", "kernel"] {
        assert!(d4_attempt_projection(&fixtures, None, backend).is_err());
        let mut ineligible = d4_control_observation(&fixtures, backend, 1);
        ineligible.selected.clear();
        ineligible.doc["callers"] = serde_json::json!([]);
        ineligible.doc["modules"] = serde_json::json!([]);
        ineligible.doc["edges"] = serde_json::json!([]);
        let healthy = ineligible.doc.clone();
        let mut fallback = healthy.clone();
        fallback["observation"]["identity"]["fallback"] = serde_json::json!("fd_headroom");
        let mut wrong_backend = healthy.clone();
        wrong_backend["observation"]["identity"]["backend"] = serde_json::json!("other");
        let mut missing_fallback = healthy.clone();
        missing_fallback["observation"]["identity"]
            .as_object_mut()
            .unwrap()
            .remove("fallback");
        let mut bad_observation = healthy.clone();
        bad_observation["observation"] = Value::Null;
        let mut bad_callers = healthy.clone();
        bad_callers["callers"] = serde_json::json!({});
        let mut bad_modules = healthy.clone();
        bad_modules["modules"] = serde_json::json!({});
        let mut bad_edges = healthy.clone();
        bad_edges["edges"] = serde_json::json!({});
        let mut bad_caller_row = healthy.clone();
        bad_caller_row["callers"] = serde_json::json!([null]);
        let mut bad_module_paths = healthy.clone();
        bad_module_paths["modules"] = serde_json::json!([{"id": "m0", "paths": {}}]);
        let mut bad_edge_mapping = healthy.clone();
        bad_edge_mapping["edges"] = serde_json::json!([{
            "caller": "c0", "module": "m0", "mapping": null,
            "entries": {"observation": "unknown", "coverage": {"state": "unknown"}},
        }]);
        for (name, malformed) in [
            ("fallback", fallback),
            ("wrong backend", wrong_backend),
            ("missing fallback", missing_fallback),
            ("missing observation", bad_observation),
            ("non-array callers", bad_callers),
            ("non-array modules", bad_modules),
            ("non-array edges", bad_edges),
            ("non-object caller", bad_caller_row),
            ("non-array module paths", bad_module_paths),
            ("non-object edge mapping", bad_edge_mapping),
        ] {
            ineligible.doc = malformed;
            assert!(
                d4_attempt_projection(&fixtures, Some(&ineligible), backend).is_err(),
                "{name} was hidden by an ineligible population"
            );
            ineligible.doc = healthy.clone();
            assert!(
                d4_attempt_projection(&fixtures, Some(&ineligible), backend)
                    .unwrap()
                    .is_none()
            );
        }
        ineligible.role_pids.remove(&FixtureRole::DataOnly);
        assert!(
            d4_attempt_projection(&fixtures, Some(&ineligible), backend).is_err(),
            "a missing independent role was hidden by eligibility"
        );
    }
}
