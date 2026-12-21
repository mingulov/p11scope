
#[test]
fn capture_native_programs_match_classified_gate() {
    // The 11 C rows: scan every classified C source, then compare
    // (name, file, section) triples against the pinned table exactly.
    let mut found = Vec::new();
    for (file, source) in NATIVE_C_SOURCES.iter() {
        for program in scan_c_programs(file, source) {
            found.push((program.name, program.file, program.section, program.body));
        }
    }
    let mut expected: Vec<(&str, &str, &str)> = CLASSIFIED
        .iter()
        .filter(|row| row.source_file.ends_with(".c"))
        .map(|row| (row.name, row.source_file, row.section_or_attr))
        .collect();
    expected.sort_unstable();
    let mut actual: Vec<(&str, &str, &str)> = found
        .iter()
        .map(|(name, file, section, _)| (name.as_str(), *file, section.as_str()))
        .collect();
    actual.sort_unstable();
    eprintln!("scanned C programs ({}): {actual:?}", actual.len());
    assert_eq!(actual, expected, "the C sources hold exactly the 11 C rows");
    let body_of = |name: &str| {
        found
            .iter()
            .find(|(candidate, _, _, _)| candidate == name)
            .map(|(_, _, _, body)| body.as_str())
            .expect("a pinned row was scanned")
    };
    // The gated row enters first and leaves; its file owns the header.
    check_gated_c_body("task_newtask", body_of("task_newtask")).unwrap();
    let fork = NATIVE_C_SOURCES
        .iter()
        .find(|(file, _)| *file == "image_identity_fork.c")
        .map(|(_, source)| source.as_str())
        .expect("the fork source is scanned");
    assert!(
        fork.contains("#include \"stop_gate.h\""),
        "the gated row includes stop_gate.h"
    );
    for (file, source) in NATIVE_C_SOURCES.iter() {
        if *file == "image_identity_fork.c" {
            continue;
        }
        assert!(
            !source.contains("stop_gate.h"),
            "only image_identity_fork.c includes stop_gate.h, not {file}"
        );
    }
    for (name, _, _, body) in &found {
        if name == "task_newtask" {
            continue;
        }
        check_ungated_c_body(name, body).unwrap();
    }
    // The 2 inventory.rs rows: exactly the usage pair, ungated, owned
    // by the inventory-only module line in main.rs.
    // Runtime read, not `include_str!` (round-7 depcheck rule).
    let inventory = std::fs::read_to_string(
        std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join("crates/ebpf/src/inventory.rs"),
    )
    .expect("read eBPF inventory source");
    let usage = scan_rust_programs(&inventory);
    let mut usage_names: Vec<(&str, RustProgramAttr)> = usage
        .iter()
        .map(|program| (program.name.as_str(), program.attr))
        .collect();
    usage_names.sort_unstable();
    assert_eq!(
        usage_names,
        [
            ("p11_usage_entry_ia32", RustProgramAttr::UProbe),
            ("p11_usage_entry_lp64", RustProgramAttr::UProbe),
        ],
        "inventory.rs holds exactly the 2 usage rows"
    );
    for program in &usage {
        assert!(
            !program.body.contains("stop_gate_enter"),
            "{} must not enter the stop gate",
            program.name
        );
    }
    assert!(
        std::fs::read_to_string(
            std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join("crates/ebpf/src/main.rs"),
        )
        .expect("read eBPF main source")
        .contains("#[cfg(feature = \"inventory-only\")]\nmod inventory;"),
        "the usage rows are owned by the inventory-only module line"
    );
    // The 4 counter-bank roots: the counts pair, gated on their
    // signature lines, then the timing pair, gated before their
    // attributes. Private bank-proof build only, so this source
    // check is their only guard; each passes the gate rule.
    // Runtime read, not `include_str!` (round-7 depcheck rule).
    let proof = std::fs::read_to_string(
        std::path::Path::new(env!("CARGO_MANIFEST_DIR"))
            .join("crates/ebpf/src/counter_bank_proof.rs"),
    )
    .expect("read counter-bank proof source");
    let banks = scan_rust_programs(&proof);
    let bank_names: Vec<(&str, RustProgramAttr)> = banks
        .iter()
        .map(|program| (program.name.as_str(), program.attr))
        .collect();
    assert_eq!(
        bank_names,
        [
            ("p11_counter_bank_entry", RustProgramAttr::UProbe),
            ("p11_counter_bank_return", RustProgramAttr::URetProbe),
            ("p11_counter_bank_entry", RustProgramAttr::UProbe),
            ("p11_counter_bank_return", RustProgramAttr::URetProbe),
        ],
        "counter_bank_proof.rs holds exactly its 4 roots"
    );
    for program in &banks {
        check_rust_gate(&program.name, &program.body, false).unwrap();
    }
}

#[test]
fn classified_check_fails_on_unclassified_name() {
    use aya_obj::ProgramSection as Section;
    let scanned = std::collections::BTreeSet::from(["p11_entry".to_string()]);
    assert!(
        check_object_program(
            ClassifiedObject::Detailed,
            "p11_entry",
            &Section::UProbe {
                sleepable: false,
                multi: false,
            },
            &scanned,
        )
        .is_ok(),
        "a scanned uprobe passes its control"
    );
    let error = check_object_program(
        ClassifiedObject::Detailed,
        "p11_no_such_program",
        &Section::UProbe {
            sleepable: false,
            multi: false,
        },
        &scanned,
    )
    .unwrap_err();
    assert!(
        error.to_string().contains("neither scanned nor classified"),
        "unexpected failure: {error:?}"
    );
}

#[test]
fn classified_check_fails_on_row_in_wrong_object() {
    use aya_obj::ProgramSection as Section;
    let scanned = std::collections::BTreeSet::new();
    assert!(
        check_object_program(
            ClassifiedObject::Detailed,
            "task_newtask",
            &Section::BtfTracePoint,
            &scanned,
        )
        .is_ok(),
        "the gated row passes in its own object"
    );
    let error = check_object_program(
        ClassifiedObject::Inventory,
        "task_newtask",
        &Section::BtfTracePoint,
        &scanned,
    )
    .unwrap_err();
    assert!(
        error.to_string().contains("not for"),
        "unexpected failure: {error:?}"
    );
}

#[test]
fn classified_check_fails_on_wrong_section_kind() {
    use aya_obj::ProgramSection as Section;
    let scanned = std::collections::BTreeSet::new();
    let error = check_object_program(
        ClassifiedObject::Detailed,
        "task_newtask",
        &Section::UProbe {
            sleepable: false,
            multi: false,
        },
        &scanned,
    )
    .unwrap_err();
    assert!(
        error.to_string().contains("section kind"),
        "unexpected failure: {error:?}"
    );
}

#[test]
fn classified_check_fails_on_code_before_gate() {
    let fork = NATIVE_C_SOURCES
        .iter()
        .find(|(file, _)| *file == "image_identity_fork.c")
        .map(|(_, source)| source.as_str())
        .expect("the fork source is scanned");
    let body = scan_c_programs("image_identity_fork.c", fork)
        .into_iter()
        .find(|program| program.name == "task_newtask")
        .map(|program| program.body)
        .expect("the gated row is scanned");
    assert!(
        check_gated_c_body("task_newtask", &body).is_ok(),
        "the real gated row passes its control"
    );
    let moved_call = body.replacen(
        "    if (!p11_stop_gate_enter())",
        "    rc = task_newtask_impl(ctx);\n    if (!p11_stop_gate_enter())",
        1,
    );
    assert_ne!(
        moved_call, body,
        "the call mutant differs from the real body"
    );
    let error = check_gated_c_body("task_newtask", &moved_call).unwrap_err();
    assert!(
        error.to_string().contains("runs before the stop gate"),
        "unexpected failure: {error:?}"
    );
    let early_return = body.replacen(
        "    if (!p11_stop_gate_enter())",
        "    return 0;\n    if (!p11_stop_gate_enter())",
        1,
    );
    let error = check_gated_c_body("task_newtask", &early_return).unwrap_err();
    assert!(
        error.to_string().contains("runs before the stop gate"),
        "a smuggled return is code, not a declaration: {error:?}"
    );
}

#[test]
fn classified_check_gate_match_ignores_comment_mention() {
    // The old substring find() passed this body: the gate text appears,
    // but only inside a comment. The code-line match must refuse it.
    let commented = "pub fn commented(ctx: ProbeContext) -> u32 {\n    // if !stop_gate_enter() {\n    stop_gate_leave();\n    0\n}";
    let error = check_rust_gate("commented", commented, false).unwrap_err();
    assert!(
        error.to_string().contains("enters the stop gate"),
        "unexpected failure: {error:?}"
    );
    let gated = "pub fn gated(ctx: ProbeContext) -> u32 {\n    keep_endpoint_stack(&ctx);\n    if !stop_gate_enter() {\n        return 0;\n    }\n    stop_gate_leave();\n    0\n}";
    assert!(
        check_rust_gate("gated", gated, false).is_ok(),
        "a real indented gate line passes its control"
    );
}

#[test]
fn classified_check_fails_on_outside_row_gaining_gate_enter() {
    let query = NATIVE_C_SOURCES
        .iter()
        .find(|(file, _)| *file == "image_identity_query.c")
        .map(|(_, source)| source.as_str())
        .expect("the query source is scanned");
    let body = scan_c_programs("image_identity_query.c", query)
        .into_iter()
        .find(|program| program.name == "p11_image_query")
        .map(|program| program.body)
        .expect("the outside row is scanned");
    assert!(
        check_ungated_c_body("p11_image_query", &body).is_ok(),
        "the real outside row passes its control"
    );
    let gated = body.replacen("{\n", "{\n    (void)p11_stop_gate_enter();\n", 1);
    assert_ne!(gated, body, "the gate mutant differs from the real body");
    let error = check_ungated_c_body("p11_image_query", &gated).unwrap_err();
    assert!(
        error.to_string().contains("must not enter the stop gate"),
        "unexpected failure: {error:?}"
    );
}

#[test]
#[ignore = "privileged: frozen real OBJECT_START must not produce false scrub success"]
fn object_stop_reports_real_scrub_failure() -> Result<()> {
    let (mut object, _gate_map, gate, retained) = fixture()?;
    #[repr(C)]
    struct Freeze {
        map_fd: u32,
        padding: u32,
    }
    let Map::HashMap(data) = &object else {
        unreachable!()
    };
    let mut attr = Freeze {
        map_fd: data.fd().as_fd().as_raw_fd() as u32,
        padding: 0,
    };
    let result = unsafe {
        libc::syscall(
            libc::SYS_bpf,
            22u32,
            &mut attr,
            std::mem::size_of::<Freeze>(),
        )
    };
    assert_eq!(
        result,
        0,
        "freeze actual map: {}",
        std::io::Error::last_os_error()
    );
    gate.request_stop();
    assert!(
        scrub_named_map_after_quiescence::<432>(&mut object, &gate, 2, "OBJECT_START").is_err()
    );
    assert_eq!(retained.get(&[0x11; 16], 0)?, [0xa5; 432]);
    Ok(())
}
