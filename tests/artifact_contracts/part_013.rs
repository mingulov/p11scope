
#[test]
fn prearm_witness_native_harness_covers_every_path() {
    let directory = tempfile::tempdir().expect("temporary native witness test");
    let binary = directory.path().join("prearm-witness-tests");
    let mut compiler = Command::new("clang-18");
    compiler.args([
        "-O2",
        "-g",
        "-Wall",
        "-Wextra",
        "-Werror",
        "-Wno-unknown-attributes",
        "-I",
        "crates/ebpf/native",
        "tests/fixtures/prearm-witness/harness.c",
    ]);
    let compile = compiler
        .arg("-o")
        .arg(&binary)
        .output()
        .expect("execute clang-18 for native witness regression");
    assert!(
        compile.status.success(),
        "native witness compile failed: {}",
        String::from_utf8_lossy(&compile.stderr)
    );
    let run = Command::new(&binary)
        .output()
        .expect("execute native witness regression");
    assert!(
        run.status.success(),
        "native witness regression failed: {}",
        String::from_utf8_lossy(&run.stderr)
    );
    assert!(
        String::from_utf8_lossy(&run.stdout)
            .contains("prearm witness harness: all controls verified")
    );
}

#[test]
fn prearm_witness_engine_wiring_source_order() {
    // Spec P2-6 source-order contract (precedent: run.rs source-scan test).
    // All reorder failure modes are fail-closed; this pins the order.
    let plan = split_sources::item_inner("src/discovery/engine.rs", "fn discover_plan");
    let session =
        split_sources::item_inner("src/discovery/engine.rs", "Engine::start_session_with");
    let caller = split_sources::item_inner("src/run.rs", "fn capture_with_host");
    let caller_idx = split_sources::item_index("src/run.rs", "fn capture_with_host");
    let def_idx = split_sources::item_index("src/run.rs", "fn capture_ready_line");
    check_prearm_plan(plan).unwrap();
    check_prearm_session(session).unwrap();
    check_run_order(caller, caller_idx, def_idx).unwrap();
    // Inverted mutants must fail: each swapped order is out of order.
    assert!(
        require_before(
            plan,
            "set_scope_start_ns(",
            "prearm_witness::start(",
            "mutant",
        )
        .is_err(),
        "swapped discover_plan order must fail"
    );
    assert!(
        require_before(
            session,
            "finalize_prearm_witness(",
            "finish_start_capture_attempt(",
            "mutant",
        )
        .is_err(),
        "swapped start_session_with order must fail"
    );
    assert!(
        check_run_order(caller, def_idx, caller_idx).is_err(),
        "swapped run.rs order must fail"
    );
    let finalize = session.find("finalize_prearm_witness(").unwrap();
    let ret = session.rfind("Ok(session)").unwrap();
    assert!(!(ret < finalize), "swapped finalize/return order must fail");
}

#[test]
fn instance_epoch_journal_gap_selector_keeps_birth_and_exec_reads_separate() {
    let directory = tempfile::tempdir().expect("native selector objects");
    for (mode, flag, gap, birth) in [
        ("ordinary", None, false, false),
        ("gap", Some("-DP11SCOPE_JOURNAL_GAP"), true, false),
        ("marker", Some("-DP11SCOPE_JOURNAL_MARKER"), true, true),
    ] {
        let preprocessed = Command::new("clang-18")
            .args([
                "-target",
                "bpf",
                "-E",
                "-P",
                "-dD",
                "-I",
                "crates/ebpf/native",
            ])
            .args(flag)
            .arg("crates/ebpf/native/instance_epoch.c")
            .output()
            .expect("preprocess actual native selector");
        assert!(preprocessed.status.success());
        let source = String::from_utf8(preprocessed.stdout).unwrap();
        for (name, expected) in [
            ("u32 p11_instance_scope_gap(void)", gap),
            ("void marker_latch(", gap),
            ("extern unsigned char JOURNAL_MARKER_CTL;", gap),
            ("u32 p11_instance_exec_birth(u32 pid_scope_tgid)", birth),
            ("extern unsigned char PID_START_TICK;", birth),
            ("start_boottime", birth),
            ("self_exec_id", birth),
            ("#define INST_MARKER_EXEC_ID(", birth),
        ] {
            assert_eq!(source.contains(name), expected, "{mode}: {name}");
        }
        assert!(!source.contains("probe_read_user"), "{mode}: new user read");
        let object = directory.path().join(format!("instance-{mode}.o"));
        let compiled = Command::new("clang-18")
            .args([
                "-target",
                "bpf",
                "-O2",
                "-g",
                "-Wall",
                "-Wextra",
                "-Werror",
                "-c",
                "-I",
                "crates/ebpf/native",
            ])
            .args(flag)
            .arg("crates/ebpf/native/instance_epoch.c")
            .arg("-o")
            .arg(&object)
            .output()
            .expect("compile actual native selector object");
        assert!(
            compiled.status.success(),
            "{mode}: {}",
            String::from_utf8_lossy(&compiled.stderr)
        );
        let names = |selection: &str| {
            let output = Command::new("llvm-nm")
                .arg(selection)
                .arg(&object)
                .output()
                .expect("inspect actual native selector symbols");
            assert!(output.status.success());
            String::from_utf8(output.stdout)
                .unwrap()
                .lines()
                .filter_map(|line| line.split_whitespace().last().map(str::to_owned))
                .collect::<BTreeSet<_>>()
        };
        let defined = names("--defined-only");
        let undefined = names("--undefined-only");
        assert_eq!(defined.contains("p11_instance_scope_gap"), gap, "{mode}");
        assert_eq!(defined.contains("p11_instance_exec_birth"), birth, "{mode}");
        for (name, expected) in [
            ("JOURNAL_MARKER_CTL", gap),
            ("p11_journal_marker_reserve", gap),
            ("p11_journal_marker_dirty", gap),
            ("p11_journal_marker_publish", birth),
        ] {
            assert_eq!(undefined.contains(name), expected, "{mode}: {name}");
        }
        // Actual emitted type/debug strings corroborate the preprocessor:
        // GAP has neither an exec-id field nor a path to the READY publisher.
        let bytes = fs::read(&object).unwrap();
        assert_eq!(
            bytes
                .windows(b"self_exec_id\0".len())
                .any(|part| part == b"self_exec_id\0"),
            birth,
            "{mode}"
        );
    }
}

#[test]
fn call_start_initializer_is_straight_line_and_caller_owned() {
    let source = read("crates/ebpf/src/main.rs");
    assert!(source.contains("#[inline(always)]\nfn record_aggregate_start("));
    assert!(!source.contains("fn zero_call_start("));
    let aggregate = between(
        &source,
        "fn record_aggregate_start(",
        "/// The probed runtime address:",
    );
    let normal = between(
        &source,
        "fn p11_entry_impl<",
        "#[uretprobe]\npub fn p11_return",
    );
    // Counts deliberately seeds zero without a clock read; every timing mode
    // passes its one original timestamp through the same native constructor.
    assert!(aggregate.contains("#[cfg(feature = \"counter-counts\")]\n    let timestamp = 0;"));
    assert!(aggregate.contains(
        "#[cfg(not(feature = \"counter-counts\"))]\n    let timestamp = unsafe { helpers::bpf_ktime_get_ns() };"
    ));
    assert!(aggregate.contains("p11_owner_start_aggregate(key, timestamp)"));
    assert_eq!(aggregate.matches("helpers::bpf_ktime_get_ns()").count(), 1);
    assert!(!aggregate.contains("CallStart"));
    assert!(!normal.contains("MaybeUninit::<CallStart>::uninit()"));
    assert!(normal.contains("p11_owner_start_begin(&key, &seed)"));
    assert_eq!(normal.matches("helpers::bpf_ktime_get_ns()").count(), 1);
    // Native full-byte comparisons cover all288 bytes including padding:
    // aggregate is zero except timestamp; normal binds its immutable seed.
    // Failure/rollback controls exercise these actual production constructors.
    let directory = tempfile::tempdir().expect("seeded START constructor fixture");
    let binary = directory.path().join("seeded-start");
    let compile = Command::new("clang-18")
        .args([
            "-O2",
            "-g",
            "-Wall",
            "-Wextra",
            "-Werror",
            "-pthread",
            "-I",
            "crates/ebpf/native",
            "tests/fixtures/task-owner/helper_tests.c",
            "-o",
        ])
        .arg(&binary)
        .output()
        .expect("compile actual native constructor");
    assert!(
        compile.status.success(),
        "{}",
        String::from_utf8_lossy(&compile.stderr)
    );
    for case in [
        "object_seeded_start_construction",
        "object_seeded_start_failures",
        "object_aggregate_start_construction",
    ] {
        let run = Command::new(&binary)
            .arg(case)
            .output()
            .expect("run constructor control");
        assert!(
            run.status.success(),
            "{case}: {}",
            String::from_utf8_lossy(&run.stderr)
        );
    }
    for default in [
        "start.session = SESSION_NONE;",
        "start.mechanism = MECH_NONE;",
        "start.user_type = USER_TYPE_NONE;",
        "start.target_function = FUNCTION_NONE;",
        "start.capture =\n        capture::MECHANISM_NONE | capture::OUTPUT_NONE | capture::switched_flag(count_only);",
    ] {
        assert!(normal.contains(default), "normal start misses {default}");
        assert!(
            !aggregate.contains(default),
            "aggregate start gained {default}"
        );
    }
}

#[test]
fn decode_params_narrows_output_and_reports_failure_once() {
    let source = read("crates/ebpf/src/main.rs");
    let output_definition = between(
        &source,
        "struct ParamsOutput {",
        "const PARAMS_DECODE_FAILURE: u32",
    );
    for field in ["p0: u64", "p1: u64", "p2: u64"] {
        assert_eq!(output_definition.matches(field).count(), 1);
    }
    assert!(source.contains("const _: [(); 24] = [(); core::mem::size_of::<ParamsOutput>()];"));
    assert!(
        source.contains("core::mem::align_of::<ParamsOutput>() == core::mem::align_of::<u64>()")
    );
    for assertion in [
        "core::mem::offset_of!(ParamsOutput, p0) == 0",
        "core::mem::offset_of!(ParamsOutput, p1) == 8",
        "core::mem::offset_of!(ParamsOutput, p2) == 16",
        "core::mem::offset_of!(CallStart, p1) == core::mem::offset_of!(CallStart, p0) + 8",
        "core::mem::offset_of!(CallStart, p2) == core::mem::offset_of!(CallStart, p0) + 16",
    ] {
        assert!(
            source.contains(assertion),
            "missing layout assertion: {assertion}"
        );
    }
    assert!(source.contains("const PARAMS_DECODE_FAILURE: u32 = u32::MAX;"));

    let dispatcher = between(
        &source,
        "pub unsafe extern \"C\" fn p11_decode_params(",
        "fn decode_params_impl<",
    );
    let exported_decoder = between(
        &source,
        "const PARAMS_DECODE_FAILURE: u32",
        "pub unsafe extern \"C\" fn p11_decode_params(",
    );
    assert_eq!(exported_decoder.matches("#[unsafe(no_mangle)]").count(), 1);
    assert_eq!(exported_decoder.matches("#[inline(never)]").count(), 1);
    assert!(dispatcher.contains("word_bytes: u32,"));
    assert!(dispatcher.contains("output: *mut ParamsOutput,"));
    assert!(!dispatcher.contains("*mut CallStart"));
    assert!(dispatcher.contains(") -> u32 {"));
    let null_guard = dispatcher.find("if output.is_null()").unwrap();
    let width_guard = dispatcher.find("let is_ilp32 = match word_bytes").unwrap();
    let reference = dispatcher
        .find("let output = unsafe { &mut *output };")
        .unwrap();
    let first_read = dispatcher.find("decode_params_impl::<true>").unwrap();
    assert!(null_guard < width_guard && width_guard < reference && reference < first_read);
    assert!(dispatcher.contains("4 => true,"));
    assert!(dispatcher.contains("8 => false,"));
    assert!(dispatcher[null_guard..width_guard].contains("PARAMS_DECODE_FAILURE"));
    assert!(dispatcher[width_guard..reference].contains("PARAMS_DECODE_FAILURE"));
    assert!(dispatcher.contains("decode_params_impl::<true>(pmech, sh, output)"));
    assert!(dispatcher.contains("decode_params_impl::<false>(pmech, sh, output)"));

    let decoder = between(
        &source,
        "fn decode_params_impl<",
        "/// Walk at most `MAX_ATTRS` entries",
    );
    assert!(source.contains(
        "#[cfg(feature = \"unsafe-unvalidated-metadata\")]\n#[inline(never)]\nfn decode_params_impl<"
    ));
    assert!(decoder.contains("const IS_ILP32: bool"));
    assert!(!decoder.contains("layout: LinuxLayout"));
    assert!(
        decoder.contains("output: &mut ParamsOutput,")
            || decoder.contains("output: &mut ParamsOutput)")
    );
    assert!(decoder.contains(") -> u32 {"));
    assert!(decoder.contains(
        "let layout = if IS_ILP32 {\n        LinuxLayout::Ilp32\n    } else {\n        LinuxLayout::Lp64\n    };"
    ));
    assert!(!decoder.contains("capture_failure("));
    assert!(!decoder.contains("start."));
    assert!(decoder.contains("_ => return shape::NONE,"));
    assert!(decoder.contains("if pparam == 0 {\n        return shape::NONE;"));
    assert!(decoder.matches("PARAMS_DECODE_FAILURE").count() >= 6);
    for read in [
        "let r0 = read_word(a0, layout);",
        "let r1 = read_word(a1, layout);",
        "let r2 = read_word(a2, layout);",
    ] {
        assert_eq!(
            decoder.matches(read).count(),
            1,
            "decoder must retain {read}"
        );
    }
    assert!(
        decoder.find("let r0 = read_word(a0, layout);").unwrap()
            < decoder.find("let r1 = read_word(a1, layout);").unwrap()
    );
    assert!(
        decoder.find("let r1 = read_word(a1, layout);").unwrap()
            < decoder.find("let r2 = read_word(a2, layout);").unwrap()
    );
    let final_read = decoder.find("let r2 = read_word(a2, layout);").unwrap();
    for write in ["output.p0 = a;", "output.p1 = b;", "output.p2 = c;"] {
        assert_eq!(decoder.matches(write).count(), 1);
        assert!(final_read < decoder.find(write).unwrap());
    }
    assert!(decoder.find("output.p0 = a;").unwrap() < decoder.find("output.p1 = b;").unwrap());
    assert!(decoder.find("output.p1 = b;").unwrap() < decoder.find("output.p2 = c;").unwrap());
    assert!(decoder.contains("output.p2 = c;\n        out_shape"));

    let caller = between(
        &source,
        "let parameter_shape = unsafe { MECH_SHAPE.get(&mechanism) }",
        "if semantics.output_arg != ARG_NONE",
    );
    let decode_call = caller
        .split_once("                        Err(_) => {")
        .expect("mechanism read failure branch must follow parameter decoding")
        .0;
    assert_eq!(decode_call.matches("p11_decode_params(").count(), 1);
    assert!(decode_call.contains("layout.word_bytes() as u32"));
    assert!(decode_call.contains("(start as *mut CallStart)"));
    assert!(decode_call.contains(".add(core::mem::offset_of!(CallStart, p0))"));
    assert!(decode_call.contains(".cast::<ParamsOutput>()"));
    assert!(!decode_call.contains("&mut start.p0"));
    assert!(!decode_call.contains("MaybeUninit::<ParamsOutput>"));
    assert!(decode_call.contains("let decoded_shape = unsafe {"));
    assert!(decode_call.contains("shape::RSA_PKCS_PSS | shape::GCM_V220 | shape::GCM_V240 => {"));
    assert!(decode_call.contains("start.shape = decoded_shape;"));
    assert!(decode_call.contains("shape::NONE => {}"));
    assert!(decode_call.contains("_ => capture_failure(start),"));
    assert_eq!(decode_call.matches("capture_failure(start)").count(), 1);
}

#[test]
fn unregistered_publication_bound_to_32bit_ids_at_return_path() {
    // Per-id publication covers only ids <= 0xFFFFFFFF — the whole
    // defined and portable mechanism space. A provider-accepted wider
    // word on a 64-bit target is counted in
    // `evidence.unregistered_mechanisms`, never published.
    let source = read("crates/ebpf/src/main.rs");
    let facts = between(
        &source,
        "fn capture_return_facts<const DEFER_ROUTING: bool>(",
        "fn ordinary_return(",
    );
    let flat: String = facts.chars().filter(|c| !c.is_whitespace()).collect();
    let bound = flat
        .find("ifmember||(!DEFER_ROUTING&&value<=0xFFFF_FFFF){")
        .expect("return-path publication must bound unregistered ids to 32 bits");
    let bump = flat
        .find("if!member{bump_evidence(EVIDENCE_UNREGISTERED_MECHANISMS);}")
        .expect("membership-keyed evidence bump");
    assert!(
        bound < bump,
        "the bound gates publication; the total counts every occurrence"
    );
}

#[test]
fn async_key_initialization_and_copy_are_fixed_and_guarded() {
    let source = read("crates/ebpf/src/main.rs");
    assert!(source.contains("const _: [(); 32] = [(); core::mem::size_of::<FunctionNameKey>()];"));
    assert!(
        source.contains("const _: () = assert!(core::mem::align_of::<FunctionNameKey>() >= 4);")
    );
    let initializer = between(
        &source,
        "// ASYNC_KEY_INITIALIZER_BEGIN",
        "// ASYNC_KEY_INITIALIZER_END",
    );
    assert_eq!(
        initializer
            .matches("core::ptr::write_volatile(words.add(")
            .count(),
        8
    );
    assert!(!initializer.contains("for "));
    for index in 0..8 {
        assert!(initializer.contains(&format!(
            "core::ptr::write_volatile(words.add({index}), 0u32);"
        )));
    }

    let capture = between(
        &source,
        "fn capture_async_target(",
        "#[uprobe]\npub fn p11_entry",
    );
    assert!(source.contains("fn capture_async_target(pointer: u64, start: &mut CallStart)"));
    assert!(!capture.contains("capture_scalar("));
    assert_eq!(capture.matches("bpf_probe_read_user_str(").count(), 1);
    assert!(capture.contains("(FUNCTION_NAME_MAX_BYTES + 2) as u32"));
    assert!(capture.contains("read <= 0 || read > (FUNCTION_NAME_MAX_BYTES + 1) as _"));
    assert!(capture.contains("let len = (read - 1) as usize;"));
    assert!(capture.contains("MaybeUninit::<FunctionNameKey>::uninit()"));
    assert!(capture.contains("zero_function_name_key(&mut key_storage);"));
    assert!(capture.contains("key_storage.assume_init_mut()"));
    assert!(capture.contains("key.len = len as u32;"));
    assert!(capture.contains("if $offset < len"));
    assert!(capture.contains("core::ptr::read_volatile(name.add($offset))"));
    assert!(
        capture.contains("core::ptr::write_volatile(key.bytes.as_mut_ptr().add($offset), byte)")
    );
    assert!(!capture.contains("FunctionNameKey::default()"));
    assert!(!capture.contains("for offset in"));
    assert_eq!(capture.matches("copy_name_byte!(").count(), 27);
    for offset in 0..27 {
        assert!(capture.contains(&format!("copy_name_byte!({offset});")));
    }
    assert!(capture.contains("ASYNC_FUNCTIONS.get(key)"));
    assert!(capture.contains("Some(id) => start.target_function = id"));
    assert!(capture.contains("None => capture_failure(start)"));
}

#[test]
fn template_walker_uses_narrow_global_output_and_preserves_read_policy() {
    let source = read("crates/ebpf/src/main.rs");
    let output = between(
        &source,
        "struct TemplateOutput {",
        "const TEMPLATE_WALK_FAILURE: u32",
    );
    for field in [
        "types: [u64; MAX_ATTRS]",
        "count: u32",
        "total: u32",
        "bools: u32",
        "seen: u32",
    ] {
        assert_eq!(
            output.matches(field).count(),
            1,
            "missing output field {field}"
        );
    }
    for layout in [
        "size_of::<TemplateOutput>() == 80",
        "align_of::<TemplateOutput>() == core::mem::align_of::<u64>()",
        "offset_of!(TemplateOutput, types) == 0",
        "offset_of!(TemplateOutput, count) == 64",
        "offset_of!(TemplateOutput, total) == 68",
        "offset_of!(TemplateOutput, bools) == 72",
        "offset_of!(TemplateOutput, seen) == 76",
        "offset_of!(CallStart, attr_types) == 96",
        "offset_of!(CallStart, attr_types1) == 176",
        "offset_of!(CallStart, capture) == 256",
    ] {
        assert!(source.contains(layout), "missing layout guard {layout}");
    }

    let exported = between(
        &source,
        "pub unsafe extern \"C\" fn p11_walk_template(",
        "pub unsafe extern \"C\" fn p11_walk_template_types(",
    );
    assert!(exported.contains("word_bytes: u32,"));
    assert!(exported.contains("output: *mut TemplateOutput,"));
    let null = exported.find("if output.is_null()").unwrap();
    let width = exported.find("let is_ilp32 = match word_bytes").unwrap();
    let reference = exported
        .find("let output = unsafe { &mut *output };")
        .unwrap();
    let dispatch = exported.find("walk_template_impl::<true>").unwrap();
    assert!(null < width && width < reference && reference < dispatch);
    assert!(exported.contains("walk_template_impl::<false>"));

    let types_exported = between(
        &source,
        "pub unsafe extern \"C\" fn p11_walk_template_types(",
        "fn walk_template<const TYPES_ONLY: bool, const SECOND: bool>(",
    );
    assert!(source.contains(
        "#[cfg(feature = \"unsafe-unvalidated-metadata\")]\n#[unsafe(no_mangle)]\n#[inline(never)]\n#[allow(private_interfaces)]\npub unsafe extern \"C\" fn p11_walk_template_types("
    ));
    assert!(types_exported.contains("word_bytes: u32,"));
    assert!(types_exported.contains("output: *mut TemplateOutput,"));
    assert!(!types_exported.contains("*mut CallStart"));
    let null = types_exported.find("if output.is_null()").unwrap();
    let width = types_exported
        .find("let is_ilp32 = match word_bytes")
        .unwrap();
    let reference = types_exported
        .find("let output = unsafe { &mut *output };")
        .unwrap();
    let dispatch = types_exported.find("walk_template_types::<true>").unwrap();
    assert!(null < width && width < reference && reference < dispatch);
    assert!(types_exported.contains("walk_template_types::<false>"));
    assert!(types_exported.contains("4 => true,"));
    assert!(types_exported.contains("8 => false,"));

    let adapter = between(
        &source,
        "fn walk_template<const TYPES_ONLY: bool, const SECOND: bool>(",
        "fn walk_template_types<",
    );
    assert!(adapter.contains("assert!(!TYPES_ONLY || !SECOND)"));
    let types_branch = adapter.find("if TYPES_ONLY {").unwrap();
    let types_call = adapter.find("p11_walk_template_types(").unwrap();
    assert!(types_branch < types_call);
    assert!(
        adapter.contains(
            "p11_walk_template_types(ptemplate, count, layout.word_bytes() as u32, output)"
        )
    );
    assert!(!adapter.contains("walk_template_types::<"));
    assert!(adapter[types_call..].contains(
        "if status != 0 {\n            capture_failure(start);\n        }\n        return;"
    ));
    assert!(adapter.contains("(start as *mut CallStart)"));
    assert!(adapter.contains("offset_of!(CallStart, attr_types1)"));
    assert!(adapter.contains("offset_of!(CallStart, attr_types)"));
    assert!(adapter.contains(".cast::<TemplateOutput>()"));
    assert!(!adapter.contains("MaybeUninit::<TemplateOutput>"));
    assert!(!adapter.contains("&mut start.attr_types"));
    assert!(adapter.contains(
        "let status = unsafe { p11_walk_template(ptemplate, count, layout.word_bytes() as u32, output) };"
    ));
    assert_eq!(adapter.matches("capture_failure(start)").count(), 2);

    let types = between(&source, "fn walk_template_types<", "fn walk_template_impl<");
    assert!(source.contains(
        "#[cfg(feature = \"unsafe-unvalidated-metadata\")]\n#[inline(never)]\nfn walk_template_types<"
    ));
    assert!(types.contains("const IS_ILP32: bool"));
    assert!(types.contains("output: &mut TemplateOutput,"));
    assert!(types.contains(") -> u32 {"));
    assert!(types.contains("output.total = total;"));
    assert!(types.contains("output.types[i] = attr_type;"));
    assert!(types.contains("output.count += 1;"));
    assert_eq!(types.matches("return TEMPLATE_WALK_FAILURE;").count(), 2);
    assert_eq!(types.matches("break;").count(), 1);
    for forbidden in [
        "CallStart",
        "capture_failure",
        "ATTR_BOOL_BITS",
        "read_word_pair",
        "pvalue",
        "len != 1",
        "attr_bools",
        "output.bools",
        "output.seen",
        "start.",
    ] {
        assert!(
            !types.contains(forbidden),
            "types-only helper gained {forbidden}"
        );
    }
    let types_read = types
        .find("let Ok(attr_type) = read_word(base, layout)")
        .unwrap();
    let types_write = types.find("output.types[i] = attr_type;").unwrap();
    let types_count = types.find("output.count += 1;").unwrap();
    assert!(types_read < types_write && types_write < types_count);

    // The walker's own body, through its closing brace: the next item may
    // carry attributes or comments (arg_u64 is #[inline(always)]).
    let implementation = {
        let body = source
            .split_once("fn walk_template_impl<")
            .expect("missing section start: fn walk_template_impl<")
            .1;
        &body[..body.find("\n}\n").expect("walker body end") + "\n}".len()]
    };
    assert!(source.contains(
        "#[cfg(feature = \"unsafe-unvalidated-metadata\")]\n#[inline(never)]\nfn walk_template_impl<"
    ));
    assert!(implementation.contains("const IS_ILP32: bool"));
    assert!(!implementation.contains("const TYPES_ONLY"));
    assert!(!implementation.contains("const SECOND"));
    assert!(!implementation.contains("layout: LinuxLayout"));
    assert!(implementation.contains("output: &mut TemplateOutput"));
    assert!(implementation.contains(") -> u32"));
    assert!(implementation.contains(
        "let layout = if IS_ILP32 {\n        LinuxLayout::Ilp32\n    } else {\n        LinuxLayout::Lp64\n    };"
    ));
    assert_eq!(implementation.matches("for i in 0..MAX_ATTRS").count(), 1);
    assert!(!implementation.contains("if TYPES_ONLY"));
    for marker in [
        "let total = count.min(u32::MAX as u64) as u32;",
        "output.total = total;",
        "let width = layout.word_bytes() as u64;",
        "ptemplate.checked_add((i as u64) * width * 3)",
        "let Ok(t) = read_word(base, layout)",
        "output.types[i] = attr_type;",
        "output.count += 1;",
        "if attr_type > u32::MAX as u64",
        "ATTR_BOOL_BITS.get(&bool_type)",
        "let Ok([pvalue, len]) = read_word_pair(value_addr, layout)",
        "if len != 1",
        "bpf_probe_read_user(pvalue as *const u8)",
        "output.seen |= mask;",
        "output.bools |= mask;",
    ] {
        assert!(implementation.contains(marker), "walker misses {marker}");
    }
    assert_eq!(
        implementation
            .matches("return TEMPLATE_WALK_FAILURE;")
            .count(),
        5
    );
    assert!(!implementation.contains("capture_failure("));
    assert!(implementation.trim_end().ends_with("0\n}"));
    let type_read = implementation
        .find("let Ok(t) = read_word(base, layout)")
        .unwrap();
    let type_write = implementation.find("output.types[i] = attr_type;").unwrap();
    let count_write = implementation.find("output.count += 1;").unwrap();
    let high_bit = implementation
        .find("if attr_type > u32::MAX as u64")
        .unwrap();
    assert!(type_read < type_write && type_write < count_write && count_write < high_bit);
    assert!(
        high_bit
            < implementation
                .find("ATTR_BOOL_BITS.get(&bool_type)")
                .unwrap()
    );
    assert!(
        implementation
            .find("ATTR_BOOL_BITS.get(&bool_type)")
            .unwrap()
            < implementation
                .find("let Ok([pvalue, len]) = read_word_pair(value_addr, layout)")
                .unwrap()
    );
    assert!(
        implementation
            .find("let Ok([pvalue, len]) = read_word_pair(value_addr, layout)")
            .unwrap()
            < implementation.find("if len != 1").unwrap()
    );
    assert!(
        implementation.find("if len != 1").unwrap()
            < implementation
                .find("bpf_probe_read_user(pvalue as *const u8)")
                .unwrap()
    );
}

#[test]
fn failed_export_arguments_invalidate_older_pairing_state() {
    let source = read("crates/ebpf/src/main.rs");
    for (start, end, key) in [
        (
            "pub fn function_list_entry(ctx: ProbeContext) -> u32 {",
            "#[uretprobe]\npub fn function_list_return",
            "export_state_key(&ctx)",
        ),
        (
            "pub fn interface_list_entry(ctx: ProbeContext) -> u32 {",
            "#[uretprobe]\npub fn interface_list_return",
            "export_state_key(&ctx)",
        ),
        (
            "pub fn interface_entry(ctx: ProbeContext) -> u32 {",
            "#[uretprobe]\npub fn interface_return",
            "selection_state_key(&ctx)",
        ),
    ] {
        let entry = between(&source, start, end);
        let last_argument = entry.rfind("arg_u64(&ctx").expect("target argument read");
        let cleanup = entry[last_argument..]
            .find("discard_export_state(&key)")
            .map(|offset| last_argument + offset)
            .expect("argument failure must discard an older pairing");
        let counter = entry[last_argument..]
            .find("DISCOVERY_COUNTER_EXPORT_BOUNDED_READ_FAILURES")
            .map(|offset| last_argument + offset)
            .expect("argument failure must remain disclosed");
        assert!(entry[last_argument..cleanup].contains(key));
        assert!(
            cleanup < counter,
            "pairing cleanup must precede the refusal counter"
        );
    }
}

#[test]
fn scope_auth_layout_and_padding_are_explicit_and_initialized() {
    let source = read("crates/ebpf/src/main.rs");
    let assert_contract = |source: &str| {
        let struct_start = source
            .find("#[derive(Clone, Copy)]\n#[repr(C)]\nstruct ScopeAuth {")
            .expect("ScopeAuth must use an explicit C layout");
        let scope = between(&source[struct_start..], "struct ScopeAuth {", "\n}\n");
        let compact: String = scope
            .chars()
            .filter(|character| !character.is_whitespace())
            .collect();
        assert_eq!(
            compact, "flags:u64,tgid:u32,_pad:u32,generation_token:u64,",
            "ScopeAuth field order and widths must match the worker qword copy"
        );
        for assertion in [
            "const _: [(); 24] = [(); core::mem::size_of::<ScopeAuth>()];",
            "const _: [(); 0] = [(); core::mem::offset_of!(ScopeAuth, flags)];",
            "const _: [(); 8] = [(); core::mem::offset_of!(ScopeAuth, tgid)];",
            "const _: [(); 12] = [(); core::mem::offset_of!(ScopeAuth, _pad)];",
            "const _: [(); 16] = [(); core::mem::offset_of!(ScopeAuth, generation_token)];",
        ] {
            assert!(
                source.contains(assertion),
                "missing ScopeAuth layout assertion: {assertion}"
            );
        }
        let constructors = between(source, "fn scope_auth()", "fn scope_flags()");
        assert_eq!(
            constructors.matches("ScopeAuth {").count(),
            3,
            "scope_auth must retain all three scope constructors"
        );
        assert_eq!(
            constructors.matches("_pad: 0").count(),
            3,
            "every ScopeAuth constructor must initialize padding"
        );
    };
    assert_contract(&source);

    let missing_repr = source.replacen("#[repr(C)]\nstruct ScopeAuth", "struct ScopeAuth", 1);
    assert!(
        std::panic::catch_unwind(|| assert_contract(&missing_repr)).is_err(),
        "ScopeAuth must reject implicit Rust layout"
    );
    let missing_pad = source.replacen(
        "                _pad: 0,\n                generation_token: token,",
        "                generation_token: token,",
        1,
    );
    assert!(
        std::panic::catch_unwind(|| assert_contract(&missing_pad)).is_err(),
        "ScopeAuth must reject an omitted constructor pad initializer"
    );
}

#[test]
fn live_discovery_direct_classification_precedes_record_reservation() {
    let source = read("crates/ebpf/src/main.rs");
    let assert_contract = |source: &str| {
        let classifier = between(
            source,
            "#[inline(never)]\nfn classify_direct_interface(",
            "#[inline(never)]\nfn emit_export(",
        );
        assert!(
            !classifier.contains("reserve_discovery("),
            "direct interface classification must finish before reservation"
        );
        let classify_read = classifier
            .find("bpf_probe_read_user")
            .expect("direct classifier must resolve interface fields");
        let classify_emit = classifier
            .find("emit_export(")
            .expect("direct classifier must converge on the record emitter");
        assert!(classify_read < classify_emit);

        let listed = between(
            source,
            "pub fn interface_list_return(ctx: RetProbeContext) -> u32 {",
            "#[uprobe]\npub fn interface_entry",
        );
        listed
            .find("classify_direct_interface(")
            .expect("interface list return must call the direct classifier");
        assert!(
            !listed.contains("emit_export("),
            "interface list return must not dispatch through runtime-polymorphic emit_export"
        );
    };
    assert_contract(&source);

    let without_classifier_inline = source.replacen(
        "#[inline(never)]\nfn classify_direct_interface(",
        "fn classify_direct_interface(",
        1,
    );
    assert!(
        std::panic::catch_unwind(|| assert_contract(&without_classifier_inline)).is_err(),
        "classifier inline attribute mutation must be rejected"
    );
}

#[test]
fn live_discovery_checker_rejects_mutations_and_noncanonical_source() {
    let output = Command::new("python3")
        .args(["scripts/check-live-discovery-object.py", "--self-test"])
        .output()
        .expect("run live-discovery checker self-test");
    assert!(
        output.status.success(),
        "{}",
        String::from_utf8_lossy(&output.stderr)
    );
    let stdout = String::from_utf8_lossy(&output.stdout);
    for marker in [
        "live discovery source mutations rejected: OK",
        "live discovery object mutations rejected: OK",
        "unrelated memset positive control: OK",
    ] {
        assert!(stdout.contains(marker), "checker self-test misses {marker}");
    }
    let checker = read("scripts/check-live-discovery-object.py");
    assert!(checker.contains("[\"llvm-objdump\", \"-dr\", \"--print-imm-hex\", str(path)]"));

    let directory = tempfile::tempdir().expect("temporary checker directory");
    let manifest = directory.path().join("manifest.json");
    let rejected = Command::new("python3")
        .args([
            "scripts/check-live-discovery-object.py",
            "--write-test-manifest",
            "--source",
            "crates/ebpf/src/main.rs",
            "--variant",
            "default",
            "--output",
        ])
        .arg(&manifest)
        .output()
        .expect("reject noncanonical live-discovery source");
    assert!(!rejected.status.success());
    assert!(!manifest.exists());
}
