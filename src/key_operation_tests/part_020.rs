
/// Build, run (disposable token) and oracle-attest the current RSA
/// ledger fixture from build/runtime truth: the C source and oracle
/// are read from the tree, binaries/tokens/ledgers live in a private
/// scratch dir and are deleted afterwards. Returns the parsed ledger
/// rows. A missing prerequisite is the caller's skip decision (see
/// [`ledger_prerequisites`]); anything failing afterwards fails the
/// lane — a real boot/loader/run failure is never a skip.
fn run_rsa_ledger() -> Vec<serde_json::Value> {
    let root = std::path::PathBuf::from(env!("CARGO_MANIFEST_DIR"));
    let header = pkcs11_header_dir().expect("pkcs11.h probed present");
    let module = [
        "/usr/lib/softhsm/libsofthsm2.so",
        "/usr/lib/x86_64-linux-gnu/softhsm/libsofthsm2.so",
        "/usr/lib64/pkcs11/libsofthsm2.so",
    ]
    .into_iter()
    .find(|path| std::path::Path::new(path).is_file())
    .expect("SoftHSM module probed present");
    let scratch = std::env::temp_dir().join(format!(
        "p11scope-rsa-ledger-{}-{}",
        std::process::id(),
        SCRATCH_COUNTER.fetch_add(1, std::sync::atomic::Ordering::Relaxed)
    ));
    std::fs::create_dir_all(scratch.join("tokens")).expect("scratch tokens dir");
    std::fs::set_permissions(
        &scratch,
        std::os::unix::fs::PermissionsExt::from_mode(0o700),
    )
    .expect("scratch 0700");
    let keep_on_failure = |scratch: &std::path::Path, what: &str| -> ! {
        eprintln!("RSA ledger {what}; scratch kept at {}", scratch.display());
        panic!("RSA ledger {what}");
    };
    let conf = format!(
        "directories.tokendir = {}\nobjectstore.backend = file\nlog.level = ERROR\n",
        scratch.join("tokens").display()
    );
    std::fs::write(scratch.join("softhsm2.conf"), conf).expect("softhsm conf");
    std::fs::set_permissions(
        scratch.join("softhsm2.conf"),
        std::os::unix::fs::PermissionsExt::from_mode(0o600),
    )
    .expect("conf 0600");
    let init = std::process::Command::new("softhsm2-util")
        .args([
            "--init-token",
            "--free",
            "--label",
            "key-ledger",
            "--so-pin",
            "5678",
            "--pin",
            "1234",
        ])
        .env("SOFTHSM2_CONF", scratch.join("softhsm2.conf"))
        .output()
        .expect("spawn softhsm2-util");
    if !init.status.success() {
        keep_on_failure(&scratch, "token init failed");
    }
    let binary = scratch.join("rsa-ledger");
    let build = std::process::Command::new("gcc")
        .args([
            "-std=c11",
            "-O2",
            "-Wall",
            "-Wextra",
            "-Werror",
            "-I",
            header.to_str().unwrap(),
        ])
        .arg(root.join("tests/fixtures/key-operations/rsa-ledger.c"))
        .arg("-ldl")
        .arg("-o")
        .arg(&binary)
        .output()
        .expect("spawn gcc");
    if !build.status.success() {
        eprintln!("gcc stderr: {}", String::from_utf8_lossy(&build.stderr));
        keep_on_failure(&scratch, "fixture build failed");
    }
    // The fixture's absolute deadline bounds the run; the controller
    // owns/reaps the child and requires successful exit.
    let mut child = std::process::Command::new(&binary)
        .arg(module)
        .env("SOFTHSM2_CONF", scratch.join("softhsm2.conf"))
        .env("P11SCOPE_KEY_FIXTURE_PIN", "1234")
        .stdin(std::process::Stdio::piped())
        .stdout(std::process::Stdio::piped())
        .stderr(std::process::Stdio::piped())
        .die_with_parent()
        .spawn()
        .expect("spawn rsa-ledger");
    use std::io::Write as _;
    child
        .stdin
        .as_mut()
        .expect("fixture stdin")
        .write_all(b"GF")
        .expect("control barriers");
    let run = child.wait_with_output().expect("reap rsa-ledger");
    if !run.status.success() {
        eprintln!("fixture stderr: {}", String::from_utf8_lossy(&run.stderr));
        keep_on_failure(&scratch, "fixture run failed");
    }
    let ledger_path = scratch.join("application.jsonl");
    std::fs::write(&ledger_path, &run.stdout).expect("write ledger");
    let oracle = std::process::Command::new("python3")
        .arg(root.join("scripts/key-operation-ledger.py"))
        .arg(&ledger_path)
        .output()
        .expect("spawn ledger oracle");
    if !oracle.status.success() {
        eprintln!("oracle stderr: {}", String::from_utf8_lossy(&oracle.stderr));
        keep_on_failure(&scratch, "oracle refused the ledger");
    }
    let mut rows = Vec::new();
    for line in String::from_utf8(run.stdout)
        .expect("ledger is UTF-8")
        .lines()
    {
        rows.push(serde_json::from_str(line).expect("ledger line parses"));
    }
    std::fs::remove_dir_all(&scratch).ok();
    rows
}

/// Build, run (disposable token) and parse the keymeta size probe:
/// real SoftHSM RSA signs with their observed (mechanism, signature
/// length) pairs, one pair per observed terminal. A missing
/// prerequisite is the caller's skip decision (see
/// [`ledger_prerequisites`]); anything failing afterwards fails the
/// lane — a real boot/loader/run failure is never a skip.
fn run_size_probe() -> Vec<(u64, u64)> {
    let root = std::path::PathBuf::from(env!("CARGO_MANIFEST_DIR"));
    let header = pkcs11_header_dir().expect("pkcs11.h probed present");
    let module = [
        "/usr/lib/softhsm/libsofthsm2.so",
        "/usr/lib/x86_64-linux-gnu/softhsm/libsofthsm2.so",
        "/usr/lib64/pkcs11/libsofthsm2.so",
    ]
    .into_iter()
    .find(|path| std::path::Path::new(path).is_file())
    .expect("SoftHSM module probed present");
    let scratch = std::env::temp_dir().join(format!(
        "p11scope-size-probe-{}-{}",
        std::process::id(),
        SCRATCH_COUNTER.fetch_add(1, std::sync::atomic::Ordering::Relaxed)
    ));
    std::fs::create_dir_all(scratch.join("tokens")).expect("scratch tokens dir");
    std::fs::set_permissions(
        &scratch,
        std::os::unix::fs::PermissionsExt::from_mode(0o700),
    )
    .expect("scratch 0700");
    let keep_on_failure = |scratch: &std::path::Path, what: &str| -> ! {
        eprintln!("size probe {what}; scratch kept at {}", scratch.display());
        panic!("size probe {what}");
    };
    let conf = format!(
        "directories.tokendir = {}\nobjectstore.backend = file\nlog.level = ERROR\n",
        scratch.join("tokens").display()
    );
    std::fs::write(scratch.join("softhsm2.conf"), conf).expect("softhsm conf");
    std::fs::set_permissions(
        scratch.join("softhsm2.conf"),
        std::os::unix::fs::PermissionsExt::from_mode(0o600),
    )
    .expect("conf 0600");
    let init = std::process::Command::new("softhsm2-util")
        .args([
            "--init-token",
            "--free",
            "--label",
            "size-probe",
            "--so-pin",
            "5678",
            "--pin",
            "1234",
        ])
        .env("SOFTHSM2_CONF", scratch.join("softhsm2.conf"))
        .output()
        .expect("spawn softhsm2-util");
    if !init.status.success() {
        keep_on_failure(&scratch, "token init failed");
    }
    let binary = scratch.join("keymeta-size-probe");
    let build = std::process::Command::new("gcc")
        .args([
            "-std=c11",
            "-O2",
            "-Wall",
            "-Wextra",
            "-Werror",
            "-I",
            header.to_str().unwrap(),
        ])
        .arg(root.join("tests/fixtures/key-operations/keymeta-size-probe.c"))
        .arg("-ldl")
        .arg("-o")
        .arg(&binary)
        .output()
        .expect("spawn gcc");
    if !build.status.success() {
        eprintln!("gcc stderr: {}", String::from_utf8_lossy(&build.stderr));
        keep_on_failure(&scratch, "fixture build failed");
    }
    let run = std::process::Command::new(&binary)
        .arg(module)
        .env("SOFTHSM2_CONF", scratch.join("softhsm2.conf"))
        .env("P11SCOPE_KEY_FIXTURE_PIN", "1234")
        .output()
        .expect("run size probe");
    if !run.status.success() {
        eprintln!("probe stderr: {}", String::from_utf8_lossy(&run.stderr));
        keep_on_failure(&scratch, "fixture run failed");
    }
    let mut pairs = Vec::new();
    for line in String::from_utf8(run.stdout)
        .expect("probe output is UTF-8")
        .lines()
    {
        let row: serde_json::Value = serde_json::from_str(line).expect("probe line parses");
        assert_eq!(row["fn"].as_str(), Some("C_Sign"), "the probe signs only");
        assert_eq!(row["rv"].as_u64(), Some(0), "probe calls return OK");
        pairs.push((
            row["mechanism"].as_u64().expect("observed mechanism"),
            row["length"].as_u64().expect("observed length"),
        ));
    }
    assert!(!pairs.is_empty(), "the probe observed terminals");
    std::fs::remove_dir_all(&scratch).ok();
    pairs
}

/// Replay one ledger call through the edge in ledger order:
/// mechanisms from the fixture's fixed SHA256-RSA header shape,
/// returns verbatim, the null-output size query with OUTPUT_NULL
/// (phase-known) so it retains its machine. Returns the call's
/// fresh S1 effects.
fn replay_ledger_call(
    edge: &mut EdgeSemantics,
    sink: &mut Vec<OperationEffect>,
    call: &serde_json::Value,
) -> Vec<OperationEffect> {
    const CKM_SHA256_RSA_PKCS: u64 = 0x40;
    let name = call["fn"].as_str().unwrap();
    let rv = call["rv"].as_u64().unwrap();
    let ts = call["start_ns"].as_u64().unwrap();
    let phase = call["phase"].as_str().unwrap();
    let facts = if name.ends_with("Init") {
        assert_eq!(rv, 0, "{name} inits return OK");
        let mut facts = init(name, 7, CKM_SHA256_RSA_PKCS, ts);
        facts.rv = rv;
        facts
    } else {
        let mut facts = op(name, 7, ts);
        facts.rv = rv;
        facts.mechanism = 0;
        if phase == "query" {
            // The null-output size query: OUTPUT_NULL retains the
            // machine (a bare MECHANISM_NONE clears the output field
            // and falsely completes on the query).
            facts.capture = capture::MECHANISM_NONE | capture::OUTPUT_NULL;
        }
        facts
    };
    feed(edge, sink, &facts)
}

/// N12: the null-output size query retains its machine — no
/// completion on the query; the later real terminal completes it.
#[test]
fn key_operation_size_query_stays_active() {
    let init_call =
        serde_json::json!({"fn": "C_SignInit", "rv": 0, "start_ns": 100, "phase": "init"});
    let query = serde_json::json!({"fn": "C_Sign", "rv": 0, "start_ns": 200, "phase": "query"});
    let terminal =
        serde_json::json!({"fn": "C_Sign", "rv": 0, "start_ns": 300, "phase": "terminal"});
    let mut edge = EdgeSemantics::default();
    let mut sink = Vec::new();
    assert_eq!(
        replay_ledger_call(&mut edge, &mut sink, &init_call).len(),
        1
    );
    assert!(
        replay_ledger_call(&mut edge, &mut sink, &query).is_empty(),
        "no completion on the size query"
    );
    assert_eq!((edge.started(), edge.completed(), edge.failed()), (1, 0, 0));
    assert_eq!(
        replay_ledger_call(&mut edge, &mut sink, &terminal).len(),
        1,
        "the one real terminal lands"
    );
    assert_eq!((edge.started(), edge.completed(), edge.failed()), (1, 1, 0));
    assert_eq!(edge.orphans(), 0);
}

/// H9-§4: the installed RSA ledger is the reference population. The
/// current fixture builds, runs against a disposable SoftHSM token
/// and attests clean; its 68 API calls partition 31 sign / 24 verify
/// / 13 other with 10 sign complete, 10 verify complete and 2 verify
/// failed. Replaying every real call through S1Only reduction
/// preserves those outcomes exactly into unknown-key summaries (no
/// Joint evidence exists here, so no object facts are invented).
/// Absent build/run prerequisites skip explicitly; anything failing
/// afterwards fails the lane.
#[test]
fn key_operation_rsa_ledger_reference() {
    let mut assoc_ledger = StagingLedger::new();
    let missing = ledger_prerequisites();
    if !missing.is_empty() {
        eprintln!(
            "SKIP key_operation_rsa_ledger_reference: missing {}",
            missing.join(", ")
        );
        return;
    }
    let rows = run_rsa_ledger();
    let calls: Vec<_> = rows.iter().filter(|row| row["kind"] == "call").collect();
    assert_eq!(calls.len(), 68, "the fixture's exact API population");
    let mut sign = 0usize;
    let mut verify = 0usize;
    let mut other = 0usize;
    for call in &calls {
        let name = call["fn"].as_str().unwrap();
        if name.starts_with("C_Sign") {
            sign += 1;
        } else if name.starts_with("C_Verify") {
            verify += 1;
        } else {
            other += 1;
        }
    }
    assert_eq!((sign, verify, other), (31, 24, 13), "API family partition");
    let mut categories: std::collections::BTreeMap<u64, &str> = std::collections::BTreeMap::new();
    for row in rows
        .iter()
        .filter(|row| row["kind"] == "operation" && row["event"] == "begin")
    {
        categories.insert(
            row["operation"].as_u64().unwrap(),
            row["category"].as_str().unwrap(),
        );
    }
    let mut outcomes: std::collections::BTreeMap<(&str, &str), u64> =
        std::collections::BTreeMap::new();
    for row in rows
        .iter()
        .filter(|row| row["kind"] == "operation" && row["event"] == "end")
    {
        let number = row["operation"].as_u64().unwrap();
        let key = (categories[&number], row["outcome"].as_str().unwrap());
        *outcomes.entry(key).or_default() += 1;
    }
    assert_eq!(outcomes.get(&("sign", "completed")), Some(&10));
    assert_eq!(outcomes.get(&("verify", "completed")), Some(&10));
    assert_eq!(outcomes.get(&("verify", "failed")), Some(&2));
    assert_eq!(outcomes.len(), 3, "no other operation outcomes exist");
    let done = rows
        .iter()
        .find(|row| row["kind"] == "done")
        .expect("done row");
    assert_eq!(done["api_calls"], 68);
    assert_eq!(done["operations"]["sign"]["completed"], 10);
    assert_eq!(done["operations"]["verify"]["completed"], 10);
    assert_eq!(done["operations"]["verify"]["failed"], 2);

    // Every real call replays through S1Only reduction in ledger
    // order: mechanisms from the ledger's fixed SHA256-RSA header
    // shape, returns verbatim, the null-output size query with
    // OUTPUT_NULL (phase-known). Non-operation calls must emit
    // nothing: any S1 misclassification fails here, not silently.
    let instance =
        crate::discovery::caller_registry::instance_input::RegistryInstanceId::from_raw(7);
    let mut edge = EdgeSemantics::default();
    let mut keyuse = KeyUseReducer::new();
    let mut sink = Vec::new();
    for call in &calls {
        let name = call["fn"].as_str().unwrap();
        let phase = call["phase"].as_str().unwrap();
        let fresh = replay_ledger_call(&mut edge, &mut sink, call);
        // Exact S1 emission per phase: inits start; the first OK
        // sign/verify/final after its init ends the machine;
        // queries, retries, updates and too-small replies retain
        // the machine and emit nothing; every terminal lands once.
        let expected = if name == "C_GenerateKeyPair" {
            1
        } else if !name.starts_with("C_Sign") && !name.starts_with("C_Verify") {
            0
        } else {
            match phase {
                "init" | "terminal" => 1,
                "query" | "update" | "too_small" => 0,
                other => panic!("unknown ledger phase {other}"),
            }
        };
        assert_eq!(fresh.len(), expected, "{name} ({phase}) S1 emission");
        for effect in &fresh {
            keyuse.observe_effect_from_stage(instance, effect, Some(&mut assoc_ledger), None, None);
        }
    }
    assert_eq!(
        (edge.started(), edge.completed(), edge.failed()),
        (23, 21, 2)
    );
    assert_eq!(
        edge.orphans(),
        0,
        "no false completion strands the retry or the terminal"
    );

    let s1only = JointStaging::select_s1_only();
    let model = JointScene::new().model.project();
    let committed = commit(1, &[&s1only], &model, &keyuse);
    // Ruled contract: retained rows with no live Joint feed report
    // partial with the named live_joint_feed_absent reason, never
    // unavailable (owner "data always" + "partial, never stop").
    assert_eq!(committed.status, ObsStatus::Partial);
    assert_eq!(committed.reason, "live_joint_feed_absent");
    assert!(committed.key_operations.is_empty(), "S1Only proves no rows");
    assert!(committed.objects.is_empty() && committed.sessions.is_empty());
    let mut summaries: Vec<_> = committed
        .unknown_key_operations
        .iter()
        .map(|row| (row.category, row.reason, row.completed, row.failed))
        .collect();
    summaries.sort();
    assert_eq!(
        summaries,
        vec![
            ("generate_key_pair", "not_applicable", 1, 0),
            ("sign", "unbound", 10, 0),
            ("verify", "unbound", 10, 2),
        ],
        "the fixture's exact outcomes survive S1Only reduction"
    );
}

/// N7: every terminal uses pre-reserved storage: closes of
/// admitted, receipt-less and refused associations, orphan ends and
/// refused directs allocate nothing (starts reserve; terminals
/// move within reserved buckets and fixed summaries).
#[test]
fn key_operation_terminals_allocate_nothing() {
    let mut assoc_ledger = StagingLedger::new();
    use crate::discovery::caller_registry::instance_input::RegistryInstanceId;
    use crate::test_alloc::count_allocs_during;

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

    // Proved close: reserved bucket, fixed outcome.
    let mut keyuse = KeyUseReducer::with_capacity(1);
    keyuse.observe_effect_from_stage(
        RegistryInstanceId::from_raw(0),
        &start,
        Some(&mut assoc_ledger),
        None,
        None,
    );
    let ((), blocks, bytes) = count_allocs_during(|| {
        keyuse.observe_effect_from_stage(
            RegistryInstanceId::from_raw(0),
            &end,
            Some(&mut assoc_ledger),
            None,
            None,
        );
    });
    assert_eq!((blocks, bytes), (0, 0), "proved close allocates nothing");
    // Refused close: fixed summary, counted scalar.
    keyuse.observe_effect_from_stage(
        RegistryInstanceId::from_raw(1),
        &start,
        Some(&mut assoc_ledger),
        None,
        None,
    );
    let ((), blocks, bytes) = count_allocs_during(|| {
        keyuse.observe_effect_from_stage(
            RegistryInstanceId::from_raw(1),
            &end,
            Some(&mut assoc_ledger),
            None,
            None,
        );
    });
    assert_eq!((blocks, bytes), (0, 0), "refused close allocates nothing");
    // Receipt-less close: fixed summary, explicit evidence.
    let mut edge = EdgeSemantics::default();
    let mut bare = KeyUseReducer::with_capacity(1);
    let mut bare_sink = Vec::new();
    let c = init("C_SignInit", 7, RSA_PKCS, 100);
    feed(&mut edge, &mut bare_sink, &c);
    for effect in bare_sink.clone() {
        bare.observe_effect_from_stage(
            RegistryInstanceId::from_raw(0),
            &effect,
            Some(&mut assoc_ledger),
            None,
            None,
        );
    }
    let c = op("C_Sign", 7, 200);
    let terms = feed(&mut edge, &mut bare_sink, &c);
    let ((), blocks, bytes) = count_allocs_during(|| {
        bare.observe_effect_from_stage(
            RegistryInstanceId::from_raw(0),
            &terms[0],
            Some(&mut assoc_ledger),
            None,
            None,
        );
    });
    assert_eq!(
        (blocks, bytes),
        (0, 0),
        "receipt-less close allocates nothing"
    );
    // Orphan end and refused direct: fixed summaries only.
    let mut orphan = KeyUseReducer::with_capacity(1);
    let ((), blocks, bytes) = count_allocs_during(|| {
        orphan.observe_effect_from_stage(
            RegistryInstanceId::from_raw(9),
            &end,
            Some(&mut assoc_ledger),
            None,
            None,
        );
    });
    assert_eq!((blocks, bytes), (0, 0), "orphan end allocates nothing");
    let wrap = ShapedS1 {
        input0: Some((CREATED_KEY, 1)),
        input1: Some((CREATED_KEY, 1)),
        ..ShapedS1::shaped("C_WrapKey", CkRv::OK.0, RSA_PKCS, init_capture())
    };
    let mut wrap_sink = Vec::new();
    drive_quantum(
        &mut scene,
        &mut staging,
        &mut joint,
        &mut KeyUseReducer::new(),
        &mut wrap_sink,
        &wrap,
    );
    let direct = wrap_sink
        .iter()
        .find(|effect| matches!(effect, OperationEffect::DirectCompleted { .. }))
        .cloned()
        .expect("wrap direct");
    let mut full = KeyUseReducer::with_capacity(0);
    let ((), blocks, bytes) = count_allocs_during(|| {
        full.observe_effect_from_stage(
            RegistryInstanceId::from_raw(0),
            &direct,
            Some(&mut assoc_ledger),
            None,
            None,
        );
    });
    assert_eq!((blocks, bytes), (0, 0), "refused direct allocates nothing");
    assert_eq!(full.evidence().rows_refused, 1);
}

/// N7/H9-§91/§93: retained/live/peak memory stays bounded across
/// useful updates and churn. One pipeline (model, staging, S1 join,
/// key-use reducer, publisher, emitter) serves an updates phase on a
/// working key set and a churn phase on fresh keys; per-component
/// structural occupancy plus allocator live/peak prove the envelope:
/// fixed structures stay flat, history grows only per retained
/// bucket, steady-state emission retains nothing.
#[test]
fn key_operation_allocation_pressure_is_bounded_across_passes() {
    use crate::test_alloc::{armed_requested_snapshot, requested_peak_during};

    const WORKING_KEYS: u64 = 4;
    const UPDATE_USES: u64 = 4;
    const CHURN_KEYS: u64 = 24;

    fn word_quantum(name: &'static str, word: u64) -> ShapedS1 {
        let (mechanism, capture) = match name {
            "C_SignInit" => (RSA_PKCS, init_capture()),
            "C_Sign" => (0, op_capture()),
            _ => (0, 0),
        };
        let mut shaped = ShapedS1::shaped(name, CkRv::OK.0, mechanism, capture);
        match name {
            "C_CreateObject" => shaped.result = Some(word),
            "C_SignInit" | "C_Sign" | "C_DestroyObject" | "C_GetAttributeValue" => {
                shaped.input0 = Some((word, 1));
            }
            other => panic!("unexpected quantum {other}"),
        }
        shaped
    }
    fn label_quantum(word: u64) -> ShapedS1 {
        ShapedS1 {
            getattr_cells: vec![(1u8, 1u8, 3u16), (2u8, 1u8, 0u16), (5u8, 1u8, 2048u16)],
            ..word_quantum("C_GetAttributeValue", word)
        }
    }
    #[allow(clippy::too_many_arguments)]
    fn drive_cycle(
        scene: &mut JointScene,
        staging: &mut JointStaging,
        joint: &mut EdgeSemantics,
        keyuse: &mut KeyUseReducer,
        quanta: &[ShapedS1],
    ) {
        let mut sink = Vec::new();
        for quantum in quanta {
            drive_quantum(scene, staging, joint, keyuse, &mut sink, quantum);
        }
    }

    #[derive(Debug)]
    struct PhaseFootprint {
        model_objects: usize,
        model_pending: usize,
        staged: usize,
        joint_started: u64,
        joint_completed: u64,
        aggregates: usize,
        open: usize,
        refused: usize,
        unknown_live: usize,
        emitter_tracked: usize,
        published_rows: usize,
    }
    impl PhaseFootprint {
        #[allow(clippy::too_many_arguments)]
        fn capture(
            scene: &JointScene,
            staging: &JointStaging,
            joint: &EdgeSemantics,
            keyuse: &KeyUseReducer,
            emitter: &KeyOperationEmitter,
            committed: &crate::key_operation_projection::ObjectObservations,
        ) -> Self {
            Self {
                model_objects: scene.model.project().objects.len(),
                model_pending: scene.model.project().usage.pending_calls,
                staged: staging.staged_len(),
                joint_started: joint.started(),
                joint_completed: joint.completed(),
                aggregates: keyuse.aggregates().len(),
                open: keyuse.open().len(),
                refused: keyuse.refused_opens().len(),
                unknown_live: committed.unknown_key_operations.len(),
                emitter_tracked: emitter.tracked(),
                published_rows: committed.objects.len()
                    + committed.key_operations.len()
                    + committed.unknown_key_operations.len(),
            }
        }
    }

    let dir = private_tempdir();
    let (pipeline, peak) = requested_peak_during(|| {
        let mut scene = JointScene::new();
        let bootstrap = scene.bootstrap();
        let mut staging = JointStaging::select_joint(Some(&bootstrap));
        let mut joint = EdgeSemantics::default();
        let mut keyuse = KeyUseReducer::new();
        let path = dir.path().join("events.jsonl");
        let mut writer = EventWriter::create(&path, 8 << 20, 10).unwrap();
        let mut emitter = KeyOperationEmitter::new();
        let mut revision = 0u64;
        // Phase A: useful updates on a working set — repeated uses
        // share eight buckets.
        for key in 0..WORKING_KEYS {
            let word = 0xB000_0000_0000_0000 + key;
            drive_cycle(
                &mut scene,
                &mut staging,
                &mut joint,
                &mut keyuse,
                &[word_quantum("C_CreateObject", word), label_quantum(word)],
            );
        }
        for use_number in 0..UPDATE_USES {
            let word = 0xB000_0000_0000_0000 + (use_number % WORKING_KEYS);
            drive_cycle(
                &mut scene,
                &mut staging,
                &mut joint,
                &mut keyuse,
                &[
                    word_quantum("C_SignInit", word),
                    word_quantum("C_Sign", word),
                ],
            );
        }
        revision += 1;
        let committed = commit(revision, &[&staging], &scene.model.project(), &keyuse);
        emitter
            .emit(&mut writer, &committed, revision * 1_000)
            .unwrap();
        let phase_a =
            PhaseFootprint::capture(&scene, &staging, &joint, &keyuse, &emitter, &committed);
        let live_a = armed_requested_snapshot();
        drop(committed);
        // Phase B: churn — every cycle mints, labels, uses and
        // retires a fresh key.
        for key in 0..CHURN_KEYS {
            let word = 0xC000_0000_0000_0000 + key;
            drive_cycle(
                &mut scene,
                &mut staging,
                &mut joint,
                &mut keyuse,
                &[
                    word_quantum("C_CreateObject", word),
                    label_quantum(word),
                    word_quantum("C_SignInit", word),
                    word_quantum("C_Sign", word),
                    word_quantum("C_DestroyObject", word),
                ],
            );
        }
        revision += 1;
        let committed = commit(revision, &[&staging], &scene.model.project(), &keyuse);
        emitter
            .emit(&mut writer, &committed, revision * 1_000)
            .unwrap();
        let phase_b =
            PhaseFootprint::capture(&scene, &staging, &joint, &keyuse, &emitter, &committed);
        let live_b = armed_requested_snapshot();
        drop(committed);
        (
            (phase_a, live_a, phase_b, live_b),
            scene,
            staging,
            keyuse,
            emitter,
            writer,
        )
    });
    let ((phase_a, live_a, phase_b, live_b), scene, staging, keyuse, mut emitter, mut writer) =
        pipeline;
    eprintln!("phase A: {phase_a:?} live {live_a:?}");
    eprintln!("phase B: {phase_b:?} live {live_b:?}");
    eprintln!("pipeline peak: {peak:?}");

    // The tracker saw everything (no overflow, no failure).
    assert!(!peak.incomplete, "complete allocation report");
    assert_eq!(peak.failed_requests, 0);
    assert!(!live_a.incomplete && !live_b.incomplete);

    // Structural occupancy: exact per-component retention.
    assert_eq!(phase_a.aggregates, WORKING_KEYS as usize);
    assert_eq!(phase_a.model_objects, WORKING_KEYS as usize);
    let buckets = WORKING_KEYS as usize + CHURN_KEYS as usize;
    assert_eq!(phase_b.aggregates, buckets, "one bucket per churned key");
    assert_eq!(
        phase_b.model_objects, buckets,
        "retired views retained under cap"
    );
    assert_eq!(phase_b.staged, 0, "every quantum replayed");
    assert!(phase_b.model_pending <= 2, "settled calls prune");
    assert_eq!(phase_b.open, 0);
    assert_eq!(phase_b.refused, 0);
    assert_eq!(phase_b.joint_started, UPDATE_USES + CHURN_KEYS);
    assert_eq!(phase_b.joint_completed, UPDATE_USES + CHURN_KEYS);
    assert_eq!(
        phase_b.emitter_tracked, phase_b.published_rows,
        "tracking bounded by the live publication"
    );
    // Scenario-local envelope, not the bucket count: this churn
    // scene names no nested terminal, so at most the 23 categories
    // times the six ordinary reasons (138) can go live. The full
    // reducer vocabulary is UNKNOWN_BUCKETS (23 times seven, 161).
    assert!(phase_b.unknown_live <= 138, "fixed summaries stay fixed");

    // Live/peak envelope: churn grows only per retained bucket.
    assert!(
        live_b.live_bytes >= live_a.live_bytes,
        "history accumulates"
    );
    let growth = live_b.live_bytes - live_a.live_bytes;
    assert!(
        growth <= CHURN_KEYS as usize * 4096,
        "churn growth {growth} within per-bucket envelope"
    );
    assert!(peak.peak_bytes <= 8 << 20, "pipeline peak {:?}", peak);

    // Publisher isolation: one retained commit of churned state.
    let (committed, published) =
        requested_peak_during(|| commit(9_999, &[&staging], &scene.model.project(), &keyuse));
    eprintln!("publisher retained: {published:?}");
    assert!(!published.incomplete);
    assert!(
        published.live_bytes <= 256 << 10,
        "commit retains {:?}",
        published
    );
    // Emitter isolation: a steady-state pass retains nothing; a
    // changed row retains only its digest.
    let steady = requested_peak_during(|| {
        emitter.emit(&mut writer, &committed, 9_999_000).unwrap();
    })
    .1;
    assert_eq!(
        (steady.live_blocks, steady.live_bytes),
        (0, 0),
        "steady-state emission retains nothing"
    );
}

// ==================== N1: guarded Joint delivery ====================

use crate::attach::capture::NativeDomainId;
use crate::discovery::caller_registry::instance_input::{
    AdmittedInstance, AdmittedInstanceCall, InstanceKey, RegistryInstanceId,
};
use crate::discovery::caller_registry::{CallerId, CallerRegistry, ModuleKey};
use crate::discovery::instances::InstanceId;

/// One guarded-path scene: a real H8 joint scene plus a standalone
/// registry with one scripted module edge. Registrations take ids
/// 0, 1, ... in order.
struct GuardedScene {
    scene: JointScene,
    registry: CallerRegistry,
    domain: NativeDomainId,
    caller: CallerId,
    module: ModuleKey,
    next_id: u32,
}
