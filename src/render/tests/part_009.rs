
/// Unattributed twin: a whole-admitted forwarding layer (counter/broad
/// policy: no gap at all) whose row ownership was not proven (null
/// module) still leaves the logical total once — the deciding
/// admission class marks the layer, and the attach target's file
/// identity places the row at it.
#[test]
fn unresolved_forwarding_rows_leave_logical_totals_once() {
    let mut layer = discovered_fixture();
    layer.id = ModuleId(7);
    layer.admission_class = Some("closure_array");
    layer.dev = (8, 1);
    layer.ino = 71;
    layer.path = "/opt/libforward.so".into();
    let mut backend = discovered_fixture();
    backend.id = ModuleId(8);
    backend.admission_class = Some("corroborated");
    backend.ino = 82;
    backend.path = "/opt/libbackend.so".into();
    let mut outer = report("unknown#3", 500, 0, false);
    outer.module = None;
    outer.module_unresolved = true;
    outer.target_object = Some(crate::plan::TargetObject {
        dev: (8, 1),
        ino: 71,
        sha256: None,
    });
    let mut inner = report("C_Sign", 744, 0, false);
    inner.module = Some(ModuleId(8));
    let mut ev = evidence();
    ev.discovery.modules = vec![layer, backend];
    assert!(ev.discovery.modules_skipped.is_empty());
    ev.verdict();
    let text = scope_summary("pid", &[outer.clone(), inner.clone()], &ev);
    assert!(
        text.contains("744 completed calls;"),
        "unattributed forwarding rows leave the logical headline once: {text}"
    );
    assert!(
        text.contains("forwarding-layer calls"),
        "unattributed forwarding activity stays visible per layer: {text}"
    );
    let document = json(&[outer, inner], &ev, &capture_fixture(), false);
    let functions = document["functions"].as_array().unwrap();
    let outer_json = functions
        .iter()
        .find(|row| row["calls"] == 500)
        .expect("forwarding row present");
    assert_eq!(outer_json["forwarding_layer"], true);
    assert_eq!(document["layer_totals"]["logical"]["calls"], 744);
    assert_eq!(document["layer_totals"]["forwarding"]["calls"], 500);
    // Negative control: the same unattributed row aimed at another
    // file stays logical — the file-identity match decides.
    let mut elsewhere = report("unknown#3", 500, 0, false);
    elsewhere.module = None;
    elsewhere.module_unresolved = true;
    elsewhere.target_object = Some(crate::plan::TargetObject {
        dev: (8, 1),
        ino: 999,
        sha256: None,
    });
    let mut direct = report("C_Sign", 744, 0, false);
    direct.module = Some(ModuleId(8));
    let control = json(&[elsewhere, direct], &ev, &capture_fixture(), false);
    assert_eq!(control["layer_totals"]["logical"]["calls"], 1244);
    assert_eq!(control["layer_totals"]["forwarding"]["calls"], 0);
}

/// Live pause/counter shape: a class-marked whole-admitted forwarding
/// layer with attributed rows and no gap. The halves compose through
/// `row_is_forwarding`, but the exact live shape deserves one pin.
#[test]
fn class_marked_attributed_rows_without_gap_count_logical_once() {
    let mut layer = discovered_fixture();
    layer.id = ModuleId(7);
    layer.admission_class = Some("closure_array");
    layer.ino = 71;
    layer.path = "/opt/libforward.so".into();
    let mut backend = discovered_fixture();
    backend.id = ModuleId(8);
    backend.admission_class = Some("corroborated");
    backend.ino = 82;
    backend.path = "/opt/libbackend.so".into();
    let mut outer = report("C_Sign", 500, 0, false);
    outer.module = Some(ModuleId(7));
    let mut inner = report("C_Sign", 744, 0, false);
    inner.module = Some(ModuleId(8));
    let mut ev = evidence();
    ev.discovery.modules = vec![layer, backend];
    assert!(ev.discovery.modules_skipped.is_empty());
    ev.verdict();
    let text = scope_summary("pid", &[outer.clone(), inner.clone()], &ev);
    assert!(
        text.contains("744 completed calls;"),
        "class-marked attributed rows count logical once: {text}"
    );
    assert!(
        !text.contains("1244 completed calls;"),
        "headline must not sum both layers: {text}"
    );
    assert!(
        text.contains("/opt/libforward.so")
            && text.contains("500")
            && text.contains("forwarding"),
        "forwarding layer shown separately: {text}"
    );
    let document = json(&[outer, inner], &ev, &capture_fixture(), false);
    let functions = document["functions"].as_array().unwrap();
    let outer_json = functions
        .iter()
        .find(|row| row["calls"] == 500)
        .expect("forwarding row present");
    let inner_json = functions
        .iter()
        .find(|row| row["calls"] == 744)
        .expect("provider row present");
    assert_eq!(outer_json["forwarding_layer"], true);
    assert_eq!(inner_json["forwarding_layer"], false);
    assert_eq!(document["layer_totals"]["logical"]["calls"], 744);
    assert_eq!(document["layer_totals"]["forwarding"]["calls"], 500);
}

/// A refused closure array marks forwarding by its refusal reason alone
/// (no class, no prefix gap): the `is_closure_array_refusal` arm of
/// `forwarding_module_ids`. Refused modules hold no rows in production,
/// so this is rebuild-history defense; the pin keeps the arm honest.
#[test]
fn refused_closure_array_marks_forwarding_by_reason_alone() {
    let mut layer = discovered_fixture();
    layer.id = ModuleId(7);
    layer.admission_class = None;
    layer.ino = 71;
    layer.path = "/opt/libforward.so".into();
    let mut backend = discovered_fixture();
    backend.id = ModuleId(8);
    backend.admission_class = Some("corroborated");
    backend.ino = 82;
    backend.path = "/opt/libbackend.so".into();
    let mut outer = report("C_Sign", 500, 0, false);
    outer.module = Some(ModuleId(7));
    let mut inner = report("C_Sign", 744, 0, false);
    inner.module = Some(ModuleId(8));
    let mut ev = evidence();
    ev.discovery.modules = vec![layer, backend];
    ev.discovery.modules_skipped.push(SkippedOut {
        name: "/opt/libforward.so".into(),
        reason: format!(
            "module needs 5966 more; only 512 attach slots are available - refusing to attach a prefix of its 67 lookalike function tables {}",
            crate::plan::CLOSURE_ARRAY_NOTE_WHOLE
        ),
    });
    ev.verdict();
    let document = json(&[outer, inner], &ev, &capture_fixture(), false);
    assert_eq!(document["layer_totals"]["logical"]["calls"], 744);
    assert_eq!(document["layer_totals"]["forwarding"]["calls"], 500);
    let functions = document["functions"].as_array().unwrap();
    let outer_json = functions
        .iter()
        .find(|row| row["calls"] == 500)
        .expect("forwarding row present");
    assert_eq!(outer_json["forwarding_layer"], true);
}

/// The forwarding line states the counting rule honestly: provider
/// totals, self-answered layer calls kept in the forwarding line,
/// and per-provider counting of multi-provider layer calls — not an
/// exactness claim the code does not have.
#[test]
fn forwarding_line_states_the_counting_rule() {
    let mut layer = discovered_fixture();
    layer.id = ModuleId(7);
    layer.admission_class = Some("closure_array");
    layer.path = "/opt/libforward.so".into();
    let mut backend = discovered_fixture();
    backend.id = ModuleId(8);
    backend.admission_class = Some("corroborated");
    backend.path = "/opt/libbackend.so".into();
    let mut outer = report("C_Sign", 500, 0, false);
    outer.module = Some(ModuleId(7));
    let mut inner = report("C_Sign", 744, 0, false);
    inner.module = Some(ModuleId(8));
    let mut ev = evidence();
    ev.discovery.modules = vec![layer, backend];
    ev.verdict();
    let text = scope_summary("pid", &[outer, inner], &ev);
    assert!(
        text.contains(
            "The totals above count calls at the attached providers; \
             calls a layer answered itself or forwarded to a provider that was not attached, \
             including its errors, appear only here, \
             and a layer call that reaches several providers counts at each."
        ),
        "honest counting rule stated: {text}"
    );
    assert!(
        !text
            .contains("Each forwarding-layer call is counted at the provider it forwards into"),
        "no exactness claim beyond the code: {text}"
    );
    assert!(
        !text.contains("contains one provider call on the same thread"),
        "no structural nesting claim: {text}"
    );
}

/// Remote-client shape: a closure-array forwarding layer is the only
/// observation point — no watched provider below it. The split needs
/// an active provider, so the layer's calls stay in the headline
/// totals everywhere (text, live, metrics and profile JSON) and no
/// forwarding line prints.
#[test]
fn lone_forwarding_layer_keeps_its_calls_in_the_totals() {
    let mut layer = discovered_fixture();
    layer.id = ModuleId(7);
    layer.admission_class = Some("closure_array");
    layer.ino = 71;
    layer.path = "/opt/libforward.so".into();
    let mut row = report("C_Sign", 22, 0, false);
    row.module = Some(ModuleId(7));
    let mut ev = evidence();
    ev.discovery.modules = vec![layer];
    ev.discovery.modules_skipped.push(SkippedOut {
        name: "/opt/libforward.so".into(),
        reason: "3 of 64 template tables attached; calls through the others are not counted (closure_prefix)"
            .into(),
    });
    ev.verdict();
    let text = scope_summary("pid", &[row.clone()], &ev);
    assert!(
        text.contains("22 completed calls;"),
        "a lone layer stays in the headline totals: {text}"
    );
    assert!(
        !text.contains("Forwarding layers counted separately"),
        "no forwarding line without an active provider: {text}"
    );
    let mechanisms: BTreeMap<u64, crate::semantics::MechStat> = BTreeMap::new();
    let out = live_scoped(
        &[row.clone()],
        &ev,
        Duration::ZERO,
        "/opt/p11.so",
        "profile",
        CapturePolicy::Allowlisted,
        "pid",
        &mechanisms,
    );
    assert!(
        !out.contains("(forwarding layer)"),
        "a lone layer carries no live marker: {out}"
    );
    let document = json(&[row.clone()], &ev, &capture_fixture(), false);
    assert_eq!(document["layer_totals"]["logical"]["calls"], 22);
    assert_eq!(document["layer_totals"]["forwarding"]["calls"], 0);
    let functions = document["functions"].as_array().unwrap();
    assert_eq!(functions.len(), 1);
    assert_eq!(functions[0]["forwarding_layer"], false);
    let profile = profile_json(
        &[row],
        VersionedEvidence::wrap(&ev),
        &state_fixture(),
        &capture_fixture(),
        false,
    );
    assert_eq!(profile["layer_totals"]["logical"]["calls"], 22);
    assert_eq!(profile["layer_totals"]["forwarding"]["calls"], 0);
    let functions = profile["functions"].as_array().unwrap();
    assert_eq!(functions[0]["forwarding_layer"], false);
}

/// A provider attached but quiet (no calls, errors or in-flight
/// rows) beside an active layer: exclusion needs an *active*
/// provider, so the layer's calls stay logical.
#[test]
fn quiet_provider_beside_active_layer_keeps_layer_calls_logical() {
    let mut layer = discovered_fixture();
    layer.id = ModuleId(7);
    layer.admission_class = Some("closure_array");
    layer.ino = 71;
    layer.path = "/opt/libforward.so".into();
    let mut backend = discovered_fixture();
    backend.id = ModuleId(8);
    backend.admission_class = Some("corroborated");
    backend.ino = 82;
    backend.path = "/opt/libbackend.so".into();
    let mut outer = report("C_Sign", 695, 0, false);
    outer.module = Some(ModuleId(7));
    let mut quiet = report("C_Sign", 0, 0, false);
    quiet.module = Some(ModuleId(8));
    let mut ev = evidence();
    ev.discovery.modules = vec![layer, backend];
    ev.verdict();
    let text = scope_summary("pid", &[outer.clone(), quiet.clone()], &ev);
    assert!(
        text.contains("695 completed calls;"),
        "a quiet provider keeps the layer logical: {text}"
    );
    assert!(
        !text.contains("Forwarding layers counted separately"),
        "no forwarding line without an active provider: {text}"
    );
    let document = json(&[outer, quiet], &ev, &capture_fixture(), false);
    assert_eq!(document["layer_totals"]["logical"]["calls"], 695);
    assert_eq!(document["layer_totals"]["forwarding"]["calls"], 0);
}

/// A provider row with errors but no completed calls still proves an
/// active provider below the layer: the split stays on and the
/// provider errors stay in the logical totals.
#[test]
fn provider_errors_alone_keep_the_forwarding_split() {
    let mut layer = discovered_fixture();
    layer.id = ModuleId(7);
    layer.admission_class = Some("closure_array");
    layer.ino = 71;
    layer.path = "/opt/libforward.so".into();
    let mut backend = discovered_fixture();
    backend.id = ModuleId(8);
    backend.admission_class = Some("corroborated");
    backend.ino = 82;
    backend.path = "/opt/libbackend.so".into();
    let mut outer = report("C_Sign", 500, 0, false);
    outer.module = Some(ModuleId(7));
    let mut errored = report("C_Sign", 0, 0, false);
    errored.module = Some(ModuleId(8));
    errored.errors = 3;
    let mut ev = evidence();
    ev.discovery.modules = vec![layer, backend];
    ev.verdict();
    let text = scope_summary("pid", &[outer.clone(), errored.clone()], &ev);
    assert!(
        text.contains("0 completed calls; 3 returned errors;"),
        "provider errors stay logical while the layer splits out: {text}"
    );
    assert!(
        text.contains("Forwarding layers counted separately"),
        "an erroring provider keeps the split: {text}"
    );
    let document = json(&[outer, errored], &ev, &capture_fixture(), false);
    assert_eq!(document["layer_totals"]["logical"]["calls"], 0);
    assert_eq!(document["layer_totals"]["logical"]["errors"], 3);
    assert_eq!(document["layer_totals"]["forwarding"]["calls"], 500);
}

/// A provider row with in-flight entries but no completed calls or
/// errors still proves an active provider below the layer: the split
/// stays on (kills M3, which drops the in-flight arm of the gate).
#[test]
fn provider_in_flight_alone_keeps_the_forwarding_split() {
    let mut layer = discovered_fixture();
    layer.id = ModuleId(7);
    layer.admission_class = Some("closure_array");
    layer.ino = 71;
    layer.path = "/opt/libforward.so".into();
    let mut backend = discovered_fixture();
    backend.id = ModuleId(8);
    backend.admission_class = Some("corroborated");
    backend.ino = 82;
    backend.path = "/opt/libbackend.so".into();
    let mut outer = report("C_Sign", 500, 0, false);
    outer.module = Some(ModuleId(7));
    let mut open = report("C_Sign", 0, 2, false);
    open.module = Some(ModuleId(8));
    let mut ev = evidence();
    ev.discovery.modules = vec![layer, backend];
    ev.verdict();
    let text = scope_summary("pid", &[outer.clone(), open.clone()], &ev);
    assert!(
        text.contains(
            "0 completed calls; 0 returned errors; 2 entries without an observed return."
        ),
        "provider in-flight stays logical while the layer splits out: {text}"
    );
    assert!(
        text.contains("Forwarding layers counted separately"),
        "an in-flight-only provider keeps the split: {text}"
    );
    let document = json(&[outer, open], &ev, &capture_fixture(), false);
    assert_eq!(document["layer_totals"]["logical"]["calls"], 0);
    assert_eq!(document["layer_totals"]["logical"]["in_flight"], 2);
    assert_eq!(document["layer_totals"]["forwarding"]["calls"], 500);
}

/// P1 shape (controller ruling): a forwarding layer beside a refused
/// backend and an unrelated active provider. The gate sees the
/// unrelated 2 calls, but the refused backend keeps the layer logical:
/// a disclosed overcount (697) beats hiding the app's 695 calls.
#[test]
fn refused_backend_keeps_layer_calls_logical() {
    let mut layer = discovered_fixture();
    layer.id = ModuleId(7);
    layer.admission_class = Some("closure_array");
    layer.ino = 71;
    layer.path = "/opt/libforward.so".into();
    let mut unrelated = discovered_fixture();
    unrelated.id = ModuleId(9);
    unrelated.admission_class = Some("corroborated");
    unrelated.ino = 93;
    unrelated.path = "/opt/libunrelated.so".into();
    let mut outer = report("C_Sign", 695, 0, false);
    outer.module = Some(ModuleId(7));
    let mut other = report("C_Initialize", 2, 0, false);
    other.module = Some(ModuleId(9));
    let mut ev = evidence();
    ev.discovery.modules = vec![layer, unrelated];
    ev.discovery.modules_skipped.push(SkippedOut {
        name: "/opt/libbackend.so".into(),
        reason: "module needs 100 more; only 512 attach slots are available; 412 are in use \
             (412 active, 0 retired) - refusing to attach a prefix; to capture one provider, \
             name it with --module <path>; to free slots, exclude an unneeded module with \
             --exclude-module <name>"
            .into(),
    });
    ev.verdict();
    assert_eq!(ev.completeness, "PARTIAL");
    let text = scope_summary("pid", &[outer.clone(), other.clone()], &ev);
    assert!(
        text.contains("697 completed calls;"),
        "a refused backend keeps the layer logical (disclosed overcount): {text}"
    );
    assert!(
        !text.contains("Forwarding layers counted separately"),
        "no forwarding line when the backend is refused: {text}"
    );
    assert!(
        text.contains("/opt/libbackend.so: not attached - "),
        "the refused backend is still named as a gap: {text}"
    );
    let document = json(&[outer, other], &ev, &capture_fixture(), false);
    assert_eq!(document["layer_totals"]["logical"]["calls"], 697);
    assert_eq!(document["layer_totals"]["forwarding"]["calls"], 0);
    let functions = document["functions"].as_array().unwrap();
    assert!(
        functions.iter().all(|row| row["forwarding_layer"] == false),
        "no row splits when the backend is refused: {document}"
    );
}

/// P2 shape: an unattributed backend row does not activate the gate —
/// the layer stays logical and the total double-counts (1000) with the
/// ownership gap naming the 500. Disclosed, not hidden.
#[test]
fn unattributed_backend_rows_keep_the_layer_logical() {
    let mut layer = discovered_fixture();
    layer.id = ModuleId(7);
    layer.admission_class = Some("closure_array");
    layer.dev = (8, 1);
    layer.ino = 71;
    layer.path = "/opt/libforward.so".into();
    let mut backend = discovered_fixture();
    backend.id = ModuleId(8);
    backend.admission_class = Some("corroborated");
    backend.dev = (8, 1);
    backend.ino = 82;
    backend.path = "/opt/libbackend.so".into();
    let mut outer = report("C_Sign", 500, 0, false);
    outer.module = Some(ModuleId(7));
    let mut stray = report("unknown#3", 500, 0, false);
    stray.module = None;
    stray.module_unresolved = true;
    stray.target_object = Some(crate::plan::TargetObject {
        dev: (8, 1),
        ino: 82,
        sha256: None,
    });
    let mut ev = evidence();
    ev.discovery.modules = vec![layer, backend];
    assert!(ev.discovery.modules_skipped.is_empty());
    ev.verdict();
    assert_eq!(ev.completeness, "COMPLETE");
    let text = scope_summary("pid", &[outer.clone(), stray.clone()], &ev);
    assert!(
        text.contains("1000 completed calls;"),
        "an unattributed backend keeps the layer logical (disclosed double count): {text}"
    );
    assert!(
        !text.contains("Forwarding layers counted separately"),
        "no split without an attributed provider row: {text}"
    );
    // Owner-gap lines are verbose-only; concise keeps the headline above.
    let verbose_text = scope_summary_with_verbosity(
        "pid",
        &[outer.clone(), stray.clone()],
        &ev,
        crate::cli::TextVerbosity::Verbose,
    );
    assert!(
        verbose_text.contains("\n500 completed calls have unresolved module ownership.\n"),
        "the ownership gap names the unattributed share: {verbose_text}"
    );
    let document = json(&[outer, stray], &ev, &capture_fixture(), false);
    assert_eq!(document["layer_totals"]["logical"]["calls"], 1000);
    assert_eq!(document["layer_totals"]["forwarding"]["calls"], 0);
}

/// P3 shape: a lone layer with an attributed row and an unresolved stub
/// matched by file identity stays fully logical (44/0) — the file match
/// never splits without an active provider.
#[test]
fn lone_layer_attributed_and_identity_matched_rows_stay_logical() {
    let mut layer = discovered_fixture();
    layer.id = ModuleId(7);
    layer.admission_class = Some("closure_array");
    layer.dev = (8, 1);
    layer.ino = 71;
    layer.path = "/opt/libforward.so".into();
    let mut named = report("C_Sign", 22, 0, false);
    named.module = Some(ModuleId(7));
    let mut stub = report("unknown#3", 22, 0, false);
    stub.module = None;
    stub.module_unresolved = true;
    stub.target_object = Some(crate::plan::TargetObject {
        dev: (8, 1),
        ino: 71,
        sha256: None,
    });
    let mut ev = evidence();
    ev.discovery.modules = vec![layer];
    ev.discovery.modules_skipped.push(SkippedOut {
        name: "/opt/libforward.so".into(),
        reason: "3 of 64 template tables attached; calls through the others are not counted (closure_prefix)"
            .into(),
    });
    ev.verdict();
    let text = scope_summary("pid", &[named.clone(), stub.clone()], &ev);
    assert!(
        text.contains("44 completed calls;"),
        "a lone layer stays fully logical: {text}"
    );
    assert!(
        !text.contains("Forwarding layers counted separately"),
        "no forwarding line without an active provider: {text}"
    );
    let document = json(&[named, stub], &ev, &capture_fixture(), false);
    assert_eq!(document["layer_totals"]["logical"]["calls"], 44);
    assert_eq!(document["layer_totals"]["forwarding"]["calls"], 0);
    let functions = document["functions"].as_array().unwrap();
    assert!(
        functions.iter().all(|row| row["forwarding_layer"] == false),
        "no row splits without an active provider: {document}"
    );
}

/// Declared-forwarding twin: a single-table shim (pkcs11-spy shape —
/// corroborated, never a closure array) the operator named with
/// `--forwarding-module` splits exactly like a closure layer. Every
/// headline total counts the logical call once (provider layer); the
/// declared layer is shown separately per layer, never summed in.
#[test]
fn declared_forwarding_layer_splits_like_closure() {
    let mut layer = discovered_fixture();
    layer.id = ModuleId(7);
    layer.admission_class = Some("corroborated");
    layer.ino = 71;
    layer.path = "/opt/libshim.so".into();
    let mut backend = discovered_fixture();
    backend.id = ModuleId(8);
    backend.admission_class = Some("corroborated");
    backend.ino = 82;
    backend.path = "/opt/libbackend.so".into();
    let mut outer = report("C_Sign", 500, 0, false);
    outer.module = Some(ModuleId(7));
    let mut inner = report("C_Sign", 744, 0, false);
    inner.module = Some(ModuleId(8));
    let mut ev = evidence();
    ev.discovery.modules = vec![layer, backend];
    ev.discovery.forwarding_declared = vec![ModuleId(7)];
    assert!(ev.discovery.modules_skipped.is_empty());
    ev.verdict();
    let text = scope_summary("pid", &[outer.clone(), inner.clone()], &ev);
    assert!(
        text.contains("744 completed calls;"),
        "declared layer counts logical once: {text}"
    );
    assert!(
        !text.contains("1244 completed calls;"),
        "headline must not sum both layers: {text}"
    );
    assert!(
        text.contains("/opt/libshim.so") && text.contains("500") && text.contains("forwarding"),
        "declared layer shown separately: {text}"
    );
    let document = json(&[outer, inner], &ev, &capture_fixture(), false);
    let functions = document["functions"].as_array().unwrap();
    let outer_json = functions
        .iter()
        .find(|row| row["calls"] == 500)
        .expect("forwarding row present");
    let inner_json = functions
        .iter()
        .find(|row| row["calls"] == 744)
        .expect("provider row present");
    assert_eq!(outer_json["forwarding_layer"], true);
    assert_eq!(inner_json["forwarding_layer"], false);
    assert_eq!(document["layer_totals"]["logical"]["calls"], 744);
    assert_eq!(document["layer_totals"]["forwarding"]["calls"], 500);
}

/// Control twin: the same shim shape WITHOUT the declaration stays
/// fully logical (1244) — the observer never guesses a forwarding
/// role. The coincidence hint below is the only undeclared signal.
#[test]
fn undeclared_shim_stays_fully_logical() {
    let mut layer = discovered_fixture();
    layer.id = ModuleId(7);
    layer.admission_class = Some("corroborated");
    layer.ino = 71;
    layer.path = "/opt/libshim.so".into();
    let mut backend = discovered_fixture();
    backend.id = ModuleId(8);
    backend.admission_class = Some("corroborated");
    backend.ino = 82;
    backend.path = "/opt/libbackend.so".into();
    let mut outer = report("C_Sign", 500, 0, false);
    outer.module = Some(ModuleId(7));
    let mut inner = report("C_Sign", 744, 0, false);
    inner.module = Some(ModuleId(8));
    let mut ev = evidence();
    ev.discovery.modules = vec![layer, backend];
    assert!(ev.discovery.forwarding_declared.is_empty());
    ev.verdict();
    let text = scope_summary("pid", &[outer.clone(), inner.clone()], &ev);
    assert!(
        text.contains("1244 completed calls;"),
        "undeclared layers stay logical: {text}"
    );
    let document = json(&[outer, inner], &ev, &capture_fixture(), false);
    let functions = document["functions"].as_array().unwrap();
    assert!(
        functions.iter().all(|row| row["forwarding_layer"] == false),
        "no row splits without a declaration: {document}"
    );
}

/// Declared-gate twin: a declared layer beside a refused backend keeps
/// its calls logical — a disclosed overcount beats hiding the calls —
/// exactly like the closure gate.
#[test]
fn declared_layer_with_refused_backend_stays_logical() {
    let mut layer = discovered_fixture();
    layer.id = ModuleId(7);
    layer.admission_class = Some("corroborated");
    layer.ino = 71;
    layer.path = "/opt/libshim.so".into();
    let mut backend = discovered_fixture();
    backend.id = ModuleId(8);
    backend.admission_class = Some("corroborated");
    backend.ino = 82;
    backend.path = "/opt/libbackend.so".into();
    let mut outer = report("C_Sign", 500, 0, false);
    outer.module = Some(ModuleId(7));
    let mut inner = report("C_Sign", 744, 0, false);
    inner.module = Some(ModuleId(8));
    let mut ev = evidence();
    ev.discovery.modules = vec![layer, backend];
    ev.discovery.forwarding_declared = vec![ModuleId(7)];
    ev.discovery.modules_skipped.push(SkippedOut {
        name: "/opt/libother.so".into(),
        reason: "module needs 100 more; only 512 attach slots are available; 412 are in use \
             (412 active, 0 retired) - refusing to attach a prefix; to capture one provider, \
             name it with --module <path>; to free slots, exclude an unneeded module with \
             --exclude-module <name>"
            .into(),
    });
    ev.verdict();
    let text = scope_summary("pid", &[outer.clone(), inner.clone()], &ev);
    assert!(
        text.contains("1244 completed calls;"),
        "a refused backend keeps the declared layer logical: {text}"
    );
    assert!(
        !text.contains("Forwarding layers counted separately"),
        "no forwarding line when the backend is refused: {text}"
    );
    let document = json(&[outer, inner], &ev, &capture_fixture(), false);
    assert_eq!(document["layer_totals"]["logical"]["calls"], 1244);
    assert_eq!(document["layer_totals"]["forwarding"]["calls"], 0);
}

/// Declared-gate twin: a lone declared layer (no active provider row)
/// keeps its calls in the totals — the declaration alone never hides
/// the only observation.
#[test]
fn lone_declared_layer_keeps_calls_in_totals() {
    let mut layer = discovered_fixture();
    layer.id = ModuleId(7);
    layer.admission_class = Some("corroborated");
    layer.ino = 71;
    layer.path = "/opt/libshim.so".into();
    let mut named = report("C_Sign", 44, 0, false);
    named.module = Some(ModuleId(7));
    let mut ev = evidence();
    ev.discovery.modules = vec![layer];
    ev.discovery.forwarding_declared = vec![ModuleId(7)];
    ev.verdict();
    let text = scope_summary("pid", &[named.clone()], &ev);
    assert!(
        text.contains("44 completed calls;"),
        "a lone declared layer stays fully logical: {text}"
    );
    assert!(
        !text.contains("Forwarding layers counted separately"),
        "no forwarding line without an active provider: {text}"
    );
    let document = json(&[named], &ev, &capture_fixture(), false);
    assert_eq!(document["layer_totals"]["logical"]["calls"], 44);
    assert_eq!(document["layer_totals"]["forwarding"]["calls"], 0);
}

/// Coincidence hint: two attached non-layer modules whose per-function
/// vectors coincide exactly (the manifest-run spy shape: every shim
/// call re-observed at the backend) get a text hint naming both
/// modules and the `--forwarding-module` remedy. Advisory only —
/// counts never change here.
#[test]
fn coincident_vectors_suggest_forwarding_flag() {
    let mut shim = discovered_fixture();
    shim.id = ModuleId(7);
    shim.admission_class = Some("corroborated");
    shim.ino = 71;
    shim.path = "/opt/libshim.so".into();
    let mut backend = discovered_fixture();
    backend.id = ModuleId(8);
    backend.admission_class = Some("corroborated");
    backend.ino = 82;
    backend.path = "/opt/libbackend.so".into();
    let mut rows = Vec::new();
    for (name, shim_calls, backend_calls) in [
        ("C_Initialize", 1, 1),
        ("C_GetSlotList", 2, 2),
        ("C_GetTokenInfo", 2, 2),
    ] {
        let mut outer = report(name, shim_calls, 0, false);
        outer.module = Some(ModuleId(7));
        rows.push(outer);
        let mut inner = report(name, backend_calls, 0, false);
        inner.module = Some(ModuleId(8));
        rows.push(inner);
    }
    let mut extra = report("C_GetFunctionList", 1, 0, false);
    extra.module = Some(ModuleId(8));
    rows.push(extra);
    let mut ev = evidence();
    ev.discovery.modules = vec![shim, backend];
    ev.verdict();
    let text = scope_summary("pid", &rows, &ev);
    assert!(
        text.contains("--forwarding-module"),
        "coincident vectors suggest the flag: {text}"
    );
    assert!(
        text.contains("/opt/libshim.so") && text.contains("/opt/libbackend.so"),
        "the hint names both modules: {text}"
    );
    // Advisory only: the headline still sums both layers.
    assert!(
        text.contains("11 completed calls;"),
        "the hint changes no count: {text}"
    );
}

/// Hint negative control: unrelated vectors (no containment either
/// way) suggest nothing.
#[test]
fn unrelated_vectors_suggest_nothing() {
    let mut first = discovered_fixture();
    first.id = ModuleId(7);
    first.admission_class = Some("corroborated");
    first.ino = 71;
    first.path = "/opt/libfirst.so".into();
    let mut second = discovered_fixture();
    second.id = ModuleId(8);
    second.admission_class = Some("corroborated");
    second.ino = 82;
    second.path = "/opt/libsecond.so".into();
    let mut sign = report("C_Sign", 9, 0, false);
    sign.module = Some(ModuleId(7));
    let mut verify = report("C_Verify", 9, 0, false);
    verify.module = Some(ModuleId(8));
    let mut ev = evidence();
    ev.discovery.modules = vec![first, second];
    ev.verdict();
    let text = scope_summary("pid", &[sign, verify], &ev);
    assert!(
        !text.contains("--forwarding-module"),
        "unrelated vectors suggest nothing: {text}"
    );
}

/// Hint negative control: a declared (already split) layer suggests
/// nothing — the operator already answered.
#[test]
fn declared_layer_suggests_nothing() {
    let mut shim = discovered_fixture();
    shim.id = ModuleId(7);
    shim.admission_class = Some("corroborated");
    shim.ino = 71;
    shim.path = "/opt/libshim.so".into();
    let mut backend = discovered_fixture();
    backend.id = ModuleId(8);
    backend.admission_class = Some("corroborated");
    backend.ino = 82;
    backend.path = "/opt/libbackend.so".into();
    let mut rows = Vec::new();
    for name in ["C_Sign", "C_Verify"] {
        let mut outer = report(name, 5, 0, false);
        outer.module = Some(ModuleId(7));
        rows.push(outer);
        let mut inner = report(name, 5, 0, false);
        inner.module = Some(ModuleId(8));
        rows.push(inner);
    }
    let mut ev = evidence();
    ev.discovery.modules = vec![shim, backend];
    ev.discovery.forwarding_declared = vec![ModuleId(7)];
    ev.verdict();
    let text = scope_summary("pid", &rows, &ev);
    assert!(
        !text.contains("--forwarding-module"),
        "a declared layer suggests nothing: {text}"
    );
}

/// A `--forwarding-module` input that matched no mapped file is named
/// in text — a declaration that matched nothing must never silently
/// do nothing.
#[test]
fn unmatched_forwarding_inputs_are_named() {
    let mut backend = discovered_fixture();
    backend.id = ModuleId(8);
    backend.admission_class = Some("corroborated");
    backend.ino = 82;
    backend.path = "/opt/libbackend.so".into();
    let mut inner = report("C_Sign", 3, 0, false);
    inner.module = Some(ModuleId(8));
    let mut ev = evidence();
    ev.discovery.modules = vec![backend];
    ev.discovery.unmatched_forwarding = vec!["nope.so".into()];
    ev.verdict();
    let text = scope_summary("pid", &[inner], &ev);
    assert!(
        text.contains("nope.so") && text.contains("forwarding"),
        "unmatched forwarding inputs are named: {text}"
    );
}

/// The JSON twin of the unmatched-forwarding text line: a declaration
/// that matched nothing is machine-readable, omitted when empty.
#[test]
fn unmatched_forwarding_inputs_are_serialized() {
    let mut ev = evidence();
    ev.discovery.unmatched_forwarding = vec!["nope.so".into()];
    ev.verdict();
    let json = serde_json::to_value(&ev).unwrap();
    assert_eq!(json["unmatched_forwarding"][0], "nope.so");
    let mut empty = evidence();
    empty.verdict();
    let empty_json = serde_json::to_value(&empty).unwrap();
    assert!(
        empty_json.get("unmatched_forwarding").is_none(),
        "empty unmatched_forwarding is omitted"
    );
}

/// A `--module` input that matched no mapped file is named in text —
/// a typo'd provider path must never print as a silent empty capture.
#[test]
fn unmatched_module_inputs_are_named() {
    let mut ev = evidence();
    ev.discovery.modules = Vec::new();
    ev.discovery.unmatched_modules = vec!["/nonexistent/pkcs11.so".into()];
    ev.verdict();
    let text = scope_summary("pid", &[], &ev);
    assert!(
        text.contains("/nonexistent/pkcs11.so") && text.contains("Unmatched --module inputs"),
        "unmatched --module inputs are named: {text}"
    );
}

/// The JSON twin of the unmatched-modules text line: an input that
/// matched nothing is machine-readable, omitted when empty.
#[test]
fn unmatched_module_inputs_are_serialized() {
    let mut ev = evidence();
    ev.discovery.unmatched_modules = vec!["/nonexistent/pkcs11.so".into()];
    ev.verdict();
    let json = serde_json::to_value(&ev).unwrap();
    assert_eq!(json["unmatched_modules"][0], "/nonexistent/pkcs11.so");
    let mut empty = evidence();
    empty.verdict();
    let empty_json = serde_json::to_value(&empty).unwrap();
    assert!(
        empty_json.get("unmatched_modules").is_none(),
        "empty unmatched_modules is omitted"
    );
}
