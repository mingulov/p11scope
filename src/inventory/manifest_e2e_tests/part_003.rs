
/// Module labels in the report that name the ledger's provider file:
/// the records whose `paths[]` contain the workload's module path.
/// Keys the pre-registration binding below.
fn ledger_module_labels<'a>(
    report: &'a serde_json::Value,
    module: &str,
) -> std::collections::BTreeSet<&'a str> {
    report
        .get("modules")
        .and_then(serde_json::Value::as_array)
        .map(|modules| {
            modules
                .iter()
                .filter(|record| {
                    record
                        .get("paths")
                        .and_then(serde_json::Value::as_array)
                        .is_some_and(|paths| paths.iter().any(|path| path.as_str() == Some(module)))
                })
                .filter_map(|record| record.get("id").and_then(serde_json::Value::as_str))
                .collect()
        })
        .unwrap_or_default()
}

/// Whether a `physical provider use preceded first observed semantic
/// registration` row names the ledger caller and its provider module:
/// the product's designed disclosure for pre-attach (never observed,
/// never counted) calls. Both halves must name the ledger's pair; a
/// row for another caller, another module, or a missing identity
/// never binds.
fn ledger_preregistration_gap(
    gaps: &[serde_json::Value],
    ledger_caller: &str,
    ledger_modules: &std::collections::BTreeSet<&str>,
) -> bool {
    gaps.iter().any(|gap| {
        gap.get("subject").and_then(serde_json::Value::as_str)
            == Some("physical provider use preceded first observed semantic registration")
            && gap.get("caller").and_then(serde_json::Value::as_str) == Some(ledger_caller)
            && gap
                .get("module")
                .and_then(serde_json::Value::as_str)
                .is_some_and(|module| ledger_modules.contains(module))
    })
}

/// The non-prearmed twin's verdict: nonzero bound main-phase work
/// plus, per the bound calls, an attached edge or a ledger-bound
/// named gap (a refusal naming the ledger caller, or pre-registration
/// use naming the ledger caller and module). One caller's evidence
/// never covers another's silence: `other_caller_silenced` fails the
/// verdict even beside an edge or a bound gap.
/// Precise limits (accepted for v0.7.2 by controller ruling for this
/// fix round; per-caller shed/unrouted accounting in the report is on
/// the later list). PROVES: (1) nonzero bound main-phase work ran;
/// (2) either a populated ledger edge or a ledger-bound named gap
/// exists; (3) no fully-silent shape passes. CANNOT SEE: partial or
/// post-registration loss (one edged call beside a dropped remainder
/// has the same inputs as a clean run); per-caller shed attribution
/// (unrouted aggregates are lane-wide); count-level cover (pre-attach
/// calls are never observed, so no total can account for them).
fn scale_late_provider_verdict(
    populated: usize,
    main_calls: u64,
    ledger_refused: bool,
    ledger_prereg: bool,
    other_caller_silenced: bool,
) -> Result<&'static str> {
    ensure!(
        main_calls > 0,
        "the twin needs nonzero bound main-phase calls, got {main_calls}"
    );
    if other_caller_silenced {
        anyhow::bail!(
            "a second caller issued bound calls but grew no edges and no bound gap: \
             the ledger's evidence never covers it"
        );
    }
    if populated > 0 {
        return Ok("edges");
    }
    if ledger_refused || ledger_prereg {
        return Ok("late-attach-gaps");
    }
    anyhow::bail!(
        "the bound calls grew no S1 edge and named no ledger-bound late-attach gap: \
         {main_calls} main calls, refused={ledger_refused}, prereg={ledger_prereg}: a silent drop"
    )
}

#[test]
fn scale_twin_verdict_accepts_an_attached_edge_with_work() {
    assert_eq!(
        scale_late_provider_verdict(1, 100, false, false, false).unwrap(),
        "edges"
    );
}

#[test]
fn scale_twin_verdict_rejects_zero_main_calls_with_an_edge() {
    // An edge without bound work proves nothing: a zero-call run must
    // fail even when an edge row exists.
    let error = scale_late_provider_verdict(1, 0, false, false, false)
        .expect_err("zero main calls must fail even with an edge");
    assert!(
        format!("{error:#}").contains("nonzero bound"),
        "the error names the missing bound work: {error:#}"
    );
}

#[test]
fn scale_twin_verdict_accepts_a_caller_bound_refusal() {
    assert_eq!(
        scale_late_provider_verdict(0, 100, true, false, false).unwrap(),
        "late-attach-gaps"
    );
}

#[test]
fn scale_twin_verdict_accepts_a_ledger_preregistration_gap() {
    assert_eq!(
        scale_late_provider_verdict(0, 100, false, true, false).unwrap(),
        "late-attach-gaps"
    );
}

#[test]
fn scale_twin_verdict_refuses_silence() {
    let error = scale_late_provider_verdict(0, 100, false, false, false)
        .expect_err("a bound call with neither edge nor gap fails");
    assert!(
        format!("{error:#}").contains("silent drop"),
        "the error names the silence: {error:#}"
    );
}

#[test]
fn scale_twin_verdict_rejects_gaps_for_other_identities() {
    // The relational negative, wired end to end through the gap
    // helpers: the only named gaps belong to other identities (a
    // refusal for another caller, pre-registration use for another
    // caller and module), so neither binds and the verdict fails.
    let gaps = vec![
        serde_json::json!({
            "subject": "semantic admission refused",
            "caller": "c9",
            "module": null,
            "pid": null,
            "reason": "capacity",
            "repeats": 1,
        }),
        serde_json::json!({
            "subject": "physical provider use preceded first observed semantic registration",
            "caller": "c9",
            "module": "m3",
            "pid": null,
            "reason": "before_semantic_boundary",
            "repeats": 1,
        }),
    ];
    let refused = ledger_admission_refused(&gaps, "c7");
    let prereg = ledger_preregistration_gap(&gaps, "c7", &std::collections::BTreeSet::from(["m7"]));
    assert!(
        scale_late_provider_verdict(0, 100, refused, prereg, false).is_err(),
        "gaps for other identities must not satisfy the twin"
    );
}

#[test]
fn scale_twin_verdict_rejects_a_bound_gap_masking_a_silenced_second_caller() {
    // Anti-masking: caller A's gap is bound, but caller B issued
    // bound calls and grew neither edges nor a bound gap. The verdict
    // must fail: A's evidence never covers B's silence. The edge arm
    // gets the same rule. (Live, the fixture has a single bound
    // caller, so this input is always false there; see the call site.)
    let error = scale_late_provider_verdict(0, 100, true, false, true)
        .expect_err("a bound gap must not mask a silenced second caller");
    assert!(
        format!("{error:#}").contains("second caller"),
        "the error names the uncovered caller: {error:#}"
    );
    let error = scale_late_provider_verdict(1, 100, false, false, true)
        .expect_err("an edge must not mask a silenced second caller");
    assert!(
        format!("{error:#}").contains("second caller"),
        "the error names the uncovered caller: {error:#}"
    );
}

#[test]
fn scale_twin_refusal_binds_the_ledger_caller() {
    let bound = serde_json::json!({
        "subject": "semantic admission refused",
        "caller": "c7",
        "reason": "capacity",
        "repeats": 1,
    });
    let other = serde_json::json!({
        "subject": "semantic admission refused",
        "caller": "c9",
        "reason": "capacity",
        "repeats": 1,
    });
    let bare = serde_json::json!({
        "subject": "semantic admission refused",
        "caller": null,
        "reason": "capacity",
        "repeats": 1,
    });
    assert!(ledger_admission_refused(std::slice::from_ref(&bound), "c7"));
    assert!(!ledger_admission_refused(&[other], "c7"));
    assert!(!ledger_admission_refused(&[bare], "c7"));
    assert!(!ledger_admission_refused(&[bound], "c9"));
}

#[test]
fn scale_twin_helpers_ignore_load_only_gaps() {
    // Stopped-before-attach / staging-saturated name host load, not
    // late-attach coverage: neither helper admits them, so the
    // verdict below can only fail.
    let gaps = ["stopped before attach", "joint events staging saturated"]
        .into_iter()
        .map(|subject| {
            serde_json::json!({
                "subject": subject,
                "caller": null,
                "module": null,
                "reason": "x",
                "repeats": 1,
            })
        })
        .collect::<Vec<_>>();
    assert!(!ledger_admission_refused(&gaps, "c7"));
    assert!(!ledger_preregistration_gap(
        &gaps,
        "c7",
        &std::collections::BTreeSet::from(["m7"])
    ));
}

#[test]
fn scale_twin_prereg_binds_the_ledger_pair() {
    let bound = serde_json::json!({
        "subject": "physical provider use preceded first observed semantic registration",
        "caller": "c7",
        "module": "m7",
        "reason": "before_semantic_boundary",
        "repeats": 1,
    });
    let other_caller = serde_json::json!({
        "subject": "physical provider use preceded first observed semantic registration",
        "caller": "c9",
        "module": "m7",
        "reason": "before_semantic_boundary",
        "repeats": 1,
    });
    let other_module = serde_json::json!({
        "subject": "physical provider use preceded first observed semantic registration",
        "caller": "c7",
        "module": "m3",
        "reason": "before_semantic_boundary",
        "repeats": 1,
    });
    let bare = serde_json::json!({
        "subject": "physical provider use preceded first observed semantic registration",
        "caller": null,
        "module": null,
        "reason": "before_semantic_boundary",
        "repeats": 1,
    });
    let modules = std::collections::BTreeSet::from(["m7"]);
    assert!(ledger_preregistration_gap(
        std::slice::from_ref(&bound),
        "c7",
        &modules
    ));
    assert!(!ledger_preregistration_gap(&[other_caller], "c7", &modules));
    assert!(!ledger_preregistration_gap(&[other_module], "c7", &modules));
    assert!(!ledger_preregistration_gap(&[bare], "c7", &modules));
    assert!(!ledger_preregistration_gap(
        &[bound],
        "c7",
        &std::collections::BTreeSet::from(["m3"])
    ));
}

#[test]
fn scale_twin_gap_path_accepts_a_report_shaped_starved_run() {
    // Extraction-level proof for the gap-accept path (no live run
    // needed): a report-shaped fixture for a starved ledger (no
    // edges, live main-phase magnitude) flows through the same
    // module-label extraction and gap helpers the live site calls,
    // and the verdict accepts via each bound disclosure in turn.
    // Guards against JSON-shape drift the narrow unit fixtures would
    // miss (modules[] id/paths keys, null module on refusals).
    let live_main = 35990u64;
    let prereg_report = serde_json::json!({
        "modules": [
            {"id": "m1", "paths": ["/tmp/copy-0.so"]},
            {"id": "m7", "paths": ["/usr/lib/softhsm/libsofthsm2.so"]},
        ],
        "gaps": [
            {
                "subject": "physical provider use preceded first observed semantic registration",
                "caller": "c7",
                "module": "m7",
                "pid": null,
                "reason": "before_semantic_boundary",
                "repeats": 1,
            },
            {
                "subject": "semantic calls unrouted",
                "caller": null,
                "module": null,
                "pid": null,
                "reason": "10 calls shed without a route (unobserved=10) with 0 bindings",
                "repeats": 1,
            },
        ],
    });
    let gaps = prereg_report["gaps"].as_array().unwrap();
    let modules = ledger_module_labels(&prereg_report, "/usr/lib/softhsm/libsofthsm2.so");
    let refused = ledger_admission_refused(gaps, "c7");
    let prereg = ledger_preregistration_gap(gaps, "c7", &modules);
    assert!(prereg);
    assert_eq!(
        scale_late_provider_verdict(0, live_main, refused, prereg, false).unwrap(),
        "late-attach-gaps"
    );
    let refused_report = serde_json::json!({
        "modules": [{"id": "m7", "paths": ["/usr/lib/softhsm/libsofthsm2.so"]}],
        "gaps": [{
            "subject": "semantic admission refused",
            "caller": "c7",
            "module": null,
            "pid": null,
            "reason": "capacity",
            "repeats": 1,
        }],
    });
    let gaps = refused_report["gaps"].as_array().unwrap();
    let modules = ledger_module_labels(&refused_report, "/usr/lib/softhsm/libsofthsm2.so");
    let refused = ledger_admission_refused(gaps, "c7");
    let prereg = ledger_preregistration_gap(gaps, "c7", &modules);
    assert!(refused);
    assert_eq!(
        scale_late_provider_verdict(0, live_main, refused, prereg, false).unwrap(),
        "late-attach-gaps"
    );
}

#[test]
fn scale_twin_module_labels_name_the_provider_record() {
    let report = serde_json::json!({
        "modules": [
            {"id": "m1", "paths": ["/tmp/copy-0.so"]},
            {"id": "m7", "paths": ["/usr/lib/softhsm/libsofthsm2.so"]},
            {"id": "m9"},
        ],
    });
    assert_eq!(
        ledger_module_labels(&report, "/usr/lib/softhsm/libsofthsm2.so"),
        std::collections::BTreeSet::from(["m7"])
    );
    assert!(ledger_module_labels(&report, "/nowhere.so").is_empty());
    assert!(
        ledger_module_labels(&serde_json::json!({}), "/usr/lib/softhsm/libsofthsm2.so").is_empty()
    );
}

#[test]
fn scale_ledger_phase_calls_counts_only_the_named_phase() {
    let transcript = "IDENT cell=E pid=1 start=1 gen=0 exe=/bin/ledger\n\
         LEDGER cell=E pid=1 start=1 gen=0 exe=/bin/ledger module=/m.so fn=C_Initialize mech=- n=10 bad=0 phase=setup t0=1 t1=2\n\
         LEDGER cell=E pid=1 start=1 gen=0 exe=/bin/ledger module=/m.so fn=C_Sign mech=- n=5 bad=0 phase=main t0=3 t1=4\n\
         LEDGER cell=E pid=1 start=1 gen=0 exe=/bin/ledger module=/m.so fn=C_Sign mech=- n=7 bad=0 phase=main t0=5 t1=6\n\
         LEDGER cell=E pid=1 start=1 gen=0 exe=/bin/ledger module=/m.so fn=C_Finalize mech=- n=3 bad=0 phase=teardown t0=7 t1=8\n\
         LEDGER_UNFLUSHED cell=E pid=1 reason=lock-held\n";
    assert_eq!(scale_ledger_phase_calls(transcript, "main"), 12);
    assert_eq!(scale_ledger_phase_calls(transcript, "setup"), 10);
    assert_eq!(scale_ledger_phase_calls(transcript, "teardown"), 3);
    assert_eq!(scale_ledger_phase_calls("IDENT cell=E pid=1\n", "main"), 0);
}

#[test]
fn scale_twin_precondition_rejects_a_mapped_idle_workload() -> Result<()> {
    // Negative control: MAPPED plus alive proves nothing about calls.
    // Zero main iterations with singleton flushes: setup runs
    // (setup-phase LEDGER rows prove the flushes engaged), the main
    // loop issues nothing, --hold keeps the process alive. The twin's
    // verdict must reject this run even with an edge and a named gap,
    // since neither proves bound work.
    let module = softhsm_path()?;
    let workload = E2eWorkload::build(&module)?;
    let out = workload.path("idle.out");
    let gate = workload.path("idle.gate");
    let mut target = workload.spawn(
        &out,
        &module,
        &gate,
        0,
        0,
        SCALE_LEDGER_SLEEP_US,
        E2eLifetime::HoldAfterWork,
        true,
    )?;
    target.wait_for("READY ", Duration::from_secs(30))?;
    ensure!(
        !target.has("MAPPED "),
        "the idle workload mapped before its gate opened"
    );
    std::fs::write(&gate, b"open\n")?;
    target.wait_for("MAPPED ", Duration::from_secs(60))?;
    target.wait_for("DONE ", Duration::from_secs(60))?;
    target.ensure_alive("holding after idle work")?;
    let transcript = std::fs::read_to_string(&out)?;
    assert!(
        scale_ledger_phase_calls(&transcript, "setup") > 0,
        "singleton flushes engaged: setup rows are present"
    );
    let main = scale_ledger_phase_calls(&transcript, "main");
    assert_eq!(main, 0, "zero iterations issue zero main calls");
    assert!(
        scale_late_provider_verdict(1, main, false, false, false).is_err(),
        "zero main calls must fail even with an edge"
    );
    assert!(
        scale_late_provider_verdict(0, main, true, true, false).is_err(),
        "zero main calls must fail even with named gaps"
    );
    Ok(())
}

/// Counts the ledger caller's populated folded aggregates in a scale
/// report: only `departed_use` aggregates whose identities name
/// `ledger_pid` count, every mechanism must carry its returns rows
/// (an aggregate without returns proves nothing about the ledger's
/// API results), the aggregate must record entries and API returns,
/// and its folded label distribution must show observed semantics
/// (the live arm's `semantics == "observed"` string, folded).
/// Powers the `ledger_caller.is_none()` arm of
/// `scale4097_inner`, which the live scale cell rarely reaches, so
/// the twins below drive it directly with synthetic folded reports.
fn count_folded_ledger_aggregates(report: &serde_json::Value, ledger_pid: u32) -> Result<usize> {
    let modules = report
        .get("modules")
        .and_then(serde_json::Value::as_array)
        .context("modules array")?;
    let mut populated = 0usize;
    for departed in modules
        .iter()
        .filter_map(|module| module.get("departed_use"))
        .filter(|departed| {
            departed
                .get("identities")
                .and_then(serde_json::Value::as_array)
                .is_some_and(|identities| {
                    identities.iter().any(|ident| {
                        ident.get("pid").and_then(serde_json::Value::as_u64)
                            == Some(u64::from(ledger_pid))
                    })
                })
        })
    {
        let Some(mechanisms) = departed
            .get("mechanisms")
            .and_then(serde_json::Value::as_array)
        else {
            continue;
        };
        if mechanisms.is_empty() {
            continue;
        }
        let (calls, ok) = mechanism_proof(mechanisms)?;
        ensure!(calls > 0, "the folded aggregate records mechanism calls");
        ensure!(ok, "the folded aggregate records a CKR_OK API result");
        ensure!(
            departed["semantics"]["labels"]["observed"]
                .as_u64()
                .unwrap_or(0)
                > 0,
            "the folded aggregate records observed semantics"
        );
        let entries = departed
            .get("entries")
            .and_then(|entries| entries.get("count"))
            .and_then(serde_json::Value::as_u64)
            .unwrap_or(0);
        ensure!(entries > 0, "the folded aggregate records entries");
        let api_returns = departed
            .get("instances")
            .and_then(|instances| instances.get("api_returns"))
            .and_then(serde_json::Value::as_u64)
            .unwrap_or(0);
        ensure!(api_returns > 0, "the folded aggregate records API returns");
        populated += 1;
    }
    Ok(populated)
}

/// One synthetic folded row: a module whose `departed_use` aggregate
/// carries `pid` in its identities, one mechanism with `calls` calls
/// (with CKR_OK returns rows when `with_returns`), and positive
/// entry/API-return totals.
fn folded_module(pid: u32, calls: u64, with_returns: bool) -> serde_json::Value {
    folded_module_full(pid, calls, with_returns.then_some(0), calls, calls, calls)
}

/// One synthetic folded row with explicit returns `rv` (none when
/// `returns_rv` is `None`), explicit entry/API-return totals, and an
/// explicit observed-label count.
fn folded_module_full(
    pid: u32,
    calls: u64,
    returns_rv: Option<u64>,
    entries: u64,
    api_returns: u64,
    observed: u64,
) -> serde_json::Value {
    let mechanism = match returns_rv {
        Some(rv) => serde_json::json!({
            "calls": calls,
            "evidence": {"returns": [{"rv": rv}]},
        }),
        None => serde_json::json!({"calls": calls}),
    };
    serde_json::json!({
        "departed_use": {
            "identities": [{"pid": pid}],
            "mechanisms": [mechanism],
            "semantics": {"labels": {"observed": observed}},
            "entries": {"count": entries},
            "instances": {"api_returns": api_returns},
        },
    })
}

fn folded_report(modules: Vec<serde_json::Value>) -> serde_json::Value {
    serde_json::json!({"modules": modules})
}

#[test]
fn folded_ledger_aggregate_with_returns_counts_once() {
    // The ledger row counts; a populated row for another pid in the
    // same report does not double-count.
    let report = folded_report(vec![
        folded_module(4242, 5, true),
        folded_module(9999, 5, true),
    ]);
    assert_eq!(
        count_folded_ledger_aggregates(&report, 4242).expect("the ledger aggregate counts"),
        1,
    );
}

#[test]
fn folded_other_pid_aggregate_is_ignored() {
    // Only the ledger row counts: a populated row for another pid
    // alone counts nothing (a dropped pid filter would count 1).
    let report = folded_report(vec![folded_module(9999, 5, true)]);
    assert_eq!(
        count_folded_ledger_aggregates(&report, 4242).expect("non-ledger rows never error"),
        0,
    );
}

#[test]
fn folded_ledger_aggregate_without_returns_errors() {
    // The ledger row without returns rows is a hard error naming the
    // missing proof (optional returns would return Ok(0) instead).
    let report = folded_report(vec![folded_module(4242, 5, false)]);
    let error = count_folded_ledger_aggregates(&report, 4242)
        .expect_err("the returns-less ledger row errors");
    assert!(
        format!("{error:#}").contains("mechanism returns"),
        "the error names the missing returns: {error:#}"
    );
}

#[test]
fn folded_other_pid_aggregate_without_returns_is_ignored() {
    // The pid filter runs before the returns requirement: a
    // returns-less row for another pid is skipped silently, never an
    // error (a dropped pid filter would error here instead).
    let report = folded_report(vec![folded_module(9999, 5, false)]);
    assert_eq!(
        count_folded_ledger_aggregates(&report, 4242).expect("non-ledger rows never error"),
        0,
    );
}

#[test]
fn folded_ledger_aggregate_without_calls_errors() {
    // A ledger row with zero mechanism calls is a hard error naming
    // the missing calls, even with positive entries and API returns
    // (deleting the calls check would count it).
    let report = folded_report(vec![folded_module_full(4242, 0, Some(0), 5, 5, 1)]);
    let error = count_folded_ledger_aggregates(&report, 4242)
        .expect_err("the calls-less ledger row errors");
    assert!(
        format!("{error:#}").contains("records mechanism calls"),
        "the error names the missing mechanism calls: {error:#}"
    );
}

#[test]
fn folded_ledger_aggregate_without_ok_errors() {
    // A ledger row whose returns carry no CKR_OK is a hard error
    // naming the missing proof (a silent skip would return Ok(0)).
    let report = folded_report(vec![folded_module_full(4242, 5, Some(1), 5, 5, 1)]);
    let error =
        count_folded_ledger_aggregates(&report, 4242).expect_err("the non-OK ledger row errors");
    assert!(
        format!("{error:#}").contains("CKR_OK"),
        "the error names the missing CKR_OK result: {error:#}"
    );
}

#[test]
fn folded_ledger_aggregate_without_entries_errors() {
    // A ledger row with populated mechanisms but zero entries is a
    // hard error (deleting the entries check would count it).
    let report = folded_report(vec![folded_module_full(4242, 5, Some(0), 0, 5, 1)]);
    let error = count_folded_ledger_aggregates(&report, 4242)
        .expect_err("the entries-less ledger row errors");
    assert!(
        format!("{error:#}").contains("records entries"),
        "the error names the missing entries: {error:#}"
    );
}

#[test]
fn folded_ledger_aggregate_without_api_returns_errors() {
    // A ledger row with populated mechanisms but zero API returns is
    // a hard error (deleting the API-returns check would count it).
    let report = folded_report(vec![folded_module_full(4242, 5, Some(0), 5, 0, 1)]);
    let error = count_folded_ledger_aggregates(&report, 4242)
        .expect_err("the API-returns-less ledger row errors");
    assert!(
        format!("{error:#}").contains("records API returns"),
        "the error names the missing API returns: {error:#}"
    );
}

#[test]
fn folded_ledger_aggregate_without_observed_label_errors() {
    // A ledger row with populated mechanisms but no observed label
    // is a hard error (deleting the labels check would count it).
    let report = folded_report(vec![folded_module_full(4242, 5, Some(0), 5, 5, 0)]);
    let error = count_folded_ledger_aggregates(&report, 4242)
        .expect_err("the unobserved ledger row errors");
    assert!(
        format!("{error:#}").contains("records observed semantics"),
        "the error names the missing observed semantics: {error:#}"
    );
}
