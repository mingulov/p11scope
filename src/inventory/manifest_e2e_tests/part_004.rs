
fn scale4097_inner(
    workload: &E2eWorkload,
    module: &str,
    observer: &Path,
    endpoint_target: u64,
    prearm_module: bool,
) -> Result<()> {
    // Distinct copies, one full-surface manifest each, until the
    // resolved total reaches the target past the default budget. Near
    // the 8192 cap a full-copies-only population overshoots into whole-
    // module refusals (68-endpoint granules cannot hit 8192: 120*68 =
    // 8160), so those targets use an exact composition instead: full
    // copies plus one smaller helper-discovered tail so the admitted total
    // equals the target with nothing refused.
    let first_copy = workload.path("copy-0.so");
    std::fs::copy(module, &first_copy)?;
    let first_manifest = workload.path("copy-0.json");
    let per_copy =
        full_surface_manifest(first_copy.to_str().context("copy path")?, &first_manifest)?;
    println!("SCALE2_E2E per_copy_resolved={per_copy}");
    ensure!(
        per_copy >= SCALE_MIN_SURFACE,
        "a scale copy resolves its full surface, got {per_copy}"
    );
    let mech_manifest_path = mech_manifest(workload, module)?;
    let mut manifests = vec![mech_manifest_path];
    let mut copies = vec![first_copy];
    manifests.push(first_manifest);
    // The ledger's original provider admits a full surface via the scan
    // union on top of its 15-function mech manifest (run 1: attested
    // 4163, occupied 4216 = 62*68), so the admitted demand is one full
    // surface per copy plus one for the original. When that loop total
    // would exceed the cap, size exactly with a tail instead.
    let loop_copies =
        (endpoint_target - MECH_FUNCTIONS.len() as u64).div_ceil(per_copy as u64) as usize;
    let loop_admitted = (loop_copies + 1) * per_copy;
    let tail_path: Option<PathBuf>;
    let tail_endpoints: usize;
    let total: u64;
    if loop_admitted as u64 <= SCALE_MAX_TARGET {
        let mut running = per_copy as u64 + MECH_FUNCTIONS.len() as u64;
        let mut index = 1usize;
        while running < endpoint_target {
            ensure!(
                copies.len() < SCALE_MAX_COPIES,
                "scale population hit the copy cap at {running} endpoints"
            );
            let copy = workload.path(&format!("copy-{index}.so"));
            std::fs::copy(module, &copy)?;
            let manifest_path = workload.path(&format!("copy-{index}.json"));
            let resolved =
                full_surface_manifest(copy.to_str().context("copy path")?, &manifest_path)?;
            ensure!(
                resolved == per_copy,
                "every scale copy resolves the same surface, got {resolved}"
            );
            copies.push(copy);
            manifests.push(manifest_path);
            running += per_copy as u64;
            index += 1;
        }
        tail_path = None;
        tail_endpoints = 0;
        total = running;
    } else {
        let (full, tail) = scale_exact_population(endpoint_target, per_copy);
        ensure!(
            full <= SCALE_MAX_COPIES,
            "scale population hit the copy cap at {full} copies"
        );
        ensure!(
            tail < per_copy && tail <= 68,
            "the tail fits one smaller surface, got {tail}"
        );
        for index in 1..full {
            let copy = workload.path(&format!("copy-{index}.so"));
            std::fs::copy(module, &copy)?;
            let manifest_path = workload.path(&format!("copy-{index}.json"));
            let resolved =
                full_surface_manifest(copy.to_str().context("copy path")?, &manifest_path)?;
            ensure!(
                resolved == per_copy,
                "every scale copy resolves the same surface, got {resolved}"
            );
            copies.push(copy);
            manifests.push(manifest_path);
        }
        ensure!(
            copies.len() == full,
            "the exact population holds {full} copies, got {}",
            copies.len()
        );
        if tail > 0 {
            let (tail_so, tail_manifest) = build_capacity_tail(workload.dir.path(), tail)?;
            manifests.push(tail_manifest);
            tail_path = Some(tail_so);
        } else {
            tail_path = None;
        }
        tail_endpoints = tail;
        total = MECH_FUNCTIONS.len() as u64 + full as u64 * per_copy as u64 + tail as u64;
    }
    println!(
        "SCALE2_E2E copies={} tail_endpoints={tail_endpoints} endpoints_attested={total}",
        copies.len(),
    );
    if let Some(tail) = &tail_path {
        println!("SCALE2_E2E tail_built={}", tail.display());
    }
    // The holder maps every copy before the observer starts, so pass 0
    // discovers and attaches the whole population at once.
    let holder_source = workload.path("holder.c");
    std::fs::write(&holder_source, HOLDER_SOURCE)?;
    let holder_bin = workload.path("holder");
    let status = Command::new("cc")
        .args(["-std=c11", "-O2", "-Wall", "-Wextra", "-Werror"])
        .arg(&holder_source)
        .arg("-o")
        .arg(&holder_bin)
        .arg("-ldl")
        .status()
        .context("running cc")?;
    ensure!(status.success(), "holder build failed");
    let holder_out = workload.path("holder.out");
    let mut holder_modules = copies.clone();
    if let Some(tail) = &tail_path {
        holder_modules.push(tail.clone());
    }
    let holder = ScaleHolder::spawn(&holder_bin, &holder_out, &holder_modules)?;
    holder.wait_ready(Duration::from_secs(60))?;
    println!(
        "SCALE2_E2E holder spawned pid={} copies={} holder_modules={}",
        holder.child.id(),
        copies.len(),
        holder_modules.len()
    );
    let out = workload.path("inv.json");
    let gate = workload.path("gate");
    let ledger_out = workload.path("ledger.out");
    let observer_out = workload.path("observer.out");
    let mut scale_evidence = ScaleFailureEvidence::arm(&out, &observer_out);
    // Paced, window-spanning ledger work (see SCALE_LEDGER_*): calls stay
    // in flight whenever the binding forms, at a drain-sustainable rate.
    // Late dlopen (restored P7 shape): the mapping appears after the
    // gate opens; --prearm-module (below, prearmed cell only) is the
    // KI-17 causal control so it attaches despite churn. The twin
    // additionally passes --ledger-singletons (per-call LEDGER rows),
    // so its verdict counts typed main-phase calls before DONE. The
    // MAPPED-after-gate proof below shows the late scenario ran (a
    // pre-mapped mutant fails it).
    let mut target = workload.spawn(
        &ledger_out,
        module,
        &gate,
        SCALE_LEDGER_ITERS,
        SCALE_LEDGER_DELAY_MS,
        SCALE_LEDGER_SLEEP_US,
        E2eLifetime::ExitAfterWork,
        scale_ledger_singletons(prearm_module),
    )?;
    target.wait_for("READY ", Duration::from_secs(30))?;
    let ledger_pid = target.child.id();
    println!(
        "SCALE2_E2E workload spawned pid={ledger_pid} gate={}",
        gate.display()
    );
    let observer_log = std::fs::File::create(&observer_out)?;
    let mut command = Command::new(observer);
    command.arg("inventory").arg("--system");
    for manifest in &manifests {
        command
            .arg("--manifest")
            .arg(manifest.to_str().context("manifest path")?);
    }
    // KI-17 causal control (prearmed cell only): the ledger's
    // provider loads mid-capture (--late below), which attaches late
    // or never under churn without pre-proven offsets. Pre-arming
    // pins the file and attaches its proved offsets (with the mech
    // manifest beside it), so the late mapping binds instead of
    // starving. The prearm[] row assert below proves the control
    // engaged (dropping the flag fails it). The twin omits the flag,
    // so the late mapping faces churn un-prearmed.
    if prearm_module {
        command.arg("--prearm-module").arg(module);
    }
    // The duration is a hang backstop only, never the verdict window:
    // the sequencing below SIGTERMs on applied-pass records by ~600s
    // at the latest, while the duration fires no earlier than 900s,
    // so a passing run proves the duration never drove it (a fixed
    // 30s window is the scale4097 flake — under load pass 0 eats it
    // and the stop fence discards the pass carrying the late
    // binding). No --duration would run F9's single snapshot pass.
    // Verbose: per-pass headlines past pass 0 print only under -v,
    // and the sequencing waits on those applied-pass records.
    command
        .args([
            "--max-endpoints",
            "8192",
            "--duration",
            "900",
            "-v",
            "--json",
            "-o",
        ])
        .arg(out.to_str().context("out path")?)
        .stdin(Stdio::null())
        .stdout(observer_log.try_clone()?)
        .stderr(observer_log);
    command.die_with_parent();
    let mut child = command.spawn().context("spawning observer")?;
    println!("SCALE2_E2E observer spawned pid={}", child.id());
    let gate_deadline = Instant::now() + Duration::from_secs(180);
    loop {
        let published = std::fs::read_to_string(&observer_out)
            .is_ok_and(|text| text.lines().any(|line| line.contains("p11scope: pass 0:")));
        if published {
            break;
        }
        if let Some(status) = child.try_wait()? {
            anyhow::bail!(
                "the observer exited before pass 0: {}",
                observer_evidence(&observer_out, &out, &format!("exited {status}"))
            );
        }
        ensure!(
            Instant::now() < gate_deadline,
            "pass 0 never published (observer pid={}): {}",
            child.id(),
            observer_evidence(&observer_out, &out, "still running")
        );
        std::thread::sleep(Duration::from_millis(50));
    }
    // Late-provider proof (P7 scenario guard, cf.
    // privileged_native_lane_system_late_dlopen): with --late the ledger
    // must not have mapped before its gate opens. A pre-mapped mutant
    // (early dlopen) fails here deterministically — the ledger blocks in
    // its gate wait, so MAPPED cannot appear first.
    ensure!(
        !target.has("MAPPED "),
        "the late ledger mapped before its gate opened"
    );
    std::fs::write(&gate, b"open\n")?;
    println!("SCALE2_E2E gate opened");
    target.wait_for("MAPPED ", Duration::from_secs(60))?;
    println!("SCALE2_E2E ledger mapped post-gate");
    // Record-driven stop: wait for applied passes past the mapping,
    // then SIGTERM (clean stop, exit 0, full report). Pass lines
    // publish only on apply, so pass P0+1 may still miss a mapping
    // that landed mid-pass; the waited count covers the snapshot
    // race, pipeline lag, and the join margin. The stop fence still
    // discards the in-flight pass at SIGTERM — but the binding
    // applied passes ago. `P11SCOPE_SCALE2_STOP_AFTER_PASSES`
    // overrides the wait for the early-stop twin (1 reddens: the
    // fence drops the binding pass, the old fixed-window failure).
    let mapped_at = max_applied_pass(&observer_out).unwrap_or(0);
    let stop_after = stop_after_passes()?;
    println!("SCALE2_E2E mapped_at_pass={mapped_at} stop_after={stop_after}");
    let pass_deadline = Instant::now() + Duration::from_secs(600);
    loop {
        if let Some(status) = child.try_wait()? {
            anyhow::bail!(
                "the observer exited before pass {}: {}",
                mapped_at + stop_after,
                observer_evidence(&observer_out, &out, &format!("exited {status}"))
            );
        }
        if max_applied_pass(&observer_out).is_some_and(|pass| pass >= mapped_at + stop_after) {
            break;
        }
        ensure!(
            Instant::now() < pass_deadline,
            "no applied pass {} in 600s (observer pid={}): a product stall, not a verdict: {}",
            mapped_at + stop_after,
            child.id(),
            observer_evidence(&observer_out, &out, "still running")
        );
        std::thread::sleep(Duration::from_millis(100));
    }
    println!(
        "SCALE2_E2E pass {} applied; stopping the observer",
        mapped_at + stop_after
    );
    // SAFETY: SIGTERM to the owned observer child; the pressure lane
    // uses the same shape. SIGTERM ends capture cleanly (exit 0 with
    // the final report); SIGKILL is only the last-resort reap, and a
    // kill-9 exit always fails.
    let term = unsafe { libc::kill(child.id() as libc::pid_t, libc::SIGTERM) };
    if term != 0 {
        if let Some(status) = child.try_wait()? {
            anyhow::bail!(
                "the observer exited before the stop (SIGTERM unsent): {}",
                observer_evidence(&observer_out, &out, &format!("exited {status}"))
            );
        }
        anyhow::bail!("SIGTERM to the running observer failed");
    }
    let term_deadline = Instant::now() + Duration::from_secs(30);
    let status = loop {
        if let Some(status) = child.try_wait()? {
            break status;
        }
        if Instant::now() >= term_deadline {
            child.kill()?;
            let status = child.wait()?;
            anyhow::bail!(
                "the observer ignored SIGTERM for 30s (reaped as {status}): {}",
                observer_evidence(&observer_out, &out, &format!("exited {status}"))
            );
        }
        std::thread::sleep(Duration::from_millis(100));
    };
    // Twin only (cf. the headline cell): the ledger mapped post-gate
    // and must still be running its paced loop at observer stop, so
    // the verdict's bound calls are real, not a dead workload with
    // ambient gaps. The prearmed cell keeps its historical shape.
    if !prearm_module {
        target.ensure_alive("at observer stop")?;
    }
    target.kill();
    drop(holder);
    let rc = status.code().unwrap_or(-1);
    println!("SCALE2_E2E observer rc={rc}");
    ensure!(
        rc == 0,
        "inventory --system --manifest exits 0, got {rc}: {}",
        observer_evidence(&observer_out, &out, &format!("exited {status}"))
    );
    if let Ok(text) = std::fs::read_to_string(&observer_out) {
        for line in text.lines().filter(|line| line.contains("semantic calls:")) {
            println!("SCALE2_E2E {line}");
        }
    }
    let report: serde_json::Value = serde_json::from_slice(&std::fs::read(&out)?)?;
    let occupied = report
        .get("budgets")
        .and_then(|budgets| budgets.get("endpoints"))
        .and_then(|endpoints| endpoints.get("occupied"))
        .and_then(serde_json::Value::as_u64)
        .context("budgets.endpoints.occupied")?;
    println!("SCALE2_E2E endpoints_occupied={occupied}");
    ensure!(
        occupied >= endpoint_target,
        "{endpoint_target}+ endpoints are admitted, got {occupied}"
    );
    let dir_prefix = workload
        .dir
        .path()
        .to_str()
        .context("work dir")?
        .to_string();
    let modules = report
        .get("modules")
        .and_then(serde_json::Value::as_array)
        .context("modules array")?;
    let copy_modules = modules
        .iter()
        .filter(|module| {
            module
                .get("paths")
                .and_then(serde_json::Value::as_array)
                .is_some_and(|paths| {
                    paths.iter().any(|path| {
                        path.as_str()
                            .is_some_and(|path| path.starts_with(&dir_prefix))
                    })
                })
        })
        .count();
    println!("SCALE2_E2E copy_modules={copy_modules}");
    ensure!(
        copy_modules >= copies.len(),
        "every scale copy is a discovered module"
    );
    // The KI-17 control engaged: exactly one prearm[] row names the
    // ledger's module, it was observed mapped, and its offsets
    // attached (non-null stamp). Dropping --prearm-module leaves no
    // row and fails here even on a quiet host where the edge might
    // still form, so this pins the mechanism rather than luck. The
    // twin asserts the converse: no row names the module, pinning
    // the un-prearmed late path (a row here would mean the control
    // leaked back in).
    if prearm_module {
        let prearm = report
            .get("prearm")
            .and_then(serde_json::Value::as_array)
            .context("prearm array")?;
        let pinned = prearm
            .iter()
            .filter(|row| row.get("path").and_then(serde_json::Value::as_str) == Some(module))
            .collect::<Vec<_>>();
        ensure!(
            pinned.len() == 1,
            "exactly one prearm row names the ledger module, got {}",
            pinned.len()
        );
        ensure!(
            pinned[0].get("mapped").and_then(serde_json::Value::as_bool) == Some(true),
            "the pre-armed ledger module was observed mapped"
        );
        ensure!(
            pinned[0]
                .get("attached_at_ns")
                .is_some_and(|stamp| !stamp.is_null()),
            "the pre-armed offsets attached"
        );
        println!("SCALE2_E2E prearm_mapped={module}");
    } else {
        let armed = report
            .get("prearm")
            .and_then(serde_json::Value::as_array)
            .is_some_and(|prearm| {
                prearm
                    .iter()
                    .any(|row| row.get("path").and_then(serde_json::Value::as_str) == Some(module))
            });
        ensure!(
            !armed,
            "the twin runs un-prearmed: no prearm row may name the ledger module"
        );
        println!("SCALE2_E2E prearm=none");
    }
    let gaps = report
        .get("gaps")
        .and_then(serde_json::Value::as_array)
        .context("gaps array")?;
    {
        use std::collections::BTreeMap;
        let mut subjects: BTreeMap<&str, usize> = BTreeMap::new();
        for gap in gaps {
            if let Some(subject) = gap.get("subject").and_then(serde_json::Value::as_str) {
                *subjects.entry(subject).or_default() += 1;
            }
        }
        println!("SCALE2_E2E gaps={subjects:?}");
    }
    print_scale_shed_reasons(gaps);
    let callers = report
        .get("callers")
        .and_then(serde_json::Value::as_array)
        .context("callers array")?;
    // The ledger may still hold a live caller row, or it may have
    // exited and folded into departed_use (v0.8.0 folding): either way
    // its S1 evidence must be present and populated, never silently
    // dropped. No route-loss fallback: this cell proves edges form at
    // scale.
    let ledger_caller = callers
        .iter()
        .find(|caller| {
            caller.get("pid").and_then(serde_json::Value::as_u64) == Some(u64::from(ledger_pid))
        })
        .and_then(|caller| caller.get("id"))
        .and_then(serde_json::Value::as_str);
    let folded_ledger = report
        .get("modules")
        .and_then(serde_json::Value::as_array)
        .map(|modules| {
            modules
                .iter()
                .filter_map(|module| module.get("departed_use"))
                .flat_map(|departed| {
                    departed
                        .get("identities")
                        .and_then(serde_json::Value::as_array)
                        .map(|identities| {
                            identities.iter().filter(|ident| {
                                ident.get("pid").and_then(serde_json::Value::as_u64)
                                    == Some(u64::from(ledger_pid))
                            })
                        })
                        .into_iter()
                        .flatten()
                })
                .collect::<Vec<_>>()
        })
        .unwrap_or_default();
    ensure!(
        ledger_caller.is_some() || !folded_ledger.is_empty(),
        "the ledger caller has a caller row or a folded identity"
    );
    if let Some(ledger_caller) = ledger_caller {
        println!("SCALE2_E2E ledger_caller={ledger_caller} (live)");
    } else {
        println!(
            "SCALE2_E2E ledger folded identities={} (exited)",
            folded_ledger.len()
        );
    }
    let edges = report
        .get("semantic_edges")
        .and_then(serde_json::Value::as_array)
        .context("semantic_edges array")?;
    println!("SCALE2_E2E semantic_edges={}", edges.len());
    // Strict R-51 verdict for the long-running caller: a populated edge
    // (mechanisms, calls, a CKR_OK API result), never a silent drop.
    let mut populated = 0usize;
    if let Some(ledger_caller) = ledger_caller {
        for edge in edges.iter().filter(|edge| {
            edge.get("caller").and_then(serde_json::Value::as_str) == Some(ledger_caller)
        }) {
            let Some(mechanisms) = edge.get("mechanisms").and_then(serde_json::Value::as_array)
            else {
                continue;
            };
            if mechanisms.is_empty() {
                continue;
            }
            let (calls, ok) = mechanism_proof(mechanisms)?;
            ensure!(calls > 0, "the edge records mechanism calls");
            ensure!(ok, "the edge records a CKR_OK API result");
            let api_returns = edge
                .get("api_returns")
                .and_then(|returns| returns.get("count"))
                .and_then(serde_json::Value::as_u64)
                .unwrap_or(0);
            ensure!(api_returns > 0, "the edge records API returns");
            ensure!(
                edge.get("semantics").and_then(serde_json::Value::as_str) == Some("observed"),
                "the edge semantics are observed"
            );
            populated += 1;
        }
    } else {
        // Folded: the departed aggregate carries the same per-mechanism
        // rows (calls, CKR_OK returns) plus folded entry/API-return
        // totals. The per-edge "observed" string folds into the label
        // distribution, which the helper checks directly
        // (`semantics.labels.observed > 0`), like the live arm checks
        // the string. Only aggregates that folded the ledger caller
        // count (see count_folded_ledger_aggregates).
        populated += count_folded_ledger_aggregates(&report, ledger_pid)?;
    }
    println!("SCALE2_E2E populated_edges={populated}");
    if prearm_module {
        ensure!(
            populated > 0,
            "the long-running caller grows a populated S1 edge"
        );
    } else {
        // Twin verdict (KI-17 path): nonzero bound main-phase work
        // plus, per the bound calls, an attached edge or a
        // ledger-bound named gap (a refusal naming the ledger caller,
        // or pre-registration use naming the ledger caller and
        // module). The transcript carries per-call singleton rows
        // (--ledger-singletons above); the report arrays carry the
        // edge, gap and module records.
        let transcript = std::fs::read_to_string(&ledger_out)?;
        let main_calls = scale_ledger_phase_calls(&transcript, "main");
        let refused = ledger_caller.is_some_and(|caller| ledger_admission_refused(gaps, caller));
        let prereg = ledger_caller.is_some_and(|caller| {
            ledger_preregistration_gap(gaps, caller, &ledger_module_labels(&report, module))
        });
        // Single bound caller: the holder maps but never calls, and
        // ambient callers carry no bound-work expectation, so a
        // silenced second caller cannot arise live; the shape is
        // pinned by unit test only.
        let other_silenced = false;
        println!(
            "SCALE2_E2E twin_inputs main={main_calls} refused={refused} prereg={prereg} silenced={other_silenced}"
        );
        let verdict =
            scale_late_provider_verdict(populated, main_calls, refused, prereg, other_silenced)?;
        println!("SCALE2_E2E verdict={verdict}");
    }
    let observations = report
        .get("object_observations")
        .context("object_observations")?;
    ensure!(
        observations
            .get("status")
            .and_then(serde_json::Value::as_str)
            == Some("unavailable")
            && observations
                .get("reason")
                .and_then(serde_json::Value::as_str)
                == Some("journal_unavailable"),
        "key operations stay unavailable on the S1 path"
    );
    println!("SCALE2_E2E edges={} rc=0", edges.len());
    scale_evidence.disarm();
    Ok(())
}

/// Judge `object_observations` against the `mt_sign` LEDGER sign
/// total. Populated: attributed rows plus the named unknown sign
/// buckets must equal the ledger exactly, every unknown sign
/// reason must be a known MT race bucket, and at least one sign
/// must land in a row (an all-unknown run would be vacuous). A
/// build without the journal pins the `journal_unavailable`
/// refusal instead of exact rows; on a journal-carrying build the
/// same refusal is a journal regression and fails. Anything else
/// fails as silently wrong. Returns a one-line summary.
fn judge_mt_key_observations(
    observations: &serde_json::Value,
    ledger_signs: u64,
) -> Result<String> {
    let status = observations
        .get("status")
        .and_then(serde_json::Value::as_str)
        .context("object_observations status")?;
    if status == "unavailable" {
        let reason = observations
            .get("reason")
            .and_then(serde_json::Value::as_str)
            .context("object_observations reason")?;
        ensure!(
            reason == "journal_unavailable",
            "key rows refused with {reason}, want the pinned journal_unavailable refusal"
        );
        ensure!(
            env!("P11SCOPE_JOURNAL_ENABLED") != "1",
            "journal build refused key rows with journal_unavailable: a journal regression, not the pinned journal-less refusal"
        );
        return Ok(format!("refused={reason}"));
    }
    ensure!(
        status == "populated",
        "object_observations status is {status}, want populated or the pinned refusal"
    );
    judge_mt_key_counts(observations, ledger_signs, |_| true)
}

/// The part of the judgement about the counts: each signature of the ledger
/// stands in a key row or is named as one whose key is not known. Only the
/// key rows that `of_the_ledger` accepts count: other programs may have some.
fn judge_mt_key_counts(
    observations: &serde_json::Value,
    ledger_signs: u64,
    of_the_ledger: impl Fn(&serde_json::Value) -> bool,
) -> Result<String> {
    // A signature whose return no hook saw is told with an unknown outcome.
    let told = |row: &serde_json::Value| {
        let count = |field| row.get(field).and_then(serde_json::Value::as_u64);
        count("completed").unwrap_or(0) + count("unknown").unwrap_or(0)
    };
    let rows = observations
        .get("key_operations")
        .and_then(serde_json::Value::as_array)
        .context("key_operations rows")?;
    let rows_done: u64 = rows
        .iter()
        .filter(|row| row.get("category").and_then(serde_json::Value::as_str) == Some("sign"))
        .filter(|row| of_the_ledger(row))
        .map(told)
        .sum();
    let unknown = observations
        .get("unknown_key_operations")
        .and_then(serde_json::Value::as_array)
        .context("unknown_key_operations")?;
    let mut unknown_done = 0u64;
    for bucket in unknown
        .iter()
        .filter(|bucket| bucket.get("category").and_then(serde_json::Value::as_str) == Some("sign"))
    {
        let reason = bucket
            .get("reason")
            .and_then(serde_json::Value::as_str)
            .context("unknown sign reason")?;
        ensure!(
            reason == "key_join_lost" || reason == "unbound",
            "unknown sign bucket {reason} is not a known MT race bucket"
        );
        unknown_done += told(bucket);
    }
    ensure!(
        rows_done + unknown_done == ledger_signs,
        "observer-vs-ledger sign mismatch: rows {rows_done} + unknown {unknown_done} != ledger {ledger_signs}"
    );
    ensure!(
        rows_done > 0,
        "no sign landed in a key row: rows 0 + unknown {unknown_done} is vacuous"
    );
    Ok(format!(
        "rows={rows_done} unknown={unknown_done} total={ledger_signs} nrows={}",
        rows.len()
    ))
}

/// Parse the `mt_sign` LEDGER line: the `key_operations.signs`
/// total, cross-checked against the C_Sign function attempts.
fn mt_sign_ledger_signs(transcript: &str) -> Result<u64> {
    for line in transcript.lines() {
        let Some(payload) = line.strip_prefix("LEDGER ") else {
            continue;
        };
        let ledger: serde_json::Value = serde_json::from_str(payload).context("LEDGER json")?;
        ensure!(
            ledger.get("complete").and_then(serde_json::Value::as_bool) == Some(true),
            "LEDGER is incomplete"
        );
        let signs = ledger
            .pointer("/key_operations/signs")
            .and_then(serde_json::Value::as_u64)
            .context("LEDGER key_operations.signs")?;
        let attempts: u64 = ledger
            .get("functions")
            .and_then(serde_json::Value::as_array)
            .context("LEDGER functions")?
            .iter()
            .filter(|entry| entry.get("name").and_then(serde_json::Value::as_str) == Some("C_Sign"))
            .map(|entry| {
                entry
                    .get("attempts")
                    .and_then(serde_json::Value::as_u64)
                    .unwrap_or(0)
            })
            .sum();
        ensure!(
            attempts == signs,
            "LEDGER signs {signs} disagree with C_Sign attempts {attempts}"
        );
        return Ok(signs);
    }
    anyhow::bail!("no LEDGER line in the workload transcript")
}

/// Wait until the workload edge is native-matched in the event
/// stream: an `edge_observed` record for the workload pid and the
/// TARGET provider identity whose coverage is `counted` or
/// `watched_no_use`. Inventory counts only post-match calls, so
/// the cell opens the workload gate only after the match.
fn mt_key_wait_matched(event_log: &Path, transcript: &str, pid: u32) -> Result<()> {
    let mut identity = None;
    for line in transcript.lines() {
        if let Some(payload) = line.strip_prefix("TARGET ") {
            let target: serde_json::Value = serde_json::from_str(payload).context("TARGET json")?;
            let dev = target.get("dev").context("TARGET dev")?;
            identity = Some((
                dev.get(0)
                    .and_then(serde_json::Value::as_u64)
                    .context("dev major")?,
                dev.get(1)
                    .and_then(serde_json::Value::as_u64)
                    .context("dev minor")?,
                target
                    .get("ino")
                    .and_then(serde_json::Value::as_u64)
                    .context("TARGET ino")?,
            ));
            break;
        }
    }
    let (major, minor, ino) = identity.context("no TARGET line in the workload transcript")?;
    let deadline = Instant::now() + Duration::from_secs(30);
    loop {
        let text = std::fs::read_to_string(event_log).unwrap_or_default();
        for line in text.lines() {
            let record: serde_json::Value = match serde_json::from_str(line) {
                Ok(record) => record,
                Err(_) => continue,
            };
            if record.get("kind").and_then(serde_json::Value::as_str) != Some("edge_observed") {
                continue;
            }
            let event = record.get("event").context("edge_observed event")?;
            let context = event.get("identity_context").context("identity_context")?;
            let caller = context.get("caller").context("caller")?;
            if caller.get("pid").and_then(serde_json::Value::as_u64) != Some(u64::from(pid)) {
                continue;
            }
            let module = context.get("module").context("module")?;
            if module
                .get("device_major")
                .and_then(serde_json::Value::as_u64)
                != Some(major)
                || module
                    .get("device_minor")
                    .and_then(serde_json::Value::as_u64)
                    != Some(minor)
                || module.get("inode").and_then(serde_json::Value::as_u64) != Some(ino)
            {
                continue;
            }
            let state = event
                .pointer("/entries/coverage/state")
                .and_then(serde_json::Value::as_str)
                .unwrap_or("");
            if state == "counted" || state == "watched_no_use" {
                return Ok(());
            }
        }
        ensure!(
            Instant::now() < deadline,
            "workload edge for pid {pid} never native-matched"
        );
        std::thread::sleep(Duration::from_millis(50));
    }
}

/// Multi-threaded per-key accounting: `inventory --pid --capture
/// native --key-operations --manifest` over 8 threads x 50
/// C_Sign calls in one `mt_sign` process attributes every sign
/// either to a key row or to a named MT race bucket
/// (`key_join_lost`, `unbound`): rows plus unknown equal the
/// LEDGER exactly, never silently wrong. The single-thread
/// control lands all signs in one row with zero unknown; under 8
/// threads the attributed/unknown split varies run to run while
/// the total stays exact. A build without the journal pins the
/// `journal_unavailable` refusal. Needs an observer binary via
/// `P11SCOPE_E2E_OBSERVER` or a `p11scope` sibling of this test
/// binary. Prints MTKEY lines. Root BPF lane, serial, about a
/// minute.
#[test]
#[ignore = "privileged: mt per-key sign rows plus named race buckets equal the ledger exactly"]
fn privileged_inventory_pid_key_operations_mt_sign_rows_exact() -> Result<()> {
    let module = softhsm_path()?;
    let observer = observer_binary()?;
    let workload = E2eWorkload::build_with(&module, &mt_sign_source(), "mt_sign", "mtkey")?;
    let outcome = mt_key_inner(&workload, &module, &observer);
    keep_workload_on_failure(workload, outcome, "MTKEY")
}

fn mt_key_inner(workload: &E2eWorkload, module: &str, observer: &Path) -> Result<()> {
    let manifest = live_manifest(workload, module, MT_SIGN_FUNCTIONS, "mtkey-live.json")?;
    let out = workload.path("inv.json");
    let event_log = workload.path("events.jsonl");
    let gate = workload.path("gate");
    let workload_out = workload.path("mt_sign.out");
    let observer_out = workload.path("observer.out");
    let mut target = workload.spawn_mt_sign(&workload_out, module, &gate, 8, 50)?;
    target.wait_for("READY ", Duration::from_secs(30))?;
    let pid = target.child.id();
    println!("MTKEY workload spawned pid={pid} gate={}", gate.display());
    let observer_log = std::fs::File::create(&observer_out)?;
    let mut child = Command::new(observer)
        .args([
            "inventory",
            "--pid",
            &pid.to_string(),
            "--capture",
            "native",
            "--key-operations",
            "--manifest",
            manifest.to_str().context("manifest path")?,
            "--event-log",
            event_log.to_str().context("event log path")?,
            "--duration",
            "30",
            "--json",
            "-o",
            out.to_str().context("out path")?,
        ])
        .stdin(Stdio::null())
        .stdout(observer_log.try_clone()?)
        .stderr(observer_log)
        .die_with_parent()
        .spawn()
        .context("spawning observer")?;
    println!("MTKEY observer spawned pid={}", child.id());
    let needle_deadline = Instant::now() + Duration::from_secs(60);
    loop {
        let active = std::fs::read_to_string(&observer_out).is_ok_and(|text| {
            text.lines()
                .any(|line| line.contains("native usage lane active"))
        });
        if active {
            break;
        }
        if let Some(status) = child.try_wait()? {
            anyhow::bail!(
                "the observer exited before the usage lane activated: {}",
                observer_evidence(&observer_out, &out, &format!("exited {status}"))
            );
        }
        target.ensure_alive("before the usage lane activated")?;
        ensure!(
            Instant::now() < needle_deadline,
            "usage lane never activated (observer pid={}): {}",
            child.id(),
            observer_evidence(&observer_out, &out, "still running")
        );
        std::thread::sleep(Duration::from_millis(50));
    }
    let transcript = std::fs::read_to_string(&workload_out)?;
    mt_key_wait_matched(&event_log, &transcript, pid)?;
    std::fs::write(&gate, b"open\n")?;
    println!("MTKEY gate opened");
    target.wait_for("LEDGER ", Duration::from_secs(120))?;
    let transcript = std::fs::read_to_string(&workload_out)?;
    let ledger_signs = mt_sign_ledger_signs(&transcript)?;
    target.ensure_alive("after LEDGER before the observer stopped")?;
    let stop_deadline = Instant::now() + Duration::from_secs(120);
    let status = loop {
        if let Some(status) = child.try_wait()? {
            break status;
        }
        ensure!(
            Instant::now() < stop_deadline,
            "the observer did not stop: {}",
            observer_evidence(&observer_out, &out, "still running")
        );
        std::thread::sleep(Duration::from_millis(50));
    };
    ensure!(
        status.success(),
        "the observer exited with {status}: {}",
        observer_evidence(&observer_out, &out, &format!("exited {status}"))
    );
    let report: serde_json::Value =
        serde_json::from_str(&std::fs::read_to_string(&out)?).context("observer report json")?;
    let observations = report
        .get("object_observations")
        .context("object_observations")?;
    let verdict = judge_mt_key_observations(observations, ledger_signs)?;
    println!("MTKEY {verdict} ledger={ledger_signs}");
    Ok(())
}
