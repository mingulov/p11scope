
const STEP: Duration = Duration::from_secs(60);

/// One sequential worker's table slot: 12 distinct non-getter
/// ordinals of the 3.0 table ((3, 68, 69) are the getters), each
/// with its standard-layout name. Worker `i` calls only
/// `ORDINALS[i]` so its calls are distinguishable in the profile.
const ORDINALS: [(u32, &str); 12] = [
    (0, "C_Initialize"),
    (1, "C_Finalize"),
    (2, "C_GetInfo"),
    (4, "C_GetSlotList"),
    (5, "C_GetSlotInfo"),
    (6, "C_GetTokenInfo"),
    (7, "C_GetMechanismList"),
    (8, "C_GetMechanismInfo"),
    (9, "C_InitToken"),
    (10, "C_InitPIN"),
    (11, "C_SetPIN"),
    (12, "C_OpenSession"),
];

/// One sequential worker's ground truth from its DONE ledger line.
#[derive(Debug, Clone, PartialEq, Eq)]
struct WorkerGroundTruth {
    /// Script order (arrival order over the sequential stdout pipe).
    index: usize,
    ordinal: u32,
    name: &'static str,
    /// Expected table calls (one per round).
    calls: u64,
    /// CLOCK_MONOTONIC nanoseconds around the call burst, same clock
    /// the observer stamps its attach instants with.
    burst_start_ns: u64,
    burst_end_ns: u64,
}

/// Exact accounting per the 16:20 ruling, pure over the parsed
/// report plus the workers' ledgers: observed + disclosed-missed ==
/// ground truth, misses only inside the disclosed pre-first-attach
/// window. Any mid-capture (post-attach) loss fails:
///
/// * every worker's function resolves to at most one row of the
///   provider's own module (no alias fan-out, no wrong-module
///   count, no overcount above the ledger);
/// * at least one worker is fully observed (the positive: learning
///   attached something);
/// * zeros form a run prefix with at most one partial immediately
///   after them (any hole, late partial or zero after a partial is
///   a post-attach loss);
/// * every miss is disclosed per worker: a fully-missed burst
///   ends before its own endpoint's first attach began, or inside a
///   disclosed `mapped_unattached` table window starting after that
///   attach (a re-attach gap), when the attach is disclosed — else
///   inside one disclosed window; the boundary partial straddles its
///   own endpoint's first attach, or starts inside such a later
///   window, when the attach is disclosed — else starts inside one
///   such window (a known endpoint attach overrides a spanning or
///   pre-attach module-wide window, which cannot disclose a
///   per-endpoint post-attach miss);
/// * no BPF event loss is on the record (counts would be lower
///   bounds, not exact);
/// * getter-only slots stay withheld while learned standard-layout
///   slots are authorized and their mechanism accounting is exact
///   (17:14: getter-only tables are names-only/never decoded; E1
///   file-scanned tables with interface-linkage evidence may decode
///   mechanisms; THIS cell's 12 ordinals carry none, so every
///   mechanism counter is zero here).
fn check_exact_accounting(
    report: &serde_json::Value,
    provider_path: &str,
    workers: &[WorkerGroundTruth],
) -> Result<()> {
    ensure!(
        !workers.is_empty(),
        "no worker ledgers: the ground truth is empty"
    );
    let functions = report
        .get("functions")
        .and_then(serde_json::Value::as_array)
        .context("observed profile has no functions array")?;
    let evidence = report
        .get("evidence")
        .context("observed profile has no evidence object")?;
    let event_loss = evidence
        .get("event_loss")
        .and_then(serde_json::Value::as_u64)
        .unwrap_or(0);
    ensure!(
        event_loss == 0,
        "event_loss={event_loss}: counts are lower bounds, exact accounting cannot pass"
    );
    let modules = evidence
        .get("discovery")
        .and_then(serde_json::Value::as_array)
        .context("observed profile has no evidence.discovery array")?;
    let module = modules
        .iter()
        .find(|module| {
            module
                .get("path")
                .and_then(serde_json::Value::as_str)
                .is_some_and(|path| path == provider_path)
        })
        .with_context(|| format!("no discovery record for the fixture provider {provider_path}"))?;
    let module_id = module.get("module").or(Some(module));
    let matches_provider = |row: &serde_json::Value| -> bool {
        let row_module = match row.get("module") {
            Some(row_module) => row_module,
            None => return false,
        };
        let Some(want) = module_id else {
            return false;
        };
        want.get("sha256") == row_module.get("sha256")
            && want.get("ino") == row_module.get("ino")
            && want.get("dev") == row_module.get("dev")
    };
    // Per-worker observed counts, each from exactly the provider's
    // own row (absent = the slot never attached = zero observed),
    // plus each present row's probed endpoint for the per-endpoint
    // miss disclosure below.
    let mut observed: Vec<u64> = Vec::with_capacity(workers.len());
    let mut endpoints: Vec<Option<u64>> = Vec::with_capacity(workers.len());
    for worker in workers {
        let rows: Vec<&serde_json::Value> = functions
            .iter()
            .filter(|function| {
                matches_provider(function)
                    && function
                        .get("names")
                        .and_then(serde_json::Value::as_array)
                        .is_some_and(|names| {
                            names
                                .iter()
                                .any(|name| name.as_str().is_some_and(|name| name == worker.name))
                        })
            })
            .collect();
        ensure!(
            rows.len() <= 1,
            "worker {} ({}): {} provider rows name it, ambiguous attribution (alias fan-out?)",
            worker.index,
            worker.name,
            rows.len(),
        );
        let calls = match rows.first() {
            None => 0,
            Some(row) => {
                ensure!(
                    !row.get("aliased")
                        .and_then(serde_json::Value::as_bool)
                        .unwrap_or(false),
                    "worker {} ({}): its row is aliased, the count is not exact",
                    worker.index,
                    worker.name,
                );
                row.get("calls")
                    .and_then(serde_json::Value::as_u64)
                    .unwrap_or(0)
            }
        };
        ensure!(
            calls <= worker.calls,
            "worker {} ({}): observed {calls} above the {} ledger calls (overcount)",
            worker.index,
            worker.name,
            worker.calls,
        );
        observed.push(calls);
        endpoints.push(rows.first().and_then(|row| {
            row.get("target")
                .and_then(|target| target.get("file_offset"))
                .and_then(serde_json::Value::as_u64)
        }));
    }
    let full = workers.iter().filter(|worker| {
        observed
            .get(worker.index)
            .is_some_and(|calls| *calls == worker.calls)
    });
    ensure!(
        full.count() > 0,
        "no worker fully observed: learning attached nothing (base shape)"
    );
    // Miss shape: zeros form a run prefix, at most one partial sits
    // immediately after them, the rest is fully observed. Anything
    // else is a mid-capture (post-attach) loss: a zero is honest
    // only before every observed worker, partial or full.
    let mut partials = 0usize;
    let mut first_full: Option<usize> = None;
    let mut first_partial: Option<usize> = None;
    for (index, worker) in workers.iter().enumerate() {
        let calls = observed[index];
        if calls == worker.calls {
            first_full.get_or_insert(index);
        } else if calls == 0 {
            ensure!(
                first_full.is_none() && first_partial.is_none(),
                "worker {index} ({}) missed after worker {} was {}: \
                 a mid-capture loss, never a pre-first-attach window",
                worker.name,
                first_full.or(first_partial).unwrap_or(0),
                if first_full.is_some() {
                    "fully observed"
                } else {
                    "partially observed"
                },
            );
        } else {
            partials += 1;
            ensure!(
                partials <= 1,
                "workers partially observed twice: a mid-capture loss, never one attach boundary"
            );
            ensure!(
                first_full.is_none(),
                "a partial worker follows a fully observed one: a mid-capture loss, never the attach boundary"
            );
            first_partial.get_or_insert(index);
        }
    }
    // Every miss is disclosed per worker, never against the latest
    // window end. A known endpoint attach overrides a spanning or
    // pre-attach module-wide window — but not a LATER one: a
    // fully-missed burst ends before its own endpoint's first attach
    // began (no call entered before `began_ns` can be counted), or
    // inside a disclosed window starting after that attach (an
    // honest re-attach gap); the boundary partial's own endpoint
    // attach began mid-burst, or the burst starts inside such a
    // later window. Window containment excuses a miss only in a
    // later window while the endpoint's own attach is disclosed, or
    // in any window while it is undisclosed. A burst in a hole
    // between two windows, or past its endpoint's attach with no
    // later window over it, is an undisclosed mid-capture loss.
    let windows = module
        .get("unobserved_windows")
        .and_then(serde_json::Value::as_array)
        .context("the provider record discloses no unobserved windows")?;
    let table_windows: Vec<(u64, u64)> = windows
        .iter()
        .filter(|window| {
            window
                .get("reason")
                .and_then(serde_json::Value::as_str)
                .is_some_and(|reason| reason == "mapped_unattached")
        })
        .filter_map(|window| {
            Some((
                window.get("start_ns").and_then(serde_json::Value::as_u64)?,
                window.get("end_ns").and_then(serde_json::Value::as_u64)?,
            ))
        })
        .collect();
    ensure!(
        !table_windows.is_empty(),
        "the provider record discloses no mapped_unattached table window"
    );
    // Each endpoint's first attach by file offset: `began_ns` is
    // `None` when no clock could be read, and then the endpoint
    // discloses nothing.
    let attach_points: Vec<(u64, Option<u64>)> = module
        .get("first_attach_points")
        .and_then(serde_json::Value::as_array)
        .map(|points| {
            points
                .iter()
                .filter_map(|point| {
                    Some((
                        point
                            .get("file_offset")
                            .and_then(serde_json::Value::as_u64)?,
                        point.get("began_ns").and_then(serde_json::Value::as_u64),
                    ))
                })
                .collect()
        })
        .unwrap_or_default();
    let attach_began = |endpoint: Option<u64>| -> Option<u64> {
        let endpoint = endpoint?;
        attach_points
            .iter()
            .find(|(offset, _)| *offset == endpoint)
            .and_then(|(_, began)| *began)
    };
    for (index, worker) in workers.iter().enumerate() {
        let calls = observed[index];
        if calls == worker.calls {
            continue;
        }
        let began = attach_began(endpoints[index]);
        if calls == 0 {
            let contained = table_windows
                .iter()
                .any(|(start, end)| *start <= worker.burst_start_ns && worker.burst_end_ns <= *end);
            let pre_attach = began.is_some_and(|began| worker.burst_end_ns <= began);
            let later_contained = began.is_some_and(|began| {
                table_windows.iter().any(|(start, end)| {
                    began < *start && *start <= worker.burst_start_ns && worker.burst_end_ns <= *end
                })
            });
            let disclosed = match began {
                Some(_) => pre_attach || later_contained,
                None => contained,
            };
            let cause = match began {
                Some(began) => format!(
                    "ending after its own endpoint's first attach (began {began}ns) and inside \
                     no single disclosed mapped_unattached table window starting after that \
                     attach ({table_windows:?})"
                ),
                None => format!(
                    "inside no single disclosed mapped_unattached table window \
                     ({table_windows:?}) with its endpoint's first attach undisclosed"
                ),
            };
            ensure!(
                disclosed,
                "worker {index} ({}) missed with its burst [{}ns, {}ns]: {cause}: an \
                 undisclosed mid-capture loss",
                worker.name,
                worker.burst_start_ns,
                worker.burst_end_ns,
            );
        } else {
            let start_covered = table_windows.iter().any(|(start, end)| {
                *start <= worker.burst_start_ns && worker.burst_start_ns < *end
            });
            let attach_in_burst = began
                .is_some_and(|began| worker.burst_start_ns < began && began < worker.burst_end_ns);
            let later_start_covered = began.is_some_and(|began| {
                table_windows.iter().any(|(start, end)| {
                    began < *start
                        && *start <= worker.burst_start_ns
                        && worker.burst_start_ns < *end
                })
            });
            let disclosed = match began {
                Some(_) => attach_in_burst || later_start_covered,
                None => start_covered,
            };
            let cause = match began {
                Some(began) => format!(
                    "starting inside no disclosed mapped_unattached table window starting \
                     after its own endpoint's first attach (began {began}ns) and straddling \
                     no endpoint first attach of its own"
                ),
                None => format!(
                    "starting inside no disclosed mapped_unattached table window \
                     ({table_windows:?}) with its endpoint's first attach undisclosed"
                ),
            };
            ensure!(
                disclosed,
                "worker {index} ({}) partially observed with its burst [{}ns, {}ns]: {cause}: \
                 an undisclosed mid-capture loss",
                worker.name,
                worker.burst_start_ns,
                worker.burst_end_ns,
            );
        }
    }
    let ground: u64 = workers.iter().map(|worker| worker.calls).sum();
    let seen: u64 = observed.iter().sum();
    let missed = ground.saturating_sub(seen);
    ensure!(
        seen + missed == ground,
        "observed ({seen}) + disclosed-missed ({missed}) != ground truth ({ground})"
    );
    println!("TABLE_CELL exact accounting: observed={seen} missed={missed} ground={ground}");
    // 17:14 positive mechanism/getter assertions. The 20:50 getter-only
    // "never decoded" ruling covers ONLY getter-only tables (names shown,
    // marked unproven, never decoded). File-scanned E1-learned tables with
    // interface-linkage standard-layout evidence follow the pre-existing
    // 2026-11-11 standard-layout scan policy (plan.rs:6196-6231 grants
    // `semantic_authorized` per table target at :6276-6277): decoding their
    // mechanism arguments is ALLOWED — mechanism types are approved v3 data.
    // THIS cell's 12 ordinals (ORDINALS: C_Initialize .. C_OpenSession) carry
    // no mechanism argument (kinds::descriptor), so THIS capture must show
    // zero mechanism accounting in every counter. A future mechanism-bearing
    // worker (e.g. C_EncryptInit) decoding through a learned slot MUST fail
    // this cell by publishing a row or incrementing an unregistered counter;
    // it must never silently pass a `mechanisms.is_empty()`-only check.
    let mechanisms = report
        .get("mechanisms")
        .and_then(serde_json::Value::as_array)
        .context("observed profile has no mechanisms array")?;
    ensure!(
        mechanisms.is_empty(),
        "mechanisms published for this non-mechanism workload (its 12 ordinals carry no \
         mechanism argument; a mechanism-bearing worker must update this cell, never pass \
         silently): {mechanisms:?}"
    );
    let unregistered = evidence
        .get("unregistered_mechanisms")
        .and_then(serde_json::Value::as_u64)
        .context("observed profile evidence has no unregistered_mechanisms count")?;
    ensure!(
        unregistered == 0,
        "unregistered_mechanisms={unregistered}: a learned-slot mechanism argument was read \
         (counted, never published); this non-mechanism workload must show zero"
    );
    let gated = evidence
        .get("unregistered_standard_layout_mechanisms")
        .and_then(serde_json::Value::as_u64)
        .context(
            "observed profile evidence has no unregistered_standard_layout_mechanisms count",
        )?;
    ensure!(
        gated == 0,
        "unregistered_standard_layout_mechanisms={gated}: a standard-layout-slot mechanism value \
         outside the registered registry was counted; this non-mechanism workload must show zero"
    );
    // Getter-only slots stay withheld (the three getters), while learned
    // table slots are authorized (decode-allowed): `slots` must exceed
    // `semantic_unverified_slots`, and the withheld attribution must cite
    // the unverified slots as its cause.
    let slots = evidence
        .get("slots")
        .and_then(serde_json::Value::as_u64)
        .context("observed profile evidence has no slots count")?;
    let unverified = evidence
        .get("semantic_unverified_slots")
        .and_then(serde_json::Value::as_u64)
        .context("observed profile evidence has no semantic_unverified_slots count")?;
    ensure!(
        unverified > 0,
        "semantic_unverified_slots={unverified}: getter-only slots must stay withheld (unproven)"
    );
    ensure!(
        slots > unverified,
        "slots={slots} semantic_unverified_slots={unverified}: no learned table slot is authorized \
         (decode-allowed); the run learned nothing but getters"
    );
    let attribution = evidence
        .pointer("/gap_classes/attribution/status")
        .and_then(serde_json::Value::as_str)
        .unwrap_or("unknown");
    ensure!(
        attribution == "withheld",
        "attribution status is {attribution:?}, getter-only names must stay unproven (withheld)"
    );
    let causes = evidence
        .pointer("/gap_classes/attribution/causes")
        .and_then(serde_json::Value::as_array)
        .context("attribution gap class names no causes")?;
    ensure!(
        causes.iter().any(|cause| cause
            .as_str()
            .is_some_and(|cause| cause == "semantic_unverified_slots")),
        "attribution is withheld without the semantic_unverified_slots cause: {causes:?}"
    );
    Ok(())
}

fn repo(path: &str) -> PathBuf {
    Path::new(env!("CARGO_MANIFEST_DIR")).join(path)
}

fn observer_binary() -> Result<PathBuf> {
    if let Ok(path) = std::env::var("P11SCOPE_E2E_OBSERVER") {
        let path = PathBuf::from(path);
        ensure!(
            path.exists(),
            "P11SCOPE_E2E_OBSERVER={} is missing",
            path.display()
        );
        return Ok(path);
    }
    std::env::current_exe()?
        .parent()
        .and_then(Path::parent)
        .map(|dir| dir.join("p11scope"))
        .filter(|path| path.exists())
        .context("no observer binary: set P11SCOPE_E2E_OBSERVER or build p11scope beside this test binary")
}

/// Builds the getter-only provider and its short-lived worker. Fails
/// by name when the shape is wrong (anything but exactly the three
/// getters exported), never skips.
fn build_fixtures(dir: &Path) -> Result<(PathBuf, PathBuf)> {
    let library = dir.join("libtableprov.so");
    let status = Command::new("cc")
        .args([
            "-std=c11",
            "-O2",
            "-Wall",
            "-Wextra",
            "-Werror",
            "-shared",
            "-fPIC",
            "-fvisibility=hidden",
            "-o",
        ])
        .arg(&library)
        .arg(repo("tests/fixtures/run-learned-tables/provider.c"))
        .status()
        .context("running cc (a C compiler is required to build the fixture)")?;
    ensure!(status.success(), "provider fixture build failed");
    let worker = dir.join("worker");
    let status = Command::new("cc")
        .args(["-std=c11", "-O2", "-Wall", "-Wextra", "-Werror", "-o"])
        .arg(&worker)
        .arg(repo("tests/fixtures/run-learned-tables/worker.c"))
        .status()
        .context("running cc")?;
    ensure!(status.success(), "worker fixture build failed");
    let output = Command::new("readelf")
        .arg("--dyn-syms")
        .arg(&library)
        .output()
        .context("running readelf")?;
    ensure!(output.status.success(), "readelf --dyn-syms failed");
    let mut exported: Vec<String> = String::from_utf8_lossy(&output.stdout)
        .lines()
        .filter_map(|line| line.split_whitespace().nth(7).map(str::to_string))
        .filter(|name| name.starts_with("C_"))
        .collect();
    exported.sort();
    ensure!(
        exported
            == [
                "C_GetFunctionList".to_string(),
                "C_GetInterface".to_string(),
                "C_GetInterfaceList".to_string(),
            ],
        "the provider must export exactly the three getters, exported: {exported:?}"
    );
    Ok((library, worker))
}

fn head(log: &Path) -> String {
    std::fs::read_to_string(log)
        .map(|text| text.chars().take(1500).collect::<String>())
        .unwrap_or_default()
}

fn tail(log: &Path) -> String {
    std::fs::read_to_string(log)
        .map(|text| {
            let start = text.len().saturating_sub(2000);
            text[start..].to_string()
        })
        .unwrap_or_default()
}

/// Parses one worker DONE ledger line into ground truth. `index` is
/// the script order (arrival order over the sequential pipe).
fn parse_ledger_line(index: usize, line: &str) -> Result<WorkerGroundTruth> {
    let rest = line
        .strip_prefix("DONE worker=")
        .with_context(|| format!("ledger line without DONE worker=: {line}"))?;
    let mut calls: Option<u64> = None;
    let mut burst_start_ns: Option<u64> = None;
    let mut burst_end_ns: Option<u64> = None;
    let mut ordinal: Option<u32> = None;
    for field in rest.split_whitespace() {
        if let Some(value) = field.strip_prefix("table_calls=") {
            calls = Some(
                value
                    .parse()
                    .with_context(|| format!("ledger calls: {line}"))?,
            );
        } else if let Some(value) = field.strip_prefix("burst_start_ns=") {
            burst_start_ns = Some(
                value
                    .parse()
                    .with_context(|| format!("ledger burst_start_ns: {line}"))?,
            );
        } else if let Some(value) = field.strip_prefix("burst_end_ns=") {
            burst_end_ns = Some(
                value
                    .parse()
                    .with_context(|| format!("ledger burst_end_ns: {line}"))?,
            );
        } else if let Some(value) = field.strip_prefix("ordinal=") {
            ordinal = Some(
                value
                    .parse()
                    .with_context(|| format!("ledger ordinal: {line}"))?,
            );
        }
    }
    let (expected_ordinal, name) = ORDINALS[index];
    let ordinal = ordinal.with_context(|| format!("ledger line without ordinal: {line}"))?;
    ensure!(
        ordinal == expected_ordinal,
        "worker {index} called ordinal {ordinal}, script order says {expected_ordinal} ({name}): {line}"
    );
    let calls = calls.with_context(|| format!("ledger line without calls: {line}"))?;
    let burst_start_ns =
        burst_start_ns.with_context(|| format!("ledger line without burst_start_ns: {line}"))?;
    let burst_end_ns =
        burst_end_ns.with_context(|| format!("ledger line without burst_end_ns: {line}"))?;
    ensure!(
        burst_start_ns <= burst_end_ns,
        "worker {index} burst ends before it starts: {line}"
    );
    Ok(WorkerGroundTruth {
        index,
        ordinal,
        name,
        calls,
        burst_start_ns,
        burst_end_ns,
    })
}

#[test]
#[ignore = "privileged: default run over short-lived workers learns a getter-only provider's tables and counts their table calls"]
fn privileged_run_default_learns_tables_for_a_getter_only_provider() -> Result<()> {
    let tag = "run-learned-tables";
    let observer = observer_binary()?;
    // Fixtures live directly under /tmp (not the runner's 0700
    // TMPDIR): the observer's child is fully deprivileged (zero
    // capabilities even as root), so it cannot traverse
    // root-only directories to reach them.
    let dir = tempfile::TempDir::new_in("/tmp")?;
    std::fs::set_permissions(
        dir.path(),
        std::os::unix::fs::PermissionsExt::from_mode(0o755),
    )?;
    let (library, worker) = build_fixtures(dir.path())?;
    for path in [&library, &worker] {
        std::fs::set_permissions(path, std::os::unix::fs::PermissionsExt::from_mode(0o755))?;
    }
    // Sequential short-lived workers, pkcs11-check-shaped: each
    // dlopens, negotiates the 3.0 interface, calls its own table
    // function 10 times and lingers about a second with the
    // provider mapped (the matrix unit workers' lifetime), so the
    // owned-tree watch can scan them. Enough of them that slow
    // hosts still run most workers after the late attach lands.
    const ROUNDS_EACH: usize = 10;
    const LINGER_MS: usize = 1000;
    assert_eq!(ORDINALS.len(), 12);
    let mut script = String::from("set -e; ");
    for (index, (ordinal, _)) in ORDINALS.iter().enumerate() {
        use std::fmt::Write as _;
        write!(
            script,
            "'{}' '{}' {ROUNDS_EACH} {LINGER_MS} {ordinal} || {{ echo \"WORKER_FAIL i={index} rc=$?\"; exit 1; }}; ",
            worker.display(),
            library.display(),
        )
        .expect("script fits");
    }
    let report = dir.path().join("run.json");
    let log = dir.path().join("observer.log");
    let log_file = std::fs::File::create(&log)?;
    // `--user root`: the fixtures live in a root-only tempdir, and
    // `run` otherwise drops the child to the sudo invoker (covered
    // by its own cells), which could not execute them.
    let mut child = Command::new(&observer)
        .arg("run")
        .arg("--user")
        .arg("root")
        .arg("-o")
        .arg(&report)
        .arg("--")
        .arg("sh")
        .arg("-c")
        .arg(&script)
        .stdout(Stdio::piped())
        .stderr(log_file)
        .die_with_parent()
        .spawn()
        .context("spawning the observer")?;
    let stdout = child.stdout.take().context("observer stdout")?;
    let mut workers: Vec<WorkerGroundTruth> = Vec::new();
    for line in BufReader::new(stdout).lines().map_while(Result::ok) {
        if line.starts_with("WORKER_FAIL") {
            println!("TABLE_CELL {tag} {line}");
        }
        if line.starts_with("DONE worker=") {
            let index = workers.len();
            workers.push(parse_ledger_line(index, &line)?);
        }
    }
    let deadline = Instant::now() + STEP * 2;
    let status = loop {
        if let Some(status) = child.try_wait()? {
            break status;
        }
        ensure!(
            Instant::now() < deadline,
            "the observer never stopped: {}",
            tail(&log)
        );
        std::thread::sleep(Duration::from_millis(50));
    };
    let ledger_calls: u64 = workers.iter().map(|worker| worker.calls).sum();
    println!("TABLE_CELL {tag} observer {status}");
    println!(
        "TABLE_CELL {tag} ledger workers={}/{} table_calls={ledger_calls}",
        workers.len(),
        ORDINALS.len(),
    );
    ensure!(
        status.success(),
        "run exited {status}; log head: {}; log tail: {}",
        head(&log),
        tail(&log)
    );
    ensure!(
        workers.len() == ORDINALS.len(),
        "only {}/{} workers reported; observer log: {}",
        workers.len(),
        ORDINALS.len(),
        tail(&log)
    );
    for worker in &workers {
        ensure!(
            worker.calls == ROUNDS_EACH as u64,
            "worker {} ledger {} != expected {ROUNDS_EACH}",
            worker.index,
            worker.calls,
        );
    }
    let expected = (ORDINALS.len() * ROUNDS_EACH) as u64;
    ensure!(
        ledger_calls == expected,
        "ledger {ledger_calls} != expected {expected}"
    );
    let report: serde_json::Value = serde_json::from_slice(&std::fs::read(&report)?)?;
    check_exact_accounting(&report, &library.to_string_lossy(), &workers)
        .map_err(|error| anyhow::anyhow!("{error:#}; observer log tail: {}", tail(&log)))?;
    let table_observed: u64 = report
        .get("functions")
        .and_then(serde_json::Value::as_array)
        .map(|functions| {
            functions
                .iter()
                .filter(|function| {
                    function
                        .get("names")
                        .and_then(serde_json::Value::as_array)
                        .is_some_and(|names| {
                            names.iter().any(|name| {
                                name.as_str().is_some_and(|name| {
                                    ORDINALS.iter().any(|(_, want)| *want == name)
                                })
                            })
                        })
                })
                .filter_map(|function| function.get("calls").and_then(serde_json::Value::as_u64))
                .sum()
        })
        .unwrap_or(0);
    if table_observed < ledger_calls {
        println!("TABLE_CELL {tag} PARTIAL table_observed={table_observed} ledger={ledger_calls}");
    }
    Ok(())
}

/// The first program that uses a provider is counted too. It is a second
/// process, it calls hidden functions at once after its load and it ends: the
/// way of Firefox's network process with its own library.
#[test]
#[ignore = "privileged: default run counts the calls of the first short process that loads a getter-only provider"]
fn privileged_run_counts_the_first_process_that_loads_a_provider() -> Result<()> {
    let observer = observer_binary()?;
    // Under /tmp for the reason named in the cell above.
    let dir = tempfile::TempDir::new_in("/tmp")?;
    let open_to_all = || std::os::unix::fs::PermissionsExt::from_mode(0o755);
    std::fs::set_permissions(dir.path(), open_to_all())?;
    let (library, worker) = build_fixtures(dir.path())?;
    for path in [&library, &worker] {
        std::fs::set_permissions(path, open_to_all())?;
    }
    let report = dir.path().join("run.json");
    // `; true` keeps the shell, so that the worker is a process of its own.
    let script = format!("'{}' '{}' 10 0 0; true", worker.display(), library.display());
    let output = Command::new(&observer)
        .args(["run", "--user", "root", "-o"])
        .arg(&report)
        .args(["--", "sh", "-c", &script])
        .output()
        .context("running the observer")?;
    let text = String::from_utf8_lossy(&output.stdout);
    ensure!(output.status.success(), "run exited {}", output.status);
    ensure!(text.contains("table_calls=10"), "the worker failed: {text}");
    let report: serde_json::Value = serde_json::from_slice(&std::fs::read(&report)?)?;
    let functions = report["functions"].as_array().context("no functions")?;
    let calls: u64 = functions
        .iter()
        .filter(|function| {
            let names = function["names"].as_array();
            names.is_some_and(|names| names.iter().any(|name| name == "C_Initialize"))
        })
        .filter_map(|function| function["calls"].as_u64())
        .sum();
    ensure!(calls == 10, "{calls} of 10 calls are counted: {text}");
    Ok(())
}

/// The worker alone (no observer) prints a sane ledger: the negative
/// control that a cell failure is the observer's, not the fixture's.
#[test]
fn run_learned_tables_worker_reports_its_ledger() -> Result<()> {
    let dir = tempfile::tempdir()?;
    let (library, worker) = build_fixtures(dir.path())?;
    let output = Command::new(&worker)
        .arg(&library)
        .arg("4")
        .output()
        .context("running the worker")?;
    if !output.status.success() {
        bail!(
            "worker exited {}: {}",
            output.status,
            String::from_utf8_lossy(&output.stderr)
        );
    }
    let line = String::from_utf8_lossy(&output.stdout);
    ensure!(
        line.starts_with("DONE worker=") && line.contains("table_calls=12"),
        "unexpected worker ledger: {line:?}"
    );
    ensure!(
        line.contains("burst_start_ns=") && line.contains("burst_end_ns="),
        "the ledger must carry the burst window: {line:?}"
    );
    // Ordinal mode: one slot per round, still exact.
    let output = Command::new(&worker)
        .arg(&library)
        .arg("5")
        .arg("0")
        .arg("4")
        .output()
        .context("running the ordinal worker")?;
    ensure!(
        output.status.success(),
        "ordinal worker exited {}: {}",
        output.status,
        String::from_utf8_lossy(&output.stderr)
    );
    let line = String::from_utf8_lossy(&output.stdout);
    ensure!(
        line.starts_with("DONE worker=")
            && line.contains("table_calls=5")
            && line.contains("ordinal=4"),
        "unexpected ordinal ledger: {line:?}"
    );
    Ok(())
}
