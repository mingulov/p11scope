
fn man1_e2e_inner(workload: &E2eWorkload, module: &str, observer: &Path) -> Result<()> {
    let manifest = mech_manifest(workload, module)?;
    let out = workload.path("inv.json");
    let gate = workload.path("gate");
    let ledger_out = workload.path("ledger.out");
    let observer_out = workload.path("observer.out");
    // Paced, window-spanning ledger work (see MAN1_LEDGER_*): calls
    // stay in flight across the capture at a drain-sustainable rate
    // instead of the unpaced burst that flooded the ring and tripped
    // the settle backstop.
    let mut target = workload.spawn_man1(&ledger_out, module, &gate)?;
    // READY prints before the gate wait: the workload is up and its
    // dlopen is held until the cell opens the gate post-attach.
    target.wait_for("READY ", Duration::from_secs(30))?;
    // Pacing proof at the real call site (not only in the cheap pin):
    // a mutant that bypasses `spawn_man1` with an unpaced spawn fails
    // the cell here, before any observer work starts.
    assert_man1_pacing_cmdline(&mut target)?;
    println!(
        "MAN1_E2E workload spawned pid={} gate={}",
        target.child.id(),
        gate.display()
    );
    let observer_log = std::fs::File::create(&observer_out)?;
    let mut child = Command::new(observer)
        .args([
            "inventory",
            "--system",
            "--manifest",
            manifest.to_str().context("manifest path")?,
            "--duration",
            "25",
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
    println!("MAN1_E2E observer spawned pid={}", child.id());
    // Pass 0 publishes after its apply step extended the native
    // probes: opening the gate here keeps the dlopen strictly
    // post-attach without any sleep.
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
    // Late-provider proof for the documented post-attach dlopen (cf.
    // privileged_native_lane_system_late_dlopen): the workload must not
    // have mapped before its gate opens. A pre-mapped mutant fails here
    // deterministically.
    ensure!(
        !target.has("MAPPED "),
        "the late workload mapped before its gate opened"
    );
    std::fs::write(&gate, b"open\n")?;
    println!("MAN1_E2E gate opened");
    target.wait_for("MAPPED ", Duration::from_secs(60))?;
    println!("MAN1_E2E workload mapped post-gate");
    let stop_deadline = Instant::now() + Duration::from_secs(300);
    let status = loop {
        if let Some(status) = child.try_wait()? {
            break status;
        }
        ensure!(
            Instant::now() < stop_deadline,
            "the observer never stopped (pid={}): {}",
            child.id(),
            observer_evidence(&observer_out, &out, "still running")
        );
        std::thread::sleep(Duration::from_millis(100));
    };
    target.ensure_alive("at observer stop")?;
    let ledger_pid = u64::from(target.child.id());
    target.kill();
    let rc = status.code().unwrap_or(-1);
    println!("MAN1_E2E observer rc={rc}");
    ensure!(
        rc == 0,
        "inventory --system --manifest exits 0, got {rc}: {}",
        observer_evidence(&observer_out, &out, &format!("exited {status}"))
    );
    if let Ok(text) = std::fs::read_to_string(&observer_out) {
        for line in text.lines().filter(|line| line.contains("semantic calls:")) {
            println!("MAN1_E2E {line}");
        }
    }
    if let Ok(text) = std::fs::read_to_string(&ledger_out) {
        let mut lines = text.lines();
        println!("MAN1_E2E ledger head={:?}", lines.next().unwrap_or(""));
        let tail: Vec<&str> = text.lines().collect();
        println!("MAN1_E2E ledger tail={:?}", tail.last().unwrap_or(&""));
    }
    let report: serde_json::Value = serde_json::from_slice(&std::fs::read(&out)?)?;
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
        println!("MAN1_E2E gaps={subjects:?}");
        for gap in gaps.iter().filter(|gap| {
            gap.get("subject").and_then(serde_json::Value::as_str)
                == Some("semantic admission refused")
        }) {
            println!(
                "MAN1_E2E admission={}",
                gap.get("reason").unwrap_or(&serde_json::Value::Null)
            );
        }
    }
    let edges = report
        .get("semantic_edges")
        .and_then(serde_json::Value::as_array)
        .context("semantic_edges array")?;
    println!("MAN1_E2E semantic_edges={}", edges.len());
    for (index, edge) in edges.iter().enumerate().take(4) {
        println!("MAN1_E2E edge[{index}]={edge}");
    }
    // Stub edges (no calls observed for their instance) are honest
    // disclosure; they are not the workload's calls.
    let ledger_caller = report
        .get("callers")
        .and_then(serde_json::Value::as_array)
        .context("callers array")?
        .iter()
        .find(|caller| caller.get("pid").and_then(serde_json::Value::as_u64) == Some(ledger_pid))
        .and_then(|caller| caller.get("id"))
        .and_then(serde_json::Value::as_str)
        .context("the workload has a caller row")?;
    let mut populated = 0usize;
    for edge in edges.iter().filter(|edge| {
        edge.get("caller").and_then(serde_json::Value::as_str) == Some(ledger_caller)
    }) {
        let Some(mechanisms) = edge.get("mechanisms").and_then(serde_json::Value::as_array) else {
            continue;
        };
        if mechanisms.is_empty() {
            continue;
        }
        let mut calls = 0u64;
        let mut ok = false;
        for mechanism in mechanisms {
            calls += mechanism
                .get("calls")
                .and_then(serde_json::Value::as_u64)
                .unwrap_or(0);
            let returns = mechanism
                .get("evidence")
                .and_then(|evidence| evidence.get("returns"))
                .and_then(serde_json::Value::as_array)
                .context("mechanism returns")?;
            ok |= returns
                .iter()
                .any(|ret| ret.get("rv").and_then(serde_json::Value::as_u64) == Some(0));
        }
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
    println!("MAN1_E2E populated_edges={populated}");
    // The workload loads its provider only after the capture is attached
    // and keeps calling to the end: its calls must be there, and a named
    // route-loss gap does not stand in for them.
    ensure!(
        populated > 0,
        "the workload (pid {ledger_pid}, caller {ledger_caller}) has no populated S1 edge: {}",
        observer_evidence(&observer_out, &out, "stopped")
    );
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
    println!("MAN1_E2E edges={} rc=0", edges.len());
    Ok(())
}

// ---------------------------------------------------------------------------
// Scale cell: --system --manifest over 4,097+ endpoints, finite S1 stop.
// ---------------------------------------------------------------------------

/// Scale target: an explicit-budget 4,097-endpoint scale cell (the run
/// carries `--max-endpoints`, so the admission is real). Under the raised
/// inventory budget this is no longer past the product default;
/// `P11SCOPE_SCALE2_TARGET` overrides the target up to the 8,192 helper
/// cap for the controller's full-scale run. That cap is a fixture-cost
/// cap (`SCALE_MAX_COPIES=140`, about 9.5K endpoints max), not the
/// 131,072 product ceiling; anything outside 4,097..=8,192 is refused.
const SCALE_TARGET_ENDPOINTS: u64 = 4097;
const SCALE_MAX_TARGET: u64 = 8192;

/// Scale-cell ledger workload: paced calls spanning several slow
/// passes. The 100k-iteration full-speed burst (~25s at ~40k calls/s)
/// finished before late binding under load, so its calls shed
/// pre-route and no S1 edge formed; it also flooded the ring (350k+
/// lost). Paced work (~2k calls/s for ~200s) outlives any gate delay
/// plus the applied passes the sequencing waits for, so calls are in
/// flight whenever the binding forms, at a drain-sustainable rate.
/// SIGTERM ends the run once the records land; the iteration count
/// only caps the window, it never paces the verdict. The const
/// guards below pin the shape.
const SCALE_LEDGER_ITERS: u32 = 40_000;
const SCALE_LEDGER_SLEEP_US: u64 = 5_000;
const SCALE_LEDGER_DELAY_MS: u64 = 2_000;
/// Applied passes the cell waits for past the mapping before it
/// stops the observer: one for the snapshot race plus pipeline lag
/// (the binding is guaranteed applied), one more for the join
/// (calls observed, routed, and edged). The verdict never depends
/// on how long passes take, only that they apply. Shorter runs
/// also keep joint-stop settle comfortably inside its bound under
/// parallel load; the early-stop twin (1) proves the wait is
/// load-bearing.
const SCALE_APPLIED_PASSES_AFTER_MAPPING: u64 = 3;
/// Nominal slow pass for the ledger-window guard: paced work must
/// cover the waited passes at this duration each.
const SCALE_NOMINAL_PASS_SECS: u64 = 30;

// The paced shape is load-bearing (the unpaced burst is the scale4097
// flake), so it is pinned at compile time: paced (never a full-speed
// burst), spanning the waited applied passes at a nominal slow-pass
// duration past any gate delay, and drain-sustainable (10 calls per
// iteration at >=2ms pacing stays at or below 5k calls/s, far under
// the ~40k/s burst that flooded the ring). An unpaced burst fails
// these guards.
const _: () = assert!(
    SCALE_LEDGER_SLEEP_US > 0,
    "the scale ledger is paced, never a full-speed burst"
);
const _: () = assert!(
    SCALE_LEDGER_ITERS as u64 * SCALE_LEDGER_SLEEP_US
        >= SCALE_APPLIED_PASSES_AFTER_MAPPING * SCALE_NOMINAL_PASS_SECS * 1_000_000,
    "paced work spans the waited applied passes"
);
const _: () = assert!(
    SCALE_LEDGER_SLEEP_US >= 2_000,
    "paced rate stays drain-sustainable"
);

#[test]
fn scale_spawner_cmdline_carries_the_configured_sleep_us() -> Result<()> {
    // NB2 twin: the spawner once took `sleep_us` but never passed it
    // on, so the ledger ran unpaced while the constant guards above
    // still passed. This pins what is actually spawned: the live
    // child's /proc cmdline must carry `--sleep-us
    // <SCALE_LEDGER_SLEEP_US>` exactly once.
    let module = softhsm_path()?;
    let workload = E2eWorkload::build(&module)?;
    let out = workload.path("sleep-pin.out");
    let gate = workload.path("sleep-pin.gate");
    let mut target = workload.spawn(
        &out,
        &module,
        &gate,
        SCALE_LEDGER_ITERS,
        SCALE_LEDGER_DELAY_MS,
        SCALE_LEDGER_SLEEP_US,
        E2eLifetime::ExitAfterWork,
        false,
    )?;
    target.wait_for("READY ", Duration::from_secs(30))?;
    target.ensure_alive("while its cmdline is read")?;
    let cmdline = std::fs::read(format!("/proc/{}/cmdline", target.child.id()))?;
    let args: Vec<String> = cmdline
        .split(|byte| *byte == 0)
        .filter(|arg| !arg.is_empty())
        .map(|arg| String::from_utf8_lossy(arg).into_owned())
        .collect();
    let position = args
        .iter()
        .position(|arg| arg == "--sleep-us")
        .context("the spawned ledger carries --sleep-us")?;
    ensure!(
        args.get(position + 1)
            .is_some_and(|value| *value == SCALE_LEDGER_SLEEP_US.to_string()),
        "the spawned --sleep-us is {}, got {:?}",
        SCALE_LEDGER_SLEEP_US,
        args.get(position + 1)
    );
    ensure!(
        args.iter().filter(|arg| *arg == "--sleep-us").count() == 1,
        "the spawned ledger carries --sleep-us exactly once: {args:?}"
    );
    Ok(())
}

/// The endpoint target for this run: the default 4,097 or the
/// `P11SCOPE_SCALE2_TARGET` override inside 4,097..=8,192.
fn scale_target() -> Result<u64> {
    match std::env::var("P11SCOPE_SCALE2_TARGET") {
        Ok(raw) => parse_scale_target(Some(&raw)),
        Err(std::env::VarError::NotPresent) => parse_scale_target(None),
        Err(error) => anyhow::bail!("P11SCOPE_SCALE2_TARGET is unreadable: {error}"),
    }
}

/// The pure target rule: default without input, the override when it
/// parses inside 4,097..=8,192, refused otherwise.
fn parse_scale_target(raw: Option<&str>) -> Result<u64> {
    let target = match raw {
        Some(text) => text
            .parse::<u64>()
            .with_context(|| format!("P11SCOPE_SCALE2_TARGET={text:?} is not a number"))?,
        None => SCALE_TARGET_ENDPOINTS,
    };
    ensure!(
        (SCALE_TARGET_ENDPOINTS..=SCALE_MAX_TARGET).contains(&target),
        "scale target {target} is outside 4097..=8192"
    );
    Ok(target)
}

#[test]
fn scale_target_defaults_to_4097_without_env() {
    assert_eq!(parse_scale_target(None).unwrap(), 4097);
}

#[test]
fn scale_target_accepts_the_8192_ceiling() {
    assert_eq!(parse_scale_target(Some("8192")).unwrap(), 8192);
}

#[test]
fn scale_target_refuses_below_default() {
    assert!(parse_scale_target(Some("4096")).is_err());
}

#[test]
fn scale_target_refuses_above_ceiling() {
    assert!(parse_scale_target(Some("8193")).is_err());
}

#[test]
fn scale_target_refuses_a_non_number() {
    assert!(parse_scale_target(Some("many")).is_err());
}

/// Exact population for near-cap targets: full SoftHSM copies plus a
/// smaller physical tail so the admitted total equals the target.
/// Returns `(full_copies, tail_endpoints)`. The ledger's original
/// provider adds one more full surface; the tail is scan-only (no
/// manifest) and `0` means no tail file is needed.
fn scale_exact_population(target: u64, per_copy: usize) -> (usize, usize) {
    let per_copy_u64 = per_copy as u64;
    let full_including_original = (target / per_copy_u64) as usize;
    let tail = (target % per_copy_u64) as usize;
    (full_including_original.saturating_sub(1), tail)
}

#[test]
fn scale_exact_8192_is_119_full_plus_32_tail() {
    assert_eq!(scale_exact_population(8192, 68), (119, 32));
}

#[test]
fn scale_exact_8160_needs_no_tail() {
    assert_eq!(scale_exact_population(8160, 68), (119, 0));
}

#[test]
fn scale_exact_8108_is_118_plus_16_tail() {
    assert_eq!(scale_exact_population(8108, 68), (118, 16));
}

#[test]
fn scale_exact_composition_hits_its_target() {
    for target in [8108u64, 8160, 8192] {
        let (full, tail) = scale_exact_population(target, 68);
        assert_eq!((full + 1) * 68 + tail, target as usize);
        assert!(tail < 68, "the tail is smaller than one full surface");
    }
}

/// Upper bound on distinct provider copies. The population stops as
/// soon as the resolved total reaches the target (or the exact
/// composition for near-cap targets); this cap only bounds a
/// degenerate surface (a symbol-read bug resolving a handful of
/// functions must fail, never spawn thousands of copies). It covers
/// the smallest valid surface (60): 135 copies plus a tail at 8192.
const SCALE_MAX_COPIES: usize = 140;

/// A full SoftHSM2 2.40 surface resolves ~68 functions. Fewer than 60
/// resolved on a copy means the manifest shape broke, not that the
/// library shrank: fail instead of compensating with more copies.
const SCALE_MIN_SURFACE: usize = 60;

/// A manifest resolving every exported function of the 2.40 walk
/// spans against one provider file, shaped like the discover output
/// (single object, like `mech_manifest`, which stays untouched for the
/// headline cell). Writes the manifest to `out` and returns the
/// resolved function count.
fn full_surface_manifest(module: &str, out: &Path) -> Result<usize> {
    use p11scope_manifest::identity::{inspect_file, mapping_file_key};
    use scopekit_heldfile::open_object;
    use p11scope_manifest::manifest::*;
    let path = Path::new(module);
    let file = open_object(path).map_err(anyhow::Error::msg)?;
    let inspected = inspect_file(&file).map_err(anyhow::Error::msg)?;
    let mapping = mapping_file_key(&file).map_err(anyhow::Error::msg)?;
    let elf = std::fs::File::open(path)?;
    let snapshot = scopekit_elf::ElfSnapshot::read(&elf).map_err(anyhow::Error::msg)?;
    let spans = match pkcs11_module::tables_for(pkcs11_module::Surface::LegacyFunctionList {
        version: cryptoki_sys::CK_VERSION {
            major: 2,
            minor: 40,
        },
    }) {
        pkcs11_module::TableSet::Walk(spans) => spans,
        _ => anyhow::bail!("2.40 is a full standard table"),
    };
    let mut resolved = 0usize;
    let functions = spans
        .iter()
        .flat_map(|span| span.fields())
        .map(|field| {
            let resolution = snapshot
                .defined_symbol(field.name)
                .map_err(anyhow::Error::msg)?
                .map(|fact| {
                    resolved += 1;
                    Resolution::Resolved {
                        object: 0,
                        file_offset: fact.file_offset,
                    }
                })
                .unwrap_or(Resolution::NullPointer);
            Ok(FunctionRecord {
                name: field.name.into(),
                resolution,
            })
        })
        .collect::<Result<Vec<_>>>()?;
    let path = path.to_str().context("provider path")?.to_string();
    let manifest = Manifest {
        schema: SCHEMA.into(),
        module_path: path.clone(),
        objects: vec![ObjectRecord {
            id: 0,
            path: path.clone(),
            identity: inspected.identity.clone(),
        }],
        provenance_objects: vec![ProvenanceObject {
            path,
            device_major: mapping.device_major,
            device_minor: mapping.device_minor,
            inode: mapping.inode,
            identity: inspected.identity,
        }],
        interface_list: Acquisition::Absent,
        surfaces: vec![SurfaceRecord {
            source: SurfaceSource::LegacyFunctionList,
            acquisition: Acquisition::Ok,
            version: Some(Version {
                major: 2,
                minor: 40,
            }),
            walk: WalkOutcome::Full,
            functions,
        }],
        vendor_interfaces: Vec::new(),
        alias_groups: Vec::new(),
        selection_evidence: Default::default(),
        getters: Vec::new(),
    };
    ensure!(
        crate::manifest_input::validate_structure(&manifest).is_empty(),
        "the scale manifest is well-formed"
    );
    std::fs::write(out, serde_json::to_vec(&manifest)?)?;
    Ok(resolved)
}

fn build_capacity_tail(directory: &Path, endpoints: usize) -> Result<(PathBuf, PathBuf)> {
    use p11scope_manifest::manifest::{Manifest, Resolution};
    use std::os::unix::fs::OpenOptionsExt as _;

    ensure!((1..=68).contains(&endpoints), "capacity tail fits legacy68");
    let matrix = capacity_matrix_source();
    ensure!(matrix.exists(), "capacity matrix fixture is missing");
    let provider = directory.join("tail.so");
    let flag = format!("-DCAPACITY_UNIQUE={endpoints}");
    let status = Command::new("cc")
        .args(["-shared", "-fPIC", &flag])
        .arg("-o")
        .arg(&provider)
        .arg(&matrix)
        .status()
        .context("building the capacity tail")?;
    ensure!(status.success(), "capacity tail build failed");
    ensure!(provider.exists(), "the capacity tail was not written");
    let manifest_path = directory.join("tail.json");
    let out = directory.join("tail-helper.out");
    let stderr = directory.join("tail-helper.stderr");
    let private_log = |path: &Path| {
        std::fs::OpenOptions::new()
            .write(true)
            .create_new(true)
            .mode(0o600)
            .open(path)
    };
    // Use the same real helper entrypoint as lifecycle regressions, in a
    // fresh process so unrelated fixture dlopens cannot churn its maps.
    let child = Command::new(std::env::current_exe()?)
        .args([
            "--exact",
            "discovery::engine::tests::lifecycle_manifest_helper_entrypoint",
            "--ignored",
            "--nocapture",
        ])
        .env_clear_keep_coverage()
        .env("P11SCOPE_TEST_DISCOVERY_PROVIDER", &provider)
        .env("P11SCOPE_TEST_DISCOVERY_MANIFEST", &manifest_path)
        .stdin(Stdio::null())
        .stdout(private_log(&out)?)
        .stderr(private_log(&stderr)?)
        .die_with_parent()
        .spawn()
        .context("spawning the capacity-tail helper")?;
    let mut helper = E2eProcess { child, out, stderr };
    let deadline = Instant::now() + Duration::from_secs(60);
    let status = loop {
        if let Some(status) = helper.child.try_wait()? {
            break status;
        }
        ensure!(
            Instant::now() < deadline,
            "capacity-tail helper did not stop: {}",
            helper.diagnostics()
        );
        std::thread::sleep(Duration::from_millis(20));
    };
    ensure!(
        status.success(),
        "capacity-tail helper exited with {status}: {}",
        helper.diagnostics()
    );
    let manifest: Manifest = serde_json::from_slice(&std::fs::read(&manifest_path)?)?;
    let problems = crate::manifest_input::validate_structure(&manifest);
    ensure!(problems.is_empty(), "capacity-tail manifest: {problems:?}");
    ensure!(
        manifest.module_path == provider.to_str().context("capacity-tail path")?,
        "capacity-tail helper preserved the provider path"
    );
    let targets: std::collections::BTreeSet<_> = manifest
        .surfaces
        .iter()
        .flat_map(|surface| &surface.functions)
        .filter_map(|function| match function.resolution {
            Resolution::Resolved {
                object,
                file_offset,
            } => Some((object, file_offset)),
            _ => None,
        })
        .collect();
    ensure!(
        targets.len() == endpoints,
        "capacity tail resolves {} unique targets, expected {endpoints}",
        targets.len()
    );
    Ok((provider, manifest_path))
}

#[test]
#[cfg(target_pointer_width = "64")]
fn scale_tail_helper_manifest_admits_thirty_two_unique_lp64_targets() -> Result<()> {
    use crate::discovery::identity::pin_manifest_objects;
    use crate::plan::{AdmissionPolicy, AdmissionScope, build_from_sources_for_policy_scoped};
    use scopekit_elf::ElfAbi;
    use p11scope_manifest::manifest::Manifest;

    let directory = tempfile::tempdir()?;
    let (provider, manifest_path) = build_capacity_tail(directory.path(), 32)?;
    let manifest: Manifest = serde_json::from_slice(&std::fs::read(&manifest_path)?)?;
    assert_eq!(manifest.module_path, provider.to_str().unwrap());
    let problems = crate::manifest_input::validate_structure(&manifest);
    assert!(problems.is_empty(), "{problems:?}");
    let pins = pin_manifest_objects(&manifest).map_err(|errors| anyhow::anyhow!("{errors:?}"))?;
    let policy = AdmissionPolicy::inventory(
        crate::capacity::InventoryBudget::new(32, 32 * 8).map_err(anyhow::Error::msg)?,
    );
    let plan = build_from_sources_for_policy_scoped(
        &[],
        std::slice::from_ref(&manifest),
        &pins,
        policy,
        AdmissionScope::Shared,
    );
    assert_eq!(
        plan.slots.len(),
        32,
        "alias rows must deduplicate to32 targets"
    );
    assert_eq!(plan.refused_modules().count(), 0);
    for slot in &plan.slots {
        assert_eq!(pins.abi_for(slot.object), Some(ElfAbi::Lp64));
        let pinned = pins.summary(slot.object).unwrap();
        assert_eq!(pinned.path, provider.to_str().unwrap());
        assert_eq!(
            Some(pinned.sha256),
            manifest.objects[0].identity.sha256.as_deref()
        );
    }

    // The helper's input proof cannot be reused after the file changes.
    use std::io::Write as _;
    std::fs::OpenOptions::new()
        .append(true)
        .open(&provider)?
        .write_all(&[0])?;
    assert!(pin_manifest_objects(&manifest).is_err());
    Ok(())
}

/// Holder source: dlopens every argv path, prints READY, then sleeps
/// until killed. One process holds all scale copies mapped so system
/// discovery finds them; it makes no PKCS#11 calls itself.
const HOLDER_SOURCE: &str = r#"
#define _GNU_SOURCE
#include <dlfcn.h>
#include <stdio.h>
#include <unistd.h>
int main(int argc, char **argv) {
    for (int i = 1; i < argc; i++) {
        void *handle = dlopen(argv[i], RTLD_NOW | RTLD_LOCAL);
        if (!handle) {
            fprintf(stderr, "dlopen %s: %s\n", argv[i], dlerror());
            return 1;
        }
    }
    printf("READY handles=%d\n", argc - 1);
    fflush(stdout);
    for (;;) pause();
    return 0;
}
"#;

struct ScaleHolder {
    child: Child,
    out: PathBuf,
    err: PathBuf,
}

impl ScaleHolder {
    fn spawn(holder: &Path, out: &Path, copies: &[PathBuf]) -> Result<Self> {
        let err = out.with_extension("err");
        let child = Command::new(holder)
            .args(copies)
            .stdin(Stdio::null())
            .stdout(std::fs::File::create(out)?)
            .stderr(std::fs::File::create(&err)?)
            .die_with_parent()
            .spawn()
            .context("spawning holder")?;
        Ok(Self {
            child,
            out: out.to_path_buf(),
            err,
        })
    }

    fn wait_ready(&self, budget: Duration) -> Result<()> {
        let deadline = Instant::now() + budget;
        loop {
            if std::fs::read_to_string(&self.out)
                .is_ok_and(|text| text.lines().any(|line| line.starts_with("READY ")))
            {
                return Ok(());
            }
            if Instant::now() >= deadline {
                let tail = std::fs::read_to_string(&self.err)
                    .map(|text| text.lines().rev().take(5).collect::<Vec<_>>().join(" | "))
                    .unwrap_or_default();
                anyhow::bail!("holder {} never printed READY: {tail}", self.out.display());
            }
            std::thread::sleep(Duration::from_millis(20));
        }
    }
}

impl Drop for ScaleHolder {
    fn drop(&mut self) {
        let _ = self.child.kill();
        let _ = self.child.wait();
    }
}

/// `--system --manifest` at inventory scale: 4,097+ admitted endpoints
/// over distinct provider copies stop on applied-pass records (rc 0)
/// with the semantic lane active, a populated S1 edge (mechanisms
/// and API results) for the long-running ledger caller, and the
/// `journal_unavailable` S1 marker. Strict on edges: a bound call with
/// no edge and no gap is a silent drop and fails (R-51); the
/// route-loss fallback the headline cell carries does not apply here.
/// The ledger provider loads late (P7, after the gate opens past
/// attach); the MAPPED-after-gate proof shows the late scenario ran.
/// KI-17 would starve that late mapping under churn, so the observer
/// carries `--prearm-module` for it (with the mech manifest beside
/// it) and the `prearm[]` row assert proves the control engaged.
/// Controller ruling (rolling #7 part 3 NB1): this cell covers S1
/// edges at scale with the KI-17 workaround engaged; the un-prearmed
/// late-discovery path at scale is pinned by the
/// `..._scale4097_lateprovider_lp64` twin instead, which accepts an
/// attached edge or a named late-attach gap and refuses silence.
/// The observer's 900s duration is a hang backstop only: the cell
/// SIGTERMs after applied passes past the mapping (by ~600s at the
/// latest), so the verdict waits on records, never on time. A fixed
/// 30s window is the flake — under load pass 0 eats it and the stop
/// fence discards the pass carrying the late binding. `P11SCOPE_SCALE2_TARGET` raises the target up to 8,192
/// for the full-scale run; near-cap targets add one smaller
/// helper-discovered tail so the admitted total equals the target
/// exactly (119 full copies plus a 32-endpoint tail at 8,192).
/// `P11SCOPE_SCALE2_STOP_AFTER_PASSES` overrides the waited passes
/// for the early-stop twin (1 reddens). Prints SCALE2_E2E lines.
/// Root BPF lane, serial, a few minutes.
#[test]
#[ignore = "privileged: inventory --system --manifest over 4097+ endpoints stops finitely with S1 edges for a long-running caller and the journal_unavailable disclosure"]
fn privileged_inventory_system_manifest_scale4097_softsm_edges_lp64() -> Result<()> {
    let endpoint_target = scale_target()?;
    println!("SCALE2_E2E target={endpoint_target}");
    let module = softhsm_path()?;
    let observer = observer_binary()?;
    let workload = E2eWorkload::build(&module)?;
    let outcome = scale4097_inner(&workload, &module, &observer, endpoint_target, true);
    keep_workload_on_failure(workload, outcome, "SCALE2_E2E")
}

/// `--system --manifest` at inventory scale without `--prearm-module`:
/// the same 4,097+ fixture as the cell above, so the ledger provider
/// loads late (P7, after the gate opens past attach) with no pre-armed
/// offsets. Controller ruling (rolling #7 part 3 NB1): the prearmed
/// cell covers S1 edges at scale with the KI-17 workaround; this twin
/// pins the un-prearmed late-discovery path instead. It accepts
/// exactly two outcomes for the bound workload's calls: an attached
/// S1 edge (live or folded, the same populated-mechanisms proof), or
/// a ledger-bound named gap: a `semantic admission refused` row
/// naming the ledger caller, or pre-registration use naming the
/// ledger caller and module. A bound call with neither is a silent
/// drop and fails. Typed records only: the `--ledger-singletons`
/// transcript (the nonzero main-phase precondition), the
/// `semantic_edges[]`/`gaps[]`/`modules[]` arrays, and the
/// MAPPED-after-gate plus alive-at-stop proofs. Precise limits: the
/// twin proves nonzero bound work plus an edge or a ledger-bound
/// gap; it cannot see partial loss (one edged call beside dropped
/// remainder passes), per-caller shed attribution, or count-level
/// cover. Identity-bound disclosure is accepted for v0.7.2 by
/// controller ruling; per-caller shed/unrouted accounting in the
/// report is on the later list.
/// `P11SCOPE_SCALE2_TARGET` raises the target up to 8,192 as above.
/// Prints SCALE2_E2E lines. Root BPF lane, serial, a few minutes.
#[test]
#[ignore = "privileged: inventory --system --manifest over 4097+ endpoints without prearm attaches an S1 edge or names a late-attach gap, never silence"]
fn privileged_inventory_system_manifest_scale4097_lateprovider_lp64() -> Result<()> {
    let endpoint_target = scale_target()?;
    println!("SCALE2_E2E target={endpoint_target}");
    let module = softhsm_path()?;
    let observer = observer_binary()?;
    let workload = E2eWorkload::build(&module)?;
    let outcome = scale4097_inner(&workload, &module, &observer, endpoint_target, false);
    keep_workload_on_failure(workload, outcome, "SCALE2_E2E")
}

/// Proves one mechanisms array carries the ledger caller's
/// populated-mechanisms proof: the summed calls and whether any
/// mechanism records a CKR_OK API result. Every mechanism must carry
/// its returns rows. Shared by the live edge arm and the folded
/// aggregate arm of the scale verdict so the two cannot drift.
fn mechanism_proof(mechanisms: &[serde_json::Value]) -> Result<(u64, bool)> {
    let mut calls = 0u64;
    let mut ok = false;
    for mechanism in mechanisms {
        calls += mechanism
            .get("calls")
            .and_then(serde_json::Value::as_u64)
            .unwrap_or(0);
        let returns = mechanism
            .get("evidence")
            .and_then(|evidence| evidence.get("returns"))
            .and_then(serde_json::Value::as_array)
            .context("mechanism returns")?;
        ok |= returns
            .iter()
            .any(|ret| ret.get("rv").and_then(serde_json::Value::as_u64) == Some(0));
    }
    Ok((calls, ok))
}

/// Whether the scale fixture's ledger carries --ledger-singletons:
/// only the non-prearmed twin counts mid-run transcript rows, so only
/// it pays the per-call flush volume; every other cell keeps the
/// historical batched transcript.
fn scale_ledger_singletons(prearm_module: bool) -> bool {
    !prearm_module
}

#[test]
fn scale_twin_carries_singletons_only_unprearmed() {
    assert!(scale_ledger_singletons(false));
    assert!(!scale_ledger_singletons(true));
}

/// Bound calls the scale ledger issued in one workload phase: the
/// summed `n` over typed LEDGER records carrying `phase=<phase>`.
/// Setup/teardown rows never count toward the twin's precondition:
/// the bound work is the paced main loop. Requires the workload's
/// --ledger-singletons flushes (one row per returned call); without
/// them the transcript holds no per-call rows before DONE, and
/// `LEDGER_UNFLUSHED` die-path rows never match the `LEDGER ` prefix.
fn scale_ledger_phase_calls(transcript: &str, phase: &str) -> u64 {
    transcript
        .lines()
        .filter(|line| line.starts_with("LEDGER "))
        .filter_map(|line| {
            let calls = line
                .split_whitespace()
                .find_map(|field| field.strip_prefix("n=")?.parse::<u64>().ok())?;
            let found = line
                .split_whitespace()
                .find_map(|field| field.strip_prefix("phase="))?;
            (found == phase).then_some(calls)
        })
        .sum()
}

/// Whether a `semantic admission refused` row names the ledger
/// caller: the producer binds caller=Some (module and pid stay None),
/// so the caller label is the relational key. A refusal for any other
/// caller, or a caller-less row, never satisfies the twin.
fn ledger_admission_refused(gaps: &[serde_json::Value], ledger_caller: &str) -> bool {
    gaps.iter().any(|gap| {
        gap.get("subject").and_then(serde_json::Value::as_str) == Some("semantic admission refused")
            && gap.get("caller").and_then(serde_json::Value::as_str) == Some(ledger_caller)
    })
}
