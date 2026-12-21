
fn key_sizes_inner(
    workload: &E2eWorkload,
    module: &str,
    observer: &Path,
    key_sizes: bool,
) -> Result<()> {
    let tag = if key_sizes { "KEYSIZE" } else { "KEYSIZE_OFF" };
    let manifest = live_manifest(workload, module, MT_SIGN_FUNCTIONS, "keysize-live.json")?;
    let out = workload.path("inv.json");
    let event_log = workload.path("events.jsonl");
    let gate = workload.path("gate");
    let workload_out = workload.path("mt_sign.out");
    let observer_out = workload.path("observer.out");
    let mut target = workload.spawn_mt_sign(&workload_out, module, &gate, 1, 3)?;
    target.wait_for("READY ", Duration::from_secs(30))?;
    let pid = target.child.id();
    println!("{tag} workload spawned pid={pid} gate={}", gate.display());
    let observer_log = std::fs::File::create(&observer_out)?;
    let mut command = Command::new(observer);
    command.args([
        "inventory",
        "--pid",
        &pid.to_string(),
        "--capture",
        "native",
        "--key-operations",
    ]);
    if key_sizes {
        command.arg("--key-sizes");
    }
    command
        .args([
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
        .die_with_parent();
    let mut child = command.spawn().context("spawning observer")?;
    println!("{tag} observer spawned pid={}", child.id());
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
    println!("{tag} gate opened");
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
    let verdict = if key_sizes {
        judge_key_sizes_observations(observations, ledger_signs)?
    } else {
        judge_key_sizes_off_observations(observations, ledger_signs)?
    };
    println!("{tag} {verdict} ledger={ledger_signs}");
    Ok(())
}

/// Masks this process's own kernel-config sources the way the release
/// image lacks them (no `/boot`, no `/lib/modules`, no `/proc/config.gz`),
/// proves the mask held and that the host config stays reachable through
/// the init task's root, then execs the observer. A failed precondition
/// exits with a named code; the cell fails on it, never skips.
const CONTAINER_CONFIG_MASK: &str = r#"set -eu
rel=$(uname -r)
for dir in /boot /lib/modules; do
  if [ -d "$dir" ]; then mount -t tmpfs -o size=1m,mode=0755 p11scope-mask "$dir"; fi
done
if [ -e /proc/config.gz ]; then mount --bind /dev/null /proc/config.gz; fi
if [ -r "/boot/config-$rel" ] || [ -s /proc/config.gz ]; then
  echo "CONFIG_MASK own root still exposes a kernel config" >&2; exit 97
fi
if [ ! -r "/proc/1/root/boot/config-$rel" ]; then
  echo "CONFIG_MASK host has no /boot/config-$rel to reach through /proc/1/root" >&2; exit 98
fi
echo "CONFIG_MASK held: own root has no kernel config, host config via /proc/1/root" >&2
exec "$@"
"#;

/// The 0.7.2 Firefox class without a browser: a SoftHSM workload starts
/// FIRST (it loads the provider, fetches its function list and logs in),
/// THEN `inventory --pid --key-operations --key-sizes` attaches without a
/// manifest from a mount namespace that, like the release image, carries
/// no kernel config of its own. Per-key rows must appear: populated
/// observations whose sign rows plus named buckets equal the ledger, with
/// the RSA-2048 size verdict. Under 0.7.2 the same run refused every
/// start (`semantic_attachment_refused`, actually an unverifiable LTO
/// status); running this cell against a 0.7.2 observer
/// (`P11SCOPE_E2E_OBSERVER`) fails it. Prints KEYOPS_NOCONFIG lines.
/// Root BPF lane, serial, about two minutes (the scan seal settles over
/// eight scans before the gate opens).
#[test]
#[ignore = "privileged: attach-after-start key rows without a manifest and without an own kernel config"]
fn privileged_inventory_pid_key_operations_attach_after_start_without_own_kernel_config()
-> Result<()> {
    let module = softhsm_path()?;
    let observer = observer_binary()?;
    let workload = E2eWorkload::build_with(&module, &mt_sign_source(), "mt_sign", "keyops-nocfg")?;
    let outcome = key_ops_without_own_config_inner(&workload, &module, &observer);
    keep_workload_on_failure(workload, outcome, "KEYOPS_NOCONFIG")
}

fn key_ops_without_own_config_inner(
    workload: &E2eWorkload,
    module: &str,
    observer: &Path,
) -> Result<()> {
    let tag = "KEYOPS_NOCONFIG";
    let out = workload.path("inv.json");
    let event_log = workload.path("events.jsonl");
    let gate = workload.path("gate");
    let workload_out = workload.path("mt_sign.out");
    let observer_out = workload.path("observer.out");
    let mut target = workload.spawn_mt_sign(&workload_out, module, &gate, 1, 3)?;
    target.wait_for("READY ", Duration::from_secs(30))?;
    let pid = target.child.id();
    println!("{tag} workload spawned pid={pid} gate={}", gate.display());
    let observer_log = std::fs::File::create(&observer_out)?;
    let mut child = Command::new("unshare")
        .args(["--mount", "--propagation", "private", "--", "sh", "-c"])
        .arg(CONTAINER_CONFIG_MASK)
        .arg("sh")
        .arg(observer)
        .args([
            "inventory",
            "--pid",
            &pid.to_string(),
            "--key-operations",
            "--key-sizes",
            "--event-log",
            event_log.to_str().context("event log path")?,
            "--duration",
            "120",
            "--json",
            "-o",
            out.to_str().context("out path")?,
        ])
        .stdin(Stdio::null())
        .stdout(observer_log.try_clone()?)
        .stderr(observer_log)
        .die_with_parent()
        .spawn()
        .context("spawning the masked observer")?;
    println!("{tag} observer spawned pid={}", child.id());
    // The scan seal settles over 8 scans before key tracking starts:
    // open the gate only once the lane is ready, so the signs are tracked.
    let needle_deadline = Instant::now() + Duration::from_secs(110);
    loop {
        let text = std::fs::read_to_string(&observer_out).unwrap_or_default();
        if text.lines().any(|line| {
            line == "p11scope: semantic lane ready; mechanisms and API results are recorded \
                     from now on (key operations: recorded)"
        }) {
            ensure!(
                text.lines()
                    .any(|line| line.starts_with("CONFIG_MASK held:")),
                "the observer ran without the config mask: {text}"
            );
            break;
        }
        if let Some(status) = child.try_wait()? {
            anyhow::bail!(
                "the masked observer exited before key tracking started: {}",
                observer_evidence(&observer_out, &out, &format!("exited {status}"))
            );
        }
        target.ensure_alive("before key tracking started")?;
        ensure!(
            Instant::now() < needle_deadline,
            "key tracking never started (observer pid={}): {}",
            child.id(),
            observer_evidence(&observer_out, &out, "still running")
        );
        std::thread::sleep(Duration::from_millis(50));
    }
    let transcript = std::fs::read_to_string(&workload_out)?;
    mt_key_wait_matched(&event_log, &transcript, pid)?;
    std::fs::write(&gate, b"open\n")?;
    println!("{tag} gate opened");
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
        "the masked observer exited with {status}: {}",
        observer_evidence(&observer_out, &out, &format!("exited {status}"))
    );
    let report: serde_json::Value =
        serde_json::from_str(&std::fs::read_to_string(&out)?).context("observer report json")?;
    let observations = report
        .get("object_observations")
        .context("object_observations")?;
    let verdict = judge_key_sizes_observations(observations, ledger_signs)
        .with_context(|| observer_evidence(&observer_out, &out, &format!("exited {status}")))?;
    println!("{tag} {verdict} ledger={ledger_signs}");
    Ok(())
}

/// The owner's busy desktop (2026-12-05): `inventory --system
/// --key-operations` without `--module` or a manifest must start per-key
/// tracking while unrelated providers come and go. A stable mt_sign
/// workload starts FIRST; a churn thread keeps short-lived processes
/// loading fresh copies of the provider (new inodes, never signing,
/// killed after ten seconds, two or three alive at a time: each copy
/// spans about two scan passes, so admission is the norm). Before
/// the per-provider settle, every arrival or departure restarted one
/// whole-set run and the seal never seated; now the stayed provider seats
/// it. Strict: the observer's waiting line must show provider changes
/// (the churn reached the settle gate), the seat must come while churn
/// still runs, the report must list churn copies, and the stable
/// workload's key rows must populate, and the churn copies that came and
/// went after the seat must be named under `key tracking pending`.
/// After the seat the cell waits for the event stream to show three
/// observed churn copies before it opens the gate, so the report
/// assertion reads a checked precondition, never a race.
/// Prints KEYOPS_CHURN lines. Root BPF lane, serial, about two minutes.
/// Each churn copy is deleted as soon as its loader dies, all through the
/// settle, the seat and the attach: the start mint pins only the
/// admitted (stayed) provider, so deleting an unadmitted copy between the
/// seal and the attach never refuses the start. A start that pinned every
/// scanned provider refuses here ("a pinned provider object changed").
#[test]
#[ignore = "privileged: --system key rows through unrelated provider churn without a manifest"]
fn privileged_inventory_system_key_operations_seat_through_provider_churn() -> Result<()> {
    let module = softhsm_path()?;
    let observer = observer_binary()?;
    let workload = E2eWorkload::build_with(&module, &mt_sign_source(), "mt_sign", "keyops-churn")?;
    let outcome = key_ops_through_churn_inner(&workload, &module, &observer);
    keep_workload_on_failure(workload, outcome, "KEYOPS_CHURN")
}
