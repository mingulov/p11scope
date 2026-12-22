
fn active_spawn_exec_ticket_without_provider_call(backend: AttachBackend) -> Result<()> {
    let fixture = OwnedFixture::build_n(false, 4)?;
    let mut set = InventoryAttachSet::new(budget(N));
    let delta = absorb(&mut set, &[&fixture]);
    let mut capture = prepare_on(CaptureScope::System, backend)?;
    let receipt = capture.extend(delta, &set, extend_window());
    ensure!(
        capture.backend() == backend
            && capture.phase() == CapturePhase::Active
            && receipt.activated_roots
            && receipt.attached.len() == 4
            && receipt.failed.is_empty()
            && receipt.refused.is_none(),
        "{receipt:?}"
    );
    // Neither child calls a provider. Each spawn's real EXEC must provide
    // its own record; the other child's event cannot satisfy its positive.
    let mut first = fixture.spawn()?;
    let first_pin = PidPin::open(first.child.id()).map_err(anyhow::Error::msg)?;
    let mut second = fixture.spawn()?;
    let second_pin = PidPin::open(second.child.id()).map_err(anyhow::Error::msg)?;
    ensure!(first.child.id() != second.child.id());
    let execs = queued_execs(
        &mut capture,
        &[(first.child.id(), 1), (second.child.id(), 1)],
    )?;
    let first_exec = execs
        .iter()
        .find(|record| record.pid == first.child.id())
        .context("first owned EXEC")?;
    let second_exec = execs
        .iter()
        .find(|record| record.pid == second.child.id())
        .context("second owned EXEC")?;
    ensure!(
        first_exec.ticket != second_exec.ticket,
        "distinct tasks shared a ticket: {execs:?}"
    );
    ensure!(capture.query_cookie(&first_pin) == CookieQuery::Cookie(first_exec.ticket));
    ensure!(capture.query_cookie(&second_pin) == CookieQuery::Cookie(second_exec.ticket));
    let rows = exec_witnesses(&mut capture)?;
    ensure!(
        rows.is_empty(),
        "EXEC-only spawns fabricated provider rows: {rows:?}"
    );
    eprintln!(
        "C3_EXEC_NO_PROVIDER backend={backend:?} actual_records=2 provider_rows=0 first={first_exec:?} second={second_exec:?}"
    );
    first.finish()?;
    second.finish()?;
    ensure!(capture.query_cookie(&first_pin) == CookieQuery::Exited);
    ensure!(capture.query_cookie(&second_pin) == CookieQuery::Exited);
    finish_exec_capture(capture)
}

#[test]
#[ignore = "root-owned live BPF lane; stop with a held call completes retirement and reports unsettled reads"]
fn privileged_inventory_capture_stop_with_held_call_reports_unsettled_lp64() -> Result<()> {
    let a = OwnedFixture::build_n(false, 4)?;
    let mut set = InventoryAttachSet::new(budget(N));
    let delta = absorb(&mut set, &[&a]);
    let mut capture = prepare(CaptureScope::System)?;
    let receipt = capture.extend(delta, &set, extend_window());
    ensure!(receipt.attached.len() == 4, "{receipt:?}");
    let mut target = a.spawn()?;
    target.hold_call_in_body(3, 1)?;
    let (rows, batch) = read_sweep(&mut |window| capture.read_witnesses(window))?;
    ensure!(!batch.unsettled && rows.len() == 1, "{rows:?}");

    let mut retiring = capture.begin_stop();
    let during = retiring.read_witnesses(read_window());
    ensure!(during.unsettled && during.phase == CapturePhase::Retiring);
    let deadline = Instant::now() + Duration::from_secs(60);
    while !retiring.poll_completion(deadline)? {
        let _ = retiring.service_discovery(read_window());
        ensure!(
            Instant::now() < deadline,
            "retirement with a held call never completed"
        );
        std::thread::sleep(Duration::from_millis(1));
    }
    let mut retired = retiring
        .try_finish(Instant::now() + Duration::from_secs(60))
        .map_err(|_| anyhow::anyhow!("completed retirement did not transfer"))?;
    ensure!(
        retired.cleanup().attempted == 6
            && retired.cleanup().closed == 6
            && retired.cleanup().failures.is_empty()
            && retired.cleanup().retained_links == 0,
        "{:?}",
        retired.cleanup()
    );
    let (rows, terminal) = read_sweep(&mut |window| retired.read_witnesses(window))?;
    ensure!(
        terminal.unsettled && terminal.phase == CapturePhase::Retired && rows.is_empty(),
        "terminal read claimed settlement or repeated a row: {terminal:?}"
    );
    ensure!(
        terminal.seen_rows == 1,
        "the held call's witness is retained"
    );
    // The held call is still in the body; release it after detach.
    target.resume_body(3)?;
    target.finish_calls(3, 1)?;
    target.finish()?;
    eprintln!("C3_STOP_HELD closed=6 unsettled=true rows_retained=1");
    Ok(())
}

/// An owned provider-and-caller whose leader thread can `pthread_exit`
/// while a worker keeps serving calls: `LEADER_EXIT` hands the command
/// loop to a new worker, which prints `WORKER <tid>`, then the leader
/// exits. `CALL k n` calls `owned_k` n times and prints the independent
/// ledger `DONE k n <calls>`.
struct LeaderExitFixture {
    _directory: tempfile::TempDir,
    path: std::path::PathBuf,
    sha256: String,
    offsets: Vec<u64>,
}

impl LeaderExitFixture {
    fn build() -> Result<Self> {
        use p11scope_manifest::elf::ElfSnapshot;
        use p11scope_manifest::identity::inspect_file;
        use scopekit_heldfile::open_object;
        let directory = tempfile::tempdir()?;
        let source = directory.path().join("leader.c");
        let path = directory.path().join("leader-exit-provider");
        std::fs::write(
            &source,
            r#"#define _GNU_SOURCE
#include <pthread.h>
#include <stdio.h>
#include <string.h>
#include <sys/syscall.h>
#include <unistd.h>
__attribute__((noinline,used)) unsigned long owned_0(unsigned long x) { __asm__ volatile("" ::: "memory"); return x + 1; }
__attribute__((noinline,used)) unsigned long owned_1(unsigned long x) { __asm__ volatile("" ::: "memory"); return x + 1; }
__attribute__((noinline,used)) unsigned long owned_2(unsigned long x) { __asm__ volatile("" ::: "memory"); return x + 1; }
__attribute__((noinline,used)) unsigned long owned_3(unsigned long x) { __asm__ volatile("" ::: "memory"); return x + 1; }
static unsigned long (*const functions[4])(unsigned long) = {owned_0, owned_1, owned_2, owned_3};
static void *serve(void *worker) {
    char command[32]; unsigned id, n;
    if (worker) printf("WORKER %ld\n", (long)syscall(SYS_gettid));
    while (scanf("%31s", command) == 1) {
        if (!strcmp(command, "EXIT")) _exit(0);
        if (!strcmp(command, "LEADER_EXIT") && !worker) {
            pthread_t thread;
            if (pthread_create(&thread, NULL, serve, (void *)1)) _exit(6);
            pthread_exit(NULL);
        }
        if (strcmp(command, "CALL") || scanf("%u %u", &id, &n) != 2 || id > 3) _exit(2);
        unsigned long calls = 0;
        for (unsigned i = 0; i < n; i++) calls += functions[id](i) - i;
        printf("DONE %u %u %lu\n", id, n, calls);
    }
    _exit(3);
}
int main(void) {
    setvbuf(stdout, NULL, _IONBF, 0);
    printf("READY %ld\n", (long)getpid());
    serve(NULL);
    return 3;
}
"#,
        )?;
        let output = std::process::Command::new("cc")
            .args([
                "-O0",
                "-fno-inline",
                "-fno-pie",
                "-no-pie",
                "-rdynamic",
                "-pthread",
            ])
            .arg(&source)
            .arg("-o")
            .arg(&path)
            .output()?;
        ensure!(
            output.status.success(),
            "leader-exit fixture compiler failed: {}",
            String::from_utf8_lossy(&output.stderr)
        );
        let file = open_object(&path).map_err(anyhow::Error::msg)?;
        let elf = ElfSnapshot::read(&file).map_err(anyhow::Error::msg)?;
        let mut offsets = Vec::new();
        for k in 0..4 {
            offsets.push(
                elf.defined_symbol(&format!("owned_{k}"))
                    .map_err(anyhow::Error::msg)?
                    .context("owned symbol")?
                    .file_offset,
            );
        }
        let sha256 = inspect_file(&file)
            .map_err(anyhow::Error::msg)?
            .identity
            .sha256
            .context("fixture digest")?;
        Ok(Self {
            _directory: directory,
            path,
            sha256,
            offsets,
        })
    }

    fn absorb(&self, set: &mut InventoryAttachSet) -> TargetDelta {
        let pins = fx::pass_pins(&[(self.path.as_path(), self.sha256.as_str())]);
        let module = fx::module(&pins, &self.path, &self.offsets);
        let plan = fx::lower_named(
            std::slice::from_ref(&module),
            &pins,
            AdmissionPolicy::Inventory(set.budget()),
        );
        set.absorb(&plan, &pins).delta
    }
}

struct LineChild {
    child: std::process::Child,
    input: std::process::ChildStdin,
    output: std::io::BufReader<std::process::ChildStdout>,
}

impl LineChild {
    fn spawn(path: &std::path::Path) -> Result<Self> {
        let mut child = std::process::Command::new(path)
            .stdin(std::process::Stdio::piped())
            .stdout(std::process::Stdio::piped())
            .die_with_parent()
            .spawn()?;
        let input = child.stdin.take().context("stdin")?;
        let output = std::io::BufReader::new(child.stdout.take().context("stdout")?);
        let mut this = Self {
            child,
            input,
            output,
        };
        let ready = this.line()?;
        ensure!(ready == format!("READY {}", this.child.id()), "{ready}");
        Ok(this)
    }

    fn line(&mut self) -> Result<String> {
        use std::io::BufRead as _;
        let mut line = String::new();
        ensure!(
            self.output.read_line(&mut line)? > 0,
            "fixture closed stdout"
        );
        Ok(line.trim_end().to_string())
    }

    fn send(&mut self, command: &str) -> Result<()> {
        use std::io::Write as _;
        writeln!(self.input, "{command}")?;
        Ok(self.input.flush()?)
    }

    fn calls(&mut self, id: u32, n: u32) -> Result<()> {
        self.send(&format!("CALL {id} {n}"))?;
        let ledger = self.line()?;
        ensure!(
            ledger == format!("DONE {id} {n} {n}"),
            "independent ledger: {ledger}"
        );
        Ok(())
    }
}

impl Drop for LineChild {
    fn drop(&mut self) {
        let _ = self.child.kill();
        let _ = self.child.wait();
    }
}

fn leader_state(pid: u32) -> Result<char> {
    let stat = std::fs::read_to_string(format!("/proc/{pid}/stat"))?;
    let after = stat.rfind(')').context("stat comm")?;
    stat[after + 2..].chars().next().context("stat state")
}

fn usage_bit(capture: &InventoryCapture, endpoint: EndpointId) -> Result<u64> {
    let CaptureState::Active(active) = &capture.state else {
        bail!("capture is not active");
    };
    let map: aya::maps::Array<_, u64> =
        aya::maps::Array::try_from(active.state().ebpf().map("USAGE").context("USAGE")?)?;
    Ok(map.get(&endpoint.0, 0)?)
}

#[test]
#[ignore = "root-owned live BPF lane; probe: do OneProcess entries keep firing after the PID target's leader thread exits"]
fn privileged_inventory_capture_pid_scope_leader_exit_probe_lp64() -> Result<()> {
    leader_exit_probe(AttachBackend::Singles)
}

/// Review L5: the same probe with the entries in one PID-named uprobe-multi
/// group. The kernel's consumer filter compares `link->task->mm`, which a
/// leader exit clears, while 6.12+ handlers compare the thread group: so
/// whether entries keep firing differs by kernel and is only printed. The
/// guarantee is the custody rule, not the backend: custody after a leader
/// exit is unproven. Where the pid filter is unproven, the refusal.
#[test]
#[ignore = "root-owned live BPF lane; probe: do PID-named uprobe-multi entries keep firing after the leader exits"]
fn privileged_inventory_capture_multi_pid_scope_leader_exit_probe_lp64() -> Result<()> {
    if multi_pid_refused_where_unproven("C3_LEADER_EXIT_PROBE")? {
        return Ok(());
    }
    leader_exit_probe(AttachBackend::Multi)
}

fn leader_exit_probe(backend: AttachBackend) -> Result<()> {
    let fixture = LeaderExitFixture::build()?;
    let mut set = InventoryAttachSet::new(budget(N));
    let delta = fixture.absorb(&mut set);
    ensure!(delta.endpoints.len() == 4, "{delta:?}");
    let mut target = LineChild::spawn(&fixture.path)?;
    let pid = target.child.id();
    let pin = PidPin::open(pid).map_err(anyhow::Error::msg)?;
    let mut capture = prepare_on(CaptureScope::Pid(pin), backend)?;
    ensure!(capture.backend() == backend);
    let receipt = capture.extend(delta.clone(), &set, extend_window());
    ensure!(receipt.attached.len() == 4, "{receipt:?}");
    // Control: the leader's own call fires.
    target.calls(0, 3)?;
    ensure!(
        usage_bit(&capture, delta.endpoints[0].id)? == 1,
        "control call did not fire"
    );
    let (rows, _) = read_sweep(&mut |window| capture.read_witnesses(window))?;
    ensure!(rows.len() == 1, "{rows:?}");
    // A worker call before the leader exits fires too (same mm).
    target.calls(1, 2)?;
    let before_exit = usage_bit(&capture, delta.endpoints[1].id)?;
    target.send("LEADER_EXIT")?;
    let worker = target.line()?;
    ensure!(worker.starts_with("WORKER "), "{worker}");
    let deadline = Instant::now() + Duration::from_secs(5);
    while leader_state(pid)? != 'Z' {
        ensure!(Instant::now() < deadline, "leader did not exit");
        std::thread::sleep(Duration::from_millis(5));
    }
    let pin_view = PidPin::open(pid).map_err(anyhow::Error::msg)?;
    let pidfd_alive = !pin_view.original_exited().map_err(anyhow::Error::msg)?;
    // Fresh endpoints after the leader exit: their USAGE bit is the probe.
    target.calls(2, 5)?;
    target.calls(3, 5)?;
    let after = [
        usage_bit(&capture, delta.endpoints[2].id)?,
        usage_bit(&capture, delta.endpoints[3].id)?,
    ];
    let custody = capture.custody();
    let batch = capture.read_witnesses(ReadWindow::new(
        64,
        Instant::now() + Duration::from_secs(5),
    )?);
    eprintln!(
        "C3_LEADER_EXIT_PROBE backend={backend:?} pid={pid} before_exit_usage1={before_exit} leader_state=Z \
         pidfd_alive={pidfd_alive} after_exit_usage2_3={after:?} fired_after_exit={} custody={custody:?}",
        after.contains(&1)
    );
    ensure!(
        before_exit == 1,
        "a worker call before leader exit did not fire"
    );
    ensure!(
        pidfd_alive,
        "the pidfd reported the process exited while a worker runs"
    );
    // Observed on 7.0 (and the vng matrix): the entries stop firing. Either
    // way, custody after a leader exit is unproven, never held, so the
    // coordinator never reads its zero as no-use.
    ensure!(
        matches!(&custody, ScopeCustody::PidUnproven { reason, .. } if reason.contains("leader")),
        "custody after leader exit is not unproven: {custody:?}"
    );
    ensure!(batch.custody == custody, "{:?}", batch.custody);
    target.send("EXIT")?;
    let _ = target.child.wait();
    let _ = stop(capture)?;
    Ok(())
}

#[test]
#[ignore = "root-owned live BPF lane; a PID capture stopped before activation keeps its pin and re-polls custody"]
fn privileged_inventory_capture_stop_before_activation_repolls_custody_lp64() -> Result<()> {
    // C5.2 review fix 4: `begin_stop` from Prepared keeps the prepared PID
    // pin, so retiring and retired reads report custody as of their own
    // poll (held while the target lives, lost after it exits).
    let mut target = std::process::Command::new("sleep")
        .arg("30")
        .die_with_parent()
        .spawn()?;
    let pid = target.id();
    let pin = PidPin::open(pid).map_err(anyhow::Error::msg)?;
    let capture = prepare(CaptureScope::Pid(pin))?;
    let mut retiring = capture.begin_stop();
    let first = retiring.read_witnesses(read_window());
    let second = retiring.read_witnesses(read_window());
    ensure!(
        first.custody == ScopeCustody::PidHeld && second.custody == ScopeCustody::PidHeld,
        "{:?} {:?}",
        first.custody,
        second.custody
    );
    ensure!(
        second.custody_proven_ns > first.custody_proven_ns,
        "the retiring read did not re-poll: {:?} then {:?}",
        first.custody_proven_ns,
        second.custody_proven_ns
    );
    let mut retired = retiring
        .try_finish(Instant::now() + Duration::from_secs(60))
        .map_err(|_| anyhow::anyhow!("an unactivated capture retires at once"))?;
    target.kill()?;
    target.wait()?;
    let terminal = retired.read_witnesses(read_window());
    ensure!(
        matches!(&terminal.custody, ScopeCustody::PidExited { proof, .. } if proof.scope().pid == pid),
        "{:?}",
        terminal.custody
    );
    eprintln!("C5_2_STOP_BEFORE_ACTIVATION custody=held,held,lost");
    Ok(())
}

/// Manifest for an owned fixture provider: real pinning plus the 2.40
/// legacy table with C_SignInit/C_Sign at the fixture's first two
/// owned entry offsets (the same endpoints the attach set absorbed).
/// Returns the written manifest path and the live module key.
fn fixture_provider_manifest(
    fixture: &OwnedFixture,
) -> Result<(
    std::path::PathBuf,
    crate::discovery::caller_registry::ModuleKey,
)> {
    use anyhow::Context as _;
    use p11scope_manifest::identity::{inspect_file, mapping_file_key};
    use scopekit_heldfile::open_object;
    use p11scope_manifest::manifest::*;
    let file = open_object(&fixture.path).map_err(anyhow::Error::msg)?;
    let inspected = inspect_file(&file).map_err(anyhow::Error::msg)?;
    let mapping = mapping_file_key(&file).map_err(anyhow::Error::msg)?;
    ensure!(
        fixture.plan.slots.len() >= 2,
        "the fixture owns at least two entry offsets"
    );
    let offsets = [
        fixture.plan.slots[0].file_offset,
        fixture.plan.slots[1].file_offset,
    ];
    let functions = match pkcs11_module::tables_for(pkcs11_module::Surface::LegacyFunctionList {
        version: cryptoki_sys::CK_VERSION {
            major: 2,
            minor: 40,
        },
    }) {
        pkcs11_module::TableSet::Walk(spans) => spans
            .iter()
            .flat_map(|span| span.fields())
            .map(|field| {
                let resolution = match field.name {
                    "C_SignInit" => Resolution::Resolved {
                        object: 0,
                        file_offset: offsets[0],
                    },
                    "C_Sign" => Resolution::Resolved {
                        object: 0,
                        file_offset: offsets[1],
                    },
                    _ => Resolution::NullPointer,
                };
                FunctionRecord {
                    name: field.name.into(),
                    resolution,
                }
            })
            .collect(),
        _ => anyhow::bail!("2.40 is a full standard table"),
    };
    let path = fixture.path.to_str().context("fixture path")?.to_string();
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
        "the fixture manifest is well-formed"
    );
    let pinning = crate::discovery::identity::pin_manifest_objects_deferred(&manifest)
        .map_err(|error| anyhow::anyhow!("{error:?}"))?;
    ensure!(pinning.stale.is_empty(), "the fixture provider is pinned");
    let pin = pinning
        .pins
        .pinned()
        .next()
        .context("the fixture pins one object")?;
    let key = crate::discovery::caller_registry::ModuleKey::physical(
        pin.key.device.major,
        pin.key.device.minor,
        pin.key.inode,
        Some(pin.sha256.to_owned()),
        pin.path,
    );
    let manifest_path = fixture.path.with_extension("dr37.json");
    std::fs::write(&manifest_path, serde_json::to_vec(&manifest)?)?;
    Ok((manifest_path, key))
}

/// DR37 native Ready positive (V4, privileged): one live fixture
/// holder under a real Inventory capture flows through the
/// production resolver, worker preparation over a genuine selected
/// Session, the native CAS, proof-gated install, wind-down, the
/// genuine completion mint and retire — the full A→B the staged
/// suites pin with doubles. Root BPF lane, serial. The counted calls
/// mint the holder's task cookie in the live maps before the pre-view
/// baseline runs; every later stage polls its production path with a
/// wall-clock bound and fails with the stalled state.
#[test]
#[ignore = "privileged DR37 full loop: root BPF lane over an owned fixture provider with live calls, serial"]
fn privileged_dr37_selected_promotion_full_loop() -> Result<()> {
    use anyhow::Context as _;
    use std::time::Duration;
    // The fixture provider plus its attach-set endpoints (proven
    // harness): the manifest below names the same entry offsets.
    let fixture = OwnedFixture::build_n(false, 4)?;
    let mut set = InventoryAttachSet::new(budget(N));
    let delta = absorb(&mut set, &[&fixture]);
    // The live holder under a real capture (proven harness).
    let mut holder = fixture.spawn()?;
    let pid = holder.child.id();
    let pin = PidPin::open(pid).map_err(anyhow::Error::msg)?;
    let mut capture = prepare(CaptureScope::Pid(pin))?;
    let receipt = capture.extend(delta, &set, extend_window());
    ensure!(
        receipt.attached.len() == 4 && receipt.refused.is_none(),
        "{receipt:?}"
    );
    // Counted calls (proven): the cookie the baseline readback needs.
    holder.calls(0, 2)?;
    let (rows, _) = read_sweep(&mut |window| capture.read_witnesses(window))?;
    ensure!(
        rows.len() == 1 && rows[0].host_tgid == pid,
        "no witnessed call: {rows:?}"
    );
    // The coordinator, manifest, admission and edge: the holder enters
    // through the real reconcile path (live /proc reads); the module
    // edge keys the real fixture file identity.
    let (manifest_path, key) = fixture_provider_manifest(&fixture)?;
    let mut coordinator =
        crate::discovery::engine::inventory_coordinator::InventoryCoordinator::new(
            crate::attach::Scope::Pid(pid),
            crate::discovery::hooks::HookRegistry::builtin(),
            Vec::new(),
            vec![],
            crate::discovery::caller_registry::OsProcessSource,
            crate::discovery::caller_registry::RegistryLimits::default_limits(),
        )?;
    coordinator.set_semantic_manifests(vec![manifest_path]);
    let started_ns = crate::attach::monotonic_ns().context("monotonic clock")?;
    let observed = std::collections::BTreeSet::from([pid]);
    let events = coordinator.adapter_mut().reconcile(
        &observed,
        &mut |_| crate::discovery::caller_registry::ImageAuthority::ScanPinned,
        started_ns,
    );
    coordinator.apply_reconcile_events(&events, started_ns);
    let caller = coordinator
        .adapter()
        .live_id(pid)
        .context("the holder admits")?;
    let module = coordinator.registry_mut().scripted_module_edge(key, caller);
    let incarnation = coordinator
        .adapter()
        .record(caller)
        .context("the holder record")?
        .incarnation;
    let original = coordinator
        .adapter()
        .shared_semantic_custody(caller)
        .context("the holder custody")?;
    // The pre-view baseline over the live maps, with a bounded settle
    // for the freshly minted cookie.
    let capture_id = crate::inventory_promotion::CaptureId::new(11);
    let presentation = std::sync::Arc::new(crate::inventory_present::Presentation::capture(
        &coordinator,
        "pid",
        started_ns,
        crate::attach::monotonic_ns().context("monotonic clock")?,
        1,
    ));
    let targets = [crate::attach::selected_detailed::baseline::BaselineTarget {
        caller,
        incarnation,
        original: original.clone(),
    }];
    let baseline_deadline = Instant::now() + Duration::from_secs(60);
    let batch = loop {
        let window = ReadWindow::new(8, baseline_deadline)?;
        match capture.query_promotion_baselines(
            capture_id,
            presentation.clone(),
            &targets,
            window,
            |bytes| coordinator.registry().reserve_semantic_storage(bytes),
        ) {
            Ok(batch) => break batch,
            Err(error) => {
                if Instant::now() < baseline_deadline {
                    std::thread::sleep(Duration::from_millis(100));
                    continue;
                }
                anyhow::bail!("no pre-view baseline within 60s: {error:#}");
            }
        }
    };
    // The qualified view through the real driver loop to Active and
    // back through cancel, wind-down, the genuine completion mint and
    // retire.
    let view = crate::inventory_promotion::PromotionView::with_baseline(
        capture_id,
        crate::inventory_promotion::ViewRevision::new(1),
        presentation.clone(),
        std::sync::Arc::new(batch),
    )
    .context("the baseline pairs with its viewed frame")?;
    let (pair, domain) = crate::inventory::classic_promotion_full_loop_for_test(
        &mut coordinator,
        &crate::attach::Scope::Pid(pid),
        view,
        caller,
        module,
        Duration::from_secs(180),
        Duration::from_secs(120),
    );
    ensure!(
        pair.caller() == caller.0 && pair.provider() == module.0,
        "the wrong pair installed: {pair:?}"
    );
    eprintln!("DR37_FULL_LOOP pair={pair:?} domain={domain:?} holder={pid}");
    holder.finish()?;
    let retired = stop(capture)?;
    ensure!(
        retired.cleanup().failures.is_empty(),
        "{:?}",
        retired.cleanup()
    );
    Ok(())
}

/// A degraded INFO lane propagates through the real facade with
/// usage intact, in three phases sharing one serial cell:
/// 1. a pre-load INFO refusal reaches the capture book before
///    any activation (12 programs verified, named cause kept);
/// 2. a ring-open failure at activation degrades the lane alone:
///    the roots attach, real usage entries attach, the one info
///    endpoint downgrades counted with the named cause, and the
///    INFO quantum reads no reader;
/// 3. healthy control: no fault, no gap, the INFO ring opens (the
///    quantum reads fresh counters).
#[cfg(not(feature = "stub-object-attributes"))]
#[test]
#[ignore = "root-owned live BPF lane; degraded INFO lane propagation through the real facade"]
fn privileged_inventory_capture_degraded_info_lane_keeps_usage_with_named_gap() -> Result<()> {
    use p11scope_ebpf_common::inventory_info::INFO_KIND_PROVIDER;
    // Phase 1: a pre-load INFO refusal reaches the book.
    let capture = super::super::with_load_program_fault("p11_info_entry_ia32", "refused", || {
        InventoryCapture::prepare_for_proof(
            CaptureScope::System,
            budget(N),
            caller_budget(budget(N), 64)?,
            AttachBackend::Singles,
            true,
        )
    })?;
    let gap = capture
        .info_lane_gap_for_test()
        .context("the book records the preparation gap")?;
    ensure!(
        gap.contains("p11_info_entry_ia32"),
        "the book names the failed program: {gap}"
    );
    ensure!(
        capture.loaded_program_count_for_test() == Some(12),
        "only usage programs verified"
    );
    drop(capture);
    // Phase 2: a ring-open failure degrades the lane alone while
    // real usage entries attach.
    let fixture = OwnedFixture::build_n(false, 2)?;
    let mut set = InventoryAttachSet::new(budget(N));
    let mut delta = absorb(&mut set, &[&fixture]);
    ensure!(delta.endpoints.len() == 2, "{delta:?}");
    let first = delta.endpoints[0];
    delta.endpoints.push(AttachEndpoint {
        id: EndpointId(100),
        info_kind: Some(INFO_KIND_PROVIDER),
        ..first
    });
    let mut capture = InventoryCapture::prepare_for_proof(
        CaptureScope::System,
        budget(N),
        caller_budget(budget(N), 64)?,
        AttachBackend::Singles,
        true,
    )?;
    ensure!(capture.info_lane_gap_for_test().is_none());
    let receipt =
        super::super::activation::with_info_open_fault("EMFILE at ring duplicate", || {
            capture.extend(delta, &set, extend_window())
        });
    ensure!(
        receipt.activated_roots
            && receipt.attached.len() == 3
            && receipt.failed.is_empty()
            && receipt.refused.is_none(),
        "roots and all three entries attach: {receipt:?}"
    );
    ensure!(
        receipt.info_lane_unavailable == 1,
        "the info endpoint downgrades counted: {receipt:?}"
    );
    let reason = receipt
        .info_lane_reason
        .as_deref()
        .context("the first receipt names the cause")?;
    ensure!(
        reason.contains("injected INFO open failure"),
        "named ring cause: {reason}"
    );
    let book_gap = capture
        .info_lane_gap_for_test()
        .context("the book carries the activation gap")?;
    ensure!(
        book_gap.contains("injected INFO open failure"),
        "book cause: {book_gap}"
    );
    ensure!(
        capture.live_links() == 2 + 3,
        "roots plus one usage link per entry"
    );
    let info = capture.service_info(read_window());
    ensure!(
        !info.produced_fresh,
        "the degraded lane reads no INFO counters"
    );
    let retired = stop(capture)?;
    ensure!(
        retired.cleanup().failures.is_empty(),
        "{:?}",
        retired.cleanup()
    );
    // Phase 3: healthy control — no fault, no gap, ring opens.
    let mut capture = InventoryCapture::prepare_for_proof(
        CaptureScope::System,
        budget(N),
        caller_budget(budget(N), 64)?,
        AttachBackend::Singles,
        true,
    )?;
    let empty = InventoryAttachSet::new(budget(N));
    let receipt = capture.extend(TargetDelta::default(), &empty, extend_window());
    ensure!(
        receipt.activated_roots
            && receipt.info_lane_reason.is_none()
            && receipt.info_lane_unavailable == 0,
        "healthy activation carries no lane gap: {receipt:?}"
    );
    ensure!(capture.info_lane_gap_for_test().is_none());
    let info = capture.service_info(read_window());
    ensure!(
        info.produced_fresh,
        "the healthy requested lane opens its ring"
    );
    let retired = stop(capture)?;
    ensure!(
        retired.cleanup().failures.is_empty(),
        "{:?}",
        retired.cleanup()
    );
    Ok(())
}
