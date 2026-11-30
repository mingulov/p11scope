//! SPDX-License-Identifier: GPL-3.0-or-later
//! SPDX-FileCopyrightText: 2026 Denis Mingulov <denis@mingulov.com>
//! Owned, ignored live gates for the capture facade. Root BPF lane, run
//! serially through `scripts/run-privileged-lib-tests.sh`. Every caller is
//! an owned fixture process with an independent stdout ledger; every
//! endpoint comes through the real attach set (`absorb`) and the facade.

use super::super::activation::privileged_tests::{OwnedFixture, spawn_with_pid};
use super::*;
use crate::discovery::inventory_attach_set::tests as fx;
use crate::fixture_guard::DieWithParent as _;
use crate::plan::AdmissionPolicy;
use anyhow::ensure;
use std::time::Duration;

fn budget(n: u64) -> InventoryBudget {
    InventoryBudget::new(n, n * 8).unwrap()
}

const N: u64 = 128;

fn prepare(scope: CaptureScope) -> Result<InventoryCapture> {
    prepare_on(scope, AttachBackend::Singles)
}

fn prepare_on(scope: CaptureScope, backend: AttachBackend) -> Result<InventoryCapture> {
    InventoryCapture::prepare(
        scope,
        budget(N),
        caller_budget(budget(N), 64)?,
        backend,
        true,
    )
}

fn read_window() -> ReadWindow {
    ReadWindow::new(4096, Instant::now() + Duration::from_secs(3)).unwrap()
}

fn extend_window() -> ExtendWindow {
    ExtendWindow::new(4096, Instant::now() + Duration::from_secs(30)).unwrap()
}

/// One attach-set pass over `fixtures`, each a module whose table targets
/// its own `owned_k` symbols: the real absorb path the coordinator runs.
fn absorb(set: &mut InventoryAttachSet, fixtures: &[&OwnedFixture]) -> TargetDelta {
    let files: Vec<(&std::path::Path, &str)> = fixtures
        .iter()
        .map(|fixture| (fixture.path.as_path(), fixture.expected_sha256.as_str()))
        .collect();
    let pins = fx::pass_pins(&files);
    let modules: Vec<_> = fixtures
        .iter()
        .map(|fixture| {
            let offsets: Vec<u64> = fixture
                .plan
                .slots
                .iter()
                .map(|slot| slot.file_offset)
                .collect();
            fx::module(&pins, &fixture.path, &offsets)
        })
        .collect();
    let plan = fx::lower_named(&modules, &pins, AdmissionPolicy::Inventory(set.budget()));
    set.absorb(&plan, &pins).delta
}

/// The endpoint the set holds for `fixture`'s `owned_k`.
fn endpoint_of(
    set: &InventoryAttachSet,
    fixture: &OwnedFixture,
    k: usize,
) -> Result<AttachEndpoint> {
    let offset = fixture.plan.slots[k].file_offset;
    let path = fixture.path.to_str().context("fixture path")?;
    set.endpoints()
        .find(|endpoint| {
            endpoint.file_offset == offset
                && set
                    .target(endpoint.object)
                    .is_some_and(|target| target.path() == path)
        })
        .copied()
        .context("fixture endpoint absent from the attach set")
}

/// Reads until one full CALLER_USE sweep completes. Asserts clean health
/// and no integrity row on the way.
fn read_sweep(
    read: &mut dyn FnMut(ReadWindow) -> WitnessBatch,
) -> Result<(Vec<WitnessRow>, WitnessBatch)> {
    let mut rows = Vec::new();
    for _ in 0..64 {
        let batch = read(read_window());
        ensure!(
            batch.integrity.is_empty(),
            "integrity rows: {:?}",
            batch.integrity
        );
        ensure!(batch.read_failures.is_empty(), "{:?}", batch.read_failures);
        ensure!(
            batch.phase == CapturePhase::Prepared || batch.health.failures.is_empty(),
            "{:?}",
            batch.health
        );
        rows.extend(batch.rows.iter().cloned());
        if batch.sweep_completed {
            return Ok((rows, batch));
        }
    }
    bail!("no CALLER_USE sweep completed in 64 quanta")
}

fn fd_count() -> usize {
    std::fs::read_dir("/proc/self/fd").map_or(0, Iterator::count)
}

fn report_cost(cell: &str, receipt: &ExtendReceipt, fds_before: usize, fds_after: usize) {
    let attached = receipt.attached.len().max(1) as u64;
    eprintln!(
        "C3_COST cell={cell} attached={} failed={} attach_ns_total={} attach_ns_max={} \
         attach_ns_mean={} fds_before={fds_before} fds_after={fds_after}",
        receipt.attached.len(),
        receipt.failed.len(),
        receipt.attach_ns_total,
        receipt.attach_ns_max,
        receipt.attach_ns_total / attached,
    );
}

/// Bounded stop: service lifecycle records while retirement runs, then
/// take the retired capture.
fn stop(capture: InventoryCapture) -> Result<RetiredCapture> {
    let mut retiring = capture.begin_stop();
    let deadline = Instant::now() + Duration::from_secs(60);
    loop {
        let service = retiring.service_discovery(read_window());
        ensure!(service.failure.is_none(), "{service:?}");
        if retiring.poll_completion(deadline)? {
            break;
        }
        ensure!(Instant::now() < deadline, "capture retirement deadline");
        std::thread::sleep(Duration::from_millis(1));
    }
    retiring
        .try_finish(Instant::now() + Duration::from_secs(60))
        .map_err(|_| anyhow::anyhow!("completed retirement did not transfer"))
}

fn rows_of(rows: &[WitnessRow], pid: u32) -> Vec<&WitnessRow> {
    rows.iter().filter(|row| row.host_tgid == pid).collect()
}

#[test]
#[ignore = "root-owned live BPF lane; a provider extended after activation is witnessed only after extend"]
fn privileged_inventory_capture_extend_late_provider_lp64() -> Result<()> {
    let a = OwnedFixture::build_n(false, 64)?;
    let b = OwnedFixture::build_n(false, 4)?;
    let mut set = InventoryAttachSet::new(budget(N));
    let first = absorb(&mut set, &[&a]);
    ensure!(first.endpoints.len() == 64, "{first:?}");
    let mut capture = prepare(CaptureScope::System)?;
    ensure!(capture.phase() == CapturePhase::Prepared);
    let fds_before = fd_count();
    let receipt = capture.extend(first, &set, extend_window());
    let fds_after = fd_count();
    report_cost("system-64", &receipt, fds_before, fds_after);
    ensure!(
        receipt.activated_roots
            && receipt.attached.len() == 64
            && receipt.failed.is_empty()
            && receipt.refused.is_none()
            && receipt.custody == Some(ScopeCustody::System),
        "{receipt:?}"
    );
    // One FD per entry plus two roots (and the activation's DISCOVERY
    // reader); retained objects are shared clones, never new FDs.
    ensure!(
        (66..=68).contains(&(fds_after - fds_before)),
        "activation FDs: {fds_before} -> {fds_after}"
    );

    let mut caller_a = a.spawn()?;
    let mut caller_b = b.spawn()?;
    caller_a.calls(1, 3)?;
    // B is not in the attach set yet: its call must leave no witness.
    caller_b.calls(0, 2)?;
    let (rows, batch) = read_sweep(&mut |window| capture.read_witnesses(window))?;
    ensure!(
        batch.health_regression.is_none(),
        "{:?}",
        batch.health_regression
    );
    let a1 = endpoint_of(&set, &a, 1)?;
    ensure!(
        rows.len() == 1
            && rows[0].host_tgid == caller_a.child.id()
            && rows[0].endpoint == a1.id
            && rows[0].object == a1.object
            && rows[0].domain == capture.domain(),
        "before extend: {rows:?}"
    );
    ensure!(rows_of(&rows, caller_b.child.id()).is_empty());
    eprintln!(
        "C3_LATE before_extend rows=1 a_pid={} b_pid={}",
        caller_a.child.id(),
        caller_b.child.id()
    );

    let second = absorb(&mut set, &[&a, &b]);
    ensure!(
        second.endpoints.iter().map(|e| e.id.0).collect::<Vec<_>>() == (64..68).collect::<Vec<_>>(),
        "only B's endpoints are new: {second:?}"
    );
    let fds_before = fd_count();
    let receipt = capture.extend(second, &set, extend_window());
    let fds_after = fd_count();
    report_cost("system-late-4", &receipt, fds_before, fds_after);
    ensure!(
        !receipt.activated_roots && receipt.attached.len() == 4 && receipt.failed.is_empty(),
        "{receipt:?}"
    );
    ensure!(fds_after - fds_before == 4, "{fds_before} -> {fds_after}");
    caller_b.calls(2, 1)?;
    let (rows, batch) = read_sweep(&mut |window| capture.read_witnesses(window))?;
    ensure!(
        batch.health_regression.is_none(),
        "{:?}",
        batch.health_regression
    );
    let b2 = endpoint_of(&set, &b, 2)?;
    ensure!(
        rows.len() == 1
            && rows[0].host_tgid == caller_b.child.id()
            && rows[0].endpoint == b2.id
            && rows[0].object == b2.object
            && b2.object != a1.object,
        "after extend, B's first witness is its post-extend call: {rows:?}"
    );
    ensure!(batch.seen_rows == 2, "{batch:?}");
    eprintln!(
        "C3_LATE after_extend rows=2 b_endpoint={} b_object={}",
        b2.id.0,
        b2.object.index()
    );
    caller_a.finish()?;
    caller_b.finish()?;
    // M8: B's provider modified in place after it was attached: the next
    // read's bounded pin recheck reports its object, once.
    {
        use std::io::Write as _;
        std::fs::OpenOptions::new()
            .append(true)
            .open(&b.path)?
            .write_all(b"modified in place")?;
    }
    let changed = capture.read_witnesses(read_window());
    ensure!(
        changed.changed_objects == [b2.object],
        "pin recheck missed the in-place change: {:?}",
        changed.changed_objects
    );
    let again = capture.read_witnesses(read_window());
    ensure!(
        again.changed_objects.is_empty(),
        "{:?}",
        again.changed_objects
    );
    eprintln!("C3_PIN_RECHECK changed_object={}", b2.object.index());
    let retired = stop(capture)?;
    ensure!(
        retired.cleanup().closed == 70 && retired.cleanup().failures.is_empty(),
        "{:?}",
        retired.cleanup()
    );
    Ok(())
}

#[test]
#[ignore = "root-owned live BPF lane; PID scope excludes a foreign caller and a reused-PID process"]
fn privileged_inventory_capture_pid_scope_excludes_foreign_and_reused_pid_lp64() -> Result<()> {
    pid_scope_excludes_foreign_and_reused_pid(AttachBackend::Singles)
}

/// C5.11 security review: the same cell with the entries in one
/// uprobe-multi group named by the target's PID (the proven kernel pid
/// filter) plus the in-BPF PID_FILTER guard. A foreign process calling the
/// same provider meanwhile, and a later process that reuses the target's
/// PID, leave no row, no integrity row and no cookie.
///
/// On a kernel whose pid filter the probe does not prove (no uprobe-multi
/// at all on 5.15, or a filter that misses threads or other processes),
/// the property is the refusal instead: a PID-scoped Multi preparation
/// fails naming the kernel pid filter, so `auto` lands on Singles.
#[test]
#[ignore = "root-owned live BPF lane; PID-scoped uprobe-multi excludes a foreign caller and a reused-PID process"]
fn privileged_inventory_capture_multi_pid_scope_excludes_foreign_and_reused_pid_lp64() -> Result<()>
{
    if multi_pid_refused_where_unproven("C3_PID_SCOPE")? {
        return Ok(());
    }
    pid_scope_excludes_foreign_and_reused_pid(AttachBackend::Multi)
}

/// Where the kernel pid filter is not proven, asserts that a PID-scoped
/// Multi preparation is refused naming it, prints `<tag> backend=Multi
/// refused=…` and returns true; returns false where it is proven.
fn multi_pid_refused_where_unproven(tag: &str) -> Result<bool> {
    let Err(reason) = crate::attach::kernel_multi_pid_filter() else {
        return Ok(false);
    };
    let mut target = std::process::Command::new("sleep")
        .arg("30")
        .die_with_parent()
        .spawn()?;
    let pin = PidPin::open(target.id()).map_err(anyhow::Error::msg);
    let refused = pin.map(|pin| prepare_on(CaptureScope::Pid(pin), AttachBackend::Multi));
    let _ = target.kill();
    let _ = target.wait();
    let refused = match refused? {
        Ok(_) => bail!("PID-scoped Multi prepared without a proven pid filter ({reason})"),
        Err(error) => format!("{error:#}"),
    };
    ensure!(
        refused.contains("kernel pid filter") && refused.contains(&reason),
        "{refused}"
    );
    eprintln!("{tag} backend=Multi refused={refused:?}");
    eprintln!("P11SCOPE_CELL_BRANCH=pid_filter_refused");
    Ok(true)
}

fn pid_scope_excludes_foreign_and_reused_pid(backend: AttachBackend) -> Result<()> {
    let a = OwnedFixture::build_n(false, 4)?;
    let mut set = InventoryAttachSet::new(budget(N));
    let delta = absorb(&mut set, &[&a]);
    let mut target = a.spawn()?;
    let mut foreign = a.spawn()?;
    let pid = target.child.id();
    let pin = PidPin::open(pid).map_err(anyhow::Error::msg)?;
    let mut capture = prepare_on(CaptureScope::Pid(pin), backend)?;
    ensure!(capture.backend() == backend);
    let fds_before = fd_count();
    let receipt = capture.extend(delta, &set, extend_window());
    report_cost("pid-4", &receipt, fds_before, fd_count());
    ensure!(
        receipt.attached.len() == 4 && receipt.custody == Some(ScopeCustody::PidHeld),
        "{receipt:?}"
    );
    ensure!(
        (backend == AttachBackend::Multi) == (receipt.groups.len() == 1),
        "{:?}",
        receipt.groups
    );
    // Interleaved: both processes stay live with the probes attached.
    foreign.calls(0, 2)?;
    target.calls(0, 2)?;
    foreign.calls(1, 2)?;
    foreign.calls(0, 2)?;
    let (rows, batch) = read_sweep(&mut |window| capture.read_witnesses(window))?;
    ensure!(
        batch.health_regression.is_none(),
        "{:?}",
        batch.health_regression
    );
    let a0 = endpoint_of(&set, &a, 0)?;
    ensure!(
        rows.len() == 1 && rows[0].host_tgid == pid && rows[0].endpoint == a0.id,
        "PID scope admitted a foreign caller: {rows:?}"
    );
    let CookieQuery::Cookie(cookie) =
        capture.query_cookie(target.pin.as_ref().context("target pin")?)
    else {
        bail!("the PID target holds no cookie after its witnessed call");
    };
    ensure!(cookie == rows[0].cookie() && cookie.domain() == capture.domain());
    ensure!(
        capture.query_cookie(foreign.pin.as_ref().context("foreign pin")?) == CookieQuery::NoCookie,
        "the foreign caller entered an instrumented endpoint"
    );
    ensure!(
        batch.integrity_total == 0,
        "integrity rows: {:?}",
        batch.integrity
    );
    eprintln!(
        "C3_PID_SCOPE backend={backend:?} target={pid} foreign={} rows=1",
        foreign.child.id()
    );

    target.finish()?;
    let mut reused = spawn_with_pid(&a, pid)?;
    reused.calls(2, 2)?;
    reused.calls(0, 1)?;
    let (rows, batch) = read_sweep(&mut |window| capture.read_witnesses(window))?;
    ensure!(
        rows.is_empty() && batch.integrity_total == 0,
        "a reused PID reached the PID-scoped capture: {rows:?}"
    );
    ensure!(
        capture.query_cookie(reused.pin.as_ref().context("reused pin")?) == CookieQuery::NoCookie,
        "the reused-PID process entered an instrumented endpoint"
    );
    // The original is gone: the capture refuses to extend and fails.
    let refused = capture.extend(TargetDelta::default(), &set, extend_window());
    ensure!(
        refused
            .refused
            .as_deref()
            .is_some_and(|reason| reason.contains("custody")),
        "{refused:?}"
    );
    ensure!(matches!(
        capture.custody(),
        ScopeCustody::PidLost { .. } | ScopeCustody::PidExited { .. }
    ));
    ensure!(capture.failure().is_some() && capture.phase() == CapturePhase::Retiring);
    eprintln!("C3_PID_REUSE_EXCLUDED backend={backend:?} pid={pid} rows=0 custody=lost");
    reused.finish()?;
    foreign.finish()?;
    let retired = stop(capture)?;
    ensure!(
        retired.cleanup().failures.is_empty(),
        "{:?}",
        retired.cleanup()
    );
    ensure!(
        retired
            .failure()
            .is_some_and(|reason| reason.contains("custody"))
    );
    Ok(())
}

/// A ticket retained from an actual drained EXEC, never from a later query.
#[derive(Debug, Clone, Copy)]
struct QueuedExec {
    pid: u32,
    hook_ns: u64,
    ticket: DomainCookie,
}

/// Every requested exec already completed its owned READY barrier. Drain in
/// dequeue order through an empty quantum, so duplicate or foreign records
/// cannot stand in for the exact per-target positive counts.
fn queued_execs(
    capture: &mut InventoryCapture,
    expected: &[(u32, usize)],
) -> Result<Vec<QueuedExec>> {
    for (index, &(pid, count)) in expected.iter().enumerate() {
        ensure!(pid != 0 && count != 0);
        ensure!(!expected[..index].iter().any(|&(other, _)| other == pid));
    }
    let mut records = Vec::new();
    for _ in 0..64 {
        let batch = capture.service_discovery(read_window());
        ensure!(batch.domain == capture.domain());
        ensure!(batch.failure.is_none(), "{batch:?}");
        ensure!(batch.started_ns != u64::MAX && batch.finished_ns >= batch.started_ns);
        for record in &batch.records {
            let pid = (record.pid_tgid >> 32) as u32;
            if record.kind != p11scope_ebpf_common::DISCOVERY_KIND_EXEC
                || !expected.iter().any(|&(wanted, _)| wanted == pid)
            {
                continue;
            }
            ensure!(
                (1..=p11scope_ebpf_common::IMAGE_IDENTITY_TICKET_LIMIT)
                    .contains(&record.binding_id),
                "owned EXEC pid={pid} has unavailable/out-of-range ticket {}",
                record.binding_id
            );
            ensure!(
                record.hook_ts_ns != 0 && record.hook_ts_ns <= batch.started_ns,
                "owned EXEC was not queued before this drain: pid={pid} hook={} drain={}",
                record.hook_ts_ns,
                batch.started_ns
            );
            let actual = QueuedExec {
                pid,
                hook_ns: record.hook_ts_ns,
                ticket: DomainCookie::new(batch.domain, record.binding_id),
            };
            eprintln!("C3_EXEC_RECORD backend={:?} {actual:?}", capture.backend());
            records.push(actual);
        }
        if batch.drained() {
            for &(pid, count) in expected {
                ensure!(
                    records.iter().filter(|record| record.pid == pid).count() == count,
                    "wrong queued EXEC count for pid={pid}, want {count}: {records:?}"
                );
            }
            return Ok(records);
        }
    }
    bail!("owned EXEC lifecycle drain did not complete in 64 quanta")
}

/// Check each quantum before its rows enter the accumulated positive.
fn validate_exec_quantum(
    batch: &WitnessBatch,
    domain: NativeDomainId,
    phase: CapturePhase,
) -> Result<()> {
    ensure!(batch.domain == domain && batch.phase == phase, "{batch:?}");
    ensure!(batch.integrity.is_empty(), "{batch:?}");
    ensure!(batch.read_failures.is_empty(), "{batch:?}");
    ensure!(batch.health.failures.is_empty(), "{batch:?}");
    ensure!(batch.health_regression.is_none(), "{batch:?}");
    ensure!(batch.health_unproven.is_none(), "{batch:?}");
    ensure!(batch.lifecycle_loss.is_none(), "{batch:?}");
    ensure!(batch.health.malformed_discovery == 0, "{batch:?}");
    let counters = batch
        .health
        .discovery_counters
        .context("EXEC control requires actual lifecycle loss counters")?;
    ensure!(counters[0] == 0, "lifecycle ring loss: {counters:?}");
    Ok(())
}

fn exec_witness_sweep(
    read: &mut dyn FnMut(ReadWindow) -> WitnessBatch,
    domain: NativeDomainId,
    phase: CapturePhase,
) -> Result<(Vec<WitnessRow>, WitnessBatch)> {
    let mut rows = Vec::new();
    for _ in 0..64 {
        let batch = read(read_window());
        validate_exec_quantum(&batch, domain, phase)?;
        rows.extend(batch.rows.iter().cloned());
        if batch.sweep_completed {
            return Ok((rows, batch));
        }
    }
    bail!("EXEC control CALLER_USE sweep did not complete in 64 quanta")
}

fn exec_witnesses(capture: &mut InventoryCapture) -> Result<Vec<WitnessRow>> {
    let domain = capture.domain();
    let (rows, _) = exec_witness_sweep(
        &mut |window| capture.read_witnesses(window),
        domain,
        CapturePhase::Active,
    )?;
    ensure!(capture.failure().is_none(), "{:?}", capture.failure());
    Ok(rows)
}

fn drain_exec_terminal(
    read: &mut dyn FnMut(ReadWindow) -> DiscoveryBatch,
    domain: NativeDomainId,
) -> Result<()> {
    for _ in 0..64 {
        let batch = read(read_window());
        ensure!(batch.domain == domain, "{batch:?}");
        ensure!(batch.failure.is_none(), "{batch:?}");
        if batch.drained() {
            return Ok(());
        }
    }
    bail!("terminal EXEC lifecycle drain did not complete in 64 quanta")
}

fn finish_exec_capture(capture: InventoryCapture) -> Result<()> {
    let mut retired = stop(capture)?;
    let domain = retired.domain();
    drain_exec_terminal(&mut |window| retired.service_discovery(window), domain)?;
    let (rows, terminal) = exec_witness_sweep(
        &mut |window| retired.read_witnesses(window),
        domain,
        CapturePhase::Retired,
    )?;
    ensure!(
        terminal.unsettled,
        "retired read claimed settlement: {terminal:?}"
    );
    ensure!(rows.is_empty(), "unread terminal provider rows: {rows:?}");
    ensure!(retired.failure().is_none(), "{:?}", retired.failure());
    ensure!(
        retired.cleanup().failures.is_empty() && retired.cleanup().retained_links == 0,
        "{:?}",
        retired.cleanup()
    );
    Ok(())
}

/// Actual production batch construction without native state, followed by
/// explicit scripted health for the pure EXEC validation controls below.
fn scripted_exec_quantum(
    book: &mut CaptureBook,
    phase: CapturePhase,
    complete: bool,
) -> WitnessBatch {
    let mut batch = read_witnesses_from(None, book, phase, read_window());
    batch.health_unproven = None;
    batch.health.discovery_counters = Some([0; 5]);
    batch.sweep_completed = complete;
    batch.unsettled = phase == CapturePhase::Retired;
    batch
}

#[test]
fn exec_control_sweep_rejects_an_earlier_bad_quantum_despite_healthy_final() -> Result<()> {
    for phase in [CapturePhase::Active, CapturePhase::Retired] {
        for failure in [
            "read",
            "health",
            "regression",
            "unproven",
            "lifecycle",
            "decode",
            "ring",
        ] {
            let mut book = CaptureBook::new(budget(N), 64, None, 100);
            let domain = book.domain;
            let mut first = scripted_exec_quantum(&mut book, phase, false);
            match failure {
                "read" => first.read_failures.push("earlier read failure".into()),
                "health" => first.health.failures.push("earlier health failure".into()),
                "regression" => first.health_regression = Some("earlier counter rise".into()),
                "unproven" => first.health_unproven = Some("earlier unproven health".into()),
                "lifecycle" => {
                    first.lifecycle_loss = Some(LifecycleLoss {
                        at_ns: 100,
                        reason: "earlier lifecycle loss".into(),
                    })
                }
                "decode" => first.health.malformed_discovery = 1,
                "ring" => first.health.discovery_counters = Some([1, 0, 0, 0, 0]),
                _ => unreachable!(),
            }
            let final_batch = scripted_exec_quantum(&mut book, phase, true);
            let mut sequence = std::collections::VecDeque::from([first, final_batch]);
            let mut reads = 0;
            let result = exec_witness_sweep(
                &mut |_| {
                    reads += 1;
                    sequence
                        .pop_front()
                        .expect("only the actual supplied quanta may be read")
                },
                domain,
                phase,
            );
            ensure!(
                result.is_err(),
                "earlier {failure} was hidden in phase {phase:?}"
            );
            ensure!(
                reads == 1 && sequence.len() == 1,
                "healthy final masked {failure}"
            );
        }
        let mut book = CaptureBook::new(budget(N), 64, None, 100);
        let domain = book.domain;
        let mut healthy = std::collections::VecDeque::from([
            scripted_exec_quantum(&mut book, phase, false),
            scripted_exec_quantum(&mut book, phase, true),
        ]);
        let (rows, terminal) =
            exec_witness_sweep(&mut |_| healthy.pop_front().unwrap(), domain, phase)?;
        ensure!(healthy.is_empty() && rows.is_empty() && terminal.sweep_completed);
    }
    Ok(())
}

#[test]
fn exec_control_terminal_drain_checks_failure_and_requires_actual_drained() -> Result<()> {
    let domain = NativeDomainId::try_mint()?;
    for failure in ["decode", "domain"] {
        let mut first = DiscoveryBatch::scripted(domain, Vec::new(), 100);
        if failure == "decode" {
            first.failure = Some("terminal decode failure".into());
        } else {
            first.domain = NativeDomainId::try_mint()?;
        }
        let healthy = DiscoveryBatch::scripted(domain, Vec::new(), 101);
        let mut sequence = std::collections::VecDeque::from([first, healthy]);
        let result = drain_exec_terminal(&mut |_| sequence.pop_front().unwrap(), domain);
        ensure!(
            result.is_err() && sequence.len() == 1,
            "terminal {failure} was hidden"
        );
    }
    let mut bounded = DiscoveryBatch::scripted(domain, Vec::new(), 100);
    bounded.record_bound_reached = true;
    let mut pending = DiscoveryBatch::scripted(domain, Vec::new(), 101);
    pending.head_pending = true;
    let drained = DiscoveryBatch::scripted(domain, Vec::new(), 102);
    let mut sequence = std::collections::VecDeque::from([bounded, pending, drained]);
    drain_exec_terminal(&mut |_| sequence.pop_front().unwrap(), domain)?;
    ensure!(
        sequence.is_empty(),
        "terminal drain stopped at a bound or pending head"
    );
    Ok(())
}

#[test]
#[ignore = "root-owned live BPF lane; pidfd TASK_COOKIE answer equals the row and changes on nonleader exec"]
fn privileged_inventory_capture_cookie_query_matches_row_and_changes_on_nonleader_exec_lp64()
-> Result<()> {
    cookie_query_matches_actual_nonleader_exec(AttachBackend::Singles)
}

#[test]
#[ignore = "root-owned live BPF lane; Multi EXEC record ticket equals the original pidfd before provider use"]
fn privileged_inventory_capture_multi_cookie_query_matches_row_and_changes_on_nonleader_exec_lp64()
-> Result<()> {
    cookie_query_matches_actual_nonleader_exec(AttachBackend::Multi)
}

fn cookie_query_matches_actual_nonleader_exec(backend: AttachBackend) -> Result<()> {
    let a = OwnedFixture::build_n(false, 4)?;
    let mut set = InventoryAttachSet::new(budget(N));
    let delta = absorb(&mut set, &[&a]);
    let mut capture = prepare_on(CaptureScope::System, backend)?;
    let mut target = a.spawn()?;
    let pin_view = PidPin::open(target.child.id()).map_err(anyhow::Error::msg)?;
    // The spawn happened while Prepared, before any lifecycle or entry hook.
    ensure!(capture.phase() == CapturePhase::Prepared);
    ensure!(
        capture.query_cookie(&pin_view) == CookieQuery::NoCookie,
        "a cookie before activation or any instrumented call"
    );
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
    target.calls(0, 1)?;
    let rows = exec_witnesses(&mut capture)?;
    ensure!(rows.len() == 1, "{rows:?}");
    let first = rows[0].clone();
    ensure!(first.host_tgid == target.child.id());
    ensure!(
        capture.query_cookie(&pin_view) == CookieQuery::Cookie(first.cookie()),
        "cookie query differs from the original witness row"
    );
    target.start_held_worker("NONLEADER_EXEC", 1)?;
    target.release_held_worker_exec()?;
    ensure!(
        !pin_view.original_exited().map_err(anyhow::Error::msg)?,
        "the process survives its nonleader exec"
    );
    // The EXEC hook itself issues the successor's ticket. Its actual queued
    // record supplies the expectation before any successor provider call.
    let execs = queued_execs(&mut capture, &[(target.child.id(), 1)])?;
    let actual = execs[0];
    ensure!(
        actual.ticket != first.cookie(),
        "old leader ticket reused: {actual:?}"
    );
    ensure!(
        capture.query_cookie(&pin_view) == CookieQuery::Cookie(actual.ticket),
        "original retained pidfd differs from the actual nonleader EXEC record: {actual:?}"
    );
    target.calls(0, 1)?;
    let rows = exec_witnesses(&mut capture)?;
    ensure!(rows.len() == 1, "{rows:?}");
    let second = rows[0].clone();
    ensure!(
        second.host_tgid == first.host_tgid
            && second.cookie() == actual.ticket
            && second.cookie() != first.cookie()
            && second.exec_id() != first.exec_id(),
        "successor physical history differs from its original EXEC: {first:?} {second:?} {actual:?}"
    );
    ensure!(capture.query_cookie(&pin_view) == CookieQuery::Cookie(second.cookie()));
    eprintln!(
        "C3_COOKIE backend={backend:?} pid={} first={:?} actual_exec={actual:?} second={:?} exec {}->{}",
        first.host_tgid,
        first.cookie(),
        second.cookie(),
        first.exec_id(),
        second.exec_id()
    );
    target.finish()?;
    ensure!(capture.query_cookie(&pin_view) == CookieQuery::Exited);
    finish_exec_capture(capture)
}

#[test]
#[ignore = "root-owned live BPF lane; leader EXEC tickets survive queued delayed drain and match the original pidfd"]
fn privileged_inventory_capture_leader_exec_ticket_and_delayed_drain_lp64() -> Result<()> {
    leader_exec_ticket_and_delayed_drain(AttachBackend::Singles)
}

#[test]
#[ignore = "root-owned live BPF lane; Multi leader EXEC tickets survive queued delayed drain and match the original pidfd"]
fn privileged_inventory_capture_multi_leader_exec_ticket_and_delayed_drain_lp64() -> Result<()> {
    leader_exec_ticket_and_delayed_drain(AttachBackend::Multi)
}

fn leader_exec_ticket_and_delayed_drain(backend: AttachBackend) -> Result<()> {
    let fixture = OwnedFixture::build_n(false, 4)?;
    let mut set = InventoryAttachSet::new(budget(N));
    let delta = absorb(&mut set, &[&fixture]);
    let mut capture = prepare_on(CaptureScope::System, backend)?;
    let mut target = fixture.spawn()?;
    let pin = PidPin::open(target.child.id()).map_err(anyhow::Error::msg)?;
    ensure!(capture.phase() == CapturePhase::Prepared);
    ensure!(capture.query_cookie(&pin) == CookieQuery::NoCookie);
    let receipt = capture.extend(delta, &set, extend_window());
    ensure!(
        capture.backend() == backend
            && receipt.activated_roots
            && receipt.attached.len() == 4
            && receipt.failed.is_empty()
            && receipt.refused.is_none(),
        "{receipt:?}"
    );
    target.calls(0, 1)?;
    let rows = exec_witnesses(&mut capture)?;
    ensure!(
        rows.len() == 1 && rows[0].host_tgid == target.child.id(),
        "{rows:?}"
    );
    let original = rows[0].clone();
    ensure!(capture.query_cookie(&pin) == CookieQuery::Cookie(original.cookie()));
    let mut previous_image = original.exec_id();
    let mut previous_hook = 0;
    // First one completed leader exec; then two completed execs with no
    // intervening drain or provider call. Each original record must survive.
    for queued in [1, 2] {
        for _ in 0..queued {
            target.exec_self()?;
        }
        ensure!(!pin.original_exited().map_err(anyhow::Error::msg)?);
        let execs = queued_execs(&mut capture, &[(target.child.id(), queued)])?;
        for actual in &execs {
            ensure!(
                actual.hook_ns > previous_hook,
                "EXEC dequeue order: {execs:?}"
            );
            ensure!(
                actual.ticket == original.cookie(),
                "leader ticket changed: {actual:?}"
            );
            previous_hook = actual.hook_ns;
        }
        ensure!(capture.query_cookie(&pin) == CookieQuery::Cookie(execs[0].ticket));
        target.calls(0, 1)?;
        let rows = exec_witnesses(&mut capture)?;
        ensure!(
            rows.len() == 1
                && rows[0].host_tgid == target.child.id()
                && rows[0].cookie() == execs[0].ticket
                && rows[0].exec_id() != previous_image,
            "first post-EXEC call differs from its queued record: {rows:?} {execs:?}"
        );
        previous_image = rows[0].exec_id();
    }
    eprintln!(
        "C3_EXEC_LEADER backend={backend:?} pid={} actual_records=3 delayed_records=2 provider_rows=3 ticket={:?}",
        target.child.id(),
        original.cookie()
    );
    target.finish()?;
    ensure!(capture.query_cookie(&pin) == CookieQuery::Exited);
    finish_exec_capture(capture)
}

#[test]
#[ignore = "root-owned live BPF lane; post-activation EXEC allocates distinct owned tickets without any provider call"]
fn privileged_inventory_capture_active_spawn_exec_ticket_without_provider_call_lp64() -> Result<()>
{
    active_spawn_exec_ticket_without_provider_call(AttachBackend::Singles)
}

#[test]
#[ignore = "root-owned live BPF lane; Multi post-activation EXEC allocates distinct owned tickets without any provider call"]
fn privileged_inventory_capture_multi_active_spawn_exec_ticket_without_provider_call_lp64()
-> Result<()> {
    active_spawn_exec_ticket_without_provider_call(AttachBackend::Multi)
}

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
        use p11scope_manifest::identity::{inspect_file, open_object};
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
    use p11scope_manifest::identity::{inspect_file, mapping_file_key, open_object};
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
