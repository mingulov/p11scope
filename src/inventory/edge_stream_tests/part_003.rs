
/// F3 edge twin: a small-cap FIFO defers an exited edge's terminal
/// update. The fold must wait for the queued exit revision — folding
/// on the stale carried digest would drop the terminal update and
/// leave the stream with a stale count and no loss marker. Entry
/// counts ride on the captured views (the emitter and the gate both
/// read views; the registry carries row existence), so the terminal
/// revision is exact without BPF realism.
#[test]
fn fold_waits_for_deferred_exit_update_before_folding_edge() {
    use crate::inventory_present::Presence;
    let mut harness = harness(2, 1);
    let exiting_pid = FIRST_PID + 1;
    let exiting = caller(&harness, 1);
    let ahead = caller(&harness, 0);
    assert!(ahead < exiting, "the live edge queues ahead of the exit");

    let dir = private_tempdir();
    let path = dir.path().join("events.jsonl");
    let mut writer = EventWriter::create(&path, 1 << 20, 2).unwrap();
    let mut state = StreamState::new();
    state.edges = EdgeEmitter::with_cap(1);
    // Pass 1 carries the initial rows: the exiting edge at 2 entries.
    let mut pass1 = presentation(&harness);
    for edge in &mut pass1.edges {
        if edge.caller == exiting {
            edge.entry_count = 2;
        }
    }
    emit_pass_events(&mut writer, &mut state, &report(1), &pass1, 1).unwrap();
    assert_eq!(state.last_deferred.edge_events, 1);
    emit_pass_events(&mut writer, &mut state, &report(2), &pass1, 2).unwrap();
    assert_eq!(state.last_deferred.edge_events, 0, "both rows carried");

    // The exit: the caller dies, its edge reaches its terminal
    // revision (exit presence, 3 entries), and the live edge bumps
    // across a count bucket so both rows are due with the live row
    // ahead in FIFO order.
    kill_pid(&mut harness, exiting_pid, &[FIRST_PID]);
    assert!(
        harness
            .coordinator()
            .adapter()
            .record(exiting)
            .is_some_and(|record| record.retired),
        "production reconcile retires the dead pid"
    );
    let mut pass2 = presentation(&harness);
    assert_eq!(
        pass2
            .edges
            .iter()
            .find(|edge| edge.caller == exiting)
            .expect("exited edge retained")
            .presence,
        Presence::ProcessExited,
        "the exit flips presence"
    );
    for edge in &mut pass2.edges {
        if edge.caller == exiting {
            edge.entry_count = 3;
        } else {
            edge.entry_count = 1;
        }
    }
    emit_pass_events(&mut writer, &mut state, &report(3), &pass2, 3).unwrap();
    assert_eq!(
        state.last_deferred.edge_events, 1,
        "the exit update waits behind the cap"
    );

    // The fold must wait: the terminal exit revision is still queued.
    state.last_stream_view = Some(std::sync::Arc::new(pass2));
    let dummy = dir.path().join("dummy.jsonl");
    let stream = EventLogState::new(Some(EventWriter::create(&dummy, 1 << 20, 2).unwrap()));
    assert!(stream.emits(), "the gate runs on the streaming path");
    let now = harness.now_ns();
    retire_rendered_callers(harness.coordinator_mut(), None, &stream, &mut state, now);
    assert!(
        harness.coordinator().adapter().record(exiting).is_some(),
        "the fold waits for the queued exit revision"
    );

    // The next pass drains the terminal revision with the same
    // terminal rows; then the fold runs.
    let mut pass3 = presentation(&harness);
    for edge in &mut pass3.edges {
        if edge.caller == exiting {
            edge.entry_count = 3;
        } else {
            edge.entry_count = 1;
        }
    }
    emit_pass_events(&mut writer, &mut state, &report(4), &pass3, 4).unwrap();
    assert_eq!(
        state.last_deferred.edge_events, 0,
        "the exit revision drains"
    );
    state.last_stream_view = Some(std::sync::Arc::new(pass3));
    let carried_before = state.edges.carried_bytes();
    let now = harness.now_ns();
    retire_rendered_callers(harness.coordinator_mut(), None, &stream, &mut state, now);
    assert!(
        harness.coordinator().adapter().record(exiting).is_none(),
        "the published terminal revision folds"
    );
    drop(writer);

    // The stream alone proves the terminal count and the retention
    // accounting: FIFO order with the exit revision last, pass
    // markers naming the deferral, and the folded digest leaving the
    // retention bound.
    let all = lines(&path);
    let counts: Vec<u64> = all
        .iter()
        .filter(|line| line["kind"] == "edge_observed")
        .map(|line| line["event"]["entries"]["count"].as_u64().unwrap())
        .collect();
    assert_eq!(
        counts,
        vec![0, 2, 1, 3],
        "FIFO order with the terminal revision last"
    );
    assert_eq!(pass_lines(&all, 3).1["edge_events_deferred"], 1);
    assert_eq!(pass_lines(&all, 4).1["edge_events_deferred"], 0);
    assert_eq!(state.edges.tracked_len(), 1, "one live digest retained");
    assert!(
        state.edges.carried_bytes() < carried_before,
        "the folded digest leaves the retention bound"
    );
}

/// F3 instance twin: the same small-cap deferral for the two instance
/// rows. The instance row drains first, its semantic revision waits,
/// and the fold must wait for it: the stream's last records must be
/// the terminal revisions of both rows.
#[test]
fn fold_waits_for_deferred_instance_rows_before_folding_caller() {
    use crate::attach::capture::NativeDomainId;
    use crate::discovery::caller_registry::instance_input::{AdmittedInstance, InstanceKey};
    use crate::discovery::instances::InstanceId;
    use p11scope_ebpf_common::ImageIdentity;
    let mut harness = harness(1, 1);
    let exiting_pid = FIRST_PID;
    let exiting = caller(&harness, 0);
    let domain = NativeDomainId::try_mint().expect("fresh domain");
    let module = key(99);
    harness
        .coordinator_mut()
        .registry_mut()
        .scripted_module_edge(module.clone(), exiting);
    let instance_key = InstanceKey::scripted(
        domain,
        ImageIdentity {
            task_cookie: 300,
            exec_id: 1,
        },
        InstanceId::from_raw(7),
        module,
    );
    harness
        .coordinator_mut()
        .registry_mut()
        .note_instance(AdmittedInstance::scripted(instance_key, exiting));
    harness.coordinator_mut().registry_mut().publish();

    let dir = private_tempdir();
    let path = dir.path().join("events.jsonl");
    let mut writer = EventWriter::create(&path, 1 << 20, 2).unwrap();
    let mut state = StreamState::new();
    state.instances = InstanceEmitter::with_cap(1);
    let pass1 = presentation(&harness);
    assert_eq!(pass1.instances.len(), 1, "the instance row renders");
    assert_eq!(pass1.semantic_edges.len(), 1, "the semantic row renders");
    emit_pass_events(&mut writer, &mut state, &report(1), &pass1, 1).unwrap();
    emit_pass_events(&mut writer, &mut state, &report(2), &pass1, 2).unwrap();
    assert_eq!(state.last_deferred.instance_events, 0);
    assert_eq!(
        state.last_deferred.semantic_edge_events, 0,
        "both rows carried"
    );

    // The exit with a final semantic revision: both rows change, the
    // instance row writes first, the semantic revision waits behind
    // the cap.
    kill_pid(&mut harness, exiting_pid, &[]);
    let mut pass2 = presentation(&harness);
    assert_eq!(pass2.instances.len(), 1, "the instance row survives");
    let terminal_seen = pass2.instances[0].last_seen_ns + 1;
    for row in &mut pass2.instances {
        row.last_seen_ns = terminal_seen;
    }
    for row in &mut pass2.semantic_edges {
        row.api_returns = Some(row.api_returns.unwrap_or(0) + 5);
    }
    emit_pass_events(&mut writer, &mut state, &report(3), &pass2, 3).unwrap();
    assert_eq!(
        state.last_deferred.instance_events, 0,
        "the instance row drains"
    );
    assert_eq!(
        state.last_deferred.semantic_edge_events, 1,
        "the semantic revision waits behind the cap"
    );

    // The fold must wait for the queued semantic revision.
    state.last_stream_view = Some(std::sync::Arc::new(pass2));
    let dummy = dir.path().join("dummy.jsonl");
    let stream = EventLogState::new(Some(EventWriter::create(&dummy, 1 << 20, 2).unwrap()));
    let now = harness.now_ns();
    retire_rendered_callers(harness.coordinator_mut(), None, &stream, &mut state, now);
    assert!(
        harness.coordinator().adapter().record(exiting).is_some(),
        "the fold waits for the queued semantic revision"
    );

    // The next pass drains the terminal semantic revision with the
    // same terminal rows; then the fold runs.
    let mut pass3 = presentation(&harness);
    for row in &mut pass3.instances {
        row.last_seen_ns = terminal_seen;
    }
    for row in &mut pass3.semantic_edges {
        row.api_returns = Some(5);
    }
    emit_pass_events(&mut writer, &mut state, &report(4), &pass3, 4).unwrap();
    assert_eq!(state.last_deferred.semantic_edge_events, 0);
    state.last_stream_view = Some(std::sync::Arc::new(pass3));
    let now = harness.now_ns();
    retire_rendered_callers(harness.coordinator_mut(), None, &stream, &mut state, now);
    assert!(
        harness.coordinator().adapter().record(exiting).is_none(),
        "the published terminal revisions fold"
    );
    drop(writer);

    // The stream alone proves both terminal revisions: the last
    // record of each row kind carries the terminal payload, and the
    // folded digest leaves the retention bound.
    let all = lines(&path);
    let last_instance = all
        .iter()
        .rev()
        .find(|line| line["kind"] == "instance_observed")
        .expect("instance records streamed");
    assert_eq!(
        last_instance["event"]["last_seen_ns"].as_u64().unwrap(),
        terminal_seen,
        "the terminal instance revision streams last"
    );
    let last_semantic = all
        .iter()
        .rev()
        .find(|line| line["kind"] == "semantic_edge_observed")
        .expect("semantic records streamed");
    assert_eq!(
        last_semantic["event"]["api_returns"]["count"]
            .as_u64()
            .unwrap(),
        5,
        "the terminal semantic revision streams last"
    );
    assert_eq!(pass_lines(&all, 3).1["edge_events_deferred"], 0);
    assert_eq!(state.instances.tracked_len(), 0, "no digest retained");
}

/// F4 wrapper twin: a stop delivered before terminal certification
/// aborts the streaming wrapper — nothing folds, and the partial
/// pass notes nothing into the carry — and clearing it resumes
/// normally.
#[test]
fn fold_streaming_wrapper_checks_stop_before_certifying_terminal_rows() {
    use crate::inventory_present::Presence;
    let mut harness = harness(2, 1);
    let exiting_pid = FIRST_PID + 1;
    let exiting = caller(&harness, 1);
    let dir = private_tempdir();
    let path = dir.path().join("events.jsonl");
    let mut writer = EventWriter::create(&path, 1 << 20, 2).unwrap();
    let mut state = StreamState::new();
    // Carry the initial rows, then the terminal exit revision.
    let mut pass1 = presentation(&harness);
    for edge in &mut pass1.edges {
        if edge.caller == exiting {
            edge.entry_count = 2;
        }
    }
    emit_pass_events(&mut writer, &mut state, &report(1), &pass1, 1).unwrap();
    emit_pass_events(&mut writer, &mut state, &report(2), &pass1, 2).unwrap();
    assert_eq!(state.last_deferred.edge_events, 0, "the initial rows drain");
    kill_pid(&mut harness, exiting_pid, &[FIRST_PID]);
    let mut pass2 = presentation(&harness);
    for edge in &mut pass2.edges {
        if edge.caller == exiting {
            assert_eq!(
                edge.presence,
                Presence::ProcessExited,
                "the exit flips presence"
            );
            edge.entry_count = 3;
        } else {
            edge.entry_count = 1;
        }
    }
    emit_pass_events(&mut writer, &mut state, &report(3), &pass2, 3).unwrap();
    emit_pass_events(&mut writer, &mut state, &report(4), &pass2, 4).unwrap();
    assert_eq!(
        state.last_deferred.edge_events, 0,
        "the terminal revision drains"
    );
    state.last_stream_view = Some(std::sync::Arc::new(pass2));
    let dummy = dir.path().join("dummy.jsonl");
    let stream = EventLogState::new(Some(EventWriter::create(&dummy, 1 << 20, 2).unwrap()));
    assert!(stream.emits(), "the gate runs on the streaming path");
    // The stop lands before certification: nothing folds.
    let signals = std::sync::Arc::new(std::sync::atomic::AtomicBool::new(true));
    harness
        .coordinator_mut()
        .set_stop_token(crate::run::StopToken::over(&signals));
    let now = harness.now_ns();
    retire_rendered_callers(harness.coordinator_mut(), None, &stream, &mut state, now);
    assert!(
        harness.coordinator().adapter().record(exiting).is_some(),
        "a stop before certification folds nothing"
    );
    // The aborted pass noted nothing: with the stop cleared, a bare
    // coordinator retirement (no wrapper re-note) finds no carry.
    signals.store(false, std::sync::atomic::Ordering::SeqCst);
    let now = harness.now_ns();
    assert_eq!(
        harness
            .coordinator_mut()
            .retire_rendered_callers(now, None)
            .retired,
        0,
        "the aborted pass notes nothing into the carry"
    );
    // Clearing the stop resumes normally through the wrapper.
    let now = harness.now_ns();
    retire_rendered_callers(harness.coordinator_mut(), None, &stream, &mut state, now);
    assert!(
        harness.coordinator().adapter().record(exiting).is_none(),
        "clearing the stop folds the terminal row"
    );
    drop(writer);
}

/// Stage a 70-caller stream scene with one exited caller, one extra
/// module edge and three instances on the first live caller: every
/// row carried, the exit terminal, so the wrapper certifies 70 rows
/// through the caller copy, the membership scans, the identity build
/// and the carry stage. Returns the harness, an emitting stream, the
/// stream state, the exiting caller, the tempdir holding the logs and
/// the wired stop counter (quiet).
fn stage_cert_scene() -> (
    Harness,
    EventLogState,
    StreamState,
    CallerId,
    tempfile::TempDir,
    std::sync::Arc<std::sync::atomic::AtomicBool>,
) {
    use crate::attach::capture::NativeDomainId;
    use crate::discovery::caller_registry::instance_input::{AdmittedInstance, InstanceKey};
    use crate::discovery::instances::InstanceId;
    use p11scope_ebpf_common::ImageIdentity;
    const CALLERS: u32 = 70;
    let mut harness = harness(CALLERS as usize, 2);
    let live = caller(&harness, 0);
    let exiting = caller(&harness, CALLERS - 1);
    // One extra edge plus three instances on the first live caller,
    // so the membership scans examine edges and instances alike.
    let domain = NativeDomainId::try_mint().expect("fresh domain");
    let extra = key(99);
    harness
        .coordinator_mut()
        .registry_mut()
        .scripted_module_edge(extra.clone(), live);
    for (slot, cookie) in [7u64, 8, 9].into_iter().zip([300u64, 301, 302]) {
        let instance = InstanceKey::scripted(
            domain,
            ImageIdentity {
                task_cookie: cookie,
                exec_id: 1,
            },
            InstanceId::from_raw(slot),
            extra.clone(),
        );
        harness
            .coordinator_mut()
            .registry_mut()
            .note_instance(AdmittedInstance::scripted(instance, live));
    }
    harness.coordinator_mut().registry_mut().publish();
    let dir = private_tempdir();
    let path = dir.path().join("events.jsonl");
    let mut writer = EventWriter::create(&path, 1 << 24, 4).unwrap();
    let mut state = StreamState::new();
    let mut pass = 0u64;
    let mut emit_until_carried =
        |writer: &mut EventWriter, state: &mut StreamState, view: &Presentation| {
            for _ in 0..100_000 {
                pass += 1;
                let at = pass;
                emit_pass_events(writer, state, &report(pass), view, at).unwrap();
                if state.last_deferred.edge_events == 0
                    && state.last_deferred.instance_events == 0
                    && state.last_deferred.semantic_edge_events == 0
                {
                    return;
                }
            }
            panic!("the capped FIFO never drained");
        };
    // Carry every initial row: the exiting edges at 2 entries.
    let mut pass1 = presentation(&harness);
    for edge in &mut pass1.edges {
        if edge.caller == exiting {
            edge.entry_count = 2;
        }
    }
    emit_until_carried(&mut writer, &mut state, &pass1);
    // The exit: the caller dies and its edges reach their terminal
    // revision (exit presence, 3 entries).
    let exiting_pid = FIRST_PID + CALLERS - 1;
    let survivors: Vec<u32> = (FIRST_PID..FIRST_PID + CALLERS - 1).collect();
    kill_pid(&mut harness, exiting_pid, &survivors);
    let mut pass2 = presentation(&harness);
    for edge in &mut pass2.edges {
        if edge.caller == exiting {
            assert_eq!(
                edge.presence,
                crate::inventory_present::Presence::ProcessExited,
                "the exit flips presence"
            );
            edge.entry_count = 3;
        }
    }
    emit_until_carried(&mut writer, &mut state, &pass2);
    state.last_stream_view = Some(std::sync::Arc::new(pass2));
    drop(writer);
    let dummy = dir.path().join("dummy.jsonl");
    let stream = EventLogState::new(Some(EventWriter::create(&dummy, 1 << 20, 2).unwrap()));
    assert!(stream.emits(), "the gate runs on the streaming path");
    let wired = std::sync::Arc::new(std::sync::atomic::AtomicBool::new(false));
    harness
        .coordinator_mut()
        .set_stop_token(crate::run::StopToken::over(&wired));
    (harness, stream, state, exiting, dir, wired)
}

/// Certification-stride twin, wired: trip the wired operator counter
/// from a visit hook after a nonzero stride inside the caller copy,
/// the identity build and the carry stage in turn, while the
/// production wrapper polls it through its own stop query. Each trip
/// aborts the pass — nothing folds and the carry stays intact — and
/// clearing the counter resumes to an exact fold of the exited row
/// with every live row surviving.
#[test]
fn fold_certification_aborts_and_resumes_at_every_stride_phase() {
    for (trip_after, phase) in [(10u64, "copy"), (300, "identity"), (350, "carry")] {
        let (mut harness, stream, mut state, exiting, _dir, wired) = stage_cert_scene();
        if phase == "carry" {
            // A credit-deferred row the commit would replace: the
            // aborted carry stage must leave it untouched.
            harness
                .coordinator_mut()
                .note_rendered_callers(&[CallerId(999_999)]);
        }
        // The signal travels hook -> wired counter -> production stop
        // query: no injected predicate stands between the trip and the
        // abort, so the abort below proves the production wiring.
        let _guard = scopekit_credit::test_hook::hold({
            let wired = std::sync::Arc::clone(&wired);
            move |units| {
                if units > trip_after {
                    wired.store(true, std::sync::atomic::Ordering::SeqCst);
                }
            }
        });
        let now = harness.now_ns();
        let report =
            retire_rendered_callers(harness.coordinator_mut(), None, &stream, &mut state, now);
        assert!(
            wired.load(std::sync::atomic::Ordering::SeqCst),
            "{phase}: the hook trips the wired counter"
        );
        assert_eq!(
            report.retired, 0,
            "{phase}: a mid-certification stop folds nothing"
        );
        assert!(
            !report.committed,
            "{phase}: the aborted pass commits no carry"
        );
        match phase {
            "copy" => {
                assert_eq!(
                    report.units, 64,
                    "copy: the first stride lap aborts the ID copy"
                );
                assert_eq!(
                    report.callers_copied, 63,
                    "copy: the ID copy aborts partway, past a nonzero stride"
                );
                assert!(
                    !report.identity_built,
                    "copy: the identity index never builds"
                );
                assert_eq!(report.certified, 0, "copy: nothing certifies");
            }
            "identity" => {
                assert_eq!(
                    report.units, 320,
                    "identity: the trip lands inside the identity build"
                );
                assert_eq!(
                    report.callers_copied, 70,
                    "identity: the ID copy completed first"
                );
                assert!(
                    !report.identity_built,
                    "identity: the index build aborts before completing"
                );
                assert_eq!(
                    report.certified, 0,
                    "identity: nothing certifies before the index completes"
                );
            }
            "carry" => {
                assert_eq!(
                    report.units, 384,
                    "carry: the trip lands inside the carry stage"
                );
                assert!(
                    report.identity_built,
                    "carry: certification completed before the trip"
                );
                assert_eq!(
                    report.certified, 70,
                    "carry: every row certified before the trip"
                );
                assert_eq!(
                    harness.coordinator().rendered_len_for_test(),
                    1,
                    "carry: the aborted stage leaves the prior carry untouched"
                );
            }
            _ => unreachable!("the loop above names every phase"),
        }
        if phase != "carry" {
            assert_eq!(
                harness.coordinator().rendered_len_for_test(),
                0,
                "{phase}: the aborted pass notes nothing"
            );
        }
        assert!(
            harness.coordinator().adapter().record(exiting).is_some(),
            "{phase}: no row folds on the aborted pass"
        );
        // Clearing the counter and releasing the hook resumes to an
        // exact fold.
        drop(_guard);
        wired.store(false, std::sync::atomic::Ordering::SeqCst);
        if phase != "carry" {
            // The aborted pass noted nothing: a quiet bare retirement
            // finds no carry.
            let now = harness.now_ns();
            assert_eq!(
                harness
                    .coordinator_mut()
                    .retire_rendered_callers(now, None)
                    .retired,
                0,
                "{phase}: the aborted pass notes nothing into the carry"
            );
        }
        let now = harness.now_ns();
        retire_rendered_callers(harness.coordinator_mut(), None, &stream, &mut state, now);
        assert!(
            harness.coordinator().adapter().record(exiting).is_none(),
            "{phase}: the resume folds the exited row"
        );
        assert_eq!(
            harness.coordinator().retired_caller_rows_for_test(),
            1,
            "{phase}: the resume publishes the row once"
        );
        for index in 0..69u32 {
            assert!(
                harness
                    .coordinator()
                    .adapter()
                    .record(caller(&harness, index))
                    .is_some(),
                "{phase}: live rows survive the resume"
            );
        }
    }
}

/// F1 credit-boundary twin (fix2): 1,025 exited callers share one
/// publication while the fold carries 1,024 credits, so the last
/// caller (the largest id) waits at the credit boundary. A retained
/// terminal revision then lands for the waiting caller — a count
/// bucket jump on its edge plus both instance-slot revisions — while
/// the FIFO holds a live row ahead of each update. The fold must
/// wait for the queued terminal revisions: the carried credit
/// membership alone must not authorize the fold, since the post-fold
/// forget would erase the digest and the queued update together and
/// leave the stream with a stale terminal record. Counts ride on the
/// captured views (the emitter and the gate both read views; the
/// registry carries row existence and freezes counts at retirement),
/// so the revision is exact without BPF realism. In production the
/// retained-row revision arrives as a native-side coverage downgrade
/// (the frozen-watch overflow twin pins that path); the count
/// revision exercises the identical exact-payload gate.
#[test]
fn fold_credit_deferred_caller_revised_behind_fifo_waits_for_terminal() {
    use crate::attach::capture::NativeDomainId;
    use crate::discovery::caller_registry::instance_input::{AdmittedInstance, InstanceKey};
    use crate::discovery::instances::InstanceId;
    use crate::inventory_present::Presence;
    use p11scope_ebpf_common::ImageIdentity;
    const EXITED: u32 = 1025;
    let mut harness = harness((EXITED + 1) as usize, 1);
    let live = caller(&harness, 0);
    let target = caller(&harness, EXITED);
    assert!(
        live < target,
        "the live edge queues ahead of the deferred exit"
    );
    let mut exited = Vec::new();
    for index in 1..=EXITED {
        exited.push(caller(&harness, index));
    }
    assert_eq!(
        exited.iter().max(),
        Some(&target),
        "the deferred caller sorts last, past the credit boundary"
    );
    // The deferred caller owns an instance, so both instance slots
    // gate with its edge.
    let domain = NativeDomainId::try_mint().expect("fresh domain");
    let extra = key(99);
    harness
        .coordinator_mut()
        .registry_mut()
        .scripted_module_edge(extra.clone(), target);
    let instance_key = InstanceKey::scripted(
        domain,
        ImageIdentity {
            task_cookie: 300,
            exec_id: 1,
        },
        InstanceId::from_raw(7),
        extra,
    );
    harness
        .coordinator_mut()
        .registry_mut()
        .note_instance(AdmittedInstance::scripted(instance_key, target));
    harness.coordinator_mut().registry_mut().publish();

    let dir = private_tempdir();
    let path = dir.path().join("events.jsonl");
    let mut writer = EventWriter::create(&path, 1 << 24, 4).unwrap();
    let mut state = StreamState::new();
    state.edges = EdgeEmitter::with_cap(1);
    state.instances = InstanceEmitter::with_cap(1);
    let mut pass = 0u64;
    let emit_until_carried =
        |writer: &mut EventWriter, state: &mut StreamState, view: &Presentation, pass: &mut u64| {
            for _ in 0..100_000 {
                *pass += 1;
                let at = *pass;
                emit_pass_events(writer, state, &report(*pass), view, at).unwrap();
                if state.last_deferred.edge_events == 0
                    && state.last_deferred.instance_events == 0
                    && state.last_deferred.semantic_edge_events == 0
                {
                    return;
                }
            }
            panic!("the capped FIFO never drained");
        };
    // Carry every initial row: the exiting edges at 2 entries.
    let mut pass1 = presentation(&harness);
    assert_eq!(
        pass1.edges.len(),
        (EXITED + 2) as usize,
        "one edge per caller plus the deferred second"
    );
    assert_eq!(pass1.instances.len(), 1, "the instance row renders");
    assert_eq!(pass1.semantic_edges.len(), 1, "the semantic row renders");
    for edge in &mut pass1.edges {
        if edge.caller != live {
            edge.entry_count = 2;
        }
    }
    emit_until_carried(&mut writer, &mut state, &pass1, &mut pass);

    // The exits: every caller but the live one dies through the
    // production reconcile path, and each edge reaches its terminal
    // revision (exit presence, 3 entries) with the live edge bumped
    // across a count bucket.
    for pid in FIRST_PID + 1..=FIRST_PID + EXITED {
        harness.source().kill(pid);
    }
    let observed: BTreeSet<u32> = [FIRST_PID].into_iter().collect();
    let now = harness.now_ns();
    let events = harness.coordinator_mut().adapter_mut().reconcile(
        &observed,
        &mut |_| ImageAuthority::ScanPinned,
        now,
    );
    harness
        .coordinator_mut()
        .apply_reconcile_events(&events, now);
    harness.advance(10);
    for id in &exited {
        assert!(
            harness
                .coordinator()
                .adapter()
                .record(*id)
                .is_some_and(|record| record.retired),
            "production reconcile retires every dead pid"
        );
    }
    let mut pass_terminal = presentation(&harness);
    for edge in &mut pass_terminal.edges {
        if edge.caller == live {
            edge.entry_count = 1;
        } else {
            assert_eq!(
                edge.presence,
                Presence::ProcessExited,
                "the exit flips presence"
            );
            edge.entry_count = 3;
        }
    }
    let terminal_seen = pass_terminal.instances[0].last_seen_ns;
    let terminal_returns = pass_terminal.semantic_edges[0].api_returns;
    emit_until_carried(&mut writer, &mut state, &pass_terminal, &mut pass);

    // Pass A: the fold carries 1,024 credits and defers the largest
    // id. Every other exited row folds.
    state.last_stream_view = Some(std::sync::Arc::new(pass_terminal.clone()));
    let dummy = dir.path().join("dummy.jsonl");
    let stream = EventLogState::new(Some(EventWriter::create(&dummy, 1 << 20, 2).unwrap()));
    assert!(stream.emits(), "the gate runs on the streaming path");
    let now = harness.now_ns();
    retire_rendered_callers(harness.coordinator_mut(), None, &stream, &mut state, now);
    assert!(
        harness.coordinator().adapter().record(target).is_some(),
        "the credit boundary defers the largest id"
    );
    for id in exited.iter().filter(|id| **id != target) {
        assert!(
            harness.coordinator().adapter().record(*id).is_none(),
            "every credited row folds"
        );
    }
    assert_eq!(state.edges.tracked_len(), 3, "live plus the deferred pair");
    let totals = harness.coordinator().registry().departed_totals();
    assert_eq!(totals.edges, u64::from(EXITED - 1), "1,024 edges folded");

    // The retained revision: the deferred edge jumps a count bucket
    // (3 to 4) and both instance slots move, while the live edge's
    // own bump (1 to 2) queues ahead behind the unit cap.
    let mut pass_revised = presentation(&harness);
    assert_eq!(
        pass_revised.edges.len(),
        3,
        "only the live edge and the deferred pair survive the fold"
    );
    // The live edge owns only the scale module, so it names the
    // revised edge: the deferred caller's scale-module edge jumps 3
    // to 4 while its second edge stays at its carried 3.
    let m0 = pass_revised
        .edges
        .iter()
        .find(|edge| edge.caller == live)
        .expect("live edge retained")
        .module;
    for edge in &mut pass_revised.edges {
        if edge.caller == live {
            edge.entry_count = 2;
        } else if edge.caller == target {
            edge.entry_count = if edge.module == m0 { 4 } else { 3 };
        }
    }
    for row in &mut pass_revised.instances {
        row.last_seen_ns = terminal_seen + 1;
    }
    for row in &mut pass_revised.semantic_edges {
        row.api_returns = Some(terminal_returns.unwrap_or(0) + 5);
    }
    pass += 1;
    emit_pass_events(&mut writer, &mut state, &report(pass), &pass_revised, pass).unwrap();
    assert_eq!(
        state.last_deferred.edge_events, 1,
        "the edge revision waits behind the live row"
    );
    assert_eq!(
        state.last_deferred.instance_events, 0,
        "the instance row drains"
    );
    assert_eq!(
        state.last_deferred.semantic_edge_events, 1,
        "the semantic revision waits behind the cap"
    );

    // Pass B: the carried credit membership alone must not fold the
    // caller whose terminal revisions are still queued.
    state.last_stream_view = Some(std::sync::Arc::new(pass_revised.clone()));
    let carried_before = state.edges.carried_bytes();
    let now = harness.now_ns();
    retire_rendered_callers(harness.coordinator_mut(), None, &stream, &mut state, now);
    assert!(
        harness.coordinator().adapter().record(target).is_some(),
        "the fold waits for the queued terminal revisions past the credit boundary"
    );
    assert_eq!(
        state.edges.tracked_len(),
        3,
        "the waiting caller's digests survive the pass"
    );
    assert_eq!(
        state.edges.carried_bytes(),
        carried_before,
        "no digest leaves the retention bound before its revision lands"
    );

    // The next passes drain both terminal revisions with the same
    // terminal rows; then the fold runs.
    emit_until_carried(&mut writer, &mut state, &pass_revised, &mut pass);
    state.last_stream_view = Some(std::sync::Arc::new(pass_revised));
    let now = harness.now_ns();
    retire_rendered_callers(harness.coordinator_mut(), None, &stream, &mut state, now);
    assert!(
        harness.coordinator().adapter().record(target).is_none(),
        "the published terminal revisions fold"
    );
    drop(writer);

    // The stream alone proves the terminal payloads: the last record
    // of each row kind carries the terminal revision, the folded
    // digests leave the retention bound, and the departed aggregate
    // counts the folded pair.
    let all = lines(&path);
    let last_edge = all
        .iter()
        .rev()
        .find(|line| line["kind"] == "edge_observed")
        .expect("edge records streamed");
    assert_eq!(
        last_edge["event"]["entries"]["count"].as_u64().unwrap(),
        4,
        "the terminal edge revision streams last"
    );
    let last_instance = all
        .iter()
        .rev()
        .find(|line| line["kind"] == "instance_observed")
        .expect("instance records streamed");
    assert_eq!(
        last_instance["event"]["last_seen_ns"].as_u64().unwrap(),
        terminal_seen + 1,
        "the terminal instance revision streams last"
    );
    let last_semantic = all
        .iter()
        .rev()
        .find(|line| line["kind"] == "semantic_edge_observed")
        .expect("semantic records streamed");
    assert_eq!(
        last_semantic["event"]["api_returns"]["count"]
            .as_u64()
            .unwrap(),
        terminal_returns.unwrap_or(0) + 5,
        "the terminal semantic revision streams last"
    );
    assert_eq!(state.edges.tracked_len(), 1, "one live digest retained");
    assert!(
        state.edges.carried_bytes() < carried_before,
        "the folded digests leave the retention bound"
    );
    assert_eq!(state.instances.tracked_len(), 0, "no digest retained");
    let totals = harness.coordinator().registry().departed_totals();
    assert_eq!(
        totals.edges,
        u64::from(EXITED + 1),
        "the deferred pair folds"
    );
}
