
/// F1 slot twin: at the credit boundary, each instance slot vetoes
/// independently while its edge is current. Two waiters defer past
/// 1,024 credited folds; w1's instance row then moves alone and
/// w2's semantic row moves alone, with every edge carried and
/// exact. Each waiter is retained first with its revision stale
/// behind no emission, then with its revision queued behind the
/// unit cap, and folds once its revision lands — the stream's last
/// records carry each terminal payload and the folded aggregates
/// count both waiters.
#[test]
fn fold_credit_deferred_waiters_veto_per_instance_slot_with_current_edges() {
    use crate::attach::capture::NativeDomainId;
    use crate::discovery::caller_registry::instance_input::{AdmittedInstance, InstanceKey};
    use crate::discovery::instances::InstanceId;
    use crate::inventory_present::Presence;
    use p11scope_ebpf_common::ImageIdentity;
    const FILLERS: u32 = 1024;
    const EXITED: u32 = FILLERS + 2;
    let mut harness = harness((EXITED + 1) as usize, 1);
    let live = caller(&harness, 0);
    let w1 = caller(&harness, FILLERS + 1);
    let w2 = caller(&harness, FILLERS + 2);
    let mut exited = Vec::new();
    for index in 1..=EXITED {
        exited.push(caller(&harness, index));
    }
    assert_eq!(
        exited.iter().max(),
        Some(&w2),
        "the two waiters sort last, past the credit boundary"
    );
    // The live caller and both waiters own an instance, so each
    // instance slot gates beside a current edge.
    let domain = NativeDomainId::try_mint().expect("fresh domain");
    let extra = key(99);
    let image = ImageIdentity {
        task_cookie: 300,
        exec_id: 1,
    };
    for (at, owner) in [live, w1, w2].iter().enumerate() {
        harness
            .coordinator_mut()
            .registry_mut()
            .scripted_module_edge(extra.clone(), *owner);
        let instance_key = InstanceKey::scripted(
            domain,
            image,
            InstanceId::from_raw(7 + at as u64),
            extra.clone(),
        );
        harness
            .coordinator_mut()
            .registry_mut()
            .note_instance(AdmittedInstance::scripted(instance_key, *owner));
    }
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
        (EXITED + 1 + 3) as usize,
        "one edge per caller plus the three second edges"
    );
    assert_eq!(pass1.instances.len(), 3, "three instance rows render");
    assert_eq!(pass1.semantic_edges.len(), 3, "three semantic rows render");
    for edge in &mut pass1.edges {
        if edge.caller != live {
            edge.entry_count = 2;
        }
    }
    emit_until_carried(&mut writer, &mut state, &pass1, &mut pass);

    // The exits: every caller but the live one dies through the
    // production reconcile path, and each edge reaches its terminal
    // revision (exit presence, 3 entries).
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
    let seen_of = |rows: &[crate::inventory_present::InstanceView], owner| {
        rows.iter()
            .find(|row| row.caller == owner)
            .expect("the owner's instance row renders")
            .last_seen_ns
    };
    let returns_of = |rows: &[crate::inventory_present::InstanceSemanticView], owner| {
        rows.iter()
            .find(|row| row.caller == owner)
            .expect("the owner's semantic row renders")
            .api_returns
    };
    let terminal_seen_w1 = seen_of(&pass_terminal.instances, w1);
    let terminal_returns_w2 = returns_of(&pass_terminal.semantic_edges, w2);
    emit_until_carried(&mut writer, &mut state, &pass_terminal, &mut pass);

    // Pass A: the fold carries 1,024 credits and defers the two
    // largest ids. Every filler folds.
    state.last_stream_view = Some(std::sync::Arc::new(pass_terminal.clone()));
    let dummy = dir.path().join("dummy.jsonl");
    let stream = EventLogState::new(Some(EventWriter::create(&dummy, 1 << 20, 2).unwrap()));
    assert!(stream.emits(), "the gate runs on the streaming path");
    let now = harness.now_ns();
    retire_rendered_callers(harness.coordinator_mut(), None, &stream, &mut state, now);
    for waiter in [w1, w2] {
        assert!(
            harness.coordinator().adapter().record(waiter).is_some(),
            "the credit boundary defers the waiter"
        );
    }
    for id in exited.iter().filter(|id| **id != w1 && **id != w2) {
        assert!(
            harness.coordinator().adapter().record(*id).is_none(),
            "every credited row folds"
        );
    }
    let totals = harness.coordinator().registry().departed_totals();
    assert_eq!(
        totals.edges,
        u64::from(FILLERS),
        "1,024 filler edges folded"
    );

    // The retained revisions move one slot per waiter while every
    // edge stays carried and exact: w1's instance row, w2's semantic
    // row. Nothing emits yet, so both revisions sit stale. The fresh
    // presentation renders registry counts, so every edge is reset
    // to its carried terminal value (live 1, waiters 3).
    let mut pass_revised = presentation(&harness);
    assert_eq!(
        pass_revised.edges.len(),
        6,
        "only the live pair and the waiter pairs survive the fold"
    );
    for edge in &mut pass_revised.edges {
        if edge.caller == live {
            edge.entry_count = 1;
        } else {
            edge.entry_count = 3;
        }
    }
    for row in &mut pass_revised.instances {
        if row.caller == w1 {
            row.last_seen_ns = terminal_seen_w1 + 1;
        }
    }
    for row in &mut pass_revised.semantic_edges {
        if row.caller == w2 {
            row.api_returns = Some(terminal_returns_w2.unwrap_or(0) + 5);
        }
    }

    // Pass B1: with edges current, each stale slot alone retains its
    // waiter past the credit boundary.
    state.last_stream_view = Some(std::sync::Arc::new(pass_revised.clone()));
    let carried_before = state.edges.carried_bytes();
    let now = harness.now_ns();
    retire_rendered_callers(harness.coordinator_mut(), None, &stream, &mut state, now);
    for waiter in [w1, w2] {
        assert!(
            harness.coordinator().adapter().record(waiter).is_some(),
            "the stale slot retains its waiter past the credit boundary"
        );
    }
    assert_eq!(
        state.edges.carried_bytes(),
        carried_before,
        "no digest leaves the retention bound before its revision lands"
    );

    // The live instance moves both slots ahead of the waiters; one
    // capped pass carries the live instance row and queues every
    // waiter revision behind it.
    for row in &mut pass_revised.instances {
        if row.caller == live {
            row.last_seen_ns += 100;
        }
    }
    for row in &mut pass_revised.semantic_edges {
        if row.caller == live {
            row.api_returns = Some(row.api_returns.unwrap_or(0) + 500);
        }
    }
    pass += 1;
    emit_pass_events(&mut writer, &mut state, &report(pass), &pass_revised, pass).unwrap();
    assert_eq!(
        state.last_deferred.edge_events, 0,
        "no edge revision waits: the edges are current"
    );
    assert_eq!(
        state.last_deferred.instance_events, 1,
        "w1's instance revision waits behind the live row"
    );
    assert_eq!(
        state.last_deferred.semantic_edge_events, 2,
        "the live and w2 semantic revisions wait behind the cap"
    );

    // Pass B2: with edges current, each queued slot alone retains
    // its waiter past the credit boundary.
    state.last_stream_view = Some(std::sync::Arc::new(pass_revised.clone()));
    let now = harness.now_ns();
    retire_rendered_callers(harness.coordinator_mut(), None, &stream, &mut state, now);
    for waiter in [w1, w2] {
        assert!(
            harness.coordinator().adapter().record(waiter).is_some(),
            "the queued slot retains its waiter past the credit boundary"
        );
    }

    // The next passes drain every revision with the same terminal
    // rows; then the fold runs.
    emit_until_carried(&mut writer, &mut state, &pass_revised, &mut pass);
    state.last_stream_view = Some(std::sync::Arc::new(pass_revised));
    let now = harness.now_ns();
    retire_rendered_callers(harness.coordinator_mut(), None, &stream, &mut state, now);
    for waiter in [w1, w2] {
        assert!(
            harness.coordinator().adapter().record(waiter).is_none(),
            "the published terminal revisions fold"
        );
    }
    drop(writer);

    // The stream alone proves each terminal payload: the last record
    // of each waiter's revised row carries its terminal revision,
    // and the departed aggregates count both waiters.
    let all = lines(&path);
    let w1_label = w1.label();
    let last_w1_instance = all
        .iter()
        .rev()
        .find(|line| line["kind"] == "instance_observed" && line["event"]["caller"] == w1_label)
        .expect("w1 instance records streamed");
    assert_eq!(
        last_w1_instance["event"]["last_seen_ns"].as_u64().unwrap(),
        terminal_seen_w1 + 1,
        "w1's terminal instance revision streams last"
    );
    let w2_label = w2.label();
    let last_w2_semantic = all
        .iter()
        .rev()
        .find(|line| {
            line["kind"] == "semantic_edge_observed" && line["event"]["caller"] == w2_label
        })
        .expect("w2 semantic records streamed");
    assert_eq!(
        last_w2_semantic["event"]["api_returns"]["count"]
            .as_u64()
            .unwrap(),
        terminal_returns_w2.unwrap_or(0) + 5,
        "w2's terminal semantic revision streams last"
    );
    assert_eq!(state.edges.tracked_len(), 2, "the live pair retained");
    assert_eq!(
        state.instances.tracked_len(),
        1,
        "the live instance retained"
    );
    let totals = harness.coordinator().registry().departed_totals();
    assert_eq!(
        totals.edges,
        u64::from(FILLERS + 4),
        "the waiter pairs fold beside the fillers"
    );
    assert_eq!(
        totals.instances_folded, 2,
        "both waiter instances fold through the registry"
    );
}
