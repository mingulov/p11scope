//! SPDX-License-Identifier: GPL-3.0-or-later
//! SPDX-FileCopyrightText: 2026 Denis Mingulov <denis@mingulov.com>
//! Every way a record enters the engine counts it as received once.

use super::*;

/// L10 (site A): a frame that pulls five exits charges exactly them.
/// The I4 intake invariant is an exact equality, never a bound.
#[test]
fn order_ledger_intake_site_a_frame_charges_its_pulls() {
    let mut engine = Engine::empty();
    engine.inputs.scope = Scope::System;
    engine.frame.frame_work_budget_ns = u64::MAX;
    let mut session = ScriptedSession::default();
    session.dequeues = (0..5u32)
        .map(|offset| {
            Ok(Some(crate::events::DiscoveryItem::Record(exit_record_for(
                FAKE_PID_FLOOR + offset,
                1_000 + u64::from(offset),
            ))))
        })
        .collect();
    engine
        .drain_discovery_from(&mut session)
        .expect("the frame drains");
    assert_eq!(session.consumed, 5, "five pulls leave the ring");
    assert_eq!(
        engine.leader_exit.order.received, 5,
        "site A charges exactly its pulls"
    );
}

/// L10 (quiesced apply): staged transfers charge when they apply, not
/// when they stage. Four records stage (four ring reads), pop, then
/// apply through the quiesced entry.
#[test]
fn order_ledger_intake_quiesced_apply_charges_staged_transfers() {
    let mut engine = Engine::empty();
    engine.inputs.scope = Scope::System;
    engine.frame.frame_work_budget_ns = u64::MAX;
    let mut session = ScriptedSession::default();
    session.dequeues = (0..4u32)
        .map(|offset| {
            Ok(Some(crate::events::DiscoveryItem::Record(exit_record_for(
                FAKE_PID_FLOOR + offset,
                1_000 + u64::from(offset),
            ))))
        })
        .collect();
    session.stage_discovery(4, 0).expect("the batch stages");
    assert_eq!(session.consumed, 4, "staging pops the ring");
    assert_eq!(
        engine.leader_exit.order.received, 0,
        "staging charges nothing"
    );
    let mut records = Vec::new();
    for _ in 0..4 {
        match session.discovery_dequeue().expect("the staged pop serves") {
            Some(crate::events::DiscoveryItem::Record(record)) => records.push(record),
            _ => panic!("the staged pop delivers a record"),
        }
    }
    assert_eq!(session.consumed, 4, "staged pops are credit transfers");
    engine
        .apply_quiesced_discovery(&mut session, records, 0)
        .expect("the quiesced batch applies");
    assert_eq!(
        engine.leader_exit.order.received, 4,
        "the quiesced apply charges exactly its transfers"
    );
}

/// L10 (site B, fresh arm): a backlog quantum that pulls three staged
/// records charges exactly them.
#[test]
fn order_ledger_intake_backlog_fresh_pull_charges() {
    let mut engine = Engine::empty();
    engine.inputs.scope = Scope::System;
    engine.frame.frame_work_budget_ns = u64::MAX;
    let mut session = ScriptedSession::default();
    session.dequeues = (0..3u32)
        .map(|offset| {
            Ok(Some(crate::events::DiscoveryItem::Record(exit_record_for(
                FAKE_PID_FLOOR + offset,
                1_000 + u64::from(offset),
            ))))
        })
        .collect();
    session.stage_discovery(3, 0).expect("the batch stages");
    engine
        .service_backlog_quantum(&mut session)
        .expect("the quantum applies");
    assert_eq!(session.consumed, 3, "three pulls leave the ring");
    assert_eq!(
        engine.leader_exit.order.received, 3,
        "the fresh arm charges exactly its pulls"
    );
}

/// L10 (site B, pending arm): replaying two pending records charges
/// nothing new; their original batches charged them. The two queued
/// records narrate that past charge.
#[test]
fn order_ledger_intake_backlog_pending_replay_charges_nothing_new() {
    let mut engine = Engine::empty();
    engine.inputs.scope = Scope::System;
    engine.frame.frame_work_budget_ns = u64::MAX;
    for offset in 0..2u32 {
        engine
            .intake
            .pending_discovery_records
            .push(QueuedDiscoveryRecord {
                record: exec_record_for(FAKE_PID_FLOOR + offset),
                terminal_owner: None,
                terminal_exports: Vec::new(),
            });
    }
    engine.leader_exit.order.received = 2;
    let mut session = ScriptedSession::default();
    session.consumed = 2;
    session.drained_at = Some(2);
    engine
        .service_backlog_quantum(&mut session)
        .expect("the quantum applies");
    assert_eq!(session.consumed, 2, "the replay pulls nothing");
    assert_eq!(
        engine.leader_exit.order.received, 2,
        "the replay charges nothing new"
    );
}

/// L10 (install): installing two fresh records charges exactly them
/// (audit hole A: the pause coordinator's pending prefix enters the
/// Engine here, outside every other charge site).
#[test]
fn order_ledger_intake_install_charges_fresh_records() {
    let mut engine = Engine::empty();
    engine.inputs.scope = Scope::System;
    let journal_owner = LoaderContextId::from_case_id(251);
    engine
        .open_terminal_journal(journal_owner, Vec::new())
        .unwrap();
    // The journal is open but its batch was taken (e.g. deferred), so
    // the install below restores it.
    engine.terminal.terminal_batch = None;
    let batch = TerminalBatch::empty(TerminalAuthority {
        owner: journal_owner,
        exports: Vec::new(),
    });
    engine
        .install_terminal_batch(
            batch,
            [
                exec_record_for(FAKE_PID_FLOOR + 50_000),
                exec_record_for(FAKE_PID_FLOOR + 50_001),
            ],
        )
        .expect("the fresh batch installs");
    assert_eq!(
        engine.leader_exit.order.received, 2,
        "the install charges exactly its records"
    );
}

/// L10 (unvalidated): three records that lose their generation race
/// after leaving the ring still count as received (audit hole B).
#[test]
fn order_ledger_intake_unvalidated_drop_charges() {
    let mut engine = Engine::empty();
    engine.inputs.scope = Scope::System;
    engine.account_unvalidated_discovery(3);
    assert_eq!(
        engine.leader_exit.order.received, 3,
        "unvalidated drops charge exactly their count"
    );
    assert_eq!(
        engine.intake.discovery_truncated, 3,
        "the truncation account still moves"
    );
}

/// L10 (collected finish): the service charges its whole input batch,
/// records plus malformed.
#[test]
fn order_ledger_intake_collected_service_charges_its_batch() {
    let mut engine = Engine::empty();
    engine.inputs.scope = Scope::System;
    engine.frame.frame_work_budget_ns = u64::MAX;
    let mut session = ScriptedSession::default();
    engine
        .service_collected_finish_records(
            &mut session,
            (0..3u32)
                .map(|offset| exec_record_for(FAKE_PID_FLOOR + offset))
                .collect(),
            1,
            1,
        )
        .expect("the collected batch services");
    assert_eq!(
        engine.leader_exit.order.received, 4,
        "the service charges records plus malformed"
    );
}

/// L10 (promotion drop): the OD-11 wrapper charges dropped takes,
/// records plus malformed, so a drain that drops still balances.
#[test]
fn order_ledger_intake_promotion_drop_charges() {
    let mut engine = Engine::empty();
    engine.inputs.scope = Scope::System;
    engine.note_dropped_discovery_intake(3, 1);
    assert_eq!(
        engine.leader_exit.order.received, 4,
        "the drop path charges records plus malformed"
    );
}
