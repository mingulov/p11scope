//! SPDX-License-Identifier: GPL-3.0-or-later
//! SPDX-FileCopyrightText: 2026 Denis Mingulov
//! A changed copy of a library that waits for its hooks.
use super::*;

const SECOND: u64 = 1_000_000_000;

/// An engine that knows `count` running programs, and their process numbers.
fn engine_with(count: usize) -> (Vec<SystemScopeChildGuard>, Engine) {
    let programs = e06_spawn_sleeps(count);
    let mut engine = Engine::empty();
    engine.inputs.scope = Scope::System;
    for (id, program) in (0..).zip(&programs) {
        let view = ProcessView::open(ProcessViewId::for_test(id), program.pid()).unwrap();
        engine.view_table.views.push(view);
    }
    (programs, engine)
}

const COPY: ObjectKey = ObjectKey {
    device: scopekit_procfs::maps::Device {
        major: 0,
        minor: 52,
    },
    inode: 4711,
};

/// The programs with the copy or the file before it are scanned twice at once,
/// and then at growing pauses for as long as the copy is refused. Others are
/// left alone.
#[test]
fn a_waiting_copy_gets_its_programs_scanned_ever_more_rarely() {
    let (programs, mut engine) = engine_with(3);
    let users = || (0..2).map(ProcessViewId::for_test);
    let wanted: BTreeSet<_> = programs[..2].iter().map(|it| it.pid()).collect();
    let mut asked_at = Vec::new();
    engine.waiting_copies.note(COPY, users(), None, 0);
    for second in 0..200 {
        engine.read_waiting_copies(Some(second * SECOND));
        let asked: BTreeSet<_> = engine.refresh_queue.keys().copied().collect();
        engine.refresh_queue.clear_for_test();
        if !asked.is_empty() {
            assert_eq!(asked, wanted, "second {second}");
            asked_at.push(second);
            // The scans met the copy again.
            engine
                .waiting_copies
                .note(COPY, users(), None, second * SECOND);
        }
    }
    assert_eq!(asked_at, [0, 1, 2, 4, 8, 16, 32, 64, 124, 184]);
}

/// Nothing happened to these programs: when events fill the queue, the copy
/// waits, and no program loses its hooks for it.
#[test]
fn a_waiting_copy_leaves_a_busy_queue_to_events() {
    let (programs, mut engine) = engine_with(1);
    let pid = programs[0].pid();
    let mut number = 1_000_000_000;
    let mut events = |engine: &mut Engine, places| {
        while engine.refresh_queue.len() < places {
            number += 1;
            assert!(engine.request_refresh(number, Some(1)));
        }
    };
    events(&mut engine, MAX_PENDING_REFRESH / 2);
    let view = ProcessViewId::for_test(0);
    engine
        .waiting_copies
        .note(COPY, [view].into_iter(), None, 0);
    engine.read_waiting_copies(Some(0));
    assert!(!engine.refresh_queue.contains_key(&pid));
    events(&mut engine, MAX_PENDING_REFRESH);
    engine.refresh_queue.set_relief_allowance_for_test(0);
    assert!(!engine.request_look(pid, Some(1)));
    assert!(engine.retire.intents().is_empty());
    // It is still wanted.
    engine.refresh_queue.clear_for_test();
    engine.read_waiting_copies(Some(SECOND));
    assert!(engine.refresh_queue.contains_key(&pid));
}
