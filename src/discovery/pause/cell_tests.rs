//! SPDX-License-Identifier: GPL-3.0-or-later
//! SPDX-FileCopyrightText: 2026 Denis Mingulov <denis@mingulov.com>

use super::*;
use std::collections::VecDeque;
use std::sync::{Arc, Mutex};

const TOKEN: u64 = 9;
const AUTHORITY: PauseAuthority = PauseAuthority::new();

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Op {
    Insert,
    Get,
    Remove,
    Wait,
}

/// One scripted cell. `exchange_before` performs the kernel's exchange
/// before the given operation (counted from zero), `fail` fails it.
#[derive(Default)]
struct Script {
    value: Option<u64>,
    exchange_before: VecDeque<(usize, u64)>,
    fail: Option<(usize, bool)>,
    /// How many of the next waits end without a proof.
    unproven_waits: usize,
    ops: Vec<Op>,
}

#[derive(Clone, Default)]
struct ScriptedMap(Arc<Mutex<Script>>);

impl ScriptedMap {
    fn step(&self, op: Op) -> Result<std::sync::MutexGuard<'_, Script>, MapError> {
        let mut script = self.0.lock().unwrap();
        let at = script.ops.len();
        if let Some(&(when, to)) = script.exchange_before.front()
            && when == at
        {
            script.exchange_before.pop_front();
            if script.value == Some(PAUSE_ARMED) {
                script.value = Some(to);
            }
        }
        script.ops.push(op);
        match script.fail {
            Some((when, true)) if when == at => Err(MapError::KeyNotFound),
            Some((when, false)) if when == at => {
                Err(MapError::IoError(std::io::Error::other("scripted")))
            }
            _ => Ok(script),
        }
    }
}

impl PauseMap for ScriptedMap {
    fn get(&self, _: &PauseKey) -> Result<u64, MapError> {
        self.step(Op::Get)?.value.ok_or(MapError::KeyNotFound)
    }

    fn insert_armed(&mut self, _: &PauseKey) -> Result<(), MapError> {
        self.step(Op::Insert)?.value = Some(PAUSE_ARMED);
        Ok(())
    }

    fn remove(&mut self, _: &PauseKey) -> Result<(), MapError> {
        self.step(Op::Remove)?.value = None;
        Ok(())
    }

    fn wait_hooks_out(&mut self) -> bool {
        let mut script = self.0.lock().unwrap();
        script.ops.push(Op::Wait);
        let unproven = script.unproven_waits > 0;
        script.unproven_waits = script.unproven_waits.saturating_sub(1);
        !unproven
    }
}

fn cell(script: Script) -> (PauseCell, ScriptedMap) {
    let map = ScriptedMap(Arc::new(Mutex::new(script)));
    let cell = PauseCell {
        map: Some(Box::new(map.clone())),
        key: Some(PauseKey {
            tgid: 41,
            pad: 0,
            generation_token: TOKEN,
        }),
        issued: false,
        wait_owed: false,
        map_id: None,
    };
    (cell, map)
}

fn end(map: &ScriptedMap) -> (Option<u64>, Vec<Op>) {
    let script = map.0.lock().unwrap();
    (script.value, script.ops.clone())
}

#[test]
fn arm_reports_what_the_read_back_means_and_never_deletes() {
    let arm = |script| {
        let (mut cell, map) = cell(script);
        let outcome = cell.arm(&AUTHORITY, TOKEN).unwrap();
        let (value, ops) = end(&map);
        assert_eq!(ops, [Op::Insert, Op::Get]);
        (outcome, value)
    };
    assert_eq!(
        arm(Script::default()),
        (ArmOutcome::Armed, Some(PAUSE_ARMED))
    );
    // A hook that wins inside the arm keeps its key: its stop is real.
    assert_eq!(
        arm(Script {
            exchange_before: [(1, PAUSE_REQUESTED)].into(),
            ..Script::default()
        }),
        (ArmOutcome::WonByHook, Some(PAUSE_REQUESTED))
    );
    assert_eq!(
        arm(Script {
            fail: Some((1, true)),
            ..Script::default()
        }),
        (ArmOutcome::Absent, Some(PAUSE_ARMED))
    );
    for (script, cause) in [
        (
            Script {
                exchange_before: [(1, 999)].into(),
                ..Script::default()
            },
            "unknown state 999",
        ),
        (
            Script {
                fail: Some((1, false)),
                ..Script::default()
            },
            "reading PAUSE_PIDS authorization",
        ),
    ] {
        let (outcome, value) = arm(script);
        assert!(value.is_some(), "the owner removes it, not the arm");
        assert!(
            matches!(&outcome, ArmOutcome::Unknown(text) if text.contains(cause)),
            "{outcome:?}"
        );
    }
}

#[test]
fn an_arm_that_wrote_nothing_is_an_error() {
    let (mut armed, map) = cell(Script::default());
    for token in [0, TOKEN + 1] {
        let error = armed.arm(&AUTHORITY, token).unwrap_err();
        assert!(error.contains("generation token changed"), "{error}");
    }
    assert_eq!(end(&map), (None, vec![]));

    let (mut failed, map) = cell(Script {
        fail: Some((0, false)),
        ..Script::default()
    });
    assert!(failed.arm(&AUTHORITY, TOKEN).is_err());
    assert_eq!(end(&map), (None, vec![Op::Insert]));
}

/// The race inside a removal: the read sees ARMED, a hook wins, the delete
/// takes the win away. Only a proof that no hook can run makes it exact.
#[test]
fn a_removal_is_exact_only_when_no_hook_can_run() {
    let disarm = |value, exchange: Option<u64>, quiet| {
        let (mut cell, map) = cell(Script {
            value,
            exchange_before: exchange.map(|to| (1, to)).into_iter().collect(),
            ..Script::default()
        });
        let removed = cell.disarm(&AUTHORITY, quiet).unwrap();
        assert_eq!(end(&map).0, None);
        (removed.state, removed.may_hide_win)
    };
    let armed = Some(PAUSE_ARMED);
    assert_eq!(disarm(armed, None, None), (Authorization::Armed, true));
    assert_eq!(
        disarm(armed, Some(PAUSE_REQUESTED), None),
        (Authorization::Armed, true)
    );
    assert_eq!(
        disarm(armed, None, Some(HooksQuiet::for_test())),
        (Authorization::Armed, false)
    );
    // REQUESTED never changes again, and an absent key cannot be won.
    assert_eq!(
        disarm(Some(PAUSE_REQUESTED), None, None),
        (Authorization::WonByHook, false)
    );
    assert_eq!(disarm(None, None, None), (Authorization::Absent, false));
    assert_eq!(
        disarm(Some(7), None, None),
        (Authorization::Unknown(7), false)
    );
}

#[test]
fn a_removal_that_failed_keeps_the_key_and_says_which_step() {
    for (at, step) in [(0, "reading"), (1, "removing")] {
        let (mut cell, map) = cell(Script {
            value: Some(PAUSE_ARMED),
            fail: Some((at, false)),
            ..Script::default()
        });
        let error = cell.disarm(&AUTHORITY, None).unwrap_err();
        assert!(error.starts_with(step), "{error}");
        assert_eq!(end(&map).0, Some(PAUSE_ARMED));
    }
}

#[test]
fn a_cell_without_a_child_refuses() {
    let mut cell = PauseCell {
        map: None,
        key: None,
        issued: false,
        wait_owed: false,
        map_id: None,
    };
    assert!(cell.arm(&AUTHORITY, TOKEN).is_err());
    assert!(cell.state().is_err());
    assert!(cell.disarm(&AUTHORITY, None).is_err());
}

/// Whoever holds the cell may go without cleaning up. The key goes with it,
/// also when a hook has used it and when the arm could not read it back.
#[test]
fn a_dropped_cell_removes_the_key_it_wrote() {
    for script in [
        Script::default(),
        Script {
            exchange_before: [(1, PAUSE_REQUESTED)].into(),
            ..Script::default()
        },
        Script {
            fail: Some((1, true)),
            ..Script::default()
        },
        Script {
            fail: Some((1, false)),
            ..Script::default()
        },
    ] {
        let (mut cell, map) = cell(script);
        let _ = cell.arm(&AUTHORITY, TOKEN).unwrap();
        assert!(end(&map).0.is_some());
        drop(cell);
        assert_eq!(end(&map).0, None);
    }
}

/// A removal that failed leaves the key to the drop.
#[test]
fn a_dropped_cell_repeats_a_removal_that_failed() {
    let (mut cell, map) = cell(Script {
        fail: Some((3, false)),
        ..Script::default()
    });
    let _ = cell.arm(&AUTHORITY, TOKEN).unwrap();
    assert!(cell.disarm(&AUTHORITY, None).is_err());
    assert_eq!(end(&map).0, Some(PAUSE_ARMED));
    drop(cell);
    assert_eq!(end(&map).0, None);
}

#[test]
fn a_cell_without_a_key_touches_nothing_when_dropped() {
    let (unused, map) = cell(Script::default());
    drop(unused);
    assert_eq!(end(&map).1, vec![]);

    let (mut cleaned, map) = cell(Script::default());
    let _ = cleaned.arm(&AUTHORITY, TOKEN).unwrap();
    let _ = cleaned.disarm(&AUTHORITY, None).unwrap();
    assert!(cleaned.wait_hooks_out());
    let before = end(&map).1;
    drop(cleaned);
    assert_eq!(end(&map).1, before);
}

/// The removal is not the end: a hook that used the key may still be on its
/// way to its stop. The wait stays owed until it succeeds after the removal,
/// or no hook can run, and the drop makes up for it.
#[test]
fn a_dropped_cell_waits_for_a_hook_when_nobody_has() {
    let waits_at_drop = |unproven_waits, waits_before, waits_after, quiet| {
        let (mut cell, map) = cell(Script {
            unproven_waits,
            ..Script::default()
        });
        let _ = cell.arm(&AUTHORITY, TOKEN).unwrap();
        for _ in 0..waits_before {
            let _ = cell.wait_hooks_out();
        }
        let _ = cell.disarm(&AUTHORITY, quiet).unwrap();
        for _ in 0..waits_after {
            let _ = cell.wait_hooks_out();
        }
        let before = end(&map).1.len();
        drop(cell);
        end(&map).1[before..].to_vec()
    };
    let owed = [Op::Wait];
    assert_eq!(waits_at_drop(0, 0, 0, None), owed, "nobody waited");
    assert_eq!(waits_at_drop(1, 0, 1, None), owed, "the wait failed");
    assert_eq!(
        waits_at_drop(0, 1, 0, None),
        owed,
        "a wait before the removal"
    );
    assert_eq!(
        waits_at_drop(1, 0, 2, None),
        [],
        "the repeated wait succeeded"
    );
    assert_eq!(waits_at_drop(0, 0, 1, None), []);
    assert_eq!(waits_at_drop(0, 0, 0, Some(HooksQuiet::for_test())), []);
}

#[test]
fn a_wait_that_failed_at_the_end_names_the_process_to_resume() {
    let text = may_stay_stopped(Some(41));
    assert!(
        text.contains("process 41") && text.ends_with("kill -CONT 41"),
        "{text}"
    );
}
