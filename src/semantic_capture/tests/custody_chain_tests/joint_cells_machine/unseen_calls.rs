// SPDX-License-Identifier: GPL-3.0-or-later
// SPDX-FileCopyrightText: 2026 Denis Mingulov
// A call that the key history did not see begin, and that can free a handle.

/// All that can free one, by the product's own rule, but `C_Initialize`:
/// before it has started the library there is no handle.
fn freeing_calls() -> Vec<&'static str> {
    (0..256u32)
        .filter(|n| crate::semantics_objects::journal::call_may_free_a_handle(*n, 0))
        .filter_map(|n| pkcs11_module::function_name(n as usize))
        .filter(|name| *name != "C_Initialize")
        .collect()
}

impl EarlyCallScene {
    /// Another thread begins the call.
    fn another_thread_begins(&mut self, name: &str) -> [u8; 224] {
        self.now += 1;
        let pid = std::process::id();
        let (mut begin, _) = self.machine.scene.encoded(pid, 0, name, self.now);
        let thread = u64::from(pid) + 1_000;
        begin[8..16].copy_from_slice(&thread.to_le_bytes());
        begin[24..32].copy_from_slice(&((u64::from(pid) << 32) | thread).to_le_bytes());
        let source = self.machine.scene.drain.source_mut();
        source.push_record(begin.to_vec());
        begin
    }

    /// The same, and the first batch is given up meanwhile.
    fn another_thread_is_in(&mut self, name: &str) -> [u8; 224] {
        let begin = self.another_thread_begins(name);
        assert_eq!(drive_collecting_quiescent(&mut self.machine), "Collecting");
        let long_ago = std::time::Instant::now() - std::time::Duration::from_secs(2);
        let machine = &mut self.machine.machine;
        machine.set_pregrant_first_poll_for_test(Some(long_ago));
        assert!(drive_until_closed(&mut self.machine, 64), "the batch closes");
        self.machine.published();
        begin
    }

    /// The call is over without a return, as the kernel reports it.
    fn it_is_abandoned(&mut self, begin: &[u8; 224], reason: u32) {
        let word = |at: usize| u64::from_le_bytes(begin[at..at + 8].try_into().unwrap());
        let mut record = crate::semantics_objects::journal::tests::abandon_bytes(
            word(8),
            word(16),
            reason,
            (word(32), word(40)),
        );
        record[24..32].copy_from_slice(&begin[24..32]);
        record[48..52].copy_from_slice(&begin[104..108]);
        record[56..64].copy_from_slice(&begin[48..56]);
        let source = self.machine.scene.drain.source_mut();
        source.push_record(record.to_vec());
    }

    /// Uses told of a key so far, by the key's own number.
    fn uses_by_key(&self) -> std::collections::BTreeMap<u64, u64> {
        let registry = self.machine.scene.real.scene.coordinator.registry();
        let rows = registry.keyuse_for_test().aggregates().iter();
        rows.map(|(key, row)| (key.object, row.started)).collect()
    }

    fn use_and_publish(&mut self, batches: usize) {
        for _ in 0..batches {
            self.call("C_SignInit");
            self.publish();
        }
    }
}

/// The two ways in which a call ends without a return. Its thread may have
/// ended inside it while the program goes on, and nobody knows how far the
/// call came: what was used before is not the key that is used after.
#[test]
fn a_call_that_never_returns_ends_the_history_of_the_handles_it_may_free() {
    use p11scope_ebpf_common::object_journal::{
        JOURNAL_REASON_EXEC_EXIT, JOURNAL_REASON_SYNC_RETURN_RESULT_LOST,
    };
    let mut wrong = Vec::new();
    for reason in [JOURNAL_REASON_EXEC_EXIT, JOURNAL_REASON_SYNC_RETURN_RESULT_LOST] {
        for name in freeing_calls() {
            let mut scene = EarlyCallScene::new(crate::attach::Scope::System);
            let begin = scene.another_thread_is_in(name);
            scene.work();
            scene.publish();
            scene.use_and_publish(1);
            let before = scene.uses_by_key();
            scene.it_is_abandoned(&begin, reason);
            scene.publish();
            const AFTER: u64 = 4;
            scene.use_and_publish(AFTER as usize);
            let after = scene.uses_by_key();
            let one_key_for_both = after.values().any(|uses| *uses > AFTER);
            if !before.is_empty() || one_key_for_both || after.is_empty() {
                wrong.push(format!("{name} {reason}: {before:?} {after:?} {:#?}", scene.gaps()));
            }
        }
    }
    assert!(wrong.is_empty(), "{}", wrong.join("\n"));
}

/// While the call runs, the provider may have given the number of a freed key
/// to another one: no use is told of a key before the call has returned, and
/// none that was made until then is told afterwards.
#[test]
fn no_use_is_told_of_a_key_while_an_unseen_call_can_free_it() {
    let mut wrong = Vec::new();
    for name in freeing_calls() {
        for same_batch in [false, true] {
            let mut scene = EarlyCallScene::new(crate::attach::Scope::System);
            let ends = scene.start_during(&[name]);
            scene.work();
            scene.publish();
            scene.use_and_publish(3);
            let running = scene.uses_by_key();
            if same_batch {
                scene.call("C_SignInit");
            }
            scene.read(&ends);
            scene.publish();
            let returned = scene.uses_by_key();
            const AFTER: u64 = 4;
            scene.use_and_publish(AFTER as usize);
            let after = scene.uses_by_key();
            let from_before = after.values().any(|uses| *uses > AFTER);
            if !running.is_empty() || !returned.is_empty() || from_before || after.is_empty() {
                wrong.push(format!(
                    "{name} {same_batch}: {running:?} {returned:?} {after:?} {:#?}",
                    scene.gaps()
                ));
            }
        }
    }
    assert!(wrong.is_empty(), "{}", wrong.join("\n"));
}

/// The report says why the uses have no key, until uses have one again.
#[test]
fn the_report_says_that_a_call_was_always_running() {
    let mut scene = EarlyCallScene::new(crate::attach::Scope::System);
    let reason = |scene: &EarlyCallScene| {
        let registry = scene.machine.scene.real.scene.coordinator.registry();
        registry.joint_observations(registry.published_revision()).reason
    };
    let ends = scene.start_during(&["C_DestroyObject"]);
    scene.work();
    scene.publish();
    scene.use_and_publish(2);
    scene.read(&ends);
    scene.publish();
    assert_eq!(reason(&scene), "call_always_running", "{:#?}", scene.gaps());
    scene.use_and_publish(4);
    assert!(!scene.uses_by_key().is_empty());
    assert_ne!(reason(&scene), "call_always_running");
}

/// Those words are only right while every program with a loss waits: not when
/// another one lost records.
#[test]
fn another_loss_keeps_the_general_words() {
    let mut scene = EarlyCallScene::new(crate::attach::Scope::System);
    let ends = scene.start_during(&["C_DestroyObject"]);
    scene.work();
    scene.publish();
    scene.use_and_publish(2);
    scene.read(&ends);
    scene.publish();
    let coordinator = &mut scene.machine.scene.real.scene.coordinator;
    let registry = coordinator.registry_mut();
    registry.lose_a_departed_program_for_test();
    let registry = coordinator.registry();
    let reason = registry.joint_observations(registry.published_revision()).reason;
    assert_eq!(reason, "authority_lost", "{:#?}", scene.gaps());
}

/// A thread that is cancelled inside a call returns from it never. If the call
/// may free handles, that ends the history, for nobody knows what it did, but
/// not the key tracking of the program. Another call costs nothing.
#[test]
fn a_thread_that_ends_inside_a_call_does_not_end_the_key_tracking() {
    use p11scope_ebpf_common::object_journal::JOURNAL_REASON_EXEC_EXIT;
    let mut wrong = Vec::new();
    let harmless = ["C_Login", "C_FindObjects"];
    for name in freeing_calls().into_iter().chain(harmless) {
        for same_batch in [false, true] {
            let mut scene = EarlyCallScene::new(crate::attach::Scope::System);
            scene.work();
            scene.publish();
            let begin = scene.another_thread_begins(name);
            if !same_batch {
                scene.use_and_publish(1);
            }
            let before: u64 = scene.uses_by_key().values().sum();
            scene.it_is_abandoned(&begin, JOURNAL_REASON_EXEC_EXIT);
            scene.publish();
            const AFTER: u64 = 5;
            scene.use_and_publish(AFTER as usize);
            let after = scene.uses_by_key();
            let told: u64 = after.values().sum();
            let right = if harmless.contains(&name) {
                after.len() == 1 && told == AFTER + if same_batch { 1 } else { 2 }
            } else {
                after.values().all(|uses| *uses <= AFTER) && told >= before + 3
            };
            if !right {
                wrong.push(format!("{name} {same_batch}: {before} {after:?} {:#?}", scene.gaps()));
            }
        }
    }
    assert!(wrong.is_empty(), "{}", wrong.join("\n"));
}

/// One program that uses several libraries, each with a key of its own.
impl EarlyCallScene {
    fn with_libraries(order: &[u32]) -> Self {
        let files: Vec<u32> = (0..order.len() as u32).collect();
        let mut machine = MachineScene::with_initial_files_and_functions(
            files.len(),
            &files,
            &[
                "C_GetFunctionList",
                "C_OpenSession",
                "C_CloseSession",
                "C_CreateObject",
                "C_DestroyObject",
                "C_SignInit",
            ],
            true,
        );
        let coordinator = &mut machine.scene.real.scene.coordinator;
        coordinator.set_scope_for_test(crate::attach::Scope::System);
        publish_empty_first_quantum(&mut machine);
        let now = crate::attach::monotonic_ns().expect("a test clock reads") / 1_000;
        push_ordinary_payload(&mut machine, std::process::id(), "C_GetFunctionList", now);
        let mut scene = Self { machine, now };
        for _ in 0..2 {
            for &file in order {
                for name in ["C_OpenSession", "C_CreateObject", "C_SignInit"] {
                    scene.call_in(file, name);
                }
            }
            scene.publish();
        }
        scene
    }

    fn call_in(&mut self, file: u32, name: &str) {
        self.now += 1;
        self.machine
            .scene
            .push(std::process::id(), file, name, self.now);
    }

    /// Another thread begins the call in one of the libraries and ends inside.
    fn a_thread_ends_inside(&mut self, file: u32, name: &str) {
        self.now += 1;
        let pid = std::process::id();
        let (mut begin, _) = self.machine.scene.encoded(pid, file, name, self.now);
        let thread = u64::from(pid) + 1_000;
        begin[8..16].copy_from_slice(&thread.to_le_bytes());
        begin[24..32].copy_from_slice(&((u64::from(pid) << 32) | thread).to_le_bytes());
        self.machine
            .scene
            .drain
            .source_mut()
            .push_record(begin.to_vec());
        self.it_is_abandoned(
            &begin,
            p11scope_ebpf_common::object_journal::JOURNAL_REASON_EXEC_EXIT,
        );
    }

    /// Uses told so far, by the key row.
    fn uses_by_row(&self) -> std::collections::BTreeMap<String, u64> {
        let registry = self.machine.scene.real.scene.coordinator.registry();
        let rows = registry.keyuse_for_test().aggregates().iter();
        rows.map(|(key, row)| (format!("{key:?}"), row.started))
            .collect()
    }
}

/// A thread ends inside a call that may free handles, and the keys are used
/// behind it in the same batch: no library of the program tells a use of an
/// old key, whichever of them is looked at first.
#[test]
fn a_thread_that_ends_inside_one_library_ends_the_histories_of_all_first() {
    let mut wrong = Vec::new();
    for order in [&[0u32, 1][..], &[1, 0], &[0, 1, 2], &[2, 1, 0]] {
        for &library in order {
            let mut scene = EarlyCallScene::with_libraries(order);
            let before = scene.uses_by_row();
            scene.a_thread_ends_inside(library, "C_DestroyObject");
            for _ in 0..3 {
                for &file in order {
                    scene.call_in(file, "C_SignInit");
                }
            }
            scene.publish();
            for _ in 0..3 {
                for &file in order {
                    scene.call_in(file, "C_SignInit");
                }
                scene.publish();
            }
            let after = scene.uses_by_row();
            if before.len() != 2 * order.len()
                || before.iter().any(|(key, uses)| after.get(key) != Some(uses))
            {
                wrong.push(format!("{order:?} {library}: {before:?} then {after:?}"));
            }
        }
    }
    assert!(wrong.is_empty(), "{}", wrong.join("\n"));
}

/// Threads of one program end inside calls, one batch after another. That does
/// not refuse the program: a new key history begins.
#[test]
fn a_second_thread_that_ends_inside_a_call_does_not_end_the_key_tracking() {
    let mut wrong = Vec::new();
    for order in [&[0u32][..], &[0, 1], &[0, 1, 2]] {
        for second in ["C_DestroyObject", "C_SignInit", "C_CreateObject"] {
            for apart in [0, 1, 2] {
                let mut scene = EarlyCallScene::with_libraries(order);
                scene.a_thread_ends_inside(0, "C_CloseSession");
                for batch in 0..3 {
                    if batch == apart {
                        scene.a_thread_ends_inside(order.len().min(2) as u32 - 1, second);
                    }
                    for &file in order {
                        scene.call_in(file, "C_SignInit");
                    }
                    scene.publish();
                }
                let before: u64 = scene.uses_by_row().values().sum();
                for _ in 0..8 {
                    for &file in order {
                        scene.call_in(file, "C_SignInit");
                    }
                    scene.publish();
                }
                let told = scene.uses_by_row().values().sum::<u64>() - before;
                if told < 4 * order.len() as u64 {
                    wrong.push(format!(
                        "{order:?} {second} {apart}: {told} uses told {:?}",
                        scene.gaps()
                    ));
                }
            }
        }
    }
    assert!(wrong.is_empty(), "{}", wrong.join("\n"));
}
