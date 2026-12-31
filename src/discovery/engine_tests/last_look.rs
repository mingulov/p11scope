// SPDX-License-Identifier: GPL-3.0-or-later
// SPDX-FileCopyrightText: 2026 Denis Mingulov
//! A program without a hook on its loader: what it loaded after the last look
//! is not known, and the capture says so.

use super::*;
use p11scope_unseen::{ENDED_PROGRAMS_SUBJECT, LOADED_LAST_SUBJECT, UNCHECKED_SUBJECT};

/// A group capture, or one of the whole system.
fn group() -> Scope {
    Scope::Cgroup {
        id: 1,
        path: "/".into(),
        dir: std::sync::Arc::new(std::fs::File::open("/").unwrap()),
    }
}

/// A capture that has one program, this test.
fn engine_with_own_program(scope: Scope) -> Engine {
    let mut engine = Engine::empty();
    engine.inputs.scope = scope;
    engine.view_table.ids.set_next(1);
    let view =
        ProcessView::open(ProcessViewId::for_test(0), std::process::id()).expect("own view opens");
    engine.view_table.views.push(view);
    engine
}

fn rows(engine: &Engine) -> Vec<&str> {
    let skipped = engine.publish.plan().skipped.iter();
    skipped.map(|row| row.subject.as_str()).collect()
}

/// The program has no library, so its loader gets no hook. It runs at the end
/// and was never read, so nothing says what it loaded. The twins: it was read
/// and maps nothing new, or its loader was hooked after all.
#[test]
fn a_running_program_without_a_loader_hook_is_named_unless_nothing_is_new() {
    for (read, hooked, wanted) in [
        (false, false, vec![UNCHECKED_SUBJECT]),
        (true, false, vec![]),
        (false, true, vec![]),
    ] {
        let mut engine = engine_with_own_program(group());
        assert!(engine.loader_arming_gated(ProcessViewId::for_test(0)));
        if read {
            engine.view_table.views[0].note_mapped_libraries();
        }
        if hooked {
            engine.view_table.views[0].set_left_unhooked(false);
        }
        engine.name_last_look();
        assert_eq!(rows(&engine), wanted, "read {read}, hooked {hooked}");
    }
}

/// One that ended: what it loaded after the last look is not known either, in a
/// group or on the whole system. The twin had its hook.
#[test]
fn an_ended_program_without_a_loader_hook_is_named() {
    for (scope, hooked, wanted) in [
        (group(), false, vec![ENDED_PROGRAMS_SUBJECT]),
        (Scope::System, false, vec![ENDED_PROGRAMS_SUBJECT]),
        (group(), true, vec![]),
        (Scope::System, true, vec![]),
    ] {
        let mut engine = engine_with_own_program(scope);
        let sleeper = SettledChild::spawn();
        let view = ProcessView::open(ProcessViewId::for_test(1), sleeper.id())
            .expect("sleeper view opens");
        view.note_mapped_libraries();
        engine.view_table.views[0].note_mapped_libraries();
        engine.view_table.views.push(view);
        assert!(engine.loader_arming_gated(ProcessViewId::for_test(1)));
        if hooked {
            engine.view_table.views[1].set_left_unhooked(false);
        }
        // Ends it and collects it.
        drop(sleeper);
        engine.name_last_look();
        assert_eq!(rows(&engine), wanted, "hooked {hooked}");
        assert!(!rows(&engine).contains(&LOADED_LAST_SUBJECT));
    }
}

/// The rows keep their words in the public report, and no other text passes
/// under their names.
#[test]
fn the_rows_of_the_last_look_are_published_as_they_are() {
    for (subject, reason) in p11scope_unseen::last_look_rows(3, 1, 2) {
        let skip = |reason: &str| {
            crate::render::capture_skipped_out(&Skipped {
                subject: subject.into(),
                reason: reason.into(),
            })
        };
        let out = skip(&reason);
        assert_eq!((out.name.as_str(), &out.reason), (subject, &reason));
        let written = serde_json::to_value(&out).unwrap();
        let programs = written["programs"].as_u64().unwrap();
        assert!(reason.contains(&format!("{programs} ")), "{written}");
        assert_eq!(skip("something else").reason, DISCOVERY_UNAVAILABLE);
    }
}

/// A library loaded during the capture, used and unloaded, has left the plan.
/// Its row still says that a program could use it before it was hooked, unless
/// every program stood still for the hooks or the scan never found it late.
#[test]
fn a_library_that_left_the_plan_keeps_what_was_seen_of_it() {
    use crate::render::{EarlyUse, UnobservedReason, UnobservedWindow};
    let late = || {
        Some(vec![UnobservedWindow {
            start_ns: 100,
            end_ns: 200,
            reason: UnobservedReason::LateDiscovery,
        }])
    };
    for (held, windows, wanted) in [
        (false, late(), EarlyUse::BeforeHooks),
        (true, late(), EarlyUse::Nothing),
        (false, Some(Vec::new()), EarlyUse::Nothing),
    ] {
        let mut engine = Engine::empty();
        let mut row = merged_module(vec!["scan"]);
        row.unobserved_windows = windows;
        engine.publish.discovery.modules.push(row);
        let learned = engine.learn.staged_pairs();
        let seen = crate::discovery::engine::publish::SeenUse {
            begins_ns: Some(100),
            learned: &learned,
            programs_are_held: held,
        };
        (engine.publish).judge_early_use(&engine.prearm_watch.prearm, &seen, |_, _| None);
        let early = engine.publish.discovery.modules[0].early_use;
        assert_eq!(early, wanted, "held {held}");
    }
}

/// A program that uses a library late, then unloads it before the end: its row
/// left the plan but stays in the report. The word is partial, never complete
/// while its calls are missing.
#[test]
fn a_program_that_uses_a_library_late_then_unloads_it_before_the_end() {
    use crate::render::{EarlyUse, UnobservedReason, UnobservedWindow};

    // A scan found it late: the row itself says partial with the sentence.
    let mut engine = Engine::empty();
    let mut row = merged_module(vec!["scan"]);
    row.unobserved_windows = Some(vec![UnobservedWindow {
        start_ns: 100,
        end_ns: 200,
        reason: UnobservedReason::LateDiscovery,
    }]);
    engine.publish.discovery.modules.push(row);
    let learned = engine.learn.staged_pairs();
    let seen = crate::discovery::engine::publish::SeenUse {
        begins_ns: Some(100),
        learned: &learned,
        programs_are_held: false,
    };
    (engine.publish).judge_early_use(&engine.prearm_watch.prearm, &seen, |_, _| None);
    let mut told = crate::render::tests::evidence();
    told.discovery = engine.publish.discovery.clone();
    told.verdict();
    assert_eq!(
        engine.publish.discovery.modules[0].early_use,
        EarlyUse::BeforeHooks
    );
    assert_eq!(told.completeness, "PARTIAL");
    assert!(crate::render::early_calls_line(&told).is_some());

    // The program went on with a learned file that left no late-scan trace:
    // the row keeps no sentence (known loss), but the learned-file gap that a
    // real capture files beside it keeps the word partial.
    let mut engine = Engine::empty();
    let mut row = merged_module(vec!["scan"]);
    row.unobserved_windows = None;
    engine.publish.discovery.modules.push(row);
    let learned = engine.learn.staged_pairs();
    let seen = crate::discovery::engine::publish::SeenUse {
        begins_ns: Some(100),
        learned: &learned,
        programs_are_held: false,
    };
    (engine.publish).judge_early_use(&engine.prearm_watch.prearm, &seen, |_, _| None);
    assert_eq!(
        engine.publish.discovery.modules[0].early_use,
        EarlyUse::Nothing,
        "the sentence is lost"
    );
    let mut told = crate::render::tests::evidence();
    told.discovery = engine.publish.discovery.clone();
    told.skipped.push(crate::render::SkippedOut {
        name: crate::render::LEARNED_SKIP_SUBJECT.into(),
        reason: crate::report_reasons::LEARNED_FIRST_RUN_REASON.into(),
    });
    told.verdict();
    assert_eq!(told.completeness, "PARTIAL");
    assert!(crate::render::early_calls_line(&told).is_none());
}

/// A file was used before its hooks under a name that ends with its container.
/// The row of the file still says so, and a file that nobody can name any more
/// is not passed over in silence.
#[test]
fn an_early_use_is_not_forgotten_when_the_container_ends() {
    use crate::discovery::engine::publish::{CommittedState, SeenUse};
    use crate::discovery::identity::PinnedObjects;
    use crate::discovery::identity::test_fixture::{end_view, folded_two_views_in_order};
    use crate::discovery::inventory_attach_set::tests as fx;
    use crate::render::EarlyUse;
    use crate::report_reasons::LEARNED_NOTE_UNPINNED_REASON;
    let dir = tempfile::tempdir().unwrap();
    let lib = fx::provider(&dir, "lib.so", "provider-bytes");
    let pins = folded_two_views_in_order(&lib, [102, 104], "sha-a");
    let key = pins.pinned().next().unwrap().key;
    assert_eq!(key.device.minor, 102);
    let mut unknown = key;
    unknown.inode += 1;
    let commit = |engine: &mut Engine, pins: &PinnedObjects| {
        let budget = crate::capacity::InventoryBudget::new(4096, 4096 * 8).unwrap();
        let policy = crate::plan::AdmissionPolicy::Inventory(budget);
        let modules = vec![fx::module(pins, &lib, &fx::offsets(2))];
        engine.publish.commit(CommittedState {
            plan: fx::lower(&modules, pins, policy),
            pinned: pins.clone(),
            modules,
            corroboration: Vec::new(),
            manifest_fallbacks: Vec::new(),
        });
    };
    for (is_used_early, noted_first) in [(true, false), (true, true), (false, false), (false, true)]
    {
        for (noted, lost) in [(key, false), (unknown, true)] {
            let case = format!("early {is_used_early}, first {noted_first}, lost {lost}");
            let mut engine = Engine::empty();
            let mut pins = pins.clone();
            let note = |engine: &mut Engine| match is_used_early {
                true => engine.publish.note_used_early(noted, None),
                false => engine.publish.note_never_hooked(noted, None),
            };
            if noted_first {
                note(&mut engine);
            }
            commit(&mut engine, &pins);
            if !noted_first {
                note(&mut engine);
            }
            let mut row = merged_module(vec!["scan"]);
            row.id = engine.publish.plan.modules[0].id;
            engine.publish.discovery.modules.push(row);
            end_view(&mut pins, 102);
            commit(&mut engine, &pins);
            let learned = engine.learn.staged_pairs();
            let seen = SeenUse {
                begins_ns: Some(100),
                learned: &learned,
                programs_are_held: true,
            };
            let prearm = &engine.prearm_watch.prearm;
            (engine.publish).judge_early_use(prearm, &seen, |_, _| Some(200));
            let discovery = &engine.publish.discovery;
            let is_named = discovery.modules[0].early_use == EarlyUse::BeforeHooks;
            assert_eq!(is_named, !lost, "{case}");
            let gaps = discovery.modules_skipped.iter();
            let gaps = gaps.filter(|it| it.reason == LEARNED_NOTE_UNPINNED_REASON);
            assert_eq!(gaps.count(), usize::from(lost), "{case}");
        }
    }
}

/// The same when the library is in no program any more: its row has no module in
/// the plan, and the note is still read.
#[test]
fn an_early_use_is_not_forgotten_when_the_library_left_the_plan() {
    use crate::discovery::engine::publish::{CommittedState, SeenUse};
    use crate::discovery::identity::{PinnedObjects, test_fixture};
    use crate::discovery::inventory_attach_set::tests as fx;
    use crate::render::EarlyUse;
    let dir = tempfile::tempdir().unwrap();
    let lib = fx::provider(&dir, "lib.so", "provider-bytes");
    let pins = test_fixture::real_scan_pin(&lib, None, 1, "sha-a");
    let key = pins.pinned().next().unwrap().key;
    for note in ["used early", "never hooked", "none"] {
        let mut engine = Engine::empty();
        let commit = |engine: &mut Engine, pins: &PinnedObjects, modules: Vec<_>| {
            let budget = crate::capacity::InventoryBudget::new(4096, 4096 * 8).unwrap();
            let policy = crate::plan::AdmissionPolicy::Inventory(budget);
            engine.publish.commit(CommittedState {
                plan: fx::lower(&modules, pins, policy),
                pinned: pins.clone(),
                modules,
                corroboration: Vec::new(),
                manifest_fallbacks: Vec::new(),
            });
        };
        let modules = vec![fx::module(&pins, &lib, &fx::offsets(2))];
        commit(&mut engine, &pins, modules);
        let mut row = merged_module(vec!["scan"]);
        row.id = engine.publish.plan.modules[0].id;
        engine.publish.discovery.modules.push(row);
        match note {
            "used early" => engine.publish.note_used_early(key, None),
            "never hooked" => engine.publish.note_never_hooked(key, None),
            _ => {}
        }
        commit(&mut engine, &PinnedObjects::empty(), Vec::new());
        let learned = engine.learn.staged_pairs();
        let seen = SeenUse {
            begins_ns: Some(100),
            learned: &learned,
            programs_are_held: true,
        };
        (engine.publish).judge_early_use(&engine.prearm_watch.prearm, &seen, |_, _| None);
        let wanted = match note {
            "none" => EarlyUse::Nothing,
            _ => EarlyUse::BeforeHooks,
        };
        let found = engine.publish.discovery.modules[0].early_use;
        assert_eq!(found, wanted, "{note}");
    }
}

/// "Nothing is missing" is said about the staged file only. A changed copy that is
/// alone under its number, and that the kernel names another file, is not that one.
#[test]
fn a_copy_under_the_number_of_a_staged_library_is_not_that_library() {
    use crate::discovery::engine::publish::CommittedState;
    use crate::discovery::identity::kernel_key::KernelFile;
    use crate::discovery::identity::test_fixture::{self, files_named_by_their_own_numbers};
    use crate::discovery::inventory_attach_set::tests as fx;
    let dir = tempfile::tempdir().unwrap();
    let lib = fx::provider(&dir, "lib.so", "provider-bytes");
    let _names = files_named_by_their_own_numbers();
    let pins = test_fixture::real_scan_pin(&lib, None, 1, "sha-a");
    let pin = pins.pinned().next().unwrap();
    let own = pins.kernel_file(pin.id).expect("the kernel named the file");
    let other = {
        let file = p11scope_ebpf_common::MemberFileKey { dev: 1, ino: 1 };
        KernelFile::new(file, 0xef53)
    };
    let mut engine = Engine::empty();
    let modules = vec![fx::module(&pins, &lib, &fx::offsets(2))];
    let budget = crate::capacity::InventoryBudget::new(4096, 4096 * 8).unwrap();
    let policy = crate::plan::AdmissionPolicy::Inventory(budget);
    engine.publish.commit(CommittedState {
        plan: fx::lower(&modules, &pins, policy),
        pinned: pins.clone(),
        modules,
        corroboration: Vec::new(),
        manifest_fallbacks: Vec::new(),
    });
    let id = engine.publish.plan.modules[0].id;
    let modules_of = |kernel| {
        let staged = BTreeSet::from([(pin.key, kernel)]);
        engine.publish.modules_of_staged(&staged)
    };
    assert_eq!(modules_of(Some(own)), BTreeSet::from([id]));
    assert_eq!(modules_of(None), BTreeSet::from([id]));
    assert!(modules_of(Some(other)).is_empty());
}
