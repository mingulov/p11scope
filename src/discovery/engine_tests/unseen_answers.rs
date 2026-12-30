//! SPDX-License-Identifier: GPL-3.0-or-later
//! SPDX-FileCopyrightText: 2026 Denis Mingulov
//! A getter that was called more often than its answer was seen: a forked child
//! got a list that has no hooks.
use std::collections::{BTreeMap, BTreeSet};

use p11scope_ebpf_common::{
    CounterMode, DISCOVERY_KIND_FUNCTION_LIST_RETURN, DISCOVERY_KIND_INTERFACE_LIST_ELEMENT_RETURN,
    DISCOVERY_KIND_INTERFACE_LIST_SIZE, DiscoveryRecord, LATENCY_BUCKETS,
};

use super::ScriptedSession;
use super::{Engine, SelectionCoverageVerdict, observed_exec_record, selection_output_engines};
use crate::discovery::engine::{
    DiscoveryRecordOutcome, PendingViewRetirements, QueuedDiscoveryRecord,
};
use crate::discovery::identity::PinnedObjectId;
use crate::metrics::{ArgumentReads, SlotReport};
use crate::plan::{AttachKey, ModuleId};

/// The counters are there since then, and the calls come later. Both are after
/// the start of the program that the engine looks at.
const COUNTED: u64 = u64::MAX / 2;
const CALLED: u64 = COUNTED + 1;

/// What was counted of one function, all with CKR_OK.
pub(crate) fn row(
    name: &str,
    module: Option<ModuleId>,
    file_offset: u64,
    calls: u64,
) -> SlotReport {
    SlotReport {
        names: vec![name.into()],
        aliased: false,
        semantic_authorized: false,
        argument_reads: ArgumentReads::Never,
        module,
        module_ambiguous: module.is_none(),
        module_unresolved: false,
        mode: CounterMode::Counts,
        calls,
        errors: 0,
        in_flight: 0,
        total_ns: 0,
        max_ns: 0,
        buckets: [0; LATENCY_BUCKETS],
        rv_counts: BTreeMap::new(),
        file_offset,
        target_object: None,
        ordinals: vec![],
        unnamed_reasons: vec![],
        internal_calls: 0,
    }
}

/// An engine whose hook on `C_GetInterface` covers its library, the library
/// and the place of the getter.
pub(crate) fn covered_library() -> (Engine, ModuleId, u64) {
    let (mut engine, _) = selection_output_engines();
    let binding = *engine.selection.bindings().values().next().unwrap();
    // The scenes have places of their own.
    engine.selection.getter_hooks.clear();
    for name in ["C_GetFunctionList", "C_GetInterfaceList"] {
        let place = place_of(name, binding.file_offset);
        hook(&mut engine, name, binding.provider, place);
    }
    let place = AttachKey {
        object: binding.object,
        file_offset: binding.file_offset,
    };
    engine.selection.counted_since.insert(place, COUNTED);
    (engine, binding.provider, binding.file_offset)
}

/// Where the library has the getter, with `C_GetInterface` at `place`.
pub(crate) fn place_of(name: &str, place: u64) -> u64 {
    match name {
        "C_GetFunctionList" => place + 256,
        "C_GetInterfaceList" => place + 512,
        _ => place,
    }
}

/// The hook of a getter, and its counter with it. A library that is not the one
/// of [`covered_library`] is mapped by the same program.
fn hook(engine: &mut Engine, name: &str, library: ModuleId, file_offset: u64) {
    let hooks = engine.inputs.hooks();
    let (symbol, abi) = (hooks.id(name).unwrap(), hooks.abi(name).unwrap());
    let binding = *engine.selection.bindings().values().next().unwrap();
    let object = if library == binding.provider {
        binding.object
    } else {
        let object = PinnedObjectId(library.0);
        let mut modules = engine.publish.modules.iter();
        let mut other = modules
            .find(|it| it.object == binding.object)
            .unwrap()
            .clone();
        other.object = object;
        engine.publish.modules.push(other);
        object
    };
    let place = AttachKey {
        object,
        file_offset,
    };
    (engine.selection).note_getter_hook(symbol, abi, library, place);
    engine.selection.counted_since.insert(place, COUNTED);
}

fn answer(engine: &mut Engine, name: &str, kind: u8, elements: u8) {
    answer_at(engine, name, kind, elements, CALLED);
}

fn answer_at(engine: &mut Engine, name: &str, kind: u8, elements: u8, at: u64) {
    let symbol_id = engine.inputs.hooks().id(name).unwrap();
    let pid = engine.view_table.views()[0].pid();
    for interface_index in 0..elements {
        let record = DiscoveryRecord {
            kind,
            symbol_id,
            interface_index,
            ..observed_exec_record(pid, at)
        };
        engine.note_getter_answer(&record, &ScriptedSession::default());
    }
}

fn size_question(engine: &mut Engine) {
    let symbol_id = engine.inputs.hooks().id("C_GetInterfaceList").unwrap();
    let pid = engine.view_table.views()[0].pid();
    let record = DiscoveryRecord {
        kind: DISCOVERY_KIND_INTERFACE_LIST_SIZE,
        symbol_id,
        ..observed_exec_record(pid, CALLED)
    };
    engine.note_size_question(&record, &ScriptedSession::default());
}

#[test]
fn a_counted_getter_call_without_a_seen_answer_uncovers_its_library() {
    use SelectionCoverageVerdict::{AbsentCovered, AbsentUncovered, Observed, ObservedUncovered};
    type Change = fn(&mut Engine, &mut Vec<SlotReport>);
    let scenes: &[(&str, &str, u64, Change, SelectionCoverageVerdict)] = &[
        ("no call", "C_GetInterface", 0, |_, _| {}, AbsentCovered),
        (
            "a child asked",
            "C_GetInterface",
            1,
            |_, _| {},
            AbsentUncovered,
        ),
        (
            "it was refused",
            "C_GetInterface",
            1,
            |_, rows| rows[0].errors = 1,
            AbsentCovered,
        ),
        (
            "it did not return",
            "C_GetInterface",
            0,
            |_, rows| rows[0].in_flight = 1,
            AbsentUncovered,
        ),
        (
            "asked from inside",
            "C_GetInterface",
            0,
            |_, rows| rows[0].internal_calls = 1,
            AbsentCovered,
        ),
        (
            "a child asked, and the hook saw a call from inside",
            "C_GetInterface",
            1,
            |engine, rows| {
                rows[0].internal_calls = 1;
                see(engine, true);
            },
            ObservedUncovered,
        ),
        (
            "whose is it",
            "C_GetInterface",
            1,
            |_, rows| rows[0].module = None,
            AbsentUncovered,
        ),
        (
            "another library",
            "C_GetInterface",
            1,
            |_, rows| rows[0].module = Some(ModuleId(9_999)),
            AbsentCovered,
        ),
        ("no getter", "C_GetInfo", 5, |_, _| {}, AbsentCovered),
        (
            "the hook saw it",
            "C_GetInterface",
            1,
            |engine, _| see(engine, true),
            Observed,
        ),
        (
            "the hook saw one of two",
            "C_GetInterface",
            2,
            |engine, _| see(engine, true),
            ObservedUncovered,
        ),
        (
            "the hook saw only a refusal",
            "C_GetInterface",
            1,
            |engine, _| see(engine, false),
            ObservedUncovered,
        ),
        (
            "another place of the getter",
            "C_GetInterface",
            1,
            |engine, rows| {
                see(engine, true);
                rows[0].file_offset += 16;
            },
            ObservedUncovered,
        ),
        (
            "a child got the old list",
            "C_GetFunctionList",
            1,
            |_, _| {},
            AbsentUncovered,
        ),
        (
            "the old list was seen",
            "C_GetFunctionList",
            1,
            |engine, _| {
                answer(
                    engine,
                    "C_GetFunctionList",
                    DISCOVERY_KIND_FUNCTION_LIST_RETURN,
                    1,
                )
            },
            AbsentCovered,
        ),
        (
            "another library has a call without an answer",
            "C_GetFunctionList",
            1,
            |engine, rows| {
                answer(
                    engine,
                    "C_GetFunctionList",
                    DISCOVERY_KIND_FUNCTION_LIST_RETURN,
                    1,
                );
                hook(engine, "C_GetFunctionList", ModuleId(9_999), 0);
                rows.push(row("C_GetFunctionList", Some(ModuleId(9_999)), 0, 1));
            },
            AbsentCovered,
        ),
        (
            "two libraries of one program, one answer",
            "C_GetFunctionList",
            1,
            |engine, rows| {
                hook(engine, "C_GetFunctionList", ModuleId(9_999), 0);
                rows.push(row("C_GetFunctionList", Some(ModuleId(9_999)), 0, 1));
                let kind = DISCOVERY_KIND_FUNCTION_LIST_RETURN;
                answer(engine, "C_GetFunctionList", kind, 1);
            },
            AbsentUncovered,
        ),
        (
            "two libraries of one program, one size question",
            "C_GetInterfaceList",
            1,
            |engine, rows| {
                let place = place_of("C_GetInterfaceList", 0);
                hook(engine, "C_GetInterfaceList", ModuleId(9_999), place);
                let other = row("C_GetInterfaceList", Some(ModuleId(9_999)), place, 1);
                rows.push(other);
                size_question(engine);
            },
            AbsentUncovered,
        ),
        (
            "another library has an answer more",
            "C_GetFunctionList",
            1,
            |engine, rows| {
                rows.push(row("C_GetFunctionList", Some(ModuleId(9_999)), 0, 1));
                hook(engine, "C_GetFunctionList", ModuleId(9_999), 0);
                engine.publish.modules.retain(|it| it.object.0 == 9_999);
                let kind = DISCOVERY_KIND_FUNCTION_LIST_RETURN;
                answer(engine, "C_GetFunctionList", kind, 1);
                answer(engine, "C_GetFunctionList", kind, 1);
            },
            AbsentUncovered,
        ),
        (
            "the parent asked before there was a counter, then a child",
            "C_GetInterface",
            1,
            |engine, _| see_at(engine, true, COUNTED - 1),
            ObservedUncovered,
        ),
        (
            "the same with the list of all",
            "C_GetInterfaceList",
            1,
            |engine, _| {
                let kind = DISCOVERY_KIND_INTERFACE_LIST_ELEMENT_RETURN;
                answer_at(engine, "C_GetInterfaceList", kind, 2, COUNTED - 1);
            },
            AbsentUncovered,
        ),
        (
            "a child that is a program by now asked for the size and the list",
            "C_GetInterfaceList",
            4,
            |engine, _| {
                see_elements(engine);
                engine.unseen.new_programs_are_held(1);
                engine.unseen.arrived(2, Some(10), None);
                engine.unseen.started(2, 20, true);
            },
            AbsentUncovered,
        ),
        (
            "one asks for the size first",
            "C_GetInterfaceList",
            2,
            |engine, _| {
                size_question(engine);
                see_elements(engine);
            },
            AbsentCovered,
        ),
        (
            "a copy asked too",
            "C_GetInterfaceList",
            2,
            |engine, _| {
                see_elements(engine);
                engine.unseen.new_programs_are_held(1);
                engine.unseen.arrived(2, Some(10), None);
            },
            AbsentUncovered,
        ),
        (
            "every list was seen beside a copy",
            "C_GetInterfaceList",
            1,
            |engine, rows| {
                see_elements(engine);
                let place = place_of("C_GetInterfaceList", 0);
                let at = rows[0].file_offset - place;
                rows.push(row("C_GetInterface", rows[0].module, at, 0));
                engine.unseen.new_programs_are_held(1);
                engine.unseen.arrived(2, Some(10), None);
            },
            AbsentCovered,
        ),
    ];
    for (scene, name, calls, change, expected) in scenes {
        let (mut engine, library, place) = covered_library();
        let mut rows = vec![row(name, Some(library), place_of(name, place), *calls)];
        change(&mut engine, &mut rows);
        let unseen = engine.unseen_answers(&rows);
        assert_eq!(
            engine.selection_coverage(library, &unseen),
            Some(*expected),
            "{scene}"
        );
    }
}

/// A program asks `C_GetInterfaceList` only for the size, once. NSS does
/// this at every start. Nothing is missing: a size question hands out no
/// list, so no call can go through an unseen one.
#[test]
fn size_only_once() {
    let (mut engine, library, place) = covered_library();
    let rows = [row(
        "C_GetInterfaceList",
        Some(library),
        place_of("C_GetInterfaceList", place),
        1,
    )];
    size_question(&mut engine);
    let unseen = engine.unseen_answers(&rows);
    assert_eq!(
        engine.selection_coverage(library, &unseen),
        Some(SelectionCoverageVerdict::AbsentCovered),
    );
}

/// A program asks for the size twice, then fetches the list. All three
/// calls are accounted for.
#[test]
fn size_twice_then_the_list() {
    let (mut engine, library, place) = covered_library();
    let rows = [row(
        "C_GetInterfaceList",
        Some(library),
        place_of("C_GetInterfaceList", place),
        3,
    )];
    size_question(&mut engine);
    size_question(&mut engine);
    see_elements(&mut engine);
    let unseen = engine.unseen_answers(&rows);
    assert_eq!(
        engine.selection_coverage(library, &unseen),
        Some(SelectionCoverageVerdict::AbsentCovered),
    );
}

/// A program asks for the size, then fetches the list: the normal pair.
#[test]
fn size_then_list() {
    let (mut engine, library, place) = covered_library();
    let rows = [row(
        "C_GetInterfaceList",
        Some(library),
        place_of("C_GetInterfaceList", place),
        2,
    )];
    size_question(&mut engine);
    see_elements(&mut engine);
    let unseen = engine.unseen_answers(&rows);
    assert_eq!(
        engine.selection_coverage(library, &unseen),
        Some(SelectionCoverageVerdict::AbsentCovered),
    );
}

/// A forked child asks only for the size. Its answer was not seen: getter
/// hooks belong to one process, and the child has none. Honest answer:
/// something may be missing. Completing this needs the child's own getter
/// hook, which is not built here.
#[test]
fn size_only_in_a_forked_child() {
    let (mut engine, library, place) = covered_library();
    let rows = [row(
        "C_GetInterfaceList",
        Some(library),
        place_of("C_GetInterfaceList", place),
        1,
    )];
    engine.unseen.new_programs_are_held(1);
    engine.unseen.arrived(2, Some(10), None);
    assert!(engine.unseen.copies_were_held());
    let unseen = engine.unseen_answers(&rows);
    assert_eq!(
        engine.selection_coverage(library, &unseen),
        Some(SelectionCoverageVerdict::AbsentUncovered),
    );
}

/// A forked child got another list than its parent, then started another
/// program. The child's list was not seen, so its calls have no hooks:
/// something may be missing. The child is no copy any more, so no guess
/// about size questions may complete this.
#[test]
fn forked_child_with_another_list_then_another_program() {
    let (mut engine, library, place) = covered_library();
    let rows = [row(
        "C_GetInterfaceList",
        Some(library),
        place_of("C_GetInterfaceList", place),
        2,
    )];
    let kind = DISCOVERY_KIND_INTERFACE_LIST_ELEMENT_RETURN;
    answer(&mut engine, "C_GetInterfaceList", kind, 1);
    engine.unseen.new_programs_are_held(1);
    engine.unseen.arrived(2, Some(10), None);
    engine.unseen.started(2, 20, true);
    assert!(!engine.unseen.copies_were_held());
    let unseen = engine.unseen_answers(&rows);
    assert_eq!(
        engine.selection_coverage(library, &unseen),
        Some(SelectionCoverageVerdict::AbsentUncovered),
    );
}

/// The parent fetched the list twice, the forked child asked size and list
/// and got another list, then started another program. The child's list
/// was not seen: something may be missing.
#[test]
fn parent_two_lists_child_size_and_list_then_another_program() {
    let (mut engine, library, place) = covered_library();
    let rows = [row(
        "C_GetInterfaceList",
        Some(library),
        place_of("C_GetInterfaceList", place),
        4,
    )];
    let kind = DISCOVERY_KIND_INTERFACE_LIST_ELEMENT_RETURN;
    answer(&mut engine, "C_GetInterfaceList", kind, 1);
    answer(&mut engine, "C_GetInterfaceList", kind, 1);
    engine.unseen.new_programs_are_held(1);
    engine.unseen.arrived(2, Some(10), None);
    engine.unseen.started(2, 20, true);
    assert!(!engine.unseen.copies_were_held());
    let unseen = engine.unseen_answers(&rows);
    assert_eq!(
        engine.selection_coverage(library, &unseen),
        Some(SelectionCoverageVerdict::AbsentUncovered),
    );
}

/// A call that the library refused needs no answer.
#[test]
fn refused_call() {
    let (engine, library, place) = covered_library();
    let mut rows = [row(
        "C_GetInterfaceList",
        Some(library),
        place_of("C_GetInterfaceList", place),
        1,
    )];
    rows[0].errors = 1;
    let unseen = engine.unseen_answers(&rows);
    assert_eq!(
        engine.selection_coverage(library, &unseen),
        Some(SelectionCoverageVerdict::AbsentCovered),
    );
}

/// A size question is counted for the libraries that can have been asked,
/// like an answer — but never as one. One asked before its calls were
/// counted is none.
#[test]
fn size_questions_are_counted_like_answers_but_never_as_one() {
    let (mut engine, _, _) = covered_library();
    let symbol_id = engine.inputs.hooks().id("C_GetInterfaceList").unwrap();
    let pid = engine.view_table.views()[0].pid();
    let mut asked = observed_exec_record(pid, CALLED);
    asked.kind = DISCOVERY_KIND_INTERFACE_LIST_SIZE;
    asked.symbol_id = symbol_id;
    let questions = |engine: &Engine| engine.selection.size_questions.values().sum::<u64>();
    engine.note_size_question(&asked, &ScriptedSession::default());
    assert_eq!(questions(&engine), 1);
    assert!(engine.selection.answers.is_empty());
    let mut early = asked;
    early.hook_ts_ns = COUNTED - 1;
    engine.note_size_question(&early, &ScriptedSession::default());
    assert_eq!(questions(&engine), 1);
    let mut list = asked;
    list.kind = DISCOVERY_KIND_INTERFACE_LIST_ELEMENT_RETURN;
    engine.note_size_question(&list, &ScriptedSession::default());
    assert_eq!(questions(&engine), 1);
}

/// A call with too small a buffer is refused, then asked again with room:
/// the refusal needs no answer, the retry got its list.
#[test]
fn buffer_too_small_then_again() {
    let (mut engine, library, place) = covered_library();
    let mut rows = [row(
        "C_GetInterfaceList",
        Some(library),
        place_of("C_GetInterfaceList", place),
        2,
    )];
    rows[0].errors = 1;
    see_elements(&mut engine);
    let unseen = engine.unseen_answers(&rows);
    assert_eq!(
        engine.selection_coverage(library, &unseen),
        Some(SelectionCoverageVerdict::AbsentCovered),
    );
}

fn see(engine: &mut Engine, answered: bool) {
    see_at(engine, answered, CALLED);
}

fn see_at(engine: &mut Engine, answered: bool, at: u64) {
    let id = *engine.selection.bindings().keys().next().unwrap();
    engine.observe_selection(id, at, answered);
}

/// One call that gave two interfaces.
fn see_elements(engine: &mut Engine) {
    let kind = DISCOVERY_KIND_INTERFACE_LIST_ELEMENT_RETURN;
    answer(engine, "C_GetInterfaceList", kind, 2);
}

/// Without `C_GetInterface` a library has no such hook, and is named only for
/// an answer that was not seen.
#[test]
fn a_library_without_an_interface_getter_is_named_for_an_unseen_answer() {
    let (mut engine, _, _) = covered_library();
    let library = ModuleId(9_999);
    let rows = [row("C_GetFunctionList", Some(library), 0, 1)];
    // Its file alone is known: no program was looked at that had a hook.
    assert!(engine.unseen_answers(&rows).is_empty());
    hook(&mut engine, "C_GetFunctionList", library, 0);
    let unseen = engine.unseen_answers(&rows);
    let uncovered = Some(SelectionCoverageVerdict::AbsentUncovered);
    assert_eq!(engine.selection_coverage(library, &unseen), uncovered);
    assert_eq!(
        engine.selection_coverage(library, &Default::default()),
        None
    );
}

/// A table calls the getter by its standard name, and the library exports it
/// under another one: the hook at the place of the row counts, not the name.
#[test]
fn a_getter_is_known_by_its_place() {
    let (mut engine, library, place) = covered_library();
    let place = place_of("C_GetFunctionList", place);
    let theirs = place + 16;
    let of_table = |place, calls| row("C_GetFunctionList", Some(library), place, calls);
    let kind = DISCOVERY_KIND_FUNCTION_LIST_RETURN;
    let rows = [of_table(theirs, 1), of_table(place, 0)];
    assert!(!engine.unseen_answers(&rows).is_empty(), "no hook is there");
    hook(&mut engine, "FC_GetFunctionList", library, theirs);
    answer(&mut engine, "FC_GetFunctionList", kind, 1);
    assert!(engine.unseen_answers(&rows).is_empty());
    assert!(!engine.unseen_answers(&[of_table(theirs, 2)]).is_empty());
    // The answer of one says nothing about the function of the other.
    assert!(!engine.unseen_answers(&[of_table(place, 1)]).is_empty());
}

/// Two names of one function have a hook each or one together.
#[test]
fn a_getter_with_two_names_needs_the_hook_of_one() {
    let (mut engine, library, place) = covered_library();
    let place = place_of("C_GetFunctionList", place);
    hook(&mut engine, "NSC_GetFunctionList", library, place);
    let mut both = row("C_GetFunctionList", Some(library), place, 1);
    both.names.push("NSC_GetFunctionList".into());
    assert!(
        !engine
            .unseen_answers(std::slice::from_ref(&both))
            .is_empty()
    );
    let kind = DISCOVERY_KIND_FUNCTION_LIST_RETURN;
    answer(&mut engine, "NSC_GetFunctionList", kind, 1);
    assert!(engine.unseen_answers(&[both]).is_empty());
}

/// The record of a size question reaches the count through the dispatch of
/// the records of the kernel, and is no loss.
#[test]
fn a_dispatched_size_question_is_counted_and_is_no_loss() {
    let (mut engine, _, _) = covered_library();
    let mut record = observed_exec_record(engine.view_table.views()[0].pid(), CALLED);
    record.kind = DISCOVERY_KIND_INTERFACE_LIST_SIZE;
    record.symbol_id = engine.inputs.hooks().id("C_GetInterfaceList").unwrap();
    let outcome = engine
        .dispatch_discovery_record(
            QueuedDiscoveryRecord {
                record,
                terminal_owner: None,
                terminal_exports: Vec::new(),
            },
            &mut ScriptedSession::default(),
            &mut true,
            &mut PendingViewRetirements::new(),
            &mut BTreeSet::new(),
            &mut Vec::new(),
        )
        .unwrap();
    assert!(matches!(outcome, DiscoveryRecordOutcome::Applied { .. }));
    assert_eq!(engine.selection.size_questions.values().sum::<u64>(), 1);
    let skips = &engine.publish.counters.object_skips;
    assert!(
        (skips.iter()).all(|skip| skip.subject != "live discovery record"),
        "no loss: {skips:?}"
    );
}
