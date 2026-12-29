//! SPDX-License-Identifier: GPL-3.0-or-later
//! SPDX-FileCopyrightText: 2026 Denis Mingulov
//! A getter that was called more often than its answer was seen: a forked child
//! got a list that has no hooks.
use std::collections::BTreeMap;

use p11scope_ebpf_common::{
    CounterMode, DISCOVERY_KIND_FUNCTION_LIST_RETURN, DISCOVERY_KIND_INTERFACE_LIST_ELEMENT_RETURN,
    DiscoveryRecord, LATENCY_BUCKETS,
};

use super::{Engine, SelectionCoverageVerdict, observed_exec_record, selection_output_engines};
use crate::discovery::engine::telemetry::StandardExportFact;
use crate::metrics::{ArgumentReads, SlotReport};
use crate::plan::ModuleId;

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
    for name in ["C_GetFunctionList", "C_GetInterfaceList"] {
        let place = place_of(name, binding.file_offset);
        hook(&mut engine, name, binding.provider, place);
    }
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

fn hook(engine: &mut Engine, name: &str, library: ModuleId, place: u64) {
    let hooks = engine.inputs.hooks();
    let (symbol, abi) = (hooks.id(name).unwrap(), hooks.abi(name).unwrap());
    (engine.selection).note_getter_hook(symbol, abi, library, place);
}

fn answer(engine: &mut Engine, name: &str, kind: u8, elements: u8) {
    let symbol_id = engine.inputs.hooks().id(name).unwrap();
    for interface_index in 0..elements {
        engine.note_getter_answer(&DiscoveryRecord {
            kind,
            symbol_id,
            interface_index,
            ..observed_exec_record(1, 1)
        });
    }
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
            AbsentUncovered,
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
            "two libraries, one answer",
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
            AbsentUncovered,
        ),
        (
            "one asks for the size first",
            "C_GetInterfaceList",
            2,
            |engine, _| see_elements(engine),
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

/// Only a list that a program got has `C_GetInterface`, so nothing counts it. A
/// copy of a process can have called it, and nobody would know.
#[test]
fn a_getter_without_a_counter_uncovers_its_library_when_there_was_a_copy() {
    use SelectionCoverageVerdict::{AbsentCovered, AbsentUncovered};
    let getter = "C_GetInterface";
    for (has_copy, counter, expected) in [
        (false, None, AbsentCovered),
        (true, None, AbsentUncovered),
        (true, Some(0), AbsentCovered),
        // The function in a list is another one than the exported one.
        (true, Some(16), AbsentUncovered),
    ] {
        let (mut engine, library, place) = covered_library();
        engine.unseen.new_programs_are_held(1);
        if has_copy {
            engine.unseen.arrived(2, Some(10), None);
        }
        let rows: Vec<_> = (counter.iter())
            .map(|away| row(getter, Some(library), place + away, 0))
            .collect();
        let unseen = engine.unseen_answers(&rows);
        let verdict = engine.selection_coverage(library, &unseen);
        assert_eq!(verdict, Some(expected), "{has_copy} {counter:?}");
    }
    // Without a hook on it the export alone tells of the getter.
    for (fact, is_told) in [
        (StandardExportFact::Present, true),
        (StandardExportFact::Outside, true),
        (StandardExportFact::Absent, false),
    ] {
        let mut engine = Engine::empty();
        let library = ModuleId(7);
        let exports = &mut engine.publish.capture_facts.history.standard_exports;
        exports.insert(library, [fact].into());
        hook(&mut engine, "C_GetFunctionList", library, 0);
        assert!(engine.unseen_answers(&[]).is_empty());
        engine.unseen.new_programs_are_held(1);
        engine.unseen.arrived(2, Some(10), None);
        assert_eq!(!engine.unseen_answers(&[]).is_empty(), is_told, "{fact:?}");
        let counter = [row(getter, Some(library), 0, 0)];
        assert!(engine.unseen_answers(&counter).is_empty(), "{fact:?}");
    }
}

fn see(engine: &mut Engine, answered: bool) {
    let id = *engine.selection.bindings().keys().next().unwrap();
    engine.observe_selection(id, answered);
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
    answer(&mut engine, "FC_GetFunctionList", kind, 1);
    let rows = [of_table(theirs, 1), of_table(place, 0)];
    assert!(!engine.unseen_answers(&rows).is_empty(), "no hook is there");
    hook(&mut engine, "FC_GetFunctionList", library, theirs);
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
