//! SPDX-License-Identifier: GPL-3.0-or-later
//! SPDX-FileCopyrightText: 2026 Denis Mingulov
//!
//! The answers of getters that p11scope did not see. A call is counted in every
//! process, but only the hooks of a process that p11scope looked at see which
//! list it got. A forked child has none of its own, so a list that it alone got
//! has no hooks, and the calls through it are missing.

use std::collections::{BTreeMap, BTreeSet};

use p11scope_ebpf_common::{
    DISCOVERY_KIND_FUNCTION_LIST_RETURN, DISCOVERY_KIND_INTERFACE_LIST_ELEMENT_RETURN,
    DISCOVERY_KIND_INTERFACE_LIST_SIZE, DiscoveryRecord,
};

use super::{SelectionBindingFact, SelectionState};
use crate::discovery::engine::{Engine, EngineSession};
use crate::discovery::hooks::HookAbi;
use crate::metrics::SlotReport;
use crate::plan::{AttachKey, ModuleId};

/// The libraries with a getter that was called more often than its answer was
/// seen.
#[derive(Debug, Default)]
pub(crate) struct UnseenAnswers {
    libraries: BTreeSet<ModuleId>,
    /// One is of a row that no single library owns: it can be any.
    of_any: bool,
}

impl UnseenAnswers {
    pub(crate) fn is_empty(&self) -> bool {
        self.libraries.is_empty() && !self.of_any
    }

    #[cfg(test)]
    pub(in crate::discovery::engine) fn note_for_test(&mut self, library: ModuleId) {
        self.libraries.insert(library);
    }

    pub(super) fn libraries(&self) -> impl Iterator<Item = ModuleId> + '_ {
        self.libraries.iter().copied()
    }

    /// Whether one is of this library.
    pub(super) fn name(&self, library: ModuleId) -> bool {
        self.libraries.contains(&library)
    }

    /// Whether one can be of this library.
    pub(super) fn concern(&self, library: ModuleId) -> bool {
        self.of_any || self.name(library)
    }
}

/// The calls of programs that gave a list, or can have given one: a call that
/// did not return does not say how it ended.
fn given_to_programs(row: &SlotReport) -> u64 {
    (row.calls.saturating_sub(row.errors)).saturating_add(row.in_flight)
}

/// These and the calls from inside of the library. A hook does not tell the two
/// apart, so both are compared with what it saw.
fn handed_out(row: &SlotReport) -> u64 {
    given_to_programs(row).saturating_add(row.internal_calls)
}

/// The hooks of one name that hands out lists, at every place that has it.
#[derive(Debug)]
pub(in crate::discovery::engine) struct GetterHook {
    abi: HookAbi,
    places: BTreeSet<(ModuleId, AttachKey)>,
}

impl GetterHook {
    fn is_at(&self, row: &SlotReport) -> bool {
        (self.places.iter()).any(|(library, at)| {
            at.file_offset == row.file_offset && row.module.is_none_or(|it| it == *library)
        })
    }
}

/// How many lists the hooks of each name saw being handed out, by the libraries
/// that can have done it: a record names the program and the getter, not the
/// library.
pub(in crate::discovery::engine) type Answers = BTreeMap<(u32, BTreeSet<ModuleId>), u64>;

/// How many size questions the hooks of each name saw, by the libraries that
/// can have been asked: counted like [`Answers`], but a size question hands
/// out no list.
pub(in crate::discovery::engine) type SizeQuestions = BTreeMap<(u32, BTreeSet<ModuleId>), u64>;

impl SelectionState {
    /// The hook of a getter is set here. The name of the row that counts the
    /// calls can be another one: a table calls each function by its standard
    /// name.
    pub(in crate::discovery::engine) fn note_getter_hook(
        &mut self,
        symbol: u32,
        abi: HookAbi,
        library: ModuleId,
        place: AttachKey,
    ) {
        let hook = self.getter_hooks.entry(symbol).or_insert(GetterHook {
            abi,
            places: BTreeSet::new(),
        });
        hook.places.insert((library, place));
    }

    /// Learns since when the calls at `place` are counted, if they are.
    pub(in crate::discovery::engine) fn note_counter(
        &mut self,
        place: AttachKey,
        session: &dyn EngineSession,
    ) {
        if let Some((_, since)) = session.key_first_attach(place) {
            self.counted_since.entry(place).or_insert(since);
        }
    }

    /// Whether a call that returned at `at` is among the counted ones. An
    /// answer of one that is not must not stand for another call.
    fn was_counted(&self, place: &AttachKey, at: u64) -> bool {
        (self.counted_since.get(place)).is_some_and(|since| *since <= at)
    }

    /// The hook of a binding saw a call return with an interface.
    pub(super) fn note_interface(&mut self, binding: u64, at: u64) {
        let Some(place) = self.selection_bindings.get(&binding).map(place_of) else {
            return;
        };
        if self.was_counted(&place, at)
            && let Some(binding) = self.selection_bindings.get_mut(&binding)
        {
            binding.answers = binding.answers.saturating_add(1);
        }
    }

    /// The libraries of which the seen lists and size questions of `library`
    /// cannot be told apart.
    fn told_together(&self, symbol: u32, library: ModuleId) -> BTreeSet<ModuleId> {
        let mut together = BTreeSet::from([library]);
        loop {
            let before = together.len();
            for (_, libraries) in self
                .answers
                .keys()
                .chain(self.size_questions.keys())
                .filter(|(it, _)| *it == symbol)
            {
                if !libraries.is_disjoint(&together) {
                    together.extend(libraries);
                }
            }
            if together.len() == before {
                return together;
            }
        }
    }
}

fn place_of(binding: &SelectionBindingFact) -> AttachKey {
    AttachKey {
        object: binding.object,
        file_offset: binding.file_offset,
    }
}

impl Engine {
    /// A record of `C_GetFunctionList` or `C_GetInterfaceList`. The latter
    /// makes one for each element.
    pub(in crate::discovery::engine) fn note_getter_answer(
        &mut self,
        record: &DiscoveryRecord,
        session: &dyn EngineSession,
    ) {
        if !matches!(
            record.kind,
            DISCOVERY_KIND_FUNCTION_LIST_RETURN | DISCOVERY_KIND_INTERFACE_LIST_ELEMENT_RETURN
        ) || record.interface_index != 0
        {
            return;
        }
        if let Some(key) = self.attribute_getter_call(record, session) {
            let seen = self.selection.answers.entry(key).or_default();
            *seen = seen.saturating_add(1);
        }
    }

    /// A call that only asked for the size of the list. Counted like an
    /// answer, but it hands out no list.
    pub(in crate::discovery::engine) fn note_size_question(
        &mut self,
        record: &DiscoveryRecord,
        session: &dyn EngineSession,
    ) {
        if record.kind != DISCOVERY_KIND_INTERFACE_LIST_SIZE {
            return;
        }
        if let Some(key) = self.attribute_getter_call(record, session) {
            let asked = self.selection.size_questions.entry(key).or_default();
            *asked = asked.saturating_add(1);
        }
    }

    /// Which libraries a getter record can come from: the symbol it names,
    /// and the libraries with a hook of it that the calling program maps.
    /// Only when every one of those already counts its calls, so that an
    /// answer of an uncounted call never stands for a counted one.
    fn attribute_getter_call(
        &mut self,
        record: &DiscoveryRecord,
        session: &dyn EngineSession,
    ) -> Option<(u32, BTreeSet<ModuleId>)> {
        let at = record.hook_ts_ns;
        let pid = (record.pid_tgid >> 32) as u32;
        let position = self.view_table.position_for(pid, at)?;
        let view = self.view_table.views()[position].id();
        let modules = self.publish.modules().iter();
        let mapped: BTreeSet<_> = modules
            .filter(|module| module.scanned.view == view)
            .map(|module| module.object)
            .collect();
        let hook = self.selection.getter_hooks.get(&record.symbol_id)?;
        let can_be: Vec<_> = (hook.places.iter().copied())
            .filter(|(_, place)| mapped.contains(&place.object))
            .collect();
        for (_, place) in &can_be {
            self.selection.note_counter(*place, session);
        }
        let all_counted = (can_be.iter()).all(|(_, place)| self.selection.was_counted(place, at));
        if all_counted && !can_be.is_empty() {
            let libraries = can_be.into_iter().map(|(library, _)| library).collect();
            Some((record.symbol_id, libraries))
        } else {
            None
        }
    }

    /// Compares the counted calls of the getters with the answers that were
    /// seen, the same way for every command. A getter's calls are its seen
    /// lists, its seen size questions and its refused calls: nothing is
    /// missing then, and anything above that may be missing. Only for a
    /// library that p11scope looked at in a program: one that it knows from
    /// its file alone has no hook on a getter that could have seen anything.
    pub(crate) fn unseen_answers(&self, counted: &[SlotReport]) -> UnseenAnswers {
        let looked_at = self.libraries_with_hooked_getters();
        let mut unseen = UnseenAnswers::default();
        let counted: Vec<_> = (counted.iter())
            .filter(|row| handed_out(row) > 0)
            .filter(|row| match row.module {
                Some(library) => looked_at.contains(&library),
                None => !looked_at.is_empty(),
            })
            .collect();
        // What a library asks itself for goes to a program only through the call
        // that the program made, and that one is compared too.
        for row in (counted.iter()).filter(|row| given_to_programs(row) > 0) {
            if self.is_answer_missing(row, &counted) {
                match row.module {
                    Some(library) => _ = unseen.libraries.insert(library),
                    None => unseen.of_any = true,
                }
            }
        }
        unseen
    }

    fn libraries_with_hooked_getters(&self) -> BTreeSet<ModuleId> {
        let hooks = self.selection.getter_hooks.values();
        let bindings = self.selection.bindings().values();
        (hooks.flat_map(|hook| hook.places.iter().map(|(library, _)| *library)))
            .chain(bindings.map(|binding| binding.provider))
            .collect()
    }

    /// The getters that can have seen the calls of this row: those with a hook at
    /// its place, else those of its names.
    fn getters_of(&self, row: &SlotReport) -> Vec<(u32, HookAbi)> {
        let at_place: Vec<_> = (self.selection.getter_hooks.iter())
            .filter(|(_, hook)| hook.is_at(row))
            .map(|(symbol, hook)| (*symbol, hook.abi))
            .collect();
        if !at_place.is_empty() {
            return at_place;
        }
        let hooks = self.inputs.hooks();
        (row.names.iter())
            .filter_map(|name| Some((hooks.id(name)?, hooks.abi(name)?)))
            .collect()
    }

    /// One function can have several of the names; the hook of one is enough.
    fn is_answer_missing(&self, row: &SlotReport, counted: &[&SlotReport]) -> bool {
        let getters = self.getters_of(row);
        !getters.is_empty()
            && getters.into_iter().all(|getter| match getter.1 {
                HookAbi::Interface => handed_out(row) > self.seen_at_bindings(row),
                HookAbi::FunctionList | HookAbi::InterfaceList => {
                    let (calls, seen, asked) = self.lists_of(row.module, getter, counted);
                    // `calls` already leaves out what the library refused; a
                    // size question hands out no list either.
                    calls > seen.saturating_add(asked)
                }
            })
    }

    /// The counted calls of a getter beside what its hooks saw of them: the
    /// lists handed out and the size questions asked, in the library and in
    /// those that are not told apart from it.
    fn lists_of(
        &self,
        library: Option<ModuleId>,
        getter: (u32, HookAbi),
        counted: &[&SlotReport],
    ) -> (u64, u64, u64) {
        let together = library.map(|it| self.selection.told_together(getter.0, it));
        let is_in = |it: &ModuleId| together.as_ref().is_none_or(|all| all.contains(it));
        let calls = (counted.iter())
            .filter(|row| row.module.as_ref().is_none_or(is_in))
            .filter(|row| self.getters_of(row).contains(&getter))
            .map(|row| handed_out(row));
        let seen = Self::counted_for(&self.selection.answers, getter.0, is_in);
        let asked = Self::counted_for(&self.selection.size_questions, getter.0, is_in);
        (calls.sum(), seen, asked)
    }

    /// How many of one store of hook counts belong to `symbol` and touch the
    /// libraries that are not told apart.
    fn counted_for(
        counts: &BTreeMap<(u32, BTreeSet<ModuleId>), u64>,
        symbol: u32,
        is_in: impl Fn(&ModuleId) -> bool,
    ) -> u64 {
        (counts.iter())
            .filter(|((seen, all), _)| *seen == symbol && all.iter().any(&is_in))
            .map(|(_, count)| *count)
            .sum()
    }

    fn seen_at_bindings(&self, row: &SlotReport) -> u64 {
        (self.selection.bindings().values())
            .filter(|binding| binding.file_offset == row.file_offset)
            .filter(|binding| row.module.is_none_or(|library| library == binding.provider))
            .map(|binding| binding.answers)
            .sum()
    }
}
