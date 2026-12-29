//! SPDX-License-Identifier: GPL-3.0-or-later
//! SPDX-FileCopyrightText: 2026 Denis Mingulov
//!
//! The answers of getters that p11scope did not see. A call is counted in every
//! process, but only the hooks of a process that p11scope looked at see which
//! list it got. A forked child has none of its own, so a list that it alone got
//! has no hooks, and the calls through it are missing.

use std::collections::BTreeSet;

use p11scope_ebpf_common::DiscoveryRecord;

use super::SelectionState;
use crate::discovery::engine::Engine;
use crate::discovery::engine::telemetry::StandardExportFact;
use crate::discovery::hooks::HookAbi;
use crate::metrics::SlotReport;
use crate::plan::ModuleId;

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

/// The calls that gave a list, or can have given one: a call that did not
/// return and one from inside of the library do not say how they ended.
fn handed_out(row: &SlotReport) -> u64 {
    (row.calls.saturating_sub(row.errors))
        .saturating_add(row.in_flight)
        .saturating_add(row.internal_calls)
}

/// The hooks of one name that hands out lists, at every place that has it.
#[derive(Debug)]
pub(in crate::discovery::engine) struct GetterHook {
    abi: HookAbi,
    places: BTreeSet<(ModuleId, u64)>,
}

impl GetterHook {
    fn is_at(&self, row: &SlotReport) -> bool {
        (self.places.iter()).any(|(library, at)| {
            *at == row.file_offset && row.module.is_none_or(|it| it == *library)
        })
    }
}

impl SelectionState {
    /// The hook of a getter is set here. The name of the row that counts the
    /// calls can be another one: a table calls each function by its standard
    /// name.
    pub(in crate::discovery::engine) fn note_getter_hook(
        &mut self,
        symbol: u32,
        abi: HookAbi,
        library: ModuleId,
        file_offset: u64,
    ) {
        let hook = self.getter_hooks.entry(symbol).or_insert(GetterHook {
            abi,
            places: BTreeSet::new(),
        });
        hook.places.insert((library, file_offset));
    }

    /// The hook of a getter saw one list being handed out.
    fn note_answer(&mut self, symbol: u32) {
        let seen = self.answers.entry(symbol).or_default();
        *seen = seen.saturating_add(1);
    }
}

impl Engine {
    /// A record of `C_GetFunctionList` or `C_GetInterfaceList`. The latter
    /// makes one for each element.
    pub(in crate::discovery::engine) fn note_getter_answer(&mut self, record: &DiscoveryRecord) {
        if record.interface_index == 0 {
            self.selection.note_answer(record.symbol_id);
        }
    }

    /// Compares the counted calls of the getters with the answers that were
    /// seen, the same way for every command. Only for a library that p11scope
    /// looked at in a program: one that it knows from its file alone has no hook
    /// on a getter that could have seen anything.
    pub(crate) fn unseen_answers(&self, counted: &[SlotReport]) -> UnseenAnswers {
        let looked_at = self.libraries_with_hooked_getters();
        let mut unseen = UnseenAnswers::default();
        let counted: Vec<_> = (counted.iter())
            .filter(|row| match row.module {
                Some(library) => looked_at.contains(&library),
                None => !looked_at.is_empty(),
            })
            .collect();
        for row in counted.iter().filter(|row| handed_out(row) > 0) {
            if self.is_answer_missing(row, &counted) {
                match row.module {
                    Some(library) => _ = unseen.libraries.insert(library),
                    None => unseen.of_any = true,
                }
            }
        }
        if self.unseen.copies_were_held() {
            let uncounted = self.uncounted_getters(&counted);
            let uncounted = uncounted.filter(|library| looked_at.contains(library));
            unseen.libraries.extend(uncounted);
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

    /// The libraries whose `C_GetInterface` has no counter: it is exported, but
    /// no list that p11scope knows has it. A call by a copy of a process leaves
    /// no trace then.
    fn uncounted_getters<'a>(
        &'a self,
        counted: &'a [&SlotReport],
    ) -> impl Iterator<Item = ModuleId> + 'a {
        let hooked = (self.selection.bindings().values())
            .map(|binding| (binding.provider, Some(binding.file_offset)));
        // The metrics modes have no such hooks.
        let exported = self
            .publish
            .capture_facts()
            .visible_history()
            .standard_exports
            .iter()
            .filter(|(_, facts)| facts.iter().any(|it| *it != StandardExportFact::Absent))
            .map(|(library, _)| (*library, None));
        let has_counter = |library: ModuleId, place: Option<u64>| {
            counted.iter().any(|row| {
                row.module.is_none_or(|it| it == library)
                    && match place {
                        Some(place) => row.file_offset == place,
                        None => row.names.iter().any(|name| name == "C_GetInterface"),
                    }
            })
        };
        (hooked.chain(exported))
            .filter(move |(library, place)| !has_counter(*library, *place))
            .map(|(library, _)| library)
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
                // A call that only asks for the size counts too and is not told
                // apart. In a process that p11scope looked at it is one.
                HookAbi::InterfaceList if !self.unseen.copies_were_held() => false,
                HookAbi::FunctionList | HookAbi::InterfaceList => {
                    let rows = counted.iter().filter(|row| handed_out(row) > 0);
                    let rows = rows.filter(|row| self.getters_of(row).contains(&getter));
                    let seen = self.selection.answers.get(&getter.0).copied();
                    rows.map(|row| handed_out(row)).sum::<u64>() > seen.unwrap_or(0)
                }
            })
    }

    fn seen_at_bindings(&self, row: &SlotReport) -> u64 {
        (self.selection.bindings().values())
            .filter(|binding| binding.file_offset == row.file_offset)
            .filter(|binding| row.module.is_none_or(|library| library == binding.provider))
            .map(|binding| binding.answers)
            .sum()
    }
}
