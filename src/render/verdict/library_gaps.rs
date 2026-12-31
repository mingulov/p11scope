//! SPDX-License-Identifier: GPL-3.0-or-later
//! SPDX-FileCopyrightText: 2026 Denis Mingulov
//! The rows that name a library whose calls may be missing because a function
//! of it is not hooked. The plan's own rows are about libraries it refused or
//! cut down; a library it never got the functions of has no other row by name.

use super::*;
use crate::plan;
use crate::render::completeness::{Cause, EarlyUse, early_calls_sentence};
use crate::report_reasons::{LEARNED_FIRST_RUN_REASON, LOADER_ON_OVERLAY_REASON};
use p11scope_file_functions::{
    FIELDS_3_0, INTERFACE_GETTER_NAMES, OLD_FIELDS, function_names, getter_kind,
};
use std::collections::{BTreeMap, BTreeSet};

/// How each of these rows starts.
const MAY_BE_MISSING: &str = "calls may be missing: ";
/// No scan of the capture found a function table in the file.
const TABLE_UNKNOWN: &str = "calls may be missing: its function table was not identified";
/// A look that ran out of time while proving the file: the census below
/// names the library, so the operator sees which look at which file gave
/// no answer.
const CENSUS_TIMEOUT: &str =
    "calls may be missing: the file-descriptor census timed out while proving this file";
/// No function table was found in the file, and what it exports is no PKCS#11
/// function at all, only the ones a program asks for the table with.
const ONLY_TABLE_GETTERS: &str = "calls may be missing: no function table was found in it, \
                                  and only the functions that hand the table out are hooked";

/// The file offers interfaces, and what they hand out was not found in it.
const NO_INTERFACE_TABLE: &str = "calls may be missing: it hands out interfaces, and no 3.x \
                                  function table was found in it";
/// The program asked for the table and called nothing else here: the table
/// it got may be one without hooks.
const ONLY_GETTERS_CALLED: &str =
    "calls may be missing: only the functions that hand its table out were called";

/// Whether a `modules_skipped` row leaves some functions of its file watched.
pub(in crate::render) fn is_partly_watched(reason: &str) -> bool {
    crate::plan::is_partial_coverage(reason)
        || reason == crate::discovery::engine::module_only::MODULE_ONLY_UNPROVEN_REASON
        || (reason.starts_with(MAY_BE_MISSING)
            && reason != TABLE_UNKNOWN
            && reason != ONLY_TABLE_GETTERS)
}

/// Whether a row says what may be lost in its own words, about the file rather
/// than one refused copy of it.
pub(in crate::render) fn says_what_may_be_missing(reason: &str) -> bool {
    reason.starts_with(MAY_BE_MISSING)
        || reason == crate::discovery::engine::module_only::MODULE_ONLY_UNPROVEN_REASON
}

/// The sentence about calls before the hooks of a `run`, `profile`, `trace` or
/// `metrics` report.
pub(crate) fn early_calls_line(ev: &Evidence) -> Option<String> {
    early_calls_sentence(&early_causes(ev))
}

/// What the report says about calls before the hooks, with the libraries.
pub(crate) fn early_causes(ev: &Evidence) -> Vec<Cause> {
    let named = |early: EarlyUse, cause: fn(Vec<String>) -> Cause| {
        let modules = ev.discovery.modules.iter();
        let paths: Vec<String> = modules
            .filter(|module| module.early_use == early)
            .map(|module| module.path.clone())
            .collect();
        (!paths.is_empty()).then(|| cause(paths))
    };
    [
        named(EarlyUse::BeforeWatch, Cause::MappedBeforeWatch),
        named(EarlyUse::MaybeBeforeWatch, Cause::MaybeBeforeWatch),
        named(EarlyUse::BeforeHooks, Cause::UsedBeforeHooks),
    ]
    .into_iter()
    .flatten()
    .collect()
}

/// The way out for calls of children that `--pause never` let go by. Said only
/// when the capture saw a process it may have missed calls of, or a library
/// learned after its first use.
pub(crate) fn unheld_children_line(ev: &Evidence) -> Option<&'static str> {
    let missed = ev.pid_descendant_gaps() > 0
        || ev
            .skipped
            .iter()
            .any(|row| row.name == LEARNED_SKIP_SUBJECT && row.reason == LEARNED_FIRST_RUN_REASON);
    (ev.facts.members_not_held && missed).then_some(
        "--pause never held no child process while its hooks were set; --pause auto holds them.",
    )
}

pub(crate) fn joined_names(mut paths: Vec<&str>) -> Option<String> {
    paths.sort_unstable();
    paths.dedup();
    let more = paths.len().saturating_sub(3);
    paths.truncate(3);
    let names = escape_controls(&paths.join(", ")).into_owned();
    (!paths.is_empty()).then(|| {
        let more = match more {
            0 => String::new(),
            more => format!(", and {more} more"),
        };
        format!("{names}{more}")
    })
}

/// Ends the row of a library whose functions got no hooks because of the kernel.
const SAFELY: &str = "could not be hooked safely on this kernel";

/// The first line after the title where hooks were left out because this kernel could
/// crash: without it a report with few calls or none looks as if none had been made.
/// Without the hook in the loader most calls are still counted, so that alone is said
/// here only when there are none.
pub(crate) fn out_of_reach_line(ev: &Evidence, calls: u64) -> Option<String> {
    let rows = ev.discovery.modules_skipped.iter();
    let names = joined_names(
        rows.filter(|row| row.reason.ends_with(SAFELY))
            .map(|row| row.name.as_str())
            .collect(),
    );
    let refusal = scopekit_uprobe_multi::UnsafeToClose.to_string();
    let is_refused = |it: &String| it.contains(&refusal);
    let loader = |it: &SkippedOut| it.reason == LOADER_ON_OVERLAY_REASON;
    match names {
        Some(names) => Some(out_of_reach_advice(&names)),
        None if ev.attach_failures.iter().any(is_refused) => Some(out_of_reach_advice("a library")),
        None if calls == 0 && ev.skipped.iter().any(loader) => {
            Some(out_of_reach_advice("the program loader"))
        }
        None => None,
    }
}

pub(crate) const OUT_OF_REACH_START: &str = "CALLS CAN BE MISSING: ";

/// `names` are ready to be printed.
pub(crate) fn out_of_reach_advice(names: &str) -> String {
    format!(
        "{OUT_OF_REACH_START}no hooks in {names}: it is on an overlay, its file below was not \
         found, and on this kernel such hooks can crash the machine. Run p11scope as root; if \
         it does, use --pid or --attach-backend singles."
    )
}

/// Appends to `discovery.modules_skipped` one row for each library of the
/// capture that has functions nothing is hooked on. `skips` are the discovery
/// losses, whose subject is a library's path where no table was found in it.
pub(crate) fn add_library_gaps<'a>(
    discovery: &mut DiscoveryEvidence,
    plan: &plan::AttachPlan,
    module_only: bool,
    skips: impl IntoIterator<Item = &'a Skipped>,
    attach_failures: &[(u32, String)],
    reports: &[crate::metrics::SlotReport],
) {
    let mut rows: BTreeSet<(String, String)> = BTreeSet::new();
    let has_table = |path: &str| {
        plan.modules
            .iter()
            .any(|module| module.path == path && module.tables.iter().any(|t| t.entries > 0))
    };
    for skip in skips {
        if crate::discovery::scan::names_unknown_tables(&skip.reason) && !has_table(&skip.subject) {
            rows.insert((skip.subject.clone(), TABLE_UNKNOWN.into()));
        }
        if skip.subject.starts_with('/')
            && crate::discovery::overlay_witness::names_census_timeout(&skip.reason)
        {
            rows.insert((skip.subject.clone(), CENSUS_TIMEOUT.into()));
        }
    }
    let mut hooked: BTreeMap<plan::ModuleId, BTreeSet<&str>> = BTreeMap::new();
    let mut failed: BTreeMap<plan::ModuleId, BTreeSet<u32>> = BTreeMap::new();
    let refusal = scopekit_uprobe_multi::UnsafeToClose.to_string();
    let mut unsafe_ones: BTreeSet<plan::ModuleId> = BTreeSet::new();
    for slot in &plan.slots {
        let is_unsafe = |(at, why): &(u32, String)| *at == slot.index && why.contains(&refusal);
        if attach_failures.iter().any(is_unsafe) {
            unsafe_ones.extend(&slot.module_ids);
        }
        let refused = attach_failures.iter().any(|(at, _)| *at == slot.index);
        for &module in &slot.module_ids {
            if refused {
                failed.entry(module).or_default().insert(slot.index);
            } else {
                hooked
                    .entry(module)
                    .or_default()
                    .extend(slot.names.iter().map(String::as_str));
            }
        }
    }
    for module in &plan.modules {
        let names = hooked.remove(&module.id).unwrap_or_default();
        // What the file has, whether or not a probe on it was accepted.
        let exported: BTreeSet<&str> = plan
            .slots
            .iter()
            .filter(|slot| slot.module_ids.contains(&module.id))
            .flat_map(|slot| slot.names.iter().map(String::as_str))
            .chain(
                (module.skipped.iter())
                    .filter(|skip| skip.reason != "null pointer")
                    .map(|skip| skip.subject.as_str()),
            )
            .collect();
        // A table entry that no probe could reach, unless another entry
        // brought a probe to the same function.
        let unreachable = (module.skipped.iter())
            .filter(|skip| skip.reason != "null pointer")
            .filter(|skip| crate::kinds::function_id(&skip.subject).is_some())
            .filter(|skip| !names.contains(skip.subject.as_str()))
            .map(|skip| skip.subject.as_str())
            .collect::<BTreeSet<_>>()
            .len();
        let lost = unreachable + failed.get(&module.id).map_or(0, BTreeSet::len);
        if lost > 0 {
            let what = if lost == 1 {
                "1 function of it".to_string()
            } else {
                format!("{lost} of its functions")
            };
            let refused = match unsafe_ones.contains(&module.id) {
                true => SAFELY,
                false => "could not be hooked",
            };
            rows.insert((
                module.path.clone(),
                format!("{MAY_BE_MISSING}{what} {refused}"),
            ));
        }
        // A table that leads into another library names it at the file,
        // once per library set: the count above keeps no names. Only
        // functions with no hook count, so a process that completes the
        // table takes the row away again.
        let foreign: BTreeSet<&str> = (module.skipped.iter())
            .filter(|skip| !names.contains(skip.subject.as_str()))
            .filter(|skip| crate::discovery::scan::is_another_library_reason(&skip.reason))
            .map(|skip| skip.reason.as_str())
            .collect();
        for reason in foreign {
            rows.insert((module.path.clone(), reason.to_string()));
        }
        if module_only && module.source == "prearm" && module.tables.is_empty() {
            let not_exported = standard_functions(&exported)
                .filter(|name| !exported.contains(name))
                .count();
            if !names.is_empty() && names.iter().all(|name| getter_kind(name).is_some()) {
                rows.insert((module.path.clone(), ONLY_TABLE_GETTERS.into()));
            } else if not_exported > 0 {
                rows.insert((
                    module.path.clone(),
                    format!(
                        "{MAY_BE_MISSING}no function table was found in it, and the \
                         file does not export {not_exported} of the standard functions"
                    ),
                ));
            }
        } else if module_only && module.source == "prearm" {
            let offers_interfaces = INTERFACE_GETTER_NAMES
                .iter()
                .any(|name| exported.contains(name));
            let has_3x = module.tables.iter().any(|table| table.version.0 == 3);
            if offers_interfaces && !has_3x {
                rows.insert((module.path.clone(), NO_INTERFACE_TABLE.into()));
            } else if only_getters_called(module.id, reports) {
                rows.insert((module.path.clone(), ONLY_GETTERS_CALLED.into()));
            }
        }
    }
    for (name, reason) in rows {
        let row = SkippedOut { name, reason };
        if !discovery.modules_skipped.contains(&row) {
            discovery.modules_skipped.push(row);
        }
    }
}

/// Whether the library has other functions hooked, and only the ones that
/// hand its table out were called.
fn only_getters_called(module: plan::ModuleId, reports: &[crate::metrics::SlotReport]) -> bool {
    let (getters, others): (Vec<_>, Vec<_>) = reports
        .iter()
        .filter(|report| report.module == Some(module))
        .partition(|report| report.names.iter().all(|name| getter_kind(name).is_some()));
    let called = |report: &&crate::metrics::SlotReport| report.calls > 0 || report.in_flight > 0;
    !others.is_empty() && getters.iter().any(called) && !others.iter().any(called)
}

/// The functions every provider has, and those of 3.0 for a file that offers
/// its interfaces.
pub(crate) fn standard_functions(exported: &BTreeSet<&str>) -> impl Iterator<Item = &'static str> {
    let offers_interfaces = INTERFACE_GETTER_NAMES
        .iter()
        .any(|name| exported.contains(name));
    let count = if offers_interfaces {
        FIELDS_3_0
    } else {
        OLD_FIELDS
    };
    function_names()[..count].iter().copied()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_file_with_an_nss_interface_getter_has_the_functions_of_3_0() {
        for getter in INTERFACE_GETTER_NAMES {
            let exported = BTreeSet::from([getter]);
            assert_eq!(
                standard_functions(&exported).count(),
                FIELDS_3_0,
                "{getter}"
            );
        }
        let old = BTreeSet::from(["NSC_GetFunctionList"]);
        assert_eq!(standard_functions(&old).count(), OLD_FIELDS);
    }
}
