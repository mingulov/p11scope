//! SPDX-License-Identifier: GPL-3.0-or-later
//! SPDX-FileCopyrightText: 2026 Denis Mingulov
//!
//! The one rule for "complete" and "partial", for every command: a report is
//! partial when calls or data that the user asked for can be missing or wrong.
//! Anything that is only less certain is a note.

use p11scope_ebpf_common::SlotSemantics;

use crate::metrics::{ArgumentReads, SlotReport};
use crate::render::escape_controls;

/// Something a report lacks, or says less of. Every command fills this type;
/// [`report_is_partial`] is the one place that turns it into the word, so
/// nobody decides by reading a sentence.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) enum Cause {
    /// A check of the `run`, `profile`, `trace` and `metrics` evidence.
    Check(&'static str),
    /// Loss rows that `inventory` keeps.
    Gaps(u64),
    /// Things refused by a limit.
    Refused(u64),
    ProviderInfoRefused(u64),
    PendingAggregates(u64),
    GapsNotShown(u64),
    /// Programs ended, and a library that one loaded after the last look is not
    /// known.
    EndedAfterLastLook,
    /// Running programs loaded a library after the last look.
    LoadedAfterLastLook,
    /// What running programs loaded after the last look could not be read.
    UncheckedAfterLastLook,
    /// Libraries a program had before all their functions were hooked.
    UsedBeforeHooks(Vec<String>),
    /// Libraries mapped before the watch started. Calls made then were not
    /// asked for.
    MappedBeforeWatch(Vec<String>),
    /// Libraries of programs that ran before the watch started, where nothing
    /// shows whether they had the library then.
    MaybeBeforeWatch(Vec<String>),
}

/// When p11scope could count the calls of one library, or of one library in
/// one program. All commands fill this in, and [`Self::early_use`] is the one
/// place that says what it means.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) struct LibraryTimes {
    /// The beginning that the report names: when what was there at the start
    /// had its hooks ("since the probes attached", "the watch started").
    pub(crate) begins_ns: Option<u64>,
    /// When the last of its functions got its hook. `None` when that is not
    /// known, or one never got it.
    pub(crate) hooked_ns: Option<u64>,
    pub(crate) first_use: FirstUse,
}

/// When a program could call the library for the first time.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum FirstUse {
    /// Not before its hooks: no program had it, or each that did was stopped
    /// until they were set.
    NotBeforeHooks,
    /// A program had it before the beginning.
    BeforeBeginning,
    /// After the beginning, at a time that is not known.
    AfterBeginning,
    /// Nothing is known.
    Unknown,
}

/// What is missing of the calls made before the hooks.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, PartialOrd, Ord)]
pub enum EarlyUse {
    #[default]
    Nothing,
    /// Only calls before the beginning, if there were any.
    MaybeBeforeWatch,
    /// Only calls before the beginning.
    BeforeWatch,
    /// Calls that the report should have: made after the beginning, or at a
    /// time that is not known.
    BeforeHooks,
}

impl LibraryTimes {
    pub(crate) fn early_use(self) -> EarlyUse {
        if self.first_use == FirstUse::NotBeforeHooks {
            return EarlyUse::Nothing;
        }
        let hooked_by_the_beginning =
            (self.hooked_ns.zip(self.begins_ns)).is_some_and(|(hooked, begins)| hooked <= begins);
        match self.first_use {
            _ if !hooked_by_the_beginning => EarlyUse::BeforeHooks,
            FirstUse::BeforeBeginning => EarlyUse::BeforeWatch,
            FirstUse::Unknown => EarlyUse::MaybeBeforeWatch,
            FirstUse::AfterBeginning | FirstUse::NotBeforeHooks => EarlyUse::Nothing,
        }
    }
}

/// What a cause says about calls and data.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum Calls {
    Missing,
    MayBeMissing,
    /// Only less certain, or outside what was asked for.
    Note,
}

impl Cause {
    pub(crate) fn calls(&self) -> Calls {
        match self {
            Self::MappedBeforeWatch(_) | Self::MaybeBeforeWatch(_) => Calls::Note,
            Self::Refused(_) | Self::GapsNotShown(_) => Calls::Missing,
            _ => Calls::MayBeMissing,
        }
    }

    /// The words of the `inventory` coverage line; `None` for a cause that it
    /// does not list there.
    pub(crate) fn inventory_reason(&self) -> Option<String> {
        let plural = |n: u64| if n == 1 { "" } else { "s" };
        Some(match *self {
            Self::Gaps(n) => format!("{n} gap{}", plural(n)),
            Self::Refused(n) => format!("{n} refused"),
            Self::ProviderInfoRefused(n) => format!("provider info: {n} refused"),
            Self::PendingAggregates(n) => format!("{n} pending aggregate{}", plural(n)),
            Self::GapsNotShown(n) => format!("{n} more not shown"),
            Self::EndedAfterLastLook => {
                "programs ended, what they loaded after the last look is not listed".to_string()
            }
            Self::LoadedAfterLastLook => {
                "libraries loaded after the last look are not listed".to_string()
            }
            Self::UncheckedAfterLastLook => {
                "libraries of some programs could not be checked at the end".to_string()
            }
            Self::UsedBeforeHooks(_) => "a library was used before it was hooked".to_string(),
            Self::Check(_) | Self::MappedBeforeWatch(_) | Self::MaybeBeforeWatch(_) => {
                return None;
            }
        })
    }
}

/// The one rule: partial when a named cause can cost calls or data, or when
/// the last calls may be missing (`unproven_end`).
pub(crate) fn report_is_partial(causes: &[Cause], unproven_end: bool) -> bool {
    unproven_end || causes.iter().any(|cause| cause.calls() != Calls::Note)
}

/// The one sentence about calls made before the hooks were set, a line for
/// each of its cases. `None` when nothing of the kind is known.
pub(crate) fn early_calls_sentence(causes: &[Cause]) -> Option<String> {
    let lines: Vec<String> = causes
        .iter()
        .filter_map(|cause| match cause {
            Cause::MappedBeforeWatch(libraries) => names(libraries).map(|names| {
                format!("Mapped before the watch started, earlier calls are not counted: {names}.")
            }),
            Cause::MaybeBeforeWatch(libraries) => names(libraries).map(|names| {
                format!(
                    "Programs that ran before the watch started may have used this library then, \
                     such calls are not counted: {names}."
                )
            }),
            Cause::UsedBeforeHooks(libraries) => names(libraries).map(|names| {
                format!(
                    "A program could use this library before all its functions were hooked, \
                     calls until then are not counted: {names}."
                )
            }),
            _ => None,
        })
        .collect();
    (!lines.is_empty()).then(|| lines.join("\n"))
}

/// The paths of the libraries, three at most and the number of others.
fn names(libraries: &[String]) -> Option<String> {
    let mut paths: Vec<&str> = libraries.iter().map(String::as_str).collect();
    paths.sort_unstable();
    paths.dedup();
    let more = paths.len().saturating_sub(3);
    paths.truncate(3);
    let names = escape_controls(&paths.join(", ")).into_owned();
    (!paths.is_empty()).then(|| match more {
        0 => names,
        more => format!("{names}, and {more} more"),
    })
}

/// What the function rows say about the causes that can only cost data when
/// the function was called.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, serde::Serialize)]
pub struct RowDoubts {
    /// Calls whose arguments were not read although the function has some
    /// that the report would show.
    unread_calls: u64,
    /// Calls of functions that share one address: which one is not known.
    aliased_calls: u64,
    /// Calls of functions that two provider files claim.
    shared_calls: u64,
    /// Calls of functions that have no name at all. A name that is only
    /// unconfirmed is not counted here: it is told, and no more.
    #[serde(skip_serializing_if = "none_counted")]
    unnamed_calls: u64,
}

fn none_counted(calls: &u64) -> bool {
    *calls == 0
}

/// Whether nothing authorized a name for the row's function.
pub(crate) fn is_unnamed(row: &SlotReport) -> bool {
    row.names.is_empty() || row.names == [crate::plan::UNKNOWN_FUNCTION_NAME]
}

impl RowDoubts {
    pub(crate) fn of(reports: &[SlotReport]) -> Self {
        let mut doubts = Self::default();
        for row in reports {
            let calls = row.calls.saturating_add(row.in_flight);
            if row.argument_reads != ArgumentReads::Always && has_details(row) {
                doubts.unread_calls = doubts.unread_calls.saturating_add(calls);
            }
            if row.aliased {
                doubts.aliased_calls = doubts.aliased_calls.saturating_add(calls);
            }
            if row.module_ambiguous {
                doubts.shared_calls = doubts.shared_calls.saturating_add(calls);
            }
            if is_unnamed(row) {
                doubts.unnamed_calls = doubts.unnamed_calls.saturating_add(calls);
            }
        }
        doubts
    }

    pub(crate) fn unnamed_calls(&self) -> u64 {
        self.unnamed_calls
    }

    pub(crate) fn unread_calls(&self) -> u64 {
        self.unread_calls
    }

    pub(crate) fn aliased_calls(&self) -> u64 {
        self.aliased_calls
    }

    pub(crate) fn shared_calls(&self) -> u64 {
        self.shared_calls
    }
}

/// Whether a call of this function carries anything that the report shows
/// beside the count. A function that is not known may carry anything.
fn has_details(row: &SlotReport) -> bool {
    row.names.is_empty()
        || row
            .names
            .iter()
            .any(|name| crate::kinds::descriptor(name) != Some(SlotSemantics::COUNT_ONLY))
}
