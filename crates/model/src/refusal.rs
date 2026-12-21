//! SPDX-License-Identifier: GPL-3.0-or-later
//! SPDX-FileCopyrightText: 2026 Denis Mingulov <denis@mingulov.com>
//! Two refusal classifications that say different things: why a module was
//! refused or partially admitted by the plan, and which class of attach-set
//! growth refusal a gap is deduplicated under.

/// The typed kind of one refused-module record, set at merge time beside
/// its display reason and shared with the engine. Pause completeness and
/// the awaiting-replacement history leg decide by the kind; the reason is
/// what users read. The two agree at construction (see the merge
/// `debug_assert!`). The named-capture start gate keeps reading the public
/// gap list, which also serves hand-built plans, and the
/// whole/prefix/growth ranking still reads the reason text.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum RefusalKind {
    /// A Detailed closure limited to its published tables, with none
    /// published yet: no demand, no capacity failure. A capture whose only
    /// gaps are these still starts, PARTIAL.
    AwaitingPublication,
    /// A whole-module capacity refusal, closure or provider, with a stated
    /// demand (`module needs N more; ...`).
    CapacityWhole,
    /// A closure partial (`N of M template tables attached ...`): a Part
    /// 0 leading-templates prefix (`(closure_prefix)`) or an
    /// already-loaded unnamed layer's published-only spill
    /// (`(closure_published_only)`).
    ClosurePrefix,
    /// A JK-22a provider leading-tables prefix partial (`A of N endpoints
    /// attached ... (provider_prefix)`).
    ProviderPrefix,
    /// A function-level provider partial (`A of N endpoints attached ...
    /// (provider_partial)`): the most important endpoints attached when
    /// the provider does not fit whole.
    ProviderPartial,
    /// A G-03 growth omission (`admitted module needs N more; ...`).
    GrowthOmission,
    /// An at-capacity semantic lowering (`N semantic endpoints attached
    /// count-only for capacity; ...`): the module attached on reoccupied
    /// count-only cells because no room for fresh semantic cells remained.
    /// Partial coverage, never a whole refusal.
    CapacityLowering,
}

/// The refusal class gap dedup keys on. Cause text carries live counts, so
/// it would never repeat exactly; the class does.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
pub enum AttachRefusalClass {
    Unresolvable,
    ModuleRecords,
    Endpoints,
    Retention,
}
