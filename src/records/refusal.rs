//! SPDX-License-Identifier: GPL-3.0-or-later
//! SPDX-FileCopyrightText: 2026 Denis Mingulov <denis@mingulov.com>
//! Typed module-refusal kinds, beside `plan`.
//!
//! Old owner: `src/plan.rs` (`RefusalKind`, the `is_*` reason classifiers,
//! the count readers and the refusal reason builders). Base "810cadbdb".
//! Every predicate body and every template below is a byte-identical port
//! of the old code; the differential tests call the old items directly.
//! No PKCS#11 name appears here: refusal vocabulary is observer capacity
//! language (modules, endpoints, attach slots), shared with tier O.

use crate::plan::AdmissionPolicy;

/// The typed kind of one refused-module record, set at merge time beside
/// its display reason. Mirror of [`crate::plan::RefusalKind`]: same
/// variants, same meaning, same order.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum RefusalKind {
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

impl RefusalKind {
    /// The beside kind for an old kind. Total: every old variant maps.
    pub(crate) fn from_old(kind: crate::plan::RefusalKind) -> Self {
        match kind {
            crate::plan::RefusalKind::AwaitingPublication => Self::AwaitingPublication,
            crate::plan::RefusalKind::CapacityWhole => Self::CapacityWhole,
            crate::plan::RefusalKind::ClosurePrefix => Self::ClosurePrefix,
            crate::plan::RefusalKind::ProviderPrefix => Self::ProviderPrefix,
            crate::plan::RefusalKind::ProviderPartial => Self::ProviderPartial,
            crate::plan::RefusalKind::GrowthOmission => Self::GrowthOmission,
            crate::plan::RefusalKind::CapacityLowering => Self::CapacityLowering,
        }
    }
}

/// Opens every `modules_skipped` reason for a module that was already
/// attached when its growth did not fit (G-03). Port of the private
/// `GROWTH_OMISSION` head in `plan.rs`.
pub(crate) const GROWTH_OMISSION_HEAD: &str = "admitted module needs";

/// The stable head of both closure-array notes. Port of the private
/// `CLOSURE_ARRAY_MARKER` in `plan.rs`.
pub(crate) const CLOSURE_ARRAY_MARKER: &str = "(a proxy closure array is admitted whole";

/// The admission rule a Detailed closure-array refusal states. Port of
/// `plan::CLOSURE_ARRAY_NOTE_DETAILED`.
pub(crate) const CLOSURE_ARRAY_NOTE_DETAILED: &str = "(a proxy closure array is admitted whole, \
     as a prefix when named by the operator, or as published tables; an unnamed layer in a \
     detailed capture attaches only its published tables)";

/// The admission rule an Inventory/Counters/broad closure-array refusal
/// states. Port of `plan::CLOSURE_ARRAY_NOTE_WHOLE`.
pub(crate) const CLOSURE_ARRAY_NOTE_WHOLE: &str =
    "(a proxy closure array is admitted whole under this capture policy)";

/// What an unpublished closure-array gap says instead of a demand. Port of
/// the private `CLOSURE_UNPUBLISHED` marker in `plan.rs`.
pub(crate) const CLOSURE_UNPUBLISHED: &str = "is published yet";

/// The stable head of an at-capacity semantic-lowering record. Port of the
/// private `CAPACITY_LOWERING_HEAD` in `plan.rs`.
pub(crate) const CAPACITY_LOWERING_HEAD: &str = "attached count-only for capacity";

/// The counted phrase of a closure prefix record. Port of the literal in
/// `plan::is_closure_array_prefix`.
pub(crate) const CLOSURE_PREFIX_PHRASE: &str =
    "template tables attached; calls through the others are not counted";

/// The counted phrase of a provider prefix/partial record. Port of the
/// literal in `plan::is_provider_prefix` and `plan::is_provider_partial`.
pub(crate) const PROVIDER_PREFIX_PHRASE: &str =
    "endpoints attached; calls through the others are not counted";

/// Whether a `modules_skipped` reason records a partially covered module
/// rather than one refused whole. Port of `plan::is_growth_omission`.
pub(crate) fn is_growth_omission(reason: &str) -> bool {
    reason.starts_with(GROWTH_OMISSION_HEAD)
}

/// Whether a `modules_skipped` reason records a refused proxy closure
/// array. Port of `plan::is_closure_array_refusal`.
pub(crate) fn is_closure_array_refusal(reason: &str) -> bool {
    reason.contains(CLOSURE_ARRAY_MARKER)
}

/// Whether a `modules_skipped` reason records a proxy closure array in a
/// detailed capture that admits only published tables and has none yet.
/// Port of `plan::is_closure_awaiting_publication`.
pub(crate) fn is_closure_awaiting_publication(reason: &str) -> bool {
    is_closure_array_refusal(reason) && reason.contains(CLOSURE_UNPUBLISHED)
}

/// Whether a module skip names a found-but-refused provider. Port of
/// `plan::skip_is_found_provider`.
pub(crate) fn skip_is_found_provider(reason: &str) -> bool {
    !is_closure_awaiting_publication(reason)
}

/// Whether a `modules_skipped` reason records an at-capacity semantic
/// lowering. Port of `plan::is_capacity_lowering`.
pub(crate) fn is_capacity_lowering(reason: &str) -> bool {
    reason.contains(CAPACITY_LOWERING_HEAD)
}

/// Whether a `modules_skipped` reason records a Part 0 prefix-admitted
/// proxy closure array or a published-only spill. Port of
/// `plan::is_closure_array_prefix`.
pub(crate) fn is_closure_array_prefix(reason: &str) -> bool {
    reason.contains(CLOSURE_PREFIX_PHRASE)
        && (reason.contains("(closure_prefix)") || reason.contains("(closure_published_only)"))
}

/// Whether a `modules_skipped` reason records a JK-22a prefix-admitted
/// ordinary provider. Port of `plan::is_provider_prefix`.
pub(crate) fn is_provider_prefix(reason: &str) -> bool {
    reason.contains(PROVIDER_PREFIX_PHRASE) && reason.contains("(provider_prefix)")
}

/// Whether a `modules_skipped` reason records a function-level
/// partial-admitted ordinary provider. Port of `plan::is_provider_partial`.
pub(crate) fn is_provider_partial(reason: &str) -> bool {
    reason.contains(PROVIDER_PREFIX_PHRASE) && reason.contains("(provider_partial)")
}

/// Whether a `modules_skipped` reason records a partially covered
/// module rather than one refused whole. Port of
/// `plan::is_partial_coverage`.
pub(crate) fn is_partial_coverage(reason: &str) -> bool {
    is_growth_omission(reason)
        || is_closure_array_prefix(reason)
        || is_provider_prefix(reason)
        || is_provider_partial(reason)
        || is_capacity_lowering(reason)
}

/// The omitted count a growth omission states, or `None`. Port of
/// `plan::growth_omitted_count`.
pub(crate) fn growth_omitted_count(reason: &str) -> Option<usize> {
    reason
        .strip_prefix(GROWTH_OMISSION_HEAD)?
        .strip_prefix(' ')?
        .split_once(" more;")?
        .0
        .parse()
        .ok()
}

/// The count a whole capacity refusal states, or `None`. Port of
/// `plan::whole_refusal_needed_count`.
pub(crate) fn whole_refusal_needed_count(reason: &str) -> Option<usize> {
    reason
        .strip_prefix("module needs ")?
        .split_once(" more;")?
        .0
        .parse()
        .ok()
}

/// The lowered count an at-capacity semantic-lowering record states, or
/// `None`. Port of `plan::capacity_lowered_count`.
pub(crate) fn capacity_lowered_count(reason: &str) -> Option<usize> {
    if !is_capacity_lowering(reason) {
        return None;
    }
    reason.split_once(" semantic endpoint")?.0.parse().ok()
}

/// What a capacity refusal calls one unit of budget. Port of the private
/// `capacity_subject` mapping in `plan.rs`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum CapacitySubject {
    AttachSlots,
    CounterEndpoints,
}

impl CapacitySubject {
    pub(crate) fn as_str(self) -> &'static str {
        match self {
            Self::AttachSlots => "attach slots",
            Self::CounterEndpoints => "counter endpoints",
        }
    }

    /// The subject for a policy: Detailed and Inventory count attach
    /// slots, Counters counts counter endpoints. Same mapping as the old
    /// private `capacity_subject`.
    pub(crate) fn from_policy(policy: AdmissionPolicy) -> Self {
        match policy {
            AdmissionPolicy::Detailed(_) | AdmissionPolicy::Inventory(_) => Self::AttachSlots,
            AdmissionPolicy::Counters(_) => Self::CounterEndpoints,
        }
    }
}

/// The endpoint budget a policy admits within. Port of the private
/// `endpoint_limit` mapping in `plan.rs`, through the budgets' public
/// accessors.
pub(crate) fn endpoint_limit(policy: AdmissionPolicy) -> usize {
    match policy {
        AdmissionPolicy::Detailed(budget) => budget.slots() as usize,
        AdmissionPolicy::Inventory(budget) => budget.endpoint_limit() as usize,
        AdmissionPolicy::Counters(budget) => budget.endpoint_limit() as usize,
    }
}

/// The closure-array note for one refusal: the Route A rule under
/// Detailed, the whole rule everywhere else. Port of the private
/// `closure_array_note` in `plan.rs`.
pub(crate) fn closure_array_note(policy: AdmissionPolicy, broad_admit: bool) -> &'static str {
    if matches!(policy, AdmissionPolicy::Detailed(_)) && !broad_admit {
        CLOSURE_ARRAY_NOTE_DETAILED
    } else {
        CLOSURE_ARRAY_NOTE_WHOLE
    }
}

/// Names at most this many slot holders in a capacity refusal. Port of
/// the private `REFUSAL_HOLDERS_SHOWN` bound in `plan.rs`.
pub(crate) const REFUSAL_HOLDERS_SHOWN: usize = 3;

/// `N are in use (A active, R retired[; held by …])`. Port of the private
/// `slot_use` in `plan.rs`: same saturating arithmetic, same bound, same
/// singular/plural rule.
pub(crate) fn slot_use(in_use: usize, retired: usize, holders: &[(&str, usize)]) -> String {
    let active = in_use.saturating_sub(retired);
    let mut text = format!("{in_use} are in use ({active} active, {retired} retired");
    if !holders.is_empty() {
        let shown: Vec<String> = holders
            .iter()
            .take(REFUSAL_HOLDERS_SHOWN)
            .map(|(path, count)| format!("{path} {count}"))
            .collect();
        text.push_str("; held by ");
        text.push_str(&shown.join(", "));
        let more = holders.len().saturating_sub(REFUSAL_HOLDERS_SHOWN);
        if more > 0 {
            let noun = if more == 1 { "module" } else { "modules" };
            text.push_str(&format!(", and {more} more {noun}"));
        }
    }
    text.push(')');
    text
}

/// Inputs to [`growth_omission_reason`], grouped past clippy's arity cap.
/// Port of the private `GrowthOmission` in `plan.rs`.
pub(crate) struct GrowthOmission<'a> {
    pub(crate) omitted: usize,
    pub(crate) capacity: usize,
    pub(crate) in_use: usize,
    pub(crate) retired: usize,
    pub(crate) kept: usize,
    pub(crate) policy: AdmissionPolicy,
    pub(crate) holders: &'a [(&'a str, usize)],
    pub(crate) provider_remedies: bool,
    pub(crate) counter_hint: bool,
}

/// The counted reason a growth omission records. Port of the private
/// `growth_omission_reason` in `plan.rs`.
pub(crate) fn growth_omission_reason(details: &GrowthOmission) -> String {
    let endpoints = |count: usize| if count == 1 { "endpoint" } else { "endpoints" };
    let mut reason = format!(
        "{GROWTH_OMISSION_HEAD} {omitted} more; only {capacity} {} are available; \
         {} - {omitted} {} not attached; kept its {kept} attached {}",
        CapacitySubject::from_policy(details.policy).as_str(),
        slot_use(details.in_use, details.retired, details.holders),
        endpoints(details.omitted),
        endpoints(details.kept),
        omitted = details.omitted,
        capacity = details.capacity,
        kept = details.kept,
    );
    if details.provider_remedies {
        reason.push_str("; to capture one provider, name it with --module <path>");
        reason.push_str("; to free slots, exclude an unneeded module with --exclude-module <name>");
        if details.counter_hint {
            reason.push_str(
                "; to count every endpoint in this metrics capture, re-run with \
                 --counter-mode counts",
            );
        }
    }
    reason
}

/// The counted reason an at-capacity reverse flip records. Port of the
/// private `capacity_lowering_reason` in `plan.rs`.
pub(crate) fn capacity_lowering_reason(
    lowered: usize,
    policy: AdmissionPolicy,
    in_use: usize,
    active: usize,
    retired: usize,
) -> String {
    let endpoints = if lowered == 1 {
        "endpoint"
    } else {
        "endpoints"
    };
    format!(
        "{lowered} semantic {endpoints} {CAPACITY_LOWERING_HEAD}: no room for fresh semantic cells; \
         {in_use} of {} {} are in use ({active} active, {retired} retired)",
        endpoint_limit(policy),
        CapacitySubject::from_policy(policy).as_str(),
    )
}

/// A whole-module capacity refusal: the demand, the budget, what holds it,
/// and — in a shared scope — the reserve and how to aim the capture.
/// Port of the private `CapacityRefusal` in `plan.rs`.
pub(crate) struct CapacityRefusal<'a> {
    pub(crate) policy: AdmissionPolicy,
    pub(crate) needed: usize,
    pub(crate) capacity: usize,
    pub(crate) in_use: usize,
    pub(crate) retired: usize,
    pub(crate) holders: Vec<(&'a str, usize)>,
    pub(crate) reserve: Option<usize>,
    pub(crate) closure_tables: Option<usize>,
    pub(crate) aim_hint: bool,
    pub(crate) naming_hint: bool,
    pub(crate) counter_hint: bool,
    pub(crate) unpublished: bool,
    pub(crate) broad_admit: bool,
}

impl CapacityRefusal<'_> {
    /// The refusal reason. Port of the private `CapacityRefusal::reason`
    /// in `plan.rs`: same branches, same order, same text.
    pub(crate) fn reason(&self) -> String {
        let note = closure_array_note(self.policy, self.broad_admit);
        if self.unpublished {
            let mut reason = format!(
                "a proxy closure array in a detailed capture attaches only its published \
                 tables, and none of its {} lookalike function tables {CLOSURE_UNPUBLISHED}, \
                 so calls through it are not counted {note}; the providers it \
                 forwards to attach when they load",
                self.closure_tables.unwrap_or_default()
            );
            if self.naming_hint {
                reason.push_str(
                    "; naming it with --module <path> attaches its leading-templates prefix \
                     but narrows discovery to the named modules, so a provider it forwards to \
                     is captured only when also named",
                );
            }
            return reason;
        }
        let mut reason = format!(
            "module needs {} more; only {} {} are available; {}",
            self.needed,
            self.capacity,
            CapacitySubject::from_policy(self.policy).as_str(),
            slot_use(self.in_use, self.retired, &self.holders)
        );
        if let Some(reserve) = self.reserve {
            reason.push_str(&format!(
                "; {reserve} are reserved for providers with a corroborated function table"
            ));
        }
        reason.push_str(" - refusing to attach a prefix");
        if let Some(tables) = self.closure_tables {
            reason.push_str(&format!(
                " of its {tables} lookalike function tables {note}"
            ));
        }
        if self.closure_tables.is_none() {
            reason.push_str("; to capture one provider, name it with --module <path>");
            reason.push_str(
                "; to free slots, exclude an unneeded module with --exclude-module <name>",
            );
            if self.counter_hint {
                reason.push_str(
                    "; to count every endpoint in this metrics capture, re-run with \
                     --counter-mode counts",
                );
            }
        } else if self.aim_hint {
            reason.push_str("; to capture one provider, name it with --module <path>");
        } else if self.naming_hint {
            reason.push_str(
                "; to capture its leading-templates prefix, name it with --module <path>",
            );
        }
        reason
    }
}

/// Which provider-prefix tag a function-level record carries. The tag is
/// appended, so start-anchored `N of M` readers still match.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum ProviderTag {
    Prefix,
    Partial,
}

impl ProviderTag {
    fn as_str(self) -> &'static str {
        match self {
            Self::Prefix => "(provider_prefix)",
            Self::Partial => "(provider_partial)",
        }
    }
}

/// A Part 0 prefix-admitted closure record. Port of the inline builder in
/// the plan merge: same counted phrase, same appended tag.
pub(crate) fn closure_prefix_reason(covered: usize, total: usize, published_only: bool) -> String {
    let tag = if published_only {
        "(closure_published_only)"
    } else {
        "(closure_prefix)"
    };
    format!("{covered} of {total} {CLOSURE_PREFIX_PHRASE} {tag}")
}

/// A JK-22a or function-level provider record. Port of the inline builder
/// in the plan merge: same counted phrase, same optional reserve clause,
/// same appended tag.
pub(crate) fn provider_prefix_reason(
    attached: usize,
    needed: usize,
    reserve: Option<usize>,
    tag: ProviderTag,
) -> String {
    let mut reason = format!("{attached} of {needed} {PROVIDER_PREFIX_PHRASE}");
    if let Some(reserve) = reserve {
        reason.push_str(&format!(
            "; {reserve} are reserved for providers with a corroborated function table"
        ));
    }
    reason.push(' ');
    reason.push_str(tag.as_str());
    reason
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::capacity::{CounterBudget, InventoryBudget};

    fn detailed() -> AdmissionPolicy {
        AdmissionPolicy::detailed()
    }

    fn inventory(limit: u64) -> AdmissionPolicy {
        AdmissionPolicy::inventory(InventoryBudget::new(limit, limit * 8).unwrap())
    }

    fn counters(limit: u64) -> AdmissionPolicy {
        AdmissionPolicy::counters(CounterBudget::new(limit).unwrap())
    }

    /// Every old kind maps to its beside twin. The match is exhaustive on
    /// both sides, so a new old variant fails to compile here.
    #[test]
    fn from_old_covers_every_old_variant() {
        use crate::plan::RefusalKind as Old;
        for (old, new) in [
            (Old::AwaitingPublication, RefusalKind::AwaitingPublication),
            (Old::CapacityWhole, RefusalKind::CapacityWhole),
            (Old::ClosurePrefix, RefusalKind::ClosurePrefix),
            (Old::ProviderPrefix, RefusalKind::ProviderPrefix),
            (Old::ProviderPartial, RefusalKind::ProviderPartial),
            (Old::GrowthOmission, RefusalKind::GrowthOmission),
            (Old::CapacityLowering, RefusalKind::CapacityLowering),
        ] {
            assert_eq!(RefusalKind::from_old(old), new);
        }
    }

    /// Restated templates equal the old consts byte for byte.
    #[test]
    fn restated_notes_equal_the_old_consts() {
        assert_eq!(
            CLOSURE_ARRAY_NOTE_DETAILED,
            crate::plan::CLOSURE_ARRAY_NOTE_DETAILED
        );
        assert_eq!(
            CLOSURE_ARRAY_NOTE_WHOLE,
            crate::plan::CLOSURE_ARRAY_NOTE_WHOLE
        );
    }

    fn plain_omission(omitted: usize, kept: usize) -> GrowthOmission<'static> {
        GrowthOmission {
            omitted,
            capacity: 512,
            in_use: 511,
            retired: 3,
            kept,
            policy: detailed(),
            holders: &[],
            provider_remedies: false,
            counter_hint: false,
        }
    }

    /// Old unit-test vectors (`plan.rs` growth/whole tests): my renderers
    /// produce the exact expected strings.
    #[test]
    fn renders_match_old_unit_test_vectors() {
        assert_eq!(
            growth_omission_reason(&GrowthOmission {
                omitted: 1,
                capacity: 512,
                in_use: 512,
                retired: 0,
                kept: 1,
                policy: detailed(),
                holders: &[],
                provider_remedies: false,
                counter_hint: false,
            }),
            "admitted module needs 1 more; only 512 attach slots are available; 512 are in use \
             (512 active, 0 retired) - 1 endpoint not attached; kept its 1 attached endpoint"
        );
        assert_eq!(
            growth_omission_reason(&GrowthOmission {
                omitted: 2,
                capacity: 512,
                in_use: 511,
                retired: 11,
                kept: 500,
                policy: detailed(),
                holders: &[],
                provider_remedies: false,
                counter_hint: false,
            }),
            "admitted module needs 2 more; only 512 attach slots are available; 511 are in use \
             (500 active, 11 retired) - 2 endpoints not attached; kept its 500 attached endpoints"
        );
        let named = growth_omission_reason(&GrowthOmission {
            omitted: 104,
            capacity: 512,
            in_use: 447,
            retired: 0,
            kept: 1,
            policy: detailed(),
            holders: &[("/usr/lib/libvendor.so.0", 309)],
            provider_remedies: true,
            counter_hint: false,
        });
        assert!(
            named.contains("held by /usr/lib/libvendor.so.0 309"),
            "{named}"
        );
        assert!(named.contains("--exclude-module"), "{named}");
    }

    /// The holder bound names three holders and counts the rest,
    /// with the singular/plural rule. No old vector pins this tail,
    /// so the exact strings below pin the port while the old
    /// classifiers and count readers accept the renders.
    #[test]
    fn holder_bound_names_three_and_counts_rest() {
        for (holders, tail) in [
            (&[("h1", 5)][..], "; held by h1 5)"),
            (
                &[("h1", 5), ("h2", 4), ("h3", 3)][..],
                "; held by h1 5, h2 4, h3 3)",
            ),
            (
                &[("h1", 5), ("h2", 4), ("h3", 3), ("h4", 2)][..],
                "; held by h1 5, h2 4, h3 3, and 1 more module)",
            ),
            (
                &[("h1", 5), ("h2", 4), ("h3", 3), ("h4", 2), ("h5", 1)][..],
                "; held by h1 5, h2 4, h3 3, and 2 more modules)",
            ),
        ] {
            let reason = growth_omission_reason(&GrowthOmission {
                omitted: 2,
                capacity: 512,
                in_use: 511,
                retired: 3,
                kept: 7,
                policy: detailed(),
                holders,
                provider_remedies: false,
                counter_hint: false,
            });
            assert!(
                reason.ends_with(&format!(
                    " - 2 endpoints not attached; kept its 7 attached endpoints"
                )) || reason.contains(tail),
                "{reason}"
            );
            assert!(reason.contains(tail), "{reason}");
            assert!(crate::plan::is_growth_omission(&reason), "{reason}");
            assert_eq!(crate::plan::growth_omitted_count(&reason), Some(2));
        }
        // Retired beyond in-use saturates the active count at zero.
        let saturated = slot_use(3, 9, &[]);
        assert_eq!(saturated, "3 are in use (0 active, 9 retired)");
    }

    /// The differential corpus: old literal vectors plus every renderer
    /// shape this module emits, across policies, counts and holder lists.
    fn corpus() -> Vec<String> {
        let mut out = vec![
            // Old literal vectors from the plan tests.
            "module needs 2 more; only 512 attach slots are available; 511 are in use - \
             refusing to attach a prefix"
                .to_string(),
            "admitted module needs many more;".to_string(),
            String::new(),
            "module needs ".to_string(),
            "admitted module needs".to_string(),
            "unrelated diagnostic".to_string(),
        ];
        for omitted in [0, 1, 2, 511, 2113] {
            for kept in [0, 1, 7] {
                out.push(growth_omission_reason(&plain_omission(omitted, kept)));
            }
        }
        out.push(growth_omission_reason(&GrowthOmission {
            omitted: 3,
            capacity: 64,
            in_use: 60,
            retired: 60,
            kept: 0,
            policy: counters(64),
            holders: &[("a", 1), ("b", 2), ("c", 3), ("d", 4)],
            provider_remedies: true,
            counter_hint: true,
        }));
        out.push(growth_omission_reason(&GrowthOmission {
            omitted: 3,
            capacity: 128,
            in_use: 120,
            retired: 200,
            kept: 5,
            policy: inventory(128),
            holders: &[("only", 9)],
            provider_remedies: false,
            counter_hint: false,
        }));
        for policy in [detailed(), inventory(256), counters(96)] {
            for lowered in [0, 1, 2, 4096] {
                out.push(capacity_lowering_reason(lowered, policy, 90, 80, 10));
            }
            for (covered, total, published) in
                [(1, 64, false), (0, 0, false), (63, 64, true), (7, 9, false)]
            {
                out.push(closure_prefix_reason(covered, total, published));
            }
            for (attached, needed, reserve, tag) in [
                (1, 64, None, ProviderTag::Prefix),
                (0, 0, None, ProviderTag::Partial),
                (60, 64, Some(4), ProviderTag::Prefix),
                (60, 64, Some(4), ProviderTag::Partial),
            ] {
                out.push(provider_prefix_reason(attached, needed, reserve, tag));
            }
            for (needed, capacity, in_use, retired) in
                [(1, 512, 512, 0), (2, 512, 511, 3), (6656, 2112, 2112, 0)]
            {
                out.push(
                    CapacityRefusal {
                        policy,
                        needed,
                        capacity,
                        in_use,
                        retired,
                        holders: vec![],
                        reserve: None,
                        closure_tables: None,
                        aim_hint: false,
                        naming_hint: false,
                        counter_hint: false,
                        unpublished: false,
                        broad_admit: false,
                    }
                    .reason(),
                );
            }
            out.push(
                CapacityRefusal {
                    policy,
                    needed: 9,
                    capacity: 512,
                    in_use: 500,
                    retired: 1,
                    holders: vec![("h1", 5), ("h2", 4), ("h3", 3), ("h4", 2), ("h5", 1)],
                    reserve: Some(7),
                    closure_tables: None,
                    aim_hint: false,
                    naming_hint: true,
                    counter_hint: true,
                    unpublished: false,
                    broad_admit: false,
                }
                .reason(),
            );
            for tables in [None, Some(0), Some(64)] {
                for (aim, naming, broad) in [
                    (false, false, false),
                    (true, false, false),
                    (false, true, true),
                ] {
                    out.push(
                        CapacityRefusal {
                            policy,
                            needed: 7000,
                            capacity: 512,
                            in_use: 512,
                            retired: 0,
                            holders: vec![],
                            reserve: None,
                            closure_tables: tables,
                            aim_hint: aim,
                            naming_hint: naming,
                            counter_hint: false,
                            unpublished: false,
                            broad_admit: broad,
                        }
                        .reason(),
                    );
                    out.push(
                        CapacityRefusal {
                            policy,
                            needed: 0,
                            capacity: 512,
                            in_use: 0,
                            retired: 0,
                            holders: vec![],
                            reserve: None,
                            closure_tables: tables,
                            aim_hint: false,
                            naming_hint: naming,
                            counter_hint: false,
                            unpublished: true,
                            broad_admit: broad,
                        }
                        .reason(),
                    );
                }
            }
        }
        out
    }

    /// Generated edge cases: near-miss mutations of every corpus reason.
    /// Case flips, affixes, digit swaps, tag smuggling through holder
    /// paths, and truncation.
    fn edges(reason: &str) -> Vec<String> {
        let mut out = Vec::new();
        out.push(reason.to_uppercase());
        out.push(format!(" {reason}"));
        out.push(format!("{reason} "));
        out.push(format!("x{reason}"));
        out.push(format!("{reason}x"));
        out.push(reason.replace('0', "O").replace('1', "l"));
        out.push(format!("/opt/secret/{reason}"));
        out.push(format!("{reason} (provider_prefix)"));
        out.push(format!("{reason} (closure_prefix)"));
        out.push(format!("{reason} attached count-only for capacity"));
        out.push(format!("admitted module needs {reason}"));
        for len in [0, 1, 7, 20] {
            out.push(reason.chars().take(len).collect());
        }
        if reason.len() > 4 {
            out.push(reason[1..].to_string());
            out.push(reason[..reason.len() - 1].to_string());
        }
        out
    }

    /// Every ported classifier agrees with the old function on the corpus
    /// and on every generated edge.
    #[test]
    fn classifiers_agree_with_old_on_corpus_and_edges() {
        for reason in corpus() {
            let mut inputs = vec![reason.clone()];
            inputs.extend(edges(&reason));
            for input in &inputs {
                assert_eq!(
                    is_growth_omission(input),
                    crate::plan::is_growth_omission(input),
                    "is_growth_omission({input:?})"
                );
                assert_eq!(
                    is_closure_array_refusal(input),
                    crate::plan::is_closure_array_refusal(input),
                    "is_closure_array_refusal({input:?})"
                );
                assert_eq!(
                    is_closure_awaiting_publication(input),
                    crate::plan::is_closure_awaiting_publication(input),
                    "is_closure_awaiting_publication({input:?})"
                );
                assert_eq!(
                    skip_is_found_provider(input),
                    crate::plan::skip_is_found_provider(input),
                    "skip_is_found_provider({input:?})"
                );
                assert_eq!(
                    is_capacity_lowering(input),
                    crate::plan::is_capacity_lowering(input),
                    "is_capacity_lowering({input:?})"
                );
                assert_eq!(
                    is_closure_array_prefix(input),
                    crate::plan::is_closure_array_prefix(input),
                    "is_closure_array_prefix({input:?})"
                );
                assert_eq!(
                    is_provider_prefix(input),
                    crate::plan::is_provider_prefix(input),
                    "is_provider_prefix({input:?})"
                );
                assert_eq!(
                    is_provider_partial(input),
                    crate::plan::is_provider_partial(input),
                    "is_provider_partial({input:?})"
                );
                assert_eq!(
                    is_partial_coverage(input),
                    crate::plan::is_partial_coverage(input),
                    "is_partial_coverage({input:?})"
                );
                assert_eq!(
                    growth_omitted_count(input),
                    crate::plan::growth_omitted_count(input),
                    "growth_omitted_count({input:?})"
                );
                assert_eq!(
                    whole_refusal_needed_count(input),
                    crate::plan::whole_refusal_needed_count(input),
                    "whole_refusal_needed_count({input:?})"
                );
                assert_eq!(
                    capacity_lowered_count(input),
                    crate::plan::capacity_lowered_count(input),
                    "capacity_lowered_count({input:?})"
                );
            }
        }
    }

    /// Rendered records classify under their own kind through the OLD
    /// predicates, and state counts the OLD readers recover.
    #[test]
    fn rendered_records_classify_through_old_predicates() {
        for omitted in [1, 2, 511] {
            let reason = growth_omission_reason(&plain_omission(omitted, 3));
            assert!(crate::plan::is_growth_omission(&reason), "{reason}");
            assert!(crate::plan::is_partial_coverage(&reason), "{reason}");
            assert_eq!(crate::plan::growth_omitted_count(&reason), Some(omitted));
            assert_eq!(crate::plan::whole_refusal_needed_count(&reason), None);
        }
        for lowered in [1, 2, 100] {
            let reason = capacity_lowering_reason(lowered, detailed(), 90, 80, 10);
            assert!(crate::plan::is_capacity_lowering(&reason), "{reason}");
            assert!(crate::plan::is_partial_coverage(&reason), "{reason}");
            assert_eq!(
                crate::plan::capacity_lowered_count(&reason),
                Some(lowered),
                "{reason}"
            );
        }
        for (covered, total, published) in [(1, 64, false), (63, 64, true)] {
            let reason = closure_prefix_reason(covered, total, published);
            assert!(crate::plan::is_closure_array_prefix(&reason), "{reason}");
            assert!(crate::plan::is_partial_coverage(&reason), "{reason}");
        }
        for tag in [ProviderTag::Prefix, ProviderTag::Partial] {
            let reason = provider_prefix_reason(60, 64, None, tag);
            assert_eq!(
                crate::plan::is_provider_prefix(&reason),
                tag == ProviderTag::Prefix
            );
            assert_eq!(
                crate::plan::is_provider_partial(&reason),
                tag == ProviderTag::Partial
            );
            assert!(crate::plan::is_partial_coverage(&reason), "{reason}");
        }
        let whole = CapacityRefusal {
            policy: detailed(),
            needed: 5,
            capacity: 512,
            in_use: 511,
            retired: 0,
            holders: vec![],
            reserve: None,
            closure_tables: None,
            aim_hint: false,
            naming_hint: false,
            counter_hint: false,
            unpublished: false,
            broad_admit: false,
        }
        .reason();
        assert!(!crate::plan::is_partial_coverage(&whole), "{whole}");
        assert!(crate::plan::skip_is_found_provider(&whole), "{whole}");
        assert_eq!(crate::plan::whole_refusal_needed_count(&whole), Some(5));
        let unpublished = CapacityRefusal {
            policy: detailed(),
            needed: 0,
            capacity: 512,
            in_use: 0,
            retired: 0,
            holders: vec![],
            reserve: None,
            closure_tables: Some(64),
            aim_hint: false,
            naming_hint: false,
            counter_hint: false,
            unpublished: true,
            broad_admit: false,
        }
        .reason();
        assert!(
            crate::plan::is_closure_awaiting_publication(&unpublished),
            "{unpublished}"
        );
        assert!(!crate::plan::skip_is_found_provider(&unpublished));
    }

    /// Policy vocabulary: subjects and limits for every policy shape.
    #[test]
    fn policy_vocabulary_matches_old_mapping() {
        assert_eq!(
            CapacitySubject::from_policy(detailed()),
            CapacitySubject::AttachSlots
        );
        assert_eq!(
            CapacitySubject::from_policy(inventory(256)),
            CapacitySubject::AttachSlots
        );
        assert_eq!(
            CapacitySubject::from_policy(counters(96)),
            CapacitySubject::CounterEndpoints
        );
        assert_eq!(CapacitySubject::AttachSlots.as_str(), "attach slots");
        assert_eq!(
            CapacitySubject::CounterEndpoints.as_str(),
            "counter endpoints"
        );
        assert_eq!(endpoint_limit(inventory(256)), 256);
        assert_eq!(endpoint_limit(counters(96)), 96);
        assert!(endpoint_limit(detailed()) > 0);
        assert_eq!(
            closure_array_note(detailed(), false),
            crate::plan::CLOSURE_ARRAY_NOTE_DETAILED
        );
        assert_eq!(
            closure_array_note(detailed(), true),
            crate::plan::CLOSURE_ARRAY_NOTE_WHOLE
        );
        assert_eq!(
            closure_array_note(counters(96), false),
            crate::plan::CLOSURE_ARRAY_NOTE_WHOLE
        );
    }
}
