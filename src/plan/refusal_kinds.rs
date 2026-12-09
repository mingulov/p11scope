//! SPDX-License-Identifier: GPL-3.0-or-later
//! SPDX-FileCopyrightText: 2026 Denis Mingulov <denis@mingulov.com>
//! split-from: src/plan.rs

use super::*;

/// Opens every `modules_skipped` reason for a module that was already
/// attached when its growth did not fit (G-03): it keeps the endpoints it
/// had, so it is partially covered, never refused. A whole refusal opens
/// with `module needs` instead.
pub(super) const GROWTH_OMISSION: &str = "admitted module needs";

/// Whether a `modules_skipped` reason records a partially covered module
/// rather than one refused whole.
pub(crate) fn is_growth_omission(reason: &str) -> bool {
    reason.starts_with(GROWTH_OMISSION)
}

/// Whether a `modules_skipped` reason records a refused proxy closure
/// array (whole or growth): the terminal report names where its forwarded
/// calls are counted instead of suggesting `--module` for it.
pub(crate) fn is_closure_array_refusal(reason: &str) -> bool {
    reason.contains(CLOSURE_ARRAY_MARKER)
}

/// The stable head of both closure-array notes that classifies a closure
/// refusal, unchanged by later rewording of the rule after it. Stored
/// captures keep classifying under either note.
pub(super) const CLOSURE_ARRAY_MARKER: &str = "(a proxy closure array is admitted whole";

/// The admission rule a Detailed closure-array refusal states: published
/// tables attach, and only an operator-named layer keeps its
/// reserve-capped leading-templates prefix (whole for a late-start named
/// layer). There is no first-plan prefix anymore (Route A).
pub(crate) const CLOSURE_ARRAY_NOTE_DETAILED: &str = "(a proxy closure array is admitted whole, \
     as a prefix when named by the operator, or as published tables; an unnamed layer in a \
     detailed capture attaches only its published tables)";

/// The admission rule an Inventory/Counters/broad closure-array refusal
/// states: complete-union whole admission, no prefix and no
/// published-only fallback.
pub(crate) const CLOSURE_ARRAY_NOTE_WHOLE: &str =
    "(a proxy closure array is admitted whole under this capture policy)";

/// The closure-array note for one refusal: the Route A rule under
/// Detailed, the whole rule everywhere else (broad admission lifts the
/// Detailed closure back to the complete-union whole rule).
pub(super) fn closure_array_note(policy: AdmissionPolicy, broad_admit: bool) -> &'static str {
    if matches!(policy, AdmissionPolicy::Detailed(_)) && !broad_admit {
        CLOSURE_ARRAY_NOTE_DETAILED
    } else {
        CLOSURE_ARRAY_NOTE_WHOLE
    }
}

/// What an unpublished closure-array gap says instead of a demand: nothing
/// it holds may attach yet, whatever the free capacity.
pub(super) const CLOSURE_UNPUBLISHED: &str = "is published yet";

/// Whether a `modules_skipped` reason records a proxy closure array in a
/// detailed capture that admits only published tables and has none yet.
/// Not a capacity refusal: a named capture with nothing else to attach
/// still starts on it, PARTIAL, and admits the providers below it as
/// they load.
///
/// Text oracle: the wording pins above stay byte-stable for stored
/// captures. Pause-seed completeness and the awaiting-replacement history
/// leg read [`RefusalKind`], set once at merge time beside the reason (a
/// reworded reason keeps its kind); the named-capture start gate and the
/// whole/prefix/growth ranking still read the reason text.
pub(crate) fn is_closure_awaiting_publication(reason: &str) -> bool {
    is_closure_array_refusal(reason) && reason.contains(CLOSURE_UNPUBLISHED)
}

/// A module skip that names a found-but-refused provider for the
/// empty-view heading/hint pair: every module skip except a proxy
/// closure still awaiting publication (which reads like nothing
/// mapped yet). Shared by `CaptureFacts::heading` and
/// `empty_plan_hint` so the report and the stderr line count found
/// providers the same way.
pub(crate) fn skip_is_found_provider(reason: &str) -> bool {
    !is_closure_awaiting_publication(reason)
}

/// The typed kind of one refused-module record, set at merge time beside
/// its display reason and shared with the engine. Pause completeness and
/// the awaiting-replacement history leg decide by the kind; the reason is
/// what users read. The two agree at construction (see the merge
/// `debug_assert!`). The named-capture start gate keeps reading the public
/// gap list, which also serves hand-built plans, and the
/// whole/prefix/growth ranking still reads the reason text.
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

/// The stable head of an at-capacity semantic-lowering record: the module
/// attached, but its semantic endpoints were lowered to count-only for
/// capacity. Stored captures keep classifying under it. The tail (past the
/// endpoint count) is the stable part: the count phrase itself inflects.
pub(super) const CAPACITY_LOWERING_HEAD: &str = "attached count-only for capacity";

/// Whether a `modules_skipped` reason records an at-capacity semantic
/// lowering rather than a refusal or an omission.
pub(crate) fn is_capacity_lowering(reason: &str) -> bool {
    reason.contains(CAPACITY_LOWERING_HEAD)
}

/// Whether a `modules_skipped` reason records a Part 0 prefix-admitted
/// proxy closure array, or an already-loaded unnamed layer's
/// published-only spill: some leading templates attached, the rest not
/// counted. Partially covered, never a whole refusal. A tag is
/// required beside the counted phrase: whole refusals interpolate
/// holder paths verbatim, and a path may name the phrase.
pub(crate) fn is_closure_array_prefix(reason: &str) -> bool {
    reason.contains("template tables attached; calls through the others are not counted")
        && (reason.contains("(closure_prefix)") || reason.contains("(closure_published_only)"))
}

/// Whether a `modules_skipped` reason records a JK-22a prefix-admitted
/// ordinary provider: some leading endpoints attached, the rest not
/// counted. Partially covered, never a whole refusal. The counted phrase
/// is required beside the tag: whole refusals interpolate holder paths
/// verbatim, and a path may name the tag.
pub(crate) fn is_provider_prefix(reason: &str) -> bool {
    reason.contains("endpoints attached; calls through the others are not counted")
        && reason.contains("(provider_prefix)")
}

/// Whether a `modules_skipped` reason records a function-level
/// partial-admitted ordinary provider: its most important endpoints
/// attached, the rest not counted. Partially covered, never a whole
/// refusal. Same counted-phrase-plus-tag shape as a provider prefix.
pub(crate) fn is_provider_partial(reason: &str) -> bool {
    reason.contains("endpoints attached; calls through the others are not counted")
        && reason.contains("(provider_partial)")
}

/// Whether a `modules_skipped` reason records a partially covered
/// module rather than one refused whole: a growth omission that kept
/// its endpoints, a prefix-admitted closure array, or a
/// prefix-admitted provider. Every consumer that splits partial from
/// refused — the report, the terminal verdict, the system catalog —
/// keys on this one predicate, so the three verdicts cannot disagree.
pub(crate) fn is_partial_coverage(reason: &str) -> bool {
    is_growth_omission(reason)
        || is_closure_array_prefix(reason)
        || is_provider_prefix(reason)
        || is_provider_partial(reason)
        || is_capacity_lowering(reason)
}

/// Operation-closed importance tier for function-level partial
/// admission: lifecycle (0), crypto families and object operations (1),
/// everything else (2). Unknown names are tier 2 — least important,
/// never dropped silently (the partial record counts them).
pub(super) fn partial_tier(canonical: &str) -> u8 {
    if partial_tier0(canonical) {
        0
    } else if partial_family(canonical).is_some() || partial_tier1_singleton(canonical) {
        1
    } else {
        2
    }
}

/// The operation family a canonical name belongs to, for atomic
/// tier-1 admission: an Init is never split from its continuations.
/// Recover and dual-operation variants belong to their Init's family.
pub(super) fn partial_family(canonical: &str) -> Option<u8> {
    Some(match canonical {
        "C_SignInit"
        | "C_Sign"
        | "C_SignUpdate"
        | "C_SignFinal"
        | "C_SignRecoverInit"
        | "C_SignRecover"
        | "C_SignEncryptUpdate" => 0,
        "C_VerifyInit"
        | "C_Verify"
        | "C_VerifyUpdate"
        | "C_VerifyFinal"
        | "C_VerifyRecoverInit"
        | "C_VerifyRecover"
        | "C_DecryptVerifyUpdate" => 1,
        "C_EncryptInit" | "C_Encrypt" | "C_EncryptUpdate" | "C_EncryptFinal" => 2,
        "C_DecryptInit" | "C_Decrypt" | "C_DecryptUpdate" | "C_DecryptFinal" => 3,
        "C_DigestInit"
        | "C_Digest"
        | "C_DigestUpdate"
        | "C_DigestKey"
        | "C_DigestFinal"
        | "C_DigestEncryptUpdate"
        | "C_DecryptDigestUpdate" => 4,
        "C_FindObjectsInit" | "C_FindObjects" | "C_FindObjectsFinal" => 5,
        _ => return None,
    })
}

/// Tier-1 operations admitted individually: single-key units with no
/// Init to stay closed with.
pub(super) fn partial_tier1_singleton(canonical: &str) -> bool {
    matches!(
        canonical,
        "C_GenerateKey"
            | "C_GenerateKeyPair"
            | "C_DeriveKey"
            | "C_WrapKey"
            | "C_UnwrapKey"
            | "C_GetAttributeValue"
            | "C_CreateObject"
            | "C_DestroyObject"
    )
}

/// Tier-0 lifecycle operations, admitted before anything else.
pub(super) fn partial_tier0(canonical: &str) -> bool {
    matches!(
        canonical,
        "C_Initialize"
            | "C_Finalize"
            | "C_GetSlotList"
            | "C_GetSlotInfo"
            | "C_GetTokenInfo"
            | "C_OpenSession"
            | "C_CloseSession"
            | "C_CloseAllSessions"
            | "C_GetSessionInfo"
            | "C_Login"
            | "C_Logout"
            | "C_GetMechanismList"
            | "C_GetMechanismInfo"
            | "C_GenerateRandom"
    )
}

/// The canonical name tiering decides by: the authorized name, else the
/// ordinal's pinned catalog name, else the raw decoded label (which
/// tiers unknown).
pub(super) fn canonical_partial_name<'a>(target: &Target<'a>) -> &'a str {
    if target.name_authorized {
        return target.name;
    }
    if let Some(ordinal) = target.ordinal
        && let Some(canonical) = pkcs11_module::function_name(usize::from(ordinal.ordinal))
    {
        return canonical;
    }
    target.name
}

/// The omitted count a growth omission states — the `N` of
/// `admitted module needs N more;` — or `None` for any other reason.
pub(crate) fn growth_omitted_count(reason: &str) -> Option<usize> {
    reason
        .strip_prefix(GROWTH_OMISSION)?
        .strip_prefix(' ')?
        .split_once(" more;")?
        .0
        .parse()
        .ok()
}

/// The count a whole capacity refusal states — the `N` of
/// `module needs N more;` — or `None` for any other reason (PD-T6-1).
pub(crate) fn whole_refusal_needed_count(reason: &str) -> Option<usize> {
    reason
        .strip_prefix("module needs ")?
        .split_once(" more;")?
        .0
        .parse()
        .ok()
}

/// The lowered count an at-capacity semantic-lowering record states —
/// the `N` of `N semantic endpoints attached count-only for capacity`
/// — or `None` for any other reason. The lowering head is required
/// beside the count: whole refusals interpolate holder paths verbatim,
/// and a path may name the phrase.
pub(crate) fn capacity_lowered_count(reason: &str) -> Option<usize> {
    if !is_capacity_lowering(reason) {
        return None;
    }
    reason.split_once(" semantic endpoint")?.0.parse().ok()
}

/// The omitted endpoints are not called new: an endpoint deactivated earlier
/// in the capture and listed again needs a fresh slot just the same.
/// Like a whole refusal, an omission names what holds the room the growth
/// needed; a provider omission also names the remedies, so a provider that
/// arrives after a prefix and still does not fit fails visibly.
/// Inputs to [`growth_omission_reason`], grouped past clippy's arity cap.
pub(super) struct GrowthOmission<'a> {
    pub(super) omitted: usize,
    pub(super) capacity: usize,
    pub(super) in_use: usize,
    pub(super) retired: usize,
    pub(super) kept: usize,
    pub(super) policy: AdmissionPolicy,
    pub(super) holders: &'a [(&'a str, usize)],
    pub(super) provider_remedies: bool,
    pub(super) counter_hint: bool,
}

pub(super) fn growth_omission_reason(details: &GrowthOmission) -> String {
    let endpoints = |count: usize| if count == 1 { "endpoint" } else { "endpoints" };
    let mut reason = format!(
        "{GROWTH_OMISSION} {omitted} more; only {capacity} {} are available; \
         {} - {omitted} {} not attached; kept its {kept} attached {}",
        details.policy.capacity_subject(),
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

/// The counted reason an at-capacity reverse flip records: the module
/// attached, but `lowered` of its semantic endpoints were lowered onto
/// reoccupied count-only cells because no room for fresh semantic cells
/// remained. Partial coverage, never a refusal.
pub(super) fn capacity_lowering_reason(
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
        policy.endpoint_limit(),
        policy.capacity_subject(),
    )
}
